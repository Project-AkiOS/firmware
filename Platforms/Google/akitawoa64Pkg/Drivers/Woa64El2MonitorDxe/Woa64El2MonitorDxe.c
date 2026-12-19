/**
  A small EL2 monitor that stays under Windows and writes what it sees to pstore.

  Google's bootloader starts the firmware at EL2. Windows on ARM64 phones (Qualcomm) has always started at EL1 under
  the vendor's hypervisor, and on akita Windows' screen stays black, so nothing shows how far its kernel gets. This
  driver keeps EL2 for itself and runs Windows at EL1 the way those phones do:

  - At ReadyToBoot the boot CPU drops to EL1 (same page tables, caches, stack, interrupt mask) and the firmware goes
    on there, EL2 left with this monitor's vectors and its own identity map: Windows' boot applications then start at
    EL1. (Dropping later, at ExitBootServices, fails: started at EL2 they keep a stub of their own at EL2 and call it
    with HVC #1 after ExitBootServices.) ExitBootServices is wrapped only to log the hand-over.
  - SMCs from EL1 trap (HCR_EL2.TSC): PSCI calls are logged and passed to the secure firmware. CPU_ON, CPU_SUSPEND and
    SYSTEM_SUSPEND get the monitor's trampoline as the entry point, so every CPU that starts or wakes comes back
    through EL2 and enters Windows at EL1 too (the secure firmware would otherwise start it at EL2, in Windows' code).
  - WFI traps (HCR_EL2.TWI): about once a second per CPU the monitor logs where the CPU idles. WFI is emulated: the
    monitor waits until an interrupt is pending or a millisecond passed, then resumes after the WFI.
  - Writes to EL1's MMU registers trap (HCR_EL2.TVM) for the first ones on each CPU: the loader's and the kernel's
    paging setup, step by step.
  - HVC answers SMCCC NOT_SUPPORTED.
  - Once the kernel idles, reads of those registers trap as well (HCR_EL2.TRVM) and are emulated. The rare ones (TCR,
    SCTLR, TTBR1, MAIR...: a bugcheck saves them first thing) get a stack trace: frame-pointer chain resolved to PE
    images found in guest memory, and the top of the stack. Finding ntoskrnl gives KiBugCheckData, logged once set.
  - After ExitBootServices stage 2 is on (HCR_EL2.VM): an identity map without the UFS host's register pages, so
    every access the OS makes to them faults to EL2, is done there and logged (polls folded into a count).
  Every 5 s a summary line gives each CPU's counters (WFI wakes by interrupt and the INTIDs pending, trapped reads)
  and last trap address: a CPU that stops trapping shows there.

  The log goes into the ramoops console zone (0xFD3FF000; the firmware's own log is in the pmsg zone after it), which
  Android shows after the next warm reset as /sys/fs/pstore/console-ramoops-0.

  This driver is a runtime driver so that its code and data stay in memory the OS leaves alone. The OS relocates it
  for its virtual map at SetVirtualAddressMap; EL2 keeps running it at its physical address, which is why the EL2
  paths use no absolute pointers (PC-relative code and plain integers only) and are built without FP/SIMD registers.

  Only woa64's firmware (akitawoa64Pkg) has this driver, when WOA64_EL2MON is TRUE.

  Copyright (c) 2026, AkIOS contributors.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Guid/EventGroup.h>
#include <Library/BaseLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/CacheMaintenanceLib.h>
#include <Library/DebugLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/LoadedImage.h>
#include <Protocol/GraphicsOutput.h>
#include <Protocol/Cpu.h>
#include <Protocol/SimpleTextOut.h>

#define NCPU              9                    // akita: MPIDR Aff1 0..8
#define EL2_STACK_SIZE    0x4000               // as El2Monitor.S
#define CNT_FREQ          24576000ULL          // CNTFRQ_EL0 on zuma
#define CON_BASE          0xFD3FF000ULL        // ramoops console zone (Include/Pstore.h: pmsg follows at +2 MiB)
#define CON_SIZE          0x200000ULL
#define CON_SIGNATURE     0x43474244u          // "DBGC"
#define CON_DATA_SIZE     ((UINT32)(CON_SIZE - 12))

#define TVM_BUDGET_BOOT   60                  // MMU register writes logged on the boot CPU (loader + kernel)
#define TVM_BUDGET        12                   // ... on the others
#define SUSPEND_BUDGET    30                   // CPU_SUSPEND calls logged per CPU
#define OTHER_BUDGET      30                   // unexpected traps logged per CPU
#define SUMMARY_PERIOD    (5 * CNT_FREQ)
#define TRACE_BUDGET      0                    // stack traces per CPU (reads of rarely read MMU registers)
//
// What the monitor knows about a kernel, by ntoskrnl.exe's timestamp: 14901 (RS_PRERELEASE) and 15254 (FEATURE2).
// RVAs: KiBugCheckData (code, 4 parameters), PsLoadedModuleList, KeBugCheckEx, NtCreateFile, NtOpenFile,
// IoCreateDevice, PsSetCreateProcessNotifyRoutineEx, RtlpExecuteHandlerForException, PsInitialSystemProcess; the
// loop with the CONSTRAINED UNPREDICTABLE store (NtPatchUnpredictable) and its words before and after; the offset
// PsGetProcessId reads in EPROCESS.
//
typedef struct {
  UINT32    TimeStamp;
  UINT64    BugCheck, ModuleList, Lcfg, CreateFile, OpenFile, IoCreateDevice, PsNotifyEx, CSpecific, SysProc;
  UINT64    Loop;
  UINT32    Old[5], New[5];
  UINT32    Pid;
  BOOLEAN   Shadow;                 // PatchGuard checks the kernel's memory: the loop is fixed in a shadow page
  UINT16    ScRaise;                // system call number of NtRaiseException (NtRaiseHardError is the next)
} NT_KERNEL;

STATIC CONST NT_KERNEL  mNtKernels[] = {
  { 0x57A58BEEu, 0x2C19A0, 0x2B63B0, 0x90BB0, 0x3EEAD0, 0x3F0330, 0x3E5E90, 0x524C00, 0x38DE8, 0x321218,
    0x4BBB8,
    { 0x910021A8, 0xF80105A8, 0x51000529, 0xF8010D8C, 0x35FFFF89 },
    { 0x91004188, 0xA900B188, 0x51000529, 0xAA0803EC, 0x35FFFF89 }, 0x6B0, FALSE, 0x155 },
  { 0x59D19D6Du, 0x2C63C0, 0x2BB110, 0x16B128, 0x441B38, 0x441E20, 0x4B64C0, 0x4C5070, 0x2B5A8, 0x34DF98,
    0x11D8FC,
    { 0x91002148, 0xF8010548, 0x5100056B, 0xF8010D29, 0x35FFFF8B },
    { 0x91004128, 0xA900A528, 0x5100056B, 0xAA0803E9, 0x35FFFF8B }, 0x6B8, TRUE, 0x159 },
  //
  // 26100.1 (GE_RELEASE, the ADK's WinPE): only what a bugcheck needs. KiBugCheckData, PsLoadedModuleList, and
  // KeBugCheckEx in the first breakpoint's place (who calls it, with its frames). The other breakpoints sit on the
  // image's header, which never runs; no loop to fix; no process list (SysProc 0); no system call is taken for
  // NtRaiseException (0xFFFF).
  //
  { 0x1149C62Du, 0xDBA5E0, 0xD67A80, 0x25D0F0, 0, 0, 0, 0, 0, 0,
    0,
    { 0, 0, 0, 0, 0 },
    { 0, 0, 0, 0, 0 }, 0, FALSE, 0xFFFF },
  // 26300.9457 (26H2, Windows 11 Pro from the install image): the same three
  { 0x409CE488u, 0xDBBF40, 0xD6AC50, 0x25B8E0, 0, 0, 0, 0, 0, 0,
    0,
    { 0, 0, 0, 0, 0 },
    { 0, 0, 0, 0, 0 }, 0, FALSE, 0xFFFF },
};
//
// The kernel in use, as an index: a pointer here would be one of the image's relocations, and the firmware rewrites
// those to virtual addresses when the OS calls SetVirtualAddressMap; EL2 then faults on it (Windows 11 26100: the
// first system call, before any module was looked up; the CPU was parked and the OS saw CLOCK_WATCHDOG_TIMEOUT).
//
STATIC UINT32  mNtIndex;
#define mNt  (&mNtKernels[mNtIndex])

STATIC
BOOLEAN
NtKnown (
  UINT32  TimeStamp
  )
{
  UINT32  Index;

  for (Index = 0; Index < sizeof (mNtKernels) / sizeof (mNtKernels[0]); Index++) {
    if (mNtKernels[Index].TimeStamp == TimeStamp) {
      mNtIndex = Index;
      return TRUE;
    }
  }

  return FALSE;
}

#define NT_BUGCHECK_RVA       (mNt->BugCheck)
#define NT_MODULELIST_RVA     (mNt->ModuleList)
#define HVC_HELLO        0x4157               // the HVC the boot CPU makes right after the drop: proves the trap path

#define HCR_RW            (1ULL << 31)
#define HCR_TVM           (1ULL << 26)
#define HCR_TRVM          (1ULL << 30)
#define HCR_VM            (1ULL << 0)
#define HVC_STAGE2        0x4158               // the boot CPU after ExitBootServices: stage 2 on (UFS MMIO traps)
#define HVC_WDT_HANDOFF   0x4159               // Woa64Wdt.sys: Windows feeds the watchdogs now (x0 = armed ones)
#define HVC_TRACE         0x415A               // a Woa64 driver's bring-up trace point: x0 = 4-char tag, x1/x2 = values
#define HVC_RESTART_POLL  0x415B               // Woa64Wdt.sys, every kick: x0 = 1 back when Windows should restart itself
#define RESTART_GRACE_S   60                   // .. and the watchdogs fire if it has not reset this much later
#define TRACE_HVC_BUDGET  1000
#define HVC_SERIAL        0x415C               // the OS's serial driver: x0 = 1 send / 2 receive (Woa64UsbSerialDxe's OsCall)
#define UFS_BLOCK         0x13200000ULL        // the 2 MiB block holding the UFS host (DSDT UFS0)
#define UFS_LOG_BUDGET    0                    // UFS register accesses logged (16000 while the storage path was
                                               // brought up); 0: only counted, for the summary
#define UFS_VERBOSE       0                    // 1: every UFS request and response, bounce and shadow decisions
#define MMU_VERBOSE       0                    // 1: trapped MMU register writes, idle samples
#define HCR_TSC           (1ULL << 19)
#define HCR_TWI           (1ULL << 13)
#define HCR_APK           (1ULL << 40)
#define HCR_API           (1ULL << 41)

typedef struct {
  UINT64    X[31];
  UINT64    Elr;
  UINT64    Spsr;
  UINT64    Pad;
} EL2_FRAME;                                   // 0x110, as El2Monitor.S

typedef struct {
  UINT64    Hcr;
  UINT64    Sctlr;
  UINT64    Tcr;
  UINT64    Mair;
  UINT64    Ttbr0;
  UINT64    Vbar;
  UINT64    Trampoline;
  UINT64    T0;                                // the counter at the drop: log times count from here
  UINT64    Vtcr;                              // stage 2: identity map with the UFS host's pages left out
  UINT64    Vttbr;
} EL2_REGS;                                    // offsets as El2Monitor.S

typedef struct {
  UINT64    Entry;                             // where this CPU enters Windows next (PSCI entry point)
  UINT64    Context;
  UINT64    Wfi;
  UINT64    Smc;
  UINT64    LastSample;
  UINT64    LastElr;
  UINT32    Tvm;
  UINT32    Suspend;
  UINT32    Other;
  UINT32    InFault;
} CORE_SLOT;                                   // 0x40, as El2Monitor.S

typedef struct {
  UINT32    Signature;
  UINT32    Start;
  UINT32    Size;
  UINT8     Data[];
} CON_ZONE;

// shared with El2Monitor.S (external linkage, reached there by adrp/add)
EL2_REGS   mEl2Regs;
CORE_SLOT  mCoreSlot[NCPU];
UINT8      mEl2Stack[NCPU * EL2_STACK_SIZE] __attribute__ ((aligned (16)));
UINT64     mEl2Pt[512] __attribute__ ((aligned (4096)));

typedef struct {
  UINT64    IrqWakes;                          // emulated WFIs ended by a pending IRQ (the rest: 1 ms passed)
  UINT32    Intid[6];                          // the INTIDs pending at those wakes
  UINT32    IntCount[6];
  UINT32    IntOther;
  UINT32    Reads;                             // MMU register reads trapped (TRVM)
  UINT32    Traces;
  UINT32    TrvmOn;
} CORE_STAT;

typedef struct {
  UINT64    Base;
  UINT64    Size;
  UINT32    TimeStamp;
} GUEST_MODULE;

typedef struct {
  UINT64    Ipa;                               // the last UFS access on this CPU, for folding polls
  UINT64    Value;
  UINT64    Pc;
  UINT32    Write;
  UINT32    Repeat;
} UFS_LAST;

STATIC UINT64           mS2L1[512] __attribute__ ((aligned (4096)));
STATIC UINT64           mS2L2[512] __attribute__ ((aligned (4096)));
STATIC UINT64           mS2L3[512] __attribute__ ((aligned (4096)));
STATIC UFS_LAST         mUfsLast[NCPU];
STATIC volatile UINT32  mUfsLogged;
STATIC volatile UINT32  mShadowFlips;          // the shadowed kernel page: mapping switches,
STATIC volatile UINT64  mShadowLoads;          // literal loads done at EL2
STATIC volatile UINT64  mUfsTotal;
VOID UfsStallCheck (UINTN Cpu);
STATIC VOID UfsLostCompletionCheck (UINTN Cpu, UINT64 Now);
STATIC CORE_STAT        mCoreStat[NCPU];
STATIC GUEST_MODULE     mModule[24];
STATIC UINT32           mModuleCount;
STATIC volatile UINT32  mModLock;
STATIC UINT64           mBugCheckPa;           // KiBugCheckData's physical address, once ntoskrnl is found
STATIC UINT32           mBugCheckLogged;
STATIC UINT32           mNtTries;              // idle addresses looked up to find ntoskrnl
STATIC UINT64           mBugCheckTime;                    // cntpct when the bugcheck was seen (0: none)
STATIC UINT32           mBugCheckLater;                   // after-bugcheck display samples done (+5 s, +30 s)
STATIC UINT64           mNtBase;

#define WDT_KICK_BUDGET  300                      // 0: no limit (hands-on builds)
STATIC UINT32           mWdtKicks;
STATIC UINT64           mWdtLastKick;
STATIC BOOLEAN          mWdtWindows;          // Woa64Wdt.sys took over: no more kicks here, WTCNT logged instead

// a boot that neither crashes nor resets would only end with a long-press (a cold reset that wipes the ramoops log):
// after PLANNED_RESET_S seconds of OS time the monitor logs a last snapshot and fires the APC watchdog itself (warm)
#define PLANNED_RESET_S  300                      // 0: never (hands-on builds: the boot runs until a reset)
#define SNAPSHOT_S       (PLANNED_RESET_S ? PLANNED_RESET_S : 300)   // process snapshots end here
STATIC UINT64           mOsStart;
STATIC BOOLEAN          mPlannedReset;
STATIC BOOLEAN          mRestartAsked;         // the planned reset asked Windows to restart (HVC_RESTART_POLL)
STATIC BOOLEAN          mRestartTaken;         // .. and Woa64Wdt.sys got the answer
STATIC UINT64           mRestartAskedAt;
STATIC volatile UINT8   mRestartForced;

STATIC
VOID
NtPatchUnpredictable (
  UINTN   Cpu,
  UINT64  NtBase
  );

STATIC
VOID
NtShadowUnpredictable (
  UINTN   Cpu,
  UINT64  NtBase
  );
STATIC UINT64           mLastKernelMsr;        // a kernel address (the last trapped MMU register write there)
STATIC volatile UINT32  mLogLock;
STATIC UINT64           mLastSummary;
STATIC UINT64           mImageBase;            // for cleaning the image to the point of coherency
STATIC UINT64           mImageSize;
STATIC EFI_EXIT_BOOT_SERVICES  mOrigExitBootServices;

//
// The USB serial port under the OS: Woa64UsbSerialDxe's way in, found at ExitBootServices and kept as a number (its
// physical address). Called from the idle path (op 0: service the controller) and for the OS's serial driver.
//
typedef UINT64 (EFIAPI *USB_OS_CALL)(UINT64 Op, UINT64 *X);
STATIC EFI_GUID  mUsbOsCallGuid = { 0x3b6c1a52, 0x9e07, 0x4d8f, { 0xb1, 0x44, 0x7a, 0x20, 0xc9, 0x5e, 0x61, 0xd3 } };
STATIC UINT64    mUsbOsCall;
STATIC volatile BOOLEAN  mUsbRestart;     // the computer asked for a restart over the port: the planned reset, now
STATIC EFI_EVENT               mReadyToBootEvent;
STATIC volatile BOOLEAN        mOsRunning;            // after ExitBootServices: WFI samples are logged from then on

VOID  Woa64El2Setup (UINT64 Cpu);
VOID  Woa64El2DropToEl1 (UINT64 Cpu);
VOID  Woa64El2Trampoline (UINT64 Cpu);
VOID  Woa64El2Smc (EL2_FRAME *Frame);
extern UINT8  Woa64El2Vectors[];

#define READ_SYSREG(Name)  ({ UINT64 _v; __asm__ volatile ("mrs %0, " #Name : "=r" (_v)); _v; })
#define WRITE_SYSREG(Name, V)  __asm__ volatile ("msr " #Name ", %0" : : "r" ((UINT64)(V)) : "memory")

STATIC
UINTN
ThisCpu (
  VOID
  )
{
  UINTN  Cpu = (READ_SYSREG (mpidr_el1) >> 8) & 0xFF;

  return (Cpu < NCPU) ? Cpu : NCPU - 1;
}

STATIC
VOID
CleanLine (
  UINT64  Address
  )
{
  __asm__ volatile ("dc civac, %0" : : "r" (Address & ~63ULL) : "memory");
}

//
// The console zone: a ring of text behind Linux's persistent RAM header, cleaned to memory as it is written (a warm
// reset keeps DRAM, not the caches)
//
STATIC
VOID
ConReset (
  VOID
  )
{
  volatile CON_ZONE  *Zone = (volatile CON_ZONE *)(UINTN)CON_BASE;

  Zone->Start     = 0;
  Zone->Size      = 0;
  Zone->Signature = CON_SIGNATURE;
  CleanLine (CON_BASE);
  __asm__ volatile ("dsb sy" : : : "memory");
}

STATIC
VOID
ConWrite (
  CONST CHAR8  *Text,
  UINTN        Length
  )
{
  volatile CON_ZONE  *Zone = (volatile CON_ZONE *)(UINTN)CON_BASE;
  UINT32             Start;
  UINT64             Line;
  UINT64             Address;

  if ((Zone->Signature != CON_SIGNATURE) || (Zone->Start >= CON_DATA_SIZE) || (Zone->Size > CON_DATA_SIZE)) {
    Zone->Start     = 0;
    Zone->Size      = 0;
    Zone->Signature = CON_SIGNATURE;
  }

  Start = Zone->Start;
  Line  = 0;
  while (Length-- > 0) {
    Zone->Data[Start] = (UINT8)*Text++;
    Address = (UINT64)(UINTN)&Zone->Data[Start];
    if ((Address & ~63ULL) != Line) {
      if (Line != 0) {
        CleanLine (Line);
      }

      Line = Address & ~63ULL;
    }

    Start = (Start + 1) % CON_DATA_SIZE;
    if (Zone->Size < CON_DATA_SIZE) {
      Zone->Size++;
    }
  }

  if (Line != 0) {
    CleanLine (Line);
  }

  Zone->Start = Start;
  CleanLine (CON_BASE);
  __asm__ volatile ("dsb sy" : : : "memory");
}

//
// A tiny formatter (no library: the EL2 paths must not reach code that holds absolute pointers): %x hex, %d decimal,
// %s string, %c character; every numeric argument is passed as a UINT64
//
STATIC
UINTN
PutNum (
  CHAR8   *Out,
  UINTN   Room,
  UINT64  Value,
  UINT32  Base,
  UINTN   MinDigits
  )
{
  CHAR8  Digits[24];
  UINTN  N = 0;
  UINTN  Len = 0;

  do {
    UINT32  D = (UINT32)(Value % Base);
    Digits[N++] = (CHAR8)((D < 10) ? ('0' + D) : ('a' + D - 10));
    Value /= Base;
  } while ((Value != 0) && (N < sizeof (Digits)));

  while (N < MinDigits && N < sizeof (Digits)) {
    Digits[N++] = '0';
  }

  while ((N > 0) && (Len < Room)) {
    Out[Len++] = Digits[--N];
  }

  return Len;
}

STATIC
UINTN
VFormat (
  CHAR8        *Out,
  UINTN        Room,
  CONST CHAR8  *Fmt,
  VA_LIST      Args
  )
{
  UINTN        Len = 0;
  CONST CHAR8  *S;

  for ( ; *Fmt != '\0' && Len < Room; Fmt++) {
    if (*Fmt != '%') {
      Out[Len++] = *Fmt;
      continue;
    }

    switch (*++Fmt) {
      case 'x':
        Len += PutNum (Out + Len, Room - Len, VA_ARG (Args, UINT64), 16, 1);
        break;
      case 'd':
        Len += PutNum (Out + Len, Room - Len, VA_ARG (Args, UINT64), 10, 1);
        break;
      case 's':
        for (S = VA_ARG (Args, CONST CHAR8 *); *S != '\0' && Len < Room; S++) {
          Out[Len++] = *S;
        }

        break;
      case 'c':
        Out[Len++] = (CHAR8)VA_ARG (Args, UINT64);
        break;
      case '\0':
        return Len;
      default:
        Out[Len++] = *Fmt;
        break;
    }
  }

  return Len;
}

STATIC
VOID
Log (
  UINTN        Cpu,
  CONST CHAR8  *Fmt,
  ...
  )
{
  CHAR8    Line[256];
  UINTN    Len;
  UINT64   Ticks;
  UINT64   Micro;
  VA_LIST  Args;

  Ticks = READ_SYSREG (cntpct_el0) - mEl2Regs.T0;
  Micro = (Ticks % CNT_FREQ) * 1000000ULL / CNT_FREQ;
  Len   = 0;
  Line[Len++] = '[';
  Len += PutNum (Line + Len, sizeof (Line) - Len, Ticks / CNT_FREQ, 10, 4);
  Line[Len++] = '.';
  Len += PutNum (Line + Len, sizeof (Line) - Len, Micro, 10, 6);
  Line[Len++] = ']';
  Line[Len++] = ' ';
  Line[Len++] = 'c';
  Line[Len++] = (CHAR8)('0' + Cpu);
  Line[Len++] = ' ';
  VA_START (Args, Fmt);
  Len += VFormat (Line + Len, sizeof (Line) - 1 - Len, Fmt, Args);
  VA_END (Args);
  Line[Len++] = '\n';

  while (__atomic_exchange_n (&mLogLock, 1, __ATOMIC_ACQUIRE) != 0) {
    while (mLogLock != 0) {
    }
  }

  ConWrite (Line, Len);
  __atomic_store_n (&mLogLock, 0, __ATOMIC_RELEASE);
}

STATIC
VOID
CheckBugCheck (
  UINTN  Cpu
  );

STATIC
VOID
LogSvc (
  UINTN  Cpu
  );

// The display as Windows leaves it: DECON0's trigger (the firmware unmasks the hardware trigger, TRIG_CON 0x3061, so
// DECON0 sends the framebuffer to the command-mode panel at every TE; 0x3070 is the masked value the bootloader left)
// and what is drawn in the GOP framebuffer the firmware handed over (1080 x 2400 x 32 at 0xFAC00000), sampled every
// 8th pixel of every 16th line: is it black, the boot screen, or a bugcheck screen that never reaches the panel?
#define DECON0_BASE  0x19470000ULL
#define FB_BASE      0xFAC00000ULL
#define FB_WIDTH     1080
#define FB_HEIGHT    2400

// How the display fetches the framebuffer: DPUF0's SysMMU (0x19840000, VM0 block +0x8000), its S2MPU (0x19870000)
// and DPP DMA channel 0's source address (0x19900040): does the OS change the path the display reads through?
STATIC
VOID
LogDpuMmu (
  UINTN        Cpu,
  CONST CHAR8  *When
  )
{
  // boot 52: the SysMMU (CTRL 0) and the S2MPU (CTRL0 0) are both off and DMA channel 0 reads 0xFAC00000 directly;
  // a wider S2MPU read (+0x110 on) returned noise and raised an SError, so only these four words are read now
  Log (Cpu, "dpu (%s): sysmmu CTRL %x, VM0 CTRL %x, s2mpu CTRL0 %x, dpp0 base %x", When,
       (UINT64)*(volatile UINT32 *)(UINTN)0x19840000ULL, (UINT64)*(volatile UINT32 *)(UINTN)0x19848000ULL,
       (UINT64)*(volatile UINT32 *)(UINTN)0x19870000ULL, (UINT64)*(volatile UINT32 *)(UINTN)0x19900040ULL);
}

// (display test) red, green and blue bars over the top 240 lines of the framebuffer, cleaned to DRAM: the display
// DMA reads DRAM, not the caches. On the panel while Windows runs = the display path works, Windows draws nothing.
STATIC
VOID
__attribute__ ((unused))
PaintTestBars (
  UINTN  Cpu
  )
{
  volatile UINT32  *Fb = (volatile UINT32 *)(UINTN)FB_BASE;
  UINT32           Color;
  UINTN            I;
  UINT64           Line;

  for (I = 0; I < 240 * FB_WIDTH; I++) {
    Color = (I < 80 * FB_WIDTH) ? 0xFF0000 : (I < 160 * FB_WIDTH) ? 0x00FF00 : 0x0000FF;
    Fb[I] = Color;
  }

  for (Line = FB_BASE; Line < FB_BASE + 240 * FB_WIDTH * 4; Line += 64) {
    __asm__ volatile ("dc civac, %0" : : "r" (Line) : "memory");
  }

  __asm__ volatile ("dsb sy" : : : "memory");
  Log (Cpu, "display: test bars painted (red/green/blue, top 240 lines) and cleaned to DRAM");
}

STATIC
VOID
LogDisplay (
  UINTN        Cpu,
  CONST CHAR8  *When
  )
{
  volatile UINT32  *Decon = (volatile UINT32 *)(UINTN)DECON0_BASE;
  volatile UINT32  *Fb    = (volatile UINT32 *)(UINTN)FB_BASE;
  UINT32           Color[4] = { 0, 0, 0, 0 };
  UINT32           Hits[4]  = { 0, 0, 0, 0 };
  UINT32           Other    = 0;
  UINT32           NonBlack = 0;
  UINT32           Samples  = 0;
  UINT32           Hash     = 0;
  UINT32           Pixel;
  UINTN            X;
  UINTN            Y;
  UINTN            K;

  // the monitor reads the framebuffer through its write-back alias while Windows and the firmware write it
  // non-cacheable: clean+invalidate each sampled line first, so the sample is what DRAM (and the panel) holds
  for (Y = 0; Y < FB_HEIGHT; Y += 16) {
    for (X = 0; X < FB_WIDTH; X += 8) {
      __asm__ volatile ("dc civac, %0\n dsb sy" : : "r" ((FB_BASE + (Y * FB_WIDTH + X) * 4) & ~63ULL) : "memory");
      Pixel = Fb[Y * FB_WIDTH + X] & 0xFFFFFF;
      Samples++;
      Hash = Hash * 31 + Pixel;
      if (Pixel != 0) {
        NonBlack++;
      }

      for (K = 0; K < 4; K++) {
        if (Hits[K] == 0) {
          Color[K] = Pixel;
          Hits[K]  = 1;
          break;
        }

        if (Color[K] == Pixel) {
          Hits[K]++;
          break;
        }
      }

      if (K == 4) {
        Other++;
      }
    }
  }

  Log (Cpu, "display (%s): DECON0 TRIG_CON %x; regs +0 %x %x %x %x %x %x %x %x", When, (UINT64)Decon[0x30 / 4],
       (UINT64)Decon[0], (UINT64)Decon[1], (UINT64)Decon[2], (UINT64)Decon[3], (UINT64)Decon[4], (UINT64)Decon[5],
       (UINT64)Decon[6], (UINT64)Decon[7]);
  Log (Cpu, "display (%s): fb %d samples, %d not black, hash %x; colors %x x%d, %x x%d, %x x%d, %x x%d, others %d",
       When, (UINT64)Samples, (UINT64)NonBlack, (UINT64)Hash, (UINT64)Color[0], (UINT64)Hits[0], (UINT64)Color[1],
       (UINT64)Hits[1], (UINT64)Color[2], (UINT64)Hits[2], (UINT64)Color[3], (UINT64)Hits[3], (UINT64)Other);
  LogDpuMmu (Cpu, When);
}

STATIC
VOID
UfsFlushRepeat (
  UINTN  Cpu
  );

STATIC
VOID
Summary (
  UINTN  Cpu
  )
{
  UINT64  Now = READ_SYSREG (cntpct_el0);
  UINTN   Index;

  if (Now - mLastSummary < SUMMARY_PERIOD) {
    return;
  }

  mLastSummary = Now;
  CheckBugCheck (Cpu);

  // after a bugcheck: does Windows draw its bugcheck screen? sample at +5 s and +30 s, then push every cache line of
  // the framebuffer to DRAM and sample again; a change (and a screen on the panel) means it drew into a cacheable map
  if ((mBugCheckTime != 0) && (mBugCheckLater < 2) &&
      (Now - mBugCheckTime >= (mBugCheckLater == 0 ? 5 : 30) * CNT_FREQ)) {
    UINT64  Line;

    mBugCheckLater++;
    LogDisplay (Cpu, mBugCheckLater == 1 ? "bugcheck +5 s" : "bugcheck +30 s");
    for (Line = FB_BASE; Line < FB_BASE + FB_WIDTH * FB_HEIGHT * 4; Line += 64) {
      __asm__ volatile ("dc civac, %0" : : "r" (Line) : "memory");
    }

    __asm__ volatile ("dsb sy" : : : "memory");
    LogDisplay (Cpu, mBugCheckLater == 1 ? "bugcheck +5 s, after civac" : "bugcheck +30 s, after civac");
  }
  Log (Cpu, "summary: ufs accesses %d (%d logged); nt shadow switches %x, literal loads %x", mUfsTotal, (UINT64)mUfsLogged, (UINT64)mShadowFlips, mShadowLoads);
  UfsStallCheck (Cpu);
  for (Index = 0; Index < NCPU; Index++) {
    CORE_SLOT  *S  = &mCoreSlot[Index];
    CORE_STAT  *St = &mCoreStat[Index];

    if ((S->Wfi | S->Smc) != 0) {
      Log (Cpu, "summary: cpu%d wfi %d (irq wakes %d: %d:%d %d:%d %d:%d %d:%d %d:%d %d:%d +%d) smc %d reads %d last trap at %x",
           (UINT64)Index, S->Wfi, St->IrqWakes, (UINT64)St->Intid[0], (UINT64)St->IntCount[0], (UINT64)St->Intid[1],
           (UINT64)St->IntCount[1], (UINT64)St->Intid[2], (UINT64)St->IntCount[2], (UINT64)St->Intid[3],
           (UINT64)St->IntCount[3], (UINT64)St->Intid[4], (UINT64)St->IntCount[4], (UINT64)St->Intid[5],
           (UINT64)St->IntCount[5], (UINT64)St->IntOther, S->Smc, (UINT64)St->Reads, S->LastElr);
    }
  }
}

STATIC
VOID
SetEntry (
  UINTN   Target,
  UINT64  Entry,
  UINT64  Context
  )
{
  mCoreSlot[Target].Entry   = Entry;
  mCoreSlot[Target].Context = Context;
  CleanLine ((UINT64)(UINTN)&mCoreSlot[Target]);           // the target reads it with its MMU off
  __asm__ volatile ("dsb sy" : : : "memory");
}

//
// The guest's memory, seen from EL2: its EL1 translation (AT S1E1R; PAR_EL1 is the guest's, so it is kept), then the
// physical address through the monitor's identity map (DRAM only)
//
STATIC
BOOLEAN
GuestPa (
  UINT64  Va,
  UINT64  *Pa
  )
{
  UINT64  Saved = READ_SYSREG (par_el1);
  UINT64  Par;
  UINT64  Gib;

  __asm__ volatile ("at s1e1r, %0\n isb" : : "r" (Va) : "memory");
  Par = READ_SYSREG (par_el1);
  WRITE_SYSREG (par_el1, Saved);
  if ((Par & 1) != 0) {
    return FALSE;
  }

  *Pa = (Par & 0x0000FFFFFFFFF000ULL) | (Va & 0xFFF);
  Gib = *Pa >> 30;
  return ((Gib >= 2) && (Gib < 4)) || ((Gib >= 34) && (Gib < 42));
}

STATIC
BOOLEAN
GuestRead64 (
  UINT64  Va,
  UINT64  *Value
  )
{
  UINT64  Pa;

  if (((Va & 7) != 0) || !GuestPa (Va, &Pa)) {
    return FALSE;
  }

  *Value = *(volatile UINT64 *)(UINTN)Pa;
  return TRUE;
}

STATIC
BOOLEAN
GuestRead32 (
  UINT64  Va,
  UINT32  *Value
  )
{
  UINT64  Pa;

  if (((Va & 3) != 0) || !GuestPa (Va, &Pa)) {
    return FALSE;
  }

  *Value = *(volatile UINT32 *)(UINTN)Pa;
  return TRUE;
}

// Exception tracing (bring-up): a hardware breakpoint on ntoskrnl's __C_specific_handler, the SEH handler every
// caught kernel exception passes through. MDCR_EL2.TDE routes the breakpoint to EL2 -- and also traps the OS's own
// debug register accesses, which are emulated here as RAZ/WI (MDSCR_EL1 kept as a shadow). Each hit logs the
// EXCEPTION_RECORD and the faulting CONTEXT, then the breakpoint is off on that CPU until its next WFI trap.
#define NT_CSPECIFIC_RVA      (mNt->CSpecific)
#define EXC_LOG_BUDGET    80
#define MDCR_TDE          (1ULL << 8)
STATIC UINT64           mBpVa;                 // the breakpoint's VA once ntoskrnl is found
STATIC UINT64           mBp2Va;                // breakpoints 2, 3: NtCreateFile, NtOpenFile (paths opened while the
STATIC UINT64           mBp3Va;                // watched service starts)
STATIC UINT32           mWatchState;           // the watched service's last sampled state (2: START_PENDING)
STATIC UINT64           mBp4Va;                // breakpoint 4: IoCreateDevice (which drivers' DriverEntry got that far)
STATIC UINT64           mBp5Va;                // breakpoint 5: PsSetCreateProcessNotifyRoutineEx, then its return
STATIC UINT64           mBp5Ret[NCPU];
STATIC UINT64           mScDtb;                // svchost -k WPNetwork (the newest): its system calls are logged
STATIC UINT32           mCalls;                // .. so many so far (LogUserSyscall)
STATIC BOOLEAN          mScEarly = TRUE;       // .. every process's, from the start until a process is picked
STATIC BOOLEAN          mOobeSc;               // the first oobe.exe took over mScDtb
STATIC UINT64           mTraceEp[4];           // their EPROCESS
STATIC UINT64           mTraceDtb[4];          // processes whose file opens are logged (TRACE_PROCESS names)
STATIC UINT64           mBp1Va;                // breakpoint 1: nt FUN_1404a0b18 (image load config check)
STATIC UINT32           mLcfgLogged;
#define NT_LCFG_RVA           (mNt->Lcfg)
#define BCR_ON            ((0xFULL << 5) | (1ULL << 1) | 1)
#define NT_CREATEFILE_RVA     (mNt->CreateFile)
#define NT_OPENFILE_RVA       (mNt->OpenFile)
#define NT_IOCREATEDEVICE_RVA (mNt->IoCreateDevice)
#define NT_PSNOTIFYEX_RVA     (mNt->PsNotifyEx)
#define OPEN_LOG_BUDGET   6000
STATIC UINT32           mExcLogged;
STATIC UINT64           mMdscrShadow[NCPU];
STATIC BOOLEAN          mBpArmed[NCPU];

STATIC
VOID
BpArm (
  UINTN  Cpu
  )
{
  UINT64  Mdscr;

  if ((mBpVa == 0) || mBpArmed[Cpu]) {     // the breakpoints stay when the exception log budget is used up
    return;
  }

  __asm__ volatile ("msr oslar_el1, xzr\n isb" : : : "memory");          // OS lock off
  __asm__ volatile ("msr dbgbvr0_el1, %0" : : "r" (mBpVa));
  __asm__ volatile ("msr dbgbvr1_el1, %0" : : "r" (mBp1Va));
  __asm__ volatile ("msr dbgbcr1_el1, %0" : : "r" (BCR_ON));
  __asm__ volatile ("msr dbgbvr2_el1, %0" : : "r" (mBp2Va));
  __asm__ volatile ("msr dbgbvr3_el1, %0" : : "r" (mBp3Va));
  __asm__ volatile ("msr dbgbcr2_el1, %0\n msr dbgbcr3_el1, %0" : : "r" (BCR_ON));
  __asm__ volatile ("msr dbgbvr4_el1, %0" : : "r" (mBp4Va));
  __asm__ volatile ("msr dbgbvr5_el1, %0" : : "r" (mBp5Va));
  __asm__ volatile ("msr dbgbcr4_el1, %0\n msr dbgbcr5_el1, %0" : : "r" (BCR_ON));
  __asm__ volatile ("msr dbgbcr0_el1, %0" : : "r" ((0xFULL << 5) | (1ULL << 1) | 1));   // BAS all, PMC EL1, on
  __asm__ volatile ("mrs %0, mdscr_el1" : "=r" (Mdscr));
  __asm__ volatile ("msr mdscr_el1, %0" : : "r" (Mdscr | (1ULL << 15)));                // MDE
  __asm__ volatile ("mrs %0, mdcr_el2" : "=r" (Mdscr));
  __asm__ volatile ("msr mdcr_el2, %0\n isb" : : "r" (Mdscr | MDCR_TDE) : "memory");
  mBpArmed[Cpu] = TRUE;
  // which core this is and whether it can run AArch32 at EL0 (ID_AA64PFR0_EL1.EL0, bits 3:0: 1 = AArch64 only,
  // 2 = AArch32 too)
  Log (Cpu, "core: midr %x id_aa64pfr0 %x (EL0 %d)", READ_SYSREG (midr_el1), READ_SYSREG (id_aa64pfr0_el1),
       READ_SYSREG (id_aa64pfr0_el1) & 0xF);
  {
    UINT64  B, C, D;

    __asm__ volatile ("mrs %0, dbgbvr0_el1\n mrs %1, dbgbcr0_el1\n mrs %2, mdscr_el1" : "=r" (B), "=r" (C), "=r" (D));
    Log (Cpu, "exception trace armed: bvr %x bcr %x mdscr %x mdcr %x oslsr %x", B, C, D, READ_SYSREG (mdcr_el2), READ_SYSREG (oslsr_el1));
  }
}

STATIC
VOID
BpDisarm (
  UINTN  Cpu
  )
{
  __asm__ volatile ("msr dbgbcr0_el1, xzr\n msr dbgbcr1_el1, xzr\n msr dbgbcr2_el1, xzr\n msr dbgbcr3_el1, xzr\n msr dbgbcr4_el1, xzr\n msr dbgbcr5_el1, xzr\n isb" : : : "memory");
  mBpArmed[Cpu] = FALSE;
}

STATIC
UINT64
G64 (
  UINT64  Va
  )
{
  UINT64  V;

  return GuestRead64 (Va, &V) ? V : 0xBADBADBADULL;
}

STATIC
UINT64
G32 (
  UINT64  Va
  )
{
  UINT32  V;

  return GuestRead32 (Va, &V) ? V : 0xBADBADULL;
}

//
// The PE image a guest address lies in: its headers, found by walking down from the address (cached). Finding
// ntoskrnl gives KiBugCheckData.
//
STATIC
BOOLEAN
ModuleOf (
  UINTN         Cpu,
  UINT64        Va,
  GUEST_MODULE  *Out
  )
{
  UINT32   Index;
  UINT64   P;
  UINT32   W;
  UINT32   Lfanew;
  UINT32   Ts;
  UINT32   Size;
  BOOLEAN  Found = FALSE;

  while (__atomic_exchange_n (&mModLock, 1, __ATOMIC_ACQUIRE) != 0) {
    while (mModLock != 0) {
    }
  }

  for (Index = 0; Index < mModuleCount; Index++) {
    if ((Va >= mModule[Index].Base) && (Va < mModule[Index].Base + mModule[Index].Size)) {
      *Out  = mModule[Index];
      Found = TRUE;
      break;
    }
  }

  for (P = Va & ~0xFFFULL, Index = 0; !Found && (Index < 8192) && (P >= 0x1000); Index++, P -= 0x1000) {
    if (!GuestRead32 (P, &W) || ((W & 0xFFFF) != 0x5A4D)) {
      continue;
    }

    if (!GuestRead32 (P + 0x3C, &Lfanew) || (Lfanew >= 0x800) || ((Lfanew & 3) != 0) ||
        !GuestRead32 (P + Lfanew, &W) || (W != 0x4550) ||
        !GuestRead32 (P + Lfanew + 8, &Ts) || !GuestRead32 (P + Lfanew + 0x50, &Size))
    {
      continue;
    }

    if (Va >= P + Size) {
      continue;                                             // not this address's: an image held inside a larger
    }                                                       // one (Windows 11's kernel has such), or the one below

    Out->Base      = P;
    Out->Size      = Size;
    Out->TimeStamp = Ts;
    Found          = TRUE;
    if (mModuleCount < (sizeof (mModule) / sizeof (mModule[0]))) {
      mModule[mModuleCount++] = *Out;
    }

    Log (Cpu, "module at %x, size %x, timestamp %x", P, (UINT64)Size, (UINT64)Ts);
    if ((mBugCheckPa == 0) && NtKnown (Ts) && GuestPa (P + NT_BUGCHECK_RVA, &mBugCheckPa)) {
      mNtBase = P;
      mBp1Va  = P + NT_LCFG_RVA;
      mBp2Va  = P + NT_CREATEFILE_RVA;
      mBp4Va  = P + NT_IOCREATEDEVICE_RVA;
      mBp5Va  = P + NT_PSNOTIFYEX_RVA;
      mBp3Va  = P + NT_OPENFILE_RVA;
      mBpVa   = P + NT_CSPECIFIC_RVA;                    // exception tracing (BpArm at each CPU's next WFI)
      Log (Cpu, "ntoskrnl found: KiBugCheckData at %x (pa %x)", P + NT_BUGCHECK_RVA, mBugCheckPa);
      if (mNt->Shadow) {
        NtShadowUnpredictable (Cpu, P);
      } else {
        NtPatchUnpredictable (Cpu, P);
      }
    }
  }

  __atomic_store_n (&mModLock, 0, __ATOMIC_RELEASE);
  return Found;
}

//
// ntoskrnl 14901 has one CONSTRAINED UNPREDICTABLE instruction: "str x12, [x12, #0x10]!" (a store with writeback
// whose data register is its base) at RVA 0x4BBC4, in a loop that links 63 list nodes. The cores it was built for
// store the pre-writeback value; the Tensor G3 cores treat it as undefined (bugcheck 0x7E, C000001D). The loop is
// rewritten in place, same length and same effect (x8 and x13 are dead after it):
//   add x8, x13, #8 / str x8, [x13], #16 / sub w9, w9, #1 / str x12, [x12, #16]! / cbnz w9
//   add x8, x12, #16 / stp x8, x12, [x12, #8] / sub w9, w9, #1 / mov x12, x8      / cbnz w9
// ntoskrnl 15254 has the same loop at RVA 0x11D8FC with x10, x9, w11 for x13, x12, w9 ("str x9, [x9, #0x10]!").
//
STATIC
VOID
NtPatchUnpredictable (
  UINTN   Cpu,
  UINT64  NtBase
  )
{
  CONST UINT32         *Old = mNt->Old;
  CONST UINT32         *New = mNt->New;
  UINT64               Pa[5];
  UINT32               Index;

  for (Index = 0; Index < 5; Index++) {
    if (!GuestPa (NtBase + mNt->Loop + Index * 4, &Pa[Index]) || (*(volatile UINT32 *)(UINTN)Pa[Index] != Old[Index])) {
      Log (Cpu, "ntoskrnl patch: word %d at +%x is not as expected (%x): not patched", (UINT64)Index,
           (UINT64)(mNt->Loop + Index * 4), Pa[Index] ? (UINT64)*(volatile UINT32 *)(UINTN)Pa[Index] : 0);
      return;
    }
  }

  for (Index = 0; Index < 5; Index++) {
    if (New[Index] != Old[Index]) {
      *(volatile UINT32 *)(UINTN)Pa[Index] = New[Index];
      __asm__ volatile ("dc cvau, %0" : : "r" (Pa[Index]) : "memory");
    }
  }

  __asm__ volatile ("dsb ish\n ic ialluis\n dsb ish\n isb" : : : "memory");
  Log (Cpu, "ntoskrnl patch: unpredictable store loop at +%x rewritten (pa %x)", mNt->Loop, Pa[0]);
}

//
// ntoskrnl 15254 checks its own memory (PatchGuard, "evaluation mode": a one-time debug break 0.7 s after the loop
// was rewritten, which without a debugger is bugcheck 0x1E). There the kernel's page stays as it is and the fixed
// loop is in a copy of the page, mNtShadow. Stage 2 maps the page's address either to the copy, execute-only, or to
// the kernel's own page, read/write and never executable: an instruction fetch that finds the second mapping, and
// a read that finds the first, fault to EL2 (permission fault at level 3), which switches to the other mapping and
// lets the access run again. So what executes is always the copy and what is read is always the kernel's page.
//
STATIC UINT64           mS2K2[512] __attribute__ ((aligned (4096)));
STATIC UINT64           mS2K3[512] __attribute__ ((aligned (4096)));
STATIC UINT8            mNtShadow[4096] __attribute__ ((aligned (4096)));
STATIC UINT64           mShadowPage;           // the kernel page's physical address (0: no shadow)
STATIC UINT64           mShadowFetch;          // its level 3 entries: instruction fetches (the copy), data (its own)
STATIC UINT64           mShadowData;

STATIC
VOID
ShadowMap (
  UINT64  Entry
  )
{
  UINT64  Index = (mShadowPage >> 12) & 0x1FF;

  mS2K3[Index] = Entry;
  CleanLine ((UINT64)(UINTN)&mS2K3[Index]);
  __asm__ volatile ("dsb ish\n tlbi ipas2e1is, %0\n dsb ish\n tlbi vmalle1is\n dsb ish\n isb" : : "r" (mShadowPage >> 12) : "memory");
}

// a stage-2 permission fault (instruction or data abort from EL1): is it the shadowed page's? then switch mappings
STATIC
BOOLEAN
ShadowFault (
  EL2_FRAME  *F,
  UINTN      Cpu,
  UINT64     Esr,
  BOOLEAN    Fetch
  )
{
  UINT64  Pa;
  UINT64  InsnPa;
  UINT32  Insn;
  UINT32  Count;

  if ((mShadowPage == 0) || ((Esr & 0x3C) != 0x0C) || !GuestPa (READ_SYSREG (far_el2), &Pa) ||
      ((Pa & ~0xFFFULL) != mShadowPage))
  {
    return FALSE;
  }

  // the page's own code reads its literal pools all the time (a pool tag at +11daa8 for the code at +11d9a8): a
  // PC-relative load (LDR/LDRSW literal, general register) is done here, from the kernel's own page, with no switch
  if (!Fetch && GuestPa (F->Elr, &InsnPa)) {
    Insn = *(volatile UINT32 *)(UINTN)InsnPa;
    if (((Insn & 0x3F000000) == 0x18000000) && ((Insn >> 30) != 3)) {
      UINT32  Rt = Insn & 31;
      UINT64  Value;

      switch (Insn >> 30) {
        case 0:  Value = *(volatile UINT32 *)(UINTN)Pa; break;
        case 1:  Value = *(volatile UINT64 *)(UINTN)Pa; break;
        default: Value = (UINT64)(INT64)*(volatile INT32 *)(UINTN)Pa; break;
      }

      if (Rt != 31) {
        F->X[Rt] = Value;
      }

      F->Elr += 4;
      mShadowLoads++;
      return TRUE;
    }
  }

  ShadowMap (Fetch ? mShadowFetch : mShadowData);
  Count = ++mShadowFlips;
  if ((Count <= 8) || ((Count & (Count - 1)) == 0)) {
    Log (Cpu, Fetch ? "ntoskrnl shadow: fetch at %x (switch %x)" : "ntoskrnl shadow: data access at %x (switch %x)", READ_SYSREG (far_el2), (UINT64)Count);
  }

  return TRUE;
}

STATIC
VOID
NtShadowUnpredictable (
  UINTN   Cpu,
  UINT64  NtBase
  )
{
  CONST UINT64  Attr = (0xFULL << 2) | (3ULL << 8) | (1ULL << 10);     // normal write-back, inner shareable, AF
  CONST UINT64  Rw   = Attr | (3ULL << 6);
  UINT64        Pa, Gib, Mib2;
  UINT32        Index;

  if (!GuestPa (NtBase + mNt->Loop, &Pa) || (((Pa & 0xFFF) + 20) > 0x1000) || ((Pa >> 30) >= 512) ||
      ((mS2L1[Pa >> 30] & 3) != 1))
  {
    Log (Cpu, "ntoskrnl shadow: loop at +%x (pa %x) cannot be shadowed", mNt->Loop, Pa);
    return;
  }

  for (Index = 0; Index < 5; Index++) {
    if (*(volatile UINT32 *)(UINTN)(Pa + Index * 4) != mNt->Old[Index]) {
      Log (Cpu, "ntoskrnl shadow: word %d at +%x is not as expected (%x): no shadow", (UINT64)Index,
           (UINT64)(mNt->Loop + Index * 4), (UINT64)*(volatile UINT32 *)(UINTN)(Pa + Index * 4));
      return;
    }
  }

  CopyMem (mNtShadow, (VOID *)(UINTN)(Pa & ~0xFFFULL), 4096);
  for (Index = 0; Index < 5; Index++) {
    *(UINT32 *)(VOID *)&mNtShadow[(Pa & 0xFFF) + Index * 4] = mNt->New[Index];
  }

  for (Index = 0; Index < 4096; Index += 64) {
    __asm__ volatile ("dc cvau, %0" : : "r" ((UINT64)(UINTN)&mNtShadow[Index]) : "memory");
  }

  __asm__ volatile ("dsb ish\n ic ialluis\n dsb ish\n isb" : : : "memory");

  Gib  = Pa >> 30;
  Mib2 = (Pa >> 21) & 0x1FF;
  for (Index = 0; Index < 512; Index++) {
    mS2K2[Index] = (Gib << 30) | ((UINT64)Index << 21) | Rw | 1;
    mS2K3[Index] = (Gib << 30) | (Mib2 << 21) | ((UINT64)Index << 12) | Rw | 3;
  }

  mShadowPage  = Pa & ~0xFFFULL;
  mShadowFetch = (UINT64)(UINTN)mNtShadow | Attr | 3;                  // S2AP none, executable
  mShadowData  = mShadowPage | Rw | (1ULL << 54) | 3;                  // read/write, never executable
  mS2K3[(Pa >> 12) & 0x1FF] = mShadowFetch;
  mS2K2[Mib2] = (UINT64)(UINTN)mS2K3 | 3;
  for (Index = 0; Index < 512; Index += 8) {
    CleanLine ((UINT64)(UINTN)&mS2K2[Index]);
    CleanLine ((UINT64)(UINTN)&mS2K3[Index]);
  }

  mS2L1[Gib] = (UINT64)(UINTN)mS2K2 | 3;
  CleanLine ((UINT64)(UINTN)&mS2L1[Gib]);
  __asm__ volatile ("dsb ish\n tlbi vmalls12e1is\n dsb ish\n isb" : : : "memory");
  Log (Cpu, "ntoskrnl shadow: unpredictable store loop at +%x fixed in a shadow of page %x (fetches only)", mNt->Loop,
       mShadowPage);
}

//
// The processes Windows has, to see how far it booted: from PsInitialSystemProcess (export, RVA 0x321218) along
// EPROCESS.ActiveProcessLinks. ImageFileName is at +0x3F8 (PsGetProcessImageFileName); the list's offset is found
// at run time (a LIST_ENTRY whose neighbours link back and carry a printable name), UniqueProcessId 8 bytes before.
//
#define NT_SYSPROC_RVA        (mNt->SysProc)
#define EP_NAME          0x3F8

STATIC
BOOLEAN
EpName (
  UINT64  Ep,
  CHAR8   *Out
  )
{
  UINT64  Pa;
  UINT32  Index;
  CHAR8   Ch;

  for (Index = 0; Index < 15; Index++) {
    if (!GuestPa (Ep + EP_NAME + Index, &Pa)) {
      return FALSE;
    }

    Ch = *(volatile CHAR8 *)(UINTN)Pa;
    if (Ch == 0) {
      break;
    }

    if ((Ch < 0x20) || (Ch >= 0x7F)) {
      return FALSE;
    }

    Out[Index] = Ch;
  }

  Out[Index] = 0;
  return Index >= 2;
}

// a user address of another process: walk its page tables (4 KiB granule, 48-bit VA, 4 levels) from the DirectoryTableBase
// in software; DRAM only, so a paged-out or device page just fails
STATIC
BOOLEAN
DramPa (
  UINT64  Pa
  )
{
  UINT64  Gib = Pa >> 30;

  return ((Gib >= 2) && (Gib < 4)) || ((Gib >= 34) && (Gib < 42));
}

STATIC
BOOLEAN
SpaceRead64 (
  UINT64  Dtb,
  UINT64  Va,
  UINT64  *Value
  )
{
  UINT64  Table = Dtb & 0x0000FFFFFFFFF000ULL;
  UINT64  Desc;
  UINT64  Pa;
  UINTN   Level;

  if ((Va & 7) != 0) {
    return FALSE;
  }

  for (Level = 0; Level < 4; Level++) {
    UINTN  Shift = 39 - 9 * Level;

    if (!DramPa (Table)) {
      return FALSE;
    }

    Desc = *(volatile UINT64 *)(UINTN)(Table + ((Va >> Shift) & 0x1FF) * 8);
    if ((Desc & 1) == 0) {
      return FALSE;
    }

    if ((Level == 3) || ((Desc & 2) == 0)) {                 // page, or a block at level 1/2
      if ((Level == 0) || ((Level == 3) && ((Desc & 2) == 0))) {
        return FALSE;
      }

      Pa = (Desc & 0x0000FFFFFFFFF000ULL & ~((1ULL << Shift) - 1)) | (Va & ((1ULL << Shift) - 1));
      if (!DramPa (Pa)) {
        return FALSE;
      }

      *Value = *(volatile UINT64 *)(UINTN)Pa;
      return TRUE;
    }

    Table = Desc & 0x0000FFFFFFFFF000ULL;
  }

  return FALSE;
}

// PEB (EPROCESS+0x3A0, PsGetProcessPeb on 14901 ARM64) -> ProcessParameters (+0x20) -> CommandLine (+0x70)
STATIC
VOID
LogCommandLine (
  UINTN   Cpu,
  UINT64  Eprocess,
  UINT64  Dtb
  )
{
  UINT64  Peb = 0;
  UINT64  Params;
  UINT64  Us;
  UINT64  Buffer;
  UINT64  Q;
  CHAR8   Line[121];
  UINTN   Len;
  UINTN   I;

  if (!GuestRead64 (Eprocess + 0x3A0, &Peb) || (Peb == 0) || !SpaceRead64 (Dtb, Peb + 0x20, &Params) ||
      !SpaceRead64 (Dtb, Params + 0x70, &Us) || !SpaceRead64 (Dtb, Params + 0x78, &Buffer))
  {
    return;
  }

  Len = (UINTN)(Us & 0xFFFF) / 2;
  if (Len > 120) {
    Len = 120;
  }

  for (I = 0; I < Len; I++) {
    UINT16  C;

    if (((I == 0) || (((Buffer + I * 2) & 7) == 0)) && !SpaceRead64 (Dtb, (Buffer + I * 2) & ~7ULL, &Q)) {
      break;
    }

    C       = (UINT16)(Q >> (((Buffer + I * 2) & 7) * 8));
    Line[I] = ((C >= 0x20) && (C < 0x7F)) ? (CHAR8)C : '?';
  }

  Line[I] = 0;
  Log (Cpu, "      cmd: %s", Line);
  if ((I > 24) && (Line[I - 24] == 'R') && (Line[I - 23] == 'I') && (Line[I - 22] == 'L') && (Line[I - 21] == 'A') &&
      (Line[I - 11] == 'S') && (Line[I - 4] == '.') && (Line[I - 1] == 'e')) {
    mScDtb = Dtb & 0x0000FFFFFFFFF000ULL;                           // RILAdaptationService.exe
    mCalls = 0;
  }
}

// a user string (UNICODE_STRING at Us) of another process into Out (ASCII, '?' for the rest)
STATIC
UINTN
SpaceUnicode (
  UINT64  Dtb,
  UINT64  Us,
  CHAR8   *Out,
  UINTN   Size
  )
{
  UINT64  Hdr;
  UINT64  Buffer;
  UINT64  Q = 0;
  UINTN   Len;
  UINTN   I;

  Out[0] = 0;
  if (!SpaceRead64 (Dtb, Us, &Hdr) || !SpaceRead64 (Dtb, Us + 8, &Buffer)) {
    return 0;
  }

  Len = (UINTN)(Hdr & 0xFFFF) / 2;
  if (Len > Size - 1) {
    Len = Size - 1;
  }

  for (I = 0; I < Len; I++) {
    UINT16  C;

    if (((I == 0) || (((Buffer + I * 2) & 7) == 0)) && !SpaceRead64 (Dtb, (Buffer + I * 2) & ~7ULL, &Q)) {
      break;
    }

    C      = (UINT16)(Q >> (((Buffer + I * 2) & 7) * 8));
    Out[I] = ((C >= 0x20) && (C < 0x7F)) ? (CHAR8)C : '?';
  }

  Out[I] = 0;
  return I;
}

// PEB.Ldr (+0x18) -> InLoadOrderModuleList (+0x10); LDR_DATA_TABLE_ENTRY.BaseDllName at +0x58: which service DLLs a
// svchost has loaded tells which of its services got as far as ServiceMain
STATIC
VOID
LogModules (
  UINTN   Cpu,
  UINT64  Eprocess,
  UINT64  Dtb
  )
{
  UINT64  Peb = 0;
  UINT64  Ldr;
  UINT64  Head;
  UINT64  Entry;
  CHAR8   Line[150];
  CHAR8   Name[40];
  UINTN   Pos   = 0;
  UINTN   Count = 0;
  UINTN   Len;
  UINTN   I;

  if (!GuestRead64 (Eprocess + 0x3A0, &Peb) || (Peb == 0) || !SpaceRead64 (Dtb, Peb + 0x18, &Ldr) ||
      !SpaceRead64 (Dtb, Ldr + 0x10, &Entry))
  {
    return;
  }

  Head = Ldr + 0x10;
  while ((Entry != Head) && (Entry != 0) && (Count++ < 150)) {
    Len = SpaceUnicode (Dtb, Entry + 0x58, Name, sizeof (Name));
    if (Pos + Len + 2 >= sizeof (Line)) {
      Line[Pos] = 0;
      Log (Cpu, "      dll: %s", Line);
      Pos = 0;
    }

    for (I = 0; I < Len; I++) {
      Line[Pos++] = Name[I];
    }

    Line[Pos++] = ' ';
    if (!SpaceRead64 (Dtb, Entry, &Entry)) {
      break;
    }
  }

  if (Pos != 0) {
    Line[Pos] = 0;
    Log (Cpu, "      dll: %s", Line);
  }
}

// one line per loaded module of a process, with its base and size (to place user-mode addresses)
STATIC
VOID
LogModuleBases (
  UINTN   Cpu,
  UINT64  Eprocess,
  UINT64  Dtb
  )
{
  UINT64  Peb = 0;
  UINT64  Ldr;
  UINT64  Head;
  UINT64  Entry;
  UINT64  Base;
  UINT64  Size;
  CHAR8   Name[40];
  UINTN   Count = 0;

  if (!GuestRead64 (Eprocess + 0x3A0, &Peb) || (Peb == 0) || !SpaceRead64 (Dtb, Peb + 0x18, &Ldr) ||
      !SpaceRead64 (Dtb, Ldr + 0x10, &Entry))
  {
    return;
  }

  Head = Ldr + 0x10;
  while ((Entry != Head) && (Entry != 0) && (Count++ < 200)) {
    Base = 0;
    Size = 0;
    SpaceUnicode (Dtb, Entry + 0x58, Name, sizeof (Name));
    SpaceRead64 (Dtb, Entry + 0x30, &Base);
    SpaceRead64 (Dtb, Entry + 0x40, &Size);
    Log (Cpu, "  umod %x %x %s", Base, Size & 0xFFFFFFFF, Name);
    if (!SpaceRead64 (Dtb, Entry, &Entry)) {
      break;
    }
  }
}

// the system calls of one process that open or query something by name, with the name, and how it ends
// (oobe.exe, the newest one: the shell starts it three times)
STATIC
VOID
LogUserSyscall (
  UINTN        Cpu,
  EL2_FRAME    *F,
  UINT64       Num
  )
{
  STATIC BOOLEAN  mArmed;
  UINT64          Dtb = READ_SYSREG (ttbr0_el1) & 0x0000FFFFFFFFF000ULL;
  UINT64          Oa  = 0;
  UINT64          Us  = 0;
  UINT64          Root = 0;
  CHAR8           Name[120];
  UINTN           I;

  STATIC UINT64   mLast[NCPU][3];
  STATIC UINT32   mStrings;
  STATIC UINT32   mRaw;                                             // unnamed calls still to log (after a marker)

  if (mScEarly && ((mScDtb != 0) || (mCalls >= 1400))) {         // early mode ends when a process is picked
    mScEarly = FALSE;
  }

  if ((!mScEarly && ((mScDtb == 0) || (Dtb != mScDtb))) || (mCalls >= 1500)) {
    return;
  }

  if ((mLast[Cpu][0] == Num) && (mLast[Cpu][1] == F->X[29]) && (mLast[Cpu][2] == F->X[30])) {
    return;                                                         // the same call (its syndrome is read 3 times)
  }

  mLast[Cpu][0] = Num;
  mLast[Cpu][1] = F->X[29];
  mLast[Cpu][2] = F->X[30];

  switch (Num) {
    case 0x12: case 0x112: case 0x113: case 0x1D:                   // NtOpenKey(Ex, Transacted), NtCreateKey
    case 0x115:                                                     // (15254: NtOpenKeyEx is 0x115)
    case 0x40: case 0x48: case 0x37: case 0x4A:                     // NtOpenEvent, NtCreateEvent, NtOpen/CreateSection
    case 0x55: case 0x33: case 0x58: case 0x11F: case 0x122:        // NtCreateFile, NtOpenFile, directory, symlink (15254: 0x122)
    case 0x116: case 0xAA: case 0x11D: case 0xAB:                   // mutant, semaphore, named pipe
      Oa = F->X[2];
      break;
    case 0x3D: case 0x136:                                          // NtQuery(Full)AttributesFile
      Oa = F->X[0];
      break;
    case 0x76:                                                      // NtAlpcConnectPortEx
      Oa = F->X[1];
      break;
    case 0x75: case 0x17:                                           // NtAlpcConnectPort, NtQueryValueKey
      Us = F->X[1];
      break;
    default:
      break;
  }

  Name[0] = 0;
  if (Oa != 0) {
    SpaceRead64 (Dtb, Oa + 8, &Root);
    SpaceRead64 (Dtb, Oa + 0x10, &Us);
  }

  if (Us != 0) {
    SpaceUnicode (Dtb, Us, Name, sizeof (Name));
  }

  if (!mArmed) {
    for (I = 0; (Name[I] != 0) && (Name[I + 9] != 0); I++) {
      if ((Name[I] == 'C') && (Name[I + 1] == 'l') && (Name[I + 4] == 'b') && (Name[I + 9] == 'S')) {
        mArmed = TRUE;                                              // ClipboardServer
      }
    }

    mArmed = TRUE;
  }

  if ((Num == 0x37) && (Name[0] == 'D') && (Name[1] == 'B') && (Name[2] == 'W')) {
    // OutputDebugString looks for a debugger's buffer (DBWIN_BUFFER): the text is still on its stack. Any stack
    // word that points at 24 or more printable characters is shown.
    UINT64  Seen[3] = { 0, 0, 0 };
    UINTN   Found = 0;
    UINTN   W;

    for (W = 0; (W < 0x140) && (Found < 3) && (mStrings < 240); W++) {
      UINT64  V = 0;
      UINT64  Q[3];
      CHAR8   Text[200];
      UINTN   N;
      UINTN   K;

      if (!SpaceRead64 (Dtb, F->X[29] + W * 8, &V)) {
        break;
      }

      if ((V < 0x10000) || ((V >> 47) != 0) || (V == Seen[0]) || (V == Seen[1]) || (V == Seen[2])) {
        continue;
      }

      if (!SpaceRead64 (Dtb, V, &Q[0]) || !SpaceRead64 (Dtb, V + 8, &Q[1]) || !SpaceRead64 (Dtb, V + 16, &Q[2])) {
        continue;
      }

      for (K = 0; K < 24; K++) {
        UINT8  C = (UINT8)(Q[K / 8] >> ((K & 7) * 8));

        if ((C < 0x20) || (C > 0x7E)) {
          break;
        }
      }

      if (K < 24) {
        continue;
      }

      for (N = 0; N < sizeof (Text) - 1; N++) {
        UINT8  C;

        if (((N & 7) == 0) && !SpaceRead64 (Dtb, V + N, &Q[0])) {
          break;
        }

        C = (UINT8)(Q[0] >> ((N & 7) * 8));
        if (C == 0) {
          break;
        }

        Text[N] = ((C >= 0x20) && (C <= 0x7E)) ? (CHAR8)C : ' ';
      }

      Text[N]       = 0;
      Seen[Found++] = V;
      mStrings++;
      Log (Cpu, "dbg %s", Text);
    }

    return;
  }

  if ((Num == 0x2C) || (Num == 0x53)) {                             // NtTerminateProcess, NtTerminateThread
    Log (Cpu, "sc end %x: handle %x status %x lr %x", Num, F->X[0], F->X[1], F->X[30]);
    return;
  }

  if ((mRaw != 0) && ((Name[0] == 0) || (Num == 0x17))) {           // what follows the marker, whatever it is
    mRaw--;
    Log (Cpu, "sc %x: %x %x %x %x %s lr %x", Num, F->X[0], F->X[1], F->X[2], F->X[3], Name, F->X[30]);
    return;
  }

  if ((Name[0] == 0) || ((Num == 0x17) && !mScEarly)) {           // only what names something; no value reads
    return;
  }

  for (I = 0; Name[I + 6] != 0; I++) {                              // marker: ..SirepSvc\\Parameters\\Setup
    if ((Name[I] == 's') && (Name[I + 1] == '\\') && (Name[I + 2] == 'S') && (Name[I + 3] == 'e') &&
        (Name[I + 4] == 't') && (Name[I + 5] == 'u') && (Name[I + 6] == 'p') && (Name[I + 7] == 0)) {
      mRaw = 120;
    }
  }

  for (I = 0; Name[I + 4] != 0; I++) {                              // the input locales, one key each
    if ((Name[I] == '\\') && (Name[I + 1] == 'l') && (Name[I + 2] == 'o') && (Name[I + 3] == 'c') && (Name[I + 4] == '_')) {
      return;
    }
  }

  for (I = 0; Name[I + 7] != 0; I++) {                              // COM's class lookups: too many
    if ((Name[I] == 'C') && (Name[I + 1] == 'l') && (Name[I + 2] == 'a') && (Name[I + 3] == 's') &&
        (Name[I + 4] == 's') && (Name[I + 5] == 'e') && (Name[I + 6] == 's')) {
      return;
    }
  }

  if (((Name[0] == 'C') && (Name[1] == 'L') && (Name[2] == 'S')) || ((Name[0] == 'I') && (Name[1] == 'n')) ||
      ((Name[0] == 'T') && (Name[1] == 'r') && (Name[2] == 'e')) || ((Name[0] == 'P') && (Name[1] == 'r') && (Name[2] == 'o'))) {
    return;                                                         // CLSID\.., Interface\.., InprocServer32, TreatAs, ProxyStub..
  }

  if (mOobeSc && (Num != 0x1D) && (Num != 0x75) && (Num != 0x76) &&
      ((Oa == 0) || ((F->X[1] & 0x520D0006ULL) == 0))) {
    return;                                                         // oobe: only creates, ALPC connects and opens for
  }                                                                 // write/delete/DAC/MAXIMUM_ALLOWED/GENERIC_ALL|WRITE

  if (((Name[0] == '\\') && (Name[1] == 'D') && (Name[8] == 'D') && (Name[18] == 'C') && (Name[20] == 'N')) ||
      ((Name[0] == '\\') && (Name[1] == '?') && (Name[4] == 'M') && (Name[5] == 'O') && (Name[6] == 'D'))) {
    return;                                                         // oobe's polling: \Device\DeviceApi\CMNotify, \??\MODEM#..
  }

  mCalls++;
  if ((Oa != 0) || (Us != 0)) {
    if (mScEarly) {
      Log (Cpu, "scn %x d%x root %x %s | acc %x lr %x", Num, Dtb >> 12, Root & 0xFFFFFFFF, Name, F->X[1], F->X[30]);
    } else {
      Log (Cpu, "scn %x root %x %s | acc %x lr %x", Num, Root & 0xFFFFFFFF, Name, F->X[1], F->X[30]);
    }
  } else {
    Log (Cpu, "sc %x: %x %x %x %x lr %x", Num, F->X[0], F->X[1], F->X[2], F->X[3], F->X[30]);
  }
}

// 8 bytes at a kernel address that need not be 8-byte aligned (SIDs are 4-byte aligned)
STATIC
UINT64
U64 (
  UINT64  Va
  )
{
  UINTN  Shift = (UINTN)(Va & 7) * 8;

  if (Shift == 0) {
    return G64 (Va);
  }

  return (G64 (Va & ~7ULL) >> Shift) | (G64 ((Va & ~7ULL) + 8) << (64 - Shift));
}

// one SID (kernel address) as "tag: rev auth sub sub ..." (hex)
STATIC
BOOLEAN
LogSid (
  UINTN        Cpu,
  CONST CHAR8  *Tag,
  UINT64       Sid,
  UINT64       Attr
  )
{
  UINT64  H = U64 (Sid);
  UINT64  Sub[8];
  UINTN   Count = (UINTN)((H >> 8) & 0xFF);
  UINTN   N;

  if (((H & 0xFF) != 1) || (Count == 0) || (Count > 15) || ((H >> 16) & 0xFFFFFFFFFF)) {
    return FALSE;
  }

  for (N = 0; N < 8; N++) {
    Sub[N] = (N < Count) ? (U64 (Sid + 8 + 4 * N) & 0xFFFFFFFF) : 0;
  }

  Log (Cpu, "  %s: S-1-%d n%d attr %x: %d %d %d %d", Tag, H >> 56, (UINT64)Count, Attr & 0xFFFFFFFF, Sub[0], Sub[1],
       Sub[2], Sub[3]);
  if (Count > 4) {
    Log (Cpu, "      + %d %d %d %d", Sub[4], Sub[5], Sub[6], Sub[7]);
  }

  return TRUE;
}

// the primary token of a process: user and groups, then anything that looks like a list of SIDs (capabilities) or
// a single SID (package). nt 14901 ARM64: EPROCESS.Token +0x308 (PsReferencePrimaryToken), TOKEN.SessionId +0x78
// (SeQuerySessionIdToken), hence UserAndGroupCount +0x7C and UserAndGroups +0x98 as on the other 64-bit builds.
STATIC
VOID
LogToken (
  UINTN   Cpu,
  UINT64  Process
  )
{
  UINT64  Token = G64 (Process + 0x308) & ~0xFULL;
  UINT64  Count = G32 (Token + 0x7C);
  UINT64  List  = G64 (Token + 0x98);
  UINTN   N;
  UINTN   At;

  Log (Cpu, "token %x: session %d, %d groups at %x", Token, (UINT64)G32 (Token + 0x78), Count, List);
  for (N = 0; (N < Count) && (N < 48); N++) {
    if (!LogSid (Cpu, "grp", G64 (List + 16 * N), G64 (List + 16 * N + 8))) {
      Log (Cpu, "  grp? %x: %x %x", G64 (List + 16 * N), G64 (G64 (List + 16 * N)), G64 (G64 (List + 16 * N) + 8));
    }
  }

  for (At = 0xA0; At < 0x480; At += 8) {
    UINT64  P = G64 (Token + At);

    if ((P >> 48) != 0xFFFF) {
      continue;
    }

    if (At == 0xA8) {                                         // PrimaryGroup: one of the groups above
      continue;
    }

    if (LogSid (Cpu, "sid", P, At)) {                          // a SID itself (attr = the field's offset)
      continue;
    }

    if ((G64 (P) >> 48) == 0xFFFF) {                          // an array of SID_AND_ATTRIBUTES?
      for (N = 0; N < 128; N++) {
        if (((G64 (P + 16 * N) >> 48) != 0xFFFF) || !LogSid (Cpu, "cap", G64 (P + 16 * N), At)) {
          break;
        }
      }
    }
  }
}

// a traced process raises an unhandled exception or ends itself: where from (frame-pointer chain of its stack)
STATIC
VOID
LogUserStack (
  UINTN        Cpu,
  EL2_FRAME    *F,
  UINT64       Num
  )
{
  STATIC UINT32   mLogged;
  STATIC BOOLEAN  mModules[4];
  UINT64          Dtb = READ_SYSREG (ttbr0_el1) & 0x0000FFFFFFFFF000ULL;
  UINT64          Fp;
  UINT64          V[4];
  UINTN           T;
  UINTN           N;

  for (T = 0; T < 4; T++) {
    if ((mTraceDtb[T] != 0) && (mTraceDtb[T] == Dtb)) {
      break;
    }
  }

  if ((T == 4) || (mLogged >= 16)) {
    return;
  }

  mLogged++;
  Log (Cpu, "usvc %x: pc %x x0 %x x1 %x x2 %x fp %x lr %x", Num, READ_SYSREG (elr_el1), F->X[0], F->X[1], F->X[2],
       F->X[29], F->X[30]);
  Log (Cpu, "  x19.. %x %x %x %x %x", F->X[19], F->X[20], F->X[21], F->X[22], F->X[23]);
  Log (Cpu, "  x24.. %x %x %x %x %x", F->X[24], F->X[25], F->X[26], F->X[27], F->X[28]);
  if (mLogged == 1) {
    LogToken (Cpu, mTraceEp[T]);
  }

  if ((Num == mNt->ScRaise)) {               // NtRaiseException (record, context, first chance)
    for (N = 0; N < 4; N++) {
      V[N] = 0;
    }

    SpaceRead64 (Dtb, F->X[0], &V[0]);
    SpaceRead64 (Dtb, F->X[0] + 0x10, &V[1]);
    SpaceRead64 (Dtb, F->X[0] + 0x20, &V[2]);
    SpaceRead64 (Dtb, F->X[0] + 0x28, &V[3]);
    Log (Cpu, "  record: code/flags %x address %x params %x %x", V[0], V[1], V[2], V[3]);
    if ((V[3] >> 48) == 0) {                                  // Information[1] as a pointer (UIX's 0xE0554958 passes
      UINT64  P[4];                                           // its error block there): its first 32 bytes
      UINTN   K;

      for (K = 0; K < 4; K++) {
        P[K] = 0;
        SpaceRead64 (Dtb, V[3] + K * 8, &P[K]);
      }

      Log (Cpu, "  param block: %x %x %x %x", P[0], P[1], P[2], P[3]);
    }
    V[0] = V[1] = V[2] = 0;
    SpaceRead64 (Dtb, F->X[1] + 0x108, &V[0]);
    SpaceRead64 (Dtb, F->X[1] + 0xF8, &V[1]);
    SpaceRead64 (Dtb, F->X[1] + 0xF0, &V[2]);
    Log (Cpu, "  context: pc %x lr %x fp %x", V[0], V[1], V[2]);
    Fp = V[2];
    if (mLogged <= 1) {                                       // the text (UTF-16) on the stack above the raise: the
      CHAR8   Text[150];                                      // message of the code that reports the error
      UINTN   Len   = 0;
      UINTN   Found = 0;
      UINT64  At;
      UINT64  Q = 0;

      for (At = Fp & ~7ULL; (At < (Fp & ~7ULL) + 0x2C00) && (Found < 24); At += 2) {
        UINT16  C;

        if (((At & 7) == 0) && !SpaceRead64 (Dtb, At, &Q)) {
          break;
        }

        C = (UINT16)(Q >> ((At & 7) * 8));
        if ((C >= 0x20) && (C < 0x7F) && (Len < sizeof (Text) - 1)) {
          Text[Len++] = (CHAR8)C;
        } else {
          if (Len >= 8) {
            Text[Len] = 0;
            Found++;
            Log (Cpu, "  wstr %s", Text);
          }

          Len = 0;
        }
      }
    }

    for (N = 0; (N < 24) && (Fp != 0) && ((Fp & 7) == 0); N++) {
      V[0] = V[1] = 0;
      if (!SpaceRead64 (Dtb, Fp, &V[0]) || !SpaceRead64 (Dtb, Fp + 8, &V[1])) {
        break;
      }

      Log (Cpu, "  cframe %x", V[1]);
      Fp = V[0];
    }
  }

  Fp = F->X[29];
  for (N = 0; (N < 28) && (Fp != 0) && ((Fp & 7) == 0); N++) {
    V[0] = V[1] = 0;
    if (!SpaceRead64 (Dtb, Fp, &V[0]) || !SpaceRead64 (Dtb, Fp + 8, &V[1])) {
      break;
    }

    Log (Cpu, "  uframe %x", V[1]);
    if ((N < 12) && (mLogged <= 1)) {                         // the locals above each frame record (first report only)
      UINT64  W[6];
      UINTN   R;
      UINTN   C;

      for (R = 0; R < 3; R++) {
        for (C = 0; C < 6; C++) {
          W[C] = 0;
          SpaceRead64 (Dtb, Fp + 0x10 + (R * 6 + C) * 8, &W[C]);
        }

        Log (Cpu, "   ustk %x: %x %x %x %x %x %x", Fp + 0x10 + R * 48, W[0], W[1], W[2], W[3], W[4], W[5]);
      }
    }

    Fp = V[0];
  }

  if (!mModules[T]) {
    mModules[T] = TRUE;
    LogModuleBases (Cpu, mTraceEp[T], Dtb);
  }
}

// any process (bring-up of the post-OOBE crash loop): an EL0 abort at a NULL-ish or kernel address, an EL0 BRK
// (__fastfail is brk #0xf003), NtRaiseException, or NtTerminateProcess with an error status. Logged when the kernel
// reads ESR_EL1 for it, so the user registers are still live. The faulting process's module bases follow at the
// next process scan (LogProcesses), to place pc / lr / frames offline.
#define UFAULT_BUDGET  32
#define UFAULT_PROCS   6
STATIC UINT32   mUfaults;
STATIC UINT64   mUfaultDtb[UFAULT_PROCS];
STATIC BOOLEAN  mUfaultMods[UFAULT_PROCS];

STATIC
VOID
LogUserFault (
  UINTN        Cpu,
  EL2_FRAME    *F,
  UINT64       Esr
  )
{
  UINT64  Dtb = READ_SYSREG (ttbr0_el1) & 0x0000FFFFFFFFF000ULL;
  UINT64  Ec  = (Esr >> 26) & 0x3F;
  UINT64  Far = READ_SYSREG (far_el1);
  UINT64  Fp  = F->X[29];
  UINT64  V[4];
  UINTN   N;

  if (Ec == 0x15) {                                           // svc: only NtRaiseException / error exits
    if (!(((Esr & 0xFFFF) == mNt->ScRaise) || (((Esr & 0xFFFF) == 0x2C) && ((F->X[1] >> 31) & 1)))) {
      return;
    }
  } else if ((Ec == 0x20) || (Ec == 0x24)) {                  // aborts: NULL page or a kernel address only (demand
    if ((Far >= 0x10000) && ((Far >> 47) == 0)) {             // paging and copy-on-write look like the rest)
      return;
    }
  } else if (Ec != 0x3C) {                                    // brk
    return;
  }

  if (mUfaults >= UFAULT_BUDGET) {
    return;
  }

  mUfaults++;
  for (N = 0; N < UFAULT_PROCS; N++) {
    if ((mUfaultDtb[N] == Dtb) || (mUfaultDtb[N] == 0)) {
      mUfaultDtb[N] = Dtb;
      break;
    }
  }

  Log (Cpu, "ufault dtb %x esr %x far %x pc %x lr %x fp %x", Dtb, Esr, Far, READ_SYSREG (elr_el1), F->X[30], Fp);
  Log (Cpu, "  x0.. %x %x %x %x %x %x", F->X[0], F->X[1], F->X[2], F->X[3], F->X[4], F->X[5]);
  Log (Cpu, "  x19.. %x %x %x %x %x %x", F->X[19], F->X[20], F->X[21], F->X[22], F->X[23], F->X[24]);
  if ((Ec == 0x15) && ((Esr & 0xFFFF) == mNt->ScRaise)) {     // NtRaiseException (record, context, first chance)
    V[0] = V[1] = V[2] = V[3] = 0;
    SpaceRead64 (Dtb, F->X[0], &V[0]);
    SpaceRead64 (Dtb, F->X[0] + 0x10, &V[1]);
    SpaceRead64 (Dtb, F->X[0] + 0x20, &V[2]);
    SpaceRead64 (Dtb, F->X[0] + 0x28, &V[3]);
    Log (Cpu, "  record: code/flags %x address %x params %x %x", V[0], V[1], V[2], V[3]);
    V[0] = V[1] = V[2] = 0;
    SpaceRead64 (Dtb, F->X[1] + 0x108, &V[0]);
    SpaceRead64 (Dtb, F->X[1] + 0xF8, &V[1]);
    SpaceRead64 (Dtb, F->X[1] + 0xF0, &V[2]);
    Log (Cpu, "  context: pc %x lr %x fp %x", V[0], V[1], V[2]);
    if (V[2] != 0) {
      Fp = V[2];
    }
  }

  for (N = 0; (N < 20) && (Fp != 0) && ((Fp & 7) == 0); N++) {
    V[0] = V[1] = 0;
    if (!SpaceRead64 (Dtb, Fp, &V[0]) || !SpaceRead64 (Dtb, Fp + 8, &V[1])) {
      break;
    }

    Log (Cpu, "  uframe %x", V[1]);
    if (V[0] <= Fp) {
      break;
    }

    Fp = V[0];
  }
}

// services.exe keeps one SERVICE_RECORD per service (list links, then a pointer to the service name, later the
// SERVICE_STATUS and the start error). No symbols for it, so: find the UTF-16 name in the process, then every pointer
// to that string, and dump the words around each pointer; the record is recognised offline. Read-only.
#define SVC_NAMES  5
#define SVC_STRS   12
#define SVC_PTRS   4

STATIC CONST CHAR8  mSvcName[SVC_NAMES][20] = { "execmanservice", "StorageSvc", "LaunchAppSvc", "AccountProvSvc",
                                                "staterepository" };   // no pointers: no relocations
STATIC UINT64       mSvcStr[SVC_NAMES][SVC_STRS];
STATIC UINTN        mSvcStrCount[SVC_NAMES];
STATIC UINTN        mSvcPtrCount[SVC_NAMES];
STATIC UINT64       mSvcDtb;
STATIC UINT64       mWatchRec;                                // SERVICE_RECORD (services.exe VA) of mSvcName[0]
STATIC UINT64       mWatchDtb;
STATIC UINT64       mServicesDtb;                             // services.exe, for the dump at Windows' own restart
STATIC UINTN        mSvcPages;
STATIC BOOLEAN      mSvcAll;                                  // list every service record (one line each), not the named ones

STATIC
VOID
SvcPage (
  UINTN   Cpu,
  UINT64  Va,
  UINT64  Pa,
  UINTN   Pass
  )
{
  volatile UINT16  *W = (volatile UINT16 *)(UINTN)Pa;
  volatile UINT64  *Q = (volatile UINT64 *)(UINTN)Pa;
  UINTN            N;
  UINTN            I;
  UINTN            K;

  if (Pass == 0) {
    mSvcPages++;
    for (N = 0; N < SVC_NAMES; N++) {
      CONST CHAR8  *S  = mSvcName[N];
      UINTN        Len;

      for (Len = 0; S[Len] != 0; Len++) {
      }

      for (I = 0; I + Len + 1 <= 2048; I++) {
        if (W[I] != (UINT16)S[0]) {
          continue;
        }

        for (K = 1; (K < Len) && (W[I + K] == (UINT16)S[K]); K++) {
        }

        if ((K == Len) && (W[I + Len] == 0) && (mSvcStrCount[N] < SVC_STRS)) {
          mSvcStr[N][mSvcStrCount[N]++] = Va + I * 2;
        }
      }
    }

    return;
  }

  if (mSvcAll) {                                              // every "sErv" record: name, state, exit codes, start type
    for (I = 0; I < 512; I += 2) {
      UINT64  At = Va + I * 8;
      UINT64  D[4];
      UINT64  C;
      CHAR8   Name[40];

      if ((UINT32)Q[I] != 0x76724573) {
        continue;
      }

      D[0] = D[1] = D[2] = D[3] = 0;
      if (!SpaceRead64 (mSvcDtb, At + 0x10, &D[0]) || (D[0] == 0) || ((D[0] >> 47) != 0)) {
        continue;
      }

      for (K = 0; K < sizeof (Name) - 1; K++) {
        C = 0;
        if (((K & 3) == 0) && !SpaceRead64 (mSvcDtb, D[0] + K * 2, &D[3])) {
          break;
        }

        C = (D[3] >> ((K & 3) * 16)) & 0xFFFF;
        if ((C < 0x20) || (C > 0x7E)) {
          break;
        }

        Name[K] = (CHAR8)C;
      }

      Name[K] = 0;
      if ((K < 2) || (C != 0)) {
        continue;
      }

      SpaceRead64 (mSvcDtb, At + 0x48, &D[0]);                // type, state
      SpaceRead64 (mSvcDtb, At + 0x50, &D[1]);                // controls accepted, Win32 exit code
      SpaceRead64 (mSvcDtb, At + 0x58, &D[2]);                // specific exit code, checkpoint
      SpaceRead64 (mSvcDtb, At + 0x60, &D[3]);                // wait hint, start type
      Log (Cpu, "sr %s: state %d exit %x specific %x start %d type %x", Name, D[0] >> 32, D[1] >> 32, D[2] & 0xFFFFFFFF,
           (D[3] >> 32) & 0xFF, D[0] & 0xFFFFFFFF);
    }

    return;
  }

  for (I = 0; I < 512; I++) {
    UINT64  V = Q[I];

    if ((V == 0) || ((V >> 47) != 0)) {
      continue;
    }

    for (N = 0; N < SVC_NAMES; N++) {
      for (K = 0; K < mSvcStrCount[N]; K++) {
        if ((V == mSvcStr[N][K]) && (mSvcPtrCount[N] < SVC_PTRS)) {
          UINT64  At = Va + I * 8;
          UINT64  D[4];
          UINTN   L;
          UINTN   J;

          D[0] = 0;
          SpaceRead64 (mSvcDtb, At - 0x10, &D[0]);
          if ((UINT32)D[0] != 0x76724573) {                    // "sErv": only the service record itself
            continue;
          }

          mSvcPtrCount[N]++;
          if (N == 0) {
            mWatchRec = At - 0x10;                             // the first name's record is watched from now on
            mWatchDtb = mSvcDtb;
          }

          Log (Cpu, "    svcrec %s: pointer at %x to name at %x", mSvcName[N], At, V);
          for (L = 0; L < 8; L++) {
            for (J = 0; J < 4; J++) {
              D[J] = 0;
              SpaceRead64 (mSvcDtb, At - 0x10 + (L * 4 + J) * 8, &D[J]);
            }

            Log (Cpu, "      +%x: %x %x %x %x", (UINT64)(L * 32), D[0], D[1], D[2], D[3]);
          }
        }
      }
    }
  }
}

STATIC
VOID
LogServiceRecords (
  UINTN   Cpu,
  UINT64  Dtb
  )
{
  UINTN  Pass;
  UINTN  N;

  mSvcDtb   = Dtb;
  mSvcPages = 0;
  for (N = 0; N < SVC_NAMES; N++) {
    mSvcStrCount[N] = 0;
    mSvcPtrCount[N] = 0;
  }

  for (Pass = 0; Pass < 2; Pass++) {
    UINT64  T0 = Dtb & 0x0000FFFFFFFFF000ULL;
    UINTN   I0;
    UINTN   I1;
    UINTN   I2;
    UINTN   I3;

    if (!DramPa (T0)) {
      return;
    }

    for (I0 = 0; I0 < 256; I0++) {                              // the user half
      UINT64  D0 = ((volatile UINT64 *)(UINTN)T0)[I0];
      UINT64  T1 = D0 & 0x0000FFFFFFFFF000ULL;

      if (((D0 & 3) != 3) || !DramPa (T1)) {
        continue;
      }

      for (I1 = 0; I1 < 512; I1++) {
        UINT64  D1 = ((volatile UINT64 *)(UINTN)T1)[I1];
        UINT64  T2 = D1 & 0x0000FFFFFFFFF000ULL;

        if (((D1 & 3) != 3) || !DramPa (T2)) {
          continue;
        }

        for (I2 = 0; I2 < 512; I2++) {
          UINT64  D2 = ((volatile UINT64 *)(UINTN)T2)[I2];
          UINT64  T3 = D2 & 0x0000FFFFFFFFF000ULL;

          if (((D2 & 3) != 3) || !DramPa (T3)) {                  // 2 MiB blocks are not scanned
            continue;
          }

          for (I3 = 0; I3 < 512; I3++) {
            UINT64  D3 = ((volatile UINT64 *)(UINTN)T3)[I3];
            UINT64  Pa = D3 & 0x0000FFFFFFFFF000ULL;

            if (((D3 & 3) == 3) && DramPa (Pa)) {
              SvcPage (Cpu, ((UINT64)I0 << 39) | ((UINT64)I1 << 30) | ((UINT64)I2 << 21) | ((UINT64)I3 << 12), Pa, Pass);
            }
          }
        }
      }
    }
  }

  Log (Cpu, "    svcrec: %d pages scanned; names found %d %d %d, pointers %d %d %d", (UINT64)(mSvcPages), (UINT64)mSvcStrCount[0],
       (UINT64)mSvcStrCount[1], (UINT64)mSvcStrCount[2], (UINT64)mSvcPtrCount[0], (UINT64)mSvcPtrCount[1], (UINT64)mSvcPtrCount[2]);
}

STATIC
VOID
LogProcesses (
  UINTN        Cpu,
  CONST CHAR8  *Why
  )
{
  CHAR8   Name[16];
  UINT64  Sys = 0;
  UINT64  Flink;
  UINT64  Blink;
  UINT64  Entry;
  UINT64  Pid;
  UINT64  Parent;
  UINT64  Dtb;
  UINT32  Links = 0;
  UINT32  Off;
  UINT32  Count;
  BOOLEAN Periodic = (Why[0] == 'O');                         // OS+NNN snapshots: only processes not seen before
  STATIC BOOLEAN  mListShown;
  STATIC UINT64   mSeen[160];
  STATIC UINTN    mSeenCount;
  STATIC UINT64   mSeenPid[160];                              // for the "gone" lines: pid and name of each dtb seen
  STATIC CHAR8    mSeenName[160][16];
  STATIC BOOLEAN  mGone[160];
  STATIC UINTN    mHostDumps;
  STATIC UINTN    mPeriodicCalls;
  BOOLEAN         HostGone = FALSE;
  BOOLEAN         Present[160];
  UINTN           G;

  for (G = 0; G < 160; G++) {
    Present[G] = FALSE;
  }

  if ((mNtBase == 0) || !GuestRead64 (mNtBase + NT_SYSPROC_RVA, &Sys) || !EpName (Sys, Name)) {
    Log (Cpu, "processes (%s): no System process found", Why);
    return;
  }

  // nt 14901 ARM64: PsGetProcessId reads EPROCESS+0x6B0 (pid 4 confirmed in boot 55), but +0x6B8 holds 0 there; so
  // every LIST_ENTRY in System's EPROCESS (+0..+0x800) whose neighbour points back and is a named EPROCESS or the
  // list head inside ntoskrnl is logged, and the first one is walked
  {
    UINT64  W[8];
    UINT32  K;

    for (K = 0; K < 8; K++) {
      W[K] = 0;
      GuestRead64 (Sys + 0x6A0 + K * 8, &W[K]);
    }

    if (!mListShown) {
      Log (Cpu, "processes (%s): System %x +6a0: %x %x %x %x %x %x %x %x", Why, Sys, W[0], W[1], W[2], W[3], W[4], W[5],
           W[6], W[7]);
    }
  }

  for (Off = 0x8; Off < 0x800; Off += 8) {
    BOOLEAN  Head;

    if (!GuestRead64 (Sys + Off, &Flink) || (Flink < 0xFFFF800000000000ULL) || (Flink == Sys + Off) ||
        !GuestRead64 (Flink + 8, &Blink) || (Blink != Sys + Off)) {
      continue;
    }

    Head = (Flink >= mNtBase) && (Flink < mNtBase + 0x810000);
    if (!Head && !EpName (Flink - Off, Name)) {
      continue;
    }

    Pid = 0;
    GuestRead64 (Sys + Off - 8, &Pid);
    if (!mListShown) {
      Log (Cpu, "processes (%s): candidate links +%x -> %x (%s), word before %x", Why, (UINT64)Off, Flink,
           Head ? "list head in nt" : Name, Pid);
    }
    if (Links == 0) {
      Links = Off;
    }
  }

  if (Links == 0) {
    Log (Cpu, "processes (%s): no process list candidate in System (%x)", Why, Sys);
    return;
  }

  mListShown = TRUE;
  Log (Cpu, "processes (%s): EPROCESS links at +%x", Why, (UINT64)Links);
  for (Count = 0, Entry = Sys + Links; Count < 80; Count++) {
    Pid    = 0;
    Parent = 0;
    GuestRead64 (Entry - Links + mNt->Pid, &Pid);                // PsGetProcessId
    GuestRead64 (Entry - Links + 0x390, &Parent);
    if (!EpName (Entry - Links, Name)) {
      Name[0] = '?';
      Name[1] = 0;
    }

    Dtb = 0;
    GuestRead64 (Entry - Links + 0x28, &Dtb);                  // KPROCESS.DirectoryTableBase (x64 layout)
    {
      UINTN    K;
      BOOLEAN  Seen = FALSE;

      for (K = 0; K < mSeenCount; K++) {
        if ((mSeen[K] == Dtb) && (mSeenPid[K] == Pid)) {        // a recycled dtb with a new pid is a new process
          Seen       = TRUE;
          Present[K] = TRUE;
        }
      }

      if (!Seen && (mSeenCount < 160)) {
        mSeenPid[mSeenCount] = Pid;
        CopyMem (mSeenName[mSeenCount], Name, 16);
        mSeenName[mSeenCount][15] = 0;
        Present[mSeenCount] = TRUE;
        mSeen[mSeenCount++] = Dtb;
        if ((Name[0] == 's') && (Name[1] == 'e') && (Name[2] == 'r') && (Name[3] == 'v')) {
          mServicesDtb = Dtb;
        }
      }

      {
        UINTN  U;

        for (U = 0; U < UFAULT_PROCS; U++) {
          if ((mUfaultDtb[U] != 0) && (mUfaultDtb[U] == (Dtb & 0x0000FFFFFFFFF000ULL)) && !mUfaultMods[U]) {
            mUfaultMods[U] = TRUE;
            Log (Cpu, "  ufault modules of pid %d %s, dtb %x", Pid, Name, Dtb);
            LogModuleBases (Cpu, Entry - Links, Dtb);
          }
        }
      }

      if (Periodic && Seen) {
        goto NextProcess;
      }
    }

    Log (Cpu, "  pid %d (parent %d) %s, dtb %x", Pid, Parent, Name, Dtb);
    if (((Name[0] == 's') && (Name[1] == 'i') && (Name[2] == 'h')) ||                 // sihost.exe, dwm.exe: trace
        ((Name[0] == 'd') && (Name[1] == 'w') && (Name[2] == 'm')) ||
        ((Name[0] == 'o') && (Name[1] == 'o') && (Name[2] == 'b')) ||                 // their file opens from now on
        ((Name[0] == 'a') && (Name[1] == '3') && (Name[2] == '2'))) {                 // a32*: the ARM32 tests
      UINTN    T;
      BOOLEAN  A32 = (Name[0] == 'a') && (Name[1] == '3') && (Name[2] == '2');

      if (A32) {                                              // slot 3 belongs to the newest a32* process: the oobe
        mTraceDtb[3] = 0;                                     // restarts used to fill all four before it started
      }

      for (T = A32 ? 3 : 0; T < (A32 ? 4u : 3u); T++) {
        if ((mTraceDtb[T] == 0) || (mTraceDtb[T] == (Dtb & 0x0000FFFFFFFFF000ULL))) {
          mTraceDtb[T] = Dtb & 0x0000FFFFFFFFF000ULL;
          mTraceEp[T]  = Entry - Links;
          if (Name[0] == '#') {
            mScDtb = Dtb & 0x0000FFFFFFFFF000ULL;
          }

          if ((Name[0] == 'o') && (Name[1] == 'o') && (Name[2] == 'b') && !mOobeSc) {
            mOobeSc = TRUE;                                   // the first oobe.exe: its named system calls up to the
            mScDtb  = Dtb & 0x0000FFFFFFFFF000ULL;            // E_ACCESSDENIED in SetOOBELanguageAndCountry (r16-r19)
            mCalls  = 0;
          }

          break;
        }
      }
    }

    if (Pid > 4) {
      LogCommandLine (Cpu, Entry - Links, Dtb);
      if ((Why[0] == 'p') && (Name[0] == 's') && ((Name[1] == 'v') || (Name[1] == 'e'))) {   // planned reset: svchost, services
        LogModules (Cpu, Entry - Links, Dtb);
        if (Name[1] == 'e') {                                 // services.exe
          LogServiceRecords (Cpu, Dtb);
        }
      }
    }
NextProcess:
    if (!GuestRead64 (Entry, &Entry) || (Entry == Sys + Links) || (Entry < 0xFFFF800000000000ULL)) {
      break;
    }

    if ((Entry >= mNtBase) && (Entry < mNtBase + 0x810000)) {   // the list head (in ntoskrnl), not an EPROCESS
      if (!GuestRead64 (Entry, &Entry) || (Entry == Sys + Links)) {
        break;
      }
    }
  }

  // processes seen before that are no longer in the list: exited (a service host that dies and restarts shows here)
  if (Count < 80) {                                             // only after a complete walk
    for (G = 0; G < mSeenCount; G++) {
      if (!Present[G] && !mGone[G]) {
        mGone[G] = TRUE;
        Log (Cpu, "  gone (%s): pid %d %s, dtb %x", Why, mSeenPid[G], mSeenName[G], mSeen[G]);
        if ((mSeenName[G][0] == 's') && (mSeenName[G][1] == 'v')) {
          HostGone = TRUE;
        }
      }
    }

    // a service host exited: the service records say which service stopped and with what exit code
    if (Periodic) {
      mPeriodicCalls++;
      if ((mPeriodicCalls == 11) || (mPeriodicCalls == 20)) {     // and twice on the clock: a service can fail in a host that lives
        HostGone = TRUE;
      }
    }

    if (HostGone && (mHostDumps < 4)) {
      for (G = 0; G < mSeenCount; G++) {
        if (!mGone[G] && (mSeenName[G][0] == 's') && (mSeenName[G][1] == 'e') && (mSeenName[G][2] == 'r')) {
          mHostDumps++;
          mServicesDtb = mSeen[G];
          LogServiceRecords (Cpu, mSeen[G]);
          break;
        }
      }
    }
  }
}

STATIC
VOID
LogAddr (
  UINTN        Cpu,
  CONST CHAR8  *Label,
  UINT64       Va
  )
{
  GUEST_MODULE  M;

  if ((Va >= 0xFFFF000000000000ULL) && ModuleOf (Cpu, Va, &M)) {
    Log (Cpu, "  %s %x = %x+%x (ts %x)", Label, Va, M.Base, Va - M.Base, (UINT64)M.TimeStamp);
  } else {
    Log (Cpu, "  %s %x", Label, Va);
  }
}

//
// A guest UNICODE_STRING as ASCII (non-ASCII characters as '?')
//
STATIC
VOID
GuestUnicode (
  UINT64  Va,
  CHAR8   *Out,
  UINTN   Room
  )
{
  UINT32  Head;
  UINT64  Buffer;
  UINT64  Pa;
  UINT16  Ch;
  UINTN   Index;
  UINTN   Len = 0;

  if (GuestRead32 (Va, &Head) && GuestRead64 (Va + 8, &Buffer)) {
    for (Index = 0; (Index < (Head & 0xFFFF) / 2) && (Len + 1 < Room); Index++) {
      if (((Buffer & 1) != 0) || !GuestPa (Buffer + Index * 2, &Pa)) {
        break;
      }

      Ch         = *(volatile UINT16 *)(UINTN)Pa;
      Out[Len++] = ((Ch >= 0x20) && (Ch < 0x7F)) ? (CHAR8)Ch : '?';
    }
  }

  Out[Len] = '\0';
}

// The kernel's PnP device tree (bring-up): IopRootDeviceNode is not exported, so ntoskrnl's image is scanned for a
// pointer to a node whose InstancePath (+0x28) is "HTREE\ROOT\0". DEVICE_NODE: Sibling +0, Child +8, Parent +0x10,
// PDO +0x20, InstancePath +0x28, ServiceName +0x38. Each node is logged with the first run of PNP_DEVNODE_STATE values
// (0x301..0x31A: State, PreviousState, StateHistory); the ACPI-enumerated nodes also get a raw dump to read the
// problem code and status from. (InstancePath's offset is taken from the root match: +0x28..+0x38.)
STATIC UINT64  mDnInst = 0x28;

STATIC
VOID
LogDevnode (
  UINTN   Cpu,
  UINT64  Node,
  UINTN   Depth
  )
{
  CHAR8   Path[96];
  CHAR8   Svc[40];
  UINT32  W;
  UINT32  S[4];
  UINT64  Q[4];
  UINT64  Off;
  UINT64  StateOff = 0;
  UINTN   Index;

  GuestUnicode (Node + mDnInst, Path, sizeof (Path));
  GuestUnicode (Node + mDnInst + 0x10, Svc, sizeof (Svc));
  for (Off = 0x40; Off < 0x400; Off += 4) {
    if (GuestRead32 (Node + Off, &W) && (W >= 0x301) && (W <= 0x31A)) {
      StateOff = Off;
      break;
    }
  }
  for (Index = 0; Index < 4; Index++) {
    S[Index] = 0;
    if (StateOff != 0) {
      GuestRead32 (Node + StateOff + Index * 4, &S[Index]);
    }
  }
  Log (Cpu, "  devnode %d %s [%s] at %x: state +%x %x %x %x %x", (UINT64)Depth, Path, Svc, Node, StateOff,
       (UINT64)S[0], (UINT64)S[1], (UINT64)S[2], (UINT64)S[3]);
  if (((Path[0] == 'A') && (Path[1] == 'C') && (Path[2] == 'P') && (Path[3] == 'I') && (Path[4] == '\\')) ||
      ((Path[0] == 'D') && (Path[1] == 'I') && (Path[2] == 'S') && (Path[3] == 'P') && (Path[7] == '\\'))) {
    for (Off = 0; Off < 0x400; Off += 32) {
      for (Index = 0; Index < 4; Index++) {
        Q[Index] = 0;
        GuestRead64 (Node + Off + Index * 8, &Q[Index]);
      }
      Log (Cpu, "    +%x: %x %x %x %x", Off, Q[0], Q[1], Q[2], Q[3]);
    }
  }
}

STATIC
VOID
LogDevnodes (
  UINTN  Cpu
  )
{
  UINT64  Off;
  UINT64  V;
  UINT64  Root = 0;
  UINT64  Node;
  UINT64  Next;
  UINT32  Head;
  UINT64  Inst;
  CHAR8   Path[16];
  UINTN   Count = 0;
  UINTN   Depth = 0;

  if (mNtBase == 0) {
    return;
  }
  for (Off = 0; (Off < 0x810000) && (Root == 0); Off += 8) {
    if (!GuestRead64 (mNtBase + Off, &V)) {
      Off = (Off | 0xFFF) - 7;                              // unmapped (discarded INIT etc.): next page
      continue;
    }
    if (((V >> 48) != 0xFFFF) || ((V & 7) != 0)) {
      continue;
    }
    for (Inst = 0x28; (Inst <= 0x38) && (Root == 0); Inst += 8) {   // "HTREE\ROOT\0": 12 characters, 24 bytes
      if (!GuestRead32 (V + Inst, &Head) || ((Head & 0xFFFF) != 24)) {
        continue;
      }
      GuestUnicode (V + Inst, Path, sizeof (Path));
      if ((Path[0] == 'H') && (Path[1] == 'T') && (Path[2] == 'R') && (Path[5] == '\\') && (Path[6] == 'R') &&
          (Path[10] == '\\') && (Path[11] == '0')) {
        Root   = V;
        mDnInst = Inst;
        Log (Cpu, "devnodes: root %x (pointer at nt+%x), InstancePath at +%x", Root, Off, Inst);
      }
    }
  }
  if (Root == 0) {
    Log (Cpu, "devnodes: root not found");
    return;
  }
  Node = Root;
  while ((Node != 0) && (Count++ < 300)) {
    LogDevnode (Cpu, Node, Depth);
    if (GuestRead64 (Node + 8, &Next) && (Next != 0)) {    // child first
      Node = Next;
      Depth++;
      continue;
    }
    while ((Node != 0) && (Node != Root)) {                 // else the next sibling, climbing up as needed
      if (GuestRead64 (Node, &Next) && (Next != 0)) {
        Node = Next;
        break;
      }
      if (!GuestRead64 (Node + 0x10, &Node)) {
        Node = 0;
      }
      Depth--;
    }
    if (Node == Root) {
      break;
    }
  }
}

STATIC
VOID
CheckBugCheck (
  UINTN  Cpu
  )
{
  volatile UINT64  *Data = (volatile UINT64 *)(UINTN)mBugCheckPa;
  CHAR8            Name[100];
  UINT64           Head;
  UINT64           Entry;
  UINT64           Base;
  UINT32           Size;
  UINTN            Count;

  if ((Data == NULL) || (mBugCheckLogged != 0) || (Data[0] == 0)) {
    return;
  }

  mBugCheckLogged = 1;
  mBugCheckTime   = READ_SYSREG (cntpct_el0);
  for (Count = 0; Count < NCPU; Count++) {
    UfsFlushRepeat (Count);
  }

  Log (Cpu, "ufs accesses: %d in all", mUfsTotal);
  Log (Cpu, "BUGCHECK %x (%x, %x, %x, %x)", Data[0], Data[1], Data[2], Data[3], Data[4]);
  if (Data[0] == 0xEF) {                                        // CRITICAL_PROCESS_DIED: parameter 1 is the EPROCESS
    CHAR8   Died[16];
    UINT64  DiedPid = 0;

    GuestRead64 (Data[1] + mNt->Pid, &DiedPid);
    if (EpName (Data[1], Died)) {
      Log (Cpu, "  critical process that died: pid %d %s, exit status %x", DiedPid, Died,
           (UINT64)G32 (Data[1] + 0x5C4));                      // PsGetProcessExitStatus: EPROCESS+0x5C4
    }
  }
  Log (Cpu, "image validation reasons: nt+29b4e8 %x nt+29b4c0 %x", G32 (mNtBase + 0x29B4E8), G32 (mNtBase + 0x29B4C0));
  {                                                           // parameters 2 and 3 as wide strings (0x5A: names)
    UINTN   P;

    for (P = 2; P <= 3; P++) {
      UINT64  Buf = Data[P];
      CHAR8   Name[100];
      UINTN   I;

      for (I = 0; I < sizeof (Name) - 1; I++) {
        UINT32  C = G32 (Buf + I * 2) & 0xFFFF;

        if (C == 0) {
          break;
        }

        Name[I] = ((C >= 0x20) && (C < 0x7F)) ? (CHAR8)C : '?';
      }

      Name[I] = 0;
      Log (Cpu, "  parameter %d as a wide string: %s", (UINT64)P, Name);
    }
  }
  if ((UINT32)Data[0] == 0x2B) {                            // PANIC_STACK_SWITCH: P1 the trap frame, raw (r17)
    UINTN  W;

    for (W = 0; W < 0x200 / 8; W += 4) {
      UINT64  Q[4];
      UINTN   K;

      for (K = 0; K < 4; K++) {
        Q[K] = 0;
        GuestRead64 (Data[1] + (W + K) * 8, &Q[K]);
      }

      Log (Cpu, "  trap +%x: %x %x %x %x", (UINT64)W * 8, Q[0], Q[1], Q[2], Q[3]);
    }
  }
  LogDisplay (Cpu, "bugcheck");
  if (((UINT32)Data[0] == 0xB4) || ((UINT32)Data[0] == 0x7B)) {            // video init or boot device: who is in the PnP tree, in what state
    LogDevnodes (Cpu);
  }
  if ((UINT32)Data[0] == 0x7B) {                            // INACCESSIBLE_BOOT_DEVICE: P1 is the boot device's name
    GuestUnicode (Data[1], Name, sizeof (Name));
    Log (Cpu, "  boot device: \"%s\"", Name);
  }

  // an exception bugcheck (0x7E/0x8E: P3 the EXCEPTION_RECORD, P4 the CONTEXT; 0x1E: P1 code, P2 address; 0x3B: P4
  // the CONTEXT): the record, the ARM64 CONTEXT's registers, where the faulting store/load went, and the frame chain
  if (((UINT32)Data[0] == 0x7E) || ((UINT32)Data[0] == 0x8E) || ((UINT32)Data[0] == 0x3B)) {
    UINT64  Ctx = Data[4];
    UINT64  R[34];
    UINT64  V;
    UINT64  Pa;
    UINT32  Reg;
    UINT32  Frame;

    if ((UINT32)Data[0] != 0x3B) {
      UINT32  Code = 0;
      UINT32  Params = 0;
      UINT64  Info[3] = { 0, 0, 0 };

      GuestRead32 (Data[3], &Code);
      GuestRead64 (Data[3] + 0x10, &V);
      GuestRead32 (Data[3] + 0x18, &Params);
      GuestRead64 (Data[3] + 0x20, &Info[0]);
      GuestRead64 (Data[3] + 0x28, &Info[1]);
      GuestRead64 (Data[3] + 0x30, &Info[2]);
      Log (Cpu, "  exception %x at %x, %d params: %x %x %x", (UINT64)Code, V, (UINT64)Params, Info[0], Info[1], Info[2]);
    }

    for (Reg = 0; Reg < 34; Reg++) {                        // X0-X28, Fp, Lr, Sp, Pc at CONTEXT + 8
      R[Reg] = 0;
      GuestRead64 (Ctx + 8 + Reg * 8, &R[Reg]);
    }

    {
      UINT32  Cpsr = 0;

      GuestRead32 (Ctx + 4, &Cpsr);
      Log (Cpu, "  context: cpsr %x sp %x", (UINT64)Cpsr, R[31]);
    }

    LogAddr (Cpu, "pc", R[32]);
    LogAddr (Cpu, "lr", R[30]);
    for (Reg = 0; Reg < 29; Reg += 4) {
      Log (Cpu, "  x%d: %x %x %x %x", (UINT64)Reg, R[Reg], R[Reg + 1], R[Reg + 2], (Reg + 3 < 29) ? R[Reg + 3] : R[29]);
    }

    for (Reg = 0; Reg < 29; Reg++) {                         // registers that hold kernel addresses: their PA
      if ((R[Reg] >= 0xFFFF800000000000ULL) && GuestPa (R[Reg], &Pa)) {
        Log (Cpu, "  x%d %x -> pa %x", (UINT64)Reg, R[Reg], Pa);
      } else if (R[Reg] >= 0xFFFF800000000000ULL) {
        Log (Cpu, "  x%d %x -> not mapped", (UINT64)Reg, R[Reg]);
      }
    }

    if (GuestPa (R[32], &Pa)) {
      Log (Cpu, "  insn at pc: %x", (UINT64)*(volatile UINT32 *)(UINTN)Pa);
    }

    // this CPU's EL1 fault state (the last synchronous exception it took), and the stage-1 walk of x12's target
    {
      UINT64  SavedPar = READ_SYSREG (par_el1);
      UINT64  ParW;
      UINT64  ParR;
      UINT64  Va = R[12] + 0x10;

      __asm__ volatile ("at s1e1w, %0\n isb" : : "r" (Va) : "memory");
      ParW = READ_SYSREG (par_el1);
      __asm__ volatile ("at s1e1r, %0\n isb" : : "r" (Va) : "memory");
      ParR = READ_SYSREG (par_el1);
      __asm__ volatile ("msr par_el1, %0\n isb" : : "r" (SavedPar) : "memory");
      Log (Cpu, "  esr_el1 %x far_el1 %x elr_el1 %x spsr_el1 %x", READ_SYSREG (esr_el1), READ_SYSREG (far_el1),
           READ_SYSREG (elr_el1), READ_SYSREG (spsr_el1));
      Log (Cpu, "  sctlr_el1 %x tcr_el1 %x mair_el1 %x", READ_SYSREG (sctlr_el1), READ_SYSREG (tcr_el1),
           READ_SYSREG (mair_el1));
      Log (Cpu, "  par for %x: write %x read %x", Va, ParW, ParR);
    }

    for (Frame = 0, V = R[29]; (Frame < 12) && (V != 0) && GuestRead64 (V + 8, &R[0]); Frame++) {
      LogAddr (Cpu, "frame", R[0]);
      if (!GuestRead64 (V, &V)) {
        break;
      }
    }
  }

  // the drivers the kernel has (PsLoadedModuleList: KLDR_DATA_TABLE_ENTRY, DllBase +0x30, SizeOfImage +0x40,
  // BaseDllName +0x58)
  Head = mNtBase + NT_MODULELIST_RVA;
  for (Count = 0, Entry = Head; (Count < 250) && GuestRead64 (Entry, &Entry) && (Entry != Head) && (Entry != 0); Count++) {
    Base = 0;
    Size = 0;
    GuestRead64 (Entry + 0x30, &Base);
    GuestRead32 (Entry + 0x40, &Size);
    GuestUnicode (Entry + 0x58, Name, sizeof (Name));
    Log (Cpu, "  loaded %s at %x size %x", Name, Base, (UINT64)Size);
  }
}

//
// Where the guest is: registers, the frame-pointer chain (with modules) and the top of its stack
//
STATIC
VOID
StackTrace (
  EL2_FRAME    *F,
  UINTN        Cpu,
  CONST CHAR8  *Why
  )
{
  UINT64  Sp = ((F->Spsr & 0xF) == 5) ? READ_SYSREG (sp_el1) : READ_SYSREG (sp_el0);
  UINT64  Fp = F->X[29];
  UINT64  Next;
  UINT64  Lr;
  UINT64  W[4];
  UINTN   Index;
  UINTN   J;

  Log (Cpu, "TRACE %s: pc %x sp %x x0 %x x1 %x x2 %x x3 %x x4 %x", Why, F->Elr, Sp, F->X[0], F->X[1], F->X[2], F->X[3],
       F->X[4]);
  LogAddr (Cpu, "pc", F->Elr);
  LogAddr (Cpu, "lr", F->X[30]);
  for (Index = 0; Index < 16; Index++) {
    if (!GuestRead64 (Fp, &Next) || !GuestRead64 (Fp + 8, &Lr) || (Lr == 0)) {
      break;
    }

    LogAddr (Cpu, "frame", Lr);
    if (Next <= Fp) {
      break;
    }

    Fp = Next;
  }

  for (Index = 0; Index < 8; Index++) {
    for (J = 0; J < 4; J++) {
      W[J] = 0;
      GuestRead64 (Sp + (Index * 4 + J) * 8, &W[J]);
    }

    Log (Cpu, "  sp+%x: %x %x %x %x", (UINT64)(Index * 32), W[0], W[1], W[2], W[3]);
  }
}

// ETW events of one provider, straight from RAM (the trace buffers): every EVENT_HEADER (0x50 bytes: Size +0,
// TimeStamp +0x10, ProviderId +0x18, descriptor Id +0x28) with that provider, and its payload read as a UTF-16 string
// followed by a 32-bit code (AccountProvSvc's failure events: "Function->Step", HRESULT). For a service that fails
// and restarts Windows before any trace file is flushed.
#define ETW_PROVIDER_LO  0x4ED140F99000D609ULL                 // {9000d609-40f9-4ed1-b6e4-07a1521446e8} AccountProvSvc
#define ETW_PROVIDER_HI  0xE8461452A107E4B6ULL

STATIC
VOID
LogEtwRange (
  UINTN   Cpu,
  UINT64  From,
  UINT64  To,
  UINTN   *Hits
  )
{
  UINT64  Pa;

  Log (Cpu, "etw: scanning %x..%x", From, To);
  for (Pa = From + 0x18; Pa < To - 0x200; Pa += 8) {
    volatile UINT8  *B;
    CHAR8           Text[80];
    UINTN           N;
    UINT32          Size;
    UINT32          Code;

    if ((*(volatile UINT64 *)(UINTN)Pa != ETW_PROVIDER_LO) || (*(volatile UINT64 *)(UINTN)(Pa + 8) != ETW_PROVIDER_HI)) {
      continue;
    }

    B    = (volatile UINT8 *)(UINTN)(Pa - 0x18);
    Size = B[0] | ((UINT32)B[1] << 8);
    if ((Size < 0x50) || (Size > 0x400)) {                    // the GUID somewhere else: the DLL's copy, ETW's registration
      STATIC UINT32  mRaw;

      if (mRaw++ < 12) {
        volatile UINT64  *W = (volatile UINT64 *)(UINTN)(Pa - 0x20);

        Log (Cpu, "  etw guid at %x: before %x %x %x %x, after %x %x %x %x %x %x", Pa, W[0], W[1], W[2], W[3], W[6], W[7],
             W[8], W[9], W[10], W[11]);
      }

      continue;
    }

    for (N = 0; (N < sizeof (Text) - 1) && (0x50 + 2 * N + 1 < Size); N++) {
      UINT8  C = B[0x50 + 2 * N];

      if ((C == 0) && (B[0x51 + 2 * N] == 0)) {
        break;
      }

      Text[N] = ((C >= 0x20) && (C < 0x7F) && (B[0x51 + 2 * N] == 0)) ? (CHAR8)C : '?';
    }

    Text[N] = 0;
    Code    = 0;
    if (0x50 + 2 * N + 6 <= Size) {
      volatile UINT8  *C = B + 0x50 + 2 * N + 2;

      Code = C[0] | ((UINT32)C[1] << 8) | ((UINT32)C[2] << 16) | ((UINT32)C[3] << 24);
    }

    Log (Cpu, "  etw %x: id %d size %x time %x: %s code %x", Pa - 0x18, (UINT64)(B[0x28] | ((UINT32)B[0x29] << 8)),
         (UINT64)Size, *(volatile UINT64 *)(UINTN)(Pa - 8), Text, (UINT64)Code);
    if (++*Hits >= 96) {
      return;
    }
  }
}

STATIC
VOID
LogEtw (
  UINTN  Cpu
  )
{
  UINTN  Hits = 0;

  LogEtwRange (Cpu, 0x880000000ULL, 0xA00000000ULL, &Hits);  // what Woa64MemoryMapLib gives the OS: the upper banks
  if (Hits < 96) {
    LogEtwRange (Cpu, 0xC4440000ULL, 0xD8000000ULL, &Hits);  // and the DXE heap gap of the first bank
  }

  Log (Cpu, "etw: %d events", (UINT64)Hits);
}

// ---- power off: as Android's reboot driver does it (the PMU's PS_HOLD_CONTROL, offset 0x3e9c in the device tree's
// exynos-debug-test node; bit 8 = PS_HOLD driven high by the SoC). Cleared, the PMIC cuts the supplies unless
// something else holds them (USB power: then the phone stays on and SYSTEM_OFF goes on to EL3 as before).
#define PMU_SMC_SEC_REG     0x82000504u
#define PS_HOLD_CONTROL     0x15463E9CULL
#define PS_HOLD_DATA        (1u << 8)

STATIC
UINT64
PmuSecure (
  IN UINT64  Reg,
  IN UINT64  Op,                                            // 0 read, 1 write
  IN UINT64  Value
  )
{
  EL2_FRAME  S;

  ZeroMem (&S, sizeof (S));
  S.X[0] = PMU_SMC_SEC_REG;
  S.X[1] = Reg;
  S.X[2] = Op;
  S.X[3] = Value;
  Woa64El2Smc (&S);
  return S.X[0];
}

STATIC
VOID
PowerOff (
  IN UINTN  Cpu
  )
{
  UINT64  Before = PmuSecure (PS_HOLD_CONTROL, 0, 0);
  UINT64  T0;

  Log (Cpu, "power off: PS_HOLD_CONTROL %x -> clearing bit 8", Before);
  PmuSecure (PS_HOLD_CONTROL, 1, Before & ~(UINT64)PS_HOLD_DATA);
  T0 = READ_SYSREG (cntpct_el0);
  while (READ_SYSREG (cntpct_el0) - T0 < CNT_FREQ) {
  }

  Log (Cpu, "power off: still running 1 s later (PS_HOLD_CONTROL %x; external power?): SYSTEM_OFF to EL3",
    PmuSecure (PS_HOLD_CONTROL, 0, 0));
}

STATIC VOID FireWatchdogs (UINTN Cpu);

STATIC
VOID
HandleSmc (
  EL2_FRAME  *F,
  UINTN      Cpu
  )
{
  UINT32     Fid  = (UINT32)F->X[0];
  UINT64     A1   = F->X[1];
  UINT64     A2   = F->X[2];
  UINT64     A3   = F->X[3];
  CORE_SLOT  *Me  = &mCoreSlot[Cpu];
  UINTN      Target;

  Me->Smc++;
  switch (Fid) {
    case 0xC4000003:                                        // CPU_ON (target MPIDR, entry, context)
    case 0x84000003:
      Target = (UINTN)((A1 >> 8) & 0xFF);
      if (Target < NCPU) {
        SetEntry (Target, A2, A3);
        F->X[2] = mEl2Regs.Trampoline;
        F->X[3] = Target;
      }

      Woa64El2Smc (F);
      Log (Cpu, "psci CPU_ON(mpidr %x, entry %x, ctx %x) = %x", A1, A2, A3, F->X[0]);
      return;

    case 0xC4000001:                                        // CPU_SUSPEND (power state, entry, context)
    case 0x84000001:
      SetEntry (Cpu, A2, A3);
      F->X[2] = mEl2Regs.Trampoline;
      F->X[3] = Cpu;
      if (Me->Suspend < SUSPEND_BUDGET) {
        Log (Cpu, "psci CPU_SUSPEND(state %x, entry %x, ctx %x)", A1, A2, A3);
      }

      Me->Suspend++;
      Woa64El2Smc (F);                                      // returns only for a retention state
      return;

    case 0xC400000E:                                        // SYSTEM_SUSPEND (entry, context)
    case 0x8400000E:
      SetEntry (Cpu, A1, A2);
      F->X[1] = mEl2Regs.Trampoline;
      F->X[2] = Cpu;
      Log (Cpu, "psci SYSTEM_SUSPEND(entry %x, ctx %x)", A1, A2);
      Woa64El2Smc (F);
      return;

    case 0x84000008:
      Log (Cpu, "psci SYSTEM_OFF from %x", F->Elr);
      PowerOff (Cpu);                                       // returns only if the phone stayed on
      break;

    case 0x84000009:
      Log (Cpu, "psci SYSTEM_RESET from %x%s", F->Elr, mRestartAsked ? " (the requested restart)" : "");
      if (mOsRunning) {
        //
        // The OS's own restart (seen with the 26100 HAL: the reset left through the secure monitor comes up in the
        // normal boot, not in the reboot mode set at ExitBootServices). The watchdogs' warm reset keeps that mode and
        // this log, so the OS's reset is made that way: a test boot always ends in fastboot.
        //
        FireWatchdogs (Cpu);
        for ( ; ;) {
          __asm__ volatile ("wfi");
        }
      }

      break;

    default:
      break;
  }

  Woa64El2Smc (F);
  if ((Fid != 0x84000004) && (Fid != 0xC4000004)) {         // AFFINITY_INFO polls: not logged
    Log (Cpu, "smc %x(%x, %x, %x) = %x from %x", (UINT64)Fid, A1, A2, A3, F->X[0], F->Elr);
    if ((Fid == 0x8400000A) && (A1 == 0xC4000012) && mOsRunning && (mServicesDtb != 0)) {
      // the HAL asks for SYSTEM_RESET2 right before it resets: Windows is restarting on its own, and the service
      // records say which service made it (a failure action)
      STATIC BOOLEAN  mResetDumped;

      if (!mResetDumped) {
        mResetDumped = TRUE;
        Log (Cpu, "Windows is restarting: service records");
        LogServiceRecords (Cpu, mServicesDtb);
        mSvcAll = TRUE;
        LogServiceRecords (Cpu, mServicesDtb);
        mSvcAll = FALSE;
        LogEtw (Cpu);
      }
    }
  }
}

// The first service's SERVICE_STATUS, sampled at every idle entry of every CPU: each change of state, exit code or
// checkpoint is logged (a service that reports START_PENDING with a growing checkpoint tells how far it got before
// it failed). The record is searched for once services.exe has been up for a second, again every 300 ms until found.
STATIC
VOID
SvcWatch (
  UINTN   Cpu,
  UINT64  Now
  )
{
  STATIC volatile UINT32  mBusy;
  STATIC UINT64           mFirst;
  STATIC UINT64           mLastScan;
  STATIC UINT32           mScans;
  STATIC UINT64           mLast[3];
  STATIC UINT32           mLogged;
  UINT64                  D[3];
  UINTN                   I;

  if (!mOsRunning || (mServicesDtb == 0) || (mLogged >= 80)) {
    return;
  }

  if (mWatchRec == 0) {
    if (mFirst == 0) {
      mFirst = Now;
    }

    if ((Now - mFirst < CNT_FREQ) || (Now - mLastScan < CNT_FREQ * 3 / 10) || (mScans >= 30) ||
        __sync_lock_test_and_set (&mBusy, 1)) {
      return;
    }

    mLastScan = Now;
    mScans++;
    LogServiceRecords (Cpu, mServicesDtb);
    __sync_lock_release (&mBusy);
    return;
  }

  for (I = 0; I < 3; I++) {
    if (!SpaceRead64 (mWatchDtb, mWatchRec + 0x48 + I * 8, &D[I])) {
      return;
    }
  }

  if ((D[0] == mLast[0]) && (D[1] == mLast[1]) && (D[2] == mLast[2])) {
    return;
  }

  if (__sync_lock_test_and_set (&mBusy, 1)) {
    return;
  }

  mLast[0] = D[0];
  mLast[1] = D[1];
  mLast[2] = D[2];
  mWatchState = (UINT32)(D[0] >> 32);
  mLogged++;
  Log (Cpu, "svc %s: state %d exit %x specific %x checkpoint %d", mSvcName[0], D[0] >> 32, D[1] >> 32,
       D[2] & 0xFFFFFFFF, D[2] >> 32);
  __sync_lock_release (&mBusy);
}

//
// The planned reset. Checked when a core idles and on every trapped device access: a busy system (OOBE on screen)
// may never idle on core 0, and then ran on without it.
//
STATIC volatile UINT8  mPlannedResetTaken;

STATIC
VOID
FireWatchdogs (
  UINTN  Cpu
  )
{
  STATIC CONST UINT64  WdtR[2] = { 0x10060000ULL, 0x10070000ULL };

  UINT32  Index;

  Log (Cpu, "firing the APC watchdogs now (warm reset keeps this log)");
  for (Index = 0; Index < 2; Index++) {
    *(volatile UINT32 *)(UINTN)(WdtR[Index] + 4) = 0x100;   // WTDAT: a reload by Woa64Wdt cannot save it any more
    *(volatile UINT32 *)(UINTN)(WdtR[Index] + 8) = 0x100;   // WTCNT
    *(volatile UINT32 *)(UINTN)WdtR[Index] |= 0x21;         // WTCON: enable + reset output
  }
}

STATIC
VOID
PlannedReset (
  UINTN  Cpu
  )
{
  CORE_SLOT  *Me = &mCoreSlot[Cpu];

  if (mRestartAsked && (READ_SYSREG (cntpct_el0) - mRestartAskedAt >= RESTART_GRACE_S * CNT_FREQ) &&
      !__atomic_test_and_set (&mRestartForced, __ATOMIC_SEQ_CST))
  {
    Log (Cpu, "Windows did not restart within %d s of the request (%s): forced reset", (UINT64)RESTART_GRACE_S,
         mRestartTaken ? "Woa64Wdt.sys got it" : "Woa64Wdt.sys never asked");
    FireWatchdogs (Cpu);
    return;
  }

  if (mOsRunning && !mPlannedReset &&
      (mUsbRestart || ((PLANNED_RESET_S != 0) && (READ_SYSREG (cntpct_el0) - mOsStart >= PLANNED_RESET_S * CNT_FREQ))) &&
      !__atomic_test_and_set (&mPlannedResetTaken, __ATOMIC_SEQ_CST))
  {
    mPlannedReset = TRUE;
    Log (Cpu, "planned reset after %d s of OS time (still alive, wfi #%d, watchdogs %s)",
         (READ_SYSREG (cntpct_el0) - mOsStart) / CNT_FREQ,
         Me->Wfi, mWdtWindows ? "fed by Windows" : "fed by the monitor");
    LogProcesses (Cpu, "planned reset");
    LogSvc (Cpu);
    if (mServicesDtb != 0) {
      mSvcAll = TRUE;
      LogServiceRecords (Cpu, mServicesDtb);
      mSvcAll = FALSE;
    }

    {                                                       // which drivers the kernel loaded (PsLoadedModuleList)
      UINT64  Head = mNtBase + NT_MODULELIST_RVA;
      UINT64  Entry;
      UINT64  Base;
      UINT32  Size;
      UINTN   Count;
      CHAR8   Name[100];

      for (Count = 0, Entry = Head; (Count < 250) && GuestRead64 (Entry, &Entry) && (Entry != Head) && (Entry != 0);
           Count++) {
        Base = 0;
        Size = 0;
        GuestRead64 (Entry + 0x30, &Base);
        GuestRead32 (Entry + 0x40, &Size);
        GuestUnicode (Entry + 0x58, Name, sizeof (Name));
        Log (Cpu, "  loaded %s at %x size %x", Name, Base, (UINT64)Size);
        // our own drivers keep a diagnostics block in .data ("W64DIAG1" + 7 words): shows how far they got even
        // when no trace HVC arrived
        if ((Name[0] == 'W') && (Name[1] == 'o') && (Name[2] == 'a') && (Name[3] == '6') && (Name[4] == '4') &&
            (Size <= 0x40000)) {
          UINT64  Off;
          UINT64  Word;
          UINT64  D[7];
          UINTN   Index2;

          for (Off = 0; Off + 64 <= Size; Off += 8) {
            if (GuestRead64 (Base + Off, &Word) && (Word == 0x3147414944343657ULL)) {
              for (Index2 = 0; Index2 < 7; Index2++) {
                D[Index2] = 0;
                GuestRead64 (Base + Off + 8 + Index2 * 8, &D[Index2]);
              }
              Log (Cpu, "    diag +%x: %x %x %x %x %x %x %x", Off, D[0], D[1], D[2], D[3], D[4], D[5], D[6]);
              break;
            }
          }
        }
      }
    }
    LogDevnodes (Cpu);
    LogDisplay (Cpu, "planned reset");
    if (mWdtWindows) {                                      // Windows restarts itself: hives and volumes flushed
      mRestartAskedAt = READ_SYSREG (cntpct_el0);
      __atomic_thread_fence (__ATOMIC_SEQ_CST);             // the time is in place before the flag
      mRestartAsked   = TRUE;
      Log (Cpu, "asking Windows to restart itself (Woa64Wdt.sys); forced reset if it has not in %d s",
           (UINT64)RESTART_GRACE_S);
    } else {
      FireWatchdogs (Cpu);
    }
  }
}

STATIC
VOID
HandleWfi (
  EL2_FRAME  *F,
  UINTN      Cpu
  )
{
  CORE_SLOT  *Me = &mCoreSlot[Cpu];
  UINT64     Now = READ_SYSREG (cntpct_el0);
  UINT64     Deadline;

  CORE_STAT  *St = &mCoreStat[Cpu];
  UINT32     Intid;
  UINTN      Index;

  Me->Wfi++;
  if (mOsRunning && (St->TrvmOn == 0)) {
    // the kernel idles here: from now on reads of the MMU registers trap too, and the rare ones (a bugcheck saves
    // them first thing) get a stack trace
    St->TrvmOn = 1;
    WRITE_SYSREG (hcr_el2, READ_SYSREG (hcr_el2) | HCR_TRVM);
    __asm__ volatile ("isb" : : : "memory");
    Log (Cpu, "first idle: MMU register reads trapped from now on");
    LogAddr (Cpu, "idle at", F->Elr);
    if (mLastKernelMsr != 0) {
      LogAddr (Cpu, "last kernel msr at", mLastKernelMsr);
    }
  }

  SvcWatch (Cpu, Now);
  if (mOsRunning && (Now - Me->LastSample >= 10 * CNT_FREQ)) {
    Me->LastSample = Now;
    if (MMU_VERBOSE) {
      Log (Cpu, "wfi #%d at %x (lr %x)", Me->Wfi, F->Elr, F->X[30]);
    }
  }

  // process snapshots once a second over the first 12 s of OS time: session setup (smss children, csrss, winlogon)
  // happens there and short-lived processes are gone by the later snapshots
  // (then every 10 s up to the planned reset, so later short-lived processes get a name too)
  if (mOsRunning && (Cpu == 0)) {
    STATIC UINT64  mLastSnap;
    UINT64         Sec = (Now - mOsStart) / CNT_FREQ;

    if ((Sec >= 1) && (Sec < SNAPSHOT_S) && (Sec > mLastSnap)) {             // every second: only new and gone processes are logged
      CHAR8  Why[8];

      mLastSnap = Sec;
      Why[0] = 'O'; Why[1] = 'S'; Why[2] = '+';
      Why[3] = (CHAR8)('0' + Sec / 100); Why[4] = (CHAR8)('0' + (Sec / 10) % 10); Why[5] = (CHAR8)('0' + Sec % 10);
      Why[6] = 0;
      LogProcesses (Cpu, Why);
    }
  }

  // the APC watchdogs (CL0/CL1, S3C2410-style): Windows has no driver for them here, so they are reloaded once a
  // second while the OS runs, for at most WDT_KICK_BUDGET seconds (after that the failsafe may fire, as before)
  if (mOsRunning && (Cpu == 0) && mWdtWindows && (Now - mWdtLastKick >= 10 * CNT_FREQ)) {
    mWdtLastKick = Now;                                     // Windows feeds them: show that WTCNT keeps being reloaded
    Log (Cpu, "watchdogs (fed by Windows): CL0 WTCNT %x of %x, CL1 WTCNT %x of %x",
         (UINT64)*(volatile UINT32 *)(UINTN)0x10060008ULL, (UINT64)*(volatile UINT32 *)(UINTN)0x10060004ULL,
         (UINT64)*(volatile UINT32 *)(UINTN)0x10070008ULL, (UINT64)*(volatile UINT32 *)(UINTN)0x10070004ULL);
  }

  if (mOsRunning && (Cpu == 0) && !mWdtWindows && ((WDT_KICK_BUDGET == 0) || (mWdtKicks < WDT_KICK_BUDGET)) && (Now - mWdtLastKick >= CNT_FREQ)) {
    STATIC CONST UINT64  Wdt[2] = { 0x10060000ULL, 0x10070000ULL };

    mWdtLastKick = Now;
    for (Index = 0; Index < 2; Index++) {
      if ((*(volatile UINT32 *)(UINTN)Wdt[Index] & 0x21) == 0x21) {          // WTCON: enabled, reset output on
        *(volatile UINT32 *)(UINTN)(Wdt[Index] + 8) = *(volatile UINT32 *)(UINTN)(Wdt[Index] + 4);   // WTCNT = WTDAT
      }
    }

    if ((mWdtKicks == 60) || (mWdtKicks == 150) || (mWdtKicks == 280)) {
      LogProcesses (Cpu, (mWdtKicks == 60) ? "70 s" : (mWdtKicks == 150) ? "160 s" : "290 s");
    }

    if ((mWdtKicks == 0) || (mWdtKicks == 10) || (mWdtKicks == 60)) {
      LogDisplay (Cpu, (mWdtKicks == 0) ? "OS start" : (mWdtKicks == 10) ? "+10 s" : "+60 s");
      // (the test bars proved the panel shows this memory; no longer painted, so the screen shows only what Windows draws)
    }

    if (++mWdtKicks == 1) {
      Log (Cpu, "watchdogs: reloaded every second from now on (for %d s, 0 = no limit)", (UINT64)WDT_KICK_BUDGET);
    } else if (mWdtKicks == WDT_KICK_BUDGET) {
      Log (Cpu, "watchdogs: kick budget used up, the failsafe may fire");
    }
  }

  PlannedReset (Cpu);
  UfsLostCompletionCheck (Cpu, Now);

  //
  // The kernel is found from where it idles (nothing else looks modules up unless a trace asks): KiBugCheckData and
  // the KeBugCheckEx breakpoint are then in place before anything goes wrong. A few tries: the first idle
  // addresses may be the loader's.
  //
  if (mOsRunning && (mBugCheckPa == 0) && (mNtTries < 64) && ((F->Elr >> 48) == 0xFFFF)) {
    GUEST_MODULE  Module;

    Module.Base = 0;
    Module.TimeStamp = 0;
    if ((!ModuleOf (Cpu, F->Elr, &Module) || (mBugCheckPa == 0)) && (mNtTries < 4)) {
      Log (Cpu, "kernel not found from idle address %x (image %x, timestamp %x)", F->Elr, Module.Base,
           (UINT64)Module.TimeStamp);
    }

    mNtTries++;
  }
  if (mOsRunning && (mUsbOsCall != 0)) {
    ((USB_OS_CALL)(UINTN)mUsbOsCall)(0, NULL);
    if (!mUsbRestart && (((USB_OS_CALL)(UINTN)mUsbOsCall)(3, NULL) != 0)) {
      mUsbRestart = TRUE;
      Log (Cpu, "the computer asked for a restart over the serial port");
    }
  }

  // the WFI itself: until an IRQ or FIQ is pending (ISR_EL1 at EL2 shows the physical lines) or 1 ms passed. The core
  // waits in WFE between looks (woken by the counter's event stream every ~5 us, CNTHCTL_EL2 in El2Monitor.S): a
  // bare loop here kept every core running flat out while Windows idled (2026-12-09: 90 C once the clocks went up).
  Deadline = Now + CNT_FREQ / 1000;
  while (((READ_SYSREG (isr_el1) & 0xC0) == 0) && (READ_SYSREG (cntpct_el0) < Deadline)) {
    __asm__ volatile ("wfe" : : : "memory");
  }

  if ((READ_SYSREG (isr_el1) & 0x80) != 0) {
    St->IrqWakes++;
    Intid = (UINT32)(READ_SYSREG (S3_0_C12_C12_2) & 0xFFFFFF);   // ICC_HPPIR1_EL1: the highest pending group 1 INTID
    for (Index = 0; Index < 6; Index++) {
      if (St->IntCount[Index] == 0) {
        St->Intid[Index]    = Intid;
        St->IntCount[Index] = 1;
        break;
      }

      if (St->Intid[Index] == Intid) {
        St->IntCount[Index]++;
        break;
      }
    }

    if (Index == 6) {
      St->IntOther++;
    }
  }
}

STATIC
CONST CHAR8 *
MsrName (
  UINT32  Key
  )
{
  switch (Key) {
    case 0x30100: return "SCTLR_EL1";
    case 0x30200: return "TTBR0_EL1";
    case 0x30201: return "TTBR1_EL1";
    case 0x30202: return "TCR_EL1";
    case 0x30510: return "AFSR0_EL1";
    case 0x30511: return "AFSR1_EL1";
    case 0x30520: return "ESR_EL1";
    case 0x30600: return "FAR_EL1";
    case 0x30A20: return "MAIR_EL1";
    case 0x30A30: return "AMAIR_EL1";
    case 0x30D01: return "CONTEXTIDR_EL1";
    default:      return NULL;
  }
}

// System calls from user mode, per address space: Windows reads ESR_EL1 at every exception entry (trapped by
// HCR_EL2.TRVM); for an SVC from EL0 (EC 0x15, SPSR_EL1.M = EL0t) the immediate is the syscall number. The last
// SVC_RING calls of up to SVC_SPACES address spaces (TTBR0 without ASID) are kept and logged at the planned reset.
#define SVC_SPACES  24
#define SVC_RING    8

typedef struct {
  UINT64  Ttbr;
  UINT64  Count;
  UINT64  LastT;
  UINT32  Next;
  UINT32  Num[SVC_RING];
  UINT64  Elr[SVC_RING];
} SVC_SPACE;

STATIC SVC_SPACE  mSvc[SVC_SPACES];
STATIC UINT64     mSvcTotal;

STATIC
VOID
NoteSvc (
  UINT64  Esr
  )
{
  UINT64     Ttbr;
  UINT64     Expected;
  UINT32     I;
  UINT32     Slot;
  SVC_SPACE  *S;

  if (((Esr >> 26) & 0x3F) != 0x15) {
    return;
  }

  if ((READ_SYSREG (spsr_el1) & 0xF) != 0) {                // from EL1: not a user-mode call
    return;
  }

  Ttbr = READ_SYSREG (ttbr0_el1) & 0x0000FFFFFFFFFFFEULL;
  __atomic_add_fetch (&mSvcTotal, 1, __ATOMIC_RELAXED);
  for (I = 0; I < SVC_SPACES; I++) {
    if (mSvc[I].Ttbr == Ttbr) {
      break;
    }

    Expected = 0;
    if ((mSvc[I].Ttbr == 0) && __atomic_compare_exchange_n (&mSvc[I].Ttbr, &Expected, Ttbr, FALSE, __ATOMIC_RELAXED,
                                                            __ATOMIC_RELAXED)) {
      break;
    }

    if (mSvc[I].Ttbr == Ttbr) {
      break;
    }
  }

  if (I == SVC_SPACES) {
    return;
  }

  S         = &mSvc[I];
  Slot      = __atomic_fetch_add (&S->Next, 1, __ATOMIC_RELAXED) % SVC_RING;
  S->Num[Slot] = (UINT32)(Esr & 0xFFFF);
  S->Elr[Slot] = READ_SYSREG (elr_el1);
  S->LastT  = READ_SYSREG (cntpct_el0);
  S->Count++;
}

STATIC
VOID
LogSvc (
  UINTN  Cpu
  )
{
  UINT32     I;
  UINT32     K;
  UINT32     J;
  SVC_SPACE  *S;

  Log (Cpu, "syscalls from EL0: %d in all", mSvcTotal);
  for (I = 0; (I < SVC_SPACES) && (mSvc[I].Ttbr != 0); I++) {
    S = &mSvc[I];
    Log (Cpu, "  space ttbr0 %x: %d calls, last at %d ms", S->Ttbr, S->Count,
         (S->LastT - mEl2Regs.T0) / (CNT_FREQ / 1000));
    for (K = 0; K < SVC_RING; K++) {
      J = (S->Next + K) % SVC_RING;                         // oldest first
      if (S->Elr[J] != 0) {
        Log (Cpu, "    svc %x from %x", (UINT64)S->Num[J], S->Elr[J]);
      }
    }
  }
}

STATIC
VOID
HandleMsr (
  EL2_FRAME  *F,
  UINTN      Cpu,
  UINT64     Esr
  )
{
  CORE_SLOT    *Me   = &mCoreSlot[Cpu];
  UINT32       Iss   = (UINT32)(Esr & 0x1FFFFFF);
  UINT32       Rt    = (Iss >> 5) & 0x1F;
  UINT32       Key   = (((Iss >> 20) & 3) << 16) | (((Iss >> 14) & 7) << 12) | (((Iss >> 10) & 0xF) << 8) |
                       (((Iss >> 1) & 0xF) << 4) | ((Iss >> 17) & 7);
  UINT64       Value = (Rt == 31) ? 0 : F->X[Rt];
  CONST CHAR8  *Name = MsrName (Key);
  UINT32       Budget = (Cpu == 0) ? TVM_BUDGET_BOOT : TVM_BUDGET;

  if ((Key >> 16) == 2) {                                   // a debug register (trapped by MDCR_EL2.TDE): RAZ/WI
    if ((Iss & 1) != 0) {
      if (Rt != 31) {
        F->X[Rt] = (Key == 0x20022) ? mMdscrShadow[Cpu] : 0;
      }
    } else if (Key == 0x20022) {
      mMdscrShadow[Cpu] = Value;
    }

    return;
  }

  if ((Iss & 1) != 0) {                                     // a read (TRVM): the real value
    CORE_STAT  *St = &mCoreStat[Cpu];

    switch (Key) {
      case 0x30100: Value = READ_SYSREG (sctlr_el1); break;
      case 0x30200: Value = READ_SYSREG (ttbr0_el1); break;
      case 0x30201: Value = READ_SYSREG (ttbr1_el1); break;
      case 0x30202: Value = READ_SYSREG (tcr_el1); break;
      case 0x30510: Value = READ_SYSREG (afsr0_el1); break;
      case 0x30511: Value = READ_SYSREG (afsr1_el1); break;
      case 0x30520: Value = READ_SYSREG (esr_el1); break;
      case 0x30600: Value = READ_SYSREG (far_el1); break;
      case 0x30A20: Value = READ_SYSREG (mair_el1); break;
      case 0x30A30: Value = READ_SYSREG (amair_el1); break;
      case 0x30D01: Value = READ_SYSREG (contextidr_el1); break;
      default:
        Value = 0;
        Log (Cpu, "unexpected sysreg read trap, ESR %x at %x", Esr, F->Elr);
        break;
    }

    if (Rt != 31) {
      F->X[Rt] = Value;
    }

    St->Reads++;
    if (Key == 0x30520) {
      NoteSvc (Value);
      if ((Value & 0xFC00FFFF) == 0x5400FFFF) {               // EL0 svc #0xffff: wowarmhw's AArch32 switch, ends in 2B
        Log (Cpu, "svc #0xffff (AArch32 switch) at %x, x15 %x x16 %x: the stock wowarmhw.dll is running", F->Elr,
             F->X[15], F->X[16]);
      }
      if ((((Value >> 26) & 0x3F) == 0x15) && ((READ_SYSREG (spsr_el1) & 0xF) == 0)) {
        LogUserSyscall (Cpu, F, Value & 0xFFFF);
      }

      if ((READ_SYSREG (spsr_el1) & 0xF) == 0) {
        LogUserFault (Cpu, F, Value);
      }

      if ((((Value >> 26) & 0x3F) == 0x15) && ((READ_SYSREG (spsr_el1) & 0xF) == 0) &&
          (((Value & 0xFFFF) == mNt->ScRaise) || ((Value & 0xFFFF) == 0x2C) ||
                            ((Value & 0xFFFF) == (UINT32)mNt->ScRaise + 1))) {
        LogUserStack (Cpu, F, Value & 0xFFFF);              // NtRaiseException, NtTerminateProcess, NtRaiseHardError
      }
    }

    CheckBugCheck (Cpu);
    if ((Name != NULL) && (Key != 0x30200) && (Key != 0x30520) && (Key != 0x30600) && (Key != 0x30510) &&
        (Key != 0x30511) && (St->Traces < TRACE_BUDGET))
    {
      St->Traces++;
      StackTrace (F, Cpu, Name);
      CheckBugCheck (Cpu);
    }

    return;
  }

  if (F->Elr >= 0xFFFF000000000000ULL) {
    mLastKernelMsr = F->Elr;
  }

  switch (Key) {
    case 0x30100: WRITE_SYSREG (sctlr_el1, Value); break;
    case 0x30200: WRITE_SYSREG (ttbr0_el1, Value); break;
    case 0x30201: WRITE_SYSREG (ttbr1_el1, Value); break;
    case 0x30202: WRITE_SYSREG (tcr_el1, Value); break;
    case 0x30510: WRITE_SYSREG (afsr0_el1, Value); break;
    case 0x30511: WRITE_SYSREG (afsr1_el1, Value); break;
    case 0x30520: WRITE_SYSREG (esr_el1, Value); break;
    case 0x30600: WRITE_SYSREG (far_el1, Value); break;
    case 0x30A20: WRITE_SYSREG (mair_el1, Value); break;
    case 0x30A30: WRITE_SYSREG (amair_el1, Value); break;
    case 0x30D01: WRITE_SYSREG (contextidr_el1, Value); break;
    default: break;
  }

  __asm__ volatile ("isb" : : : "memory");
  if (Me->Tvm < Budget) {
    if (Name != NULL) {
      if (MMU_VERBOSE) {
        Log (Cpu, "msr %s, %x at %x", Name, Value, F->Elr);
      }
    } else {
      if (MMU_VERBOSE) {
        Log (Cpu, "msr <sysreg %x>, %x at %x (not emulated)", (UINT64)Key, Value, F->Elr);
      }
    }
  }

  if (++Me->Tvm == Budget) {
    Log (Cpu, "msr trace budget used up: MMU register writes no longer trapped on this cpu");
    WRITE_SYSREG (hcr_el2, READ_SYSREG (hcr_el2) & ~HCR_TVM);
    __asm__ volatile ("isb" : : : "memory");
  }
}

//
// Stage 2: the UFS host's register pages are left out, so the OS's accesses fault to EL2 (EC 0x24), where they are
// done for it at the same width and logged. A run of identical accesses (polling) is logged once, with a count.
//
//
// UFS_EMULATE 1: the host's register pages are left out of stage 2 and every access is emulated, for the inbox
// storufs.sys (Qualcomm path: link start-up and power mode faked, nexus type per doorbell, response areas widened,
// PRDT split on shadow descriptors). 0: Woa64Ufs.sys (DSDT UFS0 _HID AKWP0001) does all that itself and the pages
// are mapped like any other device memory, without a trap per register access.
//
#define UFS_EMULATE  0

STATIC
BOOLEAN
UfsTrapped (
  UINT64  Pa
  )
{
  if (!UFS_EMULATE) {
    return FALSE;
  }

  return ((Pa >= 0x13200000ULL) && (Pa < 0x13210000ULL)) ||       // UFSHCI, vendor HCI, UniPro, ...
         ((Pa >= 0x13280000ULL) && (Pa < 0x13288000ULL)) ||       // PHY
         ((Pa >= 0x132A0000ULL) && (Pa < 0x132AB000ULL));         // FMP / crypto
}

//
// The UFS host as storufs sees it. The firmware (ZumaUfsDxe, with Samsung's CAL tables) leaves the controller enabled
// and the link up in HS gear 4, 2 lanes. storufs knows only standard UFSHCI: it would reset the controller and start
// the link without the Exynos PHY/UniPro steps, which fails (UIC error, PA layer). So the steps that would undo the
// firmware's work are virtual:
//  - HCE: a write of 0 only stops the transfer lists (run-stop 0) and clears the interrupt status; reads give the
//    virtual value
//  - DME_LINKSTARTUP: completes at once with success (the link is up)
//  - DME_SET PA_PWRMODE: completes at once with success (power mode change status: local), the link stays as it is
// Everything else -- DME_GET/SET, the lists, doorbells, the real interrupt -- is the hardware's.
//
#define UFSHCI_IS        0x13200020ULL
#define UFSHCI_HCS       0x13200030ULL
#define UFSHCI_HCE       0x13200034ULL
#define UFSHCI_UTRLRSR   0x13200060ULL
#define UFSHCI_UTMRLRSR  0x13200080ULL
#define UFSHCI_UICCMD    0x13200090ULL
#define UFSHCI_ARG1      0x13200094ULL
#define UFSHCI_ARG2      0x13200098ULL               // UCMDARG2: the result code (bits 7:0); UCMDARG3 (+4) the value
#define UFSHCI_UTRLBA    0x13200050ULL
#define UFSHCI_UTRLBAU   0x13200054ULL
#define UFSHCI_UTRLDBR   0x13200058ULL
#define UFS_VS_NEXUS     0x13201140ULL               // vendor HCI (0x13201100) + VS_UTRL_NEXUS_TYPE (0x40)
#define IS_UPMS          (1u << 4)
#define IS_UCCS          (1u << 10)
#define IS_UHXS          (1u << 5)
#define IS_UHES          (1u << 6)
#define UFSHCI_IE        0x13200024ULL
#define UFSHCI_UTRLCNR   0x13200064ULL

STATIC UINT32  mVHce = 1;
STATIC UINT32  mVIs;                                        // virtual interrupt status bits (UCCS, UPMS)
STATIC UINT32  mVArg2Valid;
STATIC UINT32  mVArg2;

//
// Samsung's UFS host takes a request only if its slot's "nexus type" (vendor HCI 0x40, a bit per slot) says what it
// carries: 1 a SCSI command, 0 a NOP or a query (Linux: exynos_ufs_specify_nexus_t, before every doorbell). storufs
// does not know about it, so each doorbell write is preceded by the bits for the slots it rings, from the
// transaction type of each request's command UPIU (UTRD dword 4/5: the command descriptor base). The OS may have written
// the descriptors uncached: their lines are cleaned and invalidated here before they are read.
//
STATIC UINT32  mNexusLogged;
STATIC UINT64  mPollLast[5];                                // value + 1 last logged per polled register

STATIC
UINT32
UfsReadDma32 (
  UINT64  Pa
  )
{
  __asm__ volatile ("dc civac, %0\n dsb sy" : : "r" (Pa & ~63ULL) : "memory");
  return *(volatile UINT32 *)(UINTN)Pa;
}

//
// Request tracing: each request is decoded when its doorbell is rung (UPIU, CDB or query, PRDT) and again when the
// host clears its doorbell bit (OCS, response UPIU, sense, first data bytes)
//
#define UFS_DECODE_BUDGET  600
STATIC UINT32  mUfsDecoded;
STATIC UINT32  mUfsPending;                                  // slots rung and not yet seen completed
STATIC UINT64  mUfsSlotUtrd[32];

STATIC
BOOLEAN
UfsDramPa (
  UINT64  Pa
  )
{
  UINT64  Gib = Pa >> 30;

  return ((Gib >= 2) && (Gib < 4)) || ((Gib >= 34) && (Gib < 42));
}

STATIC
UINT32
UfsReadDma8 (
  UINT64  Pa
  );

STATIC
CHAR8 *
UfsHex (
  CHAR8   *Buf,
  UINT64  Pa,
  UINT32  Count
  )
{
  STATIC CONST CHAR8  Digits[] = "0123456789abcdef";
  UINT32              Index;
  UINT32              Byte;

  for (Index = 0; Index < Count; Index++) {
    Byte = UfsDramPa (Pa + Index) ? UfsReadDma8 (Pa + Index) : 0xEE;
    Buf[Index * 3]     = Digits[Byte >> 4];
    Buf[Index * 3 + 1] = Digits[Byte & 15];
    Buf[Index * 3 + 2] = ' ';
  }

  Buf[(Count != 0) ? Count * 3 - 1 : 0] = 0;
  return Buf;
}

STATIC
VOID
UfsShadowComplete (
  UINTN   Cpu,
  UINT32  Slot
  );

// Which partitions the OS reads and writes: every SCSI READ/WRITE on LUN 0 from IO_WATCH_LBA on is logged (akita:
// EFIESP at 31064832 and DPP behind it: small partitions whose mounting is otherwise invisible), the rest is counted.
#define IO_WATCH_LBA     31064832ULL
#define IO_WATCH_BUDGET  300

STATIC UINT32  mIoWatched;
STATIC UINT64  mIoBelow;

STATIC
VOID
UfsIoWatch (
  UINTN   Cpu,
  UINT64  Utrd
  )
{
  UINT64  Ucd = ((UINT64)UfsReadDma32 (Utrd + 20) << 32) | (UfsReadDma32 (Utrd + 16) & ~0x7FULL);
  UINT64  Lba = 0;
  UINT32  Blocks = 0;
  UINT8   Op;
  UINTN   I;

  SvcWatch (Cpu, READ_SYSREG (cntpct_el0));                  // every storage request is a sample point too
  if (!mOsRunning || !UfsDramPa (Ucd) || ((UfsReadDma8 (Ucd) & 0x3F) != 0x01)) {
    return;
  }

  if (mWatchState == 2) {                                    // while the watched service starts: every command
    STATIC UINT32  mStartIo;
    CHAR8          Hex[3 * 16 + 1];

    if (mStartIo++ < 500) {
      Log (Cpu, "io (service starting) lun %x cdb %s", (UINT64)UfsReadDma8 (Ucd + 2), UfsHex (Hex, Ucd + 16, 16));
    }
  }

  if (UfsReadDma8 (Ucd + 2) != 0) {
    return;
  }

  Op = UfsReadDma8 (Ucd + 16);
  if ((Op == 0x28) || (Op == 0x2A)) {                        // READ(10), WRITE(10)
    for (I = 0; I < 4; I++) {
      Lba = (Lba << 8) | UfsReadDma8 (Ucd + 18 + I);
    }

    Blocks = ((UINT32)UfsReadDma8 (Ucd + 23) << 8) | UfsReadDma8 (Ucd + 24);
  } else if ((Op == 0x88) || (Op == 0x8A)) {                 // READ(16), WRITE(16)
    for (I = 0; I < 8; I++) {
      Lba = (Lba << 8) | UfsReadDma8 (Ucd + 18 + I);
    }

    for (I = 0; I < 4; I++) {
      Blocks = (Blocks << 8) | UfsReadDma8 (Ucd + 26 + I);
    }
  } else {
    return;
  }

  if (Lba < IO_WATCH_LBA) {
    mIoBelow++;
    return;
  }

  if (mIoWatched++ < IO_WATCH_BUDGET) {
    Log (Cpu, "io %c lba %d blocks %d (EFIESP+%d; %d requests below)", (UINT64)((Op & 2) ? 'W' : 'R'), Lba,
         (UINT64)Blocks, Lba - IO_WATCH_LBA, mIoBelow);
  }
}

STATIC
VOID
UfsDecodeRequest (
  UINTN   Cpu,
  UINT32  Slot,
  UINT64  Utrd
  )
{
  CHAR8   Hex[3 * 16 + 1];
  UINT64  Ucd;
  UINT32  Dw0;
  UINT32  Dw7;
  UINT32  Type;
  UINT64  Prdt;
  UINT32  Entries;
  UINT32  Index;
  UINT32  MaxDbc = 0;
  UINT32  Total  = 0;

  mUfsSlotUtrd[Slot] = Utrd;
  mUfsPending |= 1u << Slot;
  UfsIoWatch (Cpu, Utrd);
  if (mUfsDecoded >= UFS_DECODE_BUDGET) {
    return;
  }

  mUfsDecoded++;
  Dw0  = UfsReadDma32 (Utrd);
  Dw7  = UfsReadDma32 (Utrd + 28);
  Ucd  = ((UINT64)UfsReadDma32 (Utrd + 20) << 32) | (UfsReadDma32 (Utrd + 16) & ~0x7FULL);
  if (!UfsDramPa (Ucd)) {
    Log (Cpu, "ufs req slot %d: utrd dw0 %x ucd %x not in DRAM", (UINT64)Slot, (UINT64)Dw0, Ucd);
    return;
  }

  Type    = UfsReadDma8 (Ucd) & 0x3F;
  Entries = Dw7 & 0xFFFF;
  Prdt    = Ucd + (Dw7 >> 16) * 4;
  for (Index = 0; Index < Entries && Index < 256; Index++) {
    UINT32  Dbc = (UfsReadDma32 (Prdt + Index * 16 + 12) & 0x3FFFF) + 1;

    Total += Dbc;
    if (Dbc > MaxDbc) {
      MaxDbc = Dbc;
    }
  }

  if (Type == 0x01) {
    if (UFS_VERBOSE) {
      Log (Cpu, "ufs req slot %d: SCSI lun %x flags %x exp %x cdb %s | dd %x prdt %d entries, %x bytes, largest %x",
           (UINT64)Slot, (UINT64)UfsReadDma8 (Ucd + 2), (UINT64)UfsReadDma8 (Ucd + 1),
           ((UINT64)UfsReadDma8 (Ucd + 12) << 24) | ((UINT64)UfsReadDma8 (Ucd + 13) << 16) |
           ((UINT64)UfsReadDma8 (Ucd + 14) << 8) | UfsReadDma8 (Ucd + 15),
           UfsHex (Hex, Ucd + 16, 16), (UINT64)((Dw0 >> 25) & 3), (UINT64)Entries, (UINT64)Total, (UINT64)MaxDbc);
    }
  } else {
    UINT32  Dw6 = UfsReadDma32 (Utrd + 24);

    // Linux gives every request a 512-byte response area (ALIGNED_UPIU_SIZE); a query response that does not fit
    // what storufs reserves ends in OCS 4 on this host. Widen it when the request has no PRDT behind it.
    if ((Type == 0x16) && (Entries == 0) && ((Dw6 & 0xFFFF) < 0x80) && (((Dw6 >> 16) * 4 + 0x200) <= 0x1000)) {
      *(volatile UINT32 *)(UINTN)(Utrd + 24) = (Dw6 & 0xFFFF0000) | 0x80;
      __asm__ volatile ("dc civac, %0\n dsb sy" : : "r" ((Utrd + 24) & ~63ULL) : "memory");
      Log (Cpu, "ufs req slot %d: response length %x dwords (offset %x) widened to 80", (UINT64)Slot,
           (UINT64)(Dw6 & 0xFFFF), (UINT64)(Dw6 >> 16));
    } else {
      if (UFS_VERBOSE) {
        Log (Cpu, "ufs req slot %d: dw6 %x dw7 %x", (UINT64)Slot, (UINT64)Dw6, (UINT64)Dw7);
      }
    }

    if (UFS_VERBOSE) {
      Log (Cpu, "ufs req slot %d: upiu %x: %s | prdt %d", (UINT64)Slot, (UINT64)Type, UfsHex (Hex, Ucd, 16),
           (UINT64)Entries);
    }
    if (UFS_VERBOSE) {
      Log (Cpu, "ufs req slot %d:   +16: %s", (UINT64)Slot, UfsHex (Hex, Ucd + 16, 16));
    }
  }
}

STATIC
VOID
UfsDecodeCompletion (
  UINTN   Cpu,
  UINT32  Slot
  )
{
  CHAR8   Hex[3 * 16 + 1];
  UINT64  Utrd = mUfsSlotUtrd[Slot];
  UINT64  Ucd;
  UINT64  Rsp;
  UINT32  Dw6;
  UINT32  Dw7;
  UINT64  Data;
  UINT32  Type;

  mUfsPending &= ~(1u << Slot);
  UfsShadowComplete (Cpu, Slot);
  if (mUfsDecoded >= UFS_DECODE_BUDGET) {
    return;
  }

  mUfsDecoded++;
  Ucd = ((UINT64)UfsReadDma32 (Utrd + 20) << 32) | (UfsReadDma32 (Utrd + 16) & ~0x7FULL);
  Dw6 = UfsReadDma32 (Utrd + 24);
  Dw7 = UfsReadDma32 (Utrd + 28);
  Rsp = Ucd + (Dw6 >> 16) * 4;
  if (!UfsDramPa (Rsp)) {
    return;
  }

  Type = UfsReadDma8 (Rsp) & 0x3F;
  if (!UFS_VERBOSE && ((UfsReadDma32 (Utrd + 8) & 0xFF) == 0) && ((Type != 0x21) || (UfsReadDma8 (Rsp + 7) == 0))) {
    return;                                                  // OCS success, status GOOD
  }

  Log (Cpu, "ufs done slot %d: ocs %x rsp %s", (UINT64)Slot, (UINT64)(UfsReadDma32 (Utrd + 8) & 0xFF),
       UfsHex (Hex, Rsp, 16));
  if (Type == 0x21) {                                       // RESPONSE: sense data when the status is not GOOD
    if (UfsReadDma8 (Rsp + 7) != 0) {
      Log (Cpu, "ufs done slot %d:   sense %s", (UINT64)Slot, UfsHex (Hex, Rsp + 32, 16));
    }

    if (((Dw7 & 0xFFFF) != 0) && UfsDramPa (Ucd + (Dw7 >> 16) * 4)) {
      Data = ((UINT64)UfsReadDma32 (Ucd + (Dw7 >> 16) * 4 + 4) << 32) | UfsReadDma32 (Ucd + (Dw7 >> 16) * 4);
      if (UfsDramPa (Data)) {
        Log (Cpu, "ufs done slot %d:   data %s", (UINT64)Slot, UfsHex (Hex, Data, 16));
      }
    }
  } else {
    Log (Cpu, "ufs done slot %d:   +16: %s", (UINT64)Slot, UfsHex (Hex, Rsp + 16, 16));
  }
}

STATIC
UINT32
UfsReadDma8 (
  UINT64  Pa
  )
{
  return (UfsReadDma32 (Pa & ~3ULL) >> ((Pa & 3) * 8)) & 0xFF;
}

//
// The Exynos host takes PRDT entries of at most 4 KiB that do not cross a 4 KiB boundary (Linux: PRDT_ENTRY_SIZE 12
// and ALIGN_SG_WITH_PAGE_SIZE); storufs builds entries as large as the buffer's physical runs. A request whose table
// needs splitting is moved to a command descriptor of the monitor's own (storufs' memory is never written past what
// it owns): the command UPIU is copied, the table is rebuilt in 4 KiB pieces, and the response area is 512 bytes.
// When the host completes the request, the response is copied back to storufs' descriptor and its UTRD restored.
//
#define SHADOW_CMD        0x000
#define SHADOW_RSP        0x200
#define SHADOW_PRDT       0x400
#define SHADOW_PRDT_MAX   512
#define SHADOW_SIZE       (SHADOW_PRDT + SHADOW_PRDT_MAX * 16)

typedef struct {
  UINT64  Utrd;                                               // the slot's UTRD
  UINT32  Dw[4];                                              // storufs' UTRD dwords 4-7
  UINT64  Prdt;                                               // storufs' PRDT (bounced requests)
  UINT32  Entries;
  UINT32  Bounce;                                             // 0: none, 1: read (copy out at the end), 2: write
} UFS_SHADOW;

STATIC UINT8       mShadowUcd[32][SHADOW_SIZE] __attribute__ ((aligned (4096)));
STATIC UFS_SHADOW  mShadow[32];
STATIC UINT32      mShadowActive;                             // slots running on a shadow descriptor
STATIC UINT32      mShadowLogged;
STATIC UINT64      mShadowCount;

STATIC
VOID
UfsCleanRange (
  UINT64  Pa,
  UINT64  Length
  )
{
  UINT64  Line;

  for (Line = Pa & ~63ULL; Line < Pa + Length; Line += 64) {
    __asm__ volatile ("dc civac, %0" : : "r" (Line) : "memory");
  }

  __asm__ volatile ("dsb sy" : : : "memory");
}

//
// The host also mishandles PRDT entries that do not start on a 4 KiB boundary or are shorter than 4 KiB (but the
// last): it moves a whole 4 KiB for them. The memory manager makes exactly such tables when it pages in an image
// whose sections are 512-byte aligned in the file (a 4 KiB sector read whose first 0x400 bytes go to a dummy page
// at +0xC00): ntdll's pages arrived 0xC00 bytes late (bugcheck 0x6B, CFG table check). Such a request runs on a
// page-aligned bounce buffer of the slot's; reads are copied out to storufs' table when the request completes.
//
#define BOUNCE_SIZE       0x40000
STATIC UINT8       mBounce[32][BOUNCE_SIZE] __attribute__ ((aligned (4096)));
STATIC UINT32      mBounceLogged;
STATIC UINT64      mBounceCount;
STATIC UINT32      mBounceBigLogged;

STATIC
VOID
UfsBounceCopy (
  UINT64   Prdt,
  UINT32   Entries,
  UINT8    *Bounce,
  BOOLEAN  ToBounce
  )
{
  UINT32  Index;
  UINT64  Done = 0;

  for (Index = 0; Index < Entries; Index++) {
    UINT64  Address = ((UINT64)UfsReadDma32 (Prdt + Index * 16 + 4) << 32) | UfsReadDma32 (Prdt + Index * 16);
    UINT64  Length  = (UfsReadDma32 (Prdt + Index * 16 + 12) & 0x3FFFF) + 1;
    UINT64  At;

    if (Done + Length > BOUNCE_SIZE) {
      return;
    }

    if (((Address | Length | Done) & 7) == 0) {
      for (At = 0; At < Length; At += 8) {
        if (ToBounce) {
          *(UINT64 *)(Bounce + Done + At) = *(volatile UINT64 *)(UINTN)(Address + At);
        } else {
          *(volatile UINT64 *)(UINTN)(Address + At) = *(UINT64 *)(Bounce + Done + At);
        }
      }
    } else {
      for (At = 0; At < Length; At++) {
        if (ToBounce) {
          Bounce[Done + At] = *(volatile UINT8 *)(UINTN)(Address + At);
        } else {
          *(volatile UINT8 *)(UINTN)(Address + At) = Bounce[Done + At];
        }
      }
    }

    if (!ToBounce) {
      UfsCleanRange (Address, Length);
    }

    Done += Length;
  }
}

STATIC
VOID
UfsShadowRequest (
  UINTN   Cpu,
  UINT64  List,
  UINT32  Slot
  )
{
  UINT64  Utrd    = List + Slot * 32;
  UINT32  Dw4     = UfsReadDma32 (Utrd + 16);
  UINT32  Dw5     = UfsReadDma32 (Utrd + 20);
  UINT32  Dw6     = UfsReadDma32 (Utrd + 24);
  UINT32  Dw7     = UfsReadDma32 (Utrd + 28);
  UINT64  Ucd     = ((UINT64)Dw5 << 32) | (Dw4 & ~0x7FULL);
  UINT32  Entries = Dw7 & 0xFFFF;
  UINT64  Prdt    = Ucd + (Dw7 >> 16) * 4;
  UINT8   *S      = mShadowUcd[Slot];
  UINT32  *P      = (UINT32 *)(S + SHADOW_PRDT);
  UINT64  ShadowPa = (UINT64)(UINTN)S;
  UINT32  Count   = 0;
  UINT32  Index;
  BOOLEAN Split   = FALSE;
  BOOLEAN Odd     = FALSE;
  UINT64  Total   = 0;
  UINT32  Bounce  = 0;

  if ((Entries == 0) || ((mShadowActive & (1u << Slot)) != 0)) {
    return;
  }

  for (Index = 0; Index < Entries; Index++) {
    UINT64  Address = ((UINT64)UfsReadDma32 (Prdt + Index * 16 + 4) << 32) | UfsReadDma32 (Prdt + Index * 16);
    UINT64  Length  = (UfsReadDma32 (Prdt + Index * 16 + 12) & 0x3FFFF) + 1;

    if (((Address & 0xFFF) != 0) || (((Length & 0xFFF) != 0) && (Index != Entries - 1))) {
      Odd = TRUE;
    }

    Total += Length;
  }

  if (Odd) {
    UINT32  Flags = UfsReadDma8 (Ucd + 1);                    // command UPIU flags: 0x40 read, 0x20 write

    if ((Total > BOUNCE_SIZE) || ((Flags & 0x60) == 0) || ((Flags & 0x60) == 0x60)) {
      if (mBounceLogged++ < 20) {
        Log (Cpu, "ufs bounce slot %d: not possible (%x bytes, flags %x), left as it is", (UINT64)Slot, Total,
             (UINT64)Flags);
      }
    } else {
      UINT64  Off;

      Bounce = ((Flags & 0x40) != 0) ? 1 : 2;
      if (Bounce == 2) {
        UfsBounceCopy (Prdt, Entries, mBounce[Slot], TRUE);
      }

      UfsCleanRange ((UINT64)(UINTN)mBounce[Slot], Total);    // clean + invalidate: no line of it is written back later
      for (Off = 0; Off < Total; Off += 0x1000) {
        UINT64  Piece   = ((Total - Off) < 0x1000) ? (Total - Off) : 0x1000;
        UINT64  Address = (UINT64)(UINTN)mBounce[Slot] + Off;

        P[Count * 4]     = (UINT32)Address;
        P[Count * 4 + 1] = (UINT32)(Address >> 32);
        P[Count * 4 + 2] = 0;
        P[Count * 4 + 3] = (UINT32)(Piece - 1);
        Count++;
      }

      mBounceCount++;
      if ((Total >= 0x1000) ? (mBounceBigLogged++ < 40) : (mBounceLogged++ < 20)) {
        if (UFS_VERBOSE) {
          Log (Cpu, "ufs bounce slot %d: %s %x bytes, %d entries (first %x len %x) -> %d pages", (UINT64)Slot,
               (Bounce == 1) ? "read" : "write", Total, (UINT64)Entries, (UINT64)UfsReadDma32 (Prdt),
               (UINT64)(UfsReadDma32 (Prdt + 12) & 0x3FFFF) + 1, (UINT64)Count);
        }
      }

      Split   = TRUE;
      Entries = 0;                                            // the table is built: skip the splitting loop
    }
  }

  for (Index = 0; Index < Entries; Index++) {
    UINT64  Address = ((UINT64)UfsReadDma32 (Prdt + Index * 16 + 4) << 32) | UfsReadDma32 (Prdt + Index * 16);
    UINT64  Left    = (UfsReadDma32 (Prdt + Index * 16 + 12) & 0x3FFFF) + 1;

    while (Left != 0) {
      UINT64  Piece = 0x1000 - (Address & 0xFFF);

      if (Piece > Left) {
        Piece = Left;
      }

      if (Piece != Left) {
        Split = TRUE;
      }

      if (Count == SHADOW_PRDT_MAX) {
        Log (Cpu, "ufs shadow slot %d: more than %d pieces, left as it is", (UINT64)Slot, (UINT64)SHADOW_PRDT_MAX);
        return;
      }

      P[Count * 4]     = (UINT32)Address;
      P[Count * 4 + 1] = (UINT32)(Address >> 32);
      P[Count * 4 + 2] = 0;
      P[Count * 4 + 3] = (UINT32)(Piece - 1);
      Count++;
      Address += Piece;
      Left    -= Piece;
    }
  }

  if (!Split) {
    return;
  }

  // the command UPIU (a SCSI command has no data segment: 32 bytes), an empty response area, the new table
  for (Index = 0; Index < 32; Index += 4) {
    *(UINT32 *)(S + SHADOW_CMD + Index) = UfsReadDma32 (Ucd + Index);
  }

  for (Index = 0; Index < 0x200; Index += 8) {
    *(UINT64 *)(S + SHADOW_RSP + Index) = 0;
  }

  UfsCleanRange (ShadowPa, SHADOW_PRDT + Count * 16);

  mShadow[Slot].Utrd  = Utrd;
  mShadow[Slot].Dw[0] = Dw4;
  mShadow[Slot].Dw[1] = Dw5;
  mShadow[Slot].Dw[2] = Dw6;
  mShadow[Slot].Dw[3] = Dw7;
  mShadow[Slot].Prdt  = Ucd + (Dw7 >> 16) * 4;
  mShadow[Slot].Entries = Dw7 & 0xFFFF;
  mShadow[Slot].Bounce  = Bounce;
  mShadowActive      |= 1u << Slot;
  mShadowCount++;

  *(volatile UINT32 *)(UINTN)(Utrd + 16) = (UINT32)ShadowPa | (Dw4 & 0x7F);
  *(volatile UINT32 *)(UINTN)(Utrd + 20) = (UINT32)(ShadowPa >> 32);
  *(volatile UINT32 *)(UINTN)(Utrd + 24) = ((SHADOW_RSP / 4) << 16) | (0x200 / 4);
  *(volatile UINT32 *)(UINTN)(Utrd + 28) = ((SHADOW_PRDT / 4) << 16) | Count;
  UfsCleanRange (Utrd, 32);
  if (mShadowLogged++ < 30) {
    if (UFS_VERBOSE) {
      Log (Cpu, "ufs shadow slot %d: %d entries -> %d pieces (descriptor %x -> %x)", (UINT64)Slot, (UINT64)Entries,
           (UINT64)Count, Ucd, ShadowPa);
    }
  }
}

STATIC
VOID
UfsShadowComplete (
  UINTN   Cpu,
  UINT32  Slot
  )
{
  UFS_SHADOW  *Sh = &mShadow[Slot];
  UINT8       *S  = mShadowUcd[Slot];
  UINT64      Ucd;
  UINT64      Rsp;
  UINT32      Length;
  UINT32      Index;

  if ((mShadowActive & (1u << Slot)) == 0) {
    return;
  }

  mShadowActive &= ~(1u << Slot);
  if (Sh->Bounce == 1) {                                      // a bounced read: drop stale lines, copy it out
    UINT8   *B = mBounce[Slot];
    UINT64  Off;

    for (Off = 0; Off < BOUNCE_SIZE; Off += 64) {
      __asm__ volatile ("dc ivac, %0" : : "r" ((UINT64)(UINTN)(B + Off)) : "memory");
    }

    __asm__ volatile ("dsb sy" : : : "memory");
    UfsBounceCopy (Sh->Prdt, Sh->Entries, B, FALSE);
  }

  Sh->Bounce = 0;
  Ucd    = ((UINT64)Sh->Dw[1] << 32) | (Sh->Dw[0] & ~0x7FULL);
  Rsp    = Ucd + (Sh->Dw[2] >> 16) * 4;
  Length = (Sh->Dw[2] & 0xFFFF) * 4;
  if (Length > 0x200) {
    Length = 0x200;
  }

  // the host wrote the response to memory: drop any stale lines before reading it
  for (Index = 0; Index < 0x200; Index += 64) {
    __asm__ volatile ("dc ivac, %0" : : "r" ((UINT64)(UINTN)(S + SHADOW_RSP + Index)) : "memory");
  }

  __asm__ volatile ("dsb sy" : : : "memory");
  for (Index = 0; Index < Length; Index += 4) {
    *(volatile UINT32 *)(UINTN)(Rsp + Index) = *(volatile UINT32 *)(S + SHADOW_RSP + Index);
  }

  UfsCleanRange (Rsp, Length);
  *(volatile UINT32 *)(UINTN)(Sh->Utrd + 16) = Sh->Dw[0];
  *(volatile UINT32 *)(UINTN)(Sh->Utrd + 20) = Sh->Dw[1];
  *(volatile UINT32 *)(UINTN)(Sh->Utrd + 24) = Sh->Dw[2];
  *(volatile UINT32 *)(UINTN)(Sh->Utrd + 28) = Sh->Dw[3];
  UfsCleanRange (Sh->Utrd, 32);
  if (mShadowLogged < 30) {
    mShadowLogged++;
    if (UFS_VERBOSE) {
      Log (Cpu, "ufs shadow slot %d: done, ocs %x, response %x", (UINT64)Slot, (UINT64)(UfsReadDma32 (Sh->Utrd + 8) & 0xFF),
           (UINT64)UfsReadDma32 (Rsp));
    }
  }
}

STATIC
VOID
UfsSetNexus (
  UINTN   Cpu,
  UINT32  Slots
  )
{
  volatile UINT32  *Nexus = (volatile UINT32 *)(UINTN)UFS_VS_NEXUS;
  UINT64           List;
  UINT64           Ucd;
  UINT64           Gib;
  UINT32           Type;
  UINT32           Bits;
  UINT32           Slot;

  List = ((UINT64)*(volatile UINT32 *)(UINTN)UFSHCI_UTRLBAU << 32) | *(volatile UINT32 *)(UINTN)UFSHCI_UTRLBA;
  Bits = *Nexus;
  for (Slot = 0; Slot < 32; Slot++) {
    if ((Slots & (1u << Slot)) == 0) {
      continue;
    }

    Ucd = 0;
    Type = 0xFF;
    Gib = (List + Slot * 32) >> 30;
    if (((Gib >= 2) && (Gib < 4)) || ((Gib >= 34) && (Gib < 42))) {
      Ucd = ((UINT64)UfsReadDma32 (List + Slot * 32 + 20) << 32) | (UfsReadDma32 (List + Slot * 32 + 16) & ~0x7FULL);
      Gib = Ucd >> 30;
      if (((Gib >= 2) && (Gib < 4)) || ((Gib >= 34) && (Gib < 42))) {
        Type = UfsReadDma32 (Ucd) & 0x3F;                 // byte 0 of the command UPIU: transaction type
        if (Type == 0x01) {
          UfsShadowRequest (Cpu, List, Slot);
        }

        UfsDecodeRequest (Cpu, Slot, List + Slot * 32);
      }
    }

    if (Type == 0x01) {                                     // COMMAND (SCSI)
      Bits |= 1u << Slot;
    } else {
      Bits &= ~(1u << Slot);                                // NOP OUT, QUERY REQUEST, ...
    }

    if (mNexusLogged < 40) {
      mNexusLogged++;
      if (UFS_VERBOSE) {
        Log (Cpu, "ufs virt: slot %d upiu type %x (ucd %x): nexus %s", (UINT64)Slot, (UINT64)Type, Ucd,
             (Type == 0x01) ? "scsi" : "not scsi");
      }
    }
  }

  *Nexus = Bits;
  __asm__ volatile ("dsb sy" : : : "memory");
}

STATIC UINT32  mHibernLogged;
STATIC UINT32  mUicLogged;
STATIC UINT32  mIeLogged;

STATIC
BOOLEAN
UfsVirtual (
  UINTN   Cpu,
  UINT64  Ipa,
  UINT32  Write,
  UINT64  *Value
  )
{
  UINT32  Cmd;
  UINT32  Attr;

  // past the standard UFSHCI registers (storufs' Qualcomm path: vendor registers, and its PHY at +0x3000; on Exynos
  // the vendor HCI, UniPro and CPort blocks the firmware set up): writes are dropped, reads give 0 (both logged)
  if ((Ipa >= 0x13200200ULL) && (Ipa < 0x13210000ULL)) {
    if (Write) {
      Log (Cpu, "ufs virt: write %x to Qualcomm-only offset %x dropped", *Value, Ipa - 0x13200000ULL);
    } else {
      *Value = 0;
    }

    return TRUE;
  }

  switch (Ipa) {
    case UFSHCI_HCE:
      if (!Write) {
        *Value = mVHce;
        return TRUE;
      }

      mVHce = (UINT32)*Value & 1;
      if (mVHce == 0) {
        UINT32  Slot;

        // what was under way when the OS gave up: the host's own view and the monitor's
        Log (Cpu, "ufs virt: reset with pending %x shadow %x; host doorbell %x utrlcnr %x is %x", (UINT64)mUfsPending,
             (UINT64)mShadowActive, (UINT64)*(volatile UINT32 *)(UINTN)UFSHCI_UTRLDBR,
             (UINT64)*(volatile UINT32 *)(UINTN)0x13200064ULL, (UINT64)*(volatile UINT32 *)(UINTN)UFSHCI_IS);
        Log (Cpu, "ufs virt:   hcs %x ie %x virtual is %x, requests so far %d", (UINT64)*(volatile UINT32 *)(UINTN)0x13200030ULL,
             (UINT64)*(volatile UINT32 *)(UINTN)0x13200024ULL, (UINT64)mVIs, mShadowCount);
        for (Slot = 0; Slot < 32; Slot++) {
          if (((mUfsPending | mShadowActive) & (1u << Slot)) != 0) {
            UINT32  *U = (UINT32 *)(VOID *)mShadowUcd[Slot];

            Log (Cpu, "ufs virt:   slot %d: shadow upiu %x %x %x %x cdb %x %x", (UINT64)Slot, (UINT64)U[0], (UINT64)U[1],
                 (UINT64)U[2], (UINT64)U[3], (UINT64)U[4], (UINT64)U[5]);
            Log (Cpu, "ufs virt:   slot %d: bounce %d entries %d utrd %x dw %x %x", (UINT64)Slot, (UINT64)mShadow[Slot].Bounce,
                 (UINT64)mShadow[Slot].Entries, mShadow[Slot].Utrd, (UINT64)mShadow[Slot].Dw[0], (UINT64)mShadow[Slot].Dw[2]);
          }
        }

        *(volatile UINT32 *)(UINTN)UFSHCI_UTRLRSR  = 0;
        *(volatile UINT32 *)(UINTN)UFSHCI_UTMRLRSR = 0;
        *(volatile UINT32 *)(UINTN)UFSHCI_IS       = 0xFFFFFFFF;
        mVIs        = 0;
        mVArg2Valid = 0;
        mUfsPending = 0;
        mShadowActive = 0;
      }

      Log (Cpu, "ufs virt: HCE <- %x (%s)", (UINT64)mVHce, mVHce ? "enable: the link stays up" : "reset: lists stopped");
      return TRUE;

    case UFSHCI_IS:
      if (!Write) {
        *Value = *(volatile UINT32 *)(UINTN)UFSHCI_IS | mVIs;
        return TRUE;
      }

      mVIs &= ~(UINT32)*Value;
      return FALSE;                                         // the write-1-to-clear goes to the hardware too

    case UFSHCI_UTRLDBR:
      if (Write) {
        UfsSetNexus (Cpu, (UINT32)*Value);
      }

      return FALSE;

    case UFSHCI_ARG2:
      if (!Write && mVArg2Valid) {
        *Value = mVArg2;
        return TRUE;
      }

      return FALSE;

    case UFSHCI_UICCMD:
      if (!Write) {
        return FALSE;
      }

      Cmd  = (UINT32)*Value & 0xFF;
      Attr = (*(volatile UINT32 *)(UINTN)UFSHCI_ARG1 >> 16) & 0xFFFF;
      if (Cmd == 0x16) {                                    // DME_LINKSTARTUP
        mVIs       |= IS_UCCS;
        mVArg2      = 0;
        mVArg2Valid = 1;
        Log (Cpu, "ufs virt: DME_LINKSTARTUP done (the firmware's link: HCS %x)", (UINT64)*(volatile UINT32 *)(UINTN)UFSHCI_HCS);
        return TRUE;
      }

      if ((Cmd == 0x02) && (Attr == 0x1571)) {              // DME_SET PA_PWRMODE
        mVIs       |= IS_UCCS | IS_UPMS;
        mVArg2      = 0;
        mVArg2Valid = 1;
        Log (Cpu, "ufs virt: DME_SET PA_PWRMODE %x done (the link stays in the firmware's mode)",
             (UINT64)*(volatile UINT32 *)(UINTN)(UFSHCI_ARG1 + 8));
        return TRUE;
      }

      if (((Cmd == 0x17) || (Cmd == 0x18)) ? (mHibernLogged++ < 6) : (mUicLogged++ < 100)) {
        Log (Cpu, "ufs uic: cmd %x arg1 %x arg3 %x goes to the host", (UINT64)Cmd,
             (UINT64)*(volatile UINT32 *)(UINTN)UFSHCI_ARG1, (UINT64)*(volatile UINT32 *)(UINTN)(UFSHCI_ARG1 + 8));
      }

      mVArg2Valid = 0;
      return FALSE;

    case UFSHCI_IE:
      if (Write && (mIeLogged++ < 60)) {
        Log (Cpu, "ufs virt: IE <- %x (pending %x)", *Value, (UINT64)mUfsPending);
      }

      return FALSE;

    default:
      return FALSE;
  }
}

//
// Lost completion interrupts. The Exynos host sometimes finishes requests (doorbell bit clear, UTRLCNR bit set)
// without IS.UTRCS, so its level interrupt (INTID 498) never rises and storufs, which only looks at UTRLCNR from its
// interrupt DPC, waits for its 40 s request timeout and resets the host (r6: 75 s, r7: 25 s; storufs' recovery after
// that reset fails and ends in DPC_WATCHDOG_VIOLATION). Seen from idle cores' WFI traps, at most once a millisecond:
// requests finished for over 2 ms with IS.UTRCS clear get a virtual UTRCS (so storufs' ISR claims the interrupt)
// and INTID 498 set pending at the distributor (a level interrupt pended by software is no longer pending once
// acknowledged). Then at least 5 ms until the next.
//
#define GICD_BASE        0x10400000ULL
#define UFS_INTID        498
#define IS_UTRCS         (1u << 0)
STATIC UINT64  mLostCheck;
STATIC UINT64  mLostSince;
STATIC UINT64  mLostKick;
STATIC UINT32  mLostKicks;

STATIC
VOID
UfsLostCompletionCheck (
  UINTN   Cpu,
  UINT64  Now
  )
{
  UINT32  Lost;

  if ((mUfsPending == 0) || (mVHce == 0) || (Now - mLostCheck < CNT_FREQ / 1000)) {
    return;
  }

  mLostCheck = Now;
  Lost = mUfsPending & *(volatile UINT32 *)(UINTN)UFSHCI_UTRLCNR & ~*(volatile UINT32 *)(UINTN)UFSHCI_UTRLDBR;
  if ((Lost == 0) || ((*(volatile UINT32 *)(UINTN)UFSHCI_IS & IS_UTRCS) != 0) || ((mVIs & IS_UTRCS) != 0) ||
      ((*(volatile UINT32 *)(UINTN)UFSHCI_IE & IS_UTRCS) == 0))
  {
    mLostSince = 0;
    return;
  }

  if (mLostSince == 0) {
    mLostSince = Now;
    return;
  }

  if ((Now - mLostSince < CNT_FREQ / 500) || (Now - mLostKick < CNT_FREQ / 200)) {
    return;
  }

  // r8 raised INTID 498 at the distributor here (and a virtual UTRCS): Windows stopped with INTERRUPT_EXCEPTION_NOT_
  // HANDLED (3D) at 8.7 s. Now only logged; Woa64Ufs polls instead.
  mLostKick  = Now;
  mLostSince = 0;
  if (mLostKicks++ < 40) {
    Log (Cpu, "ufs lost completion: slots %x finished without IS.UTRCS (%d so far)", (UINT64)Lost, (UINT64)mLostKicks);
  }
}

//
// Every summary (5 s): requests the host finished (doorbell clear, UTRLCNR set) that the OS has not collected since
// the last summary. That is a lost completion interrupt: log what the OS would have seen.
//
VOID
UfsStallCheck (
  UINTN  Cpu
  )
{
  STATIC UINT32  Last;
  STATIC UINT32  Logged;
  UINT32         Pending = mUfsPending;

  if ((Pending != 0) && (Pending == Last) && (Logged < 40)) {
    Logged++;
    Log (Cpu, "ufs stall: pending %x for 5 s; host doorbell %x utrlcnr %x is %x ie %x (virtual is %x) hcs %x",
         (UINT64)Pending, (UINT64)*(volatile UINT32 *)(UINTN)UFSHCI_UTRLDBR,
         (UINT64)*(volatile UINT32 *)(UINTN)UFSHCI_UTRLCNR, (UINT64)*(volatile UINT32 *)(UINTN)UFSHCI_IS,
         (UINT64)*(volatile UINT32 *)(UINTN)UFSHCI_IE, (UINT64)mVIs, (UINT64)*(volatile UINT32 *)(UINTN)UFSHCI_HCS);
  }

  Last = Pending;
}

STATIC
VOID
UfsFlushRepeat (
  UINTN  Cpu
  )
{
  UFS_LAST  *L = &mUfsLast[Cpu];

  if ((L->Repeat != 0) && (UFS_LOG_BUDGET != 0)) {
    Log (Cpu, "ufs   ... same %c %x = %x repeated %d times", (UINT64)(L->Write ? 'W' : 'R'), L->Ipa, L->Value,
         (UINT64)L->Repeat);
    L->Repeat = 0;
  }
}

STATIC
VOID
HandleDataAbort (
  EL2_FRAME  *F,
  UINTN      Cpu,
  UINT64     Esr
  )
{
  UINT64    Ipa   = ((READ_SYSREG (hpfar_el2) >> 4) << 12) | (READ_SYSREG (far_el2) & 0xFFF);
  UINT32    Iss   = (UINT32)(Esr & 0x1FFFFFF);
  UINT32    Size  = 1u << ((Iss >> 22) & 3);
  UINT32    Rt    = (Iss >> 16) & 0x1F;
  UINT32    Write = (Iss >> 6) & 1;
  UINT64    Value = 0;
  UFS_LAST  *L    = &mUfsLast[Cpu];
  UINT32    Insn  = 0;
  UINT64    Pa;

  PlannedReset (Cpu);

  if (((Iss & (1u << 24)) == 0) || !UfsTrapped (Ipa)) {
    // no syndrome (pair, writeback, ...) or not a UFS page: cannot be emulated -- log and skip the instruction
    if (GuestPa (F->Elr, &Pa)) {
      Insn = *(volatile UINT32 *)(UINTN)Pa;
    }

    if (mCoreSlot[Cpu].Other++ < OTHER_BUDGET) {
      Log (Cpu, "stage-2 abort not emulated: ESR %x IPA %x pc %x insn %x: skipped", Esr, Ipa, F->Elr, (UINT64)Insn);
    }

    F->Elr += 4;
    return;
  }

  if (Write) {
    Value = (Rt == 31) ? 0 : F->X[Rt];
    if (Size < 8) {
      Value &= (1ULL << (Size * 8)) - 1;
    }

    if ((Size != 4) || !UfsVirtual (Cpu, Ipa, Write, &Value)) {
      switch (Size) {
        case 1: *(volatile UINT8 *)(UINTN)Ipa = (UINT8)Value; break;
        case 2: *(volatile UINT16 *)(UINTN)Ipa = (UINT16)Value; break;
        case 4: *(volatile UINT32 *)(UINTN)Ipa = (UINT32)Value; break;
        default: *(volatile UINT64 *)(UINTN)Ipa = Value; break;
      }

      __asm__ volatile ("dsb sy" : : : "memory");
    }
  } else if ((Size != 4) || !UfsVirtual (Cpu, Ipa, Write, &Value)) {
    switch (Size) {
      case 1: Value = *(volatile UINT8 *)(UINTN)Ipa; break;
      case 2: Value = *(volatile UINT16 *)(UINTN)Ipa; break;
      case 4: Value = *(volatile UINT32 *)(UINTN)Ipa; break;
      default: Value = *(volatile UINT64 *)(UINTN)Ipa; break;
    }
  }

  if (!Write) {
    // a request is seen completed when the OS reads the doorbell (its bit clear) or, as storufs 15254 does, the
    // UFSHCI 3.0 completion notification register UTRLCNR (+0x64, its bit set)
    if (((Ipa == 0x13200058ULL) && ((mUfsPending & ~(UINT32)Value) != 0)) ||
        ((Ipa == 0x13200064ULL) && ((mUfsPending & (UINT32)Value) != 0)))
    {
      UINT32  Done = (Ipa == 0x13200058ULL) ? (mUfsPending & ~(UINT32)Value) : (mUfsPending & (UINT32)Value);
      UINT32  Slot;

      for (Slot = 0; Slot < 32; Slot++) {
        if (Done & (1u << Slot)) {
          UfsDecodeCompletion (Cpu, Slot);
        }
      }
    }

    if (Rt != 31) {
      UINT64  Out = Value;

      if (((Iss >> 21) & 1) && (Size < 8) && ((Value >> (Size * 8 - 1)) & 1)) {   // SSE: sign-extend
        Out |= ~((1ULL << (Size * 8)) - 1);
      }

      if (((Iss >> 15) & 1) == 0) {                        // SF clear: a W register
        Out &= 0xFFFFFFFFULL;
      }

      F->X[Rt] = Out;
    }
  }

  F->Elr += 4;
  mUfsTotal++;
  if ((L->Ipa == Ipa) && (L->Write == Write) && (L->Value == Value) && (L->Pc == F->Elr - 4)) {
    L->Repeat++;
    return;
  }

  // storufs' poll loop (IS, IE, UTRLDBR, UTMRLDBR, and IS clears): logged only when the value changes
  {
    UINT32  Poll = 0xFF;

    switch (Ipa) {
      case 0x13200020ULL: Poll = Write ? 4 : 0; break;
      case 0x13200024ULL: Poll = Write ? 0xFF : 1; break;
      case 0x13200058ULL: Poll = Write ? 0xFF : 2; break;
      case 0x13200078ULL: Poll = Write ? 0xFF : 3; break;
      default: break;
    }

    if (Poll != 0xFF) {
      if (mPollLast[Poll] == Value + 1) {
        return;
      }

      mPollLast[Poll] = Value + 1;
    }
  }

  if (mUfsLogged < UFS_LOG_BUDGET) {
    UfsFlushRepeat (Cpu);
    mUfsLogged++;
    Log (Cpu, "ufs %c%d %x = %x pc %x va %x", (UINT64)(Write ? 'W' : 'R'), (UINT64)(Size * 8), Ipa, Value, F->Elr - 4,
         READ_SYSREG (far_el2));
    if (mUfsLogged == UFS_LOG_BUDGET) {
      Log (Cpu, "ufs log budget used up: only counted from now on");
    }
  }

  L->Ipa    = Ipa;
  L->Write  = Write;
  L->Value  = Value;
  L->Pc     = F->Elr - 4;
  L->Repeat = 0;
}

//
// The boot CPU's HVC after ExitBootServices: stage 2 on here, and in mEl2Regs for every CPU that starts later
//
STATIC
VOID
Stage2On (
  UINTN  Cpu
  )
{
  UINTN  Index;

  WRITE_SYSREG (vtcr_el2, mEl2Regs.Vtcr);
  WRITE_SYSREG (vttbr_el2, mEl2Regs.Vttbr);
  __asm__ volatile ("isb\n tlbi vmalls12e1is\n dsb ish\n isb" : : : "memory");
  for (Index = 0; Index < 512; Index += 8) {
    CleanLine ((UINT64)(UINTN)&mS2L1[Index]);
    CleanLine ((UINT64)(UINTN)&mS2L2[Index]);
    CleanLine ((UINT64)(UINTN)&mS2L3[Index]);
  }

  mEl2Regs.Hcr |= HCR_VM;
  CleanLine ((UINT64)(UINTN)&mEl2Regs);
  CleanLine ((UINT64)(UINTN)&mEl2Regs + 64);
  __asm__ volatile ("dsb sy" : : : "memory");
  WRITE_SYSREG (hcr_el2, READ_SYSREG (hcr_el2) | HCR_VM);
  __asm__ volatile ("isb" : : : "memory");
  Log (Cpu, "stage 2 on: UFS host registers trapped (VTCR %x, VTTBR %x)", mEl2Regs.Vtcr, mEl2Regs.Vttbr);
}

//
// Entered from El2Monitor.S
//
VOID
Woa64El2Sync (
  EL2_FRAME  *F
  )
{
  UINT64     Esr = READ_SYSREG (esr_el2);
  UINT32     Ec  = (UINT32)(Esr >> 26) & 0x3F;
  UINTN      Cpu = ThisCpu ();
  CORE_SLOT  *Me = &mCoreSlot[Cpu];

  Me->LastElr = F->Elr;
  BpArm (Cpu);                                              // every CPU, at its first trap after ntoskrnl is found
  switch (Ec) {
    case 0x17:                                              // SMC (AArch64): ELR is the SMC itself
    case 0x13:
      HandleSmc (F, Cpu);
      F->Elr += 4;
      break;

    case 0x16:                                              // HVC: ELR is already past it
    case 0x12:
      if ((Esr & 0xFFFF) == HVC_HELLO) {
        Log (Cpu, "monitor live: Windows runs at EL1, traps reach EL2 (from %x)", F->Elr - 4);
        LogDisplay (Cpu, "ReadyToBoot");                   // EL2 tables map all MMIO; the firmware's do not
        F->X[0] = 0;
      } else if ((Esr & 0xFFFF) == HVC_STAGE2) {
        Stage2On (Cpu);
        F->X[0] = 0;
      } else if ((Esr & 0xFFFF) == HVC_WDT_HANDOFF) {
        mWdtWindows = TRUE;
        Log (Cpu, "watchdogs: Woa64Wdt.sys feeds them now (armed %x, from %x); the monitor stops its kicks",
             F->X[0], F->Elr - 4);
        F->X[0] = 0;
      } else if ((Esr & 0xFFFF) == HVC_RESTART_POLL) {
        F->X[0] = mRestartAsked ? 1 : 0;
        if (mRestartAsked && !mRestartTaken) {
          mRestartTaken = TRUE;
          Log (Cpu, "Woa64Wdt.sys took the restart request (from %x)", F->Elr - 4);
        }
      } else if ((Esr & 0xFFFF) == HVC_SERIAL) {
        F->X[0] = (mUsbOsCall != 0) ? ((USB_OS_CALL)(UINTN)mUsbOsCall)(F->X[0], &F->X[0]) : 0;
      } else if ((Esr & 0xFFFF) == HVC_TRACE) {
        STATIC UINT32  mTraceHvcs;
        CHAR8          Tag[5];

        if (mTraceHvcs++ < TRACE_HVC_BUDGET) {
          Tag[0] = (CHAR8)F->X[0];
          Tag[1] = (CHAR8)(F->X[0] >> 8);
          Tag[2] = (CHAR8)(F->X[0] >> 16);
          Tag[3] = (CHAR8)(F->X[0] >> 24);
          Tag[4] = 0;
          Log (Cpu, "trace %s: %x %x (from %x)", Tag, F->X[1], F->X[2], F->Elr - 4);
        }

        F->X[0] = 0;
      } else {
        if (Me->Other < OTHER_BUDGET) {
          Log (Cpu, "hvc #%x x0 %x from %x: NOT_SUPPORTED", Esr & 0xFFFF, F->X[0], F->Elr - 4);
        }

        Me->Other++;
        F->X[0] = (UINT64)-1;
      }

      break;

    case 0x30:                                              // breakpoint from EL1: RtlpExecuteHandlerForException entered
      if (F->Elr == mBp4Va) {                               // IoCreateDevice: the device's name and who creates it
        STATIC UINT32  mDevs;

        if (mDevs < 300) {
          CHAR8  Name[100];

          mDevs++;
          Name[0] = 0;
          if (F->X[2] != 0) {
            GuestUnicode (F->X[2], Name, sizeof (Name));
          }

          if ((Name[0] != 0) && (Name[8] != 'H')) {            // not the unnamed ones, not \Device\HarddiskVolumeN
            Log (Cpu, "IoCreateDevice %s", Name);
          } else {
            mDevs--;
          }
        }
      } else if (F->Elr == mBp5Va) {                        // PsSetCreateProcessNotifyRoutineEx: its return is next
        Log (Cpu, "PsSetCreateProcessNotifyRoutineEx (%x, %x)", F->X[0], F->X[1]);
        LogAddr (Cpu, "  from", F->X[30]);
        mBp5Ret[Cpu] = F->X[30];
        __asm__ volatile ("msr dbgbvr5_el1, %0" : : "r" (F->X[30]));
      } else if ((mBp5Ret[Cpu] != 0) && (F->Elr == mBp5Ret[Cpu])) {
        Log (Cpu, "PsSetCreateProcessNotifyRoutineEx returned %x", F->X[0]);
        mBp5Ret[Cpu] = 0;
        __asm__ volatile ("msr dbgbvr5_el1, %0" : : "r" (mBp5Va));
      } else if ((F->Elr == mBp2Va) || (F->Elr == mBp3Va)) { // a file or device is being opened
        STATIC UINT32  mOpens;

        UINT64         Space = READ_SYSREG (ttbr0_el1) & 0x0000FFFFFFFFF000ULL;

        if (((mWatchState == 2) || (Space == mTraceDtb[0]) || (Space == mTraceDtb[1]) || (Space == mTraceDtb[2]) ||
             (Space == mTraceDtb[3])) && (mOpens < OPEN_LOG_BUDGET)) {
          CHAR8  Name[150];

          mOpens++;
          GuestUnicode (G64 (F->X[2] + 0x10), Name, sizeof (Name));
          Log (Cpu, "open%c %s | root %x access %x space %x", (UINT64)((F->Elr == mBp2Va) ? 'C' : 'O'), Name,
               G64 (F->X[2] + 8), F->X[1], READ_SYSREG (ttbr0_el1) & 0x0000FFFFFFFFF000ULL);
        }
      } else if (F->Elr == mBp1Va) {                        // KeBugCheckEx entered: who calls it
        UINT64  Sp = READ_SYSREG (sp_el0);                  // Windows' kernel runs on SP_EL0 (EL1t)
        UINT64  Fp = F->X[29];
        UINTN   I;

        if (mLcfgLogged < 2) {
          mLcfgLogged++;
          GUEST_MODULE  Module;

          Log (Cpu, "KeBugCheckEx (%x, %x, %x, %x, %x) called from %x, sp %x fp %x", F->X[0], F->X[1], F->X[2],
               F->X[3], F->X[4], F->X[30], Sp, Fp);
          //
          // each address with the image it is in (size and timestamp name the driver): image+offset
          //
          Module.Base = 0;
          Module.Size = 0;
          Module.TimeStamp = 0;
          ModuleOf (Cpu, F->X[30], &Module);
          Log (Cpu, "  caller: image %x size %x timestamp %x + %x", Module.Base, (UINT64)Module.Size,
               (UINT64)Module.TimeStamp, F->X[30] - Module.Base);
          for (I = 0; (I < 16) && (Fp != 0) && ((Fp & 7) == 0); I++) {   // frame records: [fp] = caller fp, [fp+8] = lr
            UINT64  Lr = G64 (Fp + 8);

            Module.Base = 0;
            Module.Size = 0;
            Module.TimeStamp = 0;
            ModuleOf (Cpu, Lr, &Module);
            Log (Cpu, "  frame %d: lr %x: image %x size %x timestamp %x + %x", (UINT64)I, Lr, Module.Base,
                 (UINT64)Module.Size, (UINT64)Module.TimeStamp, Lr - Module.Base);
            Fp = G64 (Fp);
          }
        }
      } else {
        UINT64  Rec  = F->X[0];
        UINT64  Dc   = F->X[3];                             // DISPATCHER_CONTEXT
        UINT32  Code = G32 (Rec);

        UINT64  Ea   = G64 (Rec + 0x10) - mNtBase;

        if ((Code != 0xC00000D8) && (mExcLogged < EXC_LOG_BUDGET) &&    // STATUS_CANT_WAIT: the cache manager's, routine
            !((Ea >= 0x75B000) && (Ea < 0x75E000))) {               // boot-time probe self-test (fefffffffffffffc)
          UINT64  Ctx  = F->X[2];
          UINT64  Addr = G64 (Rec + 0x10);
          UINT64  Pc   = G64 (Ctx + 0x108);
          UINT64  Lr   = G64 (Ctx + 0xF8);
          UINT64  Cpc  = G64 (Dc);
          UINT64  Hnd  = G64 (Dc + 0x30);

          mExcLogged++;
          Log (Cpu, "exception %x flags %x at %x (nt+%x) params %d: %x %x", Code,
               G32 (Rec + 4), Addr, Addr - mNtBase, G32 (Rec + 0x18),
               G64 (Rec + 0x20), G64 (Rec + 0x28));
          Log (Cpu, "  context pc %x (nt+%x) lr %x (nt+%x) sp %x x0 %x x1 %x; frame pc %x (nt+%x) handler %x (nt+%x)",
               Pc, Pc - mNtBase, Lr, Lr - mNtBase, G64 (Ctx + 0x100),
               G64 (Ctx + 8), G64 (Ctx + 0x10), Cpc, Cpc - mNtBase, Hnd, Hnd - mNtBase);
        }
      }

      __asm__ volatile ("msr dbgbcr0_el1, xzr\n msr dbgbcr1_el1, xzr\n msr dbgbcr2_el1, xzr\n msr dbgbcr3_el1, xzr\n msr dbgbcr4_el1, xzr\n msr dbgbcr5_el1, xzr" : : : "memory");   // step over it, then re-arm (EC 0x32)
      {
        UINT64  Mdscr;

        __asm__ volatile ("mrs %0, mdscr_el1" : "=r" (Mdscr));
        __asm__ volatile ("msr mdscr_el1, %0\n isb" : : "r" (Mdscr | 1) : "memory");     // SS
      }
      F->Spsr |= (1ULL << 21);                              // PSTATE.SS: one instruction, then a step exception
      break;

    case 0x3C:                                              // BRK (routed here by MDCR_EL2.TDE): the guest's own, reflect it
      {
        UINT64  Vbar = READ_SYSREG (vbar_el1);
        UINT64  M    = F->Spsr & 0xF;
        UINT64  Off  = (M == 0) ? 0x400 : ((M == 4) ? 0x000 : 0x200);  // EL0; EL1t (Windows' kernel: SP_EL0); EL1h

        WRITE_SYSREG (elr_el1, F->Elr);
        WRITE_SYSREG (spsr_el1, F->Spsr);
        WRITE_SYSREG (esr_el1, Esr);
        F->Elr  = Vbar + Off;
        F->Spsr = 0x3C5;                                    // EL1h, DAIF masked
      }
      break;

    case 0x32:                                              // software step from EL1: the breakpointed instruction ran
      {
        UINT64  Mdscr;

        __asm__ volatile ("mrs %0, mdscr_el1" : "=r" (Mdscr));
        __asm__ volatile ("msr mdscr_el1, %0" : : "r" (Mdscr & ~1ULL));
      }
      F->Spsr &= ~(1ULL << 21);
      if (TRUE) {                                           // the other breakpoints outlive the exception log budget
        __asm__ volatile ("msr dbgbcr0_el1, %0\n msr dbgbcr1_el1, %0\n msr dbgbcr2_el1, %0\n msr dbgbcr3_el1, %0\n msr dbgbcr4_el1, %0\n msr dbgbcr5_el1, %0\n isb" : : "r" (BCR_ON) : "memory");
      } else {
        BpDisarm (Cpu);
      }
      break;

    case 0x01:                                              // WFI
      BpArm (Cpu);
      HandleWfi (F, Cpu);
      F->Elr += 4;
      break;

    case 0x18:                                              // MSR to a trapped register
      HandleMsr (F, Cpu, Esr);
      F->Elr += 4;
      break;

    case 0x24:                                              // data abort from EL1: a stage-2 fault (UFS registers)
      if (!ShadowFault (F, Cpu, Esr, FALSE)) {
        HandleDataAbort (F, Cpu, Esr);
      }

      break;

    case 0x20:                                              // instruction abort from EL1: the shadowed kernel page
      if (!ShadowFault (F, Cpu, Esr, TRUE)) {
        if (Me->Other < OTHER_BUDGET) {
          Log (Cpu, "unexpected instruction abort: ESR %x ELR %x FAR %x: cpu stopped", Esr, F->Elr, READ_SYSREG (far_el2));
        }

        Me->Other++;
        for ( ; ;) {
          __asm__ volatile ("wfi");
        }
      }

      break;

    default:
      if (Me->Other < OTHER_BUDGET) {
        Log (Cpu, "unexpected trap: ESR %x ELR %x FAR %x SPSR %x: skipped", Esr, F->Elr, READ_SYSREG (far_el2), F->Spsr);
      }

      Me->Other++;
      F->Elr += 4;
      break;
  }

  Summary (Cpu);
}

VOID
Woa64El2Async (
  EL2_FRAME  *F
  )
{
  UINTN  Cpu = ThisCpu ();

  Log (Cpu, "unexpected interrupt/SError at EL2 (ESR %x, ELR %x, ISR %x): cpu stopped", READ_SYSREG (esr_el2), F->Elr,
       READ_SYSREG (isr_el1));
  for ( ; ;) {
    __asm__ volatile ("wfe");
  }
}

VOID
Woa64El2Fault (
  EL2_FRAME  *F
  )
{
  UINTN  Cpu = ThisCpu ();

  if (mCoreSlot[Cpu].InFault++ == 0) {
    Log (Cpu, "MONITOR FAULT: ESR %x ELR %x FAR %x: cpu stopped", READ_SYSREG (esr_el2), F->Elr, READ_SYSREG (far_el2));
  }

  for ( ; ;) {
    __asm__ volatile ("wfe");
  }
}

VOID
Woa64El2CpuStarted (
  UINT64  Cpu
  )
{
  CORE_SLOT  *Me = &mCoreSlot[Cpu];

  if ((Me->Wfi == 0) || (Me->Suspend < SUSPEND_BUDGET)) {
    Log ((UINTN)Cpu, "cpu%d at EL1 under the monitor, entering Windows at %x (ctx %x)", Cpu, Me->Entry, Me->Context);
  }
}

//
// Boot time
//
STATIC
VOID
BuildEl2State (
  VOID
  )
{
  UINTN   Index;
  UINT64  Block;

  // 39-bit identity map in 1 GiB blocks: MMIO (0-2 GiB) as Device-nGnRnE, DRAM (2-4 GiB, 34-42 GiB) normal WB,
  // nothing else. AF, AP[1] (RES1 at EL2), inner shareable for normal memory, XN for device memory.
  for (Index = 0; Index < 512; Index++) {
    Block = ((UINT64)Index << 30) | (1ULL << 10) | (1ULL << 6) | 1;
    if (Index < 2) {
      mEl2Pt[Index] = Block | (0ULL << 2) | (1ULL << 54);
    } else if ((Index < 4) || ((Index >= 34) && (Index < 42))) {
      mEl2Pt[Index] = Block | (1ULL << 2) | (3ULL << 8);
    } else {
      mEl2Pt[Index] = 0;
    }
  }

  // stage 2 (on after ExitBootServices): identity, normal write-back everywhere -- the OS's own stage 1 attributes
  // win, as the stricter ones -- except the UFS host's register pages, which are left out (level 3 for their 2 MiB
  // block, level 2 for its GiB). S2AP RW, inner shareable, AF.
  Block = (0xFULL << 2) | (3ULL << 6) | (3ULL << 8) | (1ULL << 10);
  for (Index = 0; Index < 512; Index++) {
    UINT64  Pa3 = UFS_BLOCK + ((UINT64)Index << 12);

    mS2L1[Index] = ((UINT64)Index << 30) | Block | 1;
    mS2L2[Index] = ((UINT64)Index << 21) | Block | 1;
    mS2L3[Index] = UfsTrapped (Pa3) ? 0 : (Pa3 | Block | 3);
  }

  mS2L1[UFS_BLOCK >> 30]           = (UINT64)(UINTN)mS2L2 | 3;
  mS2L2[(UFS_BLOCK >> 21) & 0x1FF] = (UINT64)(UINTN)mS2L3 | 3;
  mEl2Regs.Vtcr  = 0x80023559ULL;                           // T0SZ 25, SL0 level 1, WBWA, inner shareable, 4K, PS 40-bit
  mEl2Regs.Vttbr = (UINT64)(UINTN)mS2L1;                   // VMID 0

  mEl2Regs.Hcr        = HCR_RW | HCR_TSC | HCR_TWI | HCR_TVM | HCR_APK | HCR_API;
  mEl2Regs.Sctlr      = 0x30C5183DULL;                      // RES1 | M | C | SA | I
  mEl2Regs.Tcr        = 0x80823519ULL;                      // T0SZ 25, WBWA, inner shareable, 4K, PS 40-bit
  mEl2Regs.Mair       = 0xFF00ULL;                          // attr0 Device-nGnRnE, attr1 normal WBWA
  mEl2Regs.Ttbr0      = (UINT64)(UINTN)mEl2Pt;
  mEl2Regs.Vbar       = (UINT64)(UINTN)Woa64El2Vectors;
  mEl2Regs.Trampoline = (UINT64)(UINTN)Woa64El2Trampoline;
}

//
// Who blanks the firmware logo between ReadyToBoot and ExitBootServices? Every GOP (QueryMode/SetMode/Blt) and ConOut
// (Reset/ClearScreen/SetMode/OutputString) call after ReadyToBoot is logged with its caller and how many sampled
// framebuffer pixels are not black after it; ExitBootServices logs the count on entry too. Direct framebuffer writes
// by a boot application show as a count change between two calls.
//
#define GOP_LOG_MAX   160
#define GOP_MAX       4

STATIC UINT32                                   mGopLogs;
STATIC UINT32                                   mGopBlts;
STATIC UINTN                                    mGopCount;
STATIC EFI_GRAPHICS_OUTPUT_PROTOCOL             *mGop[GOP_MAX];
STATIC EFI_GRAPHICS_OUTPUT_PROTOCOL_QUERY_MODE  mOrigQueryMode[GOP_MAX];
STATIC EFI_GRAPHICS_OUTPUT_PROTOCOL_SET_MODE    mOrigGopSetMode[GOP_MAX];
STATIC EFI_GRAPHICS_OUTPUT_PROTOCOL_BLT         mOrigBlt[GOP_MAX];
STATIC EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL          *mConOut;
STATIC EFI_TEXT_RESET                           mOrigConReset;
STATIC EFI_TEXT_CLEAR_SCREEN                    mOrigClear;
STATIC EFI_TEXT_SET_MODE                        mOrigTextSetMode;
STATIC EFI_TEXT_STRING                          mOrigOutputString;

STATIC
UINT64
FbLit (
  VOID
  )
{
  volatile UINT32  *Fb = (volatile UINT32 *)(UINTN)FB_BASE;
  UINT64           N   = 0;
  UINTN            X;
  UINTN            Y;

  for (Y = 0; Y < FB_HEIGHT; Y += 32) {                     // 75 x 68 samples; the firmware maps the FB uncached
    for (X = 0; X < FB_WIDTH; X += 16) {
      N += ((Fb[Y * FB_WIDTH + X] & 0xFFFFFF) != 0);
    }
  }

  return N;
}

// a coarse picture of the framebuffer in the log: 60 rows x 54 columns, each cell 20 x 40 pixels sampled every
// 4 x 8 pixels (25 samples): ' ' none lit, '.' some, 'o' half, '#' most; plus each row's brightest colour
STATIC
VOID
FbPicture (
  UINTN        Cpu,
  CONST CHAR8  *When
  )
{
  volatile UINT32  *Fb = (volatile UINT32 *)(UINTN)FB_BASE;
  CHAR8            Row[64];
  UINTN            R;
  UINTN            C;
  UINTN            X;
  UINTN            Y;

  Log (Cpu, "fb picture (%s):", When);
  for (R = 0; R < 60; R++) {
    UINT32  Max = 0;

    for (C = 0; C < 54; C++) {
      UINTN  Lit = 0;

      for (Y = R * 40; Y < R * 40 + 40; Y += 8) {
        for (X = C * 20; X < C * 20 + 20; X += 4) {
          UINT32  P = Fb[Y * FB_WIDTH + X] & 0xFFFFFF;

          if (P != 0) {
            Lit++;
            if (P > Max) {
              Max = P;
            }
          }
        }
      }

      Row[C] = (Lit == 0) ? ' ' : (Lit < 8) ? '.' : (Lit < 17) ? 'o' : '#';
    }

    Row[54] = 0;
    Log (Cpu, "  |%s| %x", Row, (UINT64)Max);
  }
}

STATIC
UINTN
GopIndex (
  EFI_GRAPHICS_OUTPUT_PROTOCOL  *This
  )
{
  UINTN  I;

  for (I = 0; I < mGopCount; I++) {
    if (mGop[I] == This) {
      return I;
    }
  }

  return 0;
}

STATIC
BOOLEAN
GopLogOk (
  VOID
  )
{
  return (++mGopLogs <= GOP_LOG_MAX);
}

STATIC
EFI_STATUS
EFIAPI
LogQueryMode (
  IN  EFI_GRAPHICS_OUTPUT_PROTOCOL          *This,
  IN  UINT32                                ModeNumber,
  OUT UINTN                                 *SizeOfInfo,
  OUT EFI_GRAPHICS_OUTPUT_MODE_INFORMATION  **Info
  )
{
  UINT64      Caller = (UINT64)(UINTN)RETURN_ADDRESS (0);
  UINTN       I      = GopIndex (This);
  EFI_STATUS  Status = mOrigQueryMode[I] (This, ModeNumber, SizeOfInfo, Info);

  if (GopLogOk ()) {
    Log (ThisCpu (), "gop%d QueryMode(%d) = %x from %x", (UINT64)I, (UINT64)ModeNumber, (UINT64)Status, Caller);
  }

  return Status;
}

STATIC
EFI_STATUS
EFIAPI
LogGopSetMode (
  IN  EFI_GRAPHICS_OUTPUT_PROTOCOL  *This,
  IN  UINT32                        ModeNumber
  )
{
  UINT64      Caller = (UINT64)(UINTN)RETURN_ADDRESS (0);
  UINTN       I      = GopIndex (This);
  UINT64      Before = FbLit ();
  EFI_STATUS  Status = mOrigGopSetMode[I] (This, ModeNumber);

  if (GopLogOk ()) {
    Log (ThisCpu (), "gop%d SetMode(%d) = %x from %x; lit %d -> %d", (UINT64)I, (UINT64)ModeNumber, (UINT64)Status,
         Caller, Before, FbLit ());
  }

  return Status;
}

STATIC
EFI_STATUS
EFIAPI
LogBlt (
  IN  EFI_GRAPHICS_OUTPUT_PROTOCOL       *This,
  IN  EFI_GRAPHICS_OUTPUT_BLT_PIXEL      *BltBuffer  OPTIONAL,
  IN  EFI_GRAPHICS_OUTPUT_BLT_OPERATION  BltOperation,
  IN  UINTN                              SourceX,
  IN  UINTN                              SourceY,
  IN  UINTN                              DestinationX,
  IN  UINTN                              DestinationY,
  IN  UINTN                              Width,
  IN  UINTN                              Height,
  IN  UINTN                              Delta  OPTIONAL
  )
{
  UINT64      Caller = (UINT64)(UINTN)RETURN_ADDRESS (0);
  UINTN       I      = GopIndex (This);
  UINT64      Before = FbLit ();
  UINT32      Fill   = ((BltOperation == EfiBltVideoFill) && (BltBuffer != NULL)) ? *(UINT32 *)BltBuffer : 0;
  EFI_STATUS  Status = mOrigBlt[I] (This, BltBuffer, BltOperation, SourceX, SourceY, DestinationX, DestinationY, Width,
                                    Height, Delta);

  mGopBlts++;
  if (GopLogOk ()) {
    Log (ThisCpu (), "gop%d Blt #%d op %d (fill %x) src %d,%d dst %d,%d %dx%d = %x from %x; lit %d -> %d", (UINT64)I,
         (UINT64)mGopBlts, (UINT64)BltOperation, (UINT64)Fill, (UINT64)SourceX, (UINT64)SourceY, (UINT64)DestinationX,
         (UINT64)DestinationY, (UINT64)Width, (UINT64)Height, (UINT64)Status, Caller, Before, FbLit ());
  }

  return Status;
}

STATIC
EFI_STATUS
EFIAPI
LogConReset (
  IN EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL  *This,
  IN BOOLEAN                          ExtendedVerification
  )
{
  UINT64      Caller = (UINT64)(UINTN)RETURN_ADDRESS (0);
  UINT64      Before = FbLit ();
  EFI_STATUS  Status = mOrigConReset (This, ExtendedVerification);

  if (GopLogOk ()) {
    Log (ThisCpu (), "conout Reset(%d) = %x from %x; lit %d -> %d", (UINT64)ExtendedVerification, (UINT64)Status, Caller,
         Before, FbLit ());
  }

  return Status;
}

STATIC
EFI_STATUS
EFIAPI
LogClear (
  IN EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL  *This
  )
{
  UINT64      Caller = (UINT64)(UINTN)RETURN_ADDRESS (0);
  UINT64      Before = FbLit ();
  EFI_STATUS  Status = mOrigClear (This);

  if (GopLogOk ()) {
    Log (ThisCpu (), "conout ClearScreen = %x from %x; lit %d -> %d", (UINT64)Status, Caller, Before, FbLit ());
  }

  return Status;
}

STATIC
EFI_STATUS
EFIAPI
LogTextSetMode (
  IN EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL  *This,
  IN UINTN                            ModeNumber
  )
{
  UINT64      Caller = (UINT64)(UINTN)RETURN_ADDRESS (0);
  UINT64      Before = FbLit ();
  EFI_STATUS  Status = mOrigTextSetMode (This, ModeNumber);

  if (GopLogOk ()) {
    Log (ThisCpu (), "conout SetMode(%d) = %x from %x; lit %d -> %d", (UINT64)ModeNumber, (UINT64)Status, Caller, Before,
         FbLit ());
  }

  return Status;
}

STATIC
EFI_STATUS
EFIAPI
LogOutputString (
  IN EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL  *This,
  IN CHAR16                           *String
  )
{
  UINT64      Caller = (UINT64)(UINTN)RETURN_ADDRESS (0);
  UINT64      Before = FbLit ();
  EFI_STATUS  Status = mOrigOutputString (This, String);
  CHAR8       Text[48];
  UINTN       K;

  for (K = 0; (K < sizeof (Text) - 1) && (String != NULL) && (String[K] != 0); K++) {
    Text[K] = ((String[K] >= 0x20) && (String[K] < 0x7F)) ? (CHAR8)String[K] : '.';
  }

  Text[K] = 0;
  if (GopLogOk ()) {
    Log (ThisCpu (), "conout OutputString \"%s\" = %x from %x; lit %d -> %d", Text, (UINT64)Status, Caller, Before,
         FbLit ());
  }

  return Status;
}

STATIC
VOID
HookGraphics (
  UINTN  Cpu
  )
{
  EFI_HANDLE  *Handles = NULL;
  UINTN       Count    = 0;
  UINTN       I;

  if (!EFI_ERROR (gBS->LocateHandleBuffer (ByProtocol, &gEfiGraphicsOutputProtocolGuid, NULL, &Count, &Handles))) {
    for (I = 0; (I < Count) && (mGopCount < GOP_MAX); I++) {
      EFI_GRAPHICS_OUTPUT_PROTOCOL  *Gop;

      if (EFI_ERROR (gBS->HandleProtocol (Handles[I], &gEfiGraphicsOutputProtocolGuid, (VOID **)&Gop))) {
        continue;
      }

      mGop[mGopCount]            = Gop;
      mOrigQueryMode[mGopCount]  = Gop->QueryMode;
      mOrigGopSetMode[mGopCount] = Gop->SetMode;
      mOrigBlt[mGopCount]        = Gop->Blt;
      Gop->QueryMode             = LogQueryMode;
      Gop->SetMode               = LogGopSetMode;
      Gop->Blt                   = LogBlt;
      Log (Cpu, "gop%d hooked: handle %x, fb %x size %x, mode %d of %d, %dx%d", (UINT64)mGopCount, (UINT64)(UINTN)Handles[I],
           (UINT64)Gop->Mode->FrameBufferBase, (UINT64)Gop->Mode->FrameBufferSize, (UINT64)Gop->Mode->Mode,
           (UINT64)Gop->Mode->MaxMode, (UINT64)Gop->Mode->Info->HorizontalResolution,
           (UINT64)Gop->Mode->Info->VerticalResolution);
      mGopCount++;
    }

    gBS->FreePool (Handles);
  }

  mConOut = gST->ConOut;
  if (mConOut != NULL) {
    mOrigConReset       = mConOut->Reset;
    mOrigClear          = mConOut->ClearScreen;
    mOrigTextSetMode    = mConOut->SetMode;
    mOrigOutputString   = mConOut->OutputString;
    mConOut->Reset        = LogConReset;
    mConOut->ClearScreen  = LogClear;
    mConOut->SetMode      = LogTextSetMode;
    mConOut->OutputString = LogOutputString;
    Log (Cpu, "conout hooked: %x (text mode %d of %d); fb lit %d", (UINT64)(UINTN)mConOut, (UINT64)mConOut->Mode->Mode,
         (UINT64)mConOut->Mode->MaxMode, FbLit ());
  }

  FbPicture (Cpu, "ReadyToBoot");
}

STATIC
VOID
CreateEbsProbes (
  VOID
  );

//
// ReadyToBoot: the firmware drops to EL1 before it starts the boot option, so Windows' boot applications (bootmgr,
// mobilestartup, winload) find themselves at EL1 from their first instruction. Started at EL2 they run their own code
// at EL1 under a stub of theirs at EL2 and climb back (HVC #1) for every firmware call -- which this monitor, owning
// EL2, cannot serve. At EL1 they take the path Windows phones always used.
//
STATIC
VOID
EFIAPI
OnReadyToBoot (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  UINTN  Cpu = ThisCpu ();

  if (((READ_SYSREG (CurrentEL) >> 2) & 3) != 2) {
    return;                                                 // a later boot attempt: already dropped
  }

  mEl2Regs.T0 = READ_SYSREG (cntpct_el0);
  ConReset ();
  Log (Cpu, "EL2 monitor: ReadyToBoot, dropping the firmware to EL1; the boot option starts there");
  HookGraphics (Cpu);
  CreateEbsProbes ();
  WriteBackDataCacheRange ((VOID *)(UINTN)mImageBase, (UINTN)mImageSize);   // other CPUs read it with the MMU off
  Woa64El2DropToEl1 (Cpu);
  __asm__ volatile ("mov x0, xzr\n hvc #0x4157" : : : "x0", "x1", "x2", "x3", "memory");
}

// boot 86: a CPU write inside an ExitBootServices handler clears the framebuffer (made read-only there, the boot
// died). This handler names the writer: PC, LR, FAR, the PE image around the PC and its PDB path; then it makes the
// framebuffer writable again and returns, so the store is retried and the boot goes on.
STATIC EFI_CPU_ARCH_PROTOCOL  *mFbTrapCpu;
STATIC UINT32                 mFbFaults;

STATIC
VOID
EFIAPI
OnFbWriteFault (
  IN     EFI_EXCEPTION_TYPE  ExceptionType,
  IN OUT EFI_SYSTEM_CONTEXT  SystemContext
  )
{
  EFI_SYSTEM_CONTEXT_AARCH64  *C   = SystemContext.SystemContextAArch64;
  UINT64                      Pc   = C->ELR;
  UINT64                      Base = 0;
  UINT64                      A;
  CHAR8                       Pdb[96];

  Pdb[0] = 0;
  for (A = Pc & ~0xFFFULL; (A >= 0xC4000000ULL) && (A < 0xD8100000ULL) && (A > (Pc & ~0xFFFULL) - 0x800000ULL);
       A -= 0x1000) {                                       // the PE image the PC is in (firmware RAM only)
    if (*(volatile UINT16 *)(UINTN)A == 0x5A4D) {
      Base = A;
      break;
    }
  }

  if (Base != 0) {
    UINT32  Lfanew = *(volatile UINT32 *)(UINTN)(Base + 0x3C);
    UINT32  Size   = *(volatile UINT32 *)(UINTN)(Base + Lfanew + 24 + 56);           // PE32+ SizeOfImage

    for (A = Base; (Size < 0x800000) && (A + 4 < Base + Size); A += 4) {           // CodeView "RSDS", PDB at +24
      if (*(volatile UINT32 *)(UINTN)A == 0x53445352) {
        UINTN  K;

        for (K = 0; K < sizeof (Pdb) - 1; K++) {
          CHAR8  Ch = *(volatile CHAR8 *)(UINTN)(A + 24 + K);

          if (Ch == 0) {
            break;
          }

          Pdb[K] = Ch;
        }

        Pdb[K] = 0;
        break;
      }
    }
  }

  Log (ThisCpu (), "FB WRITER: pc %x (image %x +%x) lr %x far %x esr %x x0 %x x1 %x x2 %x", Pc, Base, Pc - Base, C->LR,
       C->FAR, C->ESR, C->X0, C->X1, C->X2);
  Log (ThisCpu (), "FB WRITER: module %s", Pdb);
  {                                                         // a short frame chain (x29)
    UINT64  Fp = C->FP;
    UINTN   N;

    for (N = 0; (N < 6) && (Fp >= 0xC4000000ULL) && (Fp < 0xD8100000ULL); N++) {
      Log (ThisCpu (), "FB WRITER: frame %d: ret %x", (UINT64)N, *(volatile UINT64 *)(UINTN)(Fp + 8));
      Fp = *(volatile UINT64 *)(UINTN)Fp;
    }
  }

  // writable again, then retry the store; the boot goes on (the handler stays in place but no longer fires)
  mFbFaults++;
  mFbTrapCpu->SetMemoryAttributes (mFbTrapCpu, FB_BASE, 0xA00000, EFI_MEMORY_WC | EFI_MEMORY_XP);
}

// what inside ExitBootServices clears the framebuffer: one event per group and TPL logs the lit count (handlers of
// one group run highest TPL first, so these bracket the platform's handlers)
STATIC
VOID
EFIAPI
OnEbsProbe (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  Log (ThisCpu (), "ebs probe %s: fb lit %d", (CONST CHAR8 *)Context, FbLit ());

  // boot 85: the clear comes after this probe (the last TPL_NOTIFY handler) and before TPL_CALLBACK+1. Map the
  // framebuffer read-only here: the writer then takes a permission fault and the firmware's exception handler logs
  // its PC and module to pstore (pmsg). Diagnostic only: the boot stops there.
  // (boot 87 named the writer: CapsuleRuntimeDxe's DEBUG print, drawn by ZumaPkg's PstoreSerialPortLib, which clears
  // the framebuffer at the bottom line; the Woa64 build now links Woa64PstoreSerialPortLib. Trap kept, switched off.)
  if (FALSE && (AsciiStrCmp ((CONST CHAR8 *)Context, "EBS @notify") == 0)) {
    EFI_STATUS  Status = gBS->LocateProtocol (&gEfiCpuArchProtocolGuid, NULL, (VOID **)&mFbTrapCpu);

    if (!EFI_ERROR (Status)) {
      Status = mFbTrapCpu->RegisterInterruptHandler (mFbTrapCpu, EXCEPT_AARCH64_SYNCHRONOUS_EXCEPTIONS, OnFbWriteFault);
      Log (ThisCpu (), "ebs probe: sync exception handler registered: %x", (UINT64)Status);
      Status = mFbTrapCpu->SetMemoryAttributes (mFbTrapCpu, FB_BASE, 0xA00000, EFI_MEMORY_WC | EFI_MEMORY_RO | EFI_MEMORY_XP);
    }

    Log (ThisCpu (), "ebs probe: framebuffer made read-only: %x (the next writer faults)", (UINT64)Status);
  }
}

STATIC
VOID
CreateEbsProbes (
  VOID
  )
{
  // boot 84: the clear happens in the EBS group between TPL_NOTIFY+1 and our TPL_CALLBACK probe; these split it into
  // the platform's TPL_NOTIFY handlers (all created before ours, so they run before our TPL_NOTIFY probe), levels
  // 9..15, and its TPL_CALLBACK handlers
  STATIC CONST EFI_TPL  Tpl[5]  = { TPL_NOTIFY + 1, TPL_NOTIFY, TPL_CALLBACK + 1, TPL_CALLBACK, TPL_APPLICATION + 1 };
  STATIC CONST CHAR8    *Name[5] = { "EBS @notify+1", "EBS @notify", "EBS @callback+1", "EBS @callback", "EBS @app+1" };
  EFI_EVENT  Event;
  UINTN      I;

  gBS->CreateEventEx (EVT_NOTIFY_SIGNAL, TPL_NOTIFY + 1, OnEbsProbe, (VOID *)"before-EBS @notify+1",
                      &gEfiEventBeforeExitBootServicesGuid, &Event);
  for (I = 0; I < 5; I++) {
    gBS->CreateEventEx (EVT_NOTIFY_SIGNAL, Tpl[I], OnEbsProbe, (VOID *)Name[I], &gEfiEventExitBootServicesGuid, &Event);
  }
}

STATIC
EFI_STATUS
EFIAPI
El2ExitBootServices (
  IN EFI_HANDLE  ImageHandle,
  IN UINTN       MapKey
  )
{
  EFI_STATUS  Status;
  UINT64      Caller = (UINT64)(UINTN)RETURN_ADDRESS (0);
  STATIC UINT32  mEbsCalls;
  VOID           *UsbCall;

  if ((mUsbOsCall == 0) && !EFI_ERROR (gBS->LocateProtocol (&mUsbOsCallGuid, NULL, &UsbCall))) {
    mUsbOsCall = (UINT64)(UINTN)UsbCall;
  }

  if (++mEbsCalls <= 4) {
    Log (ThisCpu (), "ExitBootServices called from %x: fb lit %d (gop calls %d, blts %d)", Caller, FbLit (),
         (UINT64)mGopLogs, (UINT64)mGopBlts);
    if (mEbsCalls == 1) {
      FbPicture (ThisCpu (), "ExitBootServices entry");
    }
  }

  Status = mOrigExitBootServices (ImageHandle, MapKey);
  if (!EFI_ERROR (Status)) {
    mOsRunning = TRUE;
    mOsStart   = READ_SYSREG (cntpct_el0);
    Log (ThisCpu (), "ExitBootServices done at EL%d (loader at %x): the OS owns the machine; fb lit %d",
         (READ_SYSREG (CurrentEL) >> 2) & 3, Caller, FbLit ());
    if (((READ_SYSREG (CurrentEL) >> 2) & 3) == 1) {
      __asm__ volatile ("hvc #0x4158" : : : "x0", "memory");
      // self-test: one read of UFSHCI CAP at EL1 must show in the trace
      Log (ThisCpu (), "stage 2 self-test: UFSHCI CAP %x, VER %x", (UINT64)*(volatile UINT32 *)(UINTN)0x13200000ULL,
           (UINT64)*(volatile UINT32 *)(UINTN)0x13200008ULL);
    }
  }

  return Status;
}

EFI_STATUS
EFIAPI
Woa64El2MonitorEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_LOADED_IMAGE_PROTOCOL  *Image;
  UINT64                     El;

  El = (READ_SYSREG (CurrentEL) >> 2) & 3;
  if (El != 2) {
    DEBUG ((DEBUG_WARN, "Woa64El2Monitor: the firmware runs at EL%lu, not EL2: no monitor\n", El));
    return EFI_UNSUPPORTED;
  }

  if (EFI_ERROR (gBS->HandleProtocol (ImageHandle, &gEfiLoadedImageProtocolGuid, (VOID **)&Image))) {
    return EFI_UNSUPPORTED;
  }

  mImageBase = (UINT64)(UINTN)Image->ImageBase;
  mImageSize = Image->ImageSize;
  BuildEl2State ();

  mOrigExitBootServices  = gBS->ExitBootServices;
  gBS->ExitBootServices  = El2ExitBootServices;
  gBS->Hdr.CRC32         = 0;
  gBS->CalculateCrc32 ((UINT8 *)gBS, gBS->Hdr.HeaderSize, &gBS->Hdr.CRC32);
  gBS->CreateEventEx (EVT_NOTIFY_SIGNAL, TPL_CALLBACK, OnReadyToBoot, NULL, &gEfiEventReadyToBootGuid, &mReadyToBootEvent);

  DEBUG ((DEBUG_WARN, "Woa64El2Monitor: armed (image %lx +%lx, vectors %lx, trampoline %lx): at ReadyToBoot the firmware "
                      "drops to EL1, the monitor's log goes to pstore console-ramoops-0\n", mImageBase, mImageSize,
          mEl2Regs.Vbar, mEl2Regs.Trampoline));
  return EFI_SUCCESS;
}
