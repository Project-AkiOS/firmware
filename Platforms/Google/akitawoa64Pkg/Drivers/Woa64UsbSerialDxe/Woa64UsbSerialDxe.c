/**
  The woa64 firmware's log over USB: zuma's DWC3 (dwc3@11210000, DWC_usb31 1.10a) in device mode as one CDC-ACM
  serial function, so a computer sees a serial port (Windows: usbser.sys, COMx; Linux: /dev/ttyACM0) on which the
  firmware's log streams live, from the first line of the boot (the pstore pmsg ring, which also holds the UEFI
  console: Woa64ConsoleDxe mirrors it there).

  The way it is brought up follows AkIOS's own XNU drivers for the same port (hakios.akita_usb.c,
  akios_usb_phy_zuma.c): Google's bootloader leaves the PHY's supplies on, the PMU's isolation off and the eUSB2
  repeater's port on, but the eUSB2 PHY held in reset and the controller stopped; so the link and the eUSB2 PHY are
  made again (the PMU's isolation is checked through the secure monitor, read only), then the controller is stopped,
  soft-reset, given an event buffer and endpoint 0, and run at high speed. Polled from a 1 ms timer event (the event
  buffer's interrupt masked); registers as Linux's drivers/usb/dwc3 names them. The physical endpoint 4 refused every
  Start Transfer in AkIOS's driver, so it is not used: CDC-ACM's bulk pair is endpoint 1 (physical 2 and 3), its
  notification endpoint 2 IN (physical 5).

  Memory the controller reads and writes (event buffer, TRBs, buffers) is one allocation made uncached through the CPU
  protocol, its cached lines cleaned and invalidated first.

  Without WOA64_USB_OS the controller is stopped at ExitBootServices (run/stop cleared) and the log stops there.

  With WOA64_USB_OS the port stays up under the OS and carries data both ways. The driver is a runtime driver, its
  controller memory reserved, so both outlive ExitBootServices; from then on nothing of the firmware runs by itself,
  and the EL2 monitor calls Woa64UsbSerialOsCall (found through a protocol whose interface is that function): from its
  idle path to service the controller, and for the OS's serial driver's requests (HVC) to send and receive bytes.
  What the computer gets: the firmware's log (pmsg zone) and the monitor's (console zone) as plain text, and the OS's
  bytes in frames (0x01, a length of 1-250, the bytes), so one program on the computer can tell them apart. What the
  computer sends goes to the OS as it is, but for one sequence, 0x1D "RST" 0x1D: the computer asks for a restart,
  which the monitor then does as it does its planned one (op 3 tells it), whatever state the OS is in. The OS must
  leave the controller alone (the DSDT's USB0 device is off).

  Under the OS this code runs at EL2 at its physical address, through the monitor's map, in which the controller's
  memory is cached: every buffer is cleaned before the controller is told of it and invalidated before it is read.
  The OS relocates the image for its own map at SetVirtualAddressMap, so nothing here keeps a link-time pointer
  (tables of text are arrays, not pointers), and the code is built without FP/SIMD registers.

  Built only with WOA64_USB_LOG (akitawoa64.dsc).

  Copyright (c) 2026, AkIOS contributors.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <Uefi.h>
#include <Library/ArmSmcLib.h>
#include <Library/BaseMemoryLib.h>
#include <Library/CacheMaintenanceLib.h>
#include <Library/DebugLib.h>
#include <Library/DxeServicesTableLib.h>
#include <Library/IoLib.h>
#include <Library/MemoryAllocationLib.h>
#include <Library/PcdLib.h>
#include <Library/UefiBootServicesTableLib.h>
#include <Protocol/Cpu.h>

#include <Pstore.h>

//
// the PHY side (akios_usb_phy_zuma.c, step 3 checked, step 4 done)
//
#define USBCON_BASE             0x11100000ULL
#define EUSB_BASE               0x11110000ULL
#define USBCON_LINKCTRL         0x04
#define USBCON_LINK_CLKRST      0x0c
#define USBCON_UTMI_CTRL        0x10
#define EUSB_RST_CTRL           0x00
#define EUSB_CMN_CTRL           0x04
#define EUSB_PLLCFG0            0x08
#define EUSB_PLLCFG1            0x0c
#define EUSB_TXTUNE             0x14
#define EUSB_TESTSE             0x20
#define PMU_USB_PHY             0x15463eb0ULL   // bit 0 set: the PHY out of isolation
#define TENSOR_SMC_PMU_SEC_REG  0x82000504u
#define PMU_REG_READ            0

//
// the controller
//
#define DWC3_BASE               0x11210000ULL
#define DWC3_SIZE               0x10000
#define GCTL                    0xc110
#define GSNPSID                 0xc120
#define GEVNTADRLO              0xc400
#define GEVNTADRHI              0xc404
#define GEVNTSIZ                0xc408
#define GEVNTCOUNT              0xc40c
#define DCFG                    0xc700
#define DCTL                    0xc704
#define DEVTEN                  0xc708
#define DSTS                    0xc70c
#define DALEPENA                0xc720
#define DEPCMDPAR2(n)           (0xc800 + (n) * 0x10)
#define DEPCMDPAR1(n)           (0xc804 + (n) * 0x10)
#define DEPCMDPAR0(n)           (0xc808 + (n) * 0x10)
#define DEPCMD(n)               (0xc80c + (n) * 0x10)

#define GCTL_PRTCAP_MASK        (3u << 12)
#define GCTL_PRTCAP_DEVICE      (2u << 12)
#define GEVNTSIZ_INTMASK        (1u << 31)
#define DCTL_RUN_STOP           (1u << 31)
#define DCTL_CSFTRST            (1u << 30)
#define DSTS_DEVCTRLHLT         (1u << 22)
#define DEVTEN_DISCONN          (1u << 0)
#define DEVTEN_USBRST           (1u << 1)
#define DEVTEN_CONNDONE         (1u << 2)

#define CMD_SETEPCONFIG         1
#define CMD_SETTRANSFRESOURCE   2
#define CMD_SETSTALL            4
#define CMD_STARTTRANSFER       6
#define CMD_ENDTRANSFER         8
#define CMD_DEPSTARTCFG         9
#define CMD_ACT                 (1u << 10)
#define CMD_FORCERM             (1u << 11)
#define CMD_PARAM(x)            ((UINT32)(x) << 16)
#define CMD_STATUS(c)           (((c) >> 12) & 0xf)
#define CMD_RESOURCE(c)         (((c) >> 16) & 0x7f)

#define CFG0_TYPE(t)            ((UINT32)(t) << 1)
#define CFG0_MPS(m)             ((UINT32)(m) << 3)
#define CFG0_FIFO(f)            ((UINT32)(f) << 17)
#define CFG0_MODIFY             (2u << 30)
#define CFG1_XFER_COMPLETE      (1u << 8)
#define CFG1_XFER_NOT_READY     (1u << 10)
#define CFG1_EP(n)              ((UINT32)(n) << 25)

#define TRB_HWO                 (1u << 0)
#define TRB_LST                 (1u << 1)
#define TRB_ISP_IMI             (1u << 10)
#define TRB_IOC                 (1u << 11)
#define TRB_NORMAL              (1u << 4)
#define TRB_SETUP               (2u << 4)
#define TRB_STATUS2             (3u << 4)
#define TRB_STATUS3             (4u << 4)
#define TRB_DATA                (5u << 4)

// physical endpoints
#define EP0_OUT                 0
#define EP0_IN                  1
#define ACM_OUT                 2       // ep1 OUT
#define ACM_IN                  3       // ep1 IN
#define ACM_INT                 5       // ep2 IN (notifications; nothing is ever sent)
#define BULK_MPS                512
#define ACM_OUT_LEN             512
#define ACM_IN_LEN              16384

// the controller's memory: 64 KiB, uncached
#define MEM_SIZE                0x10000
#define EVT_OFF                 0x0000
#define EVT_SIZE                4096
#define TRB_OFF                 0x1000  // a TRB per physical endpoint, 64 bytes apart
#define SETUP_OFF               0x1400
#define EP0_BUF_OFF             0x1800
#define OUT_BUF_OFF             0x2000
#define IN_BUF_OFF              0x4000  // 16 KiB, to 0x8000

#define POLL_100NS              (10 * 1000)     // 1 ms

typedef struct {
  UINT32    Bpl, Bph, Size, Ctrl;
} TRB;

// the protocol the EL2 monitor finds Woa64UsbSerialOsCall by (its interface is the function)
STATIC EFI_GUID  mOsCallGuid = { 0x3b6c1a52, 0x9e07, 0x4d8f, { 0xb1, 0x44, 0x7a, 0x20, 0xc9, 0x5e, 0x61, 0xd3 } };

UINT64 EFIAPI Woa64UsbSerialOsCall (IN UINT64 Op, IN OUT UINT64 *X);

STATIC UINT8     *mMem;                  // uncached, identity-mapped: CPU address = bus address
STATIC UINT32    mEvtPos;
STATIC UINT32    mResource[16];
STATIC EFI_EVENT mPollEvent, mExitEvent;
STATIC BOOLEAN   mRunning, mAcmOn, mInBusy, mInZlp, mOutRunning;
STATIC UINT32    mLogCursor;             // next pmsg zone Data offset to send
STATIC UINT32    mConCursor;             // ... and of the console zone (the EL2 monitor's log)
STATIC BOOLEAN   mOs;                    // after ExitBootServices: called by the monitor, no firmware services
STATIC volatile UINT8  mLock;            // one caller at a time (any CPU, EL1 timer or EL2)

// the OS's bytes: to the computer and from it
#define TX_RING                 8192
#define RX_RING                 4096
#define FRAME_MARK              0x01
#define FRAME_MAX               250
STATIC UINT8     mTxRing[TX_RING], mRxRing[RX_RING];
STATIC UINT32    mTxR, mTxW, mRxR, mRxW;
STATIC CONST UINT8  mResetSeq[5] = { 0x1d, 'R', 'S', 'T', 0x1d };
STATIC UINT32    mResetAt;               // how much of the sequence has been seen
STATIC BOOLEAN   mResetAsked;

#define CON_ZONE_BASE           0xFD3FF000ULL
#define CON_ZONE_DATA           ((UINT32)(0x200000 - sizeof (PSTORE_ZONE)))
STATIC UINT32    mSetups;

enum { EP0_SETUP, EP0_DATA, EP0_WAIT_STATUS, EP0_STATUS } STATIC mEp0State;
STATIC UINTN     mEp0StatusEp;
STATIC UINT32    mEp0StatusType;
STATIC UINT8     mLineCoding[7] = { 0x00, 0xc2, 0x01, 0x00, 0, 0, 8 };   // 115200 8N1 (meaningless on USB)
STATIC BOOLEAN   mLineCodingOut;

//
// descriptors: one CDC-ACM function behind an Interface Association (device class 0xef/2/1), so Windows' usbccgp
// and usbser.sys take it without an INF
//
STATIC CONST UINT8  mDevDesc[18] = {
  18, 1, 0x00, 0x02, 0xef, 0x02, 0x01, 64,
  0x09, 0x12, 0x01, 0x00,       // 1209:0001 (pid.codes' test ID)
  0x00, 0x01,                   // bcdDevice 1.00
  1, 2, 3, 1
};
STATIC CONST UINT8  mQualifier[10] = { 10, 6, 0x00, 0x02, 0xef, 0x02, 0x01, 64, 1, 0 };
STATIC CONST UINT8  mCfgDesc[75] = {
  9, 2, 75, 0, 2, 1, 0, 0xc0, 50,               // two interfaces, self-powered, 100 mA
  8, 0x0b, 0, 2, 0x02, 0x02, 0x01, 4,           // Interface Association: interfaces 0-1, CDC ACM
  9, 4, 0, 0, 1, 0x02, 0x02, 0x01, 4,           // communication interface
  5, 0x24, 0x00, 0x10, 0x01,                    // header, CDC 1.10
  5, 0x24, 0x01, 0x00, 1,                       // call management: none, data interface 1
  4, 0x24, 0x02, 0x02,                          // ACM: line coding and control line state
  5, 0x24, 0x06, 0, 1,                          // union: 0 controls 1
  7, 5, 0x82, 3, 16, 0, 9,                      // notifications: interrupt IN ep2 (never sent)
  9, 4, 1, 0, 2, 0x0a, 0x00, 0x00, 4,           // data interface
  7, 5, 0x81, 2, BULK_MPS & 0xff, BULK_MPS >> 8, 0,
  7, 5, 0x01, 2, BULK_MPS & 0xff, BULK_MPS >> 8, 0,
};
STATIC CONST CHAR8  mStrings[5][28] = { "", "AkIOS", "AkiWP woa64 firmware log", "akita", "AkiWP Firmware Log" };

STATIC inline UINT32 Rd (UINT32 Off)            { return *(volatile UINT32 *)(UINTN)(DWC3_BASE + Off); }
STATIC inline VOID   Wr (UINT32 Off, UINT32 V)  { *(volatile UINT32 *)(UINTN)(DWC3_BASE + Off) = V; }

// bytes moved one by one: no library routine (they may use SIMD registers, the OS's under it)
STATIC
VOID
Copy (
  OUT UINT8        *To,
  IN  CONST UINT8  *From,
  IN  UINT32       Len
  )
{
  volatile UINT8  *D = To;

  while (Len-- != 0) {
    *D++ = *From++;
  }
}

// the controller's memory and the cache: cleaned before the controller reads it, invalidated before we read what it
// wrote (nothing where the memory is mapped uncached)
STATIC
VOID
Sync (
  IN UINT32   Off,
  IN UINT32   Len,
  IN BOOLEAN  Invalidate
  )
{
  UINT64  A   = ((UINT64)(UINTN)mMem + Off) & ~63ULL;
  UINT64  End = (UINT64)(UINTN)mMem + Off + Len;

  for ( ; A < End; A += 64) {
    if (Invalidate) {
      __asm__ volatile ("dc ivac, %0" : : "r" (A));
    } else {
      __asm__ volatile ("dc cvac, %0" : : "r" (A));
    }
  }

  __asm__ volatile ("dsb sy" ::: "memory");
}

STATIC
VOID
ClrSet (
  IN UINT64  Base,
  IN UINT32  Off,
  IN UINT32  Clr,
  IN UINT32  Set
  )
{
  MmioWrite32 (Base + Off, (MmioRead32 (Base + Off) & ~Clr) | Set);
}

STATIC inline UINT64 MemPa (UINT32 Off)  { return (UINT64)(UINTN)mMem + Off; }
STATIC inline TRB   *TrbOf (UINTN Ep)    { return (TRB *)(mMem + TRB_OFF + Ep * 64); }

STATIC
UINT32
EpCmd (
  IN UINTN   Ep,
  IN UINT32  Cmd,
  IN UINT32  P0,
  IN UINT32  P1,
  IN UINT32  P2
  )
{
  UINTN  Index;
  UINT32 C;

  __asm__ volatile ("dsb sy" ::: "memory");     // the TRB and buffers written before the command
  Wr (DEPCMDPAR2 (Ep), P2);
  Wr (DEPCMDPAR1 (Ep), P1);
  Wr (DEPCMDPAR0 (Ep), P0);
  Wr (DEPCMD (Ep), Cmd | CMD_ACT);
  for (Index = 0; Index < 100000; Index++) {
    C = Rd (DEPCMD (Ep));
    if (!(C & CMD_ACT)) {
      return C;
    }
  }

  return MAX_UINT32;
}

STATIC
BOOLEAN
StartTransfer (
  IN UINTN   Ep,
  IN UINT64  BufPa,
  IN UINT32  Len,
  IN UINT32  Type
  )
{
  TRB     *T = TrbOf (Ep);
  UINT64  TrbPa = MemPa (TRB_OFF + (UINT32)Ep * 64);
  UINT32  C;

  Sync ((UINT32)(BufPa - (UINT64)(UINTN)mMem), (Len != 0) ? Len : 1, FALSE);
  T->Bpl  = (UINT32)BufPa;
  T->Bph  = (UINT32)(BufPa >> 32);
  T->Size = Len;
  T->Ctrl = Type | TRB_LST | TRB_IOC | TRB_ISP_IMI | TRB_HWO;
  Sync (TRB_OFF + (UINT32)Ep * 64, sizeof (TRB), FALSE);
  C = EpCmd (Ep, CMD_STARTTRANSFER, (UINT32)(TrbPa >> 32), (UINT32)TrbPa, 0);
  mResource[Ep] = CMD_RESOURCE (C);
  if ((C == MAX_UINT32) || CMD_STATUS (C)) {
    T->Ctrl &= ~TRB_HWO;
    return FALSE;
  }

  return TRUE;
}

STATIC
VOID
Ep0SetupNext (
  VOID
  )
{
  mEp0State = EP0_SETUP;
  StartTransfer (EP0_OUT, MemPa (SETUP_OFF), 8, TRB_SETUP);
}

STATIC
VOID
ConfigEp (
  IN UINTN    Ep,
  IN UINT32   Type,
  IN UINT32   Mps,
  IN BOOLEAN  Modify,
  IN BOOLEAN  Resource
  )
{
  UINT32  P0 = CFG0_TYPE (Type) | CFG0_MPS (Mps) | ((Ep & 1) ? CFG0_FIFO (Ep >> 1) : 0) | (Modify ? CFG0_MODIFY : 0);

  EpCmd (Ep, CMD_SETEPCONFIG, P0, CFG1_XFER_COMPLETE | CFG1_XFER_NOT_READY | CFG1_EP (Ep), 0);
  if (Resource) {
    EpCmd (Ep, CMD_SETTRANSFRESOURCE, 1, 0, 0);
  }
}

//
// the logs: bytes of a pstore zone's ring not sent yet. A cursor that the ring has run over, or a zone started anew,
// goes to the oldest byte held.
//
STATIC
UINT32
ZoneTake (
  IN     UINT64  Base,
  IN     UINT32  DataSize,
  IN OUT UINT32  *Cursor,
  OUT    UINT8   *Buf,
  IN     UINT32  Max
  )
{
  volatile PSTORE_ZONE  *Zone = (volatile PSTORE_ZONE *)(UINTN)Base;
  UINT32                Start = Zone->Start, Held = Zone->Size, N, Index;

  if ((Zone->Signature != PSTORE_SIGNATURE) || (Start >= DataSize) || (Held > DataSize) || (*Cursor >= DataSize)) {
    *Cursor = 0;
    return 0;
  }

  N = (Start + DataSize - *Cursor) % DataSize;
  if (N > Held) {
    *Cursor = (Start + DataSize - Held) % DataSize;
    N       = Held;
  }

  if (N > Max) {
    N = Max;
  }

  for (Index = 0; Index < N; Index++) {
    Buf[Index] = Zone->Data[*Cursor];
    *Cursor    = (*Cursor + 1) % DataSize;
  }

  return N;
}

// what goes to the computer next: the OS's bytes in frames, then log text
STATIC
UINT32
InFill (
  OUT UINT8  *Buf
  )
{
  UINT32  Len = 0, N;

  while ((mTxR != mTxW) && (Len + 2 + FRAME_MAX <= ACM_IN_LEN / 2)) {
    N = (mTxW + TX_RING - mTxR) % TX_RING;
    if (N > FRAME_MAX) {
      N = FRAME_MAX;
    }

    Buf[Len++] = FRAME_MARK;
    Buf[Len++] = (UINT8)N;
    while (N-- != 0) {
      Buf[Len++] = mTxRing[mTxR];
      mTxR       = (mTxR + 1) % TX_RING;
    }
  }

  Len += ZoneTake (PSTORE_PMSG_BASE, PSTORE_DATA_SIZE, &mLogCursor, Buf + Len, ACM_IN_LEN - Len);
  if (mOs) {
    Len += ZoneTake (CON_ZONE_BASE, CON_ZONE_DATA, &mConCursor, Buf + Len, ACM_IN_LEN - Len);
  }

  return Len;
}

STATIC
VOID
AcmService (
  VOID
  )
{
  UINT32  Len;

  if (!mAcmOn) {
    return;
  }

  if (!mOutRunning) {
    mOutRunning = StartTransfer (ACM_OUT, MemPa (OUT_BUF_OFF), ACM_OUT_LEN, TRB_NORMAL);
  }

  if (!mInBusy && ((Len = InFill (mMem + IN_BUF_OFF)) != 0)) {
    mInZlp  = (Len % BULK_MPS) == 0;
    mInBusy = StartTransfer (ACM_IN, MemPa (IN_BUF_OFF), Len, TRB_NORMAL);
  }
}

STATIC
VOID
AcmEnable (
  VOID
  )
{
  UINTN  Ep;

  if (mAcmOn) {
    return;
  }

  // transfer resources for every physical endpoint from 2 on, then the used ones configured (as AkIOS's driver)
  EpCmd (EP0_OUT, CMD_DEPSTARTCFG | CMD_PARAM (2), 0, 0, 0);
  for (Ep = 2; Ep < 8; Ep++) {
    EpCmd (Ep, CMD_SETTRANSFRESOURCE, 1, 0, 0);
  }

  ConfigEp (ACM_OUT, 2, BULK_MPS, FALSE, FALSE);
  ConfigEp (ACM_IN, 2, BULK_MPS, FALSE, FALSE);
  EpCmd (ACM_INT, CMD_SETEPCONFIG, CFG0_TYPE (3) | CFG0_MPS (16) | CFG0_FIFO (ACM_INT >> 1), CFG1_EP (ACM_INT) | (8u << 16), 0);
  Wr (DALEPENA, Rd (DALEPENA) | (1u << ACM_OUT) | (1u << ACM_IN) | (1u << ACM_INT));
  mAcmOn      = TRUE;
  mInBusy     = FALSE;
  mInZlp      = FALSE;
  mOutRunning = FALSE;
  AcmService ();
  if (!mOs) {
    DEBUG ((DEBUG_WARN, "Woa64UsbSerial: configured by the host: the log streams on the serial port\n"));
  }
}

STATIC
VOID
AcmDisable (
  VOID
  )
{
  if (!mAcmOn) {
    return;
  }

  if (mOutRunning) {
    EpCmd (ACM_OUT, CMD_ENDTRANSFER | CMD_FORCERM | CMD_PARAM (mResource[ACM_OUT]), 0, 0, 0);
  }

  if (mInBusy) {
    EpCmd (ACM_IN, CMD_ENDTRANSFER | CMD_FORCERM | CMD_PARAM (mResource[ACM_IN]), 0, 0, 0);
  }

  Wr (DALEPENA, Rd (DALEPENA) & ~((1u << ACM_OUT) | (1u << ACM_IN) | (1u << ACM_INT)));
  mAcmOn = mOutRunning = mInBusy = mInZlp = FALSE;
}

STATIC
UINT32
StringDesc (
  IN  UINTN  Index,
  OUT UINT8  *Out
  )
{
  CONST CHAR8  *S;
  UINT32       N = 2;

  if (Index == 0) {
    Out[0] = 4; Out[1] = 3; Out[2] = 0x09; Out[3] = 0x04;
    return 4;
  }

  if (Index >= ARRAY_SIZE (mStrings)) {
    return 0;
  }

  for (S = &mStrings[Index][0]; *S && N < 254; S++) {
    Out[N++] = (UINT8)*S;
    Out[N++] = 0;
  }

  Out[0] = (UINT8)N;
  Out[1] = 3;
  return N;
}

STATIC
VOID
Ep0Request (
  VOID
  )
{
  CONST UINT8  *S   = mMem + SETUP_OFF;
  UINT8        *Buf = mMem + EP0_BUF_OFF;
  UINT32       Type = S[0], Req = S[1], Value = S[2] | (S[3] << 8), Length = S[6] | (S[7] << 8);
  UINT32       N    = 0;
  BOOLEAN      In   = (Type & 0x80) != 0, Ok = TRUE;

  Sync (SETUP_OFF, 8, TRUE);
  mSetups++;
  mLineCodingOut = FALSE;
  if ((Type == 0x21) && (Req == 0x20) && (Length == 7)) {
    mLineCodingOut = TRUE;                                      // SET_LINE_CODING: its 7 bytes kept
  } else if ((Type == 0xa1) && (Req == 0x21)) {
    Copy (Buf, mLineCoding, N = sizeof (mLineCoding));       // GET_LINE_CODING
  } else if ((Type == 0x21) && ((Req == 0x22) || (Req == 0x23))) {
    ;                                                           // SET_CONTROL_LINE_STATE, SEND_BREAK: taken
  } else if ((Type & 0x60) != 0) {
    Ok = FALSE;
  } else if ((Req == 6) && In) {                                // GET_DESCRIPTOR
    switch (Value >> 8) {
      case 1: Copy (Buf, mDevDesc, N = sizeof (mDevDesc)); break;
      case 2: if ((Value & 0xff) == 0) { Copy (Buf, mCfgDesc, N = sizeof (mCfgDesc)); } else { Ok = FALSE; } break;
      case 3: N = StringDesc (Value & 0xff, Buf); Ok = N != 0; break;
      case 6: Copy (Buf, mQualifier, N = sizeof (mQualifier)); break;
      default: Ok = FALSE;
    }
  } else if ((Req == 5) && !In) {                               // SET_ADDRESS
    Wr (DCFG, (Rd (DCFG) & ~(0x7fu << 3)) | ((Value & 0x7f) << 3));
  } else if ((Req == 9) && !In) {                               // SET_CONFIGURATION
    if ((Value & 0xff) == 1) {
      AcmEnable ();
    } else {
      AcmDisable ();
    }
  } else if ((Req == 8) && In) {                                // GET_CONFIGURATION
    Buf[0] = mAcmOn ? 1 : 0;
    N      = 1;
  } else if ((Req == 0) && In) {                                // GET_STATUS
    Buf[0] = ((Type & 0x1f) == 0) ? 1 : 0;
    Buf[1] = 0;
    N      = 2;
  } else if ((Req == 10) && In) {                               // GET_INTERFACE
    Buf[0] = 0;
    N      = 1;
  } else if ((Req == 11) || (Req == 1) || (Req == 3)) {         // SET_INTERFACE, CLEAR/SET_FEATURE
    ;
  } else {
    Ok = FALSE;
  }

  if (!Ok) {
    EpCmd (EP0_OUT, CMD_SETSTALL, 0, 0, 0);
    Ep0SetupNext ();
    return;
  }

  if (Length == 0) {
    mEp0State      = EP0_WAIT_STATUS;
    mEp0StatusEp   = EP0_IN;
    mEp0StatusType = TRB_STATUS2;
    return;
  }

  mEp0StatusType = TRB_STATUS3;
  mEp0State      = EP0_DATA;
  if (In) {
    StartTransfer (EP0_IN, MemPa (EP0_BUF_OFF), N > Length ? Length : N, TRB_DATA);
    mEp0StatusEp = EP0_OUT;
  } else {
    StartTransfer (EP0_OUT, MemPa (EP0_BUF_OFF), (Length + 63) & ~63u, TRB_DATA);
    mEp0StatusEp = EP0_IN;
  }
}

STATIC
VOID
Ep0Event (
  IN UINTN   Ep,
  IN UINT32  Event,
  IN UINT32  Status
  )
{
  if (Event == 1) {                                             // XferComplete
    switch (mEp0State) {
      case EP0_SETUP:
        Ep0Request ();
        break;
      case EP0_DATA:
        if (mLineCodingOut) {
          Sync (EP0_BUF_OFF, 64, TRUE);
          Copy (mLineCoding, mMem + EP0_BUF_OFF, sizeof (mLineCoding));
          mLineCodingOut = FALSE;
        }

        mEp0State = EP0_WAIT_STATUS;
        break;
      case EP0_STATUS:
        Ep0SetupNext ();
        break;
      default:
        break;
    }
  } else if ((Event == 3) && ((Status & 3) == 2) && (mEp0State == EP0_WAIT_STATUS) && (Ep == mEp0StatusEp)) {
    mEp0State = EP0_STATUS;                                     // XferNotReady for the status stage
    StartTransfer (Ep, MemPa (EP0_BUF_OFF), 0, mEp0StatusType);
  }
}

STATIC
VOID
BulkEvent (
  IN UINTN   Ep,
  IN UINT32  Event
  )
{
  if (Event != 1) {
    return;
  }

  if (Ep == ACM_OUT) {                                          // the computer sent: for the OS
    UINT32  Got, Index;

    Sync (TRB_OFF + ACM_OUT * 64, sizeof (TRB), TRUE);
    Got = ACM_OUT_LEN - (TrbOf (ACM_OUT)->Size & 0xffffff);
    if (Got > ACM_OUT_LEN) {
      Got = 0;
    }

    Sync (OUT_BUF_OFF, ACM_OUT_LEN, TRUE);
    for (Index = 0; Index < Got; Index++) {
      if (mMem[OUT_BUF_OFF + Index] == mResetSeq[mResetAt]) {   // the restart sequence is not the OS's
        if (++mResetAt == sizeof (mResetSeq)) {
          mResetAt    = 0;
          mResetAsked = TRUE;
        }

        continue;
      }

      mResetAt = 0;
      if ((mRxW + 1) % RX_RING == mRxR) {
        break;                                                  // nobody takes them: the rest is dropped
      }

      mRxRing[mRxW] = mMem[OUT_BUF_OFF + Index];
      mRxW          = (mRxW + 1) % RX_RING;
    }

    mOutRunning = FALSE;
  } else if (Ep == ACM_IN) {
    if (mInZlp) {                                               // a multiple of the packet size ends with an empty one
      mInZlp  = FALSE;
      mInBusy = StartTransfer (ACM_IN, MemPa (IN_BUF_OFF), 0, TRB_NORMAL);
      return;
    }

    mInBusy = FALSE;
  }

  AcmService ();
}

STATIC
VOID
DeviceEvent (
  IN UINT32  Type
  )
{
  switch (Type) {
    case 0:                                                     // disconnect
      AcmDisable ();
      break;
    case 1:                                                     // USB reset
      AcmDisable ();
      Wr (DCFG, Rd (DCFG) & ~(0x7fu << 3));
      break;
    case 2:                                                     // connection done
      ConfigEp (EP0_OUT, 0, 64, TRUE, FALSE);
      ConfigEp (EP0_IN, 0, 64, TRUE, FALSE);
      break;
    default:
      break;
  }
}

STATIC
VOID
PollCore (
  VOID
  )
{
  UINT32  Count, E;
  UINTN   Ep;

  if (!mRunning) {
    return;
  }

  Count = Rd (GEVNTCOUNT) & 0xffff;
  while (Count >= 4) {
    Sync (EVT_OFF + mEvtPos, 4, TRUE);
    E       = *(volatile UINT32 *)(mMem + EVT_OFF + mEvtPos);
    mEvtPos = (mEvtPos + 4) % EVT_SIZE;
    Count  -= 4;
    Wr (GEVNTCOUNT, 4);
    if (E & 1) {
      if (((E >> 1) & 0x7f) == 0) {
        DeviceEvent ((E >> 8) & 0xf);
      }
    } else {
      Ep = (E >> 1) & 0x1f;
      if (Ep <= EP0_IN) {
        Ep0Event (Ep, (E >> 6) & 0xf, (E >> 12) & 0xf);
      } else {
        BulkEvent (Ep, (E >> 6) & 0xf);
      }
    }
  }

  AcmService ();                                                // new log lines since the last poll
}

STATIC
BOOLEAN
Lock (
  IN UINTN  Tries
  )
{
  while (__atomic_test_and_set (&mLock, __ATOMIC_ACQUIRE)) {
    if (Tries-- == 0) {
      return FALSE;
    }
  }

  return TRUE;
}

STATIC
VOID
Unlock (
  VOID
  )
{
  __atomic_clear (&mLock, __ATOMIC_RELEASE);
}

STATIC
VOID
EFIAPI
Poll (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  if (Lock (0)) {
    PollCore ();
    Unlock ();
  }
}

/**
  The EL2 monitor's way in, under the OS (and the protocol's interface).

  Op 0: service the controller (skipped if another CPU is at it).
  Op 1: bytes from the OS for the computer: X[1] their number (up to 48), X[2..7] the bytes, low byte first; returns
        how many were taken (fewer when the computer does not read).
  Op 2: bytes from the computer for the OS: up to 48 into X[1..6], low byte first; returns their number.
  Op 3: 1, once, when the computer has asked for a restart.
**/
UINT64
EFIAPI
Woa64UsbSerialOsCall (
  IN     UINT64  Op,
  IN OUT UINT64  *X
  )
{
  UINT64  Done = 0, Want;

  if (!mRunning || !Lock (((Op == 0) || (Op == 3)) ? 0 : 200000)) {
    return 0;
  }

  if ((Op == 3) && mResetAsked) {
    mResetAsked = FALSE;
    Done        = 1;
  }

  if ((Op == 1) && (X != NULL)) {
    Want = (X[1] > 48) ? 48 : X[1];
    while ((Done < Want) && ((mTxW + 1) % TX_RING != mTxR)) {
      mTxRing[mTxW] = (UINT8)(X[2 + Done / 8] >> (8 * (Done % 8)));
      mTxW          = (mTxW + 1) % TX_RING;
      Done++;
    }
  } else if ((Op == 2) && (X != NULL)) {
    X[1] = X[2] = X[3] = X[4] = X[5] = X[6] = 0;
    while ((Done < 48) && (mRxR != mRxW)) {
      X[1 + Done / 8] |= (UINT64)mRxRing[mRxR] << (8 * (Done % 8));
      mRxR             = (mRxR + 1) % RX_RING;
      Done++;
    }
  }

  PollCore ();
  Unlock ();
  return Done;
}

STATIC
VOID
EFIAPI
OnExitBootServices (
  IN EFI_EVENT  Event,
  IN VOID       *Context
  )
{
  UINTN  Index;

  // no DEBUG: ExitBootServices is under way
  if (FeaturePcdGet (PcdWoa64UsbUnderOs)) {
    mOs = TRUE;                 // the port stays up: the EL2 monitor calls Woa64UsbSerialOsCall from here on
    return;
  }

  // the controller off the bus and halted: no DMA into the OS's memory
  mRunning = FALSE;
  Wr (DCTL, Rd (DCTL) & ~DCTL_RUN_STOP);
  for (Index = 0; Index < 100000 && !(Rd (DSTS) & DSTS_DEVCTRLHLT); Index++) {
  }
}

STATIC
EFI_STATUS
MapMmio (
  IN UINT64  Base,
  IN UINT64  Size
  )
{
  EFI_GCD_MEMORY_SPACE_DESCRIPTOR  Desc;
  EFI_STATUS                       Status;

  Status = gDS->GetMemorySpaceDescriptor (Base, &Desc);
  if (EFI_ERROR (Status) || (Desc.GcdMemoryType == EfiGcdMemoryTypeNonExistent)) {
    Status = gDS->AddMemorySpace (EfiGcdMemoryTypeMemoryMappedIo, Base, Size, EFI_MEMORY_UC | EFI_MEMORY_RUNTIME);
    if (EFI_ERROR (Status)) {
      return Status;
    }
  }

  return gDS->SetMemorySpaceAttributes (Base, Size, EFI_MEMORY_UC);
}

STATIC
VOID
PhyUp (
  VOID
  )
{
  ARM_SMC_ARGS  Args;

  // step 3, checked only: the PMU's USB PHY control (bit 0 set: out of isolation)
  ZeroMem (&Args, sizeof (Args));
  Args.Arg0 = TENSOR_SMC_PMU_SEC_REG;
  Args.Arg1 = PMU_USB_PHY;
  Args.Arg2 = PMU_REG_READ;
  ArmCallSmc (&Args);
  DEBUG ((DEBUG_WARN, "Woa64UsbSerial: PMU USB PHY control 0x%lx (%a)\n", Args.Arg0,
          (Args.Arg0 & 1) ? "out of isolation" : "ISOLATED: the bootloader left the PHY off"));
  DEBUG ((DEBUG_WARN, "Woa64UsbSerial: eUSB2 before: RST_CTRL 0x%x CMN_CTRL 0x%x LINKCTRL 0x%x UTMI_CTRL 0x%x\n",
          MmioRead32 (EUSB_BASE + EUSB_RST_CTRL), MmioRead32 (EUSB_BASE + EUSB_CMN_CTRL),
          MmioRead32 (USBCON_BASE + USBCON_LINKCTRL), MmioRead32 (USBCON_BASE + USBCON_UTMI_CTRL)));

  // step 4: the link (Q-channel off, filters, a link reset, VBUS and B-session forced valid), then the eUSB2 PHY
  ClrSet (USBCON_BASE, USBCON_LINKCTRL, 1u << 8, (1u << 9) | (1u << 10) | (1u << 11) | (1u << 12));
  gBS->Stall (500);
  ClrSet (USBCON_BASE, USBCON_LINKCTRL, 0xf0, (1u << 8) | 0xf0);
  ClrSet (USBCON_BASE, USBCON_LINK_CLKRST, 0, 1);
  gBS->Stall (10);
  ClrSet (USBCON_BASE, USBCON_LINK_CLKRST, 1, 0);
  ClrSet (USBCON_BASE, USBCON_UTMI_CTRL, 0, 3);
  ClrSet (EUSB_BASE, EUSB_RST_CTRL, 0, (1u << 0) | (1u << 1) | (1u << 4) | (1u << 5));
  ClrSet (EUSB_BASE, EUSB_CMN_CTRL, 7u << 4, 1u << 10);
  ClrSet (EUSB_BASE, EUSB_PLLCFG0, 0xfffu << 8, 368u << 8);     // repeater mode at 19.2 MHz
  ClrSet (EUSB_BASE, EUSB_PLLCFG1, 0xfu << 8, 0);
  ClrSet (EUSB_BASE, EUSB_TXTUNE, 3u << 1, 0);
  ClrSet (EUSB_BASE, EUSB_TESTSE, 1u << 6, 0);
  ClrSet (EUSB_BASE, EUSB_CMN_CTRL, 1u << 0, 0);
  gBS->Stall (10);
  ClrSet (EUSB_BASE, EUSB_RST_CTRL, 1u << 0, 0);
  gBS->Stall (10);
  ClrSet (EUSB_BASE, EUSB_CMN_CTRL, 0, 1u << 0);
  gBS->Stall (3600);
  ClrSet (EUSB_BASE, EUSB_RST_CTRL, (1u << 4) | (1u << 5), 0);
  DEBUG ((DEBUG_WARN, "Woa64UsbSerial: eUSB2 link made: RST_CTRL 0x%x CMN_CTRL 0x%x LINKCTRL 0x%x UTMI_CTRL 0x%x\n",
          MmioRead32 (EUSB_BASE + EUSB_RST_CTRL), MmioRead32 (EUSB_BASE + EUSB_CMN_CTRL),
          MmioRead32 (USBCON_BASE + USBCON_LINKCTRL), MmioRead32 (USBCON_BASE + USBCON_UTMI_CTRL)));
}

STATIC
BOOLEAN
ControllerStart (
  VOID
  )
{
  UINTN   Index;
  UINT32  Id = Rd (GSNPSID);

  DEBUG ((DEBUG_WARN, "Woa64UsbSerial: DWC3 0x%x; DCTL 0x%x DSTS 0x%x GCTL 0x%x as found\n", Id, Rd (DCTL), Rd (DSTS),
          Rd (GCTL)));
  if ((Id == 0) || (Id == MAX_UINT32)) {
    return FALSE;
  }

  Wr (DCTL, Rd (DCTL) & ~DCTL_RUN_STOP);
  for (Index = 0; Index < 100000 && !(Rd (DSTS) & DSTS_DEVCTRLHLT); Index++) {
    gBS->Stall (1);
  }

  Wr (DCTL, DCTL_CSFTRST);
  for (Index = 0; Index < 100000 && (Rd (DCTL) & DCTL_CSFTRST); Index++) {
    gBS->Stall (1);
  }

  if (Rd (DCTL) & DCTL_CSFTRST) {
    DEBUG ((DEBUG_WARN, "Woa64UsbSerial: the controller's soft reset did not finish (the PHY's clock?): no USB log\n"));
    return FALSE;
  }

  Wr (GCTL, (Rd (GCTL) & ~GCTL_PRTCAP_MASK) | GCTL_PRTCAP_DEVICE);
  mEvtPos = 0;
  Wr (GEVNTADRLO, (UINT32)MemPa (EVT_OFF));
  Wr (GEVNTADRHI, (UINT32)(MemPa (EVT_OFF) >> 32));
  Wr (GEVNTSIZ, GEVNTSIZ_INTMASK | EVT_SIZE);
  Wr (GEVNTCOUNT, Rd (GEVNTCOUNT) & 0xffff);
  Wr (DCFG, Rd (DCFG) & ~0x3ffu);                               // high speed, address 0
  EpCmd (EP0_OUT, CMD_DEPSTARTCFG, 0, 0, 0);
  ConfigEp (EP0_OUT, 0, 64, FALSE, TRUE);
  ConfigEp (EP0_IN, 0, 64, FALSE, TRUE);
  Wr (DALEPENA, (1u << EP0_OUT) | (1u << EP0_IN));
  Wr (DEVTEN, DEVTEN_DISCONN | DEVTEN_USBRST | DEVTEN_CONNDONE);
  mRunning = TRUE;
  Ep0SetupNext ();
  Wr (DCTL, Rd (DCTL) | DCTL_RUN_STOP);
  return TRUE;
}

EFI_STATUS
EFIAPI
Woa64UsbSerialDxeEntry (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_CPU_ARCH_PROTOCOL  *Cpu;
  volatile PSTORE_ZONE   *Zone = (volatile PSTORE_ZONE *)(UINTN)PSTORE_PMSG_BASE;
  UINT64                 El;
  EFI_STATUS             Status;

  __asm__ volatile ("mrs %0, CurrentEL" : "=r" (El));
  DEBUG ((DEBUG_WARN, "Woa64UsbSerial: the firmware runs at EL%lu\n", (El >> 2) & 3));

  if (EFI_ERROR (MapMmio (DWC3_BASE, DWC3_SIZE)) || EFI_ERROR (MapMmio (USBCON_BASE, 0x1000)) ||
      EFI_ERROR (MapMmio (EUSB_BASE, 0x1000)))
  {
    DEBUG ((DEBUG_WARN, "Woa64UsbSerial: cannot map the USB registers: no USB log\n"));
    return EFI_SUCCESS;
  }

  // the controller's memory, uncached (below 4 GiB, as the rest of the firmware's)
  mMem = AllocateAlignedReservedPages (EFI_SIZE_TO_PAGES (MEM_SIZE), SIZE_64KB);    // the OS never uses it
  Status = gBS->LocateProtocol (&gEfiCpuArchProtocolGuid, NULL, (VOID **)&Cpu);
  if ((mMem == NULL) || EFI_ERROR (Status)) {
    DEBUG ((DEBUG_WARN, "Woa64UsbSerial: no memory for the controller: no USB log\n"));
    return EFI_SUCCESS;
  }

  ZeroMem (mMem, MEM_SIZE);
  WriteBackInvalidateDataCacheRange (mMem, MEM_SIZE);
  Status = Cpu->SetMemoryAttributes (Cpu, (EFI_PHYSICAL_ADDRESS)(UINTN)mMem, MEM_SIZE, EFI_MEMORY_UC);
  if (EFI_ERROR (Status)) {
    DEBUG ((DEBUG_WARN, "Woa64UsbSerial: cannot make the controller's memory uncached (%r): no USB log\n", Status));
    return EFI_SUCCESS;
  }

  // the log from its first line: the oldest byte the ring still holds
  mLogCursor = ((Zone->Signature == PSTORE_SIGNATURE) && (Zone->Start < PSTORE_DATA_SIZE)) ?
               (Zone->Start + PSTORE_DATA_SIZE - Zone->Size) % PSTORE_DATA_SIZE : 0;

  PhyUp ();
  if (!ControllerStart ()) {
    return EFI_SUCCESS;
  }

  gBS->CreateEvent (EVT_TIMER | EVT_NOTIFY_SIGNAL, TPL_CALLBACK, Poll, NULL, &mPollEvent);
  gBS->SetTimer (mPollEvent, TimerPeriodic, POLL_100NS);
  gBS->CreateEventEx (EVT_NOTIFY_SIGNAL, TPL_NOTIFY, OnExitBootServices, NULL, &gEfiEventExitBootServicesGuid,
                      &mExitEvent);
  if (FeaturePcdGet (PcdWoa64UsbUnderOs)) {
    EFI_HANDLE  Handle = NULL;

    gBS->InstallProtocolInterface (&Handle, &mOsCallGuid, EFI_NATIVE_INTERFACE, (VOID *)(UINTN)Woa64UsbSerialOsCall);
  }

  DEBUG ((DEBUG_WARN, "Woa64UsbSerial: running as 1209:0001 \"AkiWP woa64 firmware log\" (CDC-ACM), memory at 0x%p\n",
          mMem));
  return EFI_SUCCESS;
}
