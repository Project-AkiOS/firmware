/**
  The woa64 firmware's clock: a base date fixed at build time plus the time the architectural counter has counted.

  The shared firmware's RTC library is a placeholder (a constant 2019 date, day 0). Windows' boot manager and loader
  read the clock early, and the 14901 build's binaries are signed with a development certificate valid from
  2015-10-28 to 2017-01-28, so the woa64 firmware gives a date in that window: PcdWoa64RtcBase (Unix seconds; the
  WOA64_RTC_BASE switch of akitawoa64.dsc, 2016-09-01 12:00:00 UTC by default) plus CNTPCT_EL0 / CNTFRQ_EL0.
  SetTime is taken as an offset kept in RAM until the next boot (nothing is written back to the phone's clock yet).
  GetTime and SetTime are system registers and arithmetic: safe as runtime services under the OS.

  With PcdWoa64RtcPmic the base is not the fixed date but the phone's own clock, read once when the library starts:
  the main PMIC's real-time clock, which keeps UTC (Android sets it so), through ACPM, the power-management core's
  message interface: four words into the PMIC channel's queue in the shared memory, the mailbox's doorbell, and the
  answer with the same sequence number polled for. Only at start: under the OS the queues belong to its drivers.
  If the clock does not answer or holds a date that makes no sense, the fixed base stays.

  Copyright (c) 2026, AkIOS contributors.
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#include <PiDxe.h>
#include <Library/ArmGenericTimerCounterLib.h>
#include <Library/BaseLib.h>
#include <Library/DebugLib.h>
#include <Library/IoLib.h>
#include <Library/PcdLib.h>
#include <Library/RealTimeClockLib.h>
#include <Library/TimerLib.h>

STATIC INT64   mOffset;         // seconds added by SetTime
STATIC UINT64  mBase;           // Unix seconds at counter 0, once the phone's clock was read; 0: the fixed base

STATIC
UINT64
NowUnix (
  VOID
  )
{
  UINT64  Freq = ArmGenericTimerGetTimerFreq ();

  if (Freq == 0) {
    Freq = 24576000;            // zuma's arch timer, if CNTFRQ_EL0 was left unset
  }

  return (UINT64)((INT64)(((mBase != 0) ? mBase : FixedPcdGet64 (PcdWoa64RtcBase)) +
                          ArmGenericTimerGetSystemCount () / Freq) + mOffset);
}

// days since 1970-01-01 <-> civil date (Howard Hinnant's algorithms)
STATIC
VOID
CivilFromDays (
  IN  INT64   Z,
  OUT UINT16  *Year,
  OUT UINT8   *Month,
  OUT UINT8   *Day
  )
{
  INT64   Era, Doe, Yoe, Y, Doy, Mp;

  Z  += 719468;
  Era = (Z >= 0 ? Z : Z - 146096) / 146097;
  Doe = Z - Era * 146097;
  Yoe = (Doe - Doe / 1460 + Doe / 36524 - Doe / 146096) / 365;
  Y   = Yoe + Era * 400;
  Doy = Doe - (365 * Yoe + Yoe / 4 - Yoe / 100);
  Mp  = (5 * Doy + 2) / 153;
  *Day   = (UINT8)(Doy - (153 * Mp + 2) / 5 + 1);
  *Month = (UINT8)(Mp < 10 ? Mp + 3 : Mp - 9);
  *Year  = (UINT16)(Y + (*Month <= 2));
}

STATIC
INT64
DaysFromCivil (
  IN UINT16  Year,
  IN UINT8   Month,
  IN UINT8   Day
  )
{
  INT64  Y   = (INT64)Year - (Month <= 2);
  INT64  Era = (Y >= 0 ? Y : Y - 399) / 400;
  INT64  Yoe = Y - Era * 400;
  INT64  Doy = (153 * (Month > 2 ? Month - 3 : Month + 9) + 2) / 5 + Day - 1;
  INT64  Doe = Yoe * 365 + Yoe / 4 - Yoe / 100 + Doy;

  return Era * 146097 + Doe - 719468;
}

//
// ACPM: the shared memory's head and a channel's record hold offsets into the shared memory (checked before use);
// the power-management core's receive queue is where requests go.
//
#define ACPM_MBOX          0x15110000ULL
#define ACPM_SRAM          0x15700000ULL
#define ACPM_SRAM_SIZE     0x58000U
#define ACPM_INITDATA      0xA000U
#define MBOX_INTGR1        0x40
#define SHMEM_CHANS        0x08
#define SHMEM_NUM_CHANS    0x18
#define CHAN_RX_REAR       0x10
#define CHAN_RX_FRONT      0x14
#define CHAN_RX_BASE       0x18
#define CHAN_TX_REAR       0x28
#define CHAN_TX_FRONT      0x2C
#define CHAN_TX_BASE       0x30
#define CHAN_QLEN          0x34
#define CHAN_MLEN          0x38
#define CHAN_SIZE          0x48
#define SEQNUM_SHIFT       16
#define SEQNUM_MASK        (0x3FU << SEQNUM_SHIFT)
#define ACPM_POLL_US       100000
#define PMIC_CHANNEL       2
#define PMIC_RTC           2          // the request's register block: the real-time clock
#define PMIC_READ          0
#define PMIC_UPDATE        2
#define RTC_UPDATE         0x01       // bit 0: latch the running time into the time registers
#define RTC_SEC            0x06       // seconds, minutes, hours, weekday, day, month, year since 2000

STATIC UINT32  mSeq;

STATIC
UINT32
Sram (
  IN UINT32  Offset
  )
{
  return (Offset <= ACPM_SRAM_SIZE - 4) ? MmioRead32 (ACPM_SRAM + Offset) : 0;
}

STATIC
BOOLEAN
InSram (
  IN UINT32  Offset,
  IN UINT32  Size
  )
{
  return (Offset < ACPM_SRAM_SIZE) && (Size <= ACPM_SRAM_SIZE - Offset);
}

STATIC
BOOLEAN
AcpmXfer (
  IN     UINT32  Channel,
  IN OUT UINT32  Cmd[4]
  )
{
  UINT32  Count = Sram (ACPM_INITDATA + SHMEM_NUM_CHANS);
  UINT32  Ch    = Sram (ACPM_INITDATA + SHMEM_CHANS) + Channel * CHAN_SIZE;
  UINT32  Qlen, Mlen, TxBase, RxBase, Front, Next, Rear, RxFront, Mine, Waited, Index, Msg;

  if ((Channel >= Count) || (Count > 64) || !InSram (Ch, CHAN_SIZE)) {
    return FALSE;
  }

  Qlen   = Sram (Ch + CHAN_QLEN);
  Mlen   = Sram (Ch + CHAN_MLEN);
  TxBase = Sram (Ch + CHAN_RX_BASE);
  RxBase = Sram (Ch + CHAN_TX_BASE);
  if ((Qlen == 0) || (Qlen > 1024) || (Mlen < 16) || (Mlen > 256) || !InSram (TxBase, Qlen * Mlen) ||
      !InSram (RxBase, Qlen * Mlen) || !InSram (Sram (Ch + CHAN_RX_REAR), 4) || !InSram (Sram (Ch + CHAN_RX_FRONT), 4) ||
      !InSram (Sram (Ch + CHAN_TX_REAR), 4) || !InSram (Sram (Ch + CHAN_TX_FRONT), 4))
  {
    return FALSE;
  }

  // answers nobody read: marked read
  MmioWrite32 (ACPM_SRAM + Sram (Ch + CHAN_TX_REAR), Sram (Sram (Ch + CHAN_TX_FRONT)));

  mSeq   = mSeq % 63 + 1;
  Mine   = mSeq;
  Cmd[0] = (Cmd[0] & ~SEQNUM_MASK) | (Mine << SEQNUM_SHIFT);
  Front  = Sram (Sram (Ch + CHAN_RX_FRONT)) % Qlen;
  Next   = (Front + 1) % Qlen;
  for (Waited = 0; Sram (Sram (Ch + CHAN_RX_REAR)) == Next; Waited += 20) {
    if (Waited > ACPM_POLL_US) {
      return FALSE;
    }

    MicroSecondDelay (20);
  }

  for (Index = 0; Index < 4; Index++) {
    MmioWrite32 (ACPM_SRAM + TxBase + Mlen * Front + 4 * Index, Cmd[Index]);
  }

  MemoryFence ();
  MmioWrite32 (ACPM_SRAM + Sram (Ch + CHAN_RX_FRONT), Next);
  MemoryFence ();
  MmioWrite32 (ACPM_MBOX + MBOX_INTGR1, 1U << Channel);

  for (Waited = 0; Waited <= ACPM_POLL_US; Waited += 20) {
    Rear    = Sram (Sram (Ch + CHAN_TX_REAR)) % Qlen;
    RxFront = Sram (Sram (Ch + CHAN_TX_FRONT)) % Qlen;
    while (Rear != RxFront) {
      Msg  = RxBase + Mlen * Rear;
      Rear = (Rear + 1) % Qlen;
      if (((Sram (Msg) & SEQNUM_MASK) >> SEQNUM_SHIFT) == Mine) {
        for (Index = 0; Index < 4; Index++) {
          Cmd[Index] = Sram (Msg + 4 * Index);
        }

        MmioWrite32 (ACPM_SRAM + Sram (Ch + CHAN_TX_REAR), Rear);
        return TRUE;
      }
    }

    MmioWrite32 (ACPM_SRAM + Sram (Ch + CHAN_TX_REAR), Rear);
    MicroSecondDelay (20);
  }

  return FALSE;
}

// one register of the main PMIC's clock block: word 0 the block and the register, word 1 the function, the value
// (15:8) and the mask (23:16); the answer's status in 31:24 (0: good) and the value read in 15:8
STATIC
BOOLEAN
RtcAccess (
  IN  UINT32  Function,
  IN  UINT32  Register,
  IN  UINT32  Value,
  IN  UINT32  Mask,
  OUT UINT8   *Out
  )
{
  UINT32  Cmd[4] = { (PMIC_RTC << 8) | (Register & 0xFF), Function | ((Value & 0xFF) << 8) | ((Mask & 0xFF) << 16), 0, 0 };

  if (!AcpmXfer (PMIC_CHANNEL, Cmd) || ((Cmd[1] >> 24) != 0)) {
    return FALSE;
  }

  if (Out != NULL) {
    *Out = (UINT8)(Cmd[1] >> 8);
  }

  return TRUE;
}

// the phone's clock in Unix seconds (UTC); 0 if it did not answer or makes no sense
STATIC
UINT64
PmicNow (
  VOID
  )
{
  UINT8   T[7];
  UINT32  Index, Sec, Min, Hour, Day, Month, Year;

  if (!RtcAccess (PMIC_UPDATE, RTC_UPDATE, 1, 1, NULL)) {
    DEBUG ((DEBUG_WARN, "Woa64Rtc: the phone's clock did not answer\n"));
    return 0;
  }

  MicroSecondDelay (100);
  for (Index = 0; Index < 7; Index++) {
    if (!RtcAccess (PMIC_READ, RTC_SEC + Index, 0, 0, &T[Index])) {
      DEBUG ((DEBUG_WARN, "Woa64Rtc: clock register %x could not be read\n", RTC_SEC + Index));
      return 0;
    }
  }

  Sec   = T[0] & 0x7F;
  Min   = T[1] & 0x7F;
  Hour  = T[2] & 0x1F;
  Day   = T[4] & 0x1F;
  Month = T[5] & 0x0F;
  Year  = 2000 + (T[6] & 0x7F);
  if ((Sec > 59) || (Min > 59) || (Hour > 23) || (Day < 1) || (Day > 31) || (Month < 1) || (Month > 12) || (Year < 2024)) {
    DEBUG ((DEBUG_WARN, "Woa64Rtc: %u-%02u-%02u %02u:%02u:%02u makes no sense: not used\n", Year, Month, Day, Hour, Min, Sec));
    return 0;
  }

  DEBUG ((DEBUG_WARN, "Woa64Rtc: %u-%02u-%02u %02u:%02u:%02u UTC from the phone's clock\n", Year, Month, Day, Hour, Min, Sec));
  return (UINT64)(DaysFromCivil ((UINT16)Year, (UINT8)Month, (UINT8)Day) * 86400 + Hour * 3600 + Min * 60 + Sec);
}

EFI_STATUS
EFIAPI
LibGetTime (
  OUT EFI_TIME               *Time,
  OUT EFI_TIME_CAPABILITIES  *Capabilities
  )
{
  UINT64  Secs;

  if (Time == NULL) {
    return EFI_INVALID_PARAMETER;
  }

  if (Capabilities != NULL) {
    Capabilities->Resolution = 1;
    Capabilities->Accuracy   = 50000000;     // 50 ppm, in ppm * 1e6
    Capabilities->SetsToZero = FALSE;
  }

  Secs = NowUnix ();
  CivilFromDays ((INT64)(Secs / 86400), &Time->Year, &Time->Month, &Time->Day);
  Secs            %= 86400;
  Time->Hour       = (UINT8)(Secs / 3600);
  Time->Minute     = (UINT8)((Secs % 3600) / 60);
  Time->Second     = (UINT8)(Secs % 60);
  Time->Nanosecond = 0;
  Time->TimeZone   = EFI_UNSPECIFIED_TIMEZONE;
  Time->Daylight   = 0;
  Time->Pad1       = 0;
  Time->Pad2       = 0;
  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
LibSetTime (
  IN EFI_TIME  *Time
  )
{
  INT64  Want;

  if ((Time == NULL) || (Time->Year < 1970) || (Time->Year > 9999) || (Time->Month < 1) || (Time->Month > 12) ||
      (Time->Day < 1) || (Time->Day > 31) || (Time->Hour > 23) || (Time->Minute > 59) || (Time->Second > 59))
  {
    return EFI_INVALID_PARAMETER;
  }

  Want = DaysFromCivil (Time->Year, Time->Month, Time->Day) * 86400 + Time->Hour * 3600 + Time->Minute * 60 +
         Time->Second;
  if ((Time->TimeZone != EFI_UNSPECIFIED_TIMEZONE) && (Time->TimeZone >= -1440) && (Time->TimeZone <= 1440)) {
    Want += (INT64)Time->TimeZone * 60;      // UEFI: local time = UTC - TimeZone minutes
  }

  mOffset += Want - (INT64)NowUnix ();
  return EFI_SUCCESS;
}

EFI_STATUS
EFIAPI
LibGetWakeupTime (
  OUT BOOLEAN   *Enabled,
  OUT BOOLEAN   *Pending,
  OUT EFI_TIME  *Time
  )
{
  return EFI_UNSUPPORTED;
}

EFI_STATUS
EFIAPI
LibSetWakeupTime (
  IN  BOOLEAN   Enabled,
  OUT EFI_TIME  *Time
  )
{
  return EFI_UNSUPPORTED;
}

EFI_STATUS
EFIAPI
LibRtcInitialize (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  UINT64  Now, Freq;

  if (FeaturePcdGet (PcdWoa64RtcPmic) && (mBase == 0)) {
    Now  = PmicNow ();
    Freq = ArmGenericTimerGetTimerFreq ();
    if (Freq == 0) {
      Freq = 24576000;
    }

    if (Now > ArmGenericTimerGetSystemCount () / Freq) {
      mBase = Now - ArmGenericTimerGetSystemCount () / Freq;
    }
  }

  return EFI_SUCCESS;
}
