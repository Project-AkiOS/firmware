//
//  Woa64El2MonitorDxe: the EL2 side. The vector table, the switch of the boot CPU from EL2 to EL1 at
//  ExitBootServices, and the trampoline secondary CPUs (PSCI CPU_ON) and CPUs waking from power-down suspend come
//  back through, so they too enter Windows at EL1 under the monitor.
//
//  Everything here is reached by PC-relative addressing only (adrp/add): the image is relocated for the OS's virtual
//  address map at SetVirtualAddressMap, while EL2 keeps running it at its physical address with its own identity map.
//
//  Copyright (c) 2026, AkIOS contributors.
//  SPDX-License-Identifier: BSD-2-Clause-Patent
//

#include <AArch64/AsmMacroLib.h>

#define EL2_STACK_SIZE   0x4000      // per CPU, as Woa64El2MonitorDxe.c's mEl2Stack
#define FRAME_SIZE       0x110       // x0-x30, ELR_EL2, SPSR_EL2, pad: 34 x 8 (EL2_FRAME in the C file)

// EL2_REGS (Woa64El2MonitorDxe.c): the values every CPU loads
#define R_HCR            0x00
#define R_SCTLR          0x08
#define R_TCR            0x10
#define R_MAIR           0x18
#define R_TTBR0          0x20
#define R_VBAR           0x28
#define R_VTCR           0x40
#define R_VTTBR          0x48

// CORE_SLOT (Woa64El2MonitorDxe.c): where a CPU enters Windows
#define SLOT_SIZE        0x40
#define SLOT_ENTRY       0x00
#define SLOT_CONTEXT     0x08

//
// Woa64El2Setup (x0 = CPU index): this CPU's EL2 state for the monitor -- identity map, vectors, traps -- and the
// controls EL1 needs to run an OS directly on the hardware. Uses x9-x15 only. Callable with the MMU on or off.
//
ASM_FUNC(Woa64El2Setup)
  adrp  x9, mEl2Regs
  add   x9, x9, :lo12:mEl2Regs
  ldr   x10, [x9, #R_MAIR]
  msr   mair_el2, x10
  ldr   x10, [x9, #R_TCR]
  msr   tcr_el2, x10
  ldr   x10, [x9, #R_TTBR0]
  msr   ttbr0_el2, x10
  isb
  tlbi  alle2
  dsb   ish
  isb
  ldr   x10, [x9, #R_VBAR]
  msr   vbar_el2, x10
  ldr   x10, [x9, #R_SCTLR]
  msr   sctlr_el2, x10
  isb
  ic    iallu
  dsb   ish
  isb
  ldr   x10, [x9, #R_VTCR]          // stage 2 (used once HCR_EL2.VM is set, after ExitBootServices)
  msr   vtcr_el2, x10
  ldr   x10, [x9, #R_VTTBR]
  msr   vttbr_el2, x10
  isb
  tlbi  vmalls12e1
  dsb   ish
  ldr   x10, [x9, #R_HCR]
  msr   hcr_el2, x10
  mrs   x10, midr_el1               // EL1 reads of MIDR/MPIDR return these: the real values
  msr   vpidr_el2, x10
  mrs   x10, mpidr_el1
  msr   vmpidr_el2, x10
  mov   x10, #0x67                  // EL1 may read the physical counter and use the physical timer (bits 0-1);
                                    // an event stream (EVNTEN, bit 6 of the counter: ~5 us) wakes the WFE below
  msr   cnthctl_el2, x10
  msr   cntvoff_el2, xzr
  mov   x10, #0xF                   // ICC_SRE_EL2: SRE, DFB, DIB, Enable (EL1 uses the GIC system registers)
  msr   S3_4_C12_C9_5, x10
  isb
  mov   x10, #0x32FF                // CPTR_EL2: RES1 bits only (TZ clear), no FP/SIMD/SVE/trace traps
  msr   cptr_el2, x10
  isb
  mrs   x10, id_aa64pfr0_el1        // SVE (bits 35:32): EL1 gets the longest vectors the core has. Windows 11's
  ubfx  x10, x10, #32, #4           // kernel uses SVE where the core reports it; trapped and skipped, it stopped
  cbz   x10, 1f                     // (bugcheck 0x32, PHASE1_INITIALIZATION_FAILED)
  mov   x10, #0xF
  msr   S3_4_C1_C2_0, x10           // ZCR_EL2.LEN
  isb
1:
  msr   hstr_el2, xzr
  mrs   x10, pmcr_el0               // MDCR_EL2.HPMN = PMCR_EL0.N: EL1 sees every PMU counter, nothing trapped
  ubfx  x10, x10, #11, #5
  msr   mdcr_el2, x10
  isb
  ret

//
// Woa64El2DropToEl1 (x0 = CPU index): called at EL2 at ReadyToBoot, returns to its caller at EL1 with the same
// translation (the firmware's page tables), caches, stack and interrupt mask, EL2 left to the monitor.
//
ASM_FUNC(Woa64El2DropToEl1)
  stp   x29, x30, [sp, #-32]!
  stp   x19, x20, [sp, #16]
  mov   x19, x0
  mrs   x20, daif                   // the caller's mask, restored at EL1; no interrupt while EL2 changes hands
  msr   daifset, #0xF
  isb

  // EL1 from the current EL2 state, before Woa64El2Setup replaces it
  mrs   x1, sctlr_el2
  mov   x2, #0x100F                 // M, A, C, SA, I
  movk  x2, #0x0208, lsl #16        // WXN (19), EE (25)
  and   x1, x1, x2
  mov   x2, #0x0800                 // SCTLR_EL1 RES1 bits
  movk  x2, #0x30D0, lsl #16
  orr   x1, x1, x2
  msr   sctlr_el1, x1
  mrs   x1, ttbr0_el2
  msr   ttbr0_el1, x1
  msr   ttbr1_el1, xzr
  mrs   x1, tcr_el2                 // T0SZ, IRGN0, ORGN0, SH0, TG0 as they are; PS -> IPS; no TTBR1 walks (EPD1)
  and   x2, x1, #0xFFFF
  ubfx  x3, x1, #16, #3
  orr   x2, x2, x3, lsl #32
  orr   x2, x2, #(1 << 23)
  msr   tcr_el1, x2
  mrs   x1, mair_el2
  msr   mair_el1, x1
  mrs   x1, vbar_el2
  msr   vbar_el1, x1
  mov   x1, #(3 << 20)              // CPACR_EL1.FPEN: FP/SIMD for EL1
  msr   cpacr_el1, x1
  mov   x1, sp
  msr   sp_el1, x1
  isb

  mov   x0, x19
  bl    Woa64El2Setup

  mov   x1, #0x7                    // ICC_SRE_EL1: SRE, DFB, DIB -- the firmware enabled the GIC system registers
  msr   S3_0_C12_C12_5, x1          // through ICC_SRE_EL2 only; its interrupt handler now runs at EL1
  isb

  mov   x1, x20                     // return with the caller's interrupt mask, EL1h
  mov   x2, #0x5
  orr   x1, x1, x2
  msr   spsr_el2, x1
  adr   x1, 1f
  msr   elr_el2, x1
  adrp  x1, mEl2Stack               // SP_EL2: this CPU's monitor stack
  add   x1, x1, :lo12:mEl2Stack
  add   x2, x19, #1
  mov   x3, #EL2_STACK_SIZE
  madd  x1, x2, x3, x1
  mov   sp, x1
  isb
  eret
1:
  ldp   x19, x20, [sp, #16]
  ldp   x29, x30, [sp], #32
  ret

//
// Woa64El2Trampoline (x0 = CPU index, at EL2 with the MMU off: PSCI's entry for CPU_ON and power-down suspend): the
// monitor's state on this CPU, then into Windows at EL1 (MMU off, as PSCI promises) at the entry point it gave.
//
ASM_FUNC(Woa64El2Trampoline)
  mov   x19, x0
  adrp  x1, mEl2Stack
  add   x1, x1, :lo12:mEl2Stack
  add   x2, x19, #1
  mov   x3, #EL2_STACK_SIZE
  madd  x1, x2, x3, x1
  mov   sp, x1
  mov   x0, x19
  bl    Woa64El2Setup
  mov   x1, #0x0800                 // SCTLR_EL1: RES1 only (MMU and caches off)
  movk  x1, #0x30D0, lsl #16
  msr   sctlr_el1, x1
  mov   x1, #(3 << 20)
  msr   cpacr_el1, x1
  mov   x0, x19
  bl    Woa64El2CpuStarted          // log it (C, on the monitor stack)
  adrp  x1, mCoreSlot
  add   x1, x1, :lo12:mCoreSlot
  mov   x2, #SLOT_SIZE
  madd  x1, x19, x2, x1
  ldr   x2, [x1, #SLOT_ENTRY]
  ldr   x0, [x1, #SLOT_CONTEXT]
  msr   elr_el2, x2
  mov   x1, #0x3C5                  // EL1h, DAIF masked
  msr   spsr_el2, x1
  isb
  eret

//
// Woa64El2Smc (x0 = EL2_FRAME *): issue the trapped SMC to EL3 with the guest's x0-x7, results back into x0-x3
//
ASM_FUNC(Woa64El2Smc)
  stp   x29, x30, [sp, #-32]!
  str   x0, [sp, #16]
  mov   x9, x0
  ldp   x0, x1, [x9, #0]
  ldp   x2, x3, [x9, #16]
  ldp   x4, x5, [x9, #32]
  ldp   x6, x7, [x9, #48]
  smc   #0
  ldr   x9, [sp, #16]
  stp   x0, x1, [x9, #0]
  stp   x2, x3, [x9, #16]
  ldp   x29, x30, [sp], #32
  ret

//
// The vector table
//
.macro SAVE_AND_CALL handler
  sub   sp, sp, #FRAME_SIZE
  stp   x0, x1, [sp, #0x00]
  stp   x2, x3, [sp, #0x10]
  stp   x4, x5, [sp, #0x20]
  stp   x6, x7, [sp, #0x30]
  stp   x8, x9, [sp, #0x40]
  stp   x10, x11, [sp, #0x50]
  stp   x12, x13, [sp, #0x60]
  stp   x14, x15, [sp, #0x70]
  stp   x16, x17, [sp, #0x80]
  stp   x18, x19, [sp, #0x90]
  stp   x20, x21, [sp, #0xA0]
  stp   x22, x23, [sp, #0xB0]
  stp   x24, x25, [sp, #0xC0]
  stp   x26, x27, [sp, #0xD0]
  stp   x28, x29, [sp, #0xE0]
  mrs   x0, elr_el2
  mrs   x1, spsr_el2
  stp   x30, x0, [sp, #0xF0]
  str   x1, [sp, #0x100]
  mov   x0, sp
  bl    \handler
  b     Woa64El2Return
.endm

  .section  .text$Woa64El2Vectors, "ax"
  .balign   0x800
  .global   Woa64El2Vectors
Woa64El2Vectors:
  // current EL with SP_EL0: never used
  .balign 0x80
  b     .
  .balign 0x80
  b     .
  .balign 0x80
  b     .
  .balign 0x80
  b     .
  // current EL with SP_ELx: a fault in the monitor itself
  .balign 0x80
  b     Woa64El2SelfSync
  .balign 0x80
  b     .
  .balign 0x80
  b     .
  .balign 0x80
  b     .
  // lower EL, AArch64: the traps (synchronous); IRQ/FIQ/SError are not routed here (HCR_EL2 IMO/FMO/AMO clear)
  .balign 0x80
  b     Woa64El2LowerSync
  .balign 0x80
  b     Woa64El2LowerAsync
  .balign 0x80
  b     Woa64El2LowerAsync
  .balign 0x80
  b     Woa64El2LowerAsync
  // lower EL, AArch32: none
  .balign 0x80
  b     .
  .balign 0x80
  b     .
  .balign 0x80
  b     .
  .balign 0x80
  b     .

Woa64El2LowerSync:
  SAVE_AND_CALL Woa64El2Sync

Woa64El2LowerAsync:
  SAVE_AND_CALL Woa64El2Async

Woa64El2SelfSync:
  SAVE_AND_CALL Woa64El2Fault

Woa64El2Return:
  ldp   x30, x0, [sp, #0xF0]
  ldr   x1, [sp, #0x100]
  msr   elr_el2, x0
  msr   spsr_el2, x1
  ldp   x0, x1, [sp, #0x00]
  ldp   x2, x3, [sp, #0x10]
  ldp   x4, x5, [sp, #0x20]
  ldp   x6, x7, [sp, #0x30]
  ldp   x8, x9, [sp, #0x40]
  ldp   x10, x11, [sp, #0x50]
  ldp   x12, x13, [sp, #0x60]
  ldp   x14, x15, [sp, #0x70]
  ldp   x16, x17, [sp, #0x80]
  ldp   x18, x19, [sp, #0x90]
  ldp   x20, x21, [sp, #0xA0]
  ldp   x22, x23, [sp, #0xB0]
  ldp   x24, x25, [sp, #0xC0]
  ldp   x26, x27, [sp, #0xD0]
  ldp   x28, x29, [sp, #0xE0]
  add   sp, sp, #FRAME_SIZE
  eret
