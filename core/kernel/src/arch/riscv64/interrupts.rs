// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/riscv64/interrupts.rs

//! RISC-V trap handling and the external-interrupt controller's arch interface.
//!
//! Sets up the supervisor-mode trap infrastructure:
//! 1. Installs `trap_entry` in `stvec` (direct mode).
//! 2. Clears `sstatus.SIE`, `sstatus.SPP`, `sstatus.SUM` for a clean initial state.
//! 3. Enables the timer and the external interrupt in `sie`, and no other.
//! 4. Brings up AIA ([`super::aia`]): each APLIC domain in MSI delivery mode, probed
//!    on the boot hart, and each hart's IMSIC interrupt file.
//!
//! The trap vector dispatches:
//! - Timer interrupt (scause = 5 | MSB) → `timer::handle_tick()`
//! - External interrupt (scause = 9 | MSB) → `dispatch_external`: IMSIC claim
//!   (`aia::claim`) → `handle_ipi` (TLB shootdown / wakeup) or the device's dispatch
//! - U-mode illegal instruction on an F/D/V opcode with FS Off (scause = 2) → the
//!   first-use trap, `fpu::first_use_trap`
//! - U-mode ecall (scause = 8) → `crate::syscall::dispatch`, called by the vector itself
//!   (`trap_entry`), not through `trap_dispatch`: one frame, as on x86-64
//! - Other U-mode exceptions → spurious-TLB retry, the bound fault handler, or thread
//!   termination
//! - Other S-mode exceptions → the kernel spurious-TLB retry (load/store), the
//!   `copy_user` fixups (a page fault, or an access the bus refused), the Zkr `seed`
//!   probe's fixup and the firmware-granted CSR accesses' fixup (illegal instruction),
//!   else diagnostics + `fatal()`
//!
//! # Device interrupts
//! The controller is AIA, whose mechanism [`super::aia`] holds: each routed APLIC
//! source is forwarded as a message to one hart's IMSIC file, its target, chosen at
//! route time ([`route_device_irq`], through `irq::line_target_cpu`): the boot hart,
//! which enters and leaves a system sleep, while it has a free identity. A message
//! target takes the harts in turn ([`alloc_message_target`], through
//! `irq::next_target_cpu`), so message interrupts spread over them. The hart that takes the
//! external-interrupt trap claims the identity and dispatches the source its entry
//! names; masking and unmasking are APLIC register writes any hart can make.
//!
//! # IPIs
//! A TLB shootdown and a wake of another hart are one message, a store to that hart's
//! IMSIC file ([`super::aia::send_ipi`]), taken as an external interrupt ahead of any
//! device's (`handle_ipi`). The supervisor software interrupt is unused: it is enabled
//! on no hart, and nothing in the kernel raises it.
//!
//! # Modification notes
//! - Device IRQs need no per-device code here: `route_device_irq` picks the source's
//!   target and leaves it masked, and `dispatch_external` forwards every claimed
//!   identity's entry to `crate::irq::dispatch_device_irq`.
//! - Message-signaled targets (`SYS_IRQ_MSG_ALLOC`, `irq::alloc_message`) take an
//!   identity of a hart's file through `alloc_message_target`, with no APLIC source;
//!   the identity's entry (`slot_entry`) anchors the target, and its claim dispatches
//!   it like a routed source.

use super::trap_frame::TrapFrame;
use crate::klog::Level;
use crate::mm::paging::UserAccess;

/// Hardware hart id of the executing hart.
#[cfg(not(test))]
fn current_hart() -> u32
{
    let cpu = super::cpu::current_cpu() as usize;
    // SAFETY: `current_cpu()` is this hart's logical index, below `CPU_COUNT`;
    // `percpu::init_apic_ids` runs before Phase 5 (`kernel_entry`), ahead of its
    // caller (`init_ap`).
    unsafe { crate::percpu::apic_id_for(cpu) }
}

// ── Trap vector ───────────────────────────────────────────────────────────────

/// Naked-asm fragment: store the low 32 bits of `$reg`, the user `sepc` a
/// return to U-mode resumes at, in this hart's `PerCpuData::user_resume_pc`
/// (`{resume_pc}(tp)`, the `resume_pc` operand being
/// `percpu::PERCPU_USER_RESUME_PC_OFFSET`, `tp` the kernel's), for the
/// late-tick record's test of a tick taken in U-mode (`sched::late_tick`).
/// Every return to U-mode runs it with `SIE` clear after its last return
/// work, so the slot always holds the low half of the `sepc` of this hart's
/// latest return to U-mode. `trap_entry` runs it on a return to S-mode as well: a U-mode
/// return always follows before user code runs, and stores again. The SSE
/// completion runs it only for an event that interrupted U-mode, since it can
/// interrupt the window between another return's store and its `sret`. A
/// host test (`sched::late_tick`'s) counts its uses against the returns.
#[cfg(not(test))]
macro_rules! user_resume_store_asm {
    ($reg:literal) => {
        concat!("sw ", $reg, ", {resume_pc}(tp)\n")
    };
}
#[cfg(not(test))]
pub(super) use user_resume_store_asm;

// A naked function takes no `#[expect]` (E0736), so the `too_many_lines` expectation
// sits on this module, which holds `trap_entry` alone.
#[cfg(not(test))]
mod entry
{
    #![expect(
        clippy::too_many_lines,
        reason = "trap_entry is a single naked-asm block; the register save/restore sequence \
                  cannot be meaningfully split"
    )]

    use super::{
        OVERFLOW_CLAIMED, OVERFLOW_STACK, OVERFLOW_STACK_BYTES, kernel_stack_overflow,
        syscall_return_sepc_corrupt, trap_dispatch,
    };

    /// Naked trap entry point installed in `stvec`.
    ///
    /// Handles traps from both U-mode (ecall, page faults) and S-mode (timer,
    /// external interrupts). Saves all GPRs and CSRs to a [`TrapFrame`](super::TrapFrame), calls
    /// `crate::syscall::dispatch` for an ecall from U-mode and `trap_dispatch` for every
    /// other trap, then restores and executes `sret`.
    ///
    /// ## Syscall path
    ///
    /// An ecall from U-mode (`scause` 8) calls the syscall dispatcher directly, as
    /// x86-64's `syscall_entry` does, so a syscall's kernel side is one frame however
    /// large the handlers inlined into the dispatcher are. The dispatcher does the whole
    /// of the syscall's exit work but the frame restore: the return work and the step of
    /// `sepc` past the `ecall` (`syscall::dispatch`). After it returns, the path
    /// checks that the frame's `sepc` is a user address, and halts with a report
    /// (`syscall_return_sepc_corrupt`) when it is not, then takes the restore every trap
    /// takes.
    ///
    /// ## Stack switching invariant
    ///
    /// `sscratch` encodes the trap source:
    /// - S-mode: `sscratch = 0`
    /// - U-mode: `sscratch = &PER_CPU[cpu]` (this hart's `PerCpuData`)
    ///
    /// On U-mode trap entry the handler swaps `t0` with `sscratch` (`csrrw t0, sscratch, t0`),
    /// installs the per-CPU pointer in `tp`, loads the kernel stack top from
    /// `PerCpuData::kernel_rsp` (written by `cpu::set_kernel_trap_stack`), and switches to it
    /// before building the [`TrapFrame`](super::TrapFrame). On a return to U-mode, `sscratch`
    /// is re-armed with `tp` (`&PER_CPU`) before `sret`.
    ///
    /// `context::return_to_user` arms `sscratch` the same way before the first `sret` to U-mode.
    ///
    /// ## Kernel stack overflow
    ///
    /// An S-mode trap pushes its frame on the stack it interrupts. Before the first
    /// store the S-mode path compares the frame's base with the hart's
    /// `PerCpuData::kernel_stack_floor` (one load, one compare-and-branch): a frame
    /// that would land below the floor, in the guard page the direct map leaves
    /// unmapped under every kernel stack (`mm::stack_guard`), is an overflow. The
    /// path then switches to [`OVERFLOW_STACK`] and calls [`kernel_stack_overflow`],
    /// which halts with a diagnostic, instead of faulting again on the guard with
    /// each nested trap until the frames reach the memory below it. A floor of 0
    /// disables the check.
    ///
    /// # Safety
    /// Installed only in `stvec` by `install_trap_vector`; never called from Rust. Requires
    /// `sscratch = 0` while in S-mode and `&PER_CPU` while in U-mode, `tp = &PER_CPU` in
    /// S-mode, and `PerCpuData::kernel_rsp` set to the running thread's kernel stack top
    /// before any return to U-mode.
    #[unsafe(naked)]
    pub(super) unsafe extern "custom" fn trap_entry()
    {
        // Frame layout: 35 × 8 = 280 bytes (size asserted in `trap_frame::tests`).
        // Offsets: x1=0, x2=8, x3=16, x4=24, x5=32, …, x31=240,
        //          sepc=248, scause=256, stval=264, sstatus=272.
        //
        // sscratch convention:
        //   S-mode: sscratch = 0   (trap from S-mode, stack is already the kernel stack)
        //   U-mode: sscratch = &PER_CPU[cpu_id]   (tp value, always non-zero)
        //
        // tp (x4) convention: always = &PER_CPU[cpu_id] in S-mode.
        //   On U-mode entry the trap handler restores tp from sscratch and saves
        //   the user's tp to TrapFrame[tp] via PerCpuData::scratch.
        //   On U-mode return tp is overwritten with the user TLS value from the
        //   TrapFrame; sscratch is set to &PER_CPU before that restore so the
        //   next trap can recover tp.
        core::arch::naked_asm!(
            // ── Determine source privilege ──────────────────────────────────────────
            // Atomically swap t0 (x5) with sscratch:
            //   t0       = old sscratch (&PER_CPU if from U-mode, 0 if from S-mode)
            //   sscratch = old t0 (saved here temporarily)
            "csrrw t0, sscratch, t0",
            "bnez t0, 1f",              // t0 != 0 → came from U-mode

            // ── S-mode path ─────────────────────────────────────────────────────────
            // t0 = 0; sscratch = old_t0; sp = kernel_sp (already correct)
            // Load this hart's stack floor and allocate the TrapFrame below sp; a
            // frame below the floor would land in the stack's guard page.
            "ld t0, {floor}(x4)",
            "addi sp, sp, -280",
            "bltu sp, t0, 5f",
            // Restore t0 = old_t0 and clear sscratch (the S-mode value).
            "csrrw t0, sscratch, zero",
            // Save t0 (x5) before reusing x5 as a temporary.
            "sd x5, 32(sp)",
            // Record original sp (= current sp + 280, the pre-allocation value).
            "addi x5, sp, 280",
            "sd x5, 8(sp)",
            // tp (x4) = &PER_CPU in S-mode; save it to the frame before common path.
            "sd x4, 24(sp)",
            "j 2f",

            // ── U-mode path ─────────────────────────────────────────────────────────
            // t0 (x5) = &PER_CPU; sscratch = old t0 (user's t0); sp = user_sp
            // x4 (tp) = user's tp (we must save it and replace with &PER_CPU)
            "1:",
            // Temporarily park user's tp in PerCpuData::scratch (offset 24 from t0).
            // t0 = &PER_CPU, x4 = user_tp at this point.
            "sd x4, 24(t0)",            // PerCpuData.scratch = user_tp (temporary)
            // Install kernel per-CPU pointer into tp.
            "mv x4, t0",                // tp = &PER_CPU (t0 is x5, x4 is tp)
            // Load kernel stack top from PerCpuData::kernel_rsp (offset 8 from tp).
            "ld t0, 8(x4)",             // t0 = kernel_stack_top
            // Allocate TrapFrame at the top of the kernel stack.
            "addi t0, t0, -280",        // t0 = TrapFrame base
            // Save user sp (x2) into the frame before overwriting sp.
            "sd x2, 8(t0)",
            // Switch to kernel stack.
            "mv sp, t0",                // sp = TrapFrame base
            // Retrieve user's t0 from sscratch; clear sscratch (now in S-mode).
            "csrrw t0, sscratch, x0",   // t0 = user_t0, sscratch = 0
            "sd t0, 32(sp)",            // frame.t0 = user t0
            // Retrieve user's tp from PerCpuData::scratch and save to the frame.
            // x4 (tp) = &PER_CPU at this point; user_tp was parked at offset 24.
            "ld t0, 24(x4)",            // t0 = user_tp (from PerCpuData.scratch)
            "sd t0, 24(sp)",            // frame.tp = user_tp
            // tp (x4) = &PER_CPU remains — common path must NOT save x4 again.

            // ── Save remaining registers (x2, x4, x5 already saved above) ──────────
            "2:",
            "sd x1,   0(sp)",           // ra
            // x2 (sp) saved above in both paths
            "sd x3,  16(sp)",           // gp
            // x4 (tp) saved by both paths above (kernel tp or user tp)
            // x5 (t0) saved by both paths above
            "sd x6,  40(sp)",
            "sd x7,  48(sp)",
            "sd x8,  56(sp)",
            "sd x9,  64(sp)",
            "sd x10, 72(sp)",           // a0
            "sd x11, 80(sp)",
            "sd x12, 88(sp)",
            "sd x13, 96(sp)",
            "sd x14,104(sp)",
            "sd x15,112(sp)",
            "sd x16,120(sp)",
            "sd x17,128(sp)",           // a7 (syscall number)
            "sd x18,136(sp)",
            "sd x19,144(sp)",
            "sd x20,152(sp)",
            "sd x21,160(sp)",
            "sd x22,168(sp)",
            "sd x23,176(sp)",
            "sd x24,184(sp)",
            "sd x25,192(sp)",
            "sd x26,200(sp)",
            "sd x27,208(sp)",
            "sd x28,216(sp)",
            "sd x29,224(sp)",
            "sd x30,232(sp)",
            "sd x31,240(sp)",
            // Save supervisor CSRs, scause last: t0 keeps it for the dispatch.
            "csrr t0, sepc",
            "sd   t0, 248(sp)",
            "csrr t0, stval",
            "sd   t0, 264(sp)",
            "csrr t0, sstatus",
            "sd   t0, 272(sp)",
            "andi t1, t0, {spp}",
            "csrr t0, scause",
            "sd   t0, 256(sp)",
            // A trap from S-mode copies the addresses its return resumes by, the
            // interrupted pc and ra, to the interrupted thread's shadow stack.
            "beqz t1, 10f",
            "csrr t0, sepc",
            super::super::shadow_stack::sspush_t0_asm!(),
            super::super::shadow_stack::sspush_ra_asm!(),
            "ld   t0, 256(sp)",
            "10:",

            // ── Dispatch ────────────────────────────────────────────────────────────
            // tp (x4) = &PER_CPU throughout dispatch (compiler treats tp as reserved).
            // scause 8 is an ecall from U-mode (an S-mode ecall, cause 9, traps to
            // M-mode): the syscall path. Every other cause takes trap_dispatch (7:),
            // which returns to the restore (9:).
            "mv a0, sp",
            "li t1, 8",
            "bne t0, t1, 7f",
            "call {syscall}",
            // Bit 63 set: a kernel-half sepc, which no user address has; sret would
            // leave for kernel text in U-mode. A corrupt frame (8:).
            "ld t0, 248(sp)",
            "bltz t0, 8f",

            // ── Restore sepc and sstatus ────────────────────────────────────────────
            "9:",
            // Restore sstatus FIRST so SPP and SPIE match the saved trap context.
            // Without this, a context switch during dispatch can leave sstatus.SPP
            // from a different thread's trap, causing sret to return at the wrong
            // privilege level.
            "ld t0, 272(sp)",
            "csrw sstatus, t0",
            "ld t0, 248(sp)",
            "csrw sepc, t0",
            // The return pc as this hart's resume PC (`user_resume_store_asm`),
            // tp being the kernel's on either return.
            super::user_resume_store_asm!("t0"),

            // ── Restore sscratch and tp (privilege-dependent) ────────────────────────
            // Check sstatus.SPP (bit 8): 0 = return to U-mode, 1 = return to S-mode.
            // Reads the sstatus restored above (the trap context's SPP), not the CSR value
            // left by dispatch.
            "csrr t0, sstatus",
            "srli t0, t0, 8",
            "andi t0, t0, 1",
            "bnez t0, 3f",

            // U-mode return: set sscratch = &PER_CPU for the next U-mode trap,
            // then restore x1 and x4 (user TLS pointer) from the TrapFrame.
            "csrw sscratch, x4",
            "ld x1,   0(sp)",
            "ld x4,  24(sp)",
            "j 4f",

            // S-mode return: do NOT restore x4 (tp). tp is kernel-reserved and
            // already holds &PER_CPU[current_cpu]. The TrapFrame's x4 is stale
            // if schedule() migrated this thread to a different CPU during the
            // trap (e.g. timer preemption during a shootdown spin loop).
            // The frame's ra and sepc are checked against the copies the entry
            // made. a0 is trap_dispatch's return: a landing pad to resume at in
            // place of sepc, whose copy is then dropped, or 0.
            "3:",
            "ld x1,   0(sp)",
            super::super::shadow_stack::sspopchk_ra_asm!(),
            "bnez a0, 11f",
            "ld t0, 248(sp)",
            super::super::shadow_stack::sspopchk_t0_asm!(),
            "csrw sepc, t0",
            "j 4f",
            "11:",
            super::super::shadow_stack::ssrdp_asm!("t0"),
            "beqz t0, 12f",
            "ld t0, 0(t0)",
            super::super::shadow_stack::sspopchk_t0_asm!(),
            "12:",
            "csrw sepc, a0",

            // ── Restore remaining registers ──────────────────────────────────────────
            // x1 (ra) and x4 (tp): handled above.
            // x2 (sp): restored last since it changes the addressing base.
            "4:",
            // x2 restored last
            "ld x3,  16(sp)",
            // x4 already handled above
            "ld x5,  32(sp)",
            "ld x6,  40(sp)",
            "ld x7,  48(sp)",
            "ld x8,  56(sp)",
            "ld x9,  64(sp)",
            "ld x10, 72(sp)",
            "ld x11, 80(sp)",
            "ld x12, 88(sp)",
            "ld x13, 96(sp)",
            "ld x14,104(sp)",
            "ld x15,112(sp)",
            "ld x16,120(sp)",
            "ld x17,128(sp)",
            "ld x18,136(sp)",
            "ld x19,144(sp)",
            "ld x20,152(sp)",
            "ld x21,160(sp)",
            "ld x22,168(sp)",
            "ld x23,176(sp)",
            "ld x24,184(sp)",
            "ld x25,192(sp)",
            "ld x26,200(sp)",
            "ld x27,208(sp)",
            "ld x28,216(sp)",
            "ld x29,224(sp)",
            "ld x30,232(sp)",
            "ld x31,240(sp)",
            "ld x2,   8(sp)",           // restore sp last (user sp or original kernel sp)
            "sret",

            // ── Every trap but a U-mode ecall ───────────────────────────────────────
            // a0 = the frame (set above).
            "7:",
            "call {dispatch}",
            "j 9b",

            // ── Corrupt syscall return sepc (never returns) ─────────────────────────
            "8:",
            "mv a0, sp",
            "call {corrupt}",
            "unimp",

            // ── Kernel stack overflow (never returns) ───────────────────────────────
            // sp = the frame base below the floor; t0 = the floor; sscratch = the
            // interrupted t0, abandoned. The first hart to get here takes the
            // overflow stack; any other parks.
            "5:",
            "mv a3, t0",                // a3 = floor
            "addi a2, sp, 280",         // a2 = the interrupted sp
            "la t0, {claim}",
            "li t1, 1",
            // The kernel target enables A, but the naked-asm assembler is not
            // handed it; enable it for this one instruction.
            ".option push",
            ".option arch, +a",
            "amoswap.w.aq t1, t1, (t0)",
            ".option pop",
            "bnez t1, 6f",
            "la sp, {overflow_stack}",
            "li t1, {overflow_bytes}",
            "add sp, sp, t1",
            // With shadow stacks on, the overflow stack's own: the interrupted
            // one can be what faulted.
            "la t0, {overflow_ssp}",
            "ld t0, 0(t0)",
            "beqz t0, 13f",
            "csrw {csr_ssp}, t0",
            "13:",
            "csrw sscratch, zero",
            "csrr a0, sepc",
            "csrr a1, stval",
            "call {overflow}",
            "6:",
            "wfi",
            "j 6b",

            dispatch = sym trap_dispatch,
            syscall = sym crate::syscall::dispatch,
            corrupt = sym syscall_return_sepc_corrupt,
            floor = const crate::percpu::PERCPU_KERNEL_STACK_FLOOR_OFFSET,
            claim = sym OVERFLOW_CLAIMED,
            overflow_stack = sym OVERFLOW_STACK,
            overflow_bytes = const OVERFLOW_STACK_BYTES,
            overflow = sym kernel_stack_overflow,
            overflow_ssp = sym super::super::shadow_stack::OVERFLOW_SSP,
            csr_ssp = const super::super::shadow_stack::CSR_SSP,
            spp = const 1 << 8,
            resume_pc = const crate::percpu::PERCPU_USER_RESUME_PC_OFFSET,
        );
    }
}

#[cfg(not(test))]
use entry::trap_entry;

/// Bytes of [`OVERFLOW_STACK`]: room for `kernel_stack_overflow`'s report and
/// `fatal`. One kernel stack, [`crate::sched::KERNEL_STACK_PAGES`] pages, so no
/// stack the kernel's code runs on is smaller than a thread's, the size the
/// `large_stack_frames` threshold of `core/kernel/clippy.toml` derives from.
#[cfg(not(test))]
const OVERFLOW_STACK_BYTES: usize = crate::sched::KERNEL_STACK_PAGES * crate::mm::PAGE_SIZE;

/// The stack a hart switches to when its S-mode trap entry finds a kernel
/// stack overflow (`trap_entry` § Kernel stack overflow). One for all harts:
/// the first to overflow claims it through [`OVERFLOW_CLAIMED`] and halts
/// there with its report; a later one parks without a report.
#[cfg(not(test))]
#[repr(C, align(16))]
struct OverflowStack([u8; OVERFLOW_STACK_BYTES]);

/// Storage of the overflow stack; written only by the asm in `trap_entry`
/// (through `sp`) after it claims [`OVERFLOW_CLAIMED`].
#[cfg(not(test))]
static mut OVERFLOW_STACK: OverflowStack = OverflowStack([0; OVERFLOW_STACK_BYTES]);

/// Nonzero once a hart has claimed [`OVERFLOW_STACK`].
#[cfg(not(test))]
static OVERFLOW_CLAIMED: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Report a kernel stack overflow `trap_entry` caught and halt: the trap at
/// `sepc` (with `stval`) found the stack pointer `sp` within a frame of the
/// stack's floor `floor`. Runs on [`OVERFLOW_STACK`].
#[cfg(not(test))]
extern "C" fn kernel_stack_overflow(sepc: u64, stval: u64, sp: u64, floor: u64) -> !
{
    crate::kprintln_direct!(emergency: "kernel stack overflow, cpu={}", super::cpu::current_cpu());
    // Kernel addresses; `fatal` halts: serial only
    // (core/kernel/docs/cross-boundary-disclosure.md § Kernel console
    // diagnostics).
    crate::kprintln_serial!(
        emergency: "  sepc={:#x}  stval={:#x}  sp={:#x}  floor={:#x}",
        sepc,
        stval,
        sp,
        floor
    );
    crate::fatal("kernel stack overflow");
}

/// Report a syscall whose frame returns to a kernel-half `sepc` and halt: the
/// frame is corrupt, since no user address has bit 63 set (`user_va_top` is at
/// most `1 << 56`) and `SYS_THREAD_WRITE_REGS` refuses one
/// (`TrapFrame::sanitize_for_user_resume`), and its `sret` would leave for kernel
/// text in U-mode. Called by `trap_entry`'s syscall path (`trap_entry` § Syscall
/// path) after the dispatcher returns, with `frame` the live frame.
#[cfg(not(test))]
extern "C" fn syscall_return_sepc_corrupt(frame: *const TrapFrame) -> !
{
    // SAFETY: trap_entry passes this hart's live frame, which no other path
    // accesses while its thread runs; the reference lives for these reads,
    // none of which can block.
    let live = unsafe { &*frame };
    // The kernel-range `sepc` and the frame's `ra`/`sp` are kernel VAs, and
    // `fatal` halts only this hart: serial only
    // (core/kernel/docs/cross-boundary-disclosure.md § Kernel console
    // diagnostics).
    crate::kprintln_direct!(
        emergency: "ecall return: sepc in the kernel range, cpu={}",
        super::cpu::current_cpu()
    );
    crate::kprintln_serial!(
        emergency: "  sepc={:#x} ra={:#x} sp={:#x} a7={:#x}",
        live.sepc,
        live.ra,
        live.sp,
        live.a7
    );
    crate::fatal("TrapFrame sepc corruption");
}

/// TLB shootdown / wakeup IPI handler.
///
/// Services any per-CPU shootdown request that names this hart (flush + ack),
/// then posts this hart's `percpu::return_work::PREEMPT` for a wakeup IPI.
///
/// Called with the IPI claimed (`aia::claim`), never before: the claim clears
/// the one pending bit every IPI shares, so an IPI that arrives after the scan
/// below pends the bit again and traps again, while a scan made first would
/// miss a request stored after it and have the claim take that request's IPI.
/// `aia::claim` orders the claim before the reads made here.
#[cfg(not(test))]
fn handle_ipi()
{
    // A shootdown and a wakeup share the identity; a wakeup-only IPI simply
    // finds no request naming this hart below.
    let hart_id = super::cpu::current_cpu() as usize;
    // SAFETY: IPI-handler context on hart_id in S-mode; issuing sfence.vma here
    // is valid.
    unsafe {
        crate::mm::tlb_shootdown::service_shootdowns(hart_id);
    }

    // A wakeup IPI follows every link another hart makes on this one while
    // it runs a thread (a link that clears its idle wake flag instead
    // precedes its idle loop's dispatch, invariant 4 of the section below): the
    // wake's correctness rests on the producer linking its thread before it
    // sends the IPI and on the idle loop's masked check-and-halt
    // (core/kernel/docs/scheduling-internals.md § Wake Protocol Invariants).
    // The PREEMPT post makes the return to U-mode that follows take the full
    // preemption decision, with the sender's link visible, even when the
    // sender's own test of the link read this hart's level before a dispatch
    // here changed it (§ Return Work). A shootdown-only interrupt, which
    // cannot be told apart, posts it too, and its return decides nothing.
    // SAFETY: interrupt context on a hart whose per-CPU pointer is installed.
    unsafe { crate::percpu::post_return_work(crate::percpu::return_work::PREEMPT) };
}

/// End the idle halt's stamp for an interrupt other than the tick that
/// interrupted S-mode (`sstatus_at_entry`'s SPP set): its handler runs with
/// `SIE` clear, and a tick it delays is the guest's (`sched::late_tick`).
#[cfg(not(test))]
#[inline]
fn end_halt_from_s_mode(sstatus_at_entry: u64)
{
    if sstatus_at_entry & (1 << 8) != 0
    {
        crate::sched::late_tick::end_halt();
    }
}

/// Main trap dispatch routine, called by `trap_entry` with interrupts disabled
/// (sstatus.SIE is cleared on trap entry) for every trap but an ecall from
/// U-mode, which `trap_entry` sends to `syscall::dispatch` itself, and whose
/// return is the syscall exit's (`syscall::finish_syscall`): [`handle_trap`],
/// then, for a trap taken from U-mode, the return to U-mode's work: for an
/// interrupt, a sole-reference drain pass, its upcall delivery point and the
/// wake-preemption decision (`sched::interrupt_return_work`), for an exception
/// the signals to finish and the decision (`sched::exception_return_work`), each
/// behind one test of this hart's return-work word.
///
/// Returns the landing pad a trap from S-mode resumes at in place of the
/// interrupted pc ([`kernel_exception`]), or 0. It is returned rather than
/// stored in the frame, since `trap_entry` checks the frame's `sepc` against
/// the copy it keeps on the shadow stack.
#[cfg(not(test))]
extern "C" fn trap_dispatch(frame: *mut TrapFrame) -> u64
{
    // SAFETY: trap_entry passes this hart's live, valid frame; a single read,
    // before handle_trap can block.
    let scause = unsafe { (*frame).scause };
    // SAFETY: as for the read above.
    let sstatus_at_entry = unsafe { (*frame).sstatus };
    let landing_pad = handle_trap(frame);
    // SPP (bit 8) clear: the trap came from U-mode.
    if sstatus_at_entry & (1 << 8) == 0
    {
        let deliver = || {
            // A pending run-limit fault (core/kernel/docs/scheduler.md § Run
            // Limit), then the interrupt delivery point of an upcall posted
            // with UPCALL_ANY_INSTRUCTION (docs/fault-handling.md
            // § Asynchronous Upcalls): the trap is handled and completed.
            // SAFETY: U-mode origin, so frame is the thread's live frame on
            // its kernel stack; no lock is held, SIE = 0.
            unsafe { crate::sched::run_limit::deliver_at_interrupt(frame) };
            // SAFETY: as for the delivery above.
            unsafe { crate::ipc::upcall::deliver_at_interrupt(frame) };
        };
        if scause >> 63 != 0
        {
            // SAFETY: the end of an interrupt from U-mode on the interrupted
            // thread's kernel stack, its frame published, the interrupt
            // handled and completed; no lock is held, SIE = 0.
            unsafe { crate::sched::interrupt_return_work(deliver) };
        }
        else
        {
            // SAFETY: the end of an exception from U-mode that handle_trap
            // resumed, on the thread's kernel stack, its frame published; no
            // lock is held, SIE = 0.
            unsafe { crate::sched::exception_return_work(deliver) };
        }
    }
    landing_pad
}

/// [`trap_dispatch`]'s body: the scause dispatch. Returns the landing pad
/// `trap_dispatch` returns.
///
/// `frame` is the live frame `trap_entry` built on this hart's kernel stack.
/// It is held as a raw pointer, and each access derives a reference for that
/// access alone: the trap can block or be switched out (a fault delivery, a
/// timer-tick preemption), during which other paths access the
/// same frame through the thread's published `trap_frame`
/// (`SYS_THREAD_READ_REGS` / `SYS_THREAD_WRITE_REGS`, the FS/VS writes of
/// `fpu::switch_out_save` and `fpu::switch_in_restore`), so no reference may
/// live across those points
/// (core/kernel/docs/arch-interface.md § `trap_frame`).
#[cfg(not(test))]
#[expect(
    clippy::inline_always,
    reason = "trap_dispatch is the one caller; left out of line, every trap but a syscall \
              (which trap_entry sends to the syscall dispatcher) pays a second frame and the \
              callee-saved spills of this body"
)]
#[inline(always)]
fn handle_trap(frame: *mut TrapFrame) -> u64
{
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every read is of a field of this hart's live trap frame, which trap_entry \
                  passes and nothing else accesses before the reads end"
    )]
    // SAFETY: trap_entry passes this hart's live, valid frame; these reads
    // end here, before anything can block (the same holds for every frame
    // access in this function: each is a single read or write, or a call that
    // cannot block).
    let (scause, sstatus_at_entry, stval) =
        unsafe { ((*frame).scause, (*frame).sstatus, (*frame).stval) };
    let is_interrupt = scause >> 63 != 0;
    let cause_code = scause & !(1u64 << 63);

    if is_interrupt
    {
        match cause_code
        {
            5 =>
            {
                // Supervisor timer interrupt, with the interrupted pc when it
                // interrupted U-mode (SPP clear).
                // SAFETY: a single read of the live frame (see the top).
                let user_pc = (sstatus_at_entry & (1 << 8) == 0).then(|| unsafe { (*frame).sepc });
                super::timer::handle_tick(user_pc);
            }
            9 =>
            {
                end_halt_from_s_mode(sstatus_at_entry);
                // Supervisor external interrupt: this hart's IMSIC file has a
                // pending identity, an IPI's or a device's.
                dispatch_external();
            }
            _ =>
            {
                // SAFETY: a single read of the live frame (see the top).
                let sepc = unsafe { (*frame).sepc };
                // `sepc` is a kernel VA when the interrupt lands in S-mode, and
                // `fatal` halts only this hart: serial only
                // (core/kernel/docs/cross-boundary-disclosure.md § Kernel
                // console diagnostics).
                crate::kprintln_direct!(emergency: "unknown interrupt: scause={:#x}", scause);
                crate::kprintln_serial!(emergency: "  sepc={:#x}", sepc);
                crate::fatal("unhandled interrupt");
            }
        }
        // The end of an interrupt from U-mode (the return work: the sole-reference
        // drain pass, the upcall delivery point and the wake-preemption decision)
        // is trap_dispatch's.
    }
    else if cause_code == 2
        && (sstatus_at_entry & (1 << 8)) == 0
        && super::encoding::is_first_use_trap(sstatus_at_entry, stval)
    {
        // U-mode illegal-instruction trap on an F/D/V opcode with the units
        // Off (one refused with them on is the thread's fault, which the
        // last arm takes): the first-use trap. It marks the thread as using
        // its extended state and makes that state live, writing FS/VS Clean
        // into the frame, which trap_entry restores before sret; sepc is not
        // advanced, so the instruction re-executes.
        // SAFETY: supervisor mode with SIE = 0, from a U-mode trap; frame is
        // this hart's live frame, the running thread's, to which no reference
        // is held across the call.
        unsafe {
            super::fpu::first_use_trap(frame);
        }
    }
    else
    {
        let satp_val: u64;
        let sstatus_val: u64;
        // SAFETY: reading CSRs is safe in S-mode.
        unsafe {
            core::arch::asm!("csrr {}, satp", out(reg) satp_val, options(nostack, nomem));
        }
        // SAFETY: as for satp: a CSR read in S-mode.
        unsafe {
            core::arch::asm!("csrr {}, sstatus", out(reg) sstatus_val, options(nostack, nomem));
        }

        // Check if the fault came from U-mode (SPP bit 8 = 0) or S-mode (SPP = 1).
        let is_userspace = (sstatus_val & (1 << 8)) == 0;

        // Spurious stale-TLB retry: a U-mode page fault (instruction=12, load=13, store/AMO=15)
        // that the live tables already satisfy is a stale entry from an elided shootdown
        // (core/kernel/docs/memory-internals.md § SMP TLB Shootdown). Flush it locally and
        // re-execute the instruction (sepc not advanced); genuine faults fall through to the
        // kill path.
        if is_userspace && let Some(access) = page_fault_access(cause_code)
        {
            // SAFETY: S-mode; the faulting hart's satp is still active (no
            // context switch since trap entry — SIE is clear).
            if unsafe { super::paging::user_fault_is_spurious(stval, access) }
            {
                // SAFETY: S-mode; drops the stale TLB entry so the retried
                // instruction re-walks the now-satisfying mapping.
                unsafe {
                    super::paging::flush_page(stval);
                }
                return 0;
            }
        }

        if is_userspace
        {
            // SAFETY: U-mode origin: frame is the faulting thread's live frame on
            // its kernel stack, SIE is clear, and no lock is held.
            unsafe { user_exception(frame, cause_code, scause) };
            return 0;
        }
        // SAFETY: S-mode origin: frame is the live frame of the kernel thread
        // that trapped, which no other path reaches.
        return unsafe { kernel_exception(frame, cause_code, scause, sstatus_val, satp_val) };
    }
    0
}

/// A U-mode exception the kernel cannot resolve: redirect it to the thread's
/// bound fault handler, and return when the handler resumes the thread; else
/// terminate the thread.
///
/// # Safety
/// `frame` is the live trap frame of the running user thread on its kernel
/// stack, SIE is clear, and no lock is held.
#[cfg(not(test))]
unsafe fn user_exception(frame: *mut TrapFrame, cause_code: u64, scause: u64)
{
    // SAFETY: current_tcb() returns this CPU's running thread; valid
    // in exception context because we entered from a running user thread.
    let tcb = unsafe { crate::syscall::current_tcb() };

    // Redirect a kernel-unresolvable U-mode exception to the thread's
    // bound fault handler, if any. Page faults (cause 12/13/15) carry
    // `FAULT_KIND_VM`; every other U-mode exception carries
    // `FAULT_KIND_EXCEPTION` (see `fault_info_for`). On a resume reply the
    // trap returns and `sret` re-executes the faulting instruction (sepc
    // is not advanced for faults) or continues from a handler-modified
    // sepc.
    // SAFETY: the shared reference lives only for the call, which reads
    // the frame and cannot block.
    let info = fault_info_for(cause_code, unsafe { &*frame });
    // SAFETY: tcb is the running user thread; has_handler only reads the
    // atomic binding of the fault's class.
    let handler_bound = !tcb.is_null() && unsafe { crate::ipc::fault::has_handler(tcb, info.kind) };
    if handler_bound
    {
        // SAFETY: frame is the live trap frame on this kernel stack; the
        // redirect points trap_frame at it for the handler's reg access
        // and returns whether to resume.
        if unsafe { redirect_user_fault(tcb, frame, &info) }
        {
            return;
        }
        // Handler declined (Kill) — fall through to terminate the thread.
    }
    else
    {
        // SAFETY: tcb is the running user thread or null.
        unsafe { crate::ipc::fault::report_unbound_kill(tcb) };
    }

    // SAFETY: tcb is the running user thread or null, frame its live trap
    // frame (contract); no lock is held.
    unsafe { terminate_faulted_thread(tcb, frame, cause_code, scause) }
}

/// Report the terminal U-mode exception `cause_code` of `tcb`, commit its
/// exit with the fault's reason, post its death notifications, and switch
/// away for good.
///
/// # Safety
/// `tcb` is the running user thread or null, `frame` its live trap frame on
/// its kernel stack; no lock is held.
#[cfg(not(test))]
unsafe fn terminate_faulted_thread(
    tcb: *mut crate::sched::thread::ThreadControlBlock,
    frame: *mut TrapFrame,
    cause_code: u64,
    scause: u64,
) -> !
{
    let tid = if tcb.is_null()
    {
        0u32
    }
    else
    {
        // SAFETY: tcb validated non-null.
        unsafe { (*tcb).thread_id }
    };

    // The hart printing, re-read: a declined delivery blocked above and
    // may have resumed this thread on another hart than the trap's.
    crate::kprintln_fault!(
        warn: "USERSPACE FAULT: tid={} cpu={} cause={} (scause={:#x})",
        tid,
        super::cpu::current_cpu(),
        riscv_exception_name(cause_code),
        scause
    );
    // SAFETY: the shared reference lives only for these reads and the
    // dump, none of which can block; a declined fault delivery that
    // blocked has already returned.
    let live = unsafe { &*frame };
    crate::kprintln_fault!(warn: "  sepc={:#018x}  stval={:#018x}", live.sepc, live.stval);
    dump_riscv_regs(live, Level::Warn, crate::klog::print_fault);

    if !tcb.is_null()
    {
        // Commit Exited under the thread's sched_lock and this CPU's
        // scheduler.lock (exit_current). See
        // core/kernel/docs/thread-lifecycle-and-sleep.md § Lifecycle State Machine.
        // The reason (`EXIT_FAULT_BASE + cause_code`) is written in the
        // same hold. A refusal means the thread is already `Exited` (an
        // object-teardown stop recorded `EXIT_KILLED`, or a
        // `dealloc_object(Thread)` committed `Exited`); the posts below
        // still carry the fault class (no death walk posts `EXIT_KILLED`).
        // An exception code is below 64, so the reason stays in the fault range.
        let reason = syscall::EXIT_FAULT_BASE.saturating_add(cause_code);

        // Terminal fault (no handler bound, or a Kill outcome: the handler
        // replied KILL or its side cancelled the episode; see docs/fault-handling.md
        // § Delivery, Resume, and Kill): record it on the faulting thread's
        // address space before the `Exited` commit, so a holder that reads
        // the thread `Exited` also reads the space ended
        // (core/kernel/docs/syscalls.md § `SYS_CAP_INFO`); its observers
        // are posted below. Reached only on the terminal path; normal
        // thread_exit never lands here.
        // SAFETY: tcb validated non-null.
        let aspace = unsafe { (*tcb).address_space };
        // SAFETY: address_space may be null for kernel threads, which
        // record_aspace_end handles; no death_lock is held.
        let aspace_post = unsafe { crate::sched::record_aspace_end(aspace, reason) };

        // SAFETY: tcb validated non-null.
        let _ = unsafe { crate::sched::exit_current(tcb, reason) };

        // Post death notification if bound (exit_reason = EXIT_FAULT_BASE + cause_code).
        // SAFETY: tcb validated non-null; exit_current has marked it Exited and no
        // lock is held. The trap came from U-mode, so the walk may take interrupts
        // between batches of observers, with preemption disabled: the thread stays on
        // this hart until the schedule below.
        unsafe {
            crate::sched::post_death_notification(tcb, reason);
        }

        // Notify the address-space observers recorded above with the
        // fault class so procmgr can tear the whole process down.
        // SAFETY: aspace_post comes from this path's record, and the
        // thread has stayed on this hart since (the post above takes
        // interrupts with preemption disabled); it is now Exited and
        // no lock is held. Its walk takes interrupts the same way.
        unsafe {
            crate::sched::post_aspace_death_notification(&aspace_post);
        }
    }

    // SAFETY: schedule(Requeue::IfRunnable) context-switches away; the exited thread
    // is never re-enqueued.
    unsafe {
        crate::sched::schedule(crate::sched::Requeue::IfRunnable);
    }
    // Unreachable for an exited thread, but guard against schedule returning.
    loop
    {
        // SAFETY: wfi is a RISC-V instruction; waits for interrupt.
        unsafe {
            core::arch::asm!("wfi", options(nomem, nostack));
        }
    }
}

/// An S-mode exception: retry a stale TLB entry (a page fault's, or a store
/// access fault's on a former shadow-stack page), redirect a user copy that
/// faulted or whose access the bus refused, a trapped `seed` CSR read or a
/// trapped firmware-granted CSR access (`sstateen0`, `senvcfg`, the AIA CSRs)
/// to its fixup, and otherwise report the exception and halt the hart. Returns
/// the fixup to resume at, or 0 for the trapped instruction.
/// `sstatus_val` and `satp_val` are the CSRs read at the trap.
///
/// # Safety
/// `frame` is the live trap frame of the kernel thread that trapped, which no
/// other path reaches, and SIE is clear.
#[cfg(not(test))]
unsafe fn kernel_exception(
    frame: *mut TrapFrame,
    cause_code: u64,
    scause: u64,
    sstatus_val: u64,
    satp_val: u64,
) -> u64
{
    use super::paging::KernelAccess;

    let cpu = super::cpu::current_cpu();
    // An S-mode trap is taken by the kernel thread itself, so no other
    // path reaches this frame; the reference lives for the trap's
    // remaining, non-blocking work.
    // SAFETY: frame is the live frame (contract); nothing below blocks
    // before `fatal` or the return.
    let live = unsafe { &*frame };
    // Spurious stale-TLB retry for the kernel: a load or store fault
    // the kernel's tables already satisfy is an invalid entry this hart
    // cached before a closed direct-map hole (`mm::stack_guard`).
    // Flush it locally and re-execute. It runs before the user-copy
    // fixup, so a stale entry for a copy's kernel-side buffer retries
    // too; a user-half `stval` is never a kernel spurious fault.
    let access = match cause_code
    {
        13 => Some(KernelAccess::Load),
        15 => Some(KernelAccess::Store),
        _ => None,
    };
    if let Some(access) = access
    {
        // SAFETY: S-mode.
        if unsafe { super::paging::kernel_fault_is_spurious(live.stval, access) }
        {
            // SAFETY: S-mode; drops the stale entry for the retry.
            unsafe { super::paging::flush_page(live.stval) };
            return 0;
        }
    }

    // Stale shadow-stack entry: an ordinary store, AMO or store-conditional to
    // a page that was a thread's shadow stack until `stack_guard::close` raises
    // a store/AMO access fault (cause 7) on a hart that still caches it as one.
    // A physical memory refusal raises the same cause, so the access is retried
    // only when the live tables permit it and this hart is behind the guard
    // epoch; a hart that is up to date holds no such entry, and halts below.
    // The store can be any the kernel makes, with a lock held or interrupts
    // masked: this takes no lock, and up to the retry the trap path stores only
    // to this hart's per-CPU data and to the stacks it runs on, which are the
    // boot's or a thread's that this hart flushed for before it ran it
    // (`stack_guard::flush_before_run`).
    if cause_code == 7 && super::shadow_stack::enabled()
    {
        // SAFETY: S-mode.
        let permitted =
            unsafe { super::paging::kernel_fault_is_spurious(live.stval, KernelAccess::Store) };
        // SAFETY: S-mode with SIE clear; this hart's per-CPU pointer is
        // installed (`current_cpu` read through it above).
        if permitted && unsafe { crate::mm::stack_guard::flush_if_behind() }
        {
            return 0;
        }
    }

    // In-kernel user-copy fault recovery: an S-mode page fault (load=13,
    // store=15, instruction=12) whose sepc lies in the `copy_user` faultable
    // region is an unmapped or read-only user buffer. Resume where
    // `user_copy_fixup` says instead of panicking: at the fixup, which clears
    // SUM and returns the bytes not copied, or, for a fault in the copy's
    // block loop, at its word loop, which faults again at the faulting word.
    if let Some(access) = page_fault_access(cause_code)
        && let Some(fixup) = super::cpu::user_copy_fixup(live.sepc)
    {
        // A load or store fault the live tables already satisfy is a
        // stale entry (a hart may cache an invalid one), as for a
        // U-mode fault: flush it and retry the copy, so a page a fault
        // handler has just mapped is not failed or delivered again
        // (docs/fault-handling.md § Kernel Copies). A fetch fault at a
        // copy's sepc names a kernel VA, which is never spurious.
        // SAFETY: S-mode in the copying thread's context; its satp is
        // still active (SIE is clear).
        if unsafe { super::paging::user_fault_is_spurious(live.stval, access) }
        {
            // SAFETY: S-mode; drops the stale entry for the retry.
            unsafe { super::paging::flush_page(live.stval) };
            return 0;
        }
        return fixup;
    }

    // A user copy whose access the bus refused: an S-mode access fault at a
    // user address, whose sepc lies in the same region. The caller maps a
    // device page there and the device answers no access at that address. The
    // live tables permit the access, so there is no stale entry to retry and
    // no page for a fault handler to supply: resume at the fixup that has the
    // syscall fail with `InvalidAddress`. At a kernel address the operand is
    // the copy's kernel-side buffer, whose refusal is reported below.
    if user_access_refused(cause_code, live.stval)
        && let Some(fixup) = super::cpu::user_copy_refused_fixup(live.sepc)
    {
        return fixup;
    }

    // Zkr entropy-source probe: an illegal-instruction trap (cause 2) at the
    // `seed` CSR access is a hart without Zkr, or one whose firmware left
    // `mseccfg.SSEED` clear. Resume at the access's fixup, which reports the
    // source absent, instead of halting.
    if cause_code == 2
        && let Some(fixup) = super::entropy::seed_fault_fixup(live.sepc)
    {
        return fixup;
    }

    // Firmware-granted CSR accesses: an illegal-instruction trap at a first
    // access to `sstateen0`, `senvcfg` or the AIA CSRs is a hart without the
    // CSR, or one whose firmware left its `mstateen0` grant (`SE0`, `ENVCFG`,
    // `CSRIND` or `IMSIC`) clear. Resume at the accesses' fixup, which reports
    // the trap so `cpu::disable_unswitched_user_state` or `aia::init_hart`
    // halts the boot by name.
    if cause_code == 2
        && let Some(fixup) = super::cpu::csr_grant_fault_fixup(live.sepc)
    {
        return fixup;
    }

    crate::kprintln_direct!(
        emergency: "KERNEL EXCEPTION: cpu={} cause={} (scause={:#x})",
        cpu,
        riscv_exception_name(cause_code),
        scause
    );
    // `sepc`, `stval`, `satp` and the register file can hold kernel VAs
    // or the kernel root's address, and `fatal` halts only this hart:
    // serial only (core/kernel/docs/cross-boundary-disclosure.md
    // § Kernel console diagnostics).
    crate::kprintln_serial!(emergency: "  sepc={:#x}  stval={:#x}", live.sepc, live.stval);
    crate::kprintln_direct!(emergency: "  sstatus={:#x}", sstatus_val);
    crate::kprintln_serial!(emergency: "  satp={:#x}", satp_val);
    super::shadow_stack::report_registers();
    dump_riscv_regs(live, Level::Emergency, crate::console::print_serial);
    crate::fatal("unhandled kernel exception");
}

/// Build the architecture-neutral [`FaultInfo`](crate::ipc::fault::FaultInfo) for
/// a U-mode exception `cause_code`. Page faults (12/13/15) become `FAULT_KIND_VM`
/// with access flags; every other cause becomes `FAULT_KIND_EXCEPTION` with a
/// normalized class and `stval` as the architecture auxiliary datum.
#[cfg(not(test))]
fn fault_info_for(cause_code: u64, frame: &TrapFrame) -> crate::ipc::fault::FaultInfo
{
    match page_fault_access(cause_code)
    {
        // RISC-V does not encode present-vs-not-present in scause, so the
        // PRESENT flag is left unset (a handler that needs it inspects its
        // mappings).
        Some(access) => crate::ipc::fault::FaultInfo {
            kind: syscall::FAULT_KIND_VM,
            d1: frame.stval,
            d2: access.fault_access_bit(),
            ip: frame.sepc,
        },
        None => crate::ipc::fault::FaultInfo {
            kind: syscall::FAULT_KIND_EXCEPTION,
            d1: normalize_riscv_exception(cause_code),
            d2: frame.stval,
            ip: frame.sepc,
        },
    }
}

/// The access a page-fault `scause` reports (12 = instruction page fault,
/// 13 = load page fault, 15 = store/AMO page fault), or `None` for any other
/// cause.
fn page_fault_access(cause_code: u64) -> Option<UserAccess>
{
    match cause_code
    {
        12 => Some(UserAccess::Fetch),
        13 => Some(UserAccess::Load),
        15 => Some(UserAccess::Store),
        _ => None,
    }
}

/// Whether an exception with `cause_code` and `stval` is a data access at a
/// user address that the bus refused: a load (5) or store/AMO (7) access fault.
fn user_access_refused(cause_code: u64, stval: u64) -> bool
{
    matches!(cause_code, 5 | 7) && crate::mm::in_user_range(stval)
}

/// Map a RISC-V exception cause code to the architecture-neutral
/// [`syscall::FAULT_EXC_UNKNOWN`]-family normalized code delivered in a
/// `FAULT_KIND_EXCEPTION` message. Page-fault causes (12/13/15) and `ecall`
/// (cause 8) are handled elsewhere and never reach here.
#[cfg(not(test))]
fn normalize_riscv_exception(cause: u64) -> u64
{
    match cause
    {
        0 | 4 | 6 => syscall::FAULT_EXC_ALIGNMENT, // instr / load / store misaligned
        1 | 5 | 7 => syscall::FAULT_EXC_ACCESS,    // instr / load / store access fault
        2 => syscall::FAULT_EXC_ILLEGAL_INSTRUCTION,
        3 => syscall::FAULT_EXC_BREAKPOINT,
        _ => syscall::FAULT_EXC_UNKNOWN,
    }
}

/// Redirect a genuine userspace fault to the faulting thread's bound fault
/// handler. Returns `true` if the handler resolved the fault and the thread
/// should resume (re-execute the faulting instruction, or continue from a
/// handler-modified sepc), `false` if the fault is terminal (the handler declined
/// or the binding was severed), after printing its cause
/// (`ipc::fault::report_user_kill`) ahead of the kill path's diagnostic.
///
/// As on x86-64 (`x86_64/idt.rs::redirect_user_fault`), no frame copy is
/// needed: `(*tcb).trap_frame` is pointed at the live trap `frame` for the
/// duration of the block, so the handler's `SYS_THREAD_READ_REGS` /
/// `SYS_THREAD_WRITE_REGS` read and edit the faulting registers in place, and
/// `sret` restores the same frame on resume. `frame` is a raw pointer, and this
/// function forms no reference to it: the handler's edits land while this
/// thread blocks inside `fault_dispatch`.
///
/// # Safety
/// `tcb` is the current user thread and has a bound handler; `frame` is the live
/// trap frame on the current kernel stack; no lock is held.
#[cfg(not(test))]
unsafe fn redirect_user_fault(
    tcb: *mut crate::sched::thread::ThreadControlBlock,
    frame: *mut TrapFrame,
    info: &crate::ipc::fault::FaultInfo,
) -> bool
{
    // Point trap_frame at the live frame so the handler's register access targets
    // the faulting state; restore the previous pointer afterward.
    // SAFETY: tcb valid; frame is a valid live TrapFrame.
    let saved_tf = unsafe {
        (*tcb)
            .trap_frame
            .load(core::sync::atomic::Ordering::Relaxed)
    };
    // SAFETY: tcb valid; trap_frame is the pointer the register syscalls read
    // while this thread is BlockedOnFault.
    unsafe {
        (*tcb)
            .trap_frame
            .store(frame, core::sync::atomic::Ordering::Relaxed);
    }

    // SAFETY: handler bound; trap_frame points at the live frame; no lock held.
    let outcome = unsafe { crate::ipc::fault::fault_dispatch(tcb, info) };

    // SAFETY: restore the previous trap_frame pointer.
    unsafe {
        (*tcb)
            .trap_frame
            .store(saved_tf, core::sync::atomic::Ordering::Relaxed);
    }

    match outcome
    {
        crate::ipc::fault::FaultOutcome::Resume => true,
        crate::ipc::fault::FaultOutcome::Kill(cause) =>
        {
            // SAFETY: tcb valid (this fn's contract); thread_id is fixed at
            // creation.
            crate::ipc::fault::report_user_kill(unsafe { (*tcb).thread_id }, cause);
            false
        }
    }
}

/// Mask (disable) the APLIC source of interrupt id `irq` (`aia::mask`).
pub fn mask(irq: u32)
{
    #[cfg(not(test))]
    super::aia::mask(irq);
    #[cfg(test)]
    let _ = irq;
}

/// Unmask (enable) the APLIC source of routed interrupt id `irq`, pending a
/// level-sensitive source again while it is still asserted (`aia::unmask`).
pub fn unmask(irq: u32)
{
    #[cfg(not(test))]
    super::aia::unmask(irq);
    #[cfg(test)]
    let _ = irq;
}

/// Route device IRQ `irq` (an APLIC domain's source, `aia::route`), leaving it masked
/// at the controller: pick
/// its target hart (the boot hart, or another when that has no free IMSIC identity,
/// `irq::line_target_cpu`), take an identity in that hart's file, and program the
/// source's trigger and polarity from `mode` (the `SYS_IRQ_ROUTE` word, which
/// `irq::route` validated and recorded) and its target (`aia::route`). The driver
/// unmasks via `SYS_IRQ_ACK` once it has registered a handler. Returns the hart and
/// identity. Called by `irq::route` for the source's first route holder; the route is
/// kept while a holder or a binding remains, and released (`unroute_device_irq`) when
/// neither does, so the source is not routed when this runs.
///
/// # Errors
/// `NoSuchLine` for an id no usable APLIC domain implements; `Exhausted` when no
/// hart's file has a free identity.
///
/// # Safety
/// Must be called after `init`, under `irq`'s routing lock.
#[cfg(not(test))]
pub unsafe fn route_device_irq(
    irq: u32,
    mode: u32,
) -> Result<crate::irq::Target, crate::irq::RouteError>
{
    super::aia::route(irq, mode)
}

/// Test stub: routes every source to identity 1 of CPU 0.
///
/// # Safety
/// No preconditions; `unsafe` only for signature parity with the non-test item.
#[cfg(test)]
#[expect(
    clippy::unnecessary_wraps,
    reason = "the stub keeps the signature of the non-test item, which can fail"
)]
pub unsafe fn route_device_irq(
    _irq: u32,
    _mode: u32,
) -> Result<crate::irq::Target, crate::irq::RouteError>
{
    Ok(crate::irq::Target { cpu: 0, slot: 1 })
}

/// Program the APLIC source of routed interrupt id `irq` again, disabled, as its route
/// did (`aia::restore_route`): for `irq::restore_routes`, on the wake from a sleep.
///
/// # Safety
/// The line is routed in `mode` to `_target`, which the domain's own record of the
/// route repeats; called under `irq`'s routing lock, after [`resume_controllers`].
#[cfg(not(test))]
pub unsafe fn restore_route(irq: u32, _target: crate::irq::Target, mode: u32)
{
    super::aia::restore_route(irq, mode);
}

/// Bring the interrupt controllers all harts share, the APLIC domains, up again on the
/// wake from a sleep (`aia::resume_domains`). The boot hart's own controller, its
/// IMSIC file, is [`init_ap`]'s.
///
/// # Safety
/// S-mode with interrupts disabled and every other hart stopped, after the boot.
#[cfg(not(test))]
pub unsafe fn resume_controllers()
{
    // SAFETY: the caller's contract is the callee's.
    unsafe { super::aia::resume_domains() };
}

/// The kernel programs no interrupt remapping on riscv64: a device's message writes are
/// confined by the RISC-V IOMMU's translation of the interrupt files
/// (docs/device-management.md § IOMMU Discovery and Programming).
///
/// # Errors
/// Always `RemapError::NotSupported`.
#[cfg(not(test))]
pub fn set_remap(_remap: crate::irq::Remap) -> Result<(), crate::irq::RemapError>
{
    Err(crate::irq::RemapError::NotSupported)
}

/// No remapping entry exists on riscv64 ([`set_remap`]).
///
/// # Errors
/// Always `RemapError::NotSupported`.
#[cfg(not(test))]
pub fn remap_entry(_target: crate::irq::Target) -> Result<u64, crate::irq::RemapError>
{
    Err(crate::irq::RemapError::NotSupported)
}

/// No remapping table exists on riscv64 ([`set_remap`]).
///
/// # Errors
/// Always `RemapError::NotSupported`.
#[cfg(not(test))]
pub fn remap_handles() -> Result<u64, crate::irq::RemapError>
{
    Err(crate::irq::RemapError::NotSupported)
}

/// Release interrupt id `irq`'s route: disable its source, make it inactive, and free its
/// identity in its target hart's file (`aia::unroute`, which reads the route it
/// recorded, so `_target` is not needed).
///
/// # Safety
/// Must be called after `init`, under `irq`'s routing lock.
#[cfg(not(test))]
pub unsafe fn unroute_device_irq(irq: u32, _target: crate::irq::Target)
{
    super::aia::unroute(irq);
}

/// No-op test stub.
///
/// # Safety
/// No preconditions; `unsafe` only for signature parity with the non-test item.
#[cfg(test)]
pub unsafe fn unroute_device_irq(_irq: u32, _target: crate::irq::Target) {}

/// Take an identity for a new message target in the next hart's IMSIC file in turn
/// with a free one, its row entry left `irq::Slot::Unbound` (`aia::alloc_message`).
/// Called by `irq::alloc_message` under `irq`'s routing lock.
///
/// # Errors
/// `Exhausted` when no hart's file has a free identity.
#[cfg(not(test))]
pub fn alloc_message_target() -> Result<crate::irq::Target, crate::irq::RouteError>
{
    super::aia::alloc_message()
}

/// Free the identity of the message target on `target`, whose row entry no binding
/// holds (`aia::free_message`). Called by `irq::free_message` under `irq`'s routing
/// lock.
#[cfg(not(test))]
pub fn free_message_target(target: crate::irq::Target)
{
    super::aia::free_message(target);
}

/// The slot entry of `target` (`irq::SlotEntry`): the entry of its identity in its
/// hart's EID row (`aia::slot_entry`), or `None` when the hart is past the boot CPUs
/// or the identity is not one its file implements.
#[cfg(not(test))]
#[must_use]
pub fn slot_entry(target: crate::irq::Target) -> Option<&'static crate::irq::SlotEntry>
{
    super::aia::slot_entry(target)
}

/// The physical address a device writes to raise `target`: its hart's
/// supervisor-level IMSIC file (`aia::message_address`).
#[cfg(not(test))]
#[must_use]
pub fn message_address(target: crate::irq::Target) -> Option<u64>
{
    super::aia::message_address(target)
}

/// The message data that raises `target`: its identity, which the device writes to
/// the file's `seteipnum_le` register.
#[cfg(not(test))]
#[must_use]
pub fn message_data(target: crate::irq::Target) -> u32
{
    target.slot
}

/// Number of interrupt lines the routing table covers: ids `0..aia::id_count()`,
/// through the highest id an admitted APLIC domain implements (id 0 never a line).
#[cfg(not(test))]
#[must_use]
pub fn irq_line_count() -> u32
{
    // At most ROOT_IRQ_COUNT: init_bsp admits no domain with an id past it.
    super::aia::id_count()
}

/// Claim this hart's top pending IMSIC identity and handle it: an IPI
/// ([`handle_ipi`]), which is claimed ahead of any device's, or the source its entry
/// in this hart's EID row names.
///
/// Called from `trap_dispatch` on a supervisor external interrupt. The claim
/// (`aia::claim`) clears the identity's pending bit; a claim that finds nothing pending
/// dispatches nothing, and a free identity's entry signals nothing. A further pending
/// identity keeps SEIP set and traps again. An IPI is handled here, outside the
/// hart's delivery gate, which is a device interrupt's alone: that one's routing is
/// [`crate::irq::dispatch_device_irq`]'s, which masks a wired source and calls
/// [`acknowledge`].
#[cfg(not(test))]
fn dispatch_external()
{
    match super::aia::claim()
    {
        None =>
        {}
        Some(super::aia::Claim::Ipi) => handle_ipi(),
        Some(super::aia::Claim::Device(entry)) =>
        {
            // SAFETY: called from trap_dispatch in interrupt context with
            // sstatus.SIE clear; `entry` is a slot of this hart's row.
            unsafe { crate::irq::dispatch_device_irq(entry) };
        }
    }
}

// ── Public interface ──────────────────────────────────────────────────────────

/// Install `trap_entry` in this hart's `stvec` (direct mode).
///
/// `stvec` is per-hart: the BSP calls this from `init` (Phase 5), and each AP calls it from
/// `kernel_entry_ap` (through `idt::load` and `init_ap`).
///
/// # Safety
/// Must execute in supervisor mode with the direct physical map active.
#[cfg(not(test))]
pub unsafe fn install_trap_vector()
{
    // Install trap vector (direct mode: bit [1:0] = 00).
    // stvec is a per-hart CSR; called from both init() (BSP) and init_ap() (each AP).
    // SAFETY: trap_entry is a valid naked function at a known address; csrw stvec is
    // a privileged S-mode instruction; caller ensures execution in S-mode.
    unsafe {
        core::arch::asm!(
            "csrw stvec, {0}",
            in(reg) trap_entry as *const () as u64,
            options(nostack, nomem),
        );
    }
}

/// No-op stub for host tests.
///
/// # Safety
/// No preconditions; `unsafe` only for signature parity with the non-test item.
#[cfg(test)]
pub unsafe fn install_trap_vector() {}

/// `sie`/`sip` bit of the supervisor software interrupt, which the kernel
/// neither raises nor enables.
#[cfg(not(test))]
const SIP_SSIP: u64 = 1 << 1;

/// `sie` bits of the interrupts the kernel takes: the supervisor timer (bit 5),
/// for preemption, and the supervisor external interrupt (bit 9), for this
/// hart's IMSIC file, which carries the IPIs and the device interrupts.
#[cfg(not(test))]
const SIE_TAKEN: u64 = (1 << 5) | (1 << 9);

/// Enable the interrupts of [`SIE_TAKEN`] on this hart, and no other: `sie` is
/// written whole, since what firmware left in it is not specified. They are taken
/// once `sstatus.SIE` is set, by the idle loop or an `sret`. A software
/// interrupt firmware left pending is dropped, so one pending later came from a
/// send by the kernel ([`software_interrupt_pending`]).
///
/// # Safety
/// S-mode at this hart's bring-up, `sstatus.SIE` clear.
#[cfg(not(test))]
unsafe fn enable_interrupt_causes()
{
    // SAFETY: csrw sie sets this hart's interrupt enables in S-mode (caller
    // contract); it touches no memory, and with sstatus.SIE clear no interrupt
    // is taken here.
    unsafe {
        core::arch::asm!("csrw sie, {}", in(reg) SIE_TAKEN, options(nostack, nomem));
    }
    // SAFETY: csrc sip clears SSIP on this hart, alone, in S-mode (caller
    // contract); it touches no memory.
    unsafe {
        core::arch::asm!("csrc sip, {}", in(reg) SIP_SSIP, options(nostack, nomem));
    }
}

/// Whether a supervisor software interrupt is pending on this hart. Nothing
/// clears one after bring-up, so it stays pending for the tick's check
/// (`timer::handle_tick`): the kernel sends every IPI to a hart's IMSIC file,
/// and an IPI sent through the firmware instead (the SBI IPI extension), which
/// arrives as this interrupt, would never be taken.
#[cfg(not(test))]
pub(super) fn software_interrupt_pending() -> bool
{
    let sip: u64;
    // SAFETY: a CSR read in S-mode; it changes no state and touches no memory.
    unsafe {
        core::arch::asm!("csrr {}, sip", out(reg) sip, options(nostack, nomem));
    }
    sip & SIP_SSIP != 0
}

/// `scounteren.CY` (bit 0): U-mode reads of the `cycle` counter.
#[cfg(not(test))]
const SCOUNTEREN_CY: u64 = 1 << 0;

/// The counters U-mode reads, as `scounteren` bits: `cycle` alone, which
/// userspace cycle measurements read (the counterpart of the timestamp counter
/// x86-64 grants). `time`, `instret` and every `hpmcounter` stay denied, so
/// a U-mode read of one raises an illegal-instruction exception, which the
/// kernel delivers as the thread's fault. This is each hart's starting grant:
/// `perfmon` adds the configured counters' bits while a thread bound with
/// `SYS_PMU_BIND` runs (core/kernel/docs/perfmon.md)
/// ([docs/capability-model.md](../../../../../docs/capability-model.md)
/// § Microarchitectural Isolation).
#[cfg(not(test))]
pub(super) const USER_COUNTERS: u64 = SCOUNTEREN_CY;

/// Write this hart's `scounteren` whole with [`USER_COUNTERS`], replacing
/// every bit the firmware left, so each hart grants U-mode the same counters.
///
/// # Safety
/// Must execute in supervisor mode on the hart being initialised.
#[cfg(not(test))]
unsafe fn set_user_counters()
{
    // SAFETY: csrw scounteren is a privileged S-mode instruction on a per-hart
    // register that gates U-mode counter reads only; caller ensures S-mode.
    unsafe {
        core::arch::asm!(
            "csrw scounteren, {grant}",
            grant = in(reg) USER_COUNTERS,
            options(nostack, nomem),
        );
    }
}

/// Initialise supervisor trap infrastructure for the BSP, and the APLIC
/// domains, whose per-id route words `allocator` provides
/// (`aia::init_route_storage`; the x86-64 item allocates its I/O APICs' kept
/// entries the same way). The BSP's IMSIC file is initialised, and the domains
/// probed, by [`init_bsp_local`], once its per-CPU pointer is installed.
///
/// # Safety
/// Must execute in supervisor mode with the direct physical map active, once,
/// on the BSP.
#[cfg(not(test))]
pub unsafe fn init(allocator: &mut crate::mm::BuddyAllocator)
{
    // Install trap vector (stvec is a per-hart CSR; also called from init_ap).
    // SAFETY: caller ensures execution in S-mode; trap_entry is valid.
    unsafe {
        install_trap_vector();
    }

    // Clear sscratch so trap_entry correctly identifies S-mode traps.
    // The UEFI firmware uses sscratch for its own trap handling and may leave
    // it non-zero after ExitBootServices (especially if keyboard interrupts
    // occurred during the firmware phase). A stale non-zero sscratch causes
    // trap_entry to take the U-mode path for an S-mode trap, writing the
    // TrapFrame to a bogus address and faulting.
    // SAFETY: csrw sscratch is a privileged S-mode instruction; caller ensures S-mode.
    unsafe {
        core::arch::asm!("csrw sscratch, zero", options(nostack, nomem));
    }

    // Clear sstatus.SIE (bit 1), sstatus.SPP (bit 8), sstatus.SUM (bit 18).
    // SIE: global interrupt enable — starts disabled, timer::init() enables it.
    // SPP: previous privilege (0 = U-mode return target).
    // SUM: clear outside the user-copy routines, which open their own window
    // (docs/memory-model.md § Kernel Isolation — SMEP and SMAP).
    // SAFETY: csrc sstatus is a privileged S-mode instruction that clears the
    // masked bits and touches no memory; caller ensures S-mode. `nomem` is
    // omitted as for `cpu::disable_interrupts`.
    unsafe {
        core::arch::asm!(
            "csrc sstatus, {mask}",
            mask = in(reg) (1u64 << 1) | (1u64 << 8) | (1u64 << 18),
            options(nostack, preserves_flags),
        );
    }

    // Force sstatus.FS = sstatus.VS = 00 (Off). Kernel is soft-float
    // (RV64IMAC); any F/D or V instruction in U-mode now raises an illegal-
    // instruction trap: a thread's first one is the first-use trap
    // (`fpu::first_use_trap`), after which its switch-ins turn them on. The boot hart's vlenb, which sizes
    // every Thread's save area, is read later in Phase 5, once the per-CPU
    // pointer is installed (`fpu::report_save_area`); each AP checks its own
    // against it (`init_ap`) and halts the boot on a mismatch.
    // SAFETY: ring-0 boot; csrc sstatus is privileged S-mode.
    unsafe {
        super::fpu::enable_fpu_vector();
    }

    // SAFETY: S-mode on the BSP (caller contract) with SIE clear (above).
    unsafe { enable_interrupt_causes() };

    // Grant U-mode the counters of USER_COUNTERS, and only them.
    // SAFETY: caller ensures S-mode on the BSP.
    unsafe { set_user_counters() };

    // Bring up the APLIC domains (every source inactive and disabled, whatever
    // firmware left enabled), whose ids size the IRQ routing table and the
    // route words.
    // SAFETY: the BSP in S-mode, once, with the direct map active and SIE clear
    // (above).
    unsafe { super::aia::init_bsp() };
    super::aia::init_route_storage(allocator);
}

/// Initialise the BSP's own interrupt-controller state that needs its per-CPU
/// pointer: its IMSIC file, whose first access to the AIA CSRs recovers from
/// a trap and so runs on the trap entry's per-CPU stack floor and reads
/// `current_cpu()` (`aia::init_hart`), as each AP does in [`init_ap`]; then
/// probe each APLIC domain's forward to that file (`aia::probe_domains`),
/// which halts the boot when no domain forwards.
///
/// # Safety
/// Must execute in supervisor mode on the BSP, once, with interrupts disabled,
/// after [`init`] and `percpu::init_bsp`, and after Phase 4's per-CPU storage
/// (the EID rows, `aia::init_eid_storage`).
#[cfg(not(test))]
pub unsafe fn init_bsp_local()
{
    // The BSP's file is that of its hart id, which the boot protocol does not
    // fix at 0 (`BootInfo.cpu_ids[0]`, copied into the per-CPU id slab before
    // Phase 5). Firmware may have left identities pending; the init clears them
    // before enabling delivery.
    // SAFETY: the BSP in S-mode with SIE clear and its trap path (`init`) and
    // per-CPU pointer (`percpu::init_bsp`) installed (caller contract); Phase
    // 4 allocated the EID rows.
    unsafe { super::aia::init_hart(current_hart()) };
    // SAFETY: once, on the BSP after `init` brought up the domains and its own
    // file is initialised (above), SIE clear; no line is routed or target
    // minted before Phase 9.
    unsafe { super::aia::probe_domains(current_hart()) };
}

/// No-op stub for host tests.
///
/// # Safety
/// No preconditions; `unsafe` only for signature parity with the non-test item.
#[cfg(test)]
pub unsafe fn init_bsp_local() {}

/// CPU `cpu`'s device-interrupt slots, for `irq::redeliver`.
#[cfg(not(test))]
pub fn device_slots(cpu: usize) -> &'static [crate::irq::SlotEntry]
{
    super::aia::slots_of(cpu)
}

/// Initialise supervisor trap infrastructure for an AP hart.
///
/// Called from `kernel_entry_ap` on each secondary hart. Mirrors the
/// per-hart subset of `init()` (no APLIC setup — that is BSP-only).
///
/// # Safety
/// Must execute in supervisor mode on the AP being initialised.
#[cfg(not(test))]
pub unsafe fn init_ap()
{
    // The CSR operations below on stvec, sscratch, sstatus, sie and scounteren
    // are S-mode privileged instructions on per-hart registers; the caller
    // (kernel_entry_ap) ensures execution in S-mode on the AP hart.

    // Clear SIE FIRST to prevent any stray interrupt from firing before
    // stvec and sscratch are configured. Firmware may leave SIE=1. The
    // write touches no memory; `nomem` is omitted as for
    // `cpu::disable_interrupts`.
    // SAFETY: S-mode on this AP (caller contract); sstatus is per-hart.
    unsafe {
        core::arch::asm!(
            "csrc sstatus, {mask}",
            mask = in(reg) (1u64 << 1) | (1u64 << 8) | (1u64 << 18),
            options(nostack, preserves_flags),
        );
    }

    // Install stvec — per-hart CSR, must be written on every hart.
    // SAFETY: S-mode on this AP (caller contract), which runs on the kernel
    // page tables the trampoline's satp loaded, so the direct physical map is
    // active.
    unsafe { install_trap_vector() };

    // Force sstatus.FS = sstatus.VS = 00 (Off) on this AP, mirroring
    // the BSP invariant. Per-hart CSR; must be re-established here.
    // SAFETY: S-mode on this AP (caller contract).
    unsafe { super::fpu::enable_fpu_vector() };

    // Clear sscratch so trap_entry identifies S-mode traps correctly.
    // SAFETY: S-mode on this AP (caller contract); sscratch is per-hart.
    unsafe { core::arch::asm!("csrw sscratch, zero", options(nostack, nomem)) };

    // Every save area is sized from the boot hart's vlenb; halt the boot
    // on a hart whose vector registers are a different width. After the
    // sscratch clear: on a hart without V the vlenb read traps, and the
    // trap must take the S-mode path to the fatal handler.
    // SAFETY: S-mode on this AP, after the stvec install and the sscratch
    // clear above, with tp already installed by `percpu::init_ap` (the caller
    // runs it first). The vlenb read is of an unprivileged read-only CSR,
    // which needs sstatus.VS on (`fpu::read_vlenb` promotes it); the one
    // shared state read is the boot hart's cached vlenb, written once at BSP
    // init before any AP starts; the check may halt the boot.
    unsafe { super::fpu::check_ap_vlenb() };

    // SAFETY: S-mode on this AP (caller contract) with SIE clear (above).
    unsafe { enable_interrupt_causes() };

    // Grant U-mode the same counters as the BSP; scounteren is per-hart.
    // SAFETY: S-mode on this AP (caller contract).
    unsafe { set_user_counters() };

    // Initialise this hart's IMSIC file (by hart id; percpu::init_ap installed
    // `tp` before this call, so current_cpu() is valid). Firmware may have left
    // identities pending; the init clears them before enabling delivery.
    // SAFETY: this hart in S-mode with SIE clear (above); the EID rows were
    // allocated in Phase 4, before any AP started.
    unsafe { super::aia::init_hart(current_hart()) };

    // A stopped hart takes no remote `fence.i`, so its next start drops what it
    // fetched before.
    super::cpu::fence_i();
}

/// No-op stub for host tests.
///
/// # Safety
/// No preconditions; `unsafe` only for signature parity with the non-test item.
#[cfg(test)]
pub unsafe fn init_ap() {}

/// Disable supervisor interrupts. Returns previous SIE state.
#[expect(
    dead_code,
    reason = "required by the arch interface (core/kernel/docs/arch-interface.md § `interrupts`)"
)]
pub fn disable() -> bool
{
    let prev: u64;
    // SAFETY: csrrci sstatus is a privileged S-mode instruction that atomically
    // reads sstatus into the output register and clears bit 1 (SIE); it
    // touches no memory and clobbers no other register; kernel always runs in
    // S-mode. `nomem` is omitted so no memory operation is reordered across
    // the disable (see `cpu::disable_interrupts`).
    unsafe {
        core::arch::asm!(
            "csrrci {0}, sstatus, 0x2",
            out(reg) prev,
            options(nostack, preserves_flags),
        );
    }
    prev & (1 << 1) != 0 // SIE is bit 1 of sstatus
}

/// Enable supervisor interrupts.
///
/// # Safety
/// Trap vector must be installed before calling.
#[cfg(not(test))]
pub unsafe fn enable()
{
    // SAFETY: csrsi sstatus is a privileged S-mode instruction that sets bit 1
    // (SIE); it touches no memory and clobbers no register. Caller ensures the
    // trap vector is installed; kernel runs in S-mode. `nomem` is omitted so
    // no memory operation is reordered across the enable (see
    // `cpu::disable_interrupts`).
    unsafe {
        core::arch::asm!("csrsi sstatus, 0x2", options(nostack, preserves_flags));
    }
}

#[cfg(test)]
pub use crate::host::arch::enable;

/// Return `true` if supervisor interrupts are currently enabled.
pub fn are_enabled() -> bool
{
    let sstatus: u64;
    // SAFETY: csrr sstatus is a privileged S-mode read-only instruction;
    // kernel always runs in S-mode.
    unsafe {
        core::arch::asm!(
            "csrr {0}, sstatus",
            out(reg) sstatus,
            options(nostack, nomem),
        );
    }
    sstatus & (1 << 1) != 0
}

/// Acknowledge interrupt id `irq` at the controller after its dispatch: a no-op on
/// AIA. The claim (`aia::claim`) already cleared the identity's pending bit in the
/// hart's IMSIC file, which needs no completion, and the APLIC cleared the source's
/// pending bit when it forwarded it; a level-sensitive source still asserted is
/// pended again at its unmask ([`unmask`]), once its receivers have acknowledged.
pub fn acknowledge(_irq: u32) {}

/// End a delivery of interrupt id `irq` that the hart lost over a stop: a no-op,
/// for the reasons [`acknowledge`] is one. The APLIC keeps nothing of a delivery it
/// forwarded, and pends a level-sensitive source again at its unmask.
#[cfg(not(test))]
pub fn acknowledge_lost(_irq: u32) {}

// ── IPI infrastructure ────────────────────────────────────────────────────────

/// Send a TLB shootdown IPI to a target hart ([`super::aia::send_ipi`]).
///
/// The target's handler (`handle_ipi`) services every shootdown request naming
/// it per core/kernel/docs/memory-internals.md § SMP TLB Shootdown (flush, then
/// clear its bit in `pending_cpus`). SBI's remote fence is not used: it flushes
/// without an interrupt, and the protocol needs the target to clear its bit.
///
/// # Safety
/// - `target_hart_id` must be a valid hart ID of an online hart
/// - Caller must ensure the TLB shootdown protocol state is set up correctly
#[cfg(not(test))]
pub unsafe fn send_tlb_shootdown_ipi(target_hart_id: u32)
{
    super::aia::send_ipi(target_hart_id);
}

// The host tests' machine stands in for it.
#[cfg(test)]
pub use crate::host::arch::send_wakeup_ipi;

/// Send a wakeup IPI to a target hart ([`super::aia::send_ipi`]).
///
/// Used to break an idle hart out of `wfi` when work is enqueued on its run queue.
///
/// # Safety
/// `target_hart_id` must be a valid online hart ID.
#[cfg(not(test))]
pub unsafe fn send_wakeup_ipi(target_hart_id: u32)
{
    super::aia::send_ipi(target_hart_id);
}

/// Send an NMI-equivalent to a target hart. RISC-V has no S-mode NMI
/// surface and SBI offers no analogue; this is provided for arch-
/// dispatch parity with x86-64's [`super::super::x86_64::interrupts::send_nmi_to`].
/// Calling it panics: the watchdog escalation that would invoke it on
/// x86-64 simply degrades to a logged warning before the eventual
/// Phase-D panic on RISC-V (see [`wait_for_ack`]).
///
/// # Safety
/// Arch-dispatch parity only; never invoked on RISC-V in practice.
#[expect(
    dead_code,
    reason = "arch-dispatch parity with x86_64; no caller on RISC-V"
)]
#[cfg(not(test))]
pub unsafe fn send_nmi_to(_target_hart_id: u32)
{
    crate::fatal("send_nmi_to: RISC-V has no S-mode NMI surface");
}

/// Have a hart the softlockup watchdog found silent print its own frame. RISC-V has no
/// S-mode NMI surface, and every supervisor interrupt is masked on a hart wedged with
/// `sstatus.SIE` clear, so no frame is printed and this returns false: the watchdog's report
/// is the observing hart's dump alone (core/kernel/docs/scheduling-internals.md § Softlockup
/// Watchdog).
#[cfg(not(test))]
pub fn dump_remote_frame(_cpu: usize) -> bool
{
    false
}

/// Context passed to [`wait_for_ack`] by every synchronous IPI sender.
///
/// Identical shape to the x86-64 counterpart so shared call sites (e.g.
/// `mm::tlb_shootdown::shootdown`) compile on both arches; see the
/// x86-64 `IpiWaitCtx` rustdoc in `core/kernel/src/arch/x86_64/interrupts.rs` for the
/// per-field semantics (`op_name` and `target_cpu` are diagnostic-only;
/// `resend` is called once at Phase B to re-emit the IPI to whichever
/// targets are still unacked).
pub struct IpiWaitCtx<'a>
{
    pub op_name: &'static str,
    pub target_cpu: usize,
    pub resend: &'a dyn Fn(),
}

/// Synchronous-IPI ack wait, bounded in the time it spends listening
/// (`bounded_wait::PassClock` over `timer::elapsed_us`), escalating through the four phases
/// of core/kernel/docs/scheduling-internals.md § IPI Watchdog Ladder. RISC-V has no S-mode
/// NMI surface, so Phase C is a single logged warning.
///
/// # Safety
/// The calling envelope of core/kernel/docs/scheduling-internals.md § IPI Watchdog
/// Ladder: S-mode, preemption disabled, `sstatus.SIE = 1`, and a side-effect-free `cond`.
#[cfg(not(test))]
pub unsafe fn wait_for_ack(mut cond: impl FnMut() -> bool, ctx: &IpiWaitCtx<'_>)
{
    use crate::bounded_wait::{ACK_PASS_BOUND_US, AckLadder, AckStep, PassClock};

    // A clock-less wait (`elapsed_us` not yet calibrated) runs on the spin-count estimate,
    // so it is bounded too.
    let mut clock = PassClock::start(super::timer::elapsed_us(), ACK_PASS_BOUND_US);
    let mut ladder = AckLadder::new();
    loop
    {
        if cond()
        {
            return;
        }
        core::hint::spin_loop();
        let time = clock.pass(super::timer::elapsed_us());
        let step = ladder.step(&time);
        // A pass that nested a long handler may have missed an ack that landed meanwhile:
        // look again before acting.
        if step == AckStep::Wait || cond()
        {
            continue;
        }
        match step
        {
            AckStep::Wait =>
            {}
            AckStep::Resend => (ctx.resend)(),
            AckStep::Backtrace => crate::kprintln!(
                warn: "ipi: not acked yet, target_cpu={} op={} waited={} ms",
                ctx.target_cpu,
                ctx.op_name,
                time.listened / 1_000
            ),
            AckStep::ReportStall => crate::kprintln!(
                warn: "ipi: ack wait stalled, target_cpu={} op={} waited={} ms wall={} ms \
                       longest_pass={} ms",
                ctx.target_cpu,
                ctx.op_name,
                time.listened / 1_000,
                time.wall / 1_000,
                time.longest_pass / 1_000
            ),
            AckStep::Fatal =>
            {
                crate::kprintln_direct!(
                    emergency: "ipi: never acked, target_cpu={} op={} waited={} ms wall={} ms",
                    ctx.target_cpu,
                    ctx.op_name,
                    time.listened / 1_000,
                    time.wall / 1_000
                );
                crate::fatal("ipi: target CPU never acked");
            }
        }
    }
}

// ── Fault diagnostics ────────────────────────────────────────────────────────

/// Human-readable name for a RISC-V exception cause code.
fn riscv_exception_name(cause: u64) -> &'static str
{
    match cause
    {
        0 => "instruction address misaligned",
        1 => "instruction access fault",
        2 => "illegal instruction",
        3 => "breakpoint",
        4 => "load address misaligned",
        5 => "load access fault",
        6 => "store address misaligned",
        7 => "store access fault",
        8 => "ecall from U-mode",
        9 => "ecall from S-mode",
        12 => "instruction page fault",
        13 => "load page fault",
        15 => "store/AMO page fault",
        18 => "software check",
        19 => "hardware error",
        _ => "unknown",
    }
}

/// Dump all general-purpose registers from a RISC-V trap frame through
/// `print`, at the `level` of the report they belong to: `console::print_serial` for a kernel trap, whose registers can hold
/// kernel VAs, and `klog::print_fault` for a user-mode trap, whose registers
/// are the thread's own (core/kernel/docs/cross-boundary-disclosure.md
/// § Kernel console diagnostics).
fn dump_riscv_regs(
    f: &super::trap_frame::TrapFrame,
    level: Level,
    print: fn(Level, core::fmt::Arguments),
)
{
    macro_rules! out {
        ($($arg:tt)*) => {
            print(level, format_args!($($arg)*))
        };
    }
    out!(
        "  ra={:#018x}  sp={:#018x}  gp={:#018x}  tp={:#018x}",
        f.ra,
        f.sp,
        f.gp,
        f.tp
    );
    out!(
        "  t0={:#018x}  t1={:#018x}  t2={:#018x}  s0={:#018x}",
        f.t0,
        f.t1,
        f.t2,
        f.s0
    );
    out!(
        "  s1={:#018x}  a0={:#018x}  a1={:#018x}  a2={:#018x}",
        f.s1,
        f.a0,
        f.a1,
        f.a2
    );
    out!(
        "  a3={:#018x}  a4={:#018x}  a5={:#018x}  a6={:#018x}",
        f.a3,
        f.a4,
        f.a5,
        f.a6
    );
    out!(
        "  a7={:#018x}  s2={:#018x}  s3={:#018x}  s4={:#018x}",
        f.a7,
        f.s2,
        f.s3,
        f.s4
    );
    out!(
        "  s5={:#018x}  s6={:#018x}  s7={:#018x}  s8={:#018x}",
        f.s5,
        f.s6,
        f.s7,
        f.s8
    );
    out!(
        "  s9={:#018x}  s10={:#018x} s11={:#018x}",
        f.s9,
        f.s10,
        f.s11
    );
    out!(
        "  t3={:#018x}  t4={:#018x}  t5={:#018x}  t6={:#018x}",
        f.t3,
        f.t4,
        f.t5,
        f.t6
    );
}

#[cfg(test)]
mod tests
{
    use super::user_access_refused;

    // Defect guarded: a kernel address taken for the caller's device page turns
    // a refusal of the kernel's own memory into a failed syscall, and a page
    // fault taken for a refusal never reaches the thread's fault handler.
    #[test]
    fn only_a_data_access_fault_at_a_user_address_is_a_refused_user_access()
    {
        let user = syscall::USER_VA_FLOOR;
        let top = crate::mm::user_va_top();
        for cause in 0..=18
        {
            let data_access_fault = cause == 5 || cause == 7;
            assert_eq!(user_access_refused(cause, user), data_access_fault);
            assert_eq!(user_access_refused(cause, top - 1), data_access_fault);
            assert!(!user_access_refused(cause, top));
            assert!(!user_access_refused(cause, 0xFFFF_FFFF_8000_0000));
        }
    }
}
