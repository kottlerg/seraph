// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/x86_64/syscall.rs

//! SYSCALL/SYSRET MSR setup and entry stub for x86-64 (configured on the BSP in
//! Phase 5 and on each AP during Phase 8 bring-up; see
//! [initialization.md](../../../docs/initialization.md) § Phase 5 and § Phase 8).
//!
//! Configures the MSRs required by the SYSCALL instruction:
//!
//! - `IA32_EFER.SCE` — enables SYSCALL/SYSRET; the same write clears the
//!   user-visible `EFER.LMSLE` and `EFER.UAIE` (AMD).
//! - `IA32_STAR` — segment selectors:
//!     - bits [47:32] = 0x0008: SYSCALL sets CS=0x08 (kernel), SS=0x10.
//!     - bits [63:48] = 0x0013: SYSRET64 gives CS=0x23 (user), SS=0x1B (user
//!       DS) on Intel and AMD CPUs alike ([`STAR_VALUE`]).
//! - `IA32_LSTAR` — 64-bit entry point (`syscall_entry`).
//! - `IA32_SFMASK` — clears RFLAGS IF, TF, DF, AC, NT and IOPL on entry.
//!
//! ## Entry contract
//! On SYSCALL: hardware saves RIP→RCX, RFLAGS→R11, and clears the RFLAGS bits
//! in SFMASK, so the kernel runs with IF, TF, DF and AC clear whatever the user
//! set (AC clear keeps SMAP enforced; DF clear is the string-instruction
//! direction `copy_user` relies on); in debug builds `syscall::dispatch` asserts
//! TF, DF and AC clear first (`cpu::debug_assert_kernel_entry_flags`). It loads
//! CS and SS from STAR; RSP, DS, ES, FS and GS are NOT changed by the hardware.
//!
//! The stub's first instruction is `swapgs`: while user code runs, the per-CPU
//! pointer lives in `IA32_KERNEL_GS_BASE` and the active GS base is the user's,
//! which a ring-3 segment load can change. After the swap the kernel's per-CPU
//! base is active, and the exit path swaps back (with interrupts disabled)
//! immediately before `sysretq`.
//!
//! A non-canonical return RIP (at or above the boot paging depth's lower-half
//! limit, `1 << 47`, or `1 << 56` under `CR4.LA57`) is never returned to with
//! `sysretq`, which on an Intel CPU would fault in ring 0 after the swap (the
//! AMD manual gives `sysretq` no such check). None can arise: the
//! top user page is unmappable (`paging::user_va_top`), so the address after a
//! `syscall` is canonical, and configure and `WRITE_REGS` reject a
//! non-canonical RIP. The exit path checks anyway and terminates such a
//! thread as for an unhandled user #GP, without delivery to a bound fault
//! handler (core/kernel/docs/syscalls.md § Syscall Entry and Exit).
//!
//! We save R11 (user RFLAGS) to `PerCpuData::scratch` (`gs:[24]`) immediately,
//! use R11 to shuttle user RSP to `PerCpuData::user_rsp` (`gs:[16]`), switch to
//! `PerCpuData::kernel_rsp` (`gs:[8]`), then rebuild R11 from the scratch slot
//! before saving the full `TrapFrame`.
//!
//! ## Per-CPU layout (`PerCpuData` GS-relative offsets)
//! - `gs:[8]`  (`PERCPU_KERNEL_RSP_OFFSET`) — kernel RSP loaded at entry
//! - `gs:[16]` (`PERCPU_USER_RSP_OFFSET`)   — saved user RSP
//! - `gs:[24]` (`PERCPU_SCRATCH_OFFSET`)    — temp save of R11 (user RFLAGS)

#[cfg(not(test))]
use super::cpu;

// ── MSR addresses ─────────────────────────────────────────────────────────────

const IA32_EFER: u32 = 0xC000_0080;
const IA32_STAR: u32 = 0xC000_0081;
const IA32_LSTAR: u32 = 0xC000_0082;
const IA32_SFMASK: u32 = 0xC000_0084;

const EFER_SCE: u64 = 1 << 0;

/// `EFER.LMSLE` (bit 13, AMD): enforces data-segment limits in 64-bit mode at
/// CPL > 0.
const EFER_LMSLE: u64 = 1 << 13;

/// `EFER.UAIE` (bit 20, AMD): Upper Address Ignore, which makes the CPU ignore
/// bits \[63:57\] of a CPL-3 data address.
const EFER_UAIE: u64 = 1 << 20;

/// The `EFER` controls ring 3 reaches that the kernel does not grant, cleared
/// on every CPU by [`init`]. A CPU without one implements its bit as reserved,
/// which reads 0, so the clear writes the value it holds.
const EFER_USER_CONTROLS_DENIED: u64 = EFER_LMSLE | EFER_UAIE;

/// The trap flag, the bit a fault handler sets through the register file to
/// single-step a thread: one definition, the ABI's.
pub(super) const RFLAGS_TF: u64 = ::syscall::X86_64_RFLAGS_TF;
const RFLAGS_IF: u64 = 1 << 9;
pub(super) const RFLAGS_DF: u64 = 1 << 10;
const RFLAGS_IOPL: u64 = 3 << 12;
const RFLAGS_NT: u64 = 1 << 14;
pub(super) const RFLAGS_AC: u64 = 1 << 18;

/// RFLAGS bits SYSCALL clears on entry: interrupts stay off until the kernel
/// enables them, and no user-set trap, direction, alignment-check (SMAP
/// override), nested-task or I/O-privilege bit reaches ring 0.
const SFMASK_VALUE: u64 = RFLAGS_IF | RFLAGS_TF | RFLAGS_DF | RFLAGS_AC | RFLAGS_NT | RFLAGS_IOPL;

/// STAR value:
/// - bits \[47:32\] = 0x0008: SYSCALL → CS=0x08 (kernel), SS=0x08+8=0x10.
/// - bits \[63:48\] = 0x0013: SYSRET64 → CS=0x13+16=0x23, SS=0x13+8=0x1B.
///
/// The field's own RPL is 3 because the vendors differ on the SS `sysretq`
/// derives from it:
/// - Intel forces RPL 3 into both: `((field + 16) | 3)` and
///   `((field + 8) | 3)` (Intel SDM Vol. 2B, SYSRET).
/// - AMD forces it into CS only: SS is `field + 8` as it stands (AMD64 APM
///   Vol. 3, SYSRET), and the field's RPL "should be initialized to 11b" (APM
///   Vol. 2 § 6.1.1).
///
/// With RPL 0 in the field, an AMD CPU would run user code with SS 0x18. The
/// next interrupt saves that selector, and the `iretq` that returns from it
/// raises `#GP` in ring 0 on an SS whose RPL is not the new CPL, after the
/// exit's `swapgs` (`idt::exit_swapgs_asm`).
///
/// AMD's SYSRET also leaves the hidden SS base, limit and attributes as they
/// were, where Intel's sets them. 64-bit code uses none of them, and the GDT
/// has no 32-bit user code segment.
const STAR_VALUE: u64 = (0x0013u64 << 48) | (0x0008u64 << 32);

/// Set the kernel RSP for the current CPU's SYSCALL entry path.
///
/// Writes `rsp` to `gs:[8]` (`PerCpuData::kernel_rsp`). The `syscall_entry`
/// stub reads this value to switch from user to kernel stack.
///
/// Must be called with the current thread's `kernel_stack_top` before every
/// return to user mode so the next SYSCALL lands on the correct kernel stack.
///
/// # Safety
/// Ring 0 only. GS-base must point to a valid `PerCpuData` (after Phase 5).
#[cfg(not(test))]
pub unsafe fn set_kernel_rsp(rsp: u64)
{
    // SAFETY: gs:[8] == PerCpuData::kernel_rsp; valid after percpu::init_bsp/ap.
    // `nomem` is intentionally absent: the body is a memory store through the
    // GS segment to PerCpuData::kernel_rsp. Claiming `nomem` would license
    // LLVM to reorder unrelated memory ops across this asm, and any future
    // Rust-level reader of kernel_rsp would observe stale state.
    unsafe {
        core::arch::asm!(
            "mov gs:[8], {}",
            in(reg) rsp,
            options(nostack),
        );
    }
}

// ── syscall_entry ─────────────────────────────────────────────────────────────

/// SYSCALL entry stub (installed in `IA32_LSTAR` by [`init`]).
///
/// On SYSCALL hardware saves: RIP→RCX, RFLAGS→R11. Does NOT change RSP.
/// This stub:
/// 0. Swaps to the kernel GS base (`swapgs`).
/// 1. Saves R11 (user RFLAGS) to `gs:[24]` (`PerCpuData::scratch`).
/// 2. Saves user RSP (via R11) to `gs:[16]` (`PerCpuData::user_rsp`).
/// 3. Switches to `gs:[8]` (`PerCpuData::kernel_rsp`), and with shadow stacks
///    on (`shadow_stack::enabled`) to the thread's shadow stack (`setssbsy`).
/// 4. Allocates a 168-byte [`TrapFrame`] on the kernel stack.
/// 5. Saves all GPRs and CPU-state fields into the frame, then sets `IBRS`,
///    issues the IBPB and the fill after it, and clears the branch history
///    where the transient-execution selection asks for them
///    (`mitigation::seraph_enter_from_user`).
/// 6. Calls `crate::syscall::dispatch`.
/// 7. Disables interrupts, releases the shadow stack's token (`clrssbsy`)
///    with shadow stacks on, writes the user-mode `IA32_SPEC_CTRL` value
///    where the selection asks for it (`mitigation::ibrs_exit_asm`), restores
///    registers, swaps back to the user GS base, runs the selection's `VERW`
///    (`mitigation::verw_asm`), and executes `sysretq`.
///
/// `IA32_KERNEL_GS_BASE` must hold this CPU's `PerCpuData` pointer while user
/// code runs: installed in `IA32_GS_BASE` by `percpu::init_bsp` in Phase 5
/// (`percpu::init_ap` on each AP) and parked by the exit `swapgs`.
#[cfg(not(test))]
#[unsafe(naked)]
unsafe extern "custom" fn syscall_entry()
{
    // TrapFrame field offsets (trap_frame.rs):
    //   rax=0, rbx=8, rcx=16, rdx=24, rsi=32, rdi=40, rbp=48,
    //   r8=56, r9=64, r10=72, r11=80, r12=88, r13=96, r14=104, r15=112,
    //   rip=120, rflags=128, rsp=136, cs=144, ss=152, fs_base=160
    //
    // PerCpuData GS offsets: kernel_rsp=gs:[8], user_rsp=gs:[16], scratch=gs:[24]
    core::arch::naked_asm!(
        // ── Phase 1: kernel GS base, then stack switch ────────────────────
        "swapgs",
        // Save user RFLAGS (R11) to PerCpuData::scratch before repurposing R11.
        "mov gs:[24], r11",
        // Use R11 to carry user RSP to PerCpuData::user_rsp, then switch stacks.
        "mov r11, rsp",
        "mov gs:[16], r11",
        "mov rsp, gs:[8]",
        // With shadow stacks on, SYSCALL left SSP 0: take the thread's
        // supervisor token (IA32_PL0_SSP), marking it busy, before the first
        // call. RFLAGS is already saved, so the compare clobbers nothing.
        "cmp byte ptr [rip + {shadow}], 0",
        "je 2f",
        "setssbsy",
        "2:",

        // ── Phase 2: allocate TrapFrame and save all registers ────────────
        "sub rsp, 168",
        "mov [rsp +   0], rax",     // syscall number
        "mov [rsp +   8], rbx",
        "mov [rsp +  16], rcx",     // user RIP (hardware → rcx; unchanged)
        "mov [rsp +  24], rdx",
        "mov [rsp +  32], rsi",
        "mov [rsp +  40], rdi",
        "mov [rsp +  48], rbp",
        "mov [rsp +  56], r8",
        "mov [rsp +  64], r9",
        "mov [rsp +  72], r10",     // user arg3 (r10 unmodified ✓)
        // Restore R11 (user RFLAGS) from PerCpuData::scratch and save to frame.
        "mov r11, gs:[24]",
        "mov [rsp +  80], r11",     // user RFLAGS
        "mov [rsp +  88], r12",
        "mov [rsp +  96], r13",
        "mov [rsp + 104], r14",
        "mov [rsp + 112], r15",

        // CPU-state fields:
        "mov [rsp + 120], rcx",     // rip    = user RIP
        "mov [rsp + 128], r11",     // rflags = user RFLAGS
        "mov r11, gs:[16]",         // load saved user RSP from PerCpuData::user_rsp
        "mov [rsp + 136], r11",     // rsp    = user RSP
        "mov qword ptr [rsp + 144], 0x23", // cs = USER_CS
        "mov qword ptr [rsp + 152], 0x1b", // ss = USER_DS
        "mov qword ptr [rsp + 160], 0",    // fs_base: unused (TLS base is SavedState.fs_base)
        // Set IBRS, issue the IBPB and the fill after it, and clear the
        // branch history before any `ret` or indirect branch, where the
        // selection asks for them (core/kernel/docs/transient-execution.md
        // § Controls). Clobbers eax, ecx, edx and the flags, all saved above.
        "call seraph_enter_from_user",

        // ── Phase 3: dispatch ─────────────────────────────────────────────
        "mov rdi, rsp",             // arg0 = *mut TrapFrame
        "call {dispatch}",

        // ── Phase 4: restore registers for sysretq ────────────────────────
        // On an Intel CPU sysretq raises #GP in ring 0, on the user RSP and
        // after the GS swap, when RCX is not canonical. With the top user page unmappable no
        // syscall returns to such an address; a return RIP at or above the
        // depth's lower-half limit (`paging::USER_CANONICAL_LIMIT`, published
        // at entry; a kernel defect) is terminated as a user #GP instead.
        "mov rax, [rsp + 120]",
        "cmp rax, qword ptr [rip + {canonical_limit}]",
        "jae 3f",
        // No interrupt may arrive from here to sysretq: its stub would see a
        // ring-0 frame and run on the user GS base after the swap below, and,
        // with shadow stacks on, would push to SSP 0 after the release below.
        // sysretq restores the user's IF from R11.
        "cli",
        // The return RIP, in rax since the check above, as this CPU's resume
        // PC, its low half (`idt::user_resume_store_asm`).
        super::idt::user_resume_store_asm!("eax"),
        // With shadow stacks on, release the thread's supervisor token, which
        // SSP names again now that every call has returned; SSP becomes 0.
        "cmp byte ptr [rip + {shadow}], 0",
        "je 4f",
        "rdsspq rax",
        "clrssbsy [rax]",
        "4:",
        // The user-mode IA32_SPEC_CTRL value, where the selection asks for
        // it, after the last kernel call and before the registers it clobbers
        // (eax, ecx, edx) are restored.
        super::mitigation::ibrs_exit_asm!(),
        // sysretq: RIP←RCX, RFLAGS←R11, RSP stays as set.
        "mov rax, [rsp +   0]",     // return value (dispatch set tf.rax)
        "mov rbx, [rsp +   8]",
        "mov rcx, [rsp + 120]",     // user RIP → rcx for sysretq
        "mov rdx, [rsp +  24]",
        "mov rsi, [rsp +  32]",
        "mov rdi, [rsp +  40]",
        "mov rbp, [rsp +  48]",
        "mov r8,  [rsp +  56]",
        "mov r9,  [rsp +  64]",
        "mov r10, [rsp +  72]",
        "mov r11, [rsp + 128]",     // user RFLAGS → r11 for sysretq
        "mov r12, [rsp +  88]",
        "mov r13, [rsp +  96]",
        "mov r14, [rsp + 104]",
        "mov r15, [rsp + 112]",
        // Switch to user RSP last (TrapFrame still on kernel stack until here).
        "mov rsp, [rsp + 136]",     // rsp = user RSP
        "swapgs",
        // The selection's VERW, after the last kernel load; it clobbers only
        // the flags, and sysretq takes RFLAGS from R11.
        super::mitigation::verw_asm!(),
        "sysretq",

        // Non-canonical return RIP: terminate the thread as for an unhandled
        // user #GP (vector 13). Diverges.
        "3:",
        "mov rdi, rsp",             // arg0 = *const TrapFrame (the user frame)
        "mov esi, 13",              // arg1 = vector (#GP)
        "xor edx, edx",             // arg2 = error_code
        "xor ecx, ecx",             // arg3 = fault_addr (none for a #GP)
        "call {terminate}",
        "ud2",

        dispatch = sym crate::syscall::dispatch,
        terminate = sym super::idt::common_exception_handler,
        canonical_limit = sym super::paging::USER_CANONICAL_LIMIT,
        shadow = sym super::shadow_stack::ENABLED,
        resume_pc = const crate::percpu::PERCPU_USER_RESUME_PC_OFFSET,
    );
}

// ── Public interface ──────────────────────────────────────────────────────────

/// Configure the SYSCALL/SYSRET mechanism.
///
/// Enables SYSCALL in EFER and clears its user-visible controls
/// ([`EFER_USER_CONTROLS_DENIED`]), programs STAR/LSTAR/SFMASK.
///
/// # Safety
/// Ring 0. GDT must have the Seraph layout before this call.
#[cfg(not(test))]
pub unsafe fn init()
{
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every access is to one of this CPU's SYSCALL-configuration MSRs"
    )]
    // SAFETY: ring 0; MSR writes.
    unsafe {
        let efer = cpu::read_msr(IA32_EFER);
        cpu::write_msr(IA32_EFER, (efer & !EFER_USER_CONTROLS_DENIED) | EFER_SCE);
        cpu::write_msr(IA32_STAR, STAR_VALUE);
        cpu::write_msr(IA32_LSTAR, syscall_entry as *const () as u64);
        cpu::write_msr(IA32_SFMASK, SFMASK_VALUE);
    }
}

/// No-op test stub.
#[cfg(test)]
pub unsafe fn init() {}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests
{
    use super::super::gdt::{KERNEL_CS, KERNEL_DS, USER_CS, USER_DS};
    use super::STAR_VALUE;

    /// The 16-bit STAR field that starts at bit `shift`.
    fn star_field(shift: u32) -> u16
    {
        u16::try_from((STAR_VALUE >> shift) & 0xFFFF).unwrap()
    }

    // Defect caught: a SYSRET field of RPL 0, which gives user code the SS
    // selector 0x18 on an AMD CPU, whose SYSRET forces no RPL into SS; the
    // `iretq` that returns from the next interrupt then faults in ring 0
    // (#2609). No boot under TCG or on an Intel CPU shows it.
    #[test]
    fn sysret_selectors_are_the_user_ones_on_both_vendors()
    {
        let field = star_field(48);
        // Both vendors: RPL 3 forced into CS.
        assert_eq!((field + 16) | 3, USER_CS);
        // AMD: SS as derived, no RPL forced.
        assert_eq!(field + 8, USER_DS);
        // Intel: RPL 3 forced into SS.
        assert_eq!((field + 8) | 3, USER_DS);
    }

    // Defect caught: a SYSCALL field that enters the kernel on selectors other
    // than its own.
    #[test]
    fn syscall_selectors_are_the_kernel_ones()
    {
        let field = star_field(32);
        // AMD clears the RPL of CS (Intel does too); SS is as derived.
        assert_eq!(field & 0xFFFC, KERNEL_CS);
        assert_eq!(field + 8, KERNEL_DS);
    }
}
