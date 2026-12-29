// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/arch/x86_64/mod.rs

//! x86-64 ktest code.
//!
//! Infrastructure:
//! - `ioport.rs` — per-thread I/O port access (a range of the root `IoPort` cap derived
//!   per consumer)
//! - `serial.rs` — COM1 serial output
//! - `acpi_shutdown.rs` — ACPI S5 shutdown
//! - `fpu.rs` — extended-state probes for the FPU isolation tests
//! - `callee_saved.rs` — callee-saved register probe for
//!   `integration::irq_preserves_user_regs`
//! - `code_stub.rs` — machine-code stub encoders for `unit::retype`
//! - `user_controls.rs` — the instructions ring 3 is denied and the checks of
//!   the controls it is granted, for `integration::user_mode_controls`
//! - `sleep.rs` — the authority over the system sleep and the refusals of a
//!   range that misses the sleep control register, for `unit::system_sleep`
//! - `varstore.rs` — where the firmware variable store's flash lies and how it
//!   is programmed, for `integration::varstore_isolation`
//!
//! Tier 1 tests:
//! - `ioport_syscalls.rs` — `SYS_IOPORT_BIND` and derived port ranges
//! - `ioport_withdraw_cost.rs` — withdrawing a binding from a thread costs no more
//!   for the width of the bindings it keeps
//! - `ioport_withdraw_windows.rs` — the withdrawal of a freed `IoPort` object's bindings
//!   takes interrupts between its registry walk's batches
//! - `configure_wrapped_stack.rs` — `thread_configure` refuses a stack top the
//!   entry alignment wraps below zero
//! - `sbi_call.rs` — `SYS_SBI_CALL` returns `NotSupported`
//! - `user_half_top.rs` — the top page of the user half is unmappable
//!
//! Tier 2 scenarios:
//! - `syscall_rflags_hardening.rs` — user-set DF and TF and a reloaded user GS
//!   base do not reach the kernel across a SYSCALL, and a user-set AC survives
//!   one
//! - `page_fault_present_bit.rs` — a `#PF` fault message reports the present
//!   bit only for a user-half address
//! - `ioport_revoke.rs` — revoking an `IoPort` cap withdraws the port access
//!   bound through its descendant from a reader on another CPU
//! - `ioport_switch.rs` — a thread's port permissions follow it across CPUs and context
//!   switches: remotely bound, switched, withdrawn, and denied to an unbound or a
//!   differently bound thread on a CPU that holds another's bitmap
//! - `umip.rs` — on a CPU reporting UMIP, ring-3 `SIDT` and `SGDT` raise `#GP`
//! - `single_step.rs` — a handler single-steps a thread with the trap flag, one
//!   `FAULT_EXC_DEBUG` per instruction, a `syscall` stepping as one
//! - `speculation_controls.rs` — the transient-execution controls in effect on
//!   every CPU are the ones selected, and the selection follows the design
//!   note's rule over the reported inputs
//! - `irq_level_no_false_recovery.rs` — the I/O APIC's stuck-entry check
//!   recovers no level-triggered line that is delivering, nor one that is idle

mod acpi_shutdown;
pub mod callee_saved;
pub mod code_stub;
mod configure_wrapped_stack;
pub mod fpu;
mod ioport;
mod ioport_revoke;
mod ioport_switch;
mod ioport_syscalls;
mod ioport_withdraw_cost;
mod ioport_withdraw_windows;
mod irq_level_no_false_recovery;
mod page_fault_present_bit;
mod sbi_call;
pub mod serial;
mod single_step;
pub mod sleep;
mod speculation_controls;
mod syscall_rflags_hardening;
mod trap_redelivery;
mod umip;
pub mod user_controls;
mod user_half_top;
pub mod varstore;

use init_protocol::InitInfo;

use crate::TestContext;

/// The core key of the CPU this thread runs on, as `integration::smt_siblings`
/// expects the kernel to have recorded it: the x2APIC ID with the SMT level's
/// bits shifted out, read from `CPUID` leaf 1FH where the CPU enumerates it,
/// else leaf 0BH (Intel SDM Vol. 2A, `CPUID` leaves 0BH and 1FH), or `cpu`
/// when the leaf enumerates no level. Restated here from the SDM rather than
/// shared with the kernel's `cpu::smt_core_key`. `CPUID` runs in ring 3.
pub fn core_key(cpu: u32) -> u32
{
    let cpuid = |leaf, subleaf| core::arch::x86_64::__cpuid_count(leaf, subleaf);
    let leaf = if cpuid(0, 0).eax >= 0x1F && cpuid(0x1F, 0).ebx != 0
    {
        0x1F
    }
    else
    {
        0x0B
    };
    let first = cpuid(leaf, 0);
    if first.ebx == 0
    {
        return cpu;
    }
    // The SMT level is type 1 (ECX[15:8]); the walk ends at a type-0 level,
    // and leaf 1FH defines six types, so sixteen sub-leaves bound it.
    let shift = (0..16)
        .map(|subleaf| cpuid(leaf, subleaf))
        .take_while(|level| (level.ecx >> 8) & 0xFF != 0)
        .find(|level| (level.ecx >> 8) & 0xFF == 1)
        .map_or(0, |smt| smt.eax & 0x1F);
    first.edx.wrapping_shr(shift)
}

/// Whether the architecture has an I/O port space, so `IoPort` capabilities
/// bind to threads (the kernel's `HAS_IO_PORTS`): arch-neutral cells that
/// exercise a port binding run only where it is true.
pub const HAS_IO_PORTS: bool = true;

/// Whether the kernel reports transient-execution mitigation state
/// (`SystemInfoType::SpeculationControls`), which `unit::sysinfo` expects to
/// answer every view: x86-64 enumerates the vulnerabilities and selects
/// controls for them.
pub const HAS_SPECULATION_CONTROLS: bool = true;

/// Whether a user-mode CPU write raises a message-signaled target, as
/// `stress::msg_inject_delete_race` needs: false, since an MSI is a write to
/// the local APIC's message window that only a device's bus write reaches, and
/// a CPU raises a device vector only from ring 0, through the ICR. The cell is
/// not registered here.
pub const MSG_INJECTABLE: bool = false;

/// Exception vector a not-present user store faults with (`#PF`), as recorded
/// in `EXIT_FAULT_BASE + <vector>` when the fault kills the thread.
pub const PAGE_FAULT_STORE_VECTOR: u64 = 14;

/// Exception vector an illegal instruction faults with (`#UD`), as recorded
/// in `EXIT_FAULT_BASE + <vector>` when the fault kills the thread.
pub const ILLEGAL_INSTRUCTION_VECTOR: u64 = 6;

/// Exception vector a not-present user load faults with (`#PF`), as recorded
/// in `EXIT_FAULT_BASE + <vector>` when the fault kills the thread.
pub const PAGE_FAULT_LOAD_VECTOR: u64 = 14;

/// Interrupt ids the root Interrupt cap names but the kernel does not route,
/// which `unit::hw::irq_register_unroutable_id_err` expects `irq_register` to
/// refuse: GSI 24, the first past the 24 pins of the q35 I/O APIC, and GSI
/// 32767, the top of the 32768-GSI id space, which no I/O APIC there covers.
pub const UNROUTABLE_IRQ_IDS: &[u32] = &[24, 32767];

/// Interrupt ids the kernel routes that a fixed-size table once refused,
/// which `unit::hw::irq_register_high_id` expects `irq_register` to accept:
/// GSI 23, the q35 I/O APIC's last pin, above the 23 GSIs (0-22) that had an
/// IDT gate before device vectors were assigned at route time.
pub const ROUTABLE_HIGH_IRQ_IDS: &[u32] = &[23];

/// Whether `address` and `data` are a message `unit::hw` expects
/// `SYS_CAP_INFO` to give a message-signaled Interrupt cap: a
/// compatibility-format address in the local APIC's message window
/// (`0xFEEx_x000`, physical destination, no redirection hint), and a device
/// vector (33-249) with fixed delivery and edge trigger. These are the formats
/// with interrupt remapping off, which ktest never turns on
/// (`unit::hw::irq_remap_refusals`).
pub fn msi_message_plausible(address: u64, data: u64) -> bool
{
    address & !0x000F_F000 == 0xFEE0_0000 && (33..=249).contains(&data)
}

/// Physical base of an MMIO register page that a test may read without side
/// effects: the I/O APIC at QEMU's default base, a page of its own among the
/// MMIO apertures init receives. Its IOREGSEL register, at
/// [`MMIO_PROBE_OFFSET`], reads back the selector.
pub const MMIO_PROBE_PHYS: u64 = 0xFEC0_0000;

/// Whether an access to an address of a device page that no device answers
/// raises an exception: not on x86-64, where a read returns all ones and a
/// write has no effect.
pub const UNASSIGNED_ACCESS_FAULTS: bool = false;

/// Byte offset of the side-effect-free register in the [`MMIO_PROBE_PHYS`] page.
pub const MMIO_PROBE_OFFSET: usize = 0;

/// Size of the register file `thread_read_regs` returns (the kernel
/// `TrapFrame`), as the ABI publishes it.
pub const TRAP_FRAME_BYTES: u64 = syscall_abi::REGS_X86_64_SIZE as u64;

/// Whether `SYS_THREAD_WRITE_REGS` refuses a stack pointer or a TLS base
/// outside the user half, as it does an instruction pointer. `iretq` and the
/// write of `IA32_FS_BASE` fault in ring 0 on a non-canonical one.
pub const NON_USER_STACK_AND_TLS_REFUSED: bool = true;

/// Byte offset of the instruction pointer (`rip`) in the register file: the
/// field a register-file edit redirects.
pub const IP_OFFSET: usize = syscall_abi::REGS_X86_64_IP_OFFSET;

/// Whether a `FAULT_KIND_VM` message reports a fault on a present page with
/// `FAULT_ACCESS_PRESENT` (docs/fault-handling.md § Fault Message): x86-64
/// copies the `#PF` P bit for a user access to a user-half address, and sets
/// it from a walk of the caller's tables for a restartable syscall's copy
/// fault (docs/fault-handling.md § Kernel Copies).
pub const FAULT_REPORTS_PRESENT: bool = true;

/// End of the window the framebuffer is mapped into from `FB_VA`: the main
/// thread's IPC page, as x86-64 maps no other fixed device window (its serial
/// port is I/O-port based).
pub const FB_WINDOW_END: u64 = init_protocol::INIT_IPC_BUFFER_VA;

/// Byte offset of the stack pointer (`rsp`) in the register file.
pub const SP_OFFSET: usize = syscall_abi::REGS_X86_64_SP_OFFSET;

/// Byte offset of the TLS base (`fs_base`) in the register file.
pub const TLS_OFFSET: usize = syscall_abi::REGS_X86_64_FS_BASE_OFFSET;

/// The stack pointer an `extern "C"` function expects on entry, at or below
/// `sp`: the System V ABI enters a function with `rsp + 8` 16-byte aligned (a
/// return address just pushed), so a frame redirected into an entry gets
/// `(sp & !0xF) - 8`, at most 24 bytes below `sp`. A user stack pointer is
/// never below 16; the subtraction wraps rather than panics for one that is,
/// and the kernel refuses the resulting non-user stack pointer.
#[must_use]
pub const fn entry_stack_pointer(sp: u64) -> u64
{
    (sp & !0xF).wrapping_sub(8)
}

/// Rewrite the `rflags` slot of the register file `regs` (as
/// `thread_read_regs` returns it, at least [`TRAP_FRAME_BYTES`] long) through
/// `edit`: the trap-flag edit of the x86-64 cells that step a thread.
///
/// # Errors
///
/// A fixed message, with `regs` unchanged, when `regs` ends before the slot.
fn edit_rflags(regs: &mut [u8], edit: impl FnOnce(u64) -> u64) -> Result<(), &'static str>
{
    let at = syscall_abi::REGS_X86_64_FLAGS_OFFSET;
    let rflags = crate::spawn::reg_word(regs, at)?;
    crate::spawn::set_reg_word(regs, at, edit(rflags))
}

/// Byte offset of the syscall-number register (`rax`) in the kernel
/// `TrapFrame`: it holds the number of the syscall a thread is blocked in
/// until the dispatcher writes the return value on the way out.
pub const SYSCALL_NR_OFFSET: usize = 0;

/// Byte offset of the second argument register (`rsi`) in the kernel
/// `TrapFrame`: restored on the syscall return and written only by a
/// successful syscall's secondary return (`SYS_IPC_RECV`'s badge).
pub const ARG1_OFFSET: usize = 32;

/// Execute an instruction defined to be illegal (`ud2`), so the calling
/// thread takes an illegal-instruction trap here. Never returns: with no
/// fault handler bound the kernel kills the thread in the trap, and a handler
/// that resumes it at the trapping instruction traps it again; a handler
/// redirects the thread elsewhere to resume it.
pub fn illegal_instruction() -> !
{
    loop
    {
        // SAFETY: `ud2` raises #UD and does nothing else: it has no operands,
        // reads or writes no memory or register, and changes no flag before
        // the trap, so nothing is clobbered (`nomem`, `nostack`,
        // `preserves_flags`). The trap is the intended effect; the kernel
        // delivers it as this thread's fault.
        unsafe {
            core::arch::asm!("ud2", options(nomem, nostack, preserves_flags));
        }
    }
}

/// Yield (`SYS_THREAD_YIELD`) and return the instruction pointer the thread's
/// frame holds for the whole syscall, the one `SYS_THREAD_READ_REGS` and a
/// syscall-point upcall report: the instruction after `syscall`, which SYSCALL
/// saves (docs/fault-handling.md § Delivery points). Out of line, so every
/// call yields from the one `syscall`.
#[inline(never)]
pub fn yield_reporting_ip() -> u64
{
    let site: u64;
    // SAFETY: the `syscall` issues SYS_THREAD_YIELD with rdi = rsi = 0 per
    // the syscall ABI; it clobbers rcx and r11 and the kernel writes only rax
    // (the result, discarded), restoring every other register, `r12`
    // included, which holds the address after the `syscall` from the `lea`
    // before it. No memory access of the asm's own; the kernel touches no user
    // memory for a yield.
    unsafe {
        core::arch::asm!(
            "lea r12, [rip + 2f]",
            "syscall",
            "2:",
            inout("rax") syscall_abi::SYS_THREAD_YIELD => _,
            in("rdi") 0u64,
            in("rsi") 0u64,
            out("rcx") _,
            out("r11") _,
            out("r12") site,
            options(nostack),
        );
    }
    site
}

/// What a resumed software breakpoint's handler sees: the instruction pointer
/// the fault message reports for a breakpoint at `addr`. `#BP` is a trap, so
/// the reported pointer is the next instruction, one byte past `int3`.
#[must_use]
pub const fn breakpoint_reported_ip(addr: u64) -> u64
{
    addr.wrapping_add(1)
}

/// Bytes a handler advances the instruction pointer by to resume past the
/// breakpoint: none, since the reported pointer is already past `int3`.
pub const BREAKPOINT_RESUME_ADVANCE: u64 = 0;

/// Execute a software breakpoint (`int3`) and return its address. With a
/// fault handler bound for the exception class, the thread takes a
/// `FAULT_EXC_BREAKPOINT` fault here and returns once the handler resumes it
/// at the reported pointer (advanced by [`BREAKPOINT_RESUME_ADVANCE`]); with
/// none, the kernel kills the thread in the trap.
#[must_use]
pub fn software_breakpoint() -> u64
{
    let addr: u64;
    // SAFETY: `lea` writes only `addr`; `int3` raises #BP and does nothing
    // else (no memory or register access, no flag change before the trap).
    // The trap is the intended effect, and a resuming handler returns the
    // thread to the next instruction with its registers as they were, so
    // nothing is clobbered beyond `addr`.
    unsafe {
        core::arch::asm!(
            "lea {addr}, [rip + 2f]",
            "2: int3",
            addr = out(reg) addr,
            options(nostack, preserves_flags),
        );
    }
    addr
}

/// A fresh range-capability lineage root for `integration::range_copy_lineage`:
/// an `IoPort` cap over two otherwise unused ports, derived from the root cap.
pub fn fresh_range_root(_ctx: &TestContext) -> Option<u64>
{
    ioport::derive_ports(0x4E0, 2)
}

/// An `IoPort` capability ktest holds, for a bind to a thread that never runs
/// (`integration::arena_reclaim`'s case 5): the root cap ([`ioport::root_cap`]).
pub fn io_port_cap() -> Option<u64>
{
    ioport::root_cap()
}

/// Record the root `IoPort` cap in `info` ([`ioport::init`]). Called once from
/// `main::run`, before [`serial`] and [`shutdown`] derive their ports.
pub fn init_io_ports(info: &InitInfo)
{
    ioport::init(info);
}

/// Shut the machine down through ACPI S5 ([`acpi_shutdown::shutdown`]); returns
/// only if the shutdown could not be issued (a missing table, field, or port).
pub fn shutdown(info: &InitInfo)
{
    acpi_shutdown::shutdown(info);
}

/// Run every x86-64-specific Tier 1 test.
pub fn run_unit(ctx: &TestContext)
{
    crate::run_test!("hw::ioport_bind", ioport_syscalls::bind(ctx));
    crate::run_test!(
        "hw::ioport_bind_teardown",
        ioport_syscalls::bind_table_outlives_no_pool(ctx)
    );
    crate::run_test!(
        "hw::ioport_derive_range",
        ioport_syscalls::derive_range(ctx)
    );
    crate::run_test!(
        "hw::ioport_withdraw_cost",
        ioport_withdraw_cost::withdraw_cost_ignores_kept_widths(ctx)
    );
    crate::run_test!(
        "locked_windows::ioport_withdraw_takes_interrupts",
        ioport_withdraw_windows::withdraw_takes_interrupts(ctx)
    );
    crate::run_test!(
        "thread::configure_wrapped_stack_err",
        configure_wrapped_stack::run(ctx)
    );
    crate::run_test!(
        "hw::sbi_call_not_supported_x86_64",
        sbi_call::not_supported(ctx)
    );
    crate::run_test!(
        "mm::user_half_top_page_unmappable",
        user_half_top::top_page_unmappable(ctx)
    );
}

/// Run every x86-64-specific Tier I case: none, since x86-64 under QEMU's TCG, where CI counts
/// under icount, has no performance counters.
pub fn run_icount(_ctx: &TestContext) {}

/// Run every x86-64-specific Tier 2 integration scenario.
pub fn run_integration(ctx: &TestContext)
{
    crate::run_integration_test!(
        "integration::syscall_rflags_hardening",
        syscall_rflags_hardening::run(ctx)
    );
    crate::run_integration_test!(
        "integration::page_fault_present_bit",
        page_fault_present_bit::run(ctx)
    );
    crate::run_integration_test!("integration::ioport_revoke", ioport_revoke::run(ctx));
    crate::run_integration_test!("integration::ioport_switch", ioport_switch::run(ctx));
    crate::run_integration_test!("integration::umip_descriptor_reads_fault", umip::run(ctx));
    crate::run_integration_test!("integration::trap_redelivery", trap_redelivery::run(ctx));
    crate::run_integration_test!("integration::single_step", single_step::run(ctx));
    crate::run_integration_test!(
        "integration::speculation_controls",
        speculation_controls::run(ctx)
    );
    crate::run_integration_test!(
        "integration::irq_level_no_false_recovery",
        irq_level_no_false_recovery::run(ctx)
    );
}
