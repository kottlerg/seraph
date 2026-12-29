// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/arch/riscv64/mod.rs

//! RISC-V ktest code.
//!
//! Infrastructure:
//! - `serial.rs` — MMIO 16550 serial output
//! - `sbi_shutdown.rs` — SBI SRST shutdown
//! - `fpu.rs` — extended-state probes for the FPU isolation tests
//! - `callee_saved.rs` — callee-saved register probe for
//!   `integration::irq_preserves_user_regs`
//! - `code_stub.rs` — machine-code stub encoders for `unit::retype`
//! - `user_controls.rs` — the instructions U-mode is denied, for
//!   `integration::user_mode_controls`
//! - `sleep.rs` — the authority over the system sleep and whether the firmware
//!   offers one, for `unit::system_sleep`
//! - `varstore.rs` — where the firmware variable store's flash lies and how it
//!   is programmed, for `integration::varstore_isolation`
//!
//! Tier 1 tests:
//! - `ioport_syscalls.rs` — `SYS_IOPORT_BIND` returns
//!   `NotSupported`
//! - `sbi_call.rs` — `SYS_SBI_CALL` reaches the SBI firmware
//! - `fp_refusal.rs` — an F/D instruction the hart refuses with the thread's
//!   units on is the thread's illegal-instruction fault, not the first-use trap
//! - `vstart.rs` — a thread's vector state survives a switch with `vstart` set,
//!   and reaches no other thread
//!
//! Tier 2 scenarios:
//! - `sbi_gating.rs` — `SYS_SBI_CALL` refuses the extensions, functions and
//!   reset types outside the kernel floor, and admitted calls the cap lacks
//!   the right for
//! - `single_step.rs` — a debugger steps a thread by planting `c.ebreak` at
//!   each successor (RISC-V has no user-mode single-step without a debug
//!   trigger, which the kernel does not program; docs/fault-handling.md
//!   § Debugging)

pub mod callee_saved;
pub mod code_stub;
mod fp_refusal;
pub mod fpu;
mod ioport_syscalls;
mod pmu_exact;
mod sbi_call;
mod sbi_gating;
mod sbi_shutdown;
pub mod serial;
mod single_step;
pub mod sleep;
pub mod user_controls;
pub mod varstore;
mod vstart;

use init_protocol::InitInfo;

use crate::TestContext;

/// The core key of the CPU this thread runs on, as `integration::smt_siblings`
/// expects the kernel to have recorded it: `cpu`, since the kernel takes each
/// hart as a core of its own (core/kernel/docs/scheduler.md § SMT Awareness).
pub fn core_key(cpu: u32) -> u32
{
    cpu
}

/// A fresh range-capability lineage root for `integration::range_copy_lineage`:
/// a cap over the first page of a boot `Mmio` aperture (riscv64 has no I/O
/// ports).
pub fn fresh_range_root(ctx: &TestContext) -> Option<u64>
{
    crate::unit::hw::boot_caps(ctx, init_protocol::CapType::Mmio)
        .find_map(|d| syscall::cap_derive_range(d.slot, syscall::RIGHTS_ALL, 0, 0x1000).ok())
}

/// Whether the architecture has an I/O port space, so `IoPort` capabilities
/// bind to threads (the kernel's `HAS_IO_PORTS`): none on RISC-V, so
/// arch-neutral cells that exercise a port binding leave it out.
pub const HAS_IO_PORTS: bool = false;

/// Whether the kernel reports transient-execution mitigation state
/// (`SystemInfoType::SpeculationControls`): not on RISC-V, whose RVA23 floor
/// defines no enumeration of the vulnerabilities, so `unit::sysinfo` expects
/// `NotSupported` for every view.
pub const HAS_SPECULATION_CONTROLS: bool = false;

/// Whether a user-mode CPU write raises a message-signaled target, as
/// `stress::msg_inject_delete_race` needs: true, since a message is a write of
/// the target's identity to its hart's IMSIC file, which ktest can map through
/// the file's boot `Mmio` aperture and write itself.
pub const MSG_INJECTABLE: bool = true;

/// Exception cause a not-present user store faults with (store/AMO page
/// fault), as recorded in `EXIT_FAULT_BASE + <vector>` when the fault kills
/// the thread.
pub const PAGE_FAULT_STORE_VECTOR: u64 = 15;

/// Exception cause an illegal instruction faults with, as recorded in
/// `EXIT_FAULT_BASE + <vector>` when the fault kills the thread.
pub const ILLEGAL_INSTRUCTION_VECTOR: u64 = 2;

/// Exception cause a not-present user load faults with (load page fault), as
/// recorded in `EXIT_FAULT_BASE + <vector>` when the fault kills the thread.
pub const PAGE_FAULT_LOAD_VECTOR: u64 = 13;

/// Interrupt ids the root Interrupt cap names but the kernel does not route,
/// which `unit::hw::irq_register_unroutable_id_err` expects `irq_register` to
/// refuse: 1023, past the ids of the QEMU `virt` APLIC domains at its most
/// sockets (8 domains of 96 sources, ids 1 to 768), and 32767, the last id of
/// the 32768-id space.
pub const UNROUTABLE_IRQ_IDS: &[u32] = &[1023, 32767];

/// Interrupt ids the kernel routes, which `unit::hw::irq_register_high_id`
/// expects `irq_register` to accept: 96, the last source of the QEMU `virt`
/// socket 0 APLIC domain, whose ids start at 1 at any socket count.
pub const ROUTABLE_HIGH_IRQ_IDS: &[u32] = &[96];

/// Whether `address` and `data` are a message `unit::hw` expects
/// `SYS_CAP_INFO` to give a message-signaled Interrupt cap: a hart's
/// supervisor-level IMSIC interrupt file (a page-aligned, nonzero physical
/// address), and an interrupt identity of it a source can hold (2-2047: identity
/// 1 is the kernel's IPIs', so a mint that returned it would take them).
pub fn msi_message_plausible(address: u64, data: u64) -> bool
{
    address != 0 && address.trailing_zeros() >= 12 && (2..=2047).contains(&data)
}

/// Physical base of an MMIO register page that a test may read without side
/// effects: the console UART, which init receives as its own `Mmio` cap. Its
/// line-status register, at [`MMIO_PROBE_OFFSET`], has no read side effect.
pub const MMIO_PROBE_PHYS: u64 = serial::UART_PHYS;

/// Whether an access to an address of a device page that no device answers
/// raises an exception: a load or store access fault on RISC-V, which QEMU
/// raises past the UART's registers.
pub const UNASSIGNED_ACCESS_FAULTS: bool = true;

/// Byte offset of the side-effect-free register (LSR) in the [`MMIO_PROBE_PHYS`] page.
pub const MMIO_PROBE_OFFSET: usize = 5;

/// Size of the register file `thread_read_regs` returns (the kernel
/// `TrapFrame`), as the ABI publishes it.
pub const TRAP_FRAME_BYTES: u64 = syscall_abi::REGS_RISCV64_SIZE as u64;

/// Whether `SYS_THREAD_WRITE_REGS` refuses a stack pointer or a TLS base
/// outside the user half, as it does an instruction pointer. The kernel loads
/// `sp` and `tp` into user mode only, where a bad one faults the thread itself.
pub const NON_USER_STACK_AND_TLS_REFUSED: bool = false;

/// Byte offset of the instruction pointer (`sepc`) in the register file: the
/// field a register-file edit redirects.
pub const IP_OFFSET: usize = syscall_abi::REGS_RISCV64_IP_OFFSET;

/// Whether a `FAULT_KIND_VM` message reports a fault on a present page with
/// `FAULT_ACCESS_PRESENT` (docs/fault-handling.md § Fault Message): RISC-V
/// never sets the bit, since `scause` does not encode presence.
pub const FAULT_REPORTS_PRESENT: bool = false;

/// End of the window the framebuffer is mapped into from `FB_VA`: the UART
/// window at `serial::SERIAL_VA`, the next fixed device mapping above it.
pub const FB_WINDOW_END: u64 = serial::SERIAL_VA;

/// Byte offset of the stack pointer (`sp`) in the register file.
pub const SP_OFFSET: usize = syscall_abi::REGS_RISCV64_SP_OFFSET;

/// Byte offset of the TLS base (`tp`, `x4`) in the register file: the
/// integer registers from `x1` on are consecutive words.
pub const TLS_OFFSET: usize = syscall_abi::REGS_RISCV64_X1_OFFSET + 3 * 8;

/// The stack pointer an `extern "C"` function expects on entry, at or below
/// `sp`: the RISC-V psABI keeps `sp` 16-byte aligned at every call, so a frame
/// redirected into an entry gets `sp & !0xF`, at most 15 bytes below `sp`.
#[must_use]
pub const fn entry_stack_pointer(sp: u64) -> u64
{
    sp & !0xF
}

/// Byte offset of the syscall-number register (`a7`) in the kernel
/// `TrapFrame`: it holds the number of the syscall a thread is blocked in, and
/// no syscall return writes it.
pub const SYSCALL_NR_OFFSET: usize = 128;

/// Byte offset of the second argument register (`a1`) in the kernel
/// `TrapFrame`: written only by a successful syscall's secondary return.
pub const ARG1_OFFSET: usize = 80;

/// Execute an instruction defined to be illegal (`unimp`), so the calling
/// thread takes an illegal-instruction trap here. Never returns: with no
/// fault handler bound the kernel kills the thread in the trap, and a handler
/// that resumes it at the trapping instruction traps it again; a handler
/// redirects the thread elsewhere to resume it.
pub fn illegal_instruction() -> !
{
    loop
    {
        // SAFETY: `unimp` is the assembler's reserved illegal encoding; it
        // raises an illegal-instruction exception and does nothing else: no
        // operands, no memory or register access, so nothing is clobbered
        // (`nomem`, `nostack`; RISC-V has no flags register). The trap is the
        // intended effect; the kernel delivers it as this thread's fault.
        unsafe {
            core::arch::asm!("unimp", options(nomem, nostack));
        }
    }
}

/// Yield (`SYS_THREAD_YIELD`) and return the instruction pointer the thread's
/// frame holds for the whole syscall, the one `SYS_THREAD_READ_REGS` and a
/// syscall-point upcall report: the `ecall`, which the kernel steps past only
/// at the end of the syscall (docs/fault-handling.md § Delivery points). Out of
/// line, so every call yields from the one `ecall`.
#[inline(never)]
pub fn yield_reporting_ip() -> u64
{
    let site: u64;
    // SAFETY: the `ecall` issues SYS_THREAD_YIELD with a0 = a1 = 0 per the
    // syscall ABI; the kernel writes only a0 (the result, discarded), and
    // restores every other register, `t3` included, which holds the
    // `ecall`'s address from the `lla` before it. No memory access of the
    // asm's own; the kernel touches no user memory for a yield.
    unsafe {
        core::arch::asm!(
            "lla t3, 2f",
            "2:",
            "ecall",
            inout("a0") 0u64 => _,
            in("a1") 0u64,
            in("a7") syscall_abi::SYS_THREAD_YIELD,
            out("t3") site,
            options(nostack),
        );
    }
    site
}

/// What a resumed software breakpoint's handler sees: the instruction pointer
/// the fault message reports for a breakpoint at `addr`. `ebreak` faults at
/// the breakpoint itself.
#[must_use]
pub const fn breakpoint_reported_ip(addr: u64) -> u64
{
    addr
}

/// Bytes a handler advances the instruction pointer by to resume past the
/// breakpoint: the 4-byte `ebreak` [`software_breakpoint`] emits.
pub const BREAKPOINT_RESUME_ADVANCE: u64 = 4;

/// Execute a software breakpoint (a 4-byte `ebreak`, never `c.ebreak`) and
/// return its address. With a fault handler bound for the exception class,
/// the thread takes a `FAULT_EXC_BREAKPOINT` fault here and returns once the
/// handler resumes it past the breakpoint (the reported pointer advanced by
/// [`BREAKPOINT_RESUME_ADVANCE`]); with none, the kernel kills the thread in
/// the trap.
#[must_use]
pub fn software_breakpoint() -> u64
{
    let addr: u64;
    // SAFETY: `lla` writes only `addr`; the word `0x0010_0073` is `ebreak`,
    // spelled out so the assembler cannot compress it, and raises a
    // breakpoint exception and does nothing else (no memory or register
    // access). The trap is the intended effect, and a resuming handler
    // returns the thread to the next instruction with its registers as they
    // were, so nothing is clobbered beyond `addr`.
    unsafe {
        core::arch::asm!(
            "lla {addr}, 2f",
            "2: .4byte 0x00100073",
            addr = out(reg) addr,
            options(nostack),
        );
    }
    addr
}

/// None: RISC-V has no I/O port space, so ktest holds no `IoPort` cap.
pub fn io_port_cap() -> Option<u64>
{
    None
}

/// No-op: RISC-V has no I/O port space, so there is no `IoPort` cap to seed;
/// the UART and every device are memory-mapped.
pub fn init_io_ports(_info: &InitInfo) {}

/// Shut the machine down through SBI SRST ([`sbi_shutdown::shutdown`]); returns
/// only if there is no `SbiControl` cap.
pub fn shutdown(info: &InitInfo)
{
    sbi_shutdown::shutdown(info);
}

/// Run every RISC-V-specific Tier 1 test. x86-64's wrapped-stack probe has no
/// RISC-V counterpart: the RISC-V entry alignment, `sp & !0xF`, rounds down
/// without wrapping, so the raw stack check covers it. Nor has its top-of-user-
/// half probe: the top-page reservation guards `sysretq`, which RISC-V lacks.
pub fn run_unit(ctx: &TestContext)
{
    crate::run_test!("hw::ioport_bind", ioport_syscalls::bind(ctx));
    crate::run_test!(
        "hw::sbi_call_get_spec_version",
        sbi_call::get_spec_version(ctx)
    );
    crate::run_test!(
        "hw::sbi_call_probe_and_machine_ids",
        sbi_call::probe_and_machine_ids(ctx)
    );
    crate::run_test!(
        "hw::fp_refused_instruction_faults",
        fp_refusal::refused_instruction_faults(ctx)
    );
    crate::run_test!("fpu::vstart_saved_whole", vstart::saved_whole(ctx));
    crate::run_test!("fpu::vstart_not_inherited", vstart::not_inherited(ctx));
}

/// Run every RISC-V-specific Tier I case: the exact count of a user-mode instruction counter
/// under icount.
pub fn run_icount(ctx: &TestContext)
{
    crate::run_test!("icount::pmu_exact", pmu_exact::run(ctx));
}

/// Run every RISC-V-specific Tier 2 integration scenario.
pub fn run_integration(ctx: &TestContext)
{
    crate::run_integration_test!("integration::sbi_gating", sbi_gating::run(ctx));
    crate::run_integration_test!("integration::single_step", single_step::run(ctx));
}
