// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/arch/riscv64/mod.rs

//! riscv64 register-file layout, as `SYS_THREAD_READ_REGS` fills it, with the
//! registers a syscall reads, the exit reason of a store page fault, an illegal
//! instruction, and the process name of the machine's RTC driver.

/// Bytes of the register file.
pub const REGS_SIZE: usize = syscall_abi::REGS_RISCV64_SIZE;

/// Byte offset of the instruction pointer in the register file.
pub const IP_OFFSET: usize = syscall_abi::REGS_RISCV64_IP_OFFSET;

/// Byte offset of the register an `ecall` takes the syscall number in (`a7`,
/// `x17`).
pub const SYSCALL_NR_OFFSET: usize = syscall_abi::REGS_RISCV64_X1_OFFSET + 16 * 8;

/// Byte offset of the register an `ecall` takes the first argument in (`a0`,
/// `x10`).
pub const SYSCALL_ARG0_OFFSET: usize = syscall_abi::REGS_RISCV64_X1_OFFSET + 9 * 8;

/// Byte offset of the register an `ecall` returns its primary result in (`a0`).
pub const SYSCALL_RET_OFFSET: usize = SYSCALL_ARG0_OFFSET;

/// Byte offsets of the registers an `ecall` takes its first four arguments in
/// (`a0` to `a3`).
pub const SYSCALL_ARGS_OFFSETS: [usize; 4] = [
    SYSCALL_ARG0_OFFSET,
    SYSCALL_ARG0_OFFSET + 8,
    SYSCALL_ARG0_OFFSET + 2 * 8,
    SYSCALL_ARG0_OFFSET + 3 * 8,
];

/// The software breakpoint a debugger plants in a text: `c.ebreak`, which fits
/// where any instruction starts.
pub const BREAKPOINT: [u8; 2] = [0x02, 0x90];

/// How far before the instruction pointer of a thread blocked in a syscall its
/// `ecall` starts: the frame holds the `ecall`'s own address.
pub const SYSCALL_INSN_BEFORE_IP: u64 = 0;

/// The bytes of an `ecall` (`0x00000073`, little-endian).
pub const SYSCALL_INSN: &[u8] = &[0x73, 0x00, 0x00, 0x00];

/// The alignment an instruction may start at: 2 bytes, with the compressed
/// extension.
pub const SYSCALL_INSN_ALIGN: usize = 2;

/// The exit reason's offset from `EXIT_FAULT_BASE` for a store to an
/// unmapped page: the store/AMO page fault cause (15).
pub const STORE_PAGE_FAULT: u64 = 15;

/// The RTC driver's process name: its install path, which devmgr creates it
/// with as its `argv[0]`.
pub const RTC_DRIVER_NAME: &[u8] = b"/system/services/drivers/goldfish-rtc";

/// Whether the machine has a power button, which ends a sleep asked for without
/// a delay: QEMU's `virt` has none.
pub const HAS_POWER_BUTTON: bool = false;

/// Whether a sleep resets the IOMMU, so that its driver must set it up anew
/// after the wake: `OpenSBI`'s test device, which QEMU's `virt` sleeps by,
/// powers nothing down.
pub const SLEEP_RESETS_IOMMU: bool = false;

/// What the IOMMU driver logs when it sets the units up anew
/// (`services/drivers/iommu/riscv`). The units remap no interrupt.
pub const IOMMU_ANEW: &[&str] = &["IOMMUs translating"];

/// What it logs when it finds them as the instance before it left them.
pub const IOMMU_ADOPTED: &[&str] = &["IOMMUs adopted"];

/// Execute `unimp`, which raises an illegal-instruction exception; the thread never returns from it.
pub fn illegal_instruction() -> !
{
    loop
    {
        // SAFETY: `unimp` raises the exception and does nothing else: it has no
        // operands and touches no memory or stack. The trap is the intended
        // effect.
        unsafe {
            core::arch::asm!("unimp", options(nomem, nostack));
        }
    }
}
