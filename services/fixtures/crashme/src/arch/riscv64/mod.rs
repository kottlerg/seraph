// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fixtures/crashme/src/arch/riscv64/mod.rs

//! riscv64: the illegal instruction the `exception` mode executes, and the
//! architecture and register-file size of the block the `forge` mode writes.

/// The architecture a block names.
pub const ARCH: crash_report::Arch = crash_report::Arch::Riscv64;

/// Words of the register file a block carries.
pub const REGS_WORDS: usize = syscall_abi::REGS_RISCV64_SIZE / 8;

/// Execute `unimp`, which raises an illegal-instruction exception; the thread
/// never returns from it.
pub fn illegal_instruction() -> !
{
    loop
    {
        // SAFETY: `unimp` is the assembler's reserved illegal encoding; it
        // raises an illegal-instruction exception and does nothing else: no
        // operands, no memory or register access, so nothing is clobbered
        // (`nomem`, `nostack`; RISC-V has no flags register). The trap is the
        // intended effect.
        unsafe {
            core::arch::asm!("unimp", options(nomem, nostack));
        }
    }
}
