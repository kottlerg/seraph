// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/src/arch/riscv64/mod.rs

//! RISC-V architecture-specific constants.

/// ELF machine type procmgr will accept when loading user binaries.
pub const EXPECTED_ELF_MACHINE: u16 = elf::EM_RISCV;

/// Architecture a signed image procmgr loads must be signed for
/// (docs/signing.md § Signed Attributes).
pub const SIGNED_ARCH: objsig::Arch = objsig::Arch::Riscv64;

/// Bytes of the general registers at the head of a thread's register image
/// (`SYS_THREAD_READ_REGS`), the extended state after them.
pub const REGS_SIZE: usize = syscall_abi::REGS_RISCV64_SIZE;
