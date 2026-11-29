// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/riscv64/syscall.rs

//! RISC-V ecall (syscall) entry point (Phase 5).
//!
//! On RISC-V, userspace system calls are issued with the `ecall` instruction.
//! The trap reaches the `stvec` vector installed by `interrupts::init`
//! (`interrupts::trap_entry`), which calls `crate::syscall::dispatch` itself when
//! scause = 8 (U-mode ecall), as x86-64's `syscall_entry` does.
//!
//! There is no separate MSR-equivalent to configure: the mechanism is
//! inherent in the trap infrastructure.

/// Install the ecall handling mechanism.
///
/// No-op on RISC-V: ecall is automatically routed to `stvec` (installed by
/// `interrupts::init`). This function exists for symmetry with the x86-64
/// interface so `main.rs` can call `arch::current::syscall::init()` uniformly.
///
/// # Safety
/// No-op; always safe to call.
pub unsafe fn init() {}
