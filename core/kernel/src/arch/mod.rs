// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/mod.rs

//! Architecture dispatch module: selects the active architecture's module as
//! `current` (see `docs/coding-standards.md` § C. Architecture Invariants and
//! `core/kernel/docs/arch-interface.md`), defines [`ThreadKind`], the one
//! type both architectures' `context::new_state` share, and holds [`nospec`],
//! the arch-neutral speculation-safe bounds built on `current::speculation`.

#[cfg(target_arch = "x86_64")]
#[path = "x86_64/mod.rs"]
pub mod current;

#[cfg(target_arch = "riscv64")]
#[path = "riscv64/mod.rs"]
pub mod current;

pub mod nospec;

// The riscv64 register-map and encoding arithmetic is pure, so its proofs run
// on every host: `cargo kani` builds only the host's architecture module
// above (docs/testing.md § Bounded verification).
#[cfg(all(kani, not(target_arch = "riscv64")))]
#[path = "riscv64/encoding.rs"]
mod riscv64_encoding;

/// What a new thread first runs, selecting its first-dispatch interrupt state in
/// `context::new_state` (the first-dispatch trampoline rule of
/// core/kernel/docs/scheduling-internals.md § Cross-CPU TCB Ownership).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreadKind
{
    /// A user thread: its first dispatch runs the kernel-side trampoline to
    /// `return_to_user` with interrupts masked.
    User,
    /// An idle thread: its first dispatch runs kernel code that may wait for
    /// interrupts.
    Idle,
    /// The reaper: its first dispatch runs kernel code with interrupts masked,
    /// as a syscall runs.
    Kernel,
}
