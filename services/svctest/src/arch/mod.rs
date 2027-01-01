// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/arch/mod.rs

//! Architecture dispatch module.
//!
//! This is the only file in svctest permitted to contain `#[cfg(target_arch)]`
//! guards. A phase reaches the register-file layout, the RTC driver's name,
//! whether there is a power button, an illegal instruction and the exit reason
//! of a store page fault through the `arch::current` re-export.

#[cfg(target_arch = "x86_64")]
#[path = "x86_64/mod.rs"]
pub mod current;

#[cfg(target_arch = "riscv64")]
#[path = "riscv64/mod.rs"]
pub mod current;
