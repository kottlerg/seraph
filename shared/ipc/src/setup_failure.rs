// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/setup_failure.rs

//! The end of a service or driver whose setup failed: a voluntary exit of its
//! whole process with [`EXIT_SETUP_FAILED`], never a wait.
//!
//! The rule, why a setup failure never waits, and what each supervisor does
//! with the exit are specified in `docs/supervision.md` § Setup Failure.

/// Voluntary exit code of a service or driver whose setup failed. Its place
/// in the flat voluntary exit-code space is in `docs/ipc-design.md`
/// § Receive-Failure Policy.
pub const EXIT_SETUP_FAILED: u32 = 0x0F11;

/// End the calling process with [`EXIT_SETUP_FAILED`]. Never returns.
///
/// The caller logs the failure first, at the level its line takes
/// (`services/logd/docs/ipc-interface.md` § Levels), since this function
/// cannot: this crate is a dependency of std and has no log channel of its
/// own. The lines a process has logged are sent by its log sender when it runs
/// one (`shared/log`), and this exit does not wait for them: such a
/// process ends through `std::process::exit(EXIT_SETUP_FAILED as i32)`, which
/// drains the sender within a bound first. The exit here is `SYS_ASPACE_EXIT`
/// ([`syscall::process_exit`]), which ends the whole process from whichever
/// thread calls it, so the death observers of its supervisor see the end and
/// procmgr reaps it; a thread exit would leave a process alive whose other
/// threads still run. The code is voluntary, so a supervisor restarts the
/// process only where its policy restarts a clean exit: devmgr does for an IOMMU
/// driver alone, in a restart or after a sleep and within its budget, and
/// svcmgr for a `restart = always` service alone, which then meets the same
/// failure until its restart budget is spent.
pub fn exit() -> !
{
    syscall::process_exit(EXIT_SETUP_FAILED)
}
