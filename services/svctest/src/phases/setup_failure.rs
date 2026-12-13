// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/setup_failure.rs

//! Shared setup-failure exit (`ipc::setup_failure`) surface: a spawned
//! thread's call of `ipc::setup_failure::exit` ends the whole process with
//! `EXIT_SETUP_FAILED` at once (docs/supervision.md § Setup Failure).

use std::time::Duration;

use crate::bootstrap::Caps;
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: "setup_failure",
        run: setup_failure_phase,
    }]
}

/// Code the `setup-failure-thread` child's main thread exits with once
/// [`MAIN_BOUND`] passes: the parent sees it only when the helper ended
/// the calling thread alone, or waited instead of ending anything.
const MAIN_CODE: i32 = 46;

/// How long the `setup-failure-thread` child's main thread sleeps before it
/// exits: far past procmgr's teardown of a process one of whose threads
/// exited it.
const MAIN_BOUND: Duration = Duration::from_secs(10);

/// Child-mode dispatch for argv tokens this module owns. The matching arm
/// diverges via `std::process::exit`; on a miss control returns.
pub fn reentry_main(role: &str)
{
    if role != "setup-failure-thread"
    {
        return;
    }
    let _worker = std::thread::spawn(|| ipc::setup_failure::exit());
    std::thread::sleep(MAIN_BOUND);
    std::process::exit(MAIN_CODE);
}

/// Spawn the `setup-failure-thread` child, whose spawned thread calls
/// `ipc::setup_failure::exit` while its main thread sleeps [`MAIN_BOUND`]:
/// the parent's `ExitStatus` carries `EXIT_SETUP_FAILED`, not the main
/// thread's [`MAIN_CODE`].
#[expect(
    clippy::cast_sign_loss,
    reason = "ExitStatus::code() returns i32; exit_reason is always non-negative (voluntary codes \
              < 0x1000). Casting to u64 is safe"
)]
fn setup_failure_phase(_: &Caps)
{
    let status = std::process::Command::new("/system/tests/svctest")
        .arg("setup-failure-thread")
        .status()
        .expect("spawn /system/tests/svctest setup-failure-thread failed");
    std::os::seraph::log!("setup-failure-thread exited: {status}");
    let raw = status
        .code()
        .expect("setup-failure-thread ExitStatus must carry a code") as u64;
    assert_eq!(
        raw,
        u64::from(ipc::setup_failure::EXIT_SETUP_FAILED),
        "a spawned thread's setup-failure exit did not end the process with EXIT_SETUP_FAILED \
         ({:#x}): got {raw:#x}",
        ipc::setup_failure::EXIT_SETUP_FAILED
    );
}
