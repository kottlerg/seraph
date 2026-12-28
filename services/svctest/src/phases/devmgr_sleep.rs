// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/devmgr_sleep.rs

//! The device phase of a system sleep, up to a driver that refuses it
//! (docs/power-management.md § Devices).
//!
//! No kept driver suspends its device yet, so a phase opened on
//! `devmgr.sleep` always ends in a refusal, and the abort that follows takes the
//! machine back. The phase asserts that devmgr gives the steps to the sleep
//! authority alone, takes none out of order, withdraws the serial and the input
//! driver before it asks a kept one, and after the abort serves each of them
//! again at a later ordinal of its class, as often as it is asked, while the block and RTC drivers'
//! capabilities from before still reach drivers that serve.
//!
//! The serial driver is withdrawn from the first steps to the abort's end, so
//! no line reaches the console meanwhile: logd holds them and writes them when
//! the driver is back. That holds for a failure in between too, since devmgr
//! ends the phase of an owner that sends no step for
//! `devmgr_labels::STEP_TIMEOUT_MS`.

use ipc::devmgr_labels::{ABORT_STEP, BIND_DRIVERS, SLEEP_STEP, WAKE_STEP};
use ipc::{IpcMessage, blk_labels, devmgr_errors, rtc_errors, rtc_labels};

use crate::bootstrap::Caps;
use crate::phases::devmgr::{await_class, query_class, registry_check};
use crate::runner::Phase;

const PHASE: &str = "devmgr_sleep_refused";

/// More steps than any machine's drivers take.
const MAX_STEPS: usize = 256;

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: sleep_refused_phase,
    }]
}

/// Send the step `label` on `send`, again while devmgr is `BUSY`: the reply's
/// status and whether another step follows.
fn step(send: u64, label: u64) -> (u64, bool)
{
    let msg = if label == SLEEP_STEP
    {
        IpcMessage::builder(label).word(0, 0).build()
    }
    else
    {
        IpcMessage::new(label)
    };
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::devmgr_busy::call(send, &msg, ipc_buf, None) }
        .unwrap_or_else(|e| panic!("{PHASE}: step {label} failed: {e}"));
    (reply.label, reply.words().first() == Some(&1))
}

/// Send the step `label` until its status is not `SUCCESS` or none follows:
/// how many succeeded, and the last status.
fn steps(send: u64, label: u64) -> (usize, u64)
{
    for taken in 0..MAX_STEPS
    {
        let (status, more) = step(send, label);
        if status != devmgr_errors::SUCCESS
        {
            return (taken, status);
        }
        if !more
        {
            return (taken.saturating_add(1), status);
        }
    }
    panic!("{PHASE}: step {label} has no end after {MAX_STEPS}");
}

/// The first live driver of `class`: its ordinal and a SEND on it.
fn live(class: u64, what: &str) -> (u64, u64)
{
    let waited = await_class(class, what)
        .unwrap_or_else(|l| panic!("{PHASE}: no {what} driver served (status {l:#x})"));
    let _ = syscall::cap_delete(waited);
    let mut ordinal = 0;
    loop
    {
        match query_class(class, ordinal, what)
        {
            Ok(cap) => return (ordinal, cap),
            Err(devmgr_errors::WITHDRAWN) => ordinal = ordinal.saturating_add(1),
            Err(status) => panic!("{PHASE}: {what} ordinal {ordinal} status {status:#x}"),
        }
    }
}

/// Assert that the driver `cap` reaches, `what`, answers `label` with
/// `success`.
fn assert_serves(cap: u64, label: u64, success: u64, what: &str)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(cap, &IpcMessage::new(label), ipc_buf) }
        .unwrap_or_else(|e| panic!("{PHASE}: the {what} driver was not kept: {e}"));
    assert_eq!(reply.label, success, "{PHASE}: the {what} driver's status");
}

/// Take the phase up to the driver that refuses it and back: every driver
/// withdrawn is served again.
fn refused_once(caps: &Caps)
{
    let send = caps.devmgr_sleep;
    let withdrawn =
        [(caps.serial_class, "serial"), (caps.input_class, "input")].map(|(class, what)| {
            let (ordinal, cap) = live(class, what);
            let _ = syscall::cap_delete(cap);
            (class, what, ordinal)
        });

    let (taken, status) = steps(send, SLEEP_STEP);
    let refused = step(send, SLEEP_STEP);
    let woken = step(send, WAKE_STEP);
    let (aborted, ended) = steps(send, ABORT_STEP);
    assert_eq!(
        status,
        devmgr_errors::DRIVER_REFUSED,
        "{PHASE}: the first kept driver refuses"
    );
    assert!(
        taken >= withdrawn.len(),
        "{PHASE}: {taken} drivers withdrawn before a kept one was asked"
    );
    for (what, answer) in [("sleep", refused), ("wake", woken)]
    {
        assert_eq!(
            answer,
            (devmgr_errors::OUT_OF_ORDER, false),
            "{PHASE}: a {what} step after a refused one"
        );
    }
    assert_eq!(
        (aborted, ended),
        (1, devmgr_errors::SUCCESS),
        "{PHASE}: the abort resumes the one driver asked"
    );

    for (class, what, ordinal) in withdrawn
    {
        // The query waits for the driver's start, which the abort's end set off.
        assert_eq!(
            query_class(class, ordinal, what),
            Err(devmgr_errors::WITHDRAWN),
            "{PHASE}: the {what} driver from before the phase"
        );
        let (again, cap) = live(class, what);
        let _ = syscall::cap_delete(cap);
        assert!(
            again > ordinal,
            "{PHASE}: the {what} driver is served at a new ordinal"
        );
    }
    std::os::seraph::log!("{PHASE}: withdrawn={taken}");
}

fn sleep_refused_phase(caps: &Caps)
{
    let send = caps.devmgr_sleep;
    let sleep = registry_check(send, "devmgr.sleep", PHASE);
    sleep.refuses_missing_right(BIND_DRIVERS);
    sleep.refuses_too_few_words(SLEEP_STEP);
    let registry = registry_check(caps.devmgr_registry, "devmgr.registry", PHASE);
    for label in [SLEEP_STEP, WAKE_STEP, ABORT_STEP]
    {
        sleep.refuses_extra_words(label);
        registry.refuses_missing_right(label);
    }
    for label in [WAKE_STEP, ABORT_STEP]
    {
        assert_eq!(
            step(send, label),
            (devmgr_errors::OUT_OF_ORDER, false),
            "{PHASE}: step {label} with no phase open"
        );
    }

    let (_, block) = live(caps.block_class, "block");
    let (_, rtc) = live(caps.rtc_class, "rtc");
    // One more than a restart budget admits in its window, so a start after the
    // phase that was charged would leave a driver withdrawn.
    for _ in 0..=restart_budget::RESTART_BURST
    {
        refused_once(caps);
    }
    assert_serves(
        block,
        blk_labels::BLK_GET_GEOMETRY,
        ipc::blk_errors::SUCCESS,
        "block",
    );
    assert_serves(
        rtc,
        rtc_labels::RTC_GET_EPOCH_TIME,
        rtc_errors::SUCCESS,
        "rtc",
    );
    for cap in [block, rtc]
    {
        let _ = syscall::cap_delete(cap);
    }
}
