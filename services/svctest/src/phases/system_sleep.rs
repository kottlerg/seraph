// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/system_sleep.rs

//! A sleep of the machine, asked of pwrmgr on `pwrmgr.suspend`
//! (docs/power-management.md). The launch must offer one (`cargo xtask run
//! --suspend`): on any other machine pwrmgr answers `NOT_SUPPORTED`, and the
//! phase fails, naming the flag.
//!
//! The machine sleeps until the real-time clock's alarm wakes it. The phase
//! requires that:
//!
//! * the clock moved on by more than the monotonic clock did, which stands
//!   while the machine sleeps, so the machine did sleep;
//! * a second `SUSPEND` sent once the device phase is open is answered `BUSY`;
//! * the RTC driver set its alarm before acpid held the events, and acpid
//!   handled them again only after that driver, a device of the phase, was back;
//! * pwrmgr took no wake for a press of the power button;
//! * every driver devmgr withdrew is served again and left no crash report, the
//!   kept ones answer on the capabilities from before, and a thread that writes
//!   and reads files throughout loses no byte.
//!
//! On a machine without a power button a `SUSPEND` without a delay, which
//! nothing would end, is refused `NO_WAKE_SOURCE` once the devices are down,
//! and they are brought back. One with a button would sleep until it is pressed,
//! which the `shutdown` case does.

use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ipc::devmgr_labels::DevicePhase;
use ipc::{IpcMessage, blk_errors, blk_labels, pwrmgr_errors, pwrmgr_labels};
use ipc::{rtc_errors, rtc_labels};

use super::devmgr_sleep::{
    Before, FileLoad, assert_none_crashed, assert_serves, drivers_running, kept, live,
    served_before,
};
use super::procmgr::{logd_history_with, logd_newest_seq};
use super::progress::Progress;
use super::vfsd_held_disk::device_phase;
use crate::arch;
use crate::bootstrap::Caps;
use crate::runner::Phase;

const PHASE: &str = "system_sleep";

/// How long after devmgr's `SUSPEND` to the RTC driver the alarm wakes the
/// machine: past the rest of the way into the sleep, on the slowest host.
const DELAY_MS: u64 = 20_000;

/// The least time the machine must have slept, by the RTC's whole seconds.
const SLEPT_AT_LEAST: Duration = Duration::from_secs(3);

/// The bound on one `SUSPEND`: past pwrmgr's own on every step of it.
const SUSPEND_MS: u32 = 600_000;

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: sleep_phase,
    }]
}

/// Ask pwrmgr on `send` for a sleep that ends after `delay_ms`, 0 for none:
/// its status.
fn suspend(send: u64, delay_ms: u64) -> u64
{
    let request = IpcMessage::builder(pwrmgr_labels::SUSPEND)
        .word(0, delay_ms)
        .build();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call_timeout(send, &request, ipc_buf, SUSPEND_MS) }
        .unwrap_or_else(|e| panic!("{PHASE}: SUSPEND failed: {e}"));
    reply.label
}

/// The time of day the RTC driver `rtc` reads.
fn time_of_day(rtc: u64) -> Duration
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let request = IpcMessage::new(rtc_labels::RTC_GET_EPOCH_TIME);
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(rtc, &request, ipc_buf) }
        .unwrap_or_else(|e| panic!("{PHASE}: the RTC driver was not kept: {e}"));
    assert_eq!(reply.label, rtc_errors::SUCCESS, "{PHASE}: the time of day");
    Duration::from_micros(reply.word(0))
}

/// A thread that sends a second `SUSPEND` once the first has opened the device
/// phase: the status pwrmgr answers it with.
fn second(caps: &Caps) -> JoinHandle<u64>
{
    let (phase, send) = (caps.devmgr_phase, caps.pwrmgr_suspend);
    std::thread::spawn(move || {
        Progress::start()
            .until(Duration::from_millis(1), |_| {
                matches!(device_phase(phase), Ok(DevicePhase::Open)).then_some(())
            })
            .unwrap_or_else(|why| panic!("{PHASE}: no device phase was opened: {why}"));
        suspend(send, DELAY_MS)
    })
}

/// Every driver of `before` is served again.
fn assert_served_again(caps: &Caps, since: u64, before: &[Before], drivers: &[u64])
{
    for driver in before
    {
        let _ = kept(driver);
    }
    assert_none_crashed(caps, since, drivers);
}

/// Assert, from logd's history after `since`, that acpid handled the events
/// again after the RTC driver was back, and that pwrmgr was handed no press.
fn assert_wake_lines(query: u64, since: u64)
{
    let starts = [
        &b"wake alarm: "[..],
        b"sleep: S",
        b"sleep: over",
        b"power button: ",
    ];
    // The history is read newest first.
    let mut lines: Vec<String> = logd_history_with(query, None, |entry| {
        (entry.seq > since && starts.iter().any(|start| entry.bytes.starts_with(start)))
            .then(|| String::from_utf8_lossy(entry.bytes).into_owned())
    })
    .into_iter()
    .flatten()
    .collect();
    lines.reverse();
    let expected = [
        "wake alarm: set for ",
        "sleep: S3 prepared, armed=",
        "wake alarm: ",
        "sleep: over",
    ];
    assert!(
        lines.len() == expected.len()
            && lines
                .iter()
                .zip(expected)
                .all(|(line, start)| line.starts_with(start)),
        "{PHASE}: the alarm set, the events held, the RTC driver back, the events handled again, \
         and no press: {lines:?}"
    );
}

/// On a machine without a power button, a `SUSPEND` without a delay is refused
/// and the devices are brought back.
fn refused_without_a_source(caps: &Caps)
{
    if arch::current::HAS_POWER_BUTTON
    {
        return;
    }
    let before = served_before(caps);
    let drivers = drivers_running(caps.debug_authority);
    let since = logd_newest_seq(caps.logd_query);
    assert_eq!(
        suspend(caps.pwrmgr_suspend, 0),
        pwrmgr_errors::NO_WAKE_SOURCE,
        "{PHASE}: a sleep that nothing would end"
    );
    assert_served_again(caps, since, &before, &drivers);
}

fn sleep_phase(caps: &Caps)
{
    let (_, block) = live(caps.block_class, "block");
    let (_, rtc) = live(caps.rtc_class, "rtc");
    let load = FileLoad::start();
    refused_without_a_source(caps);

    let before = served_before(caps);
    let drivers = drivers_running(caps.debug_authority);
    let since = logd_newest_seq(caps.logd_query);
    load.await_round();
    let other = second(caps);
    let (clock, day) = (Instant::now(), time_of_day(rtc));
    let status = suspend(caps.pwrmgr_suspend, DELAY_MS);
    let (awake, passed) = (clock.elapsed(), time_of_day(rtc).saturating_sub(day));
    let other = other
        .join()
        .unwrap_or_else(|_| panic!("{PHASE}: the second SUSPEND's thread panicked"));

    assert_ne!(
        status,
        pwrmgr_errors::NOT_SUPPORTED,
        "{PHASE}: this machine offers no sleep: launch it with --suspend"
    );
    assert_eq!(status, pwrmgr_errors::SUCCESS, "{PHASE}: the sleep");
    assert_eq!(
        other,
        pwrmgr_errors::BUSY,
        "{PHASE}: a second SUSPEND during the first"
    );
    let slept = passed.saturating_sub(awake);
    assert!(
        slept >= SLEPT_AT_LEAST,
        "{PHASE}: slept {slept:?}: {passed:?} passed, the monotonic clock ran {awake:?}"
    );
    load.await_round();
    assert_served_again(caps, since, &before, &drivers);
    assert_wake_lines(caps.logd_query, since);
    super::wall_clock::assert_read_again(PHASE, caps.logd_query, since, || time_of_day(rtc));
    let rounds = load.stop();
    assert_serves(
        block,
        blk_labels::BLK_GET_GEOMETRY,
        blk_errors::SUCCESS,
        "block",
    );
    for cap in [block, rtc]
    {
        let _ = syscall::cap_delete(cap);
    }
    std::os::seraph::log!(
        "{PHASE}: slept_ms={} awake_ms={} rounds={rounds}",
        slept.as_millis(),
        awake.as_millis()
    );
}
