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
//! * the RTC driver set its alarm and then came back, and acpid held the events
//!   and then handled them again, each side's lines judged alone, since logd's
//!   history does not keep the order of two senders' lines;
//! * pwrmgr took no wake for a press of the power button;
//! * the next IOMMU driver set its units up anew, the interrupt remapping table
//!   of a VT-d unit included, and no interrupt was refused for want of a
//!   remapping entry;
//! * pages of a process that were on the swap disk before the sleep are there
//!   after the wake, and each then reads back from it as it was written;
//! * every driver devmgr withdrew is served again and left no crash report, the
//!   kept ones answer on the capabilities from before, and a thread that writes
//!   and reads files throughout loses no byte.
//!
//! On a machine without a power button a `SUSPEND` without a delay, which
//! nothing would end, is refused `NO_WAKE_SOURCE` once the devices are down,
//! and they are brought back. One with a button would sleep until it is pressed,
//! which the `shutdown` case does.
//!
//! Once pwrmgr has answered, nothing is asserted before the drivers devmgr
//! withdrew serve again: without the serial driver a failure's message reaches
//! no console.

use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ipc::devmgr_labels::DevicePhase;
use ipc::{IpcMessage, blk_errors, blk_labels, pwrmgr_errors, pwrmgr_labels};
use ipc::{rtc_errors, rtc_labels};

use super::devmgr_sleep::{
    Before, FileLoad, assert_none_crashed, assert_serves, await_back, drivers_running, kept, live,
    served_before,
};
use super::process_kill::IOMMU_NAME;
use super::procmgr::{logd_history_with, logd_newest_seq};
use super::progress::Progress;
use super::session_servers::ServersUp;
use super::swap::{
    Baseline, Fill, Fixture, Hog, OomdHeld, main_pages, phase_baseline, pool, settle_resident,
    start_fixture,
};
use super::swap_client::{await_normal, disk_and_free};
use super::swapd::to_disk;
use super::vfsd_held_disk::device_phase;
use crate::arch;
use crate::bootstrap::Caps;
use crate::runner::Phase;

const PHASE: &str = "system_sleep";

/// How long after devmgr's `SUSPEND` to the RTC driver the alarm wakes the
/// machine: past the rest of the way into the sleep, on the slowest host.
const DELAY_MS: u64 = 20_000;

/// The least time the machine must have slept, by the RTC's whole seconds.
pub(super) const SLEPT_AT_LEAST: Duration = Duration::from_secs(3);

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
pub(super) fn suspend(send: u64, delay_ms: u64) -> u64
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
pub(super) fn time_of_day(rtc: u64) -> Duration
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
pub(super) fn assert_served_again(caps: &Caps, since: u64, before: &[Before], drivers: &[u64])
{
    for driver in before
    {
        let _ = kept(driver);
    }
    assert_none_crashed(caps, since, drivers);
}

/// What the RTC driver's lines on its alarm begin with.
const ALARM_LINE: &str = "wake alarm: ";

/// Assert that the lines of the RTC driver, of acpid's hold of the events and
/// of pwrmgr's presses in logd's history after `since` begin as `expected`, with
/// no other among them: the RTC driver's in that order, and the others' in
/// theirs. The RTC driver's log sender sends its lines, so they are waited for,
/// and they can reach logd after lines the others logged later. `phase` names
/// the phase.
pub(super) fn assert_sleep_lines(query: u64, since: u64, expected: [&str; 4], phase: &str)
{
    let starts = [ALARM_LINE, "sleep: S", "sleep: over", "power button: "];
    let mut lines: Vec<String> = Vec::new();
    let waited = Progress::new(query).until(Duration::from_millis(50), |_| {
        lines = logd_history_with(query, None, |entry| {
            let line = String::from_utf8_lossy(entry.bytes);
            (entry.seq > since && starts.iter().any(|start| line.starts_with(start)))
                .then(|| line.into_owned())
        })
        .into_iter()
        .flatten()
        .collect();
        (lines.len() >= expected.len()).then_some(())
    });
    // The history is read newest first. The sorts keep each side's order.
    lines.reverse();
    lines.sort_by_key(|line| line.starts_with(ALARM_LINE));
    let mut expected = expected;
    expected.sort_by_key(|start| start.starts_with(ALARM_LINE));
    assert!(
        lines.len() == expected.len()
            && lines
                .iter()
                .zip(expected)
                .all(|(line, start)| line.starts_with(start)),
        "{phase}: the events held and handled again, the alarm set and the RTC driver back, \
         and no press: {lines:?}, not {expected:?} ({waited:?})"
    );
}

/// What an attempt to sleep did to the IOMMU's units.
#[derive(Clone, Copy)]
pub(super) enum Units
{
    /// The machine slept: a new driver set them up.
    SetUpAnew,
    /// The sleep was refused: the running driver kept them.
    Kept,
}

/// Assert, from logd's history after `since`, that an IOMMU driver set its units
/// up as `units` says, and that no interrupt was refused for want of a remapping
/// entry. Nothing on a machine that runs no such driver. The driver's log sender
/// sends its lines, so they are waited for.
pub(super) fn assert_iommu(caps: &Caps, since: u64, units: Units, phase: &str)
{
    if super::crash::badge_named(caps.debug_authority, IOMMU_NAME.as_bytes()).is_none()
    {
        std::os::seraph::log!("{phase}: IOMMU case skipped: no IOMMU driver");
        return;
    }
    let told = arch::current::IOMMU_ANEW;
    let expected = match units
    {
        Units::SetUpAnew => told,
        Units::Kept => &[],
    };
    let mut lines: Vec<String> = Vec::new();
    let waited = Progress::new(caps.logd_query).until(Duration::from_millis(50), |_| {
        lines = logd_history_with(caps.logd_query, None, |entry| {
            let line = String::from_utf8_lossy(entry.bytes);
            let of_units = told.iter().any(|what| line.contains(what));
            let refused = line.contains("IOMMU fault: ") && line.contains("remapping handle");
            (entry.seq > since && (of_units || refused)).then(|| line.into_owned())
        })
        .into_iter()
        .flatten()
        .collect();
        (lines.len() >= expected.len()).then_some(())
    });
    lines.reverse();
    assert!(
        lines.len() == expected.len()
            && lines
                .iter()
                .zip(expected)
                .all(|(line, what)| line.contains(what)),
        "{phase}: the IOMMU driver logged {lines:?}, not {expected:?} ({waited:?})"
    );
}

/// A child of svctest with pages on the swap disk and no other process's there.
struct OnDisk
{
    fixture: Fixture,
    baseline: Baseline,
    /// The pages on disk and the slots free.
    held: (u64, u64),
}

impl OnDisk
{
    /// Start `memmgr_swap`'s fixture and have swapd write chunks of its main
    /// region to disk, oomd suspended while the level is at `CRITICAL`. The
    /// level is `NORMAL` again on return, at which swapd writes nothing.
    fn new(caps: &Caps) -> Self
    {
        let authority = caps.debug_authority;
        let mut hog = Hog::new(ServersUp::await_all(caps, PHASE));
        let _ = settle_resident(authority, PHASE, None);
        let baseline = phase_baseline(PHASE);
        let pages = main_pages(pool().reserve_pages());
        let (mut fixture, ready, process) = start_fixture(authority, pages, Fill::Page);
        let up = ServersUp::await_all(caps, PHASE);
        let oomd = OomdHeld::new(authority);
        let _ = to_disk(up, authority, &mut hog, &mut fixture, &ready, process, &[]);
        oomd.release();
        await_normal();
        let held = disk_and_free();
        assert!(held.0 > 0, "{PHASE}: no page on disk before the sleep");
        Self {
            fixture,
            baseline,
            held,
        }
    }

    /// Require the pages to be on disk still, and then to read back whole, which
    /// leaves none there: how many they were.
    fn read_back(mut self, authority: u64) -> u64
    {
        assert_eq!(
            disk_and_free(),
            self.held,
            "{PHASE}: the pages on disk and the slots free after the wake, and before the sleep"
        );
        self.fixture.send("verify");
        let verdict = self.fixture.line(None, "verify");
        assert_eq!(
            verdict.trim(),
            "ok",
            "{PHASE}: pages that were on disk through the sleep"
        );
        assert_eq!(
            disk_and_free().0,
            0,
            "{PHASE}: pages on disk once the fixture has read each of its own"
        );
        self.fixture.send("exit");
        let status = self.fixture.exit_status();
        assert!(status.success(), "{PHASE}: the fixture exited {status:?}");
        let _ = settle_resident(authority, PHASE, Some(&self.baseline));
        self.held.0
    }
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
    let status = suspend(caps.pwrmgr_suspend, 0);
    await_back(&before);
    assert_eq!(
        status,
        pwrmgr_errors::NO_WAKE_SOURCE,
        "{PHASE}: a sleep that nothing would end"
    );
    assert_served_again(caps, since, &before, &drivers);
}

fn sleep_phase(caps: &Caps)
{
    let (_, block) = live(caps.block_class, "block");
    let (_, rtc) = live(caps.rtc_class, "rtc");
    let on_disk = OnDisk::new(caps);
    let load = FileLoad::start();
    refused_without_a_source(caps);

    let before = served_before(caps);
    let drivers = drivers_running(caps.debug_authority);
    let since = logd_newest_seq(caps.logd_query);
    load.await_round();
    let other = second(caps);
    let (clock, day) = (Instant::now(), time_of_day(rtc));
    let status = suspend(caps.pwrmgr_suspend, DELAY_MS);
    await_back(&before);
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
    assert_sleep_lines(
        caps.logd_query,
        since,
        [
            "wake alarm: set for ",
            "sleep: S3 prepared, armed=",
            "wake alarm: ",
            "sleep: over",
        ],
        PHASE,
    );
    assert_iommu(caps, since, Units::SetUpAnew, PHASE);
    super::wall_clock::assert_read_again(PHASE, caps.logd_query, since, || time_of_day(rtc));
    let rounds = load.stop();
    let pages = on_disk.read_back(caps.debug_authority);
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
        "{PHASE}: slept_ms={} awake_ms={} rounds={rounds} on_disk={pages} pages",
        slept.as_millis(),
        awake.as_millis()
    );
}
