// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/system_sleep_abort.rs

//! A sleep asked of pwrmgr that the kernel refuses, and the way back from it
//! (docs/power-management.md § An event that arrives before the sleep).
//!
//! The wake comes before the sleep: the real-time clock's alarm passes while
//! acpid, which pwrmgr asks last before the kernel's call, is suspended. The
//! alarm's line then owes an acknowledgement, which its suspended driver does
//! not give, so the kernel refuses the call. The cause is the same on every
//! architecture and leaves nothing to chance: acpid is suspended before the
//! request, and released only once the alarm has passed. The phase requires
//! that:
//!
//! * pwrmgr answers `INTERRUPTED`, and the clock and the monotonic clock moved
//!   on together, so the machine did not sleep;
//! * acpid had prepared the sleep, so the refusal is the kernel's, and the RTC
//!   driver found its line signalled, which an interrupt alone does while no CPU
//!   has stopped;
//! * every driver devmgr withdrew is served again and left no crash report, the
//!   kept ones answer on the capabilities from before, and a thread that writes
//!   and reads files throughout loses no byte;
//! * the IOMMU driver is the one from before, and no unit was set up anew: the
//!   way back touches neither.
//!
//! Nothing is asserted from the request until the drivers devmgr withdrew serve
//! again: without the serial driver a failure's message reaches no console.

use std::time::{Duration, Instant};

use ipc::{blk_errors, blk_labels, pwrmgr_errors};

use super::crash::badge_named;
use super::devmgr_sleep::{
    FileLoad, assert_serves, await_back, drivers_running, live, served_before,
};
use super::process_kill::IOMMU_NAME;
use super::procmgr::logd_newest_seq;
use super::progress::Progress;
use super::system_sleep::{
    SLEPT_AT_LEAST, Units, assert_iommu, assert_served_again, assert_sleep_lines, suspend,
    time_of_day,
};
use crate::bootstrap::Caps;
use crate::runner::Phase;
use crate::suspend::Suspended;

const PHASE: &str = "system_sleep_abort";

/// How long after devmgr's `SUSPEND` to the RTC driver the alarm passes.
const DELAY_MS: u64 = 1_000;

/// How long acpid stays suspended once the alarm is set: past the up to 2 s by
/// which an alarm may be late, and far under pwrmgr's bound on acpid's answer
/// (30 s) and on the time to the kernel's call (45 s).
const HELD_FOR: Duration = Duration::from_secs(4);

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: abort_phase,
    }]
}

/// Ask pwrmgr for a sleep with acpid suspended until the alarm has passed:
/// pwrmgr's status, and why the alarm was not seen set, if it was not.
fn suspend_past_the_alarm(caps: &Caps, since: u64) -> (u64, Option<String>)
{
    let authority = caps.debug_authority;
    let acpid = badge_named(authority, b"acpid")
        .unwrap_or_else(|| panic!("{PHASE}: LIST_PROCESSES lists no acpid"));
    let threads = super::swap::attach(authority, acpid, "acpid");
    let held = Suspended::new(&threads, PHASE);
    let send = caps.pwrmgr_suspend;
    let asked = std::thread::spawn(move || suspend(send, DELAY_MS));
    let line = format!("wake alarm: set for {DELAY_MS} ms");
    let set = Progress::new(caps.logd_query).until(Duration::from_millis(50), |progress| {
        let mut set = false;
        progress.read(|entry| set |= entry.seq > since && entry.bytes == line.as_bytes());
        set.then_some(())
    });
    std::thread::sleep(HELD_FOR);
    drop(held);
    let status = asked
        .join()
        .unwrap_or_else(|_| panic!("{PHASE}: the SUSPEND's thread panicked"));
    super::swap::detach(authority, acpid, &threads, "acpid");
    (status, set.err())
}

fn abort_phase(caps: &Caps)
{
    assert_ne!(caps.debug_authority, 0, "{PHASE}: no debug authority");
    let (_, block) = live(caps.block_class, "block");
    let (_, rtc) = live(caps.rtc_class, "rtc");
    let load = FileLoad::start();
    let before = served_before(caps);
    let drivers = drivers_running(caps.debug_authority);
    let iommu = badge_named(caps.debug_authority, IOMMU_NAME.as_bytes());
    let since = logd_newest_seq(caps.logd_query);
    load.await_round();

    let (clock, day) = (Instant::now(), time_of_day(rtc));
    let (status, unset) = suspend_past_the_alarm(caps, since);
    await_back(&before);
    let (awake, passed) = (clock.elapsed(), time_of_day(rtc).saturating_sub(day));
    assert_ne!(
        status,
        pwrmgr_errors::NOT_SUPPORTED,
        "{PHASE}: this machine offers no sleep: launch it with --suspend"
    );
    assert_eq!(unset, None, "{PHASE}: the RTC driver set no alarm");
    assert_eq!(
        status,
        pwrmgr_errors::INTERRUPTED,
        "{PHASE}: a sleep whose alarm had passed"
    );
    let slept = passed.saturating_sub(awake);
    assert!(
        slept < SLEPT_AT_LEAST,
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
            "wake alarm: passed, line signalled",
            "sleep: over",
        ],
        PHASE,
    );
    assert_eq!(
        badge_named(caps.debug_authority, IOMMU_NAME.as_bytes()),
        iommu,
        "{PHASE}: the IOMMU driver after the sleep asked for, and before it"
    );
    assert_iommu(caps, since, Units::Kept, PHASE);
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
        "{PHASE}: refused after {} ms, rounds={rounds}",
        awake.as_millis()
    );
}
