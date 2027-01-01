// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/wall_clock.rs

//! The wall clock after a sleep of the machine, which the `system_sleep` phase
//! makes. The monotonic clock stands while the machine sleeps, so a time worked
//! out from it with an offset from before the sleep is short by the time asleep
//! (docs/power-management.md § The Monotonic Clock). The check requires that:
//!
//! * `SystemTime::now()`, timed's time, lies between two reads of the RTC;
//! * logd retains a notice of the wall clock it read since the sleep.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use super::procmgr::logd_history_with;
use super::progress::Progress;

/// How far timed's time may lie outside the two reads around it: the RTC of
/// one architecture counts whole seconds, and timed's offset is from the middle
/// of a round trip of up to a second. Less than the machine slept.
const SLACK: Duration = Duration::from_secs(2);

/// How long the check waits between looks at logd's history.
const POLL_INTERVAL: Duration = Duration::from_millis(50);

/// Assert, for `phase`, that timed and logd have the time since the sleep that
/// ended after logd's entry `since`, where `rtc` reads the clock of the RTC
/// driver and `query` is a `logd.query` SEND.
pub fn assert_read_again(phase: &str, query: u64, since: u64, rtc: impl Fn() -> Duration)
{
    let before = rtc();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_else(|e| panic!("{phase}: the time of day: {e}"));
    let after = rtc();
    // logd reads the clock again once a sink has a line to show.
    std::os::seraph::log!("{phase}: wall clock {now:?}, the RTC {before:?} to {after:?}");
    assert!(
        before.saturating_sub(now) <= SLACK && now.saturating_sub(after) <= SLACK,
        "{phase}: timed gives {now:?} where the RTC went from {before:?} to {after:?}"
    );
    Progress::new(query)
        .until(POLL_INTERVAL, |_| {
            logd_history_with(query, None, |entry| {
                (entry.seq > since && entry.bytes.starts_with(b"wall clock 2")).then_some(())
            })
            .into_iter()
            .flatten()
            .next()
        })
        .unwrap_or_else(|why| panic!("{phase}: logd read no wall clock since the sleep: {why}"));
}
