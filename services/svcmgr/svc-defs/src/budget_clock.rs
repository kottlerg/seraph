// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/svc-defs/src/budget_clock.rs

//! The time the log sink's restart budget runs on: monotonic time less the time
//! its restart waited.
//!
//! The budget ends a log sink that keeps hanging because `RESTART_BURST` kills
//! fit in one `RESTART_WINDOW_NS` (`crate::sink_watch::SINK_START_CAP_MS`). A
//! restart whose create fails waits, in the memory wait, for up to
//! `crate::memory_wait::LOG_SINK_RETRY_LIMIT` retries, and on monotonic time
//! those would spread the kills past the window, which would reopen, and the
//! hung instance would be restarted for good. An instance that does not run
//! shows nothing of whether the next one hangs, so the wait is left out.
//!
//! Only the log sink's restarts are timed on it: every other service's clock
//! never stops and reads as monotonic time.

/// A clock that stands still while a restart waits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BudgetClock
{
    /// The time left out so far, in nanoseconds.
    waited_ns: u64,
    /// The monotonic time the clock stands still since, while a restart waits.
    since_ns: Option<u64>,
}

impl BudgetClock
{
    /// A clock no restart has stopped.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            waited_ns: 0,
            since_ns: None,
        }
    }

    /// An attempt at the restart, begun at monotonic time `began_ns`, started no
    /// instance: the clock stands still from then, or from the earlier attempt
    /// that stopped it.
    pub fn attempt_failed(&mut self, began_ns: u64)
    {
        self.since_ns.get_or_insert(began_ns);
    }

    /// An attempt at the restart, begun at monotonic time `began_ns`, started an
    /// instance: the clock goes on from then.
    pub fn attempt_started(&mut self, began_ns: u64)
    {
        if let Some(since) = self.since_ns.take()
        {
            self.waited_ns = self
                .waited_ns
                .saturating_add(began_ns.saturating_sub(since));
        }
    }

    /// The clock's time at monotonic time `now_ns`.
    #[must_use]
    pub fn at(&self, now_ns: u64) -> u64
    {
        self.since_ns
            .map_or(now_ns, |since| since.min(now_ns))
            .saturating_sub(self.waited_ns)
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a wait that counts, that counts twice when more than one
    // attempt fails, or that keeps the clock still once an instance started.
    #[test]
    fn only_the_time_of_failed_attempts_is_left_out()
    {
        let mut clock = BudgetClock::new();
        clock.attempt_started(5);
        assert_eq!(clock.at(10), 10);
        clock.attempt_failed(10);
        assert_eq!(clock.at(30), 10);
        clock.attempt_failed(40);
        assert_eq!(clock.at(50), 10);
        clock.attempt_started(60);
        assert_eq!(clock.at(60), 10);
        assert_eq!(clock.at(75), 25);
        clock.attempt_failed(80);
        clock.attempt_started(90);
        assert_eq!(clock.at(100), 40);
    }
}
