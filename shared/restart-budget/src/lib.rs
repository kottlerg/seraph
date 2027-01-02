// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/restart-budget/src/lib.rs

//! The windowed restart budget of a supervisor: how many restarts one
//! supervised process may run before a death leaves it permanently down.
//! svcmgr keeps one per service
//! (services/svcmgr/docs/restart-protocol.md § Decision tree), devmgr one
//! per device record whose driver it restarts
//! (services/devmgr/docs/responsibilities.md § Driver Restart), and vfsd one
//! per mount below `/` whose fs driver it restarts
//! (services/vfsd/docs/namespace-composition.md § Driver restart) and one for
//! the block layer (docs/storage.md § Block Layer).
//!
//! A process may restart [`RESTART_BURST`] times within one
//! [`RESTART_WINDOW_NS`] window. The window opens at the first restart after
//! the previous window has passed, so a process that crashes rarely restarts
//! every time, however long the boot, while one that crash-loops is stopped
//! after a burst.
//!
//! The budget bounds deaths. A start that fails has a bound of its own, for a
//! supervisor that makes it again: [`start_retry_delay_ms`], which vfsd uses for the
//! block layer. svcmgr and devmgr keep theirs with the causes each retries
//! (`svcmgr_defs::launch_retry`, devmgr's `firmware::restart`).
//!
//! `no_std`, no allocation, no dependency.

#![cfg_attr(not(test), no_std)]

/// Restarts a process may run within one [`RESTART_WINDOW_NS`] window.
pub const RESTART_BURST: u32 = 3;

/// Length of a restart window, in nanoseconds of monotonic time: 60 s.
pub const RESTART_WINDOW_NS: u64 = 60_000_000_000;

/// Retries of one start that failed, before it is given up. With the delays of
/// [`start_retry_delay_ms`] they span 63 s, as svcmgr's and devmgr's do, past a
/// stall of the root filesystem of tens of seconds. A tuning value.
pub const START_RETRY_LIMIT: u32 = 6;

/// The delay before the first retry of a start, in milliseconds.
pub const START_RETRY_FIRST_MS: u64 = 1000;

/// The delay before retry `retry` of a start, counted from 1, in milliseconds:
/// [`START_RETRY_FIRST_MS`], doubled for each retry before it. `None` for 0 and past
/// [`START_RETRY_LIMIT`]: the start is given up.
#[must_use]
pub const fn start_retry_delay_ms(retry: u32) -> Option<u64>
{
    let Some(doublings) = retry.checked_sub(1)
    else
    {
        return None;
    };
    if retry > START_RETRY_LIMIT
    {
        return None;
    }
    START_RETRY_FIRST_MS.checked_shl(doublings)
}

/// One supervised process's restart budget.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RestartBudget
{
    /// Monotonic time the current window opened at; `None` before the first
    /// restart.
    window_start_ns: Option<u64>,
    /// Restarts charged to the current window.
    used: u32,
}

impl RestartBudget
{
    /// A budget with no restart charged.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            window_start_ns: None,
            used: 0,
        }
    }

    /// Charge one restart at monotonic time `now_ns`, opening a fresh window
    /// when none is open or the open one has passed. Returns `false`, and
    /// charges nothing, when the open window's [`RESTART_BURST`] restarts are
    /// spent.
    pub fn try_charge(&mut self, now_ns: u64) -> bool
    {
        let window_open = self
            .window_start_ns
            .is_some_and(|start| now_ns.saturating_sub(start) < RESTART_WINDOW_NS);
        if !window_open
        {
            self.window_start_ns = Some(now_ns);
            self.used = 0;
        }
        if self.used >= RESTART_BURST
        {
            return false;
        }
        // `used` is below `RESTART_BURST`, so it cannot saturate.
        self.used = self.used.saturating_add(1);
        true
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn a_crash_loop_is_stopped_after_one_burst_within_the_window()
    {
        let mut budget = RestartBudget::new();
        for i in 0..u64::from(RESTART_BURST)
        {
            assert!(budget.try_charge(i));
        }
        assert!(!budget.try_charge(u64::from(RESTART_BURST)));
        // A refused charge spends nothing: still refused inside the window.
        assert!(!budget.try_charge(RESTART_WINDOW_NS - 1));
    }

    #[test]
    fn a_failed_start_is_retried_over_about_a_minute_and_then_given_up()
    {
        let delays: [Option<u64>; 8] =
            core::array::from_fn(|retry| start_retry_delay_ms(u32::try_from(retry).unwrap()));
        assert_eq!(
            delays,
            [
                None,
                Some(1000),
                Some(2000),
                Some(4000),
                Some(8000),
                Some(16000),
                Some(32000),
                None
            ]
        );
    }

    #[test]
    fn the_budget_refills_once_the_window_has_passed()
    {
        let mut budget = RestartBudget::new();
        for _ in 0..RESTART_BURST
        {
            assert!(budget.try_charge(10));
        }
        assert!(!budget.try_charge(10 + RESTART_WINDOW_NS - 1));
        assert!(budget.try_charge(10 + RESTART_WINDOW_NS));
    }

    #[test]
    fn rare_crashes_restart_every_time_however_many_there_are()
    {
        // One crash per window, far past any lifetime count.
        let mut budget = RestartBudget::new();
        for i in 0..1000u64
        {
            assert!(budget.try_charge(i * RESTART_WINDOW_NS));
        }
    }
}
