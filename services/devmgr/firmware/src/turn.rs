// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/turn.rs

//! The control thread's turns at a job queue (`services/devmgr/docs/responsibilities.md`
//! § Registry Workers): each takes a bounded number of jobs, so a client that
//! keeps its queue filled cannot hold the control loop there, away from the
//! withdrawals, restarts, and passes the same thread runs.

use crate::waits::MAX_WAITS;

/// The acpid jobs of one turn: every job the queue can hold when the turn
/// begins, since each has a worker waiting for it ([`crate::waits`]).
pub const ACPI_JOBS: usize = MAX_WAITS;

/// The hotplug jobs of one turn: one, since an add job runs a bind pass and
/// its settle.
pub const HOTPLUG_JOBS: usize = 1;

/// One turn at a queue: the jobs it may still take.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Turn
{
    left: usize,
}

impl Turn
{
    /// A turn of at most `jobs` jobs.
    #[must_use]
    pub const fn new(jobs: usize) -> Self
    {
        Self { left: jobs }
    }

    /// The next job `take` gives, while the turn may take one.
    pub fn next<T>(&mut self, take: impl FnOnce() -> Option<T>) -> Option<T>
    {
        let left = self.left.checked_sub(1)?;
        let job = take()?;
        self.left = left;
        Some(job)
    }

    /// Whether the turn took every job it may, so more can be queued: the
    /// control loop then goes round without waiting.
    #[must_use]
    pub const fn spent(self) -> bool
    {
        self.left == 0
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn a_queue_that_never_empties_ends_the_turn_at_its_limit()
    {
        for limit in [HOTPLUG_JOBS, ACPI_JOBS]
        {
            let mut turn = Turn::new(limit);
            let mut served = 0usize;
            while turn.next(|| Some(())).is_some()
            {
                served += 1;
                assert!(served <= limit, "the turn goes on past its limit");
            }
            assert_eq!(served, limit);
            assert!(turn.spent());
        }
    }

    #[test]
    fn a_queue_that_empties_ends_the_turn_unspent()
    {
        let mut queue = vec![2, 1];
        let mut turn = Turn::new(3);
        assert_eq!(turn.next(|| queue.pop()), Some(1));
        assert_eq!(turn.next(|| queue.pop()), Some(2));
        assert_eq!(turn.next(|| queue.pop()), None);
        assert!(!turn.spent());
    }

    #[test]
    fn a_spent_turn_takes_no_job_off_the_queue()
    {
        let mut turn = Turn::new(1);
        assert_eq!(turn.next(|| Some(1)), Some(1));
        assert_eq!(
            turn.next(|| -> Option<i32> { panic!("the job would be lost") }),
            None
        );
    }
}
