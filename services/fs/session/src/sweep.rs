// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/session/src/sweep.rs

//! When a filesystem driver sweeps its sessions for those whose client is
//! gone.
//!
//! A session lives while its client holds a copy of its liveness cap
//! (services/fs/docs/fs-driver-protocol.md § Label 23). A driver ends the
//! sessions whose client holds none when memmgr signals the end of a donation,
//! and also on the schedule [`SweepSchedule`] keeps, counted in `FS_SESSION`
//! requests, so a client that drops its liveness cap without releasing its
//! node still has its session ended. The signal reaches each service loop of
//! the driver as a mark of the loop's own ([`SweepMark`]) and a wake
//! ([`mark_and_wake`]).

use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

/// Fewest sessions started between two scheduled sweeps. It bounds no
/// capacity: past it the interval follows the sessions a sweep leaves live
/// ([`SweepSchedule`]). Below that it sets what a small table holds dead
/// before a sweep, at most twice it: 128 sessions, each with three `CSpace`
/// slots and a Notification in the driver, about 45 KiB, and a first page charged
/// to its client's node, against one sweep's lock hold per 64 sessions.
pub const SWEEP_FLOOR: usize = 64;

/// When the next scheduled sweep falls due: once the sessions started since
/// the last sweep reach the larger of [`SWEEP_FLOOR`] and the live sessions
/// that sweep left. A sweep reads every live session once: at most the
/// sessions the last sweep left plus those started since, each count at most
/// the interval, so a sweep costs at most two reads per session started since
/// the last, and the table holds at most twice the interval, live and dead,
/// until the next sweep.
pub struct SweepSchedule
{
    /// Sessions started since the last sweep.
    since: usize,
    /// Sessions after which the next sweep is due.
    interval: usize,
}

impl Default for SweepSchedule
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl SweepSchedule
{
    /// A schedule with no session counted yet, whose first sweep falls due
    /// after [`SWEEP_FLOOR`] sessions.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            since: 0,
            interval: SWEEP_FLOOR,
        }
    }

    /// Count one session; `true` when a sweep is due before it is started.
    pub fn note_new(&mut self) -> bool
    {
        self.since = self.since.saturating_add(1);
        self.since >= self.interval
    }

    /// Record a sweep that left `live` sessions: the next falls due after
    /// the larger of [`SWEEP_FLOOR`] and `live` further sessions.
    pub fn swept(&mut self, live: usize)
    {
        self.since = 0;
        self.interval = live.max(SWEEP_FLOOR);
    }
}

/// The mark of one service loop that a donation ended and its sessions are to
/// be swept: the donation-end thread leaves it, and the loop takes it after a
/// turn's reply.
#[derive(Debug, Default)]
pub struct SweepMark
{
    pending: AtomicBool,
}

impl SweepMark
{
    /// No sweep pending.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            pending: AtomicBool::new(false),
        }
    }

    /// Take the mark: `true` when a donation has ended since the last take,
    /// and the loop's sessions are to be swept.
    #[must_use]
    pub fn take(&self) -> bool
    {
        self.pending.swap(false, Ordering::AcqRel)
    }

    /// Leave the mark: `true` when the loop had none, and is to be woken.
    fn leave(&self) -> bool
    {
        !self.pending.swap(true, Ordering::AcqRel)
    }
}

/// A service loop the end of a donation is told to: its mark, and the
/// capability it is woken with.
#[derive(Debug)]
pub struct SweepLoop
{
    /// The mark the loop takes.
    pub mark: &'static SweepMark,
    /// An unbadged SEND on the loop's service endpoint, this loop's own.
    pub wake: u64,
}

/// Mark a sweep pending on every one of `loops`, then call `wake` with the
/// wake capability of each that had none pending. The marks come first, so a
/// loop that is slow to answer its wake delays no other's mark. A loop whose
/// wake fails receives no more: it is taken out of `loops`, its capability
/// handed to `gone`, and the others are woken all the same.
pub fn mark_and_wake(
    loops: &mut Vec<SweepLoop>,
    mut wake: impl FnMut(u64) -> bool,
    mut gone: impl FnMut(u64),
)
{
    // The loops to wake are moved to the front, in no order that matters.
    let mut due = 0usize;
    for at in 0..loops.len()
    {
        if loops.get(at).is_some_and(|held| held.mark.leave())
        {
            loops.swap(due, at);
            due = due.saturating_add(1);
        }
    }
    let mut at = 0usize;
    loops.retain(|held| {
        let woken = at >= due || wake(held.wake);
        at = at.saturating_add(1);
        if !woken
        {
            gone(held.wake);
        }
        woken
    });
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// Two loops of a driver, woken with the capabilities 1 and 2.
    fn two_loops() -> (Vec<SweepLoop>, [&'static SweepMark; 2])
    {
        let marks: [&'static SweepMark; 2] = [
            Box::leak(Box::new(SweepMark::new())),
            Box::leak(Box::new(SweepMark::new())),
        ];
        let loops = marks
            .iter()
            .zip(1u64..)
            .map(|(&mark, wake)| SweepLoop { mark, wake })
            .collect();
        (loops, marks)
    }

    // Defect caught: one mark for the whole process, which the first loop to
    // take it takes from the others, so a dead client's sessions on their
    // endpoints wait for the count of `FS_SESSION`.
    #[test]
    fn the_end_of_a_donation_marks_and_wakes_every_loop()
    {
        let (mut loops, [first, second]) = two_loops();
        let mut woken = Vec::new();
        mark_and_wake(
            &mut loops,
            |wake| {
                // Every mark is left before the first wake.
                assert!(woken.is_empty() || second.pending.load(Ordering::Acquire));
                woken.push(wake);
                true
            },
            |_| panic!("no wake failed"),
        );
        woken.sort_unstable();
        assert_eq!(woken, [1, 2]);
        assert!(first.take());
        assert!(!first.take());
        assert!(second.take());
    }

    // Defect caught: a wake for each signal although the loop has not taken
    // the last one's mark, or none once it has.
    #[test]
    fn a_loop_is_woken_once_until_it_takes_its_mark()
    {
        let (mut loops, [first, _second]) = two_loops();
        mark_and_wake(&mut loops, |_| true, |_| ());
        assert!(first.take());
        let mut woken = Vec::new();
        mark_and_wake(
            &mut loops,
            |wake| {
                woken.push(wake);
                true
            },
            |_| (),
        );
        assert_eq!(woken, [1]);
        assert_eq!(loops.len(), 2);
    }

    // Defect caught: a loop that receives no more ending the wakes of the
    // others, or its capability kept.
    #[test]
    fn a_loop_whose_wake_fails_is_dropped_alone()
    {
        let (mut loops, [first, second]) = two_loops();
        let mut gone = Vec::new();
        mark_and_wake(&mut loops, |wake| wake != 1, |wake| gone.push(wake));
        assert_eq!(gone, [1]);
        assert!(first.take() && second.take());
        let mut woken = Vec::new();
        mark_and_wake(
            &mut loops,
            |wake| {
                woken.push(wake);
                true
            },
            |_| (),
        );
        assert_eq!(woken, [2]);
    }

    /// Sessions counted until `schedule` reports a sweep due, at most
    /// `bound`.
    fn sessions_until_due(schedule: &mut SweepSchedule, bound: usize) -> Option<usize>
    {
        (1..=bound).find(|_| schedule.note_new())
    }

    #[test]
    fn a_sweep_falls_due_after_the_floor_while_few_sessions_live()
    {
        let mut schedule = SweepSchedule::new();
        assert_eq!(sessions_until_due(&mut schedule, 1000), Some(SWEEP_FLOOR));
        schedule.swept(3);
        assert_eq!(sessions_until_due(&mut schedule, 1000), Some(SWEEP_FLOOR));
    }

    #[test]
    fn a_sweep_that_leaves_many_live_sessions_waits_for_as_many_more()
    {
        let mut schedule = SweepSchedule::new();
        schedule.swept(SWEEP_FLOOR * 5);
        assert_eq!(
            sessions_until_due(&mut schedule, SWEEP_FLOOR * 10),
            Some(SWEEP_FLOOR * 5)
        );
    }
}
