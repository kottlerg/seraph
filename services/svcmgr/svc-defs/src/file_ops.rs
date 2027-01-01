// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/svc-defs/src/file_ops.rs

//! The bounds on svcmgr's own file operations: a walk, a directory's listing,
//! a state directory's look-up and creation.
//!
//! vfsd, which svcmgr trusts, serves the first component of a path, and the
//! filesystem driver of the partition the rest of it lies on serves the
//! others, which svcmgr does not trust (docs/supervision.md § Fatal Services).
//! Each operation's calls are given [`FILE_OP_BOUND_MS`] in all
//! (`std::os::seraph::with_call_deadline`), so a driver that never answers
//! holds svcmgr's main loop for a bounded time. One the bound ends fails with
//! `TimedOut`, and one whose call vfsd gave up on the root filesystem's driver
//! with `Other`, as a driver's failed read does. Either says that a file server
//! was slow or failed, not that the file is absent ([`WalkError::unread`]), so
//! svcmgr makes the operation again ([`retried`]); a create's walk is made
//! once, since the launch retry makes the whole create again on the same
//! errors ([`crate::launch_retry`]).
//!
//! A system sleep's device phase, during which no driver can read its disk
//! (docs/power-management.md § Devices), counts against neither the bound nor
//! the tries: an operation it held is made again once it is over
//! ([`through_phases`]).
//!
//! A configuration file is walked to and then read by procmgr, which svcmgr
//! trusts and which bounds the read itself (`file_deadline` in
//! `services/procmgr/process-table/src/client_waits.rs`: 31 s for the largest
//! file, `ipc::procmgr_labels::READ_VERIFIED_MAX`). procmgr's answer to a read
//! that failed or ran out of time is `Other` too, so the walk and the read are
//! made again together.

use std::io;
use std::time::Duration;

use held_disk::{Next, Waiter};

use crate::memory_wait::WalkError;

/// The most the calls of one file operation take in all: 20 s, twice the bound
/// on one answer of a filesystem driver (`ipc::fs_labels::FS_ANSWER_TIMEOUT_MS`).
/// vfsd passes a name its own tree does not hold on to the root filesystem's
/// driver within that bound, so a stall there reaches svcmgr as vfsd's own
/// error, and as much is left for the driver svcmgr then calls itself.
pub const FILE_OP_BOUND_MS: u64 = 2 * ipc::fs_labels::FS_ANSWER_TIMEOUT_MS as u64;

/// How often svcmgr makes an operation whose failure nothing later makes
/// good: 3 times, so an operation holds the main loop for 60 s at most, and
/// the walk to a configuration file with its read for about 155 s, a device
/// phase and the try it held not counted.
pub const FILE_OP_TRIES: u32 = 3;

/// The outcome of `op`, whose calls take [`FILE_OP_BOUND_MS`] in all at most,
/// made again when it was unread ([`WalkError::unread`]) and a device phase
/// was open in its time, an open one waited out first
/// (`held_disk::expired`).
///
/// # Errors
/// `op`'s last.
pub fn through_phases<T>(
    phases: &impl Waiter,
    mut op: impl FnMut() -> io::Result<T>,
) -> io::Result<T>
{
    let mut began = phases.now();
    loop
    {
        let outcome = op();
        if !matches!(&outcome, Err(e) if WalkError::of(e.kind()).unread())
        {
            return outcome;
        }
        let bound = Duration::from_millis(FILE_OP_BOUND_MS);
        match held_disk::expired(phases, began, bound)
        {
            Next::Again { began: later } => began = later,
            Next::GiveUp | Next::NoPlace => return outcome,
        }
    }
}

/// The outcome of `op`, made again while its error says that a file server was
/// slow or failed ([`WalkError::unread`]), at most [`FILE_OP_TRIES`] times in
/// all.
///
/// # Errors
/// The last try's.
pub fn retried<T>(mut op: impl FnMut() -> io::Result<T>) -> io::Result<T>
{
    for _ in 1..FILE_OP_TRIES
    {
        match op()
        {
            Err(e) if WalkError::of(e.kind()).unread() =>
            {}
            outcome => return outcome,
        }
    }
    op()
}

#[cfg(test)]
mod tests
{
    use std::cell::Cell;

    use super::*;

    /// A clock, moved by a pause and by the operations, and one phase.
    struct Clock
    {
        now: Cell<Duration>,
        phase: (Duration, Duration),
    }

    impl Waiter for Clock
    {
        fn now(&self) -> Duration
        {
            self.now.get()
        }

        fn phase(&self, _since: Duration) -> held_disk::Phase
        {
            let (from, to) = self.phase;
            match self.now.get()
            {
                now if now < from => held_disk::Phase::Unknown,
                now if now < to => held_disk::Phase::Open,
                _ => held_disk::Phase::Ended { at: to },
            }
        }

        fn may_stay(&self) -> bool
        {
            true
        }

        fn pause(&self)
        {
            self.now.set(self.now.get() + held_disk::POLL);
        }
    }

    // Defect caught: a walk to a restarted service's binary failed because a
    // sleep held the disk for longer than its bound; one made again after a
    // phase that was over before it began; or one repeated without end on a
    // driver that stays stuck after the phase.
    #[test]
    fn an_operation_a_phase_held_is_made_again_once_it_is_over()
    {
        let secs = Duration::from_secs;
        let run = |phase, answers: bool| {
            let clock = Clock {
                now: Cell::new(secs(100)),
                phase,
            };
            let mut tries = 0;
            let outcome = through_phases(&clock, || {
                tries += 1;
                let (from, to) = phase;
                if answers && !(from..to).contains(&clock.now.get())
                {
                    return Ok(());
                }
                clock
                    .now
                    .set(clock.now.get() + secs(FILE_OP_BOUND_MS / 1000));
                Err(io::Error::from(io::ErrorKind::TimedOut))
            });
            (tries, outcome.is_ok(), clock.now.get())
        };
        let held = run((secs(90), secs(180)), true);
        assert_eq!((held.0, held.1), (2, true));
        assert!(held.2 < secs(181));
        let stuck = run((secs(90), secs(180)), false);
        assert_eq!((stuck.0, stuck.1), (2, false));
        assert!(stuck.2 < secs(202));
        assert_eq!(run((secs(10), secs(90)), false), (1, false, secs(120)));
    }

    /// How often [`retried`] makes an operation whose tries give `outcomes` in
    /// turn, and what it returns.
    fn made(outcomes: &[Result<u8, io::ErrorKind>]) -> (usize, Result<u8, io::ErrorKind>)
    {
        let mut tries = 0;
        let outcome = retried(|| {
            let outcome = outcomes[tries];
            tries += 1;
            outcome.map_err(io::Error::from)
        });
        (tries, outcome.map_err(|e| e.kind()))
    }

    // Defect caught: a directory or a configuration file given up at the first
    // slow answer, whether svcmgr's bound ends it or vfsd's does, which nothing
    // reads again for the life of the boot; an answer retried; or a driver that
    // never answers asked without end.
    #[test]
    fn only_an_unread_operation_is_made_again_and_only_so_often()
    {
        // svcmgr's own bound, and what std makes of vfsd's `NsError::IoError`.
        const SLOW: Result<u8, io::ErrorKind> = Err(io::ErrorKind::TimedOut);
        const STALLED: Result<u8, io::ErrorKind> = Err(io::ErrorKind::Other);
        let absent = Err(io::ErrorKind::NotFound);
        assert_eq!(made(&[Ok(1)]), (1, Ok(1)));
        assert_eq!(made(&[absent, Ok(1)]), (1, absent));
        assert_eq!(made(&[STALLED, Ok(1)]), (2, Ok(1)));
        assert_eq!(made(&[STALLED, SLOW, Ok(1)]), (3, Ok(1)));
        assert_eq!(made(&[SLOW, STALLED, absent]), (3, absent));
        assert_eq!(made(&[SLOW, SLOW, SLOW, Ok(1)]), (3, SLOW));
        assert_eq!(made(&[STALLED, STALLED, STALLED, Ok(1)]), (3, STALLED));
    }
}
