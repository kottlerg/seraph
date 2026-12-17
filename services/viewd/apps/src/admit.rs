// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/apps/src/admit.rs

//! The wait of the view service's requests to procmgr on procmgr's
//! admission (services/viewd/docs/apps.md § Trees,
//! services/viewd/docs/launch.md).
//!
//! The view service makes two requests procmgr bounds as waiting on a
//! server its sender chose, both a `READ_APP_FILE`: the seal's verification
//! at an app tree's first reach, and a launch's manifest read. procmgr
//! refuses either `procmgr_errors::BUSY` while the view service's process
//! tree holds no free place (services/procmgr/docs/ipc-interface.md
//! § Requests that wait on a sender's server). [`wait_admitted`] sends it
//! again after `ipc::procmgr_busy`'s pause, through that module's loop, for
//! [`PROCMGR_BUSY_WAIT_MS`] at most.

use core::time::Duration;

use ipc::{IpcMessage, procmgr_busy, procmgr_errors};
use syscall_abi::SyscallError;

/// How long the view service goes on asking procmgr while it refuses a
/// request `BUSY` (docs/limits.md): 5 s from the first attempt. procmgr's own
/// call on the view service's tree, which makes the seal's verification at
/// the tree's first reach when it reads an app from the tree, is bounded at
/// `FILE_CAP_CALL_TIMEOUT_MS` (10 s), so the view service answers that call
/// within its bound, the verification's read and the tree's store reads
/// given the other half of it.
pub const PROCMGR_BUSY_WAIT_MS: u64 = 5_000;

/// Why a request to procmgr has no answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unadmitted
{
    /// procmgr still refused it `BUSY` when [`PROCMGR_BUSY_WAIT_MS`], or
    /// the caller's own deadline when it came first, had passed.
    Busy,
    /// The call failed with this error, or a refusal carried back another
    /// count of capabilities than the request sent (`InvalidState`, those
    /// capabilities released).
    Failed(i64),
}

/// Send `msg` to procmgr until it answers otherwise than `BUSY`, and return
/// that answer, or why there is none once [`PROCMGR_BUSY_WAIT_MS`] has
/// passed since the first attempt, or the caller's deadline, when it has one
/// and it passes first.
///
/// `attempt` sends `msg` once and waits for the reply under the time left
/// to the caller's deadline it is given, read once for that attempt, never
/// under [`PROCMGR_BUSY_WAIT_MS`]: procmgr refuses a request past its bound
/// at once, and bounds one it admits itself.
/// `pause` waits the milliseconds it is given, `release` deletes the
/// capabilities it is given, `elapsed` reads the time since the first
/// attempt, and `deadline` the time left to the caller's deadline, `None`
/// for a caller with none. The loop is `ipc::procmgr_busy::retry`'s: each
/// refusal carries back the request's capabilities, which the next attempt
/// sends, after a pause that never runs past the bound or the deadline, and
/// once the time is gone after a refusal no attempt is sent again. Once
/// the function returns, `msg`'s capabilities are those the last attempt
/// sent, or those the last refusal carried back, for the caller to delete.
///
/// # Errors
/// [`Unadmitted::Busy`] when the last answer was `BUSY` and the bound or
/// the deadline has passed; [`Unadmitted::Failed`] when an attempt failed
/// or a refusal carried back other capabilities than the request sent.
pub fn wait_admitted(
    msg: &mut IpcMessage,
    mut attempt: impl FnMut(&IpcMessage, Option<Duration>) -> Result<IpcMessage, i64>,
    pause: impl FnMut(u64),
    release: impl FnMut(&[u64]),
    mut elapsed: impl FnMut() -> Duration,
    deadline: impl Fn() -> Option<Duration>,
) -> Result<IpcMessage, Unadmitted>
{
    let bound = Duration::from_millis(PROCMGR_BUSY_WAIT_MS);
    let mut refused = false;
    let answer = procmgr_busy::retry(
        msg,
        |msg, left| {
            // The one reading of the caller's deadline both judges whether
            // time is left and bounds the attempt, so an attempt is never
            // found out of time after it was judged in time. Once the time is
            // gone after a refusal, the refusal stands: no attempt is sent,
            // since one bounded by the caller's deadline would fail unsent
            // and hide it.
            let until = deadline();
            if refused && (left == Some(Duration::ZERO) || until == Some(Duration::ZERO))
            {
                return Err(SyscallError::WouldBlock as i64);
            }
            let reply = attempt(msg, until);
            refused = reply
                .as_ref()
                .is_ok_and(|reply| reply.label == procmgr_errors::BUSY);
            reply
        },
        pause,
        release,
        || {
            let left = bound.saturating_sub(elapsed());
            Some(deadline().map_or(left, |deadline| deadline.min(left)))
        },
    );
    match answer
    {
        Ok(reply) => Ok(reply),
        Err(code) if refused && code == SyscallError::WouldBlock as i64 => Err(Unadmitted::Busy),
        Err(code) => Err(Unadmitted::Failed(code)),
    }
}

#[cfg(test)]
mod tests
{
    use core::cell::Cell;

    use super::*;

    /// What [`drive`] saw: the outcome's label or why there is none, the
    /// attempts made, the caps each sent, and the clock when it ended.
    struct Drove
    {
        outcome: Result<u64, Unadmitted>,
        attempts: u64,
        sent: Vec<u64>,
        ended_ms: u64,
    }

    /// A `BUSY` refusal carrying back the cap `cap`.
    fn busy(cap: u64) -> IpcMessage
    {
        IpcMessage::builder(procmgr_errors::BUSY).cap(cap).build()
    }

    /// An answer of the label `label`.
    fn answer(label: u64) -> IpcMessage
    {
        IpcMessage::new(label)
    }

    /// Drive [`wait_admitted`] over a request carrying cap 1 from a caller with
    /// no deadline, the attempts answered by `reply` (given the attempt's
    /// number), on a clock that each pause advances by its length and each
    /// attempt by `attempt_ms`.
    fn drive(reply: impl Fn(u64) -> Result<IpcMessage, i64>, attempt_ms: u64) -> Drove
    {
        drive_until(reply, attempt_ms, None)
    }

    /// [`drive`], from a caller whose deadline is `deadline_ms` after the
    /// first attempt, when it has one.
    fn drive_until(
        reply: impl Fn(u64) -> Result<IpcMessage, i64>,
        attempt_ms: u64,
        deadline_ms: Option<u64>,
    ) -> Drove
    {
        let mut msg = IpcMessage::builder(7).cap(1).build();
        let clock = Cell::new(0u64);
        let mut attempts = 0;
        let mut sent = Vec::new();
        let outcome = wait_admitted(
            &mut msg,
            |msg, until| {
                // An attempt honours the time left it is given, as `attempt`
                // must: with none, it fails unsent.
                if until == Some(Duration::ZERO)
                {
                    return Err(SyscallError::WouldBlock as i64);
                }
                sent.extend_from_slice(msg.caps());
                clock.set(clock.get() + attempt_ms);
                attempts += 1;
                reply(attempts)
            },
            |ms| clock.set(clock.get() + ms),
            |_| (),
            || Duration::from_millis(clock.get()),
            || deadline_ms.map(|end| Duration::from_millis(end.saturating_sub(clock.get()))),
        );
        Drove {
            outcome: outcome.map(|reply| reply.label),
            attempts,
            sent,
            ended_ms: clock.get(),
        }
    }

    // The defect caught: a verification that takes procmgr's BUSY for a
    // refusal of the seal, or a launch that takes it for a refusal of the
    // manifest, so a tree's first reach fails while two other
    // process trees hold procmgr's places for the senders other than the
    // fatal services, procmgr's own read of the tree among them.
    #[test]
    fn a_busy_refusal_is_sent_again_with_the_cap_it_carried_back()
    {
        let d = drive(
            |n| {
                if n < 4
                {
                    Ok(busy(10 + n))
                }
                else
                {
                    Ok(answer(procmgr_errors::NOT_IN_SEAL))
                }
            },
            0,
        );
        assert_eq!(d.outcome, Ok(procmgr_errors::NOT_IN_SEAL));
        assert_eq!(d.attempts, 4);
        assert_eq!(d.sent, [1, 11, 12, 13]);
        // procmgr_busy's pauses: 1, 2 and 4 ms.
        assert_eq!(d.ended_ms, 7);
    }

    // The defect caught: a refusal of the seal, an answer, or a failed call
    // taken for a refusal to wait out, so a seal procmgr will never verify
    // holds the apps thread for the whole bound.
    #[test]
    fn every_other_answer_and_a_failed_call_end_at_the_first_attempt()
    {
        for label in [
            procmgr_errors::SUCCESS,
            procmgr_errors::NOT_IN_SEAL,
            procmgr_errors::UNAUTHORIZED,
            procmgr_errors::INVALID_ARGUMENT,
            procmgr_errors::IO_ERROR,
        ]
        {
            let d = drive(|_| Ok(answer(label)), 0);
            assert_eq!(d.outcome, Ok(label), "label {label:#x}");
            assert_eq!((d.attempts, d.ended_ms), (1, 0), "label {label:#x}");
        }
        let d = drive(|_| Err(-3), 0);
        assert_eq!(d.outcome, Err(Unadmitted::Failed(-3)));
        assert_eq!(d.attempts, 1);
        let d = drive(|n| if n == 1 { Ok(busy(5)) } else { Err(-3) }, 0);
        assert_eq!(d.outcome, Err(Unadmitted::Failed(-3)));
        assert_eq!(d.attempts, 2);
    }

    // The defect caught: a wait with no bound, or one that ends before its
    // bound, so the case that cannot succeed (both places held by requests
    // that wait on this view service) holds the apps thread for good, or a
    // reach that a short request holds off fails early; and an expiry
    // reported as some other failure than BUSY.
    #[test]
    fn busy_past_the_bound_ends_at_the_bound_as_busy()
    {
        for attempt_ms in [0, 3]
        {
            let d = drive(|n| Ok(busy(n)), attempt_ms);
            assert_eq!(d.outcome, Err(Unadmitted::Busy), "attempt_ms {attempt_ms}");
            assert!(
                d.ended_ms >= PROCMGR_BUSY_WAIT_MS,
                "ended at {} ms, before the bound",
                d.ended_ms
            );
            assert!(
                d.ended_ms <= PROCMGR_BUSY_WAIT_MS + attempt_ms,
                "ended at {} ms, past the bound and one attempt",
                d.ended_ms
            );
            // The last pauses are procmgr_busy's longest, so the wait asks
            // about once a pause until the bound.
            let pauses = PROCMGR_BUSY_WAIT_MS / (ipc::procmgr_busy::PAUSE_MAX_MS + attempt_ms);
            assert!(d.attempts >= pauses, "{} attempts", d.attempts);
        }
    }

    // The defect caught: a launch whose manifest read waits on BUSY past the
    // thread's call deadline (ADOPT_DEADLINE_MS for a leader's adoption), or
    // ends at it as some other failure than BUSY; and a deadline later than
    // the bound that lets the wait run past the bound.
    #[test]
    fn busy_past_the_callers_deadline_ends_at_the_earlier_of_it_and_the_bound_as_busy()
    {
        let d = drive_until(|n| Ok(busy(n)), 0, Some(700));
        assert_eq!(d.outcome, Err(Unadmitted::Busy));
        assert_eq!(d.ended_ms, 700);
        let d = drive_until(|n| Ok(busy(n)), 0, Some(PROCMGR_BUSY_WAIT_MS * 10));
        assert_eq!(d.outcome, Err(Unadmitted::Busy));
        assert_eq!(d.ended_ms, PROCMGR_BUSY_WAIT_MS);
        // An answer within the deadline is the answer.
        let d = drive_until(
            |n| {
                if n < 3
                {
                    Ok(busy(n))
                }
                else
                {
                    Ok(answer(procmgr_errors::SUCCESS))
                }
            },
            0,
            Some(700),
        );
        assert_eq!(d.outcome, Ok(procmgr_errors::SUCCESS));
    }

    // The defect caught: an attempt that reads the caller's deadline again
    // after the loop judged time left, so a deadline passing between the two
    // reads fails it unsent and ends the wait as a failed call, not BUSY.
    #[test]
    fn each_attempt_is_bounded_by_the_reading_that_judged_it()
    {
        let mut msg = IpcMessage::builder(7).cap(1).build();
        // Each read of the deadline finds 1 ms less left, from 6 ms.
        let left = Cell::new(7u64);
        let last = Cell::new(None);
        let mut given = Vec::new();
        let outcome = wait_admitted(
            &mut msg,
            |_, until| {
                given.push((until, last.get()));
                if until == Some(Duration::ZERO)
                {
                    return Err(SyscallError::WouldBlock as i64);
                }
                Ok(busy(1))
            },
            |_| (),
            |_| (),
            || Duration::ZERO,
            || {
                left.set(left.get().saturating_sub(1));
                let reading = Some(Duration::from_millis(left.get()));
                last.set(reading);
                reading
            },
        );
        assert_eq!(outcome.map(|reply| reply.label), Err(Unadmitted::Busy));
        // Two attempts, at 5 ms and 2 ms left, before no time is left.
        assert_eq!(given.len(), 2);
        for (until, read) in given
        {
            assert_eq!(
                until, read,
                "an attempt was given another reading than the last"
            );
            assert_ne!(
                until,
                Some(Duration::ZERO),
                "an attempt was sent with no time left"
            );
        }
    }

    // The defect caught: a refusal that carried back another count of caps
    // sent again with what it did carry, rather than failing the call.
    #[test]
    fn a_refusal_with_another_count_of_caps_fails_the_call()
    {
        let d = drive(
            |_| {
                Ok(IpcMessage::builder(procmgr_errors::BUSY)
                    .cap(2)
                    .cap(3)
                    .build())
            },
            0,
        );
        assert_eq!(
            d.outcome,
            Err(Unadmitted::Failed(SyscallError::InvalidState as i64))
        );
        assert_eq!(d.attempts, 1);
    }
}
