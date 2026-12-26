// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/procmgr_busy.rs

//! A request to procmgr that its bound on the requests waiting on servers
//! their senders chose can refuse: `procmgr_labels::CREATE_FROM_FILE`,
//! `procmgr_labels::READ_VERIFIED`, `procmgr_labels::CREATE_UNSEALED`,
//! `procmgr_labels::READ_APP_FILE`,
//! `procmgr_labels::CREATE_FROM_APP`, `procmgr_labels::SNAPSHOT`,
//! `procmgr_labels::CHECKPOINT`, `procmgr_labels::OPEN_INDEX`,
//! `procmgr_labels::READ_MEMBER` and `procmgr_labels::TRUST_EXTEND`
//! (services/procmgr/docs/ipc-interface.md § Requests that wait on a
//! sender's server).
//!
//! procmgr serves one such request per sender at a time, one per process tree
//! of the senders other than the fatal services, and a few in all, so that one
//! of its request workers never waits on a server a sender chose. A request
//! past the bound is refused `procmgr_errors::BUSY` before procmgr acts on it,
//! and the refusal carries back every capability the request delivered, in
//! the order the request carried them. [`call`] sends the request again with
//! those capabilities after a pause, until procmgr answers otherwise or the
//! caller's deadline passes. A tree refused for want of a free place is
//! queued, and freed places go to the queued trees oldest first, while their
//! senders go on asking: [`PAUSE_MAX_MS`] keeps a caller that asks again well
//! within the time after which procmgr drops a tree that stopped asking. One
//! place is kept for the fatal services, so no other sender holds a fatal
//! service off.
//!
//! sessiond refuses an interface's request that finds no place among those it
//! serves at once with the same label and the same shape of reply
//! (`sessiond_labels::BUSY`), so an interface sends it again through [`call`]
//! too.

// Under `rustc-dep-of-std` the crate root is `no_core`, and a submodule needs
// its own prelude import (see `recv_guard.rs`).
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use core::time::Duration;

use syscall_abi::SyscallError;

use crate::{CallTimeout, IpcMessage, call_timeout, ipc_call_within, procmgr_errors};

/// The pause before a request refused `BUSY` is sent the first time again.
/// The request it waits on makes a call on a sender's server, which a
/// file server answers in well under a millisecond, so most refusals end
/// within the first pause.
pub const PAUSE_FIRST_MS: u64 = 1;

/// The longest pause between two attempts of one request. Each pause after
/// a refusal doubles the one before, up to this, so a request waiting out a
/// stalled server asks about 60 times a second, and finds a place its tree
/// may take at most this long after it may take it. A freed place goes to the
/// trees queued before its own, and is kept for one whose senders stopped
/// asking until procmgr drops it from the queue, so a place can stand empty
/// for that time (`WAITER_EXPIRY_MS`, 256 ms, of
/// `services/procmgr/process-table/src/client_waits.rs`) while the request is
/// refused.
pub const PAUSE_MAX_MS: u64 = 16;

/// The pause after a refusal that followed a pause of `last_ms`, `0` for
/// the first refusal: [`PAUSE_FIRST_MS`], then twice the pause before, at
/// most [`PAUSE_MAX_MS`].
#[must_use]
pub fn next_pause(last_ms: u64) -> u64
{
    if last_ms == 0
    {
        PAUSE_FIRST_MS
    }
    else
    {
        last_ms.saturating_mul(2).min(PAUSE_MAX_MS)
    }
}

/// What [`retry`] does with a reply to a request that carried `sent`
/// capabilities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step
{
    /// procmgr answered: the reply is the request's answer.
    Answer,
    /// procmgr refused `BUSY` and carried back as many capabilities as the
    /// request sent: send it again with them.
    Retry,
    /// procmgr refused `BUSY` but carried back another count of
    /// capabilities than the request sent: the call failed, and the
    /// capabilities the reply carries are released.
    Mismatched,
}

/// The step after `reply`, for a request that carried `sent` capabilities.
#[must_use]
pub fn step(sent: usize, reply: &IpcMessage) -> Step
{
    if reply.label != procmgr_errors::BUSY
    {
        Step::Answer
    }
    else if reply.caps().len() == sent
    {
        Step::Retry
    }
    else
    {
        Step::Mismatched
    }
}

/// Take `reply` to `msg` ([`step`]): on [`Step::Retry`], write the
/// capabilities the refusal carried back into `msg` in place of the ones it
/// sent, in their order, and change nothing else of it; otherwise leave
/// `msg` as it is.
pub fn take_reply(msg: &mut IpcMessage, reply: &IpcMessage) -> Step
{
    let next = step(msg.caps().len(), reply);
    if next == Step::Retry
    {
        msg.replace_caps(reply.caps());
    }
    next
}

/// Send `msg` to procmgr, through `ep`, until it is answered otherwise than
/// `procmgr_errors::BUSY`, and return that answer.
///
/// Each refusal carries back the capabilities of the request it refused;
/// they are written into `msg` in place of the ones the attempt moved, and
/// the next attempt sends them, after a pause of [`next_pause`]
/// (`syscall::thread_sleep`; a sleep cut short only asks again sooner).
/// `time_left` is read before each attempt and each pause: the time left to
/// the caller's deadline, `None` for a caller with none, which then waits
/// until procmgr admits the request. Each attempt is bounded by the time left
/// ([`ipc_call_within`]), and a pause never runs past it.
///
/// Once the function returns, `msg`'s capabilities are those the last
/// attempt sent, or those the last refusal carried back: the caller's own on
/// an error that came before procmgr received them, and stale handles, whose
/// delete fails harmlessly, once procmgr has.
///
/// # Safety
/// `ipc_buf` must point to the calling thread's registered IPC buffer page.
///
/// # Errors
/// As [`ipc_call_within`]: a failed attempt's error, and `WouldBlock`, with
/// nothing more sent, once the deadline has passed. `InvalidState` when a
/// refusal carried back another count of capabilities than the request sent
/// ([`Step::Mismatched`]); they are deleted.
pub unsafe fn call(
    ep: u64,
    msg: &mut IpcMessage,
    ipc_buf: *mut u64,
    time_left: impl FnMut() -> Option<Duration>,
) -> Result<IpcMessage, i64>
{
    retry(
        msg,
        // SAFETY: the caller guarantees `ipc_buf` is the registered IPC buffer.
        |msg, left| unsafe { ipc_call_within(ep, msg, ipc_buf, left) },
        |ms| {
            let _ = syscall::thread_sleep(ms);
        },
        |caps| {
            for &cap in caps
            {
                let _ = syscall::cap_delete(cap);
            }
        },
        time_left,
    )
}

/// The loop of [`call`]: `attempt` sends `msg` once, bounded by the time
/// left it is given, `pause` waits the milliseconds it is given, and
/// `release` deletes the capabilities it is given.
///
/// # Errors
/// `attempt`'s error; `WouldBlock` once `time_left` reads zero after a
/// refusal; `InvalidState` after a [`Step::Mismatched`] refusal, whose
/// capabilities `release` was given.
pub fn retry(
    msg: &mut IpcMessage,
    mut attempt: impl FnMut(&IpcMessage, Option<Duration>) -> Result<IpcMessage, i64>,
    mut pause: impl FnMut(u64),
    mut release: impl FnMut(&[u64]),
    mut time_left: impl FnMut() -> Option<Duration>,
) -> Result<IpcMessage, i64>
{
    let mut pause_ms = 0;
    loop
    {
        let reply = attempt(msg, time_left())?;
        match take_reply(msg, &reply)
        {
            Step::Answer => return Ok(reply),
            Step::Mismatched =>
            {
                release(reply.caps());
                return Err(SyscallError::InvalidState as i64);
            }
            Step::Retry => (),
        }
        pause_ms = next_pause(pause_ms);
        match call_timeout(time_left())
        {
            CallTimeout::Unbounded => pause(pause_ms),
            CallTimeout::Ms(left) => pause(pause_ms.min(u64::from(left))),
            CallTimeout::Expired => return Err(SyscallError::WouldBlock as i64),
        }
    }
}

#[cfg(kani)]
mod proofs
{
    //! The contract of a reply's step and of the handle rewrite
    //! (`crate::property`) on every reply of any label with up to 3 data
    //! words, to a request of any label with up to 3 data words.

    use crate::property;

    /// Every reply is judged, and every rewrite made, exactly. The longest
    /// loop is the builder's walk of the capabilities, which an unwind bound
    /// of `MSG_CAP_SLOTS_MAX + 2` covers.
    #[kani::proof]
    #[kani::unwind(6)]
    fn every_busy_reply_is_taken_exactly()
    {
        property::procmgr::busy_reply_holds(
            &property::any_message::<3>(),
            &property::any_message::<3>(),
        );
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// What [`drive`] saw: the result, the caps each attempt sent, and the
    /// pauses made.
    struct Drove
    {
        result: Result<IpcMessage, i64>,
        sent: [[u64; 2]; 8],
        attempts: usize,
        pauses: [u64; 8],
        paused: usize,
        caps_after: [u64; 2],
        released: usize,
    }

    /// A refusal carrying back the caps `[a, b]`.
    fn busy(a: u64, b: u64) -> IpcMessage
    {
        IpcMessage::builder(procmgr_errors::BUSY)
            .cap(a)
            .cap(b)
            .build()
    }

    /// An answer with the label `label` and no caps.
    fn answer(label: u64) -> IpcMessage
    {
        IpcMessage::new(label)
    }

    /// Drive [`retry`] over a request carrying caps 1 and 2, the attempts
    /// answered `replies` in turn, the time left read from `left` in turn
    /// (its last entry repeated).
    fn drive(replies: &[Result<IpcMessage, i64>], left: &[Option<Duration>]) -> Drove
    {
        let mut msg = IpcMessage::builder(7).word(0, 42).cap(1).cap(2).build();
        let mut sent = [[0; 2]; 8];
        let mut attempts = 0;
        let mut pauses = [0; 8];
        let mut pause_count = 0;
        let mut reads = 0;
        let mut released = 0;
        let result = retry(
            &mut msg,
            |msg, _| {
                assert_eq!(msg.words(), &[42], "the data words are sent unchanged");
                if let (Some(slot), [a, b]) = (sent.get_mut(attempts), msg.caps())
                {
                    *slot = [*a, *b];
                }
                let reply = replies.get(attempts).copied().unwrap_or(Err(-1));
                attempts += 1;
                reply
            },
            |ms| {
                if let Some(slot) = pauses.get_mut(pause_count)
                {
                    *slot = ms;
                }
                pause_count += 1;
            },
            |caps| released += caps.len(),
            || {
                let at = left.get(reads).or(left.last()).copied().flatten();
                reads += 1;
                at
            },
        );
        let caps_after = match msg.caps()
        {
            [a, b] => [*a, *b],
            _ => [0, 0],
        };
        Drove {
            result,
            sent,
            attempts,
            pauses,
            paused: pause_count,
            caps_after,
            released,
        }
    }

    // The defect caught: a retry that sends again the handles its first
    // attempt moved, which procmgr no longer holds and the caller no longer
    // has, so the second attempt carries no capability.
    #[test]
    fn a_refused_request_is_sent_again_with_the_caps_the_refusal_returned()
    {
        let d = drive(
            &[
                Ok(busy(11, 12)),
                Ok(busy(21, 22)),
                Ok(answer(procmgr_errors::SUCCESS)),
            ],
            &[None],
        );
        assert_eq!(d.result.map(|r| r.label), Ok(procmgr_errors::SUCCESS));
        assert_eq!(d.attempts, 3);
        assert_eq!(d.sent[..3], [[1, 2], [11, 12], [21, 22]]);
        assert_eq!(d.caps_after, [21, 22]);
    }

    // The defect caught: a retry that spins on procmgr without a pause, or
    // whose pause grows without bound, so a request admitted long after the
    // first refusal waits far past the end of the request that held it back.
    #[test]
    fn the_pause_doubles_from_its_first_to_its_longest()
    {
        let mut replies = [Ok(busy(3, 4)); 8];
        if let Some(last) = replies.last_mut()
        {
            *last = Ok(answer(procmgr_errors::SUCCESS));
        }
        let d = drive(&replies, &[None]);
        assert_eq!(d.result.map(|r| r.label), Ok(procmgr_errors::SUCCESS));
        assert_eq!(d.paused, 7);
        assert_eq!(d.pauses[..7], [1, 2, 4, 8, 16, 16, 16]);
    }

    // The defect caught: a caller with a deadline that is held past it by
    // pauses, or that sends once it has passed, where a call queued on
    // procmgr's endpoint would have timed out at the deadline.
    #[test]
    fn a_refusal_past_the_callers_deadline_ends_the_retry()
    {
        let ms = |n| Some(Duration::from_millis(n));
        // Time left before each attempt and pause, in turn: a first pause of
        // 1 ms, a second cut from 2 ms to the 1 ms left, then nothing left at
        // the third.
        let d = drive(
            &[Ok(busy(11, 12)), Ok(busy(21, 22)), Ok(busy(31, 32))],
            &[ms(100), ms(100), ms(10), ms(1), ms(1), Some(Duration::ZERO)],
        );
        assert_eq!(
            d.result.map(|r| r.label),
            Err(SyscallError::WouldBlock as i64)
        );
        assert_eq!(d.attempts, 3);
        assert_eq!(d.pauses[..d.paused], [1, 1]);
        // The caps the last refusal returned are the caller's to delete.
        assert_eq!(d.caps_after, [31, 32]);
    }

    // The defect caught: an answer procmgr gave, a refusal of the request
    // itself among them, or a failed call, taken for a refusal to wait out,
    // so a request procmgr will never serve is sent without end.
    #[test]
    fn any_other_answer_or_a_failed_call_ends_the_retry_at_once()
    {
        for label in [
            procmgr_errors::SUCCESS,
            procmgr_errors::INVALID_ARGUMENT,
            procmgr_errors::LIMIT,
        ]
        {
            let d = drive(&[Ok(answer(label)), Ok(busy(9, 9))], &[None]);
            assert_eq!(d.result.map(|r| r.label), Ok(label));
            assert_eq!((d.attempts, d.paused), (1, 0), "label {label}");
        }
        let d = drive(&[Ok(busy(11, 12)), Err(-5)], &[None]);
        assert_eq!(d.result.map(|r| r.label), Err(-5));
        assert_eq!((d.attempts, d.paused, d.caps_after), (2, 1, [11, 12]));
    }

    // The defect caught: a refusal that did not carry back the request's
    // caps sent again with what it did carry, so the request goes out with
    // its caps out of place, or its returned caps left in the caller's
    // CSpace when the retry ends.
    #[test]
    fn a_refusal_with_another_count_of_caps_fails_the_call_and_releases_them()
    {
        let one = Ok(IpcMessage::builder(procmgr_errors::BUSY).cap(11).build());
        let three = Ok(IpcMessage::builder(procmgr_errors::BUSY)
            .cap(11)
            .cap(12)
            .cap(13)
            .build());
        for (reply, count) in [(one, 1), (three, 3), (Ok(answer(procmgr_errors::BUSY)), 0)]
        {
            let d = drive(&[reply, Ok(answer(procmgr_errors::SUCCESS))], &[None]);
            assert_eq!(
                d.result.map(|r| r.label),
                Err(SyscallError::InvalidState as i64)
            );
            assert_eq!((d.attempts, d.paused, d.released), (1, 0, count));
            // The request's own caps, which procmgr received, are left as
            // they were sent.
            assert_eq!(d.caps_after, [1, 2]);
        }
    }
}
