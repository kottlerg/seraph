// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/log_flush.rs

//! The wire format of logd's flush barrier,
//! [`LOG_FLUSH`](crate::log_labels::LOG_FLUSH)
//! (`services/logd/docs/ipc-interface.md` § Flush barrier).
//!
//! A request carries three flags in `data[0]` (bit 0 set to ask again for a
//! token, clear for a new flush; bit 1 set for a flush before an orderly end,
//! [`Flush::OrderlyEnd`]; bit 2 set for one after an orderly end that did
//! not happen, [`Flush::Resume`]), and that token in `data[1]`. A reply's label is its
//! status alone: [`FLUSHED`] or [`FLUSH_PENDING`] with the token in `data[0]`
//! and, for [`FLUSH_PENDING`], the retry hint in milliseconds in `data[1]`,
//! [`FLUSH_GONE`] or [`FLUSH_INVALID`] with no data, or the request gate's
//! refusal (`crate::gate::REQUEST_REFUSED`) with its code. No reply carries a
//! capability, and a client takes none of another shape
//! ([`FlushAnswer::take`]). The token is logd's: a client hands it back unread,
//! and it holds only for the logd instance that issued it. An instance tells its
//! own tokens from every earlier instance's, and answers [`FLUSH_GONE`] for
//! one of those: the lines the token stood for were the earlier instance's, and
//! those it had not written died with it.

// Under `rustc-dep-of-std` the crate root is `no_core`, and a submodule needs
// its own prelude import (see `recv_guard.rs`).
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::IpcMessage;
use crate::gate::{REQUEST_REFUSED, Refusal};
use crate::log_labels::LOG_FLUSH;
use crate::reply::{self, Fault};

/// Reply status: every line before the token is written, or no sink holds
/// the log for it.
pub const FLUSHED: u64 = 0;
/// Reply status: lines before the token are still to be written; ask again
/// with the token after the retry hint. Token 0, which logd never gives (its
/// pending token is past a sink's cursor, so at least 1), asks for a new
/// flush instead: init-logd's answer once real-logd's drain has begun
/// (`services/logd/docs/handover-protocol.md` § Answers before the release).
pub const FLUSH_PENDING: u64 = 1;
/// Reply status: the token asked again for is an earlier logd instance's,
/// which has ended. The lines before the token that it had not written are lost,
/// and what the flush asked beside the barrier ([`Flush`]) was asked of it alone.
pub const FLUSH_GONE: u64 = 2;
/// Reply status: `data[0]` sets a bit other than [`AGAIN`], [`ORDERLY`]
/// and [`RESUME`], or sets both [`ORDERLY`] and [`RESUME`]; or the token asked
/// again for is one no logd has given.
pub const FLUSH_INVALID: u64 = 4;

/// The bit of `data[0]` set in a request that asks again for the token in
/// `data[1]`.
pub const AGAIN: u64 = 1;

/// The bit of `data[0]` set in a request of [`Flush::OrderlyEnd`].
pub const ORDERLY: u64 = 2;

/// The bit of `data[0]` set in a request of [`Flush::Resume`].
pub const RESUME: u64 = 4;

/// What a flush asks of logd beside the barrier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flush
{
    /// The barrier alone.
    Barrier,
    /// The barrier before an orderly end of the system, a power-off or a
    /// reset that an operator or a client asked for: logd also clears its
    /// persistent store, so the next boot shows none of the lines logd took
    /// before the request (`services/logd/docs/sinks.md` § Persistent
    /// store). Never for an end that follows a failure.
    OrderlyEnd,
    /// The barrier after an orderly end that did not happen: the power-off
    /// or reset returned and the system runs on. logd reopens its
    /// persistent store and writes the boot to it again, so a later failure
    /// is kept for the next boot.
    Resume,
}

/// A [`LOG_FLUSH`] request as logd reads it ([`decode_request`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlushRequest
{
    /// The token the request asks again for; `None` for a new flush.
    pub token: Option<u64>,
    /// What the flush asks beside the barrier.
    pub kind: Flush,
}

/// A [`LOG_FLUSH`] request of `kind`: a new flush (`None`), or the token a
/// reply gave, to ask again.
#[must_use]
pub fn request(token: Option<u64>, kind: Flush) -> IpcMessage
{
    let (again, token) = match token
    {
        Some(t) => (AGAIN, t),
        None => (0, 0),
    };
    let end = match kind
    {
        Flush::Barrier => 0,
        Flush::OrderlyEnd => ORDERLY,
        Flush::Resume => RESUME,
    };
    IpcMessage::builder(LOG_FLUSH)
        .words(0, &[again | end, token])
        .build()
}

/// Read a [`LOG_FLUSH`] request, or the refusal status.
///
/// # Errors
/// [`FLUSH_INVALID`] for a `data[0]` that sets a bit other than [`AGAIN`],
/// [`ORDERLY`] and [`RESUME`], or both of the last two.
pub fn decode_request(msg: &IpcMessage) -> Result<FlushRequest, u64>
{
    let flags = msg.word(0);
    if flags & !(AGAIN | ORDERLY | RESUME) != 0
    {
        return Err(FLUSH_INVALID);
    }
    let kind = match flags & (ORDERLY | RESUME)
    {
        0 => Flush::Barrier,
        ORDERLY => Flush::OrderlyEnd,
        RESUME => Flush::Resume,
        _ => return Err(FLUSH_INVALID),
    };
    Ok(FlushRequest {
        token: (flags & AGAIN != 0).then(|| msg.word(1)),
        kind,
    })
}

/// logd's answer to a [`LOG_FLUSH`] request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlushAnswer
{
    /// The log is flushed for `token` ([`FLUSHED`]).
    Flushed
    {
        token: u64
    },
    /// It is not yet: ask again with `token` after `retry_ms` milliseconds,
    /// or with a new flush for token 0 ([`FLUSH_PENDING`]).
    Pending
    {
        token: u64, retry_ms: u32
    },
    /// The token is an earlier instance's, which has ended ([`FLUSH_GONE`]).
    Gone,
}

impl FlushAnswer
{
    /// The reply that carries the answer.
    #[must_use]
    pub fn reply(self) -> IpcMessage
    {
        match self
        {
            Self::Flushed { token } => IpcMessage::builder(FLUSHED).word(0, token).build(),
            Self::Pending { token, retry_ms } => IpcMessage::builder(FLUSH_PENDING)
                .word(0, token)
                .word(1, u64::from(retry_ms))
                .build(),
            Self::Gone => IpcMessage::new(FLUSH_GONE),
        }
    }

    /// Read a reply: the answer, with exactly the words its status carries. A
    /// retry hint past `u32::MAX` milliseconds reads as `u32::MAX`.
    ///
    /// # Errors
    /// [`Fault::Refused`] with the status of a refusal: [`FLUSH_INVALID`] with
    /// no word, or the request gate's [`REQUEST_REFUSED`] with one of its
    /// codes. [`Fault::Malformed`] for any other reply, one that carries a
    /// capability among them. Every capability the reply delivered is deleted
    /// first.
    pub fn take(reply: &IpcMessage) -> Result<Self, Fault>
    {
        Self::take_with(reply, reply::delete)
    }

    /// [`FlushAnswer::take`], deleting each capability with `delete`.
    pub(crate) fn take_with(reply: &IpcMessage, delete: impl FnMut(u64)) -> Result<Self, Fault>
    {
        let reply = reply::capless_with(reply, delete)?;
        match (reply.label, reply.words())
        {
            (FLUSHED, &[token]) => Ok(Self::Flushed { token }),
            (FLUSH_PENDING, &[token, hint]) => Ok(Self::Pending {
                token,
                retry_ms: u32::try_from(hint).unwrap_or(u32::MAX),
            }),
            (FLUSH_GONE, []) => Ok(Self::Gone),
            (FLUSH_INVALID, []) => Err(Fault::Refused(FLUSH_INVALID)),
            (REQUEST_REFUSED, &[code]) if Refusal::from_code(code).is_some() =>
            {
                Err(Fault::Refused(REQUEST_REFUSED))
            }
            _ => Err(Fault::Malformed),
        }
    }
}

/// A refusal: `status` and no data.
#[must_use]
pub const fn refusal(status: u64) -> IpcMessage
{
    IpcMessage::new(status)
}

/// What a flush wait does after a call ([`next`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Next
{
    /// The wait is over: the log is flushed, logd refused the call or gave it
    /// no valid answer, or the bound has passed.
    Done,
    /// Sleep `wait_ms`, then ask again with `token`, or with a new flush for
    /// token 0 ([`FLUSH_PENDING`]).
    Again
    {
        token: u64, wait_ms: u64
    },
}

/// The timeout, in milliseconds, of a call made `elapsed_ms` into a wait
/// bounded by `bound_ms`: the time left, or `None` once none is.
#[must_use]
pub fn call_timeout(elapsed_ms: u64, bound_ms: u32) -> Option<u32>
{
    let left = u64::from(bound_ms).saturating_sub(elapsed_ms);
    u32::try_from(left).ok().filter(|&ms| ms > 0)
}

/// What follows a call that logd answered with `answer` (`None` for a call
/// that failed or timed out, or whose reply was a refusal or malformed),
/// `elapsed_ms` into a wait bounded by `bound_ms`: the hint is slept, at least
/// 1 ms and never past the bound. After [`FlushAnswer::Gone`] the instance that
/// serves now is asked for a new flush, 1 ms later.
#[must_use]
pub fn next(answer: Option<FlushAnswer>, elapsed_ms: u64, bound_ms: u32) -> Next
{
    let (token, retry_ms) = match answer
    {
        Some(FlushAnswer::Pending { token, retry_ms }) => (token, retry_ms),
        Some(FlushAnswer::Gone) => (0, 1),
        Some(FlushAnswer::Flushed { .. }) | None => return Next::Done,
    };
    let left = u64::from(bound_ms).saturating_sub(elapsed_ms);
    if left == 0
    {
        return Next::Done;
    }
    Next::Again {
        token,
        wait_ms: u64::from(retry_ms).clamp(1, left),
    }
}

/// How a flush wait ended ([`wait`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "a wait that did not end flushed, or outlived the logd instance it began with, leaves \
              lines unwritten"]
pub struct Waited
{
    /// Whether logd answered [`FLUSHED`].
    pub flushed: bool,
    /// Whether an instance of logd ended within the wait ([`FLUSH_GONE`]): the
    /// lines it had taken and not written are lost, and `flushed` is the word
    /// of the instance after it, for the lines that one took.
    pub instance_lost: bool,
}

/// Wait, for at most `bound_ms`, until logd has written the lines it took
/// before the wait to the sinks that hold the log, every call asking a flush
/// of `kind`: ask for a new flush, and while logd answers [`FLUSH_PENDING`]
/// sleep its retry hint and ask again with its token (with a new flush for
/// token 0), until it answers [`FLUSHED`], refuses, or does not answer, or
/// the bound passes. On [`FLUSH_GONE`] the wait begins again with a new flush of
/// `kind`, within the same bound, so what `kind` asks reaches the instance that
/// serves, and the caller is told ([`Waited::instance_lost`]). A malformed reply ends the wait too, each capability it
/// carries deleted ([`FlushAnswer::take`]). `elapsed_ms` reads the milliseconds
/// since the wait began, `call` makes one `LOG_FLUSH` call with the given
/// timeout in milliseconds (its reply, or `None` for a call that failed or
/// timed out), and `sleep_ms` sleeps. Each call's timeout is the time left, so the wait
/// never outlasts its bound, whatever logd answers; it allocates nothing.
pub fn wait(
    bound_ms: u32,
    kind: Flush,
    elapsed_ms: impl FnMut() -> u64,
    call: impl FnMut(&IpcMessage, u32) -> Option<IpcMessage>,
    sleep_ms: impl FnMut(u64),
) -> Waited
{
    wait_with(bound_ms, kind, elapsed_ms, call, sleep_ms, reply::delete)
}

/// [`wait`], deleting each capability of a reply with `delete`.
fn wait_with(
    bound_ms: u32,
    kind: Flush,
    mut elapsed_ms: impl FnMut() -> u64,
    mut call: impl FnMut(&IpcMessage, u32) -> Option<IpcMessage>,
    mut sleep_ms: impl FnMut(u64),
    mut delete: impl FnMut(u64),
) -> Waited
{
    let mut waited = Waited {
        flushed: false,
        instance_lost: false,
    };
    let mut token = None;
    while let Some(timeout) = call_timeout(elapsed_ms(), bound_ms)
    {
        let reply = call(&request(token, kind), timeout);
        let answer = reply
            .as_ref()
            .and_then(|reply| FlushAnswer::take_with(reply, &mut delete).ok());
        waited.flushed = matches!(answer, Some(FlushAnswer::Flushed { .. }));
        waited.instance_lost |= matches!(answer, Some(FlushAnswer::Gone));
        match next(answer, elapsed_ms(), bound_ms)
        {
            Next::Done => break,
            Next::Again {
                token: again,
                wait_ms,
            } =>
            {
                token = (again != 0).then_some(again);
                sleep_ms(wait_ms);
            }
        }
    }
    waited
}

/// Take a token of the logd instance that serves, to ask it later whether the
/// same instance still does ([`issuer_serves`]): a new [`Flush::Barrier`], asked
/// again while the answer gives none (token 0, [`FLUSH_PENDING`]), for at most
/// `bound_ms`. `None` when logd refuses, or gives no valid answer in time. The
/// closures are [`wait`]'s.
pub fn mark(
    bound_ms: u32,
    mut elapsed_ms: impl FnMut() -> u64,
    mut call: impl FnMut(&IpcMessage, u32) -> Option<IpcMessage>,
    mut sleep_ms: impl FnMut(u64),
) -> Option<u64>
{
    while let Some(timeout) = call_timeout(elapsed_ms(), bound_ms)
    {
        let reply = call(&request(None, Flush::Barrier), timeout)?;
        match FlushAnswer::take(&reply).ok()?
        {
            FlushAnswer::Flushed { token } => return Some(token),
            FlushAnswer::Pending { token, .. } if token != 0 => return Some(token),
            answer @ (FlushAnswer::Pending { .. } | FlushAnswer::Gone) =>
            {
                match next(Some(answer), elapsed_ms(), bound_ms)
                {
                    Next::Done => return None,
                    Next::Again { wait_ms, .. } => sleep_ms(wait_ms),
                }
            }
        }
    }
    None
}

/// Whether the logd instance that gave `token` ([`mark`]) serves, by its
/// answer to one more ask for the token, which `call` makes: every line logd
/// took since the token was given, it holds or has written. `Some(false)` when
/// that instance has ended ([`FLUSH_GONE`]); `None` when no answer tells,
/// init-logd's once real-logd's drain has begun (token 0) among them.
pub fn issuer_serves(
    token: u64,
    call: impl FnOnce(&IpcMessage) -> Option<IpcMessage>,
) -> Option<bool>
{
    let reply = call(&request(Some(token), Flush::Barrier))?;
    match FlushAnswer::take(&reply).ok()?
    {
        FlushAnswer::Gone => Some(false),
        FlushAnswer::Flushed { token: of } => (of == token).then_some(true),
        FlushAnswer::Pending { token: of, .. } => (of == token && of != 0).then_some(true),
    }
}

#[cfg(kani)]
mod proofs
{
    //! The contract of the `LOG_FLUSH` request, logd's answer and the wait's
    //! next step (`crate::property`) on every message of up to the words each
    //! reads and one more, at any time into any bound.

    use crate::property;

    /// Every `LOG_FLUSH` request is read exactly and round-trips. The longest
    /// loop is the builder's walk of the capabilities, so an unwind bound of
    /// `MSG_CAP_SLOTS_MAX + 2` covers it.
    #[kani::proof]
    #[kani::unwind(6)]
    fn every_flush_request_is_read_exactly()
    {
        property::log::flush_request_holds(&property::any_message::<4>());
    }

    /// Every reply of up to 3 data words is read exactly or refused, with its
    /// capabilities deleted, every answer round-trips, and the wait takes the
    /// next step its contract names. Unwind bound as for the request.
    #[kani::proof]
    #[kani::unwind(6)]
    fn every_flush_answer_is_read_exactly()
    {
        property::log::flush_answer_holds(&property::any_message::<3>(), kani::any(), kani::any());
    }
}

#[cfg(test)]
mod tests
{
    use core::cell::Cell;

    use super::*;

    #[test]
    fn request_round_trips()
    {
        let start = request(None, Flush::Barrier);
        assert_eq!(start.label, LOG_FLUSH);
        for token in [None, Some(0), Some(u64::MAX)]
        {
            for kind in [Flush::Barrier, Flush::OrderlyEnd, Flush::Resume]
            {
                assert_eq!(
                    decode_request(&request(token, kind)),
                    Ok(FlushRequest { token, kind })
                );
            }
        }
        // Token 0 is a token: asking again for it is not a new flush.
        assert_eq!(
            decode_request(&request(Some(0), Flush::Barrier)).map(|r| r.token),
            Ok(Some(0))
        );
    }

    // Defect caught: an orderly end read from the token's flag, or a barrier
    // that cleared the persistent store.
    #[test]
    fn the_orderly_flag_is_its_own_bit()
    {
        let msg = IpcMessage::builder(LOG_FLUSH)
            .words(0, &[ORDERLY, 9])
            .build();
        assert_eq!(
            decode_request(&msg),
            Ok(FlushRequest {
                token: None,
                kind: Flush::OrderlyEnd
            })
        );
        assert_eq!(request(Some(5), Flush::Barrier).word(0), AGAIN);
        assert_eq!(request(None, Flush::OrderlyEnd).word(0), ORDERLY);
        assert_eq!(request(None, Flush::Resume).word(0), RESUME);
    }

    // Defect caught: a resume read as an orderly end, which would clear the
    // store the request asks to reopen, or a request asking both read as
    // either.
    #[test]
    fn the_resume_flag_is_its_own_bit_and_excludes_orderly()
    {
        let flagged = |flags| IpcMessage::builder(LOG_FLUSH).words(0, &[flags, 3]).build();
        assert_eq!(
            decode_request(&flagged(RESUME | AGAIN)),
            Ok(FlushRequest {
                token: Some(3),
                kind: Flush::Resume
            })
        );
        assert_eq!(
            decode_request(&flagged(ORDERLY | RESUME)),
            Err(FLUSH_INVALID)
        );
    }

    #[test]
    fn request_refuses_bad_words()
    {
        for flags in [8, u64::MAX]
        {
            let msg = IpcMessage::builder(LOG_FLUSH).word(0, flags).build();
            assert_eq!(decode_request(&msg), Err(FLUSH_INVALID));
        }
    }

    #[test]
    fn answer_round_trips()
    {
        for answer in [
            FlushAnswer::Flushed { token: 0 },
            FlushAnswer::Flushed { token: u64::MAX },
            FlushAnswer::Pending {
                token: 41,
                retry_ms: 1,
            },
            FlushAnswer::Pending {
                token: 7,
                retry_ms: u32::MAX,
            },
            FlushAnswer::Gone,
        ]
        {
            assert_eq!(FlushAnswer::take(&answer.reply()), Ok(answer));
        }
    }

    // Defect caught: a reply read by its label alone, its missing words as 0,
    // so a pending answer without a token or a hint kept the wait going.
    #[test]
    fn a_reply_with_other_words_than_its_status_carries_is_malformed()
    {
        let words = [7, 1, 9];
        for (status, carried) in [
            (FLUSHED, Some(1)),
            (FLUSH_PENDING, Some(2)),
            (FLUSH_INVALID, Some(0)),
            (FLUSH_GONE, Some(0)),
            (REQUEST_REFUSED, None),
            (3, None),
        ]
        {
            for count in (0..=words.len()).filter(|&count| Some(count) != carried)
            {
                let reply = IpcMessage::builder(status)
                    .words(0, &words[..count])
                    .build();
                assert_eq!(
                    FlushAnswer::take(&reply),
                    Err(Fault::Malformed),
                    "status {status:#x} with {count} words"
                );
            }
        }
    }

    #[test]
    fn refusals_decode_as_their_status()
    {
        assert_eq!(
            FlushAnswer::take(&refusal(FLUSH_INVALID)),
            Err(Fault::Refused(FLUSH_INVALID))
        );
        let gate = IpcMessage::builder(REQUEST_REFUSED).word(0, 1).build();
        assert_eq!(
            FlushAnswer::take(&gate),
            Err(Fault::Refused(REQUEST_REFUSED))
        );
    }

    #[test]
    fn oversized_hint_reads_as_the_largest()
    {
        let reply = IpcMessage::builder(FLUSH_PENDING)
            .word(0, 3)
            .word(1, u64::MAX)
            .build();
        assert_eq!(
            FlushAnswer::take(&reply),
            Ok(FlushAnswer::Pending {
                token: 3,
                retry_ms: u32::MAX
            })
        );
    }

    fn pending(token: u64, retry_ms: u32) -> FlushAnswer
    {
        FlushAnswer::Pending { token, retry_ms }
    }

    // Defect caught: a wait that went on after logd said the log is flushed,
    // refused the call, gave a malformed reply or did not answer it, holding
    // the power-off or the decline for its whole bound.
    #[test]
    fn the_wait_ends_on_flushed_a_refusal_a_malformed_reply_or_no_answer()
    {
        let replies = [
            Some(FlushAnswer::Flushed { token: 9 }.reply()),
            Some(refusal(FLUSH_INVALID)),
            Some(IpcMessage::builder(REQUEST_REFUSED).word(0, 1).build()),
            Some(IpcMessage::builder(FLUSH_PENDING).word(0, 9).build()),
            Some(refusal(FLUSH_PENDING)),
            None,
        ];
        for reply in replies
        {
            let clock = Cell::new(0u64);
            let mut calls = 0usize;
            let waited = wait(
                1000,
                Flush::Barrier,
                || clock.get(),
                |_, _| {
                    calls += 1;
                    reply
                },
                |ms| clock.set(clock.get() + ms.max(100)),
            );
            let label = reply.map(|reply| reply.label);
            assert_eq!((calls, clock.get()), (1, 0), "reply {label:?}");
            assert_eq!(
                waited,
                Waited {
                    flushed: label == Some(FLUSHED),
                    instance_lost: false
                },
                "reply {label:?}"
            );
        }
    }

    // Defect caught: a wait that dropped the token, so each call started a
    // new flush that lines logged meanwhile could keep pending.
    #[test]
    fn a_pending_answer_is_asked_again_with_its_token_after_its_hint()
    {
        assert_eq!(
            next(Some(pending(41, 12)), 100, 1000),
            Next::Again {
                token: 41,
                wait_ms: 12
            }
        );
    }

    // Defect caught: a flush init-logd deferred to real-logd asked again for
    // token 0, which real-logd answers FLUSHED at once, so the wait before a
    // power-off ended before the lines real-logd held were written.
    #[test]
    fn a_pending_token_0_is_asked_again_as_a_new_flush()
    {
        let replies = [
            pending(0, 10).reply(),
            pending(5, 3).reply(),
            FlushAnswer::Flushed { token: 5 }.reply(),
        ];
        let calls = Cell::new(0usize);
        let asked = core::cell::RefCell::new([None; 3]);
        let waited = wait(
            1000,
            Flush::OrderlyEnd,
            || 0,
            |req, _| {
                let n = calls.get();
                calls.set(n + 1);
                if let (Some(slot), Ok(r)) = (asked.borrow_mut().get_mut(n), decode_request(req))
                {
                    *slot = Some(r);
                }
                replies.get(n).copied()
            },
            |_| {},
        );
        assert_eq!(calls.get(), 3);
        assert!(waited.flushed && !waited.instance_lost);
        let fresh = |token| {
            Some(FlushRequest {
                token,
                kind: Flush::OrderlyEnd,
            })
        };
        assert_eq!(*asked.borrow(), [fresh(None), fresh(None), fresh(Some(5))]);
    }

    // Defect caught: a wait that outlasted its bound on a long hint, or spun
    // on a zero one.
    #[test]
    fn the_hint_is_clamped_to_the_time_left_and_at_least_a_millisecond()
    {
        assert_eq!(
            next(Some(pending(1, 900)), 950, 1000),
            Next::Again {
                token: 1,
                wait_ms: 50
            }
        );
        assert_eq!(
            next(Some(pending(1, 0)), 0, 1000),
            Next::Again {
                token: 1,
                wait_ms: 1
            }
        );
        assert_eq!(next(Some(pending(1, 5)), 1000, 1000), Next::Done);
        assert_eq!(next(Some(pending(1, 5)), u64::MAX, 1000), Next::Done);
    }

    #[test]
    fn a_call_gets_the_time_left()
    {
        assert_eq!(call_timeout(0, 5000), Some(5000));
        assert_eq!(call_timeout(4999, 5000), Some(1));
        assert_eq!(call_timeout(5000, 5000), None);
        assert_eq!(call_timeout(u64::MAX, 5000), None);
    }

    // Defect caught: a wait that asked for a new flush on each call, or slept
    // other than the hint, or went on past a flushed answer.
    #[test]
    fn the_wait_asks_again_with_the_token_after_each_hint_until_flushed()
    {
        let clock = Cell::new(0u64);
        let replies = [
            pending(7, 3).reply(),
            pending(7, 4).reply(),
            FlushAnswer::Flushed { token: 7 }.reply(),
        ];
        let mut asked = [Some(u64::MAX); 4];
        let mut kinds = [Flush::Barrier; 4];
        let mut calls = 0usize;
        let mut slept = [0u64; 4];
        let mut sleeps = 0usize;
        let waited = wait(
            1000,
            Flush::OrderlyEnd,
            || clock.get(),
            |request, _| {
                let read = decode_request(request).unwrap();
                asked[calls] = read.token;
                kinds[calls] = read.kind;
                calls += 1;
                replies.get(calls - 1).copied()
            },
            |ms| {
                slept[sleeps] = ms;
                sleeps += 1;
                clock.set(clock.get() + ms);
            },
        );
        assert_eq!(calls, 3);
        assert!(waited.flushed && !waited.instance_lost);
        assert_eq!(asked[..3], [None, Some(7), Some(7)]);
        // Every call carries the flag: logd clears the store on whichever
        // call it serves first after an instance change.
        assert_eq!(kinds[..3], [Flush::OrderlyEnd; 3]);
        assert_eq!(slept[..sleeps], [3, 4]);
    }

    // Defect caught: a wait that outlasted its bound while logd kept the
    // flush pending, or gave a call more time than was left.
    #[test]
    fn the_wait_ends_at_its_bound_while_pending()
    {
        let clock = Cell::new(0u64);
        let mut timeouts = [0u32; 8];
        let mut calls = 0usize;
        let waited = wait(
            1000,
            Flush::Barrier,
            || clock.get(),
            |_, timeout| {
                timeouts[calls] = timeout;
                calls += 1;
                Some(pending(2, 400).reply())
            },
            |ms| clock.set(clock.get() + ms),
        );
        assert_eq!(timeouts[..calls], [1000, 600, 200]);
        assert_eq!(clock.get(), 1000);
        assert!(!waited.flushed);
    }

    // Defect caught: a wait that ended as flushed when the logd instance it
    // began with had died, or that left what the flush asks unasked of the next
    // one, so the store kept an orderly end's lines as a failure's; or that did
    // not say an instance was lost.
    #[test]
    fn a_gone_token_starts_a_new_flush_of_the_kind_and_the_loss_is_told()
    {
        for kind in [Flush::Barrier, Flush::OrderlyEnd, Flush::Resume]
        {
            let replies = [
                pending(7, 3).reply(),
                FlushAnswer::Gone.reply(),
                pending(9, 2).reply(),
                FlushAnswer::Flushed { token: 9 }.reply(),
            ];
            let clock = Cell::new(0u64);
            let mut asked = [None; 5];
            let mut calls = 0usize;
            let waited = wait(
                1000,
                kind,
                || clock.get(),
                |request, _| {
                    asked[calls] = decode_request(request).ok();
                    calls += 1;
                    replies.get(calls - 1).copied()
                },
                |ms| clock.set(clock.get() + ms),
            );
            assert_eq!(calls, 4);
            let of = |token| Some(FlushRequest { token, kind });
            assert_eq!(asked[..4], [of(None), of(Some(7)), of(None), of(Some(9))]);
            assert_eq!(
                waited,
                Waited {
                    flushed: true,
                    instance_lost: true
                }
            );
            assert_eq!(clock.get(), 3 + 1 + 2);
        }
    }

    // Defect caught: a wait that spun, or outlasted its bound, on a logd that
    // calls every token gone.
    #[test]
    fn a_token_gone_each_time_ends_the_wait_at_its_bound()
    {
        let clock = Cell::new(0u64);
        let waited = wait(
            20,
            Flush::Barrier,
            || clock.get(),
            |_, _| Some(FlushAnswer::Gone.reply()),
            |ms| clock.set(clock.get() + ms),
        );
        assert_eq!(clock.get(), 20);
        assert_eq!(
            waited,
            Waited {
                flushed: false,
                instance_lost: true
            }
        );
    }

    // Defect caught: init-logd's token 0, which names no instance, taken as a
    // mark, or a mark waited for past the bound.
    #[test]
    fn a_mark_is_the_token_of_the_first_answer_that_gives_one()
    {
        let of = |replies: &[FlushAnswer]| {
            let clock = Cell::new(0u64);
            let mut calls = 0usize;
            let token = mark(
                100,
                || clock.get(),
                |_, _| {
                    calls += 1;
                    replies.get(calls - 1).map(|answer| answer.reply())
                },
                |ms| clock.set(clock.get() + ms),
            );
            (token, calls, clock.get())
        };
        assert_eq!(of(&[FlushAnswer::Flushed { token: 0 }]), (Some(0), 1, 0));
        assert_eq!(of(&[pending(8, 30)]), (Some(8), 1, 0));
        assert_eq!(of(&[pending(0, 10), pending(8, 30)]), (Some(8), 2, 10));
        assert_eq!(of(&[]), (None, 1, 0));
        assert_eq!(of(&[pending(0, 60), pending(0, 60)]), (None, 2, 100));
    }

    // Defect caught: a new instance, or an answer that names none, taken for
    // the one that gave the token, so lines lost with it pass as written.
    #[test]
    fn only_an_answer_for_the_token_shows_its_issuer_serving()
    {
        let of = |token, answer: Option<FlushAnswer>| {
            issuer_serves(token, |request| {
                assert_eq!(
                    decode_request(request),
                    Ok(FlushRequest {
                        token: Some(token),
                        kind: Flush::Barrier
                    })
                );
                answer.map(FlushAnswer::reply)
            })
        };
        assert_eq!(of(5, Some(FlushAnswer::Flushed { token: 5 })), Some(true));
        assert_eq!(of(5, Some(pending(5, 1))), Some(true));
        assert_eq!(of(0, Some(FlushAnswer::Flushed { token: 0 })), Some(true));
        assert_eq!(of(5, Some(FlushAnswer::Gone)), Some(false));
        assert_eq!(of(5, Some(FlushAnswer::Flushed { token: 6 })), None);
        assert_eq!(of(0, Some(pending(0, 10))), None);
        assert_eq!(of(5, None), None);
        assert_eq!(issuer_serves(5, |_| Some(refusal(FLUSH_INVALID))), None);
    }

    // Defect caught: a capability on logd's answer left in the CSpace of the
    // service that waits, one more for each answer that keeps it waiting.
    #[test]
    fn the_wait_ends_on_an_answer_with_a_capability_and_deletes_it()
    {
        let mut calls = 0usize;
        let mut slept = false;
        let mut deleted = [0u64; 4];
        let mut count = 0usize;
        // Time passes, so a wait that goes on ends and fails the test.
        let mut now_ms = 0u64;
        let waited = wait_with(
            1000,
            Flush::Barrier,
            || {
                now_ms += 100;
                now_ms
            },
            |_, _| {
                calls += 1;
                Some(
                    IpcMessage::builder(FLUSH_PENDING)
                        .words(0, &[7, 3])
                        .cap(21)
                        .cap(22)
                        .build(),
                )
            },
            |_| slept = true,
            |cap| {
                deleted[count] = cap;
                count += 1;
            },
        );
        assert_eq!(calls, 1);
        assert!(!slept && !waited.flushed);
        assert_eq!(deleted[..count], [21, 22]);
    }

    // Defect caught: a wait that went on, or slept, after a call that logd
    // did not answer.
    #[test]
    fn the_wait_ends_on_a_call_not_answered()
    {
        let mut calls = 0usize;
        let mut slept = false;
        let waited = wait(
            1000,
            Flush::Barrier,
            || 0,
            |_, _| {
                calls += 1;
                None
            },
            |_| slept = true,
        );
        assert_eq!(calls, 1);
        assert!(!slept && !waited.flushed);
    }
}
