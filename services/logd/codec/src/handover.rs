// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/logd/codec/src/handover.rs

//! init-logd → real-logd handover wire contract.
//!
//! Both ends build against these definitions: init-logd
//! (`services/init/src/logging.rs`) packs replies with the `encode_*`
//! functions, tracks the names it must send again and decides its release
//! on them and on the history entries still unsent ([`NameResend`]);
//! real-logd (`services/logd/src/handover.rs`) decodes replies with
//! [`decode`] and retries its release with [`retry_within`]. The
//! wire format is specified in
//! [handover-protocol.md](../../docs/handover-protocol.md).

use core::fmt::Write;

use ipc::log_flush::{FLUSH_DENIED, FlushAnswer};
use ipc::log_labels::{
    CRASH_ORIGIN, HANDOVER_PULL, HANDOVER_RELEASE, LOG_FLUSH, LOG_SUBSCRIBE, OPEN_SESSION,
    QUERY_HISTORY, QUERY_ORIGIN, QUERY_SLOT_IDENTITY, QUERY_SLOTS, RESET_SESSIONS,
    SESSION_NOT_SERVED, SINK_LIST, SINK_SET, served_on,
};
use ipc::log_query::{
    CrashOrigin, QUERY_DENIED, QUERY_STALE, QUERY_VERSION_MISMATCH, crash_origin_reply,
    decode_crash_origin_request,
};
use ipc::log_record::RECORD_MAX_BYTES;
use ipc::stream_labels::{length_bits, level_bits, level_of};
use ipc::{IpcMessage, LOG_LABELS_VERSION};
use syscall_abi::MSG_DATA_WORDS_MAX;

use crate::{BoundedStr, LINE_BUF_SIZE};

/// `HANDOVER_PULL` reply status: more chunks follow.
pub const REPLY_MORE: u64 = 0;
/// `HANDOVER_PULL` reply status: no more data. Does not end init-logd.
pub const REPLY_DONE: u64 = 1;

/// Chunk kind in `word(0)`: header (`word(1)` = total history entries pushed,
/// `word(2)` = active slot count).
pub const KIND_HEADER: u64 = 1;
/// Chunk kind in `word(0)`: one slot (`word(1)` = badge, `word(2)` = name
/// length, `word(3)` = the instance number of the name
/// ([`crate::instance`]), name bytes from word [`SLOT_NAME_WORD`]).
pub const KIND_SLOT: u64 = 2;
/// Chunk kind in `word(0)`: one history line (`word(1)` = badge, `word(2)` =
/// stamp microseconds, `word(3)` = byte length, line bytes from word
/// [`LINE_BYTES_WORD`]; the line's level rides the reply label's level field,
/// as on a `STREAM_BYTES` label).
pub const KIND_LINE: u64 = 3;
/// Chunk kind in `word(0)`: one history record (`word(1)` = badge, `word(2)`
/// = stamp microseconds, `word(3)` = byte length, the record's payload
/// (`ipc::log_record`) from word [`RECORD_BYTES_WORD`]; the record's level
/// rides the reply label's level field, as on a `STREAM_RECORD` label).
pub const KIND_RECORD: u64 = 4;
/// Chunk kind in `word(0)`: the count of one name init-logd numbered
/// (`word(1)` = the number its last instance took, `word(2)` = name length,
/// name bytes from word [`COUNT_NAME_WORD`]), so real-logd's numbering of the
/// name continues init-logd's ([`crate::instance::NameCounters::observe`]).
pub const KIND_COUNT: u64 = 5;
/// Chunk kind in `word(0)`: init-logd's overflow counter (`word(1)` = the
/// number it gave last, [`crate::instance::NameCounters::overflow`]).
pub const KIND_OVERFLOW: u64 = 6;

/// First data word of a `SLOT` chunk's inline name bytes.
pub const SLOT_NAME_WORD: usize = 4;
/// First data word of a `COUNT` chunk's inline name bytes.
pub const COUNT_NAME_WORD: usize = 3;
/// First data word of a `LINE` chunk's inline line bytes.
pub const LINE_BYTES_WORD: usize = 4;
/// First data word of a `RECORD` chunk's payload.
pub const RECORD_BYTES_WORD: usize = 4;

// A record of the longest length fits a `RECORD` chunk whole, so the handover
// never clips one.
const _: () = assert!(RECORD_MAX_BYTES <= (MSG_DATA_WORDS_MAX - RECORD_BYTES_WORD) * 8);

/// The badge of the SEND real-logd drives the handover through: svcmgr
/// derives it unbadged from the master log endpoint, while every log
/// sender's SEND carries a nonzero badge (`ipc::log_badges`).
pub const HANDOVER_SENDER_BADGE: u64 = 0;

/// Whether a request that arrived with badge `badge` may drive the handover
/// (`HANDOVER_PULL`, `HANDOVER_RELEASE`): only real-logd's unbadged SEND
/// may, so a log sender can neither pull the drain nor end init-logd. Any
/// other sender's handover label is refused [`HANDOVER_REFUSED`]
/// ([`unserved_reply`]).
#[must_use]
pub const fn drives_handover(badge: u64) -> bool
{
    badge == HANDOVER_SENDER_BADGE
}

/// The retry hint init-logd gives a flush once real-logd's drain has begun
/// ([`unserved_reply`]): real-logd's owner thread takes the endpoint's calls
/// within the handover, milliseconds away.
pub const DRAINING_FLUSH_RETRY_MS: u32 = 10;

/// init-logd's answer to a request on the master log endpoint that it does
/// not serve: any label but the stream labels, and the handover labels on
/// real-logd's SEND (`services/logd/docs/handover-protocol.md` § Answers
/// before the release). Each of logd's protocols gets the answer it reads
/// as a refusal, never the empty reply that reads as success in every one:
///
/// * `QUERY_SLOTS`, `QUERY_HISTORY`, `QUERY_ORIGIN`, `QUERY_SLOT_IDENTITY` and `LOG_SUBSCRIBE`,
///   and `SINK_LIST` and `SINK_SET`: `QUERY_DENIED` on a badge logd does not serve the label on,
///   `QUERY_VERSION_MISMATCH` for another version, and otherwise
///   `QUERY_STALE`, which a follower reads as the end of the logd instance it
///   reached and subscribes again.
/// * `LOG_FLUSH`: `FLUSH_DENIED` on a badge that is not a client badge
///   carrying `LOG_FLUSH_AUTHORITY`,
///   the request's own refusal for one that does not decode, and otherwise,
///   before `drain_begun` (real-logd's first `HANDOVER_PULL` or
///   `HANDOVER_RELEASE`), `FLUSHED`, the answer that holds: init-logd
///   writes each line it takes before it answers the sender, and holds no
///   persistent store. Once the drain has begun real-logd may have opened its
///   sinks and its persistent store, which only it ends or reopens, so the
///   answer is `FLUSH_PENDING` with token 0, which no logd issues, and a
///   retry hint of [`DRAINING_FLUSH_RETRY_MS`]: the client asks again, for a
///   new flush, until real-logd's owner thread takes the call, so real-logd
///   marks the token itself.
/// * `HANDOVER_PULL` and `HANDOVER_RELEASE`: [`HANDOVER_REFUSED`].
/// * `OPEN_SESSION` and `RESET_SESSIONS`: `SESSION_NOT_SERVED`, which a
///   session minter reads as no logd serving it yet, and asks again.
/// * `CRASH_ORIGIN`: `QUERY_DENIED` on a badge that is no crash report's,
///   `QUERY_VERSION_MISMATCH` for another version, and otherwise the system's
///   origin, the answer that holds: every sender init-logd receives from is on
///   the master log endpoint.
/// * Any other label, `GET_LOG_CAP` included, the empty reply: no protocol
///   is spoken with it, and `GET_LOG_CAP`'s caller finds no capability in it.
#[must_use]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "`drain_begun` is the one fact of init-logd's loop the answer turns on, named and \
              documented here"
)]
pub fn unserved_reply(drain_begun: bool, msg: &IpcMessage) -> IpcMessage
{
    match msg.label & STATUS_MASK
    {
        label @ (QUERY_SLOTS | QUERY_HISTORY | QUERY_ORIGIN | QUERY_SLOT_IDENTITY
        | LOG_SUBSCRIBE | SINK_LIST | SINK_SET) => query_refusal(label, msg),
        LOG_FLUSH =>
        {
            if !served_on(LOG_FLUSH, msg.badge)
            {
                return ipc::log_flush::refusal(FLUSH_DENIED);
            }
            match ipc::log_flush::decode_request(msg)
            {
                Ok(_) if drain_begun => FlushAnswer::Pending {
                    token: 0,
                    retry_ms: DRAINING_FLUSH_RETRY_MS,
                }
                .reply(),
                Ok(request) => FlushAnswer::Flushed {
                    token: request.token.unwrap_or(0),
                }
                .reply(),
                Err(status) => ipc::log_flush::refusal(status),
            }
        }
        HANDOVER_PULL | HANDOVER_RELEASE => IpcMessage::new(HANDOVER_REFUSED),
        OPEN_SESSION | RESET_SESSIONS => IpcMessage::new(SESSION_NOT_SERVED),
        CRASH_ORIGIN if !served_on(CRASH_ORIGIN, msg.badge) =>
        {
            ipc::log_query::refusal(QUERY_DENIED)
        }
        CRASH_ORIGIN => decode_crash_origin_request(msg)
            .map_or_else(ipc::log_query::refusal, |()| {
                crash_origin_reply(&CrashOrigin::System)
            }),
        _ => IpcMessage::new(0),
    }
}

/// The refusal of a request of `label`, one of the `ipc::log_query`
/// statuses' labels: as logd refuses it (`log_labels::served_on`), and
/// `QUERY_STALE` where logd would serve it.
fn query_refusal(label: u64, msg: &IpcMessage) -> IpcMessage
{
    let status = if !served_on(label, msg.badge)
    {
        QUERY_DENIED
    }
    else if msg.word(0) != u64::from(LOG_LABELS_VERSION)
    {
        QUERY_VERSION_MISMATCH
    }
    else
    {
        QUERY_STALE
    };
    ipc::log_query::refusal(status)
}

/// `HANDOVER_RELEASE` reply status: released; init-logd exits.
pub const RELEASE_ACK: u64 = 0;
/// `HANDOVER_RELEASE` reply status: a display name changed after its slot was
/// sent, or the history holds an entry the drain has not sent (one taken
/// after the last `DONE`); init-logd keeps serving and real-logd pulls again
/// before releasing.
pub const RELEASE_PENDING: u64 = 1;

/// `HANDOVER_PULL` and `HANDOVER_RELEASE` reply status: refused, to a sender
/// that does not drive the handover ([`drives_handover`]). It is neither a
/// chunk's status nor a release's, so no caller reads it as either.
pub const HANDOVER_REFUSED: u64 = 2;

/// Number of times init-logd answers `HANDOVER_RELEASE` with
/// [`RELEASE_PENDING`] before it acknowledges regardless, so a sender that
/// keeps registering names or logging cannot hold the handover open. Real-logd issues at
/// most `MAX_RELEASE_DEFERRALS + 1` pull-and-release rounds, the last of which
/// init-logd acknowledges.
pub const MAX_RELEASE_DEFERRALS: u32 = 8;

/// Mask selecting a reply's status code; the bits above carry an inline byte
/// length on `SLOT`, `LINE`, `RECORD`, and `COUNT` chunks.
const STATUS_MASK: u64 = 0xFFFF;

/// One decoded `HANDOVER_PULL` reply chunk.
#[derive(Debug, PartialEq, Eq)]
pub enum Chunk<'a>
{
    /// The informational first chunk.
    Header,
    /// One sender slot: its badge, display name, and the name's instance
    /// number.
    Slot
    {
        /// Sender badge (the kernel-delivered identity on every IPC).
        badge: u64,
        /// Display name, clipped to the carried payload.
        name: &'a [u8],
        /// The instance number init-logd gave the name.
        instance: u32,
    },
    /// One history line: its sender badge, stamp microseconds, level, and
    /// bytes.
    Line
    {
        /// Sender badge at receipt time.
        badge: u64,
        /// The stamp in microseconds since boot (the history entry's).
        us: u64,
        /// The line's level, an `ipc::stream_labels::LEVEL_*` code
        /// (`level_of` the reply label).
        level: u64,
        /// Line bytes (no trailing `\n`), clipped to the carried payload.
        bytes: &'a [u8],
    },
    /// One history record: its sender badge, stamp microseconds, level, and
    /// payload. The payload is the peer's: the receiver checks it with
    /// `ipc::log_record::Record::decode` before it stores it.
    Record
    {
        /// Sender badge at receipt time.
        badge: u64,
        /// The stamp in microseconds since boot (the history entry's).
        us: u64,
        /// The record's level, an `ipc::stream_labels::LEVEL_*` code
        /// (`level_of` the reply label).
        level: u64,
        /// The record's payload, clipped to the carried payload.
        bytes: &'a [u8],
    },
    /// The count of one name init-logd numbered.
    Count
    {
        /// The stored name, clipped to the carried payload.
        name: &'a [u8],
        /// The number the name's last instance took.
        count: u32,
    },
    /// init-logd's overflow counter: the number it gave last.
    Overflow
    {
        /// The number, 0 when it gave none.
        last: u32,
    },
    /// An unknown kind, a `SLOT`, `LINE`, `RECORD`, or `COUNT` chunk with no
    /// inline payload words, or a `SLOT`, `COUNT`, or `OVERFLOW` chunk whose
    /// number does not fit a `u32`, which no encoder writes; the receiver
    /// skips it.
    Skip,
}

/// Decode one `HANDOVER_PULL` reply.
///
/// The declared name or line length is the peer's word and is not trusted:
/// the returned bytes are clipped to the payload the message carries, however
/// large the declared length.
#[must_use]
pub fn decode(reply: &IpcMessage) -> Chunk<'_>
{
    match reply.word(0)
    {
        KIND_HEADER => Chunk::Header,
        KIND_SLOT => match (
            inline_bytes(reply, SLOT_NAME_WORD, reply.word(2)),
            u32::try_from(reply.word(3)),
        )
        {
            (Some(name), Ok(instance)) => Chunk::Slot {
                badge: reply.word(1),
                name,
                instance,
            },
            _ => Chunk::Skip,
        },
        KIND_LINE =>
        {
            inline_bytes(reply, LINE_BYTES_WORD, reply.word(3)).map_or(Chunk::Skip, |bytes| {
                Chunk::Line {
                    badge: reply.word(1),
                    us: reply.word(2),
                    level: level_of(reply.label),
                    bytes,
                }
            })
        }
        KIND_RECORD =>
        {
            inline_bytes(reply, RECORD_BYTES_WORD, reply.word(3)).map_or(Chunk::Skip, |bytes| {
                Chunk::Record {
                    badge: reply.word(1),
                    us: reply.word(2),
                    level: level_of(reply.label),
                    bytes,
                }
            })
        }
        KIND_COUNT => match (
            inline_bytes(reply, COUNT_NAME_WORD, reply.word(2)),
            u32::try_from(reply.word(1)),
        )
        {
            (Some(name), Ok(count)) => Chunk::Count { name, count },
            _ => Chunk::Skip,
        },
        KIND_OVERFLOW =>
        {
            u32::try_from(reply.word(1)).map_or(Chunk::Skip, |last| Chunk::Overflow { last })
        }
        _ => Chunk::Skip,
    }
}

/// Encode the `HEADER` chunk: `total` history entries ever pushed and
/// `active` occupied slots.
#[must_use]
pub fn encode_header(total: u64, active: u64) -> IpcMessage
{
    IpcMessage::builder(REPLY_MORE)
        .word(0, KIND_HEADER)
        .word(1, total)
        .word(2, active)
        .build()
}

/// Encode one `SLOT` chunk: the sender `badge`, its display name and the
/// name's `instance` number. A name longer than the message's payload area
/// past [`SLOT_NAME_WORD`] is clipped to it, and the declared length (word 2
/// and the label's upper bits) is the clipped length.
#[must_use]
#[expect(
    clippy::large_stack_frames,
    reason = "the builder (568 B) and the `IpcMessage` it returns by value (568 B); on its \
              caller's stack, 16 KiB at the smallest (init's)"
)]
pub fn encode_slot(badge: u64, name: &[u8], instance: u32) -> IpcMessage
{
    let name = clip_to_payload(name, SLOT_NAME_WORD);
    IpcMessage::builder(with_length(REPLY_MORE, name.len()))
        .word(0, KIND_SLOT)
        .word(1, badge)
        .word(2, name.len() as u64)
        .word(3, u64::from(instance))
        .bytes(SLOT_NAME_WORD, name)
        .build()
}

/// Encode one `COUNT` chunk: the stored `name` and the number its last
/// instance took. A name longer than the payload area past
/// [`COUNT_NAME_WORD`] is clipped to it, as in [`encode_slot`].
#[must_use]
pub fn encode_count(name: &[u8], count: u32) -> IpcMessage
{
    let name = clip_to_payload(name, COUNT_NAME_WORD);
    IpcMessage::builder(with_length(REPLY_MORE, name.len()))
        .word(0, KIND_COUNT)
        .word(1, u64::from(count))
        .word(2, name.len() as u64)
        .bytes(COUNT_NAME_WORD, name)
        .build()
}

/// Encode the `OVERFLOW` chunk: `last`, the number init-logd's overflow
/// counter gave last.
#[must_use]
pub fn encode_overflow(last: u32) -> IpcMessage
{
    IpcMessage::builder(REPLY_MORE)
        .word(0, KIND_OVERFLOW)
        .word(1, u64::from(last))
        .build()
}

/// Encode one `LINE` chunk of a line at `level` (an
/// `ipc::stream_labels::LEVEL_*` code). Line bytes past the message's payload
/// area after [`LINE_BYTES_WORD`] are clipped, and the declared length is the
/// clipped length.
#[must_use]
#[expect(
    clippy::large_stack_frames,
    reason = "the builder (568 B) and the `IpcMessage` it returns by value (568 B); on its \
              caller's stack, 16 KiB at the smallest (init's)"
)]
pub fn encode_line(badge: u64, us: u64, level: u64, line: &[u8]) -> IpcMessage
{
    let line = clip_to_payload(line, LINE_BYTES_WORD);
    let label = with_length(REPLY_MORE, line.len()) | level_bits(level);
    IpcMessage::builder(label)
        .word(0, KIND_LINE)
        .word(1, badge)
        .word(2, us)
        .word(3, line.len() as u64)
        .bytes(LINE_BYTES_WORD, line)
        .build()
}

/// Encode one `RECORD` chunk of a record at `level` (an
/// `ipc::stream_labels::LEVEL_*` code). `record` is a payload
/// `ipc::log_record` accepted, which the payload area after
/// [`RECORD_BYTES_WORD`] holds whole; a longer one is clipped, and the
/// receiver then refuses it.
#[must_use]
#[expect(
    clippy::large_stack_frames,
    reason = "the builder (568 B) and the `IpcMessage` it returns by value (568 B); on its \
              caller's stack, 16 KiB at the smallest (init's)"
)]
pub fn encode_record(badge: u64, us: u64, level: u64, record: &[u8]) -> IpcMessage
{
    let record = clip_to_payload(record, RECORD_BYTES_WORD);
    let label = with_length(REPLY_MORE, record.len()) | level_bits(level);
    IpcMessage::builder(label)
        .word(0, KIND_RECORD)
        .word(1, badge)
        .word(2, us)
        .word(3, record.len() as u64)
        .bytes(RECORD_BYTES_WORD, record)
        .build()
}

/// Encode the terminal `DONE` reply (no data words).
#[must_use]
pub fn encode_done() -> IpcMessage
{
    IpcMessage::new(REPLY_DONE)
}

/// Bound, in milliseconds, on each of real-logd's handover calls
/// (`HANDOVER_PULL` and `HANDOVER_RELEASE`), the wait for a receiver and for
/// its reply together. A restarted logd is minted the handover SEND until
/// procmgr reports init reaped, which follows init-logd's exit by the reap's
/// own steps; a logd started in between calls an endpoint no thread receives
/// on (its own owner thread waits behind its gate), and the bound ends
/// that call. A tuning bound: it bounds no capacity. It is long enough that
/// init-logd, which answers each call after the lines queued ahead of it,
/// answers within it on a loaded system; a call that runs out ends the drain
/// as a failed call does ([handover-protocol.md](../../docs/handover-protocol.md)
/// § Failure modes).
pub const HANDOVER_CALL_TIMEOUT_MS: u32 = 1_000;

/// Wall-clock budget, in microseconds, real-logd spends retrying a
/// `HANDOVER_RELEASE` call that fails before it leaves init-logd serving.
/// Time-based, not an attempt count, so a loaded system that runs each
/// attempt slowly gets the same window as an idle one. A tuning bound: it
/// bounds no capacity, and running out costs only the benign hold
/// [handover-protocol.md](../../docs/handover-protocol.md) § Failure modes
/// describes.
pub const RELEASE_RETRY_BUDGET_US: u64 = 1_000_000;

/// Call `attempt` until it returns `Some`, or until `budget_us` microseconds
/// have passed since the first call, by the clock `now_us`; `between` runs
/// after each failed attempt (real-logd yields there). The first attempt is
/// always made, and a clock that cannot be read (`None`) ends the retry as a
/// spent budget would, so a failing clock cannot make it unbounded. Returns
/// the successful attempt's value, or `None` once the budget is spent.
#[must_use]
pub fn retry_within<T>(
    budget_us: u64,
    mut now_us: impl FnMut() -> Option<u64>,
    mut attempt: impl FnMut() -> Option<T>,
    mut between: impl FnMut(),
) -> Option<T>
{
    let start = now_us();
    loop
    {
        if let Some(v) = attempt()
        {
            return Some(v);
        }
        let (Some(start), Some(now)) = (start, now_us())
        else
        {
            return None;
        };
        if now.saturating_sub(start) >= budget_us
        {
            return None;
        }
        between();
    }
}

/// `bytes`, clipped to the payload area from data word `start_word` to the
/// end of the message.
fn clip_to_payload(bytes: &[u8], start_word: usize) -> &[u8]
{
    let room = MSG_DATA_WORDS_MAX
        .saturating_sub(start_word)
        .saturating_mul(8);
    bytes.get(..room).unwrap_or(bytes)
}

/// `status` with an inline byte length packed into the label's length field
/// (the stream-protocol convention, `ipc::stream_labels::length_bits`).
fn with_length(status: u64, len: usize) -> u64
{
    status | length_bits(len)
}

/// Whether a `HANDOVER_PULL` reply label carries [`REPLY_DONE`], ignoring the
/// length bits packed above the status.
#[must_use]
pub fn is_done(label: u64) -> bool
{
    label & STATUS_MASK == REPLY_DONE
}

/// Whether a `HANDOVER_RELEASE` reply label carries [`RELEASE_PENDING`].
#[must_use]
pub fn is_release_pending(label: u64) -> bool
{
    label & STATUS_MASK == RELEASE_PENDING
}

/// How real-logd's `HANDOVER_RELEASE` ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Release
{
    /// Init-logd acknowledged and exits.
    Acked,
    /// Init-logd has names or history entries to send and keeps serving; pull
    /// again.
    Pending,
    /// The last attempt ran out of [`HANDOVER_CALL_TIMEOUT_MS`]: init-logd
    /// may have taken it and answered after the expiry, either way, or not
    /// have taken it yet, so it may still be serving.
    Unanswered,
    /// The attempts failed otherwise: no release reached init-logd.
    Unreached,
}

/// The outcome of a release whose attempts returned `delivered`, the
/// reply label of the delivered one, or `None` when none was, the last
/// attempt then having failed with `last_err`.
#[must_use]
pub fn release_outcome(delivered: Option<u64>, last_err: i64) -> Release
{
    match delivered
    {
        Some(label) if is_release_pending(label) => Release::Pending,
        Some(_) => Release::Acked,
        None if last_err == syscall_abi::SyscallError::WouldBlock as i64 => Release::Unanswered,
        None => Release::Unreached,
    }
}

/// Run the handover's pull-and-release rounds, at most
/// `MAX_RELEASE_DEFERRALS + 1` of them: `pull` drains init-logd and returns
/// whether init-logd answered any of its calls, and `release` sends the
/// release. The rounds end on an acknowledged or unreached release, and go
/// on after a deferred one. After an unanswered release they go on while
/// init-logd still answers: a pull it answers shows it serving, a deferral
/// or a release it never took, so the release is sent again; a pull it does
/// not answer shows it gone, having taken the release, or unreachable.
pub fn run_rounds(mut pull: impl FnMut() -> bool, mut release: impl FnMut() -> Release)
{
    let mut unanswered = false;
    for _ in 0..=MAX_RELEASE_DEFERRALS
    {
        let answered = pull();
        if unanswered && !answered
        {
            return;
        }
        match release()
        {
            Release::Pending => unanswered = false,
            Release::Unanswered => unanswered = true,
            Release::Acked | Release::Unreached => return,
        }
    }
}

/// The payload bytes from data word `start_word`, at most `declared_len` of
/// them; `None` when the message carries no word at or past `start_word`.
fn inline_bytes(reply: &IpcMessage, start_word: usize, declared_len: u64) -> Option<&[u8]>
{
    let bytes = reply.data_bytes();
    let start = start_word.checked_mul(8)?;
    if start >= bytes.len()
    {
        return None;
    }
    let len = usize::try_from(declared_len).unwrap_or(usize::MAX);
    let end = start.saturating_add(len).min(bytes.len());
    bytes.get(start..end)
}

/// init-logd's record of slots whose display name changed after the handover
/// began, which it must send again before it releases, and of the releases it
/// has deferred.
///
/// The handover sends every slot once, before the history entries; a sender that
/// registers or changes its name after that (during the history drain, or
/// between `DONE` and `HANDOVER_RELEASE`) would otherwise reach real-logd with
/// no name. A line taken between `DONE` and `HANDOVER_RELEASE` is in the
/// history but in no chunk sent, so the release is deferred for it too
/// ([`Self::release_status`]). `N` is init-logd's slot-table size.
pub struct NameResend<const N: usize>
{
    started: bool,
    pending: [bool; N],
    deferrals: u32,
}

impl<const N: usize> NameResend<N>
{
    /// No handover in progress, nothing pending.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            started: false,
            pending: [false; N],
            deferrals: 0,
        }
    }

    /// Mark the handover as begun (the header chunk was sent). Name changes
    /// before this need no resend: the slot pass that follows carries them.
    pub fn start(&mut self)
    {
        self.started = true;
    }

    /// Record that slot `slot`'s display name changed. Ignored before
    /// [`Self::start`] and for an index outside the table.
    pub fn note_name_change(&mut self, slot: usize)
    {
        if self.started
            && let Some(p) = self.pending.get_mut(slot)
        {
            *p = true;
        }
    }

    /// Take the lowest-indexed slot still to be sent again.
    pub fn take_next(&mut self) -> Option<usize>
    {
        let (slot, pending) = self.pending.iter_mut().enumerate().find(|(_, p)| **p)?;
        *pending = false;
        Some(slot)
    }

    /// The status to answer `HANDOVER_RELEASE` with, `unsent_entries` being
    /// the history entries the drain has still to send
    /// (`HistoryRing::unread`): [`RELEASE_PENDING`] while a slot or an entry
    /// is still to be sent and fewer than [`MAX_RELEASE_DEFERRALS`] releases
    /// were deferred, else [`RELEASE_ACK`]. An acknowledgement with entries
    /// unsent is the bound's: those lines were written to the console and
    /// reach no history real-logd serves, and init-logd says so
    /// ([`unsent_text`]).
    pub fn release_status(&mut self, unsent_entries: u64) -> u64
    {
        if (self.pending.contains(&true) || unsent_entries != 0)
            && self.deferrals < MAX_RELEASE_DEFERRALS
        {
            // Below `MAX_RELEASE_DEFERRALS` here, so the count cannot wrap.
            self.deferrals = self.deferrals.saturating_add(1);
            RELEASE_PENDING
        }
        else
        {
            RELEASE_ACK
        }
    }
}

/// The text of init-logd's line saying that it acknowledged the release with
/// `unsent` history entries its drain had not sent, its deferrals spent
/// ([`NameResend::release_status`]).
#[must_use]
pub fn unsent_text(unsent: u64) -> BoundedStr<LINE_BUF_SIZE>
{
    let mut text = BoundedStr::new();
    let _ = write!(
        text,
        "handover: {unsent} history entries not sent, the release acknowledged after \
         {MAX_RELEASE_DEFERRALS} deferrals"
    );
    text
}

impl<const N: usize> Default for NameResend<N>
{
    fn default() -> Self
    {
        Self::new()
    }
}

#[cfg(test)]
mod tests
{
    use ipc::log_labels::authority_badge;

    /// Defect caught: init-logd served `HANDOVER_PULL` and
    /// `HANDOVER_RELEASE` whatever the sender's badge, so a log sender could
    /// pull the drain or end init-logd.
    #[test]
    fn only_the_unbadged_handover_send_drives_the_handover()
    {
        assert!(super::drives_handover(0));
        for badge in [
            ipc::log_badges::LOG_BADGE_INIT,
            ipc::log_badges::LOG_BADGE_PROCMGR,
            ipc::log_badges::LOG_BADGE_FIRST_CHILD,
            u64::MAX,
        ]
        {
            assert!(!super::drives_handover(badge));
        }
    }

    /// `msg` as received with `badge`.
    fn badged(mut msg: ipc::IpcMessage, badge: u64) -> ipc::IpcMessage
    {
        msg.badge = badge;
        msg
    }

    /// Defect caught: init-logd answered every label it does not serve with
    /// the empty reply, which reads as success in each of logd's protocols,
    /// so an external sink whose `LOG_SUBSCRIBE` reached it before the
    /// handover read a subscription with no token and stopped following.
    #[test]
    fn init_logd_refuses_a_query_it_does_not_serve_as_stale()
    {
        use ipc::log_labels::{LOG_FOLLOW_AUTHORITY, LOG_QUERY_AUTHORITY, QUERY_HISTORY};
        use ipc::log_query::{
            QUERY_DENIED, QUERY_STALE, QUERY_VERSION_MISMATCH, Subscribed, reply_status,
            slots_request, subscribe_request,
        };

        for badge in [
            authority_badge(LOG_FOLLOW_AUTHORITY),
            authority_badge(LOG_QUERY_AUTHORITY),
        ]
        {
            let reply = super::unserved_reply(false, &badged(subscribe_request(5), badge));
            assert_eq!(Subscribed::decode(&reply).err(), Some(QUERY_STALE));
            let reply = super::unserved_reply(false, &badged(slots_request(None), badge));
            assert_eq!(reply_status(reply.label), QUERY_STALE);
            let history = ipc::IpcMessage::builder(QUERY_HISTORY)
                .word(0, u64::from(ipc::LOG_LABELS_VERSION))
                .build();
            let reply = super::unserved_reply(false, &badged(history, badge));
            assert_eq!(reply_status(reply.label), QUERY_STALE);
        }
        let reply = super::unserved_reply(
            false,
            &badged(subscribe_request(5), ipc::log_badges::LOG_BADGE_FIRST_CHILD),
        );
        assert_eq!(Subscribed::decode(&reply).err(), Some(QUERY_DENIED));
        let other = ipc::IpcMessage::builder(ipc::log_labels::QUERY_SLOTS)
            .word(0, u64::from(ipc::LOG_LABELS_VERSION) + 1)
            .build();
        let reply =
            super::unserved_reply(false, &badged(other, authority_badge(LOG_QUERY_AUTHORITY)));
        assert_eq!(reply_status(reply.label), QUERY_VERSION_MISMATCH);
    }

    #[test]
    fn init_logd_refuses_sink_control_as_stale()
    {
        use ipc::log_control::{decode_list_reply, list_request};
        use ipc::log_labels::{LOG_CONTROL_AUTHORITY, LOG_QUERY_AUTHORITY, SINK_SET};
        use ipc::log_query::{QUERY_DENIED, QUERY_STALE, reply_status};

        let reply = super::unserved_reply(
            false,
            &badged(list_request(0), authority_badge(LOG_CONTROL_AUTHORITY)),
        );
        assert_eq!(decode_list_reply(&reply).err(), Some(QUERY_STALE));
        let reply = super::unserved_reply(
            false,
            &badged(list_request(0), authority_badge(LOG_QUERY_AUTHORITY)),
        );
        assert_eq!(decode_list_reply(&reply).err(), Some(QUERY_DENIED));
        let set = ipc::IpcMessage::builder(SINK_SET)
            .word(0, u64::from(ipc::LOG_LABELS_VERSION))
            .build();
        let reply =
            super::unserved_reply(false, &badged(set, authority_badge(LOG_CONTROL_AUTHORITY)));
        assert_eq!(reply_status(reply.label), QUERY_STALE);
    }

    /// init-logd writes each line it takes before it answers, so a flush it
    /// answers is flushed; a request logd refuses, it refuses the same way.
    #[test]
    fn init_logd_answers_an_authorised_flush_flushed()
    {
        use ipc::log_flush::{
            FLUSH_DENIED, FLUSH_INVALID, FLUSH_VERSION_MISMATCH, Flush, FlushAnswer, request,
        };
        use ipc::log_labels::{LOG_FLUSH, LOG_FLUSH_AUTHORITY, LOG_QUERY_AUTHORITY};

        for kind in [Flush::Barrier, Flush::OrderlyEnd, Flush::Resume]
        {
            let reply = super::unserved_reply(
                false,
                &badged(request(None, kind), authority_badge(LOG_FLUSH_AUTHORITY)),
            );
            assert_eq!(
                FlushAnswer::decode(&reply),
                Ok(FlushAnswer::Flushed { token: 0 })
            );
            let reply = super::unserved_reply(
                false,
                &badged(request(Some(7), kind), authority_badge(LOG_FLUSH_AUTHORITY)),
            );
            assert_eq!(
                FlushAnswer::decode(&reply),
                Ok(FlushAnswer::Flushed { token: 7 })
            );
        }
        let reply = super::unserved_reply(
            false,
            &badged(
                request(None, Flush::Barrier),
                authority_badge(LOG_QUERY_AUTHORITY),
            ),
        );
        assert_eq!(FlushAnswer::decode(&reply), Err(FLUSH_DENIED));
        let other = ipc::IpcMessage::builder(LOG_FLUSH)
            .word(0, u64::from(ipc::LOG_LABELS_VERSION) + 1)
            .build();
        let reply =
            super::unserved_reply(false, &badged(other, authority_badge(LOG_FLUSH_AUTHORITY)));
        assert_eq!(FlushAnswer::decode(&reply), Err(FLUSH_VERSION_MISMATCH));
        let unknown = ipc::IpcMessage::builder(LOG_FLUSH)
            .word(0, u64::from(ipc::LOG_LABELS_VERSION))
            .word(1, 8)
            .build();
        let reply = super::unserved_reply(
            false,
            &badged(unknown, authority_badge(LOG_FLUSH_AUTHORITY)),
        );
        assert_eq!(FlushAnswer::decode(&reply), Err(FLUSH_INVALID));
    }

    /// Defect caught: an orderly end or a resume init-logd answered `FLUSHED`
    /// while real-logd, past the drain's start, held the persistent store
    /// open, so the end cleared nothing and the next boot showed an ordered
    /// shutdown as a failure's lines; and a deferred flush asked again with
    /// the request's token or 0, which real-logd answered `FLUSHED` at once.
    #[test]
    fn init_logd_defers_a_flush_once_the_drain_has_begun()
    {
        use ipc::log_flush::{FLUSH_DENIED, Flush, FlushAnswer, request};
        use ipc::log_labels::{LOG_FLUSH_AUTHORITY, LOG_QUERY_AUTHORITY};

        for kind in [Flush::Barrier, Flush::OrderlyEnd, Flush::Resume]
        {
            for token in [None, Some(7)]
            {
                let reply = super::unserved_reply(
                    true,
                    &badged(request(token, kind), authority_badge(LOG_FLUSH_AUTHORITY)),
                );
                assert_eq!(
                    FlushAnswer::decode(&reply),
                    Ok(FlushAnswer::Pending {
                        token: 0,
                        retry_ms: super::DRAINING_FLUSH_RETRY_MS
                    })
                );
                // The client's next call is a new flush, which real-logd
                // marks with a token of its own, not one it reads as flushed.
                let mut next = None;
                ipc::log_flush::wait(
                    1000,
                    kind,
                    || 0,
                    |req, _| {
                        let first = next.is_none();
                        next = Some(ipc::log_flush::decode_request(req));
                        first.then_some(reply)
                    },
                    |_| {},
                );
                assert_eq!(
                    next,
                    Some(Ok(ipc::log_flush::FlushRequest { token: None, kind }))
                );
            }
        }
        let reply = super::unserved_reply(
            true,
            &badged(
                request(None, Flush::OrderlyEnd),
                authority_badge(LOG_QUERY_AUTHORITY),
            ),
        );
        assert_eq!(FlushAnswer::decode(&reply), Err(FLUSH_DENIED));
    }

    /// Defect caught: a session minter's `RESET_SESSIONS` and `OPEN_SESSION`
    /// sent before the handover got the empty reply, which reads
    /// `SESSION_OK`: sessiond took init-logd's answer for a reset with no end
    /// queue, and its sessions' opens failed; and a `QUERY_ORIGIN` or a
    /// `QUERY_SLOT_IDENTITY` got the empty reply, which reads `QUERY_OK`.
    #[test]
    fn init_logd_refuses_a_minter_label_and_an_origin_query()
    {
        use ipc::log_labels::{
            LOG_CONTROL_AUTHORITY, LOG_QUERY_AUTHORITY, MinterRequest, SESSION_MINTER_BADGE,
            SESSION_OK, minter_message,
        };
        use ipc::log_query::{
            QUERY_DENIED, QUERY_OK, QUERY_STALE, origin_request, reply_status,
            slot_identity_request,
        };

        let reset = badged(minter_message(&MinterRequest::Reset), SESSION_MINTER_BADGE);
        let reply = super::unserved_reply(false, &reset);
        assert_eq!(reply.label, SESSION_NOT_SERVED);
        assert_ne!(reply.label, SESSION_OK);
        let open = badged(
            ipc::IpcMessage::new(ipc::log_labels::OPEN_SESSION),
            SESSION_MINTER_BADGE,
        );
        assert_eq!(super::unserved_reply(true, &open).label, SESSION_NOT_SERVED);
        let origin = badged(origin_request(1), authority_badge(LOG_QUERY_AUTHORITY));
        let status = reply_status(super::unserved_reply(false, &origin).label);
        assert_eq!(status, QUERY_STALE);
        assert_ne!(status, QUERY_OK);
        let identity = badged(
            slot_identity_request(1),
            authority_badge(LOG_QUERY_AUTHORITY),
        );
        let status = reply_status(super::unserved_reply(false, &identity).label);
        assert_eq!(status, QUERY_STALE);
        let unserved = badged(
            slot_identity_request(1),
            authority_badge(LOG_CONTROL_AUTHORITY),
        );
        let status = reply_status(super::unserved_reply(false, &unserved).label);
        assert_eq!(status, QUERY_DENIED);
    }

    /// Defect caught: a crash report's `CRASH_ORIGIN` got the empty reply, from
    /// which crashd reads no origin and files a system process's core under no
    /// owner.
    #[test]
    fn init_logd_answers_a_crash_report_the_systems_origin()
    {
        use ipc::log_labels::crash_report_badge;
        use ipc::log_query::{
            QUERY_DENIED, QUERY_VERSION_MISMATCH, crash_origin, crash_origin_request, reply_status,
        };

        let child = ipc::log_badges::LOG_BADGE_FIRST_CHILD;
        let asked = badged(crash_origin_request(), crash_report_badge(child));
        for drain_begun in [false, true]
        {
            assert_eq!(
                crash_origin(&super::unserved_reply(drain_begun, &asked)),
                Some(CrashOrigin::System)
            );
        }
        let other = badged(crash_origin_request(), child);
        let status = reply_status(super::unserved_reply(false, &other).label);
        assert_eq!(status, QUERY_DENIED);
        let old = badged(
            ipc::IpcMessage::new(ipc::log_labels::CRASH_ORIGIN),
            crash_report_badge(child),
        );
        let status = reply_status(super::unserved_reply(false, &old).label);
        assert_eq!(status, QUERY_VERSION_MISMATCH);
    }

    /// Defect caught: a log sender's `HANDOVER_RELEASE` got the empty reply,
    /// which reads `RELEASE_ACK` while init-logd went on serving.
    #[test]
    fn init_logd_refuses_a_senders_handover_label()
    {
        use ipc::log_labels::{GET_LOG_CAP, HANDOVER_PULL, HANDOVER_RELEASE};

        for label in [HANDOVER_PULL, HANDOVER_RELEASE]
        {
            let msg = badged(
                ipc::IpcMessage::new(label),
                ipc::log_badges::LOG_BADGE_FIRST_CHILD,
            );
            let reply = super::unserved_reply(false, &msg);
            assert_eq!(reply.label, super::HANDOVER_REFUSED);
            assert!(!super::is_done(reply.label));
            assert!(!super::is_release_pending(reply.label));
            assert_ne!(reply.label, super::RELEASE_ACK);
            assert_ne!(reply.label & 0xFFFF, super::REPLY_MORE);
        }
        let msg = badged(
            ipc::IpcMessage::new(GET_LOG_CAP),
            ipc::log_badges::LOG_BADGE_FIRST_CHILD,
        );
        let reply = super::unserved_reply(false, &msg);
        assert_eq!(reply.label, 0);
        assert_eq!(reply.caps(), &[] as &[u64]);
    }

    use super::*;
    use ipc::stream_labels::{LEVEL_INFO, LEVEL_WARN};

    /// A `SLOT` chunk whose declared length the test chooses freely, unlike
    /// [`encode_slot`]'s (a malformed or hostile peer).
    fn malformed_slot(badge: u64, declared_len: u64, name: &[u8]) -> IpcMessage
    {
        IpcMessage::builder(REPLY_MORE)
            .word(0, KIND_SLOT)
            .word(1, badge)
            .word(2, declared_len)
            .word(3, 1)
            .bytes(SLOT_NAME_WORD, name)
            .build()
    }

    /// A `LINE` chunk with a freely chosen declared length.
    fn malformed_line(badge: u64, us: u64, declared_len: u64, line: &[u8]) -> IpcMessage
    {
        IpcMessage::builder(REPLY_MORE)
            .word(0, KIND_LINE)
            .word(1, badge)
            .word(2, us)
            .word(3, declared_len)
            .bytes(LINE_BYTES_WORD, line)
            .build()
    }

    #[test]
    fn inline_bytes_from_a_word_past_the_message_is_none()
    {
        let reply = encode_slot(0x1234, b"svctest", 1);
        assert_eq!(
            inline_bytes(&reply, SLOT_NAME_WORD, 7),
            Some(&b"svctest"[..])
        );
        assert_eq!(inline_bytes(&reply, MSG_DATA_WORDS_MAX, 8), None);
        // A word index whose byte offset does not fit a `usize`.
        assert_eq!(inline_bytes(&reply, usize::MAX, 8), None);
    }

    // Defect caught: a slot's instance number lost across the handover, so
    // logd shows a later instance of a name under the first's label.
    #[test]
    fn slot_chunk_round_trips_badge_name_and_instance()
    {
        let reply = encode_slot(0x1234, b"svctest", u32::MAX);
        assert_eq!(ipc::stream_labels::length_of(reply.label), 7);
        assert_eq!(
            decode(&reply),
            Chunk::Slot {
                badge: 0x1234,
                name: b"svctest",
                instance: u32::MAX,
            }
        );
    }

    // Defect caught: init-logd's counts lost across the handover, so logd
    // numbers a name's next instance with a number init-logd already gave.
    #[test]
    fn count_and_overflow_chunks_round_trip()
    {
        let reply = encode_count(b"fatfs", 3);
        assert!(!is_done(reply.label));
        assert_eq!(
            decode(&reply),
            Chunk::Count {
                name: b"fatfs",
                count: 3,
            }
        );
        let long = [b'n'; 600];
        let reply = encode_count(&long, 1);
        let Chunk::Count { name, .. } = decode(&reply)
        else
        {
            panic!("expected a count chunk");
        };
        assert_eq!(name.len(), (MSG_DATA_WORDS_MAX - COUNT_NAME_WORD) * 8);
        assert_eq!(
            decode(&encode_overflow(u32::MAX)),
            Chunk::Overflow { last: u32::MAX }
        );
        // An empty name packs no payload word.
        assert_eq!(decode(&encode_count(b"", 2)), Chunk::Skip);
    }

    // Defect caught: a number word past `u32::MAX` from a malformed peer
    // truncated to a small number, which a later instance would repeat.
    #[test]
    fn a_number_past_u32_is_skipped()
    {
        let slot = IpcMessage::builder(REPLY_MORE)
            .word(0, KIND_SLOT)
            .word(1, 1)
            .word(2, 1)
            .word(3, u64::from(u32::MAX) + 1)
            .bytes(SLOT_NAME_WORD, b"a")
            .build();
        assert_eq!(decode(&slot), Chunk::Skip);
        let count = IpcMessage::builder(REPLY_MORE)
            .word(0, KIND_COUNT)
            .word(1, u64::MAX)
            .word(2, 1)
            .bytes(COUNT_NAME_WORD, b"a")
            .build();
        assert_eq!(decode(&count), Chunk::Skip);
        let overflow = IpcMessage::builder(REPLY_MORE)
            .word(0, KIND_OVERFLOW)
            .word(1, u64::MAX)
            .build();
        assert_eq!(decode(&overflow), Chunk::Skip);
    }

    #[test]
    fn line_chunk_round_trips_badge_timestamp_and_bytes()
    {
        let reply = encode_line(9, 2_742_215, LEVEL_WARN, b"phase=start");
        assert_eq!(ipc::stream_labels::length_of(reply.label), 11);
        assert!(!is_done(reply.label));
        assert_eq!(
            decode(&reply),
            Chunk::Line {
                badge: 9,
                us: 2_742_215,
                level: LEVEL_WARN,
                bytes: b"phase=start",
            }
        );
    }

    #[test]
    fn record_chunk_round_trips_a_record_of_the_longest_length()
    {
        use ipc::log_record::{Record, RecordWriter};
        let mut w = RecordWriter::new(format_args!("reclaim:"));
        w.field_bytes(b"name", &[b'n'; RECORD_MAX_BYTES]);
        assert_eq!(w.as_bytes().len(), RECORD_MAX_BYTES);
        let reply = encode_record(9, 77, LEVEL_WARN, w.as_bytes());
        assert!(!is_done(reply.label));
        let Chunk::Record {
            badge,
            us,
            level,
            bytes,
        } = decode(&reply)
        else
        {
            panic!("expected a record chunk");
        };
        assert_eq!((badge, us, level), (9, 77, LEVEL_WARN));
        assert_eq!(bytes, w.as_bytes());
        let rec = Record::decode(bytes).expect("the record survives the chunk");
        assert_eq!(rec.message(), b"reclaim:");
        let field = rec.fields().next().expect("its field");
        assert_eq!(field.key, b"name");
    }

    // Defect caught: a line's or a record's severity lost or moved to another
    // level across the handover.
    #[test]
    fn each_severity_round_trips_through_line_and_record_chunks()
    {
        let record = ipc::log_record::RecordWriter::new(format_args!("m"));
        for severity in 0..=ipc::stream_labels::LEVEL_DEBUG
        {
            let Chunk::Line { level, .. } = decode(&encode_line(1, 0, severity, b"x"))
            else
            {
                panic!("expected a line chunk");
            };
            assert_eq!(level, severity);
            let Chunk::Record { level, .. } =
                decode(&encode_record(1, 0, severity, record.as_bytes()))
            else
            {
                panic!("expected a record chunk");
            };
            assert_eq!(level, severity);
        }
    }

    #[test]
    fn record_length_past_the_address_space_is_clipped_to_the_payload()
    {
        let reply = IpcMessage::builder(REPLY_MORE)
            .word(0, KIND_RECORD)
            .word(3, u64::MAX)
            .bytes(RECORD_BYTES_WORD, &[0, 0])
            .build();
        let Chunk::Record { bytes, .. } = decode(&reply)
        else
        {
            panic!("expected a record chunk");
        };
        // The zero-padded word is not a record, so the receiver refuses it.
        assert_eq!(bytes.len(), 8);
        ipc::log_record::Record::decode(bytes).unwrap_err();
    }

    #[test]
    fn header_chunk_round_trips()
    {
        let reply = encode_header(110, 14);
        assert_eq!(decode(&reply), Chunk::Header);
        assert_eq!((reply.word(1), reply.word(2)), (110, 14));
        assert!(!is_done(reply.label));
    }

    #[test]
    fn done_reply_ends_the_drain_and_carries_no_chunk()
    {
        let reply = encode_done();
        assert!(is_done(reply.label));
        assert_eq!(decode(&reply), Chunk::Skip);
    }

    #[test]
    fn line_longer_than_the_payload_area_is_clipped_when_encoded()
    {
        let long = [b'x'; 600];
        let reply = encode_line(1, 0, LEVEL_INFO, &long);
        let Chunk::Line { bytes, .. } = decode(&reply)
        else
        {
            panic!("expected a line chunk");
        };
        assert_eq!(bytes.len(), (MSG_DATA_WORDS_MAX - LINE_BYTES_WORD) * 8);
        assert_eq!(reply.word(3), bytes.len() as u64);
    }

    #[test]
    fn a_line_chunk_without_a_level_decodes_at_info()
    {
        let reply = malformed_line(1, 0, 2, b"ok");
        let Chunk::Line { level, .. } = decode(&reply)
        else
        {
            panic!("expected a line chunk");
        };
        assert_eq!(level, LEVEL_INFO);
    }

    #[test]
    fn slot_name_length_past_the_address_space_is_clipped_to_the_payload()
    {
        // `start + len` overflows usize for this declared length.
        let reply = malformed_slot(1, u64::MAX, b"init");
        let Chunk::Slot { name, .. } = decode(&reply)
        else
        {
            panic!("expected a slot chunk");
        };
        // The payload word is zero-padded past the four name bytes.
        assert_eq!(name, b"init\0\0\0\0");
    }

    #[test]
    fn line_length_past_the_address_space_is_clipped_to_the_payload()
    {
        let reply = malformed_line(1, 0, u64::MAX - 3, b"ok");
        let Chunk::Line { bytes, .. } = decode(&reply)
        else
        {
            panic!("expected a line chunk");
        };
        assert_eq!(bytes, b"ok\0\0\0\0\0\0");
    }

    #[test]
    fn slot_chunk_without_payload_words_is_skipped()
    {
        // An empty name packs no payload word, so the message ends at word 4.
        let reply = encode_slot(1, b"", 1);
        assert_eq!(decode(&reply), Chunk::Skip);
    }

    #[test]
    fn unknown_chunk_kind_is_skipped()
    {
        let reply = IpcMessage::builder(REPLY_MORE).word(0, 99).build();
        assert_eq!(decode(&reply), Chunk::Skip);
    }

    #[test]
    fn done_status_is_read_below_the_packed_length()
    {
        assert!(is_done(REPLY_DONE | length_bits(24)));
        assert!(!is_done(REPLY_MORE | length_bits(1)));
    }

    #[test]
    fn release_retry_outlasts_any_attempt_count_until_the_budget_is_spent()
    {
        // A clock that advances 1 us per reading: far more than 64 attempts
        // fit in the budget, and the retry stops once the budget is spent.
        let mut clock = 0u64;
        let mut attempts = 0u32;
        let got: Option<()> = retry_within(
            1000,
            || {
                clock += 1;
                Some(clock)
            },
            || {
                attempts += 1;
                None
            },
            || {},
        );
        assert_eq!(got, None);
        assert!(attempts > 64);
        assert!(clock >= 1000);
    }

    #[test]
    fn release_retry_returns_the_first_delivered_attempt()
    {
        let mut attempts = 0u32;
        let got = retry_within(
            10,
            || Some(0),
            || {
                attempts += 1;
                (attempts == 3).then_some(attempts)
            },
            || {},
        );
        assert_eq!(got, Some(3));
    }

    /// The rounds `run_rounds` makes when init-logd answers the pulls
    /// `pulls` says and the releases `releases` says, in order, as
    /// (pulls made, releases sent).
    fn rounds(pulls: &[bool], releases: &[Release]) -> (usize, usize)
    {
        let (mut p, mut r) = (0, 0);
        run_rounds(
            || {
                p += 1;
                pulls.get(p - 1).copied().unwrap_or(true)
            },
            || {
                r += 1;
                releases.get(r - 1).copied().unwrap_or(Release::Pending)
            },
        );
        (p, r)
    }

    #[test]
    fn a_release_that_runs_out_is_sent_again_while_init_logd_answers()
    {
        // The release timed out after init-logd took it and deferred it:
        // the next pull is answered, so the release goes again and is acked.
        assert_eq!(
            rounds(&[true, true], &[Release::Unanswered, Release::Acked]),
            (2, 2)
        );
    }

    #[test]
    fn a_release_that_runs_out_ends_the_rounds_once_init_logd_is_gone()
    {
        // The release timed out and init-logd exited on it: the next pull
        // goes unanswered and the rounds end without another release.
        assert_eq!(rounds(&[true, false], &[Release::Unanswered]), (2, 1));
    }

    #[test]
    fn an_unanswered_pull_alone_does_not_end_the_rounds()
    {
        // The first drain can fail on a race; the release still goes.
        assert_eq!(rounds(&[false], &[Release::Acked]), (1, 1));
        assert_eq!(
            rounds(&[false, false], &[Release::Pending, Release::Acked]),
            (2, 2)
        );
    }

    #[test]
    fn rounds_end_on_an_unreached_release_and_are_bounded()
    {
        assert_eq!(rounds(&[], &[Release::Unreached]), (1, 1));
        let all = MAX_RELEASE_DEFERRALS as usize + 1;
        assert_eq!(rounds(&[], &[]), (all, all));
        assert_eq!(rounds(&[], &[Release::Unanswered; 16]), (all, all));
    }

    #[test]
    fn a_release_that_ran_out_is_unanswered_and_other_failures_unreached()
    {
        let would_block = syscall_abi::SyscallError::WouldBlock as i64;
        assert_eq!(release_outcome(None, would_block), Release::Unanswered);
        assert_eq!(release_outcome(None, -1), Release::Unreached);
        assert_eq!(release_outcome(Some(RELEASE_PENDING), 0), Release::Pending);
        assert_eq!(
            release_outcome(Some(RELEASE_ACK), would_block),
            Release::Acked
        );
    }

    #[test]
    fn release_retry_makes_one_attempt_on_a_spent_budget()
    {
        let mut attempts = 0u32;
        let got: Option<()> = retry_within(
            0,
            || Some(0),
            || {
                attempts += 1;
                None
            },
            || {},
        );
        assert_eq!((got, attempts), (None, 1));
    }

    #[test]
    fn release_retry_ends_when_the_clock_cannot_be_read()
    {
        let mut attempts = 0u32;
        let got: Option<()> = retry_within(
            u64::MAX,
            || None,
            || {
                attempts += 1;
                None
            },
            || {},
        );
        assert_eq!((got, attempts), (None, 1));
    }

    #[test]
    fn name_change_before_the_handover_starts_is_not_resent()
    {
        let mut resend = NameResend::<4>::new();
        resend.note_name_change(2);
        assert_eq!(resend.take_next(), None);
    }

    #[test]
    fn name_change_after_the_handover_starts_is_resent_once()
    {
        let mut resend = NameResend::<4>::new();
        resend.start();
        resend.note_name_change(2);
        assert_eq!(resend.take_next(), Some(2));
        assert_eq!(resend.take_next(), None);
    }

    #[test]
    fn release_is_deferred_while_a_name_is_unsent()
    {
        let mut resend = NameResend::<4>::new();
        resend.start();
        resend.note_name_change(0);
        assert!(is_release_pending(resend.release_status(0)));
        assert_eq!(resend.take_next(), Some(0));
        assert_eq!(resend.release_status(0), RELEASE_ACK);
    }

    #[test]
    fn release_deferrals_are_bounded()
    {
        let mut resend = NameResend::<4>::new();
        resend.start();
        for _ in 0..MAX_RELEASE_DEFERRALS
        {
            resend.note_name_change(1);
            assert_eq!(resend.release_status(0), RELEASE_PENDING);
        }
        resend.note_name_change(1);
        assert_eq!(resend.release_status(0), RELEASE_ACK);
    }

    #[test]
    fn name_change_outside_the_table_is_ignored()
    {
        let mut resend = NameResend::<4>::new();
        resend.start();
        resend.note_name_change(4);
        assert_eq!(resend.take_next(), None);
    }

    /// Defect caught: init-logd acknowledged a release while its history held
    /// an entry taken after the drain's `DONE`, so the line was written to the
    /// console and reached no history real-logd serves (#2460).
    #[test]
    fn release_is_deferred_while_a_history_entry_is_unsent()
    {
        use crate::history::{ENTRY_MAX_BYTES, HistoryCursor, HistoryRing};
        use ipc::stream_labels::LEVEL_INFO;

        let mut ring = HistoryRing::<1024>::new();
        let mut cursor = HistoryCursor::new();
        let mut out = [0u8; ENTRY_MAX_BYTES];
        let mut resend = NameResend::<4>::new();
        resend.start();
        ring.push(7, 1, LEVEL_INFO, b"sent by the drain");
        while ring.read_next(&mut cursor, &mut out).is_some()
        {}
        // The drain has caught up and answered `DONE`; a sender's line lands
        // before real-logd's release.
        ring.push(7, 2, LEVEL_INFO, b"taken after DONE");
        assert_eq!(resend.release_status(ring.unread(&cursor)), RELEASE_PENDING);
        // The further drain sends it, and the next release is acknowledged.
        let entry = ring
            .read_next(&mut cursor, &mut out)
            .expect("the entry taken after DONE");
        assert_eq!(out.get(..entry.len), Some(&b"taken after DONE"[..]));
        assert_eq!(resend.release_status(ring.unread(&cursor)), RELEASE_ACK);
    }

    #[test]
    fn release_deferrals_for_unsent_entries_are_bounded()
    {
        let mut resend = NameResend::<4>::new();
        resend.start();
        for _ in 0..MAX_RELEASE_DEFERRALS
        {
            assert_eq!(resend.release_status(1), RELEASE_PENDING);
        }
        assert_eq!(resend.release_status(1), RELEASE_ACK);
    }

    #[test]
    fn unsent_text_names_the_entries_and_the_deferrals()
    {
        assert_eq!(
            unsent_text(3).as_str(),
            "handover: 3 history entries not sent, the release acknowledged after 8 deferrals"
        );
    }
}
