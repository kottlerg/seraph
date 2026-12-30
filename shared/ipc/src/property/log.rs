// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/log.rs

//! logd's protocols: logd reads a `STREAM_RECORD` payload
//! ([`Record::decode`]), its label ([`level_of`], [`sender_named`]), the query
//! requests ([`decode_slots_request`], [`HistoryRequest::decode`],
//! [`decode_subscribe_request`]), the sink control requests
//! ([`list_index`], [`SetRequest::decode`]) and a flush request
//! ([`flush::decode_request`]); a client reads logd's replies ([`slot_entry`],
//! [`HistoryEntries`], [`Subscribed::take`], [`decode_list_reply`],
//! [`FlushAnswer::take`], [`StreamAnswer::take`]). logd gates every request on
//! its master log endpoint ([`log_labels::TABLE`]) and on a session's
//! ([`log_labels::SESSION_TABLE`]).

use super::{
    BADGE_IDENTITY, Deleted, Input, WORD, block_at, byte, padded, procmgr, request_gate_holds,
    same, same_bytes, word_of,
};
use crate::gate::{self, BadgeLayout, Table};
use crate::log_control::{
    SETTINGS_TEXT_MAX, SINK_NAME_MAX, SetRequest, SinkView, decode_list_reply, list_index,
    list_request,
};
use crate::log_flush::{
    self as flush, FLUSH_GONE, FLUSH_INVALID, FLUSH_PENDING, FLUSHED, Flush, FlushAnswer,
    FlushRequest, Next,
};
use crate::log_labels::{Class, LogOp, OwnerId};
use crate::log_query::{
    HISTORY_HEADER_WORDS, HistoryEntries, HistoryEntryView, HistoryPage, HistoryRequest,
    OriginEntry, QUERY_INVALID, QUERY_OK, SLOT_ENTRY_WORDS, SLOT_NAME_MAX, SLOTS_PAGE, SlotCursor,
    SlotFields, SlotIdentity, SlotPage, Subscribed, Walk, decode_slots_request,
    decode_subscribe_request, origin_entry, origin_reply, reply_count, reply_label, reply_more,
    reply_status, slot_entry, slots_request, subscribe_request,
};
use crate::log_record::{
    FieldSpan, Fields, KEY_MAX_LEN, Malformed, RECORD_MAX_BYTES, Record, RecordWriter, Span,
    field_at, is_valid_key, len_prefixed_at,
};
use crate::procmgr_labels::{
    CREATE_APP_ENTRY_MAX, CREATE_APP_IDENTIFIER_MAX, IDENTITY_FLAGS, IDENTITY_RECORDED,
};
use crate::reply::Fault;
use crate::stream_labels::{
    LEVEL_INFO, StreamAnswer, age_bits, age_of, length_bits, length_of, level_bits, level_of,
    sender_named, with_age, with_length,
};
use crate::{IpcMessage, log_labels};

/// The checks of logd's protocols on `input`.
pub(super) fn holds(input: &Input<'_>)
{
    records_hold(input);
    queries_hold(input);
    sinks_hold(input);
    gates_hold(input);
    stream_label_holds(input.label());
    // A text message, a record and a registration, by their ids, the first two
    // also with the named bit.
    for sent in [10, 15, 11, 0x4000_000A, 0x4000_000F, input.label()]
    {
        stream_answer_holds(sent, input.message());
    }
}

/// The record codec, over the whole input and over the bytes of its data
/// words.
fn records_hold(input: &Input<'_>)
{
    let bytes = input.bytes();
    let body = input.body();
    record_holds(bytes);
    record_holds(body);
    record_round_trip_holds(bytes);
    record_round_trip_holds(body);
    writer_holds(bytes);
    let payload = bytes.get(..RECORD_MAX_BYTES).unwrap_or(bytes);
    for off in 0..=payload.len().saturating_add(1)
    {
        prefixed_holds(payload, off, 1);
        prefixed_holds(payload, off, 2);
        field_holds(payload, off);
        fields_step_holds(payload, off);
    }
    for len in 0..=KEY_MAX_LEN.saturating_add(1)
    {
        key_holds(bytes.get(..len).unwrap_or(bytes));
    }
    span_holds(input.shape_pair(2), input.shape_pair(4), bytes);
}

/// logd's query requests and replies.
fn queries_hold(input: &Input<'_>)
{
    let msg = input.message();
    reply_label_holds(
        input.label(),
        usize::from(input.shape_byte(2)),
        input.shape() >> 24,
    );
    slots_request_holds(msg);
    history_request_holds(msg);
    subscribe_request_holds(msg);
    subscribed_holds(msg);
    for index in 0..=SLOTS_PAGE
    {
        slot_entry_holds(msg, index);
        slot_round_trip_holds(msg, index);
    }
    origin_request_holds(msg);
    origin_reply_holds(msg);
    crash_origin_wire_holds(msg);
    slot_identity_request_holds(msg);
    slot_identity_reply_holds(msg);
    history_holds(msg);
    history_round_trip_holds(msg);
    for offset in 0..=input.data().len()
    {
        history_step_holds(msg, offset, usize::from(input.shape_byte(4)));
    }
}

/// logd's sink control and flush labels.
fn sinks_hold(input: &Input<'_>)
{
    let msg = input.message();
    list_request_holds(msg);
    list_reply_holds(msg);
    list_reply_round_trip_holds(msg);
    set_request_holds(msg);
    set_request_round_trip_holds(msg);
    flush_request_holds(msg);
    flush_answer_holds(
        msg,
        u64::from(input.shape_pair(4)),
        u32::from(input.shape_pair(6)),
    );
}

/// logd's gates: its master log endpoint's and a session's log endpoint's.
fn gates_hold(input: &Input<'_>)
{
    let msg = input.message();
    let more = input.shape_pair(6);
    input.gate_holds(&log_labels::TABLE);
    input.gate_holds(&log_labels::SESSION_TABLE);
    log_minter_requests_hold(msg, input.badge());
    log_session_endpoint_holds(msg, input.badge());
    // `data[0]`, which `input` takes its badge from, is a request's first word
    // or absent, so each request is also checked on the badges logd serves it
    // on: every authority's, each minter's, a crash report's and the reader's.
    let crash = log_labels::crash_report_badge(0);
    for badge in [
        log_labels::authority_badge(log_labels::CLIENT_RIGHTS),
        log_labels::SESSION_MINTER_BADGE,
        log_labels::SESSION_MINTER_TEST_BADGE,
        crash,
    ]
    {
        request_gate_holds(&log_labels::TABLE, msg, badge, more);
        log_minter_requests_hold(msg, badge);
    }
    for badge in [log_labels::READER_BADGE, log_labels::END_BADGE, crash]
    {
        request_gate_holds(&log_labels::SESSION_TABLE, msg, badge, more);
        log_session_endpoint_holds(msg, badge);
    }
}

// ── log_record: the STREAM_RECORD payload ───────────────────────────────────

/// Whether `key` is a key: 1 to [`KEY_MAX_LEN`] bytes of `[a-z0-9_]`.
fn key_ok(key: &[u8]) -> bool
{
    (1..=KEY_MAX_LEN).contains(&key.len())
        && key
            .iter()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

/// [`is_valid_key`] takes exactly the keys of the key alphabet and length.
pub(crate) fn key_holds(key: &[u8])
{
    assert_eq!(is_valid_key(key), key_ok(key), "a field key was misjudged");
}

/// [`Span::of`] names the `len` bytes of `payload` from `start`, or none when
/// they reach past its end.
pub(crate) fn span_holds(start: u16, len: u16, payload: &[u8])
{
    let got = Span { start, len }.of(payload);
    match payload
        .get(usize::from(start)..)
        .and_then(|rest| rest.get(..usize::from(len)))
    {
        Some(bytes) => assert!(same(got, bytes), "a span named other bytes"),
        None => assert!(got.is_empty(), "a span past its payload named bytes"),
    }
}

/// One length-prefixed part by its own reading: the `width`-byte (1 or 2)
/// little-endian length at `off`, and the bytes it counts, inside `payload`.
fn part(payload: &[u8], off: usize, width: usize) -> Result<(Span, usize), Malformed>
{
    let at = |i: usize| {
        off.checked_add(i)
            .and_then(|at| payload.get(at))
            .copied()
            .ok_or(Malformed::Overrun)
    };
    let len = if width == 1
    {
        usize::from(at(0)?)
    }
    else
    {
        usize::from(u16::from_le_bytes([at(0)?, at(1)?]))
    };
    let start = off.checked_add(width).ok_or(Malformed::Overrun)?;
    let end = start
        .checked_add(len)
        .filter(|&end| end <= payload.len())
        .ok_or(Malformed::Overrun)?;
    let span = Span {
        start: u16::try_from(start).map_err(|_| Malformed::Overrun)?,
        len: u16::try_from(len).map_err(|_| Malformed::Overrun)?,
    };
    Ok((span, end))
}

/// One field by its own reading: a one-byte key length, the key, which must
/// be a key, a two-byte value length, the value.
fn field(payload: &[u8], off: usize) -> Result<(FieldSpan, usize), Malformed>
{
    let (key, off) = part(payload, off, 1)?;
    if !key_ok(key.of(payload))
    {
        return Err(Malformed::BadKey);
    }
    let (value, end) = part(payload, off, 2)?;
    Ok((FieldSpan { key, value }, end))
}

/// The length prefix of a record's message (`width` 2) and of a field's key
/// (1) and value (2): read at any offset of a payload of at most
/// [`RECORD_MAX_BYTES`], it is refused exactly when the length or its bytes
/// overrun the payload, and else names those bytes and the offset past them.
pub(crate) fn prefixed_holds(payload: &[u8], off: usize, width: usize)
{
    if payload.len() <= RECORD_MAX_BYTES
    {
        assert_eq!(
            len_prefixed_at(payload, off, width),
            part(payload, off, width),
            "a length prefix was misread"
        );
    }
}

/// The step of a record's walk: a field read at any offset of a payload of at
/// most [`RECORD_MAX_BYTES`] is refused as an overrun when a length or its
/// bytes overrun the payload and as a bad key when its key is not one, and
/// else names its key and value and the offset past them.
pub(crate) fn field_holds(payload: &[u8], off: usize)
{
    if payload.len() <= RECORD_MAX_BYTES
    {
        assert_eq!(
            field_at(payload, off),
            field(payload, off),
            "a record's field was misread"
        );
    }
}

/// The step of [`Fields`]: from any offset of a payload of at most
/// [`RECORD_MAX_BYTES`], it ends at the payload's end and at a field it
/// cannot read, and else yields that field's key, value and spans and moves
/// past it.
pub(crate) fn fields_step_holds(payload: &[u8], off: usize)
{
    if payload.len() > RECORD_MAX_BYTES
    {
        return;
    }
    let mut fields = Fields::at(payload, off);
    let got = fields.next();
    let expected = if off < payload.len()
    {
        field(payload, off).ok()
    }
    else
    {
        None
    };
    let Some((spans, end)) = expected
    else
    {
        assert!(
            got.is_none(),
            "a field walk yielded past its end or a bad field"
        );
        return;
    };
    assert!(got.is_some(), "a readable field ended the walk");
    let Some(got) = got
    else
    {
        return;
    };
    assert_eq!(got.spans, spans, "a field's spans were misread");
    assert!(
        same(got.key, spans.key.of(payload)),
        "a field's key was misread"
    );
    assert!(
        same(got.value, spans.value.of(payload)),
        "a field's value was misread"
    );
    assert_eq!(
        fields.offset(),
        end,
        "a field walk did not move past its field"
    );
}

/// A whole record: [`Record::decode`] refuses a payload longer than
/// [`RECORD_MAX_BYTES`], then one whose message or fields it cannot read, and
/// one whose last field ends before the payload does; it takes every other,
/// whose message and fields, in order, are those of the payload.
pub(crate) fn record_holds(payload: &[u8])
{
    let got = Record::decode(payload);
    if payload.len() > RECORD_MAX_BYTES
    {
        assert_eq!(
            got.map(|_| ()),
            Err(Malformed::TooLong),
            "an over-long record was taken"
        );
        return;
    }
    let (message, mut off) = match part(payload, 0, 2)
    {
        Ok(message) => message,
        Err(fault) =>
        {
            assert_eq!(
                got.map(|_| ()),
                Err(fault),
                "a record's message was misread"
            );
            return;
        }
    };
    let start = off;
    while off < payload.len()
    {
        match field(payload, off)
        {
            Ok((_, next)) => off = next,
            Err(fault) =>
            {
                assert_eq!(got.map(|_| ()), Err(fault), "a record's field was misread");
                return;
            }
        }
    }
    let record = match got
    {
        Ok(record) => record,
        Err(fault) =>
        {
            assert_eq!(Some(fault), None, "a well-formed record was refused");
            return;
        }
    };
    assert!(same(record.payload(), payload), "a record kept other bytes");
    assert_eq!(
        record.message_span(),
        message,
        "a record's message was misplaced"
    );
    assert!(
        same(record.message(), message.of(payload)),
        "a record's message was misread"
    );
    let mut off = start;
    for got in record.fields()
    {
        let expected = field(payload, off);
        assert_eq!(
            expected.map(|(spans, _)| spans),
            Ok(got.spans),
            "a record's field was misplaced"
        );
        let Ok((_, next)) = expected
        else
        {
            return;
        };
        off = next;
    }
    assert_eq!(
        off,
        payload.len(),
        "a record's walk stopped before its last field"
    );
}

/// A record [`Record::decode`] takes, [`RecordWriter`] writes again to the
/// same bytes from its message and fields, unclipped.
pub(crate) fn record_round_trip_holds(payload: &[u8])
{
    let Ok(record) = Record::decode(payload)
    else
    {
        return;
    };
    let mut writer = RecordWriter::with_message_bytes(record.message());
    for field in record.fields()
    {
        writer.field_bytes(field.key, field.value);
    }
    assert!(!writer.clipped(), "a record did not fit its own writer");
    assert_eq!(
        writer.as_bytes(),
        payload,
        "a record does not re-encode to itself"
    );
}

/// The part of `input` at `at`: its length byte and the bytes it counts, cut
/// at the input's end, and the offset past them.
fn take(input: &[u8], at: usize) -> (&[u8], usize)
{
    let len = usize::from(input.get(at).copied().unwrap_or(0));
    let from = at.saturating_add(1).min(input.len());
    let to = from.saturating_add(len).min(input.len());
    (input.get(from..to).unwrap_or_default(), to)
}

/// [`RecordWriter`] writes a record of the message and fields `input` names
/// (a length byte and the message, then for each field a length byte and the
/// key, a length byte and the value): its output is a record of at most
/// [`RECORD_MAX_BYTES`] whose message is a prefix of the message, whose fields
/// are, in order, a prefix of the named fields with a key, each value a
/// prefix of its own, and which says it was clipped exactly when a part was
/// cut or dropped.
pub(crate) fn writer_holds(input: &[u8])
{
    let (message, first) = take(input, 0);
    let mut writer = RecordWriter::with_message_bytes(message);
    let mut at = first;
    while at < input.len()
    {
        let (key, next) = take(input, at);
        let (value, next) = take(input, next);
        writer.field_bytes(key, value);
        at = next;
    }
    let bytes = writer.as_bytes();
    assert!(
        bytes.len() <= RECORD_MAX_BYTES,
        "a written record is too long"
    );
    let decoded = Record::decode(bytes);
    assert_eq!(
        decoded.map(|_| ()),
        Ok(()),
        "a written record does not decode"
    );
    let Ok(record) = decoded
    else
    {
        return;
    };
    assert!(
        message.starts_with(record.message()),
        "a written message was changed"
    );
    let mut cut = record.message().len() != message.len();
    let mut fields = record.fields();
    let mut at = first;
    while at < input.len()
    {
        let (key, next) = take(input, at);
        let (value, next) = take(input, next);
        at = next;
        if !key_ok(key)
        {
            continue;
        }
        match fields.next()
        {
            Some(got) =>
            {
                assert_eq!(got.key, key, "a written key was changed");
                assert!(value.starts_with(got.value), "a written value was changed");
                assert!(!cut, "a field was written after a cut");
                cut = got.value.len() != value.len();
            }
            None => cut = true,
        }
    }
    assert!(
        fields.next().is_none(),
        "a record holds a field not written"
    );
    assert_eq!(writer.clipped(), cut, "a writer misreported its clipping");
}

// ── log_query: logd's query requests and replies ────────────────────────────

/// Bits of a `QUERY_HISTORY` request's `data[0]`
/// (`services/logd/docs/ipc-interface.md` § Queries): one badge, resume
/// before a `seq`, ascending from one, at a least level.
const ONE_BADGE: u64 = 1;

const RESUME: u64 = 2;

const ASCENDING: u64 = 4;

const LEAST: u64 = 8;

/// A reply label carries its status in bits 0..16, its count in 16..32 and
/// its more bit in 32, and reads them back; the label [`reply_label`] builds
/// of a status, a count and the more bit (bit 0 of `more`) carries them.
pub(crate) fn reply_label_holds(label: u64, count: usize, more: u64)
{
    let more = more & 1 == 1;
    assert_eq!(
        reply_status(label),
        label & 0xFFFF,
        "a reply's status was misread"
    );
    assert_eq!(
        u64::try_from(reply_count(label)).ok(),
        Some((label >> 16) & 0xFFFF),
        "a reply's count was misread"
    );
    assert_eq!(
        reply_more(label),
        label & (1 << 32) != 0,
        "a reply's more bit was misread"
    );
    let built = reply_label(label, count, more);
    assert_eq!(
        reply_status(built),
        label & 0xFFFF,
        "a reply label lost its status"
    );
    assert_eq!(
        reply_count(built),
        count & 0xFFFF,
        "a reply label lost its count"
    );
    assert_eq!(reply_more(built), more, "a reply label lost its more bit");
}

/// [`decode_slots_request`] refuses a `data[0]` other than 0 (from the start)
/// or 1 (resume after the badge, or a previous slot's serial, `data[1]` and
/// the state `data[2]`), and a state no slot has; the request
/// [`slots_request`] builds of what it takes reads the same.
pub(crate) fn slots_request_holds(msg: &IpcMessage)
{
    let expected = match (word_of(msg, 0), word_of(msg, 2))
    {
        (0, _) => Ok(None),
        (1, state @ 0..=3) => Ok(Some(SlotCursor {
            badge: word_of(msg, 1),
            state: byte(state, 0),
        })),
        _ => Err(QUERY_INVALID),
    };
    assert_eq!(
        decode_slots_request(msg),
        expected,
        "a slots request was misread"
    );
    if let Ok(after) = expected
    {
        assert_eq!(
            decode_slots_request(&slots_request(after)),
            Ok(after),
            "a slots request does not round-trip"
        );
    }
}

/// [`HistoryRequest::decode`] refuses a `data[0]` with a bit past the four the
/// label defines or with both the resume and the ascending bit, and a least
/// level past `LEVEL_DEBUG` (7); it reads the badge from `data[1]`, the `seq`
/// from `data[2]`, the level from `data[3]` and the epoch from `data[4]`,
/// each only under its bit; the request [`HistoryRequest::message`] builds of
/// what it takes reads the same.
pub(crate) fn history_request_holds(msg: &IpcMessage)
{
    let flags = word_of(msg, 0);
    let expected = if flags & !(ONE_BADGE | RESUME | ASCENDING | LEAST) != 0
        || flags & (RESUME | ASCENDING) == RESUME | ASCENDING
        || (flags & LEAST != 0 && word_of(msg, 3) > crate::stream_labels::LEVEL_DEBUG)
    {
        Err(QUERY_INVALID)
    }
    else
    {
        let walk = if flags & ASCENDING == 0
        {
            Walk::Down {
                before: (flags & RESUME != 0).then(|| word_of(msg, 2)),
            }
        }
        else
        {
            Walk::Up {
                from: word_of(msg, 2),
                epoch: word_of(msg, 4),
            }
        };
        Ok(HistoryRequest {
            badge: (flags & ONE_BADGE != 0).then(|| word_of(msg, 1)),
            walk,
            least: (flags & LEAST != 0).then(|| byte(word_of(msg, 3), 0)),
        })
    };
    assert_eq!(
        HistoryRequest::decode(msg),
        expected,
        "a history request was misread"
    );
    if let Ok(request) = expected
    {
        assert_eq!(
            HistoryRequest::decode(&request.message()),
            Ok(request),
            "a history request does not round-trip"
        );
    }
}

/// [`decode_subscribe_request`] refuses a request without exactly one
/// capability, and else takes that capability; the request
/// [`subscribe_request`] builds reads the same.
pub(crate) fn subscribe_request_holds(msg: &IpcMessage)
{
    let expected = match *msg.caps()
    {
        [signal] => Ok(signal),
        _ => Err(QUERY_INVALID),
    };
    assert_eq!(
        decode_subscribe_request(msg),
        expected,
        "a subscribe request was misread"
    );
    if let Ok(signal) = expected
    {
        assert_eq!(
            decode_subscribe_request(&subscribe_request(signal)),
            Ok(signal),
            "a subscribe request does not round-trip"
        );
    }
}

/// [`Subscribed::take`] takes a reply of label 0 with four words and one
/// capability, reading the token and the words, and deletes nothing; it reads
/// any other that carries no capability as refused with its status, or, that
/// status [`QUERY_OK`], as malformed; and it reads one that carries any as
/// malformed, deleting each. The reply [`Subscribed::reply`] builds of what
/// it takes reads the same.
pub(crate) fn subscribed_holds(msg: &IpcMessage)
{
    let mut deleted = Deleted::default();
    let got = Subscribed::take_with(msg, |cap| deleted.note(cap));
    let expected = match (msg.label, msg.word_count(), msg.caps())
    {
        (0, 4, &[token]) => Ok(Subscribed {
            token,
            index: word_of(msg, 0),
            epoch: word_of(msg, 1),
            oldest: word_of(msg, 2),
            next: word_of(msg, 3),
        }),
        (label, _, []) if label & 0xFFFF != QUERY_OK => Err(Fault::Refused(label & 0xFFFF)),
        _ => Err(Fault::Malformed),
    };
    assert_eq!(got, expected, "a subscribe reply was misread");
    assert!(
        deleted.are(if expected.is_ok() { &[] } else { msg.caps() }),
        "a subscribe reply that was not taken kept a capability"
    );
    if let Ok(subscribed) = expected
    {
        assert_eq!(
            Subscribed::take_with(&subscribed.reply(), |_| {}),
            Ok(subscribed),
            "a subscribe reply does not round-trip"
        );
    }
}

/// [`slot_entry`] reads entry `index` of a `QUERY_SLOTS` reply from its
/// [`SLOT_ENTRY_WORDS`] words from word `index * SLOT_ENTRY_WORDS`: the
/// badge, the state (bits 0..8 of the second word), the name length (bits
/// 8..16), the service flag (bit 16), the no-origin flag (bit 17), the
/// crash-report flag (bit 18) and the instance number (bits 32..64),
/// the exit reason, the name's six words, the serial, and the generation
/// (bits 0..32 of the last word) and the session reference (bits 32..64). It
/// refuses an index at or past the label's count or the reply's words and a
/// name longer than [`SLOT_NAME_MAX`]; a page
/// [`SlotPage::push`] writes of what it reads reads the same.
pub(crate) fn slot_entry_holds(reply: &IpcMessage, index: usize)
{
    let got = slot_entry(reply, index);
    // The entry's words, read once, so the checks below index a copy.
    let words: Option<[u64; SLOT_ENTRY_WORDS]> = index
        .checked_mul(SLOT_ENTRY_WORDS)
        .and_then(|base| reply.words().get(base..)?.get(..SLOT_ENTRY_WORDS))
        .and_then(|w| w.try_into().ok());
    let entry_words = words.unwrap_or_default();
    let at = |i: usize| entry_words.get(i).copied().unwrap_or(0);
    let name_len = usize::from(byte(at(1), 1));
    let taken = u64::try_from(index).is_ok_and(|i| i < (reply.label >> 16) & 0xFFFF)
        && words.is_some()
        && name_len <= SLOT_NAME_MAX;
    let Some(entry) = got
    else
    {
        assert!(!taken, "a well-formed slot entry was refused");
        return;
    };
    assert!(taken, "an ill-formed slot entry was taken");
    assert_eq!(
        (entry.badge, entry.state, entry.exit_reason, entry.serial),
        (at(0), byte(at(1), 0), at(2), at(9)),
        "a slot entry was misread"
    );
    assert_eq!(
        (
            u64::from(entry.generation),
            u64::from(entry.instance),
            u64::from(entry.session),
            entry.service,
            entry.unowned,
            entry.crash_report
        ),
        (
            at(10) & 0xFFFF_FFFF,
            at(1) >> 32,
            at(10) >> 32,
            at(1) & (1 << 16) != 0,
            at(1) & (1 << 17) != 0,
            at(1) & (1 << 18) != 0
        ),
        "a slot's generation, instance number or origin was misread"
    );
    let mut name = [0u8; SLOT_NAME_MAX];
    for (chunk, &w) in name
        .chunks_mut(WORD)
        .zip(entry_words.get(3..).unwrap_or_default())
    {
        chunk.copy_from_slice(w.to_le_bytes().get(..chunk.len()).unwrap_or_default());
    }
    assert!(
        name.get(..name_len)
            .is_some_and(|expected| same_bytes(entry.name(), expected)),
        "a slot's name was misread"
    );
}

/// A slot entry [`slot_entry`] takes, pushed to a page by [`SlotPage::push`],
/// is read again from the page's reply as it was ([`slot_push_holds`]).
pub(crate) fn slot_round_trip_holds(reply: &IpcMessage, index: usize)
{
    if let Some(entry) = slot_entry(reply, index)
    {
        slot_push_holds(&SlotFields {
            badge: entry.badge,
            state: entry.state,
            exit_reason: entry.exit_reason,
            serial: entry.serial,
            generation: entry.generation,
            instance: entry.instance,
            session: entry.session,
            service: entry.service,
            unowned: entry.unowned,
            crash_report: entry.crash_report,
            name: entry.name(),
        });
    }
}

/// [`log_query::decode_origin_request`] reads a [`QUERY_ORIGIN`] request's
/// word 0 as the session reference when it is 1 to `u32::MAX`, and refuses
/// any other with [`QUERY_INVALID`]; what [`log_query::origin_request`]
/// builds of a reference it read is read again the same.
///
/// [`QUERY_ORIGIN`]: crate::log_labels::QUERY_ORIGIN
pub(crate) fn origin_request_holds(msg: &IpcMessage)
{
    use crate::log_query::{decode_origin_request, origin_request};
    let word = word_of(msg, 0);
    let expected = if word != 0 && word >> 32 == 0
    {
        Ok(word)
    }
    else
    {
        Err(QUERY_INVALID)
    };
    let read = decode_origin_request(msg);
    assert_eq!(
        read.map(u64::from),
        expected,
        "an origin request was misread"
    );
    if let Ok(session) = read
    {
        assert_eq!(
            decode_origin_request(&origin_request(session)),
            Ok(session),
            "an origin request does not round-trip"
        );
    }
}

/// Whether a reply's label holds the status 0 ([`QUERY_OK`], bits 0..16) and
/// the count 1 (bits 16..32).
fn one_entry(label: u64) -> bool
{
    label & 0xFFFF_FFFF == 1 << 16
}

/// Whether `owner` is the 16 bytes of words 1 and 2 of `reply`,
/// little-endian.
fn owner_is(owner: &OwnerId, reply: &IpcMessage) -> bool
{
    let [low, high] = [1, 2].map(|at| word_of(reply, at).to_le_bytes());
    owner.0.first_chunk() == Some(&low) && owner.0.last_chunk() == Some(&high)
}

/// Whether `len` bytes, byte `i` of them `at(i)`, are of the profile name's
/// form: 1 to 64 bytes of `a` to `z`, `0` to `9`, `.`, `_`, `+` and `-`, the
/// first a letter or a digit.
fn profile_name_ok(len: usize, at: impl Fn(usize) -> u8) -> bool
{
    let alphanumeric = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    len != 0
        && len <= 64
        && alphanumeric(at(0))
        && (0..len).all(|i| alphanumeric(at(i)) || matches!(at(i), b'.' | b'_' | b'+' | b'-'))
}

/// [`log_query::origin_entry`] reads a [`QUERY_ORIGIN`] reply of status 0 and
/// count 1 from its words: the class (bits 0..8 of word 0, 0 or 1), the
/// profile name's length (bits 8..16), the ended flag (bit 16), the
/// previous-boot flag (bit 17), no bit above, and the owner (words 1 and 2).
/// With the previous-boot flag it reads no session, and only of an ended one
/// with a length and a word 3 of 0; without it, the session's id, whose slot
/// is bits 0..16 of word 3 and whose generation, not 0, bits 16..48, no bit
/// above, and the name of [`profile_name_ok`]'s form from word 4 on. The reply
/// has the four words and those the name's length fills, and no more. It
/// refuses every other reply. Returns what was read, for the round trip.
///
/// [`QUERY_ORIGIN`]: crate::log_labels::QUERY_ORIGIN
pub(crate) fn origin_decoded(reply: &IpcMessage) -> Option<OriginEntry>
{
    let head = word_of(reply, 0);
    let len = usize::from(byte(head, 1));
    let ended = head & (1 << 16) != 0;
    let previous = head & (1 << 17) != 0;
    let id = word_of(reply, 3);
    let name = |i: usize| byte(word_of(reply, (i / WORD).saturating_add(4)), i % WORD);
    let named = if previous
    {
        ended && len == 0 && id == 0
    }
    else
    {
        id >> 48 == 0 && id >> 16 != 0 && profile_name_ok(len, name)
    };
    let whole = reply.words().len() == len.div_ceil(WORD).saturating_add(4);
    let taken = one_entry(reply.label) && whole && head >> 18 == 0 && byte(head, 0) <= 1 && named;
    let Some(origin) = origin_entry(reply)
    else
    {
        assert!(!taken, "a well-formed origin was refused");
        return None;
    };
    assert!(taken, "an ill-formed origin was taken");
    assert!(
        origin.class == class_of(byte(head, 0))
            && origin.ended == ended
            && owner_is(&origin.owner, reply),
        "an origin's class, end or owner was misread"
    );
    assert_eq!(
        origin
            .session
            .map(|session| (u64::from(session.id.slot), u64::from(session.id.generation))),
        (!previous).then_some((id & 0xFFFF, id >> 16)),
        "an origin's session was misread"
    );
    let profile = origin.profile();
    assert!(
        profile.len() == len && profile.iter().enumerate().all(|(i, &b)| b == name(i)),
        "an origin's profile name was misread"
    );
    Some(origin)
}

/// [`log_query::origin_entry`] reads a `QUERY_ORIGIN` reply as
/// [`origin_decoded`] states, and what [`origin_reply`] builds of an origin
/// it read is read again the same.
pub(crate) fn origin_reply_holds(reply: &IpcMessage)
{
    if let Some(origin) = origin_decoded(reply)
    {
        origin_round_trip_holds(&origin);
    }
}

/// The reply [`origin_reply`] builds of `origin`, one a reply can carry, is
/// read back by [`origin_entry`] as `origin`.
pub(crate) fn origin_round_trip_holds(origin: &OriginEntry)
{
    let same = origin_entry(&origin_reply(origin)).is_some_and(|read| {
        read.class == origin.class
            && read.ended == origin.ended
            && read.owner.words() == origin.owner.words()
            && read.session.map(|session| session.id) == origin.session.map(|session| session.id)
            && same_bytes(read.profile(), origin.profile())
    });
    assert!(same, "an origin does not round-trip");
}

/// The class of code `code`: a server's for 1, an interactive session's
/// else.
fn class_of(code: u8) -> Class
{
    if code == 1
    {
        Class::Server
    }
    else
    {
        Class::Interactive
    }
}

/// [`log_query::crash_origin`] reads a `CRASH_ORIGIN` reply of status 0 and
/// count 1 with no capability from its three words: the system's origin when
/// all are 0, a session's of the class word 0 less one and the owner of
/// words 1 and 2 when word 0 is 1 or 2, and refuses every other reply. What
/// [`log_query::crash_origin_reply`] builds of an origin it read is read
/// again the same.
pub(crate) fn crash_origin_wire_holds(msg: &IpcMessage)
{
    use crate::log_query::{CrashOrigin, crash_origin, crash_origin_reply};
    let whole = one_entry(msg.label) && msg.caps().is_empty() && msg.word_count() == 3;
    let unowned = word_of(msg, 1) == 0 && word_of(msg, 2) == 0;
    let read = crash_origin(msg);
    let holds = match (word_of(msg, 0), read)
    {
        (0, Some(CrashOrigin::System)) => whole && unowned,
        (0, None) => !(whole && unowned),
        (head @ (1 | 2), Some(CrashOrigin::Session { class, owner })) =>
        {
            whole && class == class_of(u8::from(head == 2)) && owner_is(&owner, msg)
        }
        (1 | 2, None) => !whole,
        (3.., None) => true,
        _ => false,
    };
    assert!(holds, "a crash origin was judged otherwise");
    if let Some(origin) = read
    {
        assert_eq!(
            crash_origin(&crash_origin_reply(&origin)),
            Some(origin),
            "a crash origin does not round-trip"
        );
    }
}

/// [`log_query::decode_slot_identity_request`] reads a
/// [`QUERY_SLOT_IDENTITY`] request's word 0 as the slot's serial, and refuses
/// 0 with [`QUERY_INVALID`]; what [`log_query::slot_identity_request`] builds
/// of a serial it read is read again the same.
///
/// [`QUERY_SLOT_IDENTITY`]: crate::log_labels::QUERY_SLOT_IDENTITY
pub(crate) fn slot_identity_request_holds(msg: &IpcMessage)
{
    use crate::log_query::{decode_slot_identity_request, slot_identity_request};
    let word = word_of(msg, 0);
    let expected = if word == 0
    {
        Err(QUERY_INVALID)
    }
    else
    {
        Ok(word)
    };
    assert_eq!(
        decode_slot_identity_request(msg),
        expected,
        "a slot identity request was misread"
    );
    if expected.is_ok()
    {
        assert_eq!(
            decode_slot_identity_request(&slot_identity_request(word)),
            expected,
            "a slot identity request does not round-trip"
        );
    }
}

/// [`SlotIdentity::decode`] reads a [`QUERY_SLOT_IDENTITY`] reply as
/// [`slot_identity_decoded`] states, and what [`SlotIdentity::reply`] builds
/// of an identity it read is read again the same.
///
/// [`QUERY_SLOT_IDENTITY`]: crate::log_labels::QUERY_SLOT_IDENTITY
pub(crate) fn slot_identity_reply_holds(msg: &IpcMessage)
{
    if let Some(identity) = slot_identity_decoded(msg)
    {
        slot_identity_round_trip_holds(&identity);
    }
}

/// [`SlotIdentity::decode`] reads a reply of status 0 and count 1 by word 0,
/// the state in bits 0..8 and the flags in bits 8..16, no bit above: pending
/// for state 0, unknown for 1 and no app for 2, each with no flag, and for 3,
/// with `IDENTITY_RECORDED` among flags inside `IDENTITY_FLAGS`, a record,
/// exactly when a root scope reads at words 1 to 5
/// ([`procmgr::root_scope_read`]), the identifier's name block at word 6 and
/// the entry's at the word after it ([`block_at`]). The reply ends with the
/// entry's block, or in the other states with word 0. It refuses every other
/// reply. Returns what was read, for the round trip.
pub(crate) fn slot_identity_decoded(reply: &IpcMessage) -> Option<SlotIdentity<'_>>
{
    let head = word_of(reply, 0);
    let flags = u64::from(byte(head, 1));
    let names = block_at(reply, 6, CREATE_APP_IDENTIFIER_MAX).and_then(|identifier| {
        let at = identifier.len().div_ceil(WORD).saturating_add(7);
        let entry = block_at(reply, at, CREATE_APP_ENTRY_MAX)?;
        let end = at
            .saturating_add(1)
            .saturating_add(entry.len().div_ceil(WORD));
        (reply.words().len() == end).then_some((identifier, entry))
    });
    let state = Some(byte(head, 0)).filter(|&state| {
        one_entry(reply.label)
            && head >> 16 == 0
            && match state
            {
                0..=2 => flags == 0 && reply.words().len() == 1,
                3 =>
                {
                    flags & IDENTITY_RECORDED != 0
                        && flags & !IDENTITY_FLAGS == 0
                        && procmgr::root_scope_read(reply, 1).is_some()
                        && names.is_some()
                }
                _ => false,
            }
    });
    let read = SlotIdentity::decode(reply);
    let holds = match (state, &read)
    {
        (None, None)
        | (Some(0), Some(SlotIdentity::Pending))
        | (Some(1), Some(SlotIdentity::Unknown))
        | (Some(2), Some(SlotIdentity::NoApp)) => true,
        (
            Some(3),
            Some(SlotIdentity::Recorded {
                flags: read_flags,
                root,
                identifier,
                entry,
            }),
        ) =>
        {
            *read_flags == flags
                && procmgr::root_scope_is(root, reply, 1)
                && names.is_some_and(|(id, name)| {
                    core::ptr::eq(*identifier, id) && core::ptr::eq(*entry, name)
                })
        }
        _ => false,
    };
    assert!(holds, "a slot identity was judged otherwise");
    read
}

/// The reply [`SlotIdentity::reply`] builds of `identity`, one a reply can
/// carry, is read back by [`SlotIdentity::decode`] as `identity`.
pub(crate) fn slot_identity_round_trip_holds(identity: &SlotIdentity<'_>)
{
    let reply = identity.reply();
    assert!(
        reply.is_some(),
        "a slot identity that decodes does not encode"
    );
    if let Some(reply) = reply
    {
        assert_eq!(
            SlotIdentity::decode(&reply),
            Some(*identity),
            "a slot identity does not round-trip"
        );
    }
}

/// A slot entry's fields [`SlotPage::push`] pushes to an empty page are read
/// again from the page's reply by [`slot_entry`] as they were pushed, the
/// name cut to [`SLOT_NAME_MAX`] bytes.
pub(crate) fn slot_push_holds(fields: &SlotFields<'_>)
{
    let mut page = SlotPage::default();
    assert!(page.push(fields), "a slot entry did not fit an empty page");
    let again = slot_entry(&page.reply(false), 0);
    assert!(again.is_some(), "a pushed slot entry does not decode");
    let Some(again) = again
    else
    {
        return;
    };
    assert_eq!(
        (
            again.badge,
            again.state,
            again.exit_reason,
            again.serial,
            again.generation,
            again.instance,
            again.session,
            again.service,
            again.unowned,
            again.crash_report
        ),
        (
            fields.badge,
            fields.state,
            fields.exit_reason,
            fields.serial,
            fields.generation,
            fields.instance,
            fields.session,
            fields.service,
            fields.unowned,
            fields.crash_report
        ),
        "a slot entry does not round-trip"
    );
    let name = fields.name.get(..SLOT_NAME_MAX).unwrap_or(fields.name);
    assert!(
        same_bytes(again.name(), name),
        "a slot's name does not round-trip"
    );
}

/// One history entry by its own reading, at word `offset` of `reply`: its
/// four header words (`seq`, `us`, the serial, and the level in bits 0..8,
/// the kind in 8..12, the origin in 12..16, the byte length in 16..32 and the
/// generation in 32..64), then its bytes. `Err(true)` when the header is not
/// all in the reply, `Err(false)` when the bytes are not, else the entry and
/// the word past its bytes.
fn history_entry(reply: &IpcMessage, offset: usize) -> Result<(HistoryEntryView<'_>, usize), bool>
{
    let header = reply
        .words()
        .get(offset..)
        .and_then(|rest| rest.get(..HISTORY_HEADER_WORDS))
        .ok_or(true)?;
    let at = |i: usize| header.get(i).copied().unwrap_or(0);
    let meta = at(3);
    let len = usize::from(u16::from_le_bytes([byte(meta, 2), byte(meta, 3)]));
    let body = offset.saturating_add(HISTORY_HEADER_WORDS);
    let bytes = body
        .checked_mul(WORD)
        .and_then(|start| reply.data_bytes().get(start..)?.get(..len))
        .ok_or(false)?;
    let view = HistoryEntryView {
        seq: at(0),
        us: at(1),
        serial: at(2),
        generation: u32::from_le_bytes([
            byte(meta, 4),
            byte(meta, 5),
            byte(meta, 6),
            byte(meta, 7),
        ]),
        level: byte(meta, 0),
        kind: byte(meta, 1) & 0xF,
        origin: byte(meta, 1) >> 4,
        bytes,
    };
    Ok((view, body.saturating_add(len.div_ceil(WORD))))
}

/// An entry's header fields, without its bytes, which a check compares by
/// their place rather than their contents.
fn head(view: &HistoryEntryView<'_>) -> (u64, u64, u64, u32, u8, u8, u8)
{
    (
        view.seq,
        view.us,
        view.serial,
        view.generation,
        view.level,
        view.kind,
        view.origin,
    )
}

/// The step of [`HistoryEntries`]: from any word offset with any count
/// left, it ends with none left, and at an entry whose header is not all in
/// the reply; it ends at one whose bytes are not, with none left after; and it
/// else yields that entry, moves past its bytes and counts it.
pub(crate) fn history_step_holds(reply: &IpcMessage, offset: usize, left: usize)
{
    let mut entries = HistoryEntries::at(reply, offset, left);
    let got = entries.next();
    let expected = if left == 0
    {
        Err(true)
    }
    else
    {
        history_entry(reply, offset)
    };
    match expected
    {
        Err(true) =>
        {
            assert!(
                got.is_none(),
                "a walk read an entry with none left or no header"
            );
            assert_eq!(entries.state(), (offset, left), "a walk that ended moved");
        }
        Err(false) =>
        {
            assert!(got.is_none(), "a walk read an entry past its reply");
            assert_eq!(entries.state().1, 0, "a walk that overran did not end");
        }
        Ok((view, next)) =>
        {
            assert!(got.is_some(), "a walk ended at a readable entry");
            let Some(got) = got
            else
            {
                return;
            };
            assert!(same(got.bytes, view.bytes), "an entry's bytes were misread");
            assert_eq!(head(&got), head(&view), "an entry's header was misread");
            assert_eq!(
                entries.state(),
                (next, left.saturating_sub(1)),
                "a walk did not move past its entry"
            );
        }
    }
}

/// A whole `QUERY_HISTORY` reply: [`HistoryEntries`] yields its entries from
/// word 0, at most the label's count, each as its own reading gives it.
pub(crate) fn history_holds(reply: &IpcMessage)
{
    let mut offset = 0;
    let mut read = 0usize;
    for got in HistoryEntries::new(reply)
    {
        let entry = history_entry(reply, offset);
        assert!(entry.is_ok(), "a walk yielded an unreadable entry");
        let Ok((view, next)) = entry
        else
        {
            return;
        };
        assert!(same(got.bytes, view.bytes), "an entry's bytes were misread");
        assert_eq!(head(&got), head(&view), "an entry's header was misread");
        offset = next;
        read = read.saturating_add(1);
    }
    assert!(
        read <= reply_count(reply.label),
        "a walk yielded past its count"
    );
}

/// The entries of a `QUERY_HISTORY` reply, pushed to a page by
/// [`HistoryPage::push`], are read again from the page's reply as they were.
pub(crate) fn history_round_trip_holds(reply: &IpcMessage)
{
    let mut page = HistoryPage::default();
    for got in HistoryEntries::new(reply)
    {
        assert!(page.push(&got), "an entry of a reply did not fit a page");
    }
    let again = page.reply(false);
    let mut rebuilt = HistoryEntries::new(&again);
    for got in HistoryEntries::new(reply)
    {
        assert_eq!(rebuilt.next(), Some(got), "an entry does not round-trip");
    }
    assert!(
        rebuilt.next().is_none(),
        "a rebuilt page holds an entry not read"
    );
}

// ── log_control: SINK_LIST and SINK_SET ─────────────────────────────────────

/// The bytes of a name of `first_len` bytes and a settings string of
/// `second_len` bytes packed from byte `at` of `bytes`, the name padded to
/// a whole word, if both lie in `bytes`.
fn two_runs(bytes: &[u8], at: usize, first_len: usize, second_len: usize)
-> Option<(&[u8], &[u8])>
{
    let second_at = at.checked_add(first_len.div_ceil(WORD).checked_mul(WORD)?)?;
    Some((
        bytes.get(at..)?.get(..first_len)?,
        bytes.get(second_at..)?.get(..second_len)?,
    ))
}

/// [`list_index`] reads the index in `data[0]`; the request [`list_request`]
/// builds reads the same.
pub(crate) fn list_request_holds(msg: &IpcMessage)
{
    let index = word_of(msg, 0);
    assert_eq!(list_index(msg), index, "a sink list request was misread");
    assert_eq!(
        list_index(&list_request(index)),
        index,
        "a sink list request does not round-trip"
    );
}

/// [`decode_list_reply`] returns a reply's status when it is not
/// [`QUERY_OK`] (bits 0..16 of the label), `None` for a count (bits 16..32)
/// of 0, and else reads the entry: the state in bits 0..8 of `data[0]`, the
/// name's length in 8..16 and the settings' in 16..32, at most
/// [`SINK_NAME_MAX`] and [`SETTINGS_TEXT_MAX`], the cursor and the drops in
/// `data[1]` and `data[2]`, the name from `data[3]` and the settings from
/// the word after it, both inside the delivered words, else
/// [`QUERY_INVALID`]; with the more bit, bit 32 of the label.
pub(crate) fn list_reply_holds(reply: &IpcMessage)
{
    let status = reply.label & 0xFFFF;
    let count = (reply.label >> 16) & 0xFFFF;
    let head = word_of(reply, 0);
    let (name_len, settings_len) = (
        usize::try_from((head >> 8) & 0xFF).unwrap_or(usize::MAX),
        usize::try_from((head >> 16) & 0xFFFF).unwrap_or(usize::MAX),
    );
    let got = decode_list_reply(reply);
    let expected_view = two_runs(reply.data_bytes(), 3 * WORD, name_len, settings_len)
        .filter(|_| name_len <= SINK_NAME_MAX && settings_len <= SETTINGS_TEXT_MAX)
        .map(|(name, settings)| SinkView {
            state: (head & 0xFF) as u8,
            cursor: word_of(reply, 1),
            drops: word_of(reply, 2),
            name,
            settings,
        });
    let more = reply.label & (1 << 32) != 0;
    match (status, count, expected_view)
    {
        (QUERY_OK, 0, _) => assert!(got == Ok(None), "an empty sink list reply was misread"),
        (QUERY_OK, _, None) => assert!(
            got == Err(QUERY_INVALID),
            "a sink list reply past its words was taken"
        ),
        (QUERY_OK, _, Some(view)) =>
        {
            assert!(
                matches!(got, Ok(Some((g, m))) if m == more
                    && (g.state, g.cursor, g.drops) == (view.state, view.cursor, view.drops)
                    && same(g.name, view.name)
                    && same(g.settings, view.settings)),
                "a sink list reply was misread"
            );
        }
        (status, _, _) => assert!(got == Err(status), "a sink list reply's status was misread"),
    }
}

/// [`SetRequest::decode`] refuses lengths (`data[0]`: the name's in bits
/// 0..16, the settings' in 16..32, nothing above) past [`SINK_NAME_MAX`] or
/// [`SETTINGS_TEXT_MAX`] or past the delivered words, and else reads the name
/// from `data[1]` and the settings from the word after it.
pub(crate) fn set_request_holds(msg: &IpcMessage)
{
    let lengths = word_of(msg, 0);
    let (name_len, settings_len) = (
        usize::try_from(lengths & 0xFFFF).unwrap_or(usize::MAX),
        usize::try_from((lengths >> 16) & 0xFFFF).unwrap_or(usize::MAX),
    );
    let runs = two_runs(msg.data_bytes(), WORD, name_len, settings_len).filter(|_| {
        lengths >> 32 == 0 && name_len <= SINK_NAME_MAX && settings_len <= SETTINGS_TEXT_MAX
    });
    let got = SetRequest::decode(msg);
    match runs
    {
        None => assert!(
            got == Err(QUERY_INVALID),
            "a bad sink set request was taken"
        ),
        Some((name, settings)) => assert!(
            got.is_ok_and(|r| same(r.name, name) && same(r.settings, settings)),
            "a sink set request was misread"
        ),
    }
}

/// Whether `words` hold `first`, zero-padded to a whole word, then
/// `second`, zero-padded likewise, and nothing after: the words a request or
/// a reply packs two byte runs into, compared a word at a time.
fn packs_two(words: &[u64], first: &[u8], second: &[u8]) -> bool
{
    let first_words = first.len().div_ceil(WORD);
    let second_words = second.len().div_ceil(WORD);
    let (Some(head), Some(tail)) = (
        words.get(..first_words),
        words.get(first_words..).filter(|t| t.len() == second_words),
    )
    else
    {
        return false;
    };
    head.iter()
        .zip(first.chunks(WORD))
        .chain(tail.iter().zip(second.chunks(WORD)))
        .all(|(&word, chunk)| word == u64::from_le_bytes(padded(chunk)))
}

/// A sink set request [`SetRequest::decode`] reads, which
/// [`set_request_holds`] holds to its contract, is built by
/// [`SetRequest::message`] into the words that contract reads it from: the
/// lengths, and the name and the settings packed from `data[1]`; so, by that
/// contract, the built request reads the same.
pub(crate) fn set_request_round_trip_holds(msg: &IpcMessage)
{
    let Ok(request) = SetRequest::decode(msg)
    else
    {
        return;
    };
    let built = request.message();
    assert!(
        built.as_ref().is_some_and(|b| {
            let (name, settings) = (request.name, request.settings);
            word_of(b, 0) == name.len() as u64 | ((settings.len() as u64) << 16)
                && packs_two(b.words().get(1..).unwrap_or_default(), name, settings)
        }),
        "a sink set request does not round-trip"
    );
}

/// A sink [`decode_list_reply`] reads, which [`list_reply_holds`] holds to
/// its contract, is built by [`SinkView::reply`] into the reply that
/// contract reads it from: [`QUERY_OK`], a count of 1 and the more bit in
/// the label, the state and the lengths, the cursor, the drops, and the name
/// and the settings packed from `data[3]`; so, by that contract, the built
/// reply reads the same.
pub(crate) fn list_reply_round_trip_holds(reply: &IpcMessage)
{
    let Ok(Some((view, more))) = decode_list_reply(reply)
    else
    {
        return;
    };
    let built = view.reply(more);
    assert!(
        built.as_ref().is_some_and(|b| {
            b.label == QUERY_OK | (1 << 16) | (u64::from(more) << 32)
                && word_of(b, 0)
                    == u64::from(view.state)
                        | ((view.name.len() as u64) << 8)
                        | ((view.settings.len() as u64) << 16)
                && (word_of(b, 1), word_of(b, 2)) == (view.cursor, view.drops)
                && packs_two(
                    b.words().get(3..).unwrap_or_default(),
                    view.name,
                    view.settings,
                )
        }),
        "a sink list reply does not round-trip"
    );
}

// ── log_flush: LOG_FLUSH ────────────────────────────────────────────────────

/// [`decode_request`] reads a new flush for a `data[0]` whose bit 0 is clear
/// and the token in `data[1]` for one whose bit 0 is set, an orderly end for
/// one whose bit 1 is set and a resume for one whose bit 2 is set, and
/// refuses a `data[0]` with any other bit set,
/// or with both bits 1 and 2; the request [`request`] builds reads the same.
pub(crate) fn flush_request_holds(msg: &IpcMessage)
{
    let flags = word_of(msg, 0);
    let kind = match flags & 6
    {
        0 => Some(Flush::Barrier),
        2 => Some(Flush::OrderlyEnd),
        4 => Some(Flush::Resume),
        _ => None,
    };
    let token = (flags & 1 == 1).then(|| word_of(msg, 1));
    let expected = match kind
    {
        Some(kind) if flags <= 7 => Ok(FlushRequest { token, kind }),
        _ => Err(FLUSH_INVALID),
    };
    assert_eq!(
        flush::decode_request(msg),
        expected,
        "a flush request was misread"
    );
    if let Ok(read) = expected
    {
        assert_eq!(
            flush::decode_request(&flush::request(read.token, read.kind)),
            Ok(read),
            "a flush request does not round-trip"
        );
    }
}

/// [`FlushAnswer::take`] reads a reply without a capability by its label and
/// words: [`FLUSHED`] and one word as flushed for that token,
/// [`FLUSH_PENDING`] and two as pending for the first with the second as its
/// hint, at most `u32::MAX`, [`FLUSH_GONE`] and no word as an earlier
/// instance's token, and as refusals [`FLUSH_INVALID`] and no word and
/// the request gate's with one of its codes, 1 to 5. Any other reply is
/// malformed, and each capability it carries is deleted. The reply
/// [`FlushAnswer::reply`] builds reads the same.
/// [`flush::next`] ends the wait on any answer but a pending one and a gone
/// token, and on those once no time is left. Else it asks again: with the pending
/// answer's token after the hint clamped to 1 ms and the time left, or for a
/// new flush (token 0) after 1 ms.
pub(crate) fn flush_answer_holds(reply: &IpcMessage, elapsed_ms: u64, bound_ms: u32)
{
    let mut deleted = Deleted::default();
    let got = FlushAnswer::take_with(reply, |cap| deleted.note(cap));
    let token = word_of(reply, 0);
    let retry_ms = u32::try_from(word_of(reply, 1)).unwrap_or(u32::MAX);
    let expected = match (reply.label, reply.word_count())
    {
        _ if !reply.caps().is_empty() => Err(Fault::Malformed),
        (FLUSHED, 1) => Ok(FlushAnswer::Flushed { token }),
        (FLUSH_PENDING, 2) => Ok(FlushAnswer::Pending { token, retry_ms }),
        (FLUSH_GONE, 0) => Ok(FlushAnswer::Gone),
        (FLUSH_INVALID, 0) => Err(Fault::Refused(FLUSH_INVALID)),
        (gate::REQUEST_REFUSED, 1) if (1..=5).contains(&token) =>
        {
            Err(Fault::Refused(gate::REQUEST_REFUSED))
        }
        _ => Err(Fault::Malformed),
    };
    assert_eq!(got, expected, "a flush reply was misread");
    assert!(deleted.are(reply.caps()), "a flush reply kept a capability");
    if let Ok(answer) = expected
    {
        assert_eq!(
            FlushAnswer::take_with(&answer.reply(), |_| {}),
            Ok(answer),
            "a flush reply does not round-trip"
        );
    }
    let left = u64::from(bound_ms).saturating_sub(elapsed_ms);
    let then = match expected
    {
        Ok(FlushAnswer::Pending { .. }) if left > 0 => Next::Again {
            token,
            wait_ms: u64::from(retry_ms).max(1).min(left),
        },
        Ok(FlushAnswer::Gone) if left > 0 => Next::Again {
            token: 0,
            wait_ms: 1,
        },
        _ => Next::Done,
    };
    assert_eq!(
        flush::next(got.ok(), elapsed_ms, bound_ms),
        then,
        "a flush wait misjudged its next step"
    );
    assert_eq!(
        flush::next(None, elapsed_ms, bound_ms),
        Next::Done,
        "a flush wait went on after no answer"
    );
}

/// logd's session-minter requests (`services/logd/docs/ipc-interface.md`
/// § Session minter), on `msg` badged `badge`: a request
/// [`log_labels::TABLE`] admits as one is read by
/// [`log_labels::decode_minter`] as the badge's minter, or refused with one
/// of its two codes; and what it reads, sent again as
/// [`log_labels::minter_message`] builds it, is read back the same, its
/// profile name of the name form.
pub(crate) fn log_minter_requests_hold(msg: &IpcMessage, badge: u64)
{
    use crate::log_labels::{TABLE, decode_minter, minter_message};
    let Some((minter, request)) = log_minter_request_decodes(&TABLE, msg, badge)
    else
    {
        return;
    };
    let sent = IpcMessage {
        badge,
        ..minter_message(&request)
    };
    assert!(
        sent.label == msg.label && sent.caps() == msg.caps(),
        "a logd session-minter request was built with another label or other caps"
    );
    let again = gate::gate_with(&TABLE, &sent, |_| {})
        .ok()
        .and_then(|admitted| {
            let LogOp::Minter(op) = admitted.op()
            else
            {
                return None;
            };
            decode_minter(op, &admitted).ok()
        });
    assert!(
        again == Some((minter, request)),
        "a logd session-minter request was not read back as it was built"
    );
}

/// A session-minter request on `msg` badged `badge` that `table` admits,
/// [`log_labels::TABLE`] or its session-minter rows alone, is read as its
/// badge's minter, an `OPEN_SESSION`'s profile name of [`profile_name_ok`]'s form, or
/// refused with one of the decoder's codes: the read, when there is one.
pub(crate) fn log_minter_request_decodes(
    table: &Table<LogOp, BadgeLayout>,
    msg: &IpcMessage,
    badge: u64,
) -> Option<(crate::log_labels::Minter, crate::log_labels::MinterRequest)>
{
    use crate::log_labels::{
        Minter, MinterRequest, SESSION_INVALID, SESSION_UNAUTHORIZED, decode_minter,
    };
    let msg = IpcMessage { badge, ..*msg };
    let admitted = gate::gate_with(table, &msg, |_| {}).ok()?;
    let LogOp::Minter(op) = admitted.op()
    else
    {
        return None;
    };
    match decode_minter(op, &admitted)
    {
        Ok((minter, request)) =>
        {
            assert!(
                Minter::from_identity(badge & BADGE_IDENTITY) == Some(minter),
                "a logd session-minter request was read as another minter's"
            );
            if let MinterRequest::Open(open) = request
            {
                let name = open.profile.as_bytes();
                assert!(
                    profile_name_ok(name.len(), |i| name.get(i).copied().unwrap_or(0)),
                    "a profile name outside the name form was read"
                );
            }
            Some((minter, request))
        }
        Err(code) =>
        {
            assert!(
                code == SESSION_UNAUTHORIZED || code == SESSION_INVALID,
                "a logd session-minter request was refused with another code"
            );
            None
        }
    }
}

/// A message on `msg` badged `badge` that a session's log endpoint admits
/// ([`crate::log_labels::SESSION_TABLE`]) is a stream label, its low 16 bits
/// and no bit of the shared labels, with no cap, on a client or a
/// session-service badge, or a crash report's; `END_SESSION` whole, with no
/// data word and no cap, on a session-minter badge; a reader's request whole,
/// on a reader badge, with the data words its label carries and no cap but
/// `LOG_SUBSCRIBE`'s one at most; or `CRASH_ORIGIN` whole, with no data word
/// and no cap, on a crash report's badge.
pub(crate) fn log_session_endpoint_holds(msg: &IpcMessage, badge: u64)
{
    use crate::log_labels::{
        CRASH_ORIGIN, CRASH_REPORT, END_SESSION, LOG_SUBSCRIBE, QUERY_HISTORY, QUERY_ORIGIN,
        QUERY_SLOT_IDENTITY, QUERY_SLOTS, ReadOp, SESSION_MINTER, SESSION_READER, SESSION_SERVICE,
        SESSION_TABLE, SessionOp, StreamOp,
    };
    use crate::stream_labels::{STREAM_BYTES, STREAM_RECORD, STREAM_REGISTER_NAME};
    let msg = IpcMessage { badge, ..*msg };
    let Ok(admitted) = gate::gate_with(&SESSION_TABLE, &msg, |_| {})
    else
    {
        return;
    };
    let kind = crate::badge::Badge::from_raw(badge).kind();
    let opcode = msg.label & 0xFFFF;
    let stream =
        kind == crate::badge::Kind::CLIENT || kind == SESSION_SERVICE || kind == CRASH_REPORT;
    let read = |label: u64, words: usize, caps: usize| {
        kind == SESSION_READER
            && msg.label == label
            && msg.word_count() == words
            && msg.caps().len() <= caps
    };
    let holds = match admitted.op()
    {
        SessionOp::Stream(op) =>
        {
            let label = match op
            {
                StreamOp::Bytes => STREAM_BYTES,
                StreamOp::Record => STREAM_RECORD,
                StreamOp::RegisterName => STREAM_REGISTER_NAME,
            };
            stream
                && opcode == label
                && msg.label & gate::SHARED_LABELS == 0
                && msg.caps().is_empty()
        }
        SessionOp::End =>
        {
            kind == SESSION_MINTER
                && msg.label == END_SESSION
                && msg.word_count() == 0
                && msg.caps().is_empty()
        }
        SessionOp::Read(ReadOp::Slots) => read(QUERY_SLOTS, 3, 0),
        SessionOp::Read(ReadOp::History) => read(QUERY_HISTORY, 5, 0),
        SessionOp::Read(ReadOp::Origin) => read(QUERY_ORIGIN, 1, 0),
        SessionOp::Read(ReadOp::SlotIdentity) => read(QUERY_SLOT_IDENTITY, 1, 0),
        SessionOp::Read(ReadOp::Subscribe) => read(LOG_SUBSCRIBE, 0, 1),
        SessionOp::CrashOrigin =>
        {
            kind == CRASH_REPORT
                && msg.label == CRASH_ORIGIN
                && msg.word_count() == 0
                && msg.caps().is_empty()
        }
    };
    assert!(holds, "a session's log endpoint admitted another message");
}

// ── stream_labels: a stream message's label and its answer ──────────────────

/// [`StreamAnswer::take`] reads a reply without a capability to a message
/// sent with the label `sent` by its label and words: 0 and no word as
/// taken; to a text message (id 10) or a record (15), 2 and no word as a name
/// unknown when `sent` has bit 30, 3 and one word as a full window with that
/// hint, from 1 to `u32::MAX` ms, and 5 and no word as an ended report; 1 and
/// no word as rejected, to a record alone; 4 and no word as a name refused, to
/// a registration (11) alone; and the request gate's refusal with one of its
/// codes, 1 to 5, as refused. Any other reply is malformed, and each capability
/// it carries is deleted.
pub(crate) fn stream_answer_holds(sent: u64, reply: &IpcMessage)
{
    let mut deleted = Deleted::default();
    let got = StreamAnswer::take_with(sent, reply, |cap| deleted.note(cap));
    let id = sent & 0xFFFF;
    let line = id == 10 || id == 15;
    let word = word_of(reply, 0);
    let answer = match (reply.label, reply.word_count())
    {
        (0, 0) => Some(StreamAnswer::Taken),
        (1, 0) if id == 15 => Some(StreamAnswer::Rejected),
        (2, 0) if line && (sent >> 30) & 1 == 1 => Some(StreamAnswer::NameUnknown),
        (3, 1) if line => Some(StreamAnswer::WindowFull {
            retry_ms: u32::try_from(word.max(1)).unwrap_or(u32::MAX),
        }),
        (4, 0) if id == 11 => Some(StreamAnswer::NameRefused),
        (5, 0) if line => Some(StreamAnswer::CrashReportEnded),
        (gate::REQUEST_REFUSED, 1) if (1..=5).contains(&word) => Some(StreamAnswer::Refused),
        _ => None,
    };
    let expected = answer
        .filter(|_| reply.caps().is_empty())
        .ok_or(Fault::Malformed);
    assert_eq!(got, expected, "a stream answer was misread");
    assert!(
        deleted.are(reply.caps()),
        "a stream answer kept a capability"
    );
}

/// [`level_of`] reads a label's level field (bits 26..30) of 1 to 8 as that
/// field less one and any other as [`LEVEL_INFO`]; the field [`level_bits`]
/// gives that level reads it back. [`sender_named`] reads bit 30,
/// [`length_of`] bits 16..26 and [`age_of`] bits 31..48 in units of
/// 1024 µs, each of which its writer ([`length_bits`], [`age_bits`]) gives
/// back. No field a writer sets reaches bit 48, and a rewrite of the length
/// or the age ([`with_length`], [`with_age`]) keeps every other bit.
pub(crate) fn stream_label_holds(label: u64)
{
    assert_eq!(
        age_of(label),
        ((label >> 31) & 0x1_FFFF) << 10,
        "a stream label's age was misread"
    );
    assert_eq!(
        age_of(age_bits(age_of(label))),
        age_of(label),
        "a stream age does not round-trip"
    );
    assert!(age_of(age_bits(label)) <= label, "a stream age grew");
    assert_eq!(age_bits(label) >> 48, 0, "a stream age reaches bit 48");
    assert_eq!(
        length_of(label),
        usize::try_from((label >> 16) & 0x3FF).unwrap_or(usize::MAX),
        "a stream label's length was misread"
    );
    let len = usize::try_from(label).unwrap_or(usize::MAX);
    assert_eq!(
        length_of(length_bits(length_of(label))),
        length_of(label),
        "a stream length does not round-trip"
    );
    assert_eq!(
        length_bits(len) >> 26,
        0,
        "a stream length leaves its field"
    );
    let field = (label >> 26) & 0xF;
    let level = if (1..=8).contains(&field)
    {
        field.saturating_sub(1)
    }
    else
    {
        LEVEL_INFO
    };
    assert_eq!(level_of(label), level, "a stream label's level was misread");
    assert_eq!(
        level_of(level_bits(level)),
        level,
        "a stream level does not round-trip"
    );
    assert_eq!(
        sender_named(label),
        label & (1 << 30) != 0,
        "a stream label's named bit was misread"
    );
    let age_field = 0x1_FFFF << 31;
    assert_eq!(
        with_age(label, label) & !age_field,
        label & !age_field,
        "an age rewrite changed another field"
    );
    let length_field = 0x3FF << 16;
    assert_eq!(
        with_length(label, len) & !length_field,
        label & !length_field,
        "a length rewrite changed another field"
    );
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use super::super::seeds::{fuzz_inputs, input_message, named_seeds, seed_messages};
    use super::super::word_of;
    use crate::IpcMessage;
    use crate::badge::Badge;
    use crate::gate::{BadgeLayout, Table};
    use crate::log_control::{SetRequest, decode_list_reply};
    use crate::log_flush::{self as flush, FlushAnswer};
    use crate::log_query::{
        HistoryRequest, Subscribed, decode_slots_request, decode_subscribe_request,
    };
    use crate::log_record::Record;
    use crate::stream_labels::{SENDER_NAMED, STREAM_BYTES, StreamAnswer, WINDOW_FULL};

    // Defect caught: seeds that no longer reach logd's decoders of a record
    // with a field, a query, a sink control or a flush request, or a client's
    // of its replies (a changed format leaves each refused at its first
    // check), so the search starts from no input past that refusal.
    #[test]
    fn the_seeds_reach_the_record_query_sink_and_flush_decoders()
    {
        let messages = seed_messages();
        let reaches =
            |f: &dyn Fn(&IpcMessage, &[u64]) -> bool| messages.iter().any(|(m, d)| f(m, d));
        assert!(
            fuzz_inputs(&["seeds"])
                .iter()
                .any(|i| Record::decode(i).is_ok_and(|r| r.fields().count() > 0))
        );
        assert!(reaches(&|m, _| decode_slots_request(m).is_ok()));
        assert!(reaches(&|m, _| HistoryRequest::decode(m).is_ok()));
        assert!(reaches(&|m, _| matches!(
            crate::log_query::SlotIdentity::decode(m),
            Some(crate::log_query::SlotIdentity::Recorded { .. })
        )));
        let origin = |previous: bool| {
            reaches(&|m, _| {
                crate::log_query::origin_entry(m)
                    .is_some_and(|origin| origin.session.is_none() == previous)
            })
        };
        assert!(origin(false) && origin(true));
        assert!(reaches(&|m, _| SetRequest::decode(m)
            .is_ok_and(|r| !r.name.is_empty() && !r.settings.is_empty())));
        assert!(reaches(
            &|m, _| decode_list_reply(m).is_ok_and(|r| r.is_some())
        ));
        assert!(reaches(&|m, _| flush::decode_request(m)
            .is_ok_and(
                |r| r.token == Some(word_of(m, 1)) && r.kind == flush::Flush::OrderlyEnd
            )));
        assert!(reaches(&|m, _| flush::decode_request(m)
            .is_ok_and(
                |r| r.token == Some(word_of(m, 1)) && r.kind == flush::Flush::Resume
            )));
        assert!(reaches(&|m, _| matches!(
            FlushAnswer::take_with(m, |_| {}),
            Ok(FlushAnswer::Pending { .. })
        )));
        let answers = |sent: u64, answer: StreamAnswer| {
            reaches(&|m, _| StreamAnswer::take_with(sent, m, |_| {}) == Ok(answer))
        };
        let named = STREAM_BYTES | SENDER_NAMED;
        assert!(answers(named, StreamAnswer::WindowFull { retry_ms: 40 }));
        assert!(answers(named, StreamAnswer::NameUnknown));
        assert!(answers(named, StreamAnswer::Refused));
        assert!(reaches(&|m, _| Subscribed::take_with(m, |_| {}).is_ok()));
        // An answer, but for the capability it carries.
        assert!(reaches(&|m, _| m.label == WINDOW_FULL
            && m.word_count() == 1
            && !m.caps().is_empty()));
    }

    // Defect caught: seeds that no longer reach logd's session-minter decoder
    // (an OPEN_SESSION, one with a read scope naming owners, a
    // RESET_SESSIONS) or a client's of a session's crash origin, so the search
    // starts from no input past their gate.
    #[test]
    fn the_seeds_reach_logds_session_minter_decoder()
    {
        let messages = seed_messages();
        let reaches =
            |f: &dyn Fn(&IpcMessage, &[u64]) -> bool| messages.iter().any(|(m, d)| f(m, d));
        // logd's session-minter requests, as `ipc_holds` checks them.
        let log_minter = |m: &IpcMessage| {
            let badged = IpcMessage {
                badge: crate::log_labels::SESSION_MINTER_BADGE,
                ..*m
            };
            let admitted =
                crate::gate::gate_with(&crate::log_labels::TABLE, &badged, |_| {}).ok()?;
            let crate::log_labels::LogOp::Minter(op) = admitted.op()
            else
            {
                return None;
            };
            crate::log_labels::decode_minter(op, &admitted)
                .ok()
                .map(|(_, request)| request)
        };
        assert!(reaches(&|m, _| matches!(
            log_minter(m),
            Some(crate::log_labels::MinterRequest::Open(_))
        )));
        assert!(reaches(&|m, _| matches!(
            log_minter(m),
            Some(crate::log_labels::MinterRequest::Open(open))
                if open.scope.system && open.scope.owners().len() > 1
        )));
        assert!(reaches(
            &|m, _| log_minter(m) == Some(crate::log_labels::MinterRequest::Reset)
        ));
        assert!(reaches(&|m, _| {
            crate::log_query::crash_origin(m).is_some_and(|origin| {
                matches!(origin, crate::log_query::CrashOrigin::Session { .. })
            })
        }));
    }

    // Defect caught: a row of the master log endpoint's table or of a
    // session's that no seed is admitted by, so the search starts from no
    // request of the operation past the gate's refusal.
    #[test]
    fn the_seeds_reach_every_row_of_logds_tables()
    {
        fn unreached<Op: Copy + PartialEq + core::fmt::Debug>(
            table: &Table<Op, BadgeLayout>,
            messages: &[(IpcMessage, std::vec::Vec<u64>)],
        ) -> Option<(Op, u8)>
        {
            table
                .rows()
                .iter()
                .find(|row| {
                    let badge =
                        Badge::with_identity_bits(row.kind, crate::log_labels::CLIENT_RIGHTS, 0)
                            .raw();
                    !messages.iter().any(|(msg, _)| {
                        let msg = IpcMessage { badge, ..*msg };
                        crate::gate::gate_with(table, &msg, |_| {})
                            .is_ok_and(|admitted| admitted.op() == row.op)
                    })
                })
                .map(|row| (row.op, row.kind.code()))
        }
        let messages = seed_messages();
        assert_eq!(unreached(&crate::log_labels::TABLE, &messages), None);
        assert_eq!(
            unreached(&crate::log_labels::SESSION_TABLE, &messages),
            None
        );
    }

    /// The prefixes of the file names of the seeds written for logd's query
    /// requests, in the order [`request_decoded`] reads them.
    const REQUEST_PREFIXES: [&str; 5] = [
        "slots-request",
        "history-request",
        "subscribe-request",
        "origin-request",
        "slot-identity-request",
    ];

    /// The outcome of the decoder of the request a seed named `name` was
    /// written for, or `None` for a seed of no logd query request.
    fn request_decoded(name: &str, msg: &IpcMessage) -> Option<Result<(), u64>>
    {
        let [slots, history, subscribe, origin, slot_identity] = REQUEST_PREFIXES;
        if name.starts_with(slots)
        {
            Some(decode_slots_request(msg).map(drop))
        }
        else if name.starts_with(history)
        {
            Some(HistoryRequest::decode(msg).map(drop))
        }
        else if name.starts_with(subscribe)
        {
            Some(decode_subscribe_request(msg).map(drop))
        }
        else if name.starts_with(origin)
        {
            Some(crate::log_query::decode_origin_request(msg).map(drop))
        }
        else if name.starts_with(slot_identity)
        {
            Some(crate::log_query::decode_slot_identity_request(msg).map(drop))
        }
        else
        {
            None
        }
    }

    // Defect caught: a changed request format that left a request seed on the
    // old one, so the search started from the decoder's refusal and never
    // from the request path the seed was written for.
    #[test]
    fn every_log_query_request_seed_is_decoded()
    {
        let mut decoded = [0usize; REQUEST_PREFIXES.len()];
        for (name, bytes) in named_seeds()
        {
            let msg = input_message(&bytes);
            if let Some(outcome) = request_decoded(&name, &msg)
            {
                assert_eq!(
                    outcome,
                    Ok(()),
                    "seed {name} is refused by its request's decoder"
                );
                for (count, prefix) in decoded.iter_mut().zip(REQUEST_PREFIXES)
                {
                    *count += usize::from(name.starts_with(prefix));
                }
            }
        }
        assert!(
            decoded.iter().all(|&count| count > 0),
            "a query request with no seed: {decoded:?} of {REQUEST_PREFIXES:?}"
        );
    }
}
