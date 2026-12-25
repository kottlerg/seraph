// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/log.rs

//! logd's protocols: logd reads a `STREAM_RECORD` payload
//! ([`Record::decode`]), its label ([`level_of`], [`sender_named`]), the query
//! requests ([`decode_slots_request`], [`HistoryRequest::decode`],
//! [`decode_subscribe_request`]), the sink control requests
//! ([`decode_list_request`], [`SetRequest::decode`]) and a flush request
//! ([`flush::decode_request`]); a client reads logd's replies ([`slot_entry`],
//! [`HistoryEntries`], [`Subscribed::decode`], [`decode_list_reply`],
//! [`FlushAnswer::decode`]). logd gates its labels ([`log_labels::served_on`]),
//! its session minters' requests and a session's log endpoint.

use super::{
    BADGE_IDENTITY, Input, WORD, byte, padded, request_gate_holds, same, same_bytes,
    wider_still_served, word_of,
};
use crate::badge::{Badge, Kind};
use crate::gate;
use crate::log_control::{
    SETTINGS_TEXT_MAX, SINK_NAME_MAX, SetRequest, SinkView, decode_list_reply, decode_list_request,
    list_request,
};
use crate::log_flush::{
    self as flush, FLUSH_INVALID, FLUSH_PENDING, FLUSH_VERSION_MISMATCH, FLUSHED, Flush,
    FlushAnswer, FlushRequest, Next,
};
use crate::log_query::{
    HISTORY_HEADER_WORDS, HistoryEntries, HistoryEntryView, HistoryPage, HistoryRequest,
    QUERY_INVALID, QUERY_OK, QUERY_VERSION_MISMATCH, SLOT_ENTRY_WORDS, SLOT_NAME_MAX, SLOTS_PAGE,
    SlotCursor, SlotFields, SlotPage, Subscribed, Walk, decode_slots_request,
    decode_subscribe_request, reply_count, reply_label, reply_more, reply_status, slot_entry,
    slots_request, subscribe_request,
};
use crate::log_record::{
    FieldSpan, Fields, KEY_MAX_LEN, Malformed, RECORD_MAX_BYTES, Record, RecordWriter, Span,
    field_at, is_valid_key, len_prefixed_at,
};
use crate::stream_labels::{
    LEVEL_INFO, age_bits, age_of, length_bits, length_of, level_bits, level_of, sender_named,
    with_age, with_length,
};
use crate::{IpcMessage, LOG_LABELS_VERSION, log_labels, stream_labels};

/// The checks of logd's protocols on `input`.
pub(super) fn holds(input: &Input<'_>)
{
    records_hold(input);
    queries_hold(input);
    sinks_hold(input);
    gates_hold(input);
    stream_label_holds(input.label());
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
    origin_wire_holds(msg);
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

/// logd's gates: its service endpoint's, its session minters' and a
/// session's log endpoint's.
fn gates_hold(input: &Input<'_>)
{
    let msg = input.message();
    log_gate_holds(input.label(), input.badge(), input.more_rights(6));
    input.gate_holds(&log_labels::MINTER_TABLE);
    input.gate_holds(&log_labels::SESSION_TABLE);
    // A session-minter request need carry no data word, so no input whose
    // `data[0]` is a minter's badge reaches its decode: each request is also
    // checked on both minters' badges.
    for minter in [
        input.badge(),
        log_labels::SESSION_MINTER_BADGE,
        log_labels::SESSION_MINTER_TEST_BADGE,
    ]
    {
        log_minter_requests_hold(msg, minter);
    }
    // A reader's request holds its version, not a badge, in `data[0]`: each
    // is also checked on the reader's badge.
    let reader = log_labels::READER_BADGE;
    request_gate_holds(&log_labels::SESSION_TABLE, msg, reader, input.shape_pair(6));
    log_session_endpoint_holds(msg, reader);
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

/// Bits of a `QUERY_HISTORY` request's `data[1]`
/// (`services/logd/docs/ipc-interface.md` § Queries): one badge, resume
/// before a `seq`, ascending from one, at a least level.
const ONE_BADGE: u64 = 1;

const RESUME: u64 = 2;

const ASCENDING: u64 = 4;

const LEAST: u64 = 8;

/// The receiver's version, as a request's `data[0]` carries it.
const VERSION: u64 = LOG_LABELS_VERSION as u64;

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

/// [`decode_slots_request`] refuses another version, then a `data[1]` other
/// than 0 (from the start) or 1 (resume after the badge, or a previous
/// slot's serial, `data[2]` and the state `data[3]`), and a state no slot
/// has; the request [`slots_request`]
/// builds of what it takes reads the same.
pub(crate) fn slots_request_holds(msg: &IpcMessage)
{
    let expected = if word_of(msg, 0) == VERSION
    {
        match (word_of(msg, 1), word_of(msg, 3))
        {
            (0, _) => Ok(None),
            (1, state @ 0..=3) => Ok(Some(SlotCursor {
                badge: word_of(msg, 2),
                state: byte(state, 0),
            })),
            _ => Err(QUERY_INVALID),
        }
    }
    else
    {
        Err(QUERY_VERSION_MISMATCH)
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

/// [`HistoryRequest::decode`] refuses another version, then a `data[1]` with
/// a bit past the four the label defines or with both the resume and the
/// ascending bit, and a least level past `LEVEL_DEBUG` (7); it reads the badge
/// from `data[2]`, the `seq` from `data[3]`, the level from `data[4]` and the
/// epoch from `data[5]`, each only under its bit; the request
/// [`HistoryRequest::message`] builds of what it takes reads the same.
pub(crate) fn history_request_holds(msg: &IpcMessage)
{
    let flags = word_of(msg, 1);
    let expected = if word_of(msg, 0) != VERSION
    {
        Err(QUERY_VERSION_MISMATCH)
    }
    else if flags & !(ONE_BADGE | RESUME | ASCENDING | LEAST) != 0
        || flags & (RESUME | ASCENDING) == RESUME | ASCENDING
        || (flags & LEAST != 0 && word_of(msg, 4) > crate::stream_labels::LEVEL_DEBUG)
    {
        Err(QUERY_INVALID)
    }
    else
    {
        let walk = if flags & ASCENDING == 0
        {
            Walk::Down {
                before: (flags & RESUME != 0).then(|| word_of(msg, 3)),
            }
        }
        else
        {
            Walk::Up {
                from: word_of(msg, 3),
                epoch: word_of(msg, 5),
            }
        };
        Ok(HistoryRequest {
            badge: (flags & ONE_BADGE != 0).then(|| word_of(msg, 2)),
            walk,
            least: (flags & LEAST != 0).then(|| byte(word_of(msg, 4), 0)),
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

/// [`decode_subscribe_request`] refuses another version, then a request
/// without exactly one capability, and else takes that capability; the
/// request [`subscribe_request`] builds reads the same.
pub(crate) fn subscribe_request_holds(msg: &IpcMessage)
{
    let expected = match (word_of(msg, 0) == VERSION, msg.caps())
    {
        (false, _) => Err(QUERY_VERSION_MISMATCH),
        (true, &[signal]) => Ok(signal),
        (true, _) => Err(QUERY_INVALID),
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

/// [`Subscribed::decode`] returns a reply's status when it is not
/// [`QUERY_OK`], refuses a [`QUERY_OK`] reply without exactly one capability,
/// and else reads the token and the four words; the reply
/// [`Subscribed::reply`] builds of it reads the same.
pub(crate) fn subscribed_holds(msg: &IpcMessage)
{
    let expected = match (msg.label & 0xFFFF, msg.caps())
    {
        (QUERY_OK, &[token]) => Ok(Subscribed {
            token,
            index: word_of(msg, 0),
            epoch: word_of(msg, 1),
            oldest: word_of(msg, 2),
            next: word_of(msg, 3),
        }),
        (QUERY_OK, _) => Err(QUERY_INVALID),
        (status, _) => Err(status),
    };
    assert_eq!(
        Subscribed::decode(msg),
        expected,
        "a subscribe reply was misread"
    );
    if let Ok(subscribed) = expected
    {
        assert_eq!(
            Subscribed::decode(&subscribed.reply()),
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

/// A [`QUERY_ORIGIN`] request [`log_query::decode_origin_request`] takes
/// names a session reference other than 0 and is built again the same by
/// [`log_query::origin_request`]; a reply [`log_query::origin_entry`] reads
/// is read again the same from what [`log_query::origin_reply`] builds of it.
///
/// [`QUERY_ORIGIN`]: crate::log_labels::QUERY_ORIGIN
pub(crate) fn origin_wire_holds(msg: &IpcMessage)
{
    use crate::log_query::{decode_origin_request, origin_entry, origin_reply, origin_request};
    if let Ok(session) = decode_origin_request(msg)
    {
        assert!(session != 0, "the system's origin was taken as a session's");
        assert_eq!(
            decode_origin_request(&origin_request(session)),
            Ok(session),
            "an origin request does not round-trip"
        );
    }
    if let Some(origin) = origin_entry(msg)
    {
        assert_eq!(
            origin_entry(&origin_reply(&origin)),
            Some(origin),
            "an origin does not round-trip"
        );
    }
}

/// A [`CRASH_ORIGIN`] request [`log_query::decode_crash_origin_request`] takes
/// carries the version, as [`log_query::crash_origin_request`] builds it; a
/// reply [`log_query::crash_origin`] reads is read again the same from what
/// [`log_query::crash_origin_reply`] builds of it, and names the system's
/// origin only with no owner.
///
/// [`CRASH_ORIGIN`]: crate::log_labels::CRASH_ORIGIN
pub(crate) fn crash_origin_wire_holds(msg: &IpcMessage)
{
    use crate::log_query::{
        CrashOrigin, crash_origin, crash_origin_reply, crash_origin_request,
        decode_crash_origin_request,
    };
    if decode_crash_origin_request(msg).is_ok()
    {
        assert_eq!(
            msg.word(0),
            crash_origin_request().word(0),
            "a crash origin request of another version was taken"
        );
    }
    if let Some(origin) = crash_origin(msg)
    {
        assert!(
            origin != CrashOrigin::System || (msg.word(1) == 0 && msg.word(2) == 0),
            "the system's origin was read with an owner"
        );
        assert_eq!(
            crash_origin(&crash_origin_reply(&origin)),
            Some(origin),
            "a crash origin does not round-trip"
        );
    }
}

/// A [`QUERY_SLOT_IDENTITY`] request [`log_query::decode_slot_identity_request`]
/// takes names a slot serial other than 0 and is built again the same by
/// [`log_query::slot_identity_request`].
///
/// [`QUERY_SLOT_IDENTITY`]: crate::log_labels::QUERY_SLOT_IDENTITY
pub(crate) fn slot_identity_request_holds(msg: &IpcMessage)
{
    use crate::log_query::{decode_slot_identity_request, slot_identity_request};
    if let Ok(serial) = decode_slot_identity_request(msg)
    {
        assert!(serial != 0, "serial 0 was taken as a slot's");
        assert_eq!(
            decode_slot_identity_request(&slot_identity_request(serial)),
            Ok(serial),
            "a slot identity request does not round-trip"
        );
    }
}

/// A [`QUERY_SLOT_IDENTITY`] reply [`log_query::SlotIdentity::decode`] reads
/// is built again by [`log_query::SlotIdentity::reply`] and read again the
/// same.
///
/// [`QUERY_SLOT_IDENTITY`]: crate::log_labels::QUERY_SLOT_IDENTITY
pub(crate) fn slot_identity_reply_holds(msg: &IpcMessage)
{
    if let Some(identity) = crate::log_query::SlotIdentity::decode(msg)
    {
        let reply = identity.reply();
        assert!(
            reply.is_some(),
            "a slot identity that decodes does not encode"
        );
        if let Some(reply) = reply
        {
            assert_eq!(
                crate::log_query::SlotIdentity::decode(&reply),
                Some(identity),
                "a slot identity does not round-trip"
            );
        }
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

/// [`decode_list_request`] refuses another version and else reads the index
/// in `data[1]`; the request [`list_request`] builds reads the same.
pub(crate) fn list_request_holds(msg: &IpcMessage)
{
    let expected = if word_of(msg, 0) == VERSION
    {
        Ok(word_of(msg, 1))
    }
    else
    {
        Err(QUERY_VERSION_MISMATCH)
    };
    assert_eq!(
        decode_list_request(msg),
        expected,
        "a sink list request was misread"
    );
    let index = word_of(msg, 1);
    assert_eq!(
        decode_list_request(&list_request(index)),
        Ok(index),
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

/// [`SetRequest::decode`] refuses another version, then lengths (`data[1]`:
/// the name's in bits 0..16, the settings' in 16..32, nothing above) past
/// [`SINK_NAME_MAX`] or [`SETTINGS_TEXT_MAX`] or past the delivered words,
/// and else reads the name from `data[2]` and the settings from the word
/// after it.
pub(crate) fn set_request_holds(msg: &IpcMessage)
{
    let lengths = word_of(msg, 1);
    let (name_len, settings_len) = (
        usize::try_from(lengths & 0xFFFF).unwrap_or(usize::MAX),
        usize::try_from((lengths >> 16) & 0xFFFF).unwrap_or(usize::MAX),
    );
    let runs = two_runs(msg.data_bytes(), 2 * WORD, name_len, settings_len).filter(|_| {
        lengths >> 32 == 0 && name_len <= SINK_NAME_MAX && settings_len <= SETTINGS_TEXT_MAX
    });
    let got = SetRequest::decode(msg);
    match (word_of(msg, 0) == VERSION, runs)
    {
        (false, _) => assert!(
            got == Err(QUERY_VERSION_MISMATCH),
            "a sink set request of another version was taken"
        ),
        (true, None) => assert!(
            got == Err(QUERY_INVALID),
            "a bad sink set request was taken"
        ),
        (true, Some((name, settings))) => assert!(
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
/// version, the lengths, and the name and the settings packed from `data[2]`;
/// so, by that contract, the built request reads the same.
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
            word_of(b, 0) == VERSION
                && word_of(b, 1) == name.len() as u64 | ((settings.len() as u64) << 16)
                && packs_two(b.words().get(2..).unwrap_or_default(), name, settings)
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

/// [`decode_request`] refuses another version, reads a new flush for a
/// `data[1]` whose bit 0 is clear and the token in `data[2]` for one whose
/// bit 0 is set, an orderly end for one whose bit 1 is set and a resume for
/// one whose bit 2 is set, and refuses a `data[1]` with any other bit set,
/// or with both bits 1 and 2; the request [`request`] builds reads the same.
pub(crate) fn flush_request_holds(msg: &IpcMessage)
{
    let flags = word_of(msg, 1);
    let kind = match flags & 6
    {
        0 => Some(Flush::Barrier),
        2 => Some(Flush::OrderlyEnd),
        4 => Some(Flush::Resume),
        _ => None,
    };
    let token = (flags & 1 == 1).then(|| word_of(msg, 2));
    let expected = match (word_of(msg, 0) == VERSION, kind)
    {
        (false, _) => Err(FLUSH_VERSION_MISMATCH),
        (true, Some(kind)) if flags <= 7 => Ok(FlushRequest { token, kind }),
        (true, _) => Err(FLUSH_INVALID),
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

/// [`FlushAnswer::decode`] reads a label of [`FLUSHED`] as flushed for the
/// token in `data[0]`, one of [`FLUSH_PENDING`] as pending for that token
/// with the hint in `data[1]`, at most `u32::MAX`, and any other label as
/// its refusal; the reply [`FlushAnswer::reply`] builds reads the same.
/// [`next`] ends the wait on any answer but a pending one, and on a pending
/// one once no time is left, and else asks again with its token after the
/// hint clamped to 1 ms and the time left.
pub(crate) fn flush_answer_holds(reply: &IpcMessage, elapsed_ms: u64, bound_ms: u32)
{
    let token = word_of(reply, 0);
    let retry_ms = u32::try_from(word_of(reply, 1)).unwrap_or(u32::MAX);
    let expected = match reply.label
    {
        FLUSHED => Ok(FlushAnswer::Flushed { token }),
        FLUSH_PENDING => Ok(FlushAnswer::Pending { token, retry_ms }),
        status => Err(status),
    };
    assert_eq!(
        FlushAnswer::decode(reply),
        expected,
        "a flush reply was misread"
    );
    if let Ok(answer) = expected
    {
        assert_eq!(
            FlushAnswer::decode(&answer.reply()),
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
        _ => Next::Done,
    };
    assert_eq!(
        flush::next(Some(reply), elapsed_ms, bound_ms),
        then,
        "a flush wait misjudged its next step"
    );
    assert_eq!(
        flush::next(None, elapsed_ms, bound_ms),
        Next::Done,
        "a flush wait went on after no answer"
    );
}

/// [`log_labels::served_on`] serves the stream labels on any client badge
/// and on a crash report's badge, `CRASH_ORIGIN` on a crash report's badge
/// alone, the query labels on a client badge carrying the query or the follow
/// right, the sink labels on one carrying the control right and the flush
/// label on one carrying the flush right; no label on another kind, the
/// session minter among them; and a badge carrying more rights of its kind is
/// served every label the badge is (`services/logd/docs/ipc-interface.md`
/// § Endpoint).
pub(crate) fn log_gate_holds(label_id: u64, raw: u64, more: u16)
{
    let badge = Badge::from_raw(raw);
    assert!(
        !(badge.kind() == log_labels::SESSION_MINTER && log_labels::served_on(label_id, raw)),
        "a label was served on the session minter"
    );
    if !log_labels::served_on(label_id, raw)
    {
        return;
    }
    let crash = badge.kind() == log_labels::CRASH_REPORT;
    assert!(
        badge.kind() == Kind::CLIENT || crash,
        "a label was served on another kind"
    );
    assert!(
        !crash
            || matches!(
                label_id,
                stream_labels::STREAM_BYTES
                    | stream_labels::STREAM_RECORD
                    | stream_labels::STREAM_REGISTER_NAME
                    | log_labels::CRASH_ORIGIN
            ),
        "a crash report's badge was served a label but its stream's and CRASH_ORIGIN"
    );
    let rights = badge.rights();
    let defined = match label_id
    {
        stream_labels::STREAM_BYTES
        | stream_labels::STREAM_RECORD
        | stream_labels::STREAM_REGISTER_NAME => true,
        log_labels::CRASH_ORIGIN =>
        {
            assert!(crash, "CRASH_ORIGIN was served on a client badge");
            true
        }
        log_labels::QUERY_SLOTS
        | log_labels::QUERY_HISTORY
        | log_labels::QUERY_ORIGIN
        | log_labels::QUERY_SLOT_IDENTITY
        | log_labels::LOG_SUBSCRIBE =>
        {
            assert!(
                rights.contains(log_labels::LOG_QUERY_AUTHORITY)
                    || rights.contains(log_labels::LOG_FOLLOW_AUTHORITY),
                "a query was served without the query or follow right"
            );
            true
        }
        log_labels::SINK_LIST | log_labels::SINK_SET =>
        {
            assert!(
                rights.contains(log_labels::LOG_CONTROL_AUTHORITY),
                "a sink label was served without the control right"
            );
            true
        }
        log_labels::LOG_FLUSH =>
        {
            assert!(
                rights.contains(log_labels::LOG_FLUSH_AUTHORITY),
                "a flush was served without the flush right"
            );
            true
        }
        _ => false,
    };
    assert!(defined, "logd served a label it does not define");
    wider_still_served(log_labels::served_on, label_id, badge, more);
}

/// logd's session-minter requests (`services/logd/docs/ipc-interface.md`
/// § Session minter), on `msg` badged `badge`: a request
/// [`crate::log_labels::MINTER_TABLE`] admits is read by
/// [`crate::log_labels::decode_minter`] as the badge's minter, or refused
/// with one of its two codes; what it reads, sent again as
/// [`crate::log_labels::minter_message`] builds it, is read back the same,
/// its profile name of the name form; and a message
/// [`crate::log_labels::SESSION_TABLE`] admits on `badge` is as
/// [`log_session_endpoint_holds`] says.
pub(crate) fn log_minter_requests_hold(msg: &IpcMessage, badge: u64)
{
    use crate::log_labels::{MINTER_TABLE, decode_minter, minter_message};
    log_session_endpoint_holds(msg, badge);
    let Some((minter, request)) = log_minter_request_decodes(msg, badge)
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
    let again = gate::gate_with(&MINTER_TABLE, &sent, |_| {})
        .ok()
        .and_then(|admitted| decode_minter(&admitted).ok());
    assert!(
        again == Some((minter, request)),
        "a logd session-minter request was not read back as it was built"
    );
}

/// A request on `msg` badged `badge` that logd's minter table admits is
/// read as its badge's minter, an `OPEN_SESSION`'s profile name of the name
/// form, or refused with one of the decoder's codes: the read, when there is
/// one.
pub(crate) fn log_minter_request_decodes(
    msg: &IpcMessage,
    badge: u64,
) -> Option<(crate::log_labels::Minter, crate::log_labels::MinterRequest)>
{
    use crate::log_labels::{
        MINTER_TABLE, Minter, MinterRequest, PROFILE_NAME_MAX, SESSION_INVALID,
        SESSION_UNAUTHORIZED, decode_minter,
    };
    let msg = IpcMessage { badge, ..*msg };
    let admitted = gate::gate_with(&MINTER_TABLE, &msg, |_| {}).ok()?;
    match decode_minter(&admitted)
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
                    !name.is_empty()
                        && name.len() <= PROFILE_NAME_MAX
                        && name.iter().all(|&b| b.is_ascii_lowercase()
                            || b.is_ascii_digit()
                            || matches!(b, b'.' | b'_' | b'+' | b'-')),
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
/// on a reader badge, with no cap but `LOG_SUBSCRIBE`'s one at most; or
/// `CRASH_ORIGIN` whole, with one data word and no cap, on a crash report's
/// badge.
pub(crate) fn log_session_endpoint_holds(msg: &IpcMessage, badge: u64)
{
    use crate::log_labels::{
        CRASH_ORIGIN, CRASH_REPORT, END_SESSION, LOG_SUBSCRIBE, QUERY_HISTORY, QUERY_ORIGIN,
        QUERY_SLOT_IDENTITY, QUERY_SLOTS, SESSION_MINTER, SESSION_READER, SESSION_SERVICE,
        SESSION_TABLE, SessionOp,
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
    let read = |label: u64| kind == SESSION_READER && msg.label == label && msg.caps().is_empty();
    let holds = match admitted.op()
    {
        SessionOp::Bytes => stream && opcode == STREAM_BYTES && msg.caps().is_empty(),
        SessionOp::Record => stream && opcode == STREAM_RECORD && msg.caps().is_empty(),
        SessionOp::RegisterName =>
        {
            stream && opcode == STREAM_REGISTER_NAME && msg.caps().is_empty()
        }
        SessionOp::End =>
        {
            kind == SESSION_MINTER
                && msg.label == END_SESSION
                && msg.word_count() == 0
                && msg.caps().is_empty()
        }
        SessionOp::Slots => read(QUERY_SLOTS),
        SessionOp::History => read(QUERY_HISTORY),
        SessionOp::Origin => read(QUERY_ORIGIN),
        SessionOp::SlotIdentity => read(QUERY_SLOT_IDENTITY),
        SessionOp::Subscribe =>
        {
            kind == SESSION_READER && msg.label == LOG_SUBSCRIBE && msg.caps().len() <= 1
        }
        SessionOp::CrashOrigin =>
        {
            kind == CRASH_REPORT
                && msg.label == CRASH_ORIGIN
                && msg.word_count() == 1
                && msg.caps().is_empty()
        }
    } && msg.label & gate::SHARED_LABELS != gate::SHARED_LABELS;
    assert!(holds, "a session's log endpoint admitted another message");
}

// ── stream_labels: a STREAM_BYTES or STREAM_RECORD label ────────────────────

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
    use super::super::seeds::{fuzz_inputs, input_message, named_seeds, seed_messages};
    use super::super::word_of;
    use crate::IpcMessage;
    use crate::log_control::{SetRequest, decode_list_reply};
    use crate::log_flush::{self as flush, FlushAnswer};
    use crate::log_query::{HistoryRequest, decode_slots_request, decode_subscribe_request};
    use crate::log_record::Record;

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
        assert!(reaches(&|m, _| SetRequest::decode(m)
            .is_ok_and(|r| !r.name.is_empty() && !r.settings.is_empty())));
        assert!(reaches(
            &|m, _| decode_list_reply(m).is_ok_and(|r| r.is_some())
        ));
        assert!(reaches(&|m, _| flush::decode_request(m)
            .is_ok_and(
                |r| r.token == Some(word_of(m, 2)) && r.kind == flush::Flush::OrderlyEnd
            )));
        assert!(reaches(&|m, _| flush::decode_request(m)
            .is_ok_and(
                |r| r.token == Some(word_of(m, 2)) && r.kind == flush::Flush::Resume
            )));
        assert!(reaches(&|m, _| matches!(
            FlushAnswer::decode(m),
            Ok(FlushAnswer::Pending { .. })
        )));
    }

    // Defect caught: seeds that no longer reach logd's session decoders (an
    // OPEN_SESSION, one with a read scope naming owners, a RESET_SESSIONS, a
    // session endpoint's END_SESSION, stream bytes and a reader's request, a
    // QUERY_ORIGIN request), so the search starts from no input past their
    // gate or version word.
    #[test]
    fn the_seeds_reach_logds_session_decoders()
    {
        let messages = seed_messages();
        let reaches =
            |f: &dyn Fn(&IpcMessage, &[u64]) -> bool| messages.iter().any(|(m, d)| f(m, d));
        // logd's session-minter requests and a session endpoint's messages,
        // as `ipc_holds` checks them.
        let log_minter = |m: &IpcMessage| {
            let badged = IpcMessage {
                badge: crate::log_labels::SESSION_MINTER_BADGE,
                ..*m
            };
            crate::gate::gate_with(&crate::log_labels::MINTER_TABLE, &badged, |_| {})
                .ok()
                .and_then(|admitted| crate::log_labels::decode_minter(&admitted).ok())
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
        assert!(reaches(&|m, _| {
            let badged = IpcMessage {
                badge: crate::log_labels::READER_BADGE,
                ..*m
            };
            crate::gate::gate_with(&crate::log_labels::SESSION_TABLE, &badged, |_| {})
                .is_ok_and(|admitted| admitted.op() == crate::log_labels::SessionOp::History)
        }));
        assert!(reaches(
            &|m, _| log_minter(m) == Some(crate::log_labels::MinterRequest::Reset)
        ));
        assert!(reaches(&|m, _| {
            let badged = IpcMessage {
                badge: crate::log_labels::END_BADGE,
                ..*m
            };
            crate::gate::gate_with(&crate::log_labels::SESSION_TABLE, &badged, |_| {})
                .is_ok_and(|admitted| admitted.op() == crate::log_labels::SessionOp::End)
        }));
        assert!(reaches(&|m, _| {
            crate::gate::gate_with(&crate::log_labels::SESSION_TABLE, m, |_| {})
                .is_ok_and(|admitted| admitted.op() == crate::log_labels::SessionOp::Bytes)
        }));
        assert!(reaches(
            &|m, _| crate::log_query::decode_origin_request(m).is_ok()
        ));
        // A crash report's stream and CRASH_ORIGIN, admitted on its badge,
        // which `ipc_holds` reads from `data[0]`.
        let crash_op = |m: &IpcMessage| {
            let badged = IpcMessage {
                badge: m.word(0),
                ..*m
            };
            crate::gate::gate_with(&crate::log_labels::SESSION_TABLE, &badged, |_| {})
                .ok()
                .filter(|_| crate::log_labels::is_crash_report(badged.badge))
                .map(|admitted| admitted.op())
        };
        assert!(reaches(
            &|m, _| crash_op(m) == Some(crate::log_labels::SessionOp::Bytes)
        ));
        assert!(reaches(
            &|m, _| crash_op(m) == Some(crate::log_labels::SessionOp::CrashOrigin)
        ));
        assert!(reaches(&|m, _| {
            crate::log_query::crash_origin(m).is_some_and(|origin| {
                matches!(origin, crate::log_query::CrashOrigin::Session { .. })
            })
        }));
    }

    /// The prefixes of the file names of the seeds written for logd's query
    /// requests, each of which carries `LOG_LABELS_VERSION` in `data[0]`, in
    /// the order [`request_decoded`] reads them.
    const REQUEST_PREFIXES: [&str; 6] = [
        "slots-request",
        "history-request",
        "subscribe-request",
        "origin-request",
        "slot-identity-request",
        "crash-origin-request",
    ];

    /// The outcome of the decoder of the request a seed named `name` was
    /// written for, or `None` for a seed of no logd query request.
    fn request_decoded(name: &str, msg: &IpcMessage) -> Option<Result<(), u64>>
    {
        let [
            slots,
            history,
            subscribe,
            origin,
            slot_identity,
            crash_origin,
        ] = REQUEST_PREFIXES;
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
        else if name.starts_with(crash_origin)
        {
            Some(crate::log_query::decode_crash_origin_request(msg))
        }
        else
        {
            None
        }
    }

    // Defect caught: a bump of `LOG_LABELS_VERSION` that left a request seed
    // on the old version, so the search started from the version refusal
    // and never from the request paths the seed was written for.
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
        let [slots, history, _, origin, slot_identity, crash_origin] = decoded;
        assert!(
            slots > 0 && history > 0 && origin > 0 && slot_identity > 0 && crash_origin > 0,
            "no seed of a slots, a history, an origin, a slot identity or a crash origin \
             request: {decoded:?}"
        );
    }
}
