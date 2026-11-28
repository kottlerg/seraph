// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property.rs

//! The contract of this crate's parsers of hostile input as one property over
//! any input, [`ipc_holds`], which the fuzz target `ipc` (`xtask/fuzz/targets`)
//! drives, the replay test of the checked-in inputs under `fuzz/ipc/` runs on
//! every `cargo xtask test`, and the proofs of `log_record.rs`, `log_query.rs`,
//! `procmgr_snapshot.rs`, `svcmgr_labels.rs` and `memmgr_capture.rs` check on
//! every input up to their bounds (docs/testing.md § Fuzzing, § Bounded
//! verification).
//!
//! The decoders read what another process sent across an IPC boundary: logd
//! reads a `STREAM_RECORD` payload ([`Record::decode`]) and the query
//! requests ([`decode_slots_request`], [`HistoryRequest::decode`],
//! [`decode_subscribe_request`]); a query's client reads logd's replies
//! ([`slot_entry`], [`HistoryEntries`], [`Subscribed::decode`]); a core
//! writer or a restorer reads procmgr's snapshot object ([`Header::decode`]
//! and the entries after it); svcmgr reads a client's name ([`unpack_name`])
//! and a stop holder svcmgr's stop-source list ([`unpack_stop_source`]);
//! procmgr reads memmgr's capture descriptors ([`Descriptor::decode`]) and
//! memmgr a request's destination ([`dest_spans`]). Each check states the
//! contract from the module's documentation and the protocol document it
//! names, by its own reading of the bits and bytes, never through the code it
//! checks, save that a check of a walk runs the walk's step, which a check of
//! its own holds to its contract, and that a round trip runs the encoder of
//! the same format.
//!
//! The crate's other decoders of received messages are not yet in this
//! property.

use syscall_abi::{MSG_CAP_SLOTS_MAX, MSG_DATA_WORDS_MAX, PAGE_SIZE};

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
use crate::memmgr_capture::{Chunk, DESCRIPTOR_WORDS, Descriptor, Region, RegionClass, dest_spans};
use crate::procmgr_snapshot::{
    CHECKPOINT_BYTES, Checkpoint, ENTRY_BYTES, HEADER_BYTES, Header, IMAGE_HASH_BYTES,
    LAYOUT_VERSION, MAGIC, RegionEntry, Run, THREAD_HEAD_BYTES, ThreadRecord, checkpoint_offset,
    layout_pages, threads_offset,
};
use crate::svcmgr_labels::{
    LIST_STOP_SOURCES_PAGE, NAME_MAX, NAME_WORDS, STOP_SOURCE_WORDS, STOP_SOURCES_HEADER_WORDS,
    pack_name, pack_stop_source, unpack_name, unpack_stop_source,
};
use crate::{IpcMessage, LOG_LABELS_VERSION};

/// Words of an input before a message's data words: its label, its shape
/// (the count of its capabilities, and the indices and offsets the checks
/// read it at), and its [`MSG_CAP_SLOTS_MAX`] capabilities.
pub(crate) const META_WORDS: usize = 2 + MSG_CAP_SLOTS_MAX;

/// The input's words: the meta words and a whole message's data words.
const MAX_WORDS: usize = META_WORDS + MSG_DATA_WORDS_MAX;

/// Bytes of one word.
const WORD: usize = 8;

/// The longest input the property reads: [`MAX_WORDS`] words. A longer one
/// is read to this length.
pub const MAX_INPUT: usize = MAX_WORDS * WORD;

/// Check the parsers' contract on `input`, read to [`MAX_INPUT`] bytes: as
/// bytes, a record's payload and a snapshot object's layout; and as up to
/// [`MAX_WORDS`] little-endian words, a last partial word zero-padded, the
/// meta words of a message, then its data words.
///
/// # Panics
///
/// When a parser breaks its contract on `input`: a defect of the parser.
pub fn ipc_holds(input: &[u8])
{
    let input = input.get(..MAX_INPUT).unwrap_or(input);
    let mut words = [0u64; MAX_WORDS];
    for (word, chunk) in words.iter_mut().zip(input.chunks(WORD))
    {
        *word = u64::from_le_bytes(padded(chunk));
    }
    let words = words.get(..input.len().div_ceil(WORD)).unwrap_or_default();
    let shape = words.get(1).copied().unwrap_or(0);
    bytes_hold(input, shape);
    messages_hold(words, shape);
}

/// The checks of the byte formats: the record codec, over the whole input
/// and over the bytes of its data words, and procmgr's snapshot object.
fn bytes_hold(input: &[u8], shape: u64)
{
    let body = input.get(META_WORDS * WORD..).unwrap_or_default();
    record_holds(input);
    record_holds(body);
    record_round_trip_holds(input);
    record_round_trip_holds(body);
    writer_holds(input);
    let payload = input.get(..RECORD_MAX_BYTES).unwrap_or(input);
    for off in 0..=payload.len().saturating_add(1)
    {
        prefixed_holds(payload, off, 1);
        prefixed_holds(payload, off, 2);
        field_holds(payload, off);
        fields_step_holds(payload, off);
    }
    for len in 0..=KEY_MAX_LEN.saturating_add(1)
    {
        key_holds(input.get(..len).unwrap_or(input));
    }
    span_holds(
        u16::from_le_bytes([byte(shape, 2), byte(shape, 3)]),
        u16::from_le_bytes([byte(shape, 4), byte(shape, 5)]),
        input,
    );
    pack_holds(body);

    header_holds(input);
    for at in (0..=input.len()).step_by(WORD)
    {
        checkpoint_holds(input, at);
        thread_holds(input, at);
        thread_round_trip_holds::<MAX_INPUT>(input, at);
    }
    for index in 0..=input.len() / ENTRY_BYTES
    {
        region_holds::<MAX_INPUT>(input, index);
        run_holds::<MAX_INPUT>(input, u64::from(byte(shape, 1)), index);
    }
}

/// The checks of the message formats, over the message the meta words and
/// the data words make, and over the data words alone.
fn messages_hold(words: &[u64], shape: u64)
{
    let at = |i: usize| words.get(i).copied().unwrap_or(0);
    let cap_count = usize::from(byte(shape, 0)) % (MSG_CAP_SLOTS_MAX + 1);
    let caps = words.get(2..).unwrap_or_default();
    let caps = caps.get(..cap_count).unwrap_or(caps);
    let data = words.get(META_WORDS..).unwrap_or_default();
    let msg = message(at(0), caps, data);

    // logd's query requests and replies.
    reply_label_holds(at(0), usize::from(byte(shape, 2)), shape >> 24);
    slots_request_holds(&msg);
    history_request_holds(&msg);
    subscribe_request_holds(&msg);
    subscribed_holds(&msg);
    for index in 0..=SLOTS_PAGE
    {
        slot_entry_holds(&msg, index);
        slot_round_trip_holds(&msg, index);
    }
    history_holds(&msg);
    history_round_trip_holds(&msg);
    for offset in 0..=data.len()
    {
        history_step_holds(&msg, offset, usize::from(byte(shape, 4)));
    }

    // procmgr's snapshot layout.
    layout_holds(at(0), shape);

    // svcmgr's names and stop sources.
    for len in 0..=NAME_MAX.saturating_add(1)
    {
        name_holds(data, len);
        name_round_trip_holds(data, len);
    }
    for index in 0..=LIST_STOP_SOURCES_PAGE
    {
        stop_source_holds(data, index);
        stop_source_round_trip_holds(data, index);
    }

    // memmgr's capture descriptors and destination.
    for window in data.windows(DESCRIPTOR_WORDS)
    {
        if let Ok(window) = window.try_into()
        {
            descriptor_holds(window);
        }
    }
    let pages = data.get(5..).unwrap_or_default();
    dest_spans_holds(
        at(META_WORDS + 4),
        pages.get(..cap_count).unwrap_or(pages),
        at(META_WORDS + 1),
        at(META_WORDS + 2),
    );
}

/// Up to eight bytes of `chunk`, zero-padded to eight.
fn padded(chunk: &[u8]) -> [u8; WORD]
{
    let mut le = [0u8; WORD];
    le.iter_mut().zip(chunk).for_each(|(dst, &src)| *dst = src);
    le
}

/// Byte `i` of `word`, little-endian.
fn byte(word: u64, i: usize) -> u8
{
    word.to_le_bytes().get(i).copied().unwrap_or(0)
}

/// A received message: `label`, `data` (to [`MSG_DATA_WORDS_MAX`] words) and
/// `caps` (to [`MSG_CAP_SLOTS_MAX`]).
pub(crate) fn message(label: u64, caps: &[u64], data: &[u64]) -> IpcMessage
{
    let data = data.get(..MSG_DATA_WORDS_MAX).unwrap_or(data);
    let caps = caps.get(..MSG_CAP_SLOTS_MAX).unwrap_or(caps);
    caps.iter()
        .fold(IpcMessage::builder(label).words(0, data), |b, &cap| {
            b.cap(cap)
        })
        .build()
}

/// Data word `i` of `msg`, or 0 past its count (`IpcMessage::word`'s
/// contract).
fn word_of(msg: &IpcMessage, i: usize) -> u64
{
    msg.words().get(i).copied().unwrap_or(0)
}

/// The little-endian value of the `width` bytes (at most 8) at `at`, if they
/// are all in `bytes`.
fn le(bytes: &[u8], at: usize, width: usize) -> Option<u64>
{
    let raw = bytes.get(at..)?.get(..width.min(WORD))?;
    Some(u64::from_le_bytes(padded(raw)))
}

/// The little-endian word at byte `at`, if it is all in `bytes`.
fn le64(bytes: &[u8], at: usize) -> Option<u64>
{
    le(bytes, at, WORD)
}

/// Whether `a` and `b` hold the same bytes, compared a word at a time, so a
/// bounded proof unwinds a loop of a word's 8 bytes rather than one of the
/// whole length.
fn same_bytes(a: &[u8], b: &[u8]) -> bool
{
    a.len() == b.len()
        && a.chunks(WORD)
            .zip(b.chunks(WORD))
            .all(|(x, y)| padded(x) == padded(y))
}

/// Whether `a` and `b` are the same bytes of one buffer: the same start and
/// length.
fn same(a: &[u8], b: &[u8]) -> bool
{
    core::ptr::eq(a, b)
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
/// than 0 (from the start) or 1 (resume after the badge `data[2]` and the
/// state `data[3]`), and a state no slot has; the request [`slots_request`]
/// builds of what it takes reads the same.
pub(crate) fn slots_request_holds(msg: &IpcMessage)
{
    let expected = if word_of(msg, 0) == VERSION
    {
        match (word_of(msg, 1), word_of(msg, 3))
        {
            (0, _) => Ok(None),
            (1, state @ 0..=2) => Ok(Some(SlotCursor {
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
/// badge, the state (bits 0..8 of the second word) and the name length (bits
/// 8..16) and the instance number (bits 32..64), the exit reason, the name's
/// six words, the serial and the generation. It refuses an index at or past
/// the label's count or the reply's words, a name longer than
/// [`SLOT_NAME_MAX`] and a generation past `u32::MAX`; a page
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
        && name_len <= SLOT_NAME_MAX
        && u32::try_from(at(10)).is_ok();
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
        (u64::from(entry.generation), u64::from(entry.instance)),
        (at(10), at(1) >> 32),
        "a slot's generation or instance number was misread"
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
            name: entry.name(),
        });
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
            again.instance
        ),
        (
            fields.badge,
            fields.state,
            fields.exit_reason,
            fields.serial,
            fields.generation,
            fields.instance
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

// ── procmgr_snapshot: the SNAPSHOT object's layout ──────────────────────────

/// The header's flags: complete, image, checkpoint
/// (`services/procmgr/docs/ipc-interface.md` § Snapshot object layout).
const SNAPSHOT_FLAGS: u64 = 0b111;

/// The checkpoint flag.
const CHECKPOINT: u64 = 0b100;

/// A checkpoint's declarations: no debug, no core, private image.
const DECLARATIONS: u64 = 0b111;

/// The byte after the image's hash in the header.
const HASH_END: usize = 64 + IMAGE_HASH_BYTES;

/// Page size as a `u128`, for the layout's arithmetic.
const PAGE: u128 = PAGE_SIZE as u128;

/// The pages `bytes` take, by a shift rather than a division, which a bounded
/// proof checks much faster.
fn pages_of(bytes: u128) -> u128
{
    bytes.saturating_add(PAGE - 1) >> PAGE_SIZE.trailing_zeros()
}

/// A layout's size by its own reading, in bytes, of `entries` regions and
/// runs and `tail` bytes after them: the header, 32 bytes an entry, the tail.
fn layout_bytes(entries: u128, tail: u128) -> u128
{
    // An entry is 32 bytes, so the product is a shift; `entries` is at most
    // `2 * u64::MAX` here, so it cannot overflow.
    entries
        .checked_shl(ENTRY_BYTES.trailing_zeros())
        .unwrap_or(u128::MAX)
        .saturating_add(HEADER_BYTES as u128)
        .saturating_add(tail)
}

/// [`layout_pages`] counts the pages of a layout of `entries` entries and
/// `tail` bytes, refusing a byte count past `u64::MAX`; [`threads_offset`]
/// and [`checkpoint_offset`] place the thread records after the entries and
/// the checkpoint section after the records, refusing an offset past
/// `usize::MAX`.
pub(crate) fn layout_holds(entries: u64, tail: u64)
{
    let bytes = layout_bytes(entries.into(), tail.into());
    let pages = u64::try_from(bytes)
        .ok()
        .and_then(|_| u64::try_from(pages_of(bytes)).ok());
    assert_eq!(
        layout_pages(entries, tail),
        pages,
        "a layout's pages were miscounted"
    );
    assert_eq!(
        threads_offset(entries),
        usize::try_from(layout_bytes(entries.into(), 0)).ok(),
        "the thread records were misplaced"
    );
    assert_eq!(
        checkpoint_offset(entries, tail),
        usize::try_from(bytes).ok(),
        "the checkpoint section was misplaced"
    );
}

/// [`Header::decode`] reads the header's eight words from byte 0, the
/// image's hash at bytes 64..128 and three words after it; it refuses a header
/// not all in `bytes`, another magic or version, a flag past the three it
/// defines, a layout of no page, and a header whose entries, thread records
/// and checkpoint section do not fit its layout pages; [`Header::encode`]
/// writes a header it takes to the same bytes.
pub(crate) fn header_holds(bytes: &[u8])
{
    let got = Header::decode(bytes);
    let w = |at: usize| le64(bytes, at).unwrap_or(0);
    let flags = w(16);
    let section = if flags & CHECKPOINT == 0
    {
        0
    }
    else
    {
        CHECKPOINT_BYTES as u128
    };
    let entries = u128::from(w(40)).saturating_add(u128::from(w(48)));
    let tail = u128::from(w(HASH_END.saturating_add(16))).saturating_add(section);
    let need = layout_bytes(entries, tail);
    let taken = bytes.len() >= HEADER_BYTES
        && w(0) == MAGIC
        && w(8) == LAYOUT_VERSION
        && flags & !SNAPSHOT_FLAGS == 0
        && w(24) != 0
        && need <= u128::from(u64::MAX)
        && pages_of(need) <= u128::from(w(24));
    let Some(header) = got
    else
    {
        assert!(!taken, "a well-formed snapshot header was refused");
        return;
    };
    assert!(taken, "an ill-formed snapshot header was taken");
    let mut out = [0u8; HEADER_BYTES];
    assert!(
        header.encode(&mut out).is_some(),
        "a header did not fit its own size"
    );
    assert_eq!(
        Some(&out[..]),
        bytes.get(..HEADER_BYTES),
        "a header does not re-encode to itself"
    );
}

/// [`Checkpoint::decode`] reads a section of thirteen words and the image's
/// hash at byte `at`, refusing one not all in `bytes` and declarations past
/// the three defined; [`Checkpoint::encode`] writes a section it takes to the
/// same bytes.
pub(crate) fn checkpoint_holds(bytes: &[u8], at: usize)
{
    let got = Checkpoint::decode(bytes, at);
    let section = bytes
        .get(at..)
        .and_then(|rest| rest.get(..CHECKPOINT_BYTES));
    let taken = section.is_some_and(|s| le64(s, 11 * WORD).is_some_and(|d| d & !DECLARATIONS == 0));
    let Some(checkpoint) = got
    else
    {
        assert!(!taken, "a well-formed checkpoint section was refused");
        return;
    };
    assert!(taken, "an ill-formed checkpoint section was taken");
    let mut out = [0u8; CHECKPOINT_BYTES];
    assert!(
        checkpoint.encode(&mut out, 0).is_some(),
        "a section did not fit its own size"
    );
    assert_eq!(
        Some(&out[..]),
        section,
        "a checkpoint section does not re-encode to itself"
    );
}

/// The 32 bytes of entry `index` of the layout `bytes`, from byte
/// `HEADER_BYTES + 32 * index`.
fn entry_in(bytes: &[u8], index: Option<usize>) -> Option<&[u8]>
{
    let off = index?.checked_mul(ENTRY_BYTES)?.checked_add(HEADER_BYTES)?;
    bytes.get(off..)?.get(..ENTRY_BYTES)
}

/// The four words of an entry's bytes.
fn entry_words(entry: &[u8]) -> [u64; 4]
{
    [0, WORD, 2 * WORD, 3 * WORD].map(|at| le64(entry, at).unwrap_or(0))
}

/// [`RegionEntry::decode`] reads region `index` as the four words of entry
/// `index`, refusing an entry not all in `bytes`; [`RegionEntry::encode`]
/// writes what it takes to the same bytes, into a buffer of `N` bytes, at
/// least `bytes.len()`.
pub(crate) fn region_holds<const N: usize>(bytes: &[u8], index: usize)
{
    let mut out = [0u8; N];
    let out = out.get_mut(..bytes.len()).unwrap_or_default();
    let region = entry_in(bytes, Some(index));
    let Some(got) = RegionEntry::decode(bytes, index)
    else
    {
        assert!(region.is_none(), "a region entry was refused");
        return;
    };
    assert!(region.is_some(), "a region entry past the layout was taken");
    let entry = region.unwrap_or_default();
    assert_eq!(
        [got.va, got.pages, got.flags, got.first_page],
        entry_words(entry),
        "a region entry was misread"
    );
    assert!(
        got.encode(out, index).is_some(),
        "a region entry did not fit its place"
    );
    assert_eq!(
        entry_in(out, Some(index)),
        region,
        "a region entry does not round-trip"
    );
}

/// [`Run::decode`] reads run `index` after `regions` regions as the four
/// words of entry `regions + index`, refusing an entry not all in `bytes`;
/// [`Run::encode`] writes what it takes to the same bytes, into a buffer of
/// `N` bytes, at least `bytes.len()`.
pub(crate) fn run_holds<const N: usize>(bytes: &[u8], regions: u64, index: usize)
{
    let mut out = [0u8; N];
    let out = out.get_mut(..bytes.len()).unwrap_or_default();
    let at = usize::try_from(regions)
        .ok()
        .and_then(|r| r.checked_add(index));
    let run = entry_in(bytes, at);
    let Some(got) = Run::decode(bytes, regions, index)
    else
    {
        assert!(run.is_none(), "a run entry was refused");
        return;
    };
    assert!(run.is_some(), "a run entry past the layout was taken");
    let entry = run.unwrap_or_default();
    assert_eq!(
        [got.va, got.pages, got.flags, got.object_page],
        entry_words(entry),
        "a run entry was misread"
    );
    assert!(
        got.encode(out, regions, index).is_some(),
        "a run entry did not fit its place"
    );
    assert_eq!(entry_in(out, at), run, "a run entry does not round-trip");
}

/// [`ThreadRecord::decode`] reads the record at byte `at`: its four head
/// words (the index, the state, and the register file's and the extended
/// state's byte lengths), the register file after the head, and the extended
/// state after the register file padded to 8; it refuses a record not all in
/// `bytes` with its padding, and returns the byte after the padded extended
/// state.
pub(crate) fn thread_holds(bytes: &[u8], at: usize)
{
    let got = ThreadRecord::decode(bytes, at);
    let w = |i: usize| {
        i.checked_mul(WORD)
            .and_then(|off| at.checked_add(off))
            .and_then(|off| le64(bytes, off))
    };
    let place = || -> Option<[usize; 5]> {
        let regs = usize::try_from(w(2)?).ok()?;
        let ext = usize::try_from(w(3)?).ok()?;
        let regs_at = at.checked_add(THREAD_HEAD_BYTES)?;
        let ext_at = regs_at.checked_add(regs.checked_next_multiple_of(WORD)?)?;
        let end = ext_at.checked_add(ext.checked_next_multiple_of(WORD)?)?;
        (end <= bytes.len()).then_some([regs_at, regs, ext_at, ext, end])
    };
    let Some([regs_at, regs, ext_at, ext, end]) = place()
    else
    {
        assert!(got.is_none(), "an ill-formed thread record was taken");
        return;
    };
    assert!(got.is_some(), "a well-formed thread record was refused");
    let Some((record, next)) = got
    else
    {
        return;
    };
    assert_eq!(next, end, "a thread record's end was misplaced");
    assert_eq!(
        (Some(record.index), Some(record.state)),
        (w(0), w(1)),
        "a thread record's head was misread"
    );
    assert!(
        bytes
            .get(regs_at..)
            .and_then(|r| r.get(..regs))
            .is_some_and(|r| same(record.regs, r)),
        "a thread's register file was misread"
    );
    assert!(
        bytes
            .get(ext_at..)
            .and_then(|r| r.get(..ext))
            .is_some_and(|r| same(record.ext, r)),
        "a thread's extended state was misread"
    );
}

/// A thread record [`ThreadRecord::decode`] takes at byte `at`, which
/// [`thread_holds`] holds to its contract, [`ThreadRecord::encode`] writes
/// to the same head and bytes, its padding zeroed, ending at the same byte,
/// into a buffer of `N` bytes, at least `bytes.len()`.
pub(crate) fn thread_round_trip_holds<const N: usize>(bytes: &[u8], at: usize)
{
    let Some((record, end)) = ThreadRecord::decode(bytes, at)
    else
    {
        return;
    };
    let place = || -> Option<[usize; 2]> {
        let regs_at = at.checked_add(THREAD_HEAD_BYTES)?;
        let ext_at = regs_at.checked_add(record.regs.len().checked_next_multiple_of(WORD)?)?;
        Some([regs_at, ext_at])
    };
    let Some([regs_at, ext_at]) = place()
    else
    {
        return;
    };
    let mut out = [0xA5u8; N];
    let out = out.get_mut(..bytes.len()).unwrap_or_default();
    assert_eq!(
        record.encode(out, at),
        Some(end),
        "a thread record re-encoded to another end"
    );
    assert_eq!(
        out.get(at..regs_at),
        bytes.get(at..regs_at),
        "a thread record's head does not round-trip"
    );
    assert_eq!(
        out.get(regs_at..).and_then(|r| r.get(..record.regs.len())),
        Some(record.regs),
        "a register file does not round-trip"
    );
    assert_eq!(
        out.get(ext_at..).and_then(|r| r.get(..record.ext.len())),
        Some(record.ext),
        "an extended state does not round-trip"
    );
    for (from, to) in [
        (regs_at.saturating_add(record.regs.len()), ext_at),
        (ext_at.saturating_add(record.ext.len()), end),
    ]
    {
        assert!(
            out.get(from..to)
                .is_some_and(|pad| pad.iter().all(|&b| b == 0)),
            "a thread record's padding was not zeroed"
        );
    }
}

// ── svcmgr_labels: names and stop sources ───────────────────────────────────

/// [`unpack_name`] reads a `len`-byte name from `words`, byte `i` from byte
/// `i % 8` of word `i / 8`, zero-padded to [`NAME_MAX`]; it refuses a length
/// of 0 or past [`NAME_MAX`] and words too few for the length.
pub(crate) fn name_holds(words: &[u64], len: usize)
{
    let got = unpack_name(words, len);
    let taken = (1..=NAME_MAX).contains(&len) && words.len() >= len.div_ceil(WORD);
    let Some(name) = got
    else
    {
        assert!(!taken, "a well-formed name was refused");
        return;
    };
    assert!(taken, "an ill-formed name was taken");
    for (w, chunk) in name.chunks(WORD).enumerate()
    {
        let word = words.get(w).copied().unwrap_or(0);
        for (j, &b) in chunk.iter().enumerate()
        {
            let i = w.saturating_mul(WORD).saturating_add(j);
            let expected = if i < len { byte(word, j) } else { 0 };
            assert_eq!(b, expected, "a name's bytes were misread");
        }
    }
}

/// A name [`unpack_name`] reads, which [`name_holds`] holds to its
/// contract, [`pack_name`] packs to the words it was read from, the bytes
/// past its length zero.
pub(crate) fn name_round_trip_holds(words: &[u64], len: usize)
{
    let Some(name) = unpack_name(words, len)
    else
    {
        return;
    };
    let mut packed = [0u64; NAME_WORDS];
    assert_eq!(
        pack_name(name.get(..len).unwrap_or_default(), &mut packed),
        Some(len.div_ceil(WORD)),
        "a name packed to another length"
    );
    for (w, &got) in packed.iter().enumerate()
    {
        // The bytes of word `w` the name holds; the rest pack as zero.
        let held = len.saturating_sub(w.saturating_mul(WORD)).min(WORD);
        let mask = u32::try_from(WORD.saturating_sub(held).saturating_mul(8))
            .ok()
            .and_then(|shift| u64::MAX.checked_shr(shift))
            .unwrap_or(0);
        assert_eq!(
            got,
            words.get(w).copied().unwrap_or(0) & mask,
            "a name does not round-trip"
        );
    }
}

/// [`pack_name`] refuses a name past [`NAME_MAX`], leaving its words zero, and
/// packs every other into its words, byte `i` at byte `i % 8` of word `i / 8`,
/// the bytes past it zero.
pub(crate) fn pack_holds(name: &[u8])
{
    let mut packed = [u64::MAX; NAME_WORDS];
    let got = pack_name(name, &mut packed);
    if name.len() > NAME_MAX
    {
        assert_eq!(got, None, "an over-long name was packed");
        assert!(
            packed.iter().all(|&w| w == 0),
            "a refused name left its words set"
        );
        return;
    }
    assert_eq!(
        got,
        Some(name.len().div_ceil(WORD)),
        "a name packed to another length"
    );
    for (i, &w) in packed.iter().enumerate()
    {
        for (j, &b) in w.to_le_bytes().iter().enumerate()
        {
            let at = i.saturating_mul(WORD).saturating_add(j);
            assert_eq!(
                b,
                name.get(at).copied().unwrap_or(0),
                "a name was mispacked"
            );
        }
    }
}

/// Whether two read stop sources are the same: the class, the length and the
/// name's bytes, compared a word at a time.
fn same_entry(
    a: Option<(u64, [u8; NAME_MAX], usize)>,
    b: Option<(u64, [u8; NAME_MAX], usize)>,
) -> bool
{
    match (a, b)
    {
        (None, None) => true,
        (Some((class_a, name_a, len_a)), Some((class_b, name_b, len_b))) =>
        {
            class_a == class_b && len_a == len_b && same_bytes(&name_a, &name_b)
        }
        _ => false,
    }
}

/// [`unpack_stop_source`] reads entry `index` of a `LIST_STOP_SOURCES` reply
/// as the [`STOP_SOURCE_WORDS`] words after the two header words and `index`
/// entries: the class, the name's length and the name; it refuses an index at
/// or past the count `words[0]`, an entry not all in `words` and a name
/// [`unpack_name`] refuses.
pub(crate) fn stop_source_holds(words: &[u64], index: usize)
{
    let got = unpack_stop_source(words, index);
    let count = words.first().copied().unwrap_or(0);
    let entry = index
        .checked_mul(STOP_SOURCE_WORDS)
        .and_then(|i| i.checked_add(STOP_SOURCES_HEADER_WORDS))
        .and_then(|base| words.get(base..)?.get(..STOP_SOURCE_WORDS));
    let expected = entry
        .filter(|_| u64::try_from(index).is_ok_and(|i| i < count))
        .and_then(|e| {
            let len = usize::try_from(*e.get(1)?).ok()?;
            let name = unpack_name(e.get(2..)?, len)?;
            Some((*e.first()?, name, len))
        });
    assert!(same_entry(got, expected), "a stop source was misread");
}

/// A stop source [`unpack_stop_source`] reads, which [`stop_source_holds`]
/// holds to its contract, [`pack_stop_source`] writes to an entry that reads
/// the same.
pub(crate) fn stop_source_round_trip_holds(words: &[u64], index: usize)
{
    let got = unpack_stop_source(words, index);
    let Some((class, name, len)) = got
    else
    {
        return;
    };
    let mut out = [0u64; STOP_SOURCES_HEADER_WORDS + STOP_SOURCE_WORDS];
    assert!(
        pack_stop_source(&mut out, 0, class, name.get(..len).unwrap_or_default()),
        "a stop source did not fit its entry"
    );
    if let Some(count) = out.first_mut()
    {
        *count = 1;
    }
    assert!(
        same_entry(unpack_stop_source(&out, 0), got),
        "a stop source does not round-trip"
    );
}

// ── memmgr_capture: CAPTURE_CHUNKS descriptors and destination ──────────────

/// The class a region's code names.
fn class_of(code: u64) -> RegionClass
{
    match code
    {
        0 => RegionClass::Demand,
        1 => RegionClass::Image,
        2 => RegionClass::Zero,
        3 => RegionClass::Object,
        other => RegionClass::Unknown(other),
    }
}

/// [`Descriptor::decode`] reads the four words, the address, the pages, the
/// kind word and the extra word (`services/memmgr/docs/ipc-interface.md`
/// § Label 31): it refuses no page and an address off a page boundary; of
/// kind 0, a region: its protection in bits 8..16 of the kind word, its class
/// in 16..20 and its flags in 20..23, its first object page the extra word; of
/// kind 1, a chunk: its backed mask in 16..32, its written mask in 32..48 and
/// its pending bit 48, with a zero extra word, at most 16 pages and no mask
/// bit at or past them; of kind 2, a range, with no other bit and a zero extra
/// word; it refuses a bit no field of the kind has and every other kind.
/// [`Descriptor::encode`] writes what it takes to the same words.
pub(crate) fn descriptor_holds(words: [u64; DESCRIPTOR_WORDS])
{
    let [va, pages, kind, extra] = words;
    let field = |shift: u32, mask: u64| (kind >> shift) & mask;
    let expected = if pages == 0 || va & (PAGE_SIZE - 1) != 0
    {
        None
    }
    else
    {
        match kind & 0xF
        {
            0 if kind & !0x7F_FF0F == 0 => Some(Descriptor::Region(Region {
                va,
                pages,
                class: class_of(field(16, 0xF)),
                prot: field(8, 0xFF),
                flags: field(20, 0b111),
                first_page: extra,
            })),
            1 if kind & !0x1_FFFF_FFFF_000F == 0 && extra == 0 && pages <= 16 =>
            {
                let backed = u16::try_from(field(16, 0xFFFF)).unwrap_or(u16::MAX);
                let written = u16::try_from(field(32, 0xFFFF)).unwrap_or(u16::MAX);
                let past = u32::MAX.wrapping_shl(u32::try_from(pages).unwrap_or(u32::MAX));
                (u32::from(backed | written) & past == 0).then_some(Descriptor::Chunk(Chunk {
                    va,
                    pages,
                    backed,
                    written,
                    pending: kind & (1 << 48) != 0,
                }))
            }
            2 if kind == 2 && extra == 0 => Some(Descriptor::Range { va, pages }),
            _ => None,
        }
    };
    let got = Descriptor::decode(words);
    assert_eq!(got, expected, "a capture descriptor was misread");
    if let Some(descriptor) = got
    {
        assert_eq!(
            descriptor.encode(),
            words,
            "a descriptor does not re-encode to itself"
        );
    }
}

/// [`dest_spans`] refuses a destination whose caps' pages sum past `u64::MAX`,
/// a `from + count` past it, and a `from + count` past the pages the caps
/// hold; it else gives, in cap order, each cap's share of pages
/// `from..from + count` of the run that is not empty: the cap, the page
/// offset into it (from page `offset` of the first cap, saturating at
/// `u64::MAX`, and from page 0 of each later one) and the pages.
pub(crate) fn dest_spans_holds(offset: u64, pages: &[u64], from: u64, count: u64)
{
    let total = pages
        .iter()
        .fold(0u128, |sum, &p| sum.saturating_add(u128::from(p)));
    let end = u128::from(from).saturating_add(u128::from(count));
    let taken = total <= u128::from(u64::MAX) && end <= total;
    let Some(mut spans) = dest_spans(offset, pages, from, count)
    else
    {
        assert!(!taken, "a destination that holds the pages was refused");
        return;
    };
    assert!(
        taken,
        "a destination that does not hold the pages was taken"
    );
    let mut base = 0u128;
    for (i, &held) in pages.iter().enumerate()
    {
        let top = base.saturating_add(u128::from(held));
        let (lo, hi) = (base.max(u128::from(from)), top.min(end));
        if lo < hi
        {
            let first = if i == 0 { u128::from(offset) } else { 0 };
            let at =
                u64::try_from(first.saturating_add(lo.saturating_sub(base))).unwrap_or(u64::MAX);
            let len = u64::try_from(hi.saturating_sub(lo)).unwrap_or(u64::MAX);
            assert_eq!(
                spans.next(),
                Some((i, at, len)),
                "a destination span was misplaced"
            );
        }
        base = top;
    }
    assert_eq!(
        spans.next(),
        None,
        "a destination gave a span past its pages"
    );
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use std::vec::Vec;

    use std::string::String;

    use super::{MAX_INPUT, META_WORDS, MSG_CAP_SLOTS_MAX, WORD, byte, ipc_holds, message, padded};
    use crate::IpcMessage;
    use crate::log_query::{HistoryRequest, decode_slots_request, decode_subscribe_request};
    use crate::log_record::Record;
    use crate::procmgr_snapshot::Header;

    /// The checked-in inputs of the fuzz target `ipc` of the `kinds` given
    /// (`seeds`, `regressions`).
    fn fuzz_inputs(kinds: &[&str]) -> Vec<Vec<u8>>
    {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/ipc");
        let mut inputs = Vec::new();
        for kind in kinds
        {
            let Ok(entries) = std::fs::read_dir(dir.join(kind))
            else
            {
                continue;
            };
            for entry in entries
            {
                inputs.push(std::fs::read(entry.unwrap().path()).unwrap());
            }
        }
        inputs
    }

    // Defect caught: a decoder change that breaks its contract on an input
    // the fuzz target once found or started from; `cargo xtask test` replays
    // every checked-in input of fuzz/ipc/ on each change.
    #[test]
    fn every_checked_in_fuzz_input_holds_the_parser_contract()
    {
        let inputs = fuzz_inputs(&["seeds", "regressions"]);
        assert!(!inputs.is_empty(), "no checked-in input under fuzz/ipc");
        for bytes in &inputs
        {
            ipc_holds(bytes);
        }
    }

    // Defect caught: seeds that no longer reach a record with a field or a
    // snapshot header the decoders take, so the search starts from no input
    // of the two byte formats past their first refusals.
    #[test]
    fn the_seeds_reach_a_record_and_a_snapshot_header()
    {
        let inputs = fuzz_inputs(&["seeds"]);
        assert!(
            inputs
                .iter()
                .any(|i| Record::decode(i).is_ok_and(|r| r.fields().count() > 0))
        );
        assert!(inputs.iter().any(|i| Header::decode(i).is_some()));
    }

    /// The seeds of the fuzz target `ipc`, each with its file name.
    fn named_seeds() -> Vec<(String, Vec<u8>)>
    {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/ipc/seeds");
        std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| {
                let path = entry.unwrap().path();
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                (name, std::fs::read(&path).unwrap())
            })
            .collect()
    }

    /// The message the fuzz target reads `input` as ([`ipc_holds`]): its
    /// label, the capabilities its shape word counts, and its data words.
    fn input_message(input: &[u8]) -> IpcMessage
    {
        let input = input.get(..MAX_INPUT).unwrap_or(input);
        let words: Vec<u64> = input
            .chunks(WORD)
            .map(|chunk| u64::from_le_bytes(padded(chunk)))
            .collect();
        let shape = words.get(1).copied().unwrap_or(0);
        let cap_count = usize::from(byte(shape, 0)) % (MSG_CAP_SLOTS_MAX + 1);
        let caps = words.get(2..).unwrap_or_default();
        let caps = caps.get(..cap_count).unwrap_or(caps);
        let data = words.get(META_WORDS..).unwrap_or_default();
        message(words.first().copied().unwrap_or(0), caps, data)
    }

    /// The prefixes of the file names of the seeds written for logd's query
    /// requests, each of which carries `LOG_LABELS_VERSION` in `data[0]`, in
    /// the order [`request_decoded`] reads them.
    const REQUEST_PREFIXES: [&str; 3] = ["slots-request", "history-request", "subscribe-request"];

    /// The outcome of the decoder of the request a seed named `name` was
    /// written for, or `None` for a seed of no logd query request.
    fn request_decoded(name: &str, msg: &IpcMessage) -> Option<Result<(), u64>>
    {
        let [slots, history, subscribe] = REQUEST_PREFIXES;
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
        let [slots, history, _] = decoded;
        assert!(
            slots > 0 && history > 0,
            "no seed of a slots or a history request: {decoded:?}"
        );
    }
}
