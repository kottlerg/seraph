// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/log_record.rs

//! The payload of one [`STREAM_RECORD`](crate::stream_labels::STREAM_RECORD)
//! message: a log record whose message text and fields arrive as separate,
//! length-delimited parts (`services/logd/docs/ipc-interface.md`
//! § `stream_labels::STREAM_RECORD`).
//!
//! The payload is the message length (two bytes, little-endian) and the
//! message bytes, then, for each field, the key length (one byte), the key
//! bytes, the value length (two bytes, little-endian), and the value bytes. A
//! key is 1 to [`KEY_MAX_LEN`] bytes of `[a-z0-9_]`; a value is any bytes. A
//! record is at most [`RECORD_MAX_BYTES`] long and fills its payload exactly.
//!
//! The sender builds a record with [`RecordWriter`], which clips a record
//! that does not fit rather than splitting it; a receiver checks one with
//! [`Record::decode`] and reads its fields as [`Span`]s into the payload.

// Under `rustc-dep-of-std` the crate root is `no_core`, and a submodule needs
// its own prelude import (see `recv_guard.rs`).
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use core::fmt;

use syscall_abi::MSG_DATA_WORDS_MAX;

/// Longest record, in bytes. Sixty data words: a record fits one
/// `STREAM_RECORD` message, and one handover `RECORD` chunk, whose four
/// header words leave sixty for it
/// (`services/logd/docs/handover-protocol.md` § `RECORD`). Bounds one log
/// message, not a count.
pub const RECORD_MAX_BYTES: usize = 480;

/// Longest field key, in bytes.
pub const KEY_MAX_LEN: usize = 32;

/// Bytes of the message length that opens a record.
const MESSAGE_LEN_BYTES: usize = 2;
/// Bytes of a field's key length.
const KEY_LEN_BYTES: usize = 1;
/// Bytes of a field's value length.
const VALUE_LEN_BYTES: usize = 2;

const _: () = assert!(
    RECORD_MAX_BYTES <= MSG_DATA_WORDS_MAX * 8
        && RECORD_MAX_BYTES <= u16::MAX as usize
        && KEY_MAX_LEN <= u8::MAX as usize
);

/// Whether `key` is a valid field key: 1 to [`KEY_MAX_LEN`] bytes, each a
/// lower-case ASCII letter, a digit, or `_`. `const`, so `seraph::log!`
/// rejects a bad key at compile time.
#[must_use]
pub const fn is_valid_key(key: &[u8]) -> bool
{
    if key.is_empty() || key.len() > KEY_MAX_LEN
    {
        return false;
    }
    let mut rest = key;
    while let [b, tail @ ..] = rest
    {
        if !(b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
        {
            return false;
        }
        rest = tail;
    }
    true
}

/// A byte range of a record's payload. Both ends fit a `u16`, since a record
/// is at most [`RECORD_MAX_BYTES`] long.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Span
{
    /// Offset of the first byte.
    pub start: u16,
    /// Number of bytes.
    pub len: u16,
}

impl Span
{
    /// The bytes of `payload` this span names; empty when it reaches past
    /// the end, which a span [`Record::decode`] returned never does.
    #[must_use]
    pub fn of(self, payload: &[u8]) -> &[u8]
    {
        payload
            .get(usize::from(self.start)..)
            .and_then(|rest| rest.get(..usize::from(self.len)))
            .unwrap_or(&[])
    }
}

/// A field's key and value, as spans into the record's payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldSpan
{
    /// The key's bytes.
    pub key: Span,
    /// The value's bytes.
    pub value: Span,
}

/// Why a payload is not a record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Malformed
{
    /// Longer than [`RECORD_MAX_BYTES`].
    TooLong,
    /// A length runs past the end of the payload, or the payload ends inside
    /// a length.
    Overrun,
    /// A key outside the key alphabet or its length bounds.
    BadKey,
}

/// A checked record: a payload that [`Record::decode`] accepted.
#[derive(Clone, Copy, Debug)]
pub struct Record<'a>
{
    payload: &'a [u8],
    message: Span,
}

impl<'a> Record<'a>
{
    /// Check `payload` as a record. Every length must fall inside the
    /// payload, every key must be valid, and the last field must end where
    /// the payload ends.
    ///
    /// # Errors
    /// [`Malformed`] names the first fault found.
    pub fn decode(payload: &'a [u8]) -> Result<Self, Malformed>
    {
        if payload.len() > RECORD_MAX_BYTES
        {
            return Err(Malformed::TooLong);
        }
        let (message, mut off) = read_len_prefixed(payload, 0, MESSAGE_LEN_BYTES)?;
        while off < payload.len()
        {
            let (_, next) = read_field(payload, off)?;
            off = next;
        }
        Ok(Self { payload, message })
    }

    /// The whole payload, as received.
    #[must_use]
    pub fn payload(&self) -> &'a [u8]
    {
        self.payload
    }

    /// The message text's span.
    #[must_use]
    pub fn message_span(&self) -> Span
    {
        self.message
    }

    /// The message text.
    #[must_use]
    pub fn message(&self) -> &'a [u8]
    {
        self.message.of(self.payload)
    }

    /// The fields, in the order the sender wrote them.
    #[must_use]
    pub fn fields(&self) -> Fields<'a>
    {
        Fields {
            payload: self.payload,
            // A `u16` length past two bytes cannot overflow a `usize`.
            off: MESSAGE_LEN_BYTES.saturating_add(usize::from(self.message.len)),
        }
    }
}

/// One field of a [`Record`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Field<'a>
{
    /// The key, a valid key ([`is_valid_key`]).
    pub key: &'a [u8],
    /// The value.
    pub value: &'a [u8],
    /// Where the key and value sit in the payload.
    pub spans: FieldSpan,
}

/// Iterator over a [`Record`]'s fields.
#[derive(Clone, Debug)]
pub struct Fields<'a>
{
    payload: &'a [u8],
    off: usize,
}

impl<'a> Iterator for Fields<'a>
{
    type Item = Field<'a>;

    fn next(&mut self) -> Option<Field<'a>>
    {
        if self.off >= self.payload.len()
        {
            return None;
        }
        // The payload was checked whole by `Record::decode`, so this cannot
        // fail; a failure ends the iteration.
        let (spans, next) = read_field(self.payload, self.off).ok()?;
        self.off = next;
        Some(Field {
            key: spans.key.of(self.payload),
            value: spans.value.of(self.payload),
            spans,
        })
    }
}

#[cfg(any(test, kani, fuzzing))]
impl<'a> Fields<'a>
{
    /// The walk of `payload`'s fields from byte `off`: any state the walk
    /// can stand in, for the step checks of `crate::property`.
    pub(crate) fn at(payload: &'a [u8], off: usize) -> Self
    {
        Self { payload, off }
    }

    /// The byte the next field is read at.
    pub(crate) fn offset(&self) -> usize
    {
        self.off
    }
}

/// [`read_len_prefixed`], for the step checks of `crate::property`.
#[cfg(any(test, kani, fuzzing))]
pub(crate) fn len_prefixed_at(
    payload: &[u8],
    off: usize,
    width: usize,
) -> Result<(Span, usize), Malformed>
{
    read_len_prefixed(payload, off, width)
}

/// [`read_field`], for the step checks of `crate::property`.
#[cfg(any(test, kani, fuzzing))]
pub(crate) fn field_at(payload: &[u8], off: usize) -> Result<(FieldSpan, usize), Malformed>
{
    read_field(payload, off)
}

/// Read a little-endian length of `width` bytes at `off` and the bytes it
/// counts; returns their span and the offset past them.
fn read_len_prefixed(payload: &[u8], off: usize, width: usize) -> Result<(Span, usize), Malformed>
{
    let len_bytes = payload
        .get(off..)
        .and_then(|rest| rest.get(..width))
        .ok_or(Malformed::Overrun)?;
    let len = len_bytes
        .iter()
        .rev()
        .fold(0usize, |len, &b| (len << 8) | usize::from(b));
    let start = off.checked_add(width).ok_or(Malformed::Overrun)?;
    let end = start.checked_add(len).ok_or(Malformed::Overrun)?;
    if end > payload.len()
    {
        return Err(Malformed::Overrun);
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "both ends lie inside a payload of at most RECORD_MAX_BYTES, which the const \
                  assert fits in a u16"
    )]
    let span = Span {
        start: start as u16,
        len: len as u16,
    };
    Ok((span, end))
}

/// Read the field at `off`; returns its spans and the offset past it.
fn read_field(payload: &[u8], off: usize) -> Result<(FieldSpan, usize), Malformed>
{
    let (key, off) = read_len_prefixed(payload, off, KEY_LEN_BYTES)?;
    if !is_valid_key(key.of(payload))
    {
        return Err(Malformed::BadKey);
    }
    let (value, off) = read_len_prefixed(payload, off, VALUE_LEN_BYTES)?;
    Ok((FieldSpan { key, value }, off))
}

/// Builder of one record, in a [`RECORD_MAX_BYTES`] buffer.
///
/// A record that does not fit is clipped, never split: the message, and then
/// each value, is cut at the last character boundary that fits (at the last
/// byte that fits, for the byte forms), and a field with no room left for its
/// key and lengths is dropped. Once anything is clipped or dropped, every
/// later field is dropped too, so a record's fields are always a prefix of the
/// ones its sender wrote. A field with an invalid key ([`is_valid_key`]) is
/// skipped.
pub struct RecordWriter
{
    buf: [u8; RECORD_MAX_BYTES],
    len: usize,
    clipped: bool,
}

impl RecordWriter
{
    /// A record whose message is `message` formatted.
    #[must_use]
    pub fn new(message: fmt::Arguments<'_>) -> Self
    {
        let mut w = Self::empty();
        let end = w.write_text(MESSAGE_LEN_BYTES, message);
        w.finish_len_prefixed(0, MESSAGE_LEN_BYTES, end);
        w
    }

    /// A record whose message is `message`'s bytes.
    #[must_use]
    pub fn with_message_bytes(message: &[u8]) -> Self
    {
        let mut w = Self::empty();
        let end = w.write_bytes(MESSAGE_LEN_BYTES, message);
        w.finish_len_prefixed(0, MESSAGE_LEN_BYTES, end);
        w
    }

    fn empty() -> Self
    {
        Self {
            buf: [0; RECORD_MAX_BYTES],
            len: MESSAGE_LEN_BYTES,
            clipped: false,
        }
    }

    /// Append a field whose value is `value` formatted.
    pub fn field(&mut self, key: &str, value: fmt::Arguments<'_>) -> &mut Self
    {
        if let Some(value_at) = self.begin_field(key.as_bytes())
        {
            // `begin_field` placed the value length inside the buffer.
            let end = self.write_text(value_at.saturating_add(VALUE_LEN_BYTES), value);
            self.finish_len_prefixed(value_at, VALUE_LEN_BYTES, end);
        }
        self
    }

    /// Append a field whose value is `value`'s bytes.
    pub fn field_bytes(&mut self, key: &[u8], value: &[u8]) -> &mut Self
    {
        if let Some(value_at) = self.begin_field(key)
        {
            // `begin_field` placed the value length inside the buffer.
            let end = self.write_bytes(value_at.saturating_add(VALUE_LEN_BYTES), value);
            self.finish_len_prefixed(value_at, VALUE_LEN_BYTES, end);
        }
        self
    }

    /// The record's payload.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8]
    {
        // `len <= RECORD_MAX_BYTES`, so `get` always finds the range.
        self.buf.get(..self.len).unwrap_or_default()
    }

    /// Whether anything was clipped or dropped for room.
    #[must_use]
    pub fn clipped(&self) -> bool
    {
        self.clipped
    }

    /// Write `key`'s length and bytes, and return the offset of the value
    /// length that follows; `None` when the field is skipped or dropped.
    fn begin_field(&mut self, key: &[u8]) -> Option<usize>
    {
        if self.clipped || !is_valid_key(key)
        {
            return None;
        }
        // A valid key is at most `KEY_MAX_LEN` bytes, so this cannot
        // saturate.
        let need = (KEY_LEN_BYTES + VALUE_LEN_BYTES).saturating_add(key.len());
        let Some([key_len, key_bytes @ .., _, _]) = self
            .buf
            .get_mut(self.len..)
            .and_then(|rest| rest.get_mut(..need))
        else
        {
            self.clipped = true;
            return None;
        };
        #[expect(
            clippy::cast_possible_truncation,
            reason = "at most KEY_MAX_LEN, which the const assert fits in a u8"
        )]
        {
            *key_len = key.len() as u8;
        }
        key_bytes.copy_from_slice(key);
        // The field's bytes were found inside the buffer, so its end is too.
        let end = self.len.saturating_add(need);
        self.len = end;
        Some(end.saturating_sub(VALUE_LEN_BYTES))
    }

    /// Format `args` into the buffer from `start`, clipping at a character
    /// boundary; returns the end offset.
    fn write_text(&mut self, start: usize, args: fmt::Arguments<'_>) -> usize
    {
        // Every caller's `start` is inside the buffer.
        let mut clip = Clip {
            buf: self.buf.get_mut(start..).unwrap_or_default(),
            len: 0,
            clipped: false,
        };
        // `Clip` never fails; a `Display` impl that returns an error just
        // ends the text early.
        let _ = fmt::write(&mut clip, args);
        let (len, clipped) = (clip.len, clip.clipped);
        self.clipped |= clipped;
        // The text ends inside the buffer.
        start.saturating_add(len)
    }

    /// Copy `bytes` into the buffer from `start`, clipping at the end;
    /// returns the end offset.
    fn write_bytes(&mut self, start: usize, bytes: &[u8]) -> usize
    {
        // Every caller's `start` is inside the buffer.
        let dst = self.buf.get_mut(start..).unwrap_or_default();
        let n = bytes.len().min(dst.len());
        self.clipped |= n < bytes.len();
        for (byte, &src) in dst.iter_mut().zip(bytes)
        {
            *byte = src;
        }
        // The bytes end inside the buffer.
        start.saturating_add(n)
    }

    /// Store the length of the bytes from `len_at + width` to `end` in the
    /// `width`-byte length at `len_at`, and end the record at `end`.
    fn finish_len_prefixed(&mut self, len_at: usize, width: usize, end: usize)
    {
        // `end` is at or past the end of the length field, inside the buffer.
        let len = end.saturating_sub(len_at.saturating_add(width));
        if let Some(field) = self
            .buf
            .get_mut(len_at..)
            .and_then(|rest| rest.get_mut(..width))
        {
            for (byte, src) in field.iter_mut().zip(len.to_le_bytes())
            {
                *byte = src;
            }
        }
        self.len = end;
    }
}

/// `fmt::Write` target that keeps what fits in `buf`, cut at a character
/// boundary, and drops the rest.
struct Clip<'a>
{
    buf: &'a mut [u8],
    len: usize,
    clipped: bool,
}

impl fmt::Write for Clip<'_>
{
    fn write_str(&mut self, s: &str) -> fmt::Result
    {
        if self.clipped
        {
            return Ok(());
        }
        // `len` never passes `buf.len()`.
        let dst = self.buf.get_mut(self.len..).unwrap_or_default();
        let mut n = s.len();
        if n > dst.len()
        {
            self.clipped = true;
            n = s.floor_char_boundary(dst.len());
        }
        for (byte, &src) in dst
            .iter_mut()
            .zip(s.as_bytes().get(..n).unwrap_or_default())
        {
            *byte = src;
        }
        // `n` bytes fit after `len`, so this cannot saturate.
        self.len = self.len.saturating_add(n);
        Ok(())
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use std::vec::Vec;

    use super::*;

    fn fields(payload: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)>
    {
        Record::decode(payload)
            .expect("a record")
            .fields()
            .map(|f| (f.key.to_vec(), f.value.to_vec()))
            .collect()
    }

    #[test]
    fn a_record_round_trips_its_message_and_fields()
    {
        let mut w = RecordWriter::new(format_args!("reclaim {}", 7));
        w.field("badge", format_args!("{}", 70))
            .field_bytes(b"name", b"svctest");
        let rec = Record::decode(w.as_bytes()).expect("a record");
        assert_eq!(rec.message(), b"reclaim 7");
        assert_eq!(
            fields(w.as_bytes()),
            [
                (b"badge".to_vec(), b"70".to_vec()),
                (b"name".to_vec(), b"svctest".to_vec())
            ]
        );
        assert!(!w.clipped());
    }

    #[test]
    fn spans_name_the_bytes_of_the_payload()
    {
        let mut w = RecordWriter::new(format_args!("m"));
        w.field_bytes(b"k", b"v");
        let rec = Record::decode(w.as_bytes()).expect("a record");
        let f = rec.fields().next().expect("a field");
        assert_eq!(rec.message_span(), Span { start: 2, len: 1 });
        assert_eq!(f.spans.key, Span { start: 4, len: 1 });
        assert_eq!(f.spans.value, Span { start: 7, len: 1 });
        assert_eq!(f.spans.value.of(rec.payload()), b"v");
    }

    #[test]
    fn a_value_holding_a_space_an_equals_sign_and_a_newline_stays_one_value()
    {
        let mut w = RecordWriter::new(format_args!("reclaim:"));
        w.field_bytes(b"name", b"x exit_reason=0x0\nb=c")
            .field("exit_reason", format_args!("0x17"));
        assert_eq!(
            fields(w.as_bytes()),
            [
                (b"name".to_vec(), b"x exit_reason=0x0\nb=c".to_vec()),
                (b"exit_reason".to_vec(), b"0x17".to_vec())
            ]
        );
    }

    #[test]
    fn an_empty_record_is_a_record()
    {
        let w = RecordWriter::with_message_bytes(b"");
        assert_eq!(w.as_bytes(), [0, 0]);
        let rec = Record::decode(w.as_bytes()).expect("a record");
        assert_eq!((rec.message(), rec.fields().count()), (&b""[..], 0));
    }

    #[test]
    fn the_key_alphabet_and_length_are_enforced()
    {
        assert!(is_valid_key(b"exit_reason"));
        assert!(is_valid_key(b"a0_"));
        assert!(is_valid_key(&[b'k'; KEY_MAX_LEN]));
        assert!(!is_valid_key(&[b'k'; KEY_MAX_LEN + 1]));
        assert!(!is_valid_key(b""));
        assert!(!is_valid_key(b"Name"));
        assert!(!is_valid_key(b"a-b"));
        assert!(!is_valid_key(b"a b"));
        assert!(!is_valid_key(b"a=b"));
    }

    #[test]
    fn a_field_with_an_invalid_key_is_skipped_and_later_ones_kept()
    {
        let mut w = RecordWriter::new(format_args!("m"));
        w.field_bytes(b"Bad", b"1").field_bytes(b"good", b"2");
        assert_eq!(fields(w.as_bytes()), [(b"good".to_vec(), b"2".to_vec())]);
        assert!(!w.clipped());
    }

    #[test]
    fn a_long_message_is_clipped_at_a_character_boundary()
    {
        // 'é' is two bytes; the room is odd, so the last one cannot fit whole.
        let long: std::string::String = core::iter::repeat_n('é', RECORD_MAX_BYTES).collect();
        let mut w = RecordWriter::new(format_args!("{long}"));
        w.field_bytes(b"k", b"v");
        let rec = Record::decode(w.as_bytes()).expect("a record");
        assert_eq!(rec.message().len(), RECORD_MAX_BYTES - MESSAGE_LEN_BYTES);
        core::str::from_utf8(rec.message()).unwrap();
        // Nothing fits after the message, so the field is dropped.
        assert_eq!(rec.fields().count(), 0);
        assert!(w.clipped());
    }

    #[test]
    fn a_long_value_is_clipped_and_later_fields_are_dropped()
    {
        let mut w = RecordWriter::new(format_args!("m"));
        let long: std::string::String = core::iter::repeat_n('€', RECORD_MAX_BYTES).collect();
        w.field("a", format_args!("{long}")).field_bytes(b"b", b"1");
        assert!(w.clipped());
        let got = fields(w.as_bytes());
        assert_eq!(got.len(), 1);
        core::str::from_utf8(&got[0].1).unwrap();
        // The value takes all the room but at most two bytes ('€' is three).
        assert!(w.as_bytes().len() > RECORD_MAX_BYTES - 3);
    }

    #[test]
    fn a_field_with_no_room_for_its_key_is_dropped_with_every_later_one()
    {
        let mut w = RecordWriter::with_message_bytes(&[b'm'; RECORD_MAX_BYTES - 2 - 5]);
        // Five bytes are left: room for a two-byte key (1 + 2 + 2) but not a
        // three-byte one, whose drop drops the one-byte key after it too.
        w.field_bytes(b"abc", b"").field_bytes(b"c", b"");
        assert!(w.clipped());
        assert_eq!(fields(w.as_bytes()).len(), 0);
    }

    #[test]
    fn a_full_record_fills_the_limit_exactly()
    {
        let mut w = RecordWriter::with_message_bytes(b"");
        w.field_bytes(b"v", &[7; RECORD_MAX_BYTES]);
        assert_eq!(w.as_bytes().len(), RECORD_MAX_BYTES);
        assert_eq!(
            fields(w.as_bytes())[0].1.len(),
            RECORD_MAX_BYTES - MESSAGE_LEN_BYTES - 4
        );
    }

    #[test]
    fn an_over_long_payload_is_malformed()
    {
        let mut payload = [0u8; RECORD_MAX_BYTES + 1];
        let len = RECORD_MAX_BYTES - 1;
        payload[0] = (len & 0xFF) as u8;
        payload[1] = (len >> 8) as u8;
        assert_eq!(
            Record::decode(&payload).map(|_| ()),
            Err(Malformed::TooLong)
        );
    }

    #[test]
    fn a_length_past_the_payload_is_malformed()
    {
        // Message length 5 with three bytes after it.
        assert_eq!(
            Record::decode(&[5, 0, b'a', b'b', b'c']).map(|_| ()),
            Err(Malformed::Overrun)
        );
        // A payload that ends inside the message length.
        assert_eq!(Record::decode(&[0]).map(|_| ()), Err(Malformed::Overrun));
        // A value length past the end.
        assert_eq!(
            Record::decode(&[0, 0, 1, b'k', 9, 0, b'v']).map(|_| ()),
            Err(Malformed::Overrun)
        );
    }

    #[test]
    fn a_trailing_byte_is_malformed()
    {
        let mut w = RecordWriter::new(format_args!("m"));
        w.field_bytes(b"k", b"v");
        let mut payload = w.as_bytes().to_vec();
        payload.push(1);
        assert_eq!(
            Record::decode(&payload).map(|_| ()),
            Err(Malformed::Overrun)
        );
    }

    #[test]
    fn a_bad_key_on_the_wire_is_malformed()
    {
        assert_eq!(
            Record::decode(&[0, 0, 1, b'K', 0, 0]).map(|_| ()),
            Err(Malformed::BadKey)
        );
        assert_eq!(
            Record::decode(&[0, 0, 0, 0, 0]).map(|_| ()),
            Err(Malformed::BadKey)
        );
    }
}

#[cfg(kani)]
mod proofs
{
    //! The record codec's contract (`crate::property`) on every input up to
    //! the bounds below. The walk of a record is one step, the read of one
    //! field at an offset, proved at every offset of every payload up to
    //! `FIELD_BASE` bytes, its two length prefixes at every offset of every
    //! payload up to [`RECORD_MAX_BYTES`]; the whole record, the writer,
    //! and a record's round trip through the writer, whose loops run once a
    //! field, are proved on payloads up to `RECORD_BASE`, `WRITER_BASE` and
    //! `ROUND_TRIP_BASE` bytes, and a payload past [`RECORD_MAX_BYTES`] is
    //! refused before any loop. The walk's loop over a longer payload's fields
    //! lies outside these harnesses: it runs the proved step from the offset
    //! the step returns, and the replay test and the fuzz target `ipc` run it
    //! whole, as they run the writer and the round trip on longer inputs.

    use super::{KEY_MAX_LEN, RECORD_MAX_BYTES};
    use crate::property;

    /// The longest payload the field harnesses read: a key's length byte, a
    /// key one byte past [`KEY_MAX_LEN`], a value's two length bytes and two
    /// bytes of value.
    const FIELD_BASE: usize = 1 + KEY_MAX_LEN + 1 + 2 + 2;

    /// The longest payload the whole-record harness reads: a message length
    /// and two fields of an empty key or value.
    const RECORD_BASE: usize = 12;

    /// The longest input the writer harness reads: a message and a field of
    /// one byte each.
    const WRITER_BASE: usize = 6;

    /// The longest record the round-trip harness reads: a message length and
    /// a field of a one-byte key and an empty value.
    const ROUND_TRIP_BASE: usize = 6;

    /// Every byte string up to one past [`KEY_MAX_LEN`] is judged a key
    /// exactly. The longest loop is the walk of the key's bytes, so an unwind
    /// bound of `KEY_MAX_LEN + 2` covers it.
    #[kani::proof]
    #[kani::unwind(34)]
    fn every_key_is_judged_exactly()
    {
        const _: () = assert!(KEY_MAX_LEN + 2 == 34);
        let key: [u8; KEY_MAX_LEN + 1] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= key.len());
        property::key_holds(&key[..len]);
    }

    /// A span of any start and length names its bytes of any payload of up
    /// to 4 bytes, or none. No loop.
    #[kani::proof]
    fn every_span_names_its_bytes()
    {
        let payload: [u8; 4] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= payload.len());
        property::span_holds(kani::any(), kani::any(), &payload[..len]);
    }

    /// A one- or two-byte length prefix at any offset of any payload of up to
    /// [`RECORD_MAX_BYTES`] is read exactly. The longest loop is the padding
    /// of a length's bytes to a word, so an unwind bound of 9 covers it.
    #[kani::proof]
    #[kani::unwind(9)]
    fn every_length_prefix_is_read_exactly()
    {
        let payload: [u8; RECORD_MAX_BYTES] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= payload.len());
        let width: usize = kani::any();
        kani::assume(width == 1 || width == 2);
        property::prefixed_holds(&payload[..len], kani::any(), width);
    }

    /// Step of a record's walk: a field at any offset of any payload of up to
    /// `FIELD_BASE` bytes is read exactly: a key of every length up to one
    /// past [`KEY_MAX_LEN`], whole or cut, and a value whole or cut. A
    /// field's read is its two length-prefixed reads, which the harness above
    /// proves on every payload of up to [`RECORD_MAX_BYTES`] at every offset,
    /// and the check of the key's bytes, which reads nothing else, so a
    /// longer payload moves the same bounds. The longest loop is the walk of a
    /// key's bytes, at most [`KEY_MAX_LEN`] before a longer key is refused on
    /// its length, so an unwind bound of `KEY_MAX_LEN + 2` covers it.
    #[kani::proof]
    #[kani::unwind(34)]
    fn every_field_is_read_exactly()
    {
        let payload: [u8; FIELD_BASE] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= payload.len());
        property::field_holds(&payload[..len], kani::any());
    }

    /// Step of [`super::Fields`]: from any offset of any payload of up to
    /// `FIELD_BASE` bytes, the walk yields the field there or ends; the bound
    /// covers every field as for the read above. The longest loop is the walk
    /// of a key's bytes, so an unwind bound of `KEY_MAX_LEN + 2` covers it.
    #[kani::proof]
    #[kani::unwind(34)]
    fn every_field_walk_step_is_exact()
    {
        let payload: [u8; FIELD_BASE] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= payload.len());
        property::fields_step_holds(&payload[..len], kani::any());
    }

    /// Base of a record's walk: every payload of up to `RECORD_BASE` bytes is
    /// decoded whole. A field takes at least 4 bytes and the message length 2,
    /// so the walks take at most 3 steps, and the longest loop is the walk of
    /// a key of at most `RECORD_BASE` bytes, so an unwind bound of
    /// `RECORD_BASE + 1` covers every loop.
    #[kani::proof]
    #[kani::unwind(13)]
    fn every_short_record_is_decoded_whole()
    {
        const _: () = assert!(RECORD_BASE + 1 == 13);
        let payload: [u8; RECORD_BASE] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= payload.len());
        property::record_holds(&payload[..len]);
    }

    /// A payload one byte past [`RECORD_MAX_BYTES`], of any bytes, is refused
    /// as too long, as every longer one is: on its length alone, before any
    /// loop.
    #[kani::proof]
    #[kani::unwind(1)]
    fn a_record_past_the_largest_is_refused()
    {
        let payload: [u8; RECORD_MAX_BYTES + 1] = kani::any();
        property::record_holds(&payload);
    }

    /// The writer writes a record of the message and fields every input of
    /// up to `WRITER_BASE` bytes names, clipped exactly when it says so. Each
    /// part takes at least its length byte, so the walks take at most
    /// `WRITER_BASE` steps, and the longest loop is that walk or the copy of a
    /// part, so an unwind bound of `WRITER_BASE + 1` covers every loop.
    #[kani::proof]
    #[kani::unwind(7)]
    fn every_short_written_record_is_its_parts()
    {
        const _: () = assert!(WRITER_BASE + 1 == 7);
        let input: [u8; WRITER_BASE] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= input.len());
        property::writer_holds(&input[..len]);
    }

    /// Every record of up to `ROUND_TRIP_BASE` bytes the decoder takes, the
    /// writer writes again to the same bytes. The walks take at most 2 steps
    /// and the longest loop is the copy or the comparison of the record's
    /// bytes, so an unwind bound of `ROUND_TRIP_BASE + 2` covers every loop.
    #[kani::proof]
    #[kani::unwind(8)]
    fn every_short_record_round_trips()
    {
        const _: () = assert!(ROUND_TRIP_BASE + 2 == 8);
        let payload: [u8; ROUND_TRIP_BASE] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= payload.len());
        property::record_round_trip_holds(&payload[..len]);
    }
}
