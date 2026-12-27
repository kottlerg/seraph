// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/hwrng-protocol/src/property.rs

//! The contract of this crate's parsers of a [`READ`](crate::READ) message's
//! words as one property over any input, [`hwrng_protocol_holds`], which the
//! fuzz target `hwrng-protocol` (`xtask/fuzz/targets`) drives, the replay
//! test of the checked-in inputs under `fuzz/hwrng-protocol/` runs on every
//! `cargo xtask test`, and the proofs of `lib.rs` check on every input up to
//! their bounds (docs/testing.md § Fuzzing, § Bounded verification). A driver
//! gates a consumer's request by [`TABLE`] and runs
//! [`requested_len`](crate::requested_len) on it, and a consumer runs
//! [`read_reply`](crate::read_reply) on a driver's reply: each the other's words, across an
//! IPC boundary.

use ipc::IpcMessage;
use ipc::gate::Refusal;
use ipc::reply::Fault;
use syscall_abi::{MSG_CAP_SLOTS_MAX, MSG_DATA_WORDS_MAX};

use crate::{
    MAX_READ_BYTES, TABLE, capped_len, decode_reply, encode_reply, errors, pack_word,
    read_reply_with, reply_count, unpack_word,
};

/// The most words an input is read as: one past what a message carries,
/// since the decoders take any slice.
pub(crate) const MAX_WORDS: usize = MSG_DATA_WORDS_MAX + 1;

/// The longest buffer a reply is decoded into: one byte past the most a
/// reply carries.
pub(crate) const MAX_OUT: usize = MAX_READ_BYTES + 1;

/// The buffer lengths an input names: 0 to [`MAX_OUT`].
const OUT_LENGTHS: usize = MAX_OUT + 1;

/// The byte a decode's buffer holds before it, so a write is seen.
const UNWRITTEN: u8 = 0xA5;

/// The capabilities of a reply that delivers as many as a message carries.
const CAPS: [u64; MSG_CAP_SLOTS_MAX] = [11, 12, 13, 14];

/// Check the parsers' contract on `input`: its first two bytes name the
/// length of the caller's buffer (little-endian, modulo `MAX_OUT + 1`), and
/// the bytes after them are read as up to [`MAX_WORDS`] little-endian words,
/// a last partial word zero-padded: as a request for the gate
/// ([`request_of`]), each as a request's data word, and as a reply, of each
/// label the protocol states and of the first word's, with no capability and
/// with the most a message carries; and as the bytes a reply carries.
///
/// # Panics
///
/// When a parser breaks its contract on `input`: a defect of the parser.
pub fn hwrng_protocol_holds(input: &[u8])
{
    let out_len = input
        .get(..2)
        .and_then(|len| len.try_into().ok())
        .map_or(0, |len| usize::from(u16::from_le_bytes(len)))
        .checked_rem(OUT_LENGTHS)
        .unwrap_or(0);
    let body = input.get(2..).unwrap_or_default();
    let mut words = [0u64; MAX_WORDS];
    for (word, chunk) in words.iter_mut().zip(body.chunks(8))
    {
        let mut le = [0u8; 8];
        le.iter_mut().zip(chunk).for_each(|(dst, &src)| *dst = src);
        *word = u64::from_le_bytes(le);
    }
    let words = words
        .get(..body.len().div_ceil(8).min(MAX_WORDS))
        .unwrap_or_default();
    let (label, badge, count, caps) = request_of(words);
    gate_holds(label, badge, count, caps);
    reply_holds(words, out_len);
    let data = words.get(..MSG_DATA_WORDS_MAX).unwrap_or(words);
    for label in [errors::SUCCESS, errors::NOT_READY, label]
    {
        read_holds::<MAX_OUT>(label, &[], data, out_len);
        read_holds::<MAX_OUT>(label, &CAPS, data, out_len);
    }
    if let Some((&count, payload)) = words.split_first()
    {
        count_holds(count, payload.len(), out_len);
    }
    for &word in words
    {
        request_holds(word);
        for len in 0..=8
        {
            unpack_holds(word, len);
        }
    }
    for chunk in body.chunks(8)
    {
        pack_holds(chunk);
    }
    let mut out = [0u8; MAX_OUT];
    let buffer = out.get_mut(..out_len).unwrap_or_default();
    if let Some(count) = decode_reply(words, buffer)
    {
        encode_holds(buffer.get(..count).unwrap_or_default());
    }
    encode_holds(body);
}

/// The label, badge, data-word count and capability count an input's `words`
/// name, in that order, a word it lacks read as 0.
pub(crate) fn request_of(words: &[u64]) -> (u64, u64, usize, usize)
{
    let at = |i: usize| words.get(i).copied().unwrap_or(0);
    let count = |i: usize| usize::try_from(at(i)).unwrap_or(usize::MAX);
    (at(0), at(1), count(2), count(3))
}

/// [`TABLE`] admits exactly a [`READ`](crate::READ) from a badge of kind 0
/// (bits 60 to 63) holding right 0 (bit 48) with one data word and no
/// capability, and refuses any other for the first of its label, kind, right,
/// word count and capability count that is wrong.
pub(crate) fn gate_holds(label: u64, badge: u64, words: usize, caps: usize)
{
    let expected = if label != 1
    {
        Err(Refusal::UnknownLabel)
    }
    else if badge >> 60 != 0
    {
        Err(Refusal::WrongKind)
    }
    else if (badge >> 48) & 1 == 0
    {
        Err(Refusal::MissingRight)
    }
    else if words != 1
    {
        Err(Refusal::WordCount)
    }
    else if caps != 0
    {
        Err(Refusal::CapCount)
    }
    else
    {
        Ok(())
    };
    assert!(
        TABLE.admit(label, badge, words, caps).map(|_| ()) == expected,
        "a request was admitted, or refused, against its table"
    );
}

/// [`requested_len`](crate::requested_len) of a request whose data word is
/// `asked` is that word, capped at [`MAX_READ_BYTES`] (its doc).
pub(crate) fn request_holds(asked: u64)
{
    let expected = usize::try_from(asked.min(MAX_READ_BYTES as u64)).unwrap_or(MAX_READ_BYTES);
    assert_eq!(
        capped_len(asked),
        expected,
        "a request was read as another length"
    );
}

/// [`decode_reply`] of `words` into a buffer of `out_len` bytes keeps its
/// contract (its doc and [`READ`](crate::READ)'s): it refuses a reply with no
/// count word, one counting more bytes than the buffer holds or than
/// [`MAX_READ_BYTES`], or one whose words after the count hold fewer bytes
/// than it counts, and only those; otherwise it writes the counted bytes,
/// little-endian from the word after the count, to the buffer's front and
/// nothing past them. Each byte of the buffer is checked at its own index;
/// no decode can reach a byte past the buffer, which is a slice of
/// `out_len` bytes. An `out_len` past [`MAX_OUT`] is read as `MAX_OUT`.
pub(crate) fn reply_holds(words: &[u64], out_len: usize)
{
    reply_holds_within::<MAX_OUT>(words, out_len);
}

/// [`reply_holds`] on a buffer held in an array of `N` bytes, an `out_len`
/// past `N` read as `N`: the same check of every buffer of up to `N`
/// bytes, since the decode sees only the slice of `out_len` bytes. The
/// proofs check it with `N` at their bound on the buffer's length, so the
/// solver models no bytes that no buffer of theirs reaches.
pub(crate) fn reply_holds_within<const N: usize>(words: &[u64], out_len: usize)
{
    let out_len = out_len.min(N);
    let mut out = [UNWRITTEN; N];
    let expected = words.split_first().and_then(|(&count, payload)| {
        let count = u128::from(count);
        let carried = (payload.len() as u128).saturating_mul(8);
        let fits = count <= out_len as u128 && count <= MAX_READ_BYTES as u128 && count <= carried;
        fits.then(|| usize::try_from(count).ok()).flatten()
    });
    let buffer = out.get_mut(..out_len).unwrap_or_default();
    let decoded = decode_reply(words, buffer);
    assert_eq!(
        decoded, expected,
        "a reply was taken, or refused, against its checks"
    );
    let Some(count) = decoded
    else
    {
        return;
    };
    let payload = words.get(1..).unwrap_or_default();
    // The buffer is walked 8 bytes at a time beside the words, so each byte
    // is checked at its own index, `8 * chunk + offset`, against the byte of
    // its word.
    let buffer = out.get(..out_len).unwrap_or_default();
    for (chunk, bytes) in buffer.chunks(8).enumerate()
    {
        let sent = payload.get(chunk).map(|word| word.to_le_bytes());
        for (offset, &byte) in bytes.iter().enumerate()
        {
            let at = chunk.saturating_mul(8).saturating_add(offset);
            if at < count
            {
                let expected = sent.and_then(|sent| sent.get(offset).copied());
                assert_eq!(Some(byte), expected, "a counted byte was misread");
            }
            else
            {
                assert_eq!(byte, UNWRITTEN, "a byte past the count was written");
            }
        }
    }
}

/// [`read_reply`](crate::read_reply) of the reply of `label`, `caps` and
/// `words` into a buffer of `out_len` bytes, at most `N`, keeps its contract
/// (its doc): a reply that carries a capability is malformed, writes nothing,
/// and has each capability deleted once, in order; any other is what
/// [`decode_reply`] reads for [`errors::SUCCESS`], refused for
/// [`errors::NOT_READY`] with no word, and malformed otherwise, and deletes
/// nothing. `words` and `caps` are no longer than a message's.
pub(crate) fn read_holds<const N: usize>(label: u64, caps: &[u64], words: &[u64], out_len: usize)
{
    let msg = caps
        .iter()
        .fold(IpcMessage::builder(label).words(0, words), |b, &cap| {
            b.cap(cap)
        })
        .build();
    let out_len = out_len.min(N);
    let mut decoded = [UNWRITTEN; N];
    let expected = if !caps.is_empty()
    {
        Err(Fault::Malformed)
    }
    else if label == errors::SUCCESS
    {
        decode_reply(words, decoded.get_mut(..out_len).unwrap_or_default()).ok_or(Fault::Malformed)
    }
    else if label == errors::NOT_READY && words.is_empty()
    {
        Err(Fault::Refused(label))
    }
    else
    {
        Err(Fault::Malformed)
    };
    let mut out = [UNWRITTEN; N];
    let mut left = caps.iter();
    let read = read_reply_with(&msg, out.get_mut(..out_len).unwrap_or_default(), |cap| {
        assert_eq!(left.next(), Some(&cap), "another capability was deleted");
    });
    assert_eq!(
        read, expected,
        "a reply was read against its label or shape"
    );
    assert_eq!(out, decoded, "a reply's bytes were misread");
    assert!(left.next().is_none(), "a capability of a reply was kept");
}

/// [`reply_count`], the check [`decode_reply`] puts to a reply before it
/// unpacks any word, takes the count word `count` exactly when it counts at
/// most `out_len` bytes, at most [`MAX_READ_BYTES`], and at most the bytes
/// `words` words hold, and then names `count` bytes.
pub(crate) fn count_holds(count: u64, words: usize, out_len: usize)
{
    let asked = u128::from(count);
    let carried = (words as u128).saturating_mul(8);
    let fits = asked <= out_len as u128 && asked <= MAX_READ_BYTES as u128 && asked <= carried;
    let expected = fits.then(|| usize::try_from(count).ok()).flatten();
    assert_eq!(
        reply_count(count, words, out_len),
        expected,
        "a count was taken, or refused, against its checks"
    );
}

/// [`unpack_word`] of `word` into a chunk of `len` bytes, at most 8, writes
/// the word's first `len` bytes in little-endian order, each at its own
/// index, and nothing past them.
pub(crate) fn unpack_holds(word: u64, len: usize)
{
    let mut chunk = [UNWRITTEN; 8];
    unpack_word(word, chunk.get_mut(..len).unwrap_or_default());
    for (at, (&byte, sent)) in chunk.iter().zip(word.to_le_bytes()).enumerate()
    {
        if at < len
        {
            assert_eq!(byte, sent, "a byte of a word was misread");
        }
        else
        {
            assert_eq!(byte, UNWRITTEN, "a byte past a chunk was written");
        }
    }
}

/// [`pack_word`] of `chunk`, at most 8 bytes, is the word whose bytes in
/// little-endian order are the chunk's, then zeros, each at its own index.
pub(crate) fn pack_holds(chunk: &[u8])
{
    for (at, byte) in pack_word(chunk).to_le_bytes().into_iter().enumerate()
    {
        assert_eq!(
            byte,
            chunk.get(at).copied().unwrap_or(0),
            "a chunk was packed into another word"
        );
    }
}

/// [`encode_reply`] of `bytes` keeps its contract (its doc): it refuses
/// more than [`MAX_READ_BYTES`], and only that; otherwise it writes the
/// count word and the bytes after it, the last word zero-padded, and returns
/// the words written. With [`reply_holds`], which checks that
/// [`decode_reply`] reads such words back to exactly their bytes, an
/// encoded reply decodes to its bytes.
pub(crate) fn encode_holds(bytes: &[u8])
{
    let mut words = [0u64; MSG_DATA_WORDS_MAX];
    let Some(used) = encode_reply(bytes, &mut words)
    else
    {
        assert!(
            bytes.len() > MAX_READ_BYTES,
            "a reply that fits was refused"
        );
        return;
    };
    assert!(
        bytes.len() <= MAX_READ_BYTES,
        "a reply too long was encoded"
    );
    assert_eq!(
        Some(used),
        bytes.len().div_ceil(8).checked_add(1),
        "the count and the bytes were written in other words"
    );
    assert_eq!(words.first().copied(), u64::try_from(bytes.len()).ok());
    let sent = words.get(..used).unwrap_or_default();
    let padded = sent.get(1..).unwrap_or_default();
    for (at, word) in padded.iter().enumerate()
    {
        let start = at.saturating_mul(8);
        let mut le = [0u8; 8];
        let chunk = bytes.get(start..).unwrap_or_default();
        le.iter_mut().zip(chunk).for_each(|(dst, &src)| *dst = src);
        assert_eq!(
            *word,
            u64::from_le_bytes(le),
            "a word holds other bytes or padding"
        );
    }
}
