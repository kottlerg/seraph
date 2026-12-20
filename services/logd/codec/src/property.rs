// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/logd/codec/src/property.rs

//! The contract of the persistent-store ring's reader as one property over
//! any input, [`pstore_holds`], which the fuzz target `pstore`
//! (`xtask/fuzz/targets`) drives, the replay test of the checked-in inputs
//! under `fuzz/pstore/` runs on every `cargo xtask test`, and the proofs of
//! `pstore.rs` check on every input up to their bounds (docs/testing.md
//! § Fuzzing, § Bounded verification). logd reads the ring a previous boot
//! left in RAM that a crash, the firmware or a stray DMA may have changed.

use crate::pstore::{
    Header, HeaderFault, RECORD_BYTES_MAX, RING_BYTES_MIN, RING_MAGIC, RING_VERSION,
    RING_VERSION_NO_ORIGIN, Step, Walk, Words, Writer, data_len, encode_in, read_header,
};

/// The longest ring an input is read as: three of the longest records and
/// more, so a walk wraps the data area's end and the writer's model of
/// [`Words`] fits the property's stack.
pub const RING_BYTES_MAX: usize = 2048;

/// The longest ring the writer's model holds: twice [`RING_BYTES_MAX`], so
/// the records of a ring of [`RING_VERSION_NO_ORIGIN`], each at most 24
/// bytes longer in the layout of [`RING_VERSION`] and each at least 56 bytes
/// long, all fit when written back.
const MODEL_BYTES_MAX: usize = 2 * RING_BYTES_MAX;

/// Check the reader's contract on `input`, read as a ring image of at most
/// [`RING_BYTES_MAX`] bytes: its header is read exactly
/// ([`header_holds`]); every step of the walk of an accepted one holds
/// ([`step_holds`]); the records it reads and the bytes it skips make up
/// the span from `tail` to `head`; and the records, appended to an empty
/// ring of the same length (twice the length for a ring of
/// [`RING_VERSION_NO_ORIGIN`], whose records the writer writes longer, in
/// the layout of [`RING_VERSION`]), are read back the same, with nothing
/// skipped and nothing dropped.
///
/// # Panics
///
/// When the reader or the writer breaks its contract on `input`: a defect
/// of the ring's code.
#[expect(
    clippy::large_stack_frames,
    reason = "the model ring and its byte copy, each `MODEL_BYTES_MAX` (4 KiB), and a record \
              buffer; the property runs on the host only, on a test thread's 2 MiB stack, \
              the fuzzer's or Kani's"
)]
pub fn pstore_holds(input: &[u8])
{
    let ring = input.get(..RING_BYTES_MAX).unwrap_or(input);
    header_holds(ring);
    let Ok(header) = read_header(ring)
    else
    {
        return;
    };
    let model_len = if header.version == RING_VERSION
    {
        ring.len()
    }
    else
    {
        ring.len().saturating_mul(2)
    };
    let mut model = Model::of(model_len);
    let mut writer = Writer::open(&mut model, header.boot);
    assert!(writer.is_some(), "an accepted ring did not open afresh");
    let mut walk = Walk::new(ring, &header);
    let mut read = 0u64;
    let mut records = 0usize;
    loop
    {
        match step_holds(&mut walk)
        {
            Step::End => break,
            Step::Skip =>
            {}
            Step::Record(taken) =>
            {
                read = read.saturating_add(taken);
                records = records.saturating_add(1);
                let entry = walk.entry();
                assert!(
                    entry
                        .is_some_and(|e| writer.as_mut().is_some_and(|w| w.append(&mut model, &e))),
                    "a record read was not written back"
                );
            }
        }
    }
    assert_eq!(
        read.saturating_add(walk.skipped()),
        header.head.saturating_sub(header.tail),
        "the records and the bytes skipped do not make up the ring"
    );
    let written = writer.map_or(0, |w| w.header().head);
    assert!(
        header.version != RING_VERSION || written == read,
        "the records were written back at another length"
    );
    let copy = model.bytes();
    let copy = copy.get(..model_len).unwrap_or_default();
    let copied = read_header(copy);
    assert_eq!(
        copied.map(|h| (h.version, h.boot, h.tail, h.head)),
        Ok((RING_VERSION, header.boot, 0, written)),
        "the copy's header is not the records'"
    );
    let Ok(copied) = copied
    else
    {
        return;
    };
    let mut again = Walk::new(ring, &header);
    let mut back = Walk::new(copy, &copied);
    for _ in 0..records
    {
        let first = again.next_entry();
        let second = back.next_entry();
        assert!(
            first.is_some() && first == second,
            "a record did not read back the same"
        );
    }
    assert!(back.next_entry().is_none(), "the copy holds a record more");
    assert_eq!(back.skipped(), 0, "the copy's walk skipped bytes");
}

/// [`read_header`] reads a ring shorter than [`RING_BYTES_MIN`], or one
/// whose first word is not [`RING_MAGIC`], as absent; one whose second word
/// is neither [`RING_VERSION`] nor [`RING_VERSION_NO_ORIGIN`], whose last
/// three words are not zero, or whose
/// `tail` and `head` (words 3 and 4) are not multiples of 8 with `tail` at
/// most `head` and `head - tail` at most the data area, as invalid; and
/// any other as its version, its `boot` (word 2), `tail` and `head`.
///
/// # Panics
///
/// When [`read_header`] reads `ring` otherwise: a defect of the reader.
pub fn header_holds(ring: &[u8])
{
    let word = |i: usize| {
        let mut bytes = [0u8; 8];
        for (j, b) in bytes.iter_mut().enumerate()
        {
            *b = ring
                .get(i.saturating_mul(8).saturating_add(j))
                .copied()
                .unwrap_or(0);
        }
        u64::from_le_bytes(bytes)
    };
    let (tail, head) = (word(3), word(4));
    let expected = if ring.len() < RING_BYTES_MIN || word(0) != RING_MAGIC
    {
        Err(HeaderFault::Absent)
    }
    else if (word(1) != u64::from(RING_VERSION) && word(1) != u64::from(RING_VERSION_NO_ORIGIN))
        || word(5) != 0
        || word(6) != 0
        || word(7) != 0
        || tail & 7 != 0
        || head & 7 != 0
        || tail > head
        || head.saturating_sub(tail) > data_len(ring.len()) as u64
    {
        Err(HeaderFault::Invalid)
    }
    else
    {
        Ok(Header {
            version: u32::try_from(word(1)).unwrap_or(0),
            boot: word(2),
            tail,
            head,
        })
    };
    assert_eq!(read_header(ring), expected, "a ring header was misread");
}

/// One step of `walk` moves within it: at `head` it ends; otherwise it
/// moves on by 8, counting them skipped, or reads a record of at most the
/// bytes left to `head`, padded to 8, and counts nothing skipped. The
/// step's outcome.
///
/// # Panics
///
/// When the step breaks that contract: a defect of the walk.
pub fn step_moves_within(walk: &mut Walk<'_>) -> Step
{
    let (pos, skipped, head) = (walk.position(), walk.skipped(), walk.head());
    let step = walk.step();
    match step
    {
        Step::End => assert_eq!(pos, head, "a walk ended before head"),
        Step::Skip =>
        {
            assert!(pos < head, "a walk stepped past head");
            assert_eq!(
                (walk.position(), walk.skipped()),
                (pos.saturating_add(8), skipped.saturating_add(8)),
                "a skip moved other than 8 bytes"
            );
        }
        Step::Record(taken) =>
        {
            assert!(
                taken.is_multiple_of(8) && taken <= head.saturating_sub(pos),
                "a record ran past head"
            );
            assert_eq!(
                (walk.position(), walk.skipped()),
                (pos.saturating_add(taken), skipped),
                "a record moved the walk other than its length"
            );
        }
    }
    step
}

/// One step of `walk` holds: it moves within the walk
/// ([`step_moves_within`]), and a record it reads re-encodes at its
/// position, in its ring's layout, to the bytes the walk read it from,
/// padding zeros included.
/// The step's outcome.
///
/// # Panics
///
/// When the step breaks that contract: a defect of the walk.
pub fn step_holds(walk: &mut Walk<'_>) -> Step
{
    let pos = walk.position();
    let step = step_moves_within(walk);
    if let Step::Record(taken) = step
    {
        let mut record = [0u8; RECORD_BYTES_MAX];
        let len = walk
            .entry()
            .and_then(|e| encode_in(&e, pos, walk.version(), &mut record));
        // The record's bytes start at `pos` modulo the data area's
        // length and wrap at its end at most once, as a record is no
        // longer than the area: one remainder, then a subtraction.
        let data = walk.data();
        let start = pos
            .checked_rem(data.len() as u64)
            .and_then(|start| usize::try_from(start).ok());
        assert!(
            len.zip(start).is_some_and(|(len, start)| {
                (0..taken).all(|i| {
                    let i = usize::try_from(i).unwrap_or(usize::MAX);
                    let want = if i < len
                    {
                        record.get(i).copied()
                    }
                    else
                    {
                        Some(0)
                    };
                    let at = start.saturating_add(i);
                    let at = if at < data.len()
                    {
                        at
                    }
                    else
                    {
                        at.saturating_sub(data.len())
                    };
                    data.get(at).copied() == want
                })
            }),
            "a record read does not re-encode to its bytes"
        );
    }
    step
}

/// A ring in memory, for the writer: [`MODEL_BYTES_MAX`] bytes, of which the
/// first `words` are the ring.
struct Model
{
    words: [u64; MODEL_BYTES_MAX / 8],
    len: usize,
}

impl Model
{
    /// An all-zero ring of `ring_len` bytes, at most [`MODEL_BYTES_MAX`].
    #[expect(
        clippy::large_stack_frames,
        reason = "the model ring, `MODEL_BYTES_MAX` (4 KiB), returned by value; the property \
                  runs on the host only, on a test thread's 2 MiB stack, the fuzzer's or \
                  Kani's"
    )]
    fn of(ring_len: usize) -> Self
    {
        Self {
            words: [0; MODEL_BYTES_MAX / 8],
            len: (ring_len / 8).min(MODEL_BYTES_MAX / 8),
        }
    }

    /// The ring's bytes.
    #[expect(
        clippy::large_stack_frames,
        reason = "the ring's bytes, `MODEL_BYTES_MAX` (4 KiB), returned by value; the property \
                  runs on the host only, on a test thread's 2 MiB stack, the fuzzer's or \
                  Kani's"
    )]
    fn bytes(&self) -> [u8; MODEL_BYTES_MAX]
    {
        let mut out = [0u8; MODEL_BYTES_MAX];
        for (dst, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(&self.words)
        {
            *dst = word.to_le_bytes();
        }
        out
    }
}

impl Words for Model
{
    fn len(&self) -> usize
    {
        self.len
    }

    fn load(&self, index: usize) -> u64
    {
        self.words
            .get(..self.len)
            .and_then(|w| w.get(index))
            .copied()
            .unwrap_or(0)
    }

    fn store(&mut self, index: usize, word: u64)
    {
        if index < self.len
            && let Some(slot) = self.words.get_mut(index)
        {
            *slot = word;
        }
    }

    fn fence(&mut self) {}
}
