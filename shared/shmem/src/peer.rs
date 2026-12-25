// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/shmem/src/peer.rs

//! Reads of memory another process or a device can write while this process reads it.
//!
//! [`PeerMemory`] makes the reads docs/coding-standards.md § Peer-Writable Memory requires of
//! userspace code: a copy into private memory that loads each byte once, a word loaded once, and a
//! header word loaded once and clamped to a bound the caller holds. `shared/shmem/README.md`
//! § Peer-writable memory describes it.
//!
//! Every load is a relaxed atomic load of at most 8 bytes. The compiler neither repeats such a
//! load nor replaces a later read of the copy with a read of the source, as it may a plain load or
//! `copy_nonoverlapping`, and such a load is defined on a read-only mapping on both targets
//! (`core::sync::atomic`, § Atomic accesses to read-only memory). The only references formed over
//! the span are to atomics.

#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, Ordering, fence};

/// Words in a line, the unit a long copy loads under one bounds and alignment check.
const LINE_WORDS: usize = 8;

/// Bytes in a line.
const LINE_BYTES: usize = LINE_WORDS * 8;

/// Why a read of [`PeerMemory`] was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerError
{
    /// The read reaches past the span's end, or its end overflows `usize`.
    OutOfBounds,
    /// A word's address is not a multiple of the word's size.
    Misaligned,
}

/// The ordering of a word load.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Load
{
    /// The word alone: no read after it relies on it for what the peer wrote before it.
    Relaxed,
    /// The word publishes bytes the peer wrote before it (an index, a count), so the reads after
    /// it see them: a relaxed load followed by an acquire fence, which, unlike an acquire load,
    /// stays defined on a read-only mapping.
    Acquire,
}

/// A record's byte count as the peer wrote it, and as clamped for the copy
/// ([`PeerMemory::read_counted`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Counted
{
    /// The count word, loaded once.
    pub claimed: u32,
    /// The bytes copied: `claimed` clamped to the destination's length and to the span after the
    /// body's start. A caller that refuses a record the peer over-counted compares the two.
    pub len: usize,
}

/// A span of memory another process or a device can write while this process reads it.
///
/// Every read copies out of the span: nothing reads the span on behalf of a value already read,
/// so a check of a value and its use read the same copy whatever the peer writes meanwhile.
#[derive(Clone, Copy)]
pub struct PeerMemory<'a>
{
    bytes: &'a [AtomicU8],
}

impl<'a> PeerMemory<'a>
{
    /// Wrap the `len` bytes at `base`.
    ///
    /// # Safety
    /// `base` must be non-null, and the `len` bytes at it must be mapped readable in this
    /// program's address space and stay mapped for `'a`, within `isize::MAX` bytes. Another
    /// process or a device may write them at any time. For `'a`, nothing in this program may write
    /// them while a load through the value can run, nor access them other than by an atomic load,
    /// nor form a reference over them other than to atomics: an atomic write of another size that
    /// races a load through this type is undefined behaviour.
    #[must_use]
    pub unsafe fn new(base: *const u8, len: usize) -> Self
    {
        // SAFETY: the caller maps the `len` bytes at the non-null `base` readable for `'a`, and
        // `AtomicU8` has the size and alignment of `u8`. A shared slice of atomics admits the
        // writes of the peer, which no write or non-atomic access of this program races (the
        // caller's contract), and this type only loads through it, relaxed and at most 8 bytes at
        // a time, which is defined on a read-only mapping.
        let bytes = unsafe { core::slice::from_raw_parts(base.cast::<AtomicU8>(), len) };
        Self { bytes }
    }

    /// Wrap a span of atomics this program holds.
    ///
    /// # Safety
    /// For `'a`, no write of this program to `bytes` may race a load through the value: this type
    /// loads up to 8 bytes at once, and an atomic write of another size that races such a load
    /// is undefined behaviour.
    #[must_use]
    pub unsafe fn from_atomics(bytes: &'a [AtomicU8]) -> Self
    {
        Self { bytes }
    }

    /// The span's length in bytes.
    #[must_use]
    pub fn len(&self) -> usize
    {
        self.bytes.len()
    }

    /// Whether the span holds no byte.
    #[must_use]
    pub fn is_empty(&self) -> bool
    {
        self.bytes.is_empty()
    }

    /// Copy `dst.len()` bytes from `offset` into `dst`, loading each byte of the span once.
    ///
    /// # Errors
    /// [`PeerError::OutOfBounds`] when the bytes reach past the span, and then nothing is read.
    pub fn read(&self, offset: usize, dst: &mut [u8]) -> Result<(), PeerError>
    {
        copy_once(self, offset, dst)
    }

    /// Load the 4-byte word at `offset` once.
    ///
    /// # Errors
    /// [`PeerError::OutOfBounds`] when the word reaches past the span; [`PeerError::Misaligned`]
    /// when its address is not a multiple of 4.
    pub fn load_u32(&self, offset: usize, order: Load) -> Result<u32, PeerError>
    {
        load_word32(self, offset, order)
    }

    /// Load the 8-byte word at `offset` once.
    ///
    /// # Errors
    /// [`PeerError::OutOfBounds`] when the word reaches past the span; [`PeerError::Misaligned`]
    /// when its address is not a multiple of 8.
    pub fn load_u64(&self, offset: usize, order: Load) -> Result<u64, PeerError>
    {
        let word = self.word64(offset)?;
        order_after(order);
        Ok(word)
    }

    /// Load the 4-byte header word at `offset` once and clamp it to `max`, a bound the caller
    /// holds in its own memory (the size it mapped, the entries it has room for).
    ///
    /// # Errors
    /// As [`load_u32`](Self::load_u32).
    pub fn load_u32_clamped(&self, offset: usize, max: u32, order: Load) -> Result<u32, PeerError>
    {
        Ok(load_word32(self, offset, order)?.min(max))
    }

    /// Copy the record whose byte count the peer writes at `count_offset` and whose bytes start
    /// at `body_offset`: the count is loaded once, with acquire ordering so that the record's
    /// bytes the peer wrote before it are seen, clamped to `dst.len()` and to the span after
    /// `body_offset`, and that many bytes are copied once into the start of `dst`.
    ///
    /// # Errors
    /// [`PeerError::OutOfBounds`] when `body_offset` lies past the span or the count word
    /// reaches past it; [`PeerError::Misaligned`] when the count word's address is not a multiple
    /// of 4.
    pub fn read_counted(
        &self,
        count_offset: usize,
        body_offset: usize,
        dst: &mut [u8],
    ) -> Result<Counted, PeerError>
    {
        read_counted(self, count_offset, body_offset, dst)
    }
}

/// The loads a read of peer memory is made of, one per primitive. The reads below are generic over
/// it so that a host test runs them over a peer that writes between any two of its loads.
trait PeerLoads
{
    /// The span's length in bytes.
    fn span(&self) -> usize;
    /// The address of the byte at `offset`, modulo 8.
    fn misalignment(&self, offset: usize) -> usize;
    /// The byte at `offset`, loaded once; `None` past the span.
    fn byte(&self, offset: usize) -> Option<u8>;
    /// The 4-byte word at `offset`, loaded once.
    fn word32(&self, offset: usize) -> Result<u32, PeerError>;
    /// The 8-byte word at `offset`, loaded once.
    fn word64(&self, offset: usize) -> Result<u64, PeerError>;
    /// The `count` lines from `offset`, each word loaded once, when its line is taken. The bounds
    /// and the alignment are checked once, for them all.
    fn lines(
        &self,
        offset: usize,
        count: usize,
    ) -> Result<impl Iterator<Item = [u64; LINE_WORDS]>, PeerError>;
}

impl PeerLoads for PeerMemory<'_>
{
    fn span(&self) -> usize
    {
        self.bytes.len()
    }

    fn misalignment(&self, offset: usize) -> usize
    {
        self.bytes.as_ptr().addr().wrapping_add(offset) & 7
    }

    fn byte(&self, offset: usize) -> Option<u8>
    {
        self.bytes
            .get(offset)
            .map(|byte| byte.load(Ordering::Relaxed))
    }

    fn word32(&self, offset: usize) -> Result<u32, PeerError>
    {
        let end = offset.checked_add(4).ok_or(PeerError::OutOfBounds)?;
        let bytes = self.bytes.get(offset..end).ok_or(PeerError::OutOfBounds)?;
        #[expect(
            clippy::cast_ptr_alignment,
            reason = "the word's alignment is checked below, before any load through it"
        )]
        let word = bytes.as_ptr().cast::<AtomicU32>();
        if !word.is_aligned()
        {
            return Err(PeerError::Misaligned);
        }
        // SAFETY: `word` addresses the four atomics of `bytes`, inside the span, which stays
        // mapped readable for `'a`; it is aligned for `AtomicU32`, which has the size of four
        // `AtomicU8`s. This program only loads the span, and a relaxed 4-byte load is defined on
        // a read-only mapping.
        Ok(unsafe { &*word }.load(Ordering::Relaxed))
    }

    fn word64(&self, offset: usize) -> Result<u64, PeerError>
    {
        let end = offset.checked_add(8).ok_or(PeerError::OutOfBounds)?;
        let bytes = self.bytes.get(offset..end).ok_or(PeerError::OutOfBounds)?;
        #[expect(
            clippy::cast_ptr_alignment,
            reason = "the word's alignment is checked below, before any load through it"
        )]
        let word = bytes.as_ptr().cast::<AtomicU64>();
        if !word.is_aligned()
        {
            return Err(PeerError::Misaligned);
        }
        // SAFETY: as in `word32`, for the eight atomics of `bytes` and an `AtomicU64`; a relaxed
        // 8-byte load is defined on a read-only mapping on both targets.
        Ok(unsafe { &*word }.load(Ordering::Relaxed))
    }

    fn lines(
        &self,
        offset: usize,
        count: usize,
    ) -> Result<impl Iterator<Item = [u64; LINE_WORDS]>, PeerError>
    {
        let len = count
            .checked_mul(LINE_BYTES)
            .ok_or(PeerError::OutOfBounds)?;
        let end = offset.checked_add(len).ok_or(PeerError::OutOfBounds)?;
        let bytes = self.bytes.get(offset..end).ok_or(PeerError::OutOfBounds)?;
        #[expect(
            clippy::cast_ptr_alignment,
            reason = "the lines' alignment is checked below, before any load through them"
        )]
        let first = bytes.as_ptr().cast::<[AtomicU64; LINE_WORDS]>();
        if !first.is_aligned()
        {
            return Err(PeerError::Misaligned);
        }
        // SAFETY: `first` addresses the `count` lines of atomics that `bytes` spans, inside the
        // span, which stays mapped readable for `'a`; it is aligned for `AtomicU64`, which has
        // the size of eight `AtomicU8`s. This program only loads the span, and a relaxed 8-byte
        // load is defined on a read-only mapping on both targets.
        let lines = unsafe { core::slice::from_raw_parts(first, count) };
        Ok(lines
            .iter()
            .map(|line| line.each_ref().map(|word| word.load(Ordering::Relaxed))))
    }
}

/// Order the reads after a word load as `order` asks.
fn order_after(order: Load)
{
    match order
    {
        Load::Relaxed =>
        {}
        Load::Acquire => fence(Ordering::Acquire),
    }
}

/// Load the 4-byte word at `offset` once, ordered as `order` asks.
fn load_word32<P: PeerLoads>(peer: &P, offset: usize, order: Load) -> Result<u32, PeerError>
{
    let word = peer.word32(offset)?;
    order_after(order);
    Ok(word)
}

/// Copy `words.len()` words from the word boundary `at` into `words`, each loaded once: whole lines,
/// then the words after the last line. Returns the offset after them.
fn copy_words<P: PeerLoads, W>(
    peer: &P,
    mut at: usize,
    words: &mut [W],
    store: impl Fn(&mut W, u64),
) -> Result<usize, PeerError>
{
    // `at` stays at most the copy's end, which does not overflow, so its additions do not wrap.
    let (lines, rest) = words.as_chunks_mut::<LINE_WORDS>();
    if !lines.is_empty()
    {
        let count = lines.len();
        for (line, loaded) in lines.iter_mut().zip(peer.lines(at, count)?)
        {
            for (slot, word) in line.iter_mut().zip(loaded)
            {
                store(slot, word);
            }
            at = at.wrapping_add(LINE_BYTES);
        }
    }
    for slot in rest
    {
        store(slot, peer.word64(at)?);
        at = at.wrapping_add(8);
    }
    Ok(at)
}

/// Copy `dst.len()` bytes from `offset` into `dst`: the bytes up to the first 8-byte boundary
/// one load each, then whole words, then the bytes after the last word, so that each byte of the
/// span is loaded once.
fn copy_once<P: PeerLoads>(peer: &P, offset: usize, dst: &mut [u8]) -> Result<(), PeerError>
{
    let end = offset
        .checked_add(dst.len())
        .ok_or(PeerError::OutOfBounds)?;
    if end > peer.span()
    {
        return Err(PeerError::OutOfBounds);
    }
    // `misalignment` is below 8, so the subtraction does not wrap and the lead is below 8.
    let lead = 8usize.wrapping_sub(peer.misalignment(offset)) & 7;
    let (head, rest) = dst.split_at_mut(lead.min(dst.len()));
    // `at` stays at most `end`, which does not overflow, so its additions do not wrap.
    let mut at = offset;
    for slot in head
    {
        *slot = peer.byte(at).ok_or(PeerError::OutOfBounds)?;
        at = at.wrapping_add(1);
    }
    let (chunks, tail) = rest.as_chunks_mut::<8>();
    let count = chunks.len();
    // SAFETY: every 8 bytes are a `u64` and every `u64` is 8 bytes, so the bytes may be written as
    // either.
    let (_, words, _) = unsafe { chunks.as_flattened_mut().align_to_mut::<u64>() };
    // Whole words where the destination is on a word boundary too: riscv64 code may not assume
    // unaligned accesses, so there a store of unknown alignment is one store a byte.
    at = if words.len() == count
    {
        copy_words(peer, at, words, |slot, word| *slot = word)?
    }
    else
    {
        copy_words(peer, at, chunks, |slot, word| *slot = word.to_ne_bytes())?
    };
    for slot in tail
    {
        *slot = peer.byte(at).ok_or(PeerError::OutOfBounds)?;
        at = at.wrapping_add(1);
    }
    Ok(())
}

/// [`PeerMemory::read_counted`] over any [`PeerLoads`].
fn read_counted<P: PeerLoads>(
    peer: &P,
    count_offset: usize,
    body_offset: usize,
    dst: &mut [u8],
) -> Result<Counted, PeerError>
{
    let room = peer
        .span()
        .checked_sub(body_offset)
        .ok_or(PeerError::OutOfBounds)?;
    let bound = room.min(dst.len());
    let claimed = load_word32(peer, count_offset, Load::Acquire)?;
    let len = usize::try_from(claimed).map_or(bound, |claimed| claimed.min(bound));
    let body = dst.get_mut(..len).ok_or(PeerError::OutOfBounds)?;
    copy_once(peer, body_offset, body)?;
    Ok(Counted { claimed, len })
}

#[cfg(test)]
mod tests
{
    use super::*;
    use std::cell::{Cell, RefCell};

    /// Bytes in a test span: a line with a lead before it, and words and a tail after it, at
    /// every alignment.
    const SPAN: usize = LINE_BYTES + 32;

    /// A span on an 8-byte boundary, so that offsets fix the alignment of each load.
    #[repr(C, align(8))]
    struct Region([AtomicU8; SPAN]);

    impl Region
    {
        /// A region whose byte `i` holds `i ^ 0xA0`.
        fn patterned() -> Self
        {
            Self(core::array::from_fn(|i| {
                AtomicU8::new(i.to_le_bytes()[0] ^ 0xA0)
            }))
        }

        fn set_u32(&self, offset: usize, value: u32)
        {
            for (byte, b) in self.0[offset..offset + 4].iter().zip(value.to_ne_bytes())
            {
                byte.store(b, Ordering::Relaxed);
            }
        }
    }

    /// When the hostile peer of a test rewrites the span.
    #[derive(Clone, Copy)]
    enum Rewrite
    {
        /// Never.
        Never,
        /// After the load of that number, counting from 1.
        After(usize),
        /// After every load.
        Every,
    }

    /// A peer that rewrites every byte of the span between two loads, as [`Rewrite`] says, and
    /// records each byte's loads and the value each load saw.
    struct Hostile<'a>
    {
        region: &'a Region,
        rewrite: Rewrite,
        loads: Cell<usize>,
        /// Per byte: how many loads read it, and the value the last one saw.
        seen: RefCell<[(u32, u8); SPAN]>,
    }

    impl<'a> Hostile<'a>
    {
        fn new(region: &'a Region, rewrite: Rewrite) -> Self
        {
            Self {
                region,
                rewrite,
                loads: Cell::new(0),
                seen: RefCell::new([(0, 0); SPAN]),
            }
        }

        fn memory(&self) -> PeerMemory<'a>
        {
            // SAFETY: only `Hostile` writes the region, on this thread, after a load has
            // returned and before the next starts, so no write races a load.
            unsafe { PeerMemory::from_atomics(&self.region.0) }
        }

        /// Record a load of `bytes` at `offset`, then let the peer write.
        fn loaded(&self, offset: usize, bytes: &[u8])
        {
            let mut seen = self.seen.borrow_mut();
            for (i, &b) in bytes.iter().enumerate()
            {
                seen[offset + i].0 += 1;
                seen[offset + i].1 = b;
            }
            let count = self.loads.get() + 1;
            self.loads.set(count);
            let rewrite = match self.rewrite
            {
                Rewrite::Never => false,
                Rewrite::After(n) => n == count,
                Rewrite::Every => true,
            };
            if rewrite
            {
                for byte in &self.region.0
                {
                    byte.store(!byte.load(Ordering::Relaxed), Ordering::Relaxed);
                }
            }
        }

        /// How many loads read each byte.
        fn reads(&self) -> [u32; SPAN]
        {
            self.seen.borrow().map(|(reads, _)| reads)
        }
    }

    impl PeerLoads for Hostile<'_>
    {
        fn span(&self) -> usize
        {
            self.memory().span()
        }

        fn misalignment(&self, offset: usize) -> usize
        {
            self.memory().misalignment(offset)
        }

        fn byte(&self, offset: usize) -> Option<u8>
        {
            let byte = self.memory().byte(offset)?;
            self.loaded(offset, &[byte]);
            Some(byte)
        }

        fn word32(&self, offset: usize) -> Result<u32, PeerError>
        {
            let word = self.memory().word32(offset)?;
            self.loaded(offset, &word.to_ne_bytes());
            Ok(word)
        }

        fn word64(&self, offset: usize) -> Result<u64, PeerError>
        {
            let word = self.memory().word64(offset)?;
            self.loaded(offset, &word.to_ne_bytes());
            Ok(word)
        }

        // One recorded load a word, so that the peer writes between the words of a line too.
        fn lines(
            &self,
            offset: usize,
            count: usize,
        ) -> Result<impl Iterator<Item = [u64; LINE_WORDS]>, PeerError>
        {
            self.memory().lines(offset, count).map(drop)?;
            Ok((0..count).map(move |line| {
                core::array::from_fn(|word| {
                    self.word64(offset + line * LINE_BYTES + word * 8).unwrap()
                })
            }))
        }
    }

    // Defect guarded: a copy that loads a byte twice or not at all (a word that overlaps the
    // bytes before it, a tail that restarts at the wrong offset), or that stores a byte other than
    // the one loaded, at any offset, length and alignment.
    #[test]
    fn a_copy_loads_each_byte_once_at_any_offset_and_length()
    {
        let region = Region::patterned();
        for offset in 0..=SPAN
        {
            for len in 0..=SPAN - offset
            {
                let peer = Hostile::new(&region, Rewrite::Never);
                let mut dst = vec![0u8; len];
                copy_once(&peer, offset, &mut dst).unwrap();
                let reads = peer.reads();
                for (i, &count) in reads.iter().enumerate()
                {
                    let inside = (offset..offset + len).contains(&i);
                    assert_eq!(
                        count,
                        u32::from(inside),
                        "offset {offset} len {len} byte {i}"
                    );
                }
                for (i, &b) in dst.iter().enumerate()
                {
                    assert_eq!(b, region.0[offset + i].load(Ordering::Relaxed));
                }
                // The mapped type's own loads, which the peer above stands in for a line at a
                // time.
                let mut mapped = vec![0u8; len];
                peer.memory().read(offset, &mut mapped).unwrap();
                assert_eq!(mapped, dst, "offset {offset} len {len}");
            }
        }
    }

    // Defect guarded: a read whose end is checked against the span with an addition that
    // overflows, or not at all, which would load past the mapping.
    #[test]
    fn a_read_past_the_span_is_refused_before_any_load()
    {
        let region = Region::patterned();
        let peer = Hostile::new(&region, Rewrite::Never);
        let mut dst = [0u8; 8];
        assert_eq!(
            copy_once(&peer, SPAN - 7, &mut dst),
            Err(PeerError::OutOfBounds)
        );
        assert_eq!(
            copy_once(&peer, usize::MAX, &mut dst),
            Err(PeerError::OutOfBounds)
        );
        assert_eq!(
            peer.memory().load_u32(SPAN - 2, Load::Relaxed),
            Err(PeerError::OutOfBounds)
        );
        assert_eq!(
            peer.memory().load_u64(usize::MAX - 3, Load::Relaxed),
            Err(PeerError::OutOfBounds)
        );
        assert_eq!(
            read_counted(&peer, 0, SPAN + 1, &mut dst),
            Err(PeerError::OutOfBounds)
        );
        assert_eq!(peer.loads.get(), 0);
    }

    // Defect guarded: a word load at an address off its size, which an atomic load does not allow.
    #[test]
    fn a_word_off_its_boundary_is_refused()
    {
        let region = Region::patterned();
        // SAFETY: nothing writes the region while the test reads it.
        let memory = unsafe { PeerMemory::from_atomics(&region.0) };
        assert_eq!(
            memory.load_u32(2, Load::Relaxed),
            Err(PeerError::Misaligned)
        );
        assert_eq!(
            memory.load_u64(4, Load::Acquire),
            Err(PeerError::Misaligned)
        );
        let expected = u32::from_ne_bytes([0xA4, 0xA5, 0xA6, 0xA7]);
        assert_eq!(memory.load_u32(4, Load::Acquire), Ok(expected));
    }

    /// The record a server reads in the property below: a count at offset 0, the body from
    /// `body`, into a buffer of 16 bytes. It checks the count (refusing a record the peer
    /// over-counted), then uses it. Returns what the check passed and what the use took.
    fn checked_record(peer: &Hostile<'_>, body: usize) -> Option<(usize, Vec<u8>, Counted)>
    {
        let mut dst = [0u8; 16];
        let record = read_counted(peer, 0, body, &mut dst).ok()?;
        if usize::try_from(record.claimed).ok()? != record.len
        {
            return None;
        }
        Some((record.len, dst[..record.len].to_vec(), record))
    }

    // Defect guarded: a count loaded again after the clamp, or a body byte loaded twice or read
    // after the copy, which a peer writing between two loads turns into a used value other than
    // the checked one: a length past the destination, or bytes other than those copied.
    #[test]
    fn a_peer_writing_between_any_two_loads_cannot_change_a_checked_record()
    {
        let mut schedules = 0;
        for body in [4, 5, 8, 11]
        {
            for claimed in [0, 3, 12, 16, 17, 0xFFFF_FFF0]
            {
                // The loads of one read: the count, then at most 16 body bytes in at most 16
                // loads; rewrites after each, after every one, and never.
                let rewrites = (1..=18)
                    .map(Rewrite::After)
                    .chain([Rewrite::Every, Rewrite::Never]);
                for rewrite in rewrites
                {
                    let region = Region::patterned();
                    region.set_u32(0, claimed);
                    let peer = Hostile::new(&region, rewrite);
                    let mut dst = [0u8; 16];
                    let record = read_counted(&peer, 0, body, &mut dst).unwrap();
                    schedules += 1;
                    let bound = 16.min(SPAN - body);
                    assert_eq!(
                        record.claimed, claimed,
                        "the count's first load is the one used"
                    );
                    assert_eq!(record.len, usize::try_from(claimed).unwrap().min(bound));
                    let seen = *peer.seen.borrow();
                    for (i, &(reads, value)) in seen.iter().enumerate()
                    {
                        let counted = i < 4;
                        let copied = (body..body + record.len).contains(&i);
                        assert_eq!(reads, u32::from(counted || copied), "byte {i}");
                        if copied
                        {
                            assert_eq!(dst[i - body], value, "byte {i} is the value loaded");
                        }
                    }
                    // The server's check and use, after the peer has rewritten everything once
                    // more: both read the copy, so the use is what the check passed.
                    let region_after = Region::patterned();
                    region_after.set_u32(0, claimed);
                    let replay = Hostile::new(&region_after, rewrite);
                    if let Some((checked, used, again)) = checked_record(&replay, body)
                    {
                        assert_eq!(checked, again.len);
                        assert_eq!(used.len(), checked);
                        assert!(checked <= 16);
                    }
                }
            }
        }
        assert_eq!(schedules, 4 * 6 * 20);
    }

    // Defect guarded: an adversary too weak to see a double fetch, which would pass the property
    // above whatever the reads do. A server that loads the count again after its check must be
    // driven past it in some schedule.
    #[test]
    fn a_count_loaded_twice_is_driven_past_its_check()
    {
        let driven = (1..=2).any(|n| {
            let region = Region::patterned();
            region.set_u32(0, 3);
            let peer = Hostile::new(&region, Rewrite::After(n));
            let checked = load_word32(&peer, 0, Load::Acquire).unwrap();
            let used = load_word32(&peer, 0, Load::Acquire).unwrap();
            checked <= 16 && used > 16
        });
        assert!(driven);
    }
}

#[cfg(kani)]
mod proofs
{
    use super::*;

    /// A span on an 8-byte boundary, so an offset fixes each load's alignment.
    #[repr(C, align(8))]
    struct Span([AtomicU8; 16]);

    /// A span of 16 bytes, each any value.
    fn any_span() -> Span
    {
        Span(kani::any::<[u8; 16]>().map(AtomicU8::new))
    }

    /// The bytes at `at`, as the proofs read them back.
    fn word_at(span: &Span, at: usize) -> u32
    {
        let byte = |i: usize| span.0[at + i].load(Ordering::Relaxed);
        u32::from_ne_bytes([byte(0), byte(1), byte(2), byte(3)])
    }

    /// The header clamp: on every span of up to 16 bytes, every offset, every bound and both
    /// orderings, a word loaded clamped is the word when it is at most the bound and the bound
    /// otherwise; a word reaching past the span is refused as out of bounds and one off a 4-byte
    /// boundary as misaligned, and no load reads outside the span. The only loop is the span's
    /// construction over its 16 bytes, so an unwind bound of 17 covers it; 16 bytes hold a word at
    /// every alignment and every position against the span's end.
    #[kani::proof]
    #[kani::unwind(17)]
    fn a_header_word_is_loaded_in_bounds_and_clamped()
    {
        let span = any_span();
        let len: usize = kani::any();
        kani::assume(len <= 16);
        // SAFETY: nothing writes the span during the proof.
        let peer = unsafe { PeerMemory::from_atomics(&span.0[..len]) };
        let offset: usize = kani::any();
        let max: u32 = kani::any();
        let order = if kani::any()
        {
            Load::Acquire
        }
        else
        {
            Load::Relaxed
        };
        let fits = offset <= len && len - offset >= 4;
        match peer.load_u32_clamped(offset, max, order)
        {
            Ok(value) =>
            {
                assert!(fits && offset % 4 == 0);
                assert!(value <= max);
                assert_eq!(value, word_at(&span, offset).min(max));
            }
            Err(PeerError::OutOfBounds) => assert!(!fits),
            Err(PeerError::Misaligned) => assert!(fits && offset % 4 != 0),
        }
    }

    /// The mapped type's own loads for a copy too short for a line: a proof that reached `lines`
    /// would fail, and leaving its loop out keeps the proof within its memory.
    struct Short<'a>(PeerMemory<'a>);

    impl PeerLoads for Short<'_>
    {
        fn span(&self) -> usize
        {
            self.0.span()
        }

        fn misalignment(&self, offset: usize) -> usize
        {
            self.0.misalignment(offset)
        }

        fn byte(&self, offset: usize) -> Option<u8>
        {
            self.0.byte(offset)
        }

        fn word32(&self, offset: usize) -> Result<u32, PeerError>
        {
            self.0.word32(offset)
        }

        fn word64(&self, offset: usize) -> Result<u64, PeerError>
        {
            self.0.word64(offset)
        }

        fn lines(
            &self,
            _offset: usize,
            _count: usize,
        ) -> Result<impl Iterator<Item = [u64; LINE_WORDS]>, PeerError>
        {
            assert!(false, "a copy of at most 8 bytes holds no line");
            Ok(core::iter::empty())
        }
    }

    /// A counted record: on every span of 16 bytes, every count, every body offset and every
    /// destination of up to 8 bytes, the copy takes the count clamped to the destination and the
    /// span after the body, copies exactly those bytes, and loads nothing outside the span; a body
    /// past the span is refused. No copy that short takes a line ([`Short`]; the host tests copy
    /// lines at every offset and length of their span). The longest loops are the span's construction (16 bytes) and the
    /// copy's byte loops (at most 7 bytes each side of one word), so an unwind bound of 17 covers
    /// them.
    #[kani::proof]
    #[kani::unwind(17)]
    fn a_counted_record_copies_its_clamped_count()
    {
        let span = any_span();
        // SAFETY: nothing writes the span during the proof.
        let peer = Short(unsafe { PeerMemory::from_atomics(&span.0) });
        let body: usize = kani::any();
        let dst_len: usize = kani::any();
        kani::assume(dst_len <= 8);
        let mut dst = [0u8; 8];
        match read_counted(&peer, 0, body, &mut dst[..dst_len])
        {
            Ok(record) =>
            {
                assert!(body <= 16);
                let claimed = word_at(&span, 0);
                assert_eq!(record.claimed, claimed);
                let bound = dst_len.min(16 - body);
                assert_eq!(record.len, (claimed as usize).min(bound));
                let i: usize = kani::any();
                kani::assume(i < record.len);
                assert_eq!(dst[i], span.0[body + i].load(Ordering::Relaxed));
            }
            Err(error) =>
            {
                assert_eq!(error, PeerError::OutOfBounds);
                assert!(body > 16);
            }
        }
    }
}
