// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/slot_header.rs

//! The header word of a capability slot: its tag, listed bit, rights and
//! generation in one atomic word, with the slot's read section (the count of
//! lookups inside the slot and the bit that closes it to new ones) and what
//! the slot's capability was used for (`HeaderWord::used`) and came from
//! (`Origin`).
//!
//! ## Layout
//!
//! ```text
//!  bits   field
//!   0-4   tag (`CapTag` discriminant)
//!     5   used: a receive came through this Receive capability
//!     6   barred: no receive through it waits, while a call that carries it
//!         ends its receives or its transfer decides
//!     7   sent: the capability came in a message (`Origin::Sent`)
//!     8   listed: a revoke of the capability has not ended (`cap::unfinished`)
//!     9   CLOSING: a free has begun, or the slot is buried until one
//!         (`cap::unfinished`); no lookup enters
//! 10-15   readers: lookups inside the read section, 0 to READERS_MAX
//! 16-31   rights
//! 32-62   generation (`CAP_GEN_BITS`, 31)
//!    63   held: a lookup of the locked fallback is entering; no other enters
//! ```
//!
//! The byte offsets of the tag, the rights and the generation are those of the
//! slot's first word (core/kernel/docs/capability-internals.md
//! § Representation).
//!
//! ## Which receives a Receive capability owes an end
//!
//! The bits `used` and `barred` say whether a receive made through the
//! capability can still wait on its endpoint, so that only a capability that
//! was received through costs its holder a drain when it goes, and none that a
//! message carries costs its receiver one:
//!
//! - A receive sets `used` in its lookup's read section ([`SlotHeader::mark_used`])
//!   and waits only if its rendezvous read, after it published its park, finds
//!   the capability in place, used and not barred ([`HeaderWord::receivable`]).
//! - A call that carries the capability bars it when it was used, ends the
//!   receives in the caller's thread, then clears both bits in one step
//!   ([`SlotHeader::end_use`]). A receive that published before the drain is
//!   claimed by it, and one that reads after the bar, or after the clear,
//!   does not wait.
//! - The transfer of a call's message bars each Receive capability first. One
//!   that was used since the call, or that another call has barred, refuses the
//!   message to its caller; one that was not is moved, and a receive that
//!   marks it from then on reads the bar, or the free that follows.
//! - A free ends the receives if the word it closed was used or barred
//!   ([`HeaderWord::owes_end`]): a receive that marks the slot after the close
//!   reads the close.
//!
//! So at every instant a receive that waits and that no drain has yet to reach
//! came through a capability whose word is used. Every step is a
//! read-modify-write of this one word, whose modification order decides each
//! race; the order against the endpoint's slots is
//! `core/kernel/src/ipc/recv_park/mod.rs` § Ordering.

use core::sync::atomic::{AtomicU64, Ordering};

use super::slot::{CapTag, Rights};
use crate::arch::nospec;

/// Bits of the tag.
const TAG_MASK: u64 = 0x1F;

/// A receive came through the capability since its receives were last ended.
const USED: u64 = 1 << 5;

/// No receive through the capability waits: a call that carries it is ending
/// its receives, or its transfer is deciding.
const BARRED: u64 = 1 << 6;

/// The capability came in a message ([`Origin::Sent`]).
const SENT: u64 = 1 << 7;

const _: () = assert!(
    CapTag::PmuControl as u64 <= TAG_MASK,
    "a tag spills into the bits above it"
);

/// A revoke of the capability has not ended, and its `CSpace` has an entry for it
/// (`cap::unfinished`).
const LISTED: u64 = 1 << 8;

/// A free has begun, or the slot is buried until one: no lookup enters it.
const CLOSING: u64 = 1 << 9;

/// The low bit of the reader count.
const READERS_SHIFT: u32 = 10;

/// One reader.
const READER: u64 = 1 << READERS_SHIFT;

/// The most lookups inside one slot at once.
pub const READERS_MAX: u32 = 63;

/// Bits of the reader count.
const READERS_MASK: u64 = (READERS_MAX as u64) << READERS_SHIFT;

/// The low bit of the rights.
const RIGHTS_SHIFT: u32 = 16;

/// The low bit of the generation.
const GEN_SHIFT: u32 = 32;

/// A lookup of the locked fallback is entering ([`SlotHeader::enter_held`]): no
/// other lookup enters the slot.
const HELD: u64 = 1 << 63;

/// Where a slot's capability came from, which decides who tears down an object
/// whose last reference it was (docs/capability-model.md § Auto-reclaim).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Origin
{
    /// Made by a syscall of the `CSpace`'s own threads, or by the kernel: the
    /// thread that drops the last reference tears the object down.
    Own,
    /// It came in a message, or was moved or derived from one that did, and
    /// names the same object: its sender sized the object, so the kernel's
    /// reaper tears it down.
    Sent,
}

/// The entries a lookup tries before it takes the `CSpace` lock instead
/// ([`SlotHeader::enter`]). Each failed entry lost its compare to a change of
/// the word: another lookup's entry or exit, the listed bit, a receive's
/// mark or a call's bar, or a close.
pub const ENTER_TRIES: u8 = 4;

/// What [`SlotHeader::enter`] found.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Entry
{
    /// Inside the slot's read section, entered on this word; the caller
    /// leaves with [`SlotHeader::exit`].
    Entered(HeaderWord),
    /// The word read empty, closing for a free, or of another generation than
    /// the handle's: the handle names no capability, decided on this word
    /// without entering. A close always leads to the free it began, so an
    /// answer on a closing word is the answer after that free.
    Stale(HeaderWord),
    /// The reader count is full, a lookup of the fallback is entering, or
    /// [`ENTER_TRIES`] entries failed: enter under the `CSpace` lock
    /// ([`SlotHeader::enter_held`]).
    Locked,
}

/// One snapshot of a slot's header word.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct HeaderWord(u64);

impl HeaderWord
{
    /// The word of an empty slot of `generation` (reduced to the handle's
    /// field).
    pub const fn null(generation: u32) -> Self
    {
        Self(((generation & syscall::CAP_GEN_MASK) as u64) << GEN_SHIFT)
    }

    /// The word of a slot holding a `tag` capability with `rights`, of
    /// `generation` (reduced to the handle's field) and [`Origin::Own`],
    /// unlisted, with no reader and no receive through it.
    pub const fn occupied(tag: CapTag, rights: Rights, generation: u32) -> Self
    {
        Self(
            (tag as u64)
                | ((rights.0 as u64) << RIGHTS_SHIFT)
                | (((generation & syscall::CAP_GEN_MASK) as u64) << GEN_SHIFT),
        )
    }

    /// The word with `origin`.
    pub const fn with_origin(self, origin: Origin) -> Self
    {
        match origin
        {
            Origin::Own => Self(self.0 & !SENT),
            Origin::Sent => Self(self.0 | SENT),
        }
    }

    /// Where the capability came from.
    pub const fn origin(self) -> Origin
    {
        if self.0 & SENT == 0
        {
            Origin::Own
        }
        else
        {
            Origin::Sent
        }
    }

    /// Whether a receive came through the capability since its receives were
    /// last ended.
    pub const fn used(self) -> bool
    {
        self.0 & USED != 0
    }

    /// Whether a call that carries the capability, or its transfer, keeps
    /// receives through it from waiting.
    pub const fn barred(self) -> bool
    {
        self.0 & BARRED != 0
    }

    /// Whether a free that closed this word ends the endpoint's receives: one
    /// that came through the capability may wait. A barred word's receives may
    /// be some that the call which barred it has yet to end.
    pub const fn owes_end(self) -> bool
    {
        self.0 & (USED | BARRED) != 0
    }

    /// Whether a receive through a `generation` handle, which marked the slot,
    /// may wait on this word: the capability is in place, and its receives were
    /// not ended since the mark, nor are they being ended.
    pub const fn receivable(self, generation: u32) -> bool
    {
        self.resolves(generation) && (self.0 & (USED | BARRED) == USED)
    }

    /// The tag's discriminant.
    pub const fn tag_byte(self) -> u8
    {
        // Masked to five bits.
        (self.0 & TAG_MASK) as u8
    }

    /// The tag; a byte no tag has, which no writer stores, reads as `Null`.
    pub const fn tag(self) -> CapTag
    {
        match self.tag_byte()
        {
            1 => CapTag::Memory,
            2 => CapTag::AddressSpace,
            3 => CapTag::Endpoint,
            4 => CapTag::Notification,
            5 => CapTag::EventQueue,
            6 => CapTag::Interrupt,
            7 => CapTag::Mmio,
            8 => CapTag::Thread,
            9 => CapTag::CSpace,
            10 => CapTag::WaitSet,
            11 => CapTag::IoPort,
            12 => CapTag::SchedControl,
            13 => CapTag::SbiControl,
            14 => CapTag::EntropyControl,
            15 => CapTag::KernelLog,
            16 => CapTag::PmuControl,
            _ => CapTag::Null,
        }
    }

    /// The rights.
    pub const fn rights(self) -> Rights
    {
        // Masked to sixteen bits.
        Rights(((self.0 >> RIGHTS_SHIFT) & 0xFFFF) as u16)
    }

    /// The generation.
    pub const fn generation(self) -> u32
    {
        // Masked to the handle's generation field.
        ((self.0 >> GEN_SHIFT) as u32) & syscall::CAP_GEN_MASK
    }

    /// Whether a revoke of the capability is listed as unfinished.
    pub const fn listed(self) -> bool
    {
        self.0 & LISTED != 0
    }

    /// Whether a free or a burial has closed the slot to lookups. Under
    /// `DERIVATION_LOCK` it is a buried slot: every free ends in the hold it
    /// began in.
    pub const fn closing(self) -> bool
    {
        self.0 & CLOSING != 0
    }

    /// Whether the slot is listed ([`Self::listed`]) or closed
    /// ([`Self::closing`]), in one test: an unfinished revoke's either way.
    pub const fn listed_or_closing(self) -> bool
    {
        self.0 & (LISTED | CLOSING) != 0
    }

    /// The lookups inside the slot's read section.
    pub const fn readers(self) -> u32
    {
        // Masked to six bits.
        ((self.0 & READERS_MASK) >> READERS_SHIFT) as u32
    }

    /// Whether the word holds a capability of `generation`: the slot is
    /// occupied and the handle's generation is the slot's. Evaluated with
    /// `&`, as a value with no branch.
    pub const fn live(self, generation: u32) -> bool
    {
        (self.0 & TAG_MASK != 0) & (self.generation() == generation)
    }

    /// [`Self::live`] of a word a lookup entered on. Its held bit is clear
    /// ([`SlotHeader::try_enter`], [`SlotHeader::try_enter_held`]), so the
    /// generation is compared with the word's whole upper half, one operation
    /// less on the path of every lookup.
    #[expect(
        clippy::needless_bitwise_bool,
        reason = "the condition of a speculation mask (`syscall::pin_checked`), a value with no branch"
    )]
    pub const fn live_entered(self, generation: u32) -> bool
    {
        (self.0 & TAG_MASK != 0) & (self.0 >> GEN_SHIFT == generation as u64)
    }

    /// Whether a lookup of the locked fallback is entering the slot.
    pub const fn held(self) -> bool
    {
        self.0 & HELD != 0
    }

    /// Whether a lookup of a `generation` handle resolves on this word: it
    /// holds that capability, and no free has begun.
    pub const fn resolves(self, generation: u32) -> bool
    {
        self.live(generation) & !self.closing()
    }

    /// Whether a lookup may enter on this word: the slot is occupied, not
    /// closing, not held for a lookup of the fallback, and its reader count
    /// has room.
    pub const fn enterable(self) -> bool
    {
        (self.0 & TAG_MASK != 0) & !(self.closing() | self.held()) & (self.readers() < READERS_MAX)
    }

    /// Whether a lookup of a `generation` handle may enter on this word:
    /// [`Self::resolves`] and [`Self::enterable`] in one test, for the first
    /// try of every lookup. The generation is compared with the word's whole
    /// upper half; the held bit there is tested too, since a malformed
    /// handle's generation can carry it.
    pub const fn admits(self, generation: u32) -> bool
    {
        self.0 >> GEN_SHIFT == generation as u64
            && self.0 & TAG_MASK != 0
            && self.0 & (CLOSING | HELD) == 0
            && self.readers() < READERS_MAX
    }

    /// The word as an opaque copy: a branch on `self` tells the compiler
    /// nothing about it.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "`usize` is 64 bits wide on every kernel target (asserted in `arch::nospec`), so \
                  `u64 as usize` and back are exact"
    )]
    fn hidden(self) -> Self
    {
        Self(nospec::hide(self.0 as usize) as u64)
    }

    /// The word with the read section's state, the listed bit, the use and the bar
    /// cleared: the capability's identity, as two snapshots of one capability
    /// compare.
    pub const fn identity(self) -> Self
    {
        Self(self.0 & !(LISTED | CLOSING | READERS_MASK | HELD | USED | BARRED))
    }
}

/// A slot's header word.
pub struct SlotHeader(AtomicU64);

impl SlotHeader
{
    /// A header holding `word`.
    pub const fn new(word: HeaderWord) -> Self
    {
        Self(AtomicU64::new(word.0))
    }

    /// Read the word. Acquire: a word a fill published comes with the badge,
    /// the object and the links the fill wrote before it.
    pub fn load(&self) -> HeaderWord
    {
        HeaderWord(self.0.load(Ordering::Acquire))
    }

    /// [`Self::load`], `SeqCst`: a receive's read of its own capability after
    /// it published its receiver, one side of the rendezvous with the free of
    /// that capability and with the end of its receives by a call that carries
    /// it (`core/kernel/src/ipc/recv_park/mod.rs` § Ordering).
    pub fn load_rendezvous(&self) -> HeaderWord
    {
        HeaderWord(self.0.load(Ordering::SeqCst))
    }

    /// Enter the slot's read section on `seen`, a word read from this header
    /// that is [`HeaderWord::enterable`]: add one reader if the word is still
    /// `seen`. Returns the word entered on, or the word found instead, on
    /// which the caller decides again.
    ///
    /// Acquire on success: the section's reads of the badge and the object see
    /// what the fill that published `seen` wrote.
    pub fn try_enter(&self, seen: HeaderWord) -> Result<HeaderWord, HeaderWord>
    {
        debug_assert!(
            seen.enterable(),
            "slot header: entry on a word that refuses it"
        );
        self.0
            .compare_exchange(
                seen.0,
                // `seen` is enterable, so its count is below `READERS_MAX`
                // and the add stays inside the count's bits.
                seen.0.wrapping_add(READER),
                Ordering::Acquire,
                Ordering::Acquire,
            )
            .map(|_| seen)
            .map_err(HeaderWord)
    }

    /// The first try of a lookup of a `generation` handle to enter the slot's
    /// read section: the word entered on, or `None` when the word does not
    /// admit the lookup or changed under it, for [`Self::enter`] to decide.
    /// Inlined, since it is all an uncontended lookup of a live handle runs.
    ///
    /// The word returned is a copy taken through [`nospec::hide`] ahead of the
    /// tests. The caller masks the object it selects by the same tests, and
    /// inlined here it would have them folded to constants in the arm this
    /// branch admits (`syscall::pin_checked`).
    #[inline]
    pub fn enter_first(&self, generation: u32) -> Option<HeaderWord>
    {
        let word = self.load();
        let entered = word.hidden();
        if !word.admits(generation)
        {
            return None;
        }
        self.try_enter(word).ok().map(|_| entered)
    }

    /// Enter the slot's read section for a lookup of a `generation` handle
    /// whose first try ([`Self::enter_first`]) failed: load the word and enter
    /// on it, at most [`ENTER_TRIES`] times with the first, each failed entry
    /// deciding again on the word it found.
    ///
    /// The wait is bounded: [`ENTER_TRIES`] compares, each one atomic
    /// operation, whatever the CPU count or the other lookups' rate.
    pub fn enter(&self, generation: u32) -> Entry
    {
        let mut word = self.load();
        for _ in 1..ENTER_TRIES
        {
            if !word.resolves(generation)
            {
                return Entry::Stale(word);
            }
            if !word.enterable()
            {
                return Entry::Locked;
            }
            match self.try_enter(word)
            {
                Ok(entered) => return Entry::Entered(entered),
                Err(found) => word = found,
            }
        }
        Entry::Locked
    }

    /// Enter the slot's read section for a lookup of a `generation` handle that
    /// [`Self::enter`] answered [`Entry::Locked`], under the slot's `CSpace`
    /// lock; `None` when the handle names no capability. The caller leaves with
    /// [`Self::exit`], the lock released or not.
    ///
    /// The lock admits one lookup of the fallback at a time, in the order they
    /// asked. The held bit it sets bars every other entry, so from then on the
    /// word changes only when a lookup inside leaves, or marks or unmarks the
    /// capability's use, the listed bit or a transfer's bar changes, or a
    /// free closes the slot. The wait is therefore at most one read section of
    /// each lookup inside, and the compares lost are at most two for each of
    /// them and one for each change of the listed bit and the bar, whatever the rate
    /// of new lookups. No free takes the lock, so one may run beside this; its
    /// close, or its published word, ends the entry.
    pub fn enter_held(&self, generation: u32) -> Option<HeaderWord>
    {
        let mut word = self.hold();
        loop
        {
            if !word.resolves(generation)
            {
                self.unhold();
                return None;
            }
            if word.readers() == READERS_MAX
            {
                core::hint::spin_loop();
                word = self.load();
                continue;
            }
            match self.try_enter_held(word)
            {
                Ok(entered) => return Some(entered),
                Err(found) => word = found,
            }
        }
    }

    /// Set the held bit; returns the word it leaves.
    pub fn hold(&self) -> HeaderWord
    {
        HeaderWord(self.0.fetch_or(HELD, Ordering::Acquire) | HELD)
    }

    /// Clear the held bit of an entry that ends without entering. A free may
    /// have published over the bit since, and a fill over that; the lock keeps
    /// every other holder out, so the bit is this entry's or clear.
    pub fn unhold(&self)
    {
        self.0.fetch_and(!HELD, Ordering::Relaxed);
    }

    /// Enter on `seen`, a word this entry's hold keeps: add one reader and
    /// clear the held bit if the word is still `seen`. As [`Self::try_enter`]
    /// otherwise.
    pub fn try_enter_held(&self, seen: HeaderWord) -> Result<HeaderWord, HeaderWord>
    {
        debug_assert!(
            seen.held() && !seen.closing() && seen.readers() < READERS_MAX,
            "slot header: held entry on a word that refuses it"
        );
        let entered = HeaderWord(seen.0 & !HELD);
        self.0
            .compare_exchange(
                seen.0,
                // The count is below `READERS_MAX`, so the add stays inside
                // its bits.
                entered.0.wrapping_add(READER),
                Ordering::Acquire,
                Ordering::Acquire,
            )
            .map(|_| entered)
            .map_err(HeaderWord)
    }

    /// Leave the read section a successful entry entered.
    /// Release: every read and the pin the section took happen before a free's
    /// [`Self::wait_drained`] reads the count that excludes it.
    pub fn exit(&self)
    {
        let before = self.0.fetch_sub(READER, Ordering::Release);
        debug_assert!(
            HeaderWord(before).readers() != 0,
            "slot header: exit with no reader inside"
        );
    }

    /// Close the slot to new lookups, for a free or a burial; returns the word
    /// before.
    /// A lookup whose entry follows this in the word's order fails its
    /// compare and finds the slot closing.
    ///
    /// Release: a receive that reads its capability's word closing, or a later
    /// one, then reads the endpoint's count of Receive capabilities as the
    /// free or burial lowered it, before the close (`core/kernel/src/ipc/recv_park/mod.rs`
    /// § Ordering). Acquire: a free that finds the use cleared comes after the
    /// drain that let [`Self::end_use`] clear it.
    pub fn close(&self) -> HeaderWord
    {
        HeaderWord(self.0.fetch_or(CLOSING, Ordering::AcqRel))
    }

    /// Mark a receive through the capability, before the receive waits. Called
    /// inside the slot's read section, for a word that is neither used nor
    /// barred. Relaxed: the word's own order is all that a bar, a close and the
    /// receive's rendezvous read decide on.
    pub fn mark_used(&self)
    {
        self.0.fetch_or(USED, Ordering::Relaxed);
    }

    /// Bar the capability to receives; returns the word before, on which the
    /// caller decides. A word already barred is another's: the caller leaves
    /// it as it is. Otherwise the bar is the caller's, to lift with
    /// [`Self::unbar`] or [`Self::end_use`], or to leave to its free of the
    /// slot. The caller keeps the capability in the slot meanwhile: it is
    /// inside the read section, or holds `DERIVATION_LOCK`.
    ///
    /// Acquire: a word that reads unused comes after the drain that ended its
    /// receives. Release: a receive that reads the bar follows it.
    pub fn bar(&self) -> HeaderWord
    {
        HeaderWord(self.0.fetch_or(BARRED, Ordering::AcqRel))
    }

    /// Lift the caller's bar and leave the use as it is: nothing was ended. The
    /// caller keeps the capability in the slot, as for [`Self::bar`].
    pub fn unbar(&self)
    {
        self.0.fetch_and(!BARRED, Ordering::Release);
    }

    /// Lift the caller's bar and clear the use, once every receive that waited
    /// at the bar has been ended. The caller keeps the capability in the slot,
    /// as for [`Self::bar`].
    ///
    /// Release: whoever reads the word unused comes after that drain.
    pub fn end_use(&self)
    {
        self.0.fetch_and(!(USED | BARRED), Ordering::Release);
    }

    /// Wait until no lookup is inside the closed slot; returns the word that
    /// read so. The wait is at most one read section of each reader inside at
    /// the close, since none enters after it.
    pub fn wait_drained(&self) -> HeaderWord
    {
        debug_assert!(self.load().closing(), "slot header: drain of an open slot");
        loop
        {
            let word = self.load();
            if word.readers() == 0
            {
                return word;
            }
            core::hint::spin_loop();
        }
    }

    /// Store `word`, the word of a fill or of a free's clear, over a word no
    /// lookup can be inside: an empty slot's, or a closed and drained one's.
    /// Release: the badge, the object and the links written before it come
    /// with it.
    pub fn publish(&self, word: HeaderWord)
    {
        debug_assert_eq!(
            HeaderWord(self.0.load(Ordering::Relaxed)).readers(),
            0,
            "slot header: store over a slot with a reader inside"
        );
        self.0.store(word.0, Ordering::Release);
    }

    /// Add a reader without comparing the word: the wrong entry the schedule
    /// model of `cap/lookup_model.rs` shows unsound.
    #[cfg(test)]
    pub fn enter_unchecked(&self)
    {
        self.0.fetch_add(READER, Ordering::Relaxed);
    }

    /// Set the listed bit.
    pub fn list(&self)
    {
        self.0.fetch_or(LISTED, Ordering::Relaxed);
    }

    /// Clear the listed bit.
    pub fn unlist(&self)
    {
        self.0.fetch_and(!LISTED, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    const ALL_RIGHTS: Rights = Rights(0xFFFF);

    #[test]
    fn the_fields_round_trip_and_keep_the_slot_word_offsets()
    {
        let w = HeaderWord::occupied(CapTag::PmuControl, Rights(0xA5C3), syscall::CAP_GEN_MASK);
        assert_eq!(w.tag(), CapTag::PmuControl);
        assert_eq!(w.rights(), Rights(0xA5C3));
        assert_eq!(w.generation(), syscall::CAP_GEN_MASK);
        assert!(!w.listed() && !w.closing() && !w.held());
        assert_eq!(w.readers(), 0);
        // Tag byte 0, rights at bytes 2-3, generation at bytes 4-7.
        assert_eq!(w.0 & 0xFF, CapTag::PmuControl as u64);
        assert_eq!((w.0 >> 16) & 0xFFFF, 0xA5C3);
        assert_eq!(w.0 >> 63, 0, "no writer publishes the held bit");
        assert_eq!(HeaderWord::null(7).tag(), CapTag::Null);
        assert_eq!(HeaderWord::null(syscall::CAP_GEN_MASK + 1).generation(), 0);
    }

    // Defect guarded: a lookup entering a slot that is empty, closing, or at
    // its reader ceiling, or a count that carries into the rights.
    #[test]
    fn a_lookup_enters_only_an_open_occupied_slot_with_room()
    {
        assert!(!HeaderWord::null(3).enterable());
        let h = SlotHeader::new(HeaderWord::occupied(CapTag::Endpoint, ALL_RIGHTS, 3));
        for n in 0..READERS_MAX
        {
            let w = h.load();
            assert!(w.enterable());
            assert_eq!(h.try_enter(w), Ok(w));
            assert_eq!(h.load().readers(), n + 1);
        }
        let full = h.load();
        assert!(!full.enterable(), "the 64th reader takes the lock path");
        assert_eq!(
            full.identity(),
            HeaderWord::occupied(CapTag::Endpoint, ALL_RIGHTS, 3)
        );
        for _ in 0..READERS_MAX
        {
            h.exit();
        }
        assert_eq!(
            h.load(),
            HeaderWord::occupied(CapTag::Endpoint, ALL_RIGHTS, 3)
        );
        h.close();
        assert!(!h.load().enterable(), "a closing slot refuses entry");
    }

    // Defect guarded: an entry on a word read before a close, a listing, or
    // a free and refill, which must fail rather than enter the changed slot.
    #[test]
    fn an_entry_on_a_stale_word_fails_with_the_word_found()
    {
        let h = SlotHeader::new(HeaderWord::occupied(CapTag::Memory, ALL_RIGHTS, 9));
        let seen = h.load();
        h.close();
        let found = h.try_enter(seen).unwrap_err();
        assert!(found.closing());
        assert_eq!(h.load().readers(), 0);

        let h = SlotHeader::new(HeaderWord::occupied(CapTag::Memory, ALL_RIGHTS, 9));
        let seen = h.load();
        h.list();
        let found = h.try_enter(seen).unwrap_err();
        assert!(
            found.listed() && found.enterable(),
            "the listed bit changes no field a lookup reads"
        );
        assert_eq!(h.try_enter(found), Ok(found));
        h.exit();
        h.unlist();

        let seen = h.load();
        h.close();
        h.wait_drained();
        h.publish(HeaderWord::null(10));
        h.publish(HeaderWord::occupied(CapTag::Memory, ALL_RIGHTS, 10));
        let found = h.try_enter(seen).unwrap_err();
        assert_eq!(found.generation(), 10);
    }

    #[test]
    fn a_close_changes_only_its_bit()
    {
        let w = HeaderWord::occupied(CapTag::Thread, Rights(0x0F0F), 77);
        let h = SlotHeader::new(w);
        h.list();
        assert_eq!(h.try_enter(h.load()).map(HeaderWord::identity), Ok(w));
        let before = h.close();
        assert_eq!(before.readers(), 1);
        let closed = h.load();
        assert!(closed.closing() && closed.listed());
        assert_eq!(closed.identity(), w);
        h.exit();
        assert_eq!(h.wait_drained().readers(), 0);
    }

    // Defects guarded: a receive that waits after its capability's receives were
    // ended, or while a call that carries the capability ends them; a free that
    // skips the end it owes; and an origin or a tag that a mark changes.
    #[test]
    fn a_receive_waits_only_on_a_used_unbarred_capability_in_place()
    {
        let w = HeaderWord::occupied(CapTag::Endpoint, ALL_RIGHTS, 6).with_origin(Origin::Sent);
        assert_eq!((w.origin(), w.tag()), (Origin::Sent, CapTag::Endpoint));
        assert_eq!(w.with_origin(Origin::Own).origin(), Origin::Own);
        let h = SlotHeader::new(w);
        assert!(!h.load().receivable(6) && !h.load().owes_end());

        h.mark_used();
        assert!(h.load().receivable(6) && !h.load().receivable(5));
        assert!(h.load().owes_end());
        let before = h.bar();
        assert!(before.used() && !before.barred());
        assert!(!h.load().receivable(6) && h.load().owes_end());
        assert!(h.bar().barred(), "a second bar finds the first");

        h.unbar();
        assert!(h.load().receivable(6), "a lifted bar ends nothing");
        h.bar();
        h.end_use();
        assert!(!h.load().receivable(6) && !h.load().owes_end());

        h.mark_used();
        assert_eq!(h.load().identity(), w);
        assert!(h.close().owes_end());
        assert!(!h.load().receivable(6), "a closing slot ends the receive");
    }

    // Defect guarded: a free that clears a slot while a lookup on another CPU
    // is still inside its read section.
    #[test]
    fn a_drain_waits_for_the_reader_inside()
    {
        use std::sync::Arc;
        use std::sync::atomic::AtomicBool;

        let h = Arc::new(SlotHeader::new(HeaderWord::occupied(
            CapTag::Notification,
            ALL_RIGHTS,
            1,
        )));
        let w = h.load();
        assert_eq!(h.try_enter(w), Ok(w));
        let left = Arc::new(AtomicBool::new(false));
        let reader = {
            let h = Arc::clone(&h);
            let left = Arc::clone(&left);
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(20));
                left.store(true, Ordering::Relaxed);
                h.exit();
            })
        };
        h.close();
        h.wait_drained();
        assert!(
            left.load(Ordering::Relaxed),
            "the drain returned before the exit"
        );
        reader.join().unwrap();
    }
    // Defect guarded: a lookup that pins through an empty or recycled slot,
    // enters a closing one, or retries without bound against a word that
    // keeps changing.
    #[test]
    fn enter_decides_on_the_word_it_loads()
    {
        let h = SlotHeader::new(HeaderWord::null(4));
        assert_eq!(h.enter(4), Entry::Stale(HeaderWord::null(4)));
        let w = HeaderWord::occupied(CapTag::Endpoint, ALL_RIGHTS, 4);
        let h = SlotHeader::new(w);
        assert!(
            matches!(h.enter(3), Entry::Stale(_)),
            "another generation is stale"
        );
        assert_eq!(h.enter(4), Entry::Entered(w));
        h.exit();
        assert_eq!((h.enter_first(3), h.enter_first(4)), (None, Some(w)));
        assert!(
            w.live_entered(4) && !w.live_entered(3),
            "the word entered on is live for the handle's generation alone"
        );
        assert!(
            !HeaderWord::null(4).live_entered(4),
            "an empty slot's word is live for none"
        );
        h.exit();
        assert_eq!(h.load(), w);
        h.hold();
        assert_eq!(h.enter_first(4), None);
        assert_eq!(
            h.enter(4),
            Entry::Locked,
            "a held slot sends the lookup to the lock"
        );
        let malformed = 4 | (syscall::CAP_GEN_MASK + 1);
        assert!(
            !h.load().admits(malformed) && matches!(h.enter(malformed), Entry::Stale(_)),
            "a generation above the field names no capability of a held slot"
        );
        h.unhold();
        h.close();
        assert!(
            matches!(h.enter(4), Entry::Stale(_)),
            "a closing slot holds no capability"
        );
    }

    // Defect guarded: a fallback that enters a slot being freed, leaves the
    // held bit behind, or changes a slot that was freed and filled again.
    #[test]
    fn a_held_entry_adds_its_reader_or_leaves_the_slot_as_it_found_it()
    {
        let w = HeaderWord::occupied(CapTag::Endpoint, ALL_RIGHTS, 4);
        let h = SlotHeader::new(w);
        h.list();
        let listed = h.load();
        assert_eq!(h.enter_held(4), Some(listed));
        assert_eq!((h.load().readers(), h.load().held()), (1, false));
        h.exit();
        assert_eq!(h.load(), listed);
        assert_eq!(h.enter_held(3), None);
        assert_eq!(h.load(), listed, "a stale handle leaves the word");
        h.close();
        let closed = h.load();
        assert_eq!(h.enter_held(4), None);
        assert_eq!(h.load(), closed, "a closing slot keeps its close alone");
        h.publish(HeaderWord::null(5));
        assert_eq!(h.enter_held(4), None);
        assert_eq!(h.load(), HeaderWord::null(5));
    }

    // Defect guarded: a lookup that finds the reader count full and never
    // enters while new lookups take every place that opens.
    #[test]
    fn a_held_entry_waits_for_one_reader_and_bars_the_new_ones()
    {
        use std::sync::Arc;

        let h = Arc::new(SlotHeader::new(HeaderWord::occupied(
            CapTag::Notification,
            ALL_RIGHTS,
            1,
        )));
        for _ in 0..READERS_MAX
        {
            assert!(matches!(h.enter(1), Entry::Entered(_)));
        }
        let waiter = {
            let h = Arc::clone(&h);
            std::thread::spawn(move || h.enter_held(1).is_some())
        };
        while !h.load().held()
        {
            std::thread::yield_now();
        }
        assert_eq!(h.enter(1), Entry::Locked);
        h.exit();
        assert!(waiter.join().unwrap());
        assert_eq!(
            (h.load().readers(), h.load().held()),
            (READERS_MAX, false),
            "the place that opened is the waiter's"
        );
    }
}

/// Bounded proofs of the header word (docs/testing.md § Bounded
/// verification): every operation changes only its own bits, so no entry,
/// exit, close or listing moves the tag, the rights or the generation a lookup
/// checks.
#[cfg(kani)]
mod proofs
{
    use super::*;

    /// Any word a writer stores, with any listing, close, hold and reader count.
    fn any_word() -> HeaderWord
    {
        let tag: u8 = kani::any();
        kani::assume(tag <= CapTag::PmuControl as u8);
        let generation: u32 = kani::any();
        kani::assume(generation <= syscall::CAP_GEN_MASK);
        let rights: u16 = kani::any();
        let state: u64 = kani::any();
        kani::assume(state & !(LISTED | CLOSING | READERS_MASK | HELD | USED | BARRED | SENT) == 0);
        HeaderWord(
            u64::from(tag)
                | (u64::from(rights) << RIGHTS_SHIFT)
                | (u64::from(generation) << GEN_SHIFT)
                | state,
        )
    }

    #[kani::proof]
    fn occupied_round_trips_every_field()
    {
        let tag: u8 = kani::any();
        kani::assume((1..=CapTag::PmuControl as u8).contains(&tag));
        let w = HeaderWord(u64::from(tag));
        let rights = Rights(kani::any());
        let generation: u32 = kani::any();
        let o = HeaderWord::occupied(w.tag(), rights, generation);
        assert_eq!(o.tag_byte(), tag);
        assert_eq!(o.rights(), rights);
        assert_eq!(o.generation(), generation & syscall::CAP_GEN_MASK);
        assert!(o.enterable() && !o.listed());
        assert_eq!(o.identity(), o);
    }

    #[kani::proof]
    fn a_word_admits_the_lookups_it_resolves_and_has_room_for()
    {
        let w = any_word();
        let generation: u32 = kani::any();
        assert_eq!(
            w.admits(generation),
            w.resolves(generation) && w.enterable()
        );
    }

    #[kani::proof]
    fn a_word_entered_on_is_live_by_its_whole_upper_half()
    {
        let w = any_word();
        kani::assume(!w.held());
        let generation: u32 = kani::any();
        assert_eq!(w.live_entered(generation), w.live(generation));
    }

    #[kani::proof]
    fn entry_and_exit_change_only_the_reader_count()
    {
        let w = any_word();
        kani::assume(w.enterable());
        let h = SlotHeader::new(w);
        assert_eq!(h.try_enter(w), Ok(w));
        let inside = h.load();
        assert_eq!(inside.identity(), w.identity());
        assert_eq!(inside.readers(), w.readers() + 1);
        assert_eq!(inside.listed(), w.listed());
        assert!(!inside.closing());
        h.exit();
        assert_eq!(h.load(), w);
    }

    #[kani::proof]
    fn close_and_listing_change_only_their_bits()
    {
        let w = any_word();
        let h = SlotHeader::new(w);
        h.list();
        let listed = h.load();
        assert!(listed.listed());
        assert_eq!(
            (listed.identity(), listed.readers(), listed.closing()),
            (w.identity(), w.readers(), w.closing())
        );
        h.unlist();
        let closed_before = h.close();
        assert_eq!(closed_before.identity(), w.identity());
        let closed = h.load();
        assert!(closed.closing() && !closed.enterable());
        assert_eq!(
            (closed.identity(), closed.readers()),
            (w.identity(), w.readers())
        );
    }

    #[kani::proof]
    fn a_mark_and_a_bar_change_only_their_bits()
    {
        let w = any_word();
        let h = SlotHeader::new(w);
        assert_eq!(h.bar(), w);
        let barred = h.load();
        assert!(barred.barred() && barred.owes_end());
        assert_eq!(
            (barred.identity(), barred.readers(), barred.used()),
            (w.identity(), w.readers(), w.used())
        );
        h.unbar();
        h.mark_used();
        let marked = h.load();
        assert!(marked.used() && !marked.barred());
        assert_eq!(
            (marked.identity(), marked.readers(), marked.closing()),
            (w.identity(), w.readers(), w.closing())
        );
        h.end_use();
        let ended = h.load();
        assert!(!ended.owes_end());
        assert_eq!(
            (ended.identity(), ended.readers(), ended.listed()),
            (w.identity(), w.readers(), w.listed())
        );
    }

    #[kani::proof]
    #[kani::unwind(2)]
    fn a_held_entry_adds_one_reader_or_changes_only_its_bit()
    {
        let w = any_word();
        // The `CSpace` lock keeps a second holder out, and a full count waits
        // for another CPU.
        kani::assume(!w.held() && w.readers() < READERS_MAX);
        let generation: u32 = kani::any();
        let h = SlotHeader::new(w);
        let entered = h.enter_held(generation);
        assert_eq!(entered.is_some(), w.resolves(generation));
        if entered.is_some()
        {
            assert_eq!(entered, Some(w));
            assert_eq!(h.load().readers(), w.readers() + 1);
            h.exit();
        }
        assert_eq!(h.load(), w);
    }

    #[kani::proof]
    fn a_stale_entry_never_changes_the_word()
    {
        let seen = any_word();
        kani::assume(seen.enterable());
        let now = any_word();
        kani::assume(now != seen);
        let h = SlotHeader::new(now);
        assert_eq!(h.try_enter(seen), Err(now));
        assert_eq!(h.load(), now);
    }
}
