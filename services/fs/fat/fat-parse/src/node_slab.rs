// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/fat/fat-parse/src/node_slab.rs

//! Recycling, generation-checked identifier table for `fatfs` nodes.
//!
//! A [`NodeSlab`] maps a node key (the on-disk slot of a directory entry, as a
//! number) to a value and hands out a 40-bit identifier for it: a 24-bit index
//! into the slab and a 16-bit generation. Every lookup of one key returns the
//! same identifier while its entry lives. An entry is freed when its on-disk
//! entry is removed ([`NodeSlab::remove_key`]); freeing bumps the index's
//! generation, so an identifier issued before the free never resolves again:
//! a client that keeps using a cap after its file was removed gets "no such
//! node", never the node that later reuses the index. An index whose
//! generation would wrap is retired instead of reused.
//!
//! **Holders.** An entry lives while someone who reached it may still use its
//! identifier, and until its key is removed. Who asks for an entry is a tag:
//! zero is the owner's own service, whose hold ends only with the key, and
//! each other one a client whose holds end together ([`NodeSlab::end_holder`]).
//! An acquire holds the entry for its tag, once however often it is asked for.
//! The hold of a client is an entry of a second index, ordered by the client's
//! tag, and the clients' holds together have a bound they divide by
//! [`share::admits`]: so what one client reached can neither stay after it
//! nor keep another out. The holds of an ended client are dropped a bounded
//! batch at a time ([`NodeSlab::drain`]), and an entry nobody holds is freed
//! with its last one.
//!
//! **Pages.** The slots, the free list, the key index and the holds lie in pages of the
//! [`PageSource`] the slab owns ([`fs_session::paged`]), never on the heap, and a
//! value is kept as words ([`Record`]). The slab grows with the entries its
//! owner's clients look up, so the owner chooses whose memory pays for it by
//! the source it gives: the fat driver's charges its pages to a node outside
//! the system reserve (services/fs/fat/docs/storage-layout.md § Components).
//! Every growth is fallible: a page the source refuses refuses the insert that
//! needed it, and changes no entry. The slab never gives a page back.
//!
//! The table finds a key through an ordered index ([`KeyIndex`]), whose lookup
//! costs the same whatever the keys are. Two parties choose the fat driver's
//! keys: whoever wrote the disk lays out every existing directory entry,
//! through the FAT chains of its directories, and a client holding
//! `MUTATE_DIR` chooses which slots stay live. Neither can make a lookup dear
//! by the keys it chooses.

use fs_session::paged::{PageSource, PagedU32, PagedWords};
use fs_session::share;

use crate::key_index::{self, KeyIndex};

/// Bits of a node identifier holding the slab index plus one (0 is the
/// root's identifier, which the slab never issues).
pub const INDEX_BITS: u32 = 24;

/// Bits of a node identifier holding the index's generation. With
/// [`INDEX_BITS`] they fill the 40-bit `NodeId` of the namespace protocol's
/// badge.
pub const GENERATION_BITS: u32 = 16;

/// Most live entries a slab holds: every index the identifier's index field
/// can name, about 16.7 million nodes.
pub const MAX_ENTRIES: usize = (1 << INDEX_BITS) - 1;

pub(crate) const INDEX_MASK: u64 = (1 << INDEX_BITS) - 1;

/// A value a [`NodeSlab`] keeps, as a fixed number of words.
pub trait Record: Copy
{
    /// Words the record takes.
    const WORDS: usize;
    /// Write the record into `to`, [`Self::WORDS`] words long.
    fn write(&self, to: &mut [u64]);
    /// The record `from`, [`Self::WORDS`] words long, holds, as [`Self::write`]
    /// wrote it.
    fn read(from: &[u64]) -> Self;
}

/// Store `value` in word `i` of `words`, when it has one.
fn set_word(words: &mut [u64], i: usize, value: u64)
{
    if let Some(w) = words.get_mut(i)
    {
        *w = value;
    }
}

/// A slot's first word: its generation in the low 16 bits and this bit while
/// it holds an entry.
const LIVE: u64 = 1 << GENERATION_BITS;

/// The generation bits of a slot's first word.
const GENERATION_MASK: u64 = LIVE - 1;

/// Set in a slot's first word while tag 0 holds its entry.
const SERVICE: u64 = LIVE << 1;

/// One client's hold in a slot's first word, whose bits from here up count
/// them.
const HOLDER: u64 = 1 << 32;

/// Most tags a slab takes: a hold's key is the tag above the slot's index.
pub const MAX_TAGS: u32 = 1 << (key_index::KEY_BITS - INDEX_BITS);

/// Set in a tag's count while the holds it counts are to be dropped.
const DRAINING: u32 = 1 << 31;

// A tag's count never reaches the mark.
const _: () = assert!(key_index::MAX_LEN < DRAINING as usize);

/// The key of the hold of the tag `tag` on slot `idx`.
fn hold_key(tag: u32, idx: u32) -> u64
{
    (u64::from(tag) << INDEX_BITS) | u64::from(idx)
}

/// The most a slab holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Bounds
{
    /// Live entries; at most [`MAX_ENTRIES`] whatever this says.
    pub entries: usize,
    /// Holds of every client together.
    pub holds: u64,
}

impl Bounds
{
    /// The bounds on a machine of `ram_pages` pages of RAM
    /// ([`share::limit_ram`]): two entries a page, and a hold a page. Each
    /// entry a client reached has its hold, so the service can have the other
    /// half of the entries whatever the clients do.
    #[must_use]
    pub fn for_ram(ram_pages: u64) -> Self
    {
        let holds = share::limit_ram(ram_pages);
        Self {
            entries: usize::try_from(holds.saturating_mul(2))
                .unwrap_or(MAX_ENTRIES)
                .min(MAX_ENTRIES),
            holds,
        }
    }
}

// Every index a slot can have is a value the key index can hold.
const _: () = assert!(MAX_ENTRIES - 1 == key_index::MAX_VALUE as usize);

/// A recycling, generation-checked table of `T` keyed by numbers of
/// [`key_index::KEY_BITS`] bits, kept in pages of `P`; see the module docs.
pub struct NodeSlab<T, P>
{
    /// Slot `i`: its first word (generation, [`LIVE`], [`SERVICE`], the count
    /// of clients that hold it), then the value's words.
    slots: PagedWords,
    /// Slots made: an index below it has a slot.
    slot_count: usize,
    /// Indices of freed slots whose generation has not wrapped, a stack of
    /// `free_len`. Its capacity is kept at least `slot_count`, so a free never
    /// takes a page.
    free: PagedU32,
    free_len: usize,
    /// The slot index of each live key.
    index: KeyIndex,
    /// The clients' holds, by [`hold_key`]; the values say nothing.
    holds: KeyIndex,
    /// The holds of each tag and its [`DRAINING`] mark, for the tags below
    /// its capacity; any other has none.
    held: PagedU32,
    /// Tags marked [`DRAINING`].
    draining: u32,
    bounds: Bounds,
    /// The pages the tables lie in.
    source: P,
    _value: core::marker::PhantomData<T>,
}

impl<T: Record, P: PageSource> NodeSlab<T, P>
{
    /// The word of a slot its value starts at: past the slot's first word.
    const VALUE_AT: usize = 1;

    /// An empty slab of at most `bounds`, whose tables lie in pages of
    /// `source`. Takes no page.
    #[must_use]
    pub const fn new(source: P, bounds: Bounds) -> Self
    {
        Self {
            slots: PagedWords::new(Self::VALUE_AT.saturating_add(T::WORDS)),
            slot_count: 0,
            free: PagedU32::new(),
            free_len: 0,
            index: KeyIndex::new(),
            holds: KeyIndex::new(),
            held: PagedU32::new(),
            draining: 0,
            bounds,
            source,
            _value: core::marker::PhantomData,
        }
    }

    /// The identifier of the entry for `key`, inserting `make()` when the key
    /// has none, held for the tag `tag` from now on.
    ///
    /// Returns `None` when `key` has more than [`key_index::KEY_BITS`] bits;
    /// when the tag is a client's that holds all it may, is draining, or is
    /// [`MAX_TAGS`] or above; when a new entry is needed and the slab is at its
    /// bound or has issued every index; and when the source refuses a page the
    /// table needs. No entry changes then.
    pub fn acquire(&mut self, tag: u32, key: u64, make: impl FnOnce() -> T) -> Option<u64>
    {
        if let Some(idx) = self.index.get(&self.source, key)
        {
            self.hold(tag, idx)?;
            return self.live_identifier(idx);
        }
        self.reserve(tag)?;
        // `reserve` made room for a new slot and for its free-list entry, when
        // no freed one is left.
        let (idx, slot_count, free_len) = if let Some(top) = self.free_len.checked_sub(1)
        {
            (self.free.get(&self.source, top)?, self.slot_count, top)
        }
        else
        {
            let (idx, new_len) = new_index(self.slot_count, MAX_ENTRIES)?;
            (idx, new_len, 0)
        };
        let generation = self.slot_word(idx)? & GENERATION_MASK;
        if !self.index.insert(&mut self.source, key, idx)
        {
            return None;
        }
        self.slot_count = slot_count;
        self.free_len = free_len;
        let slot = self.slots.record_mut(&mut self.source, idx as usize)?;
        set_word(slot, 0, generation | LIVE);
        make().write(slot.get_mut(Self::VALUE_AT..)?);
        self.hold(tag, idx)?;
        Some(identifier(idx, generation))
    }

    /// Hold the entry of slot `idx` for the tag `tag`, which may hold it
    /// already. `None` as [`Self::acquire`], nothing then held.
    fn hold(&mut self, tag: u32, idx: u32) -> Option<()>
    {
        let word = self.slot_word(idx)?;
        if tag == 0
        {
            return self.set_slot_word(idx, word | SERVICE);
        }
        let key = hold_key(tag, idx);
        if !self.is_draining(tag) && self.holds.get(&self.source, key).is_some()
        {
            return Some(());
        }
        self.reserve_hold(tag)?;
        let count = self.held.get(&self.source, tag as usize)?;
        if !self.holds.insert(&mut self.source, key, 0)
        {
            return None;
        }
        let count = count.saturating_add(1);
        self.held.set(&mut self.source, tag as usize, count);
        self.set_slot_word(idx, word.saturating_add(HOLDER))
    }

    /// Make room for one more hold of the client `tag`. `None` as
    /// [`Self::acquire`].
    fn reserve_hold(&mut self, tag: u32) -> Option<()>
    {
        let used = u64::try_from(self.holds.len()).ok()?;
        let held = u64::from(self.held_by(tag));
        let admitted = tag < MAX_TAGS
            && !self.is_draining(tag)
            && share::admits(self.bounds.holds, used, held, 1);
        (admitted
            && self.holds.reserve(&mut self.source)
            && self
                .held
                .grow(&mut self.source, (tag as usize).saturating_add(1)))
        .then_some(())
    }

    /// Take the hold of `key` ([`hold_key`]) away; whether that left the entry
    /// with no holder.
    fn drop_hold(&mut self, key: u64) -> Option<bool>
    {
        self.holds.remove(&mut self.source, key)?;
        let (tag, idx) = (key >> INDEX_BITS, key & INDEX_MASK);
        let (tag, idx) = (usize::try_from(tag).ok()?, u32::try_from(idx).ok()?);
        let count = self.held.get(&self.source, tag)?;
        // The mark is not a hold's: a count with none left is not taken from.
        if count & !DRAINING != 0
        {
            self.held
                .set(&mut self.source, tag, count.saturating_sub(1));
        }
        let word = self.slot_word(idx)?.checked_sub(HOLDER)?;
        self.set_slot_word(idx, word)?;
        Some(word < HOLDER && word & SERVICE == 0)
    }

    /// End every hold of the client `tag`, whose requests are over: [`Self::drain`]
    /// drops them, and until it has the tag holds no entry more
    /// ([`Self::is_draining`]). Takes no page.
    pub fn end_holder(&mut self, tag: u32)
    {
        let count = self.held_by(tag);
        if count != 0
            && !self.is_draining(tag)
            && self
                .held
                .set(&mut self.source, tag as usize, count | DRAINING)
        {
            self.draining = self.draining.saturating_add(1);
        }
    }

    /// Whether an ended client's holds under `tag` are still to be dropped.
    #[must_use]
    pub fn is_draining(&self, tag: u32) -> bool
    {
        self.held
            .get(&self.source, tag as usize)
            .is_some_and(|count| count & DRAINING != 0)
    }

    /// Entries the client `tag` holds.
    #[must_use]
    pub fn held_by(&self, tag: u32) -> u32
    {
        let count = self.held.get(&self.source, tag as usize).unwrap_or(0);
        count & !DRAINING
    }

    /// Whether [`Self::drain`] has anything to do.
    #[must_use]
    pub const fn has_drain(&self) -> bool
    {
        self.draining != 0
    }

    /// Drop at most `most` holds of ended clients, and free each entry left
    /// with no holder, whose key `key_of` reads from its value. Whether any is
    /// left to drop. Takes no page.
    pub fn drain(&mut self, most: usize, key_of: impl Fn(&T) -> u64) -> bool
    {
        if self.draining == 0
        {
            return false;
        }
        let mut left = most;
        let tags = u32::try_from(self.held.capacity()).unwrap_or(MAX_TAGS);
        for tag in 1..tags
        {
            if !self.is_draining(tag)
            {
                continue;
            }
            while let Some((key, _)) = self
                .holds
                .first_from(&self.source, hold_key(tag, 0))
                .filter(|(key, _)| key >> INDEX_BITS == u64::from(tag))
            {
                let Some(now) = left.checked_sub(1)
                else
                {
                    return true;
                };
                left = now;
                if self.drop_hold(key) == Some(true)
                    && let Some(value) = u32::try_from(key & INDEX_MASK)
                        .ok()
                        .and_then(|idx| self.value_at(idx as usize))
                {
                    self.remove_key(key_of(&value));
                }
            }
            self.held.set(&mut self.source, tag as usize, 0);
            self.draining = self.draining.saturating_sub(1);
            if self.draining == 0
            {
                break;
            }
        }
        self.draining != 0
    }

    /// Make room for one new entry held for the tag `tag`: the next
    /// [`Self::acquire`] for it then takes no page and does not fail, so a
    /// caller can reserve before a step it cannot undo and insert after it.
    ///
    /// Returns `None` as [`Self::acquire`] does; no entry changes then.
    pub fn reserve(&mut self, tag: u32) -> Option<()>
    {
        if self.len() >= self.bounds.entries
        {
            return None;
        }
        if tag != 0
        {
            self.reserve_hold(tag)?;
        }
        if !self.index.reserve(&mut self.source)
        {
            return None;
        }
        if self.free_len == 0
        {
            let (_, new_len) = new_index(self.slot_count, MAX_ENTRIES)?;
            if !self.slots.grow(&mut self.source, new_len)
                || !self.free.grow(&mut self.source, new_len)
            {
                return None;
            }
        }
        Some(())
    }

    /// The identifier of `key`'s live entry, without inserting one.
    #[must_use]
    pub fn id_of(&self, key: u64) -> Option<u64>
    {
        self.live_identifier(self.index.get(&self.source, key)?)
    }

    /// The value `id` names, while the entry it was issued for is live.
    #[must_use]
    pub fn get(&self, id: u64) -> Option<T>
    {
        self.value_at(self.live_index(id)?)
    }

    /// The value of slot `idx`.
    fn value_at(&self, idx: usize) -> Option<T>
    {
        let slot = self.slots.record(&self.source, idx)?;
        Some(T::read(slot.get(Self::VALUE_AT..)?))
    }

    /// Replace the value `id` names with `value`; `false`, with no change, when
    /// [`Self::get`] would return `None`.
    pub fn set(&mut self, id: u64, value: T) -> bool
    {
        let Some(idx) = self.live_index(id)
        else
        {
            return false;
        };
        let Some(v) = self
            .slots
            .record_mut(&mut self.source, idx)
            .and_then(|s| s.get_mut(Self::VALUE_AT..))
        else
        {
            return false;
        };
        value.write(v);
        true
    }

    /// Free the entry for `key`, returning its value: every identifier
    /// issued for it stops resolving, and nobody holds it any more. Asks each
    /// tag that holds anything for its hold, until every one is found.
    pub fn remove_key(&mut self, key: u64) -> Option<T>
    {
        let idx = self.index.get(&self.source, key)?;
        let generation = self.slot_word(idx)? & GENERATION_MASK;
        let value = self.value_at(idx as usize)?;
        let tags = u32::try_from(self.held.capacity()).unwrap_or(MAX_TAGS);
        for tag in 1..tags
        {
            if self.slot_word(idx)? < HOLDER
            {
                break;
            }
            if self.held_by(tag) != 0
            {
                let _ = self.drop_hold(hold_key(tag, idx));
            }
        }
        self.index.remove(&mut self.source, key)?;
        // Retire an index whose generation would wrap: reissuing generation 0
        // would let an identifier from the first lifetime resolve again.
        let next = generation.checked_add(1).filter(|&g| g <= GENERATION_MASK);
        if let Some(slot) = self.slots.record_mut(&mut self.source, idx as usize)
        {
            set_word(slot, 0, next.unwrap_or(GENERATION_MASK));
        }
        if next.is_some()
        {
            // Takes no page: the free list holds at least `slot_count` entries.
            if self.free.set(&mut self.source, self.free_len, idx)
            {
                self.free_len = self.free_len.saturating_add(1);
            }
        }
        Some(value)
    }

    /// Live entries.
    #[must_use]
    pub fn len(&self) -> usize
    {
        self.index.len()
    }

    /// Whether the slab holds no live entry.
    #[must_use]
    pub fn is_empty(&self) -> bool
    {
        self.index.is_empty()
    }

    /// Pages the slab's tables hold, the directory pages included.
    #[must_use]
    pub fn pages_held(&self) -> usize
    {
        self.slots
            .pages_held()
            .saturating_add(self.free.pages_held())
            .saturating_add(self.index.pages_held())
            .saturating_add(self.holds.pages_held())
            .saturating_add(self.held.pages_held())
    }

    /// The slab's page source.
    #[must_use]
    pub fn source(&self) -> &P
    {
        &self.source
    }

    /// Mutable access to the slab's page source.
    pub fn source_mut(&mut self) -> &mut P
    {
        &mut self.source
    }

    /// The first word of slot `idx`.
    fn slot_word(&self, idx: u32) -> Option<u64>
    {
        self.slots
            .record(&self.source, idx as usize)?
            .first()
            .copied()
    }

    /// Set the first word of slot `idx`.
    fn set_slot_word(&mut self, idx: u32, word: u64) -> Option<()>
    {
        let slot = self.slots.record_mut(&mut self.source, idx as usize)?;
        *slot.first_mut()? = word;
        Some(())
    }

    /// The identifier of slot `idx` at its current generation.
    fn live_identifier(&self, idx: u32) -> Option<u64>
    {
        Some(identifier(idx, self.slot_word(idx)? & GENERATION_MASK))
    }

    /// The slot index `id` names, when its generation is the slot's current
    /// one and the slot is live.
    fn live_index(&self, id: u64) -> Option<usize>
    {
        let idx = u32::try_from((id & INDEX_MASK).checked_sub(1)?).ok()?;
        let first = self.slot_word(idx)?;
        let generation = id >> INDEX_BITS;
        (usize::try_from(idx).ok()? < self.slot_count
            && first & GENERATION_MASK == generation
            && first & LIVE != 0)
            .then_some(idx as usize)
    }
}

/// The index of the slot a slab of `len` slots makes next, and its count
/// after that; `None` when it would take it past `max` slots.
fn new_index(len: usize, max: usize) -> Option<(u32, usize)>
{
    let new_len = len.checked_add(1).filter(|&n| n <= max)?;
    Some((u32::try_from(len).ok()?, new_len))
}

/// The identifier of slab index `idx` at `generation`: never 0, the root's.
fn identifier(idx: u32, generation: u64) -> u64
{
    (generation << INDEX_BITS) | (u64::from(idx) + 1)
}

#[cfg(test)]
mod tests
{
    use super::*;
    use fs_session::paged::test_source::BoxSource;

    impl Record for u64
    {
        const WORDS: usize = 1;
        fn write(&self, to: &mut [u64])
        {
            to[0] = *self;
        }
        fn read(from: &[u64]) -> Self
        {
            from[0]
        }
    }

    const UNBOUNDED: Bounds = Bounds {
        entries: MAX_ENTRIES,
        holds: u64::MAX,
    };

    /// An empty slab over boxed pages.
    fn slab() -> NodeSlab<u64, BoxSource>
    {
        NodeSlab::new(BoxSource::new(), UNBOUNDED)
    }

    #[test]
    fn a_removed_then_reused_index_never_resolves_the_old_identifier()
    {
        let mut slab = slab();
        let a = slab.acquire(0, 1, || 0xA).expect("room");
        assert_eq!(slab.remove_key(1), Some(0xA));
        // B takes A's index; A's identifier names B's slot at an older
        // generation and must not return B's content.
        let b = slab.acquire(0, 2, || 0xB).expect("room");
        assert_eq!(a & INDEX_MASK, b & INDEX_MASK);
        assert_ne!(a, b);
        assert_eq!(slab.get(a), None);
        assert_eq!(slab.get(b), Some(0xB));
    }

    #[test]
    fn every_lookup_of_a_key_returns_its_one_live_identifier()
    {
        let mut slab = slab();
        let first = slab.acquire(0, 7, || 1).expect("room");
        let second = slab.acquire(0, 7, || 2).expect("room");
        assert_eq!(first, second);
        assert_eq!(slab.get(first), Some(1));
        assert_eq!(slab.len(), 1);
        // Keys inserted out of order still dedupe.
        let other = slab.acquire(0, 3, || 3).expect("room");
        assert_eq!(slab.acquire(0, 3, || 4), Some(other));
        assert_eq!(slab.acquire(0, 7, || 5), Some(first));
    }

    #[test]
    fn a_removed_key_is_looked_up_afresh_under_a_new_identifier()
    {
        let mut slab = slab();
        let id = slab.acquire(0, 3, || 9).expect("room");
        assert_eq!(slab.remove_key(3), Some(9));
        assert!(slab.is_empty());
        assert_eq!(slab.remove_key(3), None);
        let again = slab.acquire(0, 3, || 10).expect("room");
        assert_ne!(again, id);
        assert_eq!(slab.get(again), Some(10));
        assert_eq!(slab.get(id), None);
    }

    #[test]
    fn an_index_is_retired_when_its_generation_would_wrap()
    {
        let mut slab = slab();
        let first = slab.acquire(0, 0, || 0).expect("room");
        let slot = slab.slots.record_mut(&mut slab.source, 0).expect("made");
        slot[0] = (slot[0] & LIVE) | GENERATION_MASK;
        assert_eq!(slab.remove_key(0), Some(0));
        // Index 0 is not reissued: the next entry takes a new index, so the
        // generation-0 identifier `first` can never name a live entry again.
        let next = slab.acquire(0, 1, || 1).expect("room");
        assert_ne!(next & INDEX_MASK, first & INDEX_MASK);
        assert_eq!(slab.get(first), None);
    }

    #[test]
    fn interleaved_inserts_and_removals_keep_every_live_key_reachable()
    {
        // Enough keys to split the key index's nodes, removed in a scattered
        // order.
        let mut slab = slab();
        let mut live = std::collections::BTreeMap::new();
        for i in 0..2000u64
        {
            let key = i.wrapping_mul(2_654_435_761) % 997 * 128 + i % 16;
            let id = slab.acquire(0, key, || i).expect("room");
            live.entry(key).or_insert((id, i));
            if i % 3 == 0
            {
                let gone = i.wrapping_mul(40_503) % 997 * 128 + i % 7;
                if let Some((gid, _)) = live.remove(&gone)
                {
                    assert!(slab.remove_key(gone).is_some());
                    assert_eq!(slab.get(gid), None);
                }
            }
        }
        assert_eq!(slab.len(), live.len());
        for (key, (id, v)) in &live
        {
            assert_eq!(slab.get(*id), Some(*v), "key {key}");
            assert_eq!(slab.acquire(0, *key, || u64::MAX), Some(*id));
        }
    }

    #[test]
    fn id_of_names_a_live_key_without_inserting_one()
    {
        let mut slab = slab();
        assert_eq!(slab.id_of(4), None);
        let id = slab.acquire(0, 4, || 1).expect("room");
        assert_eq!(slab.id_of(4), Some(id));
        assert_eq!(slab.id_of(5), None);
        assert_eq!(slab.len(), 1);
        slab.remove_key(4);
        assert_eq!(slab.id_of(4), None);
    }

    #[test]
    fn an_acquire_after_a_reserve_never_grows_the_table()
    {
        // Every insert runs through the growth points of the key index and of
        // the slots; one in four takes a freed index instead of a new one.
        // Enough stay live to split the key index's nodes.
        let mut slab = slab();
        for key in 0..2000u64
        {
            if key % 4 == 3
            {
                assert_eq!(slab.remove_key(key - 1), Some(key - 1));
            }
            slab.reserve(0).expect("room");
            let taken = slab.source.taken;
            let id = slab.acquire(0, key, || key).expect("room");
            assert_eq!(slab.source.taken, taken, "key {key}");
            assert_eq!(slab.get(id), Some(key));
        }
    }

    #[test]
    fn the_first_index_is_never_issued_as_the_root_identifier()
    {
        let mut slab = slab();
        let id = slab.acquire(0, 0, || 0).expect("room");
        assert_ne!(id, 0);
        assert_eq!(slab.get(0), None);
    }

    #[test]
    fn a_refused_page_refuses_the_insert_and_changes_no_entry()
    {
        // Room for the first data page of each of the three tables, with its
        // directory and top pages: 255 entries, a page of two-word slots.
        let mut slab = NodeSlab::<u64, _>::new(BoxSource::with_limit(9), UNBOUNDED);
        let mut ids = Vec::new();
        let mut key = 0u64;
        while let Some(id) = slab.acquire(0, key, || key * 10)
        {
            ids.push((key, id));
            key += 1;
            assert!(key < 1_000_000, "the source never refused");
        }
        let held = slab.source().held();
        assert_eq!(slab.len(), 255);
        assert_eq!(slab.reserve(0), None);
        assert_eq!(slab.source().held(), held, "a refused growth keeps no page");
        assert_eq!(slab.id_of(key), None);
        for &(k, id) in &ids
        {
            assert_eq!(slab.get(id), Some(k * 10));
            assert_eq!(
                slab.acquire(0, k, || 0),
                Some(id),
                "a live key needs no page"
            );
        }
        // A freed index takes no page.
        assert_eq!(slab.remove_key(0), Some(0));
        let reused = slab.acquire(0, key, || 7).expect("a freed index");
        assert_eq!(slab.get(reused), Some(7));
        // More pages, more entries.
        slab.source_mut().limit = usize::MAX;
        assert!(slab.acquire(0, key + 1, || 8).is_some());
    }

    #[test]
    fn the_tables_hold_every_page_the_source_gave_and_no_more()
    {
        let mut slab = slab();
        for i in 0..5000u64
        {
            slab.acquire(0, i, || i).expect("room");
            assert_eq!(slab.pages_held(), slab.source().held(), "entry {i}");
        }
        for i in (0..5000u64).step_by(2)
        {
            assert_eq!(slab.remove_key(i), Some(i));
        }
        assert_eq!(slab.pages_held(), slab.source().held());
        // 16 B a slot, 4 B a free entry, 16 B of an index whose nodes ascending
        // keys leave half full; under 45 B an entry in all, with the
        // directory pages and the pages taken ahead.
        assert!(
            slab.source().held() * 4096 < 5000 * 45,
            "{}",
            slab.source().held()
        );
    }

    #[test]
    fn a_key_too_large_for_the_index_is_refused()
    {
        let mut slab = slab();
        let top = 1 << key_index::KEY_BITS;
        assert_eq!(slab.acquire(0, top, || 1), None);
        assert_eq!(slab.id_of(top), None);
        assert!(slab.is_empty());
        let id = slab.acquire(0, top - 1, || 2).expect("room");
        assert_eq!(slab.get(id), Some(2));
        assert_eq!(id & INDEX_MASK, 1, "the refused key took no slot");
    }

    #[test]
    fn set_replaces_a_live_value_only()
    {
        let mut slab = slab();
        let id = slab.acquire(0, 1, || 1).expect("room");
        assert!(slab.set(id, 2));
        assert_eq!(slab.get(id), Some(2));
        slab.remove_key(1);
        assert!(!slab.set(id, 3));
        assert_eq!(slab.get(id), None);
    }

    /// What holds each key of `slab`, as the model has it: the service, or
    /// the clients by their tags.
    type Holders = std::collections::BTreeMap<u64, std::collections::BTreeSet<u32>>;

    /// Check the slab, whose values are their keys, against `model`.
    fn check_holders(slab: &NodeSlab<u64, BoxSource>, model: &Holders, tags: u32)
    {
        assert_eq!(slab.len(), model.len());
        let clients = |h: &std::collections::BTreeSet<u32>| h.iter().filter(|&&t| t != 0).count();
        assert_eq!(slab.holds.len(), model.values().map(clients).sum::<usize>());
        for (&key, holders) in model
        {
            let id = slab.id_of(key).expect("a held entry is live");
            assert_eq!(slab.get(id), Some(key));
            let idx = u32::try_from((id & INDEX_MASK) - 1).unwrap();
            let word = slab.slot_word(idx).unwrap();
            assert_eq!(word / HOLDER, clients(holders) as u64, "key {key}");
            assert_eq!(word & SERVICE != 0, holders.contains(&0), "key {key}");
        }
        for tag in 1..tags
        {
            let held = model.values().filter(|h| h.contains(&tag)).count();
            assert_eq!(slab.held_by(tag) as usize, held, "tag {tag}");
        }
        assert_eq!(slab.pages_held(), slab.source().held());
    }

    // Defect caught: an entry freed while a client or the service holds it,
    // one that outlives its last holder, or a count that drifts from the holds.
    #[test]
    fn an_entry_lives_while_anyone_holds_it_and_its_key_lasts()
    {
        const TAGS: u32 = 12;
        let mut slab = slab();
        let mut model = Holders::new();
        let mut ended = std::collections::BTreeSet::new();
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut below = |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % n
        };
        for step in 0..30_000
        {
            let tag = u32::try_from(below(u64::from(TAGS))).unwrap();
            let key = below(700);
            match below(40)
            {
                0..=29 =>
                {
                    let id = slab.acquire(tag, key, || key);
                    assert_eq!(id.is_none(), ended.contains(&tag), "tag {tag}");
                    if id.is_some()
                    {
                        model.entry(key).or_default().insert(tag);
                    }
                }
                30..=33 =>
                {
                    assert_eq!(slab.remove_key(key).is_some(), model.remove(&key).is_some());
                }
                34 if tag != 0 =>
                {
                    slab.end_holder(tag);
                    if slab.is_draining(tag)
                    {
                        ended.insert(tag);
                    }
                }
                _ =>
                {
                    let most = usize::try_from(below(60)).unwrap();
                    let before = slab.holds.len();
                    let more = slab.drain(most, |&key| key);
                    assert!(before - slab.holds.len() <= most);
                    assert_eq!(more, ended.iter().any(|&t| slab.is_draining(t)));
                    // Every hold dropped is of an ended client.
                    model.retain(|&key, holders| {
                        let idx = slab.index.get(&slab.source, key);
                        holders.retain(|t| {
                            !ended.contains(t)
                                || idx.is_some_and(|idx| {
                                    slab.holds.get(&slab.source, hold_key(*t, idx)).is_some()
                                })
                        });
                        !holders.is_empty()
                    });
                    ended.retain(|&t| slab.is_draining(t));
                }
            }
            if step % 101 == 0
            {
                check_holders(&slab, &model, TAGS);
            }
        }
        check_holders(&slab, &model, TAGS);
        // Nobody left but the service.
        for tag in 1..TAGS
        {
            slab.end_holder(tag);
        }
        while slab.drain(50, |&key| key)
        {}
        model.retain(|_, holders| {
            holders.retain(|&t| t == 0);
            !holders.is_empty()
        });
        check_holders(&slab, &model, TAGS);
    }

    // Defect caught: a client at its bound that keeps another client, or the
    // service, from reaching an entry, or that is refused one it holds.
    #[test]
    fn a_client_at_its_bound_is_refused_and_another_is_not()
    {
        let bounds = Bounds {
            entries: 400,
            holds: 200,
        };
        let mut slab = NodeSlab::<u64, _>::new(BoxSource::new(), bounds);
        let fill = |slab: &mut NodeSlab<u64, BoxSource>, tag: u32, from: u64| {
            (from..from + 1000)
                .take_while(|&key| slab.acquire(tag, key, || key).is_some())
                .count()
        };
        assert_eq!(fill(&mut slab, 1, 0), 50);
        assert_eq!(slab.acquire(1, 50, || 50), None);
        assert_eq!(slab.id_of(50), None, "a refused entry is not made");
        assert_eq!(slab.reserve(1), None);
        assert!(slab.acquire(1, 49, || 49).is_some(), "held already");
        assert!(fill(&mut slab, 2, 1000) >= 20);
        assert!(slab.reserve(3).is_some());
        assert!(slab.acquire(3, 2000, || 2000).is_some());
        // The service holds what the clients do not, and no less.
        let clients = slab.len();
        assert!(clients <= 200);
        assert_eq!(fill(&mut slab, 0, 5000), 400 - clients);
        assert!(
            slab.acquire(0, 3, || 3).is_some(),
            "a live entry takes no room"
        );
        assert_eq!(slab.acquire(3, 2001, || 2001), None, "no entry is left");
        // An ended client's part comes back, but for what the service holds.
        slab.end_holder(1);
        assert_eq!(slab.acquire(1, 49, || 49), None, "an ended client");
        while slab.drain(7, |&key| key)
        {}
        assert_eq!(slab.len(), 400 - 49);
        assert!(slab.id_of(3).is_some());
        assert!(slab.acquire(3, 2001, || 2001).is_some());
        assert!(slab.acquire(1, 0, || 0).is_some(), "the tag serves anew");
    }

    // Defect caught: a hold that needs a page after the reserve, past a step
    // its caller cannot undo.
    #[test]
    fn a_reserved_hold_takes_no_page()
    {
        let mut slab = slab();
        for key in 0..3000u64
        {
            let tag = 1 + u32::try_from(key % 1024).unwrap();
            slab.reserve(tag).expect("room");
            let taken = slab.source.taken;
            slab.acquire(tag, key, || key).expect("reserved");
            assert_eq!(slab.source.taken, taken, "key {key}");
        }
        assert_eq!(slab.acquire(MAX_TAGS, 0, || 0), None);
    }

    // Defect caught: a page refused to the hold that leaves the entry made,
    // with nobody to free it.
    #[test]
    fn a_refused_hold_makes_no_entry()
    {
        let mut slab = NodeSlab::<u64, _>::new(BoxSource::with_limit(9), UNBOUNDED);
        assert!(slab.acquire(0, 1, || 1).is_some());
        assert_eq!(slab.acquire(1, 2, || 2), None);
        assert_eq!(slab.acquire(1, 1, || 1), None);
        assert_eq!(slab.len(), 1);
        assert_eq!(slab.held_by(1), 0);
        slab.source_mut().limit = usize::MAX;
        assert!(slab.acquire(1, 2, || 2).is_some());
        assert_eq!(slab.held_by(1), 1);
    }

    #[test]
    fn the_service_has_half_the_entries_whatever_the_clients_hold()
    {
        for ram in [0, 1 << 17, 1 << 21]
        {
            let bounds = Bounds::for_ram(ram);
            assert_eq!(bounds.entries as u64, 2 * bounds.holds);
        }
        assert_eq!(Bounds::for_ram(u64::MAX).entries, MAX_ENTRIES);
    }
}
