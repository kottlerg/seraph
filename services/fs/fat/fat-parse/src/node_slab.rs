// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/fat/fat-parse/src/node_slab.rs

//! Recycling, generation-checked identifier table for `fatfs` nodes.
//!
//! A [`NodeSlab`] maps a node key (the on-disk slot of a directory entry) to
//! a value and hands out a 40-bit identifier for it: a 24-bit index into the
//! slab and a 16-bit generation. Every lookup of one key returns the same
//! identifier while its entry lives. An entry is freed when its on-disk entry
//! is removed ([`NodeSlab::remove_key`]); freeing bumps the index's
//! generation, so an identifier issued before the free never resolves again:
//! a client that keeps using a cap after its file was removed gets "no such
//! node", never the node that later reuses the index. An index whose
//! generation would wrap is retired instead of reused. The table finds a key
//! through a hash index in O(1) expected time.
//!
//! **Pages.** The slots, the free list and the key index lie in pages of the
//! [`PageSource`] the slab owns ([`fs_session::paged`]), never on the heap, and a
//! key and a value are kept as words ([`Record`]). The slab grows with the
//! entries its owner's clients look up, so the owner chooses whose memory pays
//! for it by the source it gives: the fat driver's charges its pages to a node
//! outside the system reserve (services/fs/fat/docs/storage-layout.md
//! § Components). Every growth is fallible: a page the source refuses refuses the insert that
//! needed it, and changes no entry. The slots and the free list never shrink;
//! a doubling of the key index gives the old index's pages back.
//!
//! The index hashes keys with the [`BuildHasher`] its owner supplies, which
//! must be keyed with a secret the parties choosing the keys cannot learn.
//! The fat driver's keys are on-disk slots, `(sector_lba, offset_in_sector)`,
//! and two parties choose them: whoever wrote the disk lays out every
//! existing directory entry, through the FAT chains of its directories, and
//! a client holding `MUTATE_DIR` chooses which slots stay live. With an
//! unkeyed hash the disk writer could place every entry's key in one probe
//! run, so that each lookup and insert walks the whole run and building n
//! nodes costs O(n^2); a keyed hash leaves it no way to aim the keys.

use core::hash::{BuildHasher, Hash};

use fs_session::paged::{PageSource, PagedU32, PagedWords};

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

/// A key or a value a [`NodeSlab`] keeps, as a fixed number of words.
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

/// Word `i` of `words`, 0 past its end.
fn word(words: &[u64], i: usize) -> u64
{
    words.get(i).copied().unwrap_or(0)
}

/// Store `value` in word `i` of `words`, when it has one.
fn set_word(words: &mut [u64], i: usize, value: u64)
{
    if let Some(w) = words.get_mut(i)
    {
        *w = value;
    }
}

impl Record for u64
{
    const WORDS: usize = 1;
    fn write(&self, to: &mut [u64])
    {
        set_word(to, 0, *self);
    }
    fn read(from: &[u64]) -> Self
    {
        word(from, 0)
    }
}

impl Record for u32
{
    const WORDS: usize = 1;
    fn write(&self, to: &mut [u64])
    {
        set_word(to, 0, u64::from(*self));
    }
    fn read(from: &[u64]) -> Self
    {
        u32::try_from(word(from, 0)).unwrap_or(0)
    }
}

impl Record for u8
{
    const WORDS: usize = 1;
    fn write(&self, to: &mut [u64])
    {
        set_word(to, 0, u64::from(*self));
    }
    fn read(from: &[u64]) -> Self
    {
        u8::try_from(word(from, 0)).unwrap_or(0)
    }
}

impl Record for usize
{
    const WORDS: usize = 1;
    fn write(&self, to: &mut [u64])
    {
        set_word(to, 0, u64::try_from(*self).unwrap_or(u64::MAX));
    }
    fn read(from: &[u64]) -> Self
    {
        usize::try_from(word(from, 0)).unwrap_or(usize::MAX)
    }
}

impl<A: Record, B: Record> Record for (A, B)
{
    const WORDS: usize = A::WORDS + B::WORDS;
    fn write(&self, to: &mut [u64])
    {
        let (a, b) = to.split_at_mut(A::WORDS.min(to.len()));
        self.0.write(a);
        self.1.write(b);
    }
    fn read(from: &[u64]) -> Self
    {
        let (a, b) = from.split_at(A::WORDS.min(from.len()));
        (A::read(a), B::read(b))
    }
}

/// A slot's first word: its generation in the low 16 bits and this bit while
/// it holds an entry.
const LIVE: u64 = 1 << GENERATION_BITS;

/// The generation bits of a slot's first word.
const GENERATION_MASK: u64 = LIVE - 1;

/// A recycling, generation-checked table of `T` keyed by `K`, its key index
/// hashed with `S`, kept in pages of `P`; see the module docs.
pub struct NodeSlab<K, T, S, P>
{
    /// Slot `i`: its first word (generation, [`LIVE`]), then the key's
    /// words, then the value's.
    slots: PagedWords,
    /// Slots made: an index below it has a slot.
    slot_count: usize,
    /// Indices of freed slots whose generation has not wrapped, a stack of
    /// `free_len`. Its capacity is kept at least `slot_count`, so a free never
    /// takes a page.
    free: PagedU32,
    free_len: usize,
    /// Key index: an open-addressing hash table (linear probing,
    /// backward-shift deletion) of slot indices plus one, 0 in an unused
    /// bucket. `bucket_count` is zero or a power of two, at least twice the
    /// live entries, so a lookup or insert costs O(1) expected.
    buckets: PagedU32,
    bucket_count: usize,
    /// Live entries.
    len: usize,
    /// The key index's hash, keyed by the owner (module docs).
    hasher: S,
    /// The pages the three tables lie in.
    source: P,
    _types: core::marker::PhantomData<(K, T)>,
}

/// Buckets of the first key index the slab allocates.
const MIN_BUCKETS: usize = 16;

impl<K: Record + Hash + Eq, T: Record, S: BuildHasher, P: PageSource> NodeSlab<K, T, S, P>
{
    /// The word of a slot its value starts at: past the slot's first word and
    /// the key's words.
    const VALUE_AT: usize = K::WORDS.saturating_add(1);

    /// An empty slab whose key index hashes with `hasher`, which must be
    /// keyed with a secret (module docs), and whose tables lie in pages of
    /// `source`. Takes no page.
    #[must_use]
    pub const fn new(hasher: S, source: P) -> Self
    {
        Self {
            slots: PagedWords::new(Self::VALUE_AT.saturating_add(T::WORDS)),
            slot_count: 0,
            free: PagedU32::new(),
            free_len: 0,
            buckets: PagedU32::new(),
            bucket_count: 0,
            len: 0,
            hasher,
            source,
            _types: core::marker::PhantomData,
        }
    }

    /// The identifier of the entry for `key`, inserting `make()` when the key
    /// has none.
    ///
    /// Returns `None` when a new entry is needed and either the slab already
    /// holds [`MAX_ENTRIES`] entries with every freed index retired, or the
    /// source refuses a page the table needs; no entry changes then.
    pub fn acquire(&mut self, key: K, make: impl FnOnce() -> T) -> Option<u64>
    {
        if let Some((_, idx)) = self.find(&key)
        {
            return self.live_identifier(idx);
        }
        self.reserve()?;
        let idx = if let Some(idx) = self.pop_free()
        {
            idx
        }
        else
        {
            // `reserve` made room for the slot and for its free-list entry.
            let (idx, new_len) = new_index(self.slot_count, MAX_ENTRIES)?;
            self.slot_count = new_len;
            idx
        };
        let generation = self.slot_word(idx)? & GENERATION_MASK;
        let slot = self.slots.record_mut(&mut self.source, idx as usize)?;
        set_word(slot, 0, generation | LIVE);
        let (_, rest) = slot.split_at_mut(1);
        let (k, v) = rest.split_at_mut(K::WORDS);
        key.write(k);
        make().write(v);
        self.place(&key, idx);
        // At most one live entry per slot, and at most `MAX_ENTRIES` slots, so
        // this never saturates.
        self.len = self.len.saturating_add(1);
        Some(identifier(idx, generation))
    }

    /// Make room for one new entry: the next [`Self::acquire`] that inserts
    /// one then takes no page and does not fail, so a caller can reserve
    /// before a step it cannot undo and insert after it.
    ///
    /// Returns `None` when the slab already holds [`MAX_ENTRIES`] entries
    /// with every freed index retired, or the source refuses a page; no
    /// entry changes then.
    pub fn reserve(&mut self) -> Option<()>
    {
        // The key index stays at least twice the live entries.
        if self.len >= self.bucket_count / 2
        {
            self.grow()?;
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
    pub fn id_of(&self, key: &K) -> Option<u64>
    {
        let (_, idx) = self.find(key)?;
        self.live_identifier(idx)
    }

    /// The value `id` names, while the entry it was issued for is live.
    #[must_use]
    pub fn get(&self, id: u64) -> Option<T>
    {
        let idx = self.live_index(id)?;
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
    /// issued for it stops resolving.
    pub fn remove_key(&mut self, key: &K) -> Option<T>
    {
        let (bucket, idx) = self.find(key)?;
        let generation = self.slot_word(idx)? & GENERATION_MASK;
        let value = T::read(
            self.slots
                .record(&self.source, idx as usize)?
                .get(Self::VALUE_AT..)?,
        );
        self.unplace(bucket);
        // A key the index finds is live, so `len` is at least 1.
        self.len = self.len.saturating_sub(1);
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
        self.len
    }

    /// Whether the slab holds no live entry.
    #[must_use]
    pub fn is_empty(&self) -> bool
    {
        self.len == 0
    }

    /// Pages the slab's tables hold, the directory pages included.
    #[must_use]
    pub fn pages_held(&self) -> usize
    {
        self.slots
            .pages_held()
            .saturating_add(self.free.pages_held())
            .saturating_add(self.buckets.pages_held())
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

    /// The top of the free list, popped.
    fn pop_free(&mut self) -> Option<u32>
    {
        let top = self.free_len.checked_sub(1)?;
        let idx = self.free.get(&self.source, top)?;
        self.free_len = top;
        Some(idx)
    }

    /// The key of the live slot `idx`.
    fn key_of(&self, idx: u32) -> Option<K>
    {
        if (idx as usize) >= self.slot_count
        {
            return None;
        }
        let slot = self.slots.record(&self.source, idx as usize)?;
        if word(slot, 0) & LIVE == 0
        {
            return None;
        }
        Some(K::read(slot.get(1..)?))
    }

    /// The identifier of slot `idx` at its current generation.
    fn live_identifier(&self, idx: u32) -> Option<u64>
    {
        Some(identifier(idx, self.slot_word(idx)? & GENERATION_MASK))
    }

    /// The bucket `key` hashes to in a table of `mask + 1` buckets.
    fn home(&self, key: &K, mask: usize) -> usize
    {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "cast is range-safe: the result is masked to a bucket index"
        )]
        let home = self.hasher.hash_one(key) as usize & mask;
        home
    }

    /// The slot index bucket `b` holds, `None` for an unused bucket.
    fn bucket(&self, b: usize) -> Option<u32>
    {
        self.buckets.get(&self.source, b)?.checked_sub(1)
    }

    /// The bucket holding `key`'s slot index, and that index, if `key` is
    /// live.
    fn find(&self, key: &K) -> Option<(usize, u32)>
    {
        let mask = self.bucket_count.checked_sub(1)?;
        let mut b = self.home(key, mask);
        loop
        {
            let idx = self.bucket(b)?;
            if self.key_of(idx).as_ref() == Some(key)
            {
                return Some((b, idx));
            }
            b = next_bucket(b, mask);
        }
    }

    /// Record live slot `idx` under `key` in the first free bucket of its
    /// probe run. The table has room: it is at least twice the live entries.
    fn place(&mut self, key: &K, idx: u32)
    {
        let Some(mask) = self.bucket_count.checked_sub(1)
        else
        {
            return;
        };
        let home = self.home(key, mask);
        place_in(&self.buckets, &mut self.source, mask, home, idx);
    }

    /// Empty bucket `hole`, shifting each later entry of its probe run back
    /// into it when the entry's home does not lie between the hole and it, so
    /// every live key stays reachable from its home without tombstones.
    fn unplace(&mut self, mut hole: usize)
    {
        let Some(mask) = self.bucket_count.checked_sub(1)
        else
        {
            return;
        };
        self.set_bucket(hole, None);
        let mut b = next_bucket(hole, mask);
        while let Some(idx) = self.bucket(b)
        {
            let start = self.key_of(idx).map_or(b, |k| self.home(&k, mask));
            // Distance from home to b, and from home to the hole, along the
            // probe direction.
            let from_home = b.wrapping_sub(start) & mask;
            let to_hole = hole.wrapping_sub(start) & mask;
            if to_hole <= from_home
            {
                self.set_bucket(hole, Some(idx));
                self.set_bucket(b, None);
                hole = b;
            }
            b = next_bucket(b, mask);
        }
    }

    /// Store slot index `idx` in bucket `b`, or mark it unused.
    fn set_bucket(&mut self, b: usize, idx: Option<u32>)
    {
        let _ = self
            .buckets
            .set(&mut self.source, b, idx.map_or(0, |i| i.saturating_add(1)));
    }

    /// Double the key index (or make its first [`MIN_BUCKETS`]) and rehash
    /// the live entries into it, giving the old index's pages back; `None`,
    /// with the index as it was, when the source refuses a page.
    fn grow(&mut self) -> Option<()>
    {
        let size = self.bucket_count.checked_mul(2)?.max(MIN_BUCKETS);
        let mut table = PagedU32::new();
        if !table.grow(&mut self.source, size)
        {
            table.shrink(&mut self.source, 0);
            return None;
        }
        let mask = size.wrapping_sub(1);
        for b in 0..self.bucket_count
        {
            if let Some(idx) = self.bucket(b)
                && let Some(key) = self.key_of(idx)
            {
                let home = self.home(&key, mask);
                place_in(&table, &mut self.source, mask, home, idx);
            }
        }
        let mut old = core::mem::replace(&mut self.buckets, table);
        old.shrink(&mut self.source, 0);
        self.bucket_count = size;
        Some(())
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

/// Record slot index `idx` in the first unused bucket of `table`, of
/// `mask + 1` buckets, from `home` on.
fn place_in<P: PageSource>(table: &PagedU32, source: &mut P, mask: usize, home: usize, idx: u32)
{
    let mut b = home;
    for _ in 0..=mask
    {
        match table.get(source, b)
        {
            Some(0) =>
            {
                let _ = table.set(source, b, idx.saturating_add(1));
                return;
            }
            Some(_) => b = next_bucket(b, mask),
            None => return,
        }
    }
}

/// The bucket after `b` in the probe order of a table of `mask + 1` buckets,
/// wrapping to the first.
fn next_bucket(b: usize, mask: usize) -> usize
{
    b.wrapping_add(1) & mask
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
    use std::hash::{BuildHasherDefault, Hasher, RandomState};

    use super::*;
    use fs_session::paged::test_source::BoxSource;

    /// A slab keyed as the fat driver keys its own: with a per-process
    /// secret (std's `RandomState`), over boxed pages.
    fn slab<K: Record + Hash + Eq, T: Record>() -> NodeSlab<K, T, RandomState, BoxSource>
    {
        NodeSlab::new(RandomState::new(), BoxSource::new())
    }

    /// FNV-1a, an unkeyed hash: anyone who knows it can choose colliding keys.
    struct Fnv1a(u64);

    impl Default for Fnv1a
    {
        fn default() -> Self
        {
            Self(0xcbf2_9ce4_8422_2325)
        }
    }

    impl Hasher for Fnv1a
    {
        fn finish(&self) -> u64
        {
            self.0
        }

        fn write(&mut self, bytes: &[u8])
        {
            for &b in bytes
            {
                self.0 = (self.0 ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
    }

    /// The longest distance any live key sits from its home bucket: the
    /// probes its lookup takes, less one.
    fn longest_probe<K: Record + Hash + Eq, T: Record, S: BuildHasher>(
        slab: &NodeSlab<K, T, S, BoxSource>,
    ) -> usize
    {
        let mask = slab.bucket_count - 1;
        (0..slab.bucket_count)
            .filter_map(|b| Some((b, slab.bucket(b)?)))
            .map(|(b, idx)| {
                let home = slab.home(&slab.key_of(idx).expect("live"), mask);
                b.wrapping_sub(home) & mask
            })
            .max()
            .unwrap_or(0)
    }

    /// Keys a disk writer can lay out, `(sector_lba, offset_in_sector)` with
    /// 32-byte entries, that all share one home bucket under FNV-1a in a
    /// table of `buckets` buckets.
    fn colliding_slots(count: usize, buckets: usize) -> Vec<(u64, usize)>
    {
        let mask = buckets - 1;
        let home = |key: &(u64, usize)| {
            let h = BuildHasherDefault::<Fnv1a>::default().hash_one(key);
            usize::try_from(h).expect("64-bit host") & mask
        };
        let target = home(&(0, 0));
        (0..u64::MAX)
            .flat_map(|lba| (0..16).map(move |slot| (lba, slot * 32)))
            .filter(|k| home(k) == target)
            .take(count)
            .collect()
    }

    #[test]
    fn disk_chosen_keys_do_not_form_one_probe_run()
    {
        // 600 keys fill a 2048-bucket index (it grows at half full past
        // 512 live entries) to under a third.
        const KEYS: usize = 600;
        let keys = colliding_slots(KEYS, 2048);

        // Under the unkeyed hash every key lands in one run: the cost the
        // disk writer could impose.
        let mut unkeyed: NodeSlab<(u64, usize), usize, BuildHasherDefault<Fnv1a>, BoxSource> =
            NodeSlab::new(BuildHasherDefault::default(), BoxSource::new());
        for (i, &k) in keys.iter().enumerate()
        {
            unkeyed.acquire(k, || i).expect("room");
        }
        assert_eq!(unkeyed.bucket_count, 2048);
        assert!(longest_probe(&unkeyed) >= KEYS - 1);

        // Under the keyed hash the same keys scatter.
        let mut keyed = slab();
        for (i, &k) in keys.iter().enumerate()
        {
            keyed.acquire(k, || i).expect("room");
        }
        assert_eq!(keyed.bucket_count, 2048);
        assert!(
            longest_probe(&keyed) < 64,
            "longest probe {}",
            longest_probe(&keyed)
        );
        for (i, k) in keys.iter().enumerate()
        {
            let id = keyed.id_of(k).expect("live");
            assert_eq!(keyed.get(id), Some(i));
        }
    }

    #[test]
    fn a_removed_then_reused_index_never_resolves_the_old_identifier()
    {
        let mut slab: NodeSlab<u32, u32, RandomState, BoxSource> = slab();
        let a = slab.acquire(1, || 0xA).expect("room");
        assert_eq!(slab.remove_key(&1), Some(0xA));
        // B takes A's index; A's identifier names B's slot at an older
        // generation and must not return B's content.
        let b = slab.acquire(2, || 0xB).expect("room");
        assert_eq!(a & INDEX_MASK, b & INDEX_MASK);
        assert_ne!(a, b);
        assert_eq!(slab.get(a), None);
        assert_eq!(slab.get(b), Some(0xB));
    }

    #[test]
    fn every_lookup_of_a_key_returns_its_one_live_identifier()
    {
        let mut slab: NodeSlab<u32, u8, RandomState, BoxSource> = slab();
        let first = slab.acquire(7, || 1).expect("room");
        let second = slab.acquire(7, || 2).expect("room");
        assert_eq!(first, second);
        assert_eq!(slab.get(first), Some(1));
        assert_eq!(slab.len(), 1);
        // Keys inserted out of order still dedupe.
        let other = slab.acquire(3, || 3).expect("room");
        assert_eq!(slab.acquire(3, || 4), Some(other));
        assert_eq!(slab.acquire(7, || 5), Some(first));
    }

    #[test]
    fn a_removed_key_is_looked_up_afresh_under_a_new_identifier()
    {
        let mut slab: NodeSlab<u32, u8, RandomState, BoxSource> = slab();
        let id = slab.acquire(3, || 9).expect("room");
        assert_eq!(slab.remove_key(&3), Some(9));
        assert!(slab.is_empty());
        assert_eq!(slab.remove_key(&3), None);
        let again = slab.acquire(3, || 10).expect("room");
        assert_ne!(again, id);
        assert_eq!(slab.get(again), Some(10));
        assert_eq!(slab.get(id), None);
    }

    #[test]
    fn an_index_is_retired_when_its_generation_would_wrap()
    {
        let mut slab: NodeSlab<u32, u8, RandomState, BoxSource> = slab();
        let first = slab.acquire(0, || 0).expect("room");
        let slot = slab.slots.record_mut(&mut slab.source, 0).expect("made");
        slot[0] = (slot[0] & LIVE) | GENERATION_MASK;
        assert_eq!(slab.remove_key(&0), Some(0));
        // Index 0 is not reissued: the next entry takes a new index, so the
        // generation-0 identifier `first` can never name a live entry again.
        let next = slab.acquire(1, || 1).expect("room");
        assert_ne!(next & INDEX_MASK, first & INDEX_MASK);
        assert_eq!(slab.get(first), None);
    }

    #[test]
    fn interleaved_inserts_and_removals_keep_every_live_key_reachable()
    {
        // Enough keys to grow the index several times and to wrap probe runs;
        // removals in a scattered order exercise the backward shift.
        let mut slab: NodeSlab<(u32, usize), u32, RandomState, BoxSource> = slab();
        let mut live = std::collections::BTreeMap::new();
        for i in 0..2000u32
        {
            let key = (i.wrapping_mul(2_654_435_761) % 997, (i % 16) as usize * 32);
            let id = slab.acquire(key, || i).expect("room");
            live.entry(key).or_insert((id, i));
            if i % 3 == 0
            {
                let gone = (i.wrapping_mul(40_503) % 997, (i % 7) as usize * 32);
                if let Some((gid, _)) = live.remove(&gone)
                {
                    assert!(slab.remove_key(&gone).is_some());
                    assert_eq!(slab.get(gid), None);
                }
            }
        }
        assert_eq!(slab.len(), live.len());
        for (key, (id, v)) in &live
        {
            assert_eq!(slab.get(*id), Some(*v), "key {key:?}");
            assert_eq!(slab.acquire(*key, || u32::MAX), Some(*id));
        }
    }

    #[test]
    fn id_of_names_a_live_key_without_inserting_one()
    {
        let mut slab: NodeSlab<u32, u8, RandomState, BoxSource> = slab();
        assert_eq!(slab.id_of(&4), None);
        let id = slab.acquire(4, || 1).expect("room");
        assert_eq!(slab.id_of(&4), Some(id));
        assert_eq!(slab.id_of(&5), None);
        assert_eq!(slab.len(), 1);
        slab.remove_key(&4);
        assert_eq!(slab.id_of(&4), None);
    }

    #[test]
    fn an_acquire_after_a_reserve_never_grows_the_table()
    {
        // Every insert runs through the growth points of the key index and of
        // the slots; one in four takes a freed index instead of a new one.
        let mut slab: NodeSlab<u32, u32, RandomState, BoxSource> = slab();
        for key in 0..200u32
        {
            if key % 4 == 3
            {
                assert_eq!(slab.remove_key(&(key - 1)), Some(key - 1));
            }
            slab.reserve().expect("room");
            let shape = (slab.bucket_count, slab.source.taken);
            let id = slab.acquire(key, || key).expect("room");
            assert_eq!((slab.bucket_count, slab.source.taken), shape, "key {key}");
            assert_eq!(slab.get(id), Some(key));
        }
    }

    #[test]
    fn the_first_index_is_never_issued_as_the_root_identifier()
    {
        let mut slab: NodeSlab<u32, u8, RandomState, BoxSource> = slab();
        let id = slab.acquire(0, || 0).expect("room");
        assert_ne!(id, 0);
        assert_eq!(slab.get(0), None);
    }
    #[test]
    fn a_refused_page_refuses_the_insert_and_changes_no_entry()
    {
        // Room for the first data page of each of the three tables, with its
        // directory and top pages: 170 entries.
        let mut slab: NodeSlab<u32, u32, RandomState, BoxSource> =
            NodeSlab::new(RandomState::new(), BoxSource::with_limit(9));
        let mut ids = Vec::new();
        let mut key = 0u32;
        while let Some(id) = slab.acquire(key, || key * 10)
        {
            ids.push((key, id));
            key += 1;
            assert!(key < 1_000_000, "the source never refused");
        }
        let held = slab.source().held();
        assert_eq!(slab.len(), ids.len());
        assert_eq!(slab.reserve(), None);
        assert_eq!(slab.source().held(), held, "a refused growth keeps no page");
        assert_eq!(slab.id_of(&key), None);
        for &(k, id) in &ids
        {
            assert_eq!(slab.get(id), Some(k * 10));
            assert_eq!(slab.acquire(k, || 0), Some(id), "a live key needs no page");
        }
        // A freed index takes no page.
        assert_eq!(slab.remove_key(&0), Some(0));
        let reused = slab.acquire(key, || 7).expect("a freed index");
        assert_eq!(slab.get(reused), Some(7));
        // More pages, more entries.
        slab.source_mut().limit = usize::MAX;
        assert!(slab.acquire(key + 1, || 8).is_some());
    }

    #[test]
    fn the_tables_hold_every_page_the_source_gave_and_no_more()
    {
        let mut slab: NodeSlab<(u32, usize), u64, RandomState, BoxSource> = slab();
        for i in 0..5000u32
        {
            slab.acquire((i, 32), || u64::from(i)).expect("room");
            assert_eq!(slab.pages_held(), slab.source().held(), "entry {i}");
        }
        for i in (0..5000u32).step_by(2)
        {
            assert_eq!(slab.remove_key(&(i, 32)), Some(u64::from(i)));
        }
        assert_eq!(slab.pages_held(), slab.source().held());
        // 5000 entries of 4 words: 40 B a slot, 4 B a free entry, 4 B to 8 B
        // of index; under 60 B an entry in all.
        assert!(
            slab.source().held() * 4096 < 5000 * 60,
            "{}",
            slab.source().held()
        );
    }

    #[test]
    fn set_replaces_a_live_value_only()
    {
        let mut slab: NodeSlab<u32, u64, RandomState, BoxSource> = slab();
        let id = slab.acquire(1, || 1).expect("room");
        assert!(slab.set(id, 2));
        assert_eq!(slab.get(id), Some(2));
        slab.remove_key(&1);
        assert!(!slab.set(id, 3));
        assert_eq!(slab.get(id), None);
    }
}
