// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/fat/fat-parse/src/key_index.rs

//! The `fatfs` node table's index from an on-disk slot to a node, ordered by
//! key.
//!
//! A [`KeyIndex`] maps keys of [`KEY_BITS`] bits to values of up to
//! [`MAX_VALUE`], in pages of the [`PageSource`] its owner passes
//! ([`fs_session::paged`]). It is a B+ tree whose nodes are one page each. A
//! node is a sorted array of [`FANOUT`] words, each a key above a value, the
//! unused ones at the end holding [`EMPTY`], which orders above every entry. In
//! a leaf the value is the caller's; above, it is the number of the child
//! holding the keys from the entry's key up to the next entry's.
//!
//! **Cost.** A lookup searches one node a level in a fixed number of steps,
//! each choosing its half by arithmetic rather than a branch, so its
//! instructions depend on the tree's height alone: not on the key, on where the
//! key lies, or on what else the index holds. The height is 1 below [`FANOUT`]
//! keys, 2 for tens of thousands, and at most [`MAX_HEIGHT`]. Whoever chooses
//! the keys therefore cannot make a lookup dear, and the index needs no secret
//! to prevent it, so a lookup costs the same in every boot. An insert or a
//! removal moves the entries above its place in one node, and splits, merges or
//! evens out at most one node a level: no operation touches the whole index.
//!
//! **Pages.** Every node but the root holds at least [`MIN_USED`] entries,
//! whatever keys were inserted and removed: a split leaves that many in both
//! halves, and a removal that leaves fewer merges the node with a neighbour
//! under the same parent, or, when one page does not hold both, moves entries
//! over from it. So the height follows from the entries alone
//! ([`MAX_HEIGHT`]), and an entry takes at most about 16 bytes of the nodes in
//! use. A node split takes a page, so [`KeyIndex::reserve`] takes ahead what
//! the next insert can need; a node given up is reused by a later split, and no
//! page goes back to the source.

use fs_session::paged::{PageSource, PagedWords, USE_WORDS};

/// Bits of a key.
pub const KEY_BITS: u32 = 39;

/// Bits of a value.
const VALUE_BITS: u32 = 24;

/// The value bits of a word.
const VALUE_MASK: u64 = (1 << VALUE_BITS) - 1;

/// Largest value an entry holds, one less than its bits can name, so that
/// every entry orders below [`EMPTY`].
pub const MAX_VALUE: u32 = (1 << VALUE_BITS) - 2;

/// An unused word: a key and a value of all ones, above every entry. A key and
/// a value fill 63 bits, so the difference of any two words keeps their order in
/// its sign ([`not_above`]).
const EMPTY: u64 = u64::MAX >> 1;

const _: () = assert!(KEY_BITS + VALUE_BITS == 63);

/// Entries one node holds: a page of words.
pub const FANOUT: usize = USE_WORDS;

/// Entries a full node keeps when it splits; the new node takes the rest.
const SPLIT_AT: usize = FANOUT / 2;

/// Fewest entries of a node other than the root.
const MIN_USED: usize = FANOUT / 2;

/// Both halves of a split hold the minimum, and so do two nodes evened out,
/// which together hold more than one node does.
const _: () = assert!(SPLIT_AT >= MIN_USED && FANOUT - SPLIT_AT >= MIN_USED);

/// Most entries an index holds: one for each value.
pub const MAX_LEN: usize = MAX_VALUE as usize + 1;

/// Most levels of the tree. A root above the leaves has two children at least,
/// and every node below it [`MIN_USED`] entries, so a level more would hold
/// more than [`MAX_LEN`] entries.
pub const MAX_HEIGHT: usize = 3;

const _: () = assert!(MAX_HEIGHT == 3 && 2 * MIN_USED * MIN_USED * MIN_USED > MAX_LEN);

/// Words moved between two nodes at a time, through a buffer on the stack.
const MOVE_WORDS: usize = 32;

/// The word of an entry of `key` and `value`.
fn entry(key: u64, value: u32) -> u64
{
    (key << VALUE_BITS) | u64::from(value)
}

/// The value of entry `word`.
fn value_of(word: u64) -> u32
{
    u32::try_from(word & VALUE_MASK).unwrap_or(0)
}

/// How many of the sorted `words` are at most `bound`, itself below [`EMPTY`].
/// Runs the same instructions for every content and every bound: each step
/// takes the half it skips through a mask made by arithmetic, since a mask made
/// from a comparison can become a branch (`crate::page_index`).
fn not_above(words: &[u64], bound: u64) -> usize
{
    // All ones when word `i` is at most `bound`, else none: both lie below
    // 2^63, so the sign of their difference is their order.
    let mask = |i: usize| {
        let word = words.get(i).copied().unwrap_or(EMPTY);
        let above = (bound.wrapping_sub(word).cast_signed() >> 63).cast_unsigned();
        usize::try_from(!above).unwrap_or(usize::MAX)
    };
    let mut at: usize = 0;
    let mut left = words.len();
    while left > 1
    {
        let half = left / 2;
        // `at + left` never passes the length, so neither sum wraps.
        let probe = at.wrapping_add(half).wrapping_sub(1);
        at = at.wrapping_add(half & mask(probe));
        left = left.wrapping_sub(half);
    }
    at.wrapping_add(1 & mask(at))
}

/// The entries in use of a node's words.
fn used(words: &[u64]) -> usize
{
    not_above(words, EMPTY - 1)
}

/// The largest word an entry of `key` can be.
fn last_of(key: u64) -> u64
{
    entry(key, MAX_VALUE)
}

/// The way from the root to a leaf: for each level, the leaf's first, the node
/// and the position in it, of the child taken or, in the leaf, of the last
/// entry not above the key sought.
type Path = [(u32, usize); MAX_HEIGHT];

/// An ordered index from keys to values; see the module docs.
pub struct KeyIndex
{
    /// The nodes, one a record.
    nodes: PagedWords,
    /// Nodes made: a number below it is in use or on the free list.
    made: usize,
    /// The first node given up, whose first word names the next; [`Self::NONE`]
    /// at the end of the list.
    free: u32,
    /// Nodes on the free list.
    free_len: usize,
    root: u32,
    /// Levels of the tree; 0 before the first insert.
    height: usize,
    /// Entries.
    len: usize,
}

impl KeyIndex
{
    /// No node.
    const NONE: u32 = u32::MAX;

    /// An empty index. Holds no page.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            nodes: PagedWords::new(FANOUT),
            made: 0,
            free: Self::NONE,
            free_len: 0,
            root: 0,
            height: 0,
            len: 0,
        }
    }

    /// Entries the index holds.
    #[must_use]
    pub const fn len(&self) -> usize
    {
        self.len
    }

    /// Whether the index holds no entry.
    #[must_use]
    pub const fn is_empty(&self) -> bool
    {
        self.len == 0
    }

    /// Pages held, the directory pages included.
    #[must_use]
    pub const fn pages_held(&self) -> usize
    {
        self.nodes.pages_held()
    }

    /// The value of `key`'s entry. Costs the same for every key at one height
    /// (module docs).
    #[must_use]
    pub fn get<S: PageSource>(&self, source: &S, key: u64) -> Option<u32>
    {
        if key >> KEY_BITS != 0
        {
            return None;
        }
        let bound = last_of(key);
        let mut node = self.root;
        for _ in 1..self.height
        {
            let words = self.words(source, node)?;
            let at = not_above(words, bound).saturating_sub(1);
            node = value_of(*words.get(at)?);
        }
        if self.height == 0
        {
            return None;
        }
        let words = self.words(source, node)?;
        let word = *words.get(not_above(words, bound).checked_sub(1)?)?;
        (word >> VALUE_BITS == key).then(|| value_of(word))
    }

    /// The lowest entry whose key is at least `key`, and its value; `None` when
    /// every key is below. Searches one node a level, and when the entry lies
    /// past the leaf `key` belongs in, one more a level on the way to the next
    /// leaf.
    #[must_use]
    pub fn first_from<S: PageSource>(&self, source: &S, key: u64) -> Option<(u64, u32)>
    {
        if key >> KEY_BITS != 0 || self.height == 0
        {
            return None;
        }
        let bound = last_of(key);
        let mut node = self.root;
        // The child after the one taken, and its level, of the lowest level
        // that has one: every key in it is above `key`, and the keys between
        // are in the nodes taken below.
        let mut after = None;
        for level in (1..self.height).rev()
        {
            let words = self.words(source, node)?;
            let at = not_above(words, bound).saturating_sub(1);
            if let Some(&next) = words.get(at.saturating_add(1)).filter(|&&w| w != EMPTY)
            {
                after = Some((value_of(next), level.saturating_sub(1)));
            }
            node = value_of(*words.get(at)?);
        }
        let words = self.words(source, node)?;
        let below = entry(key, 0)
            .checked_sub(1)
            .map_or(0, |last| not_above(words, last));
        let mut found = *words.get(below).unwrap_or(&EMPTY);
        if found == EMPTY
        {
            // A leaf that is not the root holds an entry, so the first of the
            // next one is the answer.
            let (mut node, level) = after?;
            for _ in 0..level
            {
                node = value_of(*self.words(source, node)?.first()?);
            }
            found = *self.words(source, node)?.first()?;
        }
        (found != EMPTY).then(|| (found >> VALUE_BITS, value_of(found)))
    }

    /// Take the pages the next insert can need, whatever its key: that
    /// [`Self::insert`] then takes none and does not fail for one. `false`, with
    /// no entry changed, when the index holds [`MAX_LEN`] entries or the source
    /// refuses a page.
    pub fn reserve<S: PageSource>(&mut self, source: &mut S) -> bool
    {
        if self.len >= MAX_LEN
        {
            return false;
        }
        // The first insert makes the root. Later, a node is full only when the
        // index holds that many entries, and a split of every level makes one
        // node each and a new root.
        let need = if self.height == 0
        {
            1
        }
        else if self.len < FANOUT
        {
            0
        }
        else
        {
            self.height.saturating_add(1)
        };
        let new = need.saturating_sub(self.free_len);
        self.nodes.grow(source, self.made.saturating_add(new))
    }

    /// Add an entry for `key`, which has none, of `value`. `false`, with no
    /// entry changed, when the key or the value is too large, `key` has an
    /// entry, the index holds [`MAX_LEN`] entries, or the source refuses a page.
    pub fn insert<S: PageSource>(&mut self, source: &mut S, key: u64, value: u32) -> bool
    {
        if key >> KEY_BITS != 0
            || value > MAX_VALUE
            || self.get(source, key).is_some()
            || !self.reserve(source)
        {
            return false;
        }
        if self.height == 0
        {
            let Some(root) = self.make_node(source)
            else
            {
                return false;
            };
            self.root = root;
            self.height = 1;
        }
        let Some(path) = self.path(source, key)
        else
        {
            return false;
        };
        let mut word = entry(key, value);
        for &(node, at) in path.iter().take(self.height)
        {
            // The new entry goes after the last one not above it. A level above
            // the leaves gets the new right half of the child at `at`.
            let Some(right) = self.insert_word(source, node, at, word)
            else
            {
                self.len = self.len.saturating_add(1);
                return true;
            };
            word = right;
        }
        // The root split: a new root over its two halves. The first child holds
        // every key below the second's, so its own entry has key 0.
        if let Some(root) = self.make_node(source)
        {
            let old = entry(0, self.root);
            if let Some(words) = self.words_mut(source, root)
            {
                for (to, from) in words.iter_mut().zip([old, word])
                {
                    *to = from;
                }
            }
            self.root = root;
            self.height = self.height.saturating_add(1);
        }
        self.len = self.len.saturating_add(1);
        true
    }

    /// Remove `key`'s entry, returning its value. Takes no page.
    pub fn remove<S: PageSource>(&mut self, source: &mut S, key: u64) -> Option<u32>
    {
        let value = self.get(source, key)?;
        let path = self.path(source, key)?;
        // The entry `get` found is the last one of the leaf not above the key.
        let (leaf, after) = *path.first()?;
        self.remove_word(source, leaf, after.checked_sub(1)?);
        self.len = self.len.saturating_sub(1);
        // Refill up the path, while a merge takes an entry from the parent.
        for level in 1..self.height
        {
            let (parent, after) = *path.get(level)?;
            if !self.refill(source, parent, after.saturating_sub(1))
            {
                break;
            }
        }
        // A root of one child is a level no key needs.
        while self.height > 1
            && let Some(words) = self.words(source, self.root)
            && used(words) == 1
        {
            let child = value_of(words.first().copied().unwrap_or(0));
            self.give_up(source, self.root);
            self.root = child;
            self.height = self.height.saturating_sub(1);
        }
        Some(value)
    }

    /// The way to the leaf `key` belongs in. Each position is one past the
    /// last entry not above `key`: where an entry of `key`, or the right half
    /// of the child taken, goes. It is at least 1 above the leaves, a key below
    /// every entry of a node going to its first child.
    fn path<S: PageSource>(&self, source: &S, key: u64) -> Option<Path>
    {
        let mut path: Path = [(Self::NONE, 0); MAX_HEIGHT];
        let mut node = self.root;
        for level in (0..self.height).rev()
        {
            let words = self.words(source, node)?;
            let mut after = not_above(words, last_of(key));
            let here = node;
            if level > 0
            {
                after = after.max(1);
                node = value_of(*words.get(after.checked_sub(1)?)?);
            }
            *path.get_mut(level)? = (here, after);
        }
        Some(path)
    }

    /// The words of node `node`.
    fn words<'a, S: PageSource>(&self, source: &'a S, node: u32) -> Option<&'a [u64]>
    {
        self.nodes.record(source, node as usize)
    }

    /// Mutable access to the words of node `node`.
    fn words_mut<'a, S: PageSource>(&self, source: &'a mut S, node: u32) -> Option<&'a mut [u64]>
    {
        self.nodes.record_mut(source, node as usize)
    }

    /// A node with no entry: one given up, or a new one. `None` when no page
    /// is held for a new one, or its number would pass a value's bits.
    fn make_node<S: PageSource>(&mut self, source: &mut S) -> Option<u32>
    {
        let node = if self.free == Self::NONE
        {
            let node = u32::try_from(self.made).ok().filter(|&n| n <= MAX_VALUE)?;
            self.words(source, node)?;
            self.made = self.made.saturating_add(1);
            node
        }
        else
        {
            let node = self.free;
            let next = self.words(source, node)?.first().copied()?;
            self.free = u32::try_from(next).unwrap_or(Self::NONE);
            self.free_len = self.free_len.saturating_sub(1);
            node
        };
        self.words_mut(source, node)?.fill(EMPTY);
        Some(node)
    }

    /// Put node `node`, which nothing names any more, on the free list.
    fn give_up<S: PageSource>(&mut self, source: &mut S, node: u32)
    {
        let next = u64::from(self.free);
        if let Some(first) = self.words_mut(source, node).and_then(<[u64]>::first_mut)
        {
            *first = next;
            self.free = node;
            self.free_len = self.free_len.saturating_add(1);
        }
    }

    /// Put `word` at position `at` of node `node`, splitting the node when it
    /// is full: the entry its parent then needs, for the new right half.
    fn insert_word<S: PageSource>(
        &mut self,
        source: &mut S,
        node: u32,
        at: usize,
        word: u64,
    ) -> Option<u64>
    {
        if used(self.words(source, node)?) < FANOUT
        {
            self.shift_in(source, node, at, word);
            return None;
        }
        let right = self.make_node(source)?;
        self.move_words(source, (node, SPLIT_AT), (right, 0), FANOUT - SPLIT_AT);
        // A word that belongs between the halves goes to the left one, so the
        // right one's first entry stays the one its parent's entry is made from.
        match at.checked_sub(SPLIT_AT).filter(|&past| past > 0)
        {
            Some(past) => self.shift_in(source, right, past, word),
            None => self.shift_in(source, node, at, word),
        }
        let first = self.words(source, right)?.first().copied()?;
        Some(entry(first >> VALUE_BITS, right))
    }

    /// Put `word` at position `at` of node `node`, which has room for it.
    fn shift_in<S: PageSource>(&self, source: &mut S, node: u32, at: usize, word: u64)
    {
        if let Some(tail) = self
            .words_mut(source, node)
            .and_then(|words| words.get_mut(at..))
        {
            tail.rotate_right(1);
            if let Some(first) = tail.first_mut()
            {
                *first = word;
            }
        }
    }

    /// Take the entry at position `at` out of node `node`.
    fn remove_word<S: PageSource>(&self, source: &mut S, node: u32, at: usize)
    {
        if let Some(tail) = self
            .words_mut(source, node)
            .and_then(|words| words.get_mut(at..))
        {
            tail.rotate_left(1);
            if let Some(last) = tail.last_mut()
            {
                *last = EMPTY;
            }
        }
    }

    /// Bring the child at position `at` of node `parent` back to [`MIN_USED`]
    /// entries when it holds fewer, with the next child, or the one before it
    /// when it is the last: merge the two into the first of them when one node
    /// holds both, else divide their entries evenly. Whether it merged them,
    /// taking the second's entry out of `parent`.
    fn refill<S: PageSource>(&mut self, source: &mut S, parent: u32, at: usize) -> bool
    {
        let child = |source: &S, i: usize| {
            let word = *self.words(source, parent)?.get(i)?;
            (word != EMPTY).then(|| value_of(word))
        };
        let count = |source: &S, node: u32| self.words(source, node).map_or(FANOUT, used);
        if child(source, at).is_none_or(|node| count(source, node) >= MIN_USED)
        {
            return false;
        }
        // A node above the leaves has two children at least, so one is beside.
        let second = if child(source, at.saturating_add(1)).is_some()
        {
            at.saturating_add(1)
        }
        else
        {
            at
        };
        let (Some(left), Some(right)) = (
            second.checked_sub(1).and_then(|first| child(source, first)),
            child(source, second),
        )
        else
        {
            return false;
        };
        let (held, more) = (count(source, left), count(source, right));
        let both = held.saturating_add(more);
        if both <= FANOUT
        {
            self.move_words(source, (right, 0), (left, held), more);
            self.remove_word(source, parent, second);
            self.give_up(source, right);
            return true;
        }
        let keep = both / 2;
        if let Some(over) = held.checked_sub(keep)
        {
            // The right one's unused words, more than `over`, come to its front.
            if let Some(words) = self.words_mut(source, right)
            {
                words.rotate_right(over);
            }
            self.move_words(source, (left, keep), (right, 0), over);
        }
        else
        {
            let over = keep.saturating_sub(held);
            self.move_words(source, (right, 0), (left, held), over);
            if let Some(words) = self.words_mut(source, right)
            {
                words.rotate_left(over);
            }
        }
        // The right one starts at another key now, which its parent's entry has.
        let first = self
            .words(source, right)
            .and_then(|words| words.first().copied());
        if let Some(first) = first
            && let Some(word) = self
                .words_mut(source, parent)
                .and_then(|words| words.get_mut(second))
        {
            *word = entry(first >> VALUE_BITS, right);
        }
        false
    }

    /// Move `count` words from a node and position to another node's position,
    /// leaving [`EMPTY`] behind.
    fn move_words<S: PageSource>(
        &self,
        source: &mut S,
        from: (u32, usize),
        to: (u32, usize),
        count: usize,
    )
    {
        let mut buffer = [EMPTY; MOVE_WORDS];
        let mut done: usize = 0;
        while done < count
        {
            let step = count.saturating_sub(done).min(MOVE_WORDS);
            let part = |start: usize| {
                let first = start.saturating_add(done);
                first..first.saturating_add(step)
            };
            let Some(chunk) = buffer.get_mut(..step)
            else
            {
                return;
            };
            if let Some(words) = self
                .words_mut(source, from.0)
                .and_then(|words| words.get_mut(part(from.1)))
            {
                chunk.copy_from_slice(words);
                words.fill(EMPTY);
            }
            if let Some(words) = self
                .words_mut(source, to.0)
                .and_then(|words| words.get_mut(part(to.1)))
            {
                words.copy_from_slice(chunk);
            }
            done = done.saturating_add(step);
        }
    }
}

impl Default for KeyIndex
{
    fn default() -> Self
    {
        Self::new()
    }
}

#[cfg(test)]
mod tests
{
    use std::cell::Cell;
    use std::collections::BTreeMap;

    use fs_session::page::{Page, PageStore};
    use fs_session::paged::test_source::BoxSource;

    use super::*;

    /// A small deterministic generator (xorshift64).
    struct Rng(u64);

    impl Rng
    {
        fn next(&mut self) -> u64
        {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: u64) -> u64
        {
            self.next() % n
        }
    }

    /// Check the shape of the subtree at `node`, `level` levels above the
    /// leaves, whose keys lie in `low..high`: entries sorted and in range,
    /// unused words at the end, and enough entries in every node but the root.
    /// Adds its entries to `out` and counts its nodes.
    fn walk(
        index: &KeyIndex,
        source: &BoxSource,
        (node, level): (u32, usize),
        (low, high): (u64, u64),
        out: &mut Vec<(u64, u32)>,
    ) -> usize
    {
        let words = index.words(source, node).expect("a node in use");
        let count = used(words);
        assert!(words[count..].iter().all(|&w| w == EMPTY));
        assert!(words[..count].is_sorted());
        let least = match (node == index.root, level)
        {
            (true, 0) => 0,
            (true, _) => 2,
            (false, _) => MIN_USED,
        };
        assert!(count >= least, "node {node} holds {count}");
        let keys: Vec<u64> = words[..count].iter().map(|w| w >> VALUE_BITS).collect();
        if level == 0
        {
            assert!(keys.iter().all(|k| (low..high).contains(k)));
            out.extend(keys.iter().copied().zip(words.iter().map(|&w| value_of(w))));
            return 1;
        }
        assert_eq!(keys[0], low, "the first child starts there");
        let mut nodes = 1;
        for (i, &word) in words[..count].iter().enumerate()
        {
            let from = if i == 0 { low } else { keys[i] };
            let to = keys.get(i + 1).copied().unwrap_or(high);
            nodes += walk(index, source, (value_of(word), level - 1), (from, to), out);
        }
        nodes
    }

    /// Check the whole tree against `model`, and that every page held is in
    /// use, on the free list, or taken ahead. Returns the nodes in use.
    fn check(index: &KeyIndex, source: &BoxSource, model: &BTreeMap<u64, u32>) -> usize
    {
        let mut entries = Vec::new();
        let nodes = if index.height == 0
        {
            0
        }
        else
        {
            let root = (index.root, index.height - 1);
            walk(index, source, root, (0, 1 << KEY_BITS), &mut entries)
        };
        assert!(
            entries
                .iter()
                .copied()
                .eq(model.iter().map(|(&k, &v)| (k, v)))
        );
        assert_eq!(index.len(), model.len());
        assert_eq!(index.is_empty(), model.is_empty());
        assert_eq!(nodes + index.free_len, index.made);
        assert_eq!(index.pages_held(), source.held());
        // From each key, one past it, and both ends of the keys: the next one
        // up, the one that starts the next leaf among them.
        let ends = [0, (1 << KEY_BITS) - 1, 1 << KEY_BITS];
        let starts = model.keys().flat_map(|&k| [k, k + 1]).chain(ends);
        for from in starts
        {
            let next = model.range(from..).next().map(|(&k, &v)| (k, v));
            assert_eq!(index.first_from(source, from), next, "from {from}");
        }
        nodes
    }

    #[test]
    fn not_above_counts_as_a_scan_does()
    {
        for len in (0..40).chain([FANOUT - 1, FANOUT])
        {
            let words: Vec<u64> = (0..len as u64).map(|i| i * 2 + 1).collect();
            for bound in 0..=(len as u64 * 2 + 1)
            {
                let scan = words.iter().filter(|&&w| w <= bound).count();
                assert_eq!(not_above(&words, bound), scan, "{len} words, bound {bound}");
            }
        }
        assert_eq!(not_above(&[EMPTY; FANOUT], EMPTY - 1), 0);
    }

    #[test]
    fn the_extreme_keys_and_values_are_told_from_an_unused_word()
    {
        let (mut index, mut source) = (KeyIndex::new(), BoxSource::new());
        let top = (1 << KEY_BITS) - 1;
        assert_eq!(index.get(&source, top), None);
        for (key, value) in [(top, MAX_VALUE), (0, 0), (top - 1, 0), (1, MAX_VALUE)]
        {
            assert!(index.insert(&mut source, key, value));
            assert_eq!(index.get(&source, key), Some(value));
        }
        assert_eq!(index.get(&source, 2), None);
        // Out of range, or already there: refused with nothing changed.
        assert!(!index.insert(&mut source, top + 1, 0));
        assert!(!index.insert(&mut source, 5, MAX_VALUE + 1));
        assert!(!index.insert(&mut source, 0, 9));
        assert_eq!(index.get(&source, top + 1), None);
        assert_eq!(index.remove(&mut source, top + 1), None);
        assert_eq!(index.get(&source, 0), Some(0));
        assert_eq!(index.remove(&mut source, top), Some(MAX_VALUE));
        assert_eq!(index.get(&source, top), None);
        assert_eq!(index.len(), 3);
    }

    #[test]
    fn it_agrees_with_an_ordered_map_through_growth_and_removal()
    {
        // Phases that mostly insert, then mostly remove, over keys in random,
        // ascending and descending order: splits, merges, a taller tree and a
        // shorter one.
        let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
        for order in 0..3u32
        {
            let (mut index, mut source) = (KeyIndex::new(), BoxSource::new());
            let mut model = BTreeMap::new();
            let mut tallest = 0;
            for step in 0..60_000u64
            {
                let growing = step < 25_000 || (40_000..45_000).contains(&step);
                if rng.below(8) < if growing { 7 } else { 1 }
                {
                    let key = match order
                    {
                        0 => rng.below(1 << KEY_BITS),
                        1 => step,
                        _ => (1 << KEY_BITS) - 1 - step,
                    };
                    let value = u32::try_from(step).unwrap();
                    let new = !model.contains_key(&key);
                    assert_eq!(index.insert(&mut source, key, value), new);
                    model.entry(key).or_insert(value);
                }
                else
                {
                    let from = rng.below(1 << KEY_BITS);
                    let near = model.range(from..).next().or_else(|| model.iter().next());
                    if let Some((&key, &value)) = near
                    {
                        assert_eq!(index.remove(&mut source, key), Some(value));
                        assert_eq!(index.remove(&mut source, key), None);
                        model.remove(&key);
                    }
                }
                tallest = tallest.max(index.height);
                if step % 997 == 0
                {
                    check(&index, &source, &model);
                }
            }
            check(&index, &source, &model);
            assert_eq!(tallest, 2);
            for (&key, &value) in &model
            {
                assert_eq!(index.get(&source, key), Some(value));
            }
            while let Some((key, value)) = model.pop_first()
            {
                assert_eq!(index.remove(&mut source, key), Some(value));
            }
            assert_eq!(check(&index, &source, &model), 1, "one empty root is left");
            assert_eq!(index.height, 1);
        }
    }

    /// A source that counts the pages read through it.
    struct Counting
    {
        inner: BoxSource,
        reads: Cell<usize>,
    }

    impl PageStore for Counting
    {
        fn page(&self, no: u32) -> Option<&Page>
        {
            self.reads.set(self.reads.get() + 1);
            self.inner.page(no)
        }

        fn page_mut(&mut self, no: u32) -> Option<&mut Page>
        {
            self.inner.page_mut(no)
        }
    }

    impl PageSource for Counting
    {
        fn take(&mut self) -> Option<u32>
        {
            self.inner.take()
        }

        fn give(&mut self, no: u32)
        {
            self.inner.give(no);
        }
    }

    #[test]
    fn every_lookup_at_one_height_reads_as_many_pages()
    {
        let mut index = KeyIndex::new();
        let mut source = Counting {
            inner: BoxSource::new(),
            reads: Cell::new(0),
        };
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        let mut keys = Vec::new();
        // The reads of a lookup at each height, whichever key it is, present
        // or not, and however many the index holds then.
        let mut cost = BTreeMap::new();
        for _ in 0..4_000
        {
            let key = rng.below(1 << KEY_BITS);
            if index.insert(&mut source, key, 1)
            {
                keys.push(key);
            }
            for key in [keys[0], key, rng.below(1 << KEY_BITS), 0]
            {
                source.reads.set(0);
                let _ = index.get(&source, key);
                let reads = source.reads.get();
                assert_eq!(*cost.entry(index.height).or_insert(reads), reads);
            }
        }
        assert_eq!(cost.into_iter().collect::<Vec<_>>(), [(1, 3), (2, 6)]);
    }

    #[test]
    fn a_third_level_holds_and_goes()
    {
        // Ascending keys leave each leaf half full, so this passes the
        // FANOUT * SPLIT_AT keys a tree of two levels then holds.
        let (mut index, mut source) = (KeyIndex::new(), BoxSource::new());
        let count = (FANOUT * SPLIT_AT + 2 * FANOUT) as u64;
        let mut model = BTreeMap::new();
        for key in 0..count
        {
            let value = u32::try_from(key).unwrap();
            assert!(index.insert(&mut source, key * 3, value));
            model.insert(key * 3, value);
        }
        assert_eq!(index.height, 3);
        check(&index, &source, &model);
        for key in 0..count
        {
            assert_eq!(index.get(&source, key * 3), model.get(&(key * 3)).copied());
            assert_eq!(index.get(&source, key * 3 + 1), None);
        }
        for key in (0..count).filter(|k| k % 100 != 0)
        {
            assert_eq!(index.remove(&mut source, key * 3), model.remove(&(key * 3)));
        }
        check(&index, &source, &model);
        assert_eq!(index.height, 2);
    }

    #[test]
    fn a_node_thinned_between_full_ones_is_filled_from_them()
    {
        // Four leaves, the first and the third full and so too large to merge
        // with: the second one emptied, from either end, then the last, which
        // has a neighbour before it alone.
        for from_the_end in [false, true]
        {
            let (mut index, mut source) = (KeyIndex::new(), BoxSource::new());
            let mut model = BTreeMap::new();
            let add =
                |index: &mut KeyIndex, source: &mut BoxSource, model: &mut BTreeMap<_, _>, key| {
                    assert!(index.insert(source, key, 1));
                    model.insert(key, 1);
                };
            // Every tenth key, in order, leaves the first two half full and the
            // last full; the keys between then fill the first, and split the
            // last into a full third and a half full fourth.
            let half = MIN_USED as u64;
            for i in 0..4 * half
            {
                add(&mut index, &mut source, &mut model, i * 10);
            }
            for i in (0..half).chain(2 * half..3 * half)
            {
                add(&mut index, &mut source, &mut model, i * 10 + 5);
            }
            check(&index, &source, &model);
            for thinned in [half..2 * half, 3 * half..4 * half]
            {
                let mut keys: Vec<u64> = thinned.map(|i| i * 10).collect();
                if from_the_end
                {
                    keys.reverse();
                }
                for key in keys
                {
                    assert_eq!(index.remove(&mut source, key), model.remove(&key));
                    check(&index, &source, &model);
                }
            }
        }
    }

    #[test]
    fn nodes_brought_together_by_a_merge_above_them_are_not_thin()
    {
        // At three levels, cut the leaves of one node above them down to a key
        // each, then those of the next, round after round: with no minimum, the
        // merge of two such nodes would leave their thin leaves side by side.
        let (mut index, mut source) = (KeyIndex::new(), BoxSource::new());
        let mut model = BTreeMap::new();
        let count = (3 * SPLIT_AT * SPLIT_AT + FANOUT) as u64;
        for key in 0..count
        {
            assert!(index.insert(&mut source, key, 1));
            model.insert(key, 1);
        }
        assert_eq!(index.height, 3);
        let span = (SPLIT_AT * SPLIT_AT) as u64;
        for part in [1, 2, 0]
        {
            for key in (part * span..(part + 1) * span).filter(|k| k % 200 != 0)
            {
                assert_eq!(index.remove(&mut source, key), model.remove(&key));
                if key % 1_999 == 0
                {
                    check(&index, &source, &model);
                }
            }
            check(&index, &source, &model);
        }
    }

    #[test]
    fn a_full_index_refuses_an_entry()
    {
        let (mut index, mut source) = (KeyIndex::new(), BoxSource::new());
        assert!(index.insert(&mut source, 1, 1));
        index.len = MAX_LEN;
        assert!(!index.reserve(&mut source));
        assert!(!index.insert(&mut source, 2, 1));
        assert_eq!(index.get(&source, 2), None);
    }

    #[test]
    fn an_insert_after_a_reserve_takes_no_page()
    {
        for descending in [false, true]
        {
            let (mut index, mut source) = (KeyIndex::new(), BoxSource::new());
            for i in 0..3_000u64
            {
                let key = if descending { 3_000 - i } else { i };
                assert!(index.reserve(&mut source));
                let taken = source.taken;
                assert!(index.insert(&mut source, key, 1));
                assert_eq!(source.taken, taken, "insert {i}");
            }
        }
    }

    #[test]
    fn a_refused_page_changes_no_entry()
    {
        let (mut index, mut source) = (KeyIndex::new(), BoxSource::with_limit(5));
        let mut model = BTreeMap::new();
        let mut key = 0;
        while index.insert(&mut source, key, 7)
        {
            model.insert(key, 7);
            key += 1;
            assert!(key < 1_000_000, "the source never refused");
        }
        assert!(model.len() > FANOUT);
        assert!(!index.reserve(&mut source));
        check(&index, &source, &model);
        source.limit = usize::MAX;
        assert!(index.insert(&mut source, key, 7));
        model.insert(key, 7);
        check(&index, &source, &model);
    }

    #[test]
    fn keys_chosen_to_leave_thin_nodes_do_not_keep_pages()
    {
        // Ascending runs, each cut down to its first key before the next: with
        // no minimum, every run would leave a node of its own for one key.
        let (mut index, mut source) = (KeyIndex::new(), BoxSource::new());
        let mut model = BTreeMap::new();
        for run in 0..200u64
        {
            let keys = run * 1_000..run * 1_000 + 600;
            for key in keys.clone()
            {
                assert!(index.insert(&mut source, key, 1));
            }
            for key in keys.skip(1)
            {
                assert_eq!(index.remove(&mut source, key), Some(1));
            }
            model.insert(run * 1_000, 1);
        }
        assert_eq!(
            check(&index, &source, &model),
            1,
            "200 keys fit in one node"
        );
        // 800 keys at most were live at once: four leaves, a root over them, the
        // three nodes taken ahead, and the directory and top pages.
        assert!(index.pages_held() <= 10, "{}", index.pages_held());
    }
}
