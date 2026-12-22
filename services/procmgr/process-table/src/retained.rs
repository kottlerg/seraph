// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/retained.rs

//! Which verified bodies of app executables procmgr retains between creates
//! (services/procmgr/README.md § Image Sharing, Retained bodies).
//!
//! [`RetainedBodies`] is the policy alone, over any body type: what a create
//! may take and add, the bound on the pages held
//! ([`RETAINED_PAGES_MAX`]), the order bodies are evicted in, and the stop
//! while memmgr reports a memory shortage. It never drops a body itself: every
//! body that leaves the table is returned, so its holder can drop it, which
//! makes IPC calls, with the table's lock released.

use alloc::vec::Vec;

use crate::image_share::{ImageKey, Sharing};

/// Pages of the bodies retained at once, those of running programs among
/// them (docs/limits.md): 8 MiB.
pub const RETAINED_PAGES_MAX: u64 = 2048;

/// One retained body.
#[derive(Debug)]
struct Entry<B>
{
    key: ImageKey,
    pages: u64,
    body: B,
}

/// What [`RetainedBodies::offer`] did with a body.
#[derive(Debug, PartialEq, Eq)]
pub enum Offer<B>
{
    /// The body is retained.
    Kept,
    /// The table has no room for the body yet: this one, the least recently
    /// used, left it. The caller drops it with the table's lock released and
    /// offers again.
    Evicted(B),
    /// The body is not retained ([`RetainedBodies::wants`]), or the table
    /// cannot grow.
    Refused,
}

/// The retained bodies, least recently used first, under a bound on their
/// pages. A table retains nothing until [`Self::resume`].
#[derive(Debug)]
pub struct RetainedBodies<B>
{
    entries: Vec<Entry<B>>,
    /// The sum of the entries' pages, at most [`RETAINED_PAGES_MAX`].
    pages: u64,
    retaining: bool,
}

impl<B> RetainedBodies<B>
{
    /// An empty table that retains nothing yet.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            entries: Vec::new(),
            pages: 0,
            retaining: false,
        }
    }

    /// Take bodies from now on: memmgr's level is normal.
    pub fn resume(&mut self)
    {
        self.retaining = true;
    }

    /// Take no body from now on: memmgr's level is below normal, or procmgr
    /// cannot learn it. The bodies held stay until [`Self::pop`] takes them.
    pub fn suspend(&mut self)
    {
        self.retaining = false;
    }

    /// The pages of the bodies held.
    #[must_use]
    pub fn pages(&self) -> u64
    {
        self.pages
    }

    /// The body of `key` for a create of `sharing`, now the most recently
    /// used, or `None` when the table holds none. A private create is given
    /// none, whatever the table holds.
    pub fn get(&mut self, key: &ImageKey, sharing: Sharing) -> Option<B>
    where
        B: Clone,
    {
        if sharing == Sharing::Private
        {
            return None;
        }
        let at = self.entries.iter().position(|e| e.key == *key)?;
        let used = self.entries.get_mut(at..)?;
        used.rotate_left(1);
        used.last().map(|e| e.body.clone())
    }

    /// Whether a body of `key`, `pages` pages long, read by a create of
    /// `sharing`, is one the table would retain: not a private create's, nor
    /// one past the whole bound, nor one it holds, nor any while it retains
    /// none.
    #[must_use]
    pub fn wants(&self, key: &ImageKey, sharing: Sharing, pages: u64) -> bool
    {
        self.retaining
            && sharing == Sharing::Shared
            && pages != 0
            && pages <= RETAINED_PAGES_MAX
            && !self.entries.iter().any(|e| e.key == *key)
    }

    /// Retain `body`, the `pages`-page body of `key` read by a create of
    /// `sharing`, as the most recently used, if the table wants it
    /// ([`Self::wants`]) and has room; else evict one body, or refuse. A body
    /// refused evicts none.
    pub fn offer(&mut self, key: &ImageKey, sharing: Sharing, pages: u64, body: &B) -> Offer<B>
    where
        B: Clone,
    {
        if !self.wants(key, sharing, pages) || self.entries.try_reserve(1).is_err()
        {
            return Offer::Refused;
        }
        if self.pages.saturating_add(pages) > RETAINED_PAGES_MAX
        {
            // A table over its bound with this body holds one: the body alone
            // is within the bound.
            return self.pop().map_or(Offer::Refused, Offer::Evicted);
        }
        self.pages = self.pages.saturating_add(pages);
        self.entries.push(Entry {
            key: *key,
            pages,
            body: body.clone(),
        });
        Offer::Kept
    }

    /// Take the least recently used body out of the table, or `None` when it
    /// is empty. Allocates nothing.
    pub fn pop(&mut self) -> Option<B>
    {
        if self.entries.is_empty()
        {
            return None;
        }
        let entry = self.entries.remove(0);
        self.pages = self.pages.saturating_sub(entry.pages);
        Some(entry.body)
    }
}

impl<B> Default for RetainedBodies<B>
{
    fn default() -> Self
    {
        Self::new()
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use std::sync::Arc;

    fn key(byte: u8) -> ImageKey
    {
        ImageKey {
            hash: [byte; 64],
            len: 100,
        }
    }

    fn retaining() -> RetainedBodies<Arc<u8>>
    {
        let mut table = RetainedBodies::new();
        table.resume();
        table
    }

    /// Offer body `byte` of `pages` pages until it is kept or refused: the
    /// bodies evicted for it, or `None` for a refusal.
    fn keep(table: &mut RetainedBodies<Arc<u8>>, byte: u8, pages: u64) -> Option<Vec<u8>>
    {
        let mut evicted = Vec::new();
        loop
        {
            let offer = table.offer(&key(byte), Sharing::Shared, pages, &Arc::new(byte));
            assert!(
                table.pages() <= RETAINED_PAGES_MAX,
                "the bound holds at every step"
            );
            match offer
            {
                Offer::Kept => return Some(evicted),
                Offer::Evicted(body) => evicted.push(*body),
                Offer::Refused => return None,
            }
        }
    }

    fn holds(table: &mut RetainedBodies<Arc<u8>>, byte: u8) -> bool
    {
        table.get(&key(byte), Sharing::Shared).is_some()
    }

    #[test]
    fn a_body_is_found_by_its_hash_and_its_length()
    {
        let mut table = retaining();
        assert_eq!(keep(&mut table, 1, 7), Some(vec![]));
        assert_eq!(table.get(&key(1), Sharing::Shared).as_deref(), Some(&1));
        assert_eq!(table.get(&key(2), Sharing::Shared), None);
        let longer = ImageKey { len: 101, ..key(1) };
        assert_eq!(table.get(&longer, Sharing::Shared), None);
    }

    #[test]
    fn a_private_create_neither_takes_nor_adds_a_body()
    {
        let mut table = retaining();
        let body = Arc::new(1);
        assert!(!table.wants(&key(1), Sharing::Private, 7));
        assert_eq!(
            table.offer(&key(1), Sharing::Private, 7, &body),
            Offer::Refused
        );
        assert_eq!(table.pages(), 0);
        assert_eq!(keep(&mut table, 1, 7), Some(vec![]));
        assert_eq!(table.get(&key(1), Sharing::Private), None);
    }

    #[test]
    fn a_private_miss_leaves_the_eviction_order_alone()
    {
        let mut table = retaining();
        keep(&mut table, 1, 1024);
        keep(&mut table, 2, 1024);
        assert_eq!(table.get(&key(1), Sharing::Private), None);
        assert_eq!(keep(&mut table, 3, 1024), Some(vec![1]));
    }

    #[test]
    fn the_least_recently_used_body_goes_first_and_a_hit_renews_one()
    {
        let mut table = retaining();
        for byte in 1..=4
        {
            assert_eq!(keep(&mut table, byte, 512), Some(vec![]));
        }
        assert_eq!(table.pages(), RETAINED_PAGES_MAX);
        assert!(holds(&mut table, 1));
        assert_eq!(keep(&mut table, 5, 1024), Some(vec![2, 3]));
        for (byte, held) in [(1, true), (2, false), (3, false), (4, true), (5, true)]
        {
            assert_eq!(holds(&mut table, byte), held, "body {byte}");
        }
        assert_eq!(table.pages(), RETAINED_PAGES_MAX);
    }

    #[test]
    fn a_body_past_the_bound_is_refused_and_evicts_none()
    {
        let mut table = retaining();
        keep(&mut table, 1, 7);
        assert_eq!(keep(&mut table, 2, RETAINED_PAGES_MAX + 1), None);
        assert_eq!(keep(&mut table, 2, u64::MAX), None);
        assert_eq!(keep(&mut table, 2, 0), None);
        assert!(holds(&mut table, 1));
        assert_eq!(keep(&mut table, 2, RETAINED_PAGES_MAX), Some(vec![1]));
    }

    #[test]
    fn a_second_body_of_one_key_is_refused_and_evicts_none()
    {
        let mut table = retaining();
        keep(&mut table, 1, 2000);
        assert!(!table.wants(&key(1), Sharing::Shared, 2000));
        assert_eq!(keep(&mut table, 1, 2000), None);
        assert_eq!(table.pages(), 2000);
    }

    #[test]
    fn a_body_in_use_outlives_its_eviction_and_is_never_lent_mutably()
    {
        let mut table = retaining();
        keep(&mut table, 1, RETAINED_PAGES_MAX);
        let mut used = table.get(&key(1), Sharing::Shared).expect("held");
        // The table and the create hold one body between them, so neither can
        // borrow it mutably.
        assert_eq!(Arc::get_mut(&mut used), None);
        assert_eq!(keep(&mut table, 2, 1), Some(vec![1]));
        assert_eq!(*used, 1);
    }

    #[test]
    fn a_release_empties_the_table_and_none_is_added_until_it_retains_again()
    {
        let mut table = retaining();
        keep(&mut table, 1, 7);
        keep(&mut table, 2, 8);
        table.suspend();
        // A create that read its body before the shortage adds none behind it.
        assert_eq!(keep(&mut table, 3, 9), None);
        assert_eq!(table.pop().as_deref(), Some(&1));
        assert_eq!(table.pages(), 8);
        assert_eq!(table.pop().as_deref(), Some(&2));
        assert_eq!(table.pop(), None);
        assert_eq!(table.pages(), 0);
        assert_eq!(keep(&mut table, 3, 9), None);
        table.resume();
        assert_eq!(keep(&mut table, 3, 9), Some(vec![]));
    }

    #[test]
    fn a_new_table_retains_nothing()
    {
        let mut table = RetainedBodies::new();
        assert_eq!(keep(&mut table, 1, 1), None);
    }
}
