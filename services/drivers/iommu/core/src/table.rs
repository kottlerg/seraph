// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/iommu/core/src/table.rs

//! The page store every family's translation structures are built in.
//!
//! A family's tables (VT-d's root, context, and second-level tables; the
//! RISC-V IOMMU's device directory, first-stage tables, and queues) are 4 KiB
//! pages of 64-bit words that a unit reads by physical address. The family's
//! walks run over a [`TableStore`]: the driver backs it with memmgr frames
//! mapped into its own address space (the `iommu-store` crate), and the host
//! tests back it with heap pages.

/// 64-bit words in one table page, a 4 KiB page.
pub const TABLE_WORDS: usize = 512;

/// A source of zeroed table pages.
pub trait TableStore
{
    /// A new zeroed table page: its physical address, or `None` when no
    /// memory is left.
    fn alloc(&mut self) -> Option<u64>;
    /// The words of the table page at `phys`, which `alloc` returned.
    fn table(&mut self, phys: u64) -> &mut [u64; TABLE_WORDS];
    /// Word `index` of the table page at `phys` was just written. A store
    /// backing a unit's tables orders the write before every later one here,
    /// so a unit never sees a parent entry before the table it points at, and
    /// flushes it to memory when the unit does not snoop the caches. Does
    /// nothing by default.
    fn written(&mut self, phys: u64, index: usize)
    {
        let _ = (phys, index);
    }
}

/// Store `value` to word `index` of the table page `phys`, which a unit may
/// be reading, as one volatile 64-bit store, and report it
/// ([`TableStore::written`]). `None`, and nothing stored, for a word past the
/// page.
#[must_use]
pub fn store_word(store: &mut impl TableStore, phys: u64, index: usize, value: u64) -> Option<()>
{
    let word = store.table(phys).get_mut(index)?;
    // SAFETY: `word` is a word of the table page the store lends exclusively.
    unsafe { core::ptr::write_volatile(word, value) };
    store.written(phys, index);
    Some(())
}

/// Make the entry whose first word, the one holding its valid (present) bit,
/// is word `index` of the table page `phys` not valid, by a store of 0 to that
/// word alone. The caller then invalidates each unit's cached copy.
///
/// The entry's other words stay as they were. A unit may have read the first
/// word valid and be about to read the others, until an invalidation of the
/// entry completes, and would take a cleared one for part of a valid entry
/// ([`anchor`](crate::anchor)); beside a clear valid bit it reads none of
/// them. So an entry not valid is told by its valid bit, never by its words
/// being 0, and whatever fills it writes every word.
///
/// `None`, and nothing stored, for a word past the page.
#[must_use]
pub fn clear_entry(store: &mut impl TableStore, phys: u64, index: usize) -> Option<()>
{
    store_word(store, phys, index, 0)
}

#[cfg(test)]
mod tests
{
    use alloc::vec::Vec;

    use super::*;

    /// One table page, and every word the code under test reports written.
    struct Page
    {
        words: [u64; TABLE_WORDS],
        written: Vec<usize>,
    }

    impl TableStore for Page
    {
        fn alloc(&mut self) -> Option<u64>
        {
            None
        }

        fn table(&mut self, _phys: u64) -> &mut [u64; TABLE_WORDS]
        {
            &mut self.words
        }

        fn written(&mut self, _phys: u64, index: usize)
        {
            self.written.push(index);
        }
    }

    // Defect caught: a clear that also zeroes the entry's other words, which a
    // unit that read the valid word already takes for a valid entry's.
    #[test]
    fn a_cleared_entry_keeps_every_word_but_its_first()
    {
        let mut page = Page {
            words: [7; TABLE_WORDS],
            written: Vec::new(),
        };
        assert_eq!(clear_entry(&mut page, 0, 8), Some(()));
        assert_eq!(page.written, [8]);
        let mut kept = [7; TABLE_WORDS];
        kept[8] = 0;
        assert_eq!(page.words, kept);
        assert_eq!(clear_entry(&mut page, 0, TABLE_WORDS), None);
        assert_eq!(page.written, [8]);
    }
}
