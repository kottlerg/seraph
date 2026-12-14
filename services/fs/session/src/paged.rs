// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/session/src/paged.rs

//! Arrays of fixed-width records kept in pages a caller grants one at a time,
//! so a table that grows with what clients do takes no heap of its own.
//!
//! A [`PageSource`] hands out zeroed pages ([`crate::page::Page`])
//! by number and takes them back; a filesystem driver backs it with one-page
//! memmgr grants charged to a node of its choosing (the fat driver's,
//! services/fs/fat/docs/storage-layout.md § Components), and a host test
//! with boxed pages ([`test_source::BoxSource`]). The source keeps [`SOURCE_WORDS`] words at the head of
//! each page for itself (what it needs to give the page back); the array uses the
//! rest. A [`PagedWords`] places record `i` in data page `i / per_page`, and
//! finds that page through a directory of two levels: a top page listing
//! directory pages, each listing [`DIR_ENTRIES`] data pages. So the array's
//! own state is a few words, and every word that grows with it lies in source
//! pages. [`PagedU32`] packs two
//! `u32`s in a word over it. Neither holds an address or any `unsafe`: a page
//! is reached only through the source's [`PageStore`].
//!
//! A source page is never given back implicitly: the owner shrinks the array
//! with the source ([`PagedWords::shrink`]) before it drops it.

use crate::page::{PAGE_WORDS, PageStore};

/// Words at the head of every page a [`PageSource`] hands out that are the
/// source's own: no array reads or writes them.
pub const SOURCE_WORDS: usize = 2;

/// Words of a page an array places records in.
pub const USE_WORDS: usize = PAGE_WORDS - SOURCE_WORDS;

/// Data pages one directory page lists: two `u32` page numbers a word.
pub const DIR_ENTRIES: usize = USE_WORDS * 2;

/// Most data pages one array holds: the top page lists [`DIR_ENTRIES`]
/// directory pages, each listing as many data pages; about 4 GiB of records.
pub const MAX_DATA_PAGES: usize = DIR_ENTRIES * DIR_ENTRIES;

/// No page: the top of an array that holds none.
const NO_PAGE: u32 = u32::MAX;

/// The pages an array is kept in: a [`PageStore`] that also hands pages out
/// and takes them back.
pub trait PageSource: PageStore
{
    /// A page of the source's, mapped, every word past [`SOURCE_WORDS`]
    /// zero; its number. `None` when no page can be had (the source's memory
    /// refused it): the array then stays as it was.
    fn take(&mut self) -> Option<u32>;

    /// Give back page `no`, which [`Self::take`] handed out; the caller
    /// reaches it no more.
    fn give(&mut self, no: u32);
}

/// An array of records of a fixed number of words, in pages of a
/// [`PageSource`] the caller passes to each call. See the module docs.
pub struct PagedWords
{
    /// Words of one record.
    width: usize,
    /// Records one data page holds.
    per_page: usize,
    /// Data pages held.
    pages: usize,
    /// The top page, listing the directory pages; [`NO_PAGE`] while no data
    /// page is held.
    top: u32,
}

/// Entry `e` of directory or top page `page`: two `u32` page numbers a word.
fn entry<S: PageStore>(store: &S, page: u32, e: usize) -> Option<u32>
{
    let word = *store.page(page)?.0.get(SOURCE_WORDS.checked_add(e >> 1)?)?;
    u32::try_from((word >> ((e & 1) << 5)) & u64::from(u32::MAX)).ok()
}

/// Set entry `e` of directory or top page `page` to `no`; `false` when the
/// page is not mapped.
fn set_entry<S: PageStore>(store: &mut S, page: u32, e: usize, no: u32) -> bool
{
    let Some(word) = SOURCE_WORDS
        .checked_add(e >> 1)
        .and_then(|w| store.page_mut(page)?.0.get_mut(w))
    else
    {
        return false;
    };
    let shift = (e & 1) << 5;
    *word = (*word & !(u64::from(u32::MAX) << shift)) | (u64::from(no) << shift);
    true
}

impl PagedWords
{
    /// An empty array of records of `width` words, at least 1 and at most
    /// [`USE_WORDS`] (a wider width is taken as [`USE_WORDS`]). Holds no page.
    #[must_use]
    pub const fn new(width: usize) -> Self
    {
        let width = if width == 0
        {
            1
        }
        else if width > USE_WORDS
        {
            USE_WORDS
        }
        else
        {
            width
        };
        Self {
            width,
            per_page: match USE_WORDS.checked_div(width)
            {
                Some(n) => n,
                None => USE_WORDS,
            },
            pages: 0,
            top: NO_PAGE,
        }
    }

    /// Records the pages held can hold.
    #[must_use]
    pub const fn capacity(&self) -> usize
    {
        self.pages.saturating_mul(self.per_page)
    }

    /// Data pages held.
    #[must_use]
    pub const fn data_pages(&self) -> usize
    {
        self.pages
    }

    /// Pages held, the directory and top pages included.
    #[must_use]
    pub const fn pages_held(&self) -> usize
    {
        let top = if self.pages == 0 { 0 } else { 1 };
        self.pages
            .saturating_add(self.pages.div_ceil(DIR_ENTRIES))
            .saturating_add(top)
    }

    /// The words of record `i`, when the pages held reach it.
    #[must_use]
    pub fn record<'a, S: PageStore>(&self, store: &'a S, i: usize) -> Option<&'a [u64]>
    {
        let (no, first) = self.place(store, i)?;
        store.page(no)?.0.get(first..first.checked_add(self.width)?)
    }

    /// Mutable access to the words of record `i`; `None` as [`Self::record`].
    pub fn record_mut<'a, S: PageStore>(&self, store: &'a mut S, i: usize)
    -> Option<&'a mut [u64]>
    {
        let (no, first) = self.place(store, i)?;
        store
            .page_mut(no)?
            .0
            .get_mut(first..first.checked_add(self.width)?)
    }

    /// Take pages until the array holds at least `records` records. `false`
    /// when a page cannot be had or the array would pass [`MAX_DATA_PAGES`];
    /// the pages taken before the refusal stay held, so the capacity only
    /// grows. Every record a new page holds is zero.
    pub fn grow<S: PageSource>(&mut self, source: &mut S, records: usize) -> bool
    {
        while self.capacity() < records
        {
            if !self.add_page(source)
            {
                return false;
            }
        }
        true
    }

    /// Give back the data pages, and the directory and top pages left empty,
    /// past those that hold the first `records` records. The records kept
    /// keep their words.
    pub fn shrink<S: PageSource>(&mut self, source: &mut S, records: usize)
    {
        let keep = records.div_ceil(self.per_page);
        while self.pages > keep
        {
            let last = self.pages.saturating_sub(1);
            if let Some(no) = self.data_page(source, last)
            {
                source.give(no);
            }
            if last.is_multiple_of(DIR_ENTRIES)
                && let Some(dir) = entry(source, self.top, last / DIR_ENTRIES)
            {
                source.give(dir);
            }
            self.pages = last;
            if last == 0
            {
                source.give(self.top);
                self.top = NO_PAGE;
            }
        }
    }

    /// Add one data page, and the directory page, and the top page, it
    /// starts. On a refusal every page this call took goes back.
    fn add_page<S: PageSource>(&mut self, source: &mut S) -> bool
    {
        if self.pages >= MAX_DATA_PAGES
        {
            return false;
        }
        let (d, e) = (self.pages / DIR_ENTRIES, self.pages % DIR_ENTRIES);
        let mut taken: [Option<u32>; 2] = [None, None];
        let give_back = |source: &mut S, taken: [Option<u32>; 2]| {
            for no in taken.into_iter().flatten()
            {
                source.give(no);
            }
        };
        let top = if self.top == NO_PAGE
        {
            let Some(no) = source.take()
            else
            {
                return false;
            };
            taken[0] = Some(no);
            no
        }
        else
        {
            self.top
        };
        let dir = if e == 0
        {
            source.take()
        }
        else
        {
            entry(source, top, d)
        };
        let Some(dir) = dir
        else
        {
            give_back(source, taken);
            return false;
        };
        if e == 0
        {
            taken[1] = Some(dir);
        }
        let Some(no) = source.take()
        else
        {
            give_back(source, taken);
            return false;
        };
        if !set_entry(source, dir, e, no) || (e == 0 && !set_entry(source, top, d, dir))
        {
            source.give(no);
            give_back(source, taken);
            return false;
        }
        self.top = top;
        self.pages = self.pages.saturating_add(1);
        true
    }

    /// The number of data page `page`, when held.
    fn data_page<S: PageStore>(&self, store: &S, page: usize) -> Option<u32>
    {
        if page >= self.pages
        {
            return None;
        }
        let dir = entry(store, self.top, page / DIR_ENTRIES)?;
        entry(store, dir, page % DIR_ENTRIES)
    }

    /// The page and the first word of record `i`.
    fn place<S: PageStore>(&self, store: &S, i: usize) -> Option<(u32, usize)>
    {
        let no = self.data_page(store, i.checked_div(self.per_page)?)?;
        let at = i.checked_rem(self.per_page)?.checked_mul(self.width)?;
        Some((no, SOURCE_WORDS.checked_add(at)?))
    }
}

/// An array of `u32`s, two to a word, over a [`PagedWords`]. A new element
/// is zero.
pub struct PagedU32(PagedWords);

impl PagedU32
{
    /// An empty array. Holds no page.
    #[must_use]
    pub const fn new() -> Self
    {
        Self(PagedWords::new(1))
    }

    /// Elements the pages held can hold.
    #[must_use]
    pub const fn capacity(&self) -> usize
    {
        self.0.capacity().saturating_mul(2)
    }

    /// Pages held, the directory pages included.
    #[must_use]
    pub const fn pages_held(&self) -> usize
    {
        self.0.pages_held()
    }

    /// Element `i`, when the pages held reach it.
    #[must_use]
    pub fn get<S: PageStore>(&self, store: &S, i: usize) -> Option<u32>
    {
        let word = *self.0.record(store, i / 2)?.first()?;
        u32::try_from((word >> ((i & 1) << 5)) & u64::from(u32::MAX)).ok()
    }

    /// Set element `i` to `value`; `false` when the pages held do not reach it.
    pub fn set<S: PageStore>(&self, store: &mut S, i: usize, value: u32) -> bool
    {
        let Some(word) = self.0.record_mut(store, i / 2).and_then(|r| r.first_mut())
        else
        {
            return false;
        };
        let shift = (i & 1) << 5;
        *word = (*word & !(u64::from(u32::MAX) << shift)) | (u64::from(value) << shift);
        true
    }

    /// As [`PagedWords::grow`], for at least `elements` elements.
    pub fn grow<S: PageSource>(&mut self, source: &mut S, elements: usize) -> bool
    {
        self.0.grow(source, elements.div_ceil(2))
    }

    /// As [`PagedWords::shrink`], keeping the first `elements` elements.
    pub fn shrink<S: PageSource>(&mut self, source: &mut S, elements: usize)
    {
        self.0.shrink(source, elements.div_ceil(2));
    }
}

impl Default for PagedU32
{
    fn default() -> Self
    {
        Self::new()
    }
}

/// A host [`PageSource`] of boxed pages, with a bound on the pages it holds
/// at once past which it refuses, for the tests of every paged table: this
/// crate's, and, through the `test-source` feature, a driver crate's.
#[cfg(any(test, feature = "test-source"))]
pub mod test_source
{
    use std::collections::BTreeMap;

    use super::{PageSource, PageStore, SOURCE_WORDS};
    use crate::page::Page;

    /// Boxed pages by number. Writes a marker into each page's source words,
    /// and checks it at a give, so an array that writes them is caught.
    pub struct BoxSource
    {
        pages: BTreeMap<u32, Box<Page>>,
        next: u32,
        /// Pages held at most; a take past it is refused.
        pub limit: usize,
        /// Pages taken, over the source's life.
        pub taken: usize,
    }

    impl BoxSource
    {
        /// A source that refuses no take.
        #[must_use]
        pub fn new() -> Self
        {
            Self::with_limit(usize::MAX)
        }

        /// A source that holds at most `limit` pages at once.
        #[must_use]
        pub const fn with_limit(limit: usize) -> Self
        {
            Self {
                pages: BTreeMap::new(),
                next: 0,
                limit,
                taken: 0,
            }
        }

        /// Pages held.
        #[must_use]
        pub fn held(&self) -> usize
        {
            self.pages.len()
        }

        /// The marker written into the source words of page `no`.
        fn marker(no: u32) -> [u64; SOURCE_WORDS]
        {
            [0x5eed_0000 | u64::from(no), !u64::from(no)]
        }
    }

    impl Default for BoxSource
    {
        fn default() -> Self
        {
            Self::new()
        }
    }

    impl PageStore for BoxSource
    {
        fn page(&self, no: u32) -> Option<&Page>
        {
            self.pages.get(&no).map(|p| &**p)
        }

        fn page_mut(&mut self, no: u32) -> Option<&mut Page>
        {
            self.pages.get_mut(&no).map(|p| &mut **p)
        }
    }

    impl PageSource for BoxSource
    {
        fn take(&mut self) -> Option<u32>
        {
            if self.pages.len() >= self.limit
            {
                return None;
            }
            let no = self.next;
            self.next = self.next.checked_add(1)?;
            let mut page = Box::new(Page::zeroed());
            if let Some(words) = page.0.get_mut(..SOURCE_WORDS)
            {
                words.copy_from_slice(&Self::marker(no));
            }
            self.pages.insert(no, page);
            self.taken = self.taken.saturating_add(1);
            Some(no)
        }

        fn give(&mut self, no: u32)
        {
            let page = self.pages.remove(&no);
            assert!(page.is_some(), "a page the source handed out");
            assert_eq!(
                page.as_ref().and_then(|p| p.0.get(..SOURCE_WORDS)),
                Some(&Self::marker(no)[..]),
                "an array wrote the source words of page {no}"
            );
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::test_source::BoxSource;
    use super::*;

    #[test]
    fn records_land_in_their_pages_and_keep_their_words()
    {
        let mut src = BoxSource::new();
        let mut a = PagedWords::new(5);
        assert!(a.grow(&mut src, 1000));
        assert!(a.capacity() >= 1000);
        // 102 five-word records a page: 10 data pages, a directory page and
        // the top page.
        assert_eq!(a.data_pages(), 10);
        assert_eq!(src.held(), 12);
        for i in 0..1000usize
        {
            let w = u64::try_from(i).expect("small");
            let r = a.record_mut(&mut src, i).expect("held");
            assert_eq!(r, [0; 5], "a new record is zero");
            r.copy_from_slice(&[w, w + 1, w + 2, w + 3, w + 4]);
        }
        for i in 0..1000usize
        {
            let w = u64::try_from(i).expect("small");
            let r = a.record(&src, i).expect("held");
            assert_eq!(r, [w, w + 1, w + 2, w + 3, w + 4]);
        }
        assert!(a.record(&src, a.capacity()).is_none());
        a.shrink(&mut src, 0);
        assert_eq!(src.held(), 0);
    }

    #[test]
    fn a_refused_page_leaves_the_records_held_and_their_words()
    {
        // Room for the top page, a directory page and two data pages.
        let mut src = BoxSource::with_limit(4);
        let mut a = PagedU32::new();
        assert!(a.grow(&mut src, 2 * 2 * USE_WORDS));
        assert!(a.set(&mut src, 7, 70));
        let held = a.capacity();
        assert!(!a.grow(&mut src, held + 1));
        assert_eq!(a.capacity(), held);
        assert_eq!(a.get(&src, 7), Some(70));
        assert_eq!(a.get(&src, held), None);
        assert!(!a.set(&mut src, held, 1));
    }

    #[test]
    fn a_directory_page_is_taken_and_given_back_at_its_boundary()
    {
        let mut src = BoxSource::new();
        let mut a = PagedWords::new(USE_WORDS);
        assert!(a.grow(&mut src, DIR_ENTRIES + 1));
        assert_eq!(a.data_pages(), DIR_ENTRIES + 1);
        assert_eq!(src.held(), DIR_ENTRIES + 4);
        assert_eq!(a.pages_held(), src.held());
        let last = a.record_mut(&mut src, DIR_ENTRIES).expect("held");
        last[0] = 9;
        a.shrink(&mut src, DIR_ENTRIES);
        assert_eq!(src.held(), DIR_ENTRIES + 2);
        assert_eq!(a.pages_held(), src.held());
        assert!(a.record(&src, DIR_ENTRIES).is_none());
        // A page taken again is zero.
        assert!(a.grow(&mut src, DIR_ENTRIES + 1));
        assert_eq!(a.record(&src, DIR_ENTRIES).expect("held")[0], 0);
    }

    #[test]
    fn a_refused_directory_page_takes_no_data_page()
    {
        // The top page, the first directory page and its data pages fill the
        // source.
        let mut src = BoxSource::with_limit(DIR_ENTRIES + 2);
        let mut a = PagedWords::new(USE_WORDS);
        assert!(a.grow(&mut src, DIR_ENTRIES));
        assert!(!a.grow(&mut src, DIR_ENTRIES + 1));
        assert_eq!(a.data_pages(), DIR_ENTRIES);
        assert_eq!(src.held(), DIR_ENTRIES + 2);
        // A data page refused after its directory page gives that back.
        src.limit = DIR_ENTRIES + 3;
        assert!(!a.grow(&mut src, DIR_ENTRIES + 1));
        assert_eq!(src.held(), DIR_ENTRIES + 2);
        assert_eq!(a.data_pages(), DIR_ENTRIES);
        // A first data page refused gives the top page back.
        let mut src = BoxSource::with_limit(2);
        let mut b = PagedWords::new(1);
        assert!(!b.grow(&mut src, 1));
        assert_eq!(src.held(), 0);
        assert_eq!(b.pages_held(), 0);
    }

    #[test]
    fn u32_halves_are_independent()
    {
        let mut src = BoxSource::new();
        let mut a = PagedU32::new();
        assert!(a.grow(&mut src, 4));
        assert!(a.set(&mut src, 0, u32::MAX));
        assert!(a.set(&mut src, 1, 5));
        assert_eq!(a.get(&src, 0), Some(u32::MAX));
        assert_eq!(a.get(&src, 1), Some(5));
        assert!(a.set(&mut src, 0, 0));
        assert_eq!(a.get(&src, 1), Some(5));
    }
}
