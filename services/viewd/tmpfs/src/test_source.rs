// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/tmpfs/src/test_source.rs

//! A host [`Source`] of boxed pages for the tests: record pages and data
//! pages by number from one counter, each kind marked so that a page given
//! back as the other kind, given twice, or whose source words a tree wrote, is
//! caught; objects of rendezvous nodes, each holding its kind's pages and
//! named by a number from the same counter, so that an object given back as
//! another kind, twice, or changed is caught; and a bound on the pages it
//! holds at once, past which it refuses.

use std::boxed::Box;
use std::collections::BTreeMap;

use fs_session::page::{Page, PageStore};
use fs_session::paged::{PageSource, SOURCE_WORDS};

use crate::{DataPage, Kind, OBJECT_WORDS, Object, Source};

/// What a page was taken as.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
enum Held
{
    Record,
    Data,
}

/// Boxed pages by number, each with what it was taken as.
pub(crate) struct TestSource
{
    pages: BTreeMap<u32, (Held, Box<Page>)>,
    /// The objects held, by number, with their kind.
    objects: BTreeMap<u64, Kind>,
    /// Pages the objects held hold.
    object_pages: usize,
    next: u32,
    /// Pages held at most; a take past it is refused.
    pub(crate) limit: usize,
    /// The generation each slot takes first, by slot; `Some(0)` for one
    /// not named.
    pub(crate) first: BTreeMap<u16, Option<u16>>,
}

impl TestSource
{
    /// A source that holds at most `limit` pages at once.
    pub(crate) const fn with_limit(limit: usize) -> Self
    {
        Self {
            pages: BTreeMap::new(),
            objects: BTreeMap::new(),
            object_pages: 0,
            next: 0,
            limit,
            first: BTreeMap::new(),
        }
    }

    /// Pages held, the objects' included.
    pub(crate) fn held(&self) -> usize
    {
        self.pages.len().saturating_add(self.object_pages)
    }

    /// Objects held.
    pub(crate) fn objects_held(&self) -> usize
    {
        self.objects.len()
    }

    /// The words of object `no`: its number, then a pattern of it.
    fn object_words(no: u64) -> [u64; OBJECT_WORDS]
    {
        let mut words = [0; OBJECT_WORDS];
        for (i, w) in (0u32..).zip(words.iter_mut())
        {
            *w = no.rotate_left(i.saturating_mul(9)) ^ u64::from(i);
        }
        words
    }

    /// Data pages held.
    pub(crate) fn data_held(&self) -> usize
    {
        self.pages
            .values()
            .filter(|(kind, _)| *kind == Held::Data)
            .count()
    }

    fn marker(no: u32) -> [u64; SOURCE_WORDS]
    {
        [0x5eed_0000 | u64::from(no), !u64::from(no)]
    }

    fn data_words(no: u32) -> [u64; 2]
    {
        [0xda7a_0000 | u64::from(no), u64::from(no).rotate_left(17)]
    }

    fn admit(&mut self, kind: Held) -> Option<u32>
    {
        if self.held() >= self.limit
        {
            return None;
        }
        let no = self.next;
        self.next = self.next.checked_add(1)?;
        let mut page = Box::new(Page::zeroed());
        if kind == Held::Record
            && let Some(words) = page.0.get_mut(..SOURCE_WORDS)
        {
            words.copy_from_slice(&Self::marker(no));
        }
        self.pages.insert(no, (kind, page));
        Some(no)
    }
}

impl PageStore for TestSource
{
    fn page(&self, no: u32) -> Option<&Page>
    {
        self.pages.get(&no).map(|(_, p)| &**p)
    }

    fn page_mut(&mut self, no: u32) -> Option<&mut Page>
    {
        self.pages.get_mut(&no).map(|(_, p)| &mut **p)
    }
}

impl PageSource for TestSource
{
    fn take(&mut self) -> Option<u32>
    {
        self.admit(Held::Record)
    }

    fn give(&mut self, no: u32)
    {
        let Some((kind, page)) = self.pages.remove(&no)
        else
        {
            panic!("record page {no} given back, which the source does not hold");
        };
        assert_eq!(
            kind,
            Held::Record,
            "data page {no} given back as a record page"
        );
        assert_eq!(
            page.0.get(..SOURCE_WORDS),
            Some(&Self::marker(no)[..]),
            "a tree wrote the source words of page {no}"
        );
    }
}

impl Source for TestSource
{
    fn take_data(&mut self) -> Option<DataPage>
    {
        let no = self.admit(Held::Data)?;
        Some(DataPage {
            no,
            words: Self::data_words(no),
        })
    }

    fn give_data(&mut self, page: DataPage)
    {
        let Some((kind, _)) = self.pages.remove(&page.no)
        else
        {
            panic!(
                "data page {} given back, which the source does not hold",
                page.no
            );
        };
        assert_eq!(
            kind,
            Held::Data,
            "record page {} given back as a data page",
            page.no
        );
        assert_eq!(
            page.words,
            Self::data_words(page.no),
            "a data page's words changed"
        );
    }

    fn take_object(&mut self, kind: Kind) -> Option<Object>
    {
        let pages = usize::try_from(kind.object_pages()).ok()?;
        assert!(pages != 0, "an object taken for a {kind:?}");
        if self.held().saturating_add(pages) > self.limit
        {
            return None;
        }
        let no = u64::from(self.next);
        self.next = self.next.checked_add(1)?;
        self.objects.insert(no, kind);
        self.object_pages = self.object_pages.saturating_add(pages);
        Some(Object {
            words: Self::object_words(no),
        })
    }

    fn give_object(&mut self, kind: Kind, object: Object)
    {
        let [no, ..] = object.words;
        assert_eq!(
            object.words,
            Self::object_words(no),
            "an object's words changed"
        );
        assert_eq!(
            self.objects.remove(&no),
            Some(kind),
            "object {no} given back, which the source does not hold as a {kind:?}"
        );
        let pages = usize::try_from(kind.object_pages()).unwrap_or(0);
        self.object_pages = self.object_pages.saturating_sub(pages);
    }

    fn first_generation(&self, slot: u16) -> Option<u16>
    {
        self.first.get(&slot).copied().unwrap_or(Some(0))
    }
}
