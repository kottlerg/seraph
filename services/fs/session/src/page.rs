// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/session/src/page.rs

//! The page every session record and paged table lies in, and the store
//! that reaches it by number.
//!
//! A [`Page`] is one 4 KiB page of words. The pure code of this crate holds
//! no address: it reaches a page only through a [`PageStore`] the caller
//! implements, by a page number the caller chose when it mapped the page.

/// Words of one page.
pub const PAGE_WORDS: usize = 512;

/// Bytes of one page.
pub const PAGE_BYTES: usize = 4096;

/// One page, as the caller maps it.
#[repr(C, align(4096))]
pub struct Page(pub [u64; PAGE_WORDS]);

// Hard size budget: a page is mapped from one one-page memmgr grant
// (`crate::charged::PageWindow`), and every record layout of the crate
// places its words within it.
const _: () = assert!(core::mem::size_of::<Page>() == PAGE_BYTES);

impl Page
{
    /// A page of zero words.
    #[must_use]
    pub const fn zeroed() -> Self
    {
        Self([0; PAGE_WORDS])
    }

    /// The page's bytes, in address order.
    #[must_use]
    pub const fn bytes_mut(&mut self) -> &mut [u8; PAGE_BYTES]
    {
        // SAFETY: the array has the size of a `Page` (asserted above) and an
        // alignment of 1, every bit pattern is valid as bytes and as words,
        // and the borrow of `self` makes this the only reference to them.
        unsafe { &mut *core::ptr::from_mut(&mut self.0).cast::<[u8; PAGE_BYTES]>() }
    }
}

/// One page memmgr granted: its Memory cap and the region id that gives it
/// back.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Grant
{
    pub cap: u64,
    pub region_id: u64,
}

impl Grant
{
    /// The two words a session record keeps of the page
    /// ([`crate::pool::Frame`]).
    #[must_use]
    pub const fn words(self) -> [u64; 2]
    {
        [self.cap, self.region_id]
    }

    /// The grant the two words of a record's frame name.
    #[must_use]
    pub const fn from_words(words: [u64; 2]) -> Self
    {
        Self {
            cap: words[0],
            region_id: words[1],
        }
    }
}

/// The caller's mapped pages, by page number.
pub trait PageStore
{
    /// The page `no` names, when the caller holds it mapped.
    fn page(&self, no: u32) -> Option<&Page>;
    /// Mutable access to the page `no` names; `None` as [`Self::page`].
    fn page_mut(&mut self, no: u32) -> Option<&mut Page>;
}
