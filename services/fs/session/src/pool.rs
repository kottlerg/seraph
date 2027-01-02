// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/session/src/pool.rs

//! The records of a filesystem driver's sessions, kept in pages each
//! session's client pays for (services/fs/docs/fs-driver-protocol.md
//! § Label 23).
//!
//! **Pages.** A session's pages hold its records and nothing of the driver's
//! own. Each is one [`Page`] of [`SLOTS_PER_PAGE`] slots of [`SLOT_WORDS`]
//! words, which the caller maps and names by a page number; the pool reaches
//! a page only through the caller's [`PageStore`], so this module holds no
//! address and no `unsafe`. Slot 0 of a page is its header: which slots are
//! taken, which of them start an open, the next page of the session, and the
//! caller's two words naming the page's frame. A session's first page holds
//! its session record in slot 1 and is held for the session's life; a later
//! page leaves the session, its frame handed back to the caller for release,
//! when its last record does. A record takes free slots in the lowest page
//! that has them, zeroed, and a slot a live record holds is never handed out.
//!
//! **Records.** A session record (one slot) holds the session's id, its two
//! capabilities, its counts, and its place in the list of sessions. An open
//! record (two slots, at an even slot) holds the open's id, its node,
//! [`OPEN_STATE_WORDS`] words that are the driver's own (where its reads stand,
//! in whatever form the driver keeps it; zero at a new open), and the chain of
//! its held pages. A held-page record (one slot) holds one page the open's
//! client was lent by `FS_READ_MEMORY` ([`crate::lent`]): its cookie, its page
//! number and its frame's words.
//!
//! **Kept page.** A session can keep one page that holds no record and that
//! nobody maps but the driver ([`SessionPool::keep`]), so that its next read
//! takes no page. Its frame lies in its own header words, as a record page's
//! does, and the session's end gives it back with the record pages.
//!
//! **Ids.** Every session and open takes the next value of one counter of
//! [`ID_BITS`] bits, which never repeats: at its end the pool refuses new
//! sessions and opens ([`PoolError::Exhausted`]). An id therefore names at
//! most one record over the driver's life, so a capability or a message that
//! carries an ended record's id resolves to nothing. The index from id to
//! record is a table of chain heads, with each chain linked through the
//! records themselves: the table doubles when the records reach twice its
//! heads and halves when they fall below half of them, so it holds at most two
//! 4-byte heads per live session or open, and at least [`MIN_HEADS`]. The
//! table lies in pages of a second source the caller gives the pool
//! ([`crate::paged::PageSource`]), not on its heap, so the caller chooses whose
//! memory pays for it (the fat driver charges it beside its cache,
//! services/fs/fat/docs/storage-layout.md § Components). A doubling the
//! source refuses leaves the chains longer; only the first table must be had.

#[cfg(test)]
use alloc::vec::Vec;

pub use crate::page::{PAGE_WORDS, Page, PageStore};
use crate::paged::{PageSource, PagedU32};

/// Words of one record slot (64 bytes).
pub const SLOT_WORDS: usize = 8;

/// Slots in one 4 KiB page; one bit of a page's `u64` occupancy word each.
pub const SLOTS_PER_PAGE: usize = 64;

const _: () = assert!(SLOT_WORDS * SLOTS_PER_PAGE == PAGE_WORDS);

/// [`SLOTS_PER_PAGE`] as a slot number's type.
const SLOTS_U32: u32 = 64;

const _: () = assert!(SLOTS_U32 as usize == SLOTS_PER_PAGE);

/// Most pages a [`PageStore`] can number: a [`Link`] keeps 26 bits of page
/// number beside its 6 bits of slot.
pub const MAX_PAGES: u32 = 1 << 26;

/// Width of the id counter: the 40 id bits of a namespace badge and the 14
/// its kind-flagged caps add (shared/namespace-protocol/README.md § Badge
/// shape).
pub const ID_BITS: u32 = 54;

/// Fewest chain heads the index keeps once it has any.
pub const MIN_HEADS: usize = 64;

/// The place of a record: its page number and its first slot. Its raw value
/// is never 0, since slot 0 of every page is a header.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Link(u32);

impl Link
{
    const NONE: u32 = 0;

    /// The link of slot `slot` of page `page`; `None` when either is out of
    /// range or the slot is a header.
    #[must_use]
    pub const fn new(page: u32, slot: u32) -> Option<Self>
    {
        if page >= MAX_PAGES || slot == 0 || slot >= SLOTS_U32
        {
            return None;
        }
        Some(Self(page.wrapping_shl(6) | slot))
    }

    fn from_word(raw: u64) -> Option<Self>
    {
        u32::try_from(raw).ok().filter(|r| r & 63 != 0).map(Self)
    }

    fn word(this: Option<Self>) -> u64
    {
        u64::from(this.map_or(Self::NONE, |l| l.0))
    }

    /// The page number.
    #[must_use]
    pub const fn page(self) -> u32
    {
        self.0 >> 6
    }

    /// The first slot.
    #[must_use]
    pub const fn slot(self) -> u32
    {
        self.0 & 63
    }

    fn word_index(self, word: usize) -> usize
    {
        usize::try_from(self.slot())
            .unwrap_or(0)
            .saturating_mul(SLOT_WORDS)
            .saturating_add(word)
    }
}

// Page header words (slot 0).
const H_USED: usize = 0;
const H_OPENS: usize = 1;
const H_NEXT: usize = 2;
const H_FRAME_A: usize = 3;
const H_FRAME_B: usize = 4;
// Word 5 of the header of every page of a session, the one it keeps included:
// the tag of the endpoint the session was started on, zero for the driver's
// service endpoint.
const H_ENDPOINT: usize = 5;
// Word 6 of a session's first page's header: one more than the number of the
// page the session keeps, zero for none.
const H_KEPT: usize = 6;
const NO_PAGE: u64 = u64::MAX;

// Session record words (slot 1 of the first page). The id and the chain
// link sit where an open record keeps its own, so the index reads both kinds
// alike.
const S_ID: usize = 0;
// Word 1 is the id index's chain link, as an open record's O_CHAIN.
const S_CHARGE: usize = 2;
const S_LIVENESS: usize = 3;
const S_OPENS: usize = 4;
const S_PAGES: usize = 5;
const S_PREV: usize = 6;
const S_NEXT: usize = 7;

/// Words of an open record that are the driver's own ([`OpenFields::state`]).
pub const OPEN_STATE_WORDS: usize = 9;

// Open record words (two slots).
const O_ID: usize = 0;
const O_CHAIN: usize = 1;
const O_NODE: usize = 2;
const O_STATE: usize = 3;
const O_HELD: usize = O_STATE + OPEN_STATE_WORDS;
const O_HELD_COUNT: usize = O_HELD + 1;
const O_SESSION: usize = O_HELD_COUNT + 1;

const _: () = assert!(O_SESSION < 2 * SLOT_WORDS);

// Held-page record words (one slot).
const P_COOKIE: usize = 0;
const P_NEXT: usize = 1;
const P_PAGE: usize = 2;
const P_FRAME_A: usize = 3;
const P_FRAME_B: usize = 4;
const P_TAG: usize = 5;

/// The slots the header and the session record take in a first page.
const FIRST_PAGE_FIXED: u64 = 0b11;
/// The slot the header takes in a later page.
const PAGE_FIXED: u64 = 0b1;
/// The even slots: where an open record may start.
const EVEN_SLOTS: u64 = 0x5555_5555_5555_5555;

/// What the caller keeps of an open, read from or written to its record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct OpenFields
{
    /// The node the open was minted on.
    pub node: u64,
    /// The driver's own words: zero at a new open, then what the driver writes
    /// ([`SessionPool::write_open`]).
    pub state: [u64; OPEN_STATE_WORDS],
}

/// One page a client holds through an open, as its held-page record keeps it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HeldPage
{
    /// The client's cookie for the page.
    pub cookie: u64,
    /// The page, which stays in the caller's store while it is held: no page
    /// of the session's records, and none another record names.
    pub frame: Frame,
}

/// What a session record keeps.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SessionFields
{
    /// The session's id.
    pub id: u64,
    /// The charge-only handle the pages are charged through.
    pub charge_cap: u64,
    /// The parent of the client's liveness cap.
    pub liveness_cap: u64,
    /// Live opens.
    pub opens: u64,
    /// Pages held, the first included.
    pub pages: u64,
    /// The endpoint tag ([`SessionPool::endpoint_of`]).
    pub endpoint: u64,
}

/// Why a record could not be placed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PoolError
{
    /// Every page of the session is full: the caller adds a page
    /// ([`SessionPool::add_page`]) and asks again.
    NeedPage,
    /// The session or open named is not live, or the store does not hold the
    /// page named.
    Gone,
    /// The index source refused the pages of the index's first table.
    Index,
    /// The open already holds its most pages.
    Full,
    /// The id counter is spent: no session or open is made again.
    Exhausted,
}

/// A page of the caller's store: its number and the two words naming its
/// frame. The pool gives one back for the caller to unmap and release.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Frame
{
    /// The page's number in the caller's store.
    pub page: u32,
    /// The words the caller gave with the page.
    pub words: [u64; 2],
    /// The endpoint tag of the session the page is counted against
    /// ([`SessionPool::endpoint_of`]).
    pub tag: u64,
}

/// What a read can do next toward the page it lends
/// ([`SessionPool::lend_step`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LendStep
{
    /// Record this page, a zeroed one: the session has room for the record
    /// until its pool's next change.
    Hold(Frame),
    /// Have a page granted, and ask again with it: the session has room for
    /// the record and keeps no page.
    Take,
}

/// Fibonacci hashing of `id` onto a table of `heads` heads, a power of two.
/// Ids are the pool's own counter, which no client chooses.
fn bucket(id: u64, heads: usize) -> usize
{
    let shift = u64::BITS.saturating_sub(heads.trailing_zeros());
    let h = id.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    usize::try_from(h.checked_shr(shift).unwrap_or(0)).unwrap_or(0)
}

/// A filesystem's sessions, their opens and their held pages, in pages a
/// [`PageStore`] maps; see the module docs.
pub struct SessionPool<S, H>
{
    store: S,
    /// Chain heads of the id index, `head_count` of them, a power of two once
    /// any, in pages of `index_source`.
    heads: PagedU32,
    head_count: usize,
    index_source: H,
    /// Live sessions and opens.
    live: usize,
    /// The first session of the session list.
    sessions: Option<Link>,
    /// The id the next session or open takes.
    next_id: u64,
    /// The first id past the counter.
    id_end: u64,
    /// The first of the pages a removal gave back and the caller has not
    /// taken yet ([`Self::take_freed`]), chained through their headers'
    /// next-page word: out of every session, still in the store.
    freed: Option<u32>,
}

impl<S: PageStore, H: PageSource> SessionPool<S, H>
{
    /// An empty pool over `store`, its id index in pages of `index_source`,
    /// with an id counter of [`ID_BITS`]. Takes no page.
    pub const fn new(store: S, index_source: H) -> Self
    {
        Self::with_id_bits(store, index_source, ID_BITS)
    }

    /// An empty pool whose ids run from 1 below `2^bits`; lets a test spend
    /// the counter.
    pub const fn with_id_bits(store: S, index_source: H, bits: u32) -> Self
    {
        Self {
            store,
            heads: PagedU32::new(),
            head_count: 0,
            index_source,
            live: 0,
            sessions: None,
            freed: None,
            next_id: 1,
            id_end: match 1u64.checked_shl(bits)
            {
                Some(end) => end,
                None => u64::MAX,
            },
        }
    }

    /// The caller's page store.
    pub const fn store(&self) -> &S
    {
        &self.store
    }

    /// Mutable access to the caller's page store.
    pub const fn store_mut(&mut self) -> &mut S
    {
        &mut self.store
    }

    /// Live sessions and opens.
    #[must_use]
    pub const fn live(&self) -> usize
    {
        self.live
    }

    /// Chain heads the id index keeps.
    #[must_use]
    pub const fn index_heads(&self) -> usize
    {
        self.head_count
    }

    /// The id index's page source.
    pub const fn index_source(&self) -> &H
    {
        &self.index_source
    }

    /// Mutable access to the id index's page source.
    pub const fn index_source_mut(&mut self) -> &mut H
    {
        &mut self.index_source
    }

    /// Pages the id index holds, the directory pages included.
    #[must_use]
    pub const fn index_pages(&self) -> usize
    {
        self.heads.pages_held()
    }

    /// Head `b` of the id index.
    fn head(&self, b: usize) -> Option<u32>
    {
        self.heads.get(&self.index_source, b)
    }

    /// Set head `b` of the id index to `raw`.
    fn set_head(&mut self, b: usize, raw: u32)
    {
        let _ = self.heads.set(&mut self.index_source, b, raw);
    }

    fn word(&self, link: Link, word: usize) -> u64
    {
        self.store
            .page(link.page())
            .and_then(|p| p.0.get(link.word_index(word)))
            .copied()
            .unwrap_or(0)
    }

    fn set_word(&mut self, link: Link, word: usize, value: u64)
    {
        if let Some(w) = self
            .store
            .page_mut(link.page())
            .and_then(|p| p.0.get_mut(link.word_index(word)))
        {
            *w = value;
        }
    }

    fn header(&self, page: u32, word: usize) -> u64
    {
        self.store
            .page(page)
            .and_then(|p| p.0.get(word))
            .copied()
            .unwrap_or(0)
    }

    fn set_header(&mut self, page: u32, word: usize, value: u64)
    {
        if let Some(w) = self.store.page_mut(page).and_then(|p| p.0.get_mut(word))
        {
            *w = value;
        }
    }

    /// The frame of page `page`, as its header names it.
    fn frame(&self, page: u32) -> Frame
    {
        Frame {
            page,
            words: [self.header(page, H_FRAME_A), self.header(page, H_FRAME_B)],
            tag: self.header(page, H_ENDPOINT),
        }
    }

    // ── id index ─────────────────────────────────────────────────────────

    /// The next id, or [`PoolError::Exhausted`] once the counter is spent.
    fn take_id(&mut self) -> Result<u64, PoolError>
    {
        let id = self.next_id;
        if id >= self.id_end
        {
            return Err(PoolError::Exhausted);
        }
        self.next_id = id.saturating_add(1);
        Ok(id)
    }

    fn find(&self, id: u64) -> Option<Link>
    {
        let head = self.head(bucket(id, self.head_count))?;
        let mut at = Link::from_word(u64::from(head));
        while let Some(link) = at
        {
            if self.word(link, O_ID) == id
            {
                return Some(link);
            }
            at = Link::from_word(self.word(link, O_CHAIN));
        }
        None
    }

    /// Make the index's first table, kept from then on. `Err` when the
    /// index source refuses its pages.
    fn ensure_heads(&mut self) -> Result<(), PoolError>
    {
        if self.head_count == 0
        {
            // A new page is zero: every head `Link::NONE`.
            if !self.heads.grow(&mut self.index_source, MIN_HEADS)
            {
                self.heads.shrink(&mut self.index_source, 0);
                return Err(PoolError::Index);
            }
            self.head_count = MIN_HEADS;
        }
        Ok(())
    }

    /// Link `link`, whose record holds `id` in its first word, into the
    /// index, doubling the table first when the records reach twice its
    /// heads; a doubling the index source refuses leaves longer chains. The
    /// table exists ([`Self::ensure_heads`]).
    fn index_insert(&mut self, id: u64, link: Link)
    {
        let len = self.head_count;
        if self.live >= len.saturating_mul(2)
        {
            self.rehash(len.saturating_mul(2));
        }
        let b = bucket(id, self.head_count);
        if let Some(head) = self.head(b)
        {
            self.set_head(b, link.0);
            self.set_word(link, O_CHAIN, u64::from(head));
            self.live = self.live.saturating_add(1);
        }
    }

    fn index_remove(&mut self, id: u64, link: Link)
    {
        let b = bucket(id, self.head_count);
        let next = self.word(link, O_CHAIN);
        let Some(head) = self.head(b)
        else
        {
            return;
        };
        if head == link.0
        {
            self.set_head(b, u32::try_from(next).unwrap_or(Link::NONE));
        }
        else
        {
            let mut at = Link::from_word(u64::from(head));
            while let Some(prev) = at
            {
                let after = Link::from_word(self.word(prev, O_CHAIN));
                if after == Some(link)
                {
                    self.set_word(prev, O_CHAIN, next);
                    break;
                }
                at = after;
            }
        }
        self.live = self.live.saturating_sub(1);
        let len = self.head_count;
        if len > MIN_HEADS && self.live < len / 2
        {
            self.rehash(len / 2);
        }
    }

    /// Move every chain onto a table of `len` heads and give the old table's
    /// pages back; a table the index source refuses leaves the index as it
    /// was.
    fn rehash(&mut self, len: usize)
    {
        let mut heads = PagedU32::new();
        if !heads.grow(&mut self.index_source, len)
        {
            heads.shrink(&mut self.index_source, 0);
            return;
        }
        for b in 0..self.head_count
        {
            let mut at = self.head(b).and_then(|h| Link::from_word(u64::from(h)));
            while let Some(link) = at
            {
                at = Link::from_word(self.word(link, O_CHAIN));
                let nb = bucket(self.word(link, O_ID), len);
                if let Some(prev) = heads.get(&self.index_source, nb)
                {
                    let _ = heads.set(&mut self.index_source, nb, link.0);
                    self.set_word(link, O_CHAIN, u64::from(prev));
                }
            }
        }
        let mut old = core::mem::replace(&mut self.heads, heads);
        old.shrink(&mut self.index_source, 0);
        self.head_count = len;
    }

    // ── sessions ─────────────────────────────────────────────────────────

    /// Start a session in the caller's fresh page `page`, whose frame
    /// `frame` names, with the session's two caps. Returns the session's
    /// link; its id is [`Self::id_of`] it.
    ///
    /// # Errors
    ///
    /// [`PoolError::Exhausted`] when the id counter is spent,
    /// [`PoolError::Index`] when the index's first table cannot be had, and
    /// [`PoolError::Gone`] when the store does not hold `page`; the page is
    /// then left as it was.
    pub fn new_session(
        &mut self,
        page: u32,
        frame: [u64; 2],
        charge_cap: u64,
        liveness_cap: u64,
    ) -> Result<Link, PoolError>
    {
        let link = Link::new(page, 1).ok_or(PoolError::Gone)?;
        if self.store.page(page).is_none()
        {
            return Err(PoolError::Gone);
        }
        self.ensure_heads()?;
        let id = self.take_id()?;
        if let Some(p) = self.store.page_mut(page)
        {
            p.0 = [0; PAGE_WORDS];
        }
        self.set_header(page, H_USED, FIRST_PAGE_FIXED);
        self.set_header(page, H_NEXT, NO_PAGE);
        self.set_header(page, H_FRAME_A, frame[0]);
        self.set_header(page, H_FRAME_B, frame[1]);
        self.set_word(link, S_ID, id);
        self.set_word(link, S_CHARGE, charge_cap);
        self.set_word(link, S_LIVENESS, liveness_cap);
        self.set_word(link, S_PAGES, 1);
        self.set_word(link, S_NEXT, Link::word(self.sessions));
        if let Some(head) = self.sessions
        {
            self.set_word(head, S_PREV, Link::word(Some(link)));
        }
        self.sessions = Some(link);
        self.index_insert(id, link);
        Ok(link)
    }

    /// Record that the session `session` names was started on the endpoint
    /// `tag` names, a value the caller chooses; a new session's is zero. Set
    /// before the session has a further page, which takes the tag from it.
    pub fn set_endpoint(&mut self, session: Link, tag: u64)
    {
        self.set_header(session.page(), H_ENDPOINT, tag);
    }

    /// The endpoint tag of the session `session` names ([`Self::set_endpoint`]).
    #[must_use]
    pub fn endpoint_of(&self, session: Link) -> u64
    {
        self.header(session.page(), H_ENDPOINT)
    }

    /// The live session whose id is `id`.
    #[must_use]
    pub fn session(&self, id: u64) -> Option<Link>
    {
        self.find(id).filter(|l| l.slot() == 1)
    }

    /// The fields of the session `session` names.
    #[must_use]
    pub fn session_fields(&self, session: Link) -> SessionFields
    {
        SessionFields {
            id: self.word(session, S_ID),
            charge_cap: self.word(session, S_CHARGE),
            liveness_cap: self.word(session, S_LIVENESS),
            opens: self.word(session, S_OPENS),
            pages: self.word(session, S_PAGES),
            endpoint: self.endpoint_of(session),
        }
    }

    /// The sessions live. Walks the session list in place, as every walk of
    /// it does, so no walk misses a session when the heap is short.
    #[must_use]
    pub fn session_count(&self) -> usize
    {
        let mut count = 0usize;
        let mut at = self.sessions;
        while let Some(s) = at
        {
            count = count.saturating_add(1);
            at = Link::from_word(self.word(s, S_NEXT));
        }
        count
    }

    /// Every live session, the newest first, for a test to compare.
    #[cfg(test)]
    pub(crate) fn sessions(&self) -> Vec<Link>
    {
        let mut out = Vec::new();
        let mut at = self.sessions;
        while let Some(s) = at
        {
            out.push(s);
            at = Link::from_word(self.word(s, S_NEXT));
        }
        out
    }

    /// The page after `page` in its session's list.
    fn next_page(&self, page: u32) -> Option<u32>
    {
        let next = self.header(page, H_NEXT);
        if next == NO_PAGE
        {
            None
        }
        else
        {
            u32::try_from(next).ok()
        }
    }

    /// Add the caller's fresh page `page`, whose frame `frame` names, to the
    /// session `session`, after its first page.
    ///
    /// # Errors
    ///
    /// [`PoolError::Gone`] when the store does not hold `page`.
    pub fn add_page(&mut self, session: Link, page: u32, frame: [u64; 2]) -> Result<(), PoolError>
    {
        let p = self.store.page_mut(page).ok_or(PoolError::Gone)?;
        p.0 = [0; PAGE_WORDS];
        let first = session.page();
        let after = self.header(first, H_NEXT);
        self.set_header(page, H_USED, PAGE_FIXED);
        self.set_header(page, H_NEXT, after);
        self.set_header(page, H_FRAME_A, frame[0]);
        self.set_header(page, H_FRAME_B, frame[1]);
        self.set_header(page, H_ENDPOINT, self.endpoint_of(session));
        self.set_header(first, H_NEXT, u64::from(page));
        let pages = self.word(session, S_PAGES).saturating_add(1);
        self.set_word(session, S_PAGES, pages);
        Ok(())
    }

    /// Where `width` (1 or 2) free slots, at an even slot for 2, lie in the
    /// lowest page of `session` that has them.
    fn find_slots(&self, session: Link, width: usize) -> Option<(u32, u32)>
    {
        let mut at = Some(session.page());
        while let Some(page) = at
        {
            let free = !self.header(page, H_USED);
            let fits = if width == 2
            {
                free & (free >> 1) & EVEN_SLOTS
            }
            else
            {
                free
            };
            if fits != 0
            {
                return Some((page, fits.trailing_zeros()));
            }
            at = self.next_page(page);
        }
        None
    }

    /// Whether the session `session` names has room for an open's record
    /// without a page more, for a test to compare.
    #[cfg(test)]
    pub(crate) fn room_for_open(&self, session: Link) -> bool
    {
        self.find_slots(session, 2).is_some()
    }

    /// Whether the session `session` names has room for a held page's record
    /// without a page more.
    #[must_use]
    pub(crate) fn room_for_held(&self, session: Link) -> bool
    {
        self.find_slots(session, 1).is_some()
    }

    /// Take `width` (1 or 2) free slots, at an even slot for 2, from the
    /// lowest page of `session` that has them, zeroed.
    fn take_slots(&mut self, session: Link, width: usize) -> Option<Link>
    {
        let (page, slot) = self.find_slots(session, width)?;
        let link = Link::new(page, slot)?;
        let used = self.header(page, H_USED);
        self.set_header(page, H_USED, used | slot_mask(slot, width));
        for w in 0..SLOT_WORDS.saturating_mul(width)
        {
            self.set_word(link, w, 0);
        }
        Some(link)
    }

    /// Give back the `width` slots at `link`; when that empties a page other
    /// than the session's first, unlink the page and return its frame.
    fn give_slots(&mut self, session: Link, link: Link, width: usize) -> Option<Frame>
    {
        let page = link.page();
        let mask = slot_mask(link.slot(), width);
        let used = self.header(page, H_USED) & !mask;
        self.set_header(page, H_USED, used);
        if used != PAGE_FIXED || page == session.page()
        {
            return None;
        }
        let mut prev = session.page();
        loop
        {
            let next = self.next_page(prev)?;
            if next == page
            {
                let after = self.header(page, H_NEXT);
                self.set_header(prev, H_NEXT, after);
                break;
            }
            prev = next;
        }
        let pages = self.word(session, S_PAGES).saturating_sub(1);
        self.set_word(session, S_PAGES, pages);
        Some(self.frame(page))
    }

    /// Give back the `width` slots at `link` as [`Self::give_slots`] does,
    /// the page it empties joining the freed pages.
    fn give_back(&mut self, session: Link, link: Link, width: usize)
    {
        if let Some(frame) = self.give_slots(session, link, width)
        {
            self.push_freed(frame.page);
        }
    }

    /// Put `page`, out of every session, on the freed pages.
    fn push_freed(&mut self, page: u32)
    {
        let next = self.freed.map_or(NO_PAGE, u64::from);
        self.set_header(page, H_NEXT, next);
        self.freed = Some(page);
    }

    /// Take one of the pages a removal gave back ([`Self::remove_open`],
    /// [`Self::remove_opens_where`], [`Self::end_session`]), for the caller
    /// to unmap and release; `None` once none is left. The caller takes every
    /// one after each removal: a freed page stays in the store, its frame
    /// unreleased, until it is taken.
    pub fn take_freed(&mut self) -> Option<Frame>
    {
        let page = self.freed?;
        self.freed = self.next_page(page);
        Some(self.frame(page))
    }

    // ── opens ────────────────────────────────────────────────────────────

    /// Record a new open in the session `session`. Returns its link; its id
    /// is [`Self::id_of`] it.
    ///
    /// # Errors
    ///
    /// [`PoolError::Gone`] when the session is not live,
    /// [`PoolError::Exhausted`] when the id counter is spent, and
    /// [`PoolError::NeedPage`] when every page of the session is full.
    pub fn new_open(&mut self, session: Link, fields: OpenFields) -> Result<Link, PoolError>
    {
        if self.session(self.word(session, S_ID)) != Some(session)
        {
            return Err(PoolError::Gone);
        }
        if self.next_id >= self.id_end
        {
            return Err(PoolError::Exhausted);
        }
        let link = self.take_slots(session, 2).ok_or(PoolError::NeedPage)?;
        let id = self.take_id()?;
        self.set_word(link, O_ID, id);
        let page = link.page();
        let starts = self.header(page, H_OPENS) | slot_mask(link.slot(), 1);
        self.set_header(page, H_OPENS, starts);
        self.set_word(link, O_SESSION, Link::word(Some(session)));
        self.write_open(link, fields);
        let opens = self.word(session, S_OPENS).saturating_add(1);
        self.set_word(session, S_OPENS, opens);
        self.index_insert(id, link);
        Ok(link)
    }

    /// The live open whose id is `id`.
    #[must_use]
    pub fn open(&self, id: u64) -> Option<Link>
    {
        self.find(id).filter(|l| l.slot() != 1)
    }

    /// The id of the session or open `link` names.
    #[must_use]
    pub fn id_of(&self, link: Link) -> u64
    {
        self.word(link, O_ID)
    }

    /// The words of the record at `link`, up to the two slots an open
    /// takes, from one lookup of its page; `None` when the store does not
    /// hold the page.
    fn record(&self, link: Link) -> Option<&[u64]>
    {
        let base = link.word_index(0);
        let end = base.saturating_add(2 * SLOT_WORDS).min(PAGE_WORDS);
        self.store.page(link.page())?.0.get(base..end)
    }

    /// As [`Self::record`], to write.
    fn record_mut(&mut self, link: Link) -> Option<&mut [u64]>
    {
        let base = link.word_index(0);
        let end = base.saturating_add(2 * SLOT_WORDS).min(PAGE_WORDS);
        self.store.page_mut(link.page())?.0.get_mut(base..end)
    }

    /// The fields of the open `open` names, read with one lookup of its
    /// page: every read request reads them.
    #[must_use]
    pub fn open_fields(&self, open: Link) -> OpenFields
    {
        let mut fields = OpenFields {
            node: 0,
            state: [0; OPEN_STATE_WORDS],
        };
        if let Some(words) = self.record(open)
        {
            fields.node = words.get(O_NODE).copied().unwrap_or(0);
            for (w, &from) in fields.state.iter_mut().zip(words.iter().skip(O_STATE))
            {
                *w = from;
            }
        }
        fields
    }

    /// Write `fields` to the open `open` names, with one lookup of its
    /// page.
    pub fn write_open(&mut self, open: Link, fields: OpenFields)
    {
        let Some(words) = self.record_mut(open)
        else
        {
            return;
        };
        if let Some(w) = words.get_mut(O_NODE)
        {
            *w = fields.node;
        }
        for (w, &from) in words.iter_mut().skip(O_STATE).zip(fields.state.iter())
        {
            *w = from;
        }
    }

    /// The session the open `open` names belongs to.
    #[must_use]
    pub fn session_of(&self, open: Link) -> Option<Link>
    {
        Link::from_word(self.word(open, O_SESSION))
    }

    /// Every live open of the session `session`, for a test to compare.
    #[cfg(test)]
    pub(crate) fn opens_of(&self, session: Link) -> Vec<Link>
    {
        let mut out = Vec::new();
        let mut at = Some(session.page());
        while let Some(page) = at
        {
            let mut starts = self.header(page, H_OPENS);
            while starts != 0
            {
                let slot = starts.trailing_zeros();
                starts &= starts.wrapping_sub(1);
                out.extend(Link::new(page, slot));
            }
            at = self.next_page(page);
        }
        out
    }

    /// Remove the open `open` names: its id stops resolving. Each page it
    /// held goes to `held`, with the store that holds it, as its record goes,
    /// and each session page the removal empties joins the freed pages
    /// ([`Self::take_freed`]), so a removal takes no memory and gives back
    /// everything the open had. `false` when it is not a live open.
    pub fn remove_open(&mut self, open: Link, mut held: impl FnMut(&mut S, HeldPage)) -> bool
    {
        let id = self.word(open, O_ID);
        if self.open(id) != Some(open)
        {
            return false;
        }
        let Some(session) = self.session_of(open)
        else
        {
            return false;
        };
        while let Some(l) = Link::from_word(self.word(open, O_HELD))
        {
            self.set_word(open, O_HELD, self.word(l, P_NEXT));
            let page = self.read_held(l);
            held(&mut self.store, page);
            self.give_back(session, l, 1);
        }
        self.set_word(open, O_HELD_COUNT, 0);
        self.index_remove(id, open);
        let page = open.page();
        let starts = self.header(page, H_OPENS) & !slot_mask(open.slot(), 1);
        self.set_header(page, H_OPENS, starts);
        let opens = self.word(session, S_OPENS).saturating_sub(1);
        self.set_word(session, S_OPENS, opens);
        self.give_back(session, open, 2);
        true
    }

    /// Remove every open, of every session, whose fields `matches` accepts, as
    /// [`Self::remove_open`] does: each page one held goes to `held`. Takes no
    /// memory.
    pub fn remove_opens_where(
        &mut self,
        matches: impl Fn(&OpenFields) -> bool,
        mut held: impl FnMut(&mut S, HeldPage),
    )
    {
        let mut at = self.sessions;
        while let Some(session) = at
        {
            while let Some(open) = self.first_open_where(session, &matches)
            {
                if !self.remove_open(open, &mut held)
                {
                    break;
                }
            }
            at = Link::from_word(self.word(session, S_NEXT));
        }
    }

    /// The first open of the session `session`, page by page, whose fields
    /// `matches` accepts.
    fn first_open_where(&self, session: Link, matches: impl Fn(&OpenFields) -> bool)
    -> Option<Link>
    {
        let mut at = Some(session.page());
        while let Some(page) = at
        {
            let mut starts = self.header(page, H_OPENS);
            while starts != 0
            {
                let slot = starts.trailing_zeros();
                starts &= starts.wrapping_sub(1);
                if let Some(l) = Link::new(page, slot)
                    && matches(&self.open_fields(l))
                {
                    return Some(l);
                }
            }
            at = self.next_page(page);
        }
        None
    }

    // ── held pages ───────────────────────────────────────────────────────

    /// Record `page` as held by the open `open`, which holds at most
    /// `limit` pages.
    ///
    /// # Errors
    ///
    /// [`PoolError::Gone`] when the open is not live, [`PoolError::Full`]
    /// at `limit`, and [`PoolError::NeedPage`] when every page of the
    /// session is full.
    pub fn hold(&mut self, open: Link, page: HeldPage, limit: u64) -> Result<(), PoolError>
    {
        if self.open(self.word(open, O_ID)) != Some(open)
        {
            return Err(PoolError::Gone);
        }
        let session = self.session_of(open).ok_or(PoolError::Gone)?;
        let count = self.word(open, O_HELD_COUNT);
        if count >= limit
        {
            return Err(PoolError::Full);
        }
        let link = self.take_slots(session, 1).ok_or(PoolError::NeedPage)?;
        self.set_word(link, P_COOKIE, page.cookie);
        self.set_word(link, P_PAGE, u64::from(page.frame.page));
        self.set_word(link, P_FRAME_A, page.frame.words[0]);
        self.set_word(link, P_FRAME_B, page.frame.words[1]);
        self.set_word(link, P_TAG, page.frame.tag);
        self.set_word(link, P_NEXT, self.word(open, O_HELD));
        self.set_word(open, O_HELD, Link::word(Some(link)));
        self.set_word(open, O_HELD_COUNT, count.saturating_add(1));
        Ok(())
    }

    fn read_held(&self, link: Link) -> HeldPage
    {
        HeldPage {
            cookie: self.word(link, P_COOKIE),
            frame: Frame {
                page: u32::try_from(self.word(link, P_PAGE)).unwrap_or(MAX_PAGES),
                words: [self.word(link, P_FRAME_A), self.word(link, P_FRAME_B)],
                tag: self.word(link, P_TAG),
            },
        }
    }

    /// The pages the open `open` holds, the newest first, for a test to
    /// compare.
    #[cfg(test)]
    pub(crate) fn held(&self, open: Link) -> Vec<HeldPage>
    {
        let mut out = Vec::new();
        let mut at = Link::from_word(self.word(open, O_HELD));
        while let Some(l) = at
        {
            out.push(self.read_held(l));
            at = Link::from_word(self.word(l, P_NEXT));
        }
        out
    }

    /// Take the newest page of the open `open` that `matches` accepts off
    /// it. Returns the page, with the frame of the session page that
    /// emptied, if any.
    pub fn unhold(
        &mut self,
        open: Link,
        matches: impl Fn(&HeldPage) -> bool,
    ) -> Option<(HeldPage, Option<Frame>)>
    {
        if self.open(self.word(open, O_ID)) != Some(open)
        {
            return None;
        }
        let session = self.session_of(open)?;
        let mut prev: Option<Link> = None;
        let mut at = Link::from_word(self.word(open, O_HELD));
        while let Some(l) = at
        {
            let next = self.word(l, P_NEXT);
            let page = self.read_held(l);
            if matches(&page)
            {
                match prev
                {
                    Some(p) => self.set_word(p, P_NEXT, next),
                    None => self.set_word(open, O_HELD, next),
                }
                let count = self.word(open, O_HELD_COUNT).saturating_sub(1);
                self.set_word(open, O_HELD_COUNT, count);
                return Some((page, self.give_slots(session, l, 1)));
            }
            prev = Some(l);
            at = Link::from_word(next);
        }
        None
    }

    /// What a read on the open `open`, which holds at most `limit` pages, does
    /// next: record the page it lends, which is `granted`, a zeroed page
    /// granted for this read, or else the one the session keeps
    /// ([`Self::keep`]), taken from it and zeroed; or have one granted.
    ///
    /// The caller records the page a [`LendStep::Hold`] names before anything
    /// else changes the pool, so that [`Self::hold`] finds the room this found.
    /// Whenever the pool may have changed since, as while a page was granted,
    /// it asks again.
    ///
    /// # Errors
    ///
    /// As [`Self::hold`]; `granted` is the caller's still, and the kept page
    /// the session's.
    pub fn lend_step(
        &mut self,
        open: Link,
        limit: u64,
        granted: Option<Frame>,
    ) -> Result<LendStep, PoolError>
    {
        if self.open(self.word(open, O_ID)) != Some(open)
        {
            return Err(PoolError::Gone);
        }
        let session = self.session_of(open).ok_or(PoolError::Gone)?;
        if self.word(open, O_HELD_COUNT) >= limit
        {
            return Err(PoolError::Full);
        }
        if !self.room_for_held(session)
        {
            return Err(PoolError::NeedPage);
        }
        if let Some(frame) = granted
        {
            return Ok(LendStep::Hold(frame));
        }
        let Some(frame) = self.take_kept(session)
        else
        {
            return Ok(LendStep::Take);
        };
        // What an earlier read lent goes before the page is anyone's again.
        if let Some(page) = self.store.page_mut(frame.page)
        {
            page.0 = [0; PAGE_WORDS];
        }
        Ok(LendStep::Hold(frame))
    }

    // ── kept page ────────────────────────────────────────────────────────

    /// Keep `frame`, a page of the store that no record names, for the
    /// session `session` until [`Self::take_kept`] or the session's end.
    /// `false`, the page the caller's still, when the session keeps one
    /// already, or the store does not hold `frame`. Overwrites the page's
    /// header words.
    pub fn keep(&mut self, session: Link, frame: Frame) -> bool
    {
        if self.header(session.page(), H_KEPT) != 0 || self.store.page(frame.page).is_none()
        {
            return false;
        }
        self.set_header(frame.page, H_FRAME_A, frame.words[0]);
        self.set_header(frame.page, H_FRAME_B, frame.words[1]);
        self.set_header(frame.page, H_ENDPOINT, self.endpoint_of(session));
        let kept = u64::from(frame.page).saturating_add(1);
        self.set_header(session.page(), H_KEPT, kept);
        true
    }

    /// Take the page the session `session` keeps, when it keeps one; the
    /// page holds what its last use and [`Self::keep`] left in it.
    pub fn take_kept(&mut self, session: Link) -> Option<Frame>
    {
        let page = self.header(session.page(), H_KEPT).checked_sub(1)?;
        self.set_header(session.page(), H_KEPT, 0);
        Some(self.frame(u32::try_from(page).ok()?))
    }

    /// Put the page each session keeps on the freed pages
    /// ([`Self::take_freed`]). Takes no memory.
    pub fn free_kept(&mut self)
    {
        let mut at = self.sessions;
        while let Some(session) = at
        {
            if let Some(frame) = self.take_kept(session)
            {
                self.push_freed(frame.page);
            }
            at = Link::from_word(self.word(session, S_NEXT));
        }
    }

    // ── session end ──────────────────────────────────────────────────────

    /// End the session `session` names: remove every open of it, as
    /// [`Self::remove_open`] does, each page an open held going to `held`, then
    /// the session itself, every page of it, the first and the one it keeps
    /// included, joining the freed pages ([`Self::take_freed`]). Takes no
    /// memory. Returns the session's fields as they stood before, whose caps
    /// the caller releases; `None` when it is not a live session.
    pub fn end_session(
        &mut self,
        session: Link,
        mut held: impl FnMut(&mut S, HeldPage),
    ) -> Option<SessionFields>
    {
        let fields = self.session_fields(session);
        if self.session(fields.id) != Some(session)
        {
            return None;
        }
        while let Some(open) = self.first_open_where(session, |_| true)
        {
            if !self.remove_open(open, &mut held)
            {
                break;
            }
        }
        self.index_remove(fields.id, session);
        let prev = Link::from_word(self.word(session, S_PREV));
        let next = Link::from_word(self.word(session, S_NEXT));
        match prev
        {
            Some(p) => self.set_word(p, S_NEXT, Link::word(next)),
            None => self.sessions = next,
        }
        if let Some(n) = next
        {
            self.set_word(n, S_PREV, Link::word(prev));
        }
        if let Some(kept) = self.take_kept(session)
        {
            self.push_freed(kept.page);
        }
        let mut at = Some(session.page());
        while let Some(page) = at
        {
            at = self.next_page(page);
            self.set_header(page, H_USED, 0);
            self.push_freed(page);
        }
        Some(fields)
    }

    /// End every session whose endpoint tag ([`Self::endpoint_of`]) and
    /// fields `matches` accepts, as [`Self::end_session`] does each, whose
    /// fields go to `ended`. Returns how many ended. Takes no memory, so none
    /// is missed.
    pub fn end_sessions_where(
        &mut self,
        matches: impl Fn(&S, u64, &SessionFields) -> bool,
        mut held: impl FnMut(&mut S, HeldPage),
        mut ended: impl FnMut(&mut S, SessionFields),
    ) -> usize
    {
        let mut count = 0usize;
        let mut at = self.sessions;
        while let Some(session) = at
        {
            // Read before the session ends, which frees its record.
            at = Link::from_word(self.word(session, S_NEXT));
            if matches(
                &self.store,
                self.endpoint_of(session),
                &self.session_fields(session),
            ) && let Some(fields) = self.end_session(session, &mut held)
            {
                ended(&mut self.store, fields);
                count = count.saturating_add(1);
            }
        }
        count
    }
}

/// The occupancy bits of `width` slots from `slot` (below 64).
const fn slot_mask(slot: u32, width: usize) -> u64
{
    let bits = if width == 2 { 0b11u64 } else { 1u64 };
    bits.wrapping_shl(slot)
}

#[cfg(test)]
mod tests
{
    use std::collections::BTreeMap;

    use super::*;
    use crate::paged::test_source::BoxSource;

    /// Pages by number, as a test maps them.
    #[derive(Default)]
    struct Store(BTreeMap<u32, Box<Page>>);

    impl Store
    {
        fn map(&mut self, no: u32)
        {
            self.0.insert(no, Box::new(Page::zeroed()));
        }
    }

    impl PageStore for Store
    {
        fn page(&self, no: u32) -> Option<&Page>
        {
            self.0.get(&no).map(AsRef::as_ref)
        }

        fn page_mut(&mut self, no: u32) -> Option<&mut Page>
        {
            self.0.get_mut(&no).map(AsMut::as_mut)
        }
    }

    /// A pool over pages 0..`pages`, each mapped, its index over boxed pages.
    fn pool(pages: u32) -> SessionPool<Store, BoxSource>
    {
        let mut store = Store::default();
        for no in 0..pages
        {
            store.map(no);
        }
        SessionPool::new(store, BoxSource::new())
    }

    fn frame(page: u32) -> [u64; 2]
    {
        [u64::from(page) + 100, u64::from(page) + 200]
    }

    fn freed(page: u32) -> Frame
    {
        Frame {
            page,
            words: frame(page),
            tag: 0,
        }
    }

    fn fields(node: u64) -> OpenFields
    {
        OpenFields {
            node,
            state: [0; OPEN_STATE_WORDS],
        }
    }

    /// A held page under `cookie`, its page past every pool's in the tests.
    fn held(cookie: u64) -> HeldPage
    {
        HeldPage {
            cookie,
            frame: freed(u32::try_from(cookie).unwrap() + 1000),
        }
    }

    /// Opens a page holds beside its header, and beside the session record
    /// in a session's first page.
    const OPENS_PER_PAGE: usize = (SLOTS_PER_PAGE - 2) / 2;

    #[test]
    fn a_session_resolves_by_its_id_with_its_fields()
    {
        let mut p = pool(1);
        let s = p.new_session(0, frame(0), 7, 8).unwrap();
        let id = p.id_of(s);
        assert_eq!(p.session(id), Some(s));
        assert_eq!(p.open(id), None);
        let f = p.session_fields(s);
        assert_eq!(
            (f.id, f.charge_cap, f.liveness_cap, f.opens, f.pages),
            (id, 7, 8, 0, 1)
        );
        assert_eq!(p.sessions(), vec![s]);
    }

    // Defect caught: a session's endpoint tag lost, shared with another
    // session, or left from a page's earlier session, so the end of one
    // endpoint would end another's sessions or miss its own.
    #[test]
    fn a_session_keeps_its_own_endpoint_tag()
    {
        let mut p = pool(2);
        let a = p.new_session(0, frame(0), 1, 2).unwrap();
        let b = p.new_session(1, frame(1), 3, 4).unwrap();
        assert_eq!((p.endpoint_of(a), p.endpoint_of(b)), (0, 0));
        p.set_endpoint(a, 5);
        assert_eq!((p.endpoint_of(a), p.endpoint_of(b)), (5, 0));
        let fields = p.session_fields(a);
        assert_eq!((fields.charge_cap, fields.liveness_cap), (1, 2));
        let _ = p.end_session(a, |_, _| {});
        let again = p.new_session(0, frame(0), 1, 2).unwrap();
        assert_eq!(p.endpoint_of(again), 0, "a page's earlier tag carried over");
    }

    #[test]
    fn a_session_on_an_unmapped_page_is_refused_and_takes_no_id()
    {
        let mut p = pool(1);
        assert_eq!(p.new_session(5, frame(5), 1, 2), Err(PoolError::Gone));
        let s = p.new_session(0, frame(0), 1, 2).unwrap();
        assert_eq!(p.id_of(s), 1);
    }

    #[test]
    fn an_open_keeps_its_fields_and_its_state_words()
    {
        let mut p = pool(1);
        let s = p.new_session(0, frame(0), 1, 2).unwrap();
        let o = p.new_open(s, fields(40)).unwrap();
        assert_eq!(o.slot() % 2, 0);
        assert_eq!(p.open(p.id_of(o)), Some(o));
        assert_eq!(p.session(p.id_of(o)), None);
        assert_eq!(p.session_of(o), Some(s));
        assert_eq!(p.open_fields(o), fields(40));
        let moved = OpenFields {
            state: [4096, 3, u64::MAX, 9, 1, 0x8000_0001, 7, 8, u64::MAX - 1],
            ..fields(40)
        };
        p.write_open(o, moved);
        assert_eq!(p.open_fields(o), moved);
        assert_eq!(p.session_fields(s).opens, 1);
    }

    #[test]
    fn a_reused_slot_starts_an_open_with_zero_state_and_no_held_page()
    {
        let mut p = pool(1);
        let s = p.new_session(0, frame(0), 1, 2).unwrap();
        let o = p.new_open(s, fields(1)).unwrap();
        p.write_open(
            o,
            OpenFields {
                state: [u64::MAX; OPEN_STATE_WORDS],
                ..fields(1)
            },
        );
        p.hold(o, held(1), 4).unwrap();
        let mut given = Vec::new();
        assert!(p.remove_open(o, |_, h| given.push(h)));
        assert_eq!(given, vec![held(1)]);
        let reused = p.new_open(s, fields(2)).unwrap();
        assert_eq!(reused, o);
        assert_eq!(p.open_fields(reused), fields(2));
        assert_eq!(p.held(reused), Vec::new());
        assert!(p.unhold(reused, |_| true).is_none());
    }

    #[test]
    fn live_records_keep_their_words_through_churn_across_pages()
    {
        let mut pool = pool(4);
        let first = pool.new_session(0, frame(0), 1, 2).unwrap();
        let second = pool.new_session(1, frame(1), 3, 4).unwrap();
        pool.add_page(first, 2, frame(2)).unwrap();
        pool.add_page(first, 3, frame(3)).unwrap();
        // Each live open: its link, its node, and the cookies it holds.
        let mut live: Vec<(Link, u64, Vec<u64>)> = Vec::new();
        let mut cookie = 0u64;
        for round in 0..200u64
        {
            let session = if round % 3 == 0 { second } else { first };
            let pick = usize::try_from(round).unwrap();
            match round % 5
            {
                0..=2 =>
                {
                    if let Ok(open) = pool.new_open(session, fields(round))
                    {
                        let state = [round; OPEN_STATE_WORDS];
                        pool.write_open(
                            open,
                            OpenFields {
                                state,
                                ..fields(round)
                            },
                        );
                        live.push((open, round, Vec::new()));
                    }
                }
                3 =>
                {
                    let count = live.len().max(1);
                    if let Some((open, _, cookies)) = live.get_mut(pick % count)
                    {
                        cookie += 1;
                        if pool.hold(*open, held(cookie), 3).is_ok()
                        {
                            cookies.push(cookie);
                        }
                    }
                }
                _ =>
                {
                    if !live.is_empty()
                    {
                        let (open, node, cookies) = live.remove(pick % live.len());
                        let mut given: Vec<u64> = Vec::new();
                        assert_eq!(pool.open_fields(open).node, node);
                        assert!(pool.remove_open(open, |_, h| given.push(h.cookie)));
                        given.sort_unstable();
                        assert_eq!(given, cookies);
                        while let Some(freed) = pool.take_freed()
                        {
                            pool.add_page(first, freed.page, freed.words).unwrap();
                        }
                    }
                }
            }
            for (open, node, cookies) in &live
            {
                let kept = pool.open_fields(*open);
                assert_eq!((kept.node, kept.state), (*node, [*node; OPEN_STATE_WORDS]));
                let mut holds: Vec<u64> = pool.held(*open).iter().map(|h| h.cookie).collect();
                holds.sort_unstable();
                assert_eq!(&holds, cookies);
            }
        }
        assert_eq!(pool.live(), live.len() + 2);
    }

    #[test]
    fn a_full_session_asks_for_a_page_and_a_later_page_returns_when_it_empties()
    {
        let mut p = pool(2);
        let s = p.new_session(0, frame(0), 1, 2).unwrap();
        let first: Vec<Link> = (0..OPENS_PER_PAGE)
            .map(|i| p.new_open(s, fields(u64::try_from(i).unwrap())).unwrap())
            .collect();
        assert!(first.iter().all(|o| o.page() == 0));
        let live = p.live();
        assert!(!p.room_for_open(s));
        assert!(!p.room_for_held(s));
        assert_eq!(p.new_open(s, fields(99)), Err(PoolError::NeedPage));
        assert_eq!(p.live(), live);
        p.add_page(s, 1, frame(1)).unwrap();
        assert!(p.room_for_open(s));
        assert_eq!(p.session_fields(s).pages, 2);
        let later = p.new_open(s, fields(99)).unwrap();
        assert_eq!(later.page(), 1);
        // A record freed in the first page is taken before the later page's.
        assert_eq!(p.open_fields(first[3]), fields(3));
        assert!(p.remove_open(first[3], |_, _| ()));
        assert_eq!(p.take_freed(), None);
        let again = p.new_open(s, fields(98)).unwrap();
        assert_eq!(again.page(), 0);
        assert_eq!(p.open_fields(later), fields(99));
        assert!(p.remove_open(later, |_, _| ()));
        assert_eq!(p.take_freed(), Some(freed(1)));
        assert_eq!(p.take_freed(), None);
        assert_eq!(p.session_fields(s).pages, 1);
    }

    #[test]
    fn the_first_page_is_held_while_its_session_lives()
    {
        let mut p = pool(1);
        let s = p.new_session(0, frame(0), 1, 2).unwrap();
        let o = p.new_open(s, fields(1)).unwrap();
        assert!(p.remove_open(o, |_, _| ()));
        assert_eq!(p.take_freed(), None);
        assert_eq!(p.session(p.id_of(s)), Some(s));
    }

    #[test]
    fn an_id_never_resolves_again_once_its_record_goes()
    {
        let mut p = pool(1);
        let s = p.new_session(0, frame(0), 1, 2).unwrap();
        let o = p.new_open(s, fields(1)).unwrap();
        let id = p.id_of(o);
        assert!(p.remove_open(o, |_, _| ()));
        assert_eq!(p.open(id), None);
        assert!(!p.remove_open(o, |_, _| ()));
        let reused = p.new_open(s, fields(2)).unwrap();
        assert_eq!(reused, o);
        assert_ne!(p.id_of(reused), id);
        assert_eq!(p.open(id), None);
    }

    #[test]
    fn held_pages_are_kept_bounded_and_given_back()
    {
        let mut p = pool(1);
        let s = p.new_session(0, frame(0), 1, 2).unwrap();
        let o = p.new_open(s, fields(1)).unwrap();
        p.hold(o, held(1), 2).unwrap();
        p.hold(o, held(2), 2).unwrap();
        assert_eq!(p.hold(o, held(3), 2), Err(PoolError::Full));
        assert_eq!(p.held(o), vec![held(2), held(1)]);
        assert_eq!(p.lend_step(o, 2, None), Err(PoolError::Full));
        assert_eq!(p.lend_step(o, 3, None), Ok(LendStep::Take));
        assert_eq!(p.unhold(o, |h| h.cookie == 2), Some((held(2), None)));
        assert!(p.unhold(o, |h| h.cookie == 2).is_none());
        assert_eq!(p.held(o), vec![held(1)]);
        p.hold(o, held(3), 2).unwrap();
        let mut given = Vec::new();
        assert!(p.remove_open(o, |_, h| given.push(h)));
        given.sort_unstable_by_key(|h| h.cookie);
        assert_eq!(
            given.iter().map(|h| h.cookie).collect::<Vec<_>>(),
            vec![1, 3]
        );
        assert!(p.unhold(o, |h| h.cookie == 3).is_none());
    }

    #[test]
    fn a_held_page_in_a_later_page_returns_that_page_when_unheld()
    {
        let mut p = pool(2);
        let s = p.new_session(0, frame(0), 1, 2).unwrap();
        let opens: Vec<Link> = (0..OPENS_PER_PAGE)
            .map(|i| p.new_open(s, fields(u64::try_from(i).unwrap())).unwrap())
            .collect();
        assert_eq!(p.hold(opens[0], held(1), 8), Err(PoolError::NeedPage));
        p.add_page(s, 1, frame(1)).unwrap();
        p.hold(opens[0], held(1), 8).unwrap();
        let (_, emptied) = p.unhold(opens[0], |h| h.cookie == 1).unwrap();
        assert_eq!(emptied, Some(freed(1)));
    }

    #[test]
    fn a_session_end_returns_every_record_and_page_and_spares_the_others()
    {
        let mut p = pool(3);
        let s = p.new_session(0, frame(0), 1, 2).unwrap();
        let other = p.new_session(2, frame(2), 3, 4).unwrap();
        let kept = p.new_open(other, fields(50)).unwrap();
        let opens: Vec<Link> = (0..=OPENS_PER_PAGE)
            .map(|i| {
                if i == OPENS_PER_PAGE
                {
                    p.add_page(s, 1, frame(1)).unwrap();
                }
                p.new_open(s, fields(u64::try_from(i).unwrap())).unwrap()
            })
            .collect();
        p.hold(opens[0], held(7), 4).unwrap();
        let ids: Vec<u64> = opens.iter().map(|&o| p.id_of(o)).collect();
        let sid = p.id_of(s);
        let mut given = Vec::new();
        let ended = p.end_session(s, |_, h| given.push(h)).unwrap();
        assert_eq!(ended.id, sid);
        assert_eq!(ended.opens, u64::try_from(opens.len()).unwrap());
        assert_eq!(given, vec![held(7)]);
        let mut frames: Vec<Frame> = core::iter::from_fn(|| p.take_freed()).collect();
        frames.sort_unstable();
        assert_eq!(frames, vec![freed(0), freed(1)]);
        assert_eq!(p.session(sid), None);
        assert!(ids.iter().all(|&id| p.open(id).is_none()));
        assert!(p.end_session(s, |_, _| ()).is_none());
        assert_eq!(p.sessions(), vec![other]);
        assert_eq!(p.open(p.id_of(kept)), Some(kept));
        assert_eq!(p.live(), 2);
        assert_eq!(p.new_open(s, fields(1)), Err(PoolError::Gone));
    }

    #[test]
    fn the_opens_of_a_node_go_from_every_session_with_their_pages()
    {
        let mut p = pool(3);
        let a = p.new_session(0, frame(0), 1, 2).unwrap();
        let b = p.new_session(1, frame(1), 3, 4).unwrap();
        let spared = p.new_open(a, fields(5)).unwrap();
        let in_a = p.new_open(a, fields(9)).unwrap();
        let in_b = p.new_open(b, fields(9)).unwrap();
        let filler: Vec<Link> = (0..OPENS_PER_PAGE - 1)
            .map(|_| p.new_open(b, fields(6)).unwrap())
            .collect();
        p.add_page(b, 2, frame(2)).unwrap();
        p.hold(in_b, held(1), 4).unwrap();
        p.hold(in_a, held(2), 4).unwrap();
        let (ia, ib) = (p.id_of(in_a), p.id_of(in_b));
        let mut given = Vec::new();
        p.remove_opens_where(|f| f.node == 9, |_, h| given.push(h.cookie));
        given.sort_unstable();
        assert_eq!(given, vec![1, 2]);
        assert_eq!((p.open(ia), p.open(ib)), (None, None));
        // The held page's record was alone in session b's later page.
        assert_eq!(p.take_freed(), Some(freed(2)));
        assert_eq!(p.take_freed(), None);
        assert_eq!(p.open(p.id_of(spared)), Some(spared));
        assert!(filler.iter().all(|&o| p.open(p.id_of(o)) == Some(o)));
    }

    #[test]
    fn the_session_list_unlinks_from_its_middle()
    {
        let mut p = pool(3);
        let a = p.new_session(0, frame(0), 1, 2).unwrap();
        let b = p.new_session(1, frame(1), 1, 2).unwrap();
        let c = p.new_session(2, frame(2), 1, 2).unwrap();
        p.end_session(b, |_, _| ()).unwrap();
        assert_eq!(p.sessions(), vec![c, a]);
        p.end_session(c, |_, _| ()).unwrap();
        assert_eq!(p.sessions(), vec![a]);
    }

    // Defect caught: the end of an endpoint's sessions that skips one (a list
    // cut short, a next session read from an ended one's record) or ends
    // another endpoint's.
    #[test]
    fn the_sessions_of_an_endpoint_end_together_and_spare_the_others()
    {
        let mut p = pool(12);
        let all: Vec<Link> = (0..12)
            .map(|no| p.new_session(no, frame(no), u64::from(no), 0).unwrap())
            .collect();
        for (i, &s) in all.iter().enumerate()
        {
            // The oldest, the newest and two neighbours are tagged.
            p.set_endpoint(s, if [0, 5, 6, 11].contains(&i) { 7 } else { 3 });
            p.new_open(s, fields(40)).unwrap();
        }
        assert_eq!(p.session_count(), 12);
        let mut ended = Vec::new();
        let count = p.end_sessions_where(
            |_, tag, _| tag == 7,
            |_, _| {},
            |_, fields| ended.push((fields.charge_cap, fields.opens)),
        );
        assert_eq!(count, 4);
        assert_eq!(ended, vec![(11, 1), (6, 1), (5, 1), (0, 1)]);
        assert_eq!(p.session_count(), 8);
        assert!(p.sessions().iter().all(|&s| p.endpoint_of(s) == 3));
        let mut pages: Vec<u32> = core::iter::from_fn(|| p.take_freed())
            .map(|f| f.page)
            .collect();
        pages.sort_unstable();
        assert_eq!(pages, vec![0, 5, 6, 11]);
        // Every session, by its fields.
        let rest = p.end_sessions_where(|_, _, f| f.opens == 1, |_, _| {}, |_, _| {});
        assert_eq!((rest, p.session_count(), p.live()), (8, 0, 0));
    }

    // Defect caught: a kept page lost, given twice, or kept past its session;
    // a second page taking the place of the first.
    #[test]
    fn a_session_keeps_one_page_and_gives_it_back_once()
    {
        let mut p = pool(5);
        let s = p.new_session(0, frame(0), 1, 2).unwrap();
        let other = p.new_session(1, frame(1), 3, 4).unwrap();
        assert_eq!(p.take_kept(s), None);
        assert!(p.keep(s, freed(2)));
        assert!(!p.keep(s, freed(3)), "a second kept page");
        assert!(!p.keep(other, freed(99)), "a page the store does not hold");
        assert_eq!(p.take_kept(other), None);
        assert_eq!(p.take_kept(s), Some(freed(2)));
        assert_eq!(p.take_kept(s), None);
        // Under pressure every session's goes; the sessions stay.
        assert!(p.keep(s, freed(2)) && p.keep(other, freed(3)));
        p.free_kept();
        let mut frames: Vec<Frame> = core::iter::from_fn(|| p.take_freed()).collect();
        frames.sort_unstable();
        assert_eq!(frames, vec![freed(2), freed(3)]);
        assert_eq!((p.take_kept(s), p.session_count()), (None, 2));
        // The end of a session gives its page back, and no other's.
        assert!(p.keep(s, freed(2)) && p.keep(other, freed(3)));
        p.end_session(s, |_, _| ()).unwrap();
        let mut frames: Vec<Frame> = core::iter::from_fn(|| p.take_freed()).collect();
        frames.sort_unstable();
        assert_eq!(frames, vec![freed(0), freed(2)]);
        assert_eq!(p.take_kept(other), Some(freed(3)));
        // A page's next session starts with none kept.
        let again = p.new_session(0, frame(0), 1, 2).unwrap();
        assert_eq!(p.take_kept(again), None);
    }

    // Defect caught: a caller that finds room for a record and takes it for
    // granted after a removal: a held page's removal can take the page the
    // room was in with it. An added page's room stays.
    #[test]
    fn room_can_leave_with_a_held_page_and_an_added_pages_room_stays()
    {
        let mut p = pool(3);
        let s = p.new_session(0, frame(0), 1, 2).unwrap();
        let opens: Vec<Link> = (0..OPENS_PER_PAGE)
            .map(|_| p.new_open(s, fields(1)).unwrap())
            .collect();
        p.add_page(s, 1, frame(1)).unwrap();
        p.hold(opens[0], held(1), 4).unwrap();
        assert!(p.room_for_held(s));
        assert_eq!(p.unhold(opens[0], |_| true).unwrap().1, Some(freed(1)));
        assert!(!p.room_for_held(s));
        assert_eq!(p.new_open(s, fields(1)), Err(PoolError::NeedPage));
        p.add_page(s, 2, frame(2)).unwrap();
        assert!(p.unhold(opens[0], |_| true).is_none());
        assert!(p.room_for_held(s));
        p.new_open(s, fields(1)).unwrap();
    }

    // Defect caught: a read that records its page in room it found before
    // another thread's close took that room, so it is refused with no page
    // more asked for.
    #[test]
    fn a_read_asks_for_room_again_after_a_close_took_it()
    {
        let mut p = pool(4);
        let s = p.new_session(0, frame(0), 1, 2).unwrap();
        let first: Vec<Link> = (0..OPENS_PER_PAGE)
            .map(|_| p.new_open(s, fields(1)).unwrap())
            .collect();
        p.add_page(s, 1, frame(1)).unwrap();
        p.new_open(s, fields(2)).unwrap();
        // The first page is full and the second has room: the read has a page
        // granted, and the close of node 2 takes the second page meanwhile.
        assert_eq!(p.lend_step(first[0], 4, None), Ok(LendStep::Take));
        p.remove_opens_where(|f| f.node == 2, |_, _| ());
        assert_eq!(p.take_freed(), Some(freed(1)));
        let page = held(9);
        assert_eq!(p.hold(first[0], page, 4), Err(PoolError::NeedPage));
        assert_eq!(
            p.lend_step(first[0], 4, Some(page.frame)),
            Err(PoolError::NeedPage)
        );
        p.add_page(s, 2, frame(2)).unwrap();
        assert_eq!(
            p.lend_step(first[0], 4, Some(page.frame)),
            Ok(LendStep::Hold(page.frame))
        );
        p.hold(first[0], page, 4).unwrap();
        assert_eq!(p.held(first[0]), vec![page]);
    }

    // Defect caught: a kept page lent with an earlier read's bytes in it, or
    // taken from the session by a read that is refused or has a page.
    #[test]
    fn a_read_takes_the_kept_page_zeroed_and_only_when_it_records_it()
    {
        let mut p = pool(3);
        let s = p.new_session(0, frame(0), 1, 2).unwrap();
        let open = p.new_open(s, fields(1)).unwrap();
        p.store_mut().page_mut(1).unwrap().0 = [7; PAGE_WORDS];
        assert!(p.keep(s, freed(1)));
        assert_eq!(p.lend_step(open, 0, None), Err(PoolError::Full));
        assert_eq!(p.lend_step(s, 1, None), Err(PoolError::Gone));
        assert_eq!(
            p.lend_step(open, 1, Some(freed(2))),
            Ok(LendStep::Hold(freed(2)))
        );
        assert_eq!(
            p.lend_step(open, 1, None),
            Ok(LendStep::Hold(freed(1))),
            "the kept page"
        );
        assert_eq!(p.store().page(1).unwrap().0, [0; PAGE_WORDS]);
        assert_eq!(p.lend_step(open, 1, None), Ok(LendStep::Take));
        assert!(p.remove_open(open, |_, _| ()));
        assert_eq!(p.lend_step(open, 1, None), Err(PoolError::Gone));
    }

    #[test]
    fn the_index_grows_with_its_records_and_shrinks_after_them()
    {
        let sessions = 64u32;
        let mut p = pool(sessions);
        let mut opens = Vec::new();
        let all: Vec<Link> = (0..sessions)
            .map(|no| p.new_session(no, frame(no), 1, 2).unwrap())
            .collect();
        for &s in &all
        {
            for i in 0..OPENS_PER_PAGE
            {
                opens.push(p.new_open(s, fields(u64::try_from(i).unwrap())).unwrap());
            }
        }
        let live = p.live();
        assert!(p.index_heads() * 2 >= live && p.index_heads() <= live);
        for &o in &opens
        {
            assert_eq!(p.open(p.id_of(o)), Some(o));
        }
        for &s in all.iter().skip(1)
        {
            p.end_session(s, |_, _| ()).unwrap();
            assert!(p.index_heads() <= (2 * p.live()).max(MIN_HEADS));
        }
        assert_eq!(p.index_heads(), MIN_HEADS);
        for &o in opens.iter().take(OPENS_PER_PAGE)
        {
            assert_eq!(p.open(p.id_of(o)), Some(o));
        }
    }

    #[test]
    fn a_refused_index_page_lengthens_the_chains_and_loses_no_record()
    {
        let sessions = 64u32;
        let mut store = Store::default();
        for no in 0..sessions
        {
            store.map(no);
        }
        // No page for the first table: no session.
        let mut p = SessionPool::new(store, BoxSource::with_limit(0));
        assert_eq!(p.new_session(0, frame(0), 1, 2), Err(PoolError::Index));
        assert_eq!(p.live(), 0);
        // Three pages, the top, a directory and a data page: the first table,
        // and no doubling.
        p.index_source_mut().limit = 3;
        let mut opens = Vec::new();
        let all: Vec<Link> = (0..sessions)
            .map(|no| p.new_session(no, frame(no), 1, 2).unwrap())
            .collect();
        for &s in &all
        {
            for i in 0..OPENS_PER_PAGE
            {
                opens.push(p.new_open(s, fields(u64::try_from(i).unwrap())).unwrap());
            }
        }
        assert_eq!(p.index_heads(), MIN_HEADS);
        assert_eq!(p.index_pages(), 3);
        for &o in &opens
        {
            assert_eq!(p.open(p.id_of(o)), Some(o));
        }
        // With pages again the next insert doubles, and the old table's page
        // goes back.
        p.index_source_mut().limit = usize::MAX;
        p.end_session(all[1], |_, _| ()).unwrap();
        let s = p.new_session(1, frame(1), 1, 2).unwrap();
        assert!(p.index_heads() > MIN_HEADS);
        assert_eq!(p.index_pages(), p.index_source().held());
        for &o in opens.iter().skip(2 * OPENS_PER_PAGE)
        {
            assert_eq!(p.open(p.id_of(o)), Some(o));
        }
        assert_eq!(p.session(p.id_of(s)), Some(s));
    }

    #[test]
    fn a_spent_counter_refuses_sessions_and_opens_and_places_nothing()
    {
        let mut store = Store::default();
        store.map(0);
        store.map(1);
        let mut p = SessionPool::with_id_bits(store, BoxSource::new(), 3);
        let s = p.new_session(0, frame(0), 1, 2).unwrap();
        let ids: Vec<u64> = (0..6)
            .map(|i| {
                let o = p.new_open(s, fields(i)).unwrap();
                p.id_of(o)
            })
            .collect();
        assert_eq!(ids, vec![2, 3, 4, 5, 6, 7]);
        assert_eq!(p.new_open(s, fields(9)), Err(PoolError::Exhausted));
        assert_eq!(p.new_session(1, frame(1), 1, 2), Err(PoolError::Exhausted));
        assert_eq!(p.session_fields(s).opens, 6);
        assert_eq!(p.live(), 7);
        // Closing frees a record but no id.
        let first = p.open(2).unwrap();
        assert!(p.remove_open(first, |_, _| ()));
        assert_eq!(p.new_open(s, fields(9)), Err(PoolError::Exhausted));
    }

    #[test]
    fn links_refuse_headers_and_out_of_range_places()
    {
        assert!(Link::new(0, 0).is_none());
        assert!(Link::new(0, 64).is_none());
        assert!(Link::new(MAX_PAGES, 1).is_none());
        let l = Link::new(MAX_PAGES - 1, 63).unwrap();
        assert_eq!((l.page(), l.slot()), (MAX_PAGES - 1, 63));
    }
}
