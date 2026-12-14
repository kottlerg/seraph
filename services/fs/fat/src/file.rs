// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/fat/src/file.rs

//! What the FAT driver keeps of an open beside the session machinery
//! (`fs_session::sessions::Sessions`): its held pages in the form the cache
//! and the eviction worker use ([`OutstandingPage`]), where its memory-cap
//! reads stand ([`ReadState`], the open's driver state words), and the
//! cache as the driver the sessions release a held page's slot through.

use fat_parse::ChainCursor;
use fs_session::Driver;
use fs_session::pool::{HeldPage, OPEN_STATE_WORDS};
use fs_session::sessions::Sessions;
use namespace_protocol::OpenRef;
use std::os::seraph::startup_info;

use crate::cache::PageCache;
use crate::charge::ChargedPages;

/// Every session of the driver and every open made in one, the id index
/// charged outside the system reserve (`crate::charge`).
pub type Opens = Sessions<ChargedPages>;

/// One outstanding page handed to a client via `FS_READ_MEMORY`.
#[derive(Clone, Copy)]
pub struct OutstandingPage
{
    /// Caller-visible identifier for this page; round-trips through
    /// `FS_RELEASE_MEMORY`. Disambiguates which outstanding entry an
    /// inbound client release or worker-driven eviction targets when
    /// multiple pages of the same file are mapped concurrently.
    pub cookie: u64,
    /// Cache slot index whose refcount is held by this entry.
    pub slot_idx: usize,
    /// Per-cookie ancestor cap, derived from the cache slot's parent cap.
    /// Revoking it kills only this caller's child cap; the cache slot's
    /// parent cap stays untouched. Lives in the fs's `CSpace` until the
    /// outstanding entry is dropped.
    pub ancestor_cap: u64,
    /// Set when the page has been queued for the eviction worker, so a
    /// later cache miss picks another page instead of queueing this one
    /// again. It is never cleared: the entry leaves the table when the
    /// page is cleaned up.
    pub eviction_queued: bool,
}

impl OutstandingPage
{
    /// The page as a session's held-page record keeps it: the cache slot is
    /// its backing.
    pub fn held(self) -> HeldPage
    {
        HeldPage {
            cookie: self.cookie,
            backing: u64::try_from(self.slot_idx).unwrap_or(u64::MAX),
            ancestor_cap: self.ancestor_cap,
            eviction_queued: self.eviction_queued,
        }
    }

    /// The page a session's held-page record keeps.
    pub fn from_held(page: HeldPage) -> Self
    {
        Self {
            cookie: page.cookie,
            slot_idx: usize::try_from(page.backing).unwrap_or(usize::MAX),
            ancestor_cap: page.ancestor_cap,
            eviction_queued: page.eviction_queued,
        }
    }
}

impl Driver for PageCache
{
    /// Drop the held page's reference on its cache slot.
    fn release_backing(&self, backing: u64)
    {
        self.release_slot(usize::try_from(backing).unwrap_or(usize::MAX));
    }

    fn fund_headroom(&self) -> bool
    {
        self.fund_run_time_headroom(startup_info().self_cspace)
    }
}

/// Where an open's memory-cap reads stand, kept in its driver state words:
/// the offset a sequential `FS_READ_MEMORY` asks for next, and where the
/// open's last read stood in the file's cluster chain.
#[derive(Clone, Copy, Default)]
pub struct ReadState
{
    /// The offset a sequential `FS_READ_MEMORY` asks for next.
    pub next_read: u64,
    /// Where the open's last read stood in the file's cluster chain.
    pub cursor: Option<ChainCursor>,
}

// The state words a ReadState takes.
const NEXT_READ: usize = 0;
const CURSOR_EPOCH: usize = 1;
const CURSOR_CLUSTERS: usize = 2;
const CURSOR_INDEX: usize = 3;
const CURSOR_SET: usize = 4;

const _: () = assert!(CURSOR_SET < OPEN_STATE_WORDS);

impl ReadState
{
    /// The read state the open `open` names keeps; `None` when it is not
    /// live. A new open's words, all zero, read as no read yet.
    pub fn of(opens: &Opens, open: OpenRef) -> Option<Self>
    {
        opens.state(open).map(|w| Self::from_words(&w))
    }

    /// The read state `words` encode.
    fn from_words(words: &[u64; OPEN_STATE_WORDS]) -> Self
    {
        let clusters = words[CURSOR_CLUSTERS];
        let cursor = (words[CURSOR_SET] != 0).then(|| ChainCursor {
            epoch: words[CURSOR_EPOCH],
            first_cluster: low32(clusters),
            cluster_index: words[CURSOR_INDEX],
            cluster: low32(clusters >> 32),
        });
        Self {
            next_read: words[NEXT_READ],
            cursor,
        }
    }

    /// The state words that encode this read state.
    pub fn words(self) -> [u64; OPEN_STATE_WORDS]
    {
        let c = self.cursor;
        let mut words = [0; OPEN_STATE_WORDS];
        words[NEXT_READ] = self.next_read;
        words[CURSOR_SET] = u64::from(c.is_some());
        words[CURSOR_EPOCH] = c.map_or(0, |c| c.epoch);
        words[CURSOR_CLUSTERS] = c.map_or(0, |c| {
            u64::from(c.first_cluster) | (u64::from(c.cluster) << 32)
        });
        words[CURSOR_INDEX] = c.map_or(0, |c| c.cluster_index);
        words
    }
}

/// The low half of a word two `u32` fields share.
fn low32(word: u64) -> u32
{
    u32::try_from(word & u64::from(u32::MAX)).unwrap_or(0)
}
