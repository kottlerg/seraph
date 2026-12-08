// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/fat/src/charge.rs

//! The node fatfs charges what its clients make it grow to, and the pages of
//! its tables charged there (services/fs/fat/README.md § Memory).
//!
//! At start fatfs makes one sub-node of its own budget node with
//! `CREATE_SUB_NODE` and no flag, so the sub-node is outside the system
//! reserve whatever fatfs's own node is ([`make_charge_node`]). Every page
//! of a store that grows with what clients do is a one-page grant charged to
//! it with `REQUEST_CHARGE_NODE` (`session::request_page`): the cache's slot
//! and quarantine pages, the node table's pages and the session index's
//! ([`ChargedPages`]). memmgr admits such a grant against the sub-node alone,
//! so at `CRITICAL` it refuses it as it refuses any node outside the reserve,
//! and the root filesystem's driver, a reserve node, takes of the reserve only
//! its own fixed and per-request state. A granted page is never evicted
//! (services/memmgr/docs/memory-pool.md § Eviction, Eligible pages), so a
//! table page fatfs holds never faults.

use fat_parse::paged::{PageSource, SOURCE_WORDS};
use fat_parse::session_pool::{Page, PageStore};
use ipc::{IpcMessage, memmgr_labels};

use crate::session::{Grant, PageWindow, release_page, request_page};

/// Make the sub-node fatfs charges its clients' growth to: `CREATE_SUB_NODE`
/// under fatfs's own node, with no max and no flag, so outside the reserve.
/// Returns the node handle, or `None` when memmgr refuses it or the reply
/// carries no handle.
pub fn make_charge_node(memmgr_ep: u64, ipc_buf: *mut u64) -> Option<u64>
{
    let msg = IpcMessage::builder(memmgr_labels::CREATE_SUB_NODE)
        .word(0, u64::MAX)
        .word(1, 0)
        .build();
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(memmgr_ep, &msg, ipc_buf) }.ok()?;
    if reply.label != 0
    {
        for &cap in reply.caps()
        {
            let _ = syscall::cap_delete(cap);
        }
        return None;
    }
    reply.caps().first().copied()
}

/// Pages of a fatfs table, each a one-page grant charged to the node of
/// `handle` and mapped into `window`. A page's first [`SOURCE_WORDS`] words
/// hold its grant (its cap and its region id), which [`PageSource::give`]
/// reads to give it back.
pub struct ChargedPages
{
    window: PageWindow,
    /// A node handle to the node the pages are charged to.
    handle: u64,
}

impl ChargedPages
{
    /// Pages charged to the node of `handle`, mapped into `window`.
    pub const fn new(window: PageWindow, handle: u64) -> Self
    {
        Self { window, handle }
    }
}

const _: () = assert!(SOURCE_WORDS >= 2);

impl PageStore for ChargedPages
{
    fn page(&self, no: u32) -> Option<&Page>
    {
        self.window.page(no)
    }

    fn page_mut(&mut self, no: u32) -> Option<&mut Page>
    {
        self.window.page_mut(no)
    }
}

impl PageSource for ChargedPages
{
    fn take(&mut self) -> Option<u32>
    {
        let grant = request_page(self.handle, std::os::seraph::current_ipc_buf()).ok()?;
        let Some(no) = self.window.map(grant.cap)
        else
        {
            release_page(grant);
            return None;
        };
        // A grant is zeroed (memmgr's `zero_grant`): every word past the
        // grant's own is zero.
        if let Some(page) = self.window.page_mut(no)
        {
            let [cap, region_id] = grant.words();
            page.0[0] = cap;
            page.0[1] = region_id;
        }
        Some(no)
    }

    fn give(&mut self, no: u32)
    {
        let Some(grant) = self
            .window
            .page(no)
            .map(|p| Grant::from_words([p.0[0], p.0[1]]))
        else
        {
            return;
        };
        if self.window.unmap(no)
        {
            release_page(grant);
        }
        else
        {
            std::os::seraph::log!(warn: "a table page could not be unmapped; it stays held");
        }
    }
}
