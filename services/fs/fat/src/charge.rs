// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/fat/src/charge.rs

//! The node fatfs charges what its clients make it grow to, and the pages of
//! its tables charged there (services/fs/fat/docs/storage-layout.md
//! § Components).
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
//! the state it holds from start and what one request needs while it runs.
//! The capability slots its clients' sessions, opens and held pages take
//! grow its `CSpace` past what it funds at start, so it tops the `CSpace` up
//! with grants charged to the same sub-node ([`fund_cspace`]): at `CRITICAL`
//! the top-up is refused, and a request is served while the slots it needs
//! are free ([`REQUEST_SLOTS`]). A granted page is never evicted
//! (services/memmgr/docs/memory-pool.md § Eviction, Eligible pages), so a
//! table page fatfs holds never faults.

use fat_parse::paged::{PageSource, SOURCE_WORDS};
use fat_parse::session_pool::{Page, PageStore};
use ipc::{IpcMessage, fs_errors, memmgr_labels};
use syscall_abi::{
    CAP_INFO_CSPACE_BUDGET, CAP_INFO_CSPACE_CAPACITY, CAP_INFO_CSPACE_USED,
    CSPACE_IPC_RECV_RESERVE, cspace_topup_pages,
};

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

/// General capability slots one request takes of the `CSpace` at most while
/// it runs: the slots `FS_SESSION` keeps for a session, `FS_OPEN` for an
/// open or `FS_READ_MEMORY` for a held page, and the transient ones its
/// page request to memmgr takes (the handle's copy and the grant's cap).
/// A request whose top-up memmgr refuses is served while this many are free.
pub const REQUEST_SLOTS: u64 = 8;

/// The general headroom of `cspace`: its free slots less the IPC receive
/// reserve (`CSPACE_IPC_RECV_RESERVE`), zero when the queries fail.
pub fn general_headroom(cspace: u64) -> u64
{
    let capacity = syscall::cap_info(cspace, CAP_INFO_CSPACE_CAPACITY).unwrap_or(0);
    let used = syscall::cap_info(cspace, CAP_INFO_CSPACE_USED).unwrap_or(capacity);
    capacity
        .saturating_sub(used)
        .saturating_sub(CSPACE_IPC_RECV_RESERVE)
}

/// Pages `cspace` is short of `slots` free general slots and a page of
/// growth budget beyond them (`cspace_topup_pages`).
fn cspace_short(cspace: u64, slots: u64) -> u64
{
    let budget = syscall::cap_info(cspace, CAP_INFO_CSPACE_BUDGET).unwrap_or(0);
    cspace_topup_pages(general_headroom(cspace), budget, slots)
}

/// The `fs_errors` code a request is answered when memmgr refuses a page
/// fatfs charges to its own sub-node, [`request_page`]'s code `code`. The
/// sub-node has no max, so a max met is fatfs's own node's or an
/// ancestor's, never the client's: `LIMIT` is the driver's want of memory,
/// `OUT_OF_MEMORY`, as memmgr's own want of memory is. A handle memmgr
/// refuses is fatfs's own, so its `INVALID_ARGUMENT` is the driver's
/// failure, `IO_ERROR`. Every other code stands.
pub const fn own_page_refusal(code: u64) -> u64
{
    match code
    {
        fs_errors::LIMIT => fs_errors::OUT_OF_MEMORY,
        fs_errors::INVALID_ARGUMENT => fs_errors::IO_ERROR,
        other => other,
    }
}

/// Top `cspace` up until `slots` general slots are free, with a page of
/// growth budget beyond them, donating one-page grants charged to the node of
/// `handle` with augment-mode `cap_create_cspace`. The donation is kept for
/// the process's life, as every `CSpace` donation is.
///
/// # Errors
/// The `fs_errors` code of the refusal: [`own_page_refusal`] of memmgr's
/// when it refuses a page (`OUT_OF_MEMORY` for want of memory, as at
/// `CRITICAL` for a node outside the reserve), and `TOO_MANY_OPEN` when the
/// kernel refuses the donation, the `CSpace` at the most slots it holds
/// (the page is then given back), or the short fall outlasts the pages the
/// loop bounds.
pub fn fund_cspace(cspace: u64, slots: u64, handle: u64) -> Result<(), u64>
{
    // The kernel keeps its donation records in donated pages, so now and then
    // a donated page seeds no slots; the short fall is read again after each
    // page, and the pages are bounded by twice the first reading, which alone
    // is read while the `CSpace` is funded.
    let mut short = cspace_short(cspace, slots);
    let mut left = short.saturating_mul(2);
    while short != 0
    {
        let Some(rest) = left.checked_sub(1)
        else
        {
            return Err(fs_errors::TOO_MANY_OPEN);
        };
        left = rest;
        let grant =
            request_page(handle, std::os::seraph::current_ipc_buf()).map_err(own_page_refusal)?;
        if syscall::cap_create_cspace(grant.cap, cspace, 1).is_err()
        {
            release_page(grant);
            return Err(fs_errors::TOO_MANY_OPEN);
        }
        // The page is the CSpace's now; the cap that named it is not needed.
        let _ = syscall::cap_delete(grant.cap);
        short = cspace_short(cspace, slots);
    }
    Ok(())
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
        let Ok(no) = self.window.map(grant.cap)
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
