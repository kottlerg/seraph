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
//! it with `REQUEST_CHARGE_NODE` (`fs_session::charged::request_page`): the cache's slot
//! pages, the node table's pages and the session index's
//! ([`ChargedPages`]). memmgr admits such a grant against the sub-node alone,
//! so at `CRITICAL` it refuses it as it refuses any node outside the reserve,
//! and the root filesystem's driver, a reserve node, takes of the reserve only
//! the state it holds from start and what one request needs while it runs.
//! The capability slots its clients' sessions, opens and held pages take
//! grow its `CSpace` past what it funds at start, so it tops the `CSpace` up
//! with grants charged to the same sub-node ([`fund_cspace`]): at `CRITICAL`
//! the top-up is refused, and a request is served while the slots it needs
//! are free ([`REQUEST_SLOTS`]), a session's while it also leaves those a
//! service's restart needs ([`SESSION_REQUEST_SLOTS`]), as does the add of a
//! per-session endpoint. Each table page tops it up too, for the slot of its
//! own grant. A granted page is never evicted
//! (services/memmgr/docs/memory-pool.md § Eviction, Eligible pages), so a
//! table page fatfs holds never faults.

use fs_session::charged::{Grant, PageWindow, release_page, request_page};
use fs_session::lent::PAGES_PER_OPEN;
use fs_session::page::{Page, PageStore};
use fs_session::paged::{PageSource, SOURCE_WORDS};
use fs_session::tally::SESSION_SLOTS;
use ipc::{IpcMessage, memmgr_labels};
use std::os::seraph::startup_info;
use syscall_abi::{
    CAP_INFO_CSPACE_BUDGET, CAP_INFO_CSPACE_CAPACITY, CAP_INFO_CSPACE_USED,
    CSPACE_IPC_RECV_RESERVE, cspace_topup_pages,
};

use crate::cache::PageCache;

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

/// The slots that are free when a request on a session's endpoint is served,
/// or the endpoint itself added, though memmgr refuses its top-up: its own
/// (for an endpoint that is the first of its set, the wait set's and its
/// receive thread's), and what reading a binary back
/// on the service endpoint takes, a session ([`SESSION_SLOTS`]), one page more
/// of its records, and the pages one open holds ([`PAGES_PER_OPEN`]), beside
/// the slots of the request that lends the last. So while memory is critical
/// no client's session takes the slots a service's restart reads its binary
/// with.
pub const SESSION_REQUEST_SLOTS: u64 =
    REQUEST_SLOTS + SESSION_SLOTS + 1 + PAGES_PER_OPEN + REQUEST_SLOTS;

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

/// Top `cspace` up until `slots` general slots are free, with a page of
/// growth budget beyond them, donating one-page grants charged to the node of
/// `handle` with `pool_donate`. The donation is kept for
/// the process's life, as every `CSpace` donation is. `false` when memmgr
/// refuses a page, as it does at `CRITICAL` for a node outside the reserve,
/// or the kernel refuses the donation (the page is then given back).
pub fn fund_cspace(cspace: u64, slots: u64, handle: u64) -> bool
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
            return false;
        };
        left = rest;
        // SAFETY: current_ipc_buf is this thread's registered IPC buffer.
        let Ok(grant) = (unsafe { request_page(handle, std::os::seraph::current_ipc_buf()) })
        else
        {
            return false;
        };
        if syscall::pool_donate(grant.cap, cspace, 1).is_err()
        {
            release_page(grant);
            return false;
        }
        // The page is the CSpace's now; the cap that named it is not needed.
        let _ = syscall::cap_delete(grant.cap);
        short = cspace_short(cspace, slots);
    }
    true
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
    /// The cache, which tops the `CSpace` up past the slot each page takes.
    cache: &'static PageCache,
    /// The `fs_errors` code of the last take refused since
    /// [`Self::take_refusal`] last read it.
    refusal: Option<u64>,
}

impl ChargedPages
{
    /// Pages charged to the node of `handle`, mapped into `window`, their
    /// capability slots funded through `cache`.
    pub const fn new(window: PageWindow, handle: u64, cache: &'static PageCache) -> Self
    {
        Self {
            window,
            handle,
            cache,
            refusal: None,
        }
    }

    /// The `fs_errors` code that refused the last [`PageSource::take`]
    /// refused since this was last called, as `request_page` or the window's
    /// map answered it (`OUT_OF_MEMORY` only when memmgr or the kernel
    /// refused memory), or `TOO_MANY_OPEN` when the page's capability slot is
    /// one of those kept for a service's restart; `None` when none was
    /// refused. Clears it.
    pub fn take_refusal(&mut self) -> Option<u64>
    {
        self.refusal.take()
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
    /// The page's grant holds a slot of the `CSpace` while the table has the
    /// page, so the `CSpace` is topped up past it, and the page given back when
    /// it cannot be and the slot is one a service's restart needs
    /// ([`SESSION_REQUEST_SLOTS`]), whichever endpoint's request grows the
    /// table. At `CRITICAL` memmgr refuses the page itself first.
    fn take(&mut self) -> Option<u32>
    {
        // SAFETY: current_ipc_buf is this thread's registered IPC buffer.
        let grant = match unsafe { request_page(self.handle, std::os::seraph::current_ipc_buf()) }
        {
            Ok(grant) => grant,
            Err(code) =>
            {
                self.refusal = Some(code);
                return None;
            }
        };
        if !self
            .cache
            .fund_run_time_headroom(startup_info().self_cspace, SESSION_REQUEST_SLOTS)
        {
            release_page(grant);
            self.refusal = Some(ipc::fs_errors::TOO_MANY_OPEN);
            return None;
        }
        let no = match self.window.map(grant.cap)
        {
            Ok(no) => no,
            Err(code) =>
            {
                release_page(grant);
                self.refusal = Some(code);
                return None;
            }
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
