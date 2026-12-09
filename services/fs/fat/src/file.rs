// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/fat/src/file.rs

//! Open instances of the FAT driver ([`Opens`]).
//!
//! Every `FS_OPEN` is made in a session (services/fs/docs/fs-driver-protocol.md
//! § Label 18, § Label 23) and records the open in the session's pages, which
//! its client pays for (`fat_parse::session_pool`, `crate::session`): the
//! open's id, from a counter that never repeats, is the open cap's badge
//! (`namespace_protocol::OpenRef`), and its held pages are records in those
//! pages too.
//!
//! Two opens of one file are two opens, so each keeps its own held pages and
//! release SEND, and one open's `FS_CLOSE` touches no other. A held page is
//! one handed out via `FS_READ_MEMORY` ([`OutstandingPage`]): the cookie the
//! client uses to reference it, the cache slot it lives in (so the slot's
//! refcount can be decremented on release), and an ancestor cap interposed
//! between the slot's parent cap and the caller-side child cap so per-cookie
//! revocation is possible. An open also keeps where its memory-cap reads
//! stand: the offset a sequential read takes next and a cursor into the
//! file's cluster chain.

use fat_parse::ChainCursor;
use fat_parse::session_pool::{Frame, HeldPage, Link, OpenFields, PoolError, SessionPool};
use namespace_protocol::{NodeId, OpenRef};

use crate::cache::PageCache;
use crate::charge::ChargedPages;
use crate::eviction::EvictReq;
use crate::session::{self, Grant, PageWindow};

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

/// Whether every copy outside the driver of the liveness cap whose parent
/// is `liveness` (a session's) is gone: the driver's own cap is the only reference left to
/// the Notification (`CAP_INFO_SOLE_REFERENCE`). Once it answers so it keeps
/// answering so, since only the driver could take a new reference through its
/// cap. A failed inquiry answers `false`, keeping what the cap guards.
fn sole_reference(liveness: u64) -> bool
{
    syscall::cap_info(liveness, syscall::CAP_INFO_SOLE_REFERENCE) == Ok(1)
}

/// Release a page an open held as the pool takes the open out: revoke the
/// client's cap on it, delete its ancestor, and drop its cache slot's
/// reference.
fn release_held(page: HeldPage, cache: &PageCache)
{
    OutstandingPage::from_held(page).release(cache);
}

/// Delete the release SEND of an open the pool took out.
fn release_open_fields(fields: OpenFields)
{
    if fields.release_cap != 0
    {
        let _ = syscall::cap_delete(fields.release_cap);
    }
}

impl OutstandingPage
{
    /// The page as a session's held-page record keeps it.
    fn held(self) -> HeldPage
    {
        HeldPage {
            cookie: self.cookie,
            cache_slot: u64::try_from(self.slot_idx).unwrap_or(u64::MAX),
            ancestor_cap: self.ancestor_cap,
            eviction_queued: self.eviction_queued,
        }
    }

    /// The page a session's held-page record keeps.
    fn from_held(page: HeldPage) -> Self
    {
        Self {
            cookie: page.cookie,
            slot_idx: usize::try_from(page.cache_slot).unwrap_or(usize::MAX),
            ancestor_cap: page.ancestor_cap,
            eviction_queued: page.eviction_queued,
        }
    }

    /// Whether this is the page `req` was queued for.
    const fn is(&self, req: &EvictReq) -> bool
    {
        self.cookie == req.cookie
            && self.slot_idx == req.slot_idx
            && self.ancestor_cap == req.ancestor_cap
    }

    /// Revoke the client's cap on the page, delete the ancestor, and drop the
    /// cache slot's reference.
    fn release(&self, cache: &PageCache)
    {
        let _ = syscall::cap_revoke_all(self.ancestor_cap);
        let _ = syscall::cap_delete(self.ancestor_cap);
        cache.release_slot(self.slot_idx);
    }
}

/// Why a session could not take a record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SessionRefusal
{
    /// The session is not live.
    Gone,
    /// The session needs another page first; its charge-only handle, which
    /// [`session::request_page`] takes.
    NeedPage(u64),
    /// The driver's ids are spent, or the open holds its most pages: a bound
    /// of the driver, answered `TOO_MANY_OPEN`.
    Spent,
    /// The page could not be had or mapped, or the session index's pages
    /// could not; the `fs_errors` code to answer: memmgr's refusal of a
    /// session's page as [`session::request_page`] maps it,
    /// [`PageWindow::map`]'s refusal, and `OUT_OF_MEMORY` for the index's
    /// pages ([`PoolError::Index`]), which the driver charges to its own
    /// sub-node.
    Refused(u64),
}

/// The refusal the pool's error `error` answers for a record of a live
/// session or open; `charge_cap` reads the session's charge-only handle,
/// which a [`PoolError::NeedPage`] carries.
fn pool_refusal(error: PoolError, charge_cap: impl FnOnce() -> u64) -> SessionRefusal
{
    match error
    {
        PoolError::Gone => SessionRefusal::Gone,
        PoolError::NeedPage => SessionRefusal::NeedPage(charge_cap()),
        PoolError::Index => SessionRefusal::Refused(ipc::fs_errors::OUT_OF_MEMORY),
        PoolError::Full | PoolError::Exhausted => SessionRefusal::Spent,
    }
}

/// Every session of the driver and every open made in one, in the
/// session's own pages. Shared with the eviction worker under one `Mutex`; each method that
/// releases something releases it before it returns, a session page with a
/// memmgr call.
pub struct Opens
{
    /// The sessions, their opens, and the pages their opens hold.
    sessions: SessionPool<PageWindow, ChargedPages>,
}

impl Opens
{
    /// No open and no session; session pages map into `pages`, the id
    /// index lies in pages of `index`, charged outside the system reserve
    /// (`crate::charge`), and the id counter is as wide as an open or session
    /// badge carries (`namespace_protocol::KIND_ID_BITS`).
    pub const fn new(pages: PageWindow, index: ChargedPages) -> Self
    {
        Self {
            sessions: SessionPool::with_id_bits(pages, index, namespace_protocol::KIND_ID_BITS),
        }
    }

    /// The node the open `open` names was minted on; `None` when it is not
    /// live.
    pub fn node(&self, open: OpenRef) -> Option<NodeId>
    {
        self.sessions
            .open(open.0)
            .map(|l| NodeId::from_raw_truncated(self.sessions.open_fields(l).node))
    }

    /// Where the open's last memory-cap read stood in its file's cluster
    /// chain.
    pub fn cursor(&self, open: OpenRef) -> Option<ChainCursor>
    {
        self.sessions
            .open(open.0)
            .and_then(|l| self.sessions.open_fields(l).cursor)
    }

    /// Record `cursor` as where the open's read at `offset` stands, and
    /// return whether that read continues a sequential scan (`offset` is
    /// where the open's last read ended); `false` when the open is not live.
    pub fn note_read(&mut self, open: OpenRef, cursor: ChainCursor, offset: u64) -> bool
    {
        let Some(l) = self.sessions.open(open.0)
        else
        {
            return false;
        };
        let mut fields = self.sessions.open_fields(l);
        fields.cursor = Some(cursor);
        self.sessions.write_open(l, fields);
        fields.next_read == offset
    }

    /// Record `entry` as held by the open, which holds at most `limit`
    /// pages, and `next_read` as where a sequential read of it goes on.
    /// `false` when the open is not live, already holds `limit` pages, or
    /// its session's pages cannot record the page.
    pub fn track(
        &mut self,
        open: OpenRef,
        entry: OutstandingPage,
        limit: usize,
        next_read: u64,
    ) -> bool
    {
        let Some(l) = self.sessions.open(open.0)
        else
        {
            return false;
        };
        let limit = u64::try_from(limit).unwrap_or(u64::MAX);
        if self.sessions.hold(l, entry.held(), limit).is_err()
        {
            return false;
        }
        let mut fields = self.sessions.open_fields(l);
        fields.next_read = next_read;
        self.sessions.write_open(l, fields);
        true
    }

    /// Release the page the open holds under `cookie`, if any, as
    /// `FS_RELEASE_MEMORY` does. `false` when the open is not live.
    pub fn release_held(&mut self, open: OpenRef, cookie: u64, cache: &PageCache) -> bool
    {
        let Some(l) = self.sessions.open(open.0)
        else
        {
            return false;
        };
        if let Some((page, emptied)) = self.sessions.unhold(l, |h| h.cookie == cookie)
        {
            OutstandingPage::from_held(page).release(cache);
            self.release_frame(emptied);
        }
        true
    }

    /// Mark one held page not yet queued for eviction as queued and return
    /// it, so repeated misses under pressure queue distinct pages. `None`
    /// when every held page is queued already, or none is held.
    pub fn pick_eviction_candidate(&mut self) -> Option<EvictReq>
    {
        for session in self.sessions.sessions()
        {
            for open in self.sessions.opens_of(session)
            {
                if let Some(page) = self.sessions.queue_for_eviction(open)
                {
                    let id = self.sessions.id_of(open);
                    return Some(EvictReq::new(
                        OpenRef(id),
                        &OutstandingPage::from_held(page),
                    ));
                }
            }
        }
        None
    }

    /// When the page `req` was queued for is still held, the release SEND
    /// of its open: `Some(0)` when the open carried none. `None` when the
    /// page was already released.
    pub fn release_endpoint_if_held(&self, req: &EvictReq) -> Option<u64>
    {
        let l = self.sessions.open(req.open.0)?;
        self.sessions
            .held_where(l, |h| OutstandingPage::from_held(*h).is(req))?;
        Some(self.sessions.open_fields(l).release_cap)
    }

    /// Take the page `req` was queued for off its open, when it is still
    /// held: the caller then owns its release. A session page the record held
    /// is given back here.
    pub fn take_held(&mut self, req: &EvictReq) -> bool
    {
        let Some(l) = self.sessions.open(req.open.0)
        else
        {
            return false;
        };
        let Some((_, emptied)) = self
            .sessions
            .unhold(l, |h| OutstandingPage::from_held(*h).is(req))
        else
        {
            return false;
        };
        self.release_frame(emptied);
        true
    }

    /// Close the open: release its pages and its release SEND. When it was
    /// the last open of a session whose client holds no copy of its liveness
    /// cap any more, end that session too, as a sweep would, so its pages
    /// are given back before the close is answered: one
    /// `CAP_INFO_SOLE_REFERENCE` inquiry per close that empties a session.
    /// `false` when the open is not live.
    pub fn close(&mut self, open: OpenRef, cache: &PageCache) -> bool
    {
        let Some(l) = self.sessions.open(open.0)
        else
        {
            return false;
        };
        let session = self.sessions.session_of(l);
        if let Some(fields) = self
            .sessions
            .remove_open(l, |page| release_held(page, cache))
        {
            release_open_fields(fields);
        }
        self.release_freed();
        if let Some(session) = session
        {
            let fields = self.sessions.session_fields(session);
            if fields.opens == 0 && sole_reference(fields.liveness_cap)
            {
                self.end_session(session, cache);
            }
        }
        true
    }

    /// Close every open of `node`, in every session; takes no memory, so
    /// none is missed.
    pub fn close_node(&mut self, node: NodeId, cache: &PageCache)
    {
        self.sessions.remove_opens_where(
            |fields| fields.node == node.raw(),
            |page| release_held(page, cache),
            release_open_fields,
        );
        self.release_freed();
    }

    /// End every session whose client holds no copy of its liveness cap any
    /// more, with every open made in it, and give its pages back. Returns the
    /// sessions left. One `CAP_INFO_SOLE_REFERENCE` per live session.
    pub fn sweep_sessions(&mut self, cache: &PageCache) -> usize
    {
        let mut left = 0usize;
        for session in self.sessions.sessions()
        {
            if sole_reference(self.sessions.session_fields(session).liveness_cap)
            {
                self.end_session(session, cache);
            }
            else
            {
                left = left.saturating_add(1);
            }
        }
        left
    }

    /// Live opens, in every session.
    pub fn live_opens(&self) -> usize
    {
        let sessions = self.sessions.sessions().len();
        self.sessions.live().saturating_sub(sessions)
    }

    /// Release every open and end every session.
    pub fn release_all(&mut self, cache: &PageCache)
    {
        for session in self.sessions.sessions()
        {
            self.end_session(session, cache);
        }
    }

    // ── sessions ─────────────────────────────────────────────────────────

    /// Start a session in `grant`, its first page, with its charge-only
    /// handle and the parent of its liveness cap. Returns its id. On a
    /// refusal nothing of the session is kept and the grant, the handle and
    /// the liveness cap are the caller's still.
    pub fn start_session(
        &mut self,
        grant: Grant,
        handle: u64,
        liveness: u64,
    ) -> Result<u64, SessionRefusal>
    {
        let page = self
            .sessions
            .store_mut()
            .map(grant.cap)
            .map_err(SessionRefusal::Refused)?;
        let started = self
            .sessions
            .new_session(page, grant.words(), handle, liveness);
        match started
        {
            Ok(l) => Ok(self.sessions.id_of(l)),
            Err(e) =>
            {
                self.sessions.store_mut().unmap(page);
                // The store holds the page just mapped, so only the index
                // and the ids can refuse a new session.
                Err(match e
                {
                    PoolError::Index => SessionRefusal::Refused(ipc::fs_errors::OUT_OF_MEMORY),
                    PoolError::Exhausted => SessionRefusal::Spent,
                    PoolError::Gone | PoolError::NeedPage | PoolError::Full =>
                    {
                        SessionRefusal::Refused(ipc::fs_errors::IO_ERROR)
                    }
                })
            }
        }
    }

    /// The session `id` names, when live.
    fn session(&self, id: u64) -> Result<Link, SessionRefusal>
    {
        self.sessions.session(id).ok_or(SessionRefusal::Gone)
    }

    /// Whether the session `id` names can take an open's record now:
    /// `Err(NeedPage)` when it needs another page first.
    pub fn room_for_open(&self, id: u64) -> Result<(), SessionRefusal>
    {
        let l = self.session(id)?;
        if self.sessions.room_for_open(l)
        {
            Ok(())
        }
        else
        {
            Err(SessionRefusal::NeedPage(
                self.sessions.session_fields(l).charge_cap,
            ))
        }
    }

    /// Whether the session of the open `open` names can take a held page's
    /// record now: `Err(NeedPage)` when it needs another page first, `Ok`
    /// for an open that is not live, which the read refuses later.
    pub fn room_for_held(&self, open: OpenRef) -> Result<(), SessionRefusal>
    {
        let Some(session) = self
            .sessions
            .open(open.0)
            .and_then(|l| self.sessions.session_of(l))
        else
        {
            return Ok(());
        };
        if self.sessions.room_for_held(session)
        {
            Ok(())
        }
        else
        {
            Err(SessionRefusal::NeedPage(
                self.sessions.session_fields(session).charge_cap,
            ))
        }
    }

    /// The session's id, for the session an open `open` names belongs to;
    /// `None` for an ended open.
    pub fn session_of(&self, open: OpenRef) -> Option<u64>
    {
        let session = self
            .sessions
            .open(open.0)
            .and_then(|l| self.sessions.session_of(l))?;
        Some(self.sessions.id_of(session))
    }

    /// Add `grant` to the session `id` names as another page. On an error
    /// the grant is the caller's still.
    pub fn add_page(&mut self, id: u64, grant: Grant) -> Result<(), SessionRefusal>
    {
        let l = self.session(id)?;
        let page = self
            .sessions
            .store_mut()
            .map(grant.cap)
            .map_err(SessionRefusal::Refused)?;
        // The pool refuses only a page the store does not hold, which the
        // map rules out.
        if self.sessions.add_page(l, page, grant.words()).is_err()
        {
            self.sessions.store_mut().unmap(page);
            return Err(SessionRefusal::Refused(ipc::fs_errors::IO_ERROR));
        }
        Ok(())
    }

    /// Record an open of `node` in the session `id` names, with its release
    /// SEND (0 for none). Returns the open's id.
    pub fn open_in_session(
        &mut self,
        id: u64,
        node: NodeId,
        release_cap: u64,
    ) -> Result<u64, SessionRefusal>
    {
        let l = self.session(id)?;
        let fields = OpenFields {
            node: node.raw(),
            release_cap,
            next_read: 0,
            cursor: None,
        };
        match self.sessions.new_open(l, fields)
        {
            Ok(open) => Ok(self.sessions.id_of(open)),
            Err(e) => Err(pool_refusal(e, || {
                self.sessions.session_fields(l).charge_cap
            })),
        }
    }

    /// Name `node` as the node of the open `open`: an `FS_CREATE` with
    /// `CREATE_OPEN` records its open before the file's entry exists, and
    /// names the node once it does. `false` when the open is not live.
    pub fn set_node(&mut self, open: OpenRef, node: NodeId) -> bool
    {
        let Some(l) = self.sessions.open(open.0)
        else
        {
            return false;
        };
        let mut fields = self.sessions.open_fields(l);
        fields.node = node.raw();
        self.sessions.write_open(l, fields);
        true
    }

    /// End the session `id` names, as the loss of its last liveness copy
    /// would; `false` when it is not live.
    pub fn end_session_by_id(&mut self, id: u64, cache: &PageCache) -> bool
    {
        let Ok(l) = self.session(id)
        else
        {
            return false;
        };
        self.end_session(l, cache);
        true
    }

    /// End the session `session` names: release each of its opens, revoke
    /// the copies of its liveness cap, delete its handle, and give back
    /// every page.
    fn end_session(&mut self, session: Link, cache: &PageCache)
    {
        let ended = self.sessions.end_session(
            session,
            |page| release_held(page, cache),
            release_open_fields,
        );
        if let Some(fields) = ended
        {
            let _ = syscall::cap_revoke_all(fields.liveness_cap);
            let _ = syscall::cap_delete(fields.liveness_cap);
            let _ = syscall::cap_delete(fields.charge_cap);
        }
        self.release_freed();
    }

    /// Unmap and release every session page the pool gave back
    /// (`SessionPool::take_freed`).
    fn release_freed(&mut self)
    {
        while let Some(frame) = self.sessions.take_freed()
        {
            self.release_frame(Some(frame));
        }
    }

    /// Unmap a session page the pool gave back and return it to memmgr. A
    /// page that will not unmap is kept mapped, and stays charged, until
    /// fatfs exits.
    fn release_frame(&mut self, frame: Option<Frame>)
    {
        let Some(frame) = frame
        else
        {
            return;
        };
        if self.sessions.store_mut().unmap(frame.page)
        {
            session::release_page(Grant::from_words(frame.words));
        }
        else
        {
            std::os::seraph::log!(warn: "session: a page would not unmap");
        }
    }
}
