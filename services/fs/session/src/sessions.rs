// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/session/src/sessions.rs

//! A driver's sessions and the opens made in them ([`Sessions`]).
//!
//! Every `FS_OPEN` is made in a session (services/fs/docs/fs-driver-protocol.md
//! § Label 18, § Label 23) and records the open in the session's pages, which
//! its client pays for ([`crate::pool`], [`crate::charged`]): the open's id,
//! from a counter that never repeats, is the open cap's badge
//! (`namespace_protocol::OpenRef`), and its held pages are records in those
//! pages too.
//!
//! Two opens of one file are two opens, so each keeps its own held pages and
//! release SEND, and one open's `FS_CLOSE` touches no other. A held page is
//! one handed out via `FS_READ_MEMORY` ([`HeldPage`]): the cookie the client
//! uses to reference it, the driver's word naming what backs it (so the
//! driver's hold on it can be dropped on release, [`Driver::release_backing`]),
//! and an ancestor cap interposed between the driver's cap on the page and
//! the caller-side child cap so per-cookie revocation is possible. An open
//! also keeps [`OPEN_STATE_WORDS`] words that are the driver's own: where its
//! memory-cap reads stand, in the driver's form.

use namespace_protocol::{NodeId, OpenRef};

use crate::Driver;
use crate::charged::{self, Grant, PageWindow};
use crate::paged::PageSource;
use crate::pool::{Frame, HeldPage, Link, OPEN_STATE_WORDS, OpenFields, PoolError, SessionPool};

/// Whether every copy outside the driver of the liveness cap whose parent
/// is `liveness` (a session's) is gone: the driver's own cap is the only reference left to
/// the Notification (`CAP_INFO_SOLE_REFERENCE`). Once it answers so it keeps
/// answering so, since only the driver could take a new reference through its
/// cap. A failed inquiry answers `false`, keeping what the cap guards.
fn sole_reference(liveness: u64) -> bool
{
    syscall::cap_info(liveness, syscall::CAP_INFO_SOLE_REFERENCE) == Ok(1)
}

/// Release a page an open held as the pool takes it out: revoke the
/// client's cap on it, delete its ancestor, and drop the driver's hold on
/// what backs it.
pub fn release_held(page: HeldPage, driver: &impl Driver)
{
    let _ = syscall::cap_revoke_all(page.ancestor_cap);
    let _ = syscall::cap_delete(page.ancestor_cap);
    driver.release_backing(page.backing);
}

/// Whether `a` and `b` are one held page: same cookie, backing and
/// ancestor cap, whether or not either is queued for eviction.
const fn same_page(a: &HeldPage, b: &HeldPage) -> bool
{
    a.cookie == b.cookie && a.backing == b.backing && a.ancestor_cap == b.ancestor_cap
}

/// Delete the release SEND of an open the pool took out.
fn release_open_fields(fields: OpenFields)
{
    if fields.release_cap != 0
    {
        let _ = syscall::cap_delete(fields.release_cap);
    }
}

/// Why a session could not take a record.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SessionRefusal
{
    /// The session is not live.
    Gone,
    /// The session needs another page first; its charge-only handle, which
    /// [`charged::request_page`] takes.
    NeedPage(u64),
    /// The driver's ids are spent, the open holds its most pages, or the
    /// session index cannot have another page ([`PoolError::Index`]), which
    /// the driver charges to its store sub-node outside the reserve: a bound
    /// of the driver that other clients' sessions and opens hold, answered
    /// `TOO_MANY_OPEN` however the index would be funded.
    Spent,
    /// The page could not be had or mapped; the `fs_errors` code to answer:
    /// memmgr's refusal of a session's page as [`charged::request_page`]
    /// maps it, and [`PageWindow::map`]'s refusal.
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
        PoolError::Index | PoolError::Full | PoolError::Exhausted => SessionRefusal::Spent,
    }
}

/// Every session of the driver and every open made in one, in the
/// session's own pages, the id index in pages of `I`. Shared by the driver's
/// threads under one `Mutex`; each method that releases something releases
/// it before it returns, a session page with a memmgr call.
pub struct Sessions<I>
{
    /// The sessions, their opens, and the pages their opens hold.
    sessions: SessionPool<PageWindow, I>,
}

impl<I: PageSource> Sessions<I>
{
    /// No open and no session; session pages map into `pages`, the id
    /// index lies in pages of `index` (the fat driver's are charged outside
    /// the system reserve), and the id counter is as wide as an open or
    /// session badge carries (`namespace_protocol::KIND_ID_BITS`).
    pub const fn new(pages: PageWindow, index: I) -> Self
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

    /// The driver's state words of the open `open` names; `None` when it
    /// is not live.
    pub fn state(&self, open: OpenRef) -> Option<[u64; OPEN_STATE_WORDS]>
    {
        self.sessions
            .open(open.0)
            .map(|l| self.sessions.open_fields(l).state)
    }

    /// Write `state` as the driver's state words of the open `open` names.
    /// `false` when the open is not live.
    pub fn write_state(&mut self, open: OpenRef, state: [u64; OPEN_STATE_WORDS]) -> bool
    {
        let Some(l) = self.sessions.open(open.0)
        else
        {
            return false;
        };
        let mut fields = self.sessions.open_fields(l);
        fields.state = state;
        self.sessions.write_open(l, fields);
        true
    }

    /// Record `page` as held by the open, which holds at most `limit`
    /// pages, and `state` as its driver state words. `false` when the open
    /// is not live, already holds `limit` pages, or its session's pages
    /// cannot record the page; the state words are then left as they were.
    pub fn track(
        &mut self,
        open: OpenRef,
        page: HeldPage,
        limit: usize,
        state: [u64; OPEN_STATE_WORDS],
    ) -> bool
    {
        let Some(l) = self.sessions.open(open.0)
        else
        {
            return false;
        };
        let limit = u64::try_from(limit).unwrap_or(u64::MAX);
        if self.sessions.hold(l, page, limit).is_err()
        {
            return false;
        }
        let mut fields = self.sessions.open_fields(l);
        fields.state = state;
        self.sessions.write_open(l, fields);
        true
    }

    /// Release the page the open holds under `cookie`, if any, as
    /// `FS_RELEASE_MEMORY` does. `false` when the open is not live.
    pub fn release_held(&mut self, open: OpenRef, cookie: u64, driver: &impl Driver) -> bool
    {
        let Some(l) = self.sessions.open(open.0)
        else
        {
            return false;
        };
        if let Some((page, emptied)) = self.sessions.unhold(l, |h| h.cookie == cookie)
        {
            release_held(page, driver);
            self.release_frame(emptied);
        }
        true
    }

    /// Mark one held page not yet queued for eviction as queued and return
    /// it with its open, so repeated misses under pressure queue distinct
    /// pages. `None` when every held page is queued already, or none is
    /// held.
    pub fn pick_eviction_candidate(&mut self) -> Option<(OpenRef, HeldPage)>
    {
        for session in self.sessions.sessions()
        {
            for open in self.sessions.opens_of(session)
            {
                if let Some(page) = self.sessions.queue_for_eviction(open)
                {
                    return Some((OpenRef(self.sessions.id_of(open)), page));
                }
            }
        }
        None
    }

    /// When `page` is still held by the open `open` names (same cookie,
    /// backing and ancestor cap), the release SEND of that open: `Some(0)`
    /// when the open carried none. `None` when the page was already
    /// released.
    pub fn release_endpoint_if_held(&self, open: OpenRef, page: &HeldPage) -> Option<u64>
    {
        let l = self.sessions.open(open.0)?;
        self.sessions.held_where(l, |h| same_page(h, page))?;
        Some(self.sessions.open_fields(l).release_cap)
    }

    /// Take `page` off the open `open` names, when it is still held (same
    /// cookie, backing and ancestor cap): the caller then owns its release.
    /// A session page the record held is given back here.
    pub fn take_held(&mut self, open: OpenRef, page: &HeldPage) -> bool
    {
        let Some(l) = self.sessions.open(open.0)
        else
        {
            return false;
        };
        let Some((_, emptied)) = self.sessions.unhold(l, |h| same_page(h, page))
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
    pub fn close(&mut self, open: OpenRef, driver: &impl Driver) -> bool
    {
        let Some(l) = self.sessions.open(open.0)
        else
        {
            return false;
        };
        let session = self.sessions.session_of(l);
        if let Some(fields) = self
            .sessions
            .remove_open(l, |page| release_held(page, driver))
        {
            release_open_fields(fields);
        }
        self.release_freed();
        if let Some(session) = session
        {
            let fields = self.sessions.session_fields(session);
            if fields.opens == 0 && sole_reference(fields.liveness_cap)
            {
                self.end_session(session, driver);
            }
        }
        true
    }

    /// Close every open of `node`, in every session; takes no memory, so
    /// none is missed.
    pub fn close_node(&mut self, node: NodeId, driver: &impl Driver)
    {
        self.sessions.remove_opens_where(
            |fields| fields.node == node.raw(),
            |page| release_held(page, driver),
            release_open_fields,
        );
        self.release_freed();
    }

    /// Close every open, in every session, of a node `ended` answers `true`
    /// for: as [`Self::close_node`] for each such node, in one pass, for a
    /// driver that ends many nodes at once. Takes no memory, so none is
    /// missed.
    pub fn close_nodes_where(&mut self, ended: impl Fn(NodeId) -> bool, driver: &impl Driver)
    {
        self.sessions.remove_opens_where(
            |fields| ended(NodeId::from_raw_truncated(fields.node)),
            |page| release_held(page, driver),
            release_open_fields,
        );
        self.release_freed();
    }

    /// End every session whose client holds no copy of its liveness cap any
    /// more, with every open made in it, and give its pages back. Returns the
    /// sessions left. One `CAP_INFO_SOLE_REFERENCE` per live session.
    pub fn sweep_sessions(&mut self, driver: &impl Driver) -> usize
    {
        let mut left = 0usize;
        for session in self.sessions.sessions()
        {
            if sole_reference(self.sessions.session_fields(session).liveness_cap)
            {
                self.end_session(session, driver);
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
    pub fn release_all(&mut self, driver: &impl Driver)
    {
        for session in self.sessions.sessions()
        {
            self.end_session(session, driver);
        }
    }

    // ── sessions ─────────────────────────────────────────────────────────

    /// Start a session in `grant`, its first page, with its charge-only
    /// handle and the parent of its liveness cap, started on the endpoint
    /// `endpoint` names (`crate::endpoints::tag_of`; zero for the driver's
    /// service endpoint), which [`Self::end_sessions_on`] ends it with.
    /// Returns its id.
    ///
    /// # Errors
    ///
    /// `Refused` when the page cannot be mapped, `Spent` when the ids or the
    /// index are; nothing of the session is then kept and the grant, the
    /// handle and the liveness cap are the caller's still.
    pub fn start_session(
        &mut self,
        grant: Grant,
        handle: u64,
        liveness: u64,
        endpoint: u64,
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
            Ok(l) =>
            {
                self.sessions.set_endpoint(l, endpoint);
                Ok(self.sessions.id_of(l))
            }
            Err(e) =>
            {
                self.sessions.store_mut().unmap(page);
                // The store holds the page just mapped, so only the index
                // and the ids can refuse a new session.
                Err(match e
                {
                    PoolError::Index | PoolError::Exhausted => SessionRefusal::Spent,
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

    /// Whether the session `id` names can take an open's record now.
    ///
    /// # Errors
    ///
    /// `NeedPage` when it needs another page first, `Gone` when it is not
    /// live.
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
    /// record now; `Ok` for an open that is not live, which the read refuses
    /// later.
    ///
    /// # Errors
    ///
    /// `NeedPage` when the session needs another page first.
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

    /// The charge-only handle of the session `id` names, through which its
    /// pages are charged: a driver charges what else a request of the session
    /// costs it through the same handle (`charged::request_page`). The handle
    /// stays the session's, deleted at its end; `None` when it is not live.
    #[must_use]
    pub fn charge_handle(&self, id: u64) -> Option<u64>
    {
        let l = self.session(id).ok()?;
        Some(self.sessions.session_fields(l).charge_cap)
    }

    /// Add `grant` to the session `id` names as another page.
    ///
    /// # Errors
    ///
    /// `Gone` when the session is not live, `Refused` when the page cannot
    /// be mapped or recorded; the grant is then the caller's still.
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
    ///
    /// # Errors
    ///
    /// `Gone` when the session is not live, `NeedPage` when its pages are
    /// full, `Spent` when the ids or the index are.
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
            state: [0; OPEN_STATE_WORDS],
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
    pub fn end_session_by_id(&mut self, id: u64, driver: &impl Driver) -> bool
    {
        let Ok(l) = self.session(id)
        else
        {
            return false;
        };
        self.end_session(l, driver);
        true
    }

    /// End every session started on the endpoint `endpoint` names, as the
    /// end of that endpoint does: every cap minted on it is revoked by then,
    /// so no request can reach the sessions again. Returns how many ended.
    pub fn end_sessions_on(&mut self, endpoint: u64, driver: &impl Driver) -> usize
    {
        let mut ended = 0usize;
        for session in self.sessions.sessions()
        {
            if self.sessions.endpoint_of(session) == endpoint
            {
                self.end_session(session, driver);
                ended = ended.saturating_add(1);
            }
        }
        ended
    }

    /// End the session `session` names: release each of its opens, revoke
    /// the copies of its liveness cap, delete its handle, and give back
    /// every page.
    fn end_session(&mut self, session: Link, driver: &impl Driver)
    {
        let ended = self.sessions.end_session(
            session,
            |page| release_held(page, driver),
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
    /// the driver exits.
    fn release_frame(&mut self, frame: Option<Frame>)
    {
        let Some(frame) = frame
        else
        {
            return;
        };
        if self.sessions.store_mut().unmap(frame.page)
        {
            charged::release_page(Grant::from_words(frame.words));
        }
        else
        {
            std::os::seraph::log!(warn: "session: a page would not unmap");
        }
    }
}
