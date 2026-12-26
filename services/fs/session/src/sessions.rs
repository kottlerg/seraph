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
//! one lent via `FS_READ_MEMORY` ([`crate::lent`], [`HeldPage`]): the cookie
//! the client uses to reference it, and the page, granted for the read alone
//! and mapped in the window of the session pages, whose grant's revoke takes
//! the client's cap on it back. An open also keeps [`OPEN_STATE_WORDS`] words
//! that are the driver's own: where its memory-cap reads stand, in the
//! driver's form.

use namespace_protocol::{NodeId, OpenRef};

use crate::charged::{self, Grant, PageWindow};
use crate::lent::{Lent, LentBytes, PAGES_PER_OPEN};
use crate::page::{PAGE_WORDS, Page, PageStore};
use crate::paged::PageSource;
use crate::pool::{
    Frame, HeldPage, Link, OPEN_STATE_WORDS, OpenFields, PoolError, SessionFields, SessionPool,
};

/// Whether every copy outside the driver of the liveness cap whose parent
/// is `liveness` (a session's) is gone: the driver's own cap is the only
/// reference left to the Notification (`CAP_INFO_SOLE_REFERENCE`). Once it answers so it keeps
/// answering so, since only the driver could take a new reference through its
/// cap. A failed inquiry answers `false`, keeping what the cap guards.
fn sole_reference(liveness: u64) -> bool
{
    syscall::cap_info(liveness, syscall::CAP_INFO_SOLE_REFERENCE) == Ok(1)
}

/// Take back a page an open held as the pool takes it out: revoke the
/// client's cap on it and give it back. memmgr holds a page a client still
/// maps until that mapping goes (services/memmgr/docs/memory-pool.md
/// § Reclamation).
fn take_back(window: &mut PageWindow, page: HeldPage)
{
    let _ = syscall::cap_revoke_all(page.frame.words[0]);
    release_frame(window, page.frame);
}

/// Unmap `frame` from `window` and return it to memmgr. A page that will not
/// unmap is kept mapped, and stays charged, until the driver exits.
fn release_frame(window: &mut PageWindow, frame: Frame)
{
    if window.unmap(frame.page)
    {
        charged::release_page(Grant::from_words(frame.words));
    }
    else
    {
        std::os::seraph::log!(warn: "session: a page would not unmap");
    }
}

/// Delete the release SEND of an open the pool took out.
fn release_open_fields(fields: OpenFields)
{
    if fields.release_cap != 0
    {
        let _ = syscall::cap_delete(fields.release_cap);
    }
}

/// Revoke the copies of the liveness cap of a session the pool took out, and
/// delete it and the session's handle.
fn release_session_fields(fields: SessionFields)
{
    let _ = syscall::cap_revoke_all(fields.liveness_cap);
    let _ = syscall::cap_delete(fields.liveness_cap);
    let _ = syscall::cap_delete(fields.charge_cap);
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
    /// Whether each session keeps one page a read has given back
    /// ([`Self::keeping`]).
    keeps: bool,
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
            keeps: false,
        }
    }

    /// These sessions, each keeping one lent page past its release for its
    /// next read ([`crate::lent`]), so a client that reads a page at a time
    /// costs memmgr one request a session. The page stays charged to the
    /// session's node, so the driver gives every kept page back when memory
    /// runs short ([`Self::release_kept`]).
    #[must_use]
    pub const fn keeping(mut self) -> Self
    {
        self.keeps = true;
        self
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

    /// Take back the page the open holds under `cookie`, if any, as
    /// `FS_RELEASE_MEMORY` does: the client's cap on it is revoked, and the
    /// page is kept for the session's next read when the sessions keep pages
    /// ([`Self::keeping`]), its session keeps none yet, and nobody but the
    /// driver can reach it, or else given back to memmgr. `false` when the
    /// open is not live.
    pub fn release_held(&mut self, open: OpenRef, cookie: u64) -> bool
    {
        let Some(l) = self.sessions.open(open.0)
        else
        {
            return false;
        };
        if let Some((page, emptied)) = self.sessions.unhold(l, |h| h.cookie == cookie)
        {
            let revoked = syscall::cap_revoke_all(page.frame.words[0]).is_ok();
            // A client keeps what it mapped past the revoke, so a page is used
            // again only when its one mapping is the driver's own. With every
            // other cap on it gone, none can be added after the count.
            let alone =
                revoked && syscall::cap_info_memory_mappings(page.frame.words[0], 0, 1) == Ok(1);
            if alone
            {
                self.keep_or_release(l, page.frame);
            }
            else
            {
                release_frame(self.sessions.store_mut(), page.frame);
            }
            if let Some(emptied) = emptied
            {
                release_frame(self.sessions.store_mut(), emptied);
            }
        }
        true
    }

    /// Keep `frame`, a lent page's that nobody but the driver can reach, for
    /// the next read of the session of `open` ([`Self::keeping`]), or give it
    /// back to memmgr when the sessions keep none or that one keeps one.
    fn keep_or_release(&mut self, open: Link, frame: Frame)
    {
        let kept = self.keeps
            && self
                .sessions
                .session_of(open)
                .is_some_and(|session| self.sessions.keep(session, frame));
        if !kept
        {
            release_frame(self.sessions.store_mut(), frame);
        }
    }

    /// Give back the page every session keeps for its next read
    /// ([`Self::keeping`]); a later release keeps one again.
    pub fn release_kept(&mut self)
    {
        self.sessions.free_kept();
        self.release_freed();
    }

    /// Close the open: release its pages and its release SEND. When it was
    /// the last open of a session whose client holds no copy of its liveness
    /// cap any more, end that session too, as a sweep would, so its pages
    /// are given back before the close is answered: one
    /// `CAP_INFO_SOLE_REFERENCE` inquiry per close that empties a session.
    /// `false` when the open is not live.
    pub fn close(&mut self, open: OpenRef) -> bool
    {
        let Some(l) = self.sessions.open(open.0)
        else
        {
            return false;
        };
        let session = self.sessions.session_of(l);
        if let Some(fields) = self.sessions.remove_open(l, take_back)
        {
            release_open_fields(fields);
        }
        self.release_freed();
        if let Some(session) = session
        {
            let fields = self.sessions.session_fields(session);
            if fields.opens == 0 && sole_reference(fields.liveness_cap)
            {
                self.end_session(session);
            }
        }
        true
    }

    /// Close every open of `node`, in every session; takes no memory, so
    /// none is missed.
    pub fn close_node(&mut self, node: NodeId)
    {
        self.sessions.remove_opens_where(
            |fields| fields.node == node.raw(),
            take_back,
            release_open_fields,
        );
        self.release_freed();
    }

    /// Close every open, in every session, of a node `ended` answers `true`
    /// for: as [`Self::close_node`] for each such node, in one pass, for a
    /// driver that ends many nodes at once. Takes no memory, so none is
    /// missed.
    pub fn close_nodes_where(&mut self, ended: impl Fn(NodeId) -> bool)
    {
        self.sessions.remove_opens_where(
            |fields| ended(NodeId::from_raw_truncated(fields.node)),
            take_back,
            release_open_fields,
        );
        self.release_freed();
    }

    /// End every session whose client holds no copy of its liveness cap any
    /// more, with every open made in it, and give its pages back. Returns the
    /// sessions left. One `CAP_INFO_SOLE_REFERENCE` per live session.
    pub fn sweep_sessions(&mut self) -> usize
    {
        self.end_sessions_where(|_, fields| sole_reference(fields.liveness_cap));
        self.sessions.session_count()
    }

    /// Live opens, in every session.
    pub fn live_opens(&self) -> usize
    {
        self.sessions
            .live()
            .saturating_sub(self.sessions.session_count())
    }

    /// Release every open and end every session.
    pub fn release_all(&mut self)
    {
        self.end_sessions_where(|_, _| true);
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

    /// Make the page the session `id` names keeps for its next read a page of
    /// its records instead; `false` when it keeps none.
    pub(crate) fn add_kept(&mut self, id: u64) -> bool
    {
        let Ok(l) = self.session(id)
        else
        {
            return false;
        };
        self.sessions
            .take_kept(l)
            .is_some_and(|frame| self.sessions.add_page(l, frame.page, frame.words).is_ok())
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
    pub fn end_session_by_id(&mut self, id: u64) -> bool
    {
        let Ok(l) = self.session(id)
        else
        {
            return false;
        };
        self.end_session(l);
        true
    }

    /// End every session started on the endpoint `endpoint` names, as the
    /// end of that endpoint does: every cap minted on it is revoked by then,
    /// so no request can reach the sessions again. Returns how many ended.
    /// Takes no memory, so none is missed.
    pub fn end_sessions_on(&mut self, endpoint: u64) -> usize
    {
        self.end_sessions_where(|tag, _| tag == endpoint)
    }

    /// End every session whose endpoint tag and fields `matches` accepts, as
    /// [`Self::end_session`] does each. Returns how many ended.
    fn end_sessions_where(&mut self, matches: impl Fn(u64, &SessionFields) -> bool) -> usize
    {
        let ended = self.sessions.end_sessions_where(
            matches,
            take_back,
            release_open_fields,
            release_session_fields,
        );
        self.release_freed();
        ended
    }

    /// End the session `session` names: release each of its opens, revoke
    /// the copies of its liveness cap, delete its handle, and give back
    /// every page.
    fn end_session(&mut self, session: Link)
    {
        let ended = self
            .sessions
            .end_session(session, take_back, release_open_fields);
        if let Some(fields) = ended
        {
            release_session_fields(fields);
        }
        self.release_freed();
    }

    /// Unmap and release every page the pool gave back
    /// (`SessionPool::take_freed`).
    fn release_freed(&mut self)
    {
        while let Some(frame) = self.sessions.take_freed()
        {
            release_frame(self.sessions.store_mut(), frame);
        }
    }

    // ── lent pages ───────────────────────────────────────────────────────

    /// What a read on the open `open` needs before it can lend a page: room
    /// for the page's record, and the page.
    ///
    /// # Errors
    ///
    /// `Gone` when the open is not live, `Spent` when it holds
    /// [`PAGES_PER_OPEN`] pages, and `NeedPage` when its session's pages have
    /// no room for the record.
    pub(crate) fn lend_from(&mut self, open: OpenRef) -> Result<LendFrom, SessionRefusal>
    {
        let l = self.sessions.open(open.0).ok_or(SessionRefusal::Gone)?;
        let session = self.sessions.session_of(l).ok_or(SessionRefusal::Gone)?;
        if !self.sessions.holds_fewer_than(l, PAGES_PER_OPEN)
        {
            return Err(SessionRefusal::Spent);
        }
        let handle = self.sessions.session_fields(session).charge_cap;
        if !self.sessions.room_for_held(session)
        {
            return Err(SessionRefusal::NeedPage(handle));
        }
        let Some(frame) = self.sessions.take_kept(session)
        else
        {
            return Ok(LendFrom::Memmgr(handle));
        };
        // What an earlier read lent goes before the page is anyone's again.
        if let Some(page) = self.sessions.store_mut().page_mut(frame.page)
        {
            page.0 = [0; PAGE_WORDS];
        }
        Ok(LendFrom::Kept(frame))
    }

    /// The frame of `grant`, a page memmgr granted a read, mapped in the
    /// window.
    ///
    /// # Errors
    ///
    /// `Refused` when it cannot be mapped; the grant is then given back.
    pub(crate) fn map_lent(&mut self, grant: Grant) -> Result<Frame, SessionRefusal>
    {
        match self.sessions.store_mut().map(grant.cap)
        {
            Ok(page) => Ok(Frame {
                page,
                words: grant.words(),
            }),
            Err(code) =>
            {
                charged::release_page(grant);
                Err(SessionRefusal::Refused(code))
            }
        }
    }

    /// Fill `frame`, a zeroed page no client reaches, and hold it on the open
    /// `open` under `cookie`: the bytes `fill` answered and the client's
    /// map-only cap on the page; `None` when `fill` had nothing to lend.
    ///
    /// # Errors
    ///
    /// `fill`'s code, `TOO_MANY_OPEN` when the client's cap cannot be derived,
    /// and the refusal of the record ([`Self::lend_from`]). The page is kept
    /// for the session's next read or given back then, as it is for `None`,
    /// so a read at the end of a file costs its session no kept page.
    pub(crate) fn lend(
        &mut self,
        open: OpenRef,
        cookie: u64,
        frame: Frame,
        fill: impl FnOnce(&mut Page) -> Result<Option<LentBytes>, u64>,
    ) -> Result<Option<Lent>, SessionRefusal>
    {
        let lent = self.fill_and_hold(open, cookie, frame, fill);
        if !matches!(lent, Ok(Some(_)))
        {
            // No cap on the page left the driver.
            match self.sessions.open(open.0)
            {
                Some(l) => self.keep_or_release(l, frame),
                None => release_frame(self.sessions.store_mut(), frame),
            }
        }
        lent
    }

    /// [`Self::lend`], the page left to the caller when it is not held.
    fn fill_and_hold(
        &mut self,
        open: OpenRef,
        cookie: u64,
        frame: Frame,
        fill: impl FnOnce(&mut Page) -> Result<Option<LentBytes>, u64>,
    ) -> Result<Option<Lent>, SessionRefusal>
    {
        let page = self
            .sessions
            .store_mut()
            .page_mut(frame.page)
            .ok_or(SessionRefusal::Refused(ipc::fs_errors::IO_ERROR))?;
        let Some(bytes) = fill(page).map_err(SessionRefusal::Refused)?
        else
        {
            return Ok(None);
        };
        let cap = syscall::cap_derive(frame.words[0], syscall_abi::RIGHTS_MEM_MAP)
            .map_err(|_| SessionRefusal::Refused(ipc::fs_errors::TOO_MANY_OPEN))?;
        let held = self
            .sessions
            .open(open.0)
            .ok_or(PoolError::Gone)
            .and_then(|l| {
                self.sessions
                    .hold(l, HeldPage { cookie, frame }, PAGES_PER_OPEN)
            });
        match held
        {
            Ok(()) => Ok(Some(Lent { bytes, cap })),
            Err(e) =>
            {
                let _ = syscall::cap_delete(cap);
                Err(pool_refusal(e, || 0))
            }
        }
    }
}

/// Where the page a read lends comes from.
pub(crate) enum LendFrom
{
    /// The page the session kept, zeroed.
    Kept(Frame),
    /// memmgr, charged through this handle, the session's
    /// ([`charged::request_page`]).
    Memmgr(u64),
}
