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
//! Two opens of one file are two opens, so each keeps its own held pages, and
//! one open's `FS_CLOSE` touches no other. A held page is one lent via
//! `FS_READ_MEMORY` ([`crate::lent`], [`HeldPage`]): the cookie the client uses
//! to reference it, and the page, granted for the read alone and mapped in the
//! window of the session pages, whose grant's revoke takes the client's cap on
//! it back. An open also keeps [`OPEN_STATE_WORDS`] words that are the driver's
//! own: where its memory-cap reads stand, in the driver's form.
//!
//! A client derives what it likes from its cap on a page and its copy of a
//! liveness cap, so no method revokes one to its end: each makes at most
//! [`crate::ends::FIRST_CALLS`] calls that end capabilities, and hands the rest
//! to the reaper, room for which is promised before the client has the cap.

use core::num::NonZeroU64;

use namespace_protocol::{NodeId, OpenRef};
use syscall_abi::SyscallError;

#[cfg(target_os = "seraph")]
use crate::charged::Held;
use crate::ends::{Back, Backing, EndCaps, FirstCalls};
use crate::lent::{Lent, LentBytes, PAGES_PER_OPEN};
use crate::page::{Grant, Page};
use crate::paged::PageSource;
use crate::pool::{
    Frame, HeldPage, LendStep, Link, OPEN_STATE_WORDS, OpenFields, PoolError, SessionFields,
    SessionPool,
};
use crate::tally::{Charge, Claim, Tally};

/// What the end of `grant`, a page lent to a client of the endpoint tag
/// `tag`, gives back.
fn back_of(grant: Grant, tag: u64) -> Back
{
    Back::new(NonZeroU64::new(grant.region_id), Charge::slot(tag))
}

/// End `page`, which an open held, as the pool takes it out: its mapping goes
/// first, so what ends the client's caps on it needs neither the window nor the
/// sessions' lock, then its capability and its charge, with one of the calls
/// `first` has left or by the reaper. memmgr holds a page a client still maps
/// until that mapping goes (services/memmgr/docs/memory-pool.md § Reclamation).
fn take_back<B: Backing>(store: &mut B, first: &FirstCalls, page: HeldPage)
{
    let grant = Grant::from_words(page.frame.words);
    if store.unmap(page.frame.page)
    {
        store
            .ends()
            .end(grant.cap, back_of(grant, page.frame.tag), first);
    }
    else
    {
        keep_mapped(store, first, grant.cap);
    }
}

/// Leave a lent page that will not unmap, of the capability `cap`, where it is:
/// charged, and counted against its client, until the driver exits, and never
/// lent again. Its client's caps are
/// revoked with one of the calls `first` has left. What a tree keeps past that
/// call reads the bytes its client was lent and nothing else.
fn keep_mapped<B: Backing>(store: &B, first: &FirstCalls, cap: u64)
{
    if first.take()
    {
        let _ = store.revoke(cap);
    }
    store.ends().withdraw();
}

/// Unmap `frame`, on which no client holds a cap, and return it to memmgr. A
/// page that will not unmap is kept mapped, and stays charged and counted
/// against its client, until the driver exits.
fn release_frame<B: Backing>(store: &mut B, frame: Frame)
{
    if store.unmap(frame.page)
    {
        store.release(Grant::from_words(frame.words));
        store.ends().tally().give(Charge::slot(frame.tag));
    }
}

/// End the liveness cap of a session the pool took out, and every copy of it,
/// with one of the calls `first` has left or by the reaper, and delete the
/// session's handle, which no client derives from.
fn release_session_fields<B: Backing>(store: &B, first: &FirstCalls, fields: SessionFields)
{
    let back = Back::new(None, Charge::session(fields.endpoint));
    store.ends().end(fields.liveness_cap, back, first);
    store.delete(fields.charge_cap);
    store.ends().tally().give(Charge::slot(fields.endpoint));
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
    /// `TOO_MANY_OPEN` however the index would be funded. Or the session's
    /// client holds all it may of the driver ([`Tally`]).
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

/// The sessions of a driver, their pages in its window.
#[cfg(target_os = "seraph")]
pub type Sessions<I> = SessionTable<I, Held>;

/// Every session of the driver and every open made in one, in the
/// session's own pages, kept in `B`, the id index in pages of `I`. Shared by
/// the driver's threads under one `Mutex`; each method that releases a page of
/// the records releases it before it returns, with a memmgr call, and gives
/// each cap a client derives from its first call or the reaper (module docs).
pub struct SessionTable<I, B>
{
    /// The sessions, their opens, and the pages their opens hold.
    sessions: SessionPool<B, I>,
    /// Whether each session keeps one page a read has given back
    /// ([`Self::keeping`]).
    keeps: bool,
}

impl<I: PageSource, B: Backing> SessionTable<I, B>
{
    /// No open and no session; session pages are kept in `pages`, the id
    /// index lies in pages of `index` (the fat driver's are charged outside
    /// the system reserve), and the id counter is as wide as an open or
    /// session badge carries (`namespace_protocol::KIND_ID_BITS`).
    pub const fn new(pages: B, index: I) -> Self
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

    /// What each client holds of the driver.
    pub fn tally(&self) -> &Tally
    {
        self.sessions.store().ends().tally()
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
    /// driver can reach it, or else given back to memmgr. A page whose revoke
    /// one call does not end goes to the reaper. `false` when the open is not
    /// live.
    pub fn release_held(&mut self, open: OpenRef, cookie: u64) -> bool
    {
        let Some(l) = self.sessions.open(open.0)
        else
        {
            return false;
        };
        if let Some((page, emptied)) = self.sessions.unhold(l, |h| h.cookie == cookie)
        {
            self.end_released(l, page.frame);
            if let Some(emptied) = emptied
            {
                release_frame(self.sessions.store_mut(), emptied);
            }
        }
        true
    }

    /// End the client's caps on `frame`, a page released from the open `open`,
    /// as [`Self::release_held`] says.
    fn end_released(&mut self, open: Link, frame: Frame)
    {
        let grant = Grant::from_words(frame.words);
        let store = self.sessions.store_mut();
        let revoked = store.revoke(grant.cap);
        if revoked == Err(SyscallError::Interrupted as i64)
        {
            if store.unmap(frame.page)
            {
                store.ends().hand(grant.cap, back_of(grant, frame.tag));
            }
            else
            {
                store.ends().withdraw();
            }
            return;
        }
        store.ends().withdraw();
        // A client keeps what it mapped past the revoke, so a page is used
        // again only when its one mapping is the driver's own. With every
        // other cap on it gone, none can be added after the count.
        if revoked.is_ok() && store.mapped_once(grant.cap)
        {
            self.keep_or_release(open, frame);
        }
        else
        {
            release_frame(store, frame);
        }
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

    /// Close the open: release its pages. When it was the last open of a
    /// session whose client holds no copy of its liveness cap any more, end
    /// that session too, as a sweep would, so its pages are given back before
    /// the close is answered: one `CAP_INFO_SOLE_REFERENCE` inquiry per close
    /// that empties a session. `false` when the open is not live.
    pub fn close(&mut self, open: OpenRef) -> bool
    {
        let Some(l) = self.sessions.open(open.0)
        else
        {
            return false;
        };
        let session = self.sessions.session_of(l);
        let first = FirstCalls::new();
        self.sessions
            .remove_open(l, |store, page| take_back(store, &first, page));
        self.release_freed();
        if let Some(session) = session
        {
            let fields = self.sessions.session_fields(session);
            if fields.opens == 0 && self.sole_reference(fields.liveness_cap)
            {
                self.end_session(session, &first);
            }
        }
        true
    }

    /// Close every open of `node`, in every session; takes no memory, so
    /// none is missed.
    pub fn close_node(&mut self, node: NodeId)
    {
        self.close_nodes_where(|ended| ended == node);
    }

    /// Close every open, in every session, of a node `ended` answers `true`
    /// for: as [`Self::close_node`] for each such node, in one pass, for a
    /// driver that ends many nodes at once. Takes no memory, so none is
    /// missed.
    pub fn close_nodes_where(&mut self, ended: impl Fn(NodeId) -> bool)
    {
        let first = FirstCalls::new();
        self.sessions.remove_opens_where(
            |fields| ended(NodeId::from_raw_truncated(fields.node)),
            |store, page| take_back(store, &first, page),
        );
        self.release_freed();
    }

    /// End every session whose client holds no copy of its liveness cap any
    /// more, with every open made in it, and give its pages back. Returns the
    /// sessions left. One `CAP_INFO_SOLE_REFERENCE` per live session.
    pub fn sweep_sessions(&mut self) -> usize
    {
        self.end_sessions_where(|store, _, fields| store.sole_reference(fields.liveness_cap));
        self.sessions.session_count()
    }

    /// Whether every copy outside the driver of the liveness cap whose parent
    /// is `liveness` (a session's) is gone: the driver's own cap is the only
    /// reference left to the Notification (`CAP_INFO_SOLE_REFERENCE`). Once it
    /// answers so it keeps answering so, since only the driver could take a new
    /// reference through its cap. A failed inquiry answers `false`, keeping
    /// what the cap guards.
    fn sole_reference(&self, liveness: u64) -> bool
    {
        self.sessions.store().sole_reference(liveness)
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
        self.end_sessions_where(|_, _, _| true);
    }

    // ── sessions ─────────────────────────────────────────────────────────

    /// Start a session in `grant`, its first page, with its charge-only
    /// handle and the parent of its liveness cap, started on the endpoint
    /// `endpoint` names (`crate::endpoints::tag_of`; zero for the driver's
    /// service endpoint), which [`Self::end_sessions_on`] ends it with. The
    /// caller claimed the session of that client ([`Tally::claim_session`]), and
    /// keeps the claim when the session starts. Returns its id.
    ///
    /// # Errors
    ///
    /// `Refused` when the page cannot be mapped or the reaper has no room for
    /// the end of the liveness cap, `Spent` when the ids or the index are;
    /// nothing of the session is then kept and the grant, the handle and the
    /// liveness cap are the caller's still.
    pub fn start_session(
        &mut self,
        grant: Grant,
        handle: u64,
        liveness: u64,
        endpoint: u64,
    ) -> Result<u64, SessionRefusal>
    {
        let store = self.sessions.store_mut();
        if !store.ends().promise()
        {
            return Err(SessionRefusal::Refused(ipc::fs_errors::OUT_OF_MEMORY));
        }
        let page = store.map(grant.cap).map_err(|code| {
            store.ends().withdraw();
            SessionRefusal::Refused(code)
        })?;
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
                self.sessions.store().ends().withdraw();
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

    /// Count another page of records against the client of the session `id`
    /// names, before memmgr is asked for the page.
    ///
    /// # Errors
    ///
    /// `Gone` when the session is not live, `Spent` past the client's bound.
    pub(crate) fn claim_page(&self, id: u64) -> Result<Claim, SessionRefusal>
    {
        self.claim_slot(self.session(id)?)
    }

    fn claim_slot(&self, session: Link) -> Result<Claim, SessionRefusal>
    {
        self.tally()
            .claim_slot(self.sessions.endpoint_of(session))
            .ok_or(SessionRefusal::Spent)
    }

    /// Add `grant` to the session `id` names as another page, which the caller
    /// claimed ([`Self::claim_page`]); it keeps the claim when this takes the
    /// page.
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

    /// Record an open of `node` in the session `id` names. Returns the open's
    /// id.
    ///
    /// # Errors
    ///
    /// `Gone` when the session is not live, `NeedPage` when its pages are
    /// full, `Spent` when the ids or the index are.
    pub fn open_in_session(&mut self, id: u64, node: NodeId) -> Result<u64, SessionRefusal>
    {
        let l = self.session(id)?;
        let fields = OpenFields {
            node: node.raw(),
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
        self.end_session(l, &FirstCalls::new());
        true
    }

    /// End every session started on the endpoint `endpoint` names, as the
    /// end of that endpoint does. The caller has taken the endpoint's receive
    /// side out of service first, so no request can reach the sessions again,
    /// though caps minted on it may still be live. Returns how many ended.
    /// Takes no memory, so none is missed.
    pub fn end_sessions_on(&mut self, endpoint: u64) -> usize
    {
        self.end_sessions_where(|_, tag, _| tag == endpoint)
    }

    /// End every session whose endpoint tag and fields `matches` accepts, as
    /// [`Self::end_session`] does each. Returns how many ended.
    fn end_sessions_where(&mut self, matches: impl Fn(&B, u64, &SessionFields) -> bool) -> usize
    {
        let first = FirstCalls::new();
        let ended = self.sessions.end_sessions_where(
            matches,
            |store, page| take_back(store, &first, page),
            |store, fields| release_session_fields(store, &first, fields),
        );
        self.release_freed();
        ended
    }

    /// End the session `session` names: release each of its opens, end its
    /// liveness cap with every copy, delete its handle, and give back every
    /// page, the capabilities ended with the calls `first` has left or by the
    /// reaper.
    fn end_session(&mut self, session: Link, first: &FirstCalls)
    {
        let ended = self
            .sessions
            .end_session(session, |store, page| take_back(store, first, page));
        if let Some(fields) = ended
        {
            release_session_fields(self.sessions.store(), first, fields);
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

    /// Where the page a read on the open `open` lends comes from, once the
    /// page's record has room: `granted`, which [`Self::map_lent`] mapped for
    /// this read, or else the page the session keeps, or memmgr. A page it
    /// answers is lent ([`Self::lend`]) in the same hold of the sessions'
    /// lock, so nothing takes the room between
    /// ([`SessionPool::lend_step`]).
    ///
    /// # Errors
    ///
    /// `Gone` when the open is not live, `Spent` when it holds
    /// [`PAGES_PER_OPEN`] pages or its client may hold no page more, and
    /// `NeedPage` when its session's pages have no room for the record;
    /// `granted` is then the caller's still.
    pub(crate) fn lend_from(
        &mut self,
        open: OpenRef,
        granted: Option<Frame>,
    ) -> Result<LendFrom, SessionRefusal>
    {
        let l = self.sessions.open(open.0).ok_or(SessionRefusal::Gone)?;
        let session = self.sessions.session_of(l).ok_or(SessionRefusal::Gone)?;
        let handle = self.sessions.session_fields(session).charge_cap;
        match self.sessions.lend_step(l, PAGES_PER_OPEN, granted)
        {
            Ok(LendStep::Hold(frame)) => Ok(LendFrom::Page(frame)),
            Ok(LendStep::Take) => Ok(LendFrom::Memmgr(handle, self.claim_slot(session)?)),
            Err(e) => Err(pool_refusal(e, || handle)),
        }
    }

    /// The frame of `grant`, a page memmgr granted a read, mapped in the
    /// window, which keeps `claim`, the read's claim of the page.
    ///
    /// # Errors
    ///
    /// `Refused` when it cannot be mapped; the grant is then given back, and
    /// its claim with it.
    pub(crate) fn map_lent(&mut self, grant: Grant, claim: Claim) -> Result<Frame, SessionRefusal>
    {
        match self.sessions.store_mut().map(grant.cap)
        {
            Ok(page) =>
            {
                let tag = claim.tag();
                claim.keep();
                Ok(Frame {
                    page,
                    words: grant.words(),
                    tag,
                })
            }
            Err(code) =>
            {
                self.sessions.store().release(grant);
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
    /// `fill`'s code, `OUT_OF_MEMORY` when the reaper has no room for the end of
    /// the client's cap, `TOO_MANY_OPEN` when that cap cannot be derived, and the refusal of the record ([`Self::lend_from`]). The page is kept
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
            self.take_unlent(open, frame);
        }
        lent
    }

    /// Take back `frame`, a page a read on the open `open` did not lend, no
    /// cap on which left the driver: kept for the session's next read, or
    /// given back to memmgr.
    pub(crate) fn take_unlent(&mut self, open: OpenRef, frame: Frame)
    {
        match self.sessions.open(open.0)
        {
            Some(l) => self.keep_or_release(l, frame),
            None => release_frame(self.sessions.store_mut(), frame),
        }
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
        if !self.sessions.store().ends().promise()
        {
            return Err(SessionRefusal::Refused(ipc::fs_errors::OUT_OF_MEMORY));
        }
        let Some(cap) = self.sessions.store().derive_lent(frame.words[0])
        else
        {
            self.sessions.store().ends().withdraw();
            return Err(SessionRefusal::Refused(ipc::fs_errors::TOO_MANY_OPEN));
        };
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
                self.sessions.store().delete(cap);
                self.sessions.store().ends().withdraw();
                Err(pool_refusal(e, || 0))
            }
        }
    }
}

/// Where the page a read lends comes from.
pub(crate) enum LendFrom
{
    /// This page, zeroed: the one granted for the read, or the one the
    /// session kept.
    Page(Frame),
    /// memmgr, charged through this handle, the session's
    /// ([`charged::request_page`]), the page claimed of its client's bound.
    Memmgr(u64, Claim),
}

#[cfg(test)]
mod tests
{
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;

    use super::*;
    use crate::ends::FIRST_CALLS;
    use crate::page::PageStore;
    use crate::paged::test_source::BoxSource;
    use crate::tally::{Counts, Limits};

    /// The most calls a request makes, as a list's length.
    const CALLS: usize = 17;

    /// A kernel, a memmgr and a reaper that record what the sessions ask.
    #[derive(Default)]
    struct Fake
    {
        /// The mapped pages, and the capability each was mapped by.
        pages: BTreeMap<u32, (u64, Box<Page>)>,
        next_page: u32,
        /// The page that will not unmap.
        stuck: Option<u32>,
        ends: FakeEnds,
        released: RefCell<Vec<Grant>>,
        deleted: RefCell<Vec<u64>>,
    }

    struct FakeEnds
    {
        /// What each client holds.
        tally: Tally,
        /// The capabilities whose tree outlasts one call.
        large: Vec<u64>,
        /// The capabilities given a call, in order.
        called: RefCell<Vec<u64>>,
        /// The ends the reaper has.
        handed: RefCell<Vec<(u64, Back)>>,
        promised: Cell<usize>,
        /// The most the reaper promises; none for no bound.
        room: Option<usize>,
        /// The capabilities of the pages mapped now.
        mapped: RefCell<Vec<u64>>,
    }

    impl Default for FakeEnds
    {
        fn default() -> Self
        {
            let limits = Limits {
                sessions: 16,
                slots: 800,
            };
            Self {
                tally: Tally::new(limits, 16).unwrap(),
                large: Vec::new(),
                called: RefCell::default(),
                handed: RefCell::default(),
                promised: Cell::default(),
                room: None,
                mapped: RefCell::default(),
            }
        }
    }

    impl FakeEnds
    {
        fn use_promise(&self)
        {
            self.promised
                .set(self.promised.get().checked_sub(1).unwrap());
        }

        /// One call on `cap`: whether it ended.
        fn call(&self, cap: u64) -> bool
        {
            self.called.borrow_mut().push(cap);
            !self.large.contains(&cap)
        }
    }

    impl EndCaps for FakeEnds
    {
        fn tally(&self) -> &Tally
        {
            &self.tally
        }

        fn promise(&self) -> bool
        {
            let has_room = self.room.is_none_or(|room| self.promised.get() < room);
            if has_room
            {
                self.promised.set(self.promised.get() + 1);
            }
            has_room
        }

        fn withdraw(&self)
        {
            self.use_promise();
        }

        fn begin(&self, cap: u64, back: Back)
        {
            assert!(!self.mapped.borrow().contains(&cap), "still mapped");
            if self.call(cap)
            {
                self.use_promise();
                self.tally.give(back.charge());
            }
            else
            {
                self.handed.borrow_mut().push((cap, back));
            }
        }

        fn hand(&self, cap: u64, back: Back)
        {
            assert!(!self.mapped.borrow().contains(&cap), "still mapped");
            self.handed.borrow_mut().push((cap, back));
        }
    }

    impl PageStore for Fake
    {
        fn page(&self, no: u32) -> Option<&Page>
        {
            self.pages.get(&no).map(|(_, page)| page.as_ref())
        }

        fn page_mut(&mut self, no: u32) -> Option<&mut Page>
        {
            self.pages.get_mut(&no).map(|(_, page)| page.as_mut())
        }
    }

    impl Backing for Fake
    {
        type Ends = FakeEnds;

        fn ends(&self) -> &FakeEnds
        {
            &self.ends
        }

        fn map(&mut self, cap: u64) -> Result<u32, u64>
        {
            let no = self.next_page;
            self.next_page += 1;
            self.pages.insert(no, (cap, Box::new(Page::zeroed())));
            self.ends.mapped.borrow_mut().push(cap);
            Ok(no)
        }

        fn unmap(&mut self, no: u32) -> bool
        {
            if self.stuck == Some(no)
            {
                return false;
            }
            let (cap, _) = self.pages.remove(&no).unwrap();
            self.ends.mapped.borrow_mut().retain(|c| *c != cap);
            true
        }

        fn release(&self, grant: Grant)
        {
            self.released.borrow_mut().push(grant);
        }

        fn revoke(&self, cap: u64) -> Result<(), i64>
        {
            if self.ends.call(cap)
            {
                Ok(())
            }
            else
            {
                Err(SyscallError::Interrupted as i64)
            }
        }

        fn delete(&self, cap: u64)
        {
            self.deleted.borrow_mut().push(cap);
        }

        fn derive_lent(&self, cap: u64) -> Option<u64>
        {
            Some(cap + 5000)
        }

        fn sole_reference(&self, _cap: u64) -> bool
        {
            true
        }

        fn mapped_once(&self, _cap: u64) -> bool
        {
            true
        }
    }

    type Table = SessionTable<BoxSource, Fake>;

    const NODE: u64 = 40;
    const ENDPOINT: u64 = 7;

    /// The `n`th page memmgr grants.
    const fn grant(n: u64) -> Grant
    {
        Grant {
            cap: 100 + n,
            region_id: 1000 + n,
        }
    }

    /// The end of the `n`th page.
    fn end_of(n: u64) -> (u64, Back)
    {
        (
            100 + n,
            Back::new(NonZeroU64::new(1000 + n), Charge::slot(ENDPOINT)),
        )
    }

    /// What the sessions hold, all of [`ENDPOINT`]: a slot for each page
    /// mapped, for each session's handle and for its liveness cap.
    fn held(table: &Table) -> Counts
    {
        let sessions = table.sessions.session_count() as u64;
        Counts {
            sessions,
            slots: fake(table).pages.len() as u64 + 2 * sessions,
        }
    }

    /// What the client of [`ENDPOINT`] is counted as holding.
    fn counted(table: &Table) -> Counts
    {
        table.tally().held(ENDPOINT)
    }

    fn table() -> Table
    {
        Table::new(Fake::default(), BoxSource::new())
    }

    fn fake(table: &Table) -> &Fake
    {
        table.sessions.store()
    }

    /// Start a session in the page `page`: its id. Its liveness cap is 1 and
    /// its handle 2.
    fn start(table: &mut Table, page: u64) -> u64
    {
        let claim = table.tally().claim_session(ENDPOINT).unwrap();
        let id = table.start_session(grant(page), 2, 1, ENDPOINT).unwrap();
        claim.keep();
        id
    }

    fn open(table: &mut Table, session: u64) -> OpenRef
    {
        let node = NodeId::from_raw_truncated(NODE);
        OpenRef(table.open_in_session(session, node).unwrap())
    }

    /// Lend the page `page` on `open` under the cookie of its number.
    fn lend(table: &mut Table, open: OpenRef, page: u64) -> Result<Option<Lent>, SessionRefusal>
    {
        let claim = table.tally().claim_slot(ENDPOINT).unwrap();
        let frame = table.map_lent(grant(page), claim).unwrap();
        let Ok(LendFrom::Page(frame)) = table.lend_from(open, Some(frame))
        else
        {
            panic!("no room for the record");
        };
        table.lend(open, page, frame, |_| Ok(Some(LentBytes { at: 0, len: 1 })))
    }

    /// Two sessions of two opens, each open lent every page it can hold.
    fn full() -> (Table, [u64; 2])
    {
        let mut t = table();
        let sessions = [start(&mut t, 900), start(&mut t, 901)];
        let mut page = 0;
        for session in sessions
        {
            for _ in 0..2
            {
                let open = open(&mut t, session);
                for _ in 0..PAGES_PER_OPEN
                {
                    lend(&mut t, open, page).unwrap().unwrap();
                    page += 1;
                }
            }
        }
        assert!(fake(&t).ends.called.borrow().is_empty());
        assert_eq!(counted(&t), held(&t));
        (t, sessions)
    }

    // Defect caught: a path that ends what clients hold with a call for each,
    // so one request or sweep waits on as many trees as clients made; one that
    // hands an end over while its page is mapped (the fake refuses it); or one
    // that loses an end past the calls, and its page's charge with it.
    #[test]
    fn every_path_makes_a_requests_calls_at_most_and_hands_over_the_rest()
    {
        type Path = fn(&mut Table, [u64; 2]);
        // Each path, and the ends it has: 64 pages lent, two liveness caps.
        let paths: [(&str, Path, usize); 6] = [
            (
                "close_node",
                |t, _| t.close_node(NodeId::from_raw_truncated(NODE)),
                64,
            ),
            (
                "close_nodes_where",
                |t, _| t.close_nodes_where(|_| true),
                64,
            ),
            (
                "sweep_sessions",
                |t, _| assert_eq!(t.sweep_sessions(), 0),
                66,
            ),
            ("release_all", |t, _| t.release_all(), 66),
            (
                "end_sessions_on",
                |t, _| assert_eq!(t.end_sessions_on(ENDPOINT), 2),
                66,
            ),
            (
                "end_session_by_id",
                |t, sessions| assert!(t.end_session_by_id(sessions[0])),
                33,
            ),
        ];
        for (name, path, ends) in paths
        {
            let (mut t, sessions) = full();
            assert_eq!(fake(&t).ends.promised.get(), 66);
            path(&mut t, sessions);
            let fake = fake(&t);
            assert_eq!(fake.ends.called.borrow().len(), CALLS, "{name}");
            assert_eq!(fake.ends.handed.borrow().len(), ends - CALLS, "{name}");
            // An end the reaper has keeps its promise, and its slot counts
            // against its client until the reaper gives it back.
            assert_eq!(fake.ends.promised.get(), 66 - CALLS, "{name}");
            for (_, back) in fake.ends.handed.take()
            {
                t.tally().give(back.charge());
            }
            assert_eq!(counted(&t), held(&t), "{name}");
        }
    }

    // Defect caught: a budget too small for one open, so an honest client's
    // close is answered before its pages are back.
    #[test]
    fn a_close_of_a_full_open_ends_it_and_its_session_with_nothing_handed_over()
    {
        let mut t = table();
        let session = start(&mut t, 900);
        let open = open(&mut t, session);
        for page in 0..PAGES_PER_OPEN
        {
            lend(&mut t, open, page).unwrap().unwrap();
        }
        assert!(t.close(open));
        assert_eq!(t.session_of(open), None);
        assert!(!t.end_session_by_id(session), "the session ended too");
        let fake = fake(&t);
        assert_eq!(fake.ends.called.borrow().len() as u64, FIRST_CALLS);
        assert!(fake.ends.handed.borrow().is_empty());
        assert_eq!(fake.ends.promised.get(), 0);
        assert_eq!(*fake.deleted.borrow(), [2], "the handle");
        assert_eq!(*fake.released.borrow(), [grant(900)], "the record page");
        assert!(fake.pages.is_empty());
        assert_eq!(counted(&t), Counts::default());
    }

    // Defect caught: a page a client still holds caps on kept for the next
    // read, which would write another file's bytes where that client reads
    // them, or its end lost.
    #[test]
    fn a_release_one_call_does_not_end_gives_the_page_up()
    {
        let mut t = table().keeping();
        t.sessions.store_mut().ends.large = vec![100];
        let session = start(&mut t, 900);
        let open = open(&mut t, session);
        lend(&mut t, open, 0).unwrap().unwrap();
        lend(&mut t, open, 1).unwrap().unwrap();
        assert!(t.release_held(open, 0));
        assert_eq!(*fake(&t).ends.handed.borrow(), [end_of(0)]);
        assert!(matches!(
            t.lend_from(open, None),
            Ok(LendFrom::Memmgr(2, _))
        ));
        // The one whose caps ended is kept, its promise taken back.
        assert!(t.release_held(open, 1));
        assert_eq!(*fake(&t).ends.called.borrow(), [100, 101]);
        assert_eq!(fake(&t).ends.promised.get(), 2, "the liveness cap, page 0");
        assert!(fake(&t).released.borrow().is_empty());
        assert!(t.add_kept(session));
        assert!(!t.add_kept(session));
        // Page 0 counts until the reaper has ended it.
        let Counts { sessions, slots } = held(&t);
        assert_eq!(
            counted(&t),
            Counts {
                sessions,
                slots: slots + 1
            }
        );
    }

    // Defect caught: a client at its bound that memmgr is asked a page for, or
    // whose refusal reaches another client, or that stays refused once it gave
    // a page back.
    #[test]
    fn a_client_at_its_bound_is_refused_and_another_is_not()
    {
        const OTHER: u64 = 9;
        let mut t = table();
        let session = start(&mut t, 900);
        let open = open(&mut t, session);
        lend(&mut t, open, 0).unwrap().unwrap();
        while let Some(claim) = t.tally().claim_slot(ENDPOINT)
        {
            claim.keep();
        }
        assert!(matches!(
            t.lend_from(open, None),
            Err(SessionRefusal::Spent)
        ));
        assert!(matches!(t.claim_page(session), Err(SessionRefusal::Spent)));
        assert!(t.tally().claim_session(ENDPOINT).is_none());
        assert!(t.release_held(open, 0));
        t.claim_page(session).unwrap().keep();
        assert!(matches!(t.claim_page(session), Err(SessionRefusal::Spent)));

        let claim = t.tally().claim_session(OTHER).unwrap();
        let other = t.start_session(grant(901), 4, 3, OTHER).unwrap();
        claim.keep();
        let theirs = self::open(&mut t, other);
        assert!(matches!(
            t.lend_from(theirs, None),
            Ok(LendFrom::Memmgr(4, claim)) if claim.tag() == OTHER
        ));
    }

    // Defect caught: a record, or an end promised the reaper, that no counted
    // slot stands for, so that a client at its bound still grows the id index
    // or the reaper's queue.
    #[test]
    fn a_clients_slots_bound_its_index_and_its_ends()
    {
        /// The most sessions and opens one page of records holds.
        const RECORDS_PER_PAGE: u64 = 32;
        let mut t = table();
        let session = start(&mut t, 900);
        let node = NodeId::from_raw_truncated(NODE);
        let mut page = 0;
        let mut opens = 1;
        loop
        {
            if t.open_in_session(session, node).is_ok()
            {
                opens += 1;
                continue;
            }
            let Ok(claim) = t.claim_page(session)
            else
            {
                break;
            };
            t.add_page(session, grant(page)).unwrap();
            claim.keep();
            page += 1;
        }
        let slots = counted(&t).slots;
        assert_eq!(opens, t.sessions.live() as u64);
        assert!(
            opens <= RECORDS_PER_PAGE * slots,
            "{opens} in {slots} slots"
        );
        assert!(t.sessions.index_heads() <= 2 * t.sessions.live());
        assert_eq!(
            fake(&t).ends.promised.get(),
            1,
            "a page of records has no end"
        );

        let mut t = table();
        let session = start(&mut t, 900);
        let mut page = 0;
        'bound: loop
        {
            let open = open(&mut t, session);
            for _ in 0..PAGES_PER_OPEN
            {
                if t.lend_from(open, None).is_err()
                {
                    break 'bound;
                }
                lend(&mut t, open, page).unwrap().unwrap();
                page += 1;
            }
        }
        assert!(fake(&t).ends.promised.get() as u64 <= counted(&t).slots);
        assert_eq!(fake(&t).ends.promised.get() as u64, page + 1);
    }

    // Defect caught: a page lent, or a session made, whose end has no room, and
    // a refusal that takes something of another request with it.
    #[test]
    fn a_refused_promise_answers_its_request_and_leaves_the_rest()
    {
        const REFUSED: SessionRefusal = SessionRefusal::Refused(ipc::fs_errors::OUT_OF_MEMORY);
        let mut t = table();
        t.sessions.store_mut().ends.room = Some(2);
        let session = start(&mut t, 900);
        let open = open(&mut t, session);
        lend(&mut t, open, 0).unwrap().unwrap();
        assert_eq!(lend(&mut t, open, 1), Err(REFUSED));
        assert_eq!(*fake(&t).released.borrow(), [grant(1)]);
        assert_eq!(t.start_session(grant(901), 4, 3, ENDPOINT), Err(REFUSED));
        assert_eq!(counted(&t), held(&t));
        assert_eq!(fake(&t).ends.promised.get(), 2);
        assert!(fake(&t).ends.called.borrow().is_empty());
        // The page lent before is still held, and its release makes room.
        assert!(t.release_held(open, 0));
        assert_eq!(*fake(&t).ends.called.borrow(), [100]);
        lend(&mut t, open, 2).unwrap().unwrap();
    }

    // Defect caught: the end of a page still in the driver's window handed
    // over, which would give memmgr a page the driver maps.
    #[test]
    fn a_page_that_will_not_unmap_is_not_handed_over()
    {
        for large in [vec![], vec![100]]
        {
            for close in [false, true]
            {
                let mut t = table();
                t.sessions.store_mut().ends.large = large.clone();
                let session = start(&mut t, 900);
                let open = open(&mut t, session);
                lend(&mut t, open, 0).unwrap().unwrap();
                let lent = t.sessions.store().next_page - 1;
                t.sessions.store_mut().stuck = Some(lent);
                assert!(if close
                {
                    t.close(open)
                }
                else
                {
                    t.release_held(open, 0)
                });
                let fake = fake(&t);
                assert!(fake.ends.handed.borrow().is_empty());
                assert_eq!(fake.ends.called.borrow().first(), Some(&100));
                assert!(!fake.released.borrow().contains(&grant(0)));
                assert!(fake.pages.contains_key(&lent));
                // What stays mapped stays counted.
                assert_eq!(counted(&t), held(&t));
                // The liveness cap's promise, until the close ends it.
                assert_eq!(fake.ends.promised.get(), usize::from(!close));
            }
        }
    }
}
