// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/session/src/request.rs

//! The steps of the session requests that hold no storage: `FS_SESSION`
//! after the driver's check of its node, the session and the record of an
//! `FS_OPEN` (and of an `FS_CREATE` with `CREATE_OPEN`), and the page an
//! `FS_READ_MEMORY` lends
//! (services/fs/docs/fs-driver-protocol.md § Label 18, § Label 23).
//!
//! Each step takes the driver's sessions under their lock, and unlocks them
//! for each memmgr call, which only the thread holding the driver lock makes:
//! so a session's charge-only handle outlives the call, since only that
//! thread ends a session. Another thread of the driver can close opens
//! meanwhile (`Sessions::close_nodes_where`), and a page of records leaves its
//! session with the last of them, so a step looks for its record's room again
//! once it has the sessions back. Each returns the `fs_errors` code the driver
//! answers when it refuses, and leaves the reply to the driver; every cap a
//! refused step took is deleted by it. The endpoint every badged cap is
//! minted on is an argument, so the steps hold none of the driver's endpoints, and each
//! memmgr call is made on the calling thread's IPC buffer.

use std::sync::{Mutex, PoisonError};

use namespace_protocol::{NamespaceRights, NodeId, OpenRef, pack_open, pack_session, session_id};

use crate::Driver;
use crate::charged;
use crate::lent::{Lent, LentBytes};
use crate::page::Page;
use crate::paged::PageSource;
use crate::sessions::{LendFrom, SessionRefusal, Sessions};
use crate::sweep::SweepSchedule;

// A session's ids and the badges that carry them are one width.
const _: () = assert!(crate::pool::ID_BITS == namespace_protocol::KIND_ID_BITS);

/// A session `FS_SESSION` started: its id, the session cap whose badge
/// names it, and the client's copy of its liveness cap, both for the reply.
#[derive(Clone, Copy)]
pub struct Started
{
    /// The session's id.
    pub id: u64,
    /// A `SEND | IDENTIFY` cap on the driver's endpoint whose badge names
    /// the session.
    pub session_cap: u64,
    /// The zero-rights copy of the session's liveness Notification.
    pub liveness: u64,
}

/// `FS_SESSION`, once the driver has checked the node cap it came on and
/// deleted every cap past `handle` (`caps[0]`, the charge-only handle):
/// sweep the sessions when `sweeps` says a sweep is due, then start a
/// session charged through `handle`, in a first page memmgr charges to that
/// handle's node, which the session keeps for its life, and mint its session
/// cap on `service`, the SEND of the endpoint the request came in on,
/// carrying `RIGHTS_EP_IDENTIFY` beside `SEND`. The session is tagged with
/// `endpoint`, that endpoint's tag (`Sessions::start_session`), and counted
/// against its client ([`crate::tally`]).
///
/// # Errors
/// The `fs_errors` code to answer, in the order the steps refuse:
/// `TOO_MANY_OPEN` when the client holds all the sessions or slots it may, or
/// when the driver's `CSpace` cannot take the request's
/// caps ([`Driver::fund_headroom`]); memmgr's refusal of the page as
/// [`charged::request_page`] maps it; the liveness Notification's refusal;
/// `OUT_OF_MEMORY` when the reaper's queue has no room for the end of its
/// liveness cap; the session pool's ([`refusal_code`]); `IO_ERROR` when the
/// session cap cannot be minted, the session then ended. Nothing of a refused
/// session is kept and `handle` is deleted.
pub fn start_session<I: PageSource>(
    handle: u64,
    service: u64,
    endpoint: u64,
    sessions: &Mutex<Sessions<I>>,
    sweeps: &mut SweepSchedule,
    driver: &impl Driver,
) -> Result<Started, u64>
{
    let refuse = |code: u64| {
        let _ = syscall::cap_delete(handle);
        code
    };
    if sweeps.note_new()
    {
        sweep_sessions(sessions, sweeps);
    }
    let claim = sessions
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .tally()
        .claim_session(endpoint);
    let Some(claim) = claim
    else
    {
        return Err(refuse(ipc::fs_errors::TOO_MANY_OPEN));
    };
    if !driver.fund_headroom(endpoint)
    {
        return Err(refuse(ipc::fs_errors::TOO_MANY_OPEN));
    }
    // SAFETY: current_ipc_buf is this thread's registered IPC buffer.
    let grant = unsafe { charged::request_page(handle, std::os::seraph::current_ipc_buf()) }
        .map_err(refuse)?;
    let liveness = match Liveness::create()
    {
        Ok(liveness) => liveness,
        Err(code) =>
        {
            charged::release_page(grant);
            return Err(refuse(code));
        }
    };
    let started = sessions
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .start_session(grant, handle, liveness.parent, endpoint);
    let id = match started
    {
        Ok(id) =>
        {
            claim.keep();
            id
        }
        Err(refusal) =>
        {
            liveness.discard();
            charged::release_page(grant);
            return Err(refuse(refusal_code(refusal)));
        }
    };
    // A session cap carries no namespace rights: it names the session, and
    // FS_OPEN reads it from the cap the open carries. Its endpoint rights add
    // IDENTIFY, so its holder can ask the kernel whether a node cap is on this
    // driver's endpoint (SYS_ENDPOINT_IDENTIFY) and find the session for it.
    let minted = pack_session(id).and_then(|badge| {
        syscall::cap_derive_badge(
            service,
            syscall::RIGHTS_EP_SEND | syscall::RIGHTS_EP_IDENTIFY,
            badge,
        )
        .ok()
    });
    let Some(session_cap) = minted
    else
    {
        // Ending the session revokes the liveness child with its parent and
        // deletes the handle.
        sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .end_session_by_id(id);
        return Err(ipc::fs_errors::IO_ERROR);
    };
    Ok(Started {
        id,
        session_cap,
        liveness: liveness.child,
    })
}

/// End every session whose client holds no copy of its liveness cap any
/// more, and restart `sweeps` from the sessions left.
pub fn sweep_sessions<I: PageSource>(sessions: &Mutex<Sessions<I>>, sweeps: &mut SweepSchedule)
{
    let left = sessions
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .sweep_sessions();
    sweeps.swept(left);
}

/// The session `caps[0]` of a request names: the one capability of `FS_OPEN`
/// and of `FS_CREATE` with `CREATE_OPEN`, the most the request gate admits.
/// Every open is made in a session. On success the session cap is deleted. On a
/// refusal it is left for the caller to delete with its reply, and the error is
/// the `fs_errors` code: `INVALID_ARGUMENT` for no `caps[0]` or one on another
/// endpoint than `service`, `INVALID_BADGE` for one on `service` that is no
/// session cap.
///
/// # Errors
/// As above.
pub fn request_session(caps: &[u64], service: u64) -> Result<u64, u64>
{
    // A cap on another endpoint (or none) leaves the badge read refused.
    let &session_cap = caps.first().ok_or(ipc::fs_errors::INVALID_ARGUMENT)?;
    let id = match syscall::endpoint_badge(service, session_cap).map(session_id)
    {
        Ok(Some(id)) => id,
        Ok(None) => return Err(ipc::fs_errors::INVALID_BADGE),
        Err(_) => return Err(ipc::fs_errors::INVALID_ARGUMENT),
    };
    let _ = syscall::cap_delete(session_cap);
    Ok(id)
}

/// What an `FS_OPEN` asks for: the node, the rights the open cap carries, and
/// the service endpoint the open cap is minted on. The open cap carries the
/// node cap's rights and `SEND_GRANT`, as a node cap does, so `FS_WRITE_MEMORY`
/// can carry its source page on it.
#[derive(Clone, Copy)]
pub struct OpenRequest
{
    /// The node the open names.
    pub node_id: NodeId,
    /// The rights the open cap carries.
    pub rights: NamespaceRights,
    /// The endpoint the open cap is minted on.
    pub service: u64,
    /// That endpoint's tag (`crate::endpoints::tag_of`).
    pub endpoint: u64,
}

impl OpenRequest
{
    /// Mint the open cap of the open `id`: a badged `SEND_GRANT` whose badge
    /// names the open and carries the request's rights. `None` when the driver
    /// cannot derive it.
    #[must_use]
    pub fn mint(self, id: u64) -> Option<u64>
    {
        pack_open(id, self.rights).and_then(|badge| {
            syscall::cap_derive_badge(self.service, syscall::RIGHTS_EP_SEND_GRANT, badge).ok()
        })
    }
}

/// Record an open of `open.node_id` in the session `session` names, taking the
/// session another page when its pages are full, with the sessions unlocked,
/// since the request calls memmgr. The open's state lives in pages its client
/// pays for; what stays on the driver is the open cap's slot until the reply
/// moves the cap. Returns the open's id.
///
/// # Errors
/// The `fs_errors` code to answer: `TOO_MANY_OPEN` when the `CSpace` cannot be
/// topped up, the driver is spent or the session's client holds all the slots
/// it may, `LIMIT` when the page would exceed the max
/// of the session's node or an ancestor's, `INVALID_BADGE` when the session has
/// ended, and memmgr's other refusals as [`charged::request_page`] maps them.
pub fn record_open<I: PageSource>(
    session: u64,
    open: OpenRequest,
    sessions: &Mutex<Sessions<I>>,
    driver: &impl Driver,
) -> Result<u64, u64>
{
    if !driver.fund_headroom(open.endpoint)
    {
        return Err(ipc::fs_errors::TOO_MANY_OPEN);
    }
    loop
    {
        let recorded = sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .open_in_session(session, open.node_id);
        // Asked again after a page is added: only this thread records, and a
        // page no record was in stays, so the second try finds the added
        // page's room.
        match recorded
        {
            Ok(id) => return Ok(id),
            Err(refusal) => take_page(session, refusal, sessions).map_err(refusal_code)?,
        }
    }
}

/// When `refusal` asks for a page, take the session `session` names one: the
/// page it keeps for its next read, or else one claimed of its client's bound
/// and charged through the handle the refusal carries, with the sessions
/// unlocked for the memmgr call.
///
/// # Errors
/// The refusal to answer when no page could be added.
fn take_page<I: PageSource>(
    session: u64,
    refusal: SessionRefusal,
    sessions: &Mutex<Sessions<I>>,
) -> Result<(), SessionRefusal>
{
    let SessionRefusal::NeedPage(handle) = refusal
    else
    {
        return Err(refusal);
    };
    let mut locked = sessions.lock().unwrap_or_else(PoisonError::into_inner);
    if locked.add_kept(session)
    {
        return Ok(());
    }
    let claim = locked.claim_page(session)?;
    drop(locked);
    // Only the thread holding the driver lock ends a session, so the handle
    // outlives the call.
    // SAFETY: current_ipc_buf is this thread's registered IPC buffer.
    let grant = unsafe { charged::request_page(handle, std::os::seraph::current_ipc_buf()) }
        .map_err(SessionRefusal::Refused)?;
    let added = sessions
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .add_page(session, grant);
    match added
    {
        Ok(()) => claim.keep(),
        Err(_) => charged::release_page(grant),
    }
    added
}

/// The `fs_errors` code a request a session refused is answered.
#[must_use]
pub const fn refusal_code(refusal: SessionRefusal) -> u64
{
    match refusal
    {
        SessionRefusal::Gone => ipc::fs_errors::INVALID_BADGE,
        SessionRefusal::Refused(code) => code,
        // No step answers `NeedPage`: each takes the page and asks again
        // ([`take_page`]).
        SessionRefusal::NeedPage(_) | SessionRefusal::Spent => ipc::fs_errors::TOO_MANY_OPEN,
    }
}

/// Lend the client of `open`, whose requests come in on the endpoint the tag
/// `endpoint` names, a page under `cookie`, as `FS_READ_MEMORY` does
/// ([`crate::lent`]): `fill` writes the bytes of the file the page is to hold
/// into a zeroed page no client reaches, and answers where they lie, or
/// `None` when there is no byte to lend. The answer is what
/// [`crate::lent::reply`] takes.
///
/// The page is the one the session keeps, or else one memmgr charges through
/// the session's handle, asked for with the sessions unlocked. The room for
/// its record is found, and the page filled and recorded, in one hold of the
/// sessions' lock: `fill` runs with the sessions locked, so it takes no lock
/// that is held while the sessions are locked.
///
/// # Errors
/// The `fs_errors` code to answer, nothing then held: `fill`'s own;
/// `INVALID_BADGE` for an open that is not live; `TOO_MANY_OPEN` when the open
/// holds [`crate::lent::PAGES_PER_OPEN`] pages, its client holds all the slots
/// it may, or the driver's `CSpace` or page window is full; `OUT_OF_MEMORY` when the reaper's queue has no room for
/// the page's end; and memmgr's refusal of a page as
/// [`charged::request_page`] maps it.
pub fn lend_page<I: PageSource>(
    open: OpenRef,
    endpoint: u64,
    cookie: u64,
    sessions: &Mutex<Sessions<I>>,
    driver: &impl Driver,
    fill: impl FnOnce(&mut Page) -> Result<Option<LentBytes>, u64>,
) -> Result<Option<Lent>, u64>
{
    if !driver.fund_headroom(endpoint)
    {
        return Err(ipc::fs_errors::TOO_MANY_OPEN);
    }
    let lock = || sessions.lock().unwrap_or_else(PoisonError::into_inner);
    // The page granted for this read, once memmgr gave one.
    let mut granted = None;
    // Asks once more after each memmgr call, at most twice: the page is
    // granted once, and a record page added stays until this read records in
    // it, as in `record_open`.
    loop
    {
        let mut locked = lock();
        match locked.lend_from(open, granted)
        {
            Ok(LendFrom::Page(frame)) =>
            {
                return locked.lend(open, cookie, frame, fill).map_err(refusal_code);
            }
            Ok(LendFrom::Memmgr(handle, claim)) =>
            {
                drop(locked);
                // As in `take_page`, the handle outlives the call.
                // SAFETY: current_ipc_buf is this thread's registered IPC buffer.
                let grant =
                    unsafe { charged::request_page(handle, std::os::seraph::current_ipc_buf()) }?;
                granted = Some(lock().map_lent(grant, claim).map_err(refusal_code)?);
            }
            Err(refusal) =>
            {
                let session = locked.session_of(open);
                drop(locked);
                let added = session
                    .ok_or(refusal)
                    .and_then(|session| take_page(session, refusal, sessions));
                if let Err(refusal) = added
                {
                    if let Some(frame) = granted
                    {
                        lock().take_unlent(open, frame);
                    }
                    return Err(refusal_code(refusal));
                }
            }
        }
    }
}

/// The two caps of a new session's liveness Notification: the parent the
/// driver keeps on it, and the zero-rights child the `FS_SESSION` reply
/// hands the client (services/fs/docs/fs-driver-protocol.md § Label 23).
struct Liveness
{
    parent: u64,
    child: u64,
}

impl Liveness
{
    /// Retype a Notification from the driver's own object slab and derive
    /// the client's copy.
    ///
    /// # Errors
    /// The `fs_errors` code of the refusal: `OUT_OF_MEMORY` when the slab
    /// cannot be had for the retype (memmgr refuses the driver's own memory,
    /// which a later request can outlive), `TOO_MANY_OPEN` when the retype or
    /// the derivation is refused, as for a `CSpace` with no slot for the cap.
    fn create() -> Result<Self, u64>
    {
        let mut retype_refused = false;
        let parent = std::os::seraph::object_slab_retype(
            std::os::seraph::NOTIFICATION_RETYPE_BYTES,
            |slab| {
                let made = syscall::cap_create_notification(slab).ok();
                retype_refused = made.is_none();
                made
            },
        )
        .ok_or(
            if retype_refused
            {
                ipc::fs_errors::TOO_MANY_OPEN
            }
            else
            {
                ipc::fs_errors::OUT_OF_MEMORY
            },
        )?;
        // Zero rights: the copy can neither signal nor wait; holding it is
        // its only use.
        if let Ok(child) = syscall::cap_derive(parent, 0)
        {
            Ok(Self { parent, child })
        }
        else
        {
            let _ = syscall::cap_delete(parent);
            Err(ipc::fs_errors::TOO_MANY_OPEN)
        }
    }

    /// Delete both caps of a liveness object no session kept, which frees
    /// the Notification.
    fn discard(self)
    {
        let _ = syscall::cap_delete(self.child);
        let _ = syscall::cap_delete(self.parent);
    }
}
