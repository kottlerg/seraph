// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/session/src/request.rs

//! The steps of the session requests that hold no storage: `FS_SESSION`
//! after the driver's check of its node, the session and the record of an
//! `FS_OPEN` (and of an `FS_CREATE` with `CREATE_OPEN`), and the room an
//! `FS_READ_MEMORY` needs for its held page
//! (services/fs/docs/fs-driver-protocol.md § Label 18, § Label 23).
//!
//! Each step takes the driver's sessions under their lock, and unlocks them
//! for each memmgr call, which only the thread holding the driver lock makes:
//! so a session's charge-only handle outlives the call, since only that
//! thread ends a session. Each returns the `fs_errors` code the driver
//! answers when it refuses, and leaves the reply to the driver; every cap a
//! refused step took is deleted by it. The endpoint every badged cap is
//! minted on is an argument, so the steps hold none of the driver's endpoints, and each
//! memmgr call is made on the calling thread's IPC buffer.

use std::sync::{Mutex, MutexGuard, PoisonError};

use ipc::IpcMessage;
use namespace_protocol::{NamespaceRights, NodeId, OpenRef, pack_open, pack_session, session_id};

use crate::Driver;
use crate::charged;
use crate::paged::PageSource;
use crate::sessions::{SessionRefusal, Sessions};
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
/// `endpoint`, that endpoint's tag (`Sessions::start_session`).
///
/// # Errors
/// The `fs_errors` code to answer, in the order the steps refuse:
/// `TOO_MANY_OPEN` when the driver's `CSpace` cannot take the request's
/// caps ([`Driver::fund_headroom`]); memmgr's refusal of the page as
/// [`charged::request_page`] maps it; the liveness Notification's refusal;
/// the session pool's ([`refusal_code`]); `IO_ERROR` when the session cap
/// cannot be minted, the session then ended. Nothing of a refused session is
/// kept and `handle` is deleted.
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
        sweep_sessions(sessions, sweeps, driver);
    }
    if !driver.fund_headroom()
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
        Ok(id) => id,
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
            .end_session_by_id(id, driver);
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
pub fn sweep_sessions<I: PageSource>(
    sessions: &Mutex<Sessions<I>>,
    sweeps: &mut SweepSchedule,
    driver: &impl Driver,
)
{
    let left = sessions
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .sweep_sessions(driver);
    sweeps.swept(left);
}

/// The session a request's `caps[0]` names, and the release SEND its
/// `caps[1]` carries (0 for none): the caps of `FS_OPEN` and of `FS_CREATE`
/// with `CREATE_OPEN`. Every open is made in a session. On success the
/// session cap and every cap past the release SEND are deleted, and the SEND
/// is the caller's. On a refusal every cap is left for the caller to delete
/// with its reply, and the error is the `fs_errors` code: `INVALID_ARGUMENT`
/// for no `caps[0]` or one on another endpoint than `service`,
/// `INVALID_BADGE` for one on `service` that is no session cap.
///
/// # Errors
/// As above.
pub fn request_session(msg: &IpcMessage, service: u64) -> Result<(u64, u64), u64>
{
    let all = msg.caps();
    // A cap on another endpoint (or none) leaves the badge read refused.
    let session = all
        .first()
        .map(|&cap| syscall::endpoint_badge(service, cap).map(session_id));
    let id = match session
    {
        Some(Ok(Some(id))) => id,
        Some(Ok(None)) => return Err(ipc::fs_errors::INVALID_BADGE),
        _ => return Err(ipc::fs_errors::INVALID_ARGUMENT),
    };
    let (release_send, rest) = match all.get(1..).and_then(<[u64]>::split_first)
    {
        Some((&send, rest)) => (send, rest),
        None => (0, &[][..]),
    };
    let _ = all.first().copied().map(syscall::cap_delete);
    for &cap in rest
    {
        let _ = syscall::cap_delete(cap);
    }
    Ok((id, release_send))
}

/// What an `FS_OPEN` asks for: the node, the rights the open cap carries,
/// the release SEND the open keeps (0 for none), and the service endpoint the
/// open cap is minted on. The open cap carries the node cap's rights and
/// `SEND_GRANT`, as a node cap does, so `FS_WRITE_MEMORY` can carry its
/// source page on it.
#[derive(Clone, Copy)]
pub struct OpenRequest
{
    /// The node the open names.
    pub node_id: NodeId,
    /// The rights the open cap carries.
    pub rights: NamespaceRights,
    /// The endpoint the open cap is minted on.
    pub service: u64,
    /// The release SEND the open keeps; 0 for none.
    pub release_send: u64,
}

impl OpenRequest
{
    /// Delete the release SEND, for a refusal before the open keeps it, and
    /// return `code` to answer.
    #[must_use]
    pub fn refuse(self, code: u64) -> u64
    {
        if self.release_send != 0
        {
            let _ = syscall::cap_delete(self.release_send);
        }
        code
    }

    /// Mint the open cap of the open `id`: a badged `SEND_GRANT` whose badge
    /// names the open and carries the request's rights. `None` when the
    /// driver cannot derive it.
    #[must_use]
    pub fn mint(self, id: u64) -> Option<u64>
    {
        pack_open(id, self.rights).and_then(|badge| {
            syscall::cap_derive_badge(self.service, syscall::RIGHTS_EP_SEND_GRANT, badge).ok()
        })
    }
}

/// Record an open of `open.node_id` in the session `session` names, with
/// its release SEND, taking the session another page when its pages are
/// full, with the sessions unlocked, since the request calls memmgr. The
/// open's state lives in pages its client pays for; what stays on the driver
/// is the release SEND's slot and the open cap's. Returns the open's id.
///
/// # Errors
/// The `fs_errors` code to answer, the SEND deleted: `TOO_MANY_OPEN` when
/// the `CSpace` cannot be topped up or the driver is spent, `LIMIT` when the
/// page would exceed the max of the session's node or an ancestor's,
/// `INVALID_BADGE` when the session has ended, and memmgr's other refusals
/// as [`charged::request_page`] maps them.
pub fn record_open<I: PageSource>(
    session: u64,
    open: OpenRequest,
    sessions: &Mutex<Sessions<I>>,
    driver: &impl Driver,
) -> Result<u64, u64>
{
    if !driver.fund_headroom()
    {
        return Err(open.refuse(ipc::fs_errors::TOO_MANY_OPEN));
    }
    loop
    {
        let recorded = sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .open_in_session(session, open.node_id, open.release_send);
        // Asked again after a page is added: only this thread records an
        // open, so the second try finds the added page's room.
        match recorded
        {
            Ok(id) => return Ok(id),
            Err(refusal) => take_page(session, refusal, sessions)
                .map_err(|refusal| open.refuse(refusal_code(refusal)))?,
        }
    }
}

/// When `refusal` asks for a page, take the session `session` names one,
/// charged through the handle the refusal carries, with the sessions
/// unlocked for the memmgr call, and add it.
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
    // Only the thread holding the driver lock ends a session, so the handle
    // outlives the call.
    // SAFETY: current_ipc_buf is this thread's registered IPC buffer.
    let grant = unsafe { charged::request_page(handle, std::os::seraph::current_ipc_buf()) }
        .map_err(SessionRefusal::Refused)?;
    let added = sessions
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .add_page(session, grant);
    if added.is_err()
    {
        charged::release_page(grant);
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

/// Before a memory-cap read on `open`, make room in its session for the
/// record of the page the read holds ([`take_page`]), as
/// [`lock_with_held_room`] does, for a driver whose held pages no other
/// thread takes off: the room then stays until the read uses it, though the
/// sessions are unlocked. `Ok` for an open that is not live, which the read
/// refuses.
///
/// # Errors
/// The `fs_errors` code to answer.
pub fn fund_held_page<I: PageSource>(
    open: OpenRef,
    sessions: &Mutex<Sessions<I>>,
) -> Result<(), u64>
{
    lock_with_held_room(open, sessions).map(drop)
}

/// The driver's sessions, locked, with room in the session of `open` for the
/// record of one held page, taking the session a page with the sessions
/// unlocked when it needs one ([`take_page`]). The room stays while the lock
/// is held: once it is let go, another thread that takes a held page off
/// (`Sessions::take_held`) can take the room's page with it. An open that is
/// not live needs no room; the read refuses it.
///
/// # Errors
/// The `fs_errors` code to answer.
pub fn lock_with_held_room<I: PageSource>(
    open: OpenRef,
    sessions: &Mutex<Sessions<I>>,
) -> Result<MutexGuard<'_, Sessions<I>>, u64>
{
    loop
    {
        let locked = sessions.lock().unwrap_or_else(PoisonError::into_inner);
        let (Err(refusal), Some(session)) = (locked.room_for_held(open), locked.session_of(open))
        else
        {
            return Ok(locked);
        };
        drop(locked);
        take_page(session, refusal, sessions).map_err(refusal_code)?;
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
