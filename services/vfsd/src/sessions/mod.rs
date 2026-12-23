// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/src/sessions/mod.rs

//! The session minter's sessions (`services/vfsd/docs/vfs-ipc-interface.md`
//! § Session minter; `services/vfsd/docs/namespace-composition.md` § Session
//! endpoints).
//!
//! A minter's requests arrive on the service endpoint and are checked against
//! `vfsd_labels::MINTER_TABLE` and read by `vfsd_labels::decode_minter`
//! before a handler here sees them ([`serve_minter`]). An opened session's
//! receive side joins one of vfsd's session wait sets before any request or
//! receive thread can find the session ([`open`]), and that set's receive
//! thread serves every request on it ([`set_loop`]): on a synthetic node,
//! the tree as a session endpoint serves it (`root_backend::SessionTree`),
//! with every node cap minted on the session's SEND, so the minter's revoke
//! ends it; on an anchor, a relay to the driver cap vfsd holds for it.
//!
//! The records are the host-tested `vfsd-session` crate's. All of them, and
//! every session's record page, are read and written under
//! [`Sessions::state`], which is held across no IPC. It is taken inside
//! `VfsdRuntime::root_backend` only where the owners state follows the tree
//! ([`owners_follow`]) and where a walk on the session's endpoint crosses a
//! mount on the session's endpoint to its driver ([`serve_tree`]), and
//! `root_backend` is never taken inside it. The wait sets are made under
//! [`Sessions::sets`], held across the retype and the thread spawn, and never
//! together with either.
//!
//! Every cap a session reaches a filesystem driver through is minted on an
//! endpoint vfsd made for that session and driver ([`drivers`]): a walk's
//! crossing of a mount, a lookup relayed to the root filesystem, and an
//! anchor's walk ([`enter`]). One such endpoint is made at a time, under
//! [`Sessions::making`], which is taken inside neither lock.
//!
//! A session's caps are used outside the lock: a minter request mints on the
//! session's SEND under it ([`mint_root`]), but a receive thread takes its
//! request from the receive side, mints on the SEND and relays to an anchor's
//! held cap after letting go of it. A session closed while its set's thread
//! serves it therefore keeps its caps until the thread has answered
//! (`session::Serving`), so no slot the thread uses is freed, and taken by
//! another cap, under it.

use std::os::seraph::{mem_map_funded, reserve_pages, startup_info};

use ipc::serve::Reply;
use ipc::vfsd_labels::{
    self, MAX_ANCHORS, MINTER_TABLE, Minter, MinterRequest, OWNERS_LOST, OWNERS_RETURNED, OwnerId,
    RootPath, SessionId,
};
use ipc::{IpcMessage, fs_errors, fs_labels, memmgr_errors, memmgr_labels, ns_labels, vfsd_errors};
use namespace_protocol::{
    NamespaceBackend, NamespaceRights, NodeId, NsError, forward_rights_word, gate,
    relay_rights_word,
};
use root_backend::{SessionRoot, SessionTree, VfsdRootBackend, WalkStart};
use session::drivers::Drivers;
use session::refusal::refusal_label;
use session::{
    Anchor, Anchors, MAX_SESSIONS, MAX_SETS, Owners, PAGE_BYTES, SESSIONS_PER_SET, Serving, Table,
    Watches, anchor_index, anchor_node, set_of,
};
use syscall_abi::{MAP_WRITABLE, PAGE_SIZE, SyscallError};

use crate::lock::{Held, Locked};
use crate::{FALLTHROUGH_TIMEOUT_MS, OWNERS_PATH, VfsdRuntime};

mod drivers;

pub(crate) use drivers::instance_gone;
use drivers::{Driver, Endpoint, Run, Unreached};

/// One open session: the caps its minter handed vfsd, and the record page
/// charged to its node.
struct Open
{
    /// The RECV side of the session's endpoint, a member of its wait set.
    receive: u64,
    /// The unbadged SEND on the session's endpoint every cap of the session
    /// is minted from.
    mint: u64,
    /// The charge-only handle to the session's node.
    charge: u64,
    /// The record page's Memory cap, and memmgr's region id that gives it
    /// back.
    page_cap: u64,
    page_region: u64,
}

/// What vfsd keeps of its minters' sessions and watches.
struct State
{
    table: Table<Open>,
    /// Each watch's Notification.
    watches: Watches<u64>,
    owners: Owners,
    /// The session each receive thread serves, and what one closed meanwhile
    /// held.
    serving: Serving<(Open, [u64; MAX_ANCHORS])>,
    /// Each open session's endpoints to the drivers it reaches, and its run.
    drivers: Drivers<Endpoint, Run>,
}

/// vfsd's session state ([`VfsdRuntime::sessions`]).
pub struct Sessions
{
    state: Locked<State>,
    /// Each session wait set's cap, zero until its first session opens.
    sets: Locked<[u64; MAX_SETS]>,
    /// Held while a session's endpoint to a driver is made
    /// (`drivers::reach`), so one is made at a time; taken inside neither
    /// `state` nor `VfsdRuntime::root_backend`.
    making: Locked<()>,
    /// First VA of the window that maps the record pages: slot `s`'s page
    /// lies at `window + s * PAGE_SIZE`. Reserved for the process's life.
    window: u64,
    /// vfsd's own address space.
    aspace: u64,
    /// The pool index of `/data/owners` in vfsd's tree.
    owners_node: u32,
}

impl Sessions
{
    /// The empty state, with the record-page window reserved; `None` when
    /// the heap cannot hold the table or the window cannot be reserved.
    pub fn new(aspace: u64, owners_node: u32) -> Option<Self>
    {
        let table = Table::new()?;
        let serving = Serving::new()?;
        let drivers = Drivers::new()?;
        let window = reserve_pages(MAX_SESSIONS as u64).ok()?.va_start();
        Some(Self {
            state: Locked::new(State {
                table,
                watches: Watches::default(),
                owners: Owners::default(),
                serving,
                drivers,
            }),
            sets: Locked::new([0; MAX_SETS]),
            making: Locked::new(()),
            window,
            aspace,
            owners_node,
        })
    }

    fn lock(&self) -> Held<'_, State>
    {
        self.state.lock()
    }

    /// The VA of slot `slot`'s record page.
    fn page_va(&self, slot: u16) -> u64
    {
        // A slot is below MAX_SESSIONS, and the window reserves a page for
        // each, so neither operation wraps.
        u64::from(slot)
            .wrapping_mul(PAGE_SIZE)
            .wrapping_add(self.window)
    }

    /// Unmap the record page of `slot`, whose session the caller has just
    /// freed in the table under the [`Self::state`] it holds.
    fn unmap_page(&self, slot: u16)
    {
        // SAFETY: the page of the slot just freed is mapped, and the lock the
        // caller holds keeps every reference into it from being made until
        // the slot is taken again, after its next map.
        if unsafe { syscall::mem_unmap(self.aspace, self.page_va(slot), 1) }.is_err()
        {
            std::os::seraph::log!(error: "session: a record page stayed mapped");
        }
    }

    /// The anchors of the session in `slot`.
    ///
    /// The caller holds [`Self::state`] and has found the session open, or
    /// holds its `Joining`: a slot's page is mapped from before its session
    /// is entered in the table until after it is taken out, both under the
    /// lock.
    fn anchors<'g>(&self, _held: &'g mut State, slot: u16) -> Anchors<'g>
    {
        // SAFETY: the slot holds a session, and `_held`, borrowed from the
        // guard of the lock under which the page is mapped while the slot
        // holds it, keeps the lock held while the reference lives; so its page
        // is mapped writable at a page-aligned VA of the window, the size and
        // alignment of the array, every bit pattern of which is valid. Only
        // this module reaches the window, only through this function, and the
        // exclusive borrow of the state makes the reference the only one.
        Anchors(unsafe { &mut *(self.page_va(slot) as *mut [u8; PAGE_BYTES]) })
    }

    /// The owners state changed by `change`, and each watch told of it with
    /// `bit` when it did.
    fn tell_owners(&self, change: fn(&mut Owners) -> bool, bit: u64)
    {
        let mut state = self.lock();
        if change(&mut state.owners)
        {
            for &notification in state.watches.values()
            {
                // A Notification its watcher deleted is the watcher's loss.
                let _ = syscall::notification_send(notification, bit);
            }
        }
    }
}

/// Follow the mount at `/data/owners` in `tree`, which the caller holds
/// locked in the hold that installed or removed a mount: the owners state is
/// whether the node holds a mount (mounted, restarting, or being removed),
/// and each watch is told when that changes. Read in that hold, the state
/// moves in the tree's own order, whatever path spelled the mount point.
pub fn owners_follow(rt: &VfsdRuntime, tree: &VfsdRootBackend)
{
    if tree.holds_mount(rt.sessions.owners_node)
    {
        rt.sessions.tell_owners(Owners::returned, OWNERS_RETURNED);
    }
    else
    {
        rt.sessions.tell_owners(Owners::lost, OWNERS_LOST);
    }
}

// ── Minter requests ────────────────────────────────────────────────────────

/// Serve a session-minter label received on the service endpoint: the gate
/// table and the decoder first, then its handler, which replies.
pub fn serve_minter(
    rt: &'static VfsdRuntime,
    recv: &IpcMessage,
    ipc_buf: *mut u64,
    reply: &mut Reply,
)
{
    let admitted = match ipc::gate::gate(&MINTER_TABLE, recv)
    {
        Ok(admitted) => admitted,
        Err(refused) =>
        {
            reply.set(refused.reply());
            return;
        }
    };
    let (minter, request) = match vfsd_labels::decode_minter(&admitted)
    {
        Ok(decoded) => decoded,
        Err(code) =>
        {
            delete_caps(recv.caps());
            reply.set_status(code);
            return;
        }
    };
    let answer = match request
    {
        MinterRequest::Open {
            receive,
            mint,
            charge,
        } => open(rt, minter, [receive, mint, charge], ipc_buf),
        MinterRequest::End { session } => end(rt, minter, session, ipc_buf),
        MinterRequest::Reset => Ok(reset(rt, minter, ipc_buf)),
        MinterRequest::PathRoot {
            session,
            rights,
            path,
        } => path_root(rt, minter, session, rights, &path, ipc_buf),
        MinterRequest::OwnerRoot {
            session,
            rights,
            owner,
        } => owner_root(rt, minter, session, rights, owner, ipc_buf),
        MinterRequest::Watch { notification } => watch(rt, minter, notification),
        MinterRequest::Unwatch { watch } => unwatch(rt, minter, watch),
        MinterRequest::OwnersState => Ok(rt.sessions.lock().owners.state().reply()),
    };
    match answer
    {
        Ok(msg) => reply.set_or_delete_caps(msg),
        Err(code) => reply.set_status(code),
    }
}

fn delete_caps(caps: &[u64])
{
    for &cap in caps
    {
        if cap != 0
        {
            let _ = syscall::cap_delete(cap);
        }
    }
}

/// [`vfsd_labels::OPEN_SESSION`]: take a record page charged to the node,
/// a slot, and a place in the slot's wait set, in that order, undoing each on
/// a later refusal. The slot is taken joining, and the session opened in the
/// table under the same hold of the lock in which its receive side joins the
/// set (`session::Table::join`), so no `END_SESSION`, `RESET_SESSIONS` or
/// receive thread finds it before it is a member.
fn open(
    rt: &'static VfsdRuntime,
    minter: Minter,
    caps: [u64; 3],
    ipc_buf: *mut u64,
) -> Result<IpcMessage, u64>
{
    let [receive, mint, charge] = caps;
    // Every cap of the session is minted from `mint`, and one that carries
    // caps on (a creation's, a relay's) needs GRANT.
    if !sends_with_grant(mint)
    {
        delete_caps(&caps);
        return Err(vfsd_errors::INVALID_ARGUMENT);
    }
    let sessions = &rt.sessions;
    if sessions.lock().table.open_count() >= MAX_SESSIONS
    {
        delete_caps(&caps);
        return Err(vfsd_errors::TABLE_FULL);
    }
    if !crate::headroom::hold()
    {
        delete_caps(&caps);
        return Err(vfsd_errors::OUT_OF_MEMORY);
    }
    let (page_cap, page_region) = match request_page(charge, ipc_buf)
    {
        Ok(page) => page,
        Err(code) =>
        {
            delete_caps(&caps);
            return Err(code);
        }
    };
    let record = Open {
        receive,
        mint,
        charge,
        page_cap,
        page_region,
    };
    let joining = {
        let mut state = sessions.lock();
        let joining = match state.table.open(minter, record)
        {
            Ok(joining) => joining,
            Err(record) =>
            {
                drop(state);
                drop_session(&record, [0; MAX_ANCHORS], ipc_buf);
                return Err(vfsd_errors::TABLE_FULL);
            }
        };
        let slot = joining.id().slot;
        let va = sessions.page_va(slot);
        // SAFETY: va is slot `slot`'s page of the window reserved for record
        // pages, which only this module maps and unmaps, under the lock held
        // here; the slot was free, so nothing is mapped there and no Rust
        // object lies in it.
        let mapped = unsafe { mem_map_funded(page_cap, sessions.aspace, va, 0, 1, MAP_WRITABLE) };
        if mapped.is_err()
        {
            let record = state.table.abandon(joining);
            drop(state);
            if let Some(record) = record
            {
                drop_session(&record, [0; MAX_ANCHORS], ipc_buf);
            }
            return Err(vfsd_errors::OUT_OF_MEMORY);
        }
        let _ = sessions.anchors(&mut state, slot).clear();
        joining
    };
    // The set is made, or found, with `Sessions::sets` alone held; the
    // session, joining, is found by no other request meanwhile.
    let slot = joining.id().slot;
    let set = session_set(rt, set_of(slot));
    let mut state = sessions.lock();
    let joined = state.table.join(joining, |record| {
        let set = set.ok_or(vfsd_errors::OUT_OF_MEMORY)?;
        syscall::wait_set_add(set, record.receive, u64::from(slot))
            .map_err(|_| vfsd_errors::IO_ERROR)
    });
    match joined
    {
        Some(Ok(id)) =>
        {
            // A row no end freed is ended here, so the session finds none
            // of it; an end always frees its row, so none is.
            let mut left = Vec::new();
            let run = state.drivers.start(id, |endpoint| left.push(endpoint));
            drop(state);
            drivers::end(&left, run, &mut Vec::new(), ipc_buf);
            Ok(IpcMessage::builder(vfsd_errors::SUCCESS)
                .word(0, id.word())
                .build())
        }
        Some(Err((record, code))) =>
        {
            // Not a member, so nothing leaves the set, and no receive thread
            // serves it; nothing found the session, so its page holds no
            // anchor.
            sessions.unmap_page(slot);
            drop(state);
            drop_session(&record, [0; MAX_ANCHORS], ipc_buf);
            Err(code)
        }
        // The token is this table's own, so its slot is joining.
        None => Err(vfsd_errors::IO_ERROR),
    }
}

/// The wait set of index `set`, made with its receive thread at its first
/// session; `None` when either cannot be made.
fn session_set(rt: &'static VfsdRuntime, set: usize) -> Option<u64>
{
    let mut sets = rt.sessions.sets.lock();
    let slot = sets.get_mut(set)?;
    if *slot != 0
    {
        return Some(*slot);
    }
    let members = u32::try_from(SESSIONS_PER_SET).ok()?;
    let cap = std::os::seraph::object_slab_retype(
        std::os::seraph::wait_set_retype_bytes(u64::from(members)),
        |slab| syscall::wait_set_create(slab, members).ok(),
    )?;
    let spawned = std::thread::Builder::new()
        .name(std::format!("vfsd-session-{set}"))
        .spawn(move || set_loop(rt, cap));
    if spawned.is_err()
    {
        let _ = syscall::cap_delete(cap);
        return None;
    }
    *slot = cap;
    drop(sets);
    Some(cap)
}

/// What a closed session held on the drivers' side: its endpoints to them
/// and its run, to end now ([`drivers::end`]).
struct Ended
{
    endpoints: Vec<Endpoint>,
    run: Option<Run>,
}

/// What [`close`] leaves its caller.
enum Closed
{
    /// The record and its anchors' held caps, to drop now.
    Now(Open, [u64; MAX_ANCHORS]),
    /// The set's receive thread serves the session and drops them once it
    /// has answered.
    Served,
}

/// Take session `id` of `minter` out of the table under the held `state`:
/// its record and its anchors' held caps, its page unmapped, and its
/// endpoints to drivers and its run. `None` when `id` names no open session
/// of `minter`.
fn take(
    sessions: &Sessions,
    state: &mut State,
    minter: Minter,
    id: SessionId,
) -> Option<(Open, [u64; MAX_ANCHORS], Ended)>
{
    state.table.get(minter, id)?;
    let caps = sessions.anchors(state, id.slot).clear();
    let record = state.table.close(minter, id)?;
    sessions.unmap_page(id.slot);
    let mut endpoints = Vec::new();
    let run = state.drivers.end(id, |endpoint| endpoints.push(endpoint));
    Some((record, caps, Ended { endpoints, run }))
}

/// End session `id` of `minter`, a member of its wait set, as every session
/// the table finds is: out of the table, its receive side out of the set.
/// Returns what it held on the drivers' side, to end now, beside the record.
/// `None` when `id` names no open session of `minter`.
///
/// The receive side leaves the set under the lock, before the set's receive
/// thread can be handed the record, and so before any delete of it: a
/// member holds no reference on its endpoint, but the session's creator
/// keeps the endpoint's original, so a receive side deleted while a member
/// would leave the endpoint, its queued callers, and its place in the set
/// until the creator's delete frees the endpoint.
fn close(rt: &VfsdRuntime, minter: Minter, id: SessionId) -> Option<(Closed, Ended)>
{
    let sessions = &rt.sessions;
    let set = sessions
        .sets
        .lock()
        .get(set_of(id.slot))
        .copied()
        .unwrap_or(0);
    let mut state = sessions.lock();
    let (record, caps, ended) = take(sessions, &mut state, minter, id)?;
    if set == 0 || syscall::wait_set_remove(set, record.receive).is_err()
    {
        std::os::seraph::log!(warn: "session: a receive side was not in its wait set");
    }
    let held = state.serving.close(id, (record, caps));
    drop(state);
    let closed = match held
    {
        Some((record, caps)) => Closed::Now(record, caps),
        None => Closed::Served,
    };
    Some((closed, ended))
}

/// Drop what a closed session held: its caps and anchors' held caps deleted,
/// its page given back to memmgr. Its receive side is in no wait set.
fn drop_session(record: &Open, anchor_caps: [u64; MAX_ANCHORS], ipc_buf: *mut u64)
{
    delete_caps(&anchor_caps);
    let _ = syscall::cap_delete(record.mint);
    let _ = syscall::cap_delete(record.charge);
    let _ = syscall::cap_delete(record.receive);
    let _ = syscall::cap_delete(record.page_cap);
    release_page(record.page_region, ipc_buf);
}

/// [`vfsd_labels::END_SESSION`].
fn end(
    rt: &VfsdRuntime,
    minter: Minter,
    id: SessionId,
    ipc_buf: *mut u64,
) -> Result<IpcMessage, u64>
{
    let (closed, ended) = close(rt, minter, id).ok_or(vfsd_errors::NO_SESSION)?;
    drivers::end(&ended.endpoints, ended.run, &mut Vec::new(), ipc_buf);
    if let Closed::Now(record, caps) = closed
    {
        drop_session(&record, caps, ipc_buf);
    }
    Ok(IpcMessage::new(vfsd_errors::SUCCESS))
}

/// [`vfsd_labels::RESET_SESSIONS`]. A driver a call of the reset failed
/// to is called no more in it, so the reset's calls take at most one bound
/// per driver instance.
fn reset(rt: &VfsdRuntime, minter: Minter, ipc_buf: *mut u64) -> IpcMessage
{
    let mut ended = 0u64;
    let mut failed = Vec::new();
    loop
    {
        let next = rt.sessions.lock().table.first_of(minter);
        let Some(id) = next
        else
        {
            break;
        };
        if let Some((closed, held)) = close(rt, minter, id)
        {
            drivers::end(&held.endpoints, held.run, &mut failed, ipc_buf);
            if let Closed::Now(record, caps) = closed
            {
                drop_session(&record, caps, ipc_buf);
            }
            ended = ended.saturating_add(1);
        }
    }
    loop
    {
        let Some(notification) = rt.sessions.lock().watches.remove_next(minter)
        else
        {
            break;
        };
        let _ = syscall::cap_delete(notification);
    }
    IpcMessage::builder(vfsd_errors::SUCCESS)
        .word(0, ended)
        .build()
}

/// The namespace rights `raw` names, or `INVALID_ARGUMENT` for a bit
/// outside them.
fn rights_of(raw: u32) -> Result<NamespaceRights, u64>
{
    if raw & !NamespaceRights::ALL.raw() != 0
    {
        return Err(vfsd_errors::INVALID_ARGUMENT);
    }
    Ok(NamespaceRights::from_raw(raw))
}

/// `NO_SESSION` unless `id` names an open session of `minter`.
fn is_open(rt: &VfsdRuntime, minter: Minter, id: SessionId) -> Result<(), u64>
{
    rt.sessions
        .lock()
        .table
        .get(minter, id)
        .map(|_| ())
        .ok_or(vfsd_errors::NO_SESSION)
}

/// Whether `cap` is a SEND with GRANT on an endpoint.
fn sends_with_grant(cap: u64) -> bool
{
    syscall::cap_info(cap, syscall::CAP_INFO_TAG_RIGHTS).is_ok_and(|info| {
        info >> 32 == u64::from(syscall::CAP_TAG_ENDPOINT)
            && info & syscall::RIGHTS_EP_SEND_GRANT == syscall::RIGHTS_EP_SEND_GRANT
    })
}

/// A node cap of session `id` of `minter` at `node` and `rights`, as the
/// reply's cap: `SEND|GRANT`, so a request on it can carry caps, minted on
/// the session's SEND under the lock, so an `END_SESSION` cannot delete
/// that SEND, and free its slot, before the mint. `NO_SESSION` when the
/// session is not open.
fn mint_root(
    rt: &VfsdRuntime,
    minter: Minter,
    id: SessionId,
    node: u64,
    rights: NamespaceRights,
) -> Result<IpcMessage, u64>
{
    let badge = namespace_protocol::pack(NodeId::from_raw_truncated(node), rights);
    let state = rt.sessions.lock();
    let mint = state
        .table
        .get(minter, id)
        .ok_or(vfsd_errors::NO_SESSION)?
        .mint;
    let cap = syscall::cap_derive_badge(mint, syscall::RIGHTS_EP_SEND_GRANT, badge);
    drop(state);
    let cap = cap.map_err(|_| vfsd_errors::IO_ERROR)?;
    Ok(IpcMessage::builder(vfsd_errors::SUCCESS).cap(cap).build())
}

/// [`vfsd_labels::PATH_ROOT`].
fn path_root(
    rt: &VfsdRuntime,
    minter: Minter,
    id: SessionId,
    raw_rights: u32,
    path: &RootPath,
    ipc_buf: *mut u64,
) -> Result<IpcMessage, u64>
{
    let rights = rights_of(raw_rights)?;
    is_open(rt, minter, id)?;
    let root = rt.root_backend.lock().session_root(path.as_bytes());
    match root
    {
        SessionRoot::Invalid => Err(vfsd_errors::INVALID_ARGUMENT),
        SessionRoot::Sealed => Err(vfsd_errors::UNAUTHORIZED),
        SessionRoot::Local(node) => mint_root(rt, minter, id, u64::from(node), rights),
        SessionRoot::Anchor => anchored_root(rt, minter, id, rights, path, ipc_buf, |rt, buf| {
            anchor_cap(rt, id, path.as_bytes(), rights, buf).map_err(|why| match why
            {
                Some(Unreached::Limit) => vfsd_errors::TABLE_FULL,
                Some(Unreached::Failed) | None => vfsd_errors::NOT_FOUND,
            })
        }),
    }
}

/// The root of an anchor of session `id` at `path` and `rights`: the
/// session's anchor of that path and rights when it holds one, else a new one
/// whose held cap `walk` makes.
fn anchored_root(
    rt: &VfsdRuntime,
    minter: Minter,
    id: SessionId,
    rights: NamespaceRights,
    path: &RootPath,
    ipc_buf: *mut u64,
    walk: impl FnOnce(&VfsdRuntime, *mut u64) -> Result<u64, u64>,
) -> Result<IpcMessage, u64>
{
    let sessions = &rt.sessions;
    let (held, full) = {
        let mut state = sessions.lock();
        state.table.get(minter, id).ok_or(vfsd_errors::NO_SESSION)?;
        let anchors = sessions.anchors(&mut state, id.slot);
        let held = anchors.find(rights.raw(), path.as_bytes());
        let full = (0..MAX_ANCHORS).all(|i| anchors.get(i).is_some());
        drop(state);
        (held, full)
    };
    if let Some(index) = held
    {
        return mint_root(rt, minter, id, anchor_node(index), rights);
    }
    // The anchor's cap is kept, and its walk may make an endpoint.
    if full || !crate::headroom::hold()
    {
        return Err(vfsd_errors::TABLE_FULL);
    }
    let cap = walk(rt, ipc_buf)?;
    let mut state = sessions.lock();
    if state.table.get(minter, id).is_none()
    {
        drop(state);
        let _ = syscall::cap_delete(cap);
        return Err(vfsd_errors::NO_SESSION);
    }
    let mut anchors = sessions.anchors(&mut state, id.slot);
    let index = anchors.find(rights.raw(), path.as_bytes()).or_else(|| {
        anchors.insert(&Anchor {
            cap,
            rights: rights.raw(),
            path: *path,
        })
    });
    let stored = index.is_some_and(|i| anchors.get(i).is_some_and(|a| a.cap == cap));
    drop(state);
    if !stored
    {
        let _ = syscall::cap_delete(cap);
    }
    let index = index.ok_or(vfsd_errors::TABLE_FULL)?;
    mint_root(rt, minter, id, anchor_node(index), rights)
}

/// A driver cap of session `id` on the directory at `path` of vfsd's tree
/// at exactly `rights`: entered ([`enter`]), then narrowed by an
/// `NS_FORWARD` with no path.
///
/// # Errors
///
/// As [`enter`], for the narrowing too.
fn anchor_cap(
    rt: &VfsdRuntime,
    id: SessionId,
    path: &[u8],
    rights: NamespaceRights,
    ipc_buf: *mut u64,
) -> Result<u64, Option<Unreached>>
{
    let full = enter(rt, id, path, ipc_buf)?;
    let narrowed = narrow(full, rights, ipc_buf);
    let _ = syscall::cap_delete(full);
    narrowed.map_err(walk_failure)
}

/// A full-rights driver cap of session `id` on the directory at `path` of
/// vfsd's tree: the filesystem entered where the tree says
/// (`VfsdRootBackend::walk_start`), at a mount's root or at the root
/// filesystem's directory a node falls through to, minted on the session's
/// endpoint to that driver, then the rest of the path walked one component
/// at a time on the caps the driver mints, each bounded. Every cap of the
/// walk is the driver's mint on that endpoint, so the session's end ends it.
///
/// # Errors
///
/// `None` when there is no such directory: the tree has no filesystem at
/// `path`, or the driver answers the walk so. `Some` when that was not
/// learned: the session's endpoint to the driver is not there, the mount is
/// being restarted, the mount's endpoint yields no SEND or badge to reach it
/// on ([`Unreached::Failed`], logged), or the walk fails ([`walk_failure`]).
fn enter(
    rt: &VfsdRuntime,
    id: SessionId,
    path: &[u8],
    ipc_buf: *mut u64,
) -> Result<u64, Option<Unreached>>
{
    let (start, consumed, fallthrough) = {
        let backend = rt.root_backend.lock();
        let (start, consumed) = backend.walk_start(path).ok_or(None)?;
        let (node, fallthrough) = match start
        {
            WalkStart::Mount(idx) => (idx, None),
            WalkStart::Fallthrough(idx) => (0, Some(backend.fallthrough_of(idx))),
            WalkStart::Restarting => return Err(Some(Unreached::Failed)),
        };
        let mount = backend.mounted(node).ok_or(None)?;
        drop(backend);
        ((mount, consumed), consumed, fallthrough)
    };
    let (mount, _) = start;
    // Read after the lock is let go: a cap a teardown deleted meanwhile names
    // nothing, and its use fails.
    let badge = match fallthrough
    {
        None => namespace_protocol::pack(NodeId::ROOT, NamespaceRights::ALL),
        Some(cap) => syscall::endpoint_badge(mount.endpoint, cap).map_err(|e| {
            std::os::seraph::log!(
                warn: "session: fall-through badge not read, instance={} err={e}",
                mount.instance
            );
            Some(Unreached::Failed)
        })?,
    };
    let driver = Driver::of(&mount).ok_or(Some(Unreached::Failed))?;
    let start = driver_cap(rt, id, driver, badge, ipc_buf).map_err(Some)?;
    let mut rest = Vec::new();
    for component in path
        .split(|&b| b == b'/')
        .filter(|c| !c.is_empty())
        .skip(consumed)
    {
        rest.push(b'/');
        rest.extend_from_slice(component);
    }
    if rest.is_empty()
    {
        return Ok(start);
    }
    let end = crate::walk_root_mount_path(start, &rest, ipc_buf);
    let _ = syscall::cap_delete(start);
    end.map_err(walk_failure)
}

/// How a walk that ended with `error` failed, as [`enter`] answers it:
/// `None` for a directory that is not there, `Some` for a bound or a failure,
/// which says nothing of the directory.
const fn walk_failure(error: NsError) -> Option<Unreached>
{
    match error
    {
        NsError::NotFound | NsError::NotADirectory | NsError::InvalidName => None,
        NsError::OutOfResources => Some(Unreached::Limit),
        NsError::PermissionDenied
        | NsError::IsADirectory
        | NsError::InvalidOffset
        | NsError::InvalidMemoryCap
        | NsError::InvalidCookie
        | NsError::Evicted
        | NsError::IoError
        | NsError::NotSupported
        | NsError::Busy => Some(Unreached::Failed),
    }
}

/// A SEND of session `id` on its endpoint to `driver`, carrying `badge`;
/// the endpoint made first when the session holds none.
fn driver_cap(
    rt: &VfsdRuntime,
    id: SessionId,
    driver: Driver,
    badge: u64,
    ipc_buf: *mut u64,
) -> Result<u64, Unreached>
{
    let instance = driver.instance();
    drivers::reach(rt, id, driver, ipc_buf)?;
    drivers::mint(rt, id, instance, badge).ok_or(Unreached::Failed)
}

/// A SEND of session `id` on its endpoint to the root filesystem's driver
/// carrying the badge of `fallthrough`, a fall-through cap of vfsd's tree:
/// what a lookup relayed to the root filesystem for the session goes on, so
/// the cap the driver answers with is the session's.
///
/// # Errors
///
/// The `NsError` to answer: `OutOfResources` at a bound, `IoError`
/// otherwise.
pub(crate) fn fallthrough_cap(
    rt: &VfsdRuntime,
    id: SessionId,
    fallthrough: u64,
    ipc_buf: *mut u64,
) -> Result<u64, NsError>
{
    let root = rt.root_backend.lock().mounted(0).ok_or(NsError::IoError)?;
    // Read after the lock is let go: a cap a teardown deleted meanwhile names
    // nothing, and its use fails.
    let badge = syscall::endpoint_badge(root.endpoint, fallthrough).map_err(|e| {
        std::os::seraph::log!(
            warn: "session: fall-through badge not read, instance={} err={e}",
            root.instance
        );
        NsError::IoError
    })?;
    let driver = Driver::of(&root).ok_or(NsError::IoError)?;
    driver_cap(rt, id, driver, badge, ipc_buf).map_err(ns_error)
}

/// The `NsError` a walk answers when the session's endpoint to a driver is
/// not there.
const fn ns_error(unreached: Unreached) -> NsError
{
    match unreached
    {
        Unreached::Limit => NsError::OutOfResources,
        Unreached::Failed => NsError::IoError,
    }
}

/// The cap of the node `cap` addresses, at `rights` within its own.
///
/// # Errors
///
/// The driver's error, or `IoError` when it does not answer, or answers with
/// no cap or no known code.
fn narrow(cap: u64, rights: NamespaceRights, ipc_buf: *mut u64) -> Result<u64, NsError>
{
    let msg = IpcMessage::builder(ns_labels::NS_FORWARD)
        .word(0, forward_rights_word(rights, rights))
        .build();
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
    let reply = unsafe { ipc::ipc_call_timeout(cap, &msg, ipc_buf, FALLTHROUGH_TIMEOUT_MS) }
        .map_err(|_| NsError::IoError)?;
    let first = reply.caps().first().copied();
    if reply.label != 0
    {
        delete_caps(reply.caps());
        return Err(NsError::from_label(reply.label).unwrap_or(NsError::IoError));
    }
    delete_caps(reply.caps().get(1..).unwrap_or_default());
    first.ok_or(NsError::IoError)
}

/// [`vfsd_labels::OWNER_ROOT`].
fn owner_root(
    rt: &VfsdRuntime,
    minter: Minter,
    id: SessionId,
    raw_rights: u32,
    owner: OwnerId,
    ipc_buf: *mut u64,
) -> Result<IpcMessage, u64>
{
    let rights = rights_of(raw_rights)?;
    is_open(rt, minter, id)?;
    let mounted = rt
        .root_backend
        .lock()
        .mounted(rt.sessions.owners_node)
        .is_some();
    if !mounted
    {
        return Err(vfsd_errors::NO_MOUNT);
    }
    let hex = owner.hex();
    let mut bytes = [0u8; 13 + 32];
    let (head, tail) = bytes.split_at_mut(13);
    head.copy_from_slice(b"/data/owners/");
    tail.copy_from_slice(&hex);
    let path = RootPath::new(&bytes).ok_or(vfsd_errors::INVALID_ARGUMENT)?;
    anchored_root(rt, minter, id, rights, &path, ipc_buf, |rt, buf| {
        owner_directory(rt, id, &hex, rights, buf)
    })
}

/// The owner directory named `hex` below `/data/owners`, made with
/// `files/` and `settings/` when absent and given either it lacks, as a
/// driver cap of session `id` at `rights`, walked on the session's
/// endpoint to the owners' driver ([`enter`]).
fn owner_directory(
    rt: &VfsdRuntime,
    id: SessionId,
    hex: &[u8],
    rights: NamespaceRights,
    ipc_buf: *mut u64,
) -> Result<u64, u64>
{
    let owners = enter(rt, id, OWNERS_PATH, ipc_buf).map_err(|why| match why
    {
        Some(Unreached::Limit) => vfsd_errors::TABLE_FULL,
        Some(Unreached::Failed) => vfsd_errors::IO_ERROR,
        None => vfsd_errors::NO_MOUNT,
    })?;
    let dir = directory_in(owners, hex, ipc_buf);
    let _ = syscall::cap_delete(owners);
    let dir = dir?;
    for name in [&b"files"[..], b"settings"]
    {
        match directory_in(dir, name, ipc_buf)
        {
            Ok(cap) =>
            {
                let _ = syscall::cap_delete(cap);
            }
            Err(code) =>
            {
                let _ = syscall::cap_delete(dir);
                return Err(code);
            }
        }
    }
    let narrowed = narrow(dir, rights, ipc_buf);
    let _ = syscall::cap_delete(dir);
    narrowed.map_err(|_| vfsd_errors::IO_ERROR)
}

/// The directory `name` in the directory `parent` addresses, made when
/// absent: a full-rights driver cap on it, or `IO_ERROR` when the driver
/// refuses, answers something else, or does not answer within
/// [`FALLTHROUGH_TIMEOUT_MS`].
fn directory_in(parent: u64, name: &[u8], ipc_buf: *mut u64) -> Result<u64, u64>
{
    let name_len = u64::try_from(name.len()).map_err(|_| vfsd_errors::IO_ERROR)?;
    let lookup = IpcMessage::builder(ns_labels::NS_LOOKUP | (name_len << 16))
        .word(0, 0xFFFF)
        .bytes(1, name)
        .build();
    let mkdir = IpcMessage::builder(fs_labels::FS_MKDIR | (name_len << 16))
        .bytes(0, name)
        .build();
    // A lookup, then a creation when it finds nothing, then a lookup again
    // when a creation raced it.
    for (step, is_lookup) in [(&lookup, true), (&mkdir, false), (&lookup, true)]
    {
        // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
        let Ok(reply) =
            (unsafe { ipc::ipc_call_timeout(parent, step, ipc_buf, FALLTHROUGH_TIMEOUT_MS) })
        else
        {
            return Err(vfsd_errors::IO_ERROR);
        };
        let cap = reply.caps().first().copied();
        let found = if is_lookup
        {
            reply.label == 0
        }
        else
        {
            reply.label == fs_errors::SUCCESS
        };
        if found
            && reply.word(0) == namespace_protocol::NodeKind::Dir as u64
            && let Some(cap) = cap
        {
            delete_caps(reply.caps().get(1..).unwrap_or_default());
            return Ok(cap);
        }
        delete_caps(reply.caps());
        let absent = if is_lookup
        {
            reply.label == NsError::NotFound.as_label()
        }
        else
        {
            reply.label == fs_errors::EXISTS
        };
        if !absent
        {
            return Err(vfsd_errors::IO_ERROR);
        }
    }
    Err(vfsd_errors::IO_ERROR)
}

/// [`vfsd_labels::WATCH_OWNERS`].
fn watch(rt: &VfsdRuntime, minter: Minter, notification: u64) -> Result<IpcMessage, u64>
{
    let added = rt.sessions.lock().watches.add(minter, notification);
    match added
    {
        Ok(id) => Ok(IpcMessage::builder(vfsd_errors::SUCCESS)
            .word(0, id)
            .build()),
        Err(notification) =>
        {
            let _ = syscall::cap_delete(notification);
            Err(vfsd_errors::TABLE_FULL)
        }
    }
}

/// [`vfsd_labels::UNWATCH_OWNERS`].
fn unwatch(rt: &VfsdRuntime, minter: Minter, id: u64) -> Result<IpcMessage, u64>
{
    let notification = rt
        .sessions
        .lock()
        .watches
        .remove(minter, id)
        .ok_or(vfsd_errors::NO_SESSION)?;
    let _ = syscall::cap_delete(notification);
    Ok(IpcMessage::new(vfsd_errors::SUCCESS))
}

// ── Record pages ───────────────────────────────────────────────────────────

/// One page from memmgr charged to the node of `handle`, a session's
/// charge-only handle ([`request_pages`]).
fn request_page(handle: u64, ipc_buf: *mut u64) -> Result<(u64, u64), u64>
{
    request_pages(handle, 1, ipc_buf)
}

/// A run of `pages` contiguous pages from memmgr charged to the node of
/// `handle`, a session's charge-only handle: its Memory cap, which carries
/// `RETYPE`, and region id. `OUT_OF_MEMORY` when memmgr gives none or
/// vfsd's `CSpace` has no slot for the handle's copy, `IO_ERROR` when the
/// call fails or the reply carries no usable run.
///
/// The same request as a filesystem driver's session page
/// (`services/fs/session/src/charged.rs`, `request_page`).
fn request_pages(handle: u64, pages: u64, ipc_buf: *mut u64) -> Result<(u64, u64), u64>
{
    let info = startup_info();
    let copy = syscall::cap_copy(handle, info.self_cspace, syscall::RIGHTS_EP_SEND)
        .map_err(|_| vfsd_errors::OUT_OF_MEMORY)?;
    let flags = memmgr_labels::REQUIRE_CONTIGUOUS | memmgr_labels::REQUEST_CHARGE_NODE;
    let msg = IpcMessage::builder(memmgr_labels::REQUEST_MEMORY_CAPS)
        .word(0, pages | (u64::from(flags) << 32))
        .cap(copy)
        .build();
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(info.memmgr_endpoint, &msg, ipc_buf) };
    // A failed call moves no cap, and an answered one moved the copy unless
    // the kernel refused the transfer, which leaves the copy vfsd's
    // (docs/ipc-design.md § Message Format). A moved copy's handle names
    // nothing, its slot's generation moved on, so its delete fails.
    let _ = syscall::cap_delete(copy);
    let Ok(reply) = reply
    else
    {
        return Err(vfsd_errors::IO_ERROR);
    };
    match reply.label
    {
        memmgr_errors::SUCCESS =>
        {}
        memmgr_errors::LIMIT
        | memmgr_errors::OUT_OF_MEMORY_CONTIGUOUS
        | memmgr_errors::OUT_OF_MEMORY_BEST_EFFORT
        | memmgr_errors::QUOTA => return Err(vfsd_errors::OUT_OF_MEMORY),
        _ => return Err(vfsd_errors::IO_ERROR),
    }
    let cap = reply.caps().first().copied();
    let region = match ipc::memmgr_grant_layout(&reply)
    {
        Some((&[got], &[id])) if got == pages => id,
        _ => 0,
    };
    match (cap, region)
    {
        (Some(cap), 1..) => Ok((cap, region)),
        (Some(cap), 0) =>
        {
            let _ = syscall::cap_delete(cap);
            Err(vfsd_errors::IO_ERROR)
        }
        (None, _) => Err(vfsd_errors::IO_ERROR),
    }
}

/// Give the page of region `region`, unmapped and its cap deleted, back to
/// memmgr, which returns its charge to the session's node. A refused release
/// is logged: the page then stays charged until vfsd exits.
fn release_page(region: u64, ipc_buf: *mut u64)
{
    let msg = IpcMessage::builder(memmgr_labels::RELEASE_MEMORY_CAPS)
        .word(0, 1)
        .word(1, region)
        .build();
    loop
    {
        // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
        match unsafe { ipc::ipc_call(startup_info().memmgr_endpoint, &msg, ipc_buf) }
        {
            Ok(reply) if reply.label == memmgr_errors::SUCCESS => return,
            Err(e) if e == SyscallError::Interrupted as i64 =>
            {}
            Ok(_) | Err(_) =>
            {
                std::os::seraph::log!(warn: "session: a record page was not given back");
                return;
            }
        }
    }
}

// ── Session endpoints ──────────────────────────────────────────────────────

/// A session wait set's receive thread: waits on the set, takes the request
/// on the receive side it reports, and serves it ([`serve_session`]). The
/// reply goes alone, before the next wait.
fn set_loop(rt: &'static VfsdRuntime, set: u64)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    if ipc_buf.is_null()
    {
        std::os::seraph::log!(error: "session thread has no registered IPC buffer");
        return;
    }
    serve_set(rt, set, ipc_buf);
}

/// [`set_loop`]'s loop, on the thread's registered IPC buffer `ipc_buf`. The
/// wait goes through a receive guard (docs/ipc-design.md § Receive-Failure
/// Policy), so one that keeps failing ends vfsd instead of spinning.
fn serve_set(rt: &'static VfsdRuntime, set: u64, ipc_buf: *mut u64) -> !
{
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_pool::log_recv_failure);
    let mut reply = Reply::in_wait_set();
    // The session whose request was served last, marked served in the state
    // from before its caps are read until it is answered.
    let mut served: Option<SessionId> = None;
    loop
    {
        // SAFETY: ipc_buf is this thread's registered IPC buffer; the slot
        // sends alone, so the endpoint is not read.
        unsafe { reply.flush(0, ipc_buf) };
        if let Some(id) = served.take()
        {
            let closed = rt.sessions.lock().serving.finish(id);
            if let Some((record, caps)) = closed
            {
                drop_session(&record, caps, ipc_buf);
            }
        }
        let token = match syscall::wait_set_wait(set)
        {
            Ok(token) => token,
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        guard.on_success();
        let Ok(slot) = u16::try_from(token)
        else
        {
            continue;
        };
        let found = {
            let mut state = rt.sessions.lock();
            let found = state
                .table
                .at(slot)
                .map(|(id, record)| (id, record.receive, record.mint));
            if let Some((id, ..)) = found
            {
                state.serving.begin(id);
                served = Some(id);
            }
            drop(state);
            found
        };
        // A session ended since its receive side was reported is not served.
        let Some((id, receive, mint)) = found
        else
        {
            continue;
        };
        // SAFETY: ipc_buf is this thread's registered IPC buffer.
        let Ok(recv) = (unsafe { ipc::ipc_try_recv(receive, ipc_buf) })
        else
        {
            continue;
        };
        serve_session(rt, id, mint, &recv, ipc_buf, &mut reply);
    }
}

/// Serve one request on session `id`'s endpoint.
fn serve_session(
    rt: &'static VfsdRuntime,
    id: SessionId,
    mint: u64,
    recv: &IpcMessage,
    ipc_buf: *mut u64,
    reply: &mut Reply,
)
{
    let node = recv.badge & namespace_protocol::NODE_ID_MASK;
    if !namespace_protocol::is_kind_flagged(recv.badge)
        && let Some(index) = anchor_index(node)
    {
        serve_anchor(rt, id, index, mint, recv, ipc_buf, reply);
        return;
    }
    // No request on a synthetic node takes a cap (as on vfsd's namespace
    // endpoint, `crate::namespace_loop`).
    delete_caps(recv.caps());
    if crate::try_forward_lookup_fallthrough(rt, Some(id), recv, ipc_buf, reply)
        || crate::try_forward_readdir_fallthrough(rt, recv, ipc_buf, reply)
    {
        return;
    }
    serve_tree(rt, id, mint, recv, ipc_buf, reply);
}

/// Serve a request on a synthetic node of session `id`'s endpoint from the
/// tree as a session endpoint serves it ([`SessionTree`]). A lookup that
/// crosses a mount mints on the session's endpoint to the mount's driver,
/// read under `Sessions::state`, taken inside `root_backend`; when the
/// session holds none, it is made and the request served once more.
fn serve_tree(
    rt: &'static VfsdRuntime,
    id: SessionId,
    mint: u64,
    recv: &IpcMessage,
    ipc_buf: *mut u64,
    reply: &mut Reply,
)
{
    for pass in 0..2
    {
        let wanted = {
            let mut backend = rt.root_backend.lock();
            let state = rt.sessions.lock();
            let endpoint_to = |instance| state.drivers.live(id, instance).map(Endpoint::parent);
            let mut tree = SessionTree::new(&mut backend, &endpoint_to);
            namespace_protocol::dispatch_request(&mut tree, recv, mint, reply);
            let wanted = tree.wanted();
            drop(state);
            let mount = wanted.and_then(|idx| backend.mounted(idx));
            drop(backend);
            mount
        };
        // No crossing without an endpoint: the reply stands. A driver whose
        // SEND cannot be derived (torn down meanwhile) leaves it too.
        let Some(driver) = wanted.and_then(|mount| Driver::of(&mount))
        else
        {
            return;
        };
        // The second pass crossed a mount whose driver changed meanwhile: its
        // `IoError` stands.
        if pass == 1
        {
            driver.drop_unreached();
            return;
        }
        if let Err(unreached) = drivers::reach(rt, id, driver, ipc_buf)
        {
            reply.set(IpcMessage::new(ns_error(unreached).as_label()));
            return;
        }
    }
}

/// The backend of a node vfsd serves no entry of: an anchor's own
/// `NS_FORWARD` with no path, which mints the anchor at fewer rights on the
/// session's SEND, needs none.
struct NoEntries;

impl NamespaceBackend for NoEntries
{
    fn lookup(
        &mut self,
        _dir: NodeId,
        _name: &[u8],
    ) -> Result<namespace_protocol::EntryView, NsError>
    {
        Err(NsError::NotSupported)
    }

    fn readdir_entry(
        &mut self,
        _dir: NodeId,
        _idx: u32,
    ) -> Result<Option<namespace_protocol::EntryName>, NsError>
    {
        Err(NsError::NotSupported)
    }

    fn may_hide_entries(&mut self, _dir: NodeId) -> bool
    {
        false
    }

    fn continues_walk(&mut self, _dir: NodeId) -> bool
    {
        false
    }

    fn stat(&mut self, _node: NodeId) -> Result<namespace_protocol::NodeStat, NsError>
    {
        Err(NsError::NotSupported)
    }

    fn read_inline(
        &mut self,
        _file: NodeId,
        _offset: u64,
        _max_len: usize,
        _dst: &mut [u8],
    ) -> Result<usize, NsError>
    {
        Err(NsError::NotSupported)
    }

    fn read_memory(
        &mut self,
        _file: NodeId,
        _offset: u64,
        _cookie: u64,
    ) -> Result<namespace_protocol::MemoryReply, NsError>
    {
        Err(NsError::NotSupported)
    }

    fn release_memory(&mut self, _file: NodeId, _cookie: u64) {}

    fn close(&mut self, _node: NodeId) {}
}

/// Serve a request on anchor `index` of session `id`: its own
/// `NS_FORWARD` with no path, and an `NS_LOOKUP` with none, which names
/// nothing, here; a walk relayed to the held cap as an
/// `NS_FORWARD` bounded by the caller's rights; an `NS_STAT` or
/// `NS_READDIR` the caller's rights admit relayed as it came; any other label
/// relayed as it came, caps included, only from a cap of the anchor's whole
/// rights. vfsd's own refusal is in the codes of the request's protocol
/// ([`refusal_label`]).
fn serve_anchor(
    rt: &VfsdRuntime,
    id: SessionId,
    index: usize,
    mint: u64,
    recv: &IpcMessage,
    ipc_buf: *mut u64,
    reply: &mut Reply,
)
{
    let anchor = {
        let sessions = &rt.sessions;
        let mut state = sessions.lock();
        let open = state.table.at(id.slot).is_some_and(|(now, _)| now == id);
        let anchor = if open
        {
            sessions.anchors(&mut state, id.slot).get(index)
        }
        else
        {
            None
        };
        drop(state);
        anchor
    };
    let Some(anchor) = anchor
    else
    {
        delete_caps(recv.caps());
        reply.set_status(refusal_label(recv.label, NsError::NotFound));
        return;
    };
    let opcode = recv.label & 0xFFFF;
    let path_len = (recv.label >> 16) & 0xFFFF;
    let mut lent = Lent::default();
    let relayed = match opcode
    {
        ns_labels::NS_LOOKUP | ns_labels::NS_FORWARD if path_len == 0 =>
        {
            delete_caps(recv.caps());
            namespace_protocol::dispatch_request(&mut NoEntries, recv, mint, reply);
            return;
        }
        ns_labels::NS_LOOKUP | ns_labels::NS_FORWARD =>
        {
            delete_caps(recv.caps());
            let path = usize::try_from(path_len)
                .ok()
                .and_then(|len| recv.data_bytes().get(8..)?.get(..len));
            if let (Ok(_), Ok(word), Some(path)) = (
                gate(recv.label, recv.badge),
                relay_rights_word(recv.label, recv.badge, recv.word(0)),
                path,
            )
            {
                IpcMessage::builder((recv.label & 0xFFFF_0000) | ns_labels::NS_FORWARD)
                    .word(0, word)
                    .bytes(1, path)
                    .build()
            }
            else
            {
                // The dispatch answers it as a local walk would be refused.
                namespace_protocol::dispatch_request(&mut NoEntries, recv, mint, reply);
                return;
            }
        }
        ns_labels::NS_STAT | ns_labels::NS_READDIR =>
        {
            delete_caps(recv.caps());
            if gate(recv.label, recv.badge).is_err()
            {
                namespace_protocol::dispatch_request(&mut NoEntries, recv, mint, reply);
                return;
            }
            copy_of(recv, &[])
        }
        _ =>
        {
            // The badge's rights field (namespace-protocol's § Badge shape).
            let rights = (recv.badge >> namespace_protocol::NODE_ID_BITS)
                & u64::from(namespace_protocol::RIGHTS_MASK);
            if namespace_protocol::is_kind_flagged(recv.badge) || rights != u64::from(anchor.rights)
            {
                delete_caps(recv.caps());
                reply.set_status(refusal_label(recv.label, NsError::PermissionDenied));
                return;
            }
            let Some(caps) = Lent::of(recv.caps())
            else
            {
                delete_caps(recv.caps());
                reply.set_status(refusal_label(recv.label, NsError::IoError));
                return;
            };
            lent = caps;
            copy_of(recv, &lent.sent)
        }
    };
    answer_relay(rt, id, index, anchor, &relayed, &lent, ipc_buf, reply);
}

/// Relay `relayed` on anchor `index` of session `id` ([`relay`]), release
/// `lent` as the relay ended, and set the reply.
#[expect(
    clippy::too_many_arguments,
    reason = "the relay's inputs, as serve_anchor holds them"
)]
fn answer_relay(
    rt: &VfsdRuntime,
    id: SessionId,
    index: usize,
    anchor: Anchor,
    relayed: &IpcMessage,
    lent: &Lent,
    ipc_buf: *mut u64,
    reply: &mut Reply,
)
{
    let outcome = relay(rt, id, index, anchor, relayed, ipc_buf);
    lent.end(
        outcome
            .as_ref()
            .map(|_| ())
            .map_err(|&unanswered| unanswered),
    );
    reply.set_or_delete_caps(match outcome
    {
        Ok(answer) => answer,
        // A walk is relayed under another namespace label than it came with,
        // so the codes are the same protocol's.
        Err(unanswered) => IpcMessage::new(refusal_label(relayed.label, unanswered.error())),
    });
}

/// `recv`'s label and data words, with `caps`, as a relay sends them on.
fn copy_of(recv: &IpcMessage, caps: &[u64]) -> IpcMessage
{
    let mut msg = IpcMessage::builder(recv.label).words(0, recv.words());
    for &cap in caps
    {
        msg = msg.cap(cap);
    }
    msg.build()
}

/// How a [`relay`] the driver did not answer ended.
#[derive(Clone, Copy)]
enum Unanswered
{
    /// [`FALLTHROUGH_TIMEOUT_MS`] ended the call: the request may have been
    /// received, its caps with it, or not.
    Expired,
    /// No call was made, or the call was refused or cut off.
    Unsent,
    /// The held cap was gone and the walk to the anchor's directory did not
    /// reach it.
    Unreached(Unreached),
    /// The held cap was gone and the walk found no directory at the anchor's
    /// path.
    Absent,
}

impl Unanswered
{
    /// The error the request is answered with: `NotFound` only for a
    /// directory a walk learned is not there. A call its bound ended is
    /// logged.
    fn error(self) -> NsError
    {
        match self
        {
            Self::Expired =>
            {
                std::os::seraph::log!(
                    warn: "session: a driver did not answer a relay within {FALLTHROUGH_TIMEOUT_MS} ms"
                );
                NsError::IoError
            }
            Self::Unsent => NsError::IoError,
            Self::Unreached(unreached) => ns_error(unreached),
            Self::Absent => NsError::NotFound,
        }
    }
}

/// Call anchor `index`'s held cap with `msg`, bounded by
/// [`FALLTHROUGH_TIMEOUT_MS`]; a held cap that is gone (the driver restarted,
/// or none is held) is walked to again once.
fn relay(
    rt: &VfsdRuntime,
    id: SessionId,
    index: usize,
    anchor: Anchor,
    msg: &IpcMessage,
    ipc_buf: *mut u64,
) -> Result<IpcMessage, Unanswered>
{
    let mut cap = anchor.cap;
    for attempt in 0..2
    {
        if cap != 0
        {
            // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
            match unsafe { ipc::ipc_call_timeout(cap, msg, ipc_buf, FALLTHROUGH_TIMEOUT_MS) }
            {
                Ok(answer) => return Ok(answer),
                Err(code) if code == SyscallError::WouldBlock as i64 =>
                {
                    return Err(Unanswered::Expired);
                }
                Err(code)
                    if code != SyscallError::InvalidCapability as i64
                        && code != SyscallError::NoReceiver as i64 =>
                {
                    return Err(Unanswered::Unsent);
                }
                Err(_) =>
                {}
            }
        }
        if attempt == 1
        {
            break;
        }
        let rights = NamespaceRights::from_raw(anchor.rights);
        let fresh = anchor_cap(rt, id, anchor.path.as_bytes(), rights, ipc_buf)
            .map_err(|why| why.map_or(Unanswered::Absent, Unanswered::Unreached))?;
        let sessions = &rt.sessions;
        let mut state = sessions.lock();
        let open = state.table.at(id.slot).is_some_and(|(now, _)| now == id);
        let stored = open
            && sessions
                .anchors(&mut state, id.slot)
                .replace_cap(index, cap, fresh);
        drop(state);
        if stored
        {
            if cap != 0
            {
                let _ = syscall::cap_delete(cap);
            }
            cap = fresh;
        }
        else
        {
            // The session ended, or another relay stored its own walk: this
            // call is made once with the fresh cap, which is not kept.
            // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
            let relayed =
                match unsafe { ipc::ipc_call_timeout(fresh, msg, ipc_buf, FALLTHROUGH_TIMEOUT_MS) }
                {
                    Ok(answer) => Ok(answer),
                    Err(code) if code == SyscallError::WouldBlock as i64 =>
                    {
                        Err(Unanswered::Expired)
                    }
                    Err(_) => Err(Unanswered::Unsent),
                };
            let _ = syscall::cap_delete(fresh);
            return relayed;
        }
    }
    Err(Unanswered::Unsent)
}

/// The caps a relay carries for its caller. Each of the caller's caps
/// (`kept`) has a derivation child (`hold`), and that child a child
/// (`sent`), the cap the relay moves. A relay its bound ends may or may not
/// have been received, so the sent caps are then ended by revoking each
/// `hold`, which reaches its `sent` wherever it went and nothing else of the
/// caller's. A relay the driver answered moved its sent caps, unless the
/// kernel refused the transfer and left them vfsd's
/// (docs/ipc-design.md § Message Format).
#[derive(Default)]
struct Lent
{
    kept: Vec<u64>,
    hold: Vec<u64>,
    sent: Vec<u64>,
}

impl Lent
{
    /// The caps to relay for `caps`; `None`, every cap derived here deleted,
    /// when a derivation fails, `caps` then still the caller's to delete.
    fn of(caps: &[u64]) -> Option<Self>
    {
        let mut lent = Self::default();
        for &cap in caps
        {
            let pair = syscall::cap_derive(cap, syscall::RIGHTS_ALL)
                .ok()
                .and_then(|hold| {
                    let sent = syscall::cap_derive(hold, syscall::RIGHTS_ALL).ok();
                    if sent.is_none()
                    {
                        let _ = syscall::cap_delete(hold);
                    }
                    Some((hold, sent?))
                });
            let Some((hold, sent)) = pair
            else
            {
                lent.end(Err(Unanswered::Unsent));
                return None;
            };
            lent.hold.push(hold);
            lent.sent.push(sent);
        }
        lent.kept = caps.to_vec();
        Some(lent)
    }

    /// Release the caps once the relay ended as `outcome`. Unanswered, each
    /// sent cap is revoked wherever it is. Then each sent handle is deleted:
    /// one the transfer moved, or the revoke ended, names nothing, its slot's
    /// generation having moved on, so its delete fails and reaches no cap
    /// that took the slot since; one the kernel refused to transfer is still
    /// vfsd's, and is deleted.
    fn end(&self, outcome: Result<(), Unanswered>)
    {
        if outcome.is_err()
        {
            for &hold in &self.hold
            {
                let _ = syscall::cap_revoke_all(hold);
            }
        }
        delete_caps(&self.sent);
        delete_caps(&self.hold);
        delete_caps(&self.kept);
    }
}
