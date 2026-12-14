// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/src/sessions.rs

//! The session minter's sessions (`services/vfsd/docs/vfs-ipc-interface.md`
//! § Session minter; `services/vfsd/docs/namespace-composition.md` § Session
//! endpoints).
//!
//! A minter's requests arrive on the service endpoint and are checked against
//! `vfsd_labels::MINTER_TABLE` and read by `vfsd_labels::decode_minter`
//! before a handler here sees them ([`serve_minter`]). An opened session's
//! receive side joins one of vfsd's session wait sets, and that set's receive
//! thread serves every request on it ([`set_loop`]): on a synthetic node,
//! the tree as a session endpoint serves it (`root_backend::SessionTree`),
//! with every node cap minted on the session's SEND, so the minter's revoke
//! ends it; on an anchor, a relay to the driver cap vfsd holds for it.
//!
//! The records are the host-tested `vfsd-session` crate's. All of them, and
//! every session's record page, are read and written under
//! [`Sessions::state`], which is held across no IPC and never together with
//! `VfsdRuntime::root_backend`. The wait sets are made under
//! [`Sessions::sets`], held across the retype and the thread spawn, and
//! never together with either.

use std::os::seraph::{mem_map_funded, reserve_pages, startup_info};
use std::sync::{Mutex, PoisonError};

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
use root_backend::{SessionRoot, SessionTree};
use session::{
    Anchor, Anchors, MAX_SESSIONS, MAX_SETS, Owners, PAGE_BYTES, SESSIONS_PER_SET, Table, Watches,
    anchor_index, anchor_node, set_of,
};
use syscall_abi::{MAP_WRITABLE, PAGE_SIZE, SyscallError};

use crate::{FALLTHROUGH_TIMEOUT_MS, OWNERS_PATH, VfsdRuntime};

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
}

/// vfsd's session state ([`VfsdRuntime::sessions`]).
pub struct Sessions
{
    state: Mutex<State>,
    /// Each session wait set's cap, zero until its first session opens.
    sets: Mutex<[u64; MAX_SETS]>,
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
        let window = reserve_pages(MAX_SESSIONS as u64).ok()?.va_start();
        Some(Self {
            state: Mutex::new(State {
                table,
                watches: Watches::default(),
                owners: Owners::default(),
            }),
            sets: Mutex::new([0; MAX_SETS]),
            window,
            aspace,
            owners_node,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State>
    {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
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

    /// The anchors of the open session in `slot`.
    ///
    /// The caller holds [`Self::state`] and has found the session open: a
    /// slot's page is mapped from before its session is entered in the table
    /// until after it is taken out, both under the lock.
    fn anchors<'g>(&self, _held: &'g mut State, slot: u16) -> Anchors<'g>
    {
        // SAFETY: the slot's session is open, and `_held`, borrowed from the
        // guard of the lock under which the page is mapped while the session
        // is open, keeps the lock held while the reference lives; so its page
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

/// The mount at `/data/owners` was installed: watchers are told
/// `OWNERS_RETURNED` when none was there.
pub fn owners_installed(rt: &VfsdRuntime, path: &[u8])
{
    if path == OWNERS_PATH
    {
        rt.sessions.tell_owners(Owners::returned, OWNERS_RETURNED);
    }
}

/// The mount on node `idx` was removed: when it is `/data/owners`, watchers
/// are told `OWNERS_LOST`.
pub fn mount_removed(rt: &VfsdRuntime, idx: u32)
{
    if idx == rt.sessions.owners_node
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
/// a later refusal.
fn open(
    rt: &'static VfsdRuntime,
    minter: Minter,
    caps: [u64; 3],
    ipc_buf: *mut u64,
) -> Result<IpcMessage, u64>
{
    let [receive, mint, charge] = caps;
    let sessions = &rt.sessions;
    if sessions.lock().table.open_count() >= MAX_SESSIONS
    {
        delete_caps(&caps);
        return Err(vfsd_errors::TABLE_FULL);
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
    let id = {
        let mut state = sessions.lock();
        match state.table.open(minter, record)
        {
            Err(record) =>
            {
                drop(state);
                drop_session(&record, [0; MAX_ANCHORS], ipc_buf);
                return Err(vfsd_errors::TABLE_FULL);
            }
            Ok(id) =>
            {
                let va = sessions.page_va(id.slot);
                // SAFETY: va is slot id.slot's page of the window reserved
                // for record pages, which only this module maps and unmaps,
                // under the lock held here; the slot was free, so nothing is
                // mapped there and no Rust object lies in it.
                let mapped =
                    unsafe { mem_map_funded(page_cap, sessions.aspace, va, 0, 1, MAP_WRITABLE) };
                if mapped.is_err()
                {
                    let record = state.table.close(minter, id);
                    drop(state);
                    if let Some(record) = record
                    {
                        drop_session(&record, [0; MAX_ANCHORS], ipc_buf);
                    }
                    return Err(vfsd_errors::OUT_OF_MEMORY);
                }
                let _ = sessions.anchors(&mut state, id.slot).clear();
                id
            }
        }
    };
    let joined = session_set(rt, set_of(id.slot))
        .ok_or(vfsd_errors::OUT_OF_MEMORY)
        .and_then(|set| {
            syscall::wait_set_add(set, receive, u64::from(id.slot))
                .map_err(|_| vfsd_errors::IO_ERROR)
        });
    if let Err(code) = joined
    {
        // Not a member: its end removes nothing from the set.
        if let Some((record, caps)) = close(rt, minter, id)
        {
            drop_session(&record, caps, ipc_buf);
        }
        return Err(code);
    }
    Ok(IpcMessage::builder(vfsd_errors::SUCCESS)
        .word(0, id.word())
        .build())
}

/// The wait set of index `set`, made with its receive thread at its first
/// session; `None` when either cannot be made.
fn session_set(rt: &'static VfsdRuntime, set: usize) -> Option<u64>
{
    let mut sets = rt
        .sessions
        .sets
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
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

/// Take session `id` of `minter` out of the table: its record, and its
/// anchors' held caps, its page unmapped. `None` when `id` names no open
/// session of `minter`.
fn close(rt: &VfsdRuntime, minter: Minter, id: SessionId) -> Option<(Open, [u64; MAX_ANCHORS])>
{
    let sessions = &rt.sessions;
    let mut state = sessions.lock();
    state.table.get(minter, id)?;
    let caps = sessions.anchors(&mut state, id.slot).clear();
    let record = state.table.close(minter, id)?;
    // SAFETY: the page of the slot just freed is mapped, and the lock held
    // here keeps every reference into it from being made until the slot is
    // open again, after its next map.
    if unsafe { syscall::mem_unmap(sessions.aspace, sessions.page_va(id.slot), 1) }.is_err()
    {
        std::os::seraph::log!(error: "session: a record page stayed mapped");
    }
    drop(state);
    Some((record, caps))
}

/// Drop what a closed session held: its receive side out of its wait set,
/// its caps and anchors' held caps deleted, its page given back to memmgr.
fn drop_session(record: &Open, anchor_caps: [u64; MAX_ANCHORS], ipc_buf: *mut u64)
{
    delete_caps(&anchor_caps);
    // The receive side is removed from its set before it is deleted: the set
    // holds a reference on the endpoint, which a member keeps alive, so a
    // receive side deleted while a member would keep the endpoint and its
    // queued callers until the set drops it.
    let _ = syscall::cap_delete(record.mint);
    let _ = syscall::cap_delete(record.charge);
    let _ = syscall::cap_delete(record.receive);
    let _ = syscall::cap_delete(record.page_cap);
    release_page(record.page_region, ipc_buf);
}

/// Take `record`'s receive side out of slot `slot`'s wait set.
fn leave_set(rt: &VfsdRuntime, slot: u16, record: &Open)
{
    let set = rt
        .sessions
        .sets
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(set_of(slot))
        .copied()
        .unwrap_or(0);
    if set != 0 && syscall::wait_set_remove(set, record.receive).is_err()
    {
        std::os::seraph::log!(warn: "session: a receive side was not in its wait set");
    }
}

/// [`vfsd_labels::END_SESSION`].
fn end(
    rt: &VfsdRuntime,
    minter: Minter,
    id: SessionId,
    ipc_buf: *mut u64,
) -> Result<IpcMessage, u64>
{
    let (record, caps) = close(rt, minter, id).ok_or(vfsd_errors::NO_SESSION)?;
    leave_set(rt, id.slot, &record);
    drop_session(&record, caps, ipc_buf);
    Ok(IpcMessage::new(vfsd_errors::SUCCESS))
}

/// [`vfsd_labels::RESET_SESSIONS`].
fn reset(rt: &VfsdRuntime, minter: Minter, ipc_buf: *mut u64) -> IpcMessage
{
    let mut ended = 0u64;
    loop
    {
        let next = rt.sessions.lock().table.first_of(minter);
        let Some(id) = next
        else
        {
            break;
        };
        if let Some((record, caps)) = close(rt, minter, id)
        {
            leave_set(rt, id.slot, &record);
            drop_session(&record, caps, ipc_buf);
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

/// The SEND session `id` of `minter` mints on, or `NO_SESSION`.
fn mint_of(rt: &VfsdRuntime, minter: Minter, id: SessionId) -> Result<u64, u64>
{
    rt.sessions
        .lock()
        .table
        .get(minter, id)
        .map(|record| record.mint)
        .ok_or(vfsd_errors::NO_SESSION)
}

/// A node cap on `mint` at `node` and `rights`, as the reply's cap.
fn mint_root(mint: u64, node: u64, rights: NamespaceRights) -> Result<IpcMessage, u64>
{
    let badge = namespace_protocol::pack(NodeId::from_raw_truncated(node), rights);
    let cap = syscall::cap_derive_badge(mint, syscall::RIGHTS_EP_SEND, badge)
        .map_err(|_| vfsd_errors::IO_ERROR)?;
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
    let mint = mint_of(rt, minter, id)?;
    let root = rt
        .root_backend
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .session_root(path.as_bytes());
    match root
    {
        SessionRoot::Invalid => Err(vfsd_errors::INVALID_ARGUMENT),
        SessionRoot::Sealed => Err(vfsd_errors::UNAUTHORIZED),
        SessionRoot::Local(node) => mint_root(mint, u64::from(node), rights),
        SessionRoot::Anchor => anchored_root(rt, minter, id, rights, path, ipc_buf, |rt, buf| {
            anchor_cap(rt, path.as_bytes(), rights, buf).ok_or(vfsd_errors::NOT_FOUND)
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
    let (mint, held, full) = {
        let mut state = sessions.lock();
        let mint = state
            .table
            .get(minter, id)
            .ok_or(vfsd_errors::NO_SESSION)?
            .mint;
        let anchors = sessions.anchors(&mut state, id.slot);
        let held = anchors.find(rights.raw(), path.as_bytes());
        let full = (0..MAX_ANCHORS).all(|i| anchors.get(i).is_some());
        drop(state);
        (mint, held, full)
    };
    if let Some(index) = held
    {
        return mint_root(mint, anchor_node(index), rights);
    }
    if full
    {
        return Err(vfsd_errors::TABLE_FULL);
    }
    let cap = walk(rt, ipc_buf)?;
    let mut state = sessions.lock();
    let Some(mint) = state.table.get(minter, id).map(|record| record.mint)
    else
    {
        drop(state);
        let _ = syscall::cap_delete(cap);
        return Err(vfsd_errors::NO_SESSION);
    };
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
    mint_root(mint, anchor_node(index), rights)
}

/// A driver cap on the directory at `path` of vfsd's tree at exactly
/// `rights`: walked with vfsd's own system-root cap, one component at a
/// time, then narrowed by an `NS_FORWARD` with no path. `None` when the
/// walk or the narrowing fails.
fn anchor_cap(
    rt: &VfsdRuntime,
    path: &[u8],
    rights: NamespaceRights,
    ipc_buf: *mut u64,
) -> Option<u64>
{
    let full = crate::walk_root_mount_path(rt.system_root_cap, path, ipc_buf)?;
    let narrowed = narrow(full, rights, ipc_buf);
    let _ = syscall::cap_delete(full);
    narrowed
}

/// The cap of the node `cap` addresses, at `rights` within its own.
fn narrow(cap: u64, rights: NamespaceRights, ipc_buf: *mut u64) -> Option<u64>
{
    let msg = IpcMessage::builder(ns_labels::NS_FORWARD)
        .word(0, forward_rights_word(rights, rights))
        .build();
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
    let reply =
        unsafe { ipc::ipc_call_timeout(cap, &msg, ipc_buf, FALLTHROUGH_TIMEOUT_MS) }.ok()?;
    let first = reply.caps().first().copied();
    if reply.label != 0
    {
        delete_caps(reply.caps());
        return None;
    }
    delete_caps(reply.caps().get(1..).unwrap_or_default());
    first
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
    mint_of(rt, minter, id)?;
    let mounted = rt
        .root_backend
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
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
        owner_directory(rt, &hex, rights, buf)
    })
}

/// The owner directory named `hex` below `/data/owners`, made with
/// `files/` and `settings/` when absent and given either it lacks, as a
/// driver cap at `rights`.
fn owner_directory(
    rt: &VfsdRuntime,
    hex: &[u8],
    rights: NamespaceRights,
    ipc_buf: *mut u64,
) -> Result<u64, u64>
{
    let owners = crate::walk_root_mount_path(rt.system_root_cap, OWNERS_PATH, ipc_buf)
        .ok_or(vfsd_errors::NO_MOUNT)?;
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
    narrowed.ok_or(vfsd_errors::IO_ERROR)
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
/// charge-only handle: its Memory cap and region id. `OUT_OF_MEMORY` when
/// memmgr gives none or vfsd's `CSpace` has no slot for the handle's copy,
/// `IO_ERROR` when the call fails or the reply carries no usable page.
///
/// The same request as a filesystem driver's session page
/// (`services/fs/fat/src/session.rs`, `request_page`).
fn request_page(handle: u64, ipc_buf: *mut u64) -> Result<(u64, u64), u64>
{
    let info = startup_info();
    let copy = syscall::cap_copy(handle, info.self_cspace, syscall::RIGHTS_EP_SEND)
        .map_err(|_| vfsd_errors::OUT_OF_MEMORY)?;
    let flags = memmgr_labels::REQUIRE_CONTIGUOUS | memmgr_labels::REQUEST_CHARGE_NODE;
    let msg = IpcMessage::builder(memmgr_labels::REQUEST_MEMORY_CAPS)
        .word(0, 1 | (u64::from(flags) << 32))
        .cap(copy)
        .build();
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
    let Ok(reply) = (unsafe { ipc::ipc_call(info.memmgr_endpoint, &msg, ipc_buf) })
    else
    {
        // A call that fails moves no cap: the copy is still vfsd's.
        let _ = syscall::cap_delete(copy);
        return Err(vfsd_errors::IO_ERROR);
    };
    match reply.label
    {
        memmgr_errors::SUCCESS =>
        {}
        memmgr_errors::LIMIT
        | memmgr_errors::OUT_OF_MEMORY_CONTIGUOUS
        | memmgr_errors::OUT_OF_MEMORY_BEST_EFFORT => return Err(vfsd_errors::OUT_OF_MEMORY),
        _ => return Err(vfsd_errors::IO_ERROR),
    }
    let cap = reply.caps().first().copied();
    let region = match ipc::memmgr_grant_layout(&reply)
    {
        Some((&[1], &[id])) => id,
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

/// [`set_loop`]'s loop, on the thread's registered IPC buffer `ipc_buf`.
fn serve_set(rt: &'static VfsdRuntime, set: u64, ipc_buf: *mut u64) -> !
{
    let mut reply = Reply::in_wait_set();
    loop
    {
        // SAFETY: ipc_buf is this thread's registered IPC buffer; the slot
        // sends alone, so the endpoint is not read.
        unsafe { reply.flush(0, ipc_buf) };
        let Ok(token) = syscall::wait_set_wait(set)
        else
        {
            continue;
        };
        let Ok(slot) = u16::try_from(token)
        else
        {
            continue;
        };
        let found = rt
            .sessions
            .lock()
            .table
            .at(slot)
            .map(|(id, record)| (id, record.receive, record.mint));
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
    if crate::try_forward_lookup_fallthrough(rt, recv, ipc_buf, reply)
        || crate::try_forward_readdir_fallthrough(rt, recv, ipc_buf, reply)
    {
        return;
    }
    let mut backend = rt
        .root_backend
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    namespace_protocol::dispatch_request(&mut SessionTree(&mut backend), recv, mint, reply);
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
/// `NS_FORWARD` with no path here; a walk relayed to the held cap as an
/// `NS_FORWARD` bounded by the caller's rights; an `NS_STAT` or
/// `NS_READDIR` the caller's rights admit relayed as it came; any other label
/// relayed as it came, caps included, only from a cap of the anchor's whole
/// rights.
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
        reply.set(IpcMessage::new(NsError::NotFound.as_label()));
        return;
    };
    let opcode = recv.label & 0xFFFF;
    let path_len = (recv.label >> 16) & 0xFFFF;
    let relayed = match opcode
    {
        ns_labels::NS_FORWARD if path_len == 0 =>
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
                reply.set(IpcMessage::new(NsError::PermissionDenied.as_label()));
                return;
            }
            copy_of(recv, recv.caps())
        }
    };
    let answer = relay(rt, id, index, anchor, &relayed, ipc_buf);
    if answer.is_none()
    {
        delete_caps(relayed.caps());
    }
    reply.set_or_delete_caps(
        answer.unwrap_or_else(|| IpcMessage::new(NsError::NotFound.as_label())),
    );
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

/// Call anchor `index`'s held cap with `msg`, bounded by
/// [`FALLTHROUGH_TIMEOUT_MS`]; a held cap that is gone (the driver restarted,
/// or none is held) is walked to again once. `None` when no cap can be had,
/// the caps `msg` carries then still vfsd's.
fn relay(
    rt: &VfsdRuntime,
    id: SessionId,
    index: usize,
    anchor: Anchor,
    msg: &IpcMessage,
    ipc_buf: *mut u64,
) -> Option<IpcMessage>
{
    let mut cap = anchor.cap;
    for attempt in 0..2
    {
        if cap != 0
        {
            // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
            match unsafe { ipc::ipc_call_timeout(cap, msg, ipc_buf, FALLTHROUGH_TIMEOUT_MS) }
            {
                Ok(answer) => return Some(answer),
                Err(code) if code == SyscallError::WouldBlock as i64 =>
                {
                    std::os::seraph::log!(
                        warn: "session: a driver did not answer a relay within \
                         {FALLTHROUGH_TIMEOUT_MS} ms"
                    );
                    delete_caps(msg.caps());
                    return Some(IpcMessage::new(NsError::IoError.as_label()));
                }
                Err(code)
                    if code != SyscallError::InvalidCapability as i64
                        && code != SyscallError::NoReceiver as i64 =>
                {
                    return None;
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
        let fresh = anchor_cap(rt, anchor.path.as_bytes(), rights, ipc_buf)?;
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
            let answer =
                unsafe { ipc::ipc_call_timeout(fresh, msg, ipc_buf, FALLTHROUGH_TIMEOUT_MS) }.ok();
            let _ = syscall::cap_delete(fresh);
            return answer;
        }
    }
    None
}
