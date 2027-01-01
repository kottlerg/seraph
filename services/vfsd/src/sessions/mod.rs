// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/src/sessions/mod.rs

//! The session minter's sessions (`services/vfsd/docs/vfs-ipc-interface.md`
//! § Session minter; `services/vfsd/docs/namespace-composition.md` § Session
//! endpoints).
//!
//! A minter's requests arrive on the service endpoint, whose table
//! (`vfsd_labels::TABLE`) admits them, and are read by
//! `vfsd_labels::decode_minter` before a handler here sees them
//! ([`serve_minter`]). An opened session's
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
//! `root_backend` is never taken inside it. The wait sets are among them, so a
//! session's receive side joins and leaves its set in the hold that changes the
//! session; one is made under [`Sessions::set_making`], held across the retype
//! and the thread spawn, and taken inside neither.
//!
//! Every cap a session reaches a filesystem driver through is minted on an
//! endpoint vfsd made for that session and driver ([`drivers`]): a walk's
//! crossing of a mount, a lookup relayed to the root filesystem, and an
//! anchor's walk ([`enter`]). No lock is held while one is made.
//!
//! The calls to drivers one request makes, and its wait for an endpoint
//! another request is making, end together by the request's one
//! [`Deadline`], taken as the request is received; an `OWNER_ROOT` alone, which
//! writes, has one for each directory it walks to or makes
//! ([`owner_directory`]).
//!
//! A session's caps are used outside the lock: a minter request mints on the
//! session's SEND under it ([`mint_root`]), but a receive thread takes its
//! request from the receive side, mints on the SEND and relays to an anchor's
//! held cap after letting go of it. A session closed while its set's thread
//! serves it therefore keeps its caps until the thread has answered
//! (`session::Serving`), so no slot the thread uses is freed, and taken by
//! another cap, under it.

use std::os::seraph::{ObjectGrant, mem_map_funded, reserve_pages, startup_info};
use std::sync::Arc;
use std::time::Duration;

use cap_reaper::{End, Reap};
use ipc::gate::{Admitted, gate};
use ipc::reply::Fault;
use ipc::serve::Reply;
use ipc::vfsd_labels::{
    self, MAX_ANCHORS, Minter, MinterOp, MinterRequest, OWNERS_LOST, OWNERS_RETURNED, OwnerId,
    RootPath, SessionId, VfsdOp,
};
use ipc::wait_set::WaitSet;
use ipc::{IpcMessage, fs_errors, fs_labels, memmgr_errors, memmgr_labels, ns_labels, vfsd_errors};
use namespace_protocol::client::remint_reply;
use namespace_protocol::driver::{self as fs_driver, DriverOp, Holder};
use namespace_protocol::{
    NamespaceBackend, NamespaceRights, NodeId, NodeKind, NodeOp, NodeRequest, NsError,
    forward_rights_word,
};
use root_backend::{Mount, SessionRoot, SessionTree, VfsdRootBackend, WalkStart};
use session::drivers::Drivers;
use session::refusal::{directory_refusal, driver_error, refusal_label};
use session::waits::Waits;
use session::{
    Anchor, Anchors, MAX_SESSIONS, MAX_SETS, Owners, PAGE_BYTES, SESSIONS_PER_SET, Serving, Table,
    Watches, anchor_index, anchor_node, set_of,
};
use syscall_abi::{MAP_WRITABLE, PAGE_SIZE, SyscallError};

use crate::deadline::{Deadline, FALLTHROUGH_TIMEOUT, FALLTHROUGH_TIMEOUT_MS};
use crate::endpoint::Reaper;
use crate::lock::{Held, Locked};
use crate::{OWNERS_PATH, VfsdRuntime, delete_caps};

mod drivers;

use drivers::{Driver, Endpoint, Settled, Unreached};
pub(crate) use drivers::{Run, instance_gone, let_go};

const _: () = assert!(
    root_backend::MAX_NODE_ID < session::ANCHOR_BASE,
    "no node of the tree has an anchor's id on a session endpoint"
);

/// How long a set's receive thread waits before it serves on from a stray set
/// it could not replace, so the member it cannot take out does not spin it. A
/// tuning value: it only spaces retries and bounds no capacity.
const RENEW_BACKOFF: Duration = Duration::from_millis(100);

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
    drivers: Drivers<Endpoint, Arc<Run>>,
    /// Each session wait set, [`MAX_SETS`] of them, made at its first session,
    /// with the grant that gives its memory back.
    sets: Vec<WaitSet<Option<ObjectGrant>>>,
}

/// vfsd's session state ([`VfsdRuntime::sessions`]).
pub struct Sessions
{
    state: Locked<State>,
    /// Held while a session wait set is made or replaced ([`session_set`],
    /// [`renew_set`]), so one is at a time; taken inside neither `state` nor
    /// `VfsdRuntime::root_backend`.
    set_making: Locked<()>,
    /// The makings of endpoints to drivers that have ended
    /// (`drivers::reach`).
    settled: Settled,
    /// First VA of the window that maps the record pages: slot `s`'s page
    /// lies at `window + s * PAGE_SIZE`. Reserved for the process's life.
    window: u64,
    /// vfsd's own address space.
    aspace: u64,
    /// The node of `/data/owners` in vfsd's tree, which stays for the life of
    /// the tree, sealed.
    owners_node: NodeId,
}

impl Sessions
{
    /// The empty state, with the record-page window reserved; `None` when
    /// the heap cannot hold the tables or the window cannot be reserved.
    pub fn new(aspace: u64, owners_node: NodeId) -> Option<Self>
    {
        let table = Table::new()?;
        let serving = Serving::new()?;
        let drivers = Drivers::new()?;
        let mut sets = Vec::new();
        sets.try_reserve_exact(MAX_SETS).ok()?;
        sets.resize_with(MAX_SETS, WaitSet::default);
        let window = reserve_pages(MAX_SESSIONS as u64).ok()?.va_start();
        Some(Self {
            state: Locked::new(State {
                table,
                watches: Watches::default(),
                owners: Owners::default(),
                serving,
                drivers,
                sets,
            }),
            set_making: Locked::new(()),
            settled: Settled::new(),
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

/// Serve the session-minter request `op`, which the service endpoint's table
/// admitted: the decoder first, then its handler, which replies.
pub fn serve_minter(
    rt: &'static VfsdRuntime,
    op: MinterOp,
    admitted: &Admitted<'_, VfsdOp>,
    ipc_buf: *mut u64,
    reply: &mut Reply,
)
{
    let (minter, request) = match vfsd_labels::decode_minter(op, admitted)
    {
        Ok(decoded) => decoded,
        Err(code) =>
        {
            delete_caps(admitted.caps());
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
    // The session's thread waits on `receive` and receives from it: any other
    // object a wait set takes (a Notification, an EventQueue) would be reported
    // for good, no receive taking what it holds. Every cap of the session is
    // minted from `mint`, and one that carries caps on (a creation's, a
    // relay's) needs GRANT. memmgr judges which node `charge` names.
    if !endpoint_grants(receive, syscall::RIGHTS_EP_RECEIVE)
        || !endpoint_grants(mint, syscall::RIGHTS_EP_SEND_GRANT)
        || !endpoint_grants(charge, syscall::RIGHTS_EP_SEND)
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
    // The set is made, or found, with `Sessions::set_making` alone held; the
    // session, joining, is found by no other request meanwhile.
    let slot = joining.id().slot;
    let ready = session_set(rt, set_of(slot));
    let mut held = sessions.lock();
    let state = &mut *held;
    let joined = state.table.join(joining, |record| {
        let set = state
            .sets
            .get_mut(set_of(slot))
            .filter(|_| ready)
            .ok_or(vfsd_errors::OUT_OF_MEMORY)?;
        let cap = set.cap().ok_or(vfsd_errors::OUT_OF_MEMORY)?;
        syscall::wait_set_add(cap, record.receive, u64::from(slot))
            .map_err(|_| vfsd_errors::IO_ERROR)?;
        set.joined(index_in_set(slot));
        Ok(())
    });
    match joined
    {
        Some(Ok(id)) =>
        {
            // A row no end freed is ended here, so the session finds none
            // of it; an end always frees its row, so none is.
            let mut left = Vec::new();
            let run = state.drivers.start(id, |endpoint| left.push(endpoint));
            drop(held);
            drivers::end(rt, left, run, &mut Waits::new(FALLTHROUGH_TIMEOUT), ipc_buf);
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
            drop(held);
            drop_session(&record, [0; MAX_ANCHORS], ipc_buf);
            Err(code)
        }
        // The token is this table's own, so its slot is joining.
        None => Err(vfsd_errors::IO_ERROR),
    }
}

/// The index in its wait set of the session in `slot`.
fn index_in_set(slot: u16) -> usize
{
    usize::from(slot) % SESSIONS_PER_SET
}

/// A new wait set of [`SESSIONS_PER_SET`] members, and the grant that gives its
/// memory back once it is deleted, when it has one of its own.
fn new_set() -> Option<(u64, Option<ObjectGrant>)>
{
    let members = u32::try_from(SESSIONS_PER_SET).ok()?;
    std::os::seraph::object_slab_retype_reclaimable(
        std::os::seraph::wait_set_retype_bytes(u64::from(members)),
        |slab| syscall::wait_set_create(slab, members).ok(),
    )
}

/// Delete the wait set `cap`, whose members all leave it, and give its memory
/// back.
fn end_set(cap: u64, grant: Option<ObjectGrant>)
{
    let _ = syscall::cap_delete(cap);
    if let Some(grant) = grant
    {
        std::os::seraph::object_slab_release(grant);
    }
}

/// Make the wait set of index `set` ready for one more session: made with its
/// receive thread at its first, and replaced when it is stray, whose leftover
/// member may hold the place the session needs. `false` when it cannot be.
fn session_set(rt: &'static VfsdRuntime, set: usize) -> bool
{
    let making = rt.sessions.set_making.lock();
    let made = match rt.sessions.lock().sets.get(set)
    {
        Some(known) => known.cap().is_some(),
        None => return false,
    };
    if made
    {
        drop(making);
        return renew_set(rt, set);
    }
    let Some((cap, grant)) = new_set()
    else
    {
        return false;
    };
    if let Some(known) = rt.sessions.lock().sets.get_mut(set)
    {
        known.make(cap, grant);
    }
    let spawned = std::thread::Builder::new()
        .name(std::format!("vfsd-session-{set}"))
        .spawn(move || set_loop(rt, set));
    if spawned.is_err()
    {
        let unmade = rt
            .sessions
            .lock()
            .sets
            .get_mut(set)
            .and_then(WaitSet::unmake);
        if let Some((cap, grant)) = unmade
        {
            end_set(cap, grant);
        }
        return false;
    }
    true
}

/// Replace the wait set of index `set` when it is stray
/// ([`WaitSet::renew`]): each open session's receive side moves from the old
/// set to the new one, and the old one is deleted, which lets the member no cap
/// takes out go, in one hold of [`Sessions::state`]. The receive sides are
/// taken out first because the delete alone may not do it yet: the set's
/// receive thread can be entering a wait, which holds the old set past its
/// delete. A call queued on an endpoint is reported by the set it joins, so
/// none is missed; the receive thread, waiting on the old set, is woken by its
/// end and waits on the new one. `false` when a stray set could not be
/// replaced, and stays.
fn renew_set(rt: &VfsdRuntime, set: usize) -> bool
{
    let sessions = &rt.sessions;
    let making = sessions.set_making.lock();
    let stray = sessions.lock().sets.get(set).is_some_and(WaitSet::is_stray);
    if !stray
    {
        return true;
    }
    let Some((cap, grant)) = new_set()
    else
    {
        std::os::seraph::log!(warn: "session: no memory to replace a wait set");
        return false;
    };
    let mut held = sessions.lock();
    let state = &mut *held;
    let table = &state.table;
    let old = state.sets.get_mut(set).and_then(|known| {
        known.renew(
            cap,
            grant,
            |old, index| {
                let slot = set
                    .checked_mul(SESSIONS_PER_SET)
                    .and_then(|first| first.checked_add(index))
                    .and_then(|slot| u16::try_from(slot).ok());
                let carried = slot.is_some_and(|slot| {
                    table.at(slot).is_some_and(|(_, open)| {
                        syscall::wait_set_remove(old, open.receive)
                            .and_then(|()| {
                                syscall::wait_set_add(cap, open.receive, u64::from(slot))
                            })
                            .is_ok()
                    })
                });
                if !carried
                {
                    std::os::seraph::log!(
                        warn: "session: a receive side is gone, its session is served no more"
                    );
                }
                carried
            },
            |old| {
                let _ = syscall::cap_delete(old);
            },
        )
    });
    drop(held);
    drop(making);
    if let Some(grant) = old.flatten()
    {
        std::os::seraph::object_slab_release(grant);
    }
    true
}

/// What a closed session held on the drivers' side: its endpoints to them
/// and its run, to end now ([`drivers::end`]).
struct Ended
{
    endpoints: Vec<Endpoint>,
    run: Option<Arc<Run>>,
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
/// until the creator's delete frees the endpoint. A receive side its creator
/// revoked leaves them so already, and its set is replaced ([`renew_set`]).
fn close(rt: &VfsdRuntime, minter: Minter, id: SessionId) -> Option<(Closed, Ended)>
{
    let sessions = &rt.sessions;
    let mut state = sessions.lock();
    let (record, caps, ended) = take(sessions, &mut state, minter, id)?;
    let stray = state.sets.get_mut(set_of(id.slot)).is_some_and(|set| {
        set.leave(index_in_set(id.slot), |cap| {
            syscall::wait_set_remove(cap, record.receive).is_ok()
        });
        set.is_stray()
    });
    let held = state.serving.close(id, (record, caps));
    drop(state);
    // A making the end freed ended there, whatever its maker still does.
    sessions.settled.note();
    if stray
    {
        std::os::seraph::log!(warn: "session: a receive side could not leave its wait set");
        // One that could not be replaced now is at the next open into it, or
        // by its receive thread.
        let _ = renew_set(rt, set_of(id.slot));
    }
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
    let mut waits = Waits::new(FALLTHROUGH_TIMEOUT);
    drivers::end(rt, ended.endpoints, ended.run, &mut waits, ipc_buf);
    if let Closed::Now(record, caps) = closed
    {
        drop_session(&record, caps, ipc_buf);
    }
    Ok(IpcMessage::new(vfsd_errors::SUCCESS))
}

/// [`vfsd_labels::RESET_SESSIONS`]. The reset's calls to one driver share one
/// bound ([`Waits`]), and one that failed a call or used it up is called no
/// more in the reset, so its calls take at most one bound per driver instance.
fn reset(rt: &VfsdRuntime, minter: Minter, ipc_buf: *mut u64) -> IpcMessage
{
    let mut ended = 0u64;
    let mut waits = Waits::new(FALLTHROUGH_TIMEOUT);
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
            drivers::end(rt, held.endpoints, held.run, &mut waits, ipc_buf);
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

/// Whether `cap` names an endpoint and carries every right of `rights`.
fn endpoint_grants(cap: u64, rights: u64) -> bool
{
    syscall::cap_info(cap, syscall::CAP_INFO_TAG_RIGHTS).is_ok_and(|info| {
        info >> 32 == u64::from(syscall::CAP_TAG_ENDPOINT) && info & rights == rights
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
    let deadline = Deadline::start(&rt.hold);
    let rights = rights_of(raw_rights)?;
    is_open(rt, minter, id)?;
    let root = rt.root_backend.lock().session_root(path.as_bytes());
    match root
    {
        SessionRoot::Invalid => Err(vfsd_errors::INVALID_ARGUMENT),
        SessionRoot::Sealed => Err(vfsd_errors::UNAUTHORIZED),
        SessionRoot::Local(node) => mint_root(rt, minter, id, node.raw(), rights),
        SessionRoot::Anchor => anchored_root(rt, minter, id, rights, path, ipc_buf, |rt, buf| {
            anchor_cap(rt, id, path.as_bytes(), rights, &deadline, buf).map_err(|why| match why
            {
                Some(Unreached::Limit) => vfsd_errors::TABLE_FULL,
                Some(Unreached::Held) => vfsd_errors::BUSY,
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
/// at exactly `rights`, by `deadline`: entered ([`enter`]), then narrowed by
/// an `NS_FORWARD` with no path.
///
/// # Errors
///
/// As [`enter`], for the narrowing too.
fn anchor_cap(
    rt: &VfsdRuntime,
    id: SessionId,
    path: &[u8],
    rights: NamespaceRights,
    deadline: &Deadline<'_>,
    ipc_buf: *mut u64,
) -> Result<u64, Option<Unreached>>
{
    let full = enter(rt, id, path, deadline, ipc_buf)?;
    let narrowed = narrow(full, rights, deadline, ipc_buf);
    let _ = syscall::cap_delete(full);
    narrowed.map_err(walk_failure)
}

/// A full-rights driver cap of session `id` on the directory at `path` of
/// vfsd's tree: the filesystem entered where the tree says
/// (`VfsdRootBackend::walk_start`), at the root of a mount or, for a path that
/// falls through, of the root filesystem, on the session's
/// endpoint to that driver, then the rest of the path walked one component
/// at a time on the caps the driver mints, all by `deadline`. Every cap of the
/// walk is the driver's mint on that endpoint, so the session's end ends it.
///
/// # Errors
///
/// `None` when there is no such directory: the tree has no filesystem at
/// `path`, or the driver answers the walk so. `Some` when that was not
/// learned: the session's endpoint to the driver is not there, the mount is
/// being restarted, the root filesystem is not mounted, the mount's endpoint
/// yields no SEND to reach it on ([`Unreached::Failed`]), or the walk fails ([`walk_failure`]).
fn enter(
    rt: &VfsdRuntime,
    id: SessionId,
    path: &[u8],
    deadline: &Deadline<'_>,
    ipc_buf: *mut u64,
) -> Result<u64, Option<Unreached>>
{
    let (mount, consumed) = {
        let backend = rt.root_backend.lock();
        let (start, consumed) = backend.walk_start(path).ok_or(None)?;
        let WalkStart::Mount(node) = start
        else
        {
            return Err(Some(Unreached::Failed));
        };
        (backend.mounted(node), consumed)
    };
    let driver = mount
        .and_then(|mount| Driver::of(&mount))
        .ok_or(Some(Unreached::Failed))?;
    let start = driver_root(rt, id, driver, deadline, ipc_buf).map_err(Some)?;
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
    let end = crate::walk_root_mount_path(start, &rest, deadline, ipc_buf);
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
        NsError::Held => Some(Unreached::Held),
    }
}

/// A full-rights SEND of session `id` on the root of `driver`'s filesystem,
/// on its endpoint to it; the endpoint made first, by `deadline`, when the
/// session holds none.
fn driver_root(
    rt: &VfsdRuntime,
    id: SessionId,
    driver: Driver,
    deadline: &Deadline<'_>,
    ipc_buf: *mut u64,
) -> Result<u64, Unreached>
{
    let badge = namespace_protocol::pack(NodeId::ROOT, NamespaceRights::ALL);
    let instance = driver.instance();
    drivers::reach(rt, id, driver, deadline, ipc_buf)?;
    drivers::mint(rt, id, instance, badge).ok_or(Unreached::Failed)
}

/// A full-rights SEND of session `id` on the root filesystem's root, on its
/// own endpoint to that driver: where the walk and the relay of a request that
/// falls through start (`crate::fallthrough`), so every cap they make is the
/// session's. The endpoint is made first, by `deadline`, when the session
/// holds none.
///
/// # Errors
///
/// The `NsError` to answer ([`ns_error`]).
pub(crate) fn root_cap(
    rt: &VfsdRuntime,
    id: SessionId,
    deadline: &Deadline<'_>,
    ipc_buf: *mut u64,
) -> Result<u64, NsError>
{
    let root = rt.root_backend.lock().mounted(NodeId::ROOT);
    let driver = root
        .and_then(|mount| Driver::of(&mount))
        .ok_or(NsError::IoError)?;
    driver_root(rt, id, driver, deadline, ipc_buf).map_err(ns_error)
}

/// The `NsError` a walk answers when the session's endpoint to a driver is
/// not there.
const fn ns_error(unreached: Unreached) -> NsError
{
    match unreached
    {
        Unreached::Limit => NsError::OutOfResources,
        Unreached::Failed => NsError::IoError,
        Unreached::Held => NsError::Held,
    }
}

/// The cap of the node `cap` addresses, at `rights` within its own.
///
/// # Errors
///
/// The driver's error, [`Deadline::error`] when it does not answer by
/// `deadline`, or `IoError` when it answers as the protocol does not allow
/// ([`remint_reply`]), a `Held` included ([`driver_error`]).
fn narrow(
    cap: u64,
    rights: NamespaceRights,
    deadline: &Deadline<'_>,
    ipc_buf: *mut u64,
) -> Result<u64, NsError>
{
    let msg = IpcMessage::builder(ns_labels::NS_FORWARD)
        .word(0, forward_rights_word(rights, rights))
        .build();
    let reply = deadline
        .call(cap, &msg, ipc_buf)
        .map_err(|_| deadline.error())?;
    let narrowed = remint_reply(reply.label, reply.words(), reply.caps()).map_err(driver_error);
    if narrowed.is_err()
    {
        delete_caps(reply.caps());
    }
    narrowed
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
///
/// It writes, so the walk to `/data/owners`, each directory ([`directory_in`])
/// and the narrowing have a [`Deadline`] each: a creation on slow storage is
/// not cut off by the ones before it, and no session's receive thread waits
/// for it.
fn owner_directory(
    rt: &VfsdRuntime,
    id: SessionId,
    hex: &[u8],
    rights: NamespaceRights,
    ipc_buf: *mut u64,
) -> Result<u64, u64>
{
    let deadline = Deadline::start(&rt.hold);
    let owners = enter(rt, id, OWNERS_PATH, &deadline, ipc_buf).map_err(|why| match why
    {
        Some(Unreached::Limit) => vfsd_errors::TABLE_FULL,
        Some(Unreached::Held) => vfsd_errors::BUSY,
        Some(Unreached::Failed) => vfsd_errors::IO_ERROR,
        None => vfsd_errors::NO_MOUNT,
    })?;
    drop(deadline);
    let dir = directory_in(rt, owners, hex, ipc_buf);
    let _ = syscall::cap_delete(owners);
    let dir = dir?;
    for name in [&b"files"[..], b"settings"]
    {
        match directory_in(rt, dir, name, ipc_buf)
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
    let narrowed = narrow(dir, rights, &Deadline::start(&rt.hold), ipc_buf);
    let _ = syscall::cap_delete(dir);
    narrowed.map_err(directory_refusal)
}

/// The directory `name` in the directory `parent` addresses, made when
/// absent: a full-rights driver cap on it, or `IO_ERROR` when the driver
/// refuses, answers something else, or does not answer within
/// [`FALLTHROUGH_TIMEOUT_MS`], which bounds its walks and its creation
/// together, and `BUSY` when the request was given up to keep a thread free. A
/// creation sent again, after a sleep or by the whole request made again, finds
/// what the first made.
fn directory_in(rt: &VfsdRuntime, parent: u64, name: &[u8], ipc_buf: *mut u64) -> Result<u64, u64>
{
    let deadline = &Deadline::start(&rt.hold);
    match crate::walk_root_mount_path(parent, name, deadline, ipc_buf)
    {
        Err(NsError::NotFound) =>
        {}
        found => return found.map_err(directory_refusal),
    }
    let name_len = u64::try_from(name.len()).map_err(|_| vfsd_errors::IO_ERROR)?;
    let mkdir = IpcMessage::builder(fs_labels::FS_MKDIR | (name_len << 16))
        .bytes(0, name)
        .build();
    let reply = deadline
        .call(parent, &mkdir, ipc_buf)
        .map_err(|_| directory_refusal(deadline.error()))?;
    match ipc::reply::take::<1, 1>(&reply, &[fs_errors::EXISTS])
    {
        Ok(([kind], [cap])) if kind == NodeKind::Dir as u64 => Ok(cap),
        Ok((_, [cap])) =>
        {
            let _ = syscall::cap_delete(cap);
            Err(vfsd_errors::IO_ERROR)
        }
        // A creation raced this one, or it was made by the first of two
        // requests: the directory is there.
        Err(Fault::Refused(_)) =>
        {
            crate::walk_root_mount_path(parent, name, deadline, ipc_buf).map_err(directory_refusal)
        }
        Err(Fault::Malformed) => Err(vfsd_errors::IO_ERROR),
    }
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
/// `RETYPE`, and region id. `INVALID_ARGUMENT` when `handle` names no live
/// node, `OUT_OF_MEMORY` when memmgr gives none or vfsd's `CSpace` has no slot
/// for the handle's copy, `IO_ERROR` when the call fails or the reply carries
/// no usable run.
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
        // The count and the flags are vfsd's own, so what memmgr refuses is
        // the handle.
        memmgr_errors::INVALID_ARGUMENT => return Err(vfsd_errors::INVALID_ARGUMENT),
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
/// memmgr, which returns its charge to the node it was requested on, a
/// session's or vfsd's own. A refused release is logged: the page then stays
/// charged until vfsd exits.
pub(crate) fn release_page(region: u64, ipc_buf: *mut u64)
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
                std::os::seraph::log!(warn: "a page was not given back to memmgr");
                return;
            }
        }
    }
}

// ── Session endpoints ──────────────────────────────────────────────────────

/// The receive thread of the session wait set of index `set`: waits on the
/// set, takes the request on the receive side it reports, and serves it
/// ([`serve_session`]). The reply goes alone, before the next wait.
fn set_loop(rt: &'static VfsdRuntime, set: usize)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    if ipc_buf.is_null()
    {
        std::os::seraph::log!(error: "session thread has no registered IPC buffer");
        return;
    }
    serve_set(rt, set, ipc_buf);
}

/// The cap of the wait set of index `set`, zero, which names nothing, before
/// it is made; and whether the set is stray.
fn set_now(rt: &VfsdRuntime, set: usize) -> (u64, bool)
{
    rt.sessions
        .lock()
        .sets
        .get(set)
        .map_or((0, false), |known| {
            (known.cap().unwrap_or(0), known.is_stray())
        })
}

/// A session a set reported, as its receive thread serves it.
struct Reported
{
    id: SessionId,
    receive: u64,
    mint: u64,
}

/// [`set_loop`]'s loop, on the thread's registered IPC buffer `ipc_buf`. The
/// wait and the receive go through a receive guard (docs/ipc-design.md
/// § Receive-Failure Policy), so one that keeps failing ends vfsd instead of
/// spinning.
///
/// A receive side that names nothing any more, its minter having revoked it, is
/// not such a failure: its endpoint is still a member, reported for as long as
/// a call is queued on it, so the set is replaced ([`renew_set`]) before the
/// next wait. A receive that finds nothing queued is no failure either: the
/// caller left, or its session's receive side was reported by a set since
/// replaced.
fn serve_set(rt: &'static VfsdRuntime, set: usize, ipc_buf: *mut u64) -> !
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
        let (mut waited, stray) = set_now(rt, set);
        if stray
        {
            if !renew_set(rt, set)
            {
                std::thread::sleep(RENEW_BACKOFF);
            }
            waited = set_now(rt, set).0;
        }
        let token = match syscall::wait_set_wait(waited)
        {
            Ok(token) => token,
            Err(e) =>
            {
                // The set was replaced, which ended the one waited on.
                if set_now(rt, set).0 == waited
                {
                    guard.on_failure(e);
                }
                continue;
            }
        };
        let Some(session) = u16::try_from(token)
            .ok()
            .and_then(|slot| report(rt, slot, &mut served))
        else
        {
            // A session ended since its receive side was reported is not
            // served; a member its end could not take out made the set stray.
            guard.on_success();
            continue;
        };
        // SAFETY: ipc_buf is this thread's registered IPC buffer.
        match unsafe { ipc::ipc_try_recv(session.receive, ipc_buf) }
        {
            Ok(recv) =>
            {
                guard.on_success();
                serve_session(rt, session.id, session.mint, &recv, ipc_buf, &mut reply);
            }
            Err(e) if e == SyscallError::WouldBlock as i64 => guard.on_success(),
            Err(e) if e == SyscallError::InvalidCapability as i64 =>
            {
                guard.on_success();
                if let Some(known) = rt.sessions.lock().sets.get_mut(set)
                {
                    known.mark_stray();
                }
            }
            Err(e) => guard.on_failure(e),
        }
    }
}

/// The open session in `slot`, marked served in the state and in `served`
/// before its caps are used; `None` when the slot holds none.
fn report(rt: &VfsdRuntime, slot: u16, served: &mut Option<SessionId>) -> Option<Reported>
{
    let mut state = rt.sessions.lock();
    let session = state.table.at(slot).map(|(id, record)| Reported {
        id,
        receive: record.receive,
        mint: record.mint,
    })?;
    state.serving.begin(session.id);
    drop(state);
    *served = Some(session.id);
    Some(session)
}

/// Serve one request on session `id`'s endpoint, received now: every wait on a
/// filesystem driver it needs ends by one [`Deadline`], so it holds the
/// set's receive thread for that long at most, and through a sleep that holds
/// the disks.
fn serve_session(
    rt: &'static VfsdRuntime,
    id: SessionId,
    mint: u64,
    recv: &IpcMessage,
    ipc_buf: *mut u64,
    reply: &mut Reply,
)
{
    let deadline = &Deadline::start(&rt.hold);
    let admitted = match gate(&fs_driver::TABLE, recv)
    {
        Ok(admitted) => admitted,
        Err(refused) =>
        {
            reply.set(refused.reply());
            return;
        }
    };
    if let Holder::Node(node, rights) = fs_driver::holder(&admitted)
        && let Some(index) = anchor_index(node.raw())
    {
        serve_anchor(
            rt, id, index, rights, mint, &admitted, deadline, ipc_buf, reply,
        );
        return;
    }
    let Some(request) = crate::node_request(&admitted, reply)
    else
    {
        return;
    };
    if crate::fallthrough::serve(rt, Some(id), &request, deadline, ipc_buf, reply)
    {
        return;
    }
    serve_tree(rt, id, mint, &request, deadline, ipc_buf, reply);
}

/// Serve a request on a synthetic node of session `id`'s endpoint from the
/// tree ([`tree_answer`]). When a lookup crosses a mount the session holds no
/// endpoint to the driver of, the endpoint is made by `deadline` and the
/// request served once more; the reply is set once, from the last answer. A
/// driver whose SEND cannot be derived (torn down meanwhile), and one that
/// changed since the endpoint was made, leave the crossing's `IoError`.
fn serve_tree(
    rt: &'static VfsdRuntime,
    id: SessionId,
    mint: u64,
    request: &NodeRequest<'_>,
    deadline: &Deadline<'_>,
    ipc_buf: *mut u64,
    reply: &mut Reply,
)
{
    let (first, crossed) = tree_answer(rt, id, mint, request);
    let Some(driver) = crossed.and_then(|mount| Driver::of(&mount))
    else
    {
        reply.set_or_delete_caps(first);
        return;
    };
    // The answer is the crossing's error, which carries no cap.
    delete_caps(first.caps());
    match drivers::reach(rt, id, driver, deadline, ipc_buf)
    {
        Ok(()) => reply.set_or_delete_caps(tree_answer(rt, id, mint, request).0),
        Err(unreached) => reply.set(IpcMessage::new(ns_error(unreached).as_label())),
    }
}

/// The answer to `request` of the tree as session `id`'s endpoint serves it
/// ([`SessionTree`]), and the mount a lookup crossed for which the session
/// holds no endpoint, the answer then `IoError`. A lookup that crosses a
/// mount mints on the session's endpoint to the mount's driver, read under
/// `Sessions::state`, taken inside `root_backend`.
fn tree_answer(
    rt: &VfsdRuntime,
    id: SessionId,
    mint: u64,
    request: &NodeRequest<'_>,
) -> (IpcMessage, Option<Mount>)
{
    let mut backend = rt.root_backend.lock();
    let state = rt.sessions.lock();
    let endpoint_to = |instance| state.drivers.live(id, instance).map(Endpoint::clients);
    let mut tree = SessionTree::new(&mut backend, &endpoint_to);
    let answer = namespace_protocol::request_reply(&mut tree, request, mint);
    let wanted = tree.wanted();
    drop(state);
    let crossed = wanted.and_then(|idx| backend.mounted(idx));
    drop(backend);
    (answer, crossed)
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

/// Serve a request on anchor `index` of session `id`, received on a node
/// cap of `rights`: its own `NS_FORWARD` with no path, and a walk whose path
/// length or rights word the dispatcher refuses, here; every other walk
/// relayed to the held cap as an `NS_FORWARD` bounded by the caller's rights
/// ([`NodeRequest::relay`]), its components unchecked, so the driver answers a
/// malformed one `InvalidName`; an `NS_STAT` or `NS_READDIR`, whose right the
/// table checked, relayed as it came; any other operation relayed as it
/// came, caps included, only from a cap of the anchor's whole rights. vfsd's
/// own refusal is in the codes of the request's protocol
/// ([`refusal_label`]).
#[expect(
    clippy::too_many_arguments,
    reason = "the anchor's session, index, rights and SEND, as serve_session holds them, with the \
              request, its deadline and its reply"
)]
fn serve_anchor(
    rt: &VfsdRuntime,
    id: SessionId,
    index: usize,
    rights: NamespaceRights,
    mint: u64,
    admitted: &Admitted<'_, DriverOp>,
    deadline: &Deadline<'_>,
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
        delete_caps(admitted.caps());
        reply.set_status(refusal_label(admitted.label(), NsError::NotFound));
        return;
    };
    let mut lent = Lent::default();
    let mut once = false;
    let msg = if let DriverOp::Node(op) = admitted.op()
    {
        match op
        {
            NodeOp::Lookup | NodeOp::Forward =>
            {
                let request = NodeRequest::new(op, admitted);
                let Some(walk) = request.relay()
                else
                {
                    namespace_protocol::dispatch_request(&mut NoEntries, &request, mint, reply);
                    return;
                };
                walk
            }
            NodeOp::Stat | NodeOp::Readdir => copy_of(admitted, &[]),
        }
    }
    else
    {
        if rights.raw() != anchor.rights
        {
            delete_caps(admitted.caps());
            reply.set_status(refusal_label(admitted.label(), NsError::PermissionDenied));
            return;
        }
        lent = match Lent::of(&rt.reaper, admitted.caps())
        {
            Ok(lent) => lent,
            Err(refused) =>
            {
                delete_caps(admitted.caps());
                reply.set_status(refusal_label(admitted.label(), refused));
                return;
            }
        };
        once = true;
        copy_of(admitted, &lent.sent)
    };
    let relayed = Relayed { msg, once };
    answer_relay(
        rt, id, index, anchor, &relayed, lent, deadline, ipc_buf, reply,
    );
}

/// A request an anchor relays.
struct Relayed
{
    msg: IpcMessage,
    /// It is made once ([`Deadline::call_once`]): a change of the directory,
    /// which a second one would find made, or a request that carries caps.
    once: bool,
}

impl Relayed
{
    /// Call `cap` with it, by `deadline`.
    fn send(&self, cap: u64, deadline: &Deadline<'_>, ipc_buf: *mut u64)
    -> Result<IpcMessage, i64>
    {
        if self.once
        {
            deadline.call_once(cap, &self.msg, ipc_buf)
        }
        else
        {
            deadline.call(cap, &self.msg, ipc_buf)
        }
    }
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
    relayed: &Relayed,
    lent: Lent,
    deadline: &Deadline<'_>,
    ipc_buf: *mut u64,
    reply: &mut Reply,
)
{
    let outcome = relay(rt, id, index, anchor, relayed, deadline, ipc_buf);
    if outcome.is_ok()
    {
        lent.settle(&rt.reaper);
    }
    else
    {
        lent.take_back(&rt.reaper);
    }
    reply.set_or_delete_caps(match outcome
    {
        Ok(answer) => answer,
        // A walk is relayed under another namespace label than it came with,
        // so the codes are the same protocol's.
        Err(unanswered) => IpcMessage::new(refusal_label(relayed.msg.label, unanswered.error())),
    });
}

/// The label and data words of `admitted`, with `caps`, as a relay sends
/// them on.
fn copy_of(admitted: &Admitted<'_, DriverOp>, caps: &[u64]) -> IpcMessage
{
    let mut msg = IpcMessage::builder(admitted.label()).words(0, admitted.words());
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
    /// The request's [`Deadline`] ended the call, or had passed before it: the
    /// request may have been received, its caps with it, or not.
    Expired,
    /// It was given up to keep a thread free while a sleep holds the disks
    /// ([`Deadline::refused`]), received or not as an expired one.
    Held,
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
            Self::Held => NsError::Held,
            Self::Unsent => NsError::IoError,
            Self::Unreached(unreached) => ns_error(unreached),
            Self::Absent => NsError::NotFound,
        }
    }
}

/// How a relay's call that failed with `code` ended.
fn unanswered(deadline: &Deadline<'_>, code: i64) -> Unanswered
{
    if deadline.refused()
    {
        Unanswered::Held
    }
    else if code == SyscallError::WouldBlock as i64
    {
        Unanswered::Expired
    }
    else
    {
        Unanswered::Unsent
    }
}

/// Call anchor `index`'s held cap with `relayed`, by `deadline`; a held cap that
/// is gone (the driver restarted, or none is held) is walked to again once, by
/// the same deadline, and the call made on what the walk found.
fn relay(
    rt: &VfsdRuntime,
    id: SessionId,
    index: usize,
    anchor: Anchor,
    relayed: &Relayed,
    deadline: &Deadline<'_>,
    ipc_buf: *mut u64,
) -> Result<IpcMessage, Unanswered>
{
    let held = anchor.cap;
    if held != 0
    {
        match relayed.send(held, deadline, ipc_buf)
        {
            Ok(answer) => return Ok(answer),
            Err(code)
                if code == SyscallError::InvalidCapability as i64
                    || code == SyscallError::NoReceiver as i64 =>
            {}
            Err(code) => return Err(unanswered(deadline, code)),
        }
    }
    let rights = NamespaceRights::from_raw(anchor.rights);
    let fresh = anchor_cap(rt, id, anchor.path.as_bytes(), rights, deadline, ipc_buf)
        .map_err(|why| why.map_or(Unanswered::Absent, Unanswered::Unreached))?;
    let sessions = &rt.sessions;
    let mut state = sessions.lock();
    let open = state.table.at(id.slot).is_some_and(|(now, _)| now == id);
    let stored = open
        && sessions
            .anchors(&mut state, id.slot)
            .replace_cap(index, held, fresh);
    drop(state);
    if stored && held != 0
    {
        let _ = syscall::cap_delete(held);
    }
    let answered = relayed
        .send(fresh, deadline, ipc_buf)
        .map_err(|code| unanswered(deadline, code));
    if !stored
    {
        // The session ended, or another relay stored its own walk: this
        // call's cap is not kept.
        let _ = syscall::cap_delete(fresh);
    }
    answered
}

/// The caps a relay carries for its caller. Each of the caller's caps
/// (`kept`) has a derivation child (`hold`), and that child a child
/// (`sent`), the cap the relay moves. A relay its bound ends may or may not
/// have been received, so the sent caps are then ended by revoking each
/// `hold`, which reaches its `sent` wherever it went and nothing else of the
/// caller's. How much the driver derived from one is the driver's choice, so
/// the relaying thread makes one call of that revoke, and the reaper the rest
/// (`crate::endpoint`). A relay the driver answered moved its sent caps, unless
/// the kernel refused the transfer and left them vfsd's
/// (docs/ipc-design.md § Message Format).
///
/// The reaper's room for the end of each `hold` is promised while this lives.
#[derive(Default)]
struct Lent
{
    kept: Vec<u64>,
    hold: Vec<u64>,
    sent: Vec<u64>,
}

impl Lent
{
    /// The caps to relay for `caps`.
    ///
    /// # Errors
    ///
    /// Every cap derived here is deleted, and `caps` still the caller's to
    /// delete: `OutOfResources` when vfsd's `CSpace` or `reaper` has no room
    /// for an end, and `IoError` when a derivation fails.
    fn of(reaper: &Reaper, caps: &[u64]) -> Result<Self, NsError>
    {
        let mut lent = Self::default();
        // A hold whose end the reaper finishes keeps its slot past the request.
        if !caps.is_empty() && !crate::headroom::hold()
        {
            return Err(NsError::OutOfResources);
        }
        for &cap in caps
        {
            if !reaper.promise()
            {
                lent.settle(reaper);
                return Err(NsError::OutOfResources);
            }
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
                reaper.withdraw();
                lent.settle(reaper);
                return Err(NsError::IoError);
            };
            lent.hold.push(hold);
            lent.sent.push(sent);
        }
        lent.kept = caps.to_vec();
        Ok(lent)
    }

    /// Release the caps of a relay the driver answered, or that was not made.
    /// Each sent handle is deleted: one the transfer moved names nothing, its
    /// slot's generation having moved on, so its delete fails and reaches no
    /// cap that took the slot since; one the kernel refused to transfer is
    /// still vfsd's, and is deleted.
    fn settle(self, reaper: &Reaper)
    {
        for _ in &self.hold
        {
            reaper.withdraw();
        }
        delete_caps(&self.sent);
        delete_caps(&self.hold);
        delete_caps(&self.kept);
    }

    /// Release the caps of a relay that ended unanswered. Each sent cap is
    /// revoked wherever it is, by one call here and by `reaper` from there on,
    /// and its handle then deleted as [`Self::settle`] does.
    fn take_back(self, reaper: &Reaper)
    {
        for &hold in &self.hold
        {
            let _ = reaper.begin(Reap::new(None, [(hold, End::Revoke)]));
        }
        delete_caps(&self.sent);
        delete_caps(&self.kept);
    }
}
