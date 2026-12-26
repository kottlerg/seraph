// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/src/sessions/drivers.rs

//! Each session's endpoints to the filesystem drivers it reaches
//! (`services/vfsd/docs/namespace-composition.md` § Per-session driver
//! endpoints).
//!
//! A session reaches a driver through vfsd three ways: a walk on its endpoint
//! that crosses a mount, a lookup relayed to the root filesystem (a
//! fall-through), and an anchor's walk and relays. Each goes on an endpoint
//! vfsd makes for that session and that driver instance at the session's
//! first reach of it ([`reach`]): retyped from the session's run, pages
//! charged to the session's node, and handed to the driver
//! (`FS_ADD_SESSION_ENDPOINT`) as a receive-only copy and a SEND derived from
//! the parent vfsd keeps. Every cap vfsd mints for the session on the driver's
//! side is minted on the parent ([`mint`]), so the driver, which mints every
//! reply cap on the endpoint the request came in on, mints every cap of the
//! session on it.
//!
//! The session's end revokes each parent, which ends every such cap wherever
//! it went, tells each driver (`FS_END_SESSION_ENDPOINT`), bounded, and
//! revokes and deletes each original ([`end`]). A driver's teardown revokes
//! and deletes the original of every session's endpoint to it and tells
//! nobody ([`instance_gone`]); the session's next reach makes a fresh one
//! with the driver that replaced it.
//!
//! The records are `session::drivers::Drivers`, under `Sessions::state`
//! with the table, taken for a session when it opens and freed when it ends.
//! No lock is held across the run's request to memmgr or a call to a driver:
//! the entry a request takes to make an endpoint, or the run, marks it as under
//! way, and another request of the same session that needs it waits for that
//! alone ([`Settled`]), within its own deadline. A driver that does not answer
//! so delays only the requests that need an endpoint to it. A parent is used
//! only under `Sessions::state`, so no end deletes it under a use; a cap
//! derived from it and used after the lock is let go is ended by the parent's
//! revoke, and its handle then fails closed.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use ipc::fs_errors;
use ipc::fs_labels::{self, EndpointReply, EndpointRequest};
use ipc::vfsd_labels::SessionId;
use root_backend::Mount;
use session::drivers::{Making, Reach, TakingRun, run_pages};
use syscall_abi::SyscallError;

use super::{release_page, request_pages};
use crate::VfsdRuntime;
use crate::deadline::{Deadline, FALLTHROUGH_TIMEOUT_MS};

/// What vfsd holds of one session's endpoint to one driver instance.
pub(super) struct Endpoint
{
    /// The driver instance it was made for.
    instance: u64,
    /// The key the driver knows it by.
    key: u64,
    /// The endpoint, with every right; the receive-only copy the driver
    /// holds and `parent` derive from it.
    original: u64,
    /// The unbadged `SEND|GRANT|IDENTIFY` from which the driver's SEND and
    /// every cap vfsd mints for the session on the endpoint derive.
    parent: u64,
    /// An unbadged `SEND|GRANT` on the driver's service endpoint, for
    /// `FS_END_SESSION_ENDPOINT`.
    service: u64,
}

impl Endpoint
{
    /// The parent, which a crossing mints on.
    pub(super) const fn parent(&self) -> u64
    {
        self.parent
    }
}

/// A session's run: the pages, charged to its node, that its endpoints are
/// retyped from.
pub(super) struct Run
{
    /// The run's Memory cap, with `RETYPE`.
    cap: u64,
    /// memmgr's region id, which gives it back.
    region: u64,
}

/// A driver a session is to reach: its instance and a SEND on its service
/// endpoint.
pub(super) struct Driver
{
    instance: u64,
    service: u64,
}

impl Driver
{
    /// The driver of `mount`, a record read under
    /// `VfsdRuntime::root_backend`; `None` when no SEND can be derived, as
    /// when a teardown has deleted the endpoint since the read, whose handle
    /// then names nothing, or vfsd's `CSpace` has no free slot. The failure
    /// is logged here, with the syscall's error, so each caller's answer to
    /// it is not mistaken for an absent mount.
    pub(super) fn of(mount: &Mount) -> Option<Self>
    {
        let service = syscall::cap_derive(mount.endpoint, syscall::RIGHTS_EP_SEND_GRANT)
            .inspect_err(|&e| {
                std::os::seraph::log!(
                    warn: "session: driver SEND not derived, instance={} err={e}",
                    mount.instance
                );
            })
            .ok()?;
        Some(Self {
            instance: mount.instance,
            service,
        })
    }

    /// The driver's instance.
    pub(super) const fn instance(&self) -> u64
    {
        self.instance
    }

    /// Give up the driver without reaching it.
    pub(super) fn drop_unreached(self)
    {
        let _ = syscall::cap_delete(self.service);
    }
}

/// Why a session holds no endpoint to a driver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Unreached
{
    /// A bound: the session reaches `MAX_SESSION_DRIVERS` drivers already,
    /// or the driver holds as many endpoints as it serves, or has no room
    /// for one more, or vfsd's `CSpace` has none (`crate::headroom::hold`).
    Limit,
    /// The session ended, the endpoint was not made or not taken, or the
    /// mount's endpoint yielded no SEND to the driver or no badge to reach it
    /// with.
    Failed,
}

/// The key of the next endpoint; never zero, which a driver refuses.
static NEXT_KEY: AtomicU64 = AtomicU64::new(1);

/// How many makings of endpoints and takings of runs have ended, and where a
/// request that found one under way ([`Reach::Busy`]) waits for the next end.
///
/// The count is read before the record: a making found under way has not ended
/// yet, so its end, counted after it leaves the record, is past the count read.
pub(super) struct Settled
{
    ended: Mutex<u64>,
    moved: Condvar,
}

impl Settled
{
    pub(super) const fn new() -> Self
    {
        Self {
            ended: Mutex::new(0),
            moved: Condvar::new(),
        }
    }

    /// The ends counted so far.
    fn seen(&self) -> u64
    {
        *self.ended.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Count an end, already in the record, and wake every waiter.
    pub(super) fn note(&self)
    {
        let mut ended = self.ended.lock().unwrap_or_else(PoisonError::into_inner);
        *ended = ended.wrapping_add(1);
        drop(ended);
        self.moved.notify_all();
    }

    /// Wait until an end past `seen` is counted, for `left` at most. `false`
    /// when none was in that time.
    fn wait_past(&self, seen: u64, left: Duration) -> bool
    {
        let began = Instant::now();
        let mut ended = self.ended.lock().unwrap_or_else(PoisonError::into_inner);
        while *ended == seen
        {
            let left = left.saturating_sub(began.elapsed());
            if left.is_zero()
            {
                return false;
            }
            ended = self
                .moved
                .wait_timeout(ended, left)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        drop(ended);
        true
    }
}

/// Make sure session `id` holds an endpoint to `driver`, made now, by
/// `deadline`, when it holds none. `driver`'s SEND is kept with a made
/// endpoint and deleted otherwise.
///
/// # Errors
///
/// [`Unreached`]: the endpoint is not there, and a mint on it fails.
pub(super) fn reach(
    rt: &VfsdRuntime,
    id: SessionId,
    driver: Driver,
    deadline: Deadline,
    ipc_buf: *mut u64,
) -> Result<(), Unreached>
{
    let sessions = &rt.sessions;
    let unmade = loop
    {
        let seen = sessions.settled.seen();
        let step = sessions.lock().drivers.reach(id, driver.instance);
        match step
        {
            Reach::Found => break Ok(()),
            Reach::Full => break Err(Unreached::Limit),
            Reach::Closed => break Err(Unreached::Failed),
            Reach::Busy =>
            {
                if !sessions.settled.wait_past(seen, deadline.left())
                {
                    std::os::seraph::log!(
                        warn: "session: an endpoint being made was not there within \
                         {FALLTHROUGH_TIMEOUT_MS} ms, instance={}",
                        driver.instance
                    );
                    break Err(Unreached::Failed);
                }
            }
            Reach::TakeRun(taking) =>
            {
                let taken = take_run(rt, id, taking, ipc_buf);
                sessions.settled.note();
                if let Err(unreached) = taken
                {
                    break Err(unreached);
                }
            }
            Reach::Make(making) =>
            {
                let made = make_for(rt, id, making, driver, deadline, ipc_buf);
                sessions.settled.note();
                return made;
            }
        }
    };
    driver.drop_unreached();
    unmade
}

/// Take session `id`'s run, as `taking` left this caller to: pages for every
/// endpoint the session may hold, charged to its node.
///
/// # Errors
///
/// [`Unreached`], the run left for the next reach to take.
fn take_run(
    rt: &VfsdRuntime,
    id: SessionId,
    taking: TakingRun,
    ipc_buf: *mut u64,
) -> Result<(), Unreached>
{
    let sessions = &rt.sessions;
    // The run's cap is kept until the session ends.
    if !crate::headroom::hold()
    {
        sessions.lock().drivers.abandon_run(taking);
        return Err(Unreached::Limit);
    }
    // The charge handle is read under the lock and used after it: an end
    // meanwhile deletes it, and its stale handle then fails closed.
    let charge = sessions
        .lock()
        .table
        .at(id.slot)
        .filter(|&(now, _)| now == id)
        .map(|(_, open)| open.charge);
    let run = charge
        .zip(run_size())
        .and_then(|(charge, pages)| request_pages(charge, pages, ipc_buf).ok());
    let Some((cap, region)) = run
    else
    {
        sessions.lock().drivers.abandon_run(taking);
        return Err(Unreached::Failed);
    };
    let stored = sessions.lock().drivers.set_run(taking, Run { cap, region });
    stored.map_err(|run| {
        // The session ended meanwhile.
        give_back(&run, ipc_buf);
        Unreached::Failed
    })
}

/// Make session `id`'s endpoint to `driver`, as `making` left this caller to,
/// and hand it to the driver by `deadline`.
///
/// # Errors
///
/// [`Unreached`], every cap made for the endpoint, and `driver`'s SEND,
/// deleted.
fn make_for(
    rt: &VfsdRuntime,
    id: SessionId,
    making: Making,
    driver: Driver,
    deadline: Deadline,
    ipc_buf: *mut u64,
) -> Result<(), Unreached>
{
    let sessions = &rt.sessions;
    // The endpoint's caps are kept until the session ends.
    if !crate::headroom::hold()
    {
        sessions.lock().drivers.abandon(making);
        driver.drop_unreached();
        return Err(Unreached::Limit);
    }
    let Some(made) = make(rt, id)
    else
    {
        sessions.lock().drivers.abandon(making);
        driver.drop_unreached();
        return Err(Unreached::Failed);
    };
    let key = NEXT_KEY.fetch_add(1, Ordering::Relaxed);
    let added = add(
        driver.service,
        key,
        made.receive,
        made.send,
        deadline,
        ipc_buf,
    );
    let endpoint = Endpoint {
        instance: driver.instance,
        key,
        original: made.original,
        parent: made.parent,
        service: driver.service,
    };
    if let Err(unreached) = added
    {
        sessions.lock().drivers.abandon(making);
        forget(&endpoint);
        return Err(unreached);
    }
    let finished = sessions.lock().drivers.finish(making, endpoint);
    finished.map_err(|endpoint| {
        // The session ended, or the driver went, meanwhile.
        let _ = syscall::cap_revoke_all(endpoint.parent);
        let _ = tell_end(&endpoint, deadline, ipc_buf);
        forget(&endpoint);
        Unreached::Failed
    })
}

/// The pages of a run at this boot's endpoint debit.
fn run_size() -> Option<u64>
{
    let debit = std::os::seraph::endpoint_retype_bytes()?;
    Some(run_pages(syscall_abi::retype_class_bytes(debit)))
}

/// A made endpoint's caps: the original, the parent, and the two the
/// driver is handed.
struct Made
{
    original: u64,
    parent: u64,
    receive: u64,
    send: u64,
}

/// Retype an endpoint from session `id`'s run and derive its caps, under
/// the lock, so no end gives the run back under the retype. `None`, every
/// cap made deleted, when the session ended or a step fails.
fn make(rt: &VfsdRuntime, id: SessionId) -> Option<Made>
{
    let state = rt.sessions.lock();
    let run = state.drivers.run(id)?.cap;
    let original = syscall::cap_create_endpoint(run).ok()?;
    drop(state);
    let rights = syscall::RIGHTS_EP_SEND_GRANT | syscall::RIGHTS_EP_IDENTIFY;
    let parent = syscall::cap_derive(original, rights).ok();
    let receive = syscall::cap_derive(original, syscall::RIGHTS_EP_RECEIVE).ok();
    let send = parent.and_then(|parent| syscall::cap_derive(parent, rights).ok());
    if let (Some(parent), Some(receive), Some(send)) = (parent, receive, send)
    {
        return Some(Made {
            original,
            parent,
            receive,
            send,
        });
    }
    // The revoke reaches every cap derived from the original.
    let _ = syscall::cap_revoke_all(original);
    let _ = syscall::cap_delete(original);
    None
}

/// Hand the driver on `service` the endpoint `key` names, by `deadline`: its
/// receive side and the SEND it mints on.
fn add(
    service: u64,
    key: u64,
    receive: u64,
    send: u64,
    deadline: Deadline,
    ipc_buf: *mut u64,
) -> Result<(), Unreached>
{
    let msg = fs_labels::endpoint_message(&EndpointRequest::Add { key, receive, send });
    let reply = deadline.call(service, &msg, ipc_buf);
    // A transfer the call made left these handles naming nothing, so their
    // deletes fail; a refused or unsent one left them vfsd's.
    let _ = syscall::cap_delete(receive);
    let _ = syscall::cap_delete(send);
    let reply = reply.map_err(|code| {
        if code == SyscallError::WouldBlock as i64
        {
            std::os::seraph::log!(
                warn: "session: a driver did not take an endpoint within {FALLTHROUGH_TIMEOUT_MS} ms"
            );
        }
        Unreached::Failed
    })?;
    // The reply carries no cap; any it does is deleted unread.
    super::delete_caps(reply.caps());
    match fs_labels::endpoint_reply(&reply)
    {
        Some(EndpointReply::Done) => Ok(()),
        Some(EndpointReply::Refused(fs_errors::TOO_MANY_OPEN | fs_errors::OUT_OF_MEMORY)) =>
        {
            Err(Unreached::Limit)
        }
        Some(EndpointReply::Refused(_)) | None =>
        {
            std::os::seraph::log!(warn: "session: a driver refused an endpoint, label={:#x}", reply.label);
            Err(Unreached::Failed)
        }
    }
}

/// A SEND of session `id` on its endpoint to driver `instance`, carrying
/// `badge`, derived from the parent under the lock; `None` when the session
/// holds no endpoint to it or the derivation fails.
pub(super) fn mint(rt: &VfsdRuntime, id: SessionId, instance: u64, badge: u64) -> Option<u64>
{
    let state = rt.sessions.lock();
    let parent = state.drivers.live(id, instance)?.parent;
    let cap = syscall::cap_derive_badge(parent, syscall::RIGHTS_EP_SEND_GRANT, badge).ok();
    drop(state);
    cap
}

/// End the endpoints of an ended session, and give its run back once they
/// are gone. `failed` holds the instances a call of this operation failed
/// to, which it calls no more; it gains each new one.
pub(super) fn end(
    endpoints: &[Endpoint],
    run: Option<Run>,
    failed: &mut Vec<u64>,
    ipc_buf: *mut u64,
)
{
    end_endpoints(endpoints, failed, ipc_buf);
    if let Some(run) = run
    {
        give_back(&run, ipc_buf);
    }
}

/// Revoke every parent, so every cap minted for the session dies at once; tell
/// each driver, each within a deadline of its own, unless a call to it failed
/// in this operation; then revoke and delete each original, which reaches the
/// receive side the driver holds.
fn end_endpoints(endpoints: &[Endpoint], failed: &mut Vec<u64>, ipc_buf: *mut u64)
{
    for endpoint in endpoints
    {
        let _ = syscall::cap_revoke_all(endpoint.parent);
    }
    for endpoint in endpoints
    {
        if failed.contains(&endpoint.instance)
        {
            continue;
        }
        if !tell_end(endpoint, Deadline::start(), ipc_buf)
        {
            failed.push(endpoint.instance);
        }
    }
    for endpoint in endpoints
    {
        forget(endpoint);
    }
}

/// Tell the driver of `endpoint`, by `deadline`, that vfsd ends it. `false`,
/// logged, when it did not say it is done.
fn tell_end(endpoint: &Endpoint, deadline: Deadline, ipc_buf: *mut u64) -> bool
{
    let msg = fs_labels::endpoint_message(&EndpointRequest::End { key: endpoint.key });
    let ended = deadline
        .call(endpoint.service, &msg, ipc_buf)
        .is_ok_and(|reply| {
            // The reply carries no cap; any it does is deleted unread.
            super::delete_caps(reply.caps());
            fs_labels::endpoint_reply(&reply) == Some(EndpointReply::Done)
        });
    if !ended
    {
        std::os::seraph::log!(warn: "session: a driver did not end an endpoint");
    }
    ended
}

/// Revoke and delete `endpoint`'s original, which ends every cap derived
/// from it, and delete its SEND on the driver.
fn forget(endpoint: &Endpoint)
{
    let _ = syscall::cap_revoke_all(endpoint.original);
    let _ = syscall::cap_delete(endpoint.original);
    let _ = syscall::cap_delete(endpoint.parent);
    let _ = syscall::cap_delete(endpoint.service);
}

/// Give a run back to memmgr, its cap deleted first. memmgr holds back a
/// region an endpoint retyped from it still lives in until the endpoint
/// dies.
fn give_back(run: &Run, ipc_buf: *mut u64)
{
    let _ = syscall::cap_delete(run.cap);
    release_page(run.region, ipc_buf);
}

/// Driver instance `instance` is gone: the original of every session's
/// endpoint to it revoked and deleted, the driver told nothing.
///
/// Called once the driver's service endpoint is revoked: an endpoint being
/// made for it then fails its hand-over, or, handed over before, fails its
/// finish here, since this frees its making entry, so no endpoint to a gone
/// instance is kept.
pub(crate) fn instance_gone(rt: &VfsdRuntime, instance: u64)
{
    let mut gone = Vec::new();
    rt.sessions
        .lock()
        .drivers
        .instance_gone(instance, |endpoint| gone.push(endpoint));
    // A making it freed ended there, whatever its maker still does.
    rt.sessions.settled.note();
    for endpoint in &gone
    {
        forget(endpoint);
    }
}
