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
//! charged to the session's node. vfsd keeps its two halves
//! (`crate::endpoint::Halves`) and hands the driver a cap derived from each
//! (`FS_ADD_SESSION_ENDPOINT`): the receive side, and a SEND from the clients'
//! half. Every cap vfsd mints for the session on the driver's side is minted on
//! the clients' half ([`mint`]), so the driver, which mints every reply cap on
//! the endpoint the request came in on, mints every cap of the session on it.
//!
//! The session's end hands each clients' half to the reaper, whose revoke ends
//! every such cap wherever it went, tells each driver
//! (`FS_END_SESSION_ENDPOINT`), within one bound for each, and ends each receive
//! half ([`end`]): from then on no driver takes a call of the session, however
//! many of its caps the reaper has yet to end. A driver's teardown ends both
//! halves of every session's endpoint to it and tells nobody
//! ([`instance_gone`]); the session's next reach makes a fresh one with the
//! driver that replaced it. The reaper gives the run back once the last endpoint
//! retyped from it is gone ([`let_go`]).
//!
//! The records are `session::drivers::Drivers`, under `Sessions::state`
//! with the table, taken for a session when it opens and freed when it ends.
//! No lock is held across the run's request to memmgr or a call to a driver:
//! the entry a request takes to make an endpoint, or the run, marks it as under
//! way, and another request of the same session that needs it waits for that
//! alone ([`Settled`]), within its own deadline. A driver that does not answer
//! so delays only the requests that need an endpoint to it. A half is used only
//! under `Sessions::state`, while its endpoint is in the record, so no end
//! deletes it under a use; a cap derived from it and used after the lock is let
//! go is ended by the half's revoke, and its handle then fails closed.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

use held_disk::Sending;
use ipc::fs_labels::{self, EndpointReply, EndpointRequest};
use ipc::vfsd_labels::SessionId;
use ipc::{IpcMessage, fs_errors};
use root_backend::Mount;
use session::drivers::{Making, Reach, TakingRun, run_pages};
use session::hold::{added, ended};
use session::waits::Waits;
use syscall_abi::SyscallError;

use super::{release_page, request_pages};
use crate::VfsdRuntime;
use crate::deadline::{Deadline, FALLTHROUGH_TIMEOUT_MS, expired_call};
use crate::endpoint::{self, Halves};

/// What vfsd holds of one session's endpoint to one driver instance.
pub(super) struct Endpoint
{
    /// The driver instance it was made for.
    instance: u64,
    /// The key the driver knows it by.
    key: u64,
    /// The endpoint: the driver's receive side derives from the one half, and
    /// its SEND and every cap vfsd mints for the session from the other.
    halves: Halves,
    /// An unbadged `SEND|GRANT` on the driver's service endpoint, for
    /// `FS_END_SESSION_ENDPOINT`.
    service: u64,
    /// The run the endpoint is retyped from.
    run: Arc<Run>,
}

impl Endpoint
{
    /// The clients' half, which a crossing mints on.
    pub(super) const fn clients(&self) -> u64
    {
        self.halves.clients
    }

    /// End every cap minted for the session on the endpoint, on the reaper's
    /// thread.
    fn end_clients(&self, rt: &VfsdRuntime)
    {
        self.halves
            .end_clients(&rt.reaper, Some(Arc::clone(&self.run)));
    }

    /// End the driver's service of the endpoint, and delete the SEND on the
    /// driver.
    fn end_service(self, rt: &VfsdRuntime)
    {
        self.halves.end_service(&rt.reaper, Some(self.run));
        let _ = syscall::cap_delete(self.service);
    }
}

/// A session's run: the pages, charged to its node, that its endpoints are
/// retyped from. It goes back once the session's record and every endpoint
/// retyped from it have let go of it ([`let_go`]).
pub struct Run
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
        let service = syscall::cap_derive(mount.clients, syscall::RIGHTS_EP_SEND_GRANT)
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
    /// for one more, or vfsd's `CSpace` (`crate::headroom::hold`) or its
    /// reaper (`crate::endpoint::promise`) has none.
    Limit,
    /// The session ended, the endpoint was not made or not taken, or the
    /// mount's endpoint yielded no SEND to the driver or no badge to reach it
    /// with.
    Failed,
    /// The request was given up to keep a thread free while a sleep holds the
    /// disks ([`Deadline::refused`]).
    Held,
}

/// Why an endpoint is not there after a wait that `deadline` ended.
fn unanswered(deadline: &Deadline<'_>) -> Unreached
{
    if deadline.refused()
    {
        Unreached::Held
    }
    else
    {
        Unreached::Failed
    }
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
    deadline: &Deadline<'_>,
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
                // The other request's hand-over waits a phase out too.
                if !(deadline.enter()
                    && (sessions.settled.wait_past(seen, deadline.left()) || deadline.goes_on()))
                {
                    std::os::seraph::log!(
                        warn: "session: an endpoint being made was not there within \
                         {FALLTHROUGH_TIMEOUT_MS} ms, instance={}",
                        driver.instance
                    );
                    break Err(unanswered(deadline));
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
    let run = Arc::new(Run { cap, region });
    let stored = sessions.lock().drivers.set_run(taking, run);
    stored.map_err(|run| {
        // The session ended meanwhile.
        let_go(run, ipc_buf);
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
    deadline: &Deadline<'_>,
    ipc_buf: *mut u64,
) -> Result<(), Unreached>
{
    let sessions = &rt.sessions;
    // The endpoint's caps are kept until the session ends, and room for their
    // end comes before them.
    if !crate::headroom::hold() || !endpoint::promise(&rt.reaper)
    {
        sessions.lock().drivers.abandon(making);
        driver.drop_unreached();
        return Err(Unreached::Limit);
    }
    let Some((halves, run)) = make(rt, id)
    else
    {
        endpoint::withdraw(&rt.reaper);
        sessions.lock().drivers.abandon(making);
        driver.drop_unreached();
        return Err(Unreached::Failed);
    };
    let key = NEXT_KEY.fetch_add(1, Ordering::Relaxed);
    let taken = add(driver.service, key, halves, deadline, ipc_buf);
    let endpoint = Endpoint {
        instance: driver.instance,
        key,
        halves,
        service: driver.service,
        run,
    };
    if let Err(unreached) = taken
    {
        sessions.lock().drivers.abandon(making);
        endpoint.end_clients(rt);
        endpoint.end_service(rt);
        return Err(unreached);
    }
    let finished = sessions.lock().drivers.finish(making, endpoint);
    finished.map_err(|endpoint| {
        // The session ended, or the driver went, meanwhile.
        endpoint.end_clients(rt);
        let _ = tell_end(&endpoint, deadline, ipc_buf);
        endpoint.end_service(rt);
        Unreached::Failed
    })
}

/// The pages of a run at this boot's endpoint debit.
fn run_size() -> Option<u64>
{
    let debit = std::os::seraph::endpoint_retype_bytes()?;
    Some(run_pages(syscall_abi::retype_class_bytes(debit)))
}

/// Retype an endpoint from session `id`'s run: its halves, and the run, held so
/// that it outlives the endpoint. `None`, every cap made deleted and the run let
/// go of, when the session ended or a step fails.
fn make(rt: &VfsdRuntime, id: SessionId) -> Option<(Halves, Arc<Run>)>
{
    let run = Arc::clone(rt.sessions.lock().drivers.run(id)?);
    let halves = syscall::cap_create_endpoint(run.cap)
        .ok()
        .and_then(Halves::split);
    if let Some(halves) = halves
    {
        return Some((halves, run));
    }
    let_go(run, std::os::seraph::current_ipc_buf());
    None
}

/// Hand the driver on `service` the endpoint `key` names, by `deadline`: its
/// receive side and the SEND it mints on, lent for each attempt, since the one
/// before may have moved its own.
fn add(
    service: u64,
    key: u64,
    halves: Halves,
    deadline: &Deadline<'_>,
    ipc_buf: *mut u64,
) -> Result<(), Unreached>
{
    let sent = deadline.again(
        |sent: &Option<(Sending, Result<IpcMessage, i64>)>| {
            sent.as_ref()
                .is_some_and(|(_, answer)| expired_call(answer))
        },
        |sending| {
            let lent = halves.lend()?;
            let msg = fs_labels::endpoint_message(&EndpointRequest::Add {
                key,
                receive: lent.receive,
                send: lent.mint,
            });
            // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
            let answer =
                unsafe { ipc::ipc_call_within(service, &msg, ipc_buf, Some(deadline.left())) };
            // A transfer the call made left these handles naming nothing, so
            // their deletes fail; a refused or unsent one left them vfsd's.
            super::delete_caps(&[lent.receive, lent.mint]);
            Some((sending, answer))
        },
    );
    let (sending, reply) = sent.flatten().ok_or_else(|| unanswered(deadline))?;
    let reply = reply.map_err(|code| {
        if code == SyscallError::WouldBlock as i64
        {
            std::os::seraph::log!(
                warn: "session: a driver did not take an endpoint within {FALLTHROUGH_TIMEOUT_MS} ms"
            );
        }
        unanswered(deadline)
    })?;
    // The reply carries no cap; any it does is deleted unread.
    super::delete_caps(reply.caps());
    let answer = fs_labels::endpoint_reply(&reply);
    if added(answer, sending)
    {
        return Ok(());
    }
    match answer
    {
        Some(EndpointReply::Refused(fs_errors::TOO_MANY_OPEN | fs_errors::OUT_OF_MEMORY)) =>
        {
            Err(Unreached::Limit)
        }
        Some(EndpointReply::Refused(_) | EndpointReply::Done) | None =>
        {
            std::os::seraph::log!(warn: "session: a driver refused an endpoint, label={:#x}", reply.label);
            Err(Unreached::Failed)
        }
    }
}

/// A SEND of session `id` on its endpoint to driver `instance`, carrying
/// `badge`, derived from the clients' half under the lock; `None` when the session
/// holds no endpoint to it or the derivation fails.
pub(super) fn mint(rt: &VfsdRuntime, id: SessionId, instance: u64, badge: u64) -> Option<u64>
{
    let state = rt.sessions.lock();
    let clients = state.drivers.live(id, instance)?.clients();
    let cap = syscall::cap_derive_badge(clients, syscall::RIGHTS_EP_SEND_GRANT, badge).ok();
    drop(state);
    cap
}

/// End the endpoints of an ended session, and let go of its run: the clients'
/// halves first, so the reaper ends the session's caps while the drivers are
/// told; then tell each driver, within the time `waits` has left for it, unless
/// a call to it failed in this operation; then end the drivers' service of each,
/// which reaches the receive side of a driver that did not answer.
pub(super) fn end(
    rt: &VfsdRuntime,
    endpoints: Vec<Endpoint>,
    run: Option<Arc<Run>>,
    waits: &mut Waits,
    ipc_buf: *mut u64,
)
{
    for endpoint in &endpoints
    {
        endpoint.end_clients(rt);
    }
    for endpoint in &endpoints
    {
        waits.call(endpoint.instance, |left| {
            let deadline = Deadline::within(&rt.hold, left);
            tell_end(endpoint, &deadline, ipc_buf).then(|| deadline.left())
        });
    }
    for endpoint in endpoints
    {
        endpoint.end_service(rt);
    }
    if let Some(run) = run
    {
        let_go(run, ipc_buf);
    }
}

/// Tell the driver of `endpoint`, by `deadline`, that vfsd ends it. `false`,
/// logged, when it did not say it is done.
fn tell_end(endpoint: &Endpoint, deadline: &Deadline<'_>, ipc_buf: *mut u64) -> bool
{
    let msg = fs_labels::endpoint_message(&EndpointRequest::End { key: endpoint.key });
    let sent = deadline.again(
        |(_, answer)| expired_call(answer),
        |sending| {
            // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
            let answer = unsafe {
                ipc::ipc_call_within(endpoint.service, &msg, ipc_buf, Some(deadline.left()))
            };
            (sending, answer)
        },
    );
    let done = sent.is_some_and(|(sending, answer)| {
        answer.is_ok_and(|reply| {
            // The reply carries no cap; any it does is deleted unread.
            super::delete_caps(reply.caps());
            ended(fs_labels::endpoint_reply(&reply), sending)
        })
    });
    if !done
    {
        std::os::seraph::log!(warn: "session: a driver did not end an endpoint");
    }
    done
}

/// Let go of a session's run: the last holder gives it back to memmgr, its cap
/// deleted first. Every endpoint retyped from it is gone by then, since the
/// reaper holds the run until it has ended both halves of one, and the caps the
/// driver was handed go with them.
pub(crate) fn let_go(run: Arc<Run>, ipc_buf: *mut u64)
{
    if let Some(run) = Arc::into_inner(run)
    {
        let _ = syscall::cap_delete(run.cap);
        release_page(run.region, ipc_buf);
    }
}

/// Driver instance `instance` is gone: both halves of every session's
/// endpoint to it ended, the driver told nothing.
///
/// Called once the driver's service of its service endpoint is ended
/// (`driver::teardown_driver`): an endpoint being made for it then fails its
/// hand-over, or, handed over before, fails its finish here, since this frees
/// its making entry, so no endpoint to a gone instance is kept.
pub(crate) fn instance_gone(rt: &VfsdRuntime, instance: u64)
{
    let mut gone = Vec::new();
    rt.sessions
        .lock()
        .drivers
        .instance_gone(instance, |endpoint| gone.push(endpoint));
    // A making it freed ended there, whatever its maker still does.
    rt.sessions.settled.note();
    for endpoint in gone
    {
        endpoint.end_clients(rt);
        endpoint.end_service(rt);
    }
}
