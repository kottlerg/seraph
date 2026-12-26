// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/session_share.rs

//! One holder's share of sessiond
//! (services/sessiond/README.md § Service threads): what svctest, on the one
//! badge of its `sessiond.operator` seed, can take of the interface table, of
//! the wait set and of the service threads, however many nonces and threads
//! it uses.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ipc::{IpcMessage, sessiond_labels as sl};

use super::sessiond::{PROMPT, Session, call, fresh_nonce, open_words, operator};
use crate::bootstrap::Caps;
use crate::runner::Phase;

/// The phase's name, in its messages.
const PHASE: &str = "sessiond_share";

/// The interfaces one badge registers at most (docs/limits.md, sessiond's
/// `INTERFACES_PER_BADGE`).
const INTERFACES_PER_BADGE: usize = 8;

/// The end queues the revoked step registers and revokes one after another:
/// more than the 17 members sessiond's wait set reserves room for, so one
/// left behind by each round would leave no room for the last.
const REVOKED_ROUNDS: u64 = 20;

/// How long a step waits for sessiond to end an interface: a test wait bound.
const END_WAIT: Duration = Duration::from_secs(5);

/// The threads that send requests at once in the flood step.
const FLOOD_THREADS: usize = 64;

/// The sessions the flood step opens beside the flood, one after another.
const FLOOD_SESSIONS: usize = 3;

/// The longest a request that calls no other server may wait behind the
/// flood, in milliseconds: the time the shutdown step keeps after its grace
/// (docs/limits.md, sessiond's `SHUTDOWN_DESTROY_MARGIN_MS`), so an
/// `END_SESSIONS` that waits as long is still answered within
/// `SHUTDOWN_GRACE_CEILING_MS`.
const QUEUE_WAIT_MAX_MS: u64 = 500;

const _: () = assert!(QUEUE_WAIT_MAX_MS < sl::SHUTDOWN_GRACE_CEILING_MS);

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: share_phase,
    }]
}

/// 1. Interfaces whose end queue svctest revokes end: one after another, each
///    queue posted to after its revoke, more of them than sessiond's wait set
///    has room for; and one whose queue is revoked and never posted to, at
///    the next replacement of the set.
/// 2. svctest's badge registers at most [`INTERFACES_PER_BADGE`] interfaces,
///    whatever their nonces, and again as many once those ended.
/// 3. While [`FLOOD_THREADS`] threads send opens without a pause, sessiond
///    refuses the ones past the badge's place `BUSY`, each with its
///    capability; a request that needs no place, sent beside them on the same
///    endpoint as pwrmgr's `END_SESSIONS`, is answered within
///    [`QUEUE_WAIT_MAX_MS`]; and svctest's own sessions open.
fn share_phase(caps: &Caps)
{
    let operator = operator(caps, PHASE);
    revoked_queues(operator);
    interface_quota(operator);
    flood(operator);
}

/// An interface the phase registered, by its nonce, with svctest's own
/// capability to its end queue.
struct Registered
{
    nonce: u64,
    queue: u64,
}

impl Registered
{
    /// Register an interface with a queue of its own; the refusal's label when
    /// sessiond refuses it.
    fn new(operator: u64) -> Result<Self, u64>
    {
        let queue = std::os::seraph::object_slab_retype(
            std::os::seraph::event_queue_retype_bytes(1, 0),
            |slab| syscall::event_queue_create(slab, 1).ok(),
        )
        .unwrap_or_else(|| panic!("{PHASE}: end queue creation failed"));
        let recv = syscall::cap_derive(queue, syscall::RIGHTS_EQ_RECV)
            .unwrap_or_else(|e| panic!("{PHASE}: RECV derivation failed: {e}"));
        let nonce = fresh_nonce(PHASE);
        let (label, _) = call(operator, sl::REGISTER_INTERFACE, &[nonce], &[recv], PHASE);
        if label == sl::SUCCESS
        {
            Ok(Self { nonce, queue })
        }
        else
        {
            let _ = syscall::cap_delete(queue);
            Err(label)
        }
    }

    /// [`Self::new`], failing the phase on a refusal; `what` names it.
    fn expect(operator: u64, what: &str) -> Self
    {
        Self::new(operator).unwrap_or_else(|label| {
            panic!("{PHASE}: {what}: REGISTER_INTERFACE replied {label:#x}")
        })
    }

    /// Revoke the copy of the queue's capability sessiond holds.
    fn revoke(&self)
    {
        syscall::cap_revoke_all(self.queue)
            .unwrap_or_else(|e| panic!("{PHASE}: revoke of an end queue failed: {e}"));
    }

    /// Post the interface's end.
    fn post(&self)
    {
        syscall::event_post(self.queue, 0)
            .unwrap_or_else(|e| panic!("{PHASE}: post to an end queue failed: {e}"));
    }

    /// Whether sessiond knows the interface: it answers a start of a session
    /// that is none `NO_SESSION`, and `UNKNOWN_INTERFACE` once the interface
    /// has ended.
    fn known(&self, operator: u64) -> bool
    {
        let (label, _) = call(operator, sl::START_SESSION, &[self.nonce, 0], &[], PHASE);
        assert!(
            label == sl::NO_SESSION || label == sl::UNKNOWN_INTERFACE,
            "{PHASE}: START_SESSION of no session replied {label:#x}"
        );
        label == sl::NO_SESSION
    }

    /// Wait until sessiond has ended the interface, and delete its queue.
    fn ended(self, operator: u64, what: &str)
    {
        let started = Instant::now();
        while self.known(operator)
        {
            assert!(
                started.elapsed() < END_WAIT,
                "{PHASE}: {what}: the interface did not end in {END_WAIT:?}"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        let _ = syscall::cap_delete(self.queue);
    }
}

/// Step 1 of [`share_phase`].
fn revoked_queues(operator: u64)
{
    for round in 0..REVOKED_ROUNDS
    {
        let what = format!("revoked end queue {round}");
        let interface = Registered::expect(operator, &what);
        assert!(
            interface.known(operator),
            "{PHASE}: {what}: sessiond does not know the interface it registered"
        );
        interface.revoke();
        interface.post();
        interface.ended(operator, &what);
    }
    let silent = Registered::expect(operator, "the silent interface");
    let posted = Registered::expect(operator, "the interface beside it");
    silent.revoke();
    posted.revoke();
    posted.post();
    posted.ended(operator, "the interface beside the silent one");
    silent.ended(operator, "the silent interface");
}

/// Step 2 of [`share_phase`]. svctest's own interface, and the one the held
/// step of `sessiond_operator` left, count toward the badge's share.
fn interface_quota(operator: u64)
{
    let fill = || {
        let mut held = Vec::new();
        loop
        {
            match Registered::new(operator)
            {
                Ok(interface) => held.push(interface),
                Err(label) =>
                {
                    assert_eq!(
                        label,
                        sl::TABLE_FULL,
                        "{PHASE}: REGISTER_INTERFACE past the share replied {label:#x}"
                    );
                    return held;
                }
            }
            assert!(
                held.len() <= INTERFACES_PER_BADGE,
                "{PHASE}: one badge registered more than {INTERFACES_PER_BADGE} interfaces"
            );
        }
    };
    let first = fill();
    let count = first.len();
    assert_ne!(count, 0, "{PHASE}: no interface registered");
    for interface in first
    {
        interface.post();
        interface.ended(operator, "an interface of the share");
    }
    let second = fill();
    assert_eq!(
        second.len(),
        count,
        "{PHASE}: the share did not come back once its interfaces ended"
    );
    for interface in second
    {
        interface.post();
        interface.ended(operator, "an interface of the share");
    }
}

/// What the flood's threads count.
#[derive(Default)]
struct Flood
{
    /// Set when the threads are to end.
    done: AtomicBool,
    /// The opens answered `BUSY`.
    busy: AtomicU64,
    /// The opens answered.
    answered: AtomicU64,
    /// The longest a request that needs no place took, in microseconds.
    longest_us: AtomicU64,
    /// How many of those were answered.
    probes: AtomicU64,
}

/// Ends the flood's threads when dropped, so a panic beside them does too.
struct EndFlood<'a>(&'a Flood);

impl Drop for EndFlood<'_>
{
    fn drop(&mut self)
    {
        self.0.done.store(true, Ordering::Release);
    }
}

/// Step 3 of [`share_phase`].
fn flood(operator: u64)
{
    let queue = std::os::seraph::object_slab_retype(
        std::os::seraph::event_queue_retype_bytes(1, 0),
        |slab| syscall::event_queue_create(slab, 1).ok(),
    )
    .unwrap_or_else(|| panic!("{PHASE}: queue creation failed"));
    let flood = Flood::default();
    std::thread::scope(|threads| {
        let _end = EndFlood(&flood);
        for _ in 0..FLOOD_THREADS
        {
            threads.spawn(|| flood_opens(operator, queue, &flood));
        }
        threads.spawn(|| probe(operator, queue, &flood));
        for _ in 0..FLOOD_SESSIONS
        {
            let mut session = Session::open(operator, PHASE);
            session.expect(PROMPT, PHASE);
            session.close(PHASE);
        }
    });
    let _ = syscall::cap_delete(queue);
    let count = |counter: &AtomicU64| counter.load(Ordering::Acquire);
    let (busy, answered) = (count(&flood.busy), count(&flood.answered));
    let (longest_us, probes) = (count(&flood.longest_us), count(&flood.probes));
    std::os::seraph::log!(
        "{PHASE}: {FLOOD_THREADS} threads sent {answered} opens, {busy} refused BUSY; {probes} \
         requests beside them waited {longest_us} us at most"
    );
    assert_ne!(busy, 0, "{PHASE}: no open of the flood was refused BUSY");
    assert_ne!(
        probes, 0,
        "{PHASE}: no request beside the flood was answered"
    );
    assert!(
        longest_us <= QUEUE_WAIT_MAX_MS.saturating_mul(1000),
        "{PHASE}: a request beside the flood took {longest_us} us, past {QUEUE_WAIT_MAX_MS} ms"
    );
}

/// Send opens under a nonce sessiond does not know, one after another, until
/// `flood` is done: each is refused `UNKNOWN_INTERFACE`, or `BUSY` with the
/// capability it sent carried back.
fn flood_opens(operator: u64, queue: u64, flood: &Flood)
{
    let words = open_words(fresh_nonce(PHASE), super::sessiond::OPERATOR_PROFILE);
    let ipc_buf = std::os::seraph::current_ipc_buf();
    while !flood.done.load(Ordering::Acquire)
    {
        let msg = IpcMessage::builder(sl::OPEN_SESSION)
            .words(0, &words)
            .cap(derived_post(queue))
            .build();
        // SAFETY: ipc_buf is this thread's registered IPC buffer.
        let reply = unsafe { ipc::ipc_call(operator, &msg, ipc_buf) }
            .unwrap_or_else(|e| panic!("{PHASE}: OPEN_SESSION of the flood failed: {e}"));
        flood.answered.fetch_add(1, Ordering::AcqRel);
        match (reply.label, reply.caps())
        {
            (sl::BUSY, &[cap]) =>
            {
                flood.busy.fetch_add(1, Ordering::AcqRel);
                let _ = syscall::cap_delete(cap);
            }
            (sl::UNKNOWN_INTERFACE, &[]) => (),
            (label, caps) => panic!(
                "{PHASE}: OPEN_SESSION of the flood replied {label:#x} with {} capabilities",
                caps.len()
            ),
        }
    }
}

/// Send registrations sessiond refuses `INVALID_ARGUMENT`, their capability
/// the wrong one, a millisecond apart until `flood` is done, and note the
/// longest one took. They need no place among the requests in flight and call
/// no other server, as `END_SESSIONS`, which svctest's badge does not admit.
fn probe(operator: u64, queue: u64, flood: &Flood)
{
    while !flood.done.load(Ordering::Acquire)
    {
        let words = [fresh_nonce(PHASE)];
        let cap = derived_post(queue);
        let sent = Instant::now();
        let (label, _) = call(operator, sl::REGISTER_INTERFACE, &words, &[cap], PHASE);
        let took = u64::try_from(sent.elapsed().as_micros()).unwrap_or(u64::MAX);
        assert_eq!(
            label,
            sl::INVALID_ARGUMENT,
            "{PHASE}: REGISTER_INTERFACE with a POST cap replied {label:#x}"
        );
        flood.longest_us.fetch_max(took, Ordering::AcqRel);
        flood.probes.fetch_add(1, Ordering::AcqRel);
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A copy of `queue`'s capability with the POST right alone.
fn derived_post(queue: u64) -> u64
{
    syscall::cap_derive(queue, syscall::RIGHTS_EQ_POST)
        .unwrap_or_else(|e| panic!("{PHASE}: POST derivation failed: {e}"))
}
