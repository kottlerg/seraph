// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/session_share.rs

//! One holder's share of sessiond
//! (services/sessiond/README.md § Service threads): what svctest, on the one
//! badge of its `sessiond.operator` seed, can take of the interface table, of
//! the wait set and of the service threads, however many nonces and threads
//! it uses.

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ipc::{IpcMessage, sessiond_labels as sl};

use super::progress::{Progress, WAIT_BOUND};
use super::sessiond::{
    OPERATOR_PROFILE, PROMPT, Unstarted, call, fresh_nonce, open_words, operator,
};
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

/// The threads that send requests at once in the flood step.
const FLOOD_THREADS: usize = 64;

/// The sessions the flood step opens beside the flood, one after another.
const FLOOD_SESSIONS: usize = 3;

/// What the flood step does with each of its sessions, in order, as the
/// failure of [`watch`] names it.
const SESSION_STEPS: [&str; 4] = [
    "its open and the hand-over of its streams",
    "the start of its leader",
    "its leader's prompt",
    "its leader's exit",
];

/// The most opens of the flood answered while a request that calls no other
/// server waits, at the median of those requests: three for each thread of the
/// flood. The endpoint's queue serves callers in the order they came, so one
/// open a thread is ahead of the request at most. The flood's threads count an
/// open once they run after its reply, so one more a thread may have been
/// answered before the request was sent and be counted after, and one more be
/// answered and counted between the request's reply and its thread's next run.
/// A count of opens, not a time, so how fast the host runs the guest does not
/// change it.
const OPENS_BESIDE_MAX: u64 = 3 * FLOOD_THREADS as u64;

/// The longest one request beside the flood may take: a liveness bound, which
/// no share of sessiond's depends on.
const REQUEST_WAIT: Duration = Duration::from_secs(5);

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
///    endpoint, is answered in its turn, after at
///    most [`OPENS_BESIDE_MAX`] opens at the median; and svctest's own
///    sessions open.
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
        Progress::start()
            .until(Duration::from_millis(1), |_| {
                (!self.known(operator)).then_some(())
            })
            .unwrap_or_else(|why| panic!("{PHASE}: {what}: the interface did not end: {why}"));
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
    /// The steps ([`SESSION_STEPS`]) the sessions beside the flood finished.
    steps: AtomicUsize,
}

/// What one request beside the flood, one that needs no place, waited.
struct Waited
{
    /// From its send to its reply.
    took: Duration,
    /// The opens the flood counted answered meanwhile.
    opens: u64,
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
    let mut waits = std::thread::scope(|threads| {
        let end = EndFlood(&flood);
        for _ in 0..FLOOD_THREADS
        {
            threads.spawn(|| flood_opens(operator, queue, &flood));
        }
        let probes = threads.spawn(|| probe(operator, queue, &flood));
        threads.spawn(|| watch(&flood));
        for _ in 0..FLOOD_SESSIONS
        {
            let step = || {
                flood.steps.fetch_add(1, Ordering::AcqRel);
            };
            let unstarted = Unstarted::open(operator, OPERATOR_PROFILE, PHASE);
            step();
            let mut session = unstarted.start(operator, PHASE);
            step();
            session.expect(PROMPT, PHASE);
            step();
            session.close(PHASE);
            step();
        }
        drop(end);
        probes
            .join()
            .unwrap_or_else(|_| panic!("{PHASE}: the requests beside the flood failed"))
    });
    let _ = syscall::cap_delete(queue);
    let count = |counter: &AtomicU64| counter.load(Ordering::Acquire);
    let (busy, answered) = (count(&flood.busy), count(&flood.answered));
    waits.sort_unstable_by_key(|w| w.opens);
    let longest = waits.iter().map(|w| w.took).max().unwrap_or_default();
    let median = waits.get(waits.len() / 2).map(|w| w.opens);
    std::os::seraph::log!(
        "{PHASE}: {FLOOD_THREADS} threads sent {answered} opens, {busy} refused BUSY; {} requests \
         beside them waited {} us at most, and for {} opens at the median",
        waits.len(),
        longest.as_micros(),
        median.unwrap_or(0)
    );
    assert_ne!(busy, 0, "{PHASE}: no open of the flood was refused BUSY");
    let median =
        median.unwrap_or_else(|| panic!("{PHASE}: no request beside the flood was answered"));
    assert!(
        median <= OPENS_BESIDE_MAX,
        "{PHASE}: {median} opens of the flood were answered while a request beside it waited, at \
         the median, past {OPENS_BESIDE_MAX}"
    );
    assert!(
        longest <= REQUEST_WAIT,
        "{PHASE}: a request beside the flood took {longest:?}, past {REQUEST_WAIT:?}"
    );
}

/// Fail the phase when a session beside the flood finishes no step
/// ([`SESSION_STEPS`]) for [`WAIT_BOUND`], until `flood` is done. The calls and
/// reads of a session have no bound of their own, so this thread names the
/// step that stopped, and whether sessiond still answers the flood.
fn watch(flood: &Flood)
{
    let count = |counter: &AtomicU64| counter.load(Ordering::Acquire);
    let mut finished = flood.steps.load(Ordering::Acquire);
    let mut since = Instant::now();
    while !flood.done.load(Ordering::Acquire)
    {
        std::thread::sleep(Duration::from_millis(100));
        let now = flood.steps.load(Ordering::Acquire);
        if now != finished
        {
            finished = now;
            since = Instant::now();
        }
        if since.elapsed() < WAIT_BOUND
        {
            continue;
        }
        let (answered, busy) = (count(&flood.answered), count(&flood.busy));
        std::thread::sleep(Duration::from_secs(1));
        let (session, step) = (1..=FLOOD_SESSIONS)
            .flat_map(|session| SESSION_STEPS.map(|step| (session, step)))
            .nth(finished)
            .unwrap_or((FLOOD_SESSIONS, "the step after its last"));
        panic!(
            "{PHASE}: session {session} of {FLOOD_SESSIONS} beside the flood did not finish {step} in \
             {WAIT_BOUND:?}; in the second after, {} opens of the flood were answered, {} of them \
             refused BUSY",
            count(&flood.answered).saturating_sub(answered),
            count(&flood.busy).saturating_sub(busy)
        );
    }
}

/// Send opens under a nonce sessiond does not know, one after another, until
/// `flood` is done: each is refused `UNKNOWN_INTERFACE`, or `BUSY` with the
/// capability it sent carried back.
fn flood_opens(operator: u64, queue: u64, flood: &Flood)
{
    let words = open_words(fresh_nonce(PHASE), OPERATOR_PROFILE);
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
/// the wrong one, a millisecond apart until `flood` is done, and return what
/// each waited. They need no place among the requests in flight and call
/// no other server.
fn probe(operator: u64, queue: u64, flood: &Flood) -> Vec<Waited>
{
    let mut waits = Vec::new();
    while !flood.done.load(Ordering::Acquire)
    {
        let words = [fresh_nonce(PHASE)];
        let cap = derived_post(queue);
        let before = flood.answered.load(Ordering::Acquire);
        let sent = Instant::now();
        let (label, _) = call(operator, sl::REGISTER_INTERFACE, &words, &[cap], PHASE);
        let took = sent.elapsed();
        let after = flood.answered.load(Ordering::Acquire);
        assert_eq!(
            label,
            sl::INVALID_ARGUMENT,
            "{PHASE}: REGISTER_INTERFACE with a POST cap replied {label:#x}"
        );
        waits.push(Waited {
            took,
            opens: after.saturating_sub(before),
        });
        std::thread::sleep(Duration::from_millis(1));
    }
    waits
}

/// A copy of `queue`'s capability with the POST right alone.
fn derived_post(queue: u64) -> u64
{
    syscall::cap_derive(queue, syscall::RIGHTS_EQ_POST)
        .unwrap_or_else(|e| panic!("{PHASE}: POST derivation failed: {e}"))
}
