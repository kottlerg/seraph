// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/waiter_source_delete.rs

//! Stress: race an upcall posted to a parked waiter, and then the delete of
//! the waiter's last Thread capability, against the delete of the last
//! capability to the source it is parked on, for every kind of source (an
//! upcall for every kind but an endpoint call, whose parks it does not end).
//!
//! ## The hazard
//!
//! A thread parked on a source records the source in its park binding
//! (`ipc_state`, `blocked_on_object`), and nothing pins the source through it.
//! Two paths reach the source through the binding alone: an upcall's cancel
//! (`cancel_ipc_block`), which unlinks the waiter so its blocked syscall
//! returns `Interrupted`, and the drain of `dealloc_object(Thread)`
//! (core/kernel/docs/thread-lifecycle-and-sleep.md § `dealloc_object(Thread)`
//! Drain Protocol), which unlinks a dying waiter. A path that read the binding
//! under the waiter's `sched_lock`, released it, and then locked the source
//! through the pointer it read could lock and edit freed memory: the source's
//! last-capability delete can claim the waiter and free the source in between.
//! Both reach the source through `ipc::lock_bound_source`, which re-reads the
//! binding under the waiter's `sched_lock` and takes a ticket on the source's
//! lock while it still holds that lock: a binding still observed there names a
//! source whose teardown has not yet claimed the waiter, so it is not yet
//! freed, and the source's free waits out that ticket
//! (core/kernel/docs/scheduling-internals.md § Lock Hierarchy, rule 7).
//!
//! That argument needs every claimant that takes a waiter off its source to
//! retire the binding before the source can go. One such claimant is a
//! server's `ipc_recv` that dequeues a queued caller whose teardown has just
//! committed: the caller's reply rebind is refused
//! (`commit_reply_rebind_under_local_lock`), and the server rolls the reply
//! binding back and skips the caller. It retires the caller's `BlockedOnSend`
//! binding under the caller's `sched_lock`; left in place, it would name an
//! endpoint that no queue holds the caller on, the endpoint's teardown would
//! not reach the caller, and the caller's drain would follow the binding to a
//! freed endpoint.
//!
//! ## How this exercises it
//!
//! Ten phases. Four race an upcall, one for each of: a notification, an event
//! queue, a wait set with a notification member, and an endpoint receive
//! (`ipc_recv`, the waiter queued as a receiver). Six race a Thread delete:
//! those four, an endpoint call (`ipc_call` with no receiver, the waiter
//! queued as a sender), and a served endpoint call (the same, with a server
//! receiving on the endpoint). A long-lived racer, pinned to CPU 2, takes the
//! phase's action (post an upcall to the waiter, or delete its Thread
//! capability) in each round it is armed for. The controller, pinned to CPU 0,
//! runs [`CYCLES`] fixed rounds per phase (and the held rounds below). Each
//! round creates a fresh source and a waiter pinned to CPU 1 that loops waiting
//! on it, counting each wait it enters and classifying each result; the
//! controller waits until the waiter has entered a wait (bounded by
//! [`ENTRY_WAIT_US`]; a round that times out is tallied), spins a varying
//! settle so the race lands before, during, or after the park, arms the racer,
//! spins a short varying delay of its own, and deletes the source's
//! capability, so the racer's action and the source's teardown overlap in both
//! orders. The source, the waiter, and the racer all use ktest's own `CSpace`
//! and the controller's handles, so the source's delete and the racer's Thread
//! delete each drop the object's last capability.
//!
//! An upcall phase starts one [`UpcallHandler`] on the waiter's CPU and binds
//! each round's waiter to it before starting the waiter. An upcall delivered to
//! the waiter is replied to with resume, so the waiter runs on. The waiter's
//! wait returns `Interrupted` when the post's cancel claimed the park, and what
//! the source's teardown stamps when that claimed it: `Interrupted` for a
//! notification, an event queue or a wait set, `NoReceiver` for an endpoint,
//! whose deleted capability was its last with the Receive right. Its next wait
//! meets the deleted handle and returns `InvalidCapability`, after which it
//! exits; an upcall still pending then is discarded with it. The controller
//! waits, bounded by [`EXIT_WAIT_US`], for the exit, then deletes the Thread.
//! A post that finds the waiter exited answers `InvalidState`. In a
//! Thread-delete phase the racer's delete ends the waiter wherever it is.
//!
//! The served-call phase aims at the refused-rebind claimant. A long-lived
//! server, pinned to CPU 3, is armed with each round alongside the racer:
//! after a varying delay of its own it receives on the round's endpoint,
//! replies at once to any caller it receives (the waiter counts a served call
//! and calls again), and receives again, until a receive meets the deleted
//! endpoint: `NoReceiver` (the delete of the last Receive right released it
//! while it was parked, or came between its handle's lookup and its park) or
//! `InvalidCapability` (the handle was gone at entry). Its receive can thus
//! dequeue a caller whose Thread delete commits between the dequeue and the
//! reply rebind. The controller deletes the endpoint and waits for the racer
//! and the server. Userspace cannot see which receive met a refused rebind; the
//! kernel's debug assertions are the tripwire for a binding that outlives the
//! endpoint, and the cell requires that the race armed (a delete ended a caller
//! inside a call) and that at least [`MIN_PARKED`] server receives were parked
//! on the endpoint when it was deleted. `NoReceiver` alone does not say a
//! receive was parked, so right before each delete the controller reads the
//! server's state (`SYS_THREAD_READ_REGS`), and a receive counts as parked
//! only when the controller read the server blocked in it and it then ended in
//! `NoReceiver` ([`server_parked_receive`]).
//!
//! ## What the host must give
//!
//! A fixed round's race needs the host to run the guest's CPUs at once. The
//! racer acts within a few microseconds of the controller's arm only if CPU 2
//! runs then; a racer whose CPU the host runs late acts after the source's
//! teardown has woken the waiter and the waiter has exited, so its post finds
//! the waiter exited and its Thread delete ends the waiter between waits. In
//! the served-call phase a server receive is parked when the endpoint is
//! deleted only if CPU 3 runs at once with CPU 0: the controller deletes within
//! a few microseconds of arming the server. A host that runs fewer of the
//! guest's CPUs at a time than the guest has (one 4-CPU guest on two cores, or
//! the burn-in's two on four), or that runs other guests' CPUs on the cores
//! this guest's use, does so in few rounds or none. So, after the fixed rounds,
//! while the phase's requirements below are unmet, it runs held rounds, up to
//! [`super::MAX_EXTRA_ROUNDS`] of them. A held round's controller arms the
//! racer (and the server) as in a fixed round and waits, bounded by
//! [`ACK_WAIT_US`], for the racer to publish that it is taking its action
//! ([`RACER_ENTERED`]). In any phase but the served-call one it then deletes
//! the source at once, its wait busy at first, so the action and the delete
//! still meet within microseconds, in either order, with the racer known to be
//! running. In the served-call phase it polls in 1 ms sleeps that leave its
//! host core to the others, for the server's publish that it is entering its
//! receive ([`SERVER_ENTERED`]) as well, sleeps [`HOLD_MS`] more so the
//! receive parks, and deletes the endpoint; the racer's action, begun by then,
//! lands on a caller the server is serving, is about to dequeue, or has not yet
//! reached. The host must run the racer from its publish into its action before
//! the woken waiter exits in one held round, and, served, the server from its
//! publish into its park within the hold in [`MIN_PARKED`] of them, not run
//! CPUs at once throughout; an action that no longer reaches a waiter, or a
//! delete that no longer meets a parked receive, leaves a requirement unmet
//! after every held round and fails.
//!
//! Required, per phase: every wait returned `Interrupted`, `NoReceiver` (an
//! endpoint's), or `InvalidCapability` (nothing is ever delivered), or, on a
//! served call, the server's reply (tallied as served, never required); every
//! racer action returned an accepted result (a post `Ok` or `InvalidState`, a
//! Thread delete `Ok`). In an upcall phase some post returned `Ok`, the
//! handler delivered at least one upcall, and some wait returned `Interrupted`
//! or `NoReceiver`. In a Thread-delete phase some delete ended a waiter inside
//! a wait. A served-call phase also requires [`MIN_PARKED`] server receives
//! parked on a deleted endpoint. Which of the racer's action and the source's
//! teardown claimed a park is reached statistically across the rounds; the
//! kernel's own tripwires (a freed object's lock or magic word, the wait-queue
//! and spurious-resume assertions) are what catch an access to a freed source,
//! so the cell's checks are that the kernel survives and that the race armed.
//! Each requirement counts the phase's held rounds, and each phase logs the
//! held rounds it ran.
//!
//! Needs **≥ 3 CPUs**; the served-call phase needs a fourth (for the server)
//! and is skipped below it.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use ipc::IpcMessage;
use syscall::{
    cap_create_endpoint, cap_create_notification, cap_create_thread, cap_delete,
    event_queue_create, event_recv, notification_wait, system_info, thread_configure, thread_exit,
    thread_post_upcall, thread_read_regs, thread_set_affinity, thread_sleep, thread_start,
    wait_set_add, wait_set_create, wait_set_wait,
};
use syscall_abi::{SyscallError, SystemInfoType, THREAD_REGS_SYSCALL};

use crate::tally::{BadTally, log_cell_u64};
use crate::upcall::UpcallHandler;
use crate::{ChildStack, TestContext, TestResult, spawn};

/// This cell's log name.
const CELL: &str = "stress::waiter_source_delete";

/// Fixed rounds per phase; each creates and deletes one source and one
/// waiter.
const CYCLES: u32 = 200;

/// Server receives a served-call phase requires parked on the endpoint when
/// it was deleted.
const MIN_PARKED: u32 = 4;

/// A served-call held round's sleep, in milliseconds, between the server's
/// publish that it is entering its receive and the endpoint's delete.
const HOLD_MS: u64 = 1;

/// CPUs needed: one each for the controller, the waiter, and the racer.
const MIN_CPUS: u64 = 3;

/// CPUs the served-call phases need: the server takes a fourth.
const SERVED_MIN_CPUS: u64 = 4;

/// The participants' CPUs.
const CONTROLLER_CPU: u32 = 0;
const WAITER_CPU: u32 = 1;
const RACER_CPU: u32 = 2;
const SERVER_CPU: u32 = 3;

/// Stress stack indices of the waiter and the racer.
const WAITER_STACK: usize = 0;
const RACER_STACK: usize = 1;
/// Stress stack index of the served-call phases' server.
const SERVER_STACK: usize = 2;

/// Capacity of each event queue; nothing is ever posted to it.
const EVENT_QUEUE_CAPACITY: u32 = 4;

/// Badge of the wait-set phase's notification member.
const MEMBER_BADGE: u64 = 1;

/// Bound on the controller's wait, after each start, for the waiter to enter
/// a wait, in microseconds.
const ENTRY_WAIT_US: u64 = 100_000;

/// Bound on the controller's waits for the racer to begin a held round's
/// action, to finish each round's action, and to exit, and for the server to
/// enter a held round's receive, to end each round's receives, and to exit,
/// in microseconds.
///
/// Applied through [`crate::scaled_bound`], which stretches it past
/// [`crate::UNSCALED_CPUS`] CPUs.
const ACK_WAIT_US: u64 = 2_000_000;

/// Bound on the controller's wait for an upcall round's waiter to exit, in
/// microseconds.
///
/// Applied through [`crate::scaled_bound`], which stretches it past
/// [`crate::UNSCALED_CPUS`] CPUs.
const EXIT_WAIT_US: u64 = 2_000_000;

/// Polls a bounded wait spins busily before it polls in 1 ms sleeps.
const BUSY_POLLS: u32 = 100_000;

/// Label of the served-call server's reply.
const SERVER_REPLY_LABEL: u64 = 0x5D;

/// The racer's result word for a successful action; an error is stored as
/// its (negative) error word.
const RESULT_OK: u64 = 0;

/// Set by the controller once a phase's rounds are done; the racer exits at
/// its next loop top.
static QUIT: AtomicU32 = AtomicU32::new(0);
/// Set by the racer when it exits.
static RACER_EXITED: AtomicU32 = AtomicU32::new(0);
/// The round's source, a handle in ktest's `CSpace`, published before the
/// round's waiter starts.
static SOURCE: AtomicU64 = AtomicU64::new(0);
/// The round's waiter, a handle in ktest's `CSpace`, published before the
/// racer is armed.
static WAITER: AtomicU64 = AtomicU64::new(0);
/// Controller → racer: the round, counted from 1, whose waiter it is to act
/// on, published after [`WAITER`]; racer → controller: the round whose
/// action it has finished, after [`RACER_RESULT`].
static ARMED: AtomicU32 = AtomicU32::new(0);
static RACER_DONE: AtomicU32 = AtomicU32::new(0);
/// Racer → controller: the round whose action the racer is taking, stored
/// just before it; a held round's controller deletes the source only after
/// this ([`Timing::Held`]).
static RACER_ENTERED: AtomicU32 = AtomicU32::new(0);
/// The result of the racer's last action: [`RESULT_OK`] or an error word.
static RACER_RESULT: AtomicU64 = AtomicU64::new(RESULT_OK);
/// Waits the phase's waiters entered, and waits whose result they tallied.
/// Read once a waiter is dead, their difference is one if it was inside a
/// wait and zero if it was between waits.
static WAITS_ENTERED: AtomicU32 = AtomicU32::new(0);
static WAITS_DONE: AtomicU32 = AtomicU32::new(0);
/// Waits that returned `Interrupted`, waits that returned `NoReceiver` (an
/// endpoint's last Receive right deleted under them), and waits that returned
/// `InvalidCapability` (the handle met after the delete).
static INTERRUPTED: AtomicU32 = AtomicU32::new(0);
static NO_RECEIVER: AtomicU32 = AtomicU32::new(0);
static GONE: AtomicU32 = AtomicU32::new(0);
/// Served-call phases: calls the server answered (the waiter calls again).
static SERVED: AtomicU32 = AtomicU32::new(0);
/// Served-call phases: controller → server, the round, counted from 1, whose
/// endpoint it is to receive on; server → controller, the round whose
/// receives have ended; set by the server when it exits.
static SERVER_ARMED: AtomicU32 = AtomicU32::new(0);
static SERVER_DONE: AtomicU32 = AtomicU32::new(0);
static SERVER_EXITED: AtomicU32 = AtomicU32::new(0);
/// Served-call phases: server → controller, the round whose first receive
/// the server is entering, stored just before it.
static SERVER_ENTERED: AtomicU32 = AtomicU32::new(0);
/// Served-call phases: the server's Thread handle, published before it
/// starts.
static SERVER_THREAD: AtomicU64 = AtomicU64::new(0);
/// Served-call phases: server → controller, the receives the server has
/// entered, counted from 1 and stored just before each: the number of the
/// receive it is in.
static SERVER_RECEIVES: AtomicU32 = AtomicU32::new(0);
/// Served-call phases: server → controller, the number of the last receive
/// that ended in `NoReceiver`, stored before [`SERVER_DONE`].
static SERVER_MISSED: AtomicU32 = AtomicU32::new(0);
/// Waits that returned anything else (with the wait's value or error).
static BAD_WAITS: BadTally = BadTally::new();
/// Racer actions, and server receives, outside the accepted results (with the
/// error word).
static BAD_ACTIONS: BadTally = BadTally::new();

/// The waiters' IPC buffer, for the endpoint phases (one waiter is live at a
/// time: each round's waiter has exited or been deleted before the next
/// starts).
#[repr(C, align(4096))]
struct IpcBufPage([u64; 512]);
// Used only by the live round's waiter (one at a time, see above).
static mut WAITER_IPC_BUF: IpcBufPage = IpcBufPage([0u64; 512]);
/// The served-call phases' server's IPC buffer (one server per phase).
// Used only by the live phase's server.
static mut SERVER_IPC_BUF: IpcBufPage = IpcBufPage([0u64; 512]);

/// What a phase's waiters park on.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind
{
    Notification,
    EventQueue,
    WaitSet,
    Recv,
    Call,
    /// An endpoint call with a server receiving on the endpoint.
    CallServed,
}

impl Kind
{
    /// The child-argument encoding of `self`.
    fn encode(self) -> u64
    {
        match self
        {
            Kind::Notification => 0,
            Kind::EventQueue => 1,
            Kind::WaitSet => 2,
            Kind::Recv => 3,
            Kind::Call => 4,
            Kind::CallServed => 5,
        }
    }

    /// Decode a child argument made by [`Kind::encode`].
    fn decode(arg: u64) -> Self
    {
        match arg
        {
            0 => Kind::Notification,
            1 => Kind::EventQueue,
            2 => Kind::WaitSet,
            3 => Kind::Recv,
            4 => Kind::Call,
            _ => Kind::CallServed,
        }
    }
}

/// What a phase's racer does to each round's waiter.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Race
{
    /// Post an upcall to the waiter; its handler resumes it.
    Upcall,
    /// Delete the waiter's last Thread capability.
    ThreadDelete,
}

impl Race
{
    /// The child-argument encoding of `self`.
    fn encode(self) -> u64
    {
        match self
        {
            Race::Upcall => 0,
            Race::ThreadDelete => 1,
        }
    }

    /// Decode a child argument made by [`Race::encode`].
    fn decode(arg: u64) -> Self
    {
        if arg == 0
        {
            Race::Upcall
        }
        else
        {
            Race::ThreadDelete
        }
    }
}

/// When a round's controller deletes the source.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Timing
{
    /// After a varying spin of its own, racing the racer's action (and, on a
    /// served call, the server's receive).
    Raced,
    /// Once the racer has published that it is taking its action and, on a
    /// served call, the server its entry into its receive and [`HOLD_MS`]
    /// has passed after that ([`hold`]).
    Held,
}

/// What a round creates; each is deleted on every path (the waiter only if
/// the racer has not deleted it).
#[derive(Default)]
struct RoundParts
{
    source: Option<u64>,
    member: Option<u64>,
    waiter: Option<u64>,
}

/// What a phase saw.
#[derive(Default)]
struct Seen
{
    /// Rounds in which the waiter entered no wait within [`ENTRY_WAIT_US`].
    starved: u32,
    /// Upcall phase: rounds whose post returned `Ok`.
    posts_ok: u32,
    /// Upcall phase: rounds whose post found the waiter already exited
    /// (`InvalidState`).
    posts_after_exit: u32,
    /// Upcall phase: upcalls the handler delivered.
    delivered: u64,
    /// Thread-delete phase: rounds whose delete ended a waiter inside a
    /// wait, and between waits (or after its exit).
    died_in_wait: u32,
    died_between: u32,
    /// Waits that returned `Interrupted`, `NoReceiver`, and
    /// `InvalidCapability`.
    interrupted: u32,
    no_receiver: u32,
    gone: u32,
    /// Served-call phases: calls the server answered, and server receives
    /// that were parked on the endpoint when it was deleted.
    served: u32,
    server_parked: u32,
    /// Held rounds run after the fixed rounds.
    extra_rounds: u32,
}

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::waiter_source_delete: system_info(CpuCount) failed")?;
    if cpus < MIN_CPUS
    {
        crate::log("stress::waiter_source_delete SKIP (need 3+ CPUs)");
        return Ok(());
    }
    thread_set_affinity(ctx.thread_cap, CONTROLLER_CPU)
        .map_err(|_| "stress::waiter_source_delete: pin controller failed")?;
    let result = phases(ctx, cpus);
    let restore = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "stress::waiter_source_delete: restore controller affinity failed");
    result?;
    restore
}

/// Every phase: its source kind, its race, and its log line.
const PHASES: [(Kind, Race, &str); 10] = [
    (
        Kind::Notification,
        Race::Upcall,
        "stress::waiter_source_delete phase upcall notification",
    ),
    (
        Kind::EventQueue,
        Race::Upcall,
        "stress::waiter_source_delete phase upcall event-queue",
    ),
    (
        Kind::WaitSet,
        Race::Upcall,
        "stress::waiter_source_delete phase upcall wait-set",
    ),
    (
        Kind::Recv,
        Race::Upcall,
        "stress::waiter_source_delete phase upcall endpoint-recv",
    ),
    (
        Kind::Notification,
        Race::ThreadDelete,
        "stress::waiter_source_delete phase thread-delete notification",
    ),
    (
        Kind::EventQueue,
        Race::ThreadDelete,
        "stress::waiter_source_delete phase thread-delete event-queue",
    ),
    (
        Kind::WaitSet,
        Race::ThreadDelete,
        "stress::waiter_source_delete phase thread-delete wait-set",
    ),
    (
        Kind::Recv,
        Race::ThreadDelete,
        "stress::waiter_source_delete phase thread-delete endpoint-recv",
    ),
    (
        Kind::Call,
        Race::ThreadDelete,
        "stress::waiter_source_delete phase thread-delete endpoint-call",
    ),
    (
        Kind::CallServed,
        Race::ThreadDelete,
        "stress::waiter_source_delete phase thread-delete endpoint-call-served",
    ),
];

/// Run every phase of [`CYCLES`] rounds and check each; the served-call phase
/// only with [`SERVED_MIN_CPUS`] CPUs.
fn phases(ctx: &TestContext, cpus: u64) -> TestResult
{
    for (kind, race, name) in PHASES
    {
        if kind == Kind::CallServed && cpus < SERVED_MIN_CPUS
        {
            crate::log("stress::waiter_source_delete served-call phase SKIP (need 4+ CPUs)");
            continue;
        }
        crate::log(name);
        let seen = phase(ctx, kind, race)?;
        log_seen(&seen);
        check(&seen, kind, race)?;
    }
    Ok(())
}

/// Log a phase's tallies.
fn log_seen(seen: &Seen)
{
    for (label, value) in [
        (" starved=", u64::from(seen.starved)),
        (" posts_ok=", u64::from(seen.posts_ok)),
        (" posts_after_exit=", u64::from(seen.posts_after_exit)),
        (" delivered=", seen.delivered),
        (" died_in_wait=", u64::from(seen.died_in_wait)),
        (" died_between=", u64::from(seen.died_between)),
        (" interrupted=", u64::from(seen.interrupted)),
        (" no_receiver=", u64::from(seen.no_receiver)),
        (" gone=", u64::from(seen.gone)),
        (" served=", u64::from(seen.served)),
        (" server_parked=", u64::from(seen.server_parked)),
        (" extra_rounds=", u64::from(seen.extra_rounds)),
    ]
    {
        log_cell_u64(CELL, label, value);
    }
}

/// Check a phase's tallies: nothing failed, and the race armed (in an upcall
/// phase a post returned `Ok`, an upcall was delivered, and some wait returned
/// `Interrupted` or `NoReceiver`; in a Thread-delete phase a delete ended a
/// waiter inside a wait; in a served-call phase the server was parked on the
/// endpoint at [`MIN_PARKED`] deletes, as [`server_parked_receive`] reads it).
fn check(seen: &Seen, kind: Kind, race: Race) -> TestResult
{
    BAD_WAITS.check(
        CELL,
        "stress::waiter_source_delete: a wait returned none of Interrupted, NoReceiver, and \
         InvalidCapability",
    )?;
    BAD_ACTIONS.check(
        CELL,
        "stress::waiter_source_delete: a racer action or a server receive returned an \
         unaccepted result",
    )?;
    match race
    {
        Race::Upcall =>
        {
            if seen.posts_ok == 0
            {
                return Err("stress::waiter_source_delete: no upcall post returned Ok");
            }
            if seen.delivered == 0
            {
                return Err("stress::waiter_source_delete: no upcall was delivered");
            }
            if seen.interrupted == 0 && seen.no_receiver == 0
            {
                return Err(
                    "stress::waiter_source_delete: no wait returned Interrupted or NoReceiver",
                );
            }
        }
        Race::ThreadDelete =>
        {
            if seen.died_in_wait == 0
            {
                return Err(
                    "stress::waiter_source_delete: no Thread delete ended a waiter inside a wait",
                );
            }
        }
    }
    if kind == Kind::CallServed && seen.server_parked < MIN_PARKED
    {
        return Err(
            "stress::waiter_source_delete: too few server receives were parked on a deleted \
             endpoint",
        );
    }
    Ok(())
}

/// One phase: start the racer, run [`CYCLES`] rounds, end the racer, and
/// delete it whatever the outcome. Returns what the phase saw.
fn phase(ctx: &TestContext, kind: Kind, race: Race) -> Result<Seen, &'static str>
{
    for counter in [
        &QUIT,
        &RACER_EXITED,
        &ARMED,
        &RACER_DONE,
        &RACER_ENTERED,
        &WAITS_ENTERED,
        &WAITS_DONE,
        &INTERRUPTED,
        &NO_RECEIVER,
        &GONE,
        &SERVED,
        &SERVER_ARMED,
        &SERVER_DONE,
        &SERVER_EXITED,
        &SERVER_ENTERED,
        &SERVER_RECEIVES,
        &SERVER_MISSED,
    ]
    {
        counter.store(0, Ordering::Release);
    }
    SOURCE.store(0, Ordering::Release);
    WAITER.store(0, Ordering::Release);
    SERVER_THREAD.store(0, Ordering::Release);
    RACER_RESULT.store(RESULT_OK, Ordering::Release);
    for tally in [&BAD_WAITS, &BAD_ACTIONS]
    {
        tally.reset();
    }

    // Declared before the rounds: it outlives the phase's last waiter.
    let upcalls = match race
    {
        Race::Upcall => Some(UpcallHandler::start(ctx, WAITER_CPU)?),
        Race::ThreadDelete => None,
    };
    let mut racer = None;
    let mut server = None;
    let result = create_thread(
        ctx,
        &mut racer,
        racer_entry,
        RACER_STACK,
        race.encode(),
        RACER_CPU,
        0,
    )
    .and_then(|th| thread_start(th).map_err(|_| "stress::waiter_source_delete: start racer failed"))
    .and_then(|()| start_server(ctx, kind, &mut server))
    .and_then(|()| rounds(ctx, kind, race, upcalls.as_ref()));
    // QUIT ends the racer and the server alike.
    let ended = finish_racer();
    let server_ended = if server.is_some()
    {
        finish_server()
    }
    else
    {
        Ok(())
    };
    let mut released = Ok(());
    for th in [racer, server].into_iter().flatten()
    {
        if cap_delete(th).is_err()
        {
            released = Err("stress::waiter_source_delete: delete racer or server failed");
        }
    }
    let mut seen = result?;
    ended?;
    server_ended?;
    released?;
    seen.interrupted = INTERRUPTED.load(Ordering::Acquire);
    seen.no_receiver = NO_RECEIVER.load(Ordering::Acquire);
    seen.gone = GONE.load(Ordering::Acquire);
    seen.served = SERVED.load(Ordering::Acquire);
    seen.delivered = upcalls.as_ref().map_or(0, UpcallHandler::delivered);
    Ok(seen)
}

/// Start the served-call phases' server (none for any other kind).
fn start_server(ctx: &TestContext, kind: Kind, server: &mut Option<u64>) -> TestResult
{
    if kind != Kind::CallServed
    {
        return Ok(());
    }
    let ipc_buffer = core::ptr::addr_of!(SERVER_IPC_BUF) as u64;
    let th = create_thread(
        ctx,
        server,
        server_entry,
        SERVER_STACK,
        0,
        SERVER_CPU,
        ipc_buffer,
    )?;
    SERVER_THREAD.store(th, Ordering::Release);
    thread_start(th).map_err(|_| "stress::waiter_source_delete: start server failed")
}

/// Wait for the server to exit ([`QUIT`] is already set).
fn finish_server() -> TestResult
{
    if await_within(crate::scaled_bound(ACK_WAIT_US), || {
        SERVER_EXITED.load(Ordering::Acquire) != 0
    })?
    {
        Ok(())
    }
    else
    {
        Err("stress::waiter_source_delete: the server did not exit")
    }
}

/// Set [`QUIT`] and wait for the racer to exit.
fn finish_racer() -> TestResult
{
    QUIT.store(1, Ordering::Release);
    if await_within(crate::scaled_bound(ACK_WAIT_US), || {
        RACER_EXITED.load(Ordering::Acquire) != 0
    })?
    {
        Ok(())
    }
    else
    {
        Err("stress::waiter_source_delete: the racer did not exit")
    }
}

/// Run the phase's [`CYCLES`] fixed rounds and then, while the race the
/// phase requires has not armed ([`race_unarmed`]), held rounds until it has
/// or [`super::MAX_EXTRA_ROUNDS`] have run, stopping at the first round that
/// fails. `upcalls` is the upcall phase's handler. Returns the controller-side
/// tallies.
fn rounds(
    ctx: &TestContext,
    kind: Kind,
    race: Race,
    upcalls: Option<&UpcallHandler>,
) -> Result<Seen, &'static str>
{
    let mut seen = Seen::default();
    for cycle in 0..CYCLES
    {
        run_round(ctx, kind, race, upcalls, cycle, Timing::Raced, &mut seen)?;
    }
    while race_unarmed(&seen, kind, race, upcalls) && seen.extra_rounds < super::MAX_EXTRA_ROUNDS
    {
        let cycle = CYCLES.saturating_add(seen.extra_rounds);
        run_round(ctx, kind, race, upcalls, cycle, Timing::Held, &mut seen)?;
        seen.extra_rounds = seen.extra_rounds.saturating_add(1);
    }
    Ok(seen)
}

/// Whether the phase still lacks what [`check`] requires of its race: in an
/// upcall phase, an `Ok` post, a delivered upcall, and a wait that returned
/// `Interrupted` or `NoReceiver`; in a Thread-delete phase, a delete that
/// ended a waiter inside a wait, and, served, [`MIN_PARKED`] server receives
/// parked on a deleted endpoint.
fn race_unarmed(seen: &Seen, kind: Kind, race: Race, upcalls: Option<&UpcallHandler>) -> bool
{
    let unarmed = match race
    {
        Race::Upcall =>
        {
            seen.posts_ok == 0
                || upcalls.map_or(0, UpcallHandler::delivered) == 0
                || (INTERRUPTED.load(Ordering::Acquire) == 0
                    && NO_RECEIVER.load(Ordering::Acquire) == 0)
        }
        Race::ThreadDelete => seen.died_in_wait == 0,
    };
    unarmed || (kind == Kind::CallServed && seen.server_parked < MIN_PARKED)
}

/// Run round `cycle` ([`round`]) and delete what remains of it.
fn run_round(
    ctx: &TestContext,
    kind: Kind,
    race: Race,
    upcalls: Option<&UpcallHandler>,
    cycle: u32,
    timing: Timing,
    seen: &mut Seen,
) -> TestResult
{
    let mut parts = RoundParts::default();
    let result = round(ctx, kind, race, upcalls, cycle, timing, &mut parts, seen);
    let released = release_round(&parts);
    result?;
    released
}

/// One round: create the source and a waiter on it, race the racer's action
/// against the source's last-capability delete, and settle the waiter (wait
/// for its exit after an upcall post). `timing` says when the controller
/// deletes the source.
#[expect(
    clippy::too_many_arguments,
    reason = "a round takes the phase's parameters and the round's records"
)]
fn round(
    ctx: &TestContext,
    kind: Kind,
    race: Race,
    upcalls: Option<&UpcallHandler>,
    cycle: u32,
    timing: Timing,
    parts: &mut RoundParts,
    seen: &mut Seen,
) -> TestResult
{
    let entered_before = WAITS_ENTERED.load(Ordering::Acquire);
    let done_before = WAITS_DONE.load(Ordering::Acquire);
    let source = create_source(ctx, kind, parts)?;
    SOURCE.store(source, Ordering::Release);
    let waiter = start_waiter(ctx, kind, upcalls, entered_before, parts, seen)?;
    // 0 to 16383 spins (a multiplicative hash of the round), so the race
    // lands before the waiter's park commits, during it, or on a parked
    // waiter.
    for _ in 0..(cycle.wrapping_mul(2_654_435_761) >> 18)
    {
        core::hint::spin_loop();
    }
    WAITER.store(waiter, Ordering::Release);
    ARMED.store(cycle.saturating_add(1), Ordering::Release);
    if kind == Kind::CallServed
    {
        SERVER_ARMED.store(cycle.saturating_add(1), Ordering::Release);
    }
    if timing == Timing::Held
    {
        hold(kind, cycle)?;
    }
    else
    {
        // 0 to 1023 spins of the controller's own, against the racer's 0 to
        // 1023 (a different hash), so the delete and the action land in both
        // orders.
        for _ in 0..((cycle ^ 0x5A5A).wrapping_mul(2_246_822_519) >> 22)
        {
            core::hint::spin_loop();
        }
    }
    let parked = if kind == Kind::CallServed
    {
        server_parked_receive()?
    }
    else
    {
        0
    };
    let deleted = cap_delete(source);
    // The source's capability is gone whatever the delete returned.
    parts.source = None;
    deleted.map_err(|_| "stress::waiter_source_delete: delete of the source failed")?;
    settle_round(kind, race, cycle, entered_before, done_before, parts, seen)?;
    // The server stored its last `NoReceiver` receive before the
    // `SERVER_DONE` that `settle_round` waited for.
    if parked != 0 && SERVER_MISSED.load(Ordering::Acquire) == parked
    {
        seen.server_parked = seen.server_parked.saturating_add(1);
    }
    Ok(())
}

/// The number of the server receive parked on the round's endpoint, or 0 when
/// none is seen parked: the receive the server last entered
/// ([`SERVER_RECEIVES`]), when `SYS_THREAD_READ_REGS` reads the server
/// blocked in a syscall and the server has entered no other receive across
/// the read. The server's one blocking syscall is its receive (its reply never
/// blocks), and only a caller, which ends the receive `Ok`, or the endpoint's
/// delete ends a parked one, so a receive read so before the delete that then
/// ends in `NoReceiver` ([`SERVER_MISSED`]) was parked on the endpoint when it
/// was deleted. A server not blocked (running, or ready) is refused the read
/// with `InvalidState`, which is no failure.
fn server_parked_receive() -> Result<u32, &'static str>
{
    let receive = SERVER_RECEIVES.load(Ordering::Acquire);
    let mut regs = [0u8; 8];
    match thread_read_regs(SERVER_THREAD.load(Ordering::Acquire), 0, &mut regs)
    {
        Ok(read)
            if read.held == THREAD_REGS_SYSCALL
                && SERVER_RECEIVES.load(Ordering::Acquire) == receive =>
        {
            Ok(receive)
        }
        Ok(_) => Ok(0),
        Err(e) if e == SyscallError::InvalidState as i64 => Ok(0),
        Err(_) => Err("stress::waiter_source_delete: read of the server's state failed"),
    }
}

/// A held round's wait before the source's delete, bounded by
/// [`ACK_WAIT_US`]: until the racer publishes that it is taking round
/// `cycle`'s action ([`RACER_ENTERED`]), busy at first, so the delete that
/// follows meets the action within microseconds. In a served-call phase,
/// instead, poll in 1 ms sleeps, which leave CPU 0's host core to the other
/// CPUs, until the server has also published that it is entering the round's
/// receive ([`SERVER_ENTERED`]), then sleep [`HOLD_MS`] so the receive parks.
fn hold(kind: Kind, cycle: u32) -> TestResult
{
    let round = cycle.saturating_add(1);
    let acting = || RACER_ENTERED.load(Ordering::Acquire) == round;
    if kind != Kind::CallServed
    {
        return if await_within(crate::scaled_bound(ACK_WAIT_US), acting)?
        {
            Ok(())
        }
        else
        {
            Err("stress::waiter_source_delete: the racer did not reach its action")
        };
    }
    let start = elapsed_us()?;
    while SERVER_ENTERED.load(Ordering::Acquire) != round || !acting()
    {
        if elapsed_us()?.saturating_sub(start) > crate::scaled_bound(ACK_WAIT_US)
        {
            return Err(
                if acting()
                {
                    "stress::waiter_source_delete: the server did not reach its receive"
                }
                else
                {
                    "stress::waiter_source_delete: the racer did not reach its action"
                },
            );
        }
        let _ = thread_sleep(1);
    }
    thread_sleep(HOLD_MS).map_err(|_| "stress::waiter_source_delete: hold sleep failed")
}

/// Create the round's waiter, bind its upcalls to `upcalls` in an upcall
/// phase, start it, and wait (bounded) for it to enter its wait; a waiter that
/// has not entered by then counts as starved. `entered_before` is the
/// waiter's entered count from before the round.
fn start_waiter(
    ctx: &TestContext,
    kind: Kind,
    upcalls: Option<&UpcallHandler>,
    entered_before: u32,
    parts: &mut RoundParts,
    seen: &mut Seen,
) -> Result<u64, &'static str>
{
    let ipc_buffer = match kind
    {
        Kind::Recv | Kind::Call | Kind::CallServed => core::ptr::addr_of!(WAITER_IPC_BUF) as u64,
        Kind::Notification | Kind::EventQueue | Kind::WaitSet => 0,
    };
    let waiter = create_thread(
        ctx,
        &mut parts.waiter,
        waiter_entry,
        WAITER_STACK,
        kind.encode(),
        WAITER_CPU,
        ipc_buffer,
    )?;
    if let Some(upcalls) = upcalls
    {
        upcalls.serve(waiter)?;
    }
    thread_start(waiter).map_err(|_| "stress::waiter_source_delete: start waiter failed")?;
    if !await_within(ENTRY_WAIT_US, || {
        WAITS_ENTERED.load(Ordering::Acquire) != entered_before
    })?
    {
        seen.starved = seen.starved.saturating_add(1);
    }
    Ok(waiter)
}

/// After round `cycle`'s source delete: wait for the racer's acknowledgement
/// of its action (and, on a served call, for the server's receives to end),
/// then settle the round's waiter (`parts.waiter`) by the race.
/// `entered_before` and `done_before` are the waiter's entered and done
/// counts from before the round.
fn settle_round(
    kind: Kind,
    race: Race,
    cycle: u32,
    entered_before: u32,
    done_before: u32,
    parts: &mut RoundParts,
    seen: &mut Seen,
) -> TestResult
{
    if !await_within(crate::scaled_bound(ACK_WAIT_US), || {
        RACER_DONE.load(Ordering::Acquire) == cycle.saturating_add(1)
    })?
    {
        return Err("stress::waiter_source_delete: the racer did not finish its action");
    }
    if kind == Kind::CallServed
        && !await_within(crate::scaled_bound(ACK_WAIT_US), || {
            SERVER_DONE.load(Ordering::Acquire) == cycle.saturating_add(1)
        })?
    {
        return Err("stress::waiter_source_delete: the server's receives did not end");
    }
    let action = RACER_RESULT.load(Ordering::Acquire);
    match race
    {
        Race::Upcall =>
        {
            let waiter = parts
                .waiter
                .ok_or("stress::waiter_source_delete: the round has no waiter")?;
            settle_posted(waiter, action, seen)
        }
        Race::ThreadDelete => settle_deleted(parts, action, entered_before, done_before, seen),
    }
}

/// After an upcall post: tally its result, and wait for the waiter, resumed
/// by its handler if the upcall was delivered, to exit on the deleted handle.
fn settle_posted(waiter: u64, action: u64, seen: &mut Seen) -> TestResult
{
    if action == RESULT_OK
    {
        seen.posts_ok = seen.posts_ok.saturating_add(1);
    }
    else if action == error_word(SyscallError::InvalidState)
    {
        seen.posts_after_exit = seen.posts_after_exit.saturating_add(1);
    }
    else
    {
        BAD_ACTIONS.record(action);
    }
    if await_within(crate::scaled_bound(EXIT_WAIT_US), || {
        matches!(spawn::is_exited(waiter), Ok(true))
    })?
    {
        Ok(())
    }
    else
    {
        Err("stress::waiter_source_delete: the waiter did not exit")
    }
}

/// After a Thread delete: the waiter is gone (its counts are stable: its
/// dealloc waited it off its CPU); classify where the delete ended it.
fn settle_deleted(
    parts: &mut RoundParts,
    action: u64,
    entered_before: u32,
    done_before: u32,
    seen: &mut Seen,
) -> TestResult
{
    if action != RESULT_OK
    {
        // The waiter's capability is still the controller's to delete.
        BAD_ACTIONS.record(action);
        return Ok(());
    }
    parts.waiter = None;
    if waiter_in_wait(entered_before, done_before)?
    {
        seen.died_in_wait = seen.died_in_wait.saturating_add(1);
    }
    else
    {
        seen.died_between = seen.died_between.saturating_add(1);
    }
    Ok(())
}

/// Whether the round's dead waiter died inside a wait: it entered
/// one more wait than it tallied since the round began.
fn waiter_in_wait(entered_before: u32, done_before: u32) -> Result<bool, &'static str>
{
    let entered = WAITS_ENTERED
        .load(Ordering::Acquire)
        .wrapping_sub(entered_before);
    let done = WAITS_DONE.load(Ordering::Acquire).wrapping_sub(done_before);
    match entered.wrapping_sub(done)
    {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err("stress::waiter_source_delete: the waiter's counts do not add up"),
    }
}

/// Delete what remains of the round: the source (if its delete was not
/// reached), the wait-set member, and the waiter (unless the racer deleted
/// it). A deletion ends a thread wherever it is, so the waiter's stack is
/// free for the next round even after a failed round.
fn release_round(parts: &RoundParts) -> TestResult
{
    let mut ok = true;
    for cap in [parts.source, parts.waiter, parts.member]
        .into_iter()
        .flatten()
    {
        ok &= cap_delete(cap).is_ok();
    }
    if ok
    {
        Ok(())
    }
    else
    {
        Err("stress::waiter_source_delete: round teardown failed")
    }
}

/// Create the round's source of `kind`, recorded in `parts` before anything
/// else can fail, and return the handle the waiter parks on. A wait set gets
/// a notification member, which nothing ever signals.
fn create_source(ctx: &TestContext, kind: Kind, parts: &mut RoundParts)
-> Result<u64, &'static str>
{
    let created = match kind
    {
        Kind::Notification => cap_create_notification(ctx.memory_base),
        Kind::EventQueue => event_queue_create(ctx.memory_base, EVENT_QUEUE_CAPACITY),
        Kind::WaitSet => wait_set_create(ctx.memory_base, crate::WS_CAPACITY),
        Kind::Recv | Kind::Call | Kind::CallServed => cap_create_endpoint(ctx.memory_base),
    };
    let source = *parts
        .source
        .insert(created.map_err(|_| "stress::waiter_source_delete: create source failed")?);
    if kind == Kind::WaitSet
    {
        let member = *parts.member.insert(
            cap_create_notification(ctx.memory_base)
                .map_err(|_| "stress::waiter_source_delete: create member failed")?,
        );
        wait_set_add(source, member, MEMBER_BADGE)
            .map_err(|_| "stress::waiter_source_delete: wait_set_add failed")?;
    }
    Ok(source)
}

/// Create a thread in ktest's own `CSpace`, configured to enter `entry(arg)`
/// on stress stack `stack` and pinned to `cpu`, not yet started. The thread
/// is recorded in `slot` before anything else can fail; its handle is
/// returned. `ipc_buffer` is the thread's IPC buffer page, or 0 for none.
fn create_thread(
    ctx: &TestContext,
    slot: &mut Option<u64>,
    entry: extern "C" fn(u64) -> !,
    stack: usize,
    arg: u64,
    cpu: u32,
    ipc_buffer: u64,
) -> Result<u64, &'static str>
{
    let th = *slot.insert(
        cap_create_thread(
            ctx.memory_base,
            ctx.aspace_cap,
            ctx.cspace_cap,
            0,
            0,
            ipc_buffer,
        )
        .map_err(|_| "stress::waiter_source_delete: create thread failed")?,
    );
    // stress stacks 0, 1 and 2 belong to this test's waiter, racer
    // and served-call server; stress tests run sequentially, each round's
    // waiter has exited or been deleted (and so is off its CPU) before the
    // next is created, and a phase's racer and server exit and are deleted
    // before the next phase's are created.
    // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through `addr_of!`.
    let top = unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), stack) }?;
    // SAFETY: the entry is an `extern "C" fn(u64) -> !` of the entry ABI, and the
    // stack is this child's own, on which no other live thread runs (`ChildStack`'s
    // rule, as noted where the stack is chosen).
    unsafe { thread_configure(th, entry as *const () as u64, top, arg) }
        .map_err(|_| "stress::waiter_source_delete: thread_configure failed")?;
    thread_set_affinity(th, cpu).map_err(|_| "stress::waiter_source_delete: pin thread failed")?;
    Ok(th)
}

/// Poll `done` until it holds, for at most `bound_us` microseconds on the
/// `ElapsedUs` clock. The first [`BUSY_POLLS`] polls are busy; later ones
/// sleep 1 ms. Returns whether `done` held in time; a clock read that
/// fails, at the start or at a poll, is the wait's own failure, so a clock
/// the wait cannot read never leaves it unbounded.
fn await_within(bound_us: u64, mut done: impl FnMut() -> bool) -> Result<bool, &'static str>
{
    let start = elapsed_us()?;
    let mut polls = 0u32;
    while !done()
    {
        if elapsed_us()?.saturating_sub(start) > bound_us
        {
            return Ok(false);
        }
        if polls < BUSY_POLLS
        {
            polls = polls.saturating_add(1);
            core::hint::spin_loop();
        }
        else
        {
            let _ = thread_sleep(1);
        }
    }
    Ok(true)
}

/// Microseconds since boot; the clock every bounded wait is measured on.
fn elapsed_us() -> Result<u64, &'static str>
{
    system_info(SystemInfoType::ElapsedUs as u64)
        .map_err(|_| "stress::waiter_source_delete: system_info(ElapsedUs) failed")
}

/// The racer's result word for `error`.
fn error_word(error: SyscallError) -> u64
{
    #[expect(
        clippy::cast_sign_loss,
        reason = "the error word is compared and logged, never used as a count"
    )]
    let word = error as i64 as u64;
    word
}

/// Block on `source` of `kind`; returns the value delivered (for an endpoint,
/// the message label), which nothing in this cell ever produces.
fn wait(kind: Kind, source: u64, buf: *mut u64) -> Result<u64, i64>
{
    match kind
    {
        Kind::Notification => notification_wait(source),
        Kind::EventQueue => event_recv(source),
        Kind::WaitSet => wait_set_wait(source),
        // SAFETY: `buf` is this thread's IPC buffer, named at its creation
        // (`start_waiter`).
        Kind::Recv => unsafe { ipc::ipc_recv(source, buf) }.map(|m| m.label),
        Kind::Call | Kind::CallServed =>
        {
            // SAFETY: as for `Kind::Recv`.
            unsafe { ipc::ipc_call(source, &IpcMessage::new(1), buf) }.map(|m| m.label)
        }
    }
}

/// Waiter: wait on the round's source, counting each entry and classifying
/// each result, until a wait meets the deleted handle (`InvalidCapability`)
/// or returns anything unaccepted; then exit. `Interrupted` (an upcall, or
/// the teardown of a source other than an endpoint) and an
/// endpoint's `NoReceiver` (its teardown) re-enter the loop.
extern "C" fn waiter_entry(arg: u64) -> !
{
    let kind = Kind::decode(arg);
    let source = SOURCE.load(Ordering::Acquire);
    // Sole live user of WAITER_IPC_BUF (one waiter at a time).
    let buf = core::ptr::addr_of_mut!(WAITER_IPC_BUF).cast::<u64>();
    loop
    {
        WAITS_ENTERED.fetch_add(1, Ordering::AcqRel);
        let result = wait(kind, source, buf);
        let again = match result
        {
            Err(e) if e == SyscallError::Interrupted as i64 =>
            {
                INTERRUPTED.fetch_add(1, Ordering::AcqRel);
                true
            }
            Err(e)
                if e == SyscallError::NoReceiver as i64
                    && matches!(kind, Kind::Recv | Kind::Call | Kind::CallServed) =>
            {
                NO_RECEIVER.fetch_add(1, Ordering::AcqRel);
                true
            }
            Err(e) if e == SyscallError::InvalidCapability as i64 =>
            {
                GONE.fetch_add(1, Ordering::AcqRel);
                false
            }
            // The served-call server's reply: call again.
            Ok(SERVER_REPLY_LABEL) if kind == Kind::CallServed =>
            {
                SERVED.fetch_add(1, Ordering::AcqRel);
                true
            }
            Ok(value) =>
            {
                BAD_WAITS.record(value);
                false
            }
            Err(e) =>
            {
                BAD_WAITS.record_error(e);
                false
            }
        };
        WAITS_DONE.fetch_add(1, Ordering::AcqRel);
        if !again
        {
            thread_exit()
        }
    }
}

/// Racer: until told to quit, act on the waiter of each round it is armed
/// for: spin a varying short delay, so its action lands before, with, or
/// after the controller's delete of the source, publish that it is taking
/// the action ([`RACER_ENTERED`]), then post the waiter an upcall or delete its
/// Thread capability, publish the result, and acknowledge the round. Between rounds
/// it spins on its own CPU.
extern "C" fn racer_entry(arg: u64) -> !
{
    let race = Race::decode(arg);
    let mut done = 0u32;
    while QUIT.load(Ordering::Acquire) == 0
    {
        let armed = ARMED.load(Ordering::Acquire);
        if armed == done
        {
            core::hint::spin_loop();
            continue;
        }
        let waiter = WAITER.load(Ordering::Acquire);
        // 0 to 1023 spins (a multiplicative hash of the round).
        for _ in 0..(armed.wrapping_mul(2_654_435_761) >> 22)
        {
            core::hint::spin_loop();
        }
        // A held round's controller deletes the source only after this.
        RACER_ENTERED.store(armed, Ordering::Release);
        let result = match race
        {
            Race::Upcall => thread_post_upcall(waiter, 0, 0),
            Race::ThreadDelete => cap_delete(waiter),
        };
        #[expect(
            clippy::cast_sign_loss,
            reason = "an error word is stored for comparison and the failure report only"
        )]
        let word = result.map_or_else(|e| e as u64, |()| RESULT_OK);
        RACER_RESULT.store(word, Ordering::Release);
        done = armed;
        RACER_DONE.store(armed, Ordering::Release);
    }
    RACER_EXITED.store(1, Ordering::Release);
    thread_exit()
}

/// Served-call server: until told to quit, for each round it is armed for,
/// spin a varying delay (a different hash from the racer's), publish that it
/// is entering its receive ([`SERVER_ENTERED`]), then receive on the round's
/// endpoint, numbering each receive in [`SERVER_RECEIVES`] and replying at
/// once to each caller it receives, until a receive meets the deleted endpoint
/// (`NoReceiver` if the delete released it parked or came between its lookup
/// and its park, recorded in [`SERVER_MISSED`]; `InvalidCapability` if the
/// handle was gone at entry); then acknowledge the round. Any other result is
/// recorded as unaccepted.
extern "C" fn server_entry(_arg: u64) -> !
{
    // Sole live user of SERVER_IPC_BUF (one server per phase).
    let buf = core::ptr::addr_of_mut!(SERVER_IPC_BUF).cast::<u64>();
    let mut done = 0u32;
    while QUIT.load(Ordering::Acquire) == 0
    {
        let armed = SERVER_ARMED.load(Ordering::Acquire);
        if armed == done
        {
            core::hint::spin_loop();
            continue;
        }
        let endpoint = SOURCE.load(Ordering::Acquire);
        // 0 to 1023 spins (a hash other than the racer's and the
        // controller's), so the receive lands around the racer's action.
        for _ in 0..((armed ^ 0x3C3C).wrapping_mul(3_266_489_917) >> 22)
        {
            core::hint::spin_loop();
        }
        // A held round's controller deletes the endpoint only after this.
        SERVER_ENTERED.store(armed, Ordering::Release);
        loop
        {
            let receive = SERVER_RECEIVES
                .fetch_add(1, Ordering::AcqRel)
                .wrapping_add(1);
            // SAFETY: buf is this thread's IPC buffer, named at its creation
            // (`start_server`).
            match unsafe { ipc::ipc_recv(endpoint, buf) }
            {
                Ok(_) =>
                {
                    // SAFETY: as above; the reply goes to the caller just
                    // received (a caller gone meanwhile answers an error,
                    // which needs no handling: it is not waiting).
                    let _ = unsafe { ipc::ipc_reply(&IpcMessage::new(SERVER_REPLY_LABEL), buf) };
                }
                Err(e) if e == SyscallError::NoReceiver as i64 =>
                {
                    SERVER_MISSED.store(receive, Ordering::Release);
                    break;
                }
                Err(e) if e == SyscallError::InvalidCapability as i64 => break,
                Err(e) =>
                {
                    BAD_ACTIONS.record_error(e);
                    break;
                }
            }
        }
        done = armed;
        SERVER_DONE.store(armed, Ordering::Release);
    }
    SERVER_EXITED.store(1, Ordering::Release);
    thread_exit()
}
