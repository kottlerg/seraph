// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/wait_set_park_race.rs

//! Stress: work arrives at a wait set's member while a thread is on its way to
//! park on the set.
//!
//! ## The hazard
//!
//! A source's level rises, and then the source tells its wait set. A thread that
//! waits on the set looks at the ready ring alone before it parks
//! (core/kernel/docs/ipc-internals.md § Wait Path, Wait Set), so each arrival has
//! to reach it one way or the other: by the ring, when the set was told before
//! the thread looked, or by a wake, when it was told after. An arrival that did
//! neither would leave the thread parked beside work, and nothing else finds the
//! work. The same holds of a source that becomes ready while it is added to the
//! set.
//!
//! ## How this exercises it
//!
//! The controller, pinned to CPU 0, and the waiter, pinned to CPU 1, share one
//! wait set whose members are a notification, an event queue and an endpoint. In
//! each of [`ROUNDS`] rounds the waiter waits once on the set and the controller
//! makes one arrival on one member, with the same number (the round's) as its
//! bits, its payload or its label. The two leave a common start, and one of them
//! first spins for up to [`OFFSETS`] / 2 turns, so over the rounds the arrival
//! sweeps over the wait: before it, between the look at the ring and the park, and
//! after the park. The waiter then takes the work, so the member's level falls and
//! its ring entry is left for the next wait to drop, beside the next arrival.
//!
//! - `STANDING`: the source is a member all the time.
//! - `ADDED`: the waiter removes the source before the start and adds it after,
//!   just before its wait, so the arrival sweeps over the add too.
//!
//! Every pair of source and mode runs each offset once.
//!
//! Required: every wait returns the badge of the round's member, and the receive
//! that follows takes the round's number. A wait that ends by its timeout lost
//! the wake. At least one arrival began while the waiter was between its
//! start and its return.
//!
//! Needs **>= 2 CPUs**.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use syscall::{
    MsgRegs, cap_create_endpoint, cap_create_notification, cap_create_thread, cap_delete,
    event_post, event_queue_create, event_try_recv, notification_send, notification_wait_timeout,
    raw_ipc_call_timeout, raw_ipc_recv_timeout, raw_ipc_reply, system_info, thread_exit,
    thread_set_affinity, wait_set_add, wait_set_create, wait_set_remove, wait_set_wait_timeout,
};
use syscall_abi::{EXIT_VOLUNTARY, SyscallError, SystemInfoType, WAIT_TRY_ONCE};

use crate::tally::{BadTally, log_cell_u64};
use crate::{ChildStack, TestContext, TestResult, spawn};

/// This cell's log name.
const CELL: &str = "stress::wait_set_park_race";

/// Offsets of the arrival from the wait, in turns of a spin: from
/// `OFFSETS / 2` before it to as many after it.
const OFFSETS: u32 = 256;
/// Sources ([`Source`]).
const SOURCES: u32 = 3;
/// Modes: whether the round's source stands in the set or is added in the round.
const MODES: u32 = 2;
/// Pairs of source and mode.
const PAIRS: u32 = SOURCES * MODES;
/// Rounds: each offset once with each pair.
const ROUNDS: u32 = OFFSETS * PAIRS;

/// Objects the cell makes: the waiter, the set and its sources.
const HELD: usize = 5;

/// CPUs needed: one each for the controller and the waiter.
const MIN_CPUS: u64 = 2;
/// The participants' CPUs.
const CONTROLLER_CPU: u32 = 0;
const WAITER_CPU: u32 = 1;
/// Stress stack index of the waiter.
const WAITER_STACK: usize = 0;

/// Bound on the waiter's wait and on the controller's call, in milliseconds;
/// one that runs out has lost a wake. Applied through [`crate::scaled_bound`].
const WAKE_MS: u64 = 1000;
/// Bound on each of the controller's waits for the waiter, in milliseconds,
/// through [`crate::scaled_bound`]: past [`WAKE_MS`], so a lost wake is
/// reported as one.
const ROUND_MS: u64 = 3000;
/// Bound on the wait for the waiter to exit, in 1 ms polls.
const EXIT_POLLS: u32 = 4000;

/// The handles of the set and its sources, published before the waiter starts.
static SET: AtomicU64 = AtomicU64::new(0);
static NOTIFICATION: AtomicU64 = AtomicU64::new(0);
static QUEUE: AtomicU64 = AtomicU64::new(0);
static ENDPOINT: AtomicU64 = AtomicU64::new(0);
/// The last round the waiter is ready to start, the controller has started, the
/// waiter has left the start of, and the waiter is done with; each counts from 1.
static READY: AtomicU32 = AtomicU32::new(0);
static GO: AtomicU32 = AtomicU32::new(0);
static ENTERED: AtomicU32 = AtomicU32::new(0);
static DONE: AtomicU32 = AtomicU32::new(0);
/// Set by the controller to end the waiter early.
static QUIT: AtomicU32 = AtomicU32::new(0);
/// Waits that ran to their timeout.
static LOST: AtomicU32 = AtomicU32::new(0);
/// Other results outside the accepted set.
static BAD: BadTally = BadTally::new();

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::wait_set_park_race: system_info(CpuCount) failed")?;
    if cpus < MIN_CPUS
    {
        crate::log("stress::wait_set_park_race SKIP (need 2+ CPUs)");
        return Ok(());
    }
    thread_set_affinity(ctx.thread_cap, CONTROLLER_CPU)
        .map_err(|_| "stress::wait_set_park_race: pin controller failed")?;
    let result = cell(ctx);
    let restore = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "stress::wait_set_park_race: restore controller affinity failed");
    result?;
    restore
}

/// A member of the set.
#[derive(Clone, Copy)]
enum Source
{
    Notification,
    Queue,
    Endpoint,
}

impl Source
{
    /// The badge it is added with.
    const fn badge(self) -> u64
    {
        match self
        {
            Self::Notification => 0x50,
            Self::Queue => 0x51,
            Self::Endpoint => 0x52,
        }
    }

    /// Its handle.
    fn cap(self) -> u64
    {
        match self
        {
            Self::Notification => &NOTIFICATION,
            Self::Queue => &QUEUE,
            Self::Endpoint => &ENDPOINT,
        }
        .load(Ordering::Acquire)
    }

    /// One arrival on it, which carries `number`. An endpoint's returns once the
    /// waiter has replied.
    fn arrive(self, number: u64) -> Result<(), i64>
    {
        let cap = self.cap();
        match self
        {
            Self::Notification => notification_send(cap, number),
            Self::Queue => event_post(cap, number),
            Self::Endpoint =>
            {
                let bound = u32::try_from(crate::scaled_bound(WAKE_MS)).unwrap_or(u32::MAX);
                raw_ipc_call_timeout(cap, number, 0, 0, bound, &MsgRegs::default()).map(drop)
            }
        }
    }

    /// Take the one arrival on it, without waiting, and return its number. An
    /// endpoint's caller is replied to.
    fn take(self) -> Result<u64, i64>
    {
        let cap = self.cap();
        match self
        {
            Self::Notification => notification_wait_timeout(cap, WAIT_TRY_ONCE),
            Self::Queue => event_try_recv(cap),
            Self::Endpoint =>
            {
                let request = raw_ipc_recv_timeout(cap, WAIT_TRY_ONCE)?;
                raw_ipc_reply(0, 0, 0, &MsgRegs::default())?;
                Ok(request.label)
            }
        }
    }
}

/// The source and the mode of `round`, which counts from 1, and how many turns
/// of a spin the waiter and the controller take after its start.
struct Plan
{
    source: Source,
    added: bool,
    waiter_spins: u32,
    controller_spins: u32,
}

impl Plan
{
    fn of(round: u32) -> Self
    {
        let at = round.saturating_sub(1);
        let offset = at / PAIRS;
        let half = OFFSETS / 2;
        Self {
            source: match at % SOURCES
            {
                0 => Source::Notification,
                1 => Source::Queue,
                _ => Source::Endpoint,
            },
            added: (at / SOURCES) % MODES == 1,
            waiter_spins: half.saturating_sub(offset),
            controller_spins: offset.saturating_sub(half),
        }
    }
}

/// Create the set, its sources and the waiter, run the rounds, end the waiter,
/// and delete everything whatever the outcome.
fn cell(ctx: &TestContext) -> TestResult
{
    for counter in [&READY, &GO, &ENTERED, &DONE, &QUIT, &LOST]
    {
        counter.store(0, Ordering::Release);
    }
    BAD.reset();

    // The waiter first: it is deleted before what it waits on.
    let mut held = [0u64; HELD];
    let ran = setup(ctx, &mut held).and_then(|()| rounds());
    QUIT.store(1, Ordering::Release);
    let ended = match held[0]
    {
        0 => Ok(()),
        waiter => finish(waiter),
    };
    // Every delete runs, whatever an earlier one returned.
    let failed_deletes = held
        .into_iter()
        .filter(|&cap| cap != 0 && cap_delete(cap).is_err())
        .count();
    let lost = LOST.load(Ordering::Acquire);
    if lost != 0
    {
        log_cell_u64(CELL, " lost=", u64::from(lost));
        log_cell_u64(CELL, " round=", u64::from(DONE.load(Ordering::Acquire)));
        return Err("stress::wait_set_park_race: an arrival left the waiter parked");
    }
    BAD.check(
        CELL,
        "stress::wait_set_park_race: a call of a round returned a wrong result",
    )?;
    let during = ran?;
    ended?;
    if failed_deletes != 0
    {
        return Err("stress::wait_set_park_race: teardown failed");
    }
    log_cell_u64(CELL, " rounds=", u64::from(ROUNDS));
    log_cell_u64(CELL, " during=", u64::from(during));
    if during == 0
    {
        return Err("stress::wait_set_park_race: no arrival began while the waiter was waiting");
    }
    Ok(())
}

/// Create the set, its three members and the waiter, pinned to its CPU, in
/// ktest's own `CSpace`, and start the waiter. `held` records each as it is made.
fn setup(ctx: &TestContext, held: &mut [u64; HELD]) -> TestResult
{
    let [waiter, set, notification, queue, endpoint] = held;
    *set = wait_set_create(ctx.memory_base, SOURCES)
        .map_err(|_| "stress::wait_set_park_race: create the set failed")?;
    *notification = cap_create_notification(ctx.memory_base)
        .map_err(|_| "stress::wait_set_park_race: create the notification failed")?;
    *queue = event_queue_create(ctx.memory_base, 1)
        .map_err(|_| "stress::wait_set_park_race: create the queue failed")?;
    *endpoint = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "stress::wait_set_park_race: create the endpoint failed")?;
    SET.store(*set, Ordering::Release);
    NOTIFICATION.store(*notification, Ordering::Release);
    QUEUE.store(*queue, Ordering::Release);
    ENDPOINT.store(*endpoint, Ordering::Release);
    for source in [Source::Notification, Source::Queue, Source::Endpoint]
    {
        wait_set_add(*set, source.cap(), source.badge())
            .map_err(|_| "stress::wait_set_park_race: add a member failed")?;
    }
    *waiter = cap_create_thread(ctx.memory_base, ctx.aspace_cap, ctx.cspace_cap, 0, 0, 0)
        .map_err(|_| "stress::wait_set_park_race: create the waiter failed")?;
    thread_set_affinity(*waiter, WAITER_CPU)
        .map_err(|_| "stress::wait_set_park_race: pin the waiter failed")?;
    // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through `addr_of!`.
    let top =
        unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), WAITER_STACK) }?;
    // SAFETY: `top` tops the waiter's own stack, on which no other live thread
    // runs: stress cells run one at a time.
    unsafe { spawn::configure_and_start_thread(*waiter, waiter_entry, top, 0) }
        .map_err(|_| "stress::wait_set_park_race: start the waiter failed")
}

/// The controller's side of every round. Returns how many arrivals it began
/// while the waiter was between its start and its return; ends early, for the
/// caller to report, once a round went wrong.
fn rounds() -> Result<u32, &'static str>
{
    let bound_us = crate::scaled_bound(ROUND_MS).saturating_mul(1000);
    let mut during = 0u32;
    for round in 1..=ROUNDS
    {
        let plan = Plan::of(round);
        super::require_within(
            bound_us,
            "stress::wait_set_park_race: the waiter never came to a round",
            || READY.load(Ordering::Acquire) == round,
        )?;
        GO.store(round, Ordering::Release);
        spin(plan.controller_spins);
        let waiting =
            ENTERED.load(Ordering::Acquire) == round && DONE.load(Ordering::Acquire) != round;
        during = during.saturating_add(u32::from(waiting));
        if let Err(e) = plan.source.arrive(u64::from(round))
        {
            BAD.record_error(e);
        }
        super::require_within(
            bound_us,
            "stress::wait_set_park_race: the waiter never ended a round",
            || DONE.load(Ordering::Acquire) == round,
        )?;
        if went_wrong()
        {
            break;
        }
    }
    Ok(during)
}

/// Whether a round has recorded a failure.
fn went_wrong() -> bool
{
    LOST.load(Ordering::Acquire) != 0 || BAD.any()
}

/// Spin for `turns` turns.
fn spin(turns: u32)
{
    for _ in 0..turns
    {
        core::hint::spin_loop();
    }
}

/// Wait, bounded, for the waiter to exit, and check it exited voluntarily.
fn finish(waiter: u64) -> TestResult
{
    let reason = spawn::wait_until_exited(waiter, crate::scaled_polls(EXIT_POLLS))
        .map_err(|_| "stress::wait_set_park_race: the waiter did not exit")?;
    if reason != EXIT_VOLUNTARY
    {
        crate::log_u64("stress::wait_set_park_race waiter exit reason=", reason);
        return Err("stress::wait_set_park_race: the waiter died rather than exiting");
    }
    Ok(())
}

/// The waiter: every round in turn, until they are over, one went wrong, or it
/// is told to quit.
extern "C" fn waiter_entry(_: u64) -> !
{
    let set = SET.load(Ordering::Acquire);
    for round in 1..=ROUNDS
    {
        let plan = Plan::of(round);
        let source = plan.source.cap();
        if plan.added
            && let Err(e) = wait_set_remove(set, source)
        {
            BAD.record_error(e);
        }
        READY.store(round, Ordering::Release);
        while GO.load(Ordering::Acquire) != round
        {
            if QUIT.load(Ordering::Acquire) != 0
            {
                thread_exit();
            }
            core::hint::spin_loop();
        }
        spin(plan.waiter_spins);
        ENTERED.store(round, Ordering::Release);
        wait_once(set, source, &plan, round);
        DONE.store(round, Ordering::Release);
        if went_wrong()
        {
            break;
        }
    }
    thread_exit()
}

/// The waiter's calls of a round: the add, when the plan has one, the wait, and
/// the receive of what it names.
fn wait_once(set: u64, source: u64, plan: &Plan, round: u32)
{
    let badge = plan.source.badge();
    if plan.added
        && let Err(e) = wait_set_add(set, source, badge)
    {
        BAD.record_error(e);
    }
    match wait_set_wait_timeout(set, crate::scaled_bound(WAKE_MS))
    {
        Ok(returned) if returned == badge => match plan.source.take()
        {
            Ok(number) if number == u64::from(round) =>
            {}
            Ok(number) => BAD.record(number),
            Err(e) => BAD.record_error(e),
        },
        Ok(returned) => BAD.record(returned),
        Err(e) if e == SyscallError::WouldBlock as i64 =>
        {
            LOST.fetch_add(1, Ordering::AcqRel);
        }
        Err(e) => BAD.record_error(e),
    }
}
