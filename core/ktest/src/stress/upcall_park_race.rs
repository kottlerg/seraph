// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/upcall_park_race.rs

//! Stress: post an upcall to a thread while it is entering a blocking syscall
//! — a notification wait, an event receive, a sleep — and check that the
//! syscall returns either its genuine result or `Interrupted`.
//!
//! ## The hazard
//!
//! `SYS_THREAD_POST_UPCALL` ends the target's block so the upcall is delivered
//! at that syscall's return. It decides from the target's state whether there is
//! a park to cancel. A target read as `Running` that parks before the post is
//! recorded would sleep on with its upcall pending; a park cancelled on a stale
//! reading would take a park the post never saw, or leave the thread on the
//! source's queue or the sleep list after it resumed with no deposit: a
//! notification wait returning 0 bits nobody sent. The post and the park commit
//! are therefore decided under the target's `sched_lock`, and a cancel names
//! the park it saw by its generation
//! (core/kernel/docs/thread-lifecycle-and-sleep.md).
//!
//! ## How this exercises it
//!
//! One peer per wait kind, pinned to CPU 1, loops: publish "about to park"
//! (an atomic generation), park, publish its result. The controller, pinned
//! to CPU 0, waits for each "about to park", spins a varying few
//! microseconds, then posts an upcall to the peer, landing it before, during,
//! and after the park commit. An [`UpcallHandler`] on the peer's CPU answers
//! each upcall with `FAULT_REPLY_RESUME`; the controller waits for the delivery
//! before the next round, so no post meets a pending upcall. A peer that parks
//! again after its upcall, or whose park the post missed, is released by its
//! genuine waker: the controller's rescue send or post, or the sleep's
//! deadline. Results:
//!
//! - notification wait: `Ok(RESCUE)` or `Interrupted`;
//! - event receive: `Ok(RESCUE)` or `Interrupted`;
//! - sleep: `Ok` or `Interrupted`.
//!
//! An upcall also ends a park whose wake the kernel lost. So every
//! [`UNPOSTED_EVERY`]th fixed round has no post: only the genuine waker can end
//! its park, and the result must be the genuine one.
//!
//! A post lands on a committed park only when the peer's CPU runs from its
//! announcement into its park within the controller's varying spin, which a
//! host that runs the guest's CPUs late may do in few rounds or none. So after a
//! kind's [`CYCLES`] fixed rounds, while no post has cancelled one of its
//! parks, held rounds run, up to [`super::MAX_EXTRA_ROUNDS`] ([`HELD`] set):
//! the controller sleeps [`HOLD_MS`] after the announcement before its post,
//! and a sleep peer sleeps [`HELD_SLEEP_MS`] instead, so the hold ends inside
//! its sleep. The host must run the peer from its announcement into its park
//! within the hold in one held round, not run CPUs at once throughout. Each
//! kind's log counts the held rounds run. A wait refused at its entry, its
//! upcall already pending, returns `Interrupted` too, so the count is of waits
//! an upcall ended, cancelled or refused.
//!
//! Anything else fails the test, as does a kind for which no post ended a
//! park (the race never armed for it, in the held rounds too), a peer that
//! never approaches its park within [`APPROACH_WAIT_US`], and a peer that
//! reports no result, or whose upcall is not delivered, within
//! [`RESULT_WAIT_US`]. The kernel's debug assertions (the spurious-resume
//! tripwire, the pop-time sleep-list checks) are tripwires too.
//!
//! ## Time the host took
//!
//! A peer that does not run in time looks the same whether the host held its
//! CPU or the kernel left it unscheduled. So the bounds on the peer's
//! announcement and its result count the time the host ran the peer's CPU and
//! the controller's, by their late ticks and their ticks
//! ([`CpuWatch::settle`]): the case fails when the kernel loses a wake or
//! leaves a thread unscheduled for that long, not when the host does not run a
//! CPU. Both count from a mark that each round, and each announcement waited
//! for asleep, sets again once it is old ([`CpuWatch::refresh`]).
//!
//! ## A failure's log
//!
//! A phase whose setup or races fail, one whose race never armed included,
//! logs what tells the two apart before it is torn down ([`report`]): the
//! handshake; for each of the CPUs the case uses, how long a woken thread took
//! to run there, and the CPU's idle halts, fair ticks and late ticks since the
//! case began ([`CpuWatch::report`]); and whether the peer has moved since.
//!
//! Needs **≥ 2 CPUs**.

use core::sync::atomic::{AtomicU32, Ordering};

use syscall::{
    RIGHTS_ALL, cap_copy, cap_create_notification, cap_delete, event_post, event_queue_create,
    event_recv, notification_send, notification_wait, system_info, thread_exit,
    thread_set_affinity, thread_sleep, thread_yield,
};
use syscall_abi::{SyscallError, SystemInfoType};

use super::cpu_watch::CpuWatch;
use super::elapsed_us;
use crate::upcall::UpcallHandler;
use crate::{ChildStack, TestContext, TestResult, spawn};

/// Fixed rounds per wait kind.
const CYCLES: u32 = 150;

/// Every this many of the fixed rounds, one has no post ([`Timing::Never`]).
const UNPOSTED_EVERY: u32 = 10;

/// The peer's CPU, which the upcall handler shares.
const PEER_CPU: u32 = 1;

/// What the controller's rescue delivers to a waiting peer: the notification's
/// bits, or the event's payload.
const RESCUE: u64 = 0x5A;

/// Capacity of the event peer's queue: a round posts one event at most, and an
/// upcall can leave the round's in the queue for the next round's receive.
const EVENT_QUEUE_CAPACITY: u32 = 8;

/// A sleep peer's sleep: long enough to be parked when the upcall lands.
const SLEEP_MS: u64 = 2;

/// A sleep peer's sleep in a held round: longer than the controller's hold
/// ([`HOLD_MS`]), so a hold that the controller's own CPU stretches still
/// ends inside it.
const HELD_SLEEP_MS: u64 = 50;

/// The controller's hold, in a held round, between the peer's announcement
/// and its post, in milliseconds (one `thread_sleep`).
const HOLD_MS: u64 = 1;

/// Controller spins this many rounds for a peer's announcement or result, only
/// reading the handshake, before it sleeps between polls (and, for a waiting
/// peer's result, rescues it).
const HANDSHAKE_SPINS: u32 = 200_000;

/// Bound on the controller's wait for a peer's result, in microseconds;
/// past it the peer is taken as blocked for good (a park nothing wakes) and
/// the race fails rather than hangs.
///
/// Applied through [`crate::scaled_bound`], which stretches it past
/// [`crate::UNSCALED_CPUS`] CPUs.
const RESULT_WAIT_US: u64 = 2_000_000;

/// Bound on the controller's wait for a peer to announce its next park, in
/// microseconds. A live peer announces at once after the controller's
/// acknowledgement; past the bound, or once the peer has exited, the race
/// fails rather than hangs.
///
/// Applied through [`crate::scaled_bound`], which stretches it past
/// [`crate::UNSCALED_CPUS`] CPUs.
const APPROACH_WAIT_US: u64 = 2_000_000;

/// Bound on a failure log's wait for a late peer to move, in microseconds,
/// through [`crate::scaled_bound`].
const MOVE_WAIT_US: u64 = 2_000_000;

/// Peer result codes.
const RESULT_GENUINE: u32 = 1;
const RESULT_INTERRUPTED: u32 = 2;
const RESULT_BAD: u32 = 3;

/// Peer → controller handshake: the cycle the peer is about to park in, and
/// the cycle whose result it has published in [`RESULT`]. Cycles count from
/// 1 and run past [`CYCLES`] into held rounds; a peer exits after the
/// controller has consumed the cycle it stored in [`END`].
static PARKING: AtomicU32 = AtomicU32::new(0);
static FINISHED: AtomicU32 = AtomicU32::new(0);
static RESULT: AtomicU32 = AtomicU32::new(0);
/// Controller → peer: the last cycle whose result the controller consumed. A
/// peer starts cycle `n + 1` only after `ACKED == n`, and exits only after
/// `ACKED` reaches the cycle in [`END`], so it never runs ahead of the race
/// it is part of.
static ACKED: AtomicU32 = AtomicU32::new(0);
/// Controller → peer: the phase's last cycle, stored before that cycle's
/// [`ACKED`]; `u32::MAX` while the phase runs on. The peer exits once the
/// controller has consumed it.
static END: AtomicU32 = AtomicU32::new(u32::MAX);
/// Controller → peer: set before the [`ACKED`] that starts the
/// first held round, so every held round's park, and only a held round's,
/// sees it.
static HELD: AtomicU32 = AtomicU32::new(0);

/// Which park a phase's peer races.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind
{
    Notification,
    Event,
    Sleep,
}

impl Kind
{
    const fn labels(self) -> KindLabels
    {
        match self
        {
            Self::Notification => KindLabels {
                interrupted: "stress::upcall_park_race notification interrupted=",
                extra_rounds: "stress::upcall_park_race notification extra_rounds=",
                never_armed: "stress::upcall_park_race: no upcall ended a notification wait \
                              (never armed)",
            },
            Self::Event => KindLabels {
                interrupted: "stress::upcall_park_race event interrupted=",
                extra_rounds: "stress::upcall_park_race event extra_rounds=",
                never_armed: "stress::upcall_park_race: no upcall ended an event receive \
                              (never armed)",
            },
            Self::Sleep => KindLabels {
                interrupted: "stress::upcall_park_race sleep interrupted=",
                extra_rounds: "stress::upcall_park_race sleep extra_rounds=",
                never_armed: "stress::upcall_park_race: no upcall ended a sleep (never armed)",
            },
        }
    }
}

/// One kind's log labels and its never-armed failure.
struct KindLabels
{
    interrupted: &'static str,
    extra_rounds: &'static str,
    never_armed: &'static str,
}

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::upcall_park_race: system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log("stress::upcall_park_race SKIP (need 2+ CPUs)");
        return Ok(());
    }
    thread_set_affinity(ctx.thread_cap, 0)
        .map_err(|_| "stress::upcall_park_race: pin controller failed")?;
    let result = CpuWatch::start(ctx, "stress::upcall_park_race", cpus)
        .and_then(|watch| all_phases(ctx, &watch));
    let restore = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "stress::upcall_park_race: restore controller affinity failed");
    result?;
    restore
}

/// Run one phase per kind.
fn all_phases(ctx: &TestContext, watch: &CpuWatch) -> TestResult
{
    for kind in [Kind::Notification, Kind::Event, Kind::Sleep]
    {
        phase(ctx, kind, watch)?;
    }
    Ok(())
}

/// What a phase's rounds saw.
struct Seen
{
    /// Parks that ended `Interrupted`.
    interrupted: u64,
    /// Held rounds run after the fixed rounds.
    extra_rounds: u32,
}

/// When a round's controller posts to the peer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Timing
{
    /// After a varying spin of its own once the peer has announced its park.
    Raced,
    /// Once the peer has been given time to park: [`HOLD_MS`] after its
    /// announcement.
    Held,
    /// Not at all: the park is left to its genuine waker.
    Never,
}

/// Run [`CYCLES`] fixed rounds against one peer of `kind`, then held rounds
/// ([`rounds`]), log what they saw, and fail when no upcall ended a park in
/// any. Everything the phase created is deleted on every path, the
/// race's own error taking precedence and logged about ([`report`]) while the
/// peer still stands.
fn phase(ctx: &TestContext, kind: Kind, watch: &CpuWatch) -> TestResult
{
    for counter in [&PARKING, &FINISHED, &ACKED, &HELD]
    {
        counter.store(0, Ordering::Release);
    }
    END.store(u32::MAX, Ordering::Release);

    let upcalls = UpcallHandler::start(ctx, PEER_CPU)?;
    let mut source = None;
    let mut peer = spawn::SpawnedChild::EMPTY;
    let result = setup(ctx, kind, &upcalls, &mut source, &mut peer).and_then(|()| {
        let seen = rounds(&Race {
            kind,
            peer: peer.th,
            source,
            upcalls: &upcalls,
            watch,
        })?;
        let labels = kind.labels();
        crate::log_u64(labels.interrupted, seen.interrupted);
        crate::log_u64(labels.extra_rounds, u64::from(seen.extra_rounds));
        if seen.interrupted == 0
        {
            return Err(labels.never_armed);
        }
        Ok(())
    });
    if result.is_err()
    {
        report(watch);
    }
    let torn_down = teardown(&mut peer, source);
    result?;
    torn_down
}

/// A phase's race: its peer, its source (none for a sleep), the handler of the
/// peer's upcalls, and what its bounded waits are judged by.
struct Race<'a>
{
    kind: Kind,
    peer: u64,
    source: Option<u64>,
    upcalls: &'a UpcallHandler,
    watch: &'a CpuWatch,
}

/// Run the [`CYCLES`] fixed rounds and then, while no upcall has ended a
/// park, held rounds until one has or [`super::MAX_EXTRA_ROUNDS`] have run,
/// stopping at the first round that fails. Each round's result is consumed
/// ([`ACKED`]) only after the next round's kind is published: [`HELD`]
/// before the first held round, [`END`] after the last round.
fn rounds(race: &Race<'_>) -> Result<Seen, &'static str>
{
    let mut seen = Seen {
        interrupted: 0,
        extra_rounds: 0,
    };
    let mut cycle = 0u32;
    loop
    {
        race.watch.refresh()?;
        cycle = cycle.saturating_add(1);
        let timing = if cycle > CYCLES
        {
            seen.extra_rounds = seen.extra_rounds.saturating_add(1);
            Timing::Held
        }
        else if cycle.is_multiple_of(UNPOSTED_EVERY)
        {
            Timing::Never
        }
        else
        {
            Timing::Raced
        };
        if race_once(race, cycle, timing)?
        {
            seen.interrupted = seen.interrupted.saturating_add(1);
        }
        let more = cycle < CYCLES
            || (seen.interrupted == 0 && seen.extra_rounds < super::MAX_EXTRA_ROUNDS);
        if !more
        {
            END.store(cycle, Ordering::Release);
        }
        else if cycle == CYCLES
        {
            HELD.store(1, Ordering::Release);
        }
        ACKED.store(cycle, Ordering::Release);
        if !more
        {
            return Ok(seen);
        }
    }
}

/// Create the phase's source, then start the peer pinned to [`PEER_CPU`], its
/// upcalls served by `upcalls`. Each created object is recorded before the next
/// step so the teardown sees it whatever fails.
fn setup(
    ctx: &TestContext,
    kind: Kind,
    upcalls: &UpcallHandler,
    source: &mut Option<u64>,
    peer: &mut spawn::SpawnedChild,
) -> TestResult
{
    *source = match kind
    {
        Kind::Notification => Some(
            cap_create_notification(ctx.memory_base)
                .map_err(|_| "stress::upcall_park_race: create notification failed")?,
        ),
        Kind::Event => Some(
            event_queue_create(ctx.memory_base, EVENT_QUEUE_CAPACITY)
                .map_err(|_| "stress::upcall_park_race: create event queue failed")?,
        ),
        Kind::Sleep => None,
    };
    *peer = spawn::new_child(ctx).map_err(|_| "stress::upcall_park_race: spawn peer failed")?;
    upcalls.serve(peer.th)?;
    let peer_source = match *source
    {
        Some(src) => cap_copy(src, peer.cs, RIGHTS_ALL)
            .map_err(|_| "stress::upcall_park_race: cap_copy peer source failed")?,
        None => 0,
    };
    let entry: extern "C" fn(u64) -> ! = match kind
    {
        Kind::Notification => notif_peer,
        Kind::Event => event_peer,
        Kind::Sleep => sleep_peer,
    };
    // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through `addr_of!`.
    let stack = unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), 0) }?;
    // SAFETY: the stack is `super::STRESS_STACKS[0]`, this test's own `ChildStack`,
    // on which no other live thread runs (`ChildStack`'s rule).
    unsafe { spawn::configure_and_start_pinned(peer, entry, stack, peer_source, PEER_CPU) }
        .map_err(|_| "stress::upcall_park_race: start peer failed")
}

/// Delete the peer and the source. Deleting a thread ends it wherever it is,
/// so its stack is free for the next phase.
fn teardown(peer: &mut spawn::SpawnedChild, source: Option<u64>) -> TestResult
{
    let deleted = [
        peer.delete_thread(),
        peer.delete_cspace(),
        source.map_or(Ok(()), cap_delete),
    ];
    if deleted.iter().all(Result::is_ok)
    {
        Ok(())
    }
    else
    {
        Err("stress::upcall_park_race: teardown failed")
    }
}

/// One round: wait for the peer to approach its park, post an upcall to it
/// (`timing` says when, or that none is posted), release it if no upcall ended
/// the park, and check its result. Returns whether the wait ended
/// `Interrupted`; the caller consumes the result ([`ACKED`]).
fn race_once(race: &Race<'_>, cycle: u32, timing: Timing) -> Result<bool, &'static str>
{
    // Every earlier round waited for its upcall, so none is pending.
    let mut deliveries = race.upcalls.delivered();
    await_parking(race.peer, cycle, race.watch)?;
    match timing
    {
        Timing::Raced =>
        {
            // Vary the post's phase against the park: 0 to 4095 spins (a
            // multiplicative hash of the cycle).
            for _ in 0..(cycle.wrapping_mul(2_654_435_761) >> 20)
            {
                core::hint::spin_loop();
            }
        }
        Timing::Held =>
        {
            thread_sleep(HOLD_MS).map_err(|_| "stress::upcall_park_race: hold sleep failed")?;
        }
        Timing::Never =>
        {}
    }
    if timing != Timing::Never
    {
        race.upcalls
            .post(race.peer)
            .map_err(|_| "stress::upcall_park_race: thread_post_upcall failed")?;
        deliveries = deliveries.saturating_add(1);
    }
    await_result(race, cycle, deliveries)?;
    let result = RESULT.load(Ordering::Acquire);
    match result
    {
        RESULT_GENUINE => Ok(false),
        RESULT_INTERRUPTED if timing == Timing::Never =>
        {
            Err("stress::upcall_park_race: a park that no upcall raced returned Interrupted")
        }
        RESULT_INTERRUPTED => Ok(true),
        _ => Err(
            "stress::upcall_park_race: a wait an upcall raced returned neither its genuine \
             result nor Interrupted",
        ),
    }
}

/// Wait until the peer `peer` announces it is about to park in cycle `cycle`:
/// spin [`HANDSHAKE_SPINS`] rounds, so the reaction to the announcement stays
/// tight, then poll in 1 ms sleeps, for at most [`APPROACH_WAIT_US`]. A peer
/// that exited, or that never announced in time, fails the race.
///
/// The exit is asked for only between sleeps: the question takes the peer's
/// scheduler lock, which the tick of the peer's CPU takes too. Asked in a loop
/// while the host runs both CPUs on one of its own, each would hold the lock,
/// or be next for it, whenever the other runs, and the peer would execute
/// nothing.
fn await_parking(peer: u64, cycle: u32, watch: &CpuWatch) -> TestResult
{
    let bound = crate::scaled_bound(APPROACH_WAIT_US);
    let start = elapsed_us()?;
    let mut spins = 0u32;
    let announced = || PARKING.load(Ordering::Acquire) == cycle;
    while !announced()
    {
        if spins < HANDSHAKE_SPINS
        {
            spins = spins.saturating_add(1);
            core::hint::spin_loop();
            continue;
        }
        let exited = spawn::is_exited(peer)?;
        if exited || elapsed_us()?.saturating_sub(start) > bound
        {
            if !exited && watch.settle(&[PEER_CPU], start, bound, announced)?
            {
                break;
            }
            return Err("stress::upcall_park_race: the peer never approached its park");
        }
        let _ = thread_sleep(1);
    }
    if spins < HANDSHAKE_SPINS
    {
        // At once into the race, which one more system call would delay.
        return Ok(());
    }
    watch.refresh()
}

/// Wait for the peer to publish cycle `cycle`'s result, and for the handler to
/// have received `deliveries` upcalls, the round's included: spin
/// [`HANDSHAKE_SPINS`] rounds, then release a waiting peer through its genuine
/// waker (once) and yield in 1 ms sleeps, for at most [`RESULT_WAIT_US`] on the
/// `ElapsedUs` clock.
fn await_result(race: &Race<'_>, cycle: u32, deliveries: u64) -> TestResult
{
    let bound = crate::scaled_bound(RESULT_WAIT_US);
    let start = elapsed_us()?;
    let mut spins = 0u32;
    let mut rescued = false;
    let finished = || FINISHED.load(Ordering::Acquire) == cycle;
    let ended = || finished() && race.upcalls.delivered() == deliveries;
    while !ended()
    {
        if spins < HANDSHAKE_SPINS
        {
            spins = spins.saturating_add(1);
            core::hint::spin_loop();
            continue;
        }
        // No upcall ended the park, or the waker needs this CPU: release the
        // peer through its genuine waker, then yield until it reports.
        if !rescued && !finished()
        {
            let source = race.source.unwrap_or(0);
            match race.kind
            {
                Kind::Notification => notification_send(source, RESCUE),
                Kind::Event => event_post(source, RESCUE),
                Kind::Sleep => Ok(()),
            }
            .map_err(|_| "stress::upcall_park_race: rescue failed")?;
            rescued = true;
        }
        if elapsed_us()?.saturating_sub(start) > bound
        {
            if race.watch.settle(&[PEER_CPU], start, bound, ended)?
            {
                return Ok(());
            }
            return Err("stress::upcall_park_race: the peer never reported its result");
        }
        let _ = thread_sleep(1);
    }
    Ok(())
}

/// Log what a failed phase leaves (module docs § A failure's log). Every step
/// is best-effort and bounded: the phase has its error already.
fn report(watch: &CpuWatch)
{
    let handshake = || {
        (
            PARKING.load(Ordering::Acquire),
            FINISHED.load(Ordering::Acquire),
        )
    };
    let (parking, finished) = handshake();
    let failed_us = elapsed_us().unwrap_or(0);
    crate::log_args(format_args!(
        "stress::upcall_park_race failed_us={failed_us} parking={parking} finished={finished} \
         acked={} held={}",
        ACKED.load(Ordering::Acquire),
        HELD.load(Ordering::Acquire)
    ));
    watch.report();
    let moved = super::await_within(crate::scaled_bound(MOVE_WAIT_US), || {
        handshake() != (parking, finished)
    });
    let (parking, finished) = handshake();
    crate::log_args(format_args!(
        "stress::upcall_park_race peer_moved={} after_us={} parking={parking} \
         finished={finished}",
        moved == Ok(true),
        elapsed_us().unwrap_or(0).saturating_sub(failed_us)
    ));
}

/// Peer loop: announce each cycle's park, run it, classify and publish,
/// until the controller has consumed the phase's last cycle ([`END`]). The
/// peer exits only then: a park that returned at once (a rescue left
/// pending by an earlier cycle) must not let the thread exit before the
/// controller's post lands. Between cycles it yields, so an upcall that lands
/// once the park has returned is delivered at the yield's return.
fn peer_loop(park: impl Fn() -> u32) -> !
{
    let mut cycle = 1u32;
    loop
    {
        let consumed = cycle.saturating_sub(1);
        while ACKED.load(Ordering::Acquire) != consumed
        {
            // The kernel never fails this call.
            let _ = thread_yield();
        }
        if END.load(Ordering::Acquire) == consumed
        {
            thread_exit()
        }
        PARKING.store(cycle, Ordering::Release);
        let result = park();
        RESULT.store(result, Ordering::Release);
        FINISHED.store(cycle, Ordering::Release);
        cycle = cycle.saturating_add(1);
    }
}

fn is_interrupted(e: i64) -> bool
{
    e == SyscallError::Interrupted as i64
}

/// The result code of a wait that delivers a word.
fn classify(result: Result<u64, i64>) -> u32
{
    match result
    {
        Ok(RESCUE) => RESULT_GENUINE,
        Err(e) if is_interrupted(e) => RESULT_INTERRUPTED,
        _ => RESULT_BAD,
    }
}

extern "C" fn notif_peer(sig: u64) -> !
{
    peer_loop(|| classify(notification_wait(sig)))
}

extern "C" fn event_peer(queue: u64) -> !
{
    peer_loop(|| classify(event_recv(queue)))
}

extern "C" fn sleep_peer(_arg: u64) -> !
{
    peer_loop(|| {
        let ms = if HELD.load(Ordering::Acquire) == 0
        {
            SLEEP_MS
        }
        else
        {
            HELD_SLEEP_MS
        };
        match thread_sleep(ms)
        {
            Ok(()) => RESULT_GENUINE,
            Err(e) if is_interrupted(e) => RESULT_INTERRUPTED,
            Err(_) => RESULT_BAD,
        }
    })
}
