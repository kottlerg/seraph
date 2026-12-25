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
//! ## A failure's log
//!
//! A peer that does not run in time looks the same whether the host held its
//! CPU or the kernel left it unscheduled, so a phase whose setup or races
//! fail, one whose race never armed included, logs what tells them apart
//! before it is torn down ([`report`]): the handshake; for each of
//! the CPUs the case uses, how long a woken thread took to run there, and the
//! CPU's idle halts, its fair ticks and its late ticks with their host part
//! since the case began, read by a thread that waited there throughout
//! ([`watch_entry`]); and whether the peer has moved since. A tick period is
//! 1 ms and an idle CPU takes its ticks too, so a CPU the host ran throughout
//! shows its late seconds as halts (it found nothing to run) or fair ticks
//! (it ran a fair thread, as every child here is; the controller is not), and
//! a held one as late ticks.
//!
//! Needs **≥ 2 CPUs**.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use syscall::{
    RIGHTS_ALL, cap_copy, cap_create_notification, cap_delete, event_post, event_queue_create,
    event_recv, late_ticks, notification_send, notification_wait, system_info, thread_exit,
    thread_set_affinity, thread_sleep, thread_yield,
};
use syscall_abi::{
    LATE_TICKS_LOST, LATE_TICKS_NEXT, LATE_TICKS_SPAN, SyscallError, SystemInfoType,
};

use crate::upcall::UpcallHandler;
use crate::{ChildStack, TestContext, TestResult, spawn};

/// Fixed races per wait kind.
const CYCLES: u32 = 150;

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

/// Controller spins this many rounds for a peer's result before yielding
/// (and, for a waiting peer, rescuing it).
const RESULT_SPINS: u32 = 200_000;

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

/// Spins between the controller's polls of the peer's exit and the clock
/// (syscalls) while it waits for a park announcement; between polls it only
/// reads the handshake.
const POLL_SPINS: u32 = 1024;

/// The CPUs the case runs on, each with a watcher: the controller's (0) and the
/// peer's (1), which the upcall handler shares.
const WATCHED_CPUS: usize = 2;

/// Watcher `n` runs on `STRESS_STACKS[WATCH_STACK + n]`, past the peer's.
const WATCH_STACK: usize = 1;

/// Bound on the watchers' start, on their reports, and on the wait for a late
/// peer to move after the reports, in microseconds, through
/// [`crate::scaled_bound`].
const WATCH_WAIT_US: u64 = 2_000_000;

/// Late ticks a watcher reads at most: as many as a CPU's ring holds.
const LATE_TICKS: usize = 32;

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
/// Watcher → controller: the watchers that have taken their marks.
static WATCHING: AtomicU32 = AtomicU32::new(0);

/// What a watcher read of its CPU once asked, for the controller to log: a
/// child has no log of its own. Every other field is written before
/// `reported` is set, and read once it is.
struct Reading
{
    /// 1 once the watcher has stored the rest.
    reported: AtomicU32,
    /// When the watcher marked the CPU's counts, and when it ran once asked,
    /// on the `ElapsedUs` clock.
    marked_us: AtomicU64,
    woke_us: AtomicU64,
    /// The CPU's idle halts and fair ticks between the two.
    halts: AtomicU64,
    fair_ticks: AtomicU64,
    /// Late ticks between the two: those read, as the words of
    /// `LATE_TICKS_NEXT` (0 past the last) and `LATE_TICKS_SPAN`, and the
    /// count the ring overwrote.
    late: [[AtomicU64; 2]; LATE_TICKS],
    overwritten: AtomicU64,
}
static READINGS: [Reading; WATCHED_CPUS] = [const {
    Reading {
        reported: AtomicU32::new(0),
        marked_us: AtomicU64::new(0),
        woke_us: AtomicU64::new(0),
        halts: AtomicU64::new(0),
        fair_ticks: AtomicU64::new(0),
        late: [const { [const { AtomicU64::new(0) }; 2] }; LATE_TICKS],
        overwritten: AtomicU64::new(0),
    }
}; WATCHED_CPUS];

/// A watcher's argument.
#[derive(Clone, Copy)]
struct WatchArgs
{
    /// The notification that asks for the report, in the watcher's `CSpace`.
    wake: u64,
    /// The CPU it is pinned to.
    cpu: u32,
}
static WATCH_ARGS: spawn::ArgBlock<WatchArgs, WATCHED_CPUS> =
    spawn::ArgBlock::new(WatchArgs { wake: 0, cpu: 0 });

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
    let result = start_watches(ctx, cpus).and_then(|w| all_phases(ctx, &w));
    let restore = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "stress::upcall_park_race: restore controller affinity failed");
    result?;
    restore
}

/// Run one phase per kind.
fn all_phases(ctx: &TestContext, watches: &Watches) -> TestResult
{
    for kind in [Kind::Notification, Kind::Event, Kind::Sleep]
    {
        phase(ctx, kind, watches)?;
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
}

/// Run [`CYCLES`] races against one peer of `kind`, then held rounds
/// ([`rounds`]), log what they saw, and fail when no upcall ended a park in
/// any. Everything the phase created is deleted on every path, the
/// race's own error taking precedence and logged about ([`report`]) while the
/// peer still stands.
fn phase(ctx: &TestContext, kind: Kind, watches: &Watches) -> TestResult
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
        report(watches);
    }
    let torn_down = teardown(&mut peer, source);
    result?;
    torn_down
}

/// A phase's race: its peer, its source (none for a sleep), and the handler of
/// the peer's upcalls.
struct Race<'a>
{
    kind: Kind,
    peer: u64,
    source: Option<u64>,
    upcalls: &'a UpcallHandler,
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
        cycle = cycle.saturating_add(1);
        let timing = if cycle > CYCLES
        {
            seen.extra_rounds = seen.extra_rounds.saturating_add(1);
            Timing::Held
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

/// The peer's CPU, which the upcall handler shares.
const PEER_CPU: u32 = 1;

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

/// One race: wait for the peer to approach its park, post an upcall to it
/// (`timing` says when), release it if the post missed, and check its result.
/// Returns whether the wait ended `Interrupted`; the caller consumes the result
/// ([`ACKED`]).
fn race_once(race: &Race<'_>, cycle: u32, timing: Timing) -> Result<bool, &'static str>
{
    await_parking(race.peer, cycle)?;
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
    }
    race.upcalls
        .post(race.peer)
        .map_err(|_| "stress::upcall_park_race: thread_post_upcall failed")?;
    await_result(race, cycle)?;
    let result = RESULT.load(Ordering::Acquire);
    match result
    {
        RESULT_GENUINE => Ok(false),
        RESULT_INTERRUPTED => Ok(true),
        _ => Err(
            "stress::upcall_park_race: a wait an upcall raced returned neither its genuine \
             result nor Interrupted",
        ),
    }
}

/// Spin until the peer `peer` announces it is about to park in cycle `cycle`,
/// for at most [`APPROACH_WAIT_US`] on the `ElapsedUs` clock. The peer's exit
/// and the clock are polled every [`POLL_SPINS`] spins, so the reaction to
/// the announcement stays tight; a peer that exited, or that never
/// announced in time, fails the race.
fn await_parking(peer: u64, cycle: u32) -> TestResult
{
    let bound = crate::scaled_bound(APPROACH_WAIT_US);
    let start = elapsed_us()?;
    let mut spins = 0u32;
    while PARKING.load(Ordering::Acquire) != cycle
    {
        spins = spins.wrapping_add(1);
        if spins.is_multiple_of(POLL_SPINS)
            && (spawn::is_exited(peer)? || elapsed_us()?.saturating_sub(start) > bound)
        {
            return Err("stress::upcall_park_race: the peer never approached its park");
        }
        core::hint::spin_loop();
    }
    Ok(())
}

/// Wait for the peer to publish cycle `cycle`'s result, and for the round's
/// upcall, the `cycle`th, to be delivered: spin [`RESULT_SPINS`] rounds, then
/// release a waiting peer through its genuine waker (once) and yield in 1 ms
/// sleeps, for at most [`RESULT_WAIT_US`] on the `ElapsedUs` clock.
fn await_result(race: &Race<'_>, cycle: u32) -> TestResult
{
    let bound = crate::scaled_bound(RESULT_WAIT_US);
    let start = elapsed_us()?;
    let mut spins = 0u32;
    let mut rescued = false;
    let finished = || FINISHED.load(Ordering::Acquire) == cycle;
    while !finished() || race.upcalls.delivered() != u64::from(cycle)
    {
        if spins < RESULT_SPINS
        {
            spins = spins.saturating_add(1);
            core::hint::spin_loop();
            continue;
        }
        // The post missed the park, or the waker needs this CPU: release the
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
            return Err("stress::upcall_park_race: the peer never reported its result");
        }
        let _ = thread_sleep(1);
    }
    Ok(())
}

/// A thread that waits on one CPU from before the first phase, and reports
/// what the CPU did since ([`watch_entry`]). Dropping it deletes both.
struct Watch
{
    /// The notification that asks for the report; 0 when there is none.
    wake: u64,
    /// The watcher; its drop ends it.
    child: spawn::SpawnedChild,
}

impl Drop for Watch
{
    fn drop(&mut self)
    {
        // Best-effort: a guard has no caller to report to.
        let _ = cap_delete(self.wake);
    }
}

/// The watchers, by CPU; `None` past the machine's last CPU.
type Watches = [Option<Watch>; WATCHED_CPUS];

/// Start a watcher on each CPU the case uses, and wait until each has taken
/// its marks and so waits, or is about to, for [`report`].
fn start_watches(ctx: &TestContext, cpus: u64) -> Result<Watches, &'static str>
{
    WATCHING.store(0, Ordering::Release);
    for reading in &READINGS
    {
        reading.reported.store(0, Ordering::Release);
    }
    let mut watches: Watches = [const { None }; WATCHED_CPUS];
    let mut started = 0u32;
    for ((slot, held), cpu) in watches.iter_mut().enumerate().zip(0u32..)
    {
        if u64::from(cpu) >= cpus
        {
            break;
        }
        let wake = cap_create_notification(ctx.memory_base)
            .map_err(|_| "stress::upcall_park_race: create a watcher's notification failed")?;
        // Held from here, so every return deletes both.
        let watch = held.insert(Watch {
            wake,
            child: spawn::SpawnedChild::EMPTY,
        });
        watch.child = spawn::new_child(ctx)
            .map_err(|_| "stress::upcall_park_race: spawn a watcher failed")?;
        let wake = cap_copy(wake, watch.child.cs, RIGHTS_ALL)
            .map_err(|_| "stress::upcall_park_race: cap_copy a watcher's notification failed")?;
        // SAFETY: `slot` is below `WATCHED_CPUS`, and its last watcher was
        // deleted with the last run's `Watches`.
        let arg = unsafe { WATCH_ARGS.publish(slot, WatchArgs { wake, cpu }) };
        let index = WATCH_STACK.saturating_add(slot);
        // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through `addr_of!`.
        let stack =
            unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), index) }?;
        // SAFETY: the stack is this watcher's own `ChildStack` (`WATCH_STACK`),
        // on which no other live thread runs (`ChildStack`'s rule).
        unsafe { spawn::configure_and_start_pinned(&watch.child, watch_entry, stack, arg, cpu) }
            .map_err(|_| "stress::upcall_park_race: start a watcher failed")?;
        started = started.saturating_add(1);
    }
    super::require_within(
        crate::scaled_bound(WATCH_WAIT_US),
        "stress::upcall_park_race: a watcher never took its marks",
        || WATCHING.load(Ordering::Acquire) == started,
    )?;
    Ok(watches)
}

/// Log what a failed phase leaves (module docs § A failure's log). Every step
/// is best-effort and bounded: the phase has its error already.
fn report(watches: &Watches)
{
    let bound = crate::scaled_bound(WATCH_WAIT_US);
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
    // Every CPU is asked at once: what each took to answer is its own.
    let asked_us = watches.each_ref().map(|watch| {
        let watch = watch.as_ref()?;
        let now = elapsed_us().ok()?;
        notification_send(watch.wake, 1).ok().map(|()| now)
    });
    let reported = |reading: &Reading| reading.reported.load(Ordering::Acquire) == 1;
    let answers = || {
        asked_us
            .iter()
            .zip(&READINGS)
            .all(|(asked, reading)| asked.is_none() || reported(reading))
    };
    await_asleep(bound, answers);
    let mut logged = [false; WATCHED_CPUS];
    let mut log_new = || {
        for (((asked, reading), logged), cpu) in
            asked_us.iter().zip(&READINGS).zip(&mut logged).zip(0u32..)
        {
            if let Some(asked_us) = *asked
                && !*logged
                && reported(reading)
            {
                log_reading(cpu, asked_us, reading);
                *logged = true;
            }
        }
    };
    log_new();
    let moved = await_asleep(bound, || handshake() != (parking, finished));
    let (parking, finished) = handshake();
    crate::log_args(format_args!(
        "stress::upcall_park_race peer_moved={moved} after_us={} parking={parking} \
         finished={finished}",
        elapsed_us().unwrap_or(0).saturating_sub(failed_us)
    ));
    // A CPU held past the first wait can have answered since.
    log_new();
    for ((asked, logged), cpu) in asked_us.iter().zip(logged).zip(0u32..)
    {
        if asked.is_some() && !logged
        {
            crate::log_args(format_args!(
                "stress::upcall_park_race cpu={cpu} ran no woken thread within {} us",
                elapsed_us().unwrap_or(0).saturating_sub(failed_us)
            ));
        }
    }
}

/// Poll `done` every millisecond until it holds, for at most `bound_us`
/// microseconds, asleep in between: the controller outranks the watcher on its
/// own CPU, which runs only while it sleeps. Returns whether `done` held in
/// time; a clock read that fails ends the wait.
fn await_asleep(bound_us: u64, done: impl Fn() -> bool) -> bool
{
    let Ok(start) = elapsed_us()
    else
    {
        return done();
    };
    while !done()
    {
        if elapsed_us().map_or(true, |now| now.saturating_sub(start) > bound_us)
        {
            return done();
        }
        let _ = thread_sleep(1);
    }
    true
}

/// Log one CPU's reading, asked for at `asked_us`.
fn log_reading(cpu: u32, asked_us: u64, reading: &Reading)
{
    let get = |word: &AtomicU64| word.load(Ordering::Acquire);
    let woke_us = get(&reading.woke_us);
    crate::log_args(format_args!(
        "stress::upcall_park_race cpu={cpu} woke_after_us={} over_us={} halts={} fair_ticks={}",
        woke_us.saturating_sub(asked_us),
        woke_us.saturating_sub(get(&reading.marked_us)),
        get(&reading.halts),
        get(&reading.fair_ticks)
    ));
    for [due, span] in &reading.late
    {
        let (due, span) = (get(due), get(span));
        if due == 0
        {
            break;
        }
        crate::log_args(format_args!(
            "stress::upcall_park_race cpu={cpu} late tick due_us={due} late_us={} host_us={}",
            span >> 32,
            span & u64::from(u32::MAX)
        ));
    }
    crate::log_args(format_args!(
        "stress::upcall_park_race cpu={cpu} late ticks overwritten={}",
        get(&reading.overwritten)
    ));
}

/// Watcher: mark this CPU's idle halts, fair ticks and late ticks (a thread
/// reads each only since its own first call on the CPU), wait to be asked, and
/// store when it ran and what the CPU counted since in its [`READINGS`] entry. It
/// takes no time on the CPU between, so the races run as without it.
extern "C" fn watch_entry(arg: u64) -> !
{
    // SAFETY: `arg` is this watcher's entry, published before its start and
    // rewritten only once it is deleted.
    let WatchArgs { wake, cpu } = unsafe { spawn::child_args(arg) };
    // Each first call sets its mark and answers `InvalidState`.
    let _ = system_info(SystemInfoType::IdleHalts as u64);
    let _ = system_info(SystemInfoType::FairTicks as u64);
    let _ = late_ticks(LATE_TICKS_NEXT);
    if let Some(reading) = usize::try_from(cpu).ok().and_then(|n| READINGS.get(n))
    {
        watch(wake, reading);
    }
    thread_exit()
}

/// [`watch_entry`] once its counts are marked. A refused wait is the
/// notification's delete, which ends the case.
fn watch(wake: u64, reading: &Reading)
{
    let put = |word: &AtomicU64, value: u64| word.store(value, Ordering::Release);
    put(&reading.marked_us, elapsed_us().unwrap_or(0));
    WATCHING.fetch_add(1, Ordering::AcqRel);
    if notification_wait(wake).is_err()
    {
        return;
    }
    put(&reading.woke_us, elapsed_us().unwrap_or(0));
    let count = |of: SystemInfoType| system_info(of as u64).unwrap_or(u64::MAX);
    put(&reading.halts, count(SystemInfoType::IdleHalts));
    put(&reading.fair_ticks, count(SystemInfoType::FairTicks));
    for [due, span] in &reading.late
    {
        let next = late_ticks(LATE_TICKS_NEXT).unwrap_or(0);
        put(due, next);
        if next == 0
        {
            break;
        }
        put(span, late_ticks(LATE_TICKS_SPAN).unwrap_or(0));
    }
    put(
        &reading.overwritten,
        late_ticks(LATE_TICKS_LOST).unwrap_or(u64::MAX),
    );
    reading.reported.store(1, Ordering::Release);
}

/// Microseconds since boot; the clock the announcement and result waits are
/// bounded on.
fn elapsed_us() -> Result<u64, &'static str>
{
    system_info(SystemInfoType::ElapsedUs as u64)
        .map_err(|_| "stress::upcall_park_race: system_info(ElapsedUs) failed")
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
