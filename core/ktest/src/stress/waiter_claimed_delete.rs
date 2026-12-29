// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/waiter_claimed_delete.rs

//! Stress: delete a waiter's Thread capability while a sender's delivery is
//! claiming its park, then delete the source it was parked on.
//!
//! ## The hazard
//!
//! `dealloc_object(Thread)` (core/kernel/src/cap/object/mod.rs) unlinks a
//! parked thread from its source by claiming the park under the source's lock
//! (core/kernel/docs/thread-lifecycle-and-sleep.md § `dealloc_object(Thread)`
//! Drain Protocol). A sender may have claimed the park first: it dequeued the
//! thread and set `wake_in_flight`, and its wake has not yet landed. The
//! delete must then wait out that wake before it frees the thread (the
//! wake-in-flight gate), and the wake must find the thread `Exited` and drop
//! it, with its park binding (`ipc_state`, `blocked_on_object`) cleared. A
//! delete that did not wait lets the sender write to a freed thread; a queue
//! entry left for the thread is found by the source's later delete, which then
//! reaches a freed thread.
//!
//! ## How this exercises it
//!
//! Two phases, one for each source kind: a notification and an event queue. A
//! long-lived sender, pinned to CPU 2, serves each wait the round's waiter
//! enters: it spins a varying delay, then delivers to the round's source, which
//! it reads from a shared handle whenever the round is flagged live. The
//! controller, pinned to CPU 0, runs [`CYCLES`] fixed rounds per phase (and the
//! held rounds below). Each round creates a fresh source, publishes its handle,
//! and spawns a waiter pinned to CPU 1 that loops waiting on that source,
//! counting each wait it enters and each result; the controller waits until the
//! waiter has entered a wait (bounded by [`ENTRY_WAIT_US`]; a round that times
//! out is tallied), spins a varying delay, and deletes the waiter's Thread
//! capability, its only one, so the thread ends wherever it is: before, during,
//! or after the sender's claim of the park. The controller then clears the live
//! flag, waits until the sender is past its last delivery, and deletes the
//! source's capability. The waiter and the sender run in ktest's own `CSpace`
//! and use the controller's handles, so each delete is the object's last
//! reference.
//!
//! Required, per phase: every wait returned the delivery (nothing cancels a
//! wait); every delivery succeeded (the controller waits the sender out of its
//! delivery before deleting the source, so none fails legitimately); the waiter
//! consumed deliveries across the rounds; and some delete landed on a waiter
//! inside a wait (the race armed). Userspace cannot tell a park the delete
//! claimed from one a delivery had already claimed, so that interleaving is
//! reached statistically across the rounds, and each requirement counts the
//! held rounds; the kernel's debug assertions (a freed object's lock or magic,
//! `commit_blocked`'s parking-while-linked check, the spurious-resume
//! tripwires) are the tripwires for an access to a freed thread.
//!
//! ## What the host must give
//!
//! A fixed round's delivery reaches the waiter only if the sender's CPU runs
//! between the waiter's entry into a wait and the controller's delete, a few
//! microseconds later. A host that runs fewer of the guest's CPUs at a time
//! than the guest has, or that runs other guests' CPUs on the cores this
//! guest's use, does so in few rounds or none. So, after the fixed rounds,
//! while the waiters have consumed no delivery, the phase runs held rounds, up
//! to [`super::MAX_EXTRA_ROUNDS`] of them, logged as `extra_rounds`: the
//! controller deletes the waiter only once it has consumed a delivery in the
//! round, that wait bounded by [`ACK_WAIT_US`] and busy at first. The host must
//! run the sender and the waiter through one delivery in one held round, not
//! run CPUs at once throughout.
//!
//! Needs **≥ 3 CPUs**.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use syscall::{
    cap_create_notification, cap_create_thread, cap_delete, event_post, event_queue_create,
    event_recv, notification_send, notification_wait, system_info, thread_configure, thread_exit,
    thread_set_affinity, thread_sleep, thread_start,
};
use syscall_abi::SystemInfoType;

use crate::tally::BadTally;
use crate::{ChildStack, TestContext, TestResult, spawn};

/// This cell's log name.
const CELL: &str = "stress::waiter_claimed_delete";

/// Fixed rounds per phase; each creates and deletes one source and one
/// waiter.
const CYCLES: u32 = 1000;

/// CPUs needed: one each for the controller, the waiter, and the sender.
const MIN_CPUS: u64 = 3;

/// The participants' CPUs.
const CONTROLLER_CPU: u32 = 0;
const WAITER_CPU: u32 = 1;
const SENDER_CPU: u32 = 2;

/// Stress stack indices of the waiter and the sender.
const WAITER_STACK: usize = 0;
const SENDER_STACK: usize = 1;

/// Capacity of each event queue. At most two entries are ever pending: the
/// sender delivers once per wait it sees entered, so one entry may await
/// the waiter's receive in flight, and a sender whose served count still
/// trails the previous round's last entry delivers once more to the new
/// source before its waiter enters a wait. 64 keeps a full queue, which the
/// sender would tally as a failed delivery, out of reach of a miscount of
/// that bound.
const EVENT_QUEUE_CAPACITY: u32 = 64;

/// What a delivery carries, the notification bit sent or the event payload
/// posted; a wait must return it.
const VALUE: u64 = 1 << 0;

/// Bound on the controller's wait, after each start, for the waiter to enter
/// a wait, in microseconds.
const ENTRY_WAIT_US: u64 = 100_000;

/// Bound on the controller's waits for the sender to acknowledge a pause,
/// for the waiter to consume a held round's delivery, and for the sender to
/// exit, in microseconds.
///
/// Applied through [`crate::scaled_bound`], which stretches it past
/// [`crate::UNSCALED_CPUS`] CPUs.
const ACK_WAIT_US: u64 = 2_000_000;

/// Polls a bounded wait spins busily before it polls in 1 ms sleeps.
const BUSY_POLLS: u32 = 100_000;

/// Set by the controller once a phase's rounds are done; the sender exits at
/// its next loop top.
static QUIT: AtomicU32 = AtomicU32::new(0);
/// Set while the sender may deliver to [`SOURCE`]; cleared before the
/// round's deletes.
static LIVE: AtomicU32 = AtomicU32::new(0);
/// Set by the sender while it may be about to deliver, so the controller can
/// wait out its last delivery before deleting the source (a `SeqCst` pair
/// with [`LIVE`]: the sender sets this before reading `LIVE`, the controller
/// clears `LIVE` before reading this).
static SENDER_BUSY: AtomicU32 = AtomicU32::new(0);
/// Set by the sender when it exits.
static SENDER_EXITED: AtomicU32 = AtomicU32::new(0);
/// The round's source, a handle in ktest's `CSpace`, published before the
/// round goes live.
static SOURCE: AtomicU64 = AtomicU64::new(0);
/// Waits the phase's waiters entered, and waits whose result they tallied;
/// a deleted waiter adds one to the difference if it died inside a wait, and
/// zero if it died between waits.
static WAITS_ENTERED: AtomicU32 = AtomicU32::new(0);
static WAITS_DONE: AtomicU32 = AtomicU32::new(0);
/// Waits that returned the delivery.
static DELIVERED: AtomicU32 = AtomicU32::new(0);
/// Waits that returned anything else (with the wait's value or error).
static BAD_WAITS: BadTally = BadTally::new();
/// The sender's deliveries that succeeded.
static SENDS: AtomicU32 = AtomicU32::new(0);
/// The sender's deliveries that failed (with the error). None is
/// legitimate: the controller waits the sender out of its delivery before
/// it deletes the source.
static BAD_SENDS: BadTally = BadTally::new();

/// A phase's source kind, handed to the phase's children by address.
#[derive(Clone, Copy)]
enum Kind
{
    Notification,
    EventQueue,
}

/// When a round's controller deletes the waiter.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Timing
{
    /// After a varying spin of its own once the waiter has entered a wait.
    Raced,
    /// Once the waiter has consumed a delivery in the round, so the sender is
    /// known to be serving its waits.
    Held,
}

static PHASE_ARGS: spawn::ArgBlock<Kind, 1> = spawn::ArgBlock::new(Kind::Notification);

/// A phase's parameters: its source kind and the argument its children
/// receive.
#[derive(Clone, Copy)]
struct Phase
{
    kind: Kind,
    arg: u64,
}

/// What a round creates; each is deleted on every path, the waiter first.
#[derive(Default)]
struct RoundParts
{
    source: Option<u64>,
    waiter: Option<u64>,
}

/// What a phase saw.
#[derive(Default)]
struct Seen
{
    /// Waits that returned the delivery.
    delivered: u32,
    /// Rounds whose delete ended a waiter inside a wait: the wait was entered
    /// and its result not yet tallied.
    died_in_wait: u32,
    /// Rounds whose delete ended a waiter between waits.
    died_between: u32,
    /// Rounds in which the waiter entered no wait within [`ENTRY_WAIT_US`].
    starved: u32,
    /// The sender's deliveries that succeeded.
    sends: u32,
    /// Held rounds run after the fixed rounds.
    extra_rounds: u32,
}

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::waiter_claimed_delete: system_info(CpuCount) failed")?;
    if cpus < MIN_CPUS
    {
        crate::log("stress::waiter_claimed_delete SKIP (need 3+ CPUs)");
        return Ok(());
    }
    thread_set_affinity(ctx.thread_cap, CONTROLLER_CPU)
        .map_err(|_| "stress::waiter_claimed_delete: pin controller failed")?;
    let result = phases(ctx);
    let restore = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "stress::waiter_claimed_delete: restore controller affinity failed");
    result?;
    restore
}

/// Run one phase of [`CYCLES`] rounds per source kind, and check each.
fn phases(ctx: &TestContext) -> TestResult
{
    for (kind, name) in [
        (
            Kind::Notification,
            "stress::waiter_claimed_delete phase notification",
        ),
        (
            Kind::EventQueue,
            "stress::waiter_claimed_delete phase event-queue",
        ),
    ]
    {
        crate::log(name);
        let seen = phase(ctx, kind)?;
        log_seen(&seen);
        check(&seen)?;
    }
    Ok(())
}

/// Log a phase's tallies.
fn log_seen(seen: &Seen)
{
    for (label, value) in [
        (" delivered=", seen.delivered),
        (" died_in_wait=", seen.died_in_wait),
        (" died_between=", seen.died_between),
        (" starved=", seen.starved),
        (" sends=", seen.sends),
        (" extra_rounds=", seen.extra_rounds),
    ]
    {
        crate::tally::log_cell_u64(CELL, label, u64::from(value));
    }
}

/// Check a phase's tallies: nothing failed, the waiters consumed deliveries,
/// and some delete landed on a waiter inside a wait.
fn check(seen: &Seen) -> TestResult
{
    BAD_WAITS.check(
        CELL,
        "stress::waiter_claimed_delete: a wait did not return the delivery",
    )?;
    BAD_SENDS.check(
        CELL,
        "stress::waiter_claimed_delete: a delivery by the sender failed",
    )?;
    if seen.delivered == 0
    {
        return Err("stress::waiter_claimed_delete: the waiters consumed no delivery");
    }
    if seen.died_in_wait == 0
    {
        return Err("stress::waiter_claimed_delete: no delete landed on a waiter inside a wait");
    }
    Ok(())
}

/// One phase: start the sender, run its rounds ([`rounds`]), end the sender,
/// and delete it whatever the outcome. Returns what the phase saw.
fn phase(ctx: &TestContext, kind: Kind) -> Result<Seen, &'static str>
{
    for counter in [
        &QUIT,
        &SENDER_BUSY,
        &SENDER_EXITED,
        &WAITS_ENTERED,
        &WAITS_DONE,
        &DELIVERED,
        &SENDS,
    ]
    {
        counter.store(0, Ordering::Release);
    }
    SOURCE.store(0, Ordering::Release);
    for tally in [&BAD_WAITS, &BAD_SENDS]
    {
        tally.reset();
    }
    LIVE.store(0, Ordering::SeqCst);
    // SAFETY: the single entry is published once per phase, before the
    // phase's children start; the previous phase's sender has exited and its
    // waiters were deleted, so none reads it.
    let arg = unsafe { PHASE_ARGS.publish(0, kind) };
    let params = Phase { kind, arg };

    let mut sender = None;
    let result = start_sender(ctx, &mut sender, arg).and_then(|()| rounds(ctx, params));
    let ended = finish_sender();
    let released = release_sender(sender);
    let mut seen = result?;
    ended?;
    released?;
    seen.delivered = DELIVERED.load(Ordering::Acquire);
    seen.sends = SENDS.load(Ordering::Acquire);
    Ok(seen)
}

/// Create and start the phase's sender, recorded in `slot` before anything
/// else can fail.
fn start_sender(ctx: &TestContext, slot: &mut Option<u64>, arg: u64) -> TestResult
{
    let th = create_thread(ctx, slot, sender_entry, SENDER_STACK, arg, SENDER_CPU)?;
    thread_start(th).map_err(|_| "stress::waiter_claimed_delete: start sender failed")
}

/// Set [`QUIT`] and wait for the sender to exit.
fn finish_sender() -> TestResult
{
    QUIT.store(1, Ordering::Release);
    if await_within(crate::scaled_bound(ACK_WAIT_US), || {
        SENDER_EXITED.load(Ordering::Acquire) != 0
    })?
    {
        Ok(())
    }
    else
    {
        Err("stress::waiter_claimed_delete: the sender did not exit")
    }
}

/// Delete the sender, wherever it is.
fn release_sender(sender: Option<u64>) -> TestResult
{
    sender.map_or(Ok(()), |th| {
        cap_delete(th).map_err(|_| "stress::waiter_claimed_delete: delete of the sender failed")
    })
}

/// Run the phase's [`CYCLES`] fixed rounds and then, while the race the
/// phase requires has not armed ([`race_unarmed`]), held rounds until it has
/// or [`super::MAX_EXTRA_ROUNDS`] have run, stopping at the first round that
/// fails. Returns the controller-side tallies.
fn rounds(ctx: &TestContext, phase: Phase) -> Result<Seen, &'static str>
{
    let mut seen = Seen::default();
    for cycle in 0..CYCLES
    {
        round(ctx, phase, cycle, Timing::Raced, &mut seen)?;
    }
    while race_unarmed() && seen.extra_rounds < super::MAX_EXTRA_ROUNDS
    {
        let cycle = CYCLES.saturating_add(seen.extra_rounds);
        round(ctx, phase, cycle, Timing::Held, &mut seen)?;
        seen.extra_rounds = seen.extra_rounds.saturating_add(1);
    }
    Ok(seen)
}

/// Whether the phase still lacks a delivery the waiter consumed (the
/// controller deletes a waiter it has seen enter a wait, so a host that runs
/// the waiter's CPU late makes a delete inside a wait likelier, not rarer).
/// The count is stable between rounds: the round's waiter is deleted.
fn race_unarmed() -> bool
{
    DELIVERED.load(Ordering::Acquire) == 0
}

/// One round: arm the race and delete the waiter (`timing` says when), then
/// take the round down: clear the live flag, wait out the sender's last
/// delivery, and delete the source. Everything the round created is deleted on
/// every path.
fn round(ctx: &TestContext, phase: Phase, cycle: u32, timing: Timing, seen: &mut Seen)
-> TestResult
{
    let mut parts = RoundParts::default();
    let result = arm_and_delete(ctx, phase, cycle, timing, &mut parts, seen);
    LIVE.store(0, Ordering::SeqCst);
    let paused = await_within(crate::scaled_bound(ACK_WAIT_US), || {
        SENDER_BUSY.load(Ordering::SeqCst) == 0
    })
    .and_then(|in_time| {
        in_time
            .then_some(())
            .ok_or("stress::waiter_claimed_delete: the sender did not pause")
    });
    let released = release_round(&parts);
    result?;
    paused?;
    released
}

/// Create the round's source, go live, start a waiter on it, wait until it
/// has entered a wait, spin a varying delay (in a held round, instead wait,
/// bounded by [`ACK_WAIT_US`], until it has consumed a delivery), and delete
/// its Thread capability; then classify where the delete ended it from the
/// waiter's counts, stable once it is dead.
fn arm_and_delete(
    ctx: &TestContext,
    phase: Phase,
    cycle: u32,
    timing: Timing,
    parts: &mut RoundParts,
    seen: &mut Seen,
) -> TestResult
{
    let entered_before = WAITS_ENTERED.load(Ordering::Acquire);
    let done_before = WAITS_DONE.load(Ordering::Acquire);
    let delivered_before = DELIVERED.load(Ordering::Acquire);
    let source = *parts.source.insert(create_source(ctx, phase.kind)?);
    SOURCE.store(source, Ordering::Release);
    LIVE.store(1, Ordering::SeqCst);
    let waiter = create_thread(
        ctx,
        &mut parts.waiter,
        waiter_entry,
        WAITER_STACK,
        phase.arg,
        WAITER_CPU,
    )?;
    thread_start(waiter).map_err(|_| "stress::waiter_claimed_delete: start waiter failed")?;
    if !await_within(ENTRY_WAIT_US, || {
        WAITS_ENTERED.load(Ordering::Acquire) != entered_before
    })?
    {
        seen.starved = seen.starved.saturating_add(1);
    }
    if timing == Timing::Held
    {
        if !await_within(crate::scaled_bound(ACK_WAIT_US), || {
            DELIVERED.load(Ordering::Acquire) != delivered_before
        })?
        {
            return Err(
                "stress::waiter_claimed_delete: the waiter consumed no delivery in a held round",
            );
        }
    }
    else
    {
        // 0 to 4095 spins (a multiplicative hash of the round), so the delete
        // lands at varying points of the waiter's and sender's exchange.
        for _ in 0..(cycle.wrapping_mul(2_654_435_761) >> 20)
        {
            core::hint::spin_loop();
        }
    }
    cap_delete(waiter).map_err(|_| "stress::waiter_claimed_delete: delete of the waiter failed")?;
    parts.waiter = None;
    let entered = WAITS_ENTERED
        .load(Ordering::Acquire)
        .wrapping_sub(entered_before);
    let done = WAITS_DONE.load(Ordering::Acquire).wrapping_sub(done_before);
    match entered.wrapping_sub(done)
    {
        0 => seen.died_between = seen.died_between.saturating_add(1),
        1 => seen.died_in_wait = seen.died_in_wait.saturating_add(1),
        _ => return Err("stress::waiter_claimed_delete: the waiter's counts do not add up"),
    }
    Ok(())
}

/// Delete what remains of the round: the waiter (if its delete was not
/// reached) and then the source. A deletion ends a thread wherever it is, so
/// the waiter's stack is free for the next round even after a failed round.
fn release_round(parts: &RoundParts) -> TestResult
{
    let mut ok = true;
    for cap in [parts.waiter, parts.source].into_iter().flatten()
    {
        ok &= cap_delete(cap).is_ok();
    }
    if ok
    {
        Ok(())
    }
    else
    {
        Err("stress::waiter_claimed_delete: round teardown failed")
    }
}

/// Create one source of `kind`.
fn create_source(ctx: &TestContext, kind: Kind) -> Result<u64, &'static str>
{
    match kind
    {
        Kind::Notification => cap_create_notification(ctx.memory_base)
            .map_err(|_| "stress::waiter_claimed_delete: create notification failed"),
        Kind::EventQueue => event_queue_create(ctx.memory_base, EVENT_QUEUE_CAPACITY)
            .map_err(|_| "stress::waiter_claimed_delete: create event queue failed"),
    }
}

/// Create a thread in ktest's own `CSpace`, configured to enter `entry(arg)`
/// on stress stack `stack` and pinned to `cpu`, not yet started. The thread
/// is recorded in `slot` before anything else can fail; its handle is
/// returned.
fn create_thread(
    ctx: &TestContext,
    slot: &mut Option<u64>,
    entry: extern "C" fn(u64) -> !,
    stack: usize,
    arg: u64,
    cpu: u32,
) -> Result<u64, &'static str>
{
    let th = *slot.insert(
        cap_create_thread(ctx.memory_base, ctx.aspace_cap, ctx.cspace_cap, 0, 0, 0)
            .map_err(|_| "stress::waiter_claimed_delete: create thread failed")?,
    );
    // stress stacks 0 and 1 belong to this test's waiter and sender; stress
    // tests run sequentially, each round's waiter is deleted (and so is off
    // its CPU) before the next is created, and a phase's sender exits and is
    // deleted before the next phase's is created.
    // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through `addr_of!`.
    let top = unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), stack) }?;
    // SAFETY: the entry is an `extern "C" fn(u64) -> !` of the entry ABI, and the
    // stack is this child's own, on which no other live thread runs (`ChildStack`'s
    // rule, as noted where the stack is chosen).
    unsafe { thread_configure(th, entry as *const () as u64, top, arg) }
        .map_err(|_| "stress::waiter_claimed_delete: thread_configure failed")?;
    thread_set_affinity(th, cpu).map_err(|_| "stress::waiter_claimed_delete: pin thread failed")?;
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
        .map_err(|_| "stress::waiter_claimed_delete: system_info(ElapsedUs) failed")
}

/// Block on `source` of `kind`; returns the bits or payload delivered.
fn wait(kind: Kind, source: u64) -> Result<u64, i64>
{
    match kind
    {
        Kind::Notification => notification_wait(source),
        Kind::EventQueue => event_recv(source),
    }
}

/// Deliver [`VALUE`] to `source` of `kind`.
fn deliver(kind: Kind, source: u64) -> Result<(), i64>
{
    match kind
    {
        Kind::Notification => notification_send(source, VALUE),
        Kind::EventQueue => event_post(source, VALUE),
    }
}

/// Waiter: wait on the round's source until deleted, counting each entry
/// and classifying each result. It never leaves this loop on its own: the
/// controller deletes it.
extern "C" fn waiter_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `phase` published for this phase's children.
    let kind = unsafe { spawn::child_args::<Kind>(arg) };
    let source = SOURCE.load(Ordering::Acquire);
    loop
    {
        WAITS_ENTERED.fetch_add(1, Ordering::AcqRel);
        match wait(kind, source)
        {
            Ok(VALUE) =>
            {
                DELIVERED.fetch_add(1, Ordering::AcqRel);
            }
            other =>
            {
                #[expect(clippy::cast_sign_loss, reason = "the raw result word is only logged")]
                let word = other.unwrap_or_else(|e| e as u64);
                BAD_WAITS.record(word);
            }
        }
        WAITS_DONE.fetch_add(1, Ordering::AcqRel);
    }
}

/// Sender: until told to quit, serve each wait the round's waiter enters
/// while [`LIVE`] is set; while it is clear, spin on its own CPU.
extern "C" fn sender_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the entry `phase` published for this phase's children.
    let kind = unsafe { spawn::child_args::<Kind>(arg) };
    let mut served = 0u32;
    while QUIT.load(Ordering::Acquire) == 0
    {
        SENDER_BUSY.store(1, Ordering::SeqCst);
        if LIVE.load(Ordering::SeqCst) == 0
        {
            SENDER_BUSY.store(0, Ordering::SeqCst);
            core::hint::spin_loop();
            continue;
        }
        let entered = WAITS_ENTERED.load(Ordering::Acquire);
        if entered != served
        {
            served = entered;
            serve(kind, entered);
        }
        SENDER_BUSY.store(0, Ordering::SeqCst);
        core::hint::spin_loop();
    }
    SENDER_EXITED.store(1, Ordering::Release);
    thread_exit()
}

/// Serve the wait the waiter entered as its `entered`th: spin a varying
/// delay, so the delivery lands before, during, or after the park, then
/// deliver to the round's source. The source outlives every delivery (the
/// controller waits for [`SENDER_BUSY`] to clear before deleting it), so a
/// failed delivery is recorded as bad.
fn serve(kind: Kind, entered: u32)
{
    // 0 to 1023 spins (a multiplicative hash of the entry).
    for _ in 0..(entered.wrapping_mul(2_654_435_761) >> 22)
    {
        core::hint::spin_loop();
    }
    match deliver(kind, SOURCE.load(Ordering::Acquire))
    {
        Ok(()) =>
        {
            SENDS.fetch_add(1, Ordering::AcqRel);
        }
        Err(e) => BAD_SENDS.record_error(e),
    }
}
