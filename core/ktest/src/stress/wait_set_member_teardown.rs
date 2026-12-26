// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/wait_set_member_teardown.rs

//! Stress: delete a wait set and its member source on two CPUs at once.
//!
//! ## The hazard
//!
//! A wait-set member holds no reference on its source, so the source's
//! teardown and the set's teardown each detach the member, whichever reaches
//! the source's lock first. The set's teardown takes a ticket on the source's
//! lock under its own lock and, when queued, waits with its own released; a
//! signaller holds the source's lock and then the set's. A detach that misses
//! the other side's teardown frees the member twice or leaves it linked to a
//! freed object, and an order inversion between the two locks hangs.
//!
//! ## How this exercises it
//!
//! The controller, pinned to CPU 0, and the peer, pinned to CPU 1, share
//! ktest's own `CSpace` and Memory capability. Each of [`ROUNDS`] rounds the
//! controller creates a set of capacity 1 and a source, rotating the source's
//! kind (endpoint, notification, event queue of capacity 4) and the mode round
//! by round, so every pair of kind and mode runs `ROUNDS / 6` times. It adds
//! the source (badge: the round), signals it (nothing for an endpoint),
//! publishes the source's handle and opens the round.
//!
//! - `DELETE_BOTH`: the controller sets a go flag; the peer, which spins until
//!   it, deletes the source while the controller deletes the set.
//! - `SIGNAL_STORM` (notification and event queue only; an endpoint round in
//!   this mode runs as `DELETE_BOTH`): the peer signals the source in a loop;
//!   once it has signalled, or a bounded wait has passed, the controller
//!   deletes the set, tells the peer to stop, waits for its acknowledgement,
//!   then deletes the source.
//!
//! Accepted results: every delete returns `Ok`; every notification send
//! returns `Ok`; every event post returns `Ok` or `QueueFull`. Anything else
//! is bad.
//!
//! Required: no bad result; every round completed (a hang fails through the
//! scaled bound on the peer's acknowledgement); and the Memory capability's
//! available bytes and the `CSpace`'s populated slots are at the end what they
//! were before the first round, so neither a source nor a set leaked.
//!
//! Needs **>= 2 CPUs**.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use syscall::{
    cap_create_endpoint, cap_create_notification, cap_create_thread, cap_delete, cap_info,
    event_post, event_queue_create, notification_send, system_info, thread_configure, thread_exit,
    thread_set_affinity, thread_sleep, thread_start, wait_set_add, wait_set_create,
};
use syscall_abi::{
    CAP_INFO_CSPACE_USED, CAP_INFO_MEMORY_AVAILABLE, EXIT_VOLUNTARY, SyscallError, SystemInfoType,
};

use crate::tally::{BadTally, await_report, log_cell_u64};
use crate::{ChildStack, TestContext, TestResult, spawn};

/// This cell's log name.
const CELL: &str = "stress::wait_set_member_teardown";

/// Rounds; a multiple of 6, the pairs of kind and mode.
const ROUNDS: u32 = 192;

/// CPUs needed: one each for the controller and the peer.
const MIN_CPUS: u64 = 2;

/// The participants' CPUs.
const CONTROLLER_CPU: u32 = 0;
const PEER_CPU: u32 = 1;

/// Stress stack index of the peer.
const PEER_STACK: usize = 0;

/// Bound on the controller's wait for the peer's first signal of a storm
/// round, in microseconds; a round whose signal does not show up deletes the
/// set anyway.
const ROUND_WAIT_US: u64 = 200_000;

/// Bound on the wait for the peer to exit, in 1 ms polls.
const EXIT_POLLS: u32 = 2000;

/// The peer acknowledges a round.
const BIT_ACK: u64 = 1 << 0;

/// Source kinds, rotated by round.
const KIND_ENDPOINT: u32 = 0;
const KIND_NOTIFICATION: u32 = 1;
const KIND_QUEUE: u32 = 2;

/// Modes, rotated by round.
const MODE_DELETE_BOTH: u32 = 0;
const MODE_STORM: u32 = 1;

/// The round the controller has opened; the peer starts a round when it
/// changes.
static ROUND: AtomicU32 = AtomicU32::new(0);
/// Set by the controller, in `DELETE_BOTH`, to let the peer delete.
static GO: AtomicU32 = AtomicU32::new(0);
/// Set by the controller, in `SIGNAL_STORM`, to end the peer's loop.
static STOP: AtomicU32 = AtomicU32::new(0);
/// Set by the controller once every round is done.
static QUIT: AtomicU32 = AtomicU32::new(0);
/// Set by the peer as it exits.
static PEER_EXITED: AtomicU32 = AtomicU32::new(0);
/// The open round's source handle, kind and mode, published before it opens.
static SOURCE: AtomicU64 = AtomicU64::new(0);
static KIND: AtomicU32 = AtomicU32::new(0);
static MODE: AtomicU32 = AtomicU32::new(0);
/// Accepted signals the peer made in the open round.
static SIGNALS: AtomicU32 = AtomicU32::new(0);
/// Rounds the controller completed.
static DONE_ROUNDS: AtomicU32 = AtomicU32::new(0);
/// Results outside the accepted set.
static BAD: BadTally = BadTally::new();

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::wait_set_member_teardown: system_info(CpuCount) failed")?;
    if cpus < MIN_CPUS
    {
        crate::log("stress::wait_set_member_teardown SKIP (need 2+ CPUs)");
        return Ok(());
    }
    thread_set_affinity(ctx.thread_cap, CONTROLLER_CPU)
        .map_err(|_| "stress::wait_set_member_teardown: pin controller failed")?;
    let result = cell(ctx);
    let restore = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "stress::wait_set_member_teardown: restore controller affinity failed");
    result?;
    restore
}

/// What a round debits and fills: the Memory capability's available bytes and
/// the `CSpace`'s populated slots.
fn footprint(ctx: &TestContext) -> Result<(u64, u64), &'static str>
{
    let available = cap_info(ctx.memory_base, CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "stress::wait_set_member_teardown: cap_info(available) failed")?;
    let used = cap_info(ctx.cspace_cap, CAP_INFO_CSPACE_USED)
        .map_err(|_| "stress::wait_set_member_teardown: cap_info(used) failed")?;
    Ok((available, used))
}

/// Create the report notification and the peer, run the rounds, end the peer,
/// check the footprint, and delete everything whatever the outcome.
fn cell(ctx: &TestContext) -> TestResult
{
    for counter in [
        &ROUND,
        &GO,
        &STOP,
        &QUIT,
        &PEER_EXITED,
        &SIGNALS,
        &DONE_ROUNDS,
    ]
    {
        counter.store(0, Ordering::Release);
    }
    BAD.reset();

    let done = cap_create_notification(ctx.memory_base)
        .map_err(|_| "stress::wait_set_member_teardown: create done failed")?;
    let mut peer = None;
    let ran = start_peer(ctx, done, &mut peer).and_then(|()| {
        let before = footprint(ctx)?;
        (0..ROUNDS).try_for_each(|r| round(ctx, done, r))?;
        Ok(before)
    });
    let ended = peer.map_or(Ok(()), finish);
    let after = footprint(ctx);
    // Every delete runs, whatever an earlier one returned.
    let failed_deletes = [peer, Some(done)]
        .into_iter()
        .flatten()
        .filter(|&cap| cap_delete(cap).is_err())
        .count();
    let before = ran?;
    ended?;
    if failed_deletes != 0
    {
        return Err("stress::wait_set_member_teardown: teardown failed");
    }
    report(before, after?)
}

/// Log the tallies, then check them.
fn report(before: (u64, u64), after: (u64, u64)) -> TestResult
{
    let rounds = DONE_ROUNDS.load(Ordering::Acquire);
    log_cell_u64(CELL, " rounds=", u64::from(rounds));
    BAD.check(
        CELL,
        "stress::wait_set_member_teardown: a signal or a delete returned a result outside its \
         accepted set",
    )?;
    if rounds != ROUNDS
    {
        return Err("stress::wait_set_member_teardown: a round did not complete");
    }
    if after.0 != before.0
    {
        log_cell_u64(CELL, " available before=", before.0);
        log_cell_u64(CELL, " available after=", after.0);
        return Err("stress::wait_set_member_teardown: a source or a set was left allocated");
    }
    if after.1 != before.1
    {
        log_cell_u64(CELL, " used before=", before.1);
        log_cell_u64(CELL, " used after=", after.1);
        return Err("stress::wait_set_member_teardown: a slot was left behind");
    }
    Ok(())
}

/// Create the peer in ktest's own `CSpace` (so the source handle is the
/// controller's), configured to report on `done`, pinned to its CPU, and
/// start it. The peer is recorded in `slot` before anything else can fail.
fn start_peer(ctx: &TestContext, done: u64, slot: &mut Option<u64>) -> TestResult
{
    let th = *slot.insert(
        cap_create_thread(ctx.memory_base, ctx.aspace_cap, ctx.cspace_cap, 0, 0, 0)
            .map_err(|_| "stress::wait_set_member_teardown: create peer failed")?,
    );
    // Stress stack 0 belongs to this cell's peer; stress tests run
    // sequentially.
    // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through `addr_of!`.
    let top = unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), PEER_STACK) }?;
    // SAFETY: the entry is an `extern "C" fn(u64) -> !` of the entry ABI, and the
    // stack is this child's own, on which no other live thread runs (`ChildStack`'s
    // rule, as noted where the stack is chosen).
    unsafe { thread_configure(th, peer_entry as *const () as u64, top, done) }
        .map_err(|_| "stress::wait_set_member_teardown: thread_configure failed")?;
    thread_set_affinity(th, PEER_CPU)
        .map_err(|_| "stress::wait_set_member_teardown: pin peer failed")?;
    thread_start(th).map_err(|_| "stress::wait_set_member_teardown: start peer failed")
}

/// One round: create the set and the source, open the round, run its mode,
/// wait for the peer's acknowledgement, and delete whatever the round still
/// holds, whatever the outcome.
fn round(ctx: &TestContext, done: u64, r: u32) -> TestResult
{
    let kind = r % 3;
    // An endpoint has nothing to signal, so its storm round deletes both.
    let mode = if kind == KIND_ENDPOINT
    {
        MODE_DELETE_BOTH
    }
    else
    {
        (r / 3) % 2
    };
    // Handles: set, source; zero once deleted.
    let mut held = [0u64; 2];
    let result = round_body(ctx, done, r, kind, mode, &mut held);
    for cap in held.into_iter().filter(|&c| c != 0)
    {
        let _ = cap_delete(cap);
    }
    result?;
    DONE_ROUNDS.fetch_add(1, Ordering::AcqRel);
    Ok(())
}

/// Body of [`round`]; `held` records the handles it makes and zeroes each it
/// deletes.
fn round_body(
    ctx: &TestContext,
    done: u64,
    r: u32,
    kind: u32,
    mode: u32,
    held: &mut [u64; 2],
) -> TestResult
{
    let ws = wait_set_create(ctx.memory_base, 1)
        .map_err(|_| "stress::wait_set_member_teardown: create set failed")?;
    held[0] = ws;
    let src = match kind
    {
        KIND_ENDPOINT => cap_create_endpoint(ctx.memory_base),
        KIND_NOTIFICATION => cap_create_notification(ctx.memory_base),
        _ => event_queue_create(ctx.memory_base, 4),
    }
    .map_err(|_| "stress::wait_set_member_teardown: create source failed")?;
    held[1] = src;
    wait_set_add(ws, src, u64::from(r))
        .map_err(|_| "stress::wait_set_member_teardown: add member failed")?;
    signal(kind, src).map_err(|_| "stress::wait_set_member_teardown: the first signal failed")?;

    SOURCE.store(src, Ordering::Release);
    KIND.store(kind, Ordering::Release);
    MODE.store(mode, Ordering::Release);
    GO.store(0, Ordering::Release);
    STOP.store(0, Ordering::Release);
    SIGNALS.store(0, Ordering::Release);
    ROUND.fetch_add(1, Ordering::AcqRel);

    if mode == MODE_DELETE_BOTH
    {
        GO.store(1, Ordering::Release);
        check(cap_delete(ws));
        held[0] = 0;
    }
    else
    {
        // A round whose signal never shows up deletes the set anyway; only
        // the clock failing fails the wait.
        let _ = await_within(crate::scaled_bound(ROUND_WAIT_US), || {
            SIGNALS.load(Ordering::Acquire) != 0
        })?;
        check(cap_delete(ws));
        held[0] = 0;
        STOP.store(1, Ordering::Release);
    }
    let mut acc = 0u64;
    await_report(
        done,
        &mut acc,
        BIT_ACK,
        "stress::wait_set_member_teardown: the peer never acknowledged the round",
    )?;
    if mode == MODE_DELETE_BOTH
    {
        // The peer deleted the source.
        held[1] = 0;
    }
    else
    {
        check(cap_delete(src));
        held[1] = 0;
    }
    Ok(())
}

/// Signal `src` of `kind`: a notification send or an event post; an endpoint
/// has nothing to signal. The result is the raw syscall result.
fn signal(kind: u32, src: u64) -> Result<(), i64>
{
    match kind
    {
        KIND_NOTIFICATION => notification_send(src, 0x1),
        KIND_QUEUE => event_post(src, 0x1),
        _ => Ok(()),
    }
}

/// Record a delete that did not return `Ok` as bad.
fn check(deleted: Result<(), i64>)
{
    if let Err(e) = deleted
    {
        BAD.record_error(e);
    }
}

/// Poll `reached` until it holds, for at most `bound_us` microseconds on the
/// `ElapsedUs` clock, sleeping 1 ms between polls after the first 100 000.
/// Returns whether `reached` held in time; a clock read that fails is the
/// wait's own failure, so the wait is never unbounded.
fn await_within(bound_us: u64, mut reached: impl FnMut() -> bool) -> Result<bool, &'static str>
{
    let start = elapsed_us()?;
    let mut polls = 0u32;
    while !reached()
    {
        if elapsed_us()?.saturating_sub(start) > bound_us
        {
            return Ok(false);
        }
        if polls < 100_000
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

/// Microseconds since boot; the clock the bounded wait is measured on.
fn elapsed_us() -> Result<u64, &'static str>
{
    system_info(SystemInfoType::ElapsedUs as u64)
        .map_err(|_| "stress::wait_set_member_teardown: system_info(ElapsedUs) failed")
}

/// Set [`QUIT`], wait, bounded, for the peer to exit, and check it exited
/// voluntarily.
fn finish(peer: u64) -> TestResult
{
    QUIT.store(1, Ordering::Release);
    let reason = spawn::wait_until_exited(peer, crate::scaled_polls(EXIT_POLLS))
        .map_err(|_| "stress::wait_set_member_teardown: the peer did not exit")?;
    if reason != EXIT_VOLUNTARY || PEER_EXITED.load(Ordering::Acquire) == 0
    {
        crate::log_u64("stress::wait_set_member_teardown peer exit reason=", reason);
        return Err("stress::wait_set_member_teardown: the peer died rather than exiting");
    }
    Ok(())
}

/// Peer: for each round the controller opens, run its mode on the round's
/// source, then acknowledge on `done` (the argument); exit once told to quit.
extern "C" fn peer_entry(arg: u64) -> !
{
    let done = arg;
    let mut seen_round = 0u32;
    loop
    {
        let round = ROUND.load(Ordering::Acquire);
        if round == seen_round
        {
            if QUIT.load(Ordering::Acquire) != 0
            {
                PEER_EXITED.store(1, Ordering::Release);
                thread_exit();
            }
            core::hint::spin_loop();
            continue;
        }
        seen_round = round;
        let src = SOURCE.load(Ordering::Acquire);
        if MODE.load(Ordering::Acquire) == MODE_STORM
        {
            let kind = KIND.load(Ordering::Acquire);
            while STOP.load(Ordering::Acquire) == 0 && QUIT.load(Ordering::Acquire) == 0
            {
                classify_signal(kind, src);
            }
        }
        else
        {
            while GO.load(Ordering::Acquire) == 0 && QUIT.load(Ordering::Acquire) == 0
            {
                core::hint::spin_loop();
            }
            check(cap_delete(src));
        }
        // A child has no other channel to report on; a failed send fails the
        // controller's bounded wait for the bit.
        notification_send(done, BIT_ACK).ok();
    }
}

/// Signal `src` and tally the result: `Ok` counted, a full queue accepted,
/// anything else recorded as bad.
fn classify_signal(kind: u32, src: u64)
{
    match signal(kind, src)
    {
        Ok(()) =>
        {
            SIGNALS.fetch_add(1, Ordering::AcqRel);
        }
        Err(e) if kind == KIND_QUEUE && e == SyscallError::QueueFull as i64 =>
        {
            SIGNALS.fetch_add(1, Ordering::AcqRel);
        }
        Err(e) => BAD.record_error(e),
    }
}
