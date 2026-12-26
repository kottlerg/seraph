// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/merge_tail_create.rs

//! Stress: create an object from a Memory capability while another thread
//! merges that capability into its parent.
//!
//! ## The hazard
//!
//! `SYS_CAP_CREATE` resolves its Memory capability and pins the object, and only
//! then takes the object's read lock to retype from it. A `SYS_MEMORY_MERGE`
//! that consumes the capability can run in between. A merge that left the
//! tail's bytes available let the create carve an object in a range the parent
//! owned by then, behind the parent's retype cursor, where the parent could be
//! mapped or retyped over it. The merge moves the tail's bytes to the parent
//! under the tail's write lock, so the late create finds none and fails with
//! `OutOfMemory` (core/kernel/docs/syscalls.md § `SYS_MEMORY_MERGE` (50)).
//!
//! ## How this exercises it
//!
//! The controller, pinned to CPU 0, holds a two-page piece of `memory_base`. A
//! creator, pinned to CPU 1, lives in ktest's own `CSpace`. Each of the
//! [`ROUNDS`] rounds splits the piece's upper page off, hands that tail to the
//! creator, and has the creator create a notification from it while the
//! controller merges it back. One of the two spins first, for a count that
//! sweeps from round to round, so the create meets every part of the merge.
//!
//! Exactly one of the two succeeds in a round: the merge refuses a tail with an
//! object in it (`InvalidArgument`), and a create that the merge preceded fails
//! with `InvalidCapability` (the handle was gone) or `OutOfMemory` (it was
//! resolved before the merge: the race). Anything else is recorded as bad, a
//! round in which both succeed first of all. After each round the piece is
//! whole again with both its pages available. The log gives the number of
//! rounds that ended each way; whether a round meets the race is the host's
//! scheduling, so none is required, and the kernel's host test
//! `a_retype_of_a_merged_tail_finds_nothing_to_carve` checks that outcome in
//! one order.
//!
//! Needs **≥ 2 CPUs**.

use core::sync::atomic::{AtomicI64, AtomicU32, AtomicU64, Ordering};

use syscall::{
    cap_create_notification, cap_create_thread, cap_delete, cap_info, memory_merge, memory_split,
    system_info, thread_configure, thread_exit, thread_set_affinity, thread_sleep, thread_start,
};
use syscall_abi::{
    CAP_INFO_MEMORY_AVAILABLE, CAP_INFO_MEMORY_SIZE, EXIT_VOLUNTARY, PAGE_SIZE, SyscallError,
    SystemInfoType,
};

use crate::tally::{BadTally, log_cell_u64};
use crate::{ChildStack, TestContext, TestResult, spawn};

/// This cell's log name.
const CELL: &str = "stress::merge_tail_create";

/// Rounds; each merges one tail under the creator.
const ROUNDS: u32 = 2000;

/// CPUs needed: one each for the controller and the creator.
const MIN_CPUS: u64 = 2;

/// The participants' CPUs.
const CONTROLLER_CPU: u32 = 0;
const CREATOR_CPU: u32 = 1;

/// Stress stack index of the creator.
const CREATOR_STACK: usize = 0;

/// Pages of the piece, of which the upper one is the tail.
const PIECE_PAGES: u64 = 2;

/// Steps of the sweep: the spins one side makes before its call run from 0 to
/// `SWEEP_STEPS - 1` times [`SWEEP_STRIDE`].
const SWEEP_STEPS: u32 = 64;
const SWEEP_STRIDE: u32 = 4;

/// Bound on the controller's wait for the creator's result in a round, in
/// microseconds. Applied through [`crate::scaled_bound`], which stretches it
/// past [`crate::UNSCALED_CPUS`] CPUs.
const ROUND_WAIT_US: u64 = 2_000_000;

/// Polls a bounded wait spins busily before it polls in 1 ms sleeps.
const BUSY_POLLS: u32 = 100_000;

/// Bound on the wait for the creator to exit, in 1 ms polls. Applied through
/// [`crate::scaled_polls`].
const EXIT_POLLS: u32 = 2000;

/// Set by the controller once the rounds are done; the creator exits at its
/// next wait for a round.
static QUIT: AtomicU32 = AtomicU32::new(0);
/// The round the controller has opened, from 1; the creator starts it when it
/// changes.
static ROUND: AtomicU32 = AtomicU32::new(0);
/// The round whose result the creator has stored in [`CREATED`].
static DONE: AtomicU32 = AtomicU32::new(0);
/// The open round's tail, published before the round opens.
static TAIL: AtomicU64 = AtomicU64::new(0);
/// What the creator's call returned in the round [`DONE`] names: a handle or a
/// negative error.
static CREATED: AtomicI64 = AtomicI64::new(0);
/// Results outside the accepted set (with the last such result word).
static BAD: BadTally = BadTally::new();

/// The rounds that ended each way.
#[derive(Default)]
struct Ends
{
    /// The create came first and the merge was refused.
    created: u32,
    /// The merge came first and the create found the handle gone.
    gone: u32,
    /// The merge came between the create's resolution of the handle and its
    /// retype: the race.
    raced: u32,
}

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::merge_tail_create: system_info(CpuCount) failed")?;
    if cpus < MIN_CPUS
    {
        crate::log("stress::merge_tail_create SKIP (need 2+ CPUs)");
        return Ok(());
    }
    for counter in [&QUIT, &ROUND, &DONE]
    {
        counter.store(0, Ordering::Release);
    }
    BAD.reset();
    let size = cap_info(ctx.memory_base, CAP_INFO_MEMORY_SIZE)
        .map_err(|_| "stress::merge_tail_create: cap_info(MEMORY_SIZE) failed")?;
    let piece = size
        .checked_sub(PIECE_PAGES * PAGE_SIZE)
        .and_then(|keep| memory_split(ctx.memory_base, keep).ok())
        .ok_or("stress::merge_tail_create: split the piece off memory_base failed")?;
    let ran = thread_set_affinity(ctx.thread_cap, CONTROLLER_CPU)
        .map_err(|_| "stress::merge_tail_create: pin controller failed")
        .and_then(|()| with_creator(ctx, piece));
    let restored = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "stress::merge_tail_create: restore controller affinity failed");
    // A failed round can leave an object in the piece, which then stays out of
    // `memory_base`.
    let ends = ran?;
    restored?;
    log_cell_u64(CELL, " creates first=", u64::from(ends.created));
    log_cell_u64(CELL, " merges first=", u64::from(ends.gone));
    log_cell_u64(CELL, " merges inside a create=", u64::from(ends.raced));
    memory_merge(ctx.memory_base, piece)
        .map_err(|_| "stress::merge_tail_create: merge the piece back failed")
}

/// Create the creator, run the rounds, and end it whatever they returned.
fn with_creator(ctx: &TestContext, piece: u64) -> Result<Ends, &'static str>
{
    let th = cap_create_thread(ctx.memory_base, ctx.aspace_cap, ctx.cspace_cap, 0, 0, 0)
        .map_err(|_| "stress::merge_tail_create: create the creator failed")?;
    let ran = start_creator(th).and_then(|()| {
        let mut ends = Ends::default();
        let rounds = (1..=ROUNDS).try_for_each(|n| round(piece, n, &mut ends));
        finish(th)?;
        rounds.map(|()| ends)
    });
    let deleted = cap_delete(th);
    let ends = ran?;
    deleted.map_err(|_| "stress::merge_tail_create: delete the creator failed")?;
    Ok(ends)
}

/// Configure the creator on its stack, pin it to its CPU, and start it.
fn start_creator(th: u64) -> TestResult
{
    // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through `addr_of!`.
    let top =
        unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), CREATOR_STACK) }?;
    // SAFETY: the entry is an `extern "C" fn(u64) -> !` of the entry ABI, and
    // the stack is this child's own: stress cells run one after the other, and
    // each has ended its children.
    unsafe { thread_configure(th, creator_entry as *const () as u64, top, 0) }
        .map_err(|_| "stress::merge_tail_create: thread_configure failed")?;
    thread_set_affinity(th, CREATOR_CPU)
        .map_err(|_| "stress::merge_tail_create: pin the creator failed")?;
    thread_start(th).map_err(|_| "stress::merge_tail_create: start the creator failed")
}

/// Spin before the call of round `n`, by the round's step of the sweep. The
/// creator spins in odd rounds and the controller in even ones.
fn spin_before_call(n: u32)
{
    for _ in 0..(n / 2 % SWEEP_STEPS).wrapping_mul(SWEEP_STRIDE)
    {
        core::hint::spin_loop();
    }
}

/// One round: split the tail off, open the round, merge the tail back while the
/// creator creates from it, and judge the two results. Leaves the piece whole.
fn round(piece: u64, n: u32, ends: &mut Ends) -> TestResult
{
    let tail = memory_split(piece, PAGE_SIZE)
        .map_err(|_| "stress::merge_tail_create: split the tail failed")?;
    TAIL.store(tail, Ordering::Release);
    ROUND.store(n, Ordering::Release);
    if n.is_multiple_of(2)
    {
        spin_before_call(n);
    }
    let merged = memory_merge(piece, tail);
    await_done(n)?;

    let created = CREATED.load(Ordering::Acquire);
    match (created, merged)
    {
        (handle, Err(e)) if handle >= 0 && e == SyscallError::InvalidArgument as i64 =>
        {
            ends.created = ends.created.saturating_add(1);
            cap_delete(handle.cast_unsigned())
                .map_err(|_| "stress::merge_tail_create: delete the created object failed")?;
            memory_merge(piece, tail)
                .map_err(|_| "stress::merge_tail_create: merge of the emptied tail failed")?;
        }
        (e, Ok(())) if e == SyscallError::InvalidCapability as i64 =>
        {
            ends.gone = ends.gone.saturating_add(1);
        }
        (e, Ok(())) if e == SyscallError::OutOfMemory as i64 =>
        {
            ends.raced = ends.raced.saturating_add(1);
        }
        (handle, Ok(())) if handle >= 0 =>
        {
            log_cell_u64(CELL, " failing round=", u64::from(n));
            return Err(
                "stress::merge_tail_create: an object was created in a tail its parent had \
                 absorbed",
            );
        }
        (e, _) => BAD.record_error(e),
    }
    BAD.check(
        CELL,
        "stress::merge_tail_create: a create or a merge returned a result outside its accepted set",
    )?;
    if cap_info(piece, CAP_INFO_MEMORY_AVAILABLE) != Ok(PIECE_PAGES * PAGE_SIZE)
    {
        return Err("stress::merge_tail_create: the piece's ledger is not whole after a round");
    }
    Ok(())
}

/// Wait, bounded by [`ROUND_WAIT_US`], for the creator's result of round `n`.
fn await_done(n: u32) -> TestResult
{
    let bound_us = crate::scaled_bound(ROUND_WAIT_US);
    let start = crate::elapsed_us();
    let mut polls = 0u32;
    while DONE.load(Ordering::Acquire) != n
    {
        if polls < BUSY_POLLS
        {
            polls = polls.saturating_add(1);
            core::hint::spin_loop();
            continue;
        }
        if crate::elapsed_us().saturating_sub(start) > bound_us
        {
            return Err("stress::merge_tail_create: the creator did not answer a round");
        }
        let _ = thread_sleep(1);
    }
    Ok(())
}

/// Set [`QUIT`], wait, bounded, for the creator to exit, and check that it
/// exited voluntarily.
fn finish(creator: u64) -> TestResult
{
    QUIT.store(1, Ordering::Release);
    let reason = spawn::wait_until_exited(creator, crate::scaled_polls(EXIT_POLLS))
        .map_err(|_| "stress::merge_tail_create: the creator did not exit")?;
    if reason != EXIT_VOLUNTARY
    {
        log_cell_u64(CELL, " creator exit reason=", reason);
        return Err("stress::merge_tail_create: the creator died rather than exiting");
    }
    Ok(())
}

/// Creator: in each round the controller opens, create a notification from the
/// round's tail and store the result; exit once told to quit.
extern "C" fn creator_entry(_arg: u64) -> !
{
    let mut seen = 0u32;
    loop
    {
        let n = ROUND.load(Ordering::Acquire);
        if n == seen
        {
            if QUIT.load(Ordering::Acquire) != 0
            {
                thread_exit();
            }
            core::hint::spin_loop();
            continue;
        }
        seen = n;
        let tail = TAIL.load(Ordering::Acquire);
        if !n.is_multiple_of(2)
        {
            spin_before_call(n);
        }
        let created = cap_create_notification(tail).map_or_else(|e| e, u64::cast_signed);
        CREATED.store(created, Ordering::Release);
        DONE.store(n, Ordering::Release);
    }
}
