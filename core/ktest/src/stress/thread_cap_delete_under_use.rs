// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/thread_cap_delete_under_use.rs

//! Stress: free a thread through its last capability, by a delete or by a
//! revoke followed by a delete, while another thread is inside a syscall that
//! resolved that capability and works on the thread.
//!
//! ## The hazard
//!
//! A syscall resolves its capability handles once, at entry, and then works on
//! the object the slot named for the rest of its body. `SYS_THREAD_POST_UPCALL`
//! records the upcall in the target under its `sched_lock` and prods the CPU
//! running it; `SYS_THREAD_READ_REGS` and `SYS_THREAD_WRITE_REGS` copy the
//! target's frame while holding it still (`sched::with_held_frame`);
//! `SYS_THREAD_SET_AFFINITY` writes the target's affinity and may migrate it;
//! and `SYS_THREAD_SET_FAULT_HANDLER` swaps the target's binding and releases
//! the old endpoint's reference. A sibling's delete of the target's last Thread
//! capability, or a foreign holder's revoke of an ancestor followed by the
//! delete of that ancestor (the kill-process pattern), frees the TCB when the
//! last reference goes. A lookup that took no reference left each of these
//! bodies working on a TCB the free could reclaim under it: a kernel read, and
//! for the register write and the binding swap a kernel write, through freed
//! memory (#502). The lookup now pins the object it resolves for the syscall
//! (`syscall::lookup_cap`, `PinnedCap`;
//! core/kernel/docs/capability-internals.md § Kernel Object Reference
//! Counting), so the free completes only once the syscall drops its pin.
//!
//! ## How this exercises it
//!
//! Two phases, one per way of freeing: a delete of the target's only
//! capability, then a revoke of the original capability (which removes the
//! derived copy the caller uses) immediately followed by the delete of that
//! original. Each phase runs a long-lived caller, pinned to CPU 1, and the
//! controller, pinned to CPU 0; both live in ktest's own `CSpace`, so the
//! controller's delete is the target's last reference. The controller runs
//! [`CYCLES`] rounds.
//! Each round creates a fresh target, pinned to CPU 2, publishes the handle the
//! caller is to use (the target's own cap, or a copy derived from it in the
//! revoke phase), and opens the round. The caller loops over one group of calls
//! through that handle until a call finds it gone: set the target's affinity;
//! bind the target's fault handler, every class, to an endpoint nothing
//! receives on; work on its registers; unbind the handler. In most rounds the
//! target runs, spinning in user mode, and the register work is an upcall
//! posted to it, whose delivery suspends it, queued on that endpoint, and a
//! read of its registers, retried while the delivery has not suspended it; the
//! unbind drops the upcall and lets the target run on. In the rounds aimed at
//! the register write the target is never started, the state a write reaches
//! its frame in without a handler's receive, and the register work is a write
//! of its first frame. The caller flags the call it is inside. The controller
//! aims each round at one of the six calls in turn: it waits, bounded by
//! [`ROUND_WAIT_US`], until the caller flags that call (a round whose aim never
//! shows up proceeds anyway), spins a varying few hundred iterations, notes
//! which call the caller is inside, and frees the target.
//!
//! In a round aimed at a register call ([`HELD`]) the caller flags that call
//! only once it has returned `Ok`, then repeats it, flagged throughout, until
//! it finds the handle gone. The free so always lands among calls that copy the
//! frame, and never before one has, however fast the controller, the caller and
//! the target's CPU run against each other. The controller waits longer for
//! that flag, up to [`HELD_WAIT_US`], and a round without it fails the cell.
//! The caller reports the round's handle gone once a call has returned
//! `InvalidCapability`; the controller waits for that report, bounded. The
//! caller's syscall can hold the last reference, and the reaper then stops and
//! frees the target some time after the caller saw the handle go, the target
//! running on until then. So the controller also waits, bounded, until
//! `memory_base` has the target's bytes back, before the next round's target
//! starts on a stack.
//!
//! Accepted results, per call (anything else is recorded as bad):
//! - every call: `InvalidCapability` once the handle is gone, which ends the
//!   caller's round;
//! - set affinity, bind, unbind: `Ok`;
//! - write registers: `Ok`;
//! - post: `Ok`, or `QueueFull` while an earlier group's upcall is still
//!   pending on the target;
//! - read registers: `Ok`, or, in a round not aimed at the read, `InvalidState`
//!   when the upcall's delivery has not suspended the target within the retries.
//!
//! Required, per phase: no bad result; the caller saw every round's handle
//! go; the post, the register read, and the register write each returned
//! `Ok` in some round (the calls reached their bodies); and every free of a
//! round aimed at a register call was issued while the caller was flagged
//! inside that call (the race armed). The rounds aimed at the register calls
//! meet each of these by their order alone: a read that returned `Ok` follows a
//! post that did, since the round's target is new. The flag is set just before
//! the syscall and cleared after it returns, so a free noted inside a call
//! landed during, or just around, that call's kernel body. The kernel's debug
//! assertions (a freed TCB's magic word, the scheduler's link and park
//! tripwires, the refcount underflow check) are the tripwires for a call that
//! touches the freed target; the cell itself cannot see a read of freed memory
//! that happens to find plausible contents.
//!
//! Required at the end of each round and of each phase: `memory_base` has every
//! byte back, so each target and each caller was freed, and the next round,
//! phase or cell measures the memory from a settled value.
//!
//! Needs **≥ 3 CPUs**.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use syscall::{
    RIGHTS_ALL, cap_create_endpoint, cap_create_notification, cap_create_thread, cap_delete,
    cap_derive, cap_info, cap_revoke_all, notification_send, system_info, thread_configure,
    thread_exit, thread_post_upcall, thread_read_regs, thread_set_affinity,
    thread_set_fault_handler, thread_sleep, thread_start,
};
use syscall_abi::{
    CAP_INFO_MEMORY_AVAILABLE, EXIT_VOLUNTARY, FAULT_CLASS_ALL, SyscallError, SystemInfoType,
    UPCALL_ANY_INSTRUCTION,
};

use crate::tally::{BadTally, await_report, log_cell_u64};
use crate::{ChildStack, TestContext, TestResult, spawn};

/// This cell's log name.
const CELL: &str = "stress::thread_cap_delete_under_use";

/// Rounds per phase; each frees one target under the caller.
const CYCLES: u32 = 200;

/// CPUs needed: one each for the controller, the caller, and the target.
const MIN_CPUS: u64 = 3;

/// The participants' CPUs.
const CONTROLLER_CPU: u32 = 0;
const CALLER_CPU: u32 = 1;
const TARGET_CPU: u32 = 2;

/// Stress stack indices: the caller's, and the two the targets alternate
/// between.
const CALLER_STACK: usize = 0;
const TARGET_STACKS: [usize; 2] = [1, 2];

/// Bound on the controller's wait for the caller to flag the round's aim, in
/// microseconds. A round whose aim does not show up within it frees the
/// target anyway. Applied through [`crate::scaled_bound`], which stretches it
/// past [`crate::UNSCALED_CPUS`] CPUs.
const ROUND_WAIT_US: u64 = 200_000;

/// Bound on that wait in a round aimed at a [`HELD`] call, whose flag shows as
/// soon as the call has returned `Ok`, in microseconds, applied the same way. A
/// round in which it runs out fails the cell.
const HELD_WAIT_US: u64 = 5_000_000;

/// Polls a bounded wait spins busily before it polls in 1 ms sleeps.
const BUSY_POLLS: u32 = 100_000;

/// Register reads the caller makes, at most, before a posted upcall's delivery
/// has suspended the target, in a round not aimed at the read; in one aimed at
/// it only the free ends the retries.
const READ_TRIES: u32 = 10_000;

/// Bound on the wait for the caller to exit, in 1 ms polls.
const EXIT_POLLS: u32 = 2000;

/// Bound on each wait for the reaper to free a round's target, or what a phase
/// took, in 1 ms polls, in [`crate::scaled_polls`] units.
const MEMORY_POLLS: u32 = 5000;

/// Register buffer size; holds the arch `TrapFrame`
/// (`crate::arch::TRAP_FRAME_BYTES`) on every architecture, as the guard
/// below checks.
const REGS_BUF: usize = 512;
const _: () = assert!(REGS_BUF as u64 >= crate::arch::TRAP_FRAME_BYTES);

/// The caller reports the round's handle gone.
const BIT_VANISHED: u64 = 1 << 0;

/// The calls of the caller's group, as flagged in [`IN_CALL`]; `NONE` is no
/// call. The controller aims round `n` at `FIRST + n % CALLS`; the target of a
/// round aimed at [`WRITE_REGS`] is never started.
const NONE: u32 = 0;
const AFFINITY: u32 = 1;
const BIND: u32 = 2;
const POST: u32 = 3;
const READ_REGS: u32 = 4;
const WRITE_REGS: u32 = 5;
const UNBIND: u32 = 6;
const FIRST: u32 = AFFINITY;
const CALLS: u32 = 6;

/// The register calls: in a round aimed at one, the caller holds its flag from
/// the call's first `Ok` until the handle is gone.
const HELD: [u32; 2] = [READ_REGS, WRITE_REGS];

/// One entry per call flag value, `NONE` included.
const FLAGS: usize = CALLS as usize + 1;

/// Log suffixes, by call flag value: the call's `Ok` results, and the frees
/// issued while the caller was inside it (`NONE`: outside any call).
const OK_LABELS: [&str; FLAGS] = [
    "",
    " affinity oks=",
    " bind oks=",
    " post oks=",
    " read_regs oks=",
    " write_regs oks=",
    " unbind oks=",
];
const LANDED_LABELS: [&str; FLAGS] = [
    " frees outside a call=",
    " frees inside affinity=",
    " frees inside bind=",
    " frees inside post=",
    " frees inside read_regs=",
    " frees inside write_regs=",
    " frees inside unbind=",
];

/// Set by the controller once a phase's rounds are done; the caller exits at
/// its next wait for a round.
static QUIT: AtomicU32 = AtomicU32::new(0);
/// Set by the caller as it exits.
static CALLER_EXITED: AtomicU32 = AtomicU32::new(0);
/// The round the controller has opened; the caller starts a round when it
/// changes.
static ROUND: AtomicU32 = AtomicU32::new(0);
/// The handle the caller uses in the open round, published before the round
/// opens.
static HANDLE: AtomicU64 = AtomicU64::new(0);
/// The call the open round is aimed at (one of the call constants); published
/// with the handle.
static AIM: AtomicU32 = AtomicU32::new(NONE);
/// The top of the first target stack, which the caller's register writes name.
static TARGET_TOP: AtomicU64 = AtomicU64::new(0);
/// The phase's endpoint, which the caller binds as the target's fault
/// handler.
static ENDPOINT: AtomicU64 = AtomicU64::new(0);
/// The call the caller is inside (one of the call constants), or `NONE`.
static IN_CALL: AtomicU32 = AtomicU32::new(NONE);
/// Per call, the results that returned `Ok`.
static OKS: [AtomicU32; FLAGS] = [const { AtomicU32::new(0) }; FLAGS];
/// Rounds whose handle the caller saw gone.
static VANISHED_ROUNDS: AtomicU32 = AtomicU32::new(0);
/// Results outside the accepted set (with the last such result word).
static BAD: BadTally = BadTally::new();

/// How a phase frees the target.
#[derive(Clone, Copy)]
enum Free
{
    /// Delete the target's only capability, the one the caller uses.
    Delete,
    /// Revoke the target's original capability, which removes the copy
    /// derived from it that the caller uses, then delete the original.
    RevokeThenDelete,
}

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::thread_cap_delete_under_use: system_info(CpuCount) failed")?;
    if cpus < MIN_CPUS
    {
        crate::log("stress::thread_cap_delete_under_use SKIP (need 3+ CPUs)");
        return Ok(());
    }
    thread_set_affinity(ctx.thread_cap, CONTROLLER_CPU)
        .map_err(|_| "stress::thread_cap_delete_under_use: pin controller failed")?;
    let result = phases(ctx);
    let restore = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "stress::thread_cap_delete_under_use: restore controller affinity failed");
    result?;
    restore
}

/// Run `step`, and wait until every byte of `memory_base` it took is back,
/// also after a failed step, whose threads may run on a stress stack until
/// then. The step's own failure comes first.
fn settled<T>(
    ctx: &TestContext,
    step: impl FnOnce() -> Result<T, &'static str>,
) -> Result<T, &'static str>
{
    let before = cap_info(ctx.memory_base, CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "stress::thread_cap_delete_under_use: cap_info(MEMORY_AVAILABLE) failed")?;
    let result = step();
    let returned =
        spawn::wait_memory_baseline(ctx.memory_base, before, crate::scaled_polls(MEMORY_POLLS))
            .map_err(
                |_| "stress::thread_cap_delete_under_use: the memory of a thread did not return",
            );
    let value = result?;
    returned.map(|()| value)
}

/// Run one phase of [`CYCLES`] rounds per way of freeing, and check each.
fn phases(ctx: &TestContext) -> TestResult
{
    for (free, name) in [
        (
            Free::Delete,
            "stress::thread_cap_delete_under_use phase delete",
        ),
        (
            Free::RevokeThenDelete,
            "stress::thread_cap_delete_under_use phase revoke",
        ),
    ]
    {
        crate::log(name);
        let landed = settled(ctx, || phase(ctx, free))?;
        report(&landed)?;
    }
    Ok(())
}

/// Log a phase's tallies, then check them: no bad result, every round's
/// handle seen gone, and the post and the register calls reached their bodies.
fn report(landed: &[u32; FLAGS]) -> TestResult
{
    for (label, oks) in OK_LABELS
        .iter()
        .zip(&OKS)
        .skip(FIRST as usize)
        .take(CALLS as usize)
    {
        log_cell_u64(CELL, label, u64::from(oks.load(Ordering::Acquire)));
    }
    for (label, &count) in LANDED_LABELS.iter().zip(landed)
    {
        log_cell_u64(CELL, label, u64::from(count));
    }
    let vanished = VANISHED_ROUNDS.load(Ordering::Acquire);
    log_cell_u64(CELL, " vanished rounds=", u64::from(vanished));
    BAD.check(
        CELL,
        "stress::thread_cap_delete_under_use: a call through the handle returned a result \
         outside its accepted set",
    )?;
    if vanished != CYCLES
    {
        return Err("stress::thread_cap_delete_under_use: the caller missed a round's free");
    }
    for call in [POST, READ_REGS, WRITE_REGS]
    {
        let oks = OKS
            .get(call as usize)
            .ok_or("stress::thread_cap_delete_under_use: call index out of range")?;
        if oks.load(Ordering::Acquire) == 0
        {
            return Err(
                "stress::thread_cap_delete_under_use: the post or a register call never \
                 returned Ok",
            );
        }
    }
    Ok(())
}

/// One phase: create the endpoint, the report notification, and the caller,
/// run the rounds, end the caller, and delete everything whatever the
/// outcome. Returns, per call flag, the frees issued while the caller was
/// inside that call (`NONE`: outside any).
fn phase(ctx: &TestContext, free: Free) -> Result<[u32; FLAGS], &'static str>
{
    for counter in [&QUIT, &CALLER_EXITED, &ROUND, &IN_CALL, &VANISHED_ROUNDS]
    {
        counter.store(0, Ordering::Release);
    }
    HANDLE.store(0, Ordering::Release);
    for counter in &OKS
    {
        counter.store(0, Ordering::Release);
    }
    BAD.reset();
    let [first_stack, _] = TARGET_STACKS;
    // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through `addr_of!`.
    let top =
        unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), first_stack) }?;
    TARGET_TOP.store(top, Ordering::Release);

    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "stress::thread_cap_delete_under_use: create endpoint failed")?;
    ENDPOINT.store(ep, Ordering::Release);
    let Ok(done) = cap_create_notification(ctx.memory_base)
    else
    {
        let _ = cap_delete(ep);
        return Err("stress::thread_cap_delete_under_use: create done failed");
    };
    let mut caller = None;
    let mut landed = [0u32; FLAGS];
    let ran = start_caller(ctx, done, &mut caller).and_then(|()| {
        (0..CYCLES)
            .try_for_each(|cycle| settled(ctx, || round(ctx, free, cycle, done, &mut landed)))
    });
    let ended = caller.map_or(Ok(()), finish);
    // Every delete runs, whatever an earlier one returned.
    let failed_deletes = [caller, Some(done), Some(ep)]
        .into_iter()
        .flatten()
        .filter(|&cap| cap_delete(cap).is_err())
        .count();
    let released = failed_deletes == 0;
    ran?;
    ended?;
    if !released
    {
        return Err("stress::thread_cap_delete_under_use: teardown failed");
    }
    Ok(landed)
}

/// Create the caller in ktest's own `CSpace` (so the handles it uses are the
/// controller's), configured to report on `done`, pinned to its CPU, and
/// start it. The caller is recorded in `slot` before anything else can fail.
fn start_caller(ctx: &TestContext, done: u64, slot: &mut Option<u64>) -> TestResult
{
    let th = create_thread(ctx, slot, caller_entry, CALLER_STACK, CALLER_CPU, done)?;
    thread_start(th).map_err(|_| "stress::thread_cap_delete_under_use: start caller failed")
}

/// Create a thread in ktest's own `CSpace`, configured to enter `entry(arg)`
/// on stress stack `stack` and pinned to `cpu`, not yet started. It is
/// recorded in `slot` before anything else can fail; its handle is returned.
fn create_thread(
    ctx: &TestContext,
    slot: &mut Option<u64>,
    entry: extern "C" fn(u64) -> !,
    stack: usize,
    cpu: u32,
    arg: u64,
) -> Result<u64, &'static str>
{
    let th = *slot.insert(
        cap_create_thread(ctx.memory_base, ctx.aspace_cap, ctx.cspace_cap, 0, 0, 0)
            .map_err(|_| "stress::thread_cap_delete_under_use: create thread failed")?,
    );
    // stress stacks 0 to 2 belong to this test: 0 to the caller, 1
    // and 2 to the targets, which alternate between them. Stress tests run
    // sequentially. Each round ends once `memory_base` has the target's bytes
    // back (`settled`), which the free returns after it has stopped the target,
    // so no target's stack is in use when the next one starts; the caller's is
    // reused only by the next phase's caller, after this one has exited.
    // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through `addr_of!`.
    let top = unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), stack) }?;
    // SAFETY: the entry is an `extern "C" fn(u64) -> !` of the entry ABI, and the
    // stack is this child's own, on which no other live thread runs (`ChildStack`'s
    // rule, as noted where the stack is chosen).
    unsafe { thread_configure(th, entry as *const () as u64, top, arg) }
        .map_err(|_| "stress::thread_cap_delete_under_use: thread_configure failed")?;
    thread_set_affinity(th, cpu)
        .map_err(|_| "stress::thread_cap_delete_under_use: pin thread failed")?;
    Ok(th)
}

/// One round: create a target, publish the handle the caller uses, open the
/// round, wait for the caller to flag the round's aim, free the target, and
/// wait for the caller's report that the handle is gone. Tallies, in
/// `landed`, which call the caller was flagged inside when the free was
/// issued, and fails a round aimed at a [`HELD`] call whose free was not issued
/// inside it.
fn round(
    ctx: &TestContext,
    free: Free,
    cycle: u32,
    done: u64,
    landed: &mut [u32; FLAGS],
) -> TestResult
{
    let mut target = None;
    let stack = TARGET_STACKS
        .get((cycle & 1) as usize)
        .copied()
        .ok_or("stress::thread_cap_delete_under_use: target stack index out of range")?;
    let aim = FIRST.saturating_add(cycle % CALLS);
    let runs = aim != WRITE_REGS;
    let created =
        create_thread(ctx, &mut target, target_entry, stack, TARGET_CPU, 0).and_then(|th| {
            if runs
            {
                thread_start(th)
                    .map_err(|_| "stress::thread_cap_delete_under_use: start target failed")?;
            }
            match free
            {
                Free::Delete => Ok((th, th)),
                Free::RevokeThenDelete => cap_derive(th, RIGHTS_ALL)
                    .map(|copy| (th, copy))
                    .map_err(|_| "stress::thread_cap_delete_under_use: derive copy failed"),
            }
        });
    let (original, handle) = match created
    {
        Ok(pair) => pair,
        Err(e) =>
        {
            if let Some(th) = target
            {
                // A copy, if derived, goes with the revoke.
                let _ = cap_revoke_all(th);
                let _ = cap_delete(th);
            }
            return Err(e);
        }
    };

    HANDLE.store(handle, Ordering::Release);
    AIM.store(aim, Ordering::Release);
    ROUND.fetch_add(1, Ordering::AcqRel);
    let held = HELD.contains(&aim);
    let bound_us = if held { HELD_WAIT_US } else { ROUND_WAIT_US };
    // A round whose aim never shows up frees the target anyway, which also ends
    // a held call's retries; only the clock failing fails the wait.
    let _ = await_within(crate::scaled_bound(bound_us), || {
        IN_CALL.load(Ordering::Acquire) == aim
    })?;
    // 0 to 255 spins (a multiplicative hash of the round), so the free lands
    // at varying points of the aimed call.
    for _ in 0..(cycle.wrapping_mul(2_654_435_761) >> 24)
    {
        core::hint::spin_loop();
    }
    let inside = IN_CALL.load(Ordering::Acquire);
    let freed = match free
    {
        Free::Delete => cap_delete(original),
        Free::RevokeThenDelete => cap_revoke_all(original).and_then(|()| cap_delete(original)),
    };
    if freed.is_err()
    {
        // Best effort: the caller is still using the handle, and the phase's
        // teardown deletes the caller next.
        let _ = cap_revoke_all(original);
        let _ = cap_delete(original);
        return Err("stress::thread_cap_delete_under_use: freeing the target failed");
    }
    let last = landed.len().saturating_sub(1);
    let slot = landed
        .get_mut((inside as usize).min(last))
        .ok_or("stress::thread_cap_delete_under_use: landed index out of range")?;
    *slot = slot.saturating_add(1);

    let mut acc = 0u64;
    await_report(
        done,
        &mut acc,
        BIT_VANISHED,
        "stress::thread_cap_delete_under_use: the caller never reported the handle gone",
    )?;
    if held && inside != aim
    {
        return Err(
            "stress::thread_cap_delete_under_use: a register call did not return Ok before its \
             round's free",
        );
    }
    Ok(())
}

/// Poll `reached` until it holds, for at most `bound_us` microseconds on the
/// `ElapsedUs` clock. The first [`BUSY_POLLS`] polls are busy; later ones
/// sleep 1 ms. Returns whether `reached` held in time; a clock read that
/// fails is the wait's own failure, so the wait is never unbounded.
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
        .map_err(|_| "stress::thread_cap_delete_under_use: system_info(ElapsedUs) failed")
}

/// Set [`QUIT`], wait, bounded, for the caller to exit, and check it exited
/// voluntarily.
fn finish(caller: u64) -> TestResult
{
    QUIT.store(1, Ordering::Release);
    let reason = spawn::wait_until_exited(caller, crate::scaled_polls(EXIT_POLLS))
        .map_err(|_| "stress::thread_cap_delete_under_use: the caller did not exit")?;
    if reason != EXIT_VOLUNTARY || CALLER_EXITED.load(Ordering::Acquire) == 0
    {
        crate::log_u64(
            "stress::thread_cap_delete_under_use caller exit reason=",
            reason,
        );
        return Err("stress::thread_cap_delete_under_use: the caller died rather than exiting");
    }
    Ok(())
}

/// Caller: for each round the controller opens, run call groups through the
/// round's handle until a call finds it gone, then report that on `done`
/// (the argument); exit once told to quit.
extern "C" fn caller_entry(arg: u64) -> !
{
    let done = arg;
    let mut regs = [0u8; REGS_BUF];
    let mut seen_round = 0u32;
    loop
    {
        let round = ROUND.load(Ordering::Acquire);
        if round == seen_round
        {
            if QUIT.load(Ordering::Acquire) != 0
            {
                CALLER_EXITED.store(1, Ordering::Release);
                thread_exit();
            }
            core::hint::spin_loop();
            continue;
        }
        seen_round = round;
        let handle = HANDLE.load(Ordering::Acquire);
        while group(handle, &mut regs)
        {}
        VANISHED_ROUNDS.fetch_add(1, Ordering::AcqRel);
        // A child has no other channel to report on; a failed send fails the
        // controller's bounded wait for the bit.
        notification_send(done, BIT_VANISHED).ok();
    }
}

/// Run one group of calls through `handle`, the open round's; returns `false`
/// once a call has found the handle gone.
fn group(handle: u64, regs: &mut [u8; REGS_BUF]) -> bool
{
    let ep = ENDPOINT.load(Ordering::Acquire);
    if call(AFFINITY, None, || {
        thread_set_affinity(handle, TARGET_CPU).map(|()| 0)
    })
    .is_err()
        || call(BIND, None, || {
            thread_set_fault_handler(handle, ep, FAULT_CLASS_ALL).map(|()| 0)
        })
        .is_err()
        || !(if AIM.load(Ordering::Acquire) == WRITE_REGS
        {
            write_first_frame(handle)
        }
        else
        {
            post_and_read(handle, regs)
        })
    {
        return false;
    }
    // A suspended target delivers its upcall again when it next runs, and drops
    // it if it finds no binding.
    call(UNBIND, None, || {
        thread_set_fault_handler(handle, 0, FAULT_CLASS_ALL).map(|()| 0)
    })
    .is_ok()
}

/// Post an upcall to the running target and read its registers once the
/// delivery suspends it; returns `false` once a call has found the handle gone.
fn post_and_read(handle: u64, regs: &mut [u8; REGS_BUF]) -> bool
{
    call(POST, Some(SyscallError::QueueFull as i64), || {
        thread_post_upcall(handle, 0, UPCALL_ANY_INSTRUCTION).map(|()| 0)
    })
    .is_ok()
        && call(READ_REGS, Some(SyscallError::InvalidState as i64), || {
            read_suspended(handle, regs)
        })
        .is_ok()
}

/// Write the first frame of the target, which is never started; returns
/// `false` once the call has found the handle gone.
fn write_first_frame(handle: u64) -> bool
{
    let top = TARGET_TOP.load(Ordering::Acquire);
    call(WRITE_REGS, None, || {
        // SAFETY: the entry is an `extern "C" fn(u64) -> !` of the entry ABI,
        // and the target is never started, so no thread runs on `top`, a
        // stack this test's targets own.
        unsafe { thread_configure(handle, target_entry as *const () as u64, top, 0) }.map(|()| 0)
    })
    .is_ok()
}

/// Read the target's register frame, retried while the target runs on
/// (`InvalidState`), at most [`READ_TRIES`] reads, or, in a round aimed at the
/// read, until the free; the bytes read.
fn read_suspended(handle: u64, regs: &mut [u8; REGS_BUF]) -> Result<u64, i64>
{
    let refused = Err(SyscallError::InvalidState as i64);
    let aimed = AIM.load(Ordering::Acquire) == READ_REGS;
    let mut tries = 0u32;
    loop
    {
        let read = thread_read_regs(handle, 0, regs).map(|r| r.copied);
        tries = tries.saturating_add(1);
        if read != refused || (!aimed && tries >= READ_TRIES)
        {
            return read;
        }
    }
}

/// A call found the handle gone (`InvalidCapability`).
struct HandleGone;

/// Issue one call of kind `kind`, flagged in [`IN_CALL`] for its span. A
/// [`HELD`] call the round is aimed at is issued unflagged first and, once it
/// has returned `Ok`, again and again under one flag until it does not. Classify
/// the last result: `Ok` is tallied and returned as `Ok(Some(value))`;
/// the call's own `refusal`, if any, is `Ok(None)`; `InvalidCapability`
/// (the handle is gone) is `Err(HandleGone)`; anything else is recorded as bad and
/// returned as `Ok(None)`, so the group goes on.
fn call(
    kind: u32,
    refusal: Option<i64>,
    mut issue: impl FnMut() -> Result<u64, i64>,
) -> Result<Option<u64>, HandleGone>
{
    let hold = HELD.contains(&kind) && AIM.load(Ordering::Acquire) == kind;
    IN_CALL.store(if hold { NONE } else { kind }, Ordering::Release);
    let mut result = issue();
    while hold && result.is_ok()
    {
        count_ok(kind);
        IN_CALL.store(kind, Ordering::Release);
        result = issue();
    }
    IN_CALL.store(NONE, Ordering::Release);
    match result
    {
        Ok(value) =>
        {
            count_ok(kind);
            Ok(Some(value))
        }
        Err(e) if e == SyscallError::InvalidCapability as i64 => Err(HandleGone),
        Err(e) if Some(e) == refusal => Ok(None),
        Err(e) =>
        {
            BAD.record_error(e);
            Ok(None)
        }
    }
}

/// Tally one `Ok` of the call `kind`.
fn count_ok(kind: u32)
{
    match OKS.get(kind as usize)
    {
        Some(oks) =>
        {
            oks.fetch_add(1, Ordering::AcqRel);
        }
        None => BAD.record(u64::from(kind)),
    }
}

/// Target: spin in user mode until freed. It makes no syscall, so its upcalls
/// are all delivered between two of its instructions.
extern "C" fn target_entry(_arg: u64) -> !
{
    loop
    {
        core::hint::spin_loop();
    }
}
