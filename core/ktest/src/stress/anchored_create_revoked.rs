// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/anchored_create_revoked.rs

//! Stress: create anchored endpoints and notifications under an anchor that a
//! revoke of its parent frees.
//!
//! ## The hazard
//!
//! `SYS_CAP_CREATE` of an endpoint or a notification with an anchor
//! carves and constructs the object first, then revalidates the anchor under
//! the derivation lock before it inserts and links the new capability
//! (`sys_cap_create` in core/kernel/src/syscall/create.rs). A `SYS_CAP_REVOKE`
//! of a capability above the anchor can free the anchor between the two. A
//! refusal there must undo the create whole: the carve given back to the Memory
//! capability, the object's lease on it dropped, no slot left in the `CSpace`.
//! A create that lands before the anchor goes links under it, and the revoke
//! frees it. Until the revoke has ended, a create that lands also pays towards it
//! (core/kernel/docs/capability-internals.md § Unfinished Revokes).
//!
//! ## How this exercises it
//!
//! The controller, pinned to CPU 0, and the creator, pinned to CPU 1, share
//! ktest's own `CSpace` and Memory capability. Each of [`ROUNDS`] rounds the
//! controller creates an endpoint, derives [`BALLAST`] capabilities from it
//! (more than two revoke batches, `MAX_REVOKE_EDITS` in the kernel) and,
//! halfway, the round's anchor, and opens the round. The creator loops anchored
//! creates under the anchor, endpoints and notifications in turn, deleting each
//! one it makes at once, until one is refused. Once the creator has made one,
//! or a bounded wait has passed, the controller revokes the endpoint until the
//! revoke ends, closes the round, waits for the creator's acknowledgement, and
//! deletes the endpoint.
//!
//! The creator stops at its first refusal, which comes either at the create's
//! first look at the anchor or at the revalidation. Only the second has
//! something to undo, and the two answer alike, so no round tells which it was.
//! Most of a create lies between the two, so among this many rounds many are of
//! the second kind.
//!
//! Accepted results, per create: `Ok`, whose capability the creator deletes (a
//! capability the revoke already freed deletes as a no-op; a failed delete is
//! bad); and `InvalidCapability`, the anchor gone. Anything else is bad.
//!
//! Required: no bad result; some create returned `Ok` and some
//! `InvalidCapability`; and the Memory capability's available bytes and the
//! `CSpace`'s populated slots come back to what they were before the first
//! round, so no refused create left a carve, a lease or a slot behind.
//!
//! Needs **≥ 2 CPUs**.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use syscall::{
    cap_create_endpoint, cap_create_endpoint_anchored, cap_create_notification,
    cap_create_notification_anchored, cap_create_thread, cap_delete, cap_derive, cap_info,
    cap_revoke_all, notification_send, system_info, thread_configure, thread_exit,
    thread_set_affinity, thread_start,
};
use syscall_abi::{
    CAP_INFO_CSPACE_USED, CAP_INFO_MEMORY_AVAILABLE, EXIT_VOLUNTARY, RIGHTS_ALL, SyscallError,
    SystemInfoType,
};

use super::await_within;
use crate::tally::{BadTally, await_report, log_cell_u64};
use crate::{ChildStack, TestContext, TestResult, spawn};

/// This cell's log name.
const CELL: &str = "stress::anchored_create_revoked";

/// Rounds; each revokes one anchor's parent under the creator.
const ROUNDS: u32 = 64;

/// Capabilities derived beside each round's anchor: more than two revoke
/// batches, so the revoke is unfinished while creates run.
const BALLAST: usize = 600;

/// CPUs needed: one each for the controller and the creator.
const MIN_CPUS: u64 = 2;

/// The participants' CPUs.
const CONTROLLER_CPU: u32 = 0;
const CREATOR_CPU: u32 = 1;

/// Stress stack index of the creator.
const CREATOR_STACK: usize = 0;

/// Bound on the controller's wait for the creator's first `Ok` of a round, in
/// microseconds; a round whose `Ok` does not show up revokes anyway.
const ROUND_WAIT_US: u64 = 200_000;

/// Bound on the wait for the reaper to free what the creates took out of an
/// unfinished revoke, in microseconds.
const SETTLE_US: u64 = 5_000_000;

/// Bound on the wait for the creator to exit, in 1 ms polls.
const EXIT_POLLS: u32 = 2000;

/// The creator acknowledges a closed round.
const BIT_CLOSED: u64 = 1 << 0;

/// The round the controller has opened; the creator starts a round when it
/// changes.
static ROUND: AtomicU32 = AtomicU32::new(0);
/// Set by the controller to close the open round.
static CLOSED: AtomicU32 = AtomicU32::new(0);
/// Set by the controller once every round is done.
static QUIT: AtomicU32 = AtomicU32::new(0);
/// Set by the creator as it exits.
static CREATOR_EXITED: AtomicU32 = AtomicU32::new(0);
/// The round's anchor, published before the round opens.
static ANCHOR: AtomicU64 = AtomicU64::new(0);
/// ktest's Memory capability, which funds every create.
static MEMORY: AtomicU64 = AtomicU64::new(0);
/// Creates that returned `Ok`, in total and in the open round.
static OKS: AtomicU32 = AtomicU32::new(0);
static ROUND_OKS: AtomicU32 = AtomicU32::new(0);
/// Creates refused with `InvalidCapability`.
static REFUSED: AtomicU32 = AtomicU32::new(0);
/// Results outside the accepted set.
static BAD: BadTally = BadTally::new();

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::anchored_create_revoked: system_info(CpuCount) failed")?;
    if cpus < MIN_CPUS
    {
        crate::log("stress::anchored_create_revoked SKIP (need 2+ CPUs)");
        return Ok(());
    }
    thread_set_affinity(ctx.thread_cap, CONTROLLER_CPU)
        .map_err(|_| "stress::anchored_create_revoked: pin controller failed")?;
    let result = cell(ctx);
    let restore = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "stress::anchored_create_revoked: restore controller affinity failed");
    result?;
    restore
}

/// What a create debits and fills: the Memory capability's available bytes
/// and the `CSpace`'s populated slots.
fn footprint(ctx: &TestContext) -> Result<(u64, u64), &'static str>
{
    let available = cap_info(ctx.memory_base, CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "stress::anchored_create_revoked: cap_info(available) failed")?;
    let used = cap_info(ctx.cspace_cap, CAP_INFO_CSPACE_USED)
        .map_err(|_| "stress::anchored_create_revoked: cap_info(used) failed")?;
    Ok((available, used))
}

/// Create the report notification and the creator, run the rounds, end the
/// creator, check the footprint, and delete everything whatever the outcome.
fn cell(ctx: &TestContext) -> TestResult
{
    for counter in [
        &ROUND,
        &CLOSED,
        &QUIT,
        &CREATOR_EXITED,
        &OKS,
        &ROUND_OKS,
        &REFUSED,
    ]
    {
        counter.store(0, Ordering::Release);
    }
    BAD.reset();
    MEMORY.store(ctx.memory_base, Ordering::Release);

    let done = cap_create_notification(ctx.memory_base)
        .map_err(|_| "stress::anchored_create_revoked: create done failed")?;
    let mut creator = None;
    let ran = start_creator(ctx, done, &mut creator).and_then(|()| {
        let before = footprint(ctx)?;
        for _ in 0..ROUNDS
        {
            round(ctx, done)?;
        }
        Ok(before)
    });
    let ended = creator.map_or(Ok(()), finish);
    let after = ran.and_then(|before| settled(ctx, before));
    // Every delete runs, whatever an earlier one returned.
    let failed_deletes = [creator, Some(done)]
        .into_iter()
        .flatten()
        .filter(|&cap| cap_delete(cap).is_err())
        .count();
    let before = ran?;
    ended?;
    if failed_deletes != 0
    {
        return Err("stress::anchored_create_revoked: teardown failed");
    }
    report(before, after?)
}

/// The footprint once it is `before` again, or at the end of the bounded wait
/// for that.
fn settled(ctx: &TestContext, before: (u64, u64)) -> Result<(u64, u64), &'static str>
{
    let _ = await_within(crate::scaled_bound(SETTLE_US), || {
        footprint(ctx).is_ok_and(|now| now == before)
    })?;
    footprint(ctx)
}

/// Log the tallies, then check them.
fn report(before: (u64, u64), after: (u64, u64)) -> TestResult
{
    let oks = OKS.load(Ordering::Acquire);
    let refused = REFUSED.load(Ordering::Acquire);
    log_cell_u64(CELL, " oks=", u64::from(oks));
    log_cell_u64(CELL, " refusals=", u64::from(refused));
    BAD.check(
        CELL,
        "stress::anchored_create_revoked: an anchored create, or the delete of its result, \
         returned a result outside its accepted set",
    )?;
    if oks == 0
    {
        return Err("stress::anchored_create_revoked: no anchored create returned Ok");
    }
    if refused == 0
    {
        return Err("stress::anchored_create_revoked: no anchored create was refused");
    }
    if after.0 != before.0
    {
        log_cell_u64(CELL, " available before=", before.0);
        log_cell_u64(CELL, " available after=", after.0);
        return Err("stress::anchored_create_revoked: a create left bytes debited");
    }
    if after.1 != before.1
    {
        log_cell_u64(CELL, " used before=", before.1);
        log_cell_u64(CELL, " used after=", after.1);
        return Err("stress::anchored_create_revoked: a create left a slot behind");
    }
    Ok(())
}

/// Create the creator in ktest's own `CSpace` (so the anchor handle is the
/// controller's), configured to report on `done`, pinned to its CPU, and
/// start it. The creator is recorded in `slot` before anything else can fail.
fn start_creator(ctx: &TestContext, done: u64, slot: &mut Option<u64>) -> TestResult
{
    let th = *slot.insert(
        cap_create_thread(ctx.memory_base, ctx.aspace_cap, ctx.cspace_cap, 0, 0, 0)
            .map_err(|_| "stress::anchored_create_revoked: create creator failed")?,
    );
    // Stress stack 0 belongs to this cell's creator; stress tests run
    // sequentially.
    // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through `addr_of!`.
    let top =
        unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), CREATOR_STACK) }?;
    // SAFETY: the entry is an `extern "C" fn(u64) -> !` of the entry ABI, and the
    // stack is this child's own, on which no other live thread runs (`ChildStack`'s
    // rule, as noted where the stack is chosen).
    unsafe { thread_configure(th, creator_entry as *const () as u64, top, done) }
        .map_err(|_| "stress::anchored_create_revoked: thread_configure failed")?;
    thread_set_affinity(th, CREATOR_CPU)
        .map_err(|_| "stress::anchored_create_revoked: pin creator failed")?;
    thread_start(th).map_err(|_| "stress::anchored_create_revoked: start creator failed")
}

/// One round: create the anchor's parent, the ballast and the anchor, open the
/// round, wait for the creator's first `Ok`, revoke the parent, close the round,
/// wait for the creator's acknowledgement, and delete the parent.
fn round(ctx: &TestContext, done: u64) -> TestResult
{
    let parent = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "stress::anchored_create_revoked: create the parent failed")?;
    let Ok(anchor) = derive_family(parent)
    else
    {
        let _ = cap_revoke_all(parent);
        let _ = cap_delete(parent);
        return Err("stress::anchored_create_revoked: derive the ballast failed");
    };
    ANCHOR.store(anchor, Ordering::Release);
    ROUND_OKS.store(0, Ordering::Release);
    CLOSED.store(0, Ordering::Release);
    ROUND.fetch_add(1, Ordering::AcqRel);
    // A round whose Ok never shows up revokes anyway; only the clock failing
    // fails the wait.
    let _ = await_within(crate::scaled_bound(ROUND_WAIT_US), || {
        ROUND_OKS.load(Ordering::Acquire) != 0
    })?;
    let revoked = cap_revoke_all(parent);
    CLOSED.store(1, Ordering::Release);
    let mut acc = 0u64;
    let acked = await_report(
        done,
        &mut acc,
        BIT_CLOSED,
        "stress::anchored_create_revoked: the creator never acknowledged the round",
    );
    let deleted = cap_delete(parent);
    revoked.map_err(|_| "stress::anchored_create_revoked: revoke failed")?;
    acked?;
    deleted.map_err(|_| "stress::anchored_create_revoked: delete the parent failed")
}

/// Derive the ballast from `parent`, and the anchor halfway through it.
fn derive_family(parent: u64) -> Result<u64, i64>
{
    for _ in 0..BALLAST / 2
    {
        cap_derive(parent, RIGHTS_ALL)?;
    }
    let anchor = cap_derive(parent, RIGHTS_ALL)?;
    for _ in 0..BALLAST / 2
    {
        cap_derive(parent, RIGHTS_ALL)?;
    }
    Ok(anchor)
}

/// Set [`QUIT`], wait, bounded, for the creator to exit, and check it exited
/// voluntarily.
fn finish(creator: u64) -> TestResult
{
    QUIT.store(1, Ordering::Release);
    let reason = spawn::wait_until_exited(creator, crate::scaled_polls(EXIT_POLLS))
        .map_err(|_| "stress::anchored_create_revoked: the creator did not exit")?;
    if reason != EXIT_VOLUNTARY || CREATOR_EXITED.load(Ordering::Acquire) == 0
    {
        crate::log_u64(
            "stress::anchored_create_revoked creator exit reason=",
            reason,
        );
        return Err("stress::anchored_create_revoked: the creator died rather than exiting");
    }
    Ok(())
}

/// Creator: for each round the controller opens, loop anchored creates under
/// the round's anchor until one is refused or the round closes, then acknowledge
/// the closed round on `done` (the argument); exit once told to quit.
extern "C" fn creator_entry(arg: u64) -> !
{
    let done = arg;
    let memory = MEMORY.load(Ordering::Acquire);
    let mut seen_round = 0u32;
    let mut turn = 0u32;
    loop
    {
        let round = ROUND.load(Ordering::Acquire);
        if round == seen_round
        {
            if QUIT.load(Ordering::Acquire) != 0
            {
                CREATOR_EXITED.store(1, Ordering::Release);
                thread_exit();
            }
            core::hint::spin_loop();
            continue;
        }
        seen_round = round;
        let anchor = ANCHOR.load(Ordering::Acquire);
        while CLOSED.load(Ordering::Acquire) == 0
        {
            turn = turn.wrapping_add(1);
            let made = if turn % 2 == 0
            {
                cap_create_endpoint_anchored(memory, anchor)
            }
            else
            {
                cap_create_notification_anchored(memory, anchor)
            };
            if !classify(made)
            {
                break;
            }
        }
        while CLOSED.load(Ordering::Acquire) == 0
        {
            core::hint::spin_loop();
        }
        // A child has no other channel to report on; a failed send fails the
        // controller's bounded wait for the bit.
        notification_send(done, BIT_CLOSED).ok();
    }
}

/// Tally one create's result, and return whether the anchor served it: `Ok`
/// counted and its capability deleted at once (one the revoke already freed
/// deletes as a no-op `Ok`, a Null slot, so any failure is a defect);
/// `InvalidCapability` counted; anything else recorded as bad.
fn classify(made: Result<u64, i64>) -> bool
{
    match made
    {
        Ok(cap) =>
        {
            OKS.fetch_add(1, Ordering::AcqRel);
            ROUND_OKS.fetch_add(1, Ordering::AcqRel);
            if let Err(e) = cap_delete(cap)
            {
                BAD.record_error(e);
            }
            return true;
        }
        Err(e) if e == SyscallError::InvalidCapability as i64 =>
        {
            REFUSED.fetch_add(1, Ordering::AcqRel);
        }
        Err(e) => BAD.record_error(e),
    }
    false
}
