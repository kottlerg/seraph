// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/anchored_create_pinned.rs

//! Stress: create anchored endpoints and notifications under an anchor that a
//! revoke of more than one batch has pinned.
//!
//! ## The hazard
//!
//! `SYS_CAP_CREATE` of an endpoint or a notification with an anchor
//! carves and constructs the object first, then revalidates the anchor under
//! the derivation lock before it inserts and links the new capability
//! (`sys_cap_create` in core/kernel/src/syscall/create.rs). A `SYS_CAP_REVOKE`
//! whose subtree needs more than one batch pins its root between batches, and
//! an anchor pinned so is refused with `InvalidState`, as a `SYS_CAP_DERIVE`
//! source is. A refusal there must undo the create whole: the carve given back
//! to the Memory capability, the object's lease on it dropped, no slot left in
//! the `CSpace`. A create that lands before the pin links under the anchor, and
//! the revoke frees it.
//!
//! ## How this exercises it
//!
//! The controller, pinned to CPU 0, and the creator, pinned to CPU 1, share
//! ktest's own `CSpace` and Memory capability. Each of [`ROUNDS`] rounds the
//! controller creates an endpoint, creates [`BALLAST`] objects anchored under
//! it (more than two revoke batches, `MAX_REVOKE_EDITS` in the kernel),
//! publishes it as the round's anchor and opens the round. The revoke frees
//! each batch's objects before the next batch, outside the derivation lock and
//! with the anchor still pinned, so a create can meet the pin for much of the
//! revoke; capabilities derived from the anchor would leave nothing to free,
//! and the lock free for an instant between batches. The creator loops anchored
//! creates under it, endpoints and notifications in turn, deleting each one it
//! makes at once. Once the creator has made one, or a bounded wait has passed,
//! the controller revokes the anchor, closes the round, waits for the
//! creator's acknowledgement, and deletes the anchor.
//!
//! The host decides whether a create runs inside a revoke, so while none has
//! been refused, more rounds run after the fixed ones, up to
//! [`super::MAX_EXTRA_ROUNDS`]. A host that runs the two guest CPUs on one of
//! its own needs only to turn from the controller to the creator while the
//! revoke frees a batch.
//!
//! Accepted results, per create: `Ok`, whose capability the creator deletes (a
//! capability the revoke already freed deletes as a no-op; a failed delete is
//! bad); and `InvalidState`, the anchor pinned. Anything else is bad.
//!
//! Required: no bad result; some create returned `Ok` and some
//! `InvalidState` (the race armed); and the Memory capability's available
//! bytes and the `CSpace`'s populated slots are at the end what they were
//! before the first round, so no refused create left a carve, a lease or a
//! slot behind. When no create was refused, the log's count of the rounds that
//! had whole creates inside their revoke tells the two causes apart: a few or
//! none where the host never ran the CPUs so, most of them where the kernel
//! refuses no pinned anchor. A failed cell logs what its CPUs did
//! ([`CpuWatch::report`]).
//!
//! Needs **≥ 2 CPUs**.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use syscall::{
    cap_create_endpoint, cap_create_endpoint_anchored, cap_create_notification,
    cap_create_notification_anchored, cap_create_thread, cap_delete, cap_info, cap_revoke_all,
    notification_send, system_info, thread_configure, thread_exit, thread_set_affinity,
    thread_start,
};
use syscall_abi::{
    CAP_INFO_CSPACE_USED, CAP_INFO_MEMORY_AVAILABLE, EXIT_VOLUNTARY, SyscallError, SystemInfoType,
};

use super::await_within;
use super::cpu_watch::CpuWatch;
use crate::tally::{BadTally, await_report, log_cell_u64};
use crate::{ChildStack, TestContext, TestResult, spawn};

/// This cell's log name.
const CELL: &str = "stress::anchored_create_pinned";

/// Fixed rounds; each revokes one pinned anchor under the creator.
const ROUNDS: u32 = 64;

/// Objects created under each round's anchor: more than two revoke batches, so
/// the revoke frees at least two batches of them with its root pinned.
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
/// Creates refused with `InvalidState`.
static PINNED: AtomicU32 = AtomicU32::new(0);
/// Results outside the accepted set.
static BAD: BadTally = BadTally::new();

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::anchored_create_pinned: system_info(CpuCount) failed")?;
    if cpus < MIN_CPUS
    {
        crate::log("stress::anchored_create_pinned SKIP (need 2+ CPUs)");
        return Ok(());
    }
    thread_set_affinity(ctx.thread_cap, CONTROLLER_CPU)
        .map_err(|_| "stress::anchored_create_pinned: pin controller failed")?;
    let result = CpuWatch::start(ctx, CELL, cpus).and_then(|watch| {
        let result = cell(ctx);
        if result.is_err()
        {
            watch.report();
        }
        result
    });
    let restore = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "stress::anchored_create_pinned: restore controller affinity failed");
    result?;
    restore
}

/// What a create debits and fills: the Memory capability's available bytes
/// and the `CSpace`'s populated slots.
fn footprint(ctx: &TestContext) -> Result<(u64, u64), &'static str>
{
    let available = cap_info(ctx.memory_base, CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "stress::anchored_create_pinned: cap_info(available) failed")?;
    let used = cap_info(ctx.cspace_cap, CAP_INFO_CSPACE_USED)
        .map_err(|_| "stress::anchored_create_pinned: cap_info(used) failed")?;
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
        &PINNED,
    ]
    {
        counter.store(0, Ordering::Release);
    }
    BAD.reset();
    MEMORY.store(ctx.memory_base, Ordering::Release);

    let done = cap_create_notification(ctx.memory_base)
        .map_err(|_| "stress::anchored_create_pinned: create done failed")?;
    let mut creator = None;
    let ran = start_creator(ctx, done, &mut creator).and_then(|()| {
        let before = footprint(ctx)?;
        let armed = rounds(ctx, done)?;
        Ok((before, armed))
    });
    let ended = creator.map_or(Ok(()), finish);
    let after = footprint(ctx);
    // Every delete runs, whatever an earlier one returned.
    let failed_deletes = [creator, Some(done)]
        .into_iter()
        .flatten()
        .filter(|&cap| cap_delete(cap).is_err())
        .count();
    let (before, armed) = ran?;
    ended?;
    if failed_deletes != 0
    {
        return Err("stress::anchored_create_pinned: teardown failed");
    }
    report(&armed, before, after?)
}

/// Creates that have returned an accepted result.
fn results() -> u32
{
    OKS.load(Ordering::Acquire)
        .wrapping_add(PINNED.load(Ordering::Acquire))
}

/// What the rounds did to arm the race.
struct Armed
{
    /// Rounds run after the fixed rounds.
    extra_rounds: u32,
    /// Rounds in whose revoke at least one whole create ran.
    overlapped: u32,
}

/// Run the [`ROUNDS`] fixed rounds and then, while no create has been
/// refused, more of them until one has or [`super::MAX_EXTRA_ROUNDS`] have
/// run, stopping at the first round that fails.
fn rounds(ctx: &TestContext, done: u64) -> Result<Armed, &'static str>
{
    let mut armed = Armed {
        extra_rounds: 0,
        overlapped: 0,
    };
    let mut fixed = 0u32;
    loop
    {
        if fixed < ROUNDS
        {
            fixed = fixed.saturating_add(1);
        }
        else if PINNED.load(Ordering::Acquire) == 0
            && armed.extra_rounds < super::MAX_EXTRA_ROUNDS
        {
            armed.extra_rounds = armed.extra_rounds.saturating_add(1);
        }
        else
        {
            return Ok(armed);
        }
        if round(ctx, done)?
        {
            armed.overlapped = armed.overlapped.saturating_add(1);
        }
    }
}

/// Log the tallies, then check them.
fn report(armed: &Armed, before: (u64, u64), after: (u64, u64)) -> TestResult
{
    let oks = OKS.load(Ordering::Acquire);
    let pinned = PINNED.load(Ordering::Acquire);
    log_cell_u64(CELL, " oks=", u64::from(oks));
    log_cell_u64(CELL, " pinned refusals=", u64::from(pinned));
    log_cell_u64(CELL, " extra_rounds=", u64::from(armed.extra_rounds));
    log_cell_u64(CELL, " overlapped rounds=", u64::from(armed.overlapped));
    BAD.check(
        CELL,
        "stress::anchored_create_pinned: an anchored create, or the delete of its result, \
         returned a result outside its accepted set",
    )?;
    if oks == 0
    {
        return Err("stress::anchored_create_pinned: no anchored create returned Ok");
    }
    if pinned == 0
    {
        return Err(
            "stress::anchored_create_pinned: no anchored create met a pinned anchor (never armed)",
        );
    }
    if after.0 != before.0
    {
        log_cell_u64(CELL, " available before=", before.0);
        log_cell_u64(CELL, " available after=", after.0);
        return Err("stress::anchored_create_pinned: a create left bytes debited");
    }
    if after.1 != before.1
    {
        log_cell_u64(CELL, " used before=", before.1);
        log_cell_u64(CELL, " used after=", after.1);
        return Err("stress::anchored_create_pinned: a create left a slot behind");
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
            .map_err(|_| "stress::anchored_create_pinned: create creator failed")?,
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
        .map_err(|_| "stress::anchored_create_pinned: thread_configure failed")?;
    thread_set_affinity(th, CREATOR_CPU)
        .map_err(|_| "stress::anchored_create_pinned: pin creator failed")?;
    thread_start(th).map_err(|_| "stress::anchored_create_pinned: start creator failed")
}

/// One round: create the anchor and its ballast, open the round, wait for the
/// creator's first `Ok`, revoke the anchor, close the round, wait for the creator's
/// acknowledgement, and delete the anchor. Returns whether a whole create ran
/// inside the revoke: two returned in it, and the second began after the first.
fn round(ctx: &TestContext, done: u64) -> Result<bool, &'static str>
{
    let anchor = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "stress::anchored_create_pinned: create anchor failed")?;
    for made in 0..BALLAST
    {
        let created = if made % 2 == 0
        {
            cap_create_endpoint_anchored(ctx.memory_base, anchor)
        }
        else
        {
            cap_create_notification_anchored(ctx.memory_base, anchor)
        };
        if created.is_err()
        {
            let _ = cap_revoke_all(anchor);
            let _ = cap_delete(anchor);
            return Err("stress::anchored_create_pinned: create ballast failed");
        }
    }
    ANCHOR.store(anchor, Ordering::Release);
    ROUND_OKS.store(0, Ordering::Release);
    CLOSED.store(0, Ordering::Release);
    ROUND.fetch_add(1, Ordering::AcqRel);
    // A round whose Ok never shows up revokes anyway; only the clock failing
    // fails the wait.
    let _ = await_within(crate::scaled_bound(ROUND_WAIT_US), || {
        ROUND_OKS.load(Ordering::Acquire) != 0
    })?;
    let before = results();
    let revoked = cap_revoke_all(anchor);
    let overlapped = results().wrapping_sub(before) >= 2;
    CLOSED.store(1, Ordering::Release);
    let mut acc = 0u64;
    let acked = await_report(
        done,
        &mut acc,
        BIT_CLOSED,
        "stress::anchored_create_pinned: the creator never acknowledged the round",
    );
    // The creator no longer uses the anchor once it has acknowledged.
    let _ = cap_revoke_all(anchor);
    let deleted = cap_delete(anchor);
    revoked.map_err(|_| "stress::anchored_create_pinned: revoke failed")?;
    acked?;
    deleted.map_err(|_| "stress::anchored_create_pinned: delete anchor failed")?;
    Ok(overlapped)
}

/// Set [`QUIT`], wait, bounded, for the creator to exit, and check it exited
/// voluntarily.
fn finish(creator: u64) -> TestResult
{
    QUIT.store(1, Ordering::Release);
    let reason = spawn::wait_until_exited(creator, crate::scaled_polls(EXIT_POLLS))
        .map_err(|_| "stress::anchored_create_pinned: the creator did not exit")?;
    if reason != EXIT_VOLUNTARY || CREATOR_EXITED.load(Ordering::Acquire) == 0
    {
        crate::log_u64(
            "stress::anchored_create_pinned creator exit reason=",
            reason,
        );
        return Err("stress::anchored_create_pinned: the creator died rather than exiting");
    }
    Ok(())
}

/// Creator: for each round the controller opens, loop anchored creates under
/// the round's anchor until the round closes, then acknowledge on `done` (the
/// argument); exit once told to quit.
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
            classify(made);
        }
        // A child has no other channel to report on; a failed send fails the
        // controller's bounded wait for the bit.
        notification_send(done, BIT_CLOSED).ok();
    }
}

/// Tally one create's result: `Ok` counted and its capability deleted at once
/// (one the revoke already freed deletes as a no-op `Ok`, a Null slot, so any
/// failure is a defect); `InvalidState` counted; anything else recorded as
/// bad.
fn classify(made: Result<u64, i64>)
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
        }
        Err(e) if e == SyscallError::InvalidState as i64 =>
        {
            PINNED.fetch_add(1, Ordering::AcqRel);
        }
        Err(e) => BAD.record_error(e),
    }
}
