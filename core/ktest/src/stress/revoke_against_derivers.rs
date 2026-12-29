// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/revoke_against_derivers.rs

//! Stress: a revoke ends in a bounded number of calls while the holders of what
//! it revokes derive as fast as they can.
//!
//! ## The hazard
//!
//! One call of `SYS_CAP_REVOKE` frees one batch and returns. Between two calls,
//! and beside each, whoever holds a capability below the root can derive more
//! below it, on as many CPUs as it has threads. A kernel that let them would
//! leave the revoker calling for as long as they go on. Each derive therefore
//! takes two capabilities out of the tree for the one it adds
//! (core/kernel/docs/capability-internals.md § Unfinished Revokes), so the tree
//! never grows after the first call.
//!
//! ## How this exercises it
//!
//! Each round the controller, pinned to CPU 0, derives one capability for each
//! deriver from a fresh notification, copies the notification [`BALLAST`] times,
//! releases the derivers, and revokes the notification until the revoke ends.
//! A deriver, one on each other CPU up to [`MOST_DERIVERS`], derives from its own
//! capability in a loop until that is refused.
//!
//! The host decides whether a deriver runs beside the revoke, so while no derive
//! has succeeded, more rounds run after the fixed ones, up to
//! [`super::MAX_EXTRA_ROUNDS`].
//!
//! Required: a deriver's last result is `InvalidCapability`, its capability
//! gone; the revoke takes at most the calls its tree at the first call needs,
//! [`SPARE_CALLS`] more allowed for what derivers add before that call and for
//! calls that wait for the reaper; nothing is left below the notification; and
//! some derive succeeded beside a revoke.
//!
//! Needs **≥ 2 CPUs**.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use syscall::{
    cap_create_notification, cap_create_thread, cap_derive, cap_revoke, notification_send,
    system_info, thread_configure, thread_exit, thread_set_affinity, thread_start,
};
use syscall_abi::{RIGHTS_ALL, SyscallError, SystemInfoType};

use crate::tally::{BadTally, await_all, log_cell_u64};
use crate::unit::cap_batches::Children;
use crate::unit::teardown_windows::Owned;
use crate::{ChildStack, TestContext, TestResult, spawn};

/// This cell's log name.
const CELL: &str = "stress::revoke_against_derivers";

/// Fixed rounds.
const ROUNDS: u32 = 8;
/// Copies of the notification beside the derivers' capabilities: 32 batches.
const BALLAST: u32 = 8192;
/// Most derivers.
const MOST_DERIVERS: usize = 16;
/// Capabilities one call frees, the kernel's `MAX_REVOKE_EDITS`.
const BATCH: u32 = 256;
/// Calls a revoke may take beyond the batches of its tree.
const SPARE_CALLS: u32 = 16;
/// Bound on the wait for a deriver to exit, in 1 ms polls.
const EXIT_POLLS: u32 = 2000;

/// The round the controller has opened; a deriver derives when it changes.
static ROUND: AtomicU32 = AtomicU32::new(0);
/// Set by the controller once every round is done.
static QUIT: AtomicU32 = AtomicU32::new(0);
/// The capability each deriver derives from in the open round.
static SOURCES: [AtomicU64; MOST_DERIVERS] = [const { AtomicU64::new(0) }; MOST_DERIVERS];
/// The notification each deriver reports the end of its round on.
static DONE: AtomicU64 = AtomicU64::new(0);
/// Derives that succeeded.
static DERIVED: AtomicU32 = AtomicU32::new(0);
/// Results of a derive outside `Ok` and `InvalidCapability`.
static BAD: BadTally = BadTally::new();

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::revoke_against_derivers: system_info(CpuCount) failed")?;
    let derivers = usize::try_from(cpus.saturating_sub(1))
        .unwrap_or(MOST_DERIVERS)
        .min(MOST_DERIVERS);
    if derivers == 0
    {
        crate::log("stress::revoke_against_derivers SKIP (need 2+ CPUs)");
        return Ok(());
    }
    for counter in [&ROUND, &QUIT, &DERIVED]
    {
        counter.store(0, Ordering::Release);
    }
    BAD.reset();
    let done = cap_create_notification(ctx.memory_base)
        .map(Owned)
        .map_err(|_| "stress::revoke_against_derivers: create done failed")?;
    DONE.store(done.0, Ordering::Release);
    thread_set_affinity(ctx.thread_cap, 0)
        .map_err(|_| "stress::revoke_against_derivers: pin the controller failed")?;
    let mut threads = [const { Owned(0) }; MOST_DERIVERS];
    let result = start_derivers(ctx, threads.iter_mut().take(derivers))
        .and_then(|()| rounds(ctx, done.0, derivers));
    QUIT.store(1, Ordering::Release);
    let mut ended = Ok(());
    for thread in threads.iter().filter(|thread| thread.0 != 0)
    {
        ended = ended.and(
            spawn::wait_until_exited(thread.0, crate::scaled_polls(EXIT_POLLS))
                .map(drop)
                .map_err(|_| "stress::revoke_against_derivers: a deriver did not exit"),
        );
    }
    let restored = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "stress::revoke_against_derivers: restore affinity failed");
    result?;
    ended?;
    restored
}

/// Run the fixed rounds, and more while no derive has succeeded, and report.
fn rounds(ctx: &TestContext, done: u64, derivers: usize) -> TestResult
{
    let mut most_calls = 0u32;
    let mut run = 0u32;
    while run < ROUNDS
        || (DERIVED.load(Ordering::Acquire) == 0
            && run < ROUNDS.saturating_add(super::MAX_EXTRA_ROUNDS))
    {
        run = run.saturating_add(1);
        most_calls = most_calls.max(round(ctx, done, derivers)?);
    }
    let derived = DERIVED.load(Ordering::Acquire);
    log_cell_u64(CELL, " derivers=", derivers as u64);
    log_cell_u64(CELL, " rounds=", u64::from(run));
    log_cell_u64(CELL, " derived=", u64::from(derived));
    log_cell_u64(CELL, " most calls=", u64::from(most_calls));
    BAD.check(
        CELL,
        "stress::revoke_against_derivers: a derive returned a result outside its accepted set",
    )?;
    if derived == 0
    {
        return Err("stress::revoke_against_derivers: no derive ran beside a revoke (never armed)");
    }
    Ok(())
}

/// One round. Returns the calls the revoke took.
fn round(ctx: &TestContext, done: u64, derivers: usize) -> Result<u32, &'static str>
{
    let root = cap_create_notification(ctx.memory_base)
        .map(Owned)
        .map_err(|_| "stress::revoke_against_derivers: create the root failed")?;
    for source in SOURCES.iter().take(derivers)
    {
        let cap = cap_derive(root.0, RIGHTS_ALL)
            .map_err(|_| "stress::revoke_against_derivers: derive a source failed")?;
        source.store(cap, Ordering::Release);
    }
    let ballast = Children::of(ctx, root.0, BALLAST)?;
    // The derivers' own capabilities are fewer than one batch.
    let most = (BALLAST / BATCH).saturating_add(SPARE_CALLS);
    ROUND.fetch_add(1, Ordering::AcqRel);
    let calls = revoke(root.0, most);
    if calls.is_err()
    {
        // The derivers stop only once their capabilities are gone.
        syscall::cap_revoke_all(root.0).ok();
    }
    let mut ended = 0u64;
    let all = (1u64 << derivers).wrapping_sub(1);
    await_all(
        done,
        &mut ended,
        all,
        "stress::revoke_against_derivers: a deriver outlived its capability",
    )?;
    let calls = calls?;
    if ballast.all_gone()?
    {
        Ok(calls)
    }
    else
    {
        Err("stress::revoke_against_derivers: a copy outlived the revoke")
    }
}

/// Revoke `root` until the revoke ends, in at most `most` calls. Returns the
/// calls.
fn revoke(root: u64, most: u32) -> Result<u32, &'static str>
{
    let mut calls = 0u32;
    loop
    {
        calls = calls.saturating_add(1);
        match cap_revoke(root)
        {
            Ok(()) => return Ok(calls),
            Err(e) if e == SyscallError::Interrupted as i64 =>
            {}
            Err(_) => return Err("stress::revoke_against_derivers: cap_revoke failed"),
        }
        if calls >= most
        {
            log_cell_u64(CELL, " calls=", u64::from(calls));
            return Err("stress::revoke_against_derivers: the revoke did not end");
        }
    }
}

/// Start one deriver for each entry of `threads`, on CPU 1 and up.
fn start_derivers<'a>(ctx: &TestContext, threads: impl Iterator<Item = &'a mut Owned>)
-> TestResult
{
    for ((index, thread), cpu) in threads.enumerate().zip(1u32..)
    {
        thread.0 = cap_create_thread(ctx.memory_base, ctx.aspace_cap, ctx.cspace_cap, 0, 0, 0)
            .map_err(|_| "stress::revoke_against_derivers: create a deriver failed")?;
        // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through `addr_of!`.
        let top = unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), index) }?;
        // SAFETY: the entry is an `extern "C" fn(u64) -> !` of the entry ABI, and
        // the stack is this deriver's own: stress cells run one at a time, and
        // each deriver has its index.
        unsafe {
            thread_configure(
                thread.0,
                deriver_entry as *const () as u64,
                top,
                index as u64,
            )
        }
        .map_err(|_| "stress::revoke_against_derivers: thread_configure failed")?;
        thread_set_affinity(thread.0, cpu)
            .map_err(|_| "stress::revoke_against_derivers: pin a deriver failed")?;
        thread_start(thread.0)
            .map_err(|_| "stress::revoke_against_derivers: start a deriver failed")?;
    }
    Ok(())
}

/// Deriver `arg`: in each round, derive from its source until that is refused,
/// then report on the round's notification; exit once told to quit.
extern "C" fn deriver_entry(arg: u64) -> !
{
    let done = DONE.load(Ordering::Acquire);
    let source = usize::try_from(arg).ok().and_then(|i| SOURCES.get(i));
    let mut seen = 0u32;
    while QUIT.load(Ordering::Acquire) == 0
    {
        let round = ROUND.load(Ordering::Acquire);
        if round == seen
        {
            core::hint::spin_loop();
            continue;
        }
        seen = round;
        let from = source.map_or(0, |source| source.load(Ordering::Acquire));
        loop
        {
            match cap_derive(from, RIGHTS_ALL)
            {
                // The revoke frees it; nobody else has its handle.
                Ok(_) =>
                {
                    DERIVED.fetch_add(1, Ordering::AcqRel);
                }
                Err(e) if e == SyscallError::InvalidCapability as i64 => break,
                Err(e) =>
                {
                    BAD.record_error(e);
                    break;
                }
            }
        }
        // A child has no other channel to report on; a failed send fails the
        // controller's bounded wait for the bit.
        notification_send(done, 1 << arg).ok();
    }
    thread_exit()
}
