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
//! leave the revoker calling for as long as they go on. Once the first call has
//! listed the revoke, each derive therefore takes two capabilities out of the
//! tree for the one it adds (core/kernel/docs/capability-internals.md
//! § Unfinished Revokes), so there are at most as many derives as that call
//! left capabilities.
//!
//! ## How this exercises it
//!
//! Each round the controller, pinned to CPU 0, derives one capability for each
//! deriver from a fresh notification, copies the notification [`BALLAST`] times,
//! and makes the revoke's first call, which leaves most of them. Only then does
//! it release the derivers, so the tree the bound is stated against is the same
//! in every round, however long the host holds a CPU. A deriver, one on each
//! other CPU up to [`MOST_DERIVERS`], copies its own capability in a loop until
//! that is refused. The copies go to a `CSpace` with room for every one the
//! kernel may allow. The rounds alternate between two kinds:
//!
//! - **away**: the controller makes no call until every deriver has been
//!   refused, so what ends them is their own payment alone;
//! - **beside**: the controller calls until the revoke ends while the derivers
//!   run. The host decides whether one derives meanwhile, so while none has,
//!   more rounds of this kind run after the fixed ones, up to
//!   [`super::MAX_EXTRA_ROUNDS`].
//!
//! Required: a deriver's last result is `InvalidCapability`, its capability
//! gone; the derives of a round are at most the capabilities its first call
//! left; the calls after the first are at most those that free, a whole batch
//! each but the last, what was left and what was derived; no copy is left; and
//! some derive succeeded in a round of each kind.
//!
//! Needs **≥ 2 CPUs**.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use syscall::{
    cap_copy, cap_create_notification, cap_create_thread, cap_derive, cap_revoke,
    notification_send, system_info, thread_configure, thread_exit, thread_set_affinity,
    thread_start,
};
use syscall_abi::{RIGHTS_ALL, SyscallError, SystemInfoType};

use crate::tally::{BadTally, await_all, log_cell_u64};
use crate::unit::cap_batches::Children;
use crate::unit::teardown_windows::Owned;
use crate::{ChildStack, TestContext, TestResult, spawn};

/// This cell's log name.
const CELL: &str = "stress::revoke_against_derivers";

/// Fixed rounds, half of each kind.
const ROUNDS: u32 = 8;
/// Copies of the notification beside the derivers' capabilities: 16 batches.
const BALLAST: u32 = 4096;
/// Most derivers.
const MOST_DERIVERS: usize = 16;
/// Capabilities one call frees, the kernel's `MAX_REVOKE_EDITS`.
const BATCH: u32 = 256;
/// Bound on the wait for a deriver to exit, in 1 ms polls.
const EXIT_POLLS: u32 = 2000;

/// The round the controller has opened; a deriver derives when it changes.
static ROUND: AtomicU32 = AtomicU32::new(0);
/// Set by the controller once every round is done.
static QUIT: AtomicU32 = AtomicU32::new(0);
/// The capability each deriver derives from in the open round.
static SOURCES: [AtomicU64; MOST_DERIVERS] = [const { AtomicU64::new(0) }; MOST_DERIVERS];
/// The `CSpace` the open round's derived capabilities go to.
static DERIVED_TO: AtomicU64 = AtomicU64::new(0);
/// The notification each deriver reports the end of its round on.
static DONE: AtomicU64 = AtomicU64::new(0);
/// Derives that succeeded in the open round.
static DERIVED: AtomicU32 = AtomicU32::new(0);
/// Results of a derive outside `Ok` and `InvalidCapability`.
static BAD: BadTally = BadTally::new();

/// Where the controller is while the derivers run.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Revoker
{
    /// It makes no call until every deriver has been refused.
    Away,
    /// It calls until the revoke ends.
    Beside,
}

/// What one round, or the most of several, came to.
#[derive(Clone, Copy, Default)]
struct Seen
{
    /// Derives that succeeded.
    derived: u32,
    /// Calls of the revoke after its first.
    calls: u32,
}

impl Seen
{
    /// The larger of each count.
    fn most(self, other: Self) -> Self
    {
        Self {
            derived: self.derived.max(other.derived),
            calls: self.calls.max(other.calls),
        }
    }
}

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

/// Run the fixed rounds, and more beside the derivers while none has derived in
/// one, and report.
fn rounds(ctx: &TestContext, done: u64, derivers: usize) -> TestResult
{
    let (mut away, mut beside) = (Seen::default(), Seen::default());
    let mut run = 0u32;
    while run < ROUNDS
        || (beside.derived == 0 && run < ROUNDS.saturating_add(super::MAX_EXTRA_ROUNDS))
    {
        if run < ROUNDS && run.is_multiple_of(2)
        {
            away = away.most(round(ctx, done, derivers, Revoker::Away)?);
        }
        else
        {
            beside = beside.most(round(ctx, done, derivers, Revoker::Beside)?);
        }
        run = run.saturating_add(1);
    }
    log_cell_u64(CELL, " derivers=", derivers as u64);
    log_cell_u64(CELL, " rounds=", u64::from(run));
    log_cell_u64(CELL, " most derived away=", u64::from(away.derived));
    log_cell_u64(CELL, " most calls away=", u64::from(away.calls));
    log_cell_u64(CELL, " most derived beside=", u64::from(beside.derived));
    log_cell_u64(CELL, " most calls beside=", u64::from(beside.calls));
    if away.derived == 0 || beside.derived == 0
    {
        return Err("stress::revoke_against_derivers: no derive ran during a revoke (never armed)");
    }
    Ok(())
}

/// The capabilities of one round when its derivers are released.
struct Listed
{
    /// The copies of the root.
    ballast: Children,
    /// Where the derivers' copies go.
    derived: Children,
    /// Capabilities the revoke's first call left below the root.
    left: u32,
}

/// Derive a source for each deriver from `root`, copy `root` [`BALLAST`] times,
/// and make the first call of its revoke. A failure can leave sources below
/// `root`.
fn list_revoke(ctx: &TestContext, root: u64, derivers: usize) -> Result<Listed, &'static str>
{
    for source in SOURCES.iter().take(derivers)
    {
        let cap = cap_derive(root, RIGHTS_ALL)
            .map_err(|_| "stress::revoke_against_derivers: derive a source failed")?;
        source.store(cap, Ordering::Release);
    }
    let ballast = Children::of(ctx, root, BALLAST)?;
    // The first call frees a whole batch of copies, the newest children first.
    if cap_revoke(root) != Err(SyscallError::Interrupted as i64)
    {
        return Err("stress::revoke_against_derivers: the first call did not leave the revoke");
    }
    let sources = u32::try_from(derivers).unwrap_or(u32::MAX);
    let left = BALLAST.saturating_add(sources).saturating_sub(BATCH);
    // Room for more derives than the kernel may allow, so that one too many
    // succeeds and is counted.
    let derived = Children::with_room(ctx, u64::from(left.saturating_add(BATCH)))?;
    Ok(Listed {
        ballast,
        derived,
        left,
    })
}

/// One round.
fn round(
    ctx: &TestContext,
    done: u64,
    derivers: usize,
    revoker: Revoker,
) -> Result<Seen, &'static str>
{
    let root = cap_create_notification(ctx.memory_base)
        .map(Owned)
        .map_err(|_| "stress::revoke_against_derivers: create the root failed")?;
    let listed = list_revoke(ctx, root.0, derivers);
    if listed.is_err()
    {
        // The sources have no other owner, and no deriver runs yet.
        syscall::cap_revoke_all(root.0).ok();
    }
    let Listed {
        ballast,
        derived,
        left,
    } = listed?;
    DERIVED_TO.store(derived.cspace(), Ordering::Release);
    DERIVED.store(0, Ordering::Release);
    ROUND.fetch_add(1, Ordering::AcqRel);

    let mut ended = 0u64;
    let all = (1u64 << derivers).wrapping_sub(1);
    let mut refused = || {
        await_all(
            done,
            &mut ended,
            all,
            "stress::revoke_against_derivers: a deriver outlived its capability",
        )
    };
    let waited = match revoker
    {
        Revoker::Away => refused(),
        Revoker::Beside => Ok(()),
    };
    let calls = waited.and_then(|()| revoke(root.0, calls_to_free(left.saturating_mul(2))));
    if calls.is_err()
    {
        // The derivers stop only once their capabilities are gone.
        syscall::cap_revoke_all(root.0).ok();
    }
    refused()?;
    let seen = Seen {
        derived: DERIVED.load(Ordering::Acquire),
        calls: *calls.as_ref().unwrap_or(&0),
    };
    if seen.derived > left
    {
        log_cell_u64(CELL, " derived=", u64::from(seen.derived));
        log_cell_u64(CELL, " left by the first call=", u64::from(left));
        return Err("stress::revoke_against_derivers: more derives than capabilities were left");
    }
    BAD.check(
        CELL,
        "stress::revoke_against_derivers: a derive returned a result outside its accepted set",
    )?;
    calls?;
    if seen.calls > calls_to_free(left.saturating_add(seen.derived))
    {
        log_cell_u64(CELL, " calls=", u64::from(seen.calls));
        log_cell_u64(CELL, " derived=", u64::from(seen.derived));
        return Err("stress::revoke_against_derivers: a call before the last freed no whole batch");
    }
    if ballast.all_gone()? && derived.all_gone()?
    {
        Ok(seen)
    }
    else
    {
        Err("stress::revoke_against_derivers: a copy outlived the revoke")
    }
}

/// The most calls that free `capabilities`: each but the last frees a whole
/// batch.
fn calls_to_free(capabilities: u32) -> u32
{
    (capabilities / BATCH).saturating_add(1)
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

/// Deriver `arg`: in each round, copy its source until that is refused, then
/// report on the round's notification; exit once told to quit.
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
        let to = DERIVED_TO.load(Ordering::Acquire);
        loop
        {
            match cap_copy(from, to, RIGHTS_ALL)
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
