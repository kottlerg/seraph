// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/unit/reaper.rs

//! The kernel's reaper thread, which tears down the objects that were sent to
//! the thread that dropped them
//! ([core/kernel/docs/capability-internals.md § Reaper](../../../kernel/docs/capability-internals.md#reaper)).
//!
//! It is one fair thread on any CPU, so two things a client or a scheduler can
//! do to it are checked here: threads that outrank it take every other CPU
//! while it works, and a client leaves it more than it has done yet. The bound
//! on what the dropping thread pays is `unit::sent_payer`'s.

use core::sync::atomic::{AtomicU32, Ordering};

use syscall::{
    cap_create_cspace, cap_delete, cap_info, cap_move, system_info, thread_set_affinity,
    thread_sleep, thread_start,
};
use syscall_abi::{CAP_INFO_MEMORY_AVAILABLE, SyscallError, SystemInfoType};

use super::sent_payer::{cspace_holding, deliver};
use super::teardown_windows::{Owned, Piece};
use crate::spawn::{self, SpawnedChild};
use crate::{ChildStack, TestContext, TestResult};

/// Endpoints in the `CSpace` that keeps the reaper at work ([`backlog`]).
const BACKLOG_OBJECTS: u32 = 8192;
/// The most CPUs the hogs take: with the case's own, every CPU of a boot of
/// four.
pub(crate) const HOGS: usize = 3;
/// The hogs' level: the lowest strict-priority one (the kernel's
/// `sched::RT_PRIORITY_MIN`), above every fair thread.
const HOG_PRIORITY: u8 = 21;
/// The CPU the case's thread is pinned to, which has no hog.
const CASE_CPU: u32 = 0;
/// Bound, in milliseconds, on the reclaim of a backlog beside the hogs, before
/// `crate::scaled_bound`.
const RECLAIM_MS: u32 = 2000;
/// Milliseconds the case sleeps between two reads of the reclaim beside the
/// hogs: some timer ticks, since a CPU pulls a thread queued behind a hog only
/// when it idles through two ticks in a row, and a thread that woke at each
/// would keep the case's CPU from it.
const POLL_MS: u32 = 10;
/// Pages of the flooding client's Memory.
const FLOOD_PAGES: u64 = 32;
/// Pages of each `CSpace` it makes of them.
const FLOOD_CSPACE_PAGES: u64 = 4;
/// The most of them its Memory holds.
const FLOOD_MOST: usize = (FLOOD_PAGES / FLOOD_CSPACE_PAGES) as usize;

/// Hogs that have run.
static HOGS_RUNNING: AtomicU32 = AtomicU32::new(0);
static mut HOG_STACKS: [ChildStack; HOGS] = [ChildStack::ZERO; HOGS];

/// A received `CSpace` whose teardown keeps the reaper at work for longer than
/// a few syscalls take, once its owner drops it.
pub(crate) fn backlog(ctx: &TestContext) -> Result<Owned, &'static str>
{
    let full = cspace_holding(ctx, BACKLOG_OBJECTS)?;
    deliver(ctx, full).map(|(_, received)| received)
}

/// How a grantee lets go of a device capability it made a mapping or a binding
/// through, before the capability's grantor revokes it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum LetGo
{
    /// It keeps the capability, so the revoke frees it.
    Kept,
    /// It was sent the capability, and deletes it while the reaper is at work.
    Deleted,
    /// The capability is in a `CSpace` whose last capability is deleted while
    /// the reaper is at work, so that the `CSpace` waits for its teardown.
    CspaceGone,
}

impl LetGo
{
    /// Every way, with the name a failure is logged under.
    pub(crate) const ALL: [(Self, &str); 3] = [
        (Self::Kept, "kept"),
        (Self::Deleted, "deleted"),
        (Self::CspaceGone, "cspace_gone"),
    ];

    /// Let go of `granted` this way; what is returned is what the grantee still
    /// holds.
    pub(crate) fn of(self, ctx: &TestContext, mut granted: Owned) -> Result<Owned, &'static str>
    {
        let last = match self
        {
            Self::Kept => return Ok(granted),
            Self::Deleted => granted,
            Self::CspaceGone =>
            {
                let holder = Owned(
                    cap_create_cspace(ctx.memory_base, FLOOD_CSPACE_PAGES)
                        .map_err(|_| "reaper: create the grantee's CSpace failed")?,
                );
                cap_move(granted.0, holder.0)
                    .map_err(|_| "reaper: move the grant to the grantee's CSpace failed")?;
                granted.take();
                holder
            }
        };
        let (_, received) = deliver(ctx, last)?;
        let work = backlog(ctx)?;
        drop(work);
        drop(received);
        Ok(Owned(0))
    }
}

/// Strict-priority threads that never block, one on each CPU but the case's, up
/// to [`HOGS`]; stopped on drop.
pub(crate) struct Hogs([SpawnedChild; HOGS]);

impl Hogs
{
    /// Create the hogs of a boot of `cpus` CPUs, not yet started.
    pub(crate) fn new(ctx: &TestContext, cpus: u32) -> Result<Self, &'static str>
    {
        HOGS_RUNNING.store(0, Ordering::Relaxed);
        let mut hogs = Self([const { SpawnedChild::EMPTY }; HOGS]);
        for ((index, hog), cpu) in hogs.0.iter_mut().enumerate().zip(1..cpus)
        {
            *hog = spawn::new_child_at(ctx, ctx.sched_control_cap, HOG_PRIORITY, 0)?;
            // SAFETY: `HOG_STACKS` is a static array of stacks, reached only
            // through `addr_of!`.
            let stack = unsafe { ChildStack::top_at(core::ptr::addr_of!(HOG_STACKS), index) }?;
            // SAFETY: the stack is this hog's alone: the last case's hogs were
            // reaped when it dropped them.
            unsafe { syscall::thread_configure(hog.th, hog_entry as *const () as u64, stack, 0) }
                .map_err(|_| "reaper: configure a hog failed")?;
            thread_set_affinity(hog.th, cpu).map_err(|_| "reaper: pin a hog failed")?;
        }
        Ok(hogs)
    }

    /// Start every hog.
    pub(crate) fn start(&self) -> TestResult
    {
        for hog in self.0.iter().filter(|hog| hog.th != 0)
        {
            thread_start(hog.th).map_err(|_| "reaper: start a hog failed")?;
        }
        Ok(())
    }

    /// Wait until every hog has its CPU.
    pub(crate) fn await_running(&self) -> TestResult
    {
        let hogs = self.0.iter().filter(|hog| hog.th != 0).count();
        for _ in 0..crate::scaled_polls(RECLAIM_MS)
        {
            if HOGS_RUNNING.load(Ordering::Acquire) as usize == hogs
            {
                return Ok(());
            }
            thread_sleep(1).map_err(|_| "reaper: thread_sleep failed")?;
        }
        Err("reaper: a hog never ran")
    }
}

/// A hog: takes its CPU and keeps it.
extern "C" fn hog_entry(_arg: u64) -> !
{
    HOGS_RUNNING.fetch_add(1, Ordering::Release);
    loop
    {
        core::hint::spin_loop();
    }
}

/// The boot's CPUs, or `None`, logged as a skip of `name`, when the case can
/// make no strict-priority thread or has no second CPU to put one on.
fn cpus_for_hogs(ctx: &TestContext, name: &str) -> Option<u32>
{
    let cpus = system_info(SystemInfoType::CpuCount as u64).unwrap_or(1);
    if ctx.sched_control_cap == 0 || cpus < 2
    {
        crate::log_args(format_args!(
            "{name} SKIP (needs a SchedControl cap and two CPUs)"
        ));
        return None;
    }
    Some(u32::try_from(cpus).unwrap_or(u32::MAX))
}

/// Run `body` with the case's thread on [`CASE_CPU`].
fn pinned(ctx: &TestContext, body: impl FnOnce() -> TestResult) -> TestResult
{
    thread_set_affinity(ctx.thread_cap, CASE_CPU).map_err(|_| "reaper: pin failed")?;
    let result = body();
    let restored = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "reaper: restore affinity failed");
    result.and(restored)
}

/// Available bytes of the Memory capability `cap`.
fn available(cap: u64) -> Result<u64, &'static str>
{
    cap_info(cap, CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "reaper: cap_info(MEMORY_AVAILABLE) failed")
}

/// A backlog is reclaimed within [`RECLAIM_MS`] though a strict-priority thread
/// takes every CPU but one, the reaper's included, once it is at work: the
/// reaper is on no fixed CPU, and the idle one pulls it. Fails if a reaper kept
/// to one CPU waits there behind the hog.
pub fn finishes_beside_rt_hogs(ctx: &TestContext) -> TestResult
{
    let Some(cpus) = cpus_for_hogs(ctx, "reaper::finishes_beside_rt_hogs")
    else
    {
        return Ok(());
    };
    pinned(ctx, || {
        let hogs = Hogs::new(ctx, cpus)?;
        let before = available(ctx.memory_base)?;
        let work = backlog(ctx)?;
        drop(work);
        // The reaper started on an idle CPU, which a hog now takes.
        hogs.start()?;
        let clock = || {
            system_info(SystemInfoType::ElapsedUs as u64)
                .map_err(|_| "reaper: system_info(ElapsedUs) failed")
        };
        let from = clock()?;
        let mut polls = crate::scaled_polls(RECLAIM_MS / POLL_MS);
        while available(ctx.memory_base)? != before
        {
            polls = polls
                .checked_sub(1)
                .ok_or("reaper: a backlog waited behind strict-priority threads")?;
            thread_sleep(u64::from(POLL_MS)).map_err(|_| "reaper: thread_sleep failed")?;
        }
        crate::log_args(format_args!(
            "reaper backlog={BACKLOG_OBJECTS} hogs={} reclaimed_us={}",
            HOGS_RUNNING.load(Ordering::Acquire),
            clock()?.saturating_sub(from)
        ));
        Ok(())
    })
}

/// A client that leaves the reaper more than it has done yet runs out of its
/// own Memory, not of another client's: until the reaper gets to what it left,
/// a create from its Memory is refused with `OutOfMemory` and one from
/// another's succeeds, and all of its Memory comes back after. The reaper is
/// kept from its queue meanwhile: hogs take the other CPUs, and the case, which
/// outranks it on this one, does not block. On a boot with a CPU to spare it
/// cannot be, and the refusal is only logged.
pub fn a_flood_spends_only_its_own_memory(ctx: &TestContext) -> TestResult
{
    let Some(cpus) = cpus_for_hogs(ctx, "reaper::a_flood_spends_only_its_own_memory")
    else
    {
        return Ok(());
    };
    pinned(ctx, || {
        let piece = Piece::split(ctx, FLOOD_PAGES)?;
        let before = available(piece.cap)?;
        let flooded = flood(ctx, &piece, cpus);
        // The piece merges back whole, so the reaper is done with it first.
        spawn::wait_memory_baseline(piece.cap, before, crate::scaled_polls(RECLAIM_MS))
            .map_err(|_| "reaper: the flood's Memory never came back")?;
        flooded
    })
}

/// Fill `piece` with `CSpace`s sent to the case, drop them all, and check who
/// can still allocate.
fn flood(ctx: &TestContext, piece: &Piece<'_>, cpus: u32) -> TestResult
{
    let hogs = Hogs::new(ctx, cpus)?;
    let mut sent = [const { Owned(0) }; FLOOD_MOST];
    for slot in &mut sent
    {
        match cap_create_cspace(piece.cap, FLOOD_CSPACE_PAGES)
        {
            Ok(made) => *slot = deliver(ctx, Owned(made))?.1,
            Err(e) if e == SyscallError::OutOfMemory as i64 => break,
            Err(_) => return Err("reaper: create a CSpace of the flood failed"),
        }
    }
    hogs.start()?;
    hogs.await_running()?;
    // From here to the hogs' end the case makes no call that blocks.
    drop(sent);
    let own = cap_create_cspace(piece.cap, FLOOD_CSPACE_PAGES);
    let other = cap_create_cspace(ctx.memory_base, FLOOD_CSPACE_PAGES);
    drop(hogs);
    if let Ok(made) = own
    {
        cap_delete(made).ok();
    }
    let refused = own == Err(SyscallError::OutOfMemory as i64);
    crate::log_args(format_args!("reaper flood refused={refused}"));
    let spare = cpus as usize > HOGS.saturating_add(1);
    if !refused && !spare
    {
        return Err("reaper: the flood's Memory was back before the reaper ran");
    }
    other
        .and_then(cap_delete)
        .map_err(|_| "reaper: another client's create failed beside the flood")
}
