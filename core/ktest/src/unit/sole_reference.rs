// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/unit/sole_reference.rs

//! Tier 1 tests for `SYS_CAP_BIND_SOLE_REFERENCE`.
//!
//! Each case binds an observer to a Notification and checks the posts the
//! binding makes: one `(0, correlator)` entry, the first time the kernel finds
//! the object at one reference after the bind, or at the object's death. A
//! post is made by the drain at the end of the syscall whose release left the
//! object there, or of a later one; a case that releases through a teardown
//! another CPU may finish waits for the post, bounded. Every case ends by
//! checking that its queue's observer pool has every node back.

use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use syscall::{
    RIGHTS_ALL, RIGHTS_EQ_RECV, cap_bind_sole_reference, cap_copy, cap_create_cspace,
    cap_create_notification, cap_delete, cap_derive, cap_info, cap_move,
    event_queue_create_observed, event_recv_entry, fair_ticks, late_ticks, memory_merge,
    memory_split, pool_donate, system_info, thread_exit, thread_set_affinity, thread_yield,
};
use syscall_abi::{
    CAP_INFO_MEMORY_AVAILABLE, CAP_INFO_MEMORY_SIZE, LATE_TICKS_LOST, LATE_TICKS_NEXT,
    LATE_TICKS_SPAN, SyscallError, SystemInfoType,
};

use super::sysinfo::{LATE_TICKS_DRAIN, TICK_PERIOD_US};
use crate::latency;
use crate::{ChildStack, TestContext, TestResult};

/// Correlator of the first binding of a case; a case's other bindings set a
/// count in its low byte. Bits in both halves, so a truncated tag word fails the compare.
const CORRELATOR: u64 = 0x5013_0000_0000_0100;

/// Bound, in milliseconds, on a wait for a post, stretched by
/// [`crate::scaled_bound`].
const POST_WAIT_MS: u64 = 2000;

/// `event_recv_entry`'s non-blocking poll.
const TRY_ONCE: u64 = u64::MAX;

/// The wait for a post that is due: the drain that makes it may run on
/// another CPU, after the call whose release made it has returned.
fn post_wait() -> u64
{
    crate::scaled_bound(POST_WAIT_MS)
}

// Child stack for the racing-delete case.
static mut RACE_STACK: ChildStack = ChildStack::ZERO;

/// The next entry of `eq` within `timeout_ms` (`TRY_ONCE` polls), checked to
/// be a sole-reference post carrying `correlator`.
fn expect_post(eq: u64, correlator: u64, timeout_ms: u64, what: &'static str) -> TestResult
{
    let entry = event_recv_entry(eq, timeout_ms).map_err(|_| what)?;
    if entry.payload != 0 || entry.tag != correlator
    {
        return Err(what);
    }
    Ok(())
}

/// `eq` holds no entry.
fn expect_none(eq: u64, what: &'static str) -> TestResult
{
    if event_recv_entry(eq, TRY_ONCE).err() == Some(SyscallError::WouldBlock as i64)
    {
        Ok(())
    }
    else
    {
        Err(what)
    }
}

/// Every one of `eq`'s `nodes` observer nodes is free: as many bindings
/// succeed, onto an object held twice so that none posts yet, and one more
/// returns `OutOfMemory`; deleting the second hold posts each binding once.
/// `eq`'s capacity is at least `nodes`.
fn pool_restored(ctx: &TestContext, eq: u64, nodes: u64) -> TestResult
{
    let object =
        cap_create_notification(ctx.memory_base).map_err(|_| "pool_restored: create failed")?;
    let result = pool_restored_on(eq, nodes, object);
    cap_delete(object).ok();
    result
}

/// Body of [`pool_restored`] on `object`.
fn pool_restored_on(eq: u64, nodes: u64, object: u64) -> TestResult
{
    let hold = cap_derive(object, RIGHTS_ALL).map_err(|_| "pool_restored: derive failed")?;
    for i in 0..nodes
    {
        cap_bind_sole_reference(object, eq, CORRELATOR | i)
            .map_err(|_| "pool_restored: a node did not come back to the pool")?;
    }
    if cap_bind_sole_reference(object, eq, 0) != Err(SyscallError::OutOfMemory as i64)
    {
        return Err("pool_restored: a bind past the pool did not return OutOfMemory");
    }
    cap_delete(hold).map_err(|_| "pool_restored: delete failed")?;
    let mut seen = 0u64;
    for _ in 0..nodes
    {
        let entry = event_recv_entry(eq, post_wait())
            .map_err(|_| "pool_restored: a binding did not post at one reference")?;
        let i = entry.tag ^ CORRELATOR;
        if entry.payload != 0 || i >= nodes || seen & (1 << i) != 0
        {
            return Err("pool_restored: wrong or duplicate post");
        }
        seen |= 1 << i;
    }
    expect_none(eq, "pool_restored: a binding posted twice")
}

/// A queue of capacity 4 with `nodes` observer nodes, `f` run on it, and the
/// pool checked full after; the queue is deleted on every path.
fn with_queue(ctx: &TestContext, nodes: u32, f: impl FnOnce(u64) -> TestResult) -> TestResult
{
    let eq = event_queue_create_observed(ctx.memory_base, 4, nodes)
        .map_err(|_| "sole_reference: event_queue_create_observed failed")?;
    let result = f(eq).and_then(|()| pool_restored(ctx, eq, u64::from(nodes)));
    cap_delete(eq).ok();
    result
}

/// Bind, then delete the other copy: one post, with the correlator, after
/// the delete, and none while two references remain. Fails if the fall
/// to one reference is missed, posted twice, or posted early.
pub fn other_copy_deleted_posts_once(ctx: &TestContext) -> TestResult
{
    with_queue(ctx, 1, |eq| {
        let object =
            cap_create_notification(ctx.memory_base).map_err(|_| "other_copy: create failed")?;
        let copy = cap_derive(object, RIGHTS_ALL).map_err(|_| "other_copy: derive failed")?;
        cap_bind_sole_reference(object, eq, CORRELATOR).map_err(|_| "other_copy: bind failed")?;
        expect_none(eq, "other_copy: a post at two references")?;
        cap_delete(copy).map_err(|_| "other_copy: delete failed")?;
        expect_post(
            eq,
            CORRELATOR,
            post_wait(),
            "other_copy: no post after the delete",
        )?;
        cap_delete(object).map_err(|_| "other_copy: delete of the last copy failed")?;
        expect_none(eq, "other_copy: a second post")
    })
}

/// Bind on the only reference: the bind's own pin release is the fall to one,
/// so the post follows the bind. Fails if the pin release is not
/// observed.
pub fn bind_on_sole_reference_posts_at_once(ctx: &TestContext) -> TestResult
{
    with_queue(ctx, 1, |eq| {
        let object =
            cap_create_notification(ctx.memory_base).map_err(|_| "sole_bind: create failed")?;
        let bound = cap_bind_sole_reference(object, eq, CORRELATOR);
        let posted = expect_post(
            eq,
            CORRELATOR,
            post_wait(),
            "sole_bind: no post after the bind",
        );
        cap_delete(object).ok();
        bound.map_err(|_| "sole_bind: bind failed")?;
        posted?;
        expect_none(eq, "sole_bind: a second post")
    })
}

/// Child of [`bind_racing_delete_posts_once`]: delete the copy `handle` names
/// in its own `CSpace` and exit.
extern "C" fn delete_and_exit_entry(handle: u64) -> !
{
    cap_delete(handle).ok();
    thread_exit()
}

/// Bind while a thread on another CPU deletes the other copy: whichever comes
/// first, exactly one post. Fails if a release racing the bind is missed or
/// posted twice.
pub fn bind_racing_delete_posts_once(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "racing_delete: system_info(CpuCount) failed")?;
    let cpu = u32::from(cpus > 1);
    with_queue(ctx, 1, |eq| {
        for round in 0..8
        {
            race_once(ctx, eq, cpu, CORRELATOR | round)?;
        }
        Ok(())
    })
}

/// One round of [`bind_racing_delete_posts_once`].
fn race_once(ctx: &TestContext, eq: u64, cpu: u32, correlator: u64) -> TestResult
{
    let object =
        cap_create_notification(ctx.memory_base).map_err(|_| "racing_delete: create failed")?;
    let mut child = crate::spawn::new_child(ctx).map_err(|_| "racing_delete: new_child failed")?;
    let result = (|| {
        let copy =
            cap_copy(object, child.cs, RIGHTS_ALL).map_err(|_| "racing_delete: copy failed")?;
        // SAFETY: `RACE_STACK` is a static stack, reached only through `addr_of!`.
        let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(RACE_STACK)) };
        // SAFETY: the rounds run one at a time, each waiting for its child to
        // exit before the next starts, so no other live thread runs on
        // `RACE_STACK`.
        unsafe {
            crate::spawn::configure_and_start_pinned(
                &child,
                delete_and_exit_entry,
                stack_top,
                copy,
                cpu,
            )
        }?;
        cap_bind_sole_reference(object, eq, correlator)
            .map_err(|_| "racing_delete: bind failed")?;
        crate::spawn::wait_until_exited(child.th, crate::scaled_polls(2000))?;
        expect_post(eq, correlator, post_wait(), "racing_delete: no post")?;
        expect_none(eq, "racing_delete: a second post")
    })();
    child.delete_thread().ok();
    child.delete_cspace().ok();
    cap_delete(object).ok();
    result
}

/// Two observers on one object: each posts once at the fall to one. Fails if
/// a second binding on an observed object is lost or posted twice.
pub fn two_bindings_each_post_once(ctx: &TestContext) -> TestResult
{
    with_queue(ctx, 2, |eq| {
        let object =
            cap_create_notification(ctx.memory_base).map_err(|_| "two_bindings: create failed")?;
        let copy = cap_derive(object, RIGHTS_ALL).map_err(|_| "two_bindings: derive failed")?;
        cap_bind_sole_reference(object, eq, CORRELATOR)
            .map_err(|_| "two_bindings: first bind failed")?;
        cap_bind_sole_reference(copy, eq, CORRELATOR | 1)
            .map_err(|_| "two_bindings: second bind failed")?;
        cap_delete(copy).map_err(|_| "two_bindings: delete failed")?;
        let first = event_recv_entry(eq, post_wait()).map_err(|_| "two_bindings: no first post")?;
        let second =
            event_recv_entry(eq, post_wait()).map_err(|_| "two_bindings: no second post")?;
        cap_delete(object).ok();
        let mut tags = [first.tag, second.tag];
        tags.sort_unstable();
        if first.payload != 0 || second.payload != 0 || tags != [CORRELATOR, CORRELATOR | 1]
        {
            return Err("two_bindings: wrong posts");
        }
        expect_none(eq, "two_bindings: a third post")
    })
}

/// Observer nodes bound to one object for [`bindings_past_the_budget_each_post_once`],
/// more than one drain pass posts (the kernel's `POST_BUDGET`, 64).
const PAST_BUDGET_NODES: u32 = 80;

/// More bindings on one object than one drain pass posts: at the fall to one,
/// every binding posts once, over several passes, and every node comes back,
/// which a second round of as many bindings shows. Fails if the nodes a pass
/// leaves on the fired list are lost, posted twice, or not returned.
pub fn bindings_past_the_budget_each_post_once(ctx: &TestContext) -> TestResult
{
    let eq = event_queue_create_observed(ctx.memory_base, PAST_BUDGET_NODES, PAST_BUDGET_NODES)
        .map_err(|_| "past_budget: event_queue_create_observed failed")?;
    let result = (|| {
        for _round in 0..2
        {
            past_budget_round(ctx, eq)?;
        }
        Ok(())
    })();
    cap_delete(eq).ok();
    result
}

/// One round of [`bindings_past_the_budget_each_post_once`].
fn past_budget_round(ctx: &TestContext, eq: u64) -> TestResult
{
    let object =
        cap_create_notification(ctx.memory_base).map_err(|_| "past_budget: create failed")?;
    let result = (|| {
        let copy = cap_derive(object, RIGHTS_ALL).map_err(|_| "past_budget: derive failed")?;
        for i in 0..u64::from(PAST_BUDGET_NODES)
        {
            cap_bind_sole_reference(object, eq, CORRELATOR | i)
                .map_err(|_| "past_budget: a bind failed (a node did not come back)")?;
        }
        cap_delete(copy).map_err(|_| "past_budget: delete failed")?;
        let mut seen = [false; PAST_BUDGET_NODES as usize];
        for _ in 0..PAST_BUDGET_NODES
        {
            let entry = event_recv_entry(eq, post_wait())
                .map_err(|_| "past_budget: a binding did not post")?;
            let slot = usize::try_from(entry.tag ^ CORRELATOR)
                .ok()
                .and_then(|i| seen.get_mut(i))
                .filter(|taken| !**taken)
                .ok_or("past_budget: wrong or duplicate post")?;
            if entry.payload != 0
            {
                return Err("past_budget: wrong payload");
            }
            *slot = true;
        }
        expect_none(eq, "past_budget: a binding posted twice")
    })();
    cap_delete(object).ok();
    result
}

/// The bindings one drain pass posts: the kernel's `POST_BUDGET`.
const FIRST_PASS_NODES: u32 = 64;

/// The bindings [`leftover_posts_reach_a_busy_cpu`] leaves past the first
/// pass.
const LEFTOVER_NODES: u32 = 16;

/// Spinner threads that keep the CPUs other than the case's busy in user mode;
/// at most three, so the case's work stops growing at four CPUs. On more
/// CPUs an idle one may post the leftovers first, which the case accepts.
const BUSY_SPINNERS: usize = 3;

/// Length, in milliseconds, of the window in which no thread of the case makes
/// a syscall: many timer ticks.
const BUSY_WINDOW_MS: u64 = 200;

/// The CPU the case pins its own thread to; the spinners take the next ones.
const BUSY_CASE_CPU: u32 = 0;

// Child stacks of the spinners.
static mut SPIN_STACKS: [ChildStack; BUSY_SPINNERS] = [ChildStack::ZERO; BUSY_SPINNERS];

/// Set to end the spinners' loops.
static SPIN_STOP: AtomicBool = AtomicBool::new(false);

/// Spinners that have started their loops.
static SPIN_READY: AtomicU32 = AtomicU32::new(0);

/// Make one syscall, whose return takes every return-work bit of this CPU: a
/// bit an earlier mark on the CPU left would make the CPU's next interrupt
/// drain the table whatever the case does.
fn clear_return_work()
{
    let _ = system_info(SystemInfoType::CurrentCpu as u64);
}

/// Spin in user mode, with no syscall, until [`SPIN_STOP`] is set, then exit.
extern "C" fn busy_spinner_entry(_arg: u64) -> !
{
    clear_return_work();
    SPIN_READY.fetch_add(1, Ordering::AcqRel);
    while !SPIN_STOP.load(Ordering::Acquire)
    {
        core::hint::spin_loop();
    }
    thread_exit()
}

/// The cycle counter of the CPU the case's thread is pinned to, read as
/// `bench::Counters` reads it.
fn cycles() -> u64
{
    ::bench::Counters::open().read().cycles
}

/// Cycle-counter ticks per millisecond on this CPU, measured against the
/// kernel's elapsed-microseconds clock over 20 ms in which the thread spins
/// with no blocking call, so the CPU never idles: a CPU whose cycle counter
/// stops while it waits for an interrupt (`wfi` on some riscv64 hardware)
/// would otherwise read a fraction of the rate.
fn cycles_per_ms() -> Result<u64, &'static str>
{
    /// The span of the measurement.
    const SPAN_US: u64 = 20_000;
    let elapsed = || {
        system_info(SystemInfoType::ElapsedUs as u64)
            .map_err(|_| "busy_cpu: system_info(ElapsedUs) failed")
    };
    let us0 = elapsed()?;
    let c0 = cycles();
    let (c1, us1) = loop
    {
        let c1 = cycles();
        let us1 = elapsed()?;
        if us1.saturating_sub(us0) >= SPAN_US
        {
            break (c1, us1);
        }
    };
    let us = us1.saturating_sub(us0).max(1);
    u128::from(c1.wrapping_sub(c0))
        .saturating_mul(1000)
        .checked_div(u128::from(us))
        .and_then(|per_ms| u64::try_from(per_ms).ok())
        .filter(|&per_ms| per_ms > 0)
        .ok_or("busy_cpu: the cycle counter did not advance")
}

/// The leftovers of a drain pass reach their queue while every CPU the case
/// occupies runs user code that makes no syscall: the kernel posts them at an
/// interrupt's return to user mode, within a tick. The case binds one pass's
/// worth of bindings to one queue and sixteen more to another, the latter
/// first so that the pass takes the former, keeps the other CPUs busy with
/// spinners, makes the fall to one, and spins with no syscall; its next syscall
/// finds a leftover already posted. Fails if the leftovers wait for a syscall
/// or an idle CPU.
pub fn leftover_posts_reach_a_busy_cpu(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "busy_cpu: system_info(CpuCount) failed")?;
    let spinners = usize::try_from(cpus.saturating_sub(1))
        .unwrap_or(BUSY_SPINNERS)
        .min(BUSY_SPINNERS);
    let first = event_queue_create_observed(ctx.memory_base, FIRST_PASS_NODES, FIRST_PASS_NODES)
        .map_err(|_| "busy_cpu: event_queue_create_observed failed")?;
    let result = event_queue_create_observed(ctx.memory_base, LEFTOVER_NODES, LEFTOVER_NODES)
        .map_err(|_| "busy_cpu: event_queue_create_observed failed")
        .and_then(|rest| {
            let result = thread_set_affinity(ctx.thread_cap, BUSY_CASE_CPU)
                .map_err(|_| "busy_cpu: pin failed")
                .and_then(|()| {
                    let result = busy_window(ctx, first, rest, spinners);
                    let restore = thread_set_affinity(ctx.thread_cap, u32::MAX)
                        .map_err(|_| "busy_cpu: restore affinity failed");
                    result.and(restore)
                })
                .and_then(|()| pool_restored(ctx, first, u64::from(FIRST_PASS_NODES)))
                .and_then(|()| pool_restored(ctx, rest, u64::from(LEFTOVER_NODES)));
            cap_delete(rest).ok();
            result
        });
    cap_delete(first).ok();
    result
}

/// Yield until the case's thread runs on [`BUSY_CASE_CPU`]: a thread that
/// pins itself moves at its next pass through the scheduler, and the cycle
/// counts the case compares must all come from that CPU.
fn reach_case_cpu() -> TestResult
{
    /// Yields that give the scheduler the chance to move the thread; the
    /// bound only ends the wait of a thread that never moves.
    const MAX_YIELDS: u32 = 1000;
    let on_cpu = || system_info(SystemInfoType::CurrentCpu as u64) == Ok(u64::from(BUSY_CASE_CPU));
    for _ in 0..MAX_YIELDS
    {
        if on_cpu()
        {
            return Ok(());
        }
        let _ = thread_yield();
    }
    if on_cpu()
    {
        Ok(())
    }
    else
    {
        Err("busy_cpu: the thread did not move to its pinned CPU")
    }
}

/// Body of [`leftover_posts_reach_a_busy_cpu`], with its thread pinned to
/// [`BUSY_CASE_CPU`].
fn busy_window(ctx: &TestContext, first: u64, rest: u64, spinners: usize) -> TestResult
{
    reach_case_cpu()?;
    let object = cap_create_notification(ctx.memory_base).map_err(|_| "busy_cpu: create failed")?;
    let mut children: [Option<crate::spawn::SpawnedChild>; BUSY_SPINNERS] =
        core::array::from_fn(|_| None);
    SPIN_STOP.store(false, Ordering::Release);
    SPIN_READY.store(0, Ordering::Release);
    let result = (|| {
        let copy = cap_derive(object, RIGHTS_ALL).map_err(|_| "busy_cpu: derive failed")?;
        // The pass takes an object's newest bindings first and its first
        // binding last: the leftover queue's go first.
        for i in 0..u64::from(LEFTOVER_NODES)
        {
            cap_bind_sole_reference(object, rest, CORRELATOR | 0x80 | i)
                .map_err(|_| "busy_cpu: a leftover bind failed")?;
        }
        for i in 0..u64::from(FIRST_PASS_NODES)
        {
            cap_bind_sole_reference(object, first, CORRELATOR | i)
                .map_err(|_| "busy_cpu: a first-pass bind failed")?;
        }
        let per_ms = cycles_per_ms()?;
        start_spinners(ctx, &mut children, spinners, BUSY_FIRST_SPINNER_CPU)?;
        let ready_wait = per_ms.saturating_mul(post_wait());
        let start = cycles();
        while SPIN_READY.load(Ordering::Acquire) < u32::try_from(spinners).unwrap_or(u32::MAX)
        {
            if cycles().wrapping_sub(start) > ready_wait
            {
                return Err("busy_cpu: the spinners did not start");
            }
            core::hint::spin_loop();
        }
        // The fall to one; this delete's own drain posts the first pass.
        cap_delete(copy).map_err(|_| "busy_cpu: delete failed")?;
        let window = per_ms.saturating_mul(BUSY_WINDOW_MS);
        let start = cycles();
        while cycles().wrapping_sub(start) < window
        {
            core::hint::spin_loop();
        }
        // The first syscall since the window: a drain at its return would
        // come too late for this receive.
        let leftover = event_recv_entry(rest, TRY_ONCE);
        SPIN_STOP.store(true, Ordering::Release);
        let leftover = leftover.map_err(|_| "busy_cpu: no leftover posted within the window")?;
        let mut seen_rest = [false; LEFTOVER_NODES as usize];
        mark_post(
            &mut seen_rest,
            leftover.tag ^ (CORRELATOR | 0x80),
            leftover.payload,
        )?;
        for _ in 1..LEFTOVER_NODES
        {
            let entry = event_recv_entry(rest, post_wait())
                .map_err(|_| "busy_cpu: a leftover binding did not post")?;
            mark_post(
                &mut seen_rest,
                entry.tag ^ (CORRELATOR | 0x80),
                entry.payload,
            )?;
        }
        let mut seen_first = [false; FIRST_PASS_NODES as usize];
        for _ in 0..FIRST_PASS_NODES
        {
            let entry = event_recv_entry(first, post_wait())
                .map_err(|_| "busy_cpu: a first-pass binding did not post")?;
            mark_post(&mut seen_first, entry.tag ^ CORRELATOR, entry.payload)?;
        }
        expect_none(rest, "busy_cpu: a leftover binding posted twice")?;
        expect_none(first, "busy_cpu: a first-pass binding posted twice")
    })();
    SPIN_STOP.store(true, Ordering::Release);
    for child in children.iter_mut().flatten()
    {
        crate::spawn::wait_until_exited(child.th, crate::scaled_polls(2000)).ok();
        child.delete_thread().ok();
        child.delete_cspace().ok();
    }
    cap_delete(object).ok();
    result
}

/// Start `spinners` spinner threads, each pinned to its own CPU from
/// `first_cpu` on, into `children`.
fn start_spinners(
    ctx: &TestContext,
    children: &mut [Option<crate::spawn::SpawnedChild>; BUSY_SPINNERS],
    spinners: usize,
    first_cpu: u32,
) -> TestResult
{
    for (index, slot) in children.iter_mut().enumerate().take(spinners)
    {
        let child = crate::spawn::new_child(ctx).map_err(|_| "busy_cpu: new_child failed")?;
        let cpu = u32::try_from(index)
            .ok()
            .and_then(|i| i.checked_add(first_cpu))
            .ok_or("busy_cpu: spinner CPU out of range")?;
        // SAFETY: SPIN_STACKS is a static array reached only through
        // addr_of!; each spinner runs on its own element, and the case waits
        // for every spinner to exit before the array is used again.
        let stack_top = unsafe { ChildStack::top_at(core::ptr::addr_of!(SPIN_STACKS), index) }?;
        // SAFETY: stack_top's stack is this spinner's alone (above).
        let started = unsafe {
            crate::spawn::configure_and_start_pinned(&child, busy_spinner_entry, stack_top, 0, cpu)
        };
        *slot = Some(child);
        started?;
    }
    Ok(())
}

/// Mark the post at `index` in `seen`, checking its payload and that it
/// is the first.
fn mark_post(seen: &mut [bool], index: u64, payload: u64) -> TestResult
{
    let slot = usize::try_from(index)
        .ok()
        .and_then(|i| seen.get_mut(i))
        .filter(|taken| !**taken)
        .ok_or("busy_cpu: wrong or duplicate post")?;
    if payload != 0
    {
        return Err("busy_cpu: wrong payload");
    }
    *slot = true;
    Ok(())
}

/// The CPU of [`leftover_posts_reach_a_busy_cpu`]'s first spinner.
const BUSY_FIRST_SPINNER_CPU: u32 = BUSY_CASE_CPU + 1;

/// The CPU of the observer of
/// [`leftover_posts_while_their_cpu_stays_in_the_kernel`]; its spinners take
/// the ones after it.
const OBSERVER_CPU: u32 = BUSY_CASE_CPU + 1;

/// Spinners of [`leftover_posts_while_their_cpu_stays_in_the_kernel`], on the
/// CPUs after the case's and the observer's; at most two, so the case's work
/// stops growing at four CPUs. On more CPUs an idle one may post the
/// leftovers first, which the case accepts.
const STAY_SPINNERS: usize = 2;

/// Length, in milliseconds, of the observer's window with no syscall: several
/// timer ticks of 1 ms, and more than two, so that a window its CPU took no
/// tick in leaves a late-tick record ([`window_tick`]).
const STAY_WINDOW_MS: u64 = 3;

/// Microseconds the observer widens its window by on each side, beyond what
/// its two clock readings can be off by, before it compares the window with
/// its CPU's late-tick records ([`window_tick`]): the truncation of each clock
/// to whole microseconds.
const STAY_TICK_SLACK_US: u64 = 100;

/// Microseconds the observer waits after its poll for a tick of its CPU, so
/// that the late-tick record holds the tick that ended its window
/// ([`window_tick`]); a wait that ends first leaves the attempt inconclusive.
/// Shorter than the case's wait for the observer to finish ([`POST_WAIT_MS`]).
const STAY_TICK_WAIT_US: u64 = 1_000_000;

const _: () = assert!(
    STAY_TICK_WAIT_US < POST_WAIT_MS * 1000,
    "the observer's wait for a tick ends before the case's wait for the observer"
);

/// Pages of the probe pool ([`stay_probe`]) whose delete measures how fast the
/// case's CPU clears a pool; the first attempt's pool is sized from that rate,
/// and an attempt whose delete still ends before the observer's poll sizes the
/// next pool from the rate it measured ([`next_stay_pages`]).
const STAY_PROBE_PAGES: u64 = 4096;

/// Milliseconds a pool's delete is sized to last: the observer's window and the
/// poll's margin, with 2 ms to spare, so an observer that is running when the
/// delete starts polls inside it.
const STAY_TARGET_MS: u64 = STAY_WINDOW_MS + STAY_MARGIN_US / 1000 + 2;

/// Largest factor one attempt grows the pool by, so a delete too short to
/// measure well does not size the next pool past memory at once.
const STAY_MAX_GROWTH: u64 = 16;

/// Attempts of [`leftover_posts_while_their_cpu_stays_in_the_kernel`] whose
/// observer polled inside the delete; the case fails when they end before
/// [`STAY_POSTED`] of them found a leftover posted. A poll that came late, which
/// a loaded host makes by holding the observer's CPU off, counts against
/// nothing but the case's time ([`latency::ATTEMPT_BUDGET_US`], which ends the
/// case only once it made this many attempts of any kind): it says nothing of
/// the kernel. The attempts inside a delete stay few, since each gives a
/// kernel whose leftovers wait another chance of a stray post.
const STAY_ATTEMPTS: u32 = 8;

/// Polls inside a delete that must find a leftover posted for
/// [`leftover_posts_while_their_cpu_stays_in_the_kernel`] to pass. More than
/// one, since a kernel whose leftovers wait for their CPU still shows one now
/// and then: a later mark of the same delete makes the fired list visible to
/// any CPU's pass.
const STAY_POSTED: u32 = 3;

/// Polls inside a delete that find no post after a window in which the
/// observer's CPU took a timer tick ([`StayPoll::Empty`]), and fail
/// [`leftover_posts_while_their_cpu_stays_in_the_kernel`]. More than one,
/// since a correct kernel leaves one empty now and then: a CPU whose pass
/// claimed the leftovers can be held off by the host before it posts them,
/// which the case cannot see. A window the observer's CPU took no tick in is
/// not counted ([`StayPoll::Unticked`]).
const STAY_EMPTY: u32 = 2;

/// Microseconds the observer's poll must precede the end of the case's delete
/// by to count: more than the delete's own return drain and the reading after
/// it take.
const STAY_MARGIN_US: u64 = 1000;

/// Pages the case leaves `memory_base` above its retype cursor when it splits
/// the pools' source off it ([`StaySource`]), for the attempts' queues,
/// children and pool objects.
const STAY_HEADROOM_PAGES: u64 = 4096;

/// Splits [`StaySource::split`] tries, each for a 64th less than the last, so
/// the last tries less than a fiftieth of the first.
const STAY_SPLIT_TRIES: u32 = 256;

// Child stack of the observer.
static mut OBSERVER_STACK: ChildStack = ChildStack::ZERO;

/// Set by the case just before its delete of the pool, and cleared only at
/// the start of an attempt: an observer that runs late still makes its poll,
/// and the poll's reading of the kernel's elapsed time decides whether it
/// counts.
static DELETE_ENTERED: AtomicBool = AtomicBool::new(false);

/// Set by the case once its delete of the pool has returned and it has read the
/// kernel's elapsed time after it: an observer still in its window then polls
/// at once, and its poll is late.
static DELETE_RETURNED: AtomicBool = AtomicBool::new(false);

/// Observer state: started, finished, the kernel's elapsed microseconds read
/// just after its poll, and the entry the poll received (`NO_ENTRY` for none).
static OBSERVER_READY: AtomicBool = AtomicBool::new(false);
static OBSERVER_DONE: AtomicBool = AtomicBool::new(false);
static OBSERVER_POLLED_US: AtomicU64 = AtomicU64::new(u64::MAX);
static OBSERVER_TAG: AtomicU64 = AtomicU64::new(NO_ENTRY);
static OBSERVER_PAYLOAD: AtomicU64 = AtomicU64::new(0);

/// Cycles of the observer's window, set before it starts.
static OBSERVER_WINDOW: AtomicU64 = AtomicU64::new(0);

/// What the observer's CPU's late-tick record says of its window
/// ([`WindowTick`] as a `u32`), the window's length on the kernel's
/// elapsed-microseconds clock, and the `LATE_TICKS_SPAN` word of the record
/// whose lateness covered it (0 for none): the attempt's log line.
static OBSERVER_TICK: AtomicU32 = AtomicU32::new(WindowTick::Unknown as u32);
static OBSERVER_WINDOW_US: AtomicU64 = AtomicU64::new(0);
static OBSERVER_COVER: AtomicU64 = AtomicU64::new(0);

/// [`OBSERVER_TAG`] when the observer received nothing.
const NO_ENTRY: u64 = u64::MAX;

/// Set this thread's late-tick cursor on its CPU and read the clocks, then wait
/// in user mode, with no syscall, until the case's CPU has entered the kernel
/// for its long delete; spin for the window ([`observer_spin`]), poll `queue`
/// once and read the clocks again; record the entry, the kernel's elapsed time
/// after the poll, and whether the CPU took a tick in the window
/// ([`window_tick`]); then exit. The syscalls before it is ready come before
/// the fall, so their returns find nothing of the case's to drain.
extern "C" fn stay_observer_entry(queue: u64) -> !
{
    clear_return_work();
    // The thread's first call on its CPU sets the cursor and answers
    // InvalidState.
    let _ = late_ticks(LATE_TICKS_NEXT);
    let first = ClockReading::take();
    OBSERVER_READY.store(true, Ordering::Release);
    let mut stopped = false;
    while !DELETE_ENTERED.load(Ordering::Acquire)
    {
        if SPIN_STOP.load(Ordering::Acquire)
        {
            stopped = true;
            break;
        }
        core::hint::spin_loop();
    }
    if !stopped
    {
        let (start, end) = observer_spin();
        // The observer's first syscall since the fall: a drain at its return
        // would come too late for this receive.
        let entry = event_recv_entry(queue, TRY_ONCE);
        let last = ClockReading::take();
        OBSERVER_POLLED_US.store(
            last.map_or(u64::MAX, |reading| reading.us),
            Ordering::Relaxed,
        );
        if let Ok(entry) = entry
        {
            OBSERVER_TAG.store(entry.tag, Ordering::Relaxed);
            OBSERVER_PAYLOAD.store(entry.payload, Ordering::Relaxed);
        }
        let tick = first
            .zip(last)
            .map_or(WindowTick::Unknown, |(first, last)| {
                window_tick(first, last, start, end)
            });
        OBSERVER_TICK.store(tick as u32, Ordering::Relaxed);
    }
    OBSERVER_DONE.store(true, Ordering::Release);
    thread_exit()
}

/// The observer's spin, with no syscall: for [`OBSERVER_WINDOW`] cycles, or
/// until [`DELETE_RETURNED`] or [`SPIN_STOP`] is set. Returns the cycle
/// counter at its start and at its end.
fn observer_spin() -> (u64, u64)
{
    let window = OBSERVER_WINDOW.load(Ordering::Relaxed);
    let start = cycles();
    let mut now = start;
    while now.wrapping_sub(start) < window
        && !DELETE_RETURNED.load(Ordering::Acquire)
        && !SPIN_STOP.load(Ordering::Acquire)
    {
        core::hint::spin_loop();
        now = cycles();
    }
    (start, now)
}

/// One reading of the kernel's elapsed-microseconds clock, with the cycle
/// counter read on each side of it.
#[derive(Clone, Copy)]
struct ClockReading
{
    /// The cycle counter before the reading.
    before: u64,
    /// The kernel's elapsed microseconds.
    us: u64,
    /// The cycle counter after the reading.
    after: u64,
}

impl ClockReading
{
    /// Read the clock; `None` when `system_info(ElapsedUs)` fails.
    fn take() -> Option<Self>
    {
        let before = cycles();
        let us = system_info(SystemInfoType::ElapsedUs as u64).ok()?;
        let after = cycles();
        Some(Self { before, us, after })
    }

    /// The cycle count halfway between the two counter reads, and half the
    /// cycles between them: how far the clock's own reading can lie from the
    /// halfway count.
    fn mid(self) -> (u64, u64)
    {
        let half = self.after.wrapping_sub(self.before) / 2;
        (self.before.wrapping_add(half), half)
    }
}

/// The cycle counts `start` and `end` on the kernel's elapsed-microseconds
/// clock, interpolated between the readings `first`, taken before `start`,
/// and `last`, taken after `end`; and how far each can be off, in
/// microseconds: the larger half of a reading's counter reads, rounded up.
/// `None` when the readings do not enclose the counts.
fn window_us(
    first: ClockReading,
    last: ClockReading,
    start: u64,
    end: u64,
) -> Option<(u64, u64, u64)>
{
    let (first_mid, first_half) = first.mid();
    let (last_mid, last_half) = last.mid();
    let cycles = u128::from(last_mid.checked_sub(first_mid).filter(|&c| c > 0)?);
    let us = u128::from(last.us.checked_sub(first.us)?);
    let scale = |c: u64| {
        u128::from(c)
            .checked_mul(us)
            .and_then(|scaled| scaled.checked_div(cycles))
            .and_then(|scaled| u64::try_from(scaled).ok())
    };
    let at = |c: u64| {
        c.checked_sub(first_mid)
            .and_then(scale)
            .and_then(|since| first.us.checked_add(since))
    };
    let error = scale(first_half.max(last_half))?.saturating_add(1);
    Some((at(start)?, at(end)?, error))
}

/// What the observer's CPU's late-tick record says of its window.
#[derive(Clone, Copy, PartialEq, Eq)]
enum WindowTick
{
    /// The record cannot tell ([`window_tick`]).
    Unknown = 0,
    /// The CPU took a timer tick inside the window.
    Took = 1,
    /// The CPU took no timer tick inside the window: one tick's lateness
    /// spanned it.
    Missed = 2,
}

impl WindowTick
{
    /// The value [`OBSERVER_TICK`] holds.
    fn of(word: u32) -> Self
    {
        match word
        {
            1 => Self::Took,
            2 => Self::Missed,
            _ => Self::Unknown,
        }
    }
}

/// Whether the observer's CPU took a timer tick inside its window, the cycle
/// counts `start` to `end` placed between the clock readings `first` and
/// `last` ([`window_us`]), judged from that CPU's late-tick record once a
/// tick has followed the poll ([`tick_after_poll`]).
///
/// Each tick arms the next one a period ([`TICK_PERIOD_US`]) from its own
/// entry, so a record due at `due` and `late` microseconds late closes a
/// span from `due` less a period to `due + late` with no tick in it, and a
/// span longer than two periods with no tick ends with a tick a period or more
/// late, which the record holds. So a window longer than two periods took no
/// tick exactly when one record's span covers it. The judgement is
/// [`WindowTick::Missed`] when a record's span covers the window narrowed by
/// its placement's error and [`STAY_TICK_SLACK_US`] at each end, and
/// [`WindowTick::Took`] when none does, the window less that margin at each
/// end is longer than two periods, every record since the cursor was set has
/// been read and none was lost; otherwise [`WindowTick::Unknown`].
fn window_tick(first: ClockReading, last: ClockReading, start: u64, end: u64) -> WindowTick
{
    let Some((from, to, error)) = window_us(first, last, start, end)
    else
    {
        return WindowTick::Unknown;
    };
    OBSERVER_WINDOW_US.store(to.saturating_sub(from), Ordering::Relaxed);
    if !tick_after_poll()
    {
        return WindowTick::Unknown;
    }
    let margin = error.saturating_add(STAY_TICK_SLACK_US);
    let (inner_from, inner_to) = (from.saturating_add(margin), to.saturating_sub(margin));
    let mut covered = false;
    let mut read_all = false;
    for _ in 0..LATE_TICKS_DRAIN
    {
        let Ok(due) = late_ticks(LATE_TICKS_NEXT)
        else
        {
            return WindowTick::Unknown;
        };
        if due == 0
        {
            read_all = true;
            break;
        }
        let Ok(span) = late_ticks(LATE_TICKS_SPAN)
        else
        {
            return WindowTick::Unknown;
        };
        if due.saturating_sub(TICK_PERIOD_US) <= inner_from
            && due.saturating_add(span >> 32) >= inner_to
        {
            covered = true;
            OBSERVER_COVER.store(span, Ordering::Relaxed);
        }
    }
    if covered
    {
        return WindowTick::Missed;
    }
    let long = inner_to.saturating_sub(inner_from) > TICK_PERIOD_US.saturating_mul(2);
    if read_all && long && late_ticks(LATE_TICKS_LOST) == Ok(0)
    {
        WindowTick::Took
    }
    else
    {
        WindowTick::Unknown
    }
}

/// Wait, making syscalls, for a tick of this CPU's timer that finds this
/// thread running (`system_info(FairTicks)`), for at most
/// [`STAY_TICK_WAIT_US`]; whether one came. The tick that ended the
/// observer's window has then entered, and the late-tick record holds it if it
/// was late.
fn tick_after_poll() -> bool
{
    // The thread's first call on its CPU marks it and answers InvalidState.
    let _ = fair_ticks();
    let Ok(start) = system_info(SystemInfoType::ElapsedUs as u64)
    else
    {
        return false;
    };
    loop
    {
        match fair_ticks()
        {
            Ok(0) =>
            {}
            Ok(_) => return true,
            Err(_) => return false,
        }
        match system_info(SystemInfoType::ElapsedUs as u64)
        {
            Ok(now) if now.saturating_sub(start) <= STAY_TICK_WAIT_US =>
            {}
            _ => return false,
        }
    }
}

/// The leftovers of a drain pass reach their queue while the CPU that left
/// them stays in the kernel and every other CPU the case occupies runs user
/// code that makes no syscall: the timer tick of a CPU that runs a thread posts
/// its own drain bit while the table has work, so another CPU's interrupt return
/// to user mode posts them within a tick. The case leaves sixteen bindings past
/// one pass, as [`leftover_posts_reach_a_busy_cpu`] does, then deletes a large `CSpace`
/// pool, whose clear keeps its CPU in the kernel; an observer on the next CPU
/// spins through several ticks and polls the leftover queue while that delete
/// still runs. A probe delete that no observer watches first measures the rate
/// at which the CPU clears a pool and warms the path, so that each counted
/// attempt's pool is sized to outlast the window; a delete that still ends
/// first is retried with a pool sized from the rate it measured. The case
/// passes once [`STAY_POSTED`] observers polled inside a delete and found a
/// leftover posted, and fails once [`STAY_EMPTY`] found none after a window
/// in which the observer's CPU took a timer tick, as that CPU's late-tick
/// record shows ([`window_tick`]): a correct kernel leaves such a poll empty
/// only now and then, when a CPU stalled between its pass and its posts, and
/// the defect leaves it posted only now and then. A poll that finds none after
/// a window its CPU took no tick in, which a loaded host makes by holding the
/// vCPU's timer interrupt while the vCPU runs, or whose record cannot tell, is
/// inconclusive. The pools come from a Memory of their own ([`StaySource`]),
/// so the largest one is always there to donate. [`STAY_ATTEMPTS`] polls
/// inside a delete that reach neither count fail the case, and so does the end
/// of its time ([`latency::ATTEMPT_BUDGET_US`], or as many attempts of any kind
/// when those take longer) with too few of them, which the observer's late
/// polls use up; it says so when the largest pool's delete was
/// too short for the window. The case logs each
/// attempt's outcome, its window and what the record showed of it, and the
/// attempt that concluded with how many polls inside a delete found no post.
/// Fails if the leftovers wait for the CPU that left them, or for an idle CPU.
pub fn leftover_posts_while_their_cpu_stays_in_the_kernel(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stay: system_info(CpuCount) failed")?;
    if cpus < 2
    {
        crate::log(
            "sole_reference::leftover_posts_while_their_cpu_stays_in_the_kernel SKIP (one CPU)",
        );
        return Ok(());
    }
    let spinners = usize::try_from(cpus.saturating_sub(2))
        .unwrap_or(STAY_SPINNERS)
        .min(STAY_SPINNERS);
    let first = event_queue_create_observed(ctx.memory_base, FIRST_PASS_NODES, FIRST_PASS_NODES)
        .map_err(|_| "stay: event_queue_create_observed failed")?;
    let result = event_queue_create_observed(ctx.memory_base, LEFTOVER_NODES, LEFTOVER_NODES)
        .map_err(|_| "stay: event_queue_create_observed failed")
        .and_then(|rest| {
            let result = thread_set_affinity(ctx.thread_cap, BUSY_CASE_CPU)
                .map_err(|_| "stay: pin failed")
                .and_then(|()| {
                    let result = StaySource::with(ctx, |source| {
                        stay_attempts(ctx, source, (first, rest), spinners)
                    });
                    let restore = thread_set_affinity(ctx.thread_cap, u32::MAX)
                        .map_err(|_| "stay: restore affinity failed");
                    result.and(restore)
                })
                .and_then(|()| pool_restored(ctx, first, u64::from(FIRST_PASS_NODES)))
                .and_then(|()| pool_restored(ctx, rest, u64::from(LEFTOVER_NODES)));
            cap_delete(rest).ok();
            result
        });
    cap_delete(first).ok();
    result
}

/// The Memory the pools of [`leftover_posts_while_their_cpu_stays_in_the_kernel`]
/// are donated from, split off the top of `memory_base`. Nothing else is
/// retyped from it, so a pool's delete leaves it as it was split and it funds
/// one donation of all its pages again. On `memory_base` itself the children
/// of an attempt lie above its pool: a deleted pool's pages stay apart from the
/// free pages above them, and a larger pool fits neither.
struct StaySource
{
    memory: u64,
    /// Its size, and so the largest pool.
    pages: u64,
}

impl StaySource
{
    /// Run `f` on a source and merge it back into `memory_base` after, the
    /// error of `f` taking precedence.
    fn with(ctx: &TestContext, f: impl FnOnce(&Self) -> TestResult) -> TestResult
    {
        let source = Self::split(ctx)?;
        let result = f(&source);
        let merged = memory_merge(ctx.memory_base, source.memory)
            .map_err(|_| "stay: merging the pools' source back failed");
        result.and(merged)
    }

    /// Split the largest source that leaves `memory_base`
    /// [`STAY_HEADROOM_PAGES`] above its retype cursor. No call reads the
    /// cursor, but a split below it is refused; the available pages, which
    /// count the freed ones below it too, are where the tries start.
    fn split(ctx: &TestContext) -> Result<Self, &'static str>
    {
        const PAGE: u64 = syscall_abi::PAGE_SIZE;
        let info = |field| {
            cap_info(ctx.memory_base, field).map_err(|_| "stay: cap_info(memory_base) failed")
        };
        let size = info(CAP_INFO_MEMORY_SIZE)?;
        let mut pages =
            (info(CAP_INFO_MEMORY_AVAILABLE)? / PAGE).saturating_sub(STAY_HEADROOM_PAGES);
        let split_off = |pages: u64| {
            size.checked_sub(pages.saturating_mul(PAGE))
                .and_then(|keep| memory_split(ctx.memory_base, keep).ok())
        };
        for _ in 0..STAY_SPLIT_TRIES
        {
            if pages == 0
            {
                break;
            }
            // With the headroom, to learn that it is above the cursor.
            if let Some(tail) = split_off(pages.saturating_add(STAY_HEADROOM_PAGES))
            {
                memory_merge(ctx.memory_base, tail)
                    .map_err(|_| "stay: merging a tried split back failed")?;
                return split_off(pages)
                    .map(|memory| Self { memory, pages })
                    .ok_or("stay: splitting the pools' source off failed");
            }
            pages = pages.saturating_sub(pages.div_ceil(64));
        }
        Err(STAY_NO_MEMORY)
    }
}

/// A [`StaySource`] funds a pool of all its pages after a smaller one that had
/// an object carved from `memory_base` beside it, as an attempt's children are,
/// and that size is the one the attempts go on with after a late one at it.
/// Fails if a late attempt can choose a pool the source cannot fund.
pub fn stay_source_funds_its_largest_pool(ctx: &TestContext) -> TestResult
{
    StaySource::with(ctx, |source| {
        // A delete a tenth as long as the target asks for more than there is.
        if stay_pages_after_late(source.pages, 1, 10, source.pages) != source.pages
        {
            return Err("stay_source: the pool after a late one is not the largest");
        }
        for pages in [source.pages.div_ceil(2), source.pages]
        {
            let pool = cap_create_cspace(ctx.memory_base, 1)
                .map_err(|_| "stay_source: cap_create_cspace failed")?;
            let donated = pool_donate(source.memory, pool, pages);
            let beside = cap_create_cspace(ctx.memory_base, 1);
            let deleted = cap_delete(pool);
            let beside = beside.and_then(cap_delete);
            donated.map_err(|_| "stay_source: the source did not fund a pool")?;
            beside.map_err(|_| "stay_source: the object beside the pool failed")?;
            deleted.map_err(|_| "stay_source: pool delete failed")?;
        }
        Ok(())
    })
}

/// The attempts of [`leftover_posts_while_their_cpu_stays_in_the_kernel`],
/// with its thread pinned to [`BUSY_CASE_CPU`].
fn stay_attempts(
    ctx: &TestContext,
    source: &StaySource,
    queues: (u64, u64),
    spinners: usize,
) -> TestResult
{
    reach_case_cpu()?;
    let per_ms = cycles_per_ms()?;
    OBSERVER_WINDOW.store(per_ms.saturating_mul(STAY_WINDOW_MS), Ordering::Relaxed);
    let target = per_ms.saturating_mul(STAY_TARGET_MS);
    let probe = STAY_PROBE_PAGES.min(source.pages);
    let took = stay_probe(ctx, source, probe)?;
    let mut pages = next_stay_pages(probe, took, target, 1).min(source.pages);
    // Whether the last late attempt's pool was the largest and its delete
    // still too short.
    let mut too_short = false;
    let mut tally = StayTally::default();
    let budget = crate::scaled_bound(latency::ATTEMPT_BUDGET_US);
    let begun = crate::elapsed_us();
    while tally.attempts() < STAY_ATTEMPTS || crate::elapsed_us().saturating_sub(begun) < budget
    {
        let (outcome, took) = stay_attempt(ctx, source, queues, spinners, per_ms, pages)?;
        log_stay_attempt(tally.attempts().saturating_add(1), outcome, pages);
        if let Some(verdict) = tally.count(outcome)
        {
            if verdict.is_ok()
            {
                crate::log_args(format_args!(
                    "sole_reference::leftover_posts_while_their_cpu_stays_in_the_kernel conclusive at attempt {} ({pages} pages, {} empty, {} unticked, {} late)",
                    tally.attempts(),
                    tally.empty,
                    tally.unticked,
                    tally.late
                ));
            }
            return verdict;
        }
        // A delete that outlasted the poll keeps its pool.
        if matches!(outcome, StayPoll::Late)
        {
            too_short = took < target && pages == source.pages;
            pages = stay_pages_after_late(pages, took, target, source.pages);
        }
    }
    Err(if too_short { STAY_NO_MEMORY } else { STAY_LATE })
}

/// The attempts of [`leftover_posts_while_their_cpu_stays_in_the_kernel`] so
/// far, by what their observers' polls found.
#[derive(Default)]
struct StayTally
{
    posted: u32,
    empty: u32,
    unticked: u32,
    late: u32,
}

impl StayTally
{
    /// Every attempt made.
    fn attempts(&self) -> u32
    {
        self.inside().saturating_add(self.late)
    }

    /// The attempts whose observer polled inside the delete.
    fn inside(&self) -> u32
    {
        self.posted
            .saturating_add(self.empty)
            .saturating_add(self.unticked)
    }

    /// Count one attempt; the case's result once the attempts give one.
    fn count(&mut self, outcome: StayPoll) -> Option<TestResult>
    {
        let counted = match outcome
        {
            StayPoll::Posted => &mut self.posted,
            StayPoll::Empty => &mut self.empty,
            StayPoll::Unticked => &mut self.unticked,
            StayPoll::Late => &mut self.late,
        };
        *counted = counted.saturating_add(1);
        if self.posted >= STAY_POSTED
        {
            return Some(Ok(()));
        }
        if self.empty >= STAY_EMPTY
        {
            return Some(Err(STAY_NO_POST));
        }
        (self.inside() >= STAY_ATTEMPTS).then_some(Err(STAY_INCONCLUSIVE))
    }
}

/// Late polls use up none of the case's [`STAY_ATTEMPTS`], and the attempts
/// inside a delete still conclude it: it passes on [`STAY_POSTED`] posts, fails
/// on [`STAY_EMPTY`] empty polls, and fails when its attempts end with
/// neither. Fails if a late poll counts as an attempt, or if a kernel that
/// leaves its leftovers unposted could pass by late polls.
pub fn stay_late_polls_use_up_no_attempt(_ctx: &TestContext) -> TestResult
{
    let after_late = |outcomes: &[StayPoll]| {
        let mut tally = StayTally::default();
        for &outcome in outcomes
        {
            for _ in 0..=STAY_ATTEMPTS
            {
                if tally.count(StayPoll::Late).is_some()
                {
                    return Some(Err("stay_tally: a late poll ended the attempts"));
                }
            }
            if let Some(verdict) = tally.count(outcome)
            {
                return Some(verdict);
            }
        }
        None
    };
    if after_late(&[StayPoll::Posted; STAY_POSTED as usize]) != Some(Ok(()))
    {
        return Err("stay_tally: posts between late polls did not pass the case");
    }
    if after_late(&[StayPoll::Empty; STAY_EMPTY as usize]) != Some(Err(STAY_NO_POST))
    {
        return Err("stay_tally: empty polls between late polls did not fail the case");
    }
    if after_late(&[StayPoll::Unticked; STAY_ATTEMPTS as usize]) != Some(Err(STAY_INCONCLUSIVE))
    {
        return Err("stay_tally: attempts that concluded nothing did not end the case");
    }
    Ok(())
}

/// Where the observer's poll of one attempt of
/// [`leftover_posts_while_their_cpu_stays_in_the_kernel`] fell, and what it
/// found.
#[derive(Clone, Copy)]
enum StayPoll
{
    /// Inside the case's delete, with a leftover posted: the case's subject.
    Posted,
    /// Inside the case's delete, with no post, after a window in which the
    /// observer's CPU took a timer tick: the defect's sign, which a correct
    /// kernel shows only now and then ([`STAY_EMPTY`]).
    Empty,
    /// Inside the case's delete, with no post, after a window in which the
    /// observer's CPU took no timer tick, or whose late-tick record cannot
    /// tell ([`WindowTick`]): inconclusive, since no CPU passes without a
    /// tick while it runs user code.
    Unticked,
    /// After the case's delete returned: inconclusive.
    Late,
}

/// The failure of [`leftover_posts_while_their_cpu_stays_in_the_kernel`] when
/// [`STAY_EMPTY`] polls inside a delete, each after a window in which the
/// observer's CPU took a tick, found no leftover posted.
const STAY_NO_POST: &str = "stay: no leftover posted while their CPU stayed in the kernel, in two attempts \
     whose observer's CPU took a tick";

/// The failure of [`leftover_posts_while_their_cpu_stays_in_the_kernel`] when
/// its [`STAY_ATTEMPTS`] polls inside a delete ended before [`STAY_POSTED`]
/// found a post, or [`STAY_EMPTY`] found none after a tick.
const STAY_INCONCLUSIVE: &str =
    "stay: inconclusive (polls inside a delete gave neither enough posts nor enough ticks)";

/// The failure of [`leftover_posts_while_their_cpu_stays_in_the_kernel`] when
/// its time ended before enough observers polled inside a delete to judge it.
const STAY_LATE: &str =
    "stay: inconclusive in the case's time (too few observer polls inside a delete)";

/// Log one attempt of [`leftover_posts_while_their_cpu_stays_in_the_kernel`]:
/// its outcome and pool, its observer's window in microseconds, what the late-
/// tick record of the observer's CPU showed of the window ([`WindowTick`]),
/// and the lateness and host part of the record that covered it (0 for none).
fn log_stay_attempt(attempt: u32, outcome: StayPoll, pages: u64)
{
    let outcome = match outcome
    {
        StayPoll::Posted => "posted",
        StayPoll::Empty => "empty",
        StayPoll::Unticked => "unticked",
        StayPoll::Late => "late",
    };
    let tick = match WindowTick::of(OBSERVER_TICK.load(Ordering::Relaxed))
    {
        WindowTick::Took => "took",
        WindowTick::Missed => "missed",
        WindowTick::Unknown => "unknown",
    };
    let cover = OBSERVER_COVER.load(Ordering::Relaxed);
    crate::log_args(format_args!(
        "stay attempt {attempt}: {outcome} ({pages} pages, window_us={}, tick={tick}, late_us={}, host_us={})",
        OBSERVER_WINDOW_US.load(Ordering::Relaxed),
        cover >> 32,
        cover & u64::from(u32::MAX),
    ));
}

/// The failure of [`leftover_posts_while_their_cpu_stays_in_the_kernel`] when
/// memory has no room for the pools' source, or its time ended with the
/// largest pool's delete shorter than the observer's window needs.
const STAY_NO_MEMORY: &str = "stay: memory cannot fund a pool whose delete outlasts the window";

/// The pool of the attempt after a delete of `pages` that took `took` cycles:
/// grown so that its delete, at the rate just measured, takes at least
/// `target` cycles, by at least `least` and at most [`STAY_MAX_GROWTH`] times;
/// unchanged when the delete already took that long, since a late poll was then
/// its observer's own delay. After the probe `least` is 1; after an attempt
/// whose poll came late it is 2, so a rate the probe overstated still grows the
/// pool.
fn next_stay_pages(pages: u64, took: u64, target: u64, least: u64) -> u64
{
    if took >= target
    {
        return pages;
    }
    let growth = target.div_ceil(took.max(1)).clamp(least, STAY_MAX_GROWTH);
    pages.saturating_mul(growth)
}

/// The pool of the attempt after a late one of `pages` whose delete took
/// `took` cycles: grown ([`next_stay_pages`]), at most to the source's
/// `largest`, which a late attempt at it keeps.
fn stay_pages_after_late(pages: u64, took: u64, target: u64, largest: u64) -> u64
{
    next_stay_pages(pages, took, target, 2).min(largest)
}

/// Donate `pages` of `source` to a fresh `CSpace` pool and delete it, with no observer
/// and no spinner, on the case's pinned CPU; returns the cycles the delete took.
/// It measures the rate [`stay_attempts`] sizes its first pool from and warms
/// the delete path, so that no counted attempt is spent on either.
fn stay_probe(ctx: &TestContext, source: &StaySource, pages: u64) -> Result<u64, &'static str>
{
    let pool =
        cap_create_cspace(ctx.memory_base, 1).map_err(|_| "stay: cap_create_cspace failed")?;
    if pool_donate(source.memory, pool, pages).is_err()
    {
        cap_delete(pool).ok();
        return Err("stay: probe donation failed");
    }
    let entered = cycles();
    let deleted = cap_delete(pool);
    let took = cycles().wrapping_sub(entered);
    deleted.map_err(|_| "stay: probe delete failed")?;
    Ok(took)
}

/// One attempt with a pool of `pages`: where the observer's poll fell and what
/// it found, and beside it the cycles the delete took. Every binding is checked
/// to post once whatever the poll found.
fn stay_attempt(
    ctx: &TestContext,
    source: &StaySource,
    queues: (u64, u64),
    spinners: usize,
    per_ms: u64,
    pages: u64,
) -> Result<(StayPoll, u64), &'static str>
{
    let pool =
        cap_create_cspace(ctx.memory_base, 1).map_err(|_| "stay: cap_create_cspace failed")?;
    let Ok(object) = cap_create_notification(ctx.memory_base)
    else
    {
        cap_delete(pool).ok();
        return Err("stay: create failed");
    };
    let mut pool = Some(pool);
    let mut children: [Option<crate::spawn::SpawnedChild>; STAY_CHILDREN] =
        core::array::from_fn(|_| None);
    SPIN_STOP.store(false, Ordering::Release);
    SPIN_READY.store(0, Ordering::Release);
    DELETE_ENTERED.store(false, Ordering::Release);
    DELETE_RETURNED.store(false, Ordering::Release);
    OBSERVER_READY.store(false, Ordering::Release);
    OBSERVER_DONE.store(false, Ordering::Release);
    OBSERVER_POLLED_US.store(u64::MAX, Ordering::Relaxed);
    OBSERVER_TAG.store(NO_ENTRY, Ordering::Relaxed);
    OBSERVER_PAYLOAD.store(0, Ordering::Relaxed);
    OBSERVER_TICK.store(WindowTick::Unknown as u32, Ordering::Relaxed);
    OBSERVER_WINDOW_US.store(0, Ordering::Relaxed);
    OBSERVER_COVER.store(0, Ordering::Relaxed);
    let result = stay_window(
        ctx,
        source,
        queues,
        object,
        &mut pool,
        &mut children,
        spinners,
        per_ms,
        pages,
    )
    .and_then(|(returned_us, took)| {
        stay_collect(queues, returned_us).map(|outcome| (outcome, took))
    });
    SPIN_STOP.store(true, Ordering::Release);
    for child in children.iter_mut().flatten()
    {
        crate::spawn::wait_until_exited(child.th, crate::scaled_polls(2000)).ok();
        child.delete_thread().ok();
        child.delete_cspace().ok();
    }
    if let Some(pool) = pool
    {
        cap_delete(pool).ok();
    }
    cap_delete(object).ok();
    result
}

/// Children of an attempt: the observer, then the spinners.
const STAY_CHILDREN: usize = STAY_SPINNERS + 1;

/// The window of [`stay_attempt`]: donate `pages` of `source` to `pool`, bind the
/// queues `(first, rest)` to `object`, start the observer and the spinners
/// into `children`, make the fall to one, delete the pool (clearing `pool`
/// once it is gone, and setting [`DELETE_RETURNED`]), and wait for the
/// observer's poll. Returns the kernel's elapsed microseconds read just after
/// the pool's delete returned, and the cycles the delete took.
#[expect(
    clippy::too_many_arguments,
    reason = "the attempt's resources, which its caller releases on every path"
)]
fn stay_window(
    ctx: &TestContext,
    source: &StaySource,
    (first, rest): (u64, u64),
    object: u64,
    pool: &mut Option<u64>,
    children: &mut [Option<crate::spawn::SpawnedChild>; STAY_CHILDREN],
    spinners: usize,
    per_ms: u64,
    pages: u64,
) -> Result<(u64, u64), &'static str>
{
    let pool_cap = pool.ok_or("stay: no pool")?;
    pool_donate(source.memory, pool_cap, pages).map_err(|_| "stay: pool donation failed")?;
    let copy = cap_derive(object, RIGHTS_ALL).map_err(|_| "stay: derive failed")?;
    // The pass takes an object's newest bindings first and its first binding
    // last: the leftover queue's go first.
    for i in 0..u64::from(LEFTOVER_NODES)
    {
        cap_bind_sole_reference(object, rest, CORRELATOR | 0x80 | i)
            .map_err(|_| "stay: a leftover bind failed")?;
    }
    for i in 0..u64::from(FIRST_PASS_NODES)
    {
        cap_bind_sole_reference(object, first, CORRELATOR | i)
            .map_err(|_| "stay: a first-pass bind failed")?;
    }
    start_stay_children(ctx, rest, children, spinners)?;
    let ready_wait = per_ms.saturating_mul(post_wait());
    let start = cycles();
    while !OBSERVER_READY.load(Ordering::Acquire)
        || SPIN_READY.load(Ordering::Acquire) < u32::try_from(spinners).unwrap_or(u32::MAX)
    {
        if cycles().wrapping_sub(start) > ready_wait
        {
            return Err("stay: the observer or the spinners did not start");
        }
        core::hint::spin_loop();
    }
    // The fall to one; this delete's own drain posts the first pass and leaves
    // the rest.
    cap_delete(copy).map_err(|_| "stay: delete failed")?;
    // No syscall before the pool's delete: its return would drain the
    // leftovers on this CPU.
    DELETE_ENTERED.store(true, Ordering::Release);
    let entered = cycles();
    let deleted = cap_delete(pool_cap);
    let took = cycles().wrapping_sub(entered);
    let returned_us = system_info(SystemInfoType::ElapsedUs as u64)
        .map_err(|_| "stay: system_info(ElapsedUs) failed");
    // After the reading, so that an observer it stops polls after it.
    DELETE_RETURNED.store(true, Ordering::Release);
    deleted.map_err(|_| "stay: pool delete failed")?;
    *pool = None;
    let returned_us = returned_us?;
    let start = cycles();
    while !OBSERVER_DONE.load(Ordering::Acquire)
    {
        if cycles().wrapping_sub(start) > ready_wait
        {
            return Err("stay: the observer did not finish");
        }
        core::hint::spin_loop();
    }
    Ok((returned_us, took))
}

/// Start the observer of [`stay_attempt`] on [`OBSERVER_CPU`], polling its
/// copy of `rest`, into `children[0]`, and `spinners` spinners on the CPUs
/// after it into the rest of `children`.
fn start_stay_children(
    ctx: &TestContext,
    rest: u64,
    children: &mut [Option<crate::spawn::SpawnedChild>; STAY_CHILDREN],
    spinners: usize,
) -> TestResult
{
    let [observer, spinner_slots @ ..] = children;
    let child = crate::spawn::new_child(ctx).map_err(|_| "stay: new_child failed")?;
    let queue = cap_copy(rest, child.cs, RIGHTS_ALL);
    // SAFETY: OBSERVER_STACK is a static stack reached only through addr_of!,
    // and every attempt waits for its observer to exit before the next one
    // starts.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(OBSERVER_STACK)) };
    let started = queue
        .map_err(|_| "stay: copy into the observer failed")
        .and_then(|q| {
            // SAFETY: stack_top's stack is the observer's alone (above).
            unsafe {
                crate::spawn::configure_and_start_pinned(
                    &child,
                    stay_observer_entry,
                    stack_top,
                    q,
                    OBSERVER_CPU,
                )
            }
        });
    *observer = Some(child);
    started?;
    for (index, slot) in spinner_slots.iter_mut().enumerate().take(spinners)
    {
        let child = crate::spawn::new_child(ctx).map_err(|_| "stay: new_child failed")?;
        let cpu = u32::try_from(index)
            .ok()
            .and_then(|i| i.checked_add(OBSERVER_CPU + 1))
            .ok_or("stay: spinner CPU out of range")?;
        // SAFETY: SPIN_STACKS is a static array reached only through
        // addr_of!; each spinner runs on its own element, and the attempt
        // waits for every spinner to exit before the array is used again.
        let stack_top = unsafe { ChildStack::top_at(core::ptr::addr_of!(SPIN_STACKS), index) }?;
        // SAFETY: stack_top's stack is this spinner's alone (above).
        let started = unsafe {
            crate::spawn::configure_and_start_pinned(&child, busy_spinner_entry, stack_top, 0, cpu)
        };
        *slot = Some(child);
        started?;
    }
    Ok(())
}

/// Receive every post of [`stay_attempt`]'s bindings on the queues
/// `(first, rest)`, the observer's included, each once; then where the
/// observer's poll fell, what it found, and whether its CPU took a tick in its
/// window ([`OBSERVER_TICK`]). The delete's own return drains
/// before `returned_us` is read, so a poll is inside the delete only when its
/// reading comes [`STAY_MARGIN_US`] before that one.
fn stay_collect((first, rest): (u64, u64), returned_us: u64) -> Result<StayPoll, &'static str>
{
    let tag = OBSERVER_TAG.load(Ordering::Relaxed);
    let mut seen_rest = [false; LEFTOVER_NODES as usize];
    let mut received = 0;
    if tag != NO_ENTRY
    {
        mark_post(
            &mut seen_rest,
            tag ^ (CORRELATOR | 0x80),
            OBSERVER_PAYLOAD.load(Ordering::Relaxed),
        )?;
        received = 1;
    }
    for _ in received..LEFTOVER_NODES
    {
        let entry = event_recv_entry(rest, post_wait())
            .map_err(|_| "stay: a leftover binding did not post")?;
        mark_post(
            &mut seen_rest,
            entry.tag ^ (CORRELATOR | 0x80),
            entry.payload,
        )?;
    }
    let mut seen_first = [false; FIRST_PASS_NODES as usize];
    for _ in 0..FIRST_PASS_NODES
    {
        let entry = event_recv_entry(first, post_wait())
            .map_err(|_| "stay: a first-pass binding did not post")?;
        mark_post(&mut seen_first, entry.tag ^ CORRELATOR, entry.payload)?;
    }
    expect_none(rest, "stay: a leftover binding posted twice")?;
    expect_none(first, "stay: a first-pass binding posted twice")?;
    let polled_us = OBSERVER_POLLED_US.load(Ordering::Relaxed);
    let inside = polled_us
        .checked_add(STAY_MARGIN_US)
        .is_some_and(|bound| bound < returned_us);
    let ticked = WindowTick::of(OBSERVER_TICK.load(Ordering::Relaxed)) == WindowTick::Took;
    Ok(match (inside, tag != NO_ENTRY, ticked)
    {
        (true, true, _) => StayPoll::Posted,
        (true, false, true) => StayPoll::Empty,
        (true, false, false) => StayPoll::Unticked,
        (false, ..) => StayPoll::Late,
    })
}

/// A copy moved into another `CSpace`, the move an IPC transfer makes at
/// rendezvous: no post while the copy is in flight, since the destination's
/// reference is taken before the source's goes; one post once the moved copy
/// goes with its `CSpace`. Fails if a move dips the count to one.
pub fn moved_copy_does_not_post(ctx: &TestContext) -> TestResult
{
    with_queue(ctx, 1, |eq| {
        let object =
            cap_create_notification(ctx.memory_base).map_err(|_| "moved_copy: create failed")?;
        let result = moved_copy_on(ctx, eq, object);
        cap_delete(object).ok();
        result
    })
}

/// Body of [`moved_copy_does_not_post`] on `object`.
fn moved_copy_on(ctx: &TestContext, eq: u64, object: u64) -> TestResult
{
    let copy = cap_derive(object, RIGHTS_ALL).map_err(|_| "moved_copy: derive failed")?;
    let cs =
        cap_create_cspace(ctx.memory_base, 4).map_err(|_| "moved_copy: create_cspace failed")?;
    cap_bind_sole_reference(object, eq, CORRELATOR).map_err(|_| "moved_copy: bind failed")?;
    let moved = cap_move(copy, cs).map(|_| ());
    let quiet = expect_none(eq, "moved_copy: a post during the move");
    cap_delete(cs).map_err(|_| "moved_copy: delete_cspace failed")?;
    moved.map_err(|_| "moved_copy: move failed")?;
    quiet?;
    expect_post(
        eq,
        CORRELATOR,
        crate::scaled_bound(POST_WAIT_MS),
        "moved_copy: no post once the CSpace holding the copy went",
    )
}

/// Every capability to the queue deleted before the post: the binding keeps
/// the queue alive, and the queue's memory comes back only once the binding
/// has posted. Fails if the binding holds no reference on its queue (a post
/// to freed memory) or leaks it (the queue is never freed).
pub fn queue_outlives_its_capabilities(ctx: &TestContext) -> TestResult
{
    let available = || cap_info(ctx.memory_base, CAP_INFO_MEMORY_AVAILABLE);
    let baseline = available().map_err(|_| "queue_outlives: cap_info failed")?;
    let object =
        cap_create_notification(ctx.memory_base).map_err(|_| "queue_outlives: create failed")?;
    let copy = cap_derive(object, RIGHTS_ALL).map_err(|_| "queue_outlives: derive failed")?;
    let eq = event_queue_create_observed(ctx.memory_base, 4, 1)
        .map_err(|_| "queue_outlives: event_queue_create_observed failed")?;
    let bound = cap_bind_sole_reference(object, eq, CORRELATOR);
    cap_delete(eq).ok();
    let with_queue = available().map_err(|_| "queue_outlives: cap_info failed")?;
    cap_delete(copy).ok();
    cap_delete(object).ok();
    bound.map_err(|_| "queue_outlives: bind failed")?;
    let queue_bytes = syscall_abi::event_queue_retype_bytes(4, 1);
    if baseline.saturating_sub(with_queue) < queue_bytes
    {
        return Err("queue_outlives: the queue was freed with its last capability");
    }
    crate::spawn::wait_memory_baseline(ctx.memory_base, baseline, crate::scaled_polls(2000))
        .map_err(|_| "queue_outlives: the queue was not freed after the post")
}

/// An object that dies with no rest at one reference, its last two going in
/// one `CSpace` teardown: one post, and the nodes return to the pool. Fails
/// if a death skips the binding or leaves its node and queue reference held.
pub fn death_posts_once(ctx: &TestContext) -> TestResult
{
    with_queue(ctx, 1, |eq| {
        let object =
            cap_create_notification(ctx.memory_base).map_err(|_| "death: create failed")?;
        let cs = cap_create_cspace(ctx.memory_base, 4).map_err(|_| "death: create_cspace failed");
        let cs = match cs
        {
            Ok(cs) => cs,
            Err(e) =>
            {
                cap_delete(object).ok();
                return Err(e);
            }
        };
        let copies =
            cap_copy(object, cs, RIGHTS_ALL).and_then(|_| cap_copy(object, cs, RIGHTS_ALL));
        let bound = cap_bind_sole_reference(object, eq, CORRELATOR);
        cap_delete(object).ok();
        let quiet = expect_none(eq, "death: a post at two references");
        cap_delete(cs).map_err(|_| "death: delete_cspace failed")?;
        copies.map_err(|_| "death: copy failed")?;
        bound.map_err(|_| "death: bind failed")?;
        quiet?;
        expect_post(
            eq,
            CORRELATOR,
            crate::scaled_bound(POST_WAIT_MS),
            "death: no post at the object's death",
        )?;
        expect_none(eq, "death: a second post")
    })
}

/// A bind with no free node returns `OutOfMemory` and changes nothing.
pub fn exhausted_pool_out_of_memory(ctx: &TestContext) -> TestResult
{
    with_queue(ctx, 1, |eq| {
        let object =
            cap_create_notification(ctx.memory_base).map_err(|_| "exhausted: create failed")?;
        let copy = cap_derive(object, RIGHTS_ALL).map_err(|_| "exhausted: derive failed")?;
        let first = cap_bind_sole_reference(object, eq, CORRELATOR);
        let second = cap_bind_sole_reference(object, eq, CORRELATOR | 1);
        cap_delete(copy).ok();
        let posted = expect_post(
            eq,
            CORRELATOR,
            post_wait(),
            "exhausted: the bound node did not post",
        );
        cap_delete(object).ok();
        first.map_err(|_| "exhausted: bind failed")?;
        if second != Err(SyscallError::OutOfMemory as i64)
        {
            return Err("exhausted: a bind past the pool did not return OutOfMemory");
        }
        posted?;
        expect_none(eq, "exhausted: the refused bind posted")
    })
}

/// A bind's argument errors: a null observed handle and a queue handle that
/// names no queue return `InvalidCapability`, and a queue capability without
/// `POST` returns `InsufficientRights`, each taking no node.
pub fn bind_argument_errors(ctx: &TestContext) -> TestResult
{
    with_queue(ctx, 1, |eq| {
        let object =
            cap_create_notification(ctx.memory_base).map_err(|_| "bind_errors: create failed")?;
        let recv_only = cap_derive(eq, RIGHTS_EQ_RECV);
        let null = cap_bind_sole_reference(0, eq, 0);
        let not_queue = cap_bind_sole_reference(object, object, 0);
        let no_post = recv_only.map(|q| {
            let r = cap_bind_sole_reference(object, q, 0);
            cap_delete(q).ok();
            r
        });
        cap_delete(object).ok();
        if null != Err(SyscallError::InvalidCapability as i64)
            || not_queue != Err(SyscallError::InvalidCapability as i64)
        {
            return Err("bind_errors: a bad handle did not return InvalidCapability");
        }
        if no_post != Ok(Err(SyscallError::InsufficientRights as i64))
        {
            return Err("bind_errors: a queue without POST did not return InsufficientRights");
        }
        expect_none(eq, "bind_errors: a refused bind posted")
    })
}
