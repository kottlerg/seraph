// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/fair.rs

//! The steps of the fair class that tie a run queue to the turns of the
//! threads on it: the link of a wake, the link of a pull, the tick, the
//! requeue a return to user mode decides, and the choice of the thread that
//! runs next (core/kernel/docs/scheduler.md § The Fair Class as One Model).
//!
//! Each step is one decision under one CPU's run-queue lock, over a
//! [`PerCpuScheduler`] and the turn words of [`turn`](super::turn). The
//! kernel's paths take the locks, wake the CPUs and switch the contexts around
//! them. Both builds compile the steps, so the host model
//! ([`fair_model`](super::fair_model)) runs the code the kernel runs, step
//! for step beside its own rule, and a step that leaves the rule fails there.

use core::sync::atomic::Ordering;

use super::run_queue::{PerCpuScheduler, on_fair_queue};
use super::thread::{ThreadControlBlock, ThreadState};
use super::turn::{self, Returned, TickCharge};
use super::{Requeue, WakeHint, WakeLink, is_fair_level};

/// Link `tcb`, a woken thread at `priority`, on `sched` at `link`, a link
/// that is none at the fair queue's tail ([`link_wake_at_fair_tail`]). A
/// thread linked at a tail starts a turn ([`turn::start_turn`], none outside
/// the fair class); a pass or a home pass runs on the turn it has. When
/// `asks`, a home pass of a fair thread asks the CPU to displace the thread
/// it runs, whose requeue its next return to user mode decides
/// ([`return_requeue`]); none when that thread is the passed one, woken inside
/// its block window and linked at the head, which the CPU selects again.
/// Returns whether the link was created.
///
/// # Safety
/// `tcb` is valid and its `sched_lock` held, `priority` its level read
/// under that hold, and `sched`'s lock is held.
#[track_caller]
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "whether the pass asks is the waker's answer, which the wake paths hold as one"
)]
#[expect(
    clippy::inline_always,
    reason = "the link of every wake, whose callers' constant arguments fold its branches away"
)]
#[inline(always)]
pub unsafe fn link_wake(
    sched: &PerCpuScheduler,
    tcb: *mut ThreadControlBlock,
    priority: u8,
    link: WakeLink,
    asks: bool,
) -> bool
{
    // SAFETY: both locks held; tcb is valid; the link is none at the fair
    // queue's tail (contract).
    let linked = unsafe { sched.enqueue_woken_off_fair_tail(tcb, priority, link) };
    if !linked
    {
        return false;
    }
    if link == WakeLink::Tail
    {
        // SAFETY: tcb valid; its sched_lock is held and this wake linked it.
        unsafe { turn::start_turn(tcb, priority) };
    }
    if asks
        && link == WakeLink::Home
        && is_fair_level(priority)
        && !core::ptr::eq(sched.current(), tcb)
    {
        // SAFETY: sched's lock is held.
        unsafe { sched.request_displacement() };
    }
    true
}

/// [`link_wake`] of a thread at the fair `priority` at the tail of the fair
/// queue, where it starts a turn.
///
/// # Safety
/// As for [`link_wake`], with `priority` a fair level.
#[track_caller]
#[expect(
    clippy::inline_always,
    reason = "the link of the out-of-line wake at the fair queue's tail, its one caller on the \
              hot path"
)]
#[inline(always)]
pub unsafe fn link_wake_at_fair_tail(
    sched: &PerCpuScheduler,
    tcb: *mut ThreadControlBlock,
    priority: u8,
) -> bool
{
    // SAFETY: both locks held; tcb is valid; priority is a fair level
    // (contract).
    let linked = unsafe { sched.enqueue_at_fair_tail(tcb, priority) };
    if linked
    {
        // SAFETY: tcb valid; its sched_lock is held and this wake linked it.
        unsafe { turn::start_turn(tcb, priority) };
    }
    linked
}

/// The link of a thread a wake reserved for a direct switch that was not
/// made: [`link_wake`] at any end, the fair queue's tail included. Returns
/// whether the link was created.
///
/// # Safety
/// As for [`link_wake`].
#[track_caller]
pub unsafe fn link_reserved(
    sched: &PerCpuScheduler,
    tcb: *mut ThreadControlBlock,
    priority: u8,
    link: WakeLink,
) -> bool
{
    if link == WakeLink::Tail && on_fair_queue(priority)
    {
        // SAFETY: the caller's contract; priority is a fair level.
        return unsafe { link_wake_at_fair_tail(sched, tcb, priority) };
    }
    // SAFETY: the caller's contract; the link is none at the fair queue's tail.
    unsafe { link_wake(sched, tcb, priority, link, false) }
}

/// The link a pull of `tcb`, queued at `priority` on `src`, makes on the CPU
/// that takes it. A passed thread keeps its pass there: a thread in `src`'s
/// front segment, where the passes, the threads RT work preempted and those a
/// pass displaced wait on the turns they began, or a server on its caller's
/// turn wherever it is linked. Linked at the tail there, it would wait out the
/// slice of the fair thread that CPU runs, which the bound of
/// core/kernel/docs/scheduler.md § Service Call Latency does not allow. The
/// turn is read once, Relaxed: a claimant that takes it back meanwhile leaves
/// the thread one pass on its own slice.
///
/// # Safety
/// `src`'s lock is held and `tcb` is linked there at `priority`.
pub unsafe fn pull_link(
    src: &PerCpuScheduler,
    tcb: *mut ThreadControlBlock,
    priority: u8,
) -> WakeLink
{
    // SAFETY: tcb is linked on src under its held lock, so valid; lent_turn is
    // atomic.
    let word = unsafe { (*tcb).lent_turn.load(Ordering::Relaxed) };
    // SAFETY: src's lock is held and tcb linked there (contract).
    let passed = unsafe { src.in_front_segment(tcb, priority) } || turn::holds_callers_turn(word);
    if passed && is_fair_level(priority)
    {
        WakeLink::Home
    }
    else
    {
        WakeLink::Tail
    }
}

/// Link `tcb`, a thread moved from another CPU's queue, on `dst` at `link`:
/// at the tail for [`WakeLink::Tail`], or, for a fair thread a pull keeps its
/// pass ([`WakeLink::Home`]), last of the passes in `dst`'s front segment, with a
/// request to displace the thread `dst` runs. Neither starts a turn: a thread
/// moved runs on the turn it has. Returns whether the link was created.
///
/// # Safety
/// `tcb` is valid, linked nowhere, and its `sched_lock` held; `dst`'s lock is
/// held.
#[track_caller]
pub unsafe fn link_pulled(
    dst: &PerCpuScheduler,
    tcb: *mut ThreadControlBlock,
    priority: u8,
    link: WakeLink,
) -> bool
{
    // SAFETY: tcb is linked nowhere and dst's lock is held (contract).
    let linked = unsafe { dst.enqueue_woken(tcb, priority, link) };
    if linked && link == WakeLink::Home && is_fair_level(priority)
    {
        // SAFETY: dst's lock is held.
        unsafe { dst.request_displacement() };
    }
    linked
}

/// What a tick decided for the running thread ([`tick`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ticked
{
    /// The idle thread runs: nothing is charged.
    Idle,
    /// The running thread has ticks left.
    RunsOn,
    /// The running thread's slice expired; the slice it runs next is written.
    Expired,
}

/// Charge one tick to `current` and advance the fair clock. A turn the thread
/// holds is charged before its slice, cut to the level recorded for it as the
/// slice is ([`turn::charge_tick`]): while it lasts the slice is left as it
/// is. A running thread that a due tail thread, or a passed one it has run its
/// quantum ahead of, is to go before (`PerCpuScheduler::fair_tick`) is asked to
/// leave for the front segment, keeping its turn and the rest of its slice
/// (core/kernel/docs/scheduler.md § Timer-Driven Preemption); one whose slice
/// expires leaves at this tick anyway.
///
/// # Safety
/// `current` is the running thread of `sched`'s CPU, whose lock the caller
/// holds.
#[expect(
    clippy::inline_always,
    reason = "the slice accounting of the timer tick, its one caller in the kernel"
)]
#[inline(always)]
pub unsafe fn tick(sched: &PerCpuScheduler, current: *mut ThreadControlBlock) -> Ticked
{
    // SAFETY: current is valid (contract); slice_remaining is written by its
    // CPU's tick under the lock held here.
    let remaining = unsafe { (*current).slice_remaining };
    // SAFETY: current is this CPU's running thread (contract).
    let charge = unsafe { turn::charge_tick(current, sched.current_level()) };
    let charged = match charge
    {
        TickCharge::Callers | TickCharge::OwnTurn => Some((remaining, false)),
        TickCharge::OwnTurnEnds => sched.tick_outcome(1).slice_and_reschedule(),
        TickCharge::Slice => sched.tick_outcome(remaining).slice_and_reschedule(),
    };
    let Some((slice, expired)) = charged
    else
    {
        return Ticked::Idle;
    };
    // SAFETY: as for the read above.
    unsafe { (*current).slice_remaining = slice };
    // SAFETY: sched's lock is held; current is its running thread (contract).
    let leaves = unsafe { sched.fair_tick(current, charge) };
    if expired
    {
        return Ticked::Expired;
    }
    if leaves
    {
        // SAFETY: sched's lock is held.
        unsafe { sched.request_displacement() };
    }
    Ticked::RunsOn
}

/// The requeue a return to user mode owes `current` for a debt or a request
/// that names it, taking both: an expired slice a tick left owed sends it to
/// its queue's tail ([`Requeue::Always`]), as the tick would have; otherwise a
/// displacement request, at a fair level recorded and not stale
/// (`PerCpuScheduler::takes_displacement`), sends it into the front segment
/// behind the passes there ([`Requeue::Displaced`]), so a passed thread or a due
/// tail thread runs before it. `None` when neither names it.
#[inline]
pub fn return_requeue(sched: &PerCpuScheduler, current: *mut ThreadControlBlock)
-> Option<Requeue>
{
    // Each is tested by a load first: a return that owes neither, as most
    // that an outranking thread preempts, writes nothing.
    let owed = sched.slice_owed() && sched.takes_owed_slice(current);
    let displaced = sched.displacement_requested() && sched.takes_displacement(current);
    if owed
    {
        Some(Requeue::Always)
    }
    else if displaced
    {
        Some(Requeue::Displaced)
    }
    else
    {
        None
    }
}

/// The thread `sched`'s CPU runs next: `passed` when `PASS` and it is by a
/// direct switch, which no dequeue can return, linked nowhere as it is. The
/// reserved thread `passed`, at `passed_level`, is taken with no
/// link and no dequeue, before each dequeue, when `PASS` and a pass linked now
/// would be the next dequeued, which is when the link path's selection would
/// take it. The first test follows the requeue of the outgoing thread, as the
/// link path's selection follows it; a later one follows the skip of a stale
/// entry the link path skips too.
///
/// A dequeued thread that is `Stopped` or `Exited`, stopped while it was
/// queued, is skipped; the loop ends, since the dequeue returns the idle
/// thread when every queue is empty.
///
/// # Safety
/// `sched` is this CPU's, whose lock the caller holds; every thread linked on
/// it is valid; when `PASS`, `passed` is a valid thread linked nowhere.
#[expect(
    clippy::inline_always,
    reason = "the selection of every `schedule()`; out of line it costs a call and its register \
              saves on every context switch"
)]
#[inline(always)]
pub unsafe fn select_next<const PASS: bool>(
    sched: &PerCpuScheduler,
    passed: *mut ThreadControlBlock,
    passed_level: u8,
) -> *mut ThreadControlBlock
{
    loop
    {
        // SAFETY: this CPU's run-queue lock is held.
        if PASS && unsafe { sched.pass_runs_next() }
        {
            // The passed thread is taken with no dequeue, so no tail pick
            // names it, and its level is recorded here as the running level,
            // under this lock, as a dequeue records a dequeued thread's.
            // SAFETY: this CPU's run-queue lock is held, and it runs passed, a
            // thread linked nowhere (contract), next.
            unsafe { sched.record_direct_pass(passed_level) };
            return passed;
        }
        // SAFETY: this CPU's run-queue lock is held.
        let picked = unsafe { sched.dequeue_highest() };
        if core::ptr::eq(picked, sched.idle())
            || !matches!(
                // SAFETY: picked is a valid TCB from the run queue; its state
                // is always valid to read.
                unsafe { (*picked).state },
                ThreadState::Stopped | ThreadState::Exited
            )
        {
            return picked;
        }
    }
}

/// The hint of the wake of a caller whose reply found its turn as `returned`
/// says: a caller whose turn ran out goes to the tail and starts another
/// ([`WakeHint::None`]); any other is passed, by a server whose receive
/// `parked` in the reply's syscall ([`WakeHint::Sync`]) or that runs on
/// ([`WakeHint::WakerRuns`]).
#[expect(
    clippy::inline_always,
    reason = "one of the reply's hot-path choices, whose answer the wake after it folds into its own"
)]
#[inline(always)]
pub fn reply_hint(returned: Returned, parked: impl FnOnce() -> bool) -> WakeHint
{
    if returned == Returned::RanOut
    {
        WakeHint::None
    }
    else if parked()
    {
        WakeHint::Sync
    }
    else
    {
        WakeHint::WakerRuns
    }
}

/// Name `tcb` as the thread `sched`'s CPU runs. A displacement request names
/// the thread `current` held when its link or tick found it, and an owed
/// slice the thread its tick expired, so both are cleared first, under the
/// same lock: a request or a debt made from here on names `tcb`.
#[inline]
pub fn name_running(sched: &PerCpuScheduler, tcb: *mut ThreadControlBlock)
{
    sched.clear_displacement();
    sched.clear_owed_slice();
    sched.set_current(tcb);
}
