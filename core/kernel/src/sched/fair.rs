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
use super::{Requeue, WakeHint, WakeLink, is_fair_level, residence};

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
/// holds is charged before its slice ([`turn::charge_tick`]): while it lasts
/// the slice is left as it is. A running thread that a due tail thread, or a
/// passed one it has run its quantum ahead of, is to go before
/// (`PerCpuScheduler::fair_tick`) is asked to leave for the front segment,
/// keeping its turn and the rest of its slice (core/kernel/docs/scheduler.md §
/// Timer-Driven Preemption); one whose slice expires leaves at this tick
/// anyway.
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
    let charge = unsafe { turn::charge_tick(current) };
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

/// What [`change_level`] did, and what its caller still owes the CPU.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LevelChange
{
    /// Nothing is owed: the thread has the level already, or the level is
    /// written and the thread, `current` nowhere and queued nowhere, holds no
    /// more than its quantum.
    Written,
    /// The level is written, and the queued thread moved to the tail of its
    /// queue and holds no more than its quantum: the CPU is to be woken, as
    /// after a link.
    Queued,
    /// The level is written, and the thread is `current` on this CPU, or on
    /// one in its switch-out window: the CPU is asked to apply the level at its
    /// next return to user mode (`percpu::return_work::LEVEL`,
    /// [`apply_level`]).
    AtReturn,
    /// The thread is linked, and not on this CPU, which breaks residence
    /// (`sched::residence`, R1): nothing is written, so that the level goes on
    /// naming the queue that links it.
    OffResident,
}

/// Change the level of `tcb`, which resides on `sched`'s CPU, to `level`
/// (core/kernel/docs/scheduler.md § Changing a Thread's Priority). A queued
/// thread moves to the tail of its new level's queue in one step
/// (`PerCpuScheduler::relink`). One linked nowhere takes the level at the
/// link or the dispatch flip that follows, which reads it under the
/// `sched_lock`: a blocked or stopped one, and a `Ready` one a dispatch
/// has dequeued or a wake is about to link. A raised thread this CPU took from
/// the tail is no longer one its queue counted at its quantum. A turn the thread
/// has lent is out of reach here, and is cut as it comes back
/// (`turn::return_turn`, `turn::reclaim_turn`).
///
/// The slice and the turn are cut here only when the thread is `current` on
/// no CPU (`sched::residence`, R3), since the tick writes a slice under its
/// CPU's lock alone, and also between a park's commit and the thread's
/// `schedule()`. For any other thread the CPU cuts them at its next return to
/// user mode, and a thread that leaves its CPU before that keeps what it
/// holds, one quantum of its old level at most.
///
/// # Safety
/// `tcb` is valid, neither `Exited` nor `Created`, and its `sched_lock` held;
/// `sched` is the scheduler of its `resident_cpu`, whose lock is held.
pub unsafe fn change_level(
    sched: &PerCpuScheduler,
    tcb: *mut ThreadControlBlock,
    level: u8,
) -> LevelChange
{
    // SAFETY: tcb valid (contract); priority is atomic.
    let priority = unsafe { &(*tcb).priority };
    let old = priority.load(Ordering::Relaxed);
    if level == old
    {
        return LevelChange::Written;
    }
    // SAFETY: tcb valid; queued_on is atomic, and no path links the thread or
    // moves its link while its sched_lock is held.
    let linked = unsafe { (*tcb).queued_on.load(Ordering::Relaxed) } >= 0;
    if linked
        // SAFETY: sched's lock is held and tcb is valid (contract).
        && !unsafe { sched.relink(tcb, old, level) }
    {
        return LevelChange::OffResident;
    }
    if level > old
    {
        // SAFETY: sched's lock is held (contract).
        unsafe { sched.end_tail_exemption(tcb) };
    }
    // SeqCst, before the cut's read of the turn: a turn given back meanwhile is
    // cut here or by its giver (`turn::give_ticks`).
    priority.store(level, Ordering::SeqCst);
    // SAFETY: tcb valid; the save flag is atomic, and Acquire pairs with the
    // switch that published it.
    let saved = unsafe { (*tcb).context_saved.load(Ordering::Acquire) } != 0;
    if !residence::off_cpu(core::ptr::eq(sched.current(), tcb), saved)
    {
        return LevelChange::AtReturn;
    }
    // SAFETY: tcb valid, current on no CPU, and its sched_lock held.
    unsafe { turn::cut_to_level(tcb, level) };
    if linked
    {
        LevelChange::Queued
    }
    else
    {
        LevelChange::Written
    }
}

/// Apply the level of `current`, the thread running here, at a return to user
/// mode that took `percpu::return_work::LEVEL`: record it as this CPU's
/// running level, which the preemption decision after it and the wakes aimed
/// here compare against, and cut the thread's slice and turn to it. The bit can
/// outlive the thread it was posted for, which leaves another one running: that
/// one's level is recorded already and it holds no more than its quantum, so
/// nothing changes for it, or it is itself owed the cut.
///
/// # Safety
/// `current` is the running thread of `sched`'s CPU, this one, with
/// interrupts masked.
pub unsafe fn apply_level(sched: &PerCpuScheduler, current: *mut ThreadControlBlock)
{
    // Read with no lock: a write after this load posts the bit again.
    // SAFETY: current valid (contract); priority is atomic.
    let level = unsafe { (*current).priority.load(Ordering::Relaxed) };
    if level != sched.current_level()
    {
        sched.set_current_level(level);
    }
    // SAFETY: current runs here, with interrupts masked (contract).
    unsafe { turn::cut_to_level(current, level) };
}

/// The requeue a return to user mode owes `current` for a debt or a request
/// that names it, taking both: an expired slice a tick left owed sends it to
/// its queue's tail ([`Requeue::Always`]), as the tick would have; otherwise a
/// displacement request, at a fair level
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
    settle_requests(sched);
    sched.set_current(tcb);
}

/// Settle, at a selection of `schedule()` that took the thread `sched`'s CPU runs
/// again, the displacement request and the owed slice that name it. The link it
/// was selected from decides: `requeued` is how this `schedule()` requeued it,
/// `None` when a wake had linked it inside its block window.
///
/// A link behind the threads the thread owed the CPU to pays both, so its next
/// return to user mode does not requeue it once more for them: a requeue at the
/// tail or a displacement, and a wake at the tail. A link at the head pays
/// neither, and both stand for that return: a preemption's requeue, and a home
/// pass of a fair caller, which runs on as if it had not blocked, ahead of the
/// thread whose pass made the request. `percpu::return_work::PREEMPT` is posted
/// again for what stands, since a return whose own work rescheduled the thread
/// (`sched::leave_if_marked`) has taken the bit and not made the decision.
///
/// The caller holds `sched`'s lock, on its CPU, and has recorded the selected
/// thread's level there.
pub fn settle_reselected(sched: &PerCpuScheduler, requeued: Option<Requeue>)
{
    let behind = match requeued
    {
        Some(Requeue::Preempted) => false,
        Some(Requeue::Always | Requeue::Displaced | Requeue::IfRunnable) => true,
        // A wake links a thread its CPU runs at the head of the fair queue or
        // at a tail (`PerCpuScheduler::enqueue_woken`).
        None => !is_fair_level(sched.current_level()) || sched.picked_from_tail(),
    };
    if behind
    {
        settle_requests(sched);
    }
    else
    {
        sched.repost_debts();
    }
}

/// Drop the displacement request and the owed slice of `sched`'s CPU, both of
/// which name the thread it ran until now, or one whose requeue has paid them.
///
/// The caller holds `sched`'s lock, on its CPU.
#[inline]
fn settle_requests(sched: &PerCpuScheduler)
{
    sched.clear_displacement();
    sched.clear_owed_slice();
}

#[cfg(test)]
mod tests
{
    use super::super::RT_PRIORITY_MIN;
    use super::super::thread::TCB_MAGIC;
    use super::*;
    use core::sync::atomic::AtomicU32;

    /// A live, unlinked thread at `level` with its registers saved, holding
    /// `slice` ticks of slice and a turn of as many.
    fn thread(level: u8, slice: u32) -> *mut ThreadControlBlock
    {
        // SAFETY: every field of a TCB is valid when zeroed.
        let mut tcb: ThreadControlBlock = unsafe { core::mem::zeroed() };
        tcb.magic = TCB_MAGIC;
        tcb.priority = core::sync::atomic::AtomicU8::new(level);
        tcb.slice_remaining = slice;
        tcb.lent_turn = core::sync::atomic::AtomicU64::new(slice.into());
        tcb.queued_on.store(-1, Ordering::Relaxed);
        tcb.context_saved.store(1, Ordering::Relaxed);
        Box::into_raw(Box::new(tcb))
    }

    /// The level, the slice and the turn's ticks of `t`.
    fn holds(t: *mut ThreadControlBlock) -> (u8, u32, u64)
    {
        // SAFETY: a live TCB of this single-threaded test.
        let t = unsafe { &*t };
        (
            t.priority.load(Ordering::Relaxed),
            t.slice_remaining,
            turn::ticks(t.lent_turn.load(Ordering::Relaxed)),
        )
    }

    fn change(s: &PerCpuScheduler, t: *mut ThreadControlBlock, level: u8) -> LevelChange
    {
        // SAFETY: single-threaded test; t is a live TCB.
        unsafe { change_level(s, t, level) }
    }

    fn apply(s: &PerCpuScheduler)
    {
        // SAFETY: single-threaded test; the CPU's current thread is live.
        unsafe { apply_level(s, s.current()) };
    }

    fn tail(s: &PerCpuScheduler, t: *mut ThreadControlBlock, level: u8)
    {
        // SAFETY: single-threaded test; t is a live, unlinked TCB.
        assert!(unsafe { s.enqueue(t, level) });
    }

    /// A CPU that runs `t`, taken from its fair tail when `t` is fair.
    fn runs(t: *mut ThreadControlBlock) -> PerCpuScheduler
    {
        let s = PerCpuScheduler::new();
        let level = holds(t).0;
        tail(&s, t, level);
        // SAFETY: single-threaded test; the queue links live TCBs.
        assert_eq!(unsafe { s.dequeue_highest() }, t);
        s.set_current(t);
        s.set_current_level(level);
        s
    }

    // Defect caught: a thread that its CPU selects again after a link at the head
    // keeping the CPU from the caller whose pass asked for it, or from the
    // threads its expired slice owes it to, since the selection dropped what no
    // link had paid, or kept it with no return asked to decide it; or one
    // requeued behind them requeued once more.
    #[test]
    fn a_reselection_settles_only_what_its_link_paid()
    {
        let link = |s: &PerCpuScheduler, t, level, link, asks| {
            // SAFETY: single-threaded test; t is a live, unlinked TCB, and the
            // link is none at the fair queue's tail.
            assert!(unsafe { link_wake(s, t, level, link, asks) });
        };
        // Selects `t` again on a CPU whose return has taken its work, and says
        // whether the selection asks the next return for a preemption decision.
        let reselect = |s: &PerCpuScheduler, t, requeued| {
            let word: &'static AtomicU32 = Box::leak(Box::new(AtomicU32::new(0)));
            s.set_return_work(word);
            // SAFETY: single-threaded test; the queues link live TCBs.
            let next = unsafe { select_next::<false>(s, core::ptr::null_mut(), 0) };
            assert_eq!(next, t);
            settle_reselected(s, requeued);
            word.load(Ordering::Relaxed) & crate::percpu::return_work::PREEMPT != 0
        };

        // Woken at the head, inside its block window, by a home pass: the pass
        // made before it still displaces it, and an expiry still sends it to
        // the tail.
        for expired in [false, true]
        {
            let (t, passed) = (thread(4, 4), thread(4, 4));
            let s = runs(t);
            link(&s, passed, 4, WakeLink::Home, true);
            if expired
            {
                assert!(s.owe_expired_slice());
            }
            link(&s, t, 4, WakeLink::Home, true);
            assert!(reselect(&s, t, None));
            let owes = if expired
            {
                Requeue::Always
            }
            else
            {
                Requeue::Displaced
            };
            assert_eq!(return_requeue(&s, t), Some(owes));
        }

        // Preempted by a thread that left before the selection, or requeued to
        // leave the CPU, the mark withdrawn before it; owing nothing, it asks
        // for no decision.
        for owes in [false, true]
        {
            let (t, passed) = (thread(4, 4), thread(4, 4));
            let s = runs(t);
            link(&s, passed, 4, WakeLink::Home, owes);
            // SAFETY: single-threaded test; t is a live, unlinked TCB.
            assert!(unsafe { super::super::requeue_local(&s, t, 4, Requeue::Preempted) });
            assert_eq!(reselect(&s, t, Some(Requeue::Preempted)), owes);
            assert_eq!(return_requeue(&s, t), owes.then_some(Requeue::Displaced));
        }

        // Linked at the tail, by a requeue or a wake, the threads it owed the
        // CPU to gone.
        for (level, requeued) in [
            (4, Some(Requeue::Always)),
            (4, Some(Requeue::IfRunnable)),
            (4, None),
            (RT_PRIORITY_MIN, Some(Requeue::Always)),
            (RT_PRIORITY_MIN, None),
        ]
        {
            let (t, other) = (thread(level, 4), thread(level, 4));
            let s = runs(t);
            tail(&s, other, level);
            assert!(s.owe_expired_slice());
            // SAFETY: single-threaded test; the CPU runs t.
            unsafe { s.request_displacement() };
            // SAFETY: as above; the queue links live TCBs.
            assert_eq!(unsafe { s.dequeue_highest() }, other);
            tail(&s, t, level);
            assert!(!reselect(&s, t, requeued), "level {level} {requeued:?}");
            assert_eq!(return_requeue(&s, t), None, "level {level} {requeued:?}");
        }
    }

    // Defect caught: a change of the running thread's level that writes the
    // slice its CPU's tick writes, from another CPU or in the window between a
    // park's commit and the switch out; or one the CPU is not asked to apply,
    // so the thread runs on for its old quantum and a thread that now outranks
    // it waits.
    #[test]
    fn a_running_thread_keeps_its_slice_until_its_cpu_applies_the_level()
    {
        let (t, rt) = (thread(20, 20), thread(RT_PRIORITY_MIN, 10));
        let s = runs(t);
        assert_eq!(change(&s, t, 4), LevelChange::AtReturn);
        assert_eq!((holds(t), s.current_level()), ((4, 20, 20), 20));
        apply(&s);
        assert_eq!((holds(t), s.current_level()), ((4, 4, 4), 4));

        // Raised into the RT class, and lowered from it below a queued thread.
        assert_eq!(change(&s, t, RT_PRIORITY_MIN + 1), LevelChange::AtReturn);
        apply(&s);
        assert_eq!(holds(t), (RT_PRIORITY_MIN + 1, 4, 0));
        tail(&s, rt, RT_PRIORITY_MIN);
        assert!(!s.outranked());
        assert_eq!(change(&s, t, 4), LevelChange::AtReturn);
        assert!(!s.outranked(), "the CPU compares with the level it runs at");
        apply(&s);
        assert!(s.outranked(), "the thread gives way at the same return");
    }

    // Defect caught: a thread parked, or stopped, whose switch out is not
    // done, or one a dispatch has claimed and not switched to, taken for one
    // that no CPU runs.
    #[test]
    fn a_thread_in_transition_is_changed_as_a_running_one()
    {
        // Parking: its CPU has gone on to another thread, its registers not
        // yet saved.
        let (t, next) = (thread(20, 20), thread(2, 2));
        let s = runs(next);
        // SAFETY: a live TCB of this single-threaded test.
        unsafe { (*t).context_saved.store(0, Ordering::Relaxed) };
        assert_eq!(change(&s, t, 4), LevelChange::AtReturn);
        assert_eq!(holds(t), (4, 20, 20));
        // The bit finds the next thread, which it changes in nothing.
        apply(&s);
        assert_eq!((holds(next), s.current_level()), ((2, 2, 2), 2));

        // Claimed from the tail and raised before the flip: no longer one the
        // queue counted at its quantum.
        let claimed = thread(2, 2);
        let s = PerCpuScheduler::new();
        tail(&s, claimed, 2);
        // SAFETY: single-threaded test; the queue links live TCBs.
        assert_eq!(unsafe { s.dequeue_highest() }, claimed);
        s.set_current(claimed);
        assert!(!s.view().from_tail.is_null());
        assert_eq!(change(&s, claimed, 9), LevelChange::AtReturn);
        assert!(s.view().from_tail.is_null());
        assert_eq!(holds(claimed), (9, 2, 2));
    }

    // Defect caught: a thread on no CPU that runs on, once dispatched, for the
    // quantum of the level it was lowered from.
    #[test]
    fn a_thread_on_no_cpu_is_cut_with_the_change()
    {
        let (runner, parked, queued) = (thread(2, 2), thread(20, 20), thread(20, 20));
        let s = runs(runner);
        assert_eq!(change(&s, parked, 4), LevelChange::Written);
        assert_eq!(holds(parked), (4, 4, 4));
        // Raised, it holds what it held.
        assert_eq!(change(&s, parked, 9), LevelChange::Written);
        assert_eq!(holds(parked), (9, 4, 4));

        tail(&s, queued, 20);
        assert_eq!(change(&s, queued, RT_PRIORITY_MIN), LevelChange::Queued);
        assert_eq!(holds(queued), (RT_PRIORITY_MIN, 10, 0));
        assert!(s.outranked());
        // SAFETY: single-threaded test; the queue links live TCBs.
        assert_eq!(unsafe { s.dequeue_highest() }, queued);
    }

    // Defect caught: a change to the level a thread has that moves it to its
    // queue's tail, behind the threads that were behind it.
    #[test]
    fn a_change_to_the_same_level_moves_nothing()
    {
        let (runner, first, second) = (thread(2, 2), thread(4, 4), thread(4, 4));
        let s = runs(runner);
        tail(&s, first, 4);
        tail(&s, second, 4);
        assert_eq!(change(&s, first, 4), LevelChange::Written);
        assert_eq!(change(&s, runner, 2), LevelChange::Written);
        // SAFETY: single-threaded test; the queue links live TCBs.
        assert_eq!(unsafe { s.dequeue_highest() }, first);
    }

    // Defect caught: a level written over a link on another CPU, whose removal
    // then looks in the wrong queue.
    #[test]
    fn a_thread_linked_elsewhere_keeps_its_level()
    {
        let queued = thread(20, 20);
        let (here, there) = (PerCpuScheduler::new(), PerCpuScheduler::new());
        tail(&there, queued, 20);
        assert_eq!(change(&here, queued, 4), LevelChange::OffResident);
        assert_eq!(holds(queued), (20, 20, 20));
    }
}
