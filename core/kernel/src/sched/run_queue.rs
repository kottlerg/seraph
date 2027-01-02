// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/run_queue.rs

//! Per-CPU run queue and scheduler state.
//!
//! [`PerCpuScheduler`] owns one run queue per strict-priority (RT) level, one
//! shared by every fair level, and one for the idle level, a bitmask of
//! non-empty queues for O(1) selection of the highest, and pointers to the
//! currently running and idle TCBs. The two scheduling classes are specified
//! in core/kernel/docs/scheduler.md § Scheduling Classes.
//!
//! Locking. The `lock` field is a `crate::sync::Spinlock` that disables
//! interrupts while held, preventing timer-driven deadlock. Acquire before
//! any `enqueue`, `enqueue_at_head`, `dequeue_highest`, `remove_from_queue`,
//! `find_runnable`, or `set_current` call; all but `set_current` are `unsafe`
//! with that contract, since every CPU reaches every scheduler through a
//! shared reference. The boot exception: `sched::init` and `sched::enter` call
//! `set_current` without the lock, before the CPU concerned first schedules
//! (see `set_current`).
//!
//! Cross-CPU migration goes through `sched::relocate_ready_thread`, called by
//! `sched::migrate_ready_thread` (`sys_thread_set_affinity`) and
//! `sched::pull_unpinned_ready` (the periodic load balancer); see
//! `core/kernel/docs/scheduling-internals.md` § Lock Hierarchy rule 4 for the
//! ascending-CPU-order rule that applies whenever two scheduler locks are
//! held simultaneously.

use super::thread::ThreadControlBlock;
use super::turn::{RunsOn, TickCharge};
use super::{IDLE_PRIORITY, NUM_PRIORITY_LEVELS, RT_PRIORITY_MIN, WakeLink};
use core::cell::UnsafeCell;
use core::ptr::NonNull;
use core::sync::atomic::{
    AtomicBool, AtomicPtr, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering,
};

// ── Queue map ─────────────────────────────────────────────────────────────────

/// Run queue of the idle level. It links only the CPU's idle thread: the idle
/// loop leaves the idle thread through `schedule(Requeue::Always)`, which links
/// it here, and `dequeue_highest` takes it back when every other queue is empty
/// (or returns the idle TCB unlinked, when it was never linked).
const IDLE_QUEUE: usize = 0;

/// Run queue every fair level shares, above the idle queue and below every RT
/// queue, so the highest non-empty queue is an RT one whenever an RT thread is
/// ready.
const FAIR_QUEUE: usize = 1;

/// Run queues per CPU: the idle queue, the fair queue, and one per level from
/// [`RT_PRIORITY_MIN`] to the reserved top level.
const NUM_RUN_QUEUES: usize = FAIR_QUEUE + 1 + (NUM_PRIORITY_LEVELS - RT_PRIORITY_MIN as usize);

/// The `non_empty` bit of a stop request ([`PerCpuScheduler::request_stop`]): the
/// bit of a queue no level has, above every run queue. So it outranks every
/// thread, and the dispatch that finds it takes the idle thread, with no test
/// of its own on either path.
const STOP_QUEUE: usize = u32::BITS as usize - 1;

// `non_empty` holds one bit per run queue in a `u32`, and the stop request's.
const _: () = assert!(NUM_RUN_QUEUES <= STOP_QUEUE);

/// The `non_empty` bits of every run queue but [`IDLE_QUEUE`]: a set bit is a
/// queued thread other than the idle thread.
const QUEUED_THREAD_MASK: u32 = !((1 << IDLE_QUEUE) | (1 << STOP_QUEUE));

/// The `tick_backlog` value of a tick that found no backlog: odd, where every
/// episode [`PerCpuScheduler::backlog`] returns is even.
const NO_TICK_BACKLOG: u32 = 1;

/// How long a CPU's backlog, its queued threads other than its idle thread, has
/// stood when its tick reads it ([`PerCpuScheduler::confirm_backlog`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Backlog
{
    /// The CPU's previous tick found none, or one its dispatch has run dry
    /// since.
    New,
    /// The previous tick found the same backlog.
    Confirmed,
}

/// The run queue of every `u8` level, as [`queue_of`] computes it, so the
/// wake and link paths, which ask for several levels' queues on every wake,
/// read each with one load.
static QUEUE_OF_LEVEL: [u8; 256] = {
    let mut table = [0u8; 256];
    let mut level = 0usize;
    while level < table.len()
    {
        // queue_of(level) <= 255 - RT_PRIORITY_MIN + FAIR_QUEUE + 1 < 256.
        #[expect(
            clippy::cast_possible_truncation,
            clippy::indexing_slicing,
            reason = "level < 256 indexes a [u8; 256] table; queue_of of a u8 level is below 256"
        )]
        {
            table[level] = queue_of(level as u8) as u8;
        }
        level += 1;
    }
    table
};

/// The run queue threads at `level` link on. Monotone in `level`, so the
/// highest non-empty queue holds the highest-class ready thread.
const fn queue_of(level: u8) -> usize
{
    if level == IDLE_PRIORITY
    {
        return IDLE_QUEUE;
    }
    match level.checked_sub(RT_PRIORITY_MIN)
    {
        // An RT level's queue is its offset above the fair queue; a u8 offset
        // is far below the saturation point.
        Some(rt) => (rt as usize).saturating_add(FAIR_QUEUE + 1),
        None => FAIR_QUEUE,
    }
}

/// [`queue_of`] `level`, read from [`QUEUE_OF_LEVEL`].
#[inline]
#[expect(
    clippy::indexing_slicing,
    reason = "a u8 level indexes a 256-entry table, so the index is always in bounds"
)]
fn queue_index(level: u8) -> usize
{
    QUEUE_OF_LEVEL[usize::from(level)] as usize
}

/// Whether threads at `level` link on the fair queue: a fair level
/// (`sched::is_fair_level`), read from the queue map, so that a caller's test
/// and the link's own read one table entry and fold into one.
#[inline]
pub fn on_fair_queue(level: u8) -> bool
{
    queue_index(level) == FAIR_QUEUE
}

/// Whether a thread at `level` outranks one running at `other`: its run queue
/// is above `other`'s. Any RT level outranks a fair level and the idle level,
/// and a higher RT level a lower one; no fair level outranks another, all of
/// them sharing the fair queue (core/kernel/docs/scheduler.md § Wake
/// Preemption).
pub fn outranks(level: u8, other: u8) -> bool
{
    queue_index(level) > queue_index(other)
}

/// Halt for a link at a priority that names no run queue: one at or above
/// `NUM_PRIORITY_LEVELS`. Host test builds panic instead, so a test can
/// observe the stop.
#[cold]
fn no_run_queue() -> !
{
    #[cfg(not(test))]
    crate::fatal("enqueue: priority names no run queue");
    #[cfg(test)]
    panic!("enqueue: priority names no run queue");
}

/// The `non_empty` bits of every run queue above the queue of `level`: those
/// whose threads outrank a thread running at `level`. The highest set bit of
/// `non_empty` is above `queue_index(level)` exactly when `non_empty` has a
/// bit here, so [`PerCpuScheduler::outranked`] is an AND with no bit scan. The
/// idle queue's bit is never set: it is below every queue.
const fn queues_above(level: u8) -> u32
{
    queues_above_rank(level_rank(level))
}

/// The `non_empty` bits of every run queue above the queue of rank `rank`
/// ([`CpuRanks`]): those whose threads outrank every thread of a CPU of that
/// effective rank.
const fn queues_above_rank(rank: u32) -> u32
{
    // A rank is a queue index, below NUM_RUN_QUEUES <= 32, so the shift amount
    // is at most 32, which checked_shl maps to no bits.
    match u32::MAX.checked_shl(rank.saturating_add(1))
    {
        Some(mask) => mask,
        None => 0,
    }
}

/// The `non_empty` bits of the RT run queues: every queue above the fair
/// queue.
const RT_QUEUES: u32 = queues_above(syscall::PRIORITY_MIN);

/// The `non_empty` bits of the run queue of `level` and of every queue
/// above it: those whose threads run before a thread at `level` whose slice
/// expires, since the expiry links it at its own queue's tail
/// (core/kernel/docs/scheduler.md § Time Slice Policy).
const fn queues_from(level: u8) -> u32
{
    // A rank is a queue index, below NUM_RUN_QUEUES <= 32, so the shift amount
    // is below 32.
    match u32::MAX.checked_shl(level_rank(level))
    {
        Some(mask) => mask,
        None => 0,
    }
}

/// The run queues a push may take a waiting RT thread from
/// (core/kernel/docs/scheduler.md § Load Balancing, "RT push"): those of
/// `waiting`, the source's [`PerCpuScheduler::waiting_rt`], whose threads
/// outrank every thread of a destination whose ranks are `dst`, so the moved
/// thread runs there at once. Empty when no waiting thread would.
pub const fn push_window(waiting: u32, dst: CpuRanks) -> u32
{
    waiting & queues_above_rank(dst.effective())
}

/// A CPU's ranks as a wake's placement compares them: the rank of the level
/// its running thread was dispatched at, and that of the highest thread queued
/// on it. A level's rank is the index of its run queue, so the idle level ranks
/// 0, every fair level 1 (all of them share the fair queue), and the RT levels
/// above them in level order; a thread at a level of a higher rank outranks one
/// of a lower (`outranks`). An RT thread runs at once on a CPU whose
/// [`effective`](Self::effective) rank is below its level's
/// (core/kernel/docs/scheduler.md § Thread Assignment).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct CpuRanks
{
    /// The rank of the running thread's recorded level (`current_level`).
    pub running: u32,
    /// The rank of the highest run queue other than the idle queue that
    /// links a thread, or 0 when none does.
    pub queued: u32,
}

impl CpuRanks
{
    /// The ranks of a CPU whose running thread was dispatched at
    /// `current_level` and whose `non_empty` mask is `non_empty`. The
    /// idle queue's bit counts for nothing: it links only the idle thread. A
    /// stop request's ranks above every level, so no thread outranks a CPU that
    /// is to stop.
    pub const fn of(current_level: u8, non_empty: u32) -> Self
    {
        let queued = non_empty & !(1 << IDLE_QUEUE);
        Self {
            running: level_rank(current_level),
            queued: if queued == 0 { 0 } else { queued.ilog2() },
        }
    }

    /// The CPU's effective rank: the higher of its running and its queued
    /// rank. A thread whose level ranks above it outranks every thread the
    /// CPU runs or queues.
    pub const fn effective(self) -> u32
    {
        if self.queued > self.running
        {
            self.queued
        }
        else
        {
            self.running
        }
    }
}

/// The rank of `level` for a wake's placement: the index of its run queue
/// ([`CpuRanks`]).
pub const fn level_rank(level: u8) -> u32
{
    // queue_of(level) < NUM_RUN_QUEUES <= 32, so the narrowing is lossless.
    queue_of(level) as u32
}

/// The level of the threads a run queue other than the fair queue links:
/// `IDLE_PRIORITY` for the idle queue and its level for an RT queue.
/// [`PerCpuScheduler::dequeue_highest`] records it as the running level of a
/// thread it takes from such a queue, and [`PerCpuScheduler::find_runnable`]
/// reports it; a fair thread's level is the quantum the fair queue counted it
/// at, which no function of the queue gives.
const fn level_of_queue(index: usize) -> u8
{
    if index == IDLE_QUEUE
    {
        return IDLE_PRIORITY;
    }
    // An RT queue's offset above the fair queue is that of a u8 level, since
    // queue_of maps the u8 levels onto the RT queues, so the narrowing is
    // lossless and the sum is that level.
    #[expect(
        clippy::cast_possible_truncation,
        reason = "an RT queue's offset above the fair queue is that of a u8 level"
    )]
    let offset = index.wrapping_sub(FAIR_QUEUE + 1) as u8;
    RT_PRIORITY_MIN.wrapping_add(offset)
}

/// What a timer tick does to the running thread's slice, decided by
/// [`PerCpuScheduler::tick_outcome`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TickOutcome
{
    /// The idle thread (a zero slice): no slice accounting.
    Idle,
    /// The slice goes on with `remaining` ticks.
    Continue
    {
        /// Ticks left in the slice.
        remaining: u32,
    },
    /// The slice expired: refill it with `quantum` ticks and reschedule.
    Expired
    {
        /// The running thread's next slice.
        quantum: u32,
    },
}

impl TickOutcome
{
    /// What `timer_tick` applies: the slice to store and whether to
    /// reschedule, or `None` for the idle thread, whose slice is left alone.
    pub fn slice_and_reschedule(self) -> Option<(u32, bool)>
    {
        match self
        {
            Self::Idle => None,
            Self::Continue { remaining } => Some((remaining, false)),
            Self::Expired { quantum } => Some((quantum, true)),
        }
    }
}

// ── RunQueue ──────────────────────────────────────────────────────────────────

/// Which end of a priority level's queue a link goes to.
#[derive(Clone, Copy)]
enum QueueEnd
{
    /// Behind every queued TCB: the FIFO order of the level.
    Tail,
    /// Right behind the front segment, first of the tail, keeping the due
    /// point the TCB had there: a TCB taken from the fair queue's tail and
    /// handed back undispatched.
    TailHead,
    /// In the front segment, last of its passes.
    Pass,
    /// Last in the front segment: a TCB displaced on its own turn, ahead of
    /// which passes link until it is due.
    Last,
    /// Ahead of every queued TCB: one preempted on its own turn, ahead of which
    /// passes link until it is due, unless a pass waits there already.
    Head,
    /// Ahead of every queued TCB, first of the passes: one preempted on a
    /// caller's turn, or a passed one.
    HeadPassed,
}

/// A TCB's fair-queue bookkeeping, owned by the `lock` of the CPU whose fair
/// queue links it or is linking it: the quantum it counts in the queue's sum,
/// the ticks it ran before the link, its due point and its links in a due chain
/// ([`DueChain`]). A CPU that runs a TCB and does not link it never writes it: a
/// TCB can be linked on another CPU while it is still current on the one it
/// parks on (core/kernel/docs/scheduling-internals.md § `ThreadState`
/// Transitions, "Hard-affinity wake in the voluntary-block window"). Which part
/// of the queue the TCB stands in is its place there, which the queue's
/// `passes_end` and `front` mark, so no field holds it.
#[derive(Clone, Copy, Debug)]
pub struct FairLink
{
    /// The quantum counted in the queue's sum while the TCB is linked: its
    /// level at the link.
    pub quantum: u8,
    /// While the TCB is linked, the fair ticks it has run, on whatever turns,
    /// since the threads queued on its CPU last went ahead of it. A link behind
    /// them writes 0; a link at the head, where the TCB runs on before them,
    /// saves the count of the CPU that runs it (the `current_ran` field of
    /// [`PerCpuScheduler`]). The dispatch that takes it loads the count into
    /// that field.
    pub ran: u8,
    /// The fair-clock tick after which the TCB is due, written by a link at the
    /// tail or of a TCB that gives way in the front segment, and kept once the
    /// TCB is taken from the tail, for a hand-back that returns it to its place.
    pub due: u64,
    /// The chain member ahead of it, when it is a member other than the first.
    pub prev: ChainLink,
    /// The chain member behind it, when it is a member other than the last.
    pub next: ChainLink,
}

/// A link of the due chain: a pointer the size of one word, which its writes
/// on the tail link and dispatch paths store in one instruction.
pub type ChainLink = Option<NonNull<ThreadControlBlock>>;

impl FairLink
{
    /// A TCB no fair queue has linked.
    pub const OUT: Self = Self {
        quantum: 0,
        ran: 0,
        due: 0,
        prev: None,
        next: None,
    };
}

/// The fair link of `tcb`.
///
/// # Safety
/// `tcb` is a valid TCB, and the caller holds the lock of the CPU whose fair
/// queue links it or is linking it.
unsafe fn fair_link(tcb: *mut ThreadControlBlock) -> FairLink
{
    // SAFETY: the caller's contract; the field is owned by the held lock.
    unsafe { (*tcb).fair }
}

/// Write the due point and the due-chain links of `tcb`, leaving its counts.
///
/// # Safety
/// As for [`fair_link`].
unsafe fn set_due_link(tcb: *mut ThreadControlBlock, due: u64, prev: ChainLink, next: ChainLink)
{
    // SAFETY: the caller's contract; the field is owned by the held lock.
    let link = unsafe { (*tcb).fair };
    let link = FairLink {
        due,
        prev,
        next,
        ..link
    };
    // SAFETY: as above.
    unsafe { (*tcb).fair = link };
}

/// Write the count of fair ticks `tcb`, linked, ran before its link.
///
/// # Safety
/// As for [`fair_link`].
unsafe fn set_ran(tcb: *mut ThreadControlBlock, ran: u8)
{
    // SAFETY: the caller's contract; the field is owned by the held lock.
    unsafe { (*tcb).fair.ran = ran };
}

/// Write the due-chain link ahead of `tcb`, a chain member.
///
/// # Safety
/// As for [`fair_link`].
unsafe fn set_chain_prev(tcb: NonNull<ThreadControlBlock>, prev: ChainLink)
{
    // SAFETY: the caller's contract; the field is owned by the held lock.
    unsafe { (*tcb.as_ptr()).fair.prev = prev };
}

/// Write the due-chain link behind `tcb`, a chain member.
///
/// # Safety
/// As for [`fair_link`].
unsafe fn set_chain_next(tcb: NonNull<ThreadControlBlock>, next: ChainLink)
{
    // SAFETY: the caller's contract; the field is owned by the held lock.
    unsafe { (*tcb.as_ptr()).fair.next = next };
}

/// The CPU a scan for a thread to move away ([`PerCpuScheduler::find_runnable`])
/// takes one for, as the scan's reading of the front segment needs it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Puller
{
    /// A CPU with work of its own, behind which a moved thread waits; and the
    /// RT push, whose scan reads only RT queues.
    Busy,
    /// A CPU with no work (`has_no_work` under its lock), where a moved
    /// thread runs at once.
    Idle,
}

/// Whether a scan for a thread to move away ([`PerCpuScheduler::find_runnable`])
/// reads the fair queue's front segment.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FrontSegment
{
    /// The segment's threads run on this CPU when its running fair thread
    /// blocks, yields or expires, and the puller has work of its own: the scan
    /// skips them.
    Skip,
    /// The puller has no work, so a thread it takes runs at once: the scan
    /// reads the segment after every other thread of the queue.
    Last,
    /// RT work runs or waits ahead of them: the scan reads them, as it reads
    /// any fair thread queued behind RT work.
    Include,
}

/// The part of the fair queue a TCB stands in.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Part
{
    /// The passes, first in the front segment.
    Passes,
    /// The threads that gave way on their own turn, behind them there.
    GaveWay,
    /// The tail, behind the front segment.
    Tail,
}

/// Where [`RunQueue::remove`] found the TCB it unlinked, for the fair queue's
/// bookkeeping (`RunQueue::forget_removed`).
#[derive(Clone, Copy)]
struct Removed
{
    part: Part,
    /// The TCB that stood ahead of it in that part, when there was one.
    ahead: Option<*mut ThreadControlBlock>,
}

/// The least due point of a part of the fair queue whose TCBs wait for one, at
/// a constant cost per operation on average: the TCBs of the part that none
/// behind them there is due as early as, in their order, so that their due
/// points rise from the first to the last and the first holds the least
/// (core/kernel/docs/scheduler.md § Run Queue Structure, "The due point"). A TCB
/// outside the chain has a member behind it that stands for it. Each member is
/// linked through its [`FairLink`], and every method is called under the lock
/// that owns the queue.
struct DueChain
{
    first: ChainLink,
    last: ChainLink,
}

impl DueChain
{
    const fn new() -> Self
    {
        Self {
            first: None,
            last: None,
        }
    }

    /// Whether `tcb`, a TCB of the chain's part, is a member.
    fn holds(&self, tcb: *mut ThreadControlBlock) -> bool
    {
        // SAFETY: tcb is a valid TCB the queue links (caller).
        self.first == NonNull::new(tcb) || unsafe { fair_link(tcb) }.prev.is_some()
    }

    /// The least due point of the part, `None` when it is empty.
    fn least(&self) -> Option<u64>
    {
        // SAFETY: the chain's first is a valid TCB the queue links.
        self.first
            .map(|first| unsafe { fair_link(first.as_ptr()) }.due)
    }

    /// Whether a TCB of the part is due at fair-clock tick `clock`: the least
    /// due point is behind it.
    fn due(&self, clock: u64) -> bool
    {
        self.least().is_some_and(|due| clock > due)
    }

    /// Put `tcb`, just linked last in the part and due at `due`, last in the
    /// chain, after dropping from the chain's end every TCB due no earlier:
    /// each of those is ahead of `tcb`, so it leaves the part first and is never
    /// the least due while `tcb` is there.
    #[expect(
        clippy::inline_always,
        reason = "part of `link_tail`, inlined there for the same reason"
    )]
    #[inline(always)]
    fn append(&mut self, tcb: *mut ThreadControlBlock, due: u64)
    {
        let member = NonNull::new(tcb);
        while let Some(last) = self.last
        {
            // SAFETY: last is a chain member, a valid TCB the queue links,
            // under the owning lock the caller holds.
            let link = unsafe { fair_link(last.as_ptr()) };
            if link.due < due
            {
                break;
            }
            self.last = link.prev;
            // SAFETY: as above.
            unsafe { set_due_link(last.as_ptr(), link.due, None, None) };
        }
        match self.last
        {
            Some(last) =>
            {
                // SAFETY: as above.
                unsafe { set_chain_next(last, member) }
            }
            None => self.first = member,
        }
        // SAFETY: tcb is a valid TCB the queue just linked.
        unsafe { set_due_link(tcb, due, self.last, None) };
        self.last = member;
    }

    /// Put `tcb`, just linked first in the part and due at `due`, first in the
    /// chain when it is due earlier than the chain's first, and leave it outside
    /// otherwise, the first standing for it.
    fn push_first(&mut self, tcb: *mut ThreadControlBlock, due: u64)
    {
        if self.least().is_some_and(|least| due >= least)
        {
            // SAFETY: tcb is a valid TCB the queue just linked, under the
            // owning lock the caller holds.
            unsafe { set_due_link(tcb, due, None, None) };
            return;
        }
        let member = NonNull::new(tcb);
        match self.first
        {
            Some(first) =>
            {
                // SAFETY: first is a chain member, a valid TCB the queue links.
                unsafe { set_chain_prev(first, member) }
            }
            None => self.last = member,
        }
        // SAFETY: as for the write above.
        unsafe { set_due_link(tcb, due, None, self.first) };
        self.first = member;
    }

    /// Take `tcb`, the TCB just taken from the first place in the part, out of
    /// the chain when it leads it. One outside the chain has a member behind it
    /// standing for it.
    fn leave_first(&mut self, tcb: *mut ThreadControlBlock)
    {
        if self.first != NonNull::new(tcb)
        {
            return;
        }
        // SAFETY: tcb was the chain's first, a valid TCB, under the owning
        // lock the caller holds.
        let next = unsafe { fair_link(tcb) }.next;
        self.first = next;
        match next
        {
            Some(next) =>
            {
                // SAFETY: next is a chain member, a valid TCB the queue links.
                unsafe { set_chain_prev(next, None) }
            }
            None => self.last = None,
        }
    }

    /// Take `tcb`, a TCB a removal has just unlinked from anywhere in the part,
    /// out of the chain when it is a member. `ahead` is the TCB that was ahead
    /// of it there, when there was one: when that TCB is outside the chain, one
    /// `tcb` dropped, it inherits the due point of `tcb` and its place in the
    /// chain, so the TCBs `tcb` dropped stay due no later than the chain says
    /// (core/kernel/docs/scheduler.md § Run Queue Structure).
    fn leave(&mut self, tcb: *mut ThreadControlBlock, ahead: Option<*mut ThreadControlBlock>)
    {
        if !self.holds(tcb)
        {
            return;
        }
        // SAFETY: tcb is a valid TCB the queue just unlinked, under the
        // owning lock the caller holds.
        let link = unsafe { fair_link(tcb) };
        let heir = ahead.filter(|&p| !self.holds(p));
        if let Some(heir) = heir
        {
            // SAFETY: heir is a TCB of the part, which the queue links.
            unsafe { set_due_link(heir, link.due, link.prev, link.next) };
        }
        let heir = heir.and_then(NonNull::new);
        let after = heir.or(link.next);
        let before = heir.or(link.prev);
        match link.prev
        {
            Some(prev) =>
            {
                // SAFETY: a chain member, a valid TCB the queue links.
                unsafe { set_chain_next(prev, after) }
            }
            None => self.first = after,
        }
        match link.next
        {
            Some(next) =>
            {
                // SAFETY: as above.
                unsafe { set_chain_prev(next, before) }
            }
            None => self.last = before,
        }
    }
}

/// Intrusive FIFO queue of the ready TCBs of one run queue (a single RT level,
/// or every fair level together), except that a TCB preempted returns to the
/// head ([`enqueue_head`](Self::enqueue_head)), keeping its turn, and one
/// dequeued and handed back undispatched to where it stood: the head, or, for a
/// fair TCB taken from the tail, the first place there with the due point it
/// kept (`QueueEnd::TailHead`); one whose level changed meanwhile goes to its
/// new level's tail.
///
/// The fair queue has three parts, each a FIFO: the passes, the TCBs that gave
/// way on their own turn, and the tail. The first two are the front segment. A
/// pass links last of the passes ([`enqueue_pass`](Self::enqueue_pass)), ahead
/// of the TCBs that gave way ([`enqueue_last`](Self::enqueue_last)) and of the
/// tail, so a TCB of either of those has a due point. A TCB that gave way and is
/// due counts as a pass from the next pass on, and while a tail TCB is due a
/// dispatch takes the first TCB behind the segment
/// ([`dequeue_tail_head`](Self::dequeue_tail_head);
/// core/kernel/docs/scheduler.md § Run Queue Structure, "The due point").
struct RunQueue
{
    head: Option<*mut ThreadControlBlock>,
    tail: Option<*mut ThreadControlBlock>,
    /// The last TCB of the passes, `None` when there is none.
    passes_end: Option<*mut ThreadControlBlock>,
    /// The last TCB of the front segment, `None` when the segment is empty.
    front: Option<*mut ThreadControlBlock>,
    /// The sum of the quanta its TCBs count ([`FairLink`]), for the fair
    /// queue: one turn of every queued thread.
    queued_quanta: u32,
    /// The due points of the TCBs that gave way.
    gave_way: DueChain,
    /// The due points of the tail.
    at_tail: DueChain,
}

impl RunQueue
{
    const fn new() -> Self
    {
        Self {
            head: None,
            tail: None,
            passes_end: None,
            front: None,
            queued_quanta: 0,
            gave_way: DueChain::new(),
            at_tail: DueChain::new(),
        }
    }

    /// Count `tcb`, just linked in this fair queue at the fair level
    /// `quantum`, at that level's quantum, which is the level itself
    /// (core/kernel/docs/scheduler.md § Scheduling Classes), and record what it
    /// counts in its fair link, so that its unlink subtracts what its link
    /// added, whatever its level is by then.
    #[inline]
    fn count(&mut self, tcb: *mut ThreadControlBlock, quantum: u8)
    {
        // SAFETY: tcb is a valid TCB this queue just linked, under the owning
        // lock the caller holds; the field is owned by that lock.
        unsafe { (*tcb).fair.quantum = quantum };
        // The sum of a u8 per linked thread stays far below 2^32: a thread
        // costs pages of memory (`PerCpuScheduler::load`).
        self.queued_quanta = self.queued_quanta.wrapping_add(u32::from(quantum));
    }

    /// Take the quantum `tcb`, just unlinked from this fair queue, counted
    /// out of the queue's sum, and return it.
    #[inline]
    fn uncount(&mut self, tcb: *mut ThreadControlBlock) -> u8
    {
        // SAFETY: tcb is a valid TCB this queue just unlinked, under the owning
        // lock the caller holds.
        let quantum = unsafe { (*tcb).fair.quantum };
        debug_assert!(
            self.queued_quanta >= u32::from(quantum),
            "run_queue: fair queue sum below a linked thread's quantum"
        );
        self.queued_quanta = self.queued_quanta.wrapping_sub(u32::from(quantum));
        quantum
    }

    /// Whether a pass at fair-clock tick `clock` links behind a TCB of the front
    /// segment: one of the passes, or one that gave way and is due.
    fn passes_wait(&self, clock: u64) -> bool
    {
        self.passes_end.is_some() || self.gave_way.due(clock)
    }

    /// Undo the fair bookkeeping of `tcb`, which [`remove`](Self::remove)
    /// has just unlinked from this queue, the fair queue, at `removed`.
    fn forget_removed(&mut self, tcb: *mut ThreadControlBlock, removed: Removed)
    {
        self.uncount(tcb);
        match removed.part
        {
            Part::Passes => (),
            Part::GaveWay => self.gave_way.leave(tcb, removed.ahead),
            Part::Tail => self.at_tail.leave(tcb, removed.ahead),
        }
    }

    /// Remove and return the first tail thread, the one behind the front
    /// segment, or `None` when there is none. The caller does the fair
    /// bookkeeping.
    fn dequeue_tail_head(&mut self) -> Option<*mut ThreadControlBlock>
    {
        let Some(front) = self.front
        else
        {
            return self.dequeue();
        };
        // SAFETY: front is a valid TCB linked on this queue.
        let first = unsafe { (*front).run_queue_next }?;
        // SAFETY: first is a valid TCB linked on this queue.
        let next = unsafe { (*first).run_queue_next };
        // SAFETY: as for front above.
        unsafe { (*front).run_queue_next = next };
        if self.tail == Some(first)
        {
            self.tail = Some(front);
        }
        // SAFETY: as for first above.
        unsafe { (*first).run_queue_next = None };
        Some(first)
    }

    /// Link `tcb`, passed at fair-clock tick `clock`, last of the passes. The
    /// TCBs that gave way and are due go before it, and count as passes from
    /// then on. Each is crossed once, so the link takes a constant time on
    /// average.
    #[track_caller]
    #[expect(
        clippy::inline_always,
        reason = "the link of every pass; out of line it costs a call and its register saves on \
                  the wake path"
    )]
    #[inline(always)]
    fn enqueue_pass(&mut self, tcb: *mut ThreadControlBlock, clock: u64, quantum: u8)
    {
        while self.gave_way.due(clock)
        {
            // The chain has a member, so a TCB that gave way stands there.
            let Some(due) = self.behind(self.passes_end)
            else
            {
                break;
            };
            self.gave_way.leave_first(due);
            self.passes_end = Some(due);
        }
        let ahead = self.passes_end;
        self.link_behind(ahead, tcb);
        if self.front == ahead
        {
            self.front = Some(tcb);
        }
        self.passes_end = Some(tcb);
        self.count(tcb, quantum);
        // SAFETY: tcb is a valid TCB this queue just linked, under the owning
        // lock the caller holds.
        unsafe { set_ran(tcb, 0) };
    }

    /// The TCB behind `ahead`, one of this queue, or the head when that is
    /// `None`.
    fn behind(&self, ahead: Option<*mut ThreadControlBlock>) -> Option<*mut ThreadControlBlock>
    {
        match ahead
        {
            Some(ahead) =>
            {
                // SAFETY: ahead is a valid TCB linked on this queue.
                unsafe { (*ahead).run_queue_next }
            }
            None => self.head,
        }
    }

    /// Link `tcb`, displaced on its own turn, last in the front segment, due at
    /// `due`.
    #[track_caller]
    fn enqueue_last(&mut self, tcb: *mut ThreadControlBlock, due: u64, quantum: u8)
    {
        self.link_behind(self.front, tcb);
        self.front = Some(tcb);
        self.count(tcb, quantum);
        self.gave_way.append(tcb, due);
        // SAFETY: as in enqueue_pass.
        unsafe { set_ran(tcb, 0) };
    }

    /// Link `tcb` right behind `ahead`, a TCB of this queue, or at the head
    /// when it is `None`, leaving `front` as it is. The double-enqueue
    /// tripwires are [`enqueue`](Self::enqueue)'s.
    #[track_caller]
    #[expect(
        clippy::inline_always,
        reason = "part of `enqueue_pass`, inlined there for the same reason"
    )]
    #[inline(always)]
    fn link_behind(&mut self, ahead: Option<*mut ThreadControlBlock>, tcb: *mut ThreadControlBlock)
    {
        let Some(ahead) = ahead
        else
        {
            self.enqueue_head(tcb);
            return;
        };
        #[cfg(debug_assertions)]
        #[expect(
            clippy::pointer_format,
            reason = "the TCB address is printed only in an assertion message, which the panic \
                      handler writes through the serial-only `console::panic_write_fmt`"
        )]
        // SAFETY: tcb is a valid live TCB pointer; the caller holds the owning
        // scheduler.lock so its link fields are stable.
        unsafe {
            assert!(
                (*tcb).run_queue_next.is_none() && self.tail != Some(tcb),
                "run_queue::link_behind: tcb {tcb:p} already linked — double-enqueue",
            );
        }
        // SAFETY: ahead is a valid TCB linked on this queue.
        let next = unsafe { (*ahead).run_queue_next };
        // SAFETY: tcb is a valid, unlinked TCB.
        unsafe { (*tcb).run_queue_next = next };
        // SAFETY: as for ahead above.
        unsafe { (*ahead).run_queue_next = Some(tcb) };
        if self.tail == Some(ahead)
        {
            self.tail = Some(tcb);
        }
    }

    /// Append `tcb` to the tail of the queue (FIFO scheduling within the queue).
    ///
    /// A non-`None` `tcb.run_queue_next` on entry or `tail == Some(tcb)`
    /// indicates the caller is attempting a double-enqueue of a thread
    /// that is already linked — the intrusive list would become a
    /// self-cycle (`tail.next = Some(tail)`). The debug-only tripwire
    /// below catches issue #117/#244 family races; the original site
    /// reproduced as `head=tail=tcb` (single-element queue, second enqueue
    /// from a duplicate wake source). It reports the prior link's breadcrumb
    /// (recorded by [`PerCpuScheduler::enqueue`]) so the racing call site is
    /// named alongside the current one. `#[track_caller]` propagates the
    /// panic location to the kernel's `#[panic_handler]`
    /// (`core/kernel/src/main.rs`), so the panic banner names the
    /// current call site (e.g. `enqueue_and_wake` in `core/kernel/src/sched/mod.rs`).
    #[track_caller]
    fn enqueue(&mut self, tcb: *mut ThreadControlBlock)
    {
        // Double-enqueue tripwire (issue #244). Gated on `debug_assertions`
        // rather than `debug_assert!` so it can read the debug-only
        // `last_enqueue` breadcrumb field, which is absent in release.
        #[cfg(debug_assertions)]
        #[expect(
            clippy::multiple_unsafe_ops_per_block,
            reason = "every access reads a field of `tcb`, a live TCB whose fields the owning \
                      scheduler lock, held by the caller, keeps stable"
        )]
        #[expect(
            clippy::pointer_format,
            reason = "the TCB address is printed only in an assertion message, which the panic \
                      handler writes through the serial-only `console::panic_write_fmt`"
        )]
        // SAFETY: tcb is a valid live TCB pointer; the caller holds
        // the owning scheduler.lock so these fields are stable.
        unsafe {
            let tid = (*tcb).thread_id;
            let prior = (*tcb).last_enqueue;
            let cur_ipc = (*tcb).ipc_state;
            let cur_pref = (*tcb).resident_cpu;
            assert!(
                (*tcb).run_queue_next.is_none(),
                "run_queue::enqueue: tcb {tcb:p} tid={tid} already linked \
                 (run_queue_next != None) — double-enqueue; \
                 prior={prior:?}; now ipc={cur_ipc:?} pref={cur_pref}",
            );
            assert!(
                self.tail != Some(tcb),
                "run_queue::enqueue: tcb {tcb:p} tid={tid} is already this \
                 queue's tail (head={head:?}) — double-enqueue or stale tail; \
                 prior={prior:?}; now ipc={cur_ipc:?} pref={cur_pref}",
                head = self.head,
            );
        }
        // SAFETY: tcb is a valid live TCB pointer.
        unsafe { (*tcb).run_queue_next = None };

        match self.tail
        {
            None =>
            {
                self.head = Some(tcb);
                self.tail = Some(tcb);
            }
            Some(tail) =>
            {
                // SAFETY: tail is a valid live TCB pointer.
                unsafe { (*tail).run_queue_next = Some(tcb) };
                self.tail = Some(tcb);
            }
        }
    }

    /// Insert `tcb` at the head of the queue, ahead of every queued TCB: the
    /// place a TCB just dequeued from it held. The double-enqueue tripwires
    /// are [`enqueue`](Self::enqueue)'s.
    #[track_caller]
    fn enqueue_head(&mut self, tcb: *mut ThreadControlBlock)
    {
        #[cfg(debug_assertions)]
        #[expect(
            clippy::multiple_unsafe_ops_per_block,
            reason = "every access reads a field of `tcb`, a live TCB whose fields the owning \
                      scheduler lock, held by the caller, keeps stable"
        )]
        #[expect(
            clippy::pointer_format,
            reason = "the TCB address is printed only in an assertion message, which the panic \
                      handler writes through the serial-only `console::panic_write_fmt`"
        )]
        // SAFETY: tcb is a valid live TCB pointer; the caller holds the owning
        // scheduler.lock so these fields are stable.
        unsafe {
            let tid = (*tcb).thread_id;
            assert!(
                (*tcb).run_queue_next.is_none() && self.tail != Some(tcb),
                "run_queue::enqueue_head: tcb {tcb:p} tid={tid} already linked \
                 — double-enqueue; prior={:?}",
                (*tcb).last_enqueue,
            );
        }
        // SAFETY: tcb is a valid live TCB pointer.
        unsafe { (*tcb).run_queue_next = self.head };
        if self.head.is_none()
        {
            self.tail = Some(tcb);
        }
        self.head = Some(tcb);
    }

    /// Remove and return the head TCB, or `None` if empty.
    fn dequeue(&mut self) -> Option<*mut ThreadControlBlock>
    {
        let head = self.head?;
        if self.passes_end == Some(head)
        {
            self.passes_end = None;
        }
        if self.front == Some(head)
        {
            self.front = None;
        }
        // SAFETY: head is a valid TCB.
        self.head = unsafe { (*head).run_queue_next };
        if self.head.is_none()
        {
            self.tail = None;
        }
        // SAFETY: head is a valid TCB.
        unsafe { (*head).run_queue_next = None };
        Some(head)
    }

    fn is_empty(&self) -> bool
    {
        self.head.is_none()
    }

    /// Find the first TCB in this queue satisfying `pred`. Returns the TCB
    /// pointer without removing it; the caller decides whether to migrate
    /// or skip. Read-only walk.
    ///
    /// O(n) in queue length. Caller MUST hold the owning
    /// `PerCpuScheduler.lock`.
    fn find_first_where<F>(
        &self,
        front: FrontSegment,
        mut pred: F,
    ) -> Option<*mut ThreadControlBlock>
    where
        F: FnMut(*mut ThreadControlBlock) -> bool,
    {
        let Some(end) = self.front.filter(|_| front != FrontSegment::Include)
        else
        {
            return Self::first_from(self.head, None, &mut pred);
        };
        // SAFETY: end is a valid TCB linked on this queue.
        let behind = unsafe { (*end).run_queue_next };
        let found = Self::first_from(behind, None, &mut pred);
        if found.is_some() || front == FrontSegment::Skip
        {
            return found;
        }
        Self::first_from(self.head, behind, &mut pred)
    }

    /// The first TCB satisfying `pred` from `from` up to, not including,
    /// `stop` (`None`: the end of the queue).
    fn first_from<F>(
        from: Option<*mut ThreadControlBlock>,
        stop: Option<*mut ThreadControlBlock>,
        pred: &mut F,
    ) -> Option<*mut ThreadControlBlock>
    where
        F: FnMut(*mut ThreadControlBlock) -> bool,
    {
        let mut cur = from;
        while let Some(c) = cur
            && cur != stop
        {
            if pred(c)
            {
                return Some(c);
            }
            // SAFETY: c is a valid TCB; run_queue_next is always readable.
            cur = unsafe { (*c).run_queue_next };
        }
        None
    }

    /// Whether `tcb` is linked in this queue's front segment: at or ahead of
    /// its last TCB, found by a walk from the head, apart from the scans'
    /// reading of the segment, which start behind it.
    ///
    /// O(n) in the segment's length. Caller MUST hold the owning
    /// `PerCpuScheduler.lock`.
    fn in_front_segment(&self, tcb: *mut ThreadControlBlock) -> bool
    {
        let Some(end) = self.front
        else
        {
            return false;
        };
        let mut cur = self.head;
        while let Some(c) = cur
        {
            if core::ptr::eq(c, tcb)
            {
                return true;
            }
            if core::ptr::eq(c, end)
            {
                return false;
            }
            // SAFETY: c is a valid TCB; run_queue_next is always readable.
            cur = unsafe { (*c).run_queue_next };
        }
        false
    }

    /// Remove a specific TCB from the queue, returning where it stood, or
    /// `None` when the queue does not link it.
    ///
    /// O(n) in queue length. Used by `remove_from_queue` to drain or relocate
    /// a queued thread, and by `relink`.
    fn remove(&mut self, tcb: *mut ThreadControlBlock) -> Option<Removed>
    {
        let (passes_end, front) = (self.passes_end, self.front);
        // The part of the TCB behind `ahead`, the last one read.
        let part_behind = |part: Part, ahead: Option<*mut ThreadControlBlock>| {
            if ahead == front
            {
                Part::Tail
            }
            else if ahead == passes_end
            {
                Part::GaveWay
            }
            else
            {
                part
            }
        };
        let mut part = part_behind(Part::Passes, None);
        // The TCB ahead of the one read, in its part.
        let mut ahead: Option<*mut ThreadControlBlock> = None;
        let mut prev: Option<*mut ThreadControlBlock> = None;
        let mut cur = self.head;

        while let Some(c) = cur
        {
            if core::ptr::eq(c, tcb)
            {
                // SAFETY: c is a valid TCB.
                let next = unsafe { (*c).run_queue_next };
                match prev
                {
                    None => self.head = next,
                    Some(p) =>
                    {
                        // SAFETY: prev is a valid live TCB pointer.
                        unsafe { (*p).run_queue_next = next }
                    }
                }
                if self.tail == Some(c)
                {
                    self.tail = prev;
                }
                if self.passes_end == Some(c)
                {
                    self.passes_end = prev;
                }
                if self.front == Some(c)
                {
                    self.front = prev;
                }
                // SAFETY: c is a valid TCB.
                unsafe { (*c).run_queue_next = None };
                return Some(Removed { part, ahead });
            }
            let next_part = part_behind(part, cur);
            ahead = cur.filter(|_| next_part == part);
            part = next_part;
            prev = cur;
            // SAFETY: c is a valid TCB.
            cur = unsafe { (*c).run_queue_next };
        }

        None
    }
}

// ── PerCpuScheduler ───────────────────────────────────────────────────────────

/// Per-CPU scheduler state: priority run queues, current thread, and idle thread.
///
/// Every CPU reaches every scheduler through a shared reference
/// (`sched::scheduler_for`), so no field is reached through a `&mut` that
/// another CPU could alias. The run queues are the one non-atomic state: they
/// sit in an `UnsafeCell` owned by [`lock`](Self::lock), under the exception of
/// docs/coding-standards.md § Concurrency, and are reached only through the
/// `unsafe` methods whose contract is that the caller holds `lock`
/// (core/kernel/docs/scheduling-internals.md § Lock Hierarchy records the
/// owner of each field). Every other field is atomic or the lock itself.
pub struct PerCpuScheduler
{
    /// The FIFO run queues, indexed by `queue_index` of a level: the idle
    /// queue, the fair queue, then one per RT level, lowest first; see
    /// [`RunQueue`] for the head re-link that keeps a deferred TCB's turn.
    /// Owned by `lock`.
    queues: UnsafeCell<[RunQueue; NUM_RUN_QUEUES]>,

    /// Bitmask: bit N, below `NUM_RUN_QUEUES` (13), is set iff `queues[N]` is
    /// non-empty. Enables O(1) selection of the highest non-empty queue. Bit
    /// [`STOP_QUEUE`] names no queue: it is set while this CPU is asked to stop
    /// ([`request_stop`](Self::request_stop)).
    ///
    /// Atomic so the idle loop can read it without acquiring the lock; the
    /// Release/Acquire pairing is specified in
    /// core/kernel/docs/scheduling-internals.md § Atomic Ordering Invariants.
    non_empty: AtomicU32,

    /// Currently executing TCB on this CPU (non-null after `init`). Written by
    /// `init` on the boot CPU before any CPU schedules, and by `sched::enter`
    /// for CPU 0 without `lock` (its boot dispatch of init, before CPU 0 first
    /// schedules), then only by this CPU, under `lock`; read by any CPU, under
    /// `lock` or as a lock-free snapshot that a later check re-decides.
    current: crate::sync::atomic::AtomicPtr<ThreadControlBlock>,

    /// Idle TCB for this CPU (non-null after `init`); written once by `init`
    /// before the CPU schedules.
    idle: AtomicPtr<ThreadControlBlock>,

    /// Level of `current` as of its dispatch. Written only by this CPU, with
    /// interrupts masked, where it dispatches a thread: first under `lock` by
    /// the dispatch that takes the thread (`dequeue_highest` records the level
    /// the fair queue counted it at, or its RT queue's; the direct switch,
    /// through [`record_direct_pass`](Self::record_direct_pass), the level the
    /// pass's reservation read), before `schedule()` names it `current` and
    /// drops `lock`, so a tail link another CPU makes before the dispatch flip
    /// counts it ([`due_point`](Self::due_point)), with `outranking` left as it
    /// was until the flip; then `schedule()`'s dispatch flip under the incoming
    /// thread's `sched_lock`, its same-thread re-mark under the running
    /// thread's, `IDLE_PRIORITY` when it switches to idle, and `sched::enter`'s
    /// boot dispatch of init; and where a return to user mode applies a change
    /// of the running thread's priority (`fair::apply_level`). Read by this CPU, by its `timer_tick`, through
    /// [`tick_outcome`](Self::tick_outcome) (its returns to user mode compare
    /// its mask, `outranking`); by a tail link on any CPU, under `lock`,
    /// through [`due_point`](Self::due_point); and by a wake's placement on any
    /// CPU, as a hint, through [`ranks`](Self::ranks). It stands in for
    /// `(*current).priority`, so none of them reads the thread's block, and a
    /// change of the running thread's priority reaches them at the CPU's next
    /// return to user mode. Atomic so a shared reference can reach it; Relaxed, since one CPU writes it and decides on
    /// it, a tail link reads the dispatch's store under the `lock` it was made
    /// under, and the placement's read from another CPU is a hint no locked
    /// step depends on.
    current_level: AtomicU8,
    /// The fair ticks `current` has run, on whatever turns, since the threads
    /// queued here last went ahead of it, to the end of its range: counted by
    /// the tick ([`fair_tick`](Self::fair_tick)), loaded by the dispatch that
    /// takes the thread, from its [`FairLink::ran`] in the fair queue, as 0 from
    /// an RT queue or at a direct switch
    /// ([`record_direct_pass`](Self::record_direct_pass)), and saved to the
    /// thread by the links that keep the count (`link_at`). Every access holds
    /// `lock`, the boot dispatch of init apart: a tick here can find `current` linked on another CPU, whose lock
    /// then owns the thread's own count, so the running thread's is this CPU's.
    current_ran: AtomicU8,
    /// The `non_empty` bits of the run queues whose threads outrank the running
    /// one: every queue above the queue of `current_level`
    /// ([`queues_above`]), which [`set_current_level`](Self::set_current_level)
    /// stores beside it, so [`outranked`](Self::outranked) is one AND of two
    /// words a return to user mode reaches through its CPU's
    /// `PerCpuData::scheduler`. Written by this CPU alone, at every
    /// [`set_current_level`](Self::set_current_level), and not at the dispatch's
    /// first record of `current_level` under `lock` (`dequeue_highest`,
    /// [`record_direct_pass`](Self::record_direct_pass)), which leaves it as it
    /// was until the flip. Read by this CPU at each return to user mode, and by
    /// any CPU at a link here, Relaxed, as `non_empty` is.
    outranking: AtomicU32,

    /// Lock protecting the run queues.
    ///
    /// Acquire before any `enqueue`/`enqueue_at_head`/`dequeue_highest`/
    /// `remove_from_queue`/`find_runnable` call. The lock disables interrupts while held,
    /// preventing timer-driven deadlock.
    pub lock: crate::sync::Spinlock,

    /// Approximate load counter (number of threads linked on this CPU's run
    /// queues; the running thread is not counted, and the idle thread is
    /// counted while [`IDLE_QUEUE`] links it, so a CPU that left its idle
    /// thread for another reads one more than its queued threads). Relaxed-
    /// updated; advisory for load balancing. Lives in the
    /// scheduler rather than a `MAX_CPUS`-wide global so it scales with the
    /// CPU count. A `u32` cannot overflow: each thread costs at least
    /// `KERNEL_STACK_PAGES + 2` pages, so 2^32 threads would need 96 TiB.
    load: AtomicU32,

    /// The backlog episode this CPU's previous tick found
    /// ([`confirm_backlog`](Self::confirm_backlog)), or [`NO_TICK_BACKLOG`].
    /// Written and read only by this CPU's `timer_tick`, so Relaxed suffices;
    /// atomic only so a shared reference can reach it.
    tick_backlog: AtomicU32,

    /// This CPU's backlog episode, a wrapping count that is even while a thread
    /// other than the idle thread is queued, and odd from a removal
    /// (`remove_from_queue`) that empties the run queues of every such thread
    /// until the link that refills them. `link` into queues holding no such
    /// thread advances an even count by two, starting an episode, and takes an
    /// odd one up to the even count it had before the removal: a backlog that
    /// its CPU's dispatch runs dry is followed by a new episode, and one a
    /// removal empties and a link refills reads as the one before, so a thread
    /// unlinked and linked again without running keeps its episode
    /// (core/kernel/docs/scheduler.md § Load Balancing). `dequeue_highest`
    /// never writes it, so the dispatch path pays for it only at the link.
    /// Owned by `lock`: written under it by `link` and `remove_from_queue`, and
    /// read under it by this CPU's tick. A wrap can make two ticks in a row
    /// match across a break only after 2^31 backlogs between them, and would
    /// cost one push the bound already allows.
    backlog_episode: AtomicU32,

    /// Whether this CPU is in the idle-CPU set (`idle_cpus::IdleCpus`), so the
    /// shared set is written only when that changes. Written and read only by
    /// this CPU, by its idle loop and its `timer_tick`, so Relaxed suffices;
    /// atomic only so a shared reference can reach it.
    in_idle_set: AtomicBool,

    /// Whether this CPU's tick is stopped (`sched::idle_tick`): its timer is
    /// armed for a due time past the next tick. Set only while the idle thread
    /// runs here, and cleared before another thread does. Written and read
    /// only by this CPU, by its `timer_tick`, its dispatch and its stop, with
    /// interrupts disabled, so Relaxed suffices; atomic only so a shared
    /// reference can reach it.
    tick_stopped: AtomicBool,

    /// Where this CPU's idle push starts its scan of the idle-CPU set: the CPU
    /// after this one, or, in a set of more than `sched::CPU_SCAN_WINDOW` CPUs,
    /// the CPU after the last one the previous scan read when it found no CPU
    /// without work (core/kernel/docs/scheduler.md § Load Balancing, "Idle
    /// push"). Set by `sched::init` at boot, then written and read only by this
    /// CPU's `timer_tick`, so Relaxed suffices; atomic only so a shared
    /// reference can reach it.
    idle_push_cursor: AtomicUsize,

    /// Where this CPU's RT push starts its scan of the other CPUs: the CPU
    /// after the window the previous scan read when it found no target, so
    /// successive misses read successive windows of at most
    /// `sched::CPU_SCAN_WINDOW` CPUs (core/kernel/docs/scheduler.md § Load
    /// Balancing, "RT push"). Written and read only by this CPU's
    /// `timer_tick`, so Relaxed suffices; atomic only so a shared reference can
    /// reach it.
    rt_push_cursor: AtomicUsize,

    /// Where the balance step of this CPU's busy tick starts its scan of the
    /// other CPUs when its own load is zero: the CPU after the window the
    /// previous such scan read when it found no CPU past the imbalance
    /// threshold, so successive misses read successive windows of at most
    /// `sched::CPU_SCAN_WINDOW` CPUs (core/kernel/docs/scheduler.md § Load
    /// Balancing). Set by `sched::init` at boot, then written and read only
    /// by this CPU's `timer_tick`, so Relaxed suffices; atomic only so a
    /// shared reference can reach it.
    balance_cursor: AtomicUsize,

    /// Where the placement of a wake this CPU makes starts its least-load or
    /// lowest-rank scan: the CPU after the window the previous such scan
    /// read, so successive wakes from this CPU read successive windows of at
    /// most `sched::CPU_SCAN_WINDOW` CPUs (core/kernel/docs/scheduler.md
    /// § Thread Assignment). Set by `sched::init` at boot, then written and
    /// read only by the placements of wakes this CPU makes. A wake an
    /// interrupt makes can fall between another placement's load and store,
    /// and either store leaves a valid cursor, any value being a valid start,
    /// so Relaxed suffices; atomic only so a shared reference can reach it.
    wake_cursor: AtomicUsize,

    /// Interrupt-flag word saved by [`lock_saving_flags`](Self::lock_saving_flags)
    /// while this CPU's lock is held as part of an all-CPU-locks operation
    /// (the fallbacks `commit_all_locks` and the address-space hold's
    /// `stop_ready_all_locks`, each for a thread linked off its resident CPU);
    /// read back by
    /// [`unlock_saved_flags`](Self::unlock_saved_flags). Written and read only
    /// by the holder of this scheduler's lock, so Relaxed suffices; atomic only
    /// so a shared reference can reach it. Off-stack per the per-CPU-field idiom
    /// of core/kernel/docs/scheduling-internals.md § Off-Stack Scratch for
    /// Ceiling-Sized Arrays.
    saved_lock_flags: AtomicU64,

    /// This CPU's `PerCpuData::return_work` word, in which a link that leaves
    /// a queued thread outranking the running one posts
    /// `percpu::return_work::PREEMPT` ([`post_preempt`](Self::post_preempt)).
    /// Written once by `percpu::init_storage`, before the slabs are
    /// published; null before it, and in the host tests that set none.
    return_work: AtomicPtr<AtomicU32>,

    /// The thread this CPU is asked to displace, or null: the thread its
    /// `schedule()` had selected to run, as `current` named it under `lock`, when a
    /// home pass, or a pull that keeps a pass, linked a thread here
    /// (`sched::WakeLink::Home`), or a tick found that thread to leave
    /// ([`fair_tick`](Self::fair_tick)). Written under `lock` by that link, on any
    /// CPU, and by the tick ([`request_displacement`](Self::request_displacement)),
    /// and cleared under `lock` by this CPU's `schedule()` where it selects
    /// another thread, or the same one from a link that paid the request
    /// (`fair::settle_reselected`), and where it claims the idle thread for one it
    /// hands back undispatched
    /// ([`clear_displacement`](Self::clear_displacement)), so a request names the
    /// running thread or none; taken by this CPU, without `lock`, at a return to
    /// user mode
    /// ([`takes_displacement`](Self::takes_displacement)), after the Acquire take
    /// of its return-work word, which the `percpu::return_work::PREEMPT` post after
    /// the write publishes it with. Never dereferenced: it is compared with
    /// `current`.
    displace: AtomicPtr<ThreadControlBlock>,

    /// The thread whose slice expired at a tick that found preemption disabled
    /// on this CPU while a thread was queued in its run queue or a higher one
    /// (for a fair thread, any fair thread), or null:
    /// the tick could not switch it out, so it owes the CPU to the queued
    /// threads, which a long syscall's test between two batches and the next
    /// return to user mode read ([`owe_expired_slice`](Self::owe_expired_slice)).
    /// Written by this CPU's tick, cleared where `schedule()` selects another
    /// thread, or the same one from a link that paid the debt
    /// ([`clear_owed_slice`](Self::clear_owed_slice)), so it names the running
    /// thread or none, and taken at a return to user mode
    /// ([`takes_owed_slice`](Self::takes_owed_slice)); every access is this
    /// CPU's with interrupts masked. Never dereferenced: it is compared with
    /// `current`.
    slice_owed: AtomicPtr<ThreadControlBlock>,

    /// The fair clock: the ticks of this CPU's timer that found a fair thread
    /// running here, by which the due points of its queued threads are counted
    /// (core/kernel/docs/scheduler.md § Run Queue Structure). Written by this
    /// CPU's tick under `lock`; read under `lock`, and by this CPU's
    /// `SYS_SYSTEM_INFO(FairTicks)` ([`fair_clock`](Self::fair_clock)), whose
    /// syscall masks interrupts, so the tick does not write it meanwhile.
    fair_clock: AtomicU64,

    /// The thread the last dispatch on this CPU took from the fair queue's
    /// tail, or null: written under `lock` by every
    /// [`dequeue_highest`](Self::dequeue_highest), null when it took no thread
    /// from there, and cleared
    /// ([`record_direct_pass`](Self::record_direct_pass)) where `schedule()`
    /// switches to a passed thread without a dequeue, so it names `current`
    /// exactly when the dispatch that made `current` took it from the tail,
    /// whatever its level since. Read under `lock` by a hand-back, which returns
    /// the thread there ([`enqueue_handed_back`](Self::enqueue_handed_back)),
    /// and, with `pick_raised`, by the tick. Never dereferenced: it is compared
    /// with a thread.
    tail_pick: AtomicPtr<ThreadControlBlock>,

    /// Whether the thread `tail_pick` names was raised since the dispatch that
    /// took it: set under `lock` by the raise, on any CPU
    /// ([`end_tail_exemption`](Self::end_tail_exemption)), and cleared where a
    /// dispatch names a thread in `tail_pick`, so it means nothing while that is
    /// null. A thread taken from the tail and not raised runs a turn of its own
    /// that its slice bounds at the quantum the threads behind it counted, so the
    /// tick exempts it from a due tail thread
    /// ([`fair_tick`](Self::fair_tick)).
    pick_raised: AtomicBool,
}

#[expect(
    clippy::non_send_fields_in_send_ty,
    reason = "the run queues, the field that is not `Send`, are reached only under the \
              scheduler's `lock`"
)]
// SAFETY: the run queues are reached only under `lock` (the `unsafe` methods'
// contract; before APs start, core/kernel/docs/initialization.md § Phase 8:
// Scheduler and SMP Bringup, only the boot CPU touches the scheduler slab);
// every other field is atomic or the lock.
unsafe impl Send for PerCpuScheduler {}
// SAFETY: as for `Send`: a shared reference reaches the `UnsafeCell` run queues
// only through the lock-held `unsafe` methods.
unsafe impl Sync for PerCpuScheduler {}

/// The run queues of a CPU that holds no thread.
const EMPTY_QUEUES: [RunQueue; NUM_RUN_QUEUES] = [const { RunQueue::new() }; NUM_RUN_QUEUES];

impl PerCpuScheduler
{
    /// Construct an uninitialized (zeroed) scheduler state.
    ///
    /// `init()` in `core/kernel/src/sched/mod.rs` populates `current` and `idle` before use.
    pub const fn new() -> Self
    {
        Self {
            queues: UnsafeCell::new(EMPTY_QUEUES),
            non_empty: AtomicU32::new(0),
            current: crate::sync::atomic::AtomicPtr::new(core::ptr::null_mut()),
            idle: AtomicPtr::new(core::ptr::null_mut()),
            current_level: AtomicU8::new(IDLE_PRIORITY),
            current_ran: AtomicU8::new(0),
            outranking: AtomicU32::new(queues_above(IDLE_PRIORITY)),
            lock: crate::sync::Spinlock::new(),
            load: AtomicU32::new(0),
            tick_backlog: AtomicU32::new(NO_TICK_BACKLOG),
            backlog_episode: AtomicU32::new(0),
            in_idle_set: AtomicBool::new(false),
            tick_stopped: AtomicBool::new(false),
            idle_push_cursor: AtomicUsize::new(0),
            rt_push_cursor: AtomicUsize::new(0),
            balance_cursor: AtomicUsize::new(0),
            wake_cursor: AtomicUsize::new(0),
            saved_lock_flags: AtomicU64::new(0),
            return_work: AtomicPtr::new(core::ptr::null_mut()),
            displace: AtomicPtr::new(core::ptr::null_mut()),
            slice_owed: AtomicPtr::new(core::ptr::null_mut()),
            fair_clock: AtomicU64::new(0),
            tail_pick: AtomicPtr::new(core::ptr::null_mut()),
            pick_raised: AtomicBool::new(false),
        }
    }

    /// This CPU's fair clock (the `fair_clock` field): the ticks of its timer
    /// that found a fair thread other than its idle thread running here, which
    /// `SYS_SYSTEM_INFO(FairTicks)` answers differences of
    /// (`sched::fair_ticks_since_mark`). Called on this CPU with interrupts
    /// masked, so its one writer, this CPU's tick, does not run meanwhile.
    #[cfg(not(test))]
    pub fn fair_clock(&self) -> u64
    {
        self.fair_clock.load(Ordering::Relaxed)
    }

    /// The due point of `tcb`, about to be linked in `queue`, this CPU's fair
    /// queue: the fair clock, plus the quanta of every queued thread, plus the
    /// quantum of the fair thread running here when that is another thread. One
    /// turn of the fair queue as it stands at the link
    /// (core/kernel/docs/scheduler.md § Run Queue Structure).
    #[expect(
        clippy::inline_always,
        reason = "part of `link_tail`, inlined there for the same reason"
    )]
    #[inline(always)]
    fn due_point(&self, queue: &RunQueue, tcb: *mut ThreadControlBlock) -> u64
    {
        let level = self.current_level();
        let current = self.current();
        // The level is the running thread's from the dispatch on: the dispatch
        // that takes a thread records its level under this lock
        // (`dequeue_highest`, `record_direct_pass`), before `schedule()` names
        // it current and drops this lock, so a link in between counts it. The
        // idle thread is tested apart from its level: `schedule()` records
        // IDLE_PRIORITY only after it names idle current and drops this lock,
        // and a link in between finds the level of the thread the dispatch
        // took or the one that ran before it.
        let running = if super::is_fair_level(level)
            && !core::ptr::eq(current, tcb)
            && !core::ptr::eq(current, self.idle())
        {
            u64::from(level)
        }
        else
        {
            0
        };
        // No sum wraps: the clock counts ticks, and the quanta are a u8 per
        // thread.
        self.fair_clock
            .load(Ordering::Relaxed)
            .wrapping_add(u64::from(queue.queued_quanta))
            .wrapping_add(running)
    }

    /// Link `tcb` into `queue`, the run queue of index `q`, at `end`, at the
    /// level `priority`. In the fair queue every link counts the TCB's quantum
    /// in the queue's sum, and one that passes go ahead of gives the TCB a due
    /// point; an end where the TCB keeps its place ahead of the queued threads
    /// saves the count of ticks it has run here ([`FairLink::ran`]), and every
    /// other starts it again. In an RT queue every end but the tail is the head.
    ///
    /// # Safety
    /// `tcb` is a valid, unlinked TCB; the caller holds `lock` and `queue` is
    /// one of this CPU's queues; for `QueueEnd::Head`, `QueueEnd::HeadPassed`
    /// and `QueueEnd::TailHead`, `tcb` is this CPU's current thread.
    #[track_caller]
    #[expect(
        clippy::inline_always,
        reason = "part of `link`, inlined there for the same reason: each caller's constant \
                  queue end folds the match away"
    )]
    #[inline(always)]
    unsafe fn link_at(
        &self,
        queue: &mut RunQueue,
        q: usize,
        tcb: *mut ThreadControlBlock,
        priority: u8,
        end: QueueEnd,
    )
    {
        if q == FAIR_QUEUE
        {
            match end
            {
                QueueEnd::Tail => self.link_tail(queue, tcb, priority),
                QueueEnd::TailHead =>
                {
                    // SAFETY: tcb is valid (contract), under this CPU's lock.
                    let due = unsafe { fair_link(tcb) }.due;
                    queue.link_behind(queue.front, tcb);
                    queue.count(tcb, priority);
                    queue.at_tail.push_first(tcb, due);
                    // SAFETY: tcb is a valid TCB just linked here, this CPU's
                    // current thread, under this CPU's lock (contract).
                    unsafe { self.save_ran(tcb) };
                }
                QueueEnd::Pass =>
                {
                    let clock = self.fair_clock.load(Ordering::Relaxed);
                    queue.enqueue_pass(tcb, clock, priority);
                }
                QueueEnd::Last =>
                {
                    let due = self.due_point(queue, tcb);
                    queue.enqueue_last(tcb, due, priority);
                }
                QueueEnd::Head if queue.passes_end.is_none() =>
                {
                    let due = self.due_point(queue, tcb);
                    queue.enqueue_head(tcb);
                    queue.front.get_or_insert(tcb);
                    queue.count(tcb, priority);
                    queue.gave_way.push_first(tcb, due);
                    // SAFETY: as at `TailHead`.
                    unsafe { self.save_ran(tcb) };
                }
                QueueEnd::Head | QueueEnd::HeadPassed =>
                {
                    queue.enqueue_head(tcb);
                    queue.front.get_or_insert(tcb);
                    queue.passes_end.get_or_insert(tcb);
                    queue.count(tcb, priority);
                    // SAFETY: as at `TailHead`.
                    unsafe { self.save_ran(tcb) };
                }
            }
            return;
        }
        match end
        {
            QueueEnd::Tail => queue.enqueue(tcb),
            QueueEnd::TailHead
            | QueueEnd::Pass
            | QueueEnd::Last
            | QueueEnd::Head
            | QueueEnd::HeadPassed => queue.enqueue_head(tcb),
        }
    }

    /// Save to `tcb`, this CPU's current thread, just linked in its fair queue
    /// where it keeps its place ahead of the threads there, the ticks it has run
    /// ([`FairLink::ran`]).
    ///
    /// # Safety
    /// `tcb` is a valid TCB linked here, and the caller holds `lock`.
    unsafe fn save_ran(&self, tcb: *mut ThreadControlBlock)
    {
        // Host tests link threads at a head that no CPU of theirs runs.
        debug_assert!(
            cfg!(test) || core::ptr::eq(self.current(), tcb),
            "run_queue: a link that keeps the count of a thread this CPU does not run"
        );
        // SAFETY: the caller's contract.
        unsafe { set_ran(tcb, self.current_ran.load(Ordering::Relaxed)) };
    }

    /// Link `tcb` at the tail of `queue`, this CPU's fair queue, with its due
    /// point ([`due_point`](Self::due_point)) and its place in the due chain,
    /// counted at the fair level `priority`.
    #[track_caller]
    #[expect(
        clippy::inline_always,
        reason = "the work of a tail link, inlined into `link_fair_tail` and \
                  `enqueue_at_fair_tail`, whose callers are out of line themselves, and into \
                  `requeue_at_tail`, whose caller has saved its registers"
    )]
    #[inline(always)]
    fn link_tail(&self, queue: &mut RunQueue, tcb: *mut ThreadControlBlock, priority: u8)
    {
        let due = self.due_point(queue, tcb);
        queue.enqueue(tcb);
        queue.count(tcb, priority);
        queue.at_tail.append(tcb, due);
        // SAFETY: tcb is a valid TCB just linked here, under this CPU's lock.
        unsafe { set_ran(tcb, 0) };
    }

    /// Record the dispatch where this CPU's `schedule()` switches to a passed
    /// thread without a dequeue (the direct switch): start its count of ticks
    /// run (`current_ran`) at 0, as the link of a pass does, clear the tail pick
    /// (`tail_pick`), so that the pick of an earlier dispatch is not read as
    /// this one's, and record `level`, the passed thread's level as its
    /// reservation read it, as the running level (`current_level`), as a
    /// dequeue records a dequeued thread's.
    ///
    /// # Safety
    /// The caller holds `lock`, and this CPU is about to run a passed thread
    /// linked nowhere.
    pub unsafe fn record_direct_pass(&self, level: u8)
    {
        self.current_ran.store(0, Ordering::Relaxed);
        self.tail_pick
            .store(core::ptr::null_mut(), Ordering::Relaxed);
        self.current_level.store(level, Ordering::Relaxed);
    }

    /// The fair clock's part of a timer tick on this CPU, under `lock`: advance
    /// the clock when `current` runs at a fair level, count the tick to what
    /// `current` has run (`current_ran`), and report whether `current` is to
    /// be displaced into the front segment, keeping its turn
    /// (core/kernel/docs/scheduler.md § Timer-Driven Preemption):
    ///
    /// - for a due tail thread, unless `current` was taken from the tail
    ///   (`tail_pick`), was not raised since (`pick_raised`) and ran the tick on
    ///   a turn or slice of its own, which its slice bounds at the quantum it was
    ///   counted at. `charge` says whose turn the tick was charged to;
    /// - for a passed thread, or one a pass counts as passed, once `current` has
    ///   run its quantum, whoever's turns it ran on: a thread that serves its
    ///   callers on their turns charges its slice nothing.
    ///
    /// A `current` woken before this CPU's `schedule()` leaves it is linked
    /// already. At the head here it runs on, so the tick is added to the count
    /// its link saved too; anywhere else that count is its place's, which this
    /// tick is no part of, and on another CPU it belongs to that CPU's lock.
    ///
    /// # Safety
    /// The caller holds `lock`; `current` is this CPU's running thread.
    pub unsafe fn fair_tick(&self, current: *mut ThreadControlBlock, charge: TickCharge) -> bool
    {
        let level = self.current_level();
        if !super::is_fair_level(level) || core::ptr::eq(current, self.idle())
        {
            return false;
        }
        let clock = self.fair_clock.load(Ordering::Relaxed).saturating_add(1);
        self.fair_clock.store(clock, Ordering::Relaxed);
        let ran = self.current_ran.load(Ordering::Relaxed).saturating_add(1);
        self.current_ran.store(ran, Ordering::Relaxed);
        // SAFETY: the caller holds `lock` (contract), so no `&mut` to the
        // queues is live.
        let queues = unsafe { self.queues.as_ref_unchecked() };
        let Some(queue) = queues.get(FAIR_QUEUE)
        else
        {
            return false;
        };
        if queue.head == Some(current)
        {
            // SAFETY: current is a valid TCB linked in this CPU's fair queue,
            // whose lock the caller holds (contract).
            let saved = unsafe { fair_link(current) }.ran;
            // SAFETY: as above.
            unsafe { set_ran(current, saved.saturating_add(1)) };
        }
        if ran >= level && queue.passes_wait(clock)
        {
            return true;
        }
        let counted = charge != TickCharge::Callers && core::ptr::eq(self.exempt_pick(), current);
        !counted && queue.at_tail.due(clock)
    }

    /// Whether the last dequeue here took its thread from the fair queue's tail
    /// (`tail_pick`). The caller holds `lock`.
    pub fn picked_from_tail(&self) -> bool
    {
        !self.tail_pick.load(Ordering::Relaxed).is_null()
    }

    /// The thread `tail_pick` names while the tick exempts it from a due tail
    /// thread, null once it was raised (`pick_raised`). The caller holds `lock`.
    fn exempt_pick(&self) -> *mut ThreadControlBlock
    {
        if self.pick_raised.load(Ordering::Relaxed)
        {
            return core::ptr::null_mut();
        }
        self.tail_pick.load(Ordering::Relaxed)
    }

    /// Name `word` as this CPU's `PerCpuData::return_work`. Called once per
    /// CPU by `percpu::init_storage`, before the slabs are published.
    pub fn set_return_work(&self, word: &'static AtomicU32)
    {
        self.return_work
            .store(core::ptr::from_ref(word).cast_mut(), Ordering::Relaxed);
    }

    /// Post `percpu::return_work::PREEMPT` in this CPU's return-work word, so
    /// its next return to user mode takes the full preemption decision
    /// (`sched::preempt_if_outranked`). Release, after the caller's write of
    /// `non_empty` or `outranking`. Nothing before `percpu::init_storage`
    /// names the word, when no thread runs in user mode.
    fn post_preempt(&self)
    {
        let word = self.return_work.load(Ordering::Relaxed);
        if !word.is_null()
        {
            // SAFETY: set_return_work stored a reference to a per-CPU entry's
            // word, live for the kernel's lifetime.
            unsafe { (*word).fetch_or(crate::percpu::return_work::PREEMPT, Ordering::Release) };
        }
    }

    /// Enqueue `tcb` at the given `priority` level, at the tail of that level's
    /// run queue (its own for an RT level, the shared fair queue for a fair
    /// level).
    ///
    /// Sets the queue's bit in `non_empty` and increments the load counter.
    ///
    /// Enforces the "Ready ⇒ linked on exactly one queue" invariant at this
    /// chokepoint (core/kernel/docs/scheduling-internals.md § `ThreadState`
    /// Transitions, Enqueue-chokepoint enforcement): if `tcb` is already linked
    /// (`queued_on >= 0`), debug builds panic in the guard below and release
    /// builds skip the redundant link.
    ///
    /// Returns `true` iff this call created the link. A `false` return is the
    /// release-mode skip: `tcb` survives linked wherever its prior enqueue
    /// placed it. Callers that retarget `resident_cpu` for this link MUST
    /// gate that write on a `true` return so the field keeps naming the
    /// surviving link's CPU (#359); callers for which a skip is structurally
    /// impossible (link preceded by a successful `remove_from_queue`, or the
    /// `!already_queued` denylist read under the TCB's held `sched_lock`)
    /// assert the result instead.
    ///
    /// A `priority` at or above `NUM_PRIORITY_LEVELS` names no run queue and
    /// halts the kernel.
    ///
    /// # Safety
    /// The caller holds `self.lock`, or is the single-threaded boot path that
    /// links or dispatches init before any other CPU can reach this queue.
    /// `tcb` is a valid TCB.
    #[must_use]
    #[track_caller]
    #[expect(
        clippy::inline_always,
        reason = "the requeue of every preempted or yielding thread; out of line it costs a call \
                  and its register saves on every such context switch"
    )]
    #[inline(always)]
    pub unsafe fn enqueue(&self, tcb: *mut ThreadControlBlock, priority: u8) -> bool
    {
        // SAFETY: the caller's contract is this function's.
        unsafe { self.link(tcb, priority, QueueEnd::Tail) }
    }

    /// [`enqueue`](Self::enqueue) of this CPU's running thread, from the
    /// requeue of `schedule()`: a link at the fair queue's tail made inline,
    /// where `schedule()` has saved its registers already, so a yield or an
    /// expired slice pays no call for it, while every other tail link is out
    /// of line ([`link_fair_tail`](Self::link_fair_tail)).
    ///
    /// # Safety
    /// As for [`enqueue`](Self::enqueue).
    #[must_use]
    #[track_caller]
    #[expect(
        clippy::inline_always,
        reason = "the requeue of every yielding or expired thread, inlined into `schedule()`, its \
                  one caller"
    )]
    #[inline(always)]
    pub unsafe fn requeue_at_tail(&self, tcb: *mut ThreadControlBlock, priority: u8) -> bool
    {
        if queue_index(priority) == FAIR_QUEUE
        {
            // Laid out off the straight path of an RT switch, which carries
            // none of the tail link's work.
            core::hint::cold_path();
            // SAFETY: the caller's contract is link_body's.
            return unsafe { self.link_body(tcb, priority, QueueEnd::Tail) };
        }
        // SAFETY: the caller's contract is link_body's.
        unsafe { self.link_body(tcb, priority, QueueEnd::Tail) }
    }

    /// [`enqueue`](Self::enqueue) at the fair `priority`, the link at the fair
    /// queue's tail made inline: for the wake that links a thread there
    /// (`sched::link_woken_fair_tail`), out of line itself, so that it pays no
    /// call for it, while the wake of every other link carries none of its work.
    ///
    /// # Safety
    /// As for [`enqueue`](Self::enqueue); `priority` is a fair level.
    #[must_use]
    #[track_caller]
    #[expect(
        clippy::inline_always,
        reason = "the link of the out-of-line wake at the fair queue's tail, its one caller"
    )]
    #[inline(always)]
    pub unsafe fn enqueue_at_fair_tail(&self, tcb: *mut ThreadControlBlock, priority: u8) -> bool
    {
        debug_assert!(
            on_fair_queue(priority),
            "run_queue: a fair-tail link at a level outside the fair class"
        );
        // SAFETY: the caller's contract is link_body's.
        unsafe { self.link_body(tcb, priority, QueueEnd::Tail) }
    }

    /// [`enqueue`](Self::enqueue) at the head of the level's run queue instead
    /// of its tail: for the running thread a queued one outranks
    /// (`sched::Requeue::Preempted`), which keeps its turn and its count of
    /// ticks run ([`FairLink::ran`]). A pass made since links ahead of a fair
    /// thread on its own `turn` until that is due, when no pass waits behind it
    /// already, and behind one on a caller's.
    ///
    /// # Safety
    /// As for [`enqueue`](Self::enqueue); `tcb` is this CPU's current thread.
    #[must_use]
    #[track_caller]
    pub unsafe fn enqueue_at_head(
        &self,
        tcb: *mut ThreadControlBlock,
        priority: u8,
        turn: RunsOn,
    ) -> bool
    {
        let end = match turn
        {
            RunsOn::Own => QueueEnd::Head,
            RunsOn::Callers => QueueEnd::HeadPassed,
        };
        // SAFETY: the caller's contract is this function's.
        unsafe { self.link(tcb, priority, end) }
    }

    /// [`enqueue`](Self::enqueue) for `tcb`, a thread this CPU's `schedule()`
    /// claimed as current and hands back undispatched (a deferred dispatch, whose
    /// registers are not yet saved): the claim is undone, so `tcb` returns to
    /// where it stood, keeping its turn. One taken from the fair queue's tail
    /// links first there with the due point it had, behind the passes made since
    /// the claim and ahead of a tail thread linked later and due earlier. Any
    /// other links at the head of the level's run queue, first of the passes in
    /// the fair queue, ahead of a pass made since. One whose level changed since
    /// the claim, `priority` being no longer the level the dispatch recorded for
    /// it (`current_level`), links at the tail of its new level's queue, as the
    /// change would have moved it had it been queued ([`relink`](Self::relink)):
    /// neither its place nor its due point is its new level's. A thread that gave
    /// way is never handed back: this CPU linked it as its outgoing thread, whose
    /// registers the switch saves before the next dispatch. A displacement request that named
    /// `tcb` meanwhile dies with the claim: the caller names the idle thread under
    /// the same hold (`sched::set_running`).
    ///
    /// # Safety
    /// As for [`enqueue`](Self::enqueue); `tcb` is this CPU's current thread.
    #[must_use]
    #[track_caller]
    pub unsafe fn enqueue_handed_back(&self, tcb: *mut ThreadControlBlock, priority: u8) -> bool
    {
        // Only this CPU records its running level, at the dispatch and at a
        // return to user mode, so in the claim it is the claimed thread's as the
        // dispatch found it.
        let end = if priority != self.current_level()
        {
            QueueEnd::Tail
        }
        else if super::is_fair_level(priority)
            && core::ptr::eq(self.current(), tcb)
            && core::ptr::eq(self.tail_pick.load(Ordering::Relaxed), tcb)
        {
            QueueEnd::TailHead
        }
        else
        {
            QueueEnd::HeadPassed
        };
        // SAFETY: the caller's contract is this function's.
        unsafe { self.link(tcb, priority, end) }
    }

    /// [`enqueue`](Self::enqueue) in the front segment of the level's run queue, at
    /// the head of an RT queue, which has none: for the running thread a pass or a
    /// due thread displaced (`sched::Requeue::Displaced`), which keeps its turn,
    /// starts its count of ticks run again, and runs after the passes here and the
    /// due one. One on its own `turn` links last there, and the passes made since
    /// link ahead of it until it is due; one on a caller's links as a pass does.
    ///
    /// # Safety
    /// As for [`enqueue`](Self::enqueue).
    #[must_use]
    #[track_caller]
    pub unsafe fn enqueue_displaced(
        &self,
        tcb: *mut ThreadControlBlock,
        priority: u8,
        turn: RunsOn,
    ) -> bool
    {
        let end = match turn
        {
            RunsOn::Own => QueueEnd::Last,
            RunsOn::Callers => QueueEnd::Pass,
        };
        // SAFETY: the caller's contract is this function's.
        unsafe { self.link(tcb, priority, end) }
    }

    /// [`enqueue`](Self::enqueue) at the end `link` names: for a fair `priority` a
    /// wake passed ([`WakeLink::Front`]) or passed home ([`WakeLink::Home`]) links
    /// in the front segment of the fair queue, where it runs ahead of every thread
    /// that gave way or waits at the tail and is not due, and behind the passes
    /// made before it, but a home pass of the thread this CPU runs, woken inside
    /// its block window, links at the head, where this CPU's `schedule()`
    /// re-selects it, as it would have run on had it not blocked; every other wake,
    /// an RT or idle level's included, links at the tail.
    ///
    /// # Safety
    /// As for [`enqueue`](Self::enqueue).
    #[must_use]
    #[track_caller]
    #[expect(
        clippy::inline_always,
        reason = "the link of every wake; inlined, a caller whose link end is constant \
                  folds the choice away"
    )]
    #[inline(always)]
    pub unsafe fn enqueue_woken(
        &self,
        tcb: *mut ThreadControlBlock,
        priority: u8,
        link: WakeLink,
    ) -> bool
    {
        if link == WakeLink::Tail && on_fair_queue(priority)
        {
            // SAFETY: the caller's contract is link_fair_tail's.
            return unsafe { self.link_fair_tail(tcb, priority, QueueEnd::Tail) };
        }
        // SAFETY: the caller's contract is this function's; the link is none at
        // the fair queue's tail.
        unsafe { self.enqueue_woken_off_fair_tail(tcb, priority, link) }
    }

    /// [`enqueue_woken`](Self::enqueue_woken) of a wake that links at no fair
    /// queue's tail: `link` is no [`WakeLink::Tail`] at a fair `priority`, a
    /// link [`enqueue_at_fair_tail`](Self::enqueue_at_fair_tail) makes. It
    /// carries no call, so the wake that inlines it saves no register for one.
    ///
    /// # Safety
    /// As for [`enqueue`](Self::enqueue); `link` is no [`WakeLink::Tail`]
    /// when `priority` is a fair level.
    #[must_use]
    #[track_caller]
    #[expect(
        clippy::inline_always,
        reason = "the link of every wake but one at the fair queue's tail; inlined for the \
                  reason of `enqueue_woken`"
    )]
    #[inline(always)]
    pub unsafe fn enqueue_woken_off_fair_tail(
        &self,
        tcb: *mut ThreadControlBlock,
        priority: u8,
        link: WakeLink,
    ) -> bool
    {
        let fair = on_fair_queue(priority);
        debug_assert!(
            !(fair && link == WakeLink::Tail),
            "run_queue: a fair-tail wake linked by the link of the other wakes"
        );
        let end = match link
        {
            WakeLink::Home if fair && core::ptr::eq(self.current(), tcb) => QueueEnd::HeadPassed,
            WakeLink::Front | WakeLink::Home if fair => QueueEnd::Pass,
            // An RT or the idle level, whose queue has no due point: the body's
            // link at a tail, made inline.
            WakeLink::Front | WakeLink::Home | WakeLink::Tail => QueueEnd::Tail,
        };
        // SAFETY: the caller's contract is this function's.
        unsafe { self.link_body(tcb, priority, end) }
    }

    /// The shared body of [`enqueue`](Self::enqueue),
    /// [`enqueue_at_head`](Self::enqueue_at_head),
    /// [`enqueue_woken`](Self::enqueue_woken) and
    /// [`enqueue_displaced`](Self::enqueue_displaced), linking at `end`.
    ///
    /// # Safety
    /// As for [`enqueue`](Self::enqueue).
    #[track_caller]
    #[expect(
        clippy::inline_always,
        reason = "the link of every wake and enqueue; inlined, each caller's constant queue \
                  end folds its branches away"
    )]
    #[inline(always)]
    unsafe fn link(&self, tcb: *mut ThreadControlBlock, priority: u8, end: QueueEnd) -> bool
    {
        if matches!(end, QueueEnd::Tail | QueueEnd::TailHead) && on_fair_queue(priority)
        {
            // SAFETY: the caller's contract is link_fair_tail's.
            return unsafe { self.link_fair_tail(tcb, priority, end) };
        }
        // SAFETY: the caller's contract is link_body's.
        unsafe { self.link_body(tcb, priority, end) }
    }

    /// [`link`](Self::link) at the tail of the fair queue (`end` is
    /// `QueueEnd::Tail` or `QueueEnd::TailHead`, `priority` a fair level),
    /// out of line, so the inlined link of every other thread carries none of
    /// its work.
    ///
    /// # Safety
    /// As for [`enqueue`](Self::enqueue).
    #[track_caller]
    #[inline(never)]
    unsafe fn link_fair_tail(
        &self,
        tcb: *mut ThreadControlBlock,
        priority: u8,
        end: QueueEnd,
    ) -> bool
    {
        // SAFETY: the caller's contract is link_body's.
        unsafe { self.link_body(tcb, priority, end) }
    }

    /// The body of [`link`](Self::link).
    ///
    /// # Safety
    /// As for [`enqueue`](Self::enqueue).
    #[track_caller]
    #[expect(
        clippy::inline_always,
        reason = "the body of `link`, inlined into it for the same reason"
    )]
    #[inline(always)]
    unsafe fn link_body(&self, tcb: *mut ThreadControlBlock, priority: u8, end: QueueEnd) -> bool
    {
        let p = priority as usize;
        let q = queue_index(priority);
        // Debug: detect use-after-free via magic cookie.
        // tcb is guaranteed valid by the caller; magic and thread_id are always readable.
        #[expect(
            clippy::undocumented_unsafe_blocks,
            reason = "the unsafe blocks sit inside `debug_assert!` arguments, where no per-block \
                      SAFETY comment can be placed; the comment above covers both"
        )]
        #[expect(
            clippy::pointer_format,
            reason = "the TCB address is printed only in an assertion message, which the panic \
                      handler writes through the serial-only `console::panic_write_fmt`"
        )]
        {
            debug_assert!(
                unsafe { (*tcb).magic == super::thread::TCB_MAGIC },
                "enqueue: TCB magic corrupt at {tcb:?} (tid={}, prio={p}) — use-after-free?",
                unsafe { (*tcb).thread_id },
            );
        }

        // Global single-link guard (#244/#289); the `queued_on` tag, the debug
        // panic, and the lossless release skip are specified in
        // core/kernel/docs/scheduling-internals.md § ThreadState Transitions
        // (Enqueue-chokepoint enforcement). The `false` return keeps the caller
        // from retargeting `resident_cpu` away from the surviving link (#359).
        // SAFETY: tcb is valid (caller contract). `queued_on` is atomic, so this
        // Relaxed read is well-defined even when `tcb` is linked on another CPU
        // whose lock this caller does not hold; see
        // core/kernel/docs/scheduling-internals.md § Atomic Ordering Invariants.
        let prior_link = unsafe { (*tcb).queued_on.load(Ordering::Relaxed) };
        if prior_link >= 0
        {
            // Diagnostic reads of `tcb`, valid by the caller's contract. They
            // are made only once the double link is found, and each is an
            // `unsafe` read with its own SAFETY comment, which the lazily
            // evaluated message arguments of an `assert!` cannot carry; so the
            // report is a `panic!` inside the check.
            #[cfg(debug_assertions)]
            #[expect(
                clippy::pointer_format,
                reason = "the TCB address is printed only in a panic message, which the panic \
                          handler writes through the serial-only `console::panic_write_fmt`"
            )]
            #[expect(
                clippy::panic,
                reason = "a debug-build tripwire for a TCB linked on two run queues, a state the \
                          invariant that a Ready thread is linked once excludes"
            )]
            {
                // SAFETY: tcb valid; `thread_id` is immutable.
                let tid = unsafe { (*tcb).thread_id };
                // SAFETY: tcb valid; `last_enqueue` is stable under the
                // caller-held `(*tcb).sched_lock`.
                let prior = unsafe { (*tcb).last_enqueue };
                // Surface the state/cs/affinity of the doubly-linked TCB and the
                // current link CPU: a residual #289/#351 double-link is driven
                // by a Blocked-while-linked or self-pinned (cs==0) condition, not
                // just the bare queued_on tag.
                // SAFETY: tcb valid; `state` is stable under the caller-held
                // `(*tcb).sched_lock`.
                let state = unsafe { (*tcb).state };
                // SAFETY: tcb valid; `context_saved` is atomic.
                let cs = unsafe { (*tcb).context_saved.load(Ordering::Relaxed) };
                // SAFETY: tcb valid; `cpu_affinity` is stable under the
                // caller-held `(*tcb).sched_lock`.
                let aff = unsafe { (*tcb).cpu_affinity };
                let link_cpu = crate::arch::current::cpu::current_cpu();
                panic!(
                    "PerCpuScheduler::enqueue: tcb {tcb:p} tid={tid} already \
                     linked at queued_on={prior_link} (re-enqueue at prio={p} on \
                     cpu={link_cpu}) — global double-enqueue; state={state:?} \
                     cs={cs} affinity=0x{aff:x}; prior={prior:?}",
                );
            }
            #[cfg(not(debug_assertions))]
            return false;
        }

        // SAFETY: the caller holds `self.lock` (contract), so no other
        // reference to the queues is live.
        let queues = unsafe { self.queues.as_mut_unchecked() };
        // A priority at or above `NUM_PRIORITY_LEVELS` names no queue. Every
        // caller reads `false` as the lossless skip of a TCB that stays linked,
        // so a link that cannot be made halts instead.
        let Some(queue) = queues.get_mut(q)
        else
        {
            no_run_queue()
        };
        self.increment_load();
        // SAFETY: tcb is valid (caller's contract).
        unsafe { self.link_at(queue, q, tcb, priority, end) };
        // Tag the link under the owning scheduler.lock so any subsequent enqueue
        // (this or another CPU) observes it via the guard above. `priority` is a
        // u8 in [0, NUM_PRIORITY_LEVELS), so the widening to i16 is lossless.
        let tag = i16::from(priority);
        // SAFETY: tcb valid; owning scheduler.lock held.
        unsafe { (*tcb).queued_on.store(tag, Ordering::Relaxed) };
        // Record the link breadcrumb (issue #244 diagnosis) under the owning
        // scheduler.lock, after the inner enqueue so a tripping case still
        // observes the *prior* breadcrumb. `Location::caller()` resolves
        // through the `#[track_caller]` chain to the wake/requeue call site.
        // Stripped in release; skipped in host tests (no per-CPU arch context).
        #[cfg(all(debug_assertions, not(test)))]
        #[expect(
            clippy::multiple_unsafe_ops_per_block,
            reason = "every access is to a field of `tcb`, a valid TCB linked on this scheduler, \
                      whose lock the caller holds"
        )]
        // SAFETY: tcb is valid; the caller holds this scheduler's lock.
        unsafe {
            (*tcb).last_enqueue = Some(super::thread::EnqueueBreadcrumb {
                site: core::panic::Location::caller(),
                cpu: crate::arch::current::cpu::current_cpu(),
                ipc_state: (*tcb).ipc_state,
                resident_cpu: (*tcb).resident_cpu,
            });
        }
        // A link that makes the queues hold a thread other than the idle thread
        // after they held none starts a backlog episode, unless a removal
        // emptied them (an odd count): then it continues the episode the
        // removal broke off, so an unlink and re-link of a thread that never
        // ran is no break. `(episode | 1) + 1` takes an even count two on and
        // an odd one up to the even count before the removal, without a branch.
        // Every write of `non_empty` holds `lock`, so this load reads the
        // queues as they were before the link.
        if q != IDLE_QUEUE && self.non_empty.load(Ordering::Relaxed) & QUEUED_THREAD_MASK == 0
        {
            let episode = self.backlog_episode.load(Ordering::Relaxed);
            self.backlog_episode
                .store((episode | 1).wrapping_add(1), Ordering::Relaxed);
        }
        // Release: publishes the queue write and the increment_load store to the
        // lockless `has_runnable` Acquire (core/kernel/docs/scheduling-internals.md
        // § Atomic Ordering Invariants).
        self.non_empty.fetch_or(1 << q, Ordering::Release);
        // A link that leaves a queued thread outranking the running one owes
        // this CPU's next return to user mode the preemption decision. Exact
        // for a link this CPU makes, which follows its own last
        // `set_current_level` in program order; a link another CPU makes may
        // read `outranking` before a dispatch on this CPU rewrites it, so the
        // wake IPI that follows every remote link posts the bit again on
        // arrival; a remote link that cleared the idle wake flag instead
        // precedes the idle loop's dispatch
        // (core/kernel/docs/scheduling-internals.md § Return Work).
        if self.outranked()
        {
            self.post_preempt();
        }
        true
    }

    /// Ask this CPU to stop (`cpu_stop`): from here its dispatches take the idle
    /// thread, whatever is queued, the running thread is outranked, and no
    /// push lands here. The caller wakes the CPU after it drops `lock`.
    ///
    /// # Safety
    /// The caller holds `lock`.
    pub unsafe fn request_stop(&self)
    {
        // Release, as a link's: `has_runnable`'s Acquire reads it.
        self.non_empty.fetch_or(1 << STOP_QUEUE, Ordering::Release);
        self.post_preempt();
    }

    /// End a stop request ([`request_stop`](Self::request_stop)): the CPU
    /// dispatches its queued threads again.
    ///
    /// # Safety
    /// The caller holds `lock`.
    pub unsafe fn end_stop_request(&self)
    {
        self.non_empty
            .fetch_and(!(1 << STOP_QUEUE), Ordering::Release);
    }

    /// Whether this CPU is asked to stop, or stopped so. Lockless and Relaxed,
    /// exact under `lock`.
    pub fn stop_requested(&self) -> bool
    {
        self.non_empty.load(Ordering::Relaxed) & (1 << STOP_QUEUE) != 0
    }

    /// The dispatch of a `non_empty` bit `q` whose queue gives no thread: the
    /// idle thread, for a stop request ([`STOP_QUEUE`]), which stays set, and for
    /// a bit left set while its queue is empty, a desynchronised state
    /// that this heals.
    ///
    /// # Safety
    /// As for [`dequeue_highest`](Self::dequeue_highest).
    #[cold]
    unsafe fn idle_for_bit(&self, q: usize) -> *mut ThreadControlBlock
    {
        if q == STOP_QUEUE
        {
            // SAFETY: the caller holds `lock` (contract). The idle thread is on
            // its queue when this CPU left it for another thread.
            unsafe { self.remove_from_queue(self.idle(), IDLE_PRIORITY) };
            return self.idle();
        }
        // Invariant: the `non_empty` bit of a run queue is set iff the queue is
        // non-empty.
        // If desynchronised, heal the stale bit and fall back to idle rather
        // than panicking the whole kernel.
        debug_assert!(false, "non_empty bit set but queue {q} is empty");
        self.non_empty.fetch_and(!(1 << q), Ordering::Relaxed);
        self.idle()
    }

    /// Dequeue the head TCB of the highest non-empty run queue (the highest RT
    /// level with a ready thread, else the fair queue), or return `idle` if all
    /// queues are empty.
    ///
    /// Clears the `non_empty` bit if that queue becomes empty.
    /// Decrements the load counter when it dequeues a linked TCB, the idle
    /// thread included when [`IDLE_QUEUE`] links it; returning the unlinked idle
    /// TCB leaves the counter as it is.
    ///
    /// Does not gate on `context_saved`, per
    /// `core/kernel/docs/scheduling-internals.md` § Cross-CPU TCB Ownership
    /// (`context_saved` protocol, step 11).
    ///
    /// # Safety
    /// As for [`enqueue`](Self::enqueue): the caller holds `self.lock`, or is
    /// the single-threaded boot dispatch of init.
    #[expect(
        clippy::inline_always,
        reason = "the dispatch of every `schedule()`, its one caller on the hot path besides the \
                  boot dispatch of init; out of line it costs a call and its register saves on \
                  every context switch"
    )]
    #[inline(always)]
    pub unsafe fn dequeue_highest(&self) -> *mut ThreadControlBlock
    {
        let ne = self.non_empty.load(Ordering::Relaxed);
        if ne == 0
        {
            return self.idle();
        }
        // Highest set bit gives the highest non-empty run queue.
        let q = ne.ilog2() as usize;
        // SAFETY: the caller holds `self.lock` (contract), so no other
        // reference to the queues is live.
        let queues = unsafe { self.queues.as_mut_unchecked() };
        let Some(queue) = queues.get_mut(q)
        else
        {
            // SAFETY: the caller's contract is idle_for_bit's.
            return unsafe { self.idle_for_bit(q) };
        };
        // With a thread of the fair queue behind its passes, the dispatch from
        // that queue decides between the tail and the head, out of line. With
        // none it takes the head of the queue, as from an RT queue.
        if q == FAIR_QUEUE && queue.passes_end != queue.tail
        {
            // SAFETY: the caller's contract is dequeue_fair_due's.
            return unsafe { self.dequeue_fair_due() };
        }
        // No thread this dispatch takes is from the fair queue's tail.
        self.tail_pick
            .store(core::ptr::null_mut(), Ordering::Relaxed);
        let Some(tcb) = queue.dequeue()
        else
        {
            // SAFETY: the caller's contract is idle_for_bit's.
            return unsafe { self.idle_for_bit(q) };
        };
        // The taken thread's level, recorded under this lock for a tail link's
        // due point (see the `current_level` field): the level the fair queue
        // counted it at, or its queue's; and the ticks it has run, which only
        // the fair class counts.
        let (level, ran) = if q == FAIR_QUEUE
        {
            // SAFETY: tcb is a valid TCB just taken from this CPU's fair queue,
            // under its lock, which the caller holds (contract).
            (queue.uncount(tcb), unsafe { fair_link(tcb) }.ran)
        }
        else
        {
            (level_of_queue(q), 0)
        };
        self.current_level.store(level, Ordering::Relaxed);
        self.current_ran.store(ran, Ordering::Relaxed);
        // SAFETY: the caller's contract is finish_dequeue's.
        unsafe { self.finish_dequeue(queue, q, tcb) }
    }

    /// The end of a dispatch that took `tcb` from `queue`, the run queue of
    /// index `q`: the checks and counts every dispatch makes.
    ///
    /// # Safety
    /// As for [`dequeue_highest`](Self::dequeue_highest); `tcb` is the valid
    /// TCB just unlinked from `queue`.
    #[expect(
        clippy::inline_always,
        reason = "the end of `dequeue_highest`, inlined into it for the same reason"
    )]
    #[inline(always)]
    unsafe fn finish_dequeue(
        &self,
        queue: &RunQueue,
        q: usize,
        tcb: *mut ThreadControlBlock,
    ) -> *mut ThreadControlBlock
    {
        // Debug: detect use-after-free via magic cookie.
        // tcb is from the run queue; magic field is always readable on valid TCB.
        #[expect(
            clippy::undocumented_unsafe_blocks,
            reason = "the unsafe block sits inside a `debug_assert!` argument, where no per-block \
                      SAFETY comment can be placed"
        )]
        #[expect(
            clippy::pointer_format,
            reason = "the TCB address is printed only in an assertion message, which the panic \
                      handler writes through the serial-only `console::panic_write_fmt`"
        )]
        {
            debug_assert!(
                unsafe { (*tcb).magic == super::thread::TCB_MAGIC },
                "dequeue: TCB magic corrupt at {tcb:?} (queue={q}) — use-after-free?",
            );
        }
        if queue.is_empty()
        {
            // Release: a later Acquire load that sees this bit cleared has
            // also seen the dequeue store above.
            self.non_empty.fetch_and(!(1 << q), Ordering::Release);
        }
        // Clear the single-link tag: the TCB is no longer on any queue.
        // SAFETY: tcb is a valid TCB; owning scheduler.lock held.
        unsafe { (*tcb).queued_on.store(-1, Ordering::Relaxed) };
        self.decrement_load();
        tcb
    }

    /// [`dequeue_highest`](Self::dequeue_highest) from the fair queue with a
    /// thread behind its passes: the first thread behind the front segment when
    /// the least due point of the tail has passed (core/kernel/docs/scheduler.md
    /// § Run Queue Structure, "The due point"), else the head, a tail thread
    /// itself when the segment is empty.
    ///
    /// # Safety
    /// As for [`dequeue_highest`](Self::dequeue_highest).
    #[inline(never)]
    unsafe fn dequeue_fair_due(&self) -> *mut ThreadControlBlock
    {
        // SAFETY: the caller holds `self.lock` (contract), so no other
        // reference to the queues is live.
        let queues = unsafe { self.queues.as_mut_unchecked() };
        let Some(queue) = queues.get_mut(FAIR_QUEUE)
        else
        {
            // SAFETY: the caller's contract is idle_for_bit's.
            return unsafe { self.idle_for_bit(FAIR_QUEUE) };
        };
        let clock = self.fair_clock.load(Ordering::Relaxed);
        let part = if queue.front.is_none() || queue.at_tail.due(clock)
        {
            Part::Tail
        }
        else if queue.passes_end.is_none()
        {
            Part::GaveWay
        }
        else
        {
            Part::Passes
        };
        let taken = match part
        {
            Part::Tail => queue.dequeue_tail_head(),
            Part::Passes | Part::GaveWay => queue.dequeue(),
        };
        let Some(tcb) = taken
        else
        {
            // SAFETY: the caller's contract is idle_for_bit's.
            return unsafe { self.idle_for_bit(FAIR_QUEUE) };
        };
        let level = queue.uncount(tcb);
        self.current_level.store(level, Ordering::Relaxed);
        // SAFETY: tcb is a valid TCB just taken from this CPU's fair queue,
        // under its lock, which the caller holds (contract).
        let ran = unsafe { fair_link(tcb) }.ran;
        self.current_ran.store(ran, Ordering::Relaxed);
        let pick = match part
        {
            Part::Tail =>
            {
                queue.at_tail.leave_first(tcb);
                self.pick_raised.store(false, Ordering::Relaxed);
                tcb
            }
            Part::GaveWay =>
            {
                queue.gave_way.leave_first(tcb);
                core::ptr::null_mut()
            }
            Part::Passes => core::ptr::null_mut(),
        };
        self.tail_pick.store(pick, Ordering::Relaxed);
        // SAFETY: the caller's contract is finish_dequeue's.
        unsafe { self.finish_dequeue(queue, FAIR_QUEUE, tcb) }
    }

    /// Whether a thread passed now ([`WakeLink::Front`] at a fair level) would
    /// be the thread [`dequeue_highest`](Self::dequeue_highest) returns next: no
    /// RT queue holds a thread, no thread of the fair queue's front segment goes
    /// before a pass, so the link would put it at the head of the fair queue,
    /// and no thread at its tail is due, which the dispatch would take first.
    /// The direct switch's
    /// condition (core/kernel/docs/scheduling-internals.md § Wake Protocol
    /// Invariants, "The direct switch"): `schedule()` dispatches the thread its
    /// waker's wake reserved without linking it exactly when this holds.
    ///
    /// # Safety
    /// The caller holds `self.lock`.
    pub unsafe fn pass_runs_next(&self) -> bool
    {
        if self.non_empty.load(Ordering::Relaxed) & RT_QUEUES != 0
        {
            return false;
        }
        // SAFETY: the caller holds `self.lock` (contract), so no `&mut` to the
        // queues is live.
        let queues = unsafe { self.queues.as_ref_unchecked() };
        queues.get(FAIR_QUEUE).is_some_and(|queue| {
            let clock = self.fair_clock.load(Ordering::Relaxed);
            !queue.passes_wait(clock) && !queue.at_tail.due(clock)
        })
    }

    /// Record `tcb` as the idle thread for this CPU. Called once, by `init`,
    /// before the CPU schedules.
    pub fn set_idle(&self, tcb: *mut ThreadControlBlock)
    {
        self.idle.store(tcb, Ordering::Relaxed);
    }

    /// The idle thread for this CPU (null before `init`).
    pub fn idle(&self) -> *mut ThreadControlBlock
    {
        self.idle.load(Ordering::Relaxed)
    }

    /// Record `tcb` as the currently running thread on this CPU. Called by
    /// `init` on the boot CPU before any CPU schedules, beside
    /// `percpu::init_current_thread`, and otherwise only through
    /// `sched::set_running`, which also stores this CPU's
    /// `PerCpuData::current`: by `sched::enter` for CPU 0 without `lock` (its
    /// boot dispatch of init, before CPU 0 first schedules), then only by this
    /// CPU, under `lock`.
    pub fn set_current(&self, tcb: *mut ThreadControlBlock)
    {
        self.current.store(tcb, Ordering::Relaxed);
    }

    /// The level recorded for the thread this CPU runs
    /// ([`set_current_level`](Self::set_current_level)), which the tick charges
    /// the thread's turn at (`turn::charge_tick`). Relaxed, as
    /// [`tick_outcome`](Self::tick_outcome) reads it.
    pub fn current_level(&self) -> u8
    {
        self.current_level.load(Ordering::Relaxed)
    }

    /// Record `level` as the level of the thread this CPU dispatches or runs, for
    /// [`tick_outcome`](Self::tick_outcome) and [`outranked`](Self::outranked).
    /// Called only by this CPU, with interrupts masked, at a dispatch, and where
    /// a return to user mode applies a changed level (see the `current_level`
    /// field).
    pub fn set_current_level(&self, level: u8)
    {
        self.current_level.store(level, Ordering::Relaxed);
        self.outranking
            .store(queues_above(level), Ordering::Relaxed);
    }

    /// Ask this CPU to displace the thread it runs, for the thread a home pass,
    /// or a pull that keeps a pass, just linked in its front segment
    /// (`sched::WakeLink::Home`), or for the one a tick found waiting for it
    /// ([`fair_tick`](Self::fair_tick)): name the thread `current` holds in the
    /// request and post
    /// `percpu::return_work::PREEMPT`, so this CPU's next return to user mode
    /// decides it (`sched::preempt_if_outranked`). Nothing for the idle
    /// thread, whose loop dispatches the linked thread itself. The request is
    /// decided on this CPU, which never applies it to a thread at an RT level or
    /// to one other than the thread it names
    /// ([`takes_displacement`](Self::takes_displacement)).
    ///
    /// # Safety
    /// The caller holds `lock`.
    pub unsafe fn request_displacement(&self)
    {
        let current = self.current();
        if core::ptr::eq(current, self.idle())
        {
            return;
        }
        self.displace.store(current, Ordering::Relaxed);
        self.post_preempt();
    }

    /// Clear the displacement request, under `lock`: `schedule()` selects
    /// another thread than the one it names, or that one from a link that paid
    /// it (`fair::settle_reselected`).
    #[inline]
    pub fn clear_displacement(&self)
    {
        self.displace
            .store(core::ptr::null_mut(), Ordering::Relaxed);
    }

    /// Whether this CPU is asked to displace the thread it runs
    /// ([`request_displacement`](Self::request_displacement)). One Relaxed
    /// load, by this CPU with interrupts masked.
    #[inline]
    pub fn displacement_requested(&self) -> bool
    {
        !self.displace.load(Ordering::Relaxed).is_null()
    }

    /// Take the displacement request and decide it for `current`, the thread
    /// this CPU runs: true when the request named `current` and its recorded
    /// level is fair, so a request is never applied to an RT thread, to the
    /// idle thread, or to a thread other than the one it names. Called by this
    /// CPU with interrupts masked.
    pub fn takes_displacement(&self, current: *mut ThreadControlBlock) -> bool
    {
        let named = self.displace.swap(core::ptr::null_mut(), Ordering::Relaxed);
        core::ptr::eq(named, current) && self.runs_fair()
    }

    /// Whether a displacement request stands for the thread this CPU runs, at a
    /// fair recorded level: the test a caller-sized syscall's batches make
    /// beside [`outranked`](Self::outranked), so the call ends for the
    /// displacement as it does for a preemption
    /// (`syscall::long_call::stops_after_batch`). Called by this CPU with
    /// interrupts masked.
    pub fn owes_displacement(&self) -> bool
    {
        self.displacement_requested() && self.runs_fair()
    }

    /// Record that the running thread owes this CPU to the threads queued in
    /// its run queue or a higher one, for a tick that expired its slice while preemption
    /// was disabled and so could not switch it out (`sched::timer_tick`):
    /// name it in `slice_owed` and post `percpu::return_work::PREEMPT`, so a
    /// long syscall ends its call at its next test between two batches
    /// (`syscall::long_call`) and the return to user mode links the thread at
    /// its queue's tail, as the tick would have
    /// (`sched::preempt_if_outranked`). Nothing when no thread other than the
    /// idle thread is queued there, since the expiry would then have selected
    /// the running thread again, or when the idle thread runs. Returns whether
    /// it recorded the debt. Called by this CPU's tick with interrupts masked;
    /// reads `non_empty` Relaxed, as [`outranked`](Self::outranked) does, so
    /// a thread another CPU links after the read is found at the next expiry.
    pub fn owe_expired_slice(&self) -> bool
    {
        let current = self.current();
        if core::ptr::eq(current, self.idle())
            || self.non_empty.load(Ordering::Relaxed)
                & QUEUED_THREAD_MASK
                & queues_from(self.current_level())
                == 0
        {
            return false;
        }
        self.slice_owed.store(current, Ordering::Relaxed);
        self.post_preempt();
        true
    }

    /// Whether the running thread owes this CPU for an expired slice
    /// ([`owe_expired_slice`](Self::owe_expired_slice)): the test a long
    /// syscall's batches make beside [`outranked`](Self::outranked) and
    /// [`owes_displacement`](Self::owes_displacement), and the return to
    /// user mode's before it takes it. One Relaxed load, by this CPU with
    /// interrupts masked.
    #[inline]
    pub fn slice_owed(&self) -> bool
    {
        !self.slice_owed.load(Ordering::Relaxed).is_null()
    }

    /// Take the owed slice and report whether it named `current`, the thread
    /// this CPU runs. Called by this CPU with interrupts masked, at a return to
    /// user mode.
    pub fn takes_owed_slice(&self, current: *mut ThreadControlBlock) -> bool
    {
        let named = self
            .slice_owed
            .swap(core::ptr::null_mut(), Ordering::Relaxed);
        !named.is_null() && core::ptr::eq(named, current)
    }

    /// Clear the owed slice, under `lock`: `schedule()` selects another thread
    /// than the one it names, or that one from a link that paid it
    /// (`fair::settle_reselected`).
    #[inline]
    pub fn clear_owed_slice(&self)
    {
        self.slice_owed
            .store(core::ptr::null_mut(), Ordering::Relaxed);
    }

    /// Post `percpu::return_work::PREEMPT` again when a displacement request or
    /// an owed slice stands, for a selection that leaves the thread it names
    /// running (`fair::settle_reselected`). Called by this CPU under `lock`.
    pub fn repost_debts(&self)
    {
        if self.displacement_requested() || self.slice_owed()
        {
            self.post_preempt();
        }
    }

    /// Whether the recorded level of the thread this CPU runs is fair. Exact on
    /// this CPU, the only writer of the level, with interrupts masked.
    fn runs_fair(&self) -> bool
    {
        super::is_fair_level(self.current_level())
    }

    /// Decide what a timer tick does to the running thread, whose slice holds
    /// `slice_remaining` ticks before the tick: a zero slice is the idle
    /// thread's. The tick is taken from any other. A slice that reaches zero
    /// expires and is refilled with the
    /// [`quantum_ticks`](super::quantum_ticks) of the level `current` was
    /// dispatched at; otherwise it goes on. A thread queued here that outranks
    /// the running one is left to [`outranked`](Self::outranked), which the same
    /// interrupt's return to user mode decides.
    pub fn tick_outcome(&self, slice_remaining: u32) -> TickOutcome
    {
        if slice_remaining == 0
        {
            return TickOutcome::Idle;
        }
        // The test above leaves at least one tick, so the subtraction never
        // saturates.
        let remaining = slice_remaining.saturating_sub(1);
        if remaining == 0
        {
            TickOutcome::Expired {
                quantum: super::quantum_ticks(self.current_level()),
            }
        }
        else
        {
            TickOutcome::Continue { remaining }
        }
    }

    /// The RT run queues of this CPU that link a thread the running thread is
    /// not outranked by: a thread of its own RT level or below that waits while
    /// the running one runs, which the RT push moves to a CPU running lower
    /// (core/kernel/docs/scheduler.md § Load Balancing, "RT push"). One AND of
    /// `non_empty`, the RT queues, and the complement of `outranking`.
    ///
    /// Reads `non_empty` and `outranking` Relaxed, holding no lock. Exact for
    /// this CPU's own level, which only this CPU records; the caller is this
    /// CPU's `timer_tick` with interrupts masked, under `lock`, or a push's
    /// re-decision under `lock` and the destination's.
    #[inline]
    pub fn waiting_rt(&self) -> u32
    {
        self.non_empty.load(Ordering::Relaxed)
            & RT_QUEUES
            & !self.outranking.load(Ordering::Relaxed)
    }

    /// Whether a thread queued on this CPU outranks the running one: the
    /// highest non-empty run queue other than the idle queue is above the
    /// queue of `current_level`. Any RT level outranks a fair level and the
    /// idle level, and a higher RT level a lower one; no level outranks its own,
    /// so one fair level never outranks another, all of them sharing the fair
    /// queue (core/kernel/docs/scheduler.md § Wake Preemption).
    ///
    /// One AND of `non_empty` and the `outranking` mask, so the test at every
    /// return to user mode is two loads and a branch.
    ///
    /// Reads `non_empty` and `outranking` Relaxed. Two kinds of caller read it.
    /// `link`, on whichever CPU makes the link, reads it under this CPU's
    /// `lock` to post the preemption the link owes, a remote one exact up to
    /// the dispatch the wake IPI covers (`link`). The other caller is this CPU
    /// with interrupts masked and no lock, at a return to user mode or between
    /// two batches of a `SYS_MEMORY_ZERO`, a `SYS_MEMORY_WRITE` or a
    /// `SYS_MEMORY_COPY` (`syscall::long_call::stops_after_batch`): a link it
    /// made itself precedes the read in program order, and a link another CPU
    /// makes is followed by the wake IPI, whose own return to user mode, or the
    /// store's test after the next batch, reads again, or, when it cleared the
    /// idle wake flag, precedes the idle loop's dispatch
    /// (core/kernel/docs/scheduling-internals.md § Wake Protocol Invariants, §
    /// Lock-free readers of a CPU's run queues). `schedule()` then decides
    /// under `lock`; the store only ends its call.
    #[inline]
    pub fn outranked(&self) -> bool
    {
        self.non_empty.load(Ordering::Relaxed) & self.outranking.load(Ordering::Relaxed) != 0
    }

    /// This CPU's ranks as a wake's placement samples them ([`CpuRanks`]), from
    /// `current_level` and `non_empty`. Lockless and Relaxed, from any CPU: a
    /// placement hint that no locked step re-reads, which a dispatch, a link or
    /// a dequeue here after the loads makes stale.
    /// core/kernel/docs/scheduling-internals.md § Target CPU selection states
    /// what a stale sample costs.
    pub fn ranks(&self) -> CpuRanks
    {
        CpuRanks::of(
            self.current_level.load(Ordering::Relaxed),
            self.non_empty.load(Ordering::Relaxed),
        )
    }

    /// The thread running on this CPU (null before `init`). A read without
    /// `lock` is a snapshot the caller re-decides or orders by another edge
    /// (`context_saved`); see core/kernel/docs/scheduling-internals.md
    /// § Lock Hierarchy.
    pub fn current(&self) -> *mut ThreadControlBlock
    {
        self.current.load(Ordering::Relaxed)
    }

    /// Acquire `lock` as one CPU's share of an all-CPU-locks hold, parking the
    /// saved interrupt-flag word in `saved_lock_flags` for
    /// [`unlock_saved_flags`](Self::unlock_saved_flags).
    ///
    /// # Safety
    /// As for `Spinlock::lock_raw`; the caller pairs it with
    /// [`unlock_saved_flags`](Self::unlock_saved_flags) and takes the CPU locks
    /// in ascending order (core/kernel/docs/scheduling-internals.md § Lock
    /// Hierarchy, rule 4).
    pub unsafe fn lock_saving_flags(&self)
    {
        // SAFETY: caller contract.
        let flags = unsafe { self.lock.lock_raw() };
        self.saved_lock_flags.store(flags, Ordering::Relaxed);
    }

    /// Release `lock` taken by [`lock_saving_flags`](Self::lock_saving_flags),
    /// restoring the interrupt-flag word it saved.
    ///
    /// # Safety
    /// The caller holds `lock` through [`lock_saving_flags`](Self::lock_saving_flags).
    pub unsafe fn unlock_saved_flags(&self)
    {
        let flags = self.saved_lock_flags.load(Ordering::Relaxed);
        // SAFETY: caller contract; `flags` is the word `lock_raw` returned.
        unsafe { self.lock.unlock_raw(flags) };
    }

    /// Return `true` if a run queue links a thread or this CPU is asked to stop
    /// ([`request_stop`](Self::request_stop)): the idle loop has something to take
    /// up. Whether its dispatch takes a queued thread is
    /// [`dispatches_thread`](Self::dispatches_thread).
    ///
    /// Lockless. Acquire pairs with the Release `fetch_or` in `link`
    /// (`enqueue` / `enqueue_at_head`), and the Release `fetch_and` in
    /// `remove_from_queue`/dequeue paths:
    /// observing a run queue's bit set means the queue-entry stores from the
    /// enqueueing CPU are visible; observing it clear means the dequeue that
    /// cleared it is visible. Used by the idle loop without holding `self.lock`.
    pub fn has_runnable(&self) -> bool
    {
        self.non_empty.load(Ordering::Acquire) != 0
    }

    /// Whether this CPU's next dispatch takes a queued thread: one is, and no stop
    /// is requested ([`request_stop`](Self::request_stop)). Lockless and Relaxed,
    /// a snapshot for the idle loop's duties, which its last check
    /// ([`has_runnable`](Self::has_runnable)) follows.
    pub fn dispatches_thread(&self) -> bool
    {
        let queued = self.non_empty.load(Ordering::Relaxed);
        queued != 0 && queued & (1 << STOP_QUEUE) == 0
    }

    /// Diagnostic: snapshot of the per-run-queue `non_empty` bitmask (bit 0 the
    /// idle queue, bit 1 the fair queue, bit 2 + N level `RT_PRIORITY_MIN` + N).
    pub fn non_empty_mask(&self) -> u32
    {
        self.non_empty.load(Ordering::Relaxed)
    }

    /// Whether a run queue other than [`IDLE_QUEUE`] links a thread: a thread
    /// other than the idle thread is queued. Lockless and Relaxed, a snapshot
    /// for [`has_no_work`](Self::has_no_work), exact under `lock`.
    pub fn has_queued_thread(&self) -> bool
    {
        self.non_empty.load(Ordering::Relaxed) & QUEUED_THREAD_MASK != 0
    }

    /// The backlog episode this CPU is in while a run queue other than
    /// [`IDLE_QUEUE`] links a thread, or `None` when none does (see the
    /// `backlog_episode` field). Two reads that return the same episode saw no
    /// dispatch run this CPU's backlog dry between them, since the link after
    /// every such dispatch starts a new episode. Exact, since every writer
    /// holds `lock`.
    ///
    /// # Safety
    /// The caller holds `self.lock`.
    unsafe fn backlog(&self) -> Option<u32>
    {
        self.has_queued_thread()
            .then(|| self.backlog_episode.load(Ordering::Relaxed))
    }

    /// Record this CPU's backlog for its next tick, and return whether it has
    /// stood since the previous one: the confirmation of the idle push
    /// (core/kernel/docs/scheduler.md § Load Balancing, "Idle push"), so a
    /// thread this CPU's dispatch reaches within a tick is not moved.
    /// [`Backlog::New`] when nothing is queued.
    ///
    /// # Safety
    /// Called by this CPU's `timer_tick` once a tick, with `self.lock` held.
    pub unsafe fn confirm_backlog(&self) -> Backlog
    {
        // SAFETY: the caller holds `self.lock` (contract).
        let now = unsafe { self.backlog() }.unwrap_or(NO_TICK_BACKLOG);
        let previous = self.tick_backlog.load(Ordering::Relaxed);
        self.tick_backlog.store(now, Ordering::Relaxed);
        if now != NO_TICK_BACKLOG && now == previous
        {
            Backlog::Confirmed
        }
        else
        {
            Backlog::New
        }
    }

    /// Forget the backlog [`confirm_backlog`](Self::confirm_backlog) recorded:
    /// this CPU's tick pushed the last queued thread away, so a thread queued
    /// here next waits for its own confirmation.
    pub fn forget_backlog(&self)
    {
        self.tick_backlog.store(NO_TICK_BACKLOG, Ordering::Relaxed);
    }

    /// Whether this CPU has no work: it runs its idle thread and no run queue
    /// other than [`IDLE_QUEUE`] links a thread. Lockless and Relaxed, and
    /// dereferences no TCB: a snapshot for the softlockup watchdog's idle
    /// sample (`sched::cpu_has_no_work`), which re-decides it on every sweep of
    /// the CPUs, and for the SMT core spread, which counts a sibling for which
    /// it fails as busy (core/kernel/docs/scheduler.md § SMT Awareness). A
    /// thread between two of its loads (mid-dispatch, mid-link, or
    /// mid-migration) can be missed by one sample;
    /// core/kernel/docs/scheduling-internals.md § Softlockup Watchdog states
    /// what that costs the watchdog, and core/kernel/docs/scheduler.md § SMT
    /// Awareness what it costs placement.
    pub fn has_no_work(&self) -> bool
    {
        core::ptr::eq(self.current(), self.idle()) && !self.has_queued_thread()
    }

    /// Remove `tcb` from the run queue of level `priority`. No-op if not found.
    ///
    /// Used by `commit_resident` (and its fallback `commit_all_locks`), and
    /// `relocate_ready_thread` (for `migrate_ready_thread` and
    /// `pull_unpinned_ready`) to move a queued thread to another CPU or destroy
    /// it. The boolean return is
    /// the authoritative "located here" check.
    ///
    /// Decrements the load counter iff the remove succeeded — the load
    /// counter MUST match the actual queue contents. Callers that pair this
    /// with a follow-up `enqueue` on the same scheduler net-zero the load
    /// counter.
    ///
    /// # Safety
    /// The caller holds `self.lock`; `tcb` is a valid TCB.
    pub unsafe fn remove_from_queue(&self, tcb: *mut ThreadControlBlock, priority: u8) -> bool
    {
        if priority as usize >= NUM_PRIORITY_LEVELS
        {
            return false;
        }
        let q = queue_index(priority);
        // SAFETY: the caller holds `self.lock` (contract), so no other
        // reference to the queues is live.
        let queues = unsafe { self.queues.as_mut_unchecked() };
        let Some(queue) = queues.get_mut(q)
        else
        {
            return false;
        };
        let removed = queue.remove(tcb);
        if let Some(at) = removed
        {
            if q == FAIR_QUEUE
            {
                queue.forget_removed(tcb, at);
            }
            // Clear the single-link tag: the TCB is no longer on any queue.
            // SAFETY: tcb is a valid TCB; owning scheduler.lock held.
            unsafe { (*tcb).queued_on.store(-1, Ordering::Relaxed) };
            self.decrement_load();
            if queue.is_empty()
            {
                // The removal took the last thread other than the idle thread
                // without its running: make the episode odd, one below it, so
                // the link that refills the queues continues it (`link`). Every
                // write of `non_empty` holds `lock`, so the load is exact.
                let ne = self.non_empty.load(Ordering::Relaxed);
                if q != IDLE_QUEUE && ne & !(1 << q) & QUEUED_THREAD_MASK == 0
                {
                    let episode = self.backlog_episode.load(Ordering::Relaxed);
                    self.backlog_episode
                        .store(episode.wrapping_sub(1), Ordering::Relaxed);
                }
                self.non_empty.fetch_and(!(1 << q), Ordering::Release);
            }
        }
        removed.is_some()
    }

    /// Move `tcb`, queued on this CPU at `old_priority`, to the tail of the run
    /// queue of `new_priority` on this CPU, as one step to every reader that
    /// does not hold `lock`. No-op returning `false` if `tcb` is not on the
    /// `old_priority` queue.
    ///
    /// Used by `fair::change_level` for a priority change of a queued thread;
    /// its boolean says whether the thread is linked here, as
    /// [`remove_from_queue`](Self::remove_from_queue)'s does. Unlike that
    /// removal and a link after it, the move sets the new queue's `non_empty`
    /// bit before it clears the old one's, so a lock-free reader (the idle
    /// loop's `has_runnable`, [`has_no_work`](Self::has_no_work)) never sees the
    /// queues empty in between, and it changes neither the load nor the
    /// backlog episode: the thread never left this CPU's queues
    /// (core/kernel/docs/scheduler.md § Load Balancing).
    ///
    /// A move that leaves a queued thread outranking the running one posts
    /// `percpu::return_work::PREEMPT`, as a link does.
    ///
    /// A `new_priority` at or above `NUM_PRIORITY_LEVELS` names no run queue
    /// and halts the kernel, as for [`enqueue`](Self::enqueue).
    ///
    /// # Safety
    /// The caller holds `self.lock`; `tcb` is a valid TCB.
    #[must_use]
    #[track_caller]
    pub unsafe fn relink(
        &self,
        tcb: *mut ThreadControlBlock,
        old_priority: u8,
        new_priority: u8,
    ) -> bool
    {
        if old_priority as usize >= NUM_PRIORITY_LEVELS
        {
            return false;
        }
        let from = queue_index(old_priority);
        let to = queue_index(new_priority);
        // SAFETY: the caller holds `self.lock` (contract), so no other
        // reference to the queues is live.
        let queues = unsafe { self.queues.as_mut_unchecked() };
        let Some(old) = queues.get_mut(from)
        else
        {
            return false;
        };
        let Some(at) = old.remove(tcb)
        else
        {
            return false;
        };
        if from == FAIR_QUEUE
        {
            old.forget_removed(tcb, at);
        }
        let Some(queue) = queues.get_mut(to)
        else
        {
            no_run_queue()
        };
        if to == FAIR_QUEUE
        {
            self.link_tail(queue, tcb, new_priority);
        }
        else
        {
            queue.enqueue(tcb);
        }
        let left_empty = queues.get(from).is_some_and(RunQueue::is_empty);
        // The link's tag, now naming the new level; the TCB stays on this
        // scheduler, so the single-link guard's reading is unchanged.
        // `new_priority` is a u8 in [0, NUM_PRIORITY_LEVELS), so the widening
        // to i16 is lossless.
        let tag = i16::from(new_priority);
        // SAFETY: tcb valid; owning scheduler.lock held.
        unsafe { (*tcb).queued_on.store(tag, Ordering::Relaxed) };
        // Set before clear: every intermediate value of `non_empty` still
        // names a queue that holds a thread. Release, as for `link` and
        // `remove_from_queue`: publishes the queue writes above.
        self.non_empty.fetch_or(1 << to, Ordering::Release);
        if left_empty
        {
            self.non_empty.fetch_and(!(1 << from), Ordering::Release);
        }
        // A move that leaves a queued thread outranking the running one posts
        // PREEMPT as a link does, tested once the old queue's bit is cleared so
        // a thread moved below the running one posts nothing. A move another
        // CPU makes is followed by the wake, as for a link
        // (core/kernel/docs/scheduling-internals.md § Return Work).
        if self.outranked()
        {
            self.post_preempt();
        }
        true
    }

    /// End the exemption of `tcb`, taken from the fair queue's tail
    /// (`tail_pick`), from a due tail thread, for a thread whose level is raised
    /// while it runs here, or between the dequeue that took it and its dispatch
    /// flip: the threads behind it counted a turn at the lower level, so a due
    /// one displaces it at a tick, as it does a passed thread
    /// (core/kernel/docs/scheduler.md § Run Queue Structure, "The due point").
    /// The pick still names it, for a hand-back. No-op when the pick names
    /// another thread.
    ///
    /// # Safety
    /// The caller holds `self.lock`.
    pub unsafe fn end_tail_exemption(&self, tcb: *mut ThreadControlBlock)
    {
        if core::ptr::eq(self.tail_pick.load(Ordering::Relaxed), tcb)
        {
            self.pick_raised.store(true, Ordering::Relaxed);
        }
    }

    /// Whether a scan for a thread to move away reads the fair queue's front
    /// segment. While this CPU runs a fair thread or its idle thread and
    /// queues no RT thread, the segment's threads run here when the running
    /// thread blocks, yields or expires: a scan for a [`Puller::Busy`] skips
    /// them, since a thread moved there would wait behind its work, and a scan
    /// for a [`Puller::Idle`] reads them after every other thread of the
    /// queue, since one moved there runs at once. While an RT thread runs or
    /// waits here they wait behind it as any queued fair thread does, and a
    /// pull may take them.
    ///
    /// The rule reads this CPU's running level, which its `schedule` stores
    /// under `self.lock` at the dispatch and at the same-thread re-mark, and
    /// after it releases it at the flip or as the idle level, so two reads
    /// under the lock can differ: a caller that judges a scan against the rule
    /// passes the scan the value it judges by
    /// ([`find_runnable_in`](Self::find_runnable_in)).
    pub fn front_segment(&self, puller: Puller) -> FrontSegment
    {
        let fair_rank = level_rank(syscall::PRIORITY_MIN);
        let ranks = self.ranks();
        if ranks.effective() > fair_rank
        {
            FrontSegment::Include
        }
        else if puller == Puller::Idle
        {
            FrontSegment::Last
        }
        else
        {
            FrontSegment::Skip
        }
    }

    /// Whether a move of `tcb`, queued here at `priority`, takes it out of the
    /// fair queue's front segment while `front`, the rule the scan that found
    /// it read ([`front_segment`](Self::front_segment)), skips the segment: a
    /// pull the rule forbids, which the `front_steals` placement counter counts
    /// (core/kernel/docs/scheduler.md § Placement Counters).
    ///
    /// # Safety
    /// The caller holds `self.lock`; `tcb` is a valid TCB.
    pub unsafe fn takes_from_skipped_front(
        &self,
        tcb: *mut ThreadControlBlock,
        priority: u8,
        front: FrontSegment,
    ) -> bool
    {
        // SAFETY: the caller's contract is this function's.
        front == FrontSegment::Skip && unsafe { self.in_front_segment(tcb, priority) }
    }

    /// Whether `tcb`, queued here at `priority`, is linked in the fair queue's
    /// front segment. O(n) in the segment's length.
    ///
    /// # Safety
    /// The caller holds `self.lock`; `tcb` is a valid TCB.
    pub unsafe fn in_front_segment(&self, tcb: *mut ThreadControlBlock, priority: u8) -> bool
    {
        if queue_index(priority) != FAIR_QUEUE
        {
            return false;
        }
        // SAFETY: the caller holds `self.lock` (contract), so no `&mut` to the
        // queues is live.
        let queues = unsafe { self.queues.as_ref_unchecked() };
        queues
            .get(FAIR_QUEUE)
            .is_some_and(|queue| queue.in_front_segment(tcb))
    }

    /// Scan the run queues whose `non_empty` bits `within` names, from highest
    /// to lowest, and return the first queued TCB whose pointer satisfies
    /// `pred`, along with the level it is linked at: its queue's for an RT
    /// thread, and for a fair one the level the fair queue counted it at, which
    /// the queue it moves to counts it at again.
    ///
    /// Used by the cross-CPU load balancer to pick a migratable (unpinned)
    /// thread from a busier CPU's queue, over every queue, and by the RT push
    /// over its window ([`push_window`]). The fair queue's front segment is
    /// read while RT work runs or waits ahead of it, and, last, for a
    /// [`Puller::Idle`] ([`front_segment`](Self::front_segment)).
    ///
    /// # Safety
    /// The caller holds `self.lock`.
    pub unsafe fn find_runnable<F>(
        &self,
        within: u32,
        puller: Puller,
        pred: F,
    ) -> Option<(*mut ThreadControlBlock, u8)>
    where
        F: FnMut(*mut ThreadControlBlock) -> bool,
    {
        // SAFETY: the caller holds `self.lock` (contract).
        unsafe { self.find_runnable_in(within, self.front_segment(puller), pred) }
    }

    /// [`find_runnable`](Self::find_runnable) with the front segment read as
    /// `front`, a value [`front_segment`](Self::front_segment) returned under
    /// the same hold of `self.lock`.
    ///
    /// # Safety
    /// The caller holds `self.lock`.
    pub unsafe fn find_runnable_in<F>(
        &self,
        within: u32,
        front: FrontSegment,
        mut pred: F,
    ) -> Option<(*mut ThreadControlBlock, u8)>
    where
        F: FnMut(*mut ThreadControlBlock) -> bool,
    {
        // SAFETY: the caller holds `self.lock` (contract), so no `&mut` to the
        // queues is live.
        let queues = unsafe { self.queues.as_ref_unchecked() };
        let mut ne = self.non_empty.load(Ordering::Relaxed) & within;
        while ne != 0
        {
            let q = ne.ilog2() as usize;
            if let Some(tcb) = queues
                .get(q)
                .and_then(|queue| queue.find_first_where(front, &mut pred))
            {
                let level = if q == FAIR_QUEUE
                {
                    // SAFETY: tcb is linked on this queue, so a valid TCB,
                    // counted at its link.
                    unsafe { (*tcb).fair.quantum }
                }
                else
                {
                    level_of_queue(q)
                };
                return Some((tcb, level));
            }
            ne &= !(1 << q);
        }
        None
    }

    /// Increment the load counter when a thread becomes runnable.
    ///
    /// Relaxed ordering is sufficient: approximate load is acceptable for
    /// load balancing decisions. Transient inconsistencies do not violate
    /// correctness.
    #[cfg(not(test))]
    pub fn increment_load(&self)
    {
        self.load.fetch_add(1, Ordering::Relaxed);
    }

    /// Decrement the load counter when a thread leaves runnable state.
    ///
    /// Relaxed ordering is sufficient: approximate load is acceptable for
    /// load balancing decisions. Transient inconsistencies do not violate
    /// correctness.
    #[cfg(not(test))]
    pub fn decrement_load(&self)
    {
        self.load.fetch_sub(1, Ordering::Relaxed);
    }

    /// Get current load (number of threads linked on the run queues, the idle
    /// thread included while linked; see the `load` field).
    ///
    /// Relaxed ordering is sufficient: load balancing reads are advisory only.
    #[cfg(not(test))]
    pub fn current_load(&self) -> u32
    {
        self.load.load(Ordering::Relaxed)
    }

    /// Record that this CPU is in the idle-CPU set, and return whether it was
    /// not: the caller then adds it. Called only by this CPU's idle loop.
    #[cfg(not(test))]
    pub fn joins_idle_set(&self) -> bool
    {
        let joins = !self.in_idle_set.load(Ordering::Relaxed);
        if joins
        {
            self.in_idle_set.store(true, Ordering::Relaxed);
        }
        joins
    }

    /// Whether this CPU's tick is stopped. Called only by this CPU.
    #[cfg(not(test))]
    #[inline]
    pub fn tick_stopped(&self) -> bool
    {
        self.tick_stopped.load(Ordering::Relaxed)
    }

    /// Record that this CPU's tick is stopped. Called only by this CPU, with
    /// interrupts disabled, beside the write of its timer.
    #[cfg(not(test))]
    pub fn mark_tick_stopped(&self)
    {
        self.tick_stopped.store(true, Ordering::Relaxed);
    }

    /// Record that this CPU's tick runs, or that its timer is off. Called as
    /// [`PerCpuScheduler::mark_tick_stopped`] is.
    #[cfg(not(test))]
    pub fn clear_tick_stopped(&self)
    {
        self.tick_stopped.store(false, Ordering::Relaxed);
    }

    /// Record that this CPU is out of the idle-CPU set, and return whether it
    /// was in it: the caller then removes it. Called only by this CPU, with
    /// interrupts masked: by its `timer_tick` and by its stop
    /// (`quiesce_for_stop`).
    #[cfg(not(test))]
    pub fn leaves_idle_set(&self) -> bool
    {
        let leaves = self.in_idle_set.load(Ordering::Relaxed);
        if leaves
        {
            self.in_idle_set.store(false, Ordering::Relaxed);
        }
        leaves
    }

    /// Where this CPU's idle push starts its scan (see the `idle_push_cursor`
    /// field).
    #[cfg(not(test))]
    pub fn idle_push_cursor(&self) -> usize
    {
        self.idle_push_cursor.load(Ordering::Relaxed)
    }

    /// Record `cpu` as where this CPU's idle push starts its next scan. Called
    /// only by `sched::init` and this CPU's `timer_tick`.
    #[cfg(not(test))]
    pub fn set_idle_push_cursor(&self, cpu: usize)
    {
        self.idle_push_cursor.store(cpu, Ordering::Relaxed);
    }

    /// Where this CPU's RT push starts its scan (see the `rt_push_cursor`
    /// field).
    #[cfg(not(test))]
    pub fn rt_push_cursor(&self) -> usize
    {
        self.rt_push_cursor.load(Ordering::Relaxed)
    }

    /// Record `cpu` as where this CPU's RT push starts its next scan. Called
    /// only by `sched::init` and this CPU's `timer_tick`.
    #[cfg(not(test))]
    pub fn set_rt_push_cursor(&self, cpu: usize)
    {
        self.rt_push_cursor.store(cpu, Ordering::Relaxed);
    }

    /// Where this CPU's busy balance step starts its scan (see the
    /// `balance_cursor` field).
    #[cfg(not(test))]
    pub fn balance_cursor(&self) -> usize
    {
        self.balance_cursor.load(Ordering::Relaxed)
    }

    /// Record `cpu` as where this CPU's busy balance step starts its next
    /// scan. Called only by `sched::init` and this CPU's `timer_tick`.
    #[cfg(not(test))]
    pub fn set_balance_cursor(&self, cpu: usize)
    {
        self.balance_cursor.store(cpu, Ordering::Relaxed);
    }

    /// Where the placement of this CPU's next wake starts its scan (see the
    /// `wake_cursor` field).
    pub fn wake_cursor(&self) -> usize
    {
        self.wake_cursor.load(Ordering::Relaxed)
    }

    /// Record `cpu` as where the placement of this CPU's next wake starts its
    /// scan. Called only by `sched::init` and the placements of wakes this
    /// CPU makes.
    pub fn set_wake_cursor(&self, cpu: usize)
    {
        self.wake_cursor.store(cpu, Ordering::Relaxed);
    }

    // Test stubs for host-side unit tests
    #[cfg(test)]
    #[expect(
        clippy::unused_self,
        reason = "the stub keeps the signature of the non-test method, which reads `self`"
    )]
    pub fn increment_load(&self) {}
    #[cfg(test)]
    #[expect(
        clippy::unused_self,
        reason = "the stub keeps the signature of the non-test method, which reads `self`"
    )]
    pub fn decrement_load(&self) {}
    #[cfg(test)]
    #[expect(
        clippy::unused_self,
        reason = "the stub keeps the signature of the non-test method, which reads `self`"
    )]
    pub fn current_load(&self) -> u32
    {
        0
    }

    /// The queues and the running thread's record as `fair_model` states them:
    /// each fair thread that waits for a due point with the least due point of
    /// the thread and those behind it in its part of the queue.
    #[cfg(test)]
    pub fn view(&self) -> QueueView
    {
        // SAFETY: a test's scheduler, which no other thread reaches.
        let queues = unsafe { self.queues.as_ref_unchecked() };
        let threads = |queue: &RunQueue| {
            let mut at = queue.head;
            std::iter::from_fn(|| {
                let tcb = at?;
                // SAFETY: tcb is linked on this queue, so a valid TCB.
                at = unsafe { (*tcb).run_queue_next };
                Some(tcb)
            })
            .collect::<Vec<_>>()
        };
        let fair = &queues[FAIR_QUEUE];
        // The threads of `from` behind `end`, which `from` loses.
        let behind = |from: &mut Vec<_>, end: Option<*mut ThreadControlBlock>| {
            let ahead = end.map_or(0, |end| {
                1 + from
                    .iter()
                    .position(|&t| t == end)
                    .expect("a part of the queue ends in it")
            });
            from.split_off(ahead)
        };
        let dues = |chain: &DueChain, part: Vec<*mut ThreadControlBlock>| {
            let mut due = None;
            let mut part: Vec<_> = part
                .into_iter()
                .rev()
                .map(|tcb| {
                    if chain.holds(tcb)
                    {
                        // SAFETY: tcb is linked on this queue, so a valid TCB.
                        due = Some(unsafe { fair_link(tcb) }.due);
                    }
                    (tcb, due.expect("the last thread is in the due chain"))
                })
                .collect();
            part.reverse();
            part
        };
        let mut passes = threads(fair);
        let tail = behind(&mut passes, fair.front);
        let gave_way = behind(&mut passes, fair.passes_end);
        QueueView {
            clock: self.fair_clock.load(Ordering::Relaxed),
            passes,
            gave_way: dues(&fair.gave_way, gave_way),
            tail: dues(&fair.at_tail, tail),
            rt: (FAIR_QUEUE + 1..NUM_RUN_QUEUES)
                .rev()
                .flat_map(|q| threads(&queues[q]))
                .collect(),
            ran: self.current_ran.load(Ordering::Relaxed),
            from_tail: self.exempt_pick(),
            displaces: self.displace.load(Ordering::Relaxed),
            owes: self.slice_owed.load(Ordering::Relaxed),
        }
    }
}

/// What a host model compares of a CPU's queues ([`PerCpuScheduler::view`]).
#[cfg(test)]
pub struct QueueView
{
    /// The fair clock.
    pub clock: u64,
    /// The passes, first to run first.
    pub passes: Vec<*mut ThreadControlBlock>,
    /// The threads that gave way, first to run first, each with the clock past
    /// which it is due.
    pub gave_way: Vec<(*mut ThreadControlBlock, u64)>,
    /// The fair tail, first to run first, each with the clock past which it is
    /// due.
    pub tail: Vec<(*mut ThreadControlBlock, u64)>,
    /// The queued RT threads, first to run first.
    pub rt: Vec<*mut ThreadControlBlock>,
    /// The fair ticks the running thread has run.
    pub ran: u8,
    /// The thread the last dispatch took from the tail.
    pub from_tail: *mut ThreadControlBlock,
    /// The thread a displacement request names.
    pub displaces: *mut ThreadControlBlock,
    /// The thread that owes an expired slice.
    pub owes: *mut ThreadControlBlock,
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::sched::thread::ThreadControlBlock;

    /// Allocate a zero-initialized TCB for tests with magic cookie set.
    ///
    /// `queued_on` zeroes to `0` ("linked at prio 0"), so it is reset to the
    /// `-1` unlinked sentinel the single-link guard expects.
    fn make_tcb() -> Box<ThreadControlBlock>
    {
        // SAFETY: only `run_queue_next`, `queued_on`, `last_enqueue`, `ipc_state`,
        // `resident_cpu`, `thread_id`, and `magic` are accessed by
        // RunQueue/PerCpuScheduler; all other TCB fields remain zero/null. The
        // debug-only `last_enqueue: Option<EnqueueBreadcrumb>` field zeroes to `None`
        // via the null-pointer niche of its `&'static Location`, so the tripwire
        // reads a valid `None`.
        let mut tcb: ThreadControlBlock = unsafe { core::mem::zeroed() };
        tcb.magic = crate::sched::thread::TCB_MAGIC;
        tcb.queued_on = core::sync::atomic::AtomicI16::new(-1);
        Box::new(tcb)
    }

    // Host tests are single-threaded and each scheduler belongs to one test, so
    // the lock-held contract of the `unsafe` queue methods holds without the
    // lock; these wrappers state that once.

    #[track_caller]
    fn enq(s: &PerCpuScheduler, tcb: *mut ThreadControlBlock, prio: u8) -> bool
    {
        // SAFETY: single-threaded test; tcb is a live boxed TCB.
        unsafe { s.enqueue(tcb, prio) }
    }

    fn deq(s: &PerCpuScheduler) -> *mut ThreadControlBlock
    {
        // SAFETY: single-threaded test.
        unsafe { s.dequeue_highest() }
    }

    fn rm(s: &PerCpuScheduler, tcb: *mut ThreadControlBlock, prio: u8) -> bool
    {
        // SAFETY: single-threaded test; tcb is a live boxed TCB.
        unsafe { s.remove_from_queue(tcb, prio) }
    }

    fn backlog(sched: &PerCpuScheduler) -> Option<u32>
    {
        // SAFETY: single-threaded test, which owns `sched`.
        unsafe { sched.backlog() }
    }

    fn mv(s: &PerCpuScheduler, tcb: *mut ThreadControlBlock, old: u8, new: u8) -> bool
    {
        // SAFETY: single-threaded test; tcb is a live boxed TCB.
        unsafe { s.relink(tcb, old, new) }
    }

    /// The `non_empty` bit of the run queue threads at `level` link on.
    fn bit(level: u8) -> u32
    {
        1 << queue_index(level)
    }

    // ── Queue map ─────────────────────────────────────────────────────────────

    // Defect caught: a map that sends a level past the queue array, sends two
    // RT levels to one queue, orders a fair or idle queue above an RT one, or an
    // inverse whose level re-resolves to another queue (so a balancer pull
    // would unlink from one queue and link on another).
    #[test]
    fn every_level_maps_to_its_class_queue_and_back()
    {
        let mut last = 0;
        for level in 0..NUM_PRIORITY_LEVELS as u8
        {
            let q = queue_index(level);
            assert!(q < NUM_RUN_QUEUES, "level {level} -> queue {q}");
            if q != FAIR_QUEUE
            {
                assert_eq!(level_of_queue(q), level, "level {level}");
            }
            assert!(q >= last, "queue map not monotone at level {level}");
            if level > RT_PRIORITY_MIN
            {
                assert_eq!(q, last + 1, "RT level {level} shares a queue");
            }
            last = q;
        }
        assert_eq!(queue_index(IDLE_PRIORITY), IDLE_QUEUE);
        assert_eq!(queue_index(syscall::PRIORITY_MIN), FAIR_QUEUE);
        assert_eq!(queue_index(RT_PRIORITY_MIN - 1), FAIR_QUEUE);
        assert!(queue_index(RT_PRIORITY_MIN) > FAIR_QUEUE);
        assert_eq!(last, NUM_RUN_QUEUES - 1);
    }

    // The defect caught: a level whose table entry differs from the queue
    // queue_of computes for it (a narrowing that wraps, or a table built from
    // another map), so a link and the rank tests read another queue than the
    // class rules give.
    #[test]
    fn the_queue_table_holds_queue_of_for_every_level()
    {
        for level in 0..=u8::MAX
        {
            assert_eq!(queue_index(level), queue_of(level), "level {level}");
        }
    }

    // ── Classes ───────────────────────────────────────────────────────────────

    // Defect caught: fair levels still selected by strict priority, so a lower
    // fair level waits behind every higher one.
    #[test]
    fn fair_levels_share_one_fifo_whatever_their_level()
    {
        let sched = PerCpuScheduler::new();
        let mut a = make_tcb();
        let mut b = make_tcb();
        let mut c = make_tcb();
        let mut idle_tcb = make_tcb();
        let pa = &raw mut *a;
        let pb = &raw mut *b;
        let pc = &raw mut *c;
        sched.set_idle(&raw mut *idle_tcb);

        assert!(enq(&sched, pa, RT_PRIORITY_MIN - 1));
        assert!(enq(&sched, pb, syscall::PRIORITY_MIN));
        assert!(enq(&sched, pc, 10));
        assert_eq!(deq(&sched), pa);
        assert_eq!(deq(&sched), pb);
        assert_eq!(deq(&sched), pc);
    }

    // Defect caught: an RT thread queued behind a fair one, or the fair queue
    // placed above the RT levels.
    #[test]
    fn an_rt_thread_dequeues_before_every_fair_thread()
    {
        let sched = PerCpuScheduler::new();
        let mut fair = make_tcb();
        let mut rt = make_tcb();
        let mut idle_tcb = make_tcb();
        let pf = &raw mut *fair;
        let pr = &raw mut *rt;
        sched.set_idle(&raw mut *idle_tcb);

        assert!(enq(&sched, pf, RT_PRIORITY_MIN - 1));
        assert!(enq(&sched, pr, RT_PRIORITY_MIN));
        assert_eq!(deq(&sched), pr);
        assert_eq!(deq(&sched), pf);
    }

    // Defect caught: `find_runnable` reporting a level that resolves to
    // another queue than the TCB's, so the balancer's `remove_from_queue`
    // misses and the pull is lost (or unlinks from the wrong list); and one
    // that names the fair queue but not the thread, so the CPU it moves to
    // counts it at another quantum than its own.
    #[test]
    fn find_runnable_reports_the_level_the_thread_is_linked_at()
    {
        let sched = PerCpuScheduler::new();
        let mut fair = make_tcb();
        let mut rt = make_tcb();
        let pf = &raw mut *fair;
        let pr = &raw mut *rt;

        assert!(enq(&sched, pf, 12));
        assert!(enq(&sched, pr, 23));
        // SAFETY: single-threaded test.
        let found =
            unsafe { sched.find_runnable(u32::MAX, Puller::Busy, |t| core::ptr::eq(t, pf)) };
        assert_eq!(found, Some((pf, 12)));
        assert!(rm(&sched, pf, 12));
        // SAFETY: single-threaded test.
        let found =
            unsafe { sched.find_runnable(u32::MAX, Puller::Busy, |t| core::ptr::eq(t, pr)) };
        assert_eq!(found, Some((pr, 23)));
        assert!(rm(&sched, pr, 23));
        assert_eq!(sched.non_empty_mask(), 0);
    }

    // Defect caught: a pick over every queue where the push asked for its
    // window, so the push moves a thread that outranks the running one (which
    // runs at once where it is) or a fair thread.
    #[test]
    fn find_runnable_takes_only_from_the_queues_it_is_given()
    {
        let sched = PerCpuScheduler::new();
        let mut high = make_tcb();
        let mut low = make_tcb();
        let mut fair = make_tcb();
        assert!(enq(&sched, &raw mut *high, RT_PRIORITY_MIN + 7));
        assert!(enq(&sched, &raw mut *low, RT_PRIORITY_MIN + 3));
        assert!(enq(&sched, &raw mut *fair, syscall::PRIORITY_MIN));
        let below_high = bit(RT_PRIORITY_MIN + 3) | bit(syscall::PRIORITY_MIN);
        // SAFETY: single-threaded test.
        let found = unsafe { sched.find_runnable(below_high & RT_QUEUES, Puller::Busy, |_| true) };
        assert_eq!(found, Some((&raw mut *low, RT_PRIORITY_MIN + 3)));
        // SAFETY: single-threaded test.
        let found =
            unsafe { sched.find_runnable(bit(RT_PRIORITY_MIN + 5), Puller::Busy, |_| true) };
        assert_eq!(found, None);
    }

    // ── RT push ───────────────────────────────────────────────────────────────

    // Defect caught: a waiting test that counts a thread which outranks the
    // running one (it runs at the next return, where it is), misses one queued
    // at the running level or below, or counts a fair thread.
    #[test]
    fn a_queued_rt_thread_waits_exactly_when_it_does_not_outrank_the_running_one()
    {
        for running in 0..NUM_PRIORITY_LEVELS as u8
        {
            for queued in syscall::PRIORITY_MIN..NUM_PRIORITY_LEVELS as u8
            {
                let sched = PerCpuScheduler::new();
                let mut tcb = make_tcb();
                sched.set_current_level(running);
                assert!(enq(&sched, &raw mut *tcb, queued));
                let waits = queued >= RT_PRIORITY_MIN && !outranks(queued, running);
                let expected = if waits { bit(queued) } else { 0 };
                assert_eq!(
                    sched.waiting_rt(),
                    expected,
                    "running {running}, queued {queued}"
                );
            }
        }
    }

    // Defect caught: a window that lets a push move a thread to a CPU whose
    // running or queued thread it does not outrank, where it waits again, or
    // that refuses a destination it outranks.
    #[test]
    fn the_push_window_holds_the_waiting_levels_that_outrank_the_destination()
    {
        let levels = || IDLE_PRIORITY..NUM_PRIORITY_LEVELS as u8;
        for running in levels()
        {
            for queued in syscall::PRIORITY_MIN..NUM_PRIORITY_LEVELS as u8
            {
                let src = PerCpuScheduler::new();
                let mut tcb = make_tcb();
                src.set_current_level(running);
                assert!(enq(&src, &raw mut *tcb, queued));
                let waiting = src.waiting_rt();
                for dst_running in levels()
                {
                    for dst_queued in levels()
                    {
                        let dst = CpuRanks::of(dst_running, bit(dst_queued));
                        let moves = waiting != 0 && level_rank(queued) > dst.effective();
                        let expected = if moves { bit(queued) } else { 0 };
                        assert_eq!(
                            push_window(waiting, dst),
                            expected,
                            "src {running}/{queued}, dst {dst_running}/{dst_queued}"
                        );
                    }
                }
            }
        }
    }

    // Defect caught: a destination dispatch that the push's re-decision cannot
    // see leaving the moved thread waiting there with no CPU's push able to
    // move it again. The model: the push moves the thread to a destination
    // that runs lower; a wake then links a higher thread there, which the
    // destination's next dispatch takes ahead of it; the moved thread waits
    // there, and that CPU's own waiting test, at its next tick, finds it for a
    // CPU that still runs lower. A push that re-decides after that dispatch's
    // dequeue reads the level the dequeue records under the destination's lock,
    // and refuses the move.
    #[test]
    fn a_thread_a_push_moves_behind_a_racing_dispatch_waits_on_for_that_cpus_push()
    {
        let waiting_level = RT_PRIORITY_MIN + 3;
        let src = PerCpuScheduler::new();
        let dst = PerCpuScheduler::new();
        let other = PerCpuScheduler::new();
        let mut low = make_tcb();
        let mut high = make_tcb();
        let pl = &raw mut *low;
        src.set_current_level(RT_PRIORITY_MIN + 7);
        assert!(enq(&src, pl, waiting_level));
        dst.set_current_level(syscall::PRIORITY_MIN);
        other.set_current_level(syscall::PRIORITY_MIN);
        assert_eq!(src.waiting_rt(), bit(waiting_level));

        // The push re-decides under both locks and moves the thread.
        let window = push_window(src.waiting_rt(), dst.ranks());
        assert_eq!(window, bit(waiting_level));
        // SAFETY: single-threaded test.
        let pick = unsafe { src.find_runnable(window, Puller::Busy, |_| true) };
        assert_eq!(pick, Some((pl, waiting_level)));
        assert!(rm(&src, pl, waiting_level));
        assert!(enq(&dst, pl, waiting_level));
        assert_eq!(src.waiting_rt(), 0);

        // A higher thread linked after the move is the destination's next
        // dispatch. A push of a thread above the moved one that re-decides
        // after that dequeue, before the dispatch flip, reads the level the
        // dequeue recorded and refuses the move.
        assert!(enq(&dst, &raw mut *high, RT_PRIORITY_MIN + 9));
        assert_eq!(deq(&dst), &raw mut *high);
        assert_eq!(push_window(bit(RT_PRIORITY_MIN + 5), dst.ranks()), 0);
        // After the flip the moved thread waits there, and the destination's
        // own test finds it for the CPU that still runs lower.
        dst.set_current_level(RT_PRIORITY_MIN + 9);
        assert_eq!(dst.waiting_rt(), bit(waiting_level));
        assert_eq!(
            push_window(dst.waiting_rt(), other.ranks()),
            bit(waiting_level)
        );
    }

    // ── Return work ───────────────────────────────────────────────────────────

    /// A return-work word for one test, named on `sched`.
    fn return_work_word(sched: &PerCpuScheduler) -> &'static AtomicU32
    {
        let word: &'static AtomicU32 = Box::leak(Box::new(AtomicU32::new(0)));
        sched.set_return_work(word);
        word
    }

    // Defect caught: a link that leaves a queued thread outranking the running
    // one not posting PREEMPT, so the running thread keeps the CPU past its next
    // return to user mode; or a link that outranks nothing posting it, which
    // sends every later return down the slow path.
    #[test]
    fn a_link_posts_preempt_only_when_it_outranks_the_running_thread()
    {
        let sched = PerCpuScheduler::new();
        let word = return_work_word(&sched);
        sched.set_current_level(RT_PRIORITY_MIN);
        let mut low = make_tcb();
        let mut equal = make_tcb();
        let mut high = make_tcb();
        assert!(enq(&sched, &raw mut *low, 10));
        assert!(enq(&sched, &raw mut *equal, RT_PRIORITY_MIN));
        assert_eq!(word.load(Ordering::Relaxed), 0);
        assert!(enq(&sched, &raw mut *high, RT_PRIORITY_MIN + 1));
        assert_eq!(
            word.load(Ordering::Relaxed),
            crate::percpu::return_work::PREEMPT
        );
    }

    // Defect caught: a priority change that moves a queued thread above the
    // running one without posting PREEMPT, so a raise on the caller's own CPU,
    // where no wake IPI follows, leaves the raised thread waiting for a tick;
    // or a move that outranks nothing (one tested before the old queue's bit
    // is cleared included) posting it.
    #[test]
    fn a_relink_posts_preempt_only_when_it_outranks_the_running_thread()
    {
        let sched = PerCpuScheduler::new();
        let word = return_work_word(&sched);
        sched.set_current_level(RT_PRIORITY_MIN);
        let mut moved = make_tcb();
        let p_moved = &raw mut *moved;
        assert!(enq(&sched, p_moved, 10));
        // SAFETY: single-threaded test, which owns `sched`; p_moved is a live
        // box queued at 10.
        assert!(unsafe { sched.relink(p_moved, 10, RT_PRIORITY_MIN) });
        assert_eq!(word.load(Ordering::Relaxed), 0);
        // SAFETY: as above; p_moved is queued at RT_PRIORITY_MIN.
        assert!(unsafe { sched.relink(p_moved, RT_PRIORITY_MIN, RT_PRIORITY_MIN + 1) });
        assert_eq!(
            word.load(Ordering::Relaxed),
            crate::percpu::return_work::PREEMPT
        );
        word.store(0, Ordering::Relaxed);
        // SAFETY: as above; p_moved is queued at RT_PRIORITY_MIN + 1.
        assert!(unsafe { sched.relink(p_moved, RT_PRIORITY_MIN + 1, 10) });
        assert_eq!(word.load(Ordering::Relaxed), 0);
    }

    // ── Tick decision ─────────────────────────────────────────────────────────

    // Defect caught: an idle (zero) slice decremented, or treated as expiring.
    #[test]
    fn a_zero_slice_is_the_idle_threads_and_is_left_alone()
    {
        let sched = PerCpuScheduler::new();
        assert_eq!(sched.tick_outcome(0), TickOutcome::Idle);
    }

    // Defect caught: a slice that expires a tick late or early, or one that
    // goes on without being decremented.
    #[test]
    fn a_slice_expires_on_the_tick_that_takes_its_last_tick()
    {
        let sched = PerCpuScheduler::new();
        assert_eq!(
            sched.tick_outcome(2),
            TickOutcome::Continue { remaining: 1 }
        );
        assert!(matches!(sched.tick_outcome(1), TickOutcome::Expired { .. }));
    }

    // Defect caught: `timer_tick` storing the wrong slice for an outcome, or
    // not rescheduling on an expiry (the wiring the decision feeds), or
    // touching the idle thread's zero slice.
    #[test]
    fn each_outcome_stores_its_slice_and_only_expiry_reschedules()
    {
        assert_eq!(TickOutcome::Idle.slice_and_reschedule(), None);
        assert_eq!(
            TickOutcome::Continue { remaining: 3 }.slice_and_reschedule(),
            Some((3, false))
        );
        assert_eq!(
            TickOutcome::Expired { quantum: 7 }.slice_and_reschedule(),
            Some((7, true))
        );
    }

    // Defect caught: an expired slice refilled with another level's quantum
    // than the running thread's (a fair thread's weight lost, or an RT thread
    // given a fair quantum).
    #[test]
    fn an_expired_slice_is_refilled_with_the_running_levels_quantum()
    {
        let sched = PerCpuScheduler::new();
        for level in [
            syscall::PRIORITY_MIN,
            7,
            RT_PRIORITY_MIN - 1,
            RT_PRIORITY_MIN,
            30,
        ]
        {
            sched.set_current_level(level);
            assert_eq!(
                sched.tick_outcome(1),
                TickOutcome::Expired {
                    quantum: crate::sched::quantum_ticks(level)
                },
                "level {level}"
            );
        }
    }

    // Defect caught: the tick deciding a preemption itself, which would
    // reschedule a second time after the interrupt's return-to-user check, or
    // preempt from kernel mode where only a slice expiry may.
    #[test]
    fn a_queued_thread_that_outranks_the_running_one_leaves_its_slice_alone()
    {
        let sched = PerCpuScheduler::new();
        let mut rt = make_tcb();
        let pr = &raw mut *rt;
        assert!(enq(&sched, pr, 30));
        for level in [RT_PRIORITY_MIN - 1, RT_PRIORITY_MIN]
        {
            sched.set_current_level(level);
            assert!(sched.outranked());
            assert_eq!(
                sched.tick_outcome(5),
                TickOutcome::Continue { remaining: 4 },
                "level {level}"
            );
        }
    }

    // ── Wake preemption ───────────────────────────────────────────────────────

    // Defect caught: a running thread left in place while a queued thread of a
    // higher class or a higher RT level waits behind it on its CPU.
    #[test]
    fn an_rt_level_outranks_every_fair_level_the_idle_level_and_every_lower_rt_level()
    {
        for queued in [RT_PRIORITY_MIN, 26, 30]
        {
            for running in IDLE_PRIORITY..queued
            {
                let sched = PerCpuScheduler::new();
                let mut tcb = make_tcb();
                assert!(enq(&sched, &raw mut *tcb, queued));
                sched.set_current_level(running);
                assert!(sched.outranked(), "queued {queued}, running {running}");
            }
        }
    }

    // Defect caught: a preemption between fair threads, whose level is a
    // weight and grants no precedence, between threads of one RT level, which
    // share it round-robin, or of a higher level by a lower one.
    #[test]
    fn no_fair_level_outranks_another_and_no_level_outranks_its_own_or_a_higher_one()
    {
        let rt_top = 30;
        for (queued, running) in [
            (syscall::PRIORITY_MIN, RT_PRIORITY_MIN - 1),
            (RT_PRIORITY_MIN - 1, syscall::PRIORITY_MIN),
            (10, 10),
            (RT_PRIORITY_MIN, RT_PRIORITY_MIN),
            (26, 26),
            (22, 26),
            (RT_PRIORITY_MIN - 1, RT_PRIORITY_MIN),
            (rt_top - 1, rt_top),
        ]
        {
            let sched = PerCpuScheduler::new();
            let mut tcb = make_tcb();
            assert!(enq(&sched, &raw mut *tcb, queued));
            sched.set_current_level(running);
            assert!(
                !sched.outranked(),
                "queued {queued} outranked running {running}"
            );
        }
    }

    // Defect caught: a fair thread taken as outranking the idle thread only
    // when it is the highest queue's, or the idle thread's own queue entry
    // taken as outranking a running thread.
    #[test]
    fn a_fair_level_outranks_the_idle_level_and_the_idle_queue_outranks_nothing()
    {
        let sched = PerCpuScheduler::new();
        sched.set_current_level(IDLE_PRIORITY);
        assert!(!sched.outranked(), "empty queues");
        let mut idle = make_tcb();
        assert!(enq(&sched, &raw mut *idle, IDLE_PRIORITY));
        assert!(!sched.outranked(), "the idle queue alone");
        sched.set_current_level(syscall::PRIORITY_MIN);
        assert!(!sched.outranked(), "the idle queue under a fair thread");
        sched.set_current_level(IDLE_PRIORITY);
        let mut fair = make_tcb();
        assert!(enq(&sched, &raw mut *fair, syscall::PRIORITY_MIN));
        assert!(sched.outranked(), "a fair thread over the idle thread");
    }

    // Defect caught: the decision kept after the outranking thread left the
    // queue (dispatched or pulled away), or read from a lower queue than the
    // highest.
    #[test]
    fn the_decision_follows_the_highest_queue_as_it_changes()
    {
        let sched = PerCpuScheduler::new();
        let mut low = make_tcb();
        let mut high = make_tcb();
        let pl = &raw mut *low;
        let ph = &raw mut *high;
        sched.set_current_level(24);
        assert!(enq(&sched, pl, 22));
        assert!(!sched.outranked());
        assert!(enq(&sched, ph, 26));
        assert!(sched.outranked());
        assert_eq!(deq(&sched), ph);
        assert!(!sched.outranked());
        assert!(rm(&sched, pl, 22));
        assert_eq!(sched.non_empty_mask(), 0);
        assert!(!sched.outranked());
    }

    // Defect caught: a mask that disagrees with the highest-queue comparison
    // the decision is defined by, for any queue set or running level: a level
    // whose queue the mask counts as outranking itself, a mask that counts the
    // idle queue, or a shift past the top queue.
    #[test]
    fn the_mask_decides_as_the_highest_queue_comparison_at_every_level()
    {
        let sched = PerCpuScheduler::new();
        for level in 0..=u8::try_from(NUM_PRIORITY_LEVELS - 1).unwrap()
        {
            sched.set_current_level(level);
            for ne in 0..(1u32 << NUM_RUN_QUEUES)
            {
                let queued = ne & !(1 << IDLE_QUEUE);
                let reference = queued != 0 && queued.ilog2() as usize > queue_index(level);
                sched.non_empty.store(ne, Ordering::Relaxed);
                assert_eq!(
                    sched.outranked(),
                    reference,
                    "non_empty {ne:#x}, level {level}"
                );
            }
        }
    }

    // ── RunQueue tests (exercised through PerCpuScheduler at priority 0) ──────

    #[test]
    fn enqueue_dequeue_fifo()
    {
        let sched = PerCpuScheduler::new();
        let mut a = make_tcb();
        let mut b = make_tcb();
        let mut c = make_tcb();
        let pa = &raw mut *a;
        let pb = &raw mut *b;
        let pc = &raw mut *c;

        assert!(enq(&sched, pa, 0));
        assert!(enq(&sched, pb, 0));
        assert!(enq(&sched, pc, 0));

        // idle must be set so the empty-queue dequeue returns a known pointer.
        sched.set_idle(pa);

        assert_eq!(deq(&sched), pa);
        assert_eq!(deq(&sched), pb);
        assert_eq!(deq(&sched), pc);
        // After emptying, next dequeue should return idle.
        assert_eq!(deq(&sched), pa);
    }

    #[test]
    fn head_link_returns_a_dequeued_thread_to_its_turn()
    {
        let sched = PerCpuScheduler::new();
        let mut a = make_tcb();
        let mut b = make_tcb();
        let mut c = make_tcb();
        let mut idle_tcb = make_tcb();
        let pa = &raw mut *a;
        let pb = &raw mut *b;
        let pc = &raw mut *c;
        sched.set_idle(&raw mut *idle_tcb);

        assert!(enq(&sched, pa, 4));
        assert!(enq(&sched, pb, 4));
        assert_eq!(deq(&sched), pa);
        // SAFETY: single-threaded test; pa is a live, unlinked boxed TCB.
        assert!(unsafe { sched.enqueue_at_head(pa, 4, RunsOn::Callers) });
        // A tail link after the head link still queues behind both.
        assert!(enq(&sched, pc, 4));
        assert_eq!(deq(&sched), pa);
        assert_eq!(deq(&sched), pb);
        assert_eq!(deq(&sched), pc);
        // SAFETY: as above, on the now-empty level.
        assert!(unsafe { sched.enqueue_at_head(pa, 4, RunsOn::Callers) });
        assert!(enq(&sched, pb, 4));
        assert_eq!(deq(&sched), pa);
        assert_eq!(deq(&sched), pb);
    }

    #[test]
    fn dequeue_highest_empty_returns_idle()
    {
        let sched = PerCpuScheduler::new();
        let mut idle_tcb = make_tcb();
        let idle = &raw mut *idle_tcb;
        sched.set_idle(idle);
        assert_eq!(deq(&sched), idle);
    }

    // Defects caught: a dispatch that runs a queued thread, or a pass, on a CPU
    // asked to stop, or that ends the request.
    #[test]
    fn a_stop_request_dispatches_the_idle_thread_until_it_ends()
    {
        let sched = PerCpuScheduler::new();
        let mut idle_tcb = make_tcb();
        let idle = &raw mut *idle_tcb;
        let mut fair = make_tcb();
        let mut rt = make_tcb();
        let (fair, rt) = (&raw mut *fair, &raw mut *rt);
        sched.set_idle(idle);
        assert!(enq(&sched, idle, IDLE_PRIORITY));
        assert!(enq(&sched, fair, 5));
        assert!(enq(&sched, rt, syscall::PRIORITY_MAX));

        // SAFETY: single-threaded test, so nothing contends for the queues.
        unsafe { sched.request_stop() };
        assert!(sched.stop_requested());
        assert_eq!(deq(&sched), idle, "from its queue");
        assert_eq!(deq(&sched), idle, "with the idle queue empty");
        assert!(sched.stop_requested());
        assert!(sched.has_runnable(), "the idle loop does not halt");
        assert!(sched.has_queued_thread());

        // SAFETY: as above.
        unsafe { sched.end_stop_request() };
        assert!(!sched.stop_requested());
        assert_eq!(deq(&sched), rt);
        assert_eq!(deq(&sched), fair);
        assert_eq!(deq(&sched), idle);
        assert!(!sched.has_runnable());
    }

    // Defects caught: a running thread, of any level, that keeps a CPU asked to
    // stop, a push that lands there, or a request that reads as a queued thread.
    #[test]
    fn a_stop_request_outranks_every_level_and_is_no_queued_thread()
    {
        for level in [IDLE_PRIORITY, syscall::PRIORITY_MIN, syscall::PRIORITY_MAX]
        {
            let sched = PerCpuScheduler::new();
            sched.set_current_level(level);
            assert!(!sched.outranked());
            // SAFETY: single-threaded test, so nothing contends for the queues.
            unsafe { sched.request_stop() };
            assert!(sched.outranked(), "level {level}");
            assert!(sched.ranks().effective() > level_rank(syscall::PRIORITY_MAX));
            assert!(!sched.has_queued_thread());
            assert_eq!(sched.waiting_rt(), 0);
        }
    }

    // The defect caught: a CPU asked to stop leaves its idle duties for a thread
    // that no dispatch takes, so a watchdog dump it carries, which holds the
    // stop off, never goes on.
    #[test]
    fn a_stop_request_leaves_no_thread_to_dispatch()
    {
        let sched = PerCpuScheduler::new();
        let mut a = make_tcb();
        assert!(!sched.dispatches_thread());
        assert!(enq(&sched, &raw mut *a, 5));
        assert!(sched.dispatches_thread());
        // SAFETY: single-threaded test, so nothing contends for the queues.
        unsafe { sched.request_stop() };
        assert!(sched.has_runnable() && !sched.dispatches_thread());
        // SAFETY: as above.
        unsafe { sched.end_stop_request() };
        assert!(sched.dispatches_thread());
    }

    #[test]
    fn has_runnable_reflects_state()
    {
        let sched = PerCpuScheduler::new();
        let mut a = make_tcb();
        let pa = &raw mut *a;

        assert!(!sched.has_runnable());
        assert!(enq(&sched, pa, 5));
        assert!(sched.has_runnable());
        sched.set_idle(pa);
        deq(&sched);
        assert!(!sched.has_runnable());
    }

    // The defect caught: a queue that links only the idle thread read as a
    // backlog (every busy CPU then tries, at every tick, a push that finds
    // nothing), or a queued thread at the lowest fair level,
    // whose queue sits just above the idle queue, read as none.
    #[test]
    fn only_a_thread_other_than_the_idle_one_counts_as_queued()
    {
        let sched = PerCpuScheduler::new();
        let mut idle = make_tcb();
        let mut fair = make_tcb();
        let p_idle = &raw mut *idle;
        let p_fair = &raw mut *fair;

        assert!(enq(&sched, p_idle, IDLE_PRIORITY));
        assert!(sched.has_runnable());
        assert!(!sched.has_queued_thread());
        assert!(enq(&sched, p_fair, syscall::PRIORITY_MIN));
        assert!(sched.has_queued_thread());
    }

    // The defect caught: a backlog episode that does not change when the
    // queues drain and refill (the tick then reads a ping-pong pair's
    // queueings, each far shorter than a tick, as one backlog that outlived
    // the tick, and pushes the pair apart), or one that changes while a
    // backlog stands (a thread queued behind one that never yields is then
    // never pushed), or one that the idle thread's own link starts.
    #[test]
    fn a_backlog_episode_starts_only_when_the_queues_refill_after_a_dispatch_drained_them()
    {
        let sched = PerCpuScheduler::new();
        let mut idle = make_tcb();
        let mut a = make_tcb();
        let mut b = make_tcb();
        let p_idle = &raw mut *idle;
        let pa = &raw mut *a;
        let pb = &raw mut *b;
        sched.set_idle(p_idle);

        assert_eq!(backlog(&sched), None);
        assert!(enq(&sched, p_idle, IDLE_PRIORITY));
        assert_eq!(backlog(&sched), None);
        assert!(enq(&sched, pa, syscall::PRIORITY_MIN));
        let first = backlog(&sched).unwrap();
        // A second thread queued behind the first, and the first dispatched
        // while the second stays queued: one backlog, one episode.
        assert!(enq(&sched, pb, RT_PRIORITY_MIN));
        assert_eq!(backlog(&sched), Some(first));
        assert_eq!(deq(&sched), pb);
        assert_eq!(backlog(&sched), Some(first));
        // Drained (the idle thread stays linked) and refilled: a new episode.
        assert_eq!(deq(&sched), pa);
        assert_eq!(backlog(&sched), None);
        assert!(enq(&sched, pa, syscall::PRIORITY_MIN));
        assert_eq!(backlog(&sched), Some(first.wrapping_add(2)));
    }

    // The defect caught: an unlink and re-link of a CPU's only queued thread,
    // without its running, started a new backlog episode, so the tick never
    // confirmed a backlog whose thread was so moved once a tick (#1565).
    #[test]
    fn a_thread_unlinked_and_linked_again_without_running_keeps_its_episode()
    {
        let sched = PerCpuScheduler::new();
        let mut idle = make_tcb();
        let mut a = make_tcb();
        let mut b = make_tcb();
        let p_idle = &raw mut *idle;
        let pa = &raw mut *a;
        let pb = &raw mut *b;
        sched.set_idle(p_idle);

        assert!(enq(&sched, p_idle, IDLE_PRIORITY));
        assert!(enq(&sched, pa, syscall::PRIORITY_MIN));
        let episode = backlog(&sched).unwrap();
        // Unlinked and linked again, the queues empty in between.
        assert!(rm(&sched, pa, syscall::PRIORITY_MIN));
        assert_eq!(backlog(&sched), None);
        assert!(enq(&sched, pa, RT_PRIORITY_MIN));
        assert_eq!(backlog(&sched), Some(episode));
        // A removal that empties the queues ends no episode either: the next
        // backlog reads as the one before.
        assert!(rm(&sched, pa, RT_PRIORITY_MIN));
        assert!(enq(&sched, pb, syscall::PRIORITY_MIN));
        assert_eq!(backlog(&sched), Some(episode));
        // This CPU's dispatch running the backlog dry ends it.
        assert_eq!(deq(&sched), pb);
        assert!(enq(&sched, pa, syscall::PRIORITY_MIN));
        assert_eq!(backlog(&sched), Some(episode.wrapping_add(2)));
    }

    // The defect caught: a backlog confirmed at the first tick that finds it, or
    // across a break its CPU's dispatch made between two ticks (a ping-pong
    // pair's queueings, #1557), so a thread about to run here is moved away; or
    // one never confirmed because the queued thread's level changes, or it is
    // unlinked and linked again, between every two ticks (#1565).
    #[test]
    fn a_backlog_is_confirmed_at_the_second_tick_it_stands()
    {
        let sched = PerCpuScheduler::new();
        let mut idle = make_tcb();
        let mut a = make_tcb();
        let pa = &raw mut *a;
        sched.set_idle(&raw mut *idle);
        // SAFETY: single-threaded test, which owns `sched`.
        let tick = || unsafe { sched.confirm_backlog() } == Backlog::Confirmed;

        assert!(!tick());
        assert!(!tick());
        assert!(enq(&sched, pa, syscall::PRIORITY_MIN));
        assert!(!tick());
        assert!(tick());
        assert!(tick());
        // Dispatched and queued again between two ticks: a new backlog.
        assert_eq!(deq(&sched), pa);
        assert!(enq(&sched, pa, syscall::PRIORITY_MIN));
        assert!(!tick());
        // Moved to another level, and unlinked and linked again, without running.
        assert!(mv(&sched, pa, syscall::PRIORITY_MIN, RT_PRIORITY_MIN));
        assert!(tick());
        assert!(rm(&sched, pa, RT_PRIORITY_MIN));
        assert!(enq(&sched, pa, syscall::PRIORITY_MIN));
        assert!(tick());
        // Gone at one tick: the next backlog waits for its own second tick.
        assert_eq!(deq(&sched), pa);
        assert!(!tick());
        assert!(enq(&sched, pa, syscall::PRIORITY_MIN));
        assert!(!tick());
        assert!(tick());
        // Pushed away: a removal ends no episode, so the tick forgets it, and
        // the next thread queued waits for its own second tick.
        assert!(rm(&sched, pa, syscall::PRIORITY_MIN));
        sched.forget_backlog();
        assert!(enq(&sched, pa, syscall::PRIORITY_MIN));
        assert!(!tick());
        assert!(tick());
    }

    // The defect caught: a priority change's move of a queued thread to
    // another level that left the old queue's bit set, set no bit for the
    // new one, or tagged the link with the old level, so the dispatcher or
    // the single-link guard read the thread where it no longer is.
    #[test]
    fn a_relink_moves_the_thread_to_the_new_level_and_keeps_its_episode()
    {
        let sched = PerCpuScheduler::new();
        let mut idle = make_tcb();
        let mut a = make_tcb();
        let mut b = make_tcb();
        let p_idle = &raw mut *idle;
        let pa = &raw mut *a;
        let pb = &raw mut *b;
        sched.set_idle(p_idle);

        assert!(enq(&sched, p_idle, IDLE_PRIORITY));
        assert!(enq(&sched, pa, syscall::PRIORITY_MIN));
        assert!(enq(&sched, pb, syscall::PRIORITY_MIN));
        let episode = backlog(&sched).unwrap();
        // Not linked at the level named: no move.
        assert!(!mv(&sched, pa, RT_PRIORITY_MIN, syscall::PRIORITY_MIN));
        // To an RT level: the RT queue's bit set, the fair queue's kept for b.
        assert!(mv(&sched, pa, syscall::PRIORITY_MIN, RT_PRIORITY_MIN));
        assert_eq!(
            sched.non_empty.load(Ordering::Relaxed),
            bit(IDLE_PRIORITY) | bit(syscall::PRIORITY_MIN) | bit(RT_PRIORITY_MIN)
        );
        // SAFETY: pa valid.
        let tag = unsafe { (*pa).queued_on.load(Ordering::Relaxed) };
        assert_eq!(tag, i16::from(RT_PRIORITY_MIN));
        assert_eq!(backlog(&sched), Some(episode));
        // Back to the fair queue, at its tail behind b: the RT bit cleared.
        assert!(mv(&sched, pa, RT_PRIORITY_MIN, syscall::PRIORITY_MIN));
        assert_eq!(
            sched.non_empty.load(Ordering::Relaxed),
            bit(IDLE_PRIORITY) | bit(syscall::PRIORITY_MIN)
        );
        assert_eq!(backlog(&sched), Some(episode));
        assert_eq!(deq(&sched), pb);
        assert_eq!(deq(&sched), pa);
        assert_eq!(deq(&sched), p_idle);
    }

    // The defect caught: a priority change of the only queued thread unlinked
    // it and linked it again, so between the two a reader without the lock
    // saw no thread queued, and took a CPU with work for an idle one (#1565).
    #[test]
    fn a_relink_never_shows_a_lock_free_reader_the_queues_empty()
    {
        /// The moved TCB, handed to the moving thread.
        struct Moved(*mut ThreadControlBlock);
        // SAFETY: only the moving thread dereferences the pointer, and the
        // boxed TCB outlives the scope that joins it.
        unsafe impl Send for Moved {}

        let sched = PerCpuScheduler::new();
        let mut idle = make_tcb();
        let mut a = make_tcb();
        let p_idle = &raw mut *idle;
        let pa = &raw mut *a;
        sched.set_idle(p_idle);
        assert!(enq(&sched, p_idle, IDLE_PRIORITY));
        assert!(enq(&sched, pa, syscall::PRIORITY_MIN));

        let done = core::sync::atomic::AtomicBool::new(false);
        let misses = std::thread::scope(|scope| {
            let moved = Moved(pa);
            let (sched, done) = (&sched, &done);
            scope.spawn(move || {
                let moved = moved;
                let mut levels = [syscall::PRIORITY_MIN, RT_PRIORITY_MIN];
                for _ in 0..200_000
                {
                    // SAFETY: this thread is the scheduler's only writer, so it
                    // stands in for the holder of its lock; the TCB is live.
                    assert!(unsafe { sched.relink(moved.0, levels[0], levels[1]) });
                    levels.swap(0, 1);
                }
                done.store(true, Ordering::Release);
            });
            let mut misses = 0u64;
            while !done.load(Ordering::Acquire)
            {
                if !sched.has_queued_thread()
                {
                    misses = misses.saturating_add(1);
                }
            }
            misses
        });
        assert_eq!(misses, 0);
    }

    // The defect caught: a CPU wedged with a thread other than its idle one
    // as `current` and nothing queued, or a CPU on its idle thread with a
    // thread queued it never dispatches, read as having no work, which hides
    // the stall from the softlockup watchdog's all-idle detector.
    #[test]
    fn a_cpu_has_no_work_only_on_its_idle_thread_with_nothing_queued()
    {
        let sched = PerCpuScheduler::new();
        let mut idle = make_tcb();
        let mut user = make_tcb();
        let p_idle = &raw mut *idle;
        let p_user = &raw mut *user;
        sched.set_idle(p_idle);

        sched.set_current(p_idle);
        assert!(sched.has_no_work());

        assert!(enq(&sched, p_user, syscall::PRIORITY_MIN));
        assert!(!sched.has_no_work());
        assert_eq!(deq(&sched), p_user);

        sched.set_current(p_user);
        assert!(!sched.has_no_work());
        // The running thread's CPU links its idle thread on the idle queue,
        // which is not work.
        assert!(enq(&sched, p_idle, IDLE_PRIORITY));
        assert!(!sched.has_no_work());
        assert_eq!(deq(&sched), p_idle);
        sched.set_current(p_idle);
        assert!(sched.has_no_work());
    }

    #[test]
    fn enqueue_sets_non_empty_bit()
    {
        let sched = PerCpuScheduler::new();
        // Distinct TCBs per priority: a single TCB linked at two priorities at
        // once is a double-link the single-link guard (`queued_on`) rejects.
        let mut a = make_tcb();
        let mut b = make_tcb();
        let pa = &raw mut *a;
        let pb = &raw mut *b;

        assert_eq!(sched.non_empty.load(Ordering::Relaxed), 0);
        assert!(enq(&sched, pa, 7));
        assert_eq!(sched.non_empty.load(Ordering::Relaxed), bit(7));
        assert!(enq(&sched, pb, 25));
        assert_eq!(sched.non_empty.load(Ordering::Relaxed), bit(7) | bit(25));
    }

    #[test]
    fn dequeue_highest_selects_the_highest_rt_level()
    {
        let sched = PerCpuScheduler::new();
        let mut a = make_tcb();
        let mut b = make_tcb();
        let mut c = make_tcb();
        let pa = &raw mut *a;
        let pb = &raw mut *b;
        let pc = &raw mut *c;

        // Enqueue at priorities 0, 22, 28 — expect 28 first, then 22, then 0.
        assert!(enq(&sched, pa, 0));
        assert!(enq(&sched, pb, 22));
        assert!(enq(&sched, pc, 28));
        sched.set_idle(pa);

        assert_eq!(deq(&sched), pc);
        assert_eq!(deq(&sched), pb);
        assert_eq!(deq(&sched), pa);
    }

    #[test]
    fn dequeue_highest_clears_bit_when_queue_empties()
    {
        let sched = PerCpuScheduler::new();
        let mut a = make_tcb();
        let pa = &raw mut *a;

        assert!(enq(&sched, pa, 3));
        assert_ne!(sched.non_empty.load(Ordering::Relaxed) & bit(3), 0);
        sched.set_idle(pa);
        deq(&sched);
        // The queue of priority 3 is now empty; its bit must be cleared.
        assert_eq!(sched.non_empty.load(Ordering::Relaxed) & bit(3), 0);
    }

    #[test]
    fn remove_from_queue_clears_bitmask()
    {
        let sched = PerCpuScheduler::new();
        let mut a = make_tcb();
        let pa = &raw mut *a;

        assert!(enq(&sched, pa, 10));
        assert_ne!(sched.non_empty.load(Ordering::Relaxed) & bit(10), 0);
        rm(&sched, pa, 10);
        assert_eq!(sched.non_empty.load(Ordering::Relaxed) & bit(10), 0);
    }

    #[test]
    fn remove_not_present_is_noop()
    {
        let sched = PerCpuScheduler::new();
        let mut a = make_tcb();
        let pa = &raw mut *a;
        // remove on a TCB that was never enqueued must not panic.
        rm(&sched, pa, 5);
        assert_eq!(sched.non_empty.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn remove_from_middle_preserves_order()
    {
        let sched = PerCpuScheduler::new();
        let mut a = make_tcb();
        let mut b = make_tcb();
        let mut c = make_tcb();
        let pa = &raw mut *a;
        let pb = &raw mut *b;
        let pc = &raw mut *c;

        assert!(enq(&sched, pa, 1));
        assert!(enq(&sched, pb, 1));
        assert!(enq(&sched, pc, 1));
        sched.set_idle(pa);

        // Remove the middle element; A and C should remain in order.
        rm(&sched, pb, 1);
        assert_eq!(deq(&sched), pa);
        assert_eq!(deq(&sched), pc);
    }

    #[test]
    fn five_threads_same_priority_fifo_order()
    {
        // Enqueue 5 TCBs at the same priority and verify FIFO dequeue order.
        let sched = PerCpuScheduler::new();
        let mut tcbs: Vec<Box<ThreadControlBlock>> = (0..5).map(|_| make_tcb()).collect();
        let ptrs: Vec<*mut ThreadControlBlock> = tcbs.iter_mut().map(|t| &raw mut **t).collect();

        for &p in &ptrs
        {
            assert!(enq(&sched, p, 7));
        }
        sched.set_idle(ptrs[0]);

        for &expected in &ptrs
        {
            assert_eq!(deq(&sched), expected, "FIFO order violated");
        }
        // Queue exhausted; returns idle.
        assert_eq!(deq(&sched), ptrs[0]);
    }

    #[test]
    fn interleaved_rt_levels_always_dequeue_highest()
    {
        // Interleave P=22 and P=27 enqueues; every dequeue must return P=27
        // until that queue is empty, then P=22 threads in their enqueue order.
        let sched = PerCpuScheduler::new();
        let mut a = make_tcb();
        let mut b = make_tcb();
        let mut c = make_tcb();
        let mut d = make_tcb();
        let pa = &raw mut *a;
        let pb = &raw mut *b;
        let pc = &raw mut *c;
        let pd = &raw mut *d;

        assert!(enq(&sched, pa, 22));
        assert!(enq(&sched, pb, 27));
        assert!(enq(&sched, pc, 22));
        assert!(enq(&sched, pd, 27));
        sched.set_idle(pa);

        // P=27 threads come out first (FIFO within their priority).
        assert_eq!(deq(&sched), pb);
        assert_eq!(deq(&sched), pd);
        // Then P=22 threads in original enqueue order.
        assert_eq!(deq(&sched), pa);
        assert_eq!(deq(&sched), pc);
    }

    // The debug double-enqueue panic arm has no host test (host test builds
    // unwind, so `#[should_panic]` could observe it). The release skip arm
    // (`false` return) is unobservable here (host tests compile with
    // debug_assertions). Both arms are exercised by the two-arch ktest stress
    // suite.

    #[test]
    fn remove_then_enqueue_returns_true()
    {
        // The relocate shape: a successful remove clears queued_on, so the
        // follow-up enqueue must create the link.
        let sched = PerCpuScheduler::new();
        let mut a = make_tcb();
        let pa = &raw mut *a;

        assert!(enq(&sched, pa, 4));
        assert!(rm(&sched, pa, 4));
        assert!(enq(&sched, pa, 9));
        assert_ne!(sched.non_empty.load(Ordering::Relaxed) & bit(9), 0);
    }

    #[test]
    #[should_panic(expected = "enqueue: priority names no run queue")]
    fn enqueue_at_priority_with_no_queue_stops()
    {
        // A `false` return would read to the caller as the skip of a TCB that
        // stays linked, leaving this one Ready on no queue: the link stops.
        let sched = PerCpuScheduler::new();
        let mut a = make_tcb();
        let pa = &raw mut *a;
        let _ = enq(&sched, pa, NUM_PRIORITY_LEVELS as u8);
    }

    // Defect caught: a wake placement that counts the idle thread's link as a
    // queued thread, ranks two fair levels apart (they share one queue), or
    // misses a thread queued above the running one, so it places an RT thread
    // where it waits, or keeps it off a CPU where it would run at once.
    #[test]
    fn a_cpus_rank_is_the_higher_of_its_running_and_its_queued_level()
    {
        let sched = PerCpuScheduler::new();
        let mut idle_tcb = make_tcb();
        let mut queued = make_tcb();
        sched.set_current_level(syscall::PRIORITY_MIN);
        assert!(enq(&sched, &raw mut *idle_tcb, IDLE_PRIORITY));
        assert_eq!(sched.ranks().effective(), level_rank(RT_PRIORITY_MIN - 1));
        assert_eq!(sched.ranks().queued, 0);
        assert!(level_rank(syscall::PRIORITY_MIN) > level_rank(IDLE_PRIORITY));
        assert!(enq(&sched, &raw mut *queued, RT_PRIORITY_MIN + 3));
        assert_eq!(sched.ranks().effective(), level_rank(RT_PRIORITY_MIN + 3));
        sched.set_current_level(RT_PRIORITY_MIN + 5);
        assert_eq!(sched.ranks().effective(), level_rank(RT_PRIORITY_MIN + 5));
        assert!(level_rank(RT_PRIORITY_MIN + 5) > level_rank(RT_PRIORITY_MIN + 3));
    }

    // Defect caught: a `lock_saving_flags` that does not take the CPU lock, or an
    // `unlock_saved_flags` that does not release it, which would let two
    // all-CPU-locks holders interleave or wedge the next one. (The interrupt-flag
    // word itself is not observable on the host, where `lock_raw` returns 0.)
    #[test]
    fn lock_saving_flags_holds_the_lock_until_unlock_saved_flags()
    {
        let sched = PerCpuScheduler::new();
        for _ in 0..2
        {
            // SAFETY: single-threaded test; paired with unlock_saved_flags below.
            unsafe { sched.lock_saving_flags() };
            // SAFETY: as above; a try on a held lock takes nothing.
            assert!(unsafe { sched.lock.try_lock_raw() }.is_none());
            // SAFETY: the lock is held through lock_saving_flags above.
            unsafe { sched.unlock_saved_flags() };
            // SAFETY: single-threaded test; the lock is free, so the try takes it,
            // and unlock_raw releases it again.
            let saved = unsafe { sched.lock.try_lock_raw() };
            assert!(saved.is_some());
            if let Some(flags) = saved
            {
                // SAFETY: paired with the try_lock_raw above.
                unsafe { sched.lock.unlock_raw(flags) };
            }
        }
    }
    // ── Front segment ─────────────────────────────────────────────────────────

    #[track_caller]
    fn enq_front(s: &PerCpuScheduler, tcb: *mut ThreadControlBlock, prio: u8) -> bool
    {
        // SAFETY: single-threaded test; tcb is a live boxed TCB.
        unsafe { s.enqueue_woken(tcb, prio, WakeLink::Front) }
    }

    /// The first queued TCB a scan for a thread to move away finds, for a
    /// puller with work of its own.
    fn first_movable(s: &PerCpuScheduler) -> Option<*mut ThreadControlBlock>
    {
        // SAFETY: single-threaded test.
        unsafe { s.find_runnable(u32::MAX, Puller::Busy, |_| true) }.map(|(tcb, _)| tcb)
    }

    /// As [`first_movable`], for a puller with no work.
    fn first_movable_to_idle(s: &PerCpuScheduler) -> Option<*mut ThreadControlBlock>
    {
        // SAFETY: single-threaded test.
        unsafe { s.find_runnable(u32::MAX, Puller::Idle, |_| true) }.map(|(tcb, _)| tcb)
    }

    // Defect caught (#1732): a passed thread linked at the head ahead of the
    // threads passed before it (a later pass overtaking an earlier one), or
    // behind a tail link; or a segment end left on a TCB a dequeue or removal
    // took, so the next pass links after a thread no longer queued.
    #[test]
    fn passed_threads_run_in_pass_order_ahead_of_the_tail_links()
    {
        let sched = PerCpuScheduler::new();
        let fair = syscall::PRIORITY_MIN;
        let mut tail = make_tcb();
        let mut first = make_tcb();
        let mut second = make_tcb();
        let mut third = make_tcb();
        let (tail, first, second, third) = (
            &raw mut *tail,
            &raw mut *first,
            &raw mut *second,
            &raw mut *third,
        );
        assert!(enq_front(&sched, first, fair));
        assert!(enq(&sched, tail, fair));
        assert!(enq_front(&sched, second, fair));
        assert_eq!(deq(&sched), first);
        assert!(enq_front(&sched, third, fair));
        assert!(rm(&sched, third, fair));
        assert!(enq_front(&sched, third, fair));
        assert_eq!(deq(&sched), second);
        assert_eq!(deq(&sched), third);
        assert_eq!(deq(&sched), tail);
        assert!(deq(&sched).is_null());

        // A pass into an empty queue is its tail too.
        assert!(enq_front(&sched, first, fair));
        assert!(enq(&sched, tail, fair));
        assert_eq!(deq(&sched), first);
        assert_eq!(deq(&sched), tail);
    }

    #[track_caller]
    fn enq_displaced(s: &PerCpuScheduler, tcb: *mut ThreadControlBlock, prio: u8) -> bool
    {
        // SAFETY: single-threaded test; tcb is a live boxed TCB.
        unsafe { s.enqueue_displaced(tcb, prio, RunsOn::Callers) }
    }

    // Defect caught (#1866, #1609): a thread a home pass displaced linked ahead
    // of a passed thread, or outside the front segment, where a due tail
    // thread's precedence would not reach past it; or behind a tail link, so
    // it loses its turn; or a home pass at an RT level linked anywhere but its
    // queue's tail.
    #[test]
    fn a_displaced_thread_goes_to_the_end_of_the_front_segment()
    {
        let sched = PerCpuScheduler::new();
        let fair = syscall::PRIORITY_MIN;
        let mut tail = make_tcb();
        let mut home = make_tcb();
        let mut displaced = make_tcb();
        let mut later = make_tcb();
        let (tail, home, displaced, later) = (
            &raw mut *tail,
            &raw mut *home,
            &raw mut *displaced,
            &raw mut *later,
        );
        assert!(enq(&sched, tail, fair));
        // SAFETY: single-threaded test; home is a live boxed TCB.
        assert!(unsafe { sched.enqueue_woken(home, fair, WakeLink::Home) });
        assert!(enq_displaced(&sched, displaced, fair));
        assert!(enq_front(&sched, later, fair));
        assert_eq!(deq(&sched), home);
        assert_eq!(deq(&sched), displaced);
        assert_eq!(deq(&sched), later);
        assert_eq!(deq(&sched), tail);
        assert!(deq(&sched).is_null());

        // With the segment empty, the displaced thread goes to the head and
        // begins the segment.
        assert!(enq(&sched, tail, fair));
        assert!(enq_displaced(&sched, displaced, fair));
        assert!(enq_front(&sched, later, fair));
        assert_eq!(deq(&sched), displaced);
        assert_eq!(deq(&sched), later);
        assert_eq!(deq(&sched), tail);

        // An RT home pass is a tail link.
        let rt = RT_PRIORITY_MIN;
        assert!(enq(&sched, tail, rt));
        // SAFETY: single-threaded test; home is a live, unlinked boxed TCB.
        assert!(unsafe { sched.enqueue_woken(home, rt, WakeLink::Home) });
        assert_eq!(deq(&sched), tail);
        assert_eq!(deq(&sched), home);
    }

    /// A fair TCB at `level`, leaked: the due-point tests reach it by pointer.
    fn fair_tcb(level: u8) -> *mut ThreadControlBlock
    {
        let tcb = Box::into_raw(make_tcb());
        // SAFETY: tcb is a live, unlinked boxed TCB of this test.
        unsafe { (*tcb).priority.store(level, Ordering::Relaxed) };
        tcb
    }

    /// The level of `tcb`, which a fair link counts as its quantum.
    fn level(tcb: *mut ThreadControlBlock) -> u8
    {
        // SAFETY: tcb is a live TCB of the test.
        unsafe { (*tcb).priority.load(Ordering::Relaxed) }
    }

    fn front(s: &PerCpuScheduler, tcb: *mut ThreadControlBlock) -> bool
    {
        // SAFETY: single-threaded test; tcb is a live, unlinked TCB.
        unsafe { s.enqueue_woken(tcb, level(tcb), WakeLink::Front) }
    }

    fn tail(s: &PerCpuScheduler, tcb: *mut ThreadControlBlock) -> bool
    {
        enq(s, tcb, level(tcb))
    }

    fn clock(s: &PerCpuScheduler, ticks: u64)
    {
        s.fair_clock.store(ticks, Ordering::Relaxed);
    }

    // Defect caught (#1609): a fair thread linked at the tail held behind the
    // front segment, refilled by passes, past one turn of the threads that
    // ran ahead of it at its link; or one taken ahead of the segment before
    // its due point.
    #[test]
    fn a_due_tail_thread_is_taken_ahead_of_the_front_segment()
    {
        let sched = PerCpuScheduler::new();
        let (a, b, waiting, late) = (fair_tcb(10), fair_tcb(10), fair_tcb(10), fair_tcb(10));
        assert!(front(&sched, a));
        assert!(front(&sched, b));
        // Due after the segment's two quanta of 10 ticks.
        assert!(tail(&sched, waiting));
        assert!(front(&sched, late));
        clock(&sched, 20);
        assert_eq!(deq(&sched), a);
        // SAFETY: single-threaded test.
        assert!(!unsafe { sched.pass_runs_next() });
        clock(&sched, 21);
        assert_eq!(deq(&sched), waiting);
        assert_eq!(deq(&sched), b);
        assert_eq!(deq(&sched), late);
        assert!(deq(&sched).is_null());

        // A pass with a due tail thread queued is not switched to directly.
        assert!(tail(&sched, waiting));
        clock(&sched, 40);
        // SAFETY: single-threaded test.
        assert!(!unsafe { sched.pass_runs_next() });
        assert_eq!(deq(&sched), waiting);
        // SAFETY: single-threaded test.
        assert!(unsafe { sched.pass_runs_next() });
    }

    // Defect caught (#1609, PR #2044's review): a thread taken from the due
    // tail and handed back undispatched relinked at the head, in the segment,
    // without its due point, so a tail thread linked after it but due earlier
    // runs ahead of it, past the turn of the queue its due point counted.
    #[test]
    fn a_tail_thread_handed_back_returns_first_at_the_tail_with_its_due()
    {
        let sched = PerCpuScheduler::new();
        let (a, b, x, y, pass) = (
            fair_tcb(10),
            fair_tcb(10),
            fair_tcb(10),
            fair_tcb(10),
            fair_tcb(10),
        );
        assert!(front(&sched, a));
        assert!(front(&sched, b));
        assert!(tail(&sched, x)); // due 20
        assert_eq!(deq(&sched), a);
        assert_eq!(deq(&sched), b);
        clock(&sched, 1);
        assert!(tail(&sched, y)); // due 11, behind x
        clock(&sched, 12);
        assert_eq!(deq(&sched), x);
        // The claim of x, then its hand-back: a deferred dispatch hands back
        // the thread its dequeue recorded the level of, before the dispatch
        // flip.
        sched.set_current(x);
        // SAFETY: single-threaded test; x is the current thread, unlinked.
        assert!(unsafe { sched.enqueue_handed_back(x, level(x)) });
        assert!(front(&sched, pass));
        assert_eq!(deq(&sched), x);
        assert_eq!(deq(&sched), y);
        assert_eq!(deq(&sched), pass);
        assert!(deq(&sched).is_null());

        // A passed thread goes back to the head.
        assert!(front(&sched, a));
        assert!(tail(&sched, x));
        assert_eq!(deq(&sched), a);
        sched.set_current(a);
        sched.set_current_level(level(a));
        // SAFETY: as above, for a.
        assert!(unsafe { sched.enqueue_handed_back(a, level(a)) });
        assert_eq!(deq(&sched), a);
        assert_eq!(deq(&sched), x);
    }

    // Defect caught (PR #2623's review): a thread claimed and handed back
    // undispatched linked behind the passes made since the claim, or as one that
    // gave way, so a passed thread waits for passes made after it, up to another
    // turn of the queue.
    #[test]
    fn a_passed_thread_handed_back_stays_ahead_of_a_later_pass()
    {
        let sched = PerCpuScheduler::new();
        let (first, second, third) = (fair_tcb(10), fair_tcb(10), fair_tcb(10));
        assert!(front(&sched, first));
        assert_eq!(deq(&sched), first);
        sched.set_current(first);
        assert!(front(&sched, second));
        // SAFETY: single-threaded test; first is the current thread, unlinked.
        assert!(unsafe { sched.enqueue_handed_back(first, level(first)) });
        sched.set_current(core::ptr::null_mut());
        assert!(front(&sched, third));
        for passed in [first, second, third]
        {
            assert_eq!(deq(&sched), passed);
        }
    }

    // Defect caught: a thread claimed from the tail and handed back undispatched
    // whose level changed in between returned as a pass (a raise cleared the
    // record that it came from the tail), ahead of a caller passed meanwhile, or
    // first at the tail with a due point its new quantum does not count.
    #[test]
    fn a_thread_whose_level_changed_in_its_claim_is_handed_back_to_the_tail()
    {
        for to in [15, 5, RT_PRIORITY_MIN]
        {
            let sched = PerCpuScheduler::new();
            let (x, y, pass) = (fair_tcb(10), fair_tcb(10), fair_tcb(10));
            assert!(tail(&sched, x));
            assert!(tail(&sched, y));
            assert_eq!(deq(&sched), x);
            sched.set_current(x);
            assert!(front(&sched, pass));
            if to > 10
            {
                // SAFETY: single-threaded test, which owns `sched`.
                unsafe { sched.end_tail_exemption(x) };
            }
            // SAFETY: single-threaded test; x is a live TCB.
            unsafe { (*x).priority.store(to, Ordering::Relaxed) };
            // SAFETY: as above; x is the current thread, unlinked.
            assert!(unsafe { sched.enqueue_handed_back(x, to) });
            sched.set_current(core::ptr::null_mut());
            let order = if to == RT_PRIORITY_MIN
            {
                [x, pass, y]
            }
            else
            {
                [pass, y, x]
            };
            for next in order
            {
                assert_eq!(deq(&sched), next, "level {to}");
            }
        }
    }

    // Defect caught: a thread claimed from the tail, raised and lowered back
    // before its hand-back, returned as a pass.
    #[test]
    fn a_thread_raised_and_lowered_back_in_its_claim_returns_first_at_the_tail()
    {
        let sched = PerCpuScheduler::new();
        let (x, y, pass) = (fair_tcb(10), fair_tcb(10), fair_tcb(10));
        assert!(tail(&sched, x));
        assert!(tail(&sched, y));
        assert_eq!(deq(&sched), x);
        sched.set_current(x);
        // SAFETY: single-threaded test, which owns `sched`.
        unsafe { sched.end_tail_exemption(x) };
        assert!(front(&sched, pass));
        // SAFETY: as above; x is the current thread, unlinked.
        assert!(unsafe { sched.enqueue_handed_back(x, level(x)) });
        sched.set_current(core::ptr::null_mut());
        for next in [pass, x, y]
        {
            assert_eq!(deq(&sched), next);
        }
        // The next dispatch from the tail exempts the thread it takes again.
        assert!(tail(&sched, x));
        assert_eq!(deq(&sched), x);
        assert!(core::ptr::eq(sched.exempt_pick(), x));
    }

    // Defects caught (PR #2044's review at 77b46d07c): a dispatch from an RT
    // queue left the tail pick of an earlier dispatch, and a tail link while
    // the idle thread is current, before `schedule()` records its level,
    // counted the level of the thread that ran before it as a running quantum.
    #[test]
    fn an_rt_dispatch_clears_the_tail_pick_and_idle_counts_no_running_quantum()
    {
        let sched = PerCpuScheduler::new();
        let (x, rt, a, y, idle) = (
            fair_tcb(10),
            fair_tcb(10),
            fair_tcb(10),
            fair_tcb(10),
            fair_tcb(10),
        );
        assert!(tail(&sched, x));
        assert_eq!(deq(&sched), x);
        assert!(core::ptr::eq(sched.tail_pick.load(Ordering::Relaxed), x));
        // SAFETY: single-threaded test; rt is a valid, unlinked TCB.
        unsafe { (*rt).priority.store(RT_PRIORITY_MIN, Ordering::Relaxed) };
        // SAFETY: as above.
        assert!(unsafe { sched.enqueue(rt, RT_PRIORITY_MIN) });
        assert_eq!(deq(&sched), rt);
        assert!(sched.tail_pick.load(Ordering::Relaxed).is_null());

        // The idle thread current, at the fair level of the thread before it.
        sched.set_idle(idle);
        sched.set_current(idle);
        sched.set_current_level(10);
        clock(&sched, 5);
        assert!(front(&sched, a));
        assert!(tail(&sched, y));
        // One turn of a, and no running quantum.
        // SAFETY: y is a valid TCB this queue links, in a single-threaded test.
        assert_eq!(unsafe { fair_link(y) }.due, 15);
    }

    // Defect caught (#1609, PR #2044's review at 4e4520242): a due point took
    // the running thread's quantum from the level `schedule()` records only
    // after it names the dispatched thread current and releases the CPU's
    // lock, so a tail link another CPU made in between counted the outgoing
    // thread's level (none for an RT one) and the dispatched thread nowhere.
    #[test]
    fn a_tail_link_before_the_dispatch_records_its_level_counts_the_dispatched_thread()
    {
        let sched = PerCpuScheduler::new();
        let (idle, first, second, third, fourth, fifth, pass, rt) = (
            fair_tcb(1),
            fair_tcb(20),
            fair_tcb(10),
            fair_tcb(10),
            fair_tcb(10),
            fair_tcb(10),
            fair_tcb(15),
            fair_tcb(10),
        );
        let due = |tcb| {
            // SAFETY: tcb is a valid TCB this queue links, in a
            // single-threaded test.
            unsafe { fair_link(tcb) }.due
        };
        sched.set_idle(idle);
        sched.set_current(idle);

        // An RT thread ran before first, taken from the tail and named current
        // before the dispatch flip: second's turn counts first's quantum.
        sched.set_current_level(RT_PRIORITY_MIN);
        assert!(tail(&sched, first));
        assert_eq!(deq(&sched), first);
        sched.set_current(first);
        assert!(tail(&sched, second));
        assert_eq!(due(second), 20);

        // A fair thread at 5 ran before second: third's turn counts second's
        // 10, not 5.
        sched.set_current_level(5);
        assert_eq!(deq(&sched), second);
        sched.set_current(second);
        assert!(tail(&sched, third));
        assert_eq!(due(third), 10);

        // A pass switched to directly counts its level: third's 10 and the
        // pass's 15.
        // SAFETY: single-threaded test; pass is a live TCB, linked nowhere.
        unsafe { sched.record_direct_pass(level(pass)) };
        assert!(sched.tail_pick.load(Ordering::Relaxed).is_null());
        sched.set_current(pass);
        assert!(tail(&sched, fourth));
        assert_eq!(due(fourth), 25);

        // A thread from an RT queue counts nothing, whatever fair level stands
        // recorded: fifth's turn is the queued third and fourth alone.
        // SAFETY: single-threaded test; rt is a valid, unlinked TCB.
        unsafe { (*rt).priority.store(RT_PRIORITY_MIN, Ordering::Relaxed) };
        // SAFETY: as above.
        assert!(unsafe { sched.enqueue(rt, RT_PRIORITY_MIN) });
        sched.set_current_level(10);
        assert_eq!(deq(&sched), rt);
        sched.set_current(rt);
        assert!(tail(&sched, fifth));
        assert_eq!(due(fifth), 20);
    }

    // Defect caught (PR #2066's review at 6e4acb4fc): the quantum a dispatch
    // recorded for the running thread stood for the rest of its turn, so a tail
    // link after a change of the running thread's priority, once its level
    // was re-recorded, counted the level it was dispatched at.
    #[test]
    fn a_re_recorded_level_recounts_the_running_thread()
    {
        let sched = PerCpuScheduler::new();
        let (idle, running, first, second, third) = (
            fair_tcb(1),
            fair_tcb(20),
            fair_tcb(10),
            fair_tcb(10),
            fair_tcb(10),
        );
        let due = |tcb| {
            // SAFETY: tcb is a valid TCB this queue links, in a
            // single-threaded test.
            unsafe { fair_link(tcb) }.due
        };
        sched.set_idle(idle);
        sched.set_current(idle);
        assert!(tail(&sched, running));
        assert_eq!(deq(&sched), running);
        sched.set_current(running);
        sched.set_current_level(20);

        // Raised to an RT level: it does no fair work, and counts nothing.
        sched.set_current_level(RT_PRIORITY_MIN);
        assert!(tail(&sched, first));
        assert_eq!(due(first), 0);

        // Lowered to fair 2: first's 10 and its 2, not the 20 it was
        // dispatched at.
        sched.set_current_level(2);
        assert!(tail(&sched, second));
        assert_eq!(due(second), 12);

        // An RT thread lowered to a fair level counts that level.
        assert_eq!(deq(&sched), first);
        sched.set_current(first);
        sched.set_current_level(RT_PRIORITY_MIN);
        sched.set_current_level(5);
        assert!(tail(&sched, third));
        assert_eq!(due(third), 15);
    }

    /// Run `current`, taken from the tail, tick by tick from the slice `slice`
    /// until its slice expires or a due tail displaces it, and return the
    /// fair ticks it ran.
    fn ticks_until_it_leaves(
        s: &PerCpuScheduler,
        current: *mut ThreadControlBlock,
        mut slice: u32,
    ) -> u32
    {
        let mut ran = 0;
        loop
        {
            ran += 1;
            let (left, expired) = s
                .tick_outcome(slice)
                .slice_and_reschedule()
                .expect("a fair thread's slice is never zero");
            slice = left;
            // SAFETY: single-threaded test; current is the running thread.
            let displaced = unsafe { s.fair_tick(current, TickCharge::Slice) } && !expired;
            if expired || displaced
            {
                return ran;
            }
        }
    }

    /// The count of ticks run a linked `tcb` carries.
    fn saved_ran(tcb: *mut ThreadControlBlock) -> u8
    {
        // SAFETY: single-threaded test; tcb is a live TCB.
        unsafe { fair_link(tcb) }.ran
    }

    /// One tick of `current`, on its own slice: whether it is to leave.
    fn ticked(s: &PerCpuScheduler, current: *mut ThreadControlBlock) -> bool
    {
        // SAFETY: single-threaded test; current is the thread `s` runs.
        unsafe { s.fair_tick(current, TickCharge::Slice) }
    }

    /// Dispatch `tcb`, the next thread of `s`.
    fn runs(s: &PerCpuScheduler, tcb: *mut ThreadControlBlock)
    {
        assert_eq!(deq(s), tcb);
        s.set_current(tcb);
        s.set_current_level(level(tcb));
    }

    // Defect caught (#2612, the composition check of PR #2623): a thread woken
    // on the CPU its hard affinity names while the CPU it parked on still named
    // it current had its count written by both, each under its own lock, and a
    // tick on the first CPU was charged to its place on the second, where it
    // left a tick before its quantum.
    #[test]
    fn a_tick_of_a_thread_linked_on_another_cpu_leaves_its_count_there()
    {
        let (parked_on, woken_on) = (PerCpuScheduler::new(), PerCpuScheduler::new());
        let (idle, thread, next, pass) = (fair_tcb(1), fair_tcb(5), fair_tcb(5), fair_tcb(5));
        for sched in [&parked_on, &woken_on]
        {
            sched.set_idle(idle);
            sched.set_current(idle);
        }
        assert!(tail(&parked_on, thread));
        runs(&parked_on, thread);
        assert!((0..3).all(|_| !ticked(&parked_on, thread)));

        assert!(tail(&woken_on, thread));
        assert!(!ticked(&parked_on, thread));
        assert_eq!(saved_ran(thread), 0);
        assert_eq!(parked_on.current_ran.load(Ordering::Relaxed), 4);

        // Its count there starts at its link, so it runs its five ticks.
        runs(&woken_on, thread);
        assert!(front(&woken_on, pass));
        assert!((0..4).all(|_| !ticked(&woken_on, thread)));
        assert!(ticked(&woken_on, thread));

        // The first CPU's next thread runs on a count of its own.
        assert!(tail(&parked_on, next));
        runs(&parked_on, next);
        assert_eq!(parked_on.current_ran.load(Ordering::Relaxed), 0);
    }

    // Defect caught: a tick between a thread's wake inside its block window and
    // its CPU's `schedule()` counted by no one where the thread runs on first,
    // so that a passed thread waits past its quantum; or counted where the
    // queued threads go ahead of it.
    #[test]
    fn a_tick_before_a_woken_threads_schedule_counts_where_it_runs_on_first()
    {
        let sched = PerCpuScheduler::new();
        let (idle, thread, pass) = (fair_tcb(1), fair_tcb(5), fair_tcb(5));
        sched.set_idle(idle);
        sched.set_current(idle);
        assert!(tail(&sched, thread));
        runs(&sched, thread);
        assert!((0..3).all(|_| !ticked(&sched, thread)));
        assert!(front(&sched, pass));

        // A home pass links it at the head, with its three ticks.
        // SAFETY: single-threaded test; thread is a live, unlinked TCB.
        assert!(unsafe { sched.enqueue_woken(thread, 5, WakeLink::Home) });
        assert_eq!(saved_ran(thread), 3);
        assert!(!ticked(&sched, thread));
        runs(&sched, thread);
        assert!(ticked(&sched, thread));

        // A wake at the tail sends it behind the passed thread.
        assert!(tail(&sched, thread));
        assert!(ticked(&sched, thread));
        assert_eq!(saved_ran(thread), 0);
    }

    // Defect caught (#1609, PR #2066's review at 6e4acb4fc): a thread taken
    // from the tail whose priority was raised before its first tick ran the rest of its slice at the raised
    // level's quantum while the threads behind it counted it at the level it
    // was dispatched at, and no due tail displaced it, so a thread linked
    // behind it waited past one turn of the queue its link counted.
    #[test]
    fn a_tail_pick_raised_after_its_dispatch_is_displaced_by_a_due_tail()
    {
        let sched = PerCpuScheduler::new();
        let (idle, picked, behind) = (fair_tcb(1), fair_tcb(2), fair_tcb(10));
        let due = |tcb| {
            // SAFETY: tcb is a valid TCB this queue links, in a
            // single-threaded test.
            unsafe { fair_link(tcb) }.due
        };
        sched.set_idle(idle);
        sched.set_current(idle);
        sched.set_current_level(syscall::PRIORITY_MIN);
        assert!(tail(&sched, picked));
        assert!(tail(&sched, behind));
        // One turn of the queue at behind's link: picked's 2 ticks.
        assert_eq!(due(behind), 2);
        assert_eq!(deq(&sched), picked);
        sched.set_current(picked);
        // Raised to 20 since the dequeue; picked carries a slice of 20 from a
        // turn at 20 before it was lowered.
        // SAFETY: single-threaded test, which owns `sched`.
        unsafe { sched.end_tail_exemption(picked) };
        sched.set_current_level(20);
        let ran = ticks_until_it_leaves(&sched, picked, 20);
        // It leaves at the tick past behind's due point: one turn and a tick.
        assert_eq!(ran, 3);
        assert_eq!(deq(&sched), behind);

        // Not raised, it keeps its turn of its own, which its slice bounds at
        // the quantum behind counted, and leaves at its expiry.
        let (picked, behind) = (fair_tcb(2), fair_tcb(10));
        sched.set_current(idle);
        assert!(tail(&sched, picked));
        assert!(tail(&sched, behind));
        assert_eq!(deq(&sched), picked);
        sched.set_current(picked);
        sched.set_current_level(2);
        assert!(core::ptr::eq(
            sched.tail_pick.load(Ordering::Relaxed),
            picked
        ));
        assert_eq!(ticks_until_it_leaves(&sched, picked, 2), 2);
        // A raise of a thread it did not take leaves the pick.
        // SAFETY: as above.
        unsafe { sched.end_tail_exemption(behind) };
        assert!(core::ptr::eq(sched.exempt_pick(), picked));
    }

    // Defect caught (#1609, the x86_64 ktest boot of PR #2044 at 902789828,
    // `integration::pinned_reply_passes`): a home pass of the thread its CPU
    // runs, woken inside its block window, linked at the end of the front
    // segment behind a thread an earlier pass displaced, so the caller waits
    // out that thread's slice after almost every call.
    #[test]
    fn a_home_pass_of_the_running_thread_links_it_at_the_head()
    {
        let sched = PerCpuScheduler::new();
        let fair = syscall::PRIORITY_MIN;
        let (caller, displaced) = (fair_tcb(10), fair_tcb(20));
        sched.set_current(caller);
        sched.set_current_level(10);
        assert!(enq_displaced(&sched, displaced, fair));
        // SAFETY: single-threaded test; caller is live and unlinked.
        assert!(unsafe { sched.enqueue_woken(caller, fair, WakeLink::Home) });
        assert_eq!(deq(&sched), caller);
        assert_eq!(deq(&sched), displaced);
        assert!(deq(&sched).is_null());
    }

    // Defect caught (#1609): a tail thread whose due point is earlier than the
    // one of a thread linked ahead of it (the queue emptied between their
    // links) held until the later due, past its own turn of the queue; or a
    // removal that takes the earliest due out of the chain without leaving it
    // to the thread ahead.
    #[test]
    fn the_earliest_due_of_the_tail_gives_the_whole_tail_precedence()
    {
        let sched = PerCpuScheduler::new();
        let (a, b, x, y, pass) = (
            fair_tcb(10),
            fair_tcb(10),
            fair_tcb(10),
            fair_tcb(10),
            fair_tcb(10),
        );
        assert!(front(&sched, a));
        assert!(front(&sched, b));
        assert!(tail(&sched, x)); // due 20: a and b ahead
        assert_eq!(deq(&sched), a);
        assert_eq!(deq(&sched), b);
        clock(&sched, 1);
        assert!(tail(&sched, y)); // due 11, behind x: x ahead
        assert!(front(&sched, pass));
        clock(&sched, 12);
        assert_eq!(deq(&sched), x);
        assert_eq!(deq(&sched), y);
        assert_eq!(deq(&sched), pass);

        // y removed from the middle: x, ahead of it, inherits its due.
        clock(&sched, 0);
        assert!(front(&sched, a));
        assert!(front(&sched, b));
        assert!(tail(&sched, x)); // due 20
        assert_eq!(deq(&sched), a);
        assert_eq!(deq(&sched), b);
        clock(&sched, 1);
        assert!(tail(&sched, y)); // due 11
        assert!(rm(&sched, y, syscall::PRIORITY_MIN));
        assert!(front(&sched, pass));
        clock(&sched, 12);
        assert_eq!(deq(&sched), x);
        assert_eq!(deq(&sched), pass);
        assert!(deq(&sched).is_null());
    }

    /// A model of one CPU's fair queue: the threads in their order, how many of
    /// them are passes and how many the front segment holds, and the due point
    /// of each thread behind the passes, a removed thread's due passing to the
    /// thread ahead of it in its part.
    struct FairModel
    {
        order: Vec<(*mut ThreadControlBlock, Option<u64>)>,
        passes: usize,
        segment: usize,
    }

    impl FairModel
    {
        fn quanta(&self) -> u64
        {
            self.order
                .iter()
                // SAFETY: every modelled TCB is a live leaked TCB of the test.
                .map(|&(t, _)| u64::from(unsafe { (*t).priority.load(Ordering::Relaxed) }))
                .sum()
        }

        fn least(part: &[(*mut ThreadControlBlock, Option<u64>)]) -> Option<u64>
        {
            part.iter().filter_map(|&(_, due)| due).min()
        }

        fn least_gave_way(&self) -> Option<u64>
        {
            Self::least(&self.order[self.passes..self.segment])
        }

        fn least_tail(&self) -> Option<u64>
        {
            Self::least(&self.order[self.segment..])
        }

        /// Link `tcb` last of the passes at `clock`, behind the threads that
        /// gave way and are due.
        fn pass(&mut self, tcb: *mut ThreadControlBlock, clock: u64)
        {
            while self.least_gave_way().is_some_and(|due| clock > due)
            {
                self.order[self.passes].1 = None;
                self.passes += 1;
            }
            self.order.insert(self.passes, (tcb, None));
            self.passes += 1;
            self.segment += 1;
        }

        fn take(&mut self, at: usize) -> *mut ThreadControlBlock
        {
            let (tcb, due) = self.order.remove(at);
            if let Some(due) = due
                && at != self.passes
                && at != self.segment
                && let (_, Some(held)) = &mut self.order[at - 1]
            {
                *held = (*held).min(due);
            }
            self.passes -= usize::from(at < self.passes);
            self.segment -= usize::from(at < self.segment);
            tcb
        }
    }

    // Defect caught (#1609): bookkeeping of the fair queue that drifts from
    // its order under a mix of links, dispatches and removals: a sum of quanta
    // that does not count the queued threads, a due chain whose first is not
    // the least due of the tail, a dispatch that takes the wrong thread, or a
    // due point that does not count the thread a dispatch took while the
    // dispatch has yet to record its level (#1609, PR #2044's review at
    // 4e4520242).
    #[test]
    fn the_fair_queue_keeps_its_sum_and_least_due_under_any_mix_of_operations()
    {
        let sched = PerCpuScheduler::new();
        let pool: Vec<_> = (0..12u8).map(|n| fair_tcb(1 + n % 20)).collect();
        let mut model = FairModel {
            order: Vec::new(),
            passes: 0,
            segment: 0,
        };
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        let mut next = |bound: usize| {
            seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            usize::try_from(seed >> 33).unwrap_or(0) % bound
        };
        let mut clock_now = 0u64;
        // Each dispatch names the thread it took current with no dispatch flip,
        // as `schedule()` leaves it between the release of the CPU's lock and
        // its flip, where another CPU's tail link can land: the level is the
        // one the dequeue recorded under the lock, so a due point counts the
        // running thread only through that record. The RT level set here, which
        // counts no quantum, stands only for the links before the first
        // dispatch.
        let idle = fair_tcb(1);
        sched.set_idle(idle);
        sched.set_current(idle);
        sched.set_current_level(RT_PRIORITY_MIN);
        let mut running: Option<*mut ThreadControlBlock> = None;
        for _ in 0..20_000
        {
            let pick = pool[next(pool.len())];
            let queued = model.order.iter().position(|&(t, _)| t == pick);
            let counted = running
                .filter(|&r| r != pick)
                .map_or(0, |r| u64::from(level(r)));
            let due = clock_now + model.quanta() + counted;
            match (next(8), queued)
            {
                (0, None) =>
                {
                    assert!(tail(&sched, pick));
                    model.order.push((pick, Some(due)));
                }
                (1, None) =>
                {
                    assert!(front(&sched, pick));
                    model.pass(pick, clock_now);
                }
                (2, None) =>
                {
                    // SAFETY: single-threaded test; pick is live and unlinked.
                    assert!(unsafe { sched.enqueue_at_head(pick, level(pick), RunsOn::Callers) });
                    model.order.insert(0, (pick, None));
                    model.passes += 1;
                    model.segment += 1;
                }
                (3, Some(at)) =>
                {
                    assert!(rm(&sched, pick, syscall::PRIORITY_MIN));
                    model.take(at);
                }
                (4, _) => clock_now += 1 + next(8) as u64,
                (5, None) =>
                {
                    // SAFETY: as above.
                    assert!(unsafe { sched.enqueue_at_head(pick, level(pick), RunsOn::Own) });
                    let passed = usize::from(model.passes > 0);
                    model.order.insert(0, (pick, (passed == 0).then_some(due)));
                    model.passes += passed;
                    model.segment += 1;
                }
                (6, None) =>
                {
                    // SAFETY: as above.
                    assert!(unsafe { sched.enqueue_displaced(pick, level(pick), RunsOn::Own) });
                    model.order.insert(model.segment, (pick, Some(due)));
                    model.segment += 1;
                }
                _ if !model.order.is_empty() =>
                {
                    let due = model.least_tail().is_some_and(|d| clock_now > d);
                    let at = if due { model.segment } else { 0 };
                    let from_tail = due || model.segment == 0;
                    clock(&sched, clock_now);
                    let taken = deq(&sched);
                    assert_eq!(taken, model.take(at));
                    let pick = sched.tail_pick.load(Ordering::Relaxed);
                    assert_eq!(core::ptr::eq(pick, taken), from_tail);
                    sched.set_current(taken);
                    running = Some(taken);
                    // A deferred dispatch's hand-back of a thread taken from
                    // the tail, which returns it to the tail's first place
                    // with the due point it kept, and claims idle.
                    if from_tail && next(2) == 0
                    {
                        // SAFETY: single-threaded test; taken is live.
                        let kept = unsafe { fair_link(taken) }.due;
                        // SAFETY: single-threaded test; taken is this CPU's
                        // current thread, live and unlinked.
                        assert!(unsafe { sched.enqueue_handed_back(taken, level(taken)) });
                        model.order.insert(model.segment, (taken, Some(kept)));
                        sched.set_current(idle);
                        running = None;
                    }
                }
                _ => continue,
            }
            // The running thread linked again (a requeue) is followed by the
            // next dispatch under the same hold of the lock, which no other
            // CPU's link can come between: idle stands for it until then.
            if running.is_some_and(|r| model.order.iter().any(|&(t, _)| t == r))
            {
                sched.set_current(idle);
                running = None;
            }
            clock(&sched, clock_now);
            // SAFETY: single-threaded test; no `&mut` to the queues is live.
            let queue = &unsafe { sched.queues.as_ref_unchecked() }[FAIR_QUEUE];
            assert_eq!(u64::from(queue.queued_quanta), model.quanta());
            assert_eq!(queue.gave_way.least(), model.least_gave_way());
            assert_eq!(queue.at_tail.least(), model.least_tail());
        }
    }

    // Defect caught (#1609): a thread preempted or handed back to the head of
    // the fair queue left outside the front segment, so it counts in no due
    // point and a due tail thread is not taken ahead of it; or the fair clock
    // advanced by a tick of the idle thread or an RT thread.
    #[test]
    fn a_head_link_joins_the_segment_and_only_fair_ticks_advance_the_clock()
    {
        let sched = PerCpuScheduler::new();
        let (preempted, waiting, running) = (fair_tcb(10), fair_tcb(10), fair_tcb(5));
        // SAFETY: single-threaded test; preempted is a live, unlinked TCB.
        assert!(unsafe { sched.enqueue_at_head(preempted, level(preempted), RunsOn::Callers) });
        assert!(tail(&sched, waiting)); // due 10
        clock(&sched, 11);
        assert_eq!(deq(&sched), waiting);
        assert_eq!(deq(&sched), preempted);

        // running, dispatched from the head, not from the tail.
        assert!(front(&sched, running));
        assert_eq!(deq(&sched), running);
        sched.set_current(running);
        sched.set_current_level(5);
        clock(&sched, 0);
        assert!(tail(&sched, waiting)); // due 5, the running thread's quantum
        for _ in 0..5
        {
            // SAFETY: single-threaded test; running is the current thread.
            assert!(!unsafe { sched.fair_tick(running, TickCharge::Slice) });
        }
        // Due now: a running thread not taken from the tail is displaced.
        // SAFETY: as above.
        assert!(unsafe { sched.fair_tick(running, TickCharge::Slice) });
        sched.set_current_level(RT_PRIORITY_MIN);
        // SAFETY: as above.
        assert!(!unsafe { sched.fair_tick(running, TickCharge::Slice) });
        assert_eq!(sched.fair_clock.load(Ordering::Relaxed), 6);
        assert_eq!(deq(&sched), waiting);
    }

    // Defect caught (#1866): a displacement request applied to a thread other
    // than the one running when the home pass linked (one a switch put there
    // since), to an RT thread, or to the idle thread; a request left standing
    // after a switch or taken twice; or a request posted without PREEMPT, so
    // the CPU decides it only at a tick.
    #[test]
    fn a_displacement_request_names_the_running_fair_thread_once()
    {
        let sched = PerCpuScheduler::new();
        let word = return_work_word(&sched);
        let mut idle = make_tcb();
        let mut running = make_tcb();
        let mut other = make_tcb();
        let (idle, running, other) = (&raw mut *idle, &raw mut *running, &raw mut *other);
        sched.set_idle(idle);
        let fair = syscall::PRIORITY_MIN;
        let request = |s: &PerCpuScheduler| {
            // SAFETY: single-threaded test, which stands in for the lock.
            unsafe { s.request_displacement() };
        };

        sched.set_current(running);
        sched.set_current_level(fair);
        request(&sched);
        assert_eq!(
            word.swap(0, Ordering::Relaxed),
            crate::percpu::return_work::PREEMPT
        );
        assert!(sched.displacement_requested());
        assert!(sched.owes_displacement());
        assert!(!sched.takes_displacement(other));
        assert!(!sched.displacement_requested());
        request(&sched);
        assert!(sched.takes_displacement(running));
        assert!(!sched.takes_displacement(running));

        // A switch clears it.
        request(&sched);
        sched.clear_displacement();
        assert!(!sched.displacement_requested());
        assert!(!sched.takes_displacement(running));

        // An RT level refuses it.
        sched.set_current_level(RT_PRIORITY_MIN);
        request(&sched);
        assert!(!sched.owes_displacement());
        assert!(!sched.takes_displacement(running));

        // The idle thread is never named.
        word.store(0, Ordering::Relaxed);
        sched.set_current(idle);
        sched.set_current_level(IDLE_PRIORITY);
        request(&sched);
        assert!(!sched.displacement_requested());
        assert_eq!(word.load(Ordering::Relaxed), 0);
    }

    // Defect caught (#2216): a slice that expires while preemption is disabled
    // owed to no one, so a thread of the running one's level waits for the
    // whole of a long syscall; a debt recorded with only lower threads queued,
    // or for the idle thread, so a call ends and the return switches nothing;
    // a debt posted without PREEMPT, so no return decides it; or a debt left
    // standing after a switch or taken twice.
    #[test]
    fn an_expired_slice_is_owed_to_a_thread_of_its_run_queue_or_a_higher_one()
    {
        let fair = syscall::PRIORITY_MIN;
        let rt = RT_PRIORITY_MIN;
        // (running, queued, owed)
        for (running, queued, owed) in [
            (rt, rt, true),
            (rt, rt + 1, true),
            (rt + 1, rt, false),
            (rt, fair, false),
            (fair, fair, true),
            (fair, fair + 5, true),
            // Every fair level shares the fair queue.
            (fair + 5, fair, true),
            (fair, rt, true),
        ]
        {
            let sched = PerCpuScheduler::new();
            let word = return_work_word(&sched);
            let mut idle = make_tcb();
            let mut current = make_tcb();
            let mut waiting = make_tcb();
            let current = &raw mut *current;
            sched.set_idle(&raw mut *idle);
            sched.set_current(current);
            sched.set_current_level(running);
            assert!(!sched.owe_expired_slice(), "running {running}, none queued");
            assert!(enq(&sched, &raw mut *waiting, queued));
            // A link that outranks the running thread posts PREEMPT itself.
            word.store(0, Ordering::Relaxed);
            assert_eq!(
                sched.owe_expired_slice(),
                owed,
                "running {running}, queued {queued}"
            );
            assert_eq!(sched.slice_owed(), owed);
            let posted = if owed
            {
                crate::percpu::return_work::PREEMPT
            }
            else
            {
                0
            };
            assert_eq!(word.load(Ordering::Relaxed), posted);
            assert_eq!(sched.takes_owed_slice(current), owed);
            assert!(!sched.slice_owed());
            assert!(!sched.takes_owed_slice(current));
        }

        let sched = PerCpuScheduler::new();
        let mut idle = make_tcb();
        let mut running = make_tcb();
        let mut other = make_tcb();
        let mut waiting = make_tcb();
        let (idle, running, other) = (&raw mut *idle, &raw mut *running, &raw mut *other);
        sched.set_idle(idle);
        sched.set_current(running);
        sched.set_current_level(rt);
        assert!(enq(&sched, &raw mut *waiting, rt));
        // Taken by a thread it does not name, it is gone.
        assert!(sched.owe_expired_slice());
        assert!(!sched.takes_owed_slice(other));
        assert!(!sched.slice_owed());
        // A switch clears it.
        assert!(sched.owe_expired_slice());
        sched.clear_owed_slice();
        assert!(!sched.slice_owed());
        assert!(!sched.takes_owed_slice(running));
        // The idle thread owes nothing.
        sched.set_current(idle);
        sched.set_current_level(IDLE_PRIORITY);
        assert!(!sched.owe_expired_slice());
        assert!(!sched.slice_owed());
    }

    // ── Direct switch ─────────────────────────────────────────────────────────

    #[track_caller]
    fn enq_head(s: &PerCpuScheduler, tcb: *mut ThreadControlBlock, prio: u8) -> bool
    {
        // SAFETY: single-threaded test; tcb is a live boxed TCB.
        unsafe { s.enqueue_at_head(tcb, prio, RunsOn::Callers) }
    }

    fn pass_runs_next(s: &PerCpuScheduler) -> bool
    {
        // SAFETY: single-threaded test.
        unsafe { s.pass_runs_next() }
    }

    /// One step that builds a run-queue state: a link at one end of one queue,
    /// or a dequeue.
    #[derive(Clone, Copy, Debug)]
    enum Step
    {
        /// A fair thread passed into the front segment.
        Front,
        /// A fair thread linked at the tail.
        Tail,
        /// A fair thread handed back to the head (a deferred dispatch).
        Head,
        /// An RT thread linked at the tail of its queue.
        Rt,
        /// The idle thread linked on the idle queue.
        Idle,
        /// The dispatch of the highest queued thread.
        Dequeue,
    }

    const STEPS: [Step; 6] = [
        Step::Front,
        Step::Tail,
        Step::Head,
        Step::Rt,
        Step::Idle,
        Step::Dequeue,
    ];

    /// Every sequence of up to three steps.
    fn step_sequences() -> Vec<Vec<Step>>
    {
        let mut all = vec![Vec::new()];
        let mut last = vec![Vec::new()];
        for _ in 0..3
        {
            let mut longer = Vec::new();
            for seq in &last
            {
                for step in STEPS
                {
                    let mut next = seq.clone();
                    next.push(step);
                    longer.push(next);
                }
            }
            all.extend(longer.iter().cloned());
            last = longer;
        }
        all
    }

    /// A scheduler in the state `steps` build, with the TCBs they linked, each
    /// with the level it was linked at.
    struct Built
    {
        sched: PerCpuScheduler,
        pool: Vec<(Box<ThreadControlBlock>, u8)>,
    }

    impl Built
    {
        fn new(steps: &[Step]) -> Self
        {
            let sched = PerCpuScheduler::new();
            let fair = syscall::PRIORITY_MIN;
            let mut pool = Vec::new();
            for &step in steps
            {
                let mut tcb = make_tcb();
                let tcb_ptr = &raw mut *tcb;
                let level = match step
                {
                    Step::Rt => RT_PRIORITY_MIN,
                    Step::Idle => IDLE_PRIORITY,
                    Step::Front | Step::Tail | Step::Head | Step::Dequeue => fair,
                };
                match step
                {
                    Step::Front => assert!(enq_front(&sched, tcb_ptr, level)),
                    Step::Tail | Step::Rt | Step::Idle => assert!(enq(&sched, tcb_ptr, level)),
                    Step::Head => assert!(enq_head(&sched, tcb_ptr, level)),
                    Step::Dequeue =>
                    {
                        let _ = deq(&sched);
                    }
                }
                pool.push((tcb, level));
            }
            Self { sched, pool }
        }

        /// The pool index of `tcb`, or `None` for a TCB of no step.
        fn index(&self, tcb: *mut ThreadControlBlock) -> Option<usize>
        {
            self.pool
                .iter()
                .position(|(t, _)| core::ptr::eq(&raw const **t, tcb))
        }

        fn level(&self, tcb: *mut ThreadControlBlock) -> u8
        {
            self.index(tcb)
                .and_then(|i| self.pool.get(i))
                .map_or(syscall::PRIORITY_MIN, |(_, level)| *level)
        }

        /// Dequeue every queued thread, naming a step's by its pool index and
        /// each of `extra` by the pool's length plus its index there.
        fn drain(&self, extra: &[*mut ThreadControlBlock]) -> Vec<usize>
        {
            let mut order = Vec::new();
            loop
            {
                let tcb = deq(&self.sched);
                if tcb.is_null()
                {
                    return order;
                }
                let name = self.index(tcb).or_else(|| {
                    extra
                        .iter()
                        .position(|&e| core::ptr::eq(e, tcb))
                        .map(|i| self.pool.len() + i)
                });
                order.push(name.expect("a drained TCB is a step's or an extra"));
            }
        }
    }

    // Defect caught (#1792): a direct switch to a passed thread that the link
    // path would not run next (one behind an earlier pass, or below a queued
    // RT thread), so the switch overtakes a thread the rules run first; or a
    // fallback where the link path would have run the passed thread, so the
    // switch saves nothing. The predicate is checked against the link path
    // itself over every state of up to three steps.
    #[test]
    fn a_pass_runs_next_exactly_when_the_link_path_dequeues_it_next()
    {
        for steps in step_sequences()
        {
            let built = Built::new(&steps);
            let predicted = pass_runs_next(&built.sched);
            let mut passed = make_tcb();
            let passed = &raw mut *passed;
            assert!(enq_front(&built.sched, passed, syscall::PRIORITY_MIN));
            let dequeued = deq(&built.sched);
            assert_eq!(
                predicted,
                core::ptr::eq(dequeued, passed),
                "steps {steps:?}"
            );
        }
    }

    // Defect caught (#1792): a direct switch that leaves the queue other than
    // the link and the dequeue would: the front segment's end left set, so a
    // later pass links behind a thread no longer queued or ahead of one it
    // should follow, or a queued thread reordered.
    #[test]
    fn a_direct_switch_leaves_the_queue_the_link_path_leaves()
    {
        let fair = syscall::PRIORITY_MIN;
        for steps in step_sequences()
        {
            let linked = Built::new(&steps);
            if !pass_runs_next(&linked.sched)
            {
                continue;
            }
            let direct = Built::new(&steps);
            let mut passed = make_tcb();
            let passed = &raw mut *passed;
            assert!(enq_front(&linked.sched, passed, fair));
            assert!(core::ptr::eq(deq(&linked.sched), passed));
            // A later pass reads the front segment's end the selection left.
            let mut later = make_tcb();
            let mut later_direct = make_tcb();
            let (later, later_direct) = (&raw mut *later, &raw mut *later_direct);
            assert!(enq_front(&linked.sched, later, fair));
            assert!(enq_front(&direct.sched, later_direct, fair));
            assert_eq!(
                linked.drain(&[later]),
                direct.drain(&[later_direct]),
                "steps {steps:?}"
            );
        }
    }

    // Defect caught (#1792): a fallback whose link, made after the selection
    // instead of before it, puts the passed thread elsewhere than the link path
    // does: ahead of the thread a deferred dispatch hands back to the head, or
    // ahead of or behind the threads passed before it.
    #[test]
    fn a_fallback_link_after_the_selection_keeps_the_link_path_order()
    {
        let fair = syscall::PRIORITY_MIN;
        for steps in step_sequences()
        {
            for deferred in [false, true]
            {
                let linked = Built::new(&steps);
                if pass_runs_next(&linked.sched)
                {
                    continue;
                }
                let fallback = Built::new(&steps);
                let mut passed = make_tcb();
                let mut passed_fallback = make_tcb();
                let (passed, passed_fallback) = (&raw mut *passed, &raw mut *passed_fallback);
                // The link path: the wake links, then the selection dequeues.
                assert!(enq_front(&linked.sched, passed, fair));
                let next = deq(&linked.sched);
                // The fallback: the selection dequeues, then the link is made.
                let next_fallback = deq(&fallback.sched);
                assert!(enq_front(&fallback.sched, passed_fallback, fair));
                assert_eq!(
                    linked.index(next),
                    fallback.index(next_fallback),
                    "steps {steps:?}"
                );
                if deferred && !next.is_null()
                {
                    assert!(enq_head(&linked.sched, next, linked.level(next)));
                    assert!(enq_head(
                        &fallback.sched,
                        next_fallback,
                        fallback.level(next_fallback)
                    ));
                }
                let mut later = make_tcb();
                let mut later_fallback = make_tcb();
                let (later, later_fallback) = (&raw mut *later, &raw mut *later_fallback);
                assert!(enq_front(&linked.sched, later, fair));
                assert!(enq_front(&fallback.sched, later_fallback, fair));
                assert_eq!(
                    linked.drain(&[passed, later]),
                    fallback.drain(&[passed_fallback, later_fallback]),
                    "steps {steps:?} deferred {deferred}"
                );
            }
        }
    }

    // Defect caught (#1792): a direct switch refused at its flip (an
    // affinity write sent the passed thread to another CPU, or a hold or a
    // teardown took it) that leaves it on no queue, so it never runs, or
    // links it where the idle thread this CPU switches to does not find it
    // first, or disturbs the threads queued behind it. From every state in
    // which the selection takes the passed thread directly, its relink (the
    // wake's own link, with its current level) is dequeued first when it is
    // linked here, and the threads queued here drain as they would have.
    #[test]
    fn a_refused_direct_switch_links_the_thread_and_leaves_the_queue_to_idle()
    {
        for steps in step_sequences()
        {
            let undisturbed = Built::new(&steps);
            if !pass_runs_next(&undisturbed.sched)
            {
                continue;
            }
            let baseline = undisturbed.drain(&[]);
            // Made RT by a priority write: linked here, at its level's tail.
            let rt = Built::new(&steps);
            let mut passed = make_tcb();
            let passed = &raw mut *passed;
            // SAFETY: single-threaded test; passed is a live boxed TCB, unlinked.
            assert!(unsafe {
                rt.sched
                    .enqueue_woken(passed, RT_PRIORITY_MIN, WakeLink::Front)
            });
            let mut expected = vec![rt.pool.len()];
            expected.extend(baseline.iter().copied());
            assert_eq!(rt.drain(&[passed]), expected, "steps {steps:?}");
            // Sent elsewhere or stopped: nothing linked here.
            let elsewhere = Built::new(&steps);
            assert_eq!(elsewhere.drain(&[]), baseline, "steps {steps:?}");
        }
    }

    // Defect caught (#1732): a busy CPU's pull that takes a passed thread from
    // the CPU it runs on next, so its call or reply waits behind the puller's
    // work; a push to an idle CPU that skips a caller passed behind a server that
    // runs on, so the caller waits out the server's run-on while that CPU
    // idles; a push to an idle CPU that takes a passed thread ahead of a thread
    // linked at the tail, splitting a pair it need not; or a passed thread
    // stranded behind an RT thread that holds its CPU, which no pull may then
    // take (a thread looping on yield at an RT level holds it for good).
    #[test]
    fn a_scan_skips_the_front_segment_unless_rt_work_holds_the_cpu()
    {
        let sched = PerCpuScheduler::new();
        let fair = syscall::PRIORITY_MIN;
        let mut passed = make_tcb();
        let mut queued = make_tcb();
        let (passed, queued) = (&raw mut *passed, &raw mut *queued);
        assert!(enq_front(&sched, passed, fair));
        sched.set_current_level(fair);
        assert_eq!(first_movable(&sched), None);
        assert_eq!(first_movable_to_idle(&sched), Some(passed));
        assert!(enq(&sched, queued, fair));
        assert_eq!(first_movable(&sched), Some(queued));
        assert_eq!(first_movable_to_idle(&sched), Some(queued));
        assert!(rm(&sched, queued, fair));
        assert!(enq(&sched, queued, fair));
        sched.set_current_level(RT_PRIORITY_MIN);
        assert_eq!(first_movable(&sched), Some(passed));
        sched.set_current_level(fair);
        let mut rt = make_tcb();
        let rt = &raw mut *rt;
        assert!(enq(&sched, rt, RT_PRIORITY_MIN));
        assert_eq!(first_movable(&sched), Some(rt));
        assert!(rm(&sched, rt, RT_PRIORITY_MIN));
        assert_eq!(first_movable(&sched), Some(queued));
    }

    // Defect caught (#1732): the front_steals witness counting a pull the rule
    // allows (a tail thread, a push of a passed thread to an idle CPU, a take
    // under RT work), so the steal stress fails a correct scan; or missing a
    // passed thread behind the segment's first, so it passes a broken one.
    #[test]
    fn a_take_from_the_skipped_front_segment_is_told_apart()
    {
        let sched = PerCpuScheduler::new();
        let fair = syscall::PRIORITY_MIN;
        let mut first = make_tcb();
        let mut second = make_tcb();
        let mut queued = make_tcb();
        let (first, second, queued) = (&raw mut *first, &raw mut *second, &raw mut *queued);
        let skipped = |tcb, puller| {
            // SAFETY: single-threaded test; tcb is a live boxed TCB.
            unsafe { sched.takes_from_skipped_front(tcb, fair, sched.front_segment(puller)) }
        };
        assert!(enq_front(&sched, first, fair));
        assert!(enq_front(&sched, second, fair));
        assert!(enq(&sched, queued, fair));
        sched.set_current_level(fair);
        assert!(skipped(first, Puller::Busy));
        assert!(skipped(second, Puller::Busy));
        assert!(!skipped(queued, Puller::Busy));
        assert!(!skipped(second, Puller::Idle));
        sched.set_current_level(RT_PRIORITY_MIN);
        assert!(!skipped(second, Puller::Busy));
        sched.set_current_level(fair);
        assert_eq!(deq(&sched), first);
        assert_eq!(deq(&sched), second);
        assert!(!skipped(queued, Puller::Busy));
    }

    // Defect caught (#1732): the front_steals witness reading the front
    // segment's rule again after the scan, so a level the CPU stores between
    // the two reads (its schedule() does so outside the run-queue lock) makes
    // it count a take the scan made under RT work.
    #[test]
    fn the_witness_judges_a_take_by_the_rule_the_scan_read()
    {
        let sched = PerCpuScheduler::new();
        let fair = syscall::PRIORITY_MIN;
        let mut passed = make_tcb();
        let passed = &raw mut *passed;
        assert!(enq_front(&sched, passed, fair));
        sched.set_current_level(RT_PRIORITY_MIN);
        let front = sched.front_segment(Puller::Busy);
        assert_eq!(front, FrontSegment::Include);
        // SAFETY: single-threaded test.
        let pick = unsafe { sched.find_runnable_in(u32::MAX, front, |_| true) };
        assert_eq!(pick.map(|(tcb, _)| tcb), Some(passed));
        sched.set_current_level(fair);
        // SAFETY: single-threaded test; passed is a live boxed TCB, still linked.
        assert!(!unsafe { sched.takes_from_skipped_front(passed, fair, front) });
    }

    /// The threads of svctest's `fair_load` layout on the probe's CPU, by their
    /// index in [`Layout`]: the two spinners pinned beside the probe, the
    /// probe, the two services it calls, an extra fair thread, and the idle
    /// thread.
    const SPINNERS: [usize; 2] = [0, 1];
    const PROBE: usize = 2;
    const TIMED: usize = 3;
    const LOGD: usize = 4;
    const EXTRA: usize = 5;
    const IDLE: usize = 6;

    /// The levels of those threads: the spinners and the probe at svctest's
    /// default fair level, timed and logd at their services' levels, the extra
    /// at logd's, and the idle thread's TCB.
    const LAYOUT_LEVELS: [u8; 7] = [10, 10, 10, 16, 18, 18, 1];

    /// The probe's sleep after each call, in ticks.
    const PROBE_GAP: u64 = 10;

    /// How the extra fair thread reaches the probe's CPU, if at all.
    #[derive(Clone, Copy, Debug)]
    enum Extra
    {
        None,
        /// Linked at the tail, as a notification's or a timer's wake links it,
        /// every `every` ticks, to run `work` ticks and block.
        Tail
        {
            every: u64,
            work: u32,
        },
        /// Passed into the front segment, as a reply passes a caller onto its
        /// server's CPU, every `every` ticks, to run `work` ticks on its own
        /// slice and block.
        Passed
        {
            every: u64,
            work: u32,
        },
    }

    /// Where the probe is in its loop of calls.
    #[derive(Clone, Copy, Debug)]
    enum ProbeAt
    {
        /// Asleep until the tick named.
        Asleep(u64),
        /// Linked or running, to call the service named when it runs.
        Calls(usize),
        /// Its call, made at the tick named, waits for the service.
        Waiting(u64, usize),
        /// Its call, made at the tick named, was answered; it returns when it
        /// runs.
        Replied(u64),
    }

    /// One CPU running the `fair_load` layout tick by tick through the run
    /// queue's own links, dispatches, passes and tick decisions. A call and
    /// its reply take no time: the call waits only for what the queue runs
    /// ahead of the service and of the probe's return.
    struct Layout
    {
        sched: PerCpuScheduler,
        tcbs: Vec<*mut ThreadControlBlock>,
        slice: Vec<u32>,
        now: u64,
        probe: ProbeAt,
        next_service: usize,
        extra: Extra,
        extra_work: u32,
        /// The ticks each spinner has run since the probe's call in flight began.
        call_ran: [u64; 2],
        /// The calls answered, those that waited, the longest wait, and the
        /// most ticks one spinner ran during one call.
        calls: u64,
        waited: u64,
        longest: u64,
        spinner_most: u64,
    }

    impl Layout
    {
        fn new(extra: Extra) -> Self
        {
            let sched = PerCpuScheduler::new();
            let tcbs: Vec<_> = LAYOUT_LEVELS.iter().map(|&l| fair_tcb(l)).collect();
            let idle = tcbs[IDLE];
            sched.set_idle(idle);
            sched.set_current(idle);
            sched.set_current_level(syscall::PRIORITY_MIN);
            let mut layout = Self {
                sched,
                slice: LAYOUT_LEVELS.iter().map(|&l| u32::from(l)).collect(),
                tcbs,
                now: 0,
                probe: ProbeAt::Calls(TIMED),
                next_service: LOGD,
                extra,
                extra_work: 0,
                call_ran: [0; 2],
                calls: 0,
                waited: 0,
                longest: 0,
                spinner_most: 0,
            };
            for i in [SPINNERS[0], SPINNERS[1], PROBE]
            {
                assert!(tail(&layout.sched, layout.tcbs[i]));
            }
            layout.dispatch();
            layout
        }

        fn index(&self, tcb: *mut ThreadControlBlock) -> usize
        {
            self.tcbs
                .iter()
                .position(|&t| core::ptr::eq(t, tcb))
                .expect("a thread of the layout")
        }

        /// The dispatch of `schedule()` after the running thread blocked,
        /// expired or was displaced.
        fn dispatch(&mut self)
        {
            let tcb = deq(&self.sched);
            let i = self.index(tcb);
            assert_ne!(i, IDLE, "the layout's CPU always holds a spinner");
            self.sched.set_current(tcb);
            self.sched.set_current_level(LAYOUT_LEVELS[i]);
            self.runs(i);
        }

        /// A pass whose waker blocks in the same syscall: the direct switch
        /// when the passed thread would run next, else a link into the front
        /// segment and a dispatch.
        fn pass(&mut self, i: usize)
        {
            if pass_runs_next(&self.sched)
            {
                // SAFETY: single-threaded test; a parked thread's live TCB.
                unsafe { self.sched.record_direct_pass(LAYOUT_LEVELS[i]) };
                self.sched.set_current(self.tcbs[i]);
                self.sched.set_current_level(LAYOUT_LEVELS[i]);
                self.runs(i);
            }
            else
            {
                assert!(front(&self.sched, self.tcbs[i]));
                self.dispatch();
            }
        }

        /// What thread `i` does the moment it runs: the probe calls or
        /// returns from its call, a service answers with a receive that parks.
        fn runs(&mut self, i: usize)
        {
            match (i, self.probe)
            {
                (PROBE, ProbeAt::Calls(service)) =>
                {
                    self.probe = ProbeAt::Waiting(self.now, service);
                    self.call_ran = [0; 2];
                    self.pass(service);
                }
                (PROBE, ProbeAt::Replied(since)) =>
                {
                    let wait = self.now - since;
                    self.calls += 1;
                    self.waited += u64::from(wait > 0);
                    self.longest = self.longest.max(wait);
                    self.spinner_most = self
                        .spinner_most
                        .max(self.call_ran[0])
                        .max(self.call_ran[1]);
                    self.probe = ProbeAt::Asleep(self.now + PROBE_GAP);
                    self.dispatch();
                }
                (TIMED | LOGD, ProbeAt::Waiting(since, service)) if service == i =>
                {
                    self.probe = ProbeAt::Replied(since);
                    self.pass(PROBE);
                }
                (PROBE | TIMED | LOGD, at) => panic!("thread {i} ran with the probe {at:?}"),
                _ => (),
            }
        }

        /// One tick of the CPU's timer, then the wakes that fall due at it.
        fn tick(&mut self)
        {
            self.now += 1;
            let current = self.sched.current();
            let i = self.index(current);
            if let Some(ran) = self.call_ran.get_mut(i)
            {
                *ran += 1;
            }
            let (left, expired) = self
                .sched
                .tick_outcome(self.slice[i])
                .slice_and_reschedule()
                .expect("a fair thread's slice is never zero");
            self.slice[i] = left;
            // SAFETY: single-threaded test; current is the running thread.
            let displaced = unsafe { self.sched.fair_tick(current, TickCharge::Slice) } && !expired;
            if i == EXTRA
            {
                self.extra_work -= 1;
            }
            if i == EXTRA && self.extra_work == 0
            {
                self.dispatch();
            }
            else if expired
            {
                assert!(tail(&self.sched, current));
                self.dispatch();
            }
            else if displaced
            {
                assert!(enq_displaced(&self.sched, current, LAYOUT_LEVELS[i]));
                self.dispatch();
            }
            self.wakes();
        }

        fn wakes(&mut self)
        {
            if let ProbeAt::Asleep(until) = self.probe
                && until <= self.now
            {
                self.probe = ProbeAt::Calls(self.next_service);
                self.next_service = if self.next_service == LOGD
                {
                    TIMED
                }
                else
                {
                    LOGD
                };
                assert!(tail(&self.sched, self.tcbs[PROBE]));
            }
            if self.extra_work > 0
            {
                return;
            }
            match self.extra
            {
                Extra::Tail { every, work } if self.now.is_multiple_of(every) =>
                {
                    self.extra_work = work;
                    assert!(tail(&self.sched, self.tcbs[EXTRA]));
                }
                Extra::Passed { every, work } if self.now.is_multiple_of(every) =>
                {
                    self.extra_work = work;
                    assert!(front(&self.sched, self.tcbs[EXTRA]));
                }
                Extra::None | Extra::Tail { .. } | Extra::Passed { .. } => (),
            }
        }

        fn run(extra: Extra, ticks: u64) -> Self
        {
            let mut layout = Self::new(extra);
            for _ in 0..ticks
            {
                layout.tick();
            }
            layout
        }
    }

    /// The arrivals of the extra thread the layout is run with: every few
    /// ticks to once in a run, each for a tick to more than a slice of its
    /// own.
    const EXTRA_ARRIVALS: [(u64, u32); 6] =
        [(7, 3), (7, 18), (37, 3), (37, 18), (499, 18), (499, 40)];

    // The D term of core/kernel/docs/scheduler.md § Service Call Latency for
    // svctest's `fair_load` layout (#1480): no turn. The probe sleeps between
    // its calls, so the due points count its turn beside the spinners' and no
    // spinner falls due while a call waits, with or without a thread that wakes
    // at the tail beside them. A due point that undercounts the queued quanta
    // makes a call wait a spinner's turn here.
    #[test]
    fn the_fair_load_layout_makes_every_call_of_its_probe_with_no_due_turn()
    {
        let mut runs = vec![Layout::run(Extra::None, 20_000)];
        runs.extend(
            EXTRA_ARRIVALS
                .iter()
                .map(|&(every, work)| Layout::run(Extra::Tail { every, work }, 20_000)),
        );
        for run in runs
        {
            assert!(run.calls > 400, "{:?}: {} calls", run.extra, run.calls);
            assert_eq!(run.waited, 0, "{:?}: a call waited", run.extra);
        }
    }

    // The D term with a thread passed onto the probe's CPU that runs on there
    // on a slice of its own, the one arrival that makes this layout's tail fall
    // due during a call (#1480): at most one turn of each thread queued at the
    // tail when the call's pass was made, so no spinner runs more than its turn
    // during one call. A due point that undercounts the queued quanta lets one
    // run two.
    #[test]
    fn a_run_on_beside_the_fair_load_layout_holds_a_call_to_one_turn_of_each_spinner()
    {
        let mut due_turns = 0;
        for &(every, work) in &EXTRA_ARRIVALS
        {
            let run = Layout::run(Extra::Passed { every, work }, 20_000);
            assert!(
                run.spinner_most <= u64::from(LAYOUT_LEVELS[SPINNERS[0]]),
                "{:?}: a spinner ran {} ticks during one call",
                run.extra,
                run.spinner_most
            );
            due_turns += u32::from(run.spinner_most > 0);
        }
        // The run-ons of a slice or more made a spinner due during a call.
        assert!(due_turns > 0);
    }
}
