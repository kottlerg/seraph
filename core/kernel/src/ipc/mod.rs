// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/ipc/mod.rs

//! IPC subsystem — synchronous endpoint messaging, notifications, event queues, wait sets.
//!
//! Implements the kernel side of:
//! - [`endpoint`]: blocking call/recv/reply using intrusive TCB queues.
//! - [`fault`]: kernel-unresolvable fault redirection to a bound handler
//!   endpoint, reusing the endpoint call/reply machinery.
//! - [`notification`]: bitmask-based asynchronous notification (OR bits / wait).
//! - [`event_queue`]: ordered, non-coalescing ring buffer with queued receivers.
//! - [`wait_set`]: multiplexed blocking on any combination of the above.
//! - [`message`]: the `Message` struct carried by endpoint call/reply and
//!   fault delivery.
//! - [`pass`]: how an event goes past threads whose waits are over.
//! - [`recv_park`]: an endpoint's receive queue and the per-CPU table of
//!   parked receivers through which a call prefers one parked on its CPU.
//!
//! This module also defines [`WaitQueue`], the FIFO of threads parked on an
//! endpoint, a notification, an event queue, or a wait set, what every such
//! source's waits share ([`wait_at`], [`finish_wait`], and
//! [`interrupt_waiters_batch`]), and the batching of the drains that release
//! every waiter of a source ([`drain_in_batches`]).

use crate::sched::thread::{IpcThreadState, ThreadControlBlock, WaitResult};
use crate::sched::wait_word::Named;
use pass::{PAST_PER_HOLD, Pass, Past};

/// FIFO of the threads parked on an endpoint (its send queue, and the list
/// under its receive queue), a notification, an event queue, or a wait set:
/// a circular doubly linked list through each TCB's `ipc_wait_next` and
/// `ipc_wait_prev` (a parked thread waits on one object, so the links are
/// free), storing only its tail, so the queue is pointer-sized and the source
/// states keep their retype sizes. Each queued TCB's `ipc_wait_queue` tag
/// names the queue, so every operation, membership tests included, is O(1)
/// and touches only the TCBs it links or unlinks. A queue's links, and the tag
/// of each TCB it links, are written only under the owning source's lock. A
/// holder of any source lock may read a TCB's tag to test membership in that
/// lock's own queue, even while the TCB is linked on another queue: only that
/// lock's holders store that queue's address in a tag, so a store made under
/// another source's lock never makes the test pass or fail wrongly. A
/// delivery wakes the head; destroying the source wakes every waiter.
///
/// A queue must not move while a thread is on it: the tags hold its address.
pub struct WaitQueue
{
    tail: *mut ThreadControlBlock,
}

impl WaitQueue
{
    /// An empty queue.
    pub const fn new() -> Self
    {
        Self {
            tail: core::ptr::null_mut(),
        }
    }

    /// Whether no thread waits.
    pub fn is_empty(&self) -> bool
    {
        self.tail.is_null()
    }

    /// The head (the longest-waiting thread), or null when empty.
    ///
    /// # Safety
    /// The source lock is held.
    pub unsafe fn head(&self) -> *mut ThreadControlBlock
    {
        if self.tail.is_null()
        {
            return core::ptr::null_mut();
        }
        // SAFETY: tail is a live queued TCB under the held lock.
        unsafe { (*self.tail).ipc_wait_next.unwrap_or_default() }
    }

    /// Append `tcb` at the tail. The object is in `round`, which an event that goes
    /// past threads in several holds reads ([`pass`]).
    ///
    /// # Safety
    /// `tcb` is a valid TCB on no wait queue; the source lock is held.
    pub unsafe fn push(&mut self, tcb: *mut ThreadControlBlock, round: u32)
    {
        #[expect(
            clippy::multiple_unsafe_ops_per_block,
            reason = "every access is to the wait-queue links, tag or round of tcb or of a TCB on \
                      this queue, which the held source lock serialises"
        )]
        // SAFETY: tcb valid per contract; tail, if set, and its successor (the
        // head) are live queued TCBs under the held lock.
        unsafe {
            debug_assert!(
                (*tcb)
                    .ipc_wait_queue
                    .load(core::sync::atomic::Ordering::Relaxed)
                    .is_null(),
                "WaitQueue::push: TCB already queued"
            );
            if self.tail.is_null()
            {
                (*tcb).ipc_wait_next = Some(tcb);
                (*tcb).ipc_wait_prev = tcb;
            }
            else
            {
                let head = (*self.tail).ipc_wait_next.unwrap_or_default();
                (*tcb).ipc_wait_next = Some(head);
                (*tcb).ipc_wait_prev = self.tail;
                (*self.tail).ipc_wait_next = Some(tcb);
                (*head).ipc_wait_prev = tcb;
            }
            (*tcb).wait_round = round;
            (*tcb).ipc_wait_queue.store(
                core::ptr::from_mut(self),
                core::sync::atomic::Ordering::Relaxed,
            );
        }
        self.tail = tcb;
    }

    /// Remove and return the head (the longest-waiting thread), or null when
    /// empty.
    ///
    /// # Safety
    /// The source lock is held.
    pub unsafe fn pop(&mut self) -> *mut ThreadControlBlock
    {
        if self.tail.is_null()
        {
            return core::ptr::null_mut();
        }
        // SAFETY: tail is a live queued TCB under the held lock.
        let head = unsafe { (*self.tail).ipc_wait_next.unwrap_or_default() };
        // SAFETY: head, the tail's successor, is on this queue; the lock is
        // held (contract).
        unsafe { self.unlink(head) };
        head
    }

    /// The thread behind `tcb`, or null when it is the newest.
    ///
    /// # Safety
    /// `tcb` is on this queue; the source lock is held.
    pub(crate) unsafe fn after(&self, tcb: *mut ThreadControlBlock) -> *mut ThreadControlBlock
    {
        if core::ptr::eq(tcb, self.tail)
        {
            return core::ptr::null_mut();
        }
        // SAFETY: tcb is a live queued TCB under the held lock.
        unsafe { (*tcb).ipc_wait_next.unwrap_or_default() }
    }

    /// The thread before `tcb`, or null when it is the longest-waiting.
    ///
    /// # Safety
    /// As for [`Self::after`].
    pub(crate) unsafe fn before(&self, tcb: *mut ThreadControlBlock) -> *mut ThreadControlBlock
    {
        // SAFETY: the queue's TCBs are live under the held lock.
        if core::ptr::eq(tcb, unsafe { self.head() })
        {
            return core::ptr::null_mut();
        }
        // SAFETY: tcb is a live queued TCB under the held lock.
        unsafe { (*tcb).ipc_wait_prev }
    }

    /// End the wait of the first thread on this queue, take it off, and remove its
    /// deadline: what [`Self::end_next_wait`] comes to in the first hold of an event
    /// that finds that thread waiting. With `None` the queue is empty or that thread's
    /// wait is over, and nothing has changed.
    ///
    /// # Safety
    /// As for [`Self::end_next_wait`].
    #[inline]
    pub(crate) unsafe fn end_head_wait(&mut self) -> Option<*mut ThreadControlBlock>
    {
        if self.is_empty()
        {
            return None;
        }
        // SAFETY: the source lock is held (contract).
        let head = unsafe { self.head() };
        // SAFETY: head is on this queue, whose lock is held, and no sleep-list lock is
        // (contract).
        unsafe { self.end_live_wait(head) }.then_some(head)
    }

    /// End the wait of the first thread on this queue that waits and was there when
    /// the event of `pass` came, take it off, and remove its deadline. The threads
    /// before it whose waits are over are taken off too, at most [`PAST_PER_HOLD`] in
    /// one call; those that somebody else is about to take off count with them. With
    /// [`Past::More`] the event goes on in another hold of the lock
    /// ([`pass::pause`]). `round` is the object's.
    ///
    /// The caller leaves a thread whose wait this ended its deposit and its result,
    /// and wakes it.
    ///
    /// # Safety
    /// The source lock is held, and no sleep-list lock.
    #[inline]
    pub(crate) unsafe fn end_next_wait(&mut self, pass: &mut Pass, round: &mut u32) -> Past
    {
        if self.is_empty()
        {
            return Past::Nobody;
        }
        // SAFETY: the contract is this callee's.
        unsafe { self.end_first_wait(pass, round) }
    }

    /// [`Self::end_next_wait`] on a queue that is not empty.
    ///
    /// # Safety
    /// As for [`Self::end_next_wait`], and a thread is on this queue.
    unsafe fn end_first_wait(&mut self, pass: &mut Pass, round: &mut u32) -> Past
    {
        // SAFETY: the source lock is held (contract).
        let head = unsafe { self.head() };
        // SAFETY: a queue links only live TCBs, and its lock is held.
        if pass.leaves(unsafe { (*head).wait_round }, *round)
        {
            return Past::Nobody;
        }
        // SAFETY: head is on this queue, whose lock is held, and no sleep-list lock is
        // (contract).
        if unsafe { self.end_live_wait(head) }
        {
            return Past::Ended(head);
        }
        // SAFETY: the contract is this callee's.
        unsafe { self.end_wait_past(pass, round) }
    }

    /// [`Self::end_next_wait`] on a queue whose first thread's wait is over.
    ///
    /// # Safety
    /// As for [`Self::end_next_wait`].
    #[cold]
    #[inline(never)]
    unsafe fn end_wait_past(&mut self, pass: &mut Pass, round: &mut u32) -> Past
    {
        let mut met = 0;
        // SAFETY: the source lock is held (contract).
        let mut at = unsafe { self.head() };
        while !at.is_null()
        {
            // SAFETY: a queue links only live TCBs, and its lock is held.
            if pass.leaves(unsafe { (*at).wait_round }, *round)
            {
                break;
            }
            if met == PAST_PER_HOLD
            {
                pass.goes_on(round);
                return Past::More;
            }
            // SAFETY: at is on this queue, whose lock is held.
            let next = unsafe { self.after(at) };
            // SAFETY: as above, and no sleep-list lock is held (contract).
            if unsafe { self.end_wait_of(at) }
            {
                return Past::Ended(at);
            }
            met = met.saturating_add(1);
            at = next;
        }
        Past::Nobody
    }

    /// End the wait of `tcb`, take it off, and remove its deadline; or, when its
    /// wait is over, take it off unless somebody else is about to. Returns whether
    /// this ended the wait: the caller then owes the thread its wake.
    ///
    /// # Safety
    /// `tcb` is on this queue; the source lock is held, and no sleep-list lock.
    #[inline]
    pub(crate) unsafe fn end_wait_of(&mut self, tcb: *mut ThreadControlBlock) -> bool
    {
        // SAFETY: the contract is this callee's.
        let ended = unsafe { self.end_live_wait(tcb) };
        if !ended
        {
            // SAFETY: tcb is on this queue, whose lock is held, and its wait is over.
            unsafe { self.pass_over(tcb) };
        }
        ended
    }

    /// End the wait of `tcb`, take it off, and remove its deadline. When its wait is
    /// over, return false and leave it where it is.
    ///
    /// # Safety
    /// As for [`Self::end_wait_of`].
    #[inline]
    unsafe fn end_live_wait(&mut self, tcb: *mut ThreadControlBlock) -> bool
    {
        // SAFETY: a queue links only live TCBs; the word is atomic.
        if !unsafe { (*tcb).wait.end_linked() }
        {
            return false;
        }
        // SAFETY: tcb is on this queue, whose lock is held.
        unsafe { self.unlink(tcb) };
        // SAFETY: this ended the wait of tcb, not woken yet; no sleep-list lock is
        // held (contract).
        unsafe { cancel_timed_entry(tcb) };
        true
    }

    /// Look at the threads that have been on this queue longest, at most `most` of
    /// them and only as far as `among` holds: end the waits of those that wait, give
    /// each to `release`, which leaves its result and wakes it, and take off those
    /// whose waits are over, unless somebody else is about to. Returns how many it
    /// looked at.
    ///
    /// # Safety
    /// The source lock is held, and no sleep-list lock.
    pub(crate) unsafe fn end_waits(
        &mut self,
        most: u32,
        among: impl Fn(&ThreadControlBlock) -> bool,
        mut release: impl FnMut(*mut ThreadControlBlock),
    ) -> u32
    {
        // SAFETY: the source lock is held (contract).
        let mut at = unsafe { self.head() };
        for met in 0..most
        {
            // SAFETY: a queue links only live TCBs, and its lock is held.
            if at.is_null() || !among(unsafe { &*at })
            {
                return met;
            }
            let tcb = at;
            // SAFETY: tcb is on this queue, whose lock is held.
            at = unsafe { self.after(tcb) };
            // SAFETY: as above, and no sleep-list lock is held (contract).
            if unsafe { self.end_wait_of(tcb) }
            {
                release(tcb);
            }
        }
        most
    }

    /// Take off `tcb`, whose wait is over, unless somebody else is about to.
    ///
    /// # Safety
    /// `tcb` is on this queue, and the source lock is held.
    #[cold]
    pub(crate) unsafe fn pass_over(&mut self, tcb: *mut ThreadControlBlock)
    {
        // SAFETY: a queue links only live TCBs; the word is atomic.
        let wait = unsafe { &(*tcb).wait };
        if wait.leave()
        {
            // SAFETY: tcb is on this queue, whose lock is held.
            unsafe { self.unlink(tcb) };
            wait.unlinked();
        }
    }

    /// Take the running thread `tcb` off, which this queue links and which goes on
    /// without its wait here: end that wait, unless the timer or a change of the
    /// thread's fault handler has ended it, and remove its deadline. The thread then
    /// finishes the wait ([`finish_wait`]), whose result means nothing, before it
    /// begins another.
    ///
    /// # Safety
    /// `tcb` is the running thread's TCB, on this queue, and has not committed the
    /// wait, so no event from outside but those two ends it; the source lock is held,
    /// and no sleep-list lock.
    pub(crate) unsafe fn take_back(&mut self, tcb: *mut ThreadControlBlock)
    {
        // SAFETY: tcb is on this queue, whose lock is held; no sleep-list lock is
        // (contract).
        if unsafe { self.end_wait_of(tcb) }
        {
            // The thread owes itself no wake.
            // SAFETY: a queue links only live TCBs; the word is atomic.
            unsafe { &(*tcb).wait }.settle();
        }
    }

    /// The newest thread, or null when empty.
    pub fn newest(&self) -> *mut ThreadControlBlock
    {
        self.tail
    }

    /// Whether `tcb` is on this queue. Reads only `tcb`'s tag.
    ///
    /// # Safety
    /// `tcb` is a valid TCB; the source lock is held.
    pub unsafe fn contains(&self, tcb: *const ThreadControlBlock) -> bool
    {
        // SAFETY: tcb valid per contract. The tag names this queue only while
        // tcb is on it, and only this queue's lock holders write that value.
        let tag = unsafe {
            (*tcb)
                .ipc_wait_queue
                .load(core::sync::atomic::Ordering::Relaxed)
        };
        core::ptr::eq(tag, self)
    }

    /// Remove `tcb` if it is on this queue; returns whether it was.
    ///
    /// # Safety
    /// `tcb` is a valid TCB; the source lock is held.
    pub unsafe fn remove(&mut self, tcb: *mut ThreadControlBlock) -> bool
    {
        // SAFETY: caller contract.
        if !unsafe { self.contains(tcb) }
        {
            return false;
        }
        // SAFETY: tcb is on this queue, under the held lock.
        unsafe { self.unlink(tcb) };
        true
    }

    /// Unlink `tcb` and clear its links and tag.
    ///
    /// # Safety
    /// `tcb` is on this queue; the source lock is held.
    unsafe fn unlink(&mut self, tcb: *mut ThreadControlBlock)
    {
        #[expect(
            clippy::multiple_unsafe_ops_per_block,
            reason = "every access is to the wait-queue links or tag of tcb or of a TCB on this \
                      queue, which the held source lock serialises"
        )]
        // SAFETY: tcb and its neighbours are live queued TCBs under the lock.
        unsafe {
            let next = (*tcb).ipc_wait_next.unwrap_or_default();
            if core::ptr::eq(next, tcb)
            {
                self.tail = core::ptr::null_mut();
            }
            else
            {
                let prev = (*tcb).ipc_wait_prev;
                (*prev).ipc_wait_next = Some(next);
                (*next).ipc_wait_prev = prev;
                if core::ptr::eq(tcb, self.tail)
                {
                    self.tail = prev;
                }
            }
            (*tcb).ipc_wait_next = None;
            (*tcb).ipc_wait_prev = core::ptr::null_mut();
            (*tcb)
                .ipc_wait_queue
                .store(core::ptr::null_mut(), core::sync::atomic::Ordering::Relaxed);
        }
    }
}

/// Remove the sleep-list entry of a wait the caller has ended, before its wake:
/// the thread may then begin another. A wait with no deadline, or one the timer
/// took off the list, has none to remove
/// (core/kernel/docs/thread-lifecycle-and-sleep.md § Sleep List Invariants,
/// invariant 7).
///
/// # Safety
/// `tcb` is a valid TCB whose wait the caller has ended by the exchange of its
/// word, and has not yet woken; no sleep-list lock is held.
#[inline]
pub(crate) unsafe fn cancel_timed_entry(tcb: *mut ThreadControlBlock)
{
    // SAFETY: tcb is valid per the caller contract.
    let deadline = unsafe {
        (*tcb)
            .sleep_deadline
            .load(core::sync::atomic::Ordering::Acquire)
    };
    if deadline != 0
    {
        // SAFETY: tcb is live, kept so by the wake the caller owes; a sleep-list
        // lock is a leaf and not held (contract).
        unsafe { crate::sched::sleep_list_remove(tcb) };
    }
}

/// List the running thread `tcb` in its CPU's sleep list with `deadline`, for the
/// wait it has begun and not yet committed
/// (core/kernel/docs/thread-lifecycle-and-sleep.md § Sleep List Invariants,
/// invariant 8). The timer can end the wait from here on. The list has no capacity
/// to exhaust. An event that ends the wait between the deadline's store and the
/// add clears the deadline, and leaves the thread unlisted.
///
/// A thread that publishes its name with no lock that keeps the events out cannot
/// call this after it: it stores the deadline with
/// [`crate::sched::arm_sleep_deadline`] before the publish, and lists itself after.
///
/// # Safety
/// `tcb` is the running caller, which has begun a wait, and no event can have ended
/// that wait yet: nothing names the thread for it, the lock of the object that links
/// it has been held since the link, or the server that has it is still owed the wake
/// by this thread. An event that ended it before this would find no deadline, and
/// the entry would outlive the wait. No scheduler or sleep-list lock is held.
pub(crate) unsafe fn arm_timed_park(tcb: *mut ThreadControlBlock, deadline: u64)
{
    // SAFETY: tcb is the running caller, and is in no sleep list (contract).
    unsafe { crate::sched::arm_sleep_deadline(tcb, deadline) };
    // SAFETY: tcb is the running thread's own live TCB; no sleep-list lock is
    // held (contract).
    let _ = unsafe { crate::sched::sleep_list_add(tcb) };
}

/// Threads that one hold of a source's lock goes past or releases: in an event
/// that meets waits that are over ([`pass`]) and in a multi-waiter drain
/// ([`drain_in_batches`]). A release costs an exchange of the wait word, a timed
/// wait's sleep-list removal, and a wake (the waiter's `sched_lock`, a run-queue
/// lock, and an IPI), and a source holds as many threads as wait on it, so this
/// CPU takes its pending interrupts between batches of this many.
pub(crate) const DRAIN_BATCH_WAITERS: u32 = 16;

/// Run a multi-waiter drain of a source whose lock the caller holds: call
/// `release_next` while `has_waiter` holds, each call releasing one waiter (taken off
/// a queue of the source with its wait ended, its result left, and woken under the
/// lock), or none when it finds no more, and between batches of
/// [`DRAIN_BATCH_WAITERS`] release the lock, open an
/// [`interrupt_window`](crate::cap::object::interrupt_window), and take the lock
/// again (core/kernel/docs/scheduling-internals.md § Lock Hierarchy rule 5, the
/// multi-waiter drain). No window opens before the first release or once `has_waiter`
/// is false.
///
/// The waiters not yet released stay queued and wait on while the lock is dropped, so
/// an event from outside may end a wait and take its thread off, and the drain never
/// meets it again; each released waiter is owed its wake, which keeps its TCB, and
/// gets it in the hold that took it off. The caller's `has_waiter` turns false after
/// a bounded number of releases, so the drain ends: no waiter joins a source that is
/// dying or unreceivable, whose queues only shrink, and a drain of a source that
/// waiters still join counts only those it must release
/// (`endpoint::cut_receives`).
///
/// # Safety
/// The caller holds `lock`, the source's lock, with the flags `*saved` its
/// `lock_raw` returned, holds no other lock, and runs where interrupts may be
/// taken; on return the lock is held, with its flags in `*saved`. The source
/// stays live until the drain returns, and `has_waiter` turns false whatever
/// joins its queues meanwhile. `has_waiter` and `release_next` run under the
/// lock, and `release_next` runs only after `has_waiter` held in the same hold.
pub(crate) unsafe fn drain_in_batches(
    lock: &crate::sync::Spinlock,
    saved: &mut u64,
    has_waiter: impl FnMut() -> bool,
    release_next: impl FnMut(),
)
{
    let between = || {
        // SAFETY: the lock is held with flags `*saved` (contract).
        unsafe { lock.unlock_raw(*saved) };
        crate::cap::object::interrupt_window();
        // SAFETY: the source is live (contract); paired with the caller's
        // unlock_raw of the flags returned in `*saved`.
        *saved = unsafe { lock.lock_raw() };
    };
    run_batches(has_waiter, release_next, between);
}

/// The batching of [`drain_in_batches`]: call `release_next` while
/// `has_waiter` holds, and `between` (the drain's lock release, window, and
/// retake) before each release that follows a full batch of
/// [`DRAIN_BATCH_WAITERS`], asking `has_waiter` again after it.
fn run_batches(
    mut has_waiter: impl FnMut() -> bool,
    mut release_next: impl FnMut(),
    mut between: impl FnMut(),
)
{
    let mut in_batch = 0u32;
    while has_waiter()
    {
        if in_batch == DRAIN_BATCH_WAITERS
        {
            in_batch = 0;
            between();
            continue;
        }
        release_next();
        in_batch = in_batch.saturating_add(1);
    }
}

/// Take one batch of emptying `queue` for the destruction of its source: look at the
/// [`DRAIN_BATCH_WAITERS`] threads that have been in it longest, end the waits of
/// those that wait, leave each [`WaitResult::Interrupted`], and wake it, and take off
/// those whose waits are over, all in the caller's hold of the source lock
/// (core/kernel/docs/scheduling-internals.md § Lock Hierarchy rule 5, the
/// multi-waiter drain). Returns whether a thread is left on the queue: one for the
/// next batch, or one that somebody else is about to take off, for which the caller
/// waits by its next batches.
///
/// # Safety
/// The caller holds the source lock that owns `queue`, and no other lock; the
/// source is dying, so no thread parks on it again.
pub(crate) unsafe fn interrupt_waiters_batch(queue: *mut WaitQueue) -> bool
{
    // SAFETY: the queue is live and its lock held (contract).
    let waiters = unsafe { &mut *queue };
    if waiters.is_empty()
    {
        return false;
    }
    let interrupt = |tcb| {
        // SAFETY: the queue gave tcb with its wait ended, and it is not woken yet.
        unsafe { crate::sched::thread::leave_result(tcb, WaitResult::Interrupted) };
        // SAFETY: tcb is a valid TCB, kept by the wake it is owed.
        let cpu = unsafe { crate::sched::select_target_cpu(tcb) };
        // SAFETY: as above, cpu came from select_target_cpu, and the lock order
        // source → sched_lock → run-queue lock allows the wake here.
        unsafe { crate::sched::enqueue_and_wake(tcb, cpu) };
    };
    // SAFETY: the source lock is held, and no sleep-list lock (contract).
    let _ = unsafe { waiters.end_waits(DRAIN_BATCH_WAITERS, |_| true, interrupt) };
    !waiters.is_empty()
}

/// Queue the running thread `caller` as the newest waiter of the object `at`, which
/// is in `round`, until `deadline` when that is not zero, and commit its wait `ipc`
/// ([`crate::sched::commit_wait`]). The caller of this drops the object's lock, goes
/// to `schedule()` and finishes the wait ([`finish_wait`]).
///
/// # Safety
/// `at` is live, the object `ipc` names, and its lock is held, with no other lock.
/// `caller` is the running thread's TCB, whose last wait it has finished.
pub(crate) unsafe fn wait_at(
    at: *mut source::SourceHeader,
    round: u32,
    caller: *mut ThreadControlBlock,
    ipc: IpcThreadState,
    deadline: u64,
)
{
    // SAFETY: caller is the running thread, which waits for nothing (contract).
    unsafe { crate::sched::thread::begin_wait(caller, Named::InQueue) };
    // SAFETY: at is live and its lock held (contract).
    let waiters = unsafe { &mut (*at).waiters };
    // SAFETY: caller is a valid TCB on no queue (contract).
    unsafe { waiters.push(caller, round) };
    if deadline != 0
    {
        // SAFETY: caller has begun its wait; no scheduler or sleep-list lock is
        // held (contract).
        unsafe { arm_timed_park(caller, deadline) };
    }
    // SAFETY: caller is the running thread and has begun the wait that this names.
    // With either answer it goes to schedule().
    let _ = unsafe { crate::sched::commit_wait(caller, ipc, at.cast()) };
}

/// Finish the last wait of the running thread `tcb`, which has come back from its
/// `schedule()`, and return its result. After this nothing names the thread for that
/// wait, and it may begin another.
///
/// Every wait that [`crate::sched::commit_wait`] committed ends with this one call.
///
/// # Safety
/// `tcb` is the running thread's TCB. Interrupts are masked, and no lock is held.
#[inline]
pub(crate) unsafe fn finish_wait(tcb: *mut ThreadControlBlock) -> WaitResult
{
    // SAFETY: tcb is valid (contract); the word is atomic.
    if !unsafe { (*tcb).wait.is_idle() }
    {
        // SAFETY: the contract is this callee's.
        unsafe { be_let_go(tcb) };
    }
    // SAFETY: tcb is the running thread's (contract).
    unsafe { crate::sched::thread::read_result(tcb) }
}

/// [`finish_wait`] of a thread that a queue or a server still names for its wait
/// that is over: it leaves the queue, or takes itself back from the server, and
/// waits for another CPU that is doing so.
///
/// # Safety
/// As for [`finish_wait`].
#[cold]
#[inline(never)]
unsafe fn be_let_go(tcb: *mut ThreadControlBlock)
{
    // SAFETY: tcb is valid (contract).
    let wait = unsafe { &(*tcb).wait };
    // SAFETY: as above.
    let sched_lock = unsafe { &(*tcb).sched_lock };
    // SAFETY: the caller holds no lock (contract); paired with the unlock below.
    let saved = unsafe { sched_lock.lock_raw() };
    // SAFETY: tcb is valid, and its sched_lock is held.
    let (ipc, object) = unsafe { crate::sched::thread::binding_of(tcb) };
    if wait.is_bound()
    {
        // SAFETY: the wait is over, and tcb's sched_lock is held; the thread's
        // commit wrote the binding.
        unsafe { endpoint::take_caller_back(tcb) };
    }
    // SAFETY: paired with the lock_raw above.
    unsafe { sched_lock.unlock_raw(saved) };
    if wait.leave()
    {
        // SAFETY: this marked tcb as leaving the queue of the object its binding
        // names; no lock is held.
        unsafe { leave_queue(tcb, ipc, object) };
    }
    if !wait.is_idle()
    {
        crate::sched::spin_site_enter(crate::sched::SPIN_SITE_WAIT_LET_GO);
        while !wait.is_idle()
        {
            crate::sync::spin_loop();
        }
        crate::sched::spin_site_exit();
    }
}

/// Take `tcb`, which the caller has marked as leaving, off the queue of
/// `blocked_on`, the object that its binding named with `ipc_state` when its wait
/// ended. The end of that object waits for this, so the object lives until this
/// drops its lock.
///
/// # Safety
/// `tcb` is a valid TCB, and the caller's exchange set the mark. The caller holds no
/// lock but a registry list's.
pub(crate) unsafe fn leave_queue(
    tcb: *mut ThreadControlBlock,
    ipc_state: IpcThreadState,
    blocked_on: *mut u8,
)
{
    // SAFETY: a queue of blocked_on links tcb, so it lives.
    let Some(lock) = (unsafe { source_lock_of(ipc_state, blocked_on) })
    else
    {
        debug_assert!(
            false,
            "leave_queue: a linked thread is bound as {ipc_state:?}"
        );
        return;
    };
    // SAFETY: as above: until tcb is off, which this does under the lock.
    let lock = unsafe { &*lock };
    // SAFETY: the caller holds no lock that orders after this one; paired below.
    let saved = unsafe { lock.lock_raw() };
    // SAFETY: tcb is valid, and the held lock is that of the object it is at.
    let linked = unsafe { unlink_waiter(tcb, ipc_state, blocked_on) };
    debug_assert!(linked, "leave_queue: no queue links the thread that leaves");
    // SAFETY: tcb is valid; its owner waits for this last touch.
    unsafe { &(*tcb).wait }.unlinked();
    // SAFETY: paired with the lock_raw above.
    unsafe { lock.unlock_raw(saved) };
}

/// Wait out every ticket taken on the lock of a source being freed. A wait set's
/// teardown takes one under the set's lock while its member names the source
/// ([`wait_set::wait_set_drop`]), so before the source's teardown vacates that
/// member, and waits for it with no lock held. The one acquisition this makes, after
/// the vacating, queues behind it, so the ticket is served, and released, before
/// this returns. The dealloc of every source kind, and of a wait set, calls it right
/// before the storage is freed.
///
/// # Safety
/// `lock` is the lock of a source whose teardown has drained it; the caller holds
/// no lock ordered after it.
pub(crate) unsafe fn wait_out_tickets(lock: &crate::sync::Spinlock)
{
    // SAFETY: the caller holds no lock ordered after this one (contract).
    unsafe { lock.wait_out() };
}

/// The lock of the source `blocked_on` points at, for the source-blocking
/// `ipc_state` that recorded it; `None` for any other state, whose binding
/// names no source.
///
/// # Safety
/// For a source-blocking `ipc_state`, `blocked_on` points at a live source's
/// state. Only the lock field's address is computed; nothing is read.
#[expect(
    clippy::cast_ptr_alignment,
    reason = "blocked_on_object stores a type-erased pointer to a source state, whose allocation \
              guarantees its alignment"
)]
pub(crate) unsafe fn source_lock_of(
    ipc_state: IpcThreadState,
    blocked_on: *mut u8,
) -> Option<*const crate::sync::Spinlock>
{
    ipc_state.waits_on_source().then(|| {
        // SAFETY: every source's state starts with its header, and blocked_on
        // points at a live one (contract).
        unsafe { &raw const (*blocked_on.cast::<source::SourceHeader>()).lock }
    })
}

/// Remove `tcb` from the queue of the source it is parked on, and republish
/// what the source derives from that queue. Returns whether it was there.
///
/// # Safety
/// `tcb` is a valid TCB. For a source-blocking `ipc_state`, `blocked_on` is
/// the live source that state names, and the caller holds its lock.
#[expect(
    clippy::cast_ptr_alignment,
    reason = "blocked_on_object stores a type-erased pointer to the source state ipc_state names, \
              whose allocation guarantees its alignment"
)]
pub(crate) unsafe fn unlink_waiter(
    tcb: *mut crate::sched::thread::ThreadControlBlock,
    ipc_state: IpcThreadState,
    blocked_on: *mut u8,
) -> bool
{
    match ipc_state
    {
        IpcThreadState::BlockedOnSend =>
        {
            // SAFETY: blocked_on is a live endpoint, its lock held (contract).
            let ep = unsafe { &mut *blocked_on.cast::<endpoint::EndpointState>() };
            // SAFETY: tcb is valid, and the held lock owns the queue.
            let unlinked = unsafe { ep.header.waiters.remove(tcb) };
            // SAFETY: ep.lock is held.
            unsafe { ep.refresh_send_ready() };
            unlinked
        }
        IpcThreadState::BlockedOnRecv =>
        {
            // SAFETY: as for BlockedOnSend.
            let recv = unsafe { &mut (*blocked_on.cast::<endpoint::EndpointState>()).recv };
            // The queue, or the parked-receiver slot, holds the receive.
            // SAFETY: tcb is valid, and the held lock owns the queue.
            unsafe { recv.remove(tcb) }
        }
        IpcThreadState::BlockedOnNotification =>
        {
            // SAFETY: blocked_on is a live notification, its lock held
            // (contract).
            let sig = unsafe { &mut *blocked_on.cast::<notification::NotificationState>() };
            // SAFETY: tcb is valid, and the held lock owns the queue.
            let unlinked = unsafe { sig.header.waiters.remove(tcb) };
            if unlinked
            {
                // Left set, the observer would keep every later send on the
                // slow path.
                sig.refresh_observer();
            }
            unlinked
        }
        IpcThreadState::BlockedOnEventQueue | IpcThreadState::BlockedOnWaitSet =>
        {
            // SAFETY: blocked_on is a live source, whose state starts with its
            // header, and its lock is held (contract).
            let waiters = unsafe { &mut (*blocked_on.cast::<source::SourceHeader>()).waiters };
            // SAFETY: tcb is valid, and the held lock owns the queue.
            unsafe { waiters.remove(tcb) }
        }
        IpcThreadState::None | IpcThreadState::BlockedOnReply | IpcThreadState::BlockedOnFault =>
        {
            false
        }
    }
}

pub mod endpoint;
pub mod event_queue;
pub mod fault;
pub mod interrupt_signals;
pub mod message;
pub mod notification;
pub(crate) mod pass;
pub mod recv_park;
pub mod source;
pub mod upcall;
pub mod wait_set;
#[cfg(test)]
mod wait_set_member_model;

#[cfg(test)]
mod tests
{
    use super::{DRAIN_BATCH_WAITERS, PAST_PER_HOLD, Pass, Past, WaitQueue};
    use crate::sched::thread::ThreadControlBlock;
    use crate::sched::wait_word::{Ender, Named};

    /// The TCBs and wait queues of one test, used only on the test's thread.
    /// Each TCB is a heap allocation whose pointer is taken once, from
    /// `Box::into_raw`, and freed only when the fixture drops, so every TCB a
    /// queue links stays valid and no reference to it is formed while a queue
    /// holds its pointer. A queue's address is stored in its TCBs' tags but
    /// only compared, never dereferenced, so the queues are held by value.
    /// With no other thread, every operation runs as under its source lock.
    /// The methods name TCBs and queues by index.
    struct Fixture
    {
        tcbs: Vec<*mut ThreadControlBlock>,
        queues: Vec<WaitQueue>,
    }

    impl Fixture
    {
        fn new(tcbs: usize, queues: usize) -> Self
        {
            Self {
                tcbs: (0..tcbs)
                    .map(|_| Box::into_raw(Box::new(make_tcb())))
                    .collect(),
                queues: (0..queues).map(|_| WaitQueue::new()).collect(),
            }
        }

        fn tcb(&self, t: usize) -> *mut ThreadControlBlock
        {
            self.tcbs[t]
        }

        /// The index of the TCB `p` points at, or `None` for null.
        fn index_of(&self, p: *mut ThreadControlBlock) -> Option<usize>
        {
            if p.is_null()
            {
                return None;
            }
            let i = self.tcbs.iter().position(|&t| core::ptr::eq(t, p));
            assert!(
                i.is_some(),
                "a queue returned a TCB the fixture does not own"
            );
            i
        }

        fn push(&mut self, q: usize, t: usize)
        {
            assert!(self.unlinked(t), "TCB {t} is already queued");
            let tcb = self.tcb(t);
            // SAFETY: tcb is a live TCB of the fixture, on no queue (asserted
            // above).
            unsafe { self.queues[q].push(tcb, 0) };
        }

        /// Have the first `over` TCBs of the fixture begin a wait on queue `q`
        /// and the timer end it, and then every other TCB begin one that lasts.
        fn wait_behind(&mut self, q: usize, over: usize)
        {
            for t in 0..self.tcbs.len()
            {
                // SAFETY: a live TCB of the fixture; the word is atomic.
                let word = unsafe { &(*self.tcb(t)).wait };
                word.arm(Named::InQueue);
                if t < over
                {
                    assert_eq!(word.end(Ender::Timer), Some(Named::InQueue));
                }
                self.push(q, t);
            }
        }

        /// How many of the fixture's TCBs queue `q` links.
        fn queued(&self, q: usize) -> usize
        {
            (0..self.tcbs.len())
                .filter(|&t| self.contains(q, t))
                .count()
        }

        fn pop(&mut self, q: usize) -> Option<usize>
        {
            // SAFETY: every TCB the queue links is a live TCB of the fixture.
            let head = unsafe { self.queues[q].pop() };
            self.index_of(head)
        }

        fn contains(&self, q: usize, t: usize) -> bool
        {
            let tcb = self.tcb(t);
            // SAFETY: tcb is a live TCB of the fixture.
            unsafe { self.queues[q].contains(tcb) }
        }

        fn remove(&mut self, q: usize, t: usize) -> bool
        {
            let tcb = self.tcb(t);
            // SAFETY: tcb is a live TCB of the fixture.
            unsafe { self.queues[q].remove(tcb) }
        }

        fn is_empty(&self, q: usize) -> bool
        {
            self.queues[q].is_empty()
        }

        fn unlinked(&self, t: usize) -> bool
        {
            let tcb = self.tcb(t);
            // SAFETY: tcb is a live TCB of the fixture, and no queue operation
            // runs while the shared reference lives.
            unlinked(unsafe { &*tcb })
        }
    }

    impl Drop for Fixture
    {
        fn drop(&mut self)
        {
            for &tcb in &self.tcbs
            {
                // SAFETY: tcb came from Box::into_raw in Fixture::new and is
                // freed only here, once; the queues, dropped after it, have no
                // destructor and never read a TCB again.

                drop(unsafe { Box::from_raw(tcb) });
            }
        }
    }

    fn make_tcb() -> ThreadControlBlock
    {
        // SAFETY: an all-zero TCB is a valid inert value for queue-link tests
        // (`ipc_wait_next` reads as None, the prev link and tag as null).
        unsafe { core::mem::zeroed() }
    }

    fn unlinked(t: &ThreadControlBlock) -> bool
    {
        t.ipc_wait_next.is_none()
            && t.ipc_wait_prev.is_null()
            && t.ipc_wait_queue
                .load(core::sync::atomic::Ordering::Relaxed)
                .is_null()
    }

    #[test]
    fn pops_in_push_order()
    {
        let mut f = Fixture::new(3, 1);
        assert!(f.is_empty(0));
        f.push(0, 0);
        f.push(0, 1);
        f.push(0, 2);
        assert_eq!(f.pop(0), Some(0));
        assert_eq!(f.pop(0), Some(1));
        assert_eq!(f.pop(0), Some(2));
        assert_eq!(f.pop(0), None);
        assert!(f.is_empty(0));
        assert!(f.unlinked(0) && f.unlinked(1) && f.unlinked(2));
    }

    #[test]
    fn remove_head_middle_and_tail()
    {
        for victim in 0..3
        {
            let mut f = Fixture::new(3, 1);
            for t in 0..3
            {
                f.push(0, t);
            }
            assert!(f.remove(0, victim));
            assert!(!f.contains(0, victim));
            assert!(f.unlinked(victim));
            for t in (0..3).filter(|&t| t != victim)
            {
                assert_eq!(f.pop(0), Some(t), "order after removing index {victim}");
            }
            assert!(f.is_empty(0));
        }
    }

    #[test]
    fn removing_the_only_waiter_empties_the_queue()
    {
        let mut f = Fixture::new(1, 1);
        f.push(0, 0);
        assert!(f.contains(0, 0));
        assert!(f.remove(0, 0));
        assert!(f.is_empty(0));
        assert_eq!(f.pop(0), None);
        assert!(f.unlinked(0));
    }

    #[test]
    fn remove_and_contains_of_a_stranger()
    {
        let mut f = Fixture::new(2, 1);
        assert!(!f.remove(0, 0));
        assert!(!f.contains(0, 0));
        f.push(0, 0);
        assert!(!f.remove(0, 1));
        assert!(!f.contains(0, 1));
        assert!(f.contains(0, 0));
        assert_eq!(f.pop(0), Some(0));
    }

    #[test]
    fn another_queues_waiter_is_left_alone()
    {
        let mut f = Fixture::new(2, 2);
        f.push(0, 0);
        f.push(1, 1);
        assert!(!f.contains(0, 1) && !f.contains(1, 0));
        assert!(!f.remove(0, 1));
        assert!(f.contains(1, 1));
        assert_eq!(f.pop(1), Some(1));
        assert!(!f.contains(1, 1));
        assert_eq!(f.pop(0), Some(0));
    }

    #[test]
    fn push_after_removals_keeps_order()
    {
        let mut f = Fixture::new(4, 1);
        f.push(0, 0);
        f.push(0, 1);
        f.push(0, 2);
        assert!(f.remove(0, 2));
        f.push(0, 3);
        assert!(f.remove(0, 0));
        f.push(0, 2);
        for t in [1, 3, 2]
        {
            assert_eq!(f.pop(0), Some(t));
        }
        assert!(f.is_empty(0));
    }

    #[test]
    fn head_is_the_longest_waiting()
    {
        let mut f = Fixture::new(2, 1);
        // SAFETY: the fixture's queue, under no other thread.
        assert!(unsafe { f.queues[0].head() }.is_null());
        f.push(0, 1);
        f.push(0, 0);
        // SAFETY: as above.
        assert_eq!(f.index_of(unsafe { f.queues[0].head() }), Some(1));
        assert_eq!(f.pop(0), Some(1));
        // SAFETY: as above.
        assert_eq!(f.index_of(unsafe { f.queues[0].head() }), Some(0));
    }

    // Defect guarded: an event that takes every thread whose wait is over off in
    // one hold, so that whoever queues many of them chooses how long the hold is
    // and interrupts are masked.
    #[test]
    fn one_hold_of_an_event_takes_off_a_fixed_number_of_waits_that_are_over()
    {
        let bound = usize::try_from(PAST_PER_HOLD).unwrap();
        let over = 3 * bound;
        let mut f = Fixture::new(over + 1, 1);
        f.wait_behind(0, over);
        let (mut pass, mut round) = (Pass::new(), 0);
        for hold in 1..=3
        {
            // SAFETY: the fixture's queue, under no other thread.
            let found = unsafe { f.queues[0].end_next_wait(&mut pass, &mut round) };
            assert_eq!(found, Past::More);
            assert_eq!(f.queued(0), over + 1 - hold * bound);
        }
        // SAFETY: as above.
        let found = unsafe { f.queues[0].end_next_wait(&mut pass, &mut round) };
        assert_eq!(found, Past::Ended(f.tcb(over)));
        assert!(f.is_empty(0));
    }

    // Defect guarded: the same of the end of the object.
    #[test]
    fn one_batch_of_an_objects_end_takes_off_a_fixed_number_of_waits_that_are_over()
    {
        let batch = usize::try_from(DRAIN_BATCH_WAITERS).unwrap();
        let mut f = Fixture::new(2 * batch + 1, 1);
        f.wait_behind(0, 2 * batch);
        let last = f.tcb(2 * batch);
        for left in [batch + 1, 1]
        {
            // SAFETY: the fixture's queue, under no other thread.
            let met = unsafe {
                f.queues[0].end_waits(
                    DRAIN_BATCH_WAITERS,
                    |_| true,
                    |_| {
                        panic!("a wait that is over was released");
                    },
                )
            };
            assert_eq!(met, DRAIN_BATCH_WAITERS);
            assert_eq!(f.queued(0), left);
        }
        let mut released = Vec::new();
        // SAFETY: as above.
        let met =
            unsafe { f.queues[0].end_waits(DRAIN_BATCH_WAITERS, |_| true, |t| released.push(t)) };
        assert_eq!((met, released), (1, vec![last]));
        assert!(f.is_empty(0));
    }

    // Defect guarded: a drain that drops its source lock between batches
    // must release each waiter still queued exactly once, in queue order,
    // never one a canceller removed while the lock was dropped, and must
    // open its windows only between full batches, none after the last.
    #[test]
    fn batched_drain_skips_waiters_removed_between_batches()
    {
        use core::cell::RefCell;
        const WAITERS: usize = 70;
        let batch = usize::try_from(super::DRAIN_BATCH_WAITERS).unwrap();
        let f = RefCell::new(Fixture::new(WAITERS, 1));
        for t in 0..WAITERS
        {
            f.borrow_mut().push(0, t);
        }
        let released = RefCell::new(Vec::new());
        let mut cancelled = Vec::new();
        let mut windows = 0;
        super::run_batches(
            || !f.borrow().is_empty(0),
            || {
                let t = f.borrow_mut().pop(0).expect("released from an empty queue");
                released.borrow_mut().push(t);
            },
            || {
                windows += 1;
                assert_eq!(
                    released.borrow().len(),
                    windows * batch,
                    "a window opened inside a batch"
                );
                // A canceller removes the next waiter and one further back
                // while the lock is dropped.
                let mut fx = f.borrow_mut();
                let next = fx.pop(0).expect("a window with no waiter left");
                assert!(fx.unlinked(next));
                cancelled.push(next);
                let back = next + 5;
                if back < WAITERS && fx.remove(0, back)
                {
                    cancelled.push(back);
                }
            },
        );
        let released = released.into_inner();
        let mut seen = [false; WAITERS];
        for &t in &released
        {
            assert!(!seen[t], "waiter {t} released twice");
            seen[t] = true;
            assert!(
                !cancelled.contains(&t),
                "a cancelled waiter {t} was released"
            );
        }
        assert!(
            released.windows(2).all(|w| w[0] < w[1]),
            "release out of queue order"
        );
        assert_eq!(released.len() + cancelled.len(), WAITERS);
        assert!(f.borrow().is_empty(0));
        assert!(windows > 0);
    }

    // Defect guarded: a drain of exactly one batch must open no window.
    #[test]
    fn one_full_batch_opens_no_window()
    {
        use core::cell::Cell;
        let batch = usize::try_from(super::DRAIN_BATCH_WAITERS).unwrap();
        let left = Cell::new(batch);
        let mut windows = 0;
        super::run_batches(
            || left.get() > 0,
            || left.set(left.get() - 1),
            || windows += 1,
        );
        assert_eq!(windows, 0);
        left.set(batch + 1);
        super::run_batches(
            || left.get() > 0,
            || left.set(left.get() - 1),
            || windows += 1,
        );
        assert_eq!(windows, 1);
    }
}
