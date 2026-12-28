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
//! - [`recv_park`]: an endpoint's receive queue and the per-CPU table of
//!   parked receivers through which a call prefers one parked on its CPU.
//!
//! This module also defines [`WaitQueue`], the FIFO of threads parked on an
//! endpoint, a notification, an event queue, or a wait set, the claims every
//! such source's waiters share ([`claim_waiter`], [`arm_timed_park`], and
//! [`interrupt_all_waiters`]), and the batching of the drains that release
//! every waiter of a source ([`drain_in_batches`]).

use crate::sched::thread::ThreadControlBlock;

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

    /// Append `tcb` at the tail.
    ///
    /// # Safety
    /// `tcb` is a valid TCB on no wait queue; the source lock is held.
    pub unsafe fn push(&mut self, tcb: *mut ThreadControlBlock)
    {
        #[expect(
            clippy::multiple_unsafe_ops_per_block,
            reason = "every access is to the wait-queue links or tag of tcb or of a TCB on this \
                      queue, which the held source lock serialises"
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

/// Claim `tcb`, just removed from a source's [`WaitQueue`] under the source
/// lock, for a wake that deposits `value`: pin it (`wake_in_flight`, cleared
/// by the caller's `enqueue_and_wake`), store `value` in `wakeup_value`, and
/// remove a timed waiter's sleep-list entry in the same critical section
/// (core/kernel/docs/thread-lifecycle-and-sleep.md § Sleep List Invariants,
/// invariant 7).
/// The removal from the queue is the episode claim; a cancelling claimer
/// stamps the park afterwards.
///
/// # Safety
/// The caller holds the source lock and has just removed `tcb`, a valid
/// parked TCB, from the source's queue.
#[cfg(not(test))]
pub(crate) unsafe fn claim_waiter(tcb: *mut ThreadControlBlock, value: u64)
{
    // SAFETY: tcb is valid and claimed per the caller contract.
    unsafe {
        (*tcb)
            .wake_in_flight
            .store(1, core::sync::atomic::Ordering::Release);
    }
    // SAFETY: tcb is valid and claimed per the caller contract, so this
    // claimant is the only writer of wakeup_value.
    unsafe { (*tcb).wakeup_value = value };
    // SAFETY: tcb's park episode was just claimed and has not woken; no
    // sleep-list lock is held (the source lock is not one).
    unsafe { cancel_timed_entry(tcb) };
}

/// Remove the sleep-list entry of a timed park whose episode the caller just
/// claimed, after the claim and before the wake; a park with no deadline (an
/// untimed one, or one the timer already popped) has none to remove
/// (core/kernel/docs/thread-lifecycle-and-sleep.md § Sleep List Invariants,
/// invariant 7).
///
/// # Safety
/// `tcb` is a valid TCB whose park episode the caller has just claimed (by a
/// removal from a source queue under the source lock, by a claim of a parked
/// receiver's slot record, or by a claim of the server's `reply_tcb`), and
/// has not yet woken; no sleep-list lock is held.
#[cfg(not(test))]
pub(crate) unsafe fn cancel_timed_entry(tcb: *mut ThreadControlBlock)
{
    // Acquire: a 0 the timer pop stored (Release) orders its snapshot of the
    // binding before the caller's later writes to it.
    // SAFETY: tcb is valid per the caller contract.
    let deadline = unsafe {
        (*tcb)
            .sleep_deadline
            .load(core::sync::atomic::Ordering::Acquire)
    };
    if deadline != 0
    {
        // SAFETY: tcb is live, kept so by the caller's claim; a sleep-list
        // lock is a leaf and not held (contract).
        unsafe { crate::sched::sleep_list_remove(tcb) };
    }
}

/// Arm the sleep-list entry of `tcb`'s just-committed timed park with
/// `deadline`, under the source lock that has held `tcb` queued since its push,
/// so no claim can have run yet (core/kernel/docs/thread-lifecycle-and-sleep.md
/// § Sleep List Invariants, invariant 8). The sleep list has no capacity to
/// exhaust, so the arm always lists the entry. `wait` names the wait in the
/// debug assertion.
///
/// # Safety
/// `tcb` is the running caller, committed `Blocked` on a source whose lock the
/// caller holds; no scheduler or sleep-list lock is held.
#[cfg(not(test))]
pub(crate) unsafe fn arm_timed_park(tcb: *mut ThreadControlBlock, deadline: u64, wait: &str)
{
    // SAFETY: tcb is the running caller per the contract, not yet claimable
    // (its source's lock is held).
    unsafe { crate::sched::arm_sleep_deadline(tcb, deadline) };
    // SAFETY: tcb is the running parker's own live TCB; no sleep-list lock is
    // held (contract).
    let added = unsafe { crate::sched::sleep_list_add(tcb) };
    // Every canceller clears the deadline only after claiming the waiter under
    // the source lock, which the caller holds with tcb still queued.
    debug_assert!(
        added.is_ok(),
        "{wait}: timed arm cancelled under the source lock"
    );
}

/// Waiters a multi-waiter drain ([`drain_in_batches`]) releases per hold of
/// the source lock. A release costs a claim, a timed park's sleep-list removal,
/// and a wake (the waiter's `sched_lock`, a run-queue lock, and an IPI), and a
/// source holds as many waiters as threads parked on it, so the drain takes
/// this CPU's pending interrupts between batches of this many waiters.
pub(crate) const DRAIN_BATCH_WAITERS: u32 = 16;

/// Run a multi-waiter drain of a source whose lock the caller holds: call
/// `release_next` while `has_waiter` holds, each call releasing one waiter, or
/// none when it finds the last one gone
/// (popped from a queue of the source, claimed, stamped, and woken under the
/// lock), and between batches of [`DRAIN_BATCH_WAITERS`] release the lock,
/// open an [`interrupt_window`](crate::cap::object::interrupt_window), and take
/// the lock again (core/kernel/docs/scheduling-internals.md § Lock Hierarchy
/// rule 5, the multi-waiter drain). No window opens before the first release
/// or once `has_waiter` is false.
///
/// The waiters not yet released stay queued and unclaimed while the lock is
/// dropped, so a canceller, a timed park's expiry, or the waiter's own dealloc
/// claims one by its usual removal under the lock, and the drain never meets
/// it again; each released waiter is pinned (`wake_in_flight`) and woken in
/// the hold that popped it. The caller's `has_waiter` turns false after a
/// bounded number of releases, so the drain ends: no waiter joins a source
/// that is dying or unreceivable, whose queues only shrink, and a drain of a
/// source that waiters still join counts only those it must release
/// (`endpoint::interrupt_receives`).
///
/// # Safety
/// The caller holds `lock`, the source's lock, with the flags `*saved` its
/// `lock_raw` returned, holds no other lock, and runs where interrupts may be
/// taken; on return the lock is held, with its flags in `*saved`. The source
/// stays live until the drain returns, and `has_waiter` turns false whatever
/// joins its queues meanwhile. `has_waiter` and `release_next` run under the
/// lock, and `release_next` runs only after `has_waiter` held in the same hold.
#[cfg(not(test))]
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

/// Empty `queue` for the destruction of its source: pop every waiter, claim it
/// ([`claim_waiter`], value 0), stamp its park `INTERRUPTED`, and wake it,
/// under the source lock `lock`, a batch at a time ([`drain_in_batches`]).
///
/// # Safety
/// As for [`drain_in_batches`]: the caller holds `lock`, the source lock that
/// owns `queue`, with flags `*saved`, and no other lock, where interrupts may
/// be taken; the source is dying, so no thread parks on it again.
#[cfg(not(test))]
pub(crate) unsafe fn interrupt_all_waiters(
    queue: *mut WaitQueue,
    lock: &crate::sync::Spinlock,
    saved: &mut u64,
)
{
    // SAFETY: the queue is live and its lock held while the drain calls this.
    let has_waiter = || !unsafe { (*queue).is_empty() };
    let release_next = || {
        // SAFETY: source lock held, and the queue not empty, while the drain
        // calls this.
        let waiters = unsafe { &mut *queue };
        // SAFETY: as above.
        let tcb = unsafe { waiters.pop() };
        // SAFETY: tcb was just popped under the held source lock, which is its
        // episode claim.
        unsafe { claim_waiter(tcb, 0) };
        // SAFETY: the pop under the source lock is the episode's exclusive
        // claim, and this is its one stamp.
        unsafe {
            crate::sched::thread::stamp_park_deposit(
                tcb,
                crate::sched::thread::PARK_DISPOSITION_INTERRUPTED,
            );
        }
        // SAFETY: tcb is a valid TCB, pinned by the claim's wake_in_flight.
        let cpu = unsafe { crate::sched::select_target_cpu(tcb) };
        // SAFETY: tcb is valid and claimed, cpu came from select_target_cpu,
        // and the lock order source → sched_lock → run-queue lock allows the
        // wake here.
        unsafe { crate::sched::enqueue_and_wake(tcb, cpu) };
    };
    // SAFETY: forwarded caller contract.
    unsafe { drain_in_batches(lock, saved, has_waiter, release_next) };
}

/// A parked thread's source lock held together with that thread's
/// `sched_lock`, as [`lock_bound_source`] returns them. [`Self::unlock`]
/// releases both.
#[cfg(not(test))]
pub(crate) struct BoundSource
{
    source_lock: *const crate::sync::Spinlock,
    source_saved: u64,
    tcb: *mut ThreadControlBlock,
    sched_saved: u64,
}

#[cfg(not(test))]
impl BoundSource
{
    /// Release the source lock, then the thread's `sched_lock`. The source
    /// lock's saved state is the disabled one, and the `sched_lock`'s the
    /// caller's own, whichever lock was taken first, so interrupts stay
    /// disabled until both are released.
    ///
    /// # Safety
    /// `self` came from [`lock_bound_source`], and both locks are still held.
    pub(crate) unsafe fn unlock(self)
    {
        // SAFETY: source_lock is the lock of a source that is not freed while
        // tcb's sched_lock is held, and both are held (caller contract).
        let source_lock = unsafe { &*self.source_lock };
        // SAFETY: the source lock is held; paired with its acquisition in
        // lock_bound_source or lock_bound_source_bounded.
        unsafe { source_lock.unlock_raw(self.source_saved) };
        // SAFETY: tcb is a valid TCB whose sched_lock is held (caller
        // contract).
        let sched_lock = unsafe { &(*self.tcb).sched_lock };
        // SAFETY: sched_lock is held; its saved state is the caller's, from the
        // first lock_raw in lock_bound_source or lock_bound_source_bounded.
        unsafe { sched_lock.unlock_raw(self.sched_saved) };
    }
}

/// Lock the IPC source that `tcb`'s park binding names, provided the binding
/// is still `(ipc_state, blocked_on)` — and, with `park_seq`, still that
/// park. Returns the source lock and `tcb`'s `sched_lock` held, or `None`,
/// holding none, when the binding no longer matches: the park was claimed or
/// ended, and its claimant owns the binding's retirement.
///
/// The binding is the only path a canceller or a dying thread's drain has to
/// the source, and nothing pins the source through it. A binding observed
/// under the bound thread's `sched_lock` names a source that is not yet freed,
/// for as long as that lock is held: a source's teardown claims each queued
/// waiter in its drain, and the claim's `enqueue_and_wake` nulls the binding
/// under the waiter's `sched_lock` before the source is freed; and a waker
/// that claimed the thread and released the source lock before its
/// `enqueue_and_wake` keeps the source alive until that wake nulls the
/// binding — a syscall through its pin ([`crate::syscall::PinnedCap`]),
/// `waitset_notify` through
/// the notifying source's lock that the wait set's teardown must take, and a
/// canceller or a drain through the `sched_lock` it holds across its claim
/// and its binding clear (the sleep timer's expiry of a timed IPC park is such
/// a canceller, `syscall::thread::cancel_for_timeout`, which comes here for
/// the expiry each tick's retry round waits for), and a receive's
/// refused reply rebind (`endpoint::bind_next_sender`) through
/// the same hold (`sched::commit_reply_rebind_under_local_lock`), device IRQ
/// delivery through the reference its binding holds on the Notification, which
/// an unbind or a rebind releases only once it has waited the delivery out
/// (`irq::unregister`, `irq::register`), fault delivery through its pin
/// on the endpoint (`ipc::fault::fault_dispatch`), the death post through
/// the observer binding's reference on its `EventQueue`, and the kernel log's
/// reader signal through `klog`'s `BINDING_LOCK`, held across its wake, which
/// the Notification's deallocation and a rebind take before the free
/// (`klog::forget_notification`).
///
/// The source lock orders before the `sched_lock`
/// (core/kernel/docs/scheduling-internals.md § Lock Hierarchy), so it is never
/// waited for under it: under the `sched_lock` that observed the binding,
/// this takes a ticket on the source lock ([`Spinlock::take_ticket`], which
/// never waits). A ticket served at once holds both locks. Otherwise the
/// `sched_lock` is released, interrupts staying disabled, the ticket is
/// waited for with no other lock held, so a holder ahead of it that wants
/// `tcb`'s `sched_lock` (a drain's or a waker's `enqueue_and_wake`) finds it
/// free, and the `sched_lock` is then taken under the source lock, in the
/// canonical order, and the binding read again. The source stays allocated
/// while the ticket waits with no `sched_lock` held: the ticket was taken
/// before the binding's nulling, which comes before the source's free, and
/// every source's free first waits out the tickets on its lock
/// ([`wait_out_bound_tickets`]), so the ticket is served, and released here,
/// before the storage goes.
///
/// No pass repeats. The wait is the ticket queue's: at most one holder per
/// other CPU ahead of the ticket, each one hold of the source lock, whose
/// length the source's own paths bound (a drain releases it between batches),
/// plus the two `sched_lock` holds, with interrupts disabled throughout, as
/// for any acquisition of the source lock. A source that callers keep busy
/// does not defer it past the holders queued when it took its ticket.
///
/// `ipc_state` must be a source-blocking state: `BlockedOnSend` or
/// `BlockedOnRecv` (an `EndpointState`), `BlockedOnNotification`,
/// `BlockedOnEventQueue`, or `BlockedOnWaitSet`; any other returns `None`.
///
/// [`Spinlock::take_ticket`]: crate::sync::Spinlock::take_ticket
///
/// # Safety
/// `tcb` must be a valid TCB. The caller must hold no IPC source lock, no
/// `sched_lock`, no per-CPU scheduler lock, and no sleep-list lock; it MAY
/// hold a registry list lock, which orders before all of them.
#[cfg(not(test))]
pub(crate) unsafe fn lock_bound_source(
    tcb: *mut ThreadControlBlock,
    ipc_state: crate::sched::thread::IpcThreadState,
    blocked_on: *mut u8,
    park_seq: Option<u32>,
) -> Option<BoundSource>
{
    if blocked_on.is_null()
    {
        return None;
    }
    // SAFETY: tcb is valid (contract).
    let sched_lock = unsafe { &(*tcb).sched_lock };
    // SAFETY: the caller holds no sched_lock or scheduler lock (contract);
    // the flags go to an unlock_raw on every path, or to the returned
    // BoundSource.
    let sched_saved = unsafe { sched_lock.lock_raw() };
    // SAFETY: tcb is valid and its sched_lock is held.
    let source_lock = unsafe { bound_source_lock(tcb, ipc_state, blocked_on, park_seq) };
    let Some(source_lock) = source_lock
    else
    {
        // SAFETY: paired with the lock_raw above.
        unsafe { sched_lock.unlock_raw(sched_saved) };
        return None;
    };
    // SAFETY: the binding names the source under the held sched_lock, so the
    // source is not yet freed (see above).
    let source = unsafe { &*source_lock };
    // SAFETY: the ticket is waited for on every path below and the lock
    // released, by this function or by the returned BoundSource.
    let ticket = unsafe { source.take_ticket() };
    if source.ticket_served(&ticket)
    {
        // SAFETY: the ticket came from take_ticket on this lock, with
        // interrupts disabled since, and is served, so this returns at once;
        // its flags go to the returned BoundSource.
        let source_saved = unsafe { source.wait_ticket(ticket) };
        return Some(BoundSource {
            source_lock,
            source_saved,
            tcb,
            sched_saved,
        });
    }
    // Queued behind another holder: wait with the sched_lock released, so a
    // holder ahead that wants it can finish. Interrupts stay disabled, as the
    // queued ticket needs; the caller's flags are restored by the last
    // release below or by the returned BoundSource.
    // SAFETY: the sched_lock is held; its flags, sched_saved, are restored by
    // a later unlock_raw.
    unsafe { sched_lock.release_lock_only() };
    // SAFETY: the ticket came from take_ticket on this lock, interrupts have
    // stayed disabled, and the source stays allocated until the ticket is
    // served and released (wait_out_bound_tickets, see above). The flags it
    // returns are the disabled state the ticket saved.
    let source_saved = unsafe { source.wait_ticket(ticket) };
    // The canonical order, source → sched_lock. Its flags are the disabled
    // state too: the caller's, sched_saved, are restored by the last release,
    // the sched_lock's, here or in BoundSource::unlock.
    // SAFETY: interrupts stay disabled until the release that restores
    // sched_saved.
    let _ = unsafe { sched_lock.lock_raw() };
    // The binding is read again: while the ticket waited, a waker or another
    // canceller may have claimed the park, and the thread parked anew.
    // SAFETY: tcb is valid and its sched_lock is held.
    let still = unsafe { bound_source_lock(tcb, ipc_state, blocked_on, park_seq) };
    if still.is_some()
    {
        return Some(BoundSource {
            source_lock,
            source_saved,
            tcb,
            sched_saved,
        });
    }
    // SAFETY: the sched_lock is held; interrupts stay disabled.
    unsafe { sched_lock.unlock_raw(source_saved) };
    // SAFETY: the ticket's hold, released with the caller's flags. The source
    // is still allocated: its free waits this hold out.
    unsafe { source.unlock_raw(sched_saved) };
    None
}

/// The lock of the source `tcb`'s park binding names, when the binding is
/// still `(ipc_state, blocked_on)` and, with `park_seq`, still that park;
/// `None` otherwise, or for a state that blocks on no source.
///
/// # Safety
/// `tcb` must be a valid TCB whose `sched_lock` the caller holds.
#[cfg(not(test))]
unsafe fn bound_source_lock(
    tcb: *mut ThreadControlBlock,
    ipc_state: crate::sched::thread::IpcThreadState,
    blocked_on: *mut u8,
    park_seq: Option<u32>,
) -> Option<*const crate::sync::Spinlock>
{
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every access reads a park-binding field of tcb, which the held sched_lock \
                  serialises"
    )]
    // SAFETY: the binding pair and park_seq are read under sched_lock, which
    // serialises their writers.
    let bound = unsafe {
        (*tcb).ipc_state == ipc_state
            && core::ptr::eq((*tcb).blocked_on_object, blocked_on)
            && park_seq.is_none_or(|seq| {
                (*tcb).park_seq.load(core::sync::atomic::Ordering::Relaxed) == seq
            })
    };
    if !bound
    {
        return None;
    }
    // SAFETY: the binding names blocked_on under the held sched_lock, so the
    // source is not yet freed (lock_bound_source).
    unsafe { source_lock_of(ipc_state, blocked_on) }
}

/// Wait out every ticket taken on the lock of a source being freed: the
/// tickets [`lock_bound_source`] took under the `sched_lock` of a thread
/// whose binding named the source, and waits for with no lock held. Each
/// was taken before that binding's nulling, and every binding to the source
/// is null by the time its teardown has drained it, so the one acquisition
/// this makes after the drain is queued behind each of them, and they are
/// served, and released, before it returns. A wait set's teardown takes such
/// a ticket too, under the set's lock while its member names the source
/// ([`wait_set::wait_set_drop`]), so before the source's teardown vacates
/// that member, and this acquisition, after the vacating, queues behind it.
/// The dealloc of every source kind, and of a wait set, calls it right before
/// the storage is freed.
///
/// # Safety
/// `lock` is the lock of a source whose teardown has drained it, so no
/// binding names it; the caller holds no lock ordered after it.
#[cfg(not(test))]
pub(crate) unsafe fn wait_out_bound_tickets(lock: &crate::sync::Spinlock)
{
    // SAFETY: the caller holds no lock ordered after this one (contract).
    unsafe { lock.wait_out() };
}

/// What [`lock_bound_source_bounded`] found.
#[cfg(not(test))]
pub(crate) enum BoundLock
{
    /// The binding still names the park, and both locks are held.
    Held(BoundSource),
    /// The binding no longer names the park; no lock is held. The park was
    /// claimed or ended, and its claimant owns the binding's retirement.
    Unbound,
    /// The source lock was contended on every try; no lock is held, and the
    /// binding named the park at the last try.
    Contended,
}

/// [`lock_bound_source`] with at most `tries` try-locks of the source in
/// place of its ticket, for a caller that must not queue behind the source's
/// holders: the sleep-list timer's expiry
/// (`syscall::thread::cancel_for_timeout`), which runs in interrupt context
/// on every CPU's tick and carries a contended expiry to a later tick. Each
/// tick queues behind one source's holders at most once, for the expiry it
/// has carried longest, through [`lock_bound_source`]. Each
/// try re-reads the binding under `tcb`'s `sched_lock` and try-locks the
/// source under it; a try-lock succeeds only while no ticket on the source is
/// outstanding, so on contention both locks are dropped and the next try
/// repeats. `tries` is at least 1.
///
/// # Safety
/// As for [`lock_bound_source`].
#[cfg(not(test))]
pub(crate) unsafe fn lock_bound_source_bounded(
    tcb: *mut ThreadControlBlock,
    ipc_state: crate::sched::thread::IpcThreadState,
    blocked_on: *mut u8,
    park_seq: Option<u32>,
    tries: u32,
) -> BoundLock
{
    debug_assert!(tries >= 1, "lock_bound_source_bounded: no try");
    if blocked_on.is_null()
    {
        return BoundLock::Unbound;
    }
    for left in (0..tries).rev()
    {
        // SAFETY: tcb is valid (contract).
        let sched_lock = unsafe { &(*tcb).sched_lock };
        // SAFETY: lock_raw is paired with an unlock_raw on every path, or
        // handed to the returned BoundSource.
        let sched_saved = unsafe { sched_lock.lock_raw() };
        // SAFETY: tcb is valid and its sched_lock is held.
        let source_lock = unsafe { bound_source_lock(tcb, ipc_state, blocked_on, park_seq) };
        let Some(source_lock) = source_lock
        else
        {
            // SAFETY: paired with the lock_raw above.
            unsafe { sched_lock.unlock_raw(sched_saved) };
            return BoundLock::Unbound;
        };
        // SAFETY: source_lock is the live source's lock (bound, above).
        let source_lock_ref = unsafe { &*source_lock };
        // SAFETY: on Some, the saved flags go to the returned BoundSource,
        // whose unlock passes them to unlock_raw.
        if let Some(source_saved) = unsafe { source_lock_ref.try_lock_raw() }
        {
            return BoundLock::Held(BoundSource {
                source_lock,
                source_saved,
                tcb,
                sched_saved,
            });
        }
        // Contended: back off with neither lock held, so a holder of the
        // source lock that needs this thread's sched_lock can finish.
        // SAFETY: paired with the lock_raw above.
        unsafe { sched_lock.unlock_raw(sched_saved) };
        if left == 0
        {
            break;
        }
        for _ in 0..64
        {
            core::hint::spin_loop();
        }
    }
    BoundLock::Contended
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
#[cfg(not(test))]
pub(crate) unsafe fn source_lock_of(
    ipc_state: crate::sched::thread::IpcThreadState,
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
/// what the source derives from that queue. Returns whether it was there: for a
/// canceller the claim of the wait, and `false` when a waker or another
/// canceller claimed it first.
///
/// # Safety
/// `tcb` is a valid TCB. For a source-blocking `ipc_state`, `blocked_on` is
/// the live source that state names, and the caller holds its lock.
#[expect(
    clippy::cast_ptr_alignment,
    reason = "blocked_on_object stores a type-erased pointer to the source state ipc_state names, \
              whose allocation guarantees its alignment"
)]
#[cfg(not(test))]
pub(crate) unsafe fn unlink_waiter(
    tcb: *mut crate::sched::thread::ThreadControlBlock,
    ipc_state: crate::sched::thread::IpcThreadState,
    blocked_on: *mut u8,
) -> bool
{
    use crate::sched::thread::IpcThreadState;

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

#[cfg(test)]
mod bound_source_model;
pub mod endpoint;
pub mod event_queue;
pub mod fault;
pub mod message;
pub mod notification;
pub mod recv_park;
pub mod source;
pub mod upcall;
pub mod wait_set;
#[cfg(test)]
mod wait_set_member_model;

#[cfg(test)]
mod tests
{
    use super::WaitQueue;
    use crate::sched::thread::ThreadControlBlock;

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
            unsafe { self.queues[q].push(tcb) };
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
