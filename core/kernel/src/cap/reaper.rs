// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/reaper.rs

//! The reaper: the kernel thread that tears down the objects no other thread
//! is to pay for.
//!
//! A thread that drops an object's last reference tears the object down
//! itself when the capability was its own, and gives it to the reaper when the
//! capability had been sent to it, or when it held the reference for a syscall
//! alone ([`release_freed`](super::object::release_freed),
//! [`LastRef::teardown`](super::object::LastRef::teardown)): how long a
//! teardown runs is the choice of whoever filled the object, which a server
//! that deletes what a client sent it is not to pay for. A thread bound to the
//! object it frees cannot free it at all, and gives it to the reaper too.
//!
//! One queue, first in, first out: the objects handed over by one thread are
//! torn down in the order it dropped them. It is linked through the objects
//! ([`CascadeStack`]'s links), so a push allocates nothing and cannot fail,
//! and the queue is bounded by the memory its objects occupy, which stays
//! charged to whoever funded them until the reaper frees it.
//!
//! The reaper runs in the fair class like any service's thread, on any CPU,
//! and gives up its CPU to a thread that outranks it between two batches of a
//! teardown (`sched::reaper_thread`).
//!
//! Design: [capability-internals.md](../../docs/capability-internals.md)
//! § Reaper.

use core::cell::UnsafeCell;
use core::ptr::NonNull;

use super::object::{CascadeStack, KernelObjectHeader};
use crate::sync::Spinlock;

/// The ends of the queue. Both are null when it is empty.
struct Ends
{
    head: Option<NonNull<KernelObjectHeader>>,
    tail: Option<NonNull<KernelObjectHeader>>,
}

/// The objects handed to the reaper and not yet taken by it, oldest first.
struct ReapQueue
{
    /// A leaf lock: nothing is taken under it.
    lock: Spinlock,
    ends: UnsafeCell<Ends>,
}

// SAFETY: `ends`, and the link of every object on the queue, are read and
// written only under `lock`.
unsafe impl Sync for ReapQueue {}

impl ReapQueue
{
    const fn new() -> Self
    {
        Self {
            lock: Spinlock::new(),
            ends: UnsafeCell::new(Ends {
                head: None,
                tail: None,
            }),
        }
    }

    /// Run `f` on the queue's ends under the lock.
    fn with<T>(&self, f: impl FnOnce(&mut Ends) -> T) -> T
    {
        // SAFETY: paired with the unlock_raw below; the lock is a leaf, which
        // no caller holds.
        let saved = unsafe { self.lock.lock_raw() };
        // SAFETY: the lock is held, so this is the ends' only reference.
        let out = f(unsafe { &mut *self.ends.get() });
        // SAFETY: `saved` is this hold's.
        unsafe { self.lock.unlock_raw(saved) };
        out
    }

    /// Append `obj`; returns whether the queue was empty.
    ///
    /// # Safety
    /// `obj` is a live object on no queue or cascade stack, which the caller
    /// gives up, and which nothing frees before [`Self::take`] returns it. Its
    /// link is the queue's alone until then
    /// ([`CascadeStack::write_next`]).
    unsafe fn push(&self, obj: NonNull<KernelObjectHeader>) -> bool
    {
        self.with(|ends| {
            // SAFETY: caller contract: the link is the queue's.
            unsafe { CascadeStack::write_next(obj, None) };
            let last = ends.tail.replace(obj);
            if let Some(last) = last
            {
                // SAFETY: `last` is on the queue, so live, and its link is the
                // queue's, whose lock is held.
                unsafe { CascadeStack::write_next(last, Some(obj)) };
            }
            else
            {
                ends.head = Some(obj);
            }
            last.is_none()
        })
    }

    /// Remove and return the oldest object, its link cleared.
    fn take(&self) -> Option<NonNull<KernelObjectHeader>>
    {
        self.with(|ends| {
            let first = ends.head?;
            // SAFETY: `first` is on the queue, so live, and its link is the
            // queue's, whose lock is held.
            ends.head = unsafe { CascadeStack::read_next(first) };
            if ends.head.is_none()
            {
                ends.tail = None;
            }
            // SAFETY: as above.
            unsafe { CascadeStack::write_next(first, None) };
            Some(first)
        })
    }
}

/// The kernel's one queue.
#[cfg(not(test))]
static QUEUE: ReapQueue = ReapQueue::new();

/// What the reaper waits on while its queue and its list are empty.
#[cfg(not(test))]
struct Bell(UnsafeCell<crate::ipc::notification::NotificationState>);

// SAFETY: the state is reached only through the notification operations, which
// serialise their accesses themselves.
#[cfg(not(test))]
unsafe impl Sync for Bell {}

#[cfg(not(test))]
static BELL: Bell = Bell(UnsafeCell::new(
    crate::ipc::notification::NotificationState::new(),
));

/// Give `obj` to the reaper, and wake it when it had nothing to do.
///
/// `obj` is an object at refcount 0, whose teardown the caller owns, or an
/// endpoint with no receiver left whose reference the caller gives up with it
/// ([`end_receives`](crate::ipc::endpoint::end_receives)). Before the reaper
/// first runs the object waits on the queue.
///
/// # Safety
/// The caller gives up `obj`, whose link fields nobody else uses: it is on no
/// queue and on no [`CascadeStack`], and, for an object whose link is in its
/// header, nobody reads its count. The reaper dereferences it at any time from
/// here on. No lock is held, and the caller runs in kernel context with
/// interrupts disabled or preemption disabled, or is the idle thread.
#[cfg(not(test))]
pub unsafe fn hand_over(obj: NonNull<KernelObjectHeader>)
{
    // SAFETY: caller contract.
    if !unsafe { QUEUE.push(obj) }
    {
        // The queue was not empty, so whoever made it so rang, and the reaper
        // takes every object before it waits again.
        return;
    }
    // SAFETY: caller contract.
    unsafe { ring() };
}

/// Wake the reaper, which may have had nothing to do: its queue, the list of the
/// teardowns left to it ([`super::hosted`]) or the buried slots
/// ([`super::unfinished`]) were none.
///
/// # Safety
/// No lock is held, and the caller runs in kernel context with interrupts
/// disabled or preemption disabled, or is the idle thread.
#[cfg(not(test))]
pub(crate) unsafe fn ring()
{
    // SAFETY: BELL is a static, live for ever; no lock is held (contract).
    let woken = unsafe { crate::ipc::notification::notification_send(BELL.0.get(), 1) };
    if let Some(reaper) = woken
    {
        // SAFETY: the claimed waiter, a valid TCB that is never freed; no lock
        // is held.
        let cpu = unsafe { crate::sched::select_target_cpu(reaper) };
        // SAFETY: as above; `cpu` came from select_target_cpu.
        unsafe { crate::sched::enqueue_and_wake(reaper, cpu) };
    }
}

/// The reaper's loop, run by its thread `tcb`: take each object from the queue
/// in turn and finish its teardown, take each teardown a delete left on by a step
/// ([`super::hosted`]), free the slots derives buried a few at a time
/// ([`super::unfinished`]), and wait when there is none of these.
///
/// They take turns, a step of the others between two steps of a queued object, so
/// that neither a long queue nor many unfinished deletes hold the rest back.
///
/// # Safety
/// `tcb` is the calling thread, the reaper's, on its own kernel stack with
/// interrupts disabled.
#[cfg(not(test))]
pub unsafe fn run(tcb: *mut crate::sched::thread::ThreadControlBlock) -> !
{
    loop
    {
        while let Some(obj) = QUEUE.take()
        {
            let between_steps = || {
                // SAFETY: the reaper's thread, no lock held.
                unsafe { step_left() };
            };
            // SAFETY: the reaper's thread, no lock held; `obj` came from the
            // queue.
            unsafe { super::object::reap(obj, between_steps) };
            between_steps();
        }
        // SAFETY: the reaper's thread, no lock held.
        if unsafe { step_left() }
        {
            continue;
        }
        // SAFETY: the calling thread, holding no lock.
        unsafe { wait_for_bell(tcb) };
    }
}

/// Take the first teardown on the list on by a step and free a few buried slots, if
/// there are any, and give up the CPU to a thread that outranks the reaper.
/// Returns whether there was either.
///
/// # Safety
/// As for [`run`], with no lock held.
#[cfg(not(test))]
unsafe fn step_left() -> bool
{
    // SAFETY: contract.
    let torn = unsafe { super::object::teardown::step_left() };
    // SAFETY: contract.
    let freed = unsafe { free_buried() };
    // A step's releases can have fired sole-reference observers, which this
    // thread, returning to no user mode, posts here.
    // SAFETY: the reaper's thread, no lock held.
    unsafe { super::sole_reference::drain() };
    super::object::interrupt_window();
    torn || freed
}

/// The buried slots the reaper frees in a step.
#[cfg(not(test))]
const BURIED_STEP: usize = 16;

/// Free the oldest buried slots, [`BURIED_STEP`] at most, and release their
/// references. Returns whether there were any.
///
/// # Safety
/// As for [`run`], with no lock held.
#[cfg(not(test))]
unsafe fn free_buried() -> bool
{
    use super::unfinished::{self, RELEASES};

    if !unfinished::any_buried()
    {
        return false;
    }
    let mut freed = [None; BURIED_STEP];
    let mut batch = super::derivation::Batch::new(&mut freed);
    // A revoke that waits for this release waits for a CPU that works on it.
    crate::percpu::preempt_disable();
    super::DERIVATION_LOCK.write_lock();
    // SAFETY: the lock is held.
    let _ = unsafe { unfinished::exhume(&mut batch, unfinished::all_burials()) };
    let own = RELEASES.begin();
    super::DERIVATION_LOCK.write_unlock();
    let mut drains = super::freed_ref::DrainRun::default();
    for freed in batch.freed()
    {
        // SAFETY: the freed slot's reference; no lock is held.
        unsafe { super::object::release_freed(drains.owed(freed.as_sent())) };
    }
    drop(own);
    crate::percpu::preempt_enable();
    true
}

/// Park until [`ring`] has been called, or return at once when it has since the
/// last wait.
///
/// # Safety
/// As for [`run`], with no lock held.
#[cfg(not(test))]
unsafe fn wait_for_bell(tcb: *mut crate::sched::thread::ThreadControlBlock)
{
    // SAFETY: the running thread, not yet claimable.
    unsafe { crate::sched::thread::open_park_episode(tcb) };
    // SAFETY: BELL is a static; `tcb` is the running thread; no lock is held.
    if unsafe { crate::ipc::notification::notification_wait(BELL.0.get(), tcb, 0) }.is_ok()
    {
        return;
    }
    // SAFETY: kernel context on this thread's stack with no lock held.
    unsafe { crate::sched::schedule(crate::sched::Requeue::IfRunnable) };
    // Nothing cancels this park: no capability names the thread, and it is
    // bound to no object whose teardown would stop it.
    // SAFETY: tcb is the running thread again.
    let cancel = unsafe { crate::sched::thread::consume_park_cancel(tcb) };
    debug_assert!(
        cancel == crate::sched::thread::ParkCancel::None,
        "reaper: its park was cancelled"
    );
    // SAFETY: the waker claimed the park before it linked the thread, so the
    // field is this thread's again.
    unsafe { (*tcb).wakeup_value = 0 };
}

#[cfg(test)]
mod tests
{
    use core::sync::atomic::Ordering;

    use super::*;
    use crate::cap::object::ObjectType;
    use crate::cap::object::tests::{alloc_models, free_models, model_header};

    // Guards: an object lost or taken twice, objects torn down in another order
    // than they were dropped in (init's address space before the pages it
    // maps), a push onto an emptied queue that nobody is told of, and a link
    // that writes over the count of an endpoint handed over with its reference.
    #[test]
    fn the_queue_gives_back_every_object_in_the_order_it_took_them()
    {
        let types = [
            ObjectType::Endpoint,
            ObjectType::Thread,
            ObjectType::CSpaceObj,
            ObjectType::AddressSpace,
            ObjectType::EventQueue,
            ObjectType::WaitSet,
            ObjectType::Notification,
            ObjectType::Endpoint,
        ];
        let refs = [3, 0, 0, 0, 0, 0, 0, 1];
        let objects = alloc_models(&types, &refs);
        let queue = ReapQueue::new();
        for round in 0..2
        {
            assert_eq!(queue.take(), None);
            for (i, &raw) in objects.iter().enumerate()
            {
                // SAFETY: a live model, on no queue.
                let was_empty = unsafe { queue.push(model_header(raw)) };
                assert_eq!(was_empty, i == 0, "push {i} of round {round}");
            }
            for (i, &raw) in objects.iter().enumerate()
            {
                let header = model_header(raw);
                if types[i] == ObjectType::Endpoint
                {
                    // SAFETY: a live model; only its count is read.
                    let count = unsafe { (*header.as_ptr()).ref_count.load(Ordering::Relaxed) };
                    assert_eq!(count, refs[i], "a queued endpoint keeps its count");
                }
                assert_eq!(queue.take(), Some(header), "take {i} of round {round}");
                // SAFETY: taken, so the queue no longer writes it.
                let count = unsafe { (*header.as_ptr()).ref_count.load(Ordering::Relaxed) };
                assert_eq!(count, refs[i], "the count is as it was");
            }
            assert_eq!(queue.take(), None);
        }
        free_models(objects);
    }
}
