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
//! An endpoint comes here with a reference, too, when a revoke, a move or a call
//! ended more receives on it than it wakes threads for itself: the reaper wakes the
//! others ([`wake_freed`](crate::ipc::endpoint::wake_freed)).
//!
//! A teardown whose own thread gave its CPU up in the middle of it is on another
//! list ([`hosted`](super::hosted)), which the reaper serves a step at a time
//! until that thread goes on with it.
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

#[cfg(not(test))]
use super::hosted::Rest;
use super::object::{CascadeStack, KernelObjectHeader, LastRef, ObjectType};
use crate::sync::BargingLock;

/// The ends of the queue. Both are null when it is empty. The link of the last
/// object names that object, so that a null link means that the object is on no
/// queue.
struct Ends
{
    head: Option<NonNull<KernelObjectHeader>>,
    tail: Option<NonNull<KernelObjectHeader>>,
}

/// What became of an object given to the queue.
#[must_use]
enum Given
{
    /// It is the only one: the reaper may be waiting.
    First,
    /// It is behind others.
    Queued,
    /// The endpoint was queued already, with a reference of its own, and the
    /// caller's is released: what the reaper does for the first does for both. The
    /// teardown of the endpoint when that reference was its last, the reaper
    /// having been quicker.
    Refused(Option<LastRef>),
}

/// The objects handed to the reaper and not yet taken by it, oldest first.
struct ReapQueue
{
    /// A leaf lock: nothing is taken under it.
    lock: BargingLock,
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
            lock: BargingLock::new(),
            ends: UnsafeCell::new(Ends {
                head: None,
                tail: None,
            }),
        }
    }

    /// Run `f` on the queue's ends under the lock.
    fn with<T>(&self, f: impl FnOnce(&mut Ends) -> T) -> T
    {
        // SAFETY: the lock is held, so this is the ends' only reference.
        self.lock.with(|| f(unsafe { &mut *self.ends.get() }))
    }

    /// Append the objects from `first` to `last`, linked to each other; returns
    /// whether the queue was empty.
    ///
    /// # Safety
    /// The lock is held. The objects are live, on no queue and on no other cascade
    /// stack, and nothing frees them before [`Self::take`] returns them. Their
    /// links are the queue's alone until then ([`CascadeStack::write_next`]).
    unsafe fn append(
        ends: &mut Ends,
        first: NonNull<KernelObjectHeader>,
        last: NonNull<KernelObjectHeader>,
    ) -> bool
    {
        // SAFETY: contract: the link is the queue's.
        unsafe { CascadeStack::write_next(last, Some(last)) };
        let before = ends.tail.replace(last);
        if let Some(before) = before
        {
            // SAFETY: on the queue, so live, and its link is the queue's, whose
            // lock is held.
            unsafe { CascadeStack::write_next(before, Some(first)) };
        }
        else
        {
            ends.head = Some(first);
        }
        before.is_none()
    }

    /// Append `obj`, unless it is an endpoint that is queued.
    ///
    /// # Safety
    /// As for [`Self::append`], but that `obj` can be an endpoint on this queue
    /// when the caller gives up a reference on it.
    unsafe fn push(&self, obj: NonNull<KernelObjectHeader>) -> Given
    {
        let given = self.with(|ends| {
            // Only an endpoint can be referenced, and so be here twice.
            // SAFETY: live (contract); its type is never written.
            if unsafe { obj.as_ref() }.obj_type == ObjectType::Endpoint
                // SAFETY: as above; the lock, which every writer of the link of an
                // endpoint that is referenced holds, is held.
                && unsafe { CascadeStack::read_next(obj) }.is_some()
            {
                return None;
            }
            // SAFETY: the lock is held; on no queue (above).
            Some(unsafe { Self::append(ends, obj, obj) })
        });
        match given
        {
            Some(true) => Given::First,
            Some(false) => Given::Queued,
            // SAFETY: a queued endpoint is referenced, and the caller gives up its
            // reference (contract).
            None => Given::Refused(unsafe { LastRef::release(obj) }),
        }
    }

    /// Append the objects of `stack`, from its top; returns whether the queue was
    /// empty and is not now.
    ///
    /// # Safety
    /// As for [`Self::append`], of each.
    unsafe fn push_all(&self, stack: CascadeStack) -> bool
    {
        let Some((top, bottom)) = stack.into_ends()
        else
        {
            return false;
        };
        // SAFETY: the lock is held; the stack is given up, whose objects are linked
        // from `top` to `bottom`.
        self.with(|ends| unsafe { Self::append(ends, top, bottom) })
    }

    /// Remove and return the oldest object, its link cleared.
    fn take(&self) -> Option<NonNull<KernelObjectHeader>>
    {
        self.with(|ends| {
            let first = ends.head?;
            // SAFETY: `first` is on the queue, so live, and its link is the
            // queue's, whose lock is held.
            ends.head = unsafe { CascadeStack::read_next(first) }.filter(|&next| next != first);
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
/// endpoint whose reference the caller gives up with it: one with no receiver
/// left ([`end_receives`](crate::ipc::endpoint::end_receives)), or one that owes
/// ended receivers their wakes. Such an endpoint can be queued already, for
/// another's reference, which then stands for both. Before the reaper first runs
/// the object waits on the queue.
///
/// # Safety
/// The caller gives up `obj`, whose link fields nobody else uses: it is on no
/// [`CascadeStack`] and, but for a referenced endpoint, on no queue, and, for an
/// object whose link is in its header, nobody reads its count. The reaper
/// dereferences it at any time from here on. No lock is held, and the caller runs
/// in kernel context with interrupts disabled or preemption disabled, or is the
/// idle thread.
#[cfg(not(test))]
pub unsafe fn hand_over(obj: NonNull<KernelObjectHeader>)
{
    // SAFETY: caller contract.
    match unsafe { QUEUE.push(obj) }
    {
        Given::First =>
        {
            // SAFETY: caller contract.
            unsafe { ring() };
        }
        // The queue was not empty, so whoever made it so rang, and the reaper
        // takes every object before it waits again.
        Given::Queued | Given::Refused(None) =>
        {}
        Given::Refused(Some(last)) =>
        {
            // SAFETY: caller contract.
            unsafe { last.teardown() };
        }
    }
}

/// Give the reaper what is left of a teardown, in the order in which it would
/// have gone on: the object it stands at, which the reaper begins again, then
/// those left unreferenced.
///
/// # Safety
/// As for [`hand_over`], of each object.
#[cfg(not(test))]
pub(super) unsafe fn hand_over_rest(rest: Rest)
{
    // SAFETY: caller contract.
    unsafe { hand_over(rest.place.object().0.cast()) };
    // SAFETY: caller contract.
    if unsafe { QUEUE.push_all(rest.stack) }
    {
        // The reaper took the first meanwhile and may have finished it.
        // SAFETY: caller contract.
        unsafe { ring() };
    }
}

/// Wake the reaper, which may have had nothing to do: its queue, the list of the
/// teardowns left to it ([`super::hosted`]) or the buried slots
/// ([`super::unfinished`]) were none.
///
/// The reaper alone waits at the bell, and no wait of it ends but by a ring, so
/// this never meets the waits that are over which a hold may go past only so many
/// of ([`crate::ipc::pass`]).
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
            unsafe { super::object::teardown::in_place(obj, between_steps) };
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
    use super::owed::{Batch, By};
    use super::unfinished;

    if !unfinished::any_buried()
    {
        return false;
    }
    let mut freed = [None; BURIED_STEP];
    let mut batch = Batch::new(By::Revoke, &mut freed);
    super::DERIVATION_LOCK.write_lock();
    // SAFETY: the lock is held.
    let _ = unsafe { unfinished::exhume(&mut batch, unfinished::all_burials()) };
    let owed = batch.end_hold();
    // SAFETY: no lock is held; the freed slots' references are the batch's.
    unsafe { owed.release() };
    true
}

/// Wait until [`ring`] has been called, or return at once when it has since the
/// last wait.
///
/// # Safety
/// As for [`run`], with no lock held.
#[cfg(not(test))]
unsafe fn wait_for_bell(tcb: *mut crate::sched::thread::ThreadControlBlock)
{
    // SAFETY: BELL is a static; `tcb` is the running thread; no lock is held.
    if unsafe { crate::ipc::notification::notification_wait(BELL.0.get(), tcb, 0) }.is_ok()
    {
        return;
    }
    // SAFETY: kernel context on this thread's stack with no lock held.
    unsafe { crate::sched::schedule(crate::sched::Requeue::IfRunnable) };
    // Nothing else ends this wait: no capability names the thread, and it is bound
    // to no object whose teardown would stop it.
    // SAFETY: tcb is the running thread again; no lock is held.
    let result = unsafe { crate::ipc::finish_wait(tcb) };
    debug_assert!(
        result == crate::sched::thread::WaitResult::Delivered,
        "reaper: its wait ended with {result:?}"
    );
    // SAFETY: the wait is finished, so the field is this thread's again.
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
                let given = unsafe { queue.push(model_header(raw)) };
                match given
                {
                    Given::First => assert_eq!(i, 0, "round {round}"),
                    Given::Queued => assert_ne!(i, 0, "round {round}"),
                    Given::Refused(_) => panic!("object {i} of round {round} is refused"),
                }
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

    // Guards: an endpoint handed over twice, whose second link cuts off the
    // objects behind it or closes the queue into a ring; a reference that came
    // with the second and is lost, or released twice; and one that is the last,
    // whose endpoint nobody frees.
    #[test]
    fn an_endpoint_that_is_queued_is_not_queued_again()
    {
        let types = [ObjectType::Endpoint, ObjectType::Thread];
        let count = |header: NonNull<KernelObjectHeader>| {
            // SAFETY: a live model; only its count is read.
            unsafe { (*header.as_ptr()).ref_count.load(Ordering::Relaxed) }
        };
        // The endpoint alone on the queue, so its link names itself, and with one
        // behind it.
        for behind in [false, true]
        {
            let objects = alloc_models(&types, &[3, 0]);
            let (endpoint, thread) = (model_header(objects[0]), model_header(objects[1]));
            let queue = ReapQueue::new();
            // SAFETY: live models, on no queue.
            assert!(matches!(unsafe { queue.push(endpoint) }, Given::First));
            if behind
            {
                // SAFETY: as above.
                assert!(matches!(unsafe { queue.push(thread) }, Given::Queued));
            }
            // SAFETY: a reference of this test's is given up with it.
            let again = unsafe { queue.push(endpoint) };
            assert!(matches!(again, Given::Refused(None)), "others are left");
            assert_eq!(count(endpoint), 2, "the second reference is released");
            assert_eq!(queue.take(), Some(endpoint));
            assert_eq!(queue.take(), behind.then_some(thread));
            assert_eq!(queue.take(), None);

            // Taken, it can be queued again.
            // SAFETY: on no queue again.
            assert!(matches!(unsafe { queue.push(endpoint) }, Given::First));
            // The reaper, played here, releases the queued reference before the
            // second is released.
            // SAFETY: a reference of this test's.
            assert!(unsafe { LastRef::release(endpoint) }.is_none());
            // SAFETY: as above.
            let last = unsafe { queue.push(endpoint) };
            assert!(matches!(last, Given::Refused(Some(_))), "it is the last");
            assert_eq!(queue.take(), Some(endpoint));
            free_models(objects);
        }
    }

    // Guards: a teardown given up with several objects unreferenced, of which the
    // queue loses some, takes them in another order, or keeps the last one's link
    // open, so that the next object handed over is lost.
    #[test]
    fn the_objects_of_a_stack_are_queued_from_its_top()
    {
        let types = [
            ObjectType::Notification,
            ObjectType::Endpoint,
            ObjectType::Memory,
            ObjectType::Thread,
            ObjectType::EventQueue,
        ];
        for stacked in 0..=3
        {
            let objects = alloc_models(&types, &[0; 5]);
            let header = |i: usize| model_header(objects[i]);
            for first in [false, true]
            {
                let queue = ReapQueue::new();
                let mut stack = CascadeStack::new();
                // A stack that was empty once before.
                // SAFETY: a live model that nothing else uses.
                unsafe { stack.push(header(4)) };
                assert_eq!(stack.pop(), Some(header(4)));
                for i in 0..stacked
                {
                    // SAFETY: as above.
                    unsafe { stack.push(header(i)) };
                }
                if first
                {
                    // SAFETY: as above.
                    let _ = unsafe { queue.push(header(3)) };
                }
                // SAFETY: the stack's objects are given up with it.
                let rings = unsafe { queue.push_all(stack) };
                assert_eq!(rings, stacked != 0 && !first);
                // SAFETY: as above.
                let _ = unsafe { queue.push(header(4)) };
                let taken: Vec<_> = core::iter::from_fn(|| queue.take()).collect();
                let mut expected: Vec<_> = first.then(|| header(3)).into_iter().collect();
                expected.extend((0..stacked).rev().map(header));
                expected.push(header(4));
                assert_eq!(taken, expected, "{stacked} on the stack");
            }
            free_models(objects);
        }
    }
}
