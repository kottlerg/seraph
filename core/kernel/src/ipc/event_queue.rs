// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/ipc/event_queue.rs

//! Event queue IPC — ordered, non-coalescing ring buffer.
//!
//! An event queue holds a fixed-capacity ring of two-word entries
//! ([`EventEntry`]: a payload word and a tag word). Senders append entries
//! (non-blocking; `QueueFull` if full). Receivers dequeue in
//! FIFO order, blocking if empty; blocked receivers queue in arrival order
//! ([`WaitQueue`](crate::ipc::WaitQueue)) and each post wakes the head.
//!
//! # Capacity
//! The ring has `capacity + 1` slots internally; full and empty are detected
//! from `count`, not the index gap. The user-visible capacity is the value
//! passed to `SYS_CAP_CREATE`.
//!
//! # Thread safety
//! All operations serialise internally on `eq.lock`; callers must not hold it.

#[cfg(not(test))]
use super::source::Source;
use super::source::{LevelWidth, SourceHeader, SourceShape, WaitSetLink, WaitSource};
use crate::sched::thread::{IpcThreadState, ThreadControlBlock};

// ── EventEntry ────────────────────────────────────────────────────────────────

/// One event-queue entry: the two words `SYS_EVENT_POST` takes and
/// `SYS_EVENT_RECV` returns (core/kernel/docs/syscalls.md § `SYS_EVENT_POST`).
/// A death event carries the exit reason in `payload` and the observer's
/// correlator in `tag`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct EventEntry
{
    /// First word: returned in the secondary return register.
    pub payload: u64,
    /// Second word: returned in the tertiary return register.
    pub tag: u64,
}

// ── ObserverNode ──────────────────────────────────────────────────────────────

/// One node of an event queue's observer pool: a [`DeathObserver`], and the
/// object and group links of a sole-reference binding.
///
/// A death binding (`SYS_CAP_BIND_DEATH`) uses the `death` prefix alone. A
/// sole-reference binding (`SYS_CAP_BIND_SOLE_REFERENCE`) names its object in
/// `object` and links into the sole-reference table: the object's first node
/// on its bucket's chain through `death.next`, the object's other nodes off
/// that one through `group` ([`crate::cap::sole_reference`]). Every
/// `DeathObserver` a pool hands out is the prefix of one of these
/// (`#[repr(C)]`, offset 0), so a pool pointer casts to the node and back.
/// `object` and `group` are bare fields owned, like the prefix's link, by the
/// lock of the list holding the node: the queue's `lock` on its free list
/// (where both are null), the sole-reference table's lock on a table chain
/// (the bare-field exception of docs/coding-standards.md § Concurrency).
///
/// [`DeathObserver`]: crate::sched::thread::DeathObserver
#[repr(C)]
pub struct ObserverNode
{
    /// The link, the queue, and the correlator every binding uses.
    pub death: crate::sched::thread::DeathObserver,
    /// The object a sole-reference binding observes; null on the free list and
    /// in a death binding.
    pub object: *const crate::cap::object::KernelObjectHeader,
    /// The next node of the same object's group in the sole-reference table;
    /// null at the end, on the free list, and in a death binding.
    pub group: *mut ObserverNode,
}

// SAFETY: the node's fields are written only on no list or under the lock of
// the list holding it (see the type's rustdoc), and its `eq` is dereferenced
// only while the binding's reference keeps the queue live.
unsafe impl Send for ObserverNode {}
// SAFETY: same rationale as `Send`.
unsafe impl Sync for ObserverNode {}

// ── EventQueueState ───────────────────────────────────────────────────────────

/// Kernel state backing an `EventQueue` capability.
///
/// The ring buffer body lives inline in the same retype slot — directly
/// after this struct, at `cap::retype::EVENT_QUEUE_RING_OFFSET` — followed by
/// the queue's observer node pool (the slot size comes from
/// `cap::retype::event_queue_dispatch(capacity, observers)`). `capacity` is the
/// user-visible max entry count; the ring has `capacity + 1` slots, and full
/// and empty are detected from `count`. The ring
/// pointer is set at construction by `EventQueueState::new` and remains
/// stable for the lifetime of the cap; reclaim is uniform with the rest
/// of the slot via `retype_free` against the source `Memory` cap. `lock`
/// serialises every non-atomic field that changes after construction (the
/// bare-field exception of docs/coding-standards.md § Concurrency).
#[repr(C)]
pub struct EventQueueState
{
    /// The lock, which serialises post and receive across CPUs, and the
    /// threads blocked waiting for an entry.
    pub header: SourceHeader,
    /// Raw pointer to the inline ring buffer of `capacity + 1`
    /// [`EventEntry`] slots. Owned by the surrounding retype slot, not by this struct;
    /// no separate free is required at drop.
    pub ring: *mut EventEntry,
    /// User-visible capacity (max concurrent entries). `u32` holds it and the
    /// `count`, `write_idx` and `read_idx` it bounds: `event_queue_capacity` in
    /// `syscall::create`, which reads the size argument of `SYS_CAP_CREATE`,
    /// refuses a capacity above `EVENT_QUEUE_MAX_CAPACITY`.
    pub capacity: u32,
    /// Current number of entries in the ring: the lockless readiness signal that
    /// `Source::is_ready` reads, mutated only under `lock` with Release
    /// ordering (core/kernel/docs/ipc-internals.md § Wait Path). Mirrors
    /// `NotificationState::bits`.
    pub count: core::sync::atomic::AtomicU32,
    /// Write index into `ring` (next slot to write).
    pub write_idx: u32,
    /// Read index into `ring` (next slot to read).
    pub read_idx: u32,
    /// Free observer nodes ([`ObserverNode`]), linked through their
    /// `DeathObserver` prefix's `next`; null when every node is bound or the
    /// queue has none. Protected by `lock`.
    pub observer_free: *mut crate::sched::thread::DeathObserver,
    /// Number of observer nodes the queue was created with, inline after
    /// the ring. Fixed at construction; the reclaim path sizes the slot by it.
    pub observer_count: u32,
    /// The queue's registration with a wait set.
    pub link: WaitSetLink,
}

#[expect(
    clippy::non_send_fields_in_send_ty,
    reason = "the fields that are not `Send` are read and written only under the queue's `lock`"
)]
// SAFETY: every field except `count` is read and written only under `eq.lock`;
// `count` is additionally Acquire-read locklessly by `Source::is_ready`
// against the Release stores below (see the `count` field doc).
unsafe impl Send for EventQueueState {}
// SAFETY: same `eq.lock` / atomic-`count` discipline as `Send`; no unsynchronised
// shared access exists.
unsafe impl Sync for EventQueueState {}

// `cap::retype::EVENT_QUEUE_STATE_BYTES` must match the actual size of
// this struct — the retype slot layout depends on the constant when
// computing where the inline ring starts. Anchored to the constant itself, so
// a change to either side alone fails to compile.
const _: () = {
    assert!(
        core::mem::size_of::<EventQueueState>() as u64
            == crate::cap::retype::EVENT_QUEUE_STATE_BYTES
    );
};

// SAFETY: EventQueueState is repr(C), starts with its header, and the shape's
// offsets are those of its link and of `count`, an AtomicU32.
unsafe impl WaitSource for EventQueueState
{
    const SHAPE: SourceShape = SourceShape::new(
        core::mem::offset_of!(EventQueueState, link),
        core::mem::offset_of!(EventQueueState, count),
        LevelWidth::U32,
    );
}

impl EventQueueState
{
    /// Construct a new empty event queue against a caller-supplied ring.
    ///
    /// `ring` must point to `capacity + 1` zeroed [`EventEntry`] slots and remain
    /// valid for the lifetime of the `EventQueueState`. The retype path
    /// places the ring inline in the same slot as the state; reclaim
    /// frees both regions together via `retype_free`. The queue starts with
    /// no observer nodes; [`Self::init_observer_pool`] adds them.
    ///
    /// # Safety
    /// `ring` must be 8-byte aligned, point to writable memory of at
    /// least `(capacity + 1) * size_of::<EventEntry>()` bytes, and outlive
    /// this state.
    pub unsafe fn new(capacity: u32, ring: *mut EventEntry) -> Self
    {
        Self {
            header: SourceHeader::new(),
            observer_free: core::ptr::null_mut(),
            observer_count: 0,
            ring,
            capacity,
            count: core::sync::atomic::AtomicU32::new(0),
            write_idx: 0,
            read_idx: 0,
            link: WaitSetLink::new(),
        }
    }

    /// Construct the queue's `count` observer nodes at `nodes`, each
    /// naming `eq` (this queue's object), and put them all on the free list.
    /// `before_node` runs before each node is written, so a creation can
    /// open an interrupt window between batches of nodes.
    ///
    /// # Safety
    /// Called once, before the queue is reachable by any other path. `nodes`
    /// must be 8-byte aligned, point to writable memory of `count`
    /// `ObserverNode`s inside this queue's retype slot, and `eq` must be the
    /// object wrapping this state.
    pub unsafe fn init_observer_pool(
        &mut self,
        nodes: *mut ObserverNode,
        count: u32,
        eq: *mut crate::cap::object::EventQueueObject,
        mut before_node: impl FnMut(),
    )
    {
        self.observer_count = count;
        self.observer_free = core::ptr::null_mut();
        for i in (0..count as usize).rev()
        {
            before_node();
            // SAFETY: i < count, so the offset stays in the pool of `count`
            // nodes (contract).
            let node = unsafe { nodes.add(i) };
            // SAFETY: node lies in the pool (contract), aligned and unaliased.
            unsafe {
                core::ptr::write(
                    node,
                    ObserverNode {
                        death: crate::sched::thread::DeathObserver {
                            next: self.observer_free,
                            eq,
                            correlator: 0,
                        },
                        object: core::ptr::null(),
                        group: core::ptr::null_mut(),
                    },
                );
            }
            // The node now heads the free list, through its prefix.
            self.observer_free = node.cast::<crate::sched::thread::DeathObserver>();
        }
    }
}

// ── Observer node pool ────────────────────────────────────────────────────────

/// Take a free observer node from `eq`'s pool, as its `DeathObserver`
/// prefix ([`ObserverNode`]), or null when the pool is empty (every node
/// bound, or the queue was created with none).
///
/// The node stays the queue's: the binder links it into an owner chain and
/// the owner's teardown hands it back through [`event_queue_return_observer`].
///
/// # Safety
/// `eq` must be a live queue the caller pins for the call; acquires
/// `eq.lock` internally — the caller must not hold it, nor any lock ordered
/// after it.
#[cfg(not(test))]
pub unsafe fn event_queue_take_observer(
    eq: *mut EventQueueState,
) -> *mut crate::sched::thread::DeathObserver
{
    // SAFETY: caller guarantees eq is live.
    let eq = unsafe { &mut *eq };
    // SAFETY: lock serialises the free list; paired with unlock_raw below.
    let saved = unsafe { eq.header.lock.lock_raw() };
    let node = eq.observer_free;
    if !node.is_null()
    {
        #[expect(
            clippy::multiple_unsafe_ops_per_block,
            reason = "every access is to the free-list link of node, which the held eq.header.lock \
                      serialises"
        )]
        // SAFETY: a free-list node is valid and owned by the list under eq.lock.
        unsafe {
            eq.observer_free = (*node).next;
            (*node).next = core::ptr::null_mut();
        }
    }
    // SAFETY: paired with lock_raw above.
    unsafe { eq.header.lock.unlock_raw(saved) };
    node
}

/// Return an observer node, as its `DeathObserver` prefix, to the free list of
/// the queue it belongs to. A sole-reference binding clears the node's
/// `object` and `group` before it returns the node.
///
/// # Safety
/// `node` must have come from [`event_queue_take_observer`] on `eq`, be on
/// no owner chain, and `eq` must still be live (the caller holds the
/// reference the binding took, or its capability pin). Acquires `eq.lock`
/// internally — the caller must not hold it.
#[cfg(not(test))]
pub unsafe fn event_queue_return_observer(
    eq: *mut EventQueueState,
    node: *mut crate::sched::thread::DeathObserver,
)
{
    // SAFETY: caller guarantees eq is live.
    let eq = unsafe { &mut *eq };
    // SAFETY: lock serialises the free list; paired with unlock_raw below.
    let saved = unsafe { eq.header.lock.lock_raw() };
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every access is to a field of node, a free node of this queue's pool, which \
                  the held eq.header.lock serialises"
    )]
    // SAFETY: node is this queue's and unlinked (contract).
    unsafe {
        (*node).next = eq.observer_free;
        (*node).correlator = 0;
    }
    eq.observer_free = node;
    // SAFETY: paired with lock_raw above.
    unsafe { eq.header.lock.unlock_raw(saved) };
}

// ── Operations ────────────────────────────────────────────────────────────────

/// The slot after `at` in a ring whose slots are `0..=last`: `at + 1`, or 0
/// after `last`.
fn ring_step(at: u32, last: u32) -> u32
{
    at.checked_add(1).filter(|&next| next <= last).unwrap_or(0)
}

/// Append `entry` to the event queue.
///
/// - If a thread is blocked on recv, it is woken immediately with the entry
///   (`wakeup_value` carries the payload word, `wakeup_tag` the tag word).
///   Returns `Ok(Some(woken_tcb))` — caller must enqueue the woken thread.
/// - If the queue has space and no waiter, enqueues the payload.
///   Returns `Ok(None)`.
/// - If the queue is full, returns `Err(())`.
///   Syscall handler maps this to `SyscallError::QueueFull`.
///
/// Between this function's waiter claim and the caller's post-unlock
/// `enqueue_and_wake`, the wake is half-complete and owned by the in-flight
/// waker; the claimed thread's only legal continuation is defined in
/// core/kernel/docs/scheduling-internals.md § Lock Hierarchy rule 5.
///
/// # Safety
/// `eq` must be a valid pointer; acquires `eq.lock` internally — the caller
/// must not hold it.
#[cfg(not(test))]
pub unsafe fn event_queue_post(
    eq: *mut EventQueueState,
    entry: EventEntry,
) -> Result<Option<*mut ThreadControlBlock>, ()>
{
    // SAFETY: caller guarantees eq is valid.
    let eq = unsafe { &mut *eq };

    // SAFETY: lock serialises post/recv; paired with unlock_raw below.
    let saved = unsafe { eq.header.lock.lock_raw() };

    // If receivers are blocked, deliver directly to the head without touching
    // the ring.
    if !eq.header.waiters.is_empty()
    {
        // SAFETY: eq.lock held.
        let waiter = unsafe { eq.header.waiters.pop() };
        // Claim for wake under eq.lock: dealloc's BlockedOnEventQueue unlink
        // takes eq.lock and spins on wake_in_flight (#160); a timed waiter's
        // sleep-list entry goes with it
        // (core/kernel/docs/thread-lifecycle-and-sleep.md § Sleep List
        // Invariants, invariant 7).
        // The tag word rides beside the claim's payload deposit; both are
        // written under eq.lock before the waker's enqueue_and_wake.
        // SAFETY: waiter is the valid TCB just removed from the queue under
        // the held eq.lock.
        unsafe { crate::ipc::claim_waiter(waiter, entry.payload) };
        // SAFETY: waiter is valid and claimed, so this waker is the only
        // writer of its wakeup_tag.
        unsafe { (*waiter).wakeup_tag = entry.tag };
        // SAFETY: paired with lock_raw above.
        unsafe { eq.header.lock.unlock_raw(saved) };
        return Ok(Some(waiter));
    }

    // Queue full? Read under `lock`; Relaxed suffices (the lock orders it).
    if eq.count.load(core::sync::atomic::Ordering::Relaxed) >= eq.capacity
    {
        // SAFETY: paired with lock_raw above.
        unsafe { eq.header.lock.unlock_raw(saved) };
        return Err(());
    }

    // Enqueue into ring.
    // SAFETY: write_idx is a ring slot, `0..=capacity` (`ring_step` keeps it
    // there); ring is the retype slot's ring of `capacity + 1` entry slots.
    let slot = unsafe { eq.ring.add(eq.write_idx as usize) };
    // SAFETY: slot is an aligned, writable ring entry, serialised by eq.lock.
    unsafe {
        *slot = entry;
    }
    eq.write_idx = ring_step(eq.write_idx, eq.capacity);
    // Release: publishes the new level to the lockless `Source::is_ready` reader.
    eq.count.fetch_add(1, core::sync::atomic::Ordering::Release);

    // Notify a registered wait set of every entry rung, not only the one that
    // made the queue non-empty: each arrival wakes one of the threads waiting
    // on the set (core/kernel/docs/ipc-internals.md § Readiness Notification).
    if let Some((set, member)) = eq.link.get()
    {
        // SAFETY: a link read under the held eq.lock names a live set.
        unsafe { crate::ipc::wait_set::waitset_notify(set, member) };
    }

    // SAFETY: paired with lock_raw above.
    unsafe { eq.header.lock.unlock_raw(saved) };
    Ok(None)
}

/// Pop the ring head, or `None` if empty. Caller MUST hold `eq.lock`.
#[cfg(not(test))]
fn pop_entry_locked(eq: &mut EventQueueState) -> Option<EventEntry>
{
    // Relaxed suffices for the occupancy read: `eq.lock` orders it.
    if eq.count.load(core::sync::atomic::Ordering::Relaxed) == 0
    {
        return None;
    }
    // SAFETY: read_idx is a ring slot, `0..=capacity` (`ring_step` keeps it
    // there); ring is a valid allocation of `capacity + 1` entry slots.
    let slot = unsafe { eq.ring.add(eq.read_idx as usize) };
    // SAFETY: slot is an aligned ring entry the post wrote, serialised by
    // eq.lock.
    let entry = unsafe { *slot };

    eq.read_idx = ring_step(eq.read_idx, eq.capacity);
    // Release: publishes the drained level (possibly →0) to the lockless
    // `Source::is_ready` reader so it cannot see a stale non-empty.
    eq.count.fetch_sub(1, core::sync::atomic::Ordering::Release);
    Some(entry)
}

/// Dequeue the next entry without blocking — the non-blocking recv mode
/// behind `SYS_EVENT_RECV`'s `u64::MAX` try-once sentinel.
///
/// Returns `Some(entry)`, or `None` if the ring is empty. Takes NO TCB:
/// this path is type-incapable of registering a waiter, setting
/// `wake_in_flight`, or committing `Blocked` — a non-blocking poll must
/// never make the caller wakeable (#352).
///
/// # Safety
/// `eq` must be a valid pointer; acquires `eq.lock` internally — the caller
/// must not hold it.
#[cfg(not(test))]
pub unsafe fn event_queue_try_recv(eq: *mut EventQueueState) -> Option<EventEntry>
{
    // SAFETY: caller guarantees eq is valid.
    let eq = unsafe { &mut *eq };
    // SAFETY: lock serialises post/recv; paired with unlock_raw below.
    let saved = unsafe { eq.header.lock.lock_raw() };
    let res = pop_entry_locked(eq);
    // SAFETY: paired with lock_raw above.
    unsafe { eq.header.lock.unlock_raw(saved) };
    res
}

/// Dequeue the next entry from the event queue.
///
/// - If an entry is available, returns `Ok(entry)`.
/// - If empty, queues `caller` at the tail of the waiters, arms a non-zero
///   `deadline` (a timed wait) on the sleep list in the same critical
///   section, and returns `Err(())`. Syscall handler must call `schedule()`
///   then read `wakeup_value` and `wakeup_tag`.
///
/// # Safety
/// `eq` and `caller` must be valid pointers; acquires `eq.lock` internally —
/// the caller must not hold it.
#[cfg(not(test))]
pub unsafe fn event_queue_recv(
    eq: *mut EventQueueState,
    caller: *mut ThreadControlBlock,
    deadline: u64,
) -> Result<EventEntry, ()>
{
    // SAFETY: caller guarantees eq is valid.
    let eq = unsafe { &mut *eq };

    // SAFETY: lock serialises post/recv; paired with unlock_raw below.
    let saved = unsafe { eq.header.lock.lock_raw() };

    if let Some(entry) = pop_entry_locked(eq)
    {
        // SAFETY: paired with lock_raw above.
        unsafe { eq.header.lock.unlock_raw(saved) };
        return Ok(entry);
    }

    // Queue empty — block caller.
    //
    // Clear context_saved before making the thread visible as a waiter.
    // See notification.rs notification_wait for the full rationale.
    // SAFETY: caller is a valid TCB; context_saved is AtomicU32.
    unsafe {
        (*caller)
            .context_saved
            .store(0, core::sync::atomic::Ordering::Relaxed);
    }
    // SAFETY: caller is a valid TCB on no queue; eq.lock held.
    unsafe { eq.header.waiters.push(caller) };
    let blocked_on = core::ptr::addr_of_mut!(*eq).cast::<u8>();
    // SAFETY: caller is the current CPU's running thread (sys_event_recv passes
    // the current TCB); eq.lock excludes other waiter writes.
    let committed = unsafe {
        crate::sched::commit_blocked_under_local_lock(
            caller,
            IpcThreadState::BlockedOnEventQueue,
            blocked_on,
        )
    };
    if committed != crate::sched::ParkCommit::Committed
    {
        // Refused park; dequeue the caller again. eq.lock has been held
        // across publish/commit/rollback, so the rollback owns the episode.
        // A teardown or upcall refusal stamps INTERRUPTED; a coalesced-wake
        // refusal leaves the deposit for the resume to deliver.
        // SAFETY: caller was pushed above; eq.lock held throughout.
        unsafe { eq.header.waiters.remove(caller) };
        if committed == crate::sched::ParkCommit::RefusedCancel
        {
            // SAFETY: caller is a valid TCB; episode owned per the above.
            unsafe {
                crate::sched::thread::stamp_park_deposit(
                    caller,
                    crate::sched::thread::PARK_DISPOSITION_INTERRUPTED,
                );
            }
        }
        // SAFETY: caller is a valid TCB; context_saved is AtomicU32.
        unsafe {
            (*caller)
                .context_saved
                .store(1, core::sync::atomic::Ordering::Relaxed);
        }
    }
    else if deadline != 0
    {
        // SAFETY: caller committed Blocked; eq.lock held since the push.
        unsafe { crate::ipc::arm_timed_park(caller, deadline, "event_recv") };
    }
    // SAFETY: paired with lock_raw above.
    unsafe { eq.header.lock.unlock_raw(saved) };
    Err(())
}

/// Detach `eq` from the wait set that holds it, if any
/// ([`detach_dying_source`](crate::ipc::wait_set::detach_dying_source)), and
/// wake every thread blocked on it with its park stamped
/// [`PARK_DISPOSITION_INTERRUPTED`], so its `SYS_EVENT_RECV` returns
/// `Interrupted`.
///
/// Called from `dealloc_object` when the `EventQueue` cap's ref count
/// hits zero. The ring buffer lives inline in the surrounding retype
/// slot and is reclaimed by the caller via `retype_free`; there is
/// nothing for this function to deallocate.
///
/// [`PARK_DISPOSITION_INTERRUPTED`]: crate::sched::thread::PARK_DISPOSITION_INTERRUPTED
///
/// # Safety
/// `eq` must be a valid pointer to a live `EventQueueState` whose last
/// reference is gone. Acquires `eq.lock`
/// internally to claim the waiters; the caller MUST NOT hold it, or any other
/// lock, and may take interrupts (the drain opens interrupt windows).
#[cfg(not(test))]
pub unsafe fn event_queue_drop(eq: *mut EventQueueState)
{
    // Claim every waiter under eq.lock, as event_queue_post claims (#160),
    // and, as a multi-waiter drain, wake it under the lock too, a batch at a
    // time (core/kernel/docs/scheduling-internals.md § Lock Hierarchy rule 5),
    // so a concurrent dealloc(waiter) BlockedOnEventQueue unlink (which takes
    // eq.lock and spins on wake_in_flight) cannot free a TCB before its
    // enqueue_and_wake commits. No reference is left to receive on the queue
    // through, so no waiter joins meanwhile.
    // SAFETY: eq is a valid pointer (contract).
    let lock = unsafe { &(*eq).header.lock };
    // SAFETY: the returned flags are passed, through the drain, to the
    // unlock_raw below.
    let mut saved = unsafe { lock.lock_raw() };
    // SAFETY: eq is live until the caller's free, its last reference gone;
    // eq.lock is held, and no other lock.
    unsafe {
        crate::ipc::wait_set::detach_dying_source(Source::of(eq));
    }
    // SAFETY: eq is valid (contract).
    let waiters = unsafe { &raw mut (*eq).header.waiters };
    // SAFETY: eq.lock held with flags `saved`, and no other lock; eq is live
    // until the caller's free, and the caller may take interrupts.
    unsafe { crate::ipc::interrupt_all_waiters(waiters, lock, &mut saved) };
    // SAFETY: `saved` is the flags of the drain's last hold of this lock.
    unsafe { lock.unlock_raw(saved) };
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::sched::thread::DeathObserver;

    /// A capacity-1 queue over a ring the test owns, and `count` nodes for
    /// its pool. The ring is boxed so its address survives the return.
    fn pool(count: usize) -> (EventQueueState, Vec<ObserverNode>, Box<[EventEntry; 2]>)
    {
        let mut ring = Box::new([EventEntry { payload: 0, tag: 0 }; 2]);
        let nodes = (0..count)
            .map(|_| ObserverNode {
                death: DeathObserver {
                    next: core::ptr::null_mut(),
                    eq: core::ptr::null_mut(),
                    correlator: 7,
                },
                object: core::ptr::NonNull::dangling().as_ptr(),
                group: core::ptr::NonNull::dangling().as_ptr(),
            })
            .collect();
        // SAFETY: the boxed ring holds capacity + 1 = 2 aligned, writable
        // entries and is returned beside the state, so it outlives its use.
        let eq = unsafe { EventQueueState::new(1, ring.as_mut_ptr()) };
        (eq, nodes, ring)
    }

    /// The nodes reachable from the free list, in order.
    fn free_list(eq: &EventQueueState) -> Vec<*mut DeathObserver>
    {
        let mut out = Vec::new();
        let mut n = eq.observer_free;
        while !n.is_null()
        {
            out.push(n);
            // SAFETY: n is a node of the test's live pool.
            n = unsafe { (*n).next };
            assert!(out.len() <= 64, "free list loops");
        }
        out
    }

    // Defect guarded: a pool that links fewer than its count of nodes, links
    // one twice (a loop), or leaves a node without its queue would refuse
    // binds the creator funded or post a death to the wrong queue.
    #[test]
    fn observer_pool_links_every_node_once_each_naming_its_queue()
    {
        let (mut eq, mut nodes, _ring) = pool(5);
        let obj = core::ptr::NonNull::<crate::cap::object::EventQueueObject>::dangling().as_ptr();
        // SAFETY: nodes holds 5 writable nodes that outlive eq's use here.
        unsafe { eq.init_observer_pool(nodes.as_mut_ptr(), 5, obj, || {}) };
        let list = free_list(&eq);
        assert_eq!(eq.observer_count, 5);
        assert_eq!(list.len(), 5);
        let mut sorted = list.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), 5);
        for n in list
        {
            // SAFETY: n is a node of the live pool, which nothing writes while
            // the test reads it.
            let node = unsafe { &*n.cast::<ObserverNode>() };
            assert_eq!(node.death.eq, obj);
            assert_eq!(node.death.correlator, 0);
            assert!(node.object.is_null());
            assert!(node.group.is_null());
        }
    }

    // Defect guarded: a queue created with no observer nodes must refuse
    // every bind (an empty free list), not hand out memory past its slot.
    #[test]
    fn an_empty_observer_pool_has_no_free_node()
    {
        let (mut eq, mut nodes, _ring) = pool(0);
        let obj = core::ptr::NonNull::<crate::cap::object::EventQueueObject>::dangling().as_ptr();
        // SAFETY: a zero-count pool writes no node.
        unsafe { eq.init_observer_pool(nodes.as_mut_ptr(), 0, obj, || {}) };
        assert!(eq.observer_free.is_null());
        assert_eq!(eq.observer_count, 0);
    }

    // Defect guarded: the ring index past the last slot did not return to 0,
    // or the step overflowed at the largest `u32` capacity.
    #[test]
    fn ring_step_wraps_after_the_last_slot()
    {
        assert_eq!([0, 1, 2, 3].map(|at| ring_step(at, 3)), [1, 2, 3, 0]);
        assert_eq!(ring_step(0, 0), 0);
        assert_eq!(ring_step(u32::MAX - 1, u32::MAX), u32::MAX);
        assert_eq!(ring_step(u32::MAX, u32::MAX), 0);
    }
}
