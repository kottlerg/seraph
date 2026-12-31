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

use super::pass::{Pass, Past, pause};
use super::source::Source;
use super::source::{LevelWidth, SourceHeader, SourceShape, WaitSetLink, WaitSource};
use super::wait_set::SetPass;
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
    /// `count` and `read_idx` it bounds: `event_queue_capacity` in
    /// `syscall::create`, which reads the size argument of `SYS_CAP_CREATE`,
    /// refuses a capacity above `EVENT_QUEUE_MAX_CAPACITY`.
    pub capacity: u32,
    /// Current number of entries in the ring: the lockless readiness signal that
    /// `Source::is_ready` reads, mutated only under `lock` with Release
    /// ordering (core/kernel/docs/ipc-internals.md § Wait Path). Mirrors
    /// `NotificationState::bits`.
    pub count: crate::sync::atomic::AtomicU32,
    /// The round of the threads that wait here ([`crate::ipc::pass`]).
    pub round: u32,
    /// Read index into `ring` (next slot to read). The next slot to write is
    /// `count` slots on.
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
            count: crate::sync::atomic::AtomicU32::new(0),
            round: 0,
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

/// The slot `by` slots, at most `last`, after `at` in a ring whose slots are
/// `0..=last`: after `last` comes 0.
fn ring_step(at: u32, by: u32, last: u32) -> u32
{
    let to_last = last.wrapping_sub(at);
    if by <= to_last
    {
        at.wrapping_add(by)
    }
    else
    {
        by.wrapping_sub(to_last).wrapping_sub(1)
    }
}

/// How far a post has come with the threads that wait for its entry.
struct Post
{
    /// The entry, until it is in the ring or with a thread.
    entry: Option<EventEntry>,
    /// The threads that wait at the queue.
    waiters: Pass,
    /// Those that wait at the set the queue is a member of.
    set: SetPass,
}

impl Post
{
    /// A post of `entry` that has looked at no thread yet.
    const fn new(entry: EventEntry) -> Self
    {
        Self {
            entry: Some(entry),
            waiters: Pass::new(),
            set: SetPass::new(),
        }
    }

    /// One hold of the post: give the oldest entry to the first thread that waits,
    /// or, when none does, put the entry in the ring and tell the wait set. The
    /// post is over unless this returns [`Past::More`]; its entry is then in the
    /// ring already, unless that is full. An entry it still has when it is over
    /// found the ring full.
    ///
    /// Between two holds of a post that found the ring full, receivers may empty the
    /// ring, and a thread that comes then waits. So the post tries the ring again
    /// first in each later hold, and once its entry is there it starts again, with
    /// every thread that waits by then.
    ///
    /// # Safety
    /// `eq.lock` is held, and no lock ordered after it.
    unsafe fn hold(&mut self, eq: &mut EventQueueState) -> Past
    {
        // Relaxed suffices for each read of the count: `eq.lock` orders it.
        if self.entry.is_none() && eq.count.load(core::sync::atomic::Ordering::Relaxed) == 0
        {
            // Receivers have taken every entry, the one this rang among them.
            return Past::Nobody;
        }
        if self.waiters.went_on() && self.entry.is_some() && self.ring(eq)
        {
            self.waiters = Pass::new();
        }
        // SAFETY: eq.lock is held, and no sleep-list lock.
        let past = unsafe {
            eq.header
                .waiters
                .end_next_wait(&mut self.waiters, &mut eq.round)
        };
        if let Past::Ended(waiter) = past
        {
            // Entries stand before this post's own only when a post, this one or
            // another, is on its way past threads whose waits are over. Taking the
            // oldest makes room for this one.
            let oldest = pop_entry_locked(eq);
            let own = self.entry.take();
            if let (Some(_), Some(own)) = (oldest, own)
            {
                let rung = ring_entry_locked(eq, own);
                debug_assert!(rung, "event queue: a taken entry left no room");
            }
            if let Some(entry) = oldest.or(own)
            {
                #[expect(
                    clippy::multiple_unsafe_ops_per_block,
                    reason = "the two words of the deposit in one valid TCB"
                )]
                // SAFETY: this ended the wait of waiter, whose TCB the wake it is owed
                // keeps, so it alone writes the deposit.
                unsafe {
                    (*waiter).wakeup_value = entry.payload;
                    (*waiter).wakeup_tag = entry.tag;
                }
            }
            return past;
        }
        if !self.ring(eq) || past == Past::More
        {
            return past;
        }
        // The set is told of every entry rung, not only the one that made the
        // queue non-empty: each arrival wakes one of the threads waiting on the set
        // (core/kernel/docs/ipc-internals.md § Readiness Notification).
        // SAFETY: eq.lock is held, under which its link names a live set, and no
        // lock ordered after it.
        if unsafe { self.set.hold(eq.link.get()) }
        {
            Past::More
        }
        else
        {
            Past::Nobody
        }
    }

    /// Put the entry in the ring, unless that is full or the post has done so.
    /// Returns whether it has none left to put there. `eq.lock` is held.
    fn ring(&mut self, eq: &mut EventQueueState) -> bool
    {
        let Some(entry) = self.entry
        else
        {
            return true;
        };
        let rung = ring_entry_locked(eq, entry);
        if rung
        {
            self.entry = None;
        }
        rung
    }
}

/// Post `entry` to the event queue.
///
/// - If a thread waits at the queue, it gets the oldest entry, this one when the
///   ring is empty: `wakeup_value` carries the payload word, `wakeup_tag` the tag
///   word. Returns `Ok(Some(woken_tcb))`: the caller must enqueue the thread.
/// - Otherwise the entry goes in the ring, and the wait set the queue is a member
///   of is told. Returns `Ok(None)`.
/// - If no thread waits and the ring is full, returns `Err(())`.
///   Syscall handler maps this to `SyscallError::QueueFull`.
///
/// Going past more waits that are over than one hold may, it lets go of the lock and
/// opens an interrupt window in between ([`crate::ipc::pass`]).
///
/// Between the end of the waiter's wait here and the caller's post-unlock
/// `enqueue_and_wake`, the wake is half-complete and owned by the in-flight
/// waker; the thread's only legal continuation is defined in
/// core/kernel/docs/scheduling-internals.md § Lock Hierarchy rule 5.
///
/// # Safety
/// `eq` points to a live queue, which the caller keeps live for the call. The caller
/// holds no lock and runs where interrupts may be taken.
pub unsafe fn event_queue_post(
    eq: *mut EventQueueState,
    entry: EventEntry,
) -> Result<Option<*mut ThreadControlBlock>, ()>
{
    // SAFETY: caller guarantees eq is valid.
    let eq = unsafe { &mut *eq };
    // SAFETY: lock serialises post/recv; paired with unlock_raw below.
    let saved = unsafe { eq.header.lock.lock_raw() };
    if !eq.header.waiters.is_empty() || eq.link.get().is_some()
    {
        // SAFETY: the lock is held with flags `saved`; the rest is the contract.
        return unsafe { post_to_waiters(eq, entry, saved) };
    }
    // Nobody waits for the entry, here or at a set.
    let rung = ring_entry_locked(eq, entry);
    // SAFETY: `saved` is this hold's flags.
    unsafe { eq.header.lock.unlock_raw(saved) };
    if rung { Ok(None) } else { Err(()) }
}

/// [`event_queue_post`] of `entry` to a queue with threads waiting at it or at the
/// set it is a member of, from the hold that found so on.
///
/// # Safety
/// As for [`event_queue_post`], but `eq.lock` is held, with the flags `saved`, and
/// this releases it.
#[inline(never)]
unsafe fn post_to_waiters(
    eq: &mut EventQueueState,
    entry: EventEntry,
    mut saved: u64,
) -> Result<Option<*mut ThreadControlBlock>, ()>
{
    let mut post = Post::new(entry);
    loop
    {
        // SAFETY: eq.lock is held, and no other lock.
        let posted = match unsafe { post.hold(eq) }
        {
            Past::Ended(waiter) => Ok(Some(waiter)),
            Past::Nobody if post.entry.is_some() => Err(()),
            Past::Nobody => Ok(None),
            Past::More =>
            {
                // SAFETY: the lock is held with flags `saved`, and no other; the
                // caller keeps eq live and runs where interrupts may be taken.
                saved = unsafe { pause(&eq.header.lock, saved) };
                continue;
            }
        };
        // SAFETY: `saved` is this hold's flags.
        unsafe { eq.header.lock.unlock_raw(saved) };
        return posted;
    }
}

/// Append `entry` to the ring, and return whether it had room. Caller MUST hold
/// `eq.lock`.
fn ring_entry_locked(eq: &mut EventQueueState, entry: EventEntry) -> bool
{
    // Relaxed: `eq.lock` orders it.
    let count = eq.count.load(core::sync::atomic::Ordering::Relaxed);
    if count >= eq.capacity
    {
        return false;
    }
    let write_idx = ring_step(eq.read_idx, count, eq.capacity);
    // SAFETY: write_idx is a ring slot, `0..=capacity` (`ring_step`); ring is the
    // retype slot's ring of `capacity + 1` entry slots.
    let slot = unsafe { eq.ring.add(write_idx as usize) };
    // SAFETY: slot is an aligned, writable ring entry, serialised by eq.lock.
    unsafe {
        *slot = entry;
    }
    // Release: publishes the new level to the lockless `Source::is_ready` reader.
    eq.count.fetch_add(1, core::sync::atomic::Ordering::Release);
    true
}

/// Pop the ring head, or `None` if empty. Caller MUST hold `eq.lock`.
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

    eq.read_idx = ring_step(eq.read_idx, 1, eq.capacity);
    // Release: publishes the drained level (possibly →0) to the lockless
    // `Source::is_ready` reader so it cannot see a stale non-empty.
    eq.count.fetch_sub(1, core::sync::atomic::Ordering::Release);
    Some(entry)
}

/// Dequeue the next entry without blocking — the non-blocking recv mode
/// behind `SYS_EVENT_RECV`'s `u64::MAX` try-once sentinel.
///
/// Returns `Some(entry)`, or `None` if the ring is empty. Takes NO TCB:
/// this path is type-incapable of registering a waiter, beginning a wait, or
/// committing `Blocked` — a non-blocking poll must
/// never make the caller wakeable (#352).
///
/// # Safety
/// `eq` must be a valid pointer; acquires `eq.lock` internally — the caller
/// must not hold it.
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
/// - If empty, queues `caller` as the newest waiter, until `deadline` when that
///   is not zero ([`crate::ipc::wait_at`]), and returns `Err(())`. Syscall
///   handler must call `schedule()`, finish the wait, and then read
///   `wakeup_value` and `wakeup_tag`.
///
/// # Safety
/// `eq` must be a valid pointer, and `caller` the running thread, whose last
/// wait it has finished; acquires `eq.lock` internally — the caller must hold
/// neither it nor another lock.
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
    // SAFETY: eq is live and its lock held; caller is the running thread
    // (contract).
    unsafe {
        crate::ipc::wait_at(
            &raw mut eq.header,
            eq.round,
            caller,
            IpcThreadState::BlockedOnEventQueue,
            deadline,
        );
    }
    // SAFETY: paired with lock_raw above.
    unsafe { eq.header.lock.unlock_raw(saved) };
    Err(())
}

/// Detach `eq` from the wait set that holds it, if any
/// ([`detach_dying_source`](crate::ipc::wait_set::detach_dying_source)), and
/// wake every thread blocked on it with the result `Interrupted`. A call wakes
/// one batch of them, and returns whether a thread is left on the queue.
///
/// Called by the teardown of an `EventQueue` whose last reference is gone, until
/// none is left. The ring buffer lives inline in the surrounding retype
/// slot and is reclaimed by the caller via `retype_free`; there is
/// nothing for this function to deallocate.
///
/// # Safety
/// `eq` must be a valid pointer to a live `EventQueueState` whose last
/// reference is gone. Acquires `eq.lock`
/// internally to end the waits; the caller MUST NOT hold it, or any other
/// lock.
pub unsafe fn event_queue_drop(eq: *mut EventQueueState) -> bool
{
    // No reference is left to receive on the queue through, so no waiter joins
    // meanwhile.
    // SAFETY: eq is a valid pointer (contract).
    let lock = unsafe { &(*eq).header.lock };
    // SAFETY: the returned flags are passed to the unlock_raw below.
    let saved = unsafe { lock.lock_raw() };
    // SAFETY: eq is live until the caller's free, its last reference gone;
    // eq.lock is held, and no other lock. A later batch finds no set left.
    unsafe {
        crate::ipc::wait_set::detach_dying_source(Source::of(eq));
    }
    // SAFETY: eq is valid (contract).
    let waiters = unsafe { &raw mut (*eq).header.waiters };
    // SAFETY: eq.lock is held, and no other lock; eq is live until the
    // caller's free.
    let left = unsafe { crate::ipc::interrupt_waiters_batch(waiters) };
    // SAFETY: `saved` is this hold's flags.
    unsafe { lock.unlock_raw(saved) };
    left
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::host::arch::with_interrupts;
    use crate::sched::thread::DeathObserver;
    use crate::sched::wait_word::{Ender, Named};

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

    /// A thread that begins a wait at the queue, on which `tcb` stands last then.
    fn joins(eq: &mut EventQueueState, tcb: *mut ThreadControlBlock)
    {
        // SAFETY: a TCB of the test, on no queue; the word is atomic.
        unsafe { (*tcb).wait.arm(Named::InQueue) };
        // SAFETY: as above, and one thread uses the queue.
        unsafe { eq.header.waiters.push(tcb, eq.round) };
    }

    /// Post `2` to a full queue of capacity 1 that holds the entry `1` and links
    /// three threads whose waits are over. In the first window of the post run
    /// `meanwhile`, with a thread it may have wait. Returns what the post did, and
    /// that thread.
    fn post_when_full(
        meanwhile: impl Fn(*mut EventQueueState, *mut ThreadControlBlock) + 'static,
    ) -> (
        Result<Option<*mut ThreadControlBlock>, ()>,
        Box<ThreadControlBlock>,
    )
    {
        let (mut eq, _nodes, _ring) = pool(0);
        let eq: *mut EventQueueState = &raw mut eq;
        // SAFETY: an all-zero TCB is a thread on no queue whose wait is idle.
        let make = || Box::new(unsafe { core::mem::zeroed::<ThreadControlBlock>() });
        let mut over = [make(), make(), make()];
        let mut late = make();
        let late_at: *mut ThreadControlBlock = &raw mut *late;
        let entry = |payload| EventEntry { payload, tag: 0 };
        // SAFETY: the queue is the test's and lives to its end; no lock is held.
        assert_eq!(unsafe { event_queue_post(eq, entry(1)) }, Ok(None));
        for tcb in &mut over
        {
            // SAFETY: one thread uses the queue, which no reference names here.
            joins(unsafe { &mut *eq }, &raw mut **tcb);
            assert!(tcb.wait.end(Ender::Timer).is_some());
        }
        let first = core::cell::Cell::new(true);
        let window = move || {
            if first.replace(false)
            {
                meanwhile(eq, late_at);
            }
        };
        // SAFETY: as for the first post; the window opens with the lock released.
        let posted = with_interrupts(window, || unsafe { event_queue_post(eq, entry(2)) });
        (posted, late)
    }

    // Defect guarded: a post that finds no room, and rings its entry in a later
    // hold, leaves a thread asleep that came while the queue was empty.
    #[test]
    fn a_post_that_finds_room_later_reaches_the_thread_that_came_meanwhile()
    {
        let (posted, late) = post_when_full(|eq, late| {
            // SAFETY: the queue lives, and its lock is not held in a window.
            let taken = unsafe { event_queue_try_recv(eq) };
            assert_eq!(taken.map(|entry| entry.payload), Some(1));
            // SAFETY: one thread uses the queue.
            joins(unsafe { &mut *eq }, late);
        });
        assert_eq!(posted, Ok(Some((&raw const *late).cast_mut())));
        assert_eq!(late.wakeup_value, 2);
    }

    // Defect guarded: a post that starts again when it has found no room, and so
    // never ends, or takes an entry that was there first.
    #[test]
    fn a_post_ends_as_full_when_no_room_came_and_rings_when_it_did()
    {
        assert_eq!(post_when_full(|_, _| {}).0, Err(()));
        let (posted, _) = post_when_full(|eq, _| {
            // SAFETY: the queue lives, and its lock is not held in a window.
            assert!(unsafe { event_queue_try_recv(eq) }.is_some());
        });
        assert_eq!(posted, Ok(None));
    }

    // Defect guarded: the ring index past the last slot did not return to 0,
    // or the step overflowed at the largest `u32` capacity: a post then writes
    // over an entry, or past the ring.
    #[test]
    fn ring_step_wraps_after_the_last_slot()
    {
        assert_eq!([0, 1, 2, 3].map(|at| ring_step(at, 1, 3)), [1, 2, 3, 0]);
        assert_eq!([0, 1, 2, 3].map(|by| ring_step(2, by, 3)), [2, 3, 0, 1]);
        assert_eq!(ring_step(0, 0, 0), 0);
        assert_eq!(ring_step(u32::MAX - 1, 1, u32::MAX), u32::MAX);
        assert_eq!(ring_step(u32::MAX, 1, u32::MAX), 0);
        assert_eq!(ring_step(u32::MAX, u32::MAX, u32::MAX), u32::MAX - 1);
    }
}
