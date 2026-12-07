// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/thread_registry.rs

//! Global live-thread registry — an intrusive doubly-linked list of every
//! live TCB.
//!
//! Threads are spliced in at construction ([`register`]) and removed at dealloc
//! ([`unregister`]), both under [`THREAD_REGISTRY_LOCK`]. The softlockup
//! watchdog walks it ([`try_walk_batch`]) to enumerate `Blocked` waiters that the
//! per-CPU `current` dump cannot reach: the lost-wakeup victim in #351 is a
//! `Blocked` thread referenced only by the IPC object it parked on, invisible
//! to a `current`-only dump. Object teardown walks it ([`for_each`]) to find
//! and stop every thread bound to a dying `CSpace` or `AddressSpace`
//! (`sched::stop_threads_bound_to`), and to withdraw a dying `IoPort`'s
//! bindings and free a dying `CSpace`'s port-binding tables
//! (`cap::ioport_bindings`). The address-space hold and release walk it
//! ([`for_each`]) to find every thread of the held space.
//!
//! [`THREAD_REGISTRY_LOCK`] sits above every IPC-source, `SLEEP_LIST_LOCK`,
//! `sched_lock`, and run-queue lock; its ordering and the rule that it is never
//! held while waiting on another CPU's progress are specified in
//! core/kernel/docs/scheduling-internals.md § Lock Hierarchy, rule 3.
//!
//! A registry holds as many threads as memory backs, so no walk holds the lock
//! for more than one batch ([`REGISTRY_BATCH_COST`]): between batches it
//! releases the lock, a walk made by a syscall opens an `interrupt_window`,
//! and a watchdog walk, which runs in interrupt context, takes one batch per
//! call and resumes at a later tick ([`TryWalk`]). The walk keeps its place in a cursor that
//! [`unregister`] moves past the thread it unlinks
//! ([`super::registry_list`]), so a walk visits every thread registered for
//! its whole span once, and none after its unregister, whatever registers and
//! unregisters run between its batches; it may miss only a thread registered
//! after it began. A walk that takes more steps than the registry held when it
//! began has met a list corrupted into a cycle: the watchdog walk stops there
//! (it is already inside a fatal stall dump), the teardown walk halts the
//! kernel, since a thread it cannot enumerate could still be running on the
//! object being freed. See core/kernel/docs/scheduling-internals.md § Thread
//! Registry.

#![cfg(not(test))]

use super::registry_list::{BatchEnd, Cursor, RegistryLinks, RegistryList, RegistryNode};
use super::thread::ThreadControlBlock;
use crate::sync::Spinlock;

/// Serialises every access to the registry list and to the cursors of the
/// walks in progress. Ordered above every IPC-source, sleep-list,
/// `sched_lock`, and run-queue lock (see module docs).
static THREAD_REGISTRY_LOCK: Spinlock = Spinlock::new();

/// The registry. Guarded by [`THREAD_REGISTRY_LOCK`].
static mut THREAD_REGISTRY: RegistryList<ThreadControlBlock> = RegistryList::new();

impl RegistryNode for ThreadControlBlock
{
    unsafe fn links(node: *mut Self) -> *mut RegistryLinks<Self>
    {
        // SAFETY: node is a valid TCB (contract).
        unsafe { &raw mut (*node).registry }
    }
}

/// What a walk's visit of one thread cost, which decides when the walk's
/// batch is full ([`REGISTRY_BATCH_COST`]).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Visit
{
    /// The visit read the thread, at most under its `sched_lock` and the lock
    /// of the CPU it resides on, and acted on nothing: one unit.
    Passed,
    /// The visit acted on the thread: a park's cancel and a commit under its
    /// `sched_lock` and the lock of the CPU it resides on, a hold's stop or
    /// start under the same two locks, or the rebuild or free of its
    /// port-binding table; [`VISIT_ACTED_COST`] units.
    Acted,
}

/// Cost units one registry walk spends per hold of [`THREAD_REGISTRY_LOCK`]
/// before it releases the lock (and, in a syscall, opens an
/// `interrupt_window`): 64 threads passed, or 8 acted on. The live threads
/// are as many as their creators made, and a visit costs at most a park's
/// cancel and a commit under two locks or a port-binding bitmap's rebuild, so
/// each hold, and each stretch with interrupts masked, is one such batch.
pub const REGISTRY_BATCH_COST: u32 = 64;

/// The units of a [`Visit::Acted`].
pub const VISIT_ACTED_COST: u32 = 8;

impl Visit
{
    const fn cost(self) -> u32
    {
        match self
        {
            Visit::Passed => 1,
            Visit::Acted => VISIT_ACTED_COST,
        }
    }
}

/// The registry, reached only under [`THREAD_REGISTRY_LOCK`].
///
/// # Safety
/// The caller holds [`THREAD_REGISTRY_LOCK`] and keeps no other reference
/// to the registry while it uses this one.
unsafe fn registry() -> &'static mut RegistryList<ThreadControlBlock>
{
    // SAFETY: the held lock makes this the only reference (contract).
    unsafe { &mut *core::ptr::addr_of_mut!(THREAD_REGISTRY) }
}

/// Splice `tcb` onto the head of the live-thread registry, behind every walk
/// in progress.
///
/// # Safety
/// `tcb` must be a valid, freshly-constructed TCB that is not already on the
/// registry.
pub unsafe fn register(tcb: *mut ThreadControlBlock)
{
    // SAFETY: lock serialises all registry access.
    let saved = unsafe { THREAD_REGISTRY_LOCK.lock_raw() };
    // SAFETY: the lock is held; tcb is valid and on no list (contract), and
    // unregister precedes its free.
    let list = unsafe { registry() };
    // SAFETY: as above.
    unsafe { list.push_front(tcb) };
    // SAFETY: paired with lock_raw above.
    unsafe { THREAD_REGISTRY_LOCK.unlock_raw(saved) };
}

/// Remove `tcb` from the live-thread registry, moving every walk whose next
/// thread it is on to the thread after it. A no-op for a TCB that was never
/// registered (both links null and not the head), so it is safe to call on the
/// dealloc path regardless of whether the thread was ever linked.
///
/// Must run before the TCB storage is freed: a walk dereferences a thread only
/// under [`THREAD_REGISTRY_LOCK`], and holds no pointer to one across a
/// release of it but its cursor, which this moves on, so an unlink that
/// precedes the free guarantees no walk observes a dangling node.
///
/// # Safety
/// `tcb` must be a valid TCB pointer that is not concurrently freed.
pub unsafe fn unregister(tcb: *mut ThreadControlBlock)
{
    // SAFETY: lock serialises all registry access.
    let saved = unsafe { THREAD_REGISTRY_LOCK.lock_raw() };
    // SAFETY: the lock is held; tcb is valid (contract), on the registry or
    // on none.
    let list = unsafe { registry() };
    // SAFETY: as above.
    let _ = unsafe { list.remove(tcb) };
    // SAFETY: paired with lock_raw above.
    unsafe { THREAD_REGISTRY_LOCK.unlock_raw(saved) };
}

/// How a blocking walk ([`for_each`]) ended.
#[derive(PartialEq, Eq)]
enum WalkEnd
{
    /// It reached the end of the registry.
    Complete,
    /// It met a cycle.
    Cycle,
}

/// Walk the registry from its head with `cursor`, attached by the caller
/// under the held lock, calling `f` on every thread, a batch of
/// [`REGISTRY_BATCH_COST`] at a time. Between batches `between` releases
/// the lock (its argument is the `lock_raw` flags), does what the walk
/// allows without it, and returns the flags of a new hold. The walk returns
/// with the lock held and its flags in `saved`.
///
/// # Safety
/// The caller holds [`THREAD_REGISTRY_LOCK`] with flags `saved`, and
/// `cursor` is attached to the registry. `between` releases the lock
/// passed to it and returns holding it again.
unsafe fn walk_batched(
    cursor: *mut Cursor<ThreadControlBlock>,
    saved: &mut u64,
    mut f: impl FnMut(*mut ThreadControlBlock) -> Visit,
    mut between: impl FnMut(u64) -> u64,
) -> WalkEnd
{
    loop
    {
        // A node a step returns is registered, and stays so while the lock is
        // held, so `f` is given a valid TCB.
        // SAFETY: the lock is held for the batch and the cursor attached
        // (contract); `f` is the caller's visit, which registers and
        // unregisters nothing.
        match unsafe { RegistryList::walk_batch(cursor, REGISTRY_BATCH_COST, |tcb| f(tcb).cost()) }
        {
            BatchEnd::More => *saved = between(*saved),
            BatchEnd::End => return WalkEnd::Complete,
            BatchEnd::Cycle => return WalkEnd::Cycle,
        }
    }
}

/// A non-blocking registry walk that resumes across calls of
/// [`try_walk_batch`], one batch of [`REGISTRY_BATCH_COST`] per call, in
/// static storage: its cursor stays attached between calls, wherever it is,
/// since [`unregister`] moves it off a thread it unlinks. The walks of the
/// watchdog (the owed-wake scan and the dump) each own one, so a walk from
/// interrupt context masks interrupts for one batch per call, whatever the
/// number of live threads.
pub struct TryWalk
{
    /// The walk's place. Reached under [`THREAD_REGISTRY_LOCK`], by the
    /// holder of `busy`.
    cursor: core::cell::UnsafeCell<Cursor<ThreadControlBlock>>,
    /// Whether `cursor` is attached. Guarded as `cursor` is.
    attached: core::cell::UnsafeCell<bool>,
    /// Set while a call owns the walk, so two CPUs never move one cursor.
    busy: core::sync::atomic::AtomicBool,
}

// SAFETY: `cursor` and `attached` are reached only by the call that holds
// `busy`, under THREAD_REGISTRY_LOCK; `busy` is atomic.
unsafe impl Sync for TryWalk {}

impl TryWalk
{
    /// A walk that has not begun.
    pub const fn new() -> Self
    {
        Self {
            cursor: core::cell::UnsafeCell::new(Cursor::new()),
            attached: core::cell::UnsafeCell::new(false),
            busy: core::sync::atomic::AtomicBool::new(false),
        }
    }
}

/// How one call of [`try_walk_batch`] ended.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TryBatch
{
    /// The registry lock was held, or another CPU's call owned the walk: the
    /// call visited nothing, and the walk stands where it stood.
    Contended,
    /// The batch spent its budget with a thread left: the next call resumes.
    More,
    /// The walk reached the end of the registry, or met a corrupt cycle,
    /// which ends it early, silently (the walks are the watchdog's own
    /// diagnostics); the next call begins a new walk at the head.
    Done,
}

/// Take `walk` on by one batch, invoking `f` on each registered TCB pointer
/// it reaches, which returns what its visit cost; a walk that has not begun,
/// or whose last call ended it, begins at the head.
///
/// Never waits: a held registry lock — a `register`/`unregister` or another
/// walk's batch in flight, or a CPU that died holding it — or a call of
/// another CPU on the same walk returns [`TryBatch::Contended`]. The lock is
/// held for the one batch, and no `interrupt_window` opens: the watchdog
/// calls it in interrupt context. A walk visits every thread registered for
/// its whole span once, across its calls, and none after its unregister; it
/// may miss a thread registered after it began.
///
/// # Safety
/// `f` must not register, unregister or free any thread (it runs under
/// [`THREAD_REGISTRY_LOCK`]), nor keep a TCB pointer past its return. It may
/// read through the TCB pointer, and it may take locks that order after
/// `THREAD_REGISTRY_LOCK` (the TCB's `sched_lock`, and under it the lock of
/// the source the TCB is bound to) only by try-lock, releasing each before it
/// returns. The one lock it may wait for is the kernel console's
/// `CONSOLE_LOCK` (`kprintln_direct!`), a leaf spin lock no holder keeps across an
/// acquisition of any other lock, so its holder never waits on this walk.
pub unsafe fn try_walk_batch(
    walk: &'static TryWalk,
    mut f: impl FnMut(*mut ThreadControlBlock) -> Visit,
) -> TryBatch
{
    use core::sync::atomic::Ordering;
    if walk.busy.swap(true, Ordering::Acquire)
    {
        return TryBatch::Contended;
    }
    // SAFETY: try_lock_raw never blocks; None means contended, so we back off.
    let Some(saved) = (unsafe { THREAD_REGISTRY_LOCK.try_lock_raw() })
    else
    {
        walk.busy.store(false, Ordering::Release);
        return TryBatch::Contended;
    };
    let cursor = walk.cursor.get();
    let attached = walk.attached.get();
    // SAFETY: the lock is held and `busy` makes this call the flag's only
    // user.
    if !unsafe { *attached }
    {
        // SAFETY: the lock is held, and this call keeps no other reference.
        let list = unsafe { registry() };
        // SAFETY: the cursor, owned by this call, is detached and stays in its
        // static storage until its detach.
        unsafe { list.attach(cursor) };
        // SAFETY: as for the read of the flag above.
        unsafe { *attached = true };
    }
    // SAFETY: the lock is held for the batch and the cursor attached; `f`
    // registers and unregisters nothing (contract).
    let end = unsafe { RegistryList::walk_batch(cursor, REGISTRY_BATCH_COST, |tcb| f(tcb).cost()) };
    let result = match end
    {
        BatchEnd::More => TryBatch::More,
        BatchEnd::End | BatchEnd::Cycle =>
        {
            // SAFETY: the lock is held, and this call keeps no other
            // reference.
            let list = unsafe { registry() };
            // SAFETY: the cursor is attached.
            unsafe { list.detach(cursor) };
            // SAFETY: as for the read of the flag above.
            unsafe { *attached = false };
            TryBatch::Done
        }
    };
    // SAFETY: paired with the try_lock_raw above.
    unsafe { THREAD_REGISTRY_LOCK.unlock_raw(saved) };
    walk.busy.store(false, Ordering::Release);
    result
}

/// Walk the live-thread registry, invoking `f` on every registered TCB
/// pointer — the walk of an object teardown and of an address-space hold or
/// release.
///
/// Blocks on the lock (teardown must not skip a thread the way the watchdog
/// may) and visits every thread registered for the walk's whole span: a
/// registry corrupted into a cycle is a fatal invariant break, because a
/// thread this walk cannot reach could still be running on the object being
/// freed. A thread registered after the walk began may be missed, and one
/// unregistered before the walk reached it is not visited. The lock is held
/// for one batch of [`REGISTRY_BATCH_COST`] at a time; between batches it is
/// released and an `interrupt_window` opens, so the walk masks interrupts for
/// one batch at a time whatever the number of live threads. While `f` runs
/// its TCB cannot be unregistered — and so cannot be freed, since every free
/// is preceded by [`unregister`] — but `f` must not wait for another CPU: a
/// CPU spinning on this lock inside [`register`] cannot deschedule, so a wait
/// for it here deadlocks.
///
/// # Safety
/// No lock is held, and the caller may take interrupts (an
/// `interrupt_window` opens between batches). `f` must not register or
/// unregister any thread, nor keep a TCB pointer past its return; it returns
/// what its visit cost. It may take IPC-source, `SLEEP_LIST_LOCK`,
/// `sched_lock`, and run-queue locks (all ordered after this lock) but must
/// not block or spin on another CPU's progress.
pub unsafe fn for_each(f: impl FnMut(*mut ThreadControlBlock) -> Visit)
{
    // SAFETY: lock serialises all registry access.
    let mut saved = unsafe { THREAD_REGISTRY_LOCK.lock_raw() };
    let mut cursor = Cursor::new();
    let cursor_ptr: *mut Cursor<ThreadControlBlock> = &raw mut cursor;
    // SAFETY: the lock is held; the cursor stays on this frame until the
    // detach below.
    let list = unsafe { registry() };
    // SAFETY: as above.
    unsafe { list.attach(cursor_ptr) };
    let between = |flags: u64| {
        // The cursor stays attached across the window: an unregister moves it
        // off the thread it unlinks.
        // SAFETY: paired with the lock_raw that returned flags.
        unsafe { THREAD_REGISTRY_LOCK.unlock_raw(flags) };
        crate::cap::object::interrupt_window();
        // SAFETY: lock serialises all registry access.
        unsafe { THREAD_REGISTRY_LOCK.lock_raw() }
    };
    // SAFETY: the lock is held with flags `saved`, the cursor is attached,
    // and `between` releases the lock, opens a window with none held (the
    // caller holds none, by the contract), and retakes it.
    let end = unsafe { walk_batched(cursor_ptr, &mut saved, f, between) };
    // SAFETY: the lock is held (`between` returns holding it) and the cursor
    // attached.
    let list = unsafe { registry() };
    // SAFETY: as above.
    unsafe { list.detach(cursor_ptr) };
    // SAFETY: paired with the last lock_raw.
    unsafe { THREAD_REGISTRY_LOCK.unlock_raw(saved) };
    if end == WalkEnd::Cycle
    {
        crate::fatal("thread registry: cycle detected during object teardown walk");
    }
}
