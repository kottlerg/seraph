// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/thread_registry.rs

//! Live-thread registry — every live TCB, on one intrusive doubly-linked list
//! per CPU.
//!
//! Threads are spliced in at construction ([`register`]) and removed at dealloc
//! ([`unregister`]), both under the lock of the list of the CPU that made the
//! thread, which its TCB names for life (`registry_cpu`). No create or delete
//! takes a lock every other one takes. The softlockup
//! watchdog walks the lists ([`try_walk_batch`]) to enumerate `Blocked` waiters
//! that the per-CPU `current` dump cannot reach: the lost-wakeup victim in #351
//! is a `Blocked` thread referenced only by the IPC object it parked on, invisible
//! to a `current`-only dump. Object teardown walks them ([`for_each`]) to find
//! and stop every thread bound to a dying `CSpace` or `AddressSpace`
//! (`sched::stop_bound_batch`), and to withdraw a dying `IoPort`'s
//! bindings and free a dying `CSpace`'s port-binding tables
//! (`cap::ioport_bindings`). The address-space hold and release walk them
//! ([`for_each`]) to find every thread of the held space.
//!
//! The list locks sit above every IPC-source, sleep-list, `sched_lock`, and
//! run-queue lock, and at most one of them is held at a time; their ordering
//! and the rule that none is ever held while waiting on another CPU's progress
//! are specified in core/kernel/docs/scheduling-internals.md § Lock Hierarchy,
//! rule 3.
//!
//! A registry holds as many threads as memory backs, so no walk holds a lock
//! for more than one batch ([`REGISTRY_BATCH_COST`]): between batches it
//! releases the lock, a walk made by a syscall opens an `interrupt_window`,
//! and a watchdog walk, which runs in interrupt context, takes one batch per
//! call and resumes at a later tick ([`TryWalk`]). A walk takes every list in
//! turn, an empty one too, and keeps its place in a cursor that [`unregister`]
//! moves past the thread it unlinks ([`super::split_registry`],
//! [`super::registry_list`]), so it visits every thread registered for
//! its whole span once, and none after its unregister, whatever registers and
//! unregisters run between its batches; it may miss only a thread registered
//! after it began, whose creator then sees everything the walker did before
//! the walk. A walk that takes more steps on a list than the list held when it
//! came to it has met a list corrupted into a cycle: the watchdog walk goes on
//! with the next list (it is already inside a fatal stall dump), the teardown
//! walk halts the kernel, since a thread it cannot enumerate could still be
//! running on the object being freed.
//! See core/kernel/docs/scheduling-internals.md § Thread Registry.

#![cfg(not(test))]

use super::PerCpuSlab;
use super::registry_list::{BatchEnd, RegistryLinks, RegistryNode};
use super::split_registry::{CpuList, SplitNode, SplitRegistry};
use super::thread::ThreadControlBlock;

pub use super::split_registry::TryBatch;

/// A walk of the registry that resumes across calls of [`try_walk_batch`], one
/// batch of [`REGISTRY_BATCH_COST`] per call. The walks of the watchdog (the
/// owed-wake scan and the dump) each own one, so a walk from interrupt context
/// masks interrupts for one batch per call, whatever the number of live
/// threads.
pub type TryWalk = super::split_registry::TryWalk<ThreadControlBlock>;

/// The place of a teardown's walk, which resumes at its next batch
/// ([`walk_batch`]).
pub type Walk = super::split_registry::Walk<ThreadControlBlock>;

/// The registry slab: one list per CPU.
const THREAD_LISTS_SLAB: PerCpuSlab = PerCpuSlab::of::<CpuList<ThreadControlBlock>>("THREAD_LISTS");
const _: () = assert!(
    THREAD_LISTS_SLAB.sized_at_every_width(),
    "THREAD_LISTS slab overflows"
);

/// Base pointer of the `[CpuList; cpu_count]` array [`init_storage`] makes.
static THREAD_LISTS_PTR: core::sync::atomic::AtomicPtr<CpuList<ThreadControlBlock>> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// Allocate the registry's lists, one per CPU of `cpus`.
///
/// # Safety
/// Phase 4, on the single boot thread, once, with `cpus` equal to
/// `CPU_COUNT`, before any thread is registered.
pub unsafe fn init_storage(cpus: usize, allocator: &mut crate::mm::BuddyAllocator)
{
    let base = super::alloc_per_cpu_slab::<CpuList<ThreadControlBlock>>(
        THREAD_LISTS_SLAB,
        cpus,
        allocator,
    );
    for cpu in 0..cpus
    {
        // SAFETY: the slab covers `cpus` lists.
        let slot = unsafe { base.add(cpu) };
        // SAFETY: slot is an aligned slot of the fresh slab, which nothing
        // else reaches before THREAD_LISTS_PTR is published below.
        unsafe { core::ptr::write(slot, CpuList::new()) };
    }
    THREAD_LISTS_PTR.store(base, core::sync::atomic::Ordering::Release);
}

/// The registry.
fn registry() -> SplitRegistry<'static, ThreadControlBlock>
{
    let base = THREAD_LISTS_PTR.load(core::sync::atomic::Ordering::Acquire);
    if base.is_null()
    {
        // Before Phase 4 no thread is registered.
        return SplitRegistry::new(&[]);
    }
    let cpus = super::CPU_COUNT.load(core::sync::atomic::Ordering::Relaxed) as usize;
    // SAFETY: init_storage made and initialised `CPU_COUNT` lists before it
    // published the slab, which is never freed.
    SplitRegistry::new(unsafe { core::slice::from_raw_parts(base, cpus) })
}

impl RegistryNode for ThreadControlBlock
{
    unsafe fn links(node: *mut Self) -> *mut RegistryLinks<Self>
    {
        // SAFETY: node is a valid TCB (contract).
        unsafe { &raw mut (*node).registry }
    }
}

impl SplitNode for ThreadControlBlock
{
    unsafe fn home(node: *mut Self) -> usize
    {
        // SAFETY: node is a valid TCB (contract); the field is never written
        // after its construction.
        unsafe { (*node).registry_cpu as usize }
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

/// Cost units one registry walk spends before it releases the list lock it
/// holds (and, in a syscall, opens an `interrupt_window`): 64 threads passed
/// or lists taken, or 8 threads acted on. The live threads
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

/// Splice `tcb` onto the head of the list its `registry_cpu` names, behind
/// every walk on that list.
///
/// # Safety
/// `tcb` must be a valid, freshly-constructed TCB that is not already on the
/// registry, whose `registry_cpu` is below `CPU_COUNT`.
pub unsafe fn register(tcb: *mut ThreadControlBlock)
{
    // SAFETY: tcb is valid and on no list (contract), and unregister precedes
    // its free.
    unsafe { registry().insert(tcb) };
}

/// Remove `tcb` from the live-thread registry, moving every walk whose next
/// thread it is on to the thread after it. A no-op for a TCB that was never
/// registered (both links null and not the head), so it is safe to call on the
/// dealloc path regardless of whether the thread was ever linked.
///
/// Must run before the TCB storage is freed: a walk dereferences a thread only
/// under the lock of the thread's list, and holds no pointer to one across a
/// release of it but its cursor, which this moves on, so an unlink that
/// precedes the free guarantees no walk observes a dangling node.
///
/// # Safety
/// `tcb` must be a valid TCB pointer that is not concurrently freed.
pub unsafe fn unregister(tcb: *mut ThreadControlBlock)
{
    // SAFETY: tcb is valid (contract), on its own CPU's list or on none.
    let _ = unsafe { registry().remove(tcb) };
}

/// Take `walk` on by one batch, invoking `f` on each registered TCB pointer
/// it reaches, which returns what its visit cost; a walk that has not begun,
/// or whose last call ended it, begins at the first list.
///
/// Never waits: a held list lock (a `register` or `unregister` on that CPU's
/// list, another walk's batch there, or a CPU that died holding it) or a call
/// of another CPU on the same walk returns [`TryBatch::Contended`], or
/// [`TryBatch::More`] when the call had moved on first. A lock is held for one
/// batch at most, and no `interrupt_window` opens: the watchdog
/// calls it in interrupt context. A walk visits every thread registered for
/// its whole span once, across its calls, and none after its unregister; it
/// may miss a thread registered after it began.
///
/// # Safety
/// `f` must not register, unregister or free any thread (it runs under a
/// list's lock), nor keep a TCB pointer past its return. It may
/// read through the TCB pointer, and it may take locks that order after
/// the list locks (the TCB's `sched_lock`, and under it the lock of
/// the source the TCB is bound to) only by try-lock, releasing each before it
/// returns. The one lock it may wait for is the kernel console's
/// `CONSOLE_LOCK` (`kprintln_direct!`), a leaf spin lock no holder keeps across an
/// acquisition of any other lock, so its holder never waits on this walk.
pub unsafe fn try_walk_batch(
    walk: &'static TryWalk,
    mut f: impl FnMut(*mut ThreadControlBlock) -> Visit,
) -> TryBatch
{
    // SAFETY: `f` as the contract says; the lists are never freed.
    unsafe { registry().try_walk_batch(walk, REGISTRY_BATCH_COST, |tcb| f(tcb).cost()) }
}

/// Take `walk` on by one batch of [`REGISTRY_BATCH_COST`], invoking `f` on the
/// registered TCB pointers it reaches, and return whether it has ended: the
/// walk of an object teardown, whose batches several threads may make in turn.
///
/// Blocks on each list's lock (teardown must not skip a thread the way the
/// watchdog may) and visits every thread registered for the walk's whole span:
/// a list corrupted into a cycle is a fatal invariant break, because a
/// thread this walk cannot reach could still be running on the object being
/// freed. A thread registered after the walk began may be missed, and one
/// unregistered before the walk reached it is not visited. While `f` runs
/// its TCB cannot be unregistered — and so cannot be freed, since every free
/// is preceded by [`unregister`] — but `f` must not wait for another CPU: a
/// CPU spinning on the list's lock inside [`register`] cannot deschedule, so a
/// wait for it here deadlocks. No lock is held between two batches.
///
/// # Safety
/// No lock is held. `f` must not register or unregister any thread, nor keep a
/// TCB pointer past its return; it returns what its visit cost. It may take
/// IPC-source, sleep-list, `sched_lock`, and run-queue locks (all ordered
/// after the list locks) but must not block or spin on another CPU's progress.
/// `walk` is valid, stays in place until it has ended, and is taken on by one
/// call at a time.
pub unsafe fn walk_batch(
    walk: *mut Walk,
    mut f: impl FnMut(*mut ThreadControlBlock) -> Visit,
) -> bool
{
    // SAFETY: no lock is held and `f` and `walk` are as the contract says.
    match unsafe { registry().walk_batch(walk, REGISTRY_BATCH_COST, |tcb| f(tcb).cost()) }
    {
        BatchEnd::More => false,
        BatchEnd::End => true,
        BatchEnd::Cycle =>
        {
            crate::fatal("thread registry: cycle detected during object teardown walk")
        }
    }
}

/// Walk the live-thread registry ([`walk_batch`]) to its end, with an
/// `interrupt_window` between two batches, so the walk masks interrupts for
/// one batch at a time whatever the number of live threads: the walk of an
/// address-space hold or release and of an `IoPort` withdrawal.
///
/// # Safety
/// As for [`walk_batch`], and the caller may take interrupts.
pub unsafe fn for_each(mut f: impl FnMut(*mut ThreadControlBlock) -> Visit)
{
    let mut walk = Walk::new();
    let walk: *mut Walk = &raw mut walk;
    // SAFETY: caller contract; the walk stays on this frame until it has ended.
    while !unsafe { walk_batch(walk, &mut f) }
    {
        crate::cap::object::interrupt_window();
    }
}
