// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/thread.rs

//! Thread Control Block (TCB) definition.
//!
//! Each kernel thread has exactly one TCB, constructed in place in the Thread
//! slab retyped from a Memory capability (idle TCBs in the Phase 4 per-CPU slab).
//!
//! Key fields:
//! - `address_space`: typed pointer to the user address space (null for kernel threads).
//! - `cspace`: typed pointer to the capability space.
//! - `ipc_state`: IPC blocking state.
//! - `ipc_msg`: inline message buffer for IPC transfer.
//! - `reply_tcb`: pointer to the thread to wake on IPC reply.
//! - `trap_frame`: pointer to the user register snapshot on the kernel stack.
//! - `is_user`: true for user-mode threads.
//! - `ipc_buffer`: the per-thread IPC buffer page, checked at creation.
//! - `wakeup_value`: value deposited by the waker that claims this thread's IPC
//!   wait (notification bits, event payload, wait-set badge, or 0 for a timeout
//!   or drain); `wakeup_tag` carries an event entry's second word beside it.
//!
//! Each field that is neither atomic nor a lock names its owner in its rustdoc,
//! as the bare-field exception of docs/coding-standards.md § Concurrency
//! requires; the owners are recorded in core/kernel/docs/scheduling-internals.md
//! § Cross-CPU TCB Ownership.

use crate::arch::current::context::SavedState;

// ── Death notification observers ─────────────────────────────────────────────

/// One death-observer node: an event queue, a caller-chosen correlator, and
/// the link that chains it into its owner's observer list
/// ([`DeathObserverChain`]).
///
/// Nodes are funded by the queue that receives the posts: an `EventQueue`
/// created with an observer count carries that many nodes inline in its
/// retype slot, on a free list under its lock
/// (`ipc::event_queue::event_queue_take_observer`). A bind takes one and links
/// it into the thread's or address space's chain; the owner's teardown (the
/// teardown of a `Thread` or an `AddressSpace`) returns it. A linked node
/// owns one reference on its `EventQueueObject`, taken at bind and released by
/// that teardown, so the queue, and the node inside it, outlive every post
/// through the binding however the queue's capabilities are deleted
/// (core/kernel/docs/capability-internals.md § Kernel Object Reference
/// Counting).
///
/// `next` and `correlator` are bare fields owned by the lock of the list
/// holding the node: the queue's `lock` while the node is on its free list,
/// the owner thread's `sched_lock` or the owner address space's `death_lock`
/// while it is bound to an owner, the sole-reference table's lock
/// (`cap::sole_reference::SoleReferenceTable`) while it is on a table chain
/// (the bare-field exception of docs/coding-standards.md
/// § Concurrency; core/kernel/docs/ipc-internals.md § Event Queue). A death
/// walk reads a bound node's fields without the lock, after reading the chain
/// head under it, because a linked node is never rewritten until the owner's
/// teardown takes the chain. `eq` is fixed at the queue's creation.
pub struct DeathObserver
{
    /// Next node in the owner's chain, or in the queue's free list; null at
    /// the end. Owned by the lock of the list holding the node (see above).
    pub next: *mut DeathObserver,
    /// The event queue object this node belongs to and posts to. Fixed at the
    /// queue's creation.
    pub eq: *mut crate::cap::object::EventQueueObject,
    /// Caller-chosen routing tag, set at bind under the owner's lock and reset
    /// on return under the queue's (see above). Delivered as the tag word of
    /// the posted death entry. Opaque to the kernel.
    pub correlator: u64,
}

// SAFETY: a node is a (link, queue, correlator) triple. It is written only on
// no list or under the lock of the list holding it (the queue's `lock` on its
// free list, the thread's `sched_lock` or the address space's `death_lock` on
// an owner chain, the sole-reference table's lock on a table chain), and read
// by a death walk only after the owner's lock published it; `eq` is
// dereferenced only while the node's reference keeps the queue live.
unsafe impl Send for DeathObserver {}
// SAFETY: same rationale as `Send`.
unsafe impl Sync for DeathObserver {}

/// An owner's list of bound death observers, linked through
/// [`DeathObserver::next`]. Binds push at the head; a death walk reads the
/// head under the owner's lock and then follows links without it, which is
/// sound because a linked node's `next` never changes until the owner's
/// teardown takes the whole chain.
pub struct DeathObserverChain
{
    head: *mut DeathObserver,
}

// SAFETY: the chain is a single head pointer owned by the owner's lock (see
// `DeathObserver`).
unsafe impl Send for DeathObserverChain {}
// SAFETY: same rationale as `Send`.
unsafe impl Sync for DeathObserverChain {}

impl DeathObserverChain
{
    /// An empty chain.
    pub const fn new() -> Self
    {
        Self {
            head: core::ptr::null_mut(),
        }
    }

    /// Link `node` at the head.
    ///
    /// # Safety
    /// `node` must be valid, on no list, and outlive its membership; the
    /// caller holds the owner's lock.
    pub unsafe fn push(&mut self, node: *mut DeathObserver)
    {
        // SAFETY: node valid and unlinked (contract).
        unsafe { (*node).next = self.head };
        self.head = node;
    }

    /// The first node, or null when empty. The caller follows `next` links
    /// from it.
    pub fn first(&self) -> *mut DeathObserver
    {
        self.head
    }

    /// Empty the chain, returning its former first node; the caller owns
    /// every node reachable from it.
    pub fn take(&mut self) -> *mut DeathObserver
    {
        core::mem::replace(&mut self.head, core::ptr::null_mut())
    }

    /// Put back `rest`, what is left of the chain that [`Self::take`] returned
    /// last; the owner's teardown has released the nodes before it.
    pub fn put_back(&mut self, rest: *mut DeathObserver)
    {
        debug_assert!(
            self.head.is_null(),
            "put_back: an observer was bound to a dying owner"
        );
        self.head = rest;
    }
}

/// Call `f` on each node of the chain starting at `first`, reading each
/// node's `next` before `f` runs so `f` may relink the node.
///
/// # Safety
/// Every node reachable from `first` must be valid until `f` returns for it,
/// and no other path may change their links during the walk.
pub unsafe fn for_each_observer(first: *mut DeathObserver, mut f: impl FnMut(*mut DeathObserver))
{
    let mut node = first;
    while !node.is_null()
    {
        // SAFETY: node valid (contract); next is read before f may relink it.
        let next = unsafe { (*node).next };
        f(node);
        node = next;
    }
}

// ── ExtendedState ─────────────────────────────────────────────────────────────

/// Per-thread extended-state (FPU, SIMD, vector) save area and the record of
/// where it was last loaded.
///
/// `area` points at a page-aligned arch-specific save area (XSAVE layout
/// on x86-64; F/D register file plus V state on RISC-V), carved from the
/// Thread retype slot and reclaimed with it. Null on threads that never
/// touch FP/SIMD/V (idle TCBs). Thread creation writes the initial state into
/// it (`arch::current::fpu::init_save_area`).
///
/// Discipline (`sched::fpu_switch`): a user thread's state is live in the
/// registers whenever it runs in user mode. On every switch-out
/// `arch::current::fpu::switch_out_save` saves the live registers into `area`
/// (XSAVE on x86-64; on RISC-V the F/D and V files that are Dirty), and the
/// CPU's `fpu_owner` keeps naming the thread. On switch-in
/// `arch::current::fpu::switch_in_restore` loads `area` unless the CPU's
/// `fpu_owner` names the thread and `fpu_cpu` names the CPU, and records both.
pub struct ExtendedState
{
    pub area: *mut u8,
    /// The CPU whose registers were last loaded from `area`;
    /// [`fpu_switch::NO_CPU`](super::fpu_switch::NO_CPU) until the first load.
    /// Written only together with that load, by the CPU switching the thread in
    /// or by the thread's own riscv64 first-use trap; Relaxed, ordered across
    /// CPUs by `context_saved` (Release at the switch-out, Acquire before the
    /// switch-in).
    pub fpu_cpu: core::sync::atomic::AtomicU32,
    /// riscv64: the thread has used F/D or V (its first-use trap ran). Until
    /// then it runs with `sstatus.FS`/`VS` Off and switch-in loads nothing.
    /// Written once, by the thread's own trap; ordered as `fpu_cpu` is.
    #[cfg(target_arch = "riscv64")]
    pub in_use: core::sync::atomic::AtomicBool,
}

impl ExtendedState
{
    /// No save area: for threads that never touch FP/SIMD/V state (idle TCBs).
    pub const fn empty() -> Self
    {
        Self::from_raw(core::ptr::null_mut())
    }

    /// Construct a populated `ExtendedState` from the per-thread save-area
    /// pages that thread creation carves from the Thread retype slot
    /// (`sys_cap_create_thread`; init's thread in `kernel_entry_post_rebase`).
    /// No CPU has loaded it yet, whatever thread a CPU's `fpu_owner` names at
    /// this TCB's address.
    pub const fn from_raw(area: *mut u8) -> Self
    {
        Self {
            area,
            fpu_cpu: core::sync::atomic::AtomicU32::new(super::fpu_switch::NO_CPU),
            #[cfg(target_arch = "riscv64")]
            in_use: core::sync::atomic::AtomicBool::new(false),
        }
    }
}

// SAFETY: `area` is dereferenced only on the CPU that runs or switches the
// owning thread: the save in `switch_out_save`, which `schedule()` calls with
// interrupts masked before the `switch()` that publishes `context_saved = 1`
// (Release); the load in `switch_in_restore`, which runs after the dispatching
// CPU's Acquire of the incoming thread's `context_saved`; and the load in the
// thread's own riscv64 first-use trap. `SYS_THREAD_READ_REGS` reads it
// only for a held thread, after that edge. The other fields are atomics.
unsafe impl Send for ExtendedState {}

// ── IpcThreadState ────────────────────────────────────────────────────────────

/// IPC blocking reason for a thread in the `Blocked` state.
///
/// Threads not involved in IPC have `None`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcThreadState
{
    /// Not blocked on IPC.
    None,
    /// Blocked waiting for a receiver to call `recv` on an endpoint.
    BlockedOnSend,
    /// Blocked waiting for a caller to `call` an endpoint.
    BlockedOnRecv,
    /// Blocked waiting for a `reply` after a `call`.
    BlockedOnReply,
    /// Suspended awaiting a fault-handler reply after a kernel-unresolvable
    /// fault was delivered to the thread's bound fault-handler endpoint.
    ///
    /// Distinct from [`Self::BlockedOnReply`] because resume semantics differ:
    /// a fault-blocked thread resumes by re-executing its faulting instruction
    /// (or continuing from a handler-modified PC), not by returning a syscall
    /// value. Cancellation returns no `Interrupted`. A cancellation by a
    /// change of the binding delivers the fault again when the thread next runs.
    /// A cancellation from
    /// the handler's side kills the thread, or, for the fault of a restartable
    /// syscall's user copy, fails that syscall with `InvalidAddress`, or, for an
    /// upcall delivery, drops the upcall and resumes the thread. The
    /// disposition is carried in `ThreadControlBlock::fault_outcome`. See
    /// `docs/fault-handling.md`.
    BlockedOnFault,
    /// Blocked waiting for a notification bitmask to become non-zero.
    BlockedOnNotification,
    /// Blocked waiting for an event queue to receive an entry.
    BlockedOnEventQueue,
    /// Blocked waiting for any member of a wait set to become ready.
    BlockedOnWaitSet,
}

impl IpcThreadState
{
    /// Whether a thread in this state waits on a source, an object whose state
    /// starts with a [`SourceHeader`](crate::ipc::source::SourceHeader) and
    /// which `blocked_on_object` names. A thread that waits for a reply names
    /// the server's TCB there, and one that only sleeps nothing.
    pub const fn waits_on_source(self) -> bool
    {
        match self
        {
            Self::BlockedOnSend
            | Self::BlockedOnRecv
            | Self::BlockedOnNotification
            | Self::BlockedOnEventQueue
            | Self::BlockedOnWaitSet => true,
            Self::None | Self::BlockedOnReply | Self::BlockedOnFault => false,
        }
    }

    /// This state's code in a carry word (`sched::sleep_home::CarrySnap`).
    pub const fn carry_code(self) -> u8
    {
        match self
        {
            Self::None => 0,
            Self::BlockedOnSend => 1,
            Self::BlockedOnRecv => 2,
            Self::BlockedOnReply => 3,
            Self::BlockedOnFault => 4,
            Self::BlockedOnNotification => 5,
            Self::BlockedOnEventQueue => 6,
            Self::BlockedOnWaitSet => 7,
        }
    }

    /// The state whose [`carry_code`](Self::carry_code) is `code`, if any.
    pub const fn from_carry_code(code: u8) -> Option<Self>
    {
        match code
        {
            0 => Some(Self::None),
            1 => Some(Self::BlockedOnSend),
            2 => Some(Self::BlockedOnRecv),
            3 => Some(Self::BlockedOnReply),
            4 => Some(Self::BlockedOnFault),
            5 => Some(Self::BlockedOnNotification),
            6 => Some(Self::BlockedOnEventQueue),
            7 => Some(Self::BlockedOnWaitSet),
            _ => None,
        }
    }
}

// ── ThreadState ───────────────────────────────────────────────────────────────

/// Lifecycle state of a thread.
///
/// The transitions, their triggers, and the locks each holds are specified in
/// core/kernel/docs/scheduling-internals.md § `ThreadState` Transitions. `Exited`
/// is terminal; the TCB is freed only by `dealloc_object(Thread)` when the
/// Thread object's last capability goes.
///
/// `#[repr(u8)]` makes the value one byte whose discriminant a volatile probe
/// reads alone (`sched::running_thread_stopped`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ThreadState
{
    /// Allocated but not yet started.
    Created,
    /// Runnable; in a CPU run queue.
    Ready,
    /// Currently executing on a CPU.
    Running,
    /// Waiting on IPC, a notification, or a timer.
    Blocked,
    /// Kept from running by a hold of its address space
    /// (core/kernel/docs/thread-lifecycle-and-sleep.md § Address-Space Hold),
    /// whose release starts it.
    Stopped,
    /// Finished; TCB will be freed.
    Exited,
}

// ── EnqueueBreadcrumb ─────────────────────────────────────────────────────────

/// Debug-only record of the most recent run-queue link of a TCB.
///
/// Captured under the owning `PerCpuScheduler.lock` after each successful
/// enqueue so the `RunQueue::enqueue` and `PerCpuScheduler::enqueue`
/// double-enqueue tripwires can name the *prior* link site (the panic banner
/// names only the current caller). Diagnoses the "Ready ⇒ linked on exactly
/// one queue" double-enqueue class (#244, #289, #352). Stripped entirely in
/// release builds.
#[cfg(debug_assertions)]
#[derive(Clone, Copy, Debug)]
pub struct EnqueueBreadcrumb
{
    /// Call site that performed the prior enqueue (`#[track_caller]` location).
    pub site: &'static core::panic::Location<'static>,
    /// CPU whose run queue linked the TCB.
    pub cpu: u32,
    /// `ipc_state` observed at the prior enqueue.
    pub ipc_state: IpcThreadState,
    /// `resident_cpu` observed at the prior enqueue, captured before that
    /// link's post-link retarget — i.e. the thread's home as of the link
    /// *before* the prior one, pinning where a double-linked TCB came from.
    pub resident_cpu: u32,
}

// ── Placement counters ────────────────────────────────────────────────────────

/// A thread's placement counters, the counts `SYS_CAP_INFO`'s
/// `CAP_INFO_THREAD_PLACEMENT` reads (core/kernel/docs/scheduler.md
/// § Placement Counters). Diagnostics: no kernel path reads them to decide.
///
/// Every increment of a link's counter holds the thread's `sched_lock`
/// ([`Self::count`]), so each has one writer at a time and a load and a store
/// make the increment. The two counters of the synchronous wake
/// (`sync_wakes`, `sync_local`) are counted where the pass or the rule
/// decides, which holds no lock of the thread, so each increment is one
/// `Relaxed` atomic add. A reader takes no lock and reads each counter `Relaxed`, a snapshot.
/// Each counter is free-running and wraps.
pub struct PlacementCounts
{
    /// Wakes that linked the thread on a CPU other than the waker's.
    pub remote_wakes: core::sync::atomic::AtomicU32,
    /// Remote wakes that found their CPU running its idle thread.
    pub idle_wakes: core::sync::atomic::AtomicU32,
    /// Wakes that linked the thread on a CPU other than its `resident_cpu`.
    pub wake_moves: core::sync::atomic::AtomicU32,
    /// Load-balancer pulls, idle pushes and RT pushes that moved the thread to
    /// another CPU.
    pub pulls: core::sync::atomic::AtomicU32,
    /// Wakes with the synchronous hint that the pass placed on the waker's
    /// CPU, or whose placement reached the synchronous wake rule: the thread
    /// had no hard affinity and no context save in flight.
    pub sync_wakes: core::sync::atomic::AtomicU32,
    /// Of those, the wakes the pass or the rule placed on the waker's CPU.
    pub sync_local: core::sync::atomic::AtomicU32,
    /// Of the pulls, those that took the thread out of its source CPU's front
    /// segment while a scan for that puller skips the segment: none, unless
    /// the scan breaks the segment's rule.
    pub front_steals: core::sync::atomic::AtomicU32,
}

impl PlacementCounts
{
    /// Every counter at zero, a new thread's.
    pub const fn new() -> Self
    {
        Self {
            remote_wakes: core::sync::atomic::AtomicU32::new(0),
            idle_wakes: core::sync::atomic::AtomicU32::new(0),
            wake_moves: core::sync::atomic::AtomicU32::new(0),
            pulls: core::sync::atomic::AtomicU32::new(0),
            sync_wakes: core::sync::atomic::AtomicU32::new(0),
            sync_local: core::sync::atomic::AtomicU32::new(0),
            front_steals: core::sync::atomic::AtomicU32::new(0),
        }
    }

    /// Add one to `counter`, a counter of this set, wrapping. The caller holds
    /// the `sched_lock` of the thread the set belongs to, which serialises every
    /// increment, so the load and the store need no atomic read-modify-write.
    pub fn count(counter: &core::sync::atomic::AtomicU32)
    {
        use core::sync::atomic::Ordering;
        counter.store(
            counter.load(Ordering::Relaxed).wrapping_add(1),
            Ordering::Relaxed,
        );
    }
}

// ── Park disposition ──────────────────────────────────────────────────────────

/// No deposit yet for the current park episode. A `sys_ipc_call` resume
/// observing this was woken by nothing that owed it a wake (spurious,
/// fail-closed); a non-call park resume observing this took a genuine wake
/// whose deposit it reads normally (fail-open).
pub const PARK_DISPOSITION_NONE: u8 = 0;

/// A reply message was deposited into `ipc_msg` (`reply_to_call`'s reply or
/// its synthetic failure reply). Stamped only
/// for reply-bound (`sys_ipc_call`) episodes.
pub const PARK_DISPOSITION_REPLY: u8 = 1;

/// The park was cancelled (an upcall, the thread's teardown, the dealloc of its
/// notification, event queue, wait set, or server thread, a refusal of the
/// park commit, or, for a receive, the endpoint's interrupt drain, when a
/// capability with the Receive right that a receive was made through left its
/// slot or was sent in a call, and others are left); the resume returns
/// `Interrupted` and must not read the wake deposit
/// (`ipc_msg`/`wakeup_value`/`wakeup_tag`).
pub const PARK_DISPOSITION_INTERRUPTED: u8 = 2;

/// The park's timeout expired: the sleep-list timer claimed it through
/// `syscall::thread::cancel_for_timeout`. Stamped on every timed IPC park
/// (`SYS_IPC_CALL`, `SYS_IPC_RECV`, `SYS_IPC_REPLY_RECV`, `SYS_WAIT_SET_WAIT`,
/// `SYS_NOTIFICATION_WAIT`, `SYS_EVENT_RECV`); the resume returns what its
/// timeout returns and must not read the wake deposit.
pub const PARK_DISPOSITION_TIMED_OUT: u8 = 3;

/// The park's endpoint has no receiver left: the last capability with the
/// Receive right on it went while the thread was queued in `SYS_IPC_CALL` or
/// parked in `SYS_IPC_RECV` or `SYS_IPC_REPLY_RECV`, and the endpoint's drain
/// claimed the park (`ipc::endpoint::release_waiters`). The resume returns
/// `NoReceiver` and must not read the wake deposit.
pub const PARK_DISPOSITION_NO_RECEIVER: u8 = 4;

/// The call episode a `park_seq` value belongs to. A park commit
/// (`commit_blocked_under_local_lock`) advances `park_seq` to the next even
/// value and a reply rebind (`commit_reply_rebind_under_local_lock`) sets its
/// low bit, so the two parks of one `SYS_IPC_CALL` (send queue, then reply)
/// share an episode while every other commit starts a new one.
#[inline]
pub const fn call_episode(park_seq: u32) -> u32
{
    park_seq >> 1
}

/// Whether the timer's expiry of a popped park (`popped`, `popped_seq`, its
/// sleep-list snapshot) may claim the thread's current park (`live`,
/// `live_seq`), outside a fault delivery: a call's send or reply park of the
/// same call episode ([`call_episode`]), or the same receive, wait-set,
/// notification or event-queue park, `park_seq` and all. A later park of the
/// thread, on the same source or another, has a later `park_seq` (every park
/// commit advances it), so an expiry carried past the thread's wake never
/// claims the wait the thread parked in next
/// (core/kernel/docs/thread-lifecycle-and-sleep.md § Sleep List Invariants,
/// invariant 6).
#[inline]
#[must_use]
pub fn timeout_may_claim(
    popped: IpcThreadState,
    popped_seq: u32,
    live: IpcThreadState,
    live_seq: u32,
) -> bool
{
    use IpcThreadState::{
        BlockedOnEventQueue, BlockedOnFault, BlockedOnNotification, BlockedOnRecv, BlockedOnReply,
        BlockedOnSend, BlockedOnWaitSet, None,
    };
    match popped
    {
        BlockedOnSend | BlockedOnReply =>
        {
            matches!(live, BlockedOnSend | BlockedOnReply)
                && call_episode(live_seq) == call_episode(popped_seq)
        }
        BlockedOnRecv | BlockedOnWaitSet | BlockedOnNotification | BlockedOnEventQueue =>
        {
            live == popped && live_seq == popped_seq
        }
        None | BlockedOnFault => false,
    }
}

/// Stamp `tcb`'s current park episode with `disposition`.
///
/// The Release store pairs with the resume side's Acquire load, ordering the
/// deposit payload (e.g. the `ipc_msg` write) before the resume's reads; the
/// debug episode stamp is written first so the resume's tripwire observes it
/// alongside the disposition.
///
/// # Safety
/// `tcb` must be a valid TCB whose park-episode wake claim the caller has
/// exclusively won (`reply_tcb` CAS/swap, a wait-queue unlink or waiter-slot
/// clear under the source lock, a plain sleeper's `Blocked` + `ipc_state ==
/// None` snapshot in `cancel_ipc_block`, or a failed park commit's binding
/// teardown under the continuously-held source lock; see
/// core/kernel/docs/ipc-internals.md § Park Dispositions and Episodes).
/// Exactly one stamp per episode.
#[inline]
pub unsafe fn stamp_park_deposit(tcb: *mut ThreadControlBlock, disposition: u8)
{
    #[cfg(debug_assertions)]
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "both accesses are to atomic fields of `tcb`, valid by the caller's contract"
    )]
    // SAFETY: tcb valid per caller contract; the exclusive claim makes this
    // the episode's only deposit-side episode write.
    unsafe {
        (*tcb).deposit_episode.store(
            (*tcb)
                .park_episode
                .load(core::sync::atomic::Ordering::Relaxed),
            core::sync::atomic::Ordering::Relaxed,
        );
    }
    // SAFETY: tcb valid per caller contract; the exclusive claim makes this
    // the episode's only disposition write.
    unsafe {
        (*tcb)
            .park_disposition
            .store(disposition, core::sync::atomic::Ordering::Release);
    }
}

/// Stamp `tcb`'s current park episode without touching `park_disposition` —
/// the fault-protocol arms, whose disposition lives in `fault_outcome`.
///
/// # Safety
/// Same exclusive-claim contract as [`stamp_park_deposit`].
#[inline]
pub unsafe fn stamp_deposit_episode(tcb: *mut ThreadControlBlock)
{
    #[cfg(debug_assertions)]
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "both accesses are to atomic fields of `tcb`, valid by the caller's contract"
    )]
    // SAFETY: tcb valid per caller contract.
    unsafe {
        (*tcb).deposit_episode.store(
            (*tcb)
                .park_episode
                .load(core::sync::atomic::Ordering::Relaxed),
            core::sync::atomic::Ordering::Relaxed,
        );
    }
    #[cfg(not(debug_assertions))]
    let _ = tcb;
}

/// The kind of park episode a cancellation tears down, which selects what
/// [`stamp_cancelled_deposit`] and [`stamp_no_receiver_deposit`] stamp.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ParkKind
{
    /// A `sys_ipc_call` (or other non-fault) park: its resume reads
    /// `park_disposition`.
    Call,
    /// A fault-delivery park (`fault_dispatch`): its resume reads
    /// `fault_outcome`.
    Fault,
}

impl ParkKind
{
    /// The kind of a park whose blocking reason was `state`: a
    /// `BlockedOnFault` park is a fault episode, any other a call episode.
    pub fn of_blocked(state: IpcThreadState) -> Self
    {
        if state == IpcThreadState::BlockedOnFault
        {
            Self::Fault
        }
        else
        {
            Self::Call
        }
    }

    /// The kind of `tcb`'s current park, read from its `in_fault_delivery`
    /// flag: set for the whole of a fault-delivery park.
    ///
    /// # Safety
    /// `tcb` is a valid TCB whose park claim the caller holds, the owner of
    /// `in_fault_delivery` for a reader on another thread
    /// (core/kernel/docs/scheduling-internals.md § Cross-CPU TCB Ownership).
    pub unsafe fn of_sender(tcb: *const ThreadControlBlock) -> Self
    {
        // SAFETY: caller contract.
        if unsafe { (*tcb).in_fault_delivery }
        {
            Self::Fault
        }
        else
        {
            Self::Call
        }
    }
}

/// Stamp a park episode a cancellation from the handler's side ended (a later
/// receive of the server released the caller): a fault episode gets an
/// explicit `FAULT_OUTCOME_KILL` plus the episode stamp (its disposition
/// lives in `fault_outcome`), so the fault is unhandled; a call episode gets
/// [`PARK_DISPOSITION_INTERRUPTED`] so the caller resumes via the error path.
///
/// # Safety
/// Same exclusive-claim contract as [`stamp_park_deposit`].
#[inline]
pub unsafe fn stamp_cancelled_deposit(tcb: *mut ThreadControlBlock, kind: ParkKind)
{
    // SAFETY: the caller's exclusive-claim contract is this callee's.
    unsafe {
        stamp_ended_deposit(
            tcb,
            kind,
            crate::ipc::fault::FAULT_OUTCOME_KILL,
            PARK_DISPOSITION_INTERRUPTED,
        );
    }
}

/// Stamp a park episode its own thread's side ended before any reply: a
/// teardown's cancel, a park commit refused (a teardown, or a stray coalesced
/// wake), or a receive's rebind refused because the caller is dying. A fault
/// episode gets `FAULT_OUTCOME_REDELIVER` plus the episode stamp, so the
/// fault, or the upcall, is delivered again under the binding current when the
/// thread next runs (docs/fault-handling.md § Delivery, Resume, and Kill); a
/// call episode gets [`PARK_DISPOSITION_INTERRUPTED`] so the caller resumes
/// via the error path. A thread that dies instead never reads either.
///
/// # Safety
/// Same exclusive-claim contract as [`stamp_park_deposit`].
#[inline]
pub unsafe fn stamp_abandoned_deposit(tcb: *mut ThreadControlBlock, kind: ParkKind)
{
    // SAFETY: the caller's exclusive-claim contract is this callee's.
    unsafe {
        stamp_ended_deposit(
            tcb,
            kind,
            crate::ipc::fault::FAULT_OUTCOME_REDELIVER,
            PARK_DISPOSITION_INTERRUPTED,
        );
    }
}

/// Stamp a park episode on an endpoint that has no receiver left, claimed by
/// the endpoint's drain (`ipc::endpoint::release_waiters`): a fault episode
/// gets `FAULT_OUTCOME_NO_RECEIVER` plus the episode stamp, so the fault is
/// unhandled; any other park gets [`PARK_DISPOSITION_NO_RECEIVER`].
///
/// # Safety
/// Same exclusive-claim contract as [`stamp_park_deposit`].
#[inline]
pub unsafe fn stamp_no_receiver_deposit(tcb: *mut ThreadControlBlock, kind: ParkKind)
{
    // SAFETY: the caller's exclusive-claim contract is this callee's.
    unsafe {
        stamp_ended_deposit(
            tcb,
            kind,
            crate::ipc::fault::FAULT_OUTCOME_NO_RECEIVER,
            PARK_DISPOSITION_NO_RECEIVER,
        );
    }
}

/// Stamp an episode that ended without a reply: `fault_outcome` and the
/// episode stamp for a fault episode, `disposition` for any other.
///
/// # Safety
/// Same exclusive-claim contract as [`stamp_park_deposit`].
#[inline]
unsafe fn stamp_ended_deposit(
    tcb: *mut ThreadControlBlock,
    kind: ParkKind,
    fault_outcome: u8,
    disposition: u8,
)
{
    match kind
    {
        ParkKind::Fault =>
        {
            // SAFETY: tcb valid and claim won per caller contract.
            unsafe {
                (*tcb)
                    .fault_outcome
                    .store(fault_outcome, core::sync::atomic::Ordering::Release);
            }
            // SAFETY: the caller's exclusive-claim contract is this callee's.
            unsafe { stamp_deposit_episode(tcb) };
        }
        ParkKind::Call =>
        {
            // SAFETY: the caller's exclusive-claim contract is this callee's.
            unsafe { stamp_park_deposit(tcb, disposition) }
        }
    }
}

/// Open a non-call park episode: reset the disposition so a stale
/// `INTERRUPTED` from an earlier cancelled park cannot poison this one.
/// Must run while the thread still owns its wake fields — claimability
/// begins only when the source-side waiter registration is published.
///
/// Unlike `open_call_episode`, this does NOT advance the debug episode
/// counter: the open/stamp tripwire pairing holds only for call/fault
/// episodes, whose every legitimate wake stamps. The non-call surfaces'
/// genuine wakers deliberately leave the disposition `NONE` (fail-open) —
/// only cancellation claims stamp. See core/kernel/docs/ipc-internals.md
/// § Park Dispositions and Episodes.
///
/// # Safety
/// `tcb` must be the current thread's valid TCB, about to register as a
/// source waiter / sleeper.
#[inline]
pub unsafe fn open_park_episode(tcb: *mut ThreadControlBlock)
{
    // SAFETY: tcb is the running caller; the field is unclaimable until the
    // source-side registration publishes.
    unsafe {
        (*tcb)
            .park_disposition
            .store(PARK_DISPOSITION_NONE, core::sync::atomic::Ordering::Release);
    }
}

/// Consume a non-call park episode's disposition on resume: `true` means a
/// cancellation claim stamped `INTERRUPTED` and the caller must return
/// `Interrupted` without touching the (stale) wake deposit. `NONE` means a
/// genuine wake (or a refused park whose coalesced deposit stands) — the
/// caller proceeds on its normal deposit-read path (fail-open). The Acquire
/// pairs with the stamp's Release.
///
/// # Safety
/// `tcb` must be the current thread's valid TCB, resuming from a non-call
/// park.
#[inline]
pub unsafe fn consume_park_interrupted(tcb: *mut ThreadControlBlock) -> bool
{
    // SAFETY: tcb valid per caller contract.
    let disposition = unsafe {
        (*tcb)
            .park_disposition
            .load(core::sync::atomic::Ordering::Acquire)
    };
    // REPLY is stamped only by reply-bound (sys_ipc_call) claim sites, which
    // are unreachable from a non-call park episode.
    debug_assert!(
        disposition != PARK_DISPOSITION_REPLY,
        "non-call park resume with REPLY disposition",
    );
    // TIMED_OUT is stamped only on the parks that resume through
    // consume_park_cancel.
    debug_assert!(
        disposition != PARK_DISPOSITION_TIMED_OUT,
        "park resume with TIMED_OUT disposition outside consume_park_cancel",
    );
    // NO_RECEIVER is stamped only on endpoint parks, which resume through
    // consume_park_cancel (a receive) or the call's own disposition read.
    debug_assert!(
        disposition != PARK_DISPOSITION_NO_RECEIVER,
        "park resume with NO_RECEIVER disposition outside consume_park_cancel",
    );
    disposition == PARK_DISPOSITION_INTERRUPTED
}

/// How a non-call park that the sleep-list timer may cancel ended, read on
/// resume by [`consume_park_cancel`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ParkCancel
{
    /// A genuine wake, or a refused park whose coalesced deposit stands: the
    /// caller reads the deposit (fail-open, as [`consume_park_interrupted`]).
    None,
    /// A cancellation claim stamped [`PARK_DISPOSITION_INTERRUPTED`].
    Interrupted,
    /// The timer claim stamped [`PARK_DISPOSITION_TIMED_OUT`].
    TimedOut,
    /// The endpoint's drain stamped [`PARK_DISPOSITION_NO_RECEIVER`]: only on
    /// a `SYS_IPC_RECV` or `SYS_IPC_REPLY_RECV` receive park.
    NoReceiver,
}

/// [`consume_park_interrupted`] for the non-call parks whose timeout the
/// timer claims as a cancel (`SYS_IPC_RECV`, `SYS_IPC_REPLY_RECV`,
/// `SYS_WAIT_SET_WAIT`, `SYS_NOTIFICATION_WAIT`, `SYS_EVENT_RECV`): it also
/// reports a [`PARK_DISPOSITION_TIMED_OUT`]
/// stamp, and, for a receive, a [`PARK_DISPOSITION_NO_RECEIVER`] one. The
/// Acquire pairs with the stamp's Release.
///
/// # Safety
/// `tcb` must be the current thread's valid TCB, resuming from a non-call
/// park.
#[inline]
pub unsafe fn consume_park_cancel(tcb: *mut ThreadControlBlock) -> ParkCancel
{
    // SAFETY: tcb valid per caller contract.
    let disposition = unsafe {
        (*tcb)
            .park_disposition
            .load(core::sync::atomic::Ordering::Acquire)
    };
    debug_assert!(
        disposition != PARK_DISPOSITION_REPLY,
        "non-call park resume with REPLY disposition",
    );
    match disposition
    {
        PARK_DISPOSITION_INTERRUPTED => ParkCancel::Interrupted,
        PARK_DISPOSITION_TIMED_OUT => ParkCancel::TimedOut,
        PARK_DISPOSITION_NO_RECEIVER => ParkCancel::NoReceiver,
        _ => ParkCancel::None,
    }
}

// ── Carried timer expiry ──────────────────────────────────────────────────────

/// A thread's carried sleep-timer expiry (`ThreadControlBlock::expiry_carry`):
/// its carry word, which says whether a CPU's carry queue holds the thread and
/// holds the carried park's snapshot, and the thread's link in that queue
/// (`sched::expiry_carry`, `sched::sleep_home`).
pub struct ExpiryCarry
{
    /// Next thread of the carry queue that holds this one, or null at its
    /// tail. Written only by the CPU whose queue holds the thread, between
    /// its claim of the link and its release of it, both through `word`.
    pub next: *mut ThreadControlBlock,
    /// The carry word (`sched::sleep_home::CarryWord`): the queued bit and
    /// the carried park's IPC state code and `park_seq`. Changed only by a
    /// compare-exchange of a carrying CPU or the swap of the CPU retrying the
    /// thread.
    pub word: core::sync::atomic::AtomicU64,
}

impl ExpiryCarry
{
    /// Not carried.
    pub const fn new() -> Self
    {
        Self {
            next: core::ptr::null_mut(),
            word: core::sync::atomic::AtomicU64::new(0),
        }
    }
}

// ── ThreadControlBlock ────────────────────────────────────────────────────────

/// Per-thread kernel state.
///
/// # Safety invariant
/// `run_queue_next`, `ipc_wait_next` and `ipc_wait_prev` are raw intrusive
/// pointers, valid only while the TCB is linked on a run queue or an IPC wait
/// queue respectively. `run_queue_next` is run-queue list structure, written
/// after boot only under the linking CPU's `PerCpuScheduler.lock`, the one lock
/// held on every such write (a neighbour's link and `schedule()`'s dequeue of
/// the next thread do not hold that TCB's `sched_lock`); boot's Phase 9 link
/// of init and `sched::enter`'s dequeue of it hold neither: no other thread
/// exists yet, and the idle APs reach CPU 0's queue only through the load
/// balancer, which runs from `timer_tick` and so not before `sched::enter` ends
/// the boot transient, after its dequeue of init. `ipc_wait_next`,
/// `ipc_wait_prev` and the `ipc_wait_queue` tag are written under the lock of
/// the IPC source whose queue links the TCB. Any source-lock holder may read
/// the tag to test membership in its own queue (see
/// [`crate::ipc::WaitQueue`]). See core/kernel/docs/scheduling-internals.md
/// § Cross-CPU TCB Ownership.
#[repr(C)]
pub struct ThreadControlBlock
{
    // === Scheduling state ===
    /// Current lifecycle state. Owned by [`sched_lock`](Self::sched_lock): every
    /// write holds it. A lifecycle commit also holds the scheduler lock of the
    /// resident CPU (`resident_cpu`), every CPU's only in the `commit_all_locks`
    /// fallback, and that lock is what makes `Stopped` and `Exited` visible to
    /// that CPU's run-queue skip check. A reader that needs a coherent `state`
    /// holds `sched_lock`; the unlocked reads the Scheduling row admits (monotone
    /// `Exited` probes and prechecks re-decided under the commit's locks) are
    /// listed there.
    pub state: ThreadState,

    /// Scheduling priority; levels and their reservations per
    /// core/kernel/docs/scheduler.md § Priority Levels. Written after creation
    /// by `sched::set_priority` alone, under [`sched_lock`](Self::sched_lock),
    /// and, for a thread with a residence, the resident CPU's
    /// `scheduler.lock`, in the hold that moves a queued thread to its new
    /// level's run queue: under both locks it names the queue that links the
    /// thread. Atomic, since any holder of a live thread reads it with no lock,
    /// Relaxed, as a hint a write may overtake; a holder of the
    /// `sched_lock` reads it with [`locked_level`](Self::locked_level). Two
    /// accesses are `SeqCst` and must stay so: the store of a change of level
    /// (`fair::change_level`) and the load of a giver of a lent turn
    /// (`turn::give_ticks`), one of which cuts a turn that comes back during
    /// the change.
    pub priority: core::sync::atomic::AtomicU8,

    /// Remaining preemption timer ticks before this thread is descheduled.
    /// Owned by the CPU the thread is current on: that CPU's `timer_tick`
    /// writes it under that CPU's `scheduler.lock`, and the thread's own call
    /// moves it into [`lent_turn`](Self::lent_turn) and its receive back
    /// (`sched::turn::lend_turn_out`, `keep_own_turn`), with interrupts masked,
    /// so no tick runs between. A change of the thread's priority cuts it
    /// (`sched::turn::cut_to_level`): on that CPU at a return to user mode, or,
    /// for a thread `current` on none (`sched::residence`, R3), under its
    /// [`sched_lock`](Self::sched_lock).
    pub slice_remaining: u32,

    /// The turn this thread runs on before its slice, tagged with whose turn
    /// it is ([`sched::turn`](super::turn)): its own, moved out of its slice
    /// at its call, or the caller's whose call it serves. Zero when it holds
    /// none. Another CPU writes it by an atomic read-modify-write only: the
    /// bind that takes a caller's turn, the reply or the claimant that gives
    /// one back, the wake that starts one. So does the tick of the CPU running
    /// the thread. The thread's own call and receive read the word and then
    /// store it, with interrupts masked, only when it holds no caller's turn,
    /// and before they publish the thread on a wait queue, in a
    /// parked-receiver slot or in a reply binding, or once the call has taken it
    /// back off the send queue under the lock hold that queued it. While the
    /// thread is unpublished no other CPU writes such a word; from the publish
    /// on a bind may, though the thread has not blocked yet.
    pub lent_turn: core::sync::atomic::AtomicU64,

    /// Hard CPU affinity (`AFFINITY_ANY` = `0xFFFF_FFFF` means no hard affinity).
    /// Honoured by `select_target_cpu` on enqueue, by the `schedule()`
    /// requeue site for an already-Running thread, and by
    /// `sys_thread_set_affinity` which actively migrates a Ready thread.
    /// Owned by [`sched_lock`](Self::sched_lock), under which
    /// `sys_thread_set_affinity` writes it. A single CPU index is a design
    /// choice; it bounds no capacity.
    pub cpu_affinity: u32,

    /// Residence: the CPU whose run queue links this thread, or where it is
    /// `current` outside a switch-out window, and otherwise the CPU it was last
    /// linked or dispatched on, which also seeds `select_target_cpu` and the load
    /// balancer. The lifecycle commits lock this CPU's scheduler alone, so a link
    /// made on another CPU's queue without writing it would escape them (R1 in
    /// core/kernel/docs/scheduling-internals.md § `ThreadState` Transitions,
    /// "Residence"). Written by `schedule()` at dispatch and requeue, and
    /// retargeted by every call that creates a run-queue link (`enqueue_and_wake`,
    /// `enqueue_ready_thread`, `relocate_ready_thread`) in the same `sched_lock`
    /// hold, so it names the surviving link's CPU (#359). While the thread is `Running`
    /// it names the CPU whose dispatch marked it so, which `schedule()`'s
    /// outgoing-requeue guard reads to leave a `current` another CPU claimed.
    /// Owned by [`sched_lock`](Self::sched_lock), which each of those writers
    /// holds.
    pub resident_cpu: u32,

    /// Whether the thread has been dispatched: false from its creation until
    /// its first dispatch, which stores true: `mark_dispatched` under
    /// [`sched_lock`](Self::sched_lock), or `sched::enter` for init's first
    /// run, before any other thread exists. Never cleared. Until then
    /// [`resident_cpu`](Self::resident_cpu) names no CPU the thread ran on, so
    /// placement reads no NUMA node for it, by whatever path it starts
    /// (core/kernel/docs/scheduler.md § NUMA Awareness). Read Relaxed without
    /// a lock, as a placement hint.
    pub dispatched: core::sync::atomic::AtomicBool,

    /// How wakes and the load balancer placed this thread
    /// ([`PlacementCounts`]). Each counter of a link is written under
    /// [`sched_lock`](Self::sched_lock), the synchronous wake rule's two by an
    /// atomic add without it, and every one is read without it.
    pub placement: PlacementCounts,

    /// Whether this thread's latest receive came through
    /// `SYS_IPC_REPLY_RECV`: a prediction that it answers the call that
    /// receive takes with a `SYS_IPC_REPLY_RECV` too, whose reply wake is
    /// placed by whether its receive parks. The synchronous wake rule reads it
    /// to admit a receiver that outranks its caller to the caller's CPU, when
    /// the caller has no hard affinity
    /// (core/kernel/docs/scheduling-internals.md § Wake Protocol Invariants,
    /// "Target CPU selection"). Written only by the thread itself, `Relaxed`,
    /// before its receive can link it on a receive queue or publish it in its
    /// CPU's parked-receiver slot, and read `Relaxed` without a lock by the
    /// wake of a call that claimed it, which orders the write before the read:
    /// a dequeue under `ep.lock`, or a claim of its slot record, whose `AcqRel`
    /// compare-and-swap reads the record's `SeqCst` publish. Advisory: a
    /// thread that answers such a call with a plain `SYS_IPC_REPLY` after
    /// all wakes that caller as a `SYS_IPC_REPLY_RECV` that runs on does
    /// (`WakeHint::WakerRuns`): an RT caller it outranks is placed off this
    /// CPU, and a fair caller is passed onto it, so a wrong prediction holds
    /// neither behind it longer than a reply that runs on would.
    pub serves_reply_recv: core::sync::atomic::AtomicBool,

    /// Intrusive run-queue link — next TCB in the same run queue.
    /// `None` when not on any run queue. Owned by the `scheduler.lock` of the
    /// CPU whose queue links this TCB (see the struct-level invariant).
    pub run_queue_next: Option<*mut ThreadControlBlock>,

    /// The TCB's fair-queue bookkeeping ([`FairLink`](super::run_queue::FairLink)):
    /// the quantum it counts in the queue's sum, the ticks it ran before its link,
    /// its due point, and its due-chain links. Owned by the `scheduler.lock` of the
    /// CPU whose fair queue links it, and written by no other: the CPU that runs it
    /// counts its ticks in its own `PerCpuScheduler`;
    /// [`FairLink::OUT`](super::run_queue::FairLink::OUT) until a fair queue first
    /// links it. Out of a fair queue it holds what its last one wrote, which the
    /// next link rewrites, and only one field is used: a TCB taken from a tail
    /// keeps its due point for a hand-back to that tail.
    pub fair: super::run_queue::FairLink,

    /// Global single-link tag: the priority level this TCB is currently linked
    /// at, or `-1` when not on any run queue. The level is the one its linker
    /// passed, which names the run queue it is on. Written only under the owning
    /// `PerCpuScheduler.lock` (set in `PerCpuScheduler::enqueue`, cleared in
    /// `dequeue_highest` / `remove_from_queue`). The enqueue chokepoint rejects a
    /// TCB whose tag is already `>= 0`, enforcing "Ready ⇒ linked on exactly one
    /// queue" across *all* CPUs and priorities — stronger than the per-queue
    /// `run_queue_next`/tail check, which cannot see a TCB that is the sole
    /// element of a different priority queue or another CPU's queue (#244/#289).
    pub queued_on: core::sync::atomic::AtomicI16,

    /// Debug-only breadcrumb of the most recent run-queue link, recorded under
    /// the owning `PerCpuScheduler.lock` in `PerCpuScheduler::enqueue`. Read by
    /// the `RunQueue::enqueue` double-enqueue tripwires to name the prior link
    /// site (issue #244). Stripped in release builds.
    #[cfg(debug_assertions)]
    pub last_enqueue: Option<EnqueueBreadcrumb>,

    /// Authoritative serializer for this TCB's Scheduling field group (`state`,
    /// `ipc_state`, `resident_cpu`, `blocked_on_object`, `wake_pending`,
    /// `park_seq`, `start_seq`), keyed on the TCB itself rather than on
    /// whichever run queue links it. The group's run-queue list structure
    /// (`queued_on`, `run_queue_next`) is serialised by the linking CPU's
    /// `PerCpuScheduler.lock` instead. This lock's place in the lock hierarchy
    /// and the ownership rules are specified in
    /// core/kernel/docs/scheduling-internals.md § Lock Hierarchy and § Cross-CPU
    /// TCB Ownership.
    pub sched_lock: crate::sync::Spinlock,

    /// A wake arrived while this thread was still live (`Running`/`Ready`).
    ///
    /// Set under [`sched_lock`](Self::sched_lock) by a waker that coalesces such
    /// a wake instead of linking the live incarnation; the park-commit re-reads
    /// it under `sched_lock` and refuses to park when set, closing the
    /// wake-before-park lost-wake without a timing dependence. Only ever
    /// accessed under `sched_lock`.
    pub wake_pending: bool,

    /// `timer::clock_now()` stamp of this thread's most recent park commit,
    /// written under [`sched_lock`](Self::sched_lock) by
    /// `commit_blocked_under_local_lock`: the raw clock, which a reader
    /// converts with `timer::tick_at`, so the park pays no division.
    /// Diagnostic-only: the owed-wake detector ages `Blocked` threads against
    /// it (see core/kernel/docs/scheduling-internals.md § Softlockup Watchdog);
    /// never gates control flow. Owned by `sched_lock`, under which the
    /// watchdog reads it.
    pub park_started_clock: u64,

    /// Park-binding generation: advanced under [`sched_lock`](Self::sched_lock)
    /// by every commit that publishes a new `Blocked` binding: a park commit
    /// (`commit_blocked_under_local_lock`) to the next even value, a reply
    /// rebind (`commit_reply_rebind_under_local_lock`) by setting the low bit,
    /// so [`call_episode`] names the one `SYS_IPC_CALL` both parks belong to.
    /// A teardown snapshots it with `state`, cancels the park it saw,
    /// and commits only if it is unchanged, so it never writes `Exited` over a
    /// live park: one it did not cancel was already claimed by a waker or a
    /// concurrent cancel (`commit_cancelling_park`). The timer snapshots it at a
    /// sleep-list pop and claims only the park it popped (§ Sleep List
    /// Invariants). Atomic (Relaxed) because the timer reads it under
    /// its sleep list's lock or the source lock rather than `sched_lock`; every
    /// write holds `sched_lock`. A wrapping `u32` suffices: a snapshot is compared
    /// within one lock-bracketed window, far shorter than 2^32 parks.
    pub park_seq: crate::sync::atomic::AtomicU32,

    /// Start generation: advanced under [`sched_lock`](Self::sched_lock) by
    /// the `Ready` commit of the thread's start (`commit_start`) and by that of
    /// each release that starts it (`sched::hold`). The commit's caller then
    /// links the thread only if the generation is unchanged and the thread
    /// still `Ready`, so a hold (and its release) landing between a commit and
    /// its link supersedes the link instead of being followed by a second one
    /// (`enqueue_ready_thread`). A plain `u32` owned by
    /// `sched_lock`: every read and write holds it (the bare-field exception
    /// of docs/coding-standards.md § Concurrency). A wrapping `u32` suffices: a
    /// snapshot is compared within one commit-to-link window, far shorter than
    /// 2^32 starts.
    pub start_seq: u32,

    /// What an address-space hold has done to this thread
    /// ([`HoldMark`](crate::sched::hold::HoldMark)): `Pending` while the hold
    /// waits for it to leave `Running` or `Blocked`, whose next passage toward
    /// `Ready` commits `Stopped` instead (`enqueue_and_wake`, `schedule()`'s
    /// requeue) and clears the mark. Owned by [`sched_lock`](Self::sched_lock):
    /// every read and write holds it (the bare-field exception of
    /// docs/coding-standards.md § Concurrency); see
    /// core/kernel/docs/thread-lifecycle-and-sleep.md § Address-Space Hold.
    pub hold: crate::sched::hold::HoldMark,

    // === IPC state ===
    /// Current IPC blocking reason (None when not blocked on IPC). Owned, with
    /// [`blocked_on_object`](Self::blocked_on_object), by two locks: the park
    /// commits and clears write the pair under [`sched_lock`](Self::sched_lock),
    /// and the source lock matching the blocking reason arbitrates the waiter's
    /// claim (the IPC blocking row of § Cross-CPU TCB Ownership).
    pub ipc_state: IpcThreadState,

    /// The thread's IPC message, built and read in place (no IPC path builds
    /// a `Message` elsewhere or copies one whole; core/kernel/src/ipc/message.rs).
    /// Owned by the thread itself while it runs outside a park: it stages the
    /// message it sends here, and a receive or a resume delivers the one it
    /// received from here. Otherwise owned by the holder of this thread's park
    /// claim: the source's `ep.lock` while the thread is queued on it (the
    /// thread stages its message before it enqueues itself; a receive that
    /// dequeues it copies the message into its own `ipc_msg` under the same
    /// lock), the dequeue claim, the `wake_in_flight` pin that lasts until
    /// the thread's `enqueue_and_wake`, once a call dequeued it from a
    /// receive queue (the caller copies its message in and finishes the
    /// capability-transfer results after releasing the lock:
    /// `endpoint_call`, `deliver_call_caps`), and the won `reply_tcb` claim
    /// once the thread is bound for reply (the reply, or the failed-transfer
    /// sentinel, is written by that claim's winner). The resuming thread reads
    /// it with no lock (the bare-field exception of docs/coding-standards.md
    /// § Concurrency).
    pub ipc_msg: crate::ipc::message::Message,

    /// Caller bound by this thread's last receive: consumed by its reply,
    /// released at its next receive, or cleared by the cancel and dealloc
    /// claims. `AtomicPtr` because those claims mutate it from outside
    /// `ep.lock`; see core/kernel/docs/scheduling-internals.md § Cross-CPU TCB
    /// Ownership.
    pub reply_tcb: crate::sync::atomic::AtomicPtr<ThreadControlBlock>,

    /// What the current park episode's wake deposited — one of the
    /// `PARK_DISPOSITION_*` values. The episode protocol (reset before the thread
    /// becomes claimable, which claims stamp, and the fail-closed call resume
    /// versus the fail-open non-call resume) is specified in
    /// core/kernel/docs/ipc-internals.md § Park Dispositions and Episodes.
    pub park_disposition: crate::sync::atomic::AtomicU8,

    /// Park-episode counter for the reply protocol's spurious-resume tripwire:
    /// incremented by `sys_ipc_call` / `fault_dispatch` at episode start. A
    /// debug-only `u32`: it and `deposit_episode` are compared within one park.
    #[cfg(debug_assertions)]
    pub park_episode: core::sync::atomic::AtomicU32,

    /// Episode stamped by the most recent deposit; a resume observing
    /// `deposit_episode != park_episode` was woken by nothing that deposited
    /// for THIS park — the #352-class spurious resume.
    #[cfg(debug_assertions)]
    pub deposit_episode: core::sync::atomic::AtomicU32,

    /// Intrusive IPC wait-queue link: the successor on an
    /// [`ipc::WaitQueue`](crate::ipc::WaitQueue). Owned by the lock of
    /// the source whose queue links this TCB (`ep.lock` for an endpoint queue;
    /// the bare-field exception of docs/coding-standards.md § Concurrency).
    pub ipc_wait_next: Option<*mut ThreadControlBlock>,

    /// Predecessor on an [`ipc::WaitQueue`](crate::ipc::WaitQueue) (null off
    /// one). Owned by the lock of the source
    /// whose queue links this TCB (the bare-field exception of
    /// docs/coding-standards.md § Concurrency).
    pub ipc_wait_prev: *mut ThreadControlBlock,

    /// The [`ipc::WaitQueue`](crate::ipc::WaitQueue) linking this TCB, or
    /// null. Written under that queue's source lock; it names a queue only
    /// while the TCB is on it, so a holder of one source lock can test
    /// membership of its own queue without walking it.
    pub ipc_wait_queue: core::sync::atomic::AtomicPtr<crate::ipc::WaitQueue>,

    /// The parked-receiver slot this thread's last receive published it in
    /// ([`RecvParkTable`](crate::ipc::recv_park::RecvParkTable)), or null when
    /// that receive joined, or an eviction moved it to, the endpoint's receive
    /// queue. Written by the thread itself before its publish, and by the
    /// eviction and the queue's push under the lock of the endpoint it is
    /// parked on; read by a removal holding that lock and the thread's
    /// `sched_lock` (the bare-field exception of docs/coding-standards.md
    /// § Concurrency). The slot's stamp word, not this field, decides a
    /// removal: a slot a claim has emptied, or that holds a later record, no
    /// longer names this thread.
    pub recv_park_slot: *const crate::ipc::recv_park::RecvParkSlot,

    /// The round of the endpoint (`EndpointState::recv_round`) at which this thread
    /// last joined its receive queue: a cut of the endpoint's receives raises
    /// the round, which tells the queued receives it ended from later ones. Read and
    /// written only under the lock of the endpoint it is queued on (the
    /// bare-field exception of docs/coding-standards.md § Concurrency).
    pub recv_round: u32,

    // === Fault-handler binding ===
    /// Bound fault-handler endpoint object per fault class (`null` = none).
    /// Kernel-unresolvable faults of a class on this thread are delivered to
    /// that class's endpoint's receiver; with no handler bound for its class a
    /// fault takes its unhandled outcome (the thread is killed, or a
    /// restartable syscall's copy fails with `InvalidAddress`), and an upcall
    /// is not posted or is dropped. Stored as the `EndpointObject`
    /// (not the bare `EndpointState`) so the binding can hold an `inc_ref` on
    /// the object for its lifetime — closing the liveness gap where a
    /// fault-blocked thread (queued on neither the endpoint's send nor receive
    /// queue) could be stranded by the endpoint being freed. See
    /// `docs/fault-handling.md` § Liveness.
    ///
    /// Each fault class (`ipc::fault::CLASS_VM`, `ipc::fault::CLASS_EXCEPTION`,
    /// `ipc::fault::CLASS_UPCALL`) has its own binding: a fault or upcall of a
    /// class is delivered through that class's endpoint, and each class's
    /// binding holds its own reference on its endpoint, the same endpoint
    /// bound for several classes holding one per class.
    ///
    /// A class's binding is the pair (`fault_handlers[class]`,
    /// [`fault_badges[class]`](Self::fault_badges)), published as one unit: the
    /// creation copies its creator's
    /// (`ipc::fault::InheritedBindings`), and the
    /// binder (`SYS_THREAD_SET_FAULT_HANDLER`, holding the thread's `CONTROL` cap,
    /// through `ipc::fault::publish_bindings`) writes both under this thread's
    /// [`sched_lock`](Self::sched_lock), and the faulter (`fault_dispatch`)
    /// reads both once under the same lock and takes its own reference on the
    /// endpoint there, so a concurrent rebind's release cannot free it during
    /// the delivery. The fields stay atomics for the lock-free
    /// [`has_handler`](crate::ipc::fault::has_handler) pre-check, which decides
    /// nothing, and for the `dealloc_object(Thread)` release, which runs once
    /// no binder can pin the thread and the thread runs on no CPU.
    pub fault_handlers: [core::sync::atomic::AtomicPtr<crate::cap::object::EndpointObject>;
        crate::ipc::fault::FAULT_CLASSES],

    /// Per class, the derivation badge of the Endpoint cap the binder bound,
    /// delivered as the fault message badge. The binder cannot choose it: a
    /// badge is attached only by a `SYS_CAP_DERIVE` and inherited unchanged
    /// by every cap derived from the badged one, and an inherited binding
    /// copies the source thread's (`docs/fault-handling.md` § Security).
    /// Published with [`fault_handlers`](Self::fault_handlers) as one unit,
    /// under the same lock.
    pub fault_badges: [core::sync::atomic::AtomicU64; crate::ipc::fault::FAULT_CLASSES],

    /// Disposition of an in-flight fault delivery, read by the fault helper
    /// when the thread resumes from `BlockedOnFault`. One of
    /// [`crate::ipc::fault::FAULT_OUTCOME_PENDING`] /
    /// [`crate::ipc::fault::FAULT_OUTCOME_RESUME`] /
    /// [`crate::ipc::fault::FAULT_OUTCOME_KILL`] /
    /// [`crate::ipc::fault::FAULT_OUTCOME_REDELIVER`] /
    /// [`crate::ipc::fault::FAULT_OUTCOME_DECLINED`] /
    /// [`crate::ipc::fault::FAULT_OUTCOME_FORWARDED`] /
    /// [`crate::ipc::fault::FAULT_OUTCOME_REDIRECTED`] /
    /// [`crate::ipc::fault::FAULT_OUTCOME_REDIRECT_REFUSED`] /
    /// [`crate::ipc::fault::FAULT_OUTCOME_NO_RECEIVER`]. Set to `PENDING`
    /// with the binding read that opens a delivery (under `sched_lock`), and by
    /// the single wake-claim winner: `RESUME`, `DECLINED`, `FORWARDED`,
    /// `REDIRECTED`, or `REDIRECT_REFUSED` by a genuine reply,
    /// `KILL` by handler-thread destruction or a later receive of the
    /// handler, `REDELIVER` by a binding change (or a refused park commit or
    /// rebind), `NO_RECEIVER` by the
    /// endpoint's drain
    /// (`ipc::endpoint::release_waiters`, through [`stamp_no_receiver_deposit`])
    /// when no Receive-right capability on it is left, so
    /// resume-vs-cancellation is unambiguous. See `docs/fault-handling.md`.
    pub fault_outcome: core::sync::atomic::AtomicU8,

    /// The endpoint a [`syscall::FAULT_REPLY_REDIRECT`] reply named, with a
    /// reference this field owns, from that reply to the faulting thread's
    /// next delivery pass; null otherwise. Stored by the reply that won the
    /// delivery's reply claim (`sys_ipc_reply`), before its wake, beside
    /// [`fault_outcome`](Self::fault_outcome) `REDIRECTED`; taken (swapped to
    /// null) by the thread's own `fault_dispatch` once that wake resumes it,
    /// which hands the reference to the redirected delivery; and released by
    /// `dealloc_object(Thread)`, after its wake-in-flight gate, for a thread
    /// destroyed before it ran again. A delivery is in flight only after its
    /// pass took the field, so a reply claiming one finds it null.
    pub fault_redirect: core::sync::atomic::AtomicPtr<crate::cap::object::EndpointObject>,

    /// The delete (`SYS_CAP_DELETE`) this thread left between two steps of a
    /// teardown, and goes on with when the call is made again. It holds what is
    /// left of the teardown, but for that of a `CSpace` or an address space, which
    /// lies in the dying object. `dealloc_object(Thread)` cuts it from the teardown
    /// and gives the reaper what it holds (`cap::hosted::List::forget`).
    pub owed_delete: crate::cap::hosted::OwedDelete,

    /// True while this thread is delivering / blocked on a fault. Written only
    /// by this thread, outside any park and under its `sched_lock`:
    /// `fault_dispatch` sets it with the binding read that opens a delivery,
    /// before the fault park commits, and clears it after the park resumes.
    /// Read from another thread under that `sched_lock` (a binder's in-flight
    /// check, `ipc::fault::delivery_in_flight`), or by the claim on that park
    /// (the `ep.lock` dequeue in `endpoint_recv`, a won `reply_tcb` CAS or
    /// swap, a won send-queue unlink in `cancel_ipc_block`, the detach of the
    /// endpoint's drain, `ipc::endpoint::release_waiters`, which runs when the
    /// last Receive-right capability goes and at the endpoint's dealloc), which
    /// the park's commit orders after the write; the claimants transition a
    /// dequeued fault sender to `BlockedOnFault` (rather than `BlockedOnReply`)
    /// or stamp the [`fault_outcome`](Self::fault_outcome): the reply's
    /// outcome for a reply, `KILL` for handler-thread destruction or a later
    /// receive of the handler, `REDELIVER` for a refused park or a
    /// teardown's unlink or CAS, and
    /// `NO_RECEIVER` for the drain (the bare-field exception of
    /// docs/coding-standards.md § Concurrency).
    pub in_fault_delivery: bool,

    /// The class index of the delivery [`in_fault_delivery`](Self::in_fault_delivery)
    /// marks, written with it under [`sched_lock`](Self::sched_lock) by
    /// `fault_dispatch`'s binding read and read under that lock by a binder's
    /// in-flight check (`ipc::fault::delivery_in_flight`), so a change of one
    /// class's binding cancels only a delivery of that class; also read by the
    /// claiming fault reply (`sys_ipc_reply`), which the delivery's message
    /// orders after the write, to honour a forward only from the VM class.
    /// Meaningful only while `in_fault_delivery` is set.
    pub fault_delivery_class: u8,

    /// A binding change cancelled the delivery
    /// [`in_fault_delivery`](Self::in_fault_delivery) marks. Cleared with the
    /// binding read that opens a delivery, set by a binder's
    /// `ipc::fault::publish_bindings` when it changes the binding of a class
    /// whose delivery is in flight, both under [`sched_lock`](Self::sched_lock),
    /// and read under that lock by the thread's own close of a delivery that
    /// ended without a park (its endpoint had no receiver), which then delivers
    /// the fault again rather than take it as unhandled. A delivery that parked
    /// is cancelled by the binder's claim instead (`ipc::fault::redeliver_in_flight`).
    pub fault_rebound: bool,

    // === Asynchronous upcall ===
    /// An upcall is posted and not yet delivered (`docs/fault-handling.md`
    /// § Asynchronous Upcalls). Set by `SYS_THREAD_POST_UPCALL` and cleared by
    /// the delivery that takes it ([`crate::ipc::upcall`]), both under this
    /// thread's [`sched_lock`](Self::sched_lock), with
    /// [`upcall_cookie`](Self::upcall_cookie) and
    /// [`upcall_any_instruction`](Self::upcall_any_instruction). An atomic for
    /// the lock-free check each delivery point makes first, which decides
    /// nothing: the take re-reads it under the lock.
    pub upcall_pending: core::sync::atomic::AtomicBool,

    /// The poster's cookie of the pending upcall, delivered uninterpreted as
    /// the message's data word 1. Written by the post with
    /// [`upcall_pending`](Self::upcall_pending) and read by the take, under
    /// [`sched_lock`](Self::sched_lock).
    pub upcall_cookie: core::sync::atomic::AtomicU64,

    /// The pending upcall was posted with `UPCALL_ANY_INSTRUCTION`, so an
    /// interrupt's return to user mode delivers it too. Written and read as
    /// [`upcall_cookie`](Self::upcall_cookie) is.
    pub upcall_any_instruction: core::sync::atomic::AtomicBool,

    // === Run limit ===
    /// The thread's run limit in timer ticks, 0 for none
    /// (core/kernel/docs/scheduler.md § Run Limit). Written by
    /// `SYS_THREAD_SET_RUN_LIMIT`; read by the timer tick of the CPU the
    /// thread is current on and by the delivery of a pending run-limit fault.
    pub run_limit: core::sync::atomic::AtomicU32,

    /// Ticks counted toward [`run_limit`](Self::run_limit) since the last
    /// reset. Added to by the timer tick of the CPU the thread is current on,
    /// and set to 0 by that tick when it reaches the limit, by the thread's
    /// own entry to a syscall that resets it, by the resume of its run-limit
    /// fault, and by `SYS_THREAD_SET_RUN_LIMIT`.
    pub run_count: core::sync::atomic::AtomicU32,

    /// A run-limit fault is pending, for the thread's next return to user
    /// mode. Set by the tick that reaches the limit; taken by the delivery
    /// under [`sched_lock`](Self::sched_lock) while the thread is `Running`.
    pub run_limit_pending: core::sync::atomic::AtomicBool,

    // === Performance counters ===
    /// User mode reads its CPU's performance counters directly while the
    /// thread runs (`SYS_PMU_BIND`; core/kernel/docs/perfmon.md). Written by
    /// `perfmon::bind` under [`sched_lock`](Self::sched_lock); read by the
    /// dispatch under that lock (`perfmon::switch_in`) and by the return to
    /// user mode that takes the `PMU_GRANT` bit the bind posts
    /// (`perfmon::sync_grant`). False from construction; a binding ends only
    /// with a bind that clears it or with the thread.
    pub pmu_reader: core::sync::atomic::AtomicBool,

    // === Context ===
    /// Whether this thread executes in user mode (ring 3 / U-mode). Immutable
    /// after construction (the Identity row).
    pub is_user: bool,

    /// Architecture-specific saved kernel register state. Owned by the
    /// `context_saved` protocol of the Context save/restore row: the CPU
    /// switching the thread out writes it, and another CPU reads it only after
    /// its Acquire of `context_saved`.
    pub saved_state: SavedState,

    /// Virtual address of the top of this thread's kernel stack.
    /// On every switch-in of a user thread `schedule()` publishes it through
    /// `arch::current::cpu::set_kernel_trap_stack` (TSS RSP0 and
    /// `PerCpuData::kernel_rsp` via `syscall::set_kernel_rsp` on x86-64;
    /// `PerCpuData::kernel_rsp` on RISC-V, where `sscratch` holds the per-CPU pointer);
    /// a kernel thread publishes 0. Immutable after construction.
    pub kernel_stack_top: u64,

    /// The guard epoch thread creation stamped when it holed the guard page
    /// below this thread's kernel stack (`mm::stack_guard::hole`), or 0 for a
    /// thread whose guard was made before any other CPU ran (the idle
    /// threads). `schedule()` compares it at every switch-in, and
    /// `sched::enter` before init's first run
    /// (`mm::stack_guard::flush_before_run`). Immutable after construction.
    pub guard_epoch: u64,

    /// Pointer to the `TrapFrame` of the thread's last entry from user mode,
    /// on its kernel stack below `kernel_stack_top` (null for kernel threads).
    ///
    /// Set by `SYS_THREAD_WRITE_REGS` (under the thread's `sched_lock`, while
    /// `Created`), or by `sched::enter` for init, to the slot its first entry
    /// to user mode resumes from, and republished by every entry from user
    /// mode at which the thread can be descheduled (see
    /// `core/kernel/docs/arch-interface.md` § `trap_frame`). The running thread is the only
    /// writer after its start; atomic so a load of it on another CPU is
    /// race-free. Relaxed
    /// suffices: the register syscalls read it only after the switch-out's
    /// `context_saved` Release (`sched::with_held_frame`).
    pub trap_frame: core::sync::atomic::AtomicPtr<crate::arch::current::trap_frame::TrapFrame>,

    /// Number of the syscall the thread is executing: Relaxed-stored by the
    /// dispatcher at entry and reset to `u64::MAX` at exit. Read, among
    /// others, by the lock-holder stamps, which must not follow `trap_frame`
    /// from a possibly stale TCB pointer and may read it from another CPU in
    /// the state they report, and by the panic handler's same-CPU context
    /// dump. A caller passing `u64::MAX` as a syscall number is
    /// rejected as unknown and reads here as "no syscall".
    pub syscall_nr: core::sync::atomic::AtomicU64,

    // === Address space / capability references ===
    /// Address space this thread executes in (null for kernel threads). Set at
    /// creation and read-only after it (the Address-space / capability row).
    pub address_space: *mut crate::mm::address_space::AddressSpace,

    /// `CSpace` bound to this thread. Set at creation and read-only after it
    /// (the Address-space / capability row), as are `cspace_id` and
    /// `cspace_epoch`.
    pub cspace: *mut crate::cap::cspace::CSpace,

    /// Registry identity of `cspace`, stamped when it is bound: the id and
    /// the epoch `lookup_cspace` expects. A path that reaches a `CSpace`
    /// through a thread other than the running one — IPC capability
    /// transfer, whose sender or receiver is parked — resolves it through
    /// the registry with these instead of dereferencing `cspace`: a parked
    /// thread holds no reference on its `CSpace`, which a teardown can
    /// unregister and free under it. `(0, 0)` for a null `cspace`; epoch 0
    /// is never registered, so it resolves to nothing.
    pub cspace_id: crate::cap::slot::CSpaceId,
    /// See [`cspace_id`](Self::cspace_id). A `u32` because it mirrors the
    /// registry epoch, whose width `SlotId.epoch` fixes.
    pub cspace_epoch: u32,

    // === IPC buffer ===
    /// The per-thread IPC buffer page, `None` for a thread created with none.
    ///
    /// Named by `SYS_CAP_CREATE_THREAD`; for init's first thread it is
    /// `init_protocol::INIT_IPC_BUFFER_VA`. IPC data words are read from / written
    /// to this page when a message does not fit the message registers. Immutable
    /// after construction, and read by the thread's own syscalls (the IPC
    /// buffer row).
    pub ipc_buffer: Option<crate::mm::user_span::UserPage>,

    /// Wakeup value delivered to this thread when its IPC wait is claimed.
    ///
    /// Owned by the source lock: the waker that claims the park writes it
    /// under that lock (`claim_waiter`: the bits `notification_send` acquired
    /// on the waiter's behalf, an event-queue payload, a wait-set member badge
    /// from `waitset_notify` or `waitset_add`'s ready-at-add wake, or `0` from
    /// the sleep-list timer claim and from a source's or wait set's dealloc
    /// drain, `interrupt_waiters_batch`). The resuming syscall reads and then clears
    /// it with no lock, before the thread can park again (the bare-field
    /// exception of docs/coding-standards.md § Concurrency).
    pub wakeup_value: u64,

    /// Second word of an event-queue entry delivered with the wake: the tag
    /// word `event_queue_post` writes beside `claim_waiter`'s `wakeup_value`
    /// when it hands an entry straight to a blocked receiver (a death event's
    /// correlator). Owned by the source lock, as `wakeup_value` is; the
    /// resuming `sys_event_recv` reads and then clears it with no lock, before
    /// the thread can park again (the bare-field exception of
    /// docs/coding-standards.md § Concurrency).
    pub wakeup_tag: u64,

    // === I/O port permissions (x86_64 only) ===
    /// Per-thread I/O Permission Bitmap: the page-sized parts at the head of
    /// this thread's port-binding table (`cap::ioport_bindings::IoPortBindings`,
    /// pages of this thread's own `CSpace` pool taken on the first
    /// `SYS_IOPORT_BIND`), which also records the `IoPort` object behind each
    /// binding. Null if this thread has no port bindings.
    ///
    /// A context switch into this thread makes the CPU's TSS IOPB region hold
    /// this bitmap (a copy, unless the TSS already holds it at its generation)
    /// so `in`/`out` instructions work for this thread; while it is null the
    /// TSS's bitmap offset is out of limit, denying every port.
    ///
    /// Owned, pointer and bytes, by this TCB's `sched_lock`: `sys_ioport_bind`
    /// installs and edits it, an `IoPort` teardown's withdrawal rebuilds it,
    /// and `schedule()`'s dispatch flip and the `#GP` lazy reload load it into
    /// a TSS, under that lock; `dealloc_object(Thread)` detaches and frees it
    /// under that lock once the thread is off every CPU, unless the thread's
    /// `CSpace` died first, whose teardown frees it under the same lock
    /// (`ioport_bindings::free_tables_batch`)
    /// (core/kernel/docs/scheduling-internals.md § Cross-CPU TCB Ownership, the
    /// Address-space / capability row).
    pub iopb: *mut crate::arch::current::ThreadIopb,

    // === IPC block cancellation ===
    /// Pointer to the kernel IPC object this thread is currently blocked on
    /// (null when not blocked). Cast to the concrete type using `ipc_state`:
    /// - `BlockedOnSend`/`BlockedOnRecv` → `*mut EndpointState`
    /// - `BlockedOnReply`/`BlockedOnFault` → `*mut ThreadControlBlock` (the server)
    /// - `BlockedOnNotification` → `*mut NotificationState`
    /// - `BlockedOnEventQueue` → `*mut EventQueueState`
    /// - `BlockedOnWaitSet` → `*mut WaitSetState`
    ///
    /// Set when entering any IPC-blocked state; cleared on wakeup. Used by
    /// `cancel_ipc_block` to unlink the thread from the blocking object. Owned with
    /// [`ipc_state`](Self::ipc_state): written under
    /// [`sched_lock`](Self::sched_lock), and arbitrated under the source lock
    /// matching `ipc_state`.
    pub blocked_on_object: *mut u8,

    // === Identity ===
    /// Diagnostic thread identifier drawn at creation (`sched::alloc_thread_id`, a
    /// random `u32`; init's TCB is `1`). Not unique: collisions are tolerated and no
    /// `tid → TCB` lookup exists (core/kernel/docs/scheduling-internals.md
    /// § Cross-CPU TCB Ownership, Identity row).
    pub thread_id: u32,

    // === Context switch synchronisation ===
    /// Cleared before `release_lock_only()` in `schedule()`, set after
    /// `switch()` has finished saving this thread's registers. A remote
    /// CPU that dequeues this thread spins on this flag (Acquire) before
    /// loading its `SavedState`, ensuring the save is globally visible
    /// on RISC-V RVWMO.
    pub context_saved: crate::sync::atomic::AtomicU32,

    /// The owed-wake pin: 1 while some path holds a claim on this thread's
    /// park whose `enqueue_and_wake` has not yet run.
    ///
    /// Set by a waker that claims the thread from a wait object (notification,
    /// endpoint, event queue, or wait set) under that object's lock; by the
    /// sleep timer when it pops a plain sleeper, under its sleep list's lock; by
    /// `endpoint_call` / `endpoint_recv` before they publish a reply binding
    /// to it; by a server's `dealloc_object(Thread)` when it claims a
    /// reply-bound or fault-bound client; and by an upcall's cancel
    /// (`syscall::thread::cancel_for_upcall`) inside the `sched_lock` hold of
    /// the claim it won, for the wake its poster makes.
    ///
    /// Cleared by `enqueue_and_wake` when the owed wake lands: before it
    /// releases `sched_lock`, except on a thread already `Exited`, where the
    /// clear follows the release and is the waker's last touch of the TCB.
    /// For a reply binding no wake will follow, it is cleared by the path
    /// whose `reply_tcb` CAS tore the binding down (`cancel_ipc_block`, the
    /// endpoint park rollbacks, the `dealloc_object(Thread)` detach).
    ///
    /// `dealloc_object(Thread)` waits on it: it spins with
    /// Acquire loads after its wait-object unlink and before `retype_free`, so
    /// a thread claimed for wake is not freed under the in-flight wake (the
    /// wake-side analogue of `context_saved`). The release of a held space
    /// starts no thread whose wake is owed (`residence::ready_to_link`). See
    /// core/kernel/docs/scheduling-internals.md § Cross-CPU TCB Ownership.
    pub wake_in_flight: crate::sync::atomic::AtomicU32,

    // === Death notification ===
    /// Observers to notify when this thread exits or faults: a chain of
    /// [`DeathObserver`] nodes, each drawn from the observing queue's node
    /// pool at bind. On death, the kernel posts a two-word entry to each
    /// node's queue: the exit reason as the payload word, the node's
    /// correlator as the tag word.
    ///
    /// Correlator semantics: opaque to the kernel, scoped to one
    /// `(EventQueue, binder)` pair. Not a system-wide identifier, not a PID;
    /// it is whatever the binder needs to route the event to its own
    /// bookkeeping (e.g. a process badge). The kernel never reads it.
    ///
    /// Multiple binders (e.g. procmgr auto-reap + svcmgr restart manager)
    /// can each install their own observer; all fire on death independently.
    ///
    /// Owned by [`sched_lock`](Self::sched_lock): `sched::bind_or_retained`
    /// pushes under it and `post_death_notification` reads the head under it
    /// (the Death observers row); the Thread teardown takes the chain.
    pub death_observers: DeathObserverChain,

    /// Exit reason recorded by the kernel at the moment this thread became
    /// `Exited`, in the same hold as that commit (`exit_current`, under the
    /// thread's `sched_lock` and its CPU's scheduler lock, or
    /// `commit_cancelling_park` or its single pass
    /// `commit_cancelling_park_once` for object teardown, under the
    /// `sched_lock` and its resident CPU's lock): by `sys_exit` (`SYS_THREAD_EXIT`, clean exit,
    /// value `0`),
    /// by `sys_aspace_exit` (`encode_exit_code(arg0)`, a voluntary code in
    /// `[0, EXIT_FAULT_BASE)`), by the architecture fault handlers (value
    /// `EXIT_FAULT_BASE + vector`) and the run-limit end (`EXIT_RUN_LIMIT`)
    /// before they call `post_death_notification`,
    /// and by object teardown (`syscall::EXIT_KILLED`; that stop posts
    /// nothing). A commit that finds the thread already `Exited` writes
    /// nothing, so the winning writer's reason survives; a thread killed while
    /// inside its own exit or fault path still posts that path's reason (no
    /// death walk posts `EXIT_KILLED`), so the two can differ. Read
    /// out-of-band by `sys_cap_info`'s `CAP_INFO_THREAD_STATE` selector so
    /// userspace process managers can answer "did this thread die, and with
    /// what reason?" without racing the userspace death-event drain.
    ///
    /// Owned by the hold of the `Exited` commit: every write holds
    /// [`sched_lock`](Self::sched_lock) (and the resident CPU's
    /// `scheduler.lock`, for a thread with a residence), so a reader holds
    /// `sched_lock` (`CAP_INFO_THREAD_STATE`, `sched::bind_or_retained`;
    /// the Death observers row).
    pub exit_reason: u64,

    // === Sleep ===
    /// The CPU whose sleep list holds, or will hold, this thread's pending
    /// sleep-list entry: the CPU the parker ran on when it set its deadline
    /// (`sched::arm_sleep_deadline`), stored before `sleep_deadline`, so every
    /// edge that carries the deadline to a claimer carries it too. Every
    /// operation on the entry (the add, a removal, a reply rebind, the pop)
    /// locks that CPU's list. [`NO_SLEEP_CPU`] until the thread's first park,
    /// and meaningful only while `sleep_deadline` is non-zero or the entry is
    /// linked. See
    /// core/kernel/docs/thread-lifecycle-and-sleep.md § Sleep List Invariants.
    pub sleep_cpu: crate::sync::atomic::AtomicU32,
    /// Tick deadline of this thread's pending sleep-list entry (a plain
    /// `SYS_THREAD_SLEEP` or a timed IPC wait); 0 = none. Set by the parker
    /// before its `sleep_list_add`; cleared under the lock of the sleep list
    /// `sleep_cpu` names, by that CPU's timer pop or by `sleep_list_remove`,
    /// together with the entry, or by the parker's own rollback of a deadline
    /// it never listed. Atomic because waker prechecks read it under a source
    /// lock, not that lock.
    /// See core/kernel/docs/thread-lifecycle-and-sleep.md § Sleep List Invariants.
    pub sleep_deadline: crate::sync::atomic::AtomicU64,
    /// This thread's node in its CPU's sleep list, a deadline heap
    /// (`sched::deadline_heap`); linked exactly while the thread has a
    /// sleep-list entry. Owned by the lock of the list `sleep_cpu` names:
    /// linked by `sleep_list_add`, unlinked by that CPU's timer pop or
    /// `sleep_list_remove`, together with the deadline's clear.
    pub sleep_node: crate::sched::deadline_heap::DeadlineNode,
    /// Expiry pins: the number of sleep-timer expiries that popped one of this
    /// thread's timed IPC parks and have not resolved it. Incremented by the
    /// pop under its list's lock, before its Release clear of
    /// `sleep_deadline`; decremented (Release) by the expiry after its last
    /// access to this TCB, which may be ticks later when the park's source
    /// stays busy, or by a carry merged into a queued one. `dealloc_object(Thread)`
    /// waits for it to read 0 (`sched::expiry_pins_wait`, Acquire) before the
    /// free. A count, not a flag: the expiry of a carried park and that of a
    /// later park, on the same CPU or two, can both hold one. See
    /// core/kernel/docs/thread-lifecycle-and-sleep.md § Sleep List Invariants.
    pub expiry_pins: crate::sync::atomic::AtomicU32,
    /// The sleep-list timer's carried expiry of this thread: the carry word
    /// (the snapshot of a popped timed IPC park whose source stayed busy for
    /// the timer's bounded tries, and whether a CPU's carry queue holds the
    /// thread) and the thread's link in that queue (`sched::expiry_carry`).
    /// Two CPUs can carry the thread at once, one an earlier park and one a
    /// later; the word arbitrates (`sched::sleep_home`). While queued the
    /// thread holds one of [`Self::expiry_pins`], which keeps this TCB
    /// allocated, and the pin's Release drop follows the timer's last write
    /// here. See core/kernel/docs/thread-lifecycle-and-sleep.md § Sleep List
    /// Invariants.
    pub expiry_carry: ExpiryCarry,

    // === FPU / SIMD / Vector extended state ===
    /// Per-thread extended-state save area and the CPU that last loaded it
    /// (see [`ExtendedState`]). The pointer is immutable after construction
    /// (the Identity row); the area it names and the other fields are owned as
    /// [`ExtendedState`] describes.
    pub extended: ExtendedState,

    // === Live-thread registry ===
    /// The CPU whose list of the live-thread registry holds this thread
    /// (`sched::thread_registry`): the one that created it. Immutable after
    /// construction. 0 in an idle thread, which is never registered.
    pub registry_cpu: u32,
    /// Intrusive links in that list; both null when this TCB is not on the
    /// registry. Spliced in at construction and removed at dealloc, both under
    /// the list's lock. Read by the softlockup watchdog, to enumerate
    /// `Blocked` waiters the per-CPU `current` dump cannot reach (#351), by
    /// object teardown (`stop_bound_batch`), to find every thread bound to a
    /// dying `CSpace` or `AddressSpace`, by the `IoPort` binding walks, and by
    /// the address-space hold and release, to find every thread of the held
    /// space. Never read on any scheduling hot path.
    /// Owned by the lock of `registry_cpu`'s list (the Registry row).
    pub registry: crate::sched::registry_list::RegistryLinks<ThreadControlBlock>,

    // === Idle-halt mark ===
    /// The CPU of this thread's previous `SYS_SYSTEM_INFO(IdleHalts)` call,
    /// [`NO_IDLE_HALTS_MARK`] before its first. The call answers the halts of
    /// its CPU since the mark when it runs on the mark's CPU, and moves the
    /// mark to its own CPU and count ([`crate::sched::idle_halts_since_mark`]).
    /// Owned by the thread itself: read and written only by its own call, on
    /// the CPU it runs on, Relaxed (the Idle-halt mark row).
    pub idle_halts_mark_cpu: core::sync::atomic::AtomicU32,
    /// The idle-halt count of the mark's CPU at the mark
    /// ([`idle_halts_mark_cpu`](Self::idle_halts_mark_cpu)); owned the same way.
    pub idle_halts_mark: core::sync::atomic::AtomicU64,

    // === Fair-tick mark ===
    /// The CPU of this thread's previous `SYS_SYSTEM_INFO(FairTicks)` call,
    /// [`NO_FAIR_TICKS_MARK`] before its first. The call answers the fair
    /// ticks of its CPU since the mark when it runs on the mark's CPU, and
    /// moves the mark to its own CPU and fair clock
    /// ([`crate::sched::fair_ticks_since_mark`]). Owned by the thread itself:
    /// read and written only by its own call, on the CPU it runs on, Relaxed
    /// (the Fair-tick mark row).
    pub fair_ticks_mark_cpu: core::sync::atomic::AtomicU32,
    /// The fair clock of the mark's CPU at the mark
    /// ([`fair_ticks_mark_cpu`](Self::fair_ticks_mark_cpu)); owned the same way.
    pub fair_ticks_mark: core::sync::atomic::AtomicU64,

    // === Late-tick cursor ===
    /// This thread's read position in the late-tick record of the CPU of its
    /// previous `SYS_SYSTEM_INFO(LateTicks)` call, naming no CPU before its
    /// first ([`crate::sched::late_tick::NO_CURSOR`]). A call on another CPU
    /// resets it to that CPU's next record ([`crate::sched::late_tick::query`]).
    /// Owned by the thread itself: read and written only by its own call, on
    /// the CPU it runs on, Relaxed (the Late-tick cursor row).
    pub late_ticks: crate::sched::late_tick::LateTickCursor,

    // === Use-after-free detection ===
    /// Magic cookie for use-after-free detection. Must be `TCB_MAGIC` when valid.
    /// Immutable from construction until the `dealloc_object(Thread)` poison
    /// (the Identity row).
    pub magic: u64,
}

impl ThreadControlBlock
{
    /// The level of `tcb`, for a holder of its
    /// [`sched_lock`](Self::sched_lock), which keeps out the one writer of
    /// [`priority`](Self::priority) after creation: a plain read, which the
    /// compiler merges with its neighbours as it does no atomic one, on every
    /// wake and dispatch. A reader without the lock loads the atomic.
    ///
    /// # Safety
    /// `tcb` is valid, and the caller holds its `sched_lock`, or runs in boot
    /// before any other CPU or thread can reach it.
    #[inline]
    pub unsafe fn locked_level(tcb: *const Self) -> u8
    {
        // SAFETY: tcb is valid (contract).
        let level = unsafe { &(*tcb).priority };
        // SAFETY: no write runs beside this read (contract), and the atomic
        // loads other CPUs may make meanwhile are no race with it.
        unsafe { level.as_ptr().read() }
    }
}

/// Expected value of `ThreadControlBlock::magic` for a live TCB.
pub const TCB_MAGIC: u64 = 0xDEAD_BEEF_CAFE_F00D;

/// `ThreadControlBlock::idle_halts_mark_cpu` of a thread that has made no
/// `SYS_SYSTEM_INFO(IdleHalts)` call: no CPU index, since a CPU index is
/// below `CPU_COUNT`. Every TCB is constructed with it, so a new thread, and
/// a TCB a retype reuses, starts unmarked.
pub const NO_IDLE_HALTS_MARK: u32 = u32::MAX;

/// `ThreadControlBlock::fair_ticks_mark_cpu` of a thread that has made no
/// `SYS_SYSTEM_INFO(FairTicks)` call, as [`NO_IDLE_HALTS_MARK`] is for
/// `IdleHalts`: no CPU index, and every TCB is constructed with it.
pub const NO_FAIR_TICKS_MARK: u32 = u32::MAX;

/// `ThreadControlBlock::sleep_cpu` of a thread that has never parked: no CPU
/// index, and every TCB is constructed with it. The removal of such a thread's
/// sleep-list entry, which every delete makes, takes no list's lock.
pub const NO_SLEEP_CPU: u32 = u32::MAX;

#[expect(
    clippy::non_send_fields_in_send_ty,
    reason = "each field that is not `Send` is reached only under the owner that \
              core/kernel/docs/scheduling-internals.md § Cross-CPU TCB Ownership names for it"
)]
// SAFETY: a TCB carries no thread affinity; every cross-CPU access to its
// fields follows the owning lock or atomic discipline of the field's group
// (core/kernel/docs/scheduling-internals.md § Cross-CPU TCB Ownership).
unsafe impl Send for ThreadControlBlock {}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect guarded: the timer's expiry of a timed wait, carried to a later
    // tick because the source's lock was busy, claiming the wait the thread
    // parked in after a delivery woke it: an untimed wait on the same source
    // (timing out a wait with no deadline), or any later wait of the thread.
    #[test]
    fn a_carried_expiry_never_claims_a_later_park_of_the_thread()
    {
        use IpcThreadState::{
            BlockedOnEventQueue, BlockedOnFault, BlockedOnNotification, BlockedOnRecv,
            BlockedOnReply, BlockedOnSend, BlockedOnWaitSet, None,
        };
        for state in [
            BlockedOnNotification,
            BlockedOnEventQueue,
            BlockedOnRecv,
            BlockedOnWaitSet,
        ]
        {
            // The popped park itself is claimed.
            assert!(timeout_may_claim(state, 6, state, 6));
            // The next park on the same source: its commit advanced
            // park_seq to the next even value.
            assert!(!timeout_may_claim(state, 6, state, 8));
            // Across the wrap of park_seq too.
            assert!(!timeout_may_claim(state, u32::MAX - 1, state, 0));
            // A later park on another kind of source.
            assert!(!timeout_may_claim(state, 6, BlockedOnSend, 8));
            assert!(!timeout_may_claim(state, 6, None, 6));
        }
        // A call's two parks share one episode; the next call does not.
        assert!(timeout_may_claim(BlockedOnSend, 6, BlockedOnReply, 7));
        assert!(timeout_may_claim(BlockedOnReply, 7, BlockedOnReply, 7));
        assert!(!timeout_may_claim(BlockedOnSend, 6, BlockedOnSend, 8));
        assert!(!timeout_may_claim(
            BlockedOnReply,
            7,
            BlockedOnNotification,
            8
        ));
        // A plain sleep or a fault park is never claimed this way.
        assert!(!timeout_may_claim(None, 6, None, 6));
        assert!(!timeout_may_claim(BlockedOnFault, 6, BlockedOnFault, 6));
    }

    fn node(correlator: u64) -> DeathObserver
    {
        DeathObserver {
            next: core::ptr::null_mut(),
            eq: core::ptr::null_mut(),
            correlator,
        }
    }

    fn walk(first: *mut DeathObserver) -> Vec<u64>
    {
        let mut seen = Vec::new();
        let record = |n: *mut DeathObserver| {
            // SAFETY: every node is a live local of the calling test.
            seen.push(unsafe { (*n).correlator });
        };
        // SAFETY: every node is a live local of the calling test, and the
        // callback only reads.
        unsafe { for_each_observer(first, record) };
        seen
    }

    // Defect guarded: a push that drops or reorders earlier nodes would lose
    // a bound observer's death post.
    #[test]
    fn chain_visits_every_pushed_node_newest_first()
    {
        let mut nodes = [node(1), node(2), node(3)];
        let mut chain = DeathObserverChain::new();
        assert!(chain.first().is_null());
        for n in &mut nodes
        {
            // SAFETY: n is unlinked and outlives the chain.
            unsafe { chain.push(n) };
        }
        assert_eq!(walk(chain.first()), [3, 2, 1]);
    }

    // Defect guarded: a teardown that relinks each node onto a free list
    // while walking would cut the walk short if the walk read `next` after
    // the callback, leaking the remaining nodes and their references.
    #[test]
    fn take_empties_the_chain_and_a_relinking_walk_still_visits_every_node()
    {
        let mut nodes = [node(10), node(20), node(30)];
        let mut chain = DeathObserverChain::new();
        for n in &mut nodes
        {
            // SAFETY: n is unlinked and outlives the chain.
            unsafe { chain.push(n) };
        }
        let first = chain.take();
        assert!(chain.first().is_null());

        let mut free: *mut DeathObserver = core::ptr::null_mut();
        let mut visited = 0;
        let relink = |n: *mut DeathObserver| {
            // SAFETY: n is a live local node the walk hands over.
            unsafe { (*n).next = free };
            free = n;
            visited += 1;
        };
        // SAFETY: the nodes are live locals; the callback relinks only the
        // node it is given.
        unsafe { for_each_observer(first, relink) };
        assert_eq!(visited, 3);
        assert_eq!(walk(free), [10, 20, 30]);
    }
}
