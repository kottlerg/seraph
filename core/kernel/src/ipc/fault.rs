// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/ipc/fault.rs

//! Fault redirection — deliver a kernel-unresolvable userspace thread fault to
//! the thread's bound fault-handler endpoint and block until it is resolved.
//!
//! This is the shared, architecture-independent core of the fault-handler
//! protocol (`docs/fault-handling.md`). Two callers build a [`FaultInfo`] and
//! call [`fault_dispatch`] with the canonical [`TrapFrame`] the handler will
//! read/edit published: the architecture trap handlers (x86-64 `#PF` and the
//! other user exception vectors; RISC-V page-fault and other U-mode exception
//! causes), for `FAULT_KIND_VM` or `FAULT_KIND_EXCEPTION`, and the syscall
//! dispatcher (`syscall::deliver_copy_fault`), for the `FAULT_KIND_VM` of a
//! restartable syscall's user copy. The disposition it returns tells the
//! caller whether to resume (re-execute the faulting instruction, or the
//! syscall) or to take the unhandled outcome: a kill for a trap, the
//! syscall's `InvalidAddress` for a copy.
//!
//! A change of the binding of an in-flight delivery's class
//! ([`publish_bindings`], run by `SYS_THREAD_SET_FAULT_HANDLER`) cancels that
//! delivery, and [`fault_dispatch`] makes it again under the binding current when
//! the faulting thread next runs; with none bound then, the fault takes the
//! unhandled outcome.
//!
//! A handler's [`syscall::FAULT_REPLY_REDIRECT`] reply names an endpoint, which
//! the reply leaves in the faulting thread's
//! [`ThreadControlBlock::fault_redirect`]; [`fault_dispatch`] delivers the
//! fault there next, in flight under the class of the delivery redirected.
//!
//! Delivery reuses the synchronous-IPC machinery: the faulting thread takes the
//! caller role (parked in [`IpcThreadState::BlockedOnFault`] rather than
//! `BlockedOnReply`) and the handler services it with the ordinary receive /
//! reply cycle. Delivery is iterative (block + reschedule), never kernel-stack
//! recursion, so a fault chain cannot exhaust the kernel stack.
//!
//! [`TrapFrame`]: crate::arch::current::trap_frame::TrapFrame

use core::sync::atomic::Ordering;
#[cfg(not(test))]
use core::sync::atomic::{AtomicPtr, AtomicU64};

use crate::cap::object::{EndpointObject, KernelObjectHeader};
use crate::sched::thread::{IpcThreadState, ThreadControlBlock};

/// [`ThreadControlBlock::fault_outcome`] value: no disposition committed yet.
pub const FAULT_OUTCOME_PENDING: u8 = 0;
/// [`ThreadControlBlock::fault_outcome`] value: resume (re-execute / continue).
pub const FAULT_OUTCOME_RESUME: u8 = 1;
/// [`ThreadControlBlock::fault_outcome`] value: unhandled with no reply
/// (handler thread destroyed, binding severed, or the delivery released by a
/// later receive of the handler): the faulting thread is killed, or its
/// restartable syscall fails.
pub const FAULT_OUTCOME_KILL: u8 = 2;
/// [`ThreadControlBlock::fault_outcome`] value: the binding changed while the
/// delivery was in flight, or something else ended its wait before a reply;
/// [`fault_dispatch`] delivers the fault again under the binding current then
/// (docs/fault-handling.md § Delivery, Resume, and Kill).
pub const FAULT_OUTCOME_REDELIVER: u8 = 3;
/// [`ThreadControlBlock::fault_outcome`] value: unhandled because the handler
/// replied [`syscall::FAULT_REPLY_KILL`]. Taken as [`FAULT_OUTCOME_KILL`] is;
/// the reply deposited its label and decline-reason word in the faulting
/// thread's `ipc_msg`, which [`fault_dispatch`] reads for [`KillCause::Declined`].
pub const FAULT_OUTCOME_DECLINED: u8 = 4;
/// [`ThreadControlBlock::fault_outcome`] value: the handler of a
/// [`CLASS_VM`] delivery replied [`syscall::FAULT_REPLY_FORWARD`];
/// [`fault_dispatch`] delivers the fault again through the
/// [`CLASS_EXCEPTION`] binding, with the reason word the reply deposited in
/// the faulting thread's `ipc_msg` (docs/fault-handling.md § Reply).
pub const FAULT_OUTCOME_FORWARDED: u8 = 5;
/// [`ThreadControlBlock::fault_outcome`] value: the handler replied
/// [`syscall::FAULT_REPLY_REDIRECT`] naming an endpoint, which the reply left
/// in [`ThreadControlBlock::fault_redirect`] with the badge of the cap it
/// named and its word in the faulting thread's `ipc_msg`; [`fault_dispatch`]
/// delivers the fault there next (docs/fault-handling.md § Reply).
pub const FAULT_OUTCOME_REDIRECTED: u8 = 6;
/// [`ThreadControlBlock::fault_outcome`] value: the handler replied
/// [`syscall::FAULT_REPLY_REDIRECT`] naming no endpoint it holds, so the
/// fault is unhandled ([`KillCause::RedirectRefused`]).
pub const FAULT_OUTCOME_REDIRECT_REFUSED: u8 = 7;
/// [`ThreadControlBlock::fault_outcome`] value: the delivery's endpoint has
/// no capability with the Receive right left, so no handler can receive the
/// fault, and it is unhandled ([`KillCause::NoReceiver`]). Committed by the
/// endpoint's drain for a delivery queued on it, and returned by
/// [`deliver_once`] for one the endpoint refused at once.
pub const FAULT_OUTCOME_NO_RECEIVER: u8 = 8;

/// [`deliver_once`]'s result when no binding was found: never a
/// `fault_outcome` value, it reports [`KillCause::BindingCleared`].
const DELIVERY_UNBOUND: u8 = u8::MAX;

// A forward's reason and a redirect's word share data word 4, the word after
// the four every fault message carries, so a delivery carries at most one.
const _: () = assert!(syscall::FAULT_FORWARD_REASON_WORD == syscall::FAULT_REDIRECT_WORD);
// `deliver_once` sends the fifth word as the one after the four fault words.
const _: () = assert!(syscall::FAULT_REDIRECT_WORD == 4);

/// Number of fault classes a thread binds separately
/// (docs/fault-handling.md § Fault-Handler Binding), and the length of the
/// per-class binding arrays of [`ThreadControlBlock`].
pub const FAULT_CLASSES: usize = 3;

/// Class index of virtual-memory faults ([`syscall::FAULT_CLASS_VM`]).
pub const CLASS_VM: usize = 0;

/// Class index of every other user exception
/// ([`syscall::FAULT_CLASS_EXCEPTION`]).
pub const CLASS_EXCEPTION: usize = 1;

/// Class index of asynchronous upcalls ([`syscall::FAULT_CLASS_UPCALL`]),
/// delivered through the fault machinery by [`crate::ipc::upcall`].
pub const CLASS_UPCALL: usize = 2;

/// The ABI class bit of each class index.
const CLASS_BITS: [u64; FAULT_CLASSES] = [
    syscall::FAULT_CLASS_VM,
    syscall::FAULT_CLASS_EXCEPTION,
    syscall::FAULT_CLASS_UPCALL,
];

/// The class index a message of `kind` is delivered through: `FAULT_KIND_VM`
/// through [`CLASS_VM`], `FAULT_KIND_UPCALL` through [`CLASS_UPCALL`], every
/// other kind through [`CLASS_EXCEPTION`].
#[must_use]
pub fn class_of_kind(kind: u64) -> usize
{
    match kind
    {
        syscall::FAULT_KIND_VM => CLASS_VM,
        syscall::FAULT_KIND_UPCALL => CLASS_UPCALL,
        _ => CLASS_EXCEPTION,
    }
}

/// The classes a `fault_class_mask` selects, by class index: every class for
/// [`syscall::FAULT_CLASS_ALL`], else each class whose bit the mask sets.
/// `None` for a mask the ABI refuses: zero, or one with a bit no class
/// defines.
#[must_use]
pub fn classes_of_mask(mask: u64) -> Option<[bool; FAULT_CLASSES]>
{
    if mask == syscall::FAULT_CLASS_ALL
    {
        return Some([true; FAULT_CLASSES]);
    }
    let defined = CLASS_BITS.iter().fold(0, |acc, bit| acc | bit);
    if mask == 0 || mask & !defined != 0
    {
        return None;
    }
    Some(CLASS_BITS.map(|bit| mask & bit != 0))
}

/// The class index a mask of exactly one class bit names; `None` for any
/// other mask (zero, several bits, an undefined bit, or `FAULT_CLASS_ALL`).
#[must_use]
pub fn class_of_bit(mask: u64) -> Option<usize>
{
    CLASS_BITS.iter().position(|&bit| bit == mask)
}

/// One class's binding as published: the endpoint (null for none) and the
/// badge bound with it.
pub type Binding = (*mut EndpointObject, u64);

/// Architecture-neutral description of a fault, marshalled into the fault
/// message's data words `[kind, d1, d2, ip]`.
#[derive(Clone, Copy)]
pub struct FaultInfo
{
    /// Fault kind: [`syscall::FAULT_KIND_VM`] or [`syscall::FAULT_KIND_EXCEPTION`].
    pub kind: u64,
    /// Kind-specific word 1 (VM: faulting virtual address; exception: code).
    pub d1: u64,
    /// Kind-specific word 2 (VM: access flags; exception: arch aux code).
    pub d2: u64,
    /// Faulting instruction pointer.
    pub ip: u64,
}

/// Disposition returned by [`fault_dispatch`] to its caller, the architecture
/// fault handler or the syscall dispatcher.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum FaultOutcome
{
    /// Resume the faulting thread (re-execute the faulting instruction or
    /// syscall, or continue from a handler-modified instruction pointer).
    Resume,
    /// The fault is unhandled: the architecture handler kills the faulting
    /// thread, and the syscall dispatcher fails the restartable syscall with
    /// `InvalidAddress` (docs/fault-handling.md § Reply).
    Kill(KillCause),
}

/// Why a delivered fault took the unhandled outcome, for the kill diagnostic
/// [`report_user_kill`] prints.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum KillCause
{
    /// The binding of the fault's class was found cleared when the delivery
    /// read it.
    BindingCleared,
    /// The delivery was cancelled before any reply claimed it (handler thread
    /// destroyed, or a later receive on the handler thread).
    Cancelled,
    /// The handler replied [`syscall::FAULT_REPLY_KILL`], with the reason its
    /// reply's data word 0 carried, if it sent one; or a VM-class handler
    /// replied [`syscall::FAULT_REPLY_FORWARD`] with that reason while no
    /// exception-class handler was bound.
    Declined(Option<u64>),
    /// No handler was bound for the fault's class when the architecture
    /// handler checked; nothing was delivered.
    NoHandler,
    /// A handler replied [`syscall::FAULT_REPLY_REDIRECT`] without naming an
    /// endpoint it holds.
    RedirectRefused,
    /// The endpoint the fault was delivered to has no capability with the
    /// Receive right left, so no handler could receive it.
    NoReceiver,
}

/// Print, on the kernel serial console, why the user-mode fault of the thread
/// whose id is `tid` went unhandled; the architecture kill path's
/// `USERSPACE FAULT` diagnostic, which names the fault's kind, address, and
/// instruction pointer, follows it. The decline reason is the
/// handler's own value, printed verbatim; it is not interpreted here.
#[cfg(not(test))]
pub fn report_user_kill(tid: u32, cause: KillCause)
{
    match cause
    {
        KillCause::BindingCleared =>
        {
            crate::kprintln_fault!(
                warn: "fault unhandled: tid={tid} class binding cleared before delivery"
            );
        }
        KillCause::Cancelled =>
        {
            crate::kprintln_fault!(warn: "fault unhandled: tid={tid} delivery cancelled before a reply");
        }
        KillCause::Declined(None) =>
        {
            crate::kprintln_fault!(warn: "fault unhandled: tid={tid} handler declined");
        }
        KillCause::Declined(Some(reason)) =>
        {
            crate::kprintln_fault!(
                warn: "fault unhandled: tid={tid} handler declined, reason={reason:#x}"
            );
        }
        KillCause::NoHandler =>
        {
            crate::kprintln_fault!(warn: "fault unhandled: tid={tid} no handler bound");
        }
        KillCause::RedirectRefused =>
        {
            crate::kprintln_fault!(warn: "fault unhandled: tid={tid} handler redirect refused");
        }
        KillCause::NoReceiver =>
        {
            crate::kprintln_fault!(warn: "fault unhandled: tid={tid} handler endpoint has no receiver");
        }
    }
}

/// Print the [`KillCause::NoHandler`] line for the user-mode fault of `tcb`,
/// which the architecture handler found no handler bound for and is about to
/// kill (thread id 0 for a null `tcb`, as the kill path's own diagnostic
/// prints it).
///
/// # Safety
/// `tcb` is the running user thread's TCB, or null.
#[cfg(not(test))]
pub unsafe fn report_unbound_kill(tcb: *mut ThreadControlBlock)
{
    let tid = if tcb.is_null()
    {
        0
    }
    else
    {
        // SAFETY: tcb non-null and valid (contract); thread_id is fixed at
        // creation.
        unsafe { (*tcb).thread_id }
    };
    report_user_kill(tid, KillCause::NoHandler);
}

/// True iff `tcb` has a fault handler bound for the class of a fault of
/// `kind` at the moment of the load.
///
/// A lock-free pre-check for the architecture handlers and the syscall
/// dispatcher: a concurrent unbind may clear the binding before
/// [`fault_dispatch`] runs, so its own load under `sched_lock` decides, and a
/// binding found cleared there takes the unhandled outcome.
///
/// # Safety
/// `tcb` must be a valid TCB pointer.
#[cfg(not(test))]
pub unsafe fn has_handler(tcb: *mut ThreadControlBlock, kind: u64) -> bool
{
    // SAFETY: tcb validated by caller; the binding fields are atomics.
    let handlers = unsafe { &(*tcb).fault_handlers };
    handlers
        .get(class_of_kind(kind))
        .is_some_and(|h| !h.load(Ordering::Acquire).is_null())
}

/// Read `tcb`'s fault-handler binding for `class` once, pin its endpoint, and
/// open a delivery through it.
///
/// Returns the bound `EndpointObject`, with a reference the caller owns and
/// MUST release, and the badge bound with it; `None` when no handler is bound
/// or `class` names no class.
/// The pair is read under `tcb`'s `sched_lock`, the lock [`publish_bindings`]
/// publishes it under for both binders, so the badge is the one
/// bound with this endpoint, and the reference is taken while the binding's
/// own reference still holds the object: the binder releases the old binding's
/// reference only after it unlocks.
///
/// With a binding found, the same hold arms the in-flight markers
/// ([`arm_delivery`]). They are written under the lock the binding is, so a
/// binder finds in its own hold whether a delivery through the binding it
/// replaces is in flight ([`delivery_in_flight`]).
///
/// # Safety
/// `tcb` must be the current CPU's running thread, with no lock held;
/// `class < FAULT_CLASSES`.
#[cfg(not(test))]
unsafe fn pin_binding(
    tcb: *mut ThreadControlBlock,
    class: usize,
) -> Option<(core::ptr::NonNull<EndpointObject>, u64)>
{
    // SAFETY: tcb is the running thread (contract).
    let sched_lock = unsafe { &(*tcb).sched_lock };
    // SAFETY: lock_raw is paired with the unlock_raw below.
    let saved = unsafe { sched_lock.lock_raw() };
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every access reads a binding array of tcb, which the held sched_lock serialises"
    )]
    // SAFETY: tcb is the running thread, and its binding pair is read under
    // the held sched_lock it is published under.
    let binding = unsafe {
        (*tcb)
            .fault_handlers
            .get(class)
            .zip((*tcb).fault_badges.get(class))
    };
    let ep = binding.and_then(|(h, _)| core::ptr::NonNull::new(h.load(Ordering::Acquire)));
    let badge = binding.map_or(0, |(_, b)| b.load(Ordering::Relaxed));
    if let Some(ep) = ep
    {
        // SAFETY: a non-null fault_handlers entry read under sched_lock names
        // an endpoint the binding references, so it is live for inc_ref.
        unsafe { ep.as_ref() }.header.inc_ref();
        // SAFETY: tcb is the running thread, whose sched_lock is held;
        // class < FAULT_CLASSES (contract).
        unsafe { arm_delivery(tcb, class) };
    }
    // SAFETY: paired with the lock_raw above.
    unsafe { sched_lock.unlock_raw(saved) };
    ep.map(|ep| (ep, badge))
}

/// Open a redirected delivery of `class` on `tcb`: arm its in-flight markers
/// under `tcb`'s `sched_lock`, as [`pin_binding`] arms them for a delivery
/// through a binding, so a change of `class`'s binding cancels this delivery
/// as it cancels one made through that binding.
///
/// # Safety
/// `tcb` must be the current CPU's running thread, with no lock held;
/// `class < FAULT_CLASSES`.
#[cfg(not(test))]
unsafe fn open_redirect(tcb: *mut ThreadControlBlock, class: usize)
{
    // SAFETY: tcb is the running thread (contract).
    let sched_lock = unsafe { &(*tcb).sched_lock };
    // SAFETY: lock_raw is paired with the unlock_raw below.
    let saved = unsafe { sched_lock.lock_raw() };
    // SAFETY: tcb is the running thread, whose sched_lock is held;
    // class < FAULT_CLASSES (contract).
    unsafe { arm_delivery(tcb, class) };
    // SAFETY: paired with the lock_raw above.
    unsafe { sched_lock.unlock_raw(saved) };
}

/// Arm `tcb`'s in-flight markers for a delivery of `class`:
/// `fault_outcome = Pending`, so a stale prior disposition cannot be mistaken
/// for this delivery's (the event that ends the wait overwrites it), and
/// `in_fault_delivery`, so a dequeuing `endpoint_recv` parks the thread
/// `BlockedOnFault` (not `BlockedOnReply`), with `fault_delivery_class`
/// naming the class, and `fault_rebound` clear, so only a change of the
/// binding while this delivery is in flight sets it.
///
/// # Safety
/// `tcb` must be the current CPU's running thread, whose `sched_lock` the
/// caller holds; `class < FAULT_CLASSES`.
unsafe fn arm_delivery(tcb: *mut ThreadControlBlock, class: usize)
{
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every access writes a fault-delivery marker of tcb, which the held sched_lock \
                  serialises"
    )]
    // SAFETY: tcb is the running thread; the markers are its own until its
    // delivery makes it wakeable, and are written under the held sched_lock.
    unsafe {
        (*tcb)
            .fault_outcome
            .store(FAULT_OUTCOME_PENDING, Ordering::Release);
        (*tcb).in_fault_delivery = true;
        (*tcb).fault_rebound = false;
        #[expect(clippy::cast_possible_truncation, reason = "class < FAULT_CLASSES (3)")]
        {
            (*tcb).fault_delivery_class = class as u8;
        }
    }
}

/// Whether a fault delivery through `tcb`'s binding for `class` is in
/// flight: opened by [`pin_binding`], or by [`open_redirect`] for a redirect
/// of a delivery of `class`, and given no disposition yet.
///
/// # Safety
/// `tcb` must be a valid TCB whose `sched_lock` the caller holds.
pub unsafe fn delivery_in_flight(tcb: *mut ThreadControlBlock, class: usize) -> bool
{
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every access reads a fault-delivery marker of tcb, which the held sched_lock \
                  serialises"
    )]
    // SAFETY: the caller holds tcb.sched_lock, under which in_fault_delivery
    // and fault_delivery_class are written; fault_outcome is atomic.
    unsafe {
        (*tcb).in_fault_delivery
            && usize::from((*tcb).fault_delivery_class) == class
            && (*tcb).fault_outcome.load(Ordering::Acquire) == FAULT_OUTCOME_PENDING
    }
}

/// A copy of a thread's bindings, each bound endpoint with a reference of its
/// own, which the drop releases unless [`Self::keep`] passed them on. A holder
/// MUST drop it with no lock held, in syscall context (`release_ref`'s
/// precondition).
#[cfg(not(test))]
pub struct InheritedBindings([Binding; FAULT_CLASSES]);

#[cfg(not(test))]
impl InheritedBindings
{
    /// No binding, for a thread that inherits none.
    pub const NONE: Self = Self([(core::ptr::null_mut(), 0); FAULT_CLASSES]);

    /// Copy `tcb`'s bindings of every class, read once under its
    /// `sched_lock`. Each reference is taken while the binding's own still
    /// holds the endpoint, as [`pin_binding`] takes its own.
    ///
    /// # Errors
    /// `QuotaExceeded` when an endpoint's reference count is at its limit.
    ///
    /// # Safety
    /// `tcb` must be a valid TCB the caller pins; syscall context with no lock
    /// held.
    pub unsafe fn of(tcb: *mut ThreadControlBlock) -> Result<Self, syscall::SyscallError>
    {
        let mut out = Self::NONE;
        // SAFETY: tcb valid per contract.
        let sched_lock = unsafe { &(*tcb).sched_lock };
        // SAFETY: lock_raw paired with the unlock_raw below.
        let saved = unsafe { sched_lock.lock_raw() };
        #[expect(
            clippy::multiple_unsafe_ops_per_block,
            reason = "every access reads a binding array of tcb, which the held sched_lock \
                      serialises"
        )]
        // SAFETY: tcb valid per contract; the binding pairs are read under the
        // held sched_lock they are published under.
        let bound = unsafe { (*tcb).fault_handlers.iter().zip(&(*tcb).fault_badges) };
        let mut taken = Ok(());
        for (slot, (handler, badge)) in out.0.iter_mut().zip(bound)
        {
            let ep = handler.load(Ordering::Acquire);
            if ep.is_null()
            {
                continue;
            }
            // SAFETY: a non-null endpoint read under sched_lock is held by the
            // binding's reference, so it is live for the count.
            taken = unsafe { (*ep).header.try_inc_ref() };
            if taken.is_err()
            {
                break;
            }
            *slot = (ep, badge.load(Ordering::Relaxed));
        }
        // SAFETY: paired with the lock_raw above.
        unsafe { sched_lock.unlock_raw(saved) };
        // On an error the drop of `out` releases what was taken.
        taken.map(|()| out)
    }

    /// The bound endpoints, for the `fault_handlers` of the TCB under
    /// construction whose bindings these become.
    pub fn handlers(&self) -> [AtomicPtr<EndpointObject>; FAULT_CLASSES]
    {
        self.0.map(|(ep, _)| AtomicPtr::new(ep))
    }

    /// The badges bound with them, for its `fault_badges`.
    pub fn badges(&self) -> [AtomicU64; FAULT_CLASSES]
    {
        self.0.map(|(_, badge)| AtomicU64::new(badge))
    }

    /// Pass the references to the TCB the copy was written to, whose teardown
    /// releases them.
    pub fn keep(self)
    {
        let _kept = core::mem::ManuallyDrop::new(self);
    }
}

#[cfg(not(test))]
impl Drop for InheritedBindings
{
    fn drop(&mut self)
    {
        // SAFETY: each non-null entry carries the reference this value owns;
        // syscall context with no lock held (the type's contract).
        unsafe { release_endpoints(self.0.map(|(ep, _)| ep)) };
    }
}

/// Publish `new[class]` as `tcb`'s binding for each `selected` class, in one
/// hold of its `sched_lock`, the lock [`pin_binding`] reads a binding under.
/// Each published endpoint's reference passes from the caller to the
/// binding. Returns the replaced endpoints, whose references pass to the
/// caller to release outside every lock (null for an unselected or unbound
/// class).
///
/// The same hold ends a delivery in flight under a replaced binding that
/// changed (another endpoint or badge), so the faulting thread makes it again
/// under the binding current when it next runs ([`FAULT_OUTCOME_REDELIVER`]). A
/// thread has at most one delivery in flight. This ends the wait of the delivery,
/// unless a reply or another event has ended it, so the old handler finds no pending
/// reply from then on. For a blocked thread it returns what the caller wakes it with
/// once it holds no lock, before it releases the endpoints. A thread that has yet to
/// block runs, and finds its wait over at its commit. One that has yet to begin the
/// wait ends it itself by the mark `fault_rebound`, before the old handler can answer
/// ([`delivery_rebound`]). Until then a handler can be handed the message, whose reply
/// is refused. By the same mark the end of the old endpoint or handler, which can come
/// first, does not decide the fault ([`close_delivery`]).
///
/// # Safety
/// `tcb` must be a valid TCB the caller pins; the caller holds no lock.
pub unsafe fn publish_bindings(
    tcb: *mut ThreadControlBlock,
    selected: [bool; FAULT_CLASSES],
    new: [Binding; FAULT_CLASSES],
) -> (
    [*mut EndpointObject; FAULT_CLASSES],
    Option<crate::sched::Abandoned>,
)
{
    let mut old = [core::ptr::null_mut(); FAULT_CLASSES];
    let mut cancelled = None;
    // SAFETY: tcb valid per contract.
    let sched_lock = unsafe { &(*tcb).sched_lock };
    // SAFETY: lock_raw paired with the unlock_raw below.
    let saved = unsafe { sched_lock.lock_raw() };
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every access reaches a binding array of tcb, which the held sched_lock \
                  serialises"
    )]
    // SAFETY: tcb valid per contract; the binding pairs are written under the
    // held sched_lock.
    let bound = unsafe { (*tcb).fault_handlers.iter().zip(&(*tcb).fault_badges) };
    let classes = new.iter().zip(selected).zip(old.iter_mut()).zip(bound);
    for (class, (((&(ep, badge), selected), old_ep), (handler, badge_cell))) in classes.enumerate()
    {
        if !selected
        {
            continue;
        }
        let old_badge = badge_cell.swap(badge, Ordering::Relaxed);
        *old_ep = handler.swap(ep, Ordering::AcqRel);
        let changed = !core::ptr::eq(*old_ep, ep) || old_badge != badge;
        // SAFETY: tcb is valid and its sched_lock is held.
        if changed && unsafe { delivery_in_flight(tcb, class) }
        {
            // SAFETY: tcb is valid; fault_rebound is written under the held
            // sched_lock.
            unsafe { (*tcb).fault_rebound = true };
            // SAFETY: tcb is valid, and its sched_lock is the only lock held; the
            // caller wakes it.
            cancelled = unsafe { crate::sched::abandon_delivery(tcb) };
        }
    }
    // SAFETY: paired with the lock_raw above.
    unsafe { sched_lock.unlock_raw(saved) };
    (old, cancelled)
}

/// Release the endpoint references `eps` holds (null entries skipped),
/// freeing an endpoint whose last reference this is.
///
/// # Safety
/// Each non-null entry is a live `EndpointObject` whose reference the caller
/// owns; syscall context with interrupts disabled and no lock held
/// (`release_ref`'s precondition).
#[cfg(not(test))]
pub unsafe fn release_endpoints(eps: [*mut EndpointObject; FAULT_CLASSES])
{
    for ep in eps
    {
        if let Some(ep) = core::ptr::NonNull::new(ep)
        {
            // SAFETY: caller contract; the header is at offset 0.
            unsafe { crate::cap::object::release_ref(ep.cast::<KernelObjectHeader>()) };
        }
    }
}

/// Deliver `info` to `tcb`'s bound fault-handler endpoint and block until the
/// handler replies or the delivery is cancelled. Returns the disposition.
///
/// Each delivery reads the binding once ([`deliver_once`]). A delivery that a
/// binding change cancelled, or whose wait something else ended before a reply
/// ([`FAULT_OUTCOME_REDELIVER`]) is made again under
/// the binding current then, in this loop rather than by a return to user
/// mode, so a trap-type exception whose saved instruction pointer is already
/// past the trapping instruction is not lost, as is one whose endpoint had no
/// receiver left when a binding change had already cancelled it; a binding
/// found cleared, or an endpoint with no receiver left
/// ([`FAULT_OUTCOME_NO_RECEIVER`], at once or while the delivery was
/// queued), returns [`FaultOutcome::Kill`], the unhandled-fault path. A [`CLASS_VM`] delivery
/// its handler forwarded ([`FAULT_OUTCOME_FORWARDED`]) is made again through
/// the [`CLASS_EXCEPTION`] binding, which every later pass of the fault uses,
/// with the forwarder's reason as data word 4; with that binding cleared, or
/// its endpoint without a receiver, the fault takes the outcome of the
/// forwarder's own decline. A delivery its
/// handler redirected ([`FAULT_OUTCOME_REDIRECTED`]) is made again to the
/// endpoint the reply named ([`take_redirect`]), in flight under the class of
/// the delivery redirected, so a change of that class's binding cancels it
/// and the next pass goes back to that binding. Every pass parks, unless its
/// endpoint has no receiver, which ends the loop, and only a binding change, an
/// abandoned wait, the one forward, or a handler's redirecting reply re-runs one,
/// so the loop is iterative and bounded by the binder's changes, the events that
/// end a wait, and the handlers' replies.
///
/// # Preconditions
/// - `tcb.trap_frame` already points at the canonical register frame the handler
///   reads/edits via `SYS_THREAD_READ_REGS`/`SYS_THREAD_WRITE_REGS` while the
///   thread is `BlockedOnFault`.
/// - No scheduler or IPC lock is held (fault entry, IF=0 / SIE=0).
///
/// # Safety
/// `tcb` must be the current CPU's running thread.
#[cfg(not(test))]
pub unsafe fn fault_dispatch(tcb: *mut ThreadControlBlock, info: &FaultInfo) -> FaultOutcome
{
    // SAFETY: this fn's contract is dispatch's.
    unsafe { dispatch(tcb, info, Forwarding::Followed) }
}

/// [`fault_dispatch`] for the fault of a restartable syscall's user copy
/// (docs/fault-handling.md § Kernel Copies): a forward of it is a decline,
/// so the syscall fails with `InvalidAddress` and no exception handler sees a
/// fault the thread survives (docs/fault-handling.md § Reply). A redirect of
/// it is delivered, and a resume from the endpoint it names restarts the
/// syscall.
///
/// # Safety
/// As for [`fault_dispatch`].
#[cfg(not(test))]
pub unsafe fn copy_fault_dispatch(tcb: *mut ThreadControlBlock, info: &FaultInfo) -> FaultOutcome
{
    // SAFETY: this fn's contract is dispatch's.
    unsafe { dispatch(tcb, info, Forwarding::Declined) }
}

/// Whether [`dispatch`] delivers a forwarded fault through the exception
/// class or takes the forward as a decline.
#[cfg(not(test))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Forwarding
{
    /// A forward is delivered through the exception class.
    Followed,
    /// A forward is a decline: the fault of a kernel copy.
    Declined,
}

/// The loop [`fault_dispatch`] describes, with a forward taken as
/// `forwarding` says.
///
/// # Safety
/// As for [`fault_dispatch`].
#[cfg(not(test))]
unsafe fn dispatch(
    tcb: *mut ThreadControlBlock,
    info: &FaultInfo,
    forwarding: Forwarding,
) -> FaultOutcome
{
    let mut class = class_of_kind(info.kind);
    let mut forwarded = Forward::None;
    let mut route = Route::Binding;
    loop
    {
        // SAFETY: this fn's contract and preconditions are deliver_once's;
        // class < FAULT_CLASSES; a Redirect route's reference was taken from
        // fault_redirect by take_redirect and is handed over here.
        match unsafe { deliver_once(tcb, info, class, forwarded, route) }
        {
            FAULT_OUTCOME_RESUME => return FaultOutcome::Resume,
            FAULT_OUTCOME_REDELIVER => route = Route::Binding,
            FAULT_OUTCOME_FORWARDED if forwarding == Forwarding::Declined =>
            {
                // SAFETY: tcb resumed by the wake of the forwarding reply.
                return FaultOutcome::Kill(KillCause::Declined(unsafe { reply_reason(tcb) }));
            }
            FAULT_OUTCOME_FORWARDED =>
            {
                // SAFETY: tcb resumed by the wake of the forwarding reply.
                forwarded = Forward::Reason(unsafe { reply_reason(tcb) });
                class = CLASS_EXCEPTION;
                route = Route::Binding;
            }
            FAULT_OUTCOME_REDIRECTED =>
            {
                // SAFETY: tcb resumed by the wake of the redirecting reply.
                let Some(redirect) = (unsafe { take_redirect(tcb) })
                else
                {
                    return FaultOutcome::Kill(KillCause::Cancelled);
                };
                route = redirect;
            }
            FAULT_OUTCOME_REDIRECT_REFUSED =>
            {
                return FaultOutcome::Kill(KillCause::RedirectRefused);
            }
            // No handler can receive on the endpoint: unhandled, as an unbound
            // class is, a forwarded fault keeping its decline's reason.
            FAULT_OUTCOME_NO_RECEIVER =>
            {
                return FaultOutcome::Kill(match forwarded
                {
                    Forward::Reason(reason) => KillCause::Declined(reason),
                    Forward::None => KillCause::NoReceiver,
                });
            }
            FAULT_OUTCOME_DECLINED =>
            {
                // SAFETY: tcb resumed by the wake of the declining reply.
                return FaultOutcome::Kill(KillCause::Declined(unsafe { reply_reason(tcb) }));
            }
            DELIVERY_UNBOUND =>
            {
                return FaultOutcome::Kill(match forwarded
                {
                    Forward::Reason(reason) => KillCause::Declined(reason),
                    Forward::None => KillCause::BindingCleared,
                });
            }
            // KILL: a cancelled delivery. PENDING, which no event leaves, is taken
            // the same way.
            _ => return FaultOutcome::Kill(KillCause::Cancelled),
        }
    }
}

/// Whether a fault in [`fault_dispatch`] has been forwarded from the VM class
/// to the exception class, and with which reason word.
#[cfg(not(test))]
#[derive(Clone, Copy)]
enum Forward
{
    /// Not forwarded.
    None,
    /// Forwarded, with the forwarder's reason word if its reply carried one.
    Reason(Option<u64>),
}

/// Where [`deliver_once`] makes its delivery.
#[cfg(not(test))]
#[derive(Clone, Copy)]
enum Route
{
    /// Through the binding of the pass's class.
    Binding,
    /// To the endpoint a redirecting reply named, with the badge of the cap
    /// it named and the redirector's word.
    Redirect
    {
        /// The endpoint, with a reference the pass owns and releases before
        /// its park.
        ep: core::ptr::NonNull<EndpointObject>,
        /// The derivation badge of the cap the reply named.
        badge: u64,
        /// The redirector's data word 0, `0` when its reply carried none.
        word: u64,
    },
}

/// Take the redirect the reply that resumed `tcb` left: the endpoint from
/// [`ThreadControlBlock::fault_redirect`], whose reference passes to the
/// returned route, and the badge and word from `tcb`'s `ipc_msg`. `None`
/// when no endpoint is left, which no reply that committed
/// [`FAULT_OUTCOME_REDIRECTED`] produces.
///
/// # Safety
/// `tcb` is the current CPU's running thread, resumed by the wake of a reply
/// that committed [`FAULT_OUTCOME_REDIRECTED`], which wrote `fault_redirect`
/// and `ipc_msg` as the one that ended its wait before the wake.
#[cfg(not(test))]
unsafe fn take_redirect(tcb: *mut ThreadControlBlock) -> Option<Route>
{
    // SAFETY: tcb is the running thread (contract); the field is atomic.
    let ep = unsafe { &(*tcb).fault_redirect }.swap(core::ptr::null_mut(), Ordering::Acquire);
    let ep = core::ptr::NonNull::new(ep);
    debug_assert!(
        ep.is_some(),
        "fault_dispatch: redirect outcome with no endpoint"
    );
    // SAFETY: the contract above; nothing writes ipc_msg after the reply.
    let badge = unsafe { (*tcb).ipc_msg.badge };
    // SAFETY: as above.
    let word = unsafe { reply_reason(tcb) }.unwrap_or(0);
    ep.map(|ep| Route::Redirect { ep, badge, word })
}

/// The reason word the declining, forwarding or redirecting fault reply
/// deposited in `tcb`'s `ipc_msg`, if the reply carried one.
///
/// # Safety
/// `tcb` is the current CPU's running thread, resumed by the wake of that
/// reply, which ended its wait and wrote `ipc_msg` before the wake; nothing
/// writes it after that.
#[cfg(not(test))]
unsafe fn reply_reason(tcb: *mut ThreadControlBlock) -> Option<u64>
{
    // SAFETY: the contract above.
    unsafe { &(*tcb).ipc_msg }.data().first().copied()
}

/// Make one delivery of `info` by `route`, through `tcb`'s binding for
/// `class` or to a redirect's endpoint in flight under `class`, and block
/// until it is given a disposition, which is returned as its `fault_outcome`
/// value, or return [`DELIVERY_UNBOUND`] when no binding was found, or,
/// without parking, when the endpoint has no receiver left:
/// [`FAULT_OUTCOME_NO_RECEIVER`]. A delivery that ends without an answer after a
/// binding change cancelled it returns [`FAULT_OUTCOME_REDELIVER`]
/// ([`close_delivery`]). A redirected delivery carries the redirector's word as
/// data word [`syscall::FAULT_REDIRECT_WORD`]; a `forwarded` delivery through a
/// binding carries the forwarder's reason (`0` for none) as data word
/// [`syscall::FAULT_FORWARD_REASON_WORD`].
///
/// Mirrors [`crate::syscall::ipc::sys_ipc_call`] but commits the
/// [`IpcThreadState::BlockedOnFault`] state and reads the disposition from
/// `tcb.fault_outcome` on resume rather than writing a syscall return value.
///
/// The binding is read once, under `tcb`'s `sched_lock`, and its endpoint is
/// pinned for the delivery ([`pin_binding`]); with none bound the result is
/// [`DELIVERY_UNBOUND`] and nothing is delivered. A redirect's endpoint is
/// pinned by the reference its route carries. The pin is released after
/// the delivery and before the park's `schedule()` (the pin-before-park rule,
/// core/kernel/docs/scheduling-internals.md § Lock Hierarchy rule 10): a
/// release that drops the endpoint's last reference runs its teardown, whose
/// send-queue drain ends this thread's wait with a kill outcome when it is still
/// queued there.
///
/// # Safety
/// As for [`fault_dispatch`]; `class < FAULT_CLASSES`; a
/// [`Route::Redirect`]'s endpoint reference is the caller's, handed over.
#[cfg(not(test))]
unsafe fn deliver_once(
    tcb: *mut ThreadControlBlock,
    info: &FaultInfo,
    class: usize,
    forwarded: Forward,
    route: Route,
) -> u8
{
    let (ep_obj, badge, fifth) = match route
    {
        Route::Binding =>
        {
            // SAFETY: tcb is the current CPU's running thread; no lock is
            // held; the class index is below FAULT_CLASSES (this fn's
            // contract).
            let Some((ep, badge)) = (unsafe { pin_binding(tcb, class) })
            else
            {
                return DELIVERY_UNBOUND;
            };
            let reason = match forwarded
            {
                Forward::Reason(reason) => Some(reason.unwrap_or(0)),
                Forward::None => None,
            };
            (ep, badge, reason)
        }
        Route::Redirect { ep, badge, word } =>
        {
            // SAFETY: as for pin_binding above.
            unsafe { open_redirect(tcb, class) };
            (ep, badge, Some(word))
        }
    };
    // SAFETY: ep_obj is pinned by the delivery's reference.
    let ep_state = unsafe { ep_obj.as_ref().state };

    // Build the fault message in place, in the thread's own ipc_msg, which
    // endpoint_call sends: words 0..=3 are the fault, and word 4
    // (FAULT_REDIRECT_WORD, FAULT_FORWARD_REASON_WORD) the redirect word or
    // forward reason, read into `fifth` above before this overwrites the
    // reply that carried it.
    let words = [info.kind, info.d1, info.d2, info.ip, fifth.unwrap_or(0)];
    let sent = match fifth
    {
        Some(_) => words.as_slice(),
        None => words.get(..syscall::FAULT_REDIRECT_WORD).unwrap_or(&words),
    };
    // SAFETY: tcb is the current CPU's running thread outside any park, so it
    // owns its ipc_msg until endpoint_call publishes the delivery.
    let msg = unsafe { &mut (*tcb).ipc_msg };
    msg.begin(syscall::FAULT_LABEL, badge);
    msg.set_data(sent);

    // SAFETY: ep_state is a valid EndpointState (this delivery's pin keeps it
    // live); tcb is the current CPU's running thread (this fn's contract); no
    // scheduler or IPC lock is held (# Preconditions). The BlockedOnFault
    // parked-state diverges from a normal call only in the committed
    // IpcThreadState; the reply linkage is identical. A fault delivery is
    // never timed (deadline 0).
    let result = unsafe {
        crate::ipc::endpoint::endpoint_call(ep_state, tcb, IpcThreadState::BlockedOnFault, 0)
    };

    let owed = match result
    {
        crate::ipc::endpoint::CallRendezvous::NoReceiver =>
        {
            // No thread can receive on the endpoint again, and the thread did not
            // park: the fault is unhandled, unless a binding change cancelled the
            // delivery first. The pin goes as below.
            // SAFETY: as for the release below; the thread has not parked.
            unsafe { crate::cap::object::release_ref(ep_obj.cast::<KernelObjectHeader>()) };
            // SAFETY: tcb is the running thread, with no lock held.
            return unsafe { close_delivery(tcb, FAULT_OUTCOME_NO_RECEIVER) };
        }
        crate::ipc::endpoint::CallRendezvous::Bound(wake) => Some(wake),
        // No handler waiting: this thread is queued on the endpoint's send queue as
        // BlockedOnSend + in_fault_delivery, to be picked up by a later receive, by
        // the thread the delivery found at the endpoint's wait set when there is one.
        crate::ipc::endpoint::CallRendezvous::Queued(wake) => wake,
    };
    if let Some(crate::ipc::endpoint::CallWake {
        thread: handler,
        hint,
    }) = owed
    {
        // SAFETY: handler is a valid TCB, kept so by the wake that this delivery
        // owes it.
        let magic = unsafe { (*handler).magic };
        debug_assert_eq!(magic, crate::sched::thread::TCB_MAGIC);
        // A blocked caller makes the hint Sync: this thread's schedule() below
        // follows before any return to user mode, so the handler may run here.
        // SAFETY: as above; a Sync hint's caller is this running thread, blocked.
        let target = unsafe { crate::sched::select_wake_target(handler, None, hint) };
        // SAFETY: handler is valid, its wait ended by the delivery; target came
        // from select_wake_target, and no scheduler lock is held.
        unsafe { crate::sched::enqueue_and_wake_at(handler, target) };
    }

    // Drop the delivery's pin before parking (rule 10): the park's binding now
    // keeps this thread reachable, and a release that frees the endpoint runs
    // its teardown here, which ends this thread's wait if it is still queued.
    // SAFETY: the delivery's reference (pin_binding's, or the one the redirect
    // route handed over) is owned here; fault delivery on
    // the faulting thread with interrupts disabled, before its park, is the
    // stable-CPU context release_ref's # Safety lists; no lock is held.
    unsafe { crate::cap::object::release_ref(ep_obj.cast::<KernelObjectHeader>()) };

    // Yield the CPU: the current thread is blocked, or its wait was over at its
    // commit.
    // SAFETY: scheduler initialised; fault context.
    unsafe {
        crate::sched::schedule(crate::sched::Requeue::IfRunnable);
    }
    // SAFETY: tcb is the running thread, back from the schedule() of its wait, with
    // interrupts disabled and no lock held. A delivery has its result in
    // fault_outcome.
    let _ = unsafe { crate::ipc::finish_wait(tcb) };

    // The disposition left by the event that ended the wait.
    // SAFETY: tcb is the running thread's TCB; the field is atomic.
    let outcome = unsafe { (*tcb).fault_outcome.load(Ordering::Acquire) };
    debug_assert!(
        outcome != FAULT_OUTCOME_PENDING,
        "fault_dispatch: a delivery ended with no outcome"
    );
    // SAFETY: tcb is the running thread, with no lock held.
    unsafe { close_delivery(tcb, outcome) }
}

/// Close `tcb`'s fault delivery, which ended with `outcome`, under the lock
/// [`pin_binding`] or [`open_redirect`] opened it under, so a binder's in-flight
/// check ([`delivery_in_flight`]) never reads a torn marker. Returns what the
/// delivery comes to.
///
/// That is `outcome`, unless a binding change cancelled the delivery while it was in
/// flight (`fault_rebound`, which [`publish_bindings`] sets under the same lock) and no
/// reply had answered it: the end of the handler, or of its endpoint, then says
/// nothing about the fault, which the thread delivers again under the binding current
/// then ([`FAULT_OUTCOME_REDELIVER`]). Only a delivery that failed reads the mark: a
/// fault that is resumed, the common one, pays nothing for it.
///
/// # Safety
/// `tcb` must be the current CPU's running thread, with no lock held.
unsafe fn close_delivery(tcb: *mut ThreadControlBlock, outcome: u8) -> u8
{
    // SAFETY: tcb is the running thread (contract).
    let sched_lock = unsafe { &(*tcb).sched_lock };
    // SAFETY: lock_raw paired with the unlock_raw below.
    let saved = unsafe { sched_lock.lock_raw() };
    // SAFETY: tcb is valid; in_fault_delivery is written under the held
    // sched_lock.
    unsafe { (*tcb).in_fault_delivery = false };
    // SAFETY: paired with the lock_raw above.
    unsafe { sched_lock.unlock_raw(saved) };
    if outcome == FAULT_OUTCOME_RESUME
    {
        return FAULT_OUTCOME_RESUME;
    }
    match outcome
    {
        FAULT_OUTCOME_KILL | FAULT_OUTCOME_NO_RECEIVER =>
        {
            // SAFETY: tcb is the running thread, whose delivery the hold above closed.
            unsafe { unanswered(tcb, outcome) }
        }
        _ => outcome,
    }
}

/// What the closed delivery of `tcb` comes to, which ended with `outcome` and without
/// a reply ([`close_delivery`]).
///
/// # Safety
/// `tcb` must be the current CPU's running thread, which has closed the delivery.
#[cold]
unsafe fn unanswered(tcb: *mut ThreadControlBlock, outcome: u8) -> u8
{
    // SAFETY: tcb is the running thread. Another thread sets the mark only while
    // in_fault_delivery holds, under sched_lock, so the close saw the last such write
    // in its hold, and only this thread's next delivery clears the mark.
    if unsafe { (*tcb).fault_rebound }
    {
        FAULT_OUTCOME_REDELIVER
    }
    else
    {
        outcome
    }
}

/// Whether `tcb`, which names or commits a wait, delivers a fault or an upcall whose
/// binding has changed since the delivery began ([`publish_bindings`]): the thread
/// then ends the wait itself, if it is not over, and makes the delivery again.
///
/// # Safety
/// `tcb` is a valid TCB whose `sched_lock` the caller holds.
pub unsafe fn delivery_rebound(tcb: *mut ThreadControlBlock) -> bool
{
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "both reads are of delivery markers of tcb, which its held sched_lock serialises"
    )]
    // SAFETY: tcb is valid, and its sched_lock is held (contract).
    unsafe {
        (*tcb).in_fault_delivery && (*tcb).fault_rebound
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::host::arch::with_interrupts;
    use crate::ipc::endpoint::{CallRendezvous, EndpointState, endpoint_call};
    use crate::sched::thread::{TCB_MAGIC, ThreadState, begin_wait};
    use crate::sched::wait_word::{Ender, Named};

    #[test]
    fn all_classes_mask_selects_every_class()
    {
        assert_eq!(
            classes_of_mask(syscall::FAULT_CLASS_ALL),
            Some([true; FAULT_CLASSES])
        );
    }

    #[test]
    fn class_bits_select_their_classes_alone_or_together()
    {
        assert_eq!(
            classes_of_mask(syscall::FAULT_CLASS_VM),
            Some([true, false, false])
        );
        assert_eq!(
            classes_of_mask(syscall::FAULT_CLASS_EXCEPTION),
            Some([false, true, false])
        );
        assert_eq!(
            classes_of_mask(syscall::FAULT_CLASS_UPCALL),
            Some([false, false, true])
        );
        assert_eq!(
            classes_of_mask(syscall::FAULT_CLASS_VM | syscall::FAULT_CLASS_EXCEPTION),
            Some([true, true, false])
        );
        assert_eq!(
            classes_of_mask(
                syscall::FAULT_CLASS_VM
                    | syscall::FAULT_CLASS_EXCEPTION
                    | syscall::FAULT_CLASS_UPCALL
            ),
            Some([true; FAULT_CLASSES])
        );
    }

    #[test]
    fn empty_and_undefined_masks_are_refused()
    {
        assert_eq!(classes_of_mask(0), None);
        assert_eq!(classes_of_mask(1 << 3), None);
        assert_eq!(classes_of_mask(syscall::FAULT_CLASS_VM | (1 << 63)), None);
    }

    #[test]
    fn a_single_class_bit_names_its_class_and_nothing_else_does()
    {
        assert_eq!(class_of_bit(syscall::FAULT_CLASS_VM), Some(CLASS_VM));
        assert_eq!(
            class_of_bit(syscall::FAULT_CLASS_EXCEPTION),
            Some(CLASS_EXCEPTION)
        );
        assert_eq!(
            class_of_bit(syscall::FAULT_CLASS_UPCALL),
            Some(CLASS_UPCALL)
        );
        assert_eq!(class_of_bit(0), None);
        assert_eq!(
            class_of_bit(syscall::FAULT_CLASS_VM | syscall::FAULT_CLASS_EXCEPTION),
            None
        );
        assert_eq!(class_of_bit(syscall::FAULT_CLASS_ALL), None);
    }

    #[test]
    fn vm_faults_use_the_vm_class_and_other_kinds_the_exception_class()
    {
        assert_eq!(class_of_kind(syscall::FAULT_KIND_VM), CLASS_VM);
        assert_eq!(
            class_of_kind(syscall::FAULT_KIND_EXCEPTION),
            CLASS_EXCEPTION
        );
        assert_eq!(class_of_kind(u64::MAX), CLASS_EXCEPTION);
    }

    #[test]
    fn upcalls_use_the_upcall_class()
    {
        assert_eq!(class_of_kind(syscall::FAULT_KIND_UPCALL), CLASS_UPCALL);
    }

    /// A thread whose fault goes to an endpoint at which waits that are over keep the
    /// call from committing its own at once, with interrupts between two holds of the
    /// lock; and a handler that has come to the endpoint. All of it is used on the
    /// test's thread alone and freed never.
    #[derive(Clone, Copy)]
    struct Bench
    {
        ep: *mut EndpointState,
        faulting: *mut ThreadControlBlock,
        handler: *mut ThreadControlBlock,
    }

    /// An endpoint as its retype slot holds it, with the slot hints of a few CPUs.
    #[repr(C)]
    struct Slot
    {
        state: EndpointState,
        hints: [u8; 64],
    }

    fn thread() -> *mut ThreadControlBlock
    {
        // SAFETY: an all-zero TCB is a thread on no queue whose wait is idle.
        let mut tcb: Box<ThreadControlBlock> = Box::new(unsafe { core::mem::zeroed() });
        tcb.magic = TCB_MAGIC;
        tcb.state = ThreadState::Running;
        Box::into_raw(tcb)
    }

    impl Bench
    {
        fn new() -> Self
        {
            crate::host::one_cpu();
            let slot: *mut Slot = Box::leak(Box::new(Slot {
                state: EndpointState::new(),
                hints: [0; 64],
            }));
            let bench = Self {
                ep: slot.cast(),
                faulting: thread(),
                handler: thread(),
            };
            bench.state().note_receiver_filled();
            for _ in 0..3
            {
                let gone = thread();
                // SAFETY: the TCB is this test's, and begins its first wait.
                unsafe { begin_wait(gone, Named::InQueue) };
                // SAFETY: the TCB is on no queue, and one thread uses the endpoint.
                unsafe { bench.state().recv.push(gone, 0, 0) };
                // SAFETY: a TCB of this test.
                assert!(unsafe { (*gone).wait.end(Ender::Timer) }.is_some());
            }
            // SAFETY: a TCB of this test, whose lock nothing contends for.
            unsafe { arm_delivery(bench.faulting, CLASS_VM) };
            bench
        }

        #[expect(
            clippy::mut_from_ref,
            reason = "one thread uses it, one call at a time"
        )]
        fn state(&self) -> &mut EndpointState
        {
            // SAFETY: the endpoint lives for ever, and no other reference is live.
            unsafe { &mut *self.ep }
        }

        /// Another CPU binds a new handler. The thread runs, so it is owed no wake.
        fn rebinds(self)
        {
            let new = (core::ptr::null_mut(), 1);
            // SAFETY: a TCB of this test, whose lock is free.
            let (_, woken) = unsafe {
                publish_bindings(self.faulting, [true, false, false], [new; FAULT_CLASSES])
            };
            assert!(woken.is_none());
        }

        /// The old handler receives. Returns whether it got the fault.
        fn receives(self) -> bool
        {
            // SAFETY: the faulting thread is in the send queue; one thread uses all of
            // them.
            unsafe {
                crate::sched::bind_queued_caller(
                    &mut self.state().header.waiters,
                    self.faulting,
                    IpcThreadState::BlockedOnFault,
                    self.handler,
                )
            }
            .is_some()
        }

        /// The old handler takes the thread off its reply slot and answers. Returns
        /// whether the answer stands.
        fn answers(self) -> bool
        {
            // SAFETY: a TCB of this test.
            let slot = unsafe { &(*self.handler).reply_tcb };
            let caller = slot.swap(core::ptr::null_mut(), Ordering::AcqRel);
            assert!(core::ptr::eq(caller, self.faulting));
            // SAFETY: both are TCBs of this test, and the swap took the thread off the
            // handler's slot.
            unsafe { crate::ipc::endpoint::end_call(self.handler, caller) }
        }

        /// Make the delivery, with `meanwhile` run once in its first window.
        fn delivers(self, meanwhile: impl FnOnce() + 'static)
        {
            let mut meanwhile = Some(meanwhile);
            let ran = std::rc::Rc::new(core::cell::Cell::new(false));
            let runs = ran.clone();
            let interrupt = move || {
                if let Some(meanwhile) = meanwhile.take()
                {
                    meanwhile();
                    runs.set(true);
                }
            };
            // SAFETY: the endpoint and the TCB are this test's, and no lock is held.
            let call = with_interrupts(interrupt, || unsafe {
                endpoint_call(self.ep, self.faulting, IpcThreadState::BlockedOnFault, 0)
            });
            assert!(matches!(call, CallRendezvous::Queued(None)));
            assert!(ran.get());
        }

        /// The thread goes on from its delivery. Returns what the delivery comes to.
        fn goes_on(self) -> u8
        {
            // SAFETY: a TCB of this test.
            assert_eq!(unsafe { (*self.faulting).state }, ThreadState::Running);
            // SAFETY: as above, and no lock is held.
            let _ = unsafe { crate::ipc::finish_wait(self.faulting) };
            // SAFETY: a TCB of this test.
            assert!(unsafe { (*self.faulting).wait.is_idle() });
            // SAFETY: as above.
            let outcome = unsafe { (*self.faulting).fault_outcome.load(Ordering::Acquire) };
            // SAFETY: as above, and its lock is free.
            unsafe { close_delivery(self.faulting, outcome) }
        }
    }

    // Defect guarded: a thread killed for the end of a handler endpoint that is no longer
    // its own, because the change of its handler left the wait for the thread to end.
    #[test]
    fn the_end_of_the_old_endpoint_does_not_end_a_delivery_that_a_rebind_cancelled()
    {
        let bench = Bench::new();
        bench.delivers(move || {
            bench.rebinds();
            assert!(bench.state().note_receiver_released());
            // SAFETY: the endpoint is this test's, with no receiver, and no lock is held.
            unsafe { crate::ipc::endpoint::release_waiters(bench.ep) };
        });
        assert_eq!(bench.goes_on(), FAULT_OUTCOME_REDELIVER);
    }

    // Defect guarded: a handler that receives, or answers, a fault after the change of
    // the binding that it came through.
    #[test]
    fn the_old_handler_gets_no_fault_and_no_answer_in_after_a_rebind()
    {
        let bench = Bench::new();
        bench.delivers(move || {
            bench.rebinds();
            assert!(!bench.receives());
        });
        assert_eq!(bench.goes_on(), FAULT_OUTCOME_REDELIVER);

        let bench = Bench::new();
        bench.delivers(move || {
            assert!(bench.receives());
            bench.rebinds();
            assert!(!bench.answers());
        });
        assert_eq!(bench.goes_on(), FAULT_OUTCOME_REDELIVER);
    }

    // Defect guarded: the same, for a change that comes before the thread is queued.
    #[test]
    fn a_delivery_cancelled_before_it_is_queued_is_not_received()
    {
        let bench = Bench::new();
        bench.rebinds();
        bench.delivers(move || assert!(!bench.receives()));
        assert_eq!(bench.goes_on(), FAULT_OUTCOME_REDELIVER);
    }

    // Defect guarded: a thread that is killed after the change, and so never finishes the
    // wait, left in the reply slot of a handler that outlives it.
    #[test]
    fn a_thread_that_exits_after_a_rebind_is_taken_back_from_the_handler()
    {
        let bench = Bench::new();
        bench.delivers(move || {
            assert!(bench.receives());
            bench.rebinds();
            // SAFETY: a TCB of this test.
            unsafe { (*bench.faulting).state = ThreadState::Exited };
        });
        // SAFETY: a TCB of this test.
        let slot = unsafe { (*bench.handler).reply_tcb.load(Ordering::Relaxed) };
        assert!(slot.is_null());
        // SAFETY: a TCB of this test.
        assert!(unsafe { (*bench.faulting).wait.is_idle() });
    }

    // Defect guarded: a thread killed for the end of its old handler between the change
    // of the binding and the thread's wait, or an answer that is dropped although it came
    // before the change.
    #[test]
    fn a_rebind_turns_the_end_of_a_handler_but_no_answer_into_a_redelivery()
    {
        for (outcome, rebound) in [
            (FAULT_OUTCOME_KILL, FAULT_OUTCOME_REDELIVER),
            (FAULT_OUTCOME_NO_RECEIVER, FAULT_OUTCOME_REDELIVER),
            (FAULT_OUTCOME_RESUME, FAULT_OUTCOME_RESUME),
            (FAULT_OUTCOME_DECLINED, FAULT_OUTCOME_DECLINED),
            (FAULT_OUTCOME_REDIRECTED, FAULT_OUTCOME_REDIRECTED),
        ]
        {
            let bench = Bench::new();
            // SAFETY: a TCB of this test, whose lock is free.
            assert_eq!(unsafe { close_delivery(bench.faulting, outcome) }, outcome);
            // SAFETY: as above.
            unsafe { arm_delivery(bench.faulting, CLASS_VM) };
            bench.rebinds();
            // SAFETY: as above.
            assert_eq!(unsafe { close_delivery(bench.faulting, outcome) }, rebound);
        }
    }
}
