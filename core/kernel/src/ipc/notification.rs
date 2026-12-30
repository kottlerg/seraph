// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/ipc/notification.rs

//! Notification IPC — bitmask-based async notification.
//!
//! A notification object holds a 64-bit bitmask. Senders OR bits into it;
//! a waiter reads-and-clears the bitmask. If the waiter finds zero bits set,
//! it blocks until a sender delivers bits.
//!
//! # Blocking semantics
//! Any number of threads may wait. They queue in arrival order
//! ([`WaitQueue`](crate::ipc::WaitQueue)), and each delivery wakes the head
//! waiter with every pending bit; a waiter is woken immediately if bits are
//! already set when it calls wait. Destroying the notification wakes every
//! waiter with `Interrupted`.
//!
//! # Thread safety
//! `lock` serialises the waiter queue and the slow send/wait paths; `bits` and
//! `link.observed` follow the lock-free Dekker protocol described on
//! `link.observed`.

use crate::sync::atomic::AtomicU64;
use core::sync::atomic::Ordering;

use super::interrupt_signals::Unfinished;
use super::pass::{Pass, Past, pause};
use super::source::{LevelWidth, SourceHeader, SourceShape, WaitSetLink, WaitSource};
use super::wait_set::SetPass;
use crate::sched::thread::{IpcThreadState, ThreadControlBlock};

// ── NotificationState ────────────────────────────────────────────────────────────────

/// Kernel object backing a Notification capability.
///
/// Constructed in place in a retype slot of a Memory capability. The `KernelObjectHeader` is
/// NOT included here; it lives in `cap::object::NotificationObject`, which
/// wraps this struct. `lock` serialises every non-atomic field that changes
/// after construction (the bare-field exception of docs/coding-standards.md
/// § Concurrency).
#[repr(C)]
pub struct NotificationState
{
    /// The lock, which serialises wakeup coordination between
    /// `notification_send` and `notification_wait`, and the threads blocked
    /// waiting for a non-zero bitmask. The lock is only needed when a waiter
    /// or wait set is present (the slow path). The common no-observer path is
    /// lock-free: an atomic OR into `bits` followed by a `SeqCst` fence and
    /// the `link.observed` check.
    pub header: SourceHeader,
    /// Pending notification bits. Senders OR into this; the waiter read-and-clears.
    /// The 64-bit width is the ABI's signal-bit count.
    pub bits: AtomicU64,
    /// The notification's registration with a wait set. Its `observed` byte is
    /// the sender's lock-free fast-path check: when zero, `notification_send`
    /// can OR bits without acquiring the lock (no one to wake). Maintained
    /// under the lock; read outside it with a `SeqCst` fence (Dekker pattern)
    /// to prevent lost wakeups on RVWMO.
    pub link: WaitSetLink,
    /// The round of the threads that wait here ([`crate::ipc::pass`]).
    pub round: u32,
    /// The notification's place on the list of a CPU that has a signal of an
    /// interrupt to finish here.
    pub unfinished: Unfinished,
}

#[expect(
    clippy::non_send_fields_in_send_ty,
    reason = "the fields that are not `Send`, the waiter queue and the wait-set back-pointer, \
              are read and written only under the notification's `lock`"
)]
// SAFETY: the waiter queue and the wait-set back-pointer fields are read and
// written only under `lock`; `bits` and `link.observed` are atomics used under
// the Dekker protocol documented on `link.observed`. Moving the state between
// CPUs therefore exposes no unsynchronised write.
unsafe impl Send for NotificationState {}
// SAFETY: as for Send: shared access touches the non-atomic fields only under
// `lock`, and the lock-free fast path reads and writes only the atomics.
unsafe impl Sync for NotificationState {}

// Pins the retype-slot budget assumed by `cap::retype::dispatch_for(Notification)`:
// `NOTIFICATION_RAW_BYTES` (the 24 B `NotificationObject` wrapper plus this state,
// asserted equal in `cap::retype` to the ABI `NOTIFICATION_RETYPE_BYTES` that
// `dispatch_for` and `cap::object::source_bytes` charge) must fit BIN_128
// (128 B). Catches a future field addition that would overflow the bin.
const _: () = {
    assert!(crate::cap::retype::NOTIFICATION_RAW_BYTES <= 128);
};

// SAFETY: NotificationState is repr(C), starts with its header, and the
// shape's offsets are those of its link and of `bits`, an AtomicU64.
unsafe impl WaitSource for NotificationState
{
    const SHAPE: SourceShape = SourceShape::new(
        core::mem::offset_of!(NotificationState, link),
        core::mem::offset_of!(NotificationState, bits),
        LevelWidth::U64,
    );
}

impl NotificationState
{
    /// Create a new, empty notification with no pending bits and no waiter.
    pub const fn new() -> Self
    {
        Self {
            header: SourceHeader::new(),
            bits: AtomicU64::new(0),
            link: WaitSetLink::new(),
            round: 0,
            unfinished: Unfinished::new(),
        }
    }

    /// Republish `link.observed` after a change to the waiters or the wait-set
    /// registration. Called with `lock` held.
    pub fn refresh_observer(&self)
    {
        self.link.refresh_observed(!self.header.waiters.is_empty());
    }
}

// ── Operations ────────────────────────────────────────────────────────────────

/// How far a send has come with the threads that wait for its bits.
struct Delivery
{
    /// The threads that wait at the notification.
    waiters: Pass,
    /// Those that wait at the set it is a member of.
    set: SetPass,
}

impl Delivery
{
    /// A send that has looked at no thread yet.
    const fn new() -> Self
    {
        Self {
            waiters: Pass::new(),
            set: SetPass::new(),
        }
    }

    /// One hold of the send, whose bits are in `sig`: give every pending bit to the
    /// first thread that waits, or, when none does, tell the wait set. The send is
    /// over unless this returns [`Past::More`].
    ///
    /// Only a holder of the lock clears bits. With none left, a wait or another
    /// send has taken this one's, and the send is over: the threads in the queue
    /// have waited all along, and no wait ends without a bit
    /// (core/kernel/docs/ipc-internals.md § Send Path step 5b).
    ///
    /// # Safety
    /// `sig.lock` is held, and no lock ordered after it.
    unsafe fn hold(&mut self, sig: &mut NotificationState) -> Past
    {
        if sig.bits.load(Ordering::Relaxed) == 0
        {
            return Past::Nobody;
        }
        if !sig.header.waiters.is_empty()
        {
            // SAFETY: sig.lock is held, and no sleep-list lock.
            let past = unsafe {
                sig.header
                    .waiters
                    .end_next_wait(&mut self.waiters, &mut sig.round)
            };
            sig.refresh_observer();
            match past
            {
                Past::Ended(waiter) =>
                {
                    // SAFETY: this ended the wait of waiter; sig.lock is held.
                    unsafe { deposit(sig, waiter) };
                    return past;
                }
                Past::More => return past,
                Past::Nobody =>
                {}
            }
        }
        // SAFETY: sig.lock is held, under which its link names a live set, and no
        // lock ordered after it.
        if unsafe { self.set.hold(sig.link.get()) }
        {
            Past::More
        }
        else
        {
            Past::Nobody
        }
    }
}

/// Leave `waiter` every pending bit of `sig`.
///
/// # Safety
/// The caller has ended the wait of `waiter` and not woken it yet, so it alone writes
/// the deposit. `sig.lock` is held.
unsafe fn deposit(sig: &NotificationState, waiter: *mut ThreadControlBlock)
{
    // SAFETY: the wake that the caller owes the waiter keeps its TCB valid.
    let magic = unsafe { (*waiter).magic };
    debug_assert!(
        magic == crate::sched::thread::TCB_MAGIC,
        "notification send: waiter TCB magic corrupt — use-after-free?"
    );
    // SAFETY: as above; nobody else writes the deposit (contract).
    unsafe { (*waiter).wakeup_value = sig.bits.swap(0, Ordering::Relaxed) };
}

/// The first hold of a send whose bits are in `sig`, when the first thread of the
/// queue waits, as it does unless its wait has just ended otherwise: end that wait with
/// every pending bit. With `None` it has changed nothing, and the holds of a
/// [`Delivery`] follow, from the first on.
///
/// # Safety
/// `sig.lock` is held, and no lock ordered after it.
#[inline]
unsafe fn deliver_to_first(sig: &mut NotificationState) -> Option<*mut ThreadControlBlock>
{
    if sig.bits.load(Ordering::Relaxed) == 0
    {
        return None;
    }
    // SAFETY: sig.lock is held, and no sleep-list lock.
    let waiter = unsafe { sig.header.waiters.end_head_wait() }?;
    sig.refresh_observer();
    // SAFETY: this ended the wait of waiter; sig.lock is held.
    unsafe { deposit(sig, waiter) };
    Some(waiter)
}

/// OR `bits` into `sig`, and return whether a thread or a wait set may wait for
/// them, for which the sender takes the lock.
///
/// The fence pairs with that of a wait; see
/// `core/kernel/docs/scheduling-internals.md` § Atomic Ordering Invariants.
fn offer(sig: &NotificationState, bits: u64) -> bool
{
    sig.bits.fetch_or(bits, Ordering::Relaxed);
    core::sync::atomic::fence(Ordering::SeqCst);
    sig.link.observed.load(Ordering::Relaxed) != 0
}

/// Deliver `bits` to `sig`: OR them into its bitmask, and end the wait of the first
/// thread that waits with every pending bit. With no such thread the wait set that
/// `sig` is a member of is told.
///
/// Returns the thread whose wait this ended, which the caller wakes.
///
/// Going past more waits that are over than one hold may, it lets go of the lock and
/// opens an interrupt window in between ([`crate::ipc::pass`]). While nothing is
/// registered to observe the bits it takes no lock ([`offer`]).
///
/// # Safety
/// `sig` points to a live `NotificationState`, which the caller keeps live for the
/// call. The caller holds no lock and runs where interrupts may be taken.
pub unsafe fn notification_send(
    sig: *mut NotificationState,
    bits: u64,
) -> Option<*mut ThreadControlBlock>
{
    // SAFETY: caller guarantees sig is valid.
    let sig = unsafe { &mut *sig };
    if !offer(sig, bits)
    {
        return None;
    }
    // SAFETY: paired with the unlock_raw below.
    let saved = unsafe { sig.header.lock.lock_raw() };
    // SAFETY: the lock is held with flags `saved`, and no other; the caller keeps sig
    // live and runs where interrupts may be taken.
    let (woken, saved) = unsafe { deliver(sig, saved) };
    // SAFETY: `saved` is this hold's flags.
    unsafe { sig.header.lock.unlock_raw(saved) };
    woken
}

/// The holds of a send whose bits are in `sig`, from the first, which the caller has
/// begun with the flags `saved`, to the last, whose flags this returns with the thread
/// whose wait the send ended.
///
/// # Safety
/// As for [`pause`], with `sig.lock`.
#[inline]
unsafe fn deliver(sig: &mut NotificationState, saved: u64)
-> (Option<*mut ThreadControlBlock>, u64)
{
    // SAFETY: sig.lock is held, and no other lock.
    let waiter = unsafe { deliver_to_first(sig) };
    if waiter.is_some()
    {
        return (waiter, saved);
    }
    // SAFETY: the contract is this callee's.
    unsafe { deliver_past(sig, saved) }
}

/// [`deliver`], when the first thread of the queue does not wait, or none is there.
///
/// # Safety
/// As for [`deliver`].
#[inline(never)]
unsafe fn deliver_past(
    sig: &mut NotificationState,
    mut saved: u64,
) -> (Option<*mut ThreadControlBlock>, u64)
{
    let mut delivery = Delivery::new();
    loop
    {
        // SAFETY: sig.lock is held, and no other lock.
        match unsafe { delivery.hold(sig) }
        {
            Past::Ended(waiter) => return (Some(waiter), saved),
            Past::Nobody => return (None, saved),
            Past::More =>
            {
                // SAFETY: contract.
                saved = unsafe { pause(&sig.header.lock, saved) };
            }
        }
    }
}

/// As much of a send of `bits` to `sig` as one hold of its lock does, for a caller
/// that can open no interrupt window. `left` is called in that hold when there are
/// more threads to look at: it sees to it that somebody looks at them, whose own send
/// needs no bits.
///
/// Returns the thread whose wait this ended, which the caller wakes.
///
/// # Safety
/// `sig` points to a live `NotificationState`, which the caller keeps live for the
/// call. The caller holds neither its lock nor one ordered after it.
pub unsafe fn notification_send_once(
    sig: *mut NotificationState,
    bits: u64,
    left: impl FnOnce(&mut NotificationState),
) -> Option<*mut ThreadControlBlock>
{
    // SAFETY: caller guarantees sig is valid.
    let sig = unsafe { &mut *sig };
    if !offer(sig, bits)
    {
        return None;
    }
    // SAFETY: paired with the unlock_raw below.
    let saved = unsafe { sig.header.lock.lock_raw() };
    // SAFETY: sig.lock is held, and no lock ordered after it (contract).
    let mut woken = unsafe { deliver_to_first(sig) };
    if woken.is_none()
    {
        // SAFETY: as above.
        woken = match unsafe { Delivery::new().hold(sig) }
        {
            Past::Ended(waiter) => Some(waiter),
            Past::Nobody => None,
            Past::More =>
            {
                left(sig);
                None
            }
        };
    }
    // SAFETY: `saved` is this hold's flags.
    unsafe { sig.header.lock.unlock_raw(saved) };
    woken
}

/// The rest of the interrupts' signals that left `sig` on a CPU's list, by that CPU,
/// which has taken it off. When another came during this one's pass, `relist` puts
/// `sig` back, in the last hold of its lock.
///
/// Returns the thread whose wait this ended, which the caller wakes, and whether it is
/// done with `sig`, whose reference the list then gives up.
///
/// # Safety
/// The list's reference keeps `sig` live. The caller holds no lock and runs where
/// interrupts may be taken.
pub(super) unsafe fn finish_signal(
    sig: *mut NotificationState,
    relist: impl FnOnce(&mut NotificationState),
) -> (Option<*mut ThreadControlBlock>, bool)
{
    // SAFETY: caller guarantees sig is valid.
    let sig = unsafe { &mut *sig };
    // SAFETY: paired with the unlock_raw below.
    let saved = unsafe { sig.header.lock.lock_raw() };
    sig.unfinished.begin_pass();
    // SAFETY: the lock is held with flags `saved`, and no other (contract).
    let (woken, saved) = unsafe { deliver(sig, saved) };
    let again = sig.unfinished.end_pass();
    if again
    {
        relist(sig);
    }
    // SAFETY: `saved` is this hold's flags.
    unsafe { sig.header.lock.unlock_raw(saved) };
    (woken, !again)
}

/// Take the kernel log's binding and the wait set that holds it, if any, off
/// `sig` ([`detach_dying_source`](crate::ipc::wait_set::detach_dying_source)),
/// and wake one batch of the threads blocked on it with the result
/// `Interrupted`; returns whether a thread is left on its queue.
///
/// Called by the teardown of a notification whose last reference is gone, until
/// none is left. An IRQ binding holds a reference on the notification it names,
/// released only once no device-IRQ delivery can reach it (`irq` module doc
/// § Notification references), so no binding names this one.
///
/// # Safety
/// `sig` must be a valid pointer to a live `NotificationState` whose last
/// reference is gone. No lock is held.
pub unsafe fn notification_drop(sig: *mut NotificationState) -> bool
{
    // The kernel log's binding holds no reference: it is cleared
    // before the state is freed, so the timer tick's signal never
    // reaches a freed notification. It takes
    // the binding's lock only when the binding names this state.
    crate::klog::forget_notification(sig);

    // No reference is left to park on the notification through, so no waiter joins
    // meanwhile.
    // SAFETY: sig is live (contract).
    let lock = unsafe { &(*sig).header.lock };
    // SAFETY: the returned flags are passed to the unlock_raw below.
    let saved = unsafe { lock.lock_raw() };
    // SAFETY: sig is live until the caller's free, its last reference gone;
    // sig.lock is held, and no other lock. A later batch finds no set left.
    unsafe {
        crate::ipc::wait_set::detach_dying_source(crate::ipc::source::Source::of(sig));
    }
    // SAFETY: sig is live (contract).
    let waiters = unsafe { &raw mut (*sig).header.waiters };
    // SAFETY: sig.lock is held, and no other lock; sig is live until the
    // caller's free.
    let left = unsafe { crate::ipc::interrupt_waiters_batch(waiters) };
    if !left
    {
        // SAFETY: sig is live, and sig.lock, held, serialises the observer.
        unsafe { (*sig).refresh_observer() };
    }
    // SAFETY: `saved` is this hold's flags.
    unsafe { lock.unlock_raw(saved) };
    left
}

/// Whether a thread waits on `sig`. Exact when nobody can start a wait or send
/// meanwhile, as for a notification at refcount 0, which no slot, pin or wait
/// names; otherwise true at some moment of the call.
///
/// # Safety
/// `sig` must be a valid pointer to a live `NotificationState`, whose lock is
/// not held.
#[cfg(not(test))]
pub unsafe fn notification_has_waiter(sig: *mut NotificationState) -> bool
{
    // SAFETY: caller guarantees sig is valid.
    let sig = unsafe { &*sig };
    // SAFETY: paired with unlock_raw below.
    let saved = unsafe { sig.header.lock.lock_raw() };
    let waits = !sig.header.waiters.is_empty();
    // SAFETY: paired with lock_raw above.
    unsafe { sig.header.lock.unlock_raw(saved) };
    waits
}

/// Wait for at least one bit in `sig` to be set.
///
/// Reads and clears the bitmask atomically. If the result is non-zero,
/// returns `Ok(bits)` immediately (no blocking). If zero, queues `caller` as the
/// newest waiter, until `deadline` when that is not zero ([`crate::ipc::wait_at`]),
/// and returns `Err(())`: the caller must then call the scheduler and finish the
/// wait.
///
/// # Dekker ordering
/// `link.observed` is set before the bits swap; the
/// fence pairing with `notification_send` is specified in
/// `core/kernel/docs/scheduling-internals.md` § Atomic Ordering Invariants.
///
/// # Safety
/// `sig` must be a valid pointer to a live `NotificationState`. `caller` is the
/// running thread, whose last wait it has finished; no lock is held.
pub unsafe fn notification_wait(
    sig: *mut NotificationState,
    caller: *mut ThreadControlBlock,
    deadline: u64,
) -> Result<u64, ()>
{
    // SAFETY: caller guarantees sig is valid.
    let sig = unsafe { &mut *sig };

    // SAFETY: lock serialises send/wait; paired with unlock_raw below.
    let saved = unsafe { sig.header.lock.lock_raw() };

    // Set link.observed before the bits swap (Dekker wait half); see
    // core/kernel/docs/scheduling-internals.md § Atomic Ordering Invariants. The
    // queue itself is read only under sig.lock.
    sig.link.observed.store(1, Ordering::Relaxed);

    // Dekker fence: pairs with the SeqCst fence in notification_send.
    core::sync::atomic::fence(Ordering::SeqCst);

    // Attempt to harvest pending bits.
    let bits = sig.bits.swap(0, Ordering::Relaxed);
    if bits != 0
    {
        sig.refresh_observer();
        // SAFETY: paired with lock_raw above.
        unsafe { sig.header.lock.unlock_raw(saved) };
        return Ok(bits);
    }

    // SAFETY: sig is live and its lock held; caller is the running thread
    // (contract).
    unsafe {
        crate::ipc::wait_at(
            &raw mut sig.header,
            sig.round,
            caller,
            IpcThreadState::BlockedOnNotification,
            deadline,
        );
    }

    // SAFETY: paired with lock_raw above.
    unsafe { sig.header.lock.unlock_raw(saved) };
    Err(())
}

/// Take `sig`'s pending bits without waiting (`SYS_NOTIFICATION_WAIT`
/// try-once): read and clear the bitmask under `sig.lock`, as
/// [`notification_wait`]'s harvest does, and return them, `0` when none were
/// pending. The caller is never queued, parked, or listed on the sleep list.
///
/// # Safety
/// `sig` must be a valid pointer to a live `NotificationState`.
pub unsafe fn notification_try_wait(sig: *mut NotificationState) -> u64
{
    // SAFETY: caller guarantees sig is valid.
    let sig = unsafe { &*sig };
    // SAFETY: lock serialises the harvest with the send slow path; paired
    // with unlock_raw below.
    let saved = unsafe { sig.header.lock.lock_raw() };
    let bits = sig.bits.swap(0, Ordering::Relaxed);
    // SAFETY: paired with lock_raw above.
    unsafe { sig.header.lock.unlock_raw(saved) };
    bits
}
