// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sync.rs

//! Kernel synchronisation primitives.
//!
//! Provides a ticket spinlock that disables interrupts on lock acquisition and
//! restores them on release, preventing timer-driven deadlock when the scheduler
//! lock is held, and [`BargingLock`], whose waiters form no queue.
//!
//! # Interface
//! Acquire with `lock_raw` (or `try_lock_raw` to take a lock out of order without
//! waiting, or `take_ticket` then `wait_ticket` to queue for it out of order and wait
//! once the out-of-order hold is released) and release with `unlock_raw` (or `release_lock_only` then `restore_interrupts_from`
//! where interrupts must stay disabled past the release). RAII guard support is
//! intentionally omitted so that the borrow of the containing struct ends before
//! other fields are mutated inside the critical section.
//!
//! # Adding new primitives
//! Place reader-writer locks, semaphores, etc. as additional `pub mod` entries
//! in this file.

use core::sync::atomic::{AtomicU32, Ordering};

#[cfg(test)]
pub use crate::host::atomic;
/// The atomics through which the CPUs see how a thread waits: `core`'s own. In
/// the host tests each access is a step of the exploration (`crate::host`).
#[cfg(not(test))]
pub use core::sync::atomic;

#[cfg(test)]
pub use crate::host::spin_loop;
/// The turn of a busy-wait on [`atomic`]s or locks: `core`'s own. In the host
/// tests it waits for another CPU's write.
#[cfg(not(test))]
pub use core::hint::spin_loop;

// ── Boot-written statics ──────────────────────────────────────────────────────

/// A static the boot writes once, before any other CPU reads it: the value
/// itself. In the host tests each world has its own (`crate::host`), so that
/// tests running side by side share none.
#[cfg(not(test))]
pub type Booted<A> = A;
#[cfg(test)]
pub struct Booted<A>(A);

/// The initial value of a [`Booted`] static.
#[cfg(not(test))]
pub const fn booted<A>(initial: A) -> Booted<A>
{
    initial
}
#[cfg(test)]
pub const fn booted<A>(initial: A) -> Booted<A>
{
    Booted(initial)
}

#[cfg(test)]
impl<A: 'static> core::ops::Deref for Booted<A>
{
    type Target = A;

    fn deref(&self) -> &A
    {
        crate::host::own(&self.0)
    }
}

// ── Spinlock ──────────────────────────────────────────────────────────────────

/// A ticket spinlock that disables interrupts while held.
///
/// Uses two `AtomicU32` counters: `next_ticket` (next ticket to issue) and
/// `now_serving` (ticket currently allowed to hold the lock). Fairness is
/// guaranteed: waiters are served in acquisition order.
///
/// Both counters wrap, which is harmless: `lock_raw` compares tickets only for
/// equality, and at most one waiter per CPU is outstanding, far below 2^32.
///
/// Interrupts are disabled on `lock_raw` and restored on `unlock_raw`,
/// preventing deadlock from timer preemption.
pub struct Spinlock
{
    next_ticket: AtomicU32,
    now_serving: AtomicU32,
}

// SAFETY: The spinlock serialises access and disables interrupts while held,
// so it can safely be sent across thread/CPU boundaries.
unsafe impl Send for Spinlock {}
// SAFETY: Spinlock serializes access and disables interrupts; no Sync violation.
unsafe impl Sync for Spinlock {}

impl Spinlock
{
    /// Create a new, unlocked spinlock.
    pub const fn new() -> Self
    {
        Self {
            next_ticket: AtomicU32::new(0),
            now_serving: AtomicU32::new(0),
        }
    }

    /// Acquire the lock, returning the saved interrupt flags.
    ///
    /// The caller **must** release the lock with [`unlock_raw`][Self::unlock_raw]
    /// after finishing the critical section.
    ///
    /// # Safety
    /// The returned `u64` must be passed verbatim to `unlock_raw`. Failure to
    /// release the lock will deadlock the CPU.
    pub unsafe fn lock_raw(&self) -> u64
    {
        #[cfg(test)]
        crate::host::before_lock(self);
        // SAFETY: the ticket is waited for at once, below.
        let ticket = unsafe { self.draw_ticket() };
        self.wait_served(&ticket);
        ticket.saved
    }

    /// Take the next ticket for the lock without waiting for it, disabling
    /// interrupts and saving their state in the ticket: the first half of
    /// [`lock_raw`][Self::lock_raw]. The holders ahead of the ticket are those
    /// that held or queued for the lock when it was taken, at most one per
    /// other CPU, and the lock is the ticket's once they have released it, in
    /// that order.
    ///
    /// Lets a caller that holds a lock ordered after this one queue for this
    /// one without waiting under it: it takes the ticket, releases the other
    /// lock, and only then waits ([`wait_ticket`][Self::wait_ticket]), so no
    /// holder ahead of it waits on the lock it held. A ticket found served at
    /// once ([`ticket_served`][Self::ticket_served]) holds the lock already,
    /// as a [`try_lock_raw`][Self::try_lock_raw] success does.
    ///
    /// # Safety
    /// The ticket MUST be passed to `wait_ticket` and the lock then released:
    /// every holder behind it waits for that release. Interrupts stay disabled
    /// from here to that release.
    pub unsafe fn take_ticket(&self) -> Ticket
    {
        #[cfg(test)]
        crate::host::before_ticket(self);
        // SAFETY: the caller's contract is draw_ticket's.
        unsafe { self.draw_ticket() }
    }

    /// The draw of [`take_ticket`][Self::take_ticket].
    ///
    /// # Safety
    /// As for `take_ticket`.
    unsafe fn draw_ticket(&self) -> Ticket
    {
        let saved = save_and_disable_interrupts();
        Ticket {
            number: self.next_ticket.fetch_add(1, Ordering::Relaxed),
            saved,
        }
    }

    /// Whether no ticket on this lock is outstanding: every ticket issued has
    /// been served and released, so the lock is free and nothing is queued on
    /// it. A snapshot; never waits.
    pub fn no_ticket_outstanding(&self) -> bool
    {
        #[cfg(test)]
        crate::host::before_look(self);
        self.next_ticket.load(Ordering::Acquire) == self.now_serving.load(Ordering::Acquire)
    }

    /// Whether the lock is free: for the exploration, which asks between the
    /// CPUs' steps.
    #[cfg(test)]
    pub fn is_free(&self) -> bool
    {
        self.serves(self.next_ticket.load(Ordering::Relaxed))
    }

    /// Whether the lock serves the ticket of this number.
    #[cfg(test)]
    pub fn serves(&self, number: u32) -> bool
    {
        self.now_serving.load(Ordering::Relaxed) == number
    }

    /// The number of tickets ever taken on the lock, modulo 2^32.
    #[cfg(test)]
    pub fn tickets_taken(&self) -> u32
    {
        self.next_ticket.load(Ordering::Relaxed)
    }

    /// Whether `ticket`, taken on this lock, is served: its holder holds the
    /// lock. Never waits.
    pub fn ticket_served(&self, ticket: &Ticket) -> bool
    {
        #[cfg(test)]
        crate::host::before_look(self);
        self.now_serving.load(Ordering::Acquire) == ticket.number
    }

    /// Wait until `ticket`, taken on this lock by
    /// [`take_ticket`][Self::take_ticket], is served, and return the interrupt
    /// state it saved: the lock is then held, as [`lock_raw`][Self::lock_raw]
    /// returns it.
    ///
    /// # Safety
    /// `ticket` came from `take_ticket` on this lock, on this CPU, with
    /// interrupts disabled since. The returned `u64` must be passed verbatim
    /// to `unlock_raw` (or `restore_interrupts_from` after
    /// `release_lock_only`), as `lock_raw`'s is.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "Ticket is neither Copy nor Clone, so taking it by value spends it: a ticket \
                  is waited for once"
    )]
    pub unsafe fn wait_ticket(&self, ticket: Ticket) -> u64
    {
        #[cfg(test)]
        crate::host::before_serving(self, ticket.number);
        self.wait_served(&ticket);
        ticket.saved
    }

    /// Spin until `ticket`, taken on this lock, is served.
    #[inline]
    fn wait_served(&self, ticket: &Ticket)
    {
        while self.now_serving.load(Ordering::Acquire) != ticket.number
        {
            core::hint::spin_loop();
        }
    }

    /// Wait until every ticket taken on the lock before this call has been
    /// served and its holder has released the lock: take the lock and release
    /// it. The free of a structure that holds this lock calls it once no new
    /// ticket can be taken on it, so that no holder still queued is left
    /// spinning on freed memory.
    ///
    /// # Safety
    /// No lock ordered after this one is held, as for `lock_raw`.
    pub unsafe fn wait_out(&self)
    {
        // SAFETY: the flags lock_raw returns are passed to the unlock_raw
        // below; the caller holds no lock ordered after this one (contract).
        let saved = unsafe { self.lock_raw() };
        // SAFETY: paired with the lock_raw above.
        unsafe { self.unlock_raw(saved) };
    }

    /// Release a lock acquired with [`lock_raw`][Self::lock_raw].
    ///
    /// Advances the now-serving counter and restores the interrupt state saved
    /// by the matching `lock_raw` call.
    ///
    /// # Safety
    /// `saved_flags` must be the value returned by the corresponding `lock_raw`.
    pub unsafe fn unlock_raw(&self, saved_flags: u64)
    {
        #[cfg(test)]
        crate::host::before_release(self);
        self.now_serving.fetch_add(1, Ordering::Release);
        restore_interrupts(saved_flags);
    }

    /// Release the lock without restoring interrupt state.
    ///
    /// Use this when you need to keep interrupts disabled after releasing the
    /// lock (e.g., during a context switch where re-enabling interrupts before
    /// the switch completes would cause re-entrancy). Call
    /// [`restore_interrupts_from`] separately when ready to re-enable.
    ///
    /// # Safety
    /// Caller must eventually call `restore_interrupts_from(saved_flags)` with
    /// the value returned by the original `lock_raw`.
    pub unsafe fn release_lock_only(&self)
    {
        #[cfg(test)]
        crate::host::before_release(self);
        self.now_serving.fetch_add(1, Ordering::Release);
    }

    /// Attempt to acquire the lock without spinning.
    ///
    /// Returns `Some(saved_flags)` — interrupts disabled, exactly as
    /// [`lock_raw`][Self::lock_raw] — if the lock was free and is now held by the
    /// caller. Returns `None`, with interrupt state left unchanged, if the lock
    /// was contended. Never blocks.
    ///
    /// Lets a caller acquire a lock out of the canonical order
    /// (`core/kernel/docs/scheduling-internals.md` § Lock Hierarchy) without
    /// deadlock risk: a `None` return means a canonical holder is in flight, so
    /// the caller backs off rather than waiting.
    ///
    /// # Safety
    /// On `Some`, the returned `u64` must be passed verbatim to `unlock_raw`.
    pub unsafe fn try_lock_raw(&self) -> Option<u64>
    {
        #[cfg(test)]
        crate::host::before_try(self);
        let saved = save_and_disable_interrupts();
        // The lock is free iff no ticket is outstanding (next_ticket ==
        // now_serving). Claim it by bumping next_ticket from that value; the CAS
        // fails if another CPU issued a ticket in between (lock now contended).
        let serving = self.now_serving.load(Ordering::Acquire);
        if self
            .next_ticket
            .compare_exchange(
                serving,
                serving.wrapping_add(1),
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .is_ok()
        {
            Some(saved)
        }
        else
        {
            restore_interrupts(saved);
            None
        }
    }
}

// ── Barging lock ──────────────────────────────────────────────────────────────

/// A spin lock that disables interrupts while held and whose waiters form no
/// queue: whichever CPU finds it free takes it.
///
/// For a lock of the whole machine that is held for a few instructions. A
/// [`Spinlock`] passes to the CPU that has waited longest. When a machine has
/// more virtual CPUs than its host runs at once, that one is often not running,
/// and every CPU behind it waits for its next turn on the host; with n CPUs in
/// the queue, for up to n turns. Here a waiter waits for the holder alone: at
/// most one such turn, and then for whichever CPUs take the lock before it does.
/// The order is the cost: nothing keeps a waiter from being passed over again
/// and again, so each CPU must have other work to do after a small, fixed number
/// of holds.
pub struct BargingLock
{
    /// 1 while held, else 0.
    held: atomic::AtomicU32,
    /// The holds so far.
    #[cfg(test)]
    holds: AtomicU32,
}

impl BargingLock
{
    /// Create a new, free lock.
    pub const fn new() -> Self
    {
        Self {
            held: atomic::AtomicU32::new(0),
            #[cfg(test)]
            holds: AtomicU32::new(0),
        }
    }

    /// Run `f` with the lock held and interrupts disabled. A caller that holds
    /// the lock already waits for ever.
    pub fn with<T>(&self, f: impl FnOnce() -> T) -> T
    {
        let saved = save_and_disable_interrupts();
        while self
            .held
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            // Read until it is free: a failed exchange still takes the word's
            // cache line for writing, which the holder's release then waits for.
            while self.held.load(Ordering::Relaxed) != 0
            {
                spin_loop();
            }
        }
        #[cfg(test)]
        self.holds.fetch_add(1, Ordering::Relaxed);
        let out = f();
        self.held.store(0, Ordering::Release);
        restore_interrupts(saved);
        out
    }

    /// The number of times the lock has been taken.
    #[cfg(test)]
    pub fn holds(&self) -> u32
    {
        self.holds.load(Ordering::Relaxed)
    }
}

/// A ticket taken on a [`Spinlock`] by [`Spinlock::take_ticket`], with the
/// interrupt state saved when it was taken; passed to
/// [`Spinlock::wait_ticket`], which hands that state back with the lock.
#[must_use = "a ticket taken is waited for and its lock released: every holder behind it waits"]
pub struct Ticket
{
    number: u32,
    saved: u64,
}

/// A value its spinlock serialises: the only access is [`Locked::with`], which
/// holds the lock (interrupts disabled) for the closure's duration.
#[cfg(not(test))]
pub struct Locked<T>
{
    lock: Spinlock,
    value: core::cell::UnsafeCell<T>,
}

// SAFETY: `value` is reached only through `with`, under `lock`.
#[cfg(not(test))]
unsafe impl<T: Send> Sync for Locked<T> {}

#[cfg(not(test))]
impl<T> Locked<T>
{
    /// `value`, unlocked.
    pub const fn new(value: T) -> Self
    {
        Self {
            lock: Spinlock::new(),
            value: core::cell::UnsafeCell::new(value),
        }
    }

    /// Run `f` on the value with the lock held and interrupts disabled.
    pub fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R
    {
        // SAFETY: paired with unlock_raw below on the only path out.
        let saved = unsafe { self.lock.lock_raw() };
        // SAFETY: the lock is held, so this is the only reference to the value.
        let result = f(unsafe { self.value.as_mut_unchecked() });
        // SAFETY: paired with lock_raw above.
        unsafe { self.lock.unlock_raw(saved) };
        result
    }
}

/// Restore interrupt state saved by `lock_raw`.
///
/// Separate from `unlock_raw` for use cases where the lock is released
/// before interrupt restoration is safe (e.g., context switch).
///
/// # Safety
/// `saved_flags` must be the value returned by a prior `lock_raw` call.
pub unsafe fn restore_interrupts_from(saved_flags: u64)
{
    restore_interrupts(saved_flags);
}

// ── Interrupt save/restore helpers ────────────────────────────────────────────

/// Save the current interrupt-enable flag and disable interrupts.
/// Returns an opaque value to pass to [`restore_interrupts`].
///
/// Delegates to the arch-specific implementation in `cpu`.
fn save_and_disable_interrupts() -> u64
{
    // SAFETY: called only in kernel context (ring 0 / S-mode).
    unsafe { crate::arch::current::cpu::save_and_disable_interrupts() }
}

/// Restore interrupt state saved by [`save_and_disable_interrupts`].
fn restore_interrupts(saved: u64)
{
    // SAFETY: `saved` came from a matching `save_and_disable_interrupts` call;
    // value is opaque and consumed by the architecture-specific restore primitive.
    unsafe {
        crate::arch::current::cpu::restore_interrupts(saved);
    }
}

// ── Tests ─────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn lock_unlock_sequence()
    {
        let sl = Spinlock::new();
        // SAFETY: the saved value is passed verbatim to the unlock_raw below.
        let s1 = unsafe { sl.lock_raw() };
        // SAFETY: s1 is the value the matching lock_raw returned.
        unsafe { sl.unlock_raw(s1) };
        // SAFETY: the saved value is passed verbatim to the unlock_raw below.
        let s2 = unsafe { sl.lock_raw() };
        // SAFETY: s2 is the value the matching lock_raw returned.
        unsafe { sl.unlock_raw(s2) };
        // No deadlock means the ticket counter advanced correctly.
    }

    // Guards: two CPUs inside the barging lock at once, and a hold that is lost: a
    // count kept in plain memory would come out short.
    #[test]
    fn a_barging_lock_admits_one_at_a_time()
    {
        struct Counted(BargingLock, core::cell::UnsafeCell<u32>);
        // SAFETY: the count is reached only under the lock.
        unsafe impl Sync for Counted {}

        const EACH: u32 = if cfg!(miri) { 50 } else { 20_000 };
        let counted = Counted(BargingLock::new(), core::cell::UnsafeCell::new(0));
        let shared = &counted;
        std::thread::scope(|threads| {
            for _ in 0..4
            {
                threads.spawn(move || {
                    for _ in 0..EACH
                    {
                        // SAFETY: the lock is held.
                        shared.0.with(|| unsafe { *shared.1.get() += 1 });
                    }
                });
            }
        });
        assert_eq!(counted.1.into_inner(), 4 * EACH);
        assert_eq!(counted.0.holds(), 4 * EACH);
    }

    #[test]
    fn sequential_locks()
    {
        let sl = Spinlock::new();
        for _ in 0..10
        {
            // SAFETY: the saved value is passed verbatim to the unlock_raw below.
            let s = unsafe { sl.lock_raw() };
            // SAFETY: s is the value the matching lock_raw returned.
            unsafe { sl.unlock_raw(s) };
        }
    }

    #[test]
    fn try_lock_succeeds_when_free_and_rejects_when_held()
    {
        let sl = Spinlock::new();
        // SAFETY: on `Some`, the saved value is passed verbatim to unlock_raw
        // below.
        let first = unsafe { sl.try_lock_raw() };
        assert!(first.is_some(), "free lock must try-acquire");
        // SAFETY: the lock is held, so this returns `None`, which owes no
        // unlock; a `Some` would fail the assertion.
        let contended = unsafe { sl.try_lock_raw() };
        assert!(contended.is_none(), "held lock must reject a try-acquire");
        if let Some(s) = first
        {
            // SAFETY: s is the value the matching try_lock_raw returned.
            unsafe { sl.unlock_raw(s) };
        }
        // Released: a subsequent try-acquire and a blocking acquire both work.
        // SAFETY: on `Some`, the saved value is passed verbatim to unlock_raw
        // below.
        let second = unsafe { sl.try_lock_raw() };
        assert!(second.is_some(), "released lock must try-acquire again");
        if let Some(s) = second
        {
            // SAFETY: s is the value the matching try_lock_raw returned.
            unsafe { sl.unlock_raw(s) };
        }
        // SAFETY: the saved value is passed verbatim to the unlock_raw below.
        let s3 = unsafe { sl.lock_raw() };
        // SAFETY: s3 is the value the matching lock_raw returned.
        unsafe { sl.unlock_raw(s3) };
    }

    #[test]
    fn ticket_on_a_free_lock_is_served_at_once()
    {
        let sl = Spinlock::new();
        // SAFETY: the ticket is waited for below and the lock released.
        let t = unsafe { sl.take_ticket() };
        assert!(sl.ticket_served(&t), "a ticket on a free lock holds it");
        // SAFETY: the lock is held by the ticket, as try_lock_raw on a free
        // lock would hold it.
        let contended = unsafe { sl.try_lock_raw() };
        assert!(contended.is_none(), "a served ticket holds the lock");
        // SAFETY: t came from take_ticket on sl; the flags go to unlock_raw.
        let s = unsafe { sl.wait_ticket(t) };
        // SAFETY: s is the value wait_ticket returned.
        unsafe { sl.unlock_raw(s) };
        // SAFETY: on Some, the flags go to unlock_raw below.
        let again = unsafe { sl.try_lock_raw() };
        assert!(again.is_some(), "the released lock is free");
        if let Some(s) = again
        {
            // SAFETY: s is the value try_lock_raw returned.
            unsafe { sl.unlock_raw(s) };
        }
    }

    #[test]
    fn tickets_are_served_in_the_order_they_were_taken()
    {
        let sl = Spinlock::new();
        // SAFETY: the holder's flags go to the unlock_raw below.
        let holder = unsafe { sl.lock_raw() };
        // SAFETY: each ticket is waited for and its lock released below.
        let first = unsafe { sl.take_ticket() };
        // SAFETY: as above.
        let second = unsafe { sl.take_ticket() };
        assert!(!sl.ticket_served(&first), "a ticket behind a holder waits");
        assert!(
            !sl.ticket_served(&second),
            "a ticket behind a queued one waits"
        );
        // SAFETY: a lock with tickets queued refuses a try-lock, which owes no
        // unlock on None.
        let refused = unsafe { sl.try_lock_raw() }.is_none();
        assert!(refused, "a queued lock is not free");
        // SAFETY: holder is the value lock_raw returned.
        unsafe { sl.unlock_raw(holder) };
        assert!(
            sl.ticket_served(&first),
            "the first ticket is served at the release"
        );
        assert!(!sl.ticket_served(&second), "the second waits for the first");
        // SAFETY: first came from take_ticket on sl and is served.
        let s1 = unsafe { sl.wait_ticket(first) };
        // SAFETY: s1 is the value wait_ticket returned.
        unsafe { sl.unlock_raw(s1) };
        assert!(
            sl.ticket_served(&second),
            "the second ticket is served next"
        );
        // SAFETY: second came from take_ticket on sl and is served.
        let s2 = unsafe { sl.wait_ticket(second) };
        // SAFETY: s2 is the value wait_ticket returned.
        unsafe { sl.unlock_raw(s2) };
    }

    #[test]
    fn wait_out_leaves_the_lock_free_with_no_ticket_outstanding()
    {
        let sl = Spinlock::new();
        // SAFETY: no other lock is held.
        unsafe { sl.wait_out() };
        // SAFETY: the ticket is waited for below and the lock released.
        let t = unsafe { sl.take_ticket() };
        assert!(
            sl.ticket_served(&t),
            "wait_out leaves no ticket outstanding"
        );
        // SAFETY: t came from take_ticket on sl.
        let s = unsafe { sl.wait_ticket(t) };
        // SAFETY: s is the value wait_ticket returned.
        unsafe { sl.unlock_raw(s) };
    }
}
