// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/memmgr/free-pool/src/lock.rs

//! The spin locks memmgr's receive threads share
//! (services/memmgr/docs/memory-pool.md § Concurrency): [`SpinRwLock`], the
//! ledger lock G that owns every piece of memmgr's state the threads share,
//! and [`Stripes`], the per-process stripe locks that order the requests
//! acting on one process; [`Claim`] and [`Once`], the checked cells of the
//! state those locks serialise or that is set once at start; and
//! [`LockWaits`] and [`HoldTimes`], the counts of what the takes of a lock
//! waited and how long its holds lasted.
//!
//! Both are built on ticket locks: a taker draws a ticket and spins, without
//! yielding, until the lock serves it, so takers are served in the order they
//! arrived; [`SpinRwLock`]'s shared takers draw none.
//! Spinning is sound only where no two takers share a CPU and nothing that
//! outranks a holder runs on its CPU, as memmgr's receive threads are placed;
//! the locks themselves assume nothing about placement.

use core::cell::UnsafeCell;
use core::hint::spin_loop;
use core::marker::PhantomData;
use core::mem::MaybeUninit;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering};

/// The waits of a lock's takers: the takes that found the lock held or
/// waited for, and the spin iterations they made until it served them
/// (`services/memmgr/docs/memory-pool.md` § Concurrency). A take that finds
/// the lock free counts nothing, so an uncontended lock pays no shared write.
pub struct LockWaits
{
    contended: AtomicU64,
    spins: AtomicU64,
}

impl LockWaits
{
    /// No wait counted.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            contended: AtomicU64::new(0),
            spins: AtomicU64::new(0),
        }
    }

    /// The takes that waited and their spin iterations so far.
    #[must_use]
    pub fn read(&self) -> (u64, u64)
    {
        (
            self.contended.load(Ordering::Relaxed),
            self.spins.load(Ordering::Relaxed),
        )
    }

    fn count(&self, spins: u64)
    {
        self.contended.fetch_add(1, Ordering::Relaxed);
        self.spins.fetch_add(spins, Ordering::Relaxed);
    }
}

impl Default for LockWaits
{
    fn default() -> Self
    {
        Self::new()
    }
}

/// One hold in this many is timed ([`HoldTimes::sample`]): enough timed
/// holds for a mean of each kind, at a sixteenth of the cost of timing every
/// hold.
pub const HOLD_SAMPLE_PERIOD: u64 = 16;

/// The holds of a lock by the kind of section that held it: for each of
/// `KINDS` kinds, the holds counted, the holds of them that were timed, and
/// the ticks the timed ones lasted, read from a counter the holder reads on
/// its own CPU at its take and at its release
/// (`services/memmgr/docs/memory-pool.md` § Concurrency). One hold in
/// [`HOLD_SAMPLE_PERIOD`] is timed, chosen at random, so a reader takes the
/// mean hold of a kind from its timed holds and the time the kind held the
/// lock as that mean times its holds. All three are counts that only move up,
/// wrapping.
///
/// Only a holder that excludes every other holder calls [`Self::sample`]
/// and [`Self::count`], so each is a load and a store, no read-modify-write,
/// and the counts' cache lines move only between holders of the lock in turn.
/// A call made without that exclusion can lose a count, never corrupt one.
pub struct HoldTimes<const KINDS: usize>
{
    holds: [AtomicU64; KINDS],
    timed: [AtomicU64; KINDS],
    ticks: [AtomicU64; KINDS],
    /// The state of the xorshift generator that picks the timed holds; never
    /// `0`, the generator's one fixed point.
    pick: AtomicU64,
}

impl<const KINDS: usize> HoldTimes<KINDS>
{
    /// No hold counted.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            holds: [const { AtomicU64::new(0) }; KINDS],
            timed: [const { AtomicU64::new(0) }; KINDS],
            ticks: [const { AtomicU64::new(0) }; KINDS],
            pick: AtomicU64::new(0x9E37_79B9_7F4A_7C15),
        }
    }

    /// Whether the hold the caller just took is one to time: true for one
    /// hold in [`HOLD_SAMPLE_PERIOD`] on average, picked by an xorshift64*
    /// step, so the timed holds follow no period that a fixed order of
    /// sections could fall in step with.
    pub fn sample(&self) -> bool
    {
        let mut x = self.pick.load(Ordering::Relaxed);
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.pick.store(x, Ordering::Relaxed);
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
            .is_multiple_of(HOLD_SAMPLE_PERIOD)
    }

    /// Count a hold of kind `kind`; `timed` is `Some((taken, released))`
    /// when the hold was timed ([`Self::sample`]), the counter's reads at its
    /// take and at its release. The ticks between them are taken modulo 2^64,
    /// so a hold across the counter's wrap counts its own. A `kind` of
    /// `KINDS` or more counts nothing.
    pub fn count(&self, kind: usize, timed: Option<(u64, u64)>)
    {
        let Some(holds) = self.holds.get(kind)
        else
        {
            return;
        };
        bump(holds, 1);
        if let (Some((taken, released)), Some(count), Some(ticks)) =
            (timed, self.timed.get(kind), self.ticks.get(kind))
        {
            bump(count, 1);
            bump(ticks, released.wrapping_sub(taken));
        }
    }

    /// The holds of kind `kind` counted so far, the timed holds of them, and
    /// the timed holds' ticks; `(0, 0, 0)` for a `kind` of `KINDS` or more.
    #[must_use]
    pub fn read(&self, kind: usize) -> (u64, u64, u64)
    {
        match (
            self.holds.get(kind),
            self.timed.get(kind),
            self.ticks.get(kind),
        )
        {
            (Some(holds), Some(timed), Some(ticks)) => (
                holds.load(Ordering::Relaxed),
                timed.load(Ordering::Relaxed),
                ticks.load(Ordering::Relaxed),
            ),
            _ => (0, 0, 0),
        }
    }
}

impl<const KINDS: usize> Default for HoldTimes<KINDS>
{
    fn default() -> Self
    {
        Self::new()
    }
}

/// Add `by` to `count`, wrapping, as its one writer: a load and a store.
fn bump(count: &AtomicU64, by: u64)
{
    count.store(
        count.load(Ordering::Relaxed).wrapping_add(by),
        Ordering::Relaxed,
    );
}

/// A FIFO spin lock with no data of its own.
///
/// `repr(C)` with `next` first, so `next` lies at the lock's own address:
/// the `shutdown` case's `memmgr-deadlock` cause draws a ticket no taker
/// holds by adding one to it from the host, through QEMU's gdbstub, at the
/// address of memmgr's ledger lock (`xtask/src/commands/test/shutdown/core_death.rs`).
#[repr(C)]
pub struct TicketLock
{
    /// The ticket the next taker draws.
    next: AtomicU32,
    /// The ticket the lock serves: its holder's, while held.
    serving: AtomicU32,
}

impl TicketLock
{
    /// An unheld lock.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            next: AtomicU32::new(0),
            serving: AtomicU32::new(0),
        }
    }

    /// Take the lock, spinning until it serves this taker's ticket.
    pub fn lock(&self)
    {
        let ticket = self.next.fetch_add(1, Ordering::Relaxed);
        while self.serving.load(Ordering::Acquire) != ticket
        {
            spin_loop();
        }
    }

    /// Take the lock as [`Self::lock`] does, counting the wait in `waits`
    /// when it was held or waited for.
    pub fn lock_counted(&self, waits: &LockWaits)
    {
        let ticket = self.next.fetch_add(1, Ordering::Relaxed);
        let mut spins: u64 = 0;
        while self.serving.load(Ordering::Acquire) != ticket
        {
            spin_loop();
            spins = spins.saturating_add(1);
        }
        if spins != 0
        {
            waits.count(spins);
        }
    }

    /// Take the lock only when no one holds it or waits for it.
    #[must_use]
    pub fn try_lock(&self) -> bool
    {
        // Acquire pairs with the last holder's release in `unlock`: the
        // exchange below reads `next`, which that holder never wrote.
        let serving = self.serving.load(Ordering::Acquire);
        self.next
            .compare_exchange(
                serving,
                serving.wrapping_add(1),
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .is_ok()
    }

    /// Release the lock to the next ticket.
    ///
    /// # Safety
    /// The caller MUST hold the lock: only its holder writes `serving`.
    pub unsafe fn unlock(&self)
    {
        let serving = self.serving.load(Ordering::Relaxed);
        self.serving
            .store(serving.wrapping_add(1), Ordering::Release);
    }

    /// Whether some taker holds the lock.
    #[must_use]
    pub fn is_locked(&self) -> bool
    {
        self.next.load(Ordering::Relaxed) != self.serving.load(Ordering::Relaxed)
    }
}

impl Default for TicketLock
{
    fn default() -> Self
    {
        Self::new()
    }
}

/// One reader's mark on a [`SpinRwLock`]: the shared holds in flight that
/// took it, alone on its cache line so a reader's take writes no line
/// another reader writes.
#[repr(align(64))]
pub struct ReaderSlot(AtomicU32);

impl ReaderSlot
{
    /// A slot no reader holds.
    #[must_use]
    pub const fn new() -> Self
    {
        Self(AtomicU32::new(0))
    }
}

impl Default for ReaderSlot
{
    fn default() -> Self
    {
        Self::new()
    }
}

/// A value reached either by one exclusive holder or by any number of shared
/// holders at once (`services/memmgr/docs/memory-pool.md` § Concurrency).
///
/// The exclusive side is a [`TicketLock`], so exclusive takers are served in
/// the order they arrived, and a flag that a taker served by it sets before
/// it waits for the shared holds in flight to end. A shared taker marks its
/// own [`ReaderSlot`] and then reads the flag; finding it set, it takes its
/// mark back and waits for the flag to clear. The mark and the flag are
/// written and then each read by the other side in sequentially consistent
/// order, so either the shared taker sees the flag or the exclusive taker
/// sees the mark: no shared hold overlaps an exclusive one. Waiting
/// exclusive takers therefore hold off new shared takes.
///
/// The slots are installed once, under an exclusive hold
/// ([`Self::install_readers`]), so every exclusive taker served after reads
/// them; until then no shared take is made and the lock takes exclusive
/// holds alone.
///
/// `repr(C)` with the exclusive side's [`TicketLock`] first, so its ticket
/// dispenser lies at the lock's own address (as [`TicketLock`] says).
#[repr(C)]
pub struct SpinRwLock<T>
{
    writer: TicketLock,
    /// Set from the moment an exclusive taker is served until its release.
    pending: AtomicBool,
    readers: Once<&'static [ReaderSlot]>,
    /// The waits of exclusive takes: for the ticket, then for the shared
    /// holds in flight.
    waits: LockWaits,
    /// The shared takes that found an exclusive hold pending or held.
    shared_waits: LockWaits,
    value: UnsafeCell<T>,
}

// SAFETY: an exclusive guard exists only while its thread holds the ticket
// and no shared guard exists, and it is `Sync` only when `T` is, so a
// mutable reference to the value aliases no other reference and a shared one
// reaches other threads only when `T: Sync`; shared guards, which give
// shared references to threads at once, are taken only when `T: Sync`
// (`SpinRwLock::read`);
// moving the value's access between threads needs `T: Send`.
unsafe impl<T: Send> Sync for SpinRwLock<T> {}

impl<T> SpinRwLock<T>
{
    /// A lock holding `value`, unheld, with no reader slot installed.
    pub const fn new(value: T) -> Self
    {
        Self {
            writer: TicketLock::new(),
            pending: AtomicBool::new(false),
            readers: Once::new(),
            waits: LockWaits::new(),
            shared_waits: LockWaits::new(),
            value: UnsafeCell::new(value),
        }
    }

    /// Install the slots shared takers mark ([`Self::read`]), one for each
    /// thread that takes the lock shared. The install is made under an
    /// exclusive hold, so it waits for any exclusive hold in flight, and
    /// every exclusive taker served after it, ordered after it by the
    /// ticket, scans the slots; no shared take precedes it, since a shared
    /// take with no slots installed panics.
    ///
    /// # Errors
    /// `slots` back when slots were installed already.
    pub fn install_readers(&self, slots: &'static [ReaderSlot])
    -> Result<(), &'static [ReaderSlot]>
    {
        self.take_exclusive();
        let installed = self.readers.set(slots);
        // SAFETY: taken just above.
        unsafe { self.release_exclusive() };
        installed
    }

    /// Take the lock exclusively and reach the value through the guard,
    /// which releases the lock when it drops. A take that waits is counted
    /// ([`Self::waits`]).
    pub fn write(&self) -> SpinWriteGuard<'_, T>
    {
        self.take_exclusive();
        SpinWriteGuard {
            lock: self,
            _exclusive: PhantomData,
        }
    }

    /// The exclusive takes that waited, and their spin iterations, so far:
    /// those of [`Self::write`] and of every retake after
    /// [`SpinWriteGuard::unlocked`].
    #[must_use]
    pub fn waits(&self) -> (u64, u64)
    {
        self.waits.read()
    }

    /// The shared takes that waited, and their spin iterations, so far.
    #[must_use]
    pub fn shared_waits(&self) -> (u64, u64)
    {
        self.shared_waits.read()
    }

    /// Whether some thread holds the lock exclusively or waits to take it
    /// so.
    #[must_use]
    pub fn is_locked(&self) -> bool
    {
        self.writer.is_locked()
    }

    /// Take the ticket, then announce the exclusive take and wait for every
    /// shared hold in flight to end.
    fn take_exclusive(&self)
    {
        let ticket = self.writer.next.fetch_add(1, Ordering::Relaxed);
        let mut spins: u64 = 0;
        while self.writer.serving.load(Ordering::Acquire) != ticket
        {
            spin_loop();
            spins = spins.saturating_add(1);
        }
        // SeqCst, paired with the shared taker's mark and its read of the
        // flag: one of the two sides sees the other's write.
        self.pending.store(true, Ordering::SeqCst);
        for mark in self.readers.get().copied().unwrap_or_default()
        {
            // Acquire through SeqCst: a shared holder's reads of the value
            // happen before its release of the mark, so before this take.
            while mark.0.load(Ordering::SeqCst) != 0
            {
                spin_loop();
                spins = spins.saturating_add(1);
            }
        }
        if spins != 0
        {
            self.waits.count(spins);
        }
    }

    /// End an exclusive hold: let shared takers in, then serve the next
    /// exclusive taker.
    ///
    /// # Safety
    /// The caller MUST hold the lock exclusively.
    unsafe fn release_exclusive(&self)
    {
        // Release: a shared taker that reads the flag clear sees every write
        // of this hold.
        self.pending.store(false, Ordering::Release);
        // SAFETY: the caller holds the ticket.
        unsafe { self.writer.unlock() };
    }
}

impl<T: Sync> SpinRwLock<T>
{
    /// Take the lock shared, marking reader slot `slot` (taken modulo the
    /// slots installed), and reach the value through the guard, which
    /// releases the hold when it drops. A take that found an exclusive hold
    /// pending or held is counted ([`Self::shared_waits`]). Threads that
    /// share a slot only contend on its line.
    ///
    /// A thread that holds the lock in either mode MUST NOT take it again:
    /// an exclusive take waits for the thread's own shared hold, and a
    /// shared take for its own exclusive one.
    ///
    /// # Panics
    /// When no reader slots are installed ([`Self::install_readers`]), or
    /// the slots installed are none.
    pub fn read(&self, slot: usize) -> SpinReadGuard<'_, T>
    {
        let slots = self.readers.get().copied().unwrap_or_default();
        assert!(
            !slots.is_empty(),
            "a shared take with no reader slot installed"
        );
        #[expect(
            clippy::indexing_slicing,
            clippy::arithmetic_side_effects,
            reason = "the slots are not empty (asserted above), so the remainder is defined and \
                      below their length"
        )]
        let mark = &slots[slot % slots.len()];
        let mut spins: u64 = 0;
        loop
        {
            mark.0.fetch_add(1, Ordering::SeqCst);
            if !self.pending.load(Ordering::SeqCst)
            {
                break;
            }
            // An exclusive taker is served or holds the lock: take the mark
            // back so its wait for the shared holds ends, and wait for its
            // release.
            mark.0.fetch_sub(1, Ordering::Release);
            while self.pending.load(Ordering::Relaxed)
            {
                spin_loop();
                spins = spins.saturating_add(1);
            }
        }
        if spins != 0
        {
            self.shared_waits.count(spins);
        }
        SpinReadGuard { lock: self, mark }
    }
}

/// Proof that this thread holds a [`SpinRwLock`] exclusively, and the way to
/// its value.
pub struct SpinWriteGuard<'a, T>
{
    lock: &'a SpinRwLock<T>,
    /// Makes the guard `Sync` only when `T` is, as a `&mut T` is: a shared
    /// reference to the guard hands out `&T`.
    _exclusive: PhantomData<&'a mut T>,
}

impl<T> SpinWriteGuard<'_, T>
{
    /// Release the lock for the span of `f`, then take it exclusively again,
    /// also when `f` unwinds, so the guard holds the lock whenever it drops.
    /// The guard is borrowed mutably for the call, so no reference to the
    /// value lives across it, and `f` reaches the value only by taking the
    /// lock itself.
    pub fn unlocked<R>(&mut self, f: impl FnOnce() -> R) -> R
    {
        /// Takes the lock exclusively again when it drops.
        struct Relock<'a, T>(&'a SpinRwLock<T>);

        impl<T> Drop for Relock<'_, T>
        {
            fn drop(&mut self)
            {
                self.0.take_exclusive();
            }
        }

        // SAFETY: the guard exists, so this thread holds the lock exclusively.
        unsafe { self.lock.release_exclusive() };
        let _relock = Relock(self.lock);
        f()
    }
}

impl<T> Deref for SpinWriteGuard<'_, T>
{
    type Target = T;

    fn deref(&self) -> &T
    {
        // SAFETY: the guard's thread holds the lock exclusively
        // (`SpinRwLock::write`, `Self::unlocked`), so no other thread reaches
        // the value, and the reference borrows the guard, which outlives it.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> DerefMut for SpinWriteGuard<'_, T>
{
    fn deref_mut(&mut self) -> &mut T
    {
        // SAFETY: as in `deref`; the mutable borrow of the guard makes the
        // reference the only one this thread holds.
        unsafe { &mut *self.lock.value.get() }
    }
}

impl<T> Drop for SpinWriteGuard<'_, T>
{
    fn drop(&mut self)
    {
        // SAFETY: the guard exists, so this thread holds the lock exclusively.
        unsafe { self.lock.release_exclusive() };
    }
}

/// Proof that this thread holds a [`SpinRwLock`] shared, and the way to its
/// value, which it only reads.
pub struct SpinReadGuard<'a, T>
{
    lock: &'a SpinRwLock<T>,
    mark: &'a ReaderSlot,
}

impl<T> Deref for SpinReadGuard<'_, T>
{
    type Target = T;

    fn deref(&self) -> &T
    {
        // SAFETY: while the guard's mark stands no exclusive hold exists
        // (`SpinRwLock::read`), so no mutable reference to the value does,
        // and the reference borrows the guard, which outlives it.
        unsafe { &*self.lock.value.get() }
    }
}

impl<T> Drop for SpinReadGuard<'_, T>
{
    fn drop(&mut self)
    {
        // Release: this hold's reads happen before the exclusive take that
        // reads the mark clear.
        self.mark.0.fetch_sub(1, Ordering::Release);
    }
}

/// Stripe locks: [`STRIPES`] ticket locks, one of which a key names
/// ([`Self::of`]).
pub struct Stripes
{
    locks: [TicketLock; STRIPES],
    /// The waits of every stripe's takers together.
    waits: LockWaits,
}

/// Stripe locks in a [`Stripes`]. A tuning value that bounds no capacity:
/// two keys on one stripe only serialise each other.
pub const STRIPES: usize = 256;

impl Stripes
{
    /// Every stripe unheld.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            locks: [const { TicketLock::new() }; STRIPES],
            waits: LockWaits::new(),
        }
    }

    /// The takes of any stripe that waited, and their spin iterations, so
    /// far ([`Self::lock`]).
    #[must_use]
    pub fn waits(&self) -> (u64, u64)
    {
        self.waits.read()
    }

    /// The stripe `key` takes: a mix of every bit of the key, so keys that
    /// differ only in their high bits or step by a power of two spread too.
    #[must_use]
    pub const fn of(key: u64) -> usize
    {
        // The 64-bit finaliser of MurmurHash3; the top bits index the array.
        let mut x = key;
        x ^= x >> 33;
        x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
        x ^= x >> 33;
        x = x.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
        x ^= x >> 33;
        // STRIPES is a power of two below 2^32 (asserted below), so the shift
        // leaves an index below it, which fits a `usize`.
        (x >> STRIPE_SHIFT) as usize
    }

    /// The lock of the stripe `key` takes.
    #[expect(
        clippy::indexing_slicing,
        reason = "`Self::of` returns an index below STRIPES, the array's length"
    )]
    fn stripe(&self, key: u64) -> &TicketLock
    {
        &self.locks[Self::of(key)]
    }

    /// Take the stripe of `key`, released when the guard drops. A take that
    /// waits is counted ([`Self::waits`]).
    pub fn lock(&self, key: u64) -> StripeGuard<'_>
    {
        let lock = self.stripe(key);
        lock.lock_counted(&self.waits);
        StripeGuard { lock }
    }

    /// Take the stripe of `key` only when it is free.
    pub fn try_lock(&self, key: u64) -> Option<StripeGuard<'_>>
    {
        let lock = self.stripe(key);
        lock.try_lock().then(|| StripeGuard { lock })
    }
}

impl Default for Stripes
{
    fn default() -> Self
    {
        Self::new()
    }
}

const _: () = assert!(STRIPES.is_power_of_two() && STRIPES > 1 && STRIPES < (1 << 32));

// The ticket dispenser of a [`SpinRwLock`]'s exclusive side lies at the
// lock's own address, which the host's deadlock cause writes ([`TicketLock`]).
const _: () = assert!(core::mem::offset_of!(TicketLock, next) == 0);
const _: () = assert!(core::mem::offset_of!(SpinRwLock<u64>, writer) == 0);
const _: () = assert!(core::mem::size_of::<AtomicU32>() == 4);

/// The shift that leaves a mixed key's top bits, the stripe's index.
const STRIPE_SHIFT: u32 = u64::BITS - STRIPES.trailing_zeros();

/// A held stripe, released when it drops.
pub struct StripeGuard<'a>
{
    lock: &'a TicketLock,
}

impl Drop for StripeGuard<'_>
{
    fn drop(&mut self)
    {
        // SAFETY: the guard is made only once its stripe is taken.
        unsafe { self.lock.unlock() };
    }
}

/// The key of the process a request acts for, which picks its stripe
/// ([`Stripes::of`]): `child`, the process a label of procmgr's names
/// (`None` for a label that names none), when the caller is procmgr
/// (`caller` is `procmgr`), else the caller. A label naming a child from
/// any other caller is refused by its handler, so its stripe is the caller's.
#[must_use]
pub const fn acted_for(caller: u64, procmgr: u64, child: Option<u64>) -> u64
{
    match child
    {
        Some(child) if caller == procmgr => child,
        _ => caller,
    }
}

/// A value one claimant reaches at a time: [`Self::claim`] hands out the
/// only way to it, and a second claim while the first is held panics rather
/// than alias it. For state one lock already serialises (memmgr's eviction
/// and disk state, which only G's holder reaches), where the claim checks the
/// serialisation instead of making it.
pub struct Claim<T>
{
    claimed: AtomicBool,
    value: UnsafeCell<T>,
}

// SAFETY: the value is reached only through a `Claimed`, and the atomic flag
// lets one exist at a time, so no two threads reach it at once; moving the
// value's access between threads needs it to be `Send`.
unsafe impl<T: Send> Sync for Claim<T> {}

impl<T> Claim<T>
{
    /// An unclaimed value.
    pub const fn new(value: T) -> Self
    {
        Self {
            claimed: AtomicBool::new(false),
            value: UnsafeCell::new(value),
        }
    }

    /// Claim the value until the returned guard drops.
    ///
    /// # Panics
    /// When the value is claimed already: the serialisation its owner
    /// relies on has failed.
    pub fn claim(&self) -> Claimed<'_, T>
    {
        assert!(
            !self.claimed.swap(true, Ordering::Acquire),
            "a value claimed twice at once"
        );
        Claimed {
            claim: self,
            _exclusive: PhantomData,
        }
    }
}

/// A held [`Claim`], released when it drops.
pub struct Claimed<'a, T>
{
    claim: &'a Claim<T>,
    /// Makes the guard `Sync` only when `T` is, as a `&mut T` is: a shared
    /// reference to the guard hands out `&T`.
    _exclusive: PhantomData<&'a mut T>,
}

impl<T> Deref for Claimed<'_, T>
{
    type Target = T;

    fn deref(&self) -> &T
    {
        // SAFETY: this guard holds the claim, which only one guard holds at a
        // time, and the reference borrows the guard.
        unsafe { &*self.claim.value.get() }
    }
}

impl<T> DerefMut for Claimed<'_, T>
{
    fn deref_mut(&mut self) -> &mut T
    {
        // SAFETY: as in `deref`; the mutable borrow of the guard makes the
        // reference the only one.
        unsafe { &mut *self.claim.value.get() }
    }
}

impl<T> Drop for Claimed<'_, T>
{
    fn drop(&mut self)
    {
        self.claim.claimed.store(false, Ordering::Release);
    }
}

/// A value set once and read after (`OnceLock` without `std`).
pub struct Once<T>
{
    /// [`ONCE_EMPTY`], [`ONCE_WRITING`] or [`ONCE_READY`].
    state: AtomicU8,
    value: UnsafeCell<MaybeUninit<T>>,
}

const ONCE_EMPTY: u8 = 0;
const ONCE_WRITING: u8 = 1;
const ONCE_READY: u8 = 2;

// SAFETY: the value is written once, by the one setter whose exchange from
// `ONCE_EMPTY` won, and read only after its `ONCE_READY` store, through shared
// references; sharing those across threads needs `Sync`, and the value may be
// dropped on another thread than its setter's, which needs `Send`.
unsafe impl<T: Send + Sync> Sync for Once<T> {}

impl<T> Once<T>
{
    /// An unset value.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            state: AtomicU8::new(ONCE_EMPTY),
            value: UnsafeCell::new(MaybeUninit::uninit()),
        }
    }

    /// Set the value.
    ///
    /// # Errors
    /// `value` back when the value was set, or is being set, already.
    pub fn set(&self, value: T) -> Result<(), T>
    {
        if self
            .state
            .compare_exchange(
                ONCE_EMPTY,
                ONCE_WRITING,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .is_err()
        {
            return Err(value);
        }
        // SAFETY: the exchange above made this the one setter, and no reader
        // reads before the `ONCE_READY` store below.
        unsafe { (*self.value.get()).write(value) };
        self.state.store(ONCE_READY, Ordering::Release);
        Ok(())
    }

    /// The value, once set.
    #[must_use]
    pub fn get(&self) -> Option<&T>
    {
        if self.state.load(Ordering::Acquire) != ONCE_READY
        {
            return None;
        }
        // SAFETY: the value is never written again once `ONCE_READY` is
        // stored, so a shared reference to its cell aliases no write.
        let slot = unsafe { &*self.value.get() };
        // SAFETY: `ONCE_READY` is stored only after the value was written.
        Some(unsafe { slot.assume_init_ref() })
    }
}

impl<T> Default for Once<T>
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl<T> Drop for Once<T>
{
    fn drop(&mut self)
    {
        if *self.state.get_mut() == ONCE_READY
        {
            // SAFETY: the value was written (`ONCE_READY`) and is dropped once.
            unsafe { self.value.get_mut().assume_init_drop() };
        }
    }
}

#[cfg(test)]
mod tests
{
    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::thread;
    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn holds_are_counted_under_their_own_kind()
    {
        let h = HoldTimes::<3>::new();
        h.count(0, Some((10, 25)));
        h.count(2, Some((100, 103)));
        h.count(0, None);
        h.count(0, Some((5, 6)));
        assert_eq!(h.read(0), (3, 2, 16));
        assert_eq!(h.read(1), (0, 0, 0));
        assert_eq!(h.read(2), (1, 1, 3));
    }

    // Defect guarded: an untimed hold that went uncounted, which would make
    // the holds a reader scales the mean hold by the timed ones alone.
    #[test]
    fn an_untimed_hold_counts_as_a_hold_alone()
    {
        let h = HoldTimes::<1>::new();
        h.count(0, None);
        h.count(0, None);
        assert_eq!(h.read(0), (2, 0, 0));
    }

    #[test]
    fn a_kind_past_the_last_counts_nothing()
    {
        let h = HoldTimes::<2>::new();
        h.count(2, Some((0, 7)));
        h.count(2, None);
        assert_eq!(
            (h.read(0), h.read(1), h.read(2)),
            ((0, 0, 0), (0, 0, 0), (0, 0, 0))
        );
    }

    // Defect guarded: a hold across the counter's wrap counted as near 2^64
    // ticks, or clamped to none.
    #[test]
    fn a_hold_across_the_counter_wrap_counts_its_own_ticks()
    {
        let h = HoldTimes::<1>::new();
        h.count(0, Some((u64::MAX - 1, 3)));
        assert_eq!(h.read(0), (1, 1, 5));
    }

    // Defect guarded: a tick sum that saturates instead of wrapping, which a
    // reader that subtracts two readings modulo 2^64 would read as no hold.
    #[test]
    fn the_tick_sum_wraps()
    {
        let h = HoldTimes::<1>::new();
        h.count(0, Some((0, u64::MAX)));
        h.count(0, Some((0, 2)));
        assert_eq!(h.read(0), (2, 2, 1));
    }

    // Defect guarded: a pick that times far more or far fewer holds than one
    // in HOLD_SAMPLE_PERIOD, which moves the cost the timing adds or leaves
    // too few timed holds for a mean; and a generator stuck at its fixed
    // point, which would time every hold or none from then on.
    #[test]
    fn one_hold_in_the_period_is_timed()
    {
        let h = HoldTimes::<1>::new();
        let takes = 160_000u64;
        let timed = (0..takes).filter(|_| h.sample()).count() as u64;
        let expected = takes / HOLD_SAMPLE_PERIOD;
        assert!(
            timed.abs_diff(expected) < expected / 20,
            "timed {timed} of {takes}"
        );
        assert_ne!(h.pick.load(Ordering::Relaxed), 0);
    }

    // Defect guarded: a pick in step with a fixed order of sections, so that
    // a kind that always takes the same place in a turn's holds is never
    // timed, or always is.
    #[test]
    fn every_place_in_a_repeating_order_is_timed()
    {
        let h = HoldTimes::<1>::new();
        for order in [2usize, 3, 4, 16]
        {
            let mut timed = vec![0u64; order];
            for i in 0..order * 16_000
            {
                if h.sample()
                {
                    timed[i % order] += 1;
                }
            }
            let expected = 16_000 / HOLD_SAMPLE_PERIOD;
            for (place, &n) in timed.iter().enumerate()
            {
                assert!(
                    n.abs_diff(expected) < expected / 5,
                    "order {order} place {place}: {n}"
                );
            }
        }
    }

    #[test]
    fn a_take_counts_a_wait_only_when_it_found_the_lock_held()
    {
        let m = Arc::new(SpinRwLock::new(0u64));
        for _ in 0..4
        {
            *m.write() += 1;
        }
        assert_eq!(m.waits(), (0, 0));
        let waiting = Arc::new(AtomicBool::new(false));
        let held = m.write();
        let taker = {
            let (m, waiting) = (Arc::clone(&m), Arc::clone(&waiting));
            thread::spawn(move || {
                waiting.store(true, Ordering::Release);
                *m.write() += 1;
            })
        };
        while !waiting.load(Ordering::Acquire)
        {
            spin_loop();
        }
        // Long enough for the taker to draw its ticket and spin.
        thread::sleep(std::time::Duration::from_millis(20));
        drop(held);
        taker.join().unwrap();
        let (contended, spins) = m.waits();
        assert_eq!(contended, 1);
        assert!(spins > 0);
        assert_eq!(*m.write(), 5);
        assert_eq!(m.waits().0, 1);
    }

    #[test]
    fn stripes_count_the_waits_of_every_stripe_together()
    {
        let s = Arc::new(Stripes::new());
        drop(s.lock(1));
        assert_eq!(s.waits(), (0, 0));
        let waiting = Arc::new(AtomicBool::new(false));
        let held = s.lock(7);
        let taker = {
            let (s, waiting) = (Arc::clone(&s), Arc::clone(&waiting));
            thread::spawn(move || {
                waiting.store(true, Ordering::Release);
                drop(s.lock(7));
            })
        };
        while !waiting.load(Ordering::Acquire)
        {
            spin_loop();
        }
        thread::sleep(std::time::Duration::from_millis(20));
        drop(held);
        taker.join().unwrap();
        assert_eq!(s.waits().0, 1);
    }

    #[test]
    fn a_mutex_serialises_every_increment_of_many_threads()
    {
        const THREADS: u64 = 8;
        const ROUNDS: u64 = 20_000;
        let m = Arc::new(SpinRwLock::new((0u64, false)));
        let handles: Vec<_> = (0..THREADS)
            .map(|_| {
                let m = Arc::clone(&m);
                thread::spawn(move || {
                    for _ in 0..ROUNDS
                    {
                        let mut g = m.write();
                        // A second holder would see the flag set.
                        assert!(!g.1);
                        g.1 = true;
                        g.0 += 1;
                        g.1 = false;
                    }
                })
            })
            .collect();
        for h in handles
        {
            h.join().unwrap();
        }
        assert_eq!(m.write().0, THREADS * ROUNDS);
        assert!(!m.is_locked());
    }

    #[test]
    fn unlocked_lets_another_thread_in_and_takes_the_lock_back()
    {
        let m = Arc::new(SpinRwLock::new(0u64));
        let mut g = m.write();
        *g = 1;
        let other = Arc::clone(&m);
        g.unlocked(|| {
            thread::spawn(move || *other.write() += 10).join().unwrap();
        });
        assert_eq!(*g, 11);
        assert!(m.is_locked());
        drop(g);
        assert!(!m.is_locked());
    }

    // Defect caught: a guard whose lock is not taken back after an unlocked
    // span that unwinds, whose drop then releases a lock it does not hold and
    // lets two holders in.
    #[test]
    fn unlocked_takes_the_lock_back_when_its_span_unwinds()
    {
        let m = SpinRwLock::new(0u32);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut g = m.write();
            g.unlocked(|| panic!("the span unwinds"));
        }));
        assert!(r.is_err());
        assert!(!m.is_locked());
        assert!(m.writer.try_lock());
        // SAFETY: try_lock just took the lock.
        unsafe { m.writer.unlock() };
    }

    #[test]
    fn try_lock_refuses_a_held_or_awaited_lock()
    {
        let l = TicketLock::new();
        assert!(l.try_lock());
        assert!(!l.try_lock());
        // SAFETY: taken just above.
        unsafe { l.unlock() };
        assert!(l.try_lock());
        // SAFETY: taken just above.
        unsafe { l.unlock() };
        assert!(!l.is_locked());
    }

    #[test]
    fn takers_are_served_in_ticket_order()
    {
        let l = Arc::new(TicketLock::new());
        let order = Arc::new(std::sync::Mutex::new(Vec::new()));
        l.lock();
        let mut handles = Vec::new();
        for i in 0..4u32
        {
            let (l2, o2) = (Arc::clone(&l), Arc::clone(&order));
            let drew = Arc::new(AtomicBool::new(false));
            let d2 = Arc::clone(&drew);
            handles.push(thread::spawn(move || {
                // Draw the ticket the way `lock` does, then report it drawn.
                let ticket = l2.next.fetch_add(1, Ordering::Relaxed);
                d2.store(true, Ordering::Release);
                while l2.serving.load(Ordering::Acquire) != ticket
                {
                    spin_loop();
                }
                o2.lock().unwrap().push(i);
                // SAFETY: served above.
                unsafe { l2.unlock() };
            }));
            // Each taker draws before the next starts, so tickets follow i.
            while !drew.load(Ordering::Acquire)
            {
                spin_loop();
            }
        }
        // SAFETY: taken above.
        unsafe { l.unlock() };
        for h in handles
        {
            h.join().unwrap();
        }
        assert_eq!(*order.lock().unwrap(), vec![0, 1, 2, 3]);
    }

    #[test]
    fn a_stripe_excludes_its_keys_and_not_others()
    {
        let s = Stripes::new();
        let held = s.lock(7);
        assert!(s.try_lock(7).is_none());
        let other = (0..u64::MAX)
            .find(|&k| Stripes::of(k) != Stripes::of(7))
            .unwrap();
        assert!(s.try_lock(other).is_some());
        drop(held);
        assert!(s.try_lock(7).is_some());
    }

    // Defect caught: a grant's zero that holds the requester's stripe or G, so
    // every other request of the requester, its faults and its death queue
    // behind a zero the requester sized and spin toward their run limits; or a
    // grant recorded before its zero ends, which those requests could then
    // reach. The model follows `handle_request_memory_caps`
    // (services/memmgr/docs/memory-pool.md § Concurrency, A grant's zero):
    // select and charge under the stripe and G, zero with neither held, then
    // take the stripe and G again and record the grant only if the requester
    // still lives, else return its runs.
    #[test]
    fn a_grants_zero_holds_no_lock_its_requesters_others_wait_on()
    {
        const PROCMGR: u64 = 7;
        const REQUESTER: u64 = 42;
        /// The requests that act for the requester during its grant's zero:
        /// two of its own and procmgr's `PROCESS_DIED` for it.
        const OTHERS: u32 = 3;
        /// The requester's grant and record on the ledger.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        struct GrantState
        {
            charged: bool,
            recorded: bool,
            alive: bool,
        }
        let ledger = Arc::new(SpinRwLock::new(GrantState {
            charged: false,
            recorded: false,
            alive: true,
        }));
        let stripes = Arc::new(Stripes::new());
        let zeroing = Arc::new(AtomicBool::new(false));
        let done = Arc::new(AtomicU32::new(0));

        let request = {
            let (ledger, stripes, zeroing, done) = (
                Arc::clone(&ledger),
                Arc::clone(&stripes),
                Arc::clone(&zeroing),
                Arc::clone(&done),
            );
            thread::spawn(move || {
                let key = acted_for(REQUESTER, PROCMGR, None);
                let mut stripe = Some(stripes.lock(key));
                let mut g = ledger.write();
                g.charged = true;
                let during = g.unlocked(|| {
                    drop(stripe.take());
                    zeroing.store(true, Ordering::SeqCst);
                    // The zero: it ends once every other request has run, or
                    // at a deadline that only a zero they wait on reaches.
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while done.load(Ordering::SeqCst) < OTHERS && Instant::now() < deadline
                    {
                        thread::yield_now();
                    }
                    let during = done.load(Ordering::SeqCst);
                    stripe = Some(stripes.lock(key));
                    during
                });
                g.charged = false;
                // The requester died meanwhile: the runs go back to the pool.
                g.recorded = g.alive;
                (during, *g)
            })
        };
        while !zeroing.load(Ordering::SeqCst)
        {
            spin_loop();
        }
        let others: Vec<_> = (0..OTHERS)
            .map(|i| {
                let (ledger, stripes, done) =
                    (Arc::clone(&ledger), Arc::clone(&stripes), Arc::clone(&done));
                thread::spawn(move || {
                    // The last is procmgr's `PROCESS_DIED`, which names the
                    // requester; the others are the requester's own.
                    let death = i == OTHERS - 1;
                    let key = if death
                    {
                        acted_for(PROCMGR, PROCMGR, Some(REQUESTER))
                    }
                    else
                    {
                        acted_for(REQUESTER, PROCMGR, None)
                    };
                    let _stripe = stripes.lock(key);
                    let mut g = ledger.write();
                    let seen = *g;
                    if death
                    {
                        g.alive = false;
                    }
                    done.fetch_add(1, Ordering::SeqCst);
                    seen
                })
            })
            .collect();
        let (during, last) = request.join().unwrap();
        for h in others
        {
            // Each ran during the zero and saw the grant charged, on no record,
            // before or after the death.
            let seen = h.join().unwrap();
            assert_eq!((seen.charged, seen.recorded), (true, false));
        }
        assert_eq!(during, OTHERS);
        assert_eq!(
            last,
            GrantState {
                charged: false,
                recorded: false,
                alive: false
            }
        );
    }

    #[test]
    fn a_procmgr_label_acts_for_the_child_it_names()
    {
        assert_eq!(acted_for(7, 7, Some(42)), 42);
        assert_eq!(acted_for(7, 7, None), 7);
        assert_eq!(acted_for(9, 7, Some(42)), 9);
    }

    #[test]
    fn a_claim_is_released_by_its_guard()
    {
        let c = Claim::new(1u32);
        *c.claim() += 1;
        let g = c.claim();
        assert_eq!(*g, 2);
        drop(g);
        assert_eq!(*c.claim(), 2);
    }

    #[test]
    #[should_panic(expected = "a value claimed twice at once")]
    fn a_second_claim_while_held_panics()
    {
        let c = Claim::new(0u32);
        let _held = c.claim();
        let _ = c.claim();
    }

    #[test]
    fn once_is_set_once_and_read_from_other_threads()
    {
        let o = Arc::new(Once::new());
        assert!(o.get().is_none());
        assert_eq!(o.set(5u64), Ok(()));
        assert_eq!(o.set(6), Err(6));
        let r = Arc::clone(&o);
        assert_eq!(thread::spawn(move || *r.get().unwrap()).join().unwrap(), 5);
    }

    #[test]
    fn sequential_keys_spread_over_the_stripes()
    {
        let mut hits = [0u32; STRIPES];
        for key in 0..(STRIPES as u64 * 16)
        {
            hits[Stripes::of(key)] += 1;
        }
        // 16 keys a stripe on average; none is empty or takes four times that.
        assert!(hits.iter().all(|&h| h > 0 && h < 64));
    }

    /// Reader slots for a test lock, leaked as the lock's `'static` slots are.
    fn slots(n: usize) -> &'static [ReaderSlot]
    {
        Box::leak(
            (0..n)
                .map(|_| ReaderSlot::new())
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        )
    }

    /// Wait until `flag` is set by another thread.
    fn await_flag(flag: &AtomicBool)
    {
        while !flag.load(Ordering::Acquire)
        {
            spin_loop();
        }
    }

    #[test]
    fn shared_holds_overlap()
    {
        let l = Arc::new(SpinRwLock::new(7u64));
        assert!(l.install_readers(slots(2)).is_ok());
        let first = l.read(0);
        let other = Arc::clone(&l);
        // A second shared take while the first is held: it must not wait.
        let seen = thread::spawn(move || *other.read(1)).join().unwrap();
        assert_eq!((seen, *first), (7, 7));
        drop(first);
        assert_eq!(l.shared_waits(), (0, 0));
    }

    // Defect caught: an exclusive take that does not wait for the shared
    // holds in flight, so a writer mutates what a reader is reading.
    #[test]
    fn an_exclusive_take_waits_for_a_shared_hold_in_flight()
    {
        let l = Arc::new(SpinRwLock::new(0u64));
        assert!(l.install_readers(slots(2)).is_ok());
        let shared = l.read(0);
        let (entered, started) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        );
        let writer = {
            let (l, entered, started) =
                (Arc::clone(&l), Arc::clone(&entered), Arc::clone(&started));
            thread::spawn(move || {
                started.store(true, Ordering::Release);
                *l.write() += 1;
                entered.store(true, Ordering::Release);
            })
        };
        await_flag(&started);
        // Long enough for the writer to be served the ticket and scan.
        thread::sleep(std::time::Duration::from_millis(20));
        assert!(!entered.load(Ordering::Acquire));
        assert_eq!(*shared, 0);
        drop(shared);
        writer.join().unwrap();
        assert_eq!(*l.write(), 1);
        assert_eq!(l.waits().0, 1);
    }

    // Defect caught: a shared take that enters beside an exclusive hold.
    #[test]
    fn a_shared_take_waits_for_an_exclusive_hold_and_is_counted()
    {
        let l = Arc::new(SpinRwLock::new(0u64));
        assert!(l.install_readers(slots(1)).is_ok());
        let mut held = l.write();
        let (seen, started) = (
            Arc::new(AtomicU64::new(u64::MAX)),
            Arc::new(AtomicBool::new(false)),
        );
        let reader = {
            let (l, seen, started) = (Arc::clone(&l), Arc::clone(&seen), Arc::clone(&started));
            thread::spawn(move || {
                started.store(true, Ordering::Release);
                seen.store(*l.read(0), Ordering::Release);
            })
        };
        await_flag(&started);
        thread::sleep(std::time::Duration::from_millis(20));
        assert_eq!(seen.load(Ordering::Acquire), u64::MAX);
        *held = 5;
        drop(held);
        reader.join().unwrap();
        assert_eq!(seen.load(Ordering::Acquire), 5);
        assert_eq!(l.shared_waits().0, 1);
    }

    // Defect caught: a mark that a second reader on the same slot clears for
    // the first, which lets a writer in beside the first.
    #[test]
    fn readers_sharing_a_slot_each_hold_off_a_writer()
    {
        let l = Arc::new(SpinRwLock::new(0u64));
        assert!(l.install_readers(slots(2)).is_ok());
        let first = l.read(1);
        // Slot 3 modulo 2 is slot 1, the first reader's.
        let second = l.read(3);
        drop(first);
        let entered = Arc::new(AtomicBool::new(false));
        let writer = {
            let (l, entered) = (Arc::clone(&l), Arc::clone(&entered));
            thread::spawn(move || {
                drop(l.write());
                entered.store(true, Ordering::Release);
            })
        };
        thread::sleep(std::time::Duration::from_millis(20));
        assert!(!entered.load(Ordering::Acquire));
        drop(second);
        writer.join().unwrap();
        assert!(entered.load(Ordering::Acquire));
    }

    #[test]
    fn readers_and_writers_of_many_threads_never_overlap()
    {
        const THREADS: usize = 8;
        const ROUNDS: u64 = 20_000;
        /// Shared holders in, whether a writer is in, and the writes.
        struct Probe
        {
            readers: AtomicU64,
            writer: AtomicBool,
            writes: AtomicU64,
        }
        let l = Arc::new(SpinRwLock::new(Probe {
            readers: AtomicU64::new(0),
            writer: AtomicBool::new(false),
            writes: AtomicU64::new(0),
        }));
        assert!(l.install_readers(slots(THREADS)).is_ok());
        let handles: Vec<_> = (0..THREADS)
            .map(|t| {
                let l = Arc::clone(&l);
                thread::spawn(move || {
                    for i in 0..ROUNDS
                    {
                        if (i + t as u64) % 4 == 0
                        {
                            let g = l.write();
                            assert!(!g.writer.swap(true, Ordering::Relaxed));
                            assert_eq!(g.readers.load(Ordering::Relaxed), 0);
                            g.writes.fetch_add(1, Ordering::Relaxed);
                            g.writer.store(false, Ordering::Relaxed);
                        }
                        else
                        {
                            let g = l.read(t);
                            g.readers.fetch_add(1, Ordering::Relaxed);
                            assert!(!g.writer.load(Ordering::Relaxed));
                            g.readers.fetch_sub(1, Ordering::Relaxed);
                        }
                    }
                })
            })
            .collect();
        for h in handles
        {
            h.join().unwrap();
        }
        assert_eq!(
            l.write().writes.load(Ordering::Relaxed),
            THREADS as u64 * ROUNDS / 4
        );
        assert!(!l.is_locked());
    }

    #[test]
    #[should_panic(expected = "a shared take with no reader slot installed")]
    fn a_shared_take_with_no_slots_panics()
    {
        let l = SpinRwLock::new(0u32);
        let _ = l.read(0);
    }

    #[test]
    fn reader_slots_are_installed_once()
    {
        let l = SpinRwLock::new(0u32);
        assert!(l.install_readers(slots(1)).is_ok());
        assert!(l.install_readers(slots(1)).is_err());
    }

    /// Compiles only for a type that is not `Sync`: for a `Sync` type both
    /// impls apply and the call's parameter is ambiguous.
    trait AmbiguousIfSync<A>
    {
        fn not_sync() {}
    }

    impl<T: ?Sized> AmbiguousIfSync<()> for T {}

    impl<T: ?Sized + Sync> AmbiguousIfSync<u8> for T {}

    fn is_sync<T: Sync>() {}

    // Defect caught: a guard that is `Sync` for a value that is not, so that
    // threads sharing a reference to the guard reach a `Cell` at once.
    #[test]
    fn a_guard_is_shared_between_threads_only_when_its_value_may_be()
    {
        <SpinWriteGuard<'static, std::cell::Cell<u32>> as AmbiguousIfSync<_>>::not_sync();
        <Claimed<'static, std::cell::Cell<u32>> as AmbiguousIfSync<_>>::not_sync();
        is_sync::<SpinWriteGuard<'static, u32>>();
        is_sync::<Claimed<'static, u32>>();
    }

    // Defect caught: an install that lands while an exclusive hold is in
    // flight, whose taker scanned no slot, so a shared take after the install
    // enters beside it.
    #[test]
    fn installing_reader_slots_waits_for_an_exclusive_hold_in_flight()
    {
        let l = Arc::new(SpinRwLock::new(0u32));
        let held = l.write();
        let (installed, started) = (
            Arc::new(AtomicBool::new(false)),
            Arc::new(AtomicBool::new(false)),
        );
        let setter = {
            let (l, installed, started) =
                (Arc::clone(&l), Arc::clone(&installed), Arc::clone(&started));
            thread::spawn(move || {
                started.store(true, Ordering::Release);
                assert!(l.install_readers(slots(1)).is_ok());
                installed.store(true, Ordering::Release);
            })
        };
        await_flag(&started);
        thread::sleep(std::time::Duration::from_millis(20));
        assert!(!installed.load(Ordering::Acquire));
        assert!(l.readers.get().is_none());
        drop(held);
        setter.join().unwrap();
        assert!(l.readers.get().is_some());
        assert_eq!(*l.read(0), 0);
    }
}
