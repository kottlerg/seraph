// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/ipc/recv_park/mod.rs

//! The endpoint receive queue ([`RecvQueue`]) and the per-CPU parked-receiver
//! table ([`RecvParkTable`]), through which a receiver parks, and a call finds
//! it, without the endpoint's lock.
//!
//! A receiver that parks on an endpoint with no caller queued publishes itself
//! in a slot of the table of the CPU it parks on; a call from that CPU, when
//! the CPU queues no thread but its idle thread, claims it there by one
//! compare-and-swap. Every other receiver, and every other call, goes through
//! the endpoint's lock: the receive queue, a first-in first-out list, holds
//! the receivers that found their CPU's slot for the endpoint taken, and a
//! call under the lock takes the longest-waiting of them, else scans every
//! CPU's slot for the endpoint, on a machine of more than one NUMA node its
//! own node's CPUs first. A CPU finds the endpoint's slot through the
//! two bits the endpoint keeps for it, its slot hint. The protocol is
//! specified in core/kernel/docs/ipc-internals.md § Wait Queues.
//!
//! ## The slot's stamp word
//!
//! A slot is three words: the receive queue it names, the receiver, and a
//! stamp. The stamp is the claim word. Zero is an empty slot; a value with
//! none of the flag bits ([`PARK_FLAGS`]) is a live record, unique to it: the
//! owning CPU counts its records, and a `u64` count does not reach the flag
//! bits in the system's life. A claim is a compare-and-swap of the stamp the
//! claimant read, so a claimant that read a record which was claimed since,
//! and whose slot now holds another, fails, and only the winner reads the
//! receiver's TCB. The other values are transient:
//!
//! - `stamp | PARK_PINNING`: a call on the owning CPU won the record without
//!   the endpoint's lock and is setting the receiver's `wake_in_flight` pin;
//!   it stores zero next. A removal under the lock waits for it, so a dying
//!   receiver's dealloc never misses the pin.
//! - `stamp | PARK_TRANSIT`: the owning CPU is moving the record's receiver to
//!   the receive queue it names (an eviction, to free the slot for another
//!   endpoint). It links the receiver under that endpoint's lock, unless a
//!   holder of the lock took it first (`| PARK_TAKEN`), and its own publish of
//!   a new record ends the transit.
//!
//! ## Ordering
//!
//! A record is published queue and receiver words first, then the stamp; a
//! reader loads the stamp, then the words, and acts on them only through a
//! claim of the stamp it loaded, which fails once the stamp has moved. The
//! words of a slot change only while its stamp is zero or in its owner's
//! transit, so a claim that wins read the words of the record it names.
//!
//! The receiver's publish and the call's scan of the slots meet in a
//! store-buffer pattern: a receiver publishes, then reads whether a caller is
//! queued (`EndpointState::send_nonempty`) and whether the endpoint can still
//! be received on (`EndpointState::receivers`); a caller queues itself and
//! stores `send_nonempty`, and a release of the last Receive right decrements
//! `receivers`, then each loads the endpoint's slot hints and the slots they
//! name. Every one of these accesses, the hint byte's write included, is
//! `SeqCst`, so the single total order of `SeqCst` operations puts one side's
//! write before the other side's read: a receiver that misses the caller is
//! found by the caller's scan, and one that the scan misses reads the caller
//! and withdraws its record to take the locked path. A slot claim is an
//! `AcqRel` compare-and-swap: the winner sees the words, and the owner's next
//! publish into the emptied slot, made after its Acquire read of the empty
//! stamp, follows every read the winner made.
//!
//! Only the owning CPU writes a slot's queue and receiver words and a record's
//! stamp, with interrupts off, so none of its own accesses interleave. Any CPU
//! claims a live record; the owner alone puts one in transit, and only holders
//! of the lock of the endpoint it names take one in transit.

use core::sync::atomic::{
    AtomicPtr, AtomicU8, AtomicU64,
    Ordering::{AcqRel, Acquire, Relaxed, Release, SeqCst},
};

use super::WaitQueue;
use crate::sched::thread::ThreadControlBlock;

/// Slots in each CPU's [`RecvParkTable`]: the endpoints a CPU keeps a parked
/// receiver for at once.
pub const RECV_PARK_SLOTS: usize = 4;

/// Bytes of slot hints an endpoint keeps for a boot of `cpu_count` CPUs: two
/// bits per CPU, since a table has four slots. CPU `c`'s hint is bits
/// `2 * (c % 4)` and up of byte `c / 4`. The endpoint's retype debit holds
/// them (`ipc::endpoint::retype_bytes`).
pub const fn recv_park_hint_bytes(cpu_count: usize) -> usize
{
    cpu_count.div_ceil(4)
}

/// The slot CPU `cpu`'s hint in `hints` names, loaded `SeqCst` (see the
/// module's § Ordering), or `None` when `hints` holds no byte for the CPU.
fn hint_of(hints: &[AtomicU8], cpu: usize) -> Option<usize>
{
    let byte = hints.get(cpu / 4)?.load(SeqCst);
    Some(usize::from((byte >> (cpu & 3).wrapping_mul(2)) & 3))
}

/// The `cpu_end` of a table not yet bound to its CPU, zero so that an
/// all-zero table, which the zero-filled per-CPU slab holds until
/// [`RecvParkTable::bind`] runs, is one.
const UNBOUND: usize = 0;

/// The stamp bit of a record in transit: its owner is moving its receiver to
/// the receive queue it names (see the module's § The slot's stamp word).
const PARK_TRANSIT: u64 = 1 << 63;

/// The stamp bit, beside [`PARK_TRANSIT`], of a record in transit whose
/// receiver the endpoint's side owns: a holder of its endpoint's lock took
/// it, and the owner links no receiver for it, or the owner linked the
/// receiver to the endpoint's queue, and no lock holder takes it again.
const PARK_TAKEN: u64 = 1 << 62;

/// The stamp bit of a record a lock-free claimant won and is pinning: the
/// claimant stores zero once the receiver's `wake_in_flight` pin is set.
const PARK_PINNING: u64 = 1 << 61;

/// Every stamp bit that is not a record's count.
const PARK_FLAGS: u64 = PARK_TRANSIT | PARK_TAKEN | PARK_PINNING;

/// Whether `stamp` is a live record's.
const fn live(stamp: u64) -> bool
{
    stamp != 0 && stamp & PARK_FLAGS == 0
}

/// One slot of a [`RecvParkTable`]: a receive queue, the receiver parked on
/// it from the owning CPU, and the record's stamp (see the module's § The
/// slot's stamp word).
pub struct RecvParkSlot
{
    /// The receive queue the slot names, or null for a slot never used:
    /// compared by address, and turned back into its endpoint only by the
    /// owner's eviction of a record it holds in transit. Written only by the
    /// owning CPU.
    queue: AtomicPtr<u8>,
    /// The receiver of the slot's record. Written only by the owning CPU.
    receiver: AtomicPtr<ThreadControlBlock>,
    /// The claim word: zero, a live record's stamp, or that stamp with flag
    /// bits ([`PARK_FLAGS`]).
    stamp: AtomicU64,
}

impl RecvParkSlot
{
    const fn new() -> Self
    {
        Self {
            queue: AtomicPtr::new(core::ptr::null_mut()),
            receiver: AtomicPtr::new(core::ptr::null_mut()),
            stamp: AtomicU64::new(0),
        }
    }

    /// Publish a record: `receiver`, parked on `queue`, under the owning
    /// CPU's fresh `stamp`. The queue and receiver words go first, the stamp
    /// last, so a reader whose load of the stamp sees `stamp` sees this
    /// record's words. `SeqCst`: the store is one of the rendezvous accesses
    /// of the module's § Ordering.
    ///
    /// The caller is the owning CPU, with interrupts off; the slot is empty or
    /// in the caller's own transit, so no other CPU writes it meanwhile: a
    /// claim needs a live stamp, and a take in transit an untaken one, which
    /// the owner's eviction has passed.
    fn publish(&self, queue: *mut u8, receiver: *mut ThreadControlBlock, stamp: u64)
    {
        debug_assert!(
            live(stamp),
            "RecvParkSlot::publish: a record's stamp is live"
        );
        debug_assert!(
            {
                let held = self.stamp.load(Relaxed);
                held == 0 || held & PARK_TRANSIT != 0
            },
            "RecvParkSlot::publish: the slot is empty or in the owner's transit"
        );
        self.queue.store(queue, Relaxed);
        self.receiver.store(receiver, Relaxed);
        self.stamp.store(stamp, SeqCst);
    }

    /// The slot's record as one read: its stamp with Acquire, then its queue
    /// and receiver words. The words are those of the record the stamp names
    /// only while the stamp stays: a reader acts on them only through a claim
    /// of the stamp it read, which fails once the stamp has moved, and never
    /// dereferences the receiver before such a claim succeeds.
    fn read(&self) -> ParkRecord
    {
        let stamp = self.stamp.load(Acquire);
        ParkRecord {
            stamp,
            queue: self.queue.load(Relaxed),
            receiver: self.receiver.load(Relaxed),
        }
    }

    /// [`Self::read`] for a scan by a call or a drain, after it published a
    /// queued caller or the endpoint's lost Receive right: the stamp load is
    /// `SeqCst`, the other side of the rendezvous [`Self::publish`] states.
    fn scan(&self) -> ParkRecord
    {
        let stamp = self.stamp.load(SeqCst);
        ParkRecord {
            stamp,
            queue: self.queue.load(Relaxed),
            receiver: self.receiver.load(Relaxed),
        }
    }

    /// The count of the record in transit the slot holds, taken or not, read
    /// `SeqCst`, or `None` when it holds none in transit.
    fn transit(&self) -> Option<u64>
    {
        let stamp = self.stamp.load(SeqCst);
        (stamp & PARK_TRANSIT != 0).then_some(stamp & !PARK_FLAGS)
    }

    /// Claim the live record `stamp`: empty the slot if it still holds that
    /// record. The winner owns the receiver's park episode; a loser changes
    /// nothing.
    fn claim(&self, stamp: u64) -> bool
    {
        live(stamp)
            && self
                .stamp
                .compare_exchange(stamp, 0, AcqRel, Acquire)
                .is_ok()
    }

    /// [`Self::claim`] by a claimant that holds no lock of the endpoint: the
    /// slot goes to `stamp | PARK_PINNING`, and the winner, once it has pinned
    /// the receiver, empties it with [`Self::end_pin`].
    fn claim_pinning(&self, stamp: u64) -> bool
    {
        live(stamp)
            && self
                .stamp
                .compare_exchange(stamp, stamp | PARK_PINNING, AcqRel, Acquire)
                .is_ok()
    }

    /// End the pinning claim of `stamp` this claimant won: empty the slot,
    /// with Release, so a removal that waited for the pin then sees it.
    fn end_pin(&self, stamp: u64)
    {
        debug_assert!(
            self.stamp.load(Relaxed) == stamp | PARK_PINNING,
            "RecvParkSlot::end_pin: the slot holds this claimant's pin"
        );
        self.stamp.store(0, Release);
    }

    /// Put the live record `stamp` in transit, if the slot still holds it: the
    /// owning CPU's eviction of a receiver of another endpoint. No claim takes
    /// a record in transit; a holder of its endpoint's lock takes it with
    /// [`Self::take_in_transit`].
    ///
    /// The caller is the owning CPU, with interrupts off.
    fn begin_transit(&self, stamp: u64) -> bool
    {
        live(stamp)
            && self
                .stamp
                .compare_exchange(stamp, stamp | PARK_TRANSIT, AcqRel, Acquire)
                .is_ok()
    }

    /// Mark the record in transit `stamp` (its live stamp with
    /// [`PARK_TRANSIT`]) taken once the owner has linked its receiver to the
    /// queue it names, so that no holder of that endpoint's lock takes the
    /// receiver from the slot as well. Release: a holder that reads the mark
    /// after the lock's next release sees the link.
    ///
    /// The caller is the owning CPU, with interrupts off, holding the lock of
    /// the endpoint the record names, which every taker holds too.
    fn mark_linked(&self, stamp: u64)
    {
        debug_assert!(
            self.stamp.load(Relaxed) == stamp,
            "RecvParkSlot::mark_linked: the slot holds this untaken transit"
        );
        self.stamp.store(stamp | PARK_TAKEN, Release);
    }

    /// Take the record in transit `stamp` (its live stamp with
    /// [`PARK_TRANSIT`]) if no other holder of its endpoint's lock took it:
    /// the winner owns the receiver's park episode, and the owner links no
    /// receiver for it.
    ///
    /// The caller holds the lock of the endpoint the record names.
    fn take_in_transit(&self, stamp: u64) -> bool
    {
        stamp & PARK_FLAGS == PARK_TRANSIT
            && live(stamp & !PARK_TRANSIT)
            && self
                .stamp
                .compare_exchange(stamp, stamp | PARK_TAKEN, AcqRel, Acquire)
                .is_ok()
    }
}

/// One read of a slot ([`RecvParkSlot::read`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct ParkRecord
{
    /// The stamp word.
    stamp: u64,
    /// The queue word as read after the stamp.
    queue: *mut u8,
    /// The receiver word as read after the stamp.
    receiver: *mut ThreadControlBlock,
}

impl ParkRecord
{
    /// Whether the read found a live record.
    fn is_live(&self) -> bool
    {
        live(self.stamp)
    }

    /// Whether the read found a record in transit that no lock holder took.
    fn untaken_transit(&self) -> bool
    {
        self.stamp & PARK_FLAGS == PARK_TRANSIT
    }

    /// Whether the read found a record a lock-free claimant is pinning.
    fn pinning(&self) -> bool
    {
        self.stamp & PARK_PINNING != 0
    }

    /// Whether the read's queue word is `queue`'s address.
    fn names(&self, queue: *const RecvQueue) -> bool
    {
        core::ptr::addr_eq(self.queue.cast_const(), queue)
    }
}

/// Where a receiver parking from this CPU goes ([`RecvParkTable::choose`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ParkChoice
{
    /// The endpoint's receive queue, under its lock: this CPU's slot for the
    /// endpoint holds a record, or the table is unbound.
    Queue,
    /// An empty slot.
    Slot
    {
        /// The slot's index.
        index: usize,
    },
    /// The table's oldest slot, which holds a record of another endpoint's
    /// receiver: the parker evicts it ([`RecvParkTable::evict`]) and then
    /// publishes into the slot.
    Evict
    {
        /// The slot's index.
        index: usize,
        /// The record's stamp.
        stamp: u64,
    },
}

/// One CPU's parked-receiver table: for up to [`RECV_PARK_SLOTS`] endpoints, a
/// receiver parked on the endpoint from this CPU, published without the
/// endpoint's lock. Held in the CPU's `PerCpuData`; written by its own parks
/// and claims, and claimed by any CPU (see the module's § Ordering).
pub struct RecvParkTable
{
    slots: [RecvParkSlot; RECV_PARK_SLOTS],
    /// The stamp of this CPU's last record. Written only by this CPU.
    last_stamp: AtomicU64,
    /// One past this CPU's index, or [`UNBOUND`]. Written once, by
    /// [`Self::bind`] before the CPU runs.
    cpu_end: usize,
}

impl RecvParkTable
{
    /// An empty table, unbound until [`Self::bind`] names its CPU: every park
    /// through it takes the receive queue, and no call finds a slot in it.
    /// The all-zero value.
    pub const fn new() -> Self
    {
        Self {
            slots: [const { RecvParkSlot::new() }; RECV_PARK_SLOTS],
            last_stamp: AtomicU64::new(0),
            cpu_end: UNBOUND,
        }
    }

    /// Bind the table to logical CPU `cpu`, whose hint in an endpoint's slot
    /// hints it then reads and writes. Runs once, at the CPU's per-CPU init,
    /// before any park or call on it.
    pub fn bind(&mut self, cpu: u32)
    {
        self.cpu_end = (cpu as usize).wrapping_add(1);
    }

    /// This table's CPU, or `None` while unbound.
    fn cpu(&self) -> Option<usize>
    {
        self.cpu_end.checked_sub(1)
    }

    /// Slot `index`, which is below [`RECV_PARK_SLOTS`]: a hint's two bits or
    /// a slot's position.
    fn slot(&self, index: usize) -> &RecvParkSlot
    {
        let [first, ..] = &self.slots;
        self.slots.get(index).unwrap_or(first)
    }

    /// The slot this CPU's hint in `hints` names, if the table is bound and
    /// `hints` holds a byte for its CPU.
    fn hinted(&self, hints: &[AtomicU8]) -> Option<usize>
    {
        hint_of(hints, self.cpu()?)
    }

    /// Where a receiver parking on `queue` from this CPU goes: the receive
    /// queue when this CPU's slot for it, the one its hint in `hints` names,
    /// holds a record; that slot when it names `queue` and is empty; else the
    /// first empty slot; else the slot recorded longest ago, evicted. A busy
    /// endpoint's slot is recorded again at each park, so it is never the
    /// oldest.
    ///
    /// The caller is this table's CPU, with interrupts off.
    pub fn choose(&self, queue: *const RecvQueue, hints: &[AtomicU8]) -> ParkChoice
    {
        let Some(hinted) = self.hinted(hints)
        else
        {
            return ParkChoice::Queue;
        };
        let rec = self.slot(hinted).read();
        if rec.names(queue)
        {
            return if rec.stamp == 0
            {
                ParkChoice::Slot { index: hinted }
            }
            else
            {
                ParkChoice::Queue
            };
        }
        if let Some(index) = self
            .slots
            .iter()
            .position(|slot| slot.stamp.load(Acquire) == 0)
        {
            return ParkChoice::Slot { index };
        }
        let (index, stamp) = self
            .slots
            .iter()
            .map(|slot| slot.stamp.load(Acquire))
            .enumerate()
            .min_by_key(|&(_, stamp)| stamp)
            .unwrap_or((0, 0));
        ParkChoice::Evict { index, stamp }
    }

    /// Put the record `stamp` of slot `index` in transit and return its queue
    /// word and receiver, or `None` when a claim emptied the slot first, which
    /// the parker then takes as an empty slot. The caller moves the receiver to
    /// the queue's endpoint ([`RecvQueue::link_evicted`]) and ends the transit
    /// by its publish into the slot.
    ///
    /// The caller is this table's CPU, with interrupts off.
    pub fn evict(&self, index: usize, stamp: u64) -> Option<(*mut u8, *mut ThreadControlBlock)>
    {
        let slot = self.slot(index);
        let rec = slot.read();
        slot.begin_transit(stamp)
            .then_some((rec.queue, rec.receiver))
    }

    /// Publish `receiver`, parking on the receive queue `queue` names, in
    /// slot `index`, pointing this CPU's hint in `hints` at the slot first
    /// when it names another, and return the record's stamp. `queue` is the queue's
    /// address, carrying the provenance of its endpoint's whole retype slot,
    /// which an eviction of the record turns back into the endpoint.
    ///
    /// # Safety
    /// The caller is this table's CPU, with interrupts off, and `receiver` is
    /// its running thread, parking; the slot is empty, or in this CPU's
    /// transit.
    pub unsafe fn publish(
        &self,
        index: usize,
        queue: *mut u8,
        hints: &[AtomicU8],
        receiver: *mut ThreadControlBlock,
    ) -> u64
    {
        if let Some(cpu) = self.cpu()
            && hint_of(hints, cpu) != Some(index)
            && let Some(byte) = hints.get(cpu / 4)
        {
            let shift = (cpu & 3).wrapping_mul(2);
            #[expect(clippy::cast_possible_truncation, reason = "a slot index is below 4")]
            let bits = (index as u8) << shift;
            // SeqCst: a rendezvous access (the module's § Ordering). The
            // closure always returns Some, so the update cannot fail.
            let _ = byte.try_update(SeqCst, SeqCst, |b| Some((b & !(3u8 << shift)) | bits));
        }
        let stamp = self.last_stamp.load(Relaxed).wrapping_add(1);
        self.last_stamp.store(stamp, Relaxed);
        let slot = self.slot(index);
        // SAFETY: receiver is the running thread (contract), whose slot
        // pointer only it writes until its record is published.
        unsafe { (*receiver).recv_park_slot = core::ptr::from_ref(slot) };
        slot.publish(queue, receiver, stamp);
        stamp
    }

    /// Withdraw this CPU's own record `stamp` from slot `index`: whether the
    /// parker won it back. A loss means a claimant won the receiver first and
    /// owns its episode.
    ///
    /// The caller is this table's CPU, with interrupts off.
    pub fn withdraw(&self, index: usize, stamp: u64) -> bool
    {
        self.slot(index).claim(stamp)
    }

    /// Claim the receiver this CPU's slot for `queue` holds, found through
    /// `hints`, without the endpoint's lock, and pin it for its wake; null
    /// when the slot holds none or another claimant won it.
    ///
    /// Between the claim and the slot's emptying the record is pinning
    /// ([`PARK_PINNING`]), and a removal under the endpoint's lock spins on it
    /// ([`RecvQueue::remove`]). That window is three accesses and no call: the
    /// claim's compare-and-swap, the store of the receiver's `wake_in_flight`,
    /// which the removal's caller then waits on, and the store that empties
    /// the slot. It takes no lock, and it runs with interrupts masked, which a
    /// debug build checks, so the spin is bounded by those two stores.
    ///
    /// # Safety
    /// The caller is this table's CPU, with interrupts masked.
    pub unsafe fn take_local(
        &self,
        queue: *const RecvQueue,
        hints: &[AtomicU8],
    ) -> *mut ThreadControlBlock
    {
        #[cfg(not(test))]
        debug_assert!(
            !crate::arch::current::interrupts::are_enabled(),
            "RecvParkTable::take_local: the pinning window runs with interrupts masked"
        );
        let Some(index) = self.hinted(hints)
        else
        {
            return core::ptr::null_mut();
        };
        let slot = self.slot(index);
        let rec = slot.read();
        if !rec.is_live() || !rec.names(queue) || !slot.claim_pinning(rec.stamp)
        {
            return core::ptr::null_mut();
        }
        // SAFETY: the claim won the receiver's episode; a published receiver
        // is a live TCB, whose dealloc first removes it under the endpoint's
        // lock and so waits out this pinning record.
        unsafe { (*rec.receiver).wake_in_flight.store(1, Release) };
        slot.end_pin(rec.stamp);
        rec.receiver
    }
}

/// An endpoint's receive queue: the receivers parked on it under its lock,
/// longest-waiting first, beside those published in the CPUs' slots
/// ([`RecvParkTable`]), which the methods that scan find through the
/// endpoint's slot hints (`EndpointState::hints`): for each CPU of the boot,
/// two bits naming the slot that CPU's table last took for this queue
/// ([`recv_park_hint_bytes`]). A CPU's slot that holds a live or transient
/// record for this queue is always the one its hint names: the parker points
/// the hint at a slot before it publishes there, and moves the hint only when
/// the slot it names does not name this queue.
///
/// Every method runs under the owning endpoint's `ep.lock` but
/// [`Self::wait_transits`]. The queue must not move while a thread is on it
/// or a slot names it.
pub struct RecvQueue
{
    waiting: WaitQueue,
}

impl RecvQueue
{
    /// An empty queue.
    pub const fn new() -> Self
    {
        Self {
            waiting: WaitQueue::new(),
        }
    }

    /// Whether no receiver is queued under the lock; a receiver may still be
    /// published in a slot.
    pub fn is_empty(&self) -> bool
    {
        self.waiting.is_empty()
    }

    /// The longest-waiting queued receiver, or null when none is queued.
    ///
    /// # Safety
    /// The endpoint's lock is held.
    pub unsafe fn head(&self) -> *mut ThreadControlBlock
    {
        // SAFETY: forwarded caller contract.
        unsafe { self.waiting.head() }
    }

    /// Append `tcb`, a receiver parking under the lock or one an eviction
    /// moves here, and clear its slot pointer: a queued receiver is in no
    /// slot.
    ///
    /// # Safety
    /// `tcb` is a valid TCB on no wait queue and in no live slot; the
    /// endpoint's lock is held.
    pub unsafe fn push(&mut self, tcb: *mut ThreadControlBlock)
    {
        // SAFETY: forwarded caller contract.
        unsafe { self.waiting.push(tcb) };
        // SAFETY: tcb is valid (contract); its slot pointer is written by
        // itself before a publish, and otherwise under the lock of the
        // endpoint it is parked on, which is held.
        unsafe { (*tcb).recv_park_slot = core::ptr::null() };
    }

    /// Remove and return the longest-waiting queued receiver, or null when
    /// none is queued.
    ///
    /// # Safety
    /// The endpoint's lock is held.
    pub unsafe fn pop(&mut self) -> *mut ThreadControlBlock
    {
        // SAFETY: forwarded caller contract.
        unsafe { self.waiting.pop() }
    }

    /// Claim `tcb` for its removal, a cancel's, an expiry's, or its dealloc's:
    /// unlink it if it is queued, or claim its slot's record, live or in an
    /// untaken transit, if the slot still holds one naming this queue.
    /// Returns whether the claim was won; a loss means another claimant owns
    /// the episode. A record a lock-free claimant is pinning is waited out
    /// first, a wait of two stores with interrupts off that takes no lock, so
    /// the loser sees the pin its dealloc's gate then waits on.
    ///
    /// # Safety
    /// `tcb` is a valid TCB whose park binding names this queue's endpoint,
    /// read under its `sched_lock`, which the caller holds with the endpoint's
    /// lock.
    pub unsafe fn remove(&mut self, tcb: *mut ThreadControlBlock) -> bool
    {
        // SAFETY: tcb is valid (contract); its slot pointer is written by tcb
        // itself before its publish, which precedes the binding read under its
        // sched_lock, and otherwise under the held endpoint lock.
        let slot = unsafe { (*tcb).recv_park_slot };
        // SAFETY: a non-null slot pointer is a slot of a CPU's table, in the
        // per-CPU slab, which is never freed.
        let Some(slot) = (unsafe { slot.as_ref() })
        else
        {
            // SAFETY: forwarded caller contract.
            return unsafe { self.waiting.remove(tcb) };
        };
        let queue = core::ptr::from_ref(self);
        loop
        {
            let rec = slot.read();
            if !core::ptr::eq(rec.receiver, tcb) || !rec.names(queue)
            {
                return false;
            }
            if rec.is_live()
            {
                if slot.claim(rec.stamp)
                {
                    return true;
                }
            }
            else if rec.untaken_transit()
            {
                if slot.take_in_transit(rec.stamp)
                {
                    return true;
                }
            }
            else if rec.pinning()
            {
                core::hint::spin_loop();
            }
            else
            {
                return false;
            }
        }
    }

    /// Claim a receiver published in a slot for this queue, live or in an
    /// untaken transit, scanning the hinted slot of each of the first `cpus`
    /// CPUs' tables (`table_of`) through `hints` with `SeqCst` loads, in
    /// index order; null when none holds one. The winner owns the receiver's
    /// episode.
    ///
    /// # Safety
    /// The endpoint's lock is held; `hints` are its slot hints.
    pub unsafe fn claim_parked<'t>(
        &self,
        hints: &[AtomicU8],
        cpus: usize,
        table_of: impl Fn(usize) -> &'t RecvParkTable,
    ) -> *mut ThreadControlBlock
    {
        // SAFETY: as this function's contract.
        unsafe { self.claim_where(hints, cpus, table_of, |_| true) }
    }

    /// [`Self::claim_parked`] with the CPUs `node_of` places on node `near`
    /// scanned first, in index order, then every other CPU in index order:
    /// each of the first `cpus` CPUs is scanned once. A call on a machine of
    /// more than one NUMA node passes its own CPU's node, so it takes a
    /// receiver of its node when one is parked there.
    ///
    /// # Safety
    /// As [`Self::claim_parked`].
    pub unsafe fn claim_parked_near<'t>(
        &self,
        hints: &[AtomicU8],
        cpus: usize,
        table_of: impl Fn(usize) -> &'t RecvParkTable,
        near: u32,
        node_of: impl Fn(usize) -> Option<u32>,
    ) -> *mut ThreadControlBlock
    {
        let on_near = |cpu| node_of(cpu) == Some(near);
        // SAFETY: as this function's contract.
        let got = unsafe { self.claim_where(hints, cpus, &table_of, on_near) };
        if !got.is_null()
        {
            return got;
        }
        // SAFETY: as this function's contract.
        unsafe { self.claim_where(hints, cpus, &table_of, |cpu| !on_near(cpu)) }
    }

    /// The scan of [`Self::claim_parked`] over the CPUs `keep` admits, in
    /// index order.
    ///
    /// # Safety
    /// As [`Self::claim_parked`].
    unsafe fn claim_where<'t>(
        &self,
        hints: &[AtomicU8],
        cpus: usize,
        table_of: impl Fn(usize) -> &'t RecvParkTable,
        keep: impl Fn(usize) -> bool,
    ) -> *mut ThreadControlBlock
    {
        let queue = core::ptr::from_ref(self);
        for cpu in 0..cpus
        {
            if !keep(cpu)
            {
                continue;
            }
            let Some(index) = hint_of(hints, cpu)
            else
            {
                break;
            };
            let slot = table_of(cpu).slot(index);
            loop
            {
                let rec = slot.scan();
                if !rec.names(queue)
                {
                    break;
                }
                if rec.is_live()
                {
                    if slot.claim(rec.stamp)
                    {
                        return rec.receiver;
                    }
                }
                else if rec.untaken_transit()
                {
                    if slot.take_in_transit(rec.stamp)
                    {
                        return rec.receiver;
                    }
                }
                else
                {
                    break;
                }
            }
        }
        core::ptr::null_mut()
    }

    /// Whether a slot of the first `cpus` CPUs' tables holds a receiver
    /// [`Self::claim_parked`] would claim.
    ///
    /// # Safety
    /// As [`Self::claim_parked`].
    pub unsafe fn has_parked<'t>(
        &self,
        hints: &[AtomicU8],
        cpus: usize,
        table_of: impl Fn(usize) -> &'t RecvParkTable,
    ) -> bool
    {
        let queue = core::ptr::from_ref(self);
        (0..cpus).any(|cpu| {
            hint_of(hints, cpu).is_some_and(|index| {
                let rec = table_of(cpu).slot(index).scan();
                rec.names(queue) && (rec.is_live() || rec.untaken_transit())
            })
        })
    }

    /// Link `receiver`, of the record `stamp` that `table`'s CPU put in
    /// transit in slot `index` ([`RecvParkTable::evict`]), at the tail of this
    /// queue, unless a holder of the lock took the record first; returns
    /// whether it linked it. A linked record is marked taken, so no lock
    /// holder takes its receiver from the slot as well; the record stays in
    /// transit until the CPU's publish.
    ///
    /// `send` is the endpoint's send queue, which is empty when an untaken
    /// transit is linked, as a debug build checks: a call that queued after
    /// the receiver's publish took the record in its scan, and one queued
    /// before it made the receiver withdraw its record
    /// (core/kernel/docs/ipc-internals.md § Wait Queues). A record a lock
    /// holder took is not linked, and calls that found no receiver since that
    /// take may be queued.
    ///
    /// # Safety
    /// The caller is `table`'s CPU, with interrupts off, and holds the lock of
    /// this queue's endpoint; the record names this queue.
    pub unsafe fn link_evicted(
        &mut self,
        table: &RecvParkTable,
        index: usize,
        stamp: u64,
        receiver: *mut ThreadControlBlock,
        send: &WaitQueue,
    ) -> bool
    {
        let held = table.slot(index).stamp.load(Acquire);
        if held != stamp | PARK_TRANSIT
        {
            debug_assert!(
                held == stamp | PARK_TRANSIT | PARK_TAKEN,
                "RecvQueue::link_evicted: the record is in this CPU's transit"
            );
            return false;
        }
        debug_assert!(
            send.is_empty(),
            "RecvQueue::link_evicted: an untaken transit is linked beside a queued caller"
        );
        // SAFETY: the untaken transit keeps receiver parked and unclaimed, on
        // no queue; the lock is held (contract).
        unsafe { self.push(receiver) };
        table.slot(index).mark_linked(stamp | PARK_TRANSIT);
        true
    }

    /// Wait until the slot each of the first `cpus` CPUs' hints names for
    /// this queue no longer holds the record in transit it held at the first
    /// read: such a transit's owner may be moving a receiver here, and reaches
    /// the endpoint until its publish ends the transit. Run by the drain once
    /// it holds no lock, so the endpoint's dealloc frees nothing an evicting
    /// CPU still reaches. The wait reads the stamp alone, whose `SeqCst`
    /// publish orders the owner's last access before the free; a transit of
    /// another queue's record is waited out too, since the queue word, which
    /// carries no such ordering, may already be the publish's. Each wait is one
    /// evicting CPU's section with interrupts off, a wait for an endpoint's
    /// lock and a link.
    pub fn wait_transits<'t>(
        hints: &[AtomicU8],
        cpus: usize,
        table_of: impl Fn(usize) -> &'t RecvParkTable,
    )
    {
        for cpu in 0..cpus
        {
            let Some(index) = hint_of(hints, cpu)
            else
            {
                break;
            };
            let slot = table_of(cpu).slot(index);
            if let Some(count) = slot.transit()
            {
                while slot.transit() == Some(count)
                {
                    core::hint::spin_loop();
                }
            }
        }
    }
}

#[cfg(test)]
mod model;

#[cfg(kani)]
mod proofs
{
    use core::sync::atomic::Ordering::Relaxed;

    use super::{PARK_PINNING, PARK_TAKEN, PARK_TRANSIT, RecvParkSlot, live};

    /// A slot whose stamp word holds any value, and that value.
    fn any_slot() -> (RecvParkSlot, u64)
    {
        let slot = RecvParkSlot::new();
        let held: u64 = kani::any();
        slot.stamp.store(held, Relaxed);
        (slot, held)
    }

    /// A claim wins only on the live record it names, and empties the slot;
    /// every other claim, of an empty slot, of a transient record, or of a
    /// stamp the slot no longer holds, changes nothing.
    #[kani::proof]
    fn a_claim_empties_only_the_live_record_it_names()
    {
        let (slot, held) = any_slot();
        let stamp: u64 = kani::any();
        let won = slot.claim(stamp);
        let after = slot.stamp.load(Relaxed);
        assert_eq!(won, live(held) && held == stamp);
        assert_eq!(after, if won { 0 } else { held });
    }

    /// The same of a transit's start, which leaves the record's stamp with
    /// the transit bit set, so that no claim then takes it.
    #[kani::proof]
    fn a_transit_takes_only_the_live_record_it_names_from_every_claim()
    {
        let (slot, held) = any_slot();
        let stamp: u64 = kani::any();
        let won = slot.begin_transit(stamp);
        let after = slot.stamp.load(Relaxed);
        assert_eq!(won, live(held) && held == stamp);
        assert_eq!(after, if won { held | PARK_TRANSIT } else { held });
        let any: u64 = kani::any();
        assert!(!(won && (slot.claim(any) || slot.claim_pinning(any))));
    }

    /// A lock holder's take of a record in transit wins only an untaken
    /// transit of a live stamp, once, and leaves it taken, which no claim
    /// and no second take wins.
    #[kani::proof]
    fn a_take_in_transit_wins_an_untaken_transit_once()
    {
        let (slot, held) = any_slot();
        let stamp: u64 = kani::any();
        let won = slot.take_in_transit(stamp);
        let after = slot.stamp.load(Relaxed);
        let untaken = held & (PARK_TRANSIT | PARK_TAKEN | PARK_PINNING) == PARK_TRANSIT
            && live(held & !PARK_TRANSIT);
        assert_eq!(won, untaken && held == stamp);
        assert_eq!(after, if won { held | PARK_TAKEN } else { held });
        let any: u64 = kani::any();
        assert!(!(won && (slot.take_in_transit(any) || slot.claim(any))));
    }

    /// A pinning claim wins only the live record it names; until its end,
    /// no claim, transit or take wins the slot, and its end empties it.
    #[kani::proof]
    fn a_pinning_claim_holds_the_slot_until_its_end()
    {
        let (slot, held) = any_slot();
        let stamp: u64 = kani::any();
        let won = slot.claim_pinning(stamp);
        assert_eq!(won, live(held) && held == stamp);
        if won
        {
            assert_eq!(slot.stamp.load(Relaxed), held | PARK_PINNING);
            let any: u64 = kani::any();
            assert!(!slot.claim(any) && !slot.begin_transit(any) && !slot.take_in_transit(any));
            slot.end_pin(stamp);
            assert_eq!(slot.stamp.load(Relaxed), 0);
        }
        else
        {
            assert_eq!(slot.stamp.load(Relaxed), held);
        }
    }

    /// A record published into an empty slot, or over the owner's own
    /// transit, is read back whole and is claimed by its own stamp alone.
    #[kani::proof]
    fn a_published_record_is_claimed_by_its_own_stamp_alone()
    {
        let (slot, held) = any_slot();
        kani::assume(held == 0 || held & PARK_TRANSIT != 0);
        let stamp: u64 = kani::any();
        kani::assume(live(stamp));
        let queue = core::ptr::without_provenance_mut(64);
        let receiver = core::ptr::without_provenance_mut(128);
        slot.publish(queue, receiver, stamp);
        let rec = slot.read();
        assert!(rec.is_live() && rec.stamp & PARK_TRANSIT == 0 && !rec.pinning());
        assert_eq!(
            (rec.stamp, rec.queue, rec.receiver),
            (stamp, queue, receiver)
        );
        let other: u64 = kani::any();
        kani::assume(other != stamp);
        assert!(!slot.claim(other));
        assert!(slot.claim(stamp));
    }
}

#[cfg(test)]
mod tests
{
    use core::sync::atomic::AtomicU8;

    use super::{ParkChoice, RecvParkTable, RecvQueue, WaitQueue, recv_park_hint_bytes};
    use crate::sched::MAX_CPUS;
    use crate::sched::thread::ThreadControlBlock;

    /// The first CPU index of a fixture's tables, for each test that runs at
    /// several: CPUs 0 up, which share a hint byte; CPUs 3 up, across the
    /// edge between two bytes; and the last CPU indices a boot can have.
    fn bases(tables: u32) -> [u32; 3]
    {
        let last = u32::try_from(MAX_CPUS).expect("MAX_CPUS fits a u32") - tables;
        [0, 3, last]
    }

    /// The TCBs, receive queues, their endpoints' slot hints, and tables of
    /// one test, used only on the test's thread, so every operation runs as
    /// under the endpoint lock and on the table's CPU. Each TCB is a heap
    /// allocation, and the queues and tables are held in vectors that are
    /// never resized, so none moves; all are freed only when the fixture
    /// drops. Table `i` is bound to CPU `base + i`, and each queue's hints are
    /// sized for a boot whose last CPU is the last table's.
    struct Fixture
    {
        tcbs: Vec<*mut ThreadControlBlock>,
        queues: Vec<RecvQueue>,
        /// The send queue of each receive queue's endpoint.
        sends: Vec<WaitQueue>,
        hints: Vec<Vec<AtomicU8>>,
        tables: Vec<RecvParkTable>,
        base: usize,
    }

    impl Fixture
    {
        fn new(tcbs: usize, queues: usize, tables: u32, base: u32) -> Self
        {
            let cpu_count = (base + tables) as usize;
            Self {
                tcbs: (0..tcbs)
                    .map(|_| {
                        // SAFETY: an all-zero TCB is a valid inert value for
                        // queue-link tests (no link, tag or slot pointer).
                        Box::into_raw(Box::new(unsafe {
                            core::mem::zeroed::<ThreadControlBlock>()
                        }))
                    })
                    .collect(),
                queues: (0..queues).map(|_| RecvQueue::new()).collect(),
                sends: (0..queues).map(|_| WaitQueue::new()).collect(),
                hints: (0..queues)
                    .map(|_| {
                        (0..recv_park_hint_bytes(cpu_count))
                            .map(|_| AtomicU8::new(0))
                            .collect()
                    })
                    .collect(),
                tables: (0..tables)
                    .map(|i| {
                        let mut table = RecvParkTable::new();
                        table.bind(base + i);
                        table
                    })
                    .collect(),
                base: base as usize,
            }
        }

        fn key(&self, q: usize) -> *mut u8
        {
            core::ptr::from_ref(&self.queues[q]).cast_mut().cast::<u8>()
        }

        fn index_of(&self, p: *mut ThreadControlBlock) -> Option<usize>
        {
            (!p.is_null()).then(|| {
                self.tcbs
                    .iter()
                    .position(|&t| t == p)
                    .expect("a claimed receiver is a fixture TCB")
            })
        }

        /// Park TCB `t` on queue `q` from the CPU of table `cpu` as
        /// `endpoint_recv` does with no caller queued, and return where it
        /// went.
        fn park(&mut self, q: usize, t: usize, cpu: usize) -> ParkChoice
        {
            let tcb = self.tcbs[t];
            let queue = core::ptr::from_ref(&self.queues[q]);
            let choice = self.tables[cpu].choose(queue, &self.hints[q]);
            let index = match choice
            {
                ParkChoice::Queue =>
                {
                    // SAFETY: tcb is a live fixture TCB on no queue.
                    unsafe { self.queues[q].push(tcb) };
                    return choice;
                }
                ParkChoice::Slot { index } => index,
                ParkChoice::Evict { index, stamp } =>
                {
                    if let Some((key, evicted)) = self.tables[cpu].evict(index, stamp)
                    {
                        let q2 = (0..self.queues.len())
                            .find(|&i| self.key(i) == key)
                            .expect("an evicted record names a fixture queue");
                        // SAFETY: the record is this table's transit, naming q2.
                        let linked = unsafe {
                            self.queues[q2].link_evicted(
                                &self.tables[cpu],
                                index,
                                stamp,
                                evicted,
                                &self.sends[q2],
                            )
                        };
                        assert!(linked);
                    }
                    index
                }
            };
            let key = self.key(q);
            // SAFETY: tcb is a live fixture TCB, parking; the slot is empty or
            // in this table's transit.
            unsafe { self.tables[cpu].publish(index, key, &self.hints[q], tcb) };
            choice
        }

        /// The local claim of a call on `q` from table `cpu`'s CPU.
        fn local(&self, q: usize, cpu: usize) -> Option<usize>
        {
            let queue = core::ptr::from_ref(&self.queues[q]);
            // SAFETY: the test's thread stands for the table's CPU.
            let got = unsafe { self.tables[cpu].take_local(queue, &self.hints[q]) };
            if !got.is_null()
            {
                // SAFETY: got is a fixture TCB.
                let pin = unsafe { &(*got).wake_in_flight };
                assert_eq!(pin.load(core::sync::atomic::Ordering::Relaxed), 1);
            }
            self.index_of(got)
        }

        /// The locked call's claim on `q` of a receiver in any table's slot.
        fn claim(&self, q: usize) -> Option<usize>
        {
            let cpus = self.base + self.tables.len();
            // SAFETY: the test's thread stands for the lock holder.
            let got =
                unsafe { self.queues[q].claim_parked(&self.hints[q], cpus, |c| self.table(c)) };
            self.index_of(got)
        }

        /// The locked call's claim on `q` from a CPU of node `near`, table
        /// `i`'s CPU on node `nodes[i]`, a CPU below the base on none;
        /// `visits` counts each CPU's table reads.
        fn claim_near(
            &self,
            q: usize,
            near: u32,
            nodes: &[u32],
            visits: &core::cell::RefCell<Vec<u32>>,
        ) -> Option<usize>
        {
            let cpus = self.base + self.tables.len();
            let table_of = |c: usize| {
                visits.borrow_mut()[c] += 1;
                self.table(c)
            };
            let node_of = |c: usize| c.checked_sub(self.base).and_then(|i| nodes.get(i)).copied();
            // SAFETY: as for claim.
            let got = unsafe {
                self.queues[q].claim_parked_near(&self.hints[q], cpus, table_of, near, node_of)
            };
            self.index_of(got)
        }

        fn has_parked(&self, q: usize) -> bool
        {
            let cpus = self.base + self.tables.len();
            // SAFETY: as for claim.
            unsafe { self.queues[q].has_parked(&self.hints[q], cpus, |c| self.table(c)) }
        }

        /// The table of CPU `cpu`: a fixture table, or an unbound one for a
        /// CPU below the fixture's base.
        fn table(&self, cpu: usize) -> &RecvParkTable
        {
            static UNBOUND: RecvParkTable = RecvParkTable::new();
            cpu.checked_sub(self.base)
                .and_then(|i| self.tables.get(i))
                .unwrap_or(&UNBOUND)
        }

        fn pop(&mut self, q: usize) -> Option<usize>
        {
            // SAFETY: as for claim.
            let got = unsafe { self.queues[q].pop() };
            self.index_of(got)
        }

        fn remove(&mut self, q: usize, t: usize) -> bool
        {
            let tcb = self.tcbs[t];
            // SAFETY: tcb is a live fixture TCB parked on q.
            unsafe { self.queues[q].remove(tcb) }
        }

        fn hint(&self, q: usize, cpu: usize) -> Option<usize>
        {
            super::hint_of(&self.hints[q], self.base + cpu)
        }

        /// Queue TCB `t` as a caller on the send queue of `q`'s endpoint, as
        /// a call that finds no receiver does.
        fn queue_caller(&mut self, q: usize, t: usize)
        {
            let tcb = self.tcbs[t];
            // SAFETY: tcb is a live fixture TCB on no queue.
            unsafe { self.sends[q].push(tcb) };
        }

        /// The eviction's link of TCB `t`, the receiver of the record
        /// `stamp` that table `cpu` put in transit in slot `index`, to `q`.
        fn link_evicted(&mut self, q: usize, cpu: usize, index: usize, stamp: u64, t: usize)
        -> bool
        {
            let tcb = self.tcbs[t];
            // SAFETY: the test's thread stands for the table's CPU, holding
            // the lock of q's endpoint; the record names q.
            unsafe {
                self.queues[q].link_evicted(&self.tables[cpu], index, stamp, tcb, &self.sends[q])
            }
        }
    }

    impl Drop for Fixture
    {
        fn drop(&mut self)
        {
            for q in 0..self.queues.len()
            {
                while self.pop(q).is_some()
                {}
                // SAFETY: the test's thread stands for the lock holder.
                while !unsafe { self.sends[q].pop() }.is_null()
                {}
            }
            for &tcb in &self.tcbs
            {
                // SAFETY: each TCB came from Box::into_raw and is on no queue.
                drop(unsafe { Box::from_raw(tcb) });
            }
        }
    }

    #[test]
    fn a_park_goes_to_its_cpus_slot_and_a_call_from_that_cpu_takes_it()
    {
        for base in bases(2)
        {
            let mut f = Fixture::new(1, 1, 2, base);
            assert!(matches!(f.park(0, 0, 0), ParkChoice::Slot { .. }));
            assert!(f.queues[0].is_empty());
            assert_eq!(f.local(0, 1), None, "base {base}");
            assert_eq!(f.local(0, 0), Some(0), "base {base}");
            assert_eq!(f.local(0, 0), None, "base {base}");
            assert_eq!(f.claim(0), None, "base {base}");
        }
    }

    #[test]
    fn a_second_park_from_a_cpu_whose_slot_holds_the_endpoints_receiver_queues()
    {
        let mut f = Fixture::new(3, 1, 1, 0);
        f.park(0, 0, 0);
        assert_eq!(f.park(0, 1, 0), ParkChoice::Queue);
        assert_eq!(f.park(0, 2, 0), ParkChoice::Queue);
        assert_eq!(f.local(0, 0), Some(0));
        assert_eq!(f.pop(0), Some(1));
        assert!(matches!(f.park(0, 0, 0), ParkChoice::Slot { .. }));
        assert_eq!(f.pop(0), Some(2));
    }

    #[test]
    fn a_locked_call_claims_a_receiver_in_any_cpus_slot_through_the_hints()
    {
        for base in bases(3)
        {
            let mut f = Fixture::new(2, 2, 3, base);
            f.park(1, 1, 0);
            f.park(0, 0, 2);
            assert!(f.has_parked(0) && f.has_parked(1), "base {base}");
            assert_eq!(f.claim(0), Some(0), "base {base}");
            assert!(!f.has_parked(0), "base {base}");
            assert_eq!(f.claim(0), None, "base {base}");
            assert_eq!(f.claim(1), Some(1), "base {base}");
        }
    }

    #[test]
    fn a_near_claim_takes_its_nodes_receiver_before_a_lower_cpus_of_another_node()
    {
        for base in bases(4)
        {
            let mut f = Fixture::new(3, 1, 4, base);
            let nodes = [1, 0, 1, 0];
            let visits = core::cell::RefCell::new(vec![0; f.base + 4]);
            f.park(0, 0, 0);
            f.park(0, 1, 3);
            f.park(0, 2, 1);
            // Node 0's CPUs in index order (table 1, then 3), then node 1's.
            assert_eq!(f.claim_near(0, 0, &nodes, &visits), Some(2), "base {base}");
            assert_eq!(f.claim_near(0, 0, &nodes, &visits), Some(1), "base {base}");
            assert_eq!(f.claim_near(0, 0, &nodes, &visits), Some(0), "base {base}");
            assert_eq!(f.claim_near(0, 0, &nodes, &visits), None, "base {base}");
            // From node 1, its own receiver first though a node-0 CPU is lower.
            f.park(0, 0, 2);
            f.park(0, 1, 1);
            assert_eq!(f.claim_near(0, 1, &nodes, &visits), Some(0), "base {base}");
            assert_eq!(f.claim_near(0, 1, &nodes, &visits), Some(1), "base {base}");
        }
    }

    #[test]
    fn a_near_claim_scans_every_cpu_once_its_nodes_first()
    {
        for base in bases(4)
        {
            let f = Fixture::new(0, 1, 4, base);
            let visits = core::cell::RefCell::new(vec![0; f.base + 4]);
            assert_eq!(
                f.claim_near(0, 0, &[1, 0, 1, 0], &visits),
                None,
                "base {base}"
            );
            // A CPU below the fixture's base is on no node and is scanned in
            // the second pass, as every CPU of another node.
            assert!(visits.borrow().iter().all(|&n| n == 1), "base {base}");
        }
    }

    #[test]
    fn a_near_claim_finds_a_receiver_on_another_node_when_its_own_holds_none()
    {
        for base in bases(4)
        {
            let mut f = Fixture::new(1, 1, 4, base);
            let visits = core::cell::RefCell::new(vec![0; f.base + 4]);
            f.park(0, 0, 3);
            assert_eq!(
                f.claim_near(0, 0, &[0, 0, 0, 1], &visits),
                Some(0),
                "base {base}"
            );
            assert!(!f.has_parked(0), "base {base}");
        }
    }

    #[test]
    fn a_plain_claim_scans_in_index_order()
    {
        for base in bases(3)
        {
            let mut f = Fixture::new(2, 1, 3, base);
            f.park(0, 0, 2);
            f.park(0, 1, 0);
            assert_eq!(f.claim(0), Some(1), "base {base}");
            assert_eq!(f.claim(0), Some(0), "base {base}");
        }
    }

    #[test]
    fn a_full_table_evicts_its_oldest_record_to_that_endpoints_queue()
    {
        let mut f = Fixture::new(5, 5, 1, 0);
        for q in 0..4
        {
            assert!(matches!(f.park(q, q, 0), ParkChoice::Slot { .. }));
        }
        let index = f.hint(0, 0);
        assert_eq!(
            f.park(4, 4, 0),
            ParkChoice::Evict {
                index: index.unwrap(),
                stamp: 1
            }
        );
        assert_eq!(f.hint(4, 0), index);
        assert_eq!(f.local(0, 0), None);
        assert_eq!(f.claim(0), None);
        assert_eq!(f.pop(0), Some(0));
        assert_eq!(f.local(4, 0), Some(4));
        for q in 1..4
        {
            assert_eq!(f.local(q, 0), Some(q));
        }
    }

    #[test]
    fn a_busy_endpoint_keeps_its_slot_while_idle_ones_are_evicted()
    {
        let mut f = Fixture::new(6, 6, 1, 0);
        for q in 0..4
        {
            f.park(q, q, 0);
        }
        // Endpoint 0 serves a call and parks again: its record is the newest.
        assert_eq!(f.local(0, 0), Some(0));
        f.park(0, 0, 0);
        f.park(4, 4, 0);
        assert_eq!(f.pop(1), Some(1));
        f.park(5, 5, 0);
        assert_eq!(f.pop(2), Some(2));
        assert_eq!(f.local(0, 0), Some(0));
    }

    #[test]
    fn a_removal_claims_a_published_receiver_once()
    {
        let mut f = Fixture::new(2, 1, 1, 0);
        f.park(0, 0, 0);
        f.park(0, 1, 0);
        assert!(f.remove(0, 0));
        assert!(!f.remove(0, 0));
        assert_eq!(f.local(0, 0), None);
        assert!(f.remove(0, 1));
        assert!(!f.remove(0, 1));
        assert!(f.queues[0].is_empty());
    }

    #[test]
    fn a_removal_after_a_call_won_the_receiver_loses()
    {
        let mut f = Fixture::new(2, 1, 2, 0);
        f.park(0, 0, 0);
        assert_eq!(f.claim(0), Some(0));
        assert!(!f.remove(0, 0));
        // The slot, emptied, takes the next park on the endpoint, whose
        // record the stale removal does not name.
        f.park(0, 1, 0);
        assert!(!f.remove(0, 0));
        assert_eq!(f.local(0, 0), Some(1));
    }

    #[test]
    fn a_lock_holder_takes_a_record_in_transit_and_the_eviction_links_nothing()
    {
        let mut f = Fixture::new(2, 2, 1, 0);
        f.park(0, 0, 0);
        let index = f.hint(0, 0).unwrap();
        let (key, evicted) = f.tables[0].evict(index, 1).expect("the record is live");
        assert_eq!((key, evicted), (f.key(0), f.tcbs[0]));
        assert!(f.has_parked(0));
        assert_eq!(f.local(0, 0), None);
        assert!(f.remove(0, 0));
        assert!(!f.has_parked(0));
        assert_eq!(f.claim(0), None);
        assert_eq!(evicted, f.tcbs[0]);
        assert!(!f.link_evicted(0, 0, index, 1, 0));
        assert!(f.queues[0].is_empty());
        // The parker's publish ends the transit.
        let key1 = f.key(1);
        // SAFETY: tcb 1 is a fixture TCB, parking; the slot is this table's
        // transit.
        unsafe { f.tables[0].publish(index, key1, &f.hints[1], f.tcbs[1]) };
        assert_eq!(f.local(1, 0), Some(1));
    }

    #[test]
    fn a_call_takes_a_record_in_transit_before_the_eviction_links_it()
    {
        let mut f = Fixture::new(1, 1, 1, 0);
        f.park(0, 0, 0);
        let index = f.hint(0, 0).unwrap();
        assert!(f.tables[0].evict(index, 1).is_some());
        assert_eq!(f.claim(0), Some(0));
        assert!(!f.link_evicted(0, 0, index, 1, 0));
    }

    #[test]
    fn an_eviction_links_nothing_beside_a_caller_queued_after_a_lock_holder_took_its_record()
    {
        let mut f = Fixture::new(2, 1, 1, 0);
        f.park(0, 0, 0);
        let index = f.hint(0, 0).unwrap();
        assert!(f.tables[0].evict(index, 1).is_some());
        // Before the evicting CPU takes the endpoint's lock, one call under it
        // takes the receiver in transit, and the next finds no receiver and
        // queues as a sender.
        assert_eq!(f.claim(0), Some(0));
        assert_eq!(f.claim(0), None);
        f.queue_caller(0, 1);
        assert!(!f.link_evicted(0, 0, index, 1, 0));
        assert!(f.queues[0].is_empty());
    }

    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "an untaken transit is linked beside a queued caller")]
    fn a_debug_build_refuses_an_untaken_transit_linked_beside_a_queued_caller()
    {
        let mut f = Fixture::new(2, 1, 1, 0);
        f.park(0, 0, 0);
        let index = f.hint(0, 0).unwrap();
        assert!(f.tables[0].evict(index, 1).is_some());
        f.queue_caller(0, 1);
        let _ = f.link_evicted(0, 0, index, 1, 0);
    }

    #[test]
    fn an_untaken_transit_is_linked_and_then_removed_from_the_queue()
    {
        let mut f = Fixture::new(1, 1, 1, 0);
        f.park(0, 0, 0);
        let index = f.hint(0, 0).unwrap();
        assert!(f.tables[0].evict(index, 1).is_some());
        assert!(f.link_evicted(0, 0, index, 1, 0));
        assert!(f.remove(0, 0));
        assert!(f.queues[0].is_empty());
    }

    #[test]
    fn a_withdrawn_record_is_claimed_by_no_call()
    {
        let mut f = Fixture::new(1, 1, 1, 0);
        f.park(0, 0, 0);
        let index = f.hint(0, 0).unwrap();
        assert!(f.tables[0].withdraw(index, 1));
        assert!(!f.tables[0].withdraw(index, 1));
        assert_eq!(f.local(0, 0), None);
        assert_eq!(f.claim(0), None);
        assert!(!f.remove(0, 0));
    }

    #[test]
    fn cpus_sharing_a_hint_byte_keep_their_own_hints()
    {
        for base in bases(4)
        {
            let mut f = Fixture::new(8, 2, 4, base);
            // Each CPU fills a different number of slots with endpoint 1
            // first, so endpoint 0 lands in a different slot on each.
            for cpu in 0..4
            {
                if cpu > 0
                {
                    f.park(1, 4 + cpu, cpu);
                }
                f.park(0, cpu, cpu);
            }
            for cpu in 0..4
            {
                assert_eq!(f.hint(0, cpu), Some(usize::from(cpu > 0)), "base {base}");
                assert_eq!(f.local(0, cpu), Some(cpu), "base {base}");
            }
        }
    }

    #[test]
    fn the_hints_hold_a_byte_for_every_cpu_of_the_boot()
    {
        for cpu_count in [1, 3, 4, 5, 8, 9, MAX_CPUS]
        {
            assert_eq!(recv_park_hint_bytes(cpu_count), cpu_count.div_ceil(4));
            assert!(recv_park_hint_bytes(cpu_count) * 4 >= cpu_count);
        }
    }

    #[test]
    fn an_unbound_table_parks_on_the_queue_and_finds_no_slot()
    {
        let mut f = Fixture::new(1, 1, 1, 0);
        // The per-CPU slab holds a zeroed table until its CPU binds it.
        // SAFETY: the table is plain atomics and integers; all zero is a
        // valid value.
        let zeroed: RecvParkTable = unsafe { core::mem::zeroed() };
        f.tables[0] = zeroed;
        assert_eq!(f.park(0, 0, 0), ParkChoice::Queue);
        assert_eq!(f.local(0, 0), None);
        assert_eq!(f.pop(0), Some(0));
    }

    #[test]
    fn a_drain_waits_out_no_transit_once_every_record_is_claimed()
    {
        let mut f = Fixture::new(2, 2, 2, 0);
        f.park(0, 0, 0);
        f.park(0, 1, 1);
        while f.claim(0).is_some()
        {}
        RecvQueue::wait_transits(&f.hints[0], 2, |c| f.table(c));
        assert!(!f.has_parked(0));
    }
}
