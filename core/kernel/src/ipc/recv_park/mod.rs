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
//! owning CPU counts its records, and the count does not reach the flag bits
//! in the system's life. A claim is a compare-and-swap of the stamp the
//! claimant read, so a claimant that read a record which was claimed since,
//! and whose slot now holds another, fails, and only the winner reads the
//! receiver's TCB. The other values are transient:
//!
//! - `stamp | PARK_TENTATIVE`: the owning CPU published the record and is
//!   reading whether the receive may wait (§ Ordering). It takes no lock and
//!   settles the record a few loads later: to `stamp`, live, or to zero. No
//!   claim takes the record meanwhile, and a holder of the endpoint's lock
//!   that meets it waits for the outcome, so no call takes a receive that its
//!   capability had ceased to cover before the call.
//! - `stamp | PARK_PINNING`: a claimant won the record and is ending the
//!   receiver's wait by the exchange of its word (`sched::wait_word`): a call on
//!   the owning CPU, without the endpoint's lock, or a holder of that lock. It
//!   stores zero next, or the live stamp again when somebody is about to take
//!   the receiver off: the record then stays for them, and the endpoint's end
//!   waits for that. A removal under the lock and the owner's eviction wait for
//!   the pin, so a receiver that leaves goes on only once the call is done with
//!   it (core/kernel/docs/wait-protocol.md).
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
//! queued (`EndpointState::send_nonempty`), whether the endpoint can still be
//! received on (`EndpointState::receivers`), and whether its own capability
//! still covers it (`cap::cspace::NamedCap::receivable`); a caller queues
//! itself and stores `send_nonempty`, a release of the last Receive right
//! decrements `receivers`, the free of a Receive capability closes its slot's
//! header, and a call that carries one bars it, then each loads the endpoint's
//! slot hints and the slots they name, the free and the bar only when a receive
//! came through the capability (`cap::slot_header` § Which receives a Receive
//! capability owes an end). Every one of these accesses, the hint byte's write
//! included, is `SeqCst`, but for the header's close and bar, which a `SeqCst`
//! fence follows (`endpoint::cut_receives`): so the single total order of
//! `SeqCst` operations puts one side's write before the other side's read. A
//! receiver that misses the caller, the free or the bar is found by the other
//! side's scan, and one that the scan misses reads the caller, the free or the
//! bar (or the word the end of the bar left, unused), takes its record back
//! while no other CPU can claim it, and receives under the endpoint's lock. A
//! slot claim is an `AcqRel` compare-and-swap: the
//! winner sees the words, and the owner's next publish into the emptied slot,
//! made after its Acquire read of the empty stamp, follows every read the
//! winner made.
//!
//! A free of a Receive capability takes no endpoint lock, so a receive that
//! holds the lock can meet it half done. The free lowers `receivers`, then
//! closes the slot's header with Release (`cap::slot_header::SlotHeader::close`);
//! the receive loads the header, then the count ([`Refusal::of`]). A load that
//! reads the header closed, or any later word of it, is an acquire of that
//! close, so the load of the count reads the decrement: a receive whose
//! capability was the last answers `NoReceiver`, never `Interrupted`. A burial
//! (`cap::slot::CapabilitySlot::bury`) makes the same two writes in the same
//! order, and leaves the drain to whoever frees the slot.
//!
//! Only the owning CPU writes a slot's queue and receiver words and a record's
//! stamp, with interrupts off, so none of its own accesses interleave. Any CPU
//! claims a live record; the owner alone puts one in transit, and only holders
//! of the lock of the endpoint it names take one in transit.

use crate::sync::atomic::{
    AtomicPtr, AtomicU8, AtomicU64,
    Ordering::{AcqRel, Acquire, Relaxed, Release, SeqCst},
};

use super::WaitQueue;
use super::pass::{PAST_PER_HOLD, Pass, Past, round_before};
use crate::sched::thread::ThreadControlBlock;
#[cfg(test)]
#[cfg(not(kani))]
use crate::sched::wait_word::Mark;
use crate::sched::wait_word::Met;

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

/// The stamp bit of a record a claimant has in hand: the claimant stores zero, or
/// the live stamp again, once it has made the exchange of the receiver's wait word.
const PARK_PINNING: u64 = 1 << 61;

/// The stamp bit of a record its receiver has published and not yet settled:
/// the receiver confirms or retracts it once it has read whether it may wait.
const PARK_TENTATIVE: u64 = 1 << 60;

/// Every stamp bit that is not a record's count.
const PARK_FLAGS: u64 = PARK_TRANSIT | PARK_TAKEN | PARK_PINNING | PARK_TENTATIVE;

/// How a receiver settles the record it published
/// ([`RecvParkTable::settle`]).
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Settle
{
    /// The record goes live: the receiver waits, and a claim may take it.
    Live,
    /// The slot is emptied: the receiver does not wait on it.
    Retracted,
}

impl Settle
{
    /// The settlement of a receiver whose reads say whether it `waits`.
    pub fn of(waits: impl FnOnce() -> bool) -> Self
    {
        if waits() { Self::Live } else { Self::Retracted }
    }
}

/// Whether a receiver a claimant had in hand stays in its slot.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Stays
{
    No,
    /// Its wait is over, and whoever marked it as leaving takes it off.
    Yes,
}

/// How a slot holds a receiver, for the host tests.
#[cfg(test)]
#[cfg(not(kani))]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Held
{
    Here,
    /// A claimant has won the record, and has yet to end the receiver's wait.
    InHand,
}

/// Why a receive that holds its endpoint's lock may neither take a caller nor
/// wait.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Refusal
{
    /// No capability with the Receive right on the endpoint is left.
    NoReceiver,
    /// The receive's own capability has left its slot, or its receives were
    /// ended by a call that carries it, and one with the Receive right is left.
    Interrupted,
}

impl Refusal
{
    /// The refusal of a receive that its own capability covers (`held`) or not,
    /// on an endpoint with a Receive capability `left` or not; `None` when it
    /// may go on.
    ///
    /// Reads `held` first and `left` after it (the module's § Ordering), so
    /// the free of the last capability, which runs beside this, is answered as
    /// the last one's: a receive that finds its capability gone reads the
    /// count that free lowered.
    pub fn of(held: impl FnOnce() -> bool, left: impl FnOnce() -> bool) -> Option<Self>
    {
        let held = held();
        if !left()
        {
            Some(Self::NoReceiver)
        }
        else if held
        {
            None
        }
        else
        {
            Some(Self::Interrupted)
        }
    }
}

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

    /// Publish a record: `receiver`, parking on `queue`, under the owning
    /// CPU's fresh `stamp`, tentative until [`Self::settle`]. The queue and
    /// receiver words go first, the stamp last, so a reader whose load of the
    /// stamp sees this record's sees its words. `SeqCst`: the store is one of
    /// the rendezvous accesses of the module's § Ordering.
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
        self.stamp.store(stamp | PARK_TENTATIVE, SeqCst);
    }

    /// Whether the slot holds `receiver` for a call to find: in a live record,
    /// or one in transit that no lock holder took. A call that won the record has
    /// it in hand until it has made the exchange of the receiver's word. For the
    /// host tests, between the CPUs' steps; a proof's build has none
    /// (`crate::host`).
    #[cfg(test)]
    #[cfg(not(kani))]
    pub fn holds(&self, receiver: &ThreadControlBlock) -> Option<Held>
    {
        let stamp = self.stamp.peek();
        if !core::ptr::eq(self.receiver.peek(), receiver)
        {
            return None;
        }
        match stamp & PARK_FLAGS
        {
            PARK_TRANSIT => Some(Held::Here),
            PARK_PINNING => (receiver.wait.peek().2 != Mark::None).then_some(Held::InHand),
            _ => live(stamp).then_some(Held::Here),
        }
    }

    /// Settle the tentative record `stamp` as `how` says. A plain store, since
    /// no other CPU writes a tentative stamp.
    /// Release: a claimant that reads the live stamp sees the record's words,
    /// and what the receiver wrote before its publish.
    ///
    /// The caller is the owning CPU, with interrupts off since its publish.
    fn settle(&self, stamp: u64, how: Settle)
    {
        debug_assert!(
            self.stamp.load(Relaxed) == stamp | PARK_TENTATIVE,
            "RecvParkSlot::settle: the slot holds this tentative record"
        );
        let settled = match how
        {
            Settle::Live => stamp,
            Settle::Retracted => 0,
        };
        self.stamp.store(settled, Release);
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

    /// Claim the live record `stamp` of a receiver that leaves: empty the slot if
    /// it still holds that record. The winner has taken the receiver off; a loser
    /// changes nothing.
    fn claim(&self, stamp: u64) -> bool
    {
        live(stamp)
            && self
                .stamp
                .compare_exchange(stamp, 0, AcqRel, Acquire)
                .is_ok()
    }

    /// Claim the live record `stamp` to end its receiver's wait: the slot goes to
    /// `stamp | PARK_PINNING`, and the winner alone makes the exchange of the
    /// receiver's wait word, with [`Self::end_pinned`].
    fn claim_pinning(&self, stamp: u64) -> bool
    {
        live(stamp)
            && self
                .stamp
                .compare_exchange(stamp, stamp | PARK_PINNING, AcqRel, Acquire)
                .is_ok()
    }

    /// End the pinning claim of `stamp` this claimant won: empty the slot, or put
    /// the record back when the receiver `stays` for another to take off. Release,
    /// so a removal that waited for it then sees the exchange.
    fn end_pin(&self, stamp: u64, stays: Stays)
    {
        debug_assert!(
            self.stamp.load(Relaxed) == stamp | PARK_PINNING,
            "RecvParkSlot::end_pin: the slot holds this claimant's pin"
        );
        let left = match stays
        {
            Stays::No => 0,
            Stays::Yes => stamp,
        };
        self.stamp.store(left, Release);
    }

    /// End the wait of `receiver`, whose record `stamp` this claimant has pinned,
    /// take it off the slot, and return it. Null when its wait is over: it is then
    /// taken off, or left in its slot for whoever marked it as leaving.
    ///
    /// # Safety
    /// The caller's [`Self::claim_pinning`] of the record of `receiver` won.
    unsafe fn end_pinned(
        &self,
        stamp: u64,
        receiver: *mut ThreadControlBlock,
    ) -> *mut ThreadControlBlock
    {
        // SAFETY: a receiver leaves its slot, and goes on or is freed, only once
        // no claimant has its record in hand, so it is a live TCB; the word is
        // atomic.
        let wait = unsafe { &(*receiver).wait };
        match wait.meet()
        {
            Met::Waiting =>
            {
                self.end_pin(stamp, Stays::No);
                receiver
            }
            Met::Over =>
            {
                self.end_pin(stamp, Stays::No);
                wait.unlinked();
                core::ptr::null_mut()
            }
            Met::Leaving =>
            {
                self.end_pin(stamp, Stays::Yes);
                core::ptr::null_mut()
            }
        }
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
    /// the winner takes the receiver off, and the owner links no receiver for it,
    /// unless the winner puts it back ([`Self::put_back_in_transit`]).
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

    /// Put back the record in transit `stamp` this holder of its endpoint's lock
    /// took: its receiver leaves, and is taken off by whoever marked it, so the
    /// owner links it first. The same hold as the take's, so the owner, which
    /// links under that lock, has not looked.
    fn put_back_in_transit(&self, stamp: u64)
    {
        debug_assert!(
            self.stamp.load(Relaxed) == stamp | PARK_TAKEN,
            "RecvParkSlot::put_back_in_transit: the slot holds this holder's take"
        );
        self.stamp.store(stamp, Release);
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

    /// Whether the read found a record its receiver has not settled.
    fn tentative(&self) -> bool
    {
        self.stamp & PARK_TENTATIVE != 0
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
        /// The record's live stamp, also when a claimant has it in hand.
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
        // A claimant that has the record in hand may put it back with no mark.
        let stamp = stamp & !PARK_PINNING;
        ParkChoice::Evict { index, stamp }
    }

    /// Put the record of slot `index` whose live stamp is `stamp`
    /// ([`ParkChoice::Evict`]) in transit and return its queue word and receiver, or
    /// `None` when a claim emptied the slot first, which the parker then takes as an
    /// empty slot. A claimant that has the record in hand is waited out, a wait of two
    /// accesses with interrupts off: it may put the record back. The caller moves the
    /// receiver to the queue's endpoint ([`RecvQueue::link_evicted`]) and ends the
    /// transit by its publish into the slot.
    ///
    /// The caller is this table's CPU, with interrupts off.
    pub fn evict(&self, index: usize, stamp: u64) -> Option<(*mut u8, *mut ThreadControlBlock)>
    {
        let slot = self.slot(index);
        while !slot.begin_transit(stamp)
        {
            let rec = slot.read();
            if rec.pinning()
            {
                crate::sync::spin_loop();
            }
            else if !rec.is_live()
            {
                return None;
            }
        }
        let rec = slot.read();
        Some((rec.queue, rec.receiver))
    }

    /// Publish `receiver`, parking on the receive queue `queue` names, in
    /// slot `index`, tentative until [`Self::settle`], pointing this CPU's hint
    /// in `hints` at the slot first when it names another, and return the
    /// record's stamp. `queue` is the queue's address, carrying the provenance
    /// of its endpoint's whole retype slot, which an eviction of the record
    /// turns back into the endpoint.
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

    /// Settle the record `stamp` this CPU published in slot `index`, after the
    /// reads of the module's § Ordering: live, for a claim to take, when the
    /// receive waits, else retracted, which no claim can have forestalled.
    ///
    /// The caller is this table's CPU, with interrupts off since the publish.
    /// Between the two it takes no lock and makes a bounded number of memory
    /// accesses, which is the bound of every wait for a tentative record.
    pub fn settle(&self, index: usize, stamp: u64, how: Settle)
    {
        self.slot(index).settle(stamp, how);
    }

    /// Take the receiver this CPU's slot for `queue` holds, found through
    /// `hints`, without the endpoint's lock, and end its wait; null when the slot
    /// holds none, another claimant won it, or its wait is over. The caller owes the
    /// receiver it gets a wake.
    ///
    /// Between the claim and the store that ends it the record is in this call's
    /// hand ([`PARK_PINNING`]), and a removal under the endpoint's lock spins on
    /// it ([`RecvQueue::remove`]). That window is the claim's compare-and-swap,
    /// the exchange of the receiver's wait word, and that store. It takes no lock,
    /// and it runs with interrupts masked, which a debug build checks, so the spin
    /// is bounded by those accesses.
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
        // SAFETY: this won the pinning claim of the record it read.
        unsafe { slot.end_pinned(rec.stamp, rec.receiver) }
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
/// The front of the queue can hold receivers whose receives a cut has ended
/// ([`Self::next_cut`]) and no thread has woken yet: those of a round before the
/// endpoint's. No call takes one. The queue and the slots can also hold
/// receivers whose wait is over, which every claim takes off and goes past
/// (core/kernel/docs/wait-protocol.md).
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
    /// moves here, clear its slot pointer, since a queued receiver is in no
    /// slot, and record `round`, the endpoint's round
    /// (`EndpointState::recv_round`), which never falls along the queue. `joins` is
    /// the endpoint's round for the events that go past threads
    /// ([`pass`](super::pass)).
    ///
    /// # Safety
    /// `tcb` is a valid TCB on no wait queue and in no live slot; the
    /// endpoint's lock is held.
    pub unsafe fn push(&mut self, tcb: *mut ThreadControlBlock, round: u32, joins: u32)
    {
        // SAFETY: tcb is valid (contract); the field is read and written only
        // under the lock of the endpoint it is queued on, which is held.
        unsafe { (*tcb).recv_round = round };
        // SAFETY: forwarded caller contract.
        unsafe { self.waiting.push(tcb, joins) };
        // SAFETY: tcb is valid (contract); its slot pointer is written by
        // itself before a publish, and otherwise under the lock of the
        // endpoint it is parked on, which is held.
        unsafe { (*tcb).recv_park_slot = core::ptr::null() };
    }

    /// End the wait of the queued receiver a call takes and take it off, if there is
    /// one: the longest-waiting one, but none whose receive a cut has ended, which
    /// `cut`, the endpoint's round of the cuts, tells. While ended receivers wait at
    /// the front for the thread that wakes them, it is the newest, so that no call
    /// walks past them however many they are. That round is read only when a receiver
    /// is queued: it is outside the cache line a call reads anyway.
    ///
    /// Receivers met before it whose wait is over are taken off, as
    /// [`WaitQueue::end_next_wait`] does, with `pass` and `round`. From the newest on
    /// a call that goes on first steps over those that joined after it, which are few:
    /// each finds the call at the endpoint, so it is one that a CPU is still seeking
    /// a caller for, or that a CPU's slot held when the call came.
    ///
    /// # Safety
    /// The endpoint's lock is held, and no sleep-list lock.
    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "read only when a receiver is queued: the round is on another cache line"
    )]
    #[inline]
    pub(super) unsafe fn end_wait(&mut self, pass: &mut Pass, cut: &u32, round: &mut u32) -> Past
    {
        if self.waiting.is_empty()
        {
            return Past::Nobody;
        }
        // SAFETY: the contract is this callee's.
        unsafe { self.end_queued_wait(pass, *cut, round) }
    }

    /// [`Self::end_wait`] when a receiver is queued.
    ///
    /// # Safety
    /// As for [`Self::end_wait`], and a receiver is queued.
    unsafe fn end_queued_wait(&mut self, pass: &mut Pass, cut: u32, round: &mut u32) -> Past
    {
        // SAFETY: the lock is held (contract).
        let head = unsafe { self.waiting.head() };
        // SAFETY: a queued receiver is a live TCB, and the lock is held.
        if !round_before(unsafe { (*head).recv_round }, cut)
        {
            // SAFETY: forwarded caller contract.
            return unsafe { self.waiting.end_next_wait(pass, round) };
        }
        let mut met = 0;
        let mut at = self.waiting.newest();
        // Rounds never fall along the queue: all before an ended one are ended.
        // SAFETY: as for head; the walk ends at an ended receiver, which the head
        // is.
        while !at.is_null() && !round_before(unsafe { (*at).recv_round }, cut)
        {
            // SAFETY: at is on this queue; the lock is held.
            let before = unsafe { self.waiting.before(at) };
            // SAFETY: as for head.
            if !pass.leaves(unsafe { (*at).wait_round }, *round)
            {
                if met == PAST_PER_HOLD
                {
                    pass.goes_on(round);
                    return Past::More;
                }
                // SAFETY: as above, and no sleep-list lock is held (contract).
                if unsafe { self.waiting.end_wait_of(at) }
                {
                    return Past::Ended(at);
                }
                met = met.saturating_add(1);
            }
            at = before;
        }
        Past::Nobody
    }

    /// End the waits of the queued receivers that have waited longest, whether
    /// their receives were cut or not, as [`WaitQueue::end_waits`] does.
    ///
    /// # Safety
    /// As for [`Self::end_wait`].
    pub unsafe fn end_all(&mut self, most: u32, release: impl FnMut(*mut ThreadControlBlock))
    {
        // SAFETY: forwarded caller contract.
        let _ = unsafe { self.waiting.end_waits(most, |_| true, release) };
    }

    /// Take off the running thread `tcb`, a queued receiver that has found a caller,
    /// as [`WaitQueue::take_back`] does.
    ///
    /// # Safety
    /// As for [`WaitQueue::take_back`].
    pub(super) unsafe fn take_back(&mut self, tcb: *mut ThreadControlBlock)
    {
        // SAFETY: forwarded caller contract.
        unsafe { self.waiting.take_back(tcb) };
    }

    /// Take off `tcb`, a receiver marked as leaving
    /// ([`WaitWord::leave`](crate::sched::wait_word::WaitWord::leave)): unlink it
    /// if it is queued, or claim its slot's record, live or in an untaken transit,
    /// if the slot still holds one naming this queue. Returns whether it was
    /// there: until this, the queue or the slot keeps the endpoint, since a claimant
    /// that meets a leaving receiver leaves it where it is, and the endpoint's end
    /// waits for it. A record a lock-free call has in hand is waited out
    /// first, a wait of two accesses with interrupts off that takes no lock, so
    /// nothing touches `tcb` for this wait once the caller lets it go. No
    /// tentative record of `tcb` is met: a receiver settles its record before its
    /// wait's commit, which sets the binding the caller read.
    ///
    /// # Safety
    /// `tcb` is a valid TCB marked as leaving, whose binding names this queue's
    /// endpoint, whose lock the caller holds.
    pub unsafe fn remove(&mut self, tcb: *mut ThreadControlBlock) -> bool
    {
        // SAFETY: tcb is valid (contract); its slot pointer is written by tcb
        // itself before its publish, which precedes the commit that wrote the
        // binding, and otherwise under the held endpoint lock.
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
                crate::sync::spin_loop();
            }
            else
            {
                return false;
            }
        }
    }

    /// End the wait of a receiver published in a slot for this queue, live or in
    /// an untaken transit, scanning the hinted slot of each of the first `cpus`
    /// CPUs' tables (`table_of`) through `hints` with `SeqCst` loads, in index
    /// order, and return it off its slot; null when none holds one that waits.
    /// Receivers it meets whose wait is over are taken off.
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
            // SAFETY: the endpoint's lock is held (contract).
            let got = unsafe { claim_in(table_of(cpu).slot(index), queue) };
            if !got.is_null()
            {
                return got;
            }
        }
        core::ptr::null_mut()
    }

    /// The next receiver of the cut of the endpoint's receives, taken from a CPU's
    /// slot with its wait ended, or null once the cut is made.
    ///
    /// The cut ends each receive that waited on the endpoint before the free it
    /// follows, and may end others once. It first takes the receivers in the
    /// slots of the first `cpus` CPUs, each CPU visited once: a receive that
    /// publishes in a slot after the visit reads the free, by the rendezvous of
    /// the module's § Ordering, and does not wait there unless its own
    /// capability is still held. It then raises `round`, the endpoint's, which
    /// ends every queued receive at once, however many there are: each is of an
    /// older round. Only then: an eviction may queue a receiver from a slot
    /// before the cut visits it, with the round of the time, and that receive
    /// must be ended too. A call takes none that is ended ([`Self::end_wait`]), and
    /// [`Self::take_ended`] gives their receivers to whoever wakes them.
    ///
    /// Each call visits the CPUs from where the last one stopped, so the whole
    /// cut makes one pass over them, whatever joins between two holds of the
    /// lock.
    ///
    /// # Safety
    /// The endpoint's lock is held; `hints` are its slot hints and `round` its
    /// round.
    pub unsafe fn next_cut<'t>(
        &mut self,
        cut: &mut Cut,
        round: &mut u32,
        hints: &[AtomicU8],
        cpus: usize,
        table_of: impl Fn(usize) -> &'t RecvParkTable,
    ) -> *mut ThreadControlBlock
    {
        let queue = core::ptr::from_ref(self);
        while cut.next_cpu < cpus
        {
            let cpu = cut.next_cpu;
            cut.next_cpu = cpu.wrapping_add(1);
            let Some(index) = hint_of(hints, cpu)
            else
            {
                break;
            };
            // SAFETY: the endpoint's lock is held (contract).
            let got = unsafe { claim_in(table_of(cpu).slot(index), queue) };
            if !got.is_null()
            {
                return got;
            }
        }
        *round = round.wrapping_add(1);
        core::ptr::null_mut()
    }

    /// End the waits of the longest-waiting receivers whose receives a cut before the
    /// round `before` ended, and give each to `wake`, as [`WaitQueue::end_waits`] does:
    /// it looks at `room` receivers at most, those whose waits are over included, and
    /// lowers `room` by their number. Returns whether one is left, which is known and
    /// not guessed when `room` runs out with the last of them; one that is about to take
    /// itself off counts as left. Two threads that wake the ended receivers of one
    /// endpoint interleave freely, and a cut meanwhile gives neither more to do: each
    /// stops at the round it read when it began.
    ///
    /// With no `room` at all it looks at one still, when the first of them was queued
    /// [`FAR_ROUNDS`] or more before `before`. Every cut is followed by a call of
    /// this, so however long the thread that is to wake the rest is kept waiting, a
    /// receiver's round trails the endpoint's by no more than that, the receivers
    /// queued before it, and the cuts whose calls are still to come: far less than
    /// the half of the count within which [`round_before`] is right.
    ///
    /// # Safety
    /// As for [`Self::end_wait`].
    pub unsafe fn take_ended(
        &mut self,
        before: u32,
        room: &mut u32,
        wake: impl FnMut(*mut ThreadControlBlock),
    ) -> bool
    {
        // SAFETY: the lock is held (contract).
        if *room == 0 && unsafe { self.trails_far(before) }
        {
            *room = 1;
        }
        let ended = |at: &ThreadControlBlock| round_before(at.recv_round, before);
        // SAFETY: forwarded caller contract.
        let met = unsafe { self.waiting.end_waits(*room, ended, wake) };
        *room = room.saturating_sub(met);
        // SAFETY: the lock is held (contract).
        unsafe { self.has_ended(before) }
    }

    /// Whether a receiver is queued whose receive a cut before the round `before`
    /// ended.
    ///
    /// # Safety
    /// The endpoint's lock is held.
    unsafe fn has_ended(&self, before: u32) -> bool
    {
        // SAFETY: the lock is held (contract).
        let head = unsafe { self.waiting.head() };
        // SAFETY: a queued receiver is a live TCB, and the lock is held.
        !head.is_null() && round_before(unsafe { (*head).recv_round }, before)
    }

    /// Whether [`Self::has_ended`] finds a receiver queued [`FAR_ROUNDS`] or more
    /// before `before`.
    ///
    /// # Safety
    /// As for [`Self::has_ended`].
    unsafe fn trails_far(&self, before: u32) -> bool
    {
        // SAFETY: forwarded caller contract.
        if !unsafe { self.has_ended(before) }
        {
            return false;
        }
        // SAFETY: the lock is held (contract).
        let head = unsafe { self.waiting.head() };
        // SAFETY: with a receiver ended the queue has a head, a live TCB.
        before.wrapping_sub(unsafe { (*head).recv_round }) >= FAR_ROUNDS
    }

    /// Whether a slot of the first `cpus` CPUs' tables holds a receiver for
    /// [`Self::claim_parked`] to take off, whose wait may be over, or one it would
    /// wait for.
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
                rec.names(queue) && (rec.is_live() || rec.untaken_transit() || rec.tentative())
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
    /// `send` is the endpoint's send queue, which is empty when a receiver that
    /// waits is linked, as a debug build checks: a call that queued after
    /// the receiver's publish took the record in its scan, unless the receiver
    /// was leaving, and one queued before it made the receiver take its record
    /// back (core/kernel/docs/ipc-internals.md § Wait Queues). A record a lock
    /// holder took is not linked, and calls that found no receiver since that
    /// take may be queued.
    ///
    /// `round` and `joins` are the endpoint's rounds, as for [`Self::push`]. A
    /// receiver that moves joins the queue where it came last, not where it came.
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
        (round, joins): (u32, u32),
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
            // SAFETY: the untaken transit keeps receiver live; the word is atomic.
            send.is_empty() || !unsafe { (*receiver).wait.is_live() },
            "RecvQueue::link_evicted: a receiver that waits is linked beside a queued caller"
        );
        // SAFETY: the untaken transit keeps receiver live, and on no queue: one
        // whose wait is over leaves by this record too. The lock is held
        // (contract).
        unsafe { self.push(receiver, round, joins) };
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
                    crate::sync::spin_loop();
                }
            }
        }
    }
}

/// End the wait of the receiver of `rec`, a record in transit the caller has taken,
/// and return it. Null when its wait is over: it is then let go, or put back for
/// whoever marked it as leaving.
///
/// # Safety
/// The caller took the record in transit `rec` of `slot` under the lock of its
/// endpoint, in the hold it is still in.
unsafe fn end_in_transit(slot: &RecvParkSlot, rec: &ParkRecord) -> *mut ThreadControlBlock
{
    // SAFETY: a receiver leaves a slot, and goes on or is freed, only under the
    // held lock or by a claim of its record, which is the caller's, so it is a live
    // TCB; the word is atomic.
    let wait = unsafe { &(*rec.receiver).wait };
    match wait.meet()
    {
        Met::Waiting => rec.receiver,
        Met::Over =>
        {
            wait.unlinked();
            core::ptr::null_mut()
        }
        Met::Leaving =>
        {
            slot.put_back_in_transit(rec.stamp);
            core::ptr::null_mut()
        }
    }
}

/// Take the receiver `slot` holds for `queue`, live or in an untaken transit,
/// with its wait ended, or null when it holds none that waits. A tentative record is
/// waited out first: its receiver settles it in a bounded number of memory accesses
/// with interrupts off, and takes no lock meanwhile ([`RecvParkTable::settle`]).
///
/// # Safety
/// The caller holds the lock of the endpoint `queue` belongs to.
#[inline]
unsafe fn claim_in(slot: &RecvParkSlot, queue: *const RecvQueue) -> *mut ThreadControlBlock
{
    let rec = slot.scan();
    // An empty slot goes on naming the queue of the last receiver it held.
    if rec.stamp == 0 || !rec.names(queue)
    {
        return core::ptr::null_mut();
    }
    if slot.claim_pinning(rec.stamp)
    {
        // SAFETY: this won the pinning claim of the record it read.
        return unsafe { slot.end_pinned(rec.stamp, rec.receiver) };
    }
    // SAFETY: the contract is this callee's.
    unsafe { claim_unsettled(slot, queue) }
}

/// [`claim_in`] from a new read of `slot` on, after one that named `queue` and
/// whose record it did not claim: one in transit, tentative or in another
/// claimant's hand, or changed since the read.
///
/// # Safety
/// As for [`claim_in`].
#[cold]
unsafe fn claim_unsettled(slot: &RecvParkSlot, queue: *const RecvQueue) -> *mut ThreadControlBlock
{
    loop
    {
        let rec = slot.scan();
        if !rec.names(queue)
        {
            return core::ptr::null_mut();
        }
        if rec.is_live()
        {
            if slot.claim_pinning(rec.stamp)
            {
                // SAFETY: this won the pinning claim of the record it read.
                return unsafe { slot.end_pinned(rec.stamp, rec.receiver) };
            }
        }
        else if rec.untaken_transit()
        {
            if slot.take_in_transit(rec.stamp)
            {
                // SAFETY: the record was taken under the held lock (contract).
                return unsafe { end_in_transit(slot, &rec) };
            }
        }
        else if rec.tentative()
        {
            crate::sync::spin_loop();
        }
        else
        {
            return core::ptr::null_mut();
        }
    }
}

/// The rounds after which a cut takes an ended receiver off the queue even when its
/// syscall has woken a batch ([`RecvQueue::take_ended`]): many, so that only an
/// endpoint cut that often while the reaper has yet to reach it adds such wakes to
/// the batch, and far below 2^31.
const FAR_ROUNDS: u32 = 1 << 16;

/// How far a cut of an endpoint's receives has come ([`RecvQueue::next_cut`]).
pub struct Cut
{
    /// The next CPU whose slot it visits.
    next_cpu: usize,
}

impl Cut
{
    /// A cut that has ended no receive yet.
    pub const fn new() -> Self
    {
        Self { next_cpu: 0 }
    }
}

#[cfg(test)]
mod model;

#[cfg(kani)]
mod proofs
{
    use core::sync::atomic::Ordering::Relaxed;

    use super::{PARK_PINNING, PARK_TAKEN, PARK_TRANSIT, RecvParkSlot, Settle, Stays, live};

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
    /// and no second take wins, until it puts it back as it was.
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
        if won
        {
            slot.put_back_in_transit(stamp);
            assert_eq!(slot.stamp.load(Relaxed), held);
        }
    }

    /// A pinning claim wins only the live record it names; until its end,
    /// no claim, transit or take wins the slot, and its end empties it or puts
    /// the record back as it was.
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
            let stays: bool = kani::any();
            slot.end_pin(stamp, if stays { Stays::Yes } else { Stays::No });
            assert_eq!(slot.stamp.load(Relaxed), if stays { held } else { 0 });
        }
        else
        {
            assert_eq!(slot.stamp.load(Relaxed), held);
        }
    }

    /// A record published into an empty slot, or over the owner's own
    /// transit, is read back whole; no claim, transit or take wins it until
    /// it is settled, and then it is claimed by its own stamp alone, or the
    /// slot is empty.
    #[kani::proof]
    fn a_published_record_is_claimed_by_its_own_stamp_alone_once_settled()
    {
        let (slot, held) = any_slot();
        kani::assume(held == 0 || held & PARK_TRANSIT != 0);
        let stamp: u64 = kani::any();
        kani::assume(live(stamp));
        let queue = core::ptr::without_provenance_mut(64);
        let receiver = core::ptr::without_provenance_mut(128);
        slot.publish(queue, receiver, stamp);
        let rec = slot.read();
        assert!(rec.tentative() && !rec.is_live() && !rec.untaken_transit() && !rec.pinning());
        let any: u64 = kani::any();
        assert!(!slot.claim(any) && !slot.claim_pinning(any));
        assert!(!slot.begin_transit(any) && !slot.take_in_transit(any));
        let waits: bool = kani::any();
        slot.settle(stamp, Settle::of(|| waits));
        let rec = slot.read();
        if !waits
        {
            assert_eq!(rec.stamp, 0);
            return;
        }
        assert!(rec.is_live() && !rec.tentative() && !rec.untaken_transit() && !rec.pinning());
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
    use crate::sync::atomic::AtomicU8;

    use super::{
        Cut, ParkChoice, Pass, Past, RecvParkTable, RecvQueue, Refusal, Settle, WaitQueue,
        recv_park_hint_bytes,
    };
    use crate::sched::MAX_CPUS;
    use crate::sched::thread::ThreadControlBlock;
    use crate::sched::wait_word::{Ender, Mark, Named, WaitWord};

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
        /// The round of the cuts of each receive queue's endpoint.
        rounds: Vec<u32>,
        /// Its round of the events that go past threads.
        joins: Vec<u32>,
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
                rounds: vec![0; queues],
                joins: vec![0; queues],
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

        fn word(&self, t: usize) -> &WaitWord
        {
            // SAFETY: a live fixture TCB, whose word is atomic.
            unsafe { &(*self.tcbs[t]).wait }
        }

        /// Have TCB `t` go on after its last wait, if it had one, and begin
        /// another.
        fn begin(&self, t: usize)
        {
            let word = self.word(t);
            if word.is_owed()
            {
                word.settle();
            }
            word.arm(Named::InQueue);
        }

        /// Park TCB `t` on queue `q` from the CPU of table `cpu` as
        /// `endpoint_recv` does with no caller queued, and return where it
        /// went.
        fn park(&mut self, q: usize, t: usize, cpu: usize) -> ParkChoice
        {
            self.begin(t);
            let tcb = self.tcbs[t];
            let queue = core::ptr::from_ref(&self.queues[q]);
            let choice = self.tables[cpu].choose(queue, &self.hints[q]);
            let index = match choice
            {
                ParkChoice::Queue =>
                {
                    // SAFETY: tcb is a live fixture TCB on no queue.
                    unsafe { self.queues[q].push(tcb, self.rounds[q], self.joins[q]) };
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
                                (self.rounds[q2], self.joins[q2]),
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
            let stamp = unsafe { self.tables[cpu].publish(index, key, &self.hints[q], tcb) };
            self.tables[cpu].settle(index, stamp, Settle::Live);
            choice
        }

        /// Park TCB `t` on queue `q`, not in a slot.
        fn queue(&mut self, q: usize, t: usize)
        {
            self.begin(t);
            // SAFETY: the TCB is a live fixture TCB on no queue.
            unsafe { self.queues[q].push(self.tcbs[t], self.rounds[q], self.joins[q]) };
        }

        /// The next receiver `cut` claims on `q`, `visits` counting each CPU's
        /// table reads; `None` once the cut is made.
        fn cut(
            &mut self,
            q: usize,
            cut: &mut Cut,
            visits: &core::cell::RefCell<Vec<u32>>,
        ) -> Option<usize>
        {
            static UNBOUND: RecvParkTable = RecvParkTable::new();
            let (base, tables) = (self.base, &self.tables);
            let table_of = |c: usize| {
                visits.borrow_mut()[c] += 1;
                c.checked_sub(base)
                    .and_then(|i| tables.get(i))
                    .unwrap_or(&UNBOUND)
            };
            // SAFETY: the test's thread stands for the lock holder.
            let got = unsafe {
                self.queues[q].next_cut(
                    cut,
                    &mut self.rounds[q],
                    &self.hints[q],
                    base + tables.len(),
                    table_of,
                )
            };
            self.index_of(got)
        }

        /// The next ended receiver of a round before `before` on `q`.
        fn ended(&mut self, q: usize, before: u32) -> Option<usize>
        {
            // One at a time, going past those whose wait is over.
            loop
            {
                let mut got = None;
                // SAFETY: the test's thread stands for the lock holder.
                let left = unsafe { self.queues[q].take_ended(before, &mut 1, |t| got = Some(t)) };
                if got.is_some() || !left
                {
                    return got.and_then(|tcb| self.index_of(tcb));
                }
            }
        }

        /// The receivers of `q` a batch wakes that has `room` left, and whether it
        /// leaves one.
        fn wake(&mut self, q: usize, room: &mut u32) -> (Vec<usize>, bool)
        {
            let mut woken = Vec::new();
            // SAFETY: the test's thread stands for the lock holder.
            let left =
                unsafe { self.queues[q].take_ended(self.rounds[q], room, |tcb| woken.push(tcb)) };
            (
                woken.into_iter().filter_map(|t| self.index_of(t)).collect(),
                left,
            )
        }

        /// The receivers of `q` that calls take, in turn.
        fn pop_all(&mut self, q: usize) -> Vec<usize>
        {
            core::iter::from_fn(|| self.pop(q)).collect()
        }

        /// A fresh count of table reads for [`Self::cut`].
        fn visits(&self) -> core::cell::RefCell<Vec<u32>>
        {
            core::cell::RefCell::new(vec![0; self.base + self.tables.len()])
        }

        /// The local claim of a call on `q` from table `cpu`'s CPU.
        fn local(&self, q: usize, cpu: usize) -> Option<usize>
        {
            let queue = core::ptr::from_ref(&self.queues[q]);
            // SAFETY: the test's thread stands for the table's CPU.
            let got = unsafe { self.tables[cpu].take_local(queue, &self.hints[q]) };
            let got = self.index_of(got);
            if let Some(t) = got
            {
                assert_eq!(self.word(t).peek(), (false, true, Mark::None));
            }
            got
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

        /// The queued receiver that a call on `q` takes, in as many holds as it
        /// needs.
        fn pop(&mut self, q: usize) -> Option<usize>
        {
            let mut pass = Pass::new();
            loop
            {
                match self.hold(q, &mut pass)
                {
                    Past::Ended(tcb) => return self.index_of(tcb),
                    Past::Nobody => return None,
                    Past::More =>
                    {}
                }
            }
        }

        /// One hold of the call of `pass` on `q`.
        fn hold(&mut self, q: usize, pass: &mut Pass) -> Past
        {
            // SAFETY: as for claim.
            unsafe { self.queues[q].end_wait(pass, &self.rounds[q], &mut self.joins[q]) }
        }

        /// End the wait of TCB `t` on `q` from outside, as an upcall does, and
        /// take it off. False when its wait is over.
        fn remove(&mut self, q: usize, t: usize) -> bool
        {
            self.word(t).end(Ender::Waker).is_some() && self.leave(q, t)
        }

        /// Take TCB `t`, marked as leaving, off `q`. False when it is off.
        fn leave(&mut self, q: usize, t: usize) -> bool
        {
            let tcb = self.tcbs[t];
            // SAFETY: tcb is a live fixture TCB, marked as leaving q.
            let there = unsafe { self.queues[q].remove(tcb) };
            self.word(t).unlinked();
            there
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
            unsafe { self.sends[q].push(tcb, self.joins[q]) };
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
                self.queues[q].link_evicted(
                    &self.tables[cpu],
                    index,
                    stamp,
                    tcb,
                    &self.sends[q],
                    (self.rounds[q], self.joins[q]),
                )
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

    // Guards: an eviction that names a record by the mark of the claimant that had
    // it in hand, so that the receiver the claimant put back is linked nowhere.
    #[test]
    fn a_record_in_a_claimants_hand_is_evicted_once_its_leaving_receiver_is_put_back()
    {
        let mut f = Fixture::new(5, 5, 1, 0);
        for q in 0..4
        {
            f.park(q, q, 0);
        }
        // Claimants on other CPUs have every record in hand.
        let slots: Vec<(usize, u64)> = (0..4)
            .map(|index| (index, f.tables[0].slot(index).read().stamp))
            .collect();
        for &(index, stamp) in &slots
        {
            assert!(f.tables[0].slot(index).claim_pinning(stamp));
        }
        let choice = f.tables[0].choose(&raw const f.queues[4], &f.hints[4]);
        let oldest = f.hint(0, 0).unwrap();
        assert_eq!(
            choice,
            ParkChoice::Evict {
                index: oldest,
                stamp: 1
            }
        );
        // The receiver of the chosen record leaves, so its claimant puts it back.
        assert_eq!(f.word(0).end(Ender::Waker), Some(Named::InQueue));
        for (index, stamp) in slots
        {
            let slot = f.tables[0].slot(index);
            let receiver = slot.read().receiver;
            // SAFETY: this test won the record's pinning claim above, and its receiver
            // is a live fixture TCB.
            let got = unsafe { slot.end_pinned(stamp, receiver) };
            assert_eq!(got.is_null(), index == oldest);
        }
        assert!(f.tables[0].evict(oldest, 1).is_some());
        assert!(f.link_evicted(0, 0, oldest, 1, 0));
        assert!(
            f.leave(0, 0),
            "the eviction linked the receiver to its queue"
        );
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
        f.begin(1);
        // SAFETY: tcb 1 is a fixture TCB, parking; the slot is this table's
        // transit.
        let stamp = unsafe { f.tables[0].publish(index, key1, &f.hints[1], f.tcbs[1]) };
        f.tables[0].settle(index, stamp, Settle::Live);
        assert_eq!(f.local(1, 0), Some(1));
    }

    // Guards: a call that takes a receive whose own checks have not passed,
    // and a slot a refused receive leaves occupied.
    #[test]
    fn a_tentative_record_is_claimed_only_once_its_receiver_settles_it()
    {
        let f = Fixture::new(1, 1, 1, 0);
        let key = f.key(0);
        for waits in [true, false]
        {
            f.begin(0);
            // SAFETY: tcb 0 is a fixture TCB, parking; the slot is empty.
            let stamp = unsafe { f.tables[0].publish(0, key, &f.hints[0], f.tcbs[0]) };
            assert_eq!(f.local(0, 0), None);
            assert!(f.has_parked(0), "a drain waits for the record");
            f.tables[0].settle(0, stamp, Settle::of(|| waits));
            assert_eq!(f.has_parked(0), waits);
            assert_eq!(f.claim(0), waits.then_some(0));
        }
    }

    // Guards: a receive left waiting by the free of a capability, one ended
    // twice, a cut that visits a CPU's slot again, and a call that takes a
    // receive the cut ended.
    #[test]
    fn a_cut_ends_every_receive_once_and_leaves_those_that_receive_again()
    {
        for base in bases(3)
        {
            let mut f = Fixture::new(4, 1, 3, base);
            f.park(0, 0, 0);
            f.park(0, 1, 0);
            f.park(0, 2, 2);
            let visits = f.visits();
            let mut cut = Cut::new();
            assert_eq!(f.cut(0, &mut cut, &visits), Some(0), "base {base}");
            // Receiver 0 receives again, behind the CPUs the cut visited;
            // receiver 3 queues before the cut reaches the queue.
            f.park(0, 0, 0);
            f.park(0, 3, 0);
            assert_eq!(f.cut(0, &mut cut, &visits), Some(2), "base {base}");
            assert_eq!(f.cut(0, &mut cut, &visits), None, "base {base}");
            assert_eq!(f.pop(0), None, "base {base}: a call took an ended receive");
            let before = f.rounds[0];
            assert_eq!(f.ended(0, before), Some(1), "base {base}");
            // Receiver 1 receives again, now of the round the cut raised.
            assert_eq!(f.park(0, 1, 0), ParkChoice::Queue);
            assert_eq!(f.ended(0, before), Some(3), "base {base}");
            assert_eq!(f.ended(0, before), None, "base {base}");
            assert!(visits.borrow().iter().all(|&n| n == 1), "base {base}");
            assert_eq!(f.local(0, 0), Some(0), "base {base}");
            assert_eq!(f.pop(0), Some(1), "base {base}");
        }
    }

    // Guards: the receiver an eviction moves from a slot the cut has yet to
    // visit to the queue, past a round raised too early.
    #[test]
    fn a_cut_ends_a_receive_evicted_before_it_visits_its_slot()
    {
        let mut f = Fixture::new(6, 6, 2, 0);
        f.park(0, 5, 0);
        for q in 0..4
        {
            f.park(q, q, 1);
        }
        let visits = f.visits();
        let mut cut = Cut::new();
        assert_eq!(f.cut(0, &mut cut, &visits), Some(5));
        assert!(matches!(f.park(4, 4, 1), ParkChoice::Evict { .. }));
        assert_eq!(f.cut(0, &mut cut, &visits), None);
        assert_eq!(f.pop(0), None);
        assert_eq!(f.ended(0, f.rounds[0]), Some(0));
        assert_eq!(f.ended(0, f.rounds[0]), None);
    }

    // Guards: two frees of one endpoint that miss a receive between them, a
    // thread that wakes receivers for as long as others are ended, and the
    // round's wrap at 2^32.
    #[test]
    fn two_threads_wake_the_ended_receivers_and_stop_at_their_own_rounds_across_the_wrap()
    {
        for start in [0, u32::MAX - 1, u32::MAX]
        {
            let mut f = Fixture::new(4, 1, 1, 0);
            f.rounds[0] = start;
            for t in 0..3
            {
                f.park(0, t, 0);
            }
            let visits = f.visits();
            assert_eq!(f.cut(0, &mut Cut::new(), &visits), Some(0), "{start}");
            let mut rest = Cut { next_cpu: 1 };
            assert_eq!(f.cut(0, &mut rest, &visits), None, "{start}");
            let first = f.rounds[0];
            assert_eq!(f.ended(0, first), Some(1), "{start}");
            // Receiver 1 queues with the first cut's round; the second cut
            // ends it too.
            f.park(0, 0, 0);
            f.park(0, 1, 0);
            assert_eq!(f.cut(0, &mut Cut::new(), &visits), Some(0), "{start}");
            assert_eq!(f.cut(0, &mut Cut { next_cpu: 1 }, &visits), None, "{start}");
            let second = f.rounds[0];
            assert_eq!(f.pop(0), None, "{start}");
            assert_eq!(f.ended(0, first), Some(2), "{start}");
            assert_eq!(f.ended(0, first), None, "{start}: not the second's");
            assert_eq!(f.ended(0, second), Some(1), "{start}");
            assert_eq!(f.ended(0, second), None, "{start}");
            assert!(f.queues[0].is_empty(), "{start}");
            f.park(0, 3, 0);
            f.park(0, 0, 0);
            assert_eq!(f.pop_all(0), [0], "{start}");
        }
    }

    // Guards: a batch of wakes for each endpoint whose receives one entry of a
    // syscall ended, where the entry has one; a receiver nobody wakes, since the
    // batch that ran out with others left says there is none; and an endpoint given
    // to the reaper for no receiver, with the reference whose release frees it, when
    // the batch runs out with the last one or finds only receives that go on.
    #[test]
    fn a_batch_of_wakes_is_one_for_every_endpoint_and_tells_which_have_more()
    {
        for (room, woken, left) in [
            (0, [vec![], vec![], vec![]], [true, true, false]),
            (2, [vec![0, 1], vec![], vec![]], [true, true, false]),
            (3, [vec![0, 1, 2], vec![], vec![]], [false, true, false]),
            (4, [vec![0, 1, 2], vec![3], vec![]], [false, true, false]),
            (5, [vec![0, 1, 2], vec![3, 4], vec![]], [false; 3]),
            (9, [vec![0, 1, 2], vec![3, 4], vec![]], [false; 3]),
        ]
        {
            let mut f = Fixture::new(7, 3, 1, 0);
            for (t, q) in [0, 0, 0, 1, 1].into_iter().enumerate()
            {
                f.queue(q, t);
            }
            let visits = f.visits();
            for q in 0..3
            {
                assert_eq!(f.cut(q, &mut Cut::new(), &visits), None);
            }
            // These began after the cut and go on.
            for (t, q) in [(5, 0), (6, 2)]
            {
                f.queue(q, t);
            }
            let mut unused = room;
            for q in 0..3
            {
                let batch = f.wake(q, &mut unused);
                assert_eq!(batch, (woken[q].clone(), left[q]), "room {room}, queue {q}");
            }
            let total: usize = woken.iter().map(Vec::len).sum();
            assert_eq!(unused as usize, room as usize - total, "room {room}");
        }
    }

    // Guards: an ended receiver that a call takes, since so many cuts were made
    // while its wake waited for the reaper that its round is no longer older than
    // the endpoint's.
    #[test]
    fn a_cut_without_room_still_takes_a_receiver_that_trails_far()
    {
        for start in [0, u32::MAX - 1]
        {
            let mut f = Fixture::new(3, 1, 1, 0);
            f.rounds[0] = start;
            for t in 0..2
            {
                f.queue(0, t);
            }
            f.rounds[0] = start.wrapping_add(super::FAR_ROUNDS - 1);
            assert_eq!(f.wake(0, &mut 0), (vec![], true), "{start}");
            let visits = f.visits();
            assert_eq!(f.cut(0, &mut Cut::new(), &visits), None);
            f.queue(0, 2);
            let mut room = 0;
            assert_eq!(f.wake(0, &mut room), (vec![0], true), "{start}");
            assert_eq!(room, 0, "{start}");
            assert_eq!(f.wake(0, &mut room), (vec![1], false), "{start}");
            assert_eq!(f.wake(0, &mut room), (vec![], false), "{start}");
        }
    }

    // Guards: a batch that goes past any number of receivers whose waits are over, as
    // many as the holders of the endpoint choose; one of them that stays queued; one
    // woken twice; and a receiver about to take itself off that the batch takes off
    // beside it, or that keeps the batch from those behind it.
    #[test]
    fn a_batch_of_wakes_counts_the_receivers_whose_waits_are_over()
    {
        let mut f = Fixture::new(5, 1, 1, 0);
        for t in 0..5
        {
            f.queue(0, t);
        }
        for t in 0..3
        {
            assert_eq!(f.word(t).end(Ender::Timer), Some(Named::InQueue));
        }
        assert!(f.word(1).leave());
        let visits = f.visits();
        assert_eq!(f.cut(0, &mut Cut::new(), &visits), None);
        let mut room = 2;
        assert_eq!(f.wake(0, &mut room), (vec![], true));
        assert_eq!(room, 0);
        room = 3;
        assert_eq!(f.wake(0, &mut room), (vec![3], true));
        assert_eq!(room, 0);
        room = 3;
        assert_eq!(f.wake(0, &mut room), (vec![4], true), "1 is still there");
        assert_eq!(room, 1);
        assert!(f.leave(0, 1));
        assert_eq!(f.wake(0, &mut room), (vec![], false));
        assert!(f.queues[0].is_empty());
    }

    // Guards: a call that takes an ended receiver, or misses one that waits
    // behind it, whichever of the ended ones a cancel or an expiry removed.
    #[test]
    fn a_call_takes_the_receivers_behind_the_ended_ones_whichever_are_removed()
    {
        // Receivers 1 to 3 are ended on the queue, 4 and 5 join after.
        for (gone, left) in [
            (vec![3], vec![1, 2]),
            (vec![1], vec![2, 3]),
            (vec![3, 2, 1], vec![]),
            (vec![1, 2, 3], vec![]),
        ]
        {
            let mut f = Fixture::new(6, 1, 1, 0);
            for t in 0..4
            {
                f.park(0, t, 0);
            }
            let visits = f.visits();
            assert_eq!(f.cut(0, &mut Cut::new(), &visits), Some(0));
            assert_eq!(f.cut(0, &mut Cut { next_cpu: 1 }, &visits), None);
            for t in [0, 4, 5]
            {
                f.park(0, t, 0);
            }
            for &t in &gone
            {
                assert!(f.remove(0, t), "{gone:?}");
            }
            // The newest first while an ended receiver waits ahead of them.
            let order = if left.is_empty() { [4, 5] } else { [5, 4] };
            assert_eq!(f.pop_all(0), order, "{gone:?}");
            let before = f.rounds[0];
            let woken: Vec<_> = core::iter::from_fn(|| f.ended(0, before)).collect();
            assert_eq!(woken, left, "{gone:?}");
            assert!(f.queues[0].is_empty(), "{gone:?}");
        }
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
    #[should_panic(expected = "a receiver that waits is linked beside a queued caller")]
    fn a_debug_build_refuses_a_receiver_that_waits_linked_beside_a_queued_caller()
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

    // Guards: a call that keeps a leaving receiver it took from an eviction, so
    // that the endpoint's end does not wait for the thread that takes it off.
    #[test]
    fn a_leaving_receiver_in_transit_is_put_back_and_linked()
    {
        let mut f = Fixture::new(2, 1, 1, 0);
        f.park(0, 0, 0);
        assert_eq!(f.word(0).end(Ender::Waker), Some(Named::InQueue));
        let index = f.hint(0, 0).unwrap();
        assert!(f.tables[0].evict(index, 1).is_some());
        assert_eq!(f.claim(0), None);
        assert!(f.has_parked(0));
        f.queue_caller(0, 1);
        assert!(f.link_evicted(0, 0, index, 1, 0));
        assert!(!f.has_parked(0) && !f.queues[0].is_empty());
        assert!(f.leave(0, 0));
        assert!(f.queues[0].is_empty());
    }

    // Guards: a call that wakes a receiver whose wait has timed out, or that
    // leaves it where the next call meets it again.
    #[test]
    fn a_call_goes_past_receivers_whose_wait_is_over_and_takes_them_off()
    {
        let over = (false, true, Mark::None);
        for locked in [false, true]
        {
            let mut f = Fixture::new(3, 1, 1, 0);
            for t in 0..3
            {
                f.park(0, t, 0);
            }
            for t in 0..2
            {
                assert_eq!(f.word(t).end(Ender::Timer), Some(Named::InQueue));
            }
            let got = if locked { f.claim(0) } else { f.local(0, 0) };
            assert_eq!(got, None);
            assert!(!f.has_parked(0));
            assert_eq!(f.word(0).peek(), over);
            assert_eq!(f.pop(0), Some(2));
            assert_eq!(f.word(1).peek(), over);
            assert!(f.queues[0].is_empty());
        }
    }

    // Guards: a call that goes on with the receivers that join after it, or that
    // misses one that was there first, from either end of the queue: from the newest
    // when a cut has ended the receives at the front.
    #[test]
    fn a_call_in_several_holds_meets_the_receivers_that_were_there_first_and_no_other()
    {
        for cut in [false, true]
        {
            for live in [None, Some(3)]
            {
                let mut f = Fixture::new(9, 1, 1, 0);
                // Receiver 0 is in the slot, and 1 is ended by the cut.
                for t in 0..=1
                {
                    f.park(0, t, 0);
                }
                f.rounds[0] += u32::from(cut);
                for t in 2..=6
                {
                    f.park(0, t, 0);
                }
                for t in (1..=6).filter(|&t| !(cut && t == 1) && Some(t) != live)
                {
                    assert_eq!(f.word(t).end(Ender::Timer), Some(Named::InQueue));
                }
                let mut pass = Pass::new();
                assert_eq!(f.hold(0, &mut pass), Past::More);
                assert_eq!(f.joins[0], 1);
                // One that waits, and one whose wait is soon over.
                f.park(0, 7, 0);
                f.park(0, 8, 0);
                assert_eq!(f.word(8).end(Ender::Timer), Some(Named::InQueue));
                let mut holds = 1;
                let told = loop
                {
                    holds += 1;
                    match f.hold(0, &mut pass)
                    {
                        Past::Ended(tcb) => break f.index_of(tcb),
                        Past::Nobody => break None,
                        Past::More =>
                        {}
                    }
                };
                assert_eq!(told, live, "cut {cut}");
                assert!(holds <= 6, "cut {cut}, {holds} holds");
                assert_eq!(f.joins[0], 1, "one round an event");
                assert_eq!(f.pop_all(0), [7], "cut {cut}");
            }
        }
    }

    // Guards: a call that lets a receiver go which another thread is about to
    // take off, so that the other reaches it once it runs or is freed.
    #[test]
    fn a_call_leaves_a_leaving_receiver_to_the_thread_that_marked_it()
    {
        let leaving = (false, true, Mark::Leaving);
        for locked in [false, true]
        {
            let mut f = Fixture::new(3, 1, 1, 0);
            for t in 0..3
            {
                f.park(0, t, 0);
            }
            for t in 0..2
            {
                assert_eq!(f.word(t).end(Ender::Waker), Some(Named::InQueue));
            }
            let got = if locked { f.claim(0) } else { f.local(0, 0) };
            assert_eq!(got, None);
            // It counts in the hold that meets it, and the call goes on.
            assert_eq!(f.hold(0, &mut Pass::new()), Past::More);
            assert_eq!([0, 1].map(|t| f.word(t).peek()), [leaving; 2]);
            // The slot and the queue still have them, which the endpoint's end
            // waits for.
            assert!(f.has_parked(0) && !f.queues[0].is_empty());
            assert!(f.leave(0, 0));
            assert!(f.leave(0, 1));
            assert!(!f.has_parked(0));
            assert_eq!(f.pop(0), Some(2));
            assert!(f.queues[0].is_empty());
        }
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

    // Defect guarded: a refusal that reads the count before the slot answers
    // Interrupted when the last capability's free comes between the reads.
    #[test]
    fn a_free_of_the_last_capability_between_the_reads_answers_no_receiver()
    {
        let freed = core::cell::Cell::new(false);
        // Each read finds the capability as it is, and the free follows it.
        let read = || !freed.replace(true);
        assert_eq!(Refusal::of(read, read), Some(Refusal::NoReceiver));
        assert_eq!(Refusal::of(read, read), Some(Refusal::NoReceiver));
    }

    #[test]
    fn a_receive_is_refused_by_what_is_left()
    {
        assert_eq!(Refusal::of(|| true, || true), None);
        assert_eq!(Refusal::of(|| false, || true), Some(Refusal::Interrupted));
        assert_eq!(Refusal::of(|| true, || false), Some(Refusal::NoReceiver));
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
