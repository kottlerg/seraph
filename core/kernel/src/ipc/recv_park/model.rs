// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/ipc/recv_park/model.rs

//! Every interleaving of the slot hand-off's paths, enumerated over the real
//! [`RecvParkSlot`] claim word and the real wait word of each thread
//! ([`WaitWord`]): a receiver's lock-free park into its CPU's
//! slot, with its eviction of another endpoint's receiver; a call's local
//! claim; a call's locked slow path, with its scan of the slots, its queue
//! as a sender, and its way past receivers whose waits are over in several holds;
//! the timer, another thread, or a kill that ends a receiver's wait from outside,
//! with the receiver's way out of its slot or queue; the free of an endpoint's last
//! Receive capability, its drain and dealloc; the drain that ends the receives when a
//! Receive capability that a receive came through is freed, with the free
//! before it and a window between its holds; and a call that carries a Receive
//! capability, with its bar, its drain, the end of its bar, and the transfer
//! that frees the capability (core/kernel/docs/ipc-internals.md § Wait Queues;
//! `cap::slot_header` § Which receives a Receive capability owes an end).
//!
//! The model covers how a slot, the receive queue and the wait word meet. The waits
//! of every object, with the server's hold of a caller, are modelled in
//! `sched/wait_protocol/model`.
//!
//! Each step is one access of shared memory or one lock operation. Each
//! agent stores through a store buffer of its own, as x86-64's TSO does: a
//! `SeqCst` store, and every read-modify-write, drains the agent's buffer and
//! reaches memory at once; any other store waits in the buffer, which
//! drains in order at steps of its own. The rendezvous's accesses are
//! `SeqCst` in the kernel, so the model checks the algorithm under them, and
//! each variant that weakens one loses a wake. Three orderings that TSO gives
//! for nothing, and riscv64 does not, are modelled by their effect: the free's
//! or the bar's change of the slot's header, no `SeqCst` access in the kernel,
//! waits in the buffer until the fence after it, when a drain follows (a change
//! that finds the capability unused has none, and is one point of the word's
//! modification order against a receive's mark); a header load that is not `SeqCst` runs
//! before the publish it follows; and a close of the header that is not a
//! Release is seen before the count's decrement that it follows.
//!
//! The checked properties: an event ends only a wait at the endpoint it is at, and
//! touches no thread that has gone on from that wait or been freed; each wait that
//! an event ends is woken; no final state leaves an
//! endpoint with a queued sender and a receiver that waits, or a drained
//! endpoint with either; no receiver that is taken off is linked to a queue;
//! once a free of a Receive capability and its drain are over,
//! no call has a receive made through that capability, none waits, and no
//! receive that waited before a free that drained still does; the first holds
//! once the drain's cut is made, before it has woken the queued receivers; the
//! same holds of a call's transfer that moved the capability; no receive whose capability
//! was the endpoint's last is refused as if another were left; no step touches a freed
//! endpoint, as one of a thread that is still to leave it does; no agent
//! waits on a slot in transit while it holds an endpoint lock; and no state but a
//! final one has no step.

use core::sync::atomic::Ordering::Relaxed;
use std::collections::HashMap;

use super::{
    PAST_PER_HOLD, ParkRecord, Pass, RecvParkSlot, RecvQueue, Refusal, Settle, Stays, round_before,
};
use crate::sched::thread::ThreadControlBlock;
use crate::sched::wait_word::{Ender, Mark, Met, Named, WaitWord};

/// CPUs, slots per CPU, endpoints, and Receive capabilities of the modelled
/// machine.
const CPUS: usize = 3;
const SLOTS: usize = 2;
const EPS: usize = 4;
const CAPS: usize = 3;

/// The protocol's choices. [`Protocol::KERNEL`] is the kernel's; each other
/// value weakens one to a known wrong form.
#[derive(Clone, Copy)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is one independent choice of the modelled protocol"
)]
struct Protocol
{
    /// The publish's stamp store is `SeqCst`; when false it waits in the store
    /// buffer.
    sc_publish: bool,
    /// The slow path's store of `send_nonempty` is `SeqCst`.
    sc_send_nonempty: bool,
    /// The parker reads `send_nonempty` and the receivers count after it
    /// publishes.
    recheck_after_publish: bool,
    /// The slow path scans the slots again after it queues as a sender.
    rescan_after_queue: bool,
    /// A claim is a compare-and-swap of the record's stamp; when false, of the
    /// receiver word, which a re-park of the same TCB restores.
    stamp_claim: bool,
    /// A holder of an endpoint's lock that meets an untaken record in transit
    /// naming its endpoint takes it; when false it passes the slot by.
    take_transit: bool,
    /// The evicting owner links no receiver for a record a lock holder took.
    skip_taken: bool,
    /// The evicting owner marks a record it linked as taken.
    mark_linked: bool,
    /// The drain, unlocked, waits out every transit naming its endpoint
    /// before the dealloc frees it.
    drain_waits_transits: bool,
    /// The drain comes again while it leaves a thread that somebody else is about to
    /// take off; when false one hold is the whole drain.
    drain_comes_again: bool,
    /// A claimant that meets a leaving receiver puts its record back; when false it
    /// empties the slot.
    put_back: bool,
    /// Who takes a leaving receiver off waits while a claimant has its record in
    /// hand; when false it takes the slot for empty.
    leaver_waits_claim: bool,
    /// The evicting owner waits while a claimant has the record in hand; when false
    /// it takes the slot for empty.
    evict_waits_claim: bool,
    /// A thread goes on, or is freed, only once its wait word is idle.
    waits_idle: bool,
    /// A call that has yet to go past receivers whose waits are over scans the slots
    /// in its first hold; when false it goes on without.
    scan_before_window: bool,
    /// The parker reads its own capability's header after it publishes.
    recheck_cap: bool,
    /// That read is `SeqCst`; when false it runs before the publish.
    sc_cap_load: bool,
    /// The free's drain runs a `SeqCst` fence before its first read.
    free_fence: bool,
    /// The parker's record is tentative until its reads pass; when false it is
    /// live at once.
    tentative: bool,
    /// A receive on the locked path reads its own capability's header under
    /// the lock.
    recheck_cap_locked: bool,
    /// The free's drain raises the endpoint's round once it has visited every
    /// CPU's slot; when false, before it visits the first.
    raise_after_slots: bool,
    /// A call takes no queued receiver of a round before the endpoint's, whose
    /// receive a cut has ended; when false it takes the first queued.
    skip_ended: bool,
    /// A receive on the locked path reads its own capability's header before
    /// the receivers count; when false, after it.
    cap_before_count: bool,
    /// The free's close of the slot's header is a Release, so whoever reads it
    /// reads the count's decrement; when false it is seen before the decrement.
    release_close: bool,
    /// A receive marks its capability as used in its lookup.
    mark_used: bool,
    /// The parker's header read asks for a used and unbarred capability too;
    /// when false, only for one in its slot.
    recheck_use: bool,
    /// A call bars the capability it carries until its drain is over; when
    /// false it clears the use before the drain.
    bar_drain: bool,
    /// A call's transfer bars the capability as it reads its use; when false
    /// it reads the use alone.
    bar_transfer: bool,
}

impl Protocol
{
    const KERNEL: Self = Self {
        sc_publish: true,
        sc_send_nonempty: true,
        recheck_after_publish: true,
        rescan_after_queue: true,
        stamp_claim: true,
        take_transit: true,
        skip_taken: true,
        mark_linked: true,
        drain_waits_transits: true,
        drain_comes_again: true,
        put_back: true,
        leaver_waits_claim: true,
        evict_waits_claim: true,
        waits_idle: true,
        scan_before_window: true,
        recheck_cap: true,
        sc_cap_load: true,
        free_fence: true,
        tentative: true,
        recheck_cap_locked: true,
        raise_after_slots: true,
        skip_ended: true,
        cap_before_count: true,
        release_close: true,
        mark_used: true,
        recheck_use: true,
        bar_drain: true,
        bar_transfer: true,
    };
}

/// A slot's three words: the stamp, the queue as its endpoint plus one (0
/// for none), and the receiver as its TCB address plus one (0 for none).
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
struct Word
{
    stamp: u64,
    queue: u8,
    receiver: u8,
}

/// The fake address of queue or TCB number `n` (plus one): compared, never
/// dereferenced, as the slot's words are.
fn fake<T>(n: u8) -> *mut T
{
    core::ptr::without_provenance_mut(usize::from(n) * 64)
}

fn unfake<T>(p: *mut T) -> u8
{
    u8::try_from(p.addr() / 64).unwrap()
}

impl Word
{
    /// Run `f` on a real slot holding this word, and keep what it leaves.
    fn real<R>(&mut self, f: impl FnOnce(&RecvParkSlot) -> R) -> R
    {
        let slot = RecvParkSlot::new();
        slot.stamp.store(self.stamp, Relaxed);
        slot.queue.store(fake(self.queue), Relaxed);
        slot.receiver.store(fake(self.receiver), Relaxed);
        let out = f(&slot);
        *self = Self {
            stamp: slot.stamp.load(Relaxed),
            queue: unfake(slot.queue.load(Relaxed)),
            receiver: unfake(slot.receiver.load(Relaxed)),
        };
        out
    }

    fn record(mut self) -> (u8, u8, ParkRecord)
    {
        let rec = self.real(RecvParkSlot::scan);
        (unfake(rec.queue), unfake(rec.receiver), rec)
    }
}

/// A store waiting in an agent's buffer.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Store
{
    Slot
    {
        cpu: usize, idx: usize, word: Word
    },
    Hint
    {
        ep: usize, cpu: usize, idx: usize
    },
    SendNonempty
    {
        ep: usize, set: bool
    },
    Receivers
    {
        ep: usize, count: u8
    },
    /// The free of capability `cap`, its slot's header no longer resolving.
    Freed
    {
        cap: usize
    },
    /// A receive's mark on capability `cap`.
    Used
    {
        cap: usize
    },
    /// A call's bar on capability `cap`.
    Barred
    {
        cap: usize
    },
}

/// What a capability's slot header says of it.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Cap
{
    /// It is in its slot, no free of it begun.
    held: bool,
    used: bool,
    barred: bool,
}

impl Cap
{
    /// `HeaderWord::owes_end`.
    fn owes_end(self) -> bool
    {
        self.used || self.barred
    }

    /// `HeaderWord::receivable`, or a read of the slot alone in the variant
    /// that asks for no more.
    fn receivable(self, p: Protocol) -> bool
    {
        self.held && (!p.recheck_use || (self.used && !self.barred))
    }

    fn apply(&mut self, s: Store, cap: usize)
    {
        match s
        {
            Store::Freed { cap: c } if c == cap => self.held = false,
            Store::Used { cap: c } if c == cap => self.used = true,
            Store::Barred { cap: c } if c == cap => self.barred = true,
            Store::Freed { .. }
            | Store::Used { .. }
            | Store::Barred { .. }
            | Store::Slot { .. }
            | Store::Hint { .. }
            | Store::SendNonempty { .. }
            | Store::Receivers { .. } =>
            {}
        }
    }
}

/// One endpoint.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
struct Ep
{
    /// The agent holding the lock.
    lock: Option<usize>,
    /// The receive queue, by thread.
    fifo: Vec<usize>,
    /// The send queue, by agent.
    senders: Vec<usize>,
    send_nonempty: bool,
    receivers: u8,
    /// The round of the cuts, which the receivers that join the queue record.
    round: u32,
    /// The round of the calls that go past receivers, recorded in the same way.
    joins: u32,
    /// Each CPU's slot hint.
    hint: [usize; CPUS],
    drained: bool,
    freed: bool,
}

/// What links a thread.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Loc
{
    /// Nothing.
    Nowhere,
    /// Its record in a slot, under `stamp`.
    Slot
    {
        cpu: usize, idx: usize, stamp: u64
    },
    /// Its endpoint's receive queue.
    Fifo,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Thread
{
    /// The TCB's address; a reused TCB has a dead thread's.
    addr: u8,
    /// The endpoint of its current wait.
    ep: usize,
    loc: Loc,
    /// Its wait word.
    word: u32,
    /// Whether it has gone on from its last wait, or been freed: no event has any
    /// business with it.
    gone: bool,
    /// Its last record, in the slot its TCB names: the CPU, the slot and the
    /// stamp.
    last: Option<(usize, usize, u64)>,
    /// The capability it receives through.
    cap: usize,
    /// The endpoint's rounds when it joined the queue.
    round: u32,
    joined: u32,
    /// The agents, by bit, whose free its current wait came before: each
    /// must end it.
    owed: u8,
    /// Whether an upcall is pending for it, so its wait's commit refuses.
    upcall: bool,
    /// The call that ended its current wait, and wakes it with its last step.
    waker: Option<usize>,
    /// What its current receive was refused with under the lock.
    refused: Option<Refusal>,
}

impl Thread
{
    fn is_live(&self) -> bool
    {
        WaitWord::of_raw(self.word).is_live()
    }

    fn is_linked(&self) -> bool
    {
        WaitWord::of_raw(self.word).is_linked()
    }

    /// Whether an event has ended its wait and still owes it the wake.
    fn is_owed(&self) -> bool
    {
        WaitWord::of_raw(self.word).is_owed()
    }

    /// Whether somebody is about to take it off.
    fn is_leaving(&self) -> bool
    {
        WaitWord::of_raw(self.word).peek().2 == Mark::Leaving
    }
}

/// What an agent does.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Role
{
    /// Thread `t` parks on `ep` from `cpu`.
    Park
    {
        t: usize, ep: usize
    },
    /// A call on `ep` from `cpu` that tries the local slot first.
    Local
    {
        ep: usize
    },
    /// A call on `ep` that takes the slow path.
    Slow
    {
        ep: usize
    },
    /// `by` ends the wait of thread `t` from outside, and the thread goes on, or is
    /// freed when `by` owes it no wake.
    End
    {
        t: usize, by: Ender
    },
    /// The free of `cap`, the last Receive capability on `ep`, the drain of
    /// `ep`, and its dealloc after when `dealloc`. A burial of `cap` is the
    /// same two writes, with any number of the others' steps before the drain:
    /// the drain is then another CPU's, which reads both, since the derivation
    /// lock passes between them.
    Drain
    {
        ep: usize,
        cap: usize,
        dealloc: Free,
    },
    /// The free of the Receive capability `cap` on `ep`, which has another,
    /// and the drain that ends the endpoint's receives, one a hold, when a
    /// receive came through `cap`.
    Interrupt
    {
        ep: usize, cap: usize
    },
    /// A call that carries `cap` on `ep`, which has another: the end of the
    /// receives as [`Role::Interrupt`]'s, behind a bar, then the transfer,
    /// which moves the capability or refuses.
    Send
    {
        ep: usize, cap: usize
    },
}

/// How far a drain that ends an endpoint's receives has come.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum At
{
    /// At CPU `k`'s slot, with the round it raised first, in the variant that
    /// does.
    Slots
    {
        k: usize, own: Option<u32>
    },
    /// At the queue, having raised the round to `own`.
    Queue
    {
        own: u32
    },
}

/// Whether a drain frees its endpoint after.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Free
{
    Keep,
    Dealloc,
}

/// When an agent may start.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Start
{
    Now,
    /// Once agent `a` is done.
    After(usize),
    /// Once the call `a` holds the endpoint no longer: it is done, or its caller blocks.
    LetGo(usize),
    /// Once thread `t` has begun its wait, in a slot, its record settled, or on its
    /// queue.
    Parked(usize),
}

/// A record a claimant has won, whose receiver's wait it is ending.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct InHand
{
    cpu: usize,
    idx: usize,
    /// The record's stamp as the claimant read it, so with [`super::PARK_TRANSIT`]
    /// for one in transit.
    stamp: u64,
    t: usize,
    /// Whether the receive's capability was gone when a call won the record.
    stale: bool,
    then: Then,
}

/// Who has a record in hand, and where it goes on.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Then
{
    /// A call on the record's own CPU, holding no lock.
    Local,
    /// A call under the endpoint's lock, at CPU `k`'s slot.
    Slow
    {
        k: usize, scan: Scan
    },
    /// The drain of the endpoint, at CPU `k`'s slot.
    Drain
    {
        k: usize
    },
    /// The drain that ends the endpoint's receives, at CPU `k`'s slot.
    Cut
    {
        k: usize, own: Option<u32>
    },
}

/// Where a slow call's scan of the slots stands: before it queued or after, and how
/// far the call has come past the receive queue.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Scan
{
    queued: bool,
    /// The pass that has to go on in another hold.
    pass: Option<Pass>,
}

/// What a call found in the receive queue in one hold.
enum Found
{
    One(usize),
    Nobody,
    More,
}

/// An agent's program counter.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Pc
{
    Init,
    // The park.
    /// The lookup's mark on the capability.
    PMark,
    PChoose,
    PEvict
    {
        idx: usize,
        stamp: u64,
    },
    PEvictLock
    {
        idx: usize,
        x: usize,
        ep2: usize,
    },
    PEvictLink
    {
        idx: usize,
        x: usize,
        ep2: usize,
    },
    PEvictUnlock
    {
        idx: usize,
        ep2: usize,
    },
    PHint
    {
        idx: usize,
    },
    PPublish
    {
        idx: usize,
        /// Whether the capability was held, read ahead of the publish by the
        /// variant whose load may run early.
        early: Option<bool>,
    },
    PReadSn
    {
        idx: usize,
        stamp: u64,
    },
    PReadRecv
    {
        idx: usize,
        stamp: u64,
    },
    PReadCap
    {
        idx: usize,
        stamp: u64,
    },
    /// The record's settling: live when `waits`, else empty.
    PSettle
    {
        idx: usize,
        stamp: u64,
        waits: bool,
    },
    PReclaim
    {
        stamp: u64,
        idx: usize,
    },
    PSlowLock,
    /// Under the lock, reading whether the receive may go on: what it has read
    /// of its capability's header and of the receivers count.
    PSlow
    {
        held: Option<bool>,
        left: Option<bool>,
    },
    /// The commit of a wait that an upcall refuses.
    PCommit,
    // A claimant with a record in hand.
    /// The exchange of the receiver's wait word.
    HMeet(InHand),
    /// The end of the claim: the slot is emptied, or the record put back.
    HLetGo(InHand, Met),
    /// The word of a receiver whose wait was over says that it is off.
    HOff(InHand),
    // The local call.
    LClaim
    {
        idx: usize,
        stamp: u64,
    },
    // The slow call.
    SLock,
    SCheck,
    SHint
    {
        k: usize,
        scan: Scan,
    },
    SSlot
    {
        k: usize,
        idx: usize,
        scan: Scan,
    },
    SClaim
    {
        k: usize,
        idx: usize,
        stamp: u64,
        scan: Scan,
    },
    SQueue
    {
        pass: Option<Pass>,
    },
    SSn
    {
        pass: Option<Pass>,
    },
    /// Between two holds of a call that has receivers to go past.
    SWindow
    {
        pass: Pass,
    },
    /// The next of those holds.
    SPast
    {
        pass: Pass,
    },
    SQueued,
    // The end from outside, and the thread as it goes on from its wait.
    EWake,
    /// The thread runs again, and marks itself as leaving if something links it.
    FLeave,
    // The way of a leaving thread out of its slot or queue.
    QLock,
    QCheck,
    QClaim
    {
        cpu: usize,
        idx: usize,
        stamp: u64,
    },
    QUnlock,
    /// Its word says that it is off.
    QOff,
    /// The thread goes on once its word is idle.
    FIdle,
    // The last capability's free and the drain.
    /// The free's second write: the header's close, or the count's decrement
    /// in the variant whose close is seen first.
    DFreed,
    DLock,
    DPop,
    DHint
    {
        k: usize,
    },
    DSlot
    {
        k: usize,
        idx: usize,
    },
    DClaim
    {
        k: usize,
        idx: usize,
        stamp: u64,
    },
    DFifo,
    /// The look, under the lock, whether anything is left, at CPU `k`'s slot.
    DLeft
    {
        k: usize,
        left: bool,
    },
    DAgain,
    DUnlock,
    DWHint
    {
        k: usize,
    },
    /// The wait on CPU `k`'s hinted slot, with the count of the transit it
    /// first read there.
    DWSlot
    {
        k: usize,
        idx: usize,
        count: Option<u64>,
    },
    DFree,
    // The free and the drain that ends the receives.
    IFence,
    ILock
    {
        at: At,
    },
    INext
    {
        at: At,
    },
    ISlot
    {
        k: usize,
        idx: usize,
        own: Option<u32>,
    },
    IClaim
    {
        k: usize,
        idx: usize,
        stamp: u64,
        own: Option<u32>,
    },
    IUnlock
    {
        at: At,
    },
    // The call that carries a capability, after its drain.
    /// The end of the use and of the bar.
    XEnd,
    /// The transfer's bar, under the derivation lock.
    XBar,
    /// The transfer's free, under the derivation lock.
    XFree,
    // Every role.
    Unlock
    {
        ep: usize,
    },
    Done,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Agent
{
    role: Role,
    /// The CPU it runs on, for the roles that run on one: its section runs
    /// with interrupts off, so no other agent of the CPU interleaves.
    cpu: Option<usize>,
    start: Start,
    pc: Pc,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct State
{
    slots: [[Word; SLOTS]; CPUS],
    last_stamp: [u64; CPUS],
    eps: [Ep; EPS],
    threads: Vec<Thread>,
    agents: Vec<Agent>,
    bufs: Vec<Vec<Store>>,
    /// The agent whose interrupts-off section runs on each CPU.
    cpu_owner: [Option<usize>; CPUS],
    /// Each capability's slot header, as memory holds it.
    caps: [Cap; CAPS],
    /// The agent that holds `DERIVATION_LOCK` for more than one step.
    deriv: Option<usize>,
    /// Whether the free of each capability that left another on its endpoint
    /// is over, its drain included, by a delete or by a call's transfer.
    ended: [bool; CAPS],
    /// Whether the cut that follows the free of each such capability is made:
    /// no call takes a receive made through it from then on, although the
    /// drain has yet to wake its receiver.
    cut: [bool; CAPS],
    /// The first property broken.
    bad: Option<&'static str>,
}

impl State
{
    fn new(threads: &[(u8, usize)], agents: &[(Role, Option<usize>, Start)]) -> Self
    {
        let mut eps: [Ep; EPS] = Default::default();
        for ep in &mut eps
        {
            ep.receivers = 1;
        }
        Self {
            slots: [[Word::default(); SLOTS]; CPUS],
            last_stamp: [0; CPUS],
            eps,
            threads: threads
                .iter()
                .map(|&(addr, ep)| Thread {
                    addr,
                    ep,
                    loc: Loc::Nowhere,
                    word: 0,
                    gone: false,
                    last: None,
                    cap: 0,
                    round: 0,
                    joined: 0,
                    owed: 0,
                    upcall: false,
                    waker: None,
                    refused: None,
                })
                .collect(),
            agents: agents
                .iter()
                .map(|&(role, cpu, start)| Agent {
                    role,
                    cpu,
                    start,
                    pc: Pc::Init,
                })
                .collect(),
            bufs: vec![Vec::new(); agents.len()],
            cpu_owner: [None; CPUS],
            caps: [Cap {
                held: true,
                used: false,
                barred: false,
            }; CAPS],
            deriv: None,
            ended: [false; CAPS],
            cut: [false; CAPS],
            bad: None,
        }
    }

    /// Have thread `t` receive through capability `cap` rather than 0.
    fn through(mut self, t: usize, cap: usize) -> Self
    {
        self.threads[t].cap = cap;
        self
    }

    /// Have a receive have come through capability `cap`.
    fn used(mut self, cap: usize) -> Self
    {
        self.caps[cap].used = true;
        self
    }

    /// Give thread `t` a pending upcall, which refuses its wait's commit.
    fn upcall(mut self, t: usize) -> Self
    {
        self.threads[t].upcall = true;
        self
    }

    /// Look at the receivers in `ep`'s queue for a call, as [`RecvQueue::end_wait`]
    /// does in one hold: from the head, or from the newest while the head's receive has
    /// been cut, when `p` leaves those of a cut alone.
    fn seek(&mut self, p: Protocol, ep: usize, pass: &mut Pass) -> Found
    {
        let cut = |s: &Self, t: usize| round_before(s.threads[t].round, s.eps[ep].round);
        let mut fifo = self.eps[ep].fifo.clone();
        let newest_first = p.skip_ended && fifo.first().is_some_and(|&t| cut(self, t));
        if newest_first
        {
            fifo.retain(|&t| !cut(self, t));
            fifo.reverse();
        }
        let mut met = 0;
        for t in fifo
        {
            if pass.leaves(self.threads[t].joined, self.eps[ep].joins)
            {
                if newest_first
                {
                    continue;
                }
                break;
            }
            if met == PAST_PER_HOLD
            {
                pass.goes_on(&mut self.eps[ep].joins);
                return Found::More;
            }
            if self.end_queued(t, ep) == Met::Waiting
            {
                return Found::One(t);
            }
            met += 1;
        }
        Found::Nobody
    }

    /// End the wait of thread `t`, on `ep`'s queue, for a holder of its lock, and take
    /// it off unless it is leaving.
    fn end_queued(&mut self, t: usize, ep: usize) -> Met
    {
        let met = self.meet(t);
        if met != Met::Leaving
        {
            self.eps[ep].fifo.retain(|&x| x != t);
            self.threads[t].loc = Loc::Nowhere;
        }
        if met == Met::Over
        {
            self.word(t, WaitWord::unlinked);
        }
        met
    }

    /// Put thread `t` on its endpoint's queue before any agent runs.
    fn queued(mut self, t: usize) -> Self
    {
        self.link(t);
        self.caps[self.threads[t].cap].used = true;
        self
    }

    /// Have the wait of thread `t`, which a slot or a queue links, be over before any
    /// agent runs: the timer has woken the thread, and it has yet to run.
    fn over(mut self, t: usize) -> Self
    {
        self.word(t, |word| word.end(Ender::Timer));
        self.word(t, WaitWord::settle);
        self
    }

    /// Have the wait of thread `t`, which a slot or a queue links, be over before any
    /// agent runs, by who ends the thread and has yet to take it off.
    fn leaving(mut self, t: usize) -> Self
    {
        self.word(t, |word| word.end(Ender::Wakeless));
        self
    }

    /// Begin a wait of thread `t` on its endpoint's queue.
    fn link(&mut self, t: usize)
    {
        self.word(t, |word| word.arm(Named::InQueue));
        self.join(t);
    }

    /// Append thread `t` to its endpoint's queue.
    fn join(&mut self, t: usize)
    {
        let ep = &mut self.eps[self.threads[t].ep];
        ep.fifo.push(t);
        self.threads[t].round = ep.round;
        self.threads[t].joined = ep.joins;
        self.threads[t].loc = Loc::Fifo;
        self.threads[t].last = None;
    }

    /// Record thread `t` as parked in slot `idx` of `cpu` before any agent
    /// runs, with its endpoint's hint naming the slot.
    fn parked(mut self, t: usize, cpu: usize, idx: usize) -> Self
    {
        self.last_stamp[cpu] += 1;
        let stamp = self.last_stamp[cpu];
        let th = &mut self.threads[t];
        th.loc = Loc::Slot { cpu, idx, stamp };
        th.last = Some((cpu, idx, stamp));
        self.slots[cpu][idx] = Word {
            stamp,
            queue: u8::try_from(th.ep + 1).unwrap(),
            receiver: th.addr + 1,
        };
        self.eps[th.ep].hint[cpu] = idx;
        self.caps[th.cap].used = true;
        self.word(t, |word| word.arm(Named::InQueue));
        self
    }

    fn fail(&mut self, why: &'static str)
    {
        if self.bad.is_none()
        {
            self.bad = Some(why);
        }
    }

    // Memory, through agent `a`'s store buffer.

    fn load_slot(&self, a: usize, cpu: usize, idx: usize) -> Word
    {
        self.bufs[a]
            .iter()
            .rev()
            .find_map(|s| match *s
            {
                Store::Slot {
                    cpu: c,
                    idx: i,
                    word,
                } if c == cpu && i == idx => Some(word),
                Store::Slot { .. }
                | Store::Hint { .. }
                | Store::SendNonempty { .. }
                | Store::Receivers { .. }
                | Store::Freed { .. }
                | Store::Used { .. }
                | Store::Barred { .. } => None,
            })
            .unwrap_or(self.slots[cpu][idx])
    }

    fn load_hint(&self, a: usize, ep: usize, cpu: usize) -> usize
    {
        self.bufs[a]
            .iter()
            .rev()
            .find_map(|s| match *s
            {
                Store::Hint { ep: e, cpu: c, idx } if e == ep && c == cpu => Some(idx),
                Store::Slot { .. }
                | Store::Hint { .. }
                | Store::SendNonempty { .. }
                | Store::Receivers { .. }
                | Store::Freed { .. }
                | Store::Used { .. }
                | Store::Barred { .. } => None,
            })
            .unwrap_or(self.eps[ep].hint[cpu])
    }

    fn load_sn(&self, a: usize, ep: usize) -> bool
    {
        self.bufs[a]
            .iter()
            .rev()
            .find_map(|s| match *s
            {
                Store::SendNonempty { ep: e, set } if e == ep => Some(set),
                Store::Slot { .. }
                | Store::Hint { .. }
                | Store::SendNonempty { .. }
                | Store::Receivers { .. }
                | Store::Freed { .. }
                | Store::Used { .. }
                | Store::Barred { .. } => None,
            })
            .unwrap_or(self.eps[ep].send_nonempty)
    }

    fn load_receivers(&self, a: usize, ep: usize) -> u8
    {
        self.bufs[a]
            .iter()
            .rev()
            .find_map(|s| match *s
            {
                Store::Receivers { ep: e, count } if e == ep => Some(count),
                Store::Slot { .. }
                | Store::Hint { .. }
                | Store::SendNonempty { .. }
                | Store::Receivers { .. }
                | Store::Freed { .. }
                | Store::Used { .. }
                | Store::Barred { .. } => None,
            })
            .unwrap_or(self.eps[ep].receivers)
    }

    fn load_cap(&self, a: usize, cap: usize) -> Cap
    {
        let mut word = self.caps[cap];
        for &s in &self.bufs[a]
        {
            word.apply(s, cap);
        }
        word
    }

    /// Agent `a`'s read-modify-write of capability `cap`'s header, whose
    /// store is `s`; returns the word before. A word that owes an end is
    /// changed when the agent's next fence, or the buffer, gets to it.
    fn change_cap(&mut self, a: usize, cap: usize, s: Store) -> Cap
    {
        self.drain_buffer(a);
        let before = self.caps[cap];
        let order = order(!before.owes_end());
        self.store(a, s, order);
        before
    }

    /// Whether thread `t` waits where an event finds it: on its queue, or in a slot
    /// with its record settled and in no claimant's hand.
    fn waits(&self, t: usize) -> bool
    {
        self.threads[t].is_live()
            && match self.threads[t].loc
            {
                Loc::Slot { cpu, idx, stamp } =>
                {
                    self.slots[cpu][idx].stamp & !super::PARK_TRANSIT == stamp
                }
                Loc::Fifo => true,
                Loc::Nowhere => false,
            }
    }

    /// The free of capability `cap` is over: no receive made through it waits.
    fn end_cap(&mut self, cap: usize)
    {
        self.ended[cap] = true;
        if (0..self.threads.len()).any(|t| self.threads[t].cap == cap && self.waits(t))
        {
            self.fail(STALE_WAITS);
        }
    }

    /// Charge agent `a` with the end of every receive that waits on `ep`.
    fn owe_waiting(&mut self, a: usize, ep: usize)
    {
        for t in 0..self.threads.len()
        {
            if self.threads[t].ep == ep && self.waits(t)
            {
                self.threads[t].owed |= 1 << a;
            }
        }
    }

    fn commit(&mut self, s: Store)
    {
        match s
        {
            Store::Slot { cpu, idx, word } => self.slots[cpu][idx] = word,
            Store::Hint { ep, cpu, idx } => self.eps[ep].hint[cpu] = idx,
            Store::SendNonempty { ep, set } => self.eps[ep].send_nonempty = set,
            Store::Receivers { ep, count } => self.eps[ep].receivers = count,
            Store::Freed { cap } | Store::Used { cap } | Store::Barred { cap } =>
            {
                self.caps[cap].apply(s, cap);
            }
        }
    }

    fn drain_buffer(&mut self, a: usize)
    {
        for s in core::mem::take(&mut self.bufs[a])
        {
            self.commit(s);
        }
    }

    fn store(&mut self, a: usize, s: Store, order: Order)
    {
        match order
        {
            Order::SeqCst =>
            {
                self.drain_buffer(a);
                self.commit(s);
            }
            Order::Buffered => self.bufs[a].push(s),
        }
    }

    // Locks.

    fn touch(&mut self, ep: usize)
    {
        if self.eps[ep].freed
        {
            self.fail(FREED);
        }
    }

    /// Take `ep`'s lock for agent `a`; false while another holds it.
    fn lock(&mut self, a: usize, ep: usize) -> bool
    {
        self.touch(ep);
        if self.eps[ep].lock.is_some()
        {
            return false;
        }
        self.eps[ep].lock = Some(a);
        true
    }

    fn holds_lock(&self, a: usize) -> bool
    {
        self.eps.iter().any(|e| e.lock == Some(a))
    }

    fn refresh_send_ready(&mut self, a: usize, ep: usize)
    {
        let set = !self.eps[ep].senders.is_empty();
        self.store(a, Store::SendNonempty { ep, set }, Order::SeqCst);
    }

    // Wait words and claims.

    /// Run `f` on the real wait word of thread `t`, which has not gone on.
    fn word<R>(&mut self, t: usize, f: impl FnOnce(&WaitWord) -> R) -> R
    {
        if self.threads[t].gone
        {
            self.fail(GONE);
        }
        let word = WaitWord::of_raw(self.threads[t].word);
        let out = f(&word);
        self.threads[t].word = word.raw();
        out
    }

    /// An event's exchange of the word of thread `t`, which something links.
    fn meet(&mut self, t: usize) -> Met
    {
        if !self.threads[t].is_linked()
        {
            self.fail(GONE);
            return Met::Leaving;
        }
        self.word(t, WaitWord::meet)
    }

    /// The wake of thread `t` by who ended its wait.
    fn wake(&mut self, t: usize)
    {
        if !self.threads[t].is_owed()
        {
            self.fail(GONE);
            return;
        }
        self.word(t, WaitWord::settle);
    }

    /// Whether a receive of thread `t` that a call takes now goes through a capability
    /// whose free is over.
    fn is_stale(&self, t: usize) -> bool
    {
        let cap = self.threads[t].cap;
        self.ended[cap] || self.cut[cap]
    }

    /// Give the call `a` the receiver `t`, whose wait it ended on the queue.
    fn take_queued(&mut self, a: usize, t: usize)
    {
        if self.is_stale(t)
        {
            self.fail(STALE_TOOK_CALL);
        }
        self.threads[t].waker = Some(a);
    }

    /// Take the queued call `a` off the send queue of `ep`.
    fn unqueue(&mut self, a: usize, ep: usize)
    {
        self.eps[ep].senders.retain(|&x| x != a);
        self.refresh_send_ready(a, ep);
    }

    /// End the wait of the caller `a`, which was on the send queue: one between two
    /// holds of its call finds it there.
    fn end_sender(&mut self, a: usize)
    {
        if self.agents[a].pc == Pc::SQueued
        {
            self.agents[a].pc = Pc::Done;
        }
    }

    /// The claim of slot `idx` of `cpu`, read as `rec` (its receiver word as
    /// `receiver`), by agent `a` for `ep`: a read-modify-write, so the
    /// agent's buffer drains first. A live record is claimed by
    /// [`RecvParkSlot::claim_pinning`], and an untaken transit is taken.
    fn claim_slot(
        &mut self,
        p: Protocol,
        a: usize,
        (cpu, idx): (usize, usize),
        (receiver, rec): (u8, ParkRecord),
        ep: usize,
        then: Then,
    ) -> Option<InHand>
    {
        self.drain_buffer(a);
        let word = &mut self.slots[cpu][idx];
        let mut stamp = rec.stamp;
        let won = if rec.untaken_transit()
        {
            word.real(|s| s.take_in_transit(stamp))
        }
        else if p.stamp_claim
        {
            word.real(|s| s.claim_pinning(stamp))
        }
        else
        {
            stamp = word.stamp;
            word.receiver == receiver && receiver != 0 && word.real(|s| s.claim_pinning(stamp))
        };
        if !won
        {
            return None;
        }
        // The occupant whose record it is.
        let held = self.threads.iter().position(|t| {
            t.addr + 1 == receiver
                && matches!(t.loc, Loc::Slot { cpu: c, idx: i, .. } if c == cpu && i == idx)
        });
        let Some(t) = held
        else
        {
            self.fail("a claim of a slot no parked thread holds");
            return None;
        };
        if self.threads[t].ep != ep
        {
            self.fail("a claim of a receiver parked on another endpoint");
        }
        let call = matches!(then, Then::Local | Then::Slow { .. });
        Some(InHand {
            cpu,
            idx,
            stamp,
            t,
            stale: call && self.is_stale(t),
            then,
        })
    }

    /// The end of the claim of `h`, whose receiver's wait was found as `met`: a
    /// Release store after the exchange, modelled as reaching memory at
    /// once, which keeps the two in program order as TSO does.
    fn let_go(&mut self, p: Protocol, a: usize, h: InHand, met: Met)
    {
        self.drain_buffer(a);
        let stays = met == Met::Leaving && p.put_back;
        let word = &mut self.slots[h.cpu][h.idx];
        if h.stamp & super::PARK_TRANSIT == 0
        {
            word.real(|s| s.end_pin(h.stamp, if stays { Stays::Yes } else { Stays::No }));
        }
        else if stays
        {
            word.real(|s| s.put_back_in_transit(h.stamp));
        }
        if !stays
        {
            self.threads[h.t].loc = Loc::Nowhere;
        }
    }

    /// Where agent `a`, at `ep`, goes on once it is done with `h`, whose receiver's
    /// wait it has ended or found over.
    fn after(&mut self, a: usize, ep: usize, h: InHand, met: Met) -> Pc
    {
        let ended = met == Met::Waiting;
        match h.then
        {
            Then::Local | Then::Slow { .. } if ended =>
            {
                if h.stale
                {
                    self.fail(STALE_TOOK_CALL);
                }
                self.threads[h.t].waker = Some(a);
            }
            Then::Drain { .. } | Then::Cut { .. } if ended => self.wake(h.t),
            Then::Local | Then::Slow { .. } | Then::Drain { .. } | Then::Cut { .. } =>
            {}
        }
        match h.then
        {
            Then::Local if ended => Pc::Done,
            Then::Local => Pc::SLock,
            Then::Slow { scan, .. } if ended =>
            {
                if scan.queued
                {
                    self.unqueue(a, ep);
                }
                Pc::Unlock { ep }
            }
            Then::Slow { k, scan } => Pc::SHint { k: k + 1, scan },
            Then::Drain { k } => Pc::DHint { k: k + 1 },
            Then::Cut { k, own } =>
            {
                let at = At::Slots { k: k + 1, own };
                if ended
                {
                    Pc::IUnlock { at }
                }
                else
                {
                    Pc::INext { at }
                }
            }
        }
    }

    fn thread_at(&self, cpu: usize, idx: usize, stamp: u64) -> Option<usize>
    {
        self.threads
            .iter()
            .position(|t| t.loc == Loc::Slot { cpu, idx, stamp })
    }
}

/// The property that a call took, or a queued caller was bound to, a receive
/// made through a capability whose free was over.
const STALE_TOOK_CALL: &str = "a call taken by a receive whose capability had gone";

/// The property that a receive that waited before a free outlasted its drain.
const NOT_ENDED: &str = "a receive that waited before the free outlasted its drain";

/// The property that a receive made through a capability whose free was over
/// was left waiting.
const STALE_WAITS: &str = "a receive left waiting whose capability has gone";

/// The property that a receive was refused with `Interrupted`, which says that
/// another Receive capability is left, when its own was the last.
const LAST_INTERRUPTED: &str = "a receive refused as interrupted whose capability was the last";

/// The property that an event reached a thread for a wait which it had gone on from,
/// or that nothing linked it for.
const GONE: &str = "an event touches a thread that has gone on";

/// The property that a step reached an endpoint after its dealloc, as a thread does that
/// is still to leave it.
const FREED: &str = "an access to a freed endpoint";

/// The property that an evicting CPU published over a record in a claimant's hand.
const OVER_CLAIM: &str = "a record published over one in a claimant's hand";

/// The property that a call and a receiver that waits were left beside each other.
const LOST: &str = "a lost rendezvous: a queued sender and a receiver that waits";

/// The endpoint at which an agent with one looks for receivers.
fn endpoint(role: Role) -> Option<usize>
{
    match role
    {
        Role::Local { ep }
        | Role::Slow { ep }
        | Role::Drain { ep, .. }
        | Role::Interrupt { ep, .. }
        | Role::Send { ep, .. } => Some(ep),
        Role::Park { .. } | Role::End { .. } => None,
    }
}

/// What a claim of a live or transient record may take, by a holder of the lock of the
/// endpoint that it names.
fn takes(p: Protocol, rec: &ParkRecord) -> bool
{
    rec.is_live() || (rec.untaken_transit() && p.take_transit)
}

/// How a modelled store reaches memory.
#[derive(Clone, Copy)]
enum Order
{
    SeqCst,
    Buffered,
}

#[expect(
    clippy::fn_params_excessive_bools,
    reason = "the flag is the protocol choice the model varies, read from a Protocol field"
)]
fn order(sc: bool) -> Order
{
    if sc { Order::SeqCst } else { Order::Buffered }
}

/// Whether agent `a` may take a step now.
fn startable(s: &State, a: usize) -> bool
{
    let ag = s.agents[a];
    let started = match ag.start
    {
        Start::Now => true,
        Start::After(b) => s.agents[b].pc == Pc::Done,
        Start::LetGo(b) => matches!(s.agents[b].pc, Pc::Done | Pc::SQueued),
        Start::Parked(t) => match s.threads[t].loc
        {
            Loc::Slot { cpu, idx, .. } => s.slots[cpu][idx].stamp & super::PARK_TENTATIVE == 0,
            Loc::Fifo => true,
            // An event may have ended the wait already, with the wake to come.
            Loc::Nowhere => s.threads[t].word != 0,
        },
    };
    let cpu_free = ag.cpu.is_none_or(|c| s.cpu_owner[c].is_none_or(|o| o == a));
    (ag.pc != Pc::Init || started) && cpu_free
}

/// One step of agent `a` from `s`, or `None` when it can take none.
#[expect(
    clippy::too_many_lines,
    reason = "one arm per program counter of the modelled paths"
)]
fn step(p: Protocol, s: &State, a: usize) -> Option<State>
{
    if s.agents[a].pc == Pc::Done || s.agents[a].pc == Pc::SQueued || !startable(s, a)
    {
        return None;
    }
    // Every debug assertion of the kernel's words holds up to the first broken
    // property, which ends the search.
    if s.bad.is_some()
    {
        return None;
    }
    let mut ns = s.clone();
    let ag = ns.agents[a];
    let cpu = ag.cpu.unwrap_or(0);
    if let Some(c) = ag.cpu
    {
        ns.cpu_owner[c] = Some(a);
    }
    let next = match (ag.role, ag.pc)
    {
        // The park of thread t on ep from cpu.
        (Role::Park { t, ep }, Pc::Init) =>
        {
            // A thread begins a wait once it has gone on from the last.
            if ns.threads[t].word != 0
            {
                return None;
            }
            ns.touch(ep);
            ns.threads[t].ep = ep;
            ns.threads[t].gone = false;
            ns.threads[t].last = None;
            ns.threads[t].refused = None;
            ns.threads[t].owed = 0;
            let cap = ns.load_cap(a, ns.threads[t].cap);
            if ns.load_receivers(a, ep) == 0 || !cap.held
            {
                Pc::Done
            }
            else if p.mark_used && !cap.owes_end()
            {
                Pc::PMark
            }
            else
            {
                Pc::PChoose
            }
        }
        (Role::Park { t, .. }, Pc::PMark) =>
        {
            // The publish, or the locked path's lock, orders it.
            let cap = ns.threads[t].cap;
            ns.store(a, Store::Used { cap }, Order::Buffered);
            Pc::PChoose
        }
        (Role::Park { t, ep }, Pc::PChoose) =>
        {
            let hint = ns.load_hint(a, ep, cpu);
            let sw = ns.load_slot(a, cpu, hint);
            let mine = usize::from(sw.queue) == ep + 1;
            if mine && sw.stamp != 0
            {
                // This CPU already holds a receiver of ep: the queue.
                Pc::PSlowLock
            }
            else if mine
            {
                Pc::PPublish {
                    idx: hint,
                    early: (!p.sc_cap_load)
                        .then(|| ns.load_cap(a, ns.threads[t].cap).receivable(p)),
                }
            }
            else if let Some(idx) = (0..SLOTS).find(|&i| ns.load_slot(a, cpu, i).stamp == 0)
            {
                Pc::PHint { idx }
            }
            else
            {
                let idx = (0..SLOTS)
                    .min_by_key(|&i| ns.load_slot(a, cpu, i).stamp)
                    .unwrap();
                Pc::PEvict {
                    idx,
                    stamp: ns.load_slot(a, cpu, idx).stamp & !super::PARK_PINNING,
                }
            }
        }
        (Role::Park { .. }, Pc::PEvict { idx, stamp }) =>
        {
            ns.drain_buffer(a);
            let (queue, _, rec) = ns.slots[cpu][idx].record();
            if rec.pinning() && p.evict_waits_claim
            {
                // Two accesses of its claimant away.
                return None;
            }
            if ns.slots[cpu][idx].real(|sw| sw.begin_transit(stamp))
            {
                let x = ns.thread_at(cpu, idx, stamp).unwrap();
                Pc::PEvictLock {
                    idx,
                    x,
                    ep2: usize::from(queue) - 1,
                }
            }
            else
            {
                // A claim emptied it first.
                Pc::PHint { idx }
            }
        }
        (Role::Park { .. }, Pc::PEvictLock { idx, x, ep2 }) =>
        {
            if !ns.lock(a, ep2)
            {
                return None;
            }
            Pc::PEvictLink { idx, x, ep2 }
        }
        (Role::Park { .. }, Pc::PEvictLink { idx, x, ep2 }) =>
        {
            let held = ns.slots[cpu][idx].stamp;
            if held & super::PARK_TAKEN == 0 || !p.skip_taken
            {
                if !ns.eps[ep2].senders.is_empty() && ns.threads[x].is_live()
                {
                    ns.fail("a receiver that waits linked past a queued sender");
                }
                if !ns.threads[x].is_linked()
                {
                    ns.fail("a receiver that was taken off linked to the queue");
                }
                ns.join(x);
                if p.mark_linked
                {
                    ns.slots[cpu][idx].real(|sw| sw.mark_linked(held));
                }
            }
            Pc::PEvictUnlock { idx, ep2 }
        }
        (Role::Park { .. }, Pc::PEvictUnlock { idx, ep2 }) =>
        {
            ns.eps[ep2].lock = None;
            Pc::PHint { idx }
        }
        (Role::Park { t, ep }, Pc::PHint { idx }) =>
        {
            ns.touch(ep);
            if ns.load_hint(a, ep, cpu) != idx
            {
                ns.store(a, Store::Hint { ep, cpu, idx }, Order::SeqCst);
            }
            Pc::PPublish {
                idx,
                early: (!p.sc_cap_load).then(|| ns.load_cap(a, ns.threads[t].cap).receivable(p)),
            }
        }
        (Role::Park { t, ep }, Pc::PPublish { idx, early }) =>
        {
            ns.last_stamp[cpu] += 1;
            let stamp = ns.last_stamp[cpu];
            let mut word = ns.load_slot(a, cpu, idx);
            if word.stamp != 0 && word.stamp & super::PARK_TRANSIT == 0
            {
                ns.fail(OVER_CLAIM);
                return Some(ns);
            }
            ns.word(t, |word| word.arm(Named::InQueue));
            let addr = ns.threads[t].addr;
            word.real(|sw| sw.publish(fake(u8::try_from(ep + 1).unwrap()), fake(addr + 1), stamp));
            if !p.tentative
            {
                word.stamp = stamp;
            }
            ns.store(a, Store::Slot { cpu, idx, word }, order(p.sc_publish));
            ns.threads[t].loc = Loc::Slot { cpu, idx, stamp };
            ns.threads[t].last = Some((cpu, idx, stamp));
            if early == Some(false)
            {
                Pc::PSettle {
                    idx,
                    stamp,
                    waits: false,
                }
            }
            else if p.recheck_after_publish
            {
                Pc::PReadSn { idx, stamp }
            }
            else
            {
                Pc::PSettle {
                    idx,
                    stamp,
                    waits: true,
                }
            }
        }
        (Role::Park { ep, .. }, Pc::PReadSn { idx, stamp }) =>
        {
            if ns.load_sn(a, ep)
            {
                Pc::PSettle {
                    idx,
                    stamp,
                    waits: false,
                }
            }
            else
            {
                Pc::PReadRecv { idx, stamp }
            }
        }
        (Role::Park { ep, .. }, Pc::PReadRecv { idx, stamp }) =>
        {
            if ns.load_receivers(a, ep) != 0 && p.recheck_cap && p.sc_cap_load
            {
                Pc::PReadCap { idx, stamp }
            }
            else
            {
                Pc::PSettle {
                    idx,
                    stamp,
                    waits: ns.load_receivers(a, ep) != 0,
                }
            }
        }
        (Role::Park { t, .. }, Pc::PReadCap { idx, stamp }) => Pc::PSettle {
            idx,
            stamp,
            waits: ns.load_cap(a, ns.threads[t].cap).receivable(p),
        },
        (Role::Park { .. }, Pc::PSettle { idx, stamp, waits }) if !p.tentative && !waits =>
        {
            Pc::PReclaim { stamp, idx }
        }
        (Role::Park { t, .. }, Pc::PSettle { idx, stamp, waits }) =>
        {
            if p.tentative
            {
                let mut word = ns.load_slot(a, cpu, idx);
                word.real(|sw| sw.settle(stamp, Settle::of(|| waits)));
                // A Release store.
                ns.store(a, Store::Slot { cpu, idx, word }, Order::Buffered);
            }
            if !waits
            {
                ns.threads[t].loc = Loc::Nowhere;
                ns.word(t, WaitWord::disarm);
                Pc::PSlowLock
            }
            else if ns.threads[t].upcall
            {
                Pc::PCommit
            }
            else
            {
                Pc::Done
            }
        }
        (Role::Park { t, .. }, Pc::PReclaim { stamp, idx }) =>
        {
            ns.drain_buffer(a);
            if ns.slots[cpu][idx].real(|sw| sw.claim(stamp))
            {
                // Its own claim: it runs on to the locked path.
                ns.threads[t].loc = Loc::Nowhere;
                ns.word(t, WaitWord::disarm);
                Pc::PSlowLock
            }
            else if ns.threads[t].upcall
            {
                Pc::PCommit
            }
            else
            {
                Pc::Done
            }
        }
        // The commit, which an upcall refuses: it ends the wait and the thread runs on,
        // to take itself off, unless an event ended the wait first, whose wake the
        // thread then blocks for.
        (Role::Park { t, .. }, Pc::PCommit) =>
        {
            ns.drain_buffer(a);
            ns.word(t, |word| word.end(Ender::Itself));
            Pc::FLeave
        }
        (Role::Park { ep, .. }, Pc::PSlowLock) =>
        {
            if !ns.lock(a, ep)
            {
                return None;
            }
            // The lock's read-modify-write.
            ns.drain_buffer(a);
            Pc::PSlow {
                held: (!p.recheck_cap_locked).then_some(true),
                left: None,
            }
        }
        (Role::Park { t, ep }, Pc::PSlow { held: None, left })
            if p.cap_before_count || left.is_some() =>
        {
            Pc::PSlow {
                held: Some(ns.load_cap(a, ns.threads[t].cap).receivable(p)),
                left,
            }
        }
        (Role::Park { ep, .. }, Pc::PSlow { held, left: None }) => Pc::PSlow {
            held,
            left: Some(ns.load_receivers(a, ep) != 0),
        },
        (
            Role::Park { t, ep },
            Pc::PSlow {
                held: Some(held),
                left: Some(left),
            },
        ) =>
        {
            let cap = ns.threads[t].cap;
            if let Some(refusal) = Refusal::of(|| held, || left)
            {
                let last = ns
                    .agents
                    .iter()
                    .any(|ag| matches!(ag.role, Role::Drain { cap: c, .. } if c == cap));
                if last && refusal == Refusal::Interrupted
                {
                    ns.fail(LAST_INTERRUPTED);
                }
                ns.threads[t].refused = Some(refusal);
            }
            else if ns.eps[ep].senders.is_empty()
            {
                ns.link(t);
                if ns.threads[t].upcall
                {
                    // Its commit, in the same hold.
                    ns.word(t, |word| word.end(Ender::Itself));
                }
            }
            else
            {
                if ns.ended[cap]
                {
                    ns.fail(STALE_TOOK_CALL);
                }
                let sender = ns.eps[ep].senders.remove(0);
                ns.end_sender(sender);
                ns.refresh_send_ready(a, ep);
            }
            Pc::Unlock { ep }
        }

        // The local call: the slot this CPU's hint names for ep.
        (Role::Local { ep }, Pc::Init) =>
        {
            let idx = ns.load_hint(a, ep, cpu);
            let (queue, _, rec) = ns.load_slot(a, cpu, idx).record();
            if rec.is_live() && usize::from(queue) == ep + 1
            {
                Pc::LClaim {
                    idx,
                    stamp: rec.stamp,
                }
            }
            else
            {
                Pc::SLock
            }
        }
        (Role::Local { ep }, Pc::LClaim { idx, stamp }) =>
        {
            let (_, receiver, rec) = ns.load_slot(a, cpu, idx).record();
            let rec = ParkRecord { stamp, ..rec };
            ns.claim_slot(p, a, (cpu, idx), (receiver, rec), ep, Then::Local)
                .map_or(Pc::SLock, Pc::HMeet)
        }

        // A claimant with a record in hand.
        (_, Pc::HMeet(h)) => Pc::HLetGo(h, ns.meet(h.t)),
        (role, Pc::HLetGo(h, met)) =>
        {
            ns.let_go(p, a, h, met);
            if met == Met::Over
            {
                Pc::HOff(h)
            }
            else
            {
                ns.after(a, endpoint(role).unwrap(), h, met)
            }
        }
        (role, Pc::HOff(h)) =>
        {
            ns.word(h.t, WaitWord::unlinked);
            ns.after(a, endpoint(role).unwrap(), h, Met::Over)
        }

        // The slow call (and the local call's fallback).
        (Role::Slow { .. }, Pc::Init) => Pc::SLock,
        (Role::Slow { ep } | Role::Local { ep }, Pc::SLock) =>
        {
            if !ns.lock(a, ep)
            {
                return None;
            }
            Pc::SCheck
        }
        (Role::Slow { ep } | Role::Local { ep }, Pc::SCheck) =>
        {
            let mut pass = Pass::new();
            if ns.load_receivers(a, ep) == 0
            {
                Pc::Unlock { ep }
            }
            else
            {
                let found = ns.seek(p, ep, &mut pass);
                let scan = |pass| Pc::SHint {
                    k: 0,
                    scan: Scan {
                        queued: false,
                        pass,
                    },
                };
                match found
                {
                    Found::One(t) =>
                    {
                        ns.take_queued(a, t);
                        Pc::Unlock { ep }
                    }
                    Found::Nobody => scan(None),
                    Found::More if p.scan_before_window => scan(Some(pass)),
                    Found::More => Pc::SQueue { pass: Some(pass) },
                }
            }
        }
        (Role::Slow { ep } | Role::Local { ep }, Pc::SHint { k: CPUS, scan }) => match scan
        {
            Scan {
                queued: false,
                pass,
            } => Pc::SQueue { pass },
            Scan {
                queued: true,
                pass: None,
            } =>
            {
                ns.eps[ep].lock = None;
                Pc::SQueued
            }
            Scan {
                queued: true,
                pass: Some(pass),
            } =>
            {
                ns.eps[ep].lock = None;
                Pc::SWindow { pass }
            }
        },
        (Role::Slow { ep } | Role::Local { ep }, Pc::SHint { k, scan }) => Pc::SSlot {
            k,
            idx: ns.load_hint(a, ep, k),
            scan,
        },
        (Role::Slow { ep } | Role::Local { ep }, Pc::SSlot { k, idx, scan }) =>
        {
            let (queue, _, rec) = ns.load_slot(a, k, idx).record();
            let named = usize::from(queue) == ep + 1;
            if named && rec.tentative()
            {
                // A few accesses of its receiver away.
                return None;
            }
            if named && takes(p, &rec)
            {
                Pc::SClaim {
                    k,
                    idx,
                    stamp: rec.stamp,
                    scan,
                }
            }
            else
            {
                Pc::SHint { k: k + 1, scan }
            }
        }
        (
            Role::Slow { ep } | Role::Local { ep },
            Pc::SClaim {
                k,
                idx,
                stamp,
                scan,
            },
        ) =>
        {
            let (_, receiver, rec) = ns.load_slot(a, k, idx).record();
            let rec = ParkRecord { stamp, ..rec };
            ns.claim_slot(p, a, (k, idx), (receiver, rec), ep, Then::Slow { k, scan })
                .map_or(Pc::SSlot { k, idx, scan }, Pc::HMeet)
        }
        (Role::Slow { ep } | Role::Local { ep }, Pc::SQueue { pass }) =>
        {
            ns.eps[ep].senders.push(a);
            Pc::SSn { pass }
        }
        (Role::Slow { ep } | Role::Local { ep }, Pc::SSn { pass }) =>
        {
            ns.store(
                a,
                Store::SendNonempty { ep, set: true },
                order(p.sc_send_nonempty),
            );
            let scans = p.rescan_after_queue && (pass.is_none() || p.scan_before_window);
            Pc::SHint {
                k: if scans { 0 } else { CPUS },
                scan: Scan { queued: true, pass },
            }
        }
        (Role::Slow { ep } | Role::Local { ep }, Pc::SWindow { pass }) =>
        {
            if !ns.lock(a, ep)
            {
                return None;
            }
            // The lock's read-modify-write.
            ns.drain_buffer(a);
            Pc::SPast { pass }
        }
        (Role::Slow { ep } | Role::Local { ep }, Pc::SPast { mut pass }) =>
        {
            if !ns.eps[ep].senders.contains(&a)
            {
                // Its wait is over: a receiver took the call, or the drain ended it.
                Pc::Unlock { ep }
            }
            else if ns.load_receivers(a, ep) == 0
            {
                // The drain that follows ends the wait.
                ns.eps[ep].lock = None;
                Pc::SQueued
            }
            else
            {
                match ns.seek(p, ep, &mut pass)
                {
                    Found::One(t) =>
                    {
                        ns.take_queued(a, t);
                        ns.unqueue(a, ep);
                        Pc::Unlock { ep }
                    }
                    Found::Nobody =>
                    {
                        ns.eps[ep].lock = None;
                        Pc::SQueued
                    }
                    Found::More =>
                    {
                        ns.eps[ep].lock = None;
                        Pc::SWindow { pass }
                    }
                }
            }
        }

        // The end of thread t's wait from outside, under its own lock or a sleep
        // list's: one exchange, with no lock of the endpoint.
        (Role::End { t, by }, Pc::Init) =>
        {
            ns.drain_buffer(a);
            match (ns.word(t, |word| word.end(by)), by)
            {
                (Some(_), Ender::Timer) => Pc::EWake,
                (Some(_), Ender::Waker | Ender::Wakeless | Ender::Itself) => Pc::QLock,
                // Another event ended it first. Who ends the thread waits for that
                // one's last touch of it.
                (None, Ender::Wakeless) => Pc::FLeave,
                (None, Ender::Timer | Ender::Waker | Ender::Itself) => Pc::Done,
            }
        }
        (Role::End { t, .. }, Pc::EWake) =>
        {
            ns.drain_buffer(a);
            ns.wake(t);
            Pc::FLeave
        }
        // The thread, once an event that ended its wait has woken it, or who ends it.
        (Role::End { t, .. } | Role::Park { t, .. }, Pc::FLeave) =>
        {
            if ns.threads[t].is_owed() && p.waits_idle
            {
                return None;
            }
            if ns.word(t, WaitWord::leave)
            {
                Pc::QLock
            }
            else
            {
                Pc::FIdle
            }
        }
        (Role::End { t, .. } | Role::Park { t, .. }, Pc::FIdle) =>
        {
            if ns.threads[t].word != 0 && p.waits_idle
            {
                return None;
            }
            ns.threads[t].gone = true;
            Pc::Done
        }

        // The way of the leaving thread t out of its slot or queue
        // (RecvQueue::remove), by who marked it.
        (Role::End { t, .. } | Role::Park { t, .. }, Pc::QLock) =>
        {
            if !ns.lock(a, ns.threads[t].ep)
            {
                return None;
            }
            Pc::QCheck
        }
        (Role::End { t, .. } | Role::Park { t, .. }, Pc::QCheck) =>
        {
            let th = ns.threads[t];
            match (th.loc, th.last)
            {
                (Loc::Fifo, _) =>
                {
                    ns.eps[th.ep].fifo.retain(|&x| x != t);
                    ns.threads[t].loc = Loc::Nowhere;
                    Pc::QUnlock
                }
                (Loc::Slot { .. } | Loc::Nowhere, None) => Pc::QUnlock,
                (Loc::Slot { .. } | Loc::Nowhere, Some((c, idx, _))) =>
                {
                    let (queue, receiver, rec) = ns.load_slot(a, c, idx).record();
                    let its = receiver == th.addr + 1 && usize::from(queue) == th.ep + 1;
                    if its && rec.pinning() && p.leaver_waits_claim
                    {
                        // Two accesses of its claimant away.
                        return None;
                    }
                    if its && takes(p, &rec)
                    {
                        Pc::QClaim {
                            cpu: c,
                            idx,
                            stamp: rec.stamp,
                        }
                    }
                    else
                    {
                        Pc::QUnlock
                    }
                }
            }
        }
        (Role::End { t, .. } | Role::Park { t, .. }, Pc::QClaim { cpu: c, idx, stamp }) =>
        {
            ns.drain_buffer(a);
            let won = ns.slots[c][idx].real(|s| {
                if stamp & super::PARK_TRANSIT == 0
                {
                    s.claim(stamp)
                }
                else
                {
                    s.take_in_transit(stamp)
                }
            });
            if won
            {
                ns.threads[t].loc = Loc::Nowhere;
                Pc::QUnlock
            }
            else
            {
                Pc::QCheck
            }
        }
        (Role::End { t, .. } | Role::Park { t, .. }, Pc::QUnlock) =>
        {
            ns.drain_buffer(a);
            ns.eps[ns.threads[t].ep].lock = None;
            Pc::QOff
        }
        (Role::End { t, .. } | Role::Park { t, .. }, Pc::QOff) =>
        {
            ns.word(t, WaitWord::unlinked);
            if ns.threads[t].is_owed()
            {
                Pc::EWake
            }
            else
            {
                Pc::FIdle
            }
        }

        // The free of ep's last capability and its drain: the receivers count
        // goes to zero, the slot's header closes, then every waiter is claimed
        // under the lock: the senders, the receivers in the CPUs' tables, then
        // the queued receivers.
        (Role::Drain { ep, cap, .. }, pc @ (Pc::Init | Pc::DFreed)) =>
        {
            ns.touch(ep);
            // The first write is the count's when the close is a Release.
            if (pc == Pc::Init) == p.release_close
            {
                // A read-modify-write in the kernel, so it reaches memory at
                // once.
                ns.store(a, Store::Receivers { ep, count: 0 }, Order::SeqCst);
            }
            else
            {
                ns.store(a, Store::Freed { cap }, Order::Buffered);
            }
            if pc == Pc::Init
            {
                Pc::DFreed
            }
            else
            {
                Pc::DLock
            }
        }
        (Role::Drain { ep, .. }, Pc::DLock) =>
        {
            if !ns.lock(a, ep)
            {
                return None;
            }
            Pc::DPop
        }
        (Role::Drain { ep, .. }, Pc::DPop) =>
        {
            for sender in core::mem::take(&mut ns.eps[ep].senders)
            {
                ns.end_sender(sender);
            }
            ns.refresh_send_ready(a, ep);
            Pc::DHint { k: 0 }
        }
        (Role::Drain { ep, .. }, Pc::DHint { k }) =>
        {
            if k == CPUS
            {
                Pc::DFifo
            }
            else
            {
                Pc::DSlot {
                    k,
                    idx: ns.load_hint(a, ep, k),
                }
            }
        }
        (Role::Drain { ep, .. }, Pc::DFifo) =>
        {
            for t in ns.eps[ep].fifo.clone()
            {
                if ns.end_queued(t, ep) == Met::Waiting
                {
                    ns.wake(t);
                }
            }
            Pc::DLeft {
                k: 0,
                left: !ns.eps[ep].fifo.is_empty() || !ns.eps[ep].senders.is_empty(),
            }
        }
        (Role::Drain { ep, .. }, Pc::DLeft { k: CPUS, left }) =>
        {
            if left && p.drain_comes_again
            {
                ns.eps[ep].lock = None;
                Pc::DAgain
            }
            else
            {
                Pc::DUnlock
            }
        }
        (Role::Drain { ep, .. }, Pc::DLeft { k, left }) =>
        {
            let (queue, _, rec) = ns.load_slot(a, k, ns.load_hint(a, ep, k)).record();
            let here = usize::from(queue) == ep + 1 && (rec.tentative() || takes(p, &rec));
            Pc::DLeft {
                k: k + 1,
                left: left || here,
            }
        }
        (Role::Drain { ep, .. }, Pc::DAgain) =>
        {
            // A hold that finds only leaving threads changes nothing.
            if ns
                .threads
                .iter()
                .any(|t| t.ep == ep && t.loc != Loc::Nowhere && t.is_leaving())
            {
                return None;
            }
            Pc::DLock
        }
        (Role::Drain { ep, .. }, Pc::DSlot { k, idx }) =>
        {
            let (queue, _, rec) = ns.load_slot(a, k, idx).record();
            let named = usize::from(queue) == ep + 1;
            if named && rec.tentative()
            {
                return None;
            }
            if named && takes(p, &rec)
            {
                Pc::DClaim {
                    k,
                    idx,
                    stamp: rec.stamp,
                }
            }
            else
            {
                Pc::DHint { k: k + 1 }
            }
        }
        (Role::Drain { ep, .. }, Pc::DClaim { k, idx, stamp }) =>
        {
            let (_, receiver, rec) = ns.load_slot(a, k, idx).record();
            let seen = ParkRecord { stamp, ..rec };
            ns.claim_slot(p, a, (k, idx), (receiver, seen), ep, Then::Drain { k })
                .map_or(Pc::DSlot { k, idx }, Pc::HMeet)
        }
        (Role::Drain { ep, .. }, Pc::DUnlock) =>
        {
            ns.eps[ep].lock = None;
            ns.eps[ep].drained = true;
            if p.drain_waits_transits
            {
                Pc::DWHint { k: 0 }
            }
            else
            {
                Pc::DFree
            }
        }
        (Role::Drain { ep, .. }, Pc::DWHint { k }) =>
        {
            if k == CPUS
            {
                Pc::DFree
            }
            else
            {
                Pc::DWSlot {
                    k,
                    idx: ns.load_hint(a, ep, k),
                    count: None,
                }
            }
        }
        (Role::Drain { .. }, Pc::DWSlot { k, idx, count }) =>
        {
            if ns.holds_lock(a)
            {
                ns.fail("a wait on a transit with an endpoint lock held");
            }
            let now = ns.load_slot(a, k, idx).real(RecvParkSlot::transit);
            match count
            {
                None if now.is_some() => Pc::DWSlot { k, idx, count: now },
                Some(_) if now == count => return None,
                None | Some(_) => Pc::DWHint { k: k + 1 },
            }
        }
        (Role::Drain { ep, dealloc, .. }, Pc::DFree) =>
        {
            if dealloc == Free::Dealloc
            {
                ns.eps[ep].freed = true;
            }
            Pc::Done
        }

        // The free of cap on ep, then the drain that ends ep's receives when
        // one came through cap.
        (Role::Interrupt { ep, cap }, Pc::Init) =>
        {
            if ns.deriv.is_some()
            {
                return None;
            }
            if !ns.caps[cap].held
            {
                Pc::Done
            }
            else if ns.change_cap(a, cap, Store::Freed { cap }).owes_end()
            {
                ns.owe_waiting(a, ep);
                Pc::IFence
            }
            else
            {
                ns.end_cap(cap);
                Pc::Done
            }
        }
        // The call's bar on cap, in its slot's read section, then the same
        // drain; none when no receive came through cap, or when another call
        // has barred it, which refuses this one.
        (Role::Send { ep, cap }, Pc::Init) =>
        {
            let seen = ns.load_cap(a, cap);
            if !seen.held
            {
                Pc::Done
            }
            else if !seen.owes_end()
            {
                Pc::XBar
            }
            else if !p.bar_drain
            {
                ns.drain_buffer(a);
                ns.caps[cap].used = false;
                ns.owe_waiting(a, ep);
                Pc::IFence
            }
            else if ns.change_cap(a, cap, Store::Barred { cap }).barred
            {
                Pc::Done
            }
            else
            {
                ns.owe_waiting(a, ep);
                Pc::IFence
            }
        }
        (Role::Send { cap, .. }, Pc::XEnd) =>
        {
            ns.drain_buffer(a);
            // A slot freed meanwhile has no bar to lift.
            if p.bar_drain && ns.caps[cap].held
            {
                ns.caps[cap].used = false;
                ns.caps[cap].barred = false;
            }
            // The transfer can come later, in the receiver's thread.
            ns.cpu_owner[cpu] = None;
            ns.agents[a].pc = Pc::XBar;
            return Some(ns);
        }
        (Role::Send { cap, .. }, Pc::XBar) =>
        {
            if ns.deriv.is_some()
            {
                return None;
            }
            ns.drain_buffer(a);
            let seen = ns.caps[cap];
            if !seen.held || seen.owes_end()
            {
                // Refused; the bar set beside another's stays that one's, and
                // one set here is lifted under the same lock hold.
                Pc::Done
            }
            else
            {
                ns.caps[cap].barred = p.bar_transfer;
                ns.deriv = Some(a);
                Pc::XFree
            }
        }
        (Role::Send { cap, .. }, Pc::XFree) =>
        {
            ns.drain_buffer(a);
            ns.caps[cap].held = false;
            ns.end_cap(cap);
            ns.deriv = None;
            Pc::Done
        }
        (Role::Interrupt { .. } | Role::Send { .. }, Pc::IFence) =>
        {
            if p.free_fence
            {
                ns.drain_buffer(a);
            }
            Pc::ILock {
                at: At::Slots { k: 0, own: None },
            }
        }
        (Role::Interrupt { ep, .. } | Role::Send { ep, .. }, Pc::ILock { at }) =>
        {
            if !ns.lock(a, ep)
            {
                return None;
            }
            Pc::INext { at }
        }
        (
            role @ (Role::Interrupt { ep, .. } | Role::Send { ep, .. }),
            Pc::INext {
                at: At::Slots { k, own },
            },
        ) =>
        {
            if k == CPUS || (!p.raise_after_slots && own.is_none())
            {
                let own = own.unwrap_or_else(|| {
                    ns.eps[ep].round += 1;
                    ns.eps[ep].round
                });
                if k == CPUS
                {
                    if let Role::Interrupt { cap, .. } = role
                    {
                        ns.cut[cap] = true;
                    }
                    // The cut is made; its receivers are woken in later holds.
                    Pc::IUnlock {
                        at: At::Queue { own },
                    }
                }
                else
                {
                    Pc::INext {
                        at: At::Slots { k, own: Some(own) },
                    }
                }
            }
            else
            {
                Pc::ISlot {
                    k,
                    idx: ns.load_hint(a, ep, k),
                    own,
                }
            }
        }
        (Role::Interrupt { ep, .. } | Role::Send { ep, .. }, Pc::ISlot { k, idx, own }) =>
        {
            let (queue, _, rec) = ns.load_slot(a, k, idx).record();
            let named = usize::from(queue) == ep + 1;
            if named && rec.tentative()
            {
                return None;
            }
            if named && takes(p, &rec)
            {
                Pc::IClaim {
                    k,
                    idx,
                    stamp: rec.stamp,
                    own,
                }
            }
            else
            {
                Pc::INext {
                    at: At::Slots { k: k + 1, own },
                }
            }
        }
        (Role::Interrupt { ep, .. } | Role::Send { ep, .. }, Pc::IClaim { k, idx, stamp, own }) =>
        {
            let (_, receiver, rec) = ns.load_slot(a, k, idx).record();
            let seen = ParkRecord { stamp, ..rec };
            ns.claim_slot(p, a, (k, idx), (receiver, seen), ep, Then::Cut { k, own })
                .map_or(Pc::ISlot { k, idx, own }, Pc::HMeet)
        }
        (
            role @ (Role::Interrupt { ep, cap } | Role::Send { ep, cap }),
            Pc::INext {
                at: At::Queue { own },
            },
        ) =>
        {
            // The first that nobody else is about to take off, one a hold.
            let mut found = Met::Leaving;
            for t in ns.eps[ep].fifo.clone()
            {
                if found != Met::Leaving || !round_before(ns.threads[t].round, own)
                {
                    break;
                }
                found = ns.end_queued(t, ep);
                if found == Met::Waiting
                {
                    ns.wake(t);
                }
            }
            if found == Met::Leaving
            {
                ns.eps[ep].lock = None;
                let frees = matches!(role, Role::Interrupt { .. });
                if frees
                {
                    ns.end_cap(cap);
                }
                let owes = |t: &usize| ns.threads[*t].owed & (1 << a) != 0;
                if (0..ns.threads.len()).filter(owes).any(|t| ns.waits(t))
                {
                    ns.fail(NOT_ENDED);
                }
                if frees { Pc::Done } else { Pc::XEnd }
            }
            else
            {
                Pc::IUnlock {
                    at: At::Queue { own },
                }
            }
        }
        (Role::Interrupt { ep, .. } | Role::Send { ep, .. }, Pc::IUnlock { at }) =>
        {
            // The window between two holds, which gives the CPU up.
            ns.eps[ep].lock = None;
            ns.cpu_owner[cpu] = None;
            ns.agents[a].pc = Pc::ILock { at };
            return Some(ns);
        }

        (_, Pc::Unlock { ep }) =>
        {
            ns.eps[ep].lock = None;
            Pc::Done
        }
        (role, pc) => unreachable!("{pc:?} is not a {role:?}'s"),
    };
    ns.agents[a].pc = next;
    if next == Pc::Done
    {
        for t in 0..ns.threads.len()
        {
            if ns.threads[t].waker == Some(a)
            {
                ns.threads[t].waker = None;
                ns.wake(t);
            }
        }
    }
    // A thread that blocks gives its CPU up, as its schedule() does, and may run
    // again on any. What runs there next sees every store the section made.
    if matches!(next, Pc::Done | Pc::SQueued | Pc::FLeave)
        && let Some(c) = ag.cpu
    {
        ns.drain_buffer(a);
        ns.cpu_owner[c] = None;
    }
    Some(ns)
}

/// Every state one step on from `s`: an agent's step, or the commit of the
/// oldest store an agent's buffer holds.
fn successors(p: Protocol, s: &State) -> Vec<State>
{
    let mut out: Vec<State> = (0..s.agents.len()).filter_map(|a| step(p, s, a)).collect();
    for a in 0..s.bufs.len()
    {
        if let Some(&first) = s.bufs[a].first()
        {
            let mut n = s.clone();
            n.bufs[a].remove(0);
            n.commit(first);
            out.push(n);
        }
    }
    out
}

/// The property a final state breaks, if any.
fn final_check(s: &State) -> Option<&'static str>
{
    // An agent at its start waits for one that never came to where it begins.
    if s.agents
        .iter()
        .any(|ag| !matches!(ag.pc, Pc::Done | Pc::SQueued | Pc::Init))
    {
        return Some("a deadlock: a waiter with no step");
    }
    if s.threads.iter().any(Thread::is_owed)
    {
        return Some("a wait that an event ended with no wake");
    }
    if (0..s.threads.len()).any(|t| s.ended[s.threads[t].cap] && s.waits(t))
    {
        return Some(STALE_WAITS);
    }
    for (e, ep) in s.eps.iter().enumerate()
    {
        let parked = (0..s.threads.len()).any(|t| s.threads[t].ep == e && s.waits(t));
        if ep.drained && (parked || !ep.senders.is_empty())
        {
            return Some("a waiter left on a drained endpoint");
        }
        if parked && !ep.senders.is_empty()
        {
            return Some(LOST);
        }
    }
    None
}

/// The first broken property any interleaving from `start` reaches, with
/// its trace, or `None`.
fn explore(p: Protocol, start: State) -> Option<(&'static str, Vec<State>)>
{
    let mut parent: HashMap<State, Option<State>> = HashMap::new();
    parent.insert(start.clone(), None);
    let mut stack = vec![start];
    while let Some(s) = stack.pop()
    {
        let next = successors(p, &s);
        let why = s.bad.or_else(|| {
            if next.is_empty()
            {
                final_check(&s)
            }
            else
            {
                None
            }
        });
        if let Some(why) = why
        {
            let mut trace = vec![s.clone()];
            let mut at = s;
            while let Some(Some(prev)) = parent.get(&at)
            {
                trace.push(prev.clone());
                at = prev.clone();
            }
            trace.reverse();
            return Some((why, trace));
        }
        for n in next
        {
            if !parent.contains_key(&n)
            {
                parent.insert(n.clone(), Some(s.clone()));
                stack.push(n);
            }
        }
    }
    None
}

/// Assert that no interleaving breaks a property, printing the first trace
/// that does.
fn holds(p: Protocol, start: State)
{
    if let Some((why, trace)) = explore(p, start)
    {
        for (i, s) in trace.iter().enumerate()
        {
            eprintln!(
                "{i}: {:?}",
                s.agents.iter().map(|a| a.pc).collect::<Vec<_>>()
            );
        }
        panic!("{why}");
    }
}

/// Assert that some interleaving breaks `why`.
fn breaks(p: Protocol, start: State, why: &str)
{
    let found = explore(p, start).map(|(w, _)| w);
    assert_eq!(found, Some(why));
}

// The machine's endpoints and the CPUs of each scenario.
const E0: usize = 0;
const E1: usize = 1;
const E2: usize = 2;
const E3: usize = 3;
const C0: Option<usize> = Some(0);
const C1: Option<usize> = Some(1);
const C2: Option<usize> = Some(2);

/// 1: a receiver's park against a local call on its CPU and a slow call
/// from another.
fn local_against_remote() -> State
{
    State::new(
        &[(0, E0)],
        &[
            (Role::Park { t: 0, ep: E0 }, C0, Start::Now),
            (Role::Local { ep: E0 }, C0, Start::After(0)),
            (Role::Slow { ep: E0 }, C1, Start::Now),
        ],
    )
}

/// 2 and 3: a slow caller of E0 that reads the slot of a receiver, which a
/// local call claims and which then parks again, from the same CPU and in
/// the same slot, on E1; or which dies, its TCB reused at the same address
/// by a thread that parks on E1.
fn stale_claimant(reuse: Reuse) -> State
{
    let second = match reuse
    {
        Reuse::SameThread => 0,
        Reuse::NewThread => 1,
    };
    State::new(
        &[(0, E0), (0, E1)],
        &[
            (Role::Slow { ep: E0 }, C1, Start::Now),
            (Role::Local { ep: E0 }, C0, Start::Now),
            (Role::Park { t: second, ep: E1 }, C0, Start::After(1)),
        ],
    )
    .parked(0, 0, 0)
}

#[derive(Clone, Copy)]
enum Reuse
{
    SameThread,
    NewThread,
}

/// Who ends a wait from outside.
const OUTSIDE: [Ender; 3] = [Ender::Timer, Ender::Waker, Ender::Wakeless];

/// 4: the owner's local claim against an end of the receiver's wait by `by` from
/// `cpu`: another CPU, or the claimant's own, whose interrupts-off section it cannot
/// enter.
fn local_against_end(by: Ender, cpu: Option<usize>) -> State
{
    State::new(
        &[(0, E0)],
        &[
            (Role::Park { t: 0, ep: E0 }, C0, Start::Now),
            (Role::Local { ep: E0 }, C0, Start::After(0)),
            (Role::End { t: 0, by }, cpu, Start::Parked(0)),
        ],
    )
}

/// 4a: a call under the endpoint's lock against the end by `by` of the wait of its
/// receiver, in a slot, or on the queue when the slot has another.
fn slow_against_end(by: Ender, receivers: usize) -> State
{
    let agents = [
        (Role::Slow { ep: E0 }, C1, Start::Now),
        (
            Role::End {
                t: receivers - 1,
                by,
            },
            C2,
            Start::Now,
        ),
    ];
    let start = State::new(&[(0, E0), (1, E0)][..receivers], &agents).parked(0, 0, 0);
    if receivers == 1
    {
        start
    }
    else
    {
        start.queued(1)
    }
}

/// 4b: the endpoint's dealloc against the end by `by` of the wait of a receiver in
/// CPU 0's slot, and, before the dealloc, a call from that CPU, which holds the
/// endpoint, when `called`.
fn dealloc_against_end(by: Ender, called: Called) -> State
{
    let dealloc = Role::Drain {
        ep: E0,
        cap: 0,
        dealloc: Free::Dealloc,
    };
    let end = (Role::End { t: 0, by }, C1, Start::Now);
    let call = (Role::Local { ep: E0 }, C0, Start::Now);
    let agents = match called
    {
        Called::No => vec![end, (dealloc, C2, Start::Now)],
        Called::First => vec![end, call, (dealloc, C2, Start::LetGo(1))],
    };
    State::new(&[(0, E0)], &agents).parked(0, 0, 0)
}

#[derive(Clone, Copy, Debug)]
enum Called
{
    No,
    First,
}

/// 4c: a call on E0 from CPU 1 past threads 0 and 1 on its queue, whose waits are over,
/// so in more than one hold, against `other` from CPU 2; thread 2 is free to park.
fn past_against(other: Role) -> State
{
    State::new(
        &[(0, E0), (1, E0), (2, E0)],
        &[
            (Role::Slow { ep: E0 }, C1, Start::Now),
            (other, C2, Start::Now),
        ],
    )
    .queued(0)
    .over(0)
    .queued(1)
    .over(1)
}

/// Whether some interleaving from `start` reaches a state `at` holds of.
fn reaches(p: Protocol, start: State, at: impl Fn(&State) -> bool) -> bool
{
    let mut seen: std::collections::HashSet<State> = std::collections::HashSet::new();
    let mut stack = vec![start];
    while let Some(s) = stack.pop()
    {
        if at(&s)
        {
            return true;
        }
        for n in successors(p, &s)
        {
            if seen.insert(n.clone())
            {
                stack.push(n);
            }
        }
    }
    false
}

/// 5: the store-buffer rendezvous: a receiver's publish against a slow
/// call's queue and rescan.
fn rendezvous() -> State
{
    State::new(
        &[(0, E0)],
        &[
            (Role::Park { t: 0, ep: E0 }, C0, Start::Now),
            (Role::Slow { ep: E0 }, C1, Start::Now),
        ],
    )
}

/// 6b: a park whose commit an upcall refuses, against `other` on E0 from
/// CPU 1.
fn refused_park_against(other: Role) -> State
{
    State::new(
        &[(0, E0)],
        &[
            (Role::Park { t: 0, ep: E0 }, C0, Start::Now),
            (other, C1, Start::Now),
        ],
    )
    .upcall(0)
}

/// 6: a drain against a late publish.
fn drain_against_publish() -> State
{
    State::new(
        &[(0, E0)],
        &[
            (Role::Park { t: 0, ep: E0 }, C0, Start::Now),
            (
                Role::Drain {
                    ep: E0,
                    cap: 0,
                    dealloc: Free::Keep,
                },
                C1,
                Start::Now,
            ),
        ],
    )
}

/// 6a: 6 with the park's CPU holding a receiver of E0 in its slot, thread 1
/// through the same capability, so the park takes the locked path.
fn drain_against_queued_park() -> State
{
    State::new(
        &[(0, E0), (1, E0)],
        &[
            (Role::Park { t: 0, ep: E0 }, C0, Start::Now),
            (
                Role::Drain {
                    ep: E0,
                    cap: 0,
                    dealloc: Free::Keep,
                },
                C1,
                Start::Now,
            ),
        ],
    )
    .parked(1, 0, 0)
}

/// 6a, by a call: 6 with a call on E0 from CPU 2, whose queued caller sends
/// the park to the locked path.
fn drain_against_called_park() -> State
{
    State::new(
        &[(0, E0)],
        &[
            (Role::Park { t: 0, ep: E0 }, C0, Start::Now),
            (
                Role::Drain {
                    ep: E0,
                    cap: 0,
                    dealloc: Free::Keep,
                },
                C1,
                Start::Now,
            ),
            (Role::Slow { ep: E0 }, C2, Start::Now),
        ],
    )
}

/// 6c: the free of capability 0 on E0, which has another, against a park
/// through it, and a call on E0 once the free is over.
fn free_against_park() -> State
{
    State::new(
        &[(0, E0)],
        &[
            (Role::Park { t: 0, ep: E0 }, C0, Start::Now),
            (Role::Interrupt { ep: E0, cap: 0 }, C1, Start::Now),
            (Role::Slow { ep: E0 }, C2, Start::After(1)),
        ],
    )
}

/// 6d: 6c with the park's CPU holding a receiver of E0 in its slot, thread 1
/// through capability 1, so the park takes the queue.
fn free_against_queued_park() -> State
{
    State::new(
        &[(0, E0), (1, E0)],
        &[
            (Role::Park { t: 0, ep: E0 }, C0, Start::Now),
            (Role::Interrupt { ep: E0, cap: 0 }, C1, Start::Now),
        ],
    )
    .through(1, 1)
    .parked(1, 0, 0)
}

/// 6f: a call that carries capability 0 on E0, which has another, against a
/// park through it, and a call on E0 once the capability has moved.
fn send_against_park() -> State
{
    State::new(
        &[(0, E0)],
        &[
            (Role::Park { t: 0, ep: E0 }, C0, Start::Now),
            (Role::Send { ep: E0, cap: 0 }, C1, Start::Now),
            (Role::Slow { ep: E0 }, C2, Start::After(1)),
        ],
    )
}

/// 6g: 6f with thread 1 waiting through the same capability in CPU 2's slot,
/// so the call drains, and thread 0's park finds the capability used.
fn send_against_used_park() -> State
{
    State::new(
        &[(0, E0), (1, E0)],
        &[
            (Role::Park { t: 0, ep: E0 }, C0, Start::Now),
            (Role::Send { ep: E0, cap: 0 }, C1, Start::Now),
        ],
    )
    .parked(1, 2, 0)
}

/// 6h: 6g with thread 1 in the slot of the park's CPU, through capability 1,
/// so the park takes the queue.
fn send_against_queued_park() -> State
{
    State::new(
        &[(0, E0), (1, E0)],
        &[
            (Role::Park { t: 0, ep: E0 }, C0, Start::Now),
            (Role::Send { ep: E0, cap: 0 }, C1, Start::Now),
        ],
    )
    .through(1, 1)
    .parked(1, 0, 0)
}

/// 6i: a call that carries capability 0 on E0, through which thread 0 waits,
/// against `other`, from CPU 2, on the same capability.
fn send_against(other: Role) -> State
{
    State::new(
        &[(0, E0)],
        &[
            (Role::Send { ep: E0, cap: 0 }, C1, Start::Now),
            (other, C2, Start::Now),
        ],
    )
    .parked(0, 0, 0)
}

/// 6e: receivers of E1 through capability 1 in the slots of CPU 0 (thread 3)
/// and CPU 1 (X, thread 0), whose table is full with X its oldest record. The
/// free of capability 0 on E1, from CPU 2, ends both, and between the two
/// holds that end them thread 2's park on E0 from CPU 1 evicts X to E1's
/// queue. With two `frees`, that of capability 1 runs its drain as well. The
/// receivers of the other endpoints hold theirs through capability 2.
fn free_against_eviction(frees: usize) -> State
{
    let mut agents = vec![
        (Role::Park { t: 2, ep: E0 }, C1, Start::Now),
        (Role::Interrupt { ep: E1, cap: 0 }, C2, Start::Now),
    ];
    if frees > 1
    {
        agents.push((Role::Interrupt { ep: E1, cap: 1 }, C0, Start::Now));
    }
    State::new(&[(0, E1), (1, E2), (2, E0), (3, E1)], &agents)
        .used(0)
        .through(0, 1)
        .through(3, 1)
        .through(1, 2)
        .through(2, 2)
        .parked(3, 0, 0)
        .parked(0, 1, 0)
        .parked(1, 1, 1)
}

/// 7 to 9: CPU 0's table is full, X (thread 0, E1) its oldest record and
/// Y (thread 1, E2) the other; thread 2's park on E0 evicts X, against
/// `other` on E1 from CPU 1. X receives through capability 1, the others
/// through 0.
fn eviction_against(other: Role) -> State
{
    State::new(
        &[(0, E1), (1, E2), (2, E0)],
        &[
            (Role::Park { t: 2, ep: E0 }, C0, Start::Now),
            (other, C1, Start::Now),
        ],
    )
    .through(0, 1)
    .parked(0, 0, 0)
    .parked(1, 0, 1)
}

/// 7b: the eviction of 7, against two calls on E1 from CPUs 1 and 2.
fn eviction_against_two_calls() -> State
{
    State::new(
        &[(0, E1), (1, E2), (2, E0)],
        &[
            (Role::Park { t: 2, ep: E0 }, C0, Start::Now),
            (Role::Slow { ep: E1 }, C1, Start::Now),
            (Role::Slow { ep: E1 }, C2, Start::Now),
        ],
    )
    .parked(0, 0, 0)
    .parked(1, 0, 1)
}

/// 7c: the eviction of 7, of a receiver that somebody is about to take off, against
/// a call on E1 from CPU 1 past threads 3 and 4 on E1's queue, whose waits are over.
fn eviction_against_past() -> State
{
    let start = State::new(
        &[(0, E1), (1, E2), (2, E0), (3, E1), (4, E1)],
        &[
            (Role::Park { t: 2, ep: E0 }, C0, Start::Now),
            (Role::Slow { ep: E1 }, C1, Start::Now),
        ],
    )
    .parked(0, 0, 0)
    .parked(1, 0, 1)
    .leaving(0);
    [3, 4].into_iter().fold(start, |s, t| s.queued(t).over(t))
}

/// 7d: the eviction of 7, of a receiver that somebody is about to take off, against
/// calls on E1 from CPU 1 and on E2 from CPU 2, which may have both records in hand
/// when the parker chooses one.
fn eviction_against_every_claimant() -> State
{
    State::new(
        &[(0, E1), (1, E2), (2, E0)],
        &[
            (Role::Park { t: 2, ep: E0 }, C0, Start::Now),
            (Role::Slow { ep: E1 }, C1, Start::Now),
            (Role::Slow { ep: E2 }, C2, Start::Now),
        ],
    )
    .parked(0, 0, 0)
    .parked(1, 0, 1)
    .leaving(0)
}

/// 9a: the eviction of 7 against the end by `by` of the wait of X from CPU 1, and the
/// dealloc of E1 from CPU 2.
fn eviction_against_end_and_dealloc(by: Ender) -> State
{
    State::new(
        &[(0, E1), (1, E2), (2, E0)],
        &[
            (Role::Park { t: 2, ep: E0 }, C0, Start::Now),
            (Role::End { t: 0, by }, C1, Start::Now),
            (
                Role::Drain {
                    ep: E1,
                    cap: 1,
                    dealloc: Free::Dealloc,
                },
                C2,
                Start::Now,
            ),
        ],
    )
    .through(0, 1)
    .parked(0, 0, 0)
    .parked(1, 0, 1)
}

/// 10: a chain of evictions across three CPUs and endpoints. CPU 0, full
/// with X (E1) and Y (E3), evicts X to park on E0; CPU 1, full with W (E2)
/// and Z (E3), evicts W to park on E1; a slow call on E2 from CPU 2 meets W
/// in transit while CPU 1 waits for E2's lock, and one on E1 from no CPU of
/// these meets X while CPU 0 waits for E1's: each takes the record under its
/// lock, and no path waits on a transit holding one.
fn eviction_chain() -> State
{
    State::new(
        &[(0, E1), (1, E3), (2, E0), (3, E2), (4, E3), (5, E1)],
        &[
            (Role::Park { t: 2, ep: E0 }, C0, Start::Now),
            (Role::Park { t: 5, ep: E1 }, C1, Start::Now),
            (Role::Slow { ep: E2 }, C2, Start::Now),
            (Role::Slow { ep: E1 }, None, Start::Now),
        ],
    )
    .parked(0, 0, 0)
    .parked(1, 0, 1)
    .parked(3, 1, 0)
    .parked(4, 1, 1)
}

#[test]
fn a_local_and_a_remote_call_claim_one_receiver_once()
{
    holds(Protocol::KERNEL, local_against_remote());
}

#[test]
fn a_stale_claimant_misses_a_receiver_parked_again_on_another_endpoint()
{
    holds(Protocol::KERNEL, stale_claimant(Reuse::SameThread));
}

#[test]
fn a_stale_claimant_misses_a_reused_tcb()
{
    holds(Protocol::KERNEL, stale_claimant(Reuse::NewThread));
}

#[test]
fn a_claim_of_the_receiver_word_takes_a_receiver_of_another_endpoint()
{
    let p = Protocol {
        stamp_claim: false,
        ..Protocol::KERNEL
    };
    breaks(
        p,
        stale_claimant(Reuse::SameThread),
        "a claim of a receiver parked on another endpoint",
    );
    breaks(
        p,
        stale_claimant(Reuse::NewThread),
        "a claim of a receiver parked on another endpoint",
    );
}

#[test]
fn a_local_call_and_an_end_from_outside_end_one_wait_once()
{
    for by in OUTSIDE
    {
        holds(Protocol::KERNEL, local_against_end(by, C1));
        holds(Protocol::KERNEL, local_against_end(by, C0));
    }
}

#[test]
fn a_locked_call_and_an_end_from_outside_end_one_wait_once()
{
    for by in OUTSIDE
    {
        holds(Protocol::KERNEL, slow_against_end(by, 1));
        holds(Protocol::KERNEL, slow_against_end(by, 2));
    }
}

#[test]
fn an_endpoint_goes_only_once_each_leaving_receiver_is_off()
{
    for by in OUTSIDE
    {
        for called in [Called::No, Called::First]
        {
            holds(Protocol::KERNEL, dealloc_against_end(by, called));
        }
        holds(Protocol::KERNEL, eviction_against_end_and_dealloc(by));
    }
    // A drain that is over with its first hold, and a claimant that empties the slot
    // of a leaving receiver, which the drain then does not find.
    let once = Protocol {
        drain_comes_again: false,
        ..Protocol::KERNEL
    };
    let emptied = Protocol {
        put_back: false,
        ..Protocol::KERNEL
    };
    for by in [Ender::Waker, Ender::Wakeless]
    {
        breaks(once, dealloc_against_end(by, Called::No), FREED);
        breaks(emptied, dealloc_against_end(by, Called::First), FREED);
        breaks(emptied, eviction_against_end_and_dealloc(by), FREED);
    }
}

#[test]
fn a_leaver_that_does_not_wait_for_a_claimant_lets_it_touch_the_thread_later()
{
    let p = Protocol {
        leaver_waits_claim: false,
        ..Protocol::KERNEL
    };
    for by in [Ender::Waker, Ender::Wakeless]
    {
        breaks(p, local_against_end(by, C1), GONE);
    }
}

#[test]
fn a_thread_that_goes_on_before_its_word_is_idle_is_touched_later()
{
    let p = Protocol {
        waits_idle: false,
        ..Protocol::KERNEL
    };
    // By a call that takes it off after the timer, and by one that owes it a wake.
    breaks(p, local_against_end(Ender::Timer, C1), GONE);
    breaks(p, local_against_end(Ender::Wakeless, C1), GONE);
}

#[test]
fn an_end_from_outside_meets_a_local_claim_at_each_point_only_from_another_cpu()
{
    // Who takes the thread off (agent 2) looks at its slot under the endpoint's lock
    // while the claimant (agent 1) stands before its compare-and-swap, between it and
    // the exchange, or between the exchange and the end of its claim.
    let at = |pc: fn(Pc) -> bool| {
        move |s: &State| {
            s.agents[2].pc == Pc::QCheck && s.eps[E0].lock == Some(2) && pc(s.agents[1].pc)
        }
    };
    let points: [fn(Pc) -> bool; 3] = [
        |pc| matches!(pc, Pc::LClaim { .. }),
        |pc| matches!(pc, Pc::HMeet(..)),
        |pc| matches!(pc, Pc::HLetGo(..)),
    ];
    let start = |cpu| local_against_end(Ender::Waker, cpu);
    for point in points
    {
        assert!(reaches(Protocol::KERNEL, start(C1), at(point)));
    }
    for point in &points[1..]
    {
        assert!(!reaches(Protocol::KERNEL, start(C0), at(*point)));
    }
}

#[test]
fn a_call_past_receivers_whose_waits_are_over_misses_none_that_waits()
{
    let park = Role::Park { t: 2, ep: E0 };
    let drain = Role::Drain {
        ep: E0,
        cap: 0,
        dealloc: Free::Keep,
    };
    for other in [park, drain, Role::Interrupt { ep: E0, cap: 0 }]
    {
        holds(Protocol::KERNEL, past_against(other));
    }
    let served = |s: &State| s.agents[0].pc == Pc::Done && s.threads[2].word == 0;
    assert!(reaches(Protocol::KERNEL, past_against(park), served));
    breaks(
        Protocol {
            scan_before_window: false,
            ..Protocol::KERNEL
        },
        past_against(park),
        LOST,
    );
}

#[test]
fn an_eviction_between_two_holds_of_a_call_moves_a_receiver_behind_its_pass()
{
    holds(Protocol::KERNEL, eviction_against_past());
    let moved = |s: &State| {
        let behind = |pass: Pass| pass.leaves(s.threads[0].joined, s.eps[E1].joins);
        s.threads[0].loc == Loc::Fifo
            && matches!(s.agents[1].pc, Pc::SWindow { pass } if behind(pass))
    };
    assert!(reaches(Protocol::KERNEL, eviction_against_past(), moved));
}

#[test]
fn the_rendezvous_loses_no_wake()
{
    holds(Protocol::KERNEL, rendezvous());
}

#[test]
fn a_rendezvous_with_a_weakened_access_loses_a_wake()
{
    for p in [
        Protocol {
            sc_publish: false,
            ..Protocol::KERNEL
        },
        Protocol {
            sc_send_nonempty: false,
            ..Protocol::KERNEL
        },
        Protocol {
            recheck_after_publish: false,
            ..Protocol::KERNEL
        },
        Protocol {
            rescan_after_queue: false,
            ..Protocol::KERNEL
        },
    ]
    {
        breaks(p, rendezvous(), LOST);
    }
}

#[test]
fn a_drain_leaves_no_late_publish_parked()
{
    holds(Protocol::KERNEL, drain_against_publish());
}

#[test]
fn a_park_without_its_recheck_stays_parked_past_the_drain()
{
    let p = Protocol {
        recheck_after_publish: false,
        ..Protocol::KERNEL
    };
    breaks(
        p,
        drain_against_publish(),
        "a waiter left on a drained endpoint",
    );
}

#[test]
fn a_receive_through_the_last_capability_is_refused_as_with_no_receiver_left()
{
    for start in [drain_against_queued_park, drain_against_called_park]
    {
        holds(Protocol::KERNEL, start());
        assert!(reaches(Protocol::KERNEL, start(), |s| {
            s.threads[0].refused == Some(Refusal::NoReceiver)
        }));
        for p in [
            Protocol {
                cap_before_count: false,
                ..Protocol::KERNEL
            },
            Protocol {
                release_close: false,
                ..Protocol::KERNEL
            },
        ]
        {
            breaks(p, start(), LAST_INTERRUPTED);
        }
    }
}

#[test]
fn a_receive_whose_capability_went_with_another_left_is_refused_as_interrupted()
{
    assert!(reaches(Protocol::KERNEL, free_against_queued_park(), |s| s
        .threads[0]
        .refused
        == Some(Refusal::Interrupted)));
}

#[test]
fn a_freed_capability_leaves_no_receive_made_through_it()
{
    holds(Protocol::KERNEL, free_against_park());
    holds(Protocol::KERNEL, free_against_queued_park());
}

#[test]
fn a_weakened_access_of_the_free_or_the_park_leaves_a_stale_receive()
{
    for (what, p) in [
        (
            "publish",
            Protocol {
                sc_publish: false,
                ..Protocol::KERNEL
            },
        ),
        (
            "header load",
            Protocol {
                sc_cap_load: false,
                ..Protocol::KERNEL
            },
        ),
        (
            "fence",
            Protocol {
                free_fence: false,
                ..Protocol::KERNEL
            },
        ),
        (
            "recheck",
            Protocol {
                recheck_cap: false,
                ..Protocol::KERNEL
            },
        ),
    ]
    {
        let why = explore(p, free_against_park()).map(|(why, _)| why);
        assert!(
            matches!(why, Some(STALE_TOOK_CALL | STALE_WAITS)),
            "{what}: {why:?}"
        );
    }
}

#[test]
fn a_record_live_before_its_receiver_read_its_capability_takes_a_call()
{
    breaks(
        Protocol {
            tentative: false,
            ..Protocol::KERNEL
        },
        free_against_park(),
        STALE_TOOK_CALL,
    );
}

#[test]
fn a_queued_receive_that_reads_no_capability_under_the_lock_is_left()
{
    breaks(
        Protocol {
            recheck_cap_locked: false,
            ..Protocol::KERNEL
        },
        free_against_queued_park(),
        STALE_WAITS,
    );
}

#[test]
fn a_moved_capability_leaves_no_receive_made_through_it()
{
    let moved = |s: &State| s.ended[0];
    let refused = |s: &State| s.agents[1].pc == Pc::Done && !s.ended[0];
    for start in [
        send_against_park,
        send_against_used_park,
        send_against_queued_park,
    ]
    {
        holds(Protocol::KERNEL, start());
        assert!(reaches(Protocol::KERNEL, start(), moved));
        assert!(reaches(Protocol::KERNEL, start(), refused));
    }
}

#[test]
fn a_receive_or_a_transfer_that_skips_its_part_leaves_a_stale_receive()
{
    for (what, p) in [
        (
            "mark and its read",
            Protocol {
                mark_used: false,
                recheck_use: false,
                ..Protocol::KERNEL
            },
        ),
        (
            "read of the use",
            Protocol {
                recheck_use: false,
                ..Protocol::KERNEL
            },
        ),
        (
            "transfer's bar",
            Protocol {
                bar_transfer: false,
                ..Protocol::KERNEL
            },
        ),
    ]
    {
        let why = explore(p, send_against_park()).map(|(why, _)| why);
        assert!(
            matches!(why, Some(STALE_TOOK_CALL | STALE_WAITS)),
            "{what}: {why:?}"
        );
    }
}

#[test]
fn a_free_beside_a_call_that_ends_the_receives_waits_for_none_and_leaves_none()
{
    for other in [
        Role::Interrupt { ep: E0, cap: 0 },
        Role::Send { ep: E0, cap: 0 },
    ]
    {
        holds(Protocol::KERNEL, send_against(other));
        // The use cleared before the drain hides the receive from the other.
        let p = Protocol {
            bar_drain: false,
            ..Protocol::KERNEL
        };
        let why = explore(p, send_against(other)).map(|(why, _)| why);
        assert_eq!(why, Some(STALE_WAITS));
    }
}

/// 6j: thread 0 waits through capability 0 on E0's queue; the free of the
/// capability from CPU 1, against a call from CPU 2.
fn free_of_a_queued_receive_against_a_call() -> State
{
    State::new(
        &[(0, E0)],
        &[
            (Role::Interrupt { ep: E0, cap: 0 }, C1, Start::Now),
            (Role::Slow { ep: E0 }, C2, Start::Now),
        ],
    )
    .queued(0)
}

#[test]
fn a_call_takes_no_receive_that_a_cut_ended_before_its_receiver_is_woken()
{
    holds(Protocol::KERNEL, free_of_a_queued_receive_against_a_call());
    breaks(
        Protocol {
            skip_ended: false,
            ..Protocol::KERNEL
        },
        free_of_a_queued_receive_against_a_call(),
        STALE_TOOK_CALL,
    );
}

#[test]
fn a_receiver_evicted_between_two_holds_of_the_drain_is_ended()
{
    holds(Protocol::KERNEL, free_against_eviction(1));
    breaks(
        Protocol {
            raise_after_slots: false,
            ..Protocol::KERNEL
        },
        free_against_eviction(1),
        NOT_ENDED,
    );
}

#[test]
fn two_drains_of_one_endpoint_end_every_receive()
{
    holds(Protocol::KERNEL, free_against_eviction(2));
}

#[test]
fn an_eviction_against_a_slow_call_loses_no_receiver()
{
    holds(Protocol::KERNEL, eviction_against(Role::Slow { ep: E1 }));
    let p = Protocol {
        take_transit: false,
        ..Protocol::KERNEL
    };
    breaks(
        p,
        eviction_against(Role::Slow { ep: E1 }),
        "a receiver that waits linked past a queued sender",
    );
}

#[test]
fn an_eviction_of_a_record_in_hand_moves_the_receiver_that_is_put_back()
{
    holds(Protocol::KERNEL, eviction_against_every_claimant());
}

#[test]
fn an_eviction_links_no_receiver_a_lock_holder_took()
{
    let p = Protocol {
        skip_taken: false,
        ..Protocol::KERNEL
    };
    breaks(
        p,
        eviction_against(Role::Slow { ep: E1 }),
        "a receiver that was taken off linked to the queue",
    );
}

#[test]
fn a_linked_receiver_is_not_taken_from_its_slot_as_well()
{
    holds(Protocol::KERNEL, eviction_against_two_calls());
    let p = Protocol {
        mark_linked: false,
        ..Protocol::KERNEL
    };
    breaks(
        p,
        eviction_against_two_calls(),
        "a claim of a slot no parked thread holds",
    );
}

#[test]
fn an_eviction_against_the_drain_leaves_no_receiver()
{
    holds(
        Protocol::KERNEL,
        eviction_against(Role::Drain {
            ep: E1,
            cap: 1,
            dealloc: Free::Keep,
        }),
    );
    let p = Protocol {
        take_transit: false,
        ..Protocol::KERNEL
    };
    breaks(
        p,
        eviction_against(Role::Drain {
            ep: E1,
            cap: 1,
            dealloc: Free::Keep,
        }),
        "a waiter left on a drained endpoint",
    );
}

#[test]
fn an_eviction_against_the_dealloc_touches_no_freed_endpoint()
{
    holds(
        Protocol::KERNEL,
        eviction_against(Role::Drain {
            ep: E1,
            cap: 1,
            dealloc: Free::Dealloc,
        }),
    );
    let p = Protocol {
        drain_waits_transits: false,
        ..Protocol::KERNEL
    };
    breaks(
        p,
        eviction_against(Role::Drain {
            ep: E1,
            cap: 1,
            dealloc: Free::Dealloc,
        }),
        FREED,
    );
}

#[test]
fn an_eviction_and_an_end_from_outside_take_one_receiver_off_once()
{
    for by in OUTSIDE
    {
        holds(Protocol::KERNEL, eviction_against(Role::End { t: 0, by }));
    }
}

#[test]
fn an_eviction_waits_for_a_claimant_with_the_record_in_hand()
{
    breaks(
        Protocol {
            evict_waits_claim: false,
            ..Protocol::KERNEL
        },
        eviction_against(Role::Slow { ep: E1 }),
        OVER_CLAIM,
    );
}

#[test]
fn an_eviction_chain_across_three_cpus_does_not_deadlock()
{
    holds(Protocol::KERNEL, eviction_chain());
}

#[test]
fn a_local_call_takes_its_slot_before_the_queue()
{
    // Thread 0 is on E0's queue, thread 1 in CPU 0's slot for E0.
    let s = State::new(
        &[(0, E0), (1, E0)],
        &[(Role::Local { ep: E0 }, C0, Start::Now)],
    )
    .parked(1, 0, 0)
    .queued(0);
    let taken = |s: &State| s.agents[0].pc == Pc::Done && s.threads[1].word == 0;
    assert!(reaches(Protocol::KERNEL, s.clone(), taken));
    assert!(!reaches(Protocol::KERNEL, s, |s| s.threads[0].loc != Loc::Fifo));
}

#[test]
fn a_busy_endpoint_keeps_its_slot()
{
    // Thread 0 (E0) was claimed from slot 1 of CPU 0, whose slot 0 holds an
    // older record of E1: thread 0's next park on E0 retakes slot 1.
    let s = State::new(
        &[(0, E1), (1, E0)],
        &[(Role::Park { t: 1, ep: E0 }, C0, Start::Now)],
    )
    .parked(0, 0, 0)
    .parked(1, 0, 1);
    let mut s = s;
    s.slots[0][1].stamp = 0;
    s.threads[1].loc = Loc::Nowhere;
    s.threads[1].word = 0;
    let s = step(Protocol::KERNEL, &s, 0).unwrap();
    let s = step(Protocol::KERNEL, &s, 0).unwrap();
    let publish = Pc::PPublish {
        idx: 1,
        early: None,
    };
    assert_eq!(s.agents[0].pc, publish);
}

#[test]
fn a_refused_wait_leaves_its_slot_or_waits_for_the_wake_of_who_ended_it()
{
    holds(
        Protocol::KERNEL,
        refused_park_against(Role::Slow { ep: E0 }),
    );
    holds(
        Protocol::KERNEL,
        refused_park_against(Role::Drain {
            ep: E0,
            cap: 0,
            dealloc: Free::Keep,
        }),
    );
}

#[test]
fn a_refused_wait_that_goes_on_before_the_wake_is_touched_later()
{
    breaks(
        Protocol {
            waits_idle: false,
            ..Protocol::KERNEL
        },
        refused_park_against(Role::Slow { ep: E0 }),
        GONE,
    );
}
