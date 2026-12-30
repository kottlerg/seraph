// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/ipc/recv_park/model.rs

//! Every interleaving of the slot hand-off's paths, enumerated over the real
//! [`RecvParkSlot`] claim word: a receiver's lock-free park into its CPU's
//! slot, with its eviction of another endpoint's receiver; a call's local
//! claim; a call's locked slow path, with its scan of the slots and its queue
//! as a sender; a remover's claim; the free of an endpoint's last Receive
//! capability, its drain and dealloc; the drain that ends the receives when a
//! Receive capability that a receive came through is freed, with the free
//! before it and a window between its holds; and a call that carries a Receive
//! capability, with its bar, its drain, the end of its bar, and the transfer
//! that frees the capability (core/kernel/docs/ipc-internals.md § Wait Queues;
//! `cap::slot_header` § Which receives a Receive capability owes an end).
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
//! The checked properties: each park episode is claimed at most once, and
//! only by a claimant of the endpoint it parks on; no final state leaves an
//! endpoint with a queued sender and an unclaimed receiver, or a drained
//! endpoint with either; no claimed receiver is linked to a queue; a removal
//! that loses a receiver to a lock-free claim returns only once the claimant
//! has pinned it; once a free of a Receive capability and its drain are over,
//! no call has a receive made through that capability, none waits, and no
//! receive that waited before a free that drained still does; the first holds
//! once the drain's cut is made, before it has woken the queued receivers; the
//! same holds of a call's transfer that moved the capability; no receive whose capability
//! was the endpoint's last is refused as if another were left; no step touches
//! a freed endpoint; no agent waits on a slot
//! in transit while it holds an endpoint lock; and no state but a final one
//! has no step.

use core::sync::atomic::Ordering::Relaxed;
use std::collections::HashMap;

use super::{ParkRecord, RecvParkSlot, RecvQueue, Refusal, Settle, Stays};
use crate::sched::thread::ThreadControlBlock;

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
    /// A lock-free claim pins its receiver before it empties the slot, and a
    /// remover waits out the pin; when false the claim empties the slot at
    /// once and pins after.
    pin_wait: bool,
    /// A receiver whose park commit refuses and whose withdrawal loses blocks
    /// until its claimant's wake; when false it resumes at once.
    block_lost: bool,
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
        pin_wait: true,
        block_lost: true,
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
    /// The round the receivers that join the queue record.
    round: u32,
    /// Each CPU's slot hint.
    hint: [usize; CPUS],
    drained: bool,
    freed: bool,
}

/// Where a thread's current park episode stands.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Loc
{
    /// Running: not parked, or parking.
    Running,
    /// Recorded in a slot under `stamp`.
    Slot
    {
        cpu: usize, idx: usize, stamp: u64
    },
    /// On its endpoint's receive queue.
    Fifo,
    /// Claimed, by a call, a remover or a drain.
    Claimed,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
struct Thread
{
    /// The TCB's address; a reused TCB has a dead thread's.
    addr: u8,
    /// The endpoint of its current episode.
    ep: usize,
    loc: Loc,
    /// Its last record, in the slot its TCB names: the CPU, the slot and the
    /// stamp.
    last: Option<(usize, usize, u64)>,
    /// Whether its claimant pinned it (its `wake_in_flight`), which a
    /// remover that lost the claim relies on.
    pinned: bool,
    /// The capability it receives through.
    cap: usize,
    /// The endpoint's round when it joined the queue.
    round: u32,
    /// The agents, by bit, whose free its current episode waited before: each
    /// must end it.
    owed: u8,
    /// Whether an upcall is pending for it, so its park's commit refuses.
    upcall: bool,
    /// The agent that claimed its current episode.
    claimer: Option<usize>,
    /// Whether that claimant has delivered: it reached its end, after its
    /// deposit and its wake.
    delivered: bool,
    /// What its current receive was refused with under the lock.
    refused: Option<Refusal>,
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
    /// A remover (cancel, timeout, stop) of thread `t`.
    Remove
    {
        t: usize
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
    /// Once thread `t` is parked, in a slot, its record settled, or on its
    /// queue.
    Parked(usize),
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
    /// A refused commit's withdrawal of the record.
    PRefused
    {
        idx: usize,
        stamp: u64,
    },
    /// Blocked until its claimant's wake.
    PBlocked,
    /// Its syscall's resume, which reads the delivery.
    PResume,
    // The local call.
    LClaim
    {
        idx: usize,
        stamp: u64,
    },
    LPin
    {
        t: usize,
        idx: usize,
        stamp: u64,
    },
    LEndPin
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
        queued: bool,
    },
    SSlot
    {
        k: usize,
        idx: usize,
        queued: bool,
    },
    SClaim
    {
        k: usize,
        idx: usize,
        stamp: u64,
        queued: bool,
    },
    SQueue,
    SSn,
    SQueued,
    // The remover.
    VLock,
    VCheck,
    VClaim
    {
        cpu: usize,
        idx: usize,
        stamp: u64,
    },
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
                    loc: Loc::Running,
                    last: None,
                    pinned: false,
                    cap: 0,
                    round: 0,
                    owed: 0,
                    upcall: false,
                    claimer: None,
                    delivered: false,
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

    /// Give thread `t` a pending upcall, which refuses its park's commit.
    fn upcall(mut self, t: usize) -> Self
    {
        self.threads[t].upcall = true;
        self
    }

    /// The place in `ep`'s queue of the receiver a call takes: the head, or the
    /// newest when the head's receive has ended, and none when that one's has
    /// too, when `p` skips them.
    fn next_queued(&self, p: Protocol, ep: usize) -> Option<usize>
    {
        let fifo = &self.eps[ep].fifo;
        let ended = |&t: &usize| super::round_before(self.threads[t].round, self.eps[ep].round);
        if !p.skip_ended || !fifo.first().is_some_and(ended)
        {
            return (!fifo.is_empty()).then_some(0);
        }
        (!fifo.last().is_some_and(ended)).then(|| fifo.len() - 1)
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

    /// Whether the slot or the queue holds thread `t`, its record settled.
    fn waits(&self, t: usize) -> bool
    {
        match self.threads[t].loc
        {
            Loc::Slot { cpu, idx, stamp } =>
            {
                self.slots[cpu][idx].stamp & !super::PARK_TRANSIT == stamp
            }
            Loc::Fifo => true,
            Loc::Running | Loc::Claimed => false,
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
            self.fail("an access to a freed endpoint");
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

    // Claims.

    /// Claim thread `t`'s episode for a claimant on `ep`, which pins it in
    /// the same step when it holds the endpoint's lock.
    fn claim_thread(&mut self, a: usize, t: usize, ep: usize, how: Claim)
    {
        let th = self.threads[t];
        if th.loc == Loc::Claimed
        {
            self.fail("an episode claimed twice");
            return;
        }
        if th.ep != ep
        {
            self.fail("a claim of a receiver parked on another endpoint");
        }
        let call = matches!(self.agents[a].role, Role::Slow { .. } | Role::Local { .. });
        if call && (self.ended[th.cap] || self.cut[th.cap])
        {
            self.fail(STALE_TOOK_CALL);
        }
        self.threads[t].loc = Loc::Claimed;
        self.threads[t].pinned = how == Claim::Locked;
        self.threads[t].claimer = Some(a);
    }

    /// The claim of slot `idx` of `cpu`, read as `rec` (its words `queue`
    /// and `receiver`), by agent `a` for `ep`: a read-modify-write, so the
    /// agent's buffer drains first. A live record is claimed, by
    /// [`RecvParkSlot::claim_pinning`] when `how` is a lock-free claim's, and
    /// an untaken transit is taken. Returns whether it won.
    fn claim_slot(
        &mut self,
        p: Protocol,
        a: usize,
        at: (usize, usize),
        seen: (u8, ParkRecord),
        ep: usize,
        how: Claim,
    ) -> bool
    {
        let (cpu, idx) = at;
        let (receiver, rec) = seen;
        self.drain_buffer(a);
        let won = if rec.untaken_transit()
        {
            self.slots[cpu][idx].real(|s| s.take_in_transit(rec.stamp))
        }
        else if how == Claim::LockFree && p.pin_wait
        {
            self.slots[cpu][idx].real(|s| s.claim_pinning(rec.stamp))
        }
        else if p.stamp_claim
        {
            self.slots[cpu][idx].real(|s| s.claim(rec.stamp))
        }
        else
        {
            let w = &mut self.slots[cpu][idx];
            let won = w.receiver == receiver && receiver != 0 && w.stamp != 0;
            if won
            {
                *w = Word::default();
            }
            won
        };
        if won
        {
            // The occupant the claim emptied the slot of.
            let held = self.threads.iter().position(|t| {
                t.addr + 1 == receiver
                    && matches!(t.loc, Loc::Slot { cpu: c, idx: i, .. } if c == cpu && i == idx)
            });
            match held
            {
                Some(t) => self.claim_thread(a, t, ep, how),
                None => self.fail("a claim of a slot no parked thread holds"),
            }
        }
        won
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

/// Who claims a slot's record.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Claim
{
    /// A holder of the endpoint's lock, which pins the receiver under it.
    Locked,
    /// A call on the record's own CPU, holding no lock.
    LockFree,
    /// A remover, which owns the episode it wins.
    Remover,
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
        Start::Parked(t) => match s.threads[t].loc
        {
            Loc::Slot { cpu, idx, .. } => s.slots[cpu][idx].stamp & super::PARK_TENTATIVE == 0,
            Loc::Fifo => true,
            Loc::Running | Loc::Claimed => false,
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
            ns.touch(ep);
            ns.threads[t].ep = ep;
            ns.threads[t].loc = Loc::Running;
            ns.threads[t].last = None;
            ns.threads[t].pinned = false;
            ns.threads[t].claimer = None;
            ns.threads[t].delivered = false;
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
                    stamp: ns.load_slot(a, cpu, idx).stamp,
                }
            }
        }
        (Role::Park { .. }, Pc::PEvict { idx, stamp }) =>
        {
            ns.drain_buffer(a);
            let queue = ns.slots[cpu][idx].queue;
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
                if !ns.eps[ep2].senders.is_empty()
                {
                    ns.fail("an evicted receiver linked past a queued sender");
                }
                if ns.threads[x].loc == Loc::Claimed
                {
                    ns.fail("a claimed receiver linked to the queue");
                }
                ns.eps[ep2].fifo.push(x);
                ns.threads[x].round = ns.eps[ep2].round;
                ns.threads[x].loc = Loc::Fifo;
                ns.threads[x].last = None;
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
                ns.threads[t].loc = Loc::Running;
                Pc::PSlowLock
            }
            else if ns.threads[t].upcall
            {
                Pc::PRefused { idx, stamp }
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
                ns.threads[t].loc = Loc::Running;
                Pc::PSlowLock
            }
            else if ns.threads[t].upcall
            {
                Pc::PRefused { idx, stamp }
            }
            else
            {
                Pc::Done
            }
        }
        // The commit refused for a pending upcall: the receiver withdraws its
        // record. A won withdrawal ends the receive; a lost one leaves the
        // episode its claimant's, whose wake the receiver waits for.
        (Role::Park { t, .. }, Pc::PRefused { idx, stamp }) =>
        {
            ns.drain_buffer(a);
            if ns.slots[cpu][idx].real(|sw| sw.claim(stamp))
            {
                ns.threads[t].loc = Loc::Running;
                Pc::Done
            }
            else if p.block_lost
            {
                Pc::PBlocked
            }
            else
            {
                Pc::PResume
            }
        }
        (Role::Park { t, .. }, Pc::PBlocked) =>
        {
            if !ns.threads[t].delivered
            {
                return None;
            }
            Pc::PResume
        }
        (Role::Park { t, .. }, Pc::PResume) =>
        {
            if !ns.threads[t].delivered
            {
                ns.fail("a receiver resumed before its claimant delivered");
            }
            Pc::Done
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
                ns.eps[ep].fifo.push(t);
                ns.threads[t].loc = Loc::Fifo;
                ns.threads[t].round = ns.eps[ep].round;
            }
            else
            {
                if ns.ended[cap]
                {
                    ns.fail(STALE_TOOK_CALL);
                }
                let sender = ns.eps[ep].senders.remove(0);
                ns.agents[sender].pc = Pc::Done;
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
            if ns.claim_slot(p, a, (cpu, idx), (receiver, rec), ep, Claim::LockFree)
            {
                // The thread this step's claim took.
                let t = (0..ns.threads.len())
                    .find(|&t| {
                        ns.threads[t].loc == Loc::Claimed && s.threads[t].loc != Loc::Claimed
                    })
                    .unwrap();
                Pc::LPin { t, idx, stamp }
            }
            else
            {
                Pc::SLock
            }
        }
        (Role::Local { .. }, Pc::LPin { t, idx, stamp }) =>
        {
            // The receiver's wake_in_flight pin.
            ns.threads[t].pinned = true;
            if p.pin_wait
            {
                Pc::LEndPin { idx, stamp }
            }
            else
            {
                Pc::Done
            }
        }
        (Role::Local { .. }, Pc::LEndPin { idx, stamp }) =>
        {
            // A Release store after the pin's: modelled as reaching memory at
            // once, which keeps the two in program order as TSO does.
            let mut word = ns.load_slot(a, cpu, idx);
            word.real(|sw| sw.end_pin(stamp, Stays::No));
            ns.store(a, Store::Slot { cpu, idx, word }, Order::SeqCst);
            Pc::Done
        }

        // The slow call (and the local call's fallback).
        (Role::Slow { .. }, Pc::Init) => Pc::SLock,
        (Role::Slow { ep } | Role::Local { ep }, pc) => match pc
        {
            Pc::SLock =>
            {
                if !ns.lock(a, ep)
                {
                    return None;
                }
                Pc::SCheck
            }
            Pc::SCheck =>
            {
                if ns.load_receivers(a, ep) == 0
                {
                    Pc::Unlock { ep }
                }
                else if let Some(at) = ns.next_queued(p, ep)
                {
                    let t = ns.eps[ep].fifo.remove(at);
                    ns.claim_thread(a, t, ep, Claim::Locked);
                    Pc::Unlock { ep }
                }
                else
                {
                    Pc::SHint {
                        k: 0,
                        queued: false,
                    }
                }
            }
            Pc::SHint { k, queued } if k == CPUS =>
            {
                if queued
                {
                    ns.eps[ep].lock = None;
                    ns.cpu_owner[cpu] = None;
                    ns.agents[a].pc = Pc::SQueued;
                    return Some(ns);
                }
                Pc::SQueue
            }
            Pc::SHint { k, queued } => Pc::SSlot {
                k,
                idx: ns.load_hint(a, ep, k),
                queued,
            },
            Pc::SSlot { k, idx, queued } =>
            {
                let (queue, _, rec) = ns.load_slot(a, k, idx).record();
                let named = usize::from(queue) == ep + 1;
                if named && rec.tentative()
                {
                    // A few accesses of its receiver away.
                    return None;
                }
                if named && (rec.is_live() || (rec.untaken_transit() && p.take_transit))
                {
                    Pc::SClaim {
                        k,
                        idx,
                        stamp: rec.stamp,
                        queued,
                    }
                }
                else
                {
                    Pc::SHint { k: k + 1, queued }
                }
            }
            Pc::SClaim {
                k,
                idx,
                stamp,
                queued,
            } =>
            {
                let (_, receiver, rec) = ns.load_slot(a, k, idx).record();
                let rec = ParkRecord { stamp, ..rec };
                if ns.claim_slot(p, a, (k, idx), (receiver, rec), ep, Claim::Locked)
                {
                    if queued
                    {
                        ns.eps[ep].senders.retain(|&x| x != a);
                        ns.refresh_send_ready(a, ep);
                    }
                    Pc::Unlock { ep }
                }
                else
                {
                    Pc::SSlot { k, idx, queued }
                }
            }
            Pc::SQueue =>
            {
                ns.eps[ep].senders.push(a);
                Pc::SSn
            }
            Pc::SSn =>
            {
                ns.store(
                    a,
                    Store::SendNonempty { ep, set: true },
                    order(p.sc_send_nonempty),
                );
                if p.rescan_after_queue
                {
                    Pc::SHint { k: 0, queued: true }
                }
                else
                {
                    Pc::SHint {
                        k: CPUS,
                        queued: true,
                    }
                }
            }
            Pc::Unlock { ep: e } =>
            {
                ns.eps[e].lock = None;
                Pc::Done
            }
            Pc::Init
            | Pc::PMark
            | Pc::PChoose
            | Pc::PEvict { .. }
            | Pc::PEvictLock { .. }
            | Pc::PEvictLink { .. }
            | Pc::PEvictUnlock { .. }
            | Pc::PHint { .. }
            | Pc::PPublish { .. }
            | Pc::PReadSn { .. }
            | Pc::PReadRecv { .. }
            | Pc::PReadCap { .. }
            | Pc::PSettle { .. }
            | Pc::PReclaim { .. }
            | Pc::PSlowLock
            | Pc::PSlow { .. }
            | Pc::PRefused { .. }
            | Pc::PBlocked
            | Pc::PResume
            | Pc::LClaim { .. }
            | Pc::LPin { .. }
            | Pc::LEndPin { .. }
            | Pc::SQueued
            | Pc::VLock
            | Pc::VCheck
            | Pc::VClaim { .. }
            | Pc::DFreed
            | Pc::DLock
            | Pc::DPop
            | Pc::DHint { .. }
            | Pc::DSlot { .. }
            | Pc::DClaim { .. }
            | Pc::DFifo
            | Pc::DUnlock
            | Pc::DWHint { .. }
            | Pc::DWSlot { .. }
            | Pc::DFree
            | Pc::IFence
            | Pc::ILock { .. }
            | Pc::INext { .. }
            | Pc::ISlot { .. }
            | Pc::IClaim { .. }
            | Pc::IUnlock { .. }
            | Pc::XEnd
            | Pc::XBar
            | Pc::XFree
            | Pc::Done => unreachable!("{pc:?} is not a call's"),
        },

        // The remover of thread t: under its endpoint's lock, by its slot's
        // record or from the queue.
        (Role::Remove { .. }, Pc::Init) => Pc::VLock,
        (Role::Remove { t }, Pc::VLock) =>
        {
            if !ns.lock(a, ns.threads[t].ep)
            {
                return None;
            }
            Pc::VCheck
        }
        (Role::Remove { t }, Pc::VCheck) =>
        {
            // RecvQueue::remove: the queue, else the slot the TCB names.
            let th = ns.threads[t];
            let ep = th.ep;
            if th.loc == Loc::Fifo
            {
                ns.eps[ep].fifo.retain(|&x| x != t);
                ns.claim_thread(a, t, ep, Claim::Remover);
                Pc::Unlock { ep }
            }
            else
            {
                let held = th
                    .last
                    .map(|(c, idx, stamp)| (c, idx, stamp, ns.load_slot(a, c, idx).stamp));
                match held
                {
                    Some((_, _, stamp, now))
                        if now == stamp | super::PARK_PINNING && p.pin_wait =>
                    {
                        // A lock-free claimant is pinning it: two stores away.
                        return None;
                    }
                    Some((c, idx, stamp, now))
                        if now == stamp
                            || (now == stamp | super::PARK_TRANSIT && p.take_transit) =>
                    {
                        Pc::VClaim {
                            cpu: c,
                            idx,
                            stamp: now,
                        }
                    }
                    _ =>
                    {
                        // The removal lost: the claimant owns the episode, and
                        // the dealloc's gate waits on the pin it set.
                        if th.loc == Loc::Claimed && !th.pinned
                        {
                            ns.fail("a removal that lost before the claimant pinned the receiver");
                        }
                        Pc::Unlock { ep }
                    }
                }
            }
        }
        (Role::Remove { t }, Pc::VClaim { cpu: c, idx, stamp }) =>
        {
            let ep = ns.threads[t].ep;
            let (_, receiver, rec) = ns.load_slot(a, c, idx).record();
            let seen = ParkRecord { stamp, ..rec };
            if ns.claim_slot(p, a, (c, idx), (receiver, seen), ep, Claim::Remover)
            {
                Pc::Unlock { ep }
            }
            else
            {
                Pc::VCheck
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
                ns.agents[sender].pc = Pc::Done;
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
            for t in core::mem::take(&mut ns.eps[ep].fifo)
            {
                ns.claim_thread(a, t, ep, Claim::Locked);
            }
            Pc::DUnlock
        }
        (Role::Drain { ep, .. }, Pc::DSlot { k, idx }) =>
        {
            let (queue, _, rec) = ns.load_slot(a, k, idx).record();
            let named = usize::from(queue) == ep + 1;
            if named && rec.tentative()
            {
                return None;
            }
            if named && (rec.is_live() || (rec.untaken_transit() && p.take_transit))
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
            if ns.claim_slot(p, a, (k, idx), (receiver, seen), ep, Claim::Locked)
            {
                Pc::DHint { k: k + 1 }
            }
            else
            {
                Pc::DSlot { k, idx }
            }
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
            if named && (rec.is_live() || (rec.untaken_transit() && p.take_transit))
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
            if ns.claim_slot(p, a, (k, idx), (receiver, seen), ep, Claim::Locked)
            {
                Pc::IUnlock {
                    at: At::Slots { k: k + 1, own },
                }
            }
            else
            {
                Pc::ISlot { k, idx, own }
            }
        }
        (
            role @ (Role::Interrupt { ep, cap } | Role::Send { ep, cap }),
            Pc::INext {
                at: At::Queue { own },
            },
        ) =>
        {
            let older = ns.eps[ep]
                .fifo
                .first()
                .copied()
                .filter(|&t| super::round_before(ns.threads[t].round, own));
            if let Some(t) = older
            {
                ns.eps[ep].fifo.remove(0);
                ns.claim_thread(a, t, ep, Claim::Locked);
                Pc::IUnlock {
                    at: At::Queue { own },
                }
            }
            else
            {
                ns.eps[ep].lock = None;
                let frees = matches!(role, Role::Interrupt { .. });
                if frees
                {
                    ns.end_cap(cap);
                }
                let left = |t: &Thread| {
                    t.owed & (1 << a) != 0 && matches!(t.loc, Loc::Slot { .. } | Loc::Fifo)
                };
                if ns.threads.iter().any(left)
                {
                    ns.fail(NOT_ENDED);
                }
                if frees { Pc::Done } else { Pc::XEnd }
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
        for th in &mut ns.threads
        {
            if th.claimer == Some(a)
            {
                th.delivered = true;
            }
        }
    }
    // A blocked receiver gives its CPU up, as its schedule() does. What runs
    // there next sees every store the section made.
    if (next == Pc::Done || next == Pc::PBlocked)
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
    if s.agents.iter().any(|ag| {
        matches!(
            ag.pc,
            Pc::VCheck
                | Pc::DWSlot { .. }
                | Pc::SSlot { .. }
                | Pc::DSlot { .. }
                | Pc::ISlot { .. }
                | Pc::ILock { .. }
                | Pc::SLock
                | Pc::VLock
                | Pc::DLock
                | Pc::PSlowLock
                | Pc::PEvictLock { .. }
                | Pc::PBlocked
        )
    })
    {
        return Some("a deadlock: a waiter with no step");
    }
    let stale = |t: &Thread| s.ended[t.cap] && matches!(t.loc, Loc::Slot { .. } | Loc::Fifo);
    if s.threads.iter().any(stale)
    {
        return Some(STALE_WAITS);
    }
    for (e, ep) in s.eps.iter().enumerate()
    {
        let parked = s
            .threads
            .iter()
            .any(|t| t.ep == e && matches!(t.loc, Loc::Slot { .. } | Loc::Fifo));
        if ep.drained && (parked || !ep.senders.is_empty())
        {
            return Some("a waiter left on a drained endpoint");
        }
        if parked && !ep.senders.is_empty()
        {
            return Some("a lost rendezvous: a queued sender and an unclaimed receiver");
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

/// 4: the owner's local claim against a remover from `cpu`: another CPU,
/// or the claimant's own, whose interrupts-off section the remover cannot
/// enter.
fn local_against_remover_on(cpu: Option<usize>) -> State
{
    State::new(
        &[(0, E0)],
        &[
            (Role::Park { t: 0, ep: E0 }, C0, Start::Now),
            (Role::Local { ep: E0 }, C0, Start::After(0)),
            (Role::Remove { t: 0 }, cpu, Start::Parked(0)),
        ],
    )
}

fn local_against_remover() -> State
{
    local_against_remover_on(C1)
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
fn a_local_claim_and_a_remover_claim_one_episode_once()
{
    holds(Protocol::KERNEL, local_against_remover_on(C1));
    holds(Protocol::KERNEL, local_against_remover_on(C0));
}

#[test]
fn a_remover_meets_a_local_claim_at_each_point_only_from_another_cpu()
{
    // The remover (agent 2) at its check under the endpoint's lock while the
    // claimant (agent 1) stands before its compare-and-swap, between it and
    // the pin, or between the pin and the slot's emptying.
    let at = |pc: fn(Pc) -> bool| {
        move |s: &State| {
            s.agents[2].pc == Pc::VCheck && s.eps[E0].lock == Some(2) && pc(s.agents[1].pc)
        }
    };
    let points: [fn(Pc) -> bool; 3] = [
        |pc| matches!(pc, Pc::LClaim { .. }),
        |pc| matches!(pc, Pc::LPin { .. }),
        |pc| matches!(pc, Pc::LEndPin { .. }),
    ];
    for point in points
    {
        assert!(reaches(
            Protocol::KERNEL,
            local_against_remover_on(C1),
            at(point)
        ));
    }
    for point in &points[1..]
    {
        assert!(!reaches(
            Protocol::KERNEL,
            local_against_remover_on(C0),
            at(*point)
        ));
    }
}

#[test]
fn the_rendezvous_loses_no_wake()
{
    holds(Protocol::KERNEL, rendezvous());
}

#[test]
fn a_rendezvous_with_a_weakened_access_loses_a_wake()
{
    let lost = "a lost rendezvous: a queued sender and an unclaimed receiver";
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
        breaks(p, rendezvous(), lost);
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
    let mut s = State::new(
        &[(0, E0)],
        &[
            (Role::Interrupt { ep: E0, cap: 0 }, C1, Start::Now),
            (Role::Slow { ep: E0 }, C2, Start::Now),
        ],
    )
    .used(0);
    s.eps[E0].fifo.push(0);
    s.threads[0].loc = Loc::Fifo;
    s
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
        "an evicted receiver linked past a queued sender",
    );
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
        "a claimed receiver linked to the queue",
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
        "an access to a freed endpoint",
    );
}

#[test]
fn an_eviction_against_a_remover_claims_the_episode_once()
{
    holds(Protocol::KERNEL, eviction_against(Role::Remove { t: 0 }));
}

#[test]
fn an_eviction_chain_across_three_cpus_does_not_deadlock()
{
    holds(Protocol::KERNEL, eviction_chain());
}

#[test]
fn a_removal_that_loses_to_a_local_claim_sees_its_pin()
{
    let p = Protocol {
        pin_wait: false,
        ..Protocol::KERNEL
    };
    breaks(
        p,
        local_against_remover(),
        "a removal that lost before the claimant pinned the receiver",
    );
}

#[test]
fn a_local_call_takes_its_slot_before_the_queue()
{
    // Thread 0 is on E0's queue, thread 1 in CPU 0's slot for E0.
    let mut s = State::new(
        &[(0, E0), (1, E0)],
        &[(Role::Local { ep: E0 }, C0, Start::Now)],
    )
    .parked(1, 0, 0);
    s.eps[E0].fifo.push(0);
    s.threads[0].loc = Loc::Fifo;
    let s = step(Protocol::KERNEL, &s, 0).unwrap();
    let s = step(Protocol::KERNEL, &s, 0).unwrap();
    assert_eq!(s.threads[1].loc, Loc::Claimed);
    assert_eq!(s.threads[0].loc, Loc::Fifo);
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
    s.threads[1].loc = Loc::Claimed;
    let s = step(Protocol::KERNEL, &s, 0).unwrap();
    let s = step(Protocol::KERNEL, &s, 0).unwrap();
    let publish = Pc::PPublish {
        idx: 1,
        early: None,
    };
    assert_eq!(s.agents[0].pc, publish);
}

#[test]
fn a_refused_park_whose_withdrawal_loses_waits_for_the_delivery()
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
fn a_refused_park_that_resumes_on_a_lost_withdrawal_reads_no_delivery()
{
    breaks(
        Protocol {
            block_lost: false,
            ..Protocol::KERNEL
        },
        refused_park_against(Role::Slow { ep: E0 }),
        "a receiver resumed before its claimant delivered",
    );
}
