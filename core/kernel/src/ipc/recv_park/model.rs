// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/ipc/recv_park/model.rs

//! Every interleaving of the slot hand-off's paths, enumerated over the real
//! [`RecvParkSlot`] claim word: a receiver's lock-free park into its CPU's
//! slot, with its eviction of another endpoint's receiver; a call's local
//! claim; a call's locked slow path, with its scan of the slots and its
//! queue as a sender; a remover's claim; and an endpoint's drain and dealloc
//! (core/kernel/docs/ipc-internals.md § Wait Queues).
//!
//! Each step is one access of shared memory or one lock operation. Each
//! agent stores through a store buffer of its own, as x86-64's TSO does: a
//! `SeqCst` store, and every read-modify-write, drains the agent's buffer and
//! reaches memory at once; any other store waits in the buffer, which
//! drains in order at steps of its own. The rendezvous's accesses are
//! `SeqCst` in the kernel, so the model checks the algorithm under them, and
//! each variant that weakens one loses a wake.
//!
//! The checked properties: each park episode is claimed at most once, and
//! only by a claimant of the endpoint it parks on; no final state leaves an
//! endpoint with a queued sender and an unclaimed receiver, or a drained
//! endpoint with either; no claimed receiver is linked to a queue; a removal
//! that loses a receiver to a lock-free claim returns only once the claimant
//! has pinned it; no step touches a freed endpoint; no agent waits on a slot
//! in transit while it holds an endpoint lock; and no state but a final one
//! has no step.

use core::sync::atomic::Ordering::Relaxed;
use std::collections::HashMap;

use super::{ParkRecord, RecvParkSlot, RecvQueue};
use crate::sched::thread::ThreadControlBlock;

/// CPUs, slots per CPU, and endpoints of the modelled machine.
const CPUS: usize = 3;
const SLOTS: usize = 2;
const EPS: usize = 4;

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
    /// Whether an upcall is pending for it, so its park's commit refuses.
    upcall: bool,
    /// The agent that claimed its current episode.
    claimer: Option<usize>,
    /// Whether that claimant has delivered: it reached its end, after its
    /// deposit and its wake.
    delivered: bool,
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
    /// The drain of `ep`, and its dealloc after when `dealloc`.
    Drain
    {
        ep: usize, dealloc: Free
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
    /// Once thread `t` is parked, in a slot or on its queue.
    Parked(usize),
}

/// An agent's program counter.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Pc
{
    Init,
    // The park.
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
    PReclaim
    {
        stamp: u64,
        idx: usize,
    },
    PSlowLock,
    PSlow,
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
    // The drain.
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
                    upcall: false,
                    claimer: None,
                    delivered: false,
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
            bad: None,
        }
    }

    /// Give thread `t` a pending upcall, which refuses its park's commit.
    fn upcall(mut self, t: usize) -> Self
    {
        self.threads[t].upcall = true;
        self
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
                | Store::Receivers { .. } => None,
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
                | Store::Receivers { .. } => None,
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
                | Store::Receivers { .. } => None,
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
                | Store::Receivers { .. } => None,
            })
            .unwrap_or(self.eps[ep].receivers)
    }

    fn commit(&mut self, s: Store)
    {
        match s
        {
            Store::Slot { cpu, idx, word } => self.slots[cpu][idx] = word,
            Store::Hint { ep, cpu, idx } => self.eps[ep].hint[cpu] = idx,
            Store::SendNonempty { ep, set } => self.eps[ep].send_nonempty = set,
            Store::Receivers { ep, count } => self.eps[ep].receivers = count,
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
        Start::Parked(t) => matches!(s.threads[t].loc, Loc::Slot { .. } | Loc::Fifo),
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
            if ns.load_receivers(a, ep) == 0
            {
                Pc::Done
            }
            else
            {
                Pc::PChoose
            }
        }
        (Role::Park { ep, .. }, Pc::PChoose) =>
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
                Pc::PPublish { idx: hint }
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
        (Role::Park { ep, .. }, Pc::PHint { idx }) =>
        {
            ns.touch(ep);
            if ns.load_hint(a, ep, cpu) != idx
            {
                ns.store(a, Store::Hint { ep, cpu, idx }, Order::SeqCst);
            }
            Pc::PPublish { idx }
        }
        (Role::Park { t, ep }, Pc::PPublish { idx }) =>
        {
            ns.last_stamp[cpu] += 1;
            let stamp = ns.last_stamp[cpu];
            let mut word = ns.load_slot(a, cpu, idx);
            let addr = ns.threads[t].addr;
            word.real(|sw| sw.publish(fake(u8::try_from(ep + 1).unwrap()), fake(addr + 1), stamp));
            ns.store(a, Store::Slot { cpu, idx, word }, order(p.sc_publish));
            ns.threads[t].loc = Loc::Slot { cpu, idx, stamp };
            ns.threads[t].last = Some((cpu, idx, stamp));
            if p.recheck_after_publish
            {
                Pc::PReadSn { idx, stamp }
            }
            else
            {
                Pc::Done
            }
        }
        (Role::Park { ep, .. }, Pc::PReadSn { idx, stamp }) =>
        {
            if ns.load_sn(a, ep)
            {
                Pc::PReclaim { stamp, idx }
            }
            else
            {
                Pc::PReadRecv { idx, stamp }
            }
        }
        (Role::Park { t, ep }, Pc::PReadRecv { idx, stamp }) =>
        {
            if ns.load_receivers(a, ep) == 0
            {
                Pc::PReclaim { stamp, idx }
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
            Pc::PSlow
        }
        (Role::Park { t, ep }, Pc::PSlow) =>
        {
            if ns.load_receivers(a, ep) == 0
            {
                // NoReceiver: the receive returns.
            }
            else if ns.eps[ep].senders.is_empty()
            {
                ns.eps[ep].fifo.push(t);
                ns.threads[t].loc = Loc::Fifo;
            }
            else
            {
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
            word.real(|sw| sw.end_pin(stamp));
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
                else if ns.eps[ep].fifo.is_empty()
                {
                    Pc::SHint {
                        k: 0,
                        queued: false,
                    }
                }
                else
                {
                    let t = ns.eps[ep].fifo.remove(0);
                    ns.claim_thread(a, t, ep, Claim::Locked);
                    Pc::Unlock { ep }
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
            | Pc::PChoose
            | Pc::PEvict { .. }
            | Pc::PEvictLock { .. }
            | Pc::PEvictLink { .. }
            | Pc::PEvictUnlock { .. }
            | Pc::PHint { .. }
            | Pc::PPublish { .. }
            | Pc::PReadSn { .. }
            | Pc::PReadRecv { .. }
            | Pc::PReclaim { .. }
            | Pc::PSlowLock
            | Pc::PSlow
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

        // The drain of ep: the receivers count goes to zero, then every
        // waiter is claimed under the lock: the senders, the receivers in the
        // CPUs' tables, then the queued receivers.
        (Role::Drain { ep, .. }, Pc::Init) =>
        {
            ns.touch(ep);
            // A read-modify-write in the kernel (the count's decrement), so it
            // reaches memory at once.
            ns.store(a, Store::Receivers { ep, count: 0 }, Order::SeqCst);
            Pc::DLock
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
        (Role::Drain { ep, dealloc }, Pc::DFree) =>
        {
            if dealloc == Free::Dealloc
            {
                ns.eps[ep].freed = true;
            }
            Pc::Done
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
    // A blocked receiver gives its CPU up, as its schedule() does.
    if (next == Pc::Done || next == Pc::PBlocked)
        && let Some(c) = ag.cpu
    {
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
                    dealloc: Free::Keep,
                },
                C1,
                Start::Now,
            ),
        ],
    )
}

/// 7 to 9: CPU 0's table is full, X (thread 0, E1) its oldest record and
/// Y (thread 1, E2) the other; thread 2's park on E0 evicts X, against
/// `other` on E1 from CPU 1.
fn eviction_against(other: Role) -> State
{
    State::new(
        &[(0, E1), (1, E2), (2, E0)],
        &[
            (Role::Park { t: 2, ep: E0 }, C0, Start::Now),
            (other, C1, Start::Now),
        ],
    )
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
    assert_eq!(s.agents[0].pc, Pc::PPublish { idx: 1 });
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
