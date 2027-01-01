// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/fair_model/twin.rs

//! The kernel's side of the model: the events of
//! [`fair_model`](super) applied to real run queues and thread control blocks.
//!
//! Every decision is the kernel's own function. What this file writes itself
//! is the order of those calls that `schedule()`, the IPC paths and the
//! teardown make around them, which host tests cannot run: it follows them
//! call for call and leaves out their locks, their context switches and what
//! is no state of the class.

use core::sync::atomic::Ordering;

use super::super::fair::LevelChange;
use super::super::run_queue::{self, CpuRanks, PerCpuScheduler, Puller, on_fair_queue};
use super::super::thread::{TCB_MAGIC, ThreadControlBlock, ThreadState};
use super::super::turn::{self, ClaimPoint, Returned};
use super::super::{
    AFFINITY_ANY, IDLE_PRIORITY, Outgoing, Requeue, SyncDecision, WakeHint, WakeLink, WakeTarget,
    WakeView, fair, is_fair_level, place_reply_wake, place_wake, quantum_ticks,
    reply_wake_exclusion, requeue_local,
};
use super::{After, Amid, Event, Meanwhile, Mode, Model, Place, Tid, Turn};

type Tcb = *mut ThreadControlBlock;

/// The bit of a turn word that marks a spent turn, and the one that marks a
/// caller's (`sched::turn`).
const SPENT: u64 = 1 << 30;
const LENT: u64 = 1 << 31;

/// Real run queues and threads.
pub struct Kernel
{
    scheds: Vec<PerCpuScheduler>,
    idle: Vec<Tcb>,
    tcbs: Vec<Tcb>,
    places: Vec<Place>,
    /// Each CPU's `percpu::return_work::LEVEL`, which host tests have no
    /// per-CPU data to post to.
    stale: Vec<bool>,
    /// Each thread's endpoint: the callers queued on it.
    senders: Vec<std::collections::VecDeque<Tid>>,
    /// The CPUs the wakes at a tail of the last event went to, in order.
    pub placed: std::collections::VecDeque<usize>,
}

/// The state both sides compare.
#[derive(PartialEq, Eq, Hash, Debug)]
pub struct State
{
    cpus: Vec<CpuState>,
    threads: Vec<ThreadState_>,
}

#[expect(
    clippy::struct_excessive_bools,
    reason = "each is one fact of the CPU, and all their combinations occur"
)]
#[derive(PartialEq, Eq, Hash, Debug)]
struct CpuState
{
    clock: u64,
    passes: Vec<Tid>,
    gave_way: Vec<(Tid, u64)>,
    tail: Vec<(Tid, u64)>,
    rt: Vec<Tid>,
    runs: Option<Tid>,
    level: u8,
    stale: bool,
    from_tail: bool,
    displaced: bool,
    owes: bool,
}

#[derive(PartialEq, Eq, Hash, Debug)]
struct ThreadState_
{
    level: u8,
    /// To the end of the kernel's range; 0 for a thread that neither runs nor
    /// is queued, whose next link or dispatch starts it again.
    ran: u8,
    slice: u32,
    turn: Turn,
    place: Place,
    binding: Option<Tid>,
}

impl State
{
    /// The CPUs and threads the two states differ in, each side of each.
    pub fn parts_from(&self, kernel: &Self) -> String
    {
        let cpus = self.cpus.iter().zip(&kernel.cpus).enumerate();
        let threads = self.threads.iter().zip(&kernel.threads).enumerate();
        cpus.filter(|(_, (m, k))| m != k)
            .map(|(i, (m, k))| format!("CPU {i}: model {m:?}\n       kernel {k:?}\n"))
            .chain(
                threads.filter(|(_, (m, k))| m != k).map(|(i, (m, k))| {
                    format!("thread {i}: model {m:?}\n          kernel {k:?}\n")
                }),
            )
            .collect()
    }

    /// The model's.
    pub fn of(m: &Model) -> Self
    {
        Self {
            cpus: m
                .cpus
                .iter()
                .map(|c| CpuState {
                    clock: c.clock,
                    passes: c.passes.iter().copied().collect(),
                    gave_way: c.gave_way.iter().copied().collect(),
                    tail: c.tail.iter().copied().collect(),
                    rt: c.rt.clone(),
                    runs: c.runs,
                    level: c.level,
                    stale: c.stale,
                    from_tail: c.from_tail,
                    displaced: c.displaced,
                    owes: c.owes,
                })
                .collect(),
            threads: m
                .threads
                .iter()
                .map(|t| ThreadState_ {
                    level: t.level,
                    ran: if matches!(t.place, Place::Runs(_) | Place::Queued(_))
                    {
                        u8::try_from(t.ran).unwrap_or(u8::MAX)
                    }
                    else
                    {
                        0
                    },
                    slice: t.slice,
                    turn: t.turn,
                    place: t.place,
                    binding: t.binding,
                })
                .collect(),
        }
    }
}

/// A wake's placement view on these run queues.
struct Woken<'a>
{
    k: &'a Kernel,
    tcb: Tcb,
    cpu: usize,
}

impl WakeView for Woken<'_>
{
    fn affinity(&self) -> u32
    {
        // SAFETY: a live test TCB.
        unsafe { (*self.tcb).cpu_affinity }
    }
    fn saving(&self) -> bool
    {
        false
    }
    fn preferred(&self) -> usize
    {
        // SAFETY: a live test TCB.
        unsafe { (*self.tcb).resident_cpu as usize }
    }
    fn level(&self) -> u8
    {
        // SAFETY: a live test TCB.
        unsafe { (*self.tcb).priority.load(Ordering::Relaxed) }
    }
    fn cpu_count(&self) -> usize
    {
        self.k.scheds.len()
    }
    fn this_cpu(&self) -> usize
    {
        self.cpu
    }
    fn this_cpu_queues(&self) -> bool
    {
        self.k.scheds[self.cpu].has_queued_thread()
    }
    fn outranks_waker(&self) -> bool
    {
        let waker = self.k.scheds[self.cpu].current();
        // SAFETY: a CPU's current thread is a live test TCB.
        run_queue::outranks(self.level(), unsafe {
            (*waker).priority.load(Ordering::Relaxed)
        })
    }
    fn replies_with_receive(&self) -> bool
    {
        false
    }
    fn waker_can_move(&self) -> bool
    {
        let waker = self.k.scheds[self.cpu].current();
        // SAFETY: a CPU's current thread is a live test TCB.
        unsafe { (*waker).cpu_affinity == AFFINITY_ANY }
    }
    fn note_sync(&self, _: SyncDecision) {}
    fn load(&self, cpu: usize) -> u32
    {
        let v = self.k.scheds[cpu].view();
        u32::try_from(v.passes.len() + v.gave_way.len() + v.tail.len() + v.rt.len())
            .expect("a few threads")
            + u32::from(self.k.runner(cpu).is_some())
    }
    fn ranks(&self, cpu: usize) -> CpuRanks
    {
        self.k.scheds[cpu].ranks()
    }
    fn busy_siblings(&self, _: usize) -> u32
    {
        0
    }
    fn off_node(&self, _: usize) -> bool
    {
        false
    }
    fn wake_cursor(&self) -> usize
    {
        0
    }
    fn set_wake_cursor(&self, _: usize) {}
}

impl Kernel
{
    pub fn new(cpus: usize, threads: &[(u8, Option<usize>)]) -> Self
    {
        let idle: Vec<_> = (0..cpus)
            .map(|cpu| {
                let id = u32::try_from(1000 + cpu).expect("a few CPUs");
                tcb(id, IDLE_PRIORITY, Some(cpu), 0, ThreadState::Ready)
            })
            .collect();
        let scheds = idle
            .iter()
            .map(|&idle| {
                let sched = PerCpuScheduler::new();
                sched.set_idle(idle);
                sched.set_current(idle);
                sched
            })
            .collect();
        Self {
            scheds,
            idle,
            tcbs: threads
                .iter()
                .enumerate()
                .map(|(t, &(level, pin))| {
                    let id = u32::try_from(t + 1).expect("a few threads");
                    tcb(id, level, pin, quantum_ticks(level), ThreadState::Blocked)
                })
                .collect(),
            places: vec![Place::Waits; threads.len()],
            stale: vec![false; cpus],
            senders: vec![std::collections::VecDeque::new(); threads.len()],
            placed: std::collections::VecDeque::new(),
        }
    }

    fn id(&self, tcb: Tcb) -> Option<Tid>
    {
        self.tcbs.iter().position(|&t| core::ptr::eq(t, tcb))
    }

    fn runner(&self, cpu: usize) -> Option<Tid>
    {
        self.id(self.scheds[cpu].current())
    }

    fn running(&self, cpu: usize) -> Tid
    {
        self.runner(cpu).expect("the event needs a running thread")
    }

    fn level(&self, t: Tid) -> u8
    {
        // SAFETY: a live test TCB.
        unsafe { (*self.tcbs[t]).priority.load(Ordering::Relaxed) }
    }

    fn binding(&self, server: Tid) -> Option<Tid>
    {
        // SAFETY: a live test TCB.
        self.id(unsafe { (*self.tcbs[server]).reply_tcb.load(Ordering::Relaxed) })
    }

    fn bind(&self, server: Tid, caller: Option<Tid>)
    {
        let caller = caller.map_or(core::ptr::null_mut(), |c| self.tcbs[c]);
        // SAFETY: a live test TCB.
        unsafe {
            (*self.tcbs[server])
                .reply_tcb
                .store(caller, Ordering::Relaxed);
        }
    }

    /// The state the model compares.
    pub fn state(&self) -> State
    {
        let id = |t: Tcb| self.id(t).expect("a queued test thread");
        let dues = |tcbs: &[(Tcb, u64)]| -> Vec<(Tid, u64)> {
            tcbs.iter().map(|&(t, due)| (id(t), due)).collect()
        };
        State {
            cpus: self
                .scheds
                .iter()
                .enumerate()
                .map(|(cpu, s)| {
                    let v = s.view();
                    let runs = self.runner(cpu);
                    CpuState {
                        clock: v.clock,
                        passes: v.passes.iter().map(|&t| id(t)).collect(),
                        gave_way: dues(&v.gave_way),
                        tail: dues(&v.tail),
                        rt: v.rt.iter().map(|&t| id(t)).collect(),
                        runs,
                        level: s.current_level(),
                        stale: self.stale[cpu],
                        from_tail: runs.is_some() && core::ptr::eq(v.from_tail, s.current()),
                        displaced: self.named(cpu, v.displaces),
                        owes: self.named(cpu, v.owes),
                    }
                })
                .collect(),
            threads: self
                .tcbs
                .iter()
                .enumerate()
                .map(|(t, &tcb)| {
                    // SAFETY: a test TCB, whose memory outlives the test.
                    let word = unsafe { (*tcb).lent_turn.load(Ordering::Relaxed) };
                    // SAFETY: as above.
                    let slice = unsafe { (*tcb).slice_remaining };
                    let lender = usize::try_from(word >> 32).expect("a small id");
                    let ran = if let Place::Runs(cpu) = self.places[t]
                    {
                        self.scheds[cpu].view().ran
                    }
                    else if matches!(self.places[t], Place::Queued(_))
                        && on_fair_queue(self.level(t))
                    {
                        // SAFETY: as above.
                        unsafe { (*tcb).fair.ran }
                    }
                    else
                    {
                        0
                    };
                    ThreadState_ {
                        level: self.level(t),
                        ran,
                        slice,
                        turn: Turn {
                            owner: (word & LENT != 0).then(|| lender - 1),
                            ticks: turn::ticks(word),
                            spent: word & SPENT != 0,
                        },
                        place: self.places[t],
                        binding: self.binding(t),
                    }
                })
                .collect(),
        }
    }

    /// Whether a request names the thread `cpu` runs; it names no other.
    fn named(&self, cpu: usize, named: Tcb) -> bool
    {
        assert!(
            named.is_null() || core::ptr::eq(named, self.scheds[cpu].current()),
            "a request on CPU {cpu} names a thread that does not run there"
        );
        !named.is_null()
    }

    // ── What the kernel's paths do around its steps ───────────────────────

    /// `schedule(requeue)` on `cpu`, with the thread a wake reserved.
    fn schedule(&mut self, cpu: usize, requeue: Requeue, passed: Option<Tid>)
    {
        let sched = &self.scheds[cpu];
        let current = sched.current();
        // SAFETY: a CPU's current thread is a live test TCB.
        let state = unsafe { (*current).state };
        // SAFETY: as above.
        let linked = unsafe { (*current).queued_on.load(Ordering::Relaxed) } >= 0;
        // SAFETY: as above.
        let level = unsafe { (*current).priority.load(Ordering::Relaxed) };
        let outgoing = Outgoing {
            state,
            idle: core::ptr::eq(current, sched.idle()),
            linked,
            dispatched_on: cpu,
        };
        let mut requeued = None;
        if outgoing.requeue(requeue, cpu)
        {
            requeued = Some(requeue);
            // SAFETY: as above.
            unsafe { (*current).state = ThreadState::Ready };
            // SAFETY: current is a live, unlinked test TCB.
            assert!(unsafe { requeue_local(sched, current, level, requeue) });
            if let Some(t) = self.id(current)
            {
                self.places[t] = Place::Queued(cpu);
            }
        }
        let next = if let Some(t) = passed
        {
            // SAFETY: the test's queues link live TCBs, and the passed one none.
            unsafe { fair::select_next::<true>(sched, self.tcbs[t], self.level(t)) }
        }
        else
        {
            // SAFETY: the test's queues link live TCBs.
            unsafe { fair::select_next::<false>(sched, core::ptr::null_mut(), IDLE_PRIORITY) }
        };
        self.dispatch(cpu, next, requeued);
        if let Some(t) = passed
            && !core::ptr::eq(next, self.tcbs[t])
        {
            self.link_reserved(t, cpu);
        }
    }

    /// The dispatch flip of `next`, the outgoing thread requeued as `requeued`.
    fn dispatch(&mut self, cpu: usize, next: Tcb, requeued: Option<Requeue>)
    {
        let sched = &self.scheds[cpu];
        let again = core::ptr::eq(next, sched.current());
        if !again
        {
            fair::name_running(sched, next);
        }
        if let Some(t) = self.id(next)
        {
            // SAFETY: a live test TCB.
            unsafe { (*next).state = ThreadState::Running };
            // SAFETY: as above.
            unsafe { (*next).resident_cpu = u32::try_from(cpu).expect("a few CPUs") };
            self.places[t] = Place::Runs(cpu);
        }
        // SAFETY: as above.
        sched.set_current_level(unsafe { (*next).priority.load(Ordering::Relaxed) });
        if again
        {
            fair::settle_reselected(sched, requeued);
        }
    }

    /// `link_passed_held`: the reserved thread the CPU did not switch to.
    fn link_reserved(&mut self, t: Tid, cpu: usize)
    {
        let level = self.level(t);
        // SAFETY: a live, unlinked test TCB.
        assert!(unsafe {
            fair::link_reserved(&self.scheds[cpu], self.tcbs[t], level, WakeLink::Front)
        });
        self.linked(t, cpu);
    }

    fn linked(&mut self, t: Tid, cpu: usize)
    {
        // SAFETY: a live test TCB.
        unsafe { (*self.tcbs[t]).state = ThreadState::Ready };
        // SAFETY: as above.
        unsafe { (*self.tcbs[t]).resident_cpu = u32::try_from(cpu).expect("a few CPUs") };
        self.places[t] = Place::Queued(cpu);
    }

    /// `enqueue_and_wake_at` from `waker`, the waker's CPU.
    fn wake_at(&mut self, t: Tid, target: WakeTarget, waker: usize)
    {
        let (sched, tcb, level) = (&self.scheds[target.cpu], self.tcbs[t], self.level(t));
        if target.link == WakeLink::Tail
        {
            self.placed.push_back(target.cpu);
        }
        let linked = if target.link == WakeLink::Tail && is_fair_level(level)
        {
            // SAFETY: a live, unlinked test TCB at a fair level.
            unsafe { fair::link_wake_at_fair_tail(sched, tcb, level) }
        }
        else
        {
            let asks = target.link == WakeLink::Home && target.cpu != waker;
            // SAFETY: a live, unlinked test TCB, not for the fair tail.
            unsafe { fair::link_wake(sched, tcb, level, target.link, asks) }
        };
        assert!(linked);
        self.linked(t, target.cpu);
    }

    /// A wake with no hint, from no CPU in particular.
    fn wake(&mut self, t: Tid)
    {
        let view = Woken {
            k: self,
            tcb: self.tcbs[t],
            cpu: 0,
        };
        let target = place_wake(&view, None, WakeHint::None);
        self.wake_at(t, target, 0);
    }

    /// The wake of a replied caller, and the server's switch when it parked or
    /// yields.
    fn wake_replied(&mut self, cpu: usize, caller: Tid, returned: Returned, after: After)
    {
        let parked = after == After::Parks;
        let hint = fair::reply_hint(returned, || parked);
        let server = self.running(cpu);
        let (server_level, caller_level) = (self.level(server), self.level(caller));
        let exclude = reply_wake_exclusion(hint, server_level, caller_level, cpu);
        let view = Woken {
            k: self,
            tcb: self.tcbs[caller],
            cpu,
        };
        let target = place_reply_wake(&view, exclude, hint);
        if hint == WakeHint::Sync && target.link == WakeLink::Front
        {
            self.schedule(cpu, Requeue::IfRunnable, Some(caller));
            return;
        }
        self.wake_at(caller, target, cpu);
        if parked
        {
            self.schedule(cpu, Requeue::IfRunnable, None);
        }
        else if hint == WakeHint::WakerRuns
            && target.cpu == cpu
            && target.link == WakeLink::Tail
            && !run_queue::outranks(server_level, caller_level)
        {
            self.schedule(cpu, Requeue::Always, None);
        }
    }

    fn block(&mut self, t: Tid, place: Place)
    {
        // SAFETY: a live test TCB.
        unsafe { (*self.tcbs[t]).state = ThreadState::Blocked };
        self.places[t] = place;
    }

    // ── The events ────────────────────────────────────────────────────────

    pub fn apply(&mut self, e: Event)
    {
        self.placed.clear();
        match e
        {
            Event::Tick(cpu) => self.tick(cpu, Mode::User),
            Event::KernelTick(cpu) => self.tick(cpu, Mode::Kernel),
            Event::Return(cpu) => self.returns(cpu),
            Event::Dispatch(cpu) | Event::Yield(cpu) =>
            {
                self.schedule(cpu, Requeue::Always, None);
            }
            Event::Deferred(cpu, amid) => self.deferred(cpu, amid),
            Event::Block(cpu) =>
            {
                let t = self.running(cpu);
                self.block(t, Place::Waits);
                self.schedule(cpu, Requeue::IfRunnable, None);
            }
            Event::Wake(t, cpu) =>
            {
                // SAFETY: a live test TCB.
                let pin = unsafe { (*self.tcbs[t]).cpu_affinity };
                let cpu = if pin == AFFINITY_ANY
                {
                    cpu
                }
                else
                {
                    pin as usize
                };
                self.wake_at(t, WakeTarget::tail(cpu), 0);
            }
            Event::Call(cpu, server) => self.call(cpu, server),
            Event::CallUnsaved(cpu, server) => self.call_unsaved(cpu, server),
            Event::CallAtSet(cpu, server) =>
            {
                self.queue_call(self.running(cpu), server);
                self.wake_called(cpu, server);
            }
            Event::Receive(cpu) =>
            {
                let server = self.running(cpu);
                // The receive's entry ends a call never replied to.
                if let Some(caller) = self.binding(server)
                {
                    self.bind(server, None);
                    // SAFETY: both are live test TCBs.
                    unsafe { turn::reclaim_turn(self.tcbs[server], self.tcbs[caller]) };
                    self.wake(caller);
                }
                if self.receive(server) == After::Parks
                {
                    self.schedule(cpu, Requeue::IfRunnable, None);
                }
            }
            Event::TryReceive(cpu) =>
            {
                let server = self.running(cpu);
                // SAFETY: the running thread, a live test TCB.
                unsafe { turn::keep_own_turn(self.tcbs[server]) };
                if let Some(caller) = self.senders[server].pop_front()
                {
                    // SAFETY: both are live test TCBs.
                    let displaced =
                        unsafe { turn::rebind_reply(self.tcbs[server], self.tcbs[caller]) };
                    self.places[caller] = Place::Called(server);
                    if let Some(old) = self.id(displaced)
                    {
                        self.wake(old);
                    }
                }
            }
            Event::Reply(cpu) => self.reply_and_run(cpu),
            Event::ReplyReceive(cpu) =>
            {
                let server = self.running(cpu);
                let (caller, returned) = self.reply(server);
                let after = self.receive(server);
                self.wake_replied(cpu, caller, returned, after);
            }
            Event::Cancel(caller, amid) => self.cancel(caller, amid),
            Event::Pull(src, dst) => self.pull(src, dst),
            Event::Level(t, level) => self.set_level(t, level),
            Event::Exit(t) => self.exit(t),
        }
    }

    /// `timer_tick`, and the return to user mode of a tick taken there.
    fn tick(&mut self, cpu: usize, mode: Mode)
    {
        let user = mode == Mode::User;
        let sched = &self.scheds[cpu];
        // SAFETY: the CPU's running thread, a live test TCB.
        match unsafe { fair::tick(sched, sched.current()) }
        {
            fair::Ticked::Idle => panic!("a tick of an idle CPU"),
            fair::Ticked::Expired if user => self.schedule(cpu, Requeue::Always, None),
            fair::Ticked::Expired =>
            {
                sched.owe_expired_slice();
            }
            fair::Ticked::RunsOn if user => self.returns(cpu),
            fair::Ticked::RunsOn => (),
        }
    }

    /// `preempt_if_outranked`.
    fn returns(&mut self, cpu: usize)
    {
        let sched = &self.scheds[cpu];
        let current = sched.current();
        if core::mem::take(&mut self.stale[cpu])
        {
            // SAFETY: the CPU's running thread, a live test TCB.
            unsafe { fair::apply_level(sched, current) };
        }
        let requeue = fair::return_requeue(sched, current)
            .or_else(|| sched.outranked().then_some(Requeue::Preempted));
        if let Some(requeue) = requeue
        {
            self.schedule(cpu, requeue, None);
        }
    }

    /// `endpoint_reply`.
    fn reply_and_run(&mut self, cpu: usize)
    {
        let (caller, returned) = self.reply(self.running(cpu));
        self.wake_replied(cpu, caller, returned, After::RunsOn);
    }

    /// The deferred arm of `schedule()`: the selected thread's registers are
    /// not saved, so the CPU hands it back and idles. The CPU's lock is free
    /// between the claim and the hand-back, where a reply on another CPU links
    /// and a priority change finds the thread `current`.
    fn deferred(&mut self, cpu: usize, amid: Meanwhile)
    {
        let sched = &self.scheds[cpu];
        // SAFETY: the test's queues link live TCBs.
        let next =
            unsafe { fair::select_next::<false>(sched, core::ptr::null_mut(), IDLE_PRIORITY) };
        fair::name_running(sched, next);
        match amid
        {
            Meanwhile::Nothing => (),
            Meanwhile::Reply(other) => self.reply_and_run(other),
            Meanwhile::Level(level) =>
            {
                // SAFETY: a live test TCB, claimed on this CPU, where it resides.
                let change = unsafe { fair::change_level(sched, next, level) };
                assert_eq!(change, LevelChange::AtReturn);
                self.stale[cpu] = true;
            }
        }
        let sched = &self.scheds[cpu];
        // SAFETY: a live test TCB.
        let level = unsafe { (*next).priority.load(Ordering::Relaxed) };
        // SAFETY: next is the CPU's claimed current thread, linked nowhere.
        assert!(unsafe { sched.enqueue_handed_back(next, level) });
        fair::name_running(sched, sched.idle());
        sched.set_current_level(IDLE_PRIORITY);
    }

    /// `endpoint_call` and the wake of a bound server.
    fn call(&mut self, cpu: usize, server: Tid)
    {
        let caller = self.running(cpu);
        if self.places[server] != Place::Receives
        {
            self.queue_call(caller, server);
            self.schedule(cpu, Requeue::IfRunnable, None);
            return;
        }
        self.bind_parked(caller, server);
        self.wake_called(cpu, server);
    }

    /// The queueing of the running `caller` in `endpoint_call`.
    fn queue_call(&mut self, caller: Tid, server: Tid)
    {
        // SAFETY: a CPU's running thread, a live test TCB.
        unsafe { turn::lend_turn_out(self.tcbs[caller]) };
        self.senders[server].push_back(caller);
        self.block(caller, Place::Sends(server));
    }

    /// `wake_called_passing`, of the server a call bound or of the thread at the
    /// set that it queued for, and the caller's `schedule()`.
    fn wake_called(&mut self, cpu: usize, server: Tid)
    {
        let view = Woken {
            k: self,
            tcb: self.tcbs[server],
            cpu,
        };
        let target = place_wake(&view, None, WakeHint::Sync);
        if target.link == WakeLink::Front
        {
            self.schedule(cpu, Requeue::IfRunnable, Some(server));
            return;
        }
        self.wake_at(server, target, cpu);
        self.schedule(cpu, Requeue::IfRunnable, None);
    }

    /// The bind of the parked `server` in `endpoint_call`.
    fn bind_parked(&mut self, caller: Tid, server: Tid)
    {
        // SAFETY: both are live test TCBs.
        unsafe { turn::lend_and_take_turn(self.tcbs[server], self.tcbs[caller]) };
        self.bind(server, Some(caller));
        self.block(caller, Place::Called(server));
    }

    /// The call of a parked server whose direct switch `flip_passed` defers:
    /// the server's registers are not saved, so the CPU hands it back and idles.
    fn call_unsaved(&mut self, cpu: usize, server: Tid)
    {
        self.bind_parked(self.running(cpu), server);
        let (sched, passed) = (&self.scheds[cpu], self.tcbs[server]);
        // SAFETY: the test's queues link live TCBs, and the passed one none.
        let next = unsafe { fair::select_next::<true>(sched, passed, self.level(server)) };
        assert!(core::ptr::eq(next, passed), "the direct switch takes it");
        fair::name_running(sched, passed);
        // SAFETY: passed is the CPU's claimed current thread, linked nowhere.
        assert!(unsafe { sched.enqueue_handed_back(passed, self.level(server)) });
        self.linked(server, cpu);
        let sched = &self.scheds[cpu];
        fair::name_running(sched, sched.idle());
        sched.set_current_level(IDLE_PRIORITY);
    }

    /// The claim of a reply and the turn's move back.
    fn reply(&mut self, server: Tid) -> (Tid, Returned)
    {
        let caller = self.binding(server).expect("a reply needs a caller");
        self.bind(server, None);
        // SAFETY: both are live test TCBs.
        let returned = unsafe { turn::return_turn(self.tcbs[server], self.tcbs[caller]) };
        (caller, returned)
    }

    /// The running `server` binds the next caller, or parks.
    fn receive(&mut self, server: Tid) -> After
    {
        // SAFETY: the running thread, a live test TCB.
        unsafe { turn::keep_own_turn(self.tcbs[server]) };
        let Some(caller) = self.senders[server].pop_front()
        else
        {
            self.block(server, Place::Receives);
            return After::Parks;
        };
        // SAFETY: both are live test TCBs.
        let displaced = unsafe { turn::rebind_reply(self.tcbs[server], self.tcbs[caller]) };
        assert!(displaced.is_null(), "a receive released the last caller");
        self.places[caller] = Place::Called(server);
        After::RunsOn
    }

    /// The end of the caller's wait from outside (`sched::abandon_wait`), with
    /// another CPU's step inside `endpoint::take_caller_back`.
    fn cancel(&mut self, caller: Tid, amid: Amid)
    {
        if let Place::Sends(server) = self.places[caller]
        {
            self.senders[server].retain(|&t| t != caller);
            self.wake(caller);
            return;
        }
        let Place::Called(server) = self.places[caller]
        else
        {
            unreachable!("the event needs a call")
        };
        let (s, c) = (self.tcbs[server], self.tcbs[caller]);
        let mut replied = None;
        // SAFETY: both are live test TCBs; the server is freed only after the
        // claim.
        unsafe {
            turn::claim_as_caller_with(s, c, |point| match (point, amid, self.places[server])
            {
                (ClaimPoint::HandedBack, Amid::Tick, Place::Runs(cpu)) =>
                {
                    self.tick(cpu, Mode::Kernel);
                }
                (ClaimPoint::HandedBack, Amid::Reply, Place::Runs(cpu)) =>
                {
                    replied = Some((cpu, self.reply(server).1));
                }
                (ClaimPoint::Claimed, Amid::Exit, _) => self.exit(server),
                _ => (),
            })
        };
        match replied
        {
            Some((cpu, returned)) => self.wake_replied(cpu, caller, returned, After::RunsOn),
            None => self.wake(caller),
        }
    }

    /// `pull_under_cpu_locks` and `relocate_ready_thread`.
    fn pull(&mut self, src: usize, dst: usize)
    {
        let puller = if self.scheds[dst].has_no_work()
        {
            Puller::Idle
        }
        else
        {
            Puller::Busy
        };
        let (from, to) = (&self.scheds[src], &self.scheds[dst]);
        let unpinned = |t: Tcb| {
            // SAFETY: a thread linked on the test's queues, a live test TCB.
            unsafe { (*t).cpu_affinity == AFFINITY_ANY }
        };
        // SAFETY: the test's queues link live TCBs.
        let found = unsafe { from.find_runnable(u32::MAX, puller, unpinned) };
        let (tcb, level) = found.expect("the pull is enabled");
        // SAFETY: tcb is linked on from at level.
        let link = unsafe { fair::pull_link(from, tcb, level) };
        // SAFETY: as above.
        assert!(unsafe { from.remove_from_queue(tcb, level) });
        // SAFETY: a live test TCB, unlinked above.
        assert!(unsafe { fair::link_pulled(to, tcb, level, link) });
        let t = self.id(tcb).expect("a test thread");
        self.linked(t, dst);
    }

    /// `sched::set_priority`.
    fn set_level(&mut self, t: Tid, level: u8)
    {
        let tcb = self.tcbs[t];
        // SAFETY: a live test TCB.
        let cpu = unsafe { (*tcb).resident_cpu } as usize;
        // SAFETY: as above; a parked thread resides where it last ran.
        let change = unsafe { fair::change_level(&self.scheds[cpu], tcb, level) };
        match (self.places[t], change)
        {
            (Place::Runs(_), LevelChange::AtReturn) => self.stale[cpu] = true,
            (Place::Queued(_), LevelChange::Queued) => (),
            (Place::Runs(_) | Place::Queued(_), _) | (_, LevelChange::AtReturn) =>
            {
                panic!(
                    "thread {t}, {:?}, changes level as {change:?}",
                    self.places[t]
                )
            }
            (_, change) => assert_eq!(change, LevelChange::Written),
        }
    }

    /// `stop_thread` and `free_thread`: `t` leaves its queue or CPU, ends its call, and
    /// releases the caller it owes a reply; then its memory is gone.
    fn exit(&mut self, t: Tid)
    {
        let tcb = self.tcbs[t];
        let was = self.places[t];
        match was
        {
            Place::Sends(server) => self.senders[server].retain(|&s| s != t),
            Place::Called(server) =>
            {
                // SAFETY: both are live test TCBs, the binding naming them.
                assert!(unsafe { turn::claim_as_caller(self.tcbs[server], tcb) });
            }
            Place::Queued(cpu) =>
            {
                // SAFETY: the thread is linked there at its level.
                assert!(unsafe { self.scheds[cpu].remove_from_queue(tcb, self.level(t)) });
            }
            Place::Runs(_) | Place::Waits | Place::Receives | Place::Gone => (),
        }
        // SAFETY: a live test TCB.
        unsafe { (*tcb).state = ThreadState::Exited };
        if let Place::Runs(cpu) = was
        {
            self.schedule(cpu, Requeue::IfRunnable, None);
        }
        if let Some(caller) = self.binding(t)
        {
            self.bind(t, None);
            // SAFETY: both are live test TCBs.
            unsafe { turn::reclaim_turn(tcb, self.tcbs[caller]) };
            self.wake(caller);
        }
        self.places[t] = Place::Gone;
        // The word a hand-back tests, as the slab's next owner would leave it.
        // SAFETY: a test TCB, whose memory outlives the test.
        unsafe { (*tcb).magic = 0 };
    }
}

impl Drop for Kernel
{
    fn drop(&mut self)
    {
        for &tcb in self.tcbs.iter().chain(&self.idle)
        {
            // SAFETY: each came from Box::into_raw in `tcb`, and nothing reads
            // it after the queues that link it, which go with this value.
            drop(unsafe { Box::from_raw(tcb) });
        }
    }
}

/// A thread control block of the test's.
fn tcb(id: u32, level: u8, pin: Option<usize>, slice: u32, state: ThreadState) -> Tcb
{
    // SAFETY: every field of a TCB is valid when zeroed.
    let mut tcb: ThreadControlBlock = unsafe { core::mem::zeroed() };
    tcb.magic = TCB_MAGIC;
    tcb.thread_id = id;
    tcb.priority = core::sync::atomic::AtomicU8::new(level);
    tcb.slice_remaining = slice;
    tcb.state = state;
    tcb.queued_on.store(-1, Ordering::Relaxed);
    tcb.context_saved.store(1, Ordering::Relaxed);
    tcb.cpu_affinity = pin.map_or(AFFINITY_ANY, |cpu| u32::try_from(cpu).expect("a few CPUs"));
    Box::into_raw(Box::new(tcb))
}
