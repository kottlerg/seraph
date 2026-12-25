// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/fair_model/mod.rs

//! The fair class as one model: its states, its events, its guarantees
//! (core/kernel/docs/scheduler.md § The Fair Class as One Model).
//!
//! [`Model`] holds the class as plain values and applies each event by the
//! rule as the document states it. [`Kernel`](twin::Kernel) applies the same
//! event to real run queues and thread control blocks through the steps the
//! kernel's own paths call (`sched::fair`, `sched::turn`, the placement and the
//! requeue of `sched`), and the tests compare the two whole after every event,
//! so a change to either side alone fails here. The guarantees are checked on
//! the model as it runs ([`Model::broken`]).
//!
//! [`Rule`] turns off one mechanism at a time, which gives the class as it
//! stood before a defect was fixed: each such rule breaks a guarantee under a
//! sequence the present rule keeps it under.

mod tests;
mod twin;

use std::collections::VecDeque;

use super::{WakeHint, WakeLink, is_fair_level, quantum_ticks};

/// A thread, by its index.
pub type Tid = usize;

/// The mechanisms of the class, each of which one of its guarantees rests on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Rule
{
    /// A pull keeps a passed thread's pass.
    pub pull_keeps_pass: bool,
    /// A tail thread that has waited one turn of the queue runs before the
    /// passes.
    pub due_point: bool,
    /// A claimant on the caller's side hands the turn back before its claim.
    pub hand_back_first: bool,
}

/// The class as it stands.
pub const PRESENT: Rule = Rule {
    pull_keeps_pass: true,
    due_point: true,
    hand_back_first: true,
};

/// What a thread runs on before its own slice.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Turn
{
    /// The caller whose turn it is, `None` for the thread's own.
    pub owner: Option<Tid>,
    /// Its ticks.
    pub ticks: u64,
    /// The caller took its turn back with no tick left in it, before its
    /// binding was claimed.
    pub spent: bool,
}

impl Turn
{
    /// Whether it is a caller's turn with a tick left.
    fn callers(self) -> bool
    {
        self.owner.is_some() && self.ticks > 0
    }
}

/// How a reply found its caller's turn.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Found
{
    NotHeld,
    InTime,
    RanOut,
}

/// Where a thread is.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Place
{
    /// Running on a CPU.
    Runs(usize),
    /// Queued on a CPU.
    Queued(usize),
    /// Blocked on something no fair thread owes it.
    Waits,
    /// Parked in a receive on its own endpoint.
    Receives,
    /// Queued as a sender on a server's endpoint.
    Sends(Tid),
    /// Bound to a server that owes it a reply.
    Called(Tid),
    /// Exited.
    Gone,
}

impl Place
{
    fn runs_on(self) -> Option<usize>
    {
        if let Self::Runs(cpu) = self
        {
            Some(cpu)
        }
        else
        {
            None
        }
    }
}

/// A thread. Every thread has one endpoint, on which it can receive.
#[derive(Clone, Debug)]
pub struct Thread
{
    pub level: u8,
    /// The CPU a hard affinity names.
    pub pin: Option<usize>,
    pub slice: u32,
    pub turn: Turn,
    pub place: Place,
    /// The caller it owes a reply.
    pub binding: Option<Tid>,
    /// The callers queued on its endpoint.
    pub senders: VecDeque<Tid>,
}

/// A CPU: its fair queue, its real-time queues, and what it runs.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is one fact of the running thread, and all their combinations occur"
)]
#[derive(Clone, Debug, Default)]
pub struct Cpu
{
    /// The fair clock: ticks of fair work here.
    pub clock: u64,
    /// The front segment, the passes among it, first to run first.
    pub front: VecDeque<Tid>,
    /// The tail, first to run first, each with the clock past which it is due.
    pub tail: VecDeque<(Tid, u64)>,
    /// The queued RT threads, first to run first.
    pub rt: Vec<Tid>,
    pub runs: Option<Tid>,
    /// The level recorded for the running thread.
    pub level: u8,
    /// The running thread's level changed since it was recorded.
    pub stale: bool,
    /// The running thread was taken from the tail.
    pub from_tail: bool,
    /// The running thread is asked to leave for the front segment.
    pub displaced: bool,
    /// The running thread owes the CPU an expired slice.
    pub owes: bool,
}

/// An event of the class, on a machine of a few CPUs and threads.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Event
{
    /// A tick taken in user mode, and the return to user mode after it.
    Tick(usize),
    /// A tick taken with preemption disabled.
    KernelTick(usize),
    /// The running thread's return to user mode.
    Return(usize),
    /// An idle CPU takes a thread from its queue.
    Dispatch(usize),
    /// An idle CPU takes a thread whose registers another CPU still saves, and
    /// hands it back.
    Deferred(usize),
    /// The running thread blocks outside IPC.
    Block(usize),
    /// The running thread yields.
    Yield(usize),
    /// A blocked thread is woken with no hint, placed on the CPU where its
    /// affinity does not name another.
    Wake(Tid, usize),
    /// The running thread calls a server.
    Call(usize, Tid),
    /// The running thread receives on its endpoint.
    Receive(usize),
    /// The running thread receives without parking: with a caller queued it
    /// binds that one, over a caller still unanswered, whose call ends.
    TryReceive(usize),
    /// The running thread replies and runs on.
    Reply(usize),
    /// The running thread replies and receives.
    ReplyReceive(usize),
    /// A caller's call ends unanswered from the caller's side, another CPU's
    /// step falling inside the claim.
    Cancel(Tid, Amid),
    /// The second CPU pulls a thread from the first.
    Pull(usize, usize),
    /// A thread's level changes.
    Level(Tid, u8),
    /// A thread exits.
    Exit(Tid),
}

/// The step another CPU makes inside a [`Event::Cancel`]'s claim.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Amid
{
    Nothing,
    /// The server, running, takes a tick before the claim.
    Tick,
    /// The server, running, replies before the claim.
    Reply,
    /// The server exits and is freed once the claim is made.
    Exit,
}

/// The mode a tick finds its CPU in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode
{
    User,
    /// In the kernel with preemption disabled.
    Kernel,
}

/// What a server does once its receive, if any, is made.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum After
{
    Parks,
    RunsOn,
}

/// Who moves a caller's turn back.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum By
{
    Reply,
    /// A claimant that ends the call unanswered.
    Claimant,
}

/// Whose wake asks for a pass.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Waker
{
    Caller,
    Server,
}

/// An end of a queue.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum End
{
    First,
    Last,
}

/// How a CPU leaves the thread it runs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Leaves
{
    /// To the tail.
    Tail,
    /// To the end of the front segment.
    Segment,
    /// To the head.
    Head,
    /// Off the queue.
    Blocked,
}

/// What a tail thread was promised at its link.
#[derive(Clone, Copy, Debug)]
struct Promise
{
    /// The fair clock at the link.
    since: u64,
    /// The threads lowered into the class as they ran since, each of which a
    /// due tail displaces only at its first tick there.
    lowered: u64,
    /// The turn of the queue it was linked behind.
    turn: u64,
    /// Whether a thread ran, or was linked to run, ahead of it for longer than
    /// the quantum that turn counts it at: a passed one, one on a caller's
    /// turn, or one whose level was raised, or lowered into the class, as it
    /// ran.
    outrun: bool,
}

/// What a passed thread was promised at its link, or where a pull took it.
#[derive(Clone, Debug)]
struct Pass
{
    /// The threads that may run before it (the one running, those ahead of it
    /// in the segment, and those at the tail, which may fall due), each with the
    /// ticks it may still take on its own slice or turn.
    before: Vec<(Tid, u64)>,
    /// Whether one of them ran a tick on a caller's turn since. No thread
    /// queued counted that tick, so one linked at the tail behind the passed
    /// thread can then fall due before it runs.
    run_on: bool,
}

/// A due turn of a tail thread: one a dispatch gave it before the front
/// segment.
#[derive(Clone, Copy, Debug)]
struct DueTurn
{
    cpu: usize,
    /// The fair clock at the dispatch.
    at: u64,
    /// The least turn of the queue a tail link was given there since.
    least: u64,
}

/// The class. The fields below `threads` are the guarantees' bookkeeping, not
/// state of the class.
#[derive(Clone, Debug)]
pub struct Model
{
    pub rule: Rule,
    pub cpus: Vec<Cpu>,
    pub threads: Vec<Thread>,
    promises: Vec<Option<Promise>>,
    passes: Vec<Option<Pass>>,
    /// The first guarantee an event broke.
    pub broken: Option<String>,
    /// How often a dispatch took a due tail thread before the segment, by CPU.
    pub due_turns: Vec<u64>,
    /// Each thread's last such turn.
    due_turn: Vec<Option<DueTurn>>,
    /// The ticks the present event may have made.
    made: u64,
}

/// Chooses the CPU of a wake at a tail, which the class leaves to the load.
pub type PlaceTail<'a> = &'a mut dyn FnMut(Tid) -> usize;

impl Model
{
    pub fn new(rule: Rule, cpus: usize, threads: &[(u8, Option<usize>)]) -> Self
    {
        Self {
            rule,
            cpus: vec![Cpu::default(); cpus],
            threads: threads
                .iter()
                .map(|&(level, pin)| Thread {
                    level,
                    pin,
                    slice: quantum_ticks(level),
                    turn: Turn::default(),
                    place: Place::Waits,
                    binding: None,
                    senders: VecDeque::new(),
                })
                .collect(),
            promises: vec![None; threads.len()],
            passes: vec![None; threads.len()],
            broken: None,
            due_turns: vec![0; cpus],
            due_turn: vec![None; threads.len()],
            made: 0,
        }
    }

    fn fair(&self, t: Tid) -> bool
    {
        is_fair_level(self.threads[t].level)
    }

    fn breaks(&mut self, what: String)
    {
        self.broken.get_or_insert(what);
    }

    /// The thread running on `cpu`; every event that names one is enabled only
    /// when one runs.
    fn runner(&self, cpu: usize) -> Tid
    {
        self.cpus[cpu]
            .runs
            .expect("the event needs a running thread")
    }

    // ── The queue ─────────────────────────────────────────────────────────

    /// One turn of `cpu`'s fair queue as a thread linked at its tail finds it:
    /// the quanta of the threads queued there and of another fair thread that
    /// runs.
    fn queue_turn(&self, cpu: usize, t: Tid) -> u64
    {
        let c = &self.cpus[cpu];
        let queued: u64 = c
            .front
            .iter()
            .chain(c.tail.iter().map(|(t, _)| t))
            .map(|&q| u64::from(self.threads[q].level))
            .sum();
        let running = c.runs.is_some_and(|r| r != t) && is_fair_level(c.level);
        queued + if running { u64::from(c.level) } else { 0 }
    }

    /// Link `t` at the tail of its queue on `cpu`. A fair thread is due one
    /// turn of the queue from now, and so is every thread ahead of it that was
    /// due later.
    fn link_tail(&mut self, t: Tid, cpu: usize)
    {
        self.threads[t].place = Place::Queued(cpu);
        self.passes[t] = None;
        if !self.fair(t)
        {
            self.link_rt(t, cpu, End::Last);
            return;
        }
        let turn = self.queue_turn(cpu, t);
        let c = &mut self.cpus[cpu];
        let due = c.clock + turn;
        for ahead in &mut c.tail
        {
            ahead.1 = ahead.1.min(due);
        }
        c.tail.push_back((t, due));
        for last in self.due_turn.iter_mut().flatten().filter(|d| d.cpu == cpu)
        {
            last.least = last.least.min(turn);
        }
        self.promises[t] = Some(Promise {
            since: c.clock,
            lowered: 0,
            turn,
            outrun: false,
        });
    }

    fn link_rt(&mut self, t: Tid, cpu: usize, end: End)
    {
        let level = self.threads[t].level;
        let at = self.cpus[cpu]
            .rt
            .iter()
            .position(|&q| {
                let other = self.threads[q].level;
                other < level || (end == End::First && other == level)
            })
            .unwrap_or(self.cpus[cpu].rt.len());
        self.cpus[cpu].rt.insert(at, t);
        self.promises[t] = None;
        self.passes[t] = None;
    }

    /// Link `t` in `cpu`'s front segment, at its head or its end.
    fn link_segment(&mut self, t: Tid, cpu: usize, end: End)
    {
        self.threads[t].place = Place::Queued(cpu);
        self.promises[t] = None;
        self.passes[t] = None;
        let c = &mut self.cpus[cpu];
        match end
        {
            End::First => c.front.push_front(t),
            End::Last => c.front.push_back(t),
        }
    }

    /// What may run before a thread passed on `cpu` now.
    fn promise(&self, cpu: usize) -> Pass
    {
        let c = &self.cpus[cpu];
        let queued = c.front.iter().chain(c.tail.iter().map(|(t, _)| t));
        Pass {
            before: c
                .runs
                .iter()
                .chain(queued)
                .map(|&t| (t, u64::from(quantum_ticks(self.threads[t].level))))
                .collect(),
            run_on: false,
        }
    }

    /// The promises of the passed threads queued on `cpu`.
    fn promised_on(&mut self, cpu: usize) -> impl Iterator<Item = &mut Pass>
    {
        self.passes
            .iter_mut()
            .zip(&self.threads)
            .filter(move |(_, thread)| thread.place == Place::Queued(cpu))
            .filter_map(|(pass, _)| pass.as_mut())
    }

    /// Link the passed `t` at the end of `cpu`'s front segment.
    fn pass(&mut self, t: Tid, cpu: usize)
    {
        let promised = self.promise(cpu);
        self.outrun(cpu);
        self.link_segment(t, cpu, End::Last);
        self.passes[t] = Some(promised);
    }

    /// The threads at `cpu`'s tail wait for more than the turn of the queue
    /// each was linked behind.
    fn outrun(&mut self, cpu: usize)
    {
        for (q, _) in &self.cpus[cpu].tail
        {
            if let Some(promise) = &mut self.promises[*q]
            {
                promise.outrun = true;
            }
        }
    }

    /// Take `t` off `cpu`'s queue.
    fn unlink(&mut self, t: Tid, cpu: usize)
    {
        let c = &mut self.cpus[cpu];
        c.rt.retain(|&q| q != t);
        c.front.retain(|&q| q != t);
        c.tail.retain(|&(q, _)| q != t);
        self.promises[t] = None;
        self.passes[t] = None;
    }

    /// Whether a thread at `cpu`'s tail has waited out its turn of the queue.
    fn tail_due(&self, cpu: usize) -> bool
    {
        let c = &self.cpus[cpu];
        self.rule.due_point && c.tail.front().is_some_and(|&(_, due)| c.clock > due)
    }

    /// The thread `cpu` runs next: an RT thread, else a due tail, else the
    /// front segment, else the tail. Records its level.
    fn select(&mut self, cpu: usize)
    {
        let due = self.tail_due(cpu);
        let c = &mut self.cpus[cpu];
        let segment = !c.front.is_empty();
        let tail = c.rt.is_empty() && (due || !segment);
        let taken = if !c.rt.is_empty()
        {
            Some(c.rt.remove(0))
        }
        else if tail
        {
            c.tail.pop_front().map(|(t, _)| t)
        }
        else
        {
            c.front.pop_front()
        };
        c.runs = taken;
        c.level = taken.map_or(0, |t| self.threads[t].level);
        c.from_tail = tail && taken.is_some();
        c.stale = false;
        c.displaced = false;
        c.owes = false;
        let Some(t) = taken
        else
        {
            return;
        };
        self.threads[t].place = Place::Runs(cpu);
        self.promises[t] = None;
        self.passes[t] = None;
        if tail && due && segment
        {
            self.takes_due_turn(t, cpu);
        }
        else if tail && !due
        {
            self.passes_none(t, cpu);
        }
    }

    /// `cpu` leaves the thread it runs, links a thread that one passed to, and
    /// selects.
    fn switch(&mut self, cpu: usize, leaves: Leaves, passed: Option<Tid>)
    {
        if let Some(t) = self.cpus[cpu].runs
        {
            match leaves
            {
                Leaves::Tail => self.link_tail(t, cpu),
                Leaves::Head | Leaves::Segment if !self.fair(t) =>
                {
                    self.threads[t].place = Place::Queued(cpu);
                    self.link_rt(t, cpu, End::First);
                }
                Leaves::Head => self.link_segment(t, cpu, End::First),
                Leaves::Segment => self.link_segment(t, cpu, End::Last),
                Leaves::Blocked => (),
            }
        }
        if let Some(t) = passed
        {
            self.pass(t, cpu);
        }
        self.select(cpu);
    }

    // ── The turn ──────────────────────────────────────────────────────────

    /// The longest turn of its own a thread holds at `level`.
    fn cut(turn: Turn, level: u8) -> Turn
    {
        let ticks = if !is_fair_level(level)
        {
            0
        }
        else if turn.owner.is_none()
        {
            turn.ticks.min(u64::from(quantum_ticks(level)))
        }
        else
        {
            turn.ticks
        };
        Turn { ticks, ..turn }
    }

    /// A wake at the tail starts a turn, unless the thread runs on a caller's.
    fn start_turn(&mut self, t: Tid)
    {
        let level = self.threads[t].level;
        if is_fair_level(level) && self.threads[t].turn.owner.is_none()
        {
            self.threads[t].turn.ticks = u64::from(quantum_ticks(level));
            self.made += u64::from(quantum_ticks(level));
        }
    }

    /// A caller's slice becomes the turn it lends, the slice left one tick.
    fn lend(&mut self, caller: Tid)
    {
        if !self.fair(caller)
        {
            return;
        }
        let c = &mut self.threads[caller];
        c.turn = Self::cut(c.turn, c.level);
        if c.turn == Turn::default()
        {
            c.turn.ticks = u64::from(c.slice);
            c.slice = 1;
            self.made += 1;
        }
    }

    /// The caller's turn moves to the server that serves it.
    fn take(&mut self, server: Tid, caller: Tid)
    {
        if self.fair(server) && self.fair(caller)
        {
            // A turn it takes while it runs is one the tail behind it did not
            // count.
            if let Some(cpu) = self.threads[server].place.runs_on()
            {
                self.outrun(cpu);
            }
            let ticks = std::mem::take(&mut self.threads[caller].turn.ticks);
            self.threads[server].turn = Turn {
                owner: Some(caller),
                ticks,
                spent: false,
            };
        }
        else if self.threads[server].turn.spent
        {
            self.threads[server].turn = Turn::default();
        }
    }

    /// What is left of a receiving `server`'s own turn is its slice again.
    fn keep_own_turn(&mut self, server: Tid)
    {
        let server = &mut self.threads[server];
        if server.turn.owner.is_none() && server.turn.ticks > 0
        {
            let own = std::mem::take(&mut server.turn.ticks);
            server.slice = u32::try_from(own).expect("a turn is a quantum at most");
        }
    }

    /// The caller's turn moves back: by a reply, which finds a spent one, or by
    /// a claimant that ends the call, which leaves one that ran out spent.
    fn give_back(&mut self, server: Tid, caller: Tid, by: By) -> Found
    {
        if self.threads[server].place == Place::Gone
        {
            self.breaks(format!("the hand-back touched the freed server {server}"));
            return Found::NotHeld;
        }
        let held = self.threads[server].turn;
        if held.owner != Some(caller) || (held.spent && by == By::Claimant)
        {
            return Found::NotHeld;
        }
        self.threads[server].turn = Turn::default();
        if held.ticks == 0
        {
            if by == By::Claimant
            {
                self.threads[server].turn = Turn {
                    spent: true,
                    ..held
                };
            }
            return Found::RanOut;
        }
        let to = &mut self.threads[caller].turn;
        if !to.spent
        {
            to.ticks += held.ticks;
        }
        Found::InTime
    }

    // ── The wakes ─────────────────────────────────────────────────────────

    /// Wake `t` with no pass.
    fn wake(&mut self, t: Tid, place: PlaceTail<'_>) -> usize
    {
        let cpu = self.threads[t].pin.unwrap_or_else(|| place(t));
        self.link_tail(t, cpu);
        self.start_turn(t);
        cpu
    }

    /// The link of a wake by `waker`, running on `cpu` at the level it has: a
    /// fair thread the waker does not leave behind is passed, on the waker's
    /// CPU, or home by a reply.
    fn wake_link(&self, t: Tid, cpu: usize, hint: WakeHint, waker: Waker) -> WakeLink
    {
        if hint == WakeHint::None || !self.fair(t)
        {
            return WakeLink::Tail;
        }
        match self.threads[t].pin
        {
            Some(home) if home != cpu && waker == Waker::Server => WakeLink::Home,
            Some(home) if home != cpu => WakeLink::Tail,
            _ => WakeLink::Front,
        }
    }

    /// Pass `t` on `cpu`, another than its waker's, and ask the thread running
    /// there to leave.
    fn pass_home(&mut self, t: Tid, cpu: usize)
    {
        self.pass(t, cpu);
        self.cpus[cpu].displaced = self.cpus[cpu].runs.is_some();
    }

    /// Wake `caller` by its server's reply, the server running on `cpu` and
    /// blocked by its receive when it `Parks`. Then the server's switch, when it
    /// parks or yields.
    fn wake_replied(
        &mut self,
        cpu: usize,
        caller: Tid,
        found: Found,
        after: After,
        place: PlaceTail<'_>,
    )
    {
        let hint = match (found, after)
        {
            (Found::RanOut, _) => WakeHint::None,
            (_, After::Parks) => WakeHint::Sync,
            (_, After::RunsOn) => WakeHint::WakerRuns,
        };
        let mut passed = None;
        let mut yields = false;
        match self.wake_link(caller, cpu, hint, Waker::Server)
        {
            WakeLink::Front if after == After::Parks => passed = Some(caller),
            WakeLink::Front => self.pass(caller, cpu),
            WakeLink::Home =>
            {
                let home = self.threads[caller].pin.expect("a home pass goes home");
                self.pass_home(caller, home);
            }
            WakeLink::Tail =>
            {
                let at = self.wake(caller, place);
                let server = self.threads[self.runner(cpu)].level;
                let above = !is_fair_level(server) && server > self.threads[caller].level;
                yields = hint == WakeHint::WakerRuns && at == cpu && !above;
            }
        }
        if after == After::Parks
        {
            self.switch(cpu, Leaves::Blocked, passed);
        }
        else if yields
        {
            self.switch(cpu, Leaves::Tail, None);
        }
    }

    // ── The events ────────────────────────────────────────────────────────

    /// Whether `e` can happen now.
    pub fn enabled(&self, e: Event) -> bool
    {
        let runner = |cpu: usize| self.cpus[cpu].runs;
        let queued = |cpu: usize| {
            let c = &self.cpus[cpu];
            !(c.rt.is_empty() && c.front.is_empty() && c.tail.is_empty())
        };
        match e
        {
            Event::Tick(cpu)
            | Event::KernelTick(cpu)
            | Event::Return(cpu)
            | Event::Block(cpu)
            | Event::Yield(cpu)
            | Event::Receive(cpu)
            | Event::TryReceive(cpu) => runner(cpu).is_some(),
            Event::Dispatch(cpu) | Event::Deferred(cpu) => runner(cpu).is_none() && queued(cpu),
            Event::Wake(t, _) => self.threads[t].place == Place::Waits,
            Event::Call(cpu, server) =>
            {
                runner(cpu).is_some_and(|t| t != server)
                    && self.threads[server].place != Place::Gone
            }
            Event::Reply(cpu) | Event::ReplyReceive(cpu) =>
            {
                runner(cpu).is_some_and(|t| self.threads[t].binding.is_some())
            }
            Event::Cancel(caller, amid) => match (self.threads[caller].place, amid)
            {
                (Place::Sends(_) | Place::Called(_), Amid::Nothing) => true,
                (Place::Called(server), Amid::Tick | Amid::Reply) =>
                {
                    matches!(self.threads[server].place, Place::Runs(_))
                }
                (Place::Called(server), Amid::Exit) =>
                {
                    // A server that is itself a caller ends its own call too,
                    // which Exit covers.
                    matches!(
                        self.threads[server].place,
                        Place::Runs(_) | Place::Queued(_) | Place::Waits
                    )
                }
                _ => false,
            },
            Event::Pull(src, dst) => src != dst && self.pulled(src, dst).is_some(),
            Event::Level(t, level) =>
            {
                self.threads[t].place != Place::Gone && self.threads[t].level != level
            }
            Event::Exit(t) => self.threads[t].place != Place::Gone,
        }
    }

    /// Apply `e`, which is enabled.
    pub fn apply(&mut self, e: Event, place: PlaceTail<'_>)
    {
        let budget = self.budget();
        self.made = 0;
        match e
        {
            Event::Tick(cpu) => self.tick(cpu, Mode::User),
            Event::KernelTick(cpu) => self.tick(cpu, Mode::Kernel),
            Event::Return(cpu) => self.returns(cpu),
            Event::Dispatch(cpu) => self.select(cpu),
            Event::Deferred(cpu) => self.deferred(cpu),
            Event::Block(cpu) =>
            {
                let t = self.runner(cpu);
                self.threads[t].place = Place::Waits;
                self.switch(cpu, Leaves::Blocked, None);
            }
            Event::Yield(cpu) => self.switch(cpu, Leaves::Tail, None),
            Event::Wake(t, cpu) =>
            {
                self.wake(t, &mut |_| cpu);
            }
            Event::Call(cpu, server) => self.call(cpu, server, place),
            Event::Receive(cpu) =>
            {
                let server = self.runner(cpu);
                if let Some(caller) = self.threads[server].binding.take()
                {
                    let _ = self.give_back(server, caller, By::Claimant);
                    self.wake(caller, place);
                }
                if self.receive(server) == After::Parks
                {
                    self.switch(cpu, Leaves::Blocked, None);
                }
            }
            Event::TryReceive(cpu) =>
            {
                let server = self.runner(cpu);
                if self.threads[server].senders.is_empty()
                {
                    self.keep_own_turn(server);
                }
                else
                {
                    let displaced = self.threads[server].binding.take();
                    if let Some(caller) = displaced
                    {
                        let _ = self.give_back(server, caller, By::Claimant);
                    }
                    let _ = self.receive(server);
                    if let Some(caller) = displaced
                    {
                        self.wake(caller, place);
                    }
                }
            }
            Event::Reply(cpu) =>
            {
                let (caller, found) = self.reply(self.runner(cpu));
                self.wake_replied(cpu, caller, found, After::RunsOn, place);
            }
            Event::ReplyReceive(cpu) =>
            {
                let server = self.runner(cpu);
                let (caller, found) = self.reply(server);
                let after = self.receive(server);
                self.wake_replied(cpu, caller, found, after, place);
            }
            Event::Cancel(caller, amid) => self.cancel(caller, amid, place),
            Event::Pull(src, dst) => self.pull(src, dst),
            Event::Level(t, level) => self.set_level(t, level),
            Event::Exit(t) => self.exit(t, place),
        }
        self.check(e, budget);
    }

    /// One tick of the running thread.
    fn tick(&mut self, cpu: usize, mode: Mode)
    {
        let user = mode == Mode::User;
        let expired = self.charge(cpu);
        if user && expired
        {
            self.switch(cpu, Leaves::Tail, None);
        }
        else if user
        {
            self.returns(cpu);
        }
        else if expired
        {
            let c = &self.cpus[cpu];
            let behind = if is_fair_level(c.level)
            {
                !(c.rt.is_empty() && c.front.is_empty() && c.tail.is_empty())
            }
            else
            {
                c.rt.iter().any(|&t| self.threads[t].level >= c.level)
            };
            self.cpus[cpu].owes |= behind;
        }
    }

    /// Charge a tick to the running thread, its turn before its slice, and ask
    /// it to leave when it holds a due tail thread up. Returns whether its slice
    /// expired.
    fn charge(&mut self, cpu: usize) -> bool
    {
        let t = self.runner(cpu);
        let level = self.cpus[cpu].level;
        let quantum = quantum_ticks(level);
        let lent = self.threads[t].turn.callers();
        if lent
        {
            self.outrun(cpu);
        }
        let thread = &mut self.threads[t];
        thread.turn = Self::cut(thread.turn, level);
        let expired = if thread.turn.ticks > 0
        {
            thread.turn.ticks -= 1;
            thread.turn.ticks == 0 && thread.turn.owner.is_none()
        }
        else
        {
            thread.slice = thread.slice.min(quantum) - 1;
            thread.slice == 0
        };
        if expired
        {
            thread.slice = quantum;
            self.made += u64::from(quantum);
        }
        if is_fair_level(level)
        {
            self.cpus[cpu].clock += 1;
            self.waited(cpu);
            self.passes_waited(cpu, t, lent);
            if !expired && self.tail_due(cpu) && (!self.cpus[cpu].from_tail || lent)
            {
                self.cpus[cpu].displaced = true;
            }
        }
        expired
    }

    /// The running thread's return to user mode: it leaves for an expired slice
    /// it owes, for a displacement, or for a thread that outranks it.
    fn returns(&mut self, cpu: usize)
    {
        let t = self.runner(cpu);
        let level = self.threads[t].level;
        self.relevelled(t, cpu);
        let c = &mut self.cpus[cpu];
        if c.stale
        {
            c.from_tail &= level <= c.level;
            c.level = level;
            c.stale = false;
        }
        let outranked =
            c.rt.first()
                .is_some_and(|&q| is_fair_level(c.level) || self.threads[q].level > c.level);
        let displaced = std::mem::take(&mut c.displaced) && is_fair_level(c.level);
        if std::mem::take(&mut c.owes)
        {
            self.switch(cpu, Leaves::Tail, None);
        }
        else if displaced
        {
            self.switch(cpu, Leaves::Segment, None);
        }
        else if outranked
        {
            self.switch(cpu, Leaves::Head, None);
        }
    }

    /// An idle CPU's selection, undone: the thread returns to where it stood.
    fn deferred(&mut self, cpu: usize)
    {
        let promises = self.promises.clone();
        let passes = self.passes.clone();
        let before = self.cpus[cpu].clone();
        let due_turns = (self.due_turns[cpu], self.due_turn.clone());
        self.select(cpu);
        let t = self.runner(cpu);
        let from_tail = self.cpus[cpu].from_tail;
        self.cpus[cpu] = before;
        self.threads[t].place = Place::Queued(cpu);
        self.promises = promises;
        self.passes = passes;
        (self.due_turns[cpu], self.due_turn) = due_turns;
        // A thread that led the tail with no segment before it leads the tail
        // again; one that led the segment, the segment.
        debug_assert!(from_tail || !self.fair(t) || self.cpus[cpu].front.front() == Some(&t));
    }

    /// The running thread's call to `server`: a parked one is passed, on the
    /// caller's turn; else the caller queues with the turn it lends.
    fn call(&mut self, cpu: usize, server: Tid, place: PlaceTail<'_>)
    {
        let caller = self.runner(cpu);
        if self.threads[server].place != Place::Receives
        {
            self.lend(caller);
            self.threads[server].senders.push_back(caller);
            self.threads[caller].place = Place::Sends(server);
            self.switch(cpu, Leaves::Blocked, None);
            return;
        }
        if self.fair(server) && self.fair(caller)
        {
            self.lend(caller);
        }
        self.take(server, caller);
        self.threads[server].binding = Some(caller);
        self.threads[caller].place = Place::Called(server);
        let passed = if self.wake_link(server, cpu, WakeHint::Sync, Waker::Caller)
            == WakeLink::Front
        {
            Some(server)
        }
        else
        {
            self.wake(server, place);
            None
        };
        self.switch(cpu, Leaves::Blocked, passed);
    }

    /// The first half of a reply: the claim and the turn's move back.
    fn reply(&mut self, server: Tid) -> (Tid, Found)
    {
        let caller = self.threads[server]
            .binding
            .take()
            .expect("a reply needs a caller");
        (caller, self.give_back(server, caller, By::Reply))
    }

    /// The running `server` binds the next caller, or parks.
    fn receive(&mut self, server: Tid) -> After
    {
        self.keep_own_turn(server);
        let Some(caller) = self.threads[server].senders.pop_front()
        else
        {
            self.threads[server].place = Place::Receives;
            return After::Parks;
        };
        self.take(server, caller);
        self.threads[server].binding = Some(caller);
        self.threads[caller].place = Place::Called(server);
        After::RunsOn
    }

    /// `caller`'s call ends from its side.
    fn cancel(&mut self, caller: Tid, amid: Amid, place: PlaceTail<'_>)
    {
        if let Place::Sends(server) = self.threads[caller].place
        {
            self.threads[server].senders.retain(|&t| t != caller);
            self.wake(caller, place);
            return;
        }
        let Place::Called(server) = self.threads[caller].place
        else
        {
            unreachable!("the event needs a call")
        };
        if self.rule.hand_back_first
        {
            let _ = self.give_back(server, caller, By::Claimant);
        }
        let running = self.threads[server].place.runs_on();
        let mut replied = None;
        match (amid, running)
        {
            (Amid::Tick, Some(cpu)) => self.tick(cpu, Mode::Kernel),
            (Amid::Reply, Some(cpu)) => replied = Some((cpu, self.reply(server).1)),
            _ => (),
        }
        let won = self.threads[server].binding == Some(caller);
        if won
        {
            self.threads[server].binding = None;
        }
        if amid == Amid::Exit
        {
            self.exit(server, place);
        }
        if won && !self.rule.hand_back_first
        {
            let _ = self.give_back(server, caller, By::Claimant);
        }
        match replied
        {
            Some((cpu, found)) => self.wake_replied(cpu, caller, found, After::RunsOn, place),
            None =>
            {
                self.wake(caller, place);
            }
        }
    }

    /// The thread `dst` takes from `src`, and whether it stands in the segment:
    /// the highest unpinned one. While `src` serves RT work, the whole fair
    /// queue in its order; else the segment, whose threads run here next, only
    /// after the tail and only for an idle CPU.
    fn pulled(&self, src: usize, dst: usize) -> Option<(Tid, bool)>
    {
        let c = &self.cpus[src];
        let free = |t: &Tid| self.threads[*t].pin.is_none();
        if let Some(t) = c.rt.iter().copied().find(free)
        {
            return Some((t, false));
        }
        let front = c.front.iter().copied().find(free).map(|t| (t, true));
        let tail = c
            .tail
            .iter()
            .map(|&(t, _)| t)
            .find(free)
            .map(|t| (t, false));
        if !c.rt.is_empty() || (c.runs.is_some() && !is_fair_level(c.level))
        {
            front.or(tail)
        }
        else if self.cpus[dst].runs.is_none()
        {
            tail.or(front)
        }
        else
        {
            tail
        }
    }

    /// `dst` pulls a thread from `src`, which keeps its pass.
    fn pull(&mut self, src: usize, dst: usize)
    {
        let (t, segment) = self.pulled(src, dst).expect("the pull is enabled");
        self.unlink(t, src);
        let passed = segment || self.threads[t].turn.callers();
        if passed && self.fair(t)
        {
            let promised = self.promise(dst);
            if self.rule.pull_keeps_pass
            {
                self.pass_home(t, dst);
            }
            else
            {
                self.link_tail(t, dst);
            }
            self.passes[t] = Some(promised);
        }
        else
        {
            self.link_tail(t, dst);
        }
    }

    /// The level of `t` changes: a queued thread moves to its queue's tail, a
    /// running one's CPU records it at a return to user mode.
    fn set_level(&mut self, t: Tid, level: u8)
    {
        self.threads[t].level = level;
        match self.threads[t].place
        {
            Place::Queued(cpu) =>
            {
                self.unlink(t, cpu);
                self.link_tail(t, cpu);
            }
            Place::Runs(cpu) => self.cpus[cpu].stale = true,
            Place::Waits | Place::Receives | Place::Sends(_) | Place::Called(_) | Place::Gone => (),
        }
    }

    /// `t` exits: its own call ends, and the caller it owes a reply is woken.
    fn exit(&mut self, t: Tid, place: PlaceTail<'_>)
    {
        let was = self.threads[t].place;
        match was
        {
            Place::Sends(server) => self.threads[server].senders.retain(|&s| s != t),
            Place::Called(server) =>
            {
                let _ = self.give_back(server, t, By::Claimant);
                self.threads[server].binding = None;
            }
            Place::Queued(cpu) => self.unlink(t, cpu),
            Place::Runs(_) | Place::Waits | Place::Receives | Place::Gone => (),
        }
        if let Place::Runs(cpu) = was
        {
            self.switch(cpu, Leaves::Blocked, None);
        }
        if let Some(caller) = self.threads[t].binding.take()
        {
            let _ = self.give_back(t, caller, By::Claimant);
            self.wake(caller, place);
        }
        self.threads[t].place = Place::Gone;
    }

    // ── The guarantees ────────────────────────────────────────────────────

    /// The ticks every thread holds, in its turn and its slice.
    fn budget(&self) -> u64
    {
        self.threads
            .iter()
            .map(|t| t.turn.ticks + u64::from(t.slice))
            .sum()
    }

    /// A tick of fair work on `cpu`: every thread at its tail waited one more.
    fn waited(&mut self, cpu: usize)
    {
        let clock = self.cpus[cpu].clock;
        let mut late = None;
        for &(t, _) in &self.cpus[cpu].tail
        {
            let p = self.promises[t].expect("a tail thread was promised");
            let bound = p.lowered + if p.outrun { 2 * p.turn + 1 } else { p.turn };
            if clock - p.since > bound
            {
                late = Some(format!(
                    "thread {t} waits at the tail {} ticks, past {bound} (turn {}, outrun {})",
                    clock - p.since,
                    p.turn,
                    p.outrun
                ));
            }
        }
        if let Some(what) = late
        {
            self.breaks(what);
        }
    }

    /// `runner` ran a tick on `cpu` while passed threads wait there: on a
    /// caller's turn, when `lent`.
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "whose ticks the runner ran on is one question"
    )]
    fn passes_waited(&mut self, cpu: usize, runner: Tid, lent: bool)
    {
        let mut late = false;
        for pass in self.promised_on(cpu)
        {
            let counted = pass.before.iter_mut().find(|(q, _)| *q == runner);
            match counted
            {
                _ if lent => pass.run_on = true,
                Some((_, ticks)) if *ticks > 0 => *ticks -= 1,
                _ => late |= !pass.run_on,
            }
        }
        if late
        {
            self.breaks(format!("{runner} ran past its turn before a passed thread"));
        }
    }

    /// The CPU `cpu` finds the level of `t`, which it runs, changed: one raised,
    /// or lowered into the class, runs a turn at its level from here on, which
    /// is longer than those that wait behind it counted, or one none counted.
    fn relevelled(&mut self, t: Tid, cpu: usize)
    {
        let (from, level) = (self.cpus[cpu].level, self.threads[t].level);
        let lowered = !is_fair_level(from);
        if !self.cpus[cpu].stale || !is_fair_level(level) || (level <= from && !lowered)
        {
            return;
        }
        self.outrun(cpu);
        for (q, _) in &self.cpus[cpu].tail
        {
            if let Some(promise) = &mut self.promises[*q]
            {
                promise.lowered += u64::from(lowered);
            }
        }
        let turn = u64::from(level);
        for pass in self.promised_on(cpu)
        {
            pass.before.retain(|(q, _)| *q != t);
            pass.before.push((t, turn));
        }
    }

    /// `t` takes a due turn on `cpu`. Between two of one thread the clock
    /// advances past the least turn of the queue a tail link was given there.
    fn takes_due_turn(&mut self, t: Tid, cpu: usize)
    {
        let at = self.cpus[cpu].clock;
        self.due_turns[cpu] += 1;
        if let Some(last) = self.due_turn[t]
            && last.cpu == cpu
            && at - last.at <= last.least
        {
            self.breaks(format!(
                "{t} took due turns at {} and {at}: {last:?}",
                last.at
            ));
        }
        self.due_turn[t] = Some(DueTurn {
            cpu,
            at,
            least: u64::MAX,
        });
    }

    /// `t`, a tail thread not due, runs next on `cpu`: no passed thread waits
    /// there.
    fn passes_none(&mut self, t: Tid, cpu: usize)
    {
        let waits = self.cpus[cpu]
            .tail
            .iter()
            .find(|&&(q, _)| self.passes[q].is_some());
        if let Some(&(q, _)) = waits
        {
            self.breaks(format!("{t}, not due, runs before the passed {q}"));
        }
    }

    /// What holds after every event: a caller's turn is held by the server that
    /// owes it a reply and by no other, and no ticks are made but by a wake at
    /// the tail, an expiry, and the one tick a call leaves its caller beside the
    /// turn it lends.
    fn check(&mut self, e: Event, budget: u64)
    {
        for t in 0..self.threads.len()
        {
            let held = self.threads[t].turn;
            if held.callers() && held.owner != self.threads[t].binding
            {
                self.breaks(format!("{t} holds {held:?}, whose call ended"));
            }
        }
        let now = self.budget();
        if now > budget + self.made
        {
            self.breaks(format!(
                "{e:?} took the ticks held from {budget} to {now}, making {}",
                self.made
            ));
        }
    }
}
