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
#[expect(
    clippy::struct_excessive_bools,
    reason = "each turns off one mechanism, and the tests name them one by one"
)]
pub struct Rule
{
    /// A pull keeps a passed thread's pass.
    pub pull_keeps_pass: bool,
    /// A tail thread that has waited one turn of the queue runs before the
    /// passes.
    pub due_point: bool,
    /// A thread that has run its quantum leaves for a passed one.
    pub run_ends: bool,
    /// A preempted thread runs on with what it has run counted.
    pub count_kept: bool,
    /// A pass goes ahead of the threads that gave way on their own turn.
    pub passes_first: bool,
    /// A claimant on the caller's side hands the turn back before its claim.
    pub hand_back_first: bool,
}

/// The class as it stands.
pub const PRESENT: Rule = Rule {
    pull_keeps_pass: true,
    due_point: true,
    run_ends: true,
    count_kept: true,
    passes_first: true,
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
    /// How many ticks it may yet take from a turn or slice longer than the
    /// quantum of the level it runs at: at most the longest quantum its level
    /// changes since took it from.
    late: u64,
    /// The fair ticks it has run, on whatever turns, since the threads queued
    /// on its CPU last went ahead of it.
    pub ran: u64,
    pub place: Place,
    /// The caller it owes a reply.
    pub binding: Option<Tid>,
    /// The callers queued on its endpoint.
    pub senders: VecDeque<Tid>,
}

/// A CPU: its fair queue, its real-time queues, and what it runs.
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is one fact of the CPU, and all their combinations occur"
)]
#[derive(Clone, Debug, Default)]
pub struct Cpu
{
    /// The fair clock: ticks of fair work here.
    pub clock: u64,
    /// The first part of the front segment, first to run first: the passed
    /// threads, and those that count as passed.
    pub passes: VecDeque<Tid>,
    /// The rest of the segment, first to run first: the threads that gave way on
    /// their own turn, each with the clock past which it is due. Passes go ahead
    /// of one until then.
    pub gave_way: VecDeque<(Tid, u64)>,
    /// The tail, first to run first, each with the clock past which it is due.
    pub tail: VecDeque<(Tid, u64)>,
    /// The queued RT threads, first to run first.
    pub rt: Vec<Tid>,
    pub runs: Option<Tid>,
    /// The level recorded for the running thread.
    pub level: u8,
    /// A change of a running thread's level is posted to the CPU, whose next
    /// return to user mode applies it to the thread it then runs.
    pub stale: bool,
    /// The running thread was taken from the tail.
    pub from_tail: bool,
    /// The running thread is asked to leave for the front segment.
    pub displaced: bool,
    /// The running thread owes the CPU an expired slice.
    pub owes: bool,
}

impl Cpu
{
    /// The threads of the front segment, first to run first.
    fn segment(&self) -> impl Iterator<Item = Tid>
    {
        let gave_way = self.gave_way.iter().map(|&(t, _)| t);
        self.passes.iter().copied().chain(gave_way)
    }

    /// The queued fair threads, the segment before the tail.
    fn queued(&self) -> impl Iterator<Item = Tid>
    {
        self.segment().chain(self.tail.iter().map(|&(t, _)| t))
    }
}

/// Link `t` last among `threads`, due past `due`, and so is every thread ahead of
/// it that was due later.
fn link_due(threads: &mut VecDeque<(Tid, u64)>, t: Tid, due: u64)
{
    for ahead in threads.iter_mut()
    {
        ahead.1 = ahead.1.min(due);
    }
    threads.push_back((t, due));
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
    /// hands it back, another CPU's step falling in between.
    Deferred(usize, Meanwhile),
    /// The running thread blocks outside IPC.
    Block(usize),
    /// The running thread yields.
    Yield(usize),
    /// A blocked thread is woken with no hint, placed on the CPU where its
    /// affinity does not name another.
    Wake(Tid, usize),
    /// The running thread calls a server.
    Call(usize, Tid),
    /// The running thread calls a parked server whose registers another CPU
    /// still saves: its CPU takes the server without a link, hands it back,
    /// and idles.
    CallUnsaved(usize, Tid),
    /// The running thread calls a server that waits at a wait set its endpoint
    /// is in: the call queues, and its wake passes the server.
    CallAtSet(usize, Tid),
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

/// The step another CPU makes between a [`Event::Deferred`]'s claim and its
/// hand-back.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Meanwhile
{
    Nothing,
    /// The thread running on the CPU replies.
    Reply(usize),
    /// The claimed thread's level changes.
    Level(u8),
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

/// An end of an RT queue.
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
    /// To the front segment, displaced.
    Segment,
    /// To the head, preempted.
    Head,
    /// Off the queue.
    Blocked,
}

/// How a queued thread was linked, which decides how long it may wait.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Linked
{
    /// At the tail.
    Tail,
    /// By a pass, or on a caller's turn, or pulled from where either left it.
    Passed,
    /// In the segment, having given way on its own turn, with passes going
    /// ahead of it until it is due.
    GaveWay,
}

/// What a queued fair thread was promised at its link.
#[derive(Clone, Copy, Debug)]
struct Promise
{
    linked: Linked,
    /// The fair clock at the link.
    since: u64,
    /// The turn of the queue it was linked behind.
    turn: u64,
    /// What threads whose level changed may have added to it.
    relevelled: u64,
    /// Whether a thread ran, or was linked to run, ahead of it for longer than
    /// the quantum that turn counts it at: a passed one, one on a caller's
    /// turn, or one whose level was raised, or lowered into the class, as it
    /// ran.
    outrun: bool,
    /// The fair clock when it was found due, and the turn of the queue then.
    due: Option<(u64, u64)>,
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
                    late: 0,
                    ran: 0,
                    place: Place::Waits,
                    binding: None,
                    senders: VecDeque::new(),
                })
                .collect(),
            promises: vec![None; threads.len()],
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
        let queued: u64 = c.queued().map(|q| u64::from(self.threads[q].level)).sum();
        let running = c.runs.is_some_and(|r| r != t) && is_fair_level(c.level);
        queued + if running { u64::from(c.level) } else { 0 }
    }

    /// Link `t` at the tail of its queue on `cpu`. A fair thread is due one
    /// turn of the queue from now, and so is every thread ahead of it that was
    /// due later.
    fn link_tail(&mut self, t: Tid, cpu: usize)
    {
        self.threads[t].place = Place::Queued(cpu);
        if !self.fair(t)
        {
            self.link_rt(t, cpu, End::Last);
            return;
        }
        self.threads[t].ran = 0;
        let turn = self.queue_turn(cpu, t);
        let c = &mut self.cpus[cpu];
        link_due(&mut c.tail, t, c.clock + turn);
        for last in self.due_turn.iter_mut().flatten().filter(|d| d.cpu == cpu)
        {
            last.least = last.least.min(turn);
        }
        self.promised(t, cpu, turn, Linked::Tail);
    }

    /// Note what `t`, linked on `cpu` behind `turn`, was promised.
    fn promised(&mut self, t: Tid, cpu: usize, turn: u64, linked: Linked)
    {
        self.promises[t] = Some(Promise {
            linked,
            since: self.cpus[cpu].clock,
            turn,
            relevelled: 0,
            outrun: false,
            due: None,
        });
    }

    /// Link `t` in its RT queue on `cpu`. Only the fair class counts what a
    /// thread runs, so its count starts again.
    fn link_rt(&mut self, t: Tid, cpu: usize, end: End)
    {
        self.threads[t].ran = 0;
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
    }

    /// Whether the running `t` gives way on its own turn, so that passes go
    /// ahead of it until it is due. One on a caller's turn serves a call, and
    /// waits as the passes do.
    fn gives_way(&self, t: Tid) -> bool
    {
        !self.threads[t].turn.callers()
    }

    /// Link the displaced `t`, which gives way on its own turn, last in
    /// `cpu`'s segment. It is due one turn of the queue from now, and so is
    /// every thread that gave way before it and was due later.
    fn link_last(&mut self, t: Tid, cpu: usize)
    {
        self.threads[t].place = Place::Queued(cpu);
        self.threads[t].ran = 0;
        let turn = self.queue_turn(cpu, t);
        let c = &mut self.cpus[cpu];
        link_due(&mut c.gave_way, t, c.clock + turn);
        self.promised(t, cpu, turn, Linked::GaveWay);
    }

    /// Link the preempted `t` first in `cpu`'s segment, where it runs on with
    /// what it has run counted. It counts as passed on a caller's turn, or with
    /// a passed thread behind it. Otherwise it gives way, due one turn of the
    /// queue from now, and no later than the thread behind it.
    fn link_first(&mut self, t: Tid, cpu: usize)
    {
        self.threads[t].place = Place::Queued(cpu);
        if !self.rule.count_kept
        {
            self.threads[t].ran = 0;
        }
        let turn = self.queue_turn(cpu, t);
        let yields = self.gives_way(t);
        let c = &mut self.cpus[cpu];
        let linked = if yields && c.passes.is_empty()
        {
            let behind = c.gave_way.front().map_or(u64::MAX, |&(_, due)| due);
            c.gave_way.push_front((t, (c.clock + turn).min(behind)));
            Linked::GaveWay
        }
        else
        {
            c.passes.push_front(t);
            Linked::Passed
        };
        self.promised(t, cpu, turn, linked);
    }

    /// Whether the first of the threads that gave way on `cpu` has waited out
    /// its turn of the queue. None behind it there is due earlier.
    fn gave_way_due(&self, cpu: usize) -> bool
    {
        let c = &self.cpus[cpu];
        c.gave_way.front().is_some_and(|&(_, due)| c.clock > due)
    }

    /// Whether a pass on `cpu` now links behind a thread of the segment.
    fn passes_wait(&self, cpu: usize) -> bool
    {
        let c = &self.cpus[cpu];
        !c.passes.is_empty()
            || self.gave_way_due(cpu)
            || (!self.rule.passes_first && !c.gave_way.is_empty())
    }

    /// Whether a pass on `cpu` now would be the thread it runs next.
    fn pass_runs_next(&self, cpu: usize) -> bool
    {
        self.cpus[cpu].rt.is_empty() && !self.tail_due(cpu) && !self.passes_wait(cpu)
    }

    /// Link the passed `t`, or the displaced `t` on a caller's turn, in
    /// `cpu`'s segment, behind the passes there and behind the threads after
    /// them that are due, which count as passed from then on.
    fn pass(&mut self, t: Tid, cpu: usize)
    {
        self.outrun(cpu);
        self.threads[t].place = Place::Queued(cpu);
        self.threads[t].ran = 0;
        let turn = self.queue_turn(cpu, t);
        while self.rule.passes_first && self.gave_way_due(cpu)
        {
            let c = &mut self.cpus[cpu];
            c.passes.extend(c.gave_way.pop_front().map(|(q, _)| q));
        }
        let c = &mut self.cpus[cpu];
        if self.rule.passes_first || c.gave_way.is_empty()
        {
            c.passes.push_back(t);
        }
        else
        {
            c.gave_way.push_back((t, c.clock));
        }
        self.promised(t, cpu, turn, Linked::Passed);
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
        c.passes.retain(|&q| q != t);
        c.gave_way.retain(|&(q, _)| q != t);
        c.tail.retain(|&(q, _)| q != t);
        self.promises[t] = None;
    }

    /// Whether a thread at `cpu`'s tail has waited out its turn of the queue.
    fn tail_due(&self, cpu: usize) -> bool
    {
        let c = &self.cpus[cpu];
        self.rule.due_point && c.tail.front().is_some_and(|&(_, due)| c.clock > due)
    }

    /// The thread `cpu` runs next: an RT thread, else a due tail, else the
    /// front segment, else the tail. Records its level. `passed` waits there,
    /// linked once the next thread is taken.
    fn select(&mut self, cpu: usize, passed: Option<Tid>)
    {
        let tail_due = self.tail_due(cpu);
        let c = &mut self.cpus[cpu];
        let clock = c.clock;
        if !c.rt.is_empty()
        {
            let taken = c.rt.remove(0);
            self.run(cpu, Some(taken));
            return;
        }
        let segment = !(c.passes.is_empty() && c.gave_way.is_empty());
        let tail = tail_due || !segment;
        if !tail && let Some(taken) = c.passes.pop_front()
        {
            self.run(cpu, Some(taken));
            return;
        }
        let from = if tail { &mut c.tail } else { &mut c.gave_way };
        let Some((t, due)) = from.pop_front()
        else
        {
            self.run(cpu, None);
            return;
        };
        self.run(cpu, Some(t));
        self.cpus[cpu].from_tail = tail;
        if clock <= due
        {
            self.passes_none(t, cpu, passed);
        }
        else if tail && segment
        {
            self.takes_due_turn(t, cpu);
        }
    }

    /// `cpu` runs `t`, taken from no tail, at its level.
    fn run(&mut self, cpu: usize, t: Option<Tid>)
    {
        let c = &mut self.cpus[cpu];
        c.runs = t;
        c.level = t.map_or(0, |t| self.threads[t].level);
        c.from_tail = false;
        c.displaced = false;
        c.owes = false;
        if let Some(t) = t
        {
            self.threads[t].place = Place::Runs(cpu);
            self.promises[t] = None;
        }
    }

    /// `cpu` leaves the thread it runs and selects, or takes the thread that
    /// one passed to without a link when a link would make it the next. It
    /// links that thread otherwise, once the next one is taken.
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
                Leaves::Head => self.link_first(t, cpu),
                Leaves::Segment if self.gives_way(t) => self.link_last(t, cpu),
                Leaves::Segment => self.pass(t, cpu),
                Leaves::Blocked => (),
            }
        }
        if let Some(t) = passed
            && self.pass_runs_next(cpu)
        {
            self.outrun(cpu);
            self.run(cpu, passed);
            self.threads[t].ran = 0;
            return;
        }
        self.select(cpu, passed);
        if let Some(t) = passed
        {
            self.pass(t, cpu);
        }
    }

    // ── The turn ──────────────────────────────────────────────────────────

    /// Cut what `t` holds to its level: its slice, and its turn.
    fn cut(&mut self, t: Tid)
    {
        let thread = &mut self.threads[t];
        thread.slice = thread.slice.min(quantum_ticks(thread.level));
        self.cut_turn(t);
    }

    /// Cut the turn `t` holds to its level, a caller's only out of the class,
    /// where it is spent.
    fn cut_turn(&mut self, t: Tid)
    {
        let thread = &mut self.threads[t];
        let quantum = quantum_ticks(thread.level);
        if !is_fair_level(thread.level)
        {
            thread.turn.ticks = 0;
        }
        else if thread.turn.owner.is_none()
        {
            thread.turn.ticks = thread.turn.ticks.min(u64::from(quantum));
        }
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

    /// The caller's turn moves back, cut to the level the caller has now: by a
    /// reply, which finds a spent one, or by a claimant that ends the call, which
    /// leaves one that ran out spent.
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
            self.cut_turn(caller);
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
            !c.rt.is_empty() || c.queued().next().is_some()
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
            Event::Dispatch(cpu) => runner(cpu).is_none() && queued(cpu),
            // A thread that gave way is never deferred: this CPU linked it as
            // its outgoing thread, whose registers the switch saves before the
            // next dispatch.
            Event::Deferred(cpu, amid) =>
            {
                runner(cpu).is_none()
                    && self.claims(cpu).is_some_and(|t| match amid
                    {
                        Meanwhile::Nothing => true,
                        Meanwhile::Reply(other) => self.enabled(Event::Reply(other)),
                        Meanwhile::Level(level) => self.threads[t].level != level,
                    })
            }
            Event::Wake(t, _) => self.threads[t].place == Place::Waits,
            Event::Call(cpu, server) =>
            {
                runner(cpu).is_some_and(|t| t != server)
                    && self.threads[server].place != Place::Gone
            }
            Event::CallUnsaved(cpu, server) =>
            {
                runner(cpu).is_some()
                    && self.threads[server].place == Place::Receives
                    && self.wake_link(server, cpu, WakeHint::Sync, Waker::Caller) == WakeLink::Front
                    && self.pass_runs_next(cpu)
            }
            Event::CallAtSet(cpu, server) =>
            {
                runner(cpu).is_some() && self.threads[server].place == Place::Waits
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
            Event::Dispatch(cpu) => self.select(cpu, None),
            Event::Deferred(cpu, amid) => self.deferred(cpu, amid, place),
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
            Event::CallUnsaved(cpu, server) =>
            {
                let caller = self.runner(cpu);
                self.bind_parked(caller, server);
                self.run(cpu, None);
                self.pass(server, cpu);
            }
            Event::CallAtSet(cpu, server) =>
            {
                self.queue_call(self.runner(cpu), server);
                let passed = self.wake_called(cpu, server, place);
                self.switch(cpu, Leaves::Blocked, passed);
            }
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
            Event::Reply(cpu) => self.reply_and_run(cpu, place),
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
                !c.rt.is_empty() || c.queued().next().is_some()
            }
            else
            {
                c.rt.iter().any(|&t| self.threads[t].level >= c.level)
            };
            self.cpus[cpu].owes |= behind;
        }
    }

    /// Charge a tick to the running thread, its turn before its slice, and ask
    /// it to leave when it holds a due tail thread up by ticks that thread did not
    /// count, or when it has run its quantum and a pass would have to wait in the
    /// segment. Returns whether its slice expired.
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
        self.overruns(t, cpu, quantum);
        let thread = &mut self.threads[t];
        let expired = if thread.turn.ticks > 0
        {
            thread.turn.ticks -= 1;
            thread.turn.ticks == 0 && thread.turn.owner.is_none()
        }
        else
        {
            thread.slice -= 1;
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
            self.threads[t].ran += 1;
            self.waited(cpu);
            let uncounted = lent || !self.cpus[cpu].from_tail;
            let ran_out = self.rule.run_ends && self.threads[t].ran >= u64::from(quantum);
            let holds_up = (self.tail_due(cpu) && uncounted) || (ran_out && self.passes_wait(cpu));
            self.cpus[cpu].displaced |= holds_up && !expired;
        }
        expired
    }

    /// The running thread's return to user mode: it leaves for an expired slice
    /// it owes, for a displacement, or for a thread that outranks it. A level
    /// posted to the CPU is applied first.
    fn returns(&mut self, cpu: usize)
    {
        if self.cpus[cpu].stale
        {
            let t = self.runner(cpu);
            self.relevelled(t, cpu);
            self.cpus[cpu].level = self.threads[t].level;
            self.cpus[cpu].stale = false;
            self.cut(t);
        }
        let c = &mut self.cpus[cpu];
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

    /// The running thread replies, the caller woken, and runs on.
    fn reply_and_run(&mut self, cpu: usize, place: PlaceTail<'_>)
    {
        let (caller, found) = self.reply(self.runner(cpu));
        self.wake_replied(cpu, caller, found, After::RunsOn, place);
    }

    /// The thread the idle `cpu` takes from its queue next, unless that gave way.
    fn claims(&self, cpu: usize) -> Option<Tid>
    {
        let c = &self.cpus[cpu];
        let tail = c.tail.front().map(|&(t, _)| t);
        if !c.rt.is_empty()
        {
            c.rt.first().copied()
        }
        else if self.tail_due(cpu) || c.segment().next().is_none()
        {
            tail
        }
        else
        {
            c.passes.front().copied()
        }
    }

    /// An idle CPU's selection, undone: the thread returns to where it stood,
    /// with its promise and its due point, whatever a reply linked meanwhile.
    /// One taken from the tail is due no later than the thread behind it, as
    /// [`link_due`] keeps the tail. One whose level changed meanwhile goes to its
    /// new level's tail, as the change moves a queued thread.
    fn deferred(&mut self, cpu: usize, amid: Meanwhile, place: PlaceTail<'_>)
    {
        let tail = self.cpus[cpu].tail.front().copied();
        let promises = self.promises.clone();
        let due_turns = (self.due_turns[cpu], self.due_turn.clone());
        self.select(cpu, None);
        self.promises = promises;
        (self.due_turns[cpu], self.due_turn) = due_turns;
        let t = self.runner(cpu);
        let segment = self.cpus[cpu].segment().count();
        match amid
        {
            Meanwhile::Nothing => (),
            Meanwhile::Reply(other) => self.reply_and_run(other, place),
            Meanwhile::Level(level) =>
            {
                self.set_level(t, level);
                self.run(cpu, None);
                self.link_tail(t, cpu);
                return;
            }
        }
        let passed = self.cpus[cpu].segment().count() > segment;
        let promise = self.promises[t];
        self.run(cpu, None);
        self.threads[t].place = Place::Queued(cpu);
        if !self.fair(t)
        {
            self.link_rt(t, cpu, End::First);
            return;
        }
        let c = &mut self.cpus[cpu];
        match tail
        {
            Some((q, due)) if q == t =>
            {
                let behind = c.tail.front().map_or(u64::MAX, |&(_, due)| due);
                c.tail.push_front((t, due.min(behind)));
            }
            _ => c.passes.push_front(t),
        }
        self.promises[t] = promise;
        if passed
        {
            self.outrun(cpu);
        }
    }

    /// The running thread's call to `server`: a parked one is passed, on the
    /// caller's turn; else the caller queues with the turn it lends.
    fn call(&mut self, cpu: usize, server: Tid, place: PlaceTail<'_>)
    {
        let caller = self.runner(cpu);
        if self.threads[server].place != Place::Receives
        {
            self.queue_call(caller, server);
            self.switch(cpu, Leaves::Blocked, None);
            return;
        }
        self.bind_parked(caller, server);
        let passed = self.wake_called(cpu, server, place);
        self.switch(cpu, Leaves::Blocked, passed);
    }

    /// The running `caller` queues on `server`'s endpoint, with the turn it
    /// lends.
    fn queue_call(&mut self, caller: Tid, server: Tid)
    {
        self.lend(caller);
        self.threads[server].senders.push_back(caller);
        self.threads[caller].place = Place::Sends(server);
    }

    /// The wake a call on `cpu` owes `server`: the pass that the caller's
    /// switch takes, or a wake at a tail.
    fn wake_called(&mut self, cpu: usize, server: Tid, place: PlaceTail<'_>) -> Option<Tid>
    {
        if self.wake_link(server, cpu, WakeHint::Sync, Waker::Caller) == WakeLink::Front
        {
            return Some(server);
        }
        self.wake(server, place);
        None
    }

    /// The running `caller` binds the parked `server`, on its turn.
    fn bind_parked(&mut self, caller: Tid, server: Tid)
    {
        if self.fair(server) && self.fair(caller)
        {
            self.lend(caller);
        }
        self.take(server, caller);
        self.threads[server].binding = Some(caller);
        self.threads[caller].place = Place::Called(server);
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
    /// after the tail and only for a CPU with no work, running nothing and
    /// queueing nothing.
    fn pulled(&self, src: usize, dst: usize) -> Option<(Tid, bool)>
    {
        let (c, to) = (&self.cpus[src], &self.cpus[dst]);
        let free = |t: &Tid| self.threads[*t].pin.is_none();
        if let Some(t) = c.rt.iter().copied().find(free)
        {
            return Some((t, false));
        }
        let front = c.segment().find(free).map(|t| (t, true));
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
        else if to.runs.is_none() && to.rt.is_empty() && to.queued().next().is_none()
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
            if self.rule.pull_keeps_pass
            {
                self.pass_home(t, dst);
            }
            else
            {
                self.link_tail(t, dst);
            }
            if let Some(promise) = &mut self.promises[t]
            {
                promise.linked = Linked::Passed;
            }
        }
        else
        {
            self.link_tail(t, dst);
        }
    }

    /// The level of `t` changes. A queued thread moves to its queue's tail, and
    /// one on no CPU is cut to its level at once. A running one is cut, and its
    /// level recorded, at its CPU's next return to user mode; one that leaves
    /// the CPU before that keeps what it holds.
    fn set_level(&mut self, t: Tid, level: u8)
    {
        let old = self.threads[t].level;
        self.threads[t].level = level;
        self.threads[t].late = self.threads[t].late.max(u64::from(quantum_ticks(old)));
        match self.threads[t].place
        {
            Place::Runs(cpu) =>
            {
                self.cpus[cpu].stale = true;
                self.cpus[cpu].from_tail &= level < old;
                return;
            }
            Place::Queued(cpu) =>
            {
                self.unlink(t, cpu);
                self.link_tail(t, cpu);
            }
            Place::Waits | Place::Receives | Place::Sends(_) | Place::Called(_) | Place::Gone => (),
        }
        self.cut(t);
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

    /// A tick of fair work on `cpu`: every thread queued there waited one more.
    /// A passed thread runs within the turn of the queue at its link, and a tail
    /// thread too, or within twice that and a tick when one outran it. One that
    /// gave way falls due first, and runs within a turn of the queue as it is
    /// then: a pass goes ahead of it until it is due.
    fn waited(&mut self, cpu: usize)
    {
        let clock = self.cpus[cpu].clock;
        let c = &self.cpus[cpu];
        let due: Vec<Tid> = c
            .gave_way
            .iter()
            .filter(|&&(_, due)| clock > due)
            .map(|&(t, _)| t)
            .collect();
        for t in c.queued().collect::<Vec<_>>()
        {
            let turn_now = self.queue_turn(cpu, t) - u64::from(self.threads[t].level);
            let p = self.promises[t]
                .as_mut()
                .expect("a queued fair thread was promised");
            if due.contains(&t)
            {
                p.due.get_or_insert((clock, turn_now));
            }
            let (from, bound) = match (p.linked, p.due)
            {
                (Linked::Tail, _) if p.outrun => (p.since, 2 * p.turn + 1),
                (Linked::Tail | Linked::Passed, _) => (p.since, p.turn),
                (Linked::GaveWay, Some((at, turn))) => (at, turn),
                (Linked::GaveWay, None) => continue,
            };
            let (p, waited) = (*p, clock - from);
            if waited > bound + p.relevelled
            {
                self.breaks(format!(
                    "thread {t} waits {waited} ticks, past {bound}: {p:?}"
                ));
            }
        }
    }

    /// The CPU `cpu` finds the level of `t`, which it runs, changed: one raised,
    /// or lowered into the class, runs a turn at its level from here on, which
    /// is longer than those that wait behind it counted, or one none counted. A
    /// due tail displaces it at its first tick there.
    fn relevelled(&mut self, t: Tid, cpu: usize)
    {
        let (from, level) = (self.cpus[cpu].level, self.threads[t].level);
        let lowered = !is_fair_level(from);
        if !is_fair_level(level) || (level <= from && !lowered)
        {
            return;
        }
        self.outrun(cpu);
        self.adds(cpu, |linked| match linked
        {
            Linked::Tail => u64::from(lowered),
            Linked::Passed | Linked::GaveWay => u64::from(level),
        });
    }

    /// What a thread `cpu` runs adds to the waits of the threads queued there,
    /// by how each was linked.
    fn adds(&mut self, cpu: usize, ticks: impl Fn(Linked) -> u64)
    {
        let waiting = self.promises.iter_mut().zip(&self.threads);
        for (promise, _) in waiting.filter(|(_, q)| q.place == Place::Queued(cpu))
        {
            if let Some(promise) = promise
            {
                promise.relevelled += ticks(promise.linked);
            }
        }
    }

    /// `t` takes a tick on `cpu` from a turn or slice of its own longer than
    /// the `quantum` of the level it runs at: one it held when its level
    /// changed and that no cut reached, as it left its CPU first. A change leaves
    /// it one quantum of the old level at most, and the threads behind it wait
    /// that much longer.
    fn overruns(&mut self, t: Tid, cpu: usize, quantum: u32)
    {
        let thread = &mut self.threads[t];
        let own = match (thread.turn.ticks, thread.turn.owner)
        {
            (0, _) => u64::from(thread.slice),
            (ticks, None) => ticks,
            (_, Some(_)) => return,
        };
        if own <= u64::from(quantum)
        {
            return;
        }
        if thread.late == 0
        {
            self.breaks(format!(
                "thread {t} runs {own} ticks at a level of {quantum}, past what its old level left"
            ));
            return;
        }
        thread.late -= 1;
        self.adds(cpu, |_| 1);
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

    /// `t`, which counts as no pass and is not due, runs next on `cpu`. It holds
    /// no passed thread up, neither one queued there nor `passed`.
    fn passes_none(&mut self, t: Tid, cpu: usize, passed: Option<Tid>)
    {
        let waits = passed.or_else(|| {
            self.cpus[cpu]
                .queued()
                .find(|&q| self.promises[q].is_some_and(|promise| promise.linked == Linked::Passed))
        });
        if let Some(q) = waits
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
