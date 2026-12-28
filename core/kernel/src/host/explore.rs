// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/host/explore.rs

//! The exploration: which CPU runs next at each step, and which orders of the
//! steps are worth a run.
//!
//! Two steps of different CPUs commute unless they touch the same lock or
//! atomic and one of them writes it, so of all the interleavings only one per
//! order of the conflicting steps is run: dynamic partial-order reduction
//! (Flanagan and Godefroid, POPL 2005) with sleep sets. A run is replayed from
//! its start; the stack of [`Node`]s says which CPU took each step, and which
//! other CPUs have still to be tried there.

use super::world::{self, World};
use crate::sync::Spinlock;
use std::collections::HashMap;
use std::fmt::Write as _;

/// The most CPUs of a world.
pub const CPUS: usize = 3;

/// The most steps of one run: a run that reaches it is taken for a livelock.
const STEP_LIMIT: usize = 4000;

/// What a step does to the object it touches.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind
{
    /// Takes a lock it waits for; the step runs only once the lock is free.
    Acquire,
    /// Releases a lock.
    Release,
    /// Takes a lock if it is free, or takes a ticket on it.
    Try,
    /// Reads.
    Load,
    /// Writes, or reads and writes.
    Store,
}

/// When a pending step may run.
#[derive(Clone, Copy)]
enum Ready
{
    Always,
    /// The lock at this address is free.
    Free(usize),
    /// The lock at this address serves this ticket.
    Served(usize, u32),
    /// Another CPU wrote one of the step's objects at this step or later.
    Written(usize),
    /// The CPU's idle thread has something to do.
    Idle(usize),
}

/// The objects one step touches: one, but for a busy-wait that reads several.
#[derive(Clone, Copy)]
struct Objects([usize; 4]);

impl Objects
{
    fn one(object: usize) -> Self
    {
        Self([object, 0, 0, 0])
    }

    fn iter(&self) -> impl Iterator<Item = usize> + '_
    {
        self.0.iter().copied().filter(|&o| o != 0)
    }
}

/// A step a CPU is about to take.
#[derive(Clone, Copy)]
pub struct Op
{
    on: Objects,
    kind: Kind,
    ready: Ready,
}

impl Op
{
    /// A step that conflicts with none: a CPU's start.
    const NONE: Self = Self {
        on: Objects([0; 4]),
        kind: Kind::Load,
        ready: Ready::Always,
    };

    pub fn objects(&self) -> impl Iterator<Item = usize> + '_
    {
        self.on.iter()
    }

    fn meets(&self, other: &Self) -> bool
    {
        self.on.iter().any(|o| other.on.iter().any(|p| p == o))
    }

    /// Whether the two steps do not commute.
    fn conflicts(&self, other: &Self) -> bool
    {
        !(self.kind == Kind::Load && other.kind == Kind::Load) && self.meets(other)
    }

    /// Whether the two steps conflict and either may come first. A release and
    /// a blocking acquire of one lock are ordered by the lock itself.
    fn races(&self, other: &Self) -> bool
    {
        use Kind::{Acquire, Release};
        !matches!(
            (self.kind, other.kind),
            (Acquire | Release, Release) | (Release, Acquire)
        ) && self.conflicts(other)
    }
}

type Clock = [u32; CPUS];

fn join(a: &mut Clock, b: &Clock)
{
    for (x, y) in a.iter_mut().zip(b)
    {
        *x = (*x).max(*y);
    }
}

/// A step taken in this run.
struct Event
{
    cpu: usize,
    op: Op,
    /// The step's number among its CPU's.
    number: u32,
    /// The node that chose it.
    node: usize,
}

/// The steps that wrote and that read an object, as the clocks they join.
#[derive(Default)]
struct Touched
{
    writes: Clock,
    reads: Clock,
}

/// One decision of the run under way, kept from run to run.
enum Node
{
    /// Which CPU takes the step.
    Step
    {
        enabled: u8,
        /// The CPUs some conflict asks to be tried here.
        wanted: u8,
        /// The CPUs tried, whose step here need not be tried again before a
        /// step that conflicts with it.
        asleep: Vec<(usize, Op)>,
        chosen: usize,
        op: Op,
    },
    /// Which of `of` ways a thread goes on.
    Choice
    {
        of: usize, taken: usize
    },
}

/// What the step just asked for ends in.
#[derive(Clone, Copy)]
pub enum Next
{
    /// This CPU takes its step.
    Cpu(usize),
    /// No CPU has a step it may take.
    Quiet,
    /// Every step left was tried in another run.
    Redundant,
}

/// The state of the exploration.
#[derive(Default)]
pub struct Explorer
{
    nodes: Vec<Node>,
    /// The nodes of this run taken so far.
    depth: usize,
    events: Vec<Event>,
    pending: [Option<Op>; CPUS],
    clocks: [Clock; CPUS],
    counts: [u32; CPUS],
    touched: HashMap<usize, Touched>,
    /// What each CPU read since its last write or busy-wait.
    reads: [Vec<usize>; CPUS],
    /// Whether each CPU's last step was a failed or successful `Try`.
    tried: [bool; CPUS],
    /// The sleep set handed down to the next step node.
    asleep: Vec<(usize, Op)>,
    /// The locks held: none is, whenever the state is between holds.
    pub held: usize,
    pub runs: usize,
}

const fn bit(cpu: usize) -> u8
{
    1 << cpu
}

impl Explorer
{
    /// Forget the last run, but not its decisions.
    pub fn restart(&mut self)
    {
        let nodes = std::mem::take(&mut self.nodes);
        let runs = self.runs + 1;
        *self = Self {
            nodes,
            runs,
            ..Self::default()
        };
    }

    /// Set the decisions for the next run. False when none is left.
    fn advance(&mut self) -> bool
    {
        while let Some(node) = self.nodes.last_mut()
        {
            match node
            {
                Node::Choice { of, taken } =>
                {
                    *taken += 1;
                    if taken < of
                    {
                        return true;
                    }
                }
                Node::Step {
                    enabled,
                    wanted,
                    asleep,
                    chosen,
                    op,
                } =>
                {
                    asleep.push((*chosen, *op));
                    let slept = asleep.iter().fold(0, |m, (c, _)| m | bit(*c));
                    let left = *wanted & *enabled & !slept;
                    if left != 0
                    {
                        *chosen = left.trailing_zeros() as usize;
                        return true;
                    }
                }
            }
            self.nodes.pop();
        }
        false
    }

    /// Set the decisions for the next run, and say whether one is left and how
    /// many were made.
    fn finish(&mut self) -> (bool, usize)
    {
        (self.advance(), self.runs)
    }

    /// Have `cpu` ask for `op`.
    pub fn ask(&mut self, cpu: usize, op: Op)
    {
        self.pending[cpu] = Some(op);
    }

    /// Have `cpu` ask for its first step.
    pub fn set_start(&mut self, cpu: usize)
    {
        self.ask(cpu, Op::NONE);
    }

    /// One of `of` ways for the running thread to go on.
    fn choose(&mut self, of: usize) -> usize
    {
        let at = self.depth;
        self.depth += 1;
        match self.nodes.get(at)
        {
            Some(Node::Choice { taken, .. }) => *taken,
            Some(Node::Step { .. }) => panic!("the replay met a choice where a step was"),
            None =>
            {
                self.nodes.push(Node::Choice { of, taken: 0 });
                0
            }
        }
    }

    fn may_run(&self, world: &World, cpu: usize) -> bool
    {
        let Some(op) = &self.pending[cpu]
        else
        {
            return false;
        };
        match op.ready
        {
            Ready::Always => true,
            Ready::Free(lock) =>
            {
                // SAFETY: the lock is of the world, whose memory the run keeps.
                unsafe { &*(lock as *const Spinlock) }.is_free()
            }
            Ready::Served(lock, ticket) =>
            {
                // SAFETY: as above.
                unsafe { &*(lock as *const Spinlock) }.serves(ticket)
            }
            Ready::Written(since) => self.events[since..]
                .iter()
                .any(|e| e.cpu != cpu && (op.on.iter().next().is_none() || e.op.conflicts(op))),
            Ready::Idle(cpu) => world.idle_has_work(cpu),
        }
    }

    /// Ask for another order wherever `cpu`'s pending step races one already
    /// taken.
    fn ask_for_other_orders(&mut self, cpu: usize)
    {
        let Some(op) = self.pending[cpu]
        else
        {
            return;
        };
        let known = self.clocks[cpu];
        let Some(race) = self
            .events
            .iter()
            .rev()
            .find(|e| e.cpu != cpu && e.number > known[e.cpu] && e.op.races(&op))
        else
        {
            return;
        };
        if let Node::Step {
            enabled, wanted, ..
        } = &mut self.nodes[race.node]
        {
            *wanted |= if *enabled & bit(cpu) != 0
            {
                bit(cpu)
            }
            else
            {
                *enabled
            };
        }
    }

    /// Record that `cpu` takes its pending step now, chosen at `node`.
    fn take(&mut self, cpu: usize, node: usize)
    {
        let op = self.pending[cpu].take().expect("a chosen CPU has a step");
        let mut clock = self.clocks[cpu];
        self.counts[cpu] += 1;
        clock[cpu] = self.counts[cpu];
        for object in op.on.iter()
        {
            let seen = self.touched.entry(object).or_default();
            join(&mut clock, &seen.writes);
            if op.kind != Kind::Load
            {
                join(&mut clock, &seen.reads);
            }
        }
        for object in op.on.iter()
        {
            let seen = self.touched.entry(object).or_default();
            if op.kind == Kind::Load
            {
                join(&mut seen.reads, &clock);
            }
            else
            {
                join(&mut seen.writes, &clock);
            }
        }
        self.clocks[cpu] = clock;
        self.tried[cpu] = op.kind == Kind::Try;
        if op.kind == Kind::Load
        {
            self.reads[cpu].extend(op.on.iter());
        }
        else
        {
            self.reads[cpu].clear();
        }
        self.events.push(Event {
            cpu,
            op,
            number: self.counts[cpu],
            node,
        });
    }

    /// Choose the CPU that takes the next step; `running` just asked for one.
    pub fn next(&mut self, world: &World, running: usize) -> Next
    {
        assert!(
            self.events.len() < STEP_LIMIT,
            "livelock: {STEP_LIMIT} steps without an end"
        );
        for cpu in 0..CPUS
        {
            self.ask_for_other_orders(cpu);
        }
        let enabled = (0..CPUS)
            .filter(|&c| self.may_run(world, c))
            .fold(0, |m, c| m | bit(c));
        if enabled == 0
        {
            return Next::Quiet;
        }
        let at = self.depth;
        self.depth += 1;
        if at == self.nodes.len()
        {
            let asleep = std::mem::take(&mut self.asleep);
            let awake = asleep.iter().fold(enabled, |m, (c, _)| m & !bit(*c));
            if awake == 0
            {
                return Next::Redundant;
            }
            let chosen = if awake & bit(running) != 0
            {
                running
            }
            else
            {
                awake.trailing_zeros() as usize
            };
            self.nodes.push(Node::Step {
                enabled,
                wanted: bit(chosen),
                asleep,
                chosen,
                op: self.pending[chosen].expect("an enabled CPU has a step"),
            });
        }
        let Node::Step {
            enabled: before,
            asleep,
            chosen,
            op,
            ..
        } = &mut self.nodes[at]
        else
        {
            panic!("the replay met a step where a choice was");
        };
        assert_eq!(*before, enabled, "the replay met other CPUs ready");
        let chosen = *chosen;
        let taken = self.pending[chosen].expect("a chosen CPU has a step");
        *op = taken;
        self.asleep = asleep
            .iter()
            .filter(|(c, o)| *c != chosen && !o.conflicts(&taken))
            .copied()
            .collect();
        self.take(chosen, at);
        Next::Cpu(chosen)
    }

    /// The steps of this run, for the report of a failure.
    pub fn trace(&self, name: impl Fn(usize) -> String) -> String
    {
        let mut out = format!("run {}:\n", self.runs);
        for e in &self.events
        {
            let on: Vec<_> = e.op.on.iter().map(&name).collect();
            let _ = writeln!(out, "  cpu{} {:?} {}", e.cpu, e.op.kind, on.join(" "));
        }
        for (cpu, op) in self.pending.iter().enumerate()
        {
            if let Some(op) = op
            {
                let on: Vec<_> = op.on.iter().map(&name).collect();
                let _ = writeln!(out, "  cpu{cpu} waits: {:?} {}", op.kind, on.join(" "));
            }
        }
        out
    }
}

/// Take a step on `object`, once the exploration gives the CPU the turn.
pub fn touch(object: usize, kind: Kind)
{
    world::step(|_, _| Op {
        on: Objects::one(object),
        kind,
        ready: Ready::Always,
    });
}

fn on_lock(lock: &Spinlock, kind: Kind, ready: Ready)
{
    world::step(|_, _| Op {
        on: Objects::one(core::ptr::from_ref(lock) as usize),
        kind,
        ready,
    });
}

/// The blocking acquire of `lock`: one step, which waits for the lock to be
/// free. The order the waiters queue in is not kept: every order is explored.
pub fn before_lock(lock: &Spinlock)
{
    on_lock(
        lock,
        Kind::Acquire,
        Ready::Free(core::ptr::from_ref(lock) as usize),
    );
}

/// The draw of a ticket on `lock`.
pub fn before_ticket(lock: &Spinlock)
{
    on_lock(lock, Kind::Try, Ready::Always);
}

/// The wait for `lock` to serve `ticket`.
pub fn before_serving(lock: &Spinlock, ticket: u32)
{
    on_lock(
        lock,
        Kind::Acquire,
        Ready::Served(core::ptr::from_ref(lock) as usize, ticket),
    );
}

/// A try of `lock`.
pub fn before_try(lock: &Spinlock)
{
    on_lock(lock, Kind::Try, Ready::Always);
}

/// A look at `lock`'s tickets.
pub fn before_look(lock: &Spinlock)
{
    on_lock(lock, Kind::Load, Ready::Always);
}

/// The release of `lock`.
pub fn before_release(lock: &Spinlock)
{
    on_lock(lock, Kind::Release, Ready::Always);
}

/// Wait, on CPU `cpu`'s idle thread, for a thread queued under `queue`'s lock
/// or for another cause the world knows.
pub fn idle(cpu: usize, queue: &Spinlock)
{
    let at = core::ptr::from_ref(queue) as usize;
    world::step(|_, _| Op {
        on: Objects::one(at),
        kind: Kind::Load,
        ready: Ready::Idle(cpu),
    });
}

/// One turn of a busy-wait: go on once another CPU has written something this
/// one read since its last write. After a failed try of a lock it is no step:
/// the next try is.
pub fn spin_loop()
{
    world::step(|explorer, cpu| {
        if explorer.tried[cpu]
        {
            return Op::NONE;
        }
        let mut on = Objects([0; 4]);
        let mut reads = std::mem::take(&mut explorer.reads[cpu]);
        reads.sort_unstable();
        reads.dedup();
        assert!(reads.len() <= on.0.len(), "a busy-wait reads too much");
        for (slot, object) in on.0.iter_mut().zip(reads)
        {
            *slot = object;
        }
        Op {
            on,
            kind: Kind::Load,
            ready: Ready::Written(explorer.events.len()),
        }
    });
}

/// One of `of` ways for the running thread to go on, each explored.
pub fn choose(of: usize) -> usize
{
    world::with_explorer(|e| e.choose(of)).unwrap_or(0)
}

/// Run `run` over every order of its CPUs' conflicting steps, and return the
/// number of runs. `run` sets the world up, runs it, and checks its end.
pub fn explore(world: &'static World, most: usize, mut run: impl FnMut()) -> usize
{
    loop
    {
        world.explorer().restart();
        run();
        let (more, runs) = world.explorer().finish();
        if !more
        {
            return runs;
        }
        assert!(runs < most, "more than {most} runs");
    }
}
