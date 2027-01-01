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
//!
//! Where even those orders are too many, a number of them is drawn instead
//! ([`Runs::Drawn`]): each CPU has a random priority, the first that can take a
//! step takes it, and at a few random steps the CPU that runs falls behind the
//! others (Burckhardt and others, ASPLOS 2010). In every other run it falls
//! behind at the end of a random hold of a lock: most races need one there, and
//! a run has far fewer holds than steps. A fault that needs few such steps is
//! met with a chance that depends on the number of steps, not of orders. The draws are the same every time.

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
    /// Waits for what another CPU does under a lock, and reads it.
    Await,
    /// Writes, or reads and writes.
    Store,
    /// Compares, and writes when the values are the same; [`exchanged`] says
    /// which, and one that wrote becomes a [`Self::Store`].
    Exchange,
}

impl Kind
{
    /// Whether the step changes nothing another CPU can see.
    fn reads(self) -> bool
    {
        matches!(self, Self::Load | Self::Await)
    }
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
    /// Another CPU wrote what this one reads, at this event or after it. See
    /// [`Explorer::next`].
    Written(usize),
    /// The CPU's idle thread has something to do.
    Idle(usize),
}

/// The objects one step touches: one, but for a busy-wait that reads several.
#[derive(Clone, Copy)]
struct Objects([usize; SEEN]);

/// The most objects one busy-wait reads.
const SEEN: usize = 16;

impl Objects
{
    fn one(object: usize) -> Self
    {
        let mut on = [0; SEEN];
        on[0] = object;
        Self(on)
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
        on: Objects([0; SEEN]),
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
        !(self.kind.reads() && other.kind.reads()) && self.meets(other)
    }

    /// Whether the two steps conflict and either may come first. A release and
    /// a blocking acquire of one lock are ordered by the lock itself, and a
    /// wait for what a hold does is ordered with the hold's acquire.
    fn races(&self, other: &Self) -> bool
    {
        use Kind::{Acquire, Await, Release};
        !matches!(
            (self.kind, other.kind),
            (Acquire | Release | Await, Release) | (Release, Acquire | Await)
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
    /// What each CPU read since its last write or turn of a busy-wait, and at
    /// which event.
    reads: [Vec<(usize, usize)>; CPUS],
    /// What each CPU read in its last turn of a busy-wait, with no write since.
    turn: [Option<Vec<usize>>; CPUS],
    /// The sleep set handed down to the next step node.
    asleep: Vec<(usize, Op)>,
    runs: usize,
    /// What draws the order of the steps, when they are not all explored.
    draw: Option<Draw>,
}

/// The random choices of a drawn run.
struct Draw
{
    /// The state of an xorshift generator.
    random: u64,
    /// The CPUs' priorities: the highest that can take a step takes it.
    priority: [usize; CPUS],
    /// The steps, or the releases of a lock, at which the CPU that would run
    /// gets the lowest priority.
    changes: [usize; Self::CHANGES],
    /// Whether `changes` counts releases.
    at_releases: bool,
    /// The releases of the run under way.
    releases: usize,
    /// The most steps, and the most releases, a run has taken yet.
    most: [usize; 2],
}

impl Draw
{
    /// The changes of priority in one run.
    const CHANGES: usize = 3;

    fn new() -> Self
    {
        Self {
            random: 0x9E37_79B9_7F4A_7C15,
            priority: [0; CPUS],
            changes: [0; Self::CHANGES],
            at_releases: true,
            releases: 0,
            most: [64, 16],
        }
    }

    fn below(&mut self, n: usize) -> usize
    {
        self.random ^= self.random << 13;
        self.random ^= self.random >> 7;
        self.random ^= self.random << 17;
        // The high half: the low bits of an xorshift are its weakest.
        (self.random >> 32) as usize % n
    }

    /// Draw the priorities and the changes of the next run, after one of
    /// `steps` steps.
    fn next_run(&mut self, steps: usize)
    {
        self.most = [self.most[0].max(steps), self.most[1].max(self.releases)];
        self.at_releases = !self.at_releases;
        self.releases = 0;
        self.priority = core::array::from_fn(|cpu| Self::CHANGES + cpu);
        for cpu in (1..CPUS).rev()
        {
            let other = self.below(cpu + 1);
            self.priority.swap(cpu, other);
        }
        let most = self.most[usize::from(self.at_releases)];
        self.changes = core::array::from_fn(|_| self.below(most));
    }

    /// The CPU of `enabled` that takes step number `step`, after a step of the
    /// kind `last`.
    fn cpu(&mut self, enabled: u8, step: usize, last: Option<Kind>) -> usize
    {
        let released = last == Some(Kind::Release);
        self.releases += usize::from(released);
        let now = if self.at_releases
        {
            released.then(|| self.releases - 1)
        }
        else
        {
            Some(step)
        };
        let first = |priority: &[usize; CPUS]| {
            (0..CPUS)
                .filter(|&c| enabled & bit(c) != 0)
                .max_by_key(|&c| priority[c])
                .expect("a CPU can take a step")
        };
        for change in 0..Self::CHANGES
        {
            if Some(self.changes[change]) == now
            {
                self.priority[first(&self.priority)] = change;
            }
        }
        first(&self.priority)
    }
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
        let mut draw = self.draw.take();
        if let Some(draw) = &mut draw
        {
            draw.next_run(self.events.len());
        }
        *self = Self {
            nodes,
            runs,
            draw,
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
        if let Some(draw) = &mut self.draw
        {
            return draw.below(of);
        }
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
            Ready::Written(_) => self.wait_is_over(cpu),
            Ready::Idle(cpu) => world.idle_has_work(cpu),
        }
    }

    /// Whether another CPU wrote what `cpu` waits for in a busy-wait.
    fn wait_is_over(&self, cpu: usize) -> bool
    {
        let Some(op) = &self.pending[cpu]
        else
        {
            return false;
        };
        let Ready::Written(since) = op.ready
        else
        {
            return false;
        };
        self.events[since..].iter().any(|e| {
            e.cpu != cpu && matches!(e.op.kind, Kind::Store | Kind::Release) && e.op.meets(op)
        })
    }

    /// Ask for another order wherever `cpu`'s pending step races one already
    /// taken: for `cpu` before that step, or, where `cpu` cannot run there or
    /// another run has every order in which it goes first, for every CPU that can.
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
            enabled,
            wanted,
            asleep,
            ..
        } = &mut self.nodes[race.node]
        {
            let can = *enabled & bit(cpu) != 0;
            // One that is asleep only since it was tried here is wanted already.
            let slept = *wanted & bit(cpu) == 0 && asleep.iter().any(|(c, _)| *c == cpu);
            *wanted |= if can && !slept
            {
                bit(cpu)
            }
            else if !can && op.kind == Kind::Await
            {
                // The hold made what the step waits for.
                0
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
            if !op.kind.reads()
            {
                join(&mut clock, &seen.reads);
            }
        }
        for object in op.on.iter()
        {
            let seen = self.touched.entry(object).or_default();
            if op.kind.reads()
            {
                join(&mut seen.reads, &clock);
            }
            else
            {
                join(&mut seen.writes, &clock);
            }
        }
        self.clocks[cpu] = clock;
        if op.kind.reads()
        {
            let at = self.events.len();
            self.reads[cpu].extend(op.on.iter().map(|o| (o, at)));
        }
        else if matches!(op.kind, Kind::Store | Kind::Try)
        {
            self.reads[cpu].clear();
            self.turn[cpu] = None;
        }
        self.events.push(Event {
            cpu,
            op,
            number: self.counts[cpu],
            node,
        });
    }

    /// Choose the CPU that takes the next step; `running` just asked for one.
    ///
    /// Where every order is explored, a run ends as redundant once a busy-wait
    /// may go on: its last read did nothing but find that it must wait, and that
    /// read races the write waited for, so another run has the write first. A
    /// busy-wait nothing ends stays, and the end of the run finds its CPU stuck.
    pub fn next(&mut self, world: &World, running: usize) -> Next
    {
        assert!(
            self.events.len() < STEP_LIMIT,
            "livelock: {STEP_LIMIT} steps without an end"
        );
        let enabled = (0..CPUS)
            .filter(|&c| self.may_run(world, c))
            .fold(0, |m, c| m | bit(c));
        if let Some(draw) = &mut self.draw
        {
            if enabled == 0
            {
                return Next::Quiet;
            }
            let last = self.events.last().map(|event| event.op.kind);
            let cpu = draw.cpu(enabled, self.events.len(), last);
            self.take(cpu, 0);
            return Next::Cpu(cpu);
        }
        for cpu in 0..CPUS
        {
            self.ask_for_other_orders(cpu);
        }
        if (0..CPUS).any(|c| self.wait_is_over(c))
        {
            return Next::Redundant;
        }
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
        kind: Kind::Await,
        ready: Ready::Idle(cpu),
    });
}

/// One turn of a busy-wait. The first goes on, since the CPU's reads before the
/// loop are among those it follows. A turn that reads what the one before it
/// read waits until another CPU writes some of it ([`Explorer::next`]).
pub fn spin_loop()
{
    world::step(|explorer, cpu| {
        let reads = std::mem::take(&mut explorer.reads[cpu]);
        let since = reads.first().map_or(explorer.events.len(), |&(_, at)| at);
        let mut read: Vec<usize> = reads.into_iter().map(|(object, _)| object).collect();
        read.sort_unstable();
        read.dedup();
        assert!(read.len() <= SEEN, "a busy-wait reads too much");
        let mut on = Objects([0; SEEN]);
        on.0[..read.len()].copy_from_slice(&read);
        if explorer.turn[cpu].as_ref() != Some(&read)
        {
            explorer.turn[cpu] = Some(read);
            return Op::NONE;
        }
        Op {
            on,
            kind: Kind::Load,
            ready: Ready::Written(since),
        }
    });
}

/// The running CPU's last step, an exchange of `object`, gave `answer`. One that
/// wrote nothing is a read, for a busy-wait that repeats it and for one it would
/// end.
pub fn exchanged<V>(object: usize, answer: &Result<V, V>)
{
    world::with_explorer(|explorer| {
        let at = explorer.events.len() - 1;
        let event = &mut explorer.events[at];
        let cpu = event.cpu;
        if answer.is_ok()
        {
            event.op.kind = Kind::Store;
            explorer.reads[cpu].clear();
            explorer.turn[cpu] = None;
        }
        else
        {
            explorer.reads[cpu].push((object, at));
        }
    });
}

/// One of `of` ways for the running thread to go on.
pub fn choose(of: usize) -> usize
{
    world::with_explorer(|e| e.choose(of)).unwrap_or(0)
}

/// How much of a world is explored.
#[derive(Clone, Copy)]
pub enum Runs
{
    /// Every order of the conflicting steps, in at most this many runs.
    Every(usize),
    /// This many runs, drawn.
    Drawn(usize),
}

/// Run `run` over the orders of its CPUs' conflicting steps that `runs` asks
/// for, and return the number of runs. `run` sets the world up, runs it, and
/// checks its end.
pub fn explore(world: &'static World, runs: Runs, mut run: impl FnMut()) -> usize
{
    let most = match runs
    {
        Runs::Every(most) => most,
        Runs::Drawn(count) =>
        {
            world.explorer().draw = Some(Draw::new());
            for _ in 0..count
            {
                world.explorer().restart();
                run();
            }
            return count;
        }
    };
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

#[cfg(test)]
mod tests
{
    use super::{CPUS, Explorer, Kind, Runs, World, explore, idle, touch};
    use crate::host::Actor;
    use crate::sync::Spinlock;
    use std::collections::HashSet;
    use std::sync::{Arc, Mutex};

    /// The objects each CPU writes, in its order.
    type Writes = [Vec<usize>; CPUS];
    /// The CPUs that wrote each of the two objects, in the order they did.
    type Order = [Vec<usize>; 2];

    /// Every order of the writes of `left`, after those in `order`.
    fn orders_of(left: &Writes, order: &Order, all: &mut HashSet<Order>)
    {
        if left.iter().all(Vec::is_empty)
        {
            all.insert(order.clone());
        }
        for cpu in 0..CPUS
        {
            let (mut left, mut order) = (left.clone(), order.clone());
            if !left[cpu].is_empty()
            {
                let object = left[cpu].remove(0);
                order[object].push(cpu);
                orders_of(&left, &order, all);
            }
        }
    }

    // Defect guarded: a race asked for an order that the sleep set of its node
    // already held, and for no other, so the orders that needed another CPU's step
    // first were run in no run of an exploration that says it runs every order.
    #[test]
    fn every_order_of_the_conflicting_steps_is_run()
    {
        static IDLE: [Spinlock; CPUS] = [const { Spinlock::new() }; CPUS];
        let world = World::enter(CPUS);
        let most_two: Vec<Vec<usize>> = [&[][..], &[0], &[1], &[0, 0], &[0, 1], &[1, 0], &[1, 1]]
            .iter()
            .map(|writes| writes.to_vec())
            .collect();
        for of_first in &most_two
        {
            for of_second in &most_two
            {
                for of_third in &most_two
                {
                    let writes = [of_first.clone(), of_second.clone(), of_third.clone()];
                    let mut all = HashSet::new();
                    orders_of(&writes, &Order::default(), &mut all);
                    let mut met = HashSet::new();
                    *world.explorer() = Explorer::default();
                    explore(world, Runs::Every(1000), || {
                        world.begin(&[]);
                        let order = Arc::new(Mutex::new(Order::default()));
                        let actors = (0..CPUS).map(|cpu| {
                            let (own, order) = (writes[cpu].clone(), Arc::clone(&order));
                            Actor {
                                tcb: core::ptr::null_mut(),
                                on: Some(cpu),
                                program: Box::new(move || {
                                    for object in own
                                    {
                                        touch(object + 1, Kind::Store);
                                        order.lock().expect("no CPU panics")[object].push(cpu);
                                    }
                                    idle(cpu, &IDLE[cpu]);
                                }),
                            }
                        });
                        world.run(actors.collect(), || {
                            met.insert(order.lock().expect("no CPU panics").clone());
                        });
                    });
                    assert_eq!(met, all, "the CPUs write {writes:?}");
                }
            }
        }
    }
}
