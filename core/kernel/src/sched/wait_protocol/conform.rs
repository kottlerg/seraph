// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/wait_protocol/conform.rs

//! The kernel's wait code against the model.
//!
//! As the kernel's own code runs in a scene, the model follows it. Whenever no
//! CPU holds a lock, what the model says of the threads, the CPUs and the
//! objects ([`View`]) is read from the kernel's own structures. The model has
//! to have a state with that view which the CPUs that ran since the last one
//! can reach by its steps. When it has none, the two have diverged.
//!
//! Several states can fit one view, since the steps still to take and what a
//! claimant holds do not show; all of them are followed.

use super::model::{CPUS, Do, Kind, Model, Run, State, T, THREADS, Wait, key_of};
use super::stand::Told;
use core::fmt;
use std::collections::HashMap;

/// The kinds of step taken, each with one step of its kind.
pub type Kinds = HashMap<Kind, Do>;

/// A blocked thread's wait.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Waiting
{
    pub on: Wait,
    /// Its object's queue holds it, for an event to find.
    pub linked: bool,
    pub deadline: u8,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ThreadView
{
    pub run: Run,
    /// The CPU whose run queue links it.
    pub queued: Option<T>,
    pub waits: Option<Waiting>,
    /// The number of its waits, as the model counts them.
    pub number: u8,
    /// The caller it owes a reply.
    pub owes: Option<T>,
    /// A wake found it running.
    pub pending: bool,
    pub upcall: bool,
    /// A claimant has still to wake it. None reads this of a running thread,
    /// for which it is false here.
    pub pinned: bool,
    /// How many of its acts have ended, and how the last did.
    pub told: (u8, Option<Told>),
}

impl ThreadView
{
    pub const FREED: Self = Self {
        run: Run::Freed,
        queued: None,
        waits: None,
        number: 0,
        owes: None,
        pending: false,
        upcall: false,
        pinned: false,
        told: (0, None),
    };
}

/// What shows of a state, of the model and of the kernel.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct View
{
    pub threads: [ThreadView; THREADS],
    /// The thread each CPU runs, none for its idle thread, and its clock.
    pub cpus: [(Option<T>, u8); CPUS],
    /// What is there to take at each object; none once it is freed.
    pub objects: [Option<u8>; 4],
}

impl View
{
    fn of(state: &State) -> Self
    {
        Self {
            threads: state.threads.map(|th| {
                if th.run == Run::Freed
                {
                    return ThreadView::FREED;
                }
                ThreadView {
                    run: th.run,
                    queued: th.queued.then_some(th.on),
                    waits: (th.run == Run::Blocked).then_some(Waiting {
                        on: th.wait,
                        linked: th.linked.is_some(),
                        deadline: th.deadline,
                    }),
                    number: th.number,
                    owes: th.owes,
                    pending: th.pending,
                    upcall: th.upcall,
                    pinned: th.is_pinned() && th.run != Run::Running,
                    told: th.told_last(),
                }
            }),
            cpus: state.cpus.map(|cpu| (cpu.current, cpu.now)),
            objects: state
                .objects
                .map(|object| (!object.freed).then_some(object.level)),
        }
    }

    /// Whether a state with this view can still come to have the view `to`: a
    /// clock, a count of waits and a count of acts never go back.
    fn is_before(&self, to: &Self) -> bool
    {
        self.cpus.iter().zip(&to.cpus).all(|(a, b)| a.1 <= b.1)
            && self.threads.iter().zip(&to.threads).all(|(a, b)| {
                b.run == Run::Freed
                    || a.run != Run::Freed && a.number <= b.number && a.told.0 <= b.told.0
            })
    }
}

impl fmt::Display for View
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        for (at, th) in self.threads.iter().enumerate()
        {
            writeln!(f, "  t{at} {th:?}")?;
        }
        writeln!(f, "  cpus {:?} objects {:?}", self.cpus, self.objects)
    }
}

/// The model's states a scene has come to, and those that fit the kernel's.
pub struct Conform
{
    model: Model,
    states: Vec<State>,
    views: Vec<View>,
    /// By a state's hash, its place in `states`.
    places: HashMap<u64, usize>,
    /// The states one step of a CPU leads to, once looked for.
    next: HashMap<(usize, usize), Vec<usize>>,
    fits: Vec<usize>,
    /// The CPUs that ran since `fits` was made.
    ran: [bool; CPUS],
    taken: Kinds,
}

impl Conform
{
    pub fn new(model: Model) -> Self
    {
        Self {
            model,
            states: Vec::new(),
            views: Vec::new(),
            places: HashMap::new(),
            next: HashMap::new(),
            fits: Vec::new(),
            ran: [false; CPUS],
            taken: Kinds::new(),
        }
    }

    /// A run starts.
    pub fn begin(&mut self)
    {
        let start = self.place(&self.model.start());
        self.fits = vec![start];
        self.ran = [false; CPUS];
    }

    pub fn note_ran(&mut self, cpu: usize)
    {
        self.ran[cpu] = true;
    }

    /// The kinds of step the runs so far took.
    pub fn taken(&self) -> &Kinds
    {
        &self.taken
    }

    fn place(&mut self, state: &State) -> usize
    {
        let key = key_of(state);
        *self.places.entry(key).or_insert_with(|| {
            self.states.push(*state);
            self.views.push(View::of(state));
            self.states.len() - 1
        })
    }

    fn after(&mut self, at: usize, cpu: usize) -> Vec<usize>
    {
        if let Some(next) = self.next.get(&(at, cpu))
        {
            return next.clone();
        }
        let mut out = Vec::new();
        let state = self.states[at];
        if let Err(broken) = self.model.steps(&state, cpu, &mut out)
        {
            panic!(
                "the model breaks {broken:?} at cpu{cpu} {:?}",
                state.next_of(cpu)
            );
        }
        let next: Vec<usize> = out.iter().map(|to| self.place(to)).collect();
        self.next.insert((at, cpu), next.clone());
        next
    }

    /// The kernel's state now has the view `view`: follow it.
    pub fn observe(&mut self, view: &View) -> Result<(), String>
    {
        // Each state reached, and the step that led there.
        let mut reached: HashMap<usize, Option<(usize, usize)>> =
            self.fits.iter().map(|&at| (at, None)).collect();
        let mut left = self.fits.clone();
        let ran = self.ran;
        while let Some(at) = left.pop()
        {
            for cpu in (0..CPUS).filter(|&cpu| ran[cpu])
            {
                for to in self.after(at, cpu)
                {
                    if !reached.contains_key(&to) && self.views[to].is_before(view)
                    {
                        reached.insert(to, Some((at, cpu)));
                        left.push(to);
                    }
                }
            }
        }
        let fits: Vec<usize> = reached
            .keys()
            .copied()
            .filter(|&at| self.views[at] == *view)
            .collect();
        if fits.is_empty()
        {
            return Err(self.divergence(view, reached.keys().copied()));
        }
        for &fit in &fits
        {
            let mut at = fit;
            while let Some(&Some((from, cpu))) = reached.get(&at)
            {
                if let Some(step) = self.states[from].next_of(cpu)
                {
                    self.taken.insert(step.kind(), step);
                }
                // The rest of the way was noted with another state.
                reached.insert(at, None);
                at = from;
            }
        }
        self.fits = fits;
        self.ran = [false; CPUS];
        Ok(())
    }

    /// The kernel's CPUs have no step left: nor has the model in one of the
    /// states that fit.
    pub fn end(&mut self, view: &View) -> Result<(), String>
    {
        self.ran = [true; CPUS];
        self.observe(view)?;
        let ended = self
            .fits
            .clone()
            .into_iter()
            .any(|at| (0..CPUS).all(|cpu| self.after(at, cpu).is_empty()));
        if ended
        {
            Ok(())
        }
        else
        {
            Err(format!("the run ended where the model goes on, at\n{view}"))
        }
    }

    fn divergence(&self, view: &View, reached: impl Iterator<Item = usize>) -> String
    {
        let apart = |at: usize| {
            let own = &self.views[at];
            let threads = own
                .threads
                .iter()
                .zip(&view.threads)
                .filter(|(a, b)| a != b);
            let cpus = own.cpus.iter().zip(&view.cpus).filter(|(a, b)| a != b);
            let objects = own
                .objects
                .iter()
                .zip(&view.objects)
                .filter(|(a, b)| a != b);
            threads.count() + cpus.count() + objects.count()
        };
        let nearest = reached
            .min_by_key(|&at| apart(at))
            .expect("the last states");
        let next: Vec<_> = (0..CPUS)
            .map(|cpu| self.states[nearest].next_of(cpu))
            .collect();
        format!(
            "the kernel left the model: cpus {:?} ran since the last view\n\
             the kernel is at\n{view}the model at\n{}and goes on with {next:?}",
            self.ran, self.views[nearest]
        )
    }
}
