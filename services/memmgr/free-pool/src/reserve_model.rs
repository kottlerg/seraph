// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/memmgr/free-pool/src/reserve_model.rs

//! An exhaustive schedule model of the admission of a demand fault served
//! under the ledger lock held shared ([`crate::Ledger::fault_shared`]): each
//! fault is a step machine over the words its admission changes (the subtree
//! count of each node of its record's chain, checked against the node's max
//! by [`crate::budget::reserve`]; the node's own count; and the pages on the
//! caches, checked against the room the free pages leave by
//! [`crate::FreePool::reserve_listed`]), and a depth-first search runs every
//! interleaving of their steps and of the sections of an exclusive holder,
//! which runs only while no fault is in its admission, as the lock makes it.
//! A fault backs a window of one chunk or more, each chunk admitted in turn
//! under the same hold, a refusal ending the window with the chunks before it
//! charged.
//! It checks that no reservation raises a subtree past its max, nor takes the
//! selectable pages below the floor, beyond where the last exclusive section
//! left them; that whenever no fault is in its admission, every count equals
//! the charges admitted and every page is in one account; and that every
//! reachable state can finish.
//!
//! A step is one access to one word, a compare-and-swap whole. The words are
//! relaxed atomics in the ledger: no other word is read through them, and the
//! lock orders every shared section before the next exclusive one, so a
//! single order of the accesses is what the hardware gives.

use std::collections::HashSet;

/// The nodes of the chain: the faulting record's node first, its parent,
/// then the top.
const NODES: usize = 3;

/// No max.
const NO_MAX: u64 = u64::MAX;

/// Where a fault is in its admission.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Fault
{
    /// About to raise the subtree of node `i` against its max.
    Raise(usize),
    /// Found room at node `i` in a read of its subtree; about to add
    /// (the [`Variant::CheckThenAdd`] defect).
    Add(usize),
    /// Refused above node `i`; about to lower its subtree again.
    Lower(usize),
    /// The chain is raised; about to raise the node's own count.
    Own,
    /// About to take its pages off the cached ones against the room.
    Take,
    /// Found room in a read of the cached pages; about to take them (the
    /// [`Variant::CheckThenTake`] defect).
    Taken,
    /// The cached pages refused; about to lower the own count.
    Unown,
    /// Admitted: the pages of every chunk of its window are charged and off
    /// the cache.
    Charged,
    /// Refused at a chunk: the chunks before it are charged, every count of
    /// the refused one as it was.
    Refused,
    /// Its charge was released by an exclusive section.
    Released,
}

impl Fault
{
    /// Whether the fault is in its admission, between its first step and its
    /// outcome, `admitted` chunks of its window charged: one about to raise
    /// its record's node for its first chunk has changed nothing yet, so it
    /// stands for a fault whose shared hold is still to be taken.
    fn in_flight(self, admitted: usize) -> bool
    {
        !(self.ended() || self == Self::Raise(0) && admitted == 0)
    }

    /// Whether the fault has its outcome.
    fn ended(self) -> bool
    {
        matches!(self, Self::Charged | Self::Refused | Self::Released)
    }
}

/// A section of the exclusive holder.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Section
{
    /// Lower the max of node `i` to its subtree less one page.
    LowerMax(usize),
    /// Release the first charged fault's charge, its pages back to the pool.
    Release,
    /// Move this many pooled pages onto a cache, as a refill does.
    Refill(u64),
    /// Move every cached page to the pool, as a drain does.
    Drain,
}

/// The admission the faults follow: the ledger's, or one with a defect the
/// model must catch.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Variant
{
    /// Each bound checked and changed by one compare-and-swap.
    Cas,
    /// A subtree read, checked against its max, then raised by an add.
    CheckThenAdd,
    /// A rollback that leaves the record's own node raised.
    SkipRollback,
    /// The cached pages read, checked against the room, then lowered.
    CheckThenTake,
    /// A refusal of a later chunk of a window that declines the whole
    /// fault, the chunks before it left charged but not counted as backed.
    DropPrefix,
}

/// What the model starts from.
struct Model
{
    variant: Variant,
    /// The pages each chunk of a fault's window charges.
    faults: Vec<u64>,
    /// The chunks of each fault's window.
    chunks: Vec<usize>,
    max: [u64; NODES],
    /// The subtree counts and the own count the faults find, charged before.
    base: [u64; NODES],
    base_own: u64,
    pooled: u64,
    listed: u64,
    /// The free pages a charge must leave ([`crate::Ledger::growth_floor`]).
    floor: u64,
    sections: Vec<Section>,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct State
{
    subtree: [u64; NODES],
    max: [u64; NODES],
    own: u64,
    pooled: u64,
    listed: u64,
    /// Each fault's place, the word it read for a defect's later step, and
    /// the chunks of its window charged.
    faults: Vec<(Fault, u64, usize)>,
    /// The exclusive sections not yet run.
    sections: usize,
    /// The subtrees and the selectable pages the last exclusive section left,
    /// or the start.
    epoch: ([u64; NODES], u64),
}

/// What the search found.
#[derive(Debug, PartialEq, Eq)]
enum Outcome
{
    /// Every reachable state keeps every bound and account, and can finish.
    Sound,
    /// A reservation raised a subtree past its max.
    OverMax,
    /// A reservation took the selectable pages below the floor.
    UnderFloor,
    /// With no fault in its admission, a count or an account is off.
    Inconsistent,
    /// Some reachable unfinished state has no enabled step.
    Deadlock,
}

impl Model
{
    fn start(&self) -> State
    {
        State {
            subtree: self.base,
            max: self.max,
            own: self.base_own,
            pooled: self.pooled,
            listed: self.listed,
            faults: vec![(Fault::Raise(0), 0, 0); self.faults.len()],
            sections: 0,
            epoch: (self.base, self.pooled + self.listed),
        }
    }

    /// The room the free pages leave a take of cached pages, with
    /// `selectable` selectable pages.
    const fn room(&self, selectable: u64) -> u64
    {
        selectable.saturating_sub(self.floor)
    }

    fn finished(&self, s: &State) -> bool
    {
        s.sections == self.sections.len() && s.faults.iter().all(|f| f.0.ended())
    }

    /// The states one step of each enabled actor leads to.
    fn successors(&self, s: &State) -> Vec<State>
    {
        let mut next: Vec<State> = (0..s.faults.len())
            .filter_map(|i| self.step_fault(s, i))
            .collect();
        if s.sections < self.sections.len() && s.faults.iter().all(|f| !f.0.in_flight(f.2))
        {
            next.push(self.step_section(s));
        }
        next
    }

    fn step_fault(&self, s: &State, i: usize) -> Option<State>
    {
        let mut n = s.clone();
        let pages = self.faults[i];
        let (place, read, admitted) = n.faults[i];
        let fits = |subtree: u64, max: u64| max == NO_MAX || subtree + pages <= max;
        let refused_at = |node: usize| {
            if node == 0
            {
                Fault::Refused
            }
            else
            {
                Fault::Lower(node - 1)
            }
        };
        let raised = |node: usize| {
            if node + 1 == NODES
            {
                Fault::Own
            }
            else
            {
                Fault::Raise(node + 1)
            }
        };
        let (place, read) = match place
        {
            Fault::Raise(k) if self.variant == Variant::CheckThenAdd =>
            {
                if fits(n.subtree[k], n.max[k])
                {
                    (Fault::Add(k), 0)
                }
                else
                {
                    (refused_at(k), 0)
                }
            }
            Fault::Raise(k) =>
            {
                if fits(n.subtree[k], n.max[k])
                {
                    n.subtree[k] += pages;
                    (raised(k), 0)
                }
                else
                {
                    (refused_at(k), 0)
                }
            }
            Fault::Add(k) =>
            {
                n.subtree[k] += pages;
                (raised(k), 0)
            }
            Fault::Lower(k) =>
            {
                if !(k == 0 && self.variant == Variant::SkipRollback)
                {
                    n.subtree[k] -= pages;
                }
                (refused_at(k), 0)
            }
            Fault::Own =>
            {
                n.own += pages;
                (Fault::Take, 0)
            }
            Fault::Take =>
            {
                let room = n.listed >= pages && self.room(n.pooled + n.listed) >= pages;
                match (room, self.variant)
                {
                    (false, _) => (Fault::Unown, 0),
                    (true, Variant::CheckThenTake) => (Fault::Taken, n.listed),
                    (true, _) =>
                    {
                        n.listed -= pages;
                        (Fault::Charged, 0)
                    }
                }
            }
            Fault::Taken =>
            {
                // The take found its room in the read; another take since may
                // have spent it.
                debug_assert!(read >= pages);
                n.listed = n.listed.saturating_sub(pages);
                (Fault::Charged, 0)
            }
            Fault::Unown =>
            {
                n.own -= pages;
                (Fault::Lower(NODES - 1), 0)
            }
            Fault::Charged | Fault::Refused | Fault::Released => return None,
        };
        let (place, admitted) = self.window_step(i, place, admitted);
        n.faults[i] = (place, read, admitted);
        Some(n)
    }

    /// Fault `i`'s place and charged chunks once a step took it to `place`
    /// with `admitted` chunks charged before: a chunk charged, the window's
    /// next one is admitted under the same hold, or the fault ends; a refusal
    /// of a later chunk leaves the chunks before it charged.
    fn window_step(&self, i: usize, place: Fault, admitted: usize) -> (Fault, usize)
    {
        match place
        {
            Fault::Charged if admitted + 1 < self.chunks[i] => (Fault::Raise(0), admitted + 1),
            Fault::Charged => (Fault::Charged, admitted + 1),
            Fault::Refused if self.variant == Variant::DropPrefix => (Fault::Refused, 0),
            Fault::Raise(_)
            | Fault::Add(_)
            | Fault::Lower(_)
            | Fault::Own
            | Fault::Take
            | Fault::Taken
            | Fault::Unown
            | Fault::Refused
            | Fault::Released => (place, admitted),
        }
    }

    fn step_section(&self, s: &State) -> State
    {
        let mut n = s.clone();
        match self.sections[n.sections]
        {
            Section::LowerMax(k) => n.max[k] = n.subtree[k].saturating_sub(1),
            Section::Release =>
            {
                if let Some(i) = n
                    .faults
                    .iter()
                    .position(|f| matches!(f.0, Fault::Charged | Fault::Refused) && f.2 > 0)
                {
                    let pages = self.faults[i] * n.faults[i].2 as u64;
                    for subtree in &mut n.subtree
                    {
                        *subtree -= pages;
                    }
                    n.own -= pages;
                    n.pooled += pages;
                    n.faults[i].0 = Fault::Released;
                }
            }
            Section::Refill(pages) =>
            {
                let pages = pages.min(n.pooled);
                n.pooled -= pages;
                n.listed += pages;
            }
            Section::Drain =>
            {
                n.pooled += n.listed;
                n.listed = 0;
            }
        }
        n.sections += 1;
        n.epoch = (n.subtree, n.pooled + n.listed);
        n
    }

    /// The bound or account the state breaks, if any.
    fn violation(&self, s: &State) -> Option<Outcome>
    {
        let (start, selectable) = s.epoch;
        if (0..NODES).any(|k| s.subtree[k] > s.max[k].max(start[k]))
        {
            return Some(Outcome::OverMax);
        }
        if s.pooled + s.listed < selectable.min(self.floor)
        {
            return Some(Outcome::UnderFloor);
        }
        if s.faults.iter().any(|f| f.0.in_flight(f.2))
        {
            return None;
        }
        let charged: u64 = s
            .faults
            .iter()
            .zip(&self.faults)
            .filter(|(f, _)| f.0 != Fault::Released)
            .map(|(f, &pages)| pages * f.2 as u64)
            .sum();
        let total = self.pooled + self.listed;
        let consistent = (0..NODES).all(|k| s.subtree[k] == self.base[k] + charged)
            && s.own == self.base_own + charged
            && s.pooled + s.listed + charged == total;
        (!consistent).then_some(Outcome::Inconsistent)
    }

    /// Run every interleaving from the start.
    fn explore(&self) -> Outcome
    {
        let mut seen = HashSet::new();
        let mut stack = vec![self.start()];
        while let Some(s) = stack.pop()
        {
            if !seen.insert(s.clone())
            {
                continue;
            }
            if let Some(outcome) = self.violation(&s)
            {
                return outcome;
            }
            let next = self.successors(&s);
            if next.is_empty() && !self.finished(&s)
            {
                return Outcome::Deadlock;
            }
            stack.extend(next);
        }
        Outcome::Sound
    }
}

/// Three faults whose pages pass both the max of the record's parent and the
/// room the floor leaves, beside the exclusive sections that move each bound:
/// a max lowered below its subtree, a charge released, a refill and a drain.
fn contended(variant: Variant) -> Model
{
    Model {
        variant,
        faults: vec![2, 2, 1],
        chunks: vec![1; 3],
        max: [4, 5, NO_MAX],
        base: [0, 1, 3],
        base_own: 0,
        pooled: 2,
        listed: 4,
        floor: 2,
        sections: vec![
            Section::Refill(1),
            Section::Release,
            Section::LowerMax(1),
            Section::Drain,
        ],
    }
}

#[test]
fn faults_admitted_at_once_keep_every_max_the_floor_and_the_accounts()
{
    assert_eq!(contended(Variant::Cas).explore(), Outcome::Sound);
}

// Every fault fits each bound alone, and only some fit together: two faults
// race at the parent's max and at the room on the caches.
#[test]
fn faults_that_fit_alone_race_for_the_last_room()
{
    let m = Model {
        faults: vec![2, 2],
        max: [NO_MAX, 3, NO_MAX],
        base: [0, 0, 0],
        listed: 4,
        pooled: 0,
        floor: 1,
        sections: vec![Section::Release],
        ..contended(Variant::Cas)
    };
    assert_eq!(m.explore(), Outcome::Sound);
    let m = Model {
        max: [NO_MAX; NODES],
        floor: 2,
        ..m
    };
    assert_eq!(m.explore(), Outcome::Sound);
}

// Defect caught: a subtree read and checked against its max, then raised by
// an add, so two faults that each found room raise it past the max together.
#[test]
fn a_check_then_add_of_a_subtree_is_caught()
{
    assert_eq!(contended(Variant::CheckThenAdd).explore(), Outcome::OverMax);
}

// Defect caught: a rollback that leaves the record's own node raised, so a
// refused fault stays counted there.
#[test]
fn a_rollback_that_skips_a_node_is_caught()
{
    assert_eq!(
        contended(Variant::SkipRollback).explore(),
        Outcome::Inconsistent
    );
}

// Defect caught: the cached pages read and checked against the room, then
// taken, so two faults that each found room take the pool below the floor.
#[test]
fn a_check_then_take_of_the_cached_pages_is_caught()
{
    let m = Model {
        faults: vec![2, 2],
        max: [NO_MAX; NODES],
        base: [0, 0, 0],
        listed: 4,
        pooled: 0,
        floor: 2,
        sections: vec![Section::Release],
        ..contended(Variant::CheckThenTake)
    };
    assert_eq!(m.explore(), Outcome::UnderFloor);
}

// Windows of two and three chunks, each chunk admitted in turn under one
// hold, beside the exclusive sections: a later chunk refused at the parent's
// max or at the room on the caches ends its window with the chunks before it
// charged, and every bound and account holds.
#[test]
fn windows_admitted_chunk_by_chunk_keep_every_max_the_floor_and_the_accounts()
{
    let m = Model {
        faults: vec![1, 1],
        chunks: vec![2, 3],
        ..contended(Variant::Cas)
    };
    assert_eq!(m.explore(), Outcome::Sound);
}

// Defect caught: a window whose later chunk is refused declines the whole
// fault, so the chunks before it stay charged with no backing to count them.
#[test]
fn a_window_that_drops_its_charged_chunks_on_a_later_refusal_is_caught()
{
    let m = Model {
        faults: vec![1, 1],
        chunks: vec![2, 3],
        ..contended(Variant::DropPrefix)
    };
    assert_eq!(m.explore(), Outcome::Inconsistent);
}
