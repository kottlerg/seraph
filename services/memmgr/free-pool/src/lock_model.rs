// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/memmgr/free-pool/src/lock_model.rs

//! An exhaustive schedule model of [`crate::lock::SpinRwLock`]'s take and release
//! protocols: each thread is a step machine over the lock's shared words, and
//! a depth-first search runs every interleaving of its steps, checking that
//! no shared hold overlaps an exclusive one, that no two exclusive holds
//! overlap, and that every reachable state can still finish (no deadlock).
//!
//! A step is one access to a shared word, taken in one sequentially
//! consistent order: the accesses the protocol's exclusion rests on (the
//! shared taker's mark and its read of the flag, the exclusive taker's flag
//! store and its read of each mark) are `SeqCst` in the lock, which is what
//! makes that order the hardware's; the fences themselves are reviewed, not
//! modelled. A spin is a step enabled only once the word it waits on allows
//! it. The ticket is modelled as a flag an exclusive taker sets, since
//! exclusion and progress do not depend on the order takers are served in.

use std::collections::HashSet;

/// Where a shared taker is in its protocol.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Reader
{
    /// About to mark its slot.
    Mark,
    /// Marked; about to read the flag.
    Check,
    /// Found the flag set; about to take its mark back.
    Unmark,
    /// Waiting for the flag to clear.
    Wait,
    /// Holds the lock shared; about to release its mark.
    Held,
    /// Released; `rounds` counts down to the next take.
    Done,
}

/// Where an exclusive taker is in its protocol.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Writer
{
    /// About to draw the ticket (waits for it to be free).
    Ticket,
    /// Holds the ticket; about to set the flag.
    Announce,
    /// Waiting for the reader slot `i` to read zero.
    Scan(usize),
    /// Holds the lock exclusively; about to clear the flag.
    Held,
    /// Flag cleared; about to release the ticket.
    Unticket,
    /// Released.
    Done,
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct State
{
    pending: bool,
    ticket: bool,
    slots: Vec<u32>,
    /// Each reader's place, the slot it marks, and its takes left.
    readers: Vec<(Reader, usize, u8)>,
    /// Each writer's place and its takes left.
    writers: Vec<(Writer, u8)>,
}

/// The protocol a shared taker follows: the lock's, or one that reads the
/// flag before it marks its slot.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ReaderOrder
{
    MarkThenCheck,
    CheckThenMark,
}

impl State
{
    fn new(reader_slots: &[usize], writers: usize, slots: usize, rounds: u8) -> Self
    {
        Self {
            pending: false,
            ticket: false,
            slots: vec![0; slots],
            readers: reader_slots
                .iter()
                .map(|&s| (Reader::Mark, s, rounds))
                .collect(),
            writers: vec![(Writer::Ticket, rounds); writers],
        }
    }

    fn finished(&self) -> bool
    {
        self.readers.iter().all(|r| r.0 == Reader::Done)
            && self.writers.iter().all(|w| w.0 == Writer::Done)
    }

    /// The states one step of each enabled thread leads to.
    fn successors(&self, order: ReaderOrder) -> Vec<State>
    {
        let mut next = Vec::new();
        for i in 0..self.readers.len()
        {
            if let Some(s) = self.step_reader(i, order)
            {
                next.push(s);
            }
        }
        for i in 0..self.writers.len()
        {
            if let Some(s) = self.step_writer(i)
            {
                next.push(s);
            }
        }
        next
    }

    fn step_reader(&self, i: usize, order: ReaderOrder) -> Option<State>
    {
        let mut s = self.clone();
        let (place, slot, rounds) = s.readers[i];
        let place = match (place, order)
        {
            (Reader::Done, _) => return None,
            (Reader::Mark, ReaderOrder::MarkThenCheck)
            | (Reader::Unmark, ReaderOrder::CheckThenMark) =>
            {
                s.slots[slot] += 1;
                if order == ReaderOrder::MarkThenCheck
                {
                    Reader::Check
                }
                else
                {
                    Reader::Held
                }
            }
            (Reader::Check, ReaderOrder::MarkThenCheck) =>
            {
                if s.pending
                {
                    Reader::Unmark
                }
                else
                {
                    Reader::Held
                }
            }
            (Reader::Unmark, ReaderOrder::MarkThenCheck) =>
            {
                s.slots[slot] -= 1;
                Reader::Wait
            }
            (Reader::Wait, ReaderOrder::MarkThenCheck)
            | (Reader::Mark, ReaderOrder::CheckThenMark) =>
            {
                if s.pending
                {
                    return None;
                }
                if order == ReaderOrder::MarkThenCheck
                {
                    Reader::Mark
                }
                else
                {
                    Reader::Unmark
                }
            }
            (Reader::Held, _) =>
            {
                s.slots[slot] -= 1;
                if rounds > 1
                {
                    s.readers[i].2 = rounds - 1;
                    Reader::Mark
                }
                else
                {
                    Reader::Done
                }
            }
            (Reader::Check | Reader::Wait, ReaderOrder::CheckThenMark) =>
            {
                unreachable!("the reversed order has no such place")
            }
        };
        s.readers[i].0 = place;
        Some(s)
    }

    fn step_writer(&self, i: usize) -> Option<State>
    {
        let mut s = self.clone();
        let (place, rounds) = s.writers[i];
        let place = match place
        {
            Writer::Done => return None,
            Writer::Ticket =>
            {
                if s.ticket
                {
                    return None;
                }
                s.ticket = true;
                Writer::Announce
            }
            Writer::Announce =>
            {
                s.pending = true;
                Writer::Scan(0)
            }
            Writer::Scan(k) =>
            {
                if k == s.slots.len()
                {
                    Writer::Held
                }
                else if s.slots[k] != 0
                {
                    return None;
                }
                else
                {
                    Writer::Scan(k + 1)
                }
            }
            Writer::Held =>
            {
                s.pending = false;
                Writer::Unticket
            }
            Writer::Unticket =>
            {
                s.ticket = false;
                if rounds > 1
                {
                    s.writers[i].1 = rounds - 1;
                    Writer::Ticket
                }
                else
                {
                    Writer::Done
                }
            }
        };
        s.writers[i].0 = place;
        Some(s)
    }

    /// Whether the state breaks exclusion: a writer holds the lock beside a
    /// reader or another writer.
    fn violates(&self) -> bool
    {
        let writers = self.writers.iter().filter(|w| w.0 == Writer::Held).count();
        let readers = self.readers.iter().filter(|r| r.0 == Reader::Held).count();
        writers > 1 || (writers == 1 && readers > 0)
    }
}

/// What the search found.
#[derive(Debug, PartialEq, Eq)]
enum Outcome
{
    /// Every reachable state keeps exclusion and can finish.
    Sound,
    /// Some reachable state breaks exclusion.
    Overlap,
    /// Some reachable unfinished state has no enabled step.
    Deadlock,
}

/// Run every interleaving from `start` under `order`.
fn explore(start: State, order: ReaderOrder) -> Outcome
{
    let mut seen = HashSet::new();
    let mut stack = vec![start];
    while let Some(s) = stack.pop()
    {
        if !seen.insert(s.clone())
        {
            continue;
        }
        if s.violates()
        {
            return Outcome::Overlap;
        }
        let next = s.successors(order);
        if next.is_empty() && !s.finished()
        {
            return Outcome::Deadlock;
        }
        stack.extend(next);
    }
    Outcome::Sound
}

#[test]
fn two_readers_and_a_writer_keep_exclusion_and_finish()
{
    let s = State::new(&[0, 1], 1, 2, 2);
    assert_eq!(explore(s, ReaderOrder::MarkThenCheck), Outcome::Sound);
}

#[test]
fn a_reader_and_two_writers_keep_exclusion_and_finish()
{
    let s = State::new(&[0], 2, 1, 2);
    assert_eq!(explore(s, ReaderOrder::MarkThenCheck), Outcome::Sound);
}

// Two readers that share one slot: each mark is a count, so one reader's
// release leaves the other's mark standing.
#[test]
fn readers_sharing_a_slot_keep_exclusion_and_finish()
{
    let s = State::new(&[0, 0], 1, 1, 2);
    assert_eq!(explore(s, ReaderOrder::MarkThenCheck), Outcome::Sound);
}

// Defect caught: a shared taker that reads the flag before it marks its
// slot, so an exclusive taker can set the flag and scan the slot between the
// two and both enter. The model must find the overlap, or it checks nothing.
#[test]
fn a_reader_that_checks_before_it_marks_is_caught()
{
    let s = State::new(&[0], 1, 1, 1);
    assert_eq!(explore(s, ReaderOrder::CheckThenMark), Outcome::Overlap);
}
