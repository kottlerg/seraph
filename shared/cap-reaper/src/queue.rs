// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/cap-reaper/src/queue.rs

//! What a [`Reaper`](crate::Reaper) has to do and what it has done
//! ([`ReapQueue`]), and the storage for it ([`Room`]).

use std::collections::VecDeque;

use crate::Reap;

/// The ends handed over, and the reports of those finished.
///
/// The invariant, host-tested: the ends waiting, in a turn, and reported but
/// not taken are at most those promised, and both buffers hold room for the
/// promised, so no call allocates: the storage for more is a [`Room`], made
/// with the queue's lock not held. An unfinished end goes to the tail
/// ([`ReapQueue::again`]), so the capabilities one client derived put one turn,
/// not their whole number, ahead of another client's.
#[derive(Debug)]
pub(crate) struct ReapQueue<D, R, const N: usize>
{
    room: Room<D, R, N>,
    promised: usize,
}

/// The ends the first storage holds.
const FIRST_ROOM: usize = 8;

/// The buffers of a [`ReapQueue`].
#[derive(Debug)]
pub(crate) struct Room<D, R, const N: usize>
{
    waiting: VecDeque<Reap<D, N>>,
    done: Vec<R>,
}

impl<D, R, const N: usize> Room<D, R, N>
{
    /// Empty buffers for `ends` ends; `None` when the heap cannot hold them.
    pub(crate) fn new(ends: usize) -> Option<Self>
    {
        let mut waiting = VecDeque::new();
        let mut done = Vec::new();
        waiting.try_reserve_exact(ends).ok()?;
        done.try_reserve_exact(ends).ok()?;
        Some(Self { waiting, done })
    }

    /// How many ends both buffers hold.
    fn ends(&self) -> usize
    {
        self.waiting.capacity().min(self.done.capacity())
    }
}

impl<D, R, const N: usize> ReapQueue<D, R, N>
{
    /// Nothing to reap.
    pub(crate) const fn new() -> Self
    {
        Self {
            room: Room {
                waiting: VecDeque::new(),
                done: Vec::new(),
            },
            promised: 0,
        }
    }

    /// Promise room for one more end.
    ///
    /// # Errors
    /// The buffers are full, nothing is promised, and a [`Room`] for the
    /// number of ends returned, twice what is promised now, gives the queue
    /// more ([`ReapQueue::adopt`]).
    pub(crate) fn promise(&mut self) -> Result<(), usize>
    {
        let need = self.promised.saturating_add(1);
        if self.room.ends() < need
        {
            return Err(self.promised.saturating_mul(2).max(FIRST_ROOM));
        }
        self.promised = need;
        Ok(())
    }

    /// Go on in the buffers of `room` when they hold more than the queue's:
    /// the buffers no longer used, for the caller to drop with the lock not
    /// held.
    pub(crate) fn adopt(&mut self, mut room: Room<D, R, N>) -> Room<D, R, N>
    {
        if room.ends() > self.room.ends()
        {
            // Within the new buffers' room, so neither allocates.
            room.waiting.append(&mut self.room.waiting);
            room.done.append(&mut self.room.done);
            core::mem::swap(&mut room, &mut self.room);
        }
        room
    }

    /// Take back a promise no end will use.
    pub(crate) fn withdraw(&mut self)
    {
        self.promised = self.promised.saturating_sub(1);
    }

    /// The ends room is promised for.
    #[cfg(test)]
    pub(crate) const fn promised(&self) -> usize
    {
        self.promised
    }

    /// Hand over an end room was promised for.
    pub(crate) fn hand(&mut self, end: Reap<D, N>)
    {
        self.room.waiting.push_back(end);
    }

    /// The end whose turn it is, which goes back with [`ReapQueue::again`] or
    /// is accounted for with [`ReapQueue::finished`].
    pub(crate) fn take_next(&mut self) -> Option<Reap<D, N>>
    {
        self.room.waiting.pop_front()
    }

    /// Put an unfinished end behind the others.
    pub(crate) fn again(&mut self, end: Reap<D, N>)
    {
        self.room.waiting.push_back(end);
    }

    /// An end is finished: keep its `report` for the server to take, or, with
    /// none, use up its promise.
    pub(crate) fn finished(&mut self, report: Option<R>)
    {
        match report
        {
            Some(report) => self.room.done.push(report),
            None => self.withdraw(),
        }
    }

    /// Take one report, its promise used up.
    pub(crate) fn take_done(&mut self) -> Option<R>
    {
        let report = self.room.done.pop()?;
        self.withdraw();
        Some(report)
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::End;
    use crate::reap::tests::Trees;

    /// A promise of `q`'s, more storage made for it as the server's thread does.
    fn promise<const N: usize>(q: &mut ReapQueue<u32, u32, N>)
    {
        while let Err(ends) = q.promise()
        {
            let old = q.adopt(Room::new(ends).unwrap());
            assert!(old.waiting.is_empty() && old.done.is_empty());
        }
    }

    /// One turn over `q`, every finished end reported; what it finished.
    fn turn(trees: &mut Trees, q: &mut ReapQueue<u32, u32, 1>) -> Option<u32>
    {
        match trees.turn(q.take_next()?)
        {
            Ok(what) =>
            {
                q.finished(Some(what));
                q.take_done()
            }
            Err(rest) =>
            {
                q.again(rest);
                None
            }
        }
    }

    // Defect caught: one client's tree of derived capabilities holding back
    // the clean-up of another's, handed over after it.
    #[test]
    fn a_large_tree_puts_one_turn_ahead_of_another_clients_end()
    {
        let mut q = ReapQueue::new();
        let mut trees = Trees::new(10, &[(10, 1_000), (20, 1)]);
        for (what, slot) in [(1, 10), (2, 20)]
        {
            promise(&mut q);
            q.hand(Reap::new(what, [(slot, End::Revoke)]));
        }
        assert_eq!(turn(&mut trees, &mut q), None);
        assert_eq!(
            turn(&mut trees, &mut q),
            Some(2),
            "the second turn ends the other"
        );
        let mut turns = 2;
        while turn(&mut trees, &mut q).is_none()
        {
            turns += 1;
            assert!(turns < 200, "the large tree never ends");
        }
        assert_eq!(trees.slots, []);
        assert!(q.take_next().is_none());
        assert_eq!(q.promised, 0);
    }

    // Defect caught: a hand-over that allocates, so the end of what a client
    // held fails or its capabilities are lost when the heap is spent.
    #[test]
    fn room_for_every_promised_end_is_held_from_its_promise()
    {
        let mut q: ReapQueue<u32, u32, 3> = ReapQueue::new();
        for round in 0..3
        {
            for n in 0..50
            {
                promise(&mut q);
                assert!(q.room.waiting.capacity() >= q.promised);
                assert!(q.room.done.capacity() >= q.promised);
                assert_eq!(q.promised, n + 1);
            }
            let (waiting, done) = (q.room.waiting.capacity(), q.room.done.capacity());
            for what in 0..50
            {
                q.hand(Reap::new(what, [(0, End::Delete); 3]));
            }
            while let Some(end) = q.take_next()
            {
                let (what, _) = end.turn(&mut |_| Ok(()), &mut |_| Ok(())).unwrap();
                q.finished(Some(what));
            }
            assert_eq!(
                (waiting, done),
                (q.room.waiting.capacity(), q.room.done.capacity())
            );
            let mut taken = 0;
            while q.take_done().is_some()
            {
                taken += 1;
            }
            assert_eq!((taken, q.promised), (50, 0), "round {round}");
        }
        promise(&mut q);
        q.withdraw();
        assert_eq!(q.promised, 0);
    }

    // Defect caught: a promise made while an end is in its turn, or while a
    // report waits to be taken, that leaves too little room for them all, or
    // an end without a report that keeps its room for good.
    #[test]
    fn an_end_out_of_the_queue_keeps_its_room_and_one_without_a_report_gives_it_back()
    {
        let mut q: ReapQueue<u32, u32, 1> = ReapQueue::new();
        let mut trees = Trees::new(1, &[(1, 2)]);
        promise(&mut q);
        q.hand(Reap::new(1, [(1, End::Revoke)]));
        let in_turn = q.take_next().unwrap();
        for n in 0..40
        {
            promise(&mut q);
            assert!(q.room.waiting.capacity() >= n + 2);
            q.hand(Reap::new(0, [(0, End::Delete)]));
        }
        let room = q.room.waiting.capacity();
        q.again(trees.turn(in_turn).unwrap_err());
        assert_eq!(q.room.waiting.len(), 41);
        assert_eq!(room, q.room.waiting.capacity());
        while let Some(end) = q.take_next()
        {
            let what = trees.turn(end).unwrap();
            q.finished((what == 1).then_some(what));
        }
        assert_eq!(q.promised, 1, "the report not taken yet");
        assert_eq!(q.take_done(), Some(1));
        assert_eq!((q.take_done(), q.promised), (None, 0));
    }

    // Defect caught: storage made by two threads at once, the smaller taken
    // last, that loses the ends the queue holds or leaves less than it
    // promised.
    #[test]
    fn only_larger_storage_replaces_the_queues_and_keeps_what_it_holds()
    {
        let mut q: ReapQueue<u32, u32, 1> = ReapQueue::new();
        for what in 0..3
        {
            promise(&mut q);
            q.hand(Reap::new(what, [(0, End::Delete)]));
        }
        q.finished(Some(9));
        let _ = q.adopt(Room::new(100).unwrap());
        let ends = q.room.ends();
        assert!(ends >= 100);
        let _ = q.adopt(Room::new(50).unwrap());
        assert_eq!(q.room.ends(), ends);
        assert_eq!(q.room.done, [9]);
        assert_eq!(q.room.waiting.len(), 3);
    }
}
