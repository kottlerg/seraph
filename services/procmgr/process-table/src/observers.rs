// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/observers.rs

//! The observers of a process (`procmgr_labels::OBSERVE`;
//! docs/process-lifecycle.md § Jobs and Job Control): the event queues
//! procmgr posts each stop and continue of the process to, under the table
//! lock, and its end to once the end has taken them out of the entry.

use alloc::vec::Vec;

/// Observers one process holds at most: each is a POST cap procmgr keeps
/// and a heap entry, counted against the process the handle names, so no
/// handle holder exhausts procmgr's `CSpace` or heap for the others
/// (docs/supervision.md § Fatal Services, rule 3).
pub const OBSERVERS_MAX: usize = 8;

/// One observer: an event queue and the correlator its events carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observer
{
    /// Slot in procmgr's `CSpace` of the queue's POST cap.
    pub queue: u64,
    /// The tag word of each event posted to the queue.
    pub correlator: u64,
}

/// Why procmgr refuses an observer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObserveRefusal
{
    /// The process has [`OBSERVERS_MAX`] observers (`LIMIT`).
    Limit,
    /// procmgr's heap refused the entry (`OUT_OF_MEMORY`).
    OutOfMemory,
}

impl ObserveRefusal
{
    /// The reply code of the refusal.
    #[must_use]
    pub const fn code(self) -> u64
    {
        match self
        {
            Self::Limit => ipc::procmgr_errors::LIMIT,
            Self::OutOfMemory => ipc::procmgr_errors::OUT_OF_MEMORY,
        }
    }
}

/// The observers of one process, in the order they were bound.
#[derive(Debug, Default)]
pub struct Observers
{
    list: Vec<Observer>,
}

impl Observers
{
    /// Bind `observer`, which the set owns from here.
    ///
    /// # Errors
    /// [`ObserveRefusal::Limit`] at [`OBSERVERS_MAX`];
    /// [`ObserveRefusal::OutOfMemory`] when the heap refuses the entry. The
    /// caller keeps the queue of a refused observer.
    pub fn add(&mut self, observer: Observer) -> Result<(), ObserveRefusal>
    {
        if self.list.len() >= OBSERVERS_MAX
        {
            return Err(ObserveRefusal::Limit);
        }
        self.list
            .try_reserve(1)
            .map_err(|_| ObserveRefusal::OutOfMemory)?;
        self.list.push(observer);
        Ok(())
    }

    /// The observers bound, in the order they were bound.
    pub fn iter(&self) -> impl Iterator<Item = &Observer>
    {
        self.list.iter()
    }

    /// Take every observer out, for the end's post: the set is empty after,
    /// so a stop or a continue committed later finds no observer to post to.
    pub fn take(&mut self) -> Vec<Observer>
    {
        core::mem::take(&mut self.list)
    }
}

#[cfg(test)]
mod tests
{
    use super::{OBSERVERS_MAX, ObserveRefusal, Observer, Observers};

    // Defect caught: an observer past the bound kept, so one handle holder
    // fills procmgr's CSpace; or the end's take leaving observers a later
    // stop or continue posts to after the end.
    #[test]
    fn observers_are_bounded_and_taken_whole_by_the_end()
    {
        let mut set = Observers::default();
        for i in 0..OBSERVERS_MAX as u64
        {
            assert_eq!(
                set.add(Observer {
                    queue: i + 1,
                    correlator: i
                }),
                Ok(())
            );
        }
        assert_eq!(
            set.add(Observer {
                queue: 99,
                correlator: 0
            }),
            Err(ObserveRefusal::Limit)
        );
        let taken = set.take();
        assert_eq!(taken.len(), OBSERVERS_MAX);
        assert!(taken.iter().zip(1..).all(|(o, q)| o.queue == q));
        assert_eq!(set.iter().count(), 0);
        assert_eq!(ObserveRefusal::Limit.code(), ipc::procmgr_errors::LIMIT);
        assert_eq!(
            ObserveRefusal::OutOfMemory.code(),
            ipc::procmgr_errors::OUT_OF_MEMORY
        );
    }
}
