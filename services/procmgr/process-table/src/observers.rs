// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/observers.rs

//! The observers of a process (`procmgr_labels::OBSERVE`;
//! docs/process-lifecycle.md § Jobs and Job Control): the event queues
//! procmgr posts the end of the process to once the end has taken them out
//! of the entry, and each stop and continue of it, under the table lock, to
//! those that asked for them (`procmgr_labels::OBSERVE_TRANSITIONS`).

use alloc::vec::Vec;

/// Observers one process holds at most: each is a POST cap procmgr keeps
/// and a heap entry, counted against the process the handle names, so no
/// handle holder exhausts procmgr's `CSpace` or heap for the others
/// (docs/supervision.md § Fatal Services, rule 3).
pub const OBSERVERS_MAX: usize = 8;

/// One observer: an event queue, the correlator its events carry, and
/// whether it takes the stops and continues beside the end.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observer
{
    /// Slot in procmgr's `CSpace` of the queue's POST cap.
    pub queue: u64,
    /// The tag word of each event posted to the queue.
    pub correlator: u64,
    /// Whether the observer asked for each stop and continue
    /// (`procmgr_labels::OBSERVE_TRANSITIONS`).
    pub transitions: bool,
}

impl Observer
{
    /// Whether the observer is posted an event of kind `event`
    /// (`procmgr_labels::OBSERVE_EVENT_*`): the end always, a stop or a
    /// continue only when it asked for them. An observer that did not is
    /// posted one entry in its life, its end.
    #[must_use]
    pub const fn takes(&self, event: u8) -> bool
    {
        self.transitions || event == ipc::procmgr_labels::OBSERVE_EVENT_END
    }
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

    // Defect caught: a stop or a continue posted to an observer that asked
    // for the end alone, whose queue, sized for its end, then drops the end
    // behind them; or an end, or a transition asked for, withheld.
    #[test]
    fn an_observer_takes_the_stops_and_continues_only_when_it_asked()
    {
        use ipc::procmgr_labels::{OBSERVE_EVENT_CONTINUE, OBSERVE_EVENT_END, OBSERVE_EVENT_STOP};
        let observer = |transitions| Observer {
            queue: 1,
            correlator: 0,
            transitions,
        };
        for event in [OBSERVE_EVENT_STOP, OBSERVE_EVENT_CONTINUE]
        {
            assert!(!observer(false).takes(event));
            assert!(observer(true).takes(event));
        }
        assert!(observer(false).takes(OBSERVE_EVENT_END));
        assert!(observer(true).takes(OBSERVE_EVENT_END));
    }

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
                    correlator: i,
                    transitions: false,
                }),
                Ok(())
            );
        }
        assert_eq!(
            set.add(Observer {
                queue: 99,
                correlator: 0,
                transitions: false,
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
