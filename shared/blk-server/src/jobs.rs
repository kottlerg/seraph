// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/blk-server/src/jobs.rs

//! The work the service loop hands the thread that maps and unmaps the regions
//! ([`JobQueue`]).

use alloc::collections::VecDeque;

use crate::{RegionAccess, RegionId};

/// One job of the mapping thread. `K` is what the server keeps for a region and `E`
/// what it keeps for a grant, its endpoint.
#[derive(Debug, PartialEq, Eq)]
pub enum Work<K, E>
{
    /// Map a region just registered, and report the mapper's answer.
    Map
    {
        /// The region.
        id: RegionId,
        /// What is kept for it, its Memory cap among it.
        kept: K,
        /// The access the device gets.
        access: RegionAccess,
    },
    /// Unmap a region that has left the table, signal the outcome, and end its
    /// capabilities.
    Unmap
    {
        /// The region.
        id: RegionId,
        /// What was kept for it.
        kept: K,
        /// The device address the mapper gave.
        device_addr: u64,
    },
    /// End the endpoint of a retired grant, every region of which has had its
    /// outcome signalled by then.
    End(E),
}

/// A job and the badge of the grant, or of the whole-disk cap, it is for.
#[derive(Debug)]
struct Job<K, E>
{
    badge: u64,
    work: Work<K, E>,
}

/// The jobs waiting for the mapping thread, served in the order they were handed
/// over, and the badge of the one it has.
///
/// A region has one job here at a time at most, its unmapping after its mapping
/// was reported, and a grant one, its end, so [`JobQueue::room_for`] the grants and
/// regions held ([`crate::Grants::held`]) lets no [`JobQueue::hand`] allocate. The
/// regions and grants of one badge are bounded, so no client chooses how many
/// jobs stand ahead of another's.
#[derive(Debug)]
pub struct JobQueue<K, E>
{
    waiting: VecDeque<Job<K, E>>,
    /// The badge of the job taken last, until the next is asked for.
    current: Option<u64>,
}

impl<K, E> Default for JobQueue<K, E>
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl<K, E> JobQueue<K, E>
{
    /// No job.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            waiting: VecDeque::new(),
            current: None,
        }
    }

    /// Make room for `jobs` waiting at once; `false` when the heap cannot grow.
    #[must_use]
    pub fn room_for(&mut self, jobs: usize) -> bool
    {
        self.waiting
            .try_reserve(jobs.saturating_sub(self.waiting.len()))
            .is_ok()
    }

    /// Put `work`, for the grant or whole-disk cap `badge`, behind the others.
    pub fn hand(&mut self, badge: u64, work: Work<K, E>)
    {
        self.waiting.push_back(Job { badge, work });
    }

    /// The next job, the one taken before being done; `None` when none waits.
    pub fn take(&mut self) -> Option<Work<K, E>>
    {
        let job = self.waiting.pop_front();
        self.current = job.as_ref().map(|job| job.badge);
        job.map(|job| job.work)
    }

    /// Take back the mapping of the region `id`, which has ended. `false` when the
    /// mapping thread has it already, or has reported it.
    pub fn cancel(&mut self, id: RegionId) -> bool
    {
        let at = self
            .waiting
            .iter()
            .position(|job| matches!(job.work, Work::Map { id: of, .. } if of == id));
        at.and_then(|at| self.waiting.remove(at)).is_some()
    }

    /// Whether a job for `badge` waits or is being done.
    #[must_use]
    pub fn owes(&self, badge: u64) -> bool
    {
        self.current == Some(badge) || self.waiting.iter().any(|job| job.badge == badge)
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn map(id: u64) -> Work<u8, char>
    {
        Work::Map {
            id: RegionId::from_correlator(id).unwrap(),
            kept: 1,
            access: RegionAccess::DeviceReads,
        }
    }

    fn unmap(id: u64) -> Work<u8, char>
    {
        Work::Unmap {
            id: RegionId::from_correlator(id).unwrap(),
            kept: 1,
            device_addr: 0x4000,
        }
    }

    // Defect caught: a grant's endpoint, and with it the holder's region caps,
    // ended before the outcome of one of its regions was signalled, the one the
    // thread is at among them; or one that waits for another client's jobs with
    // nothing of its own to wait for.
    #[test]
    fn a_grants_end_follows_the_jobs_of_its_regions()
    {
        let mut q = JobQueue::new();
        assert!(!q.owes(7));
        q.hand(8, map(1));
        q.hand(7, unmap(2));
        assert!(q.owes(7) && q.owes(8) && !q.owes(9));
        q.hand(7, Work::End('e'));
        assert_eq!(q.take(), Some(map(1)));
        assert!(q.owes(8), "the thread is at it");
        assert_eq!(q.take(), Some(unmap(2)));
        assert!(!q.owes(8));
        assert_eq!(q.take(), Some(Work::End('e')));
        assert!(q.owes(7));
        assert_eq!(q.take(), None);
        assert!(!q.owes(7));
    }

    // Defect caught: a region that ended before the mapper was asked mapped all the
    // same, another region's job dropped in its place, or the unmapping of a
    // region taken for its mapping.
    #[test]
    fn only_a_mapping_still_waiting_is_taken_back()
    {
        let id = |n| RegionId::from_correlator(n).unwrap();
        let mut q = JobQueue::new();
        for n in [1, 2, 3]
        {
            q.hand(7, map(n));
        }
        q.hand(7, unmap(4));
        assert_eq!(q.take(), Some(map(1)));
        assert!(!q.cancel(id(1)), "the thread has it");
        assert!(q.cancel(id(2)));
        assert!(!q.cancel(id(2)));
        assert!(!q.cancel(id(4)), "an unmapping is owed");
        assert_eq!(q.take(), Some(map(3)));
        assert_eq!(q.take(), Some(unmap(4)));
    }

    // Defect caught: a job handed over that has to allocate, for which a full
    // heap would end the server.
    #[test]
    fn room_made_once_holds_every_job()
    {
        let mut q = JobQueue::new();
        assert!(q.room_for(100));
        let room = q.waiting.capacity();
        for n in 1..=100
        {
            q.hand(7, map(n));
        }
        assert_eq!(q.waiting.capacity(), room);
        assert!(q.room_for(100));
        assert_eq!(q.waiting.capacity(), room);
    }
}
