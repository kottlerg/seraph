// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/blk-server/src/sweep.rs

//! The event queues the regions' liveness bindings post to ([`SweepQueues`]).

use alloc::vec::Vec;

/// Entries and observer nodes of the first sweep queue the server makes:
/// `event_queue_retype_bytes(64, 64)` is 3688 bytes, within one page of
/// retype.
pub const FIRST_SWEEP_QUEUE: u32 = 64;

/// Sweep queues the server makes at most, the member capacity of the
/// sweeper's wait set. With each queue twice the last, they hold
/// `64 * (2^8 - 1)` = 16320 bindings awaiting their post; `docs/limits.md`
/// classifies the bound.
pub const MAX_SWEEP_QUEUES: u32 = 8;

/// Where the next region's liveness binding goes
/// ([`SweepQueues::place`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Placement
{
    /// The queue the key names has a free observer node and room for the
    /// binding's post.
    Queue(u64),
    /// Every queue is full: make one of this many entries and observer
    /// nodes, add it to the sweeper's wait set, and record it
    /// ([`SweepQueues::add`]).
    Grow(u32),
    /// Every queue is full and the server holds [`MAX_SWEEP_QUEUES`]; the
    /// registration is refused `blk_errors::REGION_LIMIT` until posts drain.
    Full,
}

/// One sweep queue: its key (its capability), its capacity, and the
/// bindings made on it whose post the service loop has not yet applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct SweepQueue
{
    key: u64,
    capacity: u32,
    awaiting: u32,
}

/// The event queues the regions' liveness bindings post to
/// (`SYS_CAP_BIND_SOLE_REFERENCE`), which the sweeper thread waits on
/// through a wait set.
///
/// A queue's entries and observer nodes are fixed when the queue is made, so
/// the server makes queues as registrations need them, each twice the last
/// (to the kernel's `EVENT_QUEUE_MAX_CAPACITY`), from its own memory, and
/// keeps them for its life. A binding awaits from its bind
/// ([`SweepQueues::bound`]) until the service loop has applied its post
/// ([`SweepQueues::posted`]); its node is held until the post and its entry
/// from the post until the sweeper receives it, both within that span. The
/// invariant, host-tested over every interleaving a seeded walk makes: no
/// queue has more bindings awaiting than its capacity, so no bind finds its
/// queue without a node and no post finds it without an entry. Only the
/// service loop's thread touches it.
#[derive(Default)]
pub struct SweepQueues
{
    queues: Vec<SweepQueue>,
}

impl SweepQueues
{
    /// No queue: the first is made at the first registration.
    #[must_use]
    pub const fn new() -> Self
    {
        Self { queues: Vec::new() }
    }

    /// Where the next binding goes: the first queue with room, else the
    /// queue to make.
    #[must_use]
    pub fn place(&self) -> Placement
    {
        if let Some(q) = self.queues.iter().find(|q| q.awaiting < q.capacity)
        {
            return Placement::Queue(q.key);
        }
        if self.queues.len() >= MAX_SWEEP_QUEUES as usize
        {
            return Placement::Full;
        }
        Placement::Grow(self.queues.last().map_or(FIRST_SWEEP_QUEUE, |q| {
            q.capacity
                .saturating_mul(2)
                .min(syscall_abi::EVENT_QUEUE_MAX_CAPACITY)
        }))
    }

    /// Record the queue `key` names, made with `capacity` entries and
    /// observer nodes, with no binding on it, before the server adds it to
    /// the sweeper's wait set. `false`, recording nothing, when `key` names a queue already,
    /// the server holds [`MAX_SWEEP_QUEUES`], or the heap cannot grow; the
    /// caller then deletes the queue.
    pub fn add(&mut self, key: u64, capacity: u32) -> bool
    {
        if capacity == 0
            || self.queues.len() >= MAX_SWEEP_QUEUES as usize
            || self.queues.iter().any(|q| q.key == key)
            || self.queues.try_reserve(1).is_err()
        {
            return false;
        }
        self.queues.push(SweepQueue {
            key,
            capacity,
            awaiting: 0,
        });
        true
    }

    /// Drop the record of the queue `key` names, which holds no binding: one
    /// the sweeper's wait set refused after [`SweepQueues::add`]. `false`,
    /// changing nothing, for a key that names no queue or a queue a binding
    /// awaits on.
    pub fn forget(&mut self, key: u64) -> bool
    {
        match self
            .queues
            .iter()
            .position(|q| q.key == key && q.awaiting == 0)
        {
            Some(at) =>
            {
                self.queues.remove(at);
                true
            }
            None => false,
        }
    }

    /// Record a binding made on the queue `key` names, which
    /// [`SweepQueues::place`] returned. `false`, recording nothing, for a
    /// key that names no queue or a queue already full.
    pub fn bound(&mut self, key: u64) -> bool
    {
        match self
            .queues
            .iter_mut()
            .find(|q| q.key == key && q.awaiting < q.capacity)
        {
            Some(q) =>
            {
                // Below `capacity`, checked by the find: no saturation.
                q.awaiting = q.awaiting.saturating_add(1);
                true
            }
            None => false,
        }
    }

    /// Record that the service loop applied a post the queue `key` names
    /// delivered. `false`, changing nothing, for a key that names no queue
    /// or a queue with no binding awaiting.
    pub fn posted(&mut self, key: u64) -> bool
    {
        match self
            .queues
            .iter_mut()
            .find(|q| q.key == key && q.awaiting > 0)
        {
            Some(q) =>
            {
                // Above 0, checked by the find: no saturation.
                q.awaiting = q.awaiting.saturating_sub(1);
                true
            }
            None => false,
        }
    }

    /// Bindings awaiting their post, over every queue.
    #[must_use]
    pub fn awaiting(&self) -> u64
    {
        self.queues.iter().map(|q| u64::from(q.awaiting)).sum()
    }
}

#[cfg(test)]
pub(crate) mod tests
{
    use super::*;

    /// Place one binding in `q`, making a queue keyed `*next_key` when
    /// [`SweepQueues::place`] asks for one; the key bound, or `None` at
    /// [`Placement::Full`].
    pub(crate) fn bind(q: &mut SweepQueues, next_key: &mut u64) -> Option<u64>
    {
        let key = match q.place()
        {
            Placement::Queue(key) => key,
            Placement::Grow(capacity) =>
            {
                let key = *next_key;
                *next_key += 1;
                assert!(q.add(key, capacity));
                key
            }
            Placement::Full => return None,
        };
        assert!(q.bound(key));
        Some(key)
    }

    #[test]
    fn the_first_binding_makes_a_queue_and_each_full_one_the_next_at_twice_its_size()
    {
        let mut q = SweepQueues::new();
        assert_eq!(q.place(), Placement::Grow(FIRST_SWEEP_QUEUE));
        let mut key = 1;
        for _ in 0..FIRST_SWEEP_QUEUE
        {
            assert_eq!(bind(&mut q, &mut key), Some(1));
        }
        assert_eq!(q.place(), Placement::Grow(2 * FIRST_SWEEP_QUEUE));
        assert_eq!(bind(&mut q, &mut key), Some(2));
        // A post on the first queue gives it room again, and it is placed
        // first.
        assert!(q.posted(1));
        assert_eq!(q.place(), Placement::Queue(1));
        assert_eq!(q.awaiting(), u64::from(FIRST_SWEEP_QUEUE));
    }

    #[test]
    fn queues_grow_to_the_kernels_capacity_and_stop_at_their_bound()
    {
        let mut q = SweepQueues::new();
        let mut capacity = FIRST_SWEEP_QUEUE;
        for key in 1..=u64::from(MAX_SWEEP_QUEUES)
        {
            assert_eq!(q.place(), Placement::Grow(capacity));
            assert!(q.add(key, capacity));
            for _ in 0..capacity
            {
                assert!(q.bound(key));
            }
            assert!(!q.bound(key), "a full queue takes no binding");
            capacity = (capacity * 2).min(syscall_abi::EVENT_QUEUE_MAX_CAPACITY);
        }
        assert_eq!(q.place(), Placement::Full);
        assert!(!q.add(99, 64), "no queue past the bound");
        assert_eq!(
            q.awaiting(),
            u64::from(FIRST_SWEEP_QUEUE) * ((1 << MAX_SWEEP_QUEUES) - 1)
        );
        // The kernel's cap holds the doubling, past the bound too.
        let mut big = SweepQueues::new();
        assert!(big.add(1, syscall_abi::EVENT_QUEUE_MAX_CAPACITY));
        for _ in 0..syscall_abi::EVENT_QUEUE_MAX_CAPACITY
        {
            assert!(big.bound(1));
        }
        assert_eq!(
            big.place(),
            Placement::Grow(syscall_abi::EVENT_QUEUE_MAX_CAPACITY)
        );
    }

    #[test]
    fn a_queue_is_recorded_once_and_a_post_naming_none_awaiting_changes_nothing()
    {
        let mut q = SweepQueues::new();
        assert!(!q.posted(1), "no queue");
        assert!(q.add(1, 4));
        assert!(!q.add(1, 4), "already recorded");
        assert!(!q.add(2, 0), "an empty queue");
        assert!(!q.posted(1), "nothing awaits");
        assert!(!q.bound(2), "no such queue");
        assert!(q.bound(1));
        assert!(q.posted(1));
        assert!(!q.posted(1));
        assert_eq!(q.awaiting(), 0);
        // A queue a binding awaits on stays recorded; an idle one is dropped.
        assert!(q.bound(1));
        assert!(!q.forget(1));
        assert!(q.posted(1));
        assert!(q.forget(1));
        assert!(!q.forget(1));
        assert_eq!(q.place(), Placement::Grow(FIRST_SWEEP_QUEUE));
    }

    // Defect caught: a bind that finds its queue without a free observer
    // node, or a post that finds it without an entry, which would leave a
    // dead client's region registered.
    #[test]
    fn no_queue_ever_awaits_past_its_capacity_in_any_interleaving()
    {
        // A seeded walk over binds and posts, the posts in any order.
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        let mut q = SweepQueues::new();
        let mut key = 1;
        let mut awaiting: Vec<u64> = Vec::new();
        for _ in 0..20_000
        {
            // Bind more often than post, so the queues grow.
            if next() % 5 < 3
            {
                if let Some(k) = bind(&mut q, &mut key)
                {
                    awaiting.push(k);
                }
            }
            else if !awaiting.is_empty()
            {
                let at = usize::try_from(next() % awaiting.len() as u64).unwrap();
                assert!(q.posted(awaiting.swap_remove(at)));
            }
            assert!(q.queues.iter().all(|s| s.awaiting <= s.capacity));
            assert_eq!(q.awaiting(), awaiting.len() as u64);
        }
        assert!(q.queues.len() > 1, "the walk grew the queues");
        for k in awaiting
        {
            assert!(q.posted(k));
        }
        assert_eq!(q.awaiting(), 0);
    }
}
