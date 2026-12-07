// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/expiry_carry.rs

//! The sleep-list timer's queue of carried expiries.
//!
//! A timed IPC park whose source lock stays busy for the timer's bounded
//! tries (`crate::sched::TIMER_SOURCE_TRIES`) is not resolved in its tick: it
//! stays popped and pinned, and joins this queue. Each later tick retries at
//! most a fixed number of carried expiries, oldest first, and puts the ones
//! still contended back at the tail. The queue is intrusive (each element
//! holds its own link), so it has no capacity to fill: however many parks
//! stay contended, they cost the tick only that fixed number of retries, and
//! never take the place of a newly due entry.
//!
//! Generic over the link so that the queue discipline is host-tested; the
//! kernel's element is the thread's TCB (`ThreadControlBlock::expiry_carry`),
//! and how an expiry resolves is the timer's (`crate::sched::sleep_check_wakeups`,
//! core/kernel/docs/thread-lifecycle-and-sleep.md § Sleep List Invariants).

/// An element of a [`CarryQueue`], reached through a copyable handle (a
/// pointer) that holds its intrusive link.
pub trait CarryLink: Copy + PartialEq
{
    /// The handle that names no element.
    const NULL: Self;

    /// The element after this one, or [`Self::NULL`] at the tail.
    ///
    /// # Safety
    /// `self` names a live element.
    unsafe fn next(self) -> Self;

    /// Set the element after this one.
    ///
    /// # Safety
    /// `self` names a live element.
    unsafe fn set_next(self, next: Self);

    /// Whether this element is in a queue.
    ///
    /// # Safety
    /// `self` names a live element.
    unsafe fn queued(self) -> bool;

    /// Mark this element as in a queue.
    ///
    /// # Safety
    /// `self` names a live element.
    unsafe fn mark_queued(self);

    /// Mark this element as in no queue.
    ///
    /// # Safety
    /// `self` names a live element.
    unsafe fn mark_unqueued(self);
}

/// A FIFO of elements linked through their own [`CarryLink`].
pub struct CarryQueue<E: CarryLink>
{
    head: E,
    tail: E,
    len: usize,
}

impl<E: CarryLink> CarryQueue<E>
{
    /// An empty queue.
    pub const fn new() -> Self
    {
        Self {
            head: E::NULL,
            tail: E::NULL,
            len: 0,
        }
    }

    /// The number of queued elements.
    pub const fn len(&self) -> usize
    {
        self.len
    }

    /// Append `e` at the tail. Returns false, changing nothing, when `e` is
    /// already queued.
    ///
    /// # Safety
    /// `e` names a live element, and every queued element is live.
    pub unsafe fn push_back(&mut self, e: E) -> bool
    {
        // SAFETY: e is live (contract).
        if unsafe { e.queued() }
        {
            return false;
        }
        // SAFETY: e is live (contract).
        unsafe { e.set_next(E::NULL) };
        // SAFETY: as above.
        unsafe { e.mark_queued() };
        if self.tail == E::NULL
        {
            self.head = e;
        }
        else
        {
            // SAFETY: the tail is a queued element, so live (contract).
            unsafe { self.tail.set_next(e) };
        }
        self.tail = e;
        self.len = self.len.saturating_add(1);
        true
    }

    /// Remove and return the head, or `None` when the queue is empty.
    ///
    /// # Safety
    /// Every queued element is live.
    pub unsafe fn pop_front(&mut self) -> Option<E>
    {
        let e = self.head;
        if e == E::NULL
        {
            return None;
        }
        // SAFETY: e is queued, so live (contract).
        let next = unsafe { e.next() };
        self.head = next;
        if next == E::NULL
        {
            self.tail = E::NULL;
        }
        // SAFETY: as above.
        unsafe { e.set_next(E::NULL) };
        // SAFETY: as above.
        unsafe { e.mark_unqueued() };
        self.len = self.len.saturating_sub(1);
        Some(e)
    }
}

#[cfg(test)]
mod tests
{
    use super::{CarryLink, CarryQueue};
    use std::cell::Cell;

    struct Node
    {
        next: Cell<*const Node>,
        queued: Cell<bool>,
    }

    #[derive(Clone, Copy, PartialEq, Debug)]
    struct P(*const Node);

    impl CarryLink for P
    {
        const NULL: Self = P(core::ptr::null());

        unsafe fn next(self) -> Self
        {
            // SAFETY: self names a live node of the test's arena.
            P(unsafe { (*self.0).next.get() })
        }

        unsafe fn set_next(self, next: Self)
        {
            // SAFETY: as above.
            unsafe { (*self.0).next.set(next.0) };
        }

        unsafe fn queued(self) -> bool
        {
            // SAFETY: as above.
            unsafe { (*self.0).queued.get() }
        }

        unsafe fn mark_queued(self)
        {
            // SAFETY: as above.
            unsafe { (*self.0).queued.set(true) };
        }

        unsafe fn mark_unqueued(self)
        {
            // SAFETY: as above.
            unsafe { (*self.0).queued.set(false) };
        }
    }

    fn arena(n: usize) -> Vec<Node>
    {
        (0..n)
            .map(|_| Node {
                next: Cell::new(core::ptr::null()),
                queued: Cell::new(false),
            })
            .collect()
    }

    fn idx(nodes: &[Node], p: P) -> usize
    {
        nodes
            .iter()
            .position(|n| core::ptr::eq(n, p.0))
            .expect("a node of the arena")
    }

    #[test]
    fn pops_in_push_order_and_empties()
    {
        let nodes = arena(3);
        let mut q: CarryQueue<P> = CarryQueue::new();
        for n in &nodes
        {
            // SAFETY: every node of the arena is live for the test.
            assert!(unsafe { q.push_back(P(core::ptr::from_ref(n))) });
        }
        assert_eq!(q.len(), 3);
        for i in 0..3
        {
            // SAFETY: as above.
            let p = unsafe { q.pop_front() }.expect("queued");
            assert_eq!(idx(&nodes, p), i);
            assert!(!nodes[i].queued.get());
        }
        // SAFETY: as above.
        assert!(unsafe { q.pop_front() }.is_none());
        assert_eq!(q.len(), 0);
    }

    #[test]
    fn a_queued_element_is_not_queued_twice()
    {
        let nodes = arena(2);
        let mut q: CarryQueue<P> = CarryQueue::new();
        let (a, b) = (
            P(core::ptr::from_ref(&nodes[0])),
            P(core::ptr::from_ref(&nodes[1])),
        );
        // SAFETY: every node of the arena is live for the test.
        assert!(unsafe { q.push_back(a) });
        // SAFETY: as above.
        assert!(unsafe { q.push_back(b) });
        // SAFETY: as above.
        assert!(!unsafe { q.push_back(a) });
        assert_eq!(q.len(), 2);
        // SAFETY: as above.
        let p = unsafe { q.pop_front() }.expect("queued");
        assert_eq!(idx(&nodes, p), 0);
        // Popped, it may be queued again, behind the other.
        // SAFETY: as above.
        assert!(unsafe { q.push_back(p) });
        // SAFETY: as above.
        let order: Vec<usize> = core::iter::from_fn(|| unsafe { q.pop_front() })
            .map(|p| idx(&nodes, p))
            .collect();
        assert_eq!(order, [1, 0]);
    }

    // The tick's discipline: retry at most `per_tick` carried elements,
    // requeueing the ones still contended at the tail. Every element is
    // retried within ceil(len / per_tick) ticks of its last retry, and an
    // element that stops being contended leaves at its next retry.
    #[test]
    fn a_bounded_retry_per_tick_reaches_every_carried_element()
    {
        let nodes = arena(10);
        let mut q: CarryQueue<P> = CarryQueue::new();
        for n in &nodes
        {
            // SAFETY: every node of the arena is live for the test.
            assert!(unsafe { q.push_back(P(core::ptr::from_ref(n))) });
        }
        let per_tick = 3;
        let mut last_retry = [0usize; 10];
        let mut left = [false; 10];
        for tick in 1..=40usize
        {
            let n = q.len().min(per_tick);
            for _ in 0..n
            {
                // SAFETY: as above.
                let p = unsafe { q.pop_front() }.expect("len counted it");
                let i = idx(&nodes, p);
                assert!(
                    tick - last_retry[i] <= 10usize.div_ceil(per_tick),
                    "element {i} waited too long"
                );
                last_retry[i] = tick;
                // Element i stays contended until tick 2 * i.
                if tick < 2 * i
                {
                    // SAFETY: as above.
                    assert!(unsafe { q.push_back(p) });
                }
                else
                {
                    left[i] = true;
                }
            }
        }
        assert!(left.iter().all(|&l| l));
        assert_eq!(q.len(), 0);
    }
}
