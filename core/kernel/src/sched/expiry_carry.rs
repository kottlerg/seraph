// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/expiry_carry.rs

//! A CPU's queue of carried sleep-timer expiries.
//!
//! A timed IPC park whose source lock stays busy for the timer's bounded
//! tries (`crate::sched::TIMER_SOURCE_TRIES`) is not resolved in its tick: it
//! stays popped and pinned, and joins the carry queue of the CPU that popped
//! it, or, when another CPU's queue already holds the thread, is merged into
//! that queue's entry (`crate::sched::sleep_home`'s carry word). Each later
//! tick runs one retry round ([`CarryQueue::retry_round`]): it retries at
//! most a fixed number of carried expiries. The round's first retry, of the
//! head, waits for its expiry to resolve (the kernel's waits its turn on the
//! source lock), so the head leaves the queue every round; the others keep
//! the bounded tries, going on from where the last round's tries stopped, and
//! each one still contended goes back in its place, so the queue keeps the
//! order its elements joined. An element is therefore resolved within `k + 1`
//! rounds of joining the queue, `k` being the elements ahead of it then,
//! since nothing joins ahead of it. The queue is intrusive (each element
//! holds its own link), so it has no capacity to fill: however many parks
//! stay contended, they cost the tick only that fixed number of retries, one
//! of them waited, and never take the place of a newly due entry.
//!
//! Generic over the link so that the queue discipline is host-tested; the
//! kernel's element is the thread's TCB (`ThreadControlBlock::expiry_carry`),
//! and how an expiry resolves is the timer's (`crate::sched::sleep_check_wakeups`,
//! core/kernel/docs/thread-lifecycle-and-sleep.md § Sleep List Invariants).
//! An element has one link, so it is in at most one queue: the caller claims
//! the link before [`CarryQueue::push_back`] and releases it after
//! [`CarryQueue::retry_round`] unlinks the element
//! (`crate::sched::sleep_home`'s carry word).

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
}

/// How a retry round asks for one carried element to be retried.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Retry
{
    /// The round's first retry, of the head: it waits until the element
    /// resolves, and so puts nothing back.
    Waited,
    /// Every later retry of the round: bounded, and it may put the element,
    /// still contended, back.
    Tried,
}

/// A FIFO of elements linked through their own [`CarryLink`], in the order
/// they joined, with the place where the next round's tried retries begin.
pub struct CarryQueue<E: CarryLink>
{
    head: E,
    tail: E,
    len: usize,
    /// The element the last round's tried retries stopped after, so the next
    /// round's begin at the one after it; [`CarryLink::NULL`] to begin at the
    /// head.
    resume: E,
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
            resume: E::NULL,
        }
    }

    /// The number of queued elements.
    #[cfg(test)]
    pub const fn len(&self) -> usize
    {
        self.len
    }

    /// Whether nothing is queued.
    #[cfg_attr(
        test,
        expect(
            dead_code,
            reason = "the idle loop's stop test, its one caller, is kernel-only"
        )
    )]
    pub const fn is_empty(&self) -> bool
    {
        self.len == 0
    }

    /// Append `e` at the tail.
    ///
    /// # Safety
    /// `e` names a live element in no queue, whose link the caller has
    /// claimed, and every queued element is live.
    pub unsafe fn push_back(&mut self, e: E)
    {
        // SAFETY: e is live, and its link is the caller's (contract).
        unsafe { e.set_next(E::NULL) };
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
    }

    /// Remove and return the head, or `None` when the queue is empty. The
    /// queue no longer writes the head's link; the caller releases it.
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
        // SAFETY: every queued element is live (contract).
        unsafe { self.unlink_after(E::NULL, e) };
        Some(e)
    }

    /// One tick's retry round, of at most `max` elements.
    ///
    /// The head, the element queued longest, is handed to `retry` as
    /// [`Retry::Waited`]. Then at most `max - 1` of the others, as many as
    /// were queued when the round began, are handed to it as [`Retry::Tried`],
    /// in queue order from where the last round's tried retries stopped,
    /// going on from the head past the tail. Each element is unlinked before
    /// `retry` sees it, with an empty queue to put it back into, and what
    /// `retry` puts back takes the element's place, so the queue stays in the
    /// order its elements joined and a round retries no element twice.
    ///
    /// An element is therefore the head, and waited, within `k + 1` rounds
    /// of joining, `k` being the elements ahead of it then, and tried within
    /// `ceil(n / (max - 1))` rounds of its last try, `n` being the queue's
    /// length.
    ///
    /// # Safety
    /// Every queued element is live, and `retry` puts back only the element
    /// it was handed, under [`Self::push_back`]'s contract.
    pub unsafe fn retry_round(&mut self, max: usize, mut retry: impl FnMut(&mut Self, E, Retry))
    {
        let queued = self.len;
        if max == 0
        {
            return;
        }
        // SAFETY: every queued element is live (contract).
        let Some(head) = (unsafe { self.pop_front() })
        else
        {
            return;
        };
        let mut back = Self::new();
        retry(&mut back, head, Retry::Waited);
        // A waited retry puts nothing back; an element it did put back stays
        // the oldest, at the head, and is not tried in this round: the tried
        // retries begin, and go on past the tail, after it.
        // SAFETY: the queue's elements and the one put back are live.
        let waited = unsafe { self.splice_after(E::NULL, &back) };
        let tries = queued.saturating_sub(1).min(max.saturating_sub(1));
        for _ in 0..tries
        {
            let mut prev = if self.resume == E::NULL
            {
                waited
            }
            else
            {
                self.resume
            };
            let mut e = if prev == E::NULL
            {
                self.head
            }
            else
            {
                // SAFETY: prev names a queued element, so live (contract).
                unsafe { prev.next() }
            };
            if e == E::NULL
            {
                // Past the tail: go on from the head, or after the waited
                // element put back there.
                prev = waited;
                e = if waited == E::NULL
                {
                    self.head
                }
                else
                {
                    // SAFETY: waited is queued, so live (contract).
                    unsafe { waited.next() }
                };
            }
            if e == E::NULL
            {
                break;
            }
            // SAFETY: e is the element after prev (the head after NULL), and
            // every queued element is live (contract).
            unsafe { self.unlink_after(prev, e) };
            let mut back = Self::new();
            retry(&mut back, e, Retry::Tried);
            // SAFETY: prev is queued or NULL, and the elements put back are
            // live and in no other queue (contract).
            self.resume = unsafe { self.splice_after(prev, &back) };
        }
    }

    /// Unlink `e`, the element after `prev` (the head when `prev` is
    /// [`CarryLink::NULL`]). The queue no longer writes `e`'s link.
    ///
    /// # Safety
    /// `e` is the element after `prev`, and every queued element is live.
    unsafe fn unlink_after(&mut self, prev: E, e: E)
    {
        // SAFETY: e is queued, so live (contract).
        let next = unsafe { e.next() };
        if prev == E::NULL
        {
            self.head = next;
        }
        else
        {
            // SAFETY: prev is queued, so live (contract).
            unsafe { prev.set_next(next) };
        }
        if self.tail == e
        {
            self.tail = prev;
        }
        if self.resume == e
        {
            self.resume = prev;
        }
        // SAFETY: as above.
        unsafe { e.set_next(E::NULL) };
        self.len = self.len.saturating_sub(1);
    }

    /// Link every element of `other`, in its order, after `prev` (at the
    /// head when `prev` is [`CarryLink::NULL`]). Returns the last element
    /// linked, or `prev` when `other` is empty.
    ///
    /// # Safety
    /// `prev` is queued or [`CarryLink::NULL`], and every element of both
    /// queues is live, in no third queue.
    unsafe fn splice_after(&mut self, prev: E, other: &Self) -> E
    {
        if other.head == E::NULL
        {
            return prev;
        }
        let next = if prev == E::NULL
        {
            self.head
        }
        else
        {
            // SAFETY: prev is queued, so live (contract).
            unsafe { prev.next() }
        };
        if prev == E::NULL
        {
            self.head = other.head;
        }
        else
        {
            // SAFETY: as above.
            unsafe { prev.set_next(other.head) };
        }
        // SAFETY: other's tail is live (contract).
        unsafe { other.tail.set_next(next) };
        if next == E::NULL
        {
            self.tail = other.tail;
        }
        self.len = self.len.saturating_add(other.len);
        other.tail
    }
}

#[cfg(test)]
mod tests
{
    use super::{CarryLink, CarryQueue, Retry};
    use std::cell::Cell;

    struct Node
    {
        next: Cell<*const Node>,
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
    }

    fn arena(n: usize) -> Vec<Node>
    {
        (0..n)
            .map(|_| Node {
                next: Cell::new(core::ptr::null()),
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
            // SAFETY: every node of the arena is live for the test, and in
            // no queue.
            unsafe { q.push_back(P(core::ptr::from_ref(n))) };
        }
        assert_eq!(q.len(), 3);
        for i in 0..3
        {
            // SAFETY: as above.
            let p = unsafe { q.pop_front() }.expect("queued");
            assert_eq!(idx(&nodes, p), i);
            assert!(nodes[i].next.get().is_null());
        }
        // SAFETY: as above.
        assert!(unsafe { q.pop_front() }.is_none());
        assert_eq!(q.len(), 0);
    }

    #[test]
    fn a_popped_element_goes_back_behind_the_others()
    {
        let nodes = arena(2);
        let mut q: CarryQueue<P> = CarryQueue::new();
        let (a, b) = (
            P(core::ptr::from_ref(&nodes[0])),
            P(core::ptr::from_ref(&nodes[1])),
        );
        // SAFETY: every node of the arena is live for the test, and in no
        // queue.
        unsafe { q.push_back(a) };
        // SAFETY: as above.
        unsafe { q.push_back(b) };
        assert_eq!(q.len(), 2);
        // SAFETY: as above.
        let p = unsafe { q.pop_front() }.expect("queued");
        assert_eq!(idx(&nodes, p), 0);
        // Popped, it is in no queue, and may be queued again, behind the
        // other.
        // SAFETY: as above.
        unsafe { q.push_back(p) };
        // SAFETY: as above.
        let order: Vec<usize> = core::iter::from_fn(|| unsafe { q.pop_front() })
            .map(|p| idx(&nodes, p))
            .collect();
        assert_eq!(order, [1, 0]);
    }

    // Two queues, one element at a time in either: the element moves between
    // them through its one link, which each queue writes only while it holds
    // the element.
    #[test]
    fn an_element_moves_between_two_queues()
    {
        let nodes = arena(3);
        let mut first: CarryQueue<P> = CarryQueue::new();
        let mut second: CarryQueue<P> = CarryQueue::new();
        let [ex, wy, zed] = [0, 1, 2].map(|i| P(core::ptr::from_ref(&nodes[i])));
        // SAFETY: every node of the arena is live for the test; each push is
        // of a node in no queue.
        unsafe { first.push_back(ex) };
        // SAFETY: as above.
        unsafe { first.push_back(wy) };
        // SAFETY: as above.
        unsafe { second.push_back(zed) };
        // SAFETY: as above.
        let p = unsafe { first.pop_front() }.expect("queued");
        assert_eq!(p, ex);
        // SAFETY: as above; ex left the first queue.
        unsafe { second.push_back(p) };
        // SAFETY: as above.
        let first_order: Vec<P> = core::iter::from_fn(|| unsafe { first.pop_front() }).collect();
        // SAFETY: as above.
        let second_order: Vec<P> = core::iter::from_fn(|| unsafe { second.pop_front() }).collect();
        assert_eq!(first_order, [wy]);
        assert_eq!(second_order, [zed, ex]);
    }

    // The tick's discipline: a round retries at most `per_tick` carried
    // elements, the head waited (it always resolves), the rest tried (put
    // back in place while contended). Every element is retried within
    // ceil(len / (per_tick - 1)) ticks of its last retry, and an element that
    // stops being contended leaves at its next retry.
    #[test]
    fn a_bounded_retry_per_tick_reaches_every_carried_element()
    {
        let nodes = arena(10);
        let mut q: CarryQueue<P> = CarryQueue::new();
        for n in &nodes
        {
            // SAFETY: every node of the arena is live for the test, and in
            // no queue.
            unsafe { q.push_back(P(core::ptr::from_ref(n))) };
        }
        let per_tick = 3;
        let mut last_retry = [0usize; 10];
        let mut left = [false; 10];
        for tick in 1..=40usize
        {
            let retry = |q: &mut CarryQueue<P>, p: P, kind: Retry| {
                let i = idx(&nodes, p);
                assert!(
                    tick - last_retry[i] <= 10usize.div_ceil(per_tick - 1),
                    "element {i} waited too long"
                );
                last_retry[i] = tick;
                // Element i stays contended for its tries until tick 2 * i.
                if kind == Retry::Tried && tick < 2 * i
                {
                    // SAFETY: as above; the round popped p.
                    unsafe { q.push_back(p) };
                }
                else
                {
                    left[i] = true;
                }
            };
            // SAFETY: as above, and `retry` pushes only what the round popped.
            unsafe { q.retry_round(per_tick, retry) };
        }
        assert!(left.iter().all(|&l| l));
        assert_eq!(q.len(), 0);
    }

    // Exactly the first retry of a non-empty round is waited, and it is the
    // head; a round retries each element once, however many it puts back.
    #[test]
    fn a_round_waits_once_for_its_head_and_retries_each_element_once()
    {
        let nodes = arena(8);
        for (len, per_tick) in [(0, 4), (1, 4), (3, 4), (4, 4), (8, 4), (8, 64)]
        {
            let mut q: CarryQueue<P> = CarryQueue::new();
            for n in nodes.iter().take(len)
            {
                // SAFETY: every node of the arena is live for the test, and
                // in no queue.
                unsafe { q.push_back(P(core::ptr::from_ref(n))) };
            }
            let mut seen = Vec::new();
            let retry = |q: &mut CarryQueue<P>, p: P, kind: Retry| {
                seen.push((idx(&nodes, p), kind));
                // SAFETY: as above; the round popped p.
                unsafe { q.push_back(p) };
            };
            // SAFETY: as above, and `retry` pushes only what the round popped.
            unsafe { q.retry_round(per_tick, retry) };
            let expect: Vec<(usize, Retry)> = (0..len.min(per_tick))
                .map(|i| (i, if i == 0 { Retry::Waited } else { Retry::Tried }))
                .collect();
            assert_eq!(seen, expect, "len {len}, per_tick {per_tick}");
            // SAFETY: as above.
            let order: Vec<usize> = core::iter::from_fn(|| unsafe { q.pop_front() })
                .map(|p| idx(&nodes, p))
                .collect();
            assert_eq!(order, (0..len).collect::<Vec<_>>(), "put back in place");
        }
    }

    // Defect caught: a waited retry that put its element back, in a round
    // whose tried retries began past the head, had them run off the tail and
    // wrap to the head, trying the waited element again in the same round.
    #[test]
    fn a_waited_element_put_back_is_not_tried_in_its_round()
    {
        let nodes = arena(4);
        let mut q: CarryQueue<P> = CarryQueue::new();
        for n in &nodes
        {
            // SAFETY: every node of the arena is live for the test, and in
            // no queue.
            unsafe { q.push_back(P(core::ptr::from_ref(n))) };
        }
        let mut rounds = Vec::new();
        for _ in 0..2
        {
            let mut seen = Vec::new();
            // The first round resolves its waited head and puts its tried
            // elements back, so the second round begins with a resume point;
            // the second puts back every element, its waited head too.
            let first = rounds.is_empty();
            let retry = |q: &mut CarryQueue<P>, p: P, kind: Retry| {
                seen.push((idx(&nodes, p), kind));
                if !(first && kind == Retry::Waited)
                {
                    // SAFETY: as above; the round popped p.
                    unsafe { q.push_back(p) };
                }
            };
            // SAFETY: as above, and `retry` pushes only what the round popped.
            unsafe { q.retry_round(3, retry) };
            rounds.push(seen);
        }
        assert_eq!(
            rounds,
            [
                vec![(0, Retry::Waited), (1, Retry::Tried), (2, Retry::Tried)],
                vec![(1, Retry::Waited), (3, Retry::Tried), (2, Retry::Tried)],
            ]
        );
        // SAFETY: as above.
        let order: Vec<usize> = core::iter::from_fn(|| unsafe { q.pop_front() })
            .map(|p| idx(&nodes, p))
            .collect();
        assert_eq!(order, [1, 2, 3], "put back in place");
    }

    // Each round's tried retries go on after the last round's, past the tail
    // to the head, while the head of each round is the one waited.
    #[test]
    fn the_tried_retries_go_on_where_the_last_round_stopped()
    {
        let nodes = arena(10);
        let mut q: CarryQueue<P> = CarryQueue::new();
        for n in &nodes
        {
            // SAFETY: every node of the arena is live for the test, and in
            // no queue.
            unsafe { q.push_back(P(core::ptr::from_ref(n))) };
        }
        let mut rounds = Vec::new();
        for _ in 0..4
        {
            let mut seen = Vec::new();
            let retry = |q: &mut CarryQueue<P>, p: P, kind: Retry| {
                seen.push(idx(&nodes, p));
                if kind == Retry::Tried
                {
                    // SAFETY: as above; the round popped p.
                    unsafe { q.push_back(p) };
                }
            };
            // SAFETY: as above, and `retry` pushes only what the round popped.
            unsafe { q.retry_round(4, retry) };
            rounds.push(seen);
        }
        assert_eq!(
            rounds,
            [
                vec![0, 1, 2, 3],
                vec![1, 4, 5, 6],
                vec![2, 7, 8, 9],
                vec![3, 4, 5, 6],
            ]
        );
        assert_eq!(q.len(), 6);
    }

    // The bound: with every tried retry contended, and new elements joining
    // at the tail after each round (the tick's own carries), an element that
    // joins after round r with k elements ahead of it is waited, and
    // resolved, by round r + k + 1.
    #[test]
    fn a_carried_element_resolves_within_its_position_plus_one_rounds()
    {
        let nodes = arena(40);
        let mut q: CarryQueue<P> = CarryQueue::new();
        // Per element: the round it must resolve by, and the round it did.
        let mut due = [usize::MAX; 40];
        let mut resolved = [0usize; 40];
        let mut next = 0usize;
        let mut join =
            |q: &mut CarryQueue<P>, due: &mut [usize; 40], round: usize, count: usize| {
                for _ in 0..count
                {
                    let Some(node) = nodes.get(next)
                    else
                    {
                        return;
                    };
                    due[next] = round + q.len() + 1;
                    // SAFETY: every node of the arena is live for the test, and
                    // node `next` was never queued.
                    unsafe { q.push_back(P(core::ptr::from_ref(node))) };
                    next += 1;
                }
            };
        join(&mut q, &mut due, 0, 12);
        for round in 1..=200usize
        {
            let retry = |q: &mut CarryQueue<P>, p: P, kind: Retry| match kind
            {
                Retry::Waited => resolved[idx(&nodes, p)] = round,
                Retry::Tried =>
                {
                    // SAFETY: as above; the round popped p.
                    unsafe { q.push_back(p) };
                }
            };
            // SAFETY: as above, and `retry` pushes only what the round popped.
            unsafe { q.retry_round(5, retry) };
            join(&mut q, &mut due, round, if round % 3 == 0 { 2 } else { 1 });
        }
        assert_eq!(q.len(), 0);
        for i in 0..nodes.len()
        {
            assert!(
                resolved[i] != 0 && resolved[i] <= due[i],
                "element {i} resolved at round {} past its bound {}",
                resolved[i],
                due[i]
            );
        }
    }
}
