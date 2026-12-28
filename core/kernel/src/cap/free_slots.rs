// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/free_slots.rs

//! The free slots of a `CSpace`, taken and given back without a lock.
//!
//! Three atomics hold them (core/kernel/docs/capability-internals.md § Free
//! Slot Tracking):
//!
//! - **the permits**, a count: a taker lowers it before it takes a slot, so
//!   the slot it then takes is there; a giver raises it after the slot is
//!   back;
//! - **the recycled stack**, the slots given back, linked through the slots
//!   themselves; its head word carries a change tag beside the index;
//! - **the unused cursor**, the next index of the slots never handed out,
//!   which a grow puts in reach by raising the caller's limit.
//!
//! The invariant every operation keeps: the recycled slots and the unused
//! slots below the limit are together at least the permits counted plus the
//! permits taken whose slot is not yet taken.

use core::num::NonZeroU32;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// The low bit of the change tag in the recycled stack's head word.
const CHANGES_SHIFT: u32 = 32;

/// One change of the recycled stack in its head word.
const CHANGE: u64 = 1 << CHANGES_SHIFT;

/// The recycled stack's head word: the index of the top slot in the low 32
/// bits (0 for an empty stack; slot 0 is never free), and in the high 32 the
/// number of changes made to the stack, modulo 2^32.
///
/// The change tag is what makes a pop sound. A pop reads the head, then the
/// link in the slot the head names, then swaps the head for that link. When
/// another CPU meanwhile pops that slot, and more, and pushes the slot back,
/// the index is the same and the link is not; the tag differs, so the swap
/// fails.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Head(u64);

impl Head
{
    /// The head of an empty stack never changed.
    const EMPTY: Self = Self(0);

    /// The top slot, or `None` for an empty stack.
    pub const fn index(self) -> Option<NonZeroU32>
    {
        #[expect(
            clippy::cast_possible_truncation,
            reason = "the index is the word's low 32 bits"
        )]
        NonZeroU32::new(self.0 as u32)
    }

    /// The word of the next change of the stack, which leaves `index` at the
    /// top. The tag wraps.
    const fn changed_to(self, index: Option<NonZeroU32>) -> Self
    {
        let index = match index
        {
            Some(index) => index.get() as u64,
            None => 0,
        };
        Self((self.0.wrapping_add(CHANGE) & !(CHANGE - 1)) | index)
    }
}

/// The free slots of one `CSpace`.
///
/// Every method is safe on any number of CPUs at once and takes no lock. The
/// loops are lock-free: a turn repeats only when another CPU's operation
/// changed the word it was about to change.
///
/// ## Memory ordering
///
/// Each word is changed only by read-modify-writes, so an Acquire read of a
/// word reads from the release sequence of every Release change before it. A
/// permit taken (Acquire) therefore comes after the push, or the publication
/// of the leaf, that every permit counted before it was given for (Release).
/// A popper's read of the head (Acquire) comes after the push of the slot the
/// head names (Release), so it reads the link that push wrote, and the slot
/// as the free that gave it back left it.
///
/// ## The tag's wrap
///
/// A pop would corrupt the stack only if its CPU stopped between its read of
/// the head and its swap for exactly a multiple of 2^32 changes. The CPU runs
/// the pop with interrupts masked, so only what is below the kernel (the host
/// of a virtual machine, the firmware) can stop it there, and it would have to
/// for the minutes that 2^32 syscalls take. Accepted
/// (core/kernel/docs/capability-internals.md § Free Slot Tracking).
pub struct FreeSlots
{
    /// The permits: free slots no taker has claimed.
    permits: AtomicUsize,
    /// The recycled stack's [`Head`].
    recycled: AtomicU64,
    /// The next index never handed out.
    unused: AtomicU32,
}

impl FreeSlots
{
    /// No free slot; the first unused index is 1, since slot 0 is permanently
    /// null.
    pub const fn new() -> Self
    {
        Self {
            permits: AtomicUsize::new(0),
            recycled: AtomicU64::new(Head::EMPTY.0),
            unused: AtomicU32::new(1),
        }
    }

    /// The permits: the slots free for a taker. Acquire, with the Release of
    /// [`give_permits`](Self::give_permits): a reader that counts a leaf's
    /// permits also sees the leaf published before they were given.
    pub fn permits(&self) -> usize
    {
        self.permits.load(Ordering::Acquire)
    }

    /// Take `n` permits, unless that would leave fewer than `keep`. Each
    /// permit taken is one [`take`](Self::take) owed, or one permit to
    /// [give back](Self::give_permits).
    #[must_use = "the permits taken are lost unless their slots are taken or they are given back"]
    pub fn take_permits(&self, n: usize, keep: usize) -> bool
    {
        let mut free = self.permits.load(Ordering::Relaxed);
        loop
        {
            let Some(left) = free.checked_sub(n).filter(|&left| left >= keep)
            else
            {
                return false;
            };
            match self.permits.compare_exchange_weak(
                free,
                left,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            {
                Ok(_) => return true,
                Err(found) => free = found,
            }
        }
    }

    /// Give `n` permits: for slots now free ([`push`](Self::push), a leaf
    /// published), or back, unused.
    pub fn give_permits(&self, n: usize)
    {
        // At most one permit a slot, so the count does not wrap.
        self.permits.fetch_add(n, Ordering::Release);
    }

    /// Read the recycled stack's head.
    fn head(&self) -> Head
    {
        Head(self.recycled.load(Ordering::Acquire))
    }

    /// Change the stack's head from `seen` to `index`, or return the head
    /// found instead. Release: a push's link comes with its index. Acquire on
    /// a failure: the caller decides again on the head found.
    fn try_change(&self, seen: Head, index: Option<NonZeroU32>) -> Result<(), Head>
    {
        self.recycled
            .compare_exchange(
                seen.0,
                seen.changed_to(index).0,
                Ordering::Release,
                Ordering::Acquire,
            )
            .map(|_| ())
            .map_err(Head)
    }

    /// Read the unused cursor.
    fn next_unused(&self) -> u32
    {
        self.unused.load(Ordering::Relaxed)
    }

    /// Move the unused cursor past `seen`, which is then the caller's, or
    /// return the cursor found instead.
    fn try_unused(&self, seen: u32) -> Result<(), u32>
    {
        // Below the caller's limit, a u32, so the add does not wrap.
        self.unused
            .compare_exchange(
                seen,
                seen.wrapping_add(1),
                Ordering::Relaxed,
                Ordering::Relaxed,
            )
            .map(|_| ())
    }

    /// Take one free slot for a permit the caller holds: the top of the
    /// recycled stack, or, when it is empty, the next unused index below
    /// `limit()`. `link` reads the link [`push`](Self::push) wrote in a
    /// slot, of a slot that may have been taken meanwhile.
    ///
    /// A taker that finds the stack empty finds an unused index. When the
    /// stack is empty the unused slots alone are at least the permits owed,
    /// this taker's among them, and from then on only a taker that has itself
    /// found the stack empty takes one of them. The outer loop is there for a
    /// `limit()` older than the leaf the permit counts: it asks nothing of the
    /// memory order between the head, the cursor and the limit but that a
    /// repeated read sees the newest value in the end.
    ///
    /// Recycled slots go first and unused ones in ascending order, so on a
    /// `CSpace` that has freed nothing a run of takes gets consecutive
    /// indices.
    pub fn take(
        &self,
        limit: impl Fn() -> u32,
        link: impl Fn(NonZeroU32) -> Option<NonZeroU32>,
    ) -> NonZeroU32
    {
        loop
        {
            let mut head = self.head();
            while let Some(index) = head.index()
            {
                match self.try_change(head, link(index))
                {
                    Ok(()) => return index,
                    Err(found) => head = found,
                }
            }
            // The cursor starts at 1 and only rises, so it is never zero.
            let mut unused = self.next_unused();
            while let Some(index) = NonZeroU32::new(unused).filter(|i| i.get() < limit())
            {
                match self.try_unused(unused)
                {
                    Ok(()) => return index,
                    Err(found) => unused = found,
                }
            }
        }
    }

    /// Push the slot `index`, which the caller owns, onto the recycled stack,
    /// `set_link` writing its link, and give its permit.
    pub fn push(&self, index: NonZeroU32, set_link: impl Fn(Option<NonZeroU32>))
    {
        let mut head = self.head();
        loop
        {
            set_link(head.index());
            match self.try_change(head, Some(index))
            {
                Ok(()) => break,
                Err(found) => head = found,
            }
        }
        self.give_permits(1);
    }

    /// Put the unused cursor at `next`, for the tests that start a `CSpace`
    /// deep in its directory.
    #[cfg(test)]
    pub fn set_unused(&self, next: u32)
    {
        self.unused.store(next, Ordering::Relaxed);
    }
}

/// Every interleaving of three CPUs that take and give back slots, enumerated
/// over the real single-word operations of [`FreeSlots`], and a run of the
/// whole operations on threads.
#[cfg(test)]
mod tests
{
    use super::*;
    use std::collections::HashSet;

    /// The slots of the model: 1, 2 and 3.
    const SLOTS: usize = 3;

    /// The first index past them.
    const LIMIT: u32 = SLOTS as u32 + 1;

    /// The CPUs of the model.
    const CPUS: usize = 3;

    /// The steps a taker run alone may need from any state: a failed swap, a
    /// look at each of the two places twice, and the link and swap between.
    const ALONE: usize = 10;

    /// Whether the head carries its change tag; without it the model must
    /// find a slot handed out twice.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Tag
    {
        Kept,
        Dropped,
    }

    /// Where one CPU is. Each step is one atomic operation.
    #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
    enum Cpu
    {
        /// Take a permit.
        Permit,
        /// Holding a permit: read the head.
        Look,
        /// Read the link of the slot `seen` names.
        Link
        {
            seen: Head
        },
        /// Swap `seen` for `next`.
        Pop
        {
            seen: Head,
            next: Option<NonZeroU32>,
        },
        /// The stack read empty: read the cursor.
        Unused,
        /// Claim the unused index `seen`.
        Claim
        {
            seen: u32
        },
        /// Owning a slot: read the head for its push.
        Own
        {
            index: NonZeroU32
        },
        /// Write the slot's link to `seen`.
        SetLink
        {
            index: NonZeroU32, seen: Head
        },
        /// Swap `seen` for the slot.
        Push
        {
            index: NonZeroU32, seen: Head
        },
        /// Give the slot's permit.
        Give,
        /// Refused a permit, or finished.
        Done,
    }

    impl Cpu
    {
        /// Holding a permit whose slot it has not taken.
        fn owed(self) -> bool
        {
            matches!(
                self,
                Self::Look
                    | Self::Link { .. }
                    | Self::Pop { .. }
                    | Self::Unused
                    | Self::Claim { .. }
            )
        }

        /// The slot it owns: taken, and not yet back on the stack.
        fn owns(self) -> Option<NonZeroU32>
        {
            match self
            {
                Self::Own { index } | Self::SetLink { index, .. } | Self::Push { index, .. } =>
                {
                    Some(index)
                }
                Self::Permit
                | Self::Look
                | Self::Link { .. }
                | Self::Pop { .. }
                | Self::Unused
                | Self::Claim { .. }
                | Self::Give
                | Self::Done => None,
            }
        }
    }

    /// One state of the CPUs and the memory they share.
    #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
    struct State
    {
        permits: usize,
        head: Head,
        unused: u32,
        /// The link of each slot, by index less one.
        links: [Option<NonZeroU32>; SLOTS],
        cpus: [Cpu; CPUS],
        /// A taker found the stack empty and then no unused index.
        spent: bool,
    }

    impl State
    {
        /// Run `f` on the free slots as the live words, and keep what it
        /// leaves.
        fn on<T>(&mut self, tag: Tag, f: impl FnOnce(&FreeSlots) -> T) -> T
        {
            let slots = FreeSlots {
                permits: AtomicUsize::new(self.permits),
                recycled: AtomicU64::new(self.head.0),
                unused: AtomicU32::new(self.unused),
            };
            let out = f(&slots);
            self.permits = slots.permits();
            self.head = slots.head();
            if tag == Tag::Dropped
            {
                self.head = Head(self.head.0 & (CHANGE - 1));
            }
            self.unused = slots.next_unused();
            out
        }

        fn link(&mut self, index: NonZeroU32) -> &mut Option<NonZeroU32>
        {
            &mut self.links[index.get() as usize - 1]
        }

        /// The slots on the stack; `None` when it names a slot twice.
        fn stack(&mut self) -> Option<Vec<NonZeroU32>>
        {
            let mut stack = Vec::new();
            let mut at = self.head.index();
            while let Some(index) = at
            {
                if stack.contains(&index)
                {
                    return None;
                }
                stack.push(index);
                at = *self.link(index);
            }
            Some(stack)
        }

        /// Whether every slot is in one place, enough are free for the
        /// permits counted and owed, and every taker that found the stack
        /// empty found an unused index.
        fn sound(mut self) -> bool
        {
            let Some(stack) = self.stack()
            else
            {
                return false;
            };
            let owned: Vec<_> = self.cpus.iter().filter_map(|c| c.owns()).collect();
            let twice = owned.iter().enumerate().any(|(i, slot)| {
                stack.contains(slot) || slot.get() >= self.unused || owned[..i].contains(slot)
            });
            let unused = (LIMIT - self.unused) as usize;
            let waiting = self.cpus.iter().filter(|c| c.owed()).count();
            !twice && !self.spent && stack.len() + unused >= self.permits + waiting
        }

        /// The state after one step of CPU `i`, or `None` when it is done.
        fn step(mut self, tag: Tag, i: usize) -> Option<Self>
        {
            let next = match self.cpus[i]
            {
                Cpu::Permit =>
                {
                    if self.on(tag, |f| f.take_permits(1, 0))
                    {
                        Cpu::Look
                    }
                    else
                    {
                        Cpu::Done
                    }
                }
                Cpu::Look => pop_or_unused(self.head),
                Cpu::Link { seen } => Cpu::Pop {
                    seen,
                    next: seen.index().and_then(|index| *self.link(index)),
                },
                Cpu::Pop { seen, next } => match self.on(tag, |f| f.try_change(seen, next))
                {
                    Ok(()) => Cpu::Own {
                        index: seen.index().expect("a pop of an empty stack"),
                    },
                    Err(found) => pop_or_unused(found),
                },
                Cpu::Unused => self.claim_at(self.unused),
                Cpu::Claim { seen } => match self.on(tag, |f| f.try_unused(seen))
                {
                    Ok(()) => Cpu::Own {
                        index: NonZeroU32::new(seen).expect("the cursor names slot 0"),
                    },
                    Err(found) => self.claim_at(found),
                },
                Cpu::Own { index } => Cpu::SetLink {
                    index,
                    seen: self.head,
                },
                Cpu::SetLink { index, seen } =>
                {
                    *self.link(index) = seen.index();
                    Cpu::Push { index, seen }
                }
                Cpu::Push { index, seen } =>
                {
                    match self.on(tag, |f| f.try_change(seen, Some(index)))
                    {
                        Ok(()) => Cpu::Give,
                        Err(found) => Cpu::SetLink { index, seen: found },
                    }
                }
                Cpu::Give =>
                {
                    self.on(tag, |f| f.give_permits(1));
                    Cpu::Done
                }
                Cpu::Done => return None,
            };
            self.cpus[i] = next;
            Some(self)
        }

        /// Where a taker goes that read the cursor at `seen`.
        fn claim_at(&mut self, seen: u32) -> Cpu
        {
            if seen < LIMIT
            {
                Cpu::Claim { seen }
            }
            else
            {
                self.spent = true;
                Cpu::Look
            }
        }
    }

    /// Where a taker goes that read the stack's head as `head`.
    fn pop_or_unused(head: Head) -> Cpu
    {
        if head.index().is_some()
        {
            Cpu::Link { seen: head }
        }
        else
        {
            Cpu::Unused
        }
    }

    /// Slot `n`.
    fn slot(n: u32) -> NonZeroU32
    {
        NonZeroU32::new(n).unwrap()
    }

    /// Slots 1 and 2 on the stack, 2 under 1, slot 3 unused.
    fn two_recycled(cpus: [Cpu; CPUS]) -> State
    {
        State {
            permits: SLOTS,
            head: Head::EMPTY.changed_to(Some(slot(1))),
            unused: 3,
            links: [Some(slot(2)), None, None],
            cpus,
            spent: false,
        }
    }

    /// Slots 1 and 2 owned by the first and second CPU, which give them back;
    /// slot 3 unused, wanted by the others.
    fn one_unused(cpus: [Cpu; CPUS]) -> State
    {
        State {
            permits: 1,
            head: Head::EMPTY,
            unused: 3,
            links: [None; SLOTS],
            cpus,
            spent: false,
        }
    }

    /// Walk every schedule from `start`: every state reached, or the first
    /// unsound one.
    fn search(tag: Tag, start: State) -> Result<Vec<State>, State>
    {
        let mut seen = HashSet::new();
        let mut reached = Vec::new();
        let mut todo = vec![start];
        while let Some(s) = todo.pop()
        {
            if !s.sound()
            {
                return Err(s);
            }
            if seen.insert(s)
            {
                reached.push(s);
                todo.extend((0..CPUS).filter_map(|i| s.step(tag, i)));
            }
        }
        Ok(reached)
    }

    /// Every start: takers alone, and takers beside CPUs that give a slot
    /// back.
    fn starts() -> [State; 4]
    {
        let own = |n| Cpu::Own { index: slot(n) };
        [
            two_recycled([Cpu::Permit; CPUS]),
            one_unused([own(1), Cpu::Permit, Cpu::Permit]),
            one_unused([own(1), own(2), Cpu::Permit]),
            State {
                permits: 0,
                unused: LIMIT,
                ..one_unused([own(1), own(2), Cpu::Permit])
            },
        ]
    }

    // Defects guarded: a slot handed to two owners, a slot lost, a permit
    // counted with no slot behind it, and a taker with a permit that finds
    // neither a recycled nor an unused slot, on any schedule.
    #[test]
    fn no_schedule_hands_a_slot_out_twice_or_counts_a_permit_without_a_slot()
    {
        for start in starts()
        {
            let states = search(Tag::Kept, start)
                .unwrap_or_else(|s| panic!("from {start:?} an unsound state: {s:?}"));
            for s in &states
            {
                if s.cpus.iter().all(|c| *c == Cpu::Done)
                {
                    // Every slot is back, or was never taken, with its permit.
                    let mut end = *s;
                    let free = end.stack().unwrap().len() + (LIMIT - s.unused) as usize;
                    assert_eq!(s.permits, free, "{s:?}");
                }
            }
        }
    }

    // Defect guarded: a taker with a permit that waits for another CPU to
    // move.
    #[test]
    fn a_taker_with_a_permit_run_alone_gets_its_slot_from_every_state()
    {
        for start in starts()
        {
            for s in search(Tag::Kept, start).unwrap()
            {
                for i in (0..CPUS).filter(|&i| s.cpus[i].owed())
                {
                    let mut alone = s;
                    let mut steps = 0;
                    while alone.cpus[i].owed()
                    {
                        steps += 1;
                        assert!(steps <= ALONE, "CPU {i} finds no slot from {s:?}");
                        alone = alone.step(Tag::Kept, i).unwrap();
                    }
                }
            }
        }
    }

    // Defect guarded: a head word without its change tag, on which a pop
    // swaps in the link it read before the slot was taken and given back.
    #[test]
    fn a_head_without_its_change_tag_hands_a_slot_out_twice()
    {
        let mut start = two_recycled([Cpu::Permit; CPUS]);
        start.head = Head(start.head.0 & (CHANGE - 1));
        search(Tag::Dropped, start).unwrap_err();
    }

    #[test]
    fn permits_stop_at_the_slots_kept_back()
    {
        let f = FreeSlots::new();
        assert!(!f.take_permits(1, 0), "a permit without a slot");
        f.give_permits(5);
        assert!(!f.take_permits(2, 4));
        assert_eq!(f.permits(), 5, "a refused take changes nothing");
        assert!(f.take_permits(1, 4));
        assert!(!f.take_permits(1, 4));
        assert!(f.take_permits(4, 0));
        assert!(!f.take_permits(1, 0));
        assert_eq!(f.permits(), 0);
    }

    // Defect guarded: a slot taken by two threads, or lost, when whole takes
    // and pushes run at once.
    #[test]
    fn threads_take_and_give_back_distinct_slots()
    {
        use std::sync::atomic::AtomicBool;

        const THREADS: u32 = 4;
        // Fewer slots than the threads want, so some are refused a permit.
        const COUNT: u32 = 6;
        let f = FreeSlots::new();
        f.give_permits(COUNT as usize);
        let links: Vec<AtomicU32> = (0..=COUNT).map(|_| AtomicU32::new(0)).collect();
        let owned: Vec<AtomicBool> = (0..=COUNT).map(|_| AtomicBool::new(false)).collect();
        std::thread::scope(|s| {
            for _ in 0..THREADS
            {
                s.spawn(|| {
                    for _ in 0..20_000
                    {
                        if !f.take_permits(2, 0)
                        {
                            continue;
                        }
                        let taken = [(); 2].map(|()| {
                            let index = f.take(
                                || COUNT + 1,
                                |i| {
                                    NonZeroU32::new(links[i.get() as usize].load(Ordering::Relaxed))
                                },
                            );
                            let was = owned[index.get() as usize].swap(true, Ordering::Relaxed);
                            assert!(!was, "slot {index} taken twice");
                            index
                        });
                        for index in taken
                        {
                            owned[index.get() as usize].store(false, Ordering::Relaxed);
                            f.push(index, |next| {
                                links[index.get() as usize]
                                    .store(next.map_or(0, NonZeroU32::get), Ordering::Relaxed);
                            });
                        }
                    }
                });
            }
        });
        assert_eq!(f.permits(), COUNT as usize, "a slot was lost");
    }
}

/// Bounded proofs of the head word (docs/testing.md § Bounded verification).
#[cfg(kani)]
mod proofs
{
    use super::*;

    #[kani::proof]
    fn a_change_keeps_the_index_and_never_keeps_the_word()
    {
        let head = Head(kani::any());
        let index = NonZeroU32::new(kani::any());
        let next = head.changed_to(index);
        assert_eq!(next.index(), index);
        assert_ne!(next, head);
        assert_eq!(next.0 >> 32, ((head.0 >> 32) + 1) & 0xFFFF_FFFF);
    }

    #[kani::proof]
    fn a_swap_on_a_changed_head_fails_and_changes_nothing()
    {
        let seen = Head(kani::any());
        let now = Head(kani::any());
        kani::assume(now != seen);
        let f = FreeSlots::new();
        f.recycled.store(now.0, Ordering::Relaxed);
        assert_eq!(f.try_change(seen, NonZeroU32::new(kani::any())), Err(now));
        assert_eq!(f.head(), now);
    }
}
