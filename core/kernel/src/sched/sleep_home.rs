// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/sleep_home.rs

//! The per-CPU sleep lists' pure decisions: how a carried expiry joins a
//! carry queue while another CPU's queue may hold the same thread, and, in the
//! bounded model below, which list every operation on an entry locks.
//!
//! Each CPU owns one sleep list (`crate::sched::SleepList`). A parker records
//! the CPU it runs on in its TCB's `sleep_cpu` before it writes its deadline,
//! and every operation on its entry takes the lock of that one list: the add,
//! a claimer's removal, a reply rebind, and the pop of the CPU that owns it.
//! Every clear of a listed deadline is therefore made under the lock of the
//! list that holds the entry, which is the arbitration between the pop and a
//! claimer (core/kernel/docs/thread-lifecycle-and-sleep.md § Sleep List
//! Invariants).
//!
//! A timed IPC park whose source stays busy is carried by the CPU that popped
//! it, or merged into the queue of another CPU that already holds the thread
//! (`crate::sched::expiry_carry`). A thread has one carry link, in its TCB,
//! yet two CPUs can carry it at once: CPU c carries a park, a waker claims
//! that park, the thread parks again on CPU d, and d pops and carries the new
//! park before c retries the old one. The link's [`CarryWord`] arbitrates: a
//! CPU that finds the thread in no queue claims the link and queues it
//! ([`CarryJoin::Link`]); one that finds it queued merges its snapshot into
//! the word, the newer park winning, and drops its own pin
//! ([`CarryJoin::Merged`]). The CPU whose queue holds the thread takes the
//! word's snapshot when it retries, so it resolves the newest carried park,
//! and an older one, which can only lose, is never retried.

use crate::sched::thread::NO_SLEEP_CPU;

/// A carried park's snapshot: its IPC state's code
/// (`IpcThreadState::carry_code`) and its `park_seq`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CarrySnap
{
    /// The popped park's IPC state, as its code.
    pub state: u8,
    /// The popped park's `park_seq`.
    pub park_seq: u32,
}

/// A thread's carry word: whether a carry queue holds the thread (or a CPU
/// has claimed its link to queue it), and the snapshot of the park it
/// carries. One atomic word, so a merge and a retry's take never tear.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CarryWord(pub u64);

impl CarryWord
{
    /// In no carry queue.
    pub const IDLE: Self = Self(0);

    /// The queued bit.
    const QUEUED: u64 = 1 << 63;

    /// The word of a queued thread carrying `snap`.
    pub fn queued_with(snap: CarrySnap) -> Self
    {
        Self(Self::QUEUED | (u64::from(snap.state) << 32) | u64::from(snap.park_seq))
    }

    /// Whether a carry queue holds the thread.
    pub const fn is_queued(self) -> bool
    {
        self.0 & Self::QUEUED != 0
    }

    /// The carried snapshot.
    pub fn snap(self) -> CarrySnap
    {
        CarrySnap {
            state: u8::try_from((self.0 >> 32) & 0xFF).unwrap_or(0),
            park_seq: u32::try_from(self.0 & 0xFFFF_FFFF).unwrap_or(0),
        }
    }
}

/// Whether `a` is a later `park_seq` than `b`, across the counter's wrap:
/// a thread's `park_seq` only advances, and two parks one carry can name are
/// fewer than 2^31 apart.
pub const fn later_park(a: u32, b: u32) -> bool
{
    let ahead = a.wrapping_sub(b);
    ahead != 0 && ahead < (1 << 31)
}

/// How a carry of a snapshot joined the thread's carry word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CarryJoin
{
    /// The thread was in no queue: the carrier claimed its link and links it
    /// into its own queue, which then holds the carrier's pin.
    Link,
    /// A queue already holds the thread: the snapshot was merged into its
    /// word, the later park kept, and the carrier drops its own pin.
    Merged,
}

/// The word a carry of `snap` installs over `word`, and how it joins: the
/// compare-exchange of `crate::sched::carry_expiry` installs it, and retries
/// on a changed word.
pub fn carry_join(word: CarryWord, snap: CarrySnap) -> (CarryWord, CarryJoin)
{
    if !word.is_queued()
    {
        return (CarryWord::queued_with(snap), CarryJoin::Link);
    }
    let held = word.snap();
    let kept = if later_park(snap.park_seq, held.park_seq)
    {
        snap
    }
    else
    {
        held
    };
    (CarryWord::queued_with(kept), CarryJoin::Merged)
}

/// The CPU whose sleep list a removal of the entry of a thread whose
/// `sleep_cpu` reads `sleep_cpu` locks, or `None` for a thread that has armed
/// no park: it has no entry, no deadline and no pop that could pin it, so its
/// removal takes no lock. Every delete makes that removal, and a list named
/// for such threads would be one lock the whole machine's deletes queue on.
pub const fn removal_home(sleep_cpu: u32) -> Option<usize>
{
    if sleep_cpu == NO_SLEEP_CPU
    {
        None
    }
    else
    {
        Some(sleep_cpu as usize)
    }
}

#[cfg(test)]
mod tests
{
    use super::{CarryJoin, CarrySnap, CarryWord, carry_join, later_park, removal_home};
    use crate::sched::thread::{IpcThreadState, NO_SLEEP_CPU};

    #[test]
    fn a_thread_that_never_parked_has_no_list_to_lock()
    {
        assert_eq!(removal_home(NO_SLEEP_CPU), None);
        for cpu in [0u8, 1, 127]
        {
            assert_eq!(removal_home(u32::from(cpu)), Some(usize::from(cpu)));
        }
    }

    const fn snap(state: u8, park_seq: u32) -> CarrySnap
    {
        CarrySnap { state, park_seq }
    }

    #[test]
    fn a_word_round_trips_its_snapshot()
    {
        for s in [
            snap(0, 0),
            snap(7, 1),
            snap(0xFF, u32::MAX),
            snap(3, 0x8000_0000),
        ]
        {
            let w = CarryWord::queued_with(s);
            assert!(w.is_queued());
            assert_eq!(w.snap(), s);
        }
        assert!(!CarryWord::IDLE.is_queued());
    }

    #[test]
    fn every_carried_state_has_a_code_that_round_trips()
    {
        for state in [
            IpcThreadState::None,
            IpcThreadState::BlockedOnSend,
            IpcThreadState::BlockedOnRecv,
            IpcThreadState::BlockedOnReply,
            IpcThreadState::BlockedOnFault,
            IpcThreadState::BlockedOnNotification,
            IpcThreadState::BlockedOnEventQueue,
            IpcThreadState::BlockedOnWaitSet,
        ]
        {
            assert_eq!(
                IpcThreadState::from_carry_code(state.carry_code()),
                Some(state)
            );
        }
        assert_eq!(IpcThreadState::from_carry_code(0xFF), None);
    }

    #[test]
    fn a_later_park_is_later_across_the_wrap()
    {
        assert!(later_park(2, 1));
        assert!(!later_park(1, 2));
        assert!(!later_park(5, 5));
        assert!(later_park(0, u32::MAX));
        assert!(later_park(1, u32::MAX - 1));
        assert!(!later_park(u32::MAX, 0));
    }

    #[test]
    fn a_carry_into_an_idle_word_links()
    {
        let (w, join) = carry_join(CarryWord::IDLE, snap(4, 10));
        assert_eq!(join, CarryJoin::Link);
        assert_eq!(w, CarryWord::queued_with(snap(4, 10)));
    }

    #[test]
    fn a_carry_into_a_queued_word_merges_and_keeps_the_later_park()
    {
        let queued = CarryWord::queued_with(snap(4, 10));
        // A later park, carried by another CPU, replaces the snapshot.
        let (w, join) = carry_join(queued, snap(2, 12));
        assert_eq!(join, CarryJoin::Merged);
        assert_eq!(w, CarryWord::queued_with(snap(2, 12)));
        // An earlier park's retry, put back while a later park is queued,
        // leaves the later one.
        let (w, join) = carry_join(w, snap(4, 10));
        assert_eq!(join, CarryJoin::Merged);
        assert_eq!(w, CarryWord::queued_with(snap(2, 12)));
    }
}

#[cfg(kani)]
mod proofs
{
    use super::{CarryJoin, CarrySnap, CarryWord, carry_join};

    /// CPUs of the models.
    const CPUS: usize = 2;

    /// Steps each harness takes.
    const STEPS: usize = 10;

    /// Where one thread's timed park stands.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Phase
    {
        /// Running, in no park.
        Running,
        /// `sleep_cpu` stored (`arm_sleep_deadline`'s first store).
        CpuStored,
        /// The deadline stored, the park not yet claimable.
        Armed,
        /// Committed `Blocked` (or published): claimable, not yet added.
        Committed,
        /// The add made: listed, or refused by a claim that came first.
        Waiting,
    }

    /// One thread's sleep-list entry and the two CPUs' lists, each
    /// operation one step under the lock it takes.
    struct Lists
    {
        phase: Phase,
        /// The CPU the thread runs on.
        exec: usize,
        /// `sleep_cpu`.
        sleep_cpu: usize,
        /// `sleep_deadline != 0`.
        deadline: bool,
        /// The list whose heap links the node.
        linked: Option<usize>,
        /// A waker claimed the park.
        claimed: bool,
        /// The pop took the park.
        popped: bool,
        /// Clears that found the park's deadline non-zero.
        takes: u8,
    }

    impl Lists
    {
        fn step(&mut self, kind: u8, cpu: usize)
        {
            match kind
            {
                // arm_sleep_deadline: sleep_cpu first.
                0 if self.phase == Phase::Running =>
                {
                    self.sleep_cpu = self.exec;
                    self.phase = Phase::CpuStored;
                }
                // The parker moved between its sleep_cpu store and its add.
                // The kernel never does this (interrupts are off from the
                // store to the add, and only a Ready thread migrates); the
                // model allows it, so its checks hold without that argument.
                1 if matches!(
                    self.phase,
                    Phase::CpuStored | Phase::Armed | Phase::Committed
                ) =>
                {
                    self.exec = cpu;
                }
                // The deadline's store.
                2 if self.phase == Phase::CpuStored =>
                {
                    self.deadline = true;
                    self.phase = Phase::Armed;
                }
                // The park commit (or the publish of a call or slot park).
                3 if self.phase == Phase::Armed => self.phase = Phase::Committed,
                // sleep_list_add, under list[sleep_cpu], whatever CPU runs it.
                4 if self.phase == Phase::Committed =>
                {
                    assert!(self.linked.is_none(), "an add of a linked node");
                    if self.claimed
                    {
                        assert!(!self.deadline, "an add after a claim found a deadline");
                    }
                    if self.deadline
                    {
                        self.linked = Some(self.sleep_cpu);
                    }
                    self.phase = Phase::Waiting;
                }
                // A waker's claim and sleep_list_remove, under
                // list[sleep_cpu].
                5 if matches!(self.phase, Phase::Committed | Phase::Waiting)
                    && !self.claimed
                    && !self.popped =>
                {
                    self.claimed = true;
                    if let Some(list) = self.linked
                    {
                        assert!(list == self.sleep_cpu, "a removal locked another list");
                        self.linked = None;
                    }
                    if self.deadline
                    {
                        self.deadline = false;
                        self.takes = self.takes.saturating_add(1);
                    }
                }
                // CPU cpu's pop, under its own list's lock: the swap reads
                // a non-zero deadline (the kernel debug-asserts it).
                6 if self.linked == Some(cpu) =>
                {
                    assert!(self.deadline, "a pop read a cleared deadline");
                    self.linked = None;
                    self.deadline = false;
                    self.popped = true;
                    self.takes = self.takes.saturating_add(1);
                }
                // A reply rebind of a listed call, under list[sleep_cpu].
                7 if self.phase == Phase::Waiting && self.deadline =>
                {
                    assert!(
                        self.linked.is_none() || self.linked == Some(self.sleep_cpu),
                        "a rebind locked another list"
                    );
                }
                // The park resolved (a claim's wake or the expiry): the
                // thread runs again, on any CPU.
                8 if self.phase == Phase::Waiting && (self.claimed || self.popped) =>
                {
                    assert!(self.takes == 1, "a park's deadline taken other than once");
                    assert!(
                        self.linked.is_none() && !self.deadline,
                        "a resolved park left an entry"
                    );
                    self.phase = Phase::Running;
                    self.exec = cpu;
                    self.claimed = false;
                    self.popped = false;
                    self.takes = 0;
                }
                _ =>
                {}
            }
        }

        fn check(&self)
        {
            if let Some(list) = self.linked
            {
                assert!(
                    list == self.sleep_cpu,
                    "a node linked off its sleep_cpu's list"
                );
                assert!(self.deadline, "a linked node with a cleared deadline");
            }
            assert!(self.takes <= 1, "a deadline taken twice");
        }
    }

    /// Every operation on an entry locks the list `sleep_cpu` names, so,
    /// even with the parker moved between its store and its add: a linked
    /// node is on that list with its deadline set, exactly one of the pop and
    /// a claimer's removal takes each park's deadline, a pop never reads a
    /// cleared deadline, and an add after a claim refuses. The step loop runs
    /// `STEPS` times, so an unwind bound of `STEPS + 1` covers it.
    #[kani::proof]
    #[kani::unwind(11)]
    fn every_entry_operation_locks_the_sleep_cpu_list()
    {
        let mut m = Lists {
            phase: Phase::Running,
            exec: 0,
            sleep_cpu: 0,
            deadline: false,
            linked: None,
            claimed: false,
            popped: false,
            takes: 0,
        };
        m.check();
        for _ in 0..STEPS
        {
            let kind: u8 = kani::any();
            let cpu: usize = kani::any();
            kani::assume(kind <= 8 && cpu < CPUS);
            m.step(kind, cpu);
            m.check();
        }
    }

    /// What one CPU's timer holds of the thread between its steps.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Hand
    {
        /// Nothing.
        Empty,
        /// An expiry being resolved, holding one pin; its park is the CPU's
        /// `expiry_park`.
        Expiry,
        /// An expiry whose cancel met a busy source, holding its pin, not
        /// yet carried.
        Contended,
        /// The carry word claimed for a link; the push not yet made.
        Claimed,
        /// Taken from this CPU's queue; the word not yet swapped.
        Taken,
    }

    /// One thread carried by two CPUs: its carry word, the CPUs' queues,
    /// its pins, and its current park.
    struct Carry
    {
        word: CarryWord,
        queued: [bool; CPUS],
        hand: [Hand; CPUS],
        /// The `park_seq` of each CPU's expiry in hand.
        expiry_park: [u32; CPUS],
        pins: u8,
        /// The current park's `park_seq`.
        park: u32,
        /// The current park is still blocked.
        live: bool,
        /// The current park was popped.
        popped: bool,
    }

    impl Carry
    {
        fn drop_pin(&mut self)
        {
            assert!(self.pins > 0, "a pin dropped twice");
            self.pins = self.pins.saturating_sub(1);
        }

        fn step(&mut self, kind: u8, cpu: usize, choice: bool)
        {
            let hand = self.hand[cpu];
            match kind
            {
                // CPU cpu's pop of the current park: a pin, then resolve.
                0 if self.live && !self.popped && hand == Hand::Empty =>
                {
                    self.popped = true;
                    self.pins = self.pins.saturating_add(1);
                    self.hand[cpu] = Hand::Expiry;
                    self.expiry_park[cpu] = self.park;
                }
                // resolve_expiry: lost (an earlier park, or a claimed one),
                // won, or contended.
                1 if hand == Hand::Expiry =>
                {
                    let current = self.expiry_park[cpu] == self.park && self.live;
                    if !current || choice
                    {
                        // Lost, or won (choice): the park ends either way.
                        if current
                        {
                            self.live = false;
                        }
                        self.drop_pin();
                        self.hand[cpu] = Hand::Empty;
                    }
                    else
                    {
                        self.hand[cpu] = Hand::Contended;
                    }
                }
                // carry_expiry, after the cancel returned contended: the park
                // may have ended, and another park been carried, since.
                7 if hand == Hand::Contended =>
                {
                    let snap = CarrySnap {
                        state: 2,
                        park_seq: self.expiry_park[cpu],
                    };
                    let (next, join) = carry_join(self.word, snap);
                    self.word = next;
                    match join
                    {
                        CarryJoin::Link => self.hand[cpu] = Hand::Claimed,
                        CarryJoin::Merged =>
                        {
                            self.drop_pin();
                            self.hand[cpu] = Hand::Empty;
                        }
                    }
                }
                // The push of a claimed link into this CPU's queue.
                2 if hand == Hand::Claimed =>
                {
                    self.queued[cpu] = true;
                    self.hand[cpu] = Hand::Empty;
                }
                // retry_carried's pop_front.
                3 if self.queued[cpu] && hand == Hand::Empty =>
                {
                    self.queued[cpu] = false;
                    self.hand[cpu] = Hand::Taken;
                }
                // retry_carried's swap: the word's snapshot, the link
                // released.
                4 if hand == Hand::Taken =>
                {
                    assert!(self.word.is_queued(), "a taken thread's word is idle");
                    let snap = self.word.snap();
                    self.word = CarryWord::IDLE;
                    self.hand[cpu] = Hand::Expiry;
                    self.expiry_park[cpu] = snap.park_seq;
                }
                // A waker claims the current park.
                5 if self.live => self.live = false,
                // The thread parks again, timed.
                6 if !self.live =>
                {
                    self.park = self.park.wrapping_add(1);
                    self.live = true;
                    self.popped = false;
                }
                _ =>
                {}
            }
        }

        fn check(&self)
        {
            let links = self
                .queued
                .iter()
                .zip(self.hand.iter())
                .map(|(&q, &h)| u8::from(q) + u8::from(matches!(h, Hand::Claimed | Hand::Taken)))
                .sum::<u8>();
            assert!(
                links == u8::from(self.word.is_queued()),
                "the word and the queues disagree on the link"
            );
            let held = self
                .hand
                .iter()
                .filter(|&&h| matches!(h, Hand::Expiry | Hand::Contended))
                .count();
            assert!(
                usize::from(self.pins) == held + usize::from(self.word.is_queued()),
                "a pin held by no expiry and no queue"
            );
            if self.live && self.popped
            {
                let in_hand = self
                    .hand
                    .iter()
                    .zip(self.expiry_park.iter())
                    .any(|(&h, &p)| matches!(h, Hand::Expiry | Hand::Contended) && p == self.park);
                let in_word = self.word.is_queued() && self.word.snap().park_seq == self.park;
                assert!(in_hand || in_word, "a popped live park was dropped");
            }
        }
    }

    /// Two CPUs carrying one thread: the link is in at most one queue, the
    /// word is queued exactly while a queue holds the link (or a CPU holds
    /// it between its claim and its push, or between its pop and its swap),
    /// every pin is held by an expiry in hand or the queued link, and a
    /// popped park that is still the thread's is never dropped by a merge.
    /// Unwind bounds as for `every_entry_operation_locks_the_sleep_cpu_list`.
    #[kani::proof]
    #[kani::unwind(11)]
    fn a_carry_merges_into_one_queue_and_keeps_the_live_park()
    {
        let mut m = Carry {
            word: CarryWord::IDLE,
            queued: [false; CPUS],
            hand: [Hand::Empty; CPUS],
            expiry_park: [0; CPUS],
            pins: 0,
            park: 1,
            live: true,
            popped: false,
        };
        m.check();
        for _ in 0..STEPS
        {
            let kind: u8 = kani::any();
            let cpu: usize = kani::any();
            let choice: bool = kani::any();
            kani::assume(kind <= 7 && cpu < CPUS);
            m.step(kind, cpu, choice);
            m.check();
        }
    }
}
