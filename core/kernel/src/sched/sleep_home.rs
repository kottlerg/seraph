// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/sleep_home.rs

//! Which per-CPU sleep list an operation on an entry locks, with a bounded model of
//! every operation below.
//!
//! Each CPU owns one sleep list (`crate::sched::SleepList`). A thread records
//! the CPU it runs on in its TCB's `sleep_cpu` before it writes its deadline,
//! and every operation on its entry takes the lock of that one list: the add,
//! the removal by an event that ended the wait, and the pop of the CPU that owns it.
//! Every clear of a listed deadline is therefore made under the lock of the
//! list that holds the entry
//! (core/kernel/docs/thread-lifecycle-and-sleep.md § Sleep List Invariants).

use crate::sched::thread::NO_SLEEP_CPU;

/// The CPU whose sleep list a removal of the entry of a thread whose
/// `sleep_cpu` reads `sleep_cpu` locks, or `None` for a thread that has armed
/// no wait: it has no entry and no deadline, so its removal takes no lock. Every delete makes that removal, and a list named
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
    use super::removal_home;
    use crate::sched::thread::NO_SLEEP_CPU;

    #[test]
    fn a_thread_that_never_parked_has_no_list_to_lock()
    {
        assert_eq!(removal_home(NO_SLEEP_CPU), None);
        for cpu in [0u8, 1, 127]
        {
            assert_eq!(removal_home(u32::from(cpu)), Some(usize::from(cpu)));
        }
    }
}

#[cfg(kani)]
mod proofs
{
    /// CPUs of the model.
    const CPUS: usize = 2;

    /// Steps the harness takes.
    const STEPS: usize = 10;

    /// Where one thread's timed wait stands.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Phase
    {
        /// Running, in no wait.
        Running,
        /// `sleep_cpu` stored (`arm_sleep_deadline`'s first store).
        CpuStored,
        /// The deadline stored, and the entry not yet added. An event at the
        /// object may end the wait from here on: a receive is in its CPU's slot
        /// before it lists its deadline.
        Armed,
        /// The add made: listed, or refused by an event that came first.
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
        /// An event other than the timer ended the wait.
        ended: bool,
        /// That event has removed the entry, so it may wake the thread.
        removed: bool,
        /// The pop ended the wait.
        timed_out: bool,
        /// Clears that found the wait's deadline non-zero.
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
                // The thread moved between its sleep_cpu store and its add.
                // The kernel never does this (interrupts are off from the
                // store to the add, and only a Ready thread migrates); the
                // model allows it, so its checks hold without that argument.
                1 if matches!(self.phase, Phase::CpuStored | Phase::Armed) =>
                {
                    self.exec = cpu;
                }
                // The deadline's store.
                2 if self.phase == Phase::CpuStored =>
                {
                    self.deadline = true;
                    self.phase = Phase::Armed;
                }
                // sleep_list_add, under list[sleep_cpu], whatever CPU runs it.
                3 if self.phase == Phase::Armed =>
                {
                    assert!(self.linked.is_none(), "an add of a linked node");
                    assert!(
                        !(self.removed && self.deadline),
                        "an add after a removal found a deadline"
                    );
                    if self.deadline
                    {
                        self.linked = Some(self.sleep_cpu);
                    }
                    self.phase = Phase::Waiting;
                }
                // An event's exchange of the wait word, under no list's lock.
                4 if matches!(self.phase, Phase::Armed | Phase::Waiting)
                    && !self.ended
                    && !self.timed_out =>
                {
                    self.ended = true;
                }
                // Its sleep_list_remove, under list[sleep_cpu].
                5 if self.ended && !self.removed =>
                {
                    self.removed = true;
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
                // a non-zero deadline (the kernel debug-asserts it), and the
                // exchange of the word ends the wait when no event has.
                6 if self.linked == Some(cpu) =>
                {
                    assert!(self.deadline, "a pop read a cleared deadline");
                    self.linked = None;
                    self.deadline = false;
                    self.timed_out = !self.ended;
                    self.takes = self.takes.saturating_add(1);
                }
                // The wake: the thread runs again, on any CPU.
                7 if self.phase == Phase::Waiting && (self.removed || self.timed_out) =>
                {
                    assert!(self.takes == 1, "a wait's deadline taken other than once");
                    assert!(
                        self.linked.is_none() && !self.deadline,
                        "a wait that is over left an entry"
                    );
                    self.phase = Phase::Running;
                    self.exec = cpu;
                    self.ended = false;
                    self.removed = false;
                    self.timed_out = false;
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
    /// even with the thread moved between its store and its add: a linked
    /// node is on that list with its deadline set, exactly one of the pop and
    /// an event's removal takes each wait's deadline, a pop never reads a
    /// cleared deadline, an add after a removal refuses, and no wake leaves an
    /// entry behind. The step loop runs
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
            ended: false,
            removed: false,
            timed_out: false,
            takes: 0,
        };
        m.check();
        for _ in 0..STEPS
        {
            let kind: u8 = kani::any();
            let cpu: usize = kani::any();
            kani::assume(kind <= 7 && cpu < CPUS);
            m.step(kind, cpu);
            m.check();
        }
    }
}
