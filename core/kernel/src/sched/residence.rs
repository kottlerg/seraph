// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/residence.rs

//! Residence: the one CPU a thread can be found on, and the decisions the
//! lifecycle commits and waits take from it under the thread's `sched_lock`.
//!
//! A thread resides on the CPU its `resident_cpu` names, which every writer
//! sets under the thread's `sched_lock`. The lifecycle paths rely on four
//! invariants (core/kernel/docs/scheduling-internals.md § `ThreadState`
//! Transitions, "Residence"):
//!
//! - R0: a `Created` thread is linked on no run queue and `current` on no
//!   CPU, so its commits take no CPU lock.
//! - R1: a thread linked on a run queue is linked on `resident_cpu`'s.
//! - R2: a CPU whose `current` is the thread is `resident_cpu`, or a CPU in
//!   the thread's switch-out window, which runs it only on into `schedule()`'s
//!   switch away from it, with `context_saved` 0 for the whole window.
//! - R3: under the `sched_lock`, a thread that is not `current` on
//!   `resident_cpu` (read under that CPU's lock) and whose `context_saved`
//!   reads 1 (Acquire) is `current` on no CPU.
//!
//! So a lifecycle commit takes the thread's `sched_lock`, then the one lock
//! of `resident_cpu`, and a wait for a thread to leave every CPU reads that
//! one CPU and `context_saved`. The decisions are pure functions of what the
//! caller read under those locks, so the host tests below drive every arm,
//! and the bounded proof below checks the invariants over a model of every
//! transition that moves a thread between CPUs and queues.

use super::thread::ThreadState;

/// The scheduler lock a lifecycle commit of a thread takes, decided under
/// its `sched_lock` from its `state` and `resident_cpu`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommitLock
{
    /// The thread is `Exited`, which is terminal: the commit writes nothing
    /// and takes no CPU lock.
    Refused,
    /// The thread is `Created`: linked nowhere and `current` nowhere (R0),
    /// so its `sched_lock` alone serialises the commit.
    SchedLockOnly,
    /// The lock of the CPU the thread resides on.
    Resident(usize),
}

/// The [`CommitLock`] of a thread whose `state` and `resident_cpu` were
/// read under its held `sched_lock`.
pub const fn commit_lock(state: ThreadState, resident_cpu: u32) -> CommitLock
{
    match state
    {
        ThreadState::Exited => CommitLock::Refused,
        ThreadState::Created => CommitLock::SchedLockOnly,
        ThreadState::Ready | ThreadState::Running | ThreadState::Blocked | ThreadState::Stopped =>
        {
            CommitLock::Resident(resident_cpu as usize)
        }
    }
}

/// What a search of the resident CPU's run queue for the thread's link found:
/// the drain of a `Stopped` or `Exited` commit or of an address-space hold's
/// stop, which removes the link, or a priority relocation, which moves it to
/// another level of the same queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unlink
{
    /// The thread is linked on no run queue.
    NotLinked,
    /// The thread was linked on the resident CPU's queue, and is removed (or,
    /// by a relocation, moved).
    Removed,
    /// The thread is linked, but not on the resident CPU's queue: R1 is
    /// broken. Debug builds panic; release builds redo the operation under
    /// every CPU's lock instead, which finds the link wherever it is.
    OffResident,
}

/// The [`Unlink`] of a search that read `linked` (`queued_on >= 0`) under
/// the thread's `sched_lock` and the resident CPU's lock, and, when linked,
/// `removed`, the result of the removal (or the relocation's move) from the
/// resident CPU's queue under that CPU's lock.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "`linked` and `removed` are data: the link read and the removal's result"
)]
pub const fn unlink(linked: bool, removed: bool) -> Unlink
{
    match (linked, removed)
    {
        (false, _) => Unlink::NotLinked,
        (true, true) => Unlink::Removed,
        (true, false) => Unlink::OffResident,
    }
}

/// Whether a thread is `current` on no CPU with its last register save
/// published (R3): it is not `current` on its resident CPU, read under that
/// CPU's lock, and its `context_saved` reads 1, both under its `sched_lock`.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "both are data: the `current` read and the `context_saved` read"
)]
pub const fn off_cpu(current_on_resident: bool, context_saved: bool) -> bool
{
    !current_on_resident && context_saved
}

/// Whether a start target may be linked: no waker owes it a wake (`owed`),
/// and it is off every CPU with its save published ([`off_cpu`]).
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "all are data: the pin, `context_saved` and `current` reads"
)]
pub const fn ready_to_link(owed: bool, saved: bool, current_on_resident: bool) -> bool
{
    !owed && off_cpu(current_on_resident, saved)
}

/// What one pass of a start's settle loop decides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settle
{
    /// The thread is neither `Created` nor `Stopped`: a concurrent start
    /// resumed it, or it is `Exited`. Nothing is written.
    Refused,
    /// The thread is not yet safe to link. With `prod`, it is `current` on
    /// its resident CPU, which the start prods so it reschedules.
    Wait
    {
        /// The resident CPU still runs the thread.
        prod: bool,
    },
    /// The thread is off every CPU, its save published, and owed no wake: the
    /// start commits it `Ready`.
    Commit,
}

/// The [`Settle`] of a start target whose `state`, owed-wake pin (`owed`)
/// and `context_saved` (`saved`) were read under its `sched_lock`, and
/// whether it is `current` on its resident CPU, read under that CPU's lock
/// (false, with no CPU lock, for a `Created` thread: R0).
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "all are data: the pin, `context_saved` and `current` reads"
)]
pub const fn start_settle(
    state: ThreadState,
    owed: bool,
    saved: bool,
    current_on_resident: bool,
) -> Settle
{
    if !matches!(state, ThreadState::Created | ThreadState::Stopped)
    {
        Settle::Refused
    }
    else if current_on_resident
    {
        Settle::Wait { prod: true }
    }
    else if !ready_to_link(owed, saved, current_on_resident)
    {
        Settle::Wait { prod: false }
    }
    else
    {
        Settle::Commit
    }
}

/// Whether a commit of `state` posts the stopped check (`STOPPED`) to the
/// resident CPU: an `Exited` commit of a thread `current` there. A CPU in
/// the thread's switch-out window needs none, since it never returns the
/// thread to user mode (R2).
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "`current_on_resident` is data: the `current` read of the resident CPU"
)]
pub const fn posts_stopped(state: ThreadState, current_on_resident: bool) -> bool
{
    matches!(state, ThreadState::Exited) && current_on_resident
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// Every state other than `Created` and `Exited`.
    const RESIDENT: [ThreadState; 4] = [
        ThreadState::Ready,
        ThreadState::Running,
        ThreadState::Blocked,
        ThreadState::Stopped,
    ];

    // Defect caught: a commit of an `Exited` thread that takes a lock and
    // writes, reviving a thread an object teardown is freeing.
    #[test]
    fn an_exited_thread_is_refused_wherever_it_resided()
    {
        for cpu in [0, 7, u32::MAX]
        {
            assert_eq!(commit_lock(ThreadState::Exited, cpu), CommitLock::Refused);
        }
    }

    // Defect caught: every start or delete of a never-run thread taking
    // CPU 0's lock, the `resident_cpu` a thread is created with.
    #[test]
    fn a_created_thread_commits_under_its_sched_lock_alone()
    {
        assert_eq!(
            commit_lock(ThreadState::Created, 0),
            CommitLock::SchedLockOnly
        );
    }

    // Defect caught: a commit that locks a CPU other than the one the thread
    // resides on, which neither links it nor runs it.
    #[test]
    fn a_live_thread_commits_under_its_resident_cpus_lock()
    {
        for state in RESIDENT
        {
            for cpu in [0, 3, 8191]
            {
                assert_eq!(
                    commit_lock(state, cpu),
                    CommitLock::Resident(cpu as usize),
                    "{state:?}"
                );
            }
        }
    }

    // Defect caught: a link off the resident CPU taken as drained, which
    // leaves a stale entry of a freed thread on another CPU's queue.
    #[test]
    fn a_link_the_resident_queue_does_not_hold_is_detected()
    {
        assert_eq!(unlink(false, false), Unlink::NotLinked);
        assert_eq!(unlink(true, true), Unlink::Removed);
        assert_eq!(unlink(true, false), Unlink::OffResident);
    }

    // Defect caught: a start of a thread that is running again, or exited.
    #[test]
    fn a_start_of_a_thread_neither_created_nor_stopped_is_refused()
    {
        for state in [
            ThreadState::Ready,
            ThreadState::Running,
            ThreadState::Blocked,
            ThreadState::Exited,
        ]
        {
            assert_eq!(
                start_settle(state, false, true, false),
                Settle::Refused,
                "{state:?}"
            );
        }
    }

    // Defect caught: a start that links a thread its resident CPU still runs
    // (a second CPU would dispatch it, #314/#293), or that waits for it
    // without prodding that CPU.
    #[test]
    fn a_start_waits_for_and_prods_the_resident_cpu_running_its_target()
    {
        for state in [ThreadState::Created, ThreadState::Stopped]
        {
            for (owed, saved) in [(false, true), (true, false)]
            {
                assert_eq!(
                    start_settle(state, owed, saved, true),
                    Settle::Wait { prod: true },
                    "{state:?}"
                );
            }
        }
    }

    // Defect caught: a start that links a thread whose last save has not
    // published (it would run on a stale frame) or that a waker still owes
    // a wake (the late wake would link a later park).
    #[test]
    fn a_start_waits_for_the_save_and_an_owed_wake()
    {
        assert_eq!(
            start_settle(ThreadState::Stopped, false, false, false),
            Settle::Wait { prod: false }
        );
        assert_eq!(
            start_settle(ThreadState::Stopped, true, true, false),
            Settle::Wait { prod: false }
        );
    }

    // Defect caught: a start that never commits a settled thread.
    #[test]
    fn a_settled_start_target_commits()
    {
        for state in [ThreadState::Created, ThreadState::Stopped]
        {
            assert_eq!(
                start_settle(state, false, true, false),
                Settle::Commit,
                "{state:?}"
            );
        }
    }
}

/// Bounded proof of the residence invariants over a model of one thread and
/// three CPUs (docs/testing.md § Bounded verification).
///
/// The model is an abstraction of the code, mapped to it by review: each
/// transition is one step that the code takes under the locks named on it,
/// so steps under a common lock do not interleave inside each other, and a
/// step's guard is what the code reads under those locks. The lifecycle
/// commits call the decisions above, so the proof checks the code's own
/// decisions against every interleaving of the other transitions. After every
/// step it asserts R0 to R3, that the commit's drain never meets a link off
/// the resident CPU, that a start commits only a thread `current` nowhere,
/// that an `Exited` thread executes on a CPU only after a `STOPPED` post to
/// it, and that once a Thread free's gates have passed the thread is
/// `current` nowhere, linked nowhere and reserved by no pass, and stays so.
///
/// Three CPUs give a thread a resident CPU, a window CPU and a third CPU for
/// a wake or pass to name. Each harness takes `STEPS` steps, enough to reach
/// from its start state a park, a wake or pass reservation, the claim of the
/// woken thread, a commit and the window's end in any order.
#[cfg(kani)]
mod proofs
{
    use super::{
        CommitLock, Settle, Unlink, commit_lock, off_cpu, posts_stopped, start_settle, unlink,
    };
    use crate::sched::thread::ThreadState;

    /// CPUs of the model.
    const CPUS: usize = 3;

    /// Steps each harness takes.
    const STEPS: usize = 8;

    /// One thread's residence, and the per-CPU views of it.
    #[derive(Clone, Copy)]
    struct Model
    {
        /// `state`.
        state: ThreadState,
        /// The CPU whose run queue links the thread (`queued_on >= 0`).
        linked: Option<usize>,
        /// `resident_cpu`.
        resident: usize,
        /// The CPUs whose `current` is the thread.
        current: [bool; CPUS],
        /// The CPUs in the thread's switch-out window: they run it only on
        /// into `schedule()`'s switch away from it.
        window: [bool; CPUS],
        /// The CPUs that named the thread `current` (`set_running`) and
        /// have not yet made its dispatch flip.
        flip: [bool; CPUS],
        /// `context_saved`.
        saved: bool,
        /// A pass reservation (`wake_passing`) is outstanding, its pin held.
        reserved: bool,
        /// An IPC park's pre-clear of `context_saved`, not yet committed or
        /// rolled back.
        precleared: bool,
        /// A start commit's link is owed (its `start_seq` is current).
        start_owed: bool,
        /// The CPUs a `STOPPED` post reached.
        posted: [bool; CPUS],
        /// The gates of a Thread free passed so far (`wait_until_off_cpu`'s
        /// two steps, then the owed-wake gate).
        gates: u8,
    }

    impl Model
    {
        /// A thread just created: `Created`, `resident_cpu` 0, saved.
        const fn created() -> Self
        {
            Self {
                state: ThreadState::Created,
                linked: None,
                resident: 0,
                current: [false; CPUS],
                window: [false; CPUS],
                flip: [false; CPUS],
                saved: true,
                reserved: false,
                precleared: false,
                start_owed: false,
                posted: [false; CPUS],
                gates: 0,
            }
        }

        /// A thread running on CPU 0, dispatched there.
        const fn running() -> Self
        {
            let mut m = Self::created();
            m.state = ThreadState::Running;
            m.current[0] = true;
            m
        }

        /// No CPU is in the thread's switch-out window.
        fn no_window(&self) -> bool
        {
            !self.window.iter().any(|&w| w)
        }

        /// The thread executes on `cpu`: `current` there, its flip made,
        /// and no CPU still switching away from it.
        fn executes(&self, cpu: usize) -> bool
        {
            self.current[cpu] && !self.window[cpu] && !self.flip[cpu] && self.no_window()
        }

        /// The one CPU the thread executes on, if any.
        fn executing(&self) -> Option<usize>
        {
            (0..CPUS).find(|&c| self.executes(c))
        }

        /// The thread's own steps on the CPU it executes on.
        fn own_step(&mut self, cpu: usize, choice: u8)
        {
            match choice
            {
                // An IPC park's pre-clear, under the source lock.
                0 if self.state == ThreadState::Running && self.saved && !self.precleared =>
                {
                    self.saved = false;
                    self.precleared = true;
                }
                // The rollback of a pre-clear whose park did not commit.
                1 if self.precleared =>
                {
                    self.saved = true;
                    self.precleared = false;
                }
                // `commit_blocked`: the park commit, under the sched_lock.
                2 if self.state == ThreadState::Running =>
                {
                    self.state = ThreadState::Blocked;
                    self.saved = false;
                    self.precleared = false;
                    self.window[cpu] = true;
                }
                // `schedule()`'s local requeue and switch to another thread,
                // under the sched_lock and this CPU's lock; it requeues only
                // a thread this CPU dispatched (`owned_by_another_cpu`).
                3 if self.state == ThreadState::Running
                    && self.linked.is_none()
                    && self.resident == cpu
                    && !self.precleared =>
                {
                    self.state = ThreadState::Ready;
                    self.linked = Some(cpu);
                    self.resident = cpu;
                    self.saved = false;
                    self.window[cpu] = true;
                }
                // `schedule()`'s requeue to the CPU its affinity names,
                // under the sched_lock and that CPU's lock.
                4 if self.state == ThreadState::Running
                    && self.linked.is_none()
                    && self.resident == cpu
                    && !self.precleared =>
                {
                    let to = (cpu + 1) % CPUS;
                    self.saved = false;
                    self.state = ThreadState::Ready;
                    self.linked = Some(to);
                    self.resident = to;
                    self.window[cpu] = true;
                }
                // `schedule()` switching away from a `Stopped` or
                // `Exited` thread, which its requeue denylist skips.
                5 if matches!(self.state, ThreadState::Stopped | ThreadState::Exited)
                    && !self.precleared =>
                {
                    self.saved = false;
                    self.window[cpu] = true;
                }
                _ =>
                {}
            }
        }

        /// One step of any CPU, chosen by `kind` and `cpu`.
        fn step(&mut self, kind: u8, cpu: usize, choice: u8)
        {
            match kind
            {
                0 =>
                {
                    if let Some(on) = self.executing()
                    {
                        self.own_step(on, choice);
                    }
                }
                // The switch that ends a window: `set_running(next)`, then
                // `switch()` publishes the save.
                1 if self.window[cpu] =>
                {
                    self.current[cpu] = false;
                    self.window[cpu] = false;
                    self.saved = true;
                }
                // A window CPU's `schedule()` selecting the thread again
                // after a wake linked it there (`next == current`).
                2 if self.window[cpu]
                    && self.linked == Some(cpu)
                    && self.state == ThreadState::Ready =>
                {
                    self.linked = None;
                    self.state = ThreadState::Running;
                    self.window[cpu] = false;
                }
                // A wake link (`link_woken_at`) on any CPU, under the
                // sched_lock and that CPU's lock.
                3 if matches!(self.state, ThreadState::Blocked | ThreadState::Created)
                    && self.linked.is_none()
                    && !self.reserved =>
                {
                    self.state = ThreadState::Ready;
                    self.linked = Some(cpu);
                    self.resident = cpu;
                }
                // A pass reservation (`wake_passing`) by a waker running on
                // `cpu`, under the sched_lock.
                4 if self.state == ThreadState::Blocked
                    && self.linked.is_none()
                    && !self.reserved
                    && !self.current[cpu] =>
                {
                    self.state = ThreadState::Ready;
                    self.resident = cpu;
                    self.reserved = true;
                }
                // The waker's direct switch names the reserved thread
                // `current` on its CPU, under that CPU's lock.
                5 if self.reserved
                    && !self.current[self.resident]
                    && !self.flip.iter().any(|&f| f) =>
                {
                    let on = self.resident;
                    self.current[on] = true;
                    self.flip[on] = true;
                }
                // The waker links the reserved thread instead
                // (`link_passed_held`), under the sched_lock and its CPU's
                // lock; refused unless `Ready`.
                6 if self.reserved && !self.flip.iter().any(|&f| f) =>
                {
                    if self.state == ThreadState::Ready
                    {
                        self.linked = Some(self.resident);
                    }
                    self.reserved = false;
                }
                // A dispatch's dequeue and `set_running`, under the CPU's
                // lock; the skip loop drops a `Stopped` or `Exited` entry.
                7 if self.linked == Some(cpu) && !self.current[cpu] =>
                {
                    self.linked = None;
                    if !matches!(self.state, ThreadState::Stopped | ThreadState::Exited)
                    {
                        self.current[cpu] = true;
                        self.flip[cpu] = true;
                    }
                }
                // The dispatch flip (`mark_dispatched`, `flip_passed`),
                // under the sched_lock: refused unless `Ready`; a thread
                // whose save has not published is waited for or handed back
                // (linked on this CPU) as `choice` picks.
                8 if self.flip[cpu] =>
                {
                    self.flip[cpu] = false;
                    self.reserved = false;
                    if self.state != ThreadState::Ready
                    {
                        self.current[cpu] = false;
                    }
                    else if !self.saved && choice % 2 == 0
                    {
                        self.current[cpu] = false;
                        self.linked = Some(cpu);
                        self.resident = cpu;
                    }
                    else
                    {
                        self.state = ThreadState::Running;
                        self.resident = cpu;
                    }
                }
                // A lifecycle commit: a stop, an exit or kill, or a start.
                9 => self.commit(choice),
                // The start's link (`enqueue_ready_thread`), under the
                // sched_lock and the target CPU's lock.
                10 if self.start_owed
                    && self.state == ThreadState::Ready
                    && self.linked.is_none() =>
                {
                    self.linked = Some(cpu);
                    self.resident = cpu;
                    self.start_owed = false;
                }
                // A Thread free's gates (`wait_until_off_cpu`, then the
                // owed-wake gate), each a read under the locks it names.
                11 if self.state == ThreadState::Exited => self.free_gate(),
                _ =>
                {}
            }
        }

        /// A lifecycle commit, under the sched_lock and the lock
        /// [`commit_lock`] names: a stop (`choice` 0), an exit or kill
        /// (1), or a start (2).
        fn commit(&mut self, choice: u8)
        {
            let current_on_resident = match commit_lock(self.state, self.resident as u32)
            {
                CommitLock::Refused => return,
                CommitLock::SchedLockOnly => false,
                CommitLock::Resident(cpu) => self.current[cpu],
            };
            let locked = match commit_lock(self.state, self.resident as u32)
            {
                CommitLock::Resident(cpu) => Some(cpu),
                CommitLock::Refused | CommitLock::SchedLockOnly => None,
            };
            if choice % 3 == 2
            {
                if start_settle(self.state, self.reserved, self.saved, current_on_resident)
                    == Settle::Commit
                {
                    assert!(
                        !self.current.iter().any(|&c| c),
                        "a start committed a thread current on a CPU"
                    );
                    assert!(self.linked.is_none(), "a start committed a linked thread");
                    self.state = ThreadState::Ready;
                    self.start_owed = true;
                }
                return;
            }
            let state = if choice % 3 == 0
            {
                ThreadState::Stopped
            }
            else
            {
                ThreadState::Exited
            };
            let linked = self.linked.is_some();
            let removed = linked && self.linked == locked;
            match unlink(linked, removed)
            {
                Unlink::OffResident => panic!("a commit met a link off the resident CPU"),
                Unlink::Removed => self.linked = None,
                Unlink::NotLinked =>
                {}
            }
            self.state = state;
            self.start_owed = false;
            if let Some(cpu) = locked
                && posts_stopped(state, current_on_resident)
            {
                self.posted[cpu] = true;
            }
        }

        /// The next gate of a Thread free of an `Exited` thread.
        fn free_gate(&mut self)
        {
            let passes = match self.gates
            {
                // Step 1: not `current` on the resident CPU.
                0 => !self.current[self.resident],
                // Step 2: the save published.
                1 => self.saved,
                // The owed-wake gate: no pass reservation's pin.
                2 => !self.reserved,
                _ => false,
            };
            if passes
            {
                self.gates += 1;
            }
        }

        /// The invariants, after every step.
        fn check(&self)
        {
            if self.state == ThreadState::Created
            {
                assert!(self.linked.is_none(), "R0: a created thread is linked");
                assert!(
                    !self.current.iter().any(|&c| c),
                    "R0: a created thread is current"
                );
            }
            if let Some(cpu) = self.linked
            {
                assert!(cpu == self.resident, "R1: linked off the resident CPU");
            }
            for cpu in 0..CPUS
            {
                assert!(
                    !self.current[cpu] || cpu == self.resident || self.window[cpu],
                    "R2: current off the resident CPU outside a window"
                );
                assert!(
                    !(self.state == ThreadState::Exited && self.executes(cpu)) || self.posted[cpu],
                    "an exited thread executes on a CPU no STOPPED post reached"
                );
            }
            if off_cpu(self.current[self.resident], self.saved)
            {
                assert!(
                    !self.current.iter().any(|&c| c),
                    "R3: off the resident CPU and saved, yet current"
                );
            }
            if self.gates == 3
            {
                assert!(
                    !self.current.iter().any(|&c| c) && self.linked.is_none() && !self.reserved,
                    "a freed thread is current, linked or reserved"
                );
            }
        }
    }

    /// Run `STEPS` symbolic steps from `start`, checking after each.
    fn explore(start: Model)
    {
        let mut m = start;
        m.check();
        for _ in 0..STEPS
        {
            let kind: u8 = kani::any();
            let cpu: usize = kani::any();
            let choice: u8 = kani::any();
            kani::assume(kind <= 11 && cpu < CPUS);
            m.step(kind, cpu, choice);
            m.check();
        }
    }

    /// From creation: the start, the first wake and dispatch, and a delete
    /// or kill of a thread that never ran. The step loop runs `STEPS` times
    /// and each check's loops `CPUS` times, so an unwind bound of
    /// `STEPS + 1` covers every loop.
    #[kani::proof]
    #[kani::unwind(9)]
    fn residence_holds_from_creation()
    {
        explore(Model::created());
    }

    /// From a thread running on CPU 0: its parks and requeues, the wakes,
    /// passes and claims of it in its window, and the commits that meet it
    /// anywhere on the way. Bounds as for `residence_holds_from_creation`.
    #[kani::proof]
    #[kani::unwind(9)]
    fn residence_holds_from_a_running_thread()
    {
        explore(Model::running());
    }
}
