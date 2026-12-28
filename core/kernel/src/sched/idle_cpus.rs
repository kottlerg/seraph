// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/idle_cpus.rs

//! The idle-CPU set and the push of queued work to an idle CPU.
//!
//! A CPU with queued threads runs one, so its timer tick fires, and at that
//! tick it moves the threads that wait behind it to CPUs with no work
//! ([`push`]). An idle CPU takes no part in it and needs no tick for it
//! (core/kernel/docs/scheduler.md § Load Balancing, "Idle push").
//!
//! The set ([`IdleCpus`]) names the CPUs worth reading. It is a hint: a CPU
//! enters it in its own idle loop, just before it halts, and leaves it at its
//! own next tick that finds a thread running, so a CPU that a wake dispatched on
//! since stays in it for up to a tick, and the push reads whether the CPU has
//! work before it chooses it and again under both run-queue locks. Two rules
//! make it enough:
//!
//! - A CPU that halts is in the set. A push that misses it because it read the
//!   set before the CPU entered it finds it at the pushing CPU's next tick, since
//!   the backlog stands.
//! - A push that finds it wakes it as any link of a thread on another CPU does,
//!   by the idle wake word or the wake IPI (`idle_wake`), whose order against the
//!   idle loop's masked check of its run queues loses no wake. That order does
//!   not rest on the set, so every access to it is `Relaxed`.
//!
//! Each CPU keeps whether it is in the set in its own scheduler
//! (`PerCpuScheduler::in_idle_set`), so the shared words are written only when
//! that changes, at most twice a tick for each CPU, and read only by a tick
//! with a backlog to push.

use core::sync::atomic::Ordering;

use super::run_queue::Backlog;
use super::{CPU_SCAN_WINDOW, PullOutcome, PullRule, cpu_after, exceeds_imbalance};
use crate::cpu_mask::AtomicCpuMask;

/// The CPUs that halted with no work and have run no thread at a tick since
/// (module doc).
pub struct IdleCpus
{
    /// One bit per CPU of this boot.
    cpus: AtomicCpuMask,
}

impl IdleCpus
{
    /// The empty set over `cpus`, an empty mask of this boot's CPU count.
    pub const fn new(cpus: AtomicCpuMask) -> Self
    {
        Self { cpus }
    }

    /// Add `cpu`. Called by that CPU's idle loop.
    pub fn enter(&self, cpu: usize)
    {
        self.cpus.set_cpu(cpu, Ordering::Relaxed);
    }

    /// Remove `cpu`. Called by that CPU's tick.
    pub fn leave(&self, cpu: usize)
    {
        self.cpus.clear_cpu(cpu, Ordering::Relaxed);
    }

    /// Whether the set is empty.
    pub fn is_empty(&self) -> bool
    {
        self.cpus.is_empty(Ordering::Relaxed)
    }

    /// The CPUs of the set, in index order from `start`, wrapping.
    pub fn from(&self, start: usize) -> impl Iterator<Item = usize> + '_
    {
        self.cpus.iter_from(start, Ordering::Relaxed)
    }
}

/// Most pushes one tick tries, each at most one hold of the two run-queue locks
/// and one wake: what bounds the time a backlog of any length adds to the
/// tick. A tuning bound; it bounds no capacity.
pub const PUSHES_PER_TICK: usize = 4;

/// The CPUs as a push reads and moves threads between them: the kernel's, or a
/// host test's model of them.
pub(super) trait PushView
{
    /// The set's CPUs from `start` ([`IdleCpus::from`]).
    fn idle_from(&self, start: usize) -> impl Iterator<Item = usize>;
    /// Whether a thread may be moved to `cpu` (`super::takes_threads`) and it
    /// has no work now (`PerCpuScheduler::has_no_work`).
    fn has_no_work(&self, cpu: usize) -> bool;
    /// How many SMT siblings of `cpu` are at work.
    fn busy_siblings(&self, cpu: usize) -> u32;
    /// Whether `cpu` lies on another NUMA node than the pushing CPU.
    fn off_node(&self, cpu: usize) -> bool;
    /// Whether the pushing CPU still queues a thread other than its idle
    /// thread.
    fn queues(&self) -> bool;
    /// The `current_load` of the pushing CPU.
    fn own_load(&self) -> u32;
    /// Move a thread of the pushing CPU to `target` under `rule`
    /// (`super::pull_unpinned_ready`).
    fn push(&mut self, target: usize, rule: PullRule) -> PullOutcome;
}

/// What one scan of the set found ([`choose`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Choice
{
    /// This CPU has no work and ranks first of those read.
    Target(usize),
    /// None of the CPUs read has no work. The next scan starts after the last
    /// one read when the scan ended at its limit, `None` when it read the set.
    Nothing(Option<usize>),
}

/// The CPU a thread is pushed to: of the first [`CPU_SCAN_WINDOW`] CPUs of the
/// set from `start`, the pushing CPU left out, one with no work, by the fewest
/// busy SMT siblings, then the pushing CPU's NUMA node, then the scan's order
/// (core/kernel/docs/scheduler.md § SMT Awareness, § NUMA Awareness). The scan
/// ends at the first CPU no other can rank above.
fn choose(view: &impl PushView, this_cpu: usize, cpu_count: usize, start: usize) -> Choice
{
    let mut best: Option<(usize, (u32, bool))> = None;
    let mut last = None;
    let mut read = 0usize;
    for cpu in view.idle_from(start).filter(|&cpu| cpu != this_cpu)
    {
        if read == CPU_SCAN_WINDOW
        {
            return match best
            {
                Some((target, _)) => Choice::Target(target),
                None => Choice::Nothing(last.map(|cpu| cpu_after(cpu, cpu_count))),
            };
        }
        read = read.wrapping_add(1);
        last = Some(cpu);
        if !view.has_no_work(cpu)
        {
            continue;
        }
        let rank = (view.busy_siblings(cpu), view.off_node(cpu));
        if rank == (0, false)
        {
            return Choice::Target(cpu);
        }
        if best.is_none_or(|(_, held)| rank < held)
        {
            best = Some((cpu, rank));
        }
    }
    best.map_or(Choice::Nothing(None), |(target, _)| Choice::Target(target))
}

/// Whether a CPU whose load is `load` pushes at this tick: its `backlog` is
/// confirmed, the same episode at two of its ticks in a row, or its load is past
/// the imbalance threshold over an idle CPU's zero
/// (core/kernel/docs/scheduler.md § Load Balancing).
pub(super) fn pushes(backlog: Backlog, load: u32) -> bool
{
    backlog == Backlog::Confirmed || exceeds_imbalance(load, 0)
}

/// The idle push of `this_cpu`'s tick, which found a thread it can move and the
/// backlog in the state `backlog`: up to [`PUSHES_PER_TICK`] threads, each to
/// the CPU [`choose`] picks, while threads wait there and [`pushes`] holds.
/// `cursor` is where the scan of the set starts; returns where the next tick's
/// starts, which moves only past a scan that ended at its limit with no CPU
/// found.
///
/// A push the two locks refuse, because the target was given work or a lock was
/// contended, goes on to the CPUs after that target.
pub(super) fn push(
    view: &mut impl PushView,
    this_cpu: usize,
    cpu_count: usize,
    backlog: Backlog,
    cursor: usize,
) -> usize
{
    let mut start = cursor;
    for _ in 0..PUSHES_PER_TICK
    {
        if !view.queues() || !pushes(backlog, view.own_load())
        {
            break;
        }
        let target = match choose(view, this_cpu, cpu_count, start)
        {
            Choice::Target(target) => target,
            Choice::Nothing(next) => return next.unwrap_or(cursor),
        };
        if view.push(target, PullRule::Idle(backlog)) == PullOutcome::NothingPullable
        {
            break;
        }
        start = cpu_after(target, cpu_count);
    }
    cursor
}

#[cfg(test)]
mod tests
{
    use core::sync::atomic::AtomicU64;

    use super::super::idle_wake::IdleWake;
    use super::super::run_queue::Puller;
    use super::super::{LOAD_BALANCE_IMBALANCE_THRESHOLD, ScanWindow};
    use super::*;
    use crate::cpu_mask::words_for;

    /// An empty set as wide as `cpus` CPUs, over leaked storage.
    fn set(cpus: usize) -> IdleCpus
    {
        let words: &'static mut [AtomicU64] =
            Vec::from_iter((0..words_for(cpus)).map(|_| AtomicU64::new(0))).leak();
        // SAFETY: leaked storage, reserved for this mask for the test's life.
        IdleCpus::new(unsafe { AtomicCpuMask::attach(words.as_mut_ptr(), words.len()) })
    }

    /// The machine as one pushing CPU sees it. Every CPU of `set` is idle but
    /// those of `working`.
    struct Machine
    {
        set: IdleCpus,
        cpu_count: usize,
        this_cpu: usize,
        /// CPUs that have work: a wake dispatched there after they halted, or a
        /// push did.
        working: Vec<bool>,
        /// CPUs whose lock-free reading shows no work although their run-queue
        /// lock's holder has given them some.
        given_work: Vec<bool>,
        /// CPUs whose run-queue lock another CPU holds.
        contended: Vec<bool>,
        /// CPUs on another node than the pushing CPU.
        other_node: Vec<bool>,
        /// CPUs of one core each hold this many consecutive indices.
        threads: usize,
        /// Threads queued on the pushing CPU that can move, and that cannot.
        unpinned: u32,
        pinned: u32,
        /// Every push tried, in order, with what became of it.
        pushes: Vec<(usize, PullOutcome)>,
        /// How often each scan read whether a CPU has work.
        reads: core::cell::Cell<usize>,
    }

    impl Machine
    {
        /// `cpu_count` CPUs of one node and one thread a core, all in the set
        /// and idle but `this_cpu`, which queues `unpinned` threads.
        fn new(cpu_count: usize, this_cpu: usize, unpinned: u32) -> Self
        {
            let set = set(cpu_count);
            for cpu in (0..cpu_count).filter(|&cpu| cpu != this_cpu)
            {
                set.enter(cpu);
            }
            let mut working = vec![false; cpu_count];
            working[this_cpu] = true;
            Self {
                set,
                cpu_count,
                this_cpu,
                working,
                given_work: vec![false; cpu_count],
                contended: vec![false; cpu_count],
                other_node: vec![false; cpu_count],
                threads: 1,
                unpinned,
                pinned: 0,
                pushes: Vec::new(),
                reads: core::cell::Cell::new(0),
            }
        }

        /// One tick of the pushing CPU from `cursor`.
        fn tick(&mut self, backlog: Backlog, cursor: usize) -> usize
        {
            let (this_cpu, cpu_count) = (self.this_cpu, self.cpu_count);
            push(self, this_cpu, cpu_count, backlog, cursor)
        }

        /// The CPUs threads moved to.
        fn moved_to(&self) -> Vec<usize>
        {
            self.pushes
                .iter()
                .filter(|(_, outcome)| *outcome == PullOutcome::Moved)
                .map(|&(cpu, _)| cpu)
                .collect()
        }
    }

    impl PushView for Machine
    {
        fn idle_from(&self, start: usize) -> impl Iterator<Item = usize>
        {
            self.set.from(start)
        }

        fn has_no_work(&self, cpu: usize) -> bool
        {
            self.reads.set(self.reads.get() + 1);
            !self.working[cpu]
        }

        fn busy_siblings(&self, cpu: usize) -> u32
        {
            let first = cpu / self.threads * self.threads;
            let core = first..(first + self.threads).min(self.cpu_count);
            u32::try_from(core.filter(|&c| c != cpu && self.working[c]).count()).unwrap()
        }

        fn off_node(&self, cpu: usize) -> bool
        {
            self.other_node[cpu]
        }

        fn queues(&self) -> bool
        {
            self.unpinned + self.pinned != 0
        }

        // The pushing CPU's idle thread is linked while it runs another.
        fn own_load(&self) -> u32
        {
            1 + self.unpinned + self.pinned
        }

        fn push(&mut self, target: usize, rule: PullRule) -> PullOutcome
        {
            let (load, taker) = if self.working[target] || self.given_work[target]
            {
                (1, Puller::Busy)
            }
            else
            {
                (0, Puller::Idle)
            };
            let outcome = if self.contended[target]
            {
                PullOutcome::Deferred
            }
            else if !rule.passes(self.own_load(), load, taker)
            {
                PullOutcome::RuleFailed
            }
            else if self.unpinned == 0
            {
                PullOutcome::NothingPullable
            }
            else
            {
                self.unpinned -= 1;
                self.working[target] = true;
                PullOutcome::Moved
            };
            // Whoever gave the target work has dispatched it by the next read.
            self.working[target] |= self.given_work[target];
            self.pushes.push((target, outcome));
            outcome
        }
    }

    // The defect caught: a thread that waits below the imbalance threshold left
    // on its CPU although a CPU idles, or one moved before its backlog has stood
    // for a tick, so a thread its CPU is about to run is moved away from it.
    #[test]
    fn a_backlog_below_the_threshold_is_pushed_once_it_is_confirmed()
    {
        let mut machine = Machine::new(4, 1, 1);
        machine.tick(Backlog::New, 2);
        assert_eq!(machine.pushes, []);
        machine.tick(Backlog::Confirmed, 2);
        assert_eq!(machine.moved_to(), [2]);
    }

    // The defect caught: a load past the threshold made to wait for the
    // confirming tick, or an unconfirmed push that goes on once the load is no
    // longer past it.
    #[test]
    fn a_load_past_the_threshold_is_pushed_at_once_down_to_the_threshold()
    {
        let mut machine = Machine::new(8, 0, LOAD_BALANCE_IMBALANCE_THRESHOLD + 1);
        machine.tick(Backlog::New, 1);
        assert_eq!(machine.moved_to(), [1, 2]);
        assert_eq!(machine.own_load(), LOAD_BALANCE_IMBALANCE_THRESHOLD);
    }

    // The defect caught: a tick whose length grows with the backlog, or a
    // batch that gives one idle CPU two threads.
    #[test]
    fn a_tick_pushes_a_bounded_batch_each_to_its_own_cpu()
    {
        let mut machine = Machine::new(16, 5, 9);
        for (pushed, tick) in [(4, 1), (8, 2), (9, 3)]
        {
            machine.tick(Backlog::Confirmed, 6);
            assert_eq!(machine.moved_to().len(), pushed, "tick {tick}");
        }
        let mut to = machine.moved_to();
        to.sort_unstable();
        to.dedup();
        assert_eq!(to.len(), 9, "{:?}", machine.moved_to());
    }

    // The defect caught: a thread sent to a CPU whose sibling is at work while a
    // core idles, or to another node while a CPU of this one idles as well, or
    // the node ranked above the core.
    #[test]
    fn the_target_is_an_idle_core_then_this_node()
    {
        // Cores (0,1) (2,3) (4,5) (6,7); CPU 0 pushes, CPU 2 works.
        let mut machine = Machine::new(8, 0, 4);
        machine.threads = 2;
        machine.working[2] = true;
        machine.other_node[4] = true;
        machine.other_node[5] = true;
        machine.tick(Backlog::Confirmed, 1);
        assert_eq!(
            machine.moved_to(),
            [6, 4, 7, 1],
            "an idle core here, an idle core there, then siblings of this node"
        );
    }

    // The defect caught: a CPU that a wake gave work after it halted, which the
    // set still names, chosen again and again, so a CPU that idles gets nothing.
    #[test]
    fn a_cpu_of_the_set_with_work_is_passed_over()
    {
        let mut machine = Machine::new(6, 0, 2);
        machine.working[1] = true;
        machine.given_work[2] = true;
        machine.tick(Backlog::Confirmed, 1);
        assert_eq!(
            machine.pushes,
            [
                (2, PullOutcome::RuleFailed),
                (3, PullOutcome::Moved),
                (4, PullOutcome::Moved)
            ]
        );
    }

    // The defect caught: a contended target that ends the tick's pushes or is
    // tried again in place of the idle CPUs behind it, or a tick that tries
    // without a bound while every lock is contended.
    #[test]
    fn a_contended_target_gives_way_to_the_next_within_the_ticks_bound()
    {
        let mut machine = Machine::new(8, 0, 1);
        machine.contended[1] = true;
        machine.tick(Backlog::Confirmed, 1);
        assert_eq!(
            machine.pushes,
            [(1, PullOutcome::Deferred), (2, PullOutcome::Moved)]
        );

        let mut machine = Machine::new(8, 0, 1);
        machine.contended = vec![true; 8];
        machine.tick(Backlog::Confirmed, 1);
        assert_eq!(machine.pushes.len(), PUSHES_PER_TICK);
    }

    // The defect caught: threads that no push can take drawing a push to every
    // idle CPU at every tick.
    #[test]
    fn a_backlog_no_push_can_take_draws_one_try()
    {
        let mut machine = Machine::new(8, 0, 0);
        machine.pinned = 3;
        machine.tick(Backlog::Confirmed, 1);
        assert_eq!(machine.pushes, [(1, PullOutcome::NothingPullable)]);
    }

    // The defect caught: no CPU idle and the push still trying one, the pushing
    // CPU itself included, whose bit can be set until its tick clears it.
    #[test]
    fn a_machine_with_no_idle_cpu_draws_no_try()
    {
        let mut machine = Machine::new(8, 3, 2);
        machine.set.enter(3);
        machine.working = vec![true; 8];
        machine.working[3] = false;
        assert_eq!(machine.tick(Backlog::Confirmed, 4), 4);
        assert_eq!(machine.pushes, []);
    }

    // The defect caught: a scan that reads every CPU of a large boot in one
    // tick, or one whose cursor does not move past a window with no idle CPU, so
    // the idle CPU behind it is never found.
    #[test]
    fn an_idle_cpu_behind_a_window_of_working_ones_is_found_at_the_next_tick()
    {
        let count = 3 * CPU_SCAN_WINDOW;
        let mut machine = Machine::new(count, 0, 1);
        let idle = CPU_SCAN_WINDOW + 40;
        machine.working = vec![true; count];
        machine.working[idle] = false;
        let cursor = machine.tick(Backlog::Confirmed, 1);
        assert_eq!(machine.pushes, []);
        assert_eq!(machine.reads.get(), CPU_SCAN_WINDOW);
        assert_eq!(cursor, ScanWindow::new(count, 1, Some(0)).next());
        machine.tick(Backlog::Confirmed, cursor);
        assert_eq!(machine.moved_to(), [idle]);
    }

    // The defect caught: a push decided from a load or a target read without
    // the locks and not decided again under them: a thread put behind the work
    // the target has meanwhile, or taken from a CPU whose load has dropped.
    #[test]
    fn a_push_is_decided_again_on_what_the_locks_show()
    {
        let past = LOAD_BALANCE_IMBALANCE_THRESHOLD + 1;
        for backlog in [Backlog::New, Backlog::Confirmed]
        {
            let rule = PullRule::Idle(backlog);
            assert!(rule.passes(past, 0, Puller::Idle));
            assert!(!rule.passes(past, 1, Puller::Busy));
            assert_eq!(
                rule.passes(past - 1, 0, Puller::Idle),
                backlog == Backlog::Confirmed
            );
        }
    }

    #[test]
    fn the_set_is_read_from_the_start_and_wraps()
    {
        // Defect caught: a scan that always starts at CPU 0, so every pushing
        // CPU chooses the same target.
        let set = set(130);
        assert!(set.is_empty());
        for cpu in [3, 64, 129]
        {
            set.enter(cpu);
        }
        assert_eq!(set.from(65).collect::<Vec<_>>(), [129, 3, 64]);
        set.leave(3);
        assert_eq!(set.from(0).collect::<Vec<_>>(), [64, 129]);
    }

    // ── The set against the halt ──────────────────────────────────────────────

    /// The idle loop's steps in the kernel's order, or with one step wrong.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum IdleOrder
    {
        /// The CPU enters the set before it halts, with interrupts masked from
        /// the check of the run queues to the halt.
        Kernel,
        /// It halts without entering the set.
        Unlisted,
        /// Interrupts are unmasked between the check and the halt.
        Unmasked,
    }

    /// How the idle CPU waits.
    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Wait
    {
        /// The monitored wait on the idle wake word.
        Monitored,
        /// The halt, which only an interrupt ends.
        Halt,
    }

    /// The next step of the CPU that goes idle.
    #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
    enum Idle
    {
        Flag,
        Check,
        Enter,
        Halt,
        Halted,
        /// It left the loop to run the thread.
        Runs,
    }

    /// The next step of the CPU that pushes, at one tick after another until it
    /// has moved its thread.
    #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
    enum Pusher
    {
        Scan,
        Link,
        Wake,
        Done,
    }

    /// The two CPUs and what they share.
    #[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
    struct State
    {
        idle: Idle,
        pusher: Pusher,
        in_set: bool,
        flag: bool,
        /// The wake IPI is pending at the idle CPU.
        ipi: bool,
    }

    impl State
    {
        /// Whether the pushed thread is linked on the idle CPU.
        fn linked(self) -> bool
        {
            matches!(self.pusher, Pusher::Wake | Pusher::Done)
        }
    }

    /// Every state one step of either CPU leads to from `s`, over the real set
    /// and the real wake word.
    fn steps(order: IdleOrder, wait: Wait, s: State) -> Vec<State>
    {
        let shared = set(2);
        if s.in_set
        {
            shared.enter(1);
        }
        let word = IdleWake::new();
        if s.flag
        {
            word.begin_poll();
        }
        let mut next = Vec::new();

        let mut n = s;
        n.idle = match s.idle
        {
            Idle::Flag =>
            {
                if wait == Wait::Monitored
                {
                    word.begin_poll();
                }
                Idle::Check
            }
            Idle::Check if s.linked() => Idle::Runs,
            Idle::Check => Idle::Enter,
            Idle::Enter =>
            {
                if order != IdleOrder::Unlisted
                {
                    shared.enter(1);
                }
                Idle::Halt
            }
            // The wait re-reads the flag, and a pending IPI ends the halt.
            Idle::Halt | Idle::Halted if s.ipi || (wait == Wait::Monitored && !s.flag) =>
            {
                Idle::Runs
            }
            Idle::Halt => Idle::Halted,
            Idle::Halted | Idle::Runs => s.idle,
        };
        n.in_set = !shared.is_empty();
        n.flag = word.polling();
        if n != s
        {
            next.push(n);
        }

        // An interrupt taken between the check and the halt returns into the
        // loop and ends nothing.
        if order == IdleOrder::Unmasked && s.ipi && matches!(s.idle, Idle::Enter | Idle::Halt)
        {
            next.push(State { ipi: false, ..s });
        }

        let mut n = s;
        n.pusher = match s.pusher
        {
            Pusher::Scan if shared.from(0).next() == Some(1) => Pusher::Link,
            Pusher::Scan => Pusher::Scan,
            Pusher::Link => Pusher::Wake,
            Pusher::Wake =>
            {
                n.ipi = !word.wake();
                Pusher::Done
            }
            Pusher::Done => Pusher::Done,
        };
        n.flag = word.polling();
        if n != s
        {
            next.push(n);
        }
        next
    }

    /// A state both CPUs stop in with the thread not run: it waits on a CPU that
    /// halted, or on the pushing CPU, which finds no idle CPU at any tick.
    fn stranded(order: IdleOrder, wait: Wait) -> Option<State>
    {
        let mut todo = vec![State {
            idle: Idle::Flag,
            pusher: Pusher::Scan,
            in_set: false,
            flag: false,
            ipi: false,
        }];
        let mut seen = std::collections::HashSet::new();
        while let Some(s) = todo.pop()
        {
            if !seen.insert(s)
            {
                continue;
            }
            let next = steps(order, wait, s);
            if next.is_empty() && s.idle != Idle::Runs
            {
                return Some(s);
            }
            todo.extend(next);
        }
        None
    }

    // The defect caught: a thread pushed to a CPU that is about to halt waits
    // there until some other interrupt ends the halt, or a CPU halts where no
    // push finds it. Every interleaving of the two CPUs is walked, with the
    // monitored wait and without it.
    #[test]
    fn a_thread_pushed_to_a_cpu_about_to_halt_runs()
    {
        for wait in [Wait::Monitored, Wait::Halt]
        {
            assert_eq!(stranded(IdleOrder::Kernel, wait), None, "{wait:?}");
        }
    }

    // The walk above finds the two defects it is for.
    #[test]
    fn a_cpu_that_halts_outside_the_set_or_unmasked_strands_the_thread()
    {
        let unlisted = stranded(IdleOrder::Unlisted, Wait::Monitored);
        assert!(unlisted.is_some_and(|s| s.pusher == Pusher::Scan));
        let unmasked = stranded(IdleOrder::Unmasked, Wait::Halt);
        assert!(unmasked.is_some_and(State::linked));
    }
}
