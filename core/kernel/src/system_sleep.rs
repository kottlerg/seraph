// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/system_sleep.rs

//! One sleep of the machine, from the request of a thread to its result
//! (docs/power-management.md § The Sleep Entry).
//!
//! The boot CPU sleeps from its idle loop, where an application processor (AP)
//! stops (`cpu_stop`): every thread's state is saved there, no address space but the
//! kernel's is loaded, and no lock is held. It wakes as an AP starts, through the
//! startup page and `kernel_entry_ap` (`ap_start`), so neither its registers nor its
//! stack need a save. What a wake adds for it is [`restore_first`],
//! [`restore_interrupts`] and [`finish_wake`], which that function calls.
//!
//! One operation runs at a time ([`Operation`]). The caller, on any CPU, asks the
//! boot CPU to stop, which outranks every thread it queues, and yields until the
//! operation is done ([`sleep`]): it stays runnable, so it is stopped with its CPU
//! and can be killed like any other thread. The boot CPU then makes the attempt
//! ([`attempt`]): it stops each AP, silences its own timer and detector, takes what is
//! pending, silences itself again, makes the last check of the lines, and enters the sleep
//! through the architecture. Whatever refuses, it undoes what it did and gives the error.
//!
//! An AP that does not start again is fatal, after a sleep and after a refused one
//! (`cpu_stop`).

use syscall::SyscallError;

use crate::cpu_stop::StopError;
use crate::irq::SleepBlock;

#[cfg(not(test))]
pub use live::{finish_wake, forget, restore_first, restore_interrupts, sleep, sleep_requested};

/// Where the one operation is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State<O>
{
    /// No operation.
    Idle,
    /// Asked for with this operand; the boot CPU has not begun it.
    Requested(O),
    /// The boot CPU makes it.
    Running,
    /// It ended, and its owner has not read the result.
    Done(Result<(), SyscallError>),
}

/// The one operation and the thread that asked for it.
///
/// The owner is named by its control block's address, which is compared and never
/// followed. A teardown takes the name out before it frees the thread
/// ([`forget`]), so no later thread at the address is taken for it.
///
/// A result waits for its owner, so an owner that is kept from running keeps every
/// later sleep out until it runs or its thread is freed.
struct Operation<O>
{
    state: State<O>,
    /// 0 when the thread was freed.
    owner: usize,
}

impl<O> Operation<O>
{
    const fn new() -> Self
    {
        Self {
            state: State::Idle,
            owner: 0,
        }
    }

    /// Begin an operation with `operand` for the thread at `owner`: whether none was
    /// under way.
    fn request(&mut self, owner: usize, operand: O) -> bool
    {
        let free = matches!(self.state, State::Idle);
        if free
        {
            self.state = State::Requested(operand);
            self.owner = owner;
        }
        free
    }

    /// The operand of the operation asked for, which the boot CPU now runs, or
    /// `None` when none waits for it.
    fn begin(&mut self) -> Option<O>
    {
        if !matches!(self.state, State::Requested(_))
        {
            return None;
        }
        match core::mem::replace(&mut self.state, State::Running)
        {
            State::Requested(operand) => Some(operand),
            State::Idle | State::Running | State::Done(_) => None,
        }
    }

    /// End the running operation with `result`, which its owner reads. With the
    /// owner gone nobody does, and the next operation may begin.
    fn finish(&mut self, result: Result<(), SyscallError>)
    {
        self.state = if self.owner == 0
        {
            State::Idle
        }
        else
        {
            State::Done(result)
        };
    }

    /// The result, once, when the operation of the thread at `owner` has ended.
    fn collect(&mut self, owner: usize) -> Option<Result<(), SyscallError>>
    {
        let State::Done(result) = self.state
        else
        {
            return None;
        };
        if self.owner != owner
        {
            return None;
        }
        *self = Self::new();
        Some(result)
    }

    /// The thread at `thread` is about to be freed: drop its name, and a result
    /// that nobody reads any more. An operation asked for or running goes on.
    fn forget(&mut self, thread: usize)
    {
        if self.owner != thread
        {
            return;
        }
        self.owner = 0;
        if matches!(self.state, State::Done(_))
        {
            self.state = State::Idle;
        }
    }
}

/// What an attempt does to the machine, one method per step, so that the order of
/// [`attempt`], and what it undoes, are host-tested. The boot CPU, 0, makes it.
trait Machine
{
    /// The CPUs of the boot.
    fn cpu_count(&self) -> usize;
    /// Stop AP `cpu`.
    fn stop(&self, cpu: usize) -> Result<(), StopError>;
    /// Whether AP `cpu` is online.
    fn online(&self, cpu: usize) -> bool;
    /// Start AP `cpu`, which [`stop`](Self::stop) stopped.
    fn restart(&self, cpu: usize);
    /// Stop the boot CPU's timer and detector, running or stopped.
    fn silence(&self);
    /// Take the interrupts pending at the boot CPU. A tick among them, accepted
    /// before [`silence`](Self::silence), arms the timer again and gives the CPU a
    /// heartbeat and a tick due.
    fn take_pending(&self);
    /// Start the boot CPU's timer and detector again.
    fn unsilence(&self);
    /// The last check of the lines (`irq::lines_admit_sleep`).
    fn last_check(&self) -> Result<(), SleepBlock>;
    /// Enter the sleep. It returns only when the machine did not sleep, with the
    /// boot CPU as it was; a machine that slept goes on at the wake
    /// (`kernel_entry_ap`).
    fn enter(&self) -> SyscallError;
}

/// Start each AP of `machine` below `end`.
fn restart_below(machine: &impl Machine, end: usize)
{
    for cpu in 1..end
    {
        machine.restart(cpu);
    }
}

/// Put `machine` to sleep. Returns only when it did not sleep, with every CPU as it
/// was: `Interrupted` when an AP did not stop, was started again since, a binding owes
/// an acknowledgement, or the boot CPU has an interrupt's signal to finish,
/// `NotSupported` for a line on another CPU, or what the entry gives.
///
/// Each stop is an operation of its own, so a debug kernel's `CpuStop` query, made on an
/// AP not yet stopped, can start one that is. With every AP offline after the last stop
/// no thread is left to make it, so none comes online before the entry.
///
/// The boot CPU is silenced twice: a tick accepted before the first time is taken after
/// it and arms the timer again, and no tick is taken after the second.
///
/// The check of the lines comes after the last interrupt taken, and nothing after it
/// is taken before the entry, so an interrupt either is seen by the check or is still
/// pending at the CPU (docs/power-management.md § An event that arrives before the
/// sleep).
fn attempt(machine: &impl Machine) -> SyscallError
{
    let count = machine.cpu_count();
    for cpu in 1..count
    {
        if machine.stop(cpu).is_err()
        {
            restart_below(machine, cpu);
            return SyscallError::Interrupted;
        }
    }
    if (1..count).any(|cpu| machine.online(cpu))
    {
        restart_below(machine, count);
        return SyscallError::Interrupted;
    }
    machine.silence();
    machine.take_pending();
    machine.silence();
    let error = match machine.last_check()
    {
        Err(SleepBlock::Elsewhere) => SyscallError::NotSupported,
        Err(SleepBlock::Owing | SleepBlock::Unfinished) => SyscallError::Interrupted,
        Ok(()) => machine.enter(),
    };
    machine.unsilence();
    restart_below(machine, count);
    error
}

#[cfg(not(test))]
mod live
{
    use core::sync::atomic::{AtomicU64, Ordering};

    use syscall::SyscallError;

    use super::{Machine, Operation, attempt};
    use crate::arch::current as arch;
    use crate::arch::current::sleep::Operand;
    use crate::cpu_stop::{self, StopError};
    use crate::irq::SleepBlock;
    use crate::sync::Locked;

    /// The one operation. Its lock is a leaf: nothing is called under it.
    static OPERATION: Locked<Operation<Operand>> = Locked::new(Operation::new());

    /// The monotonic clock just before the entry, from which it continues at the
    /// wake. Written and read by the boot CPU alone.
    static HELD_CLOCK: AtomicU64 = AtomicU64::new(0);

    /// The boot CPU, which alone sleeps and wakes.
    const BOOT_CPU: usize = 0;

    /// Sleep with `operand` and return once the machine woke, or did not sleep.
    ///
    /// # Errors
    /// `InvalidState` while another thread's sleep is under way or its result is
    /// unread; else [`attempt`]'s.
    ///
    /// # Safety
    /// Syscall context with no lock held and no object pinned: the thread may be
    /// killed here, and other threads run meanwhile.
    pub unsafe fn sleep(operand: Operand) -> Result<(), SyscallError>
    {
        // SAFETY: syscall context, on a CPU whose per-CPU pointer is installed.
        let owner = unsafe { crate::syscall::current_tcb() } as usize;
        if !OPERATION.with(|operation| operation.request(owner, operand))
        {
            return Err(SyscallError::InvalidState);
        }
        // SAFETY: the boot CPU is online while a thread runs, and no scheduler lock
        // is held (contract).
        unsafe { crate::sched::request_stop(BOOT_CPU) };
        loop
        {
            // On the boot CPU this gives it to the idle loop, which the request ranks
            // above every thread.
            // SAFETY: syscall context, no lock held (contract).
            unsafe { crate::sched::schedule(crate::sched::Requeue::Always) };
            if let Some(result) = OPERATION.with(|operation| operation.collect(owner))
            {
                return result;
            }
            // The scheduler may pick this thread again at once, and other CPUs wait
            // for this one's answers.
            crate::cap::object::interrupt_window();
        }
    }

    /// The thread at `tcb` is about to be freed ([`Operation::forget`]).
    ///
    /// Takes the operation's lock; the thread runs on no CPU any more.
    pub fn forget(tcb: *const crate::sched::thread::ThreadControlBlock)
    {
        OPERATION.with(|operation| operation.forget(tcb as usize));
    }

    /// The running system, asked for a sleep with this operand.
    struct Running(Operand);

    impl Machine for Running
    {
        fn cpu_count(&self) -> usize
        {
            crate::sched::CPU_COUNT.load(Ordering::Relaxed) as usize
        }

        fn stop(&self, cpu: usize) -> Result<(), StopError>
        {
            // SAFETY: the boot CPU's idle thread after boot, no lock held
            // (sleep_requested).
            unsafe { cpu_stop::stop(cpu) }
        }

        fn online(&self, cpu: usize) -> bool
        {
            crate::cpu_online::is_online(cpu)
        }

        fn restart(&self, cpu: usize)
        {
            restart_ap(cpu);
        }

        fn silence(&self)
        {
            // SAFETY: the boot CPU's idle thread, interrupts disabled
            // (sleep_requested), after Phase 5 started its timer and detector.
            unsafe { cpu_stop::silence(BOOT_CPU) };
        }

        fn take_pending(&self)
        {
            crate::cap::object::interrupt_window();
        }

        fn unsilence(&self)
        {
            // SAFETY: the timer and the detector were stopped by `silence`; this CPU
            // runs its idle thread and holds no lock.
            unsafe { cpu_stop::unsilence() };
        }

        fn last_check(&self) -> Result<(), SleepBlock>
        {
            crate::irq::lines_admit_sleep()
        }

        fn enter(&self) -> SyscallError
        {
            // SAFETY: the boot CPU's idle thread, every AP offline since the last stop
            // (`attempt`), so no start is under way.
            let page = unsafe { crate::ap_start::prepare_wake() };
            // SAFETY: this CPU, silenced, with interrupts disabled from before the
            // last check to the entry or the rejoin below.
            unsafe { cpu_stop::leave(BOOT_CPU) };
            HELD_CLOCK.store(arch::timer::clock_now(), Ordering::Relaxed);
            // SAFETY: ring 0 / S-mode on the boot CPU with interrupts disabled and
            // every AP stopped; `page` is the startup page, mapped at its physical
            // address and holding this CPU's start parameters.
            let error = unsafe { arch::sleep::enter(self.0, page) };
            // SAFETY: this CPU left the set above and did not sleep.
            unsafe { cpu_stop::rejoin(BOOT_CPU) };
            // SAFETY: mapped above; nothing runs in the page.
            unsafe { crate::ap_start::end_wake() };
            error
        }
    }

    /// Start AP `cpu`, which this sleep stopped. Beside the sleep only the debug
    /// kernel's `CpuStop` query stops and starts CPUs: its operation is waited
    /// for, and a CPU it started meanwhile is left as it is.
    fn restart_ap(cpu: usize)
    {
        loop
        {
            // SAFETY: the boot CPU's idle thread after boot, no lock held.
            match unsafe { cpu_stop::restart(cpu) }
            {
                Err(StopError::Busy) => crate::cap::object::interrupt_window(),
                Ok(()) | Err(_) => return,
            }
        }
    }

    /// Make the sleep the boot CPU is asked for: called by its idle loop, which
    /// finds the request in its run queues as an AP finds its stop
    /// (`cpu_stop::stop_this_cpu`). Returns when the machine did not sleep; a wake
    /// goes through `kernel_entry_ap` and [`finish_wake`] instead.
    ///
    /// # Safety
    /// `cpu_stop::stop_this_cpu`'s, on the boot CPU.
    pub unsafe fn sleep_requested()
    {
        if let Some(operand) = OPERATION.with(Operation::begin)
        {
            let error = attempt(&Running(operand));
            finish(Err(error));
        }
        else
        {
            debug_assert!(
                false,
                "the boot CPU was asked to stop with no sleep requested"
            );
            // SAFETY: no lock is held (contract).
            unsafe { crate::sched::end_stop_request(BOOT_CPU) };
        }
    }

    /// Let the boot CPU run threads again and give the owner `result`, in this order:
    /// the next request may follow the result at once, and must find no end of this
    /// one after it.
    fn finish(result: Result<(), SyscallError>)
    {
        // SAFETY: the boot CPU's idle stack, no lock held.
        unsafe { crate::sched::end_stop_request(BOOT_CPU) };
        OPERATION.with(|operation| operation.finish(result));
    }

    /// The first step of a wake, before anything reads the clock: the clock goes on
    /// from its value before the sleep, and the serial console works again, so that
    /// a failure from here on can print. The framebuffer console is off for good, and
    /// the firmware has no address to resume at any more.
    ///
    /// # Safety
    /// The boot CPU, in `kernel_entry_ap` once its per-CPU pointer is installed, with
    /// interrupts disabled and no other CPU running.
    pub unsafe fn restore_first()
    {
        arch::timer::continue_clock(HELD_CLOCK.load(Ordering::Relaxed));
        // SAFETY: the console was initialised at boot, no other CPU runs, and the
        // boot CPU slept from its idle loop, where it writes no line.
        unsafe { crate::console::resume() };
        // SAFETY: the boot CPU, back from the sleep `enter` entered.
        unsafe { arch::sleep::woke() };
    }

    /// The interrupt controllers, before the timer's start enables interrupts: as
    /// the boot left them, then every routed line as its route programmed it,
    /// masked. The delivery each CPU makes to its slots at its start
    /// (`irq::redeliver`) then signals the receivers, whose acknowledgements
    /// unmask the lines.
    ///
    /// # Safety
    /// As for [`restore_first`], once this CPU's own controller is initialised.
    pub unsafe fn restore_interrupts()
    {
        // SAFETY: interrupts are disabled and no other CPU runs (contract).
        unsafe { arch::interrupts::resume_controllers() };
        // SAFETY: the controllers were brought up again above.
        unsafe { crate::irq::restore_routes() };
    }

    /// The last step of a wake: the startup page is unmapped, the APs start, and the
    /// owner of the operation is told that the machine slept.
    ///
    /// # Safety
    /// The boot CPU, at the end of `kernel_entry_ap`, online and with interrupts
    /// enabled, on its idle stack with no lock held.
    pub unsafe fn finish_wake()
    {
        // SAFETY: this CPU left the page long ago, and no other CPU runs.
        unsafe { crate::ap_start::end_wake() };
        let count = crate::sched::CPU_COUNT.load(Ordering::Relaxed) as usize;
        for cpu in 1..count
        {
            restart_ap(cpu);
        }
        crate::kprintln!(info: "sleep: the machine woke, cpus={count}");
        finish(Ok(()));
    }
}

#[cfg(test)]
mod tests
{
    use core::cell::{Cell, RefCell};

    use super::*;

    /// Two threads' addresses.
    const OWNER: usize = 0x1000;
    const OTHER: usize = 0x2000;

    // Defect guarded: a second sleep taken while one is under way, which would put
    // the machine back to sleep right after its wake, or a result given to a thread
    // that did not ask.
    #[test]
    fn one_operation_runs_until_its_owner_reads_the_result()
    {
        let mut operation = Operation::new();
        assert_eq!(operation.begin(), None, "nothing is asked for");
        assert!(operation.request(OWNER, 5));
        assert!(!operation.request(OTHER, 6));
        assert_eq!(operation.collect(OWNER), None);
        assert_eq!(operation.begin(), Some(5));
        assert_eq!(operation.begin(), None, "twice");
        assert!(!operation.request(OTHER, 6));
        assert_eq!(operation.collect(OWNER), None);
        operation.finish(Err(SyscallError::Interrupted));
        assert_eq!(operation.collect(OTHER), None);
        assert!(!operation.request(OTHER, 6));
        assert_eq!(
            operation.collect(OWNER),
            Some(Err(SyscallError::Interrupted))
        );
        assert_eq!(operation.collect(OWNER), None, "twice");
        assert!(operation.request(OTHER, 6));
        assert_eq!(operation.begin(), Some(6));
    }

    // Defect guarded: a killed caller that keeps every later sleep out, or whose
    // address, taken by a new thread, gives that thread its result.
    #[test]
    fn a_freed_owner_leaves_neither_its_result_nor_its_name()
    {
        let mut operation = Operation::new();
        // Freed before the boot CPU began, while it ran, and after it ended.
        for freed in 0..3
        {
            assert!(operation.request(OWNER, 5), "freed at {freed}");
            operation.forget(OTHER);
            if freed == 0
            {
                operation.forget(OWNER);
            }
            assert_eq!(operation.begin(), Some(5), "freed at {freed}");
            if freed == 1
            {
                operation.forget(OWNER);
            }
            operation.finish(Ok(()));
            if freed == 2
            {
                operation.forget(OWNER);
            }
            assert_eq!(operation.collect(OWNER), None, "freed at {freed}");
        }
    }

    /// One step of an attempt.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Step
    {
        Stop(usize),
        Restart(usize),
        Silence,
        TakePending,
        Unsilence,
        LastCheck,
        Enter,
    }

    /// A machine that records its steps and refuses as told.
    struct Fake
    {
        cpus: usize,
        /// The AP that does not stop.
        runs_on: Option<usize>,
        /// The AP that another CPU starts again after its stop.
        started: Option<usize>,
        block: Option<SleepBlock>,
        /// Whether the timer accepted a tick that the boot CPU has not taken.
        accepted: Cell<bool>,
        /// Whether the boot CPU's timer is armed.
        armed: Cell<bool>,
        steps: RefCell<Vec<Step>>,
    }

    impl Fake
    {
        fn new(cpus: usize) -> Self
        {
            Self {
                cpus,
                runs_on: None,
                started: None,
                block: None,
                accepted: Cell::new(true),
                armed: Cell::new(true),
                steps: RefCell::default(),
            }
        }

        fn note(&self, step: Step)
        {
            self.steps.borrow_mut().push(step);
        }
    }

    impl Machine for Fake
    {
        fn cpu_count(&self) -> usize
        {
            self.cpus
        }

        fn stop(&self, cpu: usize) -> Result<(), StopError>
        {
            self.note(Step::Stop(cpu));
            if self.runs_on == Some(cpu)
            {
                Err(StopError::TimedOut)
            }
            else
            {
                Ok(())
            }
        }

        fn online(&self, cpu: usize) -> bool
        {
            self.started == Some(cpu)
        }

        fn restart(&self, cpu: usize)
        {
            self.note(Step::Restart(cpu));
        }

        fn silence(&self)
        {
            self.note(Step::Silence);
            self.armed.set(false);
        }

        fn take_pending(&self)
        {
            self.note(Step::TakePending);
            // A tick's handler arms the next.
            if self.accepted.take()
            {
                self.armed.set(true);
            }
        }

        fn unsilence(&self)
        {
            self.note(Step::Unsilence);
            self.armed.set(true);
        }

        fn last_check(&self) -> Result<(), SleepBlock>
        {
            self.note(Step::LastCheck);
            assert!(!self.armed.get(), "a timer runs at the last check");
            self.block.map_or(Ok(()), Err)
        }

        fn enter(&self) -> SyscallError
        {
            self.note(Step::Enter);
            assert!(!self.armed.get(), "a timer runs at the entry");
            SyscallError::NotSupported
        }
    }

    // Defect guarded: an entry with a CPU running, a line checked before the last
    // interrupt was taken, a timer that a tick accepted before its stop arms again
    // over the sleep, or a refused entry that leaves a CPU stopped or the boot
    // CPU without its timer.
    #[test]
    fn an_entry_that_returns_undoes_every_step_before_it()
    {
        let machine = Fake::new(3);
        assert_eq!(attempt(&machine), SyscallError::NotSupported);
        assert_eq!(
            *machine.steps.borrow(),
            [
                Step::Stop(1),
                Step::Stop(2),
                Step::Silence,
                Step::TakePending,
                Step::Silence,
                Step::LastCheck,
                Step::Enter,
                Step::Unsilence,
                Step::Restart(1),
                Step::Restart(2),
            ]
        );
    }

    #[test]
    fn a_machine_of_one_cpu_sleeps_with_no_other_to_stop()
    {
        let machine = Fake::new(1);
        assert_eq!(attempt(&machine), SyscallError::NotSupported);
        assert_eq!(
            *machine.steps.borrow(),
            [
                Step::Silence,
                Step::TakePending,
                Step::Silence,
                Step::LastCheck,
                Step::Enter,
                Step::Unsilence,
            ]
        );
    }

    // Defect guarded: a CPU that runs on restarted, which is fatal, or one stopped
    // before it left stopped.
    #[test]
    fn a_cpu_that_does_not_stop_ends_the_attempt_and_the_stopped_ones_start_again()
    {
        let machine = Fake {
            runs_on: Some(3),
            ..Fake::new(5)
        };
        assert_eq!(attempt(&machine), SyscallError::Interrupted);
        assert_eq!(
            *machine.steps.borrow(),
            [
                Step::Stop(1),
                Step::Stop(2),
                Step::Stop(3),
                Step::Restart(1),
                Step::Restart(2),
            ]
        );
    }

    // Defect guarded: an entry with an AP running that the `CpuStop` query started
    // between two stops, which finds the startup page writable and executable.
    #[test]
    fn a_cpu_started_again_after_its_stop_ends_the_attempt()
    {
        let machine = Fake {
            started: Some(1),
            ..Fake::new(3)
        };
        assert_eq!(attempt(&machine), SyscallError::Interrupted);
        assert_eq!(
            *machine.steps.borrow(),
            [
                Step::Stop(1),
                Step::Stop(2),
                Step::Restart(1),
                Step::Restart(2),
            ]
        );
    }

    // Defect guarded: a sleep over an interrupt a driver has yet to handle or was not
    // told of, or a line on another CPU reported as an event, which its caller would retry.
    #[test]
    fn a_line_that_blocks_the_sleep_is_never_slept_over()
    {
        for (block, error) in [
            (SleepBlock::Owing, SyscallError::Interrupted),
            (SleepBlock::Unfinished, SyscallError::Interrupted),
            (SleepBlock::Elsewhere, SyscallError::NotSupported),
        ]
        {
            let machine = Fake {
                block: Some(block),
                ..Fake::new(2)
            };
            assert_eq!(attempt(&machine), error);
            assert_eq!(
                *machine.steps.borrow(),
                [
                    Step::Stop(1),
                    Step::Silence,
                    Step::TakePending,
                    Step::Silence,
                    Step::LastCheck,
                    Step::Unsilence,
                    Step::Restart(1),
                ]
            );
        }
    }
}
