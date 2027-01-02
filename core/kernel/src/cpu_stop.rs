// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cpu_stop.rs

//! Stopping an application processor and starting it again
//! (docs/power-management.md § The Sleep Entry).
//!
//! One operation runs at a time: [`WORD`] holds its phase and its CPU, and is
//! the lock. A stop is asked for by another CPU and made by the CPU itself, at
//! its idle loop, where every thread's state is saved, no address space but the
//! kernel's is loaded, and no lock is held:
//!
//! | Phase | Written by | Meaning |
//! |---|---|---|
//! | Idle | the requester, at the end | no operation |
//! | Requested | the requester | the CPU may commit at its idle loop |
//! | Committed | the CPU | it is on its way out; the requester waits |
//! | Left | the CPU | offline, one instruction from its halt |
//! | Failed | the CPU | the firmware refused the halt (riscv64); it is online again |
//! | Held | the requester | the CPU may not commit: a withdrawn stop, or a start |
//!
//! The boot CPU has no such stop. What it is asked for at its idle loop is a sleep
//! of the machine (`system_sleep`), which stops every other CPU here first and then
//! silences and takes out the boot CPU by the same steps.
//!
//! From its entry into the offline state to its halt a CPU touches only its idle
//! stack, its per-CPU storage, the shootdown requests and the kernel image,
//! none of which is ever unmapped or freed.
//!
//! The threads a stopped CPU queues stay there until it starts again, and a
//! wake that chose the CPU before its stop links there too. They keep
//! their placement over a sleep, which stops every application processor. A CPU
//! that does not start again is therefore fatal (`ap_start`): those threads
//! would wait for ever.

use core::sync::atomic::{AtomicU64, Ordering};

/// Time a CPU may take to reach its idle loop after a stop request, before the
/// request is withdrawn, and then to halt after it committed, before the
/// requester halts the system naming it. Either takes microseconds on a CPU that
/// runs. The budget covers a host that runs the guest's vCPUs at 32x
/// oversubscription (a 512-vCPU guest on a 16-core host), where the CPU waits
/// for a host core at every step, as `ap_start::AP_ONLINE_BUDGET_US` does. It
/// bounds no capacity.
#[cfg(not(test))]
const STOP_BUDGET_US: u64 = 10_000_000;

/// Why a stop or a start was not made. The CPU's state is what it was.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopError
{
    /// The CPU is the boot CPU, which no other starts, or past the CPU count.
    NotAnAp,
    /// The CPU is the caller's own.
    OwnCpu,
    /// The CPU is stopped already, or, for a start, is not stopped.
    WrongState,
    /// Another stop or start is under way.
    Busy,
    /// The CPU did not reach its idle loop in time and runs on.
    TimedOut,
    /// The firmware refused to stop the CPU, which runs on.
    Refused,
}

/// A phase of the one operation (module documentation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum Phase
{
    Idle = 0,
    Requested = 1,
    Committed = 2,
    Left = 3,
    Failed = 4,
    Held = 5,
}

/// The phase and the CPU of the one operation, in one word.
struct StopWord(AtomicU64);

/// The word of `phase` for `cpu`: the phase above the CPU's index.
const fn word(phase: Phase, cpu: u32) -> u64
{
    ((phase as u64) << 32) | cpu as u64
}

/// The word of no operation.
const IDLE: u64 = word(Phase::Idle, 0);

impl StopWord
{
    const fn new() -> Self
    {
        Self(AtomicU64::new(IDLE))
    }

    fn change(&self, from: u64, to: u64) -> bool
    {
        self.0
            .compare_exchange(from, to, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }

    /// Begin a stop of `cpu`: whether no operation was under way.
    fn request(&self, cpu: u32) -> bool
    {
        self.change(IDLE, word(Phase::Requested, cpu))
    }

    /// Begin a start of `cpu`: whether no operation was under way.
    fn hold(&self, cpu: u32) -> bool
    {
        self.change(IDLE, word(Phase::Held, cpu))
    }

    /// Commit `cpu`, which calls this, to its requested stop: whether one is
    /// requested. Once true, the requester waits for the CPU's report.
    fn commit(&self, cpu: u32) -> bool
    {
        self.change(word(Phase::Requested, cpu), word(Phase::Committed, cpu))
    }

    /// Withdraw the stop requested of `cpu`: whether it had not committed. The
    /// requester keeps the word, so no later request of the CPU meets the undo
    /// of this one.
    fn withdraw(&self, cpu: u32) -> bool
    {
        self.change(word(Phase::Requested, cpu), word(Phase::Held, cpu))
    }

    /// Report the end of `cpu`'s committed stop: `Left`, or `Failed` after it.
    fn report(&self, phase: Phase, cpu: u32)
    {
        self.0.store(word(phase, cpu), Ordering::Release);
    }

    /// Whether `cpu` reported `phase`. Acquire: what it wrote before is visible.
    fn reported(&self, phase: Phase, cpu: u32) -> bool
    {
        self.0.load(Ordering::Acquire) == word(phase, cpu)
    }

    /// End the operation. Called by its requester, once the CPU can no longer
    /// write the word.
    fn end(&self)
    {
        self.0.store(IDLE, Ordering::Release);
    }
}

#[cfg(not(test))]
pub use live::{leave, rejoin, restart, silence, stop, stop_this_cpu, unsilence};

#[cfg(not(test))]
mod live
{
    use super::{Phase, STOP_BUDGET_US, StopError, StopWord};
    use crate::arch::current as arch;

    static WORD: StopWord = StopWord::new();

    /// Run `operation` with preemption disabled, so this CPU does not change, and
    /// interrupts enabled, so it answers shootdowns while it waits.
    ///
    /// # Safety
    /// Thread context with no lock held.
    unsafe fn waiting<R>(operation: impl FnOnce() -> R) -> R
    {
        crate::percpu::preempt_disable();
        // SAFETY: ring 0 / S-mode; restored below.
        let saved = unsafe { arch::cpu::save_and_disable_interrupts() };
        // SAFETY: the trap vectors are installed, and no lock is held (contract).
        unsafe { arch::interrupts::enable() };
        let result = operation();
        // SAFETY: `saved` is this CPU's, from the save above.
        unsafe { arch::cpu::restore_interrupts(saved) };
        crate::percpu::preempt_enable();
        result
    }

    /// Wait until `done` holds, at most [`STOP_BUDGET_US`]; whether it held. The
    /// wait keeps this CPU for longer than the all-idle softlockup detector
    /// allows one without a dispatch, so it records its progress.
    fn wait_for(done: impl Fn() -> bool) -> bool
    {
        crate::bounded_wait::spin_until(
            || {
                crate::sched::note_progress();
                done()
            },
            arch::timer::elapsed_us,
            STOP_BUDGET_US,
        )
    }

    /// The index of `cpu`, when it is an application processor of this boot.
    fn ap_index(cpu: usize) -> Result<u32, StopError>
    {
        let count = crate::sched::CPU_COUNT.load(core::sync::atomic::Ordering::Relaxed);
        u32::try_from(cpu)
            .ok()
            .filter(|&index| index != 0 && index < count)
            .ok_or(StopError::NotAnAp)
    }

    /// Stop the application processor `cpu`, and return once it has halted. Its
    /// queued and pinned threads wait there for its [`restart`].
    ///
    /// # Errors
    /// See [`StopError`]; the CPU runs on, except for `WrongState`, where it was
    /// stopped before.
    ///
    /// # Safety
    /// Thread context after boot, with no lock held.
    pub unsafe fn stop(cpu: usize) -> Result<(), StopError>
    {
        let index = ap_index(cpu)?;
        let stop = || {
            if cpu == arch::cpu::current_cpu() as usize
            {
                return Err(StopError::OwnCpu);
            }
            if !WORD.request(index)
            {
                return Err(StopError::Busy);
            }
            let result = stop_requested(cpu, index);
            WORD.end();
            result
        };
        // SAFETY: the caller's contract is waiting's.
        unsafe { waiting(stop) }
    }

    /// The body of [`stop`] while this CPU holds the word, in phase `Requested`.
    fn stop_requested(cpu: usize, index: u32) -> Result<(), StopError>
    {
        // Only an operation changes the set, and this is the one under way.
        if !crate::cpu_online::is_online(cpu)
        {
            return Err(StopError::WrongState);
        }
        // SAFETY: online, below CPU_COUNT (ap_index), not this CPU (stop), and
        // no lock is held.
        unsafe { crate::sched::request_stop(cpu) };

        // SAFETY: below CPU_COUNT; the id slab was filled in Phase 4.
        let hw_id = unsafe { crate::percpu::apic_id_for(cpu) };
        // Where the firmware keeps the CPU's state (riscv64), it is stopped once
        // the firmware says so: a start before then is refused.
        let halted = || {
            WORD.reported(Phase::Left, index)
                && matches!(
                    arch::ap_trampoline::firmware_start_status(hw_id),
                    None | Some(Ok(arch::ap_trampoline::FIRMWARE_STOPPED))
                )
        };
        let ended = || WORD.reported(Phase::Failed, index) || halted();

        if !wait_for(ended)
        {
            if WORD.withdraw(index)
            {
                // SAFETY: below CPU_COUNT; no lock is held.
                unsafe { crate::sched::end_stop_request(cpu) };
                return Err(StopError::TimedOut);
            }
            // It committed, so it can no longer be asked to run on.
            if !wait_for(ended)
            {
                crate::fatal_args(format_args!(
                    "smp: CPU {cpu} (hardware id {hw_id:#x}) began its stop and did not halt"
                ));
            }
        }
        if WORD.reported(Phase::Failed, index)
        {
            // SAFETY: below CPU_COUNT; no lock is held.
            unsafe { crate::sched::end_stop_request(cpu) };
            return Err(StopError::Refused);
        }
        Ok(())
    }

    /// Start the stopped application processor `cpu` again, and return once it is
    /// online. A CPU that does not start is fatal (module documentation).
    ///
    /// # Errors
    /// `NotAnAp`, `WrongState` for a CPU that is not stopped, and `Busy`.
    ///
    /// # Safety
    /// Thread context after boot, with no lock held.
    pub unsafe fn restart(cpu: usize) -> Result<(), StopError>
    {
        let index = ap_index(cpu)?;
        let start = || {
            if !WORD.hold(index)
            {
                return Err(StopError::Busy);
            }
            let result = start_held(cpu);
            WORD.end();
            result
        };
        // SAFETY: the caller's contract is waiting's.
        unsafe { waiting(start) }
    }

    /// The body of [`restart`] while this CPU holds the word, in phase `Held`.
    fn start_held(cpu: usize) -> Result<(), StopError>
    {
        // Only an operation changes the set, and this is the one under way.
        if crate::cpu_online::is_online(cpu)
        {
            return Err(StopError::WrongState);
        }
        // Before the start, so the CPU's first pass runs the threads that waited.
        // SAFETY: below CPU_COUNT (ap_index); no lock is held.
        unsafe { crate::sched::end_stop_request(cpu) };
        // SAFETY: the CPU is stopped, the word keeps every other start out, and
        // `waiting` disabled preemption and enabled interrupts.
        unsafe { crate::ap_start::restart(cpu) };
        Ok(())
    }

    /// Stop what this CPU, `cpu`, raises by itself, its timer and its hardlockup
    /// detector, and take it out of what others read of a CPU that ticks. It still
    /// answers interrupts.
    ///
    /// # Safety
    /// The idle thread of `cpu`, whose start began its timer and its detector, with
    /// interrupts disabled. Both may be stopped already: the sleep entry calls it
    /// again once it took a tick that armed the timer after the first call.
    pub unsafe fn silence(cpu: usize)
    {
        // SAFETY: this CPU's timer was initialised, and interrupts are disabled
        // (contract).
        unsafe { arch::timer::stop_this_cpu() };
        // SAFETY: as above, on a CPU perfmon::arm_this_cpu ran on.
        unsafe { crate::perfmon::disarm_this_cpu() };
        // SAFETY: the idle thread, interrupts disabled, the timer stopped.
        unsafe { crate::sched::quiesce_for_stop(cpu) };
    }

    /// Take this CPU, `cpu`, out of the online set and end what others ask of it, in
    /// the order the `cpu_online` module documentation gives.
    ///
    /// # Safety
    /// The idle thread of `cpu`, after [`silence`], with interrupts disabled until it
    /// halts, sleeps, or enters the set again ([`rejoin`]).
    pub unsafe fn leave(cpu: usize)
    {
        crate::cpu_online::leave(cpu);
        // SAFETY: this CPU, interrupts disabled until it halts or enters again.
        unsafe { crate::mm::tlb_shootdown::answer_at_stop(cpu) };
        // SAFETY: ring 0 / S-mode; no thread runs here before the next start, or
        // before the return to the idle loop, which leaves nothing to undo.
        unsafe { arch::speculation::flush_predictions_for_stop() };
    }

    /// Put this CPU, `cpu`, which left and did not halt, online again, as at the end
    /// of a start (`kernel_entry_ap`).
    ///
    /// # Safety
    /// This CPU, after [`leave`], with interrupts still disabled.
    pub unsafe fn rejoin(cpu: usize)
    {
        crate::cpu_online::enter(cpu);
        // SAFETY: ring 0 / S-mode.
        unsafe { arch::paging::flush_all_contexts() };
    }

    /// Start again what [`silence`] stopped, and enable interrupts.
    ///
    /// # Safety
    /// The CPU's idle thread, online, after [`silence`], with no lock held.
    pub unsafe fn unsilence()
    {
        // SAFETY: as at this CPU's start; it enables interrupts, on a CPU that
        // runs its idle thread and holds no lock.
        unsafe { arch::timer::init_ap(crate::sched::TICK_PERIOD_US) };
        // SAFETY: the detector was disarmed by silence, and the timer runs.
        unsafe { crate::perfmon::arm_this_cpu(false) };
    }

    /// Stop this CPU, `cpu`, when its stop is requested, or, on the boot CPU, make
    /// the sleep it is asked for (`system_sleep`): called by the idle loop, which
    /// finds the request in its run queues (`PerCpuScheduler::request_stop`).
    /// Returns when none is, when the firmware refused the stop, or when the machine
    /// did not sleep. Interrupts are then enabled if the CPU was silenced first, as it
    /// is for a stop and for the last step of a sleep, and as they were at the call
    /// otherwise, so the caller enables them itself.
    ///
    /// # Safety
    /// The idle thread of `cpu` with interrupts disabled, no lock held, and nothing left
    /// that no other CPU would do or that another waits for
    /// (`sched::holds_against_stop`).
    pub unsafe fn stop_this_cpu(cpu: usize)
    {
        if cpu == 0
        {
            // SAFETY: the caller's contract is the callee's.
            unsafe { crate::system_sleep::sleep_requested() };
            return;
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a CPU index is below MAX_CPUS, which u32 holds"
        )]
        let index = cpu as u32;
        if !WORD.commit(index)
        {
            return;
        }

        // Nothing after its first step may raise an interrupt this CPU would not
        // answer.
        // SAFETY: an AP whose timer and detector its start began, on its idle
        // thread, interrupts disabled (contract).
        unsafe { silence(cpu) };
        // SAFETY: silenced above, interrupts disabled until the halt or the rejoin.
        unsafe { leave(cpu) };
        // The sleep entry that may follow on the boot CPU reaches that CPU's caches
        // alone.
        arch::cpu::write_back_caches();
        // Last, since a start, or the sleep entry, may follow it at once.
        WORD.report(Phase::Left, index);
        // SAFETY: ring 0 / S-mode with interrupts disabled; the CPU is out of the
        // online set, and nothing waits for it.
        unsafe { arch::ap_trampoline::halt_until_start() };

        // Refused: the CPU runs on.
        // SAFETY: this CPU left above, interrupts still disabled.
        unsafe { rejoin(cpu) };
        // SAFETY: silenced above, online again, no lock held.
        unsafe { unsilence() };
        WORD.report(Phase::Failed, index);
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn one_operation_holds_the_word_until_it_ends()
    {
        let word = StopWord::new();
        assert!(word.request(3));
        assert!(!word.request(3), "a second stop of the CPU");
        assert!(!word.request(4), "a stop of another CPU");
        assert!(!word.hold(4), "a start of another CPU");
        word.end();
        assert!(word.hold(4));
        assert!(!word.request(3));
        word.end();
        assert!(word.request(3));
    }

    // Defect guarded: a CPU that commits to a stop nobody waits for halts for
    // good.
    #[test]
    fn only_the_requested_cpu_commits_and_only_while_it_is_requested()
    {
        let word = StopWord::new();
        assert!(!word.commit(3), "nothing is requested");
        assert!(!word.commit(0), "the idle word is no request of CPU 0");
        assert!(word.request(3));
        assert!(!word.commit(4), "another CPU");
        assert!(word.commit(3));
        assert!(!word.commit(3), "twice");
        word.end();
        assert!(word.hold(3));
        assert!(!word.commit(3), "a start is under way");
    }

    // Defect guarded: a request withdrawn from a CPU that is already on its way
    // out, or a commit after the withdrawal.
    #[test]
    fn a_withdrawal_and_a_commit_exclude_each_other()
    {
        let word = StopWord::new();
        assert!(word.request(3));
        assert!(word.withdraw(3));
        assert!(!word.commit(3));
        assert!(!word.request(4), "the requester keeps the word");
        word.end();

        assert!(word.request(3));
        assert!(word.commit(3));
        assert!(!word.withdraw(3));
    }

    #[test]
    fn a_report_names_its_phase_and_its_cpu()
    {
        let word = StopWord::new();
        assert!(word.request(3));
        assert!(word.commit(3));
        assert!(!word.reported(Phase::Left, 3));
        word.report(Phase::Left, 3);
        assert!(word.reported(Phase::Left, 3));
        assert!(!word.reported(Phase::Left, 4));
        assert!(!word.reported(Phase::Failed, 3));
        // The firmware refused the halt that followed.
        word.report(Phase::Failed, 3);
        assert!(!word.reported(Phase::Left, 3));
        assert!(word.reported(Phase::Failed, 3));
    }
}
