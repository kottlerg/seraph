// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/ap_step.rs

//! The last step of its bring-up the AP being started reached, which the boot
//! CPU reports when the AP does not come online
//! (core/kernel/docs/initialization.md § Phase 8).
//!
//! APs start one at a time, so one word holds the step of the one in flight:
//! the boot CPU clears it before each start ([`clear`]), and the AP records each
//! step of `kernel_entry_ap` as it reaches it ([`record`]). A record is one
//! relaxed store that nothing waits on, so it adds no ordering and no wait to
//! the bring-up. The boot CPU reads the word ([`last`]) only once its wait
//! for the AP has expired, seconds after the AP's last store; coherence alone
//! orders the stores: the clear precedes the start request, which the AP's
//! records follow, and the previous AP's records precede its `APS_READY`
//! increment, which the boot CPU observed before the clear.

#[cfg(not(test))]
use core::sync::atomic::{AtomicU32, Ordering};

/// A step of an AP's bring-up, in the order `kernel_entry_ap` reaches them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Step
{
    /// The start request is sent and the AP has not entered `kernel_entry_ap`:
    /// it is in the firmware or the trampoline, or never started.
    NotEntered = 0,
    /// The AP entered `kernel_entry_ap`.
    Entered = 1,
    /// Its per-CPU state is installed (x86-64 GDT and TSS, and the per-CPU
    /// pointer).
    PerCpu = 2,
    /// Its exception vector is installed (x86-64 IDT; riscv64 `stvec`).
    TrapVector = 3,
    /// Its interrupt controller is initialised (x86-64 local APIC; riscv64
    /// IMSIC file).
    InterruptController = 4,
    /// Its timer runs and its interrupts are enabled.
    Timer = 5,
    /// It is about to announce itself online.
    Announce = 6,
}

impl Step
{
    /// Every step, each at the index of its value.
    const ALL: [Step; 7] = [
        Step::NotEntered,
        Step::Entered,
        Step::PerCpu,
        Step::TrapVector,
        Step::InterruptController,
        Step::Timer,
        Step::Announce,
    ];

    /// The step a recorded word holds, `None` for a value no step has.
    fn from_word(word: u32) -> Option<Step>
    {
        Self::ALL.get(word as usize).copied()
    }

    /// The step's name in the boot CPU's report.
    #[cfg(not(test))]
    pub const fn name(self) -> &'static str
    {
        match self
        {
            Step::NotEntered => "not-entered",
            Step::Entered => "entered",
            Step::PerCpu => "per-cpu",
            Step::TrapVector => "trap-vector",
            Step::InterruptController => "interrupt-controller",
            Step::Timer => "timer",
            Step::Announce => "announce",
        }
    }
}

/// The step the AP in flight last reached.
#[cfg(not(test))]
static LAST: AtomicU32 = AtomicU32::new(Step::NotEntered as u32);

/// Clear the record before the boot CPU starts the next AP.
#[cfg(not(test))]
pub fn clear()
{
    LAST.store(Step::NotEntered as u32, Ordering::Relaxed);
}

/// Record that this AP reached `step`.
#[cfg(not(test))]
pub fn record(step: Step)
{
    LAST.store(step as u32, Ordering::Relaxed);
}

/// The step the AP in flight last reached, `None` when the word holds no step.
#[cfg(not(test))]
pub fn last() -> Option<Step>
{
    Step::from_word(LAST.load(Ordering::Relaxed))
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a step missing from `ALL`, or listed out of its value's
    // place, which the report would then name as another step or as none.
    #[test]
    fn every_step_reads_back_from_its_word_and_no_other_word_names_one()
    {
        for step in Step::ALL
        {
            assert_eq!(Step::from_word(step as u32), Some(step));
        }
        assert_eq!(
            Step::from_word(u32::try_from(Step::ALL.len()).unwrap()),
            None
        );
        assert_eq!(Step::from_word(u32::MAX), None);
    }
}
