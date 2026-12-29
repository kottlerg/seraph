// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/ap_step.rs

//! The last step of its bring-up the AP being started reached, which the boot
//! CPU reports when the AP does not come online
//! (core/kernel/docs/initialization.md § Phase 8).
//!
//! APs start one at a time, so one word holds the step of the one in flight:
//! the boot CPU clears it before each start ([`clear`]), and the AP records a
//! step as each stage of `kernel_entry_ap` completes ([`record`]). A record is one
//! relaxed store that nothing waits on, so it adds no ordering and no wait to
//! the bring-up. The boot CPU reads the word ([`last`]) only once its wait
//! for the AP has expired, seconds after the AP's last store; coherence alone
//! orders the stores: the clear precedes the start request, which the AP's
//! records follow, and the previous AP's records precede its entry into the
//! online set, which the boot CPU observed before the clear.

#[cfg(not(test))]
use core::sync::atomic::{AtomicU32, Ordering};

/// A step of an AP's bring-up, in the order `kernel_entry_ap` reaches them: each
/// step after `Entered` is recorded when a stage of that function, one call or
/// the few its documentation names, has completed, so a hart that does not come
/// online stopped in the stage that follows the last step it recorded
/// (core/kernel/docs/initialization.md § Phase 8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Step
{
    /// The start request is sent and the AP has not entered `kernel_entry_ap`:
    /// it is in the firmware or the trampoline, or never started.
    NotEntered = 0,
    /// The AP entered `kernel_entry_ap`.
    Entered = 1,
    /// Its per-CPU state is installed (`gdt::init_ap`: x86-64 GDT and TSS;
    /// `percpu::init_ap`: the per-CPU pointer; and its stack floor).
    PerCpu = 2,
    /// Its exception vector is installed (x86-64 IDT; riscv64 `stvec`).
    TrapVector = 3,
    /// Its memory types are those the paging encoders select (x86-64
    /// `IA32_PAT`; riscv64 has none to set).
    MemoryTypes = 4,
    /// Its interrupt controller is initialised (x86-64 local APIC; riscv64
    /// IMSIC file).
    InterruptController = 5,
    /// The state the kernel does not switch is disabled for user mode
    /// (riscv64 `sstateen0` and `senvcfg`; x86-64 has none).
    UserState = 6,
    /// Its performance counters are described and its user counters stopped.
    Perfmon = 7,
    /// Its transient-execution controls are set (x86-64; riscv64 has none).
    Mitigations = 8,
    /// Its shadow stack is on, where the boot CPU turned them on (x86-64
    /// CET: `shadow_stack::prepare_ap` and `enable`); recorded on every AP
    /// once that stage is passed.
    ShadowStack = 9,
    /// Its system-call entry is configured (x86-64 `SYSCALL` MSRs; riscv64
    /// has none).
    Syscall = 10,
    /// Its timer runs and its interrupts are enabled.
    Timer = 11,
    /// Its hardlockup detector is armed, or has failed to arm.
    Hardlockup = 12,
    /// Its hardware address-space tags are enabled and their count checked
    /// against the boot CPU's.
    TaggedTlb = 13,
    /// It is about to announce itself online.
    Announce = 14,
    /// Its online line is printed and its entropy self-test sample captured
    /// (`entropy::init_ap`); its core key and its entry into the online set
    /// follow.
    Entropy = 15,
}

impl Step
{
    /// Every step, each at the index of its value.
    const ALL: [Step; 16] = [
        Step::NotEntered,
        Step::Entered,
        Step::PerCpu,
        Step::TrapVector,
        Step::MemoryTypes,
        Step::InterruptController,
        Step::UserState,
        Step::Perfmon,
        Step::Mitigations,
        Step::ShadowStack,
        Step::Syscall,
        Step::Timer,
        Step::Hardlockup,
        Step::TaggedTlb,
        Step::Announce,
        Step::Entropy,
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
            Step::MemoryTypes => "memory-types",
            Step::InterruptController => "interrupt-controller",
            Step::UserState => "user-state",
            Step::Perfmon => "perfmon",
            Step::Mitigations => "mitigations",
            Step::ShadowStack => "shadow-stack",
            Step::Syscall => "syscall",
            Step::Timer => "timer",
            Step::Hardlockup => "hardlockup",
            Step::TaggedTlb => "tagged-tlb",
            Step::Announce => "announce",
            Step::Entropy => "entropy",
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

    // Defect caught: a step recorded out of its place in `kernel_entry_ap`,
    // twice, or not at all, so that the report's step no longer names the stage
    // that completed last and the hart is placed in the wrong stage. The boot
    // CPU's `clear` records `NotEntered`; the AP records every other step.
    #[test]
    fn kernel_entry_ap_records_each_step_once_in_order()
    {
        let main = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs"),
        )
        .expect("read the kernel's main.rs");
        let start = main.find("fn kernel_entry_ap(").expect("kernel_entry_ap");
        let end = start
            + main[start..]
                .find("\n}\n")
                .expect("the end of kernel_entry_ap");
        let recorded: Vec<String> = main[start..end]
            .lines()
            .filter_map(|line| {
                let rest = line
                    .trim()
                    .strip_prefix("ap_step::record(ap_step::Step::")?;
                Some(
                    rest.strip_suffix(");")
                        .expect("a record of one step")
                        .to_owned(),
                )
            })
            .collect();
        let expected: Vec<String> = Step::ALL[1..].iter().map(|s| format!("{s:?}")).collect();
        assert_eq!(recorded, expected);
    }
}
