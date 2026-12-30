// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/riscv64/speculation.rs

//! RISC-V speculation-safe bound primitives.
//!
//! [`hide`] gives a copy of a value the compiler cannot relate to the
//! original. [`index_mask`] turns a bounds comparison into data, so a load that a
//! user-controlled index addresses stays inside its array on every execution
//! path, a transiently executed one included. The ISA, under the project's
//! RVA23 floor, defines no speculation barrier (`fence` orders memory
//! accesses and `fence.i` synchronises instruction fetch; neither bounds
//! speculative execution), so a data dependency is the only portable bound.
//! The arch-neutral helpers built on [`index_mask`] and [`hide`] are in
//! `crate::arch::nospec`; the rule they serve is docs/capability-model.md
//! § Capability Spaces, and the mechanism is
//! core/kernel/docs/capability-internals.md § Speculative-Execution Hardening.
//! [`select_mitigations`] and [`apply_mitigations_this_cpu`] do nothing and
//! [`mitigation_info`] answers nothing: the RVA23 floor defines no enumeration
//! of transient-execution vulnerabilities and no control for them
//! (core/kernel/docs/transient-execution.md).

/// Enumerate the boot hart's transient-execution vulnerabilities and select
/// their controls. RISC-V defines no architectural enumeration of them and no
/// control under the RVA23 floor, so there is nothing to read, select or log.
///
/// # Safety
/// No preconditions; `unsafe` only for signature parity with the x86-64 item.
pub unsafe fn select_mitigations() {}

/// Set the calling hart's controls of the selection: there are none.
///
/// # Safety
/// No preconditions; `unsafe` only for signature parity with the x86-64 item.
pub unsafe fn apply_mitigations_this_cpu() {}

/// Flush the branch predictions of a hart that stops: the ISA defines no
/// instruction for it, so there is nothing to do.
///
/// # Safety
/// No preconditions; `unsafe` only for signature parity with the x86-64 item.
#[cfg(not(test))]
pub unsafe fn flush_predictions_for_stop() {}

/// The mitigation state for `SYS_SYSTEM_INFO`
/// (`SystemInfoType::SpeculationControls`): `NotSupported` for every view
/// (`syscall::SPECULATION_VIEW_*`), since riscv64 has no such state, and
/// `InvalidArgument` for an unknown view.
pub fn mitigation_info(view: u64) -> Result<u64, ::syscall::SyscallError>
{
    if view > ::syscall::SPECULATION_VIEW_IN_EFFECT
    {
        return Err(::syscall::SyscallError::InvalidArgument);
    }
    Err(::syscall::SyscallError::NotSupported)
}

/// All-ones when `index < bound`, zero otherwise, computed without a branch.
///
/// The mask is the result of an unsigned set-less-than, negated, so it holds
/// the comparison's outcome on a mispredicted path as on the architectural
/// one. The comparison is inline assembly because the compiler, which sees the
/// bounds branch that usually guards the access, would otherwise prove the
/// mask all-ones inside that branch's arm and delete it, leaving the access
/// bounded by the predicted branch alone. The block is not `pure`,
/// so the compiler does not move it past a later branch either, into an arm
/// where its inputs would be known.
#[inline]
#[must_use]
pub fn index_mask(index: usize, bound: usize) -> usize
{
    let mask: usize;
    // SAFETY: register arithmetic only, base RV64I. `sltu m, index, bound`
    // writes 1 exactly when `index < bound` (unsigned), else 0; `neg m, m`
    // (`sub m, zero, m`) turns 1 into all-ones and keeps 0. Both inputs are
    // read before `m` is written, so `m` may share a register with either.
    // Clobbers nothing else; reads and writes no memory and does not touch
    // the stack.
    unsafe {
        core::arch::asm!(
            "sltu {mask}, {index}, {bound}",
            "neg {mask}, {mask}",
            index = in(reg) index,
            bound = in(reg) bound,
            mask = lateout(reg) mask,
            options(nomem, nostack, preserves_flags),
        );
    }
    mask
}

/// `value`, returned through an assembly block the compiler can neither see
/// into nor move.
///
/// Masks compare against a value hidden this way when a branch on the same
/// value dominates the mask: the compiler knows the branch's outcome inside
/// its arm and would fold a comparison of the original value to a constant,
/// but it knows nothing of this result. The block is not `pure`, so it stays
/// where it is written, ahead of the branches that follow it.
#[inline]
#[must_use]
pub fn hide(value: usize) -> usize
{
    let mut value = value;
    // SAFETY: an empty template (the operand appears only in a comment):
    // `value` passes through its register unchanged. No instruction runs, so
    // nothing is clobbered; reads and writes no memory and does not touch
    // the stack or the flags.
    unsafe {
        core::arch::asm!(
            "/* {value} */",
            value = inout(reg) value,
            options(nomem, nostack, preserves_flags),
        );
    }
    value
}
