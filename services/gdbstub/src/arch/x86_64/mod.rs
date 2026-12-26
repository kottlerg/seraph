// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/gdbstub/src/arch/x86_64/mod.rs

//! x86-64: the single step sets the trap flag (`X86_64_RFLAGS_TF`); the
//! thread then takes `#DB` after one instruction, delivered as
//! `FAULT_EXC_DEBUG`.

use gdbstub::StepError;

/// What a step left in the target's text to undo: nothing, since the trap
/// flag is in the stepped thread's registers.
#[derive(Clone, Copy, Debug)]
pub struct StepUndo;

/// The target description the stub serves.
pub const ARCH: gdb_rsp::target::Arch = gdb_rsp::target::Arch::X86_64;

/// How far past a software breakpoint the reported pointer lies: `#BP` is a
/// trap, so the pointer is the instruction after the one-byte `int3`.
pub const BREAKPOINT_PC_ADVANCE: u64 = 1;

/// Prepare a stopped thread, whose register file is `regs`, to run one
/// instruction: set the trap flag. The caller writes `regs` back. The
/// target's memory (`_read`, `_plant`, as riscv64's route uses them) is not
/// touched.
///
/// # Errors
/// None on x86-64; the riscv64 route can refuse an instruction.
#[expect(
    clippy::unnecessary_wraps,
    reason = "the arch-dispatch signature is shared with riscv64, whose decoder refuses some \
              instructions"
)]
pub fn prepare_step(
    regs: &mut [u8],
    _read: impl Fn(u64, &mut [u8]) -> bool,
    _plant: impl Fn(u64, &[u8]) -> bool,
) -> Result<StepUndo, StepError>
{
    update_flags(regs, |f| f | syscall_abi::X86_64_RFLAGS_TF);
    Ok(StepUndo)
}

/// Undo the text part of [`prepare_step`]: none on x86-64.
#[must_use]
pub fn finish_step_text(_thread: u64, _undo: StepUndo) -> bool
{
    true
}

/// Undo the register part of [`prepare_step`] once the stepped thread is
/// held: clear the trap flag in `regs`, which the caller writes back.
pub fn finish_step_regs(regs: &mut [u8])
{
    update_flags(regs, |f| f & !syscall_abi::X86_64_RFLAGS_TF);
}

fn update_flags(regs: &mut [u8], f: impl FnOnce(u64) -> u64)
{
    let at = syscall_abi::REGS_X86_64_FLAGS_OFFSET;
    if let Some(field) = regs.get_mut(at..at + 8)
    {
        let mut word = [0u8; 8];
        word.copy_from_slice(field);
        field.copy_from_slice(&f(u64::from_le_bytes(word)).to_le_bytes());
    }
}
