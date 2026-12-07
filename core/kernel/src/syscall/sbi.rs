// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/syscall/sbi.rs

//! `SYS_SBI_CALL` (44): forward an SBI call to M-mode firmware.
//!
//! RISC-V only. The kernel forwards an SBI call only for the sanctioned
//! extensions listed in [`sbi_required_right`], each gated by its `SbiControl`
//! right; every other extension ID, including the kernel-reserved
//! TIME/IPI/RFENCE/HSM/PMU and SUSP and DBCN, is rejected with `InvalidArgument`
//! regardless of cap.
//! See docs/capability-model.md § `SbiControl` (RISC-V only), Kernel floor.
//!
//! On x86-64, this syscall returns `SyscallError::NotSupported`.
//!
//! # Arguments
//! - arg0: `SbiControl` capability slot index
//! - arg1: SBI extension ID
//! - arg2: SBI function ID
//! - arg3: SBI a0 argument
//! - arg4: SBI a1 argument
//! - arg5: SBI a2 argument
//!
//! # Returns
//! On success: the SBI return value (`sbiret.value`). A non-zero SBI error is
//! reported as `SyscallError::NotSupported`; no secondary return register is
//! written. See core/kernel/docs/syscalls.md § `SYS_SBI_CALL` (44).

#[cfg(not(test))]
use super::UserFrame;
// The host-test stubs keep the arch frame type in their signatures.
#[cfg(test)]
use crate::arch::current::trap_frame::TrapFrame;

#[cfg(not(test))]
use syscall::SyscallError;

/// SBI System Reset (SRST) extension ID — ASCII "SRST".
const SBI_EXT_SRST: u64 = 0x5352_5354;

/// SBI CPPC (processor performance control) extension ID — ASCII "CPPC".
const SBI_EXT_CPPC: u64 = 0x4350_5043;

/// SBI Base extension ID (version / extension probe; read-only).
const SBI_EXT_BASE: u64 = 0x10;

/// Map an SBI extension ID to the `SbiControl` right required to forward it.
///
/// `None` means the extension is unsanctioned: every EID outside this table,
/// including the kernel-reserved TIME/IPI/RFENCE/HSM/PMU, is rejected by the caller
/// with `InvalidArgument` regardless of cap. SUSP and DBCN stay outside it, since
/// their arguments name physical addresses: a System Suspend the address the hart
/// resumes at in S-mode with translation off, and the Debug Console's buffer
/// functions an address the firmware reads or writes with S-mode access. A
/// sanctioned extension's arguments name no address. Adding a sanctioned extension
/// is one entry here, one `RIGHTS_SBI_*` constant in `abi/syscall`, and one
/// `SbiRights` bit in `cap::slot`.
fn sbi_required_right(extension: u64) -> Option<crate::cap::slot::SbiRights>
{
    use crate::cap::slot::SbiRights;
    match extension
    {
        SBI_EXT_SRST => Some(SbiRights::RESET),
        SBI_EXT_CPPC => Some(SbiRights::CPPC),
        SBI_EXT_BASE => Some(SbiRights::BASE),
        _ => None,
    }
}

/// `SYS_SBI_CALL` handler — RISC-V implementation.
#[cfg(not(test))]
pub fn sys_sbi_call(tf: UserFrame) -> Result<u64, SyscallError>
{
    use crate::syscall::current_tcb;

    // SBI is a RISC-V firmware interface; x86-64 has no equivalent.
    if !crate::arch::current::HAS_SBI
    {
        return Err(SyscallError::NotSupported);
    }

    let sbi_cap_idx = tf.arg(0);
    let extension = tf.arg(1);
    let function = tf.arg(2);
    let a0 = tf.arg(3);
    let a1 = tf.arg(4);
    let a2 = tf.arg(5);

    // Kernel floor: only sanctioned extensions are forwardable, each behind its
    // own right. An unsanctioned extension is rejected before the cap is even
    // inspected — no cap can authorize it.
    let required = sbi_required_right(extension).ok_or(SyscallError::InvalidArgument)?;

    // Validate the SbiControl cap carries the extension's required right.
    // SAFETY: current_tcb() is valid from a syscall context.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: tcb validated non-null; cspace field always valid for initialized TCB.
    let cspace = unsafe { (*tcb).cspace };
    // SAFETY: cspace from current TCB; lookup_cap validates tag and rights.
    let _slot = unsafe { super::lookup_cap(cspace, sbi_cap_idx, required) }?;

    // Forward the SBI call to firmware; SBI errors map to NotSupported.
    // SAFETY: sbi_required_right returned a right for `extension` above, so it
    // is a sanctioned extension, sbi_forward's contract.
    unsafe { crate::arch::current::sbi_forward(extension, function, a0, a1, a2) }
        .map_err(|()| SyscallError::NotSupported)
}

/// Test stub.
#[cfg(test)]
pub fn sys_sbi_call(_tf: &mut TrapFrame) -> Result<u64, syscall::SyscallError>
{
    Err(syscall::SyscallError::NotSupported)
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect guarded: a sanctioned extension gated by another extension's
    // right, so that a cap narrowed to one right (pwrmgr's Reset-only
    // derivation) forwards an extension it was never given.
    #[test]
    fn each_sanctioned_extension_requires_its_own_right()
    {
        use crate::cap::slot::SbiRights;
        assert_eq!(sbi_required_right(SBI_EXT_SRST), Some(SbiRights::RESET));
        assert_eq!(sbi_required_right(SBI_EXT_CPPC), Some(SbiRights::CPPC));
        assert_eq!(sbi_required_right(SBI_EXT_BASE), Some(SbiRights::BASE));
    }

    // Defect guarded: the kernel forwards an extension whose forwarding breaks
    // a kernel invariant (docs/capability-model.md § `SbiControl`, Kernel
    // floor): one the kernel drives itself (TIME, IPI, RFENCE, HSM, FWFT,
    // SSE), PMU, whose counters count every thread on the hart, SUSP, whose
    // caller would choose the physical address the hart resumes at in S-mode,
    // DBCN, whose buffer functions name a physical address the firmware reads
    // or writes, or a legacy extension.
    #[test]
    fn extensions_reaching_kernel_state_are_never_forwarded()
    {
        const FLOOR: [u64; 9] = [
            0x5449_4D45, // TIME
            0x0073_5049, // IPI ("sPI")
            0x5246_4E43, // RFENCE ("RFNC")
            0x0048_534D, // HSM
            0x0050_4D55, // PMU
            0x4657_4654, // FWFT
            0x0053_5345, // SSE
            0x5355_5350, // SUSP
            0x4442_434E, // DBCN
        ];
        for extension in FLOOR.into_iter().chain(0x00..=0x0F)
        {
            assert_eq!(sbi_required_right(extension), None, "EID {extension:#x}");
        }
    }
}
