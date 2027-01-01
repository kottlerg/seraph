// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/syscall/sbi.rs

//! `SYS_SBI_CALL` (44): forward an SBI call to M-mode firmware.
//!
//! RISC-V only. The kernel forwards only the SBI functions, and the argument
//! values, that [`sbi_floor`] admits, each gated by its extension's
//! `SbiControl` right; every other extension ID, function ID or argument
//! value, including the kernel-reserved TIME/IPI/RFENCE/HSM/PMU extensions,
//! SUSP, DBCN and CPPC, is rejected with `InvalidArgument` regardless of cap.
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
//! - arg5: SBI a2 argument (no admitted function takes it; the kernel
//!   forwards 0)
//!
//! # Returns
//! A call the kernel forwards returns a status in the primary register and
//! the firmware's word in the secondary (`syscall::sbi_call_return_words`):
//! `SBI_CALL_DONE` with `sbiret.value`, or `SBI_CALL_FIRMWARE_ERROR` with
//! `sbiret.error`. A call the kernel refuses returns its `SyscallError`. See
//! core/kernel/docs/syscalls.md § `SYS_SBI_CALL` (44).

#[cfg(not(test))]
use super::UserFrame;
// The host-test stubs keep the arch frame type in their signatures.
#[cfg(test)]
use crate::arch::current::trap_frame::TrapFrame;
use crate::cap::slot::SbiRights;

#[cfg(not(test))]
use syscall::SyscallError;

/// SBI System Reset (SRST) extension ID — ASCII "SRST".
const SBI_EXT_SRST: u64 = 0x5352_5354;

/// SRST function 0: `sbi_system_reset(reset_type, reset_reason)`.
const SBI_SRST_SYSTEM_RESET: u64 = 0;

/// Last SRST reset type the SBI specification defines: 0 shutdown, 1 cold
/// reboot, 2 warm reboot. The types above it are reserved or vendor-specific.
const SRST_TYPE_LAST: u64 = 2;

/// Last SRST reset reason the SBI specification defines: 0 no reason, 1
/// system failure. The reasons above it are reserved, SBI-implementation
/// specific or vendor-specific.
const SRST_REASON_LAST: u64 = 1;

/// SBI Base extension ID (version and extension probe; read-only).
const SBI_EXT_BASE: u64 = 0x10;

/// Base function 3: `sbi_probe_extension(extension_id)`.
const SBI_BASE_PROBE_EXTENSION: u64 = 3;

/// Last Base function ID the SBI specification defines (6, `sbi_get_mimpid`).
const SBI_BASE_LAST_FUNCTION: u64 = 6;

/// One SBI call the kernel floor admits: the right that forwards it and the
/// exact register values forwarded.
///
/// Only [`sbi_floor`] constructs one, so a value of this type is proof that
/// the call is a row of the floor's table, each of which meets the contract of
/// `arch::current::sbi::sbi_call`. `arch::current::sbi_forward` takes it in
/// place of a caller's promise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SanctionedSbiCall
{
    right: SbiRights,
    extension: u64,
    function: u64,
    args: [u64; 3],
}

impl SanctionedSbiCall
{
    /// The `SbiControl` right the call requires.
    pub fn right(&self) -> SbiRights
    {
        self.right
    }
}

#[cfg_attr(
    all(not(test), target_arch = "x86_64"),
    expect(
        dead_code,
        reason = "the registers a call forwards are read by the RISC-V `sbi_forward` and the \
                  host tests; the x86-64 kernel build has no SBI, and its `sbi_forward` stub \
                  forwards nothing"
    )
)]
impl SanctionedSbiCall
{
    /// The SBI extension ID (a7).
    pub fn extension(&self) -> u64
    {
        self.extension
    }

    /// The SBI function ID (a6).
    pub fn function(&self) -> u64
    {
        self.function
    }

    /// The SBI arguments a0 to a2, with 0 in each register the function does
    /// not take.
    pub fn args(&self) -> [u64; 3]
    {
        self.args
    }
}

/// The kernel floor of `SYS_SBI_CALL`: the call the kernel forwards for
/// `extension`, `function` and the caller's `a0` and `a1`, or `None` when the
/// floor refuses it.
///
/// Each row names an SBI function and the argument values the SBI specification
/// defines for it; the kernel forwards 0 in every register the function does not
/// take. Every other extension, function and value is refused: the
/// kernel-reserved TIME/IPI/RFENCE/HSM/PMU extensions, SUSP and DBCN, whose
/// arguments name physical addresses, CPPC, whose writes set the performance
/// state of the hart for every thread it runs, a function or value range a later
/// specification or firmware adds, and the reserved and vendor-specific values of
/// an admitted argument. Admitting a function is a row here, reviewed against
/// `sbi_call`'s contract, and its entry in docs/capability-model.md
/// § `SbiControl` (RISC-V only), Kernel floor; a new extension also takes a
/// `RIGHTS_SBI_*` constant in `abi/syscall` and an `SbiRights` bit in
/// `cap::slot`.
fn sbi_floor(extension: u64, function: u64, a0: u64, a1: u64) -> Option<SanctionedSbiCall>
{
    let (right, args) = match (extension, function)
    {
        // System reset or shutdown of a type and reason the specification
        // defines: both arguments are values, and the call ends the system
        // rather than changing state the kernel goes on to rely on.
        (SBI_EXT_SRST, SBI_SRST_SYSTEM_RESET) if a0 <= SRST_TYPE_LAST && a1 <= SRST_REASON_LAST =>
        {
            (SbiRights::RESET, [a0, a1, 0])
        }
        // Probe of an extension ID: a value, read-only.
        (SBI_EXT_BASE, SBI_BASE_PROBE_EXTENSION) => (SbiRights::BASE, [a0, 0, 0]),
        // The other Base functions read the firmware's specification version,
        // implementation and machine IDs, and take no argument.
        (SBI_EXT_BASE, 0..=SBI_BASE_LAST_FUNCTION) => (SbiRights::BASE, [0; 3]),
        _ => return None,
    };
    Some(SanctionedSbiCall {
        right,
        extension,
        function,
        args,
    })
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

    // Kernel floor: only the admitted functions and argument values are
    // forwardable, each behind its extension's right. A call outside the floor
    // is rejected before the cap is even inspected — no cap can authorize it.
    let call = sbi_floor(tf.arg(1), tf.arg(2), tf.arg(3), tf.arg(4))
        .ok_or(SyscallError::InvalidArgument)?;

    // Validate the SbiControl cap carries the call's required right.
    // SAFETY: current_tcb() is valid from a syscall context.
    let tcb = unsafe { current_tcb() };
    if tcb.is_null()
    {
        return Err(SyscallError::InvalidCapability);
    }
    // SAFETY: tcb validated non-null; cspace field always valid for initialized TCB.
    let cspace = unsafe { (*tcb).cspace };
    // SAFETY: cspace from current TCB; lookup_cap validates tag and rights.
    let _slot = unsafe { super::lookup_cap(cspace, sbi_cap_idx, call.right()) }?;

    // The firmware's word goes in the secondary register and a status in the
    // primary, so that no value the firmware returns reads as a SyscallError.
    let (status, word) = syscall::sbi_call_return_words(crate::arch::current::sbi_forward(call));
    tf.set_ipc_return(status, word);
    Ok(status)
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

    // Defect guarded: a sanctioned function gated by another extension's
    // right, so that a cap narrowed to one right (devmgr's Reset and Suspend
    // derivation) forwards an extension it was never given, or a register the
    // function does not take forwarded as the caller set it.
    #[test]
    fn each_admitted_call_requires_its_right_and_forwards_only_its_arguments()
    {
        let reset = sbi_floor(SBI_EXT_SRST, SBI_SRST_SYSTEM_RESET, 1, 0).unwrap();
        assert_eq!(reset.right(), SbiRights::RESET);
        assert_eq!(reset.extension(), SBI_EXT_SRST);
        assert_eq!(reset.function(), SBI_SRST_SYSTEM_RESET);
        assert_eq!(reset.args(), [1, 0, 0]);

        let probe = sbi_floor(SBI_EXT_BASE, SBI_BASE_PROBE_EXTENSION, SBI_EXT_SRST, 7).unwrap();
        assert_eq!(probe.right(), SbiRights::BASE);
        assert_eq!(probe.args(), [SBI_EXT_SRST, 0, 0]);

        for function in [0, 1, 2, 4, 5, 6]
        {
            let read = sbi_floor(SBI_EXT_BASE, function, u64::MAX, u64::MAX).unwrap();
            assert_eq!(read.right(), SbiRights::BASE, "Base FID {function}");
            assert_eq!(read.function(), function);
            assert_eq!(read.args(), [0; 3], "Base FID {function}");
        }
    }

    // Defect guarded: a reset type or reason the specification defines
    // refused, so that pwrmgr's shutdown or reboot fails.
    #[test]
    fn every_defined_reset_type_and_reason_is_admitted()
    {
        for reset_type in 0..=SRST_TYPE_LAST
        {
            for reason in 0..=SRST_REASON_LAST
            {
                assert!(
                    sbi_floor(SBI_EXT_SRST, SBI_SRST_SYSTEM_RESET, reset_type, reason).is_some(),
                    "type {reset_type} reason {reason}"
                );
            }
        }
    }

    // Defect guarded: the floor admits every function of a sanctioned
    // extension, or every value of an admitted argument, so that a function or
    // a reserved or vendor-specific value a later specification or firmware
    // defines reaches the firmware without a kernel review.
    #[test]
    fn functions_and_values_outside_the_floor_are_refused()
    {
        // Functions the specification does not define for SRST or Base.
        for function in [1, 2, 0xFF, u64::MAX]
        {
            assert_eq!(
                sbi_floor(SBI_EXT_SRST, function, 0, 0),
                None,
                "SRST FID {function}"
            );
        }
        for function in [7, 8, 0xFF, u64::MAX]
        {
            assert_eq!(
                sbi_floor(SBI_EXT_BASE, function, 0, 0),
                None,
                "Base FID {function}"
            );
        }
        // Reserved and vendor-specific reset types, and a value no u32 holds.
        for reset_type in [3, 0xEFFF_FFFF, 0xF000_0000, 0xFFFF_FFFF, 1 << 32]
        {
            assert_eq!(
                sbi_floor(SBI_EXT_SRST, SBI_SRST_SYSTEM_RESET, reset_type, 0),
                None,
                "reset type {reset_type:#x}"
            );
        }
        // Reserved, SBI-implementation and vendor-specific reset reasons.
        for reason in [2, 0xDFFF_FFFF, 0xE000_0000, 0xF000_0000, 1 << 32]
        {
            assert_eq!(
                sbi_floor(SBI_EXT_SRST, SBI_SRST_SYSTEM_RESET, 0, reason),
                None,
                "reset reason {reason:#x}"
            );
        }
    }

    // Defect guarded: the kernel forwards an extension whose forwarding breaks
    // a kernel invariant (docs/capability-model.md § `SbiControl`, Kernel
    // floor): one that reaches state the kernel drives (TIME, RFENCE, HSM,
    // FWFT, SSE), IPI, which raises on a hart a software interrupt the kernel
    // does not take, PMU, whose counters count every thread on the hart, CPPC, whose
    // writes set the hart's performance state for every thread it runs, SUSP,
    // whose caller would choose the physical address the hart resumes at in
    // S-mode, DBCN, whose buffer functions name a physical address the
    // firmware reads or writes, or a legacy extension.
    #[test]
    fn extensions_reaching_kernel_state_are_never_forwarded()
    {
        const FLOOR: [u64; 10] = [
            0x5449_4D45, // TIME
            0x0073_5049, // IPI ("sPI")
            0x5246_4E43, // RFENCE ("RFNC")
            0x0048_534D, // HSM
            0x0050_4D55, // PMU
            0x4657_4654, // FWFT
            0x0053_5345, // SSE
            0x4350_5043, // CPPC
            0x5355_5350, // SUSP
            0x4442_434E, // DBCN
        ];
        for extension in FLOOR.into_iter().chain(0x00..=0x0F)
        {
            for function in 0..=7
            {
                assert_eq!(
                    sbi_floor(extension, function, 0, 0),
                    None,
                    "EID {extension:#x} FID {function}"
                );
            }
        }
    }
}
