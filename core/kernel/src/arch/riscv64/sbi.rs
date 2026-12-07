// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/riscv64/sbi.rs

//! Generic SBI ecall forwarding for RISC-V.
//!
//! Provides a thin wrapper around the `ecall` instruction that forwards
//! arbitrary SBI calls from S-mode to M-mode firmware. The wrapper itself is
//! unrestricted; which functions and argument values the userspace-reachable
//! `SYS_SBI_CALL` path forwards, and under which `SbiControl` right, is defined
//! in docs/capability-model.md § `SbiControl` (RISC-V only) and enforced by
//! `syscall::sbi::sbi_floor`.

/// SBI return value: error code and value.
pub struct SbiRet
{
    /// SBI error code (a0). 0 = success, negative = error.
    pub error: i64,
    /// SBI return value (a1).
    pub value: u64,
}

/// Order this hart's earlier stores before the stores and device output by
/// which a following SBI call signals another hart (`fence w, ow`).
///
/// The SBI specification gives a call that signals another hart (an IPI, an
/// RFENCE request, an HSM start) no memory ordering. The firmware signals the
/// target with its own stores and device output (a software-interrupt or IMSIC
/// write), made after the `ecall` in this hart's program order, so a fence
/// ordering this hart's stores before both, issued before the call, is the one
/// Zifencei prescribes before a hart asks the others to run `fence.i`. Loads
/// need no ordering: the target reads what this hart stored.
#[cfg(not(test))]
pub fn fence_stores_before_signal()
{
    // SAFETY: `fence w, ow` orders memory and device accesses only; it reads
    // and writes no memory and clobbers no register or flag. `nomem` is absent
    // so that the compiler keeps the caller's earlier stores ahead of it.
    unsafe { core::arch::asm!("fence w, ow", options(nostack, preserves_flags)) };
}

/// Issue a generic SBI ecall.
///
/// - `extension`: SBI extension ID (a7)
/// - `function`: SBI function ID (a6)
/// - `a0`–`a2`: SBI arguments
///
/// Returns the SBI return value pair (error in a0, value in a1).
///
/// The call orders the caller's memory accesses for the compiler only. A call
/// that signals another hart (an IPI, an RFENCE request, an HSM start) orders
/// nothing for that hart under the SBI specification: a caller that needs the
/// target to see its earlier stores fences them first, with
/// [`fence_stores_before_signal`], or as `interrupts::sbi_send_ipi_to` does
/// with its own fence.
///
/// # Safety
/// - Each address an argument names, of data or of code, is in the form the
///   function takes (a physical address, or the virtual address the code it is
///   handed to reads or runs at), and the memory there stays valid for every
///   use the firmware, or the code it starts or enters with it, makes of it.
/// - No live reference exists to memory the firmware or that code writes.
/// - The call breaks no invariant the kernel relies on: a call that changes
///   state the kernel manages (a hart's lifecycle, its timer, the delivery of
///   an interrupt or an event, a counter the kernel holds) is made by the code
///   that manages it.
#[cfg(not(test))]
pub unsafe fn sbi_call(extension: u64, function: u64, a0: u64, a1: u64, a2: u64) -> SbiRet
{
    let error: i64;
    let value: u64;
    // SAFETY: ecall is always available in RISC-V supervisor mode, and the
    // firmware returns SBI_ERR_NOT_SUPPORTED for an extension or function it
    // does not implement. The SBI calling convention preserves every register
    // but a0 and a1, the block's outputs; a6 and a7 are declared clobbered.
    // `nomem` is absent because the call may read or write memory the caller
    // names (this function's contract): without it the compiler keeps each of
    // the caller's memory accesses on its side of the call.
    unsafe {
        core::arch::asm!(
            "ecall",
            inout("a0") a0 => error,
            inout("a1") a1 => value,
            in("a2") a2,
            inout("a6") function => _,
            inout("a7") extension => _,
            options(nostack),
        );
    }
    SbiRet { error, value }
}

/// Issue an SBI ecall of five arguments, `a0`–`a4` (`sbi_pmu_counter_config_matching`
/// takes five); otherwise as [`sbi_call`].
///
/// # Safety
/// As for [`sbi_call`], for each of the five arguments.
#[cfg(not(test))]
pub unsafe fn sbi_call5(extension: u64, function: u64, args: [u64; 5]) -> SbiRet
{
    let error: i64;
    let value: u64;
    // SAFETY: as for sbi_call: ecall is available in supervisor mode, an
    // unknown extension or function returns SBI_ERR_NOT_SUPPORTED, the
    // convention preserves every register but the outputs and the declared
    // clobbers, and `nomem` stays absent for the same reason.
    unsafe {
        core::arch::asm!(
            "ecall",
            inout("a0") args[0] => error,
            inout("a1") args[1] => value,
            in("a2") args[2],
            in("a3") args[3],
            in("a4") args[4],
            inout("a6") function => _,
            inout("a7") extension => _,
            options(nostack),
        );
    }
    SbiRet { error, value }
}

/// Test stub: host tests have no SBI.
///
/// # Safety
/// None; `unsafe` for signature parity with the non-test item.
#[cfg(test)]
pub unsafe fn sbi_call(_extension: u64, _function: u64, _a0: u64, _a1: u64, _a2: u64) -> SbiRet
{
    SbiRet {
        error: -2,
        value: 0,
    } // SBI_ERR_NOT_SUPPORTED
}
