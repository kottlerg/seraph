// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/riscv64/sbi.rs

//! Generic SBI ecall forwarding for RISC-V.
//!
//! Provides a thin wrapper around the `ecall` instruction that forwards
//! arbitrary SBI calls from S-mode to M-mode firmware. The wrapper itself is
//! unrestricted; which extensions the userspace-reachable `SYS_SBI_CALL` path
//! forwards, and under which `SbiControl` right, is defined in
//! docs/capability-model.md § `SbiControl` (RISC-V only) and enforced by
//! `syscall::sbi::sbi_required_right`.

/// SBI return value: error code and value.
pub struct SbiRet
{
    /// SBI error code (a0). 0 = success, negative = error.
    pub error: i64,
    /// SBI return value (a1).
    pub value: u64,
}

/// Issue a generic SBI ecall.
///
/// - `extension`: SBI extension ID (a7)
/// - `function`: SBI function ID (a6)
/// - `a0`–`a2`: SBI arguments
///
/// Returns the SBI return value pair (error in a0, value in a1).
///
/// The call orders the caller's memory accesses for the compiler only. The
/// caller provides the rest of what its call needs:
/// - A call that signals another hart (an IPI) orders nothing for that hart.
///   A caller that needs the target to see its earlier stores fences them
///   first, as `interrupts::sbi_send_ipi_to` does.
/// - A caller that passes an address ensures it is in the form the function
///   takes (a physical address, or the virtual address the code it is handed
///   to reads). It also ensures that the memory stays live for every use the
///   firmware, or that code, makes of it, and that no live reference exists
///   to memory the firmware writes.
#[cfg(not(test))]
pub fn sbi_call(extension: u64, function: u64, a0: u64, a1: u64, a2: u64) -> SbiRet
{
    let error: i64;
    let value: u64;
    // SAFETY: ecall is always available in RISC-V supervisor mode, and the
    // firmware returns SBI_ERR_NOT_SUPPORTED for an extension or function it
    // does not implement. `nomem` is absent because an SBI call may read or
    // write memory the kernel wrote: an argument can be an address the
    // firmware reads or writes (a Debug Console buffer, an SSE attribute
    // buffer, a PMU snapshot area), or one it hands to code that reads it
    // later (an HSM-started hart's opaque argument, an SSE event's entry
    // argument), and a remote fence or IPI acts for other harts on state
    // they read. Without `nomem` the compiler keeps each of the caller's
    // memory accesses on its side of the call, whatever the extension and
    // function. That is compiler ordering only: what else a call needs to be
    // sound depends on its arguments, and the caller provides it, as this
    // function's documentation states.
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
#[cfg(not(test))]
pub fn sbi_call5(extension: u64, function: u64, args: [u64; 5]) -> SbiRet
{
    let error: i64;
    let value: u64;
    // SAFETY: as for sbi_call: ecall is available in supervisor mode, an
    // unknown extension or function returns SBI_ERR_NOT_SUPPORTED, and
    // `nomem` stays absent for the same reason.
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

#[cfg(test)]
pub fn sbi_call(_extension: u64, _function: u64, _a0: u64, _a1: u64, _a2: u64) -> SbiRet
{
    SbiRet {
        error: -2,
        value: 0,
    } // SBI_ERR_NOT_SUPPORTED
}
