// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/unit/dispatch.rs

//! Tier 1 tests for syscall dispatch: which handler a syscall number reaches.
//!
//! Covers both the hot and the cold `match` and the refusals
//! (core/kernel/docs/syscalls.md § Dispatch): the hot numbers and the cold
//! numbers beside them, the last number below `SYSCALL_NR_BOUND` among them,
//! reach their handlers; a number with a result no other handler gives
//! (`SYS_SYSTEM_INFO(KernelVersion)`) reaches its own; and every vacant number
//! below the bound, and every number at or past it, including one whose low 32
//! bits name a syscall, returns `UnknownSyscall` and changes nothing.

use syscall::{cap_create_endpoint, memory_copy, raw_syscall3, raw_syscall4};
use syscall_abi::{
    KERNEL_VERSION, SYS_EVENT_POST, SYS_EVENT_RECV, SYS_IPC_CALL, SYS_IPC_RECV, SYS_IPC_REPLY_RECV,
    SYS_IRQ_ACK, SYS_KERNEL_LOG_BIND, SYS_MEMORY_WRITE, SYS_NOTIFICATION_SEND,
    SYS_NOTIFICATION_WAIT, SYS_SYSTEM_INFO, SYS_SYSTEM_SLEEP, SYS_THREAD_SET_RUN_LIMIT,
    SYS_THREAD_START, SYS_THREAD_YIELD, SYS_WAIT_SET_REMOVE, SYS_WAIT_SET_WAIT, SYSCALL_NR_BOUND,
    SyscallError, SystemInfoType, USER_VA_FLOOR,
};

use crate::{TestContext, TestResult};

/// A slot index past every `CSpace` ktest holds.
const NO_SLOT: u64 = u64::MAX;

/// Issue syscall `nr` with three arguments.
fn call(nr: u64, a0: u64, a1: u64, a2: u64) -> i64
{
    // SAFETY: every call here is an undefined number, which changes nothing,
    // a capability syscall given slots no CSpace holds, which fails at its
    // capability lookup before any effect, or `SYS_SYSTEM_INFO` and
    // `SYS_THREAD_YIELD`, which change no mapping, thread or slot:
    // raw_syscall3's contract.
    unsafe { raw_syscall3(nr, a0, a1, a2) }
}

/// Every hot syscall number but `SYS_IPC_REPLY`, and the cold numbers beside
/// them, reach their handlers: each refuses a slot no `CSpace` holds, where a
/// number routed to the wrong `match` or arm would give `UnknownSyscall` or
/// another handler's result. The cold numbers are the last one below
/// `SYSCALL_NR_BOUND` and each neighbour of a hot number whose call can fail
/// with no effect: not `SYS_THREAD_EXIT`, which ends the thread, nor
/// `SYS_SBI_CALL`, which fails on its other arguments before its slot lookup.
/// `SYS_CAP_CREATE` is asked for an endpoint, whose arguments it checks before
/// its slot lookup. `SYS_MEMORY_WRITE`
/// is given one page and a source in the user range, which it checks before
/// its slot lookup and reads only after it. `SYS_MEMORY_COPY` is given one page
/// and two slots no `CSpace` holds. The last number, `SYS_SYSTEM_SLEEP`, is
/// given an operand of 0, which it checks before its slot lookup.
/// `SYS_IPC_REPLY` is left out because a reply with a bound caller completes
/// that caller's call; `SYS_THREAD_YIELD` returns 0 and `SYS_SYSTEM_INFO` has
/// its own test.
pub fn hot_and_neighbouring_cold_numbers_reach_their_handlers(_ctx: &TestContext) -> TestResult
{
    let invalid = SyscallError::InvalidCapability as i64;
    if SYS_SYSTEM_SLEEP + 1 != SYSCALL_NR_BOUND
    {
        return Err("SYS_SYSTEM_SLEEP is no longer the last syscall: update this test");
    }
    for (nr, a0, a1) in [
        // Hot.
        (SYS_IPC_CALL, NO_SLOT, 0),
        (SYS_IPC_RECV, NO_SLOT, 0),
        (SYS_NOTIFICATION_SEND, NO_SLOT, 1),
        (SYS_NOTIFICATION_WAIT, NO_SLOT, 0),
        (SYS_EVENT_POST, NO_SLOT, 0),
        (SYS_EVENT_RECV, NO_SLOT, 0),
        (SYS_WAIT_SET_WAIT, NO_SLOT, 0),
        (SYS_IPC_REPLY_RECV, NO_SLOT, 0),
        // Cold.
        (SYS_THREAD_START, NO_SLOT, 0),
        (SYS_WAIT_SET_REMOVE, NO_SLOT, NO_SLOT),
        (SYS_IRQ_ACK, NO_SLOT, 0),
        (SYS_KERNEL_LOG_BIND, NO_SLOT, 0),
        (SYS_THREAD_SET_RUN_LIMIT, NO_SLOT, NO_SLOT),
        (SYS_SYSTEM_SLEEP, NO_SLOT, 0),
    ]
    {
        if call(nr, a0, a1, 0) != invalid
        {
            crate::log_u64("unit::dispatch: syscall number: ", nr);
            return Err("a syscall on slots no CSpace holds did not return InvalidCapability");
        }
    }
    if cap_create_endpoint(NO_SLOT) != Err(invalid)
    {
        return Err("SYS_CAP_CREATE on a slot no CSpace holds did not return InvalidCapability");
    }
    // SAFETY: a write of one page from USER_VA_FLOOR, a page-aligned source
    // in the user range, to a slot no CSpace holds: the call fails at its
    // capability lookup, before it reads the source or writes a page
    // (raw_syscall4's contract).
    if unsafe { raw_syscall4(SYS_MEMORY_WRITE, NO_SLOT, 0, 1, USER_VA_FLOOR) } != invalid
    {
        return Err("SYS_MEMORY_WRITE on a slot no CSpace holds did not return InvalidCapability");
    }
    // SAFETY: a copy of one page between slots no CSpace holds fails at its
    // first capability lookup, before it writes a page (memory_copy's
    // contract).
    if unsafe { memory_copy(NO_SLOT, 0, 1, NO_SLOT, 0) } != Err(invalid)
    {
        return Err("SYS_MEMORY_COPY on slots no CSpace holds did not return InvalidCapability");
    }
    if call(SYS_THREAD_YIELD, 0, 0, 0) != 0
    {
        return Err("SYS_THREAD_YIELD did not return 0");
    }
    Ok(())
}

/// `SYS_SYSTEM_INFO(KernelVersion)` returns the kernel version, a value no
/// other handler returns for these arguments.
pub fn number_reaches_its_own_handler(_ctx: &TestContext) -> TestResult
{
    let got = call(SYS_SYSTEM_INFO, SystemInfoType::KernelVersion as u64, 0, 0);
    if got.cast_unsigned() != KERNEL_VERSION
    {
        return Err("SYS_SYSTEM_INFO(KernelVersion) did not return KERNEL_VERSION");
    }
    Ok(())
}

/// Numbers below `SYSCALL_NR_BOUND` that name no syscall
/// (core/kernel/docs/syscalls.md § Dispatch), each beside or between numbers
/// that do.
const VACANT: [u64; 20] = [
    9, 11, 12, 13, 20, 23, 24, 41, 42, 45, 48, 49, 51, 52, 53, 57, 59, 68, 70, 80,
];

/// Every vacant number returns `UnknownSyscall`.
pub fn vacant_numbers_are_unknown(_ctx: &TestContext) -> TestResult
{
    for nr in VACANT
    {
        if call(nr, 0, 0, 0) != SyscallError::UnknownSyscall as i64
        {
            crate::log_u64("unit::dispatch: vacant number: ", nr);
            return Err("a vacant syscall number did not return UnknownSyscall");
        }
    }
    Ok(())
}

/// Every number at or past `SYSCALL_NR_BOUND` returns `UnknownSyscall`: the
/// bound itself, the number after it, a number whose low 32 bits are
/// `SYS_THREAD_YIELD`, the sign bit alone, and `u64::MAX`.
pub fn numbers_past_the_bound_are_unknown(_ctx: &TestContext) -> TestResult
{
    let unknown = SyscallError::UnknownSyscall as i64;
    for nr in [
        SYSCALL_NR_BOUND,
        SYSCALL_NR_BOUND + 1,
        (1 << 32) | SYS_THREAD_YIELD,
        1 << 63,
        u64::MAX,
    ]
    {
        if call(nr, 0, 0, 0) != unknown
        {
            crate::log_u64("unit::dispatch: number past the bound: ", nr);
            return Err("a number at or past SYSCALL_NR_BOUND did not return UnknownSyscall");
        }
    }
    Ok(())
}
