// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/thread_util.rs

//! Thread-control helpers shared across phase modules.

use crate::arch::current::{REGS_SIZE, SYSCALL_ARG0_OFFSET, SYSCALL_NR_OFFSET};

/// Whether `thread` is parked in the syscall `nr` with the first argument
/// `arg0` ([`parked_syscall`]).
///
/// A thread of a demand-paged process can be blocked on a fault at any of its
/// own instructions, and an upcall that suspends it
/// ([`Suspended`](crate::suspend::Suspended)) then waits for the fault to
/// resolve (docs/fault-handling.md § Asynchronous Upcalls) and cancels no
/// syscall. A phase that must cancel a syscall suspends the thread once this
/// reads it parked in that syscall, and keeps anything that could wake it from
/// doing so between the look and the upcall.
pub fn parked_in_syscall(thread: u64, nr: u64, arg0: u64) -> bool
{
    parked_syscall(thread) == Some((nr, arg0))
}

/// The number and the first argument of the syscall `thread` is parked in, as
/// `SYS_THREAD_READ_REGS` reads it: blocked in that syscall, whose frame still
/// holds the syscall number and the argument it entered with
/// (core/kernel/docs/syscalls.md § `SYS_THREAD_READ_REGS`). `None` for a
/// thread that runs, or is blocked on a fault.
///
/// Panics when the read fails other than with `InvalidState`, which a thread
/// that runs, or is between its states, returns.
pub fn parked_syscall(thread: u64) -> Option<(u64, u64)>
{
    let mut regs = [0u8; REGS_SIZE];
    let held = match syscall::thread_read_regs(thread, 0, &mut regs)
    {
        Ok(read) => read.held,
        Err(e) if e == syscall_abi::SyscallError::InvalidState as i64 => return None,
        Err(e) => panic!("reading a thread's registers failed ({e})"),
    };
    let word = |offset: usize| {
        regs.get(offset..offset.saturating_add(8))
            .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
            .map(u64::from_ne_bytes)
    };
    if held != syscall_abi::THREAD_REGS_SYSCALL
    {
        return None;
    }
    word(SYSCALL_NR_OFFSET).zip(word(SYSCALL_ARG0_OFFSET))
}
