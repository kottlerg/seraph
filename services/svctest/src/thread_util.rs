// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/thread_util.rs

//! Thread-control helpers shared across phase modules.

use crate::arch::current::{REGS_SIZE, SYSCALL_ARG0_OFFSET, SYSCALL_NR_OFFSET};

/// Whether `thread` is parked in the syscall `nr` with the first argument
/// `arg0`, as `SYS_THREAD_READ_REGS` reads it: blocked in that syscall, whose
/// frame still holds the syscall number and the argument it entered with
/// (core/kernel/docs/syscalls.md § `SYS_THREAD_READ_REGS`). A thread that
/// runs, or is blocked on a fault, reads otherwise.
///
/// A stop of a thread blocked on a fault, before its handler replies, kills it
/// when it is next started (docs/fault-handling.md § Delivery, Resume, and
/// Kill), and a thread of a demand-paged process can be blocked on a fault at
/// any of its own instructions. A phase that stops a thread and starts it
/// again stops it once this reads it parked, in a syscall whose stop cancels
/// that syscall alone, and keeps anything that could wake it from doing so
/// between the look and the stop.
///
/// Panics when the read fails other than with `InvalidState`, which a thread
/// that runs, or is between its states, returns.
pub fn parked_in_syscall(thread: u64, nr: u64, arg0: u64) -> bool
{
    let mut regs = [0u8; REGS_SIZE];
    let held = match syscall::thread_read_regs(thread, &mut regs)
    {
        Ok((_, held)) => held,
        Err(e) if e == syscall_abi::SyscallError::InvalidState as i64 => return false,
        Err(e) => panic!("reading a thread's registers failed ({e})"),
    };
    let word = |offset: usize| {
        regs.get(offset..offset.saturating_add(8))
            .and_then(|bytes| <[u8; 8]>::try_from(bytes).ok())
            .map(u64::from_ne_bytes)
    };
    held == syscall_abi::THREAD_REGS_SYSCALL
        && word(SYSCALL_NR_OFFSET) == Some(nr)
        && word(SYSCALL_ARG0_OFFSET) == Some(arg0)
}
