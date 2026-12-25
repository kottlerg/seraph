// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/arch/x86_64/configure_wrapped_stack.rs

//! Tier 1 (x86-64): `SYS_THREAD_WRITE_REGS` refuses a first stack pointer
//! outside the user half.
//!
//! `thread_configure` rounds the stack top it is given to the x86-64
//! `extern "C"` entry alignment (`(sp & !0xF) - 8`, `shared/syscall`), which
//! wraps into the kernel half for any `stack_top` below 16, and the kernel
//! checks the stack pointer of the register file it is handed
//! (`core/kernel/docs/syscalls.md` § `SYS_THREAD_WRITE_REGS`).

use syscall::thread_configure;
use syscall_abi::SyscallError;

use crate::{TestContext, TestResult};

/// A user-half stack top that the entry alignment wraps below zero.
const WRAPPING_STACK_TOP: u64 = 8;

pub fn run(ctx: &TestContext) -> TestResult
{
    let mut child = crate::spawn::new_child(ctx)
        .map_err(|_| "configure_wrapped_stack: spawn::new_child failed")?;
    let entry = run as *const () as u64;
    // SAFETY: the kernel refuses a stack pointer outside the user half (the
    // test's premise), so the thread is never configured.
    let result = unsafe { thread_configure(child.th, entry, WRAPPING_STACK_TOP, 0) };
    child.delete_thread().ok();
    child.delete_cspace().ok();
    if result != Err(SyscallError::InvalidArgument as i64)
    {
        return Err("configure_wrapped_stack: a stack that wraps on alignment was accepted");
    }
    Ok(())
}
