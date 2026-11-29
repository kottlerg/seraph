// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fixtures/program-modes/src/pipefault.rs

//! Piped-stdio fault fixture for the pipe death-bridge regression test.
//!
//! Writes a known prefix to stdout, flushes, then deliberately faults
//! before reaching `_start`'s `close_all` path. This reproduces the
//! abnormal-exit case where the pipe ring's `closed` flag is never set
//! by the child's `Pipe::Drop`, so the parent must observe EOF via the
//! spawner-side death bridge instead.
//!
//! Driven by `services/svctest`'s `pipe_fault_eof` phase, which spawns
//! this mode with `Stdio::piped()`, drains stdout, and asserts the
//! prefix arrived followed by EOF (no hang) plus a fault `exit_reason`.

use std::io::Write;

use syscall_abi::{PAGE_SIZE, USER_VA_FLOOR};

/// The address the fixture stores to: the top page under the floor of the
/// user range, which no address space maps (`USER_VA_FLOOR`,
/// docs/memory-model.md § Userspace Layout). It is not null and is aligned,
/// so the store is one the language defines and its only effect is the page
/// fault.
const UNMAPPED: u64 = USER_VA_FLOOR - PAGE_SIZE;

pub fn main()
{
    let mut out = std::io::stdout();
    let _ = out.write_all(b"prefix\n");
    let _ = out.flush();
    // SAFETY: deliberate fault. `UNMAPPED` is non-null, aligned for a byte,
    // and lies in no Rust allocation; the page holding it is never mapped, so
    // the volatile store, which the compiler keeps, takes a store page fault
    // and the process dies inside `main` with its pipes still open, the
    // abnormal-exit path the bridge is tested against.
    unsafe { core::ptr::write_volatile(UNMAPPED as *mut u8, 0xAB) };
}
