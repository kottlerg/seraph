// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/arch/x86_64/ioport_bound_threads.rs

//! Tier 1 (x86-64): one `IoPort` object binds at most four threads.
//!
//! The delete that frees the object withdraws every binding made through it, so
//! the number of threads it names bounds what the delete costs its caller
//! (core/kernel/docs/capability-internals.md § `IoPort` Bindings). A bind of a
//! fifth thread returns `QuotaExceeded`; a thread bound already binds again; and
//! a bound thread that ends gives its place to another.

use syscall::{cap_create_cspace, cap_create_thread, cap_delete, cap_derive, ioport_bind};
use syscall_abi::{IOPORT_BINDING_TABLE_PAGES, RIGHTS_ALL, SyscallError};

use crate::unit::teardown_windows::Owned;
use crate::{TestContext, TestResult};

/// Threads one object binds, the kernel's `MAX_BOUND_THREADS`.
const BOUND: usize = 4;

/// Pool pages of the `CSpace` that funds every thread's binding table, and a
/// slot page.
const FUNDER_PAGES: u64 = (BOUND as u64 + 1) * IOPORT_BINDING_TABLE_PAGES + 1;

/// A fifth thread is refused until one of the four ends.
pub fn a_fifth_is_refused(ctx: &TestContext) -> TestResult
{
    let Some(wide) = super::io_port_cap()
    else
    {
        crate::log("hw::ioport_bound_threads SKIP (no IoPort cap)");
        return Ok(());
    };
    let funder = Owned(
        cap_create_cspace(ctx.memory_base, FUNDER_PAGES)
            .map_err(|_| "hw::ioport_bound_threads: create the funding CSpace failed")?,
    );
    let object = Owned(
        cap_derive(wide, RIGHTS_ALL)
            .map_err(|_| "hw::ioport_bound_threads: derive the object failed")?,
    );
    let thread = || {
        cap_create_thread(ctx.memory_base, ctx.aspace_cap, funder.0, 0, 0, 0)
            .map(Owned)
            .map_err(|_| "hw::ioport_bound_threads: create a thread failed")
    };
    let mut bound = [const { Owned(0) }; BOUND];
    for slot in &mut bound
    {
        *slot = thread()?;
        ioport_bind(slot.0, object.0).map_err(|_| "hw::ioport_bound_threads: a bind failed")?;
    }
    let fifth = thread()?;
    if ioport_bind(fifth.0, object.0) != Err(SyscallError::QuotaExceeded as i64)
    {
        return Err("hw::ioport_bound_threads: a fifth thread was not refused");
    }
    for slot in &bound
    {
        ioport_bind(slot.0, object.0)
            .map_err(|_| "hw::ioport_bound_threads: a second bind of a bound thread failed")?;
    }
    let [first, ..] = &mut bound;
    cap_delete(first.0).map_err(|_| "hw::ioport_bound_threads: delete a bound thread failed")?;
    first.take();
    ioport_bind(fifth.0, object.0)
        .map_err(|_| "hw::ioport_bound_threads: the ended thread kept its place")
}
