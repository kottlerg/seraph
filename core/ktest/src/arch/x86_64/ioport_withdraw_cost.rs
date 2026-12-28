// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/arch/x86_64/ioport_withdraw_cost.rs

//! Tier 1 (x86-64): withdrawing one `IoPort` binding from a thread costs no
//! more for the width of the bindings the thread keeps.
//!
//! The withdrawal rebuilds each bound thread's I/O permission bitmap from the
//! bindings it keeps, in one visit of the registry walk, under the walk's lock
//! and the thread's `sched_lock`, with interrupts masked; the walk charges
//! every such visit alike, so [`THREADS`] of them share one masked batch
//! (core/kernel/docs/capability-internals.md § `IoPort` Bindings). The case
//! binds [`THREADS`] threads through as many copies of ktest's wide `IoPort`
//! cap as a thread's table records, each copy an object of its own over the
//! wide cap's whole range (docs/capability-model.md § `IoPort`), and times
//! the delete of one copy, after which each thread keeps every other binding,
//! against the delete of a copy bound to [`THREADS`] threads that keep none.
//! Both deletes walk the same registry and make the same number of rebuilds,
//! so the first must cost at most [`COST_FACTOR`] times the second: a rebuild
//! whose work grows with the ports of the kept bindings, up to 65,536 each,
//! holds interrupts masked for milliseconds.

use syscall::{cap_create_cspace, cap_create_thread, cap_delete, cap_derive, ioport_bind};
use syscall_abi::{IOPORT_BINDING_TABLE_PAGES, RIGHTS_ALL, SyscallError};

use crate::unit::locked_windows::on_the_first_list;
use crate::unit::teardown_windows::Owned;
use crate::{TestContext, TestResult};

/// Threads of each kind: the visits that act on a thread one batch of the
/// registry walk makes (`REGISTRY_BATCH_COST`, 64, over `VISIT_ACTED_COST`, 8,
/// in `core/kernel/src/sched/thread_registry.rs`). The full threads are created
/// last, on the CPU whose list the walk takes first
/// ([`on_the_first_list`]), so the walk, which takes a list from its newest
/// thread, rebuilds all of them in its first batch.
const THREADS: usize = 8;

/// Most copies the case binds: above the kernel's `MAX_IOPORT_BINDINGS` (252
/// on x86-64), past which a bind returns `QuotaExceeded`.
const MAX_COPIES: usize = 256;

/// Deletes of each kind the case times; the shortest of each is compared, so
/// a host that holds the guest's vCPU off during one delete does not decide
/// the case.
const ROUNDS: usize = 5;

/// Most a delete that leaves its threads every other binding may cost, as a
/// multiple of a delete that leaves its threads none.
const COST_FACTOR: u64 = 8;

/// Pool pages of the `CSpace` that funds every thread's binding table, and a
/// slot page.
const FUNDER_PAGES: u64 = 2 * THREADS as u64 * IOPORT_BINDING_TABLE_PAGES + 1;

/// The cycle counter of the CPU the case runs on, read as `bench::Counters`
/// reads it.
fn cycles() -> u64
{
    ::bench::Counters::open().read().cycles
}

/// Microseconds since the kernel's timer started.
fn elapsed_us() -> u64
{
    syscall::system_info(syscall_abi::SystemInfoType::ElapsedUs as u64).unwrap_or(0)
}

/// The cycles and the microseconds one `cap_delete` of `cap` takes.
fn timed_delete(cap: &mut Owned, what: &'static str) -> Result<(u64, u64), &'static str>
{
    let us0 = elapsed_us();
    let c0 = cycles();
    let deleted = cap_delete(cap.0);
    let c1 = cycles();
    let us1 = elapsed_us();
    deleted.map_err(|_| what)?;
    cap.take();
    Ok((c1.wrapping_sub(c0), us1.saturating_sub(us0)))
}

/// A copy of the wide cap bound to every thread of `threads`; `Err(None)`
/// when the first thread's table is full.
fn copy_bound_to(wide: u64, threads: &[Owned]) -> Result<Owned, Option<&'static str>>
{
    let copy = Owned(
        cap_derive(wide, RIGHTS_ALL)
            .map_err(|_| Some("hw::ioport_withdraw_cost: derive a copy failed"))?,
    );
    for thread in threads
    {
        match ioport_bind(thread.0, copy.0)
        {
            Ok(()) =>
            {}
            Err(e) if e == SyscallError::QuotaExceeded as i64 => return Err(None),
            Err(_) => return Err(Some("hw::ioport_withdraw_cost: bind a copy failed")),
        }
    }
    Ok(copy)
}

/// `THREADS` threads funded by `funder`.
fn threads(ctx: &TestContext, funder: &Owned) -> Result<[Owned; THREADS], &'static str>
{
    let mut threads = [const { Owned(0) }; THREADS];
    for thread in &mut threads
    {
        thread.0 = cap_create_thread(ctx.memory_base, ctx.aspace_cap, funder.0, 0, 0, 0)
            .map_err(|_| "hw::ioport_withdraw_cost: create a thread failed")?;
    }
    Ok(threads)
}

/// A delete that leaves its threads every other binding costs at most
/// [`COST_FACTOR`] times one that leaves its threads none.
pub fn withdraw_cost_ignores_kept_widths(ctx: &TestContext) -> TestResult
{
    let Some(wide) = super::io_port_cap()
    else
    {
        crate::log("hw::ioport_withdraw_cost SKIP (no IoPort cap)");
        return Ok(());
    };
    // The copies' handles live in this frame and the threads in
    // `compare_deletes`'s, so neither frame holds both.
    let mut copies = [const { Owned(0) }; MAX_COPIES];
    compare_deletes(ctx, wide, &mut copies)
}

/// Bind `THREADS` threads through copies of `wide` kept in `copies` until a
/// thread's table is full, and compare the two kinds of delete.
fn compare_deletes(ctx: &TestContext, wide: u64, copies: &mut [Owned]) -> TestResult
{
    let funder = Owned(
        cap_create_cspace(ctx.memory_base, FUNDER_PAGES)
            .map_err(|_| "hw::ioport_withdraw_cost: create the funding CSpace failed")?,
    );
    let (empty, full) = on_the_first_list(ctx, || {
        let empty = threads(ctx, &funder)?;
        Ok((empty, threads(ctx, &funder)?))
    })?;
    let mut bound = 0usize;
    for slot in copies.iter_mut()
    {
        match copy_bound_to(wide, &full)
        {
            Ok(copy) => *slot = copy,
            Err(None) => break,
            Err(Some(e)) => return Err(e),
        }
        bound = bound.saturating_add(1);
    }
    if bound < 2
    {
        return Err("hw::ioport_withdraw_cost: a thread recorded fewer than two bindings");
    }
    let mut kept_min = (u64::MAX, 0);
    let mut none_min = (u64::MAX, 0);
    for _ in 0..ROUNDS
    {
        let first = copies
            .first_mut()
            .ok_or("hw::ioport_withdraw_cost: no copy")?;
        let kept = timed_delete(
            first,
            "hw::ioport_withdraw_cost: delete a full thread's copy failed",
        )?;
        *first = copy_bound_to(wide, &full)
            .map_err(|e| e.unwrap_or("hw::ioport_withdraw_cost: the rebind was refused"))?;
        let mut lone = copy_bound_to(wide, &empty)
            .map_err(|e| e.unwrap_or("hw::ioport_withdraw_cost: the lone bind was refused"))?;
        let none = timed_delete(
            &mut lone,
            "hw::ioport_withdraw_cost: delete the lone copy failed",
        )?;
        kept_min = kept_min.min(kept);
        none_min = none_min.min(none);
    }
    crate::log_args(format_args!(
        "hw::ioport_withdraw_cost bindings={bound} threads={THREADS} kept_cycles={} \
         kept_us={} none_cycles={} none_us={}",
        kept_min.0, kept_min.1, none_min.0, none_min.1
    ));
    if kept_min.0 > none_min.0.saturating_mul(COST_FACTOR)
    {
        return Err(
            "hw::ioport_withdraw_cost: the delete's cost grew with the kept bindings' ports",
        );
    }
    Ok(())
}
