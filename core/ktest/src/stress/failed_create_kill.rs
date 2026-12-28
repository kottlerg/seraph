// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/stress/failed_create_kill.rs

//! Stress: kill a thread while its `SYS_CAP_CREATE` of an address space or a
//! `CSpace` fails.
//!
//! ## The hazard
//!
//! The create builds the object before it takes a slot, so one into a full
//! `CSpace` tears a complete object down again. The teardown of an address
//! space or a `CSpace` stops the threads bound to it, and when the running
//! thread has itself been stopped meanwhile, by another CPU, it leaves the
//! object to the reaper (core/kernel/docs/capability-internals.md § Reaper).
//! The reaper takes an object that still has a reference for an endpoint whose
//! waiters it is to release, so the failed create must have dropped its own
//! reference first: otherwise the reaper reads the object's state as an
//! endpoint's, and takes a lock and walks queues that are neither.
//!
//! ## How this exercises it
//!
//! One `CSpace` with a single slot page is filled with copies of a Memory
//! capability. Each of [`ROUNDS`] rounds starts a child bound to it on CPU 1,
//! which loops one create that fails with `OutOfMemory`, and flags when it is
//! inside the call: the create of an address space in even rounds, that of a
//! `CSpace` in odd ones. The controller, on CPU 0, waits until the child has
//! been refused once, spins 0 to 255 iterations, and deletes the child's only
//! Thread capability. A child that is gone with its flag set died inside, or
//! just around, the call.
//!
//! A child makes one kind of create only, so which of the two a kill meets
//! follows from the round and not from how fast the CPUs run: a child that
//! alternated them would be inside the same one at every kill on a machine
//! where the kill always comes sooner than the call returns.
//!
//! Required: no create returned anything but `OutOfMemory`; the kill landed
//! inside each of the two calls in some round (the race armed); and once the
//! reaper has caught up, `memory_base` has every byte back. The kernel's debug
//! assertions (the reaper's on a referenced object that is no endpoint, and
//! those on a freed object's lock) are the tripwires.
//!
//! Needs **≥ 2 CPUs**.

use core::sync::atomic::{AtomicU32, Ordering};

use syscall::{
    cap_copy, cap_create_aspace, cap_create_cspace, cap_create_thread, cap_delete, cap_info,
    system_info, thread_exit, thread_set_affinity,
};
use syscall_abi::{CAP_INFO_MEMORY_AVAILABLE, RIGHTS_MEM_RETYPE, SyscallError, SystemInfoType};

use crate::tally::{BadTally, log_cell_u64};
use crate::{ChildStack, TestContext, TestResult, spawn};

/// This cell's log name.
const CELL: &str = "stress::failed_create_kill";

/// Children killed.
const ROUNDS: u32 = 64;

/// CPUs needed: one each for the controller and the child.
const MIN_CPUS: u64 = 2;

/// The participants' CPUs.
const CONTROLLER_CPU: u32 = 0;
const CHILD_CPU: u32 = 1;

/// Stress stack index of the child.
const CHILD_STACK: usize = 0;

/// Pages of the children's `CSpace`: its wrapper and one slot page.
const CSPACE_PAGES: u64 = 2;

/// Copies tried to fill that `CSpace`, above what one slot page holds.
const FILL_LIMIT: u32 = 128;

/// Pages of the objects the child tries to create, the least each type takes.
const NEW_ASPACE_PAGES: u64 = 2;
const NEW_CSPACE_PAGES: u64 = 1;

/// Bound on the wait for a child's first refusal, in microseconds, before
/// [`crate::scaled_bound`].
const START_WAIT_US: u64 = 2_000_000;

/// Polls for `memory_base` to have every byte back, before
/// [`crate::scaled_polls`].
const MEMORY_POLLS: u32 = 2000;

/// The calls, as flagged in [`IN_CALL`]; `NONE` is no call.
const NONE: u32 = 0;
const ASPACE: u32 = 1;
const CSPACE: u32 = 2;

/// The call the child is inside, or `NONE`.
static IN_CALL: AtomicU32 = AtomicU32::new(NONE);
/// Creates the round's child has seen fail.
static REFUSED: AtomicU32 = AtomicU32::new(0);
/// Results other than `OutOfMemory` (with the last such result word).
static BAD: BadTally = BadTally::new();

pub fn run(ctx: &TestContext) -> TestResult
{
    let cpus = system_info(SystemInfoType::CpuCount as u64)
        .map_err(|_| "stress::failed_create_kill: system_info(CpuCount) failed")?;
    if cpus < MIN_CPUS
    {
        crate::log("stress::failed_create_kill SKIP (need 2+ CPUs)");
        return Ok(());
    }
    let before = cap_info(ctx.memory_base, CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "stress::failed_create_kill: cap_info(memory_base) failed")?;
    thread_set_affinity(ctx.thread_cap, CONTROLLER_CPU)
        .map_err(|_| "stress::failed_create_kill: pin controller failed")?;
    let result = rounds(ctx);
    let restore = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "stress::failed_create_kill: restore controller affinity failed");
    result?;
    restore?;
    spawn::wait_memory_baseline(ctx.memory_base, before, crate::scaled_polls(MEMORY_POLLS))
        .map_err(|_| "stress::failed_create_kill: memory_base did not get every byte back")
}

/// Fill the children's `CSpace`, run the rounds, and check their tallies.
fn rounds(ctx: &TestContext) -> TestResult
{
    BAD.reset();
    let cs = cap_create_cspace(ctx.memory_base, CSPACE_PAGES)
        .map_err(|_| "stress::failed_create_kill: cap_create_cspace failed")?;
    let mut aspace_kills = 0u32;
    let mut cspace_kills = 0u32;
    let ran = fill(ctx, cs).and_then(|memory| {
        (0..ROUNDS).try_for_each(|n| {
            match round(ctx, cs, memory, n)?
            {
                ASPACE => aspace_kills = aspace_kills.saturating_add(1),
                CSPACE => cspace_kills = cspace_kills.saturating_add(1),
                _ => (),
            }
            Ok(())
        })
    });
    let deleted = cap_delete(cs);
    log_cell_u64(
        CELL,
        " kills inside an aspace create=",
        u64::from(aspace_kills),
    );
    log_cell_u64(
        CELL,
        " kills inside a cspace create=",
        u64::from(cspace_kills),
    );
    ran?;
    deleted.map_err(|_| "stress::failed_create_kill: cap_delete cspace failed")?;
    BAD.check(
        CELL,
        "stress::failed_create_kill: a create into a full CSpace did not return OutOfMemory",
    )?;
    if aspace_kills == 0
    {
        return Err("stress::failed_create_kill: no kill landed inside an aspace create");
    }
    if cspace_kills == 0
    {
        return Err("stress::failed_create_kill: no kill landed inside a cspace create");
    }
    Ok(())
}

/// Fill `cs` with copies of `memory_base` that carry `RETYPE`, and return the
/// first, the one the children retype from.
fn fill(ctx: &TestContext, cs: u64) -> Result<u64, &'static str>
{
    let copy = || cap_copy(ctx.memory_base, cs, RIGHTS_MEM_RETYPE);
    let memory = copy().map_err(|_| "stress::failed_create_kill: cap_copy memory failed")?;
    for _ in 0..FILL_LIMIT
    {
        match copy()
        {
            Ok(_) => (),
            Err(e) if e == SyscallError::OutOfMemory as i64 => return Ok(memory),
            Err(_) => return Err("stress::failed_create_kill: a fill copy failed"),
        }
    }
    Err("stress::failed_create_kill: the CSpace never filled")
}

/// One round: start a child in `cs` that loops the create of round `n`, wait
/// for its first refusal, and delete it. Returns the call the child was flagged
/// inside when it died.
fn round(ctx: &TestContext, cs: u64, memory: u64, n: u32) -> Result<u32, &'static str>
{
    let entry = if n.is_multiple_of(2)
    {
        aspace_child
    }
    else
    {
        cspace_child
    };
    IN_CALL.store(NONE, Ordering::Release);
    REFUSED.store(0, Ordering::Release);
    let th = cap_create_thread(ctx.memory_base, ctx.aspace_cap, cs, 0, 0, 0)
        .map_err(|_| "stress::failed_create_kill: create child failed")?;
    // The rounds share `cs`, which `rounds` deletes.
    let mut child = spawn::SpawnedChild { th, cs: 0 };
    // SAFETY: `STRESS_STACKS` is a static array of stacks, reached only through `addr_of!`.
    let stack =
        unsafe { ChildStack::top_at(core::ptr::addr_of!(super::STRESS_STACKS), CHILD_STACK) }?;
    // SAFETY: the stack is this test's own `ChildStack`, on which no other
    // live thread runs (`ChildStack`'s rule): stress tests run one at a time,
    // and the round before deleted its child.
    unsafe { spawn::configure_and_start_pinned(&child, entry, stack, memory, CHILD_CPU) }
        .map_err(|_| "stress::failed_create_kill: start child failed")?;
    super::require_within(
        crate::scaled_bound(START_WAIT_US),
        "stress::failed_create_kill: the child's creates never returned",
        || REFUSED.load(Ordering::Acquire) != 0,
    )?;
    // 0 to 255 spins (a multiplicative hash of the round), so the kill lands
    // at varying points of the child's call.
    for _ in 0..(n.wrapping_mul(2_654_435_761) >> 24)
    {
        core::hint::spin_loop();
    }
    child
        .delete_thread()
        .map_err(|_| "stress::failed_create_kill: cap_delete child failed")?;
    // The delete returned with the child off its CPU for good, so the flag no
    // longer changes.
    Ok(IN_CALL.load(Ordering::Acquire))
}

/// Child of an even round: create an address space out of the Memory capability
/// `memory`, over and over, until killed.
extern "C" fn aspace_child(memory: u64) -> !
{
    loop
    {
        refused(ASPACE, || cap_create_aspace(memory, NEW_ASPACE_PAGES));
    }
}

/// Child of an odd round: create a `CSpace` out of the Memory capability
/// `memory`, over and over, until killed.
extern "C" fn cspace_child(memory: u64) -> !
{
    loop
    {
        refused(CSPACE, || cap_create_cspace(memory, NEW_CSPACE_PAGES));
    }
}

/// Make `create`, flagged as `call`, and count its refusal. Any result but
/// `OutOfMemory` is recorded as bad and ends the child.
fn refused(call: u32, create: impl FnOnce() -> Result<u64, i64>)
{
    IN_CALL.store(call, Ordering::Release);
    let result = create();
    IN_CALL.store(NONE, Ordering::Release);
    let bad = match result
    {
        Err(e) if e == SyscallError::OutOfMemory as i64 => false,
        Err(e) =>
        {
            BAD.record_error(e);
            true
        }
        Ok(cap) =>
        {
            BAD.record(cap);
            true
        }
    };
    REFUSED.fetch_add(1, Ordering::AcqRel);
    if bad
    {
        thread_exit()
    }
}
