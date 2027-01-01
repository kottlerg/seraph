// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/unit/wait_set_capacity.rs

//! What a wait on a wait set costs when no member is ready, which is the wait
//! that parks.
//!
//! A server sizes its set for the most members it may ever have and waits on it
//! once per request, so the wait must not cost with the set's capacity
//! (core/kernel/docs/ipc-internals.md § Wait Path, Wait Set). `crate::icount`
//! judges that it does not. The wait here is a try-once, which looks for a ready
//! member as one that parks does and returns instead of parking.

use syscall::{
    cap_create_notification, thread_set_affinity, wait_set_add, wait_set_create, wait_set_try_wait,
};
use syscall_abi::{SyscallError, WAIT_SET_MAX_MEMBERS};

use super::teardown_windows::Owned;
use crate::icount::{cycles, grew};
use crate::{TestContext, TestResult};

/// Capacity of the small set.
const FEW: u32 = 4;
/// Capacity of the large set, the most a set can have.
const MANY: u32 = WAIT_SET_MAX_MEMBERS;
/// The CPU [`rounds`] is pinned to, whose cycle counter it reads.
const CASE_CPU: u32 = 0;

/// `count` rounds with a set of [`FEW`] member slots, then with one of
/// [`MANY`], each with one member, which is not ready. `Err` when a call failed;
/// else the verdict on the least costs: a wait that finds no member ready does
/// not cost with the set's capacity.
pub fn rounds(ctx: &TestContext, count: u32) -> Result<TestResult, &'static str>
{
    thread_set_affinity(ctx.thread_cap, CASE_CPU).map_err(|_| "wait_set_capacity: pin failed")?;
    let result =
        least_cost(ctx, FEW, count).and_then(|few| Ok((few, least_cost(ctx, MANY, count)?)));
    let restored = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "wait_set_capacity: restore affinity failed");
    let (few, many) = result?;
    restored?;
    if grew(few, many)
    {
        return Ok(Err("wait_set_capacity: a wait paid for the set's capacity"));
    }
    Ok(Ok(()))
}

/// The least cost of `count` waits on one set of `capacity` member slots, in
/// cycles of the case's CPU, logged.
fn least_cost(ctx: &TestContext, capacity: u32, count: u32) -> Result<u64, &'static str>
{
    let set = wait_set_create(ctx.memory_base, capacity)
        .map(Owned)
        .map_err(|_| "wait_set_capacity: wait_set_create failed")?;
    let member = cap_create_notification(ctx.memory_base)
        .map(Owned)
        .map_err(|_| "wait_set_capacity: cap_create_notification failed")?;
    wait_set_add(set.0, member.0, 1).map_err(|_| "wait_set_capacity: wait_set_add failed")?;
    let mut least = u64::MAX;
    for _ in 0..count
    {
        let before = cycles();
        let answer = wait_set_try_wait(set.0);
        let took = cycles().wrapping_sub(before);
        if answer != Err(SyscallError::WouldBlock as i64)
        {
            return Err("wait_set_capacity: a wait with no member ready did not answer WouldBlock");
        }
        least = least.min(took);
    }
    crate::log_args(format_args!(
        "wait_set_capacity capacity={capacity} wait={least} (cycles)"
    ));
    Ok(least)
}
