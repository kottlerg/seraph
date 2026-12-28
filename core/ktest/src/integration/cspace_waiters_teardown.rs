// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/cspace_waiters_teardown.rs

//! Integration: a `CSpace` that holds the last capabilities to several wait sets
//! and to event queues of more than a page tears each down from its beginning
//! (core/kernel/docs/capability-internals.md § Teardown).
//!
//! The walks of a teardown (the members of a wait set, the storage of a queue)
//! each go on from a place that one word holds for all of them, so a walk that is
//! done must leave it at 0. The objects come off the teardown's stack in the
//! reverse order of their slots, so the slots alternate them: a wait set with
//! members is torn down after another one, and a queue after a wait set. A walk
//! that began at the place the wait set before it left would keep the first
//! members attached to a freed set, or clear the queue's header with its storage.
//!
//! Pass: the delete of the `CSpace` succeeds, all its memory is back when it
//! returns, and every notification that was a member of one of the sets can be
//! added to another, which a set refuses for a source that is still a member.

use syscall::{
    cap_create_cspace, cap_create_notification, cap_delete, cap_info, cap_move, event_queue_create,
    wait_set_add, wait_set_create,
};
use syscall_abi::CAP_INFO_MEMORY_AVAILABLE;

use crate::unit::teardown_windows::Owned;
use crate::{TestContext, TestResult};

/// Members of each wait set, which fill it.
const MEMBERS: u32 = 8;
/// Wait sets in the `CSpace`.
const SETS: usize = 3;
/// The notifications: a member each.
const SOURCES: usize = SETS * MEMBERS as usize;
/// Entries of each event queue: 32 KiB of storage.
const QUEUE_ENTRIES: u32 = 2048;

/// Available bytes of the Memory capability `memory`.
fn available(memory: u64) -> Result<u64, &'static str>
{
    cap_info(memory, CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "integration::cspace_waiters_teardown: cap_info(MEMORY_AVAILABLE) failed")
}

/// Move `cap` into `cspace`, which then holds the last capability to its object.
fn give(mut cap: Owned, cspace: &Owned) -> TestResult
{
    cap_move(cap.0, cspace.0)
        .map_err(|_| "integration::cspace_waiters_teardown: cap_move into the CSpace failed")?;
    cap.take();
    Ok(())
}

/// A new wait set with a member for each of `sources`.
fn full_set(memory: u64, sources: &[Owned]) -> Result<Owned, &'static str>
{
    let set = wait_set_create(memory, MEMBERS)
        .map(Owned)
        .map_err(|_| "integration::cspace_waiters_teardown: wait_set_create failed")?;
    for source in sources
    {
        wait_set_add(set.0, source.0, 1)
            .map_err(|_| "integration::cspace_waiters_teardown: wait_set_add failed")?;
    }
    Ok(set)
}

pub fn run(ctx: &TestContext) -> TestResult
{
    let memory = ctx.memory_base;
    let mut sources = [const { Owned(0) }; SOURCES];
    for source in &mut sources
    {
        source.0 = cap_create_notification(memory)
            .map_err(|_| "integration::cspace_waiters_teardown: create a notification failed")?;
    }
    let baseline = available(memory)?;

    let mut cspace = cap_create_cspace(memory, 8)
        .map(Owned)
        .map_err(|_| "integration::cspace_waiters_teardown: cap_create_cspace failed")?;
    // Slots, first to last: a set and a queue in turn, and a set beside the last.
    for (nr, members) in sources.chunks(MEMBERS as usize).enumerate()
    {
        give(full_set(memory, members)?, &cspace)?;
        if nr < SETS.saturating_sub(2) || nr == SETS.saturating_sub(1)
        {
            continue;
        }
        let queue = event_queue_create(memory, QUEUE_ENTRIES)
            .map(Owned)
            .map_err(|_| "integration::cspace_waiters_teardown: event_queue_create failed")?;
        give(queue, &cspace)?;
    }

    cap_delete(cspace.0)
        .map_err(|_| "integration::cspace_waiters_teardown: delete of the CSpace failed")?;
    cspace.take();
    if available(memory)? != baseline
    {
        return Err("integration::cspace_waiters_teardown: memory is not back at the return");
    }
    for members in sources.chunks(MEMBERS as usize)
    {
        // The set goes first at the end of each turn, its members living on.
        full_set(memory, members)?;
    }
    Ok(())
}
