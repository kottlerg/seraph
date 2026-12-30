// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/unit/revoke_calls.rs

//! What one call of `SYS_CAP_REVOKE` frees, and what a derive pays while a
//! revoke has not ended.
//!
//! A call frees at most [`BATCH`] capabilities and answers `Interrupted` until
//! nothing is left below its capability. Between two calls the holders of what
//! is left can derive, and each derive takes two capabilities out of an
//! unfinished revoke's tree for the one it adds
//! (core/kernel/docs/capability-internals.md § Unfinished Revokes). The cases
//! count calls and slots, which do not depend on the host. `crate::icount`
//! judges that neither a call nor a derive costs with the size of the tree.

use syscall::{
    cap_create_notification, cap_delete, cap_derive, cap_revoke, cap_revoke_all, notification_send,
    thread_set_affinity, thread_sleep,
};
use syscall_abi::{RIGHTS_ALL, SyscallError};

use super::cap_batches::Children;
use super::teardown_windows::Owned;
use crate::icount::{cycles, grew};
use crate::{TestContext, TestResult};

/// Capabilities one call frees, the kernel's `MAX_REVOKE_EDITS`.
const BATCH: u32 = 256;
/// Children that take three calls.
const CHILDREN: u32 = 600;
/// Children of the large tree of [`rounds`].
const MANY: u32 = 16_384;
/// Unfinished revokes of one `CSpace` that a derive pays towards, the kernel's
/// `UNFINISHED_ROOTS`.
const LISTED_ROOTS: usize = 16;
/// The CPU [`rounds`] is pinned to, whose cycle counter it reads.
const CASE_CPU: u32 = 0;
/// Bound on the wait for the reaper to free what derives buried, in 1 ms polls.
const REAPER_POLLS: u32 = 5000;

/// The kernel's answer while a revoke has more to do.
const MORE: Result<(), i64> = Err(SyscallError::Interrupted as i64);

/// A fresh notification in ktest's own `CSpace`.
fn notification(ctx: &TestContext) -> Result<Owned, &'static str>
{
    cap_create_notification(ctx.memory_base)
        .map(Owned)
        .map_err(|_| "revoke_calls: cap_create_notification failed")
}

/// A capability derived from `from`.
fn derived(from: &Owned) -> Result<Owned, &'static str>
{
    cap_derive(from.0, RIGHTS_ALL)
        .map(Owned)
        .map_err(|_| "revoke_calls: cap_derive failed")
}

/// Each call frees [`BATCH`] capabilities and answers `Interrupted`, and the
/// last one frees the rest and answers 0. Between two calls the capability
/// under revoke serves a derive as any other does, and what that derive made
/// and buried is gone at the end too.
pub fn frees_one_batch(ctx: &TestContext) -> TestResult
{
    let root = notification(ctx)?;
    let children = Children::of(ctx, root.0, CHILDREN)?;
    for left in [CHILDREN - BATCH, CHILDREN - 2 * BATCH]
    {
        if cap_revoke(root.0) != MORE
        {
            return Err("revoke_calls: a call of a large revoke did not answer Interrupted");
        }
        if children.held()? != u64::from(left)
        {
            crate::log_u64("revoke_calls children left=", children.held()?);
            return Err("revoke_calls: a call did not free one batch");
        }
    }
    let late = derived(&root)?;
    if cap_revoke(root.0).is_err()
    {
        return Err("revoke_calls: the call that freed the rest did not end the revoke");
    }
    if !children.all_gone()?
    {
        return Err("revoke_calls: a child outlived the revoke");
    }
    if notification_send(late.0, 1).is_ok()
    {
        return Err("revoke_calls: a capability derived between two calls outlived the revoke");
    }
    notification_send(root.0, 1).map_err(|_| "revoke_calls: the revoke took its own capability")
}

/// Derives alone shrink the tree of a revoke whose caller stays away: each adds
/// one capability to it and takes two out, which the reaper then frees. The
/// revoke's next call finds less than a batch and ends it.
pub fn derives_pay(ctx: &TestContext) -> TestResult
{
    const DERIVES: u32 = CHILDREN - BATCH - 10;

    let root = notification(ctx)?;
    let children = Children::of(ctx, root.0, CHILDREN)?;
    if cap_revoke(root.0) != MORE
    {
        return Err("revoke_calls: the first call did not answer Interrupted");
    }
    let own = syscall::cap_info(ctx.cspace_cap, syscall_abi::CAP_INFO_CSPACE_USED)
        .map_err(|_| "revoke_calls: cap_info(CSPACE_USED) failed")?;
    for _ in 0..DERIVES
    {
        // Its handle is not kept: the revoke, or a later derive, frees it.
        cap_derive(root.0, RIGHTS_ALL)
            .map_err(|_| "revoke_calls: a derive during a revoke failed")?;
    }
    let left = u64::from(CHILDREN - BATCH - DERIVES);
    let mut held = 0;
    for _ in 0..crate::scaled_polls(REAPER_POLLS)
    {
        let used = syscall::cap_info(ctx.cspace_cap, syscall_abi::CAP_INFO_CSPACE_USED)
            .map_err(|_| "revoke_calls: cap_info(CSPACE_USED) failed")?;
        held = children.held()?.saturating_add(used.saturating_sub(own));
        if held <= left
        {
            break;
        }
        thread_sleep(1).map_err(|_| "revoke_calls: thread_sleep failed")?;
    }
    if held != left
    {
        crate::log_u64("revoke_calls capabilities left=", held);
        return Err("revoke_calls: the derives did not take two capabilities out for each added");
    }
    if cap_revoke(root.0).is_err()
    {
        return Err("revoke_calls: the call after the derives did not end the revoke");
    }
    if children.all_gone()?
    {
        Ok(())
    }
    else
    {
        Err("revoke_calls: a child outlived the revoke")
    }
}

/// More unfinished revokes of one `CSpace` than derives pay towards: each call
/// frees its batch, and each revoke ends with its second call.
pub fn more_roots_than_listed(ctx: &TestContext) -> TestResult
{
    let mut roots = [const { None }; LISTED_ROOTS + 1];
    // Every tree stands before the first call: a copy made after it would pay.
    for slot in &mut roots
    {
        let root = notification(ctx)?;
        let children = Children::of(ctx, root.0, BATCH + 1)?;
        *slot = Some((root, children));
    }
    for (root, _) in roots.iter().flatten()
    {
        if cap_revoke(root.0) != MORE
        {
            return Err("revoke_calls: a first call did not answer Interrupted");
        }
    }
    // The last first: it is the one with no entry.
    for (root, children) in roots.iter().rev().flatten()
    {
        if cap_revoke(root.0).is_err() || !children.all_gone()?
        {
            return Err("revoke_calls: a second call did not end its revoke");
        }
    }
    Ok(())
}

/// The delete of a capability whose revoke has not ended is an ordinary delete:
/// what is left below it goes to its parent, whose revoke frees it.
pub fn root_deleted_midway(ctx: &TestContext) -> TestResult
{
    let parent = notification(ctx)?;
    let mut root = derived(&parent)?;
    let children = Children::of(ctx, root.0, CHILDREN)?;
    if cap_revoke(root.0) != MORE
    {
        return Err("revoke_calls: the first call did not answer Interrupted");
    }
    cap_delete(root.0).map_err(|_| "revoke_calls: delete a capability under revoke failed")?;
    root.take();
    cap_revoke_all(parent.0).map_err(|_| "revoke_calls: revoke the parent failed")?;
    if children.all_gone()?
    {
        Ok(())
    }
    else
    {
        Err("revoke_calls: a child left the reach of its root's parent")
    }
}

/// The least cost of each step, in cycles of the case's CPU.
#[derive(Clone, Copy)]
struct Costs
{
    /// A derive while no revoke is unfinished.
    free_derive: u64,
    /// The first call of the revoke, which frees a whole batch.
    call: u64,
    /// A derive while that revoke is unfinished.
    paying_derive: u64,
}

/// `count` rounds with a tree one call does not empty, then with one of
/// [`MANY`]. `Err` when a call failed; else the verdict on the least costs.
/// Neither a call nor a derive costs with the size of the tree.
pub fn rounds(ctx: &TestContext, count: u32) -> Result<TestResult, &'static str>
{
    thread_set_affinity(ctx.thread_cap, CASE_CPU).map_err(|_| "revoke_calls: pin failed")?;
    let result =
        least_costs(ctx, CHILDREN, count).and_then(|few| Ok((few, least_costs(ctx, MANY, count)?)));
    let restored = thread_set_affinity(ctx.thread_cap, u32::MAX)
        .map_err(|_| "revoke_calls: restore affinity failed");
    let (few, many) = result?;
    restored?;
    if grew(few.call, many.call)
    {
        return Ok(Err("revoke_calls: a call paid for the size of the tree"));
    }
    if grew(few.paying_derive, many.paying_derive)
    {
        return Ok(Err("revoke_calls: a derive paid for the size of the tree"));
    }
    Ok(Ok(()))
}

/// The least costs of `count` rounds with `children` children, logged.
fn least_costs(ctx: &TestContext, children: u32, count: u32) -> Result<Costs, &'static str>
{
    let mut least = Costs {
        free_derive: u64::MAX,
        call: u64::MAX,
        paying_derive: u64::MAX,
    };
    for _ in 0..count
    {
        let costs = round(ctx, children)?;
        least = Costs {
            free_derive: least.free_derive.min(costs.free_derive),
            call: least.call.min(costs.call),
            paying_derive: least.paying_derive.min(costs.paying_derive),
        };
    }
    crate::log_args(format_args!(
        "revoke_calls children={children} derive={} call={} paying_derive={} (cycles)",
        least.free_derive, least.call, least.paying_derive
    ));
    Ok(least)
}

/// One round: a derive, a call of the revoke of `children` children, a derive
/// from another capability, and the rest of the revoke.
fn round(ctx: &TestContext, children: u32) -> Result<Costs, &'static str>
{
    let bystander = notification(ctx)?;
    let root = notification(ctx)?;
    let children = Children::of(ctx, root.0, children)?;
    let timed_derive = || {
        let before = cycles();
        let made = cap_derive(bystander.0, RIGHTS_ALL);
        let took = cycles().wrapping_sub(before);
        made.map(|cap| (Owned(cap), took))
            .map_err(|_| "revoke_calls: cap_derive failed")
    };
    let (_first, free_derive) = timed_derive()?;
    let before = cycles();
    let answer = cap_revoke(root.0);
    let call = cycles().wrapping_sub(before);
    if answer != MORE
    {
        return Err("revoke_calls: the first call did not answer Interrupted");
    }
    let (_second, paying_derive) = timed_derive()?;
    cap_revoke_all(root.0).map_err(|_| "revoke_calls: cap_revoke_all failed")?;
    if !children.all_gone()?
    {
        return Err("revoke_calls: a child outlived the revoke");
    }
    Ok(Costs {
        free_derive,
        call,
        paying_derive,
    })
}
