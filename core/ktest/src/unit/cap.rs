// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/unit/cap.rs

//! Tier 1 tests for capability syscalls.
//!
//! Covers: `SYS_CAP_CREATE` (with the anchor of an endpoint or a notification)
//! and `SYS_CAP_CREATE_THREAD`, `SYS_CAP_DERIVE` (within one `CSpace`, into
//! another, and with a badge; `unit::hw` and `unit::thread` cover its ranges),
//! `SYS_CAP_MOVE`, `SYS_ENDPOINT_BADGE`, `SYS_ENDPOINT_IDENTIFY`,
//! `SYS_CAP_REVOKE`, `SYS_CAP_DELETE`, `CSpace` teardown (batched drain,
//! bound-thread stop), and the bounds of handle resolution itself.
//!
//! Each function tests one syscall or one distinct behaviour. Tests clean up
//! caps they create where convenient, but leaks are acceptable — ktest exits
//! after all tests finish.

use syscall::{
    cap_bind_death, cap_copy, cap_create_aspace, cap_create_cspace, cap_create_endpoint,
    cap_create_notification, cap_delete, cap_derive, cap_derive_badge, cap_info, cap_move,
    cap_revoke_all, endpoint_badge, endpoint_identify, event_queue_create, event_try_recv,
    notification_send, notification_wait, pool_donate,
};
use syscall_abi::{CSPACE_IPC_RECV_RESERVE, SyscallError};

use crate::{ChildStack, TestContext, TestResult};

static mut TEARDOWN_BATCH_STACK: ChildStack = ChildStack::ZERO;
static mut STOP_BLOCKED_STACK: ChildStack = ChildStack::ZERO;
static mut STOP_SPINNING_STACK: ChildStack = ChildStack::ZERO;

/// The two handles each two-handle child of this module receives, one word
/// apiece: a handle fills the child's whole argument word, so the pair goes
/// by address (`spawn::ArgBlock`). One entry per child entry point; each
/// test runs one such child at a time and reaps it before returning.
static TEARDOWN_BATCH_ARGS: crate::spawn::ArgBlock<(u64, u64), 1> =
    crate::spawn::ArgBlock::new((0, 0));
static STOP_BLOCKED_ARGS: crate::spawn::ArgBlock<(u64, u64), 1> =
    crate::spawn::ArgBlock::new((0, 0));
static SELF_DELETE_ARGS: crate::spawn::ArgBlock<(u64, u64), 1> =
    crate::spawn::ArgBlock::new((0, 0));

// Notification NOTIFY (send) right, from syscall_abi (abi/syscall).
const RIGHTS_NOTIFY: u64 = syscall_abi::RIGHTS_NTF_NOTIFY;

// ── SYS_CAP_CREATE: notification ─────────────────────────────────────────────

/// `cap_create_notification` returns a usable slot.
pub fn create_notification(ctx: &TestContext) -> TestResult
{
    let slot =
        cap_create_notification(ctx.memory_base).map_err(|_| "cap_create_notification failed")?;
    cap_delete(slot).map_err(|_| "cap_delete after create_notification failed")?;
    Ok(())
}

// ── SYS_CAP_CREATE: endpoint ─────────────────────────────────────────────────

/// `cap_create_endpoint` returns a usable slot.
pub fn create_endpoint(ctx: &TestContext) -> TestResult
{
    let slot = cap_create_endpoint(ctx.memory_base).map_err(|_| "cap_create_endpoint failed")?;
    cap_delete(slot).map_err(|_| "cap_delete after create_endpoint failed")?;
    Ok(())
}

// ── SYS_CAP_CREATE beneath an anchor ─────────────────────────────────────────

/// The rights a capability carries, from `CAP_INFO_TAG_RIGHTS`.
fn rights_of(cap: u64) -> Result<u64, i64>
{
    cap_info(cap, syscall_abi::CAP_INFO_TAG_RIGHTS).map(|v| v & u64::from(u32::MAX))
}

/// What a create debits and fills: ktest's Memory capability's available
/// bytes and its own `CSpace`'s populated slots.
fn create_footprint(ctx: &TestContext) -> Result<(u64, u64), &'static str>
{
    let available = cap_info(ctx.memory_base, syscall_abi::CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "cap_info(MEMORY_AVAILABLE) failed")?;
    let used = cap_info(ctx.cspace_cap, syscall_abi::CAP_INFO_CSPACE_USED)
        .map_err(|_| "cap_info(CSPACE_USED) failed")?;
    Ok((available, used))
}

const RIGHTS_EP_CREATED: u64 = syscall_abi::RIGHTS_EP_SEND
    | syscall_abi::RIGHTS_EP_RECEIVE
    | syscall_abi::RIGHTS_EP_GRANT
    | syscall_abi::RIGHTS_EP_IDENTIFY;
const RIGHTS_NTF_CREATED: u64 = syscall_abi::RIGHTS_NTF_NOTIFY | syscall_abi::RIGHTS_NTF_WAIT;

/// An anchored endpoint and notification carry their full creation rights and
/// are linked under the anchor: the revoke of the anchor's parent frees both,
/// their copies in another `CSpace`, and their bytes, while a create with no
/// anchor (arg1 = 0, as `cap_create_endpoint` passes) makes a root the revoke
/// leaves alone, with the same rights as before.
pub fn anchored_create_links_under_anchor(ctx: &TestContext) -> TestResult
{
    let root = cap_create_endpoint(ctx.memory_base).map_err(|_| "anchored: create root failed")?;
    let anchor = cap_derive(root, syscall::RIGHTS_ALL).map_err(|_| "anchored: derive failed")?;
    let plain =
        cap_create_endpoint(ctx.memory_base).map_err(|_| "anchored: create plain failed")?;
    let other = cap_create_cspace(ctx.memory_base, 4).map_err(|_| "anchored: cspace failed")?;
    let other_used = cap_info(other, syscall_abi::CAP_INFO_CSPACE_USED)
        .map_err(|_| "anchored: cap_info(other used) failed")?;
    let (available, _) = create_footprint(ctx)?;

    let ep = syscall::cap_create_endpoint_anchored(ctx.memory_base, anchor)
        .map_err(|_| "anchored: anchored endpoint create failed")?;
    let ntf = syscall::cap_create_notification_anchored(ctx.memory_base, anchor)
        .map_err(|_| "anchored: anchored notification create failed")?;
    if rights_of(ep) != Ok(RIGHTS_EP_CREATED)
        || rights_of(plain) != Ok(RIGHTS_EP_CREATED)
        || rights_of(ntf) != Ok(RIGHTS_NTF_CREATED)
    {
        return Err("anchored: a created capability lacks its creation rights");
    }
    cap_copy(ep, other, syscall::RIGHTS_ALL).map_err(|_| "anchored: copy ep failed")?;
    cap_copy(ntf, other, syscall::RIGHTS_ALL).map_err(|_| "anchored: copy ntf failed")?;
    if cap_info(other, syscall_abi::CAP_INFO_CSPACE_USED) != Ok(other_used.saturating_add(2))
    {
        return Err("anchored: the copies did not land in the other CSpace");
    }

    cap_revoke_all(root).map_err(|_| "anchored: revoke root failed")?;

    let gone = SyscallError::InvalidCapability as i64;
    if rights_of(anchor) != Err(gone) || rights_of(ep) != Err(gone) || rights_of(ntf) != Err(gone)
    {
        return Err("anchored: the anchor's parent's revoke left an anchored capability");
    }
    if cap_info(other, syscall_abi::CAP_INFO_CSPACE_USED) != Ok(other_used)
    {
        return Err("anchored: the revoke left a copy in the other CSpace");
    }
    if create_footprint(ctx)?.0 != available
    {
        return Err("anchored: the revoke did not free the anchored objects' bytes");
    }
    if rights_of(plain) != Ok(RIGHTS_EP_CREATED)
    {
        return Err("anchored: the revoke reached a create with arg1 = 0");
    }
    cap_delete(plain).map_err(|_| "anchored: delete plain failed")?;
    cap_delete(other).map_err(|_| "anchored: delete other CSpace failed")?;
    cap_delete(root).map_err(|_| "anchored: delete root failed")?;
    Ok(())
}

/// An anchor a derive refuses as its source (a stale handle) is refused the
/// same way, and an anchor that is not an Endpoint (a notification) is refused
/// too, by both creates, each leaving no object, no slot and no debit behind.
/// So is a null anchor, by the wrappers, since the kernel reads 0 as none.
pub fn anchored_create_refusals_leave_nothing(ctx: &TestContext) -> TestResult
{
    let stale =
        cap_create_endpoint(ctx.memory_base).map_err(|_| "anchored: create stale failed")?;
    cap_delete(stale).map_err(|_| "anchored: delete stale failed")?;
    let ntf_anchor =
        cap_create_notification(ctx.memory_base).map_err(|_| "anchored: create ntf failed")?;
    let invalid = SyscallError::InvalidCapability as i64;
    if cap_derive(stale, syscall::RIGHTS_ALL) != Err(invalid)
    {
        return Err("anchored: a derive from the stale handle was not refused");
    }

    let before = create_footprint(ctx)?;
    for anchor in [stale, ntf_anchor, 0]
    {
        if syscall::cap_create_endpoint_anchored(ctx.memory_base, anchor) != Err(invalid)
            || syscall::cap_create_notification_anchored(ctx.memory_base, anchor) != Err(invalid)
        {
            return Err("anchored: a stale, non-Endpoint or null anchor was not refused");
        }
    }
    if create_footprint(ctx)? != before
    {
        return Err("anchored: a refused create left a debit or a slot behind");
    }
    cap_delete(ntf_anchor).map_err(|_| "anchored: delete ntf failed")?;
    Ok(())
}

// ── SYS_CAP_CREATE: arguments a type does not take ───────────────────────────

/// A create refuses with `InvalidArgument`, leaving no object, no slot and no
/// debit, each argument its type does not take: an anchor for an event queue, a
/// wait set, an address space or a `CSpace`, whose teardown a revoke of the
/// anchor would pay for
/// (core/kernel/docs/capability-internals.md § Anchored Creation); a size for an
/// endpoint or a notification; observers for any type but an event queue. A
/// type the call does not create is refused the same way.
pub fn create_untaken_argument_err(ctx: &TestContext) -> TestResult
{
    use syscall_abi::{
        CAP_TAG_ADDRESS_SPACE, CAP_TAG_CSPACE, CAP_TAG_ENDPOINT, CAP_TAG_EVENT_QUEUE,
        CAP_TAG_MEMORY, CAP_TAG_NOTIFICATION, CAP_TAG_WAIT_SET,
    };
    /// `CapTag::Thread`, a type `SYS_CAP_CREATE_THREAD` creates.
    const CAP_TAG_THREAD: u8 = 8;
    let anchor =
        cap_create_endpoint(ctx.memory_base).map_err(|_| "untaken: create anchor failed")?;
    let [
        endpoint,
        notification,
        queue,
        wait_set,
        aspace,
        cspace,
        memory,
        thread,
    ] = [
        CAP_TAG_ENDPOINT,
        CAP_TAG_NOTIFICATION,
        CAP_TAG_EVENT_QUEUE,
        CAP_TAG_WAIT_SET,
        CAP_TAG_ADDRESS_SPACE,
        CAP_TAG_CSPACE,
        CAP_TAG_MEMORY,
        CAP_TAG_THREAD,
    ]
    .map(u64::from);
    // Object type, anchor, size and observers. Every size is one its type
    // takes, but for the types that take none.
    let cases = [
        [queue, anchor, 8, 0],
        [wait_set, anchor, 8, 0],
        [aspace, anchor, 4, 0],
        [cspace, anchor, 4, 0],
        [endpoint, 0, 1, 0],
        [notification, 0, 1, 0],
        [endpoint, 0, 0, 1],
        [notification, 0, 0, 1],
        [wait_set, 0, 8, 1],
        [aspace, 0, 4, 1],
        [cspace, 0, 4, 1],
        [memory, 0, 4, 0],
        [thread, 0, 4, 0],
        [endpoint | (1 << 32), 0, 0, 0],
        [u64::MAX, 0, 0, 0],
    ];
    let before = create_footprint(ctx)?;
    for [object_type, anchor, size, observers] in cases
    {
        // SAFETY: raw_syscall6's four conditions hold (`raw_syscall3`):
        // SYS_CAP_CREATE takes no pointer and uses no IPC buffer, and changes no
        // mapping and no thread; the memory it carves is mapped nowhere, and
        // it fills a fresh slot.
        let ret = unsafe {
            syscall::raw_syscall6(
                syscall_abi::SYS_CAP_CREATE,
                ctx.memory_base,
                object_type,
                anchor,
                size,
                observers,
                0,
            )
        };
        if ret != SyscallError::InvalidArgument as i64
        {
            crate::log_u64("cap::create_untaken_argument_err object_type=", object_type);
            return Err("untaken: an argument the type does not take was not refused");
        }
    }
    if create_footprint(ctx)? != before
    {
        return Err("untaken: a refused create left a debit or a slot behind");
    }
    cap_delete(anchor).map_err(|_| "untaken: delete anchor failed")
}

// ── SYS_CAP_CREATE: event queue ──────────────────────────────────────────────

/// `event_queue_create` returns a usable slot.
pub fn create_event_q(ctx: &TestContext) -> TestResult
{
    let slot = event_queue_create(ctx.memory_base, 8).map_err(|_| "event_queue_create failed")?;
    cap_delete(slot).map_err(|_| "cap_delete after create_event_q failed")?;
    Ok(())
}

// ── SYS_CAP_CREATE: CSpace ───────────────────────────────────────────────────

/// `cap_create_cspace` succeeds with a valid page count.
pub fn create_cspace(ctx: &TestContext) -> TestResult
{
    let slot = cap_create_cspace(ctx.memory_base, 4).map_err(|_| "cap_create_cspace failed")?;
    cap_delete(slot).map_err(|_| "cap_delete after create_cspace failed")?;
    Ok(())
}

// ── SYS_CAP_CREATE: address space ────────────────────────────────────────────

/// `cap_create_aspace` returns a usable slot.
pub fn create_aspace(ctx: &TestContext) -> TestResult
{
    let slot = cap_create_aspace(ctx.memory_base, 8).map_err(|_| "cap_create_aspace failed")?;
    cap_delete(slot).map_err(|_| "cap_delete after create_aspace failed")?;
    Ok(())
}

// ── SYS_CAP_CREATE_THREAD ────────────────────────────────────────────────────

/// `cap_create_thread` succeeds when given valid aspace and cspace caps.
pub fn create_thread(ctx: &TestContext) -> TestResult
{
    // Thread needs both an address space and a cspace to be bound to.
    // `spawn::new_child` mints a `CSpace` (`cap_create_cspace`) and a thread
    // (`cap_create_thread`) bound to that `CSpace` and to ktest's own address space.
    let mut child = crate::spawn::new_child(ctx).map_err(|_| "spawn::new_child failed")?;
    child
        .delete_thread()
        .map_err(|_| "cap_delete thread failed")?;
    child
        .delete_cspace()
        .map_err(|_| "cap_delete cspace failed")?;
    Ok(())
}

// ── SYS_CAP_CREATE: wait set ─────────────────────────────────────────────────

/// `wait_set_create` returns a usable slot.
pub fn create_wait_set(ctx: &TestContext) -> TestResult
{
    let slot = syscall::wait_set_create(ctx.memory_base, crate::WS_CAPACITY)
        .map_err(|_| "wait_set_create failed")?;
    cap_delete(slot).map_err(|_| "cap_delete after create_wait_set failed")?;
    Ok(())
}

// ── SYS_CAP_DERIVE to another CSpace ─────────────────────────────────────────

/// `cap_copy` places a copy of a cap into another `CSpace`.
///
/// The source stays usable after the copy (`notification_send` on it still
/// succeeds); the copy itself is not exercised, and deleting the destination
/// `CSpace` as cleanup drops it.
pub fn copy(ctx: &TestContext) -> TestResult
{
    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification for copy test failed")?;
    let dest_cs =
        cap_create_cspace(ctx.memory_base, 4).map_err(|_| "create_cspace for copy test failed")?;

    // Copy with all rights — `syscall::RIGHTS_ALL` passes through whatever rights the source has.
    cap_copy(sig, dest_cs, syscall::RIGHTS_ALL).map_err(|_| "cap_copy failed")?;

    // Source slot is still valid after a copy.
    notification_send(sig, 0x1).map_err(|_| "notification_send on source after cap_copy failed")?;

    cap_delete(sig).map_err(|_| "cap_delete sig after copy test failed")?;
    cap_delete(dest_cs).map_err(|_| "cap_delete dest_cs after copy test failed")?;
    Ok(())
}

// ── SYS_CAP_MOVE ─────────────────────────────────────────────────────────────

/// `cap_move` transfers a cap to another `CSpace` and nulls the source slot.
pub fn r#move(ctx: &TestContext) -> TestResult
{
    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification for move test failed")?;
    let dest_cs =
        cap_create_cspace(ctx.memory_base, 4).map_err(|_| "create_cspace for move test failed")?;

    // Move to dest_cs.
    cap_move(sig, dest_cs).map_err(|_| "cap_move failed")?;

    // Source slot must now be null — using it should fail.
    let err = notification_send(sig, 0x1);
    if err.is_ok()
    {
        return Err("source slot still usable after cap_move (expected null)");
    }

    cap_delete(dest_cs).map_err(|_| "cap_delete dest_cs after move test failed")?;
    Ok(())
}

// ── SYS_CAP_DERIVE ───────────────────────────────────────────────────────────

/// `cap_derive` produces an attenuated cap; the derived cap has at most the
/// rights of the source masked by `rights_mask`.
///
/// We create a notification with NOTIFY+WAIT rights, derive a copy with NOTIFY only,
/// then verify:
///  - The derived cap can send (has NOTIFY).
///  - The derived cap cannot wait (lacks WAIT) — kernel returns `InsufficientRights`.
pub fn derive_attenuation(ctx: &TestContext) -> TestResult
{
    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification for derive test failed")?;

    // Derive with NOTIFY right only (no WAIT).
    let derived = cap_derive(sig, RIGHTS_NOTIFY).map_err(|_| "cap_derive failed")?;

    // Derived cap can send.
    notification_send(derived, 0x1).map_err(|_| "notification_send on derived cap failed")?;

    // Derived cap cannot wait — InsufficientRights (-3).
    // The send above left bit 0x1 pending on the shared notification, but
    // `sys_notification_wait` checks the WAIT right before it reads pending
    // bits, so the call fails without blocking or consuming them.
    // The kernel should reject with InsufficientRights before blocking.
    let wait_err = syscall::notification_wait(derived);
    if wait_err != Err(SyscallError::InsufficientRights as i64)
    {
        // A different error, or a success, means rights enforcement is broken.
        return Err(
            "notification_wait on NOTIFY-only derived cap did not return InsufficientRights",
        );
    }

    cap_delete(derived).map_err(|_| "cap_delete derived cap failed")?;
    cap_delete(sig).map_err(|_| "cap_delete sig after derive test failed")?;
    Ok(())
}

// ── SYS_CAP_REVOKE ───────────────────────────────────────────────────────────

/// `cap_revoke` invalidates all descendants of a cap.
///
/// After revoking the parent, the derived cap must be unusable.
pub fn revoke_invalidates(ctx: &TestContext) -> TestResult
{
    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification for revoke test failed")?;
    let derived =
        cap_derive(sig, RIGHTS_NOTIFY).map_err(|_| "cap_derive for revoke test failed")?;

    // Revoke all descendants of sig (derived is now invalid).
    cap_revoke_all(sig).map_err(|_| "cap_revoke failed")?;

    // Derived cap must now fail.
    let err = notification_send(derived, 0x1);
    if err.is_ok()
    {
        return Err("derived cap still usable after cap_revoke");
    }

    cap_delete(sig).map_err(|_| "cap_delete sig after revoke test failed")?;
    Ok(())
}

/// Deleting an intermediate cap puts its children in its place under its
/// parent, so grandchildren stay usable after the delete and are still
/// revoked from the grandparent afterwards.
///
/// Probes at the head, middle, and tail of a list of 300 grandchildren cover
/// its ends, whose links the delete edits, and its inside; the `USED` count
/// returns to its baseline once the revoke has freed everything.
pub fn delete_intermediate_keeps_grandchildren_revocable(ctx: &TestContext) -> TestResult
{
    const GRANDCHILDREN: u32 = 300;

    let used_before = cap_info(ctx.cspace_cap, syscall_abi::CAP_INFO_CSPACE_USED)
        .map_err(|_| "delete_intermediate: cap_info(used before) failed")?;
    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "delete_intermediate: create_notification failed")?;

    // Everything below hangs off `sig`, so a failure anywhere is cleaned up
    // by revoking and deleting it — a leaked 300-cap tail would otherwise
    // skew every later USED baseline.
    let body = || -> TestResult {
        let mid =
            cap_derive(sig, RIGHTS_NOTIFY).map_err(|_| "delete_intermediate: derive mid failed")?;
        let mut probes: [Option<u64>; 3] = [None; 3];
        for i in 0..GRANDCHILDREN
        {
            let gc = cap_derive(mid, RIGHTS_NOTIFY)
                .map_err(|_| "delete_intermediate: derive grandchild failed")?;
            match i
            {
                0 => probes[0] = Some(gc),
                x if x == GRANDCHILDREN / 2 => probes[1] = Some(gc),
                x if x == GRANDCHILDREN - 1 => probes[2] = Some(gc),
                _ =>
                {}
            }
        }

        cap_delete(mid).map_err(|_| "delete_intermediate: cap_delete(mid) failed")?;
        for probe in probes.iter().flatten()
        {
            notification_send(*probe, 0x1).map_err(
                |_| "delete_intermediate: grandchild unusable after deleting its parent",
            )?;
        }

        cap_revoke_all(sig).map_err(|_| "delete_intermediate: cap_revoke_all(sig) failed")?;
        for probe in probes.iter().flatten()
        {
            if notification_send(*probe, 0x1).is_ok()
            {
                return Err("delete_intermediate: grandchild survived the grandparent's revoke");
            }
        }
        Ok(())
    };
    let result = body();
    if result.is_err()
    {
        cap_revoke_all(sig).ok();
    }
    cap_delete(sig).map_err(|_| "delete_intermediate: cap_delete(sig) failed")?;
    result?;

    let used_after = cap_info(ctx.cspace_cap, syscall_abi::CAP_INFO_CSPACE_USED)
        .map_err(|_| "delete_intermediate: cap_info(used after) failed")?;
    if used_after != used_before
    {
        return Err("delete_intermediate: USED did not return to baseline");
    }
    Ok(())
}

/// `cap_revoke` clears subtrees larger than one revoke batch — wide, deep,
/// and bushy shapes — and the freed slots return to the `CSpace`.
///
/// The revokes here run to their end (`cap_revoke_all`), each over more than one
/// call; what one call frees is `unit::revoke_calls`'s to check. Each of
/// the three shapes exceeds one batch (`MAX_REVOKE_EDITS`;
/// core/kernel/docs/capability-internals.md § Revocation Algorithm): a 600-child fan-out, a 300-deep
/// derive chain, and a bushy 4×100 two-level tree whose second level
/// straddles the batch boundary. Probes cover head, middle, and tail
/// positions of the child lists. Three consecutive cycles on one root
/// verify the tree and the free slots stay healthy across batched revokes.
pub fn revoke_large_subtree(ctx: &TestContext) -> TestResult
{
    const WIDE_CHILDREN: usize = 600;
    const DEEP_CHAIN: usize = 300;
    const BUSHY_CHILDREN: usize = 4;
    const BUSHY_GRANDCHILDREN: usize = 100;

    let used0 = cap_info(ctx.cspace_cap, syscall_abi::CAP_INFO_CSPACE_USED)
        .map_err(|_| "cap_info(USED) baseline failed")?;

    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification for revoke_large_subtree failed")?;

    // Cycle 1: wide fan-out — 600 direct children of the root.
    // Probes: head, middle, and tail of the child list.
    let mut probes: [Option<u64>; 3] = [None; 3];
    for i in 0..WIDE_CHILDREN
    {
        let child = cap_derive(sig, RIGHTS_NOTIFY).map_err(|_| "cap_derive (wide) failed")?;
        if i == 0
        {
            probes[0] = Some(child);
        }
        else if i == WIDE_CHILDREN / 2
        {
            probes[1] = Some(child);
        }
        else if i == WIDE_CHILDREN - 1
        {
            probes[2] = Some(child);
        }
    }
    for probe in probes.iter().flatten()
    {
        notification_send(*probe, 0x1).map_err(|_| "wide probe unusable before revoke")?;
    }
    cap_revoke_all(sig).map_err(|_| "cap_revoke (wide) failed")?;
    for probe in probes.iter().flatten()
    {
        if notification_send(*probe, 0x1).is_ok()
        {
            return Err("derived cap still usable after wide batched revoke");
        }
    }

    // Cycle 2: deep chain — derive-of-derive to 300 levels under the root.
    let mut cur = sig;
    let mut mid = None;
    for i in 0..DEEP_CHAIN
    {
        cur = cap_derive(cur, RIGHTS_NOTIFY).map_err(|_| "cap_derive (deep) failed")?;
        if i == DEEP_CHAIN / 2
        {
            mid = Some(cur);
        }
    }
    let mid = mid.ok_or("deep chain built no midpoint")?;
    cap_revoke_all(sig).map_err(|_| "cap_revoke (deep) failed")?;
    if notification_send(mid, 0x1).is_ok() || notification_send(cur, 0x1).is_ok()
    {
        return Err("derived cap still usable after deep batched revoke");
    }

    // Cycle 3: bushy — 4 children × 100 grandchildren (404 nodes), so the
    // batch boundary lands mid-way through the grandchild population.
    let mut bushy_probe = None;
    for c in 0..BUSHY_CHILDREN
    {
        let child = cap_derive(sig, RIGHTS_NOTIFY).map_err(|_| "cap_derive (bushy) failed")?;
        for g in 0..BUSHY_GRANDCHILDREN
        {
            let grandchild = cap_derive(child, RIGHTS_NOTIFY)
                .map_err(|_| "cap_derive (bushy grandchild) failed")?;
            if c == BUSHY_CHILDREN / 2 && g == BUSHY_GRANDCHILDREN / 2
            {
                bushy_probe = Some(grandchild);
            }
        }
    }
    let bushy_probe = bushy_probe.ok_or("bushy tree built no probe")?;
    cap_revoke_all(sig).map_err(|_| "cap_revoke (bushy) failed")?;
    if notification_send(bushy_probe, 0x1).is_ok()
    {
        return Err("grandchild cap still usable after bushy batched revoke");
    }

    // Only the root remains; deleting it restores the slot-count baseline.
    let used_before_delete = cap_info(ctx.cspace_cap, syscall_abi::CAP_INFO_CSPACE_USED)
        .map_err(|_| "cap_info(USED) after revokes failed")?;
    if Some(used_before_delete) != used0.checked_add(1)
    {
        return Err("slot count not restored after batched revokes");
    }
    cap_delete(sig).map_err(|_| "cap_delete root after revoke_large_subtree failed")?;
    let used_end = cap_info(ctx.cspace_cap, syscall_abi::CAP_INFO_CSPACE_USED)
        .map_err(|_| "cap_info(USED) final failed")?;
    if used_end != used0
    {
        return Err("slot count not at baseline after root delete");
    }
    Ok(())
}

/// `cap_move` relocates a cap with a long child list
/// (core/kernel/docs/capability-internals.md § Move), and every child follows: a child
/// deleted afterwards hands its own child to the moved slot, and a revoke on the moved
/// slot clears them all.
///
/// The destination is ktest's own `CSpace`, so the moved handle can be
/// exercised, revoked, and deleted from here.
pub fn move_large_subtree(ctx: &TestContext) -> TestResult
{
    const CHILDREN: usize = 600;

    let used0 = cap_info(ctx.cspace_cap, syscall_abi::CAP_INFO_CSPACE_USED)
        .map_err(|_| "cap_info(USED) baseline failed")?;

    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification for move_large_subtree failed")?;
    let mut probes: [Option<u64>; 3] = [None; 3];
    let mut grandchild = None;
    for i in 0..CHILDREN
    {
        let child = cap_derive(sig, RIGHTS_NOTIFY).map_err(|_| "cap_derive (move) failed")?;
        if i == 0
        {
            probes[0] = Some(child);
        }
        else if i == CHILDREN / 2
        {
            probes[1] = Some(child);
            grandchild = Some(
                cap_derive(child, RIGHTS_NOTIFY)
                    .map_err(|_| "cap_derive (move grandchild) failed")?,
            );
        }
        else if i == CHILDREN - 1
        {
            probes[2] = Some(child);
        }
    }
    let [Some(head), Some(mid), Some(tail)] = probes
    else
    {
        return Err("move_large_subtree built no probes");
    };
    let grandchild = grandchild.ok_or("move_large_subtree built no grandchild")?;

    let moved = cap_move(sig, ctx.cspace_cap).map_err(|_| "cap_move failed")?;
    if notification_send(sig, 0x1).is_ok()
    {
        return Err("source slot still usable after cap_move");
    }
    notification_send(moved, 0x1).map_err(|_| "moved cap unusable")?;

    // The deleted probe's child takes its place in the moved slot's list.
    cap_delete(mid).map_err(|_| "cap_delete (mid probe) failed")?;
    notification_send(grandchild, 0x1).map_err(|_| "grandchild unusable before revoke")?;
    cap_revoke_all(moved).map_err(|_| "cap_revoke (moved) failed")?;
    for cap in [head, tail, grandchild]
    {
        if notification_send(cap, 0x1).is_ok()
        {
            return Err("descendant still usable after revoke of the moved slot");
        }
    }

    let used = cap_info(ctx.cspace_cap, syscall_abi::CAP_INFO_CSPACE_USED)
        .map_err(|_| "cap_info(USED) after revoke failed")?;
    if Some(used) != used0.checked_add(1)
    {
        return Err("slot count not restored after revoke of the moved slot");
    }
    cap_delete(moved).map_err(|_| "cap_delete (moved) failed")?;
    let used = cap_info(ctx.cspace_cap, syscall_abi::CAP_INFO_CSPACE_USED)
        .map_err(|_| "cap_info(USED) final failed")?;
    if used != used0
    {
        return Err("slot count not at baseline after deleting the moved slot");
    }
    Ok(())
}

/// A revoke reaches only what was derived from its root: a delete and a move
/// beside other children of one parent change no reach but their own.
///
/// `root` has three children, each with children of its own. With the middle
/// one deleted, a revoke of either neighbour leaves the deleted one's children
/// alone, which are `root`'s now. With the middle one moved, a revoke of the
/// moved slot takes its children and leaves the neighbours'. A revoke of
/// `root` then clears what is left.
pub fn revoke_spares_a_siblings_descendants(ctx: &TestContext) -> TestResult
{
    let used_before = cap_info(ctx.cspace_cap, syscall_abi::CAP_INFO_CSPACE_USED)
        .map_err(|_| "revoke_spares: cap_info(used before) failed")?;
    let root = cap_create_notification(ctx.memory_base)
        .map_err(|_| "revoke_spares: create_notification failed")?;

    // Everything below hangs off `root`, so its revoke cleans up a failure.
    let result = middle_child_deleted(root).and_then(|()| middle_child_moved(ctx, root));
    let cleared = cap_revoke_all(root).map_err(|_| "revoke_spares: cap_revoke_all(root) failed");
    cap_delete(root).map_err(|_| "revoke_spares: cap_delete(root) failed")?;
    result?;
    cleared?;

    let used_after = cap_info(ctx.cspace_cap, syscall_abi::CAP_INFO_CSPACE_USED)
        .map_err(|_| "revoke_spares: cap_info(used after) failed")?;
    if used_after != used_before
    {
        return Err("revoke_spares: USED did not return to baseline");
    }
    Ok(())
}

/// A child of `root` and the two capabilities derived from it.
struct Branch
{
    top: u64,
    below: [u64; 2],
}

impl Branch
{
    fn derive(root: u64) -> Result<Self, &'static str>
    {
        let derive =
            |from| cap_derive(from, RIGHTS_NOTIFY).map_err(|_| "revoke_spares: cap_derive failed");
        let top = derive(root)?;
        Ok(Self {
            top,
            below: [derive(top)?, derive(top)?],
        })
    }
}

/// Whether every one of `caps` can still be used.
fn all_usable(caps: &[u64]) -> bool
{
    caps.iter().all(|&cap| notification_send(cap, 0x1).is_ok())
}

/// Whether none of `caps` can be used any more.
fn none_usable(caps: &[u64]) -> bool
{
    caps.iter().all(|&cap| notification_send(cap, 0x1).is_err())
}

/// The first half of [`revoke_spares_a_siblings_descendants`].
fn middle_child_deleted(root: u64) -> TestResult
{
    let [left, middle, right] = [
        Branch::derive(root)?,
        Branch::derive(root)?,
        Branch::derive(root)?,
    ];
    cap_delete(middle.top).map_err(|_| "revoke_spares: cap_delete(middle) failed")?;
    for side in [&left, &right]
    {
        cap_revoke_all(side.top).map_err(|_| "revoke_spares: cap_revoke_all(neighbour) failed")?;
        if !none_usable(&side.below)
        {
            return Err("revoke_spares: a neighbour's child survived its revoke");
        }
        if !all_usable(&middle.below)
        {
            return Err("revoke_spares: a neighbour's revoke took a deleted capability's child");
        }
    }
    if !all_usable(&[left.top, right.top])
    {
        return Err("revoke_spares: a revoke took its own root");
    }
    cap_revoke_all(root).map_err(|_| "revoke_spares: cap_revoke_all(root) failed")?;
    if !none_usable(&middle.below) || !none_usable(&[left.top, right.top])
    {
        return Err("revoke_spares: a child of the root survived the root's revoke");
    }
    Ok(())
}

/// The second half of [`revoke_spares_a_siblings_descendants`].
fn middle_child_moved(ctx: &TestContext, root: u64) -> TestResult
{
    let [left, middle, right] = [
        Branch::derive(root)?,
        Branch::derive(root)?,
        Branch::derive(root)?,
    ];
    let moved = cap_move(middle.top, ctx.cspace_cap).map_err(|_| "revoke_spares: move failed")?;
    cap_revoke_all(moved).map_err(|_| "revoke_spares: cap_revoke_all(moved) failed")?;
    if !none_usable(&middle.below)
    {
        return Err("revoke_spares: a moved capability's child survived its revoke");
    }
    if !all_usable(&left.below) || !all_usable(&right.below)
    {
        return Err("revoke_spares: a moved capability's revoke took a neighbour's child");
    }
    cap_revoke_all(root).map_err(|_| "revoke_spares: cap_revoke_all(root) failed")?;
    if !none_usable(&[moved]) || !none_usable(&left.below) || !none_usable(&right.below)
    {
        return Err("revoke_spares: a descendant of the root survived the root's revoke");
    }
    Ok(())
}

// ── SYS_CAP_DERIVE to another CSpace, negative ────────────────────────────────

/// `cap_copy` using a non-`CSpace` cap as the destination `CSpace` must fail.
///
/// Passing a Notification cap where a `CSpace` cap is expected should be rejected
/// before any modification occurs.
pub fn copy_into_non_cspace_err(ctx: &TestContext) -> TestResult
{
    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification for non-cspace test failed")?;

    // sig is a Notification, not a CSpace — using it as dest_cs must fail.
    let err = cap_copy(sig, sig, syscall::RIGHTS_ALL);
    if err.is_ok()
    {
        return Err("cap_copy with non-CSpace dest_cs should fail");
    }

    cap_delete(sig).map_err(|_| "cap_delete sig after non-cspace test failed")?;
    Ok(())
}

// ── SYS_CAP_DELETE ───────────────────────────────────────────────────────────

/// `cap_delete` removes a cap from the `CSpace`; the slot becomes unusable.
pub fn delete(ctx: &TestContext) -> TestResult
{
    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification for delete test failed")?;

    // Verify it's usable before deletion.
    notification_send(sig, 0x1).map_err(|_| "notification_send before delete failed")?;

    cap_delete(sig).map_err(|_| "cap_delete failed")?;

    // After deletion the slot is null; notification_send must fail.
    let err = notification_send(sig, 0x1);
    if err.is_ok()
    {
        return Err("notification_send succeeded after cap_delete (slot not null)");
    }

    Ok(())
}

// ── SYS_CAP_DELETE (idempotent) ──────────────────────────────────────────────

/// `cap_delete` on an already-null slot returns Ok (idempotent).
pub fn delete_null_slot_ok(ctx: &TestContext) -> TestResult
{
    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification for delete_null_slot_ok failed")?;
    cap_delete(sig).map_err(|_| "first cap_delete failed")?;

    // Second delete on the now-null slot must succeed (no-op).
    cap_delete(sig).map_err(|_| "second cap_delete on null slot returned error")?;
    Ok(())
}

// ── Handle resolution bounds (CSpace::slot, syscall::pin_slot) ────────────────

/// Handles at the index-field and `CSpace`-region boundaries resolve nothing,
/// with or without generation bits; a wrong-type handle answers
/// `InvalidCapability` and an insufficient-rights one `InsufficientRights`;
/// and none of the refusals leaves a reference on the object, so the Memory
/// the objects were retyped from returns to its baseline once they are
/// deleted (core/kernel/docs/capability-internals.md § Speculative-Execution
/// Hardening).
pub fn lookup_bounds(ctx: &TestContext) -> TestResult
{
    use crate::cspace_geometry::{DIRECT_LEAVES, DOUBLE_BASE, SLOT_CEILING, TRIPLE_BASE};
    use syscall_abi::{
        CAP_GEN_MASK, CAP_INFO_MEMORY_AVAILABLE, CAP_INFO_TAG_RIGHTS, CSPACE_SLOTS_PER_PAGE,
        cap_handle_encode,
    };

    // The kernel's leaf layout (crate::cspace_geometry): the first slot of the
    // indirect, double-indirect and triple-indirect regions, and the
    // structural slot ceiling.
    const FIRST_INDIRECT: u64 = DIRECT_LEAVES * CSPACE_SLOTS_PER_PAGE;
    const FIRST_DOUBLE: u64 = DOUBLE_BASE * CSPACE_SLOTS_PER_PAGE;
    const FIRST_TRIPLE: u64 = TRIPLE_BASE * CSPACE_SLOTS_PER_PAGE;
    // A handle's slot index is its low 32 bits, so the probes past the ceiling
    // (`SLOT_CEILING + 1` the largest derived one) must fit them.
    const _: () = assert!(SLOT_CEILING < u32::MAX as u64 - 1);

    let invalid = SyscallError::InvalidCapability as i64;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the assert above keeps every value within u32"
    )]
    let (below_ceiling, past_ceiling) = (
        [
            1,
            (FIRST_INDIRECT - 1) as u32,
            FIRST_INDIRECT as u32,
            (FIRST_INDIRECT + 1) as u32,
            (FIRST_DOUBLE - 1) as u32,
            FIRST_DOUBLE as u32,
            (FIRST_TRIPLE - 1) as u32,
            FIRST_TRIPLE as u32,
            (SLOT_CEILING - 1) as u32,
        ],
        // The index field is the handle's low 32 bits, so `u32::MAX` is its top.
        [
            0,
            SLOT_CEILING as u32,
            (SLOT_CEILING + 1) as u32,
            u32::MAX - 1,
            u32::MAX,
        ],
    );
    for generation in [0u32, CAP_GEN_MASK]
    {
        for index in past_ceiling
        {
            let handle = cap_handle_encode(index, generation);
            if notification_send(handle, 0x1) != Err(invalid)
                || cap_info(handle, CAP_INFO_TAG_RIGHTS) != Err(invalid)
            {
                return Err("a handle at slot 0 or past the structural ceiling resolved");
            }
        }
        for index in below_ceiling
        {
            let handle = cap_handle_encode(index, generation);
            // A slot of ktest's own CSpace that is live at this handle is
            // not a boundary probe; every other must resolve nothing.
            if cap_info(handle, CAP_INFO_TAG_RIGHTS).is_ok()
            {
                continue;
            }
            if notification_send(handle, 0x1) != Err(invalid)
            {
                return Err("a handle to an unpopulated region boundary resolved");
            }
        }
    }

    let baseline = cap_info(ctx.memory_base, CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "cap_info(MEMORY_AVAILABLE) baseline failed")?;
    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification for lookup_bounds failed")?;
    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "create_endpoint for lookup_bounds failed")?;
    let weak = cap_derive(sig, 0).map_err(|_| "cap_derive(0) for lookup_bounds failed")?;
    let mut outcome = Ok(());
    for _ in 0..64
    {
        if notification_send(ep, 0x1) != Err(invalid)
        {
            outcome = Err("notification_send on an Endpoint handle was not InvalidCapability");
            break;
        }
        if notification_send(weak, 0x1) != Err(SyscallError::InsufficientRights as i64)
        {
            outcome = Err("notification_send without NOTIFY was not InsufficientRights");
            break;
        }
    }
    cap_delete(weak).map_err(|_| "cap_delete weak after lookup_bounds failed")?;
    cap_delete(ep).map_err(|_| "cap_delete ep after lookup_bounds failed")?;
    cap_delete(sig).map_err(|_| "cap_delete sig after lookup_bounds failed")?;
    outcome?;
    crate::spawn::wait_memory_baseline(ctx.memory_base, baseline, 100)
        .map_err(|_| "a refused lookup left a reference: Memory did not return to baseline")
}

// ── SYS_CAP_DERIVE (zero rights) ────────────────────────────────────────────

/// `cap_derive` with `rights_mask`=0 succeeds; the derived cap cannot perform
/// any operation.
pub fn derive_zero_rights(ctx: &TestContext) -> TestResult
{
    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification for derive_zero_rights failed")?;

    let derived = cap_derive(sig, 0).map_err(|_| "cap_derive(0) failed")?;

    // Derived cap with zero rights cannot send.
    let send_err = notification_send(derived, 0x1);
    if send_err.is_ok()
    {
        return Err("notification_send on zero-rights derived cap should fail");
    }

    // Derived cap with zero rights cannot wait.
    // Pre-set bits on the real notification so we test rights, not blocking.
    notification_send(sig, 0x1).map_err(|_| "notification_send on root failed")?;
    let wait_err = notification_wait(derived);
    if wait_err.is_ok()
    {
        return Err("notification_wait on zero-rights derived cap should fail");
    }

    // Drain the bits.
    notification_wait(sig).ok();
    cap_delete(derived).map_err(|_| "cap_delete derived failed")?;
    cap_delete(sig).map_err(|_| "cap_delete sig after derive_zero_rights failed")?;
    Ok(())
}

// ── SYS_CAP_DERIVE: a range where none is taken ──────────────────────────────

/// A range on a capability whose type has none, and an offset with no length,
/// are refused with `InvalidArgument` and fill no slot.
pub fn derive_untaken_range_err(ctx: &TestContext) -> TestResult
{
    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification for derive_untaken_range failed")?;
    let used = create_footprint(ctx)?.1;
    // Source, offset and length.
    let cases = [
        [sig, 0, 1],
        [ctx.memory_base, 0, syscall_abi::PAGE_SIZE],
        [ctx.cspace_cap, 0, 1],
        [sig, 1, 0],
        [ctx.sched_control_cap, 1, 0],
    ];
    for [source, offset, length] in cases
    {
        // SAFETY: raw_syscall6's four conditions hold (`raw_syscall3`):
        // SYS_CAP_DERIVE takes no pointer and uses no IPC buffer, changes no
        // mapping and no thread, and fills a fresh slot.
        let ret = unsafe {
            syscall::raw_syscall6(
                syscall_abi::SYS_CAP_DERIVE,
                source,
                syscall::RIGHTS_ALL,
                0,
                0,
                offset,
                length,
            )
        };
        if ret != SyscallError::InvalidArgument as i64
        {
            return Err("a range the source does not take was not refused");
        }
    }
    if create_footprint(ctx)?.1 != used
    {
        return Err("a refused derive left a slot behind");
    }
    cap_delete(sig).map_err(|_| "cap_delete sig after derive_untaken_range failed")
}

// ── SYS_CAP_REVOKE negative (null slot) ──────────────────────────────────────

/// `cap_revoke` on a null slot returns an error.
pub fn revoke_null_slot_err(ctx: &TestContext) -> TestResult
{
    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification for revoke_null_slot_err failed")?;
    cap_delete(sig).map_err(|_| "cap_delete failed")?;

    // Slot is now null; revoke must fail.
    let err = cap_revoke_all(sig);
    if err.is_ok()
    {
        return Err("cap_revoke on null slot should fail");
    }
    Ok(())
}

// ── SYS_CAP_CREATE: event queue, negative ────────────────────────────────────

/// `event_queue_create(0)` must return `InvalidArgument` (capacity bounds per
/// core/kernel/docs/syscalls.md § `SYS_CAP_CREATE`).
pub fn create_event_q_zero_capacity_err(ctx: &TestContext) -> TestResult
{
    let err = event_queue_create(ctx.memory_base, 0);
    if err != Err(SyscallError::InvalidArgument as i64)
    {
        return Err("event_queue_create(0) did not return InvalidArgument");
    }
    Ok(())
}

/// `event_queue_create(EVENT_QUEUE_MAX_CAPACITY + 1)`, and an observer count
/// past the same ceiling, must return `InvalidArgument` (see
/// core/kernel/docs/syscalls.md § `SYS_CAP_CREATE`).
pub fn create_event_q_over_max_err(ctx: &TestContext) -> TestResult
{
    let err = event_queue_create(ctx.memory_base, syscall_abi::EVENT_QUEUE_MAX_CAPACITY + 1);
    if err != Err(SyscallError::InvalidArgument as i64)
    {
        return Err("event_queue_create(MAX + 1) did not return InvalidArgument");
    }
    let err = syscall::event_queue_create_observed(
        ctx.memory_base,
        1,
        syscall_abi::EVENT_QUEUE_MAX_CAPACITY + 1,
    );
    if err != Err(SyscallError::InvalidArgument as i64)
    {
        return Err(
            "event_queue_create_observed(observers MAX + 1) did not return InvalidArgument",
        );
    }
    Ok(())
}

// ── SYS_CAP_DERIVE with a badge ─────────────────────────────────────────────

/// `cap_derive_badge` attaches a badge to a derived capability.
pub fn derive_badge(ctx: &TestContext) -> TestResult
{
    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "create_endpoint for derive_badge test failed")?;

    let badged =
        cap_derive_badge(ep, syscall::RIGHTS_ALL, 42).map_err(|_| "cap_derive_badge failed")?;

    // Deleting the badged cap confirms the derive produced a valid slot.
    cap_delete(badged).map_err(|_| "cap_delete badged cap failed")?;
    cap_delete(ep).map_err(|_| "cap_delete ep after derive_badge test failed")?;
    Ok(())
}

/// `cap_derive_badge` with badge=0 returns `InvalidArgument`.
pub fn derive_badge_zero_err(ctx: &TestContext) -> TestResult
{
    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "create_endpoint for derive_badge_zero_err test failed")?;

    let err = cap_derive_badge(ep, syscall::RIGHTS_ALL, 0);
    if err != Err(SyscallError::InvalidArgument as i64)
    {
        return Err("cap_derive_badge(0) did not return InvalidArgument");
    }

    cap_delete(ep).map_err(|_| "cap_delete ep after derive_badge_zero_err test failed")?;
    Ok(())
}

/// Re-badging a cap that already has a badge returns `InvalidArgument`.
pub fn derive_badge_rebadge_err(ctx: &TestContext) -> TestResult
{
    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "create_endpoint for rebadge_err test failed")?;

    let badged = cap_derive_badge(ep, syscall::RIGHTS_ALL, 100)
        .map_err(|_| "first cap_derive_badge failed")?;

    // Attempting to set a new badge on an already-badged cap must fail.
    let err = cap_derive_badge(badged, syscall::RIGHTS_ALL, 200);
    if err != Err(SyscallError::InvalidArgument as i64)
    {
        return Err("re-badging did not return InvalidArgument");
    }

    cap_delete(badged).map_err(|_| "cap_delete badged failed")?;
    cap_delete(ep).map_err(|_| "cap_delete ep after rebadge_err test failed")?;
    Ok(())
}

/// `cap_derive` from a badged cap carries the badge
/// (core/kernel/docs/syscalls.md § `SYS_CAP_DERIVE`), read back through
/// the endpoint's Receive cap (`SYS_ENDPOINT_BADGE`).
pub fn derive_inherits_badge(ctx: &TestContext) -> TestResult
{
    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "create_endpoint for inherit test failed")?;

    let badged =
        cap_derive_badge(ep, syscall::RIGHTS_ALL, 77).map_err(|_| "cap_derive_badge failed")?;

    // Derive from the badged cap — should inherit badge=77.
    let derived =
        cap_derive(badged, syscall::RIGHTS_ALL).map_err(|_| "cap_derive from badged failed")?;

    if endpoint_badge(ep, derived) != Ok(77)
    {
        return Err("derived cap does not carry its source's badge");
    }

    cap_delete(derived).map_err(|_| "cap_delete derived failed")?;
    cap_delete(badged).map_err(|_| "cap_delete badged failed")?;
    cap_delete(ep).map_err(|_| "cap_delete ep after inherit test failed")?;
    Ok(())
}

/// `cap_derive_badge` works on non-endpoint caps (badges are generic).
pub fn derive_badge_on_notification(ctx: &TestContext) -> TestResult
{
    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification for derive_badge_on_notification failed")?;

    let badged = cap_derive_badge(sig, syscall::RIGHTS_ALL, 99)
        .map_err(|_| "cap_derive_badge on notification failed")?;

    // Badged notification cap is still usable for notification operations.
    notification_send(badged, 0x1).map_err(|_| "notification_send on badged cap failed")?;
    notification_wait(sig).map_err(|_| "notification_wait after badged send failed")?;

    cap_delete(badged).map_err(|_| "cap_delete badged notification failed")?;
    cap_delete(sig).map_err(|_| "cap_delete sig after derive_badge_on_notification failed")?;
    Ok(())
}

// ── SYS_ENDPOINT_BADGE ──────────────────────────────────────────────────────

/// `endpoint_badge` returns the badge of a cap on the endpoint whose Receive
/// cap the caller presents: the minted value, a value with bit 63 set (which
/// the secondary return register carries whole), and 0 for an un-badged cap.
pub fn endpoint_badge_reads(ctx: &TestContext) -> TestResult
{
    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "create_endpoint for endpoint_badge_reads failed")?;
    let badged = cap_derive_badge(ep, syscall_abi::RIGHTS_EP_SEND, 42)
        .map_err(|_| "cap_derive_badge(42) failed")?;
    let high = (1u64 << 63) | 5;
    let high_badged = cap_derive_badge(ep, syscall_abi::RIGHTS_EP_SEND, high)
        .map_err(|_| "cap_derive_badge(bit 63) failed")?;

    if endpoint_badge(ep, badged) != Ok(42)
    {
        return Err("endpoint_badge did not return the minted badge");
    }
    if endpoint_badge(ep, high_badged) != Ok(high)
    {
        return Err("endpoint_badge did not return a badge with bit 63 set whole");
    }
    if endpoint_badge(ep, ep) != Ok(0)
    {
        return Err("endpoint_badge of an un-badged cap is not 0");
    }

    cap_delete(high_badged).map_err(|_| "cap_delete high_badged failed")?;
    cap_delete(badged).map_err(|_| "cap_delete badged failed")?;
    cap_delete(ep).map_err(|_| "cap_delete ep after endpoint_badge_reads failed")?;
    Ok(())
}

/// `endpoint_badge` refuses a proof cap without Receive (`InsufficientRights`),
/// a cap on another endpoint (`InvalidArgument`), a non-endpoint cap in
/// either position, and a deleted handle (`InvalidCapability`).
pub fn endpoint_badge_refusals(ctx: &TestContext) -> TestResult
{
    let invalid_cap = Err(SyscallError::InvalidCapability as i64);
    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "create_endpoint for endpoint_badge_refusals failed")?;
    let other = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "second create_endpoint for endpoint_badge_refusals failed")?;
    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification for endpoint_badge_refusals failed")?;
    let badged = cap_derive_badge(ep, syscall_abi::RIGHTS_EP_SEND, 7)
        .map_err(|_| "cap_derive_badge for endpoint_badge_refusals failed")?;
    let send_only = cap_derive(ep, syscall_abi::RIGHTS_EP_SEND)
        .map_err(|_| "cap_derive(SEND) for endpoint_badge_refusals failed")?;

    if endpoint_badge(send_only, badged) != Err(SyscallError::InsufficientRights as i64)
    {
        return Err("endpoint_badge accepted a proof cap without Receive");
    }
    if endpoint_badge(other, badged) != Err(SyscallError::InvalidArgument as i64)
    {
        return Err("endpoint_badge accepted a cap on another endpoint");
    }
    if endpoint_badge(sig, badged) != invalid_cap
    {
        return Err("endpoint_badge accepted a Notification as the proof cap");
    }
    if endpoint_badge(ep, sig) != invalid_cap
    {
        return Err("endpoint_badge read the badge of a Notification cap");
    }
    cap_delete(badged).map_err(|_| "cap_delete badged failed")?;
    if endpoint_badge(ep, badged) != invalid_cap
    {
        return Err("endpoint_badge accepted a deleted handle");
    }

    cap_delete(send_only).map_err(|_| "cap_delete send_only failed")?;
    cap_delete(sig).map_err(|_| "cap_delete sig failed")?;
    cap_delete(other).map_err(|_| "cap_delete other failed")?;
    cap_delete(ep).map_err(|_| "cap_delete ep after endpoint_badge_refusals failed")?;
    Ok(())
}

// ── SYS_ENDPOINT_IDENTIFY ───────────────────────────────────────────────────

/// `endpoint_identify` answers `true` for every capability on the key's
/// endpoint, however badged, derived, or copied, through the creator's cap and
/// through a key carrying `IDENTIFY` alone, and `false` for a capability on
/// another endpoint or of another type.
pub fn endpoint_identify_matches(ctx: &TestContext) -> TestResult
{
    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "create_endpoint for endpoint_identify_matches failed")?;
    let other = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "second create_endpoint for endpoint_identify_matches failed")?;
    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification for endpoint_identify_matches failed")?;
    let key = cap_derive(ep, syscall_abi::RIGHTS_EP_IDENTIFY)
        .map_err(|_| "cap_derive(IDENTIFY) failed")?;
    let send =
        cap_derive(ep, syscall_abi::RIGHTS_EP_SEND).map_err(|_| "cap_derive(SEND) failed")?;
    let badged = cap_derive_badge(ep, syscall_abi::RIGHTS_EP_SEND, 11)
        .map_err(|_| "cap_derive_badge(11) failed")?;
    let badged_grant = cap_derive_badge(ep, syscall_abi::RIGHTS_EP_SEND_GRANT, 12)
        .map_err(|_| "cap_derive_badge(12) failed")?;
    let rederived =
        cap_derive(badged, syscall::RIGHTS_ALL).map_err(|_| "cap_derive of a badged cap failed")?;
    let copied = cap_copy(badged_grant, ctx.cspace_cap, syscall::RIGHTS_ALL)
        .map_err(|_| "cap_copy of a badged cap failed")?;

    for cap in [ep, key, send, badged, badged_grant, rederived, copied]
    {
        if endpoint_identify(ep, cap) != Ok(true)
        {
            return Err("the creator's cap did not identify a cap on its endpoint");
        }
        if endpoint_identify(key, cap) != Ok(true)
        {
            return Err("a key with IDENTIFY alone did not identify a cap on its endpoint");
        }
        if endpoint_identify(other, cap) != Ok(false)
        {
            return Err("another endpoint's key identified a cap on this endpoint");
        }
    }
    if endpoint_identify(ep, other) != Ok(false)
    {
        return Err("endpoint_identify matched a cap on another endpoint");
    }
    if endpoint_identify(ep, sig) != Ok(false)
    {
        return Err("endpoint_identify matched a Notification cap");
    }

    for cap in [
        copied,
        rederived,
        badged_grant,
        badged,
        send,
        key,
        sig,
        other,
        ep,
    ]
    {
        cap_delete(cap).map_err(|_| "cap_delete after endpoint_identify_matches failed")?;
    }
    Ok(())
}

/// `endpoint_identify` refuses a key without `IDENTIFY` (`InsufficientRights`),
/// Receive and Grant included, and a key narrowed without it never regains it:
/// a `RIGHTS_ALL` derive, badged derive, or copy of it is refused too. A
/// non-endpoint key and a deleted handle in either position are
/// `InvalidCapability`.
pub fn endpoint_identify_refusals(ctx: &TestContext) -> TestResult
{
    let invalid_cap = Err(SyscallError::InvalidCapability as i64);
    let no_right = Err(SyscallError::InsufficientRights as i64);
    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "create_endpoint for endpoint_identify_refusals failed")?;
    let sig = cap_create_notification(ctx.memory_base)
        .map_err(|_| "create_notification for endpoint_identify_refusals failed")?;
    let send =
        cap_derive(ep, syscall_abi::RIGHTS_EP_SEND).map_err(|_| "cap_derive(SEND) failed")?;
    let without = cap_derive(
        ep,
        syscall_abi::RIGHTS_EP_SEND | syscall_abi::RIGHTS_EP_RECEIVE | syscall_abi::RIGHTS_EP_GRANT,
    )
    .map_err(|_| "cap_derive(SEND | RECEIVE | GRANT) failed")?;
    let rederived =
        cap_derive(send, syscall::RIGHTS_ALL).map_err(|_| "cap_derive(RIGHTS_ALL) failed")?;
    let rebadged = cap_derive_badge(without, syscall::RIGHTS_ALL, 13)
        .map_err(|_| "cap_derive_badge(RIGHTS_ALL) failed")?;
    let recopied = cap_copy(without, ctx.cspace_cap, syscall::RIGHTS_ALL)
        .map_err(|_| "cap_copy(RIGHTS_ALL) failed")?;

    for key in [send, without, rederived, rebadged, recopied]
    {
        if endpoint_identify(key, ep) != no_right
        {
            return Err("endpoint_identify accepted a key without IDENTIFY");
        }
    }
    if endpoint_identify(sig, ep) != invalid_cap
    {
        return Err("endpoint_identify accepted a Notification as the key");
    }
    cap_delete(recopied).map_err(|_| "cap_delete recopied failed")?;
    if endpoint_identify(recopied, ep) != invalid_cap
    {
        return Err("endpoint_identify accepted a deleted key");
    }
    if endpoint_identify(ep, recopied) != invalid_cap
    {
        return Err("endpoint_identify answered for a deleted handle");
    }

    for cap in [rebadged, rederived, without, send, sig, ep]
    {
        cap_delete(cap).map_err(|_| "cap_delete after endpoint_identify_refusals failed")?;
    }
    Ok(())
}

/// Derives the [`cspace_teardown_multibatch`] child performs: wider than one
/// drain batch (`MAX_DRAIN_EDITS`), so the dying child list is drained in
/// several holds.
const TEARDOWN_BATCH_DERIVES: u64 = 300;

/// Tearing down a `CSpace` whose derivation state spans multiple drain
/// batches completes and leaves the survivors' forest clean.
///
/// A child thread bound to its own `CSpace` derives ~300 SEND caps from
/// its copy of the parent's endpoint (300 dying children under one dying
/// slot) and exits; deleting the child
/// `CSpace` then drives `drain_dying_cspace_batch` across several
/// `MAX_DRAIN_EDITS` holds. The
/// parent's endpoint — the derivation ancestor of everything that died —
/// must afterwards revoke cleanly (no dead-link `InvalidState`) and stay
/// usable.
///
/// The pin against a vacuous pass is the parent's Memory cap returning to
/// its pre-spawn `AVAILABLE` baseline afterwards — only the `CSpace`
/// dealloc path (which runs the drain) returns those pages, so a lingering
/// reference that skipped teardown would leave the delta. The child
/// `CSpace`'s `USED` count is also checked before the delete; the handshake
/// already implies it, so that check only guards a future change to the
/// spawn helper or to derive semantics silently shrinking the burst.
pub fn cspace_teardown_multibatch(ctx: &TestContext) -> TestResult
{
    let ep = cap_create_endpoint(ctx.memory_base)
        .map_err(|_| "teardown_batch: cap_create_endpoint failed")?;
    let done = cap_create_notification(ctx.memory_base)
        .map_err(|_| "teardown_batch: cap_create_notification failed")?;
    let baseline = cap_info(ctx.memory_base, syscall_abi::CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "teardown_batch: cap_info(baseline) failed")?;

    let mut child =
        crate::spawn::new_child(ctx).map_err(|_| "teardown_batch: spawn::new_child failed")?;
    // Headroom for the derive burst (the default child pool backs
    // 3 × `CSPACE_SLOTS_PER_PAGE` − 1 slots).
    pool_donate(ctx.memory_base, child.cs, 4)
        .map_err(|_| "teardown_batch: child cspace augment failed")?;
    let child_ep = cap_copy(ep, child.cs, syscall_abi::RIGHTS_EP_SEND)
        .map_err(|_| "teardown_batch: cap_copy ep failed")?;
    let child_done = cap_copy(done, child.cs, syscall_abi::RIGHTS_NTF_NOTIFY)
        .map_err(|_| "teardown_batch: cap_copy done failed")?;
    // SAFETY: index 0 < 1; this test's previous child on the entry has
    // exited, and this one has not started.
    let child_arg = unsafe { TEARDOWN_BATCH_ARGS.publish(0, (child_ep, child_done)) };

    // SAFETY: `TEARDOWN_BATCH_STACK` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(TEARDOWN_BATCH_STACK)) };
    // SAFETY: the stack is `TEARDOWN_BATCH_STACK`, this test's own `ChildStack`,
    // on which no other live thread runs (`ChildStack`'s rule).
    unsafe {
        crate::spawn::configure_and_start(&child, teardown_batch_child_entry, stack_top, child_arg)
    }
    .map_err(|_| "teardown_batch: configure_and_start failed")?;

    let bits = notification_wait(done).map_err(|_| "teardown_batch: notification_wait failed")?;
    if bits != 0x1
    {
        child.delete_thread().ok();
        child.delete_cspace().ok();
        cap_delete(ep).ok();
        cap_delete(done).ok();
        return Err("teardown_batch: child failed its derive burst");
    }

    // Pin 1: the burst landed in the dying CSpace (ep + done copies plus
    // the derives), so the drain has more than one batch of edits ahead.
    let used = cap_info(child.cs, syscall_abi::CAP_INFO_CSPACE_USED)
        .map_err(|_| "teardown_batch: cap_info(child USED) failed")?;
    if used < TEARDOWN_BATCH_DERIVES + 2
    {
        child.delete_thread().ok();
        child.delete_cspace().ok();
        cap_delete(ep).ok();
        cap_delete(done).ok();
        return Err("teardown_batch: derive burst did not populate the child CSpace");
    }

    // Tear down: the child CSpace dies holding one slot with ~300 derived
    // children plus the bootstrap copies — several drain batches.
    child
        .delete_thread()
        .map_err(|_| "teardown_batch: cap_delete(thread) failed")?;
    child
        .delete_cspace()
        .map_err(|_| "teardown_batch: cap_delete(cspace) failed")?;

    // Pin 2: both child objects were reclaimed — the CSpace dealloc (the
    // only path that runs the drain) returned its pool and wrapper pages.
    let after = cap_info(ctx.memory_base, syscall_abi::CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "teardown_batch: cap_info(after) failed")?;
    if after != baseline
    {
        cap_delete(ep).ok();
        cap_delete(done).ok();
        return Err("teardown_batch: child CSpace was not reclaimed (teardown did not run)");
    }

    // The ancestor's revoke must be clean: a dangling link left by the
    // drain would surface as InvalidState (dead-link truncation).
    cap_revoke_all(ep).map_err(|_| "teardown_batch: cap_revoke_all(ep) failed after teardown")?;
    // And the endpoint itself must still be intact.
    let probe = cap_derive(ep, syscall_abi::RIGHTS_EP_SEND)
        .map_err(|_| "teardown_batch: endpoint unusable after teardown")?;
    cap_delete(probe).ok();
    cap_delete(ep).ok();
    cap_delete(done).ok();
    Ok(())
}

/// A `CSpace` teardown keeps the children of a dying slot inside the revoke
/// reach of the slot's ancestors, as a delete does
/// (core/kernel/docs/capability-internals.md § Teardown Drain).
///
/// A, in ktest's `CSpace`, derives B; B derives C, kept here, and C3, moved
/// into a third `CSpace`. B is then moved into a second `CSpace`, a move that
/// keeps its derivation position (parent A, children C and C3), so the
/// shape is that of three processes: A's holder delegated B, and B's holder
/// derived C and C3 for two others. Deleting the second `CSpace`'s only
/// capability tears B down. C must stay usable until A's holder revokes; the
/// revoke of A must then free both: a send on C fails with
/// `InvalidCapability`, and the third `CSpace`'s `USED` count drops by one.
pub fn cspace_teardown_keeps_children_revocable(ctx: &TestContext) -> TestResult
{
    let a = cap_create_notification(ctx.memory_base)
        .map_err(|_| "teardown_revocable: create_notification failed")?;
    let cs2 = cap_create_cspace(ctx.memory_base, 4)
        .map_err(|_| "teardown_revocable: create_cspace (second) failed")?;
    let cs3 = cap_create_cspace(ctx.memory_base, 4)
        .map_err(|_| "teardown_revocable: create_cspace (third) failed")?;

    let mut c = None;
    let mut body = || -> TestResult {
        let b = cap_derive(a, RIGHTS_NOTIFY).map_err(|_| "teardown_revocable: derive B failed")?;
        let c_here =
            cap_derive(b, RIGHTS_NOTIFY).map_err(|_| "teardown_revocable: derive C failed")?;
        c = Some(c_here);
        let c3 =
            cap_derive(b, RIGHTS_NOTIFY).map_err(|_| "teardown_revocable: derive C3 failed")?;
        cap_move(c3, cs3).map_err(|_| "teardown_revocable: cap_move(C3) failed")?;
        cap_move(b, cs2).map_err(|_| "teardown_revocable: cap_move(B) failed")?;
        let used3 = cap_info(cs3, syscall_abi::CAP_INFO_CSPACE_USED)
            .map_err(|_| "teardown_revocable: cap_info(third USED) failed")?;

        // The second CSpace's last capability: its teardown drains B.
        cap_delete(cs2).map_err(|_| "teardown_revocable: cap_delete(second CSpace) failed")?;
        notification_send(c_here, 0x1)
            .map_err(|_| "teardown_revocable: C unusable after its parent's CSpace teardown")?;

        cap_revoke_all(a).map_err(|_| "teardown_revocable: cap_revoke_all(A) failed")?;
        match notification_send(c_here, 0x1)
        {
            Ok(()) => return Err("teardown_revocable: C survived A's revoke after B's teardown"),
            Err(e) if e == SyscallError::InvalidCapability as i64 =>
            {}
            Err(_) => return Err("teardown_revocable: send on revoked C failed, not stale"),
        }
        let used3_after = cap_info(cs3, syscall_abi::CAP_INFO_CSPACE_USED)
            .map_err(|_| "teardown_revocable: cap_info(third USED after) failed")?;
        if used3_after.checked_add(1) != Some(used3)
        {
            return Err("teardown_revocable: C3 survived A's revoke after B's teardown");
        }
        Ok(())
    };
    let result = body();
    if result.is_err()
    {
        // A failed run can leave C a live root outside A's subtree; the
        // handle's generation keeps a delete of a freed C from touching a
        // recycled slot.
        if let Some(c) = c
        {
            cap_delete(c).ok();
        }
        cap_revoke_all(a).ok();
        cap_delete(cs2).ok();
    }
    cap_delete(cs3).map_err(|_| "teardown_revocable: cap_delete(third CSpace) failed")?;
    cap_delete(a).map_err(|_| "teardown_revocable: cap_delete(A) failed")?;
    result
}

/// Length of the [`cspace_teardown_reverse_chain_stays_revocable`] chain:
/// more slots than one drain batch clears (`MAX_DRAIN_EDITS`).
const REVERSE_CHAIN_LEN: usize = 300;

/// Pages donated to each of the test's two `CSpace`s: its wrapper's page, and
/// the slot pages that cover the chain, whose slots start at index 1, and the
/// receive reserve each move leaves free.
const REVERSE_CHAIN_PAGES: u64 =
    1 + crate::cspace_geometry::pages_to_cover(REVERSE_CHAIN_LEN as u64 + CSPACE_IPC_RECV_RESERVE);

/// A teardown leaves the children of a long chain of dying slots under the
/// chain's ancestor whatever the order of the chain's indices
/// (core/kernel/docs/capability-internals.md § Teardown Drain).
///
/// A, in ktest's `CSpace`, heads a derive chain B1 → B2 → … → B300; each Bi
/// derives one child Ci. The whole chain is moved into a second `CSpace` from
/// its foot up: a fresh `CSpace` fills its slots in ascending order, which the
/// test checks, so each parent sits at a higher index than its child. Every Ci
/// moves into a third. Deleting the second `CSpace`'s only capability tears the
/// chain down in several drain batches; A's revoke must then free every Ci, the
/// third `CSpace`'s `USED` count returning to zero.
pub fn cspace_teardown_reverse_chain_stays_revocable(ctx: &TestContext) -> TestResult
{
    let a = cap_create_notification(ctx.memory_base)
        .map_err(|_| "reverse_chain: create_notification failed")?;
    let cs2 = cap_create_cspace(ctx.memory_base, REVERSE_CHAIN_PAGES)
        .map_err(|_| "reverse_chain: create_cspace (second) failed")?;
    let cs3 = cap_create_cspace(ctx.memory_base, REVERSE_CHAIN_PAGES)
        .map_err(|_| "reverse_chain: create_cspace (third) failed")?;

    let body = || -> TestResult {
        let mut chain = [0u64; REVERSE_CHAIN_LEN];
        let mut above = a;
        for link in &mut chain
        {
            *link =
                cap_derive(above, RIGHTS_NOTIFY).map_err(|_| "reverse_chain: derive Bi failed")?;
            above = *link;
            let child =
                cap_derive(above, RIGHTS_NOTIFY).map_err(|_| "reverse_chain: derive Ci failed")?;
            cap_move(child, cs3).map_err(|_| "reverse_chain: cap_move(Ci) failed")?;
        }
        let mut below = 0;
        for &link in chain.iter().rev()
        {
            let index = cap_move(link, cs2)
                .map(syscall_abi::cap_handle_index)
                .map_err(|_| "reverse_chain: cap_move(Bi) failed")?;
            if index <= below
            {
                return Err("reverse_chain: a parent landed below its child");
            }
            below = index;
        }
        let used3 = cap_info(cs3, syscall_abi::CAP_INFO_CSPACE_USED)
            .map_err(|_| "reverse_chain: cap_info(third USED) failed")?;
        if used3 != REVERSE_CHAIN_LEN as u64
        {
            return Err("reverse_chain: the third CSpace does not hold every child");
        }

        // The second CSpace's last capability: its teardown drains the chain.
        cap_delete(cs2).map_err(|_| "reverse_chain: cap_delete(second CSpace) failed")?;
        cap_revoke_all(a).map_err(|_| "reverse_chain: cap_revoke_all(A) failed")?;
        let used3_after = cap_info(cs3, syscall_abi::CAP_INFO_CSPACE_USED)
            .map_err(|_| "reverse_chain: cap_info(third USED after) failed")?;
        if used3_after != 0
        {
            return Err("reverse_chain: a child survived A's revoke after the chain's teardown");
        }
        Ok(())
    };
    let result = body();
    if result.is_err()
    {
        cap_revoke_all(a).ok();
        cap_delete(cs2).ok();
    }
    cap_delete(cs3).map_err(|_| "reverse_chain: cap_delete(third CSpace) failed")?;
    cap_delete(a).map_err(|_| "reverse_chain: cap_delete(A) failed")?;
    result
}

/// Correlators for the death observers in `cspace_delete_stops_bound_thread`.
const STOP_CORR_EARLY: u64 = 0x5701;
const STOP_CORR_LATE: u64 = 0x5702;

/// Death-event side of a teardown stop: the observer bound before the stop
/// (`early`) received nothing, and a fresh observer bound now receives the
/// retained `EXIT_KILLED` exactly once. Consumes `early`.
fn check_stop_observers(ctx: &TestContext, thread: u64, early: u64) -> TestResult
{
    let late = event_queue_create(ctx.memory_base, 4)
        .map_err(|_| "stop_bound: event_queue_create (late) failed")?;
    cap_bind_death(thread, late, STOP_CORR_LATE)
        .map_err(|_| "stop_bound: cap_bind_death (late) failed")?;
    let expected = syscall::DeathEvent {
        exit_reason: syscall_abi::EXIT_KILLED,
        correlator: STOP_CORR_LATE,
    };
    let result = if syscall::event_try_recv_death(late) != Ok(expected)
    {
        Err("stop_bound: late-bound observer did not receive EXIT_KILLED")
    }
    else if event_try_recv(late) != Err(SyscallError::WouldBlock as i64)
    {
        Err("stop_bound: late-bound observer received more than one event")
    }
    else if event_try_recv(early) != Err(SyscallError::WouldBlock as i64)
    {
        Err("stop_bound: teardown posted a death event to the early observer")
    }
    else
    {
        Ok(())
    };
    cap_delete(late).ok();
    cap_delete(early).ok();
    result
}

/// Deleting the last capability to a `CSpace` stops every thread bound to
/// it before the slot pages are reclaimed: a child blocked in
/// `notification_wait` and a child spinning on `thread_yield` both report
/// `Exited` afterwards, their objects reclaim through the thread cap alone,
/// and the parent's Memory cap returns to baseline. This `CSpace` delete is one of the two
/// deletes a dropped `spawn::SpawnedChild` stops a still-live child with.
/// A death observer bound before the stop receives nothing from the
/// teardown; one bound afterwards receives `EXIT_KILLED` through the bind,
/// once.
pub fn cspace_delete_stops_bound_thread(ctx: &TestContext) -> TestResult
{
    let baseline = cap_info(ctx.memory_base, syscall_abi::CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "stop_bound: cap_info(baseline) failed")?;
    let ready =
        cap_create_notification(ctx.memory_base).map_err(|_| "stop_bound: create ready failed")?;
    let block =
        cap_create_notification(ctx.memory_base).map_err(|_| "stop_bound: create block failed")?;

    // Blocked child: signals ready, then waits on `block` (never signalled).
    let mut child = crate::spawn::new_child(ctx).map_err(|_| "stop_bound: new_child failed")?;
    let child_ready = cap_copy(ready, child.cs, syscall_abi::RIGHTS_NTF_NOTIFY)
        .map_err(|_| "stop_bound: cap_copy ready failed")?;
    let child_block = cap_copy(block, child.cs, syscall_abi::RIGHTS_NTF_WAIT)
        .map_err(|_| "stop_bound: cap_copy block failed")?;
    // SAFETY: index 0 < 1; this test's previous child on the entry has
    // exited, and this one has not started.
    let arg = unsafe { STOP_BLOCKED_ARGS.publish(0, (child_ready, child_block)) };
    // SAFETY: `STOP_BLOCKED_STACK` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(STOP_BLOCKED_STACK)) };
    // SAFETY: the stack is `STOP_BLOCKED_STACK`, this test's own `ChildStack`,
    // on which no other live thread runs (`ChildStack`'s rule).
    unsafe { crate::spawn::configure_and_start(&child, stop_blocked_child_entry, stack_top, arg) }
        .map_err(|_| "stop_bound: configure_and_start (blocked) failed")?;
    notification_wait(ready).map_err(|_| "stop_bound: wait ready failed")?;

    // Observer bound before the stop: the teardown walk posts nothing to it.
    let early = syscall::event_queue_create_observed(ctx.memory_base, 4, 1)
        .map_err(|_| "stop_bound: event_queue_create (early) failed")?;
    cap_bind_death(child.th, early, STOP_CORR_EARLY)
        .map_err(|_| "stop_bound: cap_bind_death (early) failed")?;

    child
        .delete_cspace()
        .map_err(|_| "stop_bound: cap_delete(cspace) under blocked child failed")?;
    // Exited is terminal, so the one-poll wait returns the retained reason
    // from the same state read that refuses a child in any other state.
    let reason = crate::spawn::wait_until_exited(child.th, 1)
        .inspect_err(|_| {
            child.delete_thread().ok();
        })
        .map_err(|_| "stop_bound: blocked child not Exited after its CSpace was deleted")?;
    if reason != syscall_abi::EXIT_KILLED
    {
        child.delete_thread().ok();
        return Err("stop_bound: blocked child's exit reason is not EXIT_KILLED");
    }
    check_stop_observers(ctx, child.th, early).inspect_err(|_| {
        child.delete_thread().ok();
    })?;
    child
        .delete_thread()
        .map_err(|_| "stop_bound: cap_delete(thread, blocked) failed")?;

    // Spinning child: yields forever; on a multi-CPU guest it may be running
    // on another CPU when its CSpace goes.
    let mut child =
        crate::spawn::new_child(ctx).map_err(|_| "stop_bound: new_child (spin) failed")?;
    let child_ready = cap_copy(ready, child.cs, syscall_abi::RIGHTS_NTF_NOTIFY)
        .map_err(|_| "stop_bound: cap_copy ready (spin) failed")?;
    // SAFETY: `STOP_SPINNING_STACK` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(STOP_SPINNING_STACK)) };
    // SAFETY: the stack is `STOP_SPINNING_STACK`, this test's own `ChildStack`,
    // on which no other live thread runs (`ChildStack`'s rule).
    unsafe {
        crate::spawn::configure_and_start(&child, stop_spinning_child_entry, stack_top, child_ready)
    }
    .map_err(|_| "stop_bound: configure_and_start (spin) failed")?;
    notification_wait(ready).map_err(|_| "stop_bound: wait ready (spin) failed")?;

    child
        .delete_cspace()
        .map_err(|_| "stop_bound: cap_delete(cspace) under spinning child failed")?;
    // As above: one state read reports the retained reason or refuses.
    let reason = crate::spawn::wait_until_exited(child.th, 1)
        .inspect_err(|_| {
            child.delete_thread().ok();
        })
        .map_err(|_| "stop_bound: spinning child not Exited after its CSpace was deleted")?;
    if reason != syscall_abi::EXIT_KILLED
    {
        child.delete_thread().ok();
        return Err("stop_bound: spinning child's exit reason is not EXIT_KILLED");
    }
    child
        .delete_thread()
        .map_err(|_| "stop_bound: cap_delete(thread, spin) failed")?;

    cap_delete(block).ok();
    cap_delete(ready).ok();
    let after = cap_info(ctx.memory_base, syscall_abi::CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "stop_bound: cap_info(after) failed")?;
    if after != baseline
    {
        return Err("stop_bound: memory did not return to baseline");
    }
    Ok(())
}

/// Child for [`cspace_delete_stops_bound_thread`]: signal, then block on a
/// notification nobody signals. Reaching the exit means the wait returned,
/// which the test never expects.
extern "C" fn stop_blocked_child_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the `STOP_BLOCKED_ARGS` entry the test published.
    let (ready_slot, block_slot): (u64, u64) = unsafe { crate::spawn::child_args(arg) };
    notification_send(ready_slot, 0x1).ok();
    notification_wait(block_slot).ok();
    syscall::thread_exit()
}

/// Child for [`cspace_delete_stops_bound_thread`] and
/// [`spawned_child_drop_stops_running_child`]: signal, then yield forever.
extern "C" fn stop_spinning_child_entry(ready_slot: u64) -> !
{
    notification_send(ready_slot, 0x1).ok();
    loop
    {
        syscall::thread_yield().ok();
    }
}

static mut GUARD_DROP_STACK: ChildStack = ChildStack::ZERO;

/// Dropping a `spawn::SpawnedChild` that still holds a running child stops
/// the child, so a test that returns early leaves nothing running on its
/// stack. The test keeps a derived copy of the child's Thread cap, so the
/// guard's Thread delete is not the last and the child stops through the
/// guard's `CSpace` delete; the copy then reads `Exited` with `EXIT_KILLED`.
pub fn spawned_child_drop_stops_running_child(ctx: &TestContext) -> TestResult
{
    let ready =
        cap_create_notification(ctx.memory_base).map_err(|_| "guard_drop: create ready failed")?;
    let observer = spawn_and_drop_spinner(ctx, ready);
    cap_delete(ready).ok();
    let observer = observer?;
    // Exited is terminal, so one state read reports the retained reason or
    // refuses a child the drop left running.
    let reason = crate::spawn::wait_until_exited(observer, 1);
    cap_delete(observer).ok();
    if reason.map_err(|_| "guard_drop: child still running after its guard dropped")?
        != syscall_abi::EXIT_KILLED
    {
        return Err("guard_drop: child's exit reason is not EXIT_KILLED");
    }
    Ok(())
}

/// Start a child spinning on `thread_yield`, wait until it has run, and drop
/// its guard with both caps still held; returns a derived copy of its Thread
/// cap, minted before the start.
fn spawn_and_drop_spinner(ctx: &TestContext, ready: u64) -> Result<u64, &'static str>
{
    let child = crate::spawn::new_child(ctx).map_err(|_| "guard_drop: new_child failed")?;
    let child_ready = cap_copy(ready, child.cs, syscall_abi::RIGHTS_NTF_NOTIFY)
        .map_err(|_| "guard_drop: cap_copy ready failed")?;
    let observer = cap_derive(child.th, syscall::RIGHTS_ALL)
        .map_err(|_| "guard_drop: cap_derive(thread) failed")?;
    // SAFETY: `GUARD_DROP_STACK` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(GUARD_DROP_STACK)) };
    // SAFETY: the stack is `GUARD_DROP_STACK`, this test's own `ChildStack`,
    // on which no other live thread runs (`ChildStack`'s rule).
    let started = unsafe {
        crate::spawn::configure_and_start(&child, stop_spinning_child_entry, stack_top, child_ready)
    }
    .and_then(|()| {
        notification_wait(ready)
            .map(|_| ())
            .map_err(|_| "guard_drop: wait ready failed")
    });
    if let Err(e) = started
    {
        cap_delete(observer).ok();
        return Err(e);
    }
    drop(child);
    Ok(observer)
}

/// Poll bound for the self-delete child: ~2 s at 1 ms per poll. Applied
/// through [`crate::scaled_polls`], which stretches it past
/// [`crate::UNSCALED_CPUS`] CPUs, where the child's CPU waits for a host core.
const SELF_DELETE_MAX_POLLS: u32 = 2000;

static mut SELF_DELETE_STACK: ChildStack = ChildStack::ZERO;

/// A thread deleting the last capability to its **own** `CSpace` is stopped
/// by that delete and never returns from it; the `CSpace` is reclaimed
/// off-CPU once the thread has been scheduled away.
///
/// The child holds the only capability to its own `CSpace` (copied in, then
/// ktest's copy deleted before the child starts). It signals ready and
/// deletes it. ktest observes the child `Exited` with `EXIT_KILLED`,
/// reclaims the thread, and waits for memory to return to baseline — the
/// `CSpace`'s own reclaim completes on the child's CPU after it is off it.
pub fn cspace_self_delete_stops_caller(ctx: &TestContext) -> TestResult
{
    let baseline = cap_info(ctx.memory_base, syscall_abi::CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "self_delete: cap_info(baseline) failed")?;
    let ready =
        cap_create_notification(ctx.memory_base).map_err(|_| "self_delete: create ready failed")?;
    let mut child = crate::spawn::new_child(ctx).map_err(|_| "self_delete: new_child failed")?;
    let child_ready = cap_copy(ready, child.cs, syscall_abi::RIGHTS_NTF_NOTIFY)
        .map_err(|_| "self_delete: cap_copy ready failed")?;
    let own_cs = cap_copy(child.cs, child.cs, syscall_abi::RIGHTS_ALL)
        .map_err(|_| "self_delete: cap_copy cspace into itself failed")?;
    // Drop ktest's capability first, so the child's delete is the last one.
    child
        .delete_cspace()
        .map_err(|_| "self_delete: cap_delete(cspace) failed")?;

    // SAFETY: index 0 < 1; this test's previous child on the entry has
    // exited, and this one has not started.
    let arg = unsafe { SELF_DELETE_ARGS.publish(0, (child_ready, own_cs)) };
    // SAFETY: `SELF_DELETE_STACK` is a static stack, reached only through `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(SELF_DELETE_STACK)) };
    // SAFETY: the stack is `SELF_DELETE_STACK`, this test's own `ChildStack`,
    // on which no other live thread runs (`ChildStack`'s rule).
    unsafe { crate::spawn::configure_and_start(&child, self_delete_child_entry, stack_top, arg) }
        .map_err(|_| "self_delete: configure_and_start failed")?;
    notification_wait(ready).map_err(|_| "self_delete: wait ready failed")?;

    let reason =
        crate::spawn::wait_until_exited(child.th, crate::scaled_polls(SELF_DELETE_MAX_POLLS));
    child
        .delete_thread()
        .map_err(|_| "self_delete: cap_delete(thread) failed")?;
    cap_delete(ready).ok();
    if reason? != syscall_abi::EXIT_KILLED
    {
        return Err("self_delete: child's exit reason is not EXIT_KILLED");
    }
    crate::spawn::wait_memory_baseline(
        ctx.memory_base,
        baseline,
        crate::scaled_polls(SELF_DELETE_MAX_POLLS),
    )
    .map_err(|_| "self_delete: memory did not return to baseline")
}

/// Child for [`cspace_self_delete_stops_caller`]: signal ready, then delete
/// the last capability to its own `CSpace`. The delete never returns; the
/// yield loop only satisfies the signature.
extern "C" fn self_delete_child_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the `SELF_DELETE_ARGS` entry the test published.
    let (ready_slot, own_cs): (u64, u64) = unsafe { crate::spawn::child_args(arg) };
    notification_send(ready_slot, 0x1).ok();
    cap_delete(own_cs).ok();
    loop
    {
        syscall::thread_yield().ok();
    }
}

/// Child for [`cspace_teardown_multibatch`]: derives `TEARDOWN_BATCH_DERIVES`
/// SEND caps from its endpoint copy (building a wide dying child list),
/// signals completion, and exits without cleaning up — teardown is the test.
extern "C" fn teardown_batch_child_entry(arg: u64) -> !
{
    // SAFETY: `arg` is the `TEARDOWN_BATCH_ARGS` entry the test published.
    let (ep_slot, done_slot): (u64, u64) = unsafe { crate::spawn::child_args(arg) };

    let mut ok = true;
    for _ in 0..TEARDOWN_BATCH_DERIVES
    {
        if cap_derive(ep_slot, syscall_abi::RIGHTS_EP_SEND).is_err()
        {
            ok = false;
            break;
        }
    }
    notification_send(done_slot, if ok { 0x1 } else { 0xBAD }).ok();
    syscall::thread_exit()
}
