// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/integration/range_copy_lineage.rs

//! Integration: copies of a range-capability lineage, the `CSpace` arena that
//! funds them, and a funded copy that outlives its funder.
//!
//! Takes a fresh lineage root (`crate::arch::fresh_range_root`: a child over
//! part of an `IoPort` cap on x86-64, of an `Mmio` cap on riscv64) and checks,
//! in order:
//!
//! 1. [`COPIES`] copies, twice the former fixed per-lineage limit and one
//!    more, derive from the root or from a copy; deleting the root while they
//!    live keeps the lineage usable.
//! 2. A copy is funded by the `CSpace` that receives it
//!    ([core/kernel/docs/capability-internals.md § Body
//!    Arena](../../../kernel/docs/capability-internals.md#body-arena)): into a
//!    `CSpace` whose one pool page its body takes, the slot cannot be backed
//!    and the copy fails with `OutOfMemory`; after an augment it succeeds.
//! 3. A copy moved out of its funding `CSpace` outlives it: the dead `CSpace`
//!    returns its donations at once (the augment frame's bytes are available
//!    again) but for the one arena page that holds the copy's body, which can
//!    still be derived from, and that page returns to its Memory capability
//!    once the copy is deleted.

use core::sync::atomic::{AtomicU64, Ordering};

use syscall::{
    cap_copy, cap_create_cspace, cap_create_notification, cap_create_thread, cap_delete,
    cap_derive, cap_info, notification_wait, pool_donate,
};
use syscall_abi::{CAP_INFO_MEMORY_AVAILABLE, RIGHTS_ALL, SyscallError};

use crate::{ChildStack, TestContext, TestResult};

/// Copies made in step 1: past twice the former limit of 64.
const COPIES: usize = 129;

const PAGE: u64 = 4096;

static mut MOVER_STACK: ChildStack = ChildStack::ZERO;

/// The mover's handles, all in the funding `CSpace`: the copy to move, ktest's
/// `CSpace`, and the notification it signals when done.
static MOVER_COPY: AtomicU64 = AtomicU64::new(0);
static MOVER_DEST: AtomicU64 = AtomicU64::new(0);
static MOVER_DONE: AtomicU64 = AtomicU64::new(0);

/// The mover's result: the moved copy's handle in ktest's `CSpace`, with bit
/// 63 set once the move succeeded (bit 63 of a kernel-issued handle is clear,
/// since a slot's generation wraps below 2^31).
static MOVED: AtomicU64 = AtomicU64::new(0);

const MOVED_OK: u64 = 1 << 63;

/// Mover entry, bound to the funding `CSpace`: move the copy into ktest's
/// `CSpace`, report the new handle, and signal done.
extern "C" fn mover_entry(_arg: u64) -> !
{
    let copy = MOVER_COPY.load(Ordering::Acquire);
    let dest = MOVER_DEST.load(Ordering::Acquire);
    if let Ok(h) = syscall::cap_move(copy, dest)
    {
        MOVED.store(MOVED_OK | h, Ordering::Release);
    }
    syscall::notification_send(MOVER_DONE.load(Ordering::Acquire), 1).ok();
    syscall::thread_exit();
}

pub fn run(ctx: &TestContext) -> TestResult
{
    let Some(root) = crate::arch::fresh_range_root(ctx)
    else
    {
        crate::log("integration::range_copy_lineage SKIP (no fresh range root)");
        return Ok(());
    };

    let mut copies = [0u64; COPIES];
    let mut made = 0;
    let mut result = many_copies(root, &mut copies, &mut made);
    if result.is_ok()
    {
        result = funded_by_destination(ctx, copies[1]);
    }
    for &c in copies.iter().take(made)
    {
        cap_delete(c).ok();
    }
    cap_delete(root).ok();
    result
}

fn many_copies(root: u64, copies: &mut [u64; COPIES], made: &mut usize) -> TestResult
{
    while *made < COPIES
    {
        let src = if made.is_multiple_of(2)
        {
            root
        }
        else
        {
            copies[0]
        };
        let copy = cap_derive(src, RIGHTS_ALL)
            .map_err(|_| "integration::range_copy_lineage: a copy was refused")?;
        *copies
            .get_mut(*made)
            .ok_or("integration::range_copy_lineage: copy index out of range")? = copy;
        *made = made.saturating_add(1);
    }
    // The root goes; its copies keep the lineage.
    cap_delete(root).map_err(|_| "integration::range_copy_lineage: cap_delete(root) failed")?;
    let late = cap_derive(copies[1], RIGHTS_ALL)
        .map_err(|_| "integration::range_copy_lineage: a copy after the root's delete failed")?;
    cap_delete(late).map_err(|_| "integration::range_copy_lineage: cap_delete(late) failed")?;
    Ok(())
}

fn funded_by_destination(ctx: &TestContext, source: u64) -> TestResult
{
    // One pool page: the copy's body takes it, and its slot has none.
    let cs = cap_create_cspace(ctx.memory_base, 2)
        .map_err(|_| "integration::range_copy_lineage: cap_create_cspace failed")?;
    let frame = crate::frame_pool::FrameGuard::new(ctx.aspace_cap);
    let result = match frame
    {
        Some(ref f) => outlives_funder(ctx, source, cs, f.cap()),
        None => Err("integration::range_copy_lineage: frame pool exhausted"),
    };
    cap_delete(cs).ok();
    result
}

fn outlives_funder(ctx: &TestContext, source: u64, cs: u64, frame: u64) -> TestResult
{
    if cap_copy(source, cs, RIGHTS_ALL) != Err(SyscallError::OutOfMemory as i64)
    {
        return Err("integration::range_copy_lineage: an unfunded copy was not refused");
    }
    pool_donate(frame, cs, 1)
        .map_err(|_| "integration::range_copy_lineage: augment of the funding CSpace failed")?;
    let copy = cap_copy(source, cs, RIGHTS_ALL)
        .map_err(|_| "integration::range_copy_lineage: a funded copy was refused")?;
    let moved = move_out(ctx, cs, copy)?;

    // The funder is gone (the caller deletes `cs` on every path; here first).
    cap_delete(cs).map_err(|_| "integration::range_copy_lineage: cap_delete(cs) failed")?;
    let frame_back = cap_info(frame, CAP_INFO_MEMORY_AVAILABLE).unwrap_or(0);
    let base_before = cap_info(ctx.memory_base, CAP_INFO_MEMORY_AVAILABLE).unwrap_or(0);
    let derived = cap_derive(moved, RIGHTS_ALL);
    if let Ok(d) = derived
    {
        cap_delete(d).ok();
    }
    cap_delete(moved).map_err(|_| "integration::range_copy_lineage: cap_delete(moved) failed")?;
    let base_after = cap_info(ctx.memory_base, CAP_INFO_MEMORY_AVAILABLE).unwrap_or(0);
    if frame_back != PAGE
    {
        return Err("integration::range_copy_lineage: a dead funder held a donation no body uses");
    }
    if derived.is_err()
    {
        return Err("integration::range_copy_lineage: a copy outliving its funder is unusable");
    }
    if Some(base_after) != base_before.checked_add(PAGE)
    {
        return Err("integration::range_copy_lineage: the kept arena page did not return");
    }
    Ok(())
}

/// Move `copy` (a handle in `cs`) into ktest's own `CSpace` from a thread
/// bound to `cs`; returns its new handle.
fn move_out(ctx: &TestContext, cs: u64, copy: u64) -> Result<u64, &'static str>
{
    let parent_cs = cap_copy(ctx.cspace_cap, cs, RIGHTS_ALL)
        .map_err(|_| "integration::range_copy_lineage: cap_copy(cspace) failed")?;
    let done = cap_create_notification(ctx.memory_base)
        .map_err(|_| "integration::range_copy_lineage: cap_create_notification failed")?;
    let result = (|| {
        let child_done = cap_copy(done, cs, syscall_abi::RIGHTS_NTF_NOTIFY)
            .map_err(|_| "integration::range_copy_lineage: cap_copy(done) failed")?;
        let th = cap_create_thread(ctx.memory_base, ctx.aspace_cap, cs, 0, 0, 0)
            .map_err(|_| "integration::range_copy_lineage: cap_create_thread failed")?;
        let mut guard = crate::spawn::SpawnedChild { th, cs: 0 };
        MOVED.store(0, Ordering::Relaxed);
        MOVER_COPY.store(copy, Ordering::Relaxed);
        MOVER_DEST.store(parent_cs, Ordering::Relaxed);
        MOVER_DONE.store(child_done, Ordering::Release);
        // SAFETY: `MOVER_STACK` is a static stack, reached only through `addr_of!`.
        let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(MOVER_STACK)) };
        // SAFETY: the stack is `MOVER_STACK`, this test's own `ChildStack`,
        // on which no other live thread runs (`ChildStack`'s rule).
        unsafe { crate::spawn::configure_and_start(&guard, mover_entry, stack_top, 0) }
            .map_err(|_| "integration::range_copy_lineage: configure_and_start failed")?;
        notification_wait(done).ok();
        guard.delete_thread().ok();
        let moved = MOVED.load(Ordering::Acquire);
        if moved & MOVED_OK == 0
        {
            return Err("integration::range_copy_lineage: the move out of the funder failed");
        }
        Ok(moved & !MOVED_OK)
    })();
    cap_delete(done).ok();
    result
}
