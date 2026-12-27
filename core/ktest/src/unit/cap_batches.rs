// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/unit/cap_batches.rs

//! Interrupts taken between the derivation-lock batches of the capability
//! syscalls whose length the caller chooses.
//!
//! A revoke works through a subtree the caller built and a dying `CSpace`'s
//! drain through the slots its holder filled, one bounded batch per hold of the
//! derivation lock, and the kernel takes interrupts between the batches
//! (core/kernel/docs/capability-internals.md § Global Derivation Lock). Each
//! case gives one capability [`CHILDREN`] children, 64 batches' worth, and
//! makes the call on the `crate::latency` rig: a TLB shootdown of the calling
//! CPU, issued from another CPU while the call runs, is acknowledged before the
//! call returns and within the rig's bound. No object reaches a reference count
//! of zero in the measured call apart from the drain case's `CSpace`, so the
//! call opens no other window (the drain case's late one, the dead `CSpace`'s
//! pool return, is answered by [`Measured::judged_by_first_half`]).

use syscall::{
    cap_copy, cap_create_cspace, cap_create_notification, cap_delete, cap_info, cap_move,
};
use syscall_abi::{CAP_INFO_CSPACE_USED, RIGHTS_ALL};

use crate::latency::{self, Call, Measured};
use crate::{TestContext, TestResult};

/// Children each case gives a capability: 64 batches of the kernel's
/// `MAX_REVOKE_EDITS` and `MAX_DRAIN_EDITS` (256 each).
const CHILDREN: u32 = 16_384;

/// A `CSpace` that holds copies of one capability, each a child of it; deleted
/// on drop.
pub(super) struct Children
{
    cspace: Owned,
    /// The slots the `CSpace` held before the copies.
    empty: u64,
}

impl Children
{
    /// Copy `parent` `count` times into a fresh `CSpace`, whose pool holds
    /// the slot pages that cover them and a spare page.
    pub(super) fn of(ctx: &TestContext, parent: u64, count: u32) -> Result<Self, &'static str>
    {
        let pages = crate::cspace_geometry::pages_to_cover(u64::from(count)).saturating_add(1);
        let mut children = Self {
            cspace: cap_create_cspace(ctx.memory_base, pages)
                .map(Owned)
                .map_err(|_| "cap_batches: create the children's CSpace failed")?,
            empty: 0,
        };
        children.empty = children.used()?;
        for copied in 0..count
        {
            if let Err(e) = cap_copy(parent, children.cspace.0, RIGHTS_ALL)
            {
                crate::log_u64("cap_batches copies_made=", u64::from(copied));
                crate::log_u64("cap_batches copy_error=", e.unsigned_abs());
                return Err("cap_batches: copy a child failed");
            }
        }
        Ok(children)
    }

    /// The slots the children's `CSpace` holds.
    fn used(&self) -> Result<u64, &'static str>
    {
        cap_info(self.cspace.0, CAP_INFO_CSPACE_USED)
            .map_err(|_| "cap_batches: cap_info(CSPACE_USED) failed")
    }

    /// Whether every child is gone from the `CSpace`.
    pub(super) fn all_gone(&self) -> Result<bool, &'static str>
    {
        Ok(self.used()? == self.empty)
    }
}

/// A capability of ktest's own `CSpace`, deleted on drop unless taken.
pub(super) struct Owned(pub(super) u64);

impl Owned
{
    /// Give the capability up to a call that consumed it.
    pub(super) fn take(&mut self)
    {
        self.0 = 0;
    }
}

impl Drop for Owned
{
    fn drop(&mut self)
    {
        if self.0 != 0
        {
            cap_delete(self.0).ok();
        }
    }
}

/// A fresh notification in ktest's own `CSpace`.
fn notification(ctx: &TestContext) -> Result<Owned, &'static str>
{
    cap_create_notification(ctx.memory_base)
        .map(Owned)
        .map_err(|_| "cap_batches: cap_create_notification failed")
}

/// Measure `call`, failing when the worker's call itself failed.
fn measure_ok(ctx: &TestContext, call: Call, what: &'static str) -> Result<Measured, &'static str>
{
    let m = latency::measure_call(ctx, call)?;
    if m.result == u64::MAX
    {
        return Err(what);
    }
    Ok(m)
}

/// Run `once` on a fresh fixture per call until the rig's attempts end,
/// then check the measure, logged as `line`.
fn run(line: &'static str, once: impl FnMut() -> Result<Measured, &'static str>) -> TestResult
{
    if !latency::cpus_present()
    {
        return Ok(());
    }
    let m = latency::attempt_until_acked(once)?;
    latency::check_measured(line, &m)
}

/// `SYS_CAP_REVOKE` of a notification with `CHILDREN` children deletes them
/// all, taking interrupts between its batches.
pub fn revoke_takes_interrupts(ctx: &TestContext) -> TestResult
{
    run("cap_batches call=cap_revoke", || {
        let root = notification(ctx)?;
        let children = Children::of(ctx, root.0, CHILDREN)?;
        let m = measure_ok(
            ctx,
            Call::Revoke(root.0),
            "cap_batches::revoke: the worker's revoke failed",
        )?;
        if !children.all_gone()?
        {
            return Err("cap_batches::revoke: a child outlived the revoke");
        }
        Ok(m)
    })
}

/// `SYS_CAP_DELETE` of the last capability to a `CSpace` holding `CHILDREN`
/// copies of a notification drains it, taking interrupts between the drain's
/// batches, and leaves a copy made of one of them in reach of the
/// notification's revoke.
pub fn cspace_drain_takes_interrupts(ctx: &TestContext) -> TestResult
{
    run("cap_batches call=cspace_drain", || {
        let root = notification(ctx)?;
        let mut children = Children::of(ctx, root.0, CHILDREN)?;
        let mut dying = Owned(
            cap_copy(root.0, ctx.cspace_cap, RIGHTS_ALL)
                .map_err(|_| "cap_batches::drain: copy the root failed")?,
        );
        let mut survivor = Owned(
            cap_copy(dying.0, ctx.cspace_cap, RIGHTS_ALL)
                .map_err(|_| "cap_batches::drain: copy the copy failed")?,
        );
        cap_move(dying.0, children.cspace.0)
            .map_err(|_| "cap_batches::drain: move the copy failed")?;
        dying.take();
        let m = latency::measure_call(ctx, Call::Delete(children.cspace.0));
        if latency::worker_results().map(|r| r.0) == Some(0)
        {
            children.cspace.take();
        }
        let m = m?;
        if m.result == u64::MAX
        {
            return Err("cap_batches::drain: the worker's delete failed");
        }
        syscall::notification_send(survivor.0, 1)
            .map_err(|_| "cap_batches::drain: the survivor went with the CSpace")?;
        syscall::cap_revoke(root.0).map_err(|_| "cap_batches::drain: revoke the root failed")?;
        if syscall::notification_send(survivor.0, 1).is_ok()
        {
            return Err("cap_batches::drain: the survivor left the reach of the root's revoke");
        }
        survivor.take();
        Ok(m.judged_by_first_half())
    })
}
