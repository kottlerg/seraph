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
//! call returns and within the rig's bound.
//!
//! No object reaches a reference count of zero in the measured revoke, so it
//! opens no other window. The delete of a `CSpace` opens others before its
//! drain (its scan for device capabilities) and after it (its release pass and
//! its pool return), so the drain case judges its call by a bracket around the
//! drain alone ([`latency::Bracket`]): only a probe acknowledged between the
//! drain's first batch and its last passes it.

use syscall::{
    cap_copy, cap_create_aspace, cap_create_cspace, cap_create_notification, cap_derive, cap_info,
    cap_move, cap_revoke_all, mmio_map,
};
use syscall_abi::{CAP_INFO_CSPACE_USED, CSPACE_IPC_RECV_RESERVE, RIGHTS_ALL, cap_handle_index};

use super::teardown_windows::{Owned, delete_bracketed, probe_page_cap, sole};
use crate::latency::{self, Call, Measured};
use crate::{TestContext, TestResult};

/// Children each case gives a capability: 64 batches of the kernel's
/// `MAX_REVOKE_EDITS` and `MAX_DRAIN_EDITS` (256 each).
const CHILDREN: u32 = 16_384;
/// The most children a later attempt's dying `CSpace` holds, 8 times
/// [`CHILDREN`]: an attempt inside which no probe was acknowledged grows the
/// next one's drain until it outlasts the probe's delay
/// (`latency::attempt_growing`).
const MOST_CHILDREN: u64 = 8 * CHILDREN as u64;
/// Notifications a copy of which marks one early slot of the dying `CSpace`
/// each ([`DrainStart`]). One is spent by each read of the bracket between the
/// `CSpace`'s scan for device capabilities and the end of the drain's first
/// batch, and a probe comes between two reads, which the worker's CPU answers
/// only at a window: it opens one between those two points.
const MARKS: usize = 8;
/// Pages of the address space the drain case maps its device capability into.
const DEVICE_SPACE_PAGES: u64 = 8;
/// The device mapping's address there, inside every paging mode's user range;
/// no thread runs in the space.
const DEVICE_VA: u64 = 0x8_0000_0000;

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
    /// Copy `parent` `count` times into a fresh `CSpace` with room for them.
    pub(super) fn of(ctx: &TestContext, parent: u64, count: u32) -> Result<Self, &'static str>
    {
        let children = Self::with_room(ctx, u64::from(count))?;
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

    /// A fresh `CSpace` whose pool holds its wrapper's page and the slot pages
    /// that cover `slots` capabilities and the receive reserve an insert
    /// leaves free.
    fn with_room(ctx: &TestContext, slots: u64) -> Result<Self, &'static str>
    {
        let covered = slots.saturating_add(CSPACE_IPC_RECV_RESERVE);
        let pages = crate::cspace_geometry::pages_to_cover(covered).saturating_add(1);
        let mut children = Self {
            cspace: cap_create_cspace(ctx.memory_base, pages)
                .map(Owned)
                .map_err(|_| "cap_batches: create the children's CSpace failed")?,
            empty: 0,
        };
        children.empty = children.used()?;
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

/// Whether a dying `CSpace`'s drain has made its first batch, read from
/// outside it.
///
/// A drained slot is out of the derivation tree while its object keeps the
/// reference until the release pass, which follows the whole drain. So the
/// revoke of a notification whose copy lies in such a slot does not free the
/// copy, and leaves the notification with a second reference; the revoke of one
/// whose copy is not yet drained frees it, and spends that notification.
struct DrainStart
{
    /// The address space the `CSpace`'s device capability is mapped into: sole
    /// once the scan before the drain has torn that capability's object down.
    /// Until then no mark is spent.
    device_space: Owned,
    marks: [Owned; MARKS],
    spent: usize,
    drained: bool,
}

impl DrainStart
{
    fn read(&mut self) -> Result<bool, &'static str>
    {
        if self.drained || !sole(self.device_space.0)?
        {
            return Ok(self.drained);
        }
        if let Some(mark) = self.marks.get(self.spent)
        {
            cap_revoke_all(mark.0).map_err(|_| "cap_batches::drain: revoke a mark failed")?;
            self.drained = !sole(mark.0)?;
            self.spent = self.spent.saturating_add(1);
        }
        Ok(self.drained)
    }
}

/// The dying `CSpace` of [`cspace_drain_takes_interrupts`], filled in slot
/// order, and what ktest reads and checks of it.
struct Draining
{
    dying: Owned,
    start: DrainStart,
    /// Its copy is in the first slot, whose release is the first step after
    /// the drain, with no interrupt window between the two.
    released: Owned,
    root: Owned,
    /// A copy of the root's copy that was moved into the `CSpace`.
    survivor: Owned,
}

impl Draining
{
    fn fill(ctx: &TestContext, count: u64) -> Result<Self, &'static str>
    {
        // The copies of `released` and the marks, the root's children, the
        // moved copy and the device capability.
        let others = (MARKS as u64).saturating_add(3);
        let children = Children::with_room(ctx, count.saturating_add(others))?;
        let into = children.cspace.0;
        let mut last = 0;
        // A fresh `CSpace` fills its slots in ascending order, on which the
        // bracket rests.
        let mut placed = |made: Result<u64, i64>| {
            let index = made
                .map(cap_handle_index)
                .map_err(|_| "cap_batches::drain: fill the CSpace failed")?;
            if index <= last
            {
                return Err("cap_batches::drain: a capability landed below an earlier one");
            }
            last = index;
            Ok(())
        };
        let released = notification(ctx)?;
        placed(cap_copy(released.0, into, RIGHTS_ALL))?;
        let mut marks = [const { Owned(0) }; MARKS];
        for mark in &mut marks
        {
            *mark = notification(ctx)?;
            placed(cap_copy(mark.0, into, RIGHTS_ALL))?;
        }
        let root = notification(ctx)?;
        for _ in 0..count
        {
            placed(cap_copy(root.0, into, RIGHTS_ALL))?;
        }
        let mut moved = Owned(
            cap_copy(root.0, ctx.cspace_cap, RIGHTS_ALL)
                .map_err(|_| "cap_batches::drain: copy the root failed")?,
        );
        let survivor = Owned(
            cap_copy(moved.0, ctx.cspace_cap, RIGHTS_ALL)
                .map_err(|_| "cap_batches::drain: copy the copy failed")?,
        );
        placed(cap_move(moved.0, into))?;
        moved.take();
        let device_space = Owned(
            cap_create_aspace(ctx.memory_base, DEVICE_SPACE_PAGES)
                .map_err(|_| "cap_batches::drain: create the device's space failed")?,
        );
        let mut device = Owned(
            cap_derive(probe_page_cap(ctx)?, RIGHTS_ALL)
                .map_err(|_| "cap_batches::drain: derive the device capability failed")?,
        );
        // SAFETY: the space is fresh and no thread runs in it, so nothing reads
        // the mapping and no Rust object of ktest is at the address
        // (`mmio_map` § Safety).
        unsafe { mmio_map(device_space.0, device.0, DEVICE_VA, 0) }
            .map_err(|_| "cap_batches::drain: map the device capability failed")?;
        placed(cap_move(device.0, into))?;
        device.take();
        if sole(released.0)? || sole(device_space.0)?
        {
            return Err("cap_batches::drain: a copy or a mapping took no reference");
        }
        Ok(Self {
            dying: children.cspace,
            start: DrainStart {
                device_space,
                marks,
                spent: 0,
                drained: false,
            },
            released,
            root,
            survivor,
        })
    }
}

/// `SYS_CAP_DELETE` of the last capability to a `CSpace` holding `CHILDREN`
/// copies of a notification (more, up to [`MOST_CHILDREN`], once a call was too
/// short for the probe's delay) drains it, taking interrupts between the
/// drain's batches, and leaves a copy made of one of them in reach of the
/// notification's revoke. The bracket begins once a revoke shows the drain's
/// first batch made ([`DrainStart`]) and ends once the `CSpace`'s first slot is
/// released. A call in which no mark's revoke fell after the first batch and
/// before the drain's end begins no bracket, and is inconclusive.
pub fn cspace_drain_takes_interrupts(ctx: &TestContext) -> TestResult
{
    if !latency::cpus_present()
    {
        return Ok(());
    }
    let m = latency::attempt_growing(u64::from(CHILDREN), MOST_CHILDREN, |count| {
        let Draining {
            mut dying,
            mut start,
            released,
            root,
            mut survivor,
        } = Draining::fill(ctx, count)?;
        let m = delete_bracketed(
            ctx,
            &mut dying,
            || start.read(),
            || sole(released.0),
            "cap_batches::drain: the worker's delete failed",
        )?;
        if !sole(released.0)?
        {
            return Err("cap_batches::drain: a copy outlived its CSpace");
        }
        syscall::notification_send(survivor.0, 1)
            .map_err(|_| "cap_batches::drain: the survivor went with the CSpace")?;
        cap_revoke_all(root.0).map_err(|_| "cap_batches::drain: revoke the root failed")?;
        if syscall::notification_send(survivor.0, 1).is_ok()
        {
            return Err("cap_batches::drain: the survivor left the reach of the root's revoke");
        }
        survivor.take();
        Ok(m)
    })?;
    latency::check_measured("cap_batches call=cspace_drain", &m)
}
