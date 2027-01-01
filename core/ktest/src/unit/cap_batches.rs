// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/unit/cap_batches.rs

//! Interrupts taken between the derivation-lock batches of a dying `CSpace`'s
//! drain.
//!
//! The drain works through the slots its holder filled, one bounded batch per
//! hold of the derivation lock, and the kernel takes interrupts between the
//! batches (core/kernel/docs/capability-internals.md § Global Derivation Lock).
//! The case fills a `CSpace` with at least [`CHILDREN`] copies of one
//! capability, 64 batches' worth, and deletes it on the `crate::latency` rig: a
//! TLB shootdown of the calling CPU, issued from another CPU while the call
//! runs, is acknowledged before the call returns and within the rig's bound.
//! One call of `SYS_CAP_REVOKE` makes one batch, so it has no such windows;
//! `unit::revoke_calls` counts what it frees.
//!
//! The delete opens other windows before its drain (its scan for device
//! capabilities) and after it (its release pass and its pool return), so the
//! case judges its call by a bracket around the drain alone
//! ([`latency::Bracket`]): only a probe acknowledged between the drain's first
//! batch and its last passes it.

use core::cell::RefCell;

use syscall::{
    cap_copy, cap_create_aspace, cap_create_cspace, cap_create_notification, cap_derive, cap_info,
    cap_move, cap_revoke_all, mmio_map,
};
use syscall_abi::{CAP_INFO_CSPACE_USED, CSPACE_IPC_RECV_RESERVE, RIGHTS_ALL, cap_handle_index};

use super::teardown_windows::{Owned, delete_bracketed, probe_page_cap, sole};
use crate::latency;
use crate::{TestContext, TestResult};

/// Copies the first call's `CSpace` holds: 64 batches of the kernel's
/// `MAX_DRAIN_EDITS` (256).
const CHILDREN: u32 = 16_384;
/// The most children a later attempt's dying `CSpace` holds, 8 times
/// [`CHILDREN`]: an attempt inside which no probe was acknowledged grows the
/// next one's drain until it outlasts the probe's delay
/// (`latency::attempt_growing`).
const MOST_CHILDREN: u64 = 8 * CHILDREN as u64;
/// Notifications a copy of which marks one early slot of the dying `CSpace`
/// each ([`DrainMarks`]). One is spent by each read of the bracket between the
/// `CSpace`'s scan for device capabilities and the end of the drain's first
/// batch, and a probe comes between two reads, which the worker's CPU answers
/// only at a window: it opens one between those two points.
const MARKS: usize = 8;
/// Notifications a copy of which marks one of the last slots of the dying
/// `CSpace` each ([`DrainMarks`]). A probe issued inside the drain is judged by the
/// two reads of the drain's end around it, each of which spends one, and the
/// first such probe decides the call.
const END_MARKS: usize = 2;
/// Pages of the address space the drain case maps its device capability into.
const DEVICE_SPACE_PAGES: u64 = 8;
/// The device mapping's address there, inside every paging mode's user range;
/// no thread runs in the space.
const DEVICE_VA: u64 = 0x8_0000_0000;

/// A `CSpace` that holds copies of capabilities, each a child of what it
/// copies; deleted on drop.
pub(crate) struct Children
{
    cspace: Owned,
    /// The slots the `CSpace` held before the copies.
    empty: u64,
}

impl Children
{
    /// Copy `parent` `count` times into a fresh `CSpace` with room for them.
    pub(crate) fn of(ctx: &TestContext, parent: u64, count: u32) -> Result<Self, &'static str>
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
    pub(crate) fn with_room(ctx: &TestContext, slots: u64) -> Result<Self, &'static str>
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

    /// The handle of the children's `CSpace`.
    pub(crate) fn cspace(&self) -> u64
    {
        self.cspace.0
    }

    /// The slots the children's `CSpace` holds.
    fn used(&self) -> Result<u64, &'static str>
    {
        cap_info(self.cspace.0, CAP_INFO_CSPACE_USED)
            .map_err(|_| "cap_batches: cap_info(CSPACE_USED) failed")
    }

    /// The children the `CSpace` still holds.
    pub(crate) fn held(&self) -> Result<u64, &'static str>
    {
        Ok(self.used()?.saturating_sub(self.empty))
    }

    /// Whether every child is gone from the `CSpace`.
    pub(crate) fn all_gone(&self) -> Result<bool, &'static str>
    {
        Ok(self.held()? == 0)
    }
}

/// A fresh notification in ktest's own `CSpace`.
fn notification(ctx: &TestContext) -> Result<Owned, &'static str>
{
    cap_create_notification(ctx.memory_base)
        .map(Owned)
        .map_err(|_| "cap_batches: cap_create_notification failed")
}

/// Whether a dying `CSpace`'s drain has made its first batch, and its last one
/// that holds a slot, read from outside it.
///
/// A drained slot is out of the derivation tree while its object keeps the
/// reference until the release pass, which follows the whole drain. So the
/// revoke of a notification whose copy lies in such a slot does not free the
/// copy, and leaves the notification with a second reference; the revoke of one
/// whose copy is not yet drained frees it, and spends that notification. The
/// drain takes the slots in ascending order, so a mark in one of the first
/// slots shows its first batch made, and one in the last slots its last, before
/// any window the kernel opens after that batch.
///
/// The release pass takes the slots in ascending order too. Once it has dropped
/// a last mark's copy, that mark reads as one whose copy is not yet drained; the
/// first mark that showed the drain begun has lost its copy by then, which tells
/// the two apart.
struct DrainMarks
{
    /// The address space the `CSpace`'s device capability is mapped into: sole
    /// once the scan before the drain has torn that capability's object down.
    /// Until then no mark is spent.
    device_space: Owned,
    first: Marks<MARKS>,
    last: Marks<END_MARKS>,
}

impl DrainMarks
{
    /// Whether the drain has made its first batch.
    fn begun(&mut self) -> Result<bool, &'static str>
    {
        if self.first.drained || !sole(self.device_space.0)?
        {
            return Ok(self.first.drained);
        }
        self.first.read()
    }

    /// Whether the drain has made the last batch that holds a slot. The rig
    /// reads it after every probe, so no mark is spent until [`begun`] has
    /// read true. Once every mark is spent nothing tells, and the drain counts
    /// as ended: a later probe then shows nothing, and passes nothing.
    ///
    /// [`begun`]: Self::begun
    fn ended(&mut self) -> Result<bool, &'static str>
    {
        if !self.first.drained
        {
            return Ok(false);
        }
        if self.last.spent()
        {
            return Ok(true);
        }
        // The first mark is read after the last one, so a copy the release pass
        // dropped before that read is seen here as gone.
        Ok(self.last.read()? || self.first.drained_copy_dropped()?)
    }

    /// Whether the release pass has dropped every mark's copy.
    fn released(&self) -> Result<bool, &'static str>
    {
        Ok(self.first.all_sole()? && self.last.all_sole()?)
    }
}

/// Notifications with one copy each in the dying `CSpace`, spent in order.
struct Marks<const N: usize>
{
    notifications: [Owned; N],
    /// How many a revoke has been made of.
    read: usize,
    /// A revoke has shown a copy drained; it stays so.
    drained: bool,
}

impl<const N: usize> Marks<N>
{
    /// `N` fresh notifications, each copied into the `CSpace` `into`; `placed`
    /// checks each copy's slot.
    fn place(
        ctx: &TestContext,
        into: u64,
        placed: &mut impl FnMut(Result<u64, i64>) -> TestResult,
    ) -> Result<Self, &'static str>
    {
        let mut marks = [const { Owned(0) }; N];
        for mark in &mut marks
        {
            *mark = notification(ctx)?;
            placed(cap_copy(mark.0, into, RIGHTS_ALL))?;
            if sole(mark.0)?
            {
                return Err("cap_batches::drain: a copy took no reference");
            }
        }
        Ok(Self {
            notifications: marks,
            read: 0,
            drained: false,
        })
    }

    /// Whether the next mark's copy, or an earlier one's, is drained; spends
    /// that mark.
    fn read(&mut self) -> Result<bool, &'static str>
    {
        if !self.drained
            && let Some(mark) = self.notifications.get(self.read)
        {
            cap_revoke_all(mark.0).map_err(|_| "cap_batches::drain: revoke a mark failed")?;
            self.drained = !sole(mark.0)?;
            self.read = self.read.saturating_add(1);
        }
        Ok(self.drained)
    }

    /// Whether the release pass has dropped the copy a revoke showed drained;
    /// false while none has.
    fn drained_copy_dropped(&self) -> Result<bool, &'static str>
    {
        // The mark that showed it is the last one read.
        let shown = self.read.checked_sub(1);
        match shown.and_then(|at| self.notifications.get(at))
        {
            Some(mark) if self.drained => sole(mark.0),
            _ => Ok(false),
        }
    }

    /// Whether no mark is left to read.
    fn spent(&self) -> bool
    {
        self.read >= N
    }

    /// Whether each mark's notification has no reference but ktest's.
    fn all_sole(&self) -> Result<bool, &'static str>
    {
        self.notifications
            .iter()
            .try_fold(true, |all, mark| Ok(all && sole(mark.0)?))
    }
}

/// The dying `CSpace` of [`cspace_drain_takes_interrupts`], filled in slot
/// order, and what ktest reads and checks of it.
struct Draining
{
    dying: Owned,
    marks: DrainMarks,
    root: Owned,
    /// A copy of the root's copy that was moved into the `CSpace`.
    survivor: Owned,
}

impl Draining
{
    fn fill(ctx: &TestContext, count: u64) -> Result<Self, &'static str>
    {
        // The marks' copies, the moved copy and the device capability, beside
        // the root's children.
        let others = (MARKS as u64)
            .saturating_add(END_MARKS as u64)
            .saturating_add(2);
        let children = Children::with_room(ctx, count.saturating_add(others))?;
        let into = children.cspace.0;
        let mut previous = 0;
        // A fresh `CSpace` fills its slots in ascending order, on which the
        // bracket rests.
        let mut placed = |made: Result<u64, i64>| {
            let index = made
                .map(cap_handle_index)
                .map_err(|_| "cap_batches::drain: fill the CSpace failed")?;
            if index <= previous
            {
                return Err("cap_batches::drain: a capability landed below an earlier one");
            }
            previous = index;
            Ok(())
        };
        let first = Marks::place(ctx, into, &mut placed)?;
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
        if sole(device_space.0)?
        {
            return Err("cap_batches::drain: a mapping took no reference");
        }
        let last = Marks::place(ctx, into, &mut placed)?;
        Ok(Self {
            dying: children.cspace,
            marks: DrainMarks {
                device_space,
                first,
                last,
            },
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
/// first batch made and ends once one shows its last made ([`DrainMarks`]). A
/// call in which no mark's revoke fell after the first batch and before the
/// drain's end begins no bracket, and is inconclusive.
pub fn cspace_drain_takes_interrupts(ctx: &TestContext) -> TestResult
{
    if !latency::cpus_present()
    {
        return Ok(());
    }
    let m = latency::attempt_growing(u64::from(CHILDREN), MOST_CHILDREN, |count| {
        let Draining {
            mut dying,
            marks,
            root,
            mut survivor,
        } = Draining::fill(ctx, count)?;
        let marks = RefCell::new(marks);
        let m = delete_bracketed(
            ctx,
            &mut dying,
            || marks.borrow_mut().begun(),
            || marks.borrow_mut().ended(),
            "cap_batches::drain: the worker's delete failed",
        )?;
        if !marks.borrow().released()?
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
