// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/unit/teardown_windows.rs

//! Interrupts taken inside the teardowns whose length an owner chose.
//!
//! The dealloc cascade takes the interrupts pending on its CPU between two
//! teardowns, and a dying `CSpace`'s release pass, a death-observer chain's
//! release, an address space's frame release and an `Mmio` object's mapping
//! withdrawal take them between bounded batches
//! (core/kernel/docs/capability-internals.md § Teardown), and so does an
//! exiting thread's death posts to its observers
//! (core/kernel/docs/scheduling-internals.md, Thread death observers). Each
//! case builds one such stretch well past one batch, deletes its owner (or,
//! for the death posts, exits) on the `crate::latency` rig, and judges the call by a [`Bracket`] around the
//! stretch: two reads of state the stretch changes at its first and its last
//! step, so that only a probe acknowledged between the two passes the case,
//! and the other windows of the same call (a `CSpace`'s drain, its arena-page
//! pass and its pool return, a thread's or an address space's teardown gates)
//! pass none.
//!
//! Two cases hold the first probe issued inside the observer release and
//! inside the death posts for longer than the whole call, as a host that keeps
//! the probe's CPU off would, and check that the rig judges such a call
//! inconclusive rather than failed ([`latency::Bracket`]).
//!
//! The sort of a dying `CSpace`'s kept arena pages, their leases and the
//! release of its holds on them change nothing a guest can read while they
//! run, so their batching is checked by the kernel's host tests instead.

use core::cell::Cell;

use init_protocol::{CapType, InitInfo};
use syscall::{
    cap_bind_death, cap_copy, cap_create_aspace, cap_create_cspace, cap_create_endpoint,
    cap_create_notification, cap_create_thread, cap_delete, cap_derive, cap_info,
    cap_info_memory_mappings, cap_move, event_queue_create_observed, event_try_recv_death, mem_map,
    memory_merge, memory_split, mmio_map, pool_donate, system_info,
};
use syscall_abi::{
    CAP_INFO_MEMORY_AVAILABLE, CAP_INFO_MEMORY_SIZE, CAP_INFO_SOLE_REFERENCE,
    CSPACE_IPC_RECV_RESERVE, MAP_WRITABLE, PAGE_SIZE, RIGHTS_ALL, SystemInfoType,
};

use crate::latency::{self, Bracket, Call, Measured};
use crate::{TestContext, TestResult};

/// Endpoints whose last capabilities the cascade case's first dying `CSpace`
/// holds: as many teardowns, each popped from the cascade.
const ENDPOINTS: u64 = 4096;
/// The most endpoints a later attempt's dying `CSpace` holds, 32 times
/// [`ENDPOINTS`]: an attempt inside which no probe was acknowledged grows the
/// next one's cascade until the call outlasts the probe's delay
/// (`latency::attempt_growing`), within 16 MiB of endpoints at the 128-byte
/// size class of up to 192 CPUs.
const MOST_ENDPOINTS: u64 = 32 * ENDPOINTS;
/// Pages of margin the cascade case's Memory piece holds beyond the pages its
/// endpoints take ([`endpoint_piece_pages`]).
const ENDPOINT_PIECE_MARGIN_PAGES: u64 = 64;
/// Copies of one notification between the release-pass case's first and last
/// slots: 293 slot leaves, 73 batches of the kernel's `RELEASE_BATCH_LEAVES`.
const RELEASED_COPIES: u32 = 16_384;
/// Death-observer nodes of the bulk queue the observer and death-post cases
/// bind first, 64 batches of the kernel's `OBSERVER_BATCH_NODES`.
const OBSERVERS: u64 = 4096;
/// The most bulk nodes a later attempt of those cases binds, 64 times
/// [`OBSERVERS`] (10 MiB of 40-byte nodes, within the kernel's
/// `EVENT_QUEUE_MAX_CAPACITY`): an attempt inside which no probe was
/// acknowledged grows the next one's chain until the call outlasts the probe's
/// delay (`latency::attempt_growing`).
const MOST_OBSERVERS: u64 = 64 * OBSERVERS;
/// Pages of the region the frame-release case maps, one leaf table's worth.
const REGION_PAGES: u64 = 512;
/// Leaf tables the frame-release case fills, each a window apart.
const MAPPED_TABLES: u64 = 256;
/// Pages of the frame-release case's address space: its leaf tables, the
/// tables above them, and the pool's spare.
const MAPPED_ASPACE_PAGES: u64 = MAPPED_TABLES + 16;
/// Mappings of the `Mmio` case's object into its bulk address space at its
/// first attempt, each a record the withdrawal visits a window apart.
const BULK_MAPPINGS: u64 = 1024;
/// The most bulk mappings a later attempt of the `Mmio` case makes, 8 times
/// [`BULK_MAPPINGS`]: an attempt inside which no probe was acknowledged grows
/// the next one's withdrawal until the call outlasts the probe's delay
/// (`latency::attempt_growing`). Each map scans the object's records, so a
/// fixture's setup grows with the square of its mappings: 64 times the first
/// attempt's at this ceiling.
const MOST_BULK_MAPPINGS: u64 = 8 * BULK_MAPPINGS;
/// Pages of the `Mmio` case's bulk address space beyond one page table per
/// [`REGION_PAGES`] of its mappings: the tables above them and the pool's
/// spare.
const BULK_SPACE_EXTRA_PAGES: u64 = 14;
/// Bulk mappings made before the `Mmio` case's last address space's: the
/// inline records but the first, and the first spill chunk but its last
/// record, so that the last address space holds the record the withdrawal
/// visits last (the oldest chunk's last).
const BULK_BEFORE_LAST: u64 = 3 + 6;
/// Base of the mappings in the fresh address spaces the frame-release and
/// `Mmio` cases make, inside every paging mode's user range; no thread runs
/// in them.
const SPACE_VA: u64 = 0x8_0000_0000;
/// Bytes one leaf table maps.
const TABLE_SPAN: u64 = REGION_PAGES * PAGE_SIZE;

/// A capability of ktest's own `CSpace`, deleted on drop unless taken.
pub(crate) struct Owned(pub(crate) u64);

impl Owned
{
    /// Give the capability up to a call that consumed it.
    pub(crate) fn take(&mut self)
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

/// A Memory piece split off the top of `memory_base`, merged back on drop
/// (`SYS_MEMORY_MERGE` takes a piece whose retyped objects are all freed and
/// whose mappings are all gone).
pub(crate) struct Piece<'a>
{
    ctx: &'a TestContext,
    pub(crate) cap: u64,
}

impl<'a> Piece<'a>
{
    pub(crate) fn split(ctx: &'a TestContext, pages: u64) -> Result<Self, &'static str>
    {
        let size = cap_info(ctx.memory_base, CAP_INFO_MEMORY_SIZE)
            .map_err(|_| "teardown_windows: cap_info(memory_base, SIZE) failed")?;
        let keep = pages
            .checked_mul(PAGE_SIZE)
            .and_then(|bytes| size.checked_sub(bytes))
            .ok_or("teardown_windows: memory_base is smaller than the piece")?;
        let cap = memory_split(ctx.memory_base, keep)
            .map_err(|_| "teardown_windows: split the piece off memory_base failed")?;
        Ok(Self { ctx, cap })
    }
}

impl Drop for Piece<'_>
{
    fn drop(&mut self)
    {
        if memory_merge(self.ctx.memory_base, self.cap).is_err()
        {
            crate::log("teardown_windows: a piece did not merge back into memory_base");
        }
    }
}

/// Whether `cap` is the only reference to its object.
pub(super) fn sole(cap: u64) -> Result<bool, &'static str>
{
    cap_info(cap, CAP_INFO_SOLE_REFERENCE)
        .map(|answer| answer == 1)
        .map_err(|_| "teardown_windows: cap_info(SOLE_REFERENCE) failed")
}

/// Available bytes of the Memory capability `cap`.
fn available(cap: u64) -> Result<u64, &'static str>
{
    cap_info(cap, CAP_INFO_MEMORY_AVAILABLE)
        .map_err(|_| "teardown_windows: cap_info(MEMORY_AVAILABLE) failed")
}

/// User leaves naming a page of the `REGION_PAGES`-page region `cap`.
fn mappings(cap: u64) -> Result<u64, &'static str>
{
    cap_info_memory_mappings(cap, 0, REGION_PAGES)
        .map_err(|_| "teardown_windows: cap_info(MEMORY_MAPPINGS) failed")
}

/// Have the worker delete `owner`, the last capability to the stretch's
/// owner, judged by the stretch `begun` and `ended` bracket; `owner` is
/// taken when the delete consumed it.
pub(crate) fn delete_bracketed(
    ctx: &TestContext,
    owner: &mut Owned,
    mut begun: impl FnMut() -> Result<bool, &'static str>,
    mut ended: impl FnMut() -> Result<bool, &'static str>,
    what: &'static str,
) -> Result<Measured, &'static str>
{
    let mut bracket = Bracket {
        begun: &mut begun,
        ended: &mut ended,
    };
    let m = latency::measure_bracketed(ctx, Call::Delete(owner.0), &mut bracket);
    if latency::worker_results().map(|r| r.0) == Some(0)
    {
        owner.take();
    }
    let m = m?;
    if m.result == u64::MAX
    {
        return Err(what);
    }
    Ok(m)
}

/// Run `once` on a fresh fixture per call until the rig's attempts end,
/// then check the measure, logged as `line`.
pub(crate) fn run(
    line: &'static str,
    once: impl FnMut() -> Result<Measured, &'static str>,
) -> TestResult
{
    let m = latency::attempt_until_acked(once)?;
    latency::check_measured(line, &m)
}

/// Pages of the Memory piece the cascade case retypes `endpoints` endpoints
/// from: that many of this boot's debit
/// (`SystemInfoType::EndpointRetypeBytes`, which the CPU count sizes) in its
/// size class, and [`ENDPOINT_PIECE_MARGIN_PAGES`].
fn endpoint_piece_pages(endpoints: u64) -> Result<u64, &'static str>
{
    let debit = system_info(SystemInfoType::EndpointRetypeBytes as u64)
        .map_err(|_| "teardown_windows::cascade: system_info(EndpointRetypeBytes) failed")?;
    syscall_abi::retype_class_bytes(debit)
        .checked_mul(endpoints)
        .map(|bytes| bytes.div_ceil(PAGE_SIZE))
        .and_then(|pages| pages.checked_add(ENDPOINT_PIECE_MARGIN_PAGES))
        .ok_or("teardown_windows::cascade: the endpoint piece's size overflows")
}

/// The dealloc cascade of a `CSpace` holding the last capabilities to
/// [`ENDPOINTS`] endpoints, or to more up to [`MOST_ENDPOINTS`] once a
/// call was too short for the probe's delay, takes interrupts between their
/// teardowns. Each call's endpoints are retyped from a piece of their own,
/// whose available bytes rise at the first teardown and are whole again at
/// the last.
pub fn cascade_takes_interrupts(ctx: &TestContext) -> TestResult
{
    if !latency::cpus_present()
    {
        return Ok(());
    }
    let m = latency::attempt_growing(ENDPOINTS, MOST_ENDPOINTS, |endpoints| {
        cascade_once(ctx, endpoints)
    })?;
    latency::check_measured("teardown_windows call=cascade", &m)
}

/// One call of [`cascade_takes_interrupts`] over `endpoints` endpoints, on a
/// fresh fixture.
fn cascade_once(ctx: &TestContext, endpoints: u64) -> Result<Measured, &'static str>
{
    // Declared before the dying `CSpace`, so that it is merged back only after
    // the `CSpace`, and with it every endpoint, is gone.
    let piece = Piece::split(ctx, endpoint_piece_pages(endpoints)?)?;
    let whole = available(piece.cap)?;
    // Each move keeps the receive reserve free after it, and page 0 of the
    // donation is the CSpace's wrapper.
    let pages =
        crate::cspace_geometry::pages_to_cover(endpoints.saturating_add(CSPACE_IPC_RECV_RESERVE))
            .saturating_add(1);
    let mut dying = Owned(
        cap_create_cspace(ctx.memory_base, pages)
            .map_err(|_| "teardown_windows::cascade: create the dying CSpace failed")?,
    );
    for _ in 0..endpoints
    {
        let endpoint = cap_create_endpoint(piece.cap)
            .map_err(|_| "teardown_windows::cascade: create an endpoint failed")?;
        if cap_move(endpoint, dying.0).is_err()
        {
            cap_delete(endpoint).ok();
            return Err("teardown_windows::cascade: move an endpoint failed");
        }
    }
    let held = available(piece.cap)?;
    let m = delete_bracketed(
        ctx,
        &mut dying,
        || Ok(available(piece.cap)? != held),
        || Ok(available(piece.cap)? == whole),
        "teardown_windows::cascade: the worker's delete failed",
    )?;
    if available(piece.cap)? != whole
    {
        return Err("teardown_windows::cascade: an endpoint outlived its CSpace");
    }
    Ok(m)
}

/// A dying `CSpace`'s release pass over [`RELEASED_COPIES`] copies takes
/// interrupts between its batches of slot leaves. The pass visits the slots
/// in order: the copy of `first` at the first slot, whose release leaves
/// ktest's `first` sole, and the copy of `last` past every bulk copy.
pub fn release_pass_takes_interrupts(ctx: &TestContext) -> TestResult
{
    if !latency::cpus_present()
    {
        return Ok(());
    }
    run("teardown_windows call=release_pass", || {
        let notification = || {
            cap_create_notification(ctx.memory_base)
                .map(Owned)
                .map_err(|_| "teardown_windows::release_pass: create a notification failed")
        };
        let (first, last, bulk) = (notification()?, notification()?, notification()?);
        // The copies of `first`, `last` and `bulk`, and the slots a general
        // insert leaves free.
        let slots = u64::from(RELEASED_COPIES)
            .saturating_add(2)
            .saturating_add(CSPACE_IPC_RECV_RESERVE);
        let pages = crate::cspace_geometry::pages_to_cover(slots).saturating_add(1);
        let mut dying = Owned(
            cap_create_cspace(ctx.memory_base, pages)
                .map_err(|_| "teardown_windows::release_pass: create the dying CSpace failed")?,
        );
        let copy = |cap: u64| {
            cap_copy(cap, dying.0, RIGHTS_ALL)
                .map(syscall_abi::cap_handle_index)
                .map_err(|_| "teardown_windows::release_pass: copy a capability failed")
        };
        // A fresh `CSpace` fills its slots in ascending order; the pass's
        // bracket rests on it.
        let mut index = copy(first.0)?;
        for cap in core::iter::repeat_n(bulk.0, RELEASED_COPIES as usize).chain([last.0])
        {
            let next = copy(cap)?;
            if next <= index
            {
                return Err("teardown_windows::release_pass: a copy landed below an earlier one");
            }
            index = next;
        }
        if sole(first.0)? || sole(last.0)?
        {
            return Err("teardown_windows::release_pass: a copy did not take a reference");
        }
        let m = delete_bracketed(
            ctx,
            &mut dying,
            || sole(first.0),
            || sole(last.0),
            "teardown_windows::release_pass: the worker's delete failed",
        )?;
        if !sole(first.0)? || !sole(last.0)?
        {
            return Err("teardown_windows::release_pass: a copy outlived its CSpace");
        }
        Ok(m)
    })
}

/// A dying thread's release of its death-observer chain takes interrupts
/// between its batches of nodes. The chain is walked newest binding first:
/// `first`'s binding, made last, then [`OBSERVERS`] bindings of a bulk
/// queue (more, up to [`MOST_OBSERVERS`], once a call was too short for the
/// probe's delay), then `last`'s, made first; each queue is sole once its
/// node's reference is released.
pub fn observer_release_takes_interrupts(ctx: &TestContext) -> TestResult
{
    if !latency::cpus_present()
    {
        return Ok(());
    }
    let m = latency::attempt_growing(OBSERVERS, MOST_OBSERVERS, |observers| {
        observer_release_once(ctx, observers)
    })?;
    latency::check_measured("teardown_windows call=observer_release", &m)
}

/// A delete of [`observer_release_takes_interrupts`]'s thread whose first
/// probe inside the release the host held off for longer than the whole call
/// is judged inconclusive, not a release with interrupts masked
/// ([`latency::Bracket`]).
pub fn observer_release_held_probe_is_inconclusive(ctx: &TestContext) -> TestResult
{
    if !latency::cpus_present()
    {
        return Ok(());
    }
    let m = latency::attempt_held(OBSERVERS, MOST_OBSERVERS, |observers| {
        observer_release_once(ctx, observers)
    })?;
    held_probe_judged("teardown_windows call=observer_release_held", &m)
}

/// One call of [`observer_release_takes_interrupts`] with `observers` bulk
/// bindings, on a fresh fixture.
fn observer_release_once(ctx: &TestContext, observers: u64) -> Result<Measured, &'static str>
{
    let queue = |nodes: u64| {
        let nodes = u32::try_from(nodes)
            .map_err(|_| "teardown_windows::observer_release: observer count out of range")?;
        event_queue_create_observed(ctx.memory_base, 1, nodes)
            .map(Owned)
            .map_err(|_| "teardown_windows::observer_release: create a queue failed")
    };
    let (first, last, bulk) = (queue(1)?, queue(1)?, queue(observers)?);
    let mut thread = Owned(
        cap_create_thread(ctx.memory_base, ctx.aspace_cap, ctx.cspace_cap, 0, 0, 0)
            .map_err(|_| "teardown_windows::observer_release: create the thread failed")?,
    );
    let bind = |queue: u64, correlator: u64| {
        cap_bind_death(thread.0, queue, correlator)
            .map_err(|_| "teardown_windows::observer_release: bind an observer failed")
    };
    bind(last.0, 0)?;
    for correlator in 0..observers
    {
        bind(bulk.0, correlator)?;
    }
    bind(first.0, 0)?;
    if sole(first.0)? || sole(last.0)?
    {
        return Err("teardown_windows::observer_release: a binding took no reference");
    }
    let m = delete_bracketed(
        ctx,
        &mut thread,
        || sole(first.0),
        || sole(last.0),
        "teardown_windows::observer_release: the worker's delete failed",
    )?;
    if !sole(first.0)? || !sole(last.0)?
    {
        return Err("teardown_windows::observer_release: a binding outlived its thread");
    }
    Ok(m)
}

/// Log `m`, the measure of a call whose first probe inside its stretch was
/// held for longer than the whole call (`latency::attempt_held`), as
/// `call` (a log line naming it), and check that it was judged inconclusive.
fn held_probe_judged(call: &'static str, m: &Measured) -> TestResult
{
    crate::log(call);
    crate::log_u64("latency span_us=", m.span_us);
    crate::log_u64("latency acked_inside=", u64::from(m.acked_inside));
    crate::log_u64("latency inconclusive=", u64::from(m.inconclusive));
    if m.acked_inside
    {
        return Err("teardown_windows: a probe held past its call was acknowledged inside it");
    }
    if !m.inconclusive
    {
        return Err("teardown_windows: a call whose probe was held past it was judged conclusive");
    }
    Ok(())
}

/// An address space's teardown lowers the frame-map count of every leaf it
/// maps, taking interrupts between its page tables: a region mapped into
/// [`MAPPED_TABLES`] leaf tables, whose mapping count falls at the first
/// leaf and reaches zero at the last.
pub fn frame_release_takes_interrupts(ctx: &TestContext) -> TestResult
{
    if !latency::cpus_present()
    {
        return Ok(());
    }
    let region = Piece::split(ctx, REGION_PAGES)?;
    let full = MAPPED_TABLES
        .checked_mul(REGION_PAGES)
        .ok_or("teardown_windows::frame_release: mapping count out of range")?;
    run("teardown_windows call=frame_release", || {
        let mut space = Owned(
            cap_create_aspace(ctx.memory_base, MAPPED_ASPACE_PAGES)
                .map_err(|_| "teardown_windows::frame_release: create the space failed")?,
        );
        for table in 0..MAPPED_TABLES
        {
            let va = table
                .checked_mul(TABLE_SPAN)
                .and_then(|offset| SPACE_VA.checked_add(offset))
                .ok_or("teardown_windows::frame_release: mapping address out of range")?;
            // SAFETY: the space is fresh and no thread runs in it, so no Rust
            // object or IPC page of ktest is at the address; the region holds
            // none either (a piece split off for the case).
            unsafe { mem_map(region.cap, space.0, va, 0, REGION_PAGES, MAP_WRITABLE) }
                .map_err(|_| "teardown_windows::frame_release: map the region failed")?;
        }
        if mappings(region.cap)? != full
        {
            return Err("teardown_windows::frame_release: a leaf was not counted");
        }
        let m = delete_bracketed(
            ctx,
            &mut space,
            || Ok(mappings(region.cap)? < full),
            || Ok(mappings(region.cap)? == 0),
            "teardown_windows::frame_release: the worker's delete failed",
        )?;
        if mappings(region.cap)? != 0
        {
            return Err("teardown_windows::frame_release: a leaf outlived its space");
        }
        Ok(m)
    })
}

/// A dead `Mmio` object's withdrawal of its mappings takes interrupts
/// between its records. The object is a derivation of the side-effect-free
/// register page (`crate::arch::MMIO_PROBE_PHYS`) mapped into three fresh
/// address spaces: `first`'s mapping takes the first inline record, the
/// withdrawal's first, and `last`'s the first spill chunk's last record,
/// the withdrawal's last, with [`BULK_MAPPINGS`] mappings into a bulk space
/// between them (more, up to [`MOST_BULK_MAPPINGS`], once a call was too
/// short for the probe's delay); each space is sole once its record's
/// reference is released.
pub fn mmio_withdrawal_takes_interrupts(ctx: &TestContext) -> TestResult
{
    if !latency::cpus_present()
    {
        return Ok(());
    }
    let boot_cap = probe_page_cap(ctx)?;
    // Arena pages donated to ktest's own `CSpace` so far: the spill chunks come
    // from its arena, and a grown attempt donates the pages it needs beyond them.
    let mut funded = 0u64;
    let m = latency::attempt_growing(BULK_MAPPINGS, MOST_BULK_MAPPINGS, |bulk_mappings| {
        let arena = mmio_arena_pages(bulk_mappings);
        if arena > funded
        {
            pool_donate(
                ctx.memory_base,
                ctx.cspace_cap,
                arena.saturating_sub(funded),
            )
            .map_err(|_| "teardown_windows::mmio_withdrawal: fund ktest's arena failed")?;
            funded = arena;
        }
        let space = |pages: u64| {
            cap_create_aspace(ctx.memory_base, pages)
                .map(Owned)
                .map_err(|_| "teardown_windows::mmio_withdrawal: create a space failed")
        };
        let bulk_pages = bulk_mappings
            .div_ceil(REGION_PAGES)
            .saturating_add(BULK_SPACE_EXTRA_PAGES);
        let (first, last, bulk) = (space(8)?, space(8)?, space(bulk_pages)?);
        let mut granted = Owned(
            cap_derive(boot_cap, RIGHTS_ALL)
                .map_err(|_| "teardown_windows::mmio_withdrawal: derive the object failed")?,
        );
        let map = |space: u64, place: u64| {
            let va = place
                .checked_mul(PAGE_SIZE)
                .and_then(|offset| SPACE_VA.checked_add(offset))
                .ok_or("teardown_windows::mmio_withdrawal: mapping address out of range")?;
            // SAFETY: the space is fresh and no thread runs in it, so nothing
            // reads the mapping and no Rust object of ktest is at the address
            // (`mmio_map` § Safety).
            unsafe { mmio_map(space, granted.0, va, 0) }
                .map_err(|_| "teardown_windows::mmio_withdrawal: map the object failed")
        };
        map(first.0, 0)?;
        for place in 0..BULK_BEFORE_LAST
        {
            map(bulk.0, place)?;
        }
        map(last.0, 0)?;
        for place in BULK_BEFORE_LAST..bulk_mappings
        {
            map(bulk.0, place)?;
        }
        if sole(first.0)? || sole(last.0)?
        {
            return Err("teardown_windows::mmio_withdrawal: a mapping took no reference");
        }
        let m = delete_bracketed(
            ctx,
            &mut granted,
            || sole(first.0),
            || sole(last.0),
            "teardown_windows::mmio_withdrawal: the worker's delete failed",
        )?;
        if !sole(first.0)? || !sole(last.0)?
        {
            return Err("teardown_windows::mmio_withdrawal: a mapping outlived its object");
        }
        Ok(m)
    })?;
    latency::check_measured("teardown_windows call=mmio_withdrawal", &m)
}

/// The boot capability to the side-effect-free register page
/// (`crate::arch::MMIO_PROBE_PHYS`).
pub(super) fn probe_page_cap(ctx: &TestContext) -> Result<u64, &'static str>
{
    // SAFETY: the kernel maps the read-only InitInfo page at init_info_va for
    // ktest's lifetime.
    let info = unsafe { &*(ctx.init_info_va as *const InitInfo) };
    crate::init_info::descriptors(info)
        .iter()
        .find(|d| d.cap_type == CapType::Mmio && d.aux0 == crate::arch::MMIO_PROBE_PHYS)
        .map(|d| d.slot)
        .ok_or("teardown_windows: no Mmio cap covers MMIO_PROBE_PHYS")
}

/// Pages donated to ktest's `CSpace` for `bulk_mappings` mappings' spill
/// chunks: seven records a chunk, 31 chunks an arena page, and a spare.
pub(super) fn mmio_arena_pages(bulk_mappings: u64) -> u64
{
    (bulk_mappings / 7 / 31).saturating_add(2)
}

/// A thread's exit posts its death to every observer bound to it, taking
/// interrupts between batches of nodes. The rig's worker is bound to `last`
/// first, to a bulk queue [`OBSERVERS`] times (more, up to
/// [`MOST_OBSERVERS`], once a call was too short for the probe's delay), and
/// to `first` last, and the
/// walk posts newest binding first, so `first`'s queue receives the walk's
/// first post and `last`'s the last of the case's own (the rig's witness, bound
/// before them, receives the walk's very last); then the worker exits.
///
/// The walk lasts a millisecond or two under TCG, less than a host time
/// slice, so a host that holds the probe's vCPU off after it read the walk
/// under way lets the walk end before that probe returns, and no other probe
/// lands inside it. A call so held is inconclusive, not failed: the rig's
/// witness times the exit's end, and the first probe inside the walk returned
/// more than the margin after it ([`latency::Bracket`]); the next attempt's
/// walk is grown to
/// outlast the probe's delay.
pub fn death_post_takes_interrupts(ctx: &TestContext) -> TestResult
{
    if !latency::cpus_present()
    {
        return Ok(());
    }
    let m = latency::attempt_growing(OBSERVERS, MOST_OBSERVERS, |observers| {
        death_post_once(ctx, observers)
    })?;
    latency::check_measured("teardown_windows call=death_post", &m)
}

/// An exit of [`death_post_takes_interrupts`]'s worker whose first probe
/// inside the death posts the host held off for longer than the whole call is
/// judged inconclusive, not a walk with interrupts masked
/// ([`latency::Bracket`]).
pub fn death_post_held_probe_is_inconclusive(ctx: &TestContext) -> TestResult
{
    if !latency::cpus_present()
    {
        return Ok(());
    }
    let m = latency::attempt_held(OBSERVERS, MOST_OBSERVERS, |observers| {
        death_post_once(ctx, observers)
    })?;
    held_probe_judged("teardown_windows call=death_post_held", &m)
}

/// One exit of [`death_post_takes_interrupts`] with `observers` bulk
/// bindings, on a fresh fixture.
fn death_post_once(ctx: &TestContext, observers: u64) -> Result<Measured, &'static str>
{
    let queue = |nodes: u64| {
        let nodes = u32::try_from(nodes)
            .map_err(|_| "teardown_windows::death_post: observer count out of range")?;
        event_queue_create_observed(ctx.memory_base, 1, nodes)
            .map(Owned)
            .map_err(|_| "teardown_windows::death_post: create a queue failed")
    };
    let (first, last, bulk) = (queue(1)?, queue(1)?, queue(observers)?);
    let mut setup = |thread: u64| -> TestResult {
        let bind = |queue: u64, correlator: u64| {
            cap_bind_death(thread, queue, correlator)
                .map_err(|_| "teardown_windows::death_post: bind an observer failed")
        };
        bind(last.0, 0)?;
        for correlator in 0..observers
        {
            bind(bulk.0, correlator)?;
        }
        bind(first.0, 0)
    };
    // Whether `queue` has received its post; a received post stays seen.
    let posted = |queue: u64, seen: &Cell<bool>| {
        if !seen.get() && event_try_recv_death(queue).is_ok()
        {
            seen.set(true);
        }
        Ok(seen.get())
    };
    let (first_seen, last_seen) = (Cell::new(false), Cell::new(false));
    let mut begun = || posted(first.0, &first_seen);
    let mut ended = || posted(last.0, &last_seen);
    let mut bracket = Bracket {
        begun: &mut begun,
        ended: &mut ended,
    };
    let m = latency::measure_exit(ctx, &mut setup, &mut bracket)?;
    // The bracket stops reading once a read sees the last post, which a
    // stretch run whole between two probes leaves the first one unread.
    if !posted(first.0, &first_seen)? || !posted(last.0, &last_seen)?
    {
        return Err("teardown_windows::death_post: an observer missed the post");
    }
    Ok(m)
}
