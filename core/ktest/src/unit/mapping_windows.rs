// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/unit/mapping_windows.rs

//! Tier 1 tests for the interrupt windows of the mapping syscalls: the kernel
//! takes this CPU's pending interrupts every 512 pages inside `SYS_MEM_MAP`'s
//! mapping loop, `SYS_MEM_UNMAP`'s page loop (flags 0), `SYS_MEM_UNMAP` with
//! `MEM_UNMAP_RECLAIM_PTS` (between 2 MiB pieces) and `SYS_MEM_PROTECT`'s page
//! loop.
//!
//! Each case makes its call on the latency rig of `crate::latency`, over a
//! span of an address space ktest never runs in, and shows a TLB shootdown of
//! the calling CPU issued while the call runs acknowledged before it returns,
//! within the rig's bound; after a call inside which no probe was
//! acknowledged, the next call's span is grown until it outlasts the probe's
//! delay (`latency::attempt_growing`). The map, reclaiming-unmap and reprotect
//! cases span a Memory piece split off the top of `memory_base` and merged back
//! afterwards.

use syscall::{
    cap_create_aspace, cap_delete, cap_info, mem_map, mem_unmap_reclaim, memory_merge, memory_split,
};
use syscall_abi::{CAP_INFO_MEMORY_SIZE, MAP_WRITABLE, PAGE_SIZE};

use crate::latency::{self, Call};
use crate::{TestContext, TestResult};

/// Where the unmap case's span starts in its address space: below 2^38, the
/// top of the Sv39 user half, with [`MOST_UNMAP_PAGES`] pages above it.
const UNMAP_VA: u64 = 0x10_0000_0000;
/// Where the other cases' spans start in their address spaces: 2 MiB aligned.
const MAP_VA: u64 = 0x20_0000_0000;
/// Pages the unmap case's first call spans.
const UNMAP_PAGES: u64 = 65_536;
/// The most pages a later unmap attempt spans (16 GiB).
const MOST_UNMAP_PAGES: u64 = 4_194_304;
/// Pages of the piece the other cases' first call spans: 32 MiB.
const LATENCY_PIECE_PAGES: u64 = 8192;
/// The most pages a later attempt of those cases spans, 4 times
/// [`LATENCY_PIECE_PAGES`] (128 MiB).
const MOST_LATENCY_PIECE_PAGES: u64 = 4 * LATENCY_PIECE_PAGES;
/// Pool pages of the address space the unmap case creates.
const UNMAP_SPACE_PAGES: u64 = 8;

/// An address space cap, deleted on drop.
struct Space(u64);

impl Drop for Space
{
    fn drop(&mut self)
    {
        if cap_delete(self.0).is_err()
        {
            crate::log("mapping_windows: deleting an address space failed");
        }
    }
}

/// A Memory piece split off the top of `memory_base`, merged back on drop.
struct Piece<'a>
{
    ctx: &'a TestContext,
    cap: u64,
}

impl<'a> Piece<'a>
{
    fn split(ctx: &'a TestContext, pages: u64) -> Result<Self, &'static str>
    {
        let size = cap_info(ctx.memory_base, CAP_INFO_MEMORY_SIZE)
            .map_err(|_| "mapping_windows: cap_info(memory_base, SIZE) failed")?;
        let keep = pages
            .checked_mul(PAGE_SIZE)
            .and_then(|bytes| size.checked_sub(bytes))
            .ok_or("mapping_windows: memory_base is smaller than the piece")?;
        let cap = memory_split(ctx.memory_base, keep)
            .map_err(|_| "mapping_windows: split the piece off memory_base failed")?;
        Ok(Self { ctx, cap })
    }
}

impl Drop for Piece<'_>
{
    fn drop(&mut self)
    {
        if memory_merge(self.ctx.memory_base, self.cap).is_err()
        {
            crate::log("mapping_windows: a piece did not merge back into memory_base");
        }
    }
}

/// A piece of `pages` pages and a fresh address space with the pool for the
/// tables of a mapping of it at [`MAP_VA`]. On drop the span is unmapped with
/// its tables reclaimed (a span nobody mapped is a no-op), then the space is
/// deleted, then the piece merges back.
struct Fixture<'a>
{
    pages: u64,
    space: Space,
    piece: Piece<'a>,
}

impl<'a> Fixture<'a>
{
    /// Split the piece and create the space, the piece mapped nowhere.
    fn new(ctx: &'a TestContext, pages: u64) -> Result<Self, &'static str>
    {
        let piece = Piece::split(ctx, pages)?;
        // One leaf table per 512 pages, and room for the upper tables.
        let pool = (pages / 512).saturating_add(16).max(32);
        let space = Space(
            cap_create_aspace(ctx.memory_base, 0, pool)
                .map_err(|_| "mapping_windows: create the address space failed")?,
        );
        Ok(Self {
            pages,
            space,
            piece,
        })
    }

    /// [`Fixture::new`], with the piece mapped writable at [`MAP_VA`].
    fn mapped(ctx: &'a TestContext, pages: u64) -> Result<Self, &'static str>
    {
        let fixture = Self::new(ctx, pages)?;
        // SAFETY: the span is in the fixture's own address space, which no
        // thread runs in, so no mapping of ktest's own changes.
        unsafe {
            mem_map(
                fixture.piece.cap,
                fixture.space.0,
                MAP_VA,
                0,
                pages,
                MAP_WRITABLE,
            )
        }
        .map_err(|_| "mapping_windows: map the piece failed")?;
        Ok(fixture)
    }
}

impl Drop for Fixture<'_>
{
    fn drop(&mut self)
    {
        // SAFETY: the span is in the fixture's own address space, which no
        // thread runs in; an unmapped span is a no-op.
        if unsafe { mem_unmap_reclaim(self.space.0, MAP_VA, self.pages) }.is_err()
        {
            crate::log("mapping_windows: unmapping the span failed");
        }
    }
}

/// Fail when the worker's call returned an error.
fn call_succeeded(m: &latency::Measured) -> TestResult
{
    if m.result == u64::MAX
    {
        return Err("mapping_windows: the rig's call failed");
    }
    Ok(())
}

/// A `SYS_MEM_UNMAP` with flags 0 of 65,536 pages, or of more up to
/// 4,194,304 once a call was too short for the probe's delay, of an address
/// space nobody mapped there takes the interrupts pending on its CPU every 512
/// pages: a TLB shootdown of the calling CPU issued while it runs is
/// acknowledged before it returns, within the rig's bound.
///
/// Defect caught: the page loop of an unmap with flags 0 running with
/// interrupts masked for its whole span. No CPU has the fresh space active,
/// so the call's own shootdowns return at once and the span's length is the
/// call's.
pub fn unmap_takes_interrupts(ctx: &TestContext) -> TestResult
{
    if !latency::cpus_present()
    {
        return Ok(());
    }
    let space = Space(
        cap_create_aspace(ctx.memory_base, 0, UNMAP_SPACE_PAGES)
            .map_err(|_| "mapping_windows: create the address space failed")?,
    );
    let m = latency::attempt_growing(UNMAP_PAGES, MOST_UNMAP_PAGES, |pages| {
        let m = latency::measure_call(
            ctx,
            Call::UnmapPages {
                aspace: space.0,
                va: UNMAP_VA,
                pages,
            },
        )?;
        call_succeeded(&m)?;
        Ok(m)
    })?;
    latency::check_measured("latency mem_unmap flags 0", &m)
}

/// A `SYS_MEM_MAP` of a piece of 8,192 pages, or of more up to 32,768 once a
/// call was too short for the probe's delay, takes the interrupts pending on
/// its CPU every 512 pages.
///
/// Defect caught: the mapping loop running with interrupts masked for the
/// whole span.
pub fn map_takes_interrupts(ctx: &TestContext) -> TestResult
{
    if !latency::cpus_present()
    {
        return Ok(());
    }
    let m = latency::attempt_growing(LATENCY_PIECE_PAGES, MOST_LATENCY_PIECE_PAGES, |pages| {
        let fixture = Fixture::new(ctx, pages)?;
        let m = latency::measure_call(
            ctx,
            Call::MapPages {
                memory: fixture.piece.cap,
                aspace: fixture.space.0,
                va: MAP_VA,
                pages,
            },
        )?;
        call_succeeded(&m)?;
        Ok(m)
    })?;
    latency::check_measured("latency mem_map", &m)
}

/// A `SYS_MEM_UNMAP` with `MEM_UNMAP_RECLAIM_PTS` of a mapped piece of 8,192
/// pages, or of more up to 32,768 once a call was too short for the probe's
/// delay, takes the interrupts pending on its CPU between 2 MiB pieces.
///
/// Defect caught: the reclaiming unmap running with interrupts masked for the
/// whole span.
pub fn unmap_reclaim_takes_interrupts(ctx: &TestContext) -> TestResult
{
    if !latency::cpus_present()
    {
        return Ok(());
    }
    let m = latency::attempt_growing(LATENCY_PIECE_PAGES, MOST_LATENCY_PIECE_PAGES, |pages| {
        let fixture = Fixture::mapped(ctx, pages)?;
        let m = latency::measure_call(
            ctx,
            Call::UnmapReclaim {
                aspace: fixture.space.0,
                va: MAP_VA,
                pages,
            },
        )?;
        call_succeeded(&m)?;
        Ok(m)
    })?;
    latency::check_measured("latency mem_unmap reclaim", &m)
}

/// A `SYS_MEM_PROTECT` to read-only of a mapped piece of 8,192 pages, or of
/// more up to 32,768 once a call was too short for the probe's delay, takes
/// the interrupts pending on its CPU every 512 pages.
///
/// Defect caught: the reprotect's page loop running with interrupts masked
/// for the whole span.
pub fn protect_takes_interrupts(ctx: &TestContext) -> TestResult
{
    if !latency::cpus_present()
    {
        return Ok(());
    }
    let m = latency::attempt_growing(LATENCY_PIECE_PAGES, MOST_LATENCY_PIECE_PAGES, |pages| {
        let fixture = Fixture::mapped(ctx, pages)?;
        let m = latency::measure_call(
            ctx,
            Call::ProtectPages {
                memory: fixture.piece.cap,
                aspace: fixture.space.0,
                va: MAP_VA,
                pages,
            },
        )?;
        call_succeeded(&m)?;
        Ok(m)
    })?;
    latency::check_measured("latency mem_protect", &m)
}
