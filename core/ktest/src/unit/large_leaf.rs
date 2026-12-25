// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/unit/large_leaf.rs

//! Tier 1 tests of user large leaves: a 2 MiB window of user leaves that is
//! one translation becomes one large leaf at the end of the `SYS_MEM_MAP` or
//! `SYS_MEM_PROTECT` call that completed it, and a partial unmap, a protect, a
//! remap or a `HARVEST_SPLIT` harvest makes it 512 leaves again
//! (core/kernel/docs/memory-internals.md § Large Leaves).
//!
//! The tests see a large leaf through `SYS_ASPACE_HARVEST`: the leaf holds
//! one accessed bit for its 512 pages, so a touch of one page reads as a touch
//! of the window, where a window of 4 KiB leaves reads it as that page alone
//! or, on riscv64, as its 64 KiB NAPOT group. A touch sets the bit only when
//! no translation of the page is cached, and a harvest clears it without a TLB
//! flush, so each check touches one page after an event that invalidated the
//! window (a promotion, a demotion, an unmap or a protect) and before any other
//! touch of it.

use core::ops::Range;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use syscall::{
    HARVEST_SPLIT, MAP_EXECUTABLE, MAP_READ, MAP_WRITABLE, aspace_harvest_flags, cap_create_aspace,
    cap_delete, cap_info, cap_info_memory_mappings, mem_map, mem_protect, mem_unmap,
    mem_unmap_reclaim,
};
use syscall_abi::{
    CAP_INFO_MEMORY_PHYS_BASE, CAP_INFO_MEMORY_SIZE, PAGE_SIZE, SyscallError, SystemInfoType,
};

use crate::page_view::{frame_tag, is_mapped, tag_frame};
use crate::{ChildStack, TestContext, TestResult};

/// Scratch VA (crate docs § Scratch VAs) of the tests' window: 2 MiB
/// aligned, so the 512 pages of a 2 MiB-aligned physical run mapped there in
/// order are one translation.
const WINDOW_VA: u64 = 0x1_9600_0000;

/// Scratch VA of a second mapping of the run, one page past a 2 MiB boundary,
/// so its pages are never one large leaf nor a 64 KiB group.
const ALIAS_VA: u64 = 0x1_9800_1000;

/// Pages of one window.
const WINDOW_PAGES: usize = 512;

/// Bytes of one window.
const WINDOW_BYTES: u64 = 0x20_0000;

/// Pages of one 64 KiB group, and of one chunk map.
const GROUP_PAGES: usize = 16;

/// Whether the kernel coalesces a 64 KiB group of 4 KiB leaves into one
/// translation: on riscv64, whose kernel requires Svnapot of every hart.
const GROUPS_COALESCE: bool = cfg!(target_arch = "riscv64");

/// Whether an executable window becomes a large leaf: never on x86-64.
const EXECUTABLE_PROMOTES: bool = cfg!(target_arch = "riscv64");

/// A harvest of one window: the count of pages reported and the bitmap.
type Report = (u64, [u8; WINDOW_PAGES / 8]);

/// The error of a helper's call that failed.
const CALL_FAILED: &str = "large_leaf: a call failed";

/// [`WINDOW_PAGES`] frames from a 2 MiB-aligned physical address, each tagged
/// ([`own_tag`]), split off the top of `memory_base` and merged back by
/// [`LargeRun::release`].
struct LargeRun
{
    cap: u64,
}

impl LargeRun
{
    /// Split the run off `memory_base`, with whatever lies above it, and tag its
    /// frames.
    fn split(ctx: &TestContext, case: &'static str) -> Result<Self, &'static str>
    {
        let base = cap_info(ctx.memory_base, CAP_INFO_MEMORY_PHYS_BASE).map_err(|_| case)?;
        let size = cap_info(ctx.memory_base, CAP_INFO_MEMORY_SIZE).map_err(|_| case)?;
        let end = base.checked_add(size).ok_or(case)?;
        let phys = end.checked_sub(WINDOW_BYTES).ok_or(case)? & !(WINDOW_BYTES - 1);
        let keep = phys
            .checked_sub(base)
            .filter(|&keep| keep > 0)
            .ok_or(case)?;
        let cap = syscall::memory_split(ctx.memory_base, keep).map_err(|_| case)?;
        let run = LargeRun { cap };
        for i in 0..WINDOW_PAGES
        {
            // SAFETY: the run is typed RAM just split off `memory_base` and
            // mapped nowhere, so it holds no Rust object.
            if unsafe { tag_frame(cap, i as u64, own_tag(i)) }.is_err()
            {
                run.release(ctx, case)?;
                return Err(case);
            }
        }
        Ok(run)
    }

    /// Merge the run back into `memory_base`; every mapping of it is gone.
    fn release(self, ctx: &TestContext, case: &'static str) -> TestResult
    {
        syscall::memory_merge(ctx.memory_base, self.cap).map_err(|_| case)
    }

    /// Map pages `first..first + count` of the run at the same pages from
    /// `va` in `aspace`, with `prot`.
    ///
    /// # Safety
    /// `va` is a scratch VA (crate docs § Scratch VAs) when `aspace` is
    /// ktest's own.
    unsafe fn map(
        &self,
        aspace: u64,
        va: u64,
        first: usize,
        count: usize,
        prot: u64,
    ) -> Result<(), &'static str>
    {
        // SAFETY: the caller's contract.
        unsafe {
            mem_map(
                self.cap,
                aspace,
                page(va, first),
                first as u64,
                count as u64,
                prot,
            )
        }
        .map_err(|_| CALL_FAILED)
    }

    /// Set the rights of the `count` pages from window page `first` in
    /// ktest's own address space to `prot`.
    ///
    /// # Safety
    /// No Rust object lies in the pages that `prot` refuses an access to.
    unsafe fn protect(
        &self,
        ctx: &TestContext,
        first: usize,
        count: usize,
        prot: u64,
    ) -> Result<(), &'static str>
    {
        // SAFETY: the window is a scratch VA (crate docs § Scratch VAs), and
        // the caller's contract.
        unsafe {
            mem_protect(
                self.cap,
                ctx.aspace_cap,
                page(WINDOW_VA, first),
                count as u64,
                prot,
            )
        }
        .map_err(|_| CALL_FAILED)
    }
}

/// The tag [`LargeRun::split`] writes into the run's frame `i`.
fn own_tag(i: usize) -> u64
{
    0x4C4C_0000 | i as u64
}

/// Page `i` from `base`; `i` is at most [`WINDOW_PAGES`], so the sum stays
/// in the scratch band or the run.
fn page(base: u64, i: usize) -> u64
{
    (i as u64).wrapping_mul(PAGE_SIZE).wrapping_add(base)
}

/// Harvest `pages` pages from `va` in `aspace` with `flags`.
fn harvest(aspace: u64, va: u64, pages: usize, flags: u64) -> Result<Report, i64>
{
    let mut bitmap = [0u8; WINDOW_PAGES / 8];
    let count = aspace_harvest_flags(aspace, va, pages as u64, &mut bitmap, flags)?;
    Ok((count, bitmap))
}

/// Harvest the window in ktest's own address space, without a flag.
fn harvest_window(ctx: &TestContext) -> Result<Report, i64>
{
    harvest(ctx.aspace_cap, WINDOW_VA, WINDOW_PAGES, 0)
}

/// The harvest that reports exactly `pages`.
fn report(pages: Range<usize>) -> Report
{
    let mut bitmap = [0u8; WINDOW_PAGES / 8];
    let count = pages.len() as u64;
    for page in pages
    {
        if let Some(byte) = bitmap.get_mut(page / 8)
        {
            *byte |= 1 << (page % 8);
        }
    }
    (count, bitmap)
}

/// The harvest of a large leaf after a touch of any page of it.
fn whole() -> Report
{
    report(0..WINDOW_PAGES)
}

/// The harvest of a window of 4 KiB leaves after a touch of `touched`: its
/// 64 KiB group where the kernel coalesces one, else that page alone.
fn small(touched: usize) -> Report
{
    let first = if GROUPS_COALESCE
    {
        touched & !(GROUP_PAGES - 1)
    }
    else
    {
        touched
    };
    let len = if GROUPS_COALESCE { GROUP_PAGES } else { 1 };
    report(first..first.wrapping_add(len))
}

/// Store `value` to the first word of page `i` from `va`.
fn store(va: u64, i: usize, value: u64)
{
    let ptr = page(va, i) as *mut u64;
    // SAFETY: the page is mapped writable by the calling test and holds no
    // Rust object; any word is valid there.
    unsafe { ptr.write_volatile(value) };
}

/// Load the first word of page `i` from `va`.
fn load(va: u64, i: usize) -> u64
{
    let ptr = page(va, i) as *const u64;
    // SAFETY: as for `store`; the read is volatile through a raw pointer.
    unsafe { ptr.read_volatile() }
}

/// How a check touches its page.
#[derive(Clone, Copy)]
enum Access
{
    /// A store, for a writable window.
    Store,
    /// A load, for a window a store would fault on.
    Load,
}

/// Clear the window's accessed bits, check that nothing set one since, touch
/// window page `touched` by `access`, and check that the harvest after it is
/// `expected`, failing with `err` when it is not.
fn touch_reads(
    ctx: &TestContext,
    touched: usize,
    access: Access,
    expected: &Report,
    err: &'static str,
) -> TestResult
{
    harvest_window(ctx).map_err(|_| CALL_FAILED)?;
    if harvest_window(ctx) != Ok(report(0..0))
    {
        return Err("large_leaf: a harvest left a page of the window accessed");
    }
    match access
    {
        Access::Store => store(WINDOW_VA, touched, 0x5A),
        Access::Load =>
        {
            load(WINDOW_VA, touched);
        }
    }
    (harvest_window(ctx).as_ref() == Ok(expected))
        .then_some(())
        .ok_or(err)
}

/// Whether each window page of ktest's own address space shows its own frame
/// of the run, `except` the page given; that one is not checked.
fn translates(ctx: &TestContext, except: Option<usize>) -> bool
{
    (0..WINDOW_PAGES)
        .filter(|&i| Some(i) != except)
        .all(|i| frame_tag(ctx.thread_cap, page(WINDOW_VA, i)) == Ok(own_tag(i)))
}

/// Unmap the window from ktest's address space.
fn unmap_window(ctx: &TestContext) -> Result<(), &'static str>
{
    // SAFETY: the window is a scratch VA (crate docs § Scratch VAs), and no
    // Rust reference into it is live.
    unsafe { mem_unmap(ctx.aspace_cap, WINDOW_VA, WINDOW_PAGES as u64) }.map_err(|_| CALL_FAILED)
}

/// Unmap the window and its alias from ktest's address space, both always,
/// and return their page tables to its growth budget, which the benchmarks
/// after the tests need whole.
fn unmap_all(ctx: &TestContext) -> Result<(), &'static str>
{
    // SAFETY: the window and the alias are scratch VAs (crate docs § Scratch
    // VAs), and no Rust reference into either is live.
    let window = unsafe { mem_unmap_reclaim(ctx.aspace_cap, WINDOW_VA, WINDOW_PAGES as u64) };
    // SAFETY: as above.
    let alias = unsafe { mem_unmap_reclaim(ctx.aspace_cap, ALIAS_VA, WINDOW_PAGES as u64) };
    window.and(alias).map_err(|_| CALL_FAILED)
}

/// Split a run, run `case` on it, then unmap the window and its alias and
/// merge the run back, reporting the first failure.
fn with_run(
    ctx: &TestContext,
    setup: &'static str,
    case: impl FnOnce(&LargeRun) -> TestResult,
) -> TestResult
{
    let run = LargeRun::split(ctx, setup)?;
    let result = case(&run);
    let unmapped = unmap_all(ctx);
    let released = run.release(ctx, setup);
    result?;
    unmapped?;
    released
}

/// A tag for page `i` that no other page of the window holds.
fn tag(i: usize) -> u64
{
    (i as u64) | 0x7A6_0000
}

/// The 512 pages of a 2 MiB-aligned physical run mapped in order at a 2 MiB
/// aligned VA become one large leaf, whether one call maps them or 32 calls
/// of 16 pages do: a touch of one page reads as a touch of the window, and
/// each page translates to its own frame. A mapping of the same frames one
/// page off the 2 MiB congruence stays 4 KiB leaves, and the bytes written
/// through it read back through the large leaf. An unmap of the whole window
/// leaves no page of it translated.
pub fn one_map_and_32_chunk_maps_promote(ctx: &TestContext) -> TestResult
{
    with_run(
        ctx,
        "large_leaf::one_map_and_32_chunk_maps_promote: setup failed",
        |run| promote_case(ctx, run),
    )
}

/// [`one_map_and_32_chunk_maps_promote`]'s checks on `run`.
fn promote_case(ctx: &TestContext, run: &LargeRun) -> TestResult
{
    let aspace = ctx.aspace_cap;
    // SAFETY: the window and the alias are scratch VAs (crate docs § Scratch
    // VAs).
    unsafe { run.map(aspace, WINDOW_VA, 0, WINDOW_PAGES, MAP_WRITABLE) }?;
    // SAFETY: as above.
    unsafe { run.map(aspace, ALIAS_VA, 0, WINDOW_PAGES, MAP_WRITABLE) }?;
    if !translates(ctx, None)
    {
        return Err(
            "large_leaf::one_map_and_32_chunk_maps_promote: a page does not translate \
                    to its own frame",
        );
    }
    touch_reads(
        ctx,
        3,
        Access::Store,
        &whole(),
        "large_leaf::one_map_and_32_chunk_maps_promote: a window mapped by one call is not one \
         large leaf",
    )?;

    harvest(aspace, ALIAS_VA, WINDOW_PAGES, 0).map_err(|_| CALL_FAILED)?;
    store(ALIAS_VA, 9, 0x5A);
    if harvest(aspace, ALIAS_VA, WINDOW_PAGES, 0) != Ok(report(9..10))
    {
        return Err(
            "large_leaf::one_map_and_32_chunk_maps_promote: a mapping off the 2 MiB \
                    congruence reads a touch as more than its page",
        );
    }
    for i in 0..WINDOW_PAGES
    {
        store(ALIAS_VA, i, tag(i));
    }
    if !(0..WINDOW_PAGES).all(|i| load(WINDOW_VA, i) == tag(i))
    {
        return Err(
            "large_leaf::one_map_and_32_chunk_maps_promote: a page of the large leaf \
                    reads another frame",
        );
    }

    unmap_window(ctx)?;
    if is_mapped(ctx.thread_cap, WINDOW_VA)?
        || is_mapped(ctx.thread_cap, page(WINDOW_VA, WINDOW_PAGES - 1))?
    {
        return Err(
            "large_leaf::one_map_and_32_chunk_maps_promote: an unmapped large leaf \
                    still translates",
        );
    }
    for chunk in 0..WINDOW_PAGES / GROUP_PAGES
    {
        // SAFETY: as above.
        unsafe {
            run.map(
                aspace,
                WINDOW_VA,
                chunk.wrapping_mul(GROUP_PAGES),
                GROUP_PAGES,
                MAP_WRITABLE,
            )
        }?;
    }
    if !translates(ctx, None)
    {
        return Err(
            "large_leaf::one_map_and_32_chunk_maps_promote: a page mapped by chunks does \
                    not translate to its own frame",
        );
    }
    touch_reads(
        ctx,
        300,
        Access::Store,
        &whole(),
        "large_leaf::one_map_and_32_chunk_maps_promote: a window mapped by 32 chunk calls is not \
         one large leaf",
    )?;
    (0..WINDOW_PAGES)
        .filter(|&i| i != 300)
        .all(|i| load(WINDOW_VA, i) == tag(i))
        .then_some(())
        .ok_or(
            "large_leaf::one_map_and_32_chunk_maps_promote: a page mapped by chunks reads \
                another frame",
        )
}

/// A window that is not one translation stays 4 KiB leaves: one with a hole,
/// one with a page of other rights, one whose frames lie one page off the
/// 2 MiB congruence, and, on x86-64 only, an executable one (an executable
/// window becomes a large leaf on riscv64).
pub fn a_window_not_one_translation_stays_4k(ctx: &TestContext) -> TestResult
{
    with_run(
        ctx,
        "large_leaf::a_window_not_one_translation_stays_4k: setup failed",
        |run| exclusion_cases(ctx, run),
    )
}

/// [`a_window_not_one_translation_stays_4k`]'s cases on `run`.
fn exclusion_cases(ctx: &TestContext, run: &LargeRun) -> TestResult
{
    let aspace = ctx.aspace_cap;
    // SAFETY: the window is a scratch VA (crate docs § Scratch VAs).
    unsafe { run.map(aspace, WINDOW_VA, 0, 200, MAP_WRITABLE) }?;
    // SAFETY: as above.
    unsafe { run.map(aspace, WINDOW_VA, 201, WINDOW_PAGES - 201, MAP_WRITABLE) }?;
    touch_reads(
        ctx,
        40,
        Access::Store,
        &small(40),
        "large_leaf::a_window_not_one_translation_stays_4k: a window with a hole is one large leaf",
    )?;
    unmap_window(ctx)?;

    // SAFETY: as above.
    unsafe { run.map(aspace, WINDOW_VA, 0, 7, MAP_WRITABLE) }?;
    // SAFETY: as above.
    unsafe { run.map(aspace, WINDOW_VA, 7, 1, MAP_READ) }?;
    // SAFETY: as above.
    unsafe { run.map(aspace, WINDOW_VA, 8, WINDOW_PAGES - 8, MAP_WRITABLE) }?;
    touch_reads(
        ctx,
        40,
        Access::Store,
        &small(40),
        "large_leaf::a_window_not_one_translation_stays_4k: a window with a read-only page is \
         one large leaf",
    )?;
    unmap_window(ctx)?;

    off_congruence_case(ctx, run)?;

    // SAFETY: as above; the window holds no code, and is only read.
    unsafe {
        run.map(
            aspace,
            WINDOW_VA,
            0,
            WINDOW_PAGES,
            MAP_READ | MAP_EXECUTABLE,
        )
    }?;
    let expected = if EXECUTABLE_PROMOTES
    {
        whole()
    }
    else
    {
        small(40)
    };
    touch_reads(
        ctx,
        40,
        Access::Load,
        &expected,
        "large_leaf::a_window_not_one_translation_stays_4k: an executable window is not as the \
         architecture allows (a large leaf on riscv64, 4 KiB leaves on x86-64)",
    )?;
    unmap_window(ctx)
}

/// [`a_window_not_one_translation_stays_4k`]'s window whose frames lie one
/// page off the 2 MiB congruence: run pages 1 to 511 at window pages 0 to 510,
/// and a pool frame at page 511.
fn off_congruence_case(ctx: &TestContext, run: &LargeRun) -> TestResult
{
    let aspace = ctx.aspace_cap;
    let frame = crate::frame_pool::alloc().ok_or(CALL_FAILED)?;
    // SAFETY: the window is a scratch VA (crate docs § Scratch VAs).
    let mapped = unsafe {
        mem_map(
            run.cap,
            aspace,
            WINDOW_VA,
            1,
            (WINDOW_PAGES - 1) as u64,
            MAP_WRITABLE,
        )
    }
    .and_then(|()| {
        // SAFETY: as above.
        unsafe {
            mem_map(
                frame,
                aspace,
                page(WINDOW_VA, WINDOW_PAGES - 1),
                0,
                1,
                MAP_WRITABLE,
            )
        }
    })
    .map_err(|_| CALL_FAILED);
    let checked = mapped.and_then(|()| {
        touch_reads(
            ctx,
            40,
            Access::Store,
            &report(40..41),
            "large_leaf::a_window_not_one_translation_stays_4k: a window off the 2 MiB \
             congruence reads a touch as more than its page",
        )
    });
    let unmapped = unmap_window(ctx);
    if cap_info_memory_mappings(frame, 0, 1) == Ok(0)
    {
        // SAFETY: the kernel reports no address space maps the frame.
        unsafe { crate::frame_pool::free(frame) };
    }
    checked.and(unmapped)
}

/// A partial unmap, a protect of one page and a remap of one page to another
/// frame each make a large leaf 4 KiB leaves again, leaving every other page
/// on its frame, and mapping, protecting or remapping it back makes it one
/// large leaf again. A protect of the whole window to read-only leaves one
/// read-only large leaf, and a protect back to writable (a widen) one
/// writable large leaf.
pub fn unmap_protect_and_remap_demote(ctx: &TestContext) -> TestResult
{
    const SETUP: &str = "large_leaf::unmap_protect_and_remap_demote: setup failed";
    let frame = crate::frame_pool::alloc().ok_or(SETUP)?;
    let result = with_run(ctx, SETUP, |run| demote_case(ctx, run, frame));
    if cap_info_memory_mappings(frame, 0, 1) == Ok(0)
    {
        // SAFETY: the kernel reports no address space maps the frame.
        unsafe { crate::frame_pool::free(frame) };
    }
    result
}

/// [`unmap_protect_and_remap_demote`]'s checks on `run`, with `frame` a pool
/// frame for the remap.
fn demote_case(ctx: &TestContext, run: &LargeRun, frame: u64) -> TestResult
{
    let aspace = ctx.aspace_cap;
    // SAFETY: the window is a scratch VA (crate docs § Scratch VAs).
    unsafe { run.map(aspace, WINDOW_VA, 0, WINDOW_PAGES, MAP_WRITABLE) }?;
    touch_reads(
        ctx,
        1,
        Access::Store,
        &whole(),
        "large_leaf::unmap_protect_and_remap_demote: a window mapped whole is not one large leaf",
    )?;

    // SAFETY: as above; no Rust reference into the page is live.
    unsafe { mem_unmap(aspace, page(WINDOW_VA, 5), 1) }.map_err(|_| CALL_FAILED)?;
    if is_mapped(ctx.thread_cap, page(WINDOW_VA, 5))? || !translates(ctx, Some(5))
    {
        return Err(
            "large_leaf::unmap_protect_and_remap_demote: a partial unmap changed another \
                    page",
        );
    }
    touch_reads(
        ctx,
        40,
        Access::Store,
        &small(40),
        "large_leaf::unmap_protect_and_remap_demote: a partially unmapped window is one large \
         leaf",
    )?;
    // SAFETY: as above.
    unsafe { run.map(aspace, WINDOW_VA, 5, 1, MAP_WRITABLE) }?;
    touch_reads(
        ctx,
        41,
        Access::Store,
        &whole(),
        "large_leaf::unmap_protect_and_remap_demote: a window mapped whole again is not one \
         large leaf",
    )?;

    // SAFETY: page 7 holds no Rust object.
    unsafe { run.protect(ctx, 7, 1, MAP_READ) }?;
    touch_reads(
        ctx,
        42,
        Access::Store,
        &small(42),
        "large_leaf::unmap_protect_and_remap_demote: a window with one page protected is one \
         large leaf",
    )?;
    // SAFETY: a widen refuses no access.
    unsafe { run.protect(ctx, 7, 1, MAP_WRITABLE) }?;
    touch_reads(
        ctx,
        43,
        Access::Store,
        &whole(),
        "large_leaf::unmap_protect_and_remap_demote: a window protected back is not one large \
         leaf",
    )?;

    remap_case(ctx, run, frame)?;

    // SAFETY: the window holds no Rust object.
    unsafe { run.protect(ctx, 0, WINDOW_PAGES, MAP_READ) }?;
    touch_reads(
        ctx,
        46,
        Access::Load,
        &whole(),
        "large_leaf::unmap_protect_and_remap_demote: a window protected read-only is not one \
         large leaf",
    )?;
    // SAFETY: a widen refuses no access.
    unsafe { run.protect(ctx, 0, WINDOW_PAGES, MAP_WRITABLE) }?;
    touch_reads(
        ctx,
        47,
        Access::Store,
        &whole(),
        "large_leaf::unmap_protect_and_remap_demote: a window widened back to writable is not \
         one large leaf",
    )
}

/// [`demote_case`]'s remap of window page 2 to `frame`, and back.
fn remap_case(ctx: &TestContext, run: &LargeRun, frame: u64) -> TestResult
{
    /// The tag of `frame`, which no frame of the run has.
    const OTHER_TAG: u64 = 0x4F54;
    let aspace = ctx.aspace_cap;
    // SAFETY: the frame came from the pool, so it holds no Rust object.
    unsafe { tag_frame(frame, 0, OTHER_TAG) }.map_err(|_| CALL_FAILED)?;
    // SAFETY: the window is a scratch VA (crate docs § Scratch VAs), and no
    // Rust reference into the page is live.
    unsafe { mem_map(frame, aspace, page(WINDOW_VA, 2), 0, 1, MAP_WRITABLE) }
        .map_err(|_| CALL_FAILED)?;
    if frame_tag(ctx.thread_cap, page(WINDOW_VA, 2)) != Ok(OTHER_TAG) || !translates(ctx, Some(2))
    {
        return Err("large_leaf::unmap_protect_and_remap_demote: a remap changed another page");
    }
    touch_reads(
        ctx,
        44,
        Access::Store,
        &small(44),
        "large_leaf::unmap_protect_and_remap_demote: a window with one page remapped is one \
         large leaf",
    )?;
    // SAFETY: as above.
    unsafe { run.map(aspace, WINDOW_VA, 2, 1, MAP_WRITABLE) }?;
    if !translates(ctx, None)
    {
        return Err(
            "large_leaf::unmap_protect_and_remap_demote: a page does not translate to \
                    its frame",
        );
    }
    touch_reads(
        ctx,
        45,
        Access::Store,
        &whole(),
        "large_leaf::unmap_protect_and_remap_demote: a window remapped back is not one large leaf",
    )
}

/// A harvest reads a large leaf's accessed bit for each of its pages. Without
/// a flag it leaves the leaf whole, and a span that cuts the window reads the
/// window and clears nothing. With `HARVEST_SPLIT` it leaves a cold leaf
/// whole and makes a warm one 4 KiB leaves, whose next harvest reads each
/// page's own bit; a protect with the same rights makes the window one large
/// leaf again. A flag bit other than `HARVEST_SPLIT` is refused with
/// `InvalidArgument`, and the refused call clears nothing.
pub fn harvest_with_and_without_split(ctx: &TestContext) -> TestResult
{
    with_run(
        ctx,
        "large_leaf::harvest_with_and_without_split: setup failed",
        |run| harvest_case(ctx, run),
    )
}

/// [`harvest_with_and_without_split`]'s checks on `run`.
fn harvest_case(ctx: &TestContext, run: &LargeRun) -> TestResult
{
    const INVALID_ARGUMENT: i64 = SyscallError::InvalidArgument as i64;
    const HALF: usize = WINDOW_PAGES / 2;
    let aspace = ctx.aspace_cap;
    // SAFETY: the window is a scratch VA (crate docs § Scratch VAs).
    unsafe { run.map(aspace, WINDOW_VA, 0, WINDOW_PAGES, MAP_WRITABLE) }?;
    if harvest_window(ctx) != Ok(whole())
    {
        return Err(
            "large_leaf::harvest_with_and_without_split: a fresh large leaf does not read \
                    accessed",
        );
    }
    if harvest(aspace, WINDOW_VA, WINDOW_PAGES, HARVEST_SPLIT) != Ok(report(0..0))
    {
        return Err(
            "large_leaf::harvest_with_and_without_split: a split harvest of a cold large \
                    leaf reported a page",
        );
    }

    store(WINDOW_VA, 10, 0x5A);
    if harvest(aspace, WINDOW_VA, HALF, 0) != Ok(report(0..HALF))
        || harvest(aspace, page(WINDOW_VA, HALF), HALF, 0) != Ok(report(0..HALF))
    {
        return Err(
            "large_leaf::harvest_with_and_without_split: a cold large leaf was split, or \
                    a span that cuts it does not read the window",
        );
    }
    for flags in [1 << 1, HARVEST_SPLIT | (1 << 63), u64::MAX]
    {
        if harvest(aspace, WINDOW_VA, WINDOW_PAGES, flags) != Err(INVALID_ARGUMENT)
        {
            return Err(
                "large_leaf::harvest_with_and_without_split: an unknown flag bit is not \
                        refused with InvalidArgument",
            );
        }
    }
    if harvest(aspace, WINDOW_VA, WINDOW_PAGES, HARVEST_SPLIT) != Ok(whole())
    {
        return Err(
            "large_leaf::harvest_with_and_without_split: a split harvest does not read \
                    the warm large leaf, or a span or a refused call cleared it",
        );
    }
    touch_reads(
        ctx,
        20,
        Access::Store,
        &small(20),
        "large_leaf::harvest_with_and_without_split: a split harvest left the warm window one \
         large leaf",
    )?;

    // SAFETY: the window's rights do not change.
    unsafe { run.protect(ctx, 0, WINDOW_PAGES, MAP_WRITABLE) }?;
    touch_reads(
        ctx,
        30,
        Access::Store,
        &whole(),
        "large_leaf::harvest_with_and_without_split: a same-rights protect does not make the \
         split window one large leaf",
    )
}

/// The frame map counts a large leaf's pages as 512 leaves, 511 after a
/// partial unmap, 512 after the page is mapped back, none after an unmap of
/// the whole window, and an address space's teardown releases every page of
/// a large leaf it maps (core/kernel/docs/memory-internals.md § Frame Map
/// Table).
pub fn teardown_releases_frames(ctx: &TestContext) -> TestResult
{
    const SETUP: &str = "large_leaf::teardown_releases_frames: setup failed";
    let run = LargeRun::split(ctx, SETUP)?;
    let result = teardown_case(ctx, &run);
    let released = if mappings(&run) == Ok(0)
    {
        run.release(ctx, SETUP)
    }
    else
    {
        Err("large_leaf::teardown_releases_frames: the run stays mapped")
    };
    result?;
    released
}

/// [`teardown_releases_frames`]'s checks on `run`.
fn teardown_case(ctx: &TestContext, run: &LargeRun) -> TestResult
{
    let other = cap_create_aspace(ctx.memory_base, 8).map_err(|_| CALL_FAILED)?;
    let counts = counts_in(run, other);
    cap_delete(other).map_err(|_| CALL_FAILED)?;
    let after = mappings(run)?;
    if counts? != [512, 511, 512, 0, 512] || after != 0
    {
        return Err(
            "large_leaf::teardown_releases_frames: the counts did not follow the large \
                    leaf (512, 511, 512, 0, 512, then 0 after teardown)",
        );
    }
    Ok(())
}

/// The user leaves naming a frame of `run`, over the window's pages.
fn mappings(run: &LargeRun) -> Result<u64, &'static str>
{
    cap_info_memory_mappings(run.cap, 0, WINDOW_PAGES as u64).map_err(|_| CALL_FAILED)
}

/// Map `run` whole in `other`, unmap one page and map it again, unmap the
/// window and map it whole again, returning the run's mappings after each step.
fn counts_in(run: &LargeRun, other: u64) -> Result<[u64; 5], &'static str>
{
    // SAFETY: `other` is an address space this test created, which runs
    // nothing of ktest's.
    unsafe { run.map(other, WINDOW_VA, 0, WINDOW_PAGES, MAP_WRITABLE) }?;
    let whole = mappings(run)?;
    // SAFETY: as above.
    unsafe { mem_unmap(other, page(WINDOW_VA, 4), 1) }.map_err(|_| CALL_FAILED)?;
    let partial = mappings(run)?;
    // SAFETY: as above.
    unsafe { run.map(other, WINDOW_VA, 4, 1, MAP_WRITABLE) }?;
    let back = mappings(run)?;
    // SAFETY: as above.
    unsafe { mem_unmap(other, WINDOW_VA, WINDOW_PAGES as u64) }.map_err(|_| CALL_FAILED)?;
    let gone = mappings(run)?;
    // SAFETY: as above.
    unsafe { run.map(other, WINDOW_VA, 0, WINDOW_PAGES, MAP_WRITABLE) }?;
    Ok([whole, partial, back, gone, mappings(run)?])
}

// ── A cross-CPU access during promotion ─────────────────────────────────────

/// Cycles of split, protect and promotion the main thread runs while the
/// worker writes the window from another CPU.
const CROSS_CYCLES: usize = 100;

/// Window pages the worker writes: all but the last, which the main thread
/// protects read-only and back each cycle.
const WORKER_PAGES: usize = WINDOW_PAGES - 1;

/// Polls of 1 ms the main thread waits for the worker's first round, and for
/// its exit.
const WORKER_POLLS: u32 = 5000;

/// The worker's stack.
static mut WORKER_STACK: ChildStack = ChildStack::ZERO;

/// Set by the main thread to end the worker's loop.
static WORKER_STOP: AtomicBool = AtomicBool::new(false);

/// Rounds over the window the worker completed.
static WORKER_ROUNDS: AtomicU64 = AtomicU64::new(0);

/// Words the worker read back other than it wrote.
static WORKER_MISMATCHES: AtomicU64 = AtomicU64::new(0);

/// Set by the worker as it leaves its loop: a worker that a fault killed
/// never sets it.
static WORKER_DONE: AtomicBool = AtomicBool::new(false);

/// A thread on another CPU writes and reads back every page of a window but
/// its last, in a loop, while the main thread makes the window 4 KiB leaves
/// and one large leaf again twice in each of [`CROSS_CYCLES`] cycles: by a
/// `HARVEST_SPLIT` harvest and a same-rights protect of the window, and by a
/// protect of the last page to read-only and back. The worker takes no fault and reads back every word
/// it wrote, and the window ends one large leaf.
pub fn cross_cpu_access_during_promotion(ctx: &TestContext) -> TestResult
{
    let cpus = syscall::system_info(SystemInfoType::CpuCount as u64).map_err(|_| CALL_FAILED)?;
    if cpus < 2
    {
        crate::log("large_leaf::cross_cpu_access_during_promotion SKIP (need 2+ CPUs)");
        return Ok(());
    }
    with_run(
        ctx,
        "large_leaf::cross_cpu_access_during_promotion: setup failed",
        |run| cross_cpu_case(ctx, run),
    )
}

/// [`cross_cpu_access_during_promotion`]'s run on `run`.
fn cross_cpu_case(ctx: &TestContext, run: &LargeRun) -> TestResult
{
    // SAFETY: the window is a scratch VA (crate docs § Scratch VAs).
    unsafe { run.map(ctx.aspace_cap, WINDOW_VA, 0, WINDOW_PAGES, MAP_WRITABLE) }?;
    WORKER_STOP.store(false, Ordering::Relaxed);
    WORKER_ROUNDS.store(0, Ordering::Relaxed);
    WORKER_MISMATCHES.store(0, Ordering::Relaxed);
    WORKER_DONE.store(false, Ordering::Relaxed);
    let mut child = crate::spawn::new_child(ctx)?;
    // SAFETY: `WORKER_STACK` is a static stack, reached only through
    // `addr_of!`.
    let stack_top = unsafe { ChildStack::top(core::ptr::addr_of!(WORKER_STACK)) };
    // SAFETY: the stack is `WORKER_STACK`, this test's own `ChildStack`, on
    // which no other live thread runs (`ChildStack`'s rule).
    unsafe { crate::spawn::configure_and_start_pinned(&child, cross_cpu_worker, stack_top, 0, 1) }?;
    let cycled = wait_for_round().and_then(|()| cross_cpu_cycles(ctx, run));
    WORKER_STOP.store(true, Ordering::Release);
    let exited = crate::spawn::wait_until_exited(child.th, WORKER_POLLS);
    child.delete_thread().map_err(|_| CALL_FAILED)?;
    cycled?;
    exited?;
    if !WORKER_DONE.load(Ordering::Acquire)
    {
        return Err("large_leaf::cross_cpu_access_during_promotion: the worker faulted");
    }
    if WORKER_MISMATCHES.load(Ordering::Relaxed) != 0
    {
        return Err(
            "large_leaf::cross_cpu_access_during_promotion: the worker read back a word \
                    it did not write",
        );
    }
    // A demotion and a promotion invalidate every translation of the window,
    // so the touch below walks the large leaf.
    // SAFETY: the worker has exited, and page 511 holds no Rust object.
    unsafe { run.protect(ctx, WORKER_PAGES, 1, MAP_READ) }?;
    // SAFETY: a widen refuses no access.
    unsafe { run.protect(ctx, WORKER_PAGES, 1, MAP_WRITABLE) }?;
    touch_reads(
        ctx,
        7,
        Access::Store,
        &whole(),
        "large_leaf::cross_cpu_access_during_promotion: the window did not end one large leaf",
    )
}

/// Wait for the worker's first round over the window.
fn wait_for_round() -> TestResult
{
    for _ in 0..WORKER_POLLS
    {
        if WORKER_ROUNDS.load(Ordering::Acquire) != 0
        {
            return Ok(());
        }
        syscall::thread_sleep(1).ok();
    }
    Err("large_leaf::cross_cpu_access_during_promotion: the worker never completed a round")
}

/// [`CROSS_CYCLES`] cycles, each splitting the window by a harvest and
/// promoting it by a same-rights protect, then splitting it by a protect of
/// its last page and promoting it by the protect back.
fn cross_cpu_cycles(ctx: &TestContext, run: &LargeRun) -> TestResult
{
    for _ in 0..CROSS_CYCLES
    {
        harvest(ctx.aspace_cap, WINDOW_VA, WINDOW_PAGES, HARVEST_SPLIT).map_err(|_| CALL_FAILED)?;
        // SAFETY: the window's rights do not change.
        unsafe { run.protect(ctx, 0, WINDOW_PAGES, MAP_WRITABLE) }?;
        // SAFETY: the worker never touches page 511, which holds no Rust
        // object.
        unsafe { run.protect(ctx, WORKER_PAGES, 1, MAP_READ) }?;
        // SAFETY: a widen refuses no access.
        unsafe { run.protect(ctx, WORKER_PAGES, 1, MAP_WRITABLE) }?;
    }
    Ok(())
}

/// The worker: writes a word naming the round and the page to each window
/// page but the last and reads it back, counting each word that differs,
/// until the main thread stops it.
extern "C" fn cross_cpu_worker(_arg: u64) -> !
{
    let mut round = 0u64;
    while !WORKER_STOP.load(Ordering::Acquire)
    {
        round = round.wrapping_add(1);
        for i in 0..WORKER_PAGES
        {
            let word = (round << 16) | i as u64;
            store(WINDOW_VA, i, word);
            if load(WINDOW_VA, i) != word
            {
                WORKER_MISMATCHES.fetch_add(1, Ordering::Relaxed);
            }
        }
        WORKER_ROUNDS.store(round, Ordering::Release);
    }
    WORKER_DONE.store(true, Ordering::Release);
    syscall::thread_exit()
}
