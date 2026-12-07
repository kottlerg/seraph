// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/bench/mm.rs

//! Memory-management benchmarks: map/unmap, protect, harvest.
//!
//! On riscv64 the cost of a map, a protect and a harvest depends on where a
//! frame sits in its 64 KiB window against its VA
//! ([`crate::frame_pool::POOL_ALIGN`]), so each benchmark here chooses its
//! VAs from its frames' physical addresses, and names the case it measures
//! in its variant `va=` where it measures both: `congruent`, each page
//! mapped at the VA whose bits 15:12 equal its frame's, and `offset`, each
//! page one page above that VA, so that no page is. No page that the map and
//! protect benchmarks time is congruent with its frame modulo 2 MiB
//! ([`window_va`]): a map or a protect at such a VA runs the large-leaf
//! promotion check past its first compare, so its cost would follow where the
//! build's layout places the frame, one frame in 32; `large_leaf_promote`
//! measures that check. The harvest benchmarks time no map or protect, so
//! their pages need no such move.

use ::bench::Value;

use super::Harness;

/// Bits of an address below its 64 KiB window.
const WINDOW_MASK: u64 = crate::frame_pool::POOL_ALIGN - 1;

/// Bits of an address below its 2 MiB large-leaf window.
const LARGE_WINDOW_MASK: u64 = (1 << 21) - 1;

/// The VA in the 64 KiB window at `window` (64 KiB-aligned) at which the frame
/// of `memory_cap` maps congruent, its bits 15:12 equal to the frame's, moved
/// up by `offset_pages` pages within the window; `None` when the frame's
/// physical address cannot be read. A VA congruent with the frame modulo
/// 2 MiB moves to the neighbouring 64 KiB window (module docs), which keeps
/// bits 15:12.
fn window_va(window: u64, memory_cap: u64, offset_pages: u64) -> Option<u64>
{
    let phys = syscall::cap_info(memory_cap, syscall_abi::CAP_INFO_MEMORY_PHYS_BASE).ok()?;
    let page = phys.wrapping_add(offset_pages.wrapping_mul(syscall_abi::PAGE_SIZE)) & WINDOW_MASK;
    let va = window | page;
    if (va ^ phys) & LARGE_WINDOW_MASK == 0
    {
        Some(va ^ crate::frame_pool::POOL_ALIGN)
    }
    else
    {
        Some(va)
    }
}

/// Benchmark: `mem_map` of one page followed by its `mem_unmap`, timed
/// together, the page congruent with its frame. A map at an incongruent VA,
/// which runs no promotion check, is `fault_round_trip`'s `handler` leg at
/// fifteen of every sixteen pages.
pub(super) fn bench_mem_map_unmap(ctx: &crate::TestContext, h: &mut Harness)
{
    /// The 64 KiB window of the benchmark's page.
    const BENCH_WINDOW: u64 = 0x1_6000_0000;

    let iters = h.iters();
    let Some(memory_cap) = crate::frame_pool::alloc()
    else
    {
        return h.skip("mem_map_unmap", "frame_pool alloc failed");
    };
    let Some(bench_va) = window_va(BENCH_WINDOW, memory_cap, 0)
    else
    {
        // SAFETY: memory_cap is from pool and was never mapped.
        unsafe { crate::frame_pool::free(memory_cap) };
        return h.skip("mem_map_unmap", "frame address unreadable");
    };

    let (mut samples, counters) = h.recorder();
    // Whether the frame is left mapped at BENCH_VA (an unmap failed).
    let mut still_mapped = false;

    for _ in 0..iters
    {
        let t0 = counters.read();
        // SAFETY: `bench_va` is a scratch VA (crate docs § Scratch VAs), so the
        // span holds no Rust object or IPC page of ktest.
        if unsafe {
            syscall::mem_map(
                memory_cap,
                ctx.aspace_cap,
                bench_va,
                0,
                1,
                syscall::MAP_WRITABLE,
            )
        }
        .is_err()
        {
            break;
        }
        // SAFETY: `bench_va` is a scratch VA (crate docs § Scratch VAs), so the
        // span holds no Rust object or IPC page of ktest.
        if unsafe { syscall::mem_unmap(ctx.aspace_cap, bench_va, 1) }.is_err()
        {
            still_mapped = true;
            break;
        }
        samples.record(counters.read().since(&t0).cycles);
    }

    // A frame still mapped stays out of the pool rather than alias the next
    // test's mapping.
    if !still_mapped
    {
        // SAFETY: memory_cap is from pool and mapped nowhere: every map in the
        // loop was undone by a successful unmap, or failed.
        unsafe { crate::frame_pool::free(memory_cap) };
    }

    let summary = samples.summary();
    h.report("mem_map_unmap", &[], summary, &[]);
}

/// Benchmark: alternate `mem_protect(MAP_READ)` (read-only) and
/// `mem_protect(MAP_WRITABLE)` on a pre-mapped page, timed together: one
/// permission round trip. One line per case of the page's VA, variant `va=`
/// (module docs): `congruent`, where each protect runs the promotion check,
/// and `offset`, where it does not.
pub(super) fn bench_mem_protect(ctx: &crate::TestContext, h: &mut Harness)
{
    let Some(memory_cap) = crate::frame_pool::alloc()
    else
    {
        return h.skip("mem_protect_pair", "frame_pool alloc failed");
    };
    let congruent_unmapped = protect_case(ctx, h, memory_cap, "congruent", 0);
    let offset_unmapped = protect_case(ctx, h, memory_cap, "offset", 1);
    // A frame still mapped (an unmap failed) stays out of the pool rather
    // than alias the next test's mapping.
    if congruent_unmapped && offset_unmapped
    {
        // SAFETY: memory_cap is from pool and mapped nowhere: each case
        // unmapped its mapping, or made none.
        unsafe { crate::frame_pool::free(memory_cap) };
    }
}

/// One case of [`bench_mem_protect`]: `memory_cap` mapped at its page of the
/// benchmark's window moved up by `offset_pages` ([`window_va`]), the timed
/// round trips, and the unmap. Returns whether the frame is mapped nowhere
/// afterwards.
fn protect_case(
    ctx: &crate::TestContext,
    h: &mut Harness,
    memory_cap: u64,
    va_case: &str,
    offset_pages: u64,
) -> bool
{
    /// The 64 KiB window of the benchmark's page.
    const BENCH_WINDOW: u64 = 0x1_6100_0000;

    let name = "mem_protect_pair";
    let variant = [("va", Value::Word(va_case))];
    let iters = h.iters();
    let Some(bench_va) = window_va(BENCH_WINDOW, memory_cap, offset_pages)
    else
    {
        h.skip(name, "frame address unreadable");
        return true;
    };

    // SAFETY: `bench_va` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    if unsafe {
        syscall::mem_map(
            memory_cap,
            ctx.aspace_cap,
            bench_va,
            0,
            1,
            syscall::MAP_WRITABLE,
        )
    }
    .is_err()
    {
        h.skip(name, "mem_map failed");
        return true;
    }

    let (mut samples, counters) = h.recorder();
    for _ in 0..iters
    {
        let t0 = counters.read();
        // SAFETY: `bench_va` is a scratch VA (crate docs § Scratch VAs), so the
        // span holds no Rust object or IPC page of ktest.
        if unsafe {
            syscall::mem_protect(memory_cap, ctx.aspace_cap, bench_va, 1, syscall::MAP_READ)
        }
        .is_err()
        {
            break;
        }
        // SAFETY: `bench_va` is a scratch VA (crate docs § Scratch VAs), so the
        // span holds no Rust object or IPC page of ktest.
        if unsafe {
            syscall::mem_protect(
                memory_cap,
                ctx.aspace_cap,
                bench_va,
                1,
                syscall::MAP_WRITABLE,
            )
        }
        .is_err()
        {
            break;
        }
        samples.record(counters.read().since(&t0).cycles);
    }
    let summary = samples.summary();

    // SAFETY: `bench_va` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    let unmapped = unsafe { syscall::mem_unmap(ctx.aspace_cap, bench_va, 1) }.is_ok();

    h.report(name, &variant, summary, &[]);
    unmapped
}

/// Scratch VA (crate docs § Scratch VAs) of the harvest benchmarks' pages, at
/// its `congruent` case: 64 KiB-aligned.
const HARVEST_VA: u64 = 0x1_9300_0000;

/// Pages each harvest benchmark maps and harvests per call: two 64 KiB groups.
const HARVEST_PAGES: usize = 32;

/// The address of harvest page `i` from `base`; `i` is at most
/// [`HARVEST_PAGES`], so the sum stays in the low scratch band or the run.
fn harvest_page(base: u64, i: usize) -> u64
{
    (i as u64)
        .wrapping_mul(syscall_abi::PAGE_SIZE)
        .wrapping_add(base)
}

/// Benchmark: one `SYS_ASPACE_HARVEST` call over [`HARVEST_PAGES`] pages
/// (variant `pages=`), in two cases, each with its two lines of the pages'
/// VA (variant `va=`, module docs): `congruent`, where the pages form two
/// 64 KiB groups on riscv64, and `offset`, where they form none.
///
/// - `aspace_harvest_all_accessed` re-protects the range with its own rights
///   before each timed call, outside the timed region. The rewrite installs
///   every leaf with its accessed bit set, so each call reports and clears
///   every page. A store would not do: the harvest flushes no TLB entry, so a
///   store after the first round completes on a cached translation without
///   setting the bit again.
/// - `aspace_harvest_none_accessed` times a harvest of pages that nothing
///   touches between calls, so every page reads clear after the first call.
///
/// The frames are the pool's first [`HARVEST_PAGES`], one run from a
/// 64 KiB-aligned physical address ([`crate::frame_pool::POOL_ALIGN`]) when
/// no earlier test still holds a pool frame; a run that is not logs the cases'
/// SKIP lines, since its pages would form other groups.
pub(super) fn bench_aspace_harvest(ctx: &crate::TestContext, h: &mut Harness)
{
    harvest_layout(ctx, h, "congruent", HARVEST_VA);
    harvest_layout(ctx, h, "offset", harvest_page(HARVEST_VA, 1));
}

/// Map [`HARVEST_PAGES`] pool frames from `base` and run both harvest
/// cases over them with variant `va=<va_case>`; the frames' guards unmap
/// and free them on return.
fn harvest_layout(ctx: &crate::TestContext, h: &mut Harness, va_case: &str, base: u64)
{
    let skip = |h: &mut Harness, reason: &str| {
        h.skip("aspace_harvest_all_accessed", reason);
        h.skip("aspace_harvest_none_accessed", reason);
    };
    let mut frames: [Option<crate::frame_pool::FrameGuard>; HARVEST_PAGES] = Default::default();
    let mut run_base = None;
    for (i, slot) in frames.iter_mut().enumerate()
    {
        let Some(mut frame) = crate::frame_pool::FrameGuard::new(ctx.aspace_cap)
        else
        {
            return skip(h, "frame alloc failed");
        };
        let phys = syscall::cap_info(frame.cap(), syscall_abi::CAP_INFO_MEMORY_PHYS_BASE).ok();
        let first = *run_base.get_or_insert(phys);
        if first
            .is_none_or(|first| first & WINDOW_MASK != 0 || phys != Some(harvest_page(first, i)))
        {
            return skip(h, "frames not one 64 KiB-aligned run");
        }
        // SAFETY: the page is a scratch VA (crate docs § Scratch VAs), so it
        // holds no Rust object or IPC page of ktest.
        if unsafe { frame.map(harvest_page(base, i)) }.is_err()
        {
            return skip(h, "frame map failed");
        }
        *slot = Some(frame);
    }

    let Some(Some(first)) = frames.first()
    else
    {
        return skip(h, "no frame");
    };
    let memory_cap = first.cap();
    let reprotect = || {
        // SAFETY: the range is the scratch pages this benchmark mapped, which
        // hold no Rust object; the call keeps their rights (read-write, as
        // `FrameGuard::map` maps them) and only rewrites the leaves.
        let _ = unsafe {
            syscall::mem_protect(
                memory_cap,
                ctx.aspace_cap,
                base,
                HARVEST_PAGES as u64,
                syscall::MAP_WRITABLE,
            )
        };
    };
    harvest_case(
        ctx,
        h,
        "aspace_harvest_all_accessed",
        va_case,
        base,
        &reprotect,
    );
    harvest_case(
        ctx,
        h,
        "aspace_harvest_none_accessed",
        va_case,
        base,
        &|| {},
    );
}

/// One harvest benchmark case over the pages [`harvest_layout`] mapped from
/// `base`: [`Harness::iters`] timed harvests, each preceded by `before`,
/// which runs outside the timed region.
fn harvest_case(
    ctx: &crate::TestContext,
    h: &mut Harness,
    name: &str,
    va_case: &str,
    base: u64,
    before: &dyn Fn(),
)
{
    let iters = h.iters();
    let pages = HARVEST_PAGES as u64;
    let mut bitmap = [0u8; HARVEST_PAGES / 8];
    // The first harvest reports every page (the kernel installs leaves
    // accessed); take it outside the timed region.
    if syscall::aspace_harvest(ctx.aspace_cap, base, pages, &mut bitmap).is_err()
    {
        return h.skip(name, "first harvest failed");
    }

    let (mut samples, counters) = h.recorder();
    for _ in 0..iters
    {
        before();
        let t0 = counters.read();
        let harvested = syscall::aspace_harvest(ctx.aspace_cap, base, pages, &mut bitmap);
        let t1 = counters.read();
        if harvested.is_err()
        {
            break;
        }
        samples.record(t1.since(&t0).cycles);
    }
    let summary = samples.summary();

    h.report(
        name,
        &[("pages", Value::Num(pages)), ("va", Value::Word(va_case))],
        summary,
        &[],
    );
}
