// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/ubench/src/tlb_reach.rs

//! `tlb_reach`: the cost of a dependent 8-byte read in a demand region, as
//! the pages the reads spread over grow past what the TLBs hold
//! (services/ubench/README.md § Benchmarks).
//!
//! Both cases read the same [`SLOTS`] words, one per cache line, in the same
//! random order: `mib=256` puts each in a page of its own, `mib=4` packs 64
//! into each of 1024 pages. The data the reads touch is the same, so the
//! difference of the two lines is the translation's cost alone.

use std::os::seraph::{
    MemoryPressure, memory_pressure, register_demand_paged, unregister_demand_paged,
};

use bench::{Counters, Value};
use syscall_abi::PAGE_SIZE;

use crate::harness::{IdleSpan, MemoryUsage, Outcome, memory_usage, report, skip};

/// The benchmark's name.
const NAME: &str = "tlb_reach";

/// Words the reads visit, one per cache line: 4 MiB of lines whichever case.
const SLOTS: u64 = 65536;

/// Pages of the region: one per slot.
const REGION_PAGES: u64 = SLOTS;

/// The region's size in MiB: [`REGION_PAGES`] 4 KiB pages.
const REGION_MIB: u64 = 256;

/// The cases, as (`mib=`, pages the slots spread over), the smaller first.
/// 1024 pages lie within the second-level TLB of a 4 KiB page on the
/// reference host; 65536 lie past every level of it.
const CASES: [(u64, u64); 2] = [(4, 1024), (REGION_MIB, REGION_PAGES)];

/// Bytes of one cache line, the step between two slots of one page.
const LINE_BYTES: u64 = 64;

/// Cache lines in one page.
const PAGE_LINES: u64 = PAGE_SIZE / LINE_BYTES;

/// Dependent reads in one sample: the line's `accesses=` extra, by which a
/// reader divides its columns for the cost of one read.
const ACCESSES: u64 = 4096;

/// Untimed windows before the timed ones: one lap of the cycle, so that the
/// caches hold the lines and the page tables before the first timed window.
const WARMUP: u64 = SLOTS / ACCESSES;

/// Timed windows.
const ITERS: u64 = ITERS_LEN as u64;

/// [`ITERS`] as a length.
const ITERS_LEN: usize = 64;

/// The seed of the order the reads take; fixed, so every run reads the same.
const SEED: u64 = 0x9E37_79B9_7F4A_7C15;

/// The variant extra every line carries.
const ACCESSES_EXTRA: (&str, u64) = ("accesses", ACCESSES);

// The windows run whole laps of the cycle, so the chase ends where it began,
// which the case checks.
const _: () = assert!(((WARMUP + ITERS) * ACCESSES).is_multiple_of(SLOTS));
const _: () = assert!(REGION_PAGES * PAGE_SIZE == REGION_MIB << 20);

/// Run the benchmark: one result line per case, or one SKIP line when the
/// region does not fit at the `NORMAL` pressure level.
pub fn run(counters: &Counters, cpus: u32) -> Outcome
{
    let order = cycle_order();
    let region = register_demand_paged(REGION_PAGES)
        .map_err(|e| format!("register the demand region: {e}"))?;
    let base = region.va_start();
    let outcome = measure(counters, cpus, base, &order);
    // SAFETY: no reference into the region outlives the reads above, and the
    // IPC buffer lies outside it.
    let released = unsafe { unregister_demand_paged(region) }
        .map_err(|e| format!("unregister the demand region: {e}"));
    outcome.and(released)
}

/// Back every page of the region at `base`, then measure each case when
/// memmgr's pressure level still reads `NORMAL`, at which it neither sweeps
/// nor evicts (services/memmgr/docs/memory-pool.md § Eviction).
fn measure(counters: &Counters, cpus: u32, base: u64, order: &[u32]) -> Outcome
{
    // Writing the largest case's chain stores into every page of the region.
    write_chain(base, REGION_PAGES, order);
    let level = memory_pressure();
    if level != Some(MemoryPressure::Normal)
    {
        skip(
            NAME,
            &format!("pressure {level:?} with {REGION_MIB} MiB backed"),
        );
        return Ok(());
    }
    for (mib, pages) in CASES
    {
        write_chain(base, pages, order);
        case(counters, cpus, base, mib, pages)?;
    }
    Ok(())
}

/// The order the reads visit the slots in: `order[s]` is the slot read after
/// slot `s`. Sattolo's shuffle of the identity makes it one cycle through
/// every slot, so a chase from any slot visits each once per lap.
fn cycle_order() -> Vec<u32>
{
    let mut order: Vec<u32> = (0..SLOTS).filter_map(|s| u32::try_from(s).ok()).collect();
    let mut state = SEED;
    for i in (1..order.len()).rev()
    {
        // xorshift64
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let j = u64::try_from(i)
            .ok()
            .and_then(|bound| state.checked_rem(bound))
            .and_then(|r| usize::try_from(r).ok())
            .unwrap_or(0);
        order.swap(i, j);
    }
    order
}

/// The address of slot `slot` when the slots spread over `pages` pages from
/// `base`: page `slot % pages`, and within it the line that staggers the
/// slots of one page, and of consecutive pages, across the cache's sets.
/// `slot` is below [`SLOTS`] and `pages` at most [`REGION_PAGES`], so the
/// address lies inside the region and the arithmetic does not wrap; no
/// case has 0 pages.
fn slot_va(base: u64, pages: u64, slot: u64) -> u64
{
    let page = slot.checked_rem(pages).unwrap_or(0);
    let line = slot
        .checked_div(pages)
        .unwrap_or(0)
        .wrapping_add(slot)
        .wrapping_rem(PAGE_LINES);
    base.wrapping_add(page.wrapping_mul(PAGE_SIZE))
        .wrapping_add(line.wrapping_mul(LINE_BYTES))
}

/// Write the chain of a case over `pages` pages: each slot's word holds the
/// address of the slot [`cycle_order`] reads after it.
fn write_chain(base: u64, pages: u64, order: &[u32])
{
    for (slot, &next) in (0..SLOTS).zip(order)
    {
        let va = slot_va(base, pages, slot);
        // SAFETY: `va` is a word-aligned slot of the read-write demand region
        // this process registered, which holds no Rust object; a first store
        // into a page faults and the pager backs it.
        unsafe { core::ptr::write_volatile(va as *mut u64, slot_va(base, pages, u64::from(next))) };
    }
}

/// One case: [`WARMUP`] untimed and [`ITERS`] timed windows of
/// [`ACCESSES`] dependent reads each, from slot 0 round the cycle. The case
/// fails when the chase does not end at slot 0, or when the timed loop
/// faulted: the process's resident or swapped pages moved across it, or the
/// pressure level no longer reads `NORMAL`.
fn case(counters: &Counters, cpus: u32, base: u64, mib: u64, pages: u64) -> Outcome
{
    let first = slot_va(base, pages, 0);
    let mut at = first;
    let mut samples = Vec::with_capacity(ITERS_LEN);
    let before = memory_usage().map_err(|e| format!("mib={mib}: {e}"))?;
    let idle = IdleSpan::open();
    for window in 0..WARMUP + ITERS
    {
        let start = counters.read();
        for _ in 0..ACCESSES
        {
            // SAFETY: `at` is a slot of the case's chain, a word-aligned
            // address inside this process's backed demand region, and every
            // slot holds the address of another ([`write_chain`]).
            at = unsafe { core::ptr::read_volatile(at as *const u64) };
        }
        let cycles = counters.read().since(&start).cycles;
        if window >= WARMUP
        {
            samples.push(cycles);
        }
    }
    let idle_halts = idle.close();
    let after = memory_usage().map_err(|e| format!("mib={mib}: {e}"))?;
    if at != first
    {
        return Err(format!(
            "mib={mib}: the chase did not end at its first slot"
        ));
    }
    check_held(mib, before, after)?;
    report(
        NAME,
        &[("mib", Value::Num(mib))],
        cpus,
        &mut samples,
        &[ACCESSES_EXTRA],
        idle_halts,
    )
}

/// Fail a case whose timed loop saw the process's pages move or the
/// pressure level leave `NORMAL`.
fn check_held(mib: u64, before: MemoryUsage, after: MemoryUsage) -> Outcome
{
    if before.resident != after.resident || before.swapped != after.swapped
    {
        return Err(format!(
            "mib={mib}: pages moved in the timed loop, resident={}->{} swapped={}->{}",
            before.resident, after.resident, before.swapped, after.swapped
        ));
    }
    let level = memory_pressure();
    if level != Some(MemoryPressure::Normal)
    {
        return Err(format!(
            "mib={mib}: pressure {level:?} after the timed loop"
        ));
    }
    Ok(())
}
