// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/ubench/src/tlb_reach.rs

//! `tlb_reach`: the cost of a dependent 8-byte read in a demand region, as
//! the pages the reads spread over grow past what the TLBs hold
//! (services/ubench/README.md § Benchmarks).
//!
//! Both cases read [`SLOTS`] words in the same random order, each at the
//! same offset in its page in either case, and each alone in its aligned pair
//! of cache lines: `mib=256` puts each in a page of its own, every other page
//! of the region, and `mib=4` packs 32 into each of the region's first 1024
//! pages. The reads, their in-page offsets and the cache lines beside them are
//! the same, so the difference of the two lines is the translation's cost and
//! what the cache does with the frames memmgr backed each case's pages with.

use std::os::seraph::{
    MemoryPressure, memory_pressure, register_demand_paged, unregister_demand_paged,
};

use bench::{Counters, Value};
use ipc::{IpcMessage, memmgr_errors, memmgr_labels};
use std::os::seraph::{current_ipc_buf, startup_info};
use syscall_abi::PAGE_SIZE;

use crate::harness::{IdleSpan, MemoryUsage, Outcome, memory_usage, report, settle, skip};

/// The benchmark's name.
const NAME: &str = "tlb_reach";

/// Words the reads visit, one per aligned pair of cache lines: 2 MiB of
/// lines whichever case.
const SLOTS: u64 = 32768;

/// Pages of the region.
const REGION_PAGES: u64 = 65536;

/// The region's size in MiB: [`REGION_PAGES`] 4 KiB pages.
const REGION_MIB: u64 = 256;

/// One case: the MiB its slots span (`mib=`), the pages that hold a slot,
/// and the step in pages between two of them.
#[derive(Clone, Copy)]
struct Case
{
    mib: u64,
    pages: u64,
    step: u64,
}

/// The cases, the smaller first. 1024 pages lie within the second-level TLB
/// of a 4 KiB page on the reference host; 32768, every other page of the
/// region, lie past every level of it.
const CASES: [Case; 2] = [
    Case {
        mib: 4,
        pages: PACKED_PAGES,
        step: 1,
    },
    Case {
        mib: REGION_MIB,
        pages: SLOTS,
        step: 2,
    },
];

/// The pages of the packed case, `mib=4`, each holding [`PAGE_PAIRS`]
/// slots.
const PACKED_PAGES: u64 = 1024;

/// Bytes of an aligned pair of cache lines, which an adjacent-line prefetch
/// fills together: the step between two slots of one page.
const PAIR_BYTES: u64 = 128;

/// Slots one page can hold, one per [`PAIR_BYTES`].
const PAGE_PAIRS: u64 = PAGE_SIZE / PAIR_BYTES;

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

/// The extra of the superpage windows memmgr reserved while the region was
/// backed.
const WINDOWS_RESERVED_KEY: &str = "windows_reserved";

/// The extra of the windows a fault filled while the region was backed, each
/// then backed whole from its one aligned run.
const WINDOWS_WHOLE_KEY: &str = "windows_whole";

/// The `QUERY_POOL_STATUS` data word of the superpage windows memmgr has
/// reserved (`memmgr_labels::QUERY_POOL_STATUS`).
const WINDOWS_RESERVED_WORD: usize = 52;

/// The `QUERY_POOL_STATUS` data word of the windows a fault took the last
/// reserved chunk of, each then backed whole.
const WINDOWS_WHOLE_WORD: usize = 53;

// The windows run whole laps of the cycle, so the chase ends where it began,
// which the case checks.
const _: () = assert!(((WARMUP + ITERS) * ACCESSES).is_multiple_of(SLOTS));
const _: () = assert!(REGION_PAGES * PAGE_SIZE == REGION_MIB << 20);
const _: () = assert!(
    CASES[0].pages * PAGE_PAIRS == SLOTS && CASES[0].mib << 20 == CASES[0].pages * PAGE_SIZE
);
const _: () = assert!(CASES[1].pages * CASES[1].step == REGION_PAGES);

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
/// nor evicts (services/memmgr/docs/memory-pool.md § Eviction). Each line
/// carries the superpage windows memmgr reserved and filled while the region
/// was backed ([`Windows`]), read before the first case's timed windows.
fn measure(counters: &Counters, cpus: u32, base: u64, order: &[u32]) -> Outcome
{
    let before = Windows::read();
    touch_region(base);
    let windows = before.zip(Windows::read()).map(|(b, a)| a.since(b));
    let level = memory_pressure();
    if level != Some(MemoryPressure::Normal)
    {
        skip(
            NAME,
            &format!("pressure {level:?} with {REGION_MIB} MiB backed"),
        );
        return Ok(());
    }
    for c in CASES
    {
        write_chain(base, c, order);
        case(counters, cpus, base, c, windows)?;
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

/// The address of slot `slot` in case `c` of the region at `base`: in
/// page `(slot % c.pages) * c.step`, at pair `(slot / 1024 + slot) % 32`.
/// The pair does not depend on the case, so a slot lies at the same offset in
/// its page in either; in the 1024 pages of the packed case it gives the 32
/// slots of one page 32 distinct pairs, and it staggers consecutive slots
/// across the page's offsets. `slot` is below [`SLOTS`], so the address
/// lies inside the region and the arithmetic does not wrap; no case has 0
/// pages.
fn slot_va(base: u64, c: Case, slot: u64) -> u64
{
    let page = slot.checked_rem(c.pages).unwrap_or(0).wrapping_mul(c.step);
    let pair = slot
        .wrapping_div(PACKED_PAGES)
        .wrapping_add(slot)
        .wrapping_rem(PAGE_PAIRS);
    base.wrapping_add(page.wrapping_mul(PAGE_SIZE))
        .wrapping_add(pair.wrapping_mul(PAIR_BYTES))
}

/// Back every page of the region at `base` by a store into it, so that no
/// read of either case faults.
fn touch_region(base: u64)
{
    for page in 0..REGION_PAGES
    {
        let va = base.wrapping_add(page.wrapping_mul(PAGE_SIZE));
        // SAFETY: `va` starts a page of the read-write demand region this
        // process registered, which holds no Rust object; the store's fault
        // is backed by the pager.
        unsafe { core::ptr::write_volatile(va as *mut u64, 0) };
    }
}

/// Write the chain of case `c`: each slot's word holds the address of the
/// slot [`cycle_order`] reads after it.
fn write_chain(base: u64, c: Case, order: &[u32])
{
    for (slot, &next) in (0..SLOTS).zip(order)
    {
        let va = slot_va(base, c, slot);
        // SAFETY: `va` is a word-aligned slot of the read-write demand region
        // this process registered, which holds no Rust object; a first store
        // into a page faults and the pager backs it.
        unsafe { core::ptr::write_volatile(va as *mut u64, slot_va(base, c, u64::from(next))) };
    }
}

/// One case: [`WARMUP`] untimed and [`ITERS`] timed windows of
/// [`ACCESSES`] dependent reads each, from slot 0 round the cycle, its line
/// carrying `windows` as extras when there are any. The case fails when the
/// chase does not end at slot 0, or when the timed loop faulted: the
/// process's resident or swapped pages moved across it, or the pressure
/// level no longer reads `NORMAL`.
fn case(counters: &Counters, cpus: u32, base: u64, c: Case, windows: Option<Windows>) -> Outcome
{
    let mib = c.mib;
    let first = slot_va(base, c, 0);
    let mut at = first;
    let mut samples = Vec::with_capacity(ITERS_LEN);
    let before = memory_usage().map_err(|e| format!("mib={mib}: {e}"))?;
    settle()?;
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
    let mut extras = vec![ACCESSES_EXTRA];
    extras.extend(windows.into_iter().flat_map(|w| {
        [
            (WINDOWS_RESERVED_KEY, w.reserved),
            (WINDOWS_WHOLE_KEY, w.whole),
        ]
    }));
    report(
        NAME,
        &[("mib", Value::Num(mib))],
        cpus,
        &mut samples,
        &extras,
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

/// memmgr's superpage window counts (services/memmgr/docs/memory-pool.md
/// § Superpage windows), which only move up.
#[derive(Clone, Copy)]
struct Windows
{
    /// The windows memmgr has reserved.
    reserved: u64,
    /// The windows a fault took the last reserved chunk of, each then backed
    /// whole.
    whole: u64,
}

impl Windows
{
    /// The counts now, from one `QUERY_POOL_STATUS`; `None` when the call
    /// fails, memmgr refuses it, or its reply holds no such word.
    fn read() -> Option<Self>
    {
        let memmgr = startup_info().memmgr_endpoint;
        let msg = IpcMessage::new(memmgr_labels::QUERY_POOL_STATUS);
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
        let reply = unsafe { ipc::ipc_call(memmgr, &msg, current_ipc_buf()) }.ok()?;
        (reply.label == memmgr_errors::SUCCESS && reply.word_count() > WINDOWS_WHOLE_WORD).then(
            || Self {
                reserved: reply.word(WINDOWS_RESERVED_WORD),
                whole: reply.word(WINDOWS_WHOLE_WORD),
            },
        )
    }

    /// The counts' rise from `before` to `self`.
    fn since(self, before: Self) -> Self
    {
        Self {
            reserved: self.reserved.saturating_sub(before.reserved),
            whole: self.whole.saturating_sub(before.whole),
        }
    }
}
