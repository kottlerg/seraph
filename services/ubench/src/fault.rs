// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/ubench/src/fault.rs

//! `fault_fill` and `fault_scaling`: what backing a chunk of fresh memory
//! costs a process, through a demand fault to memmgr or through a grant it
//! maps itself, and how the fault path's cost grows when several CPUs fault at
//! once (services/ubench/README.md § Benchmarks).
//!
//! A chunk is `DEMAND_CHUNK_PAGES` (16) pages, the unit memmgr's chunk table
//! and its grants count in. A demand fault backs the window its region's
//! access pattern gives (services/memmgr/docs/memory-pool.md § Demand faults):
//! the fault path's rows each store in a pattern whose every timed store is one
//! fault of one window size ([`Pattern`]), so a sample is one fault backing
//! that many pages. A grant row's sample is the grant of one chunk.

use std::os::seraph::{
    register_demand_paged, reserve_pages, startup_info, unregister_demand_paged,
};

use bench::{
    Counters, HALTED, MEAN, MOVED, Value, WINDOW_OPS_KEY, WindowEnd, WindowShape, WindowTally,
};
use syscall_abi::{MAP_WRITABLE, PAGE_SIZE};

use crate::harness::{
    BENCH_CPU, Gate, IdleSpan, Outcome, Signal, cpu_count, memory_usage, pin_to, report,
    run_workers, settle, skip,
};

/// Pages in one chunk: `DEMAND_CHUNK_PAGES`.
const CHUNK_PAGES: u64 = 16;

/// Bytes in one chunk.
const CHUNK_BYTES: u64 = CHUNK_PAGES * PAGE_SIZE;

/// Timed chunks per path, and per thread of `fault_scaling`.
const CHUNKS: u64 = CHUNKS_LEN as u64;

/// Untimed chunks before the timed ones.
const WARMUP_CHUNKS: u64 = 4;

/// Chunks each path touches, warm-up included.
const TOTAL_CHUNKS: u64 = WARMUP_CHUNKS + CHUNKS;

/// The thread counts `fault_scaling` measures.
const SCALING_THREADS: [u32; 4] = [1, 2, 4, 8];

/// [`CHUNKS`] as a length.
const CHUNKS_LEN: usize = 64;

/// The variant of every line of this module after its own parameter.
const PAGES: (&str, Value<'static>) = ("pages", Value::Num(CHUNK_PAGES));

/// The isolated faults on a region before memmgr turns it sparse and backs
/// each such fault's page alone: memmgr's `SPARSE_SCORE`.
const SPARSE_SCORE: u64 = 8;

/// The untimed stores of every [`Pattern`]: [`SPARSE_SCORE`], the most any
/// pattern needs. The rows of the fault path read the counter at one site, so
/// an equal warm-up each lets `cargo xtask path-account` divide the site's
/// windows among them (xtask/README.md § `cargo xtask path-account`).
const FAULT_WARMUP: u64 = SPARSE_SCORE;

/// The largest window memmgr backs on one fault, in pages: its `WINDOW_MAX`.
const WINDOW_PAGES: u64 = 32;

/// The access pattern of a `path=fault` row, and of `fault_scaling`: untimed
/// stores that bring the region to the state the row measures, then
/// [`CHUNKS`] timed stores, each one fault backing [`Pattern::pages`] pages.
#[derive(Clone, Copy)]
enum Pattern
{
    /// `pages=1`: a store into page 7 of every other chunk, none beside a
    /// backed page; the first [`SPARSE_SCORE`] turn the region sparse, so
    /// each fault after them backs its page alone.
    Sparse,
    /// `pages=16`: a store into the first page of chunks in pairs, a chunk
    /// left out after each pair. The first of a pair has no backed
    /// neighbour and the second the 16 pages of the first below it, so each
    /// backs its chunk, and the region never turns sparse.
    Chunk,
    /// `pages=` [`WINDOW_PAGES`]: a sequential stream, a store into the
    /// first page past what the stores before backed; the first ramp the
    /// window up (16, 16, 32, ... pages), and each after them backs
    /// [`WINDOW_PAGES`], [`FAULT_WARMUP`] covering the ramp.
    Stream,
}

impl Pattern
{
    /// The rows of the fault path, in their order.
    const ALL: [Self; 3] = [Self::Sparse, Self::Chunk, Self::Stream];

    /// The pages each timed store's fault backs.
    const fn pages(self) -> u64
    {
        match self
        {
            Self::Sparse => 1,
            Self::Chunk => CHUNK_PAGES,
            Self::Stream => WINDOW_PAGES,
        }
    }

    /// The untimed stores before the timed ones.
    const fn warmup(self) -> u64
    {
        match self
        {
            Self::Sparse | Self::Chunk | Self::Stream => FAULT_WARMUP,
        }
    }

    /// The stores the pattern makes, warm-up included.
    const fn stores(self) -> u64
    {
        self.warmup().saturating_add(CHUNKS)
    }

    /// The page of the region the store `store`, counted from the first
    /// warm-up store, writes.
    const fn page(self, store: u64) -> u64
    {
        match self
        {
            Self::Sparse => store.saturating_mul(2 * CHUNK_PAGES).saturating_add(7),
            Self::Chunk => (store / 2)
                .saturating_mul(3)
                .saturating_add(store % 2)
                .saturating_mul(CHUNK_PAGES),
            // Each store's window is the backed run below it, from page 0,
            // between one chunk and `WINDOW_PAGES`, to a chunk boundary: the
            // ramp backs 16, 16, 32, ... pages, up to `WINDOW_PAGES`.
            Self::Stream =>
            {
                let mut page: u64 = 0;
                let mut done: u64 = 0;
                while done < store
                {
                    page = page.saturating_add(stream_window(page));
                    done = done.saturating_add(1);
                }
                page
            }
        }
    }

    /// The pages of the pattern's region: through the chunk of the last
    /// store's window.
    const fn region_pages(self) -> u64
    {
        self.page(self.stores().saturating_sub(1))
            .saturating_add(self.pages())
            .next_multiple_of(CHUNK_PAGES)
    }

    /// The address of the page the store `store` writes, in a region
    /// starting at `base`.
    const fn va(self, base: u64, store: u64) -> u64
    {
        base.wrapping_add(self.page(store).wrapping_mul(PAGE_SIZE))
    }
}

/// The window of a stream's fault at page `page` past the run it backed
/// from page 0 ([`Pattern::Stream`]): that run's length, between one chunk
/// and [`WINDOW_PAGES`], to a chunk boundary.
const fn stream_window(page: u64) -> u64
{
    let run = if page < WINDOW_PAGES
    {
        page
    }
    else
    {
        WINDOW_PAGES
    };
    let whole = run.saturating_sub(run % CHUNK_PAGES);
    if whole < CHUNK_PAGES
    {
        CHUNK_PAGES
    }
    else
    {
        whole
    }
}

// The stream row's warm-up covers its ramp ([`Pattern::Stream`]): its first
// timed store backs `WINDOW_PAGES`.
const _: () = assert!(stream_window(Pattern::Stream.page(FAULT_WARMUP)) == WINDOW_PAGES);

/// The address of chunk `chunk` of a region or reservation starting at
/// `base`. The region spans [`TOTAL_CHUNKS`] chunks and `chunk` is below that,
/// so the address lies inside it and the arithmetic does not wrap.
const fn chunk_va(base: u64, chunk: u64) -> u64
{
    base.wrapping_add(chunk.wrapping_mul(CHUNK_BYTES))
}

/// Entries of one page table: a table is one page of 8-byte entries on both
/// architectures (x86-64 4- and 5-level paging, riscv64 Sv39 and Sv48).
const TABLE_ENTRIES: u64 = PAGE_SIZE / 8;

/// Bytes one last-level page table maps: 2 MiB.
const TABLE_SPAN: u64 = TABLE_ENTRIES * PAGE_SIZE;

/// Bytes one table of the level above maps: 1 GiB.
const DIRECTORY_SPAN: u64 = TABLE_ENTRIES * TABLE_SPAN;

/// Reserve VA for `chunks` chunks and return the base the chunks start at:
/// the first [`TABLE_SPAN`] boundary of the reservation whose whole spans for
/// the chunks lie inside one [`DIRECTORY_SPAN`].
///
/// A grant maps its chunk with `mem_map_funded`, and the chunk that opens a
/// span no mapping has touched takes the kernel's new last-level table, which
/// it zeroes inside the grant's window. From a base on a span boundary that is
/// every `TABLE_SPAN / CHUNK_BYTES`th chunk from the first, in every boot,
/// where a base anywhere else in its span would put those chunks at windows
/// that move with the reservation's address, which the arena's ASLR draw sets
/// (services/ubench/README.md § Benchmarks). The chunks' spans are the
/// reservation's own, so no other mapping holds their tables, and keeping
/// them in one directory span keeps the table of the level above out of every
/// window but the first's. The base is 64 KiB-aligned with it: memmgr carves
/// a whole-chunk grant at a 64 KiB-aligned frame where its pool allows
/// (docs/userspace-memory-model.md § Page Reservations, Placement), and the
/// kernel maps a chunk as one translation where the architecture has one (a
/// riscv64 Svnapot group) only when its address is aligned too
/// (core/kernel/docs/memory-internals.md § NAPOT Contiguity (RISC-V)), so a
/// grant row measures that one map in every boot whose pool allows it.
///
/// The reservation is twice the chunks' spans and one span more, which holds
/// such a base wherever the arena places it: the first span boundary is less
/// than a span above its start, and when the chunks' spans from there cross a
/// directory boundary, that boundary, at most their length above, is the base.
/// The reservation is never given back: ubench exits after its rows.
fn reserve_chunks(chunks: u64) -> Result<u64, String>
{
    let spans = chunks
        .saturating_mul(CHUNK_BYTES)
        .next_multiple_of(TABLE_SPAN);
    let bytes = spans.saturating_mul(2).saturating_add(TABLE_SPAN);
    let reservation = reserve_pages(bytes / PAGE_SIZE)
        .map_err(|e| format!("reserve the chunks' pages: {e:?}"))?;
    let start = reservation.va_start();
    let first = start.next_multiple_of(TABLE_SPAN);
    let last = first.saturating_add(spans).saturating_sub(1);
    let base = if first / DIRECTORY_SPAN == last / DIRECTORY_SPAN
    {
        first
    }
    else
    {
        last.saturating_sub(last % DIRECTORY_SPAN)
    };
    if base.saturating_add(spans) > start.saturating_add(bytes)
    {
        return Err(format!(
            "the chunks' spans at {base:#x} pass the reservation's end"
        ));
    }
    Ok(base)
}

// A span holds whole chunks, so a base on a span boundary is chunk-aligned.
const _: () = assert!(TABLE_SPAN.is_multiple_of(CHUNK_BYTES));

/// Timed grants of the `path=grant affinity=any` row, split into windows
/// ([`WindowShape::for_ops`]).
const ANY_GRANTS: u32 = 128;

/// `SYS_THREAD_SET_AFFINITY`'s value for no affinity (`AFFINITY_ANY`).
const AFFINITY_ANY: u32 = u32::MAX;

/// The extra counting the measuring thread's wakes linked on another CPU than
/// its waker's over the counted windows (`CAP_INFO_THREAD_PLACEMENT`).
const REMOTE_WAKES: &str = "remote_wakes";

/// `fault_fill`: one result line per path, `path=fault` and `path=grant`,
/// and, at more than one CPU, the window row `path=grant affinity=any`.
pub fn fill(counters: &Counters, cpus: u32) -> Outcome
{
    for pattern in Pattern::ALL
    {
        fill_by_fault(counters, cpus, pattern)?;
    }
    fill_by_grant(counters, cpus)?;
    if cpus < 2
    {
        skip(
            "fault_fill",
            &format!("path=grant affinity=any: needs 2 CPUs, {cpus} online"),
        );
        return Ok(());
    }
    fill_by_grant_unpinned(counters, cpus)
}

/// The fault path: the stores of `pattern` into a fresh demand region.
///
/// Its line carries two extras memmgr's backing of a fault is judged by:
/// `faults=`, the timed stores memmgr backed pages for, and `backed_pages=`,
/// the pages it backed for them, both read from the caller's own charge
/// (`QUERY_MEMORY_USAGE`) before and after each store, outside the timed
/// window. A store whose page an earlier fault already backed adds to neither,
/// so `faults=` at [`CHUNKS`] and `backed_pages=` at that many times the
/// row's `pages=` confirm each sample was one fault of that window.
fn fill_by_fault(counters: &Counters, cpus: u32, pattern: Pattern) -> Outcome
{
    let pages = pattern.pages();
    prime(pattern.region_pages()).map_err(|e| format!("path=fault pages={pages}: {e}"))?;
    let region = register_demand_paged(pattern.region_pages())
        .map_err(|e| format!("path=fault pages={pages}: register the demand region: {e}"))?;
    let base = region.va_start();
    let mut samples = Vec::with_capacity(CHUNKS_LEN);
    let mut faults = 0u64;
    let mut backed_pages = 0u64;
    let mut charged = charged_pages();
    settle()?;
    let idle = IdleSpan::open();
    for store in 0..pattern.stores()
    {
        let va = pattern.va(base, store);
        let start = counters.read();
        // SAFETY: `va` starts a page of a read-write demand region this
        // process registered, which holds no Rust object; the store's fault
        // is backed by the pager.
        unsafe { core::ptr::write_volatile(va as *mut u64, 1) };
        let cycles = counters.read().since(&start).cycles;
        let before = charged;
        charged = charged_pages();
        if store >= pattern.warmup()
        {
            samples.push(cycles);
            if let (Ok(before), Ok(after)) = (&before, &charged)
            {
                let backed = after.saturating_sub(*before);
                faults = faults.saturating_add(u64::from(backed > 0));
                backed_pages = backed_pages.saturating_add(backed);
            }
        }
    }
    let idle_halts = idle.close();
    // SAFETY: no reference into the region outlives the stores above, and the
    // IPC buffer lies outside it.
    let released = unsafe { unregister_demand_paged(region) }
        .map_err(|e| format!("path=fault pages={pages}: unregister the demand region: {e}"));
    charged.map_err(|e| format!("path=fault pages={pages}: {e}"))?;
    report(
        "fault_fill",
        &[("path", Value::Word("fault")), ("pages", Value::Num(pages))],
        cpus,
        &mut samples,
        &[("faults", faults), ("backed_pages", backed_pages)],
        idle_halts,
    )?;
    released
}

/// Bring the free pool to the frame state every fault row starts from, the
/// same whatever the rows before it backed: back `pages` pages of a fresh
/// demand region, a store into each, and release them, outside any timed
/// window. A row that then draws at most `pages` pages draws frames memmgr
/// has just freed, whose lines its zero finds in the cache; a row drawing past
/// them zeroes frames the cache no longer holds, at two to four times the
/// cycles (ubench's README, § Fault rows).
fn prime(pages: u64) -> Outcome
{
    let region =
        register_demand_paged(pages).map_err(|e| format!("prime {pages} pages: register: {e}"))?;
    let base = region.va_start();
    for page in 0..pages
    {
        let va = base.wrapping_add(page.wrapping_mul(PAGE_SIZE));
        // SAFETY: `va` starts a page of a read-write demand region this
        // process registered, which holds no Rust object; the store's fault
        // is backed by the pager.
        unsafe { core::ptr::write_volatile(va as *mut u64, 1) };
    }
    // SAFETY: no reference into the region outlives the stores above, and the
    // IPC buffer lies outside it.
    unsafe { unregister_demand_paged(region) }
        .map_err(|e| format!("prime {pages} pages: unregister: {e}"))
}

/// The pages charged to this process's budget node (`QUERY_MEMORY_USAGE`
/// `data[0]`).
fn charged_pages() -> Result<u64, String>
{
    memory_usage().map(|usage| usage.own)
}

/// The `QUERY_POOL_STATUS` data words a grant's window is checked by
/// (services/memmgr/docs/ipc-interface.md § Label 6): memmgr's metadata
/// bytes, its receive threads' cached bytes, and its cache refills' holds of
/// its ledger lock.
const METADATA_WORD: usize = 20;
const CACHED_WORD: usize = 23;
const REFILL_HOLDS_WORD: usize = 35;

/// memmgr's counts a grant's window is checked by ([`METADATA_WORD`]).
#[derive(Clone, Copy, PartialEq, Eq)]
struct GrantCounts
{
    metadata: u64,
    cached: u64,
    refills: u64,
}

impl GrantCounts
{
    /// The counts now, from one `QUERY_POOL_STATUS`.
    fn read() -> Result<Self, String>
    {
        let memmgr = startup_info().memmgr_endpoint;
        let ipc_buf = std::os::seraph::current_ipc_buf();
        let msg = ipc::IpcMessage::new(ipc::memmgr_labels::QUERY_POOL_STATUS);
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        let reply = unsafe { ipc::ipc_call(memmgr, &msg, ipc_buf) }
            .map_err(|e| format!("QUERY_POOL_STATUS: err={e}"))?;
        if reply.label != ipc::memmgr_errors::SUCCESS || reply.word_count() <= REFILL_HOLDS_WORD
        {
            return Err(format!(
                "QUERY_POOL_STATUS: label={:#x} words={}",
                reply.label,
                reply.word_count()
            ));
        }
        Ok(Self {
            metadata: reply.word(METADATA_WORD),
            cached: reply.word(CACHED_WORD),
            refills: reply.word(REFILL_HOLDS_WORD),
        })
    }

    /// Fails unless a window that ran from `self` to `after` took its chunk
    /// from the receive thread's run cache, refilled no cache and grew no
    /// metadata: at one CPU each such grant costs the same, whatever layout
    /// the pool's history left (services/memmgr/docs/memory-pool.md
    /// § Per-CPU caches).
    fn check_window(self, after: Self, chunk: u64) -> Outcome
    {
        let chunk_bytes = CHUNK_PAGES.saturating_mul(PAGE_SIZE);
        let refills = after.refills.wrapping_sub(self.refills);
        let drawn = self.cached.wrapping_sub(after.cached);
        if refills == 0 && drawn == chunk_bytes && after.metadata == self.metadata
        {
            return Ok(());
        }
        Err(format!(
            "path=grant: chunk {chunk}: the timed window held {refills} refill holds, drew {drawn} cached bytes of {chunk_bytes}, and moved memmgr's metadata from {} to {} bytes",
            self.metadata, after.metadata
        ))
    }
}

/// The grant path: `REQUEST_MEMORY_CAPS` for one chunk's pages with
/// `REQUIRE_CONTIGUOUS`, the cap's map into a reservation with
/// `mem_map_funded`, which funds page tables when the map is refused for want
/// of them, and the first store into it, which then faults on nothing.
///
/// Before each window ubench reads memmgr's pool status twice, outside the
/// counter reads: the first read's turn fills memmgr's caches and prepays its
/// arena's growth for a grant, after its reply, and the second, which finds
/// nothing to refill, is the window's baseline; a third read follows the
/// window. At one CPU memmgr's one receive thread serves the grant, so a
/// window that refilled a cache, grew the metadata or did not draw its chunk
/// from the run cache fails the row ([`GrantCounts::check_window`]).
///
/// Each grant links its region id, the next of the process's ascending
/// sequence, into the record's grant tree in memmgr, whose rebalancing
/// follows the tree's count: consecutive grants alternate between the cost
/// with none and the cost with one or more levels of it. The line is an
/// amortized row (shared/bench/README.md § Amortized rows) and reports the
/// samples' mean as `mean=`, the value the gate compares.
///
/// The granted chunks stay mapped until ubench exits, when memmgr reclaims
/// them with the process.
fn fill_by_grant(counters: &Counters, cpus: u32) -> Outcome
{
    let info = startup_info();
    let base = reserve_chunks(TOTAL_CHUNKS).map_err(|e| format!("path=grant: {e}"))?;
    let mut samples = Vec::with_capacity(CHUNKS_LEN);
    settle()?;
    let idle = IdleSpan::open();
    for chunk in 0..TOTAL_CHUNKS
    {
        let va = chunk_va(base, chunk);
        let _prepay = GrantCounts::read()?;
        let before = GrantCounts::read()?;
        let start = counters.read();
        let cap = request_contiguous(info.memmgr_endpoint, CHUNK_PAGES)
            .ok_or_else(|| format!("path=grant: chunk {chunk}: memmgr granted no chunk"))?;
        // SAFETY: the chunk lies in this process's own reservation, which
        // nothing else maps and where no Rust object or IPC page lies.
        let mapped = unsafe {
            std::os::seraph::mem_map_funded(cap, info.self_aspace, va, 0, CHUNK_PAGES, MAP_WRITABLE)
        };
        mapped.map_err(|e| format!("path=grant: chunk {chunk}: map: error {e}"))?;
        // SAFETY: the chunk was just mapped read-write in this process's own
        // reservation and holds no Rust object.
        unsafe { core::ptr::write_volatile(va as *mut u64, 1) };
        let cycles = counters.read().since(&start).cycles;
        let after = GrantCounts::read()?;
        if chunk >= WARMUP_CHUNKS
        {
            if cpus == 1
            {
                before.check_window(after, chunk)?;
            }
            samples.push(cycles);
        }
    }
    let idle_halts = idle.close();
    let mean = bench::mean(&samples).ok_or_else(|| "path=grant: no sample".to_string())?;
    report(
        "fault_fill",
        &[("path", Value::Word("grant")), PAGES],
        cpus,
        &mut samples,
        &[(MEAN, mean)],
        idle_halts,
    )
}

/// The grant path from a thread with no affinity, in the window form
/// (shared/bench/README.md § Window rows): what memmgr's placement beside an
/// unpinned caller saves, which the pinned `path=grant` row, kept apart from
/// memmgr by the synchronous wake rule, cannot show
/// (core/kernel/docs/scheduler.md § Thread Assignment).
///
/// Each window, pinned to [`BENCH_CPU`], the thread makes one untimed grant,
/// whose call blocks and so leaves it on that CPU, opens its idle-halt span,
/// reads the counters, and clears its affinity; it makes the window's grants,
/// reads again, closes the span and pins itself once more. Clearing an
/// affinity, and naming the CPU the thread is on, move nothing, and no
/// blocking call falls between the closing read and the span's close, so a
/// window counts when the span closes with no halt ([`WindowEnd::from_close`]).
/// The line carries `remote_wakes=`, the thread's wakes linked on another CPU
/// than its waker's over the counted windows: one per grant's reply when
/// memmgr stays apart from the thread, none when it runs beside it.
fn fill_by_grant_unpinned(counters: &Counters, cpus: u32) -> Outcome
{
    let shape = WindowShape::for_ops(ANY_GRANTS)
        .ok_or_else(|| "path=grant affinity=any: no window".to_string())?;
    let info = startup_info();
    // The warm-up, each window's untimed grant and its timed ones, and the
    // untimed grant after the last window.
    let chunks = u64::from(shape.windows)
        .saturating_mul(u64::from(shape.ops).saturating_add(1))
        .saturating_add(WARMUP_CHUNKS)
        .saturating_add(1);
    let base = reserve_chunks(chunks).map_err(|e| format!("path=grant affinity=any: {e}"))?;
    let mut next = 0u64;
    let mut grant = || -> Outcome {
        let chunk = next;
        next = next.saturating_add(1);
        if chunk >= chunks
        {
            return Err(format!(
                "path=grant affinity=any: chunk {chunk} past the reservation"
            ));
        }
        let va = chunk_va(base, chunk);
        let cap = request_contiguous(info.memmgr_endpoint, CHUNK_PAGES).ok_or_else(|| {
            format!("path=grant affinity=any: chunk {chunk}: memmgr granted no chunk")
        })?;
        // SAFETY: the chunk lies in this process's own reservation, which
        // nothing else maps and where no Rust object or IPC page lies.
        let mapped = unsafe {
            std::os::seraph::mem_map_funded(cap, info.self_aspace, va, 0, CHUNK_PAGES, MAP_WRITABLE)
        };
        mapped.map_err(|e| format!("path=grant affinity=any: chunk {chunk}: map: error {e}"))?;
        // SAFETY: the chunk was just mapped read-write in this process's own
        // reservation and holds no Rust object.
        unsafe { core::ptr::write_volatile(va as *mut u64, 1) };
        Ok(())
    };
    settle()?;
    for _ in 0..WARMUP_CHUNKS
    {
        grant()?;
    }
    let thread = std::os::seraph::thread::current_thread_cap();
    let mut samples = Vec::with_capacity(shape.windows as usize);
    let mut tally = WindowTally::default();
    let mut idle_halts = 0u64;
    let mut remote = Some(0u64);
    for _ in 0..shape.windows
    {
        grant()?;
        let wakes_before = remote_wakes(thread);
        let idle = IdleSpan::open();
        let start = counters.read();
        set_affinity(thread, AFFINITY_ANY)?;
        let ran = (0..shape.ops).try_for_each(|_| grant());
        let elapsed = counters.read().since(&start).cycles;
        let halts = idle.close();
        set_affinity(thread, BENCH_CPU)?;
        ran?;
        let wakes_after = remote_wakes(thread);
        idle_halts = idle_halts.saturating_add(halts.unwrap_or(0));
        let end = WindowEnd::from_close(halts);
        tally.record(end);
        if end == WindowEnd::Counted
        {
            samples.push(elapsed);
            // The counter is a wrapping 32-bit count.
            let wakes = wakes_before
                .zip(wakes_after)
                .map(|(before, after)| after.wrapping_sub(before) & u64::from(u32::MAX));
            remote = remote.zip(wakes).map(|(sum, w)| sum.saturating_add(w));
        }
    }
    // Back on BENCH_CPU before the next benchmark reads its counters.
    grant()?;
    if !tally.reaches_floor(shape)
    {
        std::os::seraph::log!(
            warn: "fault_fill path=grant affinity=any: counted windows below the floor, counted={} windows={} floor={} moved={} halted={}",
            tally.counted,
            shape.windows,
            shape.floor(),
            tally.moved,
            tally.halted
        );
        return Ok(());
    }
    let mut extras = vec![
        (WINDOW_OPS_KEY, u64::from(shape.ops)),
        (MOVED, u64::from(tally.moved)),
        (HALTED, u64::from(tally.halted)),
    ];
    extras.extend(remote.map(|w| (REMOTE_WAKES, w)));
    report(
        "fault_fill",
        &[
            ("path", Value::Word("grant")),
            PAGES,
            ("affinity", Value::Word("any")),
        ],
        cpus,
        &mut samples,
        &extras,
        Some(idle_halts),
    )
}

/// Set the affinity of `thread`, the calling thread, to `cpu`.
fn set_affinity(thread: u64, cpu: u32) -> Outcome
{
    syscall::thread_set_affinity(thread, cpu)
        .map_err(|e| format!("path=grant affinity=any: set affinity to {cpu:#x}: error {e}"))
}

/// The thread's remote wakes so far; `None` when the read failed.
fn remote_wakes(thread: u64) -> Option<u64>
{
    syscall::cap_info_thread_placement(thread, syscall_abi::THREAD_PLACEMENT_REMOTE_WAKES).ok()
}

/// One Memory cap of `pages` contiguous pages from memmgr
/// (`REQUEST_MEMORY_CAPS` with `REQUIRE_CONTIGUOUS`). `None` when the
/// request fails or the reply is not one cap of `pages` pages.
#[expect(
    clippy::inline_always,
    reason = "both grant rows time the request inside their windows, so a call around it would be measured with it"
)]
#[inline(always)]
fn request_contiguous(memmgr_ep: u64, pages: u64) -> Option<u64>
{
    let flags = u64::from(ipc::memmgr_labels::REQUIRE_CONTIGUOUS) << 32;
    let msg = ipc::IpcMessage::builder(ipc::memmgr_labels::REQUEST_MEMORY_CAPS)
        .word(0, pages | flags)
        .build();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(memmgr_ep, &msg, ipc_buf) }.ok()?;
    let (counts, _) = ipc::memmgr_grant_layout(&reply)?;
    if counts != [pages]
    {
        return None;
    }
    reply.caps().first().copied()
}

/// `fault_scaling`: for each thread count k of [`SCALING_THREADS`] that the
/// system has CPUs for, k threads, thread i pinned to CPU i with its own
/// counters and its own demand region, fault their chunks at once, each in
/// the `pages=16` row's pattern ([`Pattern::Chunk`]). The line
/// of k holds every thread's timed samples, and as `idle_halts=` the halts of
/// every thread's CPU over that thread's measured loop, summed. A count above
/// the CPUs online logs a SKIP line.
pub fn scaling(cpus: u32) -> Outcome
{
    for threads in SCALING_THREADS
    {
        if threads > cpus
        {
            skip(
                "fault_scaling",
                &format!("threads={threads}: needs {threads} CPUs, {cpus} online"),
            );
            continue;
        }
        prime(u64::from(threads).saturating_mul(Pattern::Chunk.region_pages()))
            .map_err(|e| format!("threads={threads}: {e}"))?;
        let (mut samples, idle_halts) = run_workers(threads, "ubench-fault", fault_worker)
            .map_err(|e| format!("threads={threads}: {e}"))?;
        report(
            "fault_scaling",
            &[("threads", Value::Num(u64::from(threads))), PAGES],
            cpus,
            &mut samples,
            &[],
            idle_halts,
        )?;
    }
    Ok(())
}

/// One worker of `fault_scaling`: pinned to `cpu`, with counters opened
/// there and a demand region of its own, it faults its chunks once the gate
/// opens and returns its timed samples and the halts of its CPU over its
/// measured loop ([`IdleSpan`]).
///
/// It arrives at the gate whatever its set-up's outcome, so a failed set-up
/// never holds the others back; it reports the failure after the gate.
fn fault_worker(cpu: u32, gate: &Gate) -> Result<(Vec<u64>, Option<u64>), String>
{
    let setup = pin_to(cpu).and_then(|()| {
        // The CPU count bounds `cpu`: a worker past it would not run there.
        let online = cpu_count()?;
        if cpu >= online
        {
            return Err(format!("CPU {cpu} is not online ({online} CPUs)"));
        }
        register_demand_paged(Pattern::Chunk.region_pages())
            .map_err(|e| format!("CPU {cpu}: register the demand region: {e}"))
    });
    // Settled last, once pinned and set up, so the measured loop opens with
    // no other thread waiting on this CPU (`settle`).
    let setup = setup.and_then(|region| match settle()
    {
        Ok(()) => Ok(region),
        Err(e) =>
        {
            // SAFETY: nothing touched the region, and the IPC buffer lies
            // outside it.
            let _ = unsafe { unregister_demand_paged(region) };
            Err(format!("CPU {cpu}: {e}"))
        }
    });
    let counters = Counters::open();
    let signal = gate.arrive_and_wait();
    let region = setup?;
    if signal != Signal::Go
    {
        // SAFETY: nothing touched the region, and the IPC buffer lies outside
        // it.
        let _ = unsafe { unregister_demand_paged(region) };
        return Err(format!("CPU {cpu}: the run was aborted"));
    }
    let base = region.va_start();
    let mut samples = Vec::with_capacity(CHUNKS_LEN);
    let idle = IdleSpan::open();
    for store in 0..Pattern::Chunk.stores()
    {
        let va = Pattern::Chunk.va(base, store);
        let start = counters.read();
        // SAFETY: `va` starts a chunk of a read-write demand region this
        // thread registered, which holds no Rust object; the store's fault is
        // backed by the pager.
        unsafe { core::ptr::write_volatile(va as *mut u64, 1) };
        let cycles = counters.read().since(&start).cycles;
        if store >= Pattern::Chunk.warmup()
        {
            samples.push(cycles);
        }
    }
    let idle_halts = idle.close();
    // SAFETY: no reference into the region outlives the stores above, and the
    // IPC buffer lies outside it.
    unsafe { unregister_demand_paged(region) }
        .map_err(|e| format!("CPU {cpu}: unregister the demand region: {e}"))?;
    Ok((samples, idle_halts))
}
