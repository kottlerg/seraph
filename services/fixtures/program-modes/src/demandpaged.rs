// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fixtures/program-modes/src/demandpaged.rs

//! Demand-paging fixture for the svctest pager phase.
//!
//! Demand paging is the system-wide default, so when spawned normally procmgr
//! binds this process's fault handler to memmgr (the pager). The pager phase
//! also spawns it `pinned(true)` to prove the opt-out leaves it with no pager.
//! Seven modes, selected by argv:
//!
//!   * default — reserve an unbacked region, register it as demand-paged, and
//!     write a per-page pattern across it. Each first touch faults to memmgr,
//!     which backs the page and resumes. A second read-back pass verifies the
//!     data persisted (no re-fault, no zero-fill), proving the round-trip.
//!     Exits `SUCCESS` on success; a register failure or mismatch exits
//!     non-zero.
//!   * `oor` — touch a reserved but *unregistered* page. The pager finds no
//!     region and declines, so the kernel kills this process. If the touch
//!     somehow survives (a pager bug), exit `SUCCESS` so the harness's "must
//!     be killed" assertion fails loudly rather than hanging.
//!   * `ptdrain` — register a demand region holding a 2 MiB block whose leaf
//!     page table does not exist yet, then empty this address space's
//!     page-table pool with mappings of its own, as any other mapping of the
//!     process may after a region's funding, and only then touch the block.
//!     The pager finds the pool empty when it maps the block's chunk, and
//!     must fund the pool itself rather than decline. Exits `SUCCESS` when
//!     the touch is backed and reads back.
//!   * `teardown` — register and fill a region as the default mode does, tear
//!     it down with `unregister_demand_paged`, then register a region of the
//!     same size again. The reservation allocator takes the lowest-address
//!     first fit, so the second region lands on the first one's VA, which
//!     memmgr accepts only if the teardown removed the first registration.
//!     The second region is filled, read back and torn down the same way.
//!     Exits `SUCCESS` when both rounds pass.
//!   * `seqfill up` and `seqfill down` — register a region and store into
//!     each page of a stretch of it in address order, ascending from its first
//!     page or descending from its last, counting the stores memmgr backed
//!     pages for from this process's charge: the fault count stays within a
//!     flat chunk window's, and the pages backed past the stretch within one
//!     window.
//!   * `sparse` — store into one page of every other chunk of a region, so no
//!     store has a backed neighbour: memmgr backs at most the stores' pages and
//!     the chunks of the isolated faults before the region turns sparse.
//!   * `streams` — four threads each fill a quarter of one region page by
//!     page, together: the fault count stays within a flat chunk window's.
//!
//! Driven by `services/svctest`'s pager phases.

use std::os::seraph::{
    register_demand_paged, reserve_pages, startup_info, unregister_demand_paged,
};
use std::process::ExitCode;
use std::sync::{Arc, Barrier, Mutex};

use syscall_abi::{CAP_INFO_ASPACE_PT_BUDGET, MAP_READ, PAGE_SIZE, SyscallError};

const PAGES: usize = 4;
const PAGE: usize = 4096;
/// Bytes of the demand region `fill_and_verify` covers.
const REGION_BYTES: usize = PAGES * PAGE;

/// Pages one last-level page table spans: 512 entries of 4 KiB, 2 MiB, under
/// every paging mode of both architectures.
const TABLE_SPAN_PAGES: u64 = 512;

/// Pages of one chunk, memmgr's `DEMAND_CHUNK_PAGES`: a flat chunk window
/// backs one chunk per fault.
const CHUNK_PAGES: u64 = 16;

/// The largest window a fault may back, in pages: memmgr's `WINDOW_MAX` at
/// the most its policy allows (services/memmgr/docs/memory-pool.md § Demand
/// faults).
const WINDOW_MAX_BOUND: u64 = 64;

/// The chunks a region's isolated faults may back whole before the region
/// turns sparse and a fault backs its page alone: memmgr's `SPARSE_SCORE`.
const SPARSE_SCORE: u64 = 8;

/// Pages of the region the `seqfill`, `sparse` and `streams` modes touch.
const WINDOW_REGION_PAGES: u64 = 1024;

/// Pages a `seqfill` mode stores into: past a window's length from either
/// end, and no whole number of chunks, so the last fault's window runs past
/// the stretch.
const SEQ_FILL_PAGES: u64 = 520;

/// Threads of the `streams` mode, each filling its own quarter of the region.
const STREAMS: u64 = 4;

/// Mappings the `ptdrain` drain makes past the pool's reported page count
/// before it gives up on emptying the pool: each needs at least one fresh
/// table page, so the pool's pages plus this slack are always enough.
const DRAIN_SLACK: u64 = 16;

pub fn main() -> ExitCode
{
    if std::env::args().any(|a| a == "oor")
    {
        out_of_region()
    }
    else if std::env::args().any(|a| a == "ptdrain")
    {
        page_table_drain()
    }
    else if std::env::args().any(|a| a == "teardown")
    {
        teardown()
    }
    else if std::env::args().any(|a| a == "seqfill")
    {
        let order = if std::env::args().any(|a| a == "down")
        {
            Order::Descending
        }
        else
        {
            Order::Ascending
        };
        seq_fill(order)
    }
    else if std::env::args().any(|a| a == "sparse")
    {
        sparse()
    }
    else if std::env::args().any(|a| a == "streams")
    {
        streams()
    }
    else
    {
        in_region()
    }
}

#[expect(
    clippy::cast_possible_truncation,
    reason = "the pattern byte is intentionally the low 8 bits of a per-(page, byte) mix; \
              truncation is the point"
)]
fn pattern(page: usize, byte: usize) -> u8
{
    (page as u8).wrapping_mul(31).wrapping_add(byte as u8)
}

fn in_region() -> ExitCode
{
    let Ok(range) = register_demand_paged(PAGES as u64)
    else
    {
        return ExitCode::from(2);
    };
    // SAFETY: the range is a demand region this process registered and holds
    // no Rust object.
    if unsafe { fill_and_verify(range.va_start() as *mut u8) }
    {
        ExitCode::SUCCESS
    }
    else
    {
        ExitCode::from(3)
    }
}

/// Write the per-(page, byte) pattern across the `PAGES`-page demand region at
/// `base`, then read it back. Returns whether every byte matched.
///
/// # Safety
/// `[base, base + REGION_BYTES)` is a read-write demand region this process
/// registered with the pager, and no Rust object lies in it.
unsafe fn fill_and_verify(base: *mut u8) -> bool
{
    // First pass: write. The first store into each page faults; memmgr backs it
    // and the store retries against the now-mapped page. Byte `k` of the region
    // is byte `k % PAGE` of page `k / PAGE`.
    for k in 0..REGION_BYTES
    {
        // SAFETY: `k < REGION_BYTES`, so the offset stays inside the region
        // the caller's contract names.
        let byte = unsafe { base.add(k) };
        // SAFETY: [base, base + REGION_BYTES) is a registered demand-paged
        // region holding no Rust object; touches are backed by the pager on
        // fault.
        unsafe {
            *byte = pattern(k / PAGE, k % PAGE);
        }
    }

    // Second pass: read back. Proves the pages stayed mapped (no re-fault, no
    // zero-fill) and were mapped writable.
    for k in 0..REGION_BYTES
    {
        // SAFETY: `k < REGION_BYTES`, so the offset stays inside the region.
        let byte = unsafe { base.add(k) };
        // SAFETY: same region, now fully backed.
        let got = unsafe { *byte };
        if got != pattern(k / PAGE, k % PAGE)
        {
            return false;
        }
    }
    true
}

fn teardown() -> ExitCode
{
    let mut first_va = None;
    for _ in 0..2
    {
        let Ok(range) = register_demand_paged(PAGES as u64)
        else
        {
            return ExitCode::from(2);
        };
        let va = range.va_start();
        // The second round's reservation is the lowest-address first fit, as
        // the first round's was, over the same free space once the first
        // round's teardown released it.
        if *first_va.get_or_insert(va) != va
        {
            return ExitCode::from(5);
        }
        // SAFETY: the range is a demand region this process registered and
        // holds no Rust object.
        if !unsafe { fill_and_verify(va as *mut u8) }
        {
            return ExitCode::from(3);
        }
        // SAFETY: no reference into the range outlives `fill_and_verify`, and
        // the IPC buffer lies outside it.
        if unsafe { unregister_demand_paged(range) }.is_err()
        {
            return ExitCode::from(4);
        }
    }
    ExitCode::SUCCESS
}

/// This process's own charge in pages (`QUERY_MEMORY_USAGE` `data[0]`):
/// each demand fault memmgr serves for it raises the charge by the pages it
/// backs. `None` when the query fails.
fn own_pages() -> Option<u64>
{
    let memmgr = startup_info().memmgr_endpoint;
    let msg = ipc::IpcMessage::new(ipc::memmgr_labels::QUERY_MEMORY_USAGE);
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is this thread's kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(memmgr, &msg, ipc_buf) }.ok()?;
    (reply.label == ipc::memmgr_errors::SUCCESS).then(|| reply.word(0))
}

/// The word `store` writes into the page `page` of a window mode's region.
const fn window_tag(page: u64) -> u64
{
    0x0057_1D00_0000_0000 | page
}

/// Store [`window_tag`] into the first word of page `page` of the region at
/// `base`, reading this process's charge after it: returns the charge, or
/// `None` when the query fails.
///
/// # Safety
/// Page `page` lies in a read-write demand region at `base` this process
/// registered, where no Rust object lies.
unsafe fn store(base: u64, page: u64) -> Option<u64>
{
    let va = base.wrapping_add(page.wrapping_mul(PAGE_SIZE));
    // SAFETY: the caller's contract; the store's fault is backed by the pager.
    unsafe { core::ptr::write_volatile(va as *mut u64, window_tag(page)) };
    own_pages()
}

/// Whether the first word of page `page` of the region at `base` holds what
/// [`store`] wrote there.
///
/// # Safety
/// As [`store`]'s, the page stored into.
unsafe fn holds_tag(base: u64, page: u64) -> bool
{
    let va = base.wrapping_add(page.wrapping_mul(PAGE_SIZE));
    // SAFETY: the caller's contract.
    unsafe { core::ptr::read_volatile(va as *const u64) == window_tag(page) }
}

/// The order of a `seqfill` mode's stores.
#[derive(Clone, Copy)]
enum Order
{
    /// From the region's first page up.
    Ascending,
    /// From the region's last page down.
    Descending,
}

/// The `seqfill` modes: [`SEQ_FILL_PAGES`] pages of a region of
/// [`WINDOW_REGION_PAGES`], stored into in address order from its first page,
/// or, [`Order::Descending`], from its last. Exit codes: `0` when every store reads
/// back and both bounds hold; `2` if the registration fails; `3` on a
/// mismatch; `4` if a charge query fails; `5` when the faults exceed a flat
/// chunk window's; `6` when the pages backed exceed the stretch by a window
/// or more.
fn seq_fill(order: Order) -> ExitCode
{
    let Ok(range) = register_demand_paged(WINDOW_REGION_PAGES)
    else
    {
        return ExitCode::from(2);
    };
    let base = range.va_start();
    let page_of = |i: u64| match order
    {
        Order::Descending => WINDOW_REGION_PAGES.saturating_sub(1).saturating_sub(i),
        Order::Ascending => i,
    };
    let Some(start) = own_pages()
    else
    {
        return ExitCode::from(4);
    };
    let (mut charged, mut faults) = (start, 0u64);
    for i in 0..SEQ_FILL_PAGES
    {
        // SAFETY: the page lies in the demand region this process registered,
        // which holds no Rust object.
        let Some(now) = (unsafe { store(base, page_of(i)) })
        else
        {
            return ExitCode::from(4);
        };
        faults = faults.saturating_add(u64::from(now > charged));
        charged = now;
    }
    let backed = charged.saturating_sub(start);
    let direction = match order
    {
        Order::Descending => "down",
        Order::Ascending => "up",
    };
    std::os::seraph::log!(
        "seqfill {direction}: {faults} faults, {backed} pages backed for {SEQ_FILL_PAGES}"
    );
    // SAFETY: as above, each page stored into.
    if !(0..SEQ_FILL_PAGES).all(|i| unsafe { holds_tag(base, page_of(i)) })
    {
        return ExitCode::from(3);
    }
    if faults > SEQ_FILL_PAGES.div_ceil(CHUNK_PAGES)
    {
        return ExitCode::from(5);
    }
    if backed > SEQ_FILL_PAGES + WINDOW_MAX_BOUND - 1
    {
        return ExitCode::from(6);
    }
    ExitCode::SUCCESS
}

/// The `sparse` mode: one store into page 7 of every other chunk of a region
/// of [`WINDOW_REGION_PAGES`], none beside a backed page. Exit codes: `0`
/// when every store reads back and the pages backed are at most the stores
/// and [`SPARSE_SCORE`] chunks; `2` if the registration fails; `3` on a
/// mismatch; `4` if a charge query fails; `5` when more is backed.
fn sparse() -> ExitCode
{
    let Ok(range) = register_demand_paged(WINDOW_REGION_PAGES)
    else
    {
        return ExitCode::from(2);
    };
    let base = range.va_start();
    let touches = WINDOW_REGION_PAGES / (2 * CHUNK_PAGES);
    let page_of = |i: u64| i.saturating_mul(2 * CHUNK_PAGES).saturating_add(7);
    let Some(start) = own_pages()
    else
    {
        return ExitCode::from(4);
    };
    let mut charged = start;
    for i in 0..touches
    {
        // SAFETY: the page lies in the demand region this process registered,
        // which holds no Rust object.
        let Some(now) = (unsafe { store(base, page_of(i)) })
        else
        {
            return ExitCode::from(4);
        };
        charged = now;
    }
    let backed = charged.saturating_sub(start);
    std::os::seraph::log!("sparse: {backed} pages backed for {touches} touches");
    // SAFETY: as above, each page stored into.
    if !(0..touches).all(|i| unsafe { holds_tag(base, page_of(i)) })
    {
        return ExitCode::from(3);
    }
    if backed > touches + SPARSE_SCORE * CHUNK_PAGES
    {
        return ExitCode::from(5);
    }
    ExitCode::SUCCESS
}

/// The `streams` mode: [`STREAMS`] threads, started together, each store
/// into every page of its own quarter of a region of [`WINDOW_REGION_PAGES`]
/// in address order. One lock holds each store and the charge read after it,
/// so the charge's rise is that store's alone, while the streams' stores
/// still interleave page by page. Exit codes: `0` when every store reads
/// back and the faults are at most a flat chunk window's; `2` if the
/// registration or a thread's spawn fails; `3` on a mismatch; `4` if a
/// charge query fails; `5` when the faults exceed a flat chunk window's.
fn streams() -> ExitCode
{
    let Ok(range) = register_demand_paged(WINDOW_REGION_PAGES)
    else
    {
        return ExitCode::from(2);
    };
    let base = range.va_start();
    let quarter = WINDOW_REGION_PAGES / STREAMS;
    let lock = Arc::new(Mutex::new(()));
    let start = Arc::new(Barrier::new(usize::try_from(STREAMS).unwrap_or(1)));
    let mut threads = Vec::new();
    for s in 0..STREAMS
    {
        let (lock, start) = (Arc::clone(&lock), Arc::clone(&start));
        let spawned = std::thread::Builder::new().spawn(move || -> Option<u64> {
            // A first query outside the timed stores grows the thread's
            // stack for them, so no store's charge holds a stack page.
            own_pages()?;
            start.wait();
            let mut faults = 0u64;
            let first = s.saturating_mul(quarter);
            for page in first..first.saturating_add(quarter)
            {
                let _held = lock.lock().ok()?;
                let before = own_pages()?;
                // SAFETY: the page lies in the demand region this process
                // registered, which holds no Rust object.
                let after = unsafe { store(base, page) }?;
                faults = faults.saturating_add(u64::from(after > before));
            }
            Some(faults)
        });
        let Ok(thread) = spawned
        else
        {
            return ExitCode::from(2);
        };
        threads.push(thread);
    }
    let mut faults = 0u64;
    for thread in threads
    {
        let Some(own) = thread.join().ok().flatten()
        else
        {
            return ExitCode::from(4);
        };
        faults = faults.saturating_add(own);
    }
    std::os::seraph::log!("streams: {faults} faults for {STREAMS} streams of {quarter} pages");
    // SAFETY: as above, each page stored into.
    if !(0..WINDOW_REGION_PAGES).all(|page| unsafe { holds_tag(base, page) })
    {
        return ExitCode::from(3);
    }
    if faults > WINDOW_REGION_PAGES / CHUNK_PAGES
    {
        return ExitCode::from(5);
    }
    ExitCode::SUCCESS
}

fn out_of_region() -> ExitCode
{
    let Ok(range) = reserve_pages(1)
    else
    {
        return ExitCode::from(2);
    };
    let p = range.va_start() as *mut u8;
    // SAFETY: deliberate fault on an unregistered VA. The pager replies KILL
    // and control should not return.
    unsafe {
        core::ptr::write_volatile(p, 0xAB);
    }
    // Reached only if the pager wrongly backed an unregistered fault; exit
    // success so the harness's "must be killed" assertion fails loudly.
    ExitCode::SUCCESS
}

/// One page of RAM from memmgr (`REQUEST_MEMORY_CAPS`), as a Memory cap this
/// process may map. `None` when the request fails.
fn request_frame(memmgr_ep: u64) -> Option<u64>
{
    let msg = ipc::IpcMessage::builder(ipc::memmgr_labels::REQUEST_MEMORY_CAPS)
        .word(0, 1)
        .build();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is this thread's kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(memmgr_ep, &msg, ipc_buf) }.ok()?;
    if reply.label != ipc::memmgr_errors::SUCCESS
    {
        return None;
    }
    reply.caps().first().copied()
}

/// The `ptdrain` mode: a demand fault that finds the address space's
/// page-table pool empty is still backed. Exit codes: `0` when the touch is
/// backed and reads back; `2` if a reservation or the registration fails; `3`
/// on a mismatch; `4` if the frame request or a drain mapping fails for a
/// reason other than an empty pool; `5` if the drain does not empty the pool.
fn page_table_drain() -> ExitCode
{
    let info = startup_info();
    let aspace = info.self_aspace;
    let span = TABLE_SPAN_PAGES * PAGE_SIZE;

    // Two spans hold one whole 2 MiB-aligned block. The reservation is this
    // process's alone and nothing has touched it, so no leaf table covers the
    // block: its first touch needs a fresh table page from the pool. The
    // registration funds the pool for the region.
    let Ok(region) = register_demand_paged(2 * TABLE_SPAN_PAGES)
    else
    {
        return ExitCode::from(2);
    };
    let target = region.va_start().next_multiple_of(span);

    let Some(frame) = request_frame(info.memmgr_endpoint)
    else
    {
        return ExitCode::from(4);
    };
    let pool_pages = |aspace| {
        syscall::cap_info(aspace, CAP_INFO_ASPACE_PT_BUDGET).map_or(u64::MAX, |b| b / PAGE_SIZE)
    };
    let blocks = pool_pages(aspace).saturating_add(DRAIN_SLACK);
    let Some(drain_pages) = blocks
        .checked_add(1)
        .and_then(|b| b.checked_mul(TABLE_SPAN_PAGES))
    else
    {
        return ExitCode::from(5);
    };
    let Ok(drain) = reserve_pages(drain_pages)
    else
    {
        return ExitCode::from(2);
    };

    // Map the frame once in each 2 MiB block of the second reservation: each
    // map takes at least a fresh leaf table from the pool, until the kernel
    // reports the pool empty.
    let first = drain.va_start().next_multiple_of(span);
    let mut emptied = false;
    for b in 0..blocks
    {
        // The block lies inside `drain`, whose size was checked above, so its
        // address does not overflow.
        let Some(va) = b.checked_mul(span).and_then(|off| first.checked_add(off))
        else
        {
            return ExitCode::from(2);
        };
        // SAFETY: the page lies in this process's own reservation `drain`,
        // which nothing else maps and where no Rust object or IPC page lies.
        match unsafe { syscall::mem_map(frame, aspace, va, 0, 1, MAP_READ) }
        {
            Ok(()) =>
            {}
            Err(e) if e == SyscallError::OutOfMemory as i64 =>
            {
                emptied = true;
                break;
            }
            Err(_) => return ExitCode::from(4),
        }
    }
    if !emptied || pool_pages(aspace) != 0
    {
        return ExitCode::from(5);
    }

    // The first touch of the block faults to the pager with the pool empty.
    let base = target as *mut u8;
    for i in 0..PAGE
    {
        // SAFETY: `i < PAGE`, so the offset stays inside the page `target`
        // starts.
        let byte = unsafe { base.add(i) };
        // SAFETY: `target` starts a page of the registered demand region;
        // the store is backed by the pager on fault.
        unsafe { core::ptr::write_volatile(byte, pattern(0, i)) };
    }
    for i in 0..PAGE
    {
        // SAFETY: `i < PAGE`, so the offset stays inside the page.
        let byte = unsafe { base.add(i) };
        // SAFETY: the same page, now backed.
        if unsafe { core::ptr::read_volatile(byte) } != pattern(0, i)
        {
            return ExitCode::from(3);
        }
    }
    ExitCode::SUCCESS
}
