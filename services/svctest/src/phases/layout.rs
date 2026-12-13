// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/layout.rs

//! Per-process address-space bounds: the heap and reservation arena placed in
//! the zones sized to the user half, one allocation far past the free heap
//! tail, freed reservation VA reused past any fixed run-table size, a
//! main-thread TLS block wider than a page, demand regions and reservations of
//! a whole chunk or more placed at the demand alignment, spawned threads' IPC
//! buffers in the arena, and the loader's parse of the stack note std emits.

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::os::seraph::{ReservedRange, reserve_pages, startup_info, unreserve_pages};

use crate::bootstrap::Caps;
use crate::runner::Phase;

const PAGE: usize = 4096;

/// Bytes of the wide thread-local below: three pages, so svctest's `PT_TLS`
/// block spans more than one page and its loader maps a multi-page block.
const WIDE_TLS_BYTES: usize = 3 * PAGE;

std::thread_local! {
    static WIDE_TLS: RefCell<[u8; WIDE_TLS_BYTES]> = const { RefCell::new([0; WIDE_TLS_BYTES]) };
}

/// Phases that need only the heap and the arena.
pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "growth_zones_follow_user_half",
            run: growth_zones_phase,
        },
        Phase {
            name: "large_single_allocation",
            run: large_single_allocation_phase,
        },
        Phase {
            name: "reservation_holes_reused",
            run: reservation_holes_reused_phase,
        },
        Phase {
            name: "demand_regions_aligned",
            run: demand_regions_aligned_phase,
        },
        Phase {
            name: "reservations_chunk_aligned",
            run: reservations_chunk_aligned_phase,
        },
        Phase {
            name: "wide_main_tls",
            run: wide_main_tls_phase,
        },
        Phase {
            name: "spawned_ipc_buffer_in_arena",
            run: spawned_ipc_buffer_in_arena_phase,
        },
        Phase {
            name: "stack_note_parsed",
            run: stack_note_parsed_phase,
        },
    ]
}

/// The heap and the reservation arena lie in the zones `process-layout`
/// sizes to this process's user half, which `_start` learned from the
/// kernel. Under a user half wider than Sv39's the zones lie above
/// `LAYOUT_VA_CEILING`; a runtime that never learned the size would leave
/// them in the Sv39 zones.
pub fn growth_zones_phase(_: &Caps)
{
    let top = std::os::seraph::user_va_top();
    assert!(
        [
            1 << 38,
            (1 << 47) - 4096,
            1 << 47,
            (1 << 56) - 4096,
            1 << 56
        ]
        .contains(&top),
        "user_va_top {top:#x} is no supported mode's user top"
    );
    let zones = process_layout::growth_zones(top);

    let boxed = Box::new(0u64);
    let heap_va = (&raw const *boxed).addr() as u64;
    assert!(
        heap_va >= zones.heap.window.base && heap_va < zones.heap.end_bound(),
        "heap allocation {heap_va:#x} outside the heap zone {:?}",
        zones.heap
    );
    let range = reserve_pages(1).expect("reserve_pages(1)");
    let arena_va = range.va_start();
    unreserve_pages(range);
    assert!(
        arena_va >= zones.arena.window.base && arena_va < zones.arena.end_bound(),
        "reservation {arena_va:#x} outside the arena zone {:?}",
        zones.arena
    );
    if top > process_layout::LAYOUT_VA_CEILING
    {
        assert!(
            heap_va >= process_layout::LAYOUT_VA_CEILING,
            "heap {heap_va:#x} stayed below the fixed tier in a {top:#x} user half"
        );
    }
    std::os::seraph::log!(
        "growth_zones_follow_user_half: top={top:#x} heap={heap_va:#x} arena={arena_va:#x}"
    );
}

/// A spawned thread's IPC buffer is a page of its own in the reservation
/// arena, outside the byte heap, whose demand floor the pager backs: the
/// kernel's IPC-buffer copies are not restartable, so the page is one the
/// runtime mapped from a grant of its own (docs/userspace-memory-model.md
/// § Page Reservations). A thread spawned by that thread gets its own page
/// too, its grant requested over the first thread's buffer, and the two
/// threads, both live, hold different pages.
pub fn spawned_ipc_buffer_in_arena_phase(_: &Caps)
{
    let zones = process_layout::growth_zones(std::os::seraph::user_va_top());
    let own_buffer = || std::os::seraph::current_ipc_buf().addr() as u64;
    let (outer, inner) = std::thread::spawn(move || {
        let inner = std::thread::spawn(own_buffer)
            .join()
            .expect("nested IPC-buffer thread panicked");
        (own_buffer(), inner)
    })
    .join()
    .expect("IPC-buffer thread panicked");

    for (who, va) in [("spawned", outer), ("nested", inner)]
    {
        assert_ne!(va, 0, "{who} thread registered no IPC buffer");
        assert!(
            va.is_multiple_of(syscall_abi::PAGE_SIZE),
            "{who} thread's IPC buffer {va:#x} is not page-aligned"
        );
        assert!(
            va >= zones.arena.window.base && va < zones.arena.end_bound(),
            "{who} thread's IPC buffer {va:#x} outside the arena zone {:?}",
            zones.arena
        );
    }
    assert_ne!(
        outer, inner,
        "two live threads share the IPC buffer {outer:#x}"
    );
    std::os::seraph::log!("spawned_ipc_buffer_in_arena: outer={outer:#x} inner={inner:#x}");
}

/// One allocation far larger than the free heap tail plus any single grow
/// increment succeeds, and the kernel can write into fresh heap pages: a
/// `SYS_GETRANDOM` into a fresh allocation's spare capacity fills it, whether
/// a grow mapped the page eagerly or it is a demand-floor page the pager backs
/// on the copy's fault, the call then re-executing (docs/fault-handling.md
/// § Kernel Copies).
pub fn large_single_allocation_phase(_: &Caps)
{
    const LARGE: usize = 8 << 20;

    let mut fresh: Vec<u8> = Vec::with_capacity(16 * PAGE);
    let spare = fresh.spare_capacity_mut();
    for page in 0..16usize
    {
        let at = spare
            .get_mut(page.checked_mul(PAGE).expect("fresh heap page offset")..)
            .expect("fresh heap page inside the spare capacity")
            .as_mut_ptr()
            .cast::<u8>();
        // SAFETY: `at` is the start of a page-sized span of the Vec's spare
        // capacity, writable for 64 bytes, and any byte value is a valid u8.
        let n = unsafe { syscall::getrandom_raw(at, 64) }
            .unwrap_or_else(|e| panic!("getrandom into fresh heap page {page} failed: {e}"));
        assert_eq!(n, 64, "short getrandom into fresh heap page {page}");
    }
    drop(fresh);

    let mut big: Vec<u8> = Vec::new();
    big.try_reserve_exact(LARGE)
        .expect("one 8 MiB allocation refused");
    big.resize(LARGE, 0xA5);
    *big.last_mut().expect("the 8 MiB allocation is empty") = 0x5A;
    assert_eq!(big.first().copied(), Some(0xA5));
    assert_eq!(big.get(LARGE / 2).copied(), Some(0xA5));
    assert_eq!(big.last().copied(), Some(0x5A));
    drop(big);
}

/// Freed reservations leave more holes than any fixed run table holds, and
/// every hole is handed out again: a run table that dropped a freed run
/// would leave that VA unreachable until the process exits.
pub fn reservation_holes_reused_phase(_: &Caps)
{
    const HOLES: usize = 100;

    // Reserve every range first, then free every other one, so each freed
    // page lies between two live reservations and stays its own run.
    let ranges: Vec<ReservedRange> = (0..=2 * HOLES)
        .map(|_| reserve_pages(1).expect("reserve_pages(1) while making holes"))
        .collect();
    let mut kept: Vec<ReservedRange> = Vec::with_capacity(HOLES + 1);
    let mut holes: BTreeSet<u64> = BTreeSet::new();
    for (i, range) in ranges.into_iter().enumerate()
    {
        if i % 2 == 1
        {
            holes.insert(range.va_start());
            unreserve_pages(range);
        }
        else
        {
            kept.push(range);
        }
    }
    assert_eq!(holes.len(), HOLES);

    // Lowest-address first fit returns the holes before any fresh VA; the
    // bound only stops a leak from looping forever.
    let mut refill: Vec<ReservedRange> = Vec::with_capacity(HOLES);
    while !holes.is_empty() && refill.len() < 4 * HOLES
    {
        let range = reserve_pages(1).expect("reserve_pages(1) while refilling holes");
        holes.remove(&range.va_start());
        refill.push(range);
    }
    let leaked = holes.len();
    for range in kept.into_iter().chain(refill)
    {
        unreserve_pages(range);
    }
    assert_eq!(
        leaked, 0,
        "{leaked} of {HOLES} freed reservation holes were never reused"
    );
}

/// `register_demand_paged` places every region at
/// `process_layout::demand_region_align` of its length, whatever the arena's
/// lowest free VA: a one-page reservation first leaves that VA off the
/// alignment, so the arena must skip a head to place each region. Each region
/// is backed at its first and last page, and its VA is reserved again once it
/// is unregistered.
pub fn demand_regions_aligned_phase(_: &Caps)
{
    const LENGTHS: [u64; 4] = [1, 3, 16, 17];

    let skew = reserve_pages(1).expect("demand_regions_aligned: reserve_pages(1)");
    let mut regions: Vec<ReservedRange> = Vec::with_capacity(LENGTHS.len());
    for pages in LENGTHS
    {
        let region = std::os::seraph::register_demand_paged(pages)
            .unwrap_or_else(|e| panic!("demand_regions_aligned: register {pages} pages: {e}"));
        let base = region.va_start();
        let align = process_layout::demand_region_align(pages);
        assert!(
            base.is_multiple_of(align),
            "a {pages}-page demand region at {base:#x} is not aligned to {align:#x}"
        );
        let last = base.saturating_add(pages.saturating_sub(1).saturating_mul(PAGE as u64));
        for va in [base, last]
        {
            // SAFETY: the page lies in the region registered read-write above,
            // which no Rust object occupies.
            unsafe { (va as *mut u8).write_volatile(0x3C) };
        }
        regions.push(region);
    }
    for region in regions
    {
        // SAFETY: no Rust reference and no IPC buffer lies in the region.
        unsafe { std::os::seraph::unregister_demand_paged(region) }
            .expect("demand_regions_aligned: unregister");
    }
    unreserve_pages(skew);
}

/// `reserve_pages` places a reservation of a 64 KiB chunk or more at a
/// 64 KiB-aligned start (`process_layout::reservation_align`), whatever the
/// arena's lowest free VA, which a one-page reservation first leaves off the
/// alignment. A contiguous grant of two whole chunks, which memmgr carves at a
/// 64 KiB-aligned frame while its pool holds a free run of one chunk less a
/// page past the grant (docs/userspace-memory-model.md § Page Reservations),
/// then maps there, on riscv64 as one Svnapot group a chunk
/// (core/kernel/docs/memory-internals.md § NAPOT Contiguity (RISC-V)): there a
/// touch of one page reads in a harvest as a touch of its whole chunk, on
/// x86_64 as a touch of the page alone. Every page then reads back through the
/// mapping what was stored through it. On riscv64 the phase fails before the
/// grant when memmgr reports no such run: the pool is then not in the state
/// the check needs.
pub fn reservations_chunk_aligned_phase(_: &Caps)
{
    let skew = reserve_pages(1).expect("reservations_chunk_aligned: reserve_pages(1)");
    reservations_take_chunk_alignment();
    chunk_grant_maps_as_groups();
    unreserve_pages(skew);
}

/// Reserves ranges of one chunk or more, each checked 64 KiB-aligned, and
/// releases them.
fn reservations_take_chunk_alignment()
{
    const LENGTHS: [u64; 4] = [16, 17, 32, 33];
    let align = process_layout::DEMAND_REGION_ALIGN;
    let mut ranges: Vec<ReservedRange> = Vec::with_capacity(LENGTHS.len());
    for pages in LENGTHS
    {
        let range = reserve_pages(pages)
            .unwrap_or_else(|e| panic!("reservations_chunk_aligned: reserve {pages} pages: {e:?}"));
        let base = range.va_start();
        assert!(
            base.is_multiple_of(align),
            "a {pages}-page reservation at {base:#x} is not aligned to {align:#x}"
        );
        ranges.push(range);
    }
    for range in ranges
    {
        unreserve_pages(range);
    }
}

/// Maps a contiguous grant of two chunks into a reservation of its length and
/// checks that a touch of one page reads as a touch of its chunk on riscv64,
/// then that every page reads back.
///
/// memmgr carves the grant at a 64 KiB-aligned frame when its pool holds a
/// free run of the grant's pages and one chunk less a page, which holds such a
/// stretch wherever it starts, and its arena a free slot for the pages below
/// it, which the request ensures before it selects
/// (services/memmgr/docs/memory-pool.md § Free-Pool Data Structure, Chunk
/// alignment). The largest free run (`QUERY_POOL_STATUS` `data[5]`) read
/// before the grant establishes the first, so on riscv64 a chunk that then
/// reads per page is a failure of the mapping, not of the pool.
fn chunk_grant_maps_as_groups()
{
    let page = PAGE as u64;
    let pages = process_layout::RESERVATION_CHUNK_PAGES.saturating_mul(2);
    let aligned_run = pages
        .saturating_add(process_layout::RESERVATION_CHUNK_PAGES)
        .saturating_sub(1)
        .saturating_mul(page);
    let largest = crate::phases::memmgr::pool_free_and_largest().1;
    assert!(
        !cfg!(target_arch = "riscv64") || largest >= aligned_run,
        "reservations_chunk_aligned: the pool is not in the state the check needs: its largest \
         free run of {largest} bytes is below the {aligned_run} bytes from which memmgr carves a \
         {pages}-page grant at a 64 KiB-aligned frame"
    );
    std::os::seraph::log!("reservations_chunk_aligned: largest free run {largest} bytes");
    let (cap, region_id) = crate::phases::memmgr::try_request_contiguous(
        u32::try_from(pages).expect("two chunks' pages fit a u32"),
    )
    .unwrap_or_else(|label| panic!("reservations_chunk_aligned: grant replied {label:#x}"));
    let range =
        reserve_pages(pages).expect("reservations_chunk_aligned: reserve the grant's range");
    let va = range.va_start();
    let aspace = startup_info().self_aspace;
    // SAFETY: `range` is a fresh reservation from the per-process arena, owned
    // here: VA no Rust object or IPC page occupies.
    unsafe {
        std::os::seraph::mem_map_funded(
            cap,
            aspace,
            va,
            0,
            pages,
            syscall_abi::MAP_READ | syscall_abi::MAP_WRITABLE,
        )
    }
    .unwrap_or_else(|e| panic!("reservations_chunk_aligned: map the grant: {e}"));
    // A touch of one page of a chunk reads as a touch of the whole chunk where
    // the chunk is one Svnapot group (core/kernel/docs/syscalls.md
    // § `SYS_ASPACE_HARVEST`). The fresh leaves read accessed and the first
    // harvest clears them; no page has been touched, so no translation of one is
    // cached and each touch below sets an accessed bit.
    let harvest = || {
        let mut bitmap = [0u8; 4];
        let count = syscall::aspace_harvest(aspace, va, pages, &mut bitmap)
            .unwrap_or_else(|e| panic!("reservations_chunk_aligned: harvest: {e}"));
        (count, bitmap)
    };
    let fresh = harvest();
    assert_eq!(
        fresh,
        (pages, [0xFF; 4]),
        "the grant's fresh pages should read accessed"
    );
    assert_eq!(
        harvest(),
        (0, [0; 4]),
        "a second harvest should report no page"
    );
    let touched = [3u64, 21];
    for p in touched
    {
        // SAFETY: the page lies in the grant mapped read-write above, which
        // holds no Rust object.
        unsafe { (va.wrapping_add(p.wrapping_mul(page)) as *mut u64).write_volatile(p) };
    }
    let expected = if cfg!(target_arch = "riscv64")
    {
        (pages, [0xFF; 4])
    }
    else
    {
        (2, [1 << 3, 0, 1 << 5, 0])
    };
    assert_eq!(
        harvest(),
        expected,
        "a touch of one page of each chunk should read as a touch of the chunk on riscv64 and of \
         the page alone on x86_64"
    );
    grant_reads_back(va, pages);
    // SAFETY: no reference into the mapping outlives the accesses above.
    unsafe { syscall::mem_unmap(aspace, va, pages) }
        .expect("reservations_chunk_aligned: unmap the grant");
    crate::phases::memmgr::release_grant(cap, region_id);
    unreserve_pages(range);
}

/// Stores a distinct word at each end of each of `pages` pages from `va`,
/// then reads each back. The caller has mapped the pages read-write, and no
/// Rust object lies in them.
fn grant_reads_back(va: u64, pages: u64)
{
    let page = PAGE as u64;
    let word = |p: u64, last: bool| {
        let at = if last { page.saturating_sub(8) } else { 0 };
        va.wrapping_add(p.wrapping_mul(page)).wrapping_add(at)
    };
    let value = |p: u64, last: bool| {
        0x5A00u64
            .wrapping_add(p.wrapping_mul(2))
            .wrapping_add(u64::from(last))
    };
    for p in 0..pages
    {
        for last in [false, true]
        {
            // SAFETY: the word lies in the pages the caller mapped read-write,
            // which hold no Rust object.
            unsafe { (word(p, last) as *mut u64).write_volatile(value(p, last)) };
        }
    }
    for p in 0..pages
    {
        for last in [false, true]
        {
            // SAFETY: as for the stores above.
            let read = unsafe { (word(p, last) as *const u64).read_volatile() };
            assert_eq!(
                read,
                value(p, last),
                "page {p} of a chunk-aligned grant mapping read back another value"
            );
        }
    }
}

/// svctest's main TLS block is wider than a page: the loader maps all of it,
/// and a spawned thread gets its own zeroed copy.
pub fn wide_main_tls_phase(_: &Caps)
{
    let info = startup_info();
    assert!(
        info.tls_template_memsz > PAGE as u64,
        "PT_TLS memsz {} does not exceed a page",
        info.tls_template_memsz
    );
    assert_ne!(info.main_tls_vaddr, 0, "no main TLS block mapped");

    WIDE_TLS.with_borrow_mut(|block| {
        assert_eq!(block[0], 0);
        assert_eq!(block[WIDE_TLS_BYTES - 1], 0);
        block[0] = 0x11;
        block[WIDE_TLS_BYTES - 1] = 0x22;
    });
    let child = std::thread::spawn(|| {
        WIDE_TLS.with_borrow_mut(|block| {
            let seen = (block[0], block[WIDE_TLS_BYTES - 1]);
            block[WIDE_TLS_BYTES - 1] = 0x33;
            seen
        })
    })
    .join()
    .expect("wide-TLS child panicked");
    assert_eq!(child, (0, 0), "a spawned thread's TLS copy is not zeroed");
    WIDE_TLS.with_borrow(|block| {
        assert_eq!((block[0], block[WIDE_TLS_BYTES - 1]), (0x11, 0x22));
    });
    std::os::seraph::log!(
        "wide_main_tls: TLS template of {}",
        byte_size::ByteSize(info.tls_template_memsz)
    );
}

/// The loader's parser reads the stack note std's `stack_pages!` emits:
/// `elf::parse_stack_note`, which procmgr runs on every image it creates,
/// finds svctest's own declared page count in its installed image. The
/// loader's refusal of a note outside `1..=MAX_PROCESS_STACK_PAGES` is
/// `process_abi::resolve_stack_pages`, host-tested; no image with such a
/// note is signed, so none reaches the loader in a boot.
pub fn stack_note_parsed_phase(_: &Caps)
{
    #[cfg(target_arch = "x86_64")]
    const MACHINE: u16 = elf::EM_X86_64;
    #[cfg(target_arch = "riscv64")]
    const MACHINE: u16 = elf::EM_RISCV;

    let image = std::fs::read("/system/tests/svctest").expect("read /system/tests/svctest");
    let (ehdr, _) =
        elf::validate_executable(&image, MACHINE).expect("svctest's image is a valid executable");
    // Defect guarded: std's copy of the note layout drifts from the one the
    // loader parses, so a std binary's declared stack is silently ignored.
    assert_eq!(
        elf::parse_stack_note(&ehdr, &image),
        Some(crate::SVCTEST_STACK_PAGES),
        "the loader's parser did not read svctest's declared stack pages"
    );
}
