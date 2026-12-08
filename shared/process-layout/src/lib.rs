// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/process-layout/src/lib.rs

//! Per-process bootstrap virtual-address layout.
//!
//! A process creator (procmgr for general processes, init for memmgr/procmgr)
//! must place four bootstrap surfaces in a new process's address space before
//! it runs: the `ProcessInfo` handover page, the main-thread stack, the
//! main-thread TLS block, and the main-thread IPC buffer. This crate owns the
//! choice of where those surfaces go, so the decision lives in one place rather
//! than being pinned as ABI constants in `process-abi`.
//!
//! The creator is the chooser: it draws entropy, calls
//! [`choose_process_layout`] once per process, and writes the chosen VAs into
//! the handover surface (`ProcessInfo.stack_top_vaddr`,
//! `ProcessInfo.main_tls_vaddr`, `ProcessInfo.ipc_buffer_vaddr`) and into the
//! entry register that delivers the `ProcessInfo` page address. The created
//! process reads them back from the struct and the register — it does not
//! assume any fixed address. In a demand-paged process whose image is
//! `ET_DYN`, the created process's runtime also calls [`main_stack_growth`]
//! for the demand-growth range below its main-thread stack's committed pages,
//! inside the stack reservation every layout leaves.
//!
//! # Randomisation model (ASLR, #39)
//!
//! The draw windows and the per-process zone map are specified in
//! `docs/userspace-memory-model.md` § Bootstrap Cross-Boundary VAs,
//! § Image Placement, and § Growth Zones. Each window's base, slot count,
//! and the disjointness and ordering of every possible draw are
//! const-asserted below.
//!
//! # Two tiers
//!
//! Every window a creator draws a surface from (the bootstrap windows,
//! init's windows, and the image window) and every degraded-fallback default
//! lies below [`LAYOUT_VA_CEILING`], the smallest user half, because init and
//! the kernel place them without knowing the paging mode. The byte heap and
//! the reservation arena are drawn by the process itself, which knows its
//! address space's size (`SystemInfoType::UserVaTop`), so their zones are
//! sized to it by [`growth_zones`]: under Sv39 they share the space below the
//! bootstrap windows, and in a wider user half they move above the fixed
//! tier and grow with it. The same function sizes the image zone procmgr
//! validates its children's images against, so a procmgr child's image may
//! extend above the ceiling in a wider half.
//!
//! When the creator has no entropy (a draw failed), it passes `None` and the
//! layout degrades to the deterministic `DEFAULT_*` addresses. The defaults
//! lie outside the windows above; harness window assertions fail loudly on a
//! degraded boot by design.

// Under `rustc-dep-of-std` (build-std), use the core facade and no_core so
// this crate can sit inside std's dep graph. Mirrors abi/process-abi. Normal
// builds (no feature) retain `#![no_std]`.
#![cfg_attr(feature = "rustc-dep-of-std", feature(no_core))]
#![cfg_attr(
    feature = "rustc-dep-of-std",
    expect(
        internal_features,
        reason = "`no_core` is an internal feature, needed to build as a dependency of std"
    )
)]
#![cfg_attr(not(feature = "rustc-dep-of-std"), no_std)]
#![cfg_attr(feature = "rustc-dep-of-std", no_core)]

#[cfg(feature = "rustc-dep-of-std")]
extern crate rustc_std_workspace_core as core;

// Cargo records no source file of a `-Z build-std` unit, only the environment variables it
// reads: reading xtask's digest of the sources of every crate std depends on makes a change to
// any of them rebuild this unit (docs/build-system.md § Build Output: the Sysroot).
#[cfg(feature = "rustc-dep-of-std")]
const _: &str = core::env!("SERAPH_STD_DEPS_DIGEST");

// `no_core` drops the implicit prelude; the glob restores it.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use process_abi::MAX_PROCESS_STACK_PAGES;
/// Unmapped guard pages below every stack a layout places, init's included;
/// re-exported for the kernel, which places init's stack and does not depend
/// on `process-abi`.
pub use process_abi::STACK_GUARD_PAGES;

/// Page size shared by every layout computation in this crate.
const PAGE_SIZE: u64 = 4096;

/// Exclusive ceiling of the fixed tier: every draw window a creator places a
/// surface in, and every `DEFAULT_*` fallback, lies below it. It is the
/// smallest user half among the supported paging modes (riscv64 Sv39's
/// 2^38), so one static layout of those windows is canonical under every
/// mode on both architectures. The zones that follow the actual user half
/// instead (2^47 on x86-64 and Sv48, 2^56 on Sv57) are the process-drawn
/// heap and arena and the image zone procmgr validates its children's
/// images against ([`growth_zones`]), so in a wider half a procmgr child's
/// image, drawn from [`IMAGE_WINDOW`] below this ceiling, may extend above
/// it.
pub const LAYOUT_VA_CEILING: u64 = 1 << 38;

/// Default base (region start) of the main-thread TLS block (degraded
/// fallback). The defaults sit in the gap between init's stack-guard zone
/// and the image window, each region with its window's full tail.
pub const DEFAULT_MAIN_TLS_VA: u64 = 0x0000_002E_8000_0000;

/// Default base (region start) of the main-thread IPC buffer (degraded
/// fallback): one region tail above the TLS default.
pub const DEFAULT_IPC_BUFFER_VA: u64 = DEFAULT_MAIN_TLS_VA + MAX_WINDOW_REGION_PAGES * PAGE_SIZE;

/// Default `ProcessInfo` handover-page virtual address (degraded fallback).
pub const DEFAULT_PROCESS_INFO_VA: u64 = DEFAULT_IPC_BUFFER_VA + PAGE_SIZE;

/// Default top of the main-thread user stack (degraded fallback).
/// `stack_pages` pages are mapped immediately below this, with at least
/// `STACK_GUARD_PAGES` unmapped guard pages beneath them. The top lies a full
/// stack reservation (`STACK_GUARD_PAGES + MAX_PROCESS_STACK_PAGES` pages)
/// above the end of the `ProcessInfo`
/// default's region tail (the `ProcessInfo` page and its argv/env region,
/// [`MAX_WINDOW_REGION_PAGES`] pages), so no accepted stack or argv/env
/// region reaches another default.
pub const DEFAULT_STACK_TOP: u64 =
    DEFAULT_PROCESS_INFO_VA + MAX_WINDOW_REGION_PAGES * PAGE_SIZE + STACK_RESERVATION_BYTES;

/// Bytes of the main-thread stack reservation: `MAX_PROCESS_STACK_PAGES`
/// stack pages and the `STACK_GUARD_PAGES` guard pages below them.
const STACK_RESERVATION_BYTES: u64 =
    (STACK_GUARD_PAGES as u64 + MAX_PROCESS_STACK_PAGES as u64) * PAGE_SIZE;

/// A fixed randomisation window: `2^slots_log2` page-aligned candidate
/// addresses starting at `base`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VaWindow
{
    /// Lowest (and first) candidate address; page-aligned.
    pub base: u64,
    /// Log2 of the number of page-granular slots (= bits of entropy per
    /// draw). The windows' values are an ASLR budget, not a capacity: they
    /// are sized so every zone fits its tier, below [`LAYOUT_VA_CEILING`]
    /// for the fixed tier and inside the user half for a [`GrowthZone`],
    /// which the zone-map asserts check.
    pub slots_log2: u32,
}

impl VaWindow
{
    /// Pick the slot selected by raw entropy `r`.
    ///
    /// Masks `r` to the slot count and scales by the page size: page-aligned
    /// and uniform over the window for uniform `r` (no modulo bias).
    #[must_use]
    pub const fn pick(self, r: u64) -> u64
    {
        // `1 << slots_log2` is at least 1, and the zone-map asserts keep the
        // window's end below the user half, so neither operation saturates.
        let slot_mask = (1u64 << self.slots_log2).saturating_sub(1);
        self.base.saturating_add((r & slot_mask) << 12)
    }

    /// Whether `va` is one of the window's `2^slots_log2` candidate slots'
    /// addresses (draw-span membership; used by tests and harness
    /// assertions).
    #[must_use]
    pub const fn contains(self, va: u64) -> bool
    {
        match va.checked_sub(self.base)
        {
            Some(offset) => offset < self.span() && offset.is_multiple_of(PAGE_SIZE),
            None => false,
        }
    }

    /// Exclusive end of the draw span, `base + span()`. The zone-map asserts
    /// keep it below the user half, so the addition does not saturate.
    #[must_use]
    pub const fn end(self) -> u64
    {
        self.base.saturating_add(self.span())
    }

    /// Size in bytes of the draw span (`2^slots_log2` pages).
    #[must_use]
    pub const fn span(self) -> u64
    {
        (1 << self.slots_log2) << 12
    }
}

/// Window for the main-thread TLS block base.
pub const MAIN_TLS_WINDOW: VaWindow = VaWindow {
    base: 0x0000_0021_0000_0000,
    slots_log2: 21,
};

/// Window for the main-thread IPC buffer.
pub const IPC_BUFFER_WINDOW: VaWindow = VaWindow {
    base: 0x0000_0023_4000_0000,
    slots_log2: 21,
};

/// Window for the `ProcessInfo` handover page.
pub const PROCESS_INFO_WINDOW: VaWindow = VaWindow {
    base: 0x0000_0025_8000_0000,
    slots_log2: 21,
};

/// Window for the main-thread stack **guard**. The drawn address is the lowest
/// page of the unmapped guard; the stack top is
/// `draw + (STACK_GUARD_PAGES + MAX_PROCESS_STACK_PAGES) * 4096`, so the
/// maximum stack always fits between the guard and the top with the
/// `STACK_GUARD_PAGES` guard pages unmapped below the stack base.
pub const STACK_GUARD_WINDOW: VaWindow = VaWindow {
    base: 0x0000_0027_C000_0000,
    slots_log2: 21,
};

/// Window for the `InitInfo` handover page (kernel-chosen, per boot).
pub const INIT_INFO_WINDOW: VaWindow = VaWindow {
    base: 0x0000_002A_0000_0000,
    slots_log2: 21,
};

/// Window for the lowest of init's stack guard pages (kernel-chosen, per
/// boot). Same draw semantics as [`STACK_GUARD_WINDOW`]: `STACK_GUARD_PAGES`
/// unmapped guard pages from the draw, then `INIT_STACK_PAGES` mapped pages.
pub const INIT_STACK_GUARD_WINDOW: VaWindow = VaWindow {
    base: 0x0000_002C_4000_0000,
    slots_log2: 21,
};

/// Window for the `ET_DYN` image load bias (creator-chosen, per process; kernel
/// for init). `ET_DYN` link-time VAs start near zero, so the bias is the image
/// base.
pub const IMAGE_WINDOW: VaWindow = VaWindow {
    base: 0x0000_0030_0000_0000,
    slots_log2: 23,
};

/// Exclusive end of the image zone in the fixed tier. The band above it, up
/// to [`LAYOUT_VA_CEILING`], holds the kernel's degraded-fallback addresses
/// for init (`mm::address_space`).
pub const FIXED_IMAGE_ZONE_END: u64 = 0x0000_003F_0000_0000;

/// Maximum biased image span (`max_vaddr_end - min_vaddr`) accepted by
/// [`validate_image_placement`]: the room between the image window's last
/// slot and [`FIXED_IMAGE_ZONE_END`] (28 GiB). The kernel (for init) and
/// init (for memmgr and procmgr) place images in the fixed tier; procmgr
/// validates its children's images against the image zone of its own
/// address space's size ([`validate_image_placement_below`]).
pub const IMAGE_MAX_SPAN: u64 = image_max_span(FIXED_IMAGE_ZONE_END);

/// Largest region, in pages, hanging off any window draw: the gap each
/// window's 9 GiB stride leaves after its 8 GiB draw span (1 GiB). It bounds
/// the main-thread stack reservation
/// (`STACK_GUARD_PAGES + MAX_PROCESS_STACK_PAGES`), the
/// main-thread TLS block (`PROCESS_MAIN_TLS_MAX_PAGES`), and the `ProcessInfo`
/// page with its argv/env region (`1 + ARGV_ENV_MAX_PAGES`), which the asserts
/// below pin to it; all three cost VA only, since a loader maps what the
/// binary declares and a creator what the spawner's argv and env fill.
pub const MAX_WINDOW_REGION_PAGES: u64 = 1 << 18;

const fn window_zone_end(w: VaWindow) -> u64
{
    w.end().saturating_add(MAX_WINDOW_REGION_PAGES * PAGE_SIZE)
}

/// Largest biased image span an image zone ending at `image_zone_end`
/// holds: the room between the image window's last slot and that end.
/// `image_zone_end` is at least the window's end (every
/// [`AddressSpaceZones::image_zone_end`] is).
#[must_use]
pub const fn image_max_span(image_zone_end: u64) -> u64
{
    image_zone_end.saturating_sub(IMAGE_WINDOW.end())
}

/// One process-drawn zone: a base drawn from `window`, and up to `span`
/// bytes above the drawn base.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrowthZone
{
    /// Window the zone's base is drawn from.
    pub window: VaWindow,
    /// Bytes the zone extends above its drawn base.
    pub span: u64,
}

impl GrowthZone
{
    /// The zone's base for raw entropy `r`, or the window base (the
    /// degraded fallback) for `None`.
    #[must_use]
    pub const fn base(self, r: Option<u64>) -> u64
    {
        match r
        {
            Some(r) => self.window.pick(r),
            None => self.window.base,
        }
    }

    /// [`Self::base`] rounded down to a multiple of `align`, for a zone whose
    /// first region must start aligned (the byte heap's demand floor,
    /// [`demand_region_align`]). Every window base [`growth_zones`] builds is a
    /// multiple of [`DEMAND_REGION_ALIGN`], so for that alignment the result
    /// stays in the window; the draw keeps `slots_log2` less `log2(align / 4 KiB)`
    /// bits. A zero `align` leaves the base as drawn.
    #[must_use]
    pub fn aligned_base(self, r: Option<u64>, align: u64) -> u64
    {
        let base = self.base(r);
        base.checked_rem(align)
            .map_or(base, |below| base.saturating_sub(below))
    }

    /// Exclusive upper bound of the zone over every possible draw.
    #[must_use]
    pub const fn end_bound(self) -> u64
    {
        // Every zone `growth_zones` builds ends inside the user half, which
        // its asserts check, so the addition does not saturate.
        self.window.end().saturating_add(self.span)
    }
}

/// The zones sized to one address space: the byte heap, the reservation
/// arena, and the end of the image zone procmgr validates its children's
/// images against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AddressSpaceZones
{
    /// Byte-heap zone (`runtime/ruststd/src/sys/alloc/seraph.rs`).
    pub heap: GrowthZone,
    /// Page-reservation arena zone (`runtime/ruststd/src/sys/reserve/seraph.rs`).
    pub arena: GrowthZone,
    /// Exclusive end of the image zone above [`IMAGE_WINDOW`].
    pub image_zone_end: u64,
}

/// Zones of an Sv39-sized address space, and of any address space whose
/// size is unknown: both growth zones lie below the bootstrap windows, so
/// they are valid under every paging mode. The heap's base window is
/// `[1 GiB, 3 GiB)` (19 bits) with a 60 GiB span; the arena's is
/// `[64 GiB, 96 GiB)` (23 bits) with a 32 GiB span. The windows' slot counts
/// are an ASLR budget, sized so both zones fit below the bootstrap windows.
pub const SV39_ZONES: AddressSpaceZones = AddressSpaceZones {
    heap: GrowthZone {
        window: VaWindow {
            base: 0x0000_0000_4000_0000,
            slots_log2: 19,
        },
        span: 0x0000_000F_0000_0000,
    },
    arena: GrowthZone {
        window: VaWindow {
            base: 0x0000_0010_0000_0000,
            slots_log2: 23,
        },
        span: 0x0000_0008_0000_0000,
    },
    image_zone_end: FIXED_IMAGE_ZONE_END,
};

/// Smallest user half [`growth_zones`] scales its zones to; a
/// smaller one gets [`SV39_ZONES`]. At this size the scaled image zone
/// (`half / 8`) ends at the fixed tier's ceiling.
const SCALED_MIN_HALF: u64 = LAYOUT_VA_CEILING * 8;

/// Size the growth zones to an address space whose exclusive user top is
/// `user_va_top` (`SystemInfoType::UserVaTop`).
///
/// With `half` the largest power of two at most `user_va_top` plus one
/// page (the x86-64 top user page is unmappable), the image zone ends at
/// `half / 8`, where the heap's base window starts; the arena's starts at
/// `half / 2`; each window spans `half / 64`, and each zone extends
/// `half / 4` above its drawn base: 32 TiB each under a 2^47 half, so the
/// zones end below `25 * half / 64` and `49 * half / 64`. A half below
/// 2^41 gets [`SV39_ZONES`].
#[must_use]
pub const fn growth_zones(user_va_top: u64) -> AddressSpaceZones
{
    let Some(top) = user_va_top.checked_add(PAGE_SIZE)
    else
    {
        return SV39_ZONES;
    };
    let half = 1u64 << top.ilog2();
    if half < SCALED_MIN_HALF
    {
        return SV39_ZONES;
    }
    // A window of `half / 64` bytes holds `half / 2^18` page slots.
    // `half` is at least `SCALED_MIN_HALF`, far above 2^18, so the
    // subtraction does not saturate.
    let slots_log2 = half.ilog2().saturating_sub(18);
    AddressSpaceZones {
        heap: GrowthZone {
            window: VaWindow {
                base: half / 8,
                slots_log2,
            },
            span: half / 4,
        },
        arena: GrowthZone {
            window: VaWindow {
                base: half / 2,
                slots_log2,
            },
            span: half / 4,
        },
        image_zone_end: half / 8,
    }
}

// Zone-map invariants: every window's worst-case zone (draw span + region
// tail) ends before the next zone begins, and everything stays inside the
// fixed tier. Region ordering and stack-guard gaps then hold for all draws.
const _: () = {
    // Region tails fit the stride gap they hang into: the stack reservation
    // (`STACK_GUARD_PAGES + MAX_PROCESS_STACK_PAGES`, the guard included), the
    // TLS block, and the `ProcessInfo` page with the argv/env region directly
    // after it.
    assert!(STACK_RESERVATION_BYTES <= MAX_WINDOW_REGION_PAGES * PAGE_SIZE);
    assert!(process_abi::PROCESS_MAIN_TLS_MAX_PAGES <= MAX_WINDOW_REGION_PAGES);
    assert!(process_abi::ARGV_ENV_REGION_OFFSET == PAGE_SIZE);
    assert!(process_abi::ARGV_ENV_MAX_PAGES < MAX_WINDOW_REGION_PAGES);
    // Sv39 growth zones: heap below arena, arena below the bootstrap windows.
    assert!(SV39_ZONES.heap.end_bound() <= SV39_ZONES.arena.window.base);
    assert!(SV39_ZONES.arena.end_bound() <= MAIN_TLS_WINDOW.base);
    // An aligned heap base stays in its window (`GrowthZone::aligned_base`);
    // every window base is a power of two of at least 2^30.
    assert!(
        SV39_ZONES
            .heap
            .window
            .base
            .is_multiple_of(DEMAND_REGION_ALIGN)
    );
    // Stride chain in address order; `tls < ipc < info < stack_top` for all
    // draws follows from it.
    assert!(window_zone_end(MAIN_TLS_WINDOW) <= IPC_BUFFER_WINDOW.base);
    assert!(window_zone_end(IPC_BUFFER_WINDOW) <= PROCESS_INFO_WINDOW.base);
    assert!(window_zone_end(PROCESS_INFO_WINDOW) <= STACK_GUARD_WINDOW.base);
    assert!(window_zone_end(STACK_GUARD_WINDOW) <= INIT_INFO_WINDOW.base);
    assert!(window_zone_end(INIT_INFO_WINDOW) <= INIT_STACK_GUARD_WINDOW.base);
    // Degraded-fallback defaults: between init's stack-guard zone and the
    // image window, each region with its window's full tail.
    assert!(window_zone_end(INIT_STACK_GUARD_WINDOW) <= DEFAULT_MAIN_TLS_VA);
    assert!(
        DEFAULT_MAIN_TLS_VA + process_abi::PROCESS_MAIN_TLS_MAX_PAGES * PAGE_SIZE
            <= DEFAULT_IPC_BUFFER_VA
    );
    assert!(DEFAULT_STACK_TOP <= IMAGE_WINDOW.base);
    // The fixed image zone stays below the kernel's init fallback band.
    assert!(IMAGE_WINDOW.base + IMAGE_WINDOW.span() + IMAGE_MAX_SPAN <= FIXED_IMAGE_ZONE_END);
    assert!(FIXED_IMAGE_ZONE_END < LAYOUT_VA_CEILING);
    // The scaled zones start at or above the fixed tier's ceiling.
    assert!(growth_zones(SCALED_MIN_HALF).image_zone_end >= LAYOUT_VA_CEILING);
};

/// The user tops of the supported paging modes: riscv64 Sv39, x86-64
/// four-level (its top user page is unmappable), Sv48, x86-64 five-level
/// (likewise), and Sv57.
const SUPPORTED_USER_TOPS: [u64; 5] = [
    1 << 38,
    (1 << 47) - PAGE_SIZE,
    1 << 47,
    (1 << 56) - PAGE_SIZE,
    1 << 56,
];

// Growth zones under every supported mode: the heap below the arena, the
// arena inside the address space, and both clear of the fixed tier (below
// the bootstrap windows under Sv39, above the image zone otherwise).
const _: () = {
    let mut tops: &[u64] = &SUPPORTED_USER_TOPS;
    while let [top, rest @ ..] = tops
    {
        let top = *top;
        tops = rest;
        let z = growth_zones(top);
        assert!(z.heap.end_bound() <= z.arena.window.base);
        assert!(z.arena.end_bound() <= top);
        assert!(z.image_zone_end >= IMAGE_WINDOW.base + IMAGE_WINDOW.span());
        if top <= LAYOUT_VA_CEILING
        {
            assert!(z.arena.end_bound() <= MAIN_TLS_WINDOW.base);
        }
        else
        {
            assert!(z.image_zone_end >= LAYOUT_VA_CEILING);
            assert!(z.image_zone_end <= z.heap.window.base);
        }
    }
};

/// Number of entropy bytes [`choose_process_layout`] consumes: one
/// little-endian `u64` per drawn surface. The layout draws exactly four
/// surfaces, so the count is fixed by the layout, not by any workload.
pub const LAYOUT_ENTROPY_BYTES: usize = 32;

/// The bootstrap virtual addresses for one new process.
///
/// Page counts are not part of the layout: the stack size comes from the
/// binary's `.note.seraph.stack` ELF note and the TLS block size from its
/// `PT_TLS` segment, both resolved by the creator. This struct carries only the
/// base addresses the creator places those regions at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessLayout
{
    /// Virtual address of the read-only `ProcessInfo` handover page. Delivered
    /// to the new process in its entry register (`rdi`/`a0`), not stored in the
    /// struct (which would be circular — the process needs this to find it).
    /// The argv/env region, when the creator maps one, follows the page
    /// directly (`process_abi::ARGV_ENV_REGION_OFFSET`), inside the region
    /// tail every layout leaves after it.
    pub process_info_va: u64,
    /// Top of the main-thread user stack; written to `ProcessInfo.stack_top_vaddr`
    /// and passed as the initial stack pointer.
    pub stack_top: u64,
    /// Base of the main-thread TLS block; written to `ProcessInfo.main_tls_vaddr`
    /// (when the process has a `PT_TLS` segment) and used to derive the thread
    /// pointer.
    pub tls_base: u64,
    /// Base of the main-thread IPC buffer; written to `ProcessInfo.ipc_buffer_vaddr`.
    pub ipc_buffer_va: u64,
}

fn entropy_word(entropy: &[u8; LAYOUT_ENTROPY_BYTES], index: usize) -> u64
{
    // Every caller passes an index below the four words the array holds.
    entropy
        .as_chunks::<8>()
        .0
        .get(index)
        .map_or(0, |word| u64::from_le_bytes(*word))
}

/// Choose the bootstrap VA layout for a new process.
///
/// With `Some(entropy)`, each surface is drawn independently from its window
/// (byte mapping: LE `u64`s at `[0..8]` → `ProcessInfo`, `[8..16]` → stack
/// guard, `[16..24]` → TLS, `[24..32]` → IPC buffer). With `None` (the
/// creator's entropy draw failed), the deterministic `DEFAULT_*` addresses
/// are returned instead.
#[must_use]
pub fn choose_process_layout(entropy: Option<&[u8; LAYOUT_ENTROPY_BYTES]>) -> ProcessLayout
{
    let Some(entropy) = entropy
    else
    {
        return ProcessLayout {
            process_info_va: DEFAULT_PROCESS_INFO_VA,
            stack_top: DEFAULT_STACK_TOP,
            tls_base: DEFAULT_MAIN_TLS_VA,
            ipc_buffer_va: DEFAULT_IPC_BUFFER_VA,
        };
    };
    ProcessLayout {
        process_info_va: PROCESS_INFO_WINDOW.pick(entropy_word(entropy, 0)),
        // The stack reservation above the guard window ends below the
        // layout ceiling (the zone-map asserts), so this does not saturate.
        stack_top: STACK_GUARD_WINDOW
            .pick(entropy_word(entropy, 1))
            .saturating_add(STACK_RESERVATION_BYTES),
        tls_base: MAIN_TLS_WINDOW.pick(entropy_word(entropy, 2)),
        ipc_buffer_va: IPC_BUFFER_WINDOW.pick(entropy_word(entropy, 3)),
    }
}

/// The demand-growth range of a main-thread stack: `(base, pages)` for the
/// pages of a `usable_pages`-page stack ending at `stack_top` that lie below
/// its `committed_pages` loader-mapped ones.
///
/// Every layout [`choose_process_layout`] returns leaves the
/// `STACK_GUARD_PAGES + MAX_PROCESS_STACK_PAGES` pages below `stack_top` to the
/// stack, so a range of at most `MAX_PROCESS_STACK_PAGES` usable pages keeps at
/// least `STACK_GUARD_PAGES` pages below it free of every other surface, the
/// guard. `None` when the
/// committed pages already cover `usable_pages`, when `usable_pages` exceeds
/// `MAX_PROCESS_STACK_PAGES`, or when `stack_top` is not page-aligned or is
/// lower than the `usable_pages`-page stack's size.
#[must_use]
pub fn main_stack_growth(
    stack_top: u64,
    committed_pages: u64,
    usable_pages: u64,
) -> Option<(u64, u64)>
{
    if committed_pages >= usable_pages
        || usable_pages > u64::from(MAX_PROCESS_STACK_PAGES)
        || !stack_top.is_multiple_of(PAGE_SIZE)
    {
        return None;
    }
    let base = stack_top.checked_sub(usable_pages.checked_mul(PAGE_SIZE)?)?;
    Some((base, usable_pages.checked_sub(committed_pages)?))
}

/// Alignment of a demand region's base: 64 KiB, one demand chunk
/// (`memmgr_labels::DEMAND_CHUNK_BYTES`, counted from the region's base) and
/// the size of one riscv64 Svnapot group, so each whole chunk of the region
/// is an aligned 64 KiB window, the unit one NAPOT translation maps
/// (`docs/userspace-memory-model.md` § Page Reservations).
pub const DEMAND_REGION_ALIGN: u64 = 0x1_0000;

/// The alignment of the base of a demand region of `pages` pages:
/// [`DEMAND_REGION_ALIGN`] at every length. The length is the rule's input so
/// that a length-dependent alignment changes this function alone.
#[must_use]
pub const fn demand_region_align(pages: u64) -> u64
{
    let _ = pages;
    DEMAND_REGION_ALIGN
}

/// The lowest address `start` in the free range `[run_start, run_end)` at
/// which `bytes` bytes fit with `start + offset` a multiple of `align`, or
/// `None` when none fits, `align` is zero, or the arithmetic overflows. An
/// `offset` places an aligned region above a prefix of the same
/// reservation, such as a stack's guard pages.
#[must_use]
pub fn aligned_fit(run_start: u64, run_end: u64, bytes: u64, align: u64, offset: u64)
-> Option<u64>
{
    let aligned = run_start
        .checked_add(offset)?
        .checked_next_multiple_of(align)?;
    // `aligned` is at least `run_start + offset`, so the subtraction is exact.
    let start = aligned.saturating_sub(offset);
    (start.checked_add(bytes)? <= run_end).then_some(start)
}

/// Pages of the smallest reservation [`reservation_align`] aligns: one demand
/// chunk, [`DEMAND_REGION_ALIGN`] in pages.
pub const RESERVATION_CHUNK_PAGES: u64 = DEMAND_REGION_ALIGN / PAGE_SIZE;

/// The alignment ruststd's reservation arena gives the start of a reservation
/// whose mapped pages number `pages`: [`DEMAND_REGION_ALIGN`] from
/// [`RESERVATION_CHUNK_PAGES`] pages, so that each whole 64 KiB chunk counted
/// from the start is an aligned window, the unit one riscv64 Svnapot
/// translation maps (`docs/userspace-memory-model.md` § Page Reservations); a
/// page below that, since a range shorter than a chunk holds no such window.
#[must_use]
pub const fn reservation_align(pages: u64) -> u64
{
    if pages >= RESERVATION_CHUNK_PAGES
    {
        DEMAND_REGION_ALIGN
    }
    else
    {
        PAGE_SIZE
    }
}

/// The lowest fit of `bytes` bytes in the free runs `runs`, each a
/// `(start, end)` pair, in ascending address order, at a start whose sum with
/// `offset` is a multiple of `align` ([`aligned_fit`]): the index of the run
/// and the start, or `None` when no run holds an aligned fit.
#[must_use]
pub fn lowest_aligned_fit<I>(runs: I, bytes: u64, align: u64, offset: u64) -> Option<(usize, u64)>
where
    I: IntoIterator<Item = (u64, u64)>,
{
    runs.into_iter()
        .enumerate()
        .find_map(|(i, (start, end))| aligned_fit(start, end, bytes, align, offset).map(|s| (i, s)))
}

/// The placement of a reservation: [`lowest_aligned_fit`] at `align` and
/// `offset`, or, when no run holds an aligned fit, the lowest page-aligned
/// fit. The alignment only lets the kernel map whole chunks as one
/// translation, so a reservation the free runs hold is never refused for want
/// of it. `None` when no run holds `bytes` bytes.
#[must_use]
pub fn reservation_fit<I>(runs: I, bytes: u64, align: u64, offset: u64) -> Option<(usize, u64)>
where
    I: IntoIterator<Item = (u64, u64)> + Clone,
{
    lowest_aligned_fit(runs.clone(), bytes, align, offset)
        .or_else(|| lowest_aligned_fit(runs, bytes, PAGE_SIZE, 0))
}

/// Pick an `ET_DYN` image load bias from [`IMAGE_WINDOW`].
#[must_use]
pub const fn choose_image_bias(r: u64) -> u64
{
    IMAGE_WINDOW.pick(r)
}

/// Whether an `ET_DYN` image with link-time load span
/// `[min_vaddr, max_vaddr_end)` may be placed at `bias` in the fixed tier:
/// [`validate_image_placement_below`] with [`FIXED_IMAGE_ZONE_END`]. The
/// kernel (for init) and init (for memmgr and procmgr) validate this way.
#[must_use]
pub fn validate_image_placement(bias: u64, min_vaddr: u64, max_vaddr_end: u64) -> bool
{
    validate_image_placement_below(bias, min_vaddr, max_vaddr_end, FIXED_IMAGE_ZONE_END)
}

/// Whether an `ET_DYN` image with link-time load span
/// `[min_vaddr, max_vaddr_end)` may be placed at `bias` in an image zone
/// ending at `image_zone_end` (an [`AddressSpaceZones::image_zone_end`]).
///
/// Requires the bias to be a window slot, the span to be non-empty and at
/// most [`image_max_span`] of the zone, and the biased image to end at or
/// below `image_zone_end` (all arithmetic checked).
#[must_use]
pub fn validate_image_placement_below(
    bias: u64,
    min_vaddr: u64,
    max_vaddr_end: u64,
    image_zone_end: u64,
) -> bool
{
    if !IMAGE_WINDOW.contains(bias)
    {
        return false;
    }
    match max_vaddr_end.checked_sub(min_vaddr)
    {
        Some(span) if span > 0 && span <= image_max_span(image_zone_end) =>
        {}
        _ => return false,
    }
    match bias.checked_add(max_vaddr_end)
    {
        Some(end) => end <= image_zone_end,
        None => false,
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    const PATTERNS: [[u8; LAYOUT_ENTROPY_BYTES]; 4] = [
        [0x00; LAYOUT_ENTROPY_BYTES],
        [0xFF; LAYOUT_ENTROPY_BYTES],
        [0xA5; LAYOUT_ENTROPY_BYTES],
        [0x5A; LAYOUT_ENTROPY_BYTES],
    ];

    /// The main-thread stack reservation the layout must leave below every
    /// stack top: the largest declarable stack and its whole guard.
    fn reservation_bytes() -> u64
    {
        (u64::from(MAX_PROCESS_STACK_PAGES) + u64::from(STACK_GUARD_PAGES)) * PAGE_SIZE
    }

    fn regions(layout: &ProcessLayout) -> [(u64, u64); 4]
    {
        let stack_reserve = reservation_bytes();
        [
            (
                layout.tls_base,
                process_abi::PROCESS_MAIN_TLS_MAX_PAGES * PAGE_SIZE,
            ),
            (layout.ipc_buffer_va, PAGE_SIZE),
            // The `ProcessInfo` page and the largest argv/env region after it.
            (
                layout.process_info_va,
                (1 + process_abi::ARGV_ENV_MAX_PAGES) * PAGE_SIZE,
            ),
            // Includes the guard pages below the stack base.
            (layout.stack_top - stack_reserve, stack_reserve),
        ]
    }

    fn assert_ordered_and_disjoint(layout: &ProcessLayout)
    {
        assert!(layout.tls_base < layout.ipc_buffer_va);
        assert!(layout.ipc_buffer_va < layout.process_info_va);
        assert!(layout.process_info_va < layout.stack_top);
        let regions = regions(layout);
        for (i, &(base_a, len_a)) in regions.iter().enumerate()
        {
            for &(base_b, len_b) in &regions[i + 1..]
            {
                assert!(
                    base_a + len_a <= base_b || base_b + len_b <= base_a,
                    "regions [{base_a:#x},+{len_a:#x}) and [{base_b:#x},+{len_b:#x}) overlap"
                );
            }
        }
    }

    // Defect guarded: a degraded-fallback layout whose largest accepted stack,
    // TLS block, or argv/env region overlaps another default surface, or
    // whose regions run into the image window.
    #[test]
    fn fallback_regions_hold_their_largest_tails_disjointly()
    {
        let layout = choose_process_layout(None);
        assert_eq!(layout.stack_top, DEFAULT_STACK_TOP);
        assert_ordered_and_disjoint(&layout);
        for (base, len) in regions(&layout)
        {
            assert_eq!(base % PAGE_SIZE, 0, "{base:#x} unaligned");
            assert!(base + len <= IMAGE_WINDOW.base);
        }
    }

    #[test]
    fn draws_are_aligned_in_window_ordered_and_disjoint()
    {
        for pattern in &PATTERNS
        {
            let layout = choose_process_layout(Some(pattern));

            for (base, _) in regions(&layout)
            {
                assert_eq!(base % PAGE_SIZE, 0, "{base:#x} unaligned");
            }
            assert!(PROCESS_INFO_WINDOW.contains(layout.process_info_va));
            assert!(MAIN_TLS_WINDOW.contains(layout.tls_base));
            assert!(IPC_BUFFER_WINDOW.contains(layout.ipc_buffer_va));
            let stack_reserve = reservation_bytes();
            assert!(STACK_GUARD_WINDOW.contains(layout.stack_top - stack_reserve));

            assert!(layout.stack_top < LAYOUT_VA_CEILING);
            assert_ordered_and_disjoint(&layout);
        }
    }

    #[test]
    fn max_draw_tail_stays_inside_stride()
    {
        let max = [0xFFu8; LAYOUT_ENTROPY_BYTES];
        let layout = choose_process_layout(Some(&max));
        assert!(layout.stack_top <= STACK_GUARD_WINDOW.base + 0x0002_4000_0000);
        assert!(
            layout.tls_base + process_abi::PROCESS_MAIN_TLS_MAX_PAGES * PAGE_SIZE
                <= IPC_BUFFER_WINDOW.base
        );
    }

    #[test]
    fn deterministic_for_equal_entropy()
    {
        let pattern = PATTERNS[2];
        assert_eq!(
            choose_process_layout(Some(&pattern)),
            choose_process_layout(Some(&pattern))
        );
    }

    #[test]
    fn image_bias_is_aligned_and_in_window()
    {
        for r in [0u64, 1, u64::MAX, 0xDEAD_BEEF_DEAD_BEEF]
        {
            let bias = choose_image_bias(r);
            assert!(IMAGE_WINDOW.contains(bias));
            assert_eq!(bias % PAGE_SIZE, 0);
        }
    }

    #[test]
    fn fixed_tier_image_placement_validation()
    {
        let bias = IMAGE_WINDOW.base;
        assert!(validate_image_placement(bias, 0, IMAGE_MAX_SPAN));
        assert!(!validate_image_placement(bias, 0, IMAGE_MAX_SPAN + 1));
        assert!(!validate_image_placement(bias, 0x1000, 0x1000)); // empty span
        assert!(!validate_image_placement(bias + 1, 0, 0x1000)); // unaligned bias
        assert!(!validate_image_placement(0, 0, 0x1000)); // outside window
        assert!(!validate_image_placement(bias, 0, u64::MAX)); // overflow / span
        // The last slot with a full span ends one page below the zone end; a
        // span that starts above zero cannot push the biased end past it.
        let last = IMAGE_WINDOW.base + IMAGE_WINDOW.span() - PAGE_SIZE;
        assert!(validate_image_placement(last, 0, IMAGE_MAX_SPAN));
        assert!(!validate_image_placement(
            last,
            0x2000,
            IMAGE_MAX_SPAN + 0x2000
        ));
    }

    // Defect guarded: an image span bound that does not follow the address
    // space's size, so a wide user half still refuses an image the fixed
    // tier could not hold.
    #[test]
    fn wide_image_zone_accepts_spans_past_the_fixed_tier()
    {
        let zones = growth_zones((1 << 47) - PAGE_SIZE);
        let span = IMAGE_MAX_SPAN + 0x1000;
        assert!(!validate_image_placement(IMAGE_WINDOW.base, 0, span));
        assert!(validate_image_placement_below(
            IMAGE_WINDOW.base,
            0,
            span,
            zones.image_zone_end
        ));
        assert!(!validate_image_placement_below(
            IMAGE_WINDOW.base,
            0,
            image_max_span(zones.image_zone_end) + 0x1000,
            zones.image_zone_end
        ));
    }

    // Defect guarded: growth zones that overlap each other, the image zone,
    // or the bootstrap windows, or that run past the address space's top.
    #[test]
    fn growth_zones_are_disjoint_and_inside_the_address_space()
    {
        for top in SUPPORTED_USER_TOPS
        {
            let z = growth_zones(top);
            assert!(z.heap.end_bound() <= z.arena.window.base, "{top:#x}");
            assert!(z.arena.end_bound() <= top, "{top:#x}");
            assert!(z.image_zone_end >= IMAGE_WINDOW.base + IMAGE_WINDOW.span());
            if z == SV39_ZONES
            {
                assert!(z.arena.end_bound() <= MAIN_TLS_WINDOW.base);
            }
            else
            {
                // Scaled zones lie above every fixed-tier surface.
                assert!(z.image_zone_end >= LAYOUT_VA_CEILING, "{top:#x}");
                assert!(z.image_zone_end <= z.heap.window.base, "{top:#x}");
            }
            for zone in [z.heap, z.arena]
            {
                for r in [Some(0), Some(u64::MAX), None]
                {
                    let base = zone.base(r);
                    assert_eq!(base % PAGE_SIZE, 0);
                    assert!(base + zone.span <= zone.end_bound());
                }
            }
        }
    }

    // Defect guarded: zones that stay at the Sv39 size on a wider address
    // space, which is what capped every process's heap and arena before.
    #[test]
    fn growth_zones_scale_with_the_user_half()
    {
        let sv39 = growth_zones(1 << 38);
        let four_level = growth_zones((1 << 47) - 4096);
        let five_level = growth_zones(1 << 56);
        assert_eq!(sv39, SV39_ZONES);
        assert_eq!(four_level, growth_zones(1 << 47));
        assert_eq!(four_level.heap.span, 1 << 45);
        assert_eq!(four_level.arena.span, 1 << 45);
        assert_eq!(five_level.heap.span, 1 << 54);
        // A top that is no supported mode's, or that overflows, degrades to
        // the zones valid in every mode.
        assert_eq!(growth_zones(0), SV39_ZONES);
        assert_eq!(growth_zones(u64::MAX), SV39_ZONES);
    }

    // Defect guarded: a growth range that overlaps the committed pages, leaves
    // a hole below them, or reaches into the `STACK_GUARD_PAGES` pages at the
    // bottom of the stack reservation, which would leave the stack less than
    // its whole unregistered guard.
    #[test]
    fn main_stack_growth_sits_below_the_commit_inside_the_reservation()
    {
        let stack_reserve = reservation_bytes();
        let entropies = [
            Some(&PATTERNS[0]),
            Some(&PATTERNS[1]),
            Some(&PATTERNS[2]),
            Some(&PATTERNS[3]),
            None,
        ];
        let max = u64::from(MAX_PROCESS_STACK_PAGES);
        for entropy in entropies
        {
            let top = choose_process_layout(entropy).stack_top;
            for (committed, usable) in [(8, 512), (1, 2), (12, 512), (1, max)]
            {
                let (base, pages) = main_stack_growth(top, committed, usable).unwrap();
                assert_eq!(pages, usable - committed);
                assert_eq!(base + pages * PAGE_SIZE, top - committed * PAGE_SIZE);
                assert_eq!(base % PAGE_SIZE, 0);
                // The whole guard below the range stays inside the reservation.
                let guard = u64::from(STACK_GUARD_PAGES) * PAGE_SIZE;
                assert!(base - guard >= top - stack_reserve);
            }
        }
    }

    // Defect guarded: a fit that places a region below its run, past its end,
    // or off the alignment its offset asks for, or one that misses a run the
    // region fits.
    #[test]
    fn aligned_fit_takes_the_lowest_aligned_start_inside_the_run()
    {
        let align = DEMAND_REGION_ALIGN;
        // An aligned run start is taken as it is.
        assert_eq!(
            aligned_fit(0x10_0000, 0x20_0000, align, align, 0),
            Some(0x10_0000)
        );
        // An unaligned start skips a head to the next aligned address.
        assert_eq!(
            aligned_fit(0x10_3000, 0x20_0000, align, align, 0),
            Some(0x11_0000)
        );
        // The offset aligns the address `offset` bytes above the start.
        assert_eq!(
            aligned_fit(0x10_0000, 0x20_0000, 5 * PAGE_SIZE, align, 4 * PAGE_SIZE),
            Some(0x10_C000)
        );
        // A region that ends exactly at the run's end fits.
        assert_eq!(
            aligned_fit(0x10_3000, 0x13_0000, 2 * align, align, 0),
            Some(0x11_0000)
        );
        // One page past it does not.
        assert_eq!(
            aligned_fit(0x10_3000, 0x13_0000, 2 * align + PAGE_SIZE, align, 0),
            None
        );
    }

    // Defect guarded: a zero alignment or an address near the top of the
    // space wrapping into a start below the run.
    #[test]
    fn aligned_fit_refuses_a_zero_alignment_and_overflow()
    {
        assert_eq!(aligned_fit(0x10_0000, 0x20_0000, PAGE_SIZE, 0, 0), None);
        assert_eq!(
            aligned_fit(
                u64::MAX - PAGE_SIZE,
                u64::MAX,
                PAGE_SIZE,
                DEMAND_REGION_ALIGN,
                0
            ),
            None
        );
        assert_eq!(
            aligned_fit(
                0x10_0000,
                0x20_0000,
                PAGE_SIZE,
                DEMAND_REGION_ALIGN,
                u64::MAX
            ),
            None
        );
    }

    // Defect guarded: a reservation of a whole chunk left at page alignment,
    // whose chunks the kernel then maps page by page, or a shorter one aligned
    // for no window, which costs its address four bits of ASLR for nothing.
    #[test]
    fn reservations_from_one_chunk_take_the_chunk_alignment()
    {
        let chunk = RESERVATION_CHUNK_PAGES;
        assert_eq!(reservation_align(1), PAGE_SIZE);
        assert_eq!(reservation_align(chunk - 1), PAGE_SIZE);
        assert_eq!(reservation_align(chunk), DEMAND_REGION_ALIGN);
        assert_eq!(reservation_align(chunk + 1), DEMAND_REGION_ALIGN);
        assert_eq!(reservation_align(u64::MAX), DEMAND_REGION_ALIGN);
    }

    // Defect guarded: a placement that takes a lower unaligned fit over an
    // aligned one a run holds, or that misses the aligned fit of a later run.
    #[test]
    fn reservation_fit_prefers_the_lowest_aligned_fit()
    {
        let align = DEMAND_REGION_ALIGN;
        // The first run holds the bytes only off the alignment; the second
        // holds them past a skipped head.
        let runs = [(0x10_3000, 0x11_4000), (0x20_1000, 0x30_0000)];
        assert_eq!(reservation_fit(runs, align, align, 0), Some((1, 0x21_0000)));
        // A run holding an aligned fit past its head is taken at that fit.
        let runs = [(0x10_3000, 0x12_0000)];
        assert_eq!(reservation_fit(runs, align, align, 0), Some((0, 0x11_0000)));
        // The offset aligns the pages above it, as a stack's guard leaves them.
        let guard = 4 * PAGE_SIZE;
        assert_eq!(
            reservation_fit(runs, guard + align, align, guard),
            Some((0, 0x10_C000))
        );
    }

    // Defect guarded: a reservation the free runs hold refused because none
    // holds it aligned, or one placed where no run holds it.
    #[test]
    fn reservation_fit_falls_back_to_the_lowest_page_fit()
    {
        let align = DEMAND_REGION_ALIGN;
        let runs = [(0x10_3000, 0x11_2000), (0x20_1000, 0x21_0000)];
        assert_eq!(
            reservation_fit(runs, align - PAGE_SIZE, align, 0),
            Some((0, 0x10_3000))
        );
        assert_eq!(lowest_aligned_fit(runs, align - PAGE_SIZE, align, 0), None);
        assert_eq!(reservation_fit(runs, align, align, 0), None);
        assert_eq!(
            reservation_fit([] as [(u64, u64); 0], PAGE_SIZE, align, 0),
            None
        );
    }

    // Defect guarded: an aligned heap base that leaves its window, or is not
    // aligned, for a draw under any zone map.
    #[test]
    fn aligned_heap_bases_stay_in_their_window_and_aligned()
    {
        let align = demand_region_align(512);
        for top in [
            1u64 << 38,
            (1u64 << 47) - PAGE_SIZE,
            (1u64 << 56) - PAGE_SIZE,
        ]
        {
            let zone = growth_zones(top).heap;
            for r in [
                None,
                Some(0),
                Some(0xFFF),
                Some(u64::MAX),
                Some(0x1234_5678_9ABC_DEF0),
            ]
            {
                let base = zone.aligned_base(r, align);
                assert_eq!(base % align, 0, "{base:#x} unaligned");
                assert!(zone.window.contains(base), "{base:#x} outside the window");
            }
        }
    }

    // Defect guarded: a range registered over pages the loader already maps,
    // or past the reservation the layout leaves below the stack top.
    #[test]
    fn main_stack_growth_refuses_geometry_it_cannot_place()
    {
        let top = choose_process_layout(Some(&PATTERNS[2])).stack_top;
        assert_eq!(main_stack_growth(top, 512, 512), None);
        assert_eq!(main_stack_growth(top, 600, 512), None);
        let max = u64::from(MAX_PROCESS_STACK_PAGES);
        assert_eq!(main_stack_growth(top, 8, max + 1), None);
        assert_eq!(main_stack_growth(top + 8, 8, 512), None);
        assert_eq!(main_stack_growth(511 * PAGE_SIZE, 8, 512), None);
    }
}
