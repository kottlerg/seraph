// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/unit/boot_reclaim.rs

//! Tier 1 tests that no bootloader or firmware leftover reaches userspace.
//!
//! ktest is loaded as init, so it holds the reclaimable Memory caps the
//! kernel mints over `BootInfo.reclaim_ranges` (the bootloader's transient
//! page tables, the `BootInfo` page, the descriptor arrays, the bundle's
//! non-module pages, and the AP trampoline page). The kernel zeroes every
//! such range before init runs (`core/kernel/docs/initialization.md` § Phase 9);
//! reading each through its cap proves no bootloader-written byte, the
//! page-table entries that encode the slid kernel layout among them, reaches
//! userspace. The RAM the kernel drains into Memory caps is zeroed too
//! (§ Phase 7); the frame pool, carved from it and untouched before the
//! tests run, is read the same way.

use init_protocol::{CapType, InitInfo};
use syscall::{MAP_READ, mem_map, mem_unmap};

use crate::{TestContext, TestResult};

/// Scratch VA for the probe mappings (crate docs § Scratch VAs, low band).
const PROBE_VA: u64 = 0x1_6800_0000;

/// Pages mapped per probe window.
const WINDOW_PAGES: u64 = 16;

const PAGE_SIZE: u64 = 0x1000;

/// Whether `slot` names a Memory cap that `InitInfo` identifies: a drained-RAM
/// cap, a firmware-table cap (RSDP, DTB, ACPI region), the persistent-store
/// cap, or a boot-module cap.
/// The descriptor array's other Memory caps are the reclaim caps
/// (`core/kernel/docs/initialization.md` § Phase 7 and § Phase 8); the RAM
/// caps are checked separately, through the frame pool, and the firmware,
/// persistent-store and module caps carry content by design.
fn is_named_memory_cap(info: &InitInfo, slot: u64) -> bool
{
    let in_range = |base: u64, count: u64| slot >= base && slot < base.saturating_add(count);
    in_range(info.memory_base, info.memory_count)
        || (info.acpi_rsdp_memory_cap != 0 && slot == info.acpi_rsdp_memory_cap)
        || (info.dtb_memory_cap != 0 && slot == info.dtb_memory_cap)
        || (info.pstore_memory_cap != 0 && slot == info.pstore_memory_cap)
        || in_range(info.acpi_region_memory_base, info.acpi_region_memory_count)
        || crate::init_info::module_names(info)
            .iter()
            .any(|m| m.slot == slot)
}

/// Why a probe of a Memory cap failed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ProbeError
{
    /// The window was not mapped: `mem_map` refused it, or its byte count
    /// overflows `usize`.
    Map,
    /// `mem_unmap` failed; the window stays mapped at [`PROBE_VA`].
    Unmap,
}

impl ProbeError
{
    fn message(self) -> &'static str
    {
        match self
        {
            Self::Map => "probe window was not mapped",
            Self::Unmap => "probe mem_unmap failed",
        }
    }
}

/// Map `pages` pages of `cap` from `offset` at
/// [`PROBE_VA`] read-only and report whether every byte is zero.
fn window_is_zero(ctx: &TestContext, cap: u64, offset: u64, pages: u64)
-> Result<bool, ProbeError>
{
    let Some(Ok(words)) = pages
        .checked_mul(PAGE_SIZE)
        .map(|bytes| usize::try_from(bytes / 8))
    else
    {
        return Err(ProbeError::Map);
    };
    // SAFETY: `PROBE_VA` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    unsafe { mem_map(cap, ctx.aspace_cap, PROBE_VA, offset, pages, MAP_READ) }
        .map_err(|_| ProbeError::Map)?;
    let base = PROBE_VA as *const u64;
    let zero = (0..words).all(|i| {
        // SAFETY: i < words, so the word lies inside the
        // `pages * PAGE_SIZE` bytes from `PROBE_VA`.
        let word = unsafe { base.add(i) };
        // SAFETY: `[PROBE_VA, PROBE_VA + pages * PAGE_SIZE)` was mapped
        // readable above; volatile reads form no Rust reference into the page.
        unsafe { word.read_volatile() == 0 }
    });
    // SAFETY: `PROBE_VA` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    unsafe { mem_unmap(ctx.aspace_cap, PROBE_VA, pages) }.map_err(|_| ProbeError::Unmap)?;
    Ok(zero)
}

/// Every reclaimable Memory cap the kernel minted over a bootloader reclaim
/// range reads as zero, page for page, and at least one single-page cap (a
/// bootloader page-table frame, the `BootInfo` page, or the reclaim-array
/// page) is among them.
pub fn reclaimed_bootloader_pages_are_zero(ctx: &TestContext) -> TestResult
{
    // SAFETY: the kernel maps the InitInfo page read-only at `init_info_va`
    // for ktest's lifetime (`_start` reads it through the same address).
    let info = unsafe { &*(ctx.init_info_va as *const InitInfo) };

    let mut caps_checked = 0u32;
    let mut single_page_checked = false;
    for d in crate::init_info::descriptors(info)
    {
        if d.cap_type != CapType::Memory || is_named_memory_cap(info, d.slot)
        {
            continue;
        }
        let pages = d.aux1 / PAGE_SIZE;
        let mut offset = 0;
        while offset < pages
        {
            let n = WINDOW_PAGES.min(pages.saturating_sub(offset));
            if !window_is_zero(ctx, d.slot, offset, n).map_err(ProbeError::message)?
            {
                return Err("a reclaimed bootloader page holds non-zero bytes");
            }
            offset = offset.saturating_add(n);
        }
        caps_checked = caps_checked.saturating_add(1);
        single_page_checked |= pages == 1;
    }

    if caps_checked == 0
    {
        return Err("no reclaimed bootloader Memory cap found");
    }
    if !single_page_checked
    {
        return Err("no single-page reclaim cap was checked");
    }
    Ok(())
}

/// Every frame of ktest's frame pool reads as zero. The pool's frames are
/// single pages split off the tail of the first drained-RAM Memory cap and
/// untouched before the tests run, and the kernel zeroes every drained extent
/// before minting it (`core/kernel/docs/initialization.md` § Phase 7), so no
/// firmware or bootloader leftover in free RAM, the UEFI stack among them,
/// reaches userspace.
pub fn drained_ram_frames_are_zero(ctx: &TestContext) -> TestResult
{
    let mut taken = [0u64; crate::frame_pool::POOL_SIZE];
    let mut n = 0usize;
    for slot in &mut taken
    {
        let Some(cap) = crate::frame_pool::alloc()
        else
        {
            break;
        };
        *slot = cap;
        n = n.saturating_add(1);
    }

    let mut result = if n == 0
    {
        Err("frame pool is empty")
    }
    else
    {
        Ok(())
    };
    // A frame whose probe failed to unmap stays mapped at `PROBE_VA`; it is
    // kept out of the pool rather than aliased by the next test's mapping.
    let mut still_mapped = None;
    for &cap in taken.iter().take(n)
    {
        if result.is_ok()
        {
            result = match window_is_zero(ctx, cap, 0, 1)
            {
                Ok(true) => Ok(()),
                Ok(false) => Err("a drained RAM frame holds non-zero bytes"),
                Err(e) =>
                {
                    if e == ProbeError::Unmap
                    {
                        still_mapped = Some(cap);
                    }
                    Err(e.message())
                }
            };
        }
    }
    for &cap in taken.iter().take(n)
    {
        if Some(cap) == still_mapped
        {
            continue;
        }
        // SAFETY: `cap` came from `frame_pool::alloc` above, and every probe
        // of it unmapped what it mapped (the one whose unmap failed is
        // skipped above).
        unsafe { crate::frame_pool::free(cap) };
    }
    result
}
