// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/src/loader.rs

//! ELF segment loading into memory caps and child address spaces.
//!
//! Provides functions for mapping ELF module memory caps, deriving memory caps
//! with appropriate protection rights, and loading whole ELF segments into
//! freshly allocated memory caps at segment granularity — the caller's `fill`
//! sees the segment's full page span at once, so relocation targets that
//! straddle a page boundary are written in one piece.

use ipc::procmgr_errors;
use std::os::seraph::{ReservedRange, reserve_pages, unreserve_pages};
use syscall_abi::PAGE_SIZE;

/// RAII handle for a transient scratch mapping in procmgr's own aspace.
///
/// [`ScratchMapping::map`] reserves a contiguous unmapped VA range, calls
/// `mem_map` against `memory_cap` with the requested rights, and stores the
/// range so `Drop` can mirror the cleanup. A failed map may leave the pages before the
/// failing one mapped, so `map` unmaps the whole span before it releases the range, and keeps
/// the range reserved if that unmap fails, so no later reservation lands on a mapped page.
pub struct ScratchMapping
{
    range: Option<ReservedRange>,
    self_aspace: u64,
    pages: u64,
    /// Optional Memory cap slot to `cap_delete` on drop. Used when the
    /// caller derived a temporary read-only cap solely for this mapping
    /// (see [`map_module`]).
    owns_cap: u64,
}

impl ScratchMapping
{
    /// Reserve `pages` VA pages, then `mem_map` the memory cap at the reserved
    /// base with the given protection flags.
    ///
    /// # Errors
    /// `procmgr_errors::OUT_OF_MEMORY` when the reservation arena has no run
    /// of `pages` free pages (or `pages` is zero), and
    /// `procmgr_errors::MAP_FAILED` when the `mem_map` fails. A caller
    /// replies whatever code its label's wire contract names for the failure.
    pub fn map(self_aspace: u64, memory_cap: u64, pages: u64, prot: u64) -> Result<Self, u64>
    {
        let range = reserve_pages(pages).map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
        let va = range.va_start();
        // SAFETY: the span is the `pages`-page reservation just taken from the
        // per-process arena, owned by this mapping: VA no Rust object or IPC
        // page occupies. A cap shorter than `pages` is refused, so the map
        // never reaches past the reservation.
        let mapped =
            unsafe { std::os::seraph::mem_map_funded(memory_cap, self_aspace, va, 0, pages, prot) };
        if mapped.is_err()
        {
            // The kernel maps page by page and stops at the first failure, so
            // pages before it may be mapped: unmap the whole span (unmapping a
            // page that was never mapped is harmless) before the VA is
            // released, and keep it reserved if that unmap fails, so no later
            // reservation lands on a still-mapped page.
            // SAFETY: the span is the reservation just taken above, which no
            // Rust object references.
            if unsafe { syscall::mem_unmap(self_aspace, va, pages) }.is_ok()
            {
                unreserve_pages(range);
            }
            return Err(procmgr_errors::MAP_FAILED);
        }
        Ok(Self {
            range: Some(range),
            self_aspace,
            pages,
            owns_cap: 0,
        })
    }

    /// Base VA of the mapping. Stable for the lifetime of `self`.
    #[inline]
    pub fn va(&self) -> u64
    {
        self.range
            .as_ref()
            .map_or(0, std::os::seraph::ReservedRange::va_start)
    }

    /// Transfer ownership of `cap_slot` to this mapping; the slot is
    /// `cap_delete`d when the mapping is dropped.
    pub fn set_owns_cap(&mut self, cap_slot: u64)
    {
        self.owns_cap = cap_slot;
    }
}

impl Drop for ScratchMapping
{
    fn drop(&mut self)
    {
        if let Some(range) = self.range.take()
        {
            let va = range.va_start();
            // SAFETY: the span is this mapping's own reservation; a slice over
            // it exists only where a `from_raw_parts` call site builds one from
            // `va()`, and each such site's SAFETY comment bounds the slice by
            // the mapping's lifetime, so none is live in Drop.
            let _ = unsafe { syscall::mem_unmap(self.self_aspace, va, self.pages) };
            unreserve_pages(range);
        }
        if self.owns_cap != 0
        {
            let _ = syscall::cap_delete(self.owns_cap);
            self.owns_cap = 0;
        }
    }
}

/// Map the pages that hold the `len` bytes of the object in a module memory
/// cap, read-only, and return the mapping.
///
/// The mapping spans the pages the object's `len` bytes touch, not the whole
/// cap, whose size is its holder's to choose, so what the mapping costs
/// procmgr is bounded by the object's length. The last page's tail past the
/// object is mapped with it, and the caller reads `len` bytes alone. The
/// returned [`ScratchMapping`] owns the reservation; dropping it unmaps and
/// releases the VA.
///
/// `module_memory_cap` is a borrowed derivation of the caller's full-rights
/// module-source memory cap. We derive a read-only child cap for the load-time
/// mapping; otherwise `mem_map`'s derive-from-cap path produces a
/// writable+executable mapping that violates W^X. The derived cap is owned by
/// the returned [`ScratchMapping`] and dropped alongside the unmap.
///
/// # Errors
/// `procmgr_errors::INSUFFICIENT_RIGHTS` when the read-only derivation fails;
/// `procmgr_errors::MAP_FAILED` when the cap is not a Memory cap or holds no
/// whole page; `procmgr_errors::INVALID_ARGUMENT` when `len` is zero or past
/// the cap's pages; and [`ScratchMapping::map`]'s code when the reservation
/// or the map fails.
pub fn map_module(module_memory_cap: u64, self_aspace: u64, len: u64)
-> Result<ScratchMapping, u64>
{
    let module_ro = syscall::cap_derive(module_memory_cap, syscall::RIGHTS_MEM_MAP)
        .map_err(|_| procmgr_errors::INSUFFICIENT_RIGHTS)?;
    // A Memory cap's size is a whole number of pages; the division drops
    // nothing a map could reach.
    let held = syscall::cap_info(module_ro, syscall::CAP_INFO_MEMORY_SIZE)
        .map_or(0, |size| size / PAGE_SIZE);
    let pages = len.div_ceil(PAGE_SIZE);
    if held == 0 || pages == 0 || pages > held
    {
        let _ = syscall::cap_delete(module_ro);
        return Err(
            if held == 0
            {
                procmgr_errors::MAP_FAILED
            }
            else
            {
                procmgr_errors::INVALID_ARGUMENT
            },
        );
    }
    match ScratchMapping::map(self_aspace, module_ro, pages, syscall::MAP_FROM_CAP)
    {
        Ok(mut scratch) =>
        {
            scratch.set_owns_cap(module_ro);
            Ok(scratch)
        }
        Err(code) =>
        {
            let _ = syscall::cap_delete(module_ro);
            Err(code)
        }
    }
}

/// Derive a memory cap with the given protection rights for mapping.
pub fn derive_memory_for_prot(memory_cap: u64, prot: u64) -> Option<u64>
{
    if prot == syscall::MAP_EXECUTABLE
    {
        syscall::cap_derive(memory_cap, syscall::RIGHTS_MEM_MAP_RX).ok()
    }
    else if prot == syscall::MAP_WRITABLE
    {
        syscall::cap_derive(memory_cap, syscall::RIGHTS_MEM_MAP_RW).ok()
    }
    else
    {
        syscall::cap_derive(memory_cap, syscall::RIGHTS_MEM_MAP).ok()
    }
}

/// The pages of a segment loaded between two holds of procmgr's `CSpace`
/// headroom: each request worker takes at most these many slots, and the few of
/// the rest of its request, between two holds, well inside the low-water mark.
const HEADROOM_PAGES: u64 = 16;

/// Load one ELF segment span into the child: allocate `num_pages` fresh
/// memory caps, map them contiguously writable at a transient scratch range,
/// zero the span, run `fill` over the whole span once, then map every page
/// into the child at `first_page_vaddr` with a `prot`-restricted cap.
///
/// Segment granularity (rather than per-page) lets `fill` write values that
/// straddle a page boundary — an 8-byte `RELATIVE` relocation target may
/// span two pages.
///
/// Memory caps are allocated against `child_memmgr_send` so memmgr accounts
/// them to the child from the moment they leave the pool — `PROCESS_DIED`
/// reclaims the entire set when the child exits. The transient procmgr-side
/// slots (memory caps and per-page derived caps) are released on every exit
/// path, success included: the mappings own no cap-refcount on the underlying
/// `MemoryObject` — memmgr's outer pins the pages until `PROCESS_DIED` — so
/// retained slots would accumulate across an unbounded create/destroy loop.
/// While the span is written procmgr holds one slot for each of its pages, up to
/// `process_table::image_load::IMAGE_PAGES_MAX`, so the load holds its
/// `CSpace`'s headroom again before every [`HEADROOM_PAGES`] pages
/// (services/procmgr/README.md § `CSpace` headroom).
///
/// `fill` receives the zeroed writable span and writes the segment bytes and
/// relocation values in (in-memory slice copy or VFS stream); it is
/// infallible — a short read leaves the tail zeroed, and the
/// `CREATE_FROM_FILE` caller then fails the spawn with `IO_ERROR`.
///
/// `ro_range` is the image's read-only-after-relocation page range
/// (`PT_GNU_RELRO`, biased and page-aligned): pages of this segment fully
/// inside it are mapped read-only instead of `prot`, sealing the GOT and
/// `.data.rel.ro` after the relocation values were written via the scratch
/// span.
///
/// # Errors
/// `LIMIT` or `OUT_OF_MEMORY` as memmgr refuses a page
/// ([`crate::memmgr_alloc_page`]); `OUT_OF_MEMORY` when the scratch range, the
/// list of the pages or the `CSpace` headroom cannot be had; `MAP_FAILED` for a
/// span that overflows, or a refused scratch or child mapping;
/// `INSUFFICIENT_RIGHTS` for a page cap that derives no cap of `prot`.
///
/// # Safety
/// `child_aspace` must name a child's address space, never procmgr's own:
/// the function maps pages into it, at VAs the child's layout chooses,
/// without checking what procmgr holds there.
#[expect(
    clippy::too_many_arguments,
    reason = "the segment's placement (first page, page count, protection, RELRO range), the two \
              address spaces, the child's memmgr account, the IPC buffer and the fill callback are \
              each a distinct input"
)]
#[expect(
    clippy::too_many_lines,
    reason = "one transaction owning the scratch span, the per-page cap set, and the child \
              mappings; splitting would thread the guard state through helpers that all need the \
              same aspace + cap context"
)]
pub(crate) unsafe fn load_elf_segment_into_child(
    first_page_vaddr: u64,
    num_pages: u64,
    prot: u64,
    ro_range: Option<(u64, u64)>,
    self_aspace: u64,
    child_aspace: u64,
    child_memmgr_send: u64,
    ipc_buf: *mut u64,
    fill: impl FnOnce(&mut [u8]),
) -> Result<(), u64>
{
    /// Cleanup guard: unmaps whatever part of the scratch span is mapped,
    /// releases the VA reservation, and deletes the transient cap slots.
    struct SegmentScratch
    {
        range: Option<ReservedRange>,
        self_aspace: u64,
        mapped: u64,
        caps: Vec<u64>,
    }

    impl Drop for SegmentScratch
    {
        fn drop(&mut self)
        {
            if let Some(range) = self.range.take()
            {
                if self.mapped > 0
                {
                    // SAFETY: the span is this guard's own reservation; the
                    // fill slice over it is dead on every path that drops the
                    // guard with the range still held.
                    let _ = unsafe {
                        syscall::mem_unmap(self.self_aspace, range.va_start(), self.mapped)
                    };
                }
                unreserve_pages(range);
            }
            for cap in self.caps.drain(..)
            {
                let _ = syscall::cap_delete(cap);
            }
        }
    }

    if num_pages == 0
    {
        return Ok(());
    }

    // The segment's span and its end address come from the ELF image; a span
    // or end that overflows is refused. Every `i * PAGE_SIZE` below is under
    // `span_bytes`, so the offset sums are exact.
    let Some(span_bytes) = num_pages.checked_mul(PAGE_SIZE)
    else
    {
        return Err(procmgr_errors::MAP_FAILED);
    };
    if first_page_vaddr.checked_add(span_bytes).is_none()
    {
        return Err(procmgr_errors::MAP_FAILED);
    }

    let Ok(range) = reserve_pages(num_pages)
    else
    {
        std::os::seraph::log!(
            warn: "elf segment: VA reserve failed: vaddr={:#x} pages={}",
            first_page_vaddr,
            num_pages
        );
        return Err(procmgr_errors::OUT_OF_MEMORY);
    };
    let scratch_base = range.va_start();
    let mut scratch = SegmentScratch {
        range: Some(range),
        self_aspace,
        mapped: 0,
        caps: Vec::new(),
    };
    let own_slots = std::os::seraph::startup_info().self_cspace;

    for i in 0..num_pages
    {
        // The slots a page takes are had before the page, so a load too large
        // for procmgr's memory is refused and drains neither the headroom of
        // the other workers nor the reserve a top-up's reply lands in.
        if (i.is_multiple_of(HEADROOM_PAGES)
            && crate::hold_cspace_headroom(own_slots) == process_table::Headroom::Short)
            || scratch.caps.try_reserve(1).is_err()
        {
            return Err(procmgr_errors::OUT_OF_MEMORY);
        }
        let memory_cap = match crate::memmgr_alloc_page(child_memmgr_send, ipc_buf)
        {
            Ok(cap) => cap,
            Err(code) =>
            {
                std::os::seraph::log!(
                    warn: "elf segment: page alloc refused: code={code} vaddr={:#x}",
                    first_page_vaddr.saturating_add(i.saturating_mul(PAGE_SIZE))
                );
                return Err(code);
            }
        };
        scratch.caps.push(memory_cap);
        // SAFETY: page `i` of the `num_pages`-page reservation taken above,
        // owned by `scratch`: VA no Rust object or IPC page occupies.
        let mapped = unsafe {
            std::os::seraph::mem_map_funded(
                memory_cap,
                self_aspace,
                scratch_base.saturating_add(i.saturating_mul(PAGE_SIZE)),
                0,
                1,
                syscall::MAP_WRITABLE,
            )
        };
        if mapped.is_err()
        {
            std::os::seraph::log!(
                warn: "elf segment: scratch map failed: vaddr={:#x}",
                first_page_vaddr.saturating_add(i.saturating_mul(PAGE_SIZE))
            );
            return Err(procmgr_errors::MAP_FAILED);
        }
        // `mapped` counts pages of the `num_pages` loop, so it is below `num_pages`.
        scratch.mapped = scratch.mapped.saturating_add(1);
    }

    let span_len = span_bytes as usize;
    // SAFETY: the whole span [scratch_base, scratch_base + span_len) was just
    // mapped writable, one fresh page per iteration.
    let span = unsafe { core::slice::from_raw_parts_mut(scratch_base as *mut u8, span_len) };
    span.fill(0);
    fill(span);

    // Drop the scratch mapping (keeping the caps) before mapping into the
    // child.
    if let Some(range) = scratch.range.take()
    {
        // SAFETY: the span is `scratch`'s own reservation, and `span`, the only
        // reference into it, is not used past `fill` above.
        let _ = unsafe { syscall::mem_unmap(self_aspace, range.va_start(), scratch.mapped) };
        unreserve_pages(range);
        scratch.mapped = 0;
    }

    for (i, &memory_cap) in scratch.caps.iter().enumerate()
    {
        // `i` is below `num_pages`, and `span_bytes` and the segment end were checked above.
        let page_vaddr = first_page_vaddr.saturating_add((i as u64).saturating_mul(PAGE_SIZE));
        let page_prot = match ro_range
        {
            Some((ro_start, ro_end))
                if page_vaddr >= ro_start && page_vaddr.saturating_add(PAGE_SIZE) <= ro_end =>
            {
                syscall::MAP_READ
            }
            _ => prot,
        };
        let Some(derived) = derive_memory_for_prot(memory_cap, page_prot)
        else
        {
            std::os::seraph::log!(
                warn: "elf segment: page cap not derived: vaddr={:#x} prot={:#x}",
                page_vaddr,
                page_prot
            );
            return Err(procmgr_errors::INSUFFICIENT_RIGHTS);
        };
        // SAFETY: the caller's contract: `child_aspace` is a child's address
        // space, never procmgr's own, so the map changes nothing procmgr runs
        // on.
        let mapped = unsafe {
            syscall::mem_map(
                derived,
                child_aspace,
                page_vaddr,
                0,
                1,
                syscall::MAP_FROM_CAP,
            )
        };
        let _ = syscall::cap_delete(derived);
        if let Err(e) = mapped
        {
            std::os::seraph::log!(
                warn: "elf segment: map failed: err={e} vaddr={:#x}",
                page_vaddr
            );
            return Err(procmgr_errors::MAP_FAILED);
        }
    }

    // `scratch`'s Drop deletes the transient memory-cap slots.
    Ok(())
}
