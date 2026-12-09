// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/mm/pstore.rs

//! The persistent-store region: RAM the bootloader reserves at the same
//! physical base on every boot and names in `BootInfo.pstore`, so that what
//! one boot writes there can be read by the next after a warm reset
//! (core/kernel/docs/initialization.md § Phase 2: Physical Memory and
//! § Phase 7: Capability System).
//!
//! Phase 2 accepts the region or refuses it ([`accept`]); Phase 3 maps the
//! accepted region's direct-map pages write-through ([`span`]); Phase 7
//! writes its header ([`init_header`]) and mints the one Memory capability
//! over it. Every user mapping of its frames writes through as well
//! ([`cache_mode`]), so no frame of it has two memory types.

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use boot_protocol::{PSTORE_FRESH, PstoreDefect};
use syscall::{PSTORE_HEADER_VERSION, PSTORE_MAGIC, PstoreHeader};

use crate::mm::paging::CacheMode;

/// Physical base of the accepted region; meaningful while [`SIZE`] is not zero.
static BASE: AtomicU64 = AtomicU64::new(0);

/// Bytes of the accepted region, or zero when the boot has none.
static SIZE: AtomicU64 = AtomicU64::new(0);

/// The accepted region's `PstoreRegion::flags` ([`PSTORE_FRESH`]).
static FLAGS: AtomicU32 = AtomicU32::new(0);

/// The accepted region's `(base, size)`, or `None` when the boot has none:
/// the bootloader reserved none, or [`accept`] refused it.
#[must_use]
pub fn span() -> Option<(u64, u64)>
{
    let size = SIZE.load(Ordering::Relaxed);
    (size != 0).then(|| (BASE.load(Ordering::Relaxed), size))
}

/// The memory type every mapping of the frame at `phys` takes: write-through
/// inside the accepted region, write-back elsewhere.
#[must_use]
pub fn cache_mode(phys: u64) -> CacheMode
{
    cache_mode_in(span(), phys)
}

/// [`cache_mode`] for the region `span`, whose `base + size` fits in a
/// `u64`, as `PstoreRegion::check` holds for every region [`accept`]
/// accepts.
///
/// One compare decides it for every frame: a frame below `base` wraps to an
/// offset of at least `2^64 - base`, which is not below `size` while
/// `base + size` fits, so the per-page cost of a mapping does not depend on
/// where its frames lie.
fn cache_mode_in(span: Option<(u64, u64)>, phys: u64) -> CacheMode
{
    match span
    {
        Some((base, size)) if phys.wrapping_sub(base) < size => CacheMode::WriteThrough,
        _ => CacheMode::WriteBack,
    }
}

/// The memory type every frame of `[phys, phys + len)` takes when they share
/// one ([`cache_mode`]), `None` when the range holds frames both inside and
/// outside the persistent-store region or does not fit the address space.
#[must_use]
pub fn range_cache_mode(phys: u64, len: u64) -> Option<CacheMode>
{
    range_cache_mode_in(span(), phys, len)
}

/// [`range_cache_mode`] for the region `span`.
fn range_cache_mode_in(span: Option<(u64, u64)>, phys: u64, len: u64) -> Option<CacheMode>
{
    let end = phys.checked_add(len)?;
    let Some((base, size)) = span
    else
    {
        return Some(CacheMode::WriteBack);
    };
    let region_end = base.saturating_add(size);
    // Non-short-circuit `&` and `|`: a range below the region and one above
    // it take the same compares, as in [`cache_mode_in`].
    #[expect(
        clippy::needless_bitwise_bool,
        reason = "both compares run for every range, so its side of the region does not change the path"
    )]
    let inside = (phys >= base) & (end <= region_end);
    #[expect(
        clippy::needless_bitwise_bool,
        reason = "both compares run for every range, so its side of the region does not change the path"
    )]
    let outside = (end <= base) | (phys >= region_end);
    match (inside, outside)
    {
        (true, _) => Some(CacheMode::WriteThrough),
        (false, true) => Some(CacheMode::WriteBack),
        (false, false) => None,
    }
}

/// The words a refusal line gives for `defect`.
fn defect_words(defect: PstoreDefect) -> &'static str
{
    match defect
    {
        PstoreDefect::UnknownFlags => "unknown flags",
        PstoreDefect::Unaligned => "unaligned base",
        PstoreDefect::WrongSize => "wrong size",
        PstoreDefect::NotLoaded => "outside a loaded entry",
        PstoreDefect::Overlaps => "overlaps a boot range",
    }
}

/// Phase 2: accept `BootInfo.pstore` when `PstoreRegion::check` passes it
/// against the memory map and every other range the `BootInfo` names
/// ([`boot_ranges`]), or refuse it, so the boot runs with no region, with
/// one line naming the defect.
///
/// `info` is read through the bootloader's identity map, and `info_phys` is
/// its own physical address.
#[cfg(not(test))]
#[expect(
    clippy::cast_possible_truncation,
    reason = "the memory map count → usize: usize is 64 bits on every Seraph target, so the cast is exact"
)]
pub fn accept(info: &boot_protocol::BootInfo, info_phys: u64)
{
    let region = info.pstore;
    if !region.is_present()
    {
        crate::kprintln!(info: "pstore: no region");
        return;
    }
    // SAFETY: Phase 0 validated the memory map: non-null, with `count`
    // entries, identity-mapped until Phase 3.
    let map = unsafe {
        core::slice::from_raw_parts(info.memory_map.entries, info.memory_map.count as usize)
    };
    // SAFETY: Phase 2, before the switch of Phase 3: every pointer `info`
    // holds is identity-mapped.
    let checked = region.check(map, unsafe { boot_ranges(info, info_phys) });
    match checked
    {
        Ok(()) =>
        {
            BASE.store(region.physical_base, Ordering::Relaxed);
            SIZE.store(region.size, Ordering::Relaxed);
            FLAGS.store(region.flags, Ordering::Relaxed);
        }
        Err(defect) => crate::kprintln!(warn: "pstore: region refused, {}", defect_words(defect)),
    }
}

/// No-op stub for test builds.
#[cfg(test)]
pub fn accept(_info: &boot_protocol::BootInfo, _info_phys: u64) {}

/// Every physical range `(base, size)` the `BootInfo` `info` at `info_phys`
/// names, other than the persistent-store region: the kernel image, the
/// `BootInfo` itself, its memory map, CPU id and NUMA arrays, the AP
/// trampoline page, the init segments, the boot modules, the reclaimable
/// ranges, the framebuffer, and the device tree blob's header.
///
/// # Safety
/// Every pointer `info` holds must be readable at its value (the identity
/// map before Phase 3), and Phase 0 must have validated `info`.
#[cfg(not(test))]
#[expect(
    clippy::cast_possible_truncation,
    reason = "the module and reclaim counts → usize: usize is 64 bits on every Seraph target, so the cast is exact"
)]
unsafe fn boot_ranges(
    info: &boot_protocol::BootInfo,
    info_phys: u64,
) -> impl Iterator<Item = (u64, u64)> + '_
{
    use boot_protocol::{BootInfo, BootModule, MemoryMapEntry, NumaRange, ReclaimRange};

    const PAGE: u64 = 4096;
    let modules: &[BootModule] = if info.modules.entries.is_null()
    {
        &[]
    }
    else
    {
        // SAFETY: a non-null module list of the validated BootInfo, readable
        // per the caller's contract.
        unsafe { core::slice::from_raw_parts(info.modules.entries, info.modules.count as usize) }
    };
    let reclaim: &[ReclaimRange] = if info.reclaim_ranges.entries.is_null()
    {
        &[]
    }
    else
    {
        // SAFETY: as for the module list.
        unsafe {
            core::slice::from_raw_parts(
                info.reclaim_ranges.entries,
                info.reclaim_ranges.count as usize,
            )
        }
    };
    let bytes = |count: u64, each: usize| count.saturating_mul(each as u64);
    let fb = &info.framebuffer;
    // A NUMA array the block does not name (address 0) spans nothing.
    let numa = &info.numa;
    let named = |base: u64, size: u64| (base, if base == 0 { 0 } else { size });
    let nodes = u64::from(numa.node_count);
    let fixed = [
        (info.kernel_physical_base, info.kernel_size),
        (info_phys, size_of::<BootInfo>() as u64),
        (
            info.memory_map.entries as u64,
            bytes(info.memory_map.count, size_of::<MemoryMapEntry>()),
        ),
        (
            info.cpu_ids as u64,
            bytes(u64::from(info.cpu_count), size_of::<u32>()),
        ),
        named(
            numa.cpu_nodes,
            bytes(u64::from(info.cpu_count), size_of::<u32>()),
        ),
        named(
            numa.ranges,
            bytes(u64::from(numa.range_count), size_of::<NumaRange>()),
        ),
        named(numa.distances, nodes.saturating_mul(nodes)),
        (
            info.ap_trampoline_page,
            if info.ap_trampoline_page == 0
            {
                0
            }
            else
            {
                PAGE
            },
        ),
        (
            fb.physical_base,
            u64::from(fb.stride).saturating_mul(u64::from(fb.height)),
        ),
        (
            info.device_tree,
            if info.device_tree == 0
            {
                0
            }
            else
            {
                crate::mm::init::FDT_HEADER_BYTES
            },
        ),
    ];
    let segments = info
        .init_image
        .segments
        .iter()
        .take(info.init_image.segment_count as usize)
        .map(|s| (s.phys_addr, s.size));
    fixed
        .into_iter()
        .chain(segments)
        .chain(modules.iter().map(|m| (m.physical_base, m.size)))
        .chain(
            reclaim
                .iter()
                .map(|r| (r.phys_base, u64::from(r.page_count).saturating_mul(PAGE))),
        )
}

/// What Phase 7 does to the region's header page, read as `header`, for a
/// region whose `PstoreRegion::flags` are `flags`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderAction
{
    /// Zero the whole region and write a header with boot count 0: the
    /// region is fresh, or its header is not this layout's.
    Zero(ZeroReason),
    /// Keep the region's bytes and write the header's boot count as this one.
    Raise(u64),
}

/// Why [`HeaderAction::Zero`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZeroReason
{
    /// The bootloader reserved the region at a base no earlier boot recorded.
    Fresh,
    /// The header's magic, version or reserved word is not this layout's.
    HeaderInvalid,
}

/// The [`HeaderAction`] for `header` in a region whose `PstoreRegion::flags`
/// are `flags`: zeroed when they carry [`PSTORE_FRESH`].
#[must_use]
pub fn header_action(flags: u32, header: &PstoreHeader) -> HeaderAction
{
    if flags & PSTORE_FRESH != 0
    {
        HeaderAction::Zero(ZeroReason::Fresh)
    }
    else if header.magic != PSTORE_MAGIC
        || header.version != PSTORE_HEADER_VERSION
        || header.reserved != 0
    {
        HeaderAction::Zero(ZeroReason::HeaderInvalid)
    }
    else
    {
        HeaderAction::Raise(header.boot_count.saturating_add(1))
    }
}

/// Phase 7: read the accepted region's header through the direct map, apply
/// its [`HeaderAction`], and print the outcome on one line. Does nothing when
/// the boot has no region.
///
/// Runs once, on the single boot thread, after Phase 3 mapped the region's
/// direct-map pages write-through and before the region's capability exists,
/// so nothing else reads or writes it.
#[cfg(not(test))]
#[expect(
    clippy::cast_possible_truncation,
    reason = "the region size, 64 KiB, → usize: usize is 64 bits on every Seraph target, so the cast is exact"
)]
pub fn init_header()
{
    let Some((base, size)) = span()
    else
    {
        return;
    };
    let virt = crate::mm::paging::phys_to_virt(base);
    let header_ptr = virt as *mut PstoreHeader;
    // SAFETY: the direct map covers the accepted region (Phase 3), whose
    // base is page-aligned, and no other code touches it before Phase 7
    // mints its capability.
    let header = unsafe { core::ptr::read(header_ptr) };
    let action = header_action(FLAGS.load(Ordering::Relaxed), &header);
    let boot_count = match action
    {
        HeaderAction::Zero(_) =>
        {
            // SAFETY: as above; `size` bytes from `virt` are the region.
            unsafe { core::ptr::write_bytes(virt as *mut u8, 0, size as usize) };
            0
        }
        HeaderAction::Raise(count) => count,
    };
    let written = PstoreHeader {
        magic: PSTORE_MAGIC,
        version: PSTORE_HEADER_VERSION,
        reserved: 0,
        boot_count,
    };
    // SAFETY: as above.
    unsafe { core::ptr::write(header_ptr, written) };
    // The header's stores reach memory before any later store of this boot.
    core::sync::atomic::fence(Ordering::SeqCst);
    let size = crate::klog::ByteSize(size);
    match action
    {
        HeaderAction::Zero(ZeroReason::Fresh) =>
        {
            crate::kprintln!(info: "pstore: {} region zeroed, fresh", size);
        }
        HeaderAction::Zero(ZeroReason::HeaderInvalid) =>
        {
            crate::kprintln!(warn: "pstore: {} region zeroed, header invalid", size);
        }
        HeaderAction::Raise(count) =>
        {
            crate::kprintln!(info: "pstore: {} region kept, boot count {}", size, count);
        }
    }
}

/// No-op stub for test builds.
#[cfg(test)]
pub fn init_header() {}

#[cfg(test)]
mod tests
{
    use super::*;

    fn header(boot_count: u64) -> PstoreHeader
    {
        PstoreHeader {
            magic: PSTORE_MAGIC,
            version: PSTORE_HEADER_VERSION,
            reserved: 0,
            boot_count,
        }
    }

    // Defect caught: a kernel that kept a fresh region's bytes (another
    // boot's garbage read as a log), kept a region whose header is not this
    // layout's, or did not raise the count of a kept one, so a reader could
    // not tell this boot's records from an earlier one's.
    #[test]
    fn a_region_is_zeroed_when_fresh_or_unrecognised_and_its_count_raised_otherwise()
    {
        assert_eq!(
            header_action(PSTORE_FRESH, &header(4)),
            HeaderAction::Zero(ZeroReason::Fresh)
        );
        assert_eq!(header_action(0, &header(4)), HeaderAction::Raise(5));
        let bad = [
            PstoreHeader {
                magic: PSTORE_MAGIC ^ 1,
                ..header(4)
            },
            PstoreHeader {
                version: PSTORE_HEADER_VERSION + 1,
                ..header(4)
            },
            PstoreHeader {
                reserved: 1,
                ..header(4)
            },
        ];
        for h in bad
        {
            assert_eq!(
                header_action(0, &h),
                HeaderAction::Zero(ZeroReason::HeaderInvalid),
                "{h:?}"
            );
        }
        assert_eq!(
            header_action(0, &header(u64::MAX)),
            HeaderAction::Raise(u64::MAX)
        );
    }

    // Defect caught: a frame of the region mapped write-back (its newest
    // stores lost in the caches at a reset, or two memory types on one
    // frame), or a frame outside it mapped write-through, including a frame
    // below the region whose wrapped offset a single compare reads, at either
    // end of the address space.
    #[test]
    fn exactly_the_frames_of_the_region_write_through()
    {
        let regions = [
            (0x8010_0000, 0x1_0000),
            (0x1000, 0x1_0000),
            (0xFFFF_FFFF_FFFE_0000, 0x1_0000),
            (0xFFFF_FFFF_FFFF_0000, 0xFFFF),
        ];
        for (base, size) in regions
        {
            let span = Some((base, size));
            let mode = |phys| cache_mode_in(span, phys);
            assert_eq!(mode(base), CacheMode::WriteThrough, "{base:#x} base");
            assert_eq!(
                mode(base + size - 1),
                CacheMode::WriteThrough,
                "{base:#x} last"
            );
            assert_eq!(mode(base + size), CacheMode::WriteBack, "{base:#x} end");
            assert_eq!(mode(base - 1), CacheMode::WriteBack, "{base:#x} below");
            assert_eq!(mode(0), CacheMode::WriteBack, "{base:#x} zero");
            assert_eq!(mode(u64::MAX), CacheMode::WriteBack, "{base:#x} top");
        }
        assert_eq!(cache_mode_in(None, 0x8010_0000), CacheMode::WriteBack);
    }

    // Defect caught: a 64 KiB group mapped with one memory type although the
    // region's edge cuts it, so some of its frames took the wrong type.
    #[test]
    fn a_range_has_one_memory_type_only_when_the_region_holds_all_or_none_of_it()
    {
        let span = Some((0x8010_0000, 0x2_0000));
        let mode = |phys, len| range_cache_mode_in(span, phys, len);
        assert_eq!(mode(0x8010_0000, 0x1_0000), Some(CacheMode::WriteThrough));
        assert_eq!(mode(0x8011_0000, 0x1_0000), Some(CacheMode::WriteThrough));
        assert_eq!(mode(0x800F_0000, 0x1_0000), Some(CacheMode::WriteBack));
        assert_eq!(mode(0x8012_0000, 0x1_0000), Some(CacheMode::WriteBack));
        assert_eq!(mode(0x800F_8000, 0x1_0000), None);
        assert_eq!(mode(0x8011_8000, 0x1_0000), None);
        assert_eq!(mode(0x800F_0000, 0x4_0000), None);
        assert_eq!(mode(u64::MAX - 0xFFF, 0x1_0000), None);
        let top = Some((0xFFFF_FFFF_FFFE_0000, 0x1_0000));
        let mode = |phys, len| range_cache_mode_in(top, phys, len);
        assert_eq!(mode(0, 0x1_0000), Some(CacheMode::WriteBack));
        assert_eq!(
            mode(0xFFFF_FFFF_FFFD_0000, 0x1_0000),
            Some(CacheMode::WriteBack)
        );
        assert_eq!(
            mode(0xFFFF_FFFF_FFFE_0000, 0x1_0000),
            Some(CacheMode::WriteThrough)
        );
        assert_eq!(mode(0xFFFF_FFFF_FFFF_0000, 0x1_0000), None);
        assert_eq!(
            mode(0xFFFF_FFFF_FFFF_0000, 0xF000),
            Some(CacheMode::WriteBack)
        );
        assert_eq!(mode(0xFFFF_FFFF_FFFD_8000, 0x1_0000), None);
        assert_eq!(
            range_cache_mode_in(None, 0x8010_0000, 0x1_0000),
            Some(CacheMode::WriteBack)
        );
    }
}
