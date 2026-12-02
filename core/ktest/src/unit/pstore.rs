// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/unit/pstore.rs

//! Tier 1 test of the persistent-store region the kernel hands init
//! (`core/kernel/docs/initialization.md` § Phase 7).
//!
//! ktest is loaded as init, so it holds the region's Memory cap,
//! `InitInfo.pstore_memory_cap`. The test checks the cap's type, rights and
//! size, maps the region, reads the header the kernel wrote this boot, and
//! leaves a record after it: [`RECORD_MAGIC`] and this boot's count. It reads
//! the record an earlier boot left first and logs whether the previous boot's
//! is there, which the `pstore` case of `cargo xtask test` reads across a
//! warm reset (xtask/README.md § `cargo xtask test`). A boot with no region
//! (the `nopstore` knob, or a reservation the firmware refused) logs that and
//! passes: the case owes a region on the boots that should have one.

use init_protocol::{CapType, InitInfo};
use syscall::{MAP_READ, mem_map, mem_unmap};
use syscall_abi::{
    CAP_INFO_TAG_RIGHTS, MAP_WRITABLE, PSTORE_HEADER_BYTES, PSTORE_HEADER_VERSION, PSTORE_MAGIC,
    RIGHTS_MEM_MAP_RW,
};

use crate::{TestContext, TestResult};

/// Scratch VA for the region's mapping (crate docs § Scratch VAs, low band).
const REGION_VA: u64 = 0x1_6A00_0000;

/// The region's size: `boot_protocol::PSTORE_REGION_BYTES`.
const REGION_BYTES: u64 = boot_protocol::PSTORE_REGION_BYTES;

const PAGE_SIZE: u64 = 0x1000;

/// The first word of the record this test leaves after the header page.
const RECORD_MAGIC: u64 = u64::from_le_bytes(*b"KTPSTORE");

/// The `CapTag` discriminant of a Memory cap (core/kernel/src/cap/slot.rs).
const TAG_MEMORY: u64 = 1;

/// The region's cap is a Memory cap of the region's size carrying exactly
/// Map and Write; its mapping holds this boot's header, and a record written
/// after it reads back.
pub fn region_cap_maps_and_keeps_a_record(ctx: &TestContext) -> TestResult
{
    // SAFETY: the kernel maps the InitInfo page read-only at `init_info_va`
    // for ktest's lifetime (`_start` reads it through the same address).
    let info = unsafe { &*(ctx.init_info_va as *const InitInfo) };
    let cap = info.pstore_memory_cap;
    if cap == 0
    {
        crate::log("ktest: pstore: no region");
        return Ok(());
    }
    let descriptor = crate::init_info::descriptors(info)
        .iter()
        .find(|d| d.slot == cap)
        .ok_or("pstore: the cap has no descriptor")?;
    if descriptor.cap_type != CapType::Memory || descriptor.aux1 != REGION_BYTES
    {
        return Err("pstore: the descriptor is not a Memory cap of the region's size");
    }
    let tag_rights = syscall::cap_info(cap, CAP_INFO_TAG_RIGHTS)
        .map_err(|_| "pstore: cap_info(TAG_RIGHTS) failed")?;
    if tag_rights >> 32 != TAG_MEMORY || tag_rights & 0xFFFF_FFFF != RIGHTS_MEM_MAP_RW
    {
        return Err("pstore: the cap is not a Memory cap carrying exactly Map and Write");
    }

    let pages = REGION_BYTES / PAGE_SIZE;
    // SAFETY: `REGION_VA` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    unsafe {
        mem_map(
            cap,
            ctx.aspace_cap,
            REGION_VA,
            0,
            pages,
            MAP_READ | MAP_WRITABLE,
        )
    }
    .map_err(|_| "pstore: mem_map of the region failed")?;
    let checked = check_mapped();
    // SAFETY: as for the map.
    let unmapped = unsafe { mem_unmap(ctx.aspace_cap, REGION_VA, pages) };
    let (boot_count, previous) = checked?;
    unmapped.map_err(|_| "pstore: mem_unmap of the region failed")?;
    crate::log_args(format_args!(
        "ktest: pstore: 64 KiB region, boot count {boot_count}, previous record {}",
        if previous { "found" } else { "absent" }
    ));
    Ok(())
}

/// With the region mapped read-write at [`REGION_VA`]: check the header,
/// read the record an earlier boot left, write this boot's and read it back.
/// Returns this boot's count and whether the record of the boot before it
/// was there.
fn check_mapped() -> Result<(u64, bool), &'static str>
{
    // The region's 64-bit word at byte offset `at`, inside the region.
    let word = |at: u64| REGION_VA.wrapping_add(at) as *mut u64;
    let load = |at: u64| {
        // SAFETY: the region is mapped read-write at REGION_VA (the caller),
        // every offset below names a word inside it, and no Rust reference
        // into it exists.
        unsafe { word(at).read_volatile() }
    };
    let store = |at: u64, value: u64| {
        // SAFETY: as for `load`.
        unsafe { word(at).write_volatile(value) }
    };

    // The header the kernel wrote (`PstoreHeader`): the magic, the version
    // in the low half of the second word (both targets are little-endian),
    // the boot count.
    let magic = load(0);
    let version = load(8) & 0xFFFF_FFFF;
    let boot_count = load(16);
    if magic != PSTORE_MAGIC || version != u64::from(PSTORE_HEADER_VERSION)
    {
        return Err("pstore: the region's header is not the kernel's");
    }
    // The record: its magic, then the count of the boot that wrote it.
    let record = PSTORE_HEADER_BYTES;
    let previous = boot_count > 0
        && load(record) == RECORD_MAGIC
        && load(record.wrapping_add(8)) == boot_count.wrapping_sub(1);
    store(record, RECORD_MAGIC);
    store(record.wrapping_add(8), boot_count);
    if load(record) != RECORD_MAGIC || load(record.wrapping_add(8)) != boot_count
    {
        return Err("pstore: the record written to the region did not read back");
    }
    Ok((boot_count, previous))
}
