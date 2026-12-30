// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/arch/x86_64/acpi_shutdown.rs

//! ACPI S5 (soft-off) shutdown for x86-64.
//!
//! Locates FADT and DSDT by scanning each `AcpiReclaimable` Memory cap for
//! the ACPI signatures, extracts `PM1a_CNT_BLK` and `SLP_TYPa`, then writes
//! the shutdown command to the `PM1a` control register. `super::sleep` takes the
//! registers and the types of S3 from the same tables.
//!
//! ktest parses the tables itself over the `AcpiReclaimable` Memory caps
//! the kernel mints (see `docs/device-management.md` § Raw Firmware
//! Passthrough).
//!
//! I/O port permission for `PM1a_CNT_BLK` is obtained at shutdown time via
//! `ioport::bind_port_range`, which derives a narrow `IoPort` cap
//! covering exactly the `PM1a` control register from the root
//! cap.

use init_protocol::{CapType, InitInfo};

/// ACPI PM1 control register: `SLP_EN` bit (bit 13).
const SLP_EN: u16 = 1 << 13;

/// `PM1a_CNT_BLK` register width — 2 bytes per ACPI 6.x § 4.8.3.2.1.
const PM1A_CNT_PORTS: u16 = 2;

/// Virtual address base for mapping ACPI tables.
const ACPI_MAP_BASE: u64 = 0x1_4000_0000;

/// FADT field offsets (ACPI 6.x section 5.2.9).
const FADT_OFF_DSDT: usize = 40;
const FADT_OFF_PM1A_EVT_BLK: usize = 56;
const FADT_OFF_PM1A_CNT_BLK: usize = 64;
const FADT_OFF_PM1_EVT_LEN: usize = 88;
const FADT_OFF_X_DSDT: usize = 140;
/// One past the last FADT byte read: the end of `X_DSDT`.
const FADT_END: usize = FADT_OFF_X_DSDT + 8;

/// The fields of the FADT read here.
struct Fadt
{
    /// `PM1a_CNT_BLK`; 0 for none.
    control: u16,
    /// `PM1a_EVT_BLK`; 0 for none.
    event: u16,
    /// `PM1_EVT_LEN`: the ports of the event block, the status half then the
    /// enable half.
    event_len: u8,
    dsdt_phys: u64,
}

/// The port of the sleep control register, `PM1a_CNT_BLK`, or `None` when the
/// FADT is not found or names none.
pub fn pm1a_control(info: &InitInfo) -> Option<u16>
{
    let fadt = locate_fadt_fields(info)?;
    (fadt.control != 0).then_some(fadt.control)
}

/// The first port of the `PM1a` event block and its count of ports, or `None` when
/// the FADT is not found or names none.
pub fn pm1a_event(info: &InitInfo) -> Option<(u16, u16)>
{
    let fadt = locate_fadt_fields(info)?;
    (fadt.event != 0 && fadt.event_len >= 4).then_some((fadt.event, u16::from(fadt.event_len)))
}

/// `SLP_TYPa` and `SLP_TYPb` of S3, or `None` when the tables offer no `\_S3_`.
pub fn s3_types(info: &InitInfo) -> Option<(u16, u16)>
{
    locate_and_parse_dsdt(info, locate_fadt_fields(info)?.dsdt_phys, *b"_S3_")
}

/// Attempt ACPI S5 shutdown. Does not return on success.
///
/// On failure (missing caps, unparseable tables), logs a warning and returns
/// so the caller can fall through to `thread_exit()`.
pub fn shutdown(info: &InitInfo)
{
    let Some(Fadt {
        control: pm1a_cnt_blk,
        dsdt_phys,
        ..
    }) = locate_fadt_fields(info)
    else
    {
        crate::log("shutdown failed (FADT not found)");
        return;
    };

    if pm1a_cnt_blk == 0
    {
        crate::log("shutdown failed (PM1a_CNT_BLK is zero)");
        return;
    }

    let Some((slp_typa, _)) = locate_and_parse_dsdt(info, dsdt_phys, *b"_S5_")
    else
    {
        crate::log("shutdown failed (DSDT not found or \\_S5_ missing)");
        return;
    };

    if !super::ioport::bind_port_range(info.thread_cap, pm1a_cnt_blk, PM1A_CNT_PORTS)
    {
        crate::log("shutdown failed (ioport_bind)");
        return;
    }

    let value = (slp_typa << 10) | SLP_EN;

    // SAFETY: `PM1a_CNT_BLK` is a valid I/O port from FADT; the IOPB grant
    // for [PM1a_CNT_BLK, +2) was established by the bind_port_range call
    // above; writing `SLP_TYPa | SLP_EN` triggers ACPI S5.
    unsafe {
        core::arch::asm!(
            "out dx, ax",
            in("dx") pm1a_cnt_blk,
            in("ax") value,
            options(nomem, nostack),
        );
    }

    // The hardware may take a moment to power off. Halt to prevent any
    // further output (otherwise a partial log line leaks to serial).
    crate::halt();
}

// ── ACPI table discovery ────────────────────────────────────────────────────

/// Scan every `AcpiReclaimable` region cap for the FADT (`FACP`) signature.
fn locate_fadt_fields(info: &InitInfo) -> Option<Fadt>
{
    let (_slot, region_phys, region_size, table_off) =
        find_table_in_acpi_regions(info, *b"FACP", ACPI_MAP_BASE)?;

    let pages = pages_for(region_phys, region_size);
    // The mapping covers `region_size` bytes from the region base; every
    // field read below ends at or before X_DSDT's last byte, so a FADT
    // whose X_DSDT would cross the region's end is refused unread.
    let table_vaddr = if (table_off as u64)
        .checked_add(FADT_END as u64)
        .is_some_and(|end| end <= region_size)
    {
        ACPI_MAP_BASE
            .checked_add(region_phys & 0xFFF)
            .and_then(|base| base.checked_add(table_off as u64))
    }
    else
    {
        None
    };
    let Some(table_vaddr) = table_vaddr
    else
    {
        // SAFETY: `ACPI_MAP_BASE` is a scratch VA (crate docs § Scratch VAs), so the
        // span holds no Rust object or IPC page of ktest.
        let _ = unsafe { syscall::mem_unmap(info.aspace_cap, ACPI_MAP_BASE, pages) };
        return None;
    };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "PM1a_CNT_BLK is an x86 I/O port address, at most 0xFFFF; the upper 16 bits of the \
                  32-bit field are zero"
    )]
    // SAFETY: find_table_in_acpi_regions mapped the region, and the check
    // above keeps [table_vaddr, table_vaddr + FADT_END) inside it, which
    // covers PM1a_CNT_BLK (offset 64, 4 bytes).
    let control = unsafe { read_u32_at(table_vaddr, FADT_OFF_PM1A_CNT_BLK) } as u16;
    #[expect(
        clippy::cast_possible_truncation,
        reason = "PM1a_EVT_BLK is an x86 I/O port address, as PM1a_CNT_BLK is"
    )]
    // SAFETY: as above; PM1a_EVT_BLK (offset 56, 4 bytes) lies below FADT_END.
    let event = unsafe { read_u32_at(table_vaddr, FADT_OFF_PM1A_EVT_BLK) } as u16;
    // SAFETY: as above; PM1_EVT_LEN is the low byte of the 4 at offset 88, which lie
    // below FADT_END.
    let [event_len, ..] = unsafe { read_u32_at(table_vaddr, FADT_OFF_PM1_EVT_LEN) }.to_le_bytes();
    // SAFETY: as above; DSDT (offset 40, 4 bytes) lies below FADT_END.
    let dsdt32 = unsafe { read_u32_at(table_vaddr, FADT_OFF_DSDT) };
    // SAFETY: as above; X_DSDT (offset 140, 8 bytes) ends at FADT_END.
    let dsdt64 = unsafe { read_u64_at(table_vaddr, FADT_OFF_X_DSDT) };
    let dsdt_phys = if dsdt64 != 0
    {
        dsdt64
    }
    else
    {
        u64::from(dsdt32)
    };

    // SAFETY: `ACPI_MAP_BASE` is a scratch VA (crate docs § Scratch VAs), so the
    // span holds no Rust object or IPC page of ktest.
    let _ = unsafe { syscall::mem_unmap(info.aspace_cap, ACPI_MAP_BASE, pages) };
    Some(Fadt {
        control,
        event,
        event_len,
        dsdt_phys,
    })
}

/// Locate the DSDT by physical address (from FADT) inside the
/// `AcpiReclaimable` region caps and parse the sleep state object `name` for its two
/// types.
fn locate_and_parse_dsdt(info: &InitInfo, dsdt_phys: u64, name: [u8; 4]) -> Option<(u16, u16)>
{
    for d in crate::init_info::descriptors(info)
    {
        if d.cap_type != CapType::Memory
        {
            continue;
        }
        if d.slot < info.acpi_region_memory_base
            || d.slot
                >= info
                    .acpi_region_memory_base
                    .saturating_add(info.acpi_region_memory_count)
        {
            continue;
        }
        if dsdt_phys < d.aux0 || dsdt_phys >= d.aux0.saturating_add(d.aux1)
        {
            continue;
        }

        let region_phys = d.aux0;
        let region_size = d.aux1;
        let pages = pages_for(region_phys, region_size);
        let vaddr = ACPI_MAP_BASE + 0x10_0000;
        // SAFETY: `vaddr` is a scratch VA (crate docs § Scratch VAs), so the
        // span holds no Rust object or IPC page of ktest.
        if unsafe {
            syscall::mem_map(
                d.slot,
                info.aspace_cap,
                vaddr,
                0,
                pages,
                syscall::MAP_FROM_CAP,
            )
        }
        .is_err()
        {
            continue;
        }

        let result = dsdt_phys.checked_sub(region_phys).and_then(|table_off| {
            let dsdt_vaddr = vaddr
                .checked_add(region_phys & 0xFFF)?
                .checked_add(table_off)?;
            parse_mapped_dsdt(dsdt_vaddr, region_size.checked_sub(table_off)?, name)
        });
        // SAFETY: `vaddr` is a scratch VA (crate docs § Scratch VAs), so the
        // span holds no Rust object or IPC page of ktest.
        let _ = unsafe { syscall::mem_unmap(info.aspace_cap, vaddr, pages) };
        return result;
    }
    None
}

/// Parse the DSDT mapped at `dsdt_vaddr`, of which `mapped` bytes lie inside
/// the mapping. The firmware's length field is refused when it claims more
/// than that, so the scan never reads past the mapping.
fn parse_mapped_dsdt(dsdt_vaddr: u64, mapped: u64, name: [u8; 4]) -> Option<(u16, u16)>
{
    // The SDT header's length field occupies bytes 4..8.
    if mapped < 8
    {
        return None;
    }
    // SAFETY: the caller mapped `mapped` (at least 8, checked above) bytes
    // at dsdt_vaddr; offset 4 is the SDT length field.
    let dsdt_len = unsafe { read_u32_at(dsdt_vaddr, 4) };
    if u64::from(dsdt_len) > mapped
    {
        return None;
    }
    scan_dsdt_for_state(dsdt_vaddr, dsdt_len as usize, name)
}

/// Maps each `AcpiReclaimable` region one at a time and returns
/// `(slot, region_phys_base, region_size, table_offset)` for the first
/// signature match. The mapping at `map_vaddr` remains live so the caller
/// can read the table; the caller is responsible for unmapping it.
///
/// Returns `None` if no region contains the signature.
fn find_table_in_acpi_regions(
    info: &InitInfo,
    sig: [u8; 4],
    map_vaddr: u64,
) -> Option<(u64, u64, u64, usize)>
{
    for d in crate::init_info::descriptors(info)
    {
        if d.cap_type != CapType::Memory
        {
            continue;
        }
        if d.slot < info.acpi_region_memory_base
            || d.slot
                >= info
                    .acpi_region_memory_base
                    .saturating_add(info.acpi_region_memory_count)
        {
            continue;
        }

        let region_phys = d.aux0;
        let region_size = d.aux1;
        let pages = pages_for(region_phys, region_size);
        // SAFETY: `map_vaddr` is a scratch VA (crate docs § Scratch VAs), so the
        // span holds no Rust object or IPC page of ktest.
        if unsafe {
            syscall::mem_map(
                d.slot,
                info.aspace_cap,
                map_vaddr,
                0,
                pages,
                syscall::MAP_FROM_CAP,
            )
        }
        .is_err()
        {
            continue;
        }

        let found = map_vaddr
            .checked_add(region_phys & 0xFFF)
            .and_then(|region_vaddr| scan_for_signature(region_vaddr, region_size, sig));
        if let Some(off) = found
        {
            return Some((d.slot, region_phys, region_size, off));
        }

        // SAFETY: `map_vaddr` is a scratch VA (crate docs § Scratch VAs), so the
        // span holds no Rust object or IPC page of ktest.
        let _ = unsafe { syscall::mem_unmap(info.aspace_cap, map_vaddr, pages) };
    }
    None
}

/// Pages needed to cover a region whose physical base may be page-offset.
fn pages_for(phys: u64, size: u64) -> u64
{
    (phys & 0xFFF).saturating_add(size).div_ceil(0x1000)
}

/// Scan `len` bytes starting at `vaddr` for a 4-byte ACPI signature on a
/// 16-byte aligned offset (ACPI table header alignment per spec).
fn scan_for_signature(vaddr: u64, len: u64, sig: [u8; 4]) -> Option<usize>
{
    let len = usize::try_from(len).ok()?;
    if len < 4
    {
        return None;
    }
    // SAFETY: caller-mapped region of `len` bytes at vaddr.
    let bytes = unsafe { core::slice::from_raw_parts(vaddr as *const u8, len) };
    let last = len.saturating_sub(4);
    (0..=last)
        .step_by(16)
        .find(|&off| bytes.get(off..).and_then(|rest| rest.first_chunk::<4>()) == Some(&sig))
}

// ── DSDT scanning ───────────────────────────────────────────────────────────

/// Scan the DSDT for the `name` AML object, a package, and extract its first two
/// elements, `SLP_TYPa` and `SLP_TYPb`.
fn scan_dsdt_for_state(dsdt_data: u64, dsdt_len: usize, name: [u8; 4]) -> Option<(u16, u16)>
{
    if dsdt_len < 40
    {
        return None;
    }

    // SAFETY: dsdt_data is mapped for dsdt_len bytes: parse_mapped_dsdt,
    // the only caller, refuses a length beyond the mapping.
    let dsdt = unsafe { core::slice::from_raw_parts(dsdt_data as *const u8, dsdt_len) };

    for i in 36..dsdt_len.saturating_sub(4)
    {
        if dsdt.get(i..).and_then(|rest| rest.first_chunk::<4>()) != Some(&name)
        {
            continue;
        }

        // The AML encoding before the name may include a NameOp (0x08) prefix.
        // The bytes before the name (an optional NameOp 0x08 and root prefix) are
        // not inspected; any such name immediately followed by PackageOp (0x12)
        // is accepted.
        //
        // Encoding: [NameOp(08)] name PackageOp(12) PkgLength NumElements elem0...
        // Or:       name PackageOp(12) PkgLength NumElements elem0...

        let pkg_start = i.checked_add(4)?;
        if dsdt.get(pkg_start) != Some(&0x12)
        {
            continue;
        }

        let pkg_len_start = pkg_start.checked_add(1)?;

        // PkgLength: lead byte bits [7:6] encode follow-byte count.
        let lead = *dsdt.get(pkg_len_start)?;
        let follow_bytes = (lead >> 6) as usize;
        let num_elements_off = pkg_len_start.checked_add(1)?.checked_add(follow_bytes)?;

        // Skip the NumElements byte.
        let (type_a, rest) = aml_integer(dsdt.get(num_elements_off.checked_add(1)?..)?)?;
        let (type_b, _) = aml_integer(rest)?;
        return Some((type_a, type_b));
    }

    None
}

/// The AML integer at the start of `aml`, and what follows it.
fn aml_integer(aml: &[u8]) -> Option<(u16, &[u8])>
{
    let (&lead, rest) = aml.split_first()?;
    match lead
    {
        0x0A => rest
            .split_first()
            .map(|(&byte, rest)| (u16::from(byte), rest)),
        0x0B => rest
            .split_first_chunk::<2>()
            .map(|(&word, rest)| (u16::from_le_bytes(word), rest)),
        // ZeroOp (0x00) and OneOp (0x01) are AML integer constants.
        0x00 | 0x01 => Some((u16::from(lead), rest)),
        // Any other lead byte (DWordPrefix, QWordPrefix, OnesOp, or a bare value
        // emitted without BytePrefix) is not decoded.
        _ => None,
    }
}

// ── Helpers ─────────────────────────────────────────────────────────────────

/// Read a little-endian u32 at byte offset `off` from virtual address `vaddr`.
///
/// # Safety
/// `vaddr` must be mapped and valid for at least `off + 4` bytes.
unsafe fn read_u32_at(vaddr: u64, off: usize) -> u32
{
    // SAFETY: caller guarantees vaddr is mapped for off+4 bytes.
    let p = unsafe { (vaddr as *const u8).add(off) };
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every read is of a byte at a constant offset below 4 from `p`, inside the span \
                  the caller's contract maps"
    )]
    // SAFETY: reading 4 consecutive bytes from a valid mapped address.
    let bytes = unsafe { [*p, *p.add(1), *p.add(2), *p.add(3)] };
    u32::from_le_bytes(bytes)
}

/// Read a little-endian u64 at byte offset `off` from virtual address `vaddr`.
///
/// # Safety
/// `vaddr` must be mapped and valid for at least `off + 8` bytes.
unsafe fn read_u64_at(vaddr: u64, off: usize) -> u64
{
    // SAFETY: caller guarantees vaddr is mapped for off+8 bytes.
    let p = unsafe { (vaddr as *const u8).add(off) };
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "every read is of a byte at a constant offset below 8 from `p`, inside the span \
                  the caller's contract maps"
    )]
    // SAFETY: reading 8 consecutive bytes from a valid mapped address.
    let bytes = unsafe {
        [
            *p,
            *p.add(1),
            *p.add(2),
            *p.add(3),
            *p.add(4),
            *p.add(5),
            *p.add(6),
            *p.add(7),
        ]
    };
    u64::from_le_bytes(bytes)
}
