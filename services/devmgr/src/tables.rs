// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/src/tables.rs

//! Firmware-table access over the read-only Memory caps init delivers: PCI
//! ECAM discovery (ACPI MCFG, the Device Tree blob, the arch default), the
//! Device Tree blob's mapping, and ACPI table lookup for the
//! `QUERY_ACPI_TABLE` and `QUERY_ACPI_RESOURCES` brokers.
//!
//! Each read maps only the pages that hold the table it reads, at the
//! table's own offset in its region ([`firmware::acpi::table_window`]), so a
//! table anywhere in a region of any size is reachable; the DTB is mapped
//! whole. The parsing is in the host-tested `devmgr-firmware` crate.

use crate::arch;
use crate::caps::{AcpiRegion, Firmware};
use firmware::dtb::PciEcams;
use firmware_tables::EcamLocation;
use std::os::seraph::reserve_pages;
use syscall_abi::PAGE_SIZE;

/// A private copy of the `len` bytes at `va`, each read once: another holder
/// of the memory may write it while devmgr reads it
/// (docs/coding-standards.md § Peer-Writable Memory). `None` when there is no
/// memory for the copy.
///
/// # Safety
/// The `len` bytes at `va` must be mapped readable in devmgr's address space
/// for the call, and nothing in devmgr may write them or hold a reference over
/// them meanwhile.
pub(crate) unsafe fn copy_mapped(va: u64, len: usize) -> Option<Vec<u8>>
{
    let mut copy = Vec::new();
    copy.try_reserve_exact(len).ok()?;
    copy.resize(len, 0);
    // SAFETY: the caller's contract; the value does not outlive the call.
    let mapped = unsafe { shmem::PeerMemory::new(va as *const u8, len) };
    mapped.read(0, &mut copy).ok()?;
    Some(copy)
}

/// Map `page_count` pages of the read-only Memory cap `cap`, from its page
/// `first_page`, copy the bytes `bytes` of the mapping out ([`copy_mapped`]),
/// unmap it, and run `read` on the copy. Returns `None`, logging why, when
/// the VA reservation, the mapping, page-table funding included
/// (`mem_map_funded`), or the copy's allocation fails, `None` too when
/// `bytes` reaches past the mapping, and otherwise what `read` returns.
fn with_mapped<R>(
    firmware: &Firmware,
    cap: u64,
    first_page: u64,
    page_count: u64,
    bytes: core::ops::Range<usize>,
    read: impl FnOnce(&[u8]) -> Option<R>,
) -> Option<R>
{
    let span = usize::try_from(page_count.checked_mul(PAGE_SIZE)?).ok()?;
    let len = bytes.end.checked_sub(bytes.start)?;
    if bytes.end > span
    {
        return None;
    }
    let Ok(range) = reserve_pages(page_count)
    else
    {
        std::os::seraph::log!(warn: "firmware table not read: no VA for {} pages", page_count);
        return None;
    };
    let va = range.va_start();
    // SAFETY: `range` is a fresh reservation of `page_count` pages from the
    // per-process arena, owned here: VA no Rust object or IPC page occupies.
    let mapped = unsafe {
        std::os::seraph::mem_map_funded(
            cap,
            firmware.self_aspace,
            va,
            first_page,
            page_count,
            syscall_abi::MAP_FROM_CAP,
        )
    };
    if mapped.is_err()
    {
        std::os::seraph::log!(
            warn: "firmware table not read: mapping {} pages at page {} failed",
            page_count,
            first_page
        );
        // SAFETY: the span is this call's own reservation, which no
        // reference reaches.
        unsafe { crate::unmap_window(firmware.self_aspace, range) };
        return None;
    }
    // SAFETY: `span` bytes are mapped read-only from `va` above, and `bytes`
    // lies within them; devmgr reaches them only here.
    let copy = unsafe { copy_mapped(va.saturating_add(bytes.start as u64), len) };
    // SAFETY: the span is this call's own reservation, and no reference into
    // it is live.
    unsafe { crate::unmap_window(firmware.self_aspace, range) };
    let Some(copy) = copy
    else
    {
        std::os::seraph::log!(warn: "firmware table not read: no memory for {} bytes", len);
        return None;
    };
    read(&copy)
}

/// Find which ACPI region's Memory cap covers `phys`.
fn find_region_for(firmware: &Firmware, phys: u64) -> Option<AcpiRegion>
{
    firmware
        .acpi_regions
        .iter()
        .find(|r| phys.checked_sub(r.base).is_some_and(|off| off < r.size))
        .copied()
}

/// Map the `len` bytes at physical address `phys` (clamped to the end of the
/// ACPI region that holds them) and run `read` on them. Returns `None` if no
/// region covers `phys`, the mapping fails, or `read` does.
fn with_acpi_bytes<R>(
    firmware: &Firmware,
    phys: u64,
    len: u64,
    read: impl FnOnce(&[u8]) -> Option<R>,
) -> Option<R>
{
    let region = find_region_for(firmware, phys)?;
    let w = firmware::acpi::table_window(region.base, region.size, phys, len, PAGE_SIZE)?;
    let bytes = w.offset..w.offset.checked_add(w.len)?;
    with_mapped(
        firmware,
        region.slot,
        w.first_page,
        w.page_count,
        bytes,
        read,
    )
}

/// Map the ACPI table at physical address `tbl_phys`, its whole reported
/// length (clamped to its region's end), and run `read` on its bytes.
/// Returns `None` if no region covers the address, the header is
/// unreadable, the mapping fails, or `read` does.
pub fn with_acpi_table<R>(
    firmware: &Firmware,
    tbl_phys: u64,
    read: impl FnOnce(&[u8]) -> Option<R>,
) -> Option<R>
{
    let header_len = firmware_tables::acpi::SDT_HDR_LEN as u64;
    let len = with_acpi_bytes(
        firmware,
        tbl_phys,
        header_len,
        firmware_tables::acpi::sdt_length,
    )?;
    with_acpi_bytes(firmware, tbl_phys, u64::from(len), read)
}

/// Read the 4-byte signature of the ACPI table at physical address
/// `tbl_phys`. Returns `None` if no region covers the address or the
/// header is unreadable. devmgr reads only the header signature here —
/// never a table body.
fn read_table_sig(firmware: &Firmware, tbl_phys: u64) -> Option<[u8; 4]>
{
    with_acpi_bytes(firmware, tbl_phys, 4, |table| {
        (table.len() >= 4).then(|| firmware_tables::acpi::sdt_signature(table))
    })
}

/// What the delivered RSDP gives for the XSDT ([`read_rsdp`]).
enum RsdpXsdt
{
    /// The XSDT's physical address.
    At(u64),
    /// No RSDP was delivered, or the RSDP names no XSDT: its signature is
    /// wrong, it is before ACPI 2.0, or its XSDT address is zero.
    Absent,
    /// The RSDP straddles the end of its page, or its page cannot be mapped.
    Unreadable,
}

/// Map the RSDP page and read the XSDT physical address out of it.
///
/// Shared by ECAM discovery and the `QUERY_ACPI_TABLE` broker so the RSDP →
/// XSDT step exists exactly once. Returns `None` when no RSDP was delivered,
/// it straddles the end of its page, or the table is pre-ACPI-2.0.
fn read_xsdt_phys(firmware: &Firmware) -> Option<u64>
{
    match read_rsdp(firmware)
    {
        RsdpXsdt::At(xsdt_phys) => Some(xsdt_phys),
        RsdpXsdt::Absent | RsdpXsdt::Unreadable => None,
    }
}

/// Map the RSDP page and read what it gives for the XSDT, a page that cannot
/// be read told apart from an RSDP that names no XSDT.
fn read_rsdp(firmware: &Firmware) -> RsdpXsdt
{
    if firmware.rsdp_memory_cap == 0
    {
        return RsdpXsdt::Absent;
    }
    // `rsdp_page_base` carries the exact RSDP physical address (see
    // init-protocol v5 docs); the backing Memory cap covers that one page,
    // so an RSDP straddling the page end is unreadable.
    let Ok(rsdp_page_offset) = usize::try_from(firmware.rsdp_page_base & (PAGE_SIZE - 1))
    else
    {
        return RsdpXsdt::Unreadable;
    };
    let Ok(page_bytes) = usize::try_from(PAGE_SIZE)
    else
    {
        return RsdpXsdt::Unreadable;
    };
    let Some(rsdp_end) = rsdp_page_offset
        .checked_add(firmware_tables::acpi::RSDP_LEN)
        .filter(|end| *end <= page_bytes)
    else
    {
        std::os::seraph::log!(warn: "ACPI unavailable: RSDP straddles its page");
        return RsdpXsdt::Unreadable;
    };
    let rsdp = rsdp_page_offset..rsdp_end;
    let xsdt = with_mapped(firmware, firmware.rsdp_memory_cap, 0, 1, rsdp, |rsdp| {
        Some(firmware_tables::acpi::rsdp_xsdt_phys(rsdp))
    });
    match xsdt
    {
        Some(Some(xsdt_phys)) => RsdpXsdt::At(xsdt_phys),
        Some(None) => RsdpXsdt::Absent,
        None => RsdpXsdt::Unreadable,
    }
}

/// Read the XSDT at `xsdt_phys` and copy its entry pointers out, so each
/// table can be mapped on its own: a table may live in a different ACPI
/// region than the XSDT (e.g. EDK2 on RISC-V virt: many tiny regions).
fn read_xsdt_entries(firmware: &Firmware, xsdt_phys: u64) -> Option<Vec<u64>>
{
    read_xsdt(firmware, xsdt_phys).map(|(entries, _)| entries)
}

/// [`read_xsdt_entries`], and whether the XSDT was read whole
/// (`firmware::acpi::table_whole`): one clamped at its region's end lists
/// only the entries before the clamp.
fn read_xsdt(firmware: &Firmware, xsdt_phys: u64) -> Option<(Vec<u64>, bool)>
{
    with_acpi_table(firmware, xsdt_phys, |xsdt| {
        let mut entries = Vec::new();
        if entries.try_reserve(xsdt.len() / 8).is_err()
        {
            std::os::seraph::log!(warn: "ACPI unavailable: no memory for the XSDT entry list");
            return None;
        }
        entries.extend(firmware_tables::acpi::iter_xsdt_entries(xsdt));
        Some((entries, firmware::acpi::table_whole(xsdt)))
    })
}

/// Locate an ACPI table by 4-byte `sig` via an XSDT walk. Returns the
/// table's physical address. Reuses the same RSDP/XSDT directory read as
/// ECAM discovery, so there is one XSDT walk in the whole system.
pub fn locate_table_by_sig(firmware: &Firmware, sig: [u8; 4]) -> Option<u64>
{
    locate_nth_table_by_sig(firmware, sig, 0)
}

/// Locate the `index`th ACPI table (from 0) the XSDT lists with signature
/// `sig`, in XSDT order. Returns the table's physical address.
fn locate_nth_table_by_sig(firmware: &Firmware, sig: [u8; 4], index: usize) -> Option<u64>
{
    let xsdt_phys = read_xsdt_phys(firmware)?;
    let entries = read_xsdt_entries(firmware, xsdt_phys)?;
    entries
        .into_iter()
        .filter(|&tbl_phys| read_table_sig(firmware, tbl_phys) == Some(sig))
        .nth(index)
}

/// Where the XSDT lists the first ACPI table with signature `sig`, a failed
/// read told apart from an absent table (`firmware::acpi::first_listed`), by
/// the rule the bootloader walks the XSDT by (`Acpi::new` in
/// `core/boot/src/tables.rs`). `Absent` when no RSDP was delivered, the RSDP
/// names no XSDT, the table it names is not an XSDT
/// (`firmware::acpi::names_xsdt`), or every entry was read and none has
/// `sig`. `Unreadable` when the RSDP, the XSDT, or the header of an entry
/// before the table cannot be read, or the XSDT is read short of the length it
/// states.
#[cfg_attr(
    target_arch = "x86_64",
    expect(
        dead_code,
        reason = "only the riscv64 INTx route source asks whether the MADT can be read, to know \
                  which rule numbered the APLIC domains; x86-64 has no such choice"
    )
)]
pub fn lookup_table_by_sig(firmware: &Firmware, sig: [u8; 4]) -> firmware::acpi::Listed<u64>
{
    let xsdt_phys = match read_rsdp(firmware)
    {
        RsdpXsdt::At(xsdt_phys) => xsdt_phys,
        RsdpXsdt::Absent => return firmware::acpi::Listed::Absent,
        RsdpXsdt::Unreadable => return firmware::acpi::Listed::Unreadable,
    };
    let header_len = firmware_tables::acpi::SDT_HDR_LEN as u64;
    match with_acpi_bytes(firmware, xsdt_phys, header_len, firmware::acpi::names_xsdt)
    {
        Some(true) =>
        {}
        Some(false) => return firmware::acpi::Listed::Absent,
        None => return firmware::acpi::Listed::Unreadable,
    }
    let Some((entries, true)) = read_xsdt(firmware, xsdt_phys)
    else
    {
        return firmware::acpi::Listed::Unreadable;
    };
    firmware::acpi::first_listed(
        entries
            .into_iter()
            .map(|tbl_phys| (tbl_phys, read_table_sig(firmware, tbl_phys))),
        sig,
    )
}

/// Whether one of the ACPI regions devmgr holds covers `phys`.
pub fn acpi_region_holds(firmware: &Firmware, phys: u64) -> bool
{
    find_region_for(firmware, phys).is_some()
}

/// The ACPI tables the platform enumerators read
/// (docs/driver-binding.md § Device Records).
#[derive(Default)]
pub struct PlatformTables
{
    /// The XSDT's OEM table ID, which chooses the platform description
    /// table.
    pub oem_table_id: Option<[u8; 8]>,
    /// The physical address of the DSDT, then of every SSDT, in XSDT order.
    pub definition_blocks: Vec<u64>,
    /// The physical address of the SPCR.
    pub spcr: Option<u64>,
}

/// Walk the XSDT once for the tables the platform enumerators read: its OEM
/// table ID, the DSDT the FADT names, every SSDT, and the SPCR. Empty when no
/// RSDP was delivered or the XSDT cannot be read; a table whose header cannot
/// be read is skipped.
pub fn platform_tables(firmware: &Firmware) -> PlatformTables
{
    let mut out = PlatformTables::default();
    let Some(xsdt_phys) = read_xsdt_phys(firmware)
    else
    {
        return out;
    };
    out.oem_table_id = with_acpi_bytes(
        firmware,
        xsdt_phys,
        firmware_tables::acpi::SDT_HDR_LEN as u64,
        firmware_tables::acpi::sdt_oem_table_id,
    );
    let Some(entries) = read_xsdt_entries(firmware, xsdt_phys)
    else
    {
        return out;
    };
    let mut ssdts = Vec::new();
    for tbl_phys in entries
    {
        match read_table_sig(firmware, tbl_phys).as_ref()
        {
            Some(b"FACP") =>
            {
                if let Some(dsdt) =
                    with_acpi_table(firmware, tbl_phys, firmware::acpi::fadt_dsdt_phys)
                    && out.definition_blocks.try_reserve(1).is_ok()
                {
                    out.definition_blocks.insert(0, dsdt);
                }
            }
            Some(b"SSDT") =>
            {
                if ssdts.try_reserve(1).is_ok()
                {
                    ssdts.push(tbl_phys);
                }
            }
            Some(b"SPCR") => out.spcr = out.spcr.or(Some(tbl_phys)),
            _ =>
            {}
        }
    }
    if out.definition_blocks.try_reserve(ssdts.len()).is_ok()
    {
        out.definition_blocks.extend(ssdts);
    }
    out
}

/// Resolve an ACPI-table request to `(region, table_phys)`, per the
/// `QUERY_ACPI_TABLE` contract: a zero `sig_word` looks `phys` up directly
/// (e.g. the DSDT, whose address the caller read from the FADT); `DSDT`
/// names the DSDT the FADT points to, at `index` 0 alone; any other
/// `sig_word` is a 4-byte signature whose `index`th table is found via the
/// XSDT. Returns `None` when both are zero, `sig_word` has bits above its
/// low 32, or the table is not found.
pub fn locate_acpi_table(
    firmware: &Firmware,
    sig_word: u64,
    phys: u64,
    index: u64,
) -> Option<(AcpiRegion, u64)>
{
    let table_phys = if sig_word == 0
    {
        if phys == 0
        {
            return None;
        }
        phys
    }
    else
    {
        let sig = u32::try_from(sig_word).ok()?.to_le_bytes();
        let index = usize::try_from(index).ok()?;
        if sig == *b"DSDT"
        {
            if index != 0
            {
                return None;
            }
            let fadt = locate_table_by_sig(firmware, *b"FACP")?;
            with_acpi_table(firmware, fadt, firmware::acpi::fadt_dsdt_phys)?
        }
        else
        {
            locate_nth_table_by_sig(firmware, sig, index)?
        }
    };
    let region = find_region_for(firmware, table_phys)?;
    Some((region, table_phys))
}

// ── ECAM discovery ──────────────────────────────────────────────────────────

/// Every PCI ECAM window the firmware describes: those of every MCFG entry
/// when an RSDP is present and yields any, else those of every DTB
/// `pci-host-ecam-generic` node, else the arch platform default. Empty when
/// none of them yields a window.
pub fn discover_ecams(firmware: &Firmware) -> Vec<EcamLocation>
{
    if firmware.rsdp_memory_cap != 0
    {
        let found = discover_ecams_acpi(firmware);
        if !found.is_empty()
        {
            return found;
        }
    }
    let found = discover_ecams_dtb(firmware);
    if !found.is_empty()
    {
        return found;
    }
    arch::current::platform_default_ecam().into_iter().collect()
}

/// The ECAM windows of every entry of every MCFG table the XSDT lists.
fn discover_ecams_acpi(firmware: &Firmware) -> Vec<EcamLocation>
{
    let mut found = Vec::new();
    let Some(entries) = read_xsdt_phys(firmware).and_then(|x| read_xsdt_entries(firmware, x))
    else
    {
        return found;
    };
    for tbl_phys in entries
    {
        if read_table_sig(firmware, tbl_phys) != Some(*b"MCFG")
        {
            continue;
        }
        let read = with_acpi_table(firmware, tbl_phys, |mcfg| {
            for loc in firmware_tables::acpi::mcfg_ecams(mcfg)
            {
                if found.try_reserve(1).is_err()
                {
                    std::os::seraph::log!(
                        warn: "ECAM segment {} not scanned, no memory to record it from the MCFG",
                        loc.segment
                    );
                    continue;
                }
                found.push(loc);
            }
            Some(())
        });
        if read.is_none()
        {
            std::os::seraph::log!(warn: "MCFG at {:#x} unreadable", tbl_phys);
        }
    }
    found
}

/// Map the Device Tree blob whole, the DTB Memory cap's page-rounded
/// `dtb_size` from its page `dtb_page_base`, and run `read` on it. `None`
/// when no blob was delivered, it cannot be mapped or its header is refused,
/// and otherwise what `read` returns.
pub fn with_dtb<R>(
    firmware: &Firmware,
    read: impl FnOnce(&firmware_tables::fdt::Fdt<'_>) -> Option<R>,
) -> Option<R>
{
    if firmware.dtb_memory_cap == 0
    {
        return None;
    }
    let pages = firmware.dtb_size.div_ceil(PAGE_SIZE).max(1);
    let in_page_off = usize::try_from(firmware.dtb_page_base & (PAGE_SIZE - 1)).ok()?;
    let end = usize::try_from(pages.checked_mul(PAGE_SIZE)?).ok()?;
    let blob = in_page_off..end;
    with_mapped(firmware, firmware.dtb_memory_cap, 0, pages, blob, |blob| {
        read(&firmware_tables::fdt::Fdt::new(blob)?)
    })
}

/// The ECAM windows of every DTB `pci-host-ecam-generic` node.
fn discover_ecams_dtb(firmware: &Firmware) -> Vec<EcamLocation>
{
    let found = with_dtb(firmware, |fdt| {
        let found = fdt.find_pci_ecams().ok();
        if found.is_none()
        {
            std::os::seraph::log!(warn: "DTB ECAM windows not scanned, no memory for their list");
        }
        found
    });
    found.unwrap_or_default()
}
