// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/acpi.rs

//! What devmgr makes of the ACPI tables: the GSI of the FADT's SCI, and the
//! MADT's Interrupt Source Overrides, I/O APICs and interrupt-controller
//! windows. The tables' formats (the RSDP, the SDT header, the XSDT, the MCFG
//! and the MADT's structures) are [`firmware_tables::acpi`]'s, and the FADT's
//! fields [`firmware_tables::fadt`]'s.
//!
//! Operates on byte-slice views of ACPI tables — the caller is responsible
//! for mapping the tables into its address space first, and
//! [`table_window`] computes which pages of a region hold one. No alloc.
//! devmgr derives per-device GSIs from the PCI config IRQ line (x86-64) or
//! PCI `INTx` swizzling (RISC-V); the MADT's overrides give each line's
//! trigger and polarity ([`line_mode`]), the `SYS_IRQ_REGISTER` mode word
//! (services/devmgr/docs/pci-enumeration.md).

use syscall_abi::{IRQ_MODE_ACTIVE_LOW, IRQ_MODE_LEVEL};

use firmware_tables::acpi::{
    MADT_ENTRIES_OFF, SDT_HDR_LEN, madt_end, madt_structure, madt_structures,
};
use firmware_tables::bytes::{read_u8, read_u16, read_u32, read_u64};

// ── Layout constants ──────────────────────────────────────────────────

/// MADT structure type of an I/O APIC (section 5.2.12.3).
const MADT_TYPE_IO_APIC: u8 = 1;
/// Length of an I/O APIC structure: type, length, I/O APIC ID, reserved (u8
/// each), address (u32), GSI base (u32).
const MADT_IO_APIC_LEN: usize = 12;
/// MADT structure type of a Local APIC Address Override (section 5.2.12.8):
/// the local APIC's 64-bit address at offset 4, in place of the header's.
const MADT_TYPE_LAPIC_OVERRIDE: u8 = 5;
/// Length of a Local APIC Address Override.
const MADT_LAPIC_OVERRIDE_LEN: usize = 12;
/// MADT structure type of a RISC-V hart's interrupt controller (RINTC,
/// section 5.2.12.20): flags (u32, bit 0 enabled) at offset 4, its IMSIC
/// interrupt file's address (u64) at 24 and size (u32) at 32.
const MADT_TYPE_RINTC: u8 = 0x18;
/// MADT structure type of a RISC-V APLIC (section 5.2.12.22): its address
/// (u64) at offset 24 and size (u32) at 32.
const MADT_TYPE_APLIC: u8 = 0x1A;
/// Length of a RINTC or APLIC structure that carries its address and size.
const MADT_RISCV_WINDOW_LEN: usize = 36;
/// The bytes devmgr takes a local APIC or I/O APIC register window to span.
const APIC_WINDOW_BYTES: u64 = 0x1000;
/// MADT structure type of an Interrupt Source Override (section 5.2.12.5).
const MADT_TYPE_SOURCE_OVERRIDE: u8 = 2;
/// Length of an Interrupt Source Override: type, length, bus, source (u8
/// each), GSI (u32), MPS INTI flags (u16).
const MADT_SOURCE_OVERRIDE_LEN: usize = 10;

/// The GSI the SCI wired to `SCI_INT` `sci_int` is delivered on: the GSI of
/// the first override in `overrides` whose source is `sci_int`, else
/// `sci_int` itself, as an ISA IRQ no override names is identity-mapped
/// (ACPI 6.5 § 5.2.12.5). The line's mode is its GSI's
/// ([`line_mode`]): an override's trigger and polarity, else level and
/// active-low, which is also the SCI's own default (ACPI 6.5 § 5.2.9, a
/// sharable, level, active-low interrupt).
#[must_use]
pub fn sci_gsi(overrides: impl IntoIterator<Item = SourceOverride>, sci_int: u16) -> u32
{
    overrides
        .into_iter()
        .find(|o| u16::from(o.source) == sci_int)
        .map_or(u32::from(sci_int), |o| o.gsi)
}

// ── MCFG → ECAM ────────────────────────────────────────────────────────

// ── MADT → interrupt source overrides ──────────────────────────────────

/// One MADT Interrupt Source Override (ACPI 6.x section 5.2.12.5): ISA IRQ
/// `source` is delivered on `gsi`, with the trigger and polarity its MPS INTI
/// `flags` give.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceOverride
{
    pub source: u8,
    pub gsi: u32,
    pub flags: u16,
}

/// The Interrupt Source Override of the MADT structure of type `kind` and
/// length `len` at `at`; `None` for a structure of another type or one
/// shorter than an override's 10 bytes.
pub(crate) fn madt_source_override(
    madt_bytes: &[u8],
    kind: u8,
    at: usize,
    len: usize,
) -> Option<SourceOverride>
{
    (kind == MADT_TYPE_SOURCE_OVERRIDE && len >= MADT_SOURCE_OVERRIDE_LEN).then(|| SourceOverride {
        source: read_u8(madt_bytes, at.saturating_add(3)),
        gsi: read_u32(madt_bytes, at.saturating_add(4)),
        flags: read_u16(madt_bytes, at.saturating_add(8)),
    })
}

/// The I/O APIC of the MADT structure of type `kind` and length `len` at
/// `at`; `None` for a structure of another type or one shorter than an I/O
/// APIC's 12 bytes.
pub(crate) fn madt_io_apic(madt_bytes: &[u8], kind: u8, at: usize, len: usize) -> Option<IoApic>
{
    (kind == MADT_TYPE_IO_APIC && len >= MADT_IO_APIC_LEN).then(|| IoApic {
        id: read_u8(madt_bytes, at.saturating_add(2)),
        gsi_base: read_u32(madt_bytes, at.saturating_add(8)),
    })
}

/// The register window, `(base, length)`, of the interrupt controller the
/// MADT structure of type `kind` and length `len` at `at` describes, as
/// [`madt_interrupt_controllers`] lists them; `None` for a structure that
/// describes none, or a window of a zero base or length.
pub(crate) fn madt_controller_window(
    madt_bytes: &[u8],
    kind: u8,
    at: usize,
    len: usize,
) -> Option<(u64, u64)>
{
    let field = |off: usize| at.saturating_add(off);
    match kind
    {
        MADT_TYPE_IO_APIC if len >= MADT_IO_APIC_LEN =>
        {
            Some((u64::from(read_u32(madt_bytes, field(4))), APIC_WINDOW_BYTES))
        }
        MADT_TYPE_LAPIC_OVERRIDE if len >= MADT_LAPIC_OVERRIDE_LEN =>
        {
            Some((read_u64(madt_bytes, field(4)), APIC_WINDOW_BYTES))
        }
        MADT_TYPE_RINTC
            if len >= MADT_RISCV_WINDOW_LEN && read_u32(madt_bytes, field(4)) & 1 != 0 =>
        {
            Some((
                read_u64(madt_bytes, field(24)),
                u64::from(read_u32(madt_bytes, field(32))),
            ))
        }
        MADT_TYPE_APLIC if len >= MADT_RISCV_WINDOW_LEN => Some((
            read_u64(madt_bytes, field(24)),
            u64::from(read_u32(madt_bytes, field(32))),
        )),
        _ => None,
    }
    .filter(|&(base, length)| base != 0 && length != 0)
}

/// The local APIC's register window the MADT header gives, `(address,
/// length)`; `None` for a zero address.
pub(crate) fn madt_header_window(madt_bytes: &[u8]) -> Option<(u64, u64)>
{
    let address = u64::from(read_u32(madt_bytes, SDT_HDR_LEN));
    (address != 0).then_some((address, APIC_WINDOW_BYTES))
}

/// Iterate the MADT's Interrupt Source Overrides.
///
/// Returns `None` for a table that is not a MADT, and ends at a malformed
/// structure, as `madt_structures` does. A source override shorter than its
/// 10 bytes is skipped.
#[must_use]
pub fn madt_source_overrides(madt_bytes: &[u8])
-> Option<impl Iterator<Item = SourceOverride> + '_>
{
    Some(
        madt_structures(madt_bytes)?
            .filter_map(|(kind, at, len)| madt_source_override(madt_bytes, kind, at, len)),
    )
}

/// One MADT I/O APIC structure (ACPI 6.x section 5.2.12.3): the I/O APIC
/// with ID `id` delivers the GSIs from `gsi_base` on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoApic
{
    pub id: u8,
    pub gsi_base: u32,
}

/// Iterate the MADT's I/O APICs.
///
/// Returns `None` for a table that is not a MADT, and ends at a malformed
/// structure, as `madt_structures` does. An I/O APIC structure shorter than
/// its 12 bytes is skipped.
#[must_use]
pub fn madt_io_apics(madt_bytes: &[u8]) -> Option<impl Iterator<Item = IoApic> + '_>
{
    Some(
        madt_structures(madt_bytes)?
            .filter_map(|(kind, at, len)| madt_io_apic(madt_bytes, kind, at, len)),
    )
}

/// The register windows, `(base, length)`, of the interrupt controllers the
/// MADT describes, which the kernel programs: the local APIC (the header's
/// address, and an override's), each I/O APIC, each enabled hart's IMSIC
/// interrupt file, and each APLIC. Zero addresses and lengths are left out.
///
/// Returns `None` for a table that is not a MADT, and ends at a malformed
/// structure, as `madt_structures` does.
#[must_use]
pub fn madt_interrupt_controllers(
    madt_bytes: &[u8],
) -> Option<impl Iterator<Item = (u64, u64)> + '_>
{
    let windows = madt_structures(madt_bytes)?
        .filter_map(|(kind, at, len)| madt_controller_window(madt_bytes, kind, at, len));
    Some(madt_header_window(madt_bytes).into_iter().chain(windows))
}

/// Whether the MADT structure of type `kind` and length `len` at `at` is an
/// APLIC structure (ACPI 6.5 § 5.2.12.21) the bootloader hands the kernel as
/// a domain: at least its 36 bytes, with a non-zero base.
pub(crate) fn madt_aplic(madt_bytes: &[u8], kind: u8, at: usize, len: usize) -> bool
{
    kind == MADT_TYPE_APLIC
        && len >= MADT_RISCV_WINDOW_LEN
        && read_u64(madt_bytes, at.saturating_add(24)) != 0
}

/// Whether the MADT names an APLIC the bootloader hands the kernel
/// ([`madt_aplic`]). The riscv64 interrupt ids are then the MADT's, each
/// domain's first id its structure's Global System Interrupt Base, and a line
/// the Device Tree names has no id by the Device Tree's rule
/// (`abi/boot-protocol/README.md` § riscv64 Interrupt Ids).
///
/// `false` for a table that is not a MADT; the walk ends at a malformed
/// structure, as `madt_structures` does.
#[must_use]
pub fn madt_names_aplic(madt_bytes: &[u8]) -> bool
{
    madt_structures(madt_bytes).is_some_and(|mut structures| {
        structures.any(|(kind, at, len)| madt_aplic(madt_bytes, kind, at, len))
    })
}

/// Whether `header`, the bytes at the address an RSDP gives for its XSDT,
/// begin a table the bootloader walks as the XSDT (`Acpi::new` in
/// `core/boot/src/tables.rs`): signed `XSDT`, with a length that covers its
/// header. `None` for fewer bytes than a header, which do not tell.
#[must_use]
pub fn names_xsdt(header: &[u8]) -> Option<bool>
{
    (header.len() >= firmware_tables::acpi::SDT_HDR_LEN).then(|| {
        firmware_tables::acpi::sdt_signature(header) == *b"XSDT"
            && firmware_tables::acpi::sdt_length(header).is_some()
    })
}

/// Whether `table`, the bytes read of an ACPI table, hold the whole length its
/// header states. A read clamped at the end of its region ([`table_window`])
/// gives fewer, which a reader that must not take a cut table for a whole one
/// checks with this. `false` for bytes with no readable header.
#[must_use]
pub fn table_whole(table: &[u8]) -> bool
{
    firmware_tables::acpi::sdt_length(table)
        .is_some_and(|len| usize::try_from(len).is_ok_and(|len| table.len() >= len))
}

/// Where the XSDT lists the first table of a signature ([`first_listed`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Listed<T>
{
    /// The table, at the entry the XSDT lists it in.
    At(T),
    /// The XSDT lists no such table.
    Absent,
    /// An entry whose header cannot be read comes before any such table, so
    /// it may be the table.
    Unreadable,
}

/// The first XSDT entry whose signature is `sig`, from `entries` in XSDT
/// order, each its table and its signature (`None` for a header that cannot
/// be read). A reader that must not take a failed read for an absent table
/// gets [`Listed::Unreadable`] there; `entries` is read no further than the
/// first match.
pub fn first_listed<T>(
    entries: impl IntoIterator<Item = (T, Option<[u8; 4]>)>,
    sig: [u8; 4],
) -> Listed<T>
{
    for (table, signature) in entries
    {
        match signature
        {
            Some(s) if s == sig => return Listed::At(table),
            Some(_) =>
            {}
            None => return Listed::Unreadable,
        }
    }
    Listed::Absent
}

/// The I/O APIC of `io_apics` that delivers `gsi`: the one with the highest
/// GSI base at or below it, since each I/O APIC delivers a contiguous run of
/// GSIs from its base, and the runs do not overlap. `None` when every base
/// lies above `gsi`.
#[must_use]
pub fn io_apic_for(io_apics: impl IntoIterator<Item = IoApic>, gsi: u32) -> Option<IoApic>
{
    io_apics
        .into_iter()
        .filter(|a| a.gsi_base <= gsi)
        .max_by_key(|a| a.gsi_base)
}

/// Whether the MADT's structures run, each of length 2 or more, exactly to the
/// table's end (its reported length bounded by the slice), so
/// [`madt_source_overrides`] read every override the table holds. `false` too
/// for a table that is not a MADT.
#[must_use]
pub fn madt_well_formed(madt_bytes: &[u8]) -> bool
{
    let Some(end) = madt_end(madt_bytes)
    else
    {
        return false;
    };
    let mut off = MADT_ENTRIES_OFF;
    while let Some((_, len)) = madt_structure(madt_bytes, off, end)
    {
        off = off.saturating_add(len);
    }
    off == end
}

/// The `SYS_IRQ_REGISTER` mode of a PCI `INTx` line: level-triggered,
/// active-low, the PCI default, which a line no override names takes.
pub const PCI_INTX_MODE: u64 = IRQ_MODE_LEVEL | IRQ_MODE_ACTIVE_LOW;

/// The `SYS_IRQ_REGISTER` mode of PCI `INTx` line `gsi`: the trigger and
/// polarity of the first override in `overrides` that names it, field by
/// field, with [`PCI_INTX_MODE`]'s for a field the override leaves
/// "conforms to bus" (0) or reserved (2), and [`PCI_INTX_MODE`] when no
/// override names it.
///
/// MPS INTI flags: bits 1:0 are the polarity (1 active-high, 3 active-low),
/// bits 3:2 the trigger mode (1 edge, 3 level).
#[must_use]
pub fn line_mode(overrides: impl IntoIterator<Item = SourceOverride>, gsi: u32) -> u64
{
    let Some(found) = overrides.into_iter().find(|o| o.gsi == gsi)
    else
    {
        return PCI_INTX_MODE;
    };
    let polarity = match found.flags & 0b11
    {
        1 => 0,
        3 => IRQ_MODE_ACTIVE_LOW,
        _ => PCI_INTX_MODE & IRQ_MODE_ACTIVE_LOW,
    };
    let trigger = match (found.flags >> 2) & 0b11
    {
        1 => 0,
        3 => IRQ_MODE_LEVEL,
        _ => PCI_INTX_MODE & IRQ_MODE_LEVEL,
    };
    polarity | trigger
}

/// The GSI and `SYS_IRQ_REGISTER` mode of ISA IRQ `irq`, whose device
/// describes it with mode `described` (an ACPI IRQ descriptor's trigger and
/// polarity, edge and active-high when it gives none): the GSI of the first
/// override in `overrides` whose source is `irq`, with that override's trigger
/// and polarity, field by field, `described`'s for a field it leaves
/// "conforms to bus" (0) or reserved (2); `irq` itself and `described` when
/// no override names it (ACPI 6.x section 5.2.12.5).
#[must_use]
pub fn isa_line(
    overrides: impl IntoIterator<Item = SourceOverride>,
    irq: u8,
    described: u64,
) -> (u32, u64)
{
    let Some(found) = overrides.into_iter().find(|o| o.source == irq)
    else
    {
        return (u32::from(irq), described);
    };
    let polarity = match found.flags & 0b11
    {
        1 => 0,
        3 => IRQ_MODE_ACTIVE_LOW,
        _ => described & IRQ_MODE_ACTIVE_LOW,
    };
    let trigger = match (found.flags >> 2) & 0b11
    {
        1 => 0,
        3 => IRQ_MODE_LEVEL,
        _ => described & IRQ_MODE_LEVEL,
    };
    (found.gsi, polarity | trigger)
}

// ── Table mapping window ─────────────────────────────────────────────

/// The page window of a firmware Memory cap that holds one table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TableWindow
{
    /// First page of the window, counted from the start of the region.
    pub first_page: u64,
    /// Pages the window spans.
    pub page_count: u64,
    /// Byte offset of the table's start inside the window.
    pub offset: usize,
    /// Bytes of the table the window holds: its length, clamped to the
    /// region's end.
    pub len: usize,
}

/// The pages of a region `[region_base, region_base + region_size)` that
/// hold the `len` bytes of a table at physical address `table_phys`, so a
/// caller maps the table at its own offset instead of the region from its
/// base. The table is clamped to the region's end.
///
/// Returns `None` when `len` or `page_size` is zero, the table does not
/// start inside the region, or the window does not fit a `usize`.
#[must_use]
pub fn table_window(
    region_base: u64,
    region_size: u64,
    table_phys: u64,
    len: u64,
    page_size: u64,
) -> Option<TableWindow>
{
    if len == 0 || page_size == 0
    {
        return None;
    }
    let off = table_phys.checked_sub(region_base)?;
    if off >= region_size
    {
        return None;
    }
    let held = len.min(region_size.saturating_sub(off));
    let first_page = off.checked_div(page_size)?;
    let in_window = off.checked_rem(page_size)?;
    let page_count = in_window.checked_add(held)?.div_ceil(page_size);
    Some(TableWindow {
        first_page,
        page_count,
        offset: usize::try_from(in_window).ok()?,
        len: usize::try_from(held).ok()?,
    })
}

#[cfg(test)]
mod tests
{
    use firmware_tables::acpi::SDT_OFF_LENGTH;

    use super::*;

    /// An SDT of `len` reported bytes with `sig`, backed by `len` bytes.
    fn sdt(sig: [u8; 4], len: u32) -> Vec<u8>
    {
        let mut b = vec![0u8; len as usize];
        b[..4].copy_from_slice(&sig);
        b[SDT_OFF_LENGTH..SDT_OFF_LENGTH + 4].copy_from_slice(&len.to_le_bytes());
        b
    }

    #[test]
    fn table_deep_in_a_region_maps_a_window_at_its_own_offset()
    {
        // A 64-byte table 2 MiB + 0x10 into a 4 MiB region.
        let w = table_window(0x1000_0000, 4 << 20, 0x1020_0010, 64, 0x1000).unwrap();
        assert_eq!(
            w,
            TableWindow {
                first_page: 0x200,
                page_count: 1,
                offset: 0x10,
                len: 64,
            }
        );
    }

    #[test]
    fn table_straddling_a_page_spans_both_pages()
    {
        let w = table_window(0, 0x10_0000, 0x1FF0, 0x20, 0x1000).unwrap();
        assert_eq!(
            (w.first_page, w.page_count, w.offset, w.len),
            (1, 2, 0xFF0, 0x20)
        );
    }

    #[test]
    fn table_running_past_its_region_is_clamped_to_the_region_end()
    {
        let w = table_window(0x1000, 0x3000, 0x2800, 1 << 30, 0x1000).unwrap();
        assert_eq!(
            (w.first_page, w.page_count, w.offset, w.len),
            (1, 2, 0x800, 0x1800)
        );
    }

    #[test]
    fn table_outside_its_region_or_empty_has_no_window()
    {
        assert!(table_window(0x1000, 0x1000, 0x800, 8, 0x1000).is_none());
        assert!(table_window(0x1000, 0x1000, 0x2000, 8, 0x1000).is_none());
        assert!(table_window(0x1000, 0x1000, 0x1000, 0, 0x1000).is_none());
    }

    /// A MADT holding `structures` (each a type, then its body), with its
    /// reported length covering them all.
    fn madt(structures: &[&[u8]]) -> Vec<u8>
    {
        let body: usize = structures.iter().map(|s| s.len()).sum();
        let len = u32::try_from(MADT_ENTRIES_OFF + body).unwrap();
        let mut b = sdt(*b"APIC", len);
        let mut off = MADT_ENTRIES_OFF;
        for s in structures
        {
            b[off..off + s.len()].copy_from_slice(s);
            off += s.len();
        }
        b
    }

    fn source_override(source: u8, gsi: u32, flags: u16) -> [u8; MADT_SOURCE_OVERRIDE_LEN]
    {
        let mut s = [0u8; MADT_SOURCE_OVERRIDE_LEN];
        s[0] = MADT_TYPE_SOURCE_OVERRIDE;
        s[1] = u8::try_from(MADT_SOURCE_OVERRIDE_LEN).unwrap();
        s[3] = source;
        s[4..8].copy_from_slice(&gsi.to_le_bytes());
        s[8..10].copy_from_slice(&flags.to_le_bytes());
        s
    }

    /// A local APIC structure (type 0, 8 bytes): not an override.
    const LOCAL_APIC: [u8; 8] = [0, 8, 0, 0, 1, 0, 0, 0];

    #[test]
    fn madt_interrupt_controllers_name_every_apic_and_aia_window()
    {
        let mut io_apic = [0u8; MADT_IO_APIC_LEN];
        io_apic[0] = MADT_TYPE_IO_APIC;
        io_apic[1] = 12;
        io_apic[4..8].copy_from_slice(&0xFEC0_0000u32.to_le_bytes());
        let mut over = [0u8; MADT_LAPIC_OVERRIDE_LEN];
        over[0] = MADT_TYPE_LAPIC_OVERRIDE;
        over[1] = 12;
        over[4..12].copy_from_slice(&0x1_FEE0_0000u64.to_le_bytes());
        let riscv = |kind: u8, flags: u32, base: u64, size: u32| {
            let mut s = [0u8; MADT_RISCV_WINDOW_LEN];
            s[0] = kind;
            s[1] = 36;
            s[4..8].copy_from_slice(&flags.to_le_bytes());
            s[24..32].copy_from_slice(&base.to_le_bytes());
            s[32..36].copy_from_slice(&size.to_le_bytes());
            s
        };
        let hart = riscv(MADT_TYPE_RINTC, 1, 0x2800_0000, 0x1000);
        let off = riscv(MADT_TYPE_RINTC, 0, 0x2800_1000, 0x1000);
        let aplic = riscv(MADT_TYPE_APLIC, 0, 0xD00_0000, 0x8000);
        let mut table = madt(&[&LOCAL_APIC, &io_apic, &over, &hart, &off, &aplic]);
        table[SDT_HDR_LEN..SDT_HDR_LEN + 4].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
        let windows: Vec<_> = madt_interrupt_controllers(&table).unwrap().collect();
        assert_eq!(
            windows,
            [
                (0xFEE0_0000, 0x1000),
                (0xFEC0_0000, 0x1000),
                (0x1_FEE0_0000, 0x1000),
                (0x2800_0000, 0x1000),
                (0xD00_0000, 0x8000),
            ]
        );
        assert!(madt_interrupt_controllers(&sdt(*b"FACP", 64)).is_none());
    }

    // Defect caught: a window of a zero base or length handed to the
    // kernel to program.
    #[test]
    fn madt_interrupt_controllers_leave_out_zero_windows()
    {
        let io_apic = [MADT_TYPE_IO_APIC, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let riscv = |base: u64, size: u32| {
            let mut s = [0u8; MADT_RISCV_WINDOW_LEN];
            s[0] = MADT_TYPE_APLIC;
            s[1] = 36;
            s[24..32].copy_from_slice(&base.to_le_bytes());
            s[32..36].copy_from_slice(&size.to_le_bytes());
            s
        };
        let no_size = riscv(0xD00_0000, 0);
        let no_base = riscv(0, 0x8000);
        let table = madt(&[&io_apic, &no_size, &no_base]);
        assert_eq!(madt_header_window(&table), None);
        assert_eq!(madt_interrupt_controllers(&table).unwrap().count(), 0);
        let at = SDT_HDR_LEN + 8;
        assert_eq!(
            madt_controller_window(&table, MADT_TYPE_IO_APIC, at, 12),
            None
        );
    }

    // Defect caught: devmgr taking an XSDT clamped at its region's end for the
    // whole table, and missing an MADT listed past the clamp.
    #[test]
    fn table_whole_only_for_every_byte_the_header_states()
    {
        let xsdt = sdt(*b"XSDT", 52);
        assert!(table_whole(&xsdt));
        assert!(!table_whole(&xsdt[..44]));
        assert!(!table_whole(&xsdt[..20]));
        let mut short = sdt(*b"XSDT", 36);
        short[4..8].copy_from_slice(&20u32.to_le_bytes());
        assert!(!table_whole(&short));
    }

    // Defect caught: devmgr taking an RSDP that names no table the bootloader
    // walks as the XSDT for one it could not read, and giving no PCI line on
    // a machine whose APLIC domains the Device Tree numbered.
    #[test]
    fn names_xsdt_only_for_a_table_the_bootloader_walks()
    {
        assert_eq!(names_xsdt(&sdt(*b"XSDT", 36)), Some(true));
        assert_eq!(names_xsdt(&sdt(*b"XSDT", 52)[..36]), Some(true));
        assert_eq!(names_xsdt(&sdt(*b"RSDT", 36)), Some(false));
        let mut short = sdt(*b"XSDT", 36);
        short[4..8].copy_from_slice(&20u32.to_le_bytes());
        assert_eq!(names_xsdt(&short), Some(false));
        assert_eq!(names_xsdt(&sdt(*b"XSDT", 36)[..20]), None);
    }

    // Defect caught: devmgr taking an XSDT entry it could not read for the
    // absence of the MADT, and numbering a Device Tree's PCI lines by the
    // Device Tree's rule on a machine whose MADT numbered the APLIC domains.
    #[test]
    fn first_listed_takes_no_unread_entry_for_an_absent_table()
    {
        let apic = Some(*b"APIC");
        let facp = Some(*b"FACP");
        assert_eq!(
            first_listed([(1, facp), (2, apic), (3, None)], *b"APIC"),
            Listed::At(2)
        );
        assert_eq!(
            first_listed([(1, facp), (2, facp)], *b"APIC"),
            Listed::Absent
        );
        assert_eq!(first_listed::<u32>([], *b"APIC"), Listed::Absent);
        assert_eq!(
            first_listed([(1, None), (2, apic)], *b"APIC"),
            Listed::Unreadable
        );
        assert_eq!(
            first_listed([(1, facp), (2, None)], *b"APIC"),
            Listed::Unreadable
        );
    }

    // Defect caught: devmgr numbering a Device Tree's PCI lines by the Device
    // Tree's rule on a machine whose MADT numbered the APLIC domains.
    #[test]
    fn madt_names_aplic_only_for_a_domain_the_bootloader_takes()
    {
        let aplic = |base: u64, len: u8| {
            let mut s = [0u8; MADT_RISCV_WINDOW_LEN];
            s[0] = MADT_TYPE_APLIC;
            s[1] = len;
            s[24..32].copy_from_slice(&base.to_le_bytes());
            s
        };
        let io_apic = [MADT_TYPE_IO_APIC, 12, 0, 0, 0, 0, 0xC0, 0xFE, 0, 0, 0, 0];
        assert!(madt_names_aplic(&madt(&[&io_apic, &aplic(0xD00_0000, 36)])));
        assert!(!madt_names_aplic(&madt(&[&io_apic, &aplic(0, 36)])));
        assert!(!madt_names_aplic(&madt(&[&io_apic])));
        // A structure shorter than its 36 bytes is no domain, and a malformed
        // one (a length under 2) ends the walk before a later APLIC.
        assert!(!madt_names_aplic(&madt(&[&aplic(0xD00_0000, 20)[..20]])));
        let malformed = [MADT_TYPE_IO_APIC, 0];
        assert!(!madt_names_aplic(&madt(&[
            &malformed,
            &aplic(0xD00_0000, 36)
        ])));
        assert!(!madt_names_aplic(&sdt(*b"FACP", 64)));
    }

    #[test]
    fn madt_overrides_are_read_past_other_structures()
    {
        let iso0 = source_override(0, 2, 0);
        let override_gsi10 = source_override(10, 10, 0xd);
        let table = madt(&[&LOCAL_APIC, &iso0, &LOCAL_APIC, &override_gsi10]);
        let found: Vec<_> = madt_source_overrides(&table).expect("MADT").collect();
        assert_eq!(
            found,
            vec![
                SourceOverride {
                    source: 0,
                    gsi: 2,
                    flags: 0
                },
                SourceOverride {
                    source: 10,
                    gsi: 10,
                    flags: 0xd
                },
            ]
        );
    }

    /// An I/O APIC structure (type 1, 12 bytes) for `id` at `gsi_base`.
    fn io_apic(id: u8, gsi_base: u32) -> [u8; MADT_IO_APIC_LEN]
    {
        let mut s = [0u8; MADT_IO_APIC_LEN];
        s[0] = MADT_TYPE_IO_APIC;
        s[1] = u8::try_from(MADT_IO_APIC_LEN).unwrap();
        s[2] = id;
        s[4..8].copy_from_slice(&0xfec0_0000u32.to_le_bytes());
        s[8..12].copy_from_slice(&gsi_base.to_le_bytes());
        s
    }

    #[test]
    fn madt_io_apics_are_read_past_other_structures_and_a_short_one_skipped()
    {
        let short = [MADT_TYPE_IO_APIC, 8, 9, 0, 0, 0, 0, 0];
        let iso = source_override(0, 2, 0);
        let table = madt(&[&LOCAL_APIC, &io_apic(0, 0), &iso, &short, &io_apic(2, 24)]);
        let found: Vec<_> = madt_io_apics(&table).expect("MADT").collect();
        assert_eq!(
            found,
            [
                IoApic { id: 0, gsi_base: 0 },
                IoApic {
                    id: 2,
                    gsi_base: 24
                }
            ]
        );
        assert!(madt_io_apics(&sdt(*b"FACP", 64)).is_none());
    }

    #[test]
    fn a_gsi_belongs_to_the_io_apic_with_the_highest_base_at_or_below_it()
    {
        let apics = [
            IoApic {
                id: 2,
                gsi_base: 24,
            },
            IoApic { id: 0, gsi_base: 0 },
        ];
        assert_eq!(io_apic_for(apics, 0).map(|a| a.id), Some(0));
        assert_eq!(io_apic_for(apics, 23).map(|a| a.id), Some(0));
        assert_eq!(io_apic_for(apics, 24).map(|a| a.id), Some(2));
        assert_eq!(io_apic_for(apics, 100).map(|a| a.id), Some(2));
        let high = [IoApic {
            id: 1,
            gsi_base: 16,
        }];
        assert_eq!(io_apic_for(high, 4), None);
    }

    #[test]
    fn a_table_that_is_not_a_madt_is_refused()
    {
        assert!(madt_source_overrides(&sdt(*b"FACP", 64)).is_none());
        // Reported length short of the first structure.
        assert!(madt_source_overrides(&sdt(*b"APIC", 40)).is_none());
        assert!(madt_source_overrides(&[]).is_none());
    }

    #[test]
    fn a_malformed_structure_ends_the_walk_after_the_overrides_before_it()
    {
        let iso = source_override(9, 9, 0xd);
        // A zero-length structure, then an override the walk must not reach.
        let table = madt(&[&iso, &[2, 0], &source_override(11, 11, 0xd)]);
        let found: Vec<_> = madt_source_overrides(&table).expect("MADT").collect();
        assert_eq!(
            found,
            vec![SourceOverride {
                source: 9,
                gsi: 9,
                flags: 0xd
            }]
        );
        // A structure running past the reported length.
        let mut table = madt(&[&iso, &LOCAL_APIC]);
        let last = table.len() - LOCAL_APIC.len();
        table[last + 1] = 200;
        assert_eq!(madt_source_overrides(&table).expect("MADT").count(), 1);
    }

    #[test]
    fn a_source_override_shorter_than_its_ten_bytes_is_skipped()
    {
        let short = [MADT_TYPE_SOURCE_OVERRIDE, 8, 0, 9, 9, 0, 0, 0];
        let table = madt(&[&short, &source_override(10, 10, 0xd)]);
        let found: Vec<_> = madt_source_overrides(&table).expect("MADT").collect();
        assert_eq!(
            found,
            vec![SourceOverride {
                source: 10,
                gsi: 10,
                flags: 0xd
            }]
        );
    }

    #[test]
    fn a_walk_that_reaches_the_tables_end_is_well_formed()
    {
        assert!(madt_well_formed(&madt(&[
            &LOCAL_APIC,
            &source_override(10, 10, 0xd)
        ])));
        assert!(madt_well_formed(&madt(&[])));
    }

    #[test]
    fn a_walk_cut_short_is_not_well_formed()
    {
        let iso = source_override(9, 9, 0xd);
        assert!(!madt_well_formed(&madt(&[&iso, &[2, 0]])));
        let mut table = madt(&[&iso, &LOCAL_APIC]);
        let last = table.len() - LOCAL_APIC.len();
        table[last + 1] = 200;
        assert!(!madt_well_formed(&table));
    }

    #[test]
    fn a_single_trailing_byte_is_not_well_formed_and_ends_both_walks()
    {
        let table = madt(&[&source_override(10, 10, 0xd), &[0]]);
        assert!(!madt_well_formed(&table));
        assert_eq!(madt_source_overrides(&table).expect("MADT").count(), 1);
    }

    #[test]
    fn a_header_short_of_the_first_structure_or_another_table_is_not_well_formed()
    {
        assert!(!madt_well_formed(&sdt(*b"APIC", 40)));
        assert!(!madt_well_formed(&sdt(*b"FACP", 64)));
        assert!(!madt_well_formed(&[]));
    }

    #[test]
    fn a_line_no_override_names_takes_the_pci_default()
    {
        assert_eq!(
            line_mode(
                [SourceOverride {
                    source: 10,
                    gsi: 10,
                    flags: 0xd
                }],
                16
            ),
            PCI_INTX_MODE
        );
        assert_eq!(line_mode([], 11), IRQ_MODE_LEVEL | IRQ_MODE_ACTIVE_LOW);
    }

    #[test]
    fn an_override_gives_the_lines_trigger_and_polarity()
    {
        // QEMU's PCI lines: level, active-high (flags 0xd).
        let iso = |flags| {
            [SourceOverride {
                source: 10,
                gsi: 10,
                flags,
            }]
        };
        assert_eq!(line_mode(iso(0xd), 10), IRQ_MODE_LEVEL);
        // Edge, active-high.
        assert_eq!(line_mode(iso(0b0101), 10), 0);
        // Level, active-low.
        assert_eq!(
            line_mode(iso(0b1111), 10),
            IRQ_MODE_LEVEL | IRQ_MODE_ACTIVE_LOW
        );
        // Edge, active-low.
        assert_eq!(line_mode(iso(0b0111), 10), IRQ_MODE_ACTIVE_LOW);
    }

    #[test]
    fn a_conforming_or_reserved_field_takes_the_pci_default_for_that_field()
    {
        let iso = |flags| {
            [SourceOverride {
                source: 10,
                gsi: 10,
                flags,
            }]
        };
        // Both fields conform: the PCI default.
        assert_eq!(line_mode(iso(0), 10), PCI_INTX_MODE);
        // Polarity active-high, trigger conforms: level from the default.
        assert_eq!(line_mode(iso(0b0001), 10), IRQ_MODE_LEVEL);
        // Polarity reserved, trigger edge: active-low from the default.
        assert_eq!(line_mode(iso(0b0110), 10), IRQ_MODE_ACTIVE_LOW);
    }

    #[test]
    fn sci_gsi_follows_the_override_of_its_source_else_is_identity()
    {
        let over = |source, gsi, flags| SourceOverride { source, gsi, flags };
        // QEMU q35: IRQ 0 -> GSI 2, and SCI_INT 9 overridden onto itself,
        // level and active-high.
        let q35 = [over(0, 2, 0), over(9, 9, 0xD)];
        assert_eq!(sci_gsi(q35, 9), 9);
        assert_eq!(line_mode(q35, 9), IRQ_MODE_LEVEL);
        // An override moving the SCI elsewhere; one only targeting its line
        // does not move it.
        assert_eq!(sci_gsi([over(9, 20, 0)], 9), 20);
        assert_eq!(sci_gsi([over(5, 9, 0)], 9), 9);
        // No override: identity, and the SCI's default mode.
        assert_eq!(sci_gsi([], 9), 9);
        assert_eq!(line_mode([], 9), PCI_INTX_MODE);
        assert_eq!(sci_gsi([over(9, 20, 0)], 0x109), 0x109);
    }

    #[test]
    fn an_isa_irq_no_override_names_keeps_its_number_and_described_mode()
    {
        let other = [SourceOverride {
            source: 0,
            gsi: 2,
            flags: 0,
        }];
        assert_eq!(isa_line(other, 4, 0), (4, 0));
        assert_eq!(
            isa_line([], 8, IRQ_MODE_ACTIVE_LOW),
            (8, IRQ_MODE_ACTIVE_LOW)
        );
    }

    #[test]
    fn an_isa_override_gives_the_gsi_and_overrides_field_by_field()
    {
        let iso = |flags| {
            [SourceOverride {
                source: 4,
                gsi: 20,
                flags,
            }]
        };
        // Level, active-low.
        assert_eq!(
            isa_line(iso(0b1111), 4, 0),
            (20, IRQ_MODE_LEVEL | IRQ_MODE_ACTIVE_LOW)
        );
        // Edge, active-high, over a described level active-low line.
        assert_eq!(isa_line(iso(0b0101), 4, PCI_INTX_MODE), (20, 0));
        // Both fields conform: the described mode.
        assert_eq!(isa_line(iso(0), 4, IRQ_MODE_LEVEL), (20, IRQ_MODE_LEVEL));
        // Polarity reserved, trigger level: polarity from the description.
        assert_eq!(
            isa_line(iso(0b1110), 4, IRQ_MODE_ACTIVE_LOW),
            (20, IRQ_MODE_LEVEL | IRQ_MODE_ACTIVE_LOW)
        );
        // The first override naming the IRQ wins.
        let two = [
            SourceOverride {
                source: 4,
                gsi: 20,
                flags: 0,
            },
            SourceOverride {
                source: 4,
                gsi: 21,
                flags: 0,
            },
        ];
        assert_eq!(isa_line(two, 4, 0), (20, 0));
    }
}

/// The proofs of the property's checks of the ACPI interpretations
/// (docs/testing.md § Bounded verification). The MADT's
/// interpretations are proven by their steps: the local APIC window of the
/// header, and the override, the I/O APIC and the controller window a
/// structure at any place gives. What lies outside the proofs is the loops
/// that drive the steps: the walks of `madt_source_overrides`,
/// `madt_io_apics`, `madt_interrupt_controllers` and `madt_well_formed`
/// from one structure to the next, and the iterator adapters over them; the
/// fuzz target `devmgr-firmware`, the replay of the checked-in inputs and the
/// unit tests check them. The formats under them are proven in
/// `firmware-tables`.
#[cfg(kani)]
mod proofs
{
    use crate::property::acpi as property;

    /// Every input of at most 45 bytes holds the MADT header window's
    /// contract: 45 bytes reach an end before, at and past the first
    /// structure, at 44, at every length field. The loop is the compare of
    /// the 4-byte signature.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_madt_header_gives_its_window()
    {
        let bytes: [u8; 45] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let _ = property::madt_header_holds(&bytes[..len]);
    }

    /// Every MADT structure, at any place of an input of at most 38 bytes
    /// and any end within it, holds its interpretations' contract: the
    /// longest structure decoded, a RINTC or an APLIC, is 36 bytes, so a
    /// structure of every type and length, one past the end and one too
    /// short for its fields are reached. No loop.
    #[kani::proof]
    fn every_madt_structure_decodes_as_its_interpretations()
    {
        let bytes: [u8; 38] = kani::any();
        let len: usize = kani::any();
        let end: usize = kani::any();
        kani::assume(len <= bytes.len() && end <= len);
        let _ = property::madt_structure_decodes(&bytes[..len], kani::any(), end);
    }
}
