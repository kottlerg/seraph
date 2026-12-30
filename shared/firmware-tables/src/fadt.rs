// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/firmware-tables/src/fadt.rs

//! The FADT (ACPI 6.5 § 5.2.9): the fixed register blocks, the sleep control
//! and status registers of a hardware-reduced platform, `RESET_REG`, the
//! SCI, the RTC's register indices and whether its alarm wakes the machine,
//! and the addresses of the DSDT and the FACS.
//!
//! Operates on a caller-mapped byte slice of the table. No alloc. Every
//! consumer of a register reads it here, so the sleep register the kernel
//! checks a capability against, which the bootloader hands it, is the one
//! devmgr serves acpid.

use crate::acpi::{sdt_length, sdt_signature};
use crate::bytes::{read_u16, read_u32, read_u64};

// ── Layout constants ──────────────────────────────────────────────────

/// FADT `PM1a_CNT_BLK` (ACPI 6.x section 5.2.9): a 32-bit I/O port number.
const FADT_OFF_PM1A_CNT_BLK: usize = 64;
/// FADT `PM1b_CNT_BLK`: the 32-bit port of the second PM1 control block, or
/// 0 on a platform with one.
const FADT_OFF_PM1B_CNT_BLK: usize = 68;
/// The bytes of a PM1 control register (ACPI 6.5 § 4.8.3.2.1).
const PM1_CNT_WIDTH: u16 = 2;
/// FADT `DAY_ALRM`, `MON_ALRM` and `CENTURY` (ACPI 6.x section 5.2.9): the CMOS
/// RAM indices of the RTC's alarm day, alarm month and century registers, a byte
/// each; 0 means the RTC has none.
const FADT_OFF_RTC: usize = 106;
/// FADT `DSDT` (ACPI 6.x section 5.2.9): the DSDT's 32-bit physical address.
const FADT_OFF_DSDT: usize = 40;
/// FADT `X_DSDT`: the DSDT's 64-bit physical address, which a non-zero value
/// gives in place of `DSDT`.
const FADT_OFF_X_DSDT: usize = 140;
/// FADT `FIRMWARE_CTRL`: the FACS's 32-bit physical address.
const FADT_OFF_FIRMWARE_CTRL: usize = 36;
/// FADT `SMI_CMD`: the 32-bit port of the SMI command register.
const FADT_OFF_SMI_CMD: usize = 48;
/// FADT `ACPI_ENABLE`: the byte written to `SMI_CMD` to enter ACPI mode.
const FADT_OFF_ACPI_ENABLE: usize = 52;
/// FADT `PM1a_EVT_BLK`: the 32-bit port of the `PM1a` event block.
const FADT_OFF_PM1A_EVT_BLK: usize = 56;
/// FADT `GPE0_BLK`: the 32-bit port of the GPE0 block.
const FADT_OFF_GPE0_BLK: usize = 80;
/// FADT `PM1_EVT_LEN`: the PM1 event block's length in bytes.
const FADT_OFF_PM1_EVT_LEN: usize = 88;
/// FADT `PM1_CNT_LEN`: the PM1 control block's length in bytes.
const FADT_OFF_PM1_CNT_LEN: usize = 89;
/// FADT `GPE0_BLK_LEN`: the GPE0 block's length in bytes.
const FADT_OFF_GPE0_BLK_LEN: usize = 92;
/// FADT `Flags`: a 32-bit field.
const FADT_OFF_FLAGS: usize = 112;
/// FADT `Flags` bit `FIX_RTC`: the RTC's wake status is not in the fixed
/// registers.
const FADT_FLAG_FIX_RTC: u32 = 1 << 6;
/// FADT `Flags` bit `RESET_REG_SUP`: `RESET_REG` is supported.
const FADT_FLAG_RESET_REG_SUP: u32 = 1 << 10;
/// FADT `RESET_REG`: a 12-byte Generic Address Structure (space ID, bit
/// width, bit offset, access size, then the 64-bit address).
const FADT_OFF_RESET_REG: usize = 116;
/// FADT `RESET_VALUE`: the byte written to `RESET_REG`.
const FADT_OFF_RESET_VALUE: usize = 128;
/// FADT `X_FIRMWARE_CTRL`: the FACS's 64-bit physical address, which a
/// non-zero value gives in place of `FIRMWARE_CTRL`.
const FADT_OFF_X_FIRMWARE_CTRL: usize = 132;
/// FADT `SCI_INT`: the 16-bit system vector the SCI is wired to, an ISA
/// IRQ on a PC.
const FADT_OFF_SCI_INT: usize = 46;
/// FADT `Flags` bit `HW_REDUCED_ACPI`: the platform implements no fixed
/// hardware, the SCI among it.
const FADT_FLAG_HW_REDUCED_ACPI: u32 = 1 << 20;
/// Generic Address Structure space ID of the memory space.
const GAS_SPACE_MEMORY: u8 = 0;
/// Generic Address Structure space ID of the I/O space.
const GAS_SPACE_IO: u8 = 1;
/// Generic Address Structure access size of a byte access; 0 is the
/// undefined access size, which leaves the access to the register's width.
const GAS_ACCESS_BYTE: u8 = 1;
/// FADT `SLEEP_CONTROL_REG` (ACPI 6.5 § 5.2.9): a 12-byte Generic Address
/// Structure, used on a hardware-reduced platform.
const FADT_OFF_SLEEP_CONTROL_REG: usize = 244;
/// FADT `SLEEP_STATUS_REG`: a 12-byte Generic Address Structure, used on a
/// hardware-reduced platform.
const FADT_OFF_SLEEP_STATUS_REG: usize = 256;
/// The bytes of a Generic Address Structure.
const GAS_LEN: usize = 12;
/// The ports past the last I/O port.
const IO_PORT_END: u64 = 0x1_0000;
/// The bytes of the FACS that hold its fields up to the reserved tail: the
/// length ACPI 6.5 § 5.2.10 requires at least.
pub const FACS_MIN_LEN: u64 = 64;

/// An ACPI address space a register or an operation region lies in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Space
{
    /// `SystemMemory`.
    Memory,
    /// `SystemIO`.
    Io,
}

// ── FADT → RTC ─────────────────────────────────────────────────────────

/// Read the FADT's `DAY_ALRM`, `MON_ALRM` and `CENTURY` fields: the CMOS RAM
/// indices of the RTC's alarm day, alarm month and century registers, each 0
/// when the RTC has none.
///
/// Returns `None` if the signature isn't `FACP`, the table (bounded by its
/// reported length and the slice) does not reach past the fields, or each is
/// zero.
#[must_use]
pub fn fadt_rtc_registers(fadt_bytes: &[u8]) -> Option<[u8; 3]>
{
    if sdt_signature(fadt_bytes) != *b"FACP"
    {
        return None;
    }
    let total_len = (sdt_length(fadt_bytes)? as usize).min(fadt_bytes.len());
    let (&indices, _) = fadt_bytes
        .get(..total_len)?
        .get(FADT_OFF_RTC..)?
        .split_first_chunk()?;
    (indices != [0; 3]).then_some(indices)
}

/// Whether the alarm of the CMOS RTC wakes the machine through the fixed RTC
/// event (ACPI 6.5 § 4.8.2.4): the platform implements the fixed hardware
/// (`HW_REDUCED_ACPI` clear), and the RTC's wake status is in its registers
/// (`FIX_RTC` clear).
///
/// `false` too if the signature isn't `FACP`, or the table (bounded by its
/// reported length and the slice) does not reach `Flags`.
#[must_use]
pub fn fadt_rtc_wakes(fadt_bytes: &[u8]) -> bool
{
    if sdt_signature(fadt_bytes) != *b"FACP"
    {
        return false;
    }
    let total_len =
        sdt_length(fadt_bytes).map_or(0, |length| (length as usize).min(fadt_bytes.len()));
    total_len >= FADT_OFF_FLAGS + 4
        && read_u32(fadt_bytes, FADT_OFF_FLAGS) & (FADT_FLAG_FIX_RTC | FADT_FLAG_HW_REDUCED_ACPI)
            == 0
}

// ── FADT → DSDT ────────────────────────────────────────────────────────

/// Read the physical address of the DSDT from the FADT: `X_DSDT` when the
/// table reaches it and it is non-zero, else the 32-bit `DSDT` field (ACPI
/// 6.x section 5.2.9).
///
/// Returns `None` if the signature isn't `FACP`, the table (bounded by its
/// reported length and the slice) reaches neither field, or both are zero.
#[must_use]
pub fn fadt_dsdt_phys(fadt_bytes: &[u8]) -> Option<u64>
{
    if sdt_signature(fadt_bytes) != *b"FACP"
    {
        return None;
    }
    let total_len = (sdt_length(fadt_bytes)? as usize).min(fadt_bytes.len());
    if total_len >= FADT_OFF_X_DSDT + 8
    {
        let x_dsdt = read_u64(fadt_bytes, FADT_OFF_X_DSDT);
        if x_dsdt != 0
        {
            return Some(x_dsdt);
        }
    }
    if total_len < FADT_OFF_DSDT + 4
    {
        return None;
    }
    let dsdt = u64::from(read_u32(fadt_bytes, FADT_OFF_DSDT));
    if dsdt == 0 { None } else { Some(dsdt) }
}

// ── FADT → fixed register blocks, FACS ─────────────────────────────────

/// One of the FADT's fixed register blocks in the I/O space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FadtBlock
{
    /// `PM1a_EVT_BLK`, `PM1_EVT_LEN` ports.
    Pm1aEvt,
    /// `PM1a_CNT_BLK`, `PM1_CNT_LEN` ports.
    Pm1aCnt,
    /// `GPE0_BLK`, `GPE0_BLK_LEN` ports.
    Gpe0,
    /// `SMI_CMD`, one port, with `ACPI_ENABLE`.
    SmiCmd,
}

/// Where a [`FadtBlock`] lies: its first port, its port count, and the value
/// the FADT gives with it (`ACPI_ENABLE` for [`FadtBlock::SmiCmd`], else 0).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoBlock
{
    pub port: u16,
    pub count: u16,
    pub value: u8,
}

/// Read where the FADT places `block` (ACPI 6.5 § 5.2.9).
///
/// A block is its 32-bit field's, for every consumer: the register the kernel
/// checks a capability against for a sleep, the one devmgr's capability covers
/// and the one acpid writes for S5 are then one. The `X_` fields are not read,
/// so firmware that fills only those has no such block here.
///
/// Returns `None` if the signature isn't `FACP`, the table (bounded by its
/// reported length and the slice) does not reach the fields, the port is
/// zero or past 0xFFFF, the block's length is zero or runs past 0xFFFF, or
/// the FADT sets `HW_REDUCED_ACPI` (OSPM ignores the fixed-hardware fields
/// then, ACPI 6.5 § 5.2.9).
#[must_use]
pub fn fadt_io_block(fadt_bytes: &[u8], block: FadtBlock) -> Option<IoBlock>
{
    if sdt_signature(fadt_bytes) != *b"FACP"
    {
        return None;
    }
    let total_len = (sdt_length(fadt_bytes)? as usize).min(fadt_bytes.len());
    let table = fadt_bytes.get(..total_len)?;
    let byte = |off: usize| table.get(off).copied();
    let dword = |off: usize| {
        table
            .get(off..off.checked_add(4)?)
            .map(|_| read_u32(table, off))
    };
    if dword(FADT_OFF_FLAGS).is_some_and(|flags| flags & FADT_FLAG_HW_REDUCED_ACPI != 0)
    {
        return None;
    }
    let (port, count, value) = match block
    {
        FadtBlock::Pm1aEvt => (
            u64::from(dword(FADT_OFF_PM1A_EVT_BLK)?),
            byte(FADT_OFF_PM1_EVT_LEN)?,
            0,
        ),
        FadtBlock::Pm1aCnt => (
            u64::from(dword(FADT_OFF_PM1A_CNT_BLK)?),
            byte(FADT_OFF_PM1_CNT_LEN)?,
            0,
        ),
        FadtBlock::Gpe0 => (
            u64::from(dword(FADT_OFF_GPE0_BLK)?),
            byte(FADT_OFF_GPE0_BLK_LEN)?,
            0,
        ),
        FadtBlock::SmiCmd => (
            u64::from(dword(FADT_OFF_SMI_CMD)?),
            1,
            byte(FADT_OFF_ACPI_ENABLE)?,
        ),
    };
    let port = u16::try_from(port).ok().filter(|&p| p != 0)?;
    let count = u16::from(count);
    // A zero count has no last port; a block whose last port is past 0xFFFF
    // is not one the I/O space holds.
    count
        .checked_sub(1)
        .and_then(|last| port.checked_add(last))?;
    Some(IoBlock { port, count, value })
}

/// The ports of the PM1 control registers a platform with fixed hardware
/// enters a sleep state through (ACPI 6.5 § 4.8.3.2.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Pm1Control
{
    /// `PM1a_CNT_BLK`.
    pub a: u16,
    /// `PM1b_CNT_BLK`, on a platform that has one: `SLP_TYPb` and `SLP_EN`
    /// are written to it as well.
    pub b: Option<u16>,
}

/// Read the PM1 control registers the FADT places.
///
/// Returns `None` when [`fadt_io_block`] gives no `PM1a_CNT_BLK` or its
/// length is below the register's 2 ports, and when `PM1b_CNT_BLK` is not
/// zero but no register: a sleep needs both writes, so a platform whose
/// second register cannot be named cannot be put to sleep.
#[must_use]
pub fn fadt_pm1_control(fadt_bytes: &[u8]) -> Option<Pm1Control>
{
    let a = fadt_io_block(fadt_bytes, FadtBlock::Pm1aCnt).filter(|a| a.count >= PM1_CNT_WIDTH)?;
    // `fadt_io_block` read `PM1_CNT_LEN`, which lies past this field.
    let b = read_u32(fadt_bytes, FADT_OFF_PM1B_CNT_BLK);
    let b = if b == 0
    {
        None
    }
    else
    {
        let port = u16::try_from(b).ok()?;
        port.checked_add(PM1_CNT_WIDTH - 1)?;
        Some(port)
    };
    Some(Pm1Control { a: a.port, b })
}

/// One of the two registers a hardware-reduced platform enters a sleep state
/// through (ACPI 6.5 § 4.8.3.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SleepRegister
{
    /// `SLEEP_CONTROL_REG`: `SLP_TYPx` and `SLP_EN` are written to it.
    Control,
    /// `SLEEP_STATUS_REG`: `WAK_STS` is cleared in it.
    Status,
}

/// Where a byte register of the FADT lies, a [`SleepRegister`] or
/// `RESET_REG`: its space and its address, a port in the I/O space or a
/// physical address in the memory space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FixedRegister
{
    pub space: Space,
    pub address: u64,
}

/// Read where the FADT places `register` (ACPI 6.5 § 5.2.9 and § 4.8.3.7).
///
/// Returns `None` if the signature isn't `FACP`, the table (bounded by its
/// reported length and the slice) does not reach the register's Generic
/// Address Structure or `Flags`, `HW_REDUCED_ACPI` is clear (the field is
/// used only on a hardware-reduced platform), or the structure is not the
/// 8-bit register the specification defines: a space other than memory or
/// I/O, a bit width other than 8, a non-zero bit offset, an access size other
/// than undefined or byte, a zero address, or a port past 0xFFFF.
#[must_use]
pub fn fadt_sleep_register(fadt_bytes: &[u8], register: SleepRegister) -> Option<FixedRegister>
{
    if sdt_signature(fadt_bytes) != *b"FACP"
    {
        return None;
    }
    let total_len = (sdt_length(fadt_bytes)? as usize).min(fadt_bytes.len());
    let table = fadt_bytes.get(..total_len)?;
    let flags = table
        .get(FADT_OFF_FLAGS..FADT_OFF_FLAGS + 4)
        .map(|_| read_u32(table, FADT_OFF_FLAGS))?;
    if flags & FADT_FLAG_HW_REDUCED_ACPI == 0
    {
        return None;
    }
    let off = match register
    {
        SleepRegister::Control => FADT_OFF_SLEEP_CONTROL_REG,
        SleepRegister::Status => FADT_OFF_SLEEP_STATUS_REG,
    };
    byte_register(table.get(off..)?.first_chunk::<GAS_LEN>()?)
}

/// The FADT's `RESET_REG` and the `RESET_VALUE` written to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResetRegister
{
    pub register: FixedRegister,
    pub value: u8,
}

/// Read the FADT's `RESET_REG` and `RESET_VALUE` (ACPI 6.5 § 5.2.9 and
/// § 4.8.4.6), in the memory or the I/O space, on a platform that is
/// hardware-reduced or not.
///
/// Returns `None` if the signature isn't `FACP`, the table (bounded by its
/// reported length and the slice) does not reach `RESET_VALUE`,
/// `RESET_REG_SUP` is clear, or the structure names no register acpid can
/// write one byte to. In the I/O space that is a zero port or one past
/// 0xFFFF: the bit width, the bit offset and the access size are not read,
/// as ACPICA's `AcpiReset` writes an I/O `RESET_REG` as one byte whatever
/// they say, since firmware is known to give them wrong. In the memory space
/// it is a structure that is not the 8-bit register the specification
/// defines, as [`fadt_sleep_register`] refuses one. A `RESET_REG` in any
/// other space, the PCI configuration space among them, which the
/// specification also allows, is refused.
#[must_use]
pub fn fadt_reset_register(fadt_bytes: &[u8]) -> Option<ResetRegister>
{
    if sdt_signature(fadt_bytes) != *b"FACP"
    {
        return None;
    }
    let total_len = (sdt_length(fadt_bytes)? as usize).min(fadt_bytes.len());
    let table = fadt_bytes.get(..total_len)?;
    let value = *table.get(FADT_OFF_RESET_VALUE)?;
    if read_u32(table, FADT_OFF_FLAGS) & FADT_FLAG_RESET_REG_SUP == 0
    {
        return None;
    }
    let gas = table.get(FADT_OFF_RESET_REG..)?.first_chunk::<GAS_LEN>()?;
    let register = if gas[0] == GAS_SPACE_IO
    {
        let address = read_u64(gas, 4);
        if address == 0 || address >= IO_PORT_END
        {
            return None;
        }
        FixedRegister {
            space: Space::Io,
            address,
        }
    }
    else
    {
        byte_register(gas)?
    };
    Some(ResetRegister { register, value })
}

/// The register a Generic Address Structure `gas` places, when it is a byte
/// register: the memory or the I/O space, a bit width of 8, a bit offset of
/// 0, an access size undefined or byte, a non-zero address, and a port no
/// higher than 0xFFFF.
fn byte_register(gas: &[u8; GAS_LEN]) -> Option<FixedRegister>
{
    let &[space_id, bit_width, bit_offset, access, ..] = gas;
    let space = match space_id
    {
        GAS_SPACE_MEMORY => Space::Memory,
        GAS_SPACE_IO => Space::Io,
        _ => return None,
    };
    if bit_width != 8 || bit_offset != 0 || !(access == 0 || access == GAS_ACCESS_BYTE)
    {
        return None;
    }
    let address = read_u64(gas, 4);
    if address == 0 || (space == Space::Io && address >= IO_PORT_END)
    {
        return None;
    }
    Some(FixedRegister { space, address })
}

/// Read the physical address of the FACS from the FADT: `X_FIRMWARE_CTRL`
/// when the table reaches it and it is non-zero, else `FIRMWARE_CTRL`.
///
/// Returns `None` if the signature isn't `FACP`, the table reaches neither
/// field, or both are zero (a hardware-reduced platform has no FACS).
#[must_use]
pub fn fadt_facs_phys(fadt_bytes: &[u8]) -> Option<u64>
{
    if sdt_signature(fadt_bytes) != *b"FACP"
    {
        return None;
    }
    let total_len = (sdt_length(fadt_bytes)? as usize).min(fadt_bytes.len());
    if total_len >= FADT_OFF_X_FIRMWARE_CTRL + 8
    {
        let x = read_u64(fadt_bytes, FADT_OFF_X_FIRMWARE_CTRL);
        if x != 0
        {
            return Some(x);
        }
    }
    if total_len < FADT_OFF_FIRMWARE_CTRL + 4
    {
        return None;
    }
    let facs = u64::from(read_u32(fadt_bytes, FADT_OFF_FIRMWARE_CTRL));
    if facs == 0 { None } else { Some(facs) }
}

/// Read the FADT's `SCI_INT`, the interrupt the SCI is wired to (ACPI 6.5
/// § 5.2.9): an ISA IRQ, which the MADT's overrides map to its GSI.
///
/// Returns `None` if the signature isn't `FACP`, the table (bounded by its
/// reported length and the slice) does not reach `Flags`, `HW_REDUCED_ACPI`
/// is set (such a platform signals its events through other interrupts and
/// leaves `SCI_INT` unused), or `SCI_INT` is 0, the PIT's line on a PC,
/// which no SCI is wired to.
#[must_use]
pub fn fadt_sci_int(fadt_bytes: &[u8]) -> Option<u16>
{
    if sdt_signature(fadt_bytes) != *b"FACP"
    {
        return None;
    }
    let total_len = (sdt_length(fadt_bytes)? as usize).min(fadt_bytes.len());
    let table = fadt_bytes.get(..total_len)?;
    let flags = table
        .get(FADT_OFF_FLAGS..FADT_OFF_FLAGS + 4)
        .map(|_| read_u32(table, FADT_OFF_FLAGS))?;
    if flags & FADT_FLAG_HW_REDUCED_ACPI != 0
    {
        return None;
    }
    let sci = table
        .get(FADT_OFF_SCI_INT..FADT_OFF_SCI_INT + 2)
        .map(|_| read_u16(table, FADT_OFF_SCI_INT))?;
    if sci == 0 { None } else { Some(sci) }
}

#[cfg(test)]
mod tests
{
    use crate::acpi::SDT_OFF_LENGTH;

    use super::*;

    /// An SDT of `len` reported bytes with `sig`, backed by `len` bytes.
    fn sdt(sig: [u8; 4], len: u32) -> Vec<u8>
    {
        let mut b = vec![0u8; len as usize];
        b[..4].copy_from_slice(&sig);
        b[SDT_OFF_LENGTH..SDT_OFF_LENGTH + 4].copy_from_slice(&len.to_le_bytes());
        b
    }

    fn fadt(len: u32, pm1a: u32) -> Vec<u8>
    {
        let mut b = sdt(*b"FACP", len);
        if b.len() >= FADT_OFF_PM1A_CNT_BLK + 4
        {
            b[FADT_OFF_PM1A_CNT_BLK..FADT_OFF_PM1A_CNT_BLK + 4]
                .copy_from_slice(&pm1a.to_le_bytes());
        }
        b
    }

    /// A FADT whose RTC register bytes are `indices`, `len` bytes long.
    fn fadt_with_rtc(len: u32, indices: [u8; 3]) -> Vec<u8>
    {
        let mut b = fadt(len, 0x604);
        for (at, index) in (FADT_OFF_RTC..).zip(indices)
        {
            if let Some(byte) = b.get_mut(at)
            {
                *byte = index;
            }
        }
        b
    }

    #[test]
    fn fadt_yields_its_rtc_register_indices()
    {
        for indices in [[0x0D, 0x7E, 0x32], [0, 0, 0x32], [0x0D, 0, 0]]
        {
            assert_eq!(
                fadt_rtc_registers(&fadt_with_rtc(244, indices)),
                Some(indices)
            );
        }
    }

    #[test]
    fn fadt_with_no_rtc_register_or_too_short_yields_none()
    {
        // Zero is the specification's "no such register".
        assert_eq!(fadt_rtc_registers(&fadt_with_rtc(244, [0; 3])), None);
        // A table ending inside the fields.
        assert_eq!(
            fadt_rtc_registers(&fadt_with_rtc(108, [0x0D, 0x7E, 0x32])),
            None
        );
        let mut other = fadt_with_rtc(244, [0, 0, 0x32]);
        other[0..4].copy_from_slice(b"APIC");
        assert_eq!(fadt_rtc_registers(&other), None);
    }

    // Defect caught: an alarm reported as a wake source on a platform whose
    // wake logic does not see it, or on a table that does not say.
    #[test]
    fn an_rtc_alarm_wakes_only_through_the_fixed_event()
    {
        let with_flags = |len, flags: u32| {
            let mut b = fadt(len, 0x604);
            if b.len() >= FADT_OFF_FLAGS + 4
            {
                b[FADT_OFF_FLAGS..FADT_OFF_FLAGS + 4].copy_from_slice(&flags.to_le_bytes());
            }
            b
        };
        // Every other flag set changes nothing.
        assert!(fadt_rtc_wakes(&with_flags(244, !((1 << 6) | (1 << 20)))));
        assert!(!fadt_rtc_wakes(&with_flags(244, 1 << 6)));
        assert!(!fadt_rtc_wakes(&with_flags(244, 1 << 20)));
        assert!(!fadt_rtc_wakes(&with_flags(115, 0)));
        let mut other = with_flags(244, 0);
        other[0..4].copy_from_slice(b"APIC");
        assert!(!fadt_rtc_wakes(&other));
    }

    /// A FADT `len` bytes long whose 32-bit `DSDT` field is `dsdt` and whose
    /// `X_DSDT` field, when the table reaches it, is `x_dsdt`.
    fn fadt_with_dsdt(len: u32, dsdt: u32, x_dsdt: u64) -> Vec<u8>
    {
        let mut b = fadt(len, 0x604);
        if b.len() >= FADT_OFF_DSDT + 4
        {
            b[FADT_OFF_DSDT..FADT_OFF_DSDT + 4].copy_from_slice(&dsdt.to_le_bytes());
        }
        if b.len() >= FADT_OFF_X_DSDT + 8
        {
            b[FADT_OFF_X_DSDT..FADT_OFF_X_DSDT + 8].copy_from_slice(&x_dsdt.to_le_bytes());
        }
        b
    }

    #[test]
    fn fadt_dsdt_prefers_a_nonzero_x_dsdt()
    {
        let t = fadt_with_dsdt(276, 0x7FE0_0000, 0x1_7FE0_0000);
        assert_eq!(fadt_dsdt_phys(&t), Some(0x1_7FE0_0000));
        // A zero X_DSDT falls back to the 32-bit field.
        let t = fadt_with_dsdt(276, 0x7FE0_0000, 0);
        assert_eq!(fadt_dsdt_phys(&t), Some(0x7FE0_0000));
        // An ACPI 1.0 FADT that stops before X_DSDT.
        let t = fadt_with_dsdt(116, 0x7FE0_0000, 0x1_7FE0_0000);
        assert_eq!(fadt_dsdt_phys(&t), Some(0x7FE0_0000));
    }

    #[test]
    fn fadt_dsdt_refuses_a_zero_short_or_foreign_table()
    {
        assert_eq!(fadt_dsdt_phys(&fadt_with_dsdt(276, 0, 0)), None);
        // The reported length stops before the DSDT field.
        assert_eq!(fadt_dsdt_phys(&fadt_with_dsdt(42, 0x7FE0_0000, 0)), None);
        // The slice is shorter than the reported length: X_DSDT is not read.
        let mut t = fadt_with_dsdt(276, 0x7FE0_0000, 0x1_7FE0_0000);
        t.truncate(FADT_OFF_X_DSDT + 4);
        assert_eq!(fadt_dsdt_phys(&t), Some(0x7FE0_0000));
        let mut t = fadt_with_dsdt(276, 0x7FE0_0000, 0);
        t[..4].copy_from_slice(b"APIC");
        assert_eq!(fadt_dsdt_phys(&t), None);
    }

    /// A FADT of 276 bytes with QEMU q35's fixed blocks: `PM1a` event 0x600
    /// (4), `PM1a` control 0x604 (2), `GPE0` 0x620 (16), `SMI_CMD` 0xB2 with
    /// `ACPI_ENABLE` 0xF1, `RESET_REG` port 0xCF9 with value 6, FACS at
    /// `facs` in `X_FIRMWARE_CTRL`.
    fn q35_fadt(facs: u64) -> Vec<u8>
    {
        let mut b = fadt(276, 0x604);
        let mut put32 = |off: usize, v: u32| b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        put32(FADT_OFF_PM1A_EVT_BLK, 0x600);
        put32(FADT_OFF_GPE0_BLK, 0x620);
        put32(FADT_OFF_SMI_CMD, 0xB2);
        put32(FADT_OFF_FLAGS, FADT_FLAG_RESET_REG_SUP);
        b[FADT_OFF_ACPI_ENABLE] = 0xF1;
        b[FADT_OFF_PM1_EVT_LEN] = 4;
        b[FADT_OFF_PM1_CNT_LEN] = 2;
        b[FADT_OFF_GPE0_BLK_LEN] = 16;
        b[FADT_OFF_RESET_REG] = GAS_SPACE_IO;
        b[FADT_OFF_RESET_REG + 1] = 8;
        b[FADT_OFF_RESET_REG + 4..FADT_OFF_RESET_REG + 12].copy_from_slice(&0xCF9u64.to_le_bytes());
        b[FADT_OFF_RESET_VALUE] = 6;
        b[FADT_OFF_X_FIRMWARE_CTRL..FADT_OFF_X_FIRMWARE_CTRL + 8]
            .copy_from_slice(&facs.to_le_bytes());
        b
    }

    #[test]
    fn fadt_gives_each_fixed_io_block()
    {
        let t = q35_fadt(0x7FEB_1000);
        let block = |port, count, value| Some(IoBlock { port, count, value });
        assert_eq!(fadt_io_block(&t, FadtBlock::Pm1aEvt), block(0x600, 4, 0));
        assert_eq!(fadt_io_block(&t, FadtBlock::Pm1aCnt), block(0x604, 2, 0));
        assert_eq!(fadt_io_block(&t, FadtBlock::Gpe0), block(0x620, 16, 0));
        assert_eq!(fadt_io_block(&t, FadtBlock::SmiCmd), block(0xB2, 1, 0xF1));
        assert_eq!(fadt_facs_phys(&t), Some(0x7FEB_1000));
    }

    // Defect caught: a second control register read from the wrong offset, or
    // one that is malformed read as absent, so a sleep would write one of the
    // two registers it needs.
    #[test]
    fn fadt_gives_its_pm1_control_registers()
    {
        let with_b = |b: u32| {
            let mut t = q35_fadt(0);
            t[FADT_OFF_PM1B_CNT_BLK..FADT_OFF_PM1B_CNT_BLK + 4].copy_from_slice(&b.to_le_bytes());
            fadt_pm1_control(&t)
        };
        let control = |b| Some(Pm1Control { a: 0x604, b });
        assert_eq!(with_b(0), control(None));
        assert_eq!(with_b(0x704), control(Some(0x704)));
        assert_eq!(with_b(0xFFFE), control(Some(0xFFFE)));
        assert_eq!(with_b(0xFFFF), None, "it runs past the last port");
        assert_eq!(with_b(0x1_0000), None, "a port past 0xFFFF");
        let mut narrow = q35_fadt(0);
        narrow[FADT_OFF_PM1_CNT_LEN] = 1;
        assert_eq!(fadt_pm1_control(&narrow), None, "no 2-port register");
        let reduced = reduced_fadt(GAS_SPACE_IO, 0x404, 0x405);
        assert_eq!(fadt_pm1_control(&reduced), None, "no fixed hardware");
    }

    #[test]
    fn fadt_gives_its_sci_unless_hardware_reduced_zero_or_short()
    {
        let mut t = q35_fadt(0);
        t[FADT_OFF_SCI_INT..FADT_OFF_SCI_INT + 2].copy_from_slice(&9u16.to_le_bytes());
        assert_eq!(fadt_sci_int(&t), Some(9));
        // A vector past the ISA range is read whole.
        t[FADT_OFF_SCI_INT..FADT_OFF_SCI_INT + 2].copy_from_slice(&0x114u16.to_le_bytes());
        assert_eq!(fadt_sci_int(&t), Some(0x114));
        let mut reduced = t.clone();
        let flags = read_u32(&reduced, FADT_OFF_FLAGS) | FADT_FLAG_HW_REDUCED_ACPI;
        reduced[FADT_OFF_FLAGS..FADT_OFF_FLAGS + 4].copy_from_slice(&flags.to_le_bytes());
        assert_eq!(fadt_sci_int(&reduced), None);
        // The reported length stops before Flags.
        let mut short = t.clone();
        short[SDT_OFF_LENGTH..SDT_OFF_LENGTH + 4].copy_from_slice(&112u32.to_le_bytes());
        assert_eq!(fadt_sci_int(&short), None);
        t[FADT_OFF_SCI_INT..FADT_OFF_SCI_INT + 2].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(fadt_sci_int(&t), None);
        t[..4].copy_from_slice(b"APIC");
        assert_eq!(fadt_sci_int(&t), None);
    }

    /// A hardware-reduced FADT of 276 bytes whose `SLEEP_CONTROL_REG` and
    /// `SLEEP_STATUS_REG` are the 8-bit registers of `space` at `control`
    /// and `status`. Its fixed blocks and `SMI_CMD` are left as q35's, as
    /// stale fields a hardware-reduced platform's OSPM ignores.
    fn reduced_fadt(space: u8, control: u64, status: u64) -> Vec<u8>
    {
        let mut b = fadt(276, 0x604);
        b[FADT_OFF_PM1A_EVT_BLK..FADT_OFF_PM1A_EVT_BLK + 4]
            .copy_from_slice(&0x600u32.to_le_bytes());
        b[FADT_OFF_GPE0_BLK..FADT_OFF_GPE0_BLK + 4].copy_from_slice(&0x620u32.to_le_bytes());
        b[FADT_OFF_SMI_CMD..FADT_OFF_SMI_CMD + 4].copy_from_slice(&0xB2u32.to_le_bytes());
        b[FADT_OFF_PM1_EVT_LEN] = 4;
        b[FADT_OFF_PM1_CNT_LEN] = 2;
        b[FADT_OFF_GPE0_BLK_LEN] = 16;
        b[FADT_OFF_FLAGS..FADT_OFF_FLAGS + 4]
            .copy_from_slice(&FADT_FLAG_HW_REDUCED_ACPI.to_le_bytes());
        for (off, address) in [
            (FADT_OFF_SLEEP_CONTROL_REG, control),
            (FADT_OFF_SLEEP_STATUS_REG, status),
        ]
        {
            b[off] = space;
            b[off + 1] = 8;
            b[off + 4..off + 12].copy_from_slice(&address.to_le_bytes());
        }
        b
    }

    // Defect caught: a sleep register read from the wrong offset, in the
    // wrong space, or a hardware-reduced FADT served the legacy blocks.
    #[test]
    fn a_hardware_reduced_fadt_gives_its_sleep_registers_in_either_space()
    {
        let reg = |space, address| Some(FixedRegister { space, address });
        let t = reduced_fadt(GAS_SPACE_MEMORY, 0xFEA0_0200, 0xFEA0_0201);
        assert_eq!(
            fadt_sleep_register(&t, SleepRegister::Control),
            reg(Space::Memory, 0xFEA0_0200)
        );
        assert_eq!(
            fadt_sleep_register(&t, SleepRegister::Status),
            reg(Space::Memory, 0xFEA0_0201)
        );
        for block in [
            FadtBlock::Pm1aEvt,
            FadtBlock::Pm1aCnt,
            FadtBlock::Gpe0,
            FadtBlock::SmiCmd,
        ]
        {
            assert_eq!(fadt_io_block(&t, block), None, "{block:?}");
        }
        assert_eq!(fadt_sci_int(&t), None);
        // The same fields serve the blocks once the flag is clear, so the
        // refusals above are the flag's.
        let mut legacy = t.clone();
        legacy[FADT_OFF_FLAGS..FADT_OFF_FLAGS + 4].copy_from_slice(&0u32.to_le_bytes());
        assert!(fadt_io_block(&legacy, FadtBlock::Pm1aCnt).is_some());
        assert!(fadt_io_block(&legacy, FadtBlock::SmiCmd).is_some());
        let t = reduced_fadt(GAS_SPACE_IO, 0x404, 0x405);
        assert_eq!(
            fadt_sleep_register(&t, SleepRegister::Control),
            reg(Space::Io, 0x404)
        );
        assert_eq!(
            fadt_sleep_register(&t, SleepRegister::Status),
            reg(Space::Io, 0x405)
        );
        // The byte access size is accepted as the undefined one is.
        let mut t = reduced_fadt(GAS_SPACE_IO, 0x404, 0x405);
        t[FADT_OFF_SLEEP_CONTROL_REG + 3] = GAS_ACCESS_BYTE;
        assert_eq!(
            fadt_sleep_register(&t, SleepRegister::Control),
            reg(Space::Io, 0x404)
        );
    }

    // Defect caught: a sleep register served from a FADT that is not
    // hardware-reduced, from a field the table does not reach, or one that is
    // not the specification's 8-bit register.
    #[test]
    fn a_sleep_register_is_withheld_unless_reduced_reached_and_well_formed()
    {
        let control = |t: &[u8]| fadt_sleep_register(t, SleepRegister::Control);
        let good = reduced_fadt(GAS_SPACE_MEMORY, 0xFEA0_0200, 0xFEA0_0201);
        assert!(control(&good).is_some());
        // HW_REDUCED_ACPI clear: q35's FADT, and the reduced one with the flag
        // cleared.
        assert_eq!(control(&q35_fadt(0)), None);
        let mut t = good.clone();
        t[FADT_OFF_FLAGS..FADT_OFF_FLAGS + 4].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(control(&t), None);
        // The reported length, or the slice, stops inside the structure; an
        // ACPI 5.0 FADT of 268 bytes still reaches both.
        let mut t = good.clone();
        t[SDT_OFF_LENGTH..SDT_OFF_LENGTH + 4].copy_from_slice(&250u32.to_le_bytes());
        assert_eq!(control(&t), None);
        assert_eq!(control(&good[..250]), None);
        let mut t = good.clone();
        t[SDT_OFF_LENGTH..SDT_OFF_LENGTH + 4].copy_from_slice(&268u32.to_le_bytes());
        assert!(control(&t).is_some());
        assert!(fadt_sleep_register(&t, SleepRegister::Status).is_some());
        // Each malformed field of the structure.
        let field = |off: usize, v: u8| {
            let mut t = good.clone();
            t[FADT_OFF_SLEEP_CONTROL_REG + off] = v;
            control(&t)
        };
        assert_eq!(field(0, 2), None, "PCI configuration space");
        assert_eq!(field(1, 16), None, "a 16-bit register");
        assert_eq!(field(1, 0), None, "no bit width");
        assert_eq!(field(2, 1), None, "a bit offset");
        assert_eq!(field(3, 2), None, "a word access");
        assert_eq!(
            control(&reduced_fadt(GAS_SPACE_MEMORY, 0, 0xFEA0_0201)),
            None,
            "a zero address"
        );
        assert_eq!(
            control(&reduced_fadt(GAS_SPACE_IO, 0x1_0000, 0x405)),
            None,
            "a port past 0xFFFF"
        );
        let mut t = good;
        t[..4].copy_from_slice(b"APIC");
        assert_eq!(control(&t), None);
    }

    #[test]
    fn fadt_withholds_an_absent_short_or_unsupported_block()
    {
        let mut t = q35_fadt(0);
        // A zero length, a zero port.
        t[FADT_OFF_GPE0_BLK_LEN] = 0;
        assert_eq!(fadt_io_block(&t, FadtBlock::Gpe0), None);
        t[FADT_OFF_SMI_CMD..FADT_OFF_SMI_CMD + 4].copy_from_slice(&0u32.to_le_bytes());
        assert_eq!(fadt_io_block(&t, FadtBlock::SmiCmd), None);
        // A block that runs past the last port.
        t[FADT_OFF_PM1A_EVT_BLK..FADT_OFF_PM1A_EVT_BLK + 4]
            .copy_from_slice(&0xFFFEu32.to_le_bytes());
        assert_eq!(fadt_io_block(&t, FadtBlock::Pm1aEvt), None);
        // Both FACS fields zero: no FACS.
        assert_eq!(fadt_facs_phys(&t), None);
        // An ACPI 1.0 FADT: no RESET_REG, the 32-bit FACS field.
        let mut old = q35_fadt(0);
        old[FADT_OFF_FIRMWARE_CTRL..FADT_OFF_FIRMWARE_CTRL + 4]
            .copy_from_slice(&0x7FEB_1000u32.to_le_bytes());
        old[SDT_OFF_LENGTH..SDT_OFF_LENGTH + 4].copy_from_slice(&116u32.to_le_bytes());
        assert_eq!(fadt_reset_register(&old), None);
        assert_eq!(
            fadt_io_block(&old, FadtBlock::Pm1aCnt).map(|b| b.port),
            Some(0x604)
        );
        assert_eq!(fadt_facs_phys(&old), Some(0x7FEB_1000));
        old[..4].copy_from_slice(b"APIC");
        assert_eq!(fadt_io_block(&old, FadtBlock::Pm1aCnt), None);
        assert_eq!(fadt_facs_phys(&old), None);
    }

    /// `fadt` with `RESET_REG_SUP` set and its `RESET_REG` the 8-bit register
    /// of `space` at `address`, with `RESET_VALUE` `value`.
    fn with_reset(mut fadt: Vec<u8>, space: u8, address: u64, value: u8) -> Vec<u8>
    {
        let flags = read_u32(&fadt, FADT_OFF_FLAGS) | FADT_FLAG_RESET_REG_SUP;
        fadt[FADT_OFF_FLAGS..FADT_OFF_FLAGS + 4].copy_from_slice(&flags.to_le_bytes());
        fadt[FADT_OFF_RESET_REG..FADT_OFF_RESET_REG + GAS_LEN].fill(0);
        fadt[FADT_OFF_RESET_REG] = space;
        fadt[FADT_OFF_RESET_REG + 1] = 8;
        fadt[FADT_OFF_RESET_REG + 4..FADT_OFF_RESET_REG + 12]
            .copy_from_slice(&address.to_le_bytes());
        fadt[FADT_OFF_RESET_VALUE] = value;
        fadt
    }

    // Defect caught: a RESET_REG in the memory space withheld (a
    // hardware-reduced platform, such as QEMU's microvm, places it there
    // beside its sleep registers), or one read from the wrong offset, in the
    // wrong space, or with the wrong value.
    #[test]
    fn fadt_gives_its_reset_register_in_either_space()
    {
        let reset = |space, address, value| {
            Some(ResetRegister {
                register: FixedRegister { space, address },
                value,
            })
        };
        // q35: port 0xCF9, value 6.
        assert_eq!(
            fadt_reset_register(&q35_fadt(0)),
            reset(Space::Io, 0xCF9, 6)
        );
        // A hardware-reduced FADT whose RESET_REG is a byte of memory, as
        // microvm's generic event device places it, value 0x42.
        let reduced = with_reset(
            reduced_fadt(GAS_SPACE_MEMORY, 0xFEA0_0200, 0xFEA0_0201),
            GAS_SPACE_MEMORY,
            0xFEA0_0202,
            0x42,
        );
        assert_eq!(
            fadt_reset_register(&reduced),
            reset(Space::Memory, 0xFEA0_0202, 0x42)
        );
        // A memory RESET_REG on a platform that is not hardware-reduced.
        let legacy = with_reset(q35_fadt(0), GAS_SPACE_MEMORY, 0xFED0_0000, 1);
        assert_eq!(
            fadt_reset_register(&legacy),
            reset(Space::Memory, 0xFED0_0000, 1)
        );
        // The byte access size is accepted as the undefined one is.
        let mut t = reduced.clone();
        t[FADT_OFF_RESET_REG + 3] = GAS_ACCESS_BYTE;
        assert_eq!(
            fadt_reset_register(&t),
            reset(Space::Memory, 0xFEA0_0202, 0x42)
        );
        // An I/O RESET_REG is a port whatever its bit width, bit offset and
        // access size, which firmware is known to give wrong.
        for (off, v) in [(1, 16), (1, 0), (2, 1), (3, 2)]
        {
            let mut t = q35_fadt(0);
            t[FADT_OFF_RESET_REG + off] = v;
            assert_eq!(
                fadt_reset_register(&t),
                reset(Space::Io, 0xCF9, 6),
                "field {off} = {v}"
            );
        }
        // An ACPI 2.0 FADT of 129 bytes reaches RESET_VALUE.
        let mut t = reduced;
        t[SDT_OFF_LENGTH..SDT_OFF_LENGTH + 4].copy_from_slice(&129u32.to_le_bytes());
        assert!(fadt_reset_register(&t).is_some());
    }

    // Defect caught: a RESET_REG served when the FADT does not support it,
    // from a field the table does not reach, at a zero or out-of-range port,
    // or in memory when it is not the specification's 8-bit register.
    #[test]
    fn a_reset_register_is_withheld_unless_supported_reached_and_well_formed()
    {
        let good = with_reset(q35_fadt(0), GAS_SPACE_MEMORY, 0xFEA0_0202, 0x42);
        assert!(fadt_reset_register(&good).is_some());
        // RESET_REG_SUP clear.
        let mut t = good.clone();
        let flags = read_u32(&t, FADT_OFF_FLAGS) & !FADT_FLAG_RESET_REG_SUP;
        t[FADT_OFF_FLAGS..FADT_OFF_FLAGS + 4].copy_from_slice(&flags.to_le_bytes());
        assert_eq!(fadt_reset_register(&t), None);
        // The reported length, or the slice, stops before RESET_VALUE.
        let mut t = good.clone();
        t[SDT_OFF_LENGTH..SDT_OFF_LENGTH + 4].copy_from_slice(&128u32.to_le_bytes());
        assert_eq!(fadt_reset_register(&t), None);
        assert_eq!(fadt_reset_register(&good[..128]), None);
        // Each malformed field of the structure.
        let field = |off: usize, v: u8| {
            let mut t = good.clone();
            t[FADT_OFF_RESET_REG + off] = v;
            fadt_reset_register(&t)
        };
        assert_eq!(field(0, 2), None, "PCI configuration space");
        assert_eq!(field(1, 16), None, "a 16-bit register");
        assert_eq!(field(1, 0), None, "no bit width");
        assert_eq!(field(2, 1), None, "a bit offset");
        assert_eq!(field(3, 2), None, "a word access");
        assert_eq!(
            fadt_reset_register(&with_reset(q35_fadt(0), GAS_SPACE_MEMORY, 0, 0x42)),
            None,
            "a zero address"
        );
        assert_eq!(
            fadt_reset_register(&with_reset(q35_fadt(0), GAS_SPACE_IO, 0x1_0000, 6)),
            None,
            "a port past 0xFFFF"
        );
        assert_eq!(
            fadt_reset_register(&with_reset(q35_fadt(0), GAS_SPACE_IO, 0, 6)),
            None,
            "a zero port"
        );
        let mut t = good;
        t[..4].copy_from_slice(b"APIC");
        assert_eq!(fadt_reset_register(&t), None);
    }

    /// The checked-in seed `name` of the `firmware-tables` fuzz target.
    fn seed(name: &str) -> Vec<u8>
    {
        let root =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("fuzz/firmware-tables/seeds");
        std::fs::read(root.join(name)).unwrap()
    }

    // Defect caught: a change to a decoder that changes what QEMU's q35 FADT
    // decodes to.
    #[test]
    fn the_q35_seed_decodes_to_its_fields()
    {
        let q35 = seed("fadt-q35");
        assert_eq!(fadt_rtc_registers(&q35), Some([0, 0, 0x32]));
        assert_eq!(fadt_dsdt_phys(&q35), Some(0x7FFE_0040));
        assert_eq!(fadt_facs_phys(&q35), Some(0x7FFE_0000));
        assert_eq!(fadt_sci_int(&q35), Some(9));
        let block = |block| fadt_io_block(&q35, block);
        assert_eq!(
            block(FadtBlock::Pm1aEvt),
            Some(IoBlock {
                port: 0x600,
                count: 4,
                value: 0
            })
        );
        assert_eq!(
            block(FadtBlock::Pm1aCnt),
            Some(IoBlock {
                port: 0x604,
                count: 2,
                value: 0
            })
        );
        assert_eq!(
            block(FadtBlock::Gpe0),
            Some(IoBlock {
                port: 0x620,
                count: 16,
                value: 0
            })
        );
        assert_eq!(
            block(FadtBlock::SmiCmd),
            Some(IoBlock {
                port: 0xB2,
                count: 1,
                value: 0xF1
            })
        );
        assert_eq!(fadt_sleep_register(&q35, SleepRegister::Control), None);
        assert_eq!(fadt_sleep_register(&q35, SleepRegister::Status), None);
        assert_eq!(
            fadt_reset_register(&q35),
            Some(ResetRegister {
                register: FixedRegister {
                    space: Space::Io,
                    address: 0xCF9
                },
                value: 0xF,
            })
        );
    }

    // Defect caught: a change to a decoder that changes what the
    // hardware-reduced seed decodes to.
    #[test]
    fn the_hardware_reduced_seed_decodes_to_its_fields()
    {
        let reduced = seed("fadt-hardware-reduced");
        assert_eq!(fadt_rtc_registers(&reduced), None);
        assert_eq!(fadt_dsdt_phys(&reduced), Some(0x8000_1000));
        assert_eq!(fadt_facs_phys(&reduced), None);
        assert_eq!(fadt_sci_int(&reduced), None);
        for block in [
            FadtBlock::Pm1aEvt,
            FadtBlock::Pm1aCnt,
            FadtBlock::Gpe0,
            FadtBlock::SmiCmd,
        ]
        {
            assert_eq!(fadt_io_block(&reduced, block), None, "{block:?}");
        }
        assert_eq!(
            fadt_sleep_register(&reduced, SleepRegister::Control),
            Some(FixedRegister {
                space: Space::Memory,
                address: 0x10_0004
            })
        );
        assert_eq!(
            fadt_sleep_register(&reduced, SleepRegister::Status),
            Some(FixedRegister {
                space: Space::Io,
                address: 0x3000
            })
        );
        assert_eq!(
            fadt_reset_register(&reduced),
            Some(ResetRegister {
                register: FixedRegister {
                    space: Space::Memory,
                    address: 0x10_0000
                },
                value: 0x55,
            })
        );
    }
}

/// The proof of the property's check of the FADT's decoders (docs/testing.md
/// § Bounded verification): the table is read at fixed offsets, so it is
/// proven whole on every input up to its bound, and nothing of it lies outside
/// the proof.
#[cfg(kani)]
mod proofs
{
    use crate::property::fadt as property;

    /// Every input of at most 269 bytes holds the FADT decoders' contract:
    /// 268 bytes reach `SLEEP_STATUS_REG`, the last field read, so every
    /// field is reached, cut short and refused at every length field. The
    /// loops are the compare of the 4-byte signature and the walks over the
    /// 4 register blocks and the 2 sleep registers.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_fadt_reads_as_its_fields()
    {
        let bytes: [u8; 269] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        property::fadt_holds(&bytes[..len]);
    }
}
