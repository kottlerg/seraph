// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/firmware-tables/src/property/fadt.rs

//! The check of [`crate::fadt`]: the FADT's fields, read from ACPI 6.5
//! § 5.2.9 and § 4.8.3.7.

use super::{byte, bytes_at, le16, le32, le64, table};
use crate::fadt::{
    self, FadtBlock, FixedRegister, IoBlock, Pm1Control, ResetRegister, SleepRegister, Space,
};

/// The FADT's fields, read from the table `input` holds when it is signed
/// `FACP` (its bytes up to its reported length, bounded by the slice); every
/// read is `None` for another table or a field the table does not reach.
struct Fadt<'a>(Option<&'a [u8]>);

impl Fadt<'_>
{
    fn u8(&self, at: usize) -> Option<u8>
    {
        self.0.and_then(|t| byte(t, at))
    }

    fn u16(&self, at: usize) -> Option<u16>
    {
        self.0.and_then(|t| le16(t, at))
    }

    fn u32(&self, at: usize) -> Option<u32>
    {
        self.0.and_then(|t| le32(t, at))
    }

    fn u64(&self, at: usize) -> Option<u64>
    {
        self.0.and_then(|t| le64(t, at))
    }

    fn gas(&self, at: usize) -> Option<[u8; 12]>
    {
        self.0.and_then(|t| bytes_at(t, at))
    }

    /// The 64-bit address at `wide` when it is not zero, else the 32-bit one
    /// at `narrow` when it is not zero.
    fn address(&self, wide: usize, narrow: usize) -> Option<u64>
    {
        self.u64(wide)
            .filter(|&a| a != 0)
            .or_else(|| self.u32(narrow).map(u64::from).filter(|&a| a != 0))
    }

    /// Whether `Flags` (the `u32` at 112) is read and sets `HW_REDUCED_ACPI`
    /// (bit 20).
    fn hardware_reduced(&self) -> Option<bool>
    {
        self.u32(112).map(|flags| flags & (1 << 20) != 0)
    }
}

/// The byte register a Generic Address Structure places: space 0 (memory) or
/// 1 (I/O), a bit width of 8, a bit offset of 0, an access size of 0 or 1, and
/// a non-zero address, a port no higher than 0xFFFF.
fn byte_register(gas: [u8; 12]) -> Option<FixedRegister>
{
    let [space, width, offset, access, ..] = gas;
    let space = match space
    {
        0 => Space::Memory,
        1 => Space::Io,
        _ => return None,
    };
    if width != 8 || offset != 0 || access > 1
    {
        return None;
    }
    let address = le64(&gas, 4)?;
    if address == 0 || (space == Space::Io && address > 0xFFFF)
    {
        return None;
    }
    Some(FixedRegister { space, address })
}

/// Where a FADT places the fixed register block at the `u32` port `port`,
/// with the port count at the byte `count` (one port when `None`) and the
/// value at the byte `value`: `None` on a hardware-reduced FADT, for a
/// field not reached, a zero port or one past 0xFFFF, a zero count, or a
/// block whose last port is past 0xFFFF.
fn io_block(
    fadt: &Fadt<'_>,
    port: usize,
    count: Option<usize>,
    value: Option<usize>,
) -> Option<IoBlock>
{
    if fadt.hardware_reduced() == Some(true)
    {
        return None;
    }
    let port = u16::try_from(fadt.u32(port)?)
        .ok()
        .filter(|&port| port != 0)?;
    let count = match count
    {
        Some(at) => u16::from(fadt.u8(at)?),
        None => 1,
    };
    let value = match value
    {
        Some(at) => fadt.u8(at)?,
        None => 0,
    };
    port.checked_add(count.checked_sub(1)?)?;
    Some(IoBlock { port, count, value })
}

/// The indices of the RTC's alarm day, alarm month and century registers are
/// the bytes at 106 to 108, unless each is zero, and the RTC's alarm wakes the
/// machine when `Flags` sets neither `FIX_RTC` (bit 6) nor `HW_REDUCED_ACPI`
/// (bit 20).
fn rtc_holds(input: &[u8], fadt: &Fadt<'_>)
{
    assert_eq!(
        fadt::fadt_rtc_registers(input),
        fadt.u8(106)
            .zip(fadt.u8(107))
            .zip(fadt.u8(108))
            .map(|((day, month), century)| [day, month, century])
            .filter(|indices| indices.iter().any(|&index| index != 0)),
        "the RTC's registers judged against their bytes"
    );
    assert_eq!(
        fadt::fadt_rtc_wakes(input),
        fadt.u32(112)
            .is_some_and(|flags| (flags >> 6) & 1 == 0 && (flags >> 20) & 1 == 0),
        "the RTC's wake judged against FIX_RTC and HW_REDUCED_ACPI"
    );
}

/// The FADT decoders read the fields of ACPI 6.5 § 5.2.9 at their offsets,
/// each within the table, with the refusals each documents.
pub(crate) fn fadt_holds(input: &[u8])
{
    let fadt = Fadt(table(input, *b"FACP"));
    rtc_holds(input, &fadt);
    assert_eq!(
        fadt::fadt_dsdt_phys(input),
        fadt.address(140, 40),
        "the DSDT's address judged against X_DSDT and DSDT"
    );
    assert_eq!(
        fadt::fadt_facs_phys(input),
        fadt.address(132, 36),
        "the FACS's address judged against X_FIRMWARE_CTRL and FIRMWARE_CTRL"
    );
    for (block, expected) in [
        (FadtBlock::Pm1aEvt, io_block(&fadt, 56, Some(88), None)),
        (FadtBlock::Pm1aCnt, io_block(&fadt, 64, Some(89), None)),
        (FadtBlock::Gpe0, io_block(&fadt, 80, Some(92), None)),
        (FadtBlock::SmiCmd, io_block(&fadt, 48, None, Some(52))),
    ]
    {
        assert_eq!(
            fadt::fadt_io_block(input, block),
            expected,
            "a fixed register block judged against its fields"
        );
    }
    let pm1 = io_block(&fadt, 64, Some(89), None)
        .filter(|a| a.count >= 2)
        .and_then(|a| {
            let b = match fadt.u32(68)?
            {
                0 => None,
                port if port < 0xFFFF => u16::try_from(port).ok(),
                _ => return None,
            };
            Some(Pm1Control { a: a.port, b })
        });
    assert_eq!(
        fadt::fadt_pm1_control(input),
        pm1,
        "the PM1 control registers judged against PM1a_CNT_BLK, PM1b_CNT_BLK and PM1_CNT_LEN"
    );
    for (register, at) in [(SleepRegister::Control, 244), (SleepRegister::Status, 256)]
    {
        let expected = if fadt.hardware_reduced() == Some(true)
        {
            fadt.gas(at).and_then(byte_register)
        }
        else
        {
            None
        };
        assert_eq!(
            fadt::fadt_sleep_register(input, register),
            expected,
            "a sleep register judged against its Generic Address Structure"
        );
    }
    let reset = fadt.u8(128).and_then(|value| {
        if fadt.u32(112)? & (1 << 10) == 0
        {
            return None;
        }
        let gas = fadt.gas(116)?;
        let register = if gas.first() == Some(&1)
        {
            let address = le64(&gas, 4).filter(|&a| a != 0 && a <= 0xFFFF)?;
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
    });
    assert_eq!(
        fadt::fadt_reset_register(input),
        reset,
        "RESET_REG judged against its Generic Address Structure and RESET_VALUE"
    );
    let sci = if fadt.hardware_reduced() == Some(false)
    {
        fadt.u16(46).filter(|&sci| sci != 0)
    }
    else
    {
        None
    };
    assert_eq!(
        fadt::fadt_sci_int(input),
        sci,
        "SCI_INT judged against its field"
    );
}
