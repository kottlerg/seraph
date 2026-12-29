// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/flr.rs

//! The PCI Express Function Level Reset of a withdrawal: the check that a
//! function supports one, its initiation, and, once its completion time has
//! passed, the restoring of what it cleared and the next driver needs.
//!
//! The reset returns the function's configuration registers to their initial
//! values (PCI Express Base Specification r4.0 § 6.6.2), its BARs to 0 among
//! them. devmgr places no BAR of a function at a bind: the caps the next
//! driver is given cover the addresses recorded when the function was
//! scanned or placed, so the reset keeps the BARs, and Device Control, whose
//! payload and request sizes the firmware matched to the function's link
//! partner. devmgr maps the function's configuration page and waits; this
//! module reaches it only through [`Registers`].

use crate::pci;

/// Offset of the first BAR in a type-0 configuration header.
const BARS_AT: u16 = 0x10;
/// The BAR registers of a type-0 configuration header.
const BARS: usize = 6;
/// Offset of the Header Type register.
const HEADER_TYPE: u16 = 0x0E;
/// The Command register's I/O Space Enable and Memory Space Enable.
const COMMAND_DECODE: u16 = (1 << 0) | pci::COMMAND_MEMORY;

/// Access to the configuration registers of one function. A read outside the
/// configuration space gives all ones, as one of a function that does not
/// answer, and a write there is dropped.
pub trait Registers
{
    /// Read the byte at `offset`.
    fn read8(&self, offset: u16) -> u8;
    /// Read the 16-bit register at `offset`.
    fn read16(&self, offset: u16) -> u16;
    /// Read the 32-bit register at `offset`.
    fn read32(&self, offset: u16) -> u32;
    /// Write the 16-bit register at `offset`.
    fn write16(&self, offset: u16, value: u16);
    /// Write the 32-bit register at `offset`.
    fn write32(&self, offset: u16, value: u32);
}

/// What a reset keeps of the function's registers, read before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kept
{
    bars: [u32; BARS],
    /// Device Control, and its offset.
    control: (u16, u16),
}

/// Why a reset is not confirmed ([`complete`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unconfirmed
{
    /// The function does not answer after the completion time.
    NoAnswer,
    /// Its BARs do not read back as they were before the reset, so it does
    /// not decode its registers where a next driver would look for them.
    BarsLost,
}

impl core::fmt::Display for Unconfirmed
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        f.write_str(match self
        {
            Self::NoAnswer => "the device does not answer after it",
            Self::BarsLost => "the device's BARs are not restored after it",
        })
    }
}

/// The offset of BAR register `index`.
fn bar_at(index: usize) -> u16
{
    u16::try_from(index)
        .unwrap_or(u16::MAX)
        .saturating_mul(4)
        .saturating_add(BARS_AT)
}

/// The BAR registers as they read now.
fn read_bars(regs: &impl Registers) -> [u32; BARS]
{
    core::array::from_fn(|index| regs.read32(bar_at(index)))
}

/// The offset of the PCI Express capability of a function that offers the
/// reset: Device Capabilities names it ([`pci::flr_capable`]) and the header is
/// type 0 (a function that has the reset is an endpoint, § 6.6.2).
fn offering(regs: &impl Registers) -> Option<u16>
{
    let express = pci::find_capability(regs.read16(pci::STATUS), pci::CAP_ID_PCI_EXPRESS, |at| {
        regs.read8(at)
    })?;
    let capabilities = regs.read32(express.checked_add(pci::PCIE_DEVICE_CAPABILITIES)?);
    // Bit 7 of the register says the device has further functions.
    if !pci::flr_capable(capabilities) || regs.read8(HEADER_TYPE) & 0x7F != 0
    {
        return None;
    }
    Some(express)
}

/// Whether the function `regs` reaches offers a Function Level Reset, which
/// [`initiate`] then begins. Writes nothing.
pub fn offered(regs: &impl Registers) -> bool
{
    offering(regs).is_some()
}

/// Initiate a Function Level Reset of the function `regs` reaches: set
/// Initiate Function Level Reset in Device Control. Returns what [`complete`]
/// restores; `None`, with nothing written, when the function does not offer
/// the reset ([`offered`]). The caller waits
/// [`pci::FLR_COMPLETION_MS`] before it touches the function again.
pub fn initiate(regs: &impl Registers) -> Option<Kept>
{
    let control_at = offering(regs)?.checked_add(pci::PCIE_DEVICE_CONTROL)?;
    let control = regs.read16(control_at);
    let kept = Kept {
        bars: read_bars(regs),
        control: (control_at, control & !pci::PCIE_DEVCTL_INITIATE_FLR),
    };
    regs.write16(control_at, control | pci::PCIE_DEVCTL_INITIATE_FLR);
    Some(kept)
}

/// Complete the reset [`initiate`] began, once its completion time has
/// passed: check that the function answers ([`pci::flr_completed`]), then
/// write back what `kept` holds, with the function's I/O and memory decode
/// off, as the reset leaves it, so it decodes no half-written BAR; the next
/// bind turns its memory decode on.
///
/// # Errors
/// [`Unconfirmed::NoAnswer`], with nothing written, when the function does not
/// answer; [`Unconfirmed::BarsLost`] when a BAR does not read back as written.
pub fn complete(regs: &impl Registers, kept: &Kept) -> Result<(), Unconfirmed>
{
    if !pci::flr_completed(regs.read16(pci::VENDOR_ID))
    {
        return Err(Unconfirmed::NoAnswer);
    }
    let command = regs.read16(pci::COMMAND);
    if command & COMMAND_DECODE != 0
    {
        regs.write16(pci::COMMAND, command & !COMMAND_DECODE);
    }
    for (index, &bar) in kept.bars.iter().enumerate()
    {
        regs.write32(bar_at(index), bar);
    }
    let (control_at, control) = kept.control;
    regs.write16(control_at, control);
    if read_bars(regs) == kept.bars
    {
        Ok(())
    }
    else
    {
        Err(Unconfirmed::BarsLost)
    }
}

#[cfg(test)]
mod tests
{
    use std::cell::{Cell, RefCell};

    use super::*;

    /// Where the function's PCI Express capability lies.
    const EXPRESS: u16 = 0x80;
    const CONTROL: u16 = EXPRESS + pci::PCIE_DEVICE_CONTROL;
    /// A 32-bit memory BAR, an I/O BAR, and a 64-bit prefetchable BAR.
    const PLACED: [u32; BARS] = [0x8000_0000, 0x0000_C001, 0x0000_000C, 0x0000_0001, 0, 0];
    /// The address bits each BAR register implements, and its type bits.
    const WRITABLE: [(u32, u32); BARS] = [
        (0xFFFF_F000, 0),
        (0xFFFF_FFE0, 1),
        (0xFFFF_0000, 0xC),
        (0xFFFF_FFFF, 0),
        (0, 0),
        (0, 0),
    ];

    /// A function that resets as § 6.6.2 has it when Initiate Function Level
    /// Reset is written.
    struct Function
    {
        bytes: RefCell<[u8; 256]>,
        /// Whether its BAR registers take writes.
        bars_hold: bool,
        /// Whether it answers after the reset.
        answers: bool,
        resets: Cell<u32>,
        /// The Command register's decode bits at each BAR write.
        decode_at_write: RefCell<Vec<u16>>,
    }

    impl Function
    {
        fn new() -> Self
        {
            let function = Self {
                bytes: RefCell::new([0; 256]),
                bars_hold: true,
                answers: true,
                resets: Cell::new(0),
                decode_at_write: RefCell::new(Vec::new()),
            };
            function.put(pci::VENDOR_ID, &0x1AF4u16.to_le_bytes());
            function.put(pci::STATUS, &pci::STATUS_CAPABILITIES_LIST.to_le_bytes());
            function.put(pci::CAPABILITIES_POINTER, &[EXPRESS.to_le_bytes()[0]]);
            function.put(EXPRESS, &[pci::CAP_ID_PCI_EXPRESS, 0]);
            function.put(
                EXPRESS + pci::PCIE_DEVICE_CAPABILITIES,
                &pci::PCIE_DEVCAP_FLR.to_le_bytes(),
            );
            for (index, bar) in PLACED.iter().enumerate()
            {
                function.put(bar_at(index), &bar.to_le_bytes());
            }
            function.put(pci::COMMAND, &0x0007u16.to_le_bytes());
            function.put(CONTROL, &0x2850u16.to_le_bytes());
            function
        }

        fn put(&self, offset: u16, value: &[u8])
        {
            let at = usize::from(offset);
            self.bytes.borrow_mut()[at..at + value.len()].copy_from_slice(value);
        }

        fn reset(&self)
        {
            self.resets.set(self.resets.get() + 1);
            for (index, (_, kind)) in WRITABLE.iter().enumerate()
            {
                self.put(bar_at(index), &kind.to_le_bytes());
            }
            self.put(pci::COMMAND, &[0; 2]);
            self.put(CONTROL, &0x2810u16.to_le_bytes());
            if !self.answers
            {
                self.bytes.borrow_mut().fill(0xFF);
            }
        }
    }

    impl Registers for Function
    {
        fn read8(&self, offset: u16) -> u8
        {
            self.bytes.borrow()[usize::from(offset)]
        }

        fn read16(&self, offset: u16) -> u16
        {
            u16::from_le_bytes([self.read8(offset), self.read8(offset + 1)])
        }

        fn read32(&self, offset: u16) -> u32
        {
            u32::from(self.read16(offset)) | (u32::from(self.read16(offset + 2)) << 16)
        }

        fn write16(&self, offset: u16, value: u16)
        {
            if offset == CONTROL && value & pci::PCIE_DEVCTL_INITIATE_FLR != 0
            {
                self.reset();
                return;
            }
            self.put(offset, &value.to_le_bytes());
        }

        fn write32(&self, offset: u16, value: u32)
        {
            let index = usize::from((offset - BARS_AT) / 4);
            let (mask, kind) = WRITABLE[index];
            self.decode_at_write
                .borrow_mut()
                .push(self.read16(pci::COMMAND) & COMMAND_DECODE);
            if self.bars_hold
            {
                self.put(offset, &((value & mask) | kind).to_le_bytes());
            }
        }
    }

    // Defect caught: a reset reported complete with the function's BARs at 0,
    // so the next driver's registers are decoded nowhere.
    #[test]
    fn a_reset_function_keeps_its_bars_and_device_control()
    {
        let function = Function::new();
        let kept = initiate(&function).expect("the function supports the reset");
        assert_eq!(function.resets.get(), 1);
        assert_ne!(read_bars(&function), PLACED, "the reset cleared the BARs");
        assert_eq!(complete(&function, &kept), Ok(()));
        assert_eq!(read_bars(&function), PLACED);
        assert_eq!(function.read16(CONTROL), 0x2850);
        assert_eq!(function.resets.get(), 1, "the restoring resets nothing");
        assert_eq!(function.read16(pci::COMMAND), 0, "decode is left off");
    }

    // A function that kept its Command register decodes no half-written BAR.
    #[test]
    fn bars_are_written_with_decode_off()
    {
        let function = Function::new();
        let kept = initiate(&function).expect("the function supports the reset");
        function.put(pci::COMMAND, &0x0403u16.to_le_bytes());
        assert_eq!(complete(&function, &kept), Ok(()));
        assert_eq!(*function.decode_at_write.borrow(), [0; BARS]);
        assert_eq!(function.read16(pci::COMMAND), 0x0400);
    }

    #[test]
    fn a_function_that_loses_its_bars_is_not_confirmed()
    {
        let mut function = Function::new();
        function.bars_hold = false;
        let kept = initiate(&function).expect("the function supports the reset");
        assert_eq!(complete(&function, &kept), Err(Unconfirmed::BarsLost));
    }

    #[test]
    fn a_function_that_does_not_answer_is_not_confirmed()
    {
        let mut function = Function::new();
        function.answers = false;
        let kept = initiate(&function).expect("the function supports the reset");
        assert_eq!(complete(&function, &kept), Err(Unconfirmed::NoAnswer));
        assert!(function.decode_at_write.borrow().is_empty());
    }

    #[test]
    fn a_function_without_the_reset_is_left_alone()
    {
        let without = Function::new();
        without.put(EXPRESS + pci::PCIE_DEVICE_CAPABILITIES, &[0; 4]);
        let no_list = Function::new();
        no_list.put(pci::STATUS, &[0; 2]);
        // A type-1 header holds bus numbers where a type-0 one has BARs.
        let bridge = Function::new();
        bridge.put(HEADER_TYPE, &[1]);
        for function in [without, no_list, bridge]
        {
            assert!(!offered(&function));
            assert_eq!(initiate(&function), None);
            assert_eq!(function.resets.get(), 0);
            assert_eq!(read_bars(&function), PLACED);
        }
        // The multi-function bit is no header type.
        let multi = Function::new();
        multi.put(HEADER_TYPE, &[0x80]);
        assert!(offered(&multi));
        assert_eq!(multi.resets.get(), 0, "the look resets nothing");
        assert!(initiate(&multi).is_some());
    }
}
