// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/x86_64/sleep.rs

//! The x86-64 half of `SYS_SYSTEM_SLEEP` (`syscall::sleep`): the sleep
//! registers, the capability that authorises a sleep, and the operand.
//!
//! The bootloader reads the registers from the FADT into `BootInfo.sleep`, and
//! Phase 6 accepts the record or drops it whole ([`init`]); the kernel reads no
//! ACPI table. The authority is a capability over the sleep control register,
//! `IoPort` or `Mmio` as the register's space is, since its holder can already
//! end the machine by writing that register.

#[cfg(not(test))]
use core::cell::UnsafeCell;

#[cfg(not(test))]
use boot_protocol::{MemoryMapEntry, SleepRegisters};
use boot_protocol::{SLEEP_SPACE_IO, SLEEP_SPACE_MEMORY, SleepDefect, SleepRegister};
#[cfg(not(test))]
use syscall::SyscallError;

#[cfg(not(test))]
use crate::cap::cspace::CSpace;
#[cfg(not(test))]
use crate::cap::object::{IoPortObject, MmioObject};
#[cfg(not(test))]
use crate::cap::slot::{CapTag, IoPortRights, MmioRights};
#[cfg(not(test))]
use crate::syscall::{PinnedCap, pin_slot};

/// The accepted sleep registers.
///
/// # Safety
/// Written at most once, by [`init`], single-threaded in Phase 6, before any
/// syscall and any other CPU can read it.
#[cfg(not(test))]
struct RegistersCell(UnsafeCell<SleepRegisters>);

// SAFETY: see `RegistersCell`: the one write precedes every reader, and the
// contents are integers.
#[cfg(not(test))]
unsafe impl Sync for RegistersCell {}

#[cfg(not(test))]
static REGISTERS: RegistersCell = RegistersCell(UnsafeCell::new(SleepRegisters::NONE));

/// The accepted sleep registers, or `SleepRegisters::NONE`.
#[cfg(not(test))]
fn registers() -> &'static SleepRegisters
{
    // SAFETY: `RegistersCell`'s contract: no write follows the first read.
    unsafe { &*REGISTERS.0.get() }
}

/// The words a refusal line gives for `defect`.
fn defect_words(defect: SleepDefect) -> &'static str
{
    match defect
    {
        SleepDefect::UnknownKind => "unknown kind",
        SleepDefect::BadRegister => "bad register",
        SleepDefect::BadFacs => "bad FACS address",
        SleepDefect::FacsExposed => "FACS inside memory a capability covers",
    }
}

/// Phase 6: accept `record` when `SleepRegisters::check` passes it against the
/// memory map and `minted`, the ranges Phase 7 mints capabilities over apart
/// from the map (`platform::init_sleep`), or drop it with one line naming the defect, so that the platform has no sleep.
///
/// # Safety
/// Called at most once, single-threaded, before the first syscall.
#[cfg(not(test))]
pub unsafe fn init(
    record: &SleepRegisters,
    map: &[MemoryMapEntry],
    minted: impl Iterator<Item = (u64, u64)>,
)
{
    if !record.is_present()
    {
        crate::kprintln!(info: "sleep: the firmware names no sleep registers");
        return;
    }
    if let Err(defect) = record.check(map, minted)
    {
        crate::kprintln!(warn: "sleep: registers refused, {}", defect_words(defect));
        return;
    }
    // SAFETY: the one write `RegistersCell` allows (contract).
    unsafe { *REGISTERS.0.get() = *record };
}

/// The two `SLP_TYP` values of the state to enter.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the values are written to the control registers by the entry, which the resume path brings (#1934)"
    )
)]
pub struct Operand
{
    /// `SLP_TYPa`: for `PM1a_CNT_BLK`, or `SLEEP_CONTROL_REG`.
    type_a: u8,
    /// `SLP_TYPb`: for `PM1b_CNT_BLK`, where the platform has one.
    type_b: u8,
}

/// Decode the operand word, or `None` when a bit outside the two values is set.
pub fn operand(word: u64) -> Option<Operand>
{
    let (type_a, type_b) = syscall::sleep_types(word)?;
    Some(Operand { type_a, type_b })
}

/// The registers a capability reaches: `size` ports or bytes from `base` in
/// `space` (`SLEEP_SPACE_*`).
#[derive(Clone, Copy)]
struct Reach
{
    space: u32,
    base: u64,
    size: u64,
}

impl Reach
{
    /// Whether the `width` bytes of `register` all lie in the range.
    fn covers(&self, register: &SleepRegister, width: u64) -> bool
    {
        let end = register.address.checked_add(width);
        let limit = self.base.checked_add(self.size);
        self.space == register.space
            && register.address >= self.base
            && end.zip(limit).is_some_and(|(end, limit)| end <= limit)
    }
}

/// A capability of a type, and with the rights, that lets its holder write a
/// sleep control register it covers.
#[cfg(not(test))]
pub struct Authority
{
    reach: Reach,
    /// Holds the object for the call.
    _pin: PinnedCap,
}

/// Resolve `handle`: an `IoPort` capability with the Use right, or an `Mmio`
/// capability with the Map and Write rights.
///
/// # Errors
/// `InvalidCapability` for no capability or another type,
/// `InsufficientRights` without the type's rights.
///
/// # Safety
/// As for `syscall::pin_slot`.
#[cfg(not(test))]
pub unsafe fn authority(cspace: *mut CSpace, handle: u64) -> Result<Authority, SyscallError>
{
    // SAFETY: forwarded caller contract.
    let pin = unsafe { pin_slot(cspace, handle) }?;
    let reach = match pin.tag
    {
        CapTag::IoPort =>
        {
            let object = pin.object_with(IoPortRights::USE)?.cast::<IoPortObject>();
            // SAFETY: tag confirmed IoPort; the object is an IoPortObject,
            // which `pin` holds.
            let ports = unsafe { object.as_ref() };
            Reach {
                space: SLEEP_SPACE_IO,
                base: u64::from(ports.base),
                size: u64::from(ports.port_count()),
            }
        }
        CapTag::Mmio =>
        {
            let object = pin
                .object_with(MmioRights::MAP | MmioRights::WRITE)?
                .cast::<MmioObject>();
            // SAFETY: tag confirmed Mmio; the object is an MmioObject, which
            // `pin` holds.
            let range = unsafe { object.as_ref() };
            Reach {
                space: SLEEP_SPACE_MEMORY,
                base: range.base,
                size: range.size,
            }
        }
        CapTag::Null
        | CapTag::Memory
        | CapTag::AddressSpace
        | CapTag::Endpoint
        | CapTag::Notification
        | CapTag::EventQueue
        | CapTag::Interrupt
        | CapTag::Thread
        | CapTag::CSpace
        | CapTag::WaitSet
        | CapTag::SchedControl
        | CapTag::SbiControl
        | CapTag::EntropyControl
        | CapTag::KernelLog
        | CapTag::PmuControl => return Err(SyscallError::InvalidCapability),
    };
    Ok(Authority { reach, _pin: pin })
}

/// Whether the firmware named sleep registers the kernel accepted.
#[cfg(not(test))]
pub fn can_sleep() -> bool
{
    registers().is_present()
}

/// Whether `authority` covers the whole sleep control register: `PM1a_CNT_BLK`
/// on fixed hardware, `SLEEP_CONTROL_REG` on hardware-reduced ACPI. `PM1b_CNT_BLK`
/// is not asked for: a sleep needs both writes, and the caller names only its
/// type.
#[cfg(not(test))]
pub fn covers(authority: &Authority) -> bool
{
    let registers = registers();
    authority
        .reach
        .covers(&registers.control, registers.control_width())
}

/// The entry, reached with every other CPU stopped. It refuses with `NotSupported`
/// and writes nothing: the machine has no resume path yet, and a sleep without one
/// ends the system (#1934).
///
/// # Safety
/// Ring 0 on the boot CPU with interrupts disabled; `_page` is the startup page's
/// physical address, mapped there, with this CPU's start parameters.
#[cfg(not(test))]
pub unsafe fn enter(_operand: Operand, _page: u64) -> SyscallError
{
    SyscallError::NotSupported
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect guarded: a stray bit accepted, which a later meaning of it would
    // turn into a request its caller never made.
    #[test]
    fn the_operand_is_two_sleep_types_and_nothing_else()
    {
        assert_eq!(
            operand(0x0305),
            Some(Operand {
                type_a: 5,
                type_b: 3
            })
        );
        assert_eq!(operand(8), None);
        assert_eq!(operand(1 << 63), None);
    }

    // Defect guarded: a capability over part of the register, over the
    // register's address in the other space, or over a range that wraps, taken
    // as the authority over it.
    #[test]
    fn a_range_covers_the_register_only_whole_and_in_its_space()
    {
        let ports = |base, size| Reach {
            space: SLEEP_SPACE_IO,
            base,
            size,
        };
        let pm1 = SleepRegister::io(0x604);
        assert!(ports(0, 0x1_0000).covers(&pm1, 2));
        assert!(ports(0x604, 2).covers(&pm1, 2));
        assert!(!ports(0x604, 1).covers(&pm1, 2));
        assert!(!ports(0x605, 8).covers(&pm1, 2));
        assert!(!ports(0x600, 4).covers(&pm1, 2));
        let memory = Reach {
            space: SLEEP_SPACE_MEMORY,
            base: 0,
            size: 0x1000,
        };
        assert!(!memory.covers(&pm1, 2));
        assert!(memory.covers(&SleepRegister::memory(0xFFF), 1));
        assert!(!memory.covers(&SleepRegister::memory(0x1000), 1));
        assert!(!memory.covers(&SleepRegister::memory(u64::MAX), 1));
        assert!(!ports(0x604, u64::MAX).covers(&pm1, 2));
    }

    #[test]
    fn every_defect_has_its_own_words()
    {
        let words = [
            SleepDefect::UnknownKind,
            SleepDefect::BadRegister,
            SleepDefect::BadFacs,
            SleepDefect::FacsExposed,
        ]
        .map(defect_words);
        for (i, word) in words.iter().enumerate()
        {
            assert!(!words.iter().skip(i + 1).any(|other| other == word));
        }
    }
}
