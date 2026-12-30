// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/arch/x86_64/sleep.rs

//! The x86-64 half of `SYS_SYSTEM_SLEEP` (`syscall::sleep`): the sleep
//! registers, the capability that authorises a sleep, the operand, and the entry.
//!
//! The bootloader reads the registers from the FADT into `BootInfo.sleep`, and
//! Phase 6 accepts the record or drops it whole ([`init`]); the kernel reads no
//! ACPI table. The authority is a capability over the sleep control register,
//! `IoPort` or `Mmio` as the register's space is, since its holder can already
//! end the machine by writing that register.
//!
//! The firmware resumes the boot CPU in real mode at the address the entry leaves in
//! the FACS, the startup page, whose code is what a startup IPI runs
//! (`super::ap_trampoline`). A register in memory is one of the regions Phase 3 maps
//! uncacheable in the direct map ([`register_regions`]).

#[cfg(not(test))]
use core::cell::UnsafeCell;

#[cfg(not(test))]
use boot_protocol::{MemoryMapEntry, SleepRegisters};
use boot_protocol::{
    SLEEP_KIND_FIXED, SLEEP_SPACE_IO, SLEEP_SPACE_MEMORY, SleepDefect, SleepRegister,
};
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

/// Whether the page of the register at physical `address` fits the direct map at
/// `dm_base` below the lowest base of the kernel image.
fn fits_direct_map(address: u64, dm_base: u64) -> bool
{
    boot_protocol::layout::KERNEL_LINK_BASE
        .checked_sub(dm_base)
        .and_then(|room| room.checked_sub(address))
        .is_some_and(|rest| rest >= crate::mm::PAGE_SIZE as u64)
}

/// The registers of `record` that lie in memory, as the `(base, size)` regions Phase 3
/// maps uncacheable in the direct map at `dm_base` beside the interrupt controllers.
/// None for a record Phase 6 will refuse by `map`, and none that does not fit the
/// direct map.
#[cfg(not(test))]
pub fn register_regions(
    record: &SleepRegisters,
    map: &[MemoryMapEntry],
    dm_base: u64,
) -> impl Iterator<Item = (u64, u64)> + Clone + use<>
{
    let usable = record.is_present() && record.check(map, core::iter::empty()).is_ok();
    let width = record.control_width();
    [record.control, record.control_b, record.status]
        .into_iter()
        .filter(move |register| {
            usable
                && register.space == SLEEP_SPACE_MEMORY
                && fits_direct_map(register.address, dm_base)
        })
        .map(move |register| (register.address, width))
}

/// Phase 6: accept `record` when `SleepRegisters::check` passes it against the
/// memory map and `minted`, the ranges Phase 7 mints capabilities over apart
/// from the map (`platform::init_sleep`), and Phase 3 mapped its registers that lie
/// in memory ([`register_regions`]), or drop it with one line naming the defect, so
/// that the platform has no sleep.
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
    let unmapped = [record.control, record.control_b, record.status]
        .iter()
        .any(|register| {
            register.space == SLEEP_SPACE_MEMORY
                && !fits_direct_map(register.address, crate::mm::paging::direct_map_base())
        });
    if unmapped
    {
        crate::kprintln!(warn: "sleep: registers refused, past the direct map");
        return;
    }
    // SAFETY: the one write `RegistersCell` allows (contract).
    unsafe { *REGISTERS.0.get() = *record };
}

/// The two `SLP_TYP` values of the state to enter.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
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

// ── The entry ─────────────────────────────────────────────────────────────────

/// `PM1x_CNT`'s `SLP_TYP` field (bits 12:10): the state `SLP_EN` enters.
const PM1_TYPE_SHIFT: u16 = 10;
const PM1_TYPE: u16 = 7 << PM1_TYPE_SHIFT;
/// `PM1x_CNT`'s `SLP_EN` (bit 13): write-only, enters the state.
const PM1_ENABLE: u16 = 1 << 13;

/// `SLEEP_CONTROL_REG`'s `SLP_TYP` field (bits 4:2) and `SLP_EN` (bit 5).
const REDUCED_TYPE_SHIFT: u8 = 2;
const REDUCED_ENABLE: u8 = 1 << 5;
/// `SLEEP_STATUS_REG`'s `WAK_STS` (bit 7), cleared by a write of 1.
const REDUCED_WAKE_STATUS: u8 = 1 << 7;

/// Offsets in the FACS of the 32-bit firmware waking vector, which the firmware
/// enters in real mode, and of the 64-bit one, which it prefers when that is not 0.
const FACS_WAKING_VECTOR: u64 = 12;
const FACS_X_WAKING_VECTOR: u64 = 24;

/// How long the machine may take to go to sleep after the write. A machine still
/// running then ignored the sleep type. An estimate, not a measurement.
const ENTRY_BUDGET_US: u64 = 1_000_000;

/// `PM1x_CNT`'s value `current` with `sleep_type` selected and `SLP_EN` clear, every
/// other field kept.
const fn pm1_selecting(current: u16, sleep_type: u8) -> u16
{
    let selected = ((sleep_type as u16) << PM1_TYPE_SHIFT) & PM1_TYPE;
    (current & !(PM1_TYPE | PM1_ENABLE)) | selected
}

/// `SLEEP_CONTROL_REG`'s value that enters `sleep_type`.
const fn reduced_entering(sleep_type: u8) -> u8
{
    (sleep_type << REDUCED_TYPE_SHIFT) | REDUCED_ENABLE
}

/// Have the firmware resume the boot CPU at `vector`, a physical address below 1 MiB,
/// or nowhere for 0.
///
/// # Safety
/// The registers were accepted, so the FACS lies in memory the direct map covers and
/// no capability reaches, and nothing else in the kernel accesses it.
#[cfg(not(test))]
unsafe fn set_waking_vector(vector: u32)
{
    let facs = crate::mm::paging::phys_to_virt(registers().facs);
    #[expect(
        clippy::multiple_unsafe_ops_per_block,
        reason = "both writes are to the waking vectors of the one FACS"
    )]
    // SAFETY: both fields lie in the 64 bytes at `facs`, aligned to 64 (contract).
    unsafe {
        core::ptr::write_volatile(facs.wrapping_add(FACS_X_WAKING_VECTOR) as *mut u64, 0);
        core::ptr::write_volatile(facs.wrapping_add(FACS_WAKING_VECTOR) as *mut u32, vector);
    }
}

/// Write every dirty cache line back to memory, which alone keeps its contents
/// over the sleep.
#[cfg(not(test))]
fn write_back_caches()
{
    // SAFETY: ring 0; `wbinvd` changes no memory another agent sees.
    unsafe { core::arch::asm!("wbinvd", options(nostack, preserves_flags)) };
}

/// Read the 16-bit register at port `port`.
///
/// # Safety
/// Ring 0; `port` is an accepted `PM1x_CNT` register's.
#[cfg(not(test))]
unsafe fn read_pm1(port: u16) -> u16
{
    let value: u16;
    // SAFETY: a port read at ring 0 (contract).
    unsafe {
        core::arch::asm!("in ax, dx", in("dx") port, out("ax") value,
            options(nostack, nomem, preserves_flags));
    }
    value
}

/// Write `value` to the 16-bit register at port `port`. The compiler moves no memory
/// access across it: the machine may sleep on it.
///
/// # Safety
/// As for [`read_pm1`].
#[cfg(not(test))]
unsafe fn write_pm1(port: u16, value: u16)
{
    // SAFETY: a port write at ring 0 (contract).
    unsafe {
        core::arch::asm!("out dx, ax", in("dx") port, in("ax") value,
            options(nostack, preserves_flags));
    }
}

/// Write `value` to the byte register `register`, in either space.
///
/// # Safety
/// Ring 0; `register` is an accepted register of hardware-reduced ACPI.
#[cfg(not(test))]
unsafe fn write_reduced(register: SleepRegister, value: u8)
{
    if register.space == SLEEP_SPACE_MEMORY
    {
        let at = crate::mm::paging::phys_to_virt(register.address) as *mut u8;
        // SAFETY: Phase 3 mapped the register uncacheable in the direct map
        // (`register_regions`), which `init` checked.
        unsafe { core::ptr::write_volatile(at, value) };
    }
    else if let Ok(port) = u16::try_from(register.address)
    {
        // SAFETY: a port write at ring 0 (contract).
        unsafe { super::console::outb(port, value) };
    }
}

/// Enter the sleep the operand names and resume at the startup page `page`. Returns
/// only when the machine did not sleep, with the registers and the waking vector as
/// they were: `Interrupted` for a device interrupt the local APIC holds, which the
/// sleep would lose, and `NotSupported` when the machine still runs
/// [`ENTRY_BUDGET_US`] after the write.
///
/// On hardware-reduced ACPI it clears the wake status of an earlier sleep first. The
/// handover names no `PM1` status register, so on fixed hardware that is the ACPI
/// driver's (docs/power-management.md § The Sleep Entry).
///
/// # Safety
/// Ring 0 on the boot CPU with interrupts disabled and every other CPU stopped;
/// [`can_sleep`] holds; `page` is the startup page's physical address, below 1 MiB,
/// mapped there writable and executable, with this CPU's start parameters.
#[cfg(not(test))]
pub unsafe fn enter(operand: Operand, page: u64) -> SyscallError
{
    let Ok(vector) = u32::try_from(page)
    else
    {
        return SyscallError::NotSupported;
    };
    // SAFETY: `can_sleep` holds (contract).
    unsafe { set_waking_vector(vector) };
    let error = if registers().kind == SLEEP_KIND_FIXED
    {
        // SAFETY: the caller's contract, for a record of this kind.
        unsafe { enter_fixed(operand) }
    }
    else
    {
        // SAFETY: as above.
        unsafe { enter_reduced(operand) }
    };
    // SAFETY: as for the write above.
    unsafe { set_waking_vector(0) };
    if error == SyscallError::NotSupported
    {
        crate::kprintln!(
            warn: "sleep: the machine did not sleep, type_a={} type_b={}",
            operand.type_a,
            operand.type_b
        );
    }
    error
}

/// [`enter`] through `PM1a_CNT` and, where the platform has one, `PM1b_CNT`: each takes
/// its type, then each its `SLP_EN`.
///
/// # Safety
/// [`enter`]'s, for a record of kind `SLEEP_KIND_FIXED`.
#[cfg(not(test))]
unsafe fn enter_fixed(operand: Operand) -> SyscallError
{
    let registers = registers();
    // Each register's port, its value before the sleep and its value with the type
    // selected. The record's ports fit `u16` (`SleepRegisters::check`).
    let select = |register: SleepRegister, sleep_type| {
        let port = u16::try_from(register.address)
            .ok()
            .filter(|&port| port != 0)?;
        // SAFETY: an accepted PM1x_CNT register (contract).
        let before = unsafe { read_pm1(port) };
        Some((port, before, pm1_selecting(before, sleep_type)))
    };
    let controls = [
        select(registers.control, operand.type_a),
        select(registers.control_b, operand.type_b),
    ];
    for (port, _, selected) in controls.into_iter().flatten()
    {
        // SAFETY: an accepted PM1x_CNT register; SLP_EN is clear.
        unsafe { write_pm1(port, selected) };
    }
    write_back_caches();
    let error = if super::interrupts::device_interrupt_pending()
    {
        SyscallError::Interrupted
    }
    else
    {
        for (port, _, selected) in controls.into_iter().flatten()
        {
            // SAFETY: an accepted PM1x_CNT register; every other CPU is stopped,
            // the caches are written back, and the waking vector is set.
            unsafe { write_pm1(port, selected | PM1_ENABLE) };
        }
        super::timer::delay_us(ENTRY_BUDGET_US);
        SyscallError::NotSupported
    };
    for (port, before, _) in controls.into_iter().flatten()
    {
        // SAFETY: an accepted PM1x_CNT register; SLP_EN reads as 0, and is masked.
        unsafe { write_pm1(port, before & !PM1_ENABLE) };
    }
    error
}

/// [`enter`] through `SLEEP_CONTROL_REG`, whose one write names the type and enters.
///
/// # Safety
/// [`enter`]'s, for a record of kind `SLEEP_KIND_REDUCED`.
#[cfg(not(test))]
unsafe fn enter_reduced(operand: Operand) -> SyscallError
{
    let registers = registers();
    // SAFETY: the accepted status register (contract).
    unsafe { write_reduced(registers.status, REDUCED_WAKE_STATUS) };
    write_back_caches();
    if super::interrupts::device_interrupt_pending()
    {
        return SyscallError::Interrupted;
    }
    // SAFETY: the accepted control register; every other CPU is stopped, the caches
    // are written back, and the waking vector is set.
    unsafe { write_reduced(registers.control, reduced_entering(operand.type_a)) };
    super::timer::delay_us(ENTRY_BUDGET_US);
    SyscallError::NotSupported
}

/// The machine woke: the firmware is given no address to resume at any more, so a
/// later sleep that is not the kernel's ends in a reboot and not in the startup page.
///
/// # Safety
/// The boot CPU on its way back from [`enter`].
#[cfg(not(test))]
pub unsafe fn woke()
{
    // SAFETY: the machine slept through `enter`, so the registers were accepted.
    unsafe { set_waking_vector(0) };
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

    // Defect guarded: a type written over the SCI's and the bus masters' bits, or
    // the sleep entered by the write that only selects it.
    #[test]
    fn selecting_a_type_keeps_the_rest_and_enters_nothing()
    {
        assert_eq!(pm1_selecting(0x0001, 1), 0x0401);
        assert_eq!(pm1_selecting(0x3C03, 0), 0x0003);
        assert_eq!(pm1_selecting(0xFFFF, 5), 0xD7FF);
        assert_eq!(reduced_entering(5), 0x34);
        assert_eq!(reduced_entering(0), 0x20);
    }

    // Defect guarded: a register mapped over the kernel image, or past the end of
    // the address space.
    #[test]
    fn a_register_past_the_direct_map_does_not_fit_it()
    {
        let dm_base = boot_protocol::layout::KERNEL_LINK_BASE - 0x1_0000_0000;
        assert!(fits_direct_map(0xFED8_0004, dm_base));
        assert!(fits_direct_map(0xFFFF_F000, dm_base));
        assert!(!fits_direct_map(0xFFFF_F001, dm_base));
        assert!(!fits_direct_map(0x1_0000_0000, dm_base));
        assert!(!fits_direct_map(u64::MAX, dm_base));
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
