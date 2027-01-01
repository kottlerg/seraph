// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/sleep.rs

//! Each PCI function's configuration across a system sleep: saved before it,
//! restored after it, with bus mastering off on every function from before the
//! sleep until the IOMMU is back
//! ([power-management.md](../../../../docs/power-management.md) § Devices;
//! [device-management.md](../../../../docs/device-management.md) § PCI
//! Configuration Across a Sleep).
//!
//! [`Configuration`] holds what was saved and how far the sleep has come, and
//! refuses a step taken out of its order, so no caller can give a function its
//! bus mastering back before the IOMMU's outcome is known.
//!
//! Register offsets and bits are those of the PCI Local Bus Specification
//! r3.0 § 6, the PCI-to-PCI Bridge Architecture Specification r1.2 § 3.2 and
//! the PCI Express Base Specification r4.0 § 7.5.3.

extern crate alloc;

use alloc::collections::TryReserveError;
use alloc::vec::Vec;

use crate::acpid::{Address, address};
use crate::config_guard::{EXT_ID_ACS, EXT_ID_RESIZABLE_BAR, acs_bytes, extended_capabilities};
use crate::hotplug::{
    LINK_ACTIVE, LINK_SETTLE_MS, LINK_STATUS, PCIE_CAPABILITIES, PORT_ROOT, SLOT_CONTROL,
    SLOT_IMPLEMENTED, SLOT_WAIT_MS, SLOTCTL_POWER_OFF, same_function,
};
use crate::pci::{
    CAP_ID_MSI, CAP_ID_MSIX, CAP_ID_PCI_EXPRESS, COMMAND, COMMAND_BUS_MASTER, MESSAGE_CONTROL,
    MSI_ADDRESS, MSI_ADDRESS_HIGH, MSIX_CONTROL_ENABLE, MSIX_ENTRY_ADDRESS,
    MSIX_ENTRY_ADDRESS_HIGH, MSIX_ENTRY_BYTES, MSIX_ENTRY_DATA, MSIX_ENTRY_VECTOR_CONTROL, Msi,
    PCIE_DEVCTL_INITIATE_FLR, PCIE_DEVICE_CONTROL, STATUS, command_without_bus_master,
    find_capability, msix_control_disable, msix_control_enable_masked,
};
use crate::scan::{ConfigSpace, MAX_BARS, PciDevice, function_slots};

/// The base class of a bridge, the host bridge and an LPC bridge among them.
const BASE_CLASS_BRIDGE: u32 = 0x06;
/// The Command register's I/O- and Memory-space decode enables.
const COMMAND_DECODE: u16 = 0x3;
/// Cache Line Size and Latency Timer.
const CACHE_LINE: u16 = 0x0C;
/// Header Type: bits 6:0 the header's layout.
const HEADER_TYPE: u16 = 0x0E;
/// The first BAR register, of a type-0 and a type-1 header.
const BAR0: u16 = 0x10;
/// The BAR registers of a type-1 header.
const BRIDGE_BARS: u16 = 2;
/// The Expansion ROM Base Address of a type-0 and of a type-1 header.
const ROM: u16 = 0x30;
const BRIDGE_ROM: u16 = 0x38;
/// A type-1 header's primary, secondary and subordinate bus numbers and
/// secondary latency timer.
const BUS_NUMBERS: u16 = 0x18;
/// A type-1 header's I/O Base and Limit. Secondary Status, whose bits a write
/// clears, shares their dword.
const IO_WINDOW: u16 = 0x1C;
/// A type-1 header's memory window, its prefetchable window with both upper
/// halves, and the I/O window's upper halves.
const WINDOWS: [u16; 5] = [0x20, 0x24, 0x28, 0x2C, 0x30];
/// Interrupt Line and Interrupt Pin.
const INTERRUPT_LINE: u16 = 0x3C;
/// A type-1 header's Bridge Control, and its Secondary Bus Reset bit.
const BRIDGE_CONTROL: u16 = 0x3E;
const SECONDARY_BUS_RESET: u16 = 1 << 6;

/// PCI Express capability: Link Control, with its Retrain Link bit; Root
/// Control; and the second Device, Link and Slot Control, which a capability
/// of version 2 has.
const LINK_CONTROL: u16 = 0x10;
const LINKCTL_RETRAIN: u16 = 1 << 5;
const ROOT_CONTROL: u16 = 0x1C;
const DEVICE_CONTROL_2: u16 = 0x28;
const LINK_CONTROL_2: u16 = 0x30;
const SLOT_CONTROL_2: u16 = 0x38;
/// PCI Express Capabilities: the port types without a link, a Root Complex
/// Integrated Endpoint and a Root Complex Event Collector.
const PORT_INTEGRATED: u16 = 0x9;
const PORT_EVENT_COLLECTOR: u16 = 0xA;

/// The step of the wait for the link of a slot powered again, in
/// milliseconds.
const LINK_STEP_MS: u64 = 10;

/// The configuration space of every PCI segment the saved functions lie in.
pub trait Segments
{
    type Space: ConfigSpace;

    /// The configuration space of `segment`; for a segment there is none of,
    /// one that reads all ones.
    fn segment(&self, segment: u16) -> &Self::Space;
}

/// A function's MSI-X table, which lies in one of its memory BARs, by dword.
pub trait MsixTable
{
    /// Read the dword at byte `offset` of the table.
    fn read(&self, offset: u64) -> u32;
    /// Write the dword at byte `offset` of the table.
    fn write(&self, offset: u64, value: u32);
}

/// A saved register's value, of the width it is written back at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Value
{
    Half(u16),
    Word(u32),
}

/// What devmgr has of a function when it is saved.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Standing
{
    /// The IOMMU confines the function: devmgr attached it to a domain. A
    /// unit blocks the functions it translates and devmgr did not attach, and
    /// those are not confined.
    pub confined: bool,
    /// A driver was started for the function, or devmgr took it itself.
    pub bound: bool,
}

/// A function whose Bus Master Enable reads back on after the wake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StillOn
{
    /// One of the chipset's own ([`Configuration::quiet`]), restored as it is.
    LetThrough,
    /// Any other: it counts as removed, or, when it was not saved, is not
    /// noted as added.
    Refused,
}

/// One function of one segment's configuration space.
struct Function<'a, C>
{
    cfg: &'a C,
    at: (u8, u8, u8),
}

impl<'a, C: ConfigSpace> Function<'a, C>
{
    fn new<S: Segments<Space = C>>(segments: &'a S, at: Address) -> Self
    {
        let (segment, bus, dev, func) = at;
        Self {
            cfg: segments.segment(segment),
            at: (bus, dev, func),
        }
    }

    fn read8(&self, reg: u16) -> u8
    {
        let (bus, dev, func) = self.at;
        self.cfg.read8(bus, dev, func, reg)
    }

    fn read16(&self, reg: u16) -> u16
    {
        let (bus, dev, func) = self.at;
        self.cfg.read16(bus, dev, func, reg)
    }

    fn read32(&self, reg: u16) -> u32
    {
        let (bus, dev, func) = self.at;
        self.cfg.read32(bus, dev, func, reg)
    }

    fn write16(&self, reg: u16, value: u16)
    {
        let (bus, dev, func) = self.at;
        self.cfg.write16(bus, dev, func, reg, value);
    }

    fn write(&self, reg: u16, value: Value)
    {
        let (bus, dev, func) = self.at;
        match value
        {
            Value::Half(value) => self.cfg.write16(bus, dev, func, reg, value),
            Value::Word(value) => self.cfg.write32(bus, dev, func, reg, value),
        }
    }

    /// The layout of the function's header: 0 for a function that is no
    /// bridge to another bus.
    fn layout(&self) -> u8
    {
        self.read8(HEADER_TYPE) & 0x7F
    }

    /// The offset of the function's first capability with ID `id`.
    fn capability(&self, id: u8) -> Option<u16>
    {
        find_capability(self.read16(STATUS), id, |at| self.read8(at))
    }

    /// Clear Bus Master Enable and read it back. A function that does not
    /// answer masters nothing. Returns whether the bit is off.
    fn clear_bus_master(&self) -> bool
    {
        let command = self.read16(COMMAND);
        if command == u16::MAX || command & COMMAND_BUS_MASTER == 0
        {
            return true;
        }
        self.write16(COMMAND, command_without_bus_master(command));
        let read_back = self.read16(COMMAND);
        read_back == u16::MAX || read_back & COMMAND_BUS_MASTER == 0
    }
}

/// The registers of one function, in the order they are written back.
#[derive(Default)]
struct Registers(Vec<(u16, Value)>);

impl Registers
{
    fn push(&mut self, reg: u16, value: Value) -> Result<(), TryReserveError>
    {
        self.0.try_reserve(1)?;
        self.0.push((reg, value));
        Ok(())
    }

    /// Save the 16-bit register at `reg`, the bits of `never` clear: each
    /// starts an action when it is written.
    fn half(
        &mut self,
        function: &Function<'_, impl ConfigSpace>,
        reg: u16,
        never: u16,
    ) -> Result<(), TryReserveError>
    {
        self.push(reg, Value::Half(function.read16(reg) & !never))
    }

    /// Save the 32-bit register at `reg`.
    fn word(
        &mut self,
        function: &Function<'_, impl ConfigSpace>,
        reg: u16,
    ) -> Result<(), TryReserveError>
    {
        self.push(reg, Value::Word(function.read32(reg)))
    }

    /// Save the Resizable BAR controls and Access Control Services' control
    /// with its egress vector. The BARs' sizes decide which address bits a BAR
    /// register keeps, so they come before the header.
    fn extended(&mut self, function: &Function<'_, impl ConfigSpace>)
    -> Result<(), TryReserveError>
    {
        for (at, id) in extended_capabilities(&|reg| function.read32(reg))
        {
            if id == EXT_ID_RESIZABLE_BAR
            {
                let first = at.saturating_add(8);
                let bars = (function.read16(first) >> 5) & 0x7;
                for bar in 0..bars.min(6)
                {
                    self.word(function, first.saturating_add(bar.saturating_mul(8)))?;
                }
            }
            else if id == EXT_ID_ACS
            {
                let bytes = acs_bytes(function.read32(at.saturating_add(4)));
                self.half(function, at.saturating_add(6), 0)?;
                for offset in (8..bytes).step_by(4)
                {
                    self.word(function, at.saturating_add(offset))?;
                }
            }
        }
        Ok(())
    }

    /// Save the configuration header but the Command register: a type-0
    /// header's BARs, or a type-1 header's BARs, bus numbers and windows.
    fn header(&mut self, function: &Function<'_, impl ConfigSpace>) -> Result<(), TryReserveError>
    {
        let layout = function.layout();
        let bars = bar_registers(layout);
        self.half(function, CACHE_LINE, 0)?;
        for bar in 0..bars
        {
            self.word(function, BAR0.saturating_add(bar.saturating_mul(4)))?;
        }
        if layout == 0
        {
            self.word(function, ROM)?;
        }
        else if layout == 1
        {
            self.word(function, BUS_NUMBERS)?;
            self.half(function, IO_WINDOW, 0)?;
            for window in WINDOWS
            {
                self.word(function, window)?;
            }
            self.word(function, BRIDGE_ROM)?;
            self.half(function, BRIDGE_CONTROL, SECONDARY_BUS_RESET)?;
        }
        self.half(function, INTERRUPT_LINE, 0)
    }

    /// Save the control registers of the PCI Express capability at `express`,
    /// Slot Control last.
    fn express(
        &mut self,
        function: &Function<'_, impl ConfigSpace>,
        express: u16,
    ) -> Result<(), TryReserveError>
    {
        let flags = function.read16(express.saturating_add(PCIE_CAPABILITIES));
        let port = (flags >> 4) & 0xF;
        let second = flags & 0xF >= 2;
        let link = !matches!(port, PORT_INTEGRATED | PORT_EVENT_COLLECTOR);
        let slot = flags & SLOT_IMPLEMENTED != 0;
        let root = matches!(port, PORT_ROOT | PORT_EVENT_COLLECTOR);
        let controls = [
            (true, PCIE_DEVICE_CONTROL, PCIE_DEVCTL_INITIATE_FLR),
            (second, DEVICE_CONTROL_2, 0),
            (link && second, LINK_CONTROL_2, 0),
            (link, LINK_CONTROL, LINKCTL_RETRAIN),
            (root, ROOT_CONTROL, 0),
            (slot && second, SLOT_CONTROL_2, 0),
            (slot, SLOT_CONTROL, 0),
        ];
        for (_, control, never) in controls.into_iter().filter(|&(has, ..)| has)
        {
            self.half(function, express.saturating_add(control), never)?;
        }
        Ok(())
    }

    /// Save the MSI capability at `at`, its Message Control last, so the
    /// function's MSI is on only with its message whole.
    fn msi(
        &mut self,
        function: &Function<'_, impl ConfigSpace>,
        at: u16,
    ) -> Result<(), TryReserveError>
    {
        let control = at.saturating_add(MESSAGE_CONTROL);
        let msi = Msi::decode(at, function.read16(control));
        self.word(function, at.saturating_add(MSI_ADDRESS))?;
        if msi.address_64
        {
            self.word(function, at.saturating_add(MSI_ADDRESS_HIGH))?;
        }
        self.half(function, msi.data_offset(), 0)?;
        if let Some(mask) = msi.mask_offset()
        {
            self.word(function, mask)?;
        }
        self.half(function, control, 0)
    }
}

/// How many BAR registers a header of layout `layout` has: none but those of
/// a type-0 and a type-1 header are saved.
fn bar_registers(layout: u8) -> u16
{
    match layout
    {
        0 => u16::try_from(MAX_BARS).unwrap_or(0),
        1 => BRIDGE_BARS,
        _ => 0,
    }
}

/// Where a saved function stands after the wake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Presence
{
    Present,
    /// The function no longer answers, is another one, or did not take its
    /// configuration back; its driver is still to be withdrawn.
    Gone,
    /// [`Configuration::next_removed`] has named it.
    Removed,
}

/// One saved function.
struct Saved
{
    device: PciDevice,
    /// The Command register, Bus Master Enable as it was.
    command: u16,
    registers: Registers,
    /// The offset of the function's PCI Express capability.
    express: Option<u16>,
    /// The MSI-X Message Control register's offset and value.
    msix: Option<(u16, u16)>,
    /// The MSI-X table, entry by entry ([`Configuration::save_table`]).
    table: Option<Vec<[u32; 4]>>,
    /// What devmgr had of the function before the sleep.
    standing: Standing,
    /// The function there was the record's before the first and after the last
    /// register was read, and after its MSI-X table was. One that was not is
    /// not saved whole, and counts as removed at the wake.
    known: bool,
    /// The layout of the function's header.
    layout: u8,
    /// The function is one of the chipset's own, whose Bus Master Enable may
    /// be hard-wired on ([`Configuration::quiet`]).
    chipset: bool,
    /// The function is an IOMMU unit's, or a bridge above one.
    unit_path: bool,
    presence: Presence,
}

impl Saved
{
    fn of(
        segments: &impl Segments,
        device: &PciDevice,
        standing: impl FnOnce(Address) -> Standing,
        units: &[Address],
    ) -> Result<Self, TryReserveError>
    {
        let at = address(device);
        let function = Function::new(segments, at);
        let mut registers = Registers::default();
        let answered = same_function(function.cfg, device);
        let express = function.capability(CAP_ID_PCI_EXPRESS);
        registers.extended(&function)?;
        registers.header(&function)?;
        if let Some(express) = express
        {
            registers.express(&function, express)?;
        }
        if let Some(msi) = function.capability(CAP_ID_MSI)
        {
            registers.msi(&function, msi)?;
        }
        let msix = function.capability(CAP_ID_MSIX).map(|capability| {
            let control = capability.saturating_add(MESSAGE_CONTROL);
            (control, function.read16(control))
        });
        let command = function.read16(COMMAND);
        let layout = function.layout();
        // After the last read: a card pulled between two of them left all
        // ones in the ones that followed.
        let known = answered && same_function(function.cfg, device);
        Ok(Self {
            device: *device,
            command,
            registers,
            express,
            msix,
            table: None,
            standing: standing(at),
            known,
            layout,
            chipset: false,
            unit_path: units
                .iter()
                .any(|unit| *unit == at || leads_to(device, unit.0, unit.1)),
            presence: Presence::Present,
        })
    }

    fn present(&self) -> bool
    {
        self.presence == Presence::Present
    }

    /// Whether the function may be one of the chipset's own, `functions`
    /// being all that were saved. A device states its own class, so the class
    /// alone does not decide.
    fn is_chipset(&self, functions: &[Saved]) -> bool
    {
        self.device.class_code >> 16 == BASE_CLASS_BRIDGE
            && self.layout == 0
            && !behind_bridge(functions, &self.device)
            && self.standing == Standing::default()
    }

    /// Write the saved configuration back to the function, which is the one
    /// saved and has its bus mastering off or let through: decode off while its BARs are
    /// written (a host bridge's stays on, as in the boot scan), its MSI-X
    /// masked until its table is back ([`Configuration::restore_table`]) and
    /// off when none was saved. A slot whose power this turns on again is
    /// waited for, so the functions behind it answer. Returns whether the
    /// function took its BARs back.
    fn restore(&self, function: &Function<'_, impl ConfigSpace>, wait: &mut impl FnMut(u64))
    -> bool
    {
        if self.device.class_code >> 8 != 0x0600
        {
            function.write16(COMMAND, function.read16(COMMAND) & !COMMAND_DECODE);
        }
        let slot = self.express.map(|at| at.saturating_add(SLOT_CONTROL));
        let mut powered = false;
        for &(reg, value) in &self.registers.0
        {
            if Some(reg) == slot
                && let Value::Half(control) = value
            {
                powered = function.read16(reg) & !control & SLOTCTL_POWER_OFF != 0;
            }
            function.write(reg, value);
        }
        if let Some((control, value)) = self.msix
        {
            let value = if self.table.is_some()
            {
                msix_control_enable_masked(value)
            }
            else
            {
                msix_control_disable(value)
            };
            function.write16(control, value);
        }
        let count = bar_registers(self.layout);
        let bars = BAR0..BAR0.saturating_add(count.saturating_mul(4));
        let taken = self.registers.0.iter().all(|&(reg, value)| {
            !bars.contains(&reg) || value == Value::Word(function.read32(reg))
        });
        if taken
        {
            // Without its BARs saved, the function has none to decode.
            let decode = if count == 0 { COMMAND_DECODE } else { 0 };
            function.write16(COMMAND, command_without_bus_master(self.command) & !decode);
        }
        if powered && let Some(express) = self.express
        {
            wait_for_link(function, express, wait);
        }
        taken
    }
}

/// Whether `device` is a bridge that leads to `bus` of `segment`. One whose
/// secondary bus is not above its own is not configured and leads nowhere.
fn leads_to(device: &PciDevice, segment: u16, bus: u8) -> bool
{
    device.segment == segment
        && device
            .bridge_buses
            .is_some_and(|(first, last)| first > device.bus && (first..=last).contains(&bus))
}

/// Whether a bridge among `functions` leads to `device`'s bus.
fn behind_bridge(functions: &[Saved], device: &PciDevice) -> bool
{
    functions
        .iter()
        .any(|saved| leads_to(&saved.device, device.segment, device.bus))
}

/// Wait until the link of the port whose PCI Express capability is at
/// `express` is active, at most [`SLOT_WAIT_MS`], then [`LINK_SETTLE_MS`]. A
/// port that does not report its link is waited for as long.
fn wait_for_link(
    function: &Function<'_, impl ConfigSpace>,
    express: u16,
    wait: &mut impl FnMut(u64),
)
{
    let mut waited = 0;
    while waited < SLOT_WAIT_MS
        && function.read16(express.saturating_add(LINK_STATUS)) & LINK_ACTIVE == 0
    {
        wait(LINK_STEP_MS);
        waited = waited.saturating_add(LINK_STEP_MS);
    }
    wait(LINK_SETTLE_MS);
}

/// How far a sleep has come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage
{
    /// Saved, bus mastering as it was.
    Saved,
    /// Bus mastering is off; the machine can sleep.
    Quiet,
    /// The machine woke and the configuration is back, bus mastering off.
    Restored,
    /// The IOMMU's outcome is known, and the bridges have their bus mastering
    /// back.
    Settled,
    /// pwrmgr was told that the devices are back.
    Answered,
}

/// Why a step was refused; nothing was written, except by a refused
/// [`Configuration::quiet`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal
{
    /// The step does not follow the last one taken.
    OutOfOrder,
    /// No function saved at the address is there.
    Absent,
    /// The function's Bus Master Enable reads back on.
    StillMaster(Address),
    /// The function was confined before the sleep and is not now.
    Unconfined,
    /// [`Configuration::next_removed`] has a removed function left to name.
    RemovedPending,
    /// The function has no MSI-X in use, or no table was saved.
    NoTable,
    /// No memory to hold the table.
    NoMemory,
}

/// The saved configuration of every PCI function, and the sleep's progress.
pub struct Configuration
{
    /// In address order, so a bridge comes before every function behind it,
    /// whose buses have higher numbers.
    functions: Vec<Saved>,
    /// The functions the wake found that were not saved.
    added: Vec<Address>,
    /// Functions found that `added` had no memory for.
    unnoted: usize,
    stage: Stage,
}

impl Configuration
{
    /// Save the configuration of every function of `devices`, the PCI records
    /// not removed. `standing` tells what devmgr has of the function at an
    /// address; `units` are the IOMMU units that are PCI functions.
    ///
    /// # Errors
    /// The allocation error; nothing was written.
    pub fn save<'d>(
        segments: &impl Segments,
        devices: impl Iterator<Item = &'d PciDevice>,
        standing: impl Fn(Address) -> Standing,
        units: &[Address],
    ) -> Result<Self, TryReserveError>
    {
        let mut functions = Vec::new();
        for device in devices
        {
            functions.try_reserve(1)?;
            functions.push(Saved::of(segments, device, &standing, units)?);
        }
        functions.sort_unstable_by_key(|saved| address(&saved.device));
        for index in 0..functions.len()
        {
            let chipset = functions
                .get(index)
                .is_some_and(|saved: &Saved| saved.is_chipset(&functions));
            if let Some(saved) = functions.get_mut(index)
            {
                saved.chipset = chipset;
            }
        }
        Ok(Self {
            functions,
            added: Vec::new(),
            unnoted: 0,
            stage: Stage::Saved,
        })
    }

    fn at(&self, stage: Stage) -> Result<(), Refusal>
    {
        if self.stage == stage
        {
            Ok(())
        }
        else
        {
            Err(Refusal::OutOfOrder)
        }
    }

    fn position(&self, at: Address) -> Result<usize, Refusal>
    {
        self.functions
            .iter()
            .position(|saved| address(&saved.device) == at && saved.present())
            .ok_or(Refusal::Absent)
    }

    /// Save the MSI-X table of the function at `at`, whose driver is kept and
    /// is given the same vectors after the wake. Called before the sleep, with
    /// the function's memory decode on.
    ///
    /// # Errors
    /// [`Refusal::NoTable`] when the function's MSI-X is off,
    /// [`Refusal::NoMemory`], [`Refusal::Absent`], or [`Refusal::OutOfOrder`]
    /// once the machine slept. A function that is not there once its table was
    /// read is refused `Absent` and counts as removed at the wake.
    pub fn save_table(
        &mut self,
        segments: &impl Segments,
        at: Address,
        table: &impl MsixTable,
    ) -> Result<(), Refusal>
    {
        if !matches!(self.stage, Stage::Saved | Stage::Quiet)
        {
            return Err(Refusal::OutOfOrder);
        }
        let index = self.position(at)?;
        let saved = self.functions.get_mut(index).ok_or(Refusal::Absent)?;
        let msix = saved
            .device
            .msix
            .filter(|_| {
                saved
                    .msix
                    .is_some_and(|(_, control)| control & MSIX_CONTROL_ENABLE != 0)
            })
            .ok_or(Refusal::NoTable)?;
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(usize::from(msix.table_size))
            .map_err(|_| Refusal::NoMemory)?;
        for entry in 0..u64::from(msix.table_size)
        {
            let base = entry.saturating_mul(MSIX_ENTRY_BYTES);
            entries.push(ENTRY_FIELDS.map(|field| table.read(base.saturating_add(field))));
        }
        if !same_function(segments.segment(at.0), &saved.device)
        {
            saved.known = false;
            return Err(Refusal::Absent);
        }
        saved.table = Some(entries);
        Ok(())
    }

    /// Turn bus mastering off on every function, those behind a bridge before
    /// it, reading each back. The IOMMU units' functions and the bridges above
    /// them keep it: a unit reads its tables by DMA until the sleep takes it.
    ///
    /// One of the chipset's own can have the bit hard-wired on, so one that
    /// reads back on is let through and named to `let_through`: a function of
    /// base class 06 with a type-0 header, on a bus no bridge leads to, that
    /// devmgr has not bound and the IOMMU does not confine.
    ///
    /// # Errors
    /// [`Refusal::StillMaster`] naming any other function whose bit stays on;
    /// the sleep is then aborted ([`Self::undo`]). [`Refusal::OutOfOrder`].
    pub fn quiet(
        &mut self,
        segments: &impl Segments,
        mut let_through: impl FnMut(Address),
    ) -> Result<(), Refusal>
    {
        self.at(Stage::Saved)?;
        for saved in self.functions.iter().rev().filter(|saved| !saved.unit_path)
        {
            let at = address(&saved.device);
            if !Function::new(segments, at).clear_bus_master()
            {
                if !saved.chipset
                {
                    return Err(Refusal::StillMaster(at));
                }
                let_through(at);
            }
        }
        self.stage = Stage::Quiet;
        Ok(())
    }

    /// Abort before the sleep: give every function the bus mastering it had,
    /// a bridge before what lies behind it. Allowed after a [`Self::quiet`]
    /// that failed too.
    ///
    /// # Errors
    /// [`Refusal::OutOfOrder`] once the machine slept.
    pub fn undo(&mut self, segments: &impl Segments) -> Result<(), Refusal>
    {
        if !matches!(self.stage, Stage::Saved | Stage::Quiet)
        {
            return Err(Refusal::OutOfOrder);
        }
        for saved in &self.functions
        {
            give_back(&Function::new(segments, address(&saved.device)), saved);
        }
        self.stage = Stage::Saved;
        Ok(())
    }

    /// After the wake: turn bus mastering off on every function, whatever the
    /// firmware left there, then restore each saved one without it, a bridge
    /// before what lies behind it, and compare the bus with what was saved. A
    /// function that is gone, is another one, does not take its BARs back, did
    /// not answer as its record when it was saved, or lies behind such a bridge
    /// is removed ([`Self::next_removed`]); one not saved gets its bus
    /// mastering turned off and is noted ([`Self::take_added`]). A function
    /// whose bus mastering stays on is named to `still_on`; no order can undo
    /// it, so unless [`Self::quiet`] would let it through, no driver keeps it
    /// or gets it. `wait` waits the milliseconds it is given.
    ///
    /// # Errors
    /// [`Refusal::OutOfOrder`].
    pub fn wake(
        &mut self,
        segments: &impl Segments,
        mut wait: impl FnMut(u64),
        mut still_on: impl FnMut(Address, StillOn),
    ) -> Result<(), Refusal>
    {
        self.at(Stage::Quiet)?;
        for saved in &self.functions
        {
            let _ = Function::new(segments, address(&saved.device)).clear_bus_master();
        }
        for index in 0..self.functions.len()
        {
            // In bus order, so the bridges above were restored already. Behind
            // one that was not, nothing decodes.
            let cut_off = self.functions.get(index).is_some_and(|saved| {
                self.functions.iter().any(|bridge| {
                    !bridge.present()
                        && leads_to(&bridge.device, saved.device.segment, saved.device.bus)
                })
            });
            let Some(saved) = self.functions.get_mut(index)
            else
            {
                break;
            };
            let at = address(&saved.device);
            let function = Function::new(segments, at);
            let mut restorable = saved.known && same_function(function.cfg, &saved.device);
            if restorable && !function.clear_bus_master()
            {
                restorable = saved.chipset;
                still_on(
                    at,
                    if saved.chipset
                    {
                        StillOn::LetThrough
                    }
                    else
                    {
                        StillOn::Refused
                    },
                );
            }
            if cut_off || !restorable || !saved.restore(&function, &mut wait)
            {
                saved.presence = Presence::Gone;
            }
        }
        self.note_added(segments, &mut still_on);
        self.stage = Stage::Restored;
        Ok(())
    }

    /// Whether a saved function lies on `bus` of `segment`, or a bridge there
    /// leads to it.
    fn reaches(&self, segment: u16, bus: u8) -> bool
    {
        self.functions
            .iter()
            .filter(|saved| saved.device.segment == segment)
            .any(|saved| {
                saved.device.bus == bus || saved.present() && leads_to(&saved.device, segment, bus)
            })
    }

    /// Turn bus mastering off on every function of the saved buses that is not
    /// a saved one, and note it.
    fn note_added(&mut self, segments: &impl Segments, still_on: &mut impl FnMut(Address, StillOn))
    {
        let mut last = None;
        for index in 0..self.functions.len()
        {
            let Some(segment) = self.functions.get(index).map(|saved| saved.device.segment)
            else
            {
                break;
            };
            if last == Some(segment)
            {
                continue;
            }
            last = Some(segment);
            for bus in 0..=u8::MAX
            {
                if self.reaches(segment, bus)
                {
                    self.note_bus(segments, segment, bus, still_on);
                }
            }
        }
    }

    fn note_bus(
        &mut self,
        segments: &impl Segments,
        segment: u16,
        bus: u8,
        still_on: &mut impl FnMut(Address, StillOn),
    )
    {
        for dev in 0..32u8
        {
            for func in 0..function_slots(segments.segment(segment), bus, dev)
            {
                let at = (segment, bus, dev, func);
                let function = Function::new(segments, at);
                // The saved function itself, present or refused by the restore,
                // is no arrival; one that replaced it, or a card that was not
                // there when its record was saved, is.
                let saved = self.functions.iter().any(|saved| {
                    saved.known
                        && address(&saved.device) == at
                        && same_function(function.cfg, &saved.device)
                });
                if saved || function.read16(0) == u16::MAX
                {
                    continue;
                }
                if !function.clear_bus_master()
                {
                    still_on(at, StillOn::Refused);
                    continue;
                }
                if self.added.try_reserve(1).is_ok()
                {
                    self.added.push(at);
                }
                else
                {
                    self.unnoted = self.unnoted.saturating_add(1);
                }
            }
        }
    }

    /// The next function the wake found gone; each is named once. The caller
    /// takes every name before [`Self::open_units`], which refuses while one is
    /// left, and withdraws the drivers of the functions named once the IOMMU is
    /// settled, before [`Self::settle`], since only then can a unit block a
    /// device.
    pub fn next_removed(&mut self) -> Option<Address>
    {
        let saved = self
            .functions
            .iter_mut()
            .find(|saved| saved.presence == Presence::Gone)?;
        saved.presence = Presence::Removed;
        Some(address(&saved.device))
    }

    /// Write the MSI-X table saved of the function at `at` back and take its
    /// Message Control to the saved value. The function's memory decode is on
    /// again and its bus mastering off, so it sends no message.
    ///
    /// # Errors
    /// [`Refusal::NoTable`] when none was saved, [`Refusal::Absent`], or
    /// [`Refusal::OutOfOrder`] before [`Self::wake`].
    pub fn restore_table(
        &self,
        segments: &impl Segments,
        at: Address,
        table: &impl MsixTable,
    ) -> Result<(), Refusal>
    {
        if matches!(self.stage, Stage::Saved | Stage::Quiet)
        {
            return Err(Refusal::OutOfOrder);
        }
        let saved = self
            .functions
            .get(self.position(at)?)
            .ok_or(Refusal::Absent)?;
        let (Some(entries), Some((control, value))) = (&saved.table, saved.msix)
        else
        {
            return Err(Refusal::NoTable);
        };
        for (entry, fields) in (0u64..).zip(entries)
        {
            let base = entry.saturating_mul(MSIX_ENTRY_BYTES);
            for (field, &value) in ENTRY_FIELDS.iter().zip(fields)
            {
                table.write(base.saturating_add(*field), value);
            }
        }
        Function::new(segments, at).write16(control, value);
        Ok(())
    }

    /// Refuse while a removed function is left to name.
    fn none_pending(&self) -> Result<(), Refusal>
    {
        let mut functions = self.functions.iter();
        if functions.any(|saved| saved.presence == Presence::Gone)
        {
            return Err(Refusal::RemovedPending);
        }
        Ok(())
    }

    /// Turn on the bus mastering of the IOMMU units' functions and of the
    /// bridges above them, before the IOMMU driver starts. What else lies below
    /// those bridges is held by its own bit.
    ///
    /// # Errors
    /// [`Refusal::RemovedPending`] as [`Self::settle`];
    /// [`Refusal::OutOfOrder`] but between [`Self::wake`] and it.
    pub fn open_units(&self, segments: &impl Segments) -> Result<(), Refusal>
    {
        self.at(Stage::Restored)?;
        self.none_pending()?;
        for saved in self.functions.iter().filter(|saved| saved.unit_path)
        {
            give_back(&Function::new(segments, address(&saved.device)), saved);
        }
        Ok(())
    }

    /// The IOMMU's outcome is known: its driver has committed, there is none,
    /// or devmgr has failed closed and withdrawn every confined device. Give
    /// the bridges the bus mastering they had.
    ///
    /// # Errors
    /// [`Refusal::RemovedPending`] while [`Self::next_removed`] has a function
    /// left to name; [`Refusal::OutOfOrder`].
    pub fn settle(&mut self, segments: &impl Segments) -> Result<(), Refusal>
    {
        self.at(Stage::Restored)?;
        self.none_pending()?;
        for saved in &self.functions
        {
            if saved.device.bridge_buses.is_some()
            {
                give_back(&Function::new(segments, address(&saved.device)), saved);
            }
        }
        self.stage = Stage::Settled;
        Ok(())
    }

    /// Give the function at `at` the bus mastering it had, before its kept
    /// driver resumes. `confined` is whether the IOMMU confines it now.
    ///
    /// # Errors
    /// [`Refusal::Unconfined`] for a function confined before the sleep that is
    /// not now, whichever the value of `dma-confinement`; [`Refusal::Absent`];
    /// [`Refusal::OutOfOrder`] before [`Self::settle`].
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "`confined` is the function's confinement, compared with the one saved"
    )]
    pub fn enable(
        &self,
        segments: &impl Segments,
        at: Address,
        confined: bool,
    ) -> Result<(), Refusal>
    {
        if !matches!(self.stage, Stage::Settled | Stage::Answered)
        {
            return Err(Refusal::OutOfOrder);
        }
        let saved = self
            .functions
            .get(self.position(at)?)
            .ok_or(Refusal::Absent)?;
        if saved.standing.confined && !confined
        {
            return Err(Refusal::Unconfined);
        }
        give_back(&Function::new(segments, at), saved);
        Ok(())
    }

    /// pwrmgr was told that the devices are back.
    ///
    /// # Errors
    /// [`Refusal::OutOfOrder`] before [`Self::settle`].
    pub fn answered(&mut self) -> Result<(), Refusal>
    {
        self.at(Stage::Settled)?;
        self.stage = Stage::Answered;
        Ok(())
    }

    /// The functions the wake found that were not saved, and how many more there
    /// was no memory to note. The caller binds no driver to one: the reset left
    /// its BARs without an address. One behind a hotplug slot is added by its
    /// slot, which gives its BARs theirs; any other is only logged, and not used
    /// until the next boot.
    ///
    /// # Errors
    /// [`Refusal::OutOfOrder`] before [`Self::answered`]: the slots add their
    /// functions, whose drivers' files are on a disk that does not serve until
    /// then, once the wake is over.
    pub fn take_added(&mut self) -> Result<(Vec<Address>, usize), Refusal>
    {
        self.at(Stage::Answered)?;
        Ok((
            core::mem::take(&mut self.added),
            core::mem::take(&mut self.unnoted),
        ))
    }
}

/// The dwords of an MSI-X table entry, Vector Control last, so an entry is
/// unmasked only with its message whole.
const ENTRY_FIELDS: [u64; 4] = [
    MSIX_ENTRY_ADDRESS,
    MSIX_ENTRY_ADDRESS_HIGH,
    MSIX_ENTRY_DATA,
    MSIX_ENTRY_VECTOR_CONTROL,
];

/// Turn `function`'s bus mastering on when `saved`, the function there, had
/// it on.
fn give_back(function: &Function<'_, impl ConfigSpace>, saved: &Saved)
{
    let command = function.read16(COMMAND);
    if saved.present() && command != u16::MAX && saved.command != u16::MAX
    {
        function.write16(COMMAND, command | (saved.command & COMMAND_BUS_MASTER));
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::scan::scan;
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;

    type Bdf = (u8, u8, u8);

    /// One function: its registers, what a reset leaves in them, and the bits
    /// a write changes.
    #[derive(Clone)]
    struct Fake
    {
        regs: Vec<u32>,
        reset: Vec<u32>,
        writable: Vec<u32>,
    }

    /// In-memory configuration space of segment 0. A bus answers only behind a
    /// bridge whose bus numbers lead to it, at device 0, with its slot powered
    /// and its link up; every other address reads all ones.
    #[derive(Default)]
    struct Machine
    {
        functions: RefCell<BTreeMap<Bdf, Fake>>,
        /// Every write that reached a function.
        writes: RefCell<Vec<(Bdf, u16, u32)>>,
        /// Milliseconds until the link of a slot powered on again is up.
        link_down_ms: Cell<u64>,
        /// The reads the disk answers until it is pulled, when it is.
        disk_answers: Cell<Option<usize>>,
        /// A read reached the disk's address after it was pulled.
        missed: Cell<bool>,
    }

    const PORT: Bdf = (0, 3, 0);
    const DISK: Bdf = (1, 0, 0);
    const UNIT: Bdf = (0, 4, 0);
    const HOST: Bdf = (0, 0, 0);
    /// The root port's PCI Express and Access Control Services capabilities.
    const PORT_EXPRESS: u16 = 0x54;
    const PORT_ACS: u16 = 0x100;
    const MASTER: u32 = 1 << 2;

    fn at(bdf: Bdf) -> Address
    {
        (0, bdf.0, bdf.1, bdf.2)
    }

    impl Machine
    {
        /// Add a function whose reset registers are `dwords`, each with the
        /// bits a write changes.
        fn add(&self, bdf: Bdf, dwords: &[(u16, u32, u32)])
        {
            let mut reset = vec![0u32; 1024];
            let mut writable = vec![0u32; 1024];
            for &(reg, value, bits) in dwords
            {
                reset[usize::from(reg / 4)] = value;
                writable[usize::from(reg / 4)] = bits;
            }
            let fake = Fake {
                regs: reset.clone(),
                reset,
                writable,
            };
            self.functions.borrow_mut().insert(bdf, fake);
        }

        fn routed(&self, bdf: Bdf) -> bool
        {
            let (bus, dev, _) = bdf;
            bus == 0
                || dev == 0
                    && self.link_down_ms.get() == 0
                    && self.functions.borrow().iter().any(|(&(on, ..), f)| {
                        on == 0
                            && (f.regs[3] >> 16) & 0x7F == 1
                            && (f.regs[6] >> 8) & 0xFF == u32::from(bus)
                            && f.regs[usize::from(PORT_EXPRESS + SLOT_CONTROL) / 4]
                                & u32::from(SLOTCTL_POWER_OFF)
                                == 0
                    })
        }

        fn dword(&self, bdf: Bdf, reg: u16) -> u32
        {
            if !self.routed(bdf)
            {
                return u32::MAX;
            }
            if bdf == DISK
                && let Some(left) = self.disk_answers.get()
            {
                let Some(left) = left.checked_sub(1)
                else
                {
                    self.missed.set(true);
                    return u32::MAX;
                };
                self.disk_answers.set(Some(left));
            }
            self.functions
                .borrow()
                .get(&bdf)
                .map_or(u32::MAX, |f| f.regs[usize::from(reg / 4)])
        }

        fn store(&self, bdf: Bdf, reg: u16, value: u32, bits: u32)
        {
            if !self.routed(bdf)
            {
                return;
            }
            let mut functions = self.functions.borrow_mut();
            let Some(f) = functions.get_mut(&bdf)
            else
            {
                return;
            };
            self.writes.borrow_mut().push((bdf, reg, value));
            let shift = u32::from(reg % 4) * 8;
            let index = usize::from(reg / 4);
            let bits = (bits << shift) & f.writable[index];
            f.regs[index] = (f.regs[index] & !bits) | ((value << shift) & bits);
        }

        /// Set the bits of a register the firmware or devmgr programmed.
        fn set(&self, bdf: Bdf, reg: u16, value: u32)
        {
            self.functions.borrow_mut().get_mut(&bdf).unwrap().regs[usize::from(reg / 4)] = value;
        }

        /// Hard-wire the function's Bus Master Enable to 1.
        fn hard_wire(&self, bdf: Bdf)
        {
            let mut functions = self.functions.borrow_mut();
            let f = functions.get_mut(&bdf).unwrap();
            f.writable[1] &= !MASTER;
            f.reset[1] |= MASTER;
            f.regs[1] |= MASTER;
        }

        fn master(&self, bdf: Bdf) -> bool
        {
            self.functions.borrow()[&bdf].regs[1] & MASTER != 0
        }

        /// The sleep: every function loses its configuration.
        fn sleep(&self)
        {
            for f in self.functions.borrow_mut().values_mut()
            {
                f.regs.clone_from(&f.reset);
            }
            self.writes.borrow_mut().clear();
        }

        /// Every function's registers.
        fn registers(&self) -> BTreeMap<Bdf, Vec<u32>>
        {
            self.functions
                .borrow()
                .iter()
                .map(|(&bdf, f)| (bdf, f.regs.clone()))
                .collect()
        }

        fn records(&self) -> Vec<PciDevice>
        {
            let mut found = Vec::new();
            scan(self, 0, 0, 2, &mut found).unwrap();
            self.writes.borrow_mut().clear();
            found
        }
    }

    impl ConfigSpace for Machine
    {
        fn read8(&self, bus: u8, dev: u8, func: u8, reg: u16) -> u8
        {
            self.dword((bus, dev, func), reg).to_le_bytes()[usize::from(reg % 4)]
        }
        fn read16(&self, bus: u8, dev: u8, func: u8, reg: u16) -> u16
        {
            u16::try_from((self.dword((bus, dev, func), reg) >> (reg % 4 * 8)) & 0xFFFF).unwrap()
        }
        fn read32(&self, bus: u8, dev: u8, func: u8, reg: u16) -> u32
        {
            self.dword((bus, dev, func), reg)
        }
        fn write16(&self, bus: u8, dev: u8, func: u8, reg: u16, val: u16)
        {
            self.store((bus, dev, func), reg, u32::from(val), 0xFFFF);
        }
        fn write32(&self, bus: u8, dev: u8, func: u8, reg: u16, val: u32)
        {
            self.store((bus, dev, func), reg, val, u32::MAX);
        }
    }

    impl Segments for Machine
    {
        type Space = Self;

        fn segment(&self, _: u16) -> &Self
        {
            self
        }
    }

    /// The disk's MSI-X table, two entries.
    struct Memory(RefCell<[u32; 8]>);

    impl MsixTable for Memory
    {
        fn read(&self, offset: u64) -> u32
        {
            self.0.borrow()[usize::try_from(offset / 4).unwrap()]
        }
        fn write(&self, offset: u64, value: u32)
        {
            self.0.borrow_mut()[usize::try_from(offset / 4).unwrap()] = value;
        }
    }

    /// A root port with a slot and access control, as QEMU's
    /// `pcie-root-port` lays its capabilities out.
    fn add_port(machine: &Machine)
    {
        machine.add(
            PORT,
            &[
                (0x00, 0x000C_1B36, 0),
                (0x04, 0x0010_0000, 0x0547),
                (0x08, 0x0604_0000, 0),
                (0x0C, 0x0001_0000, 0xFF),
                (0x10, 0, 0xFFFF_F000),
                (0x18, 0, 0x00FF_FFFF),
                (0x1C, 0x0000_0101, 0xF0F0),
                (0x20, 0, 0xFFF0_FFF0),
                (0x24, 0x0001_0001, 0xFFF0_FFF0),
                (0x28, 0, u32::MAX),
                (0x2C, 0, u32::MAX),
                (0x30, 0, u32::MAX),
                (0x34, 0x54, 0),
                (0x3C, 0x0000_0100, 0x0043_00FF),
                (PORT_EXPRESS, 0x0142_0010, 0),
                (PORT_EXPRESS + 0x08, 0, 0xFFFF),
                (PORT_EXPRESS + 0x10, 0x2000_0000, 0xFFFF),
                (PORT_EXPRESS + 0x14, 0x0000_007B, 0),
                (PORT_EXPRESS + 0x18, 0, 0x1FFF),
                (PORT_EXPRESS + 0x1C, 0, 0x1F),
                (PORT_EXPRESS + 0x28, 0, 0xFFFF),
                (PORT_EXPRESS + 0x30, 0, 0xFFFF),
                (PORT_ACS, 0x0001_000D, 0),
                // Eight egress control bits, one vector dword.
                (PORT_ACS + 4, 0x0000_083F, 0x007F_0000),
                (PORT_ACS + 8, 0, 0xFF),
            ],
        );
    }

    /// A `virtio-blk` disk with MSI-X, MSI, an express capability and a
    /// resizable BAR.
    fn add_disk(machine: &Machine, id: u32)
    {
        machine.add(
            DISK,
            &[
                (0x00, id, 0),
                (0x04, 0x0010_0000, 0x0547),
                (0x08, 0x0100_0001, 0),
                (0x0C, 0, 0xFF),
                (0x14, 0, 0xFFFF_F000),
                (0x20, 0x0C, 0xFFFF_C000),
                (0x24, 0, u32::MAX),
                (0x2C, 0x1100_1AF4, 0),
                (0x34, 0x40, 0),
                (0x3C, 0x0000_0100, 0xFF),
                (0x40, 0x0001_6011, 0xC000_0000),
                (0x44, 0x0000_0001, 0),
                (0x48, 0x0000_0801, 0),
                (0x60, 0x0180_7005, 0x0071_0000),
                (0x64, 0, 0xFFFF_FFFC),
                (0x68, 0, u32::MAX),
                (0x6C, 0, 0xFFFF),
                (0x70, 0x0002_0010, 0),
                (0x78, 0, 0xFFFF),
                (0x80, 0, 0xFFFF),
                (0x98, 0, 0xFFFF),
                (0x100, 0x0001_0015, 0),
                (0x108, 0x0000_0021, 0x1F00),
            ],
        );
    }

    fn add_unit(machine: &Machine)
    {
        machine.add(
            UNIT,
            &[
                (0x00, 0x0014_1B36, 0),
                (0x04, 0, 0x0547),
                (0x08, 0x0806_0001, 0),
                (0x10, 0, 0xFFFF_F000),
            ],
        );
    }

    /// A machine as devmgr runs it: a host bridge whose bus mastering is
    /// hard-wired on, a root port with a disk behind it, and an IOMMU's
    /// function.
    fn machine() -> Machine
    {
        let machine = Machine::default();
        machine.add(
            HOST,
            &[
                (0x00, 0x29C0_8086, 0),
                (0x04, 0x0000_0006, 0x0102),
                (0x08, 0x0600_0000, 0),
            ],
        );
        add_port(&machine);
        add_disk(&machine, 0x1042_1AF4);
        add_unit(&machine);
        program(&machine);
        machine
    }

    /// Program the machine as the firmware and devmgr do.
    fn program(machine: &Machine)
    {
        let port = [
            (0x04, 0x0010_0407),
            (0x10, 0x8020_1000),
            (0x18, 0x0001_0100),
            (0x1C, 0x0000_2121),
            (0x20, 0x8010_8000),
            (0x24, 0x0011_0001),
            (0x28, 0x0000_0008),
            (0x2C, 0x0000_0008),
            (0x3C, 0x0002_010B),
            (PORT_EXPRESS + 0x08, 0x0000_002F),
            (PORT_EXPRESS + 0x10, 0x2000_0040),
            (PORT_EXPRESS + 0x18, 0x0000_0100),
            (PORT_EXPRESS + 0x1C, 0x0000_0007),
            (PORT_EXPRESS + 0x28, 0x0000_0020),
            (PORT_EXPRESS + 0x30, 0x0000_0003),
            (PORT_ACS + 4, 0x001D_083F),
            (PORT_ACS + 8, 0x0000_005A),
        ];
        let disk = [
            (0x04, 0x0010_0406),
            (0x0C, 0x0000_0010),
            (0x14, 0x8000_1000),
            (0x20, 0x0000_400C),
            (0x24, 0x0000_0008),
            (0x3C, 0x0000_010B),
            (0x40, 0x8001_6011),
            (0x64, 0xFEE0_1000),
            (0x6C, 0x0000_0041),
            (0x78, 0x0000_2810),
            (0x80, 0x0000_0040),
            (0x98, 0x0000_0010),
            (0x108, 0x0000_0821),
        ];
        for (reg, value) in port
        {
            machine.set(PORT, reg, value);
        }
        for (reg, value) in disk
        {
            machine.set(DISK, reg, value);
        }
        machine.set(UNIT, 0x04, 0x0006);
        machine.set(UNIT, 0x10, 0x8030_0000);
    }

    /// What devmgr has of the machine's functions: the disk's driver behind
    /// the IOMMU, and the unit it took itself.
    fn standing(of: Address) -> Standing
    {
        Standing {
            confined: of == at(DISK),
            bound: of == at(DISK) || of == at(UNIT),
        }
    }

    /// Save `machine`.
    fn save(machine: &Machine) -> Configuration
    {
        let records = machine.records();
        assert_eq!(records.len(), 4, "the bus scan finds the machine");
        Configuration::save(machine, records.iter(), standing, &[at(UNIT)]).unwrap()
    }

    /// `machine` put to sleep and woken as `change` leaves it.
    fn woken(machine: &Machine, change: impl FnOnce(&Machine)) -> Configuration
    {
        let mut saved = save(machine);
        saved.quiet(machine, |_| {}).unwrap();
        machine.sleep();
        change(machine);
        saved.wake(machine, |_| {}, |_, _| {}).unwrap();
        saved
    }

    fn removed(saved: &mut Configuration) -> Vec<Address>
    {
        core::iter::from_fn(|| saved.next_removed()).collect()
    }

    // Defect caught: a register the sleep clears and the restore leaves out,
    // or one restored before the bridge above it.
    #[test]
    fn a_function_reads_after_the_wake_as_it_did_before_the_sleep()
    {
        let machine = machine();
        let before = machine.registers();
        let table = Memory(RefCell::new([
            0xFEE0_0000,
            0,
            0x31,
            0,
            0xFEE0_1000,
            0,
            0x32,
            1,
        ]));
        let entries = *table.0.borrow();
        let mut saved = save(&machine);
        saved.save_table(&machine, at(DISK), &table).unwrap();
        saved.quiet(&machine, |_| {}).unwrap();
        machine.sleep();
        assert_ne!(machine.registers(), before);
        *table.0.borrow_mut() = [0, 0, 0, 1, 0, 0, 0, 1];

        saved.wake(&machine, |_| {}, |_, _| {}).unwrap();
        // Masked until the table is back.
        assert_eq!(machine.dword(DISK, 0x40) >> 30, 0b11);
        saved.restore_table(&machine, at(DISK), &table).unwrap();
        saved.open_units(&machine).unwrap();
        saved.settle(&machine).unwrap();
        saved.enable(&machine, at(DISK), true).unwrap();
        assert_eq!(removed(&mut saved), []);
        assert_eq!(machine.registers(), before);
        assert_eq!(*table.0.borrow(), entries);
    }

    // Defect caught: a function that can write memory while no unit
    // translates, whatever the firmware left on at the wake.
    #[test]
    fn bus_mastering_stays_off_from_before_the_sleep_until_the_iommu_is_back()
    {
        let machine = machine();
        let mut saved = save(&machine);
        let mut let_through = Vec::new();
        saved.quiet(&machine, |a| let_through.push(a)).unwrap();
        assert_eq!(let_through, [at(HOST)], "the host bridge's is fixed");
        assert!(!machine.master(PORT) && !machine.master(DISK));
        assert!(machine.master(UNIT), "the unit translates until the sleep");
        // The disk before the port it is behind.
        let order: Vec<Bdf> = machine.writes.borrow().iter().map(|w| w.0).collect();
        assert_eq!(order, [DISK, PORT, HOST]);

        machine.sleep();
        for bdf in [PORT, UNIT]
        {
            machine.set(bdf, 0x04, 0x0010_0407);
        }
        machine.set(PORT, 0x18, 0x0001_0100);
        machine.set(DISK, 0x04, 0x0010_0406);
        let mut still_on = Vec::new();
        saved
            .wake(&machine, |_| {}, |a, still| still_on.push((a, still)))
            .unwrap();
        assert_eq!(still_on, [(at(HOST), StillOn::LetThrough)]);
        for bdf in [PORT, DISK, UNIT]
        {
            assert!(!machine.master(bdf), "{bdf:?} after the wake");
        }
        assert!(
            machine
                .writes
                .borrow()
                .iter()
                .all(|&(bdf, reg, value)| { bdf == HOST || reg != COMMAND || value & MASTER == 0 }),
            "no write of the restore turns it on"
        );
        assert_eq!(
            saved.enable(&machine, at(DISK), true),
            Err(Refusal::OutOfOrder)
        );
        assert!(!machine.master(DISK));

        saved.open_units(&machine).unwrap();
        assert!(machine.master(UNIT) && !machine.master(PORT) && !machine.master(DISK));
        saved.settle(&machine).unwrap();
        assert!(machine.master(PORT) && !machine.master(DISK));
        saved.enable(&machine, at(DISK), true).unwrap();
        assert!(machine.master(DISK));
    }

    // Defect caught: a disk whose unit did not come back given DMA to all of
    // memory.
    #[test]
    fn a_function_confined_before_the_sleep_is_confined_again_or_refused()
    {
        let machine = machine();
        let mut saved = woken(&machine, |_| {});
        saved.settle(&machine).unwrap();
        assert_eq!(
            saved.enable(&machine, at(DISK), false),
            Err(Refusal::Unconfined)
        );
        assert!(!machine.master(DISK));
        // One that ran unconfined does so again.
        saved.enable(&machine, at(UNIT), false).unwrap();
        assert!(machine.master(UNIT));
    }

    // Defect caught: the bridges above a unit left off, so it cannot read its
    // tables.
    #[test]
    fn a_bridge_above_an_iommu_unit_masters_the_bus_with_it()
    {
        let machine = machine();
        let records = machine.records();
        let mut saved = Configuration::save(
            &machine,
            records.iter(),
            |_| Standing::default(),
            &[at(DISK)],
        )
        .unwrap();
        saved.quiet(&machine, |_| {}).unwrap();
        assert!(machine.master(PORT) && machine.master(DISK) && !machine.master(UNIT));
        machine.sleep();
        saved.wake(&machine, |_| {}, |_, _| {}).unwrap();
        assert!(!machine.master(PORT) && !machine.master(DISK));
        saved.open_units(&machine).unwrap();
        assert!(machine.master(PORT) && machine.master(DISK) && !machine.master(UNIT));
    }

    // Defect caught: a sleep entered with a device still writing memory, and
    // an abort that leaves devices without their bus mastering.
    #[test]
    fn a_function_that_stays_a_bus_master_fails_the_step_and_the_abort_undoes_it()
    {
        let machine = machine();
        let before = machine.registers();
        machine.hard_wire(PORT);
        let mut saved = save(&machine);
        assert_eq!(
            saved.quiet(&machine, |_| {}),
            Err(Refusal::StillMaster(at(PORT)))
        );
        assert!(!machine.master(DISK), "turned off before the port");
        assert_eq!(
            saved.wake(&machine, |_| {}, |_, _| {}),
            Err(Refusal::OutOfOrder)
        );
        saved.undo(&machine).unwrap();
        assert_eq!(machine.registers(), before);
    }

    /// The outcome of [`Configuration::quiet`] on a machine with a function at
    /// `bdf` of class `class` and header type `header`, its Bus Master Enable
    /// hard-wired on, of which devmgr has `standing`; and what it let through.
    fn quiet_with(
        bdf: Bdf,
        class: u32,
        header: u32,
        standing: Standing,
    ) -> (Result<(), Refusal>, Vec<Address>)
    {
        let machine = machine();
        machine.add(
            bdf,
            &[
                (0x00, 0x7A04_8086, 0),
                (0x04, MASTER, 0x0547),
                (0x08, class << 8, 0),
                (0x0C, header << 16, 0),
            ],
        );
        machine.hard_wire(bdf);
        let records = machine.records();
        assert!(records.iter().any(|d| address(d) == at(bdf)));
        let of = |a| {
            if a == at(bdf)
            {
                standing
            }
            else
            {
                Standing::default()
            }
        };
        let mut saved = Configuration::save(&machine, records.iter(), of, &[]).unwrap();
        let mut let_through = Vec::new();
        let outcome = saved.quiet(&machine, |a| let_through.push(a));
        let_through.retain(|&a| a != at(HOST));
        (outcome, let_through)
    }

    // Defect caught: a device kept writing memory across the sleep by the
    // class it states of itself.
    #[test]
    fn only_an_unbound_chipset_function_of_a_root_bus_may_stay_a_bus_master()
    {
        let lpc = (0, 31, 0);
        let none = Standing::default();
        assert_eq!(quiet_with(lpc, 0x06_0100, 0, none), (Ok(()), vec![at(lpc)]));

        let refused = |bdf| (Err(Refusal::StillMaster(at(bdf))), vec![]);
        // Behind a bridge, where a card can be plugged in.
        assert_eq!(quiet_with(DISK, 0x06_0100, 0, none), refused(DISK));
        let bound = Standing {
            bound: true,
            ..none
        };
        assert_eq!(quiet_with(lpc, 0x06_0100, 0, bound), refused(lpc));
        let confined = Standing {
            confined: true,
            ..none
        };
        assert_eq!(quiet_with(lpc, 0x06_0100, 0, confined), refused(lpc));
        // A network controller, and a CardBus bridge with its type-2 header.
        assert_eq!(quiet_with(lpc, 0x02_0000, 0, none), refused(lpc));
        assert_eq!(quiet_with(lpc, 0x06_0700, 2, none), refused(lpc));
    }

    // Defect caught: a driver kept, or given, a function no write can stop.
    #[test]
    fn a_function_that_stays_a_bus_master_after_the_wake_gets_no_driver()
    {
        let machine = machine();
        let mut saved = save(&machine);
        saved.quiet(&machine, |_| {}).unwrap();
        machine.sleep();
        machine.hard_wire(DISK);
        // One that arrived, whatever class it states.
        let new = (0, 9, 0);
        machine.add(new, &[(0x00, 0x7A04_8086, 0), (0x08, 0x0601_0000, 0)]);
        machine.hard_wire(new);
        let mut still_on = Vec::new();
        saved
            .wake(&machine, |_| {}, |a, still| still_on.push((a, still)))
            .unwrap();
        assert_eq!(
            still_on,
            [
                (at(HOST), StillOn::LetThrough),
                (at(DISK), StillOn::Refused),
                (at(new), StillOn::Refused),
            ]
        );
        assert_eq!(removed(&mut saved), [at(DISK)]);
        saved.settle(&machine).unwrap();
        saved.answered().unwrap();
        assert_eq!(saved.take_added(), Ok((vec![], 0)));
    }

    // Defect caught: a removed device's driver left bound, or the devices
    // served before it is withdrawn.
    #[test]
    fn a_function_gone_at_the_wake_is_named_once_and_holds_the_bridges()
    {
        let machine = machine();
        let mut saved = woken(&machine, |m| {
            m.functions.borrow_mut().remove(&DISK);
        });
        assert_eq!(saved.open_units(&machine), Err(Refusal::RemovedPending));
        assert!(!machine.master(UNIT));
        assert_eq!(saved.settle(&machine), Err(Refusal::RemovedPending));
        assert!(!machine.master(PORT));
        assert_eq!(removed(&mut saved), [at(DISK)]);
        saved.settle(&machine).unwrap();
        assert_eq!(saved.enable(&machine, at(DISK), true), Err(Refusal::Absent));
        saved.answered().unwrap();
        assert_eq!(saved.take_added(), Ok((vec![], 0)));
    }

    // Defect caught: a driver bound to a new device before the disk its file
    // is on serves.
    #[test]
    fn a_function_added_in_the_sleep_is_held_until_the_answer()
    {
        let machine = machine();
        let new = (0, 9, 0);
        let mut saved = woken(&machine, |m| {
            m.add(
                new,
                &[
                    (0x00, 0x11E8_1234, 0),
                    (0x04, MASTER, 0x0547),
                    (0x08, 0x00FF_0010, 0),
                ],
            );
        });
        assert!(!machine.master(new), "its bus mastering is off meanwhile");
        assert_eq!(removed(&mut saved), []);
        assert_eq!(saved.take_added(), Err(Refusal::OutOfOrder));
        assert_eq!(saved.answered(), Err(Refusal::OutOfOrder));
        saved.settle(&machine).unwrap();
        assert_eq!(saved.take_added(), Err(Refusal::OutOfOrder));
        saved.answered().unwrap();
        assert_eq!(saved.take_added(), Ok((vec![at(new)], 0)));
    }

    // Defect caught: one card's configuration written into another.
    #[test]
    fn a_card_replaced_in_the_sleep_is_removed_and_added()
    {
        let machine = machine();
        let mut saved = woken(&machine, |m| add_disk(m, 0x1041_1AF4));
        assert_eq!(machine.dword(DISK, 0x14), 0, "its BARs are its own");
        assert_eq!(removed(&mut saved), [at(DISK)]);
        saved.settle(&machine).unwrap();
        saved.answered().unwrap();
        assert_eq!(saved.take_added(), Ok((vec![at(DISK)], 0)));
    }

    // Defect caught: a function decoding at an address that is not its own.
    #[test]
    fn a_function_that_does_not_take_its_bars_back_is_removed_and_not_added()
    {
        let machine = machine();
        let mut saved = woken(&machine, |m| {
            m.functions.borrow_mut().get_mut(&DISK).unwrap().writable[5] = 0;
        });
        assert_eq!(machine.dword(DISK, 0x04) & 0x3, 0, "its decode stays off");
        assert_eq!(removed(&mut saved), [at(DISK)]);
        saved.settle(&machine).unwrap();
        saved.answered().unwrap();
        assert_eq!(saved.take_added(), Ok((vec![], 0)));
    }

    // Defect caught: a bridge decoding at an address that is not its own, and
    // drivers kept for functions no access reaches.
    #[test]
    fn a_bridge_that_does_not_take_its_bars_back_is_removed_with_what_lies_behind()
    {
        let machine = machine();
        let mut saved = woken(&machine, |m| {
            m.functions.borrow_mut().get_mut(&PORT).unwrap().writable[4] = 0;
        });
        assert_eq!(machine.dword(PORT, 0x04) & 0x3, 0, "its decode stays off");
        assert_eq!(removed(&mut saved), [at(PORT), at(DISK)]);
        saved.settle(&machine).unwrap();
        assert!(!machine.master(PORT));
        saved.answered().unwrap();
        assert_eq!(saved.take_added(), Ok((vec![], 0)));
    }

    // Defect caught: a card with nothing saved of it given decode at 0 and
    // counted as restored.
    #[test]
    fn a_card_absent_when_it_was_saved_is_removed_and_added()
    {
        let machine = machine();
        let records = machine.records();
        let card = machine.functions.borrow_mut().remove(&DISK).unwrap();
        let mut saved =
            Configuration::save(&machine, records.iter(), standing, &[at(UNIT)]).unwrap();
        saved.quiet(&machine, |_| {}).unwrap();
        machine.sleep();
        let mut card = card;
        card.regs.clone_from(&card.reset);
        machine.functions.borrow_mut().insert(DISK, card);
        saved.wake(&machine, |_| {}, |_, _| {}).unwrap();
        assert_eq!(machine.dword(DISK, 0x04) & 0x3, 0, "nothing decodes at 0");
        assert_eq!(removed(&mut saved), [at(DISK)]);
        saved.settle(&machine).unwrap();
        saved.answered().unwrap();
        assert_eq!(saved.take_added(), Ok((vec![at(DISK)], 0)));
    }

    // Defect caught: a card pulled between two reads of its save kept over the
    // all ones they left.
    #[test]
    fn a_card_pulled_during_its_save_is_removed_and_added()
    {
        for answers in 0..1000
        {
            let machine = machine();
            let records = machine.records();
            machine.disk_answers.set(Some(answers));
            let mut saved =
                Configuration::save(&machine, records.iter(), standing, &[at(UNIT)]).unwrap();
            machine.disk_answers.set(None);
            saved.quiet(&machine, |_| {}).unwrap();
            machine.sleep();
            saved.wake(&machine, |_| {}, |_, _| {}).unwrap();
            let gone = removed(&mut saved);
            if !machine.missed.get()
            {
                assert_eq!(gone, [], "a card there for the whole save is kept");
                return;
            }
            assert_eq!(gone, [at(DISK)], "pulled after {answers} reads");
            saved.settle(&machine).unwrap();
            saved.answered().unwrap();
            assert_eq!(saved.take_added(), Ok((vec![at(DISK)], 0)));
        }
        panic!("the save never ends");
    }

    // Defect caught: the all ones a pulled card leaves in place of its table
    // given back to it, or the card kept without its table.
    #[test]
    fn a_card_pulled_while_its_table_is_read_is_removed_and_added()
    {
        let machine = machine();
        let mut saved = save(&machine);
        let table = Memory(RefCell::new([u32::MAX; 8]));
        machine.disk_answers.set(Some(0));
        assert_eq!(
            saved.save_table(&machine, at(DISK), &table),
            Err(Refusal::Absent)
        );
        machine.disk_answers.set(None);
        saved.quiet(&machine, |_| {}).unwrap();
        machine.sleep();
        saved.wake(&machine, |_| {}, |_, _| {}).unwrap();
        assert_eq!(
            saved.restore_table(&machine, at(DISK), &table),
            Err(Refusal::Absent)
        );
        assert_eq!(removed(&mut saved), [at(DISK)]);
        saved.settle(&machine).unwrap();
        saved.answered().unwrap();
        assert_eq!(saved.take_added(), Ok((vec![at(DISK)], 0)));
    }

    // Defect caught: decode on over registers that were not saved.
    #[test]
    fn a_header_whose_bars_are_not_saved_comes_back_without_decode()
    {
        let machine = machine();
        let card_bus = (0, 6, 0);
        machine.add(
            card_bus,
            &[
                (0x00, 0xAC56_104C, 0),
                (0x04, 0, 0x0547),
                (0x08, 0x0607_0000, 0),
                (0x0C, 0x0002_0000, 0),
                (0x10, 0, 0xFFFF_F000),
            ],
        );
        machine.set(card_bus, 0x04, 0x0103);
        machine.set(card_bus, 0x10, 0x8040_0000);
        let records = machine.records();
        let mut saved =
            Configuration::save(&machine, records.iter(), standing, &[at(UNIT)]).unwrap();
        saved.quiet(&machine, |_| {}).unwrap();
        machine.sleep();
        saved.wake(&machine, |_| {}, |_, _| {}).unwrap();
        assert_eq!(machine.dword(card_bus, 0x04), 0x0100);
        assert_eq!(removed(&mut saved), []);
    }

    // Defect caught: every sleep aborted, or a bridge left a bus master, by a
    // bridge the firmware did not configure.
    #[test]
    fn a_bridge_that_is_not_configured_leads_nowhere()
    {
        let machine = machine();
        let idle = (0, 7, 0);
        machine.add(
            idle,
            &[
                (0x00, 0x000C_1B36, 0),
                (0x04, 0, 0x0547),
                (0x08, 0x0604_0000, 0),
                (0x0C, 0x0001_0000, 0),
            ],
        );
        machine.set(idle, 0x04, MASTER);
        let records = machine.records();
        let of_idle = records.iter().find(|d| address(d) == at(idle)).unwrap();
        assert_eq!(of_idle.bridge_buses, Some((0, 0)));
        let mut saved =
            Configuration::save(&machine, records.iter(), standing, &[at(UNIT)]).unwrap();
        let mut let_through = Vec::new();
        saved.quiet(&machine, |a| let_through.push(a)).unwrap();
        assert_eq!(let_through, [at(HOST)]);
        assert!(!machine.master(idle), "it is above no unit");
    }

    // Defect caught: a card in a slot the wake left unpowered taken for a
    // removed one.
    #[test]
    fn a_slot_powered_again_is_waited_for()
    {
        let machine = machine();
        let slot = PORT_EXPRESS + SLOT_CONTROL;
        let mut saved = save(&machine);
        saved.quiet(&machine, |_| {}).unwrap();
        machine.sleep();
        machine.set(PORT, slot, u32::from(SLOTCTL_POWER_OFF));
        machine.set(PORT, PORT_EXPRESS + 0x10, 0);
        machine.link_down_ms.set(50);
        let mut waited = 0;
        saved
            .wake(
                &machine,
                |ms| {
                    waited += ms;
                    machine
                        .link_down_ms
                        .set(machine.link_down_ms.get().saturating_sub(ms));
                    if machine.link_down_ms.get() == 0
                    {
                        let link = u32::from(LINK_ACTIVE) << 16;
                        machine.set(PORT, PORT_EXPRESS + 0x10, 0x40 | link);
                    }
                },
                |_, _| {},
            )
            .unwrap();
        assert_eq!(waited, 50 + LINK_SETTLE_MS);
        assert_eq!(removed(&mut saved), []);
        assert_eq!(machine.dword(DISK, 0x14), 0x8000_1000);
    }

    // Defect caught: vectors unmasked over a table the sleep emptied.
    #[test]
    fn msi_x_without_a_saved_table_comes_back_off()
    {
        let machine = machine();
        let table = Memory(RefCell::new([0; 8]));
        let saved = woken(&machine, |_| {});
        assert_eq!(machine.dword(DISK, 0x40) >> 30, 0b01);
        assert_eq!(
            saved.restore_table(&machine, at(DISK), &table),
            Err(Refusal::NoTable)
        );
    }

    // Defect caught: a table saved or restored on the wrong side of the sleep,
    // or of a function whose MSI-X is off.
    #[test]
    fn a_table_is_saved_before_the_sleep_and_restored_after_it()
    {
        let machine = machine();
        let table = Memory(RefCell::new([0; 8]));
        let mut saved = save(&machine);
        assert_eq!(
            saved.save_table(&machine, at(UNIT), &table),
            Err(Refusal::NoTable)
        );
        assert_eq!(
            saved.save_table(&machine, at((0, 9, 0)), &table),
            Err(Refusal::Absent)
        );
        assert_eq!(
            saved.restore_table(&machine, at(DISK), &table),
            Err(Refusal::OutOfOrder)
        );
        saved.quiet(&machine, |_| {}).unwrap();
        machine.sleep();
        saved.wake(&machine, |_| {}, |_, _| {}).unwrap();
        assert_eq!(
            saved.save_table(&machine, at(DISK), &table),
            Err(Refusal::OutOfOrder)
        );
        assert_eq!(saved.undo(&machine), Err(Refusal::OutOfOrder));
        assert_eq!(saved.quiet(&machine, |_| {}), Err(Refusal::OutOfOrder));
    }
}
