// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/pci_records.rs

//! The PCI device records: every PCI function devmgr knows, the boot scan's
//! in record order (segment, bus, device, function), then each function
//! that arrives later, with each record's place in the
//! bind passes ([`RecordState`]), and where a record's `INTx` is routed
//! through the records' bridges ([`intx_route`])
//! ([docs/driver-binding.md](../../../../docs/driver-binding.md) § Device
//! Records).
//!
//! A record is never moved or taken out, so every index stays valid: a
//! removed function's record stays, [`RecordState::Removed`], and a function
//! that arrives at its address takes it over, under a generation one higher
//! ([`PciRecordId`]). The records are so at most one per address, however
//! often a slot's card is removed and added.

extern crate alloc;

use alloc::collections::TryReserveError;
use alloc::vec::Vec;

use crate::hotplug::{bar_page_span, bar_spans};
use crate::scan::PciDevice;

/// Where a record stands in the bind passes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordState
{
    /// Neither a driver devmgr started nor devmgr itself holds the
    /// function; a pass may bind it.
    Unbound,
    /// A driver was started for the function, or devmgr took it itself: as a
    /// RISC-V IOMMU unit for the IOMMU driver, whether or not that driver
    /// starts, or as the port of a hotplug slot its poller manages; no pass
    /// binds it again.
    Bound,
    /// The function's slot is being emptied, or a wake found the function gone,
    /// whether a driver was started for it or not: no pass binds it, and no
    /// driver is started for it again.
    Leaving,
    /// The function is gone: no pass matches the record again until a
    /// function arrives at its address and takes it over.
    Removed,
}

/// One function's hold of a record: the record's index, and its generation,
/// which rises each time a new function takes the record over. What outlives
/// the function, a restart or a create retry that is pending, names it so,
/// and finds the record another's ([`PciRecords::state_of`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PciRecordId
{
    index: usize,
    generation: u64,
}

impl PciRecordId
{
    /// The record's index.
    #[must_use]
    pub const fn index(self) -> usize
    {
        self.index
    }
}

/// A record's state and generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Standing
{
    state: RecordState,
    /// The functions that took the record over: 0 for its first.
    generation: u64,
}

impl Standing
{
    /// A record of its first function, unbound.
    const NEW: Self = Self {
        state: RecordState::Unbound,
        generation: 0,
    };
}

/// Why [`PciRecords::append`] refused a function.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppendError
{
    /// A record that is not removed already holds the function's address.
    Present,
    /// The records could not grow; they are as they were.
    NoMemory,
}

/// The PCI device records, in record order, each with its state.
pub struct PciRecords
{
    devices: Vec<PciDevice>,
    /// The standing of each record of `devices`, in the same order.
    states: Vec<Standing>,
}

impl PciRecords
{
    /// The records of the boot scan's `devices`, sorted into record order,
    /// none bound; `None` when the states cannot be allocated.
    #[must_use]
    pub fn new(mut devices: Vec<PciDevice>) -> Option<Self>
    {
        devices.sort_unstable_by_key(address);
        let mut states = Vec::new();
        states.try_reserve_exact(devices.len()).ok()?;
        states.resize(devices.len(), Standing::NEW);
        Some(Self { devices, states })
    }

    /// Every record, removed ones included, in record order.
    #[must_use]
    pub fn devices(&self) -> &[PciDevice]
    {
        &self.devices
    }

    /// The state of the record at `index`; `None` past the last record.
    #[must_use]
    pub fn state(&self, index: usize) -> Option<RecordState>
    {
        self.states.get(index).map(|s| s.state)
    }

    /// The hold the function of the record at `index` has of it now; `None`
    /// past the last record.
    #[must_use]
    pub fn id(&self, index: usize) -> Option<PciRecordId>
    {
        self.states.get(index).map(|s| PciRecordId {
            index,
            generation: s.generation,
        })
    }

    /// The state of the record `id` names while its function still holds it;
    /// `None` once another function took the record over.
    #[must_use]
    pub fn state_of(&self, id: PciRecordId) -> Option<RecordState>
    {
        self.states
            .get(id.index)
            .filter(|s| s.generation == id.generation)
            .map(|s| s.state)
    }

    /// The function of the record at `index` when no driver has been
    /// started for it and it is not removed: one a pass may bind.
    #[must_use]
    pub fn unbound_at(&self, index: usize) -> Option<&PciDevice>
    {
        self.devices
            .get(index)
            .filter(|_| self.state(index) == Some(RecordState::Unbound))
    }

    /// Every record a pass may bind, with its index, in record order.
    pub fn unbound(&self) -> impl Iterator<Item = (usize, &PciDevice)>
    {
        self.devices
            .iter()
            .zip(&self.states)
            .enumerate()
            .filter(|(_, (_, standing))| standing.state == RecordState::Unbound)
            .map(|(index, (device, _))| (index, device))
    }

    /// The record not removed of the function at `at` (segment, bus, device,
    /// function), by its index; `None` when none is.
    #[must_use]
    pub fn live_at(&self, at: (u16, u8, u8, u8)) -> Option<usize>
    {
        self.devices
            .iter()
            .zip(&self.states)
            .position(|(d, s)| address(d) == at && s.state != RecordState::Removed)
    }

    /// Another function that has an MMIO BAR in a page of the `bytes` at
    /// `phys`, a range of `device`'s BARs a bind would deliver; the first of
    /// one that is not removed. A capability covers whole pages, so the
    /// driver it is given to would reach that function's registers too. A BAR
    /// no firmware placed (base 0) is in none.
    #[must_use]
    pub fn page_sharer(&self, device: &PciDevice, phys: u64, bytes: u64) -> Option<&PciDevice>
    {
        let (base, end) = bar_page_span(phys, bytes);
        self.devices
            .iter()
            .zip(&self.states)
            .filter(|(other, standing)| {
                standing.state != RecordState::Removed && address(other) != address(device)
            })
            .map(|(other, _)| other)
            .find(|other| {
                bar_spans(other).any(|(at, len)| at < end && base < at.saturating_add(len))
            })
    }

    /// Record that the function of the record at `index` is held: a driver
    /// was started for it, or devmgr took it as a RISC-V IOMMU unit or a
    /// managed hotplug slot's port. Returns
    /// whether it was unbound; a bound or removed record is left as it is.
    pub fn mark_bound(&mut self, index: usize) -> bool
    {
        match self.states.get_mut(index).map(|s| &mut s.state)
        {
            Some(state @ RecordState::Unbound) =>
            {
                *state = RecordState::Bound;
                true
            }
            _ => false,
        }
    }

    /// Record that the slot of the function of the record at `index` is being
    /// emptied, or that a wake found the function gone. A removed record is left
    /// as it is.
    pub fn mark_leaving(&mut self, index: usize)
    {
        if let Some(standing) = self.states.get_mut(index)
            && standing.state != RecordState::Removed
        {
            standing.state = RecordState::Leaving;
        }
    }

    /// Record that the function of the record at `index` is gone. Returns
    /// whether the record was not removed already.
    pub fn remove(&mut self, index: usize) -> bool
    {
        match self.states.get_mut(index).map(|s| &mut s.state)
        {
            Some(state) if *state != RecordState::Removed =>
            {
                *state = RecordState::Removed;
                true
            }
            _ => false,
        }
    }

    /// Record `device`, a function that arrived after the boot scan, unbound,
    /// and return its record's index: the removed record at its address, taken
    /// over under the next generation, else a new one after every other.
    ///
    /// A removed record's index is held by nothing that acts on it for the
    /// new function: a bind pass holds one only within the pass, the counts of
    /// a driver's instance limit give a removed record's instance back before
    /// a function can arrive there ([`crate::binding::BoundCounts`]), and a
    /// pending restart or create retry holds a [`PciRecordId`].
    ///
    /// # Errors
    /// [`AppendError::Present`] when a record that is not removed holds its
    /// address; [`AppendError::NoMemory`] when the records cannot grow. The
    /// records are unchanged on either.
    pub fn append(&mut self, device: PciDevice) -> Result<usize, AppendError>
    {
        self.append_reserving(device, |devices, states| {
            devices.try_reserve(1)?;
            states.try_reserve(1)
        })
    }

    /// [`Self::append`], with `reserve` making room for one more record in
    /// each list, when one is made, before anything is changed.
    fn append_reserving<R>(&mut self, device: PciDevice, reserve: R) -> Result<usize, AppendError>
    where
        R: FnOnce(&mut Vec<PciDevice>, &mut Vec<Standing>) -> Result<(), TryReserveError>,
    {
        let at = address(&device);
        let present = self
            .devices
            .iter()
            .zip(&self.states)
            .any(|(d, s)| s.state != RecordState::Removed && address(d) == at);
        if present
        {
            return Err(AppendError::Present);
        }
        let left = self
            .devices
            .iter_mut()
            .zip(&mut self.states)
            .enumerate()
            .find(|(_, (d, _))| address(d) == at);
        if let Some((index, (record, standing))) = left
        {
            *record = device;
            *standing = Standing {
                state: RecordState::Unbound,
                generation: standing.generation.saturating_add(1),
            };
            return Ok(index);
        }
        reserve(&mut self.devices, &mut self.states).map_err(|_| AppendError::NoMemory)?;
        let index = self.devices.len();
        self.devices.push(device);
        self.states.push(Standing::NEW);
        Ok(index)
    }
}

/// A function's address: segment, bus, device, function.
fn address(device: &PciDevice) -> (u16, u8, u8, u8)
{
    (device.segment, device.bus, device.dev, device.func)
}

/// Where a function's `INTx` is routed: on the secondary bus of a
/// PCI-to-PCI bridge that routes it, or on its root bus.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntxRoute
{
    /// The address (segment, bus, device, function) of the bridge whose
    /// secondary bus the interrupt is routed on; `None` for the root bus.
    pub bridge: Option<(u16, u8, u8, u8)>,
    /// The bus: the bridge's secondary bus, or the root bus.
    pub bus: u8,
    /// The pin, `INTA`..=`INTD` (1..=4), the interrupt reaches that bus with.
    pub pin: u8,
    /// The device number on that bus it reaches it at.
    pub dev: u8,
}

/// Where `function`'s interrupt pin is routed: walking up from its bus, on
/// the secondary bus of the first bridge `routes` holds for one that routes
/// its own buses (a PCI-to-PCI bridge with a `_PRT`), else on its root bus;
/// the pin swizzled at each bridge passed on the way by the device number
/// below it (PCI-to-PCI Bridge Architecture Specification § 9.1). A bridge is
/// one of `records`, in `function`'s segment, whose secondary bus is the bus
/// the walk is on; a bus no such bridge leads to is a root bus. A bridge whose
/// secondary bus is not above its own bus is not configured and leads
/// nowhere, so every step climbs to a lower bus and the walk ends. `None` for
/// a function with no pin (`INTA`..=`INTD`, 1..=4).
#[must_use]
pub fn intx_route(
    records: &[PciDevice],
    function: &PciDevice,
    routes: impl Fn((u16, u8, u8, u8)) -> bool,
) -> Option<IntxRoute>
{
    if !(1..=4).contains(&function.irq_pin)
    {
        return None;
    }
    let (mut pin, mut dev, mut bus) = (function.irq_pin, function.dev, function.bus);
    while let Some(bridge) = records.iter().find(|b| {
        b.segment == function.segment
            && b.bridge_buses
                .is_some_and(|(secondary, _)| secondary == bus && secondary > b.bus)
    })
    {
        if routes(address(bridge))
        {
            return Some(IntxRoute {
                bridge: Some(address(bridge)),
                bus,
                pin,
                dev,
            });
        }
        pin = swizzle(pin, dev);
        dev = bridge.dev;
        bus = bridge.bus;
    }
    Some(IntxRoute {
        bridge: None,
        bus,
        pin,
        dev,
    })
}

/// The pin on a bridge's primary side that pin `pin` (1..=4) of device
/// `dev` on its secondary bus is wired to (PCI-to-PCI Bridge Architecture
/// Specification § 9.1, Table 9-1).
fn swizzle(pin: u8, dev: u8) -> u8
{
    // `pin` is 1..=4, so each step stays below 8.
    (pin.saturating_sub(1).saturating_add(dev % 4) % 4).saturating_add(1)
}

#[cfg(test)]
pub(crate) mod tests
{
    use super::*;
    use virtio_core::VirtioPciStartupInfo;

    use crate::scan::MAX_BARS;

    /// A function at `(segment, bus, dev, func)` with `INTx` pin `pin`, a
    /// bridge to `bridge` (secondary, subordinate) when given.
    pub(crate) fn function(at: (u16, u8, u8, u8), pin: u8, bridge: Option<(u8, u8)>) -> PciDevice
    {
        PciDevice {
            segment: at.0,
            bus: at.1,
            dev: at.2,
            func: at.3,
            vendor_id: 0x1B36,
            device_id: 0x0001,
            class_code: 0,
            revision: 0,
            subsystem_vendor: 0,
            subsystem_id: 0,
            bar_phys: [0; MAX_BARS],
            bar_size: [0; MAX_BARS],
            bar_is_mmio: [false; MAX_BARS],
            bar_pci_idx: [0; MAX_BARS],
            bar_count: 0,
            irq_line: 0,
            irq_pin: pin,
            virtio_info: VirtioPciStartupInfo::default(),
            bridge_buses: bridge,
            msi: None,
            msix: None,
        }
    }

    /// The `INTx` pin and device number `device`'s interrupt reaches its root
    /// bus with, through every bridge of `records`.
    fn root_pin_and_dev(records: &PciRecords, device: &PciDevice) -> Option<(u8, u8)>
    {
        intx_route(records.devices(), device, |_| false).map(|route| (route.pin, route.dev))
    }

    fn addresses(records: &PciRecords) -> Vec<(u16, u8, u8, u8)>
    {
        records.devices().iter().map(address).collect()
    }

    /// A boot scan of three functions on bus 0, given out of order.
    fn boot() -> PciRecords
    {
        PciRecords::new(vec![
            function((0, 0, 3, 0), 1, None),
            function((0, 0, 1, 0), 1, None),
            function((0, 0, 2, 0), 1, None),
        ])
        .expect("states allocated")
    }

    #[test]
    fn appended_records_follow_the_boot_scan_in_arrival_order()
    {
        let mut records = boot();
        assert_eq!(records.append(function((0, 5, 0, 0), 1, None)), Ok(3));
        assert_eq!(records.append(function((0, 4, 0, 0), 1, None)), Ok(4));
        assert_eq!(
            addresses(&records),
            [
                (0, 0, 1, 0),
                (0, 0, 2, 0),
                (0, 0, 3, 0),
                (0, 5, 0, 0),
                (0, 4, 0, 0)
            ]
        );
        assert_eq!(records.state(4), Some(RecordState::Unbound));
    }

    #[test]
    fn a_removed_record_is_never_offered_to_a_pass_again()
    {
        let mut records = boot();
        assert!(records.remove(1));
        assert!(!records.remove(1));
        assert!(!records.mark_bound(1));
        assert_eq!(records.state(1), Some(RecordState::Removed));
        assert!(records.unbound_at(1).is_none());
        let offered: Vec<usize> = records.unbound().map(|(i, _)| i).collect();
        assert_eq!(offered, [0, 2]);
        // A bound record is not offered either, and stays bound.
        assert!(records.mark_bound(0));
        assert!(!records.mark_bound(0));
        let offered: Vec<usize> = records.unbound().map(|(i, _)| i).collect();
        assert_eq!(offered, [2]);
    }

    // Defect caught: a driver given the whole page of a BAR shorter than one,
    // the registers of the next function's BAR in that page with it.
    #[test]
    fn a_bar_that_shares_a_page_with_another_functions_is_found()
    {
        let with_bar = |dev: u8, phys: u64, size: u64, mmio: bool| {
            let mut device = function((0, 0, dev, 0), 1, None);
            device.bar_phys[0] = phys;
            device.bar_size[0] = size;
            device.bar_is_mmio[0] = mmio;
            device.bar_count = 1;
            device
        };
        let short = with_bar(1, 0x8000_0000, 0x100, true);
        let same_page = with_bar(2, 0x8000_0100, 0x100, true);
        let next_page = with_bar(3, 0x8000_1000, 0x100, true);
        let ports = with_bar(4, 0x8000_2000, 0x20, false);
        let unplaced = with_bar(5, 0, 0x1_0000_0000, true);
        let two_pages = with_bar(6, 0x8000_1800, 0x1000, true);
        let sharer = |records: &PciRecords, device: &PciDevice| {
            let (phys, bytes) = (device.bar_phys[0], device.bar_size[0]);
            records.page_sharer(device, phys, bytes).map(|d| d.dev)
        };
        let mut records =
            PciRecords::new(vec![short, same_page, next_page, ports, unplaced]).expect("records");
        assert_eq!(sharer(&records, &short), Some(2));
        assert_eq!(sharer(&records, &same_page), Some(1));
        assert_eq!(sharer(&records, &next_page), None, "alone in its page");
        // An I/O BAR's port numbers and a BAR never placed are in no page.
        assert!(records.page_sharer(&short, 0x8000_2000, 0x1000).is_none());
        // A range that ends inside a page reaches the whole of it.
        records.append(two_pages).expect("room for the record");
        assert_eq!(sharer(&records, &next_page), Some(6));
        assert_eq!(sharer(&records, &two_pages), Some(3));
        // A removed function's registers are gone.
        assert!(records.remove(1));
        assert_eq!(sharer(&records, &short), None);
    }

    #[test]
    fn a_function_again_at_a_removed_address_takes_its_record_over()
    {
        let mut records = boot();
        let mut again = function((0, 0, 2, 0), 1, None);
        again.device_id = 0x0002;
        assert_eq!(records.append(again), Err(AppendError::Present));
        assert!(records.mark_bound(1));
        let first = records.id(1).expect("a record");
        assert_eq!(records.state_of(first), Some(RecordState::Bound));
        assert!(records.remove(1));
        assert_eq!(records.state_of(first), Some(RecordState::Removed));
        assert_eq!(records.append(again), Ok(1));
        assert_eq!(records.state(1), Some(RecordState::Unbound));
        assert_eq!(records.devices()[1].device_id, 0x0002);
        let offered: Vec<usize> = records.unbound().map(|(i, _)| i).collect();
        assert_eq!(offered, [0, 1, 2]);
        // What the first function's hold names is not the second's record.
        assert_eq!(records.state_of(first), None);
        let second = records.id(1).expect("a record");
        assert_eq!(second.index(), first.index());
        assert_eq!(records.state_of(second), Some(RecordState::Unbound));
    }

    // Defect caught: removal and add events in turn for a card that stays in
    // its slot, each adding a record, so the records grow without a bound.
    #[test]
    fn a_card_removed_and_added_in_turn_adds_no_record()
    {
        let mut records = boot();
        let card = function((0, 5, 0, 0), 1, None);
        for _ in 0..1000
        {
            assert_eq!(records.append(card), Ok(3));
            assert!(records.mark_bound(3));
            assert!(records.remove(3));
        }
        assert_eq!(records.devices().len(), 4);
    }

    // Defect caught: a take-over that asks for memory it does not need, so
    // a card's return fails while devmgr is short.
    #[test]
    fn a_take_over_needs_no_memory()
    {
        let mut records = boot();
        assert!(records.remove(1));
        assert_eq!(
            records.append_reserving(function((0, 0, 2, 0), 1, None), |_, _| panic!("no growth")),
            Ok(1)
        );
    }

    #[test]
    fn a_refused_growth_leaves_the_records_as_they_were()
    {
        let mut records = boot();
        assert!(records.mark_bound(0));
        let refused = records.append_reserving(function((0, 6, 0, 0), 1, None), |_, _| {
            Vec::<u8>::new().try_reserve(usize::MAX)
        });
        assert_eq!(refused, Err(AppendError::NoMemory));
        assert_eq!(
            addresses(&records),
            [(0, 0, 1, 0), (0, 0, 2, 0), (0, 0, 3, 0)]
        );
        assert_eq!(records.state(0), Some(RecordState::Bound));
        assert_eq!(records.state(3), None);
        // The records still grow once memory allows.
        assert_eq!(records.append(function((0, 6, 0, 0), 1, None)), Ok(3));
    }

    #[test]
    fn a_root_bus_function_keeps_its_own_pin_and_device()
    {
        let records = boot();
        for device in records.devices()
        {
            assert_eq!(root_pin_and_dev(&records, device), Some((1, device.dev)));
        }
        let none = PciRecords::new(vec![function((0, 0, 4, 0), 0, None)]).expect("allocated");
        assert_eq!(root_pin_and_dev(&none, &none.devices()[0]), None);
    }

    #[test]
    fn the_pin_swizzles_at_each_bridge_on_the_way_to_the_root_bus()
    {
        // Root port 00:03.0 to bus 1; on it, a switch port 01:00.0 to bus 2.
        let records = PciRecords::new(vec![
            function((0, 0, 3, 0), 1, Some((1, 2))),
            function((0, 1, 0, 0), 1, Some((2, 2))),
            function((0, 1, 0, 1), 2, None),
            function((0, 2, 5, 0), 2, None),
        ])
        .expect("allocated");
        let route = |at| {
            records
                .devices()
                .iter()
                .find(|d| address(d) == at)
                .and_then(|d| root_pin_and_dev(&records, d))
        };
        // 01:00.1 INTB: device 0 leaves it INTB at the root port 00:03.
        assert_eq!(route((0, 1, 0, 1)), Some((2, 3)));
        // 02:05.0 INTB: device 5 turns it INTC on bus 1, and device 0 leaves
        // it INTC at the root port 00:03.
        assert_eq!(route((0, 2, 5, 0)), Some((3, 3)));
        // The bridges themselves, on their own pins.
        assert_eq!(route((0, 1, 0, 0)), Some((1, 3)));
        assert_eq!(route((0, 0, 3, 0)), Some((1, 3)));
    }

    #[test]
    fn a_bridge_that_routes_its_buses_ends_the_walk_at_its_secondary_bus()
    {
        // Root port 00:1c.0 to buses 1..=3; on bus 1, a switch's upstream port
        // 01:00.0 to buses 2..=3; on bus 2, a downstream port 02:01.0 to bus 3;
        // on bus 3, a function 03:00.0 on INTB.
        let records = PciRecords::new(vec![
            function((0, 0, 0x1C, 0), 1, Some((1, 3))),
            function((0, 1, 0, 0), 1, Some((2, 3))),
            function((0, 2, 1, 0), 1, Some((3, 3))),
            function((0, 3, 0, 0), 2, None),
        ])
        .expect("allocated");
        let leaf = records.devices()[3];
        let route = |routes: &[(u16, u8, u8, u8)]| {
            intx_route(records.devices(), &leaf, |at| routes.contains(&at))
        };
        // No bridge routes: INTB of device 0 on bus 3, INTB at device 1 on
        // bus 2, INTC at device 0 on bus 1, INTC at the root port 00:1c.
        assert_eq!(
            route(&[]),
            Some(IntxRoute {
                bridge: None,
                bus: 0,
                pin: 3,
                dev: 0x1C
            })
        );
        // The root port routes its buses: the walk ends on bus 1, the pin
        // swizzled across the two switch ports only.
        assert_eq!(
            route(&[(0, 0, 0x1C, 0)]),
            Some(IntxRoute {
                bridge: Some((0, 0, 0x1C, 0)),
                bus: 1,
                pin: 3,
                dev: 0
            })
        );
        // The nearest bridge that routes wins.
        assert_eq!(
            route(&[(0, 0, 0x1C, 0), (0, 2, 1, 0)]),
            Some(IntxRoute {
                bridge: Some((0, 2, 1, 0)),
                bus: 3,
                pin: 2,
                dev: 0
            })
        );
    }

    #[test]
    fn an_appended_function_is_routed_through_the_boot_bridges()
    {
        let mut records =
            PciRecords::new(vec![function((0, 0, 2, 0), 1, Some((7, 7)))]).expect("allocated");
        let index = records
            .append(function((0, 7, 0, 0), 4, None))
            .expect("appended");
        // INTD of device 0 is INTD at the port 00:02.
        assert_eq!(
            root_pin_and_dev(&records, &records.devices()[index]),
            Some((4, 2))
        );
    }

    #[test]
    fn an_unconfigured_bridge_or_another_segment_leads_nowhere()
    {
        let records = PciRecords::new(vec![
            // Secondary bus 0: never configured.
            function((0, 0, 2, 0), 1, Some((0, 0))),
            // A bridge to bus 3 in segment 1.
            function((1, 0, 4, 0), 1, Some((3, 3))),
            function((0, 3, 1, 0), 1, None),
        ])
        .expect("allocated");
        for device in records.devices()
        {
            assert_eq!(root_pin_and_dev(&records, device), Some((1, device.dev)));
        }
    }

    #[test]
    fn every_pin_and_device_swizzles_as_the_bridge_specification_tabulates()
    {
        // Table 9-1: device 0 keeps the pin, each further device turns it one
        // further, INTD wrapping to INTA.
        assert_eq!(swizzle(1, 0), 1);
        assert_eq!(swizzle(1, 1), 2);
        assert_eq!(swizzle(4, 1), 1);
        assert_eq!(swizzle(3, 2), 1);
        assert_eq!(swizzle(2, 7), 1);
        assert_eq!(swizzle(4, 31), 3);
    }
}
