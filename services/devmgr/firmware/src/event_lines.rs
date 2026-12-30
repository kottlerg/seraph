// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/event_lines.rs

//! The interrupts of the machine's Generic Event Devices (`ACPI0013`, ACPI 6.5
//! § 5.6.9), read from the definition blocks without evaluating any AML.
//!
//! acpid finds the same interrupts by evaluating each event device's `_CRS`
//! and asks devmgr for them. devmgr serves an interrupt only when this
//! reading holds it, and takes its line and mode from here, so acpid, which
//! runs the firmware's AML, cannot name another line. A device that the walk
//! ([`aml::devices`]) does not report, one with a `_CRS` that is a control
//! method among them, has no interrupt here.

extern crate alloc;

use alloc::vec::Vec;

use ::aml::resource::{self, Resource};

use crate::aml::{self, AmlDevice, irq_mode};

/// The `_HID` or `_CID` of a Generic Event Device.
const EVENT_DEVICE: &[u8] = b"ACPI0013";

/// An interrupt as a descriptor of a `_CRS` names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interrupt
{
    /// Its number.
    pub number: u32,
    /// Whether an IRQ descriptor names it, whose number is an ISA IRQ, not an
    /// Extended Interrupt descriptor, whose number is a line's.
    pub isa: bool,
}

/// The table could not grow to hold an interrupt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NoMemory;

/// The interrupts of every event device, each with the `SYS_IRQ_REGISTER` mode
/// its descriptor gives.
#[derive(Default)]
pub struct EventLines
{
    listed: Vec<(Interrupt, u64)>,
}

impl EventLines
{
    /// A list of no interrupt.
    #[must_use]
    pub const fn new() -> Self
    {
        Self { listed: Vec::new() }
    }

    /// Add the interrupts of the event devices of `table`, a DSDT or an SSDT.
    /// A descriptor whose length does not fit its kind is skipped, and one
    /// that runs past its template ends it.
    ///
    /// # Errors
    ///
    /// [`NoMemory`] when the list cannot hold them all: some may be missing,
    /// so the caller drops the list.
    pub fn walk(&mut self, table: &[u8]) -> Result<(), NoMemory>
    {
        let mut result = Ok(());
        aml::devices(table, |device| {
            if result.is_ok() && is_event_device(device)
            {
                result = self.add_device(device);
            }
        });
        result
    }

    fn add_device(&mut self, device: &AmlDevice<'_>) -> Result<(), NoMemory>
    {
        for descriptor in resource::descriptors(device.crs.unwrap_or(&[]))
        {
            match descriptor
            {
                Ok(Resource::Irq(irq)) =>
                {
                    let mode = irq_mode(irq.level(), irq.active_low());
                    for number in (0..16u32).filter(|bit| irq.mask & (1 << bit) != 0)
                    {
                        self.add(Interrupt { number, isa: true }, mode)?;
                    }
                }
                Ok(Resource::ExtendedIrq(irq)) =>
                {
                    let mode = irq_mode(irq.level(), irq.active_low());
                    for number in irq.lines()
                    {
                        self.add(Interrupt { number, isa: false }, mode)?;
                    }
                }
                Ok(_) | Err(resource::Error::Malformed { .. }) =>
                {}
                Err(resource::Error::Truncated) => break,
            }
        }
        Ok(())
    }

    /// Hold `interrupt` of `mode`, once.
    fn add(&mut self, interrupt: Interrupt, mode: u64) -> Result<(), NoMemory>
    {
        if self.listed.contains(&(interrupt, mode))
        {
            return Ok(());
        }
        self.listed.try_reserve(1).map_err(|_| NoMemory)?;
        self.listed.push((interrupt, mode));
        Ok(())
    }

    /// The line `interrupt` is on and the mode it is routed in, by `route`,
    /// which gives both for an interrupt and its descriptor's mode (the MADT's
    /// overrides on x86-64). `None` for an interrupt no event device names, and
    /// for one whose line the event devices describe with two modes, since a
    /// line has one.
    #[must_use]
    pub fn resolve(
        &self,
        interrupt: Interrupt,
        route: impl Fn(Interrupt, u64) -> (u32, u64),
    ) -> Option<(u32, u64)>
    {
        let mut routed = self.listed.iter().map(|&(i, mode)| (i, route(i, mode)));
        let (_, found) = routed.clone().find(|(i, _)| *i == interrupt)?;
        routed
            .all(|(_, (line, mode))| line != found.0 || mode == found.1)
            .then_some(found)
    }
}

/// Whether the `_HID` or a `_CID` of `device` is an event device's.
fn is_event_device(device: &AmlDevice<'_>) -> bool
{
    device
        .hid
        .iter()
        .chain(device.cids.iter().flatten())
        .any(|id| id.as_bytes() == EVENT_DEVICE)
}

#[cfg(test)]
mod tests
{
    use syscall_abi::{IRQ_MODE_ACTIVE_LOW, IRQ_MODE_LEVEL};

    use super::*;
    use crate::aml::tests::{buffer, device, method, named, package_val, string, table};

    /// Extended Interrupt flags: consumer and level-triggered, active-high;
    /// and edge-triggered.
    const LEVEL: u8 = 1;
    const EDGE: u8 = LEVEL | (1 << 1);

    /// An Extended Interrupt descriptor of `lines`.
    fn interrupt(flags: u8, lines: &[u32]) -> Vec<u8>
    {
        let len = u16::try_from(2 + 4 * lines.len()).unwrap().to_le_bytes();
        let count = u8::try_from(lines.len()).unwrap();
        let mut out = vec![0x89, len[0], len[1], flags, count];
        out.extend(lines.iter().flat_map(|line| line.to_le_bytes()));
        out
    }

    /// An event device of the descriptors `crs`.
    fn event_device(name: &str, crs: &[u8]) -> Vec<u8>
    {
        device(
            name,
            &[
                named("_HID", &string("ACPI0013")),
                named("_CRS", &buffer(crs)),
            ]
            .concat(),
        )
    }

    fn read(aml: &[u8]) -> EventLines
    {
        let mut lines = EventLines::new();
        assert_eq!(lines.walk(&table(aml)), Ok(()));
        lines
    }

    /// The line of the GSI `number`, routed as described.
    fn gsi(lines: &EventLines, number: u32) -> Option<(u32, u64)>
    {
        lines.resolve(Interrupt { number, isa: false }, |i, mode| (i.number, mode))
    }

    // Defect caught: a line past the resource bound of a device record missed,
    // so acpid's rightful request is refused.
    #[test]
    fn every_line_of_an_event_device_is_listed_with_its_mode()
    {
        let many: Vec<u32> = (40..60).collect();
        let lines = read(&event_device(
            "GED0",
            &[interrupt(LEVEL, &many), interrupt(EDGE, &[70])].concat(),
        ));
        for line in many
        {
            assert_eq!(gsi(&lines, line), Some((line, IRQ_MODE_LEVEL)));
        }
        assert_eq!(gsi(&lines, 70), Some((70, 0)));
    }

    // Defect caught: a line acpid names that belongs to another device, or to
    // none, served.
    #[test]
    fn a_line_no_event_device_names_is_refused()
    {
        let other = device(
            "DEV0",
            &[
                named("_HID", &string("ACPI0007")),
                named("_CRS", &buffer(&interrupt(LEVEL, &[41]))),
            ]
            .concat(),
        );
        let absent = device(
            "GED1",
            &[
                named("_HID", &string("ACPI0013")),
                named("_STA", &[0]),
                named("_CRS", &buffer(&interrupt(LEVEL, &[42]))),
            ]
            .concat(),
        );
        let by_method = device(
            "GED2",
            &[named("_HID", &string("ACPI0013")), method("_CRS")].concat(),
        );
        let lines = read(
            &[
                other,
                absent,
                by_method,
                event_device("GED0", &interrupt(LEVEL, &[40])),
            ]
            .concat(),
        );
        assert_eq!(gsi(&lines, 40), Some((40, IRQ_MODE_LEVEL)));
        for line in [0, 41, 42]
        {
            assert_eq!(gsi(&lines, line), None, "{line}");
        }
    }

    // Defect caught: an event device named by its `_CID` missed.
    #[test]
    fn an_event_device_is_found_by_its_cid()
    {
        let lines = read(&device(
            "GED0",
            &[
                named("_HID", &string("ABCD0001")),
                named(
                    "_CID",
                    &package_val(&[string("ABCD0002"), string("ACPI0013")]),
                ),
                named("_CRS", &buffer(&interrupt(LEVEL, &[40]))),
            ]
            .concat(),
        ));
        assert_eq!(gsi(&lines, 40), Some((40, IRQ_MODE_LEVEL)));
    }

    // Defect caught: an ISA IRQ served as the line of its number, or the
    // reverse, where the MADT moves it.
    #[test]
    fn an_isa_irq_and_a_line_of_one_number_are_two_interrupts()
    {
        // IRQ 5, active-low, level-triggered.
        let isa = [0x23, 0x20, 0x00, 0x08];
        let lines = read(&event_device("GED0", &isa));
        let moved = |i: Interrupt, mode| (if i.isa { i.number + 20 } else { i.number }, mode);
        let five = |isa| Interrupt { number: 5, isa };
        assert_eq!(
            lines.resolve(five(true), moved),
            Some((25, IRQ_MODE_LEVEL | IRQ_MODE_ACTIVE_LOW))
        );
        assert_eq!(lines.resolve(five(false), moved), None);
    }

    // Defect caught: a line of two descriptions served in one of them, so
    // whichever asks first chooses the line's mode.
    #[test]
    fn a_line_described_with_two_modes_is_refused()
    {
        let lines = read(
            &[
                event_device("GED0", &interrupt(LEVEL, &[40, 41])),
                event_device("GED1", &interrupt(EDGE, &[41])),
                // Edge-triggered, active-high IRQ 3, routed to line 40.
                event_device("GED2", &[0x22, 0x08, 0x00]),
            ]
            .concat(),
        );
        assert_eq!(gsi(&lines, 41), None);
        assert_eq!(gsi(&lines, 40), Some((40, IRQ_MODE_LEVEL)));
        let to_40 = |i: Interrupt, mode| (if i.isa { 40 } else { i.number }, mode);
        for interrupt in [
            Interrupt {
                number: 40,
                isa: false,
            },
            Interrupt {
                number: 3,
                isa: true,
            },
        ]
        {
            assert_eq!(lines.resolve(interrupt, to_40), None);
        }
    }

    // Defect caught: a template cut short read past its end, or its lines
    // before the cut lost.
    #[test]
    fn a_cut_template_gives_the_lines_before_the_cut()
    {
        let mut crs = interrupt(LEVEL, &[40]);
        crs.extend([0x89, 6, 0, 1, 1]);
        let lines = read(&event_device("GED0", &crs));
        assert_eq!(gsi(&lines, 40), Some((40, IRQ_MODE_LEVEL)));
        assert_eq!(lines.listed.len(), 1);
    }
}
