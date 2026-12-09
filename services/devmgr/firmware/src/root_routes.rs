// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/root_routes.rs

//! The `INTx` routes of the PCI root buses as the firmware states them
//! statically: the lines devmgr gives a function whose Interrupt Line register
//! is unset, from the pin and device number its interrupt reaches its root bus
//! with (`crate::pci_records::intx_route`). An ACPI machine states them in each
//! host bridge's `_PRT` package ([`AcpiRoutes`]), a devicetree machine in
//! each PCI host node's `interrupt-map`
//! (`crate::dtb::PciRootRoutes::find_pci_root_routes`).

extern crate alloc;

use alloc::collections::TryReserveError;
use alloc::vec::Vec;

use ::aml::encoding::{OP_PACKAGE, OP_VAR_PACKAGE, data_object_len, integer, name_string, package};
use firmware_tables::acpi::{SDT_HDR_LEN, sdt_length};

use ::aml::resource::{self, Resource};

use crate::aml::{
    Collect, MAX_CRS_RESOURCES, MAX_DEPTH, Term, method, named_package, record, term_step,
};

/// One `INTx` route of a PCI root bus.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootRoute
{
    /// The segment group of the root bus.
    pub segment: u16,
    /// The root bus.
    pub bus: u8,
    /// The device number on the root bus.
    pub device: u8,
    /// The pin, `INTA`..=`INTD` as 1..=4 (the Interrupt Pin register's
    /// encoding).
    pub pin: u8,
    /// The line: an ACPI GSI, or a devicetree APLIC source's interrupt id
    /// (`abi/boot-protocol/README.md` § riscv64 Interrupt Ids).
    pub line: u32,
}

/// The line of `pin` of `device` on root bus `bus` of `segment`: that of
/// the first of `routes` that names it.
#[must_use]
pub fn line_of(routes: &[RootRoute], segment: u16, bus: u8, device: u8, pin: u8) -> Option<u32>
{
    routes
        .iter()
        .find(|r| r.segment == segment && r.bus == bus && r.device == device && r.pin == pin)
        .map(|r| r.line)
}

/// Where a `_PRT` entry's interrupt comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Source
{
    /// No source device: the entry's Source Index is the GSI.
    Gsi(u32),
    /// The interrupt link device whose name ends in this segment, and the
    /// position of the interrupt among those its resource template reports.
    Link([u8; 4], u32),
}

/// One `_PRT` entry of a host bridge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Entry
{
    segment: u16,
    bus: u8,
    device: u8,
    pin: u8,
    source: Source,
}

/// An interrupt link device: the last segment of its name and the
/// interrupts its static `_CRS` reports, in template order; `None` for one
/// whose `_CRS` is a Method or absent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Link
{
    /// The last segment of its name.
    pub(crate) name: [u8; 4],
    /// The interrupt each descriptor of its static `_CRS` allocates, by the
    /// descriptor's position in the template ([`interrupts`]).
    pub(crate) lines: Option<Vec<Option<u32>>>,
}

/// The `_PRT` packages of a machine's PCI host bridges and its interrupt
/// link devices, collected one definition block at a time ([`Self::walk`])
/// and resolved once every block is read ([`Self::routes`]), since a
/// `_PRT` may name a link device another block defines.
///
/// A host bridge is a `Device` whose static `_HID` or `_CID` is `PNP0A03`
/// or `PNP0A08` and whose `_STA`, when a `Name`, has its present bit set. Its
/// segment is its `_SEG` and its root bus its `_BBN`, each 0 when absent; a
/// bridge whose `_SEG`, `_BBN` or `_PRT` is a Method states no static
/// route. Its `_PRT` is a `Name` whose value is a `Package` or `VarPackage` of
/// entries, each a
/// Package `{Address, Pin, Source, Source Index}` (ACPI 6.5 § 6.2.13): the
/// device number is the high word of Address, the pin 0..=3 for
/// `INTA`..=`INTD`. A Source of zero makes Source Index the GSI. A Source
/// that names a device takes the interrupt of the resource descriptor at
/// position Source Index of the static `_CRS` of the interrupt link device
/// (`_HID` or `_CID` `PNP0C0F`) of that name, the first line of an IRQ or
/// Extended Interrupt descriptor, and no line from any other descriptor
/// ([`interrupts`]); the name is matched
/// on its last segment, and one that no link device or several have, or a
/// link device whose `_CRS` is a Method, gives the entry no line. The walk
/// is [`crate::aml::devices`]'s: static, bounded, and stopped at a construct
/// it cannot size.
#[derive(Debug, Default)]
pub struct AcpiRoutes
{
    entries: Vec<Entry>,
    links: Vec<Link>,
}

/// The device being collected while its body is walked.
#[derive(Debug, Default)]
pub(crate) struct Dev<'a>
{
    /// Its identity, `_STA` and `_CRS`, as [`crate::aml::devices`] reads them.
    pub(crate) c: Collect<'a>,
    /// The `_SEG` integer.
    pub(crate) seg: Option<u64>,
    /// The `_BBN` integer.
    pub(crate) bbn: Option<u64>,
    /// The `_PRT` `Package` or `VarPackage`: its bytes from its opcode to its end.
    pub(crate) prt: Option<&'a [u8]>,
    /// Whether `_SEG`, `_BBN` or `_PRT` is a Method.
    pub(crate) dynamic_routes: bool,
}

impl Dev<'_>
{
    /// Whether the static `_HID` or a static `_CID` is `id`.
    fn is(&self, ids: &[&[u8]]) -> bool
    {
        self.c
            .hid
            .iter()
            .chain(self.c.cids.iter().flatten())
            .any(|id| ids.contains(&id.as_bytes()))
    }

    /// Whether a `_STA` `Name` has the present bit clear.
    fn absent(&self) -> bool
    {
        self.c.sta.is_some_and(|sta| sta & 1 == 0)
    }
}

/// The PCI host bridge identifiers (PCI Firmware Specification § 4.1.5).
const HOST_BRIDGE_IDS: [&[u8]; 2] = [b"PNP0A03", b"PNP0A08"];
/// The interrupt link device identifier (ACPI 6.5 § 6.2.13).
const LINK_IDS: [&[u8]; 1] = [b"PNP0C0F"];

impl AcpiRoutes
{
    /// Nothing collected.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            entries: Vec::new(),
            links: Vec::new(),
        }
    }

    /// Collect the host bridges' `_PRT` entries and the link devices of
    /// `table` (an SDT: 36-byte header, then the AML term list up to the
    /// header's length, bounded by the slice). A table shorter than its
    /// header, or whose length field is below 36, holds none.
    ///
    /// # Errors
    /// Returns the allocation error when the collection cannot grow; what was
    /// collected before it is kept.
    pub fn walk(&mut self, table: &[u8]) -> Result<(), TryReserveError>
    {
        let Some(length) = sdt_length(table)
        else
        {
            return Ok(());
        };
        let end = usize::try_from(length).map_or(table.len(), |l| l.min(table.len()));
        match table.get(SDT_HDR_LEN..end)
        {
            Some(body) => self.term_list(body, 0, None),
            None => Ok(()),
        }
    }

    /// The routes the collected entries resolve to, in entry order; an entry
    /// with no line is left out.
    ///
    /// # Errors
    /// Returns the allocation error when the list cannot grow.
    pub fn routes(&self) -> Result<Vec<RootRoute>, TryReserveError>
    {
        let mut routes = Vec::new();
        for entry in &self.entries
        {
            let line = match entry.source
            {
                Source::Gsi(gsi) => Some(gsi),
                Source::Link(name, index) => link_line(&self.links, name, index),
            };
            if let Some(line) = line
            {
                routes.try_reserve(1)?;
                routes.push(RootRoute {
                    segment: entry.segment,
                    bus: entry.bus,
                    device: entry.device,
                    pin: entry.pin,
                    line,
                });
            }
        }
        Ok(routes)
    }

    /// Walk the term list `buf` at nesting `depth`; `dev` is the device
    /// whose own objects the list holds, if any.
    fn term_list<'a>(
        &mut self,
        buf: &'a [u8],
        depth: usize,
        mut dev: Option<&mut Dev<'a>>,
    ) -> Result<(), TryReserveError>
    {
        if depth > MAX_DEPTH
        {
            return Ok(());
        }
        let mut pos = 0;
        while pos < buf.len()
        {
            match self.term(buf, pos, depth, &mut dev)?
            {
                Some(next) if next > pos => pos = next,
                _ => break,
            }
        }
        Ok(())
    }

    /// Handle the term at `pos`; the offset after it, or `None` to stop
    /// the list.
    fn term<'a>(
        &mut self,
        buf: &'a [u8],
        pos: usize,
        depth: usize,
        dev: &mut Option<&mut Dev<'a>>,
    ) -> Result<Option<usize>, TryReserveError>
    {
        let Some(term) = term_step(buf, pos)
        else
        {
            return Ok(None);
        };
        match term
        {
            Term::Scope { body, end } =>
            {
                if let Some(list) = buf.get(body..end)
                {
                    self.term_list(list, depth.saturating_add(1), None)?;
                }
            }
            Term::Device { body, end } =>
            {
                let name = named_package(buf, pos.saturating_add(2)).and_then(|(_, _, n)| n);
                if let Some(list) = buf.get(body..end)
                {
                    let mut d = Dev::default();
                    self.term_list(list, depth.saturating_add(1), Some(&mut d))?;
                    self.finish(&d, name)?;
                }
            }
            Term::Name { name, value, size } =>
            {
                if let (Some(d), Some(name)) = (dev.as_deref_mut(), name)
                {
                    name_of(d, name, buf, value, size);
                }
            }
            Term::Method { name, .. } =>
            {
                if let Some(d) = dev.as_deref_mut()
                {
                    method_of(d, name);
                }
            }
            Term::Skip { .. } =>
            {}
        }
        Ok(term.end())
    }

    /// Take the finished device `d`, named `name`: a host bridge's
    /// `_PRT` entries, or a link device.
    fn finish(&mut self, d: &Dev<'_>, name: Option<[u8; 4]>) -> Result<(), TryReserveError>
    {
        match take(d, name)
        {
            Take::Bridge { segment, bus, prt } => prt_entries(prt, |device, pin, source| {
                self.entries.try_reserve(1)?;
                self.entries.push(Entry {
                    segment,
                    bus,
                    device,
                    pin,
                    source,
                });
                Ok(())
            }),
            Take::Link { name, crs } =>
            {
                let lines = match crs
                {
                    Some(crs) => Some(interrupts(crs)?),
                    None => None,
                };
                self.links.try_reserve(1)?;
                self.links.push(Link { name, lines });
                Ok(())
            }
            Take::Nothing => Ok(()),
        }
    }
}

/// Record `Name(name, <data at value..value+size>)` into `d`.
pub(crate) fn name_of<'a>(d: &mut Dev<'a>, name: [u8; 4], buf: &'a [u8], value: usize, size: usize)
{
    let Some(data) = value.checked_add(size).and_then(|end| buf.get(..end))
    else
    {
        return;
    };
    match &name
    {
        b"_SEG" => d.seg = integer(data, value).map(|(v, _)| v),
        b"_BBN" => d.bbn = integer(data, value).map(|(v, _)| v),
        b"_PRT" =>
        {
            d.prt = data
                .get(value..)
                .filter(|p| matches!(p.first(), Some(&(OP_PACKAGE | OP_VAR_PACKAGE))));
        }
        _ => record(&mut d.c, name, buf, value, size),
    }
}

/// Record a `Method` named `name` into `d`: one named `_SEG`, `_BBN`
/// or `_PRT` makes the device's routes dynamic.
pub(crate) fn method_of(d: &mut Dev<'_>, name: Option<[u8; 4]>)
{
    method(&mut d.c, name);
    if name.is_some_and(|n| matches!(&n, b"_SEG" | b"_BBN" | b"_PRT"))
    {
        d.dynamic_routes = true;
    }
}

/// What [`AcpiRoutes`] takes of a finished device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Take<'a>
{
    /// Nothing: not a present host bridge with static routes, nor a
    /// present, named link device.
    Nothing,
    /// A host bridge's `_PRT` `Package` or `VarPackage`, on root bus
    /// `bus` of `segment`.
    Bridge
    {
        segment: u16,
        bus: u8,
        prt: &'a [u8],
    },
    /// A link device named `name`, with its static `_CRS`, if any.
    Link
    {
        name: [u8; 4],
        crs: Option<&'a [u8]>,
    },
}

/// What [`AcpiRoutes`] takes of the finished device `d`, named `name`, per
/// its rules: a present host bridge whose `_SEG`, `_BBN` and `_PRT` are
/// static, whose `_SEG` fits 16 bits and `_BBN` 8, and which has a `_PRT`;
/// else a present link device with a name.
pub(crate) fn take<'a>(d: &Dev<'a>, name: Option<[u8; 4]>) -> Take<'a>
{
    if d.absent()
    {
        return Take::Nothing;
    }
    if d.is(&HOST_BRIDGE_IDS)
    {
        let segment = u16::try_from(d.seg.unwrap_or(0));
        let bus = u8::try_from(d.bbn.unwrap_or(0));
        return match (d.dynamic_routes, segment, bus, d.prt)
        {
            (false, Ok(segment), Ok(bus), Some(prt)) => Take::Bridge { segment, bus, prt },
            _ => Take::Nothing,
        };
    }
    match name
    {
        Some(name) if d.is(&LINK_IDS) => Take::Link {
            name,
            crs: d.c.crs.filter(|_| !d.c.dynamic),
        },
        _ => Take::Nothing,
    }
}

/// The interrupt of the descriptor at `index` of the static `_CRS` of the
/// one link device of `links` named `name`: none when no link device or
/// several have the name, its `_CRS` is not static or has fewer
/// descriptors, or that descriptor allocates no interrupt.
pub(crate) fn link_line(links: &[Link], name: [u8; 4], index: u32) -> Option<u32>
{
    let mut named = links.iter().filter(|l| l.name == name);
    let link = named.next()?;
    if named.next().is_some()
    {
        return None;
    }
    *link.lines.as_ref()?.get(usize::try_from(index).ok()?)?
}

/// The interrupt each descriptor of the resource template `crs` allocates,
/// in template order, so a `_PRT` Source Index names its entry (ACPI 6.5
/// § 6.2.13): the first line of an IRQ descriptor (its lowest mask bit) or of
/// an Extended Interrupt descriptor, as an OS reads a link's current
/// setting; none for a descriptor that names no line, for any other kind, and
/// for one whose length does not fit its kind. At most
/// [`MAX_CRS_RESOURCES`] descriptors, ending at the End Tag or at a
/// descriptor running past the template.
fn interrupts(crs: &[u8]) -> Result<Vec<Option<u32>>, TryReserveError>
{
    let mut lines = Vec::new();
    for descriptor in resource::descriptors(crs).take(MAX_CRS_RESOURCES)
    {
        let line = match descriptor
        {
            Ok(Resource::Irq(irq)) => (irq.mask != 0).then(|| irq.mask.trailing_zeros()),
            Ok(Resource::ExtendedIrq(irq)) => irq.lines().next(),
            Ok(_) | Err(resource::Error::Malformed { .. }) => None,
            Err(resource::Error::Truncated) => break,
        };
        lines.try_reserve(1)?;
        lines.push(line);
    }
    Ok(lines)
}

/// Call `take` with the device number, the pin (1..=4) and the source of
/// each entry of the `_PRT` `Package` or `VarPackage` `prt` (its bytes from its
/// opcode); an
/// element that is not a Package of an integer Address, an integer Pin of
/// 0..=3, a Source that is zero or a name, and an integer Source Index, or
/// whose device number is above 31, is skipped. The elements end at the
/// first one that cannot be sized.
fn prt_entries(
    prt: &[u8],
    mut take: impl FnMut(u8, u8, Source) -> Result<(), TryReserveError>,
) -> Result<(), TryReserveError>
{
    let Some((mut at, count, end)) = prt_elements(prt)
    else
    {
        return Ok(());
    };
    let Some(elements) = prt.get(..end)
    else
    {
        return Ok(());
    };
    for _ in 0..count
    {
        let Some(size) = data_object_len(elements, at).filter(|&n| n > 0)
        else
        {
            break;
        };
        if let Some((device, pin, source)) = prt_entry(elements, at)
        {
            take(device, pin, source)?;
        }
        at = at.saturating_add(size);
    }
    Ok(())
}

/// The elements of the `Package` or `VarPackage` `prt` (its bytes from its
/// opcode): the offset of the first, their count and the package's end,
/// which lies inside `prt`. A `Package`'s `NumElements` is a byte, a
/// `VarPackage`'s `VarNumElements` an integer data object.
pub(crate) fn prt_elements(prt: &[u8]) -> Option<(usize, u64, usize)>
{
    let (body, end) = package(prt, 1)?;
    let elements = prt.get(..end)?;
    let (count, size) = if *prt.first()? == OP_VAR_PACKAGE
    {
        integer(elements, body)?
    }
    else
    {
        (u64::from(*elements.get(body)?), 1)
    };
    Some((body.checked_add(size)?, count, end))
}

/// The device number, pin (1..=4) and source of the `_PRT` entry at `at`
/// of `buf`, per [`prt_entries`].
pub(crate) fn prt_entry(buf: &[u8], at: usize) -> Option<(u8, u8, Source)>
{
    if *buf.get(at)? != OP_PACKAGE
    {
        return None;
    }
    let (body, end) = package(buf, at.checked_add(1)?)?;
    let fields = buf.get(..end)?;
    if *fields.get(body)? < 4
    {
        return None;
    }
    let mut p = body.checked_add(1)?;
    let (address, n) = integer(fields, p)?;
    p = p.checked_add(n)?;
    let (pin, n) = integer(fields, p)?;
    p = p.checked_add(n)?;
    let source = if let Some((zero, n)) = integer(fields, p)
    {
        p = p.checked_add(n)?;
        (zero == 0).then_some(None)?
    }
    else
    {
        let (n, last) = name_string(fields, p)?;
        p = p.checked_add(n)?;
        Some(last?)
    };
    let (index, _) = integer(fields, p)?;
    let index = u32::try_from(index).ok()?;
    let device = u8::try_from(address >> 16).ok().filter(|d| *d <= 31)?;
    let pin = u8::try_from(pin).ok().filter(|p| *p <= 3)?.checked_add(1)?;
    let source = source.map_or(Source::Gsi(index), |name| Source::Link(name, index));
    Some((device, pin, source))
}

#[cfg(test)]
pub(crate) mod tests
{
    use std::path::Path;
    use std::vec;
    use std::vec::Vec;

    use ::aml::encoding::{OP_BYTE, OP_DWORD, OP_ZERO};

    use super::*;
    use crate::aml::tests::{buffer, device, method, named, package_val, string, table};

    /// The DSDT `capture-acpi` captured of the configuration `name`.
    fn fixture(name: &str) -> Vec<u8>
    {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../shared/aml/fixtures")
            .join(name)
            .join("DSDT.aml");
        std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    /// The routes the tables give, sorted by device and pin.
    fn routes_of(tables: &[&[u8]]) -> Vec<RootRoute>
    {
        let mut acpi = AcpiRoutes::new();
        for t in tables
        {
            acpi.walk(t).unwrap();
        }
        let mut routes = acpi.routes().unwrap();
        routes.sort_by_key(|r| (r.segment, r.bus, r.device, r.pin));
        routes
    }

    /// QEMU `virt`'s PCI host on segment 0, bus 0: pin `p` of device `d` on
    /// line `first + (d + p - 1) % 4`.
    pub(crate) fn virt_swizzle(first: u32) -> Vec<RootRoute>
    {
        let mut out = Vec::new();
        for device in 0..=31u8
        {
            for pin in 1..=4u8
            {
                out.push(RootRoute {
                    segment: 0,
                    bus: 0,
                    device,
                    pin,
                    line: first + (u32::from(device) + u32::from(pin) - 1) % 4,
                });
            }
        }
        out
    }

    fn dword(v: u32) -> Vec<u8>
    {
        let mut out = vec![OP_DWORD];
        out.extend(v.to_le_bytes());
        out
    }

    /// A `_PRT` entry for pin `pin` (0..=3) of device `dev`.
    fn entry(dev: u32, pin: u8, source: &[u8], index: u32) -> Vec<u8>
    {
        package_val(&[
            dword((dev << 16) | 0xFFFF),
            vec![OP_BYTE, pin],
            source.to_vec(),
            dword(index),
        ])
    }

    /// An Extended Interrupt descriptor of `lines`, and the End Tag.
    fn ext_irq(lines: &[u32]) -> Vec<u8>
    {
        let mut out = ext_irq_descriptor(lines);
        out.extend([0x79, 0x00]);
        out
    }

    /// An Extended Interrupt descriptor of `lines`.
    fn ext_irq_descriptor(lines: &[u32]) -> Vec<u8>
    {
        let len = u16::try_from(2 + 4 * lines.len()).unwrap();
        let mut out = vec![0x89];
        out.extend(len.to_le_bytes());
        out.extend([0x01, u8::try_from(lines.len()).unwrap()]);
        for l in lines
        {
            out.extend(l.to_le_bytes());
        }
        out
    }

    /// A host bridge of segment 1, root bus 0x40, with `body` after its ids.
    fn bridge(body: &[u8]) -> Vec<u8>
    {
        let mut b = named("_HID", &string("PNP0A08"));
        b.extend(named("_CID", &string("PNP0A03")));
        b.extend(named("_SEG", &[OP_BYTE, 1]));
        b.extend(named("_BBN", &[OP_BYTE, 0x40]));
        b.extend_from_slice(body);
        device("PCI0", &b)
    }

    /// An interrupt link device `name` whose `_CRS` reports `lines`.
    fn link(name: &str, lines: &[u32]) -> Vec<u8>
    {
        let mut b = named("_HID", &string("PNP0C0F"));
        b.extend(named("_CRS", &buffer(&ext_irq(lines))));
        device(name, &b)
    }

    fn route(device: u8, pin: u8, line: u32) -> RootRoute
    {
        RootRoute {
            segment: 1,
            bus: 0x40,
            device,
            pin,
            line,
        }
    }

    // Defect caught: a function whose Interrupt Line is unset given the line
    // of a fixed swizzle rather than the one the firmware's `_PRT` names, so
    // on a two-node `virt`, whose PCI lines are socket 1's APLIC sources
    // (GSI 128..=131), its interrupt reaches no line it is raised on.
    #[test]
    fn the_qemu_virt_prt_routes_through_its_link_devices()
    {
        assert_eq!(routes_of(&[&fixture("riscv64-rootport")]), virt_swizzle(32));
        assert_eq!(routes_of(&[&fixture("riscv64-numa2")]), virt_swizzle(128));
    }

    // Defect caught: a `_PRT` Method (q35's, which picks its table by the
    // interrupt model) read as a static route.
    #[test]
    fn a_method_prt_states_no_route()
    {
        assert_eq!(routes_of(&[&fixture("x86-default")]), []);
        let t = table(&bridge(&method("_PRT")));
        assert_eq!(routes_of(&[&t]), []);
    }

    // Defect caught: a zero Source not read as a GSI, `_SEG` or `_BBN`
    // ignored, a link another block defines or one named by a path not
    // resolved, or Source Index ignored.
    #[test]
    fn each_source_form_resolves()
    {
        let path = [0x5C, 0x2E, b'_', b'S', b'B', b'_', b'L', b'N', b'K', b'A'];
        let prt = package_val(&[
            entry(2, 1, &[OP_ZERO], 77),
            entry(3, 0, b"LNKA", 0),
            entry(4, 3, &path, 0),
            entry(5, 2, b"LNKB", 1),
        ]);
        let mut crs = ext_irq_descriptor(&[50, 51]);
        crs.extend(ext_irq(&[60]));
        let mut body = named("_HID", &string("PNP0C0F"));
        body.extend(named("_CRS", &buffer(&crs)));
        let mut body = device("LNKB", &body);
        body.extend(bridge(&named("_PRT", &prt)));
        let first = table(&body);
        let second = table(&link("LNKA", &[40]));
        assert_eq!(
            routes_of(&[&first, &second]),
            [
                route(2, 2, 77),
                route(3, 1, 40),
                route(4, 4, 40),
                route(5, 3, 60)
            ]
        );
    }

    // Defect caught: Source Index read as a position among the interrupts the
    // link's `_CRS` reports, not among its resource descriptors, so a
    // descriptor of several lines, or an IRQ descriptor of several mask bits,
    // shifted every index after it, and an index inside one descriptor named a
    // line the firmware does not route.
    #[test]
    fn source_index_names_a_resource_descriptor()
    {
        let prt = package_val(&[
            entry(1, 0, b"LNKC", 0),
            entry(2, 0, b"LNKC", 1),
            entry(3, 0, b"LNKC", 2),
            entry(4, 0, b"LNKC", 3),
        ]);
        // An IRQ descriptor of IRQs 5 and 9, a fixed I/O range, an Extended
        // Interrupt descriptor of 70 and 71, and the End Tag.
        let mut crs = vec![0x22, 0x20, 0x02];
        crs.extend([0x4B, 0x60, 0x00, 0x08]);
        crs.extend(ext_irq(&[70, 71]));
        let mut link = named("_HID", &string("PNP0C0F"));
        link.extend(named("_CRS", &buffer(&crs)));
        let mut body = device("LNKC", &link);
        body.extend(bridge(&named("_PRT", &prt)));
        assert_eq!(
            routes_of(&[&table(&body)]),
            [route(1, 1, 5), route(3, 1, 70)]
        );
    }

    // Defect caught: an entry given a line from a link that does not
    // resolve to one interrupt: absent, named twice, a `_CRS` Method, or an
    // index past its interrupts; or an entry outside the device and pin
    // ranges taken.
    #[test]
    fn an_unresolved_entry_has_no_route()
    {
        let prt = package_val(&[
            entry(1, 0, b"LNKZ", 0),
            entry(2, 0, b"LNKD", 0),
            entry(3, 0, b"LNKM", 0),
            entry(4, 0, b"LNKA", 1),
            entry(32, 0, &[OP_ZERO], 9),
            entry(6, 4, &[OP_ZERO], 9),
            entry(7, 0, &[OP_ZERO], 9),
        ]);
        let mut dynamic = named("_HID", &string("PNP0C0F"));
        dynamic.extend(method("_CRS"));
        let mut body = link("LNKA", &[40]);
        body.extend(link("LNKD", &[41]));
        body.extend(device("SUB0", &link("LNKD", &[42])));
        body.extend(device("LNKM", &dynamic));
        body.extend(bridge(&named("_PRT", &prt)));
        assert_eq!(routes_of(&[&table(&body)]), [route(7, 1, 9)]);
    }

    // Defect caught: the routes of a bridge the firmware marks absent, or
    // of a device that is no host bridge, taken.
    #[test]
    fn only_a_present_host_bridge_routes()
    {
        let prt = package_val(&[entry(1, 0, &[OP_ZERO], 9)]);
        let mut absent = named("_STA", &[OP_ZERO]);
        absent.extend(named("_PRT", &prt));
        let mut other = named("_HID", &string("PNP0A05"));
        other.extend(named("_PRT", &prt));
        let mut body = bridge(&absent);
        body.extend(device("BUS1", &other));
        assert_eq!(routes_of(&[&table(&body)]), []);
    }

    #[test]
    fn line_of_finds_the_first_route()
    {
        let routes = [route(1, 1, 9), route(1, 1, 10), route(2, 1, 11)];
        assert_eq!(line_of(&routes, 1, 0x40, 1, 1), Some(9));
        assert_eq!(line_of(&routes, 1, 0x40, 2, 1), Some(11));
        assert_eq!(line_of(&routes, 0, 0x40, 2, 1), None);
        assert_eq!(line_of(&routes, 1, 0x40, 3, 1), None);
    }
}

/// The proofs of the steps of [`AcpiRoutes`]' decode (docs/testing.md
/// § Bounded verification), on the checks of `crate::property::routes`: the
/// head of a `_PRT` package and one of its entries, the record of a `Name`
/// called `_SEG`, `_BBN` or `_PRT`, and the take of a `Method`, into the device
/// whose body holds them, the take of a finished device, and the resolution
/// of a link device's line. What lies outside the proofs is the loops that
/// drive the steps and the reads that feed them: `AcpiRoutes::term_list` from
/// one term to the next with `term`'s dispatch of each term to its step and
/// its recursion under `MAX_DEPTH`, the element loop of `prt_entries`, the
/// loop of `routes` over the entries, and the collection of a link's lines by
/// `interrupts` over the template's descriptors; the fuzz target `devmgr-firmware`, the
/// replay of the checked-in inputs and the unit tests check them. The steps
/// shared with `crate::aml` are proven there.
#[cfg(kani)]
mod proofs
{
    use ::aml::encoding::{OP_PACKAGE, OP_VAR_PACKAGE};

    use super::{Dev, Link, Vec};
    use crate::aml::{Collect, Id, MAX_CIDS};
    use crate::property::aml::Prior;
    use crate::property::routes as property;

    /// The device a step takes its value into: one that holds nothing or
    /// one whose every field holds a value.
    fn any_prior() -> Prior
    {
        if kani::any()
        {
            Prior::Full
        }
        else
        {
            Prior::Empty
        }
    }

    /// Every `_PRT` head of up to 14 bytes reads as its first element, count
    /// and end, for a `Package` and a `VarPackage`: 14 bytes hold the opcode,
    /// a `PkgLength` of every form and a `VarNumElements` of every integer
    /// form. The loops are the `PkgLength` bytes and an integer's 8 bytes.
    #[kani::proof]
    #[kani::unwind(9)]
    fn every_prt_head_reads_as_its_elements()
    {
        let mut bytes: [u8; 14] = kani::any();
        bytes[0] = if kani::any()
        {
            OP_PACKAGE
        }
        else
        {
            OP_VAR_PACKAGE
        };
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let _ = property::prt_elements_holds(&bytes[..len]);
    }

    /// Every `_PRT` entry at the start of 16 bytes reads as its device, pin
    /// and source: 16 bytes hold a `Package` of 4 elements, an Address and Pin
    /// of every integer form up to a word, a Source of zero or of a name of one
    /// segment or two, and a Source Index of every form up to a word. The loops
    /// are the `PkgLength` bytes and the name's segments.
    #[kani::proof]
    #[kani::unwind(17)]
    fn every_prt_entry_reads_as_its_fields()
    {
        let bytes: [u8; 16] = kani::any();
        let _ = property::prt_entry_holds(&bytes, 0);
    }

    /// Every `Name` called `name` records its value of any kind at place 1 of
    /// 10 bytes, a value longer than the place leaves being one cut short,
    /// into a device that holds nothing or one that holds every field.
    fn route_name_records(name: [u8; 4])
    {
        let bytes: [u8; 10] = kani::any();
        if let Some(size) = ::aml::encoding::data_object_len(&bytes, 1)
        {
            property::name_holds(&bytes, name, 1, size, any_prior());
        }
    }

    /// Every `_SEG`, `_BBN` and `_PRT` records its value of any kind at place 1
    /// of 10 bytes: 9 bytes hold every integer form and a string, and the
    /// head of a package. Each name is its own path, so the walk reads a
    /// fixed name. The loops are a string's bytes and an integer's.
    #[kani::proof]
    #[kani::unwind(9)]
    fn every_route_name_records_as_its_value()
    {
        match kani::any::<u8>() % 3
        {
            0 => route_name_records(*b"_SEG"),
            1 => route_name_records(*b"_BBN"),
            _ => route_name_records(*b"_PRT"),
        }
    }

    /// Every `Method` of any name is taken into a device that holds nothing
    /// or every field by its name alone. The loops are the `_CID` slots and
    /// the identifiers' bytes.
    #[kani::proof]
    #[kani::unwind(8)]
    fn every_route_method_is_taken_by_its_name()
    {
        property::method_holds(kani::any(), any_prior());
    }

    /// Any identifier of a device: none, a host bridge's either, a link
    /// device's, or another.
    fn any_id() -> Option<Id>
    {
        match kani::any::<u8>() % 5
        {
            0 => None,
            1 => Id::new(b"PNP0A03"),
            2 => Id::new(b"PNP0A08"),
            3 => Id::new(b"PNP0C0F"),
            _ => Id::new(b"PNP0501"),
        }
    }

    /// Every finished device, of any identifiers, `_STA`, `_SEG`, `_BBN`,
    /// `_CRS`, `_PRT` and methods, with a name or without, is taken by its
    /// rules alone. The loops are the `_CID` slots and the identifiers' 16
    /// bytes.
    #[kani::proof]
    #[kani::unwind(17)]
    fn every_finished_device_is_taken_by_its_rules()
    {
        let mut cids = [None; MAX_CIDS];
        for cid in &mut cids
        {
            *cid = any_id();
        }
        let list = [0u8; 2];
        let d = Dev {
            c: Collect {
                hid: any_id(),
                cids,
                uid: kani::any(),
                crs: if kani::any() { Some(&list[..]) } else { None },
                sta: kani::any(),
                dynamic: kani::any(),
            },
            seg: kani::any(),
            bbn: kani::any(),
            prt: if kani::any() { Some(&list[..]) } else { None },
            dynamic_routes: kani::any(),
        };
        let name = if kani::any() { Some(kani::any()) } else { None };
        property::take_holds(&d, name);
    }

    /// Any name of a link device: the two are the lookup's and the others'.
    fn any_name() -> [u8; 4]
    {
        if kani::any() { *b"LNKA" } else { *b"LNKB" }
    }

    /// Every lookup of an interrupt at any index of the link device of a
    /// name resolves among at most 3 link devices of two names, each with
    /// no static `_CRS` or one that reports up to 2 interrupts of any value.
    /// The loops are the links and the interrupts.
    #[kani::proof]
    #[kani::unwind(4)]
    fn every_link_resolves_its_line()
    {
        let mut links = Vec::new();
        let count: usize = kani::any();
        kani::assume(count <= 3);
        for _ in 0..count
        {
            let lines = if kani::any()
            {
                let mut lines = Vec::new();
                let n: usize = kani::any();
                kani::assume(n <= 2);
                for _ in 0..n
                {
                    lines.push(kani::any::<Option<u32>>());
                }
                Some(lines)
            }
            else
            {
                None
            };
            links.push(Link {
                name: any_name(),
                lines,
            });
        }
        property::link_line_holds(&links, any_name(), kani::any());
    }
}
