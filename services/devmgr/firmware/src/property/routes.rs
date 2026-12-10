// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/property/routes.rs

//! The checks of [`crate::root_routes`]: the PCI root buses' `INTx` routes
//! [`AcpiRoutes`] collects from a DSDT or SSDT, read from the AML grammar of ACPI
//! 6.5 § 20 and the `_PRT` entries of § 6.2.13, with the rules
//! [`AcpiRoutes`] documents. The walk's terms and the encodings (`PkgLength`,
//! `NameString`, data objects, the device's identity and resource template) are
//! read by [`super::aml`], apart from the `aml` crate the decoder is built on.

extern crate alloc;

use alloc::vec::Vec;

use super::aml::{
    Device, Ident, Prior, collect_of, data_object_len, device_of, integer, name_string, package,
    range_of, record, same, term_holds,
};
use super::{byte, le16, le32, sdt_length};
use crate::aml::{MAX_CRS_RESOURCES, MAX_DEPTH, Term};
use crate::root_routes::{
    AcpiRoutes, Dev, Link, RootRoute, Source, Take, link_line, method_of, name_of, prt_elements,
    prt_entry, take,
};

/// The host bridge identifiers (PCI Firmware Specification § 4.1.5).
const HOST_BRIDGE_IDS: [&[u8]; 2] = [b"PNP0A03", b"PNP0A08"];
/// The interrupt link device identifier (ACPI 6.5 § 6.2.13).
const LINK_IDS: [&[u8]; 1] = [b"PNP0C0F"];

/// Check the routes `AcpiRoutes` collects from `input` read as a DSDT or SSDT: the
/// walk's every step on the way, and the routes against the property's reading.
///
/// # Panics
///
/// When the decoder breaks its contract on `input`: a defect of the decoder.
pub(crate) fn routes_holds(input: &[u8])
{
    let mut read = Reading::default();
    if let Some(length) = sdt_length(input)
    {
        walk(input, 36, length.min(input.len()), 0, None, &mut read);
    }
    let mut want = Vec::new();
    for &(segment, bus, device, pin, source) in &read.entries
    {
        let line = match source
        {
            Source::Gsi(gsi) => Some(gsi),
            Source::Link(name, index) => link_line_holds(&read.links, name, index),
        };
        if let Some(line) = line
        {
            want.push(RootRoute {
                segment,
                bus,
                device,
                pin,
                line,
            });
        }
    }
    let mut acpi = AcpiRoutes::new();
    assert!(acpi.walk(input).is_ok(), "a walk of the routes cannot grow");
    assert_eq!(
        acpi.routes().unwrap_or_default(),
        want,
        "a table's routes judged against its host bridges"
    );
}

/// What the property's walk collects: the `_PRT` entries of the host bridges as
/// (segment, root bus, device, pin, source), and the link devices.
#[derive(Debug, Default)]
struct Reading
{
    entries: Vec<(u16, u8, u8, u8, Source)>,
    links: Vec<Link>,
}

/// A device as the property collects it: the identity, `_STA` and `_CRS` of
/// [`super::aml`], and the routes' objects. `prt` is the range of its `_PRT` package in
/// the bytes the walk reads.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Held
{
    base: Device,
    seg: Option<u64>,
    bbn: Option<u64>,
    prt: Option<(usize, usize)>,
    dynamic_routes: bool,
}

/// Record `Name(name, value)`, its value the data object at `value` of the `data`
/// that ends with it, into `d`: a `_SEG` or `_BBN` is its integer, or none; a
/// `_PRT` is the bytes of a `Package` (0x12) or `VarPackage` (0x13), or none; any other
/// name is [`super::aml`]'s.
fn read_name(data: &[u8], d: &mut Held, name: [u8; 4], value: usize)
{
    match &name
    {
        b"_SEG" => d.seg = integer(data, value).map(|(v, _)| v),
        b"_BBN" => d.bbn = integer(data, value).map(|(v, _)| v),
        b"_PRT" =>
        {
            d.prt = matches!(byte(data, value), Some(0x12 | 0x13)).then_some((value, data.len()));
        }
        _ => record(data, &mut d.base, name, value),
    }
}

/// Whether the decoder's device `d` is the property's `h`, its `_CRS` and `_PRT` the
/// same ranges of `bytes`.
fn same_dev(bytes: &[u8], d: &Dev<'_>, h: &Held) -> bool
{
    same(bytes, &d.c, &h.base)
        && d.seg == h.seg
        && d.bbn == h.bbn
        && d.prt.map(|prt| range_of(bytes, prt)) == h.prt
        && d.dynamic_routes == h.dynamic_routes
}

/// The decoder's and the property's forms of the device `into`, the ranges of
/// its `_CRS` and `_PRT` empty ones at the start of `bytes`.
fn dev_of(bytes: &[u8], into: Prior) -> (Dev<'_>, Held)
{
    let (c, base) = device_of(bytes, into);
    if into == Prior::Empty
    {
        return (
            Dev {
                c,
                ..Dev::default()
            },
            Held {
                base,
                ..Held::default()
            },
        );
    }
    (
        Dev {
            c,
            seg: Some(7),
            bbn: Some(7),
            prt: bytes.get(..0),
            dynamic_routes: false,
        },
        Held {
            base,
            seg: Some(7),
            bbn: Some(7),
            prt: Some((0, 0)),
            dynamic_routes: false,
        },
    )
}

/// [`name_of`] records `Name(name, value)`, its value the `size` bytes at `value` of
/// `bytes`, into the device `into` as [`read_name`] does.
pub(crate) fn name_holds(bytes: &[u8], name: [u8; 4], value: usize, size: usize, into: Prior)
{
    let Some(data) = value.checked_add(size).and_then(|end| bytes.get(..end))
    else
    {
        return;
    };
    let (mut d, mut h) = dev_of(bytes, into);
    name_of(&mut d, name, bytes, value, size);
    read_name(data, &mut h, name, value);
    assert!(same_dev(bytes, &d, &h), "a Name recorded against its value");
}

/// [`method_of`] takes a `Method` called `name` into the device `into`: one called
/// `_HID`, `_CID` or `_CRS` makes it dynamic, one called `_SEG`, `_BBN` or
/// `_PRT` makes its routes dynamic, and nothing else changes.
pub(crate) fn method_holds(name: Option<[u8; 4]>, into: Prior)
{
    let (mut d, mut h) = dev_of(&[], into);
    method_of(&mut d, name);
    if matches!(name.as_ref(), Some(b"_HID" | b"_CID" | b"_CRS"))
    {
        h.base.dynamic = true;
    }
    if matches!(name.as_ref(), Some(b"_SEG" | b"_BBN" | b"_PRT"))
    {
        h.dynamic_routes = true;
    }
    assert!(same_dev(&[], &d, &h), "a Method taken against its name");
}

/// Whether the device `d` has an identifier among `ids`: its `_HID` or a
/// `_CID`.
fn has_id(d: &Dev<'_>, ids: &[&[u8]]) -> bool
{
    ids.iter().filter_map(|id| Ident::new(id)).any(|ident| {
        d.c.hid.iter().any(|id| ident.is(id)) || d.c.cids.iter().flatten().any(|id| ident.is(id))
    })
}

/// [`take`] takes the finished device `d`, named `name`: nothing of one whose
/// `_STA` has its present bit (bit 0) clear; of a host bridge (an identifier
/// `PNP0A03` or `PNP0A08`) its `_PRT` and root bus, when its `_SEG`, `_BBN` and
/// `_PRT` are no Method, its `_SEG` (0 when absent) fits 16 bits, its `_BBN` (0
/// when absent) 8, and it has a `_PRT`, else nothing; of any other device with an
/// identifier `PNP0C0F` and a name, the name and its `_CRS` unless a `_HID`,
/// `_CID` or `_CRS` is a Method. Returns it.
pub(crate) fn take_holds<'a>(d: &Dev<'a>, name: Option<[u8; 4]>) -> Take<'a>
{
    let expected = if d.c.sta.is_some_and(|sta| sta & 1 == 0)
    {
        Take::Nothing
    }
    else if has_id(d, &HOST_BRIDGE_IDS)
    {
        let segment = u16::try_from(d.seg.unwrap_or(0)).ok();
        let bus = u8::try_from(d.bbn.unwrap_or(0)).ok();
        match (segment, bus, d.prt)
        {
            (Some(segment), Some(bus), Some(prt)) if !d.dynamic_routes =>
            {
                Take::Bridge { segment, bus, prt }
            }
            _ => Take::Nothing,
        }
    }
    else if let Some(name) = name
        && has_id(d, &LINK_IDS)
    {
        Take::Link {
            name,
            crs: if d.c.dynamic { None } else { d.c.crs },
        }
    }
    else
    {
        Take::Nothing
    };
    assert_eq!(
        take(d, name),
        expected,
        "a finished device taken against its rules"
    );
    expected
}

/// [`link_line`] gives the interrupt of the descriptor at `index` of the
/// static `_CRS` of the one link device of `links` named `name`: none when no
/// link device or several have the name, its `_CRS` is not static or has fewer
/// descriptors, or that descriptor allocates no interrupt. Returns it.
pub(crate) fn link_line_holds(links: &[Link], name: [u8; 4], index: u32) -> Option<u32>
{
    let mut named = None;
    let mut count = 0usize;
    for link in links
    {
        if link.name == name
        {
            named = named.or(Some(link));
            count = count.saturating_add(1);
        }
    }
    let expected = match (named, count)
    {
        (Some(link), 1) => link
            .lines
            .as_ref()
            .and_then(|lines| *lines.get(usize::try_from(index).ok()?)?),
        _ => None,
    };
    assert_eq!(
        link_line(links, name, index),
        expected,
        "a link's line judged against its device"
    );
    expected
}

/// [`prt_elements`] reads the head of the `Package` or `VarPackage` `prt` (its
/// bytes from its opcode): the package at 1, its element count (a `VarPackage`'s
/// `VarNumElements` an integer, a `Package`'s `NumElements` the byte after its
/// `PkgLength`), and the offset after it, which is the first element's. Returns
/// the first element's offset, the count and the package's end.
pub(crate) fn prt_elements_holds(prt: &[u8]) -> Option<(usize, u64, usize)>
{
    let read = || {
        let (body, end) = package(prt, 1)?;
        let elements = prt.get(..end)?;
        let (count, size) = if byte(prt, 0)? == 0x13
        {
            integer(elements, body)?
        }
        else
        {
            (u64::from(byte(elements, body)?), 1)
        };
        Some((body.checked_add(size)?, count, end))
    };
    let expected = read();
    assert_eq!(
        prt_elements(prt),
        expected,
        "a _PRT's head judged against its encoding"
    );
    expected
}

/// [`prt_entry`] reads the `_PRT` element at `at` of `buf`: a `Package` (0x12) of at
/// least 4 elements, its first four an integer Address, an integer Pin, a
/// Source that is the integer zero (the GSI in Source Index) or a `NameString`
/// with a last segment (a link device), and an integer Source Index of 32
/// bits; none when the Pin is above 3 or the device number (the Address's
/// high word) above 31. Returns the device number, the pin (1..=4) and the
/// source.
pub(crate) fn prt_entry_holds(buf: &[u8], at: usize) -> Option<(u8, u8, Source)>
{
    let read = || {
        if byte(buf, at)? != 0x12
        {
            return None;
        }
        let (body, end) = package(buf, at.checked_add(1)?)?;
        let fields = buf.get(..end)?;
        if byte(fields, body)? < 4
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
            if zero != 0
            {
                return None;
            }
            None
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
        Some((
            device,
            pin,
            source.map_or(Source::Gsi(index), |name| Source::Link(name, index)),
        ))
    };
    let expected = read();
    assert_eq!(
        prt_entry(buf, at),
        expected,
        "a _PRT entry judged against its encoding"
    );
    expected
}

/// The entries of the `_PRT` package `prt`: its elements, as many as its count
/// says, each read by [`prt_entry_holds`], from the first, to the first that
/// is no data object or has no size.
fn entries_of(prt: &[u8]) -> Vec<(u8, u8, Source)>
{
    let mut out = Vec::new();
    let Some((mut at, count, end)) = prt_elements_holds(prt)
    else
    {
        return out;
    };
    let Some(elements) = prt.get(..end)
    else
    {
        return out;
    };
    for _ in 0..count
    {
        let Some(size) = data_object_len(elements, at).filter(|&n| n > 0)
        else
        {
            break;
        };
        if let Some(entry) = prt_entry_holds(elements, at)
        {
            out.push(entry);
        }
        at = at.saturating_add(size);
    }
    out
}

/// The interrupt each resource descriptor of the template `crs` allocates,
/// in template order (ACPI 6.5 § 6.4): for an IRQ descriptor (small
/// item 0x4, 2 or 3 bytes) its lowest mask bit, for an Extended Interrupt
/// descriptor (large item 0x89, at least 6 bytes) its first interrupt when
/// its count is at least one, and none for every other descriptor, at most
/// [`MAX_CRS_RESOURCES`] of them, ending at the End Tag (small item 0xF) or at
/// a descriptor that runs past the template.
fn interrupts_of(crs: &[u8]) -> Vec<Option<u32>>
{
    let mut out = Vec::new();
    let mut pos = 0usize;
    while out.len() < MAX_CRS_RESOURCES
    {
        let Some(tag) = byte(crs, pos)
        else
        {
            break;
        };
        let large = tag & 0x80 != 0;
        let (body, length) = if large
        {
            let Some(length) = pos.checked_add(1).and_then(|at| le16(crs, at))
            else
            {
                break;
            };
            (pos.saturating_add(3), usize::from(length))
        }
        else
        {
            (pos.saturating_add(1), usize::from(tag & 0x07))
        };
        let Some(next) = body.checked_add(length).filter(|&next| next <= crs.len())
        else
        {
            break;
        };
        if !large && (tag >> 3) & 0x0F == 0x0F
        {
            break;
        }
        let line = if !large && (tag >> 3) & 0x0F == 0x4 && matches!(length, 2 | 3)
        {
            le16(crs, body)
                .filter(|&mask| mask != 0)
                .map(u16::trailing_zeros)
        }
        else if tag == 0x89 && length >= 6 && byte(crs, body.saturating_add(1)).unwrap_or(0) >= 1
        {
            le32(crs, body.saturating_add(2))
        }
        else
        {
            None
        };
        out.push(line);
        pos = next;
    }
    out
}

/// The name of the `Device` (0x5B 0x82) at `pos` of `bytes`: the last segment of
/// the name its package opens with.
fn device_name(bytes: &[u8], pos: usize) -> Option<[u8; 4]>
{
    let (name_at, end) = package(bytes, pos.checked_add(2)?)?;
    name_string(bytes.get(..end)?, name_at)?.1
}

/// Take the finished device `d`, named `name`, of `table` into `read`.
fn finish(table: &[u8], d: &Held, name: Option<[u8; 4]>, read: &mut Reading)
{
    let dev = Dev {
        c: collect_of(table, &d.base),
        seg: d.seg,
        bbn: d.bbn,
        prt: d.prt.and_then(|(first, end)| table.get(first..end)),
        dynamic_routes: d.dynamic_routes,
    };
    match take_holds(&dev, name)
    {
        Take::Bridge { segment, bus, prt } =>
        {
            for (device, pin, source) in entries_of(prt)
            {
                read.entries.push((segment, bus, device, pin, source));
            }
        }
        Take::Link { name, crs } => read.links.push(Link {
            name,
            lines: crs.map(interrupts_of),
        }),
        Take::Nothing =>
        {}
    }
}

/// Walk the term list `start..end` of `table` at `depth`, `dev` the device
/// whose objects it holds, if any, and take each device after its own list,
/// as [`super::aml`]'s walk reads them. A list deeper than [`MAX_DEPTH`] is
/// not read; the list stops at the first term that is none or does not
/// advance.
fn walk(
    table: &[u8],
    start: usize,
    end: usize,
    depth: usize,
    mut dev: Option<&mut Held>,
    read: &mut Reading,
)
{
    let Some(bytes) = table.get(..end)
    else
    {
        return;
    };
    if depth > MAX_DEPTH
    {
        return;
    }
    let mut pos = start;
    while pos < end
    {
        let Some(term) = term_holds(bytes, pos)
        else
        {
            return;
        };
        match term
        {
            Term::Scope { body, end } =>
            {
                walk(table, body, end, depth.saturating_add(1), None, read);
            }
            Term::Device { body, end } =>
            {
                let mut d = Held::default();
                walk(
                    table,
                    body,
                    end,
                    depth.saturating_add(1),
                    Some(&mut d),
                    read,
                );
                finish(table, &d, device_name(bytes, pos), read);
            }
            Term::Name {
                name: Some(name),
                value,
                size,
            } =>
            {
                if let (Some(d), Some(data)) = (
                    dev.as_deref_mut(),
                    value.checked_add(size).and_then(|e| bytes.get(..e)),
                )
                {
                    for into in [Prior::Empty, Prior::Full]
                    {
                        name_holds(bytes, name, value, size, into);
                    }
                    read_name(data, d, name, value);
                }
            }
            Term::Method { name, .. } =>
            {
                if let Some(d) = dev.as_deref_mut()
                {
                    for into in [Prior::Empty, Prior::Full]
                    {
                        method_holds(name, into);
                    }
                    if matches!(name.as_ref(), Some(b"_HID" | b"_CID" | b"_CRS"))
                    {
                        d.base.dynamic = true;
                    }
                    if matches!(name.as_ref(), Some(b"_SEG" | b"_BBN" | b"_PRT"))
                    {
                        d.dynamic_routes = true;
                    }
                }
            }
            Term::Name { .. } | Term::Skip { .. } =>
            {}
        }
        match term.end()
        {
            Some(next) if next > pos => pos = next,
            _ => return,
        }
    }
}
