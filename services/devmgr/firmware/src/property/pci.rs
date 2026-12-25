// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/property/pci.rs

//! The checks of [`crate::scan`] and of the capability decoders of
//! [`crate::pci`]: the walk of a PCI segment's configuration space, against
//! a device that answers a configuration access as it likes.
//!
//! Two configuration spaces drive the walk. A [`Space`] holds functions that
//! keep what is written to them as the PCI Local Bus Specification r3.0
//! § 6.2.5 states, with any header, capability list and implemented BAR bits:
//! what the walk records of each is judged against a reading of its header
//! written apart from the walk's (§ 6.1, § 6.2.5.1, § 6.7, § 6.8, `VirtIO` 1.2
//! § 4.1.4). An [`Answers`] answers each read with the next bytes of the
//! input, so two reads of one register differ and no answer agrees with
//! another: what the walk records is judged by its ranges alone. Both check
//! every access: a register inside the function's page and aligned to its
//! width, a write to the Command register or a BAR alone, and, in a
//! [`Space`], a BAR sized only while the function does not decode.

extern crate alloc;

use alloc::vec::Vec;
use core::cell::{Cell, RefCell};

use virtio_core::{COMMON_CFG_LEN, VirtioCapLocation, VirtioPciStartupInfo};

use super::{byte, bytes_at, le16, le32};
use crate::pci::{Capability, CapabilityWalk, MAX_CAPABILITIES, Msi, Msix};
use crate::scan::{self, ConfigSpace, MAX_BARS, PciDevice};

/// The bytes of a [`Function`]'s image: the 256 of the header and the
/// capabilities, and those a `VirtIO` notification capability at the last
/// slot, 0xFC, reaches past them. The rest of the page reads as 0.
pub(crate) const IMAGE_BYTES: usize = 0x110;
/// The bytes of a fuzz input's function: its bus past the window's first, its
/// device and function, its BARs' implemented bits, and its image.
const RECORD_BYTES: usize = 2 + 4 * MAX_BARS + IMAGE_BYTES;
/// The functions a fuzz input places at most.
const MAX_FUNCTIONS: usize = 8;
/// The accesses the walk makes of one function at most: 27 for the BARs and
/// the Command register, 3 lists of at most 48 entries of 2 bytes, 5 for each
/// `VirtIO` structure, and under 32 for the rest.
const FUNCTION_ACCESSES: usize = 27 + 3 * 48 * 2 + 5 * 48 + 32;

/// Check that an access of `width` bytes at `reg` is one the walk may make of
/// a function that exists on a bus.
fn access_holds(dev: u8, func: u8, reg: u16, width: u16)
{
    assert!(dev < 32 && func < 8, "a function no bus holds");
    assert!(
        reg.is_multiple_of(width) && reg.checked_add(width).is_some_and(|end| end <= 0x1000),
        "a register not aligned, or past the function's page"
    );
}

// ── A space that keeps what is written ──────────────────────────────────────

/// A function of a [`Space`].
#[derive(Clone)]
pub(crate) struct Function
{
    /// Its bus, device and function.
    pub place: (u8, u8, u8),
    /// The start of its configuration space.
    pub image: RefCell<[u8; IMAGE_BYTES]>,
    /// The bits of each BAR register it implements; it keeps the others.
    pub bar_masks: [u32; MAX_BARS],
}

/// A configuration space of the functions given, every other one absent.
pub(crate) struct Space<'a>
{
    pub functions: &'a [Function],
    pub accesses: Cell<usize>,
}

impl<'a> Space<'a>
{
    pub(crate) const fn new(functions: &'a [Function]) -> Self
    {
        Self {
            functions,
            accesses: Cell::new(0),
        }
    }

    fn at(&self, place: (u8, u8, u8)) -> Option<&Function>
    {
        self.accesses.set(self.accesses.get().saturating_add(1));
        self.functions.iter().find(|f| f.place == place)
    }

    fn read<const N: usize>(&self, place: (u8, u8, u8), reg: u16) -> [u8; N]
    {
        self.at(place).map_or([0xFF; N], |f| {
            bytes_at(f.image.borrow().as_slice(), usize::from(reg)).unwrap_or([0; N])
        })
    }
}

/// Write `bytes` at `at` of `image`, inside it.
fn store(image: &mut [u8; IMAGE_BYTES], at: usize, bytes: &[u8])
{
    for (slot, &b) in image.iter_mut().skip(at).zip(bytes)
    {
        *slot = b;
    }
}

impl ConfigSpace for Space<'_>
{
    fn read8(&self, bus: u8, dev: u8, func: u8, reg: u16) -> u8
    {
        access_holds(dev, func, reg, 1);
        u8::from_le_bytes(self.read((bus, dev, func), reg))
    }

    fn read16(&self, bus: u8, dev: u8, func: u8, reg: u16) -> u16
    {
        access_holds(dev, func, reg, 2);
        u16::from_le_bytes(self.read((bus, dev, func), reg))
    }

    fn read32(&self, bus: u8, dev: u8, func: u8, reg: u16) -> u32
    {
        access_holds(dev, func, reg, 4);
        u32::from_le_bytes(self.read((bus, dev, func), reg))
    }

    fn write16(&self, bus: u8, dev: u8, func: u8, reg: u16, val: u16)
    {
        assert_eq!(reg, 0x04, "a 16-bit write past the Command register");
        if let Some(f) = self.at((bus, dev, func))
        {
            store(&mut f.image.borrow_mut(), 0x04, &val.to_le_bytes());
        }
    }

    fn write32(&self, bus: u8, dev: u8, func: u8, reg: u16, val: u32)
    {
        let index = bar_index(reg);
        let Some(f) = self.at((bus, dev, func))
        else
        {
            return;
        };
        let mut image = f.image.borrow_mut();
        let old = dword(&image, usize::from(reg));
        let mask = f.bar_masks.get(index).copied().unwrap_or(0);
        let host_bridge = half(&image, 0x0A) == 0x0600;
        assert!(
            host_bridge || half(&image, 0x04).is_multiple_of(4),
            "a BAR written while the function decodes"
        );
        let kept = (val & mask) | (old & !mask);
        store(&mut image, usize::from(reg), &kept.to_le_bytes());
    }
}

/// The BAR a 32-bit write at `reg` reaches, which it must.
fn bar_index(reg: u16) -> usize
{
    assert!(
        (0x10..0x28).contains(&reg) && reg.is_multiple_of(4),
        "a 32-bit write outside the BARs"
    );
    usize::from(reg.saturating_sub(0x10) / 4)
}

/// The dword of `image` at `at`, 0 past it.
fn dword(image: &[u8; IMAGE_BYTES], at: usize) -> u32
{
    le32(image, at).unwrap_or(0)
}

/// The 16-bit register of `image` at `at`, 0 past it.
fn half(image: &[u8; IMAGE_BYTES], at: usize) -> u16
{
    le16(image, at).unwrap_or(0)
}

/// The byte of `image` at `at`, 0 past it.
fn octet(image: &[u8; IMAGE_BYTES], at: usize) -> u8
{
    byte(image, at).unwrap_or(0)
}

// ── A device that answers as it likes ───────────────────────────────────────

/// A configuration space whose every read answers the next bytes of a string,
/// and all-ones once it is spent, as a device gone does.
struct Answers<'a>
{
    bytes: &'a [u8],
    read: Cell<usize>,
    accesses: Cell<usize>,
}

impl Answers<'_>
{
    fn next<const N: usize>(&self) -> [u8; N]
    {
        self.accesses.set(self.accesses.get().saturating_add(1));
        let at = self.read.get();
        self.read.set(at.saturating_add(N));
        bytes_at(self.bytes, at).unwrap_or([0xFF; N])
    }
}

impl ConfigSpace for Answers<'_>
{
    fn read8(&self, _: u8, dev: u8, func: u8, reg: u16) -> u8
    {
        access_holds(dev, func, reg, 1);
        u8::from_le_bytes(self.next())
    }

    fn read16(&self, _: u8, dev: u8, func: u8, reg: u16) -> u16
    {
        access_holds(dev, func, reg, 2);
        u16::from_le_bytes(self.next())
    }

    fn read32(&self, _: u8, dev: u8, func: u8, reg: u16) -> u32
    {
        access_holds(dev, func, reg, 4);
        u32::from_le_bytes(self.next())
    }

    fn write16(&self, _: u8, _: u8, _: u8, reg: u16, _: u16)
    {
        assert_eq!(reg, 0x04, "a 16-bit write past the Command register");
        self.accesses.set(self.accesses.get().saturating_add(1));
    }

    fn write32(&self, _: u8, _: u8, _: u8, reg: u16, _: u32)
    {
        let _ = bar_index(reg);
        self.accesses.set(self.accesses.get().saturating_add(1));
    }
}

// ── The walk ────────────────────────────────────────────────────────────────

/// Check the contract of devmgr's scan of PCI configuration space and of its
/// capability decoders on `input`: its first byte's low bit chooses the
/// space, a [`Space`] or an [`Answers`], and its next bits the buses past the
/// first the walk covers, at most 3; then the first bus, the segment, and
/// the space's bytes. The same first 4 bytes state a capability walk's start
/// and one step of it.
///
/// # Panics
///
/// When the walk or a decoder breaks its contract on `input`: a defect of it.
pub fn pci_holds(input: &[u8])
{
    let Some((&[mode, start, seg_lo, seg_hi], bytes)) = input.split_first_chunk()
    else
    {
        return;
    };
    let segment = u16::from_le_bytes([seg_lo, seg_hi]);
    let end = start.saturating_add((mode >> 1) & 3);
    walk_start_holds(segment, start);
    let walk = CapabilityWalk {
        next: start.saturating_sub(start % 4),
        left: u32::from(mode).min(MAX_CAPABILITIES),
    };
    walk_step_holds(walk, seg_lo, seg_hi);
    if mode & 1 == 0
    {
        kept_space_holds(segment, start, end, bytes);
    }
    else
    {
        answers_hold(segment, start, end, bytes);
    }
}

/// The functions `bytes` place, each at its own place, the last one's bytes
/// past the input 0, in bus, device, function order.
pub(crate) fn functions(start: u8, bytes: &[u8]) -> Vec<Function>
{
    let mut placed: Vec<Function> = Vec::new();
    for record in bytes.chunks(RECORD_BYTES).take(MAX_FUNCTIONS)
    {
        let field = |at: usize| byte(record, at).unwrap_or(0);
        let devfn = field(1);
        let place = (start.saturating_add(field(0)), devfn >> 3, devfn & 7);
        if placed.iter().any(|f| f.place == place)
        {
            continue;
        }
        let mut bar_masks = [0; MAX_BARS];
        for (i, mask) in bar_masks.iter_mut().enumerate()
        {
            *mask = le32(record, i.saturating_mul(4).saturating_add(2)).unwrap_or(0);
        }
        let mut image = [0; IMAGE_BYTES];
        let held = record
            .get(RECORD_BYTES.saturating_sub(IMAGE_BYTES)..)
            .unwrap_or_default();
        store(&mut image, 0, held);
        placed.push(Function {
            place,
            image: RefCell::new(image),
            bar_masks,
        });
    }
    placed.sort_by_key(|f| f.place);
    placed
}

/// The walk of buses `start..=end` of a [`Space`] records exactly the
/// functions a walk reaches, in order, each as its header reads, leaves
/// every register as it was, and ends in bounded accesses.
fn kept_space_holds(segment: u16, start: u8, end: u8, bytes: &[u8])
{
    let functions = functions(start, bytes);
    let before = functions.clone();
    let space = Space::new(&functions);
    let mut found = Vec::new();
    assert!(
        scan::scan(&space, segment, start, end, &mut found).is_ok(),
        "a scan stopped"
    );
    accesses_hold(space.accesses.get(), start, end, found.len());
    for (f, b) in functions.iter().zip(&before)
    {
        assert!(
            *f.image.borrow() == *b.image.borrow(),
            "a register the scan did not restore"
        );
    }
    let answering = || before.iter().filter(|f| reached(&before, f, end));
    assert_eq!(
        found.len(),
        answering().count(),
        "a function missed or invented"
    );
    for (f, d) in answering().zip(&found)
    {
        device_holds(segment, f, d);
        let (bus, dev, func) = f.place;
        let again = scan::function(&space, segment, bus, dev, func);
        assert!(again.is_some(), "a function not read by its place");
        if let Some(d) = again
        {
            device_holds(segment, f, &d);
        }
    }
}

/// Whether a walk up to bus `end` reaches `f`: it answers, and is function 0
/// or lies beside an answering function 0 whose header is multi-function
/// (§ 6.2.1).
fn reached(functions: &[Function], f: &Function, end: u8) -> bool
{
    let answers = |f: &Function| half(&f.image.borrow(), 0) != 0xFFFF;
    let (bus, dev, func) = f.place;
    bus <= end
        && answers(f)
        && (func == 0
            || functions.iter().any(|first| {
                first.place == (bus, dev, 0)
                    && answers(first)
                    && octet(&first.image.borrow(), 0x0E) >= 0x80
            }))
}

/// The walk of buses `start..=end` of an [`Answers`] ends in bounded
/// accesses, and every function it records is in range.
fn answers_hold(segment: u16, start: u8, end: u8, bytes: &[u8])
{
    let space = Answers {
        bytes,
        read: Cell::new(0),
        accesses: Cell::new(0),
    };
    let mut found = Vec::new();
    assert!(
        scan::scan(&space, segment, start, end, &mut found).is_ok(),
        "a scan stopped"
    );
    accesses_hold(space.accesses.get(), start, end, found.len());
    for d in &found
    {
        assert!(
            d.segment == segment && start <= d.bus && d.bus <= end,
            "a function outside the window"
        );
        device_in_range(d);
    }
}

/// A walk of buses `start..=end` that found `found` functions made no more
/// accesses than its loops' bounds allow: 2 for each device's function 0,
/// one for each other function, and [`FUNCTION_ACCESSES`] for each found.
fn accesses_hold(accesses: usize, start: u8, end: u8, found: usize)
{
    let buses = usize::from(end.saturating_sub(start)).saturating_add(1);
    let probes = buses.saturating_mul(32 * (2 + 8));
    let bound = found
        .saturating_mul(FUNCTION_ACCESSES)
        .saturating_add(probes);
    assert!(accesses <= bound, "a walk past its loops' bounds");
}

// ── What is recorded of a function ──────────────────────────────────────────

/// `d` is `f` as its header reads.
fn device_holds(segment: u16, f: &Function, d: &PciDevice)
{
    identity_holds(segment, f, d);
    device_in_range(d);
    let image = f.image.borrow();
    if octet(&image, 0x0E).is_multiple_of(0x80)
    {
        bars_hold(f, d);
        let list = capability_list(&image);
        let first = |id: u8| list.iter().find(|c| c.id == id).map(|c| c.offset);
        assert_eq!(
            d.msi,
            first(0x05).map(|at| msi_at(&image, at)),
            "the MSI capability"
        );
        assert_eq!(
            d.msix,
            first(0x11).and_then(|at| msix_at(&image, d, at)),
            "the MSI-X capability"
        );
    }
    else
    {
        assert!(
            d.bar_count == 0 && d.msi.is_none() && d.msix.is_none(),
            "a BAR or a message capability of a header without them"
        );
    }
    let mut virtio = VirtioPciStartupInfo::default();
    if d.vendor_id == 0x1AF4
    {
        for c in capability_list(&image).iter().filter(|c| c.id == 0x09)
        {
            virtio = with_structure(&image, d, c.offset, virtio);
        }
    }
    assert!(
        places(&d.virtio_info) == places(&virtio),
        "the VirtIO structures"
    );
}

/// `d`'s identity, interrupt registers, subsystem and buses are `f`'s
/// (§ 6.1, § 6.2.1, § 6.2.4; the type-1 header's of the PCI-to-PCI Bridge
/// Architecture Specification r1.2 § 3.2).
pub(crate) fn identity_holds(segment: u16, f: &Function, d: &PciDevice)
{
    let image = f.image.borrow();
    assert!(
        d.segment == segment && (d.bus, d.dev, d.func) == f.place,
        "a function's address"
    );
    assert!(
        d.vendor_id == half(&image, 0)
            && d.device_id == half(&image, 2)
            && d.revision == octet(&image, 8)
            && d.class_code == dword(&image, 8) >> 8
            && d.irq_line == octet(&image, 0x3C)
            && d.irq_pin == octet(&image, 0x3D),
        "a function's identity"
    );
    let (subsystem, buses) = match octet(&image, 0x0E) & 0x7F
    {
        0 => ((half(&image, 0x2C), half(&image, 0x2E)), None),
        1 => ((0, 0), Some((octet(&image, 0x19), octet(&image, 0x1A)))),
        _ => ((0, 0), None),
    };
    assert!(
        (d.subsystem_vendor, d.subsystem_id) == subsystem && d.bridge_buses == buses,
        "a header's subsystem or buses"
    );
}

/// A BAR: its register, its address, its size and whether it is an MMIO one.
pub(crate) type Bar = (u8, u64, u64, bool);

/// The BARs `d` records are those `f` implements, from the lowest register.
fn bars_hold(f: &Function, d: &PciDevice)
{
    let mut recorded = 0usize;
    let mut at = 0u8;
    while usize::from(at) < MAX_BARS
    {
        let (implemented, registers) = bar_at(f, at);
        if implemented.is_some()
        {
            assert_eq!(
                bar(d, recorded),
                implemented,
                "a BAR read as other registers than its own"
            );
            recorded = recorded.saturating_add(1);
        }
        at = at.saturating_add(registers);
    }
    assert_eq!(d.bar_count, recorded, "the count of BARs");
}

/// The BAR that starts at register `at` of `f` (§ 6.2.5.1), of the size its
/// lowest implemented address bit gives, none when no bit of the register is
/// implemented or fixed at 1; and the registers it takes.
pub(crate) fn bar_at(f: &Function, at: u8) -> (Option<Bar>, u8)
{
    let image = f.image.borrow();
    let register = |i: usize| dword(&image, i.saturating_mul(4).saturating_add(0x10));
    let sized = |i: usize| {
        let mask = f.bar_masks.get(i).copied().unwrap_or(0);
        mask | (register(i) & !mask)
    };
    let lowest = |bits: u64| {
        if bits == 0
        {
            0
        }
        else
        {
            1u64 << bits.trailing_zeros()
        }
    };
    let index = usize::from(at);
    if sized(index) == 0
    {
        return (None, 1);
    }
    let value = u64::from(register(index));
    let bits = u64::from(sized(index));
    let next = index.saturating_add(1);
    if value & 1 == 1
    {
        let size = lowest(bits & 0xFFFC);
        (Some((at, value & 0xFFFF_FFFC, size, false)), 1)
    }
    else if value & 6 == 4 && next < MAX_BARS
    {
        let address = (u64::from(register(next)) << 32) | (value & 0xFFFF_FFF0);
        let size = lowest((u64::from(sized(next)) << 32) | (bits & 0xFFFF_FFF0));
        (Some((at, address, size, true)), 2)
    }
    else
    {
        let size = lowest(bits & 0xFFFF_FFF0);
        (Some((at, value & 0xFFFF_FFF0, size, true)), 1)
    }
}

/// `d`'s BAR at `i` of its list.
pub(crate) fn bar(d: &PciDevice, i: usize) -> Option<Bar>
{
    Some((
        *d.bar_pci_idx.get(i)?,
        *d.bar_phys.get(i)?,
        *d.bar_size.get(i)?,
        *d.bar_is_mmio.get(i)?,
    ))
}

/// Whether the bytes up to `end` of BAR register `index` lie inside an MMIO
/// BAR `d` records.
fn inside(d: &PciDevice, index: u8, end: u64) -> bool
{
    (0..d.bar_count)
        .any(|i| bar(d, i).is_some_and(|(at, _, size, mmio)| at == index && mmio && end <= size))
}

/// Every value `d` holds lies in the range its field states, whatever the
/// device answered.
pub(crate) fn device_in_range(d: &PciDevice)
{
    assert!(d.dev < 32 && d.func < 8, "a function's address");
    assert!(d.class_code < 1 << 24, "a class code");
    bars_in_range(d);
    if let Some(m) = d.msi
    {
        slot_holds(m.offset);
    }
    if let Some(m) = d.msix
    {
        slot_holds(m.offset);
        assert!(
            inside(d, m.table_bar, m.table_end()) && inside(d, m.pba_bar, m.pba_end()),
            "an MSI-X structure outside the function's MMIO BARs"
        );
    }
    virtio_in_range(d);
}

/// The BARs `d` records are of ascending registers, each in range.
fn bars_in_range(d: &PciDevice)
{
    assert!(d.bar_count <= MAX_BARS, "the count of BARs");
    let mut least = 0u8;
    for recorded in (0..d.bar_count).filter_map(|i| bar(d, i))
    {
        assert!(recorded.0 >= least, "a BAR's register");
        least = recorded.0.saturating_add(1);
        bar_in_range(recorded);
    }
}

/// A BAR is of a register that exists, of a size a power of two or 0, its
/// address clear of its type bits, an I/O one in its space.
pub(crate) fn bar_in_range((index, phys, size, mmio): Bar)
{
    assert!(usize::from(index) < MAX_BARS, "a BAR's register");
    assert!(size == 0 || size.is_power_of_two(), "a BAR's size");
    if mmio
    {
        assert!(
            phys.is_multiple_of(16) && (size == 0 || size >= 16),
            "an MMIO BAR"
        );
    }
    else
    {
        assert!(
            phys.is_multiple_of(4) && phys >> 32 == 0 && (size == 0 || size >= 4) && size < 1 << 16,
            "an I/O BAR"
        );
    }
}

/// Each `VirtIO` structure `d` holds is one its transport can use, inside an
/// MMIO BAR of `d`.
pub(crate) fn virtio_in_range(d: &PciDevice)
{
    let info = &d.virtio_info;
    for (ty, loc) in (1u8..).zip([
        info.common_cfg,
        info.notify_cfg,
        info.isr_cfg,
        info.device_cfg,
    ])
    {
        assert!(
            loc.length == 0 || usable(d, ty, &loc, info.notify_off_multiplier),
            "a VirtIO structure no driver can use"
        );
    }
}

/// Whether the structure of type `ty` at `loc` lies inside an MMIO BAR of `d`
/// and is one its transport can use: `VirtIO` 1.2 § 4.1.4.3.1, § 4.1.4.4.1
/// and § 4.1.4.6 on its alignment, the common structure long enough for the
/// registers read.
fn usable(d: &PciDevice, ty: u8, loc: &VirtioCapLocation, multiplier: u32) -> bool
{
    let end = u64::from(loc.offset).saturating_add(u64::from(loc.length));
    loc.length > 0
        && inside(d, loc.bar, end)
        && match ty
        {
            1 => loc.offset.is_multiple_of(4) && loc.length >= COMMON_CFG_LEN,
            2 => (loc.offset | multiplier) & 1 == 0,
            3 => true,
            4 => loc.offset.is_multiple_of(4),
            _ => false,
        }
}

// ── Capabilities ────────────────────────────────────────────────────────────

/// `at` is a slot a capability can start at.
pub(crate) fn slot_holds(at: u16)
{
    assert!(
        (0x40..0x100).contains(&at) && at.is_multiple_of(4),
        "a capability outside the slots a list can name"
    );
}

/// The capability list of `image` (§ 6.7): none unless Status sets
/// Capabilities List, else from the pointer at 0x34 through each next
/// pointer, the reserved low bits ignored, to one below 0x40, or the slots a
/// list without a cycle can fill.
fn capability_list(image: &[u8; IMAGE_BYTES]) -> Vec<Capability>
{
    let mut list = Vec::new();
    let mut at = if half(image, 0x06) & 0x10 == 0
    {
        0
    }
    else
    {
        octet(image, 0x34)
    };
    while at >= 0x40 && list.len() < (256 - 64) / 4
    {
        let offset = u16::from(at / 4).saturating_mul(4);
        list.push(Capability {
            offset,
            id: octet(image, usize::from(offset)),
        });
        at = octet(image, usize::from(offset).saturating_add(1));
    }
    list
}

/// [`CapabilityWalk::start`] of a function whose Status reads `status` and
/// whose capability pointer reads `pointer` starts at the pointer when the
/// function has a list, with every slot left to take.
pub(crate) fn walk_start_holds(status: u16, pointer: u8)
{
    let walk = CapabilityWalk::start(status, |at| {
        assert_eq!(at, 0x34, "a pointer read elsewhere");
        pointer
    });
    let next = if status & 0x10 == 0
    {
        0
    }
    else
    {
        pointer.saturating_sub(pointer % 4)
    };
    assert_eq!(
        walk,
        CapabilityWalk {
            next,
            left: MAX_CAPABILITIES
        },
        "the walk's start"
    );
}

/// [`CapabilityWalk::step`] from `walk`, at a pointer with clear reserved
/// bits, over an entry whose ID and next pointer read `id` and `next`: takes
/// the entry and goes to the next with one fewer left, or, at a pointer into
/// the header or with none left, ends and stays ended.
pub(crate) fn walk_step_holds(walk: CapabilityWalk, id: u8, next: u8)
{
    let read = |at: u16| {
        if at == u16::from(walk.next)
        {
            return id;
        }
        assert_eq!(
            at.checked_sub(1),
            Some(u16::from(walk.next)),
            "an entry read elsewhere"
        );
        next
    };
    let mut after = walk;
    let taken = after.step(read);
    if walk.next < 0x40 || walk.left == 0
    {
        assert!(
            taken.is_none() && after == walk,
            "an entry past the list's end"
        );
        return;
    }
    let offset = u16::from(walk.next);
    slot_holds(offset);
    assert_eq!(taken, Some(Capability { offset, id }), "an entry's fields");
    assert!(
        after.next == next.saturating_sub(next % 4) && after.left.checked_add(1) == Some(walk.left),
        "the walk's next entry"
    );
}

/// The MSI capability of `image` at `at`.
pub(crate) fn msi_at(image: &[u8; IMAGE_BYTES], at: u16) -> Msi
{
    msi_holds(at, half(image, usize::from(at).saturating_add(2)))
}

/// [`Msi::decode`] reads the capability at slot `at` whose Message Control
/// reads `control` as § 6.8.1 lays it out, its registers inside the
/// function's page. Returns it.
pub(crate) fn msi_holds(at: u16, control: u16) -> Msi
{
    let m = Msi::decode(at, control);
    let wide = control & 0x80 != 0;
    let vectors = match (control >> 1) & 7
    {
        0 => 1,
        1 => 2,
        2 => 4,
        3 => 8,
        4 => 16,
        _ => 32,
    };
    assert_eq!(
        m,
        Msi {
            offset: at,
            vectors,
            address_64: wide,
            per_vector_mask: control & 0x100 != 0,
        },
        "an MSI capability's fields"
    );
    let data = at.checked_add(if wide { 12 } else { 8 });
    assert_eq!(Some(m.data_offset()), data, "Message Data's offset");
    let mask = data.and_then(|data| data.checked_add(4));
    assert_eq!(
        m.mask_offset(),
        mask.filter(|_| control & 0x100 != 0),
        "Mask Bits' offset"
    );
    m
}

/// The MSI-X capability of `image` at `at`, when its structures lie inside
/// `d`'s MMIO BARs.
pub(crate) fn msix_at(image: &[u8; IMAGE_BYTES], d: &PciDevice, at: u16) -> Option<Msix>
{
    let field = |n: usize| usize::from(at).saturating_add(n);
    msix_holds(
        at,
        half(image, field(2)),
        dword(image, field(4)),
        dword(image, field(8)),
    )
    .filter(|m| inside(d, m.table_bar, m.table_end()) && inside(d, m.pba_bar, m.pba_end()))
}

/// [`Msix::decode`] reads the capability at slot `at` with the Message
/// Control, Table and PBA registers given as § 6.8.2 lays it out, refusing a
/// reserved BAR; its structures end where their entries do, and the pages
/// withheld hold them. Returns it.
pub(crate) fn msix_holds(at: u16, control: u16, table: u32, pba: u32) -> Option<Msix>
{
    let m = Msix::decode(at, control, table, pba);
    assert_eq!(
        m.is_some(),
        table % 8 < 6 && pba % 8 < 6,
        "an MSI-X capability judged against its BARs"
    );
    let m = m?;
    let entries = u64::from(control % 2048).saturating_add(1);
    assert!(
        m.offset == at
            && u64::from(m.table_size) == entries
            && u32::from(m.table_bar) == table % 8
            && m.table_offset == table.saturating_sub(table % 8)
            && u32::from(m.pba_bar) == pba % 8
            && m.pba_offset == pba.saturating_sub(pba % 8),
        "an MSI-X capability's fields"
    );
    let ends = [
        (
            m.table_bar,
            u64::from(m.table_offset),
            entries.saturating_mul(16),
        ),
        (
            m.pba_bar,
            u64::from(m.pba_offset),
            entries.div_ceil(64).saturating_mul(8),
        ),
    ];
    for ((bar, start, bytes), (end, span)) in ends
        .into_iter()
        .zip([m.table_end(), m.pba_end()].into_iter().zip(m.withheld()))
    {
        assert_eq!(start.checked_add(bytes), Some(end), "a structure's end");
        assert!(
            span.bar == bar
                && span.start % 0x1000 == 0
                && span.end % 0x1000 == 0
                && span.start <= start
                && start.saturating_sub(span.start) < 0x1000
                && end <= span.end
                && span.end.saturating_sub(end) < 0x1000,
            "the pages withheld for a structure"
        );
    }
    Some(m)
}

/// The BAR, offset and length of each `VirtIO` structure of `info`, and its
/// notification multiplier.
pub(crate) fn places(info: &VirtioPciStartupInfo) -> ([(u8, u32, u32); 4], u32)
{
    let place = |loc: &VirtioCapLocation| (loc.bar, loc.offset, loc.length);
    (
        [
            place(&info.common_cfg),
            place(&info.notify_cfg),
            place(&info.isr_cfg),
            place(&info.device_cfg),
        ],
        info.notify_off_multiplier,
    )
}

/// `info` with the `VirtIO` structure the capability of `image` at `at`
/// locates (`VirtIO` 1.2 § 4.1.4), when it is the first usable one of its
/// type.
pub(crate) fn with_structure(
    image: &[u8; IMAGE_BYTES],
    d: &PciDevice,
    at: u16,
    mut info: VirtioPciStartupInfo,
) -> VirtioPciStartupInfo
{
    let field = |n: usize| usize::from(at).saturating_add(n);
    let ty = octet(image, field(3));
    let loc = VirtioCapLocation {
        bar: octet(image, field(4)),
        pad: [0; 3],
        offset: dword(image, field(8)),
        length: dword(image, field(12)),
    };
    let multiplier = dword(image, field(16));
    if !usable(d, ty, &loc, multiplier)
    {
        return info;
    }
    let held = match ty
    {
        1 => &mut info.common_cfg,
        2 => &mut info.notify_cfg,
        3 => &mut info.isr_cfg,
        _ => &mut info.device_cfg,
    };
    if held.length == 0
    {
        *held = loc;
        if ty == 2
        {
            info.notify_off_multiplier = multiplier;
        }
    }
    info
}
