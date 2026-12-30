// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/acpid.rs

//! devmgr's side of acpid: which operation regions it grants acpid, which
//! configuration-space accesses it makes for it, the memory grants it keeps
//! for a restarted acpid, and the results of acpid's evaluation it keeps for
//! each PCI host bridge once they agree with the device records
//! ([services/acpid/README.md](../../../acpid/README.md) § Region grants and
//! § Checks).
//!
//! The module decides; devmgr carves, derives, and accesses. A refusal names
//! what the request collides with, or which check failed, for devmgr's log.

extern crate alloc;

use alloc::vec::Vec;

use firmware_tables::EcamLocation;
/// The address spaces devmgr grants acpid regions of.
pub use firmware_tables::fadt::Space;
use ipc::devmgr_labels::{PRT_NO_ROUTE, WINDOW_BUS, WINDOW_IO, WINDOW_MEMORY};

use crate::aml::CrsResource;
use crate::pci_records::{RecordState, intx_route};
use crate::scan::PciDevice;

/// The page size a memory grant is rounded to.
pub const PAGE_SIZE: u64 = 0x1000;
/// The ports past the last I/O port.
const IO_SPACE_END: u64 = 0x1_0000;
/// The configuration-mechanism ports, 0xCF8 to 0xCFF, through which every
/// function's configuration space is reachable on x86-64.
pub const CONFIG_PORTS: Range = Range {
    space: Space::Io,
    base: 0xCF8,
    end: 0xD00,
};
/// The lowest configuration-space offset acpid may write: below it lies the
/// header, whose BARs, Command register and bridge bus numbers devmgr
/// programs.
pub const CONFIG_WRITE_FLOOR: u64 = 0x40;
/// The bytes of one function's configuration space.
pub const CONFIG_SPACE_LEN: u64 = 0x1000;
/// The devices of one bus.
pub const PRT_DEVICES: usize = 32;
/// The memory pages devmgr keeps for acpid's region grants, each one
/// capability slot and one [`Grants`] entry for the boot: 4 MiB of registers,
/// far above what the operation regions of a real firmware name.
pub const MAX_REGION_PAGES: usize = 1024;
/// The host bridges devmgr records for acpid: as many as one PCI segment has
/// buses, where a machine has a few.
pub const MAX_HOST_BRIDGES: usize = 256;

// ── Ranges and region grants ──────────────────────────────────────────

/// A half-open range `[base, end)` of one space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range
{
    pub space: Space,
    pub base: u64,
    pub end: u64,
}

impl Range
{
    /// Whether the two ranges share an address of the same space.
    #[must_use]
    pub fn overlaps(&self, other: &Range) -> bool
    {
        self.space == other.space && self.base < other.end && other.base < self.end
    }

    /// Whether `other` lies wholly inside this range, in the same space.
    #[must_use]
    pub fn contains(&self, other: &Range) -> bool
    {
        self.space == other.space && self.base <= other.base && other.end <= self.end
    }

    /// The range's length.
    #[must_use]
    pub fn len(&self) -> u64
    {
        self.end.saturating_sub(self.base)
    }

    /// Whether the range holds no address.
    #[must_use]
    pub fn is_empty(&self) -> bool
    {
        self.end <= self.base
    }
}

/// The range a grant of `len` bytes or ports at `base` of `space` covers:
/// memory widened to whole pages, ports exactly. `None` for an empty or
/// overflowing range and for ports past 0xFFFF.
#[must_use]
pub fn grant_range(space: Space, base: u64, len: u64) -> Option<Range>
{
    let end = base.checked_add(len).filter(|_| len != 0)?;
    match space
    {
        Space::Io => (end <= IO_SPACE_END).then_some(Range { space, base, end }),
        Space::Memory =>
        {
            let mask = !(PAGE_SIZE - 1);
            let end = end.checked_add(PAGE_SIZE - 1)? & mask;
            Some(Range {
                space,
                base: base & mask,
                end,
            })
        }
    }
}

/// The range an `ACPI_REGION_GRANT` of `len` bytes or ports at `base` of
/// `space` is granted: the ports exactly, a region at a time; for memory,
/// the one page that holds the access, since memory is carved and kept a page
/// at a time, so whether a page is granted does not depend on which
/// overlapping region asked first. `None` where [`grant_range`] gives none,
/// and for memory that spans more than one page.
#[must_use]
pub fn request_range(space: Space, base: u64, len: u64) -> Option<Range>
{
    grant_range(space, base, len).filter(|r| r.space == Space::Io || r.len() == PAGE_SIZE)
}

/// Every BAR of `device` the scan sized, as a range.
pub fn pci_ranges(device: &PciDevice) -> impl Iterator<Item = Range> + '_
{
    device
        .bar_phys
        .iter()
        .zip(&device.bar_size)
        .zip(&device.bar_is_mmio)
        .take(device.bar_count)
        .filter_map(|((&base, &size), &mmio)| {
            let end = base.checked_add(size).filter(|_| size != 0)?;
            let space = if mmio { Space::Memory } else { Space::Io };
            Some(Range { space, base, end })
        })
}

/// A platform record's `Mmio` or `IoPort` resource as a range; `None` for
/// an interrupt, and for an empty or overflowing range.
#[must_use]
pub fn platform_range(resource: CrsResource) -> Option<Range>
{
    let (space, base, len) = match resource
    {
        CrsResource::Mmio { base, size } => (Space::Memory, base, size),
        CrsResource::IoPort { base, count } => (Space::Io, u64::from(base), u64::from(count)),
        CrsResource::Interrupt { .. } => return None,
    };
    let end = base.checked_add(len).filter(|_| len != 0)?;
    Some(Range { space, base, end })
}

/// What a refused region collides with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holder
{
    /// A resource of a device record: a PCI BAR or a platform record's
    /// `Mmio` or `IoPort`, whether or not a driver holds it yet, a resource
    /// container's aside ([`HeldRange`]).
    Device,
    /// The configuration-mechanism ports ([`CONFIG_PORTS`]).
    ConfigMechanism,
    /// The FACS, whose global lock and waking vector acpid does not own.
    Facs,
    /// An interrupt controller the kernel programs (the local APIC, an I/O
    /// APIC, the APLIC, an IMSIC interrupt file) or a legacy port the kernel
    /// drives.
    Kernel,
}

/// A memory or I/O range a device record not removed holds, and whether
/// that record is a resource container ([`crate::binding::container`]),
/// whose ranges are the firmware's own registers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeldRange
{
    pub range: Range,
    pub container: bool,
}

/// Why a region is refused: the holder and the range of its it overlaps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal
{
    pub holder: Holder,
    pub range: Range,
}

/// Whether devmgr refuses acpid the region `want` ([`grant_range`]'s
/// range): the first range of `devices` (each record's resources, a
/// resource container's left out), then of `kernel` (the kernel's interrupt
/// controllers and ports), then [`CONFIG_PORTS`], then `facs` that `want`
/// overlaps. A container's range is granted only where no other holder
/// refuses it, a device record that shares it among them.
/// `None` lets the request go on to the carve, which refuses memory no
/// aperture devmgr still holds covers.
pub fn region_refusal(
    want: &Range,
    devices: impl IntoIterator<Item = HeldRange>,
    kernel: &[Range],
    facs: Option<Range>,
) -> Option<Refusal>
{
    let refused = |holder: Holder| {
        move |range: Range| want.overlaps(&range).then_some(Refusal { holder, range })
    };
    devices
        .into_iter()
        .filter(|held| !held.container)
        .map(|held| held.range)
        .find_map(refused(Holder::Device))
        .or_else(|| kernel.iter().copied().find_map(refused(Holder::Kernel)))
        .or_else(|| refused(Holder::ConfigMechanism)(CONFIG_PORTS))
        .or_else(|| facs.and_then(refused(Holder::Facs)))
}

/// What a memory page devmgr is to keep for acpid is asked for by.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageUse
{
    /// An operation region, at any page acpid names.
    Region,
    /// A register the FADT names, of which it has three at most.
    Register,
}

/// Why devmgr keeps no further page for acpid.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NoRoom
{
    /// It keeps [`MAX_REGION_PAGES`] already.
    Full,
    /// Its `CSpace` is short of its headroom.
    Headroom,
    /// The table of kept grants cannot grow.
    Memory,
}

/// The memory grants devmgr keeps for acpid: each carved range and the cap
/// over it, so a range granted once is granted again, as a derivation, to an
/// acpid that restarts, instead of being lost to the first one's exit. They
/// are at most [`MAX_REGION_PAGES`] and the pages of the FADT's registers.
pub struct Grants<S>
{
    kept: Vec<(Range, S)>,
}

impl<S: Copy> Default for Grants<S>
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl<S: Copy> Grants<S>
{
    /// No grant kept.
    #[must_use]
    pub const fn new() -> Self
    {
        Self { kept: Vec::new() }
    }

    /// The kept grant whose range contains `want`, and its cap.
    #[must_use]
    pub fn within(&self, want: &Range) -> Option<(Range, S)>
    {
        self.kept
            .iter()
            .copied()
            .find(|(range, _)| range.contains(want))
    }

    /// Room for one more page, asked for by `page`: taken before the page is
    /// carved, so a page devmgr carves is one it keeps. `hold` holds devmgr's
    /// `CSpace` headroom, and returns whether it is held; a register's page
    /// does not ask it, since a repeat adds none.
    ///
    /// # Errors
    /// Returns [`NoRoom`] when devmgr keeps no further page.
    pub fn room(
        &mut self,
        page: PageUse,
        hold: impl FnOnce() -> bool,
    ) -> Result<Room<'_, S>, NoRoom>
    {
        if page == PageUse::Region
        {
            if self.kept.len() >= MAX_REGION_PAGES
            {
                return Err(NoRoom::Full);
            }
            if !hold()
            {
                return Err(NoRoom::Headroom);
            }
        }
        self.kept.try_reserve(1).map_err(|_| NoRoom::Memory)?;
        Ok(Room {
            kept: &mut self.kept,
        })
    }
}

/// Room for one page in [`Grants`], reserved.
pub struct Room<'a, S>
{
    kept: &'a mut Vec<(Range, S)>,
}

impl<S> Room<'_, S>
{
    /// Keep `slot` as the cap over `range`.
    pub fn keep(self, range: Range, slot: S)
    {
        self.kept.push((range, slot));
    }
}

// ── Configuration-space accesses ──────────────────────────────────────

/// An access acpid asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigOp
{
    Read,
    Write,
}

/// What devmgr does for an allowed access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigAccess
{
    /// Make the access.
    Access,
    /// Make none, and answer the read with all-ones ([`all_ones`]), as an
    /// absent function reads.
    AllOnes,
}

/// Why devmgr makes no access.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfigError
{
    /// A width other than 1, 2 or 4, an offset not aligned to it, or a
    /// register past the configuration space.
    Invalid,
    /// A write below [`CONFIG_WRITE_FLOOR`], or to a function with no
    /// unbound record: a bound one (a driver was started for it, or devmgr
    /// took it as a RISC-V IOMMU unit or a managed hotplug slot's port), a
    /// removed one, or one devmgr has no
    /// record of.
    Refused,
}

/// Whether devmgr makes a `width`-byte `op` at `offset` of a function
/// whose record is in `state` (`None`: no record holds the function).
///
/// # Errors
/// [`ConfigError`] says why no access is made.
pub fn config_access(
    op: ConfigOp,
    offset: u64,
    width: u64,
    state: Option<RecordState>,
) -> Result<ConfigAccess, ConfigError>
{
    let aligned = matches!(width, 1 | 2 | 4) && offset.is_multiple_of(width);
    if !aligned
        || offset
            .checked_add(width)
            .is_none_or(|end| end > CONFIG_SPACE_LEN)
    {
        return Err(ConfigError::Invalid);
    }
    match (op, state)
    {
        (
            ConfigOp::Read,
            Some(RecordState::Unbound | RecordState::Bound | RecordState::Leaving),
        ) => Ok(ConfigAccess::Access),
        (ConfigOp::Read, None | Some(RecordState::Removed)) => Ok(ConfigAccess::AllOnes),
        (ConfigOp::Write, Some(RecordState::Unbound)) if offset >= CONFIG_WRITE_FLOOR =>
        {
            Ok(ConfigAccess::Access)
        }
        (ConfigOp::Write, _) => Err(ConfigError::Refused),
    }
}

/// The all-ones value of a `width`-byte read (1, 2 or 4; 0 for any other).
#[must_use]
pub const fn all_ones(width: u64) -> u64
{
    match width
    {
        1 => 0xFF,
        2 => 0xFFFF,
        4 => 0xFFFF_FFFF,
        _ => 0,
    }
}

// ── Host bridge results ───────────────────────────────────────────────

/// A function's address: segment, bus, device, function.
pub type Address = (u16, u8, u8, u8);

/// The address of `device`.
#[must_use]
pub fn address(device: &PciDevice) -> Address
{
    (device.segment, device.bus, device.dev, device.func)
}

/// A bridge's `_OSC` result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Osc
{
    /// Whether `_OSC` was evaluated; false when the bridge has none or its
    /// evaluation failed.
    pub evaluated: bool,
    /// The status dword it returned.
    pub status: u32,
    /// The control dword it returned: the features whose native control the
    /// firmware grants.
    pub control: u32,
}

/// The kind of one bridge window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowKind
{
    Memory,
    Io,
    Bus,
}

/// One `_CRS` window of a bridge: `[base, end)` of its kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window
{
    pub kind: WindowKind,
    pub base: u64,
    pub end: u64,
}

/// One window of a `BRIDGE_WINDOWS` push from its kind, base and length
/// words. `None` for an unknown kind or a length that overflows.
#[must_use]
pub fn window_from_words([kind, base, len]: [u64; 3]) -> Option<Window>
{
    let kind = match kind
    {
        WINDOW_MEMORY => WindowKind::Memory,
        WINDOW_IO => WindowKind::Io,
        WINDOW_BUS => WindowKind::Bus,
        _ => return None,
    };
    let end = base.checked_add(len)?;
    Some(Window { kind, base, end })
}

/// The windows of a `BRIDGE_WINDOWS` push: `words` holds one
/// `(kind, base, length)` triple per window ([`window_from_words`]). `None`
/// for a malformed window or a word count not a multiple of three; an empty
/// window is dropped.
#[must_use]
pub fn windows_from_words(words: &[u64]) -> Option<Vec<Window>>
{
    let (triples, rest) = words.as_chunks::<3>();
    if !rest.is_empty()
    {
        return None;
    }
    let mut windows = Vec::new();
    for &triple in triples
    {
        let window = window_from_words(triple)?;
        if window.base != window.end
        {
            windows.try_reserve(1).ok()?;
            windows.push(window);
        }
    }
    Some(windows)
}

/// The routes of one root bus: the line of pin `INTA` to `INTD` of each
/// device, [`PRT_NO_ROUTE`] where the table routes none.
pub type PrtTable = [[u16; 4]; PRT_DEVICES];

/// The lines of one device's pins `INTA` to `INTD`, in the 16-bit lanes 0 to
/// 3 of its word of a `PRT_TABLE` push.
#[must_use]
pub const fn pins_from_word(word: u64) -> [u16; 4]
{
    let [a0, a1, b0, b1, c0, c1, d0, d1] = word.to_le_bytes();
    [
        u16::from_le_bytes([a0, a1]),
        u16::from_le_bytes([b0, b1]),
        u16::from_le_bytes([c0, c1]),
        u16::from_le_bytes([d0, d1]),
    ]
}

/// The table of a `PRT_TABLE` push's 32 device words
/// ([`pins_from_word`]). `None` unless `words` holds exactly 32.
#[must_use]
pub fn prt_from_words(words: &[u64]) -> Option<PrtTable>
{
    let words: &[u64; PRT_DEVICES] = words.try_into().ok()?;
    Some(words.map(pins_from_word))
}

/// A `PRT_TABLE` push's interrupt model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PrtMode
{
    /// The model acpid selected: GSIs.
    Routes,
    /// x86-64, before `_PIC(1)`: the PIC model the firmware hands over in.
    PicMode,
}

/// How devmgr checks a table of one [`PrtMode`], which the arch decides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrtRule
{
    /// The mode whose table devmgr must hold for the bridge before it keeps
    /// this one.
    pub after: Option<PrtMode>,
    /// Whether each function's route must equal the line devmgr gives it;
    /// otherwise it must only be routed.
    pub lines: bool,
}

/// Which check a bridge push failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disagreement
{
    /// The windows hold no bus window, more than one, or one that does not
    /// hold the bridge's bus or runs past bus 255.
    BusRange,
    /// A memory BAR of the function lies in no memory window.
    MemoryWindow
    {
        function: Address, bar: Range
    },
    /// A memory BAR of the function lies in no aperture devmgr was given at
    /// boot.
    Aperture
    {
        function: Address, bar: Range
    },
    /// An I/O BAR of the function lies in no I/O window.
    IoWindow
    {
        function: Address, bar: Range
    },
    /// The table routes no line for the function's pin, which reaches the
    /// root bus as `pin` of device `dev`.
    Unrouted
    {
        function: Address, dev: u8, pin: u8
    },
    /// The table routes the function's pin to `line`, devmgr gives it
    /// `expected`.
    Line
    {
        function: Address,
        line: u16,
        expected: u32,
    },
    /// devmgr does not yet hold what it checks the table against: the
    /// bridge's windows, whose bus range names the functions checked, or its
    /// table of the [`PrtRule::after`] mode.
    Order,
    /// The table is a PCI-to-PCI bridge's, at an address in another segment
    /// or where devmgr records no configured bridge.
    NotBridge,
}

/// A value devmgr holds for a bridge, and the boot functions its check
/// covered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held<T>
{
    pub value: T,
    pub covered: u64,
}

/// What devmgr holds for one PCI host bridge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bridge
{
    pub segment: u16,
    pub bus: u8,
    pub osc: Option<Osc>,
    pub windows: Option<Held<Vec<Window>>>,
    pub pic: Option<Held<PrtTable>>,
    pub routes: Option<Held<PrtTable>>,
}

impl Bridge
{
    /// The bridge's buses, those of the windows devmgr holds; `None` until
    /// it holds them.
    #[must_use]
    pub fn buses(&self) -> Option<(u8, u8)>
    {
        self.windows
            .as_ref()
            .and_then(|held| bus_range(self.bus, &held.value))
    }

    /// Its root bus's table of `mode`.
    #[must_use]
    pub const fn prt(&self, mode: PrtMode) -> &Option<Held<PrtTable>>
    {
        match mode
        {
            PrtMode::Routes => &self.routes,
            PrtMode::PicMode => &self.pic,
        }
    }

    const fn prt_mut(&mut self, mode: PrtMode) -> &mut Option<Held<PrtTable>>
    {
        match mode
        {
            PrtMode::Routes => &mut self.routes,
            PrtMode::PicMode => &mut self.pic,
        }
    }
}

/// What devmgr holds for one PCI-to-PCI bridge acpid pushed a `_PRT` for,
/// which routes the interrupts of the functions below it (ACPI 6.5
/// § 6.2.13). It is recorded at its first push, held table or not: a
/// function below it is routed by its tables alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BridgeRoutes
{
    /// The bridge's address.
    pub address: Address,
    pub pic: Option<Held<PrtTable>>,
    pub routes: Option<Held<PrtTable>>,
}

impl BridgeRoutes
{
    /// Its secondary bus's table of `mode`.
    #[must_use]
    pub const fn prt(&self, mode: PrtMode) -> &Option<Held<PrtTable>>
    {
        match mode
        {
            PrtMode::Routes => &self.routes,
            PrtMode::PicMode => &self.pic,
        }
    }

    const fn prt_mut(&mut self, mode: PrtMode) -> &mut Option<Held<PrtTable>>
    {
        match mode
        {
            PrtMode::Routes => &mut self.routes,
            PrtMode::PicMode => &mut self.pic,
        }
    }
}

/// A host bridge's root bus an ECAM window devmgr scanned decodes, so one
/// whose functions can have device records: the only bus devmgr records a
/// bridge on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostBus
{
    segment: u16,
    bus: u8,
}

impl HostBus
{
    /// `bus` of `segment`, when one of `windows` decodes it.
    #[must_use]
    pub fn decoded(windows: &[EcamLocation], segment: u16, bus: u8) -> Option<Self>
    {
        windows
            .iter()
            .any(|w| w.segment == segment && (w.start_bus..=w.end_bus).contains(&bus))
            .then_some(Self { segment, bus })
    }
}

/// How devmgr took a push.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Push
{
    /// The first of its kind for the bridge that passed: devmgr holds it.
    Kept,
    /// Equal to the one devmgr holds.
    Same,
    /// Different from the one devmgr holds, which it keeps.
    Differs,
    /// It failed the check; devmgr holds nothing new.
    Refused(Disagreement),
}

/// The bridges acpid pushed results for: the host bridges, in segment, then
/// bus order, at most [`MAX_HOST_BRIDGES`], each made by its first push that
/// passed its check, and the PCI-to-PCI bridges whose `_PRT` it pushed, in
/// address order, each the address of a device record.
#[derive(Default)]
pub struct Bridges
{
    list: Vec<Bridge>,
    below: Vec<BridgeRoutes>,
}

impl Bridges
{
    /// No bridge.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            list: Vec::new(),
            below: Vec::new(),
        }
    }

    /// The bridge at `ordinal`, in segment, then bus order.
    #[must_use]
    pub fn get(&self, ordinal: usize) -> Option<&Bridge>
    {
        self.list.get(ordinal)
    }

    /// Every bridge, in segment, then bus order.
    pub fn iter(&self) -> impl Iterator<Item = &Bridge> + Clone
    {
        self.list.iter()
    }

    /// The bridge at `(segment, bus)`, if devmgr holds a push for it.
    #[must_use]
    pub fn find(&self, segment: u16, bus: u8) -> Option<&Bridge>
    {
        self.list
            .iter()
            .find(|b| (b.segment, b.bus) == (segment, bus))
    }

    /// The PCI-to-PCI bridge at `address`, if acpid pushed a `_PRT` for it.
    #[must_use]
    pub fn routes_of(&self, address: Address) -> Option<&BridgeRoutes>
    {
        self.below.iter().find(|b| b.address == address)
    }

    /// The line the table of `mode` devmgr holds routes `function`'s
    /// interrupt pin to, walking up from it through `records`
    /// ([`intx_route`]): the table of the nearest PCI-to-PCI bridge above it
    /// acpid pushed a `_PRT` for, else that of the host bridge whose buses
    /// ([`Bridge::buses`]) hold its root bus, at the pin and device number
    /// its interrupt reaches that bus with. `None` for a function with no
    /// pin, one routed on the root bus of no bridge devmgr holds windows for,
    /// one whose bridge has no table of `mode` held, and one whose pin that
    /// table does not route.
    #[must_use]
    pub fn line(&self, mode: PrtMode, records: &[PciDevice], function: &PciDevice) -> Option<u32>
    {
        let at = intx_route(records, function, |b| self.routes_of(b).is_some())?;
        let held = match at.bridge
        {
            Some(bridge) => self.routes_of(bridge)?.prt(mode),
            None => self
                .list
                .iter()
                .find(|b| {
                    b.segment == function.segment
                        && b.buses()
                            .is_some_and(|(first, last)| (first..=last).contains(&at.bus))
                })?
                .prt(mode),
        };
        route(&held.as_ref()?.value, at.pin, at.dev).map(u32::from)
    }

    /// The PCI-to-PCI bridge at `address`, made with nothing held when
    /// absent; `None` when a new one cannot be recorded.
    fn below_entry(&mut self, address: Address) -> Option<&mut BridgeRoutes>
    {
        let at = match self.below.binary_search_by_key(&address, |b| b.address)
        {
            Ok(at) => at,
            Err(at) =>
            {
                self.below.try_reserve(1).ok()?;
                self.below.insert(
                    at,
                    BridgeRoutes {
                        address,
                        pic: None,
                        routes: None,
                    },
                );
                at
            }
        };
        self.below.get_mut(at)
    }

    /// The bridge on `host`, made with nothing held when absent; `None` when
    /// a new bridge cannot be recorded: [`MAX_HOST_BRIDGES`] are, or the list
    /// cannot grow.
    fn entry(&mut self, host: HostBus) -> Option<&mut Bridge>
    {
        let HostBus { segment, bus } = host;
        let at = match self
            .list
            .binary_search_by_key(&(segment, bus), |b| (b.segment, b.bus))
        {
            Ok(at) => at,
            Err(at) =>
            {
                if self.list.len() >= MAX_HOST_BRIDGES
                {
                    return None;
                }
                self.list.try_reserve(1).ok()?;
                self.list.insert(
                    at,
                    Bridge {
                        segment,
                        bus,
                        osc: None,
                        windows: None,
                        pic: None,
                        routes: None,
                    },
                );
                at
            }
        };
        self.list.get_mut(at)
    }

    /// Take the bridge's `_OSC` result: the first is kept for the boot.
    ///
    /// `None` when a new bridge cannot be recorded; nothing is held then.
    pub fn push_osc(&mut self, host: HostBus, osc: Osc) -> Option<Push>
    {
        let bridge = self.entry(host)?;
        Some(keep(&mut bridge.osc, osc))
    }

    /// Take the bridge's `_CRS` windows, checked against `functions` (the
    /// device records, removed ones left out) and the boot `apertures`
    /// (`(base, end)`): the first that pass are kept for the boot
    /// ([`check_windows`]). A refused push records no bridge.
    ///
    /// `None` when a new bridge cannot be recorded; nothing is held then.
    pub fn push_windows<'a>(
        &mut self,
        host: HostBus,
        windows: Vec<Window>,
        functions: impl Iterator<Item = &'a PciDevice> + Clone,
        apertures: &[(u64, u64)],
    ) -> Option<Push>
    {
        let HostBus { segment, bus } = host;
        if let Some(held) = self.find(segment, bus).and_then(|b| b.windows.as_ref())
        {
            return Some(
                if held.value == windows
                {
                    Push::Same
                }
                else
                {
                    Push::Differs
                },
            );
        }
        match check_windows(segment, bus, &windows, functions, apertures)
        {
            Ok(covered) =>
            {
                self.entry(host)?.windows = Some(Held {
                    value: windows,
                    covered,
                });
                Some(Push::Kept)
            }
            Err(why) => Some(Push::Refused(why)),
        }
    }

    /// Take a `_PRT` of `mode` under the host bridge on `host`: its root bus's
    /// when `bridge` is `None`, else that of the PCI-to-PCI bridge at `bridge`,
    /// which must be one of `records` (every record, for the walk up from each
    /// function) in the same segment. It is checked by `rule` against
    /// `functions` (the records, removed ones left out) whose interrupt it
    /// routes ([`intx_route`], this bridge counted as pushed): those on the
    /// host bridge's buses ([`Bridge::buses`]) routed on its root bus, or those
    /// routed on this bridge's secondary bus; `expected` gives the line devmgr
    /// gives a function. The first that passes is kept for the boot
    /// ([`check_prt`]). A host bridge's table that comes before its windows,
    /// which records no bridge, or a table that comes before the same bridge's
    /// table of `rule`'s earlier mode, is refused ([`Disagreement::Order`]). A
    /// PCI-to-PCI bridge is recorded at its first push whatever the check
    /// finds, so that the functions below it are routed by its tables alone
    /// ([`Bridges::line`]).
    ///
    /// `None` when a new bridge cannot be recorded; nothing is held then.
    #[expect(
        clippy::too_many_arguments,
        reason = "the bridge's address, the table, its mode and rule, and the records it is \
                  checked against are each an input of the check"
    )]
    pub fn push_prt<'a>(
        &mut self,
        host: HostBus,
        bridge: Option<Address>,
        mode: PrtMode,
        table: &PrtTable,
        rule: PrtRule,
        records: &[PciDevice],
        functions: impl Iterator<Item = &'a PciDevice>,
        expected: impl Fn(&PciDevice) -> Option<u32>,
    ) -> Option<Push>
    {
        let HostBus { segment, bus } = host;
        if let Some(at) = bridge
        {
            let configured = at.0 == segment
                && records.iter().any(|d| {
                    address(d) == at
                        && d.bridge_buses
                            .is_some_and(|(secondary, _)| secondary > d.bus)
                });
            if !configured
            {
                return Some(Push::Refused(Disagreement::NotBridge));
            }
            self.below_entry(at)?;
        }
        let (held, earlier, buses) = match bridge
        {
            None =>
            {
                // Its first record is made by its windows.
                let Some(b) = self.find(segment, bus)
                else
                {
                    return Some(Push::Refused(Disagreement::Order));
                };
                (b.prt(mode), rule.after.map(|m| b.prt(m)), b.buses())
            }
            Some(at) =>
            {
                let b = self.routes_of(at)?;
                // A bridge's table routes the functions below it, whatever
                // the host bridge's windows.
                (
                    b.prt(mode),
                    rule.after.map(|m| b.prt(m)),
                    Some((0, u8::MAX)),
                )
            }
        };
        if let Some(held) = held
        {
            return Some(
                if held.value == *table
                {
                    Push::Same
                }
                else
                {
                    Push::Differs
                },
            );
        }
        let waiting = earlier.is_some_and(Option::is_none);
        let Some((first, last)) = buses.filter(|_| !waiting)
        else
        {
            return Some(Push::Refused(Disagreement::Order));
        };
        let pushed = |at: Address| Some(at) == bridge || self.routes_of(at).is_some();
        let routed_here = functions.filter_map(|f| {
            let at = intx_route(records, f, pushed)?;
            let here = match (bridge, at.bridge)
            {
                (None, None) => f.segment == segment && (first..=last).contains(&at.bus),
                (Some(this), Some(that)) => this == that,
                (None, Some(_)) | (Some(_), None) => false,
            };
            here.then_some((f, at.pin, at.dev))
        });
        let expected = |f: &PciDevice| if rule.lines { expected(f) } else { None };
        let checked = check_prt(table, routed_here, expected);
        let slot = match bridge
        {
            None => self.entry(host)?.prt_mut(mode),
            Some(at) => self.below_entry(at)?.prt_mut(mode),
        };
        match checked
        {
            Ok(covered) =>
            {
                *slot = Some(Held {
                    value: *table,
                    covered,
                });
                Some(Push::Kept)
            }
            Err(why) => Some(Push::Refused(why)),
        }
    }
}

/// Keep `value` in `slot` when it is empty; else compare.
fn keep<T: PartialEq>(slot: &mut Option<T>, value: T) -> Push
{
    match slot
    {
        Some(held) if *held == value => Push::Same,
        Some(_) => Push::Differs,
        None =>
        {
            *slot = Some(value);
            Push::Kept
        }
    }
}

/// The bus range of `windows`: its one bus window, when that holds `bus` and
/// ends at or below bus 255.
fn bus_range(bus: u8, windows: &[Window]) -> Option<(u8, u8)>
{
    let mut buses = windows.iter().filter(|w| w.kind == WindowKind::Bus);
    let window = buses.next()?;
    if buses.next().is_some()
    {
        return None;
    }
    let first = u8::try_from(window.base).ok()?;
    let last = u8::try_from(window.end.checked_sub(1)?).ok()?;
    (first..=last).contains(&bus).then_some((first, last))
}

/// Check a bridge's windows against the functions on its buses: each memory
/// BAR inside a memory window and inside one of the boot `apertures`
/// (`(base, end)`), each I/O BAR inside an I/O window. A BAR at address 0 is
/// one the firmware left unassigned and is not checked. Returns the
/// functions checked.
///
/// # Errors
/// The first [`Disagreement`] found.
pub fn check_windows<'a>(
    segment: u16,
    bus: u8,
    windows: &[Window],
    functions: impl Iterator<Item = &'a PciDevice>,
    apertures: &[(u64, u64)],
) -> Result<u64, Disagreement>
{
    let (first, last) = bus_range(bus, windows).ok_or(Disagreement::BusRange)?;
    let inside = |kind: WindowKind, bar: &Range| {
        windows
            .iter()
            .any(|w| w.kind == kind && w.base <= bar.base && bar.end <= w.end)
    };
    let mut covered = 0u64;
    for function in functions.filter(|f| f.segment == segment && (first..=last).contains(&f.bus))
    {
        let at = address(function);
        for bar in pci_ranges(function).filter(|bar| bar.base != 0)
        {
            match bar.space
            {
                Space::Memory =>
                {
                    if !inside(WindowKind::Memory, &bar)
                    {
                        return Err(Disagreement::MemoryWindow { function: at, bar });
                    }
                    if !apertures
                        .iter()
                        .any(|&(base, end)| base <= bar.base && bar.end <= end)
                    {
                        return Err(Disagreement::Aperture { function: at, bar });
                    }
                }
                Space::Io =>
                {
                    if !inside(WindowKind::Io, &bar)
                    {
                        return Err(Disagreement::IoWindow { function: at, bar });
                    }
                }
            }
        }
        covered = covered.saturating_add(1);
    }
    Ok(covered)
}

/// Check a bus's routes against `functions`, those whose interrupt the
/// table routes, each with the pin and device number its interrupt reaches
/// the table's bus with ([`intx_route`]): each must be routed there, to
/// `expected`'s line for it when that gives one. Returns the functions
/// checked.
///
/// # Errors
/// The first [`Disagreement`] found.
pub fn check_prt<'a>(
    table: &PrtTable,
    functions: impl Iterator<Item = (&'a PciDevice, u8, u8)>,
    expected: impl Fn(&PciDevice) -> Option<u32>,
) -> Result<u64, Disagreement>
{
    let mut covered = 0u64;
    for (function, pin, dev) in functions
    {
        let at = address(function);
        let line = route(table, pin, dev).ok_or(Disagreement::Unrouted {
            function: at,
            dev,
            pin,
        })?;
        if let Some(want) = expected(function)
            && u32::from(line) != want
        {
            return Err(Disagreement::Line {
                function: at,
                line,
                expected: want,
            });
        }
        covered = covered.saturating_add(1);
    }
    Ok(covered)
}

/// The line `table` routes pin `pin` (`INTA`..=`INTD`, 1..=4) of device
/// `dev` on its bus to; `None` where it routes none.
fn route(table: &PrtTable, pin: u8, dev: u8) -> Option<u16>
{
    table
        .get(usize::from(dev))
        .and_then(|pins| pins.get(usize::from(pin).checked_sub(1)?))
        .copied()
        .filter(|&line| u64::from(line) != PRT_NO_ROUTE)
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::binding::{RecordKeys, container};
    use crate::scan::MAX_BARS;
    use virtio_core::VirtioPciStartupInfo;

    /// The host bridges of the tests, on bus 0 and bus 0x80 of segment 0.
    const HOST: HostBus = HostBus { segment: 0, bus: 0 };
    const HOST_80: HostBus = HostBus {
        segment: 0,
        bus: 0x80,
    };

    fn function(at: Address, pin: u8) -> PciDevice
    {
        PciDevice {
            segment: at.0,
            bus: at.1,
            dev: at.2,
            func: at.3,
            vendor_id: 0x1AF4,
            device_id: 0x1041,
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
            bridge_buses: None,
            msi: None,
            msix: None,
        }
    }

    fn with_bar(mut device: PciDevice, base: u64, size: u64, space: Space) -> PciDevice
    {
        let i = device.bar_count;
        device.bar_phys[i] = base;
        device.bar_size[i] = size;
        device.bar_is_mmio[i] = space == Space::Memory;
        device.bar_count += 1;
        device
    }

    fn memory(base: u64, end: u64) -> Range
    {
        Range {
            space: Space::Memory,
            base,
            end,
        }
    }

    fn io(base: u64, end: u64) -> Range
    {
        Range {
            space: Space::Io,
            base,
            end,
        }
    }

    fn window(kind: WindowKind, base: u64, end: u64) -> Window
    {
        Window { kind, base, end }
    }

    /// q35's root bridge as OVMF describes it: buses 0-0xFF, ports
    /// 0x6000-0xFFFF, memory below the ECAM and one window above 4 GiB.
    fn q35_windows() -> Vec<Window>
    {
        vec![
            window(WindowKind::Bus, 0, 0x100),
            window(WindowKind::Io, 0x6000, 0x1_0000),
            window(WindowKind::Memory, 0x8000_0000, 0xB000_0000),
            window(WindowKind::Memory, 0x38_0000_0000, 0x40_0000_0000),
        ]
    }

    /// devmgr's boot apertures on q35: [2 GiB, ECAM) and [4 GiB, top).
    const APERTURES: [(u64, u64); 2] =
        [(0x8000_0000, 0xB000_0000), (0x1_0000_0000, 0x80_0000_0000)];

    #[test]
    fn a_memory_grant_covers_whole_pages_and_ports_exactly()
    {
        assert_eq!(
            grant_range(Space::Memory, 0xFED0_0010, 8),
            Some(memory(0xFED0_0000, 0xFED0_1000))
        );
        assert_eq!(
            grant_range(Space::Memory, 0x1FFF, 2),
            Some(memory(0x1000, 0x3000))
        );
        assert_eq!(grant_range(Space::Io, 0x600, 4), Some(io(0x600, 0x604)));
        assert_eq!(
            grant_range(Space::Io, 0xFFFF, 1),
            Some(io(0xFFFF, 0x1_0000))
        );
        assert_eq!(grant_range(Space::Io, 0xFFFF, 2), None);
        assert_eq!(grant_range(Space::Io, 0x600, 0), None);
        assert_eq!(grant_range(Space::Memory, u64::MAX, 2), None);
        assert_eq!(grant_range(Space::Memory, u64::MAX - 1, 1), None);
    }

    #[test]
    fn a_region_that_overlaps_a_holder_is_refused_by_the_first_it_meets()
    {
        let nic = with_bar(
            with_bar(
                function((0, 0, 2, 0), 1),
                0x8100_0000,
                0x1000,
                Space::Memory,
            ),
            0x6000,
            0x20,
            Space::Io,
        );
        let serial = platform_range(CrsResource::IoPort {
            base: 0x3F8,
            count: 8,
        });
        let devices = || {
            pci_ranges(&nic).chain(serial).map(|range| HeldRange {
                range,
                container: false,
            })
        };
        let kernel = [memory(0xFEE0_0000, 0xFEE0_1000), io(0x40, 0x44)];
        let facs = Some(memory(0x7FEB_1000, 0x7FEB_1040));
        let refused =
            |want: Range| region_refusal(&want, devices(), &kernel, facs).map(|r| r.holder);

        // A byte in the BAR's page, and a port of each I/O resource.
        let page = grant_range(Space::Memory, 0x8100_0FF0, 4).unwrap_or(memory(0, 0));
        assert_eq!(refused(page), Some(Holder::Device));
        assert_eq!(refused(io(0x601F, 0x6020)), Some(Holder::Device));
        assert_eq!(refused(io(0x3FD, 0x3FE)), Some(Holder::Device));
        assert_eq!(refused(io(0xCFC, 0xD00)), Some(Holder::ConfigMechanism));
        assert_eq!(
            refused(memory(0xFEE0_0000, 0xFEE0_2000)),
            Some(Holder::Kernel)
        );
        assert_eq!(refused(io(0x43, 0x44)), Some(Holder::Kernel));
        assert_eq!(
            refused(memory(0x7FEB_0000, 0x7FEB_2000)),
            Some(Holder::Facs)
        );
        // The space is part of the range: port 0xCF8 is not memory 0xCF8.
        assert_eq!(refused(memory(0, 0x1000)), None);
        assert_eq!(refused(io(0x600, 0x604)), None);
        // The PM1a control pair and the 8042 ports: no service but acpid
        // drives the ACPI sleep and reset registers, and nothing holds the
        // 8042.
        assert_eq!(refused(io(0x604, 0x606)), None);
        assert_eq!(refused(io(0x60, 0x68)), None);
        assert_eq!(refused(io(0xB2, 0xB3)), None);
        assert_eq!(refused(memory(0xFED0_0000, 0xFED0_1000)), None);
        let refusal = region_refusal(&io(0x6000, 0x6001), devices(), &kernel, facs);
        assert_eq!(refusal.map(|r| r.range), Some(io(0x6000, 0x6020)));
    }

    #[test]
    fn a_resource_containers_range_is_granted_unless_another_holder_refuses_it()
    {
        let keys = |hid: &'static [u8], cids: &'static [&'static [u8]]| RecordKeys {
            pci: None,
            acpi_hid: Some(hid),
            acpi_cids: cids,
            spcr: None,
            platform: None,
            iommu_family: None,
            boot_framebuffer: false,
        };
        let held = |range: Range, record: RecordKeys<'_>| HeldRange {
            range,
            container: container(&record),
        };
        // QEMU q35: the PCI hotplug block (\_SB.PCI0.PHPR) and the CPU
        // hotplug block (\_SB.PCI0.PRES), both PNP0A06; a UART whose own
        // ID sits beside a container _CID; a container over the PIT's ports
        // and one over the configuration ports.
        let devices = [
            held(io(0xCC0, 0xCD8), keys(b"PNP0A06", &[])),
            held(io(0xCD8, 0xCE4), keys(b"PNP0A06", &[])),
            held(io(0x2F8, 0x300), keys(b"PNP0501", &[b"PNP0C02"])),
            held(io(0x40, 0x44), keys(b"PNP0C02", &[])),
            held(io(0xCF8, 0xD00), keys(b"PNP0C02", &[])),
            held(io(0x7000, 0x7100), keys(b"PNP0C02", &[])),
            held(io(0x7080, 0x7090), keys(b"PNP0B00", &[])),
        ];
        let kernel = [io(0x40, 0x44)];
        let refused = |want: Range| region_refusal(&want, devices, &kernel, None).map(|r| r.holder);

        // The firmware's own registers are granted.
        assert_eq!(refused(io(0xCD0, 0xCD8)), None);
        assert_eq!(refused(io(0xCD8, 0xCE4)), None);
        // Mixed keys are a device's: refused through its record.
        assert_eq!(refused(io(0x2F8, 0x300)), Some(Holder::Device));
        // A container's range that another record also holds is refused
        // through that record, and the fixed refusals still win.
        assert_eq!(refused(io(0x7080, 0x7081)), Some(Holder::Device));
        assert_eq!(refused(io(0x7000, 0x7010)), None);
        assert_eq!(refused(io(0x40, 0x44)), Some(Holder::Kernel));
        assert_eq!(refused(io(0xCF8, 0xD00)), Some(Holder::ConfigMechanism));
    }

    #[test]
    fn a_memory_request_is_one_page_and_a_port_request_its_whole_region()
    {
        assert_eq!(
            request_range(Space::Memory, 0xFED0_1FFC, 4),
            Some(memory(0xFED0_1000, 0xFED0_2000))
        );
        assert_eq!(request_range(Space::Memory, 0xFED0_1FFE, 4), None);
        assert_eq!(request_range(Space::Memory, 0xFED0_0000, 0x2000), None);
        assert_eq!(
            request_range(Space::Io, 0x600, 0x40),
            Some(io(0x600, 0x640))
        );
        assert_eq!(request_range(Space::Memory, 0x1000, 0), None);
    }

    #[test]
    fn a_kept_grant_answers_every_range_inside_it()
    {
        let mut grants = Grants::new();
        assert_eq!(grants.within(&memory(0x1000, 0x2000)), None);
        assert_eq!(
            keep_page(&mut grants, PageUse::Region, memory(0x1000, 0x3000)),
            Ok(())
        );
        assert_eq!(
            grants.within(&memory(0x2000, 0x3000)),
            Some((memory(0x1000, 0x3000), 7))
        );
        assert_eq!(grants.within(&memory(0x2000, 0x4000)), None);
        assert_eq!(grants.within(&io(0x1000, 0x2000)), None);
    }

    /// Keep the cap 7 over `range`, with the headroom held.
    fn keep_page(grants: &mut Grants<u64>, page: PageUse, range: Range) -> Result<(), NoRoom>
    {
        grants.room(page, || true).map(|room| room.keep(range, 7))
    }

    // Defect caught: an acpid that names one page after another growing
    // devmgr's kept capabilities for the whole boot.
    #[test]
    fn region_pages_are_kept_up_to_their_bound_and_registers_beside_them()
    {
        let page = |n: usize| {
            let base = u64::try_from(n).unwrap() * PAGE_SIZE;
            memory(base, base + PAGE_SIZE)
        };
        let mut grants = Grants::new();
        for n in 0..MAX_REGION_PAGES
        {
            assert_eq!(keep_page(&mut grants, PageUse::Region, page(n)), Ok(()));
        }
        let past = page(MAX_REGION_PAGES);
        assert_eq!(
            keep_page(&mut grants, PageUse::Region, past),
            Err(NoRoom::Full)
        );
        assert_eq!(grants.within(&past), None);
        assert_eq!(
            grants.within(&page(3)),
            Some((page(3), 7)),
            "a kept page is still served"
        );
        assert_eq!(keep_page(&mut grants, PageUse::Register, past), Ok(()));
    }

    #[test]
    fn a_short_cspace_keeps_no_region_page_and_still_keeps_a_register()
    {
        let mut grants: Grants<u64> = Grants::new();
        assert!(matches!(
            grants.room(PageUse::Region, || false),
            Err(NoRoom::Headroom)
        ));
        let room = grants.room(PageUse::Register, || panic!("a register does not ask"));
        room.unwrap().keep(memory(0x1000, 0x2000), 7);
        assert_eq!(
            grants.within(&memory(0x1000, 0x2000)),
            Some((memory(0x1000, 0x2000), 7))
        );
    }

    #[test]
    fn a_read_is_made_of_a_recorded_function_and_a_write_only_past_the_header_of_an_unbound_one()
    {
        use ConfigAccess::{Access, AllOnes};
        use ConfigError::{Invalid, Refused};
        use ConfigOp::{Read, Write};
        use RecordState::{Bound, Leaving, Removed, Unbound};
        assert_eq!(config_access(Read, 0, 4, Some(Bound)), Ok(Access));
        assert_eq!(config_access(Read, 0, 4, Some(Leaving)), Ok(Access));
        assert_eq!(config_access(Write, 0x40, 4, Some(Leaving)), Err(Refused));
        assert_eq!(config_access(Read, 0x3E, 2, Some(Unbound)), Ok(Access));
        assert_eq!(config_access(Read, 0, 2, None), Ok(AllOnes));
        assert_eq!(config_access(Read, 0, 1, Some(Removed)), Ok(AllOnes));
        assert_eq!(config_access(Write, 0x40, 4, Some(Unbound)), Ok(Access));
        assert_eq!(config_access(Write, 0xFFF, 1, Some(Unbound)), Ok(Access));
        assert_eq!(config_access(Write, 0x3C, 4, Some(Unbound)), Err(Refused));
        assert_eq!(config_access(Write, 0x40, 4, Some(Bound)), Err(Refused));
        assert_eq!(config_access(Write, 0x40, 4, Some(Removed)), Err(Refused));
        assert_eq!(config_access(Write, 0x40, 4, None), Err(Refused));
        assert_eq!(config_access(Read, 0x41, 2, Some(Bound)), Err(Invalid));
        assert_eq!(config_access(Read, 0x40, 3, Some(Bound)), Err(Invalid));
        assert_eq!(config_access(Read, 0x1000, 1, Some(Bound)), Err(Invalid));
        assert_eq!(
            config_access(Write, u64::MAX - 3, 4, Some(Unbound)),
            Err(Invalid)
        );
        assert_eq!(
            (all_ones(1), all_ones(2), all_ones(4)),
            (0xFF, 0xFFFF, 0xFFFF_FFFF)
        );
    }

    #[test]
    fn pushes_decode_from_their_words()
    {
        let words = [
            WINDOW_BUS,
            0,
            0x100,
            WINDOW_IO,
            0x6000,
            0xA000,
            WINDOW_MEMORY,
            0x8000_0000,
            0,
        ];
        assert_eq!(
            windows_from_words(&words),
            Some(vec![
                window(WindowKind::Bus, 0, 0x100),
                window(WindowKind::Io, 0x6000, 0x1_0000)
            ])
        );
        assert_eq!(windows_from_words(&[3, 0, 1]), None);
        assert_eq!(windows_from_words(&[WINDOW_IO, 0, 1, WINDOW_IO]), None);
        assert_eq!(windows_from_words(&[WINDOW_MEMORY, u64::MAX, 2]), None);

        let mut words = [PRT_NO_ROUTE * 0x0001_0001_0001_0001; PRT_DEVICES];
        words[2] = 0x000B_000B_000A_000A;
        let table = prt_from_words(&words);
        assert_eq!(table.map(|t| t[2]), Some([0x0A, 0x0A, 0x0B, 0x0B]));
        assert_eq!(table.map(|t| t[3]), Some([0xFFFF; 4]));
        assert_eq!(prt_from_words(&words[1..]), None);
    }

    #[test]
    fn windows_pass_when_every_bar_on_the_buses_lies_in_a_window_and_an_aperture()
    {
        let functions = [
            function((0, 0, 0, 0), 0),
            with_bar(
                with_bar(
                    function((0, 0, 2, 0), 1),
                    0x8100_0000,
                    0x1000,
                    Space::Memory,
                ),
                0x6000,
                0x20,
                Space::Io,
            ),
            with_bar(
                function((0, 1, 0, 0), 1),
                0x38_0000_0000,
                0x4000,
                Space::Memory,
            ),
            // Unassigned, and on another segment: not checked.
            with_bar(function((0, 1, 1, 0), 0), 0, 0x1000, Space::Memory),
            with_bar(function((1, 0, 3, 0), 0), 0x10, 0x10, Space::Memory),
        ];
        let check = |windows: &[Window]| check_windows(0, 0, windows, functions.iter(), &APERTURES);
        assert_eq!(check(&q35_windows()), Ok(4));

        let mut windows = q35_windows();
        windows.retain(|w| w.base != 0x38_0000_0000);
        let bar = memory(0x38_0000_0000, 0x38_0000_4000);
        assert_eq!(
            check(&windows),
            Err(Disagreement::MemoryWindow {
                function: (0, 1, 0, 0),
                bar
            })
        );

        let mut windows = q35_windows();
        windows.retain(|w| w.kind != WindowKind::Io);
        let bar = io(0x6000, 0x6020);
        assert_eq!(
            check(&windows),
            Err(Disagreement::IoWindow {
                function: (0, 0, 2, 0),
                bar
            })
        );

        let high = [APERTURES[0]];
        let bar = memory(0x38_0000_0000, 0x38_0000_4000);
        assert_eq!(
            check_windows(0, 0, &q35_windows(), functions.iter(), &high),
            Err(Disagreement::Aperture {
                function: (0, 1, 0, 0),
                bar
            })
        );

        // Buses 0-0: the function on bus 1 is off the bridge.
        let mut windows = q35_windows();
        windows[0] = window(WindowKind::Bus, 0, 1);
        assert_eq!(check(&windows), Ok(2));
        // No bus window, two, one without the bridge's bus, one past 255.
        assert_eq!(check(&windows[1..]), Err(Disagreement::BusRange));
        windows.push(window(WindowKind::Bus, 0x80, 0x81));
        assert_eq!(check(&windows), Err(Disagreement::BusRange));
        assert_eq!(
            check(&[window(WindowKind::Bus, 1, 2)]),
            Err(Disagreement::BusRange)
        );
        assert_eq!(
            check(&[window(WindowKind::Bus, 0, 0x101)]),
            Err(Disagreement::BusRange)
        );
    }

    /// x86-64's rules: the PIC-mode table checked against each function's
    /// line, the routes kept only after it and only routed.
    const PIC: PrtRule = PrtRule {
        after: None,
        lines: true,
    };
    const APIC: PrtRule = PrtRule {
        after: Some(PrtMode::PicMode),
        lines: false,
    };

    fn table(routes: &[(usize, usize, u16)]) -> PrtTable
    {
        let mut table = [[0xFFFF; 4]; PRT_DEVICES];
        for &(dev, pin, line) in routes
        {
            table[dev][pin - 1] = line;
        }
        table
    }

    #[test]
    fn a_routes_table_is_kept_only_after_the_pic_table_that_agrees_with_the_lines()
    {
        let mut nic = function((0, 0, 2, 0), 1);
        nic.irq_line = 10;
        let mut disk = function((0, 0, 3, 0), 2);
        disk.irq_line = 11;
        let functions = [function((0, 0, 0, 0), 0), nic, disk];
        let line = |f: &PciDevice| Some(u32::from(f.irq_line));
        let pic = table(&[(2, 1, 10), (3, 2, 11)]);
        let apic = table(&[(2, 1, 16), (3, 2, 21)]);
        let mut bridges = Bridges::new();
        // Before the windows, no table is taken.
        assert_eq!(
            bridges.push_prt(
                HOST,
                None,
                PrtMode::PicMode,
                &pic,
                PIC,
                &functions,
                functions.iter(),
                line
            ),
            Some(Push::Refused(Disagreement::Order))
        );
        let windows = vec![window(WindowKind::Bus, 0, 0x100)];
        assert_eq!(
            bridges.push_windows(HOST, windows, functions.iter(), &APERTURES),
            Some(Push::Kept)
        );
        let mut push = |mode, table: &PrtTable, rule| {
            bridges.push_prt(
                HOST,
                None,
                mode,
                table,
                rule,
                &functions,
                functions.iter(),
                line,
            )
        };

        assert_eq!(
            push(PrtMode::Routes, &apic, APIC),
            Some(Push::Refused(Disagreement::Order))
        );
        let wrong = table(&[(2, 1, 10), (3, 2, 10)]);
        assert_eq!(
            push(PrtMode::PicMode, &wrong, PIC),
            Some(Push::Refused(Disagreement::Line {
                function: (0, 0, 3, 0),
                line: 10,
                expected: 11
            }))
        );
        let short = table(&[(2, 1, 10)]);
        assert_eq!(
            push(PrtMode::PicMode, &short, PIC),
            Some(Push::Refused(Disagreement::Unrouted {
                function: (0, 0, 3, 0),
                dev: 3,
                pin: 2
            }))
        );
        assert_eq!(push(PrtMode::PicMode, &pic, PIC), Some(Push::Kept));
        assert_eq!(push(PrtMode::PicMode, &pic, PIC), Some(Push::Same));
        assert_eq!(push(PrtMode::PicMode, &wrong, PIC), Some(Push::Differs));
        assert_eq!(
            push(PrtMode::Routes, &short, APIC),
            Some(Push::Refused(Disagreement::Unrouted {
                function: (0, 0, 3, 0),
                dev: 3,
                pin: 2
            }))
        );
        assert_eq!(push(PrtMode::Routes, &apic, APIC), Some(Push::Kept));
        let bridge = bridges.get(0);
        assert_eq!(
            bridge
                .and_then(|b| b.pic.as_ref())
                .map(|h| (h.value, h.covered)),
            Some((pic, 2))
        );
        assert_eq!(
            bridge
                .and_then(|b| b.routes.as_ref())
                .map(|h| (h.value, h.covered)),
            Some((apic, 2))
        );
    }

    #[test]
    fn a_function_behind_a_bridge_is_checked_on_the_root_bus_pin_and_device_it_reaches()
    {
        // A function at device 0, pin INTA, on bus 1 behind the root port at
        // device 4: its interrupt reaches the root bus as INTA of device 4.
        let mut port = function((0, 0, 4, 0), 0);
        port.bridge_buses = Some((1, 1));
        let leaf = function((0, 1, 0, 0), 1);
        let functions = [port, leaf];
        let swizzle = |f: &PciDevice| {
            intx_route(&functions, f, |_| false)
                .map(|route| 32 + (u32::from(route.pin) - 1 + u32::from(route.dev)) % 4)
        };
        let riscv = PrtRule {
            after: None,
            lines: true,
        };
        let routes = table(&[(4, 1, 32)]);
        let mut bridges = Bridges::new();
        // With no windows held, devmgr does not know the bridge's buses, and
        // takes no table.
        assert_eq!(
            bridges.push_prt(
                HOST,
                None,
                PrtMode::Routes,
                &routes,
                riscv,
                &functions,
                functions.iter(),
                swizzle
            ),
            Some(Push::Refused(Disagreement::Order))
        );

        let windows = vec![window(WindowKind::Bus, 0, 0x100)];
        assert_eq!(
            bridges.push_windows(HOST, windows, functions.iter(), &APERTURES),
            Some(Push::Kept)
        );
        assert_eq!(
            bridges.push_prt(
                HOST,
                None,
                PrtMode::Routes,
                &table(&[(4, 1, 33)]),
                riscv,
                &functions,
                functions.iter(),
                swizzle
            ),
            Some(Push::Refused(Disagreement::Line {
                function: (0, 1, 0, 0),
                line: 33,
                expected: 32
            }))
        );
        assert_eq!(
            bridges.push_prt(
                HOST,
                None,
                PrtMode::Routes,
                &routes,
                riscv,
                &functions,
                functions.iter(),
                swizzle
            ),
            Some(Push::Kept)
        );
        assert_eq!(
            bridges
                .get(0)
                .and_then(|b| b.routes.as_ref())
                .map(|h| h.covered),
            Some(1)
        );
    }

    #[test]
    fn a_function_takes_the_line_the_held_table_routes_its_root_bus_pin_and_device_to()
    {
        // The root port at device 4, its line programmed, and a function on
        // bus 1 behind it, its line not: its INTB reaches the root bus as
        // INTB of device 4.
        let mut port = function((0, 0, 4, 0), 1);
        port.irq_line = 10;
        port.bridge_buses = Some((1, 1));
        let leaf = function((0, 1, 0, 0), 2);
        let functions = [port, leaf];
        // INTC of device 1: INTD at the port, which the table leaves unrouted.
        let unrouted = function((0, 1, 1, 0), 3);
        let elsewhere = function((1, 1, 0, 0), 2);
        let no_pin = function((0, 1, 2, 0), 0);
        let records = [port, leaf, unrouted, elsewhere, no_pin];
        let line = |bridges: &Bridges, mode, f: &PciDevice| bridges.line(mode, &records, f);
        let programmed = |f: &PciDevice| (f.irq_line != 0).then(|| u32::from(f.irq_line));
        let pic = table(&[(4, 1, 10), (4, 2, 11)]);
        let mut bridges = Bridges::new();
        assert_eq!(line(&bridges, PrtMode::PicMode, &leaf), None);

        let windows = vec![window(WindowKind::Bus, 0, 0x100)];
        assert_eq!(
            bridges.push_windows(HOST, windows, functions.iter(), &APERTURES),
            Some(Push::Kept)
        );
        // Windows alone: no table to route by.
        assert_eq!(line(&bridges, PrtMode::PicMode, &leaf), None);
        assert_eq!(
            bridges.push_prt(
                HOST,
                None,
                PrtMode::PicMode,
                &pic,
                PIC,
                &records,
                functions.iter(),
                programmed
            ),
            Some(Push::Kept)
        );
        assert_eq!(line(&bridges, PrtMode::PicMode, &leaf), Some(11));
        assert_eq!(line(&bridges, PrtMode::PicMode, &port), Some(10));
        // No table of the other mode; a pin the table leaves unrouted; a
        // segment no bridge holds; no pin at all.
        assert_eq!(line(&bridges, PrtMode::Routes, &leaf), None);
        assert_eq!(line(&bridges, PrtMode::PicMode, &unrouted), None);
        assert_eq!(line(&bridges, PrtMode::PicMode, &elsewhere), None);
        assert_eq!(line(&bridges, PrtMode::PicMode, &no_pin), None);
    }

    /// Root port A at 00:1c.0 to buses 1..=3, which has a `_PRT`; on bus 1 a
    /// switch's upstream port to buses 2..=3; on bus 2 a downstream port at
    /// device 1 to bus 3; on bus 3, two bridges below A's bus, a function on
    /// INTA, hot-added (its Interrupt Line unset). Root port B at 00:1c.1 to
    /// bus 4; on bus 4, a function on INTA. In that order.
    fn bridge_tree() -> [PciDevice; 6]
    {
        let mut a = function((0, 0, 0x1C, 0), 1);
        a.irq_line = 10;
        a.bridge_buses = Some((1, 3));
        let mut b = function((0, 0, 0x1C, 1), 2);
        b.irq_line = 11;
        b.bridge_buses = Some((4, 4));
        let mut up = function((0, 1, 0, 0), 0);
        up.bridge_buses = Some((2, 3));
        let mut down = function((0, 2, 1, 0), 0);
        down.bridge_buses = Some((3, 3));
        [
            a,
            b,
            up,
            down,
            function((0, 3, 0, 0), 1),
            function((0, 4, 0, 0), 1),
        ]
    }

    /// A's PIC-model routes, which rotate with the port: INTA of device 0 on
    /// bus 1 is line 5, INTB 6, INTC 7, INTD 9.
    fn a_pic() -> PrtTable
    {
        table(&[(0, 1, 5), (0, 2, 6), (0, 3, 7), (0, 4, 9)])
    }

    /// Push a table of the tree's host bridge, `at` naming its PCI-to-PCI
    /// bridge, checked against every record of `records` by the line its
    /// firmware programmed.
    fn push_tree(
        bridges: &mut Bridges,
        records: &[PciDevice],
        at: Option<Address>,
        mode: PrtMode,
        table: &PrtTable,
        rule: PrtRule,
    ) -> Option<Push>
    {
        let programmed = |f: &PciDevice| (f.irq_line != 0).then(|| u32::from(f.irq_line));
        bridges.push_prt(
            HOST,
            at,
            mode,
            table,
            rule,
            records,
            records.iter(),
            programmed,
        )
    }

    #[test]
    fn a_pci_to_pci_bridge_table_is_checked_against_the_functions_it_routes()
    {
        let records = bridge_tree();
        let [a, _, _, _, deep, _] = records;
        let a_at = address(&a);
        let mut bridges = Bridges::new();
        let mut push = |at, mode, table: &PrtTable, rule| {
            push_tree(&mut bridges, &records, at, mode, table, rule)
        };
        // A table of a function that is no bridge, or of a bridge in another
        // segment, is refused.
        let deep_at = Some(address(&deep));
        assert_eq!(
            push(deep_at, PrtMode::PicMode, &a_pic(), PIC),
            Some(Push::Refused(Disagreement::NotBridge))
        );
        assert_eq!(
            push(Some((1, 0, 0x1C, 0)), PrtMode::PicMode, &a_pic(), PIC),
            Some(Push::Refused(Disagreement::NotBridge))
        );
        // The routes wait for the bridge's PIC-model table.
        assert_eq!(
            push(Some(a_at), PrtMode::Routes, &a_pic(), APIC),
            Some(Push::Refused(Disagreement::Order))
        );
        // The deep function's INTA is INTA at device 1 on bus 2 and INTB at
        // device 0 on bus 1, which A's table must route: one that does not is
        // refused.
        assert_eq!(
            push(Some(a_at), PrtMode::PicMode, &table(&[(0, 1, 5)]), PIC),
            Some(Push::Refused(Disagreement::Unrouted {
                function: address(&deep),
                dev: 0,
                pin: 2
            }))
        );
        assert_eq!(
            push(Some(a_at), PrtMode::PicMode, &a_pic(), PIC),
            Some(Push::Kept)
        );
        assert!(bridges.routes_of(address(&deep)).is_none());
        assert_eq!(
            bridges
                .routes_of(a_at)
                .and_then(|r| r.pic.as_ref())
                .map(|h| h.covered),
            Some(1)
        );
    }

    #[test]
    fn a_function_takes_the_line_of_the_nearest_bridge_above_it_with_a_table()
    {
        let records = bridge_tree();
        let [a, b, _, _, deep, beside] = records;
        let mut bridges = Bridges::new();
        let line = |bridges: &Bridges, f: &PciDevice| bridges.line(PrtMode::PicMode, &records, f);
        assert_eq!(
            push_tree(
                &mut bridges,
                &records,
                Some(address(&a)),
                PrtMode::PicMode,
                &a_pic(),
                PIC
            ),
            Some(Push::Kept)
        );
        // The root bus's table, which gives device 0x1c INTA..INTD lines 10,
        // 11, 10, 11, checks the root ports and the function behind B, at
        // INTA of B's device; the function behind A is A's.
        let root_pic = table(&[(0x1C, 1, 10), (0x1C, 2, 11), (0x1C, 3, 10), (0x1C, 4, 11)]);
        let windows = vec![window(WindowKind::Bus, 0, 0x100)];
        assert_eq!(
            bridges.push_windows(HOST, windows, records.iter(), &APERTURES),
            Some(Push::Kept)
        );
        assert_eq!(
            push_tree(
                &mut bridges,
                &records,
                None,
                PrtMode::PicMode,
                &root_pic,
                PIC
            ),
            Some(Push::Kept)
        );
        assert_eq!(
            bridges
                .get(0)
                .and_then(|h| h.pic.as_ref())
                .map(|h| h.covered),
            Some(3)
        );
        assert_eq!(line(&bridges, &deep), Some(6));
        assert_eq!(line(&bridges, &beside), Some(10));
        assert_eq!(line(&bridges, &a), Some(10));
        assert_eq!(line(&bridges, &b), Some(11));

        // A table of B that fails its check still marks B as routing its bus:
        // the function behind it then has no line rather than the root bus's.
        assert_eq!(
            push_tree(
                &mut bridges,
                &records,
                Some(address(&b)),
                PrtMode::PicMode,
                &table(&[]),
                PIC
            ),
            Some(Push::Refused(Disagreement::Unrouted {
                function: address(&beside),
                dev: 0,
                pin: 1
            }))
        );
        assert_eq!(line(&bridges, &beside), None);
        assert_eq!(line(&bridges, &deep), Some(6));
    }

    // Defect caught: a bridge recorded for every (segment, bus) pair acpid
    // names, decoded by no window.
    #[test]
    fn a_host_bus_is_one_an_ecam_window_decodes()
    {
        let ecam = |segment, start_bus, end_bus| EcamLocation {
            phys_base: 0xB000_0000,
            size: (u64::from(end_bus - start_bus) + 1) << 20,
            segment,
            start_bus,
            end_bus,
        };
        let windows = [ecam(0, 0, 0x3F), ecam(2, 0x80, 0xFF)];
        for (segment, bus, decoded) in [
            (0, 0, true),
            (0, 0x3F, true),
            (0, 0x40, false),
            (1, 0, false),
            (2, 0x7F, false),
            (2, 0xFF, true),
        ]
        {
            assert_eq!(
                HostBus::decoded(&windows, segment, bus).is_some(),
                decoded,
                "{segment}:{bus}"
            );
        }
        assert_eq!(HostBus::decoded(&[], 0, 0), None);
    }

    // Defect caught: the table of host bridges growing past its bound.
    #[test]
    fn host_bridges_are_recorded_up_to_their_bound()
    {
        let osc = Osc {
            evaluated: true,
            status: 0,
            control: 0,
        };
        let host = |segment, bus| HostBus { segment, bus };
        let mut bridges = Bridges::new();
        for bus in 0..=u8::MAX
        {
            assert_eq!(bridges.push_osc(host(0, bus), osc), Some(Push::Kept));
        }
        assert_eq!(bridges.iter().count(), MAX_HOST_BRIDGES);
        assert_eq!(bridges.push_osc(host(1, 0), osc), None);
        let none: [PciDevice; 0] = [];
        let windows = vec![window(WindowKind::Bus, 0, 0x100)];
        assert_eq!(
            bridges.push_windows(host(1, 0), windows, none.iter(), &APERTURES),
            None
        );
        assert_eq!(bridges.iter().count(), MAX_HOST_BRIDGES);
        assert_eq!(bridges.push_osc(host(0, 7), osc), Some(Push::Same));
    }

    #[test]
    fn a_refused_first_push_records_no_bridge()
    {
        let none: [PciDevice; 0] = [];
        let mut bridges = Bridges::new();
        let elsewhere = vec![window(WindowKind::Bus, 1, 0x100)];
        assert_eq!(
            bridges.push_windows(HOST, elsewhere, none.iter(), &APERTURES),
            Some(Push::Refused(Disagreement::BusRange))
        );
        assert_eq!(
            bridges.push_prt(
                HOST,
                None,
                PrtMode::Routes,
                &table(&[]),
                PIC,
                &none,
                none.iter(),
                |_| None
            ),
            Some(Push::Refused(Disagreement::Order))
        );
        assert!(bridges.get(0).is_none());
    }

    #[test]
    fn the_first_result_of_each_bridge_is_kept_and_bridges_are_listed_in_address_order()
    {
        let granted = Osc {
            evaluated: true,
            status: 0,
            control: 0x1E,
        };
        let fewer = Osc {
            control: 0x0E,
            ..granted
        };
        let mut bridges = Bridges::new();
        assert_eq!(bridges.push_osc(HOST_80, granted), Some(Push::Kept));
        assert_eq!(bridges.push_osc(HOST, granted), Some(Push::Kept));
        assert_eq!(bridges.push_osc(HOST, granted), Some(Push::Same));
        assert_eq!(bridges.push_osc(HOST, fewer), Some(Push::Differs));
        assert_eq!(
            bridges.get(0).map(|b| (b.bus, b.osc)),
            Some((0, Some(granted)))
        );
        assert_eq!(bridges.get(1).map(|b| b.bus), Some(0x80));
        assert!(bridges.get(2).is_none());

        let none: [PciDevice; 0] = [];
        assert_eq!(
            bridges.push_windows(HOST, q35_windows(), none.iter(), &APERTURES),
            Some(Push::Kept)
        );
        assert_eq!(
            bridges.push_windows(HOST, q35_windows(), none.iter(), &APERTURES),
            Some(Push::Same)
        );
        assert_eq!(
            bridges.push_windows(HOST, q35_windows()[..2].to_vec(), none.iter(), &APERTURES),
            Some(Push::Differs)
        );
        assert_eq!(
            bridges
                .get(0)
                .and_then(|b| b.windows.as_ref())
                .map(|h| h.value.len()),
            Some(4)
        );
        // A refused push holds nothing: the bridge at 0x80 has no windows.
        let below = vec![window(WindowKind::Bus, 0, 0x80)];
        assert_eq!(
            bridges.push_windows(HOST_80, below, none.iter(), &APERTURES),
            Some(Push::Refused(Disagreement::BusRange))
        );
        assert!(
            bridges
                .get(1)
                .is_some_and(|b| b.windows.is_none() && b.buses().is_none())
        );
    }
}

#[cfg(kani)]
mod proofs
{
    use crate::property::acpid as property;

    /// Any three words hold a pushed window's contract. No loop.
    #[kani::proof]
    fn every_window_reads_as_its_words()
    {
        let _ = property::window_holds(kani::any());
    }

    /// Any word holds the contract of a device's pins. The loop is the
    /// property's over the 4 pins.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_device_word_reads_as_its_pins()
    {
        property::pins_hold(kani::any());
    }
}
