// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/dtb.rs

//! What devmgr makes of a flattened device tree: the PCI host-ECAM nodes,
//! their physical ranges and their root buses' `INTx` routes. The blob's layout, the
//! structure block's events and the strings block are [`firmware_tables::fdt`]'s.

extern crate alloc;

use alloc::collections::TryReserveError;
use alloc::vec::Vec;

use firmware_tables::EcamLocation;
use firmware_tables::bytes::be_u32;
use firmware_tables::fdt::{Fdt, FdtEvent, compatible_contains, reg_pair};

use crate::root_routes::RootRoute;

/// Deepest level (the root node is level 1) at which an ECAM node is found;
/// the cell-size tracking follows nodes only to here, so a deeper ECAM node
/// is skipped. A PCI host-bridge node sits directly under the root or under
/// `/soc` (level 2 or 3, as on QEMU `virt`), so no real tree reaches this.
const MAX_DEPTH: usize = 16;
/// Deepest level (the root node is level 1) at which [`node_table`] reads a
/// node: as deep as the bootloader's walks read (`boot_firmware::dtb::MAX_DEPTH`),
/// so the supervisor-level APLIC domains devmgr numbers are the ones the
/// kernel numbers, and a line devmgr gives reaches the source it names.
pub(crate) const TABLE_DEPTH: usize = 32;
/// `#address-cells` / `#size-cells` a node's children inherit when the node
/// does not set them (Device Tree Specification § 2.3.5).
const DEFAULT_CELLS: (usize, usize) = (2, 1);

/// The PCI ECAM windows of a device tree.
pub trait PciEcams
{
    /// Collect the PCI ECAM window of every `pci-host-ecam-generic` node
    /// (QEMU virt's PCI host), in structure-block order. A node is read
    /// once, at its first `compatible` property that holds that entry.
    ///
    /// A node's `reg` is one `(address, size)` pair in its parent's
    /// `#address-cells` / `#size-cells` units (1 or 2 cells each; the
    /// specification defaults of 2 and 1 when the parent sets none). Its
    /// address is the configuration space of the first bus. The bus range
    /// is the node's `bus-range` property, else bus 0 onward, clamped to the
    /// buses `reg` covers and to 255; the window's size is 1 MiB per bus of
    /// that range. Its segment is the node's `linux,pci-domain` property;
    /// a node without one takes, in structure-block order, the lowest
    /// segment that no node's `linux,pci-domain` and no earlier node without
    /// one takes, so two windows share a segment only when their properties
    /// name the same one. A node more than 16 levels deep (the root node is
    /// level 1) is skipped, and so is a node whose parent's cell sizes are
    /// unsupported, whose `reg` is missing, short, or zero, that covers less
    /// than one bus, whose `bus-range` is short, inverted, or starts above
    /// bus 255, or whose `linux,pci-domain` is short or above 65535. The walk
    /// stops, keeping the windows found so far, where the structure block
    /// closes more nodes than it has opened.
    ///
    /// # Errors
    /// Returns the allocation error when the window list cannot grow.
    fn find_pci_ecams(&self) -> Result<Vec<EcamLocation>, TryReserveError>;
}

impl PciEcams for Fdt<'_>
{
    fn find_pci_ecams(&self) -> Result<Vec<EcamLocation>, TryReserveError>
    {
        let nodes = ecam_nodes(self)?;
        let mut windows = Vec::new();
        windows.try_reserve(nodes.len())?;
        windows.extend(nodes.iter().map(|&(loc, _)| loc));
        Ok(windows)
    }
}

/// Each window [`PciEcams::find_pci_ecams`] reports, with its node's
/// `FDT_BEGIN_NODE` offset.
fn ecam_nodes(fdt: &Fdt<'_>) -> Result<Vec<(EcamLocation, usize)>, TryReserveError>
{
    // Each window with whether its segment came from `linux,pci-domain`.
    let mut found: Vec<(EcamLocation, bool)> = Vec::new();
    let mut starts: Vec<usize> = Vec::new();
    let mut scan = Scan::new();
    for event in fdt.events()
    {
        match scan.step(&event)
        {
            ScanStep::Next =>
            {}
            ScanStep::Stop => break,
            ScanStep::Ecam {
                start,
                cells: (addr_cells, size_cells),
            } =>
            {
                if let Some((loc, domain)) = extract_ecam(fdt, start, addr_cells, size_cells)
                {
                    found.try_reserve(1)?;
                    starts.try_reserve(1)?;
                    found.push((loc, domain.is_some()));
                    starts.push(start);
                }
            }
        }
    }
    assign_fallback_segments(&mut found);
    let mut nodes = Vec::new();
    nodes.try_reserve(found.len())?;
    nodes.extend(
        found
            .iter()
            .zip(&starts)
            .map(|(&(loc, _), &start)| (loc, start)),
    );
    Ok(nodes)
}

/// The `INTx` routes of a device tree's PCI root buses.
pub trait PciRootRoutes
{
    /// The `INTx` routes of the first bus of each window
    /// [`PciEcams::find_pci_ecams`] reports, in window order, from its node's
    /// `interrupt-map` (Devicetree Specification § 2.4.3): for each device
    /// number 0..=31 and pin 1..=4, the first entry whose child unit address
    /// and specifier equal, under the node's `interrupt-map-mask` (every bit
    /// when absent), the bus and device in the first address cell, zero in
    /// the other two, and the pin. The node's `#address-cells` and
    /// `#interrupt-cells` must be the PCI binding's 3 and 1 (taken when
    /// absent); each entry's parent, found by its `phandle`, sizes the rest of
    /// the entry by its `#address-cells` (0 when absent) and
    /// `#interrupt-cells`. A route's line is an APLIC source's interrupt id
    /// (`abi/boot-protocol/README.md` § riscv64 Interrupt Ids): the parent is
    /// a supervisor-level `riscv,aplic` node, one with a `reg` whose
    /// `msi-parent` is the first `riscv,imsics` node whose
    /// `interrupts-extended` names at least one hart and only the supervisor
    /// external interrupt (9); the line is the first cell of the parent
    /// specifier, a source in `1..=riscv,num-sources`, plus the parent's
    /// `gsi_base`, the sum of the `riscv,num-sources` of the
    /// supervisor-level domains before it, ordered by their `reg` base, tree
    /// order between equal bases. A pin whose entry names another parent, or
    /// a source outside its domain, has no route. A map's read ends at an
    /// entry whose parent no node is, that has no `#interrupt-cells`, or that
    /// runs past the map; a short mask, and a node more than [`TABLE_DEPTH`]
    /// (32) levels deep, as the bootloader's walks, are not read.
    ///
    /// # Errors
    /// Returns the allocation error when a list cannot grow.
    fn find_pci_root_routes(&self) -> Result<Vec<RootRoute>, TryReserveError>;
}

impl PciRootRoutes for Fdt<'_>
{
    fn find_pci_root_routes(&self) -> Result<Vec<RootRoute>, TryReserveError>
    {
        let ecams = ecam_nodes(self)?;
        let nodes = node_table(self)?;
        let mut routes = Vec::new();
        for (loc, start) in ecams
        {
            let Some(host) = nodes.iter().find(|n| n.start == start)
            else
            {
                continue;
            };
            let Some(map) = host.map
            else
            {
                continue;
            };
            if host.addr_cells.unwrap_or(3) != 3 || host.int_cells.unwrap_or(1) != 1
            {
                continue;
            }
            for device in 0..=31u8
            {
                for pin in 1..=4u8
                {
                    let child = [
                        (u32::from(loc.start_bus) << 16) | (u32::from(device) << 11),
                        0,
                        0,
                        u32::from(pin),
                    ];
                    if let Some(line) = map_line(&nodes, map, host.mask, child)
                    {
                        routes.try_reserve(1)?;
                        routes.push(RootRoute {
                            segment: loc.segment,
                            bus: loc.start_bus,
                            device,
                            pin,
                            line,
                        });
                    }
                }
            }
        }
        Ok(routes)
    }
}

/// What [`PciRootRoutes::find_pci_root_routes`] reads of one node.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct NodeInfo<'a>
{
    /// The node's `FDT_BEGIN_NODE` offset.
    pub(crate) start: usize,
    /// The node's `phandle` (or `linux,phandle`); 0 when it has none.
    pub(crate) phandle: u32,
    /// Its own `#address-cells`.
    pub(crate) addr_cells: Option<u32>,
    /// Its own `#interrupt-cells`.
    pub(crate) int_cells: Option<u32>,
    /// Its `interrupt-map`.
    pub(crate) map: Option<&'a [u8]>,
    /// Its `interrupt-map-mask`.
    pub(crate) mask: Option<&'a [u8]>,
    /// Whether its `compatible` holds `riscv,aplic`.
    pub(crate) aplic: bool,
    /// Whether its `compatible` holds `riscv,imsics`.
    pub(crate) imsic: bool,
    /// Whether its `interrupts-extended` names at least one hart and only the
    /// supervisor external interrupt.
    pub(crate) supervisor_ext: bool,
    /// The base of its first `reg` window, in its parent's cell sizes.
    pub(crate) base: Option<u64>,
    /// Its `msi-parent`; 0 when it has none.
    pub(crate) msi_parent: u32,
    /// Its `riscv,num-sources`.
    pub(crate) sources: u32,
}

/// The supervisor external interrupt's cause (RISC-V Privileged
/// Specification § 3.1.9), which a supervisor-level IMSIC's
/// `interrupts-extended` names for each hart.
const IRQ_S_EXT: u32 = 9;

/// Every node at most [`TABLE_DEPTH`] levels deep, in tree order, with what
/// [`NodeInfo`] holds of it: [`Table::step`] over the structure block's
/// events, each node it opens added and each property it gives taken by
/// [`node_prop`]. The walk stops where the structure block closes more
/// nodes than it has opened.
pub(crate) fn node_table<'a>(fdt: &Fdt<'a>) -> Result<Vec<NodeInfo<'a>>, TryReserveError>
{
    let mut nodes: Vec<NodeInfo<'a>> = Vec::new();
    let mut table = Table::new();
    for event in fdt.events()
    {
        match table.step(&event, nodes.len())
        {
            TableStep::Next =>
            {}
            TableStep::Stop => break,
            TableStep::Open { start } =>
            {
                nodes.try_reserve(1)?;
                nodes.push(NodeInfo {
                    start,
                    ..NodeInfo::default()
                });
            }
            TableStep::Prop { node, parent_cells } =>
            {
                if let (Some(node), FdtEvent::Prop { name, data, .. }) =
                    (nodes.get_mut(node), event)
                {
                    node_prop(node, parent_cells, name, data);
                }
            }
        }
    }
    Ok(nodes)
}

/// The state of [`node_table`]'s walk of the structure block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Table
{
    /// The nodes open; the root node is depth 1.
    pub(crate) depth: usize,
    /// `open[d]`: the index in the table of the open node at depth `d`,
    /// for `1 <= d <= TABLE_DEPTH`.
    pub(crate) open: [usize; TABLE_DEPTH + 1],
    /// `cells[d]`: the cell sizes the children of the node at depth `d`
    /// decode their `reg` in, for `d <= TABLE_DEPTH`; `cells[0]` the root's
    /// `reg`'s, the defaults.
    pub(crate) cells: [(usize, usize); TABLE_DEPTH + 1],
}

/// What one event of the walk asks of [`node_table`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TableStep
{
    /// Go on to the next event.
    Next,
    /// The block closes more nodes than it opened: stop.
    Stop,
    /// Add the node whose `FDT_BEGIN_NODE` is at `start`.
    Open
    {
        /// The node's `FDT_BEGIN_NODE` offset.
        start: usize,
    },
    /// Take the property into the node at index `node`, whose `reg` is in
    /// `parent_cells`.
    Prop
    {
        /// The node's index in the table.
        node: usize,
        /// Its parent's `#address-cells` and `#size-cells`.
        parent_cells: (usize, usize),
    },
}

impl Table
{
    /// The state before the block's first event.
    pub(crate) const fn new() -> Self
    {
        Self {
            depth: 0,
            open: [0; TABLE_DEPTH + 1],
            cells: [DEFAULT_CELLS; TABLE_DEPTH + 1],
        }
    }

    /// Take `event`, the table holding `len` nodes: a node at most
    /// [`TABLE_DEPTH`] deep that opens is added at index `len` with its
    /// children's cell sizes the defaults; a node closes; a property of
    /// such a node is taken into it, a `#address-cells` or `#size-cells`
    /// setting its children's cell sizes too; a property of a deeper node,
    /// or before the root opens, is not.
    pub(crate) fn step(&mut self, event: &FdtEvent<'_>, len: usize) -> TableStep
    {
        match *event
        {
            FdtEvent::BeginNode { start } =>
            {
                self.depth = self.depth.saturating_add(1);
                if let (Some(o), Some(c)) = (
                    self.open.get_mut(self.depth),
                    self.cells.get_mut(self.depth),
                )
                {
                    *o = len;
                    *c = DEFAULT_CELLS;
                    return TableStep::Open { start };
                }
            }
            FdtEvent::EndNode =>
            {
                let Some(d) = self.depth.checked_sub(1)
                else
                {
                    return TableStep::Stop;
                };
                self.depth = d;
            }
            FdtEvent::Prop { name, data, .. } if self.depth > 0 =>
            {
                let (Some(&node), Some(&parent_cells)) = (
                    self.open.get(self.depth),
                    self.cells.get(self.depth.saturating_sub(1)),
                )
                else
                {
                    return TableStep::Next;
                };
                if let Some(c) = self.cells.get_mut(self.depth)
                {
                    if name == b"#address-cells"
                    {
                        c.0 = be_u32(data, 0) as usize;
                    }
                    else if name == b"#size-cells"
                    {
                        c.1 = be_u32(data, 0) as usize;
                    }
                }
                return TableStep::Prop { node, parent_cells };
            }
            FdtEvent::Prop { .. } =>
            {}
        }
        TableStep::Next
    }
}

/// Take the property `name` = `data` of `node`, whose own `reg` is in
/// `parent_cells`, per [`NodeInfo`]: a property whose value is a cell
/// takes its first cell, none (or 0) when shorter.
pub(crate) fn node_prop<'a>(
    node: &mut NodeInfo<'a>,
    parent_cells: (usize, usize),
    name: &[u8],
    data: &'a [u8],
)
{
    let cell = || (data.len() >= 4).then(|| be_u32(data, 0));
    match name
    {
        b"phandle" | b"linux,phandle" => node.phandle = cell().unwrap_or(0),
        b"#address-cells" => node.addr_cells = cell(),
        b"#interrupt-cells" => node.int_cells = cell(),
        b"interrupt-map" => node.map = Some(data),
        b"interrupt-map-mask" => node.mask = Some(data),
        b"msi-parent" => node.msi_parent = cell().unwrap_or(0),
        b"riscv,num-sources" => node.sources = cell().unwrap_or(0),
        b"compatible" =>
        {
            node.aplic = compatible_contains(data, b"riscv,aplic");
            node.imsic = compatible_contains(data, b"riscv,imsics");
        }
        b"reg" => node.base = reg_pair(data, parent_cells.0, parent_cells.1).map(|(base, _)| base),
        b"interrupts-extended" =>
        {
            let (entries, rest) = data.as_chunks::<8>();
            node.supervisor_ext = rest.is_empty()
                && !entries.is_empty()
                && entries.iter().all(|e| be_u32(e, 4) == IRQ_S_EXT);
        }
        _ =>
        {}
    }
}

/// The line of the interrupt-map entry that `child` (three address cells
/// and the pin) matches under `mask`, per
/// [`PciRootRoutes::find_pci_root_routes`]: [`map_entry`] from the map's
/// first entry to the one that matches or ends the read, the line of a match
/// [`aplic_line`]'s for its parent and source.
fn map_line(nodes: &[NodeInfo<'_>], map: &[u8], mask: Option<&[u8]>, child: [u32; 4])
-> Option<u32>
{
    let key = map_key(mask, child)?;
    let mut at = 0usize;
    while at < map.len()
    {
        match map_entry(nodes, map, at, key)
        {
            MapStep::Next(next) => at = next,
            MapStep::Matched { parent, source } =>
            {
                return aplic_line(nodes, nodes.get(parent)?, source?);
            }
            MapStep::Stop => return None,
        }
    }
    None
}

/// `child` under the `interrupt-map-mask` `mask` (every bit when absent):
/// none for a mask shorter than its four cells.
pub(crate) fn map_key(mask: Option<&[u8]>, child: [u32; 4]) -> Option<[u32; 4]>
{
    let Some(mask) = mask
    else
    {
        return Some(child);
    };
    if mask.len() < 16
    {
        return None;
    }
    Some([
        child[0] & be_u32(mask, 0),
        child[1] & be_u32(mask, 4),
        child[2] & be_u32(mask, 8),
        child[3] & be_u32(mask, 12),
    ])
}

/// What the read of one `interrupt-map` entry gives [`map_line`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MapStep
{
    /// The entry does not match: the next entry is at this offset.
    Next(usize),
    /// The entry matches: its parent's index among the nodes, and the first
    /// cell of its parent specifier, none when the specifier has no cell.
    Matched
    {
        /// The parent's index among the nodes.
        parent: usize,
        /// The first cell of the parent specifier.
        source: Option<u32>,
    },
    /// The entry ends the map's read.
    Stop,
}

/// Read the `interrupt-map` entry at `at` of `map` against `key`, per
/// [`PciRootRoutes::find_pci_root_routes`]: its child unit address and
/// specifier (four cells), its parent's `phandle`, the first node of
/// `nodes` that has it, then the parent's address and specifier, sized by
/// the parent's `#address-cells` (0 when absent) and `#interrupt-cells`.
/// The read stops at an entry whose parent no node of `nodes` is, whose
/// parent has no `#interrupt-cells`, or that runs past the map.
pub(crate) fn map_entry(nodes: &[NodeInfo<'_>], map: &[u8], at: usize, key: [u32; 4]) -> MapStep
{
    let Some(fixed) = at.checked_add(20).filter(|&f| f <= map.len())
    else
    {
        return MapStep::Stop;
    };
    let phandle = be_u32(map, fixed.saturating_sub(4));
    let Some((index, parent)) = nodes
        .iter()
        .enumerate()
        .find(|(_, n)| phandle != 0 && n.phandle == phandle)
    else
    {
        return MapStep::Stop;
    };
    let sized = || {
        let pac = usize::try_from(parent.addr_cells.unwrap_or(0)).ok()?;
        let pic = usize::try_from(parent.int_cells?).ok()?;
        let specifier = fixed.checked_add(pac.checked_mul(4)?)?;
        let next = specifier.checked_add(pic.checked_mul(4)?)?;
        (next <= map.len()).then_some((specifier, pic, next))
    };
    let Some((specifier, pic, next)) = sized()
    else
    {
        return MapStep::Stop;
    };
    let matches = key
        .iter()
        .zip([
            at,
            at.saturating_add(4),
            at.saturating_add(8),
            at.saturating_add(12),
        ])
        .all(|(k, o)| be_u32(map, o) == *k);
    if !matches
    {
        return MapStep::Next(next);
    }
    MapStep::Matched {
        parent: index,
        source: (pic >= 1).then(|| be_u32(map, specifier)),
    }
}

/// The interrupt id of `source` of the APLIC node `aplic`, per
/// [`PciRootRoutes::find_pci_root_routes`]: `None` unless it is a
/// supervisor-level domain and `source` one of its sources. The IMSIC is
/// the first node [`supervisor_imsic`] takes, the `gsi_base` the sum
/// [`gsi_step`] takes over every node, and the line [`domain_line`]'s.
pub(crate) fn aplic_line(nodes: &[NodeInfo<'_>], aplic: &NodeInfo<'_>, source: u32) -> Option<u32>
{
    let imsic = nodes.iter().find(|n| supervisor_imsic(n))?.phandle;
    let mut gsi_base = 0u32;
    for n in nodes
    {
        gsi_base = gsi_step(gsi_base, n, aplic, imsic)?;
    }
    domain_line(aplic, imsic, gsi_base, source)
}

/// Whether `n` is an IMSIC of the supervisor external interrupt: its
/// `compatible` holds `riscv,imsics` and its `interrupts-extended` names
/// at least one hart and only that interrupt.
pub(crate) const fn supervisor_imsic(n: &NodeInfo<'_>) -> bool
{
    n.imsic && n.supervisor_ext
}

/// Whether `n` is a supervisor-level APLIC domain of the IMSIC whose
/// `phandle` is `imsic` (0 is none): its `compatible` holds
/// `riscv,aplic`, it has a `reg`, and its `msi-parent` is `imsic`.
pub(crate) fn supervisor_domain(n: &NodeInfo<'_>, imsic: u32) -> bool
{
    imsic != 0 && n.aplic && n.base.is_some() && n.msi_parent == imsic
}

/// One node of the sum of the sources of the supervisor-level domains of
/// `imsic` before `aplic`: `sum` plus the node's `riscv,num-sources`
/// when it is such a domain ordered before `aplic` by `reg` base and then
/// by tree order, else `sum`; none when the sum overflows.
pub(crate) fn gsi_step(sum: u32, n: &NodeInfo<'_>, aplic: &NodeInfo<'_>, imsic: u32)
-> Option<u32>
{
    if supervisor_domain(n, imsic) && (n.base, n.start) < (aplic.base, aplic.start)
    {
        sum.checked_add(n.sources)
    }
    else
    {
        Some(sum)
    }
}

/// The interrupt id of `source` of `aplic`, whose domains before it hold
/// `gsi_base` sources: `gsi_base + source` when `aplic` is a
/// supervisor-level domain of `imsic` and `source` is in
/// `1..=riscv,num-sources`, else none.
pub(crate) fn domain_line(
    aplic: &NodeInfo<'_>,
    imsic: u32,
    gsi_base: u32,
    source: u32,
) -> Option<u32>
{
    if !supervisor_domain(aplic, imsic) || !(1..=aplic.sources).contains(&source)
    {
        return None;
    }
    gsi_base.checked_add(source)
}

/// The `gsi_base` of each supervisor-level APLIC domain, as `(base,
/// gsi_base)` in base order, per [`PciRootRoutes::find_pci_root_routes`];
/// what the host tests compare with the bootloader's numbering.
#[cfg(test)]
pub(crate) fn aplic_bases(nodes: &[NodeInfo<'_>]) -> Vec<(u64, u32)>
{
    let mut out: Vec<(u64, u32)> = nodes
        .iter()
        .filter(|n| n.aplic && n.base.is_some())
        .filter_map(|n| Some((n.base?, aplic_line(nodes, n, 1)?.checked_sub(1)?)))
        .collect();
    out.sort_unstable();
    out
}

/// The state of [`PciEcams::find_pci_ecams`]'s walk of the structure block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Scan
{
    /// The nodes open; the root node is depth 1.
    pub(crate) depth: usize,
    /// `cells[d]`: the cell sizes the children of the node at depth `d`
    /// decode their `reg` in, for `d < MAX_DEPTH`; `depth` itself keeps
    /// counting past it.
    pub(crate) cells: [(usize, usize); MAX_DEPTH],
    /// `starts[d]`: the offset of the open node at depth `d`, for
    /// `d <= MAX_DEPTH`, until its window is read.
    pub(crate) starts: [Option<usize>; MAX_DEPTH + 1],
}

/// What one event of the walk asks of [`PciEcams::find_pci_ecams`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ScanStep
{
    /// Go on to the next event.
    Next,
    /// The block closes more nodes than it opened: stop.
    Stop,
    /// Read the window of the ECAM node at `start`, its `reg` in `cells`.
    Ecam
    {
        /// The node's `FDT_BEGIN_NODE` offset.
        start: usize,
        /// The parent's `#address-cells` and `#size-cells`.
        cells: (usize, usize),
    },
}

impl Scan
{
    /// The state before the block's first event.
    pub(crate) const fn new() -> Self
    {
        Self {
            depth: 0,
            cells: [DEFAULT_CELLS; MAX_DEPTH],
            starts: [None; MAX_DEPTH + 1],
        }
    }

    /// Take `event`: a node opens or closes, a node's `#address-cells` or
    /// `#size-cells` sets its children's cell sizes, and the first
    /// `compatible` of a node at most [`MAX_DEPTH`] deep that holds
    /// `pci-host-ecam-generic` asks for its window.
    pub(crate) fn step(&mut self, event: &FdtEvent<'_>) -> ScanStep
    {
        match *event
        {
            FdtEvent::BeginNode { start } =>
            {
                self.depth = self.depth.saturating_add(1);
                if let Some(c) = self.cells.get_mut(self.depth)
                {
                    *c = DEFAULT_CELLS;
                }
                if let Some(s) = self.starts.get_mut(self.depth)
                {
                    *s = Some(start);
                }
            }
            FdtEvent::EndNode =>
            {
                let Some(d) = self.depth.checked_sub(1)
                else
                {
                    return ScanStep::Stop;
                };
                self.depth = d;
            }
            FdtEvent::Prop { name, data, .. } if self.depth > 0 =>
            {
                if name == b"#address-cells"
                    && let Some(c) = self.cells.get_mut(self.depth)
                {
                    c.0 = be_u32(data, 0) as usize;
                }
                else if name == b"#size-cells"
                    && let Some(c) = self.cells.get_mut(self.depth)
                {
                    c.1 = be_u32(data, 0) as usize;
                }
                else if name == b"compatible"
                    && compatible_contains(data, b"pci-host-ecam-generic")
                    && let Some(&cells) = self.cells.get(self.depth.saturating_sub(1))
                    && let Some(start) = self.starts.get_mut(self.depth).and_then(Option::take)
                {
                    return ScanStep::Ecam { start, cells };
                }
            }
            FdtEvent::Prop { .. } =>
            {}
        }
        ScanStep::Next
    }
}

/// Give each window whose node has no `linux,pci-domain` (flag `false`), in
/// order, the lowest segment no other window holds: not an explicit domain,
/// and not one an earlier fallback took. A segment space with no free value
/// leaves the window at 0.
pub(crate) fn assign_fallback_segments(found: &mut [(EcamLocation, bool)])
{
    for i in 0..found.len()
    {
        let Some(&(_, explicit)) = found.get(i)
        else
        {
            continue;
        };
        if explicit
        {
            continue;
        }
        let taken = |seg: u16, f: &[(EcamLocation, bool)]| {
            f.iter()
                .enumerate()
                .any(|(j, &(l, explicit))| (explicit || j < i) && l.segment == seg)
        };
        let segment = (0..=u16::MAX).find(|&seg| !taken(seg, found)).unwrap_or(0);
        if let Some(window) = found.get_mut(i)
        {
            window.0.segment = segment;
        }
    }
}

/// Decode the ECAM window of the node starting at `dt_struct` offset
/// `node_start` from its `reg` (first pair, in the parent's
/// `addr_cells` / `size_cells`), optional `bus-range`, and optional
/// `linux,pci-domain`, the last of each the node itself holds, per
/// [`PciEcams::find_pci_ecams`]. Returns the window, its segment the domain or
/// 0, with the domain the node names, if any.
fn extract_ecam(
    fdt: &Fdt<'_>,
    node_start: usize,
    addr_cells: usize,
    size_cells: usize,
) -> Option<(EcamLocation, Option<u16>)>
{
    let mut events = fdt.events_at(node_start);
    // Consume the BEGIN_NODE for `node_start` itself.
    events.next()?;
    let mut node = NodeRead::new();
    for event in events
    {
        if !node.step(&event, addr_cells, size_cells)?
        {
            break;
        }
    }
    Some((ecam_window(node.reg?, node.bus, node.domain)?, node.domain))
}

/// The read of an ECAM node's own properties, after its `FDT_BEGIN_NODE`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct NodeRead
{
    /// The nodes open, the ECAM node being depth 1.
    pub(crate) depth: usize,
    /// The last `reg` pair the node holds.
    pub(crate) reg: Option<(u64, u64)>,
    /// The last `bus-range` the node holds.
    pub(crate) bus: Option<(u32, u32)>,
    /// The last `linux,pci-domain` the node holds.
    pub(crate) domain: Option<u16>,
}

impl NodeRead
{
    /// The read before the node's first event.
    pub(crate) const fn new() -> Self
    {
        Self {
            depth: 1,
            reg: None,
            bus: None,
            domain: None,
        }
    }

    /// Take `event`, the node's `reg` read in `addr_cells` and
    /// `size_cells`: `Some(true)` to go on, `Some(false)` when the node
    /// closes, and `None` when one of the node's own `reg`, `bus-range` and
    /// `linux,pci-domain` does not read, which leaves the node without a
    /// window.
    pub(crate) fn step(
        &mut self,
        event: &FdtEvent<'_>,
        addr_cells: usize,
        size_cells: usize,
    ) -> Option<bool>
    {
        match *event
        {
            FdtEvent::BeginNode { .. } => self.depth = self.depth.saturating_add(1),
            FdtEvent::EndNode =>
            {
                self.depth = self.depth.saturating_sub(1);
                return Some(self.depth != 0);
            }
            FdtEvent::Prop { name, data, .. } if self.depth == 1 =>
            {
                if name == b"reg"
                {
                    self.reg = Some(reg_pair(data, addr_cells, size_cells)?);
                }
                else if name == b"bus-range"
                {
                    self.bus = Some(bus_range(data)?);
                }
                else if name == b"linux,pci-domain"
                {
                    self.domain = Some(pci_domain(data)?);
                }
            }
            FdtEvent::Prop { .. } =>
            {}
        }
        Some(true)
    }
}

/// A `bus-range` property's first and last bus; `None` for one shorter than
/// 8 bytes.
pub(crate) fn bus_range(data: &[u8]) -> Option<(u32, u32)>
{
    (data.len() >= 8).then(|| (be_u32(data, 0), be_u32(data, 4)))
}

/// A `linux,pci-domain` property's segment; `None` for one shorter than 4
/// bytes or above 65535.
pub(crate) fn pci_domain(data: &[u8]) -> Option<u16>
{
    if data.len() < 4
    {
        return None;
    }
    u16::try_from(be_u32(data, 0)).ok()
}

/// The ECAM window of a node whose `reg` pair is `reg`, per
/// [`PciEcams::find_pci_ecams`]: `None` for a zero base or size, a `reg` of less
/// than one bus, an inverted `bus-range` or one starting above bus 255, or a
/// window past the address space.
pub(crate) fn ecam_window(
    reg: (u64, u64),
    bus: Option<(u32, u32)>,
    domain: Option<u16>,
) -> Option<EcamLocation>
{
    let (base, size) = reg;
    if base == 0 || size == 0
    {
        return None;
    }
    // `reg` covers `size / 1 MiB` whole buses from the first bus; a `reg`
    // smaller than one bus covers none.
    let reg_buses = size >> 20;
    if reg_buses == 0
    {
        return None;
    }
    let (first, last) = bus.unwrap_or((0, u32::MAX));
    if last < first
    {
        return None;
    }
    let start_bus = u8::try_from(first).ok()?;
    let covered_last = u64::from(first).checked_add(reg_buses)?.checked_sub(1)?;
    let end_bus = u8::try_from(u64::from(last).min(covered_last).min(255)).ok()?;
    let bus_count = u64::from(end_bus)
        .checked_sub(u64::from(start_bus))?
        .checked_add(1)?;
    base.checked_add(bus_count << 20)?;
    Some(EcamLocation {
        phys_base: base,
        size: bus_count << 20,
        segment: domain.unwrap_or(0),
        start_bus,
        end_bus,
    })
}

#[cfg(test)]
mod tests
{
    use firmware_tables::fdt::{FDT_BEGIN_NODE, FDT_END_NODE, FDT_MAGIC, FDT_NOP, FDT_PROP};

    use super::*;

    /// Minimal FDT v17 blob builder: header, structure block, strings block.
    struct Builder
    {
        strct: Vec<u8>,
        strings: Vec<u8>,
    }

    impl Builder
    {
        fn new() -> Self
        {
            Self {
                strct: Vec::new(),
                strings: Vec::new(),
            }
        }

        fn token(mut self, tok: u32) -> Self
        {
            self.strct.extend_from_slice(&tok.to_be_bytes());
            self
        }

        fn begin(mut self, name: &str) -> Self
        {
            self = self.token(FDT_BEGIN_NODE);
            self.strct.extend_from_slice(name.as_bytes());
            self.strct.push(0);
            while self.strct.len() % 4 != 0
            {
                self.strct.push(0);
            }
            self
        }

        fn end(self) -> Self
        {
            self.token(FDT_END_NODE)
        }

        fn prop(mut self, name: &str, data: &[u8]) -> Self
        {
            let nameoff = u32::try_from(self.strings.len()).unwrap();
            self.strings.extend_from_slice(name.as_bytes());
            self.strings.push(0);
            self = self.token(FDT_PROP);
            self.strct
                .extend_from_slice(&u32::try_from(data.len()).unwrap().to_be_bytes());
            self.strct.extend_from_slice(&nameoff.to_be_bytes());
            self.strct.extend_from_slice(data);
            while self.strct.len() % 4 != 0
            {
                self.strct.push(0);
            }
            self
        }

        fn finish(self) -> Vec<u8>
        {
            let strct = self.token(0x9);
            let off_struct = 40u32;
            let size_struct = u32::try_from(strct.strct.len()).unwrap();
            let off_strings = off_struct + size_struct;
            let total = off_strings + u32::try_from(strct.strings.len()).unwrap();
            let mut blob = Vec::new();
            for word in [
                FDT_MAGIC,
                total,
                off_struct,
                off_strings,
                0,
                17,
                16,
                0,
                u32::try_from(strct.strings.len()).unwrap(),
                size_struct,
            ]
            {
                blob.extend_from_slice(&word.to_be_bytes());
            }
            blob.extend_from_slice(&strct.strct);
            blob.extend_from_slice(&strct.strings);
            blob
        }
    }

    fn reg(base: u64, size: u64) -> Vec<u8>
    {
        let mut r = base.to_be_bytes().to_vec();
        r.extend_from_slice(&size.to_be_bytes());
        r
    }

    /// `/soc/pcie` carrying `compatible`, `reg`, and the `extra` properties,
    /// under a `/soc` with `#address-cells = 2`, `#size-cells = 2` (QEMU
    /// virt's).
    fn ecam_tree_with(compatible: &[u8], reg_data: &[u8], extra: &[(&str, &[u8])]) -> Vec<u8>
    {
        let mut b = Builder::new()
            .begin("")
            .begin("soc")
            .prop("#address-cells", &2u32.to_be_bytes())
            .prop("#size-cells", &2u32.to_be_bytes())
            .begin("pcie@30000000")
            .prop("compatible", compatible)
            .prop("reg", reg_data);
        for &(name, data) in extra
        {
            b = b.prop(name, data);
        }
        b.end().end().end().finish()
    }

    fn ecam_tree(compatible: &[u8], reg_data: &[u8]) -> Vec<u8>
    {
        ecam_tree_with(compatible, reg_data, &[])
    }

    fn bus_range(first: u32, last: u32) -> Vec<u8>
    {
        let mut r = first.to_be_bytes().to_vec();
        r.extend_from_slice(&last.to_be_bytes());
        r
    }

    const ECAM: &[u8] = b"pci-host-ecam-generic\0";

    fn ecam(blob: &[u8]) -> Option<EcamLocation>
    {
        Fdt::new(blob)?.find_pci_ecams().unwrap().first().copied()
    }

    #[test]
    fn ecam_node_yields_its_reg_range_and_bus_count()
    {
        let blob = ecam_tree(ECAM, &reg(0x3000_0000, 16 << 20));
        let loc = ecam(&blob).unwrap();
        assert_eq!(
            (loc.phys_base, loc.size, loc.start_bus, loc.end_bus),
            (0x3000_0000, 16 << 20, 0, 15)
        );
    }

    #[test]
    fn every_ecam_node_yields_a_window_with_its_own_segment()
    {
        let blob = Builder::new()
            .begin("")
            .begin("soc")
            .prop("#address-cells", &2u32.to_be_bytes())
            .prop("#size-cells", &2u32.to_be_bytes())
            .begin("pcie@30000000")
            .prop("compatible", ECAM)
            .prop("reg", &reg(0x3000_0000, 16 << 20))
            .end()
            .begin("pcie@40000000")
            .prop("compatible", ECAM)
            .prop("reg", &[0u8; 4])
            .end()
            .begin("pcie@50000000")
            .prop("compatible", ECAM)
            .prop("reg", &reg(0x5000_0000, 2 << 20))
            .end()
            .begin("pcie@60000000")
            .prop("compatible", ECAM)
            .prop("reg", &reg(0x6000_0000, 1 << 20))
            .prop("linux,pci-domain", &7u32.to_be_bytes())
            .end()
            .end()
            .end()
            .finish();
        let found = Fdt::new(&blob).unwrap().find_pci_ecams().unwrap();
        // The malformed second node is skipped and takes no segment; the nodes
        // after it still yield windows.
        let got: Vec<_> = found
            .iter()
            .map(|l| (l.phys_base, l.end_bus, l.segment))
            .collect();
        assert_eq!(
            got,
            [
                (0x3000_0000, 15, 0),
                (0x5000_0000, 1, 1),
                (0x6000_0000, 0, 7)
            ]
        );
    }

    // Defect caught: a `compatible` property placed after a child node read
    // the ECAM window from that child, the last node opened, rather than from
    // the node that holds the property.
    #[test]
    fn compatible_after_a_child_node_reads_its_own_node()
    {
        let blob = Builder::new()
            .begin("")
            .begin("soc")
            .prop("#address-cells", &2u32.to_be_bytes())
            .prop("#size-cells", &2u32.to_be_bytes())
            .begin("pcie@30000000")
            .prop("reg", &reg(0x3000_0000, 16 << 20))
            .begin("child")
            .prop("reg", &reg(0x9000_0000, 1 << 20))
            .end()
            .prop("compatible", ECAM)
            .end()
            .end()
            .end()
            .finish();
        let loc = ecam(&blob).unwrap();
        assert_eq!((loc.phys_base, loc.end_bus), (0x3000_0000, 15));
    }

    /// The extra properties of one test node: `(name, data)` pairs.
    type ExtraProps<'a> = &'a [(&'a str, &'a [u8])];

    /// `/soc` holding one ECAM node per `extra` property list, in order.
    fn ecam_nodes(nodes: &[(u64, ExtraProps<'_>)]) -> Vec<u8>
    {
        let mut b = Builder::new()
            .begin("")
            .begin("soc")
            .prop("#address-cells", &2u32.to_be_bytes())
            .prop("#size-cells", &2u32.to_be_bytes());
        for &(base, extra) in nodes
        {
            b = b
                .begin("pcie")
                .prop("compatible", ECAM)
                .prop("reg", &reg(base, 1 << 20));
            for &(name, data) in extra
            {
                b = b.prop(name, data);
            }
            b = b.end();
        }
        b.end().end().finish()
    }

    fn segments(blob: &[u8]) -> Vec<(u64, u16)>
    {
        let found = Fdt::new(blob).unwrap().find_pci_ecams().unwrap();
        found.iter().map(|l| (l.phys_base, l.segment)).collect()
    }

    // Defect caught: a node holding a second `compatible` property that names
    // the ECAM host read its window again, as a second window under another
    // segment.
    #[test]
    fn ecam_node_with_two_compatible_properties_yields_one_window()
    {
        let blob = Builder::new()
            .begin("")
            .prop("#address-cells", &2u32.to_be_bytes())
            .prop("#size-cells", &2u32.to_be_bytes())
            .begin("pcie@30000000")
            .prop("compatible", ECAM)
            .prop("reg", &reg(0x3000_0000, 16 << 20))
            .prop("compatible", ECAM)
            .end()
            .end()
            .finish();
        assert_eq!(segments(&blob), vec![(0x3000_0000, 0)]);
    }

    #[test]
    fn fallback_segments_avoid_every_explicit_domain()
    {
        let zero = 0u32.to_be_bytes();
        let one = 1u32.to_be_bytes();
        // Nodes without a domain sit before and after nodes naming 0 and 1.
        let blob = ecam_nodes(&[
            (0x1000_0000, &[]),
            (0x2000_0000, &[("linux,pci-domain", &zero)]),
            (0x3000_0000, &[]),
            (0x4000_0000, &[("linux,pci-domain", &one)]),
        ]);
        assert_eq!(
            segments(&blob),
            [
                (0x1000_0000, 2),
                (0x2000_0000, 0),
                (0x3000_0000, 3),
                (0x4000_0000, 1)
            ]
        );
    }

    #[test]
    fn short_or_oversized_pci_domain_skips_only_its_node()
    {
        let short = [0u8; 2];
        let wide = 0x1_0000u32.to_be_bytes();
        let blob = ecam_nodes(&[
            (0x1000_0000, &[("linux,pci-domain", &short)]),
            (0x2000_0000, &[("linux,pci-domain", &wide)]),
            (0x3000_0000, &[]),
        ]);
        assert_eq!(segments(&blob), [(0x3000_0000, 0)]);
    }

    #[test]
    fn stray_end_node_keeps_the_windows_found_before_it()
    {
        let blob = Builder::new()
            .begin("")
            .prop("#size-cells", &2u32.to_be_bytes())
            .begin("pcie@10000000")
            .prop("compatible", ECAM)
            .prop("reg", &reg(0x1000_0000, 1 << 20))
            .end()
            .end()
            .end()
            .begin("")
            .prop("#size-cells", &2u32.to_be_bytes())
            .begin("pcie@20000000")
            .prop("compatible", ECAM)
            .prop("reg", &reg(0x2000_0000, 1 << 20))
            .end()
            .end()
            .finish();
        assert_eq!(segments(&blob), [(0x1000_0000, 0)]);
    }

    #[test]
    fn ecam_reg_covering_more_than_256_buses_caps_end_bus_and_size_at_255()
    {
        let blob = ecam_tree(ECAM, &reg(0x3000_0000, 512 << 20));
        let loc = ecam(&blob).unwrap();
        assert_eq!((loc.end_bus, loc.size), (255, 256 << 20));
    }

    #[test]
    fn ecam_reg_of_exactly_one_bus_yields_bus_zero()
    {
        let blob = ecam_tree(ECAM, &reg(0x3000_0000, 1 << 20));
        let loc = ecam(&blob).unwrap();
        assert_eq!((loc.end_bus, loc.size), (0, 1 << 20));
    }

    #[test]
    fn ecam_size_is_whole_buses_of_a_ragged_reg()
    {
        let blob = ecam_tree(ECAM, &reg(0x3000_0000, (3 << 20) + 0x800));
        let loc = ecam(&blob).unwrap();
        assert_eq!((loc.end_bus, loc.size), (2, 3 << 20));
    }

    #[test]
    fn ecam_bus_range_sets_start_and_end_bus()
    {
        let blob = ecam_tree_with(
            ECAM,
            &reg(0x3000_0000, 16 << 20),
            &[("bus-range", bus_range(4, 7).as_slice())],
        );
        let loc = ecam(&blob).unwrap();
        assert_eq!(
            (loc.phys_base, loc.size, loc.start_bus, loc.end_bus),
            (0x3000_0000, 4 << 20, 4, 7)
        );
    }

    #[test]
    fn ecam_bus_range_is_clamped_to_the_buses_reg_covers()
    {
        let blob = ecam_tree_with(
            ECAM,
            &reg(0x3000_0000, 2 << 20),
            &[("bus-range", bus_range(8, 255).as_slice())],
        );
        let loc = ecam(&blob).unwrap();
        assert_eq!((loc.start_bus, loc.end_bus, loc.size), (8, 9, 2 << 20));
    }

    #[test]
    fn ecam_bus_range_short_inverted_or_above_255_yields_no_ecam()
    {
        for range in [
            bus_range(0, 1)[..4].to_vec(),
            bus_range(7, 4),
            bus_range(256, 300),
        ]
        {
            let blob = ecam_tree_with(
                ECAM,
                &reg(0x3000_0000, 16 << 20),
                &[("bus-range", range.as_slice())],
            );
            assert!(ecam(&blob).is_none());
        }
    }

    #[test]
    fn ecam_reg_with_zero_size_yields_no_ecam()
    {
        let blob = ecam_tree(ECAM, &reg(0x3000_0000, 0));
        assert!(ecam(&blob).is_none());
    }

    #[test]
    fn ecam_reg_whose_window_overflows_yields_no_ecam()
    {
        let blob = ecam_tree(ECAM, &reg(u64::MAX - (1 << 20) + 2, 1 << 20));
        assert!(ecam(&blob).is_none());
    }

    #[test]
    fn ecam_reg_is_decoded_in_one_cell_parent_units()
    {
        let mut reg1 = 0x3000_0000u32.to_be_bytes().to_vec();
        reg1.extend_from_slice(&(16u32 << 20).to_be_bytes());
        let blob = Builder::new()
            .begin("")
            .prop("#address-cells", &1u32.to_be_bytes())
            .prop("#size-cells", &1u32.to_be_bytes())
            .begin("pcie@30000000")
            .prop("compatible", ECAM)
            .prop("reg", &reg1)
            .end()
            .end()
            .finish();
        let loc = ecam(&blob).unwrap();
        assert_eq!((loc.phys_base, loc.end_bus), (0x3000_0000, 15));
    }

    #[test]
    fn ecam_reg_defaults_to_two_address_and_one_size_cells()
    {
        let mut reg21 = 0x3000_0000u64.to_be_bytes().to_vec();
        reg21.extend_from_slice(&(16u32 << 20).to_be_bytes());
        let blob = Builder::new()
            .begin("")
            .begin("pcie@30000000")
            .prop("compatible", ECAM)
            .prop("reg", &reg21)
            .end()
            .end()
            .finish();
        assert_eq!(ecam(&blob).unwrap().end_bus, 15);
    }

    #[test]
    fn ecam_under_unsupported_cell_sizes_yields_no_ecam()
    {
        let blob = Builder::new()
            .begin("")
            .prop("#address-cells", &3u32.to_be_bytes())
            .begin("pcie@30000000")
            .prop("compatible", ECAM)
            .prop("reg", &[0u8; 24])
            .end()
            .end()
            .finish();
        assert!(ecam(&blob).is_none());
    }

    /// An ECAM node at `depth` (the root node is depth 1) under wrapper
    /// nodes, the innermost declaring `#size-cells = 2`.
    fn nested_ecam(depth: usize) -> Vec<u8>
    {
        let mut b = Builder::new();
        for _ in 1..depth
        {
            b = b.begin("n");
        }
        b = b
            .prop("#size-cells", &2u32.to_be_bytes())
            .begin("pcie@30000000")
            .prop("compatible", ECAM)
            .prop("reg", &reg(0x3000_0000, 16 << 20))
            .end();
        for _ in 1..depth
        {
            b = b.end();
        }
        b.finish()
    }

    #[test]
    fn ecam_node_at_the_depth_limit_is_found()
    {
        assert!(ecam(&nested_ecam(MAX_DEPTH)).is_some());
    }

    #[test]
    fn ecam_node_past_the_depth_limit_is_skipped()
    {
        assert!(ecam(&nested_ecam(MAX_DEPTH + 1)).is_none());
    }

    #[test]
    fn deep_subtree_before_a_shallow_ecam_node_does_not_hide_it()
    {
        let mut b = Builder::new()
            .begin("")
            .prop("#size-cells", &2u32.to_be_bytes());
        for _ in 0..=MAX_DEPTH
        {
            b = b.begin("deep");
        }
        for _ in 0..=MAX_DEPTH
        {
            b = b.end();
        }
        let blob = b
            .begin("pcie@30000000")
            .prop("compatible", ECAM)
            .prop("reg", &reg(0x3000_0000, 16 << 20))
            .end()
            .end()
            .finish();
        assert_eq!(ecam(&blob).unwrap().phys_base, 0x3000_0000);
    }

    #[test]
    fn structure_closing_more_nodes_than_it_opens_yields_no_ecam()
    {
        let blob = Builder::new()
            .end()
            .begin("")
            .prop("#size-cells", &2u32.to_be_bytes())
            .begin("pcie@30000000")
            .prop("compatible", ECAM)
            .prop("reg", &reg(0x3000_0000, 16 << 20))
            .end()
            .end()
            .finish();
        assert!(ecam(&blob).is_none());
    }

    #[test]
    fn ecam_reg_smaller_than_one_bus_yields_no_ecam()
    {
        let blob = ecam_tree(ECAM, &reg(0x3000_0000, (1 << 20) - 1));
        assert!(ecam(&blob).is_none());
    }

    #[test]
    fn ecam_reg_with_zero_base_yields_no_ecam()
    {
        let blob = ecam_tree(ECAM, &reg(0, 16 << 20));
        assert!(ecam(&blob).is_none());
    }

    #[test]
    fn ecam_reg_shorter_than_one_pair_yields_no_ecam()
    {
        let blob = ecam_tree(
            b"pci-host-ecam-generic\0",
            &reg(0x3000_0000, 16 << 20)[..12],
        );
        assert!(ecam(&blob).is_none());
    }

    #[test]
    fn ecam_compatible_matches_any_entry_of_the_list()
    {
        let blob = ecam_tree(
            b"vendor,pcie\0pci-host-ecam-generic\0",
            &reg(0x3000_0000, 16 << 20),
        );
        assert!(ecam(&blob).is_some());
    }

    #[test]
    fn tree_without_an_ecam_node_yields_no_ecam()
    {
        let blob = ecam_tree(b"pci-host-cam-generic\0", &reg(0x3000_0000, 16 << 20));
        assert!(ecam(&blob).is_none());
    }

    #[test]
    fn reg_of_a_child_node_is_not_the_ecam_reg()
    {
        let blob = Builder::new()
            .begin("")
            .begin("pcie@30000000")
            .prop("compatible", b"pci-host-ecam-generic\0")
            .begin("child")
            .prop("reg", &reg(0x3000_0000, 16 << 20))
            .end()
            .end()
            .end()
            .finish();
        assert!(ecam(&blob).is_none());
    }

    #[test]
    fn nop_tokens_are_skipped()
    {
        let blob = Builder::new()
            .begin("")
            .prop("#size-cells", &2u32.to_be_bytes())
            .token(FDT_NOP)
            .begin("pcie@30000000")
            .token(FDT_NOP)
            .prop("compatible", b"pci-host-ecam-generic\0")
            .prop("reg", &reg(0x3000_0000, 16 << 20))
            .end()
            .end()
            .finish();
        assert!(ecam(&blob).is_some());
    }

    #[test]
    fn property_running_past_the_structure_block_ends_the_walk()
    {
        let mut blob = ecam_tree(ECAM, &reg(0x3000_0000, 16 << 20));
        // The first property's length word follows the two BEGIN_NODE
        // tokens and names ("", "soc") and its FDT_PROP token.
        let len_off = 40 + 8 + 8 + 4;
        blob[len_off..len_off + 4].copy_from_slice(&0x1000u32.to_be_bytes());
        assert!(ecam(&blob).is_none());
    }

    // Defect caught: devmgr's node table read nodes 16 levels deep and the
    // bootloader's walks 32, so a supervisor-level APLIC domain between the
    // two depths with a lower base than another counted in that domain's
    // `gsi_base` for the kernel and not for devmgr, and a line devmgr gave
    // reached another source.
    #[test]
    fn a_deep_domain_is_numbered_as_the_bootloader_numbers_it()
    {
        assert_eq!(TABLE_DEPTH, boot_firmware::dtb::MAX_DEPTH);
        let aplic = |b: Builder, base: u64, sources: u32| {
            b.begin("interrupt-controller")
                .prop("compatible", b"riscv,aplic\0")
                .prop("reg", &reg(base, 0x4000))
                .prop("msi-parent", &0x21u32.to_be_bytes())
                .prop("riscv,num-sources", &sources.to_be_bytes())
                .end()
        };
        let two = 2u32.to_be_bytes();
        let mut b = Builder::new()
            .begin("")
            .prop("#address-cells", &two)
            .prop("#size-cells", &two)
            .begin("imsics")
            .prop("compatible", b"riscv,imsics\0")
            .prop("phandle", &0x21u32.to_be_bytes())
            .prop("reg", &reg(0x2800_0000, 0x1000))
            .prop(
                "interrupts-extended",
                &[0x10u32.to_be_bytes(), IRQ_S_EXT.to_be_bytes()].concat(),
            )
            .end();
        b = aplic(b, 0xd00_0000, 11);
        // The deep domain sits at depth 20 (the root is 1), under wrappers
        // that keep the root's cell sizes.
        for _ in 2..20
        {
            b = b
                .begin("n")
                .prop("#address-cells", &two)
                .prop("#size-cells", &two);
        }
        b = aplic(b, 0xc00_0000, 5);
        for _ in 2..20
        {
            b = b.end();
        }
        let blob = b.end().finish();
        let nodes = node_table(&Fdt::new(&blob).unwrap()).unwrap();
        let tree = boot_firmware::dtb::Tree::new(&blob).unwrap();
        let domains = tree.supervisor_aplics(0x21);
        let boot: Vec<(u64, u32)> = domains
            .as_slice()
            .iter()
            .map(|d| (d.base, d.gsi_base))
            .collect();
        assert_eq!(boot, [(0xc00_0000, 0), (0xd00_0000, 5)]);
        assert_eq!(aplic_bases(&nodes), boot);
    }
}

/// The proofs of the walks' steps (docs/testing.md § Bounded verification), on
/// the checks of `crate::property::dtb`: the walk's step over the block from
/// any state, the step of an ECAM node's read from any state, the reads of a
/// node's `bus-range` and `linux,pci-domain`, its window and the fallback
/// segments, and for the root buses' routes the node table's step over the
/// block from any state, the take of a property into a node, the masking of a
/// child, the read of one `interrupt-map` entry against any nodes of at most 2,
/// and the steps of an APLIC source's numbering: the kind of a node, its share
/// of a `gsi_base`, and the id of a source of its domain. What lies outside the
/// proofs is the loops that drive the steps: `Fdt::events` from one token to
/// the next, the walks of `find_pci_ecams`, `extract_ecam` and `node_table`
/// over it, `map_line`'s loop over the entries of a map, `aplic_line`'s search
/// for the IMSIC and its sum over the nodes, the loops of
/// `find_pci_root_routes` over the windows, devices and pins, and the
/// collection of the windows and the routes; the fuzz target `devmgr-firmware`,
/// the replay of the checked-in inputs and the unit tests check them. The
/// blob's header, its tokens, a `reg` and the `compatible` match are proven in
/// `firmware-tables`.
#[cfg(kani)]
mod proofs
{
    use super::{FdtEvent, NodeInfo, NodeRead, Scan, Table};
    use firmware_tables::EcamLocation;

    use crate::property::dtb as property;

    /// Every property value of at most 16 bytes reads as a `bus-range` and a
    /// `linux,pci-domain`: 16 bytes hold more than the two cells of the first.
    /// No loop.
    #[kani::proof]
    fn every_ecam_property_reads_as_its_cells()
    {
        let bytes: [u8; 16] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        property::properties_hold(&bytes[..len]);
    }

    /// Every `reg`, `bus-range` and domain make the window of the node. No
    /// loop.
    #[kani::proof]
    fn every_ecam_window_reads_as_its_node()
    {
        property::window_holds(kani::any(), kani::any(), kani::any());
    }

    /// Every list of 1 or 2 windows, each with or without a domain, takes the
    /// lowest free segments; an empty list has no window to change. A window
    /// of 2 takes segment 0 or 1, the other window holding at most one of
    /// them, so the rule reads a held segment only by whether it is 0, 1 or
    /// neither: segments 0 to 3 reach every case. The loops are the windows
    /// and the segments tried, at most one more than the windows.
    #[kani::proof]
    #[kani::unwind(4)]
    fn every_fallback_segment_is_the_lowest_free()
    {
        let window = || {
            (
                EcamLocation {
                    phys_base: kani::any(),
                    size: kani::any(),
                    segment: u16::from(kani::any::<u8>() % 4),
                    start_bus: kani::any(),
                    end_bus: kani::any(),
                },
                kani::any(),
            )
        };
        let one = [window()];
        let mut found = one;
        property::fallback_holds(&one, &mut found);
        let two = [window(), window()];
        let mut found = two;
        property::fallback_holds(&two, &mut found);
    }

    /// Every step of the walk over the block from any state, at any depth,
    /// takes `event` as the walk does.
    fn walk_step_holds(event: &FdtEvent<'_>)
    {
        let mut scan = Scan {
            depth: kani::any(),
            cells: kani::any(),
            starts: kani::any(),
        };
        property::scan_step_holds(&mut scan, event);
    }

    /// Every step of the walk takes a node opening at any offset and a node
    /// closing as the walk does. No loop.
    #[kani::proof]
    fn every_walk_step_takes_its_node()
    {
        if kani::any()
        {
            walk_step_holds(&FdtEvent::BeginNode { start: kani::any() });
        }
        else
        {
            walk_step_holds(&FdtEvent::EndNode);
        }
    }

    /// Every step of the walk takes a `#address-cells`, a `#size-cells` and
    /// any other property but `compatible`, of up to 4 bytes, as the walk
    /// does: 4 bytes hold a cell. The loops are the names' bytes and the
    /// state's 17 node starts.
    #[kani::proof]
    #[kani::unwind(18)]
    fn every_walk_step_takes_its_cells()
    {
        let bytes: [u8; 4] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let name: &[u8] = match kani::any::<u8>() % 3
        {
            0 => b"#address-cells",
            1 => b"#size-cells",
            _ => b"reg",
        };
        walk_step_holds(&FdtEvent::Prop {
            name,
            data: &bytes[..len],
            at: kani::any(),
        });
    }

    /// Every step of the walk takes a `compatible` that holds the ECAM entry
    /// as the walk does, after another entry: whether a list holds the entry
    /// is `every_compatible_list_matches_its_entries`'s. The loops are the
    /// list's bytes.
    #[kani::proof]
    #[kani::unwind(27)]
    fn every_walk_step_takes_an_ecam_compatible()
    {
        walk_step_holds(&FdtEvent::Prop {
            name: b"compatible",
            data: b"x\0pci-host-ecam-generic",
            at: kani::any(),
        });
    }

    /// Every step of the walk takes a `compatible` that does not hold the
    /// ECAM entry as the walk does. The loops are the list's bytes.
    #[kani::proof]
    #[kani::unwind(27)]
    fn every_walk_step_takes_another_compatible()
    {
        walk_step_holds(&FdtEvent::Prop {
            name: b"compatible",
            data: b"pci-host-ecam-generi\0",
            at: kani::any(),
        });
    }

    /// Every step of an ECAM node's read, from any state and in any cells,
    /// takes its event as the read does: a node opening, a node closing, a
    /// `reg`, a `bus-range` and a `linux,pci-domain` of up to 16 bytes, which
    /// hold a `reg` of two cells each, and any other property. The loops are
    /// the property names' bytes.
    #[kani::proof]
    #[kani::unwind(17)]
    fn every_ecam_node_step_takes_its_event()
    {
        let mut node = NodeRead {
            depth: kani::any(),
            reg: kani::any(),
            bus: kani::any(),
            domain: kani::any(),
        };
        let bytes: [u8; 16] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let data = &bytes[..len];
        let name: &[u8] = match kani::any::<u8>() % 4
        {
            0 => b"reg",
            1 => b"bus-range",
            2 => b"linux,pci-domain",
            _ => b"compatible",
        };
        let event = match kani::any::<u8>() % 3
        {
            0 => FdtEvent::BeginNode { start: kani::any() },
            1 => FdtEvent::EndNode,
            _ => FdtEvent::Prop {
                name,
                data,
                at: kani::any(),
            },
        };
        property::node_step_holds(&mut node, &event, (kani::any(), kani::any()));
    }

    /// A node whose every field holds any value, but for its `interrupt-map`
    /// and its mask, which no step under proof reads from a node.
    fn any_node<'a>() -> NodeInfo<'a>
    {
        NodeInfo {
            start: kani::any(),
            phandle: kani::any(),
            addr_cells: kani::any(),
            int_cells: kani::any(),
            map: None,
            mask: None,
            aplic: kani::any(),
            imsic: kani::any(),
            supervisor_ext: kani::any(),
            base: kani::any(),
            msi_parent: kani::any(),
            sources: kani::any(),
        }
    }

    /// Every step of the node table's walk over the block from any state, at
    /// any depth, takes a node opening at any offset into a table of any
    /// length, and a node closing, as the walk does. The loops are the
    /// comparison of the state's 33 open nodes and cell sizes ([`TABLE_DEPTH`] + 1).
    #[kani::proof]
    #[kani::unwind(34)]
    fn every_table_step_takes_its_node()
    {
        let mut table = Table {
            depth: kani::any(),
            open: kani::any(),
            cells: kani::any(),
        };
        if kani::any()
        {
            property::table_step_holds(
                &mut table,
                &FdtEvent::BeginNode { start: kani::any() },
                kani::any(),
            );
        }
        else
        {
            property::table_step_holds(&mut table, &FdtEvent::EndNode, kani::any());
        }
    }

    /// Every step of the node table's walk takes a `#address-cells`, a
    /// `#size-cells` and any other property, of up to 4 bytes, as the walk
    /// does: 4 bytes hold a cell. The loops are the names' bytes and the
    /// comparison of the state's 33 open nodes and cell sizes ([`TABLE_DEPTH`] + 1).
    #[kani::proof]
    #[kani::unwind(34)]
    fn every_table_step_takes_its_property()
    {
        let mut table = Table {
            depth: kani::any(),
            open: kani::any(),
            cells: kani::any(),
        };
        let bytes: [u8; 4] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let name: &[u8] = match kani::any::<u8>() % 3
        {
            0 => b"#address-cells",
            1 => b"#size-cells",
            _ => b"reg",
        };
        property::table_step_holds(
            &mut table,
            &FdtEvent::Prop {
                name,
                data: &bytes[..len],
                at: kani::any(),
            },
            kani::any(),
        );
    }

    /// Every property of a node whose value is a cell, of up to 4 bytes, is
    /// taken into any node as the node's field holds it: `phandle`,
    /// `linux,phandle`, `#address-cells`, `#interrupt-cells`, `msi-parent`,
    /// `riscv,num-sources`, `interrupt-map`, its mask, and any other. The
    /// loops are the names' bytes.
    #[kani::proof]
    #[kani::unwind(21)]
    fn every_node_property_takes_its_cell()
    {
        let mut node = any_node();
        let bytes: [u8; 4] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let name: &[u8] = match kani::any::<u8>() % 9
        {
            0 => b"phandle",
            1 => b"linux,phandle",
            2 => b"#address-cells",
            3 => b"#interrupt-cells",
            4 => b"msi-parent",
            5 => b"riscv,num-sources",
            6 => b"interrupt-map",
            7 => b"interrupt-map-mask",
            _ => b"status",
        };
        property::node_prop_holds(&mut node, (kani::any(), kani::any()), name, &bytes[..len]);
    }

    /// Every `reg` of up to 16 bytes is taken into any node, in any cell
    /// sizes of its parent, as the base of its first pair: 16 bytes hold a pair
    /// of two cells each. The loops are the names' bytes.
    #[kani::proof]
    #[kani::unwind(21)]
    fn every_node_reg_takes_its_base()
    {
        let mut node = any_node();
        let bytes: [u8; 16] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        property::node_prop_holds(&mut node, (kani::any(), kani::any()), b"reg", &bytes[..len]);
    }

    /// Every `interrupts-extended` of up to 16 bytes is taken into any node as
    /// whether it is one or more pairs of a phandle and the cause 9: 16 bytes
    /// hold two pairs. The loops are the names' bytes and the pairs.
    #[kani::proof]
    #[kani::unwind(21)]
    fn every_node_interrupts_extended_takes_its_flag()
    {
        let mut node = any_node();
        let bytes: [u8; 16] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        property::node_prop_holds(
            &mut node,
            (kani::any(), kani::any()),
            b"interrupts-extended",
            &bytes[..len],
        );
    }

    /// Every `compatible` takes into any node whether it holds `riscv,aplic`
    /// and `riscv,imsics`: whether a list holds an entry is
    /// `every_compatible_list_matches_its_entries`'s, so a list of each kind
    /// stands for its kind: neither entry, either, both, and one after
    /// another entry. Each list is its own path, so the reads of its bytes
    /// are of fixed bytes. The loops are the list's bytes.
    #[kani::proof]
    #[kani::unwind(30)]
    fn every_node_compatible_takes_its_flags()
    {
        match kani::any::<u8>() % 4
        {
            0 => compatible_takes(b"riscv,aplic"),
            1 => compatible_takes(b"riscv,imsics"),
            2 => compatible_takes(b"x\0riscv,aplic\0riscv,imsics"),
            _ => compatible_takes(b"riscv,imsic\0"),
        }
    }

    /// The `compatible` list `data` is taken into any node, in any cell
    /// sizes of its parent, as the node's flags hold it.
    fn compatible_takes(data: &'static [u8])
    {
        let mut node = any_node();
        property::node_prop_holds(&mut node, (kani::any(), kani::any()), b"compatible", data);
    }

    /// Every child of four cells is masked by an `interrupt-map-mask` that is
    /// absent, or of up to 20 bytes: 20 bytes hold the four cells and one
    /// more, which is not read. No loop.
    #[kani::proof]
    fn every_map_key_masks_its_child()
    {
        let bytes: [u8; 20] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        let mask = if kani::any()
        {
            Some(&bytes[..len])
        }
        else
        {
            None
        };
        property::map_key_holds(mask, kani::any());
    }

    /// Every `interrupt-map` entry at any offset of a map of up to 28 bytes is
    /// read against any key among at most 2 nodes of any fields: 28 bytes hold
    /// an entry of its 5 fixed cells and 2 cells of the parent's address and
    /// specifier, in any split of the parent's cell sizes, and 2 nodes hold a
    /// parent found beside another node and a `phandle` two nodes share. The
    /// loops are the search of the nodes and the comparison of the key's 4
    /// cells.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_map_entry_reads_as_its_cells()
    {
        let all = [any_node(), any_node()];
        let count: usize = kani::any();
        kani::assume(count <= all.len());
        let bytes: [u8; 28] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        property::map_entry_holds(&all[..count], &bytes[..len], kani::any(), kani::any());
    }

    /// Every node is judged an IMSIC of the supervisor external interrupt, and
    /// a supervisor-level APLIC domain of any `phandle`, by its fields alone.
    /// No loop.
    #[kani::proof]
    fn every_node_is_judged_by_its_kind()
    {
        property::kind_holds(&any_node(), kani::any());
    }

    /// Every node of any fields adds its sources to any sum of a `gsi_base`
    /// before any APLIC of any IMSIC as its kind and order say. No loop.
    #[kani::proof]
    fn every_gsi_step_takes_its_node()
    {
        let _ = property::gsi_step_holds(kani::any(), &any_node(), &any_node(), kani::any());
    }

    /// Every source of any node of any IMSIC, after any `gsi_base`, is
    /// numbered as its domain says. No loop.
    #[kani::proof]
    fn every_aplic_source_is_numbered_by_its_domain()
    {
        let _ = property::domain_line_holds(&any_node(), kani::any(), kani::any(), kani::any());
    }
}

#[cfg(test)]
mod root_route_tests
{
    use std::vec::Vec;

    use super::*;
    use crate::root_routes::tests::virt_swizzle;

    /// The DTBs QEMU's `virt` builds with `aia=aplic-imsic` that the
    /// bootloader's tests read: one socket of 4 harts, and two sockets.
    const SMP4: &[u8] =
        include_bytes!("../../../../core/boot/firmware/testdata/qemu-virt-aia-smp4.dtb");
    const NUMA2: &[u8] =
        include_bytes!("../../../../core/boot/firmware/testdata/qemu-virt-aia-numa2.dtb");

    fn routes(blob: &[u8]) -> Vec<RootRoute>
    {
        let mut r = Fdt::new(blob).unwrap().find_pci_root_routes().unwrap();
        r.sort_by_key(|r| (r.segment, r.bus, r.device, r.pin));
        r
    }

    // Defect caught: a devicetree machine's `INTx` lines taken from a fixed
    // swizzle, not its PCI host's `interrupt-map`, or its APLIC sources
    // numbered otherwise than the ids its ACPI tables give the same lines:
    // on two sockets QEMU routes them to socket 1's domain, first in tree
    // order, whose ids start at 96.
    #[test]
    fn the_qemu_virt_interrupt_map_gives_the_acpi_lines()
    {
        assert_eq!(routes(SMP4), virt_swizzle(32));
        assert_eq!(routes(NUMA2), virt_swizzle(128));
    }

    // Defect caught: devmgr numbering a devicetree's APLIC domains other
    // than the bootloader does, so a line devmgr gives reaches another
    // domain's source in the kernel.
    #[test]
    fn the_domains_are_numbered_as_the_bootloader_numbers_them()
    {
        for blob in [SMP4, NUMA2]
        {
            let nodes = node_table(&Fdt::new(blob).unwrap()).unwrap();
            let tree = boot_firmware::dtb::Tree::new(blob).unwrap();
            let boot: Vec<(u64, u32)> = tree
                .aia()
                .aplics
                .as_slice()
                .iter()
                .map(|d| (d.base, d.gsi_base))
                .collect();
            assert_ne!(boot, []);
            assert_eq!(aplic_bases(&nodes), boot);
        }
    }
}
