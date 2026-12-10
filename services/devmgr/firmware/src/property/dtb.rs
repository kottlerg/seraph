// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/property/dtb.rs

//! The checks of [`crate::dtb`]: the PCI ECAM windows of the flattened device
//! tree's
//! `pci-host-ecam-generic` nodes, read from the Devicetree Specification
//! 0.4 chapter 5 (the blob) and § 2.3 (`reg`, `#address-cells`,
//! `#size-cells`), with the rules [`PciEcams::find_pci_ecams`] documents, and
//! the `INTx` routes of their root buses, read from the `interrupt-map` of
//! § 2.4.3 and the interrupt ids of `abi/boot-protocol/README.md` § riscv64
//! Interrupt Ids, with the rules [`PciRootRoutes::find_pci_root_routes`]
//! documents. The blob's header, its tokens, a `reg` and the `compatible` match are checked in
//! `firmware-tables`; a check here calls the decoder of the format, which is
//! proven there.

extern crate alloc;

use alloc::vec::Vec;

use firmware_tables::EcamLocation;
use firmware_tables::fdt::{self as format, Fdt, FdtEvent};

use super::bytes_at;
use crate::dtb::{
    self, MapStep, NodeInfo, NodeRead, PciEcams, PciRootRoutes, Scan, ScanStep, Table, TableStep,
};
use crate::root_routes::RootRoute;

/// Check, for a blob [`Fdt::new`] accepts, the ECAM windows and the root
/// buses' routes.
pub(crate) fn dtb_holds(input: &[u8])
{
    if let Some(fdt) = Fdt::new(input)
    {
        let windows = windows_holds(&fdt);
        routes_holds(&fdt, &windows);
    }
}

/// The big-endian `u32` at `at`, when it lies wholly inside `bytes`.
fn be32(bytes: &[u8], at: usize) -> Option<u32>
{
    bytes_at(bytes, at).map(u32::from_be_bytes)
}

/// A cell value of 1 or 2 big-endian cells at `at`.
fn cells(data: &[u8], at: usize, count: usize) -> Option<u64>
{
    match count
    {
        1 => be32(data, at).map(u64::from),
        2 => bytes_at(data, at).map(u64::from_be_bytes),
        _ => None,
    }
}

/// [`dtb::bus_range`] and [`dtb::pci_domain`] read a property's `data`:
/// `bus-range` as two big-endian `u32`, `linux,pci-domain` as a big-endian
/// `u32` of at most 65535.
pub(crate) fn properties_hold(data: &[u8])
{
    let bus = || Some((be32(data, 0)?, be32(data, 4)?));
    assert_eq!(
        dtb::bus_range(data),
        bus(),
        "a bus-range judged against its cells"
    );
    let domain = || u16::try_from(be32(data, 0)?).ok();
    assert_eq!(
        dtb::pci_domain(data),
        domain(),
        "a PCI domain judged against its cell"
    );
}

/// A window's base, size, segment, first and last bus.
type Window = (u64, u64, u16, u8, u8);

/// The fields of a window, to compare.
fn fields(w: &EcamLocation) -> Window
{
    (w.phys_base, w.size, w.segment, w.start_bus, w.end_bus)
}

/// The window of a node whose `reg` pair is `reg`: from bus `first` (the
/// `bus-range`'s, else 0, at most 255) to the least of the `bus-range`'s
/// last bus, the last bus `reg`'s size covers at 1 MiB a bus from `first`,
/// and 255, at the `reg`'s base, 1 MiB a bus; none for a zero base, a size of
/// no whole bus, an inverted `bus-range`, or a window past the address
/// space. Its segment is the domain, else 0.
fn window(reg: (u64, u64), bus: Option<(u32, u32)>, domain: Option<u16>) -> Option<Window>
{
    let (base, size) = reg;
    let (first, last) = bus.unwrap_or((0, u32::MAX));
    let buses = size / (1 << 20);
    if base == 0 || buses == 0 || last < first || first > 255
    {
        return None;
    }
    let covered = u64::from(first).checked_add(buses)?.checked_sub(1)?;
    let end_bus = u64::from(last).min(covered).min(255);
    let count = end_bus.checked_sub(u64::from(first))?.checked_add(1)?;
    let bytes = count.checked_mul(1 << 20)?;
    base.checked_add(bytes)?;
    Some((
        base,
        bytes,
        domain.unwrap_or(0),
        u8::try_from(first).ok()?,
        u8::try_from(end_bus).ok()?,
    ))
}

/// [`dtb::ecam_window`] makes the [`window`] of a node.
pub(crate) fn window_holds(reg: (u64, u64), bus: Option<(u32, u32)>, domain: Option<u16>)
{
    assert_eq!(
        dtb::ecam_window(reg, bus, domain).as_ref().map(fields),
        window(reg, bus, domain),
        "an ECAM window judged against its node"
    );
}

/// [`NodeRead::step`] takes `event` as the read of an ECAM node's own
/// properties does, the node's `reg` read in `cells`: a node opening or
/// closing inside it moves the depth, the node closes when the depth falls to
/// 0, and at depth 1 the last `reg`, `bus-range` and `linux,pci-domain` are
/// kept, one that does not read ending the node without a window. Returns
/// the step's answer.
pub(crate) fn node_step_holds(
    node: &mut NodeRead,
    event: &FdtEvent<'_>,
    cells: (usize, usize),
) -> Option<bool>
{
    let mut want = *node;
    let answer = match *event
    {
        FdtEvent::BeginNode { .. } =>
        {
            want.depth = want.depth.saturating_add(1);
            Some(true)
        }
        FdtEvent::EndNode =>
        {
            want.depth = want.depth.saturating_sub(1);
            Some(want.depth > 0)
        }
        FdtEvent::Prop { name, data, .. } if want.depth == 1 =>
        {
            properties_hold(data);
            let mut read = || -> Option<()> {
                match name
                {
                    b"reg" =>
                    {
                        let base = self::cells(data, 0, cells.0)?;
                        want.reg =
                            Some((base, self::cells(data, cells.0.checked_mul(4)?, cells.1)?));
                    }
                    b"bus-range" => want.bus = Some((be32(data, 0)?, be32(data, 4)?)),
                    b"linux,pci-domain" => want.domain = Some(u16::try_from(be32(data, 0)?).ok()?),
                    _ =>
                    {}
                }
                Some(())
            };
            read().map(|()| true)
        }
        FdtEvent::Prop { .. } => Some(true),
    };
    assert_eq!(
        node.step(event, cells.0, cells.1),
        answer,
        "an ECAM node's step judged against its event"
    );
    assert_eq!(*node, want, "an ECAM node's read judged against its event");
    answer
}

/// The window of the node whose `FDT_BEGIN_NODE` is at `start`, its `reg`
/// read in `cells`, and whether the node names its domain: the last `reg`,
/// `bus-range` and `linux,pci-domain` the node itself holds, before its
/// `FDT_END_NODE` or the block's end. A node without a `reg`, or with one
/// of those three that does not read, has none.
fn node_window(
    fdt: &Fdt<'_>,
    start: usize,
    end: usize,
    cells: (usize, usize),
) -> Option<(Window, bool)>
{
    let (_, mut off) = format::next_event(fdt, start, end)?;
    let mut node = NodeRead::new();
    assert_eq!(
        (node.depth, node.reg, node.bus, node.domain),
        (1, None, None, None),
        "an ECAM node's read starts empty"
    );
    while let Some((event, next)) = format::next_event(fdt, off, end)
    {
        off = next;
        if !node_step_holds(&mut node, &event, cells)?
        {
            break;
        }
    }
    let reg = node.reg?;
    window_holds(reg, node.bus, node.domain);
    Some((window(reg, node.bus, node.domain)?, node.domain.is_some()))
}

/// Whether `data`, a list of NUL-separated entries, holds the non-empty
/// `entry`: it lies at the list's start or after a NUL, and ends at the
/// list's end or before a NUL.
fn holds_entry(data: &[u8], entry: &[u8]) -> bool
{
    (0..=data.len()).any(|at| {
        let after = at.saturating_add(entry.len());
        (at == 0 || byte_is_nul(data, at.wrapping_sub(1)))
            && data.get(at..after) == Some(entry)
            && (after == data.len() || byte_is_nul(data, after))
    })
}

/// Whether the byte of `data` at `at` is a NUL.
fn byte_is_nul(data: &[u8], at: usize) -> bool
{
    data.get(at) == Some(&0)
}

/// [`Scan::step`] takes `event` as the walk of the structure block does:
/// a node opening deepens the walk and gives the node, when it is at most 16
/// deep, its start and, under 16 deep, its children's default cells (2 and
/// 1); a node closing at depth 0 stops the walk, else it rises; a property
/// of an open node sets that node's `#address-cells` or `#size-cells`
/// (under 16 deep; a value shorter than 4 bytes reads as 0), and a
/// `compatible` that holds `pci-host-ecam-generic` asks, the first time
/// in a node at most 16 deep, for the window of the node at its start and
/// in its parent's cells. Returns the step's answer.
pub(crate) fn scan_step_holds(scan: &mut Scan, event: &FdtEvent<'_>) -> ScanStep
{
    let mut want = *scan;
    let depth = want.depth;
    let mut answer = ScanStep::Next;
    match *event
    {
        FdtEvent::BeginNode { start } =>
        {
            let d = depth.saturating_add(1);
            want.depth = d;
            if d < 16
                && let Some(cells) = want.cells.get_mut(d)
            {
                *cells = (2, 1);
            }
            if d <= 16
                && let Some(slot) = want.starts.get_mut(d)
            {
                *slot = Some(start);
            }
        }
        FdtEvent::EndNode =>
        {
            if depth == 0
            {
                answer = ScanStep::Stop;
            }
            else
            {
                want.depth = depth.saturating_sub(1);
            }
        }
        FdtEvent::Prop { name, data, .. } if depth > 0 =>
        {
            let value = usize::try_from(be32(data, 0).unwrap_or(0)).unwrap_or(usize::MAX);
            let parent = want.cells.get(depth.saturating_sub(1)).copied();
            let own = want.cells.get_mut(depth).filter(|_| depth < 16);
            match (name, own)
            {
                (b"#address-cells", Some(own)) => own.0 = value,
                (b"#size-cells", Some(own)) => own.1 = value,
                (b"compatible", _)
                    if depth <= 16 && holds_entry(data, b"pci-host-ecam-generic") =>
                {
                    if let (Some(start), Some(cells)) =
                        (want.starts.get_mut(depth).and_then(Option::take), parent)
                    {
                        answer = ScanStep::Ecam { start, cells };
                    }
                }
                _ =>
                {}
            }
        }
        FdtEvent::Prop { .. } =>
        {}
    }
    assert_eq!(
        scan.step(event),
        answer,
        "a walk's step judged against its event"
    );
    assert_eq!(*scan, want, "a walk's state judged against its event");
    answer
}

/// [`PciEcams::find_pci_ecams`] finds, in block order, the window of every node
/// at most 16 levels deep (the root node is level 1) whose `compatible`
/// list holds `pci-host-ecam-generic`, read once, at the first such
/// `compatible` of the node, its `reg` read in its parent's
/// `#address-cells` and `#size-cells` (2 and 1 where the parent sets
/// none; a value shorter than 4 bytes reads as 0); the walk ends at the
/// block's end or where it closes more nodes than it opened. Each window
/// without a domain then takes, in order, the lowest segment that no window
/// with a domain and no earlier window holds. Each step of the walk is
/// judged by [`scan_step_holds`] on the way. Returns the windows, each with
/// the start of its node.
fn windows_holds(fdt: &Fdt<'_>) -> Vec<(EcamLocation, usize)>
{
    let end = fdt.struct_end();
    // Each open node's start, the cells its children read `reg` in, and
    // whether its window has been read.
    let mut open: Vec<(usize, (usize, usize), bool)> = Vec::new();
    let mut scan = Scan::new();
    assert_eq!(
        (scan.depth, scan.cells, scan.starts),
        (0, [(2, 1); 16], [None; 17]),
        "a walk starts with no node open"
    );
    let mut found = Vec::new();
    let mut starts = Vec::new();
    let mut off = fdt.struct_off();
    while let Some((event, next)) = format::next_event(fdt, off, end)
    {
        off = next;
        scan_step_holds(&mut scan, &event);
        match event
        {
            FdtEvent::BeginNode { start } => open.push((start, (2, 1), false)),
            FdtEvent::EndNode =>
            {
                if open.pop().is_none()
                {
                    break;
                }
            }
            FdtEvent::Prop { name, data, .. } =>
            {
                let value = || usize::try_from(be32(data, 0).unwrap_or(0)).unwrap_or(usize::MAX);
                let depth = open.len();
                let parent = depth
                    .checked_sub(2)
                    .and_then(|p| open.get(p))
                    .map_or((2, 1), |n| n.1);
                match (name, open.last_mut())
                {
                    (b"#address-cells", Some(node)) => node.1.0 = value(),
                    (b"#size-cells", Some(node)) => node.1.1 = value(),
                    (b"compatible", Some(node))
                        if depth <= 16
                            && !node.2
                            && holds_entry(data, b"pci-host-ecam-generic") =>
                    {
                        node.2 = true;
                        if let Some(w) = node_window(fdt, node.0, end, parent)
                        {
                            found.push(w);
                            starts.push(node.0);
                        }
                    }
                    _ =>
                    {}
                }
            }
        }
    }
    let decoded: Vec<(EcamLocation, bool)> = found
        .iter()
        .map(
            |&((phys_base, size, segment, start_bus, end_bus), explicit)| {
                let window = EcamLocation {
                    phys_base,
                    size,
                    segment,
                    start_bus,
                    end_bus,
                };
                (window, explicit)
            },
        )
        .collect();
    let mut assigned = decoded.clone();
    fallback_holds(&decoded, &mut assigned);
    let mut held: Vec<u16> = found.iter().filter(|w| w.1).map(|w| w.0.2).collect();
    for w in &mut found
    {
        if !w.1
        {
            w.0.2 = (0..=u16::MAX).find(|s| !held.contains(s)).unwrap_or(0);
            held.push(w.0.2);
        }
    }
    let windows = fdt.find_pci_ecams().unwrap_or_default();
    let got: Vec<_> = windows.iter().map(fields).collect();
    let want: Vec<_> = found.iter().map(|w| w.0).collect();
    assert_eq!(
        got, want,
        "a device tree's ECAM windows judged against its nodes"
    );
    windows.into_iter().zip(starts).collect()
}

/// [`dtb::assign_fallback_segments`], run on `found`, a copy of `before`,
/// gives each window without a domain (flag clear), in order, the lowest
/// segment that no window with a domain and no earlier window holds, else 0,
/// and changes nothing else.
///
/// # Panics
///
/// When `found` and `before` differ in length: a defect of the caller.
pub(crate) fn fallback_holds(before: &[(EcamLocation, bool)], found: &mut [(EcamLocation, bool)])
{
    found.copy_from_slice(before);
    dtb::assign_fallback_segments(found);
    for (i, (&(window, explicit), &(was, was_explicit))) in found.iter().zip(before).enumerate()
    {
        let held = |segment: u16| {
            before.iter().any(|(w, e)| *e && w.segment == segment)
                || found.iter().take(i).any(|(w, _)| w.segment == segment)
        };
        let want = if was_explicit
        {
            was.segment
        }
        else
        {
            (0..=u16::MAX).find(|&s| !held(s)).unwrap_or(0)
        };
        assert_eq!(
            window.segment, want,
            "a fallback segment judged against the others"
        );
        assert_eq!(
            (
                window.phys_base,
                window.size,
                window.start_bus,
                window.end_bus,
                explicit
            ),
            (
                was.phys_base,
                was.size,
                was.start_bus,
                was.end_bus,
                was_explicit
            ),
            "a window changed by its segment"
        );
    }
}

// ── Routes ──────────────────────────────────────────────────────────────────

/// Deepest level (the root node is level 1) at which the table reads a node:
/// the depth the bootloader's devicetree walks read, by the decoder's
/// documentation.
const TABLE_DEPTH: usize = 32;

/// [`Table::step`] takes `event`, the table holding `len` nodes, as the walk of
/// the structure block does: a node opening gives the node, when it is at most
/// 32 deep, its index `len` and, for its children, the default cells (2 and
/// 1); a node closing at depth 0 stops the walk, else it rises; a property of
/// an open node at most 32 deep is given to that node with the cells of its
/// parent, a `#address-cells` or `#size-cells` first setting its children's
/// (a value shorter than 4 bytes reads as 0); a property of a deeper node, or
/// before the root opens, is not taken. Returns the step's answer.
pub(crate) fn table_step_holds(table: &mut Table, event: &FdtEvent<'_>, len: usize) -> TableStep
{
    let mut want = *table;
    let depth = want.depth;
    let mut answer = TableStep::Next;
    match *event
    {
        FdtEvent::BeginNode { start } =>
        {
            let d = depth.saturating_add(1);
            want.depth = d;
            if d <= TABLE_DEPTH
                && let (Some(open), Some(cells)) = (want.open.get_mut(d), want.cells.get_mut(d))
            {
                *open = len;
                *cells = (2, 1);
                answer = TableStep::Open { start };
            }
        }
        FdtEvent::EndNode =>
        {
            if depth == 0
            {
                answer = TableStep::Stop;
            }
            else
            {
                want.depth = depth.saturating_sub(1);
            }
        }
        FdtEvent::Prop { name, data, .. } if depth > 0 && depth <= TABLE_DEPTH =>
        {
            let value = usize::try_from(be32(data, 0).unwrap_or(0)).unwrap_or(usize::MAX);
            let node = want.open.get(depth).copied();
            let parent_cells = want.cells.get(depth.saturating_sub(1)).copied();
            if let Some(own) = want.cells.get_mut(depth)
            {
                match name
                {
                    b"#address-cells" => own.0 = value,
                    b"#size-cells" => own.1 = value,
                    _ =>
                    {}
                }
            }
            if let (Some(node), Some(parent_cells)) = (node, parent_cells)
            {
                answer = TableStep::Prop { node, parent_cells };
            }
        }
        FdtEvent::Prop { .. } =>
        {}
    }
    assert_eq!(
        table.step(event, len),
        answer,
        "a table's step judged against its event"
    );
    // Compared slot by slot: a comparison of the whole arrays is a `memcmp`
    // over their bytes, a loop a proof would unwind once per byte.
    assert!(
        table.depth == want.depth
            && table.open.iter().zip(&want.open).all(|(a, b)| a == b)
            && table
                .cells
                .iter()
                .zip(&want.cells)
                .all(|(a, b)| a.0 == b.0 && a.1 == b.1),
        "a table's state judged against its event"
    );
    answer
}

/// [`dtb::node_prop`] takes the property `name` = `data` into `node`, whose own
/// `reg` is in `parent_cells`, as the node's fields hold it: a `phandle`,
/// `linux,phandle`, `msi-parent` and `riscv,num-sources` its first cell (0 when
/// shorter), a `#address-cells` and `#interrupt-cells` its first cell (none when
/// shorter), an `interrupt-map` and its mask their bytes, a `compatible` whether
/// it holds `riscv,aplic` and `riscv,imsics`, a `reg` the base of its first pair
/// (none when it does not read), and an `interrupts-extended` whether it is
/// one or more pairs of a phandle and the cause 9 and nothing else; any
/// other property changes nothing.
pub(crate) fn node_prop_holds<'a>(
    node: &mut NodeInfo<'a>,
    parent_cells: (usize, usize),
    name: &[u8],
    data: &'a [u8],
)
{
    let mut want = *node;
    let cell = be32(data, 0);
    match name
    {
        b"phandle" | b"linux,phandle" => want.phandle = cell.unwrap_or(0),
        b"#address-cells" => want.addr_cells = cell,
        b"#interrupt-cells" => want.int_cells = cell,
        b"interrupt-map" => want.map = Some(data),
        b"interrupt-map-mask" => want.mask = Some(data),
        b"msi-parent" => want.msi_parent = cell.unwrap_or(0),
        b"riscv,num-sources" => want.sources = cell.unwrap_or(0),
        b"compatible" =>
        {
            want.aplic = holds_entry(data, b"riscv,aplic");
            want.imsic = holds_entry(data, b"riscv,imsics");
        }
        b"reg" => want.base = reg_base(data, parent_cells),
        b"interrupts-extended" =>
        {
            want.supervisor_ext = !data.is_empty()
                && data.len() % 8 == 0
                && (0..data.len() / 8).all(|i| {
                    i.checked_mul(8)
                        .and_then(|at| at.checked_add(4))
                        .and_then(|at| be32(data, at))
                        == Some(9)
                });
        }
        _ =>
        {}
    }
    dtb::node_prop(node, parent_cells, name, data);
    assert_eq!(*node, want, "a node's property judged against its value");
}

/// The base of the first pair of a `reg` of `data` in `cells`: none unless the
/// address and size are each 1 or 2 cells and `data` holds both.
fn reg_base(data: &[u8], cells: (usize, usize)) -> Option<u64>
{
    let base = self::cells(data, 0, cells.0)?;
    self::cells(data, cells.0.checked_mul(4)?, cells.1)?;
    Some(base)
}

/// The nodes of the table the property reads: every node at most 32 levels
/// deep, in tree order, from the steps [`table_step_holds`] and
/// [`node_prop_holds`] judge, ending where the structure block closes more
/// nodes than it opened. Judges [`dtb::node_table`] against them.
fn read_nodes<'a>(fdt: &Fdt<'a>) -> Vec<NodeInfo<'a>>
{
    let end = fdt.struct_end();
    let mut table = Table::new();
    assert_eq!(
        (table.depth, table.open, table.cells),
        (0, [0; TABLE_DEPTH + 1], [(2, 1); TABLE_DEPTH + 1]),
        "a table starts with no node open"
    );
    let mut nodes: Vec<NodeInfo<'a>> = Vec::new();
    let mut off = fdt.struct_off();
    while let Some((event, next)) = format::next_event(fdt, off, end)
    {
        off = next;
        match table_step_holds(&mut table, &event, nodes.len())
        {
            TableStep::Next =>
            {}
            TableStep::Stop => break,
            TableStep::Open { start } => nodes.push(NodeInfo {
                start,
                ..NodeInfo::default()
            }),
            TableStep::Prop { node, parent_cells } =>
            {
                if let (Some(node), FdtEvent::Prop { name, data, .. }) =
                    (nodes.get_mut(node), event)
                {
                    node_prop_holds(node, parent_cells, name, data);
                }
            }
        }
    }
    assert_eq!(
        dtb::node_table(fdt).unwrap_or_default(),
        nodes,
        "a device tree's nodes judged against its events"
    );
    nodes
}

/// [`dtb::map_key`] masks `child` (the four cells of a child unit address
/// and specifier) with the four cells of the `interrupt-map-mask` `mask`
/// (every bit when there is none); none for a mask of fewer than 16 bytes.
/// Returns the key.
pub(crate) fn map_key_holds(mask: Option<&[u8]>, child: [u32; 4]) -> Option<[u32; 4]>
{
    let read = || {
        let Some(mask) = mask
        else
        {
            return Some(child);
        };
        let [a, b, c, d] = child;
        Some([
            a & be32(mask, 0)?,
            b & be32(mask, 4)?,
            c & be32(mask, 8)?,
            d & be32(mask, 12)?,
        ])
    };
    let expected = read();
    assert_eq!(
        dtb::map_key(mask, child),
        expected,
        "a map's key judged against its mask"
    );
    expected
}

/// The interrupt id of `source` of the APLIC node `aplic` among `nodes`: none
/// unless `aplic` is a supervisor-level domain (an APLIC with a `reg` whose
/// `msi-parent` is the `phandle` of the first IMSIC node of the supervisor
/// external interrupt, which has one) and `source` is in
/// `1..=riscv,num-sources`; else the source plus the sources of the
/// supervisor-level domains before it, by `reg` base and then tree order.
fn read_aplic_line(nodes: &[NodeInfo<'_>], aplic: &NodeInfo<'_>, source: u32) -> Option<u32>
{
    let imsic = nodes.iter().find(|n| n.imsic && n.supervisor_ext)?;
    if imsic.phandle == 0
    {
        return None;
    }
    let supervisor =
        |n: &NodeInfo<'_>| n.aplic && n.base.is_some() && n.msi_parent == imsic.phandle;
    if !supervisor(aplic) || source < 1 || source > aplic.sources
    {
        return None;
    }
    let before = nodes
        .iter()
        .filter(|n| supervisor(n) && (n.base, n.start) < (aplic.base, aplic.start))
        .try_fold(0u64, |sum, n| sum.checked_add(u64::from(n.sources)))?;
    u32::try_from(before.checked_add(u64::from(source))?).ok()
}

/// Whether `n` is a supervisor-level APLIC domain of the IMSIC whose `phandle`
/// is `imsic`, 0 being none: an APLIC with a `reg` whose `msi-parent` is
/// `imsic`.
fn domain(n: &NodeInfo<'_>, imsic: u32) -> bool
{
    imsic != 0 && n.aplic && n.base.is_some() && n.msi_parent == imsic
}

/// [`dtb::supervisor_imsic`] takes a node whose `compatible` holds
/// `riscv,imsics` and whose `interrupts-extended` is the supervisor external
/// interrupt's; [`dtb::supervisor_domain`] takes, for a `phandle` `imsic`
/// other than 0, a node whose `compatible` holds `riscv,aplic`, that has a
/// `reg`, and whose `msi-parent` is `imsic`.
pub(crate) fn kind_holds(n: &NodeInfo<'_>, imsic: u32)
{
    assert_eq!(
        dtb::supervisor_imsic(n),
        n.imsic && n.supervisor_ext,
        "an IMSIC judged against its node"
    );
    assert_eq!(
        dtb::supervisor_domain(n, imsic),
        domain(n, imsic),
        "an APLIC domain judged against its node"
    );
}

/// [`dtb::gsi_step`] adds to `sum` the sources of `n` when it is a
/// supervisor-level domain of `imsic` before `aplic` (by `reg` base, then
/// tree order), none when the sum passes 32 bits. Returns the sum.
pub(crate) fn gsi_step_holds(
    sum: u32,
    n: &NodeInfo<'_>,
    aplic: &NodeInfo<'_>,
    imsic: u32,
) -> Option<u32>
{
    kind_holds(n, imsic);
    let before = n.base < aplic.base || (n.base == aplic.base && n.start < aplic.start);
    let expected = if domain(n, imsic) && before
    {
        u32::try_from(u64::from(sum).checked_add(u64::from(n.sources))?).ok()
    }
    else
    {
        Some(sum)
    };
    assert_eq!(
        dtb::gsi_step(sum, n, aplic, imsic),
        expected,
        "a domain's share of a gsi_base judged against its node"
    );
    expected
}

/// [`dtb::domain_line`] gives `gsi_base + source` when `aplic` is a
/// supervisor-level domain of `imsic` and `source` is in
/// `1..=riscv,num-sources`, none otherwise or when the sum passes 32 bits.
/// Returns the id.
pub(crate) fn domain_line_holds(
    aplic: &NodeInfo<'_>,
    imsic: u32,
    gsi_base: u32,
    source: u32,
) -> Option<u32>
{
    kind_holds(aplic, imsic);
    let expected = if domain(aplic, imsic) && source >= 1 && source <= aplic.sources
    {
        u32::try_from(u64::from(gsi_base).checked_add(u64::from(source))?).ok()
    }
    else
    {
        None
    };
    assert_eq!(
        dtb::domain_line(aplic, imsic, gsi_base, source),
        expected,
        "an APLIC source's id judged against its domain"
    );
    expected
}

/// [`dtb::aplic_line`] numbers `source` of `aplic` among `nodes` as
/// [`read_aplic_line`] does, each of its steps judged on the way:
/// [`kind_holds`] for the IMSIC's search, [`gsi_step_holds`] for each node of
/// the sum and [`domain_line_holds`] for the id. Returns the id.
pub(crate) fn aplic_line_holds(
    nodes: &[NodeInfo<'_>],
    aplic: &NodeInfo<'_>,
    source: u32,
) -> Option<u32>
{
    let expected = read_aplic_line(nodes, aplic, source);
    let mut imsic = None;
    for n in nodes
    {
        kind_holds(n, 0);
        if imsic.is_none() && dtb::supervisor_imsic(n)
        {
            imsic = Some(n.phandle);
        }
    }
    let stepped = imsic.and_then(|imsic| {
        let mut gsi_base = 0u32;
        for n in nodes
        {
            gsi_base = gsi_step_holds(gsi_base, n, aplic, imsic)?;
        }
        domain_line_holds(aplic, imsic, gsi_base, source)
    });
    assert_eq!(
        stepped, expected,
        "an APLIC source's steps judged against its domains"
    );
    assert_eq!(
        dtb::aplic_line(nodes, aplic, source),
        expected,
        "an APLIC source's id judged against its domains"
    );
    expected
}

/// [`dtb::map_entry`] reads the `interrupt-map` entry at `at` of `map` against
/// `key`: the child's four cells, the parent's `phandle`, then the
/// parent's address cells (its `#address-cells`, 0 when absent) and
/// specifier (its `#interrupt-cells`). It stops at an entry that runs past
/// the map before its `phandle`, whose parent no node of `nodes` is (a
/// `phandle` of 0 is none), whose parent has no `#interrupt-cells`, or
/// that runs past the map; at one whose child cells are not `key` it goes
/// on to the next entry; at one that are, it gives the index of the first
/// node with the parent's `phandle` and the first cell of the specifier,
/// when it has one. Returns the step.
pub(crate) fn map_entry_holds(
    nodes: &[NodeInfo<'_>],
    map: &[u8],
    at: usize,
    key: [u32; 4],
) -> MapStep
{
    let read = || {
        let fixed = at.checked_add(20).filter(|&f| f <= map.len())?;
        let phandle = be32(map, fixed.checked_sub(4)?)?;
        if phandle == 0
        {
            return None;
        }
        let mut parent = None;
        for (i, n) in nodes.iter().enumerate()
        {
            if parent.is_none() && n.phandle == phandle
            {
                parent = Some((i, n));
            }
        }
        let (index, parent) = parent?;
        let pac = usize::try_from(parent.addr_cells.unwrap_or(0)).ok()?;
        let pic = usize::try_from(parent.int_cells?).ok()?;
        let specifier = fixed.checked_add(pac.checked_mul(4)?)?;
        let next = specifier.checked_add(pic.checked_mul(4)?)?;
        if next > map.len()
        {
            return None;
        }
        let matches = key.iter().enumerate().all(|(i, k)| {
            i.checked_mul(4)
                .and_then(|o| at.checked_add(o))
                .and_then(|o| be32(map, o))
                == Some(*k)
        });
        if !matches
        {
            return Some(MapStep::Next(next));
        }
        let source = if pic >= 1
        {
            Some(be32(map, specifier)?)
        }
        else
        {
            None
        };
        Some(MapStep::Matched {
            parent: index,
            source,
        })
    };
    let expected = read().unwrap_or(MapStep::Stop);
    assert_eq!(
        dtb::map_entry(nodes, map, at, key),
        expected,
        "a map's entry judged against its cells"
    );
    expected
}

/// The line of the interrupt-map entry of `map` that `child` matches under
/// `mask`: the first entry [`map_entry_holds`] matches, read from the
/// map's start, ending at an entry that stops the read, its line the one
/// [`aplic_line_holds`] gives its parent and source; none for a short mask.
fn route_line(
    nodes: &[NodeInfo<'_>],
    map: &[u8],
    mask: Option<&[u8]>,
    child: [u32; 4],
) -> Option<u32>
{
    let key = map_key_holds(mask, child)?;
    let mut at = 0usize;
    while at < map.len()
    {
        match map_entry_holds(nodes, map, at, key)
        {
            MapStep::Next(next) => at = next,
            MapStep::Matched { parent, source } =>
            {
                return aplic_line_holds(nodes, nodes.get(parent)?, source?);
            }
            MapStep::Stop => return None,
        }
    }
    None
}

/// [`PciRootRoutes::find_pci_root_routes`] gives, for each of `windows` in order
/// (each with the start of its node), when its node has an `interrupt-map` and
/// its `#address-cells` is 3 and `#interrupt-cells` 1 (each taken when absent),
/// for each device number 0..=31 and pin 1..=4, the line [`route_line`] finds
/// for the child of that bus (the window's first), device and pin: the bus and
/// device in the first cell (bus in bits 23:16, device in bits 15:11), zero
/// in the second and third, and the pin in the fourth.
fn routes_holds(fdt: &Fdt<'_>, windows: &[(EcamLocation, usize)])
{
    let nodes = read_nodes(fdt);
    let mut want = Vec::new();
    for &(window, start) in windows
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
                    (u32::from(window.start_bus) << 16) | (u32::from(device) << 11),
                    0,
                    0,
                    u32::from(pin),
                ];
                if let Some(line) = route_line(&nodes, map, host.mask, child)
                {
                    want.push(RootRoute {
                        segment: window.segment,
                        bus: window.start_bus,
                        device,
                        pin,
                        line,
                    });
                }
            }
        }
    }
    assert_eq!(
        fdt.find_pci_root_routes().unwrap_or_default(),
        want,
        "a device tree's routes judged against its interrupt-map"
    );
}
