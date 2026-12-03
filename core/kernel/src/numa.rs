// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/numa.rs

//! NUMA topology: each CPU's node, each RAM range's node, and the distances
//! between the nodes.
//!
//! The bootloader decodes the firmware's statement of the topology into
//! `BootInfo.numa` (abi/boot-protocol, [`NumaInfo`]). Phase 4 checks the
//! block's shape as untrusted input ([`check_shape`], [`check_arrays`]),
//! copies it into kernel storage, and publishes it ([`init`]); a block that
//! fails a check is dropped with one console line and the machine taken as
//! one node, as a firmware that names no topology is. The boot continues in
//! either case. The topology is read-only from then on.
//!
//! The readers answer `SYS_SYSTEM_INFO` (`NodeCount`, `CpuNode`,
//! `NodeDistance`) and `SYS_CAP_INFO`'s `CAP_INFO_MEMORY_NODE`, which a
//! Memory cap answers from its physical range ([`range_node`]), so the node
//! survives every split, merge and retype with no per-object state; the
//! Phase 7 drain cuts RAM at every range boundary ([`next_boundary`]), so no
//! drained RAM cap spans two nodes (core/kernel/docs/initialization.md
//! § Phase 4, § Phase 7).

use core::sync::atomic::{AtomicPtr, AtomicU32, AtomicUsize, Ordering};

use boot_protocol::{
    MAX_CPUS, MAX_NUMA_NODES, MAX_NUMA_RANGES, NUMA_LOCAL_DISTANCE, NUMA_REMOTE_DISTANCE, NumaInfo,
    NumaRange,
};

#[cfg(not(test))]
use crate::mm::BuddyAllocator;
use crate::sched::PerCpuSlab;

/// The page size every range's base and size are a multiple of.
const PAGE_BYTES: u64 = 4096;

/// The CPU-node slab: per CPU, its node.
const CPU_NODES_SLAB: PerCpuSlab = PerCpuSlab::of::<u32>("NUMA_CPU_NODES");
const _: () = assert!(
    CPU_NODES_SLAB.sized_at_every_width(),
    "NUMA_CPU_NODES slab overflows"
);

/// Nodes of the published topology; 0 before [`init`] publishes one, when
/// the machine is one node 0.
static NODE_COUNT: AtomicU32 = AtomicU32::new(0);

/// The CPUs [`init`] was given, for which [`cpu_node`] answers.
static CPU_SLOTS: AtomicUsize = AtomicUsize::new(0);

/// Per CPU, its node: [`CPU_SLOTS`] entries; null without a topology.
static CPU_NODES: AtomicPtr<u32> = AtomicPtr::new(core::ptr::null_mut());

/// The ranges, ascending by base: [`RANGE_COUNT`] entries.
static RANGES: AtomicPtr<NumaRange> = AtomicPtr::new(core::ptr::null_mut());

/// Entries at [`RANGES`].
static RANGE_COUNT: AtomicUsize = AtomicUsize::new(0);

/// The distance matrix, [`NODE_COUNT`] squared bytes; null when the firmware
/// gave none.
static DISTANCES: AtomicPtr<u8> = AtomicPtr::new(core::ptr::null_mut());

// ── The checks ───────────────────────────────────────────────────────────────

/// Why a NUMA block is dropped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault
{
    /// `node_count` past [`MAX_NUMA_NODES`], or `range_count` past
    /// [`MAX_NUMA_RANGES`].
    Counts,
    /// An array's address is zero where its count needs one, misaligned, or
    /// its end wraps or lies past RAM.
    Placement,
    /// A CPU's node is at or past `node_count`.
    CpuNode,
    /// A range is empty, not page-aligned, wraps, names a node at or past
    /// `node_count`, or does not lie above the one before it.
    Range,
    /// Two ranges of one node are adjacent, which the producer joins.
    Unjoined,
    /// A node holds no CPU and no range.
    EmptyNode,
    /// A distance is not [`NUMA_LOCAL_DISTANCE`] on the diagonal, or not
    /// above it elsewhere.
    Distance,
}

impl Fault
{
    /// The words of the console line that reports the fault.
    #[must_use]
    pub const fn words(self) -> &'static str
    {
        match self
        {
            Self::Counts => "counts past their ceilings",
            Self::Placement => "array outside RAM",
            Self::CpuNode => "CPU node out of range",
            Self::Range => "range malformed or out of order",
            Self::Unjoined => "adjacent ranges of one node",
            Self::EmptyNode => "node with no CPU or range",
            Self::Distance => "distance malformed",
        }
    }
}

/// Whether `count` elements of `elem` bytes at `phys`, aligned to `align`,
/// form an array that ends at or below `ram_top`.
fn array_in_ram(phys: u64, count: u64, elem: u64, align: u64, ram_top: u64) -> bool
{
    phys != 0
        && phys.is_multiple_of(align)
        && count
            .checked_mul(elem)
            .and_then(|bytes| phys.checked_add(bytes))
            .is_some_and(|end| end <= ram_top)
}

/// Check the counts and the array placements of `info`, a block that names
/// a topology (`node_count` above 0), for `cpu_count` CPUs and RAM ending at
/// `ram_top`, before any array is read.
///
/// # Errors
/// [`Fault::Counts`] or [`Fault::Placement`].
pub fn check_shape(info: &NumaInfo, cpu_count: u32, ram_top: u64) -> Result<(), Fault>
{
    if info.node_count as usize > MAX_NUMA_NODES || info.range_count as usize > MAX_NUMA_RANGES
    {
        return Err(Fault::Counts);
    }
    let cpus = (cpu_count as usize).clamp(1, MAX_CPUS) as u64;
    let nodes = u64::from(info.node_count);
    let ranges_placed = if info.range_count == 0
    {
        info.ranges == 0
    }
    else
    {
        array_in_ram(
            info.ranges,
            u64::from(info.range_count),
            size_of::<NumaRange>() as u64,
            align_of::<NumaRange>() as u64,
            ram_top,
        )
    };
    let distances_placed = info.distances == 0
        || array_in_ram(info.distances, nodes.saturating_mul(nodes), 1, 1, ram_top);
    if !array_in_ram(info.cpu_nodes, cpus, 4, 4, ram_top) || !ranges_placed || !distances_placed
    {
        return Err(Fault::Placement);
    }
    Ok(())
}

/// Check the arrays of a block of `node_count` nodes, at most
/// [`MAX_NUMA_NODES`]: every CPU's node below `node_count`; every range
/// non-empty, page-aligned, not wrapping, on a node below `node_count`, and
/// above the one before it, never adjacent to one of its node; every node
/// holding a CPU or a range; and the distances, when given, the
/// [`NUMA_LOCAL_DISTANCE`] on the diagonal and above it elsewhere.
///
/// # Errors
/// The first [`Fault`] found.
pub fn check_arrays(
    node_count: u32,
    cpu_nodes: &[u32],
    ranges: &[NumaRange],
    distances: Option<&[u8]>,
) -> Result<(), Fault>
{
    let mut held = [false; MAX_NUMA_NODES];
    for &node in cpu_nodes
    {
        let slot = held
            .get_mut(node as usize)
            .filter(|_| node < node_count)
            .ok_or(Fault::CpuNode)?;
        *slot = true;
    }
    let mut last: Option<&NumaRange> = None;
    for range in ranges
    {
        let end = range.base.checked_add(range.size).ok_or(Fault::Range)?;
        let slot = held
            .get_mut(range.node as usize)
            .filter(|_| range.node < node_count)
            .ok_or(Fault::Range)?;
        if range.size == 0
            || !range.base.is_multiple_of(PAGE_BYTES)
            || !range.size.is_multiple_of(PAGE_BYTES)
            || end == 0
        {
            return Err(Fault::Range);
        }
        if let Some(prev) = last
        {
            // The previous range passed the wrap check above.
            let prev_end = prev.base.saturating_add(prev.size);
            if range.base < prev_end
            {
                return Err(Fault::Range);
            }
            if range.base == prev_end && range.node == prev.node
            {
                return Err(Fault::Unjoined);
            }
        }
        *slot = true;
        last = Some(range);
    }
    if held.iter().take(node_count as usize).any(|h| !h)
    {
        return Err(Fault::EmptyNode);
    }
    if let Some(matrix) = distances
    {
        let n = node_count as usize;
        for (at, &d) in matrix.iter().enumerate().take(n.saturating_mul(n))
        {
            let diagonal = at.checked_div(n) == at.checked_rem(n);
            let holds = if diagonal
            {
                d == NUMA_LOCAL_DISTANCE
            }
            else
            {
                d > NUMA_LOCAL_DISTANCE
            };
            if !holds
            {
                return Err(Fault::Distance);
            }
        }
    }
    Ok(())
}

// ── The readings over a range table ──────────────────────────────────────────

/// The index of the last range of `ranges`, ascending by base, whose base is
/// at or below `addr`.
fn range_at_or_below(ranges: &[NumaRange], addr: u64) -> Option<usize>
{
    ranges.partition_point(|r| r.base <= addr).checked_sub(1)
}

/// The node every byte of `[base, base + size)` lies in, by `ranges`
/// (ascending, none overlapping, none adjacent to one of its node): the
/// node of the one range that holds the whole span. `None` for an empty or
/// wrapping span, one outside every range, or one across a range's end.
#[must_use]
pub fn node_of(ranges: &[NumaRange], base: u64, size: u64) -> Option<u32>
{
    let end = base.checked_add(size).filter(|_| size != 0)?;
    let range = ranges.get(range_at_or_below(ranges, base)?)?;
    // A checked range does not wrap.
    (end <= range.base.saturating_add(range.size)).then_some(range.node)
}

/// The first range boundary of `ranges` (a base or an end, ascending, none
/// overlapping) above `addr`.
#[must_use]
pub fn boundary_after(ranges: &[NumaRange], addr: u64) -> Option<u64>
{
    let holding = range_at_or_below(ranges, addr).and_then(|at| ranges.get(at));
    // A checked range does not wrap.
    let end_above = holding
        .map(|r| r.base.saturating_add(r.size))
        .filter(|&end| end > addr);
    let next_base = ranges
        .get(ranges.partition_point(|r| r.base <= addr))
        .map(|r| r.base);
    end_above.or(next_base)
}

/// The distance from node `from` to node `to` of `node_count` nodes, from
/// `matrix` (row-major) or, without one, [`NUMA_LOCAL_DISTANCE`] on the
/// diagonal and [`NUMA_REMOTE_DISTANCE`] elsewhere. `None` for a node at or
/// past `node_count`.
#[must_use]
pub fn distance_in(node_count: u32, matrix: Option<&[u8]>, from: u32, to: u32) -> Option<u8>
{
    if from >= node_count || to >= node_count
    {
        return None;
    }
    match matrix
    {
        Some(m) =>
        {
            let at = (from as usize)
                .checked_mul(node_count as usize)?
                .checked_add(to as usize)?;
            // Read clamped as data: past a mispredicted refusal of `from` or
            // `to` above, the load reads the first cell, never past the matrix.
            m.get(crate::arch::nospec::mask_index(at, m.len())).copied()
        }
        None if from == to => Some(NUMA_LOCAL_DISTANCE),
        None => Some(NUMA_REMOTE_DISTANCE),
    }
}

// ── The published topology ───────────────────────────────────────────────────

/// The published range table, empty without a topology.
fn ranges() -> &'static [NumaRange]
{
    if NODE_COUNT.load(Ordering::Acquire) == 0
    {
        return &[];
    }
    let base = RANGES.load(Ordering::Relaxed);
    if base.is_null()
    {
        return &[];
    }
    // SAFETY: [`init`] published `RANGE_COUNT` ranges at `RANGES` in kernel
    // storage, before the Release store of `NODE_COUNT` that the Acquire load
    // above pairs with, and nothing writes them after.
    unsafe { core::slice::from_raw_parts(base, RANGE_COUNT.load(Ordering::Relaxed)) }
}

/// The published distance matrix, when the firmware gave one.
fn distances(node_count: u32) -> Option<&'static [u8]>
{
    let base = DISTANCES.load(Ordering::Relaxed);
    if node_count == 0 || base.is_null()
    {
        return None;
    }
    let n = node_count as usize;
    // SAFETY: as [`ranges`]: `node_count` squared bytes at `DISTANCES`, read
    // after the caller's Acquire load of `NODE_COUNT`.
    Some(unsafe { core::slice::from_raw_parts(base, n.saturating_mul(n)) })
}

/// The machine's nodes: at least 1.
#[must_use]
pub fn node_count() -> u32
{
    NODE_COUNT.load(Ordering::Acquire).max(1)
}

/// The node of logical CPU `cpu`: `None` at or past the CPU count [`init`]
/// was given, 0 without a topology.
#[must_use]
pub fn cpu_node(cpu: usize) -> Option<u32>
{
    let published = NODE_COUNT.load(Ordering::Acquire) != 0;
    let slots = CPU_SLOTS.load(Ordering::Relaxed);
    if cpu >= slots
    {
        return None;
    }
    let base = CPU_NODES.load(Ordering::Relaxed);
    if !published || base.is_null()
    {
        return Some(0);
    }
    // SAFETY: as [`ranges`]: `CPU_SLOTS` entries at `CPU_NODES`, and `cpu` is
    // below it. The index is read clamped as data, so a mispredicted refusal
    // above reads CPU 0's entry, never past the slab.
    let entry = unsafe { base.add(crate::arch::nospec::mask_index(cpu, slots)) };
    // SAFETY: `entry` is an initialised slot of the published slab.
    Some(unsafe { entry.read() })
}

/// The distance from node `from` to node `to` ([`distance_in`]).
#[must_use]
pub fn distance(from: u32, to: u32) -> Option<u8>
{
    let n = node_count();
    distance_in(n, distances(NODE_COUNT.load(Ordering::Acquire)), from, to)
}

/// The node every byte of the physical span `[base, base + size)` lies in
/// ([`node_of`]); every span lies in node 0 without a topology.
#[must_use]
pub fn range_node(base: u64, size: u64) -> Option<u32>
{
    if NODE_COUNT.load(Ordering::Acquire) == 0
    {
        return Some(0);
    }
    node_of(ranges(), base, size)
}

/// The first range boundary above `addr` ([`boundary_after`]); none without
/// a topology.
#[must_use]
pub fn next_boundary(addr: u64) -> Option<u64>
{
    boundary_after(ranges(), addr)
}

/// Check, copy and publish the NUMA block `info` for `cpu_count` CPUs and
/// RAM ending at `ram_top` (Phase 4), logging what it publishes or why it
/// drops the block. The arrays are read through the direct map from the
/// bootloader's pages, which Phase 9 reclaims.
///
/// # Safety
/// Phase 3 has completed (the direct map covers RAM up to `ram_top`), the
/// arrays `info` names are not yet reclaimed and nothing writes them, and
/// the call is the single boot thread's, once, before any reader runs on
/// another CPU.
#[cfg(not(test))]
pub unsafe fn init(info: &NumaInfo, cpu_count: u32, ram_top: u64, allocator: &mut BuddyAllocator)
{
    let cpus = (cpu_count as usize).clamp(1, MAX_CPUS);
    CPU_SLOTS.store(cpus, Ordering::Relaxed);
    if info.node_count == 0
    {
        crate::kprintln!("numa: nodes=1 ranges=0 distances=default");
        return;
    }
    if let Err(fault) = check_shape(info, cpu_count, ram_top)
    {
        crate::kprintln!(warn: "numa: topology dropped, {}", fault.words());
        return;
    }
    let virt = |phys: u64| crate::mm::paging::phys_to_virt(phys);
    let (nodes, range_count) = (info.node_count, info.range_count as usize);
    let n = nodes as usize;
    // SAFETY: caller contract and `check_shape`: each array lies in RAM below
    // `ram_top`, aligned, with the count given, and nothing writes it.
    let src_cpu_nodes =
        unsafe { core::slice::from_raw_parts(virt(info.cpu_nodes) as *const u32, cpus) };
    let src_ranges: &[NumaRange] = if range_count == 0
    {
        &[]
    }
    else
    {
        // SAFETY: as above.
        unsafe { core::slice::from_raw_parts(virt(info.ranges) as *const NumaRange, range_count) }
    };
    let src_distances = (info.distances != 0).then(|| {
        // SAFETY: as above.
        unsafe {
            core::slice::from_raw_parts(virt(info.distances) as *const u8, n.saturating_mul(n))
        }
    });
    if let Err(fault) = check_arrays(nodes, src_cpu_nodes, src_ranges, src_distances)
    {
        crate::kprintln!(warn: "numa: topology dropped, {}", fault.words());
        return;
    }
    let cpu_nodes = crate::sched::alloc_per_cpu_slab::<u32>(CPU_NODES_SLAB, cpus, allocator);
    // SAFETY: the slab holds `cpus` u32s, apart from the source.
    unsafe { core::ptr::copy_nonoverlapping(src_cpu_nodes.as_ptr(), cpu_nodes, cpus) };
    CPU_NODES.store(cpu_nodes, Ordering::Relaxed);
    if range_count != 0
    {
        let table = crate::sched::alloc_zeroed_slab::<NumaRange>(
            range_count.saturating_mul(size_of::<NumaRange>()),
            allocator,
            "NUMA_RANGES",
        );
        // SAFETY: the slab holds `range_count` ranges, apart from the source.
        unsafe { core::ptr::copy_nonoverlapping(src_ranges.as_ptr(), table, range_count) };
        RANGES.store(table, Ordering::Relaxed);
        RANGE_COUNT.store(range_count, Ordering::Relaxed);
    }
    if let Some(src) = src_distances
    {
        let matrix = crate::sched::alloc_zeroed_slab::<u8>(src.len(), allocator, "NUMA_DISTANCES");
        // SAFETY: the slab holds `src.len()` bytes, apart from the source.
        unsafe { core::ptr::copy_nonoverlapping(src.as_ptr(), matrix, src.len()) };
        DISTANCES.store(matrix, Ordering::Relaxed);
    }
    NODE_COUNT.store(nodes, Ordering::Release);
    crate::kprintln!(
        "numa: nodes={nodes} ranges={range_count} distances={}",
        if src_distances.is_some()
        {
            "firmware"
        }
        else
        {
            "default"
        }
    );
}

#[cfg(test)]
mod tests
{
    use super::{Fault, boundary_after, check_arrays, check_shape, distance_in, node_of};
    use boot_protocol::{NumaInfo, NumaRange};

    const RAM_TOP: u64 = 1 << 30;

    /// A range of `size_pages` pages at page `base_pages`, on `node`.
    fn r(base_pages: u64, size_pages: u64, node: u32) -> NumaRange
    {
        NumaRange {
            base: base_pages * 4096,
            size: size_pages * 4096,
            node,
            reserved: 0,
        }
    }

    /// Byte address of page `pages`.
    fn p(pages: u64) -> u64
    {
        pages * 4096
    }

    /// A well-placed two-node block for four CPUs.
    fn good() -> NumaInfo
    {
        NumaInfo {
            node_count: 2,
            range_count: 2,
            cpu_nodes: 0x1000,
            ranges: 0x2000,
            distances: 0x3000,
        }
    }

    fn shape(info: &NumaInfo) -> Result<(), Fault>
    {
        check_shape(info, 4, RAM_TOP)
    }

    // Defect caught: a well-placed block is refused.
    #[test]
    fn shape_accepts_good_block()
    {
        assert_eq!(shape(&good()), Ok(()));
    }

    // Defect caught: a count past its ceiling is accepted.
    #[test]
    fn shape_counts_past_ceiling()
    {
        let mut a = good();
        a.node_count = 257;
        assert_eq!(shape(&a), Err(Fault::Counts));
        let mut b = good();
        b.range_count = 1025;
        assert_eq!(shape(&b), Err(Fault::Counts));
    }

    // Defect caught: a misplaced or wrapping array passes the placement check.
    #[test]
    fn shape_placement_faults()
    {
        let cases: [fn(&mut NumaInfo); 8] = [
            |i| i.cpu_nodes = 0,
            |i| i.cpu_nodes = 0x1002,
            |i| i.cpu_nodes = RAM_TOP - 8,
            |i| i.ranges = 0,
            |i| {
                i.range_count = 0;
            },
            |i| i.ranges = 0x2004,
            |i| i.distances = RAM_TOP - 3,
            |i| i.cpu_nodes = u64::MAX - 3,
        ];
        for (at, mutate) in cases.iter().enumerate()
        {
            let mut info = good();
            mutate(&mut info);
            assert_eq!(shape(&info), Err(Fault::Placement), "case {at}");
        }
        let mut none = good();
        none.range_count = 0;
        none.ranges = 0;
        assert_eq!(shape(&none), Ok(()));
    }

    fn arrays(
        nodes: u32,
        cpus: &[u32],
        ranges: &[NumaRange],
        dist: Option<&[u8]>,
    ) -> Result<(), Fault>
    {
        check_arrays(nodes, cpus, ranges, dist)
    }

    // Defect caught: a good block is refused, or a matrix is wrongly required.
    #[test]
    fn arrays_accept_good_block()
    {
        let ranges = [r(16, 16, 0), r(64, 16, 1)];
        let m = [10u8, 21, 21, 10];
        assert_eq!(arrays(2, &[0, 1], &ranges, Some(&m)), Ok(()));
        assert_eq!(arrays(2, &[0, 1], &ranges, None), Ok(()));
    }

    // Defect caught: a CPU on a node past node_count is accepted.
    #[test]
    fn arrays_cpu_node_out_of_range()
    {
        let ranges = [r(16, 16, 0)];
        assert_eq!(arrays(1, &[0, 1], &ranges, None), Err(Fault::CpuNode));
    }

    // Defect caught: a malformed, overlapping or unsorted range is accepted.
    #[test]
    fn arrays_range_faults()
    {
        let bad: [[NumaRange; 2]; 8] = [
            [r(16, 0, 0), r(64, 16, 1)],
            [
                NumaRange {
                    base: 4097,
                    size: 4096,
                    node: 0,
                    reserved: 0,
                },
                r(64, 16, 1),
            ],
            [
                NumaRange {
                    base: 4096,
                    size: 4097,
                    node: 0,
                    reserved: 0,
                },
                r(64, 16, 1),
            ],
            [
                NumaRange {
                    base: 0xFFFF_FFFF_FFFF_F000,
                    size: 0x2000,
                    node: 0,
                    reserved: 0,
                },
                r(64, 16, 1),
            ],
            [r(16, 16, 2), r(64, 16, 1)],
            [r(16, 16, 0), r(20, 16, 1)],
            [r(32, 16, 0), r(16, 8, 1)],
            [r(16, 16, 0), r(64, 16, 5)],
        ];
        for (at, ranges) in bad.iter().enumerate()
        {
            assert_eq!(
                arrays(2, &[0, 1], ranges, None),
                Err(Fault::Range),
                "case {at}"
            );
        }
    }

    // Defect caught: adjacent same-node ranges pass, or adjacent different-node
    // ranges are refused.
    #[test]
    fn arrays_adjacency()
    {
        assert_eq!(
            arrays(1, &[0], &[r(16, 16, 0), r(32, 16, 0)], None),
            Err(Fault::Unjoined)
        );
        assert_eq!(arrays(2, &[0], &[r(16, 16, 0), r(32, 16, 1)], None), Ok(()));
    }

    // Defect caught: a node holding no CPU and no range is accepted.
    #[test]
    fn arrays_empty_node()
    {
        assert_eq!(
            arrays(2, &[0, 0], &[r(16, 16, 0)], None),
            Err(Fault::EmptyNode)
        );
    }

    // Defect caught: a malformed distance matrix is accepted.
    #[test]
    fn arrays_distance_faults()
    {
        let ranges = [r(16, 16, 0), r(64, 16, 1)];
        for m in [
            [11u8, 21, 21, 10],
            [10, 21, 21, 20],
            [10, 10, 21, 10],
            [10, 21, 5, 10],
        ]
        {
            assert_eq!(
                arrays(2, &[0, 1], &ranges, Some(&m)),
                Err(Fault::Distance),
                "{m:?}"
            );
        }
    }

    fn table() -> [NumaRange; 3]
    {
        [r(16, 16, 0), r(32, 16, 1), r(64, 16, 0)]
    }

    // Defect caught: a span wholly in a range is not given its node.
    #[test]
    fn node_of_inside_and_exact_end()
    {
        let t = table();
        assert_eq!(node_of(&t, p(20), p(4)), Some(0));
        assert_eq!(node_of(&t, p(33), 4096), Some(1));
        assert_eq!(node_of(&t, p(40), p(8)), Some(1));
        assert_eq!(node_of(&t, p(16), p(16)), Some(0));
    }

    // Defect caught: a span across a range end, in a gap, below, empty or
    // wrapping is given a node.
    #[test]
    fn node_of_refusals()
    {
        let t = table();
        assert_eq!(node_of(&t, p(40), p(16) + 1), None);
        assert_eq!(node_of(&t, p(30), p(4)), None);
        assert_eq!(node_of(&t, p(50), p(2)), None);
        assert_eq!(node_of(&t, p(4), p(2)), None);
        assert_eq!(node_of(&t, p(20), 0), None);
        assert_eq!(node_of(&t, p(20), u64::MAX), None);
        assert_eq!(node_of(&t, u64::MAX - 4095, 8192), None);
    }

    // Defect caught: the next boundary is wrong at a base, inside a range, in
    // a gap, or past the last end.
    #[test]
    fn boundary_after_cases()
    {
        let t = table();
        assert_eq!(boundary_after(&t, 0), Some(p(16)));
        assert_eq!(boundary_after(&t, p(20)), Some(p(32)));
        assert_eq!(boundary_after(&t, p(16)), Some(p(32)));
        assert_eq!(boundary_after(&t, p(32)), Some(p(48)));
        assert_eq!(boundary_after(&t, p(50)), Some(p(64)));
        assert_eq!(boundary_after(&t, p(64)), Some(p(80)));
        assert_eq!(boundary_after(&t, p(80)), None);
        assert_eq!(boundary_after(&t, u64::MAX), None);
    }

    // Defect caught: the matrix is indexed column-major, defaults are wrong, or
    // a node past node_count is answered.
    #[test]
    fn distance_in_cases()
    {
        let m = [10u8, 21, 22, 30, 10, 23, 31, 32, 10];
        assert_eq!(distance_in(3, Some(&m), 0, 1), Some(21));
        assert_eq!(distance_in(3, Some(&m), 1, 0), Some(30));
        assert_eq!(distance_in(3, Some(&m), 2, 1), Some(32));
        assert_eq!(distance_in(2, None, 1, 1), Some(10));
        assert_eq!(distance_in(2, None, 0, 1), Some(20));
        assert_eq!(distance_in(2, None, 2, 0), None);
        assert_eq!(distance_in(2, None, 0, 2), None);
        assert_eq!(distance_in(2, Some(&m), 2, 2), None);
    }

    // Defect caught: a fault's console words are empty, capitalised, end in a
    // period, or collide with another's.
    #[test]
    fn fault_words_wellformed()
    {
        let all = [
            Fault::Counts,
            Fault::Placement,
            Fault::CpuNode,
            Fault::Range,
            Fault::Unjoined,
            Fault::EmptyNode,
            Fault::Distance,
        ];
        for (i, f) in all.iter().enumerate()
        {
            let w = f.words();
            assert_ne!(w, "");
            // Lower case but for an acronym (`CPU`), as a log message starts.
            assert!(
                w.starts_with("CPU ") || w.chars().next().is_some_and(char::is_lowercase),
                "{w}"
            );
            assert!(!w.ends_with('.'), "{w}");
            for g in &all[i + 1..]
            {
                assert_ne!(w, g.words());
            }
        }
    }
}
