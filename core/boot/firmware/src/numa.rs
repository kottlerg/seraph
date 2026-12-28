// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/boot/firmware/src/numa.rs

//! The machine's NUMA topology: the ACPI SRAT's affinity structures and the
//! SLIT's distances, read here (ACPI 6.5 § 5.2.16 and § 5.2.17, with the
//! RINTC Affinity Structure of ACPI 6.6), the device tree's `numa-node-id`
//! and `distance-map`, read by [`crate::dtb`], and the build of the boot
//! protocol's [`NumaInfo`](boot_protocol::NumaInfo) arrays from either
//! ([`build`]).
//!
//! A source hands the build each CPU's firmware domain, [`NO_DOMAIN`] for a
//! CPU it gives none, and each RAM range with its domain in
//! [`NumaRange::node`]. The build sorts the ranges, refuses overlapping ones
//! and joins adjacent ones of one domain ([`place_range`]), cuts each to
//! whole pages ([`page_ranges`]), numbers the distinct domains the CPUs and
//! the kept ranges name densely in ascending order ([`Domains`]), puts a CPU
//! of no domain on node 0, and fills the distance matrix when the source gives
//! a well-formed distance for every pair of nodes ([`distance_holds`]).

use boot_protocol::{MAX_NUMA_NODES, NUMA_LOCAL_DISTANCE, NumaRange};
use firmware_tables::acpi::{SDT_HDR_LEN, madt_structure, sdt_length, sdt_signature};
use firmware_tables::bytes::{read_u8, read_u32, read_u64};

use crate::acpi::{madt_cpu_id, madt_entries, madt_len, madt_type};

/// The domain of a CPU its source gives none, in [`build`]'s input. A
/// source's own domain of this value is taken as none too.
pub const NO_DOMAIN: u32 = u32::MAX;

/// SRAT structure types the bootloader reads.
pub mod srat_type
{
    /// Processor Local APIC/SAPIC Affinity (x86-64), 16 bytes.
    pub const LAPIC: u8 = 0;
    /// Memory Affinity, 40 bytes.
    pub const MEMORY: u8 = 1;
    /// Processor Local x2APIC Affinity (x86-64), 24 bytes.
    pub const X2APIC: u8 = 2;
    /// RINTC Affinity (RISC-V), 20 bytes.
    pub const RINTC: u8 = 7;
}

/// Lengths of the SRAT structures the bootloader reads.
pub mod srat_len
{
    /// A Processor Local APIC/SAPIC Affinity structure.
    pub const LAPIC: usize = 16;
    /// A Memory Affinity structure.
    pub const MEMORY: usize = 40;
    /// A Processor Local x2APIC Affinity structure.
    pub const X2APIC: usize = 24;
    /// A RINTC Affinity structure.
    pub const RINTC: usize = 20;
}

/// First SRAT structure: after the header, a reserved `u32` and a reserved
/// `u64`.
pub const SRAT_ENTRIES_OFF: usize = SDT_HDR_LEN + 12;

/// The SLIT's `Number of System Localities` (`u64`), after the header.
pub const SLIT_OFF_LOCALITIES: usize = SDT_HDR_LEN;

/// First SLIT matrix entry: after the locality count.
pub const SLIT_ENTRIES_OFF: usize = SDT_HDR_LEN + 8;

/// One enabled affinity structure of the SRAT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Affinity
{
    /// An x86-64 CPU, by its APIC ID (a Local APIC structure's 8 bits, a
    /// Local x2APIC structure's 32).
    Apic
    {
        /// The CPU's APIC ID.
        id: u32,
        /// Its proximity domain.
        domain: u32,
    },
    /// A RISC-V hart, by the ACPI processor UID its MADT RINTC carries.
    Rintc
    {
        /// The hart's ACPI processor UID.
        uid: u32,
        /// Its proximity domain.
        domain: u32,
    },
    /// A range of memory, of a non-zero size, that does not wrap.
    Memory
    {
        /// Physical base.
        base: u64,
        /// Bytes.
        size: u64,
        /// Its proximity domain.
        domain: u32,
    },
}

/// The affinity the SRAT structure `entry` of type `kind` states, when it
/// is one the bootloader reads, at least its length, with `flags` bit 0
/// (enabled) set:
/// - Local APIC (0): +2 domain bits 7:0, +3 APIC ID, +4 flags (`u32`), +9
///   domain bits 31:8 (3 bytes).
/// - Memory (1): +2 domain (`u32`), +8 base (`u64`), +16 length (`u64`), +28
///   flags (`u32`); `None` for a zero length or a range that wraps.
/// - Local x2APIC (2): +4 domain (`u32`), +8 x2APIC ID (`u32`), +12 flags.
/// - RINTC (7): +4 domain (`u32`), +8 ACPI processor UID (`u32`), +12 flags.
#[must_use]
pub fn srat_affinity(kind: u8, entry: &[u8]) -> Option<Affinity>
{
    let enabled = |flags_at: usize| read_u32(entry, flags_at) & 1 != 0;
    match kind
    {
        srat_type::LAPIC if entry.len() >= srat_len::LAPIC && enabled(4) =>
        {
            let high =
                u32::from_le_bytes([read_u8(entry, 9), read_u8(entry, 10), read_u8(entry, 11), 0]);
            Some(Affinity::Apic {
                id: u32::from(read_u8(entry, 3)),
                domain: (high << 8) | u32::from(read_u8(entry, 2)),
            })
        }
        srat_type::MEMORY if entry.len() >= srat_len::MEMORY && enabled(28) =>
        {
            let (base, size) = (read_u64(entry, 8), read_u64(entry, 16));
            (size != 0 && base.checked_add(size).is_some()).then(|| Affinity::Memory {
                base,
                size,
                domain: read_u32(entry, 2),
            })
        }
        srat_type::X2APIC if entry.len() >= srat_len::X2APIC && enabled(12) =>
        {
            Some(Affinity::Apic {
                id: read_u32(entry, 8),
                domain: read_u32(entry, 4),
            })
        }
        srat_type::RINTC if entry.len() >= srat_len::RINTC && enabled(12) =>
        {
            Some(Affinity::Rintc {
                uid: read_u32(entry, 8),
                domain: read_u32(entry, 4),
            })
        }
        _ => None,
    }
}

/// The end of the SRAT's structures: the table's reported length bounded by
/// the slice. `None` when the signature is not `SRAT` or the length does not
/// reach the first structure.
#[must_use]
pub fn srat_end(srat: &[u8]) -> Option<usize>
{
    if sdt_signature(srat) != *b"SRAT"
    {
        return None;
    }
    let end = (sdt_length(srat)? as usize).min(srat.len());
    (end >= SRAT_ENTRIES_OFF).then_some(end)
}

/// The structures of the SRAT `srat` as `(type, structure)`, in table
/// order, ending where a structure's header is cut short, its length is
/// under 2, or it runs past the table: the SRAT's structures carry the MADT's
/// type-and-length header, so the walk's step is
/// `firmware_tables::acpi::madt_structure`. Empty for a table that is not an
/// SRAT ([`srat_end`]).
pub fn srat_entries(srat: &[u8]) -> impl Iterator<Item = (u8, &[u8])> + '_
{
    let end = srat_end(srat).unwrap_or(0);
    let mut off = SRAT_ENTRIES_OFF;
    core::iter::from_fn(move || {
        let (kind, len) = madt_structure(srat, off, end)?;
        let entry = srat.get(off..off.checked_add(len)?)?;
        off = off.saturating_add(len);
        Some((kind, entry))
    })
}

/// The enabled affinities of the SRAT `srat` ([`srat_affinity`]), in table
/// order.
pub fn srat_affinities(srat: &[u8]) -> impl Iterator<Item = Affinity> + '_
{
    srat_entries(srat).filter_map(|(kind, entry)| srat_affinity(kind, entry))
}

/// The ACPI processor UID and the hart ID (its low 32 bits, as
/// [`madt_cpu_id`] gives it) of the MADT structure `entry` of type `kind`,
/// when it is an enabled RINTC through its UID: +16 ACPI processor UID
/// (`u32`).
#[must_use]
pub fn rintc_uid(kind: u8, entry: &[u8]) -> Option<(u32, u32)>
{
    let hart = madt_cpu_id(kind, entry).filter(|_| kind == madt_type::RINTC)?;
    (entry.len() >= madt_len::RINTC_ID).then(|| (read_u32(entry, 16), hart))
}

/// The hart ID of the first enabled RINTC of the MADT `madt` whose ACPI
/// processor UID is `uid` ([`rintc_uid`]).
#[must_use]
pub fn madt_rintc_hart(madt: &[u8], uid: u32) -> Option<u32>
{
    madt_entries(madt).find_map(|(kind, entry)| {
        rintc_uid(kind, entry).and_then(|(u, hart)| (u == uid).then_some(hart))
    })
}

/// Write the domain of the CPU whose ID is `id` into its slot of `out`,
/// which runs parallel to `cpu_ids`, when `cpu_ids` lists it.
pub fn record_cpu_domain(cpu_ids: &[u32], out: &mut [u32], id: u32, domain: u32)
{
    if let Some(slot) = cpu_ids
        .iter()
        .position(|&listed| listed == id)
        .and_then(|at| out.get_mut(at))
    {
        *slot = domain;
    }
}

/// Fill `out`, parallel to `cpu_ids`, with each CPU's domain from the SRAT
/// `srat`: an APIC affinity names its CPU's ID, an RINTC affinity the UID
/// the MADT `madt` gives its hart ([`madt_rintc_hart`]). A CPU no enabled
/// affinity names keeps [`NO_DOMAIN`]; one named twice takes the later.
pub fn srat_cpu_domains(srat: &[u8], madt: &[u8], cpu_ids: &[u32], out: &mut [u32])
{
    out.fill(NO_DOMAIN);
    for affinity in srat_affinities(srat)
    {
        let (id, domain) = match affinity
        {
            Affinity::Apic { id, domain } => (Some(id), domain),
            Affinity::Rintc { uid, domain } => (madt_rintc_hart(madt, uid), domain),
            Affinity::Memory { .. } => continue,
        };
        if let Some(id) = id
        {
            record_cpu_domain(cpu_ids, out, id, domain);
        }
    }
}

/// The enabled memory affinities of the SRAT `srat`.
#[must_use]
pub fn srat_range_count(srat: &[u8]) -> usize
{
    srat_affinities(srat)
        .filter(|a| matches!(a, Affinity::Memory { .. }))
        .count()
}

/// Write the enabled memory affinities of the SRAT `srat` into `out`, in
/// table order, each with its domain in `node`. Returns how many it wrote,
/// or `None` when they outnumber `out`.
pub fn srat_ranges(srat: &[u8], out: &mut [NumaRange]) -> Option<usize>
{
    let mut count = 0usize;
    for affinity in srat_affinities(srat)
    {
        if let Affinity::Memory { base, size, domain } = affinity
        {
            *out.get_mut(count)? = NumaRange {
                base,
                size,
                node: domain,
                reserved: 0,
            };
            // `count` indexed a slot of `out`.
            count = count.saturating_add(1);
        }
    }
    Some(count)
}

/// The SLIT `slit`'s distance from domain `from` to domain `to`, the
/// byte at `from * localities + to` of its matrix. `None` when the table is
/// not a SLIT, either domain is at or past its locality count, or the entry
/// lies past the table's reported length or the slice.
#[must_use]
pub fn slit_distance(slit: &[u8], from: u32, to: u32) -> Option<u8>
{
    if sdt_signature(slit) != *b"SLIT"
    {
        return None;
    }
    let end = (sdt_length(slit)? as usize).min(slit.len());
    if end < SLIT_ENTRIES_OFF
    {
        return None;
    }
    let localities = read_u64(slit, SLIT_OFF_LOCALITIES);
    let (from, to) = (u64::from(from), u64::from(to));
    if from >= localities || to >= localities
    {
        return None;
    }
    let at = from
        .checked_mul(localities)?
        .checked_add(to)?
        .checked_add(SLIT_ENTRIES_OFF as u64)?;
    let at = usize::try_from(at).ok()?;
    (at < end).then(|| read_u8(slit, at))
}

// ── The build ────────────────────────────────────────────────────────────────

/// The distinct domains of a topology, at most `N`, in ascending order: a
/// domain's index is its node.
#[derive(Clone, Copy, Debug)]
pub struct Domains<const N: usize = MAX_NUMA_NODES>
{
    ids: [u32; N],
    len: usize,
}

impl<const N: usize> Domains<N>
{
    /// No domain.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            ids: [0; N],
            len: 0,
        }
    }

    /// The domains, ascending.
    #[must_use]
    pub fn held(&self) -> &[u32]
    {
        self.ids.get(..self.len).unwrap_or_default()
    }

    /// Add `domain`, keeping the order. `false` when the set is full and
    /// does not hold it already.
    pub fn add(&mut self, domain: u32) -> bool
    {
        let Err(at) = self.held().binary_search(&domain)
        else
        {
            return true;
        };
        if self.len >= N
        {
            return false;
        }
        // Shift the slots from `at` up by one, from the top down; `len` is
        // below `N`, so slot `len` exists.
        let mut to = self.len;
        while to > at
        {
            let from = to.saturating_sub(1);
            let moved = self.ids.get(from).copied();
            if let (Some(id), Some(slot)) = (moved, self.ids.get_mut(to))
            {
                *slot = id;
            }
            to = from;
        }
        if let Some(slot) = self.ids.get_mut(at)
        {
            *slot = domain;
        }
        self.len = self.len.saturating_add(1);
        true
    }

    /// The node of `domain`, its index, when the set holds it.
    #[must_use]
    pub fn node(&self, domain: u32) -> Option<u32>
    {
        let at = self.held().binary_search(&domain).ok()?;
        u32::try_from(at).ok()
    }

    /// The number of domains.
    #[must_use]
    pub fn len(&self) -> usize
    {
        self.len
    }

    /// Whether the set holds no domain.
    #[must_use]
    pub fn is_empty(&self) -> bool
    {
        self.len == 0
    }
}

impl<const N: usize> Default for Domains<N>
{
    fn default() -> Self
    {
        Self::new()
    }
}

/// Why [`build`] hands the kernel no topology.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal
{
    /// The source names no domain for any CPU or range.
    NoDomain,
    /// The source names more domains than [`MAX_NUMA_NODES`].
    TooManyNodes,
    /// Two of the source's ranges overlap.
    OverlappingRanges,
}

/// What [`build`] wrote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Built
{
    /// The nodes, `1..=MAX_NUMA_NODES`.
    pub node_count: u32,
    /// The ranges kept at the front of the build's range array.
    pub range_count: usize,
    /// Whether the matrix holds the source's distances.
    pub distances: bool,
}

/// Place the range `next`, on node `node`, after the `kept` ranges at the
/// front of `ranges`, which ascend by base: join it to the
/// last when it starts where that one ends on the same node, else write it
/// at index `kept`. Returns the ranges kept after it.
///
/// # Errors
/// [`Refusal::OverlappingRanges`] when `next` starts before the last kept
/// range ends, or ends past the address space.
pub fn place_range(
    ranges: &mut [NumaRange],
    kept: usize,
    next: NumaRange,
    node: u32,
) -> Result<usize, Refusal>
{
    next.base
        .checked_add(next.size)
        .ok_or(Refusal::OverlappingRanges)?;
    if let Some(last) = kept.checked_sub(1).and_then(|at| ranges.get_mut(at))
    {
        // A kept range does not wrap: it is a placed range, or two joined
        // ones that end where the second does.
        let last_end = last.base.saturating_add(last.size);
        if next.base < last_end
        {
            return Err(Refusal::OverlappingRanges);
        }
        if next.base == last_end && last.node == node
        {
            last.size = last.size.saturating_add(next.size);
            return Ok(kept);
        }
    }
    if let Some(slot) = ranges.get_mut(kept)
    {
        *slot = NumaRange {
            base: next.base,
            size: next.size,
            node,
            reserved: 0,
        };
    }
    Ok(kept.saturating_add(1))
}

/// The page the boot protocol's ranges are whole multiples of.
const PAGE_BYTES: u64 = 0x1000;

/// The mask that rounds an address down to its page.
const PAGE_MASK: u64 = !0xfff;

/// Cut each of the `kept` ranges at the front of `ranges` inward to whole
/// pages, drop each that holds no whole page, and keep the rest at the front
/// in order. Returns how many are kept. A page that two ranges share, or that
/// a range covers only in part, is on no node.
pub fn page_ranges(ranges: &mut [NumaRange], kept: usize) -> usize
{
    let mut out = 0usize;
    for at in 0..kept
    {
        let Some(&r) = ranges.get(at)
        else
        {
            break;
        };
        let Some(base) = r.base.checked_next_multiple_of(PAGE_BYTES)
        else
        {
            continue;
        };
        let end = r.base.saturating_add(r.size) & PAGE_MASK;
        if base >= end
        {
            continue;
        }
        // `out` is at most `at`, whose range is read above.
        if let Some(slot) = ranges.get_mut(out)
        {
            *slot = NumaRange {
                base,
                size: end.saturating_sub(base),
                node: r.node,
                reserved: 0,
            };
        }
        out = out.saturating_add(1);
    }
    out
}

/// Whether `distance` is a well-formed distance between nodes `a` and `b`:
/// [`NUMA_LOCAL_DISTANCE`] from a node to itself, above it between two.
#[must_use]
pub fn distance_holds(a: u32, b: u32, distance: u8) -> bool
{
    if a == b
    {
        distance == NUMA_LOCAL_DISTANCE
    }
    else
    {
        distance > NUMA_LOCAL_DISTANCE
    }
}

/// Fill `matrix` with the distance `distance` gives each pair of the
/// domains of `domains`, row-major by node. `false`, the matrix's contents
/// then unspecified, when `matrix` is shorter than the node count squared,
/// or `distance` gives no distance or one [`distance_holds`] refuses for a
/// pair.
pub fn fill_distances<const N: usize>(
    domains: &Domains<N>,
    distance: impl Fn(u32, u32) -> Option<u8>,
    matrix: &mut [u8],
) -> bool
{
    let held = domains.held();
    let mut cells = matrix.iter_mut();
    for (a, &from) in (0u32..).zip(held)
    {
        for (b, &to) in (0u32..).zip(held)
        {
            match (distance(from, to), cells.next())
            {
                (Some(d), Some(cell)) if distance_holds(a, b, d) => *cell = d,
                _ => return false,
            }
        }
    }
    true
}

/// Build the NUMA arrays in place from a source's readings: `cpu_domains`,
/// each CPU's domain or [`NO_DOMAIN`], becomes each CPU's node (node 0 for
/// [`NO_DOMAIN`]); `ranges`, each with its domain in `node`, becomes the
/// ranges by node id, ascending by base, adjacent ones of one node joined,
/// each cut inward to whole pages ([`page_ranges`]), at its front; and
/// `matrix` takes the distances `distance` gives between domains
/// ([`fill_distances`]). A range of domain [`NO_DOMAIN`] is on no node and
/// left out. The nodes are the domains the CPUs and the kept ranges name, so
/// a domain named only by ranges that hold no whole page is none.
///
/// # Errors
/// [`Refusal`]: no domain, more than [`MAX_NUMA_NODES`], or overlapping
/// ranges. The arrays' contents are then unspecified.
pub fn build(
    cpu_domains: &mut [u32],
    ranges: &mut [NumaRange],
    distance: impl Fn(u32, u32) -> Option<u8>,
    matrix: &mut [u8],
) -> Result<Built, Refusal>
{
    // The ranges are placed, joined and cut by domain, which names a node
    // one to one, and numbered once the domains left are known: a domain
    // whose ranges hold no whole page and no CPU names is no node.
    ranges.sort_unstable_by_key(|r| r.base);
    let mut kept = 0usize;
    for at in 0..ranges.len()
    {
        let Some(&next) = ranges.get(at)
        else
        {
            break;
        };
        if next.node != NO_DOMAIN
        {
            kept = place_range(ranges, kept, next, next.node)?;
        }
    }
    let kept = page_ranges(ranges, kept);
    let mut domains = Domains::<MAX_NUMA_NODES>::new();
    let named = cpu_domains
        .iter()
        .copied()
        .chain(ranges.iter().take(kept).map(|r| r.node))
        .filter(|&d| d != NO_DOMAIN);
    for domain in named
    {
        if !domains.add(domain)
        {
            return Err(Refusal::TooManyNodes);
        }
    }
    if domains.is_empty()
    {
        return Err(Refusal::NoDomain);
    }
    // Every kept range's domain was added above.
    for range in ranges.iter_mut().take(kept)
    {
        range.node = domains.node(range.node).unwrap_or(0);
    }
    for domain in cpu_domains.iter_mut()
    {
        *domain = domains
            .node(*domain)
            .filter(|_| *domain != NO_DOMAIN)
            .unwrap_or(0);
    }
    let distances = fill_distances(&domains, distance, matrix);
    Ok(Built {
        node_count: u32::try_from(domains.len()).unwrap_or(u32::MAX),
        range_count: kept,
        distances,
    })
}

#[cfg(test)]
mod tests
{
    use firmware_tables::acpi::SDT_OFF_LENGTH;

    use super::*;

    // Defect caught: a build that takes a node more than the protocol holds,
    // or refuses the number it holds.
    #[test]
    fn a_domain_past_the_most_nodes_is_refused_wherever_the_domains_start()
    {
        let none = |_: u32, _: u32| -> Option<u8> { None };
        for base in 0..=u32::from(u8::MAX)
        {
            let mut cpus = [0u32; MAX_NUMA_NODES + 1];
            for (cpu, domain) in cpus.iter_mut().zip(base..)
            {
                *cpu = domain;
            }
            let (exact, _) = cpus.split_at_mut(MAX_NUMA_NODES);
            assert_eq!(
                build(exact, &mut [], none, &mut []),
                Ok(Built {
                    node_count: u32::try_from(MAX_NUMA_NODES).unwrap(),
                    range_count: 0,
                    distances: false,
                })
            );
            assert!(
                exact
                    .iter()
                    .copied()
                    .eq(0..u32::try_from(MAX_NUMA_NODES).unwrap())
            );

            for (cpu, domain) in cpus.iter_mut().zip(base..)
            {
                *cpu = domain;
            }
            assert_eq!(
                build(&mut cpus, &mut [], none, &mut []),
                Err(Refusal::TooManyNodes)
            );
        }
    }

    /// A synthetic SDT: `signature`, the length field over `body`, then `body` after the
    /// 36-byte header.
    fn sdt(signature: [u8; 4], body: &[u8]) -> Vec<u8>
    {
        let mut t = vec![0u8; SDT_HDR_LEN];
        t[..4].copy_from_slice(&signature);
        t.extend_from_slice(body);
        let len = u32::try_from(t.len()).unwrap();
        t[SDT_OFF_LENGTH_TEST..SDT_OFF_LENGTH_TEST + 4].copy_from_slice(&len.to_le_bytes());
        t
    }

    /// The SDT length field's offset.
    const SDT_OFF_LENGTH_TEST: usize = SDT_OFF_LENGTH;

    /// A SRAT holding `entries` after its reserved fields.
    fn srat(entries: &[Vec<u8>]) -> Vec<u8>
    {
        let mut body = vec![0u8; 12];
        for e in entries
        {
            body.extend_from_slice(e);
        }
        sdt(*b"SRAT", &body)
    }

    /// A Local APIC affinity of `domain` for `id`, with `flags`.
    fn lapic(domain: u32, id: u8, flags: u32) -> Vec<u8>
    {
        let mut e = vec![0u8; srat_len::LAPIC];
        e[0] = srat_type::LAPIC;
        e[1] = 16;
        e[2] = domain.to_le_bytes()[0];
        e[3] = id;
        e[4..8].copy_from_slice(&flags.to_le_bytes());
        e[9..12].copy_from_slice(&domain.to_le_bytes()[1..4]);
        e
    }

    /// A Memory affinity.
    fn memory(domain: u32, base: u64, size: u64, flags: u32) -> Vec<u8>
    {
        let mut e = vec![0u8; srat_len::MEMORY];
        e[0] = srat_type::MEMORY;
        e[1] = 40;
        e[2..6].copy_from_slice(&domain.to_le_bytes());
        e[8..16].copy_from_slice(&base.to_le_bytes());
        e[16..24].copy_from_slice(&size.to_le_bytes());
        e[28..32].copy_from_slice(&flags.to_le_bytes());
        e
    }

    /// An x2APIC (`X2APIC`, 24 bytes) or RINTC (20 bytes) affinity: domain +4, id +8, flags +12.
    fn wide(kind: u8, len: usize, domain: u32, id: u32, flags: u32) -> Vec<u8>
    {
        let mut e = vec![0u8; len];
        e[0] = kind;
        e[1] = u8::try_from(len).unwrap();
        e[4..8].copy_from_slice(&domain.to_le_bytes());
        e[8..12].copy_from_slice(&id.to_le_bytes());
        e[12..16].copy_from_slice(&flags.to_le_bytes());
        e
    }

    /// A MADT holding `entries`.
    fn madt(entries: &[Vec<u8>]) -> Vec<u8>
    {
        let mut body = vec![0u8; 8];
        for e in entries
        {
            body.extend_from_slice(e);
        }
        sdt(*b"APIC", &body)
    }

    /// A MADT RINTC of `hart`, `uid` and `flags`.
    fn rintc(hart: u64, uid: u32, flags: u32) -> Vec<u8>
    {
        let mut e = vec![0u8; 20];
        e[0] = madt_type::RINTC;
        e[1] = 20;
        e[4..8].copy_from_slice(&flags.to_le_bytes());
        e[8..16].copy_from_slice(&hart.to_le_bytes());
        e[16..20].copy_from_slice(&uid.to_le_bytes());
        e
    }

    /// A SLIT of `n` localities with the row-major `matrix`.
    fn slit(n: u64, matrix: &[u8]) -> Vec<u8>
    {
        let mut body = n.to_le_bytes().to_vec();
        body.extend_from_slice(matrix);
        sdt(*b"SLIT", &body)
    }

    /// A range of `base`, `size` and domain `node`.
    fn range(base: u64, size: u64, node: u32) -> NumaRange
    {
        NumaRange {
            base,
            size,
            node,
            reserved: 0,
        }
    }

    #[test]
    fn a_lapic_affinity_combines_its_domain_bytes()
    {
        assert_eq!(
            srat_affinity(srat_type::LAPIC, &lapic(0x1234, 5, 1)),
            Some(Affinity::Apic {
                id: 5,
                domain: 0x1234
            })
        );
        assert_eq!(srat_affinity(srat_type::LAPIC, &lapic(0x1234, 5, 0)), None);
        assert_eq!(
            srat_affinity(srat_type::LAPIC, &lapic(0x1234, 5, 1)[..15]),
            None
        );
    }

    #[test]
    fn a_memory_affinity_decodes_only_when_enabled_and_sound()
    {
        assert_eq!(
            srat_affinity(srat_type::MEMORY, &memory(3, 0x1000, 0x2000, 1)),
            Some(Affinity::Memory {
                base: 0x1000,
                size: 0x2000,
                domain: 3
            })
        );
        assert_eq!(
            srat_affinity(srat_type::MEMORY, &memory(3, 0x1000, 0, 1)),
            None
        );
        assert_eq!(
            srat_affinity(srat_type::MEMORY, &memory(3, u64::MAX, 2, 1)),
            None
        );
        assert_eq!(
            srat_affinity(srat_type::MEMORY, &memory(3, 0x1000, 0x2000, 0)),
            None
        );
    }

    #[test]
    fn x2apic_and_rintc_affinities_decode()
    {
        assert_eq!(
            srat_affinity(srat_type::X2APIC, &wide(2, 24, 9, 0x100, 1)),
            Some(Affinity::Apic {
                id: 0x100,
                domain: 9
            })
        );
        assert_eq!(
            srat_affinity(srat_type::RINTC, &wide(7, 20, 4, 6, 1)),
            Some(Affinity::Rintc { uid: 6, domain: 4 })
        );
        assert_eq!(srat_affinity(srat_type::RINTC, &wide(7, 20, 4, 6, 0)), None);
        assert_eq!(
            srat_affinity(srat_type::X2APIC, &wide(2, 24, 9, 1, 1)[..20]),
            None
        );
    }

    #[test]
    fn the_srat_walk_checks_the_signature_and_ends_at_a_bad_length()
    {
        let mut bad = srat(&[lapic(0, 0, 1)]);
        bad[..4].copy_from_slice(b"XXXX");
        assert_eq!(srat_entries(&bad).count(), 0);
        assert_eq!(srat_affinities(&bad).count(), 0);

        let good = srat(&[lapic(1, 1, 1), memory(2, 0, 0x1000, 1), lapic(3, 3, 1)]);
        let kinds: Vec<u8> = srat_entries(&good).map(|(k, _)| k).collect();
        assert_eq!(kinds, [0, 1, 0]);
        assert_eq!(srat_affinities(&good).count(), 3);

        let mut short = lapic(1, 1, 1);
        short[1] = 1;
        let t = srat(&[lapic(0, 0, 1), short, lapic(2, 2, 1)]);
        assert_eq!(srat_entries(&t).count(), 1);

        let mut long = lapic(1, 1, 1);
        long[1] = 200;
        let t = srat(&[lapic(0, 0, 1), long, lapic(2, 2, 1)]);
        assert_eq!(srat_entries(&t).count(), 1);
    }

    #[test]
    fn a_rintc_uid_maps_to_its_enabled_hart()
    {
        let m = madt(&[rintc(0x10, 1, 1), rintc(0x20, 2, 0), rintc(0x30, 3, 1)]);
        assert_eq!(madt_rintc_hart(&m, 1), Some(0x10));
        assert_eq!(madt_rintc_hart(&m, 2), None);
        assert_eq!(madt_rintc_hart(&m, 3), Some(0x30));
        assert_eq!(madt_rintc_hart(&m, 9), None);
        assert_eq!(
            rintc_uid(madt_type::RINTC, &rintc(0x10, 1, 1)),
            Some((1, 0x10))
        );
        assert_eq!(rintc_uid(madt_type::LAPIC, &rintc(0x10, 1, 1)), None);
    }

    #[test]
    fn cpu_domains_come_from_apic_and_rintc_affinities()
    {
        let t = srat(&[
            lapic(1, 4, 1),
            wide(7, 20, 2, 11, 1),
            lapic(5, 99, 1),
            lapic(6, 8, 1),
            lapic(7, 8, 1),
        ]);
        let m = madt(&[rintc(0x40, 11, 1)]);
        let mut out = [0u32; 4];
        srat_cpu_domains(&t, &m, &[4, 0x40, 6, 8], &mut out);
        assert_eq!(out, [1, 2, NO_DOMAIN, 7]);
    }

    #[test]
    fn range_count_and_ranges_take_enabled_memory_only()
    {
        let t = srat(&[
            memory(1, 0x1000, 0x1000, 1),
            lapic(0, 0, 1),
            memory(2, 0x3000, 0x1000, 0),
            memory(3, 0x5000, 0x1000, 1),
        ]);
        assert_eq!(srat_range_count(&t), 2);
        let mut out = [range(0, 0, 0); 3];
        assert_eq!(srat_ranges(&t, &mut out), Some(2));
        assert_eq!(out[0], range(0x1000, 0x1000, 1));
        assert_eq!(out[1], range(0x5000, 0x1000, 3));
        let mut small = [range(0, 0, 0); 1];
        assert_eq!(srat_ranges(&t, &mut small), None);
    }

    #[test]
    fn slit_distance_reads_the_row_major_matrix()
    {
        let t = slit(2, &[10, 20, 21, 10]);
        assert_eq!(slit_distance(&t, 0, 0), Some(10));
        assert_eq!(slit_distance(&t, 0, 1), Some(20));
        assert_eq!(slit_distance(&t, 1, 0), Some(21));
        assert_eq!(slit_distance(&t, 1, 1), Some(10));
        assert_eq!(slit_distance(&t, 2, 0), None);
        assert_eq!(slit_distance(&t, 0, 2), None);
        let mut wrong = t.clone();
        wrong[..4].copy_from_slice(b"XXXX");
        assert_eq!(slit_distance(&wrong, 0, 0), None);
        let cut = slit(2, &[10, 20, 21]);
        assert_eq!(slit_distance(&cut, 1, 0), Some(21));
        assert_eq!(slit_distance(&cut, 1, 1), None);
    }

    #[test]
    fn domains_stay_ascending_distinct_and_bounded()
    {
        let mut d = Domains::<4>::new();
        assert!(d.is_empty());
        for domain in [7, 3, 9, 3, 5]
        {
            assert!(d.add(domain));
        }
        assert_eq!(d.held(), [3, 5, 7, 9]);
        assert_eq!(d.len(), 4);
        assert!(!d.add(4));
        assert!(d.add(7));
        assert_eq!(d.held(), [3, 5, 7, 9]);
        assert_eq!(d.node(3), Some(0));
        assert_eq!(d.node(9), Some(3));
        assert_eq!(d.node(4), None);
    }

    #[test]
    fn place_range_joins_only_adjacent_ranges_of_one_node()
    {
        let mut r = [range(0, 0, 0); 4];
        let kept = place_range(&mut r, 0, range(0x1000, 0x1000, 9), 0).unwrap();
        assert_eq!(kept, 1);
        let kept = place_range(&mut r, kept, range(0x2000, 0x1000, 9), 0).unwrap();
        assert_eq!(kept, 1);
        assert_eq!(r[0], range(0x1000, 0x2000, 0));
        let kept = place_range(&mut r, kept, range(0x3000, 0x1000, 9), 1).unwrap();
        assert_eq!(kept, 2);
        assert_eq!(r[1], range(0x3000, 0x1000, 1));
        assert_eq!(
            place_range(&mut r, kept, range(0x3800, 0x1000, 9), 1),
            Err(Refusal::OverlappingRanges)
        );
        assert_eq!(
            place_range(&mut r, kept, range(u64::MAX, 2, 9), 1),
            Err(Refusal::OverlappingRanges)
        );
    }

    #[test]
    fn a_distance_holds_only_when_well_formed()
    {
        assert!(distance_holds(0, 0, 10));
        assert!(!distance_holds(0, 0, 11));
        assert!(!distance_holds(0, 0, 9));
        assert!(!distance_holds(0, 1, 10));
        assert!(!distance_holds(0, 1, 5));
        assert!(distance_holds(0, 1, 11));
    }

    #[test]
    fn fill_distances_fills_row_major_or_refuses()
    {
        let mut d = Domains::<4>::new();
        d.add(4);
        d.add(2);
        let good = |a: u32, b: u32| {
            Some(
                if a == b
                {
                    10
                }
                else
                {
                    20 + u8::try_from(a).unwrap()
                },
            )
        };
        let mut m = [0u8; 4];
        assert!(fill_distances(&d, good, &mut m));
        assert_eq!(m, [10, 22, 24, 10]);
        let mut short = [0u8; 3];
        assert!(!fill_distances(&d, good, &mut short));
        let mut m = [0u8; 4];
        assert!(!fill_distances(
            &d,
            |a, b| (a != 4 || b != 2).then_some(if a == b { 10 } else { 20 }),
            &mut m
        ));
        assert!(!fill_distances(&d, |_, _| Some(11), &mut m));
    }

    #[test]
    fn build_numbers_domains_and_places_ranges()
    {
        let mut cpus = [7, NO_DOMAIN, 3];
        let mut ranges = [
            range(0x3000, 0x1000, 3),
            range(0x1000, 0x1000, 7),
            range(0x2000, 0x1000, 7),
            range(0x9000, 0x1000, NO_DOMAIN),
        ];
        let mut matrix = [0u8; 4];
        let built = build(
            &mut cpus,
            &mut ranges,
            |a, b| Some(if a == b { 10 } else { 30 }),
            &mut matrix,
        )
        .unwrap();
        assert_eq!(
            built,
            Built {
                node_count: 2,
                range_count: 2,
                distances: true
            }
        );
        assert_eq!(cpus, [1, 0, 0]);
        assert_eq!(ranges[0], range(0x1000, 0x2000, 1));
        assert_eq!(ranges[1], range(0x3000, 0x1000, 0));
        assert_eq!(matrix, [10, 30, 30, 10]);

        let mut cpus = [0u32, 1];
        let mut none: [NumaRange; 0] = [];
        let mut matrix = [0u8; 4];
        let built = build(&mut cpus, &mut none, |_, _| Some(10), &mut matrix).unwrap();
        assert!(!built.distances);
    }

    // Defect caught: a range off a page boundary handed to the kernel,
    // which refuses the whole topology for it.
    #[test]
    fn build_cuts_ranges_to_whole_pages()
    {
        let mut cpus = [0u32, 1];
        let mut ranges = [
            range(0x1800, 0x2000, 0),
            range(0x3800, 0x4c00, 1),
            range(0x9000, 0x0800, 0),
            range(0xa400, 0x2000, 0),
        ];
        let built = build(&mut cpus, &mut ranges, |_, _| None, &mut []).unwrap();
        assert_eq!(built.range_count, 3);
        // The page 0x3000 that nodes 0 and 1 share is on neither; the range
        // of half a page holds no page.
        assert_eq!(ranges[0], range(0x2000, 0x1000, 0));
        assert_eq!(ranges[1], range(0x4000, 0x4000, 1));
        assert_eq!(ranges[2], range(0xb000, 0x1000, 0));
    }

    // Defect caught: a node numbered for a domain whose only range holds no
    // whole page, which the kernel refuses as a node with no CPU or range.
    #[test]
    fn build_numbers_no_node_for_a_range_of_no_whole_page()
    {
        let mut cpus = [4u32];
        let mut ranges = [range(0xc00, 0x1000, 9), range(0x4000, 0x2000, 4)];
        let built = build(&mut cpus, &mut ranges, |_, _| None, &mut []).unwrap();
        assert_eq!(built.node_count, 1);
        assert_eq!(built.range_count, 1);
        assert_eq!(cpus, [0]);
        assert_eq!(ranges[0], range(0x4000, 0x2000, 0));

        let mut cpus = [NO_DOMAIN];
        let mut ranges = [range(0xc00, 0x1000, 9)];
        assert_eq!(
            build(&mut cpus, &mut ranges, |_, _| None, &mut []),
            Err(Refusal::NoDomain)
        );
    }

    #[test]
    fn page_ranges_keeps_the_whole_pages_in_order()
    {
        let mut r = [
            range(0x1000, 0x1000, 0),
            range(0x2001, 0x0fff, 0),
            range(0x3fff, 0x1002, 1),
            range(u64::MAX - 0xfff, 0xfff, 1),
        ];
        assert_eq!(page_ranges(&mut r, 4), 2);
        assert_eq!(r[0], range(0x1000, 0x1000, 0));
        assert_eq!(r[1], range(0x4000, 0x1000, 1));
        assert_eq!(page_ranges(&mut r, 0), 0);
    }

    #[test]
    fn build_refuses_overlap_no_domain_and_too_many_nodes()
    {
        let mut cpus = [0u32];
        let mut ranges = [range(0x1000, 0x2000, 0), range(0x2000, 0x1000, 0)];
        assert_eq!(
            build(&mut cpus, &mut ranges, |_, _| None, &mut [0u8; 1]),
            Err(Refusal::OverlappingRanges)
        );
        let mut cpus = [NO_DOMAIN];
        let mut ranges = [range(0x1000, 0x1000, NO_DOMAIN)];
        assert_eq!(
            build(&mut cpus, &mut ranges, |_, _| None, &mut [0u8; 1]),
            Err(Refusal::NoDomain)
        );
        let mut cpus: Vec<u32> = (0..257).collect();
        assert_eq!(
            build(&mut cpus, &mut [], |_, _| None, &mut [0u8; 1]),
            Err(Refusal::TooManyNodes)
        );
    }
}

#[cfg(kani)]
mod proofs
{
    use boot_protocol::NumaRange;

    use super::Domains;
    use crate::property::numa as property;

    /// Any range.
    fn range() -> NumaRange
    {
        NumaRange {
            base: kani::any(),
            size: kani::any(),
            node: kani::any(),
            reserved: kani::any(),
        }
    }

    /// Every SRAT structure of any type and of up to 41 bytes, one past the
    /// longest the decoder reads (a Memory Affinity's 40), reads as its
    /// layout: only an enabled structure of at least its type's length is an
    /// affinity. No loop.
    #[kani::proof]
    fn every_srat_affinity_reads_as_its_layout()
    {
        let bytes: [u8; 41] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        property::affinity_holds(kani::any(), &bytes[..len]);
    }

    /// Every MADT structure of any type and of up to 21 bytes, one past a
    /// RINTC's fields through its ACPI processor UID (20), gives its UID and
    /// hart as the RINTC layout says. No loop.
    #[kani::proof]
    fn every_rintc_gives_its_uid_and_hart()
    {
        let bytes: [u8; 21] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        property::rintc_uid_holds(kani::any(), &bytes[..len]);
    }

    /// Every table of up to 48 bytes, a SLIT's header (36), locality count
    /// (8) and a matrix of two localities (4), gives each distance as ACPI
    /// 6.5 § 5.2.17 lays it out, for any pair of domains, a count of any size
    /// among them. No loop.
    #[kani::proof]
    fn every_slit_gives_its_distances()
    {
        let bytes: [u8; 48] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= bytes.len());
        property::slit_distance_holds(&bytes[..len], kani::any(), kani::any());
    }

    /// Every three adds of any domains to a set of 2 slots, the first to the
    /// empty set, are judged as the set documents: each is added in its
    /// place, a repeat, or refused once the set is full, the held domains
    /// ascending and each at its index. The second add shifts the held domain
    /// up when it is below it, and the third finds the set full whenever the
    /// first two were distinct. The loops are the search of the held domains,
    /// the shift of up to 2 slots, and the check's copy, walks and compares of
    /// the 2 slots.
    #[kani::proof]
    #[kani::unwind(6)]
    fn every_domain_add_keeps_the_set_ascending()
    {
        let mut domains = Domains::<2>::new();
        for _ in 0..3
        {
            property::domains_add_holds(&mut domains, kani::any());
        }
    }

    /// Every cut of up to 3 ranges to whole pages, whatever the ranges, keeps
    /// each range's whole pages in order and drops one that holds none. The
    /// loops are the cut's walk of the 3 slots and the check's copy, walk and
    /// compare of them.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_range_cuts_to_whole_pages()
    {
        let mut ranges = [range(), range(), range()];
        let kept: usize = kani::any();
        kani::assume(kept <= 3);
        property::page_ranges_holds(&mut ranges, kept);
    }

    /// Every range placed after up to 2 kept ranges, in an array of 3 slots,
    /// is refused, joined or written as the build documents, whatever the
    /// range and node, the last kept range not wrapping. The loops are the
    /// check's copy and compare of the 3 slots.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_range_places_as_documented()
    {
        let mut ranges = [range(), range(), range()];
        let kept: usize = kani::any();
        kani::assume(kept <= 2);
        if kept > 0
        {
            kani::assume(
                ranges[kept - 1]
                    .base
                    .checked_add(ranges[kept - 1].size)
                    .is_some(),
            );
        }
        let _ = property::place_range_holds(&mut ranges, kept, range(), kani::any());
    }

    /// Every distance between any two nodes is judged well-formed as the
    /// boot protocol says: the local distance to itself, above it to another.
    /// No loop.
    #[kani::proof]
    fn every_distance_is_judged_as_documented()
    {
        property::well_formed_holds(kani::any(), kani::any(), kani::any());
    }
}
