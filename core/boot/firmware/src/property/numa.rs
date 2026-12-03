// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/boot/firmware/src/property/numa.rs

//! The NUMA decoders' contract: each SRAT affinity structure, RINTC and SLIT
//! entry reads as ACPI 6.5 § 5.2.16 and § 5.2.17 (with the RINTC Affinity
//! Structure of ACPI 6.6) lay it out, the walks over them combine their steps
//! as their documents say, and the build of the boot protocol's NUMA arrays
//! numbers the domains, places the ranges and fills the matrix as
//! `crate::numa` documents. The device tree's `numa-node-id` and
//! `distance-map` are `super::dtb`'s.

use boot_protocol::{MAX_NUMA_NODES, NUMA_LOCAL_DISTANCE, NumaRange};
use firmware_tables::acpi::{madt_structure, madt_structures};

use super::{byte, le32, le64};
use crate::numa::{
    Affinity, Built, Domains, NO_DOMAIN, Refusal, SRAT_ENTRIES_OFF, build, distance_holds,
    fill_distances, madt_rintc_hart, page_ranges, place_range, record_cpu_domain, rintc_uid,
    slit_distance, srat_affinities, srat_affinity, srat_cpu_domains, srat_end, srat_entries,
    srat_range_count, srat_ranges,
};

/// Slots of the output arrays the checks give the decoders at most: CPU IDs,
/// ranges and domains.
const MAX_SLOTS: usize = 8;

/// The longest CPU list the checks of the CPU domains build.
const MAX_IDS: usize = 4;

/// The longest range list the build check derives from its input.
const MAX_RANGES: usize = 4;

/// The longest CPU list the build check derives from its input.
const MAX_CPUS: usize = 4;

/// What the checks fill a range slot with that a decoder must not touch.
const UNTOUCHED: NumaRange = NumaRange {
    base: 0xdead_0000,
    size: 0xbeef,
    node: 0x7777,
    reserved: 9,
};

/// Check every NUMA reading of the ACPI tables on `input`, read as an SRAT
/// structure (its first byte the type), an SRAT, a MADT structure, a MADT, a
/// SLIT, and the CPU domains and the build over it.
///
/// # Panics
///
/// When a reading breaks its contract on `input`.
pub(crate) fn numa_holds(input: &[u8])
{
    for kind in input.first().copied().into_iter().chain([0, 1, 2, 3, 7])
    {
        affinity_holds(kind, input);
    }
    for kind in input.first().copied().into_iter().chain([0, 9, 0x18])
    {
        rintc_uid_holds(kind, input);
    }
    srat_holds(input);
    rintc_map_holds(input);
    slit_holds(input);
    cpu_domains_hold(input, input);
    // An SRAT followed by a MADT: the table a header's length ends, and the
    // rest.
    let srat_len = if input.get(..4) == Some(b"SRAT".as_slice())
    {
        le32(input, 4).unwrap_or(0) as usize
    }
    else
    {
        0
    };
    let (srat, madt) = input.split_at(srat_len.min(input.len()));
    cpu_domains_hold(srat, madt);
    domains_hold(input);
    ranges_place_holds(input);
    build_holds(input);
    too_many_holds(byte(input, 0).unwrap_or(0));
    for (a, b) in [(0, 0), (0, 1), (u32::MAX, u32::MAX)]
    {
        for distance in [9, 10, 11, byte(input, 0).unwrap_or(0)]
        {
            well_formed_holds(a, b, distance);
        }
    }
}

// ── The SRAT ────────────────────────────────────────────────────────────────

/// The affinity the SRAT structure `entry` of type `kind` states, read from
/// the layout of ACPI 6.5 § 5.2.16 (the RINTC's of ACPI 6.6): the Local APIC
/// affinity's domain is bytes 2 and 9 to 11, little-endian in that order.
fn affinity_reading(kind: u8, entry: &[u8]) -> Option<Affinity>
{
    let n = entry.len();
    let enabled = |at: usize| le32(entry, at).unwrap_or(0) & 1 != 0;
    match kind
    {
        0 if n >= 16 && enabled(4) => Some(Affinity::Apic {
            id: u32::from(byte(entry, 3).unwrap_or(0)),
            domain: u32::from_le_bytes([
                byte(entry, 2).unwrap_or(0),
                byte(entry, 9).unwrap_or(0),
                byte(entry, 10).unwrap_or(0),
                byte(entry, 11).unwrap_or(0),
            ]),
        }),
        1 if n >= 40 && enabled(28) =>
        {
            let base = le64(entry, 8).unwrap_or(0);
            let size = le64(entry, 16).unwrap_or(0);
            (size != 0 && base.checked_add(size).is_some()).then(|| Affinity::Memory {
                base,
                size,
                domain: le32(entry, 2).unwrap_or(0),
            })
        }
        2 if n >= 24 && enabled(12) => Some(Affinity::Apic {
            id: le32(entry, 8).unwrap_or(0),
            domain: le32(entry, 4).unwrap_or(0),
        }),
        7 if n >= 20 && enabled(12) => Some(Affinity::Rintc {
            uid: le32(entry, 8).unwrap_or(0),
            domain: le32(entry, 4).unwrap_or(0),
        }),
        _ => None,
    }
}

/// Check the reading of the SRAT structure `entry` of type `kind`.
///
/// # Panics
///
/// When the reading breaks its contract.
pub(crate) fn affinity_holds(kind: u8, entry: &[u8])
{
    assert_eq!(srat_affinity(kind, entry), affinity_reading(kind, entry));
}

/// The end of the SRAT `srat`'s structures as its header gives it: the
/// reported length bounded by the slice, when the signature is `SRAT` and the
/// length reaches the first structure.
fn srat_end_reading(srat: &[u8]) -> Option<usize>
{
    if srat.get(..4) != Some(b"SRAT".as_slice()) || srat.len() < 36
    {
        return None;
    }
    let length = le32(srat, 4)? as usize;
    if length < 36
    {
        return None;
    }
    let end = length.min(srat.len());
    (end >= 48).then_some(end)
}

/// Call `f` on each structure of the SRAT `srat`, as `(type, structure)`, in
/// order, and check each step against `madt_structure`'s, which the SRAT
/// shares: the walk starts at 48 and ends where fewer than 2 bytes are left,
/// or at a length under 2 or past the table's end.
fn for_each_structure(srat: &[u8], mut f: impl FnMut(u8, &[u8]))
{
    let Some(end) = srat_end_reading(srat)
    else
    {
        return;
    };
    assert_eq!(SRAT_ENTRIES_OFF, 48);
    let mut off = 48usize;
    loop
    {
        let step = (|| {
            if off.checked_add(2)? > end
            {
                return None;
            }
            let kind = byte(srat, off)?;
            let len = usize::from(byte(srat, off.checked_add(1)?)?);
            (len >= 2 && off.checked_add(len)? <= end).then_some((kind, len))
        })();
        assert_eq!(madt_structure(srat, off, end), step);
        let Some((kind, len)) = step
        else
        {
            break;
        };
        f(
            kind,
            srat.get(off..off.saturating_add(len)).unwrap_or_default(),
        );
        off = off.saturating_add(len);
    }
}

/// Check the SRAT walks of `srat`: its end, its structures, its enabled
/// affinities, and the memory ranges it counts and writes.
///
/// # Panics
///
/// When a walk breaks its contract.
pub(crate) fn srat_holds(srat: &[u8])
{
    assert_eq!(srat_end(srat), srat_end_reading(srat));
    let mut entries = srat_entries(srat);
    let mut affinities = srat_affinities(srat);
    let mut memory = 0usize;
    for_each_structure(srat, |kind, entry| {
        assert_eq!(entries.next(), Some((kind, entry)));
        affinity_holds(kind, entry);
        if let Some(affinity) = affinity_reading(kind, entry)
        {
            assert_eq!(affinities.next(), Some(affinity));
            if matches!(affinity, Affinity::Memory { .. })
            {
                memory = memory.saturating_add(1);
            }
        }
    });
    assert_eq!(entries.next(), None);
    assert_eq!(affinities.next(), None);
    assert_eq!(srat_range_count(srat), memory);
    for slots in 0..=MAX_SLOTS
    {
        ranges_hold(srat, memory, slots);
    }
}

/// Check the ranges of the SRAT `srat`, which holds `memory` enabled memory
/// affinities, written into `slots` slots.
fn ranges_hold(srat: &[u8], memory: usize, slots: usize)
{
    let mut out = [UNTOUCHED; MAX_SLOTS];
    let got = srat_ranges(srat, out.get_mut(..slots).unwrap_or_default());
    if memory > slots
    {
        assert_eq!(got, None);
        return;
    }
    assert_eq!(got, Some(memory));
    let mut at = 0usize;
    for_each_structure(srat, |kind, entry| {
        if let Some(Affinity::Memory { base, size, domain }) = affinity_reading(kind, entry)
        {
            let want = NumaRange {
                base,
                size,
                node: domain,
                reserved: 0,
            };
            assert_eq!(out.get(at), Some(&want));
            at = at.saturating_add(1);
        }
    });
    for slot in out.iter().skip(memory)
    {
        assert_eq!(*slot, UNTOUCHED);
    }
}

// ── The MADT's RINTC ────────────────────────────────────────────────────────

/// The ACPI processor UID and hart ID of the MADT structure `entry` of type
/// `kind`, read from the RINTC layout of ACPI 6.6: type 0x18, at least 20
/// bytes, `flags` at +4 with bit 0 (enabled), the hart ID's low 32 bits at
/// +8, the UID at +16.
fn rintc_reading(kind: u8, entry: &[u8]) -> Option<(u32, u32)>
{
    if kind != 0x18 || entry.len() < 20 || le32(entry, 4)? & 1 == 0
    {
        return None;
    }
    Some((le32(entry, 16)?, le32(entry, 8)?))
}

/// Check the RINTC reading of the MADT structure `entry` of type `kind`.
///
/// # Panics
///
/// When the reading breaks its contract.
pub(crate) fn rintc_uid_holds(kind: u8, entry: &[u8])
{
    assert_eq!(rintc_uid(kind, entry), rintc_reading(kind, entry));
}

/// The hart ID of the first enabled RINTC of the MADT `madt` whose UID is
/// `uid`.
fn madt_hart_reading(madt: &[u8], uid: u32) -> Option<u32>
{
    madt_structures(madt)?.find_map(|(kind, at, len)| {
        let entry = madt.get(at..at.checked_add(len)?)?;
        rintc_reading(kind, entry).and_then(|(u, hart)| (u == uid).then_some(hart))
    })
}

/// Check the UID search over the MADT `madt`, for the UID of its first RINTC
/// and some others.
///
/// # Panics
///
/// When the search breaks its contract.
pub(crate) fn rintc_map_holds(madt: &[u8])
{
    let first = madt_structures(madt)
        .into_iter()
        .flatten()
        .find_map(|(kind, at, len)| rintc_reading(kind, madt.get(at..at.checked_add(len)?)?));
    if let Some((uid, hart)) = first
    {
        assert_eq!(madt_rintc_hart(madt, uid), Some(hart));
    }
    let uid = first.map_or(0, |(uid, _)| uid);
    for probe in [uid, uid ^ 1, 0, u32::MAX]
    {
        assert_eq!(madt_rintc_hart(madt, probe), madt_hart_reading(madt, probe));
    }
}

// ── The CPU domains ─────────────────────────────────────────────────────────

/// Check one record of `domain` for the CPU `id` into `out`, parallel to
/// `cpu_ids`, of at most [`MAX_SLOTS`] slots: the first slot listing `id`
/// takes it, when `out` has that slot, and no other changes.
///
/// # Panics
///
/// When the record breaks its contract.
pub(crate) fn record_domain_holds(cpu_ids: &[u32], out: &mut [u32], id: u32, domain: u32)
{
    assert!(out.len() <= MAX_SLOTS, "the check's own bound");
    let mut before = [0u32; MAX_SLOTS];
    for (b, o) in before.iter_mut().zip(out.iter())
    {
        *b = *o;
    }
    record_cpu_domain(cpu_ids, out, id, domain);
    let at = cpu_ids.iter().position(|&listed| listed == id);
    for (i, (now, was)) in out.iter().zip(before.iter()).enumerate()
    {
        if Some(i) == at
        {
            assert_eq!(*now, domain);
        }
        else
        {
            assert_eq!(now, was);
        }
    }
}

/// Check the CPU domains the SRAT `srat` gives with the MADT `madt`: the
/// CPU IDs are those its affinities name (up to [`MAX_IDS`]) and one more
/// that none does, and each slot holds the domain of the last affinity that
/// names its CPU, else [`NO_DOMAIN`].
///
/// # Panics
///
/// When the domains break their contract.
pub(crate) fn cpu_domains_hold(srat: &[u8], madt: &[u8])
{
    let id_of = |affinity: Affinity| match affinity
    {
        Affinity::Apic { id, domain } => Some((id, domain)),
        Affinity::Rintc { uid, domain } => madt_hart_reading(madt, uid).map(|hart| (hart, domain)),
        Affinity::Memory { .. } => None,
    };
    let mut ids = [0u32; MAX_IDS];
    let mut count = 0usize;
    let mut push = |id: u32| {
        if !ids.get(..count).unwrap_or_default().contains(&id)
            && let Some(slot) = ids.get_mut(count)
        {
            *slot = id;
            count = count.saturating_add(1);
        }
    };
    push(0xdead_beef);
    for_each_structure(srat, |kind, entry| {
        if let Some((id, _)) = affinity_reading(kind, entry).and_then(id_of)
        {
            push(id);
        }
    });
    let ids = ids.get(..count).unwrap_or_default();
    let mut want = [NO_DOMAIN; MAX_IDS];
    for_each_structure(srat, |kind, entry| {
        if let Some((id, domain)) = affinity_reading(kind, entry).and_then(id_of)
        {
            for (slot, _) in want
                .iter_mut()
                .zip(ids)
                .filter(|(_, listed)| **listed == id)
            {
                *slot = domain;
            }
        }
    });
    for slots in [count, count / 2, 0]
    {
        let mut out = [0xabab_abab; MAX_IDS];
        srat_cpu_domains(srat, madt, ids, out.get_mut(..slots).unwrap_or_default());
        for (got, want) in out.iter().zip(want.iter()).take(slots)
        {
            assert_eq!(got, want);
        }
        let mut out = [0u32; MAX_IDS];
        for (id, domain) in [(0u32, 1u32), (0xdead_beef, 2), (7, NO_DOMAIN)]
        {
            record_domain_holds(ids, out.get_mut(..slots).unwrap_or_default(), id, domain);
        }
    }
}

// ── The SLIT ────────────────────────────────────────────────────────────────

/// The distance from `from` to `to` the SLIT `slit` gives, read from ACPI
/// 6.5 § 5.2.17: the byte at `44 + from * localities + to`, when the
/// signature is `SLIT`, both are below the locality count (the `u64` at 36),
/// and the byte lies before the reported length and the slice's end.
fn slit_reading(slit: &[u8], from: u32, to: u32) -> Option<u8>
{
    if slit.get(..4) != Some(b"SLIT".as_slice()) || slit.len() < 36
    {
        return None;
    }
    let length = le32(slit, 4)? as usize;
    if length < 36
    {
        return None;
    }
    let end = length.min(slit.len());
    if end < 44
    {
        return None;
    }
    let localities = le64(slit, 36)?;
    if u64::from(from) >= localities || u64::from(to) >= localities
    {
        return None;
    }
    let at = u128::from(from)
        .checked_mul(u128::from(localities))?
        .checked_add(u128::from(to))?
        .checked_add(44)?;
    let at = usize::try_from(at).ok()?;
    if at >= end
    {
        return None;
    }
    byte(slit, at)
}

/// Check the SLIT reading of `slit` for the pair `from`, `to`.
///
/// # Panics
///
/// When the reading breaks its contract.
pub(crate) fn slit_distance_holds(slit: &[u8], from: u32, to: u32)
{
    assert_eq!(slit_distance(slit, from, to), slit_reading(slit, from, to));
}

/// Check the SLIT reading of `slit` for the corner pairs, the last cell of
/// its matrix and the pairs its first cells name.
fn slit_holds(slit: &[u8])
{
    let last = le64(slit, 36)
        .and_then(|n| n.checked_sub(1))
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(0);
    let cells = le32(slit, 44).unwrap_or(0);
    for (from, to) in [
        (0, 0),
        (0, 1),
        (1, 0),
        (1, 1),
        (1, 2),
        (u32::MAX, 0),
        (0, u32::MAX),
        (last, last),
        (last, 0),
        (0, last),
        (cells, cells >> 16),
    ]
    {
        slit_distance_holds(slit, from, to);
    }
}

// ── The build ───────────────────────────────────────────────────────────────

/// Check one add of `domain` to `domains`: it adds exactly when it holds
/// the domain or has a free slot; the held domains stay strictly ascending and
/// distinct, keep every domain held before, and give each its index as its
/// node, and a domain not held none.
///
/// # Panics
///
/// When the add breaks its contract.
pub(crate) fn domains_add_holds<const N: usize>(domains: &mut Domains<N>, domain: u32)
{
    let mut before = [0u32; N];
    for (b, h) in before.iter_mut().zip(domains.held())
    {
        *b = *h;
    }
    let before_len = domains.len();
    let was_held = domains.held().contains(&domain);
    let added = domains.add(domain);
    assert_eq!(added, was_held || before_len < N);
    assert_eq!(
        domains.len(),
        before_len.saturating_add(usize::from(added && !was_held))
    );
    assert!(domains.len() <= N);
    assert_eq!(domains.is_empty(), domains.held().is_empty());
    let held = domains.held();
    assert_eq!(held.len(), domains.len());
    for pair in held.windows(2)
    {
        assert!(pair.first() < pair.get(1));
    }
    assert_eq!(held.contains(&domain), added);
    for old in before.iter().take(before_len)
    {
        assert!(held.contains(old));
    }
    for (index, held_domain) in held.iter().enumerate()
    {
        assert_eq!(domains.node(*held_domain), u32::try_from(index).ok());
    }
    for probe in [domain, domain.wrapping_add(1), 0, NO_DOMAIN]
    {
        let want = held
            .iter()
            .position(|&d| d == probe)
            .and_then(|i| u32::try_from(i).ok());
        assert_eq!(domains.node(probe), want);
    }
}

/// The domains the check names from `input` bytes: each byte's low three
/// bits, and `0xff` as [`NO_DOMAIN`].
fn byte_domain(b: u8) -> u32
{
    if b == 0xff
    {
        NO_DOMAIN
    }
    else
    {
        u32::from(b & 7)
    }
}

/// Check the set of domains over the bytes of `input`, of 4 slots.
fn domains_hold(input: &[u8])
{
    let mut domains = Domains::<4>::new();
    for &b in input.iter().take(64)
    {
        domains_add_holds(&mut domains, byte_domain(b));
    }
}

/// Check the placement of one range `next` on `node` after the `kept` ranges
/// at the front of `ranges`, of at most [`MAX_SLOTS`] slots with a free one
/// at `kept`, and the range kept last not wrapping: the range wrapping, or
/// starting before the last one ends, is refused; one that starts where the
/// last ends on its node joins it; any other is written at `kept`; no other
/// slot changes. Returns the ranges kept after a placement, `None` after a
/// refusal.
///
/// # Panics
///
/// When the placement breaks its contract.
pub(crate) fn place_range_holds(
    ranges: &mut [NumaRange],
    kept: usize,
    next: NumaRange,
    node: u32,
) -> Option<usize>
{
    assert!(ranges.len() <= MAX_SLOTS, "the check's own bound");
    assert!(kept < ranges.len(), "the check's own bound");
    let mut before = [UNTOUCHED; MAX_SLOTS];
    for (b, r) in before.iter_mut().zip(ranges.iter())
    {
        *b = *r;
    }
    let last = kept.checked_sub(1).and_then(|at| before.get(at)).copied();
    if let Some(last) = last
    {
        assert!(
            last.base.checked_add(last.size).is_some(),
            "the check's own bound"
        );
    }
    let got = place_range(ranges, kept, next, node);
    let mut want = before;
    let outcome = if next.base.checked_add(next.size).is_none()
    {
        Err(Refusal::OverlappingRanges)
    }
    else if let Some(last) = last
        && next.base < last.base.saturating_add(last.size)
    {
        Err(Refusal::OverlappingRanges)
    }
    else if let Some(last) = last
        && next.base == last.base.saturating_add(last.size)
        && last.node == node
    {
        if let Some(slot) = want.get_mut(kept.saturating_sub(1))
        {
            slot.size = last.size.saturating_add(next.size);
        }
        Ok(kept)
    }
    else
    {
        if let Some(slot) = want.get_mut(kept)
        {
            *slot = NumaRange {
                base: next.base,
                size: next.size,
                node,
                reserved: 0,
            };
        }
        Ok(kept.saturating_add(1))
    };
    assert_eq!(got, outcome);
    // A refusal leaves the ranges unspecified; a placement changes only its slot.
    if got.is_ok()
    {
        for (now, want) in ranges.iter().zip(want.iter())
        {
            assert_eq!(now, want);
        }
    }
    got.ok()
}

/// Check the placement of the ranges the bytes of `input` give, in ascending
/// order of base, on nodes 0 to 2, and the cut of those kept to whole pages.
fn ranges_place_holds(input: &[u8])
{
    let (ranges, count) = derived_ranges(input.get(1..).unwrap_or_default());
    let mut sorted = ranges;
    sort_by_base(sorted.get_mut(..count).unwrap_or_default());
    let mut slots = [UNTOUCHED; MAX_RANGES];
    let mut kept = 0usize;
    for next in sorted.iter().take(count)
    {
        let node = next.node % 3;
        let Some(now) = place_range_holds(&mut slots, kept, *next, node)
        else
        {
            break;
        };
        kept = now;
    }
    page_ranges_holds(&mut slots, kept);
}

/// The whole pages of `r`, read with the address space's end as its bound:
/// the base rounded up to a 4 KiB page and the end down, `None` when no
/// whole page lies between them.
fn whole_pages(r: &NumaRange) -> Option<NumaRange>
{
    let page = 4096u128;
    let base = u128::from(r.base).div_ceil(page).checked_mul(page)?;
    let end = u128::from(r.base)
        .saturating_add(u128::from(r.size))
        .min(u128::from(u64::MAX))
        .checked_div(page)?
        .checked_mul(page)?;
    (base < end).then(|| NumaRange {
        base: u64::try_from(base).unwrap_or(u64::MAX),
        size: u64::try_from(end.saturating_sub(base)).unwrap_or(u64::MAX),
        node: r.node,
        reserved: 0,
    })
}

/// Check the cut of the `kept` ranges at the front of `ranges`, of at most
/// [`MAX_SLOTS`] slots, to whole pages: the ranges kept are the whole pages
/// of each range that holds one, in order, at the front, and the slots past
/// them are as they were or a range the cut moved.
///
/// # Panics
///
/// When the cut breaks its contract.
pub(crate) fn page_ranges_holds(ranges: &mut [NumaRange], kept: usize)
{
    assert!(ranges.len() <= MAX_SLOTS, "the check's own bound");
    assert!(kept <= ranges.len(), "the check's own bound");
    let mut want = [UNTOUCHED; MAX_SLOTS];
    let mut count = 0usize;
    for r in ranges.iter().take(kept)
    {
        if let Some(cut) = whole_pages(r)
            && let Some(slot) = want.get_mut(count)
        {
            *slot = cut;
            count = count.saturating_add(1);
        }
    }
    let got = page_ranges(ranges, kept);
    assert_eq!(got, count);
    for (now, want) in ranges.iter().zip(want.iter()).take(count)
    {
        assert_eq!(now, want);
        assert_eq!(now.base % 4096, 0);
        assert_eq!(now.size % 4096, 0);
        assert_ne!(now.size, 0);
    }
}

/// Whether `distance` is well-formed between nodes `a` and `b`: 10 from a
/// node to itself, more between two.
///
/// # Panics
///
/// When the judgement breaks its contract.
pub(crate) fn well_formed_holds(a: u32, b: u32, distance: u8)
{
    let want = if a == b
    {
        distance == 10
    }
    else
    {
        distance > 10
    };
    assert_eq!(NUMA_LOCAL_DISTANCE, 10);
    assert_eq!(distance_holds(a, b, distance), want);
}

/// The ranges the bytes of `bytes` give, three to a range, up to
/// [`MAX_RANGES`]: a base of a page index of up to 31 and 0 to 3 KiB into
/// its page (or one near the top of the address space), a size of 1 to 8
/// pages and 0 to 3.5 KiB more, and a domain of 0 to 5, with
/// [`NO_DOMAIN`] for a high byte. Returns them and how many.
fn derived_ranges(bytes: &[u8]) -> ([NumaRange; MAX_RANGES], usize)
{
    let mut ranges = [UNTOUCHED; MAX_RANGES];
    let mut count = 0usize;
    for (slot, chunk) in ranges.iter_mut().zip(bytes.as_chunks::<3>().0)
    {
        let [b0, b1, b2] = *chunk;
        // The high bits of b1 put the base and the end off a page boundary.
        let base = if b0 >= 0xf0
        {
            u64::MAX - 0x1fff
        }
        else
        {
            (u64::from(b0 & 0x1f) << 12) | (u64::from(b1 >> 6) << 10)
        };
        *slot = NumaRange {
            base,
            size: ((u64::from(b1 & 7) + 1) << 12) | (u64::from((b1 >> 3) & 7) << 9),
            node: if b2 >= 0xf0
            {
                NO_DOMAIN
            }
            else
            {
                u32::from(b2 % 6)
            },
            reserved: 0,
        };
        count = count.saturating_add(1);
    }
    (ranges, count)
}

/// Sort `ranges` by base, ascending.
fn sort_by_base(ranges: &mut [NumaRange])
{
    for i in 1..ranges.len()
    {
        let mut j = i;
        while j > 0
        {
            let prev = j.saturating_sub(1);
            let (Some(a), Some(b)) = (ranges.get(prev), ranges.get(j))
            else
            {
                break;
            };
            if a.base <= b.base
            {
                break;
            }
            ranges.swap(prev, j);
            j = prev;
        }
    }
}

/// The distance a firmware gives from domain `a` to domain `b` in the
/// build check: from the table `tail` where it holds a byte (zero is none),
/// else 10 to itself and 20 to another.
fn derived_distance(tail: &[u8], a: u32, b: u32) -> Option<u8>
{
    let at = (a as usize % 8)
        .saturating_mul(8)
        .saturating_add(b as usize % 8);
    match tail.get(at.saturating_add(1))
    {
        Some(0) => None,
        Some(&d) => Some(d),
        None => Some(if a == b { 10 } else { 20 }),
    }
}

/// The distinct domains the CPUs `cpus` and `ranges` name, [`NO_DOMAIN`]
/// aside, ascending, and how many.
fn named_domains(cpus: &[u32], ranges: &[NumaRange]) -> ([u32; MAX_SLOTS], usize)
{
    let mut distinct = [0u32; MAX_SLOTS];
    let mut count = 0usize;
    for domain in cpus.iter().copied().chain(ranges.iter().map(|r| r.node))
    {
        if domain != NO_DOMAIN
            && !distinct.get(..count).unwrap_or_default().contains(&domain)
            && let Some(slot) = distinct.get_mut(count)
        {
            *slot = domain;
            count = count.saturating_add(1);
        }
    }
    distinct
        .get_mut(..count)
        .unwrap_or_default()
        .sort_unstable();
    (distinct, count)
}

/// Why the build refuses `ranges`, whose kept ones and the CPUs name `count`
/// distinct domains, when it does: a range on a node that wraps or starts
/// before an earlier one (by base) ends, else no domain named.
fn refusal_reading(count: usize, ranges: &[NumaRange]) -> Option<Refusal>
{
    let mut on_nodes = [UNTOUCHED; MAX_RANGES];
    let mut len = 0usize;
    for r in ranges.iter().filter(|r| r.node != NO_DOMAIN)
    {
        if let Some(slot) = on_nodes.get_mut(len)
        {
            *slot = *r;
            len = len.saturating_add(1);
        }
    }
    let on_nodes = on_nodes.get_mut(..len).unwrap_or_default();
    sort_by_base(on_nodes);
    let wraps = on_nodes
        .iter()
        .any(|r| r.base.checked_add(r.size).is_none());
    let overlaps = on_nodes
        .windows(2)
        .any(|w| matches!(w, [a, b] if b.base < a.base.saturating_add(a.size)));
    if wraps || overlaps
    {
        return Some(Refusal::OverlappingRanges);
    }
    (count == 0).then_some(Refusal::NoDomain)
}

/// The matrix the `distance` between the `distinct` domains gives, row-major by
/// node, and whether a matrix of `matrix_len` cells is filled with it: it has
/// room and every pair has a well-formed distance.
fn matrix_reading(
    distinct: &[u32],
    matrix_len: usize,
    distance: impl Fn(u32, u32) -> Option<u8>,
) -> ([u8; 64], bool)
{
    let count = distinct.len();
    let mut want = [0u8; 64];
    let mut fillable = matrix_len >= count.saturating_mul(count);
    for (a, &from) in (0u32..).zip(distinct)
    {
        for (b, &to) in (0u32..).zip(distinct)
        {
            let cell = usize::try_from(a)
                .unwrap_or(usize::MAX)
                .saturating_mul(count)
                .saturating_add(usize::try_from(b).unwrap_or(usize::MAX));
            match (distance(from, to), want.get_mut(cell))
            {
                (Some(d), Some(slot)) if distance_holds(a, b, d) => *slot = d,
                _ => fillable = false,
            }
        }
    }
    (want, fillable)
}

/// Check the fill of a matrix of `matrix_len` cells with the `distance`
/// between the `distinct` domains, held as the build holds them: it fills
/// exactly when `matrix_reading` says, with its cells. Returns the reading.
fn fill_holds(
    distinct: &[u32],
    matrix_len: usize,
    distance: impl Fn(u32, u32) -> Option<u8> + Copy,
) -> ([u8; 64], bool)
{
    let count = distinct.len();
    let (want_matrix, fillable) = matrix_reading(distinct, matrix_len, distance);
    let mut domains = Domains::<MAX_SLOTS>::new();
    for &d in distinct
    {
        assert!(domains.add(d));
    }
    assert_eq!(domains.held(), distinct);
    let mut matrix = [0xeeu8; 64];
    let filled = fill_distances(
        &domains,
        distance,
        matrix.get_mut(..matrix_len).unwrap_or_default(),
    );
    assert_eq!(filled, fillable);
    if fillable
    {
        assert_eq!(
            matrix.get(..count.saturating_mul(count)),
            want_matrix.get(..count.saturating_mul(count))
        );
    }
    (want_matrix, fillable)
}

/// Check the build over the CPUs and ranges the bytes of `input` give: its
/// first byte the CPU count (low nibble, modulo 5) and range count (high
/// nibble, modulo 5), then a domain per CPU, three bytes per range
/// ([`derived_ranges`]), and a distance table ([`derived_distance`]) behind
/// a matrix length.
///
/// # Panics
///
/// When the build breaks its contract.
fn build_holds(input: &[u8])
{
    let Some((&head, rest)) = input.split_first()
    else
    {
        return;
    };
    let cpu_count = usize::from(head & 0xf) % (MAX_CPUS + 1);
    let range_count = usize::from(head >> 4) % (MAX_RANGES + 1);
    let mut cpus = [NO_DOMAIN; MAX_CPUS];
    for (slot, &b) in cpus.iter_mut().zip(rest).take(cpu_count)
    {
        *slot = if b >= 0xf0
        {
            NO_DOMAIN
        }
        else
        {
            u32::from(b % 6)
        };
    }
    let rest = rest.get(cpu_count..).unwrap_or_default();
    let (ranges, derived) = derived_ranges(rest);
    let range_count = range_count.min(derived);
    let tail = rest
        .get(range_count.saturating_mul(3)..)
        .unwrap_or_default();
    let matrix_len = tail.first().map_or(64, |&b| usize::from(b) % 65);
    let tail = tail.get(1..).unwrap_or_default();
    let distance = |a: u32, b: u32| derived_distance(tail, a, b);
    let cpus = cpus.get(..cpu_count).unwrap_or_default();
    let all = ranges.get(..range_count).unwrap_or_default();

    let (kept_raw, kept_count) = kept_reading(all);
    let kept_raw = kept_raw.get(..kept_count).unwrap_or_default();
    let (distinct, count) = named_domains(cpus, kept_raw);
    let distinct = distinct.get(..count).unwrap_or_default();
    let (want_matrix, fillable) = fill_holds(distinct, matrix_len, distance);

    let mut cpu_nodes = [0u32; MAX_CPUS];
    for (n, c) in cpu_nodes.iter_mut().zip(cpus)
    {
        *n = *c;
    }
    let mut out = ranges;
    let mut matrix = [0xeeu8; 64];
    let built = build(
        cpu_nodes.get_mut(..cpu_count).unwrap_or_default(),
        out.get_mut(..range_count).unwrap_or_default(),
        distance,
        matrix.get_mut(..matrix_len).unwrap_or_default(),
    );
    let refusal = refusal_reading(count, all);
    let built = match built
    {
        Err(got) =>
        {
            assert_eq!(Some(got), refusal);
            return;
        }
        Ok(built) => built,
    };
    assert_eq!(refusal, None, "built {built:?}");
    assert_eq!(usize::try_from(built.node_count), Ok(count));
    assert_eq!(built.distances, fillable);
    built_arrays_hold(
        cpus,
        cpu_nodes.get(..cpu_count).unwrap_or_default(),
        kept_raw,
        out.get(..built.range_count).unwrap_or_default(),
        distinct,
    );
    if fillable
    {
        assert_eq!(
            matrix.get(..count.saturating_mul(count)),
            want_matrix.get(..count.saturating_mul(count))
        );
    }
}

/// Check the CPUs' nodes `cpu_nodes` and the `kept` ranges the build wrote
/// for the CPU domains `cpus` and the ranges `kept_raw` that
/// [`kept_reading`] gives, whose domains are `distinct`: each CPU on its
/// domain's node or node 0, the ranges [`kept_ranges_hold`] checks, and
/// every node holding a CPU or a range.
fn built_arrays_hold(
    cpus: &[u32],
    cpu_nodes: &[u32],
    kept_raw: &[NumaRange],
    kept: &[NumaRange],
    distinct: &[u32],
)
{
    let count = distinct.len();
    let node_of = |domain: u32| {
        distinct
            .iter()
            .position(|&d| d == domain)
            .and_then(|i| u32::try_from(i).ok())
    };
    for (node, domain) in cpu_nodes.iter().zip(cpus)
    {
        let want = if *domain == NO_DOMAIN
        {
            Some(0)
        }
        else
        {
            node_of(*domain)
        };
        assert_eq!(Some(*node), want);
        assert!(usize::try_from(*node).is_ok_and(|n| n < count));
    }
    let mut want = [UNTOUCHED; MAX_RANGES];
    for (w, r) in want.iter_mut().zip(kept_raw)
    {
        *w = NumaRange {
            node: node_of(r.node).unwrap_or(u32::MAX),
            ..*r
        };
    }
    kept_ranges_hold(want.get(..kept_raw.len()).unwrap_or_default(), kept, count);
    // Every node holds a CPU or a kept range.
    for node in (0u32..).take(count)
    {
        assert!(cpu_nodes.contains(&node) || kept.iter().any(|r| r.node == node));
    }
}

/// The ranges the build keeps for the `input` ranges, refused by none, with
/// their firmware domains: those of a domain, ascending by base, each run of
/// adjacent ones of one domain joined, then each cut to its whole pages
/// ([`whole_pages`]), one that holds none dropped. Returns them and how many.
fn kept_reading(input: &[NumaRange]) -> ([NumaRange; MAX_RANGES], usize)
{
    let mut on_nodes = [UNTOUCHED; MAX_RANGES];
    let mut len = 0usize;
    for r in input.iter().filter(|r| r.node != NO_DOMAIN)
    {
        if let Some(slot) = on_nodes.get_mut(len)
        {
            *slot = *r;
            len = len.saturating_add(1);
        }
    }
    let on_nodes = on_nodes.get_mut(..len).unwrap_or_default();
    sort_by_base(on_nodes);
    let mut joined = [UNTOUCHED; MAX_RANGES];
    let mut runs = 0usize;
    for r in on_nodes.iter()
    {
        let last = runs.checked_sub(1).and_then(|at| joined.get_mut(at));
        match last
        {
            Some(last) if last.node == r.node && last.base.saturating_add(last.size) == r.base =>
            {
                last.size = last.size.saturating_add(r.size);
            }
            _ =>
            {
                if let Some(slot) = joined.get_mut(runs)
                {
                    *slot = *r;
                    runs = runs.saturating_add(1);
                }
            }
        }
    }
    let mut kept = [UNTOUCHED; MAX_RANGES];
    let mut count = 0usize;
    for cut in joined.iter().take(runs).filter_map(whole_pages)
    {
        if let Some(slot) = kept.get_mut(count)
        {
            *slot = cut;
            count = count.saturating_add(1);
        }
    }
    (kept, count)
}

/// Check the `kept` ranges the build wrote: whole pages, ascending by base,
/// not overlapping, with no two adjacent ranges of one node, every node below
/// `count`, and the ranges `want` ([`kept_reading`]'s, by node id).
fn kept_ranges_hold(want: &[NumaRange], kept: &[NumaRange], count: usize)
{
    for r in kept
    {
        assert!((r.node as usize) < count);
        assert_ne!(r.size, 0);
        assert_eq!(r.base % 4096, 0);
        assert_eq!(r.size % 4096, 0);
        assert_eq!(r.reserved, 0);
        assert!(r.base.checked_add(r.size).is_some());
    }
    for pair in kept.windows(2)
    {
        if let [a, b] = pair
        {
            let end = a.base.saturating_add(a.size);
            assert!(end <= b.base);
            assert!(!(end == b.base && a.node == b.node));
        }
    }
    assert_eq!(kept, want);
}

/// Check the build over `MAX_NUMA_NODES` and one more distinct domains of
/// CPUs, the first at `base`: the more are refused, the exact number built.
fn too_many_holds(base: u8)
{
    let base = u32::from(base);
    let mut cpus = [0u32; MAX_NUMA_NODES + 1];
    for (cpu, domain) in cpus.iter_mut().zip(base..)
    {
        *cpu = domain;
    }
    let none = |_: u32, _: u32| -> Option<u8> { None };
    assert_eq!(
        build(&mut cpus, &mut [], none, &mut []),
        Err(Refusal::TooManyNodes)
    );
    let mut cpus = [0u32; MAX_NUMA_NODES];
    for (cpu, domain) in cpus.iter_mut().zip(base..)
    {
        *cpu = domain;
    }
    assert_eq!(
        build(&mut cpus, &mut [], none, &mut []),
        Ok(Built {
            node_count: u32::try_from(MAX_NUMA_NODES).unwrap_or(u32::MAX),
            range_count: 0,
            distances: false,
        })
    );
    for (cpu, node) in cpus.iter().zip(0u32..)
    {
        assert_eq!(*cpu, node);
    }
}
