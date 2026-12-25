// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/memmgr.rs

//! memmgr's protocol: memmgr reads a request's destination ([`dest_spans`]),
//! classes its labels ([`is_node_label`], [`node_label_right`],
//! [`is_object_label`]) and gates them on a badge's kind and rights
//! ([`served_on`]); its client reads its grant reply ([`memmgr_grant_layout`]),
//! and procmgr its capture descriptors ([`Descriptor::decode`]).

use syscall_abi::PAGE_SIZE;

use super::Input;
use crate::badge::{Badge, Kind, Rights};
use crate::memmgr_capture::{Chunk, DESCRIPTOR_WORDS, Descriptor, Region, RegionClass, dest_spans};
use crate::memmgr_labels::{
    NODE_CHARGE_HANDLE, NODE_CHARGE_ONLY, NODE_HANDLE_RIGHTS, NODE_QUERY_USAGE, NODE_REGISTER,
    NODE_RELEASE, NODE_SET_MAX, NODE_SET_RECLAIM, OBJECT_RELEASE, PHYS_CLASS, POOL_STATUS,
    PRESSURE_CRITICAL, PRESSURE_WORDS, Pressure, QUERY_POOL_STATUS, QUERY_PRESSURE, REGISTER_FLAGS,
    REGISTER_PHYS_CLASS, REGISTER_POOL_STATUS, decode_pressure, is_node_label, is_object_label,
    node_label_right, pressure_reply, register_rights, served_on,
};
use crate::{IpcMessage, memmgr_errors, memmgr_grant_layout, memmgr_labels};

/// The checks of memmgr's protocol on `input`.
pub(super) fn holds(input: &Input<'_>)
{
    for window in input.data().windows(DESCRIPTOR_WORDS)
    {
        if let Ok(window) = window.try_into()
        {
            descriptor_holds(window);
        }
    }
    let pages = input.data().get(5..).unwrap_or_default();
    dest_spans_holds(
        input.datum(4),
        pages.get(..input.cap_count()).unwrap_or(pages),
        input.datum(1),
        input.datum(2),
    );
    grant_layout_holds(input.message());
    memmgr_label_holds(input.label());
    memmgr_register_holds(input.datum(0));
    memmgr_pressure_holds(input.data());
    memmgr_gate_holds(input.label(), input.badge(), input.more_rights(4));
}

/// The class a region's code names.
fn class_of(code: u64) -> RegionClass
{
    match code
    {
        0 => RegionClass::Demand,
        1 => RegionClass::Image,
        2 => RegionClass::Zero,
        3 => RegionClass::Object,
        other => RegionClass::Unknown(other),
    }
}

/// [`Descriptor::decode`] reads the four words, the address, the pages, the
/// kind word and the extra word (`services/memmgr/docs/ipc-interface.md`
/// § Label 31): it refuses no page and an address off a page boundary; of
/// kind 0, a region: its protection in bits 8..16 of the kind word, its class
/// in 16..20 and its flags in 20..23, its first object page the extra word; of
/// kind 1, a chunk: its backed mask in 16..32, its written mask in 32..48 and
/// its pending bit 48, with a zero extra word, at most 16 pages and no mask
/// bit at or past them; of kind 2, a range, with no other bit and a zero extra
/// word; it refuses a bit no field of the kind has and every other kind.
/// [`Descriptor::encode`] writes what it takes to the same words.
pub(crate) fn descriptor_holds(words: [u64; DESCRIPTOR_WORDS])
{
    let [va, pages, kind, extra] = words;
    let field = |shift: u32, mask: u64| (kind >> shift) & mask;
    let expected = if pages == 0 || va & (PAGE_SIZE - 1) != 0
    {
        None
    }
    else
    {
        match kind & 0xF
        {
            0 if kind & !0x7F_FF0F == 0 => Some(Descriptor::Region(Region {
                va,
                pages,
                class: class_of(field(16, 0xF)),
                prot: field(8, 0xFF),
                flags: field(20, 0b111),
                first_page: extra,
            })),
            1 if kind & !0x1_FFFF_FFFF_000F == 0 && extra == 0 && pages <= 16 =>
            {
                let backed = u16::try_from(field(16, 0xFFFF)).unwrap_or(u16::MAX);
                let written = u16::try_from(field(32, 0xFFFF)).unwrap_or(u16::MAX);
                let past = u32::MAX.wrapping_shl(u32::try_from(pages).unwrap_or(u32::MAX));
                (u32::from(backed | written) & past == 0).then_some(Descriptor::Chunk(Chunk {
                    va,
                    pages,
                    backed,
                    written,
                    pending: kind & (1 << 48) != 0,
                }))
            }
            2 if kind == 2 && extra == 0 => Some(Descriptor::Range { va, pages }),
            _ => None,
        }
    };
    let got = Descriptor::decode(words);
    assert_eq!(got, expected, "a capture descriptor was misread");
    if let Some(descriptor) = got
    {
        assert_eq!(
            descriptor.encode(),
            words,
            "a descriptor does not re-encode to itself"
        );
    }
}

/// [`dest_spans`] refuses a destination whose caps' pages sum past `u64::MAX`,
/// a `from + count` past it, and a `from + count` past the pages the caps
/// hold; it else gives, in cap order, each cap's share of pages
/// `from..from + count` of the run that is not empty: the cap, the page
/// offset into it (from page `offset` of the first cap, saturating at
/// `u64::MAX`, and from page 0 of each later one) and the pages.
pub(crate) fn dest_spans_holds(offset: u64, pages: &[u64], from: u64, count: u64)
{
    let total = pages
        .iter()
        .fold(0u128, |sum, &p| sum.saturating_add(u128::from(p)));
    let end = u128::from(from).saturating_add(u128::from(count));
    let taken = total <= u128::from(u64::MAX) && end <= total;
    let Some(mut spans) = dest_spans(offset, pages, from, count)
    else
    {
        assert!(!taken, "a destination that holds the pages was refused");
        return;
    };
    assert!(
        taken,
        "a destination that does not hold the pages was taken"
    );
    let mut base = 0u128;
    for (i, &held) in pages.iter().enumerate()
    {
        let top = base.saturating_add(u128::from(held));
        let (lo, hi) = (base.max(u128::from(from)), top.min(end));
        if lo < hi
        {
            let first = if i == 0 { u128::from(offset) } else { 0 };
            let at =
                u64::try_from(first.saturating_add(lo.saturating_sub(base))).unwrap_or(u64::MAX);
            let len = u64::try_from(hi.saturating_sub(lo)).unwrap_or(u64::MAX);
            assert_eq!(
                spans.next(),
                Some((i, at, len)),
                "a destination span was misplaced"
            );
        }
        base = top;
    }
    assert_eq!(
        spans.next(),
        None,
        "a destination gave a span past its pages"
    );
}

/// [`memmgr_grant_layout`] takes a [`SUCCESS`](memmgr_errors::SUCCESS)
/// reply of at least one capability whose `data[0]` declares their count and
/// whose words cover that many page counts from `data[1]` and as many region
/// ids after them, and returns those two runs of the reply's words; any other
/// reply, `None`.
pub(crate) fn grant_layout_holds(reply: &IpcMessage)
{
    let words = reply.words();
    let count = reply.caps().len();
    let expected = if reply.label == memmgr_errors::SUCCESS
        && count != 0
        && words.first() == Some(&(count as u64))
    {
        words
            .get(1..)
            .and_then(|rest| Some((rest.get(..count)?, rest.get(count..)?.get(..count)?)))
    }
    else
    {
        None
    };
    let got = memmgr_grant_layout(reply);
    assert_eq!(
        got.is_some(),
        expected.is_some(),
        "a grant reply was misjudged"
    );
    if let (Some((counts, ids)), Some((want_counts, want_ids))) = (got, expected)
    {
        assert!(
            core::ptr::eq(counts, want_counts) && core::ptr::eq(ids, want_ids),
            "a grant reply's runs were misplaced"
        );
    }
}

/// [`is_node_label`] takes exactly [`NODE_SET_MAX`] to [`NODE_RELEASE`],
/// [`NODE_SET_RECLAIM`] and [`NODE_CHARGE_HANDLE`], each needing one right of
/// a full handle's ([`node_label_right`]) other than [`NODE_REGISTER`]; a
/// charge-only handle ([`NODE_CHARGE_ONLY`]) carries the rights of exactly
/// [`NODE_QUERY_USAGE`] and [`NODE_CHARGE_HANDLE`]; [`is_object_label`]
/// takes exactly [`OBJECT_RELEASE`], no node label
/// (`services/memmgr/docs/ipc-interface.md` § Badge Discipline).
pub(crate) fn memmgr_label_holds(opcode: u64)
{
    let node = (NODE_SET_MAX..=NODE_RELEASE).contains(&opcode)
        || opcode == NODE_SET_RECLAIM
        || opcode == NODE_CHARGE_HANDLE;
    let charge_only = opcode == NODE_QUERY_USAGE || opcode == NODE_CHARGE_HANDLE;
    let object = opcode == OBJECT_RELEASE;
    assert_eq!(is_node_label(opcode), node, "a node label was misjudged");
    let right = node_label_right(opcode);
    assert!(
        right.is_none_or(|r| r.raw().is_power_of_two()
            && NODE_HANDLE_RIGHTS.contains(r)
            && r != NODE_REGISTER),
        "a node label's right is not one right of a full handle"
    );
    assert_eq!(
        right.is_some_and(|r| NODE_CHARGE_ONLY.contains(r)),
        charge_only,
        "a charge-only label was misjudged"
    );
    assert_eq!(
        is_object_label(opcode),
        object,
        "an object label was misjudged"
    );
    assert!(!(object && node), "an object label is a node label");
}

/// [`served_on`] serves a label only on a badge of the label's own kind:
/// a node handle for a node label, a client badge for every label but the
/// node and object labels, an object handle for the object label; and a badge
/// carrying more rights of its kind is served every label the badge is
/// (docs/ipc-design.md § Request Contract;
/// `services/memmgr/docs/ipc-interface.md` § Badge Discipline).
pub(crate) fn memmgr_gate_holds(opcode: u64, raw: u64, more: u16)
{
    let badge = Badge::from_raw(raw);
    if served_on(opcode, raw)
    {
        let kind = if is_node_label(opcode)
        {
            memmgr_labels::NODE_HANDLE
        }
        else if is_object_label(opcode)
        {
            memmgr_labels::OBJECT_HANDLE
        }
        else
        {
            Kind::CLIENT
        };
        assert!(badge.kind() == kind, "a label was served on another kind");
        assert!(
            opcode != QUERY_POOL_STATUS || badge.rights().contains(POOL_STATUS),
            "the full pool status was served without its right"
        );
        let Some(more) = Rights::from_raw(more)
        else
        {
            return;
        };
        let wider =
            Badge::with_identity_bits(badge.kind(), badge.rights().union(more), badge.identity());
        assert!(
            served_on(opcode, wider.raw()),
            "a badge with more rights was refused a label"
        );
    }
}

/// [`register_rights`] mints [`PHYS_CLASS`] for [`REGISTER_PHYS_CLASS`] and
/// [`POOL_STATUS`] for [`REGISTER_POOL_STATUS`] and no other right, and
/// refuses a flags word setting a bit outside [`REGISTER_FLAGS`]; and every
/// badge it gives rights for is served the coarse status, the full one only
/// with [`REGISTER_POOL_STATUS`] (`services/memmgr/docs/ipc-interface.md`
/// § Label 3).
pub(crate) fn memmgr_register_holds(flags: u64)
{
    let rights = register_rights(flags);
    assert_eq!(
        rights.is_some(),
        flags & !REGISTER_FLAGS == 0,
        "an unknown register flag was judged wrongly"
    );
    let Some(rights) = rights
    else
    {
        return;
    };
    let mut want = Rights::NONE;
    if flags & REGISTER_PHYS_CLASS != 0
    {
        want = want.union(PHYS_CLASS);
    }
    if flags & REGISTER_POOL_STATUS != 0
    {
        want = want.union(POOL_STATUS);
    }
    assert!(
        rights == want,
        "a register flag minted a right it does not name"
    );
    let badge = Badge::with_identity_bits(Kind::CLIENT, rights, 0x40).raw();
    assert!(
        served_on(QUERY_PRESSURE, badge),
        "a registered process was refused the coarse status"
    );
    assert_eq!(
        served_on(QUERY_POOL_STATUS, badge),
        flags & REGISTER_POOL_STATUS != 0,
        "the full pool status was served against its flag"
    );
}

/// [`pressure_reply`] writes a level and two flags, every word bounded by
/// [`PRESSURE_CRITICAL`], so no reply carries a size, a count or a total,
/// whatever status it is given; [`decode_pressure`] reads back what it
/// wrote, and accepts only words of that form
/// (`services/memmgr/docs/ipc-interface.md` § Label 40).
pub(crate) fn memmgr_pressure_holds(words: &[u64])
{
    let word = |i: usize| words.get(i).copied().unwrap_or(0);
    let status = Pressure {
        level: word(0),
        draw_open: word(1) & 1 != 0,
        draw_short: word(2) & 1 != 0,
    };
    let reply = pressure_reply(status);
    assert!(
        reply.iter().all(|&w| w <= PRESSURE_CRITICAL),
        "a coarse reply word carries a quantity"
    );
    assert!(
        decode_pressure(&reply)
            == Some(Pressure {
                level: status.level.min(PRESSURE_CRITICAL),
                ..status
            }),
        "a coarse reply did not read back"
    );
    if let Some(read) = decode_pressure(words)
    {
        assert!(
            words.get(..PRESSURE_WORDS) == Some(&pressure_reply(read)[..]),
            "a coarse reply was read from words of another form"
        );
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use std::vec::Vec;

    use super::super::seeds::{input_message, named_seeds, seed_messages};
    use super::super::word_of;
    use crate::IpcMessage;
    use crate::memmgr_grant_layout;

    // Defect caught: seeds that no longer reach a grant reply its client reads
    // (a changed format leaves each refused at its first check), so the search
    // starts from no input past that refusal.
    #[test]
    fn the_seeds_reach_the_grant_reply()
    {
        let messages = seed_messages();
        let reaches =
            |f: &dyn Fn(&IpcMessage, &[u64]) -> bool| messages.iter().any(|(m, d)| f(m, d));
        assert!(reaches(&|m, _| memmgr_grant_layout(m).is_some()));
    }

    // Defect caught: seeds that no longer reach a coarse pool-status reply
    // that reads back, or a register flags word minting the pool-status
    // right, so the search starts from neither past the form checks.
    #[test]
    fn the_seeds_reach_a_coarse_reply_and_the_pool_status_flag()
    {
        use crate::memmgr_labels::{POOL_STATUS, decode_pressure, register_rights};
        let messages: Vec<IpcMessage> = named_seeds()
            .iter()
            .map(|(_, bytes)| input_message(bytes))
            .collect();
        assert!(
            messages
                .iter()
                .any(|m| decode_pressure(m.words()).is_some_and(|p| p.draw_open))
        );
        assert!(
            messages.iter().any(|m| {
                register_rights(word_of(m, 0)).is_some_and(|r| r.contains(POOL_STATUS))
            })
        );
    }
}
