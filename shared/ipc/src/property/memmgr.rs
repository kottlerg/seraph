// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/memmgr.rs

//! memmgr's protocol: the request gate decides each request on memmgr's table
//! ([`memmgr_labels::TABLE`]), and memmgr reads the requests of a variable
//! length ([`region_ids`], [`decode_capture`], [`decode_object_read`],
//! [`decode_fill`]) and a request's destination ([`dest_spans`]); its client
//! reads its grant reply ([`memmgr_grant_layout`]), and procmgr its capture
//! descriptors ([`Descriptor::decode`]).

use syscall_abi::PAGE_SIZE;

use super::Input;
use crate::badge::{Badge, Kind, Rights};
use crate::memmgr_capture::{Chunk, DESCRIPTOR_WORDS, Descriptor, Region, RegionClass, dest_spans};
use crate::memmgr_labels::{
    CAPTURE_COUNT, CAPTURE_IMAGE, FILL_CHUNKS, HoldFault, PHYS_CLASS, POOL_STATUS,
    PRESSURE_CRITICAL, PRESSURE_WORDS, Pressure, QUERY_POOL_STATUS, QUERY_PRESSURE, REGISTER_FLAGS,
    REGISTER_PHYS_CLASS, REGISTER_POOL_STATUS, decode_pressure, pressure_reply, register_rights,
};
use crate::memmgr_requests::{
    CaptureRequest, FillChunk, ObjectRead, decode_capture, decode_fill, decode_object_read,
    region_ids,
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
    memmgr_register_holds(input.datum(0));
    memmgr_pressure_holds(input.data());
    hold_word_holds(input.datum(0), input.datum(1));
    region_ids_hold(input.data());
    capture_request_holds(input.data(), input.cap_count());
    object_read_holds(input.data(), input.cap_count());
    fill_request_holds(input.data());
    fill_runs_hold(input.shape_pair(2), input.datum(0));
    input.gate_holds(&memmgr_labels::TABLE);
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

/// [`region_ids`] reads the words after the first exactly when the first is
/// their count (`services/memmgr/docs/ipc-interface.md` § Label 2, § Label
/// 27).
pub(crate) fn region_ids_hold(words: &[u64])
{
    let expected = match words.first()
    {
        Some(&count) if count.checked_add(1) == Some(words.len() as u64) => words.get(1..),
        _ => None,
    };
    assert!(region_ids(words) == expected, "an id list was misread");
}

/// [`decode_capture`] takes the process, the cursor, the end and the flags of
/// words 0 to 3, the flags within [`CAPTURE_COUNT`] and [`CAPTURE_IMAGE`],
/// the cursor and the end page-aligned and the cursor below the end, with, by
/// the flags: for a count, no other word, and no capability but the image's
/// handle; for a copy, the offset in word 4 and from word 5 a page count for
/// each capability but the image's handle, and no other word
/// (`services/memmgr/docs/ipc-interface.md` § Label 31).
pub(crate) fn capture_request_holds(words: &[u64], caps: usize)
{
    let word = |i: usize| words.get(i).copied().unwrap_or(0);
    let (cursor, end, flags) = (word(1), word(2), word(3));
    let (count, image) = (flags & CAPTURE_COUNT != 0, flags & CAPTURE_IMAGE != 0);
    let handles = usize::from(image);
    let shape = if count
    {
        words.len() == 4 && caps == handles
    }
    else
    {
        words.len() >= 5 && words.len().checked_add(handles) == caps.checked_add(5)
    };
    let taken = shape
        && flags & !(CAPTURE_COUNT | CAPTURE_IMAGE) == 0
        && cursor % PAGE_SIZE == 0
        && end % PAGE_SIZE == 0
        && cursor < end;
    let expected = taken.then(|| CaptureRequest {
        process: word(0),
        cursor,
        end,
        count,
        image,
        offset: word(4),
        pages: words.get(5..).unwrap_or_default(),
    });
    assert!(
        decode_capture(words, caps) == expected,
        "a capture request was misread"
    );
}

/// [`decode_object_read`] takes the first page and the offset of words 0 and
/// 1 and from word 2 a page count for each capability after the object handle,
/// and no other word (`services/memmgr/docs/ipc-interface.md` § Label 35).
pub(crate) fn object_read_holds(words: &[u64], caps: usize)
{
    let expected = match *words
    {
        [first, offset, ref pages @ ..] if pages.len().checked_add(1) == Some(caps) =>
        {
            Some(ObjectRead {
                first,
                offset,
                pages,
            })
        }
        _ => None,
    };
    assert!(
        decode_object_read(words, caps) == expected,
        "an object read was misread"
    );
}

/// [`decode_fill`] takes 1 to [`FILL_CHUNKS`] chunks, their count in word 1
/// and two words each from word 2 with none after them, whose bases are
/// page-aligned and rise and whose masks have no bit past 16, when the object
/// pages from word 0 that the masks' bits take do not pass `u64::MAX`; and
/// gives each chunk the object page after those the chunks before it take
/// (`services/memmgr/docs/ipc-interface.md` § Label 36).
pub(crate) fn fill_request_holds(words: &[u64])
{
    let word = |i: usize| words.get(i).copied().unwrap_or(0);
    // Word 2 on in pairs, a lone last word a pair with no mask.
    let pair = |i: usize| match words.get(2..).unwrap_or_default().chunks(2).nth(i)
    {
        Some(&[va, mask]) => Some((va, mask)),
        _ => None,
    };
    let n = word(1);
    let mut taken = (1..=FILL_CHUNKS).contains(&n)
        && words.len() as u64 == n.saturating_mul(2).saturating_add(2);
    let mut end = u128::from(word(0));
    let mut below = None;
    for i in 0..FILL_CHUNKS.min(n) as usize
    {
        let (va, mask) = pair(i).unwrap_or((1, 0));
        taken &= va % PAGE_SIZE == 0 && mask >> 16 == 0 && below.is_none_or(|b| b < va);
        below = Some(va);
        end = end.saturating_add(u128::from(mask.count_ones()));
    }
    taken &= end <= u128::from(u64::MAX);
    let got = decode_fill(words);
    assert!(got.is_some() == taken, "a fill request was misjudged");
    let Some(got) = got
    else
    {
        return;
    };
    assert!(
        got.chunks().len() as u64 == n && u128::from(got.object_end()) == end,
        "a fill request's chunks or pages were miscounted"
    );
    let mut first = word(0);
    for (i, &chunk) in got.chunks().iter().enumerate()
    {
        let expected = pair(i).map(|(va, mask)| FillChunk {
            va,
            mask: mask as u16,
            first,
        });
        assert!(expected == Some(chunk), "a fill chunk was misread");
        first = first.saturating_add(u64::from(chunk.mask.count_ones()));
    }
}

/// [`FillChunk::runs`] names each page of `mask` once, in order, a run ending
/// before a page the mask does not name, and gives the pages the object pages
/// from `first` on, saturating at `u64::MAX`.
pub(crate) fn fill_runs_hold(mask: u16, first: u64)
{
    let chunk = FillChunk { va: 0, mask, first };
    let mut runs = chunk.runs();
    let mut taken = 0u64;
    let mut run: Option<(u32, u32, u64)> = None;
    for page in 0..=u16::BITS
    {
        if u32::from(mask) & (1 << page) != 0
        {
            let end = page.saturating_add(1);
            run = Some(match run
            {
                Some((start, _, object)) => (start, end, object),
                None => (page, end, first.saturating_add(taken)),
            });
            taken = taken.saturating_add(1);
        }
        else if let Some(ended) = run.take()
        {
            assert!(
                runs.next() == Some(ended),
                "a run of a fill mask was misplaced"
            );
        }
    }
    assert!(
        runs.next().is_none(),
        "a fill mask gave a run past its pages"
    );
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
        memmgr_labels::TABLE
            .admit(QUERY_PRESSURE, badge, 0, 0)
            .is_ok(),
        "a registered process was refused the coarse status"
    );
    assert_eq!(
        memmgr_labels::TABLE
            .admit(QUERY_POOL_STATUS, badge, 0, 0)
            .is_ok(),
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

/// [`HoldFault::word`] is the code of a declined fault in bits 0 to 15 and the
/// identity of the faulting process's badge in bits 16 to 63, nothing of the
/// badge's kind or rights, and [`HoldFault::from_word`] reads every word back
/// (`services/memmgr/docs/ipc-interface.md` § Label 41).
pub(crate) fn hold_word_holds(badge: u64, word: u64)
{
    let read = HoldFault::from_word(word);
    assert_eq!(read.word(), word, "a hold word did not read back");
    assert_eq!(u64::from(read.code), word & 0xffff);
    assert_eq!(read.process, word >> 16);
    let badge = Badge::from_raw(badge);
    assert_eq!(
        HoldFault::from_word(HoldFault::of(badge, read.code).word()),
        HoldFault {
            process: badge.identity(),
            code: read.code,
        },
        "a hold word names another process or code"
    );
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

    // Defect caught: seeds that no longer reach past the checks of the gate or
    // of a decoder of memmgr's variable-length requests, so the search starts
    // from no request memmgr serves.
    #[test]
    fn the_seeds_reach_each_request_decoder_past_the_gate()
    {
        use crate::gate::{Refusal, gate_with};
        use crate::memmgr_labels::{MemmgrOp, TABLE};
        use crate::memmgr_requests::{decode_capture, decode_fill, decode_object_read, region_ids};
        let mut ops: Vec<MemmgrOp> = Vec::new();
        let mut refusals: Vec<Refusal> = Vec::new();
        for (_, bytes) in named_seeds()
            .iter()
            .filter(|(name, _)| name.starts_with("gate-memmgr-"))
        {
            let mut msg = input_message(bytes);
            msg.badge = word_of(&msg, 0);
            let admitted = match gate_with(&TABLE, &msg, |_| {})
            {
                Ok(admitted) => admitted,
                Err(refused) =>
                {
                    refusals.push(refused.refusal());
                    continue;
                }
            };
            let (words, caps) = (admitted.words(), admitted.caps().len());
            let op = admitted.op();
            let ids = matches!(op, MemmgrOp::Release | MemmgrOp::SealObject);
            assert!(
                (!ids || region_ids(words).is_some())
                    && (op != MemmgrOp::CaptureChunks || decode_capture(words, caps).is_some())
                    && (op != MemmgrOp::ObjectRead || decode_object_read(words, caps).is_some())
                    && (op != MemmgrOp::FillRegion || decode_fill(words).is_some()),
                "a seed's {op:?} is refused by its decoder"
            );
            ops.push(op);
        }
        for op in [
            MemmgrOp::Request,
            MemmgrOp::Release,
            MemmgrOp::SealObject,
            MemmgrOp::CaptureChunks,
            MemmgrOp::ObjectRead,
            MemmgrOp::FillRegion,
            MemmgrOp::NodeCreate,
            MemmgrOp::Fault,
        ]
        {
            assert!(ops.contains(&op), "no seed reaches {op:?}");
        }
        for refusal in [
            Refusal::WrongKind,
            Refusal::MissingRight,
            Refusal::WordCount,
            Refusal::CapCount,
        ]
        {
            assert!(
                refusals.contains(&refusal),
                "no seed is refused {refusal:?}"
            );
        }
    }
}
