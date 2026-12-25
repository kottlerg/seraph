// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/memmgr_requests.rs

//! The decoders of memmgr's requests of a variable length: the region ids a
//! `RELEASE_MEMORY_CAPS` or a `SEAL_OBJECT` names ([`region_ids`]), and the
//! words of a `CAPTURE_CHUNKS` ([`decode_capture`]), an `OBJECT_READ`
//! ([`decode_object_read`]) and a `FILL_REGION` ([`decode_fill`]). Each takes
//! the words of a request the gate admitted
//! ([`memmgr_labels::TABLE`](crate::memmgr_labels::TABLE)), and the count of
//! its capabilities where the words describe them, and refuses words that are
//! more or fewer than the request's own fields call for. Whether a named
//! process, region or object exists is memmgr's to check. Specified in
//! `services/memmgr/docs/ipc-interface.md`.

// Under `rustc-dep-of-std` the crate root is `no_core`, and a submodule needs
// its own prelude import (see `recv_guard.rs`).
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use syscall_abi::PAGE_SIZE;

use crate::memmgr_capture::REQUEST_WORDS;
use crate::memmgr_labels;

/// The most chunks a `FILL_REGION` names
/// ([`memmgr_labels::FILL_CHUNKS`]).
pub const FILL_CHUNKS: usize = memmgr_labels::FILL_CHUNKS as usize;

/// The region ids `words` name: `words[0]` their count, and exactly as many
/// words after it. `None` when the count is not the words after it.
#[must_use]
pub fn region_ids(words: &[u64]) -> Option<&[u64]>
{
    let (&count, ids) = words.split_first()?;
    (count == ids.len() as u64).then_some(ids)
}

/// A `CAPTURE_CHUNKS` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CaptureRequest<'a>
{
    /// The memmgr badge of the process to describe.
    pub process: u64,
    /// Where the walk starts, page-aligned.
    pub cursor: u64,
    /// Where it ends, past the cursor, page-aligned.
    pub end: u64,
    /// Whether to count the pages alone (`CAPTURE_COUNT`).
    pub count: bool,
    /// Whether the last capability is the image's object handle
    /// (`CAPTURE_IMAGE`).
    pub image: bool,
    /// The page offset into the first destination capability.
    pub offset: u64,
    /// The destination pages of each destination capability: every one but the
    /// image's handle.
    pub pages: &'a [u64],
}

/// Read a `CAPTURE_CHUNKS` request of the data words `words` and `caps`
/// capabilities. `None` for a flag bit not defined, a cursor or an end off a
/// page or an end not past the cursor, no capability with `CAPTURE_IMAGE`,
/// and, past the four words, anything but nothing and no destination with
/// `CAPTURE_COUNT`, or without it the offset and one page count for each
/// destination capability.
#[must_use]
pub fn decode_capture(words: &[u64], caps: usize) -> Option<CaptureRequest<'_>>
{
    let (&[process, cursor, end, flags], rest) = words.split_first_chunk()?;
    let known = memmgr_labels::CAPTURE_COUNT | memmgr_labels::CAPTURE_IMAGE;
    if flags & !known != 0
        || end <= cursor
        || !cursor.is_multiple_of(PAGE_SIZE)
        || !end.is_multiple_of(PAGE_SIZE)
    {
        return None;
    }
    let count = flags & memmgr_labels::CAPTURE_COUNT != 0;
    let image = flags & memmgr_labels::CAPTURE_IMAGE != 0;
    let dest = caps.checked_sub(usize::from(image))?;
    let (offset, pages) = if count
    {
        (0, rest)
    }
    else
    {
        let (&offset, pages) = rest.split_first()?;
        (offset, pages)
    };
    if pages.len() != dest || (count && dest != 0)
    {
        return None;
    }
    Some(CaptureRequest {
        process,
        cursor,
        end,
        count,
        image,
        offset,
        pages,
    })
}

const _: () = core::assert!(REQUEST_WORDS == 5);

/// An `OBJECT_READ` request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectRead<'a>
{
    /// The first object page to copy.
    pub first: u64,
    /// The page offset into the first destination capability.
    pub offset: u64,
    /// The destination pages of each destination capability: every one but the
    /// first, the object handle.
    pub pages: &'a [u64],
}

/// Read an `OBJECT_READ` request of the data words `words` and `caps`
/// capabilities: the first page, the offset, then one page count for each
/// capability after the object handle. `None` for fewer or more words, or no
/// capability.
#[must_use]
pub fn decode_object_read(words: &[u64], caps: usize) -> Option<ObjectRead<'_>>
{
    let (&[first, offset], pages) = words.split_first_chunk()?;
    (pages.len() == caps.checked_sub(1)?).then_some(ObjectRead {
        first,
        offset,
        pages,
    })
}

/// One chunk of a `FILL_REGION` request.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FillChunk
{
    /// The chunk's base.
    pub va: u64,
    /// Its pages to back, bit `j` for page `j`.
    pub mask: u16,
    /// The object page its first named page takes.
    pub first: u64,
}

impl FillChunk
{
    /// The runs of consecutive pages `mask` names, each as its first page,
    /// its end and the object page its first page takes, in page order.
    pub fn runs(&self) -> impl Iterator<Item = (u32, u32, u64)> + '_
    {
        let mut at = 0u32;
        let mut taken = 0u64;
        core::iter::from_fn(move || {
            let rest = u32::from(self.mask).checked_shr(at).unwrap_or(0);
            if rest == 0
            {
                return None;
            }
            let first = at.saturating_add(rest.trailing_zeros());
            let len = rest
                .checked_shr(rest.trailing_zeros())
                .unwrap_or(0)
                .trailing_ones();
            let end = first.saturating_add(len);
            let object = self.first.saturating_add(taken);
            taken = taken.saturating_add(u64::from(len));
            at = end;
            Some((first, end, object))
        })
    }
}

/// A `FILL_REGION` request: each page a chunk's mask names takes the next
/// object page, in chunk and page order, as a snapshot's chunk descriptors lay
/// out the pages they wrote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FillRequest
{
    chunks: [FillChunk; FILL_CHUNKS],
    len: usize,
    end: u64,
}

impl FillRequest
{
    /// The chunks, in ascending order.
    #[must_use]
    pub fn chunks(&self) -> &[FillChunk]
    {
        self.chunks.get(..self.len).unwrap_or(&[])
    }

    /// The object page past the last one a named page takes.
    #[must_use]
    pub const fn object_end(&self) -> u64
    {
        self.end
    }
}

/// Read a `FILL_REGION` request of the data words `words`: the first object
/// page, the count of chunks, then two words a chunk, its base and its mask,
/// and no more. `None` for a count of 0 or past [`FILL_CHUNKS`], a base off a
/// page or not above the one before, a mask past 16 bits, or object pages that
/// overflow; that a base is a chunk's and its mask inside the chunk is
/// memmgr's to check against the region.
#[must_use]
pub fn decode_fill(words: &[u64]) -> Option<FillRequest>
{
    let (&[first, count], rest) = words.split_first_chunk()?;
    let (pairs, odd) = rest.as_chunks::<2>();
    if !odd.is_empty()
        || pairs.is_empty()
        || pairs.len() > FILL_CHUNKS
        || count != pairs.len() as u64
    {
        return None;
    }
    let mut chunks = [FillChunk::default(); FILL_CHUNKS];
    let mut next = first;
    let mut floor: Option<u64> = None;
    for (chunk, &[va, mask]) in chunks.iter_mut().zip(pairs)
    {
        let mask = u16::try_from(mask).ok()?;
        if !va.is_multiple_of(PAGE_SIZE) || floor.is_some_and(|f| va <= f)
        {
            return None;
        }
        floor = Some(va);
        *chunk = FillChunk {
            va,
            mask,
            first: next,
        };
        next = next.checked_add(u64::from(mask.count_ones()))?;
    }
    Some(FillRequest {
        chunks,
        len: pairs.len(),
        end: next,
    })
}

#[cfg(kani)]
mod proofs
{
    //! The contract of the decoders (`crate::property`), on every request of
    //! up to the most words each takes and one more.

    use crate::property;

    /// Any words, up to `N` of them, handed to `check`.
    fn any_words<const N: usize>(check: impl FnOnce(&[u64]))
    {
        let words: [u64; N] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= N);
        check(&words[..len]);
    }

    /// The ids of every request of up to 4 words are read exactly. The longest
    /// loop is the compare of 3 ids, byte by byte (`memcmp`), so an unwind
    /// bound of 26 covers it.
    #[kani::proof]
    #[kani::unwind(26)]
    fn every_id_list_is_read_exactly()
    {
        any_words::<4>(property::memmgr::region_ids_hold);
    }

    /// Every `CAPTURE_CHUNKS` request of up to 10 words and any capability
    /// count is read exactly. The longest loop is the compare of 5 page counts,
    /// byte by byte (`memcmp`), so an unwind bound of 42 covers it.
    #[kani::proof]
    #[kani::unwind(42)]
    fn every_capture_request_is_read_exactly()
    {
        any_words::<10>(|words| property::memmgr::capture_request_holds(words, kani::any()));
    }

    /// Every `OBJECT_READ` request of up to 6 words and any capability count
    /// is read exactly. The longest loop is the compare of 4 page counts, byte
    /// by byte (`memcmp`), so an unwind bound of 34 covers it.
    #[kani::proof]
    #[kani::unwind(34)]
    fn every_object_read_is_read_exactly()
    {
        any_words::<6>(|words| property::memmgr::object_read_holds(words, kani::any()));
    }

    /// Every `FILL_REGION` request of up to 11 words is read exactly. The
    /// longest loop is the walk of the 4 chunks, so an unwind bound of 6 covers
    /// it.
    #[kani::proof]
    #[kani::unwind(6)]
    fn every_fill_request_is_read_exactly()
    {
        any_words::<11>(property::memmgr::fill_request_holds);
    }

    /// The runs of every mask name its pages in order, each taking the next
    /// object page. The longest loop is the walk of the mask's 16 pages, so an
    /// unwind bound of 18 covers it.
    #[kani::proof]
    #[kani::unwind(18)]
    fn every_mask_is_split_into_its_runs()
    {
        property::memmgr::fill_runs_hold(kani::any(), kani::any());
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use std::vec::Vec;

    use super::*;

    // Defect caught: a count read past the words that arrived, or words past
    // the count ignored.
    #[test]
    fn an_id_list_is_its_count_and_as_many_ids()
    {
        assert_eq!(region_ids(&[2, 7, 8]), Some(&[7, 8][..]));
        assert_eq!(region_ids(&[0]), Some(&[][..]));
        assert_eq!(region_ids(&[]), None);
        assert_eq!(region_ids(&[3, 7, 8]), None);
        assert_eq!(region_ids(&[1, 7, 8]), None);
        assert_eq!(region_ids(&[u64::MAX, 7]), None);
    }

    // Defect caught: a destination capability with no page count, or a page
    // count with no capability, taken as a destination.
    #[test]
    fn a_capture_request_has_a_page_count_for_each_destination()
    {
        let copy = decode_capture(&[9, 0x1000, 0x3000, 0, 2, 5, 6], 2).unwrap();
        assert_eq!((copy.process, copy.cursor, copy.end), (9, 0x1000, 0x3000));
        assert_eq!((copy.count, copy.image, copy.offset), (false, false, 2));
        assert_eq!(copy.pages, [5, 6]);
        let image = memmgr_labels::CAPTURE_IMAGE;
        let words = [9, 0, 0x1000, image, 0, 5];
        let with_image = decode_capture(&words, 2).unwrap();
        assert!(with_image.image && with_image.pages == [5]);
        assert!(decode_capture(&[9, 0, 0x1000, image, 0], 0).is_none());
        assert!(decode_capture(&[9, 0, 0x1000, 0, 0, 5], 2).is_none());
        assert!(decode_capture(&[9, 0, 0x1000, 0, 0, 5], 0).is_none());
        assert!(decode_capture(&[9, 0, 0x1000, 0], 0).is_none());
    }

    #[test]
    fn a_capture_count_names_no_destination()
    {
        let count = memmgr_labels::CAPTURE_COUNT;
        let both = count | memmgr_labels::CAPTURE_IMAGE;
        assert!(decode_capture(&[9, 0, 0x1000, count], 0).unwrap().count);
        assert!(decode_capture(&[9, 0, 0x1000, both], 1).unwrap().image);
        assert!(decode_capture(&[9, 0, 0x1000, count], 1).is_none());
        assert!(decode_capture(&[9, 0, 0x1000, count, 0], 0).is_none());
        assert!(decode_capture(&[9, 0, 0x1000, count, 5], 1).is_none());
    }

    #[test]
    fn a_capture_range_or_flag_out_of_form_is_refused()
    {
        assert!(decode_capture(&[9, 0x1000, 0x1000, 0, 0], 0).is_none());
        assert!(decode_capture(&[9, 0x1001, 0x2000, 0, 0], 0).is_none());
        assert!(decode_capture(&[9, 0, 0x1fff, 0, 0], 0).is_none());
        assert!(decode_capture(&[9, 0, 0x1000, 4, 0], 0).is_none());
    }

    #[test]
    fn an_object_read_has_a_page_count_for_each_destination()
    {
        let read = decode_object_read(&[3, 1, 8, 9], 3).unwrap();
        assert_eq!((read.first, read.offset), (3, 1));
        assert_eq!(read.pages, [8, 9]);
        assert_eq!(decode_object_read(&[0, 0], 1).unwrap().pages, [0u64; 0]);
        assert!(decode_object_read(&[0, 0], 0).is_none());
        assert!(decode_object_read(&[0, 0], 2).is_none());
        assert!(decode_object_read(&[0, 0, 8], 1).is_none());
        assert!(decode_object_read(&[0], 1).is_none());
    }

    #[test]
    fn each_named_page_takes_the_next_object_page_in_chunk_and_page_order()
    {
        let fill = decode_fill(&[7, 3, 0x10000, 0b1001, 0x30000, 0xFFFF, 0x50000, 0]).unwrap();
        assert_eq!(fill.object_end(), 25);
        let named: Vec<_> = fill
            .chunks()
            .iter()
            .map(|c| (c.va, c.mask, c.first))
            .collect();
        assert_eq!(
            named,
            [(0x10000, 0b1001, 7), (0x30000, 0xFFFF, 9), (0x50000, 0, 25)]
        );
        let runs = |i: usize| fill.chunks()[i].runs().collect::<Vec<_>>();
        assert_eq!(runs(0), [(0, 1, 7), (3, 4, 8)]);
        assert_eq!(runs(1), [(0, 16, 9)]);
        assert_eq!(runs(2), []);
        let mixed = FillChunk {
            va: 0,
            mask: 0b0111_0000_1100_0010,
            first: 100,
        };
        let runs: Vec<_> = mixed.runs().collect();
        assert_eq!(runs, [(1, 2, 100), (6, 8, 101), (12, 15, 103)]);
    }

    #[test]
    fn a_fill_out_of_order_off_a_page_or_past_its_bounds_is_refused()
    {
        assert!(decode_fill(&[0, 0]).is_none());
        assert!(decode_fill(&[0, 5, 0, 1, 0x1000, 1, 0x2000, 1, 0x3000, 1, 0x4000, 1]).is_none());
        assert!(decode_fill(&[0, 2, 0x10000, 1]).is_none());
        assert!(decode_fill(&[0, 1, 0x10000, 1, 0x20000, 1]).is_none());
        assert!(decode_fill(&[0, 1, 0x10000, 1, 0]).is_none());
        assert!(decode_fill(&[0, 2, 0x20000, 1, 0x10000, 1]).is_none());
        assert!(decode_fill(&[0, 2, 0x10000, 1, 0x10000, 1]).is_none());
        assert!(decode_fill(&[0, 1, 0x10001, 1]).is_none());
        assert!(decode_fill(&[0, 1, 0x10000, 0x1_0000]).is_none());
        assert!(decode_fill(&[u64::MAX, 1, 0x10000, 1]).is_none());
        assert!(decode_fill(&[u64::MAX, 1, 0x10000, 0]).is_some());
    }
}
