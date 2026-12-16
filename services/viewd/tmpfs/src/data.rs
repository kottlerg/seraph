// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/tmpfs/src/data.rs

//! A file's data: whole data pages, found through the file's map, and the
//! bytes read and written in them.
//!
//! A file's map has a depth: 0 holds no page; 1 holds page 0 in the file's
//! record; 2 holds an index page of [`INDEX_ENTRIES`] data-page slots; 3
//! holds a top page of [`TOP_ENTRIES`] index pages. A slot is three words:
//! the data page's number with [`PRESENT`] set, and its source's two words;
//! a slot of zero words is a hole, which reads as zeros. Index and top pages
//! are record pages of the tree's source, whose first
//! `fs_session::paged::SOURCE_WORDS` words are the source's.

use fs_session::page::{PAGE_WORDS, Page};
use fs_session::paged::{SOURCE_WORDS, USE_WORDS};

use crate::DataPage;

/// Bytes of a data page.
pub const PAGE_BYTES: usize = PAGE_WORDS * 8;

/// Data-page slots of an index page: three words each.
pub(crate) const INDEX_ENTRIES: usize = USE_WORDS / 3;

/// Index pages of a top page: one word each.
pub(crate) const TOP_ENTRIES: usize = USE_WORDS;

/// The most pages a file holds: a full top page of full index pages, about
/// 338 MiB.
pub const FILE_PAGES_MAX: usize = INDEX_ENTRIES * TOP_ENTRIES;

/// The bit of a slot's or a top entry's first word that marks it held.
const PRESENT: u64 = 1 << 32;

/// The words of a slot holding `page`.
pub(crate) const fn slot_words(page: DataPage) -> [u64; 3]
{
    [page.no as u64 | PRESENT, page.words[0], page.words[1]]
}

/// The page a slot's words hold; `None` for a hole.
pub(crate) fn slot_page(words: [u64; 3]) -> Option<DataPage>
{
    if words[0] & PRESENT == 0
    {
        return None;
    }
    Some(DataPage {
        no: u32::try_from(words[0] & 0xFFFF_FFFF).ok()?,
        words: [words[1], words[2]],
    })
}

/// The word of a top entry naming index page `no`.
pub(crate) const fn top_word(no: u32) -> u64
{
    no as u64 | PRESENT
}

/// The index page a top entry names; `None` when it names none.
pub(crate) fn top_page(word: u64) -> Option<u32>
{
    if word & PRESENT == 0
    {
        return None;
    }
    u32::try_from(word & 0xFFFF_FFFF).ok()
}

/// The least depth of a map that holds `pages` pages; `None` past
/// [`FILE_PAGES_MAX`].
pub(crate) const fn depth_for(pages: usize) -> Option<u8>
{
    if pages == 0
    {
        Some(0)
    }
    else if pages == 1
    {
        Some(1)
    }
    else if pages <= INDEX_ENTRIES
    {
        Some(2)
    }
    else if pages <= FILE_PAGES_MAX
    {
        Some(3)
    }
    else
    {
        None
    }
}

/// Where page `k` of a file lies in a map of `depth`: the top entry and
/// the slot in its index page (the top entry 0 below depth 3); `None` when
/// the map does not reach it.
pub(crate) const fn locate(depth: u8, k: usize) -> Option<(usize, usize)>
{
    match depth
    {
        1 if k == 0 => Some((0, 0)),
        2 if k < INDEX_ENTRIES => Some((0, k)),
        3 if k < FILE_PAGES_MAX => Some((k / INDEX_ENTRIES, k % INDEX_ENTRIES)),
        _ => None,
    }
}

/// The words of slot `e` of index page `page`.
pub(crate) fn index_slot(page: &Page, e: usize) -> [u64; 3]
{
    let mut words = [0; 3];
    let at = SOURCE_WORDS.saturating_add(e.saturating_mul(3));
    if e < INDEX_ENTRIES
        && let Some(src) = page.0.get(at..at.saturating_add(3))
    {
        words.copy_from_slice(src);
    }
    words
}

/// Set slot `e` of index page `page` to `words`.
pub(crate) fn set_index_slot(page: &mut Page, e: usize, words: [u64; 3])
{
    let at = SOURCE_WORDS.saturating_add(e.saturating_mul(3));
    if e < INDEX_ENTRIES
        && let Some(dst) = page.0.get_mut(at..at.saturating_add(3))
    {
        dst.copy_from_slice(&words);
    }
}

/// Entry `t` of top page `page`.
pub(crate) fn top_entry(page: &Page, t: usize) -> u64
{
    if t >= TOP_ENTRIES
    {
        return 0;
    }
    page.0
        .get(SOURCE_WORDS.saturating_add(t))
        .copied()
        .unwrap_or(0)
}

/// Set entry `t` of top page `page` to `word`.
pub(crate) fn set_top_entry(page: &mut Page, t: usize, word: u64)
{
    if t < TOP_ENTRIES
        && let Some(w) = page.0.get_mut(SOURCE_WORDS.saturating_add(t))
    {
        *w = word;
    }
}

/// Write byte `b` at byte `pos` of `page`.
fn put_byte(page: &mut Page, pos: usize, b: u8)
{
    if let Some(word) = page.0.get_mut(pos / 8)
    {
        let shift = (pos & 7).wrapping_mul(8);
        *word = (*word & !(0xFF << shift)) | (u64::from(b) << shift);
    }
}

/// Byte `pos` of `page`.
fn get_byte(page: &Page, pos: usize) -> u8
{
    page.0
        .get(pos / 8)
        .and_then(|w| w.to_le_bytes().get(pos % 8).copied())
        .unwrap_or(0)
}

/// Copy `bytes` into `page` from byte `at`; the bytes past the page's end
/// are not written.
pub(crate) fn copy_in(page: &mut Page, at: usize, bytes: &[u8])
{
    let len = bytes.len().min(PAGE_BYTES.saturating_sub(at));
    let mut pos = at;
    let mut rest = bytes.get(..len).unwrap_or_default();
    while !pos.is_multiple_of(8)
        && let Some((&b, tail)) = rest.split_first()
    {
        put_byte(page, pos, b);
        pos = pos.saturating_add(1);
        rest = tail;
    }
    let (chunks, tail) = rest.as_chunks::<8>();
    for chunk in chunks
    {
        if let Some(word) = page.0.get_mut(pos / 8)
        {
            *word = u64::from_le_bytes(*chunk);
        }
        pos = pos.saturating_add(8);
    }
    for &b in tail
    {
        put_byte(page, pos, b);
        pos = pos.saturating_add(1);
    }
}

/// Copy the bytes of `page` from byte `at` into `out`; the part of `out`
/// past the page's end is not written.
pub(crate) fn copy_out(page: &Page, at: usize, out: &mut [u8])
{
    let len = out.len().min(PAGE_BYTES.saturating_sub(at));
    for (i, b) in out.iter_mut().take(len).enumerate()
    {
        *b = get_byte(page, at.saturating_add(i));
    }
}

/// Zero the bytes of `page` from byte `at` to its end.
pub(crate) fn zero_from(page: &mut Page, at: usize)
{
    let mut pos = at.min(PAGE_BYTES);
    while !pos.is_multiple_of(8) && pos < PAGE_BYTES
    {
        put_byte(page, pos, 0);
        pos = pos.saturating_add(1);
    }
    if let Some(words) = page.0.get_mut(pos / 8..)
    {
        words.fill(0);
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn bytes_copied_in_at_any_offset_read_back_and_leave_the_rest()
    {
        let mut page = Page::zeroed();
        let bytes: Vec<u8> = (1..=21).collect();
        copy_in(&mut page, 5, &bytes);
        let mut out = [0u8; 30];
        copy_out(&page, 0, &mut out);
        assert_eq!(&out[..5], &[0; 5]);
        assert_eq!(&out[5..26], &bytes[..]);
        assert_eq!(&out[26..], &[0; 4]);
        // A copy past the page's end writes only what fits.
        copy_in(&mut page, PAGE_BYTES - 3, &[9, 9, 9, 9, 9]);
        let mut tail = [0u8; 8];
        copy_out(&page, PAGE_BYTES - 3, &mut tail);
        assert_eq!(tail, [9, 9, 9, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn zeroing_from_an_offset_clears_only_the_tail()
    {
        let mut page = Page::zeroed();
        copy_in(&mut page, 0, &[0xAA; PAGE_BYTES]);
        zero_from(&mut page, 13);
        let mut out = [0u8; 16];
        copy_out(&page, 8, &mut out);
        assert_eq!(
            out,
            [
                0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
            ]
        );
        let mut last = [1u8; 1];
        copy_out(&page, PAGE_BYTES - 1, &mut last);
        assert_eq!(last, [0]);
    }

    #[test]
    fn a_map_locates_each_page_at_the_least_depth_that_holds_it()
    {
        assert_eq!(depth_for(0), Some(0));
        assert_eq!(depth_for(1), Some(1));
        assert_eq!(depth_for(2), Some(2));
        assert_eq!(depth_for(INDEX_ENTRIES), Some(2));
        assert_eq!(depth_for(INDEX_ENTRIES + 1), Some(3));
        assert_eq!(depth_for(FILE_PAGES_MAX), Some(3));
        assert_eq!(depth_for(FILE_PAGES_MAX + 1), None);
        assert_eq!(locate(1, 1), None);
        assert_eq!(locate(2, INDEX_ENTRIES), None);
        assert_eq!(locate(3, INDEX_ENTRIES), Some((1, 0)));
        assert_eq!(
            locate(3, FILE_PAGES_MAX - 1),
            Some((TOP_ENTRIES - 1, INDEX_ENTRIES - 1))
        );
        assert_eq!(locate(3, FILE_PAGES_MAX), None);
        assert_eq!(locate(0, 0), None);
    }

    #[test]
    fn a_slot_holds_its_page_and_a_zero_slot_is_a_hole()
    {
        let page = DataPage {
            no: u32::MAX,
            words: [7, 8],
        };
        assert_eq!(slot_page(slot_words(page)), Some(page));
        assert_eq!(slot_page([0; 3]), None);
        assert_eq!(top_page(top_word(0)), Some(0));
        assert_eq!(top_page(0), None);
    }
}

#[cfg(kani)]
mod proofs
{
    use super::*;

    /// Every page of a file within the bound lies in the map of the least
    /// depth that holds the file, in a top entry and a slot within their
    /// pages; no other map holds it. Loop-free: no unwind bound.
    #[kani::proof]
    fn every_page_lies_in_one_place_of_its_map()
    {
        let pages: usize = kani::any();
        kani::assume(pages >= 1 && pages <= FILE_PAGES_MAX);
        let k: usize = kani::any();
        kani::assume(k < pages);
        let depth = depth_for(pages).expect("within the bound");
        let (t, e) = locate(depth, k).expect("the map reaches every page");
        assert!(t < TOP_ENTRIES && e < INDEX_ENTRIES);
        assert_eq!(t * INDEX_ENTRIES + e, k);
        assert!(depth_for(FILE_PAGES_MAX + 1).is_none());
    }

    /// A slot reads back the page it was made of, whatever its number and
    /// words, and the zero slot reads as a hole. Loop-free.
    #[kani::proof]
    fn a_slot_round_trips()
    {
        let page = DataPage {
            no: kani::any(),
            words: [kani::any(), kani::any()],
        };
        assert_eq!(slot_page(slot_words(page)), Some(page));
        assert_eq!(slot_page([0, kani::any(), kani::any()]), None);
    }

    /// A copy of up to 16 bytes at any offset writes exactly the bytes within
    /// the page: each reads back, and the bytes around them keep their
    /// values. The unwind bound of 17 covers the 16-byte copy's loops of at
    /// most 16 rounds and the check's.
    #[kani::proof]
    #[kani::unwind(17)]
    fn a_copy_writes_its_bytes_and_no_other()
    {
        let mut page = Page::zeroed();
        let at: usize = kani::any();
        kani::assume(at <= PAGE_BYTES);
        let len: usize = kani::any();
        kani::assume(len <= 16);
        let bytes: [u8; 16] = kani::any();
        copy_in(&mut page, at, &bytes[..len]);
        let fits = len.min(PAGE_BYTES - at);
        let probe: usize = kani::any();
        kani::assume(probe < PAGE_BYTES);
        let expected = if probe >= at && probe < at + fits
        {
            bytes[probe - at]
        }
        else
        {
            0
        };
        assert_eq!(get_byte(&page, probe), expected);
    }
}
