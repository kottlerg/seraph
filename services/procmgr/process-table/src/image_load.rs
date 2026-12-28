// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/image_load.rs

//! The bounds on the image of a child, checked from its program headers
//! before its segments are loaded. By then the create has read the image and
//! registered the child with memmgr; a refusal retires the registration. An
//! image's headers are its author's to write, an agent's as much as a signed
//! binary's, and a segment's size in memory costs its file nothing, so what a
//! load costs procmgr is bounded here and not by the file's size: its lists of
//! the segments and of a segment's pages, the capability its `CSpace` holds of
//! each page of the segment being loaded, and the pass over the relocation
//! table each writable segment takes.

/// The most `PT_LOAD` segments of an image a child is created from
/// (docs/limits.md § 2.4 Userspace Compile-Time Constants).
pub const LOAD_SEGMENTS_MAX: usize = 64;

/// The most pages the `PT_LOAD` segments of an image a child is created from
/// take in memory together: 64 MiB (docs/limits.md § 2.4 Userspace
/// Compile-Time Constants).
pub const IMAGE_PAGES_MAX: u64 = 16_384;

use ipc::procmgr_errors::INVALID_ELF;

/// Bytes in a page.
const PAGE: u64 = 4096;

/// A `PT_LOAD` segment as [`check`] judges it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Segment
{
    /// Its unbiased address.
    pub vaddr: u64,
    /// Its size in memory.
    pub memsz: u64,
    /// Whether its header asks for write access.
    pub writable: bool,
    /// Whether its header asks for execute access.
    pub executable: bool,
}

/// Whether the image whose `PT_LOAD` segments are `segments` is one procmgr
/// loads: at most [`LOAD_SEGMENTS_MAX`] segments, of at most
/// [`IMAGE_PAGES_MAX`] pages together, no page touched by two, and none both
/// writable and executable. A page of two segments would hold the bytes and
/// the protection of the one loaded last, and no page of a process is both
/// writable and executable (docs/memory-model.md § W^X Enforcement), so a
/// segment that asks for both would lose one without a word.
/// Reads no segment past the first it refuses.
///
/// # Errors
/// `INVALID_ELF` past either bound, for a segment whose end overflows, for
/// one that touches a page of another, and for one both writable and
/// executable, an empty one included.
pub fn check(segments: impl IntoIterator<Item = Segment>) -> Result<(), u64>
{
    let mut room = IMAGE_PAGES_MAX;
    // The pages of the segments read so far, `(0, 0)` for an empty one, which
    // meets none.
    let mut read = [(0u64, 0u64); LOAD_SEGMENTS_MAX];
    for (index, segment) in segments.into_iter().enumerate()
    {
        if segment.writable && segment.executable
        {
            return Err(INVALID_ELF);
        }
        let (first, end) = pages(segment.vaddr, segment.memsz).ok_or(INVALID_ELF)?;
        let (before, rest) = read.split_at_mut_checked(index).ok_or(INVALID_ELF)?;
        let slot = rest.first_mut().ok_or(INVALID_ELF)?;
        if before.iter().any(|&(f, e)| f < end && first < e)
        {
            return Err(INVALID_ELF);
        }
        *slot = (first, end);
        room = room
            .checked_sub(end.saturating_sub(first))
            .ok_or(INVALID_ELF)?;
    }
    Ok(())
}

/// The pages `[first, end)` the `memsz` bytes at `vaddr` touch, `(0, 0)` for
/// none; `None` when they do not end in the address space.
const fn pages(vaddr: u64, memsz: u64) -> Option<(u64, u64)>
{
    if memsz == 0
    {
        return Some((0, 0));
    }
    let Some(end) = vaddr.checked_add(memsz)
    else
    {
        return None;
    };
    Some((vaddr / PAGE, end.div_ceil(PAGE)))
}

#[cfg(test)]
mod tests
{
    use super::*;

    const REFUSED: Result<(), u64> = Err(INVALID_ELF);

    /// [`super::check`] of read-only segments at these addresses and sizes.
    fn check(segments: impl IntoIterator<Item = (u64, u64)>) -> Result<(), u64>
    {
        super::check(segments.into_iter().map(|(vaddr, memsz)| Segment {
            vaddr,
            memsz,
            ..Segment::default()
        }))
    }

    // Defect caught: a segment whose size in memory no file backs, loaded
    // page by page into lists and capabilities of procmgr's own until a
    // failed allocation ends procmgr, and every process with it.
    #[test]
    fn an_image_is_loaded_only_within_its_page_bound()
    {
        let most = IMAGE_PAGES_MAX * PAGE;
        assert_eq!(check([(0x20_0000, most)]), Ok(()));
        assert_eq!(check([(0x20_0000, most + 1)]), REFUSED);
        assert_eq!(check([(0x20_0001, most)]), REFUSED, "one more page touched");
        assert_eq!(check([(0, most), (most, 0)]), Ok(()), "an empty segment");
        assert_eq!(check([(0, most), (most, 1)]), REFUSED, "of all segments");
        // A fully linked image is placed by no span check, so any size
        // reaches this one.
        assert_eq!(check([(PAGE, 1 << 46)]), REFUSED);
        assert_eq!(check([(PAGE, u64::MAX)]), REFUSED);
        assert_eq!(check([(u64::MAX, 1)]), REFUSED);
    }

    // Defect caught: a file of nothing but program headers, for each of which
    // procmgr keeps a record and passes over the relocation table.
    #[test]
    fn an_image_is_loaded_only_within_its_segment_bound()
    {
        let segments = |count: usize| (1..=count as u64).map(|page| (page * PAGE, 1));
        assert_eq!(check(segments(0)), Ok(()));
        assert_eq!(check(segments(LOAD_SEGMENTS_MAX)), Ok(()));
        assert_eq!(check(segments(LOAD_SEGMENTS_MAX + 1)), REFUSED);
        // An empty segment is one of the list's too, and none is read past
        // the bound.
        let mut read = 0;
        let endless = core::iter::from_fn(|| {
            read += 1;
            Some((0, 0))
        });
        assert_eq!(check(endless), REFUSED);
        assert_eq!(read, LOAD_SEGMENTS_MAX + 1);
    }

    // Defect caught: an image with two segments on one page, loaded with the
    // bytes and the protection of the second over the first's.
    #[test]
    fn an_image_with_two_segments_on_one_page_is_refused()
    {
        assert_eq!(check([(0, 0x1800), (0x2000, 0x1000)]), Ok(()));
        assert_eq!(check([(0x2000, 0x1000), (0, 0x2000)]), Ok(()), "any order");
        assert_eq!(check([(0, 0x1800), (0x1800, 0x100)]), REFUSED);
        assert_eq!(check([(0x1800, 0x100), (0, 0x1800)]), REFUSED);
        assert_eq!(check([(0, 0x3000), (0x1000, 1)]), REFUSED, "within another");
        // An empty segment touches no page.
        assert_eq!(check([(0, 0x1800), (0x1800, 0), (0, 0)]), Ok(()));
    }

    // Defect caught: an image with a writable and executable segment, loaded
    // with one of the two accesses it asked for.
    #[test]
    fn an_image_with_a_writable_and_executable_segment_is_refused()
    {
        let segment = |vaddr, writable, executable| Segment {
            vaddr,
            memsz: PAGE,
            writable,
            executable,
        };
        let (text, data) = (segment(PAGE, false, true), segment(2 * PAGE, true, false));
        assert_eq!(super::check([text, data]), Ok(()));
        let both = segment(3 * PAGE, true, true);
        assert_eq!(super::check([both]), REFUSED);
        assert_eq!(super::check([text, data, both]), REFUSED);
        let empty = Segment { memsz: 0, ..both };
        assert_eq!(super::check([empty]), REFUSED);
    }
}
