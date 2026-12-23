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

/// Bytes in a page.
const PAGE: u64 = 4096;

/// Whether the image whose `PT_LOAD` segments are `segments`, each its
/// unbiased address and its size in memory, is one procmgr loads: at most
/// [`LOAD_SEGMENTS_MAX`] segments, of at most [`IMAGE_PAGES_MAX`] pages
/// together, a page two segments touch counted for each. Reads no segment
/// past the first that takes the image over a bound.
///
/// # Errors
/// `INVALID_ELF` past either bound, and for a segment whose end overflows.
pub fn check(segments: impl IntoIterator<Item = (u64, u64)>) -> Result<(), u64>
{
    let mut room = IMAGE_PAGES_MAX;
    for (index, (vaddr, memsz)) in segments.into_iter().enumerate()
    {
        room = pages(vaddr, memsz)
            .filter(|_| index < LOAD_SEGMENTS_MAX)
            .and_then(|pages| room.checked_sub(pages))
            .ok_or(ipc::procmgr_errors::INVALID_ELF)?;
    }
    Ok(())
}

/// The pages the `memsz` bytes at `vaddr` touch; `None` when they do not
/// end in the address space.
const fn pages(vaddr: u64, memsz: u64) -> Option<u64>
{
    if memsz == 0
    {
        return Some(0);
    }
    let Some(end) = vaddr.checked_add(memsz)
    else
    {
        return None;
    };
    Some(end.div_ceil(PAGE).saturating_sub(vaddr / PAGE))
}

#[cfg(test)]
mod tests
{
    use super::*;

    const REFUSED: Result<(), u64> = Err(ipc::procmgr_errors::INVALID_ELF);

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
        let segments = |count: usize| core::iter::repeat_n((PAGE, 1), count);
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
}
