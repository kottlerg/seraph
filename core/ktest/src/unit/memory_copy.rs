// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/unit/memory_copy.rs

//! Tier 1 tests for `SYS_MEMORY_COPY`: the kernel copies pages of one Memory
//! cap into pages of another through its direct map.
//!
//! Covers the copy itself (a range that crosses batch boundaries holds the
//! source's pages and every page around it keeps its pattern), the
//! short-count contract of one call, the rights each side needs (the source
//! Map alone, the destination Map and Write), and the refusals, each of which
//! copies nothing: a zero count, a range past either cap's end or
//! overflowing, a range below either side's retype cursor, a deleted handle
//! on either side, and two ranges of one object that share a page. A copy
//! within one object whose ranges do not overlap succeeds. Pages a retype
//! used and freed read through the copy exactly as through a read-only
//! mapping of the source cap. The batches' interrupt windows are the loop
//! `SYS_MEMORY_ZERO` shares, which `unit::memory_zero` drives.
//!
//! Each case copies between pieces split off the top of `memory_base` and
//! merged back afterwards, the destination mapped at [`DST_VA`] to read its
//! bytes, the source at [`SRC_VA`] to fill it.

use syscall::{
    cap_create_cspace, cap_delete, cap_derive, cap_info, mem_map, mem_unmap, memory_copy,
    memory_copy_all, memory_merge, memory_split,
};
use syscall_abi::{
    CAP_INFO_MEMORY_SIZE, MAP_READ, MAP_WRITABLE, PAGE_SIZE, RIGHTS_MEM_MAP, RIGHTS_MEM_MAP_RW,
    RIGHTS_MEM_WRITE, SyscallError,
};

use crate::{TestContext, TestResult};

/// The scratch VA the destination piece is mapped at to read its bytes
/// (crate docs § Scratch VAs).
const DST_VA: u64 = 0x1_7C00_0000;
/// The scratch VA the source piece is mapped at (crate docs § Scratch VAs).
const SRC_VA: u64 = 0x1_7D00_0000;
/// Pages of each piece.
const PIECE_PAGES: u64 = 48;
/// The word every byte of a destination piece holds before a copy.
const PATTERN: u64 = 0xA5A5_5A5A_C3C3_3C3C;
/// The tag of the source's words: page `p` holds `SRC_TAG ^ p`.
const SRC_TAG: u64 = 0x5EED_0000_0000_0000;
/// `u64` words in a page.
const PAGE_WORDS: u64 = PAGE_SIZE / 8;

/// A Memory piece of [`PIECE_PAGES`] split off the top of `memory_base`,
/// mapped writable at `va` over its first `mapped` pages; unmapped and merged
/// back on drop.
struct Piece<'a>
{
    ctx: &'a TestContext,
    cap: u64,
    va: u64,
    mapped: u64,
}

impl<'a> Piece<'a>
{
    /// The piece, mapped over its first `mapped` pages, each word of page
    /// `p` holding `word(p)`.
    fn new(
        ctx: &'a TestContext,
        va: u64,
        mapped: u64,
        word: impl Fn(u64) -> u64,
    ) -> Result<Self, &'static str>
    {
        let size = cap_info(ctx.memory_base, CAP_INFO_MEMORY_SIZE)
            .map_err(|_| "memory_copy: cap_info(memory_base, SIZE) failed")?;
        let keep = size
            .checked_sub(PIECE_PAGES * PAGE_SIZE)
            .ok_or("memory_copy: memory_base is smaller than the piece")?;
        let cap = memory_split(ctx.memory_base, keep)
            .map_err(|_| "memory_copy: split the piece off memory_base failed")?;
        let mut piece = Self {
            ctx,
            cap,
            va,
            mapped: 0,
        };
        piece.map(mapped, MAP_WRITABLE)?;
        piece.fill(word);
        Ok(piece)
    }

    /// Map the piece's first `pages` pages at its VA with `prot`, the piece
    /// being unmapped.
    fn map(&mut self, pages: u64, prot: u64) -> Result<(), &'static str>
    {
        if pages > 0
        {
            // SAFETY: va is a scratch VA (crate docs § Scratch VAs), so the
            // span holds no Rust object or IPC page of ktest.
            unsafe { mem_map(self.cap, self.ctx.aspace_cap, self.va, 0, pages, prot) }
                .map_err(|_| "memory_copy: map the piece failed")?;
            self.mapped = pages;
        }
        Ok(())
    }

    /// Unmap the piece, so that a retype may carve its pages.
    fn unmap(&mut self) -> Result<(), &'static str>
    {
        if self.mapped > 0
        {
            // SAFETY: the span is the scratch mapping map made; no reference
            // into it is live.
            unsafe { mem_unmap(self.ctx.aspace_cap, self.va, self.mapped) }
                .map_err(|_| "memory_copy: unmap the piece failed")?;
            self.mapped = 0;
        }
        Ok(())
    }

    /// Write `word(p)` to every word of each mapped page `p`.
    fn fill(&self, word: impl Fn(u64) -> u64)
    {
        for page in 0..self.mapped
        {
            for i in 0..PAGE_WORDS
            {
                // SAFETY: the word lies in the piece's mapping at va, which no
                // reference covers.
                unsafe { self.word_ptr(page, i).write_volatile(word(page)) };
            }
        }
    }

    /// Word `i` of mapped page `page`.
    fn word(&self, page: u64, i: u64) -> u64
    {
        // SAFETY: as in fill; the mapping lives as long as self.
        unsafe { self.word_ptr(page, i).read_volatile() }
    }

    /// Whether every word of mapped pages `[first, end)` reads `word(p)` in
    /// page `p`.
    fn pages_read(&self, first: u64, end: u64, word: impl Fn(u64) -> u64) -> bool
    {
        (first..end.min(self.mapped))
            .all(|page| (0..PAGE_WORDS).all(|i| self.word(page, i) == word(page)))
    }

    /// The address of word `i` of mapped page `page`.
    fn word_ptr(&self, page: u64, i: u64) -> *mut u64
    {
        // Bounded: page < PIECE_PAGES and i < PAGE_WORDS, so the address lies
        // in the mapping.
        self.va
            .wrapping_add(page.wrapping_mul(PAGE_SIZE))
            .wrapping_add(i.wrapping_mul(8)) as *mut u64
    }
}

impl Drop for Piece<'_>
{
    fn drop(&mut self)
    {
        if self.unmap().is_err()
        {
            crate::log("memory_copy: unmapping a piece failed");
        }
        if memory_merge(self.ctx.memory_base, self.cap).is_err()
        {
            crate::log("memory_copy: a piece did not merge back into memory_base");
        }
    }
}

/// The source's word in page `p`.
fn src_word(page: u64) -> u64
{
    SRC_TAG ^ page
}

/// The destination piece filled with [`PATTERN`], and the source piece
/// filled with [`src_word`].
fn pieces(ctx: &TestContext) -> Result<(Piece<'_>, Piece<'_>), &'static str>
{
    let dst = Piece::new(ctx, DST_VA, PIECE_PAGES, |_| PATTERN)?;
    let src = Piece::new(ctx, SRC_VA, PIECE_PAGES, src_word)?;
    Ok((dst, src))
}

/// Copy `count` pages from source page `src_offset` to destination page
/// `dst_offset` in one call.
fn copy(dst: u64, dst_offset: u64, count: u64, src: u64, src_offset: u64) -> Result<u64, i64>
{
    // SAFETY: every destination piece's only mapping in ktest is its scratch
    // one, which no reference covers.
    unsafe { memory_copy(dst, dst_offset, count, src, src_offset) }
}

/// A copy of source pages 5 to 42 to destination pages 3 to 40 of 48-page
/// pieces, three batches of 16 pages and a part of one, holds the source's
/// pages in order, and every page around it keeps its pattern; a single call
/// returns a count of at least one page and at most the pages asked for, and
/// writes exactly that many pages from its first.
pub fn copies_the_range_and_nothing_else(ctx: &TestContext) -> TestResult
{
    let (dst, src) = pieces(ctx)?;
    // SAFETY: as in copy.
    unsafe { memory_copy_all(dst.cap, 3, 37, src.cap, 5) }
        .map_err(|_| "memory_copy: memory_copy_all failed")?;
    // Bounded: every page index here is below PIECE_PAGES, so no sum wraps.
    if !dst.pages_read(3, 40, |p| src_word(p.wrapping_add(2)))
    {
        return Err("memory_copy: a page of the copied range does not hold its source page");
    }
    if !dst.pages_read(0, 3, |_| PATTERN) || !dst.pages_read(40, PIECE_PAGES, |_| PATTERN)
    {
        return Err("memory_copy: a page outside the copied range lost its pattern");
    }

    let count = copy(dst.cap, 40, 8, src.cap, 0).map_err(|_| "memory_copy: memory_copy failed")?;
    if count == 0 || count > 8
    {
        crate::log_u64("unit::memory_copy: count=", count);
        return Err("memory_copy: one call returned a count outside 1..=page_count");
    }
    // Bounded: count <= 8, and the pages read lie at or past 40.
    let end = count.wrapping_add(40);
    if !dst.pages_read(40, end, |p| src_word(p.wrapping_sub(40)))
        || !dst.pages_read(end, PIECE_PAGES, |_| PATTERN)
    {
        return Err("memory_copy: a call's count does not match the pages it wrote");
    }
    if !src.pages_read(0, PIECE_PAGES, src_word)
    {
        return Err("memory_copy: a copy changed its source");
    }
    Ok(())
}

/// A destination without Write or without Map, and a source without Map, are
/// refused with `InsufficientRights`, and nothing is copied; a source with
/// Map alone and a destination with Map and Write alone are enough.
pub fn refuses_without_the_rights_each_side_needs(ctx: &TestContext) -> TestResult
{
    let (dst, src) = pieces(ctx)?;
    let refused = SyscallError::InsufficientRights as i64;
    for (dst_rights, src_rights) in [
        (RIGHTS_MEM_MAP, RIGHTS_MEM_MAP),
        (RIGHTS_MEM_WRITE, RIGHTS_MEM_MAP),
        (RIGHTS_MEM_MAP_RW, RIGHTS_MEM_WRITE),
    ]
    {
        let dst_cap = cap_derive(dst.cap, dst_rights)
            .map_err(|_| "memory_copy: derive an attenuated destination failed")?;
        let src_cap = cap_derive(src.cap, src_rights)
            .map_err(|_| "memory_copy: derive an attenuated source failed")?;
        let got = copy(dst_cap, 0, 1, src_cap, 0);
        cap_delete(dst_cap).map_err(|_| "memory_copy: delete the destination copy failed")?;
        cap_delete(src_cap).map_err(|_| "memory_copy: delete the source copy failed")?;
        if got != Err(refused)
        {
            crate::log_u64("unit::memory_copy: dst_rights=", dst_rights);
            crate::log_u64("unit::memory_copy: src_rights=", src_rights);
            return Err("memory_copy: a cap without the rights its side needs was not refused");
        }
    }
    if !dst.pages_read(0, PIECE_PAGES, |_| PATTERN)
    {
        return Err("memory_copy: a refused call wrote a page");
    }
    let dst_cap = cap_derive(dst.cap, RIGHTS_MEM_MAP_RW)
        .map_err(|_| "memory_copy: derive a Map and Write destination failed")?;
    let src_cap = cap_derive(src.cap, RIGHTS_MEM_MAP)
        .map_err(|_| "memory_copy: derive a Map source failed")?;
    let got = copy(dst_cap, PIECE_PAGES - 1, 1, src_cap, 0);
    cap_delete(dst_cap).map_err(|_| "memory_copy: delete the destination copy failed")?;
    cap_delete(src_cap).map_err(|_| "memory_copy: delete the source copy failed")?;
    if got != Ok(1) || !dst.pages_read(PIECE_PAGES - 1, PIECE_PAGES, |_| src_word(0))
    {
        return Err("memory_copy: a Map source and a Map and Write destination were refused");
    }
    Ok(())
}

/// A zero count is refused with `InvalidArgument` before either handle is
/// judged; a range past either cap's end, and an offset or a count whose
/// bytes overflow, on either side, are refused with `InvalidArgument`, and
/// nothing is copied: both ranges are checked whole before the first batch.
pub fn refuses_a_malformed_range(ctx: &TestContext) -> TestResult
{
    let (dst, src) = pieces(ctx)?;
    let refused = Err(SyscallError::InvalidArgument as i64);
    if copy(u64::MAX, 0, 0, u64::MAX, 0) != refused
    {
        return Err("memory_copy: a zero count was not refused first with InvalidArgument");
    }
    for (offset, count) in [
        (0, PIECE_PAGES + 1),
        (PIECE_PAGES - 1, 2),
        (PIECE_PAGES, 1),
        (u64::MAX, 1),
        (0, u64::MAX),
    ]
    {
        // The other side's range starts at page 0: valid whenever the count
        // fits the piece.
        if copy(dst.cap, offset, count, src.cap, 0) != refused
            || copy(dst.cap, 0, count, src.cap, offset) != refused
        {
            crate::log_u64("unit::memory_copy: offset=", offset);
            crate::log_u64("unit::memory_copy: count=", count);
            return Err("memory_copy: a malformed range was not refused with InvalidArgument");
        }
    }
    if !dst.pages_read(0, PIECE_PAGES, |_| PATTERN)
    {
        return Err("memory_copy: a refused range wrote a page");
    }
    Ok(())
}

/// A range that starts below either side's retype cursor, where a kernel
/// object lives, is refused with `InvalidArgument`, and a page past the
/// cursor is copied, from the source and to the destination.
pub fn refuses_below_either_retype_cursor(ctx: &TestContext) -> TestResult
{
    let (dst, src) = pieces(ctx)?;
    // Mapped nowhere: a retype may carve its pages.
    let piece = Piece::new(ctx, SRC_VA, 0, |_| 0)?;
    let cspace = cap_create_cspace(piece.cap, 0, 1)
        .map_err(|_| "memory_copy: retype a CSpace from the piece failed")?;
    // The piece is mapped nowhere in ktest: a copy into it changes no
    // memory ktest reads.
    let to_below = copy(piece.cap, 0, 1, src.cap, 0);
    let to_past = copy(piece.cap, PIECE_PAGES - 1, 1, src.cap, 0);
    let from_below = copy(dst.cap, 0, 1, piece.cap, 0);
    let from_past = copy(dst.cap, 1, 1, piece.cap, PIECE_PAGES - 1);
    // Returns the retyped pages to the piece; the cursor drains back to 0.
    cap_delete(cspace).map_err(|_| "memory_copy: delete the retyped CSpace failed")?;
    let refused = Err(SyscallError::InvalidArgument as i64);
    if to_below != refused || from_below != refused
    {
        return Err("memory_copy: a range below a retype cursor was not refused");
    }
    if to_past != Ok(1) || from_past != Ok(1)
    {
        return Err("memory_copy: a page past a retype cursor was not copied");
    }
    if !dst.pages_read(0, 1, |_| PATTERN)
    {
        return Err("memory_copy: a refused source below its cursor wrote a page");
    }
    Ok(())
}

/// Pages a retype used and freed read through the copy exactly as through a
/// read-only mapping of the source cap made after the free: the copy reads
/// what a map with the same right reads, and nothing of the freed objects'
/// state.
pub fn a_freed_retype_reads_as_a_mapping_does(ctx: &TestContext) -> TestResult
{
    let dst = Piece::new(ctx, DST_VA, PIECE_PAGES, |_| PATTERN)?;
    let mut src = Piece::new(ctx, SRC_VA, PIECE_PAGES, src_word)?;
    src.unmap()?;
    let cspace = cap_create_cspace(src.cap, 0, 1)
        .map_err(|_| "memory_copy: retype a CSpace from the source failed")?;
    cap_delete(cspace).map_err(|_| "memory_copy: delete the retyped CSpace failed")?;
    // SAFETY: as in copy.
    unsafe { memory_copy_all(dst.cap, 0, PIECE_PAGES, src.cap, 0) }
        .map_err(|_| "memory_copy: a copy of the freed pages failed")?;
    src.map(PIECE_PAGES, MAP_READ)?;
    for page in 0..PIECE_PAGES
    {
        if (0..PAGE_WORDS).any(|i| dst.word(page, i) != src.word(page, i))
        {
            crate::log_u64("unit::memory_copy: page=", page);
            return Err("memory_copy: a freed page read through the copy unlike its mapping");
        }
    }
    if src.pages_read(0, 1, src_word)
    {
        return Err("memory_copy: the retype's first page kept its contents past the free");
    }
    Ok(())
}

/// A deleted handle, as the destination or as the source, is refused with
/// `InvalidCapability`, and nothing is copied.
pub fn refuses_a_deleted_handle(ctx: &TestContext) -> TestResult
{
    let (dst, src) = pieces(ctx)?;
    let refused = Err(SyscallError::InvalidCapability as i64);
    for side in [0, 1]
    {
        let held = if side == 0 { dst.cap } else { src.cap };
        let gone = cap_derive(held, RIGHTS_MEM_MAP_RW)
            .map_err(|_| "memory_copy: derive a copy of a piece failed")?;
        cap_delete(gone).map_err(|_| "memory_copy: delete the copy failed")?;
        let got = if side == 0
        {
            copy(gone, 0, 1, src.cap, 0)
        }
        else
        {
            copy(dst.cap, 0, 1, gone, 0)
        };
        if got != refused
        {
            crate::log_u64("unit::memory_copy: side=", side);
            return Err("memory_copy: a deleted handle was not refused with InvalidCapability");
        }
    }
    if !dst.pages_read(0, PIECE_PAGES, |_| PATTERN)
    {
        return Err("memory_copy: a refused handle wrote a page");
    }
    Ok(())
}

/// Two ranges of one object that share a page, through one handle or two,
/// whichever lies higher, are refused with `InvalidArgument`, and nothing is
/// copied; two ranges of one object that do not overlap are copied.
pub fn one_object_copies_disjoint_ranges_and_refuses_overlap(ctx: &TestContext) -> TestResult
{
    let dst = Piece::new(ctx, DST_VA, PIECE_PAGES, src_word)?;
    let alias = cap_derive(dst.cap, RIGHTS_MEM_MAP)
        .map_err(|_| "memory_copy: derive a second handle to the piece failed")?;
    let refused = Err(SyscallError::InvalidArgument as i64);
    let mut overlap_copied = false;
    for (src_cap, dst_offset, src_offset) in [
        (dst.cap, 0, 0),
        (dst.cap, 1, 0),
        (dst.cap, 0, 1),
        (alias, 0, 0),
        (alias, 20, 0),
        (alias, 0, 20),
    ]
    {
        overlap_copied |= copy(dst.cap, dst_offset, 21, src_cap, src_offset) != refused;
    }
    // Touching ranges share no page.
    let disjoint = copy(dst.cap, 24, 24, alias, 0);
    cap_delete(alias).map_err(|_| "memory_copy: delete the second handle failed")?;
    if overlap_copied
    {
        return Err("memory_copy: two ranges of one object sharing a page were not refused");
    }
    let copied = match disjoint
    {
        Ok(count) if count > 0 && count <= 24 => count,
        _ => return Err("memory_copy: two disjoint ranges of one object were refused"),
    };
    // Bounded: every page index here is below PIECE_PAGES.
    if !dst.pages_read(0, 24, src_word)
        || !dst.pages_read(24, copied.wrapping_add(24), |p| {
            src_word(p.wrapping_sub(24))
        })
    {
        return Err("memory_copy: a copy within one object wrote other than its range");
    }
    Ok(())
}
