// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/unit/memory_write.rs

//! Tier 1 tests for `SYS_MEMORY_WRITE`: the kernel copies pages of the
//! caller's memory into a Memory cap's pages through its direct map.
//!
//! Covers the copy itself (a range that crosses batch boundaries holds the
//! source's pages and every page around it keeps its pattern), the
//! short-count contract of one call, a source that faults part-way (the call
//! returns the pages before the faulting one, a fault in the first page fails
//! with `InvalidAddress`, ktest's main thread having no fault handler), the
//! refusals of the destination (a cap without Map or without Write, a zero
//! count, a range past the cap's end or overflowing, a range below the retype
//! cursor, a deleted handle) and of the source (not page-aligned, below the
//! user floor, crossing the user top, in the kernel half, a page of device
//! memory), each of which writes nothing, and a source that is the
//! destination itself, at the same
//! page and shifted by a page each way. The fault delivered to a bound
//! handler and the call's re-execution are
//! `integration::fault_syscall_buffer`'s; the batches' interrupt windows are
//! the loop `SYS_MEMORY_ZERO` shares, which `unit::memory_zero` drives.
//!
//! Each case writes a piece split off the top of `memory_base` and merged
//! back afterwards, mapped at [`DST_VA`] to read its bytes, from a second
//! piece mapped at [`SRC_VA`].

use init_protocol::{CapType, InitInfo};
use syscall::{
    cap_create_cspace, cap_delete, cap_derive, cap_info, mem_map, mem_unmap, memory_merge,
    memory_split, memory_write, memory_write_all, mmio_map, system_info,
};
use syscall_abi::{
    CAP_INFO_MEMORY_SIZE, MAP_WRITABLE, PAGE_SIZE, RIGHTS_MEM_MAP, RIGHTS_MEM_MAP_RW,
    RIGHTS_MEM_WRITE, SyscallError, SystemInfoType, USER_VA_FLOOR,
};

use crate::{TestContext, TestResult};

/// The scratch VA the destination piece is mapped at to read its bytes
/// (crate docs § Scratch VAs).
const DST_VA: u64 = 0x1_7100_0000;
/// The scratch VA the source piece is mapped at (crate docs § Scratch VAs).
const SRC_VA: u64 = 0x1_7200_0000;
/// The scratch VA of the device-source case: a page of normal memory, with
/// the probe device's page mapped after it (crate docs § Scratch VAs).
const DEVICE_SRC_VA: u64 = 0x1_7300_0000;
/// Pages of each piece.
const PIECE_PAGES: u64 = 48;
/// The word every byte of a destination piece holds before a write.
const PATTERN: u64 = 0xA5A5_5A5A_C3C3_3C3C;
/// The tag of the source's words: page `p` holds `SRC_TAG ^ p`.
const SRC_TAG: u64 = 0x5EED_0000_0000_0000;
/// The tag of the destination's words in the overlap cases: page `p` holds
/// `DST_TAG ^ p`.
const DST_TAG: u64 = 0xD057_0000_0000_0000;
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
            .map_err(|_| "memory_write: cap_info(memory_base, SIZE) failed")?;
        let keep = size
            .checked_sub(PIECE_PAGES * PAGE_SIZE)
            .ok_or("memory_write: memory_base is smaller than the piece")?;
        let cap = memory_split(ctx.memory_base, keep)
            .map_err(|_| "memory_write: split the piece off memory_base failed")?;
        let mut piece = Self {
            ctx,
            cap,
            va,
            mapped: 0,
        };
        if mapped > 0
        {
            // SAFETY: va is a scratch VA (crate docs § Scratch VAs), so the
            // span holds no Rust object or IPC page of ktest.
            unsafe { mem_map(cap, ctx.aspace_cap, va, 0, mapped, MAP_WRITABLE) }
                .map_err(|_| "memory_write: map the piece failed")?;
            piece.mapped = mapped;
        }
        piece.fill(word);
        Ok(piece)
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

    /// Whether every word of mapped pages `[first, end)` reads `word(p)` in
    /// page `p`.
    fn pages_read(&self, first: u64, end: u64, word: impl Fn(u64) -> u64) -> bool
    {
        (first..end.min(self.mapped)).all(|page| {
            (0..PAGE_WORDS).all(|i| {
                // SAFETY: as in fill; the mapping lives as long as self.
                unsafe { self.word_ptr(page, i).read_volatile() == word(page) }
            })
        })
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

    /// The address of mapped page `page`.
    fn page_va(&self, page: u64) -> u64
    {
        self.va.wrapping_add(page.wrapping_mul(PAGE_SIZE))
    }
}

impl Drop for Piece<'_>
{
    fn drop(&mut self)
    {
        if self.mapped > 0
            // SAFETY: the span is the scratch mapping new made; no reference
            // into it is live.
            && unsafe { mem_unmap(self.ctx.aspace_cap, self.va, self.mapped) }.is_err()
        {
            crate::log("ktest: memory_write: unmapping a piece failed");
        }
        if memory_merge(self.ctx.memory_base, self.cap).is_err()
        {
            crate::log("ktest: memory_write: a piece did not merge back into memory_base");
        }
    }
}

/// The source's word in page `p`.
fn src_word(page: u64) -> u64
{
    SRC_TAG ^ page
}

/// The overlap cases' destination word in page `p`.
fn dst_word(page: u64) -> u64
{
    DST_TAG ^ page
}

/// The destination piece filled with [`PATTERN`], and the source piece
/// filled with [`src_word`] over its first `src_mapped` pages.
fn pieces(ctx: &TestContext, src_mapped: u64) -> Result<(Piece<'_>, Piece<'_>), &'static str>
{
    let dst = Piece::new(ctx, DST_VA, PIECE_PAGES, |_| PATTERN)?;
    let src = Piece::new(ctx, SRC_VA, src_mapped, src_word)?;
    Ok((dst, src))
}

/// A write of pages 3 to 40 of a 48-page piece from source pages 5 to 42,
/// three batches of 16 pages and a part of one, holds the source's pages in
/// order, and every page around it keeps its pattern; a single call returns a
/// count of at least one page and at most the pages asked for.
pub fn writes_the_range_and_nothing_else(ctx: &TestContext) -> TestResult
{
    let (dst, src) = pieces(ctx, PIECE_PAGES)?;
    // SAFETY: the destination's only mapping in ktest is the scratch one at
    // DST_VA, which no reference covers.
    unsafe { memory_write_all(dst.cap, 3, 37, src.page_va(5)) }
        .map_err(|_| "memory_write: memory_write_all failed")?;
    // Bounded: every page index here is below PIECE_PAGES, so no sum wraps.
    if !dst.pages_read(3, 40, |p| src_word(p.wrapping_add(2)))
    {
        return Err("memory_write: a page of the written range does not hold its source page");
    }
    if !dst.pages_read(0, 3, |_| PATTERN) || !dst.pages_read(40, PIECE_PAGES, |_| PATTERN)
    {
        return Err("memory_write: a page outside the written range lost its pattern");
    }

    // SAFETY: as above.
    let count = unsafe { memory_write(dst.cap, 40, 8, src.page_va(0)) }
        .map_err(|_| "memory_write: memory_write failed")?;
    if count == 0 || count > 8
    {
        crate::log_u64("unit::memory_write: count=", count);
        return Err("memory_write: one call returned a count outside 1..=page_count");
    }
    // Bounded: count <= 8, and the pages read lie at or past 40.
    let end = count.wrapping_add(40);
    if !dst.pages_read(40, end, |p| src_word(p.wrapping_sub(40)))
        || !dst.pages_read(end, PIECE_PAGES, |_| PATTERN)
    {
        return Err("memory_write: a call's count does not match the pages it wrote");
    }
    Ok(())
}

/// A source whose first `mapped` pages are mapped and the rest not: calls
/// from where each stopped return counts summing to `mapped`, the pages
/// before the faulting one, whether the fault lands inside a batch, at a
/// batch's start, or in the first page, and the call that starts at the
/// faulting page fails with `InvalidAddress`. The written pages hold the
/// source, every other page its pattern.
pub fn a_source_fault_returns_the_pages_before_it(ctx: &TestContext) -> TestResult
{
    for mapped in [20, 16, 1, 0]
    {
        let (dst, src) = pieces(ctx, mapped)?;
        let mut done = 0;
        let last = loop
        {
            // SAFETY: as in writes_the_range_and_nothing_else.
            // Bounded: done stays at most 40, the guard below keeps it there.
            match unsafe {
                memory_write(dst.cap, done, 40u64.wrapping_sub(done), src.page_va(done))
            }
            {
                Ok(count) if count > 0 && count <= 40u64.wrapping_sub(done) =>
                {
                    done = done.wrapping_add(count);
                }
                other => break other,
            }
        };
        if done != mapped || last != Err(SyscallError::InvalidAddress as i64)
        {
            crate::log_u64("unit::memory_write: mapped=", mapped);
            crate::log_u64("unit::memory_write: done=", done);
            return Err("memory_write: a faulting source did not stop the write at the fault");
        }
        if !dst.pages_read(0, mapped, src_word) || !dst.pages_read(mapped, PIECE_PAGES, |_| PATTERN)
        {
            crate::log_u64("unit::memory_write: mapped=", mapped);
            return Err("memory_write: a faulting source wrote other than the pages before it");
        }
    }
    Ok(())
}

/// A cap without Write (Map alone) or without Map (Write alone) is refused
/// with `InsufficientRights`, and nothing is written.
pub fn refuses_without_map_and_write(ctx: &TestContext) -> TestResult
{
    let (dst, src) = pieces(ctx, PIECE_PAGES)?;
    let refused = SyscallError::InsufficientRights as i64;
    for rights in [RIGHTS_MEM_MAP, RIGHTS_MEM_WRITE]
    {
        let derived = cap_derive(dst.cap, rights)
            .map_err(|_| "memory_write: derive an attenuated cap failed")?;
        // SAFETY: as in writes_the_range_and_nothing_else.
        let got = unsafe { memory_write(derived, 0, 1, src.page_va(0)) };
        cap_delete(derived).map_err(|_| "memory_write: delete the attenuated cap failed")?;
        if got != Err(refused)
        {
            crate::log_u64("unit::memory_write: rights=", rights);
            return Err("memory_write: a cap without Map or Write was not refused");
        }
    }
    // The full pair is enough.
    let derived = cap_derive(dst.cap, RIGHTS_MEM_MAP_RW)
        .map_err(|_| "memory_write: derive a Map and Write cap failed")?;
    // SAFETY: as above.
    let got = unsafe { memory_write(derived, PIECE_PAGES - 1, 1, src.page_va(0)) };
    cap_delete(derived).map_err(|_| "memory_write: delete the Map and Write cap failed")?;
    if got != Ok(1)
    {
        return Err("memory_write: a cap with Map and Write alone was refused");
    }
    if !dst.pages_read(0, PIECE_PAGES - 1, |_| PATTERN)
    {
        return Err("memory_write: a refused call wrote a page");
    }
    Ok(())
}

/// A zero count, a range past the cap's end, an offset or a count whose
/// bytes overflow are refused with `InvalidArgument`, and nothing is
/// written: the range is checked whole before the first batch.
pub fn refuses_a_malformed_range(ctx: &TestContext) -> TestResult
{
    let (dst, src) = pieces(ctx, PIECE_PAGES)?;
    let refused = SyscallError::InvalidArgument as i64;
    for (offset, count) in [
        (0, 0),
        (0, PIECE_PAGES + 1),
        (PIECE_PAGES - 1, 2),
        (PIECE_PAGES, 1),
        (u64::MAX, 1),
        (0, u64::MAX),
    ]
    {
        // SAFETY: as in writes_the_range_and_nothing_else.
        if unsafe { memory_write(dst.cap, offset, count, src.page_va(0)) } != Err(refused)
        {
            crate::log_u64("unit::memory_write: offset=", offset);
            crate::log_u64("unit::memory_write: count=", count);
            return Err("memory_write: a malformed range was not refused with InvalidArgument");
        }
    }
    if !dst.pages_read(0, PIECE_PAGES, |_| PATTERN)
    {
        return Err("memory_write: a refused range wrote a page");
    }
    Ok(())
}

/// A source that is not page-aligned, lies below the user floor, crosses the
/// user top, or lies in the kernel half is refused with `InvalidAddress`, and
/// nothing is written; a zero count is refused with `InvalidArgument` before
/// the source is judged.
pub fn refuses_a_bad_source(ctx: &TestContext) -> TestResult
{
    let (dst, src) = pieces(ctx, PIECE_PAGES)?;
    let top = system_info(SystemInfoType::UserVaTop as u64)
        .map_err(|_| "memory_write: system_info(UserVaTop) failed")?;
    let refused = SyscallError::InvalidAddress as i64;
    // Bounded: the source mapping lies far below the user top, the floor is
    // above a page, and the top is above a page, so no operand wraps.
    let base = src.page_va(0);
    let below_floor = USER_VA_FLOOR.wrapping_sub(PAGE_SIZE);
    for (src_va, count) in [
        (base.wrapping_add(8), 1),
        (base.wrapping_add(PAGE_SIZE / 2), 2),
        (0, 1),
        (below_floor, 1),
        (below_floor, 2),
        (top.wrapping_sub(PAGE_SIZE), 2),
        (top, 1),
        (0xFFFF_8000_0000_0000, 1),
    ]
    {
        // SAFETY: as in writes_the_range_and_nothing_else.
        if unsafe { memory_write(dst.cap, 0, count, src_va) } != Err(refused)
        {
            crate::log_u64("unit::memory_write: src_va=", src_va);
            crate::log_u64("unit::memory_write: count=", count);
            return Err("memory_write: a bad source was not refused with InvalidAddress");
        }
    }
    // SAFETY: as above.
    if unsafe { memory_write(dst.cap, 0, 0, 0) } != Err(SyscallError::InvalidArgument as i64)
    {
        return Err("memory_write: a zero count was not refused first with InvalidArgument");
    }
    if !dst.pages_read(0, PIECE_PAGES, |_| PATTERN)
    {
        return Err("memory_write: a refused source wrote a page");
    }
    Ok(())
}

/// A range that starts below the retype cursor, where a kernel object lives,
/// is refused with `InvalidArgument`, and a page past the cursor is written.
pub fn refuses_below_the_retype_cursor(ctx: &TestContext) -> TestResult
{
    let src = Piece::new(ctx, SRC_VA, 1, src_word)?;
    let piece = Piece::new(ctx, DST_VA, 0, |_| PATTERN)?;
    let cspace = cap_create_cspace(piece.cap, 0, 1)
        .map_err(|_| "memory_write: retype a CSpace from the piece failed")?;
    // SAFETY: the piece is mapped nowhere in ktest; the call is refused or
    // writes the piece's own pages.
    let below = unsafe { memory_write(piece.cap, 0, 1, src.page_va(0)) };
    // SAFETY: as above.
    let past = unsafe { memory_write(piece.cap, PIECE_PAGES - 1, 1, src.page_va(0)) };
    // Returns the retyped pages to the piece; the cursor drains back to 0.
    cap_delete(cspace).map_err(|_| "memory_write: delete the retyped CSpace failed")?;
    if below != Err(SyscallError::InvalidArgument as i64)
    {
        return Err("memory_write: a range below the retype cursor was not refused");
    }
    if past != Ok(1)
    {
        return Err("memory_write: a page past the retype cursor was not written");
    }
    Ok(())
}

/// A deleted handle is refused with `InvalidCapability`.
pub fn refuses_a_deleted_handle(ctx: &TestContext) -> TestResult
{
    let src = Piece::new(ctx, SRC_VA, 1, src_word)?;
    let piece = Piece::new(ctx, DST_VA, 0, |_| PATTERN)?;
    let copy = cap_derive(piece.cap, RIGHTS_MEM_MAP_RW)
        .map_err(|_| "memory_write: derive a copy of the piece failed")?;
    cap_delete(copy).map_err(|_| "memory_write: delete the copy failed")?;
    // SAFETY: the piece is mapped nowhere in ktest.
    if unsafe { memory_write(copy, 0, 1, src.page_va(0)) }
        != Err(SyscallError::InvalidCapability as i64)
    {
        return Err("memory_write: a deleted handle was not refused with InvalidCapability");
    }
    Ok(())
}

/// A source that is the destination's own mapping gives the defined result
/// of an ascending page-by-page copy: at the same pages it leaves them
/// unchanged; one page above, each page takes its successor's old contents;
/// one page below, each page takes what the call just wrote to its
/// predecessor, so every page takes the first one's.
pub fn a_source_overlapping_the_destination_copies_in_ascending_order(
    ctx: &TestContext,
) -> TestResult
{
    let dst = Piece::new(ctx, DST_VA, PIECE_PAGES, dst_word)?;
    // SAFETY: the source is the destination's own scratch mapping at DST_VA,
    // which no reference covers; the call reads and writes it as the
    // ordering the test checks defines.
    unsafe { memory_write_all(dst.cap, 0, 40, dst.page_va(0)) }
        .map_err(|_| "memory_write: a write of pages onto themselves failed")?;
    if !dst.pages_read(0, PIECE_PAGES, dst_word)
    {
        return Err("memory_write: a write of pages onto themselves changed them");
    }

    // SAFETY: as above.
    unsafe { memory_write_all(dst.cap, 0, 40, dst.page_va(1)) }
        .map_err(|_| "memory_write: a write from one page above failed")?;
    // Bounded: p < 40, so the sum does not wrap.
    if !dst.pages_read(0, 40, |p| dst_word(p.wrapping_add(1)))
        || !dst.pages_read(40, PIECE_PAGES, dst_word)
    {
        return Err("memory_write: a write from one page above is not a shift down");
    }

    dst.fill(dst_word);
    // SAFETY: as above.
    unsafe { memory_write_all(dst.cap, 1, 40, dst.page_va(0)) }
        .map_err(|_| "memory_write: a write from one page below failed")?;
    if !dst.pages_read(0, 41, |_| dst_word(0)) || !dst.pages_read(41, PIECE_PAGES, dst_word)
    {
        return Err("memory_write: a write from one page below did not carry page 0 up");
    }
    Ok(())
}

/// A source page of device memory (the probe device's page, mapped through
/// its Mmio cap) is refused with `InvalidAddress` when it is the call's first
/// page, and ends a call that wrote the normal page before it with a count of
/// that one page; nothing else is written. The kernel reads no device memory
/// for the call (core/kernel/docs/syscalls.md § `SYS_MEMORY_WRITE`).
pub fn refuses_a_device_source(ctx: &TestContext) -> TestResult
{
    // SAFETY: the kernel maps the read-only InitInfo page at init_info_va for
    // ktest's lifetime.
    let info = unsafe { &*(ctx.init_info_va as *const InitInfo) };
    let Some(boot_cap) = crate::init_info::descriptors(info)
        .iter()
        .find(|d| d.cap_type == CapType::Mmio && d.aux0 == crate::arch::MMIO_PROBE_PHYS)
        .map(|d| d.slot)
    else
    {
        crate::log("ktest: unit::memory_write::refuses_a_device_source SKIP (no probe Mmio cap)");
        return Ok(());
    };
    let dst = Piece::new(ctx, DST_VA, PIECE_PAGES, |_| PATTERN)?;
    let src = Piece::new(ctx, DEVICE_SRC_VA, 1, src_word)?;
    // Deleting the derived cap unmaps the device page.
    let granted = cap_derive(boot_cap, syscall::RIGHTS_ALL)
        .map_err(|_| "memory_write: derive the probe Mmio cap failed")?;
    let device_va = src.page_va(1);
    // SAFETY: device_va is a scratch VA (crate docs § Scratch VAs), so the
    // page holds no Rust object or IPC page of ktest; nothing in ktest reads
    // the mapping.
    if unsafe { mmio_map(ctx.aspace_cap, granted, device_va, 0) }.is_err()
    {
        cap_delete(granted).ok();
        return Err("memory_write: mmio_map of the probe page failed");
    }
    // SAFETY: as in writes_the_range_and_nothing_else.
    let first = unsafe { memory_write(dst.cap, 0, 1, device_va) };
    // SAFETY: as above.
    let after = unsafe { memory_write(dst.cap, 0, 2, src.page_va(0)) };
    cap_delete(granted).map_err(|_| "memory_write: delete the probe Mmio cap failed")?;
    if first != Err(SyscallError::InvalidAddress as i64)
    {
        return Err("memory_write: a device source page was not refused with InvalidAddress");
    }
    if after != Ok(1)
    {
        return Err("memory_write: a device page after a normal one did not end the call at it");
    }
    if !dst.pages_read(0, 1, src_word) || !dst.pages_read(1, PIECE_PAGES, |_| PATTERN)
    {
        return Err("memory_write: a device source wrote other than the normal page before it");
    }
    Ok(())
}
