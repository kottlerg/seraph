// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/arena.rs

//! Body arena: the caller-funded storage of the kernel objects a syscall
//! makes at runtime without a Memory capability to retype them from.
//!
//! The tail of a `SYS_MEMORY_SPLIT`, the child of a `SYS_CAP_DERIVE` of an
//! `Mmio`, `IoPort`, or `Interrupt` capability, or of a `SchedControl` over
//! part of its band, a message-signaled `Interrupt`, and an `Mmio` object's
//! spilled mapping records are funded by the `CSpace` the syscall inserts into or resolves
//! through: each takes a 128-byte chunk of a page from that `CSpace`'s
//! slot-page pool, which its holder funds the way it funds slots. Chunk 0 of
//! each arena page holds the page's header (`cap::object::ArenaPage`), a kernel
//! object whose reference count counts the page's live chunks; the wrapper
//! keeps the free-chunk list and the list of its arena pages.
//! core/kernel/docs/capability-internals.md § Body Arena owns the design,
//! including how a dying `CSpace` keeps only the pages that still hold a live
//! body.
//!
//! This module holds the parts that are pure logic: the carving and linking of
//! chunks within a page ([`carve_page`], [`push_chunk`], [`pop_chunk`]), and
//! the cut of a donation's span around its kept arena pages ([`cut`]). The caller serialises the chunk list (the
//! wrapper's pool lock).

use core::sync::atomic::{AtomicU64, Ordering};

/// Bytes of one arena chunk: the size class of every body an arena backs.
pub const CHUNK_BYTES: usize = 128;

/// Chunks one page holds, the header's chunk 0 included.
pub const CHUNKS_PER_PAGE: usize = crate::mm::PAGE_SIZE / CHUNK_BYTES;

// The ABI publishes the bodies an arena page holds for userspace funding
// arithmetic (`CSPACE_BODIES_PER_PAGE`); the page layout must match it.
const _: () = assert!((CHUNKS_PER_PAGE - 1) as u64 == syscall::CSPACE_BODIES_PER_PAGE);

/// Link every chunk of the page at `page` but chunk 0, which holds the page's
/// header, onto the list headed by `head`, lowest address first.
///
/// # Safety
/// `page` is a page-aligned, page-sized, writable block whose chunks 1 and up
/// nothing else references; the caller serialises `head`.
pub unsafe fn carve_page(head: &AtomicU64, page: *mut u8)
{
    for offset in (CHUNK_BYTES..crate::mm::PAGE_SIZE)
        .step_by(CHUNK_BYTES)
        .rev()
    {
        // SAFETY: offset < PAGE_SIZE keeps the chunk inside the page
        // (caller contract).
        let chunk = unsafe { page.add(offset) };
        // SAFETY: the chunk is inside the page, whose chunks 1 and up nothing else references, and
        // the caller serialises `head` (caller contract).
        unsafe { push_chunk(head, chunk) };
    }
}

/// Push the chunk at `chunk` onto the list headed by `head`. The chunk's first
/// word holds the link to the next.
///
/// # Safety
/// `chunk` is a [`CHUNK_BYTES`]-sized, 8-byte-aligned, writable block of the
/// list's arena that nothing else references; the caller serialises `head`.
pub unsafe fn push_chunk(head: &AtomicU64, chunk: *mut u8)
{
    let next = head.load(Ordering::Relaxed);
    #[expect(
        clippy::cast_ptr_alignment,
        reason = "a chunk is CHUNK_BYTES-aligned within its page"
    )]
    // SAFETY: caller contract.
    unsafe {
        chunk.cast::<u64>().write_volatile(next);
    };
    head.store(chunk as u64, Ordering::Relaxed);
}

/// Pop a chunk from the list headed by `head`, or `None` if it is empty. The
/// chunk is zeroed.
///
/// # Safety
/// Every chunk on the list was put there by [`carve_page`] or [`push_chunk`]
/// and is still owned by the list; the caller serialises `head`.
pub unsafe fn pop_chunk(head: &AtomicU64) -> Option<*mut u8>
{
    let top = head.load(Ordering::Relaxed);
    if top == 0
    {
        return None;
    }
    let chunk = top as *mut u8;
    #[expect(
        clippy::cast_ptr_alignment,
        reason = "a chunk is CHUNK_BYTES-aligned within its page"
    )]
    // SAFETY: the chunk is on the list (caller contract), so its first word is
    // the link to the next.
    let link = unsafe { chunk.cast::<u64>().read_volatile() };
    head.store(link, Ordering::Relaxed);
    // SAFETY: once popped the chunk is the caller's alone, and it is CHUNK_BYTES long (caller
    // contract).
    unsafe { core::ptr::write_bytes(chunk, 0, CHUNK_BYTES) };
    Some(chunk)
}

/// The page that holds `chunk`: its header sits at the page's first byte.
#[must_use]
pub fn page_of(chunk: usize) -> usize
{
    chunk & !(crate::mm::PAGE_SIZE - 1)
}

/// One step of the cut of a page-aligned span around the arena pages a dying
/// `CSpace` keeps past it, its holes: what the step frees, and where the next
/// one starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cut
{
    /// The end of the run that starts where the step did; empty when the step
    /// started at its hole.
    pub to: u64,
    /// Where the next step starts; the span is done when this is its end or
    /// past it.
    pub next: u64,
}

/// Cut the span `[at, end)` at `hole`, the lowest hole not yet passed: the run
/// before it, and the span after it. A hole below `at` cuts nothing off, and
/// one at or past `end`, or none, leaves the whole span as the last run.
#[must_use]
pub fn cut(at: u64, end: u64, hole: Option<u64>) -> Cut
{
    match hole
    {
        Some(hole) if hole < at => Cut { to: at, next: at },
        // A hole in the address space's last page leaves nothing above it:
        // the saturated start is at or past `end`.
        Some(hole) if hole < end => Cut {
            to: hole,
            next: hole.saturating_add(crate::mm::PAGE_SIZE as u64),
        },
        _ => Cut { to: end, next: end },
    }
}

/// Call `run(from, to)` for each run of `[start, end)` the steps of [`cut`]
/// give for `holes`, in ascending order, one step a hole and one after the last:
/// the walk of the teardown, whose steps pause between them.
#[cfg(any(test, kani))]
fn for_each_run(
    start: u64,
    end: u64,
    holes: impl Iterator<Item = u64>,
    mut run: impl FnMut(u64, u64),
)
{
    let mut at = start;
    let mut holes = holes.fuse();
    while at < end
    {
        let step = cut(at, end, holes.next());
        if at < step.to
        {
            run(at, step.to);
        }
        at = step.next;
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    const P: u64 = crate::mm::PAGE_SIZE as u64;

    /// A zeroed, page-aligned page, freed when the guard drops.
    struct Page(*mut u8);

    impl Drop for Page
    {
        fn drop(&mut self)
        {
            // SAFETY: allocated by page() with this layout.
            unsafe { std::alloc::dealloc(self.0, layout()) };
        }
    }

    fn layout() -> std::alloc::Layout
    {
        std::alloc::Layout::from_size_align(crate::mm::PAGE_SIZE, crate::mm::PAGE_SIZE).unwrap()
    }

    fn page() -> (Page, *mut u8)
    {
        // SAFETY: a non-zero-size layout.
        let p = unsafe { std::alloc::alloc_zeroed(layout()) };
        assert!(!p.is_null());
        (Page(p), p)
    }

    // The defect caught: a carve that overlaps chunks, hands out the header's
    // chunk 0 or a chunk outside the page, or loses one, and a pop that
    // returns stale contents.
    #[test]
    fn a_carved_page_yields_each_chunk_but_the_header_once_zeroed()
    {
        let (_backing, p) = page();
        let head = AtomicU64::new(0);
        // SAFETY: p is a fresh page-sized block; head is local.
        unsafe { carve_page(&head, p) };
        let mut seen = Vec::new();
        // SAFETY: every chunk on the list came from carve_page above.
        while let Some(c) = unsafe { pop_chunk(&head) }
        {
            let off = c as usize - p as usize;
            assert_eq!(off % CHUNK_BYTES, 0);
            assert!(off >= CHUNK_BYTES, "chunk 0 is the page header");
            assert!(off < crate::mm::PAGE_SIZE);
            assert_eq!(page_of(c as usize), p as usize);
            // SAFETY: c is a popped chunk of CHUNK_BYTES.
            let chunk = unsafe { core::slice::from_raw_parts(c, CHUNK_BYTES) };
            assert!(chunk.iter().all(|&b| b == 0));
            seen.push(off);
        }
        seen.sort_unstable();
        seen.dedup();
        assert_eq!(seen.len(), CHUNKS_PER_PAGE - 1);
    }

    #[test]
    fn a_pushed_chunk_is_the_next_one_popped()
    {
        let (_backing, p) = page();
        let head = AtomicU64::new(0);
        // SAFETY: as above.
        unsafe { carve_page(&head, p) };
        // SAFETY: as above.
        let a = unsafe { pop_chunk(&head) }.unwrap();
        // SAFETY: a is a chunk of this arena, popped above and no longer used.
        unsafe { push_chunk(&head, a) };
        // SAFETY: as above.
        assert_eq!(unsafe { pop_chunk(&head) }, Some(a));
    }

    /// The runs `for_each_run` cuts `[start, end)` into around `holes`.
    fn runs(start: u64, end: u64, holes: &[u64]) -> Vec<(u64, u64)>
    {
        let mut sorted = holes.to_vec();
        sorted.sort_unstable();
        let mut out = Vec::new();
        for_each_run(start, end, sorted.into_iter(), |a, b| out.push((a, b)));
        out
    }

    // The defect caught: a hole returned with its span (a live body freed
    // under its holder), a page of the span never returned (a leak), or a
    // hole outside the span cutting it.
    #[test]
    fn a_span_is_returned_whole_but_for_its_holes()
    {
        let (s, e) = (10 * P, 20 * P);
        assert_eq!(runs(s, e, &[]), [(s, e)]);
        assert_eq!(runs(s, e, &[2 * P, 30 * P]), [(s, e)], "holes outside");
        assert_eq!(
            runs(s, e, &[15 * P, 11 * P]),
            [(s, 11 * P), (12 * P, 15 * P), (16 * P, e)]
        );
        assert_eq!(
            runs(s, e, &[s, e - P]),
            [(s + P, e - P)],
            "holes at both ends"
        );
        assert_eq!(runs(s, s + P, &[s]), [], "a one-page span that is a hole");
    }

    // The defect caught: a hole in the address space's last page whose end
    // wraps the cursor to 0, so the span is returned again from its start.
    #[test]
    fn a_hole_in_the_last_page_ends_the_span()
    {
        let last = u64::MAX - (P - 1);
        assert_eq!(runs(last - P, u64::MAX, &[last]), [(last - P, last)]);
    }
}

/// Bounded proofs of the span cut (docs/testing.md § Bounded verification).
/// A span's ends and its holes are symbolic page addresses over the whole
/// 64-bit address space, its top page included.
#[cfg(kani)]
mod proofs
{
    use super::for_each_run;

    const PAGE: u64 = crate::mm::PAGE_SIZE as u64;

    /// Holes a harness gives the cut.
    const HOLES: usize = 3;

    /// Runs a cut of `HOLES` holes can make: one before each hole and one
    /// after the last.
    const RUNS: usize = HOLES + 1;

    /// Any page address.
    fn any_page() -> u64
    {
        let addr: u64 = kani::any();
        kani::assume(addr.is_multiple_of(PAGE));
        addr
    }

    /// The runs `for_each_run` reports for the span `[start, end)` and any
    /// `HOLES` or fewer ascending holes lie inside the span, ascending and
    /// disjoint, each non-empty and page-aligned, and between them they cover
    /// exactly the span's pages that are not holes: a symbolic page of the
    /// span is a hole or lies in one run, never both. A hole below the span
    /// or past it, the address space's top page among them, cuts nothing.
    ///
    /// The cut makes one pass over the holes, each step comparing one hole
    /// with the cursor alone, so three holes cover every step: one below the
    /// cursor, one inside the span and one past it, in any order the
    /// assumptions allow. The loops are the cut's over `HOLES` holes and
    /// the harness's over at most `RUNS` runs, so an unwind bound of
    /// `RUNS + 1` covers both.
    #[kani::proof]
    #[kani::unwind(5)]
    fn the_runs_cover_the_span_but_its_holes_in_order()
    {
        let start = any_page();
        let end = any_page();
        kani::assume(start <= end);
        let holes = [any_page(), any_page(), any_page()];
        let count: usize = kani::any();
        kani::assume(count <= HOLES);
        kani::assume(count < 2 || holes[0] < holes[1]);
        kani::assume(count < 3 || holes[1] < holes[2]);

        let mut runs = [(0u64, 0u64); RUNS];
        let mut made = 0usize;
        for_each_run(start, end, holes.iter().copied().take(count), |from, to| {
            assert!(made < RUNS);
            runs[made] = (from, to);
            made += 1;
        });

        let mut floor = start;
        for &(from, to) in runs.iter().take(made)
        {
            assert!(floor <= from && from < to && to <= end);
            assert!(from.is_multiple_of(PAGE) && to.is_multiple_of(PAGE));
            floor = to;
        }

        let page = any_page();
        kani::assume(start <= page && page < end);
        let is_hole = holes.iter().take(count).any(|&h| h == page);
        let in_runs = runs
            .iter()
            .take(made)
            .filter(|&&(from, to)| from <= page && page < to)
            .count();
        assert_eq!(in_runs, usize::from(!is_hole));
    }
}
