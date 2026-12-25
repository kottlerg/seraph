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
//! the sort of a donation's kept arena pages ([`sort_list`]) and the cut of its
//! span around them ([`for_each_run`]). The caller serialises the chunk list (the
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

/// Call `run(from, to)` for each run of the page-aligned span `[start, end)`
/// left between `holes`, the page addresses of the arena pages a dying
/// `CSpace` keeps past it, given in ascending order. A hole outside the span
/// is skipped. The cost is one pass over `holes`.
pub fn for_each_run(
    start: u64,
    end: u64,
    holes: impl Iterator<Item = u64>,
    mut run: impl FnMut(u64, u64),
)
{
    let page = crate::mm::PAGE_SIZE as u64;
    let mut cur = start;
    for h in holes
    {
        if h < cur || h >= end
        {
            continue;
        }
        if h > cur
        {
            run(cur, h);
        }
        // A hole in the address space's last page leaves nothing above it:
        // the saturated cursor is at or past `end`.
        cur = h.saturating_add(page);
    }
    if cur < end
    {
        run(cur, end);
    }
}

/// Number of bins [`sort_list`] merges through: bin `i` holds a sorted run of
/// `2^i` nodes, so 64 bins cover any list a 64-bit address space can hold.
const SORT_BINS: usize = 64;

/// Sort the intrusive singly linked list headed by `head` ascending by `key`
/// and return its new head: a bottom-up merge sort through [`SORT_BINS`]
/// sorted runs, `O(n log n)` with a fixed stack, which allocates nothing and
/// does not recurse. `next` reads a node's link and `set_next` writes it.
///
/// `step` runs before each node the sort takes off the list or places in a
/// merged run, at most `n * (2 + floor(log2 n))` times for `n` nodes, with
/// every node on the list or in a sorted run in between: the caller counts the
/// sort's work there and may open an interrupt window
/// (`cap::object::free_donation_group`).
///
/// # Safety
/// Every node on the list is valid for `next`, `set_next`, and `key`, and
/// the list ends in null and has no cycle.
pub unsafe fn sort_list<N, S>(
    head: *mut N,
    next: &impl Fn(*mut N) -> *mut N,
    set_next: &impl Fn(*mut N, *mut N),
    key: &impl Fn(*mut N) -> u64,
    step: &mut S,
) -> *mut N
where
    S: FnMut(),
{
    let merge = |mut a: *mut N, mut b: *mut N, step: &mut S| -> *mut N {
        let mut merged: *mut N = core::ptr::null_mut();
        let mut tail: *mut N = core::ptr::null_mut();
        while !a.is_null() || !b.is_null()
        {
            step();
            // `a` holds the earlier nodes, so ties keep their list order.
            let take_a = b.is_null() || (!a.is_null() && key(a) <= key(b));
            let node = if take_a { a } else { b };
            if take_a
            {
                a = next(a);
            }
            else
            {
                b = next(b);
            }
            set_next(node, core::ptr::null_mut());
            if tail.is_null()
            {
                merged = node;
            }
            else
            {
                set_next(tail, node);
            }
            tail = node;
        }
        merged
    };
    let mut bins: [*mut N; SORT_BINS] = [core::ptr::null_mut(); SORT_BINS];
    let mut cur = head;
    while !cur.is_null()
    {
        step();
        let after = next(cur);
        set_next(cur, core::ptr::null_mut());
        // Carry the one-node run up through the occupied bins, as a binary
        // counter carries a bit.
        // The last bin keeps its merged run in place.
        let mut run = cur;
        for (i, bin) in bins.iter_mut().enumerate()
        {
            if bin.is_null()
            {
                *bin = run;
                break;
            }
            run = merge(*bin, run, step);
            *bin = if i == SORT_BINS - 1
            {
                run
            }
            else
            {
                core::ptr::null_mut()
            };
        }
        cur = after;
    }
    // Higher bins hold earlier nodes; merge them in last, each as `a`.
    let mut sorted: *mut N = core::ptr::null_mut();
    for &bin in &bins
    {
        if !bin.is_null()
        {
            sorted = merge(bin, sorted, step);
        }
    }
    sorted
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

    struct Node
    {
        key: u64,
        next: *mut Node,
    }

    // The defect caught: a sort that drops or duplicates a node, leaves the
    // list out of order, or loops, which would leave a kept page out of the
    // cut or cut a span twice; and a sort that runs work between two of its
    // steps that grows with the list, or takes more steps than its bound,
    // which would leave the caller's interrupt windows (`step`) unbounded
    // apart.
    #[test]
    fn an_intrusive_list_sorts_ascending_keeping_every_node()
    {
        use core::cell::Cell;
        // Node accesses (link reads and writes, key reads) since the last step.
        let since_step = Cell::new(0usize);
        let touch = || since_step.set(since_step.get() + 1);
        for n in [0usize, 1, 2, 3, 7, 64, 257, 1030, 4096]
        {
            let mut nodes: Vec<Box<Node>> = (0..n)
                .map(|i| {
                    Box::new(Node {
                        key: ((i * 7919) % 1009) as u64,
                        next: core::ptr::null_mut(),
                    })
                })
                .collect();
            let mut head: *mut Node = core::ptr::null_mut();
            for node in nodes.iter_mut().rev()
            {
                node.next = head;
                head = core::ptr::from_mut(&mut **node);
            }
            let next = |p: *mut Node| {
                touch();
                // SAFETY: every node is a live Box above.
                unsafe { (*p).next }
            };
            let set_next = |p: *mut Node, q| {
                touch();
                // SAFETY: every node is a live Box above.
                unsafe { (*p).next = q };
            };
            let key = |p: *mut Node| {
                touch();
                // SAFETY: every node is a live Box above.
                unsafe { (*p).key }
            };
            let (mut steps, mut longest) = (0usize, 0usize);
            since_step.set(0);
            let mut step = || {
                steps += 1;
                longest = longest.max(since_step.get());
                since_step.set(0);
            };
            // SAFETY: every node is a live Box above; the list ends in null.
            let mut cur = unsafe { sort_list(head, &next, &set_next, &key, &mut step) };
            let longest = longest.max(since_step.get());
            // A merge step reads two keys and a link and writes two links.
            assert!(
                longest <= 5,
                "{n} nodes: {longest} node accesses between two steps"
            );
            // A node is taken once, merged once per bin it climbs, and once per
            // final merge from its bin up: at most 2 + floor(log2 n) steps.
            let log2 = n.checked_ilog2().unwrap_or(0) as usize;
            assert!(steps >= n, "{n} nodes: {steps} steps");
            assert!(
                steps <= n * (2 + log2),
                "{n} nodes: {steps} steps exceed n * (2 + floor(log2 n))"
            );
            let mut got = Vec::new();
            while !cur.is_null()
            {
                // SAFETY: `cur` is a live Box node above (non-null by the loop test).
                let key = unsafe { (*cur).key };
                got.push(key);
                // SAFETY: as above.
                cur = unsafe { (*cur).next };
            }
            let mut want: Vec<u64> = nodes.iter().map(|b| b.key).collect();
            want.sort_unstable();
            assert_eq!(got, want, "{n} nodes");
        }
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
