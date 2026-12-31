// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/discard.rs

//! Giving memmgr back the frames of a demand region: `DISCARD_RANGE` and
//! `SHRINK_REGION` (services/memmgr/docs/ipc-interface.md § Label 20 and
//! § Label 13), and the std heap's trims and discards of its committed growth
//! (docs/userspace-memory-model.md § Byte Heap).
//!
//! The phase first drives the labels on regions of its own. On a committed
//! region memmgr refuses each discard that breaks the chunk rule and unmaps
//! nothing for it ([`discard_refusals`]); a discard of touched chunks returns
//! their frames to the pool and promises them again, keeps the charge, and a
//! repeat of it succeeds; the discarded pages then read zero and the rest keep
//! what was written; and a shrink returns the frames it cuts
//! ([`committed_region_window`]). On an uncommitted region a discard
//! uncharges its pages and their refault reads zero ([`uncommitted_region`]).
//! On regions larger than the span memmgr takes a call, a discard, a shrink
//! and an unregistration each finish over several calls, and the region an
//! unregistration has begun to take refuses a resize and a discard
//! ([`spanned_regions`]).
//!
//! It then runs children of `/system/tests/svctest`: a `heap-release` child
//! ([`heap_release_main`]), whose heap discards a large freed block and trims
//! its top, a `discard-spanned` child, and a `discard-hog`
//! ([`discard_hog_main`]), which shows that a later touch of a discarded
//! committed page cannot fail with all that memmgr can promise taken; the
//! spanned child does the same at a fixed size. Each child's charge leaves svctest's budget
//! subtree before the phase goes on, memmgr's free and promised totals, each
//! net of eviction, then return to their levels, and the all-RAM-accounted
//! identity holds. The hog, whose work is most of RAM, runs once
//! ([`full_run_returns`]), the others in windows ([`windows_settle`]).

use std::os::seraph::{ReservedRange, reserve_pages, unreserve_pages};
use std::process::exit;
use std::time::Duration;

use ipc::{IpcMessage, memmgr_errors, memmgr_labels};
use syscall_abi::PAGE_SIZE;

use crate::bootstrap::Caps;
use crate::phases::heap_commit::{
    CHUNK_PAGES, HOG_BALLAST_FAILED, HOG_MARGIN_PAGES, HOG_MAX_ROUNDS, HOG_NOT_COMMITTED,
    HOG_PAST_FRAMES, HOG_STATUS_FAILED, POOL_WINDOWS, SPANNED_PAGES, ballast, children_reclaimed,
    commit_spanned, commit_to_margin, expect_region_reply, full_run_returns, memmgr_label,
    memmgr_reply, own_usage, pool_totals, region_call, touch_committed, windows_settle,
};
use crate::phases::memmgr::{deferred_bytes, recheck_deferred, returns_in_window};
use crate::phases::progress::Progress;
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: "memmgr_discard_range",
        run: discard_range_phase,
    }]
}

/// Child-mode dispatch for the argv tokens this module owns. A match
/// diverges; on a miss control returns to the caller.
pub fn reentry_main(role: &str)
{
    if role == DISCARD_HOG_ROLE
    {
        discard_hog_main(Fill::Margin);
    }
    if role == DISCARD_SPANNED_ROLE
    {
        discard_hog_main(Fill::Spanned);
    }
    if role == HEAP_RELEASE_ROLE
    {
        heap_release_main();
    }
}

/// argv[1] of the child that refaults a discarded committed region with all
/// that memmgr can promise taken.
const DISCARD_HOG_ROLE: &str = "discard-hog";
/// argv[1] of the child that does the same with commitments of
/// [`SPANNED_PAGES`].
const DISCARD_SPANNED_ROLE: &str = "discard-spanned";
/// argv[1] of the child whose heap gives its committed growth back.
const HEAP_RELEASE_ROLE: &str = "heap-release";

/// Pages of the regions the phase registers: four chunks.
const REGION_PAGES: u64 = 4 * CHUNK_PAGES;
/// Bytes of one chunk.
const CHUNK_LEN: u64 = CHUNK_PAGES * PAGE_SIZE;
/// Pages a discard of two chunks returns.
const TWO_CHUNKS: u64 = 2 * CHUNK_PAGES;
/// How often the wait for a discard's uncharge reads svctest's charge.
const UNCHARGE_POLL: Duration = Duration::from_millis(1);

/// Exit code of the discard hog: its region's registration failed.
const HOG_REGION_FAILED: i32 = 10;
/// Exit code of the discard hog: memmgr refused the discard of its region.
const HOG_DISCARD_FAILED: i32 = 11;
/// Exit code of the discard hog: a refaulted page of its region read other
/// than zero.
const HOG_NOT_ZERO: i32 = 12;

/// Bytes of each of the heap-release child's two blocks: 64 chunks, so that
/// a free of either reaches the heap's discard and trim sizes.
const RELEASE_BLOCK_BYTES: usize = 4 << 20;
/// Pages the free of the lower block must return to the pool and promise
/// again: 48 of its 64 chunks, the others left for the block's node, its
/// edges and the pages other processes take meanwhile.
const RELEASE_DISCARD_PAGES: u64 = 48 * CHUNK_PAGES;
/// Pages the free of the upper block, which trims the heap's top, must
/// uncharge: 96 of the two blocks' 128 chunks.
const RELEASE_TRIM_PAGES: u64 = 96 * CHUNK_PAGES;
/// Exit code of the heap-release child: an allocation of a block failed.
const RELEASE_ALLOC_FAILED: i32 = 10;
/// Exit code of the heap-release child: the upper block did not lie above
/// the lower one.
const RELEASE_NOT_STACKED: i32 = 11;
/// Exit code of the heap-release child: the free of the heap's top did not
/// uncharge [`RELEASE_TRIM_PAGES`].
const RELEASE_NOT_TRIMMED: i32 = 12;
/// Exit code of the heap-release child: the free of the lower block did not
/// return [`RELEASE_DISCARD_PAGES`] in any of [`POOL_WINDOWS`] windows.
const RELEASE_NOT_DISCARDED: i32 = 13;

/// The phase: the labels on regions of svctest's own, then the spanned and
/// the heap-release child in windows until memmgr's levels return around them
/// ([`windows_settle`]), the hog once ([`full_run_returns`]), then the
/// identity.
fn discard_range_phase(caps: &Caps)
{
    discard_refusals();
    let returned = (0..POOL_WINDOWS).any(|_| committed_region_window());
    assert!(
        returned,
        "a DISCARD_RANGE or SHRINK_REGION of touched committed chunks did not return their \
         frames to the pool in any of {POOL_WINDOWS} windows"
    );
    uncommitted_region();
    spanned_regions();
    windows_settle("the discard children", |children| {
        run_discard_hog(DISCARD_SPANNED_ROLE, "the discard-spanned child");
        children_reclaimed(children, "the discard-spanned child");
        run_child(
            HEAP_RELEASE_ROLE,
            "the heap-release child",
            &format!(
                "{HOG_STATUS_FAILED}=a memmgr query failed, {HOG_BALLAST_FAILED}=its ballast's \
                 allocation failed, {RELEASE_ALLOC_FAILED}=a block's allocation failed, \
                 {RELEASE_NOT_STACKED}=its blocks lay out of order, {RELEASE_NOT_TRIMMED}=the \
                 free of the heap's top uncharged too little, {RELEASE_NOT_DISCARDED}=the free of \
                 a large interior block returned too little"
            ),
        );
        children_reclaimed(children, "the heap-release child");
    });
    full_run_returns("the discard hog", || {
        run_discard_hog(DISCARD_HOG_ROLE, "the discard hog");
    });
    crate::phases::memmgr::ram_accounted_identity_phase(caps);
}

/// Run the discard hog or the spanned child, `role` (`what`, for the
/// messages), to its exit and check it exited 0.
fn run_discard_hog(role: &str, what: &str)
{
    run_child(
        role,
        what,
        &format!(
            "{HOG_STATUS_FAILED}=QUERY_POOL_STATUS failed, {HOG_NOT_COMMITTED}=it did not commit \
             what it set out to, {HOG_PAST_FRAMES}=its commitment ran past the free frames, \
             {HOG_BALLAST_FAILED}=its ballast's allocation failed, {HOG_REGION_FAILED}=its \
             region's registration failed, {HOG_DISCARD_FAILED}=its discard was refused, \
             {HOG_NOT_ZERO}=a refaulted page read other than zero, a fault=the refault of a \
             discarded committed page was declined"
        ),
    );
}

/// Reserve `pages` pages and register them as a committed region; panics
/// when either fails.
fn register_committed(pages: u64) -> ReservedRange
{
    let range = reserve_pages(pages).expect("reserving a committed region's range failed");
    let register = IpcMessage::builder(memmgr_labels::REGISTER_REGION)
        .word(0, range.va_start())
        .word(1, bytes(pages))
        .word(2, syscall::MAP_WRITABLE)
        .word(3, memmgr_labels::REGION_COMMIT)
        .build();
    let got = memmgr_label(&register, "REGISTER_REGION with REGION_COMMIT");
    assert_eq!(
        got,
        memmgr_errors::SUCCESS,
        "REGISTER_REGION with REGION_COMMIT: {got:#x}"
    );
    range
}

/// Unregister the committed region `range` holds, of `pages` pages, and
/// give its range back.
fn unregister_committed(range: ReservedRange, pages: u64)
{
    expect_region_reply(
        memmgr_labels::UNREGISTER_REGION,
        range.va_start(),
        bytes(pages),
        memmgr_errors::SUCCESS,
        "UNREGISTER_REGION of a committed region",
    );
    unreserve_pages(range);
}

/// Bytes of `pages` pages.
fn bytes(pages: u64) -> u64
{
    pages.saturating_mul(PAGE_SIZE)
}

/// The address of page `index` of the region at `base`.
fn page_va(base: u64, index: u64) -> u64
{
    base.saturating_add(bytes(index))
}

/// The word the phase writes at the start of page `index` of a region:
/// nonzero, and different on each page.
fn marker(index: u64) -> u64
{
    0x5eed_0000_0000 | index.saturating_add(1)
}

/// Write [`marker`] at the start of each of the `pages` pages from `base`.
fn write_markers(base: u64, pages: u64)
{
    for i in 0..pages
    {
        // SAFETY: the page is in a demand region this phase registered
        // writable, in a reservation of its own that no Rust object occupies;
        // the write is volatile so that it is made, and faults, here.
        unsafe { std::ptr::write_volatile(page_va(base, i) as *mut u64, marker(i)) };
    }
}

/// Assert each of the `pages` pages from `base` starts with its
/// [`marker`] when `index` lies outside `zeroed`, and reads zero in it.
fn check_pages(base: u64, pages: u64, zeroed: std::ops::Range<u64>, what: &str)
{
    for i in 0..pages
    {
        // SAFETY: as in [`write_markers`]; a read of a discarded page faults
        // in a zero-filled one.
        let got = unsafe { std::ptr::read_volatile(page_va(base, i) as *const u64) };
        let want = if zeroed.contains(&i) { 0 } else { marker(i) };
        assert_eq!(got, want, "{what}: page {i} of the region read {got:#x}");
    }
}

/// Whether memmgr's free total rises `free` pages above `before`, and its
/// promised total `promised` pages when given, in this window
/// ([`returns_in_window`]). `deferred` is memmgr's deferred total before, on
/// whose list a run the kernel still held at the unmap waits.
fn totals_rise(before: (u64, u64, u64), deferred: u64, free: u64, promised: Option<u64>) -> bool
{
    returns_in_window(deferred, || {
        pool_totals().is_some_and(|(f, p, _)| {
            f >= before.0.saturating_add(free)
                && promised.is_none_or(|n| p >= before.1.saturating_add(n))
        })
    })
}

/// memmgr's refusals, with `INVALID_ARGUMENT`, of discards on a committed
/// region of [`REGION_PAGES`] pages that break the chunk rule or leave the
/// region; none of them unmaps a page.
fn discard_refusals()
{
    use memmgr_labels::DISCARD_RANGE;

    let range = register_committed(REGION_PAGES);
    let base = range.va_start();
    write_markers(base, REGION_PAGES);
    let invalid = memmgr_errors::INVALID_ARGUMENT;
    let end = page_va(base, REGION_PAGES);
    for (va, len, what) in [
        (
            page_va(base, 1),
            CHUNK_LEN,
            "DISCARD_RANGE off a chunk boundary",
        ),
        (base, 0, "DISCARD_RANGE of no bytes"),
        (
            base,
            PAGE_SIZE,
            "DISCARD_RANGE of part of a chunk short of the end",
        ),
        (
            page_va(base, 3 * CHUNK_PAGES),
            2 * CHUNK_LEN,
            "DISCARD_RANGE past the region's end",
        ),
        (end, CHUNK_LEN, "DISCARD_RANGE where no region lies"),
    ]
    {
        expect_region_reply(DISCARD_RANGE, va, len, invalid, what);
    }
    check_pages(base, REGION_PAGES, 0..0, "after the refused discards");
    unregister_committed(range, REGION_PAGES);
}

/// One window on a committed region of [`REGION_PAGES`] touched pages: a
/// discard of its middle two chunks returns their frames and promises them
/// again while the charge stays, a repeat of it succeeds, the discarded pages
/// read zero and the rest keep their markers, and a shrink to one chunk
/// returns the frames of the three it cuts. Returns whether memmgr's totals
/// showed both returns; other processes move them inside a window.
fn committed_region_window() -> bool
{
    use memmgr_labels::{DISCARD_RANGE, SHRINK_REGION};

    let range = register_committed(REGION_PAGES);
    let base = range.va_start();
    write_markers(base, REGION_PAGES);
    let own = own_usage();
    let deferred = deferred_bytes();
    let before = pool_totals().expect("QUERY_POOL_STATUS failed");
    let success = memmgr_errors::SUCCESS;
    let middle = page_va(base, CHUNK_PAGES);
    expect_region_reply(
        DISCARD_RANGE,
        middle,
        2 * CHUNK_LEN,
        success,
        "DISCARD_RANGE of two touched chunks of a committed region",
    );
    let discarded = totals_rise(before, deferred, TWO_CHUNKS, Some(TWO_CHUNKS));
    expect_region_reply(
        DISCARD_RANGE,
        middle,
        2 * CHUNK_LEN,
        success,
        "DISCARD_RANGE repeated",
    );
    assert_eq!(
        own_usage(),
        own,
        "a discard in a committed region changed the charge, which its commitment keeps"
    );
    let zeroed = CHUNK_PAGES..3 * CHUNK_PAGES;
    check_pages(base, REGION_PAGES, zeroed, "after the committed discard");
    let deferred = deferred_bytes();
    let before = pool_totals().expect("QUERY_POOL_STATUS failed");
    expect_region_reply(
        SHRINK_REGION,
        base,
        CHUNK_LEN,
        success,
        "SHRINK_REGION of a touched committed region to one chunk",
    );
    let shrunk = totals_rise(before, deferred, 3 * CHUNK_PAGES, None);
    unregister_committed(range, CHUNK_PAGES);
    discarded && shrunk
}

/// A discard of two touched chunks of an uncommitted region of
/// [`REGION_PAGES`] pages uncharges their pages, as their runs rejoin the
/// pool, and the discarded pages then read zero while the rest keep their
/// markers.
fn uncommitted_region()
{
    let range = std::os::seraph::register_demand_paged(REGION_PAGES)
        .expect("registering an uncommitted region failed");
    let base = range.va_start();
    write_markers(base, REGION_PAGES);
    let own = own_usage();
    expect_region_reply(
        memmgr_labels::DISCARD_RANGE,
        base,
        2 * CHUNK_LEN,
        memmgr_errors::SUCCESS,
        "DISCARD_RANGE of two touched chunks of an uncommitted region",
    );
    let want = own.saturating_sub(TWO_CHUNKS);
    Progress::start()
        .until_none(UNCHARGE_POLL, || {
            recheck_deferred();
            own_usage().saturating_sub(want)
        })
        .unwrap_or_else(|why| {
            panic!(
                "the discard of {TWO_CHUNKS} touched pages of an uncommitted region left svctest \
                 charged more than {want} pages, from {own}; {why}"
            )
        });
    check_pages(
        base,
        REGION_PAGES,
        0..TWO_CHUNKS,
        "after the uncommitted discard",
    );
    // SAFETY: `range` is the region registered above, which no Rust object
    // occupies.
    unsafe { std::os::seraph::unregister_demand_paged(range) }
        .expect("unregistering the uncommitted region failed");
}

/// One call of `label` with `[va, len]`: assert that memmgr replies success
/// with part left, `data[0]` strictly between `low` and `high`, and return
/// that word.
fn partial_call(label: u64, va: u64, len: u64, (low, high): (u64, u64), what: &str) -> u64
{
    let msg = IpcMessage::builder(label).word(0, va).word(1, len).build();
    let reply = memmgr_reply(&msg, what);
    assert_eq!(
        reply.label,
        memmgr_errors::SUCCESS,
        "{what}: memmgr replied {:#x}",
        reply.label
    );
    let reached = reply.word(0);
    assert!(
        reached > low && reached < high,
        "{what}: one call of a region of {SPANNED_PAGES} pages reached {reached:#x}, not part of \
         the way from {high:#x} to {low:#x}"
    );
    reached
}

/// Committed regions of [`SPANNED_PAGES`] touched pages, over twice the span
/// memmgr takes in one call: a `DISCARD_RANGE` of the whole of one, a
/// `SHRINK_REGION` of it to one chunk and an `UNREGISTER_REGION` of the other
/// each take part of the region a call and finish over the calls after it; the
/// discarded pages read zero; the region an `UNREGISTER_REGION` has begun to
/// take refuses a resize and a discard; and svctest's charge returns to its
/// level once both are unregistered, but for the page-table donations their
/// maps drew, which stay charged and which each region's page-table
/// reservation bounds (services/memmgr/docs/ipc-interface.md § Label 9,
/// § Label 13 and § Label 20; services/memmgr/docs/memory-pool.md § Commit).
fn spanned_regions()
{
    use memmgr_labels::{DISCARD_RANGE, EXTEND_REGION, SHRINK_REGION, UNREGISTER_REGION};

    let own = own_usage();
    let success = memmgr_errors::SUCCESS;
    let len = bytes(SPANNED_PAGES);
    let range = register_committed(SPANNED_PAGES);
    let base = range.va_start();
    write_markers(base, SPANNED_PAGES);
    let at = partial_call(
        DISCARD_RANGE,
        base,
        len,
        (base, base.saturating_add(len)),
        "DISCARD_RANGE of a large region",
    );
    expect_region_reply(
        DISCARD_RANGE,
        at,
        base.saturating_add(len).saturating_sub(at),
        success,
        "DISCARD_RANGE of the rest of a large region",
    );
    check_pages(
        base,
        SPANNED_PAGES,
        0..SPANNED_PAGES,
        "after the discard of a large region",
    );
    partial_call(
        SHRINK_REGION,
        base,
        CHUNK_LEN,
        (CHUNK_LEN, len),
        "SHRINK_REGION of a large region",
    );
    expect_region_reply(
        SHRINK_REGION,
        base,
        CHUNK_LEN,
        success,
        "SHRINK_REGION of a large region to one chunk",
    );
    unregister_committed(range, CHUNK_PAGES);

    let range = register_committed(SPANNED_PAGES);
    let base = range.va_start();
    write_markers(base, SPANNED_PAGES);
    partial_call(
        UNREGISTER_REGION,
        base,
        len,
        (0, len),
        "UNREGISTER_REGION of a large region",
    );
    let invalid = memmgr_errors::INVALID_ARGUMENT;
    for (label, at_len, what) in [
        (
            EXTEND_REGION,
            len,
            "EXTEND_REGION of a region being unregistered",
        ),
        (
            SHRINK_REGION,
            CHUNK_LEN,
            "SHRINK_REGION of a region being unregistered",
        ),
        (
            DISCARD_RANGE,
            CHUNK_LEN,
            "DISCARD_RANGE of a region being unregistered",
        ),
    ]
    {
        expect_region_reply(label, base, at_len, invalid, what);
    }
    assert_eq!(
        region_call(
            UNREGISTER_REGION,
            base,
            len,
            "UNREGISTER_REGION of the rest"
        ),
        success,
        "UNREGISTER_REGION of the rest of a large region"
    );
    unreserve_pages(range);
    // A committed fault's page-table donation stays charged once its region
    // is unregistered; how many the maps drew depends on the tables svctest's
    // address space already held. Each region's reservation bounds them.
    let donations = free_pool::commit::pt_reserve(SPANNED_PAGES).saturating_mul(2);
    let left = own_usage();
    assert!(
        left >= own && left <= own.saturating_add(donations),
        "svctest's charge was {left} pages once its large committed regions were unregistered, \
         not within the {donations} pages of their page-table reservations above its level \
         {own}"
    );
}

/// Run `/system/tests/svctest <role>` (`what`, for the messages) to its exit and
/// check it exited 0; `codes` reads its other exit codes.
fn run_child(role: &str, what: &str, codes: &str)
{
    let status = std::process::Command::new("/system/tests/svctest")
        .arg(role)
        .status()
        .unwrap_or_else(|e| panic!("spawning {what} failed: {e}"));
    assert!(status.success(), "{what} exited {status:?}: {codes}");
}

// ── The children ─────────────────────────────────────────────────────────────

/// What the discard hog commits beside its region.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Fill
{
    /// All but the margin of what memmgr can still promise
    /// ([`commit_to_margin`]).
    Margin,
    /// [`SPANNED_PAGES`] ([`commit_spanned`]).
    Spanned,
}

/// Child role: register and touch a committed region of more pages than
/// [`HOG_MARGIN_PAGES`] and memmgr's growth floor together, commit through the
/// heap all but the margin of what memmgr can still promise and touch it,
/// discard the whole region, commit down to the margin again and touch that,
/// then read every page of the region, each refaulting, and exit 0. A
/// discard that let its pages' promise go would leave the second commitment
/// room to take them, and memmgr would decline the refault, killing the
/// child; a refaulted page that read other than zero exits
/// [`HOG_NOT_ZERO`]. With [`Fill::Spanned`] the region and each commitment
/// are [`SPANNED_PAGES`], so the child takes a fixed part of the pool.
fn discard_hog_main(fill: Fill) -> !
{
    let _ballast = ballast();
    let mut held: Vec<Vec<u8>> = Vec::with_capacity(HOG_MAX_ROUNDS);
    let Some((_, _, floor)) = pool_totals()
    else
    {
        exit(HOG_STATUS_FAILED)
    };
    let pages = match fill
    {
        Fill::Margin => HOG_MARGIN_PAGES
            .saturating_add(floor)
            .saturating_mul(2)
            .next_multiple_of(CHUNK_PAGES),
        Fill::Spanned => SPANNED_PAGES,
    };
    let Ok(range) = reserve_pages(pages)
    else
    {
        exit(HOG_REGION_FAILED)
    };
    let base = range.va_start();
    let register = IpcMessage::builder(memmgr_labels::REGISTER_REGION)
        .word(0, base)
        .word(1, bytes(pages))
        .word(2, syscall::MAP_WRITABLE)
        .word(3, memmgr_labels::REGION_COMMIT)
        .build();
    if memmgr_label(&register, "REGISTER_REGION") != memmgr_errors::SUCCESS
    {
        exit(HOG_REGION_FAILED);
    }
    write_markers(base, pages);
    let mut rounds = HOG_MAX_ROUNDS;
    let mut commit = |held: &mut Vec<Vec<u8>>| match fill
    {
        Fill::Margin =>
        {
            let _ = commit_to_margin(held, &mut rounds);
        }
        Fill::Spanned => commit_spanned(held),
    };
    commit(&mut held);
    touch_committed(&mut held);
    if region_call(
        memmgr_labels::DISCARD_RANGE,
        base,
        bytes(pages),
        "DISCARD_RANGE",
    ) != memmgr_errors::SUCCESS
    {
        exit(HOG_DISCARD_FAILED);
    }
    let first = held.len();
    commit(&mut held);
    touch_committed(held.get_mut(first..).unwrap_or_default());
    for i in 0..pages
    {
        // SAFETY: as in [`write_markers`]; the read refaults the discarded
        // page.
        let got = unsafe { std::ptr::read_volatile(page_va(base, i) as *const u64) };
        if got != 0
        {
            exit(HOG_NOT_ZERO);
        }
    }
    exit(0);
}

/// Child role: past a [`ballast`] that fills the heap's floor, allocate two
/// blocks of [`RELEASE_BLOCK_BYTES`], the upper above the lower, and touch
/// the lower. The free of the lower block, inside the heap, makes the heap
/// discard its chunks, which return to memmgr's pool and are promised again;
/// the free of the upper one, the heap's top, makes the heap trim its
/// committed growth, which uncharges the pages cut. Repeats in up to
/// [`POOL_WINDOWS`] windows until memmgr's totals show the discard, since
/// other processes move them inside one, and exits 0.
fn heap_release_main() -> !
{
    let _ballast = ballast();
    for _ in 0..POOL_WINDOWS
    {
        let mut lower: Vec<u8> = Vec::new();
        let mut upper: Vec<u8> = Vec::new();
        if lower.try_reserve_exact(RELEASE_BLOCK_BYTES).is_err()
            || upper.try_reserve_exact(RELEASE_BLOCK_BYTES).is_err()
        {
            exit(RELEASE_ALLOC_FAILED);
        }
        if (upper.as_ptr() as usize) < (lower.as_ptr() as usize).saturating_add(RELEASE_BLOCK_BYTES)
        {
            exit(RELEASE_NOT_STACKED);
        }
        touch_committed(std::slice::from_mut(&mut lower));
        let Some(((own, _, _), before)) = crate::phases::budget::memory_usage().zip(pool_totals())
        else
        {
            exit(HOG_STATUS_FAILED)
        };
        let deferred = deferred_bytes();
        drop(lower);
        let discarded = totals_rise(
            before,
            deferred,
            RELEASE_DISCARD_PAGES,
            Some(RELEASE_DISCARD_PAGES),
        );
        drop(upper);
        let Some((trimmed, _, _)) = crate::phases::budget::memory_usage()
        else
        {
            exit(HOG_STATUS_FAILED)
        };
        if trimmed.saturating_add(RELEASE_TRIM_PAGES) > own
        {
            exit(RELEASE_NOT_TRIMMED);
        }
        if discarded
        {
            exit(0);
        }
    }
    exit(RELEASE_NOT_DISCARDED);
}
