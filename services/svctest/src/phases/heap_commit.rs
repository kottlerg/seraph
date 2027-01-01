// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/heap_commit.rs

//! Committed regions (`memmgr_labels::REGION_COMMIT`;
//! services/memmgr/docs/memory-pool.md § Commit), through their labels and
//! through the std heap, whose growth above its floor is one committed region
//! (docs/userspace-memory-model.md § Byte Heap).
//!
//! The phase first drives the labels on a region of its own
//! ([`region_resize`]). It then runs children of `/system/tests/svctest`: a
//! `heap-commit-limited` child under a max of [`LIMITED_MAX_PAGES`]
//! ([`limited_child_main`]), whose `try_reserve` past the max returns `Err`
//! and which keeps running, a `heap-commit-spanned` child
//! ([`spanned_child_main`]), which commits and touches [`SPANNED_PAGES`], and
//! a `heap-commit-hog` ([`hog_main`]), which commits all but [`HOG_MARGIN_PAGES`] of what the free frames can still
//! back ([`uncommitted_available`]), its commitments' page-table reservations
//! and metadata bounds counted ([`commit_to_margin`]), sees a best-effort
//! grant of one page past what memmgr may grant a node outside the reserve
//! ([`grant_room`]) refused although free pages exist, and touches every page
//! it committed with no fault declined. Each child's charge leaves
//! svctest's budget subtree before the phase goes on, memmgr's free and
//! promised totals, each net of eviction, then return to their levels
//! ([`PoolLevels`]), and the all-RAM-accounted identity holds.
//!
//! The levels are system-wide, so another process moves them inside a window,
//! and a window it moved runs again. The windows therefore hold only children
//! of a fixed size, whose levels return to the page ([`windows_settle`]), and
//! the hog, whose work is most of RAM, runs once: memmgr loses no page over it,
//! and its levels return but for the metadata memmgr keeps and what the rest of
//! the boot may take meanwhile ([`full_run_returns`]).

use std::os::seraph::startup_info;
use std::process::exit;
use std::time::Duration;

use ipc::{IpcMessage, memmgr_errors, memmgr_labels};
use syscall_abi::PAGE_SIZE;

use crate::bootstrap::Caps;
use crate::phases::budget;
use crate::phases::memmgr::returns_in_window;
use crate::phases::progress::Progress;
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: "memmgr_heap_commit",
        run: heap_commit_phase,
    }]
}

/// Child-mode dispatch for the argv tokens this module owns. A match
/// diverges; on a miss control returns to the caller.
pub fn reentry_main(role: &str)
{
    if role == LIMITED_ROLE
    {
        limited_child_main();
    }
    if role == SPANNED_ROLE
    {
        spanned_child_main();
    }
    if role == HOG_ROLE
    {
        hog_main();
    }
}

/// argv[1] of the child the phase creates with a max.
const LIMITED_ROLE: &str = "heap-commit-limited";
/// argv[1] of the child that commits [`SPANNED_PAGES`].
const SPANNED_ROLE: &str = "heap-commit-spanned";
/// argv[1] of the child that commits what memmgr can still promise.
const HOG_ROLE: &str = "heap-commit-hog";

/// The max in pages of the limited child: room for its image, its stacks, its
/// heap floor and [`LIMITED_KEEP_BYTES`] of growth.
const LIMITED_MAX_PAGES: u64 = 4096;
/// Pages the limited child's first reservation asks: past its max even with
/// the whole heap floor free to hold part of it.
const PAST_MAX_PAGES: u64 = 2 * LIMITED_MAX_PAGES;
/// Bytes the limited child allocates and writes after its refused
/// reservation: more than its heap floor holds, so its heap grows.
const LIMITED_KEEP_BYTES: usize = 4 << 20;
/// Exit code: `try_reserve` of [`PAST_MAX_PAGES`] pages succeeded.
const LIMITED_PAST_MAX_GRANTED: i32 = 2;
/// Exit code: the allocation of [`LIMITED_KEEP_BYTES`] failed.
const LIMITED_KEEP_FAILED: i32 = 3;
/// Exit code: a page of the kept allocation read back other than written.
const LIMITED_KEEP_CORRUPT: i32 = 4;

/// Pages the hog leaves uncommitted, for the other processes of the boot to
/// allocate while it runs; its commitment ends when it has at most this many
/// left to commit.
pub(crate) const HOG_MARGIN_PAGES: u64 = 1024;
/// Reservations the hog may attempt before it gives up, over all its
/// commitments down to the margin: each failure halves the next attempt, and
/// each success commits at least half of what is left above the margin.
pub(crate) const HOG_MAX_ROUNDS: usize = 256;
/// Grants past what is left the hog may ask before it gives up: each one
/// memmgr admits means another process freed pages after the hog read what
/// was left, and the hog gives it back before it asks again.
const HOG_REFUSAL_ATTEMPTS: usize = 8;
/// Bytes of the hog's ballast: the size of the heap's floor, so the ballast
/// holds at least what the floor has free.
const HOG_BALLAST_BYTES: usize = 2 << 20;
/// Exit code: a `QUERY_POOL_STATUS` call to memmgr failed or was refused.
pub(crate) const HOG_STATUS_FAILED: i32 = 2;
/// Exit code: the hog did not commit down to [`HOG_MARGIN_PAGES`] in
/// [`HOG_MAX_ROUNDS`] attempts.
pub(crate) const HOG_NOT_COMMITTED: i32 = 3;
/// Exit code: a grant of one page past what is left was admitted in each of
/// [`HOG_REFUSAL_ATTEMPTS`] attempts, or refused other than with
/// `OUT_OF_MEMORY_BEST_EFFORT`.
const HOG_GRANT_NOT_REFUSED: i32 = 4;
/// Exit code: the refusal reported no free pages past the grant asked, so it
/// did not show a refusal of pages the pool holds.
const HOG_NO_FREE_PAGES: i32 = 5;
/// Exit code: the allocation of the ballast failed.
pub(crate) const HOG_BALLAST_FAILED: i32 = 6;
/// Exit code: memmgr refused the release of a grant it admitted past what
/// was left, or its grant reply had no valid layout.
const HOG_RELEASE_FAILED: i32 = 7;
/// Exit code: a commitment the hog made within what the free frames could
/// still back ([`uncommitted_available`]) left them short of `promised` and
/// the growth floor, so memmgr promised it past the free frames.
pub(crate) const HOG_PAST_FRAMES: i32 = 8;

/// Pages past an allocation's own that the heap's committed region can grow
/// by to hold it: the growth is a whole number of chunks and covers the
/// allocation's header beside its bytes (docs/userspace-memory-model.md
/// § Byte Heap), so at most two chunks more.
const HEAP_GROWTH_SLACK_PAGES: u64 = 2 * CHUNK_PAGES;

/// Pages of one memmgr demand chunk, the unit `SHRINK_REGION` and
/// `DISCARD_RANGE` take.
pub(crate) const CHUNK_PAGES: u64 = memmgr_labels::DEMAND_CHUNK_BYTES / PAGE_SIZE;
/// Pages the phase's own committed region is registered with: two chunks.
const REGION_PAGES: u64 = 2 * CHUNK_PAGES;

/// Pages of a committed region over twice the span memmgr takes in one
/// `DISCARD_RANGE`, `SHRINK_REGION` or `UNREGISTER_REGION` call: 132 chunks.
pub(crate) const SPANNED_PAGES: u64 = 132 * CHUNK_PAGES;

/// Sample windows the phase retries: memmgr's totals are system-wide, and
/// other processes can move them inside one.
pub(crate) const POOL_WINDOWS: u32 = 8;
/// Windows of [`windows_settle`], each of children of a fixed size, about a
/// second, so many are cheap: enough to outlast another process's burst, such
/// as svcmgr's restarts of a crashing service early in a boot.
const SETTLE_WINDOWS: u32 = 32;
/// Pages by which memmgr's free total, its metadata counted with it, may stand
/// below that before a run of a child that takes most of RAM, and its promised
/// total above it ([`full_run_returns`]): what the other processes of the boot
/// take meanwhile. A page memmgr lost is judged apart, with no tolerance. A
/// test tolerance.
const FULL_RUN_SLACK_PAGES: u64 = 8192;
/// How long the phase waits for memmgr to reclaim a child that has exited with
/// no step of it seen ([`Progress`]). A test wait bound: procmgr's teardown of
/// the hog and memmgr's reclaim of what it committed, most of RAM, whose
/// charge may leave in few steps.
const RECLAIM_STALL: Duration = Duration::from_secs(120);
/// How often a wait on memmgr's charge or totals reads them.
const RECLAIM_POLL: Duration = Duration::from_millis(1);

/// The phase: the labels on a region of svctest's own, then the limited and
/// the spanned child in windows until memmgr's levels return around them
/// ([`windows_settle`]), the hog once ([`full_run_returns`]), then the
/// identity. Each child's exit is followed by memmgr's reclaim of it
/// ([`children_reclaimed`]), so no window starts, and no child is created,
/// while an earlier child's charge and commitment are still held.
fn heap_commit_phase(caps: &Caps)
{
    region_resize();
    windows_settle("the heap-commit children", |children| {
        run_limited_child();
        children_reclaimed(children, "the heap-commit limited child");
        run_hog(SPANNED_ROLE);
        children_reclaimed(children, "the heap-commit spanned child");
    });
    full_run_returns("the heap-commit hog", || run_hog(HOG_ROLE));
    crate::phases::memmgr::ram_accounted_identity_phase(caps);
}

/// memmgr's `QUERY_POOL_STATUS` free total, promised total and growth floor
/// (`data[3]`, `data[8]` and `data[11]`), in pages; `None` when the call
/// fails or is refused. Allocates nothing.
pub(crate) fn pool_totals() -> Option<(u64, u64, u64)>
{
    let req = IpcMessage::new(memmgr_labels::QUERY_POOL_STATUS);
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let reply = unsafe {
        ipc::ipc_call(
            startup_info().memmgr_endpoint,
            &req,
            std::os::seraph::current_ipc_buf(),
        )
    }
    .ok()?;
    (reply.label == memmgr_errors::SUCCESS).then(|| {
        (
            reply.word(3) / PAGE_SIZE,
            reply.word(8) / PAGE_SIZE,
            reply.word(11) / PAGE_SIZE,
        )
    })
}

/// memmgr's `QUERY_POOL_STATUS` totals a window compares, in pages: the free
/// total (`data[3]`), the promised total (`data[8]`), the store and swapped
/// totals (`data[9]` and `data[10]`) that net eviction out of the free total
/// ([`Self::net_free`]), and the part of `promised` evicted committed chunks
/// hold (`data[18]`), which nets it out of the promised total
/// ([`Self::net_promised`]). A run of most of RAM compares two more
/// ([`full_run_returns`]): memmgr's metadata (`data[20]`), and the pages in no
/// account, the pool's (`data[2]`) less the free, deferred, store, metadata and
/// held ones (`data[3]`, `data[4]`, `data[9]`, `data[20]` and `data[21]`), which
/// rise only when memmgr loses a page (services/memmgr/docs/ipc-interface.md
/// § Label 6).
#[derive(Clone, Copy)]
struct PoolLevels
{
    free: u64,
    promised: u64,
    store: u64,
    swapped: u64,
    committed_swapped: u64,
    metadata: u64,
    unaccounted: i128,
    /// The deferred total (`data[4]`), in bytes, which no level compares:
    /// what a window waits to see pooled ([`returns_in_window`]).
    deferred: u64,
}

impl PoolLevels
{
    /// Read the totals; panics when the call fails or is refused. Allocates
    /// nothing.
    fn read() -> Self
    {
        let req = IpcMessage::new(memmgr_labels::QUERY_POOL_STATUS);
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
        let reply = unsafe {
            ipc::ipc_call(
                startup_info().memmgr_endpoint,
                &req,
                std::os::seraph::current_ipc_buf(),
            )
        }
        .expect("QUERY_POOL_STATUS failed");
        assert_eq!(
            reply.label,
            memmgr_errors::SUCCESS,
            "QUERY_POOL_STATUS refused"
        );
        let pages = |word: usize| reply.word(word) / PAGE_SIZE;
        // The pool's pages less those of each account memmgr keeps.
        let unaccounted = [3, 4, 9, 20, 21]
            .into_iter()
            .fold(i128::from(pages(2)), |left, account| {
                left.wrapping_sub(i128::from(pages(account)))
            });
        Self {
            free: pages(3),
            promised: pages(8),
            store: pages(9),
            swapped: pages(10),
            committed_swapped: pages(18),
            metadata: pages(20),
            unaccounted,
            deferred: reply.word(4),
        }
    }

    /// The free total net of eviction: the free pages there would be with
    /// every evicted chunk restored and its store runs freed, `free + store -
    /// swapped`. memmgr evicts other processes' cold chunks in the background
    /// while the hog holds the pool `LOW`, and restores one on its next fault
    /// (services/memmgr/docs/memory-pool.md § Eviction), so the free total
    /// alone can read differently after a window although every page the
    /// window took came back. An eviction of a chunk of `b` backed pages into
    /// `s` store pages raises `free` by `b - s`, `store` by `s` and
    /// `swapped` by `b`; a restore reverses it, and a write of the chunk to
    /// the disk tier moves its `s` store pages to `free`. A chunk whose
    /// stream gains nothing, held raw on its own frames for a swap slot, moves
    /// none of them until its write, which raises `free` and `swapped` by
    /// `b`. None of them moves this sum, which an allocation or a free moves
    /// page for page.
    fn net_free(&self) -> i128
    {
        i128::from(self.free)
            .wrapping_add(i128::from(self.store))
            .wrapping_sub(i128::from(self.swapped))
    }

    /// The promised total net of eviction: `promised` less the pages of it
    /// that evicted committed chunks hold, `promised - committed_swapped`.
    /// While a swap service has registered slots memmgr evicts committed
    /// chunks too, any process's, and each one's `b` backed pages join
    /// `promised` for its restore once it holds no frame of its own, and
    /// leave it at the restore (services/memmgr/docs/memory-pool.md § Commit,
    /// Overcommit); `committed_swapped` moves with them, so neither moves this
    /// difference, which a commitment's registration, its faults and its
    /// release move.
    fn net_promised(&self) -> i128
    {
        i128::from(self.promised).wrapping_sub(i128::from(self.committed_swapped))
    }

    /// The free total net of eviction with memmgr's metadata counted in it.
    /// memmgr's arena grows to the most nodes it ever held at once and keeps
    /// those pages (services/memmgr/docs/memory-pool.md § Metadata Arena), so
    /// the first child to take most of RAM leaves the free total lower by the
    /// nodes of its chunks, a count that grows with RAM; this sum such a
    /// growth does not move.
    fn net_free_and_metadata(&self) -> i128
    {
        self.net_free().wrapping_add(i128::from(self.metadata))
    }

    /// What a window compares: the free and promised totals net of
    /// eviction.
    fn level(&self) -> (i128, i128)
    {
        (self.net_free(), self.net_promised())
    }
}

impl std::fmt::Display for PoolLevels
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result
    {
        write!(
            f,
            "{} free net of eviction ({} free, {} in the store, {} swapped) and {} promised net \
             of eviction ({} promised, {} of it for evicted committed chunks)",
            self.net_free(),
            self.free,
            self.store,
            self.swapped,
            self.net_promised(),
            self.promised,
            self.committed_swapped
        )
    }
}

/// memmgr's levels once its deferred list has settled
/// ([`budget::settled_pool_free`]).
fn settled_levels() -> PoolLevels
{
    let _ = budget::settled_pool_free();
    PoolLevels::read()
}

/// Whether memmgr's levels return to `before`'s ([`PoolLevels::level`]) in this
/// window ([`returns_in_window`]). `Err` carries the totals read last.
fn levels_settle_to(before: PoolLevels) -> Result<(), PoolLevels>
{
    let mut last = before;
    let back = returns_in_window(before.deferred, || {
        last = PoolLevels::read();
        last.level() == before.level()
    });
    if back { Ok(()) } else { Err(last) }
}

/// Run `window` in up to [`SETTLE_WINDOWS`] windows, until memmgr's free and
/// promised totals net of eviction return after one to the levels they read
/// before it ([`PoolLevels`], [`settled_levels`],
/// [`levels_settle_to`]). `window` takes what memmgr charged svctest's
/// descendants before it ([`children_charge`]). Panics, naming `what`,
/// when no window settles, stating the last window's levels and the totals it
/// read last, so the failure shows which total missed and by how many pages.
pub(crate) fn windows_settle(what: &str, mut window: impl FnMut(u64))
{
    let mut missed = None;
    for _ in 0..SETTLE_WINDOWS
    {
        let children = children_charge();
        let before = settled_levels();
        window(children);
        match levels_settle_to(before)
        {
            Ok(()) => return,
            Err(last) => missed = Some((before, last)),
        }
    }
    if let Some((before, last)) = missed
    {
        panic!(
            "memmgr's levels did not return after {what} in any of {SETTLE_WINDOWS} windows: \
             the last window's levels were {before}, and it read last {last}, {:+} free net of \
             eviction and {:+} promised net of eviction",
            last.net_free().wrapping_sub(before.net_free()),
            last.net_promised().wrapping_sub(before.net_promised())
        );
    }
}

/// Run `child`, a child of svctest whose work is most of RAM, once, wait until
/// memmgr has reclaimed it ([`children_reclaimed`]), then until memmgr has lost
/// no page over it, the pages in no account not above those before it
/// ([`PoolLevels`]), and its free total net of eviction, its metadata counted
/// in it ([`PoolLevels::net_free_and_metadata`]), and its promised total net of
/// eviction are back within [`FULL_RUN_SLACK_PAGES`] of the levels they read
/// before it. No other process's allocations move the pages in no account, so
/// that check has no tolerance. Another process that frees pages meanwhile
/// raises the free total or lowers the promised one, which passes: a page
/// memmgr still holds for the child, or still promises, does neither. Levels
/// nearer those bounds than before are a step of the wait ([`Progress`]).
/// Panics, naming `what`, once none comes and they have not returned.
pub(crate) fn full_run_returns(what: &str, child: impl FnOnce())
{
    let children = children_charge();
    let before = settled_levels();
    child();
    children_reclaimed(children, what);
    let slack = i128::from(FULL_RUN_SLACK_PAGES);
    let mut progress = Progress::start();
    loop
    {
        crate::phases::memmgr::recheck_deferred();
        let after = PoolLevels::read();
        let lost = after.unaccounted.wrapping_sub(before.unaccounted);
        let free = after
            .net_free_and_metadata()
            .wrapping_sub(before.net_free_and_metadata());
        let promised = after.net_promised().wrapping_sub(before.net_promised());
        let moved = format!(
            "{lost:+} pages in no account, {free:+} free with the metadata and {promised:+} \
             promised, net of eviction, the metadata {:+}",
            i128::from(after.metadata).wrapping_sub(i128::from(before.metadata))
        );
        let apart = lost
            .max(0)
            .saturating_add(slack.saturating_neg().saturating_sub(free).max(0))
            .saturating_add(promised.saturating_sub(slack).max(0));
        if progress.nearing(u64::try_from(apart).unwrap_or(u64::MAX))
        {
            std::os::seraph::log!("{what}: memmgr's levels moved {moved}");
            return;
        }
        progress.look();
        if let Some(why) = progress.ended()
        {
            panic!(
                "memmgr's levels did not return after {what}: from {before}, they moved {moved}, \
                 where no page may be lost and the rest of the boot may take \
                 {FULL_RUN_SLACK_PAGES} pages: {why}"
            );
        }
        std::thread::sleep(RECLAIM_POLL);
    }
}

/// What memmgr charges svctest's descendants, in pages: the subtree count of
/// svctest's budget node less its own (`QUERY_MEMORY_USAGE`).
pub(crate) fn children_charge() -> u64
{
    let (own, _, subtree) = budget::memory_usage().expect("QUERY_MEMORY_USAGE failed");
    subtree.saturating_sub(own)
}

/// Wait until what memmgr charges svctest's descendants reads at most
/// `level`, the charge before `what` was created, each poll after a recheck
/// of memmgr's deferred list, on which runs the kernel still held at the
/// child's teardown wait charged. Neither the child's exit as std's
/// `status()` sees it nor procmgr's `DESTROY_PROCESS` reply waits for
/// memmgr's `PROCESS_DIED`, which frees the child's budget node, its regions
/// and its commitment. A charge nearer `level` is a step of the wait
/// ([`Progress`]); panics once none has come for [`RECLAIM_STALL`].
pub(crate) fn children_reclaimed(level: u64, what: &str)
{
    Progress::start()
        .stalled_after(RECLAIM_STALL)
        .until_none(RECLAIM_POLL, || {
            crate::phases::memmgr::recheck_deferred();
            children_charge().saturating_sub(level)
        })
        .unwrap_or_else(|why| {
            panic!(
                "memmgr still charged svctest's descendants more than the {level} pages before \
                 {what}, after its exit; {why}"
            )
        });
}

/// memmgr's reply to `msg`.
pub(crate) fn memmgr_reply(msg: &IpcMessage, what: &str) -> IpcMessage
{
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    unsafe {
        ipc::ipc_call(
            startup_info().memmgr_endpoint,
            msg,
            std::os::seraph::current_ipc_buf(),
        )
    }
    .unwrap_or_else(|e| panic!("{what}: ipc_call failed ({e})"))
}

/// memmgr's reply label to `msg`.
pub(crate) fn memmgr_label(msg: &IpcMessage, what: &str) -> u64
{
    memmgr_reply(msg, what).label
}

/// Send `label` with `[va, len]` to memmgr, and again for as long as it
/// replies success with part left: an `UNREGISTER_REGION`, `SHRINK_REGION`
/// or `DISCARD_RANGE` covers a bounded span a call, the reply's `data[0]`
/// saying how far it reached (services/memmgr/docs/ipc-interface.md § Label 9,
/// § Label 13 and § Label 20). Panics when a call reaches no further than the
/// one before. memmgr's last reply label.
pub(crate) fn region_call(label: u64, va: u64, len: u64, what: &str) -> u64
{
    use memmgr_labels::{DISCARD_RANGE, SHRINK_REGION, UNREGISTER_REGION};

    let end = va.saturating_add(len);
    let (mut at, mut reached) = (va, u64::MAX);
    loop
    {
        let msg = IpcMessage::builder(label)
            .word(0, at)
            .word(
                1,
                if label == DISCARD_RANGE
                {
                    end.saturating_sub(at)
                }
                else
                {
                    len
                },
            )
            .build();
        let reply = memmgr_reply(&msg, what);
        if reply.label != memmgr_errors::SUCCESS
        {
            return reply.label;
        }
        let now = reply.word(0);
        let done = match label
        {
            UNREGISTER_REGION => now == 0,
            SHRINK_REGION => now <= len,
            DISCARD_RANGE => now >= end,
            _ => true,
        };
        if done
        {
            return reply.label;
        }
        let progressed = if label == DISCARD_RANGE
        {
            now > at
        }
        else
        {
            now < reached
        };
        assert!(
            progressed,
            "{what}: memmgr replied {now:#x}, no further than the call before"
        );
        reached = now;
        if label == DISCARD_RANGE
        {
            at = now;
        }
    }
}

/// Send `label` with `[va, len]` to memmgr until it is done
/// ([`region_call`]) and assert it replies `want`.
pub(crate) fn expect_region_reply(label: u64, va: u64, len: u64, want: u64, what: &str)
{
    let got = region_call(label, va, len, what);
    assert_eq!(got, want, "{what}: memmgr replied {got:#x}");
}

/// svctest's own usage (`QUERY_MEMORY_USAGE` `data[0]`), in pages.
pub(crate) fn own_usage() -> u64
{
    budget::memory_usage().expect("QUERY_MEMORY_USAGE failed").0
}

/// `REGISTER_REGION` with `REGION_COMMIT`, `EXTEND_REGION` and
/// `SHRINK_REGION` on a region of svctest's own:
///
/// 1. The registration charges the region's pages to svctest's node and
///    counts them in `promised`.
/// 2. memmgr refuses with `INVALID_ARGUMENT` an extension below the length,
///    a cut to a length that is no chunk multiple or above the length, an
///    extension at an address no committed region is based at, and an
///    extension of an uncommitted region ([`region_refusals`]).
/// 3. An extension to twice the length charges the added pages; a touch of
///    every page then charges nothing more ([`grow_and_touch`]).
/// 4. A cut to one chunk uncharges the pages cut, a repeat of it changes
///    nothing, and the unregistration of the one-chunk region the cut left
///    uncharges the rest ([`cut_and_unregister`]).
fn region_resize()
{
    use memmgr_labels::{REGION_COMMIT, REGISTER_REGION};

    let range = std::os::seraph::reserve_pages(GROWN_PAGES)
        .expect("reserving the committed region's range failed");
    let base = range.va_start();

    let own0 = own_usage();
    let register = IpcMessage::builder(REGISTER_REGION)
        .word(0, base)
        .word(1, REGION_PAGES * PAGE_SIZE)
        .word(2, syscall::MAP_WRITABLE)
        .word(3, REGION_COMMIT)
        .build();
    let got = memmgr_label(&register, "REGISTER_REGION with REGION_COMMIT");
    assert_eq!(
        got,
        memmgr_errors::SUCCESS,
        "REGISTER_REGION with REGION_COMMIT: {got:#x}"
    );
    let own1 = own_usage();
    assert!(
        own1.saturating_sub(own0) >= REGION_PAGES,
        "the committed registration charged {} pages, below its {REGION_PAGES}",
        own1.saturating_sub(own0)
    );
    let (_, promised, _) = pool_totals().expect("QUERY_POOL_STATUS failed");
    assert!(
        promised >= REGION_PAGES,
        "promised reads {promised} pages with {REGION_PAGES} committed and untouched"
    );

    region_refusals(base);
    let own3 = grow_and_touch(base, own1);
    cut_and_unregister(base, own0, own3);
    std::os::seraph::unreserve_pages(range);
}

/// Pages of the phase's committed region once extended: twice its
/// registered length.
const GROWN_PAGES: u64 = 2 * REGION_PAGES;

/// memmgr's refusals, with `INVALID_ARGUMENT`, of resizes of the committed
/// region at `base`, of [`REGION_PAGES`] pages, that cannot apply.
fn region_refusals(base: u64)
{
    use memmgr_labels::{EXTEND_REGION, SHRINK_REGION};

    let invalid = memmgr_errors::INVALID_ARGUMENT;
    expect_region_reply(
        EXTEND_REGION,
        base,
        (REGION_PAGES - 1) * PAGE_SIZE,
        invalid,
        "EXTEND_REGION below the length",
    );
    expect_region_reply(
        SHRINK_REGION,
        base,
        (CHUNK_PAGES + 1) * PAGE_SIZE,
        invalid,
        "SHRINK_REGION to a length that is no chunk multiple",
    );
    expect_region_reply(
        SHRINK_REGION,
        base,
        GROWN_PAGES * PAGE_SIZE,
        invalid,
        "SHRINK_REGION above the length",
    );
    expect_region_reply(
        EXTEND_REGION,
        base.saturating_add(PAGE_SIZE),
        GROWN_PAGES * PAGE_SIZE,
        invalid,
        "EXTEND_REGION at an address no committed region is based at",
    );
    let plain = std::os::seraph::register_demand_paged(1)
        .expect("registering an uncommitted region failed");
    expect_region_reply(
        EXTEND_REGION,
        plain.va_start(),
        2 * PAGE_SIZE,
        invalid,
        "EXTEND_REGION of an uncommitted region",
    );
    // SAFETY: `plain` is the region registered above, which nothing touched.
    unsafe { std::os::seraph::unregister_demand_paged(plain) }
        .expect("unregistering the uncommitted region failed");
}

/// Extend the committed region at `base` to [`GROWN_PAGES`] pages, check
/// the extension charged its pages to svctest's node, charged `own1` pages
/// before it, then write every page of the region and check the writes
/// charged nothing. Returns the charge after the writes.
fn grow_and_touch(base: u64, own1: u64) -> u64
{
    expect_region_reply(
        memmgr_labels::EXTEND_REGION,
        base,
        GROWN_PAGES * PAGE_SIZE,
        memmgr_errors::SUCCESS,
        "EXTEND_REGION to twice the length",
    );
    let own2 = own_usage();
    assert!(
        own2.saturating_sub(own1) >= GROWN_PAGES - REGION_PAGES,
        "the extension charged {} pages, below its {}",
        own2.saturating_sub(own1),
        GROWN_PAGES - REGION_PAGES
    );
    let mut va = base;
    for _ in 0..GROWN_PAGES
    {
        // SAFETY: `va` is a page of the committed region registered and
        // extended above, in a reservation of this phase that no Rust object
        // occupies; the write is volatile so that it is made, and faults, here.
        unsafe { std::ptr::write_volatile(va as *mut u8, 1) };
        va = va.saturating_add(PAGE_SIZE);
    }
    let own3 = own_usage();
    assert_eq!(
        own3, own2,
        "touching committed pages changed the charge: their pages and page tables were charged \
         at the commitment"
    );
    own3
}

/// Cut the committed region at `base`, of [`GROWN_PAGES`] touched pages
/// with svctest's node charged `own3`, to one chunk, repeat the cut, and
/// unregister the rest, checking the charge each step leaves against `own3`
/// and `own0`, the charge before the registration.
fn cut_and_unregister(base: u64, own0: u64, own3: u64)
{
    let success = memmgr_errors::SUCCESS;
    let chunk_len = CHUNK_PAGES * PAGE_SIZE;
    expect_region_reply(
        memmgr_labels::SHRINK_REGION,
        base,
        chunk_len,
        success,
        "SHRINK_REGION to one chunk",
    );
    let own4 = own_usage();
    assert!(
        own3.saturating_sub(own4) >= GROWN_PAGES - CHUNK_PAGES,
        "the cut uncharged {} pages, below the {} cut",
        own3.saturating_sub(own4),
        GROWN_PAGES - CHUNK_PAGES
    );
    expect_region_reply(
        memmgr_labels::SHRINK_REGION,
        base,
        chunk_len,
        success,
        "SHRINK_REGION repeated",
    );
    assert_eq!(own_usage(), own4, "the repeated cut changed the charge");
    expect_region_reply(
        memmgr_labels::UNREGISTER_REGION,
        base,
        chunk_len,
        success,
        "UNREGISTER_REGION of the cut region",
    );
    let own5 = own_usage();
    assert!(
        own4.saturating_sub(own5) >= CHUNK_PAGES && own5 >= own0,
        "the unregistration left {own5} pages charged, from {own4}, against {own0} before the \
         registration"
    );
}

/// Create the limited child under a max of [`LIMITED_MAX_PAGES`], run it to
/// its exit, destroy it, and check its exit code.
fn run_limited_child()
{
    let what = "the heap-commit limited child";
    let (handle, thread) = budget::create_with_max(LIMITED_ROLE, LIMITED_MAX_PAGES, what);
    let reason = budget::run_to_exit(handle, what);
    let _ = syscall::cap_delete(thread);
    let _ = syscall::cap_delete(handle);
    assert_eq!(
        reason, 0,
        "{what} exit reason {reason:#x}: {LIMITED_PAST_MAX_GRANTED}=a reservation past its max \
         succeeded, {LIMITED_KEEP_FAILED}=an allocation under its max failed, \
         {LIMITED_KEEP_CORRUPT}=its allocation read back wrong, a fault reason=it was killed"
    );
}

/// Run the hog, or the spanned child, whose exit codes are the hog's, as
/// `role` to its exit and check its exit code.
fn run_hog(role: &str)
{
    let status = std::process::Command::new("/system/tests/svctest")
        .arg(role)
        .status()
        .unwrap_or_else(|e| panic!("spawning the {role} child failed: {e}"));
    assert!(
        status.success(),
        "the {role} child exited {status:?}: {HOG_STATUS_FAILED}=QUERY_POOL_STATUS failed, \
         {HOG_NOT_COMMITTED}=it did not commit down to its margin, {HOG_GRANT_NOT_REFUSED}=a grant \
         past what is left was admitted in every attempt, {HOG_NO_FREE_PAGES}=the refusal showed no free \
         pages, {HOG_BALLAST_FAILED}=its ballast's allocation failed, \
         {HOG_RELEASE_FAILED}=the release of a grant admitted past what was left failed, \
         {HOG_PAST_FRAMES}=its commitment ran past the free frames, a fault=a fault on a committed \
         page was declined"
    );
}

// ── The children ─────────────────────────────────────────────────────────────

/// Bytes of `pages` pages, as a reservation length.
pub(crate) fn page_bytes(pages: u64) -> usize
{
    usize::try_from(pages.saturating_mul(PAGE_SIZE)).unwrap_or(usize::MAX)
}

/// Child role: under a max of [`LIMITED_MAX_PAGES`], a `try_reserve` of
/// [`PAST_MAX_PAGES`] returns `Err` (memmgr refuses the heap's commitment with
/// `LIMIT`), and the child then allocates, writes and reads back
/// [`LIMITED_KEEP_BYTES`], which its heap grows to hold, and exits 0.
fn limited_child_main() -> !
{
    let mut past: Vec<u8> = Vec::new();
    if past.try_reserve_exact(page_bytes(PAST_MAX_PAGES)).is_ok()
    {
        exit(LIMITED_PAST_MAX_GRANTED);
    }
    let mut keep: Vec<u8> = Vec::new();
    if keep.try_reserve_exact(LIMITED_KEEP_BYTES).is_err()
    {
        exit(LIMITED_KEEP_FAILED);
    }
    keep.resize(LIMITED_KEEP_BYTES, 1);
    let page = page_bytes(1);
    if keep.iter().step_by(page).any(|&b| b != 1)
    {
        exit(LIMITED_KEEP_CORRUPT);
    }
    exit(0);
}

/// What the free frames can still back of a commitment of a node outside the
/// reserve, in pages: memmgr's free pages less `promised` and the growth
/// floor. While a swap service has registered swap slots memmgr promises past
/// them (services/memmgr/docs/memory-pool.md § Commit, Overcommit), and a
/// fault past the free frames waits on eviction; a commitment within them has
/// every fault backed by a free frame.
pub(crate) fn uncommitted_available() -> u64
{
    let Some((free, promised, floor)) = pool_totals()
    else
    {
        exit(HOG_STATUS_FAILED)
    };
    free.saturating_sub(promised).saturating_sub(floor)
}

/// Child role: commit, through `try_reserve` on the heap, all but at most
/// [`HOG_MARGIN_PAGES`] of what the free frames can still back
/// ([`uncommitted_available`]), halving an attempt it refuses. A best-effort
/// grant of one page more than memmgr may then grant it is refused with
/// `OUT_OF_MEMORY_BEST_EFFORT`, and its reply counts more free pages than the
/// grant asked: the pool holds them, promised to the hog or kept as the growth
/// floor. The hog then writes every page it committed, and exits 0; a fault
/// memmgr declined would kill it instead.
///
/// Other processes free pages while the hog runs (a file system gives back
/// its cache when the hog's commitment raises memmgr's pressure level), so
/// what memmgr may grant can grow between the hog's read of it and its grant.
/// memmgr then admits the grant; the hog gives it back, commits down to its margin
/// again and asks again, up to [`HOG_REFUSAL_ATTEMPTS`] times. A memmgr that
/// admits past what is left, by any number of pages, admits every attempt,
/// since each gives its grant back before the next read.
///
/// The heap's floor is an uncommitted demand region below the committed one
/// (docs/userspace-memory-model.md § Byte Heap), whose untouched pages memmgr
/// backs only while it has pages to spare. So the hog first fills what its
/// floor has free with a ballast it writes whole while the pool is roomy
/// ([`HOG_BALLAST_BYTES`]), and every block it commits after lies above it.
fn hog_main() -> !
{
    let mut held: Vec<Vec<u8>> = Vec::with_capacity(HOG_MAX_ROUNDS);
    let _ballast = ballast();
    let mut rounds = HOG_MAX_ROUNDS;
    for _ in 0..HOG_REFUSAL_ATTEMPTS
    {
        let _ = commit_to_margin(&mut held, &mut rounds);
        if past_grant_refused()
        {
            touch_committed(&mut held);
            exit(0);
        }
    }
    exit(HOG_GRANT_NOT_REFUSED);
}

/// Child role: past a [`ballast`], commit [`SPANNED_PAGES`] through
/// `try_reserve` on the heap ([`commit_spanned`]), write every page, and exit
/// 0: the hog's commitment, faults and teardown at a fixed size.
fn spanned_child_main() -> !
{
    let _ballast = ballast();
    let mut held: Vec<Vec<u8>> = Vec::new();
    commit_spanned(&mut held);
    touch_committed(&mut held);
    exit(0);
}

/// Commit a block of [`SPANNED_PAGES`] into `held`; exit with
/// [`HOG_NOT_COMMITTED`] when memmgr refuses it.
pub(crate) fn commit_spanned(held: &mut Vec<Vec<u8>>)
{
    let mut block: Vec<u8> = Vec::new();
    if block.try_reserve_exact(page_bytes(SPANNED_PAGES)).is_err()
    {
        exit(HOG_NOT_COMMITTED);
    }
    held.push(block);
}

/// Fill what the heap's floor has free with a ballast written whole, so the
/// blocks allocated after it lie in the committed growth; exits with
/// [`HOG_BALLAST_FAILED`] when its allocation fails. The floor is an
/// uncommitted region whose untouched pages memmgr backs only while it has
/// pages to spare (docs/userspace-memory-model.md § Byte Heap).
pub(crate) fn ballast() -> Vec<u8>
{
    let mut ballast: Vec<u8> = Vec::new();
    if ballast.try_reserve_exact(HOG_BALLAST_BYTES).is_err()
    {
        exit(HOG_BALLAST_FAILED);
    }
    ballast.resize(HOG_BALLAST_BYTES, 1);
    ballast
}

/// memmgr's free pages outside `promised` less its growth floor
/// (`QUERY_POOL_STATUS` `data[17]` less `data[11]`), in pages: what it may
/// grant a node outside the reserve. Exits with [`HOG_STATUS_FAILED`] when
/// the call fails or is refused.
fn grant_room() -> u64
{
    let req = IpcMessage::new(memmgr_labels::QUERY_POOL_STATUS);
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let reply = unsafe {
        ipc::ipc_call(
            startup_info().memmgr_endpoint,
            &req,
            std::os::seraph::current_ipc_buf(),
        )
    };
    match reply
    {
        Ok(r) if r.label == memmgr_errors::SUCCESS =>
        {
            r.word(17).saturating_sub(r.word(11)) / PAGE_SIZE
        }
        _ => exit(HOG_STATUS_FAILED),
    }
}

/// The most pages a committed region may have for its commitment to take at
/// most `budget` of the pages a commitment may still promise: its data pages,
/// its page-table reservation and its metadata bound together
/// (`free_pool::commit::grow_need`; services/memmgr/docs/memory-pool.md
/// § Commit). The two bounds grow with the region, so on a large pool they
/// outgrow any fixed margin.
pub(crate) fn commit_fitting(budget: u64) -> u64
{
    let takes =
        |pages: u64| free_pool::commit::grow_need(0, pages.saturating_mul(PAGE_SIZE)).promised();
    // A commitment takes at least its pages, so the answer is at most
    // `budget`; `takes` grows with the pages, so halve the range between.
    let (mut lo, mut hi) = (0u64, budget);
    while lo < hi
    {
        let mid = lo.saturating_add(hi.saturating_sub(lo).div_ceil(2));
        if takes(mid) <= budget
        {
            lo = mid;
        }
        else
        {
            hi = mid.saturating_sub(1);
        }
    }
    lo
}

/// The most pages a heap allocation may ask so that what it adds to memmgr's
/// `promised` is at most `room` pages: the growth of the heap's committed
/// region that holds it, at most [`HEAP_GROWTH_SLACK_PAGES`] more than its
/// pages, with that growth's page-table reservation and metadata bound
/// ([`commit_fitting`]), and one arena page, more than the directory nodes
/// that extending a longer region can add beyond those of a region of the
/// growth's length alone. 0 when not even one page fits.
fn pages_within(room: u64) -> u64
{
    commit_fitting(room.saturating_sub(1)).saturating_sub(HEAP_GROWTH_SLACK_PAGES)
}

/// Commit blocks into `held` until what the free frames can still back
/// ([`uncommitted_available`]) is at most [`HOG_MARGIN_PAGES`], spending
/// reservation attempts from `rounds`, and return what is then left; exit with
/// [`HOG_NOT_COMMITTED`] when `rounds` runs out first. Each block asks at
/// most what keeps its whole commitment, page-table reservation and metadata
/// bound included ([`pages_within`]), within all but half the margin of what
/// is left, so the blocks stay within the free frames above the growth floor
/// and every fault on them finds a free frame above the floor
/// (services/memmgr/docs/memory-pool.md § Commit, Overcommit). Past the free
/// frames memmgr promises from its overcommit allowance while a swap service
/// has registered slots, and a fault there waits on write-out to swap, a
/// commit overrun that only crashd's hold survives; so a commitment that
/// leaves the free frames short of `promised` and the growth floor exits
/// with [`HOG_PAST_FRAMES`].
pub(crate) fn commit_to_margin(held: &mut Vec<Vec<u8>>, rounds: &mut usize) -> u64
{
    let mut ask = u64::MAX;
    while *rounds > 0
    {
        let available = uncommitted_available();
        if available <= HOG_MARGIN_PAGES
        {
            return available;
        }
        *rounds = rounds.saturating_sub(1);
        ask = ask.min(pages_within(available.saturating_sub(HOG_MARGIN_PAGES / 2)));
        let mut block: Vec<u8> = Vec::new();
        if block.try_reserve_exact(page_bytes(ask)).is_ok()
        {
            held.push(block);
            within_frames();
        }
        else
        {
            ask /= 2;
        }
    }
    exit(HOG_NOT_COMMITTED)
}

/// Exit with [`HOG_PAST_FRAMES`] when memmgr's free pages are fewer than
/// `promised` and the growth floor together, and with [`HOG_STATUS_FAILED`]
/// when the status call fails or is refused.
fn within_frames()
{
    let Some((free, promised, floor)) = pool_totals()
    else
    {
        exit(HOG_STATUS_FAILED)
    };
    if free < promised.saturating_add(floor)
    {
        exit(HOG_PAST_FRAMES);
    }
}

/// Ask memmgr for a best-effort grant of one page more than it may grant a
/// node outside the reserve: the free pages outside `promised` less the
/// growth floor (`QUERY_POOL_STATUS` `data[17]` less `data[11]`). Returns
/// `true` when memmgr refuses it with `OUT_OF_MEMORY_BEST_EFFORT` and counts
/// more free pages than the grant asked, and `false` when it grants it, once
/// the grant is given back ([`give_back`]). Exits with [`HOG_NO_FREE_PAGES`]
/// on a refusal that counts no more free pages than asked, and with [`HOG_GRANT_NOT_REFUSED`] on
/// any other reply.
fn past_grant_refused() -> bool
{
    let past = grant_room().saturating_add(1);
    let grant = IpcMessage::builder(memmgr_labels::REQUEST_MEMORY_CAPS)
        .word(0, past)
        .build();
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let reply = unsafe {
        ipc::ipc_call(
            startup_info().memmgr_endpoint,
            &grant,
            std::os::seraph::current_ipc_buf(),
        )
    };
    match reply
    {
        Ok(r) if r.label == memmgr_errors::OUT_OF_MEMORY_BEST_EFFORT =>
        {
            if r.word(0) <= past
            {
                exit(HOG_NO_FREE_PAGES);
            }
            true
        }
        Ok(r) if r.label == memmgr_errors::SUCCESS =>
        {
            give_back(&r);
            false
        }
        _ => exit(HOG_GRANT_NOT_REFUSED),
    }
}

/// Give back every run of the grant `reply` transferred: delete its caps,
/// so memmgr pools the runs at once, then release the runs by region id,
/// `reply`'s `data[0]` being their count.
/// Exits with [`HOG_RELEASE_FAILED`] when the reply has no valid grant layout
/// or memmgr refuses the release.
fn give_back(reply: &IpcMessage)
{
    let Some((_, ids)) = ipc::memmgr_grant_layout(reply)
    else
    {
        exit(HOG_RELEASE_FAILED)
    };
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    let release = IpcMessage::builder(memmgr_labels::RELEASE_MEMORY_CAPS)
        .word(0, reply.word(0))
        .words(1, ids)
        .build();
    if memmgr_label_or_exit(&release) != memmgr_errors::SUCCESS
    {
        exit(HOG_RELEASE_FAILED);
    }
}

/// memmgr's reply label to `msg`; exits with [`HOG_RELEASE_FAILED`] when
/// the call fails.
fn memmgr_label_or_exit(msg: &IpcMessage) -> u64
{
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    unsafe {
        ipc::ipc_call(
            startup_info().memmgr_endpoint,
            msg,
            std::os::seraph::current_ipc_buf(),
        )
    }
    .map_or(None, |r| Some(r.label))
    .unwrap_or_else(|| exit(HOG_RELEASE_FAILED))
}

/// Write one byte of every page of the blocks in `held`, each a committed
/// reservation the hog has not touched.
pub(crate) fn touch_committed(held: &mut [Vec<u8>])
{
    let page = page_bytes(1);
    for block in held
    {
        for byte in block.spare_capacity_mut().iter_mut().step_by(page)
        {
            // SAFETY: `byte` is a byte of the block's reserved capacity, which
            // this process owns; the write is volatile so that it is made, and
            // faults, here.
            unsafe { std::ptr::write_volatile(byte.as_mut_ptr(), 1) };
        }
    }
}
