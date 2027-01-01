// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/swap_raw.rs

//! memmgr's raw chunks end to end (services/memmgr/docs/memory-pool.md
//! § Disk tier): a chunk whose compressed stream gains nothing, evicted while
//! a swap slot is free, stays on its own frames, unmapped, until a swap
//! client takes it, and a slot holds its pages sealed alone. svctest acts as a
//! second swap client through the `memmgr.swap` seed, as
//! [`super::swap_client`] does, over a RAM slot store, and reuses
//! `memmgr_swap`'s hog (`super::swap`) and its fixture with a main region of
//! noise, each word its own, whose failure messages name that phase.
//!
//! The hog holds the level at `LOW` until at least [`RAW_CHUNKS`] chunks of
//! the fixture's main region are not present, and is released; with the level
//! back at `NORMAL`, the phase makes every other range of every process
//! resident. It requires:
//!
//! * those chunks evicted and none of their pages swapped, in memmgr's total
//!   or the fixture's own: a raw chunk counts as swapped only once written;
//!   no page on disk, and free slots;
//! * `SWAP_TAKE` of one, its slot holding a whole chunk's bytes, none of
//!   them a word of the chunk in the clear, and `SWAP_DONE` putting it on
//!   disk, where its pages count as swapped, in memmgr's total and the
//!   fixture's;
//! * a `SWAP_RESTORE` of it making its chunk, the one that was not present,
//!   read its noise, the swapped totals and the pages on disk back to none,
//!   and its slot word `RESTORE_STALE` after;
//! * a second chunk taken and left in flight, and procmgr's `MAKE_RESIDENT`
//!   of a chunk not present mapping it back, with no page on disk;
//! * the fixture reading every page of its main region, the faults on the
//!   chunks still raw and on the one in flight mapping their frames back, and
//!   the `SWAP_DONE` of the cancelled write freeing its slot;
//! * with the hog holding the level at `LOW` until chunks are raw again and
//!   then at `CRITICAL`, taking again what comes free, swapd writing at least
//!   [`WRITTEN_CHUNKS`] chunks of the main region to its partition, which
//!   procmgr's `QUERY_RESIDENCY` counts; once the level is back at `NORMAL` and every other range is
//!   resident, at least those chunks of the main region on disk, every page on
//!   disk one of them and every page swapped one on disk, and the fixture
//!   reading every page of its main region, each chunk on disk faulted,
//!   redirected to swapd, and restored intact, and none left on disk;
//! * `QUERY_RESIDENCY` refused by procmgr's request gate over svctest's
//!   procmgr cap, which carries no debug authority, and `INVALID_BADGE` for the fixture
//!   once it has exited;
//! * and once the fixture is gone, the end of `memmgr_swap`, as
//!   `memmgr_swap_client` requires it.

use std::os::seraph::{current_ipc_buf, startup_info};
use std::time::{Duration, Instant};

use ipc::{IpcMessage, memmgr_errors, memmgr_labels, procmgr_errors, procmgr_labels};
use syscall_abi::PAGE_SIZE;

use super::progress::Progress;
use super::session_servers::ServersUp;
use super::swap::{
    CHUNK_LEN, CHUNK_PAGES, Fill, Fixture, HOG_TICK, Hog, MAIN_XOR, Ready, attach, detach,
    main_pages, make_resident, page_present, phase_baseline, pool, settle_resident, start_fixture,
};
use super::swap_client::{
    Buffer, Slots, await_normal, disk_and_free, done, isolate, restore, stored, take,
};
use crate::bootstrap::Caps;
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: "memmgr_swap_raw",
        run: swap_raw_phase,
    }]
}

/// The phase's name in its failure messages.
const PHASE: &str = "memmgr_swap_raw";

/// Chunks of the main region the phase awaits not present under the hog: one
/// written and restored, one left in flight, one made resident, and one more
/// the fixture's read faults back raw.
const RAW_CHUNKS: u64 = 4;
/// How long the phase waits, with the hog holding the level, for memmgr to
/// evict [`RAW_CHUNKS`] chunks of the main region, with no step of the wait
/// seen ([`Progress`]). A test wait bound.
const RAW_STALL: Duration = Duration::from_secs(90);
/// How often the phase looks at the main region while it waits.
const RAW_POLL: Duration = Duration::from_millis(50);
/// Raw chunks swapd writes at `CRITICAL` that the phase awaits.
const WRITTEN_CHUNKS: u64 = 2;
/// How long the phase waits for swapd to write chunks out at `CRITICAL`, and
/// for a write it began to end, with no step of the wait seen
/// ([`Progress`]). A test wait bound.
const WRITE_STALL: Duration = Duration::from_secs(60);
/// Bytes of a page, as an array length.
const PAGE_LEN: usize = 4096;
const _: () = assert!(PAGE_LEN as u64 == PAGE_SIZE);

/// The bases of the chunks of the main region, the hole's chunk excluded, that
/// read as not present through `thread`.
fn absent_chunks(thread: u64, ready: &Ready) -> Vec<u64>
{
    let hole_chunk = ready.hole.saturating_sub(ready.region) / CHUNK_LEN;
    (0..ready.chunks)
        .filter(|&i| i != hole_chunk)
        .map(|i| ready.region.saturating_add(i.saturating_mul(CHUNK_LEN)))
        .filter(|&va| !page_present(thread, va))
        .collect()
}

/// The pages of the fixture's node that memmgr counts swapped, from its
/// `swapped` line.
fn node_swapped(fixture: &mut Fixture) -> u64
{
    fixture.send("swapped");
    let line = fixture.line(None, "swapped");
    line.split_whitespace()
        .nth(3)
        .and_then(|n| n.parse().ok())
        .unwrap_or_else(|| panic!("{PHASE}: the fixture answered swapped with {line:?}"))
}

/// The words of `bytes` that equal the word at their offset of the chunk at
/// `va` of the main region in the clear.
fn clear_words(bytes: &[u8], va: u64, ready: &Ready) -> usize
{
    bytes
        .as_chunks::<8>()
        .0
        .iter()
        .zip((0..).map(|w: u64| va.saturating_add(w.saturating_mul(8))))
        .filter(|&(word, at)| {
            u64::from_ne_bytes(*word) == Fill::Noise.word(at, ready.region, MAIN_XOR)
        })
        .count()
}

/// Whether the chunk at `va` of the main region, read through `thread`, holds
/// its noise.
fn chunk_reads_noise(thread: u64, va: u64, ready: &Ready) -> bool
{
    let mut page = [0u8; PAGE_LEN];
    (0..CHUNK_PAGES).all(|p| {
        let page_va = va.saturating_add(p.saturating_mul(PAGE_SIZE));
        syscall::thread_read_mem(thread, page_va, &mut page).is_ok()
            && clear_words(&page, page_va, ready) == PAGE_LEN / 8
    })
}

/// With the hog holding the level, wait until at least [`RAW_CHUNKS`] chunks
/// of the main region read as not present through `thread`, more of them than
/// before a step of the wait ([`Progress`]).
fn await_raw(hog: &mut Hog, thread: u64, ready: &Ready)
{
    let mut progress = Progress::start().stalled_after(RAW_STALL);
    loop
    {
        let polled = Instant::now();
        while polled.elapsed() < RAW_POLL
        {
            let _ = hog.tick();
            std::thread::sleep(HOG_TICK);
        }
        let absent = u64::try_from(absent_chunks(thread, ready).len()).unwrap_or(u64::MAX);
        if progress.nearing(RAW_CHUNKS.saturating_sub(absent))
        {
            return;
        }
        progress.look();
        if let Some(why) = progress.ended()
        {
            let status = pool();
            panic!(
                "{PHASE}: at level {}, {absent} chunks of the fixture's main region not present \
                 of the {RAW_CHUNKS} awaited, {} slots free: {why}",
                status.level, status.free_slots
            );
        }
    }
}

/// One procmgr `QUERY_RESIDENCY` request over `cap` for `[va, end)` of
/// `process`.
fn query_residency(cap: u64, process: u64, va: u64, end: u64) -> IpcMessage
{
    let req = IpcMessage::builder(procmgr_labels::QUERY_RESIDENCY)
        .word(0, process)
        .word(1, va)
        .word(2, end.saturating_sub(va))
        .build();
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_call(cap, &req, current_ipc_buf()) }
        .unwrap_or_else(|e| panic!("{PHASE}: QUERY_RESIDENCY: ipc_call failed ({e})"))
}

/// The pages of the fixture's main region on disk, by procmgr's
/// `QUERY_RESIDENCY`, asked again from where each reply stopped until it
/// reaches the region's end: memmgr counts a bounded part of a range per
/// request. Each reply must count every page from where it was asked to where
/// it stopped, in one state or another.
fn main_on_disk(authority: u64, process: u64, ready: &Ready) -> u64
{
    let end = ready
        .region
        .saturating_add(ready.chunks.saturating_mul(CHUNK_LEN));
    let mut at = ready.region;
    let mut on_disk = 0u64;
    while at < end
    {
        let reply = query_residency(authority, process, at, end);
        assert_eq!(
            reply.label,
            procmgr_errors::SUCCESS,
            "{PHASE}: QUERY_RESIDENCY of the fixture's main region from {at:#x} replied {:#x}",
            reply.label
        );
        let stop = reply.word(memmgr_labels::RESIDENCY_STOP);
        let counted = (memmgr_labels::RESIDENCY_RESIDENT..memmgr_labels::RESIDENCY_WORDS)
            .fold(0u64, |sum, w| sum.saturating_add(reply.word(w)));
        assert!(
            stop > at && stop <= end && counted == stop.saturating_sub(at) / PAGE_SIZE,
            "{PHASE}: QUERY_RESIDENCY from {at:#x} to {end:#x} stopped at {stop:#x}, counting \
             {counted} pages"
        );
        on_disk = on_disk.saturating_add(reply.word(memmgr_labels::RESIDENCY_ON_DISK));
        at = stop;
    }
    on_disk
}

/// Wait until no write is in flight, every slot taken of the `free0` free at
/// the start holding a chunk on disk, a write ended a step of the wait
/// ([`Progress`]).
fn await_writes_ended(free0: u64)
{
    Progress::start()
        .stalled_after(WRITE_STALL)
        .until_none(HOG_TICK, || {
            let status = pool();
            let taken = free0.saturating_sub(status.free_slots);
            taken.saturating_mul(CHUNK_LEN).abs_diff(status.on_disk)
        })
        .unwrap_or_else(|why| {
            panic!(
                "{PHASE}: the bytes of the slots taken and those on disk differ after the level \
                 fell from CRITICAL; {why}"
            )
        });
}

/// swapd's write-out of raw chunks and the fault path back (see the module
/// documentation), with `free0` slots free and nothing on disk at its start.
/// Returns the chunks of the main region on disk once the level is back at
/// `NORMAL` and every other range is resident.
fn written_by_swapd(
    authority: u64,
    hog: &mut Hog,
    fixture: &mut Fixture,
    ready: &Ready,
    process: u64,
    thread: u64,
    free0: u64,
) -> u64
{
    hog.fill_to_low();
    await_raw(hog, thread, ready);
    let _ = hog.fill_to_floor();
    // swapd writes any process's chunks: the wait counts the main region's.
    let awaited = WRITTEN_CHUNKS.saturating_mul(CHUNK_PAGES);
    let mut progress = Progress::start().stalled_after(WRITE_STALL);
    loop
    {
        let on_disk = main_on_disk(authority, process, ready);
        if progress.nearing(awaited.saturating_sub(on_disk))
        {
            break;
        }
        progress.look();
        if let Some(why) = progress.ended()
        {
            panic!(
                "{PHASE}: {on_disk} pages of the fixture's main region on disk at CRITICAL, \
                 {awaited} awaited, {} bytes on disk in all: {why}",
                pool().on_disk
            );
        }
        std::thread::sleep(HOG_TICK);
        // swapd writes at `CRITICAL` alone: take what came free, such as what
        // oomd's stops freed, so that the level reads it until the wait ends.
        let _ = hog.fill_to_floor();
    }
    hog.release_from_critical();
    hog.release_all();
    await_normal();
    // Every chunk on disk the fixture's: the others are restored. A write
    // swapd began at CRITICAL may end after the level fell: wait for it.
    let _ = isolate(authority, process, ready, fixture);
    await_writes_ended(free0);
    let status = pool();
    let main = main_on_disk(authority, process, ready);
    assert!(
        main >= awaited
            && status.on_disk == main.saturating_mul(PAGE_SIZE)
            && status.swapped == status.on_disk
            && status.store == 0,
        "{PHASE}: {main} pages of the fixture's main region on disk of the {awaited} awaited, \
         and {} bytes on disk, {} swapped and {} in the store once isolated: every page on \
         disk is one of the main region's, and every chunk of noise swapped one written raw",
        status.on_disk,
        status.swapped,
        status.store
    );
    let unauthorized = query_residency(
        startup_info().procmgr_endpoint,
        process,
        ready.region,
        ready.region.saturating_add(CHUNK_LEN),
    );
    assert_eq!(
        unauthorized.label,
        ipc::gate::REQUEST_REFUSED,
        "{PHASE}: QUERY_RESIDENCY without the debug authority replied {:#x}",
        unauthorized.label
    );
    fixture.send("verify");
    let verdict = fixture.line(None, "verify");
    assert_eq!(
        verdict.trim(),
        "ok",
        "{PHASE}: the fixture's verify after swapd's write-out answered {verdict:?}"
    );
    assert_eq!(
        disk_and_free(),
        (0, free0),
        "{PHASE}: pages on disk and free slots after the fixture read every page"
    );
    main / CHUNK_PAGES
}

/// The phase (see the module documentation).
#[expect(
    clippy::too_many_lines,
    reason = "one scenario whose steps each depend on the state the one before left; split, each \
              part would take and return the whole of it"
)]
#[expect(
    clippy::large_stack_frames,
    reason = "the request and reply `IpcMessage`s of its calls (568 B each) and their builder \
              temporaries, and a page read; on svctest's main-thread stack, which every phase \
              shares"
)]
fn swap_raw_phase(caps: &Caps)
{
    let authority = caps.debug_authority;
    let swap = caps.memmgr_swap;
    assert_ne!(authority, 0, "{PHASE}: no debug authority");
    assert_ne!(swap, 0, "{PHASE}: no memmgr.swap seed");

    let mut hog = Hog::new(ServersUp::await_all(caps, PHASE));
    let _ = settle_resident(authority, PHASE, None);
    let baseline = phase_baseline(PHASE);
    let reserve = pool().reserve_pages();
    let (mut fixture, ready, process) = start_fixture(authority, main_pages(reserve), Fill::Noise);
    let threads = attach(authority, process, "the fixture");
    let thread = *threads.first().expect("the attach returned a thread");

    hog.fill_to_low();
    await_raw(&mut hog, thread, &ready);
    hog.release_all();
    await_normal();
    let swapped = isolate(authority, process, &ready, &mut fixture);
    let raw = absent_chunks(thread, &ready);
    let raw_count = u64::try_from(raw.len()).unwrap_or(0);
    let (disk0, free0) = disk_and_free();
    assert!(
        raw_count >= RAW_CHUNKS && swapped == 0 && pool().swapped == 0,
        "{PHASE}: {raw_count} chunks of the fixture's main region not present once isolated, \
         {swapped} pages of the fixture's and {} bytes of memmgr's swapped: a raw chunk counts \
         as swapped only once written",
        pool().swapped
    );
    assert!(
        disk0 == 0 && free0 > 0,
        "{PHASE}: {disk0} pages on disk and {free0} slots free before any take"
    );
    let mut slots = Slots::new();
    let mut buf = Buffer::new();

    // r to disk: a whole chunk's bytes, none of them in the clear, swapped
    // once written.
    let (slot_r, word_r) = take(swap, &mut buf, &mut slots, "take r");
    let bytes_r = stored(&slots, slot_r);
    assert_eq!(
        u64::try_from(bytes_r.len()),
        Ok(CHUNK_LEN),
        "{PHASE}: take r: the bytes of the slot of a raw chunk of noise"
    );
    assert_eq!(done(swap, slot_r, 0, "done r"), memmgr_errors::SUCCESS);
    assert_eq!(
        (disk_and_free(), pool().swapped, node_swapped(&mut fixture)),
        (
            (CHUNK_PAGES, free0.saturating_sub(1)),
            CHUNK_LEN,
            CHUNK_PAGES
        ),
        "{PHASE}: r on disk ((pages on disk, free slots), memmgr's swapped bytes, the \
         fixture's swapped pages)"
    );

    // r restored: its chunk reads its noise, and its word is stale after.
    assert_eq!(
        restore(swap, word_r, &bytes_r, &mut buf, "restore r"),
        (memmgr_errors::SUCCESS, 0)
    );
    let still = absent_chunks(thread, &ready);
    let back: Vec<u64> = raw
        .iter()
        .copied()
        .filter(|va| !still.contains(va))
        .collect();
    let [r_va] = back[..]
    else
    {
        panic!("{PHASE}: chunks present after r's restore that were not before: {back:#x?}")
    };
    assert!(
        chunk_reads_noise(thread, r_va, &ready),
        "{PHASE}: r's chunk at {r_va:#x} does not read its noise after its restore"
    );
    let clear = clear_words(&bytes_r, r_va, &ready);
    assert_eq!(
        clear, 0,
        "{PHASE}: {clear} words of r's slot hold its chunk at {r_va:#x} in the clear"
    );
    assert_eq!(
        (disk_and_free(), pool().swapped, node_swapped(&mut fixture)),
        ((0, free0), 0, 0),
        "{PHASE}: r restored"
    );
    assert_eq!(
        restore(swap, word_r, &bytes_r, &mut buf, "restore r again").0,
        memmgr_errors::RESTORE_STALE
    );

    // w in flight, and a raw chunk made resident without the disk.
    let (slot_w, _) = take(swap, &mut buf, &mut slots, "take w");
    assert_eq!(
        u64::try_from(stored(&slots, slot_w).len()),
        Ok(CHUNK_LEN),
        "{PHASE}: take w: the bytes of the slot of a raw chunk of noise"
    );
    let m_va = *still
        .first()
        .unwrap_or_else(|| panic!("{PHASE}: no chunk not present after r's restore"));
    assert_eq!(
        make_resident(authority, process, m_va, CHUNK_LEN),
        procmgr_errors::SUCCESS,
        "{PHASE}: MAKE_RESIDENT of the raw chunk at {m_va:#x}"
    );
    assert!(
        chunk_reads_noise(thread, m_va, &ready),
        "{PHASE}: the chunk at {m_va:#x} does not read its noise once made resident"
    );
    assert_eq!(
        disk_and_free(),
        (0, free0.saturating_sub(1)),
        "{PHASE}: w in flight"
    );

    // The fixture's read faults every other chunk back, w's in flight with
    // them, and the write ends cancelled.
    fixture.send("verify");
    let verdict = fixture.line(None, "verify");
    assert_eq!(
        verdict.trim(),
        "ok",
        "{PHASE}: the fixture's verify answered {verdict:?}"
    );
    let absent = absent_chunks(thread, &ready);
    assert!(
        absent.is_empty(),
        "{PHASE}: chunks not present after the fixture read every page: {absent:#x?}"
    );
    assert_eq!(done(swap, slot_w, 0, "done w"), memmgr_errors::SUCCESS);
    assert_eq!(
        (disk_and_free(), pool().swapped),
        ((0, free0), 0),
        "{PHASE}: w's write ended cancelled"
    );
    let written = written_by_swapd(
        authority,
        &mut hog,
        &mut fixture,
        &ready,
        process,
        thread,
        free0,
    );
    detach(authority, process, &threads, "the fixture");

    fixture.send("exit");
    let status = fixture.exit_status();
    assert!(status.success(), "{PHASE}: the fixture exited {status:?}");
    let gone = query_residency(
        authority,
        process,
        ready.region,
        ready.region.saturating_add(CHUNK_LEN),
    );
    assert_eq!(
        gone.label,
        procmgr_errors::INVALID_BADGE,
        "{PHASE}: QUERY_RESIDENCY of the fixture once it exited replied {:#x}",
        gone.label
    );
    buf.release();
    let end = settle_resident(authority, PHASE, Some(&baseline));
    std::os::seraph::log!(
        "memmgr_swap_raw: raw={raw_count} chunks swapd_written={written} chunks unaccounted={} \
         pages start_unaccounted={} pages",
        end / PAGE_SIZE,
        baseline.unaccounted / PAGE_SIZE
    );
}
