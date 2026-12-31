// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/swap_client.rs

//! memmgr's disk tier through its swap interface
//! (services/memmgr/docs/ipc-interface.md § Labels 22 to 26), with svctest
//! acting as a second swap client beside swapd, through the `memmgr.swap`
//! seed, over a RAM slot store. svctest registers nothing and serves no
//! fault: the registration is swapd's, and the fault redirect and the want
//! path through a real slot are swapd's own phase's.
//!
//! The phase reuses `memmgr_swap`'s fixture and hog (`super::swap`), whose
//! failure messages name that phase. It first requires memmgr's request gate to
//! refuse the swap authority every label but its own and a process's, and the
//! authority, which names no process, to be refused a label that looks up the
//! sender's record.
//! The hog then holds the level at `LOW` until memmgr holds chunks of the
//! fixture's main region swapped, and is released; with the level back at
//! `NORMAL`, where memmgr evicts nothing, the phase makes every other range
//! of every process resident until memmgr's swapped total is the fixture's
//! and its count of evictions begun did not move while it did ([`isolate`]),
//! so every chunk `SWAP_TAKE` takes is one of the main region's.
//! It requires:
//!
//! * no page on disk and free slots, swapd's registration having made them;
//! * `SWAP_TAKE` and `SWAP_DONE` of three chunks to disk, and the pool
//!   status's pages on disk and free slots;
//! * the fixture's call to memmgr with the fault message of a page of each
//!   chunk not present, those on disk among them, refused by the kernel: memmgr
//!   answers a fault on a chunk on disk with a redirect that names swapd's
//!   endpoint, and a reply to a call would give the caller that cap
//!   (docs/fault-handling.md § Security);
//! * a `SWAP_RESTORE` of one of them ahead of any fault, and its slot word
//!   `RESTORE_STALE` after;
//! * the slot it freed taken again for a fourth chunk, written, and the first
//!   chunk's word and bytes `RESTORE_STALE` there, the fourth staying on disk
//!   and then restored with its own word;
//! * a fifth chunk left in flight, the bytes taken looking as ciphertext does
//!   (their byte counts' chi-square over 256 values below
//!   [`CHI_SQUARE_BOUND`]);
//! * a second chunk restored ahead, leaving the third on disk and the fifth
//!   in flight;
//! * `ipc::make_resident` of the fixture's whole main region restoring every
//!   chunk in RAM and cancelling the write in flight, whose `SWAP_DONE` then
//!   frees its slot, and replying pending at the third chunk on disk, whose
//!   slot swapd reads and finds holding no seal of it, so memmgr loses the
//!   chunk and frees its slot, leaving no chunk on disk and every slot free;
//! * the fixture's read of a page of the lost chunk declined by memmgr, and
//!   the fixture killed;
//! * the release of the buffer the swap labels moved to memmgr and back
//!   lowering svctest's own charge by exactly the buffer's pages: the swap
//!   path left no page of it charged to svctest twice;
//! * and once the fixture is gone, the end of `memmgr_swap`
//!   ([`settle_resident`]): the store and the swapped total empty, the
//!   identity holding, the pool's pages in no account not above the start,
//!   and the charge below svctest's node back to it.

use std::collections::HashMap;
use std::os::seraph::{current_ipc_buf, startup_info};

use ipc::badge::Kind;
use ipc::{IpcMessage, memmgr_errors, memmgr_labels, procmgr_errors};
use syscall_abi::{MAP_READ, MAP_WRITABLE, PAGE_SIZE};

use super::memmgr::refuses_by_table;
use super::progress::Progress;
use super::session_servers::ServersUp;
use super::swap::{
    CHUNK_LEN, CHUNK_PAGES, Fill, HOG_TICK, Hog, Ready, attach, await_swapped, detach,
    listed_badges, main_pages, make_resident, page_present, phase_baseline, pool, settle_resident,
    start_fixture,
};
use crate::bootstrap::Caps;
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: "memmgr_swap_client",
        run: swap_client_phase,
    }]
}

/// The phase's name in its failure messages.
const PHASE: &str = "memmgr_swap_client";

/// Chunks of the main region the phase awaits swapped: a, b, t, c and x, and
/// one more for a chunk the clock's last slice did not reach.
const SWAPPED_CHUNKS: u64 = 6;
/// `SWAP_TAKE`s the phase makes for one chunk at most: each walks a bounded
/// part of memmgr's records, and successive ones cover them all.
const TAKE_TRIES: u32 = 256;
/// Pages of a buffer: a chunk, the most a slot's bytes take.
const BUF_PAGES: u64 = CHUNK_PAGES;
/// The chi-square of a slot's byte counts over 256 values that bytes looking
/// as ciphertext stay below: 255 degrees of freedom, whose mean is 255 and
/// standard deviation about 23, so uniform bytes exceed it with a
/// probability below 10^-20, and a compressed stream of the fixture's pattern
/// lies far above it.
const CHI_SQUARE_BOUND: u64 = 512;
/// Bytes of ciphertext the chi-square needs at the least.
const CHI_SQUARE_MIN_BYTES: usize = 8192;

/// The RAM slot store: each slot's bytes as the phase took them.
pub(super) type Slots = HashMap<u32, Vec<u8>>;

/// A buffer of [`BUF_PAGES`] pages: a contiguous grant mapped read-write in
/// svctest, and its cap, which a swap label moves to memmgr and back.
pub(super) struct Buffer
{
    cap: u64,
    region_id: u64,
    va: u64,
}

impl Buffer
{
    pub(super) fn new() -> Self
    {
        let pages = u32::try_from(BUF_PAGES).unwrap_or(16);
        let (cap, region_id) = crate::phases::memmgr::try_request_contiguous(pages)
            .unwrap_or_else(|label| panic!("{PHASE}: a buffer's grant replied {label:#x}"));
        let range = std::os::seraph::reserve_pages(BUF_PAGES)
            .unwrap_or_else(|e| panic!("{PHASE}: reserving a buffer's range: {e:?}"));
        let va = range.va_start();
        // SAFETY: `range` is a fresh reservation from the per-process arena,
        // owned here: VA no Rust object or IPC page occupies.
        unsafe {
            std::os::seraph::mem_map_funded(
                cap,
                startup_info().self_aspace,
                va,
                0,
                BUF_PAGES,
                MAP_READ | MAP_WRITABLE,
            )
        }
        .unwrap_or_else(|e| panic!("{PHASE}: mapping a buffer: {e}"));
        Self { cap, region_id, va }
    }

    /// The first `len` bytes, copied out.
    fn read(&self, len: usize) -> Vec<u8>
    {
        let len = len.min(usize::try_from(CHUNK_LEN).unwrap_or(0));
        // SAFETY: `va` maps the buffer's `BUF_PAGES` pages, which only this
        // owner touches while memmgr does not hold its cap.
        unsafe { std::slice::from_raw_parts(self.va as *const u8, len) }.to_vec()
    }

    /// Write `bytes` from the buffer's start.
    fn write(&self, bytes: &[u8])
    {
        let len = bytes.len().min(usize::try_from(CHUNK_LEN).unwrap_or(0));
        // SAFETY: as in `read`; `len` fits the mapping.
        unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), self.va as *mut u8, len) };
    }

    /// Unmap the buffer and give its grant back.
    pub(super) fn release(self)
    {
        // SAFETY: the range is this buffer's own mapping, which nothing else
        // refers to.
        let _ = unsafe { syscall::mem_unmap(startup_info().self_aspace, self.va, BUF_PAGES) };
        crate::phases::memmgr::release_grant(self.cap, self.region_id);
    }
}

/// Release `buf` ([`Buffer::release`]) and require svctest's own charge to
/// fall by exactly its [`BUF_PAGES`]: its grant, which the swap labels moved
/// to memmgr and back, is charged to svctest once and leaves with the
/// release. The two reads bracket the release alone, and no swap phase runs
/// beside another ([`crate::phases::CONCURRENT`]), so nothing else of
/// svctest's is charged or released between them.
fn release_buffer(buf: Buffer)
{
    let usage = || {
        crate::phases::budget::memory_usage()
            .unwrap_or_else(|| panic!("{PHASE}: QUERY_MEMORY_USAGE of svctest's own node failed"))
            .0
    };
    let before = usage();
    buf.release();
    let after = usage();
    assert_eq!(
        before.saturating_sub(after),
        BUF_PAGES,
        "{PHASE}: the release of the swap buffer lowered svctest's own charge from {before} to \
         {after} pages, expected by its {BUF_PAGES} pages"
    );
}

/// memmgr's reply to `msg` on the swap authority `swap`, panicking with
/// `what` when the call fails. A cap the reply moves back is the caller's.
fn swap_call(swap: u64, msg: &IpcMessage, what: &str) -> IpcMessage
{
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_call(swap, msg, current_ipc_buf()) }
        .unwrap_or_else(|e| panic!("{PHASE}: {what}: ipc_call failed ({e})"))
}

/// `SWAP_TAKE` into `buf`: the slot and its slot word, the slot's bytes kept
/// in the store. A walk that finds no chunk within memmgr's bound replies
/// `NOTHING_TO_TAKE`, and the next goes on from where it stopped, so it is
/// asked again, at most [`TAKE_TRIES`] times.
pub(super) fn take(swap: u64, buf: &mut Buffer, slots: &mut Slots, what: &str) -> (u32, u64)
{
    let mut tries: u32 = 0;
    let reply = loop
    {
        let msg = IpcMessage::builder(memmgr_labels::SWAP_TAKE)
            .cap(buf.cap)
            .build();
        let reply = swap_call(swap, &msg, what);
        buf.cap = *reply
            .caps()
            .first()
            .unwrap_or_else(|| panic!("{PHASE}: {what}: SWAP_TAKE moved no buffer back"));
        tries = tries.saturating_add(1);
        if reply.label != memmgr_errors::NOTHING_TO_TAKE || tries >= TAKE_TRIES
        {
            break reply;
        }
    };
    assert_eq!(
        reply.label,
        memmgr_errors::SUCCESS,
        "{PHASE}: {what}: SWAP_TAKE replied {:#x}",
        reply.label
    );
    let slot = u32::try_from(reply.word(0))
        .unwrap_or_else(|_| panic!("{PHASE}: {what}: slot {:#x}", reply.word(0)));
    let len = usize::try_from(reply.word(1)).unwrap_or(usize::MAX);
    assert!(
        len > 16 && len <= usize::try_from(CHUNK_LEN).unwrap_or(0),
        "{PHASE}: {what}: slot {slot} of {len} bytes"
    );
    let word = reply.word(2);
    assert_eq!(
        (
            free_pool::disk::word_slot(word),
            usize::try_from(free_pool::disk::word_len(word)).unwrap_or(usize::MAX)
        ),
        (slot, len),
        "{PHASE}: {what}: slot word {word:#x}"
    );
    let bytes = buf.read(len);
    slots.insert(slot, bytes);
    (slot, word)
}

/// The bytes the store holds for `slot`.
pub(super) fn stored(slots: &Slots, slot: u32) -> Vec<u8>
{
    slots.get(&slot).cloned().unwrap_or_default()
}

/// `SWAP_LOST`: memmgr's reply label. Only the next `SWAP_REGISTER`, swapd's
/// at its start, makes the slots free again.
pub(super) fn lost(swap: u64, what: &str) -> u64
{
    swap_call(swap, &IpcMessage::new(memmgr_labels::SWAP_LOST), what).label
}

/// `SWAP_DONE` of `slot` with status `status`: memmgr's reply label.
pub(super) fn done(swap: u64, slot: u32, status: u64, what: &str) -> u64
{
    let msg = IpcMessage::builder(memmgr_labels::SWAP_DONE)
        .word(0, u64::from(slot))
        .word(1, status)
        .build();
    swap_call(swap, &msg, what).label
}

/// `SWAP_RESTORE` of the slot word `word` with `bytes`, written into `buf`,
/// ahead of any fault: memmgr's reply label and word 0.
pub(super) fn restore(
    swap: u64,
    word: u64,
    bytes: &[u8],
    buf: &mut Buffer,
    what: &str,
) -> (u64, u64)
{
    buf.write(bytes);
    let msg = IpcMessage::builder(memmgr_labels::SWAP_RESTORE)
        .word(0, word)
        .word(1, 0)
        .cap(buf.cap)
        .build();
    let reply = swap_call(swap, &msg, what);
    buf.cap = *reply
        .caps()
        .first()
        .unwrap_or_else(|| panic!("{PHASE}: {what}: SWAP_RESTORE moved no buffer back"));
    (reply.label, reply.word(0))
}

/// The pages memmgr holds on disk and the slots free, from its pool status.
pub(super) fn disk_and_free() -> (u64, u64)
{
    let status = pool();
    (status.on_disk / PAGE_SIZE, status.free_slots)
}

/// memmgr's gate refuses the swap authority, a client badge with that right
/// alone, every request its table has no row for, procmgr's labels among them
/// (the `memmgr_request_gate` phase sends the swap labels on a process badge).
/// The authority names no process, so a label any client badge may send that
/// looks up the sender's record is refused `INVALID_ARGUMENT`.
fn require_refusals(swap: u64)
{
    refuses_by_table(swap, Kind::CLIENT, memmgr_labels::SWAP_AUTHORITY, PHASE);
    let reply = swap_call(
        swap,
        &IpcMessage::new(memmgr_labels::QUERY_MEMORY_USAGE),
        "QUERY_MEMORY_USAGE",
    );
    assert_eq!(
        reply.label,
        memmgr_errors::INVALID_ARGUMENT,
        "{PHASE}: QUERY_MEMORY_USAGE on the swap authority replied {:#x}",
        reply.label
    );
}

/// The chi-square of `bytes`' counts over the 256 byte values, rounded
/// down; `u64::MAX` for no bytes. In integers: with `n` bytes, each value
/// expected `n / 256` times, the sum of `(c - n/256)^2 / (n/256)` over the
/// counts `c` is `256 * sum(c^2) / n - n`.
fn chi_square(bytes: &[u8]) -> u64
{
    let mut counts = [0u64; 256];
    for &b in bytes
    {
        if let Some(c) = counts.get_mut(usize::from(b))
        {
            *c = c.saturating_add(1);
        }
    }
    let n = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if n == 0
    {
        return u64::MAX;
    }
    let squares = counts
        .iter()
        .fold(0u64, |sum, &c| sum.saturating_add(c.saturating_mul(c)));
    (squares.saturating_mul(256))
        .checked_div(n)
        .unwrap_or(u64::MAX)
        .saturating_sub(n)
}

/// Wait for the level to read `NORMAL`, where memmgr evicts nothing, more free
/// pages than before a step of the wait ([`Progress`]).
pub(super) fn await_normal()
{
    Progress::start()
        .until(HOG_TICK, |progress| {
            let status = pool();
            let _ = progress.nearing(status.total.saturating_sub(status.free));
            (status.level == memmgr_labels::PRESSURE_NORMAL).then_some(())
        })
        .unwrap_or_else(|why| panic!("{PHASE}: the level did not return to NORMAL: {why}"));
}

/// Make every range of every process resident but the fixture's main region,
/// until memmgr's swapped total is the fixture's own and no eviction began
/// while the ranges were made resident. A chunk the round meets evicting, raw
/// or evicted is made resident, an eviction in flight on it cancelled, and a
/// chunk leaves the resident state again only by an eviction begun, which
/// `QUERY_POOL_STATUS` `data[14]` counts: an unchanged count leaves no chunk
/// outside the main region that `SWAP_TAKE` can take, a raw one included,
/// which counts in no swapped total until it is written. A round that leaves
/// fewer such pages and evictions than every one before is a step of the wait
/// ([`Progress`]). Returns the fixture's swapped pages then.
pub(super) fn isolate(
    authority: u64,
    process: u64,
    ready: &Ready,
    fixture: &mut super::swap::Fixture,
) -> u64
{
    let top = syscall::user_va_top()
        .unwrap_or_else(|e| panic!("{PHASE}: SystemInfoType::UserVaTop failed ({e})"));
    let region_end = ready
        .region
        .saturating_add(ready.chunks.saturating_mul(CHUNK_LEN));
    let mut progress = Progress::start();
    loop
    {
        let before = pool().evictions;
        for badge in listed_badges(authority)
        {
            let ranges: &[(u64, u64)] = if badge == process
            {
                &[(0, ready.region), (region_end, top)]
            }
            else
            {
                &[(0, top)]
            };
            for &(va, end) in ranges
            {
                let label = make_resident(authority, badge, va, end.saturating_sub(va));
                assert!(
                    label == procmgr_errors::SUCCESS || label == procmgr_errors::INVALID_BADGE,
                    "{PHASE}: MAKE_RESIDENT of process {badge:#x} replied {label:#x}"
                );
            }
        }
        fixture.send("swapped");
        let line = fixture.line(None, "swapped");
        let node: u64 = line
            .split_whitespace()
            .nth(3)
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("{PHASE}: the fixture answered swapped with {line:?}"));
        let status = pool();
        let total = status.swapped / PAGE_SIZE;
        let moved = status.evictions.wrapping_sub(before);
        if progress.nearing(total.abs_diff(node).saturating_add(moved))
        {
            return node;
        }
        progress.look();
        if let Some(why) = progress.ended()
        {
            panic!(
                "{PHASE}: memmgr holds {total} pages swapped, the fixture {node}, and began \
                 {moved} evictions in the last round of making every other range resident: {why}"
            );
        }
        std::thread::sleep(HOG_TICK);
    }
}

/// The first page of each chunk of the fixture's main region that is not
/// present, but the hole's.
fn absent_chunks(authority: u64, process: u64, ready: &Ready) -> Vec<u64>
{
    let threads = attach(authority, process, "the fixture");
    let thread = *threads.first().expect("the attach returned a thread");
    let hole_chunk = ready.hole.saturating_sub(ready.region) / CHUNK_LEN;
    let absent = (0..ready.chunks)
        .filter(|&i| i != hole_chunk)
        .map(|i| ready.region.saturating_add(i.saturating_mul(CHUNK_LEN)))
        .filter(|&va| !page_present(thread, va))
        .collect();
    detach(authority, process, &threads, "the fixture");
    absent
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
              temporaries; on svctest's main-thread stack, which every phase shares"
)]
fn swap_client_phase(caps: &Caps)
{
    let authority = caps.debug_authority;
    let swap = caps.memmgr_swap;
    assert_ne!(authority, 0, "{PHASE}: no debug authority");
    assert_ne!(swap, 0, "{PHASE}: no memmgr.swap seed");
    require_refusals(swap);

    let mut hog = Hog::new(ServersUp::await_all(caps, PHASE));
    let _ = settle_resident(authority, PHASE, None);
    let baseline = phase_baseline(PHASE);
    let reserve = pool().reserve_pages();
    let (mut fixture, ready, process) = start_fixture(authority, main_pages(reserve), Fill::Page);
    let begun = pool().evictions;
    hog.fill_to_low();
    await_swapped(&mut hog, &mut fixture, SWAPPED_CHUNKS * CHUNK_PAGES);
    assert!(
        pool().evictions.wrapping_sub(begun) >= SWAPPED_CHUNKS,
        "{PHASE}: memmgr's count of evictions begun moved by {} while it swapped {} chunks \
         of the fixture's",
        pool().evictions.wrapping_sub(begun),
        SWAPPED_CHUNKS
    );
    hog.release_all();
    await_normal();
    let swapped = isolate(authority, process, &ready, &mut fixture);
    assert!(
        swapped >= (SWAPPED_CHUNKS - 1) * CHUNK_PAGES,
        "{PHASE}: {swapped} pages of the fixture's main region swapped once isolated"
    );

    let (disk0, free0) = disk_and_free();
    assert!(
        disk0 == 0 && free0 > 0,
        "{PHASE}: {disk0} pages on disk and {free0} slots free before any take: swapd's \
         registration is missing"
    );
    let mut slots = Slots::new();

    // Three chunks to disk.
    let mut buf = Buffer::new();
    let (slot_a, word_a) = take(swap, &mut buf, &mut slots, "take a");
    assert_eq!(done(swap, slot_a, 0, "done a"), memmgr_errors::SUCCESS);
    let (slot_b, word_b) = take(swap, &mut buf, &mut slots, "take b");
    assert_eq!(done(swap, slot_b, 0, "done b"), memmgr_errors::SUCCESS);
    let (slot_t, _) = take(swap, &mut buf, &mut slots, "take t");
    assert_eq!(done(swap, slot_t, 0, "done t"), memmgr_errors::SUCCESS);
    assert_eq!(
        disk_and_free(),
        (3 * CHUNK_PAGES, free0.saturating_sub(3)),
        "{PHASE}: three chunks on disk"
    );

    // The fixture cannot send memmgr a fault on one of them itself, whichever of
    // the chunks not present they are.
    let absent = absent_chunks(authority, process, &ready);
    assert!(
        absent.len() >= 3,
        "{PHASE}: {} chunks of the main region not present with three on disk",
        absent.len()
    );
    for va in absent
    {
        fixture.send(&format!("forge {va:x}"));
        assert_eq!(
            fixture.line(None, "forged").trim_end(),
            "forged refused",
            "{PHASE}: the fixture's call with a fault message for {va:#x}"
        );
    }

    // A restore ahead of any fault, and its word stale after.
    let bytes_a = stored(&slots, slot_a);
    assert_eq!(
        restore(swap, word_a, &bytes_a, &mut buf, "restore a"),
        (memmgr_errors::SUCCESS, 0)
    );
    assert_eq!(
        restore(swap, word_a, &bytes_a, &mut buf, "restore a again").0,
        memmgr_errors::RESTORE_STALE
    );

    // The slot a's restore freed, taken again first, holds another chunk on
    // disk: a's word and bytes there are stale and leave it on disk, and its
    // own word restores it.
    let (slot_c, word_c) = take(swap, &mut buf, &mut slots, "take c");
    assert_eq!(
        slot_c, slot_a,
        "{PHASE}: the take after a's restore did not reuse the slot it freed"
    );
    assert_eq!(done(swap, slot_c, 0, "done c"), memmgr_errors::SUCCESS);
    assert_eq!(
        restore(swap, word_a, &bytes_a, &mut buf, "a's late restore").0,
        memmgr_errors::RESTORE_STALE
    );
    assert_eq!(
        disk_and_free(),
        (3 * CHUNK_PAGES, free0.saturating_sub(3)),
        "{PHASE}: after a's late restore"
    );
    let bytes_c = stored(&slots, slot_c);
    assert_eq!(
        restore(swap, word_c, &bytes_c, &mut buf, "restore c"),
        (memmgr_errors::SUCCESS, 0)
    );

    // A write in flight.
    let (slot_x, _) = take(swap, &mut buf, &mut slots, "take x");
    assert_eq!(
        disk_and_free(),
        (2 * CHUNK_PAGES, free0.saturating_sub(3)),
        "{PHASE}: two chunks on disk and one in flight"
    );
    // One write is in flight at most: the next take waits for x's end.
    let second = IpcMessage::builder(memmgr_labels::SWAP_TAKE)
        .cap(buf.cap)
        .build();
    let reply = swap_call(swap, &second, "take beside x");
    buf.cap = *reply
        .caps()
        .first()
        .unwrap_or_else(|| panic!("{PHASE}: take beside x: SWAP_TAKE moved no buffer back"));
    assert_eq!(
        reply.label,
        memmgr_errors::INVALID_ARGUMENT,
        "{PHASE}: SWAP_TAKE beside a write in flight"
    );
    let sealed: Vec<u8> = slots
        .values()
        .flat_map(|bytes| bytes.iter().take(bytes.len().saturating_sub(16)).copied())
        .collect();
    let chi = chi_square(&sealed);
    assert!(
        sealed.len() >= CHI_SQUARE_MIN_BYTES && chi < CHI_SQUARE_BOUND,
        "{PHASE}: {} bytes taken, chi-square {chi}: not ciphertext",
        sealed.len()
    );

    // A restore of b ahead leaves t on disk and x in flight.
    let bytes_b = stored(&slots, slot_b);
    assert_eq!(
        restore(swap, word_b, &bytes_b, &mut buf, "restore b"),
        (memmgr_errors::SUCCESS, 0)
    );
    assert_eq!(
        disk_and_free(),
        (CHUNK_PAGES, free0.saturating_sub(2)),
        "{PHASE}: t on disk and x in flight"
    );

    // MAKE_RESIDENT of the whole main region restores every chunk in RAM and
    // x's writing chunk, cancelling its write, and replies pending at t's
    // chunk: memmgr posts t's word to swapd, whose want thread reads t's
    // slot, which holds no seal of t's, so memmgr loses t and frees its slot.
    let region_len = ready.chunks.saturating_mul(CHUNK_LEN);
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let _ = unsafe {
        ipc::make_resident(
            authority,
            process,
            ready.region,
            region_len,
            current_ipc_buf(),
        )
    };
    assert_eq!(
        done(swap, slot_x, 0, "done x after the cancel"),
        memmgr_errors::SUCCESS
    );
    Progress::start()
        .until_none(HOG_TICK, || {
            let (on_disk, free) = disk_and_free();
            on_disk.saturating_add(free.abs_diff(free0))
        })
        .unwrap_or_else(|why| {
            panic!(
                "{PHASE}: {:?} (pages on disk, free slots), expected (0, {free0}) once t was \
                 lost; {why}",
                disk_and_free()
            )
        });

    // The lost chunk is the one main-region chunk not present.
    let absent = absent_chunks(authority, process, &ready);
    let [lost] = absent[..]
    else
    {
        panic!("{PHASE}: chunks of the main region not present: {absent:#x?}, one expected")
    };

    // A fault on it is declined and the fixture killed.
    fixture.send(&format!("touch {lost:x}"));
    let status = fixture.exit_status();
    assert!(
        !status.success(),
        "{PHASE}: the fixture survived its lost chunk ({status:?})"
    );

    release_buffer(buf);
    let end = settle_resident(authority, PHASE, Some(&baseline));
    std::os::seraph::log!(
        "memmgr_swap_client: sealed={} chi_square={chi} unaccounted={} pages \
         start_unaccounted={} pages",
        byte_size::ByteSize(sealed.len() as u64),
        end / PAGE_SIZE,
        baseline.unaccounted / PAGE_SIZE
    );
}
