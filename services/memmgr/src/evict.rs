// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/memmgr/src/evict.rs

//! Eviction into the compressed store and restore from it
//! (services/memmgr/docs/memory-pool.md § Eviction): the clock's slice each
//! reclaiming turn runs, the compression worker and its job slots, the drain
//! of its completions, and the restore a fault or a make-resident request
//! makes.
//!
//! The receive threads own the ledger, under G. The worker is a raw thread of
//! memmgr that touches no ledger state: it reads a victim chunk through its
//! job slot's input window, which a receive thread mapped, compresses it into the
//! slot's output buffer, and marks the slot done. A fault can map the chunk
//! back into its process while the worker reads it, so the worker copies each
//! page out once and compresses the copy ([`compress`]); the stream of such a
//! chunk is stale and dropped ([`drain`]). A slot's state word orders
//! the hand-offs: the loop writes a job's fields, then publishes it with a
//! release store of [`POSTED`]; the worker reads it after an acquire load and
//! publishes its result with a release store of [`DONE`], which the loop
//! reads after an acquire load. Each side touches a slot's buffer only while
//! the state gives the slot to it.
//!
//! A restore that the free pages do not admit evicts victims itself, in its
//! turn, through the synchronous slot: an input window and an output buffer
//! beside the worker's, and a scratch of its own, so it shares nothing
//! with the worker (services/memmgr/docs/memory-pool.md § Eviction, Direct
//! reclaim).

use core::ptr::addr_of_mut;
use core::sync::atomic::{AtomicU8, AtomicU16, AtomicUsize, Ordering};

use free_pool::chunk::{ChunkEntry, ChunkState};
use free_pool::compress::{HASH_ENTRIES, HashTable, PAGE_BYTES};
use free_pool::lock::{Claim, Claimed};
use free_pool::short_draw::{Selection, Take, Weighed, take, warm_budget};
use free_pool::store::{Decoder, PageReader, encode_chunk, store_pages};
use free_pool::{
    CHUNK_BYTES, COLD_SWEEPS, ClockHand, DEMAND_CHUNK_PAGES, DemandRegion, Finds, Fit, FrameDesc,
    FreeRun, NO_REGION_ID, NODE_NULL, NodeIdx, OWN_CAP, PressureLevel, Promotable,
    RECLAIM_IDLE_SWEEPS, SUPERPAGE_PAGES, Victim, band, chunk_for, reserve_pages,
};
use shmem::PeerMemory;
use syscall_abi::PAGE_SIZE;

use crate::chunk_space::{ChunkSpace, Window};
use crate::{
    Answer, ChunkBuf, Cuts, FaultDecline, FaultTarget, Held, MapJob, MemLedger, Placed,
    RestoreClock, current_pressure, ensure_slots, insert_run, map_client_chunk, map_self,
    pool_total_pages, quiescent, recheck_deferred, release_unmapped_chunk, return_taken, select,
    select_at, self_aspace, write_pages,
};

/// Job slots of the compression worker: evictions in flight at once.
pub(crate) const JOB_SLOTS: usize = 2;

/// The slot of a restore's synchronous eviction ([`evict_now`]): an input
/// window and an output buffer after the worker's, never posted to it.
const SYNC_SLOT: usize = JOB_SLOTS;

/// Input windows and output buffers: one per job slot, and the synchronous
/// slot's.
const SLOTS: usize = JOB_SLOTS + 1;

/// Victims a restore evicts at most in its turn before it is declined
/// ([`admit_restore`]). A tuning value that bounds the turn's work: each
/// victim kept frees at least one page, and a typical one most of a chunk.
const MAX_SYNC_VICTIMS: usize = 4;

/// Victims the clock's slices keep for a restore's direct reclaim.
const VICTIM_CACHE: usize = 8;

/// A chunk's pages, as a `u64` and as a `usize`.
const CHUNK_PAGES: u64 = DEMAND_CHUNK_PAGES as u64;
const CHUNK_RUNS: usize = DEMAND_CHUNK_PAGES as usize;

/// Base of memmgr's eviction windows (the zone map in main.rs): the input
/// window of each job slot and of the synchronous slot, a chunk each. A
/// chunk's store runs are read back at the chunk window of the receive thread
/// that reads them (`crate::chunk_space`).
pub(crate) const EVICT_ZONE_VA: u64 = 0x0000_0001_0040_0000;

/// Exclusive end of the eviction windows.
pub(crate) const EVICT_ZONE_END: u64 = EVICT_ZONE_VA + SLOTS as u64 * CHUNK_BYTES;

/// Bytes of a job slot's output buffer: a page less than a chunk, since a
/// stream that takes the chunk's pages gains nothing and is not stored.
const OUT_BYTES: usize = (CHUNK_RUNS - 1) * PAGE_BYTES;

/// Steps of one slice of the clock ([`free_pool::Ledger::sweep`]): a chunk
/// swept, or a region or record passed. A tuning value that bounds a turn's
/// work and no capacity: successive slices visit every eligible chunk.
const SWEEP_SLICE_STEPS: u64 = 512;

/// Microseconds from the end of one slice of the clock to the start of the
/// next while memmgr reclaims, whatever a slice takes, so a level eviction
/// cannot bring back to `NORMAL` costs the loop a bounded share of its CPU. A
/// tuning value that bounds no capacity.
const SWEEP_INTERVAL_US: u64 = 10_000;

/// Microseconds with no slice of the clock, the level at `NORMAL` throughout,
/// before memmgr makes the superpage windows its slices split one large leaf
/// again ([`repromote`]), so a level that leaves `NORMAL` again soon finds
/// the windows' chunks still aged one by one. A tuning value that bounds no
/// capacity.
const REPROMOTE_HOLD_US: u64 = 1_000_000;

/// Steps of one re-promotion slice ([`free_pool::Ledger::promotable_windows`]):
/// a window or a region looked at, or a record passed. A tuning value that
/// bounds a turn's work and no capacity: successive slices visit every window.
const REPROMOTE_SLICE_STEPS: u64 = 256;

/// Windows one re-promotion slice protects at most, each a protect of
/// [`SUPERPAGE_PAGES`] pages under G. A tuning value that bounds a turn's
/// work and no capacity.
const REPROMOTE_SLICE_WINDOWS: usize = 4;

/// Milliseconds the main receive thread waits for a message while memmgr
/// reclaims or a job is in flight, and any receive thread while its own turn
/// left the retire step work or a pressure pass running, so completions
/// drain, slices run, retirement goes on and the pass goes on when no message
/// arrives.
pub(crate) const RECLAIM_WAIT_MS: u64 = 2;

/// Bytes of the worker's stack, in memmgr's image.
const WORKER_STACK_BYTES: usize = 16 * 1024;

/// A job slot holds no job.
const FREE: u8 = 0;
/// The loop posted the slot's job for the worker.
const POSTED: u8 = 1;
/// The worker finished the slot's job.
const DONE: u8 = 2;

/// The result of a job whose stream does not fit fewer pages than the
/// chunk's backed pages, so storing it gains nothing.
const NO_GAIN: usize = usize::MAX;

/// Each job slot's state: [`FREE`], [`POSTED`] or [`DONE`].
static STATE: [AtomicU8; JOB_SLOTS] = [const { AtomicU8::new(FREE) }; JOB_SLOTS];

/// Each posted job's backed mask, which the worker reads.
static BACKED: [AtomicU16; JOB_SLOTS] = [const { AtomicU16::new(0) }; JOB_SLOTS];

/// Each done job's stream length, or [`NO_GAIN`].
static RESULT: [AtomicUsize; JOB_SLOTS] = [const { AtomicUsize::new(NO_GAIN) }; JOB_SLOTS];

/// A slot's output buffer, page-aligned, so its pages are a source the kernel
/// writes a store run from (`SYS_MEMORY_WRITE`, [`write_stream`]).
#[repr(C, align(4096))]
struct Out([u8; OUT_BYTES]);

const _: () = assert!(core::mem::align_of::<Out>() == PAGE_BYTES);

/// Each slot's output buffer: a job slot's is the worker's while the slot is
/// posted and G's holder's while it is done; the synchronous slot's is G's
/// holder's. Each side reaches only the buffer of the slot it holds
/// ([`out_buf`]), never the array whole.
static mut OUT: [Out; SLOTS] = [const { Out([0; OUT_BYTES]) }; SLOTS];

/// What a compression works in beside its slot's output buffer.
struct Scratch
{
    /// The compressor's hash table.
    table: HashTable,
    /// The copy of the page being compressed ([`compress`]).
    page: [u8; PAGE_BYTES],
}

impl Scratch
{
    const NEW: Self = Self {
        table: [0; HASH_ENTRIES],
        page: [0; PAGE_BYTES],
    };
}

/// The worker's scratch, the worker's alone.
static mut SCRATCH: Scratch = Scratch::NEW;

/// The synchronous slot's scratch, reached only by G's holder.
static SYNC_SCRATCH: Claim<Scratch> = Claim::new(Scratch::NEW);

/// The worker's stack.
#[repr(C, align(16))]
struct Stack([u8; WORKER_STACK_BYTES]);

static mut WORKER_STACK: Stack = Stack([0; WORKER_STACK_BYTES]);

/// What the loop keeps of a posted job: the chunk it evicts.
#[derive(Clone, Copy)]
struct Job
{
    rec: NodeIdx,
    reg: NodeIdx,
    page_base: u64,
    /// Whether the job evicts a chunk younger than cold, which a short draw's
    /// budget counts ([`warm_budget`]).
    warm: bool,
}

/// memmgr's state of eviction: each slot's job, the worker's Notification
/// (0 while no worker runs), the clock's hand, when the last slice ran, and
/// the victims kept for direct reclaim. Reached only by G's holder.
struct Evictor
{
    jobs: [Option<Job>; JOB_SLOTS],
    notify: u64,
    hand: ClockHand,
    last_slice_us: u64,
    cache: [Option<Victim>; VICTIM_CACHE],
    /// Whether a slice of the clock has run, and so may have split a large
    /// leaf, since the last re-promotion pass ended.
    repromote: bool,
    /// Where the re-promotion pass goes on.
    promote_hand: ClockHand,
    /// When the last re-promotion slice ran.
    last_promote_us: u64,
}

static EVICTOR: Claim<Evictor> = Claim::new(Evictor {
    jobs: [None; JOB_SLOTS],
    notify: 0,
    hand: ClockHand::START,
    last_slice_us: 0,
    cache: [None; VICTIM_CACHE],
    repromote: false,
    promote_hand: ClockHand::START,
    last_promote_us: 0,
});

/// The eviction state, claimed until the guard drops; G's holder alone calls
/// it, and no caller holds the guard across another call.
fn evictor() -> Claimed<'static, Evictor>
{
    EVICTOR.claim()
}

/// The output buffer of slot `slot`, below [`SLOTS`], reached alone.
fn out_buf(slot: usize) -> *mut [u8; OUT_BYTES]
{
    debug_assert!(slot < SLOTS);
    // A pointer to one element of `OUT`, made with no reference to the
    // array, so the worker's buffer and G's holder's never alias.
    // `Out` is `repr(C)` with its bytes at offset 0.
    addr_of_mut!(OUT)
        .cast::<Out>()
        .wrapping_add(slot.min(SLOTS - 1))
        .cast::<[u8; OUT_BYTES]>()
}

/// The input window of slot `slot`.
const fn input_va(slot: usize) -> u64
{
    // `slot` is below `SLOTS`, so the window lies in the zone.
    EVICT_ZONE_VA.saturating_add((slot as u64).saturating_mul(CHUNK_BYTES))
}

/// The slot index `slot` as the chunk entry's job slot.
const fn job_id(slot: usize) -> u8
{
    // `slot` is below `SLOTS`.
    slot as u8
}

/// Start the compression worker: retype a pool run into its thread and its
/// Notification, at `ipc::sched_policy::MEMMGR_WORKER_PRIORITY` under
/// memmgr's `SchedControl` cap `sched`, on a stack in memmgr's image. The run
/// leaves the pool for good and stays in `pool_total` as memmgr's metadata.
/// The worker runs under memmgr's run limit (`crate::RUN_LIMIT_TICKS`) from
/// its start. Returns `false` when it cannot; memmgr then evicts nothing.
pub(crate) fn start_worker(l: &mut MemLedger, self_cspace: u64, sched: u64) -> bool
{
    let Ok(thread_bytes) =
        syscall::system_info(syscall_abi::SystemInfoType::ThreadRetypeBytes as u64)
    else
    {
        return false;
    };
    // The thread's debit, and a page for the Notification's, which takes far
    // less.
    let Ok(pages) = u32::try_from(thread_bytes.div_ceil(PAGE_SIZE).saturating_add(1))
    else
    {
        return false;
    };
    let Ok(grant) = select(l, pages, Fit::Contiguous)
    else
    {
        return false;
    };
    let (outer, taken, phys) = grant.entries[0];
    let Ok(notify) = syscall::cap_create_notification(outer)
    else
    {
        return_taken(l, outer, taken, phys);
        return false;
    };
    // A failure from here leaves the run memmgr's, out of circulation: the
    // Notification holds a reference on it.
    l.add_own_pages(u64::from(taken));
    let Ok(thread) = syscall::cap_create_thread(
        outer,
        self_aspace(),
        self_cspace,
        sched,
        ipc::sched_policy::MEMMGR_WORKER_PRIORITY,
        0,
    )
    else
    {
        return false;
    };
    // The end of the stack static, its top.
    let top = addr_of_mut!(WORKER_STACK)
        .cast::<u8>()
        .wrapping_add(WORKER_STACK_BYTES) as u64;
    // SAFETY: `worker_entry` is an `extern "C" fn(u64) -> !` that never returns;
    // `top` tops a stack static dedicated to the worker, which nothing else
    // uses; no TLS block is set, and the worker reads none.
    let configured =
        unsafe { syscall::thread_configure(thread, worker_entry as *const () as u64, top, notify) };
    if configured.is_err()
        || !crate::set_run_limit(thread, sched)
        || syscall::thread_start(thread).is_err()
    {
        return false;
    }
    evictor().notify = notify;
    true
}

/// The worker: wait on its Notification, then run every posted job.
extern "C" fn worker_entry(notify: u64) -> !
{
    loop
    {
        // A failed wait, which none is expected to be, only makes the worker
        // look for posted jobs early.
        let _ = syscall::notification_wait(notify);
        for (slot, state) in STATE.iter().enumerate()
        {
            if state.load(Ordering::Acquire) == POSTED
            {
                compress_job(slot);
                state.store(DONE, Ordering::Release);
            }
        }
    }
}

/// Compress the chunk job slot `slot` names, from its input window into its
/// output buffer, and write its stream's length, or [`NO_GAIN`], as its
/// result.
fn compress_job(slot: usize)
{
    let backed = BACKED.get(slot).map_or(0, |b| b.load(Ordering::Relaxed));
    // SAFETY: the slot is posted, so its output buffer is the worker's alone
    // until it marks the slot done.
    let out = unsafe { &mut *out_buf(slot) };
    // SAFETY: the scratch is the worker's alone.
    let scratch = unsafe { &mut *addr_of_mut!(SCRATCH) };
    // SAFETY: the loop mapped each backed page of the chunk at its offset in
    // the slot's input window before it posted the job, and unmaps it only
    // once the job is done. No code of memmgr writes a process's backed page,
    // and every other read of a chunk's runs, which can run meanwhile
    // (`read_raw`, and a synchronous eviction's `compress`), loads
    // atomically.
    let len = unsafe { compress(backed, input_va(slot), out, scratch) };
    if let Some(r) = RESULT.get(slot)
    {
        r.store(len, Ordering::Relaxed);
    }
}

/// Compress the chunk whose backed pages, as the mask `backed` names, are
/// mapped at their offsets from `input`, into `out` with `scratch`. Returns
/// the stream's length, or [`NO_GAIN`] when it does not take fewer pages than
/// the backed pages. The process may write the pages meanwhile, once a fault
/// has mapped the chunk back: each is copied out once, and the copy compressed
/// (docs/coding-standards.md § Peer-Writable Memory).
///
/// # Safety
/// `input` is a multiple of the page size, and until this returns each backed
/// page of the chunk is mapped readable at its offset from `input`, and
/// memmgr itself writes none of those pages and reads them, here or at another
/// window ([`read_raw`]), by atomic loads alone.
unsafe fn compress(
    backed: u16,
    input: u64,
    out: &mut [u8; OUT_BYTES],
    scratch: &mut Scratch,
) -> usize
{
    // A stream gains only when it takes fewer pages than the chunk's backed
    // pages.
    let limit = (backed.count_ones() as usize)
        .saturating_sub(1)
        .saturating_mul(PAGE_BYTES)
        .min(OUT_BYTES);
    let read = |i: u32, page: &mut [u8; PAGE_BYTES]| {
        let at = input.saturating_add(u64::from(i).saturating_mul(PAGE_SIZE));
        // SAFETY: the caller's contract: the backed page `i` is mapped
        // readable at its offset, and memmgr writes it nowhere and reads it
        // by atomic loads alone; what its process writes meanwhile changes
        // only the bytes the copy takes.
        let source = unsafe { PeerMemory::new(at as *const u8, PAGE_BYTES) };
        source.read(0, page).ok()
    };
    let Scratch { table, page } = scratch;
    out.get_mut(..limit)
        .and_then(|buf| encode_chunk(backed, read, page, buf, table))
        .unwrap_or(NO_GAIN)
}

/// Whether a job is in flight, so the loop must wake to drain it.
pub(crate) fn in_flight() -> bool
{
    STATE.iter().any(|s| s.load(Ordering::Relaxed) != FREE)
}

/// Whether memmgr reclaims in the background: the worker runs, and the
/// pressure level reads `LOW` or memmgr evicts for frames ([`frames_short`]).
/// Otherwise at `CRITICAL` the free pages above the growth floor are gone,
/// so a frame background eviction frees goes to the next admission, which a
/// process draining the pool makes first; there only a restore or a committed
/// draw evicts, for itself ([`admit_restore`], [`draw_room`];
/// services/memmgr/docs/memory-pool.md § Eviction, Selection).
fn reclaiming(l: &MemLedger) -> bool
{
    evictor().notify != 0 && (current_pressure() == PressureLevel::Low || frames_short(l))
}

/// Whether memmgr evicts in the background for free frames
/// ([`free_pool::Ledger::frames_short`]): the free pool does not cover
/// `promised`, or a committed draw found too few free pages since the draw
/// room last opened ([`draw_room`]), and the free frames stand at or below
/// the growth floor and the hysteresis band, or a demand chunk when the band
/// is less, so the eviction opens the draw room
/// (`ipc::memmgr_labels::QUERY_POOL_STATUS` `data[16]`). The frames then go
/// to the committed draws, which `promised` keeps them for or which wait for
/// them, and to the restores, so eviction runs at `CRITICAL` too, and any
/// evictable idle chunk whose eviction frees a page above the committed
/// draws' floor is a victim ([`free_pool::Ledger::evicting_opens`]).
fn frames_short(l: &MemLedger) -> bool
{
    let total = pool_total_pages();
    l.frames_short(l.growth_floor(total), short_band(total))
}

/// The band above the growth floor within which free frames short of
/// `promised` make memmgr evict for frames: the hysteresis band, or a demand
/// chunk's pages when the band is less.
fn short_band(total: u64) -> u64
{
    band(total).max(u64::from(DEMAND_CHUNK_PAGES))
}

/// Whether the clock runs: the worker runs and the pressure level reads
/// `LOW` or `CRITICAL`, so a restore at `CRITICAL` finds victims aged
/// since the level fell.
pub(crate) fn clocking() -> bool
{
    evictor().notify != 0 && current_pressure() != PressureLevel::Normal
}

/// Whether the worker has finished a job, which a turn's eviction work
/// drains ([`turn`]). Reads the job slots alone, not the eviction state, so
/// a holder of G shared reads it too.
pub(crate) fn jobs_done() -> bool
{
    done_jobs().contains(&true)
}

/// Which job slots the worker has finished, for this turn's drain
/// ([`turn`]).
fn done_jobs() -> [bool; JOB_SLOTS]
{
    core::array::from_fn(|slot| {
        STATE
            .get(slot)
            .is_some_and(|s| s.load(Ordering::Acquire) == DONE)
    })
}

/// The time, in microseconds since boot, when a slice of the clock is due
/// this turn: the clock runs and [`SWEEP_INTERVAL_US`] has passed since the
/// last slice ended. `None` otherwise.
fn slice_due() -> Option<u64>
{
    if !clocking()
    {
        return None;
    }
    let now = syscall::system_info(syscall_abi::SystemInfoType::ElapsedUs as u64).unwrap_or(0);
    (now.saturating_sub(evictor().last_slice_us) >= SWEEP_INTERVAL_US).then_some(now)
}

/// The time, in microseconds since boot, when a re-promotion slice is due
/// this turn: a slice of the clock ran since the last pass ended, the level
/// reads `NORMAL`, no slice has run for [`REPROMOTE_HOLD_US`], and
/// [`SWEEP_INTERVAL_US`] has passed since the last re-promotion slice.
/// `None` otherwise.
fn repromote_due() -> Option<u64>
{
    let e = evictor();
    if !e.repromote || current_pressure() != PressureLevel::Normal
    {
        return None;
    }
    let now = syscall::system_info(syscall_abi::SystemInfoType::ElapsedUs as u64).unwrap_or(0);
    (now.saturating_sub(e.last_slice_us) >= REPROMOTE_HOLD_US
        && now.saturating_sub(e.last_promote_us) >= SWEEP_INTERVAL_US)
        .then_some(now)
}

/// One slice of the re-promotion pass, when one is due ([`repromote_due`]):
/// find the next superpage windows whose chunks are all resident on one
/// aligned run's frames ([`free_pool::Ledger::promotable_windows`]), and
/// protect each to its region's rights, which every page of it holds, so the
/// kernel makes the window one large leaf again where a split harvest of the
/// clock made it 512 leaves (`SYS_MEM_PROTECT`; core/kernel/docs/syscalls.md).
/// A window already one large leaf stays one, its accessed bit set. The pass
/// ends when the hand has passed every record, and a slice of the clock starts
/// it again. A turn with a slice sends its reply alone first
/// ([`Answer::flush`]) and looks again once G is taken back; the protects run
/// under G, so no window changes between its check and its protect
/// (services/memmgr/docs/memory-pool.md § Superpage windows, Re-promotion).
fn repromote(held: &mut Held, answer: &mut Answer)
{
    if repromote_due().is_none()
    {
        return;
    }
    answer.flush(held);
    let Some(now) = repromote_due()
    else
    {
        return;
    };
    let l: &mut MemLedger = held;
    let mut found = [Promotable::default(); REPROMOTE_SLICE_WINDOWS];
    let mut hand = evictor().promote_hand;
    let (n, done) = l.promotable_windows(&mut hand, REPROMOTE_SLICE_STEPS, &mut found);
    {
        let mut e = evictor();
        e.promote_hand = hand;
        e.last_promote_us = now;
        e.repromote = !done;
    }
    for w in found.get(..n).unwrap_or(&[])
    {
        // SAFETY: `w.aspace` is a client address space procmgr delegated
        // (`DELEGATE_ASPACE`), never memmgr's own, so the protect changes
        // nothing memmgr runs on. A protect that fails leaves the window as
        // it was, its pages at the same rights.
        let _ = unsafe {
            syscall::mem_protect(w.cap, w.aspace, w.va, u64::from(SUPERPAGE_PAGES), w.prot)
        };
    }
}

/// Note the end of a slice of the clock that started at `now`, from which
/// [`slice_due`] counts the interval: counted from its start, a slice that
/// takes the interval or longer would leave the next one due at once, and
/// every turn would run one. The slice's harvests split the large leaves they
/// found accessed, so the re-promotion pass starts again ([`repromote`]).
fn end_slice(now: u64)
{
    let end = syscall::system_info(syscall_abi::SystemInfoType::ElapsedUs as u64).unwrap_or(now);
    let mut e = evictor();
    e.last_slice_us = end.max(now);
    e.repromote = true;
    e.promote_hand = ClockHand::START;
}

/// One turn's eviction work, after the turn's message, if any: drain the done
/// jobs, then, while the clock runs and the interval since the last slice
/// ended has passed, run a slice of it. A turn with either sends its reply
/// alone first ([`Answer::flush`]), so no caller waits for this work, and
/// looks again once G is taken back: another receive thread can drain a job or run a
/// slice while G is released for the send, and a slot it drained may hold a
/// new job by then. It drains only the jobs done when it looked last, and
/// leaves one done since to the next turn of this thread or another, which
/// the main thread's bounded wait brings (services/memmgr/docs/memory-pool.md
/// § Receive loop). While memmgr reclaims, the slice finds the cold chunks and
/// posts a job for each whose eviction raises the free pages outside
/// `promised`, or, while it evicts for frames, above the committed draws'
/// floor, as many as there are free slots, and ends at the next such chunk, where
/// the next slice resumes, so the clock passes over none of them
/// ([`free_pool::Ledger::sweep_finding`]);
/// otherwise it finds the chunks idle for [`RECLAIM_IDLE_SWEEPS`]. While a
/// committed draw is short it finds those too, or every resident chunk once a
/// whole pass found none of them whose eviction opens the draw room, and posts
/// a younger one whose eviction opens it within the room's deficit
/// ([`post_found`]). The rest idle for a sweep or more are kept for direct
/// reclaim ([`keep_victims`]).
pub(crate) fn turn(held: &mut Held, answer: &mut Answer)
{
    let (mut done, mut slice) = (done_jobs(), slice_due());
    if done.contains(&true) || slice.is_some()
    {
        answer.flush(held);
        (done, slice) = (done_jobs(), slice_due());
    }
    let l: &mut MemLedger = held;
    if done.contains(&true)
    {
        drain(l, done);
    }
    let Some(now) = slice
    else
    {
        repromote(held, answer);
        return;
    };
    let background = reclaiming(l);
    let frames = background && frames_short(l);
    // While a committed draw is short, the slice finds the chunks idle for a
    // sweep, and every resident chunk once a whole pass has found none of
    // those that opens the draw room (services/memmgr/docs/memory-pool.md
    // § Eviction, Selection).
    let short = frames && l.draw_short();
    let hot = short && l.short_draw_takes_hot();
    let idle = if hot
    {
        0
    }
    else if short || !background
    {
        RECLAIM_IDLE_SWEEPS
    }
    else
    {
        COLD_SWEEPS
    };
    let mut victims = [Victim::default(); JOB_SLOTS + VICTIM_CACHE];
    // While memmgr evicts for frames, the victims whose eviction opens the
    // draw room take the place of others the slice found first, and while a
    // committed draw is short, the older of them the place of the younger and
    // the job slots go highest rank first; otherwise the slots take the
    // victims in the order found.
    let total = pool_total_pages();
    let opens = |l: &MemLedger, v: &Victim| frames && l.evicting_opens(v.rec, v.reg, total);
    let level = current_pressure();
    let short_band = short_band(total);
    let weigh = |l: &MemLedger, v: &Victim| l.weigh(v, total, level, short_band);
    let select = if short
    {
        Selection::ShortDraw
    }
    else
    {
        Selection::Sweep
    };
    let rank = |l: &MemLedger, v: &Victim| match select
    {
        Selection::ShortDraw => weigh(l, v).rank(),
        Selection::Sweep => u8::from(opens(l, v)),
    };
    // Outside a short draw, the first of the cold victims background
    // eviction takes, as many as there are free slots, lead the list for the
    // job slots, and the hand stops at the next, so it moves past none that no
    // job slot took; that victim and the later ones of its span are recorded
    // all the same, and post_found keeps them for direct reclaim
    // (services/memmgr/docs/memory-pool.md § Eviction, Selection).
    let stops = background && !short;
    let room = if stops
    {
        STATE
            .iter()
            .filter(|s| s.load(Ordering::Relaxed) == FREE)
            .count()
    }
    else
    {
        usize::MAX
    };
    let finds = Finds {
        idle_sweeps: idle,
        rank,
        takes: |l: &MemLedger, v: &Victim| stops && take(weigh(l, v), 0) == Take::Cold,
        room,
    };
    let found = l.sweep_finding(
        &mut evictor().hand,
        SWEEP_SLICE_STEPS,
        |aspace, va, pages, bitmap| {
            syscall::aspace_harvest_flags(aspace, va, pages, bitmap, syscall::HARVEST_SPLIT).is_ok()
        },
        &mut victims,
        finds,
    );
    let found = victims.get_mut(..found).unwrap_or(&mut []);
    select.order(found, |v| rank(l, v));
    let warm = if short
    {
        let in_flight = evictor().jobs.iter().flatten().filter(|j| j.warm).count();
        warm_budget(
            l.draw_room(l.draw_floor(total)),
            u64::from(DEMAND_CHUNK_PAGES),
            u64::try_from(in_flight).unwrap_or(u64::MAX),
        )
    }
    else
    {
        0
    };
    let need = if short { Need::Draw } else { Need::Frames };
    post_found(l, found, idle, warm, weigh, need);
    end_slice(now);
}

/// Post a job for each victim of `found`, in its order ([`Selection::order`]), that background
/// eviction takes ([`take`] of `weigh(l, victim)`) while a job slot is free:
/// each cold victim it takes ([`free_pool::Ledger::evicts_in_background`]),
/// and, while a committed draw is short, each younger one idle for `idle`
/// sweeps whose eviction opens the draw room, `warm` of them at most
/// ([`warm_budget`]); the chunks the short draw protects are taken by
/// neither. Each victim is noted for the short draw
/// ([`free_pool::Ledger::note_found`]), and the rest idle for a sweep or more
/// are kept ([`keep_victims`]). Each eviction is made for `need` ([`begin`]).
fn post_found(
    l: &mut MemLedger,
    found: &[Victim],
    idle: u8,
    mut warm: u64,
    weigh: impl Fn(&MemLedger, &Victim) -> Weighed,
    need: Need,
)
{
    let mut kept = [Victim::default(); JOB_SLOTS + VICTIM_CACHE];
    let mut n: usize = 0;
    for v in found
    {
        let w = weigh(l, v);
        l.note_found(&w);
        let free = STATE.iter().position(|s| s.load(Ordering::Relaxed) == FREE);
        match (take(w, warm), free)
        {
            (Take::Cold, Some(slot)) =>
            {
                post(l, v, slot, COLD_SWEEPS, need);
                continue;
            }
            (Take::Warm, Some(slot)) =>
            {
                if post(l, v, slot, idle, need)
                {
                    warm = warm.saturating_sub(1);
                }
                continue;
            }
            _ =>
            {}
        }
        if w.age >= RECLAIM_IDLE_SWEEPS
            && let Some(k) = kept.get_mut(n)
        {
            *k = *v;
            n = n.saturating_add(1);
        }
    }
    keep_victims(l, kept.get(..n).unwrap_or(&[]));
}

/// What a victim's eviction is for.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Need
{
    /// The free pages above the committed draws' floor: a committed draw of a
    /// process outside the system reserve, or background eviction while such
    /// a draw is short, for which every eviction opens the draw room, an uncommitted chunk's being lent while the headroom that
    /// floor leaves is short of the reserve
    /// ([`free_pool::Ledger::evicting_opens`]).
    Draw,
    /// Free pages alone: a committed draw of a reserve node, and the restore
    /// of an uncommitted chunk ([`admit_restore`]), each of which takes any
    /// evictable victim.
    Frames,
}

/// Whether the victim `v` may still be evicted, as a chunk idle for `idle`
/// sweeps of an eligible region of a process memmgr can unmap whose eviction
/// leaves every budget node of the process's chain at its floor or above
/// ([`free_pool::Ledger::above_floor`]). Its eviction gives what either
/// [`Need`] asks.
fn still_victim(l: &MemLedger, v: &Victim, idle: u8) -> bool
{
    l.region_for(v.rec, v.page_base)
        .is_some_and(|(reg, _)| reg == v.reg)
        && l.evictable(v.rec, v.reg)
        && l.above_floor(v.rec, v.reg, v.page_base)
        && l.aspace_cap(v.rec) != 0
        && l.chunk_at(v.reg, v.page_base).is_idle(idle)
}

/// Keep `found` for direct reclaim: drop the kept victims that may no longer
/// be evicted, then add each of `found` not kept already while there is
/// room. Any kept victim serves either [`Need`].
fn keep_victims(l: &MemLedger, found: &[Victim])
{
    let mut evictor = evictor();
    let cache = &mut evictor.cache;
    for kept in cache.iter_mut()
    {
        if kept.is_some_and(|v| !still_victim(l, &v, RECLAIM_IDLE_SWEEPS))
        {
            *kept = None;
        }
    }
    for v in found
    {
        if cache.contains(&Some(*v))
        {
            continue;
        }
        if let Some(k) = cache.iter_mut().find(|k| k.is_none())
        {
            *k = Some(*v);
        }
    }
}

/// Take the kept victim of the greatest age that may still be evicted,
/// dropping each that may not ([`still_victim`]), but the chunk at `spare`
/// ([`spared`]), which stays kept. `None` when none is left.
fn take_victim(l: &MemLedger, spare: Option<(NodeIdx, u64)>) -> Option<Victim>
{
    let mut evictor = evictor();
    let cache = &mut evictor.cache;
    let mut best: Option<(usize, u8)> = None;
    for (i, kept) in cache.iter_mut().enumerate()
    {
        let Some(v) = *kept
        else
        {
            continue;
        };
        if !still_victim(l, &v, RECLAIM_IDLE_SWEEPS)
        {
            *kept = None;
            continue;
        }
        if spared(l, &v, spare)
        {
            continue;
        }
        let age = l.chunk_at(v.reg, v.page_base).age();
        if best.is_none_or(|(_, a)| age > a)
        {
            best = Some((i, age));
        }
    }
    best.and_then(|(i, _)| cache.get_mut(i))
        .and_then(Option::take)
}

/// Whether `v` is the chunk at `spare`, a region and the base of a chunk of
/// it: the chunk a committed fault backs, which its own draw must not evict.
fn spared(l: &MemLedger, v: &Victim, spare: Option<(NodeIdx, u64)>) -> bool
{
    spare.is_some_and(|(reg, base)| {
        reg == v.reg
            && l.region_for(v.rec, v.page_base)
                .is_some_and(|(_, region)| chunk_for(&region, v.page_base).0 == base)
    })
}

/// The runs of the resident, evicting or raw chunk holding `page_base` in region
/// `reg`, copied from its run list, and their count: at most one per page.
fn chunk_runs(l: &MemLedger, reg: NodeIdx, page_base: u64) -> ([FrameDesc; CHUNK_RUNS], usize)
{
    let mut runs = [FrameDesc::default(); CHUNK_RUNS];
    let mut n: usize = 0;
    l.for_each_run(l.chunk_at(reg, page_base), |f| {
        if let Some(slot) = runs.get_mut(n)
        {
            *slot = *f;
            n = n.saturating_add(1);
        }
    });
    (runs, n)
}

/// Map each of `runs` into the process's address space at its address with
/// the region's protection, as the fault that first backed it did
/// ([`map_client_chunk`]); `target` charges nothing for the runs. On a
/// failure, unmap every run of `runs` and return the decline.
fn map_runs(
    l: &mut MemLedger,
    target: &FaultTarget,
    runs: &[FrameDesc],
) -> Result<(), (FaultDecline, u64)>
{
    for run in runs
    {
        if let Err(refusal) = map_client_chunk(l, target, run)
        {
            let _ = unmap_runs(target.aspace_cap, runs);
            return Err(refusal.decline());
        }
    }
    Ok(())
}

/// Unmap each of `runs` from the address space `aspace`, leaving its page
/// tables, so a later map of the runs needs no funding. `false` when an
/// unmap failed.
fn unmap_runs(aspace: u64, runs: &[FrameDesc]) -> bool
{
    runs.iter().fold(true, |ok, run| {
        // SAFETY: `aspace` is a client address space procmgr delegated, never
        // memmgr's own, so the unmap changes nothing memmgr runs on.
        let unmapped =
            unsafe { syscall::mem_unmap(aspace, run.va, u64::from(run.page_count)) }.is_ok();
        ok && unmapped
    })
}

/// The target of a map of runs into the chunk `at` names, whose pages are
/// charged already, holding `held` arena slots for the runs' descriptors. A committed region's
/// commitment is named, so a page-table donation the map needs draws from its
/// reservation, and the arena's growth from its metadata bound, as its faults'
/// do (services/memmgr/docs/memory-pool.md § Commit, Faults).
fn remap_target(l: &MemLedger, at: &ChunkAt<'_>, held: u64) -> FaultTarget
{
    FaultTarget {
        rec: at.rec,
        aspace_cap: at.aspace,
        prot: at.region.prot,
        span: (at.page_base, at.page_base),
        page_base: at.page_base,
        held,
        committed: l.is_committed(at.reg).then_some(at.reg),
        charged: true,
        cache: NODE_NULL,
        home: None,
        further: crate::Further::NONE,
        superpage: None,
        reserved: None,
    }
}

/// Evict the chunk `v`, still idle for `idle` sweeps, through job slot
/// `slot`: unmap it and map it at the slot's input window ([`begin`]), then
/// post the job, which is warm ([`Job::warm`]) when `v` is younger than cold;
/// made for `need` ([`begin`]). `false` when no job was posted.
fn post(l: &mut MemLedger, v: &Victim, slot: usize, idle: u8, need: Need) -> bool
{
    let Some(job) = begin(l, v, slot, idle, need)
    else
    {
        return false;
    };
    let job = Job {
        warm: idle < COLD_SWEEPS,
        ..job
    };
    let backed = l.chunk_at(job.reg, job.page_base).backed();
    if let Some(j) = evictor().jobs.get_mut(slot)
    {
        *j = Some(job);
    }
    if let (Some(b), Some(s)) = (BACKED.get(slot), STATE.get(slot))
    {
        b.store(backed, Ordering::Relaxed);
        s.store(POSTED, Ordering::Release);
    }
    let _ = syscall::notification_send(evictor().notify, 1);
    true
}

/// Evict the victim `v` now, in the calling thread's turn, through the synchronous
/// slot (services/memmgr/docs/memory-pool.md § Eviction, Direct reclaim):
/// pass it over when its pages were accessed since the sweep that aged it
/// ([`accessed_since_sweep`]), else unmap it and map it at the slot's input
/// window ([`begin`]), compress it
/// into the slot's buffer, unmap the window, and store the stream
/// ([`store`]), which returns the chunk's runs to the pool. A stream that
/// gains nothing keeps the chunk raw while the disk tier takes one
/// ([`keep_raw`]); otherwise, or when a step fails, the chunk is mapped back.
/// The eviction is made for `need` ([`begin`]).
fn evict_now(l: &mut MemLedger, v: &Victim, need: Need)
{
    if accessed_since_sweep(l, v)
    {
        return;
    }
    let Some(job) = begin(l, v, SYNC_SLOT, RECLAIM_IDLE_SWEEPS, need)
    else
    {
        return;
    };
    let backed = l.chunk_at(job.reg, job.page_base).backed();
    // SAFETY: the synchronous slot's buffer is G's holder's alone, and this
    // thread holds G (the caller's `l` is G's).
    let out = unsafe { &mut *out_buf(SYNC_SLOT) };
    let mut scratch = SYNC_SCRATCH.claim();
    // SAFETY: `begin` mapped each backed page of the chunk at its offset in
    // the slot's input window, which is unmapped below. No code of memmgr
    // writes a process's backed page. The worker may still be reading these
    // frames, for a stale job of the same chunk that a fault mapped back, and
    // loads them atomically; G keeps `read_raw` out.
    let len = unsafe { compress(backed, input_va(SYNC_SLOT), out, &mut scratch) };
    // SAFETY: the window is memmgr's own zone, mapped for this eviction alone.
    let _ = unsafe { syscall::mem_unmap(self_aspace(), input_va(SYNC_SLOT), CHUNK_PAGES) };
    if !finish(l, &job, SYNC_SLOT, len)
    {
        cancel(l, &job);
    }
}

/// End the eviction of `job`'s chunk through slot `slot`, whose stream is
/// `len` bytes or [`NO_GAIN`]: store the stream ([`store`]), or keep a chunk
/// whose stream gains nothing raw ([`keep_raw`]). `false` when neither is
/// done, the chunk still evicting for the caller to map back.
fn finish(l: &mut MemLedger, job: &Job, slot: usize, len: usize) -> bool
{
    if len == NO_GAIN
    {
        keep_raw(l, job, slot)
    }
    else
    {
        store(l, job, slot, len)
    }
}

/// Keep `job`'s chunk, whose stream gains nothing, raw for a swap slot
/// (services/memmgr/docs/memory-pool.md § Eviction, States) while the disk
/// tier takes one ([`crate::disk::takes_raw`]): its runs stay on it,
/// unmapped from the process, until the swap service takes and writes it or
/// a fault maps them back ([`free_pool::Ledger::finish_raw`]). `false`
/// when the disk tier takes none.
fn keep_raw(l: &mut MemLedger, job: &Job, slot: usize) -> bool
{
    crate::disk::takes_raw(l)
        && l.finish_raw(job.rec, job.reg, job.page_base, job_id(slot))
            .is_ok()
}

/// Whether the victim `v`'s chunk was accessed since the sweep that aged it:
/// a kept victim's age is the one the clock's last sweep over it recorded,
/// which may be many turns old, so its pages' accessed bits are read now
/// (`SYS_ASPACE_HARVEST`). The read clears them, so an access it finds is
/// recorded on the chunk at once, its age back to 0
/// ([`free_pool::Ledger::record_access`]). A chunk whose bits cannot be read
/// counts as accessed.
fn accessed_since_sweep(l: &mut MemLedger, v: &Victim) -> bool
{
    let Some((reg, region)) = l
        .region_for(v.rec, v.page_base)
        .filter(|(reg, _)| *reg == v.reg)
    else
    {
        return true;
    };
    let aspace = l.aspace_cap(v.rec);
    let (chunk_base, pages) = chunk_for(&region, v.page_base);
    let mut bitmap = [0u8; 2];
    if aspace == 0
        || syscall::aspace_harvest_flags(
            aspace,
            chunk_base,
            u64::from(pages),
            &mut bitmap,
            syscall::HARVEST_SPLIT,
        )
        .is_err()
    {
        return true;
    }
    l.record_access(reg, chunk_base, u16::from_le_bytes(bitmap))
}

/// Start evicting the victim `v` through slot `slot`: mark it evicting,
/// unmap its runs from the process, and map its runs at the slot's input
/// window. Returns its job. A chunk no longer idle for `idle` sweeps, or one
/// the ledger refuses to evict (an ineligible region, a budget node it would
/// take below its floor, a chunk not resident), is left as it was, resident
/// and mapped, before any unmap; a later step that fails maps its runs back
/// and leaves it resident, or evicting when that map fails, so a fault maps
/// it again ([`cancel`]); returns `None` then. An eviction made for
/// [`Need::Draw`] lends a chunk of an uncommitted region while the headroom
/// the committed draws leave is short of the reserve
/// ([`free_pool::Ledger::begin_evict`]).
fn begin(l: &mut MemLedger, v: &Victim, slot: usize, idle: u8, need: Need) -> Option<Job>
{
    let (reg, region) = l
        .region_for(v.rec, v.page_base)
        .filter(|(reg, _)| *reg == v.reg)?;
    let entry = l.chunk_at(reg, v.page_base);
    let aspace = l.aspace_cap(v.rec);
    if !entry.is_idle(idle) || aspace == 0
    {
        return None;
    }
    // A chunk on its superpage window's run leaves the window first, so each
    // of its runs is on a cap of its own wherever the eviction takes it
    // (services/memmgr/docs/memory-pool.md § Superpage windows). A window
    // that refuses the demotion keeps the chunk resident.
    l.demote_chunk(reg, v.page_base, Cuts)?;
    let (chunk_base, _) = chunk_for(&region, v.page_base);
    let (runs, n) = chunk_runs(l, reg, v.page_base);
    let runs = runs.get(..n).unwrap_or(&[]);
    let at = ChunkAt {
        rec: v.rec,
        reg,
        region: &region,
        page_base: v.page_base,
        aspace,
        home: None,
    };
    let target = remap_target(l, &at, 0);
    let lend = (need == Need::Draw).then(pool_total_pages);
    if l.begin_evict(v.rec, reg, v.page_base, job_id(slot), lend)
        .is_err()
    {
        return None;
    }
    if !unmap_runs(aspace, runs)
    {
        if map_runs(l, &target, runs).is_ok()
        {
            let _ = l.cancel_evict(v.rec, reg, v.page_base);
        }
        return None;
    }
    let window = input_va(slot);
    for run in runs
    {
        let at = window.saturating_add(run.va.saturating_sub(chunk_base));
        // SAFETY: the slot's input window is memmgr's own zone (the zone map in
        // main.rs), unmapped while the slot is free, and the run lies in the
        // chunk, so its pages lie in the window.
        if unsafe { map_self(l, run.cap_slot, at, 0, u64::from(run.page_count)) }.is_err()
        {
            // SAFETY: as above; the window holds nothing memmgr runs on.
            let _ = unsafe { syscall::mem_unmap(self_aspace(), window, CHUNK_PAGES) };
            if map_runs(l, &target, runs).is_ok()
            {
                let _ = l.cancel_evict(v.rec, reg, v.page_base);
            }
            return None;
        }
    }
    Some(Job {
        rec: v.rec,
        reg,
        page_base: v.page_base,
        warm: false,
    })
}

/// Drain the jobs `done` marks finished ([`done_jobs`]): unmap each one's input window, then store the chunk's
/// stream and swap the chunk, or keep a chunk whose stream gains nothing raw
/// ([`finish`]); when neither is done, map the chunk's runs back and mark it
/// resident. A job whose
/// chunk a fault or a teardown took first is stale, and only frees its slot.
fn drain(l: &mut MemLedger, done: [bool; JOB_SLOTS])
{
    for ((slot, state), _) in STATE.iter().enumerate().zip(done).filter(|(_, done)| *done)
    {
        // SAFETY: the window is memmgr's own zone, mapped for this job alone.
        let _ = unsafe { syscall::mem_unmap(self_aspace(), input_va(slot), CHUNK_PAGES) };
        let job = evictor().jobs.get_mut(slot).and_then(Option::take);
        let len = RESULT
            .get(slot)
            .map_or(NO_GAIN, |r| r.load(Ordering::Relaxed));
        if let Some(job) = job
            && evicting(l, &job, slot)
            && !finish(l, &job, slot, len)
        {
            cancel(l, &job);
        }
        state.store(FREE, Ordering::Release);
    }
}

/// Whether `job`'s chunk is still evicting under job slot `slot`, in a region
/// of its record.
fn evicting(l: &MemLedger, job: &Job, slot: usize) -> bool
{
    l.region_for(job.rec, job.page_base)
        .is_some_and(|(reg, _)| reg == job.reg)
        && l.chunk_at(job.reg, job.page_base).job() == Some(job_id(slot))
}

/// Map the evicting chunk of `job` back into its process and mark it
/// resident. When the map fails the chunk stays evicting, so a later fault on
/// it maps it again: a resident chunk is always mapped.
fn cancel(l: &mut MemLedger, job: &Job)
{
    let Some((reg, region)) = l.region_for(job.rec, job.page_base)
    else
    {
        return;
    };
    let aspace = l.aspace_cap(job.rec);
    let (runs, n) = chunk_runs(l, reg, job.page_base);
    let at = ChunkAt {
        rec: job.rec,
        reg,
        region: &region,
        page_base: job.page_base,
        aspace,
        home: None,
    };
    let target = remap_target(l, &at, 0);
    if map_runs(l, &target, runs.get(..n).unwrap_or(&[])).is_ok()
    {
        let _ = l.cancel_evict(job.rec, reg, job.page_base);
    }
}

/// Store the stream of `len` bytes slot `slot` holds for `job`'s chunk:
/// take its store pages from the pool, have the kernel write the stream into
/// them ([`write_stream`]), and swap the chunk onto them
/// ([`free_pool::Ledger::finish_evict`]), which returns the chunk's runs to
/// the pool. `false` when a step fails, every store run taken back in the
/// pool.
fn store(l: &mut MemLedger, job: &Job, slot: usize, len: usize) -> bool
{
    let pages = store_pages(len);
    let mut runs = [FreeRun::default(); CHUNK_RUNS];
    let mut n: usize = 0;
    let mut taken: u64 = 0;
    // The slots the store runs take on the chunk's entry, first.
    let mut ok = ensure_slots(l, pages);
    while ok && taken < pages
    {
        // At most a chunk's pages.
        let want = u32::try_from(pages.saturating_sub(taken)).unwrap_or(0);
        let Ok(grant) = select(l, want, Fit::UpTo)
        else
        {
            ok = false;
            break;
        };
        let (cap_slot, got, phys_base) = grant.entries[0];
        let Some(r) = runs.get_mut(n)
        else
        {
            return_taken(l, cap_slot, got, phys_base);
            ok = false;
            break;
        };
        *r = FreeRun {
            cap_slot,
            page_count: u64::from(got),
            phys_base,
        };
        n = n.saturating_add(1);
        taken = taken.saturating_add(u64::from(got));
    }
    let runs = runs.get(..n).unwrap_or(&[]);
    if ok
        && write_stream(runs, slot, len)
        && l.finish_evict(
            job.rec,
            job.reg,
            job.page_base,
            job_id(slot),
            runs,
            quiescent,
        )
        .is_ok()
    {
        return true;
    }
    for run in runs
    {
        insert_run(l, *run);
    }
    false
}

/// Write the first `len` bytes of slot `slot`'s output buffer into the
/// store runs `runs`, in order, through the kernel (`SYS_MEMORY_WRITE`),
/// which writes whole pages: the buffer's bytes past `len` to the end of its
/// last page are zeroed first, so the store's last page holds nothing past the
/// stream. `false` when the runs do not hold exactly the stream's pages or a
/// write fails.
fn write_stream(runs: &[FreeRun], slot: usize, len: usize) -> bool
{
    // SAFETY: the slot is done, or is the synchronous slot, so its output
    // buffer is G's holder's.
    let out = unsafe { &mut *out_buf(slot) };
    let pages = store_pages(len);
    let bytes = usize::try_from(pages.saturating_mul(PAGE_SIZE)).unwrap_or(usize::MAX);
    let held = runs
        .iter()
        .fold(0u64, |n, r| n.saturating_add(r.page_count));
    let Some(stream) = out.get_mut(..bytes).filter(|_| held == pages)
    else
    {
        return false;
    };
    if let Some(tail) = stream.get_mut(len..)
    {
        tail.fill(0);
    }
    let mut at: usize = 0;
    for run in runs
    {
        let end = at.saturating_add(
            usize::try_from(run.page_count)
                .unwrap_or(0)
                .saturating_mul(PAGE_BYTES),
        );
        let Some(src) = stream.get(at..end)
        else
        {
            return false;
        };
        // SAFETY: each store run was just taken from the free pool, which
        // memmgr maps nowhere in its own address space.
        if unsafe { write_pages(run.cap_slot, 0, src) }.is_err()
        {
            return false;
        }
        at = end;
    }
    true
}

/// The chunk a restore or a remap makes resident: the one holding
/// `page_base` in the region `reg`, `region`, of `rec`, whose delegated
/// address space is `aspace`.
#[derive(Clone, Copy)]
pub(crate) struct ChunkAt<'a>
{
    pub(crate) rec: NodeIdx,
    pub(crate) reg: NodeIdx,
    pub(crate) region: &'a DemandRegion,
    pub(crate) page_base: u64,
    pub(crate) aspace: u64,
    /// For a fault, the node class of the thread that receives it, in whose
    /// node order a restore's runs are taken (`free_pool::NodeOrder::home`,
    /// `crate::home_order`); `None` for a node-blind selection.
    pub(crate) home: Option<u16>,
}

/// Make the chunk `at` names resident, for a fault on it or a make-resident
/// request: an evicting chunk's runs are mapped back and its job made stale; a
/// raw chunk's runs are mapped back, a write of them cancelled
/// ([`free_pool::Ledger::remap_raw`]); each under G whole. A compressed chunk,
/// writing or not, is restored from its store runs ([`restore`]), G held
/// only for its admission, selection and record, and for its completion. A
/// chunk in another state needs nothing here: one on disk or lost is routed
/// by the caller before ([`free_pool::fault_path`]), and no other restore
/// runs on the chunk while the caller holds its process's stripe. `clock`
/// counts the microseconds G is held.
///
/// # Errors
/// The [`FaultDecline`] and its detail word.
pub(crate) fn make_resident(
    held: &mut Held,
    at: &ChunkAt<'_>,
    space: &mut ChunkSpace,
    clock: &mut RestoreClock,
) -> Result<(), (FaultDecline, u64)>
{
    let l: &mut MemLedger = held;
    let entry = l.chunk_at(at.reg, at.page_base);
    match entry.state()
    {
        ChunkState::Evicting =>
        {
            let (runs, n) = chunk_runs(l, at.reg, at.page_base);
            let target = remap_target(l, at, 0);
            map_runs(l, &target, runs.get(..n).unwrap_or(&[]))?;
            let _ = l.cancel_evict(at.rec, at.reg, at.page_base);
            Ok(())
        }
        ChunkState::Raw => remap_raw(l, at),
        ChunkState::Writing if entry.is_raw() => remap_raw(l, at),
        ChunkState::Compressed | ChunkState::Writing =>
        {
            restore(held, at, Source::Store, space, clock)
        }
        // A chunk on disk or lost is the caller's to route first
        // (`free_pool::fault_path`): memmgr cannot read a swap slot. A
        // restoring one is another thread's, which the caller's stripe
        // excludes.
        ChunkState::Unbacked
        | ChunkState::Reserved
        | ChunkState::Resident
        | ChunkState::OnDisk
        | ChunkState::Lost
        | ChunkState::Restoring => Ok(()),
    }
}

/// Map the runs of the raw chunk `at` names, raw or writing, back into the
/// process and mark it resident on them, a write cancelled
/// ([`free_pool::Ledger::remap_raw`]). Its pages are charged already and its
/// frames its own, so nothing is drawn.
///
/// # Errors
/// The map's [`FaultDecline`] and its detail word; the chunk stays raw.
fn remap_raw(l: &mut MemLedger, at: &ChunkAt<'_>) -> Result<(), (FaultDecline, u64)>
{
    let (runs, n) = chunk_runs(l, at.reg, at.page_base);
    let target = remap_target(l, at, 0);
    map_runs(l, &target, runs.get(..n).unwrap_or(&[]))?;
    let _ = l.remap_raw(at.rec, at.reg, at.page_base);
    Ok(())
}

/// Where a restore reads a chunk's pages from ([`restore`]).
#[derive(Clone, Copy)]
pub(crate) enum Source
{
    /// The chunk's store runs: a compressed chunk, writing or not.
    Store,
    /// A compressed chunk's stream, a swap slot's bytes opened in the first
    /// this many bytes of the thread's chunk buffer.
    Stream(usize),
    /// A raw chunk's backed pages in page order, a swap slot's bytes opened
    /// in the first this many bytes of the thread's chunk buffer.
    Pages(usize),
}

/// Bytes at the start of a chunk buffer a stream opened there may take: a
/// stream is stored only when it takes fewer pages than the chunk, so the
/// buffer's last page stays free for the pages it decodes ([`decode_opened`]).
const STREAM_ROOM: usize = OUT_BYTES;

/// Return each of `runs`, mapped nowhere, to the free pool.
fn give_back(l: &mut MemLedger, runs: &[FrameDesc])
{
    for run in runs
    {
        insert_run(
            l,
            FreeRun {
                cap_slot: run.cap_slot,
                page_count: u64::from(run.page_count),
                phys_base: run.phys_base,
            },
        );
    }
}

/// A restore its first section began under G ([`begin_restore`]): the chunk
/// restoring on `runs`, recorded as its run list, which the section with G
/// released fills from the source and maps into the process.
struct Begun
{
    /// The chunk's process, region and base.
    rec: NodeIdx,
    reg: NodeIdx,
    page_base: u64,
    /// The base of the chunk.
    chunk_base: u64,
    /// The process's delegated address space.
    aspace: u64,
    /// The target of the runs' maps, whose pages are charged already.
    target: FaultTarget,
    /// The runs, `n` of them, and the map of each.
    runs: [FrameDesc; CHUNK_RUNS],
    jobs: [MapJob; CHUNK_RUNS],
    n: usize,
    /// The chunk's store runs, `stored` of them, in stream order: none for a
    /// chunk on disk.
    store: [FreeRun; CHUNK_RUNS],
    stored: usize,
    /// The restore draws from `promised` ([`draw_room`]).
    draws: bool,
}

impl Begun
{
    /// The runs.
    fn runs(&self) -> &[FrameDesc]
    {
        self.runs.get(..self.n).unwrap_or(&[])
    }
}

/// Restore the compressed, writing or on-disk chunk `at` names from
/// `source` (services/memmgr/docs/memory-pool.md § Eviction, States; § Disk
/// tier) in three sections, the chunk's process's stripe held throughout:
///
/// 1. Under G ([`begin_restore`]): its admission, its runs' selection, and
///    its record, restoring on them.
/// 2. With G released: the runs filled from the source through the thread's
///    chunk space `space` ([`fill`]), then mapped into the process; a map
///    the process's page-table pool cannot fund takes G for the funding alone
///    (`crate::place_jobs_released`).
/// 3. Under G ([`settle`]): the chunk resident on its runs, its source
///    freed, or the restore undone.
///
/// `clock` counts the microseconds of sections 1 and 3.
///
/// # Errors
/// [`begin_restore`]'s, and [`FaultDecline::MapFailed`] when the fill or a
/// map fails, the source is malformed (detail 0) or the floor refuses a
/// page-table donation the map needs, [`FaultDecline::BudgetLimit`] when a
/// max refuses it. The chunk then stays as it was.
pub(crate) fn restore(
    held: &mut Held,
    at: &ChunkAt<'_>,
    source: Source,
    space: &mut ChunkSpace,
    clock: &mut RestoreClock,
) -> Result<(), (FaultDecline, u64)>
{
    let begun = begin_restore(held, at)?;
    clock.pause();
    let jobs = begun.jobs.get(..begun.n).unwrap_or(&[]);
    let placed =
        crate::place_jobs_released(held, &begun.target, jobs, 0, || fill(&begun, source, space));
    clock.resume();
    settle(held, &begun, placed)
}

/// Section 1 of a restore ([`restore`]), under G: admitted when the free
/// frames (with no swap slot registered, the free pages outside `promised`)
/// cover the chunk's backed pages and, for a node outside the reserve, the
/// system reserve, once direct reclaim has made room when needed
/// ([`admit_restore`]), or, for a chunk of a committed region, which draws
/// from `promised`, or a lent one, when the draw finds its frames
/// ([`draw_room`]; services/memmgr/docs/memory-pool.md § Eviction, Lent
/// chunks); then runs covering exactly its backed pages are selected and the
/// chunk restores on them ([`free_pool::Ledger::begin_restore`]): they are
/// its run list, and its source stays on its entry, which no eviction, write,
/// capture or second restore takes while it is restoring. The chunk's pages
/// are charged already.
///
/// # Errors
/// [`FaultDecline::NoFreePage`] when the restore is not admitted or the pool
/// runs out, [`FaultDecline::CommitOverrun`] when a committed or lent chunk's
/// draw finds too few free pages, [`FaultDecline::NoArenaSlot`] when the
/// arena cannot grow for the runs' descriptors, and
/// [`FaultDecline::FrameRecord`] when the ledger refuses the runs. The chunk
/// then stays as it was.
fn begin_restore(l: &mut MemLedger, at: &ChunkAt<'_>) -> Result<Begun, (FaultDecline, u64)>
{
    let evicted = l.chunk_at(at.reg, at.page_base);
    let backed = evicted.backed();
    let pages = u64::from(backed.count_ones());
    // A lent chunk's restore is a committed draw: the committed draws' floor
    // leaves its pages out of the headroom it keeps.
    let draws = l.restore_draws(at.reg, evicted);
    let (admitted, short) = if draws
    {
        (
            draw_room(l, at.rec, pages, pages, None) >= pages,
            FaultDecline::CommitOverrun,
        )
    }
    else
    {
        (admit_restore(l, at.rec, pages), FaultDecline::NoFreePage)
    };
    if !admitted
    {
        return Err((short, 0));
    }
    // Read after the admission, whose direct reclaim changes the chunk
    // tables: the chunk itself stays as it was, since it is no victim.
    let entry = l.chunk_at(at.reg, at.page_base);
    let (chunk_base, _) = chunk_for(at.region, at.page_base);
    let mut runs = [FrameDesc::default(); CHUNK_RUNS];
    let n = select_restore_runs(l, backed, chunk_base, at.home, &mut runs)?;
    // The runs' descriptors on the chunk's entry.
    if !ensure_slots(l, u64::try_from(n).unwrap_or(u64::MAX))
    {
        give_back(l, runs.get(..n).unwrap_or(&[]));
        return Err((FaultDecline::NoArenaSlot, 0));
    }
    let mut store = [FreeRun::default(); CHUNK_RUNS];
    let stored = store_runs(l, entry, &mut store);
    if l.begin_restore(at.rec, at.reg, at.page_base, runs.get(..n).unwrap_or(&[]))
        .is_err()
    {
        give_back(l, runs.get(..n).unwrap_or(&[]));
        return Err((FaultDecline::FrameRecord, 0));
    }
    let target = remap_target(l, at, 0);
    Ok(Begun {
        rec: at.rec,
        reg: at.reg,
        page_base: at.page_base,
        chunk_base,
        aspace: at.aspace,
        target,
        jobs: runs.map(|run| MapJob::of(&run, 0, target.prot)),
        runs,
        n,
        store,
        stored,
        draws,
    })
}

/// Section 2's fill of a restore ([`restore`]), with G released: every byte
/// of every page of the runs of `begun` written from `source`, through the
/// thread's chunk space `space`. The runs and the store runs are the
/// restoring chunk's, which no other thread frees or writes meanwhile.
///
/// # Errors
/// [`FaultDecline::MapFailed`]: a write failed (its error's magnitude the
/// detail), the store runs cannot be mapped, or the source is malformed
/// (detail 0).
fn fill(begun: &Begun, source: Source, space: &mut ChunkSpace) -> Result<(), (FaultDecline, u64)>
{
    let runs = begun.runs();
    match source
    {
        Source::Store => fill_runs(begun.store.get(..begun.stored).unwrap_or(&[]), runs, space),
        Source::Stream(len) => decode_opened(len, runs, space.buf()),
        Source::Pages(len) =>
        {
            let pages = space
                .buf()
                .0
                .get(..len)
                .ok_or((FaultDecline::MapFailed, 0))?;
            write_runs(runs, pages)
        }
    }
}

/// Section 3 of a restore ([`restore`]), under G, after section 2 `placed`
/// the runs of `begun` or not: the chunk resident on them, its store runs
/// back in the pool or its slot freed
/// ([`free_pool::Ledger::complete_restore`]), or, on a failure, the restore
/// undone ([`free_pool::Ledger::undo_restore`]), the chunk as it was, each
/// run unmapped and back in the pool.
///
/// # Errors
/// Section 2's failure, and [`FaultDecline::FrameRecord`] when the chunk is
/// no longer restoring, which the stripe makes unreachable: the runs then
/// stay where the ledger holds them.
fn settle(
    held: &mut Held,
    begun: &Begun,
    placed: Result<(), Placed<(FaultDecline, u64)>>,
) -> Result<(), (FaultDecline, u64)>
{
    let l: &mut MemLedger = held;
    let (rec, reg, page_base) = (begun.rec, begun.reg, begun.page_base);
    let failed = match placed
    {
        Ok(()) =>
        {
            l.complete_restore(rec, reg, page_base)
                .map_err(|_| (FaultDecline::FrameRecord, 0))?;
            // A committed or lent chunk restored while a draw is short is not
            // taken again until the draw room opens, so two committed draws
            // do not trade it.
            if begun.draws
            {
                l.protect_restored(reg, begun.chunk_base);
            }
            return Ok(());
        }
        Err(Placed::Prepare(failed)) => failed,
        Err(Placed::Map(refusal)) => refusal.decline(),
    };
    l.undo_restore(rec, reg, page_base)
        .map_err(|_| (FaultDecline::FrameRecord, 0))?;
    // A run the failed map left mapped may still be: each goes back through
    // the unmap that keeps it on the record when it fails.
    for run in begun.runs()
    {
        release_unmapped_chunk(l, rec, begun.aspace, *run);
    }
    Err(failed)
}

/// Whether a restore of `pages` pages of an uncommitted chunk for `rec` is
/// admitted: the free frames while a swap service has registered slots, else
/// the free pages outside `promised`, cover them and, for a budget node
/// outside the reserve, the system reserve, but not the restore headroom that
/// growth leaves for restores (`free_pool::growth_floor`;
/// [`free_pool::Ledger::restore_fits`]). When they do not, memmgr reclaims
/// directly ([`reclaim`]), taking any victim ([`Need::Frames`]): each
/// eviction frees frames, and with no slot registered only uncommitted chunks
/// are evicted, each raising the free pages outside `promised` as well.
fn admit_restore(l: &mut MemLedger, rec: NodeIdx, pages: u64) -> bool
{
    let reserve = reserve_of(l, rec);
    reclaim(l, Need::Frames, None, |l| l.restore_fits(pages, reserve))
}

/// The pages, up to `want`, a committed draw for `rec` takes from the free
/// pool (a fault in a committed region, or a restore of a committed chunk,
/// each drawing from `promised`): as many as
/// [`free_pool::Ledger::draw_room`] gives above [`draw_floor`]. When that is
/// short of `least`, after the turn's deferred recheck, memmgr evicts victims
/// in its turn as a restore's direct reclaim does, for the draw
/// ([`Need::Draw`]: a committed chunk, or an uncommitted one, lent while the
/// headroom the committed draws leave is short of the reserve), for frames
/// alone for a reserve node, until the draw fits or
/// [`MAX_SYNC_VICTIMS`] have been tried (services/memmgr/docs/memory-pool.md
/// § Commit, Overcommit); `spare`, a region and the base of a chunk of it,
/// names the chunk a fault backs, which is never taken. With no swap slot
/// registered the draw always fits while a page is free. Returns the pages
/// the draw may take; 0 makes it a commit overrun, and memmgr then evicts for
/// frames in the background until the draw room opens ([`frames_short`]).
pub(crate) fn draw_room(
    l: &mut MemLedger,
    rec: NodeIdx,
    want: u64,
    least: u64,
    spare: Option<(NodeIdx, u64)>,
) -> u64
{
    let floor = draw_floor(l, rec);
    let need = if floor == 0 { Need::Frames } else { Need::Draw };
    if !reclaim(l, need, spare, |l| l.draw_room(floor) >= least)
    {
        // The draw is short: memmgr evicts for frames until the draw room
        // opens.
        l.note_short_draw(spare);
        return 0;
    }
    l.draw_room(floor).min(want)
}

/// The free pages a committed draw for `rec` leaves while a swap service has
/// registered swap slots ([`free_pool::Ledger::draw_room`]): the committed
/// draws' floor, the system reserve and the restore headroom of the chunks
/// not lent ([`free_pool::Ledger::draw_floor`]), for a budget node outside
/// the reserve; 0 for a reserve node.
pub(crate) fn draw_floor(l: &MemLedger, rec: NodeIdx) -> u64
{
    if l.budget(rec).is_some_and(|b| b.reserve())
    {
        0
    }
    else
    {
        l.draw_floor(pool_total_pages())
    }
}

/// The system reserve a charge to the budget node of `rec` leaves: 0 for a
/// reserve node.
fn reserve_of(l: &MemLedger, rec: NodeIdx) -> u64
{
    if l.budget(rec).is_some_and(|b| b.reserve())
    {
        0
    }
    else
    {
        reserve_pages(pool_total_pages())
    }
}

/// Whether `fits` holds, after the turn's deferred recheck and memmgr's
/// direct reclaim when it does not (services/memmgr/docs/memory-pool.md
/// § Eviction, Direct reclaim): the kept victims of greatest age evicted now,
/// one by one, each made for `need` ([`evict_now`]), each that may still be
/// evicted ([`still_victim`]) but the chunk at `spare`, which a committed
/// draw ([`draw_room`]) never takes, until `fits` holds or
/// [`MAX_SYNC_VICTIMS`] have been tried.
fn reclaim(
    l: &mut MemLedger,
    need: Need,
    spare: Option<(NodeIdx, u64)>,
    fits: impl Fn(&MemLedger) -> bool,
) -> bool
{
    if fits(l)
    {
        return true;
    }
    recheck_deferred(l);
    let mut tried: usize = 0;
    while !fits(l) && tried < MAX_SYNC_VICTIMS
    {
        let Some(v) = take_victim(l, spare)
        else
        {
            return false;
        };
        evict_now(l, &v, need);
        tried = tried.saturating_add(1);
    }
    fits(l)
}

/// Select runs covering exactly the pages the mask `backed` names of the chunk
/// at `chunk_base`, span by span, none over an unbacked page, into `runs`, each
/// with its address, in the node order from class `home` when given. Returns their
/// count.
///
/// # Errors
/// [`FaultDecline::NoFreePage`] when the pool runs out; every run taken goes
/// back to it.
fn select_restore_runs(
    l: &mut MemLedger,
    backed: u16,
    chunk_base: u64,
    home: Option<u16>,
    runs: &mut [FrameDesc; CHUNK_RUNS],
) -> Result<usize, (FaultDecline, u64)>
{
    let is_backed = |page: u32| backed.checked_shr(page).is_some_and(|b| b & 1 != 0);
    let mut n: usize = 0;
    let mut page: u32 = 0;
    while page < DEMAND_CHUNK_PAGES
    {
        if !is_backed(page)
        {
            page = page.saturating_add(1);
            continue;
        }
        let mut end = page;
        while end < DEMAND_CHUNK_PAGES && is_backed(end)
        {
            end = end.saturating_add(1);
        }
        while page < end
        {
            let grant = select_at(l, end.saturating_sub(page), Fit::UpTo, home);
            let (Ok(grant), Some(slot)) = (grant, runs.get_mut(n))
            else
            {
                give_back(l, runs.get(..n).unwrap_or(&[]));
                return Err((FaultDecline::NoFreePage, 0));
            };
            let (cap_slot, got, phys_base) = grant.entries[0];
            *slot = FrameDesc {
                cap_slot,
                page_count: got,
                phys_base,
                va: chunk_base.saturating_add(u64::from(page).saturating_mul(PAGE_SIZE)),
                region_id: NO_REGION_ID,
                charge: NODE_NULL,
                window: OWN_CAP,
            };
            n = n.saturating_add(1);
            page = page.saturating_add(got);
        }
    }
    Ok(n)
}

/// The store runs of the compressed or writing chunk `entry`, in stream order,
/// into `store`. Returns their count.
fn store_runs(l: &MemLedger, entry: ChunkEntry, store: &mut [FreeRun; CHUNK_RUNS]) -> usize
{
    let mut n: usize = 0;
    l.for_each_store_run(entry, |r| {
        if let Some(slot) = store.get_mut(n)
        {
            *slot = *r;
            n = n.saturating_add(1);
        }
    });
    n
}

/// Copy the stream of the compressed chunk `entry`, its store runs' pages
/// whole, into `dst`, through the thread's chunk window `window`, for its
/// write (`crate::disk`). Returns the bytes copied, or `None`, nothing
/// copied, when a map fails or they do not fit `dst`.
pub(crate) fn read_store(
    l: &MemLedger,
    entry: ChunkEntry,
    dst: &mut [u8],
    window: &mut Window<'_>,
) -> Option<usize>
{
    let mut store = [FreeRun::default(); CHUNK_RUNS];
    let n = store_runs(l, entry, &mut store);
    let pages = window.map_runs(store.get(..n).unwrap_or(&[]))?;
    let bytes = usize::try_from(pages.saturating_mul(PAGE_SIZE)).unwrap_or(usize::MAX);
    let copied = dst.get_mut(..bytes).map(|dst| {
        // SAFETY: `map_runs` mapped `pages` pages at the window, which
        // nothing writes while the stream is read, and `dst` is memmgr's own
        // buffer of that length.
        unsafe {
            core::ptr::copy_nonoverlapping(window.va() as *const u8, dst.as_mut_ptr(), bytes);
        }
        bytes
    });
    window.unmap(pages);
    copied
}

/// Copy the backed pages of the chunk holding `page_base` in region `reg` of
/// `rec`, whose runs hold them (a resident chunk, one being evicted, or a raw
/// one), in page order, into `dst`, for a raw chunk's write (`crate::disk`)
/// or a capture (`crate::capture`): its runs mapped at the thread's chunk
/// window `window`, each at its offset in the chunk. A resident chunk's pages
/// the process maps: the capture's caller holds its space
/// (`SYS_ASPACE_HOLD`), so no thread of it writes them, but a device may,
/// and the compression worker may be reading a chunk being evicted, so the
/// copy reads each page once through [`PeerMemory`], taking what stands.
/// Returns the bytes copied, or `None`, nothing copied, when the chunk has no
/// region, a map fails, or they do not fit `dst`.
pub(crate) fn read_raw(
    l: &MemLedger,
    rec: NodeIdx,
    reg: NodeIdx,
    page_base: u64,
    dst: &mut [u8],
    window: &mut Window<'_>,
) -> Option<usize>
{
    let (_, region) = l.region_for(rec, page_base).filter(|(r, _)| *r == reg)?;
    let (chunk_base, _) = chunk_for(&region, page_base);
    let backed = l.chunk_at(reg, page_base).backed();
    let (runs, n) = chunk_runs(l, reg, page_base);
    let mut mapped = true;
    for run in runs.get(..n).unwrap_or(&[])
    {
        let first = run.va.saturating_sub(chunk_base) / PAGE_SIZE;
        if window
            .map(
                run.cap_slot,
                run.cap_offset(),
                first,
                u64::from(run.page_count),
            )
            .is_err()
        {
            mapped = false;
            break;
        }
    }
    let base = window.va();
    let pages = backed.count_ones() as usize;
    let bytes = pages.saturating_mul(PAGE_BYTES);
    let copied = dst.get_mut(..bytes).filter(|_| mapped).and_then(|dst| {
        let (out, _) = dst.as_chunks_mut::<PAGE_BYTES>();
        let held =
            (0..DEMAND_CHUNK_PAGES).filter(|p| backed.checked_shr(*p).is_some_and(|b| b & 1 != 0));
        for (page, to) in held.zip(out.iter_mut())
        {
            let from = base.saturating_add(u64::from(page).saturating_mul(PAGE_SIZE));
            // SAFETY: each backed page of the chunk lies in one of its runs,
            // mapped above at its offset in the window until the unmap below.
            // A process or a device that maps the page may write it meanwhile;
            // no code of memmgr writes it, and every other read of it
            // (`compress`) loads atomically.
            let source = unsafe { PeerMemory::new(from as *const u8, PAGE_BYTES) };
            source.read(0, to).ok()?;
        }
        Some(bytes)
    });
    window.unmap(CHUNK_PAGES);
    copied
}

/// Decode the stream of the compressed chunk `entry`, writing or not, into
/// `dst`, a page of it for each of the chunk's backed pages, in page order,
/// for a capture (`crate::capture`): its store runs mapped at the thread's
/// chunk window `window` meanwhile, as [`fill_runs`] maps them. `false`,
/// `dst` then holding part of the pages, when the store runs cannot be
/// mapped, `dst` is no whole number of pages, or the stream does not give
/// each of its pages whole.
pub(crate) fn decode_store(
    l: &MemLedger,
    entry: ChunkEntry,
    dst: &mut [u8],
    window: &mut Window<'_>,
) -> bool
{
    let mut store = [FreeRun::default(); CHUNK_RUNS];
    let n = store_runs(l, entry, &mut store);
    let Some(pages) = window.map_runs(store.get(..n).unwrap_or(&[]))
    else
    {
        return false;
    };
    let bytes = usize::try_from(pages.saturating_mul(PAGE_SIZE)).unwrap_or(0);
    // SAFETY: `map_runs` mapped `pages` pages at the window, which nothing
    // writes while the stream is read, and the slice is not used past the
    // unmap below; the empty stream maps none, and a slice of no bytes reads
    // nothing.
    let stream = unsafe { core::slice::from_raw_parts(window.va() as *const u8, bytes) };
    let mut reader = Decoder::new(stream);
    let (whole, rest) = dst.as_chunks_mut::<PAGE_BYTES>();
    let decoded = rest.is_empty() && whole.iter_mut().all(|page| reader.next_page(page).is_ok());
    window.unmap(pages);
    decoded
}

/// Write every byte of every page of `runs`, in page order, from the stream
/// held by `store`, a compressed chunk's store runs in stream order: the
/// store runs mapped at the chunk window of the thread's chunk space `space`
/// while the pages are decoded into its chunk buffer ([`decode_pages`]), then
/// each run written whole from it ([`write_runs`]).
///
/// # Errors
/// As [`decode_pages`] and [`write_runs`], and [`FaultDecline::MapFailed`]
/// (detail 0) when the store runs cannot be mapped.
fn fill_runs(
    store: &[FreeRun],
    runs: &[FrameDesc],
    space: &mut ChunkSpace,
) -> Result<(), (FaultDecline, u64)>
{
    let (buf, mut window) = space.split();
    let Some(pages) = window.map_runs(store)
    else
    {
        return Err((FaultDecline::MapFailed, 0));
    };
    let bytes = usize::try_from(pages.saturating_mul(PAGE_SIZE)).unwrap_or(0);
    // SAFETY: `map_runs` mapped `pages` pages at the window, which nothing
    // writes while the stream is read: the store runs are a restoring
    // chunk's, which no other thread frees or writes. The slice is not used
    // past the unmap below; the empty stream maps none, and a slice of no
    // bytes reads nothing.
    let stream = unsafe { core::slice::from_raw_parts(window.va() as *const u8, bytes) };
    let decoded = decode_pages(&mut Decoder::new(stream), run_pages(runs), buf);
    window.unmap(pages);
    write_runs(runs, decoded?)
}

/// Write every byte of every page of `runs`, in page order, from the stream
/// a swap slot's bytes opened in the first `len` bytes of the chunk buffer
/// `buf`, at most [`STREAM_ROOM`]: each page decoded into the buffer's last
/// page, which the stream leaves free, and written from there into its run.
///
/// # Errors
/// [`FaultDecline::MapFailed`]: a write failed (its error's magnitude the
/// detail), or the stream is longer than [`STREAM_ROOM`] or does not give
/// each page whole (detail 0).
fn decode_opened(
    len: usize,
    runs: &[FrameDesc],
    buf: &mut ChunkBuf,
) -> Result<(), (FaultDecline, u64)>
{
    let (stream, rest) = buf
        .0
        .split_at_mut_checked(STREAM_ROOM)
        .ok_or((FaultDecline::MapFailed, 0))?;
    let stream = stream.get(..len).ok_or((FaultDecline::MapFailed, 0))?;
    let page = rest
        .as_chunks_mut::<PAGE_BYTES>()
        .0
        .first_mut()
        .ok_or((FaultDecline::MapFailed, 0))?;
    let mut reader = Decoder::new(stream);
    for run in runs
    {
        for offset in 0..u64::from(run.page_count)
        {
            reader
                .next_page(page)
                .map_err(|_| (FaultDecline::MapFailed, 0))?;
            // SAFETY: each run is one a restore took from the free pool
            // ([`select_restore_runs`]), which memmgr maps nowhere in its own
            // address space.
            unsafe { write_pages(run.cap_slot, offset, page) }
                .map_err(|e| (FaultDecline::MapFailed, e.unsigned_abs()))?;
        }
    }
    Ok(())
}

/// Pages of `runs`.
fn run_pages(runs: &[FrameDesc]) -> usize
{
    runs.iter()
        .fold(0usize, |n, r| n.saturating_add(r.page_count as usize))
}

/// Decode `pages` pages from `reader` into the first pages of `buf`, in
/// order, and return them.
///
/// # Errors
/// [`FaultDecline::MapFailed`] (detail 0): `pages` exceeds the buffer, or
/// the reader's source is malformed.
fn decode_pages<'b>(
    reader: &mut impl PageReader,
    pages: usize,
    buf: &'b mut ChunkBuf,
) -> Result<&'b [u8], (FaultDecline, u64)>
{
    let dst = buf
        .0
        .get_mut(..pages.saturating_mul(PAGE_BYTES))
        .ok_or((FaultDecline::MapFailed, 0))?;
    for page in dst.as_chunks_mut::<PAGE_BYTES>().0
    {
        reader
            .next_page(page)
            .map_err(|_| (FaultDecline::MapFailed, 0))?;
    }
    Ok(dst)
}

/// Write `src`, a chunk's backed pages in page order, into `runs`, each run
/// whole from its place in it, through the kernel (`SYS_MEMORY_WRITE`).
///
/// # Errors
/// [`FaultDecline::MapFailed`]: a write failed (its error's magnitude the
/// detail), or `src` holds fewer pages than `runs` (detail 0).
fn write_runs(runs: &[FrameDesc], src: &[u8]) -> Result<(), (FaultDecline, u64)>
{
    let mut at: usize = 0;
    for run in runs
    {
        let end = at.saturating_add((run.page_count as usize).saturating_mul(PAGE_BYTES));
        let pages = src.get(at..end).ok_or((FaultDecline::MapFailed, 0))?;
        // SAFETY: each run is one a restore took from the free pool
        // ([`select_restore_runs`]), which memmgr maps nowhere in its own
        // address space.
        unsafe { write_pages(run.cap_slot, 0, pages) }
            .map_err(|e| (FaultDecline::MapFailed, e.unsigned_abs()))?;
        at = end;
    }
    Ok(())
}
