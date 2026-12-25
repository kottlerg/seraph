// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/fat/src/main.rs

//! Seraph FAT filesystem driver.
//!
//! Implements read-write FAT16/FAT32 filesystem support. Serves the
//! cap-native namespace protocol (`NS_LOOKUP` / `NS_FORWARD` / `NS_STAT` /
//! `NS_READDIR`) for directory walks; per-node badged caps carry
//! `FS_SESSION`, `FS_OPEN`, the stateless file labels (`FS_READ`, `FS_WRITE`,
//! `FS_WRITE_MEMORY`, `FS_TRUNCATE`), and directory mutation (`FS_CREATE`,
//! `FS_REMOVE`, `FS_MKDIR`, `FS_RENAME`); per-open caps carry the open's
//! `FS_READ_MEMORY`, `FS_RELEASE_MEMORY`, and `FS_CLOSE`, and the stateless
//! file labels.
//! The unbadged service-level requests are vfsd's: `FS_MOUNT`, a
//! BPB-validation probe at mount time; `FS_UNMOUNT`, after which the
//! driver exits; and `FS_ADD_SESSION_ENDPOINT` and `FS_END_SESSION_ENDPOINT`,
//! which add and end the endpoint vfsd makes for one of its sessions
//! (module docs, Dispatch). All disk I/O is performed via the block device IPC endpoint
//! received at creation time; a block call that finds that capability
//! revoked ends the driver once the request in flight is answered
//! ([`cache::block_call`]).
//!
//! Every cap a request returns is minted on the endpoint the request came
//! in on (`Ep`), so a cap of a session's walk lives on that session's
//! endpoint and dies with it.
//! Per-node badges are minted by `NS_LOOKUP` and `NS_FORWARD` (badge = `(NodeId,
//! NamespaceRights)`); per-node ops look the node up in `NodeTable`. Session
//! badges are minted by `FS_SESSION` (badge = the session's id with
//! `namespace_protocol::SESSION` set): each names one session, whose records
//! live in pages charged to the node its client passed (`fs_session`,
//! `file::Opens`). Per-open badges are minted by `FS_OPEN`, which a session
//! cap must accompany (badge = `(open id, NamespaceRights)` with
//! `namespace_protocol::OPEN_INSTANCE` set): each names one open made in that
//! session, which holds that open's read-side memory caps and release SEND, and
//! resolves to its node for the stateless file ops. A session keeps one
//! liveness Notification for all its opens, and ends, with them, once its
//! client holds no copy of it (`fs_session::sessions::Sessions::sweep_sessions`), at the latest
//! when memmgr signals the end of a donation (module docs, Session end), or
//! when vfsd ends the per-session endpoint it was started on
//! (`FS_END_SESSION_ENDPOINT`). Write-side metadata patching uses the node's
//! cached `DirEntryLocation`.
//!
//! Dispatch: the service loop, on `main`'s thread, receives on the service
//! endpoint ([`service_loop`]). Each per-session endpoint vfsd adds joins one
//! of `MAX_ENDPOINT_SETS` wait sets of `ENDPOINTS_PER_SET` endpoints
//! (`fs_session::endpoints`), whose one receive thread, made with the set
//! at its first endpoint and kept for the driver's life, serves it
//! ([`set_loop`]). A thread serves a request, sends its reply and does the
//! work between turns ([`between_turns`]) under one driver lock
//! ([`Shared::lock`]), so one request is served at a time whichever endpoint
//! it came in on: the dispatching thread is whichever holds the lock. A
//! receive thread whose request found the block device gone wakes the
//! service loop, which ends the driver under the lock once that reply is
//! sent (`fs-driver-protocol.md` § Loss of the block device).
//!
//! fatfs makes no log call while it holds the driver lock: a log call can
//! wait on logd for `LOG_CALL_TIMEOUT_MS` (5 s) while logd is not receiving,
//! and every request would wait behind it. [`Shared::lock`] holds the thread's
//! log lines with the lock (`std::os::seraph::log::hold`), and [`Turn`]
//! releases the lock before it ends the hold, so a line logged under the lock,
//! by fatfs or by a crate it calls, is sent once the lock is free. A path that
//! ends the driver under the lock sends the held lines first
//! (`std::os::seraph::log::send_held`), since it serves no further request.
//!
//! Memory pressure: a pressure thread waits for a change of memmgr's level
//! (`std::os::seraph::wait_memory_pressure`). Each wake at which the level
//! reads `Low` or `Critical` begins or continues a shortage, whatever the
//! level the last wake read, since a wake can carry a return to `Normal` and
//! a new fall; the thread then marks a release pending and wakes the service
//! loop with an unbadged call on the service endpoint. The next dispatching
//! thread, after its turn's reply, gives memmgr back the pages the cache holds
//! idle but the few most recently used, which a miss evicts when memmgr
//! refuses a page ([`cache::PageCache::release_idle_pages`]), and goes on
//! serving; the cache grows again on demand, within what memmgr grants. The
//! service loop receives on the service endpoint, so a revocation of that
//! endpoint ends the driver at its next receive.
//!
//! Helper start: the eviction worker, the pressure thread, the donation-end
//! thread and the [`eviction::MAX_WATCHDOGS`] release watchdogs are each
//! spawned through `std::os::seraph::thread::BuilderExt::spawn_backed`,
//! whose spawn returns only once the new thread has touched
//! [`HELPER_STACK_TOUCH_BYTES`] of its demand-paged stack; `main` enters
//! the service loop, and so answers `FS_MOUNT`, after every spawn has
//! returned. A helper acts when memory is short, and the first touch of a
//! thread's stack takes pages from memmgr, so each takes its stack pages at
//! start, before the driver serves, and needs no new memory to start acting.
//! A helper whose spawn failed is not waited for.
//!
//! Session end: the donation-end thread (`fs_session::donation`) waits on a
//! Notification registered with memmgr (`memmgr_labels::REGISTER_DONATION_END`), which memmgr
//! signals when the handle state of a node fatfs holds a charged grant on
//! ends: the node's release, or its owner's death. The thread marks a sweep
//! pending and wakes the service loop as the pressure thread does; the next
//! dispatching thread, after its turn's reply, ends every session whose client holds no
//! copy of its liveness cap any more, with one `CAP_INFO_SOLE_REFERENCE`
//! inquiry per live session, and gives their pages back. Signals that come
//! while a sweep is pending coalesce into it. Sessions are swept too on a
//! schedule of `FS_SESSION` requests (`fs_session::sweep::SweepSchedule`),
//! and an `FS_CLOSE` that empties a session ends it when its liveness cap is
//! gone (`Sessions::close`).
//!
//! Cache coherence: writes go through write-through
//! ([`cache::PageCache::write_run`]) so any outstanding
//! `FS_READ_MEMORY` cap aliasing the same page observes new bytes
//! immediately. FAT-entry mutations invalidate the per-`FatState`
//! private `cached_fat_sector` to prevent stale FAT chain walks.
//! Crash window discussion lives in
//! `services/fs/fat/docs/crash-safety.md`.

mod alloc;
mod backend;
mod bpb;
mod cache;
mod charge;
mod dir;
mod eviction;
mod fat;
mod file;
mod held;

use core::num::NonZeroU64;
use std::os::seraph::thread::BuilderExt;
use std::os::seraph::{MemoryPressure, StartupInfo, startup_info};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use alloc::{FatError, allocate_cluster};
use backend::{FatfsBackend, NodeTable};
use bpb::{FatState, MAX_SECTOR_SIZE};
use cache::PageCache;
use charge::ChargedPages;
use dir::{
    DeviceSlotState, DirEntryLocation, NewEntryKind, RemovedEntry, directory_is_empty,
    find_in_directory, free_entry_data, insert_entry, remove_entry, update_entry_metadata,
    write_dot_entries,
};
use eviction::{EvictReq, EvictionState};
use fat::{chain_next, next_cluster, read_file_data};
use file::{Opens, OutstandingPage, ReadState};
use fs_session::charged::PageWindow;
use fs_session::donation::{spawn_donation_end_thread, take_sweep, wake_loop};
use fs_session::endpoints::{
    ENDPOINTS_PER_SET, Endpoints, MAX_ENDPOINT_SETS, Refusal as EndpointRefusal, set_of, tag_of,
};
use fs_session::request::{
    OpenRequest, Started, lock_with_held_room, record_open, request_session, start_session,
    sweep_sessions,
};
use fs_session::sweep::SweepSchedule;
use ipc::fs_labels::EndpointRequest;
use ipc::serve::{Reply, next_request};
use ipc::{IpcMessage, fs_labels, ns_labels};
use namespace_protocol::{
    GateError, NamespaceRights, NodeId, NodeKind, OpenRef, gate, gate_open, is_open_instance,
    pack as pack_badge,
};
use syscall_abi::{MSG_DATA_WORDS_MAX, PAGE_SIZE, RIGHTS_MEM_MAP};

/// [`PAGE_SIZE`] as a `usize`, for buffer and offset arithmetic.
#[expect(clippy::cast_possible_truncation, reason = "PAGE_SIZE is 4096")]
const PAGE_BYTES: usize = PAGE_SIZE as usize;

// ── Bootstrap ──────────────────────────────────────────────────────────────
//
// Bootstrap round and FS_MOUNT probe: see services/fs/docs/fs-driver-protocol.md
// § Bootstrap caps and § Label 10: FS_MOUNT.

struct FatCaps
{
    block_dev: u64,
    service: u64,
}

// ── Entry point ────────────────────────────────────────────────────────────

fn main() -> !
{
    std::os::seraph::log::register_name(b"fatfs");
    // A restart of logd reads its binary through this server under bounded
    // calls, so no log call of it may wait on a dead logd before a reply: its
    // log sender sends its lines (runtime/ruststd/README.md § Held log lines).
    std::os::seraph::log::send_from_thread();
    let info = startup_info();

    #[expect(
        clippy::cast_ptr_alignment,
        reason = "IPC buffer is registered by `std::os::seraph::_start` and page-aligned by the \
                  boot protocol; `info.ipc_buffer` carries the same VA as a `*mut u8` we \
                  reinterpret as `*mut u64`"
    )]
    let ipc_buf = info.ipc_buffer.cast::<u64>();

    // A core of a filesystem driver would be written through it, so the
    // crash service must write none: declare it on the core path before it serves
    // (`procmgr_labels::DECLARE_NO_CORE`). A refusal leaves its core to the
    // crash service's dump bound.
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let _ = unsafe {
        ipc::ipc_call(
            info.procmgr_endpoint,
            &ipc::IpcMessage::new(ipc::procmgr_labels::DECLARE_NO_CORE),
            ipc_buf,
        )
    };

    let Some(caps) = bootstrap_caps(info, ipc_buf)
    else
    {
        std::os::seraph::log!(error: "no bootstrap round");
        setup_failed();
    };

    // Every store that grows with what clients do is charged to a sub-node
    // outside the system reserve (`charge` module docs); without it fatfs
    // does not start.
    let Some(charge_node) = charge::make_charge_node(info.memmgr_endpoint, ipc_buf)
    else
    {
        std::os::seraph::log!(error: "the charge node was refused");
        setup_failed();
    };

    let cache = match PageCache::init(
        info.memmgr_endpoint,
        charge_node,
        info.self_aspace,
        info.self_cspace,
        ipc_buf,
    )
    {
        Ok(c) => c,
        Err(e) =>
        {
            std::os::seraph::log!(error: "page-cache init failed: {e:?}");
            setup_failed();
        }
    };

    std::os::seraph::log!("starting");

    // The windows the session pages and the table pages map into, each sized
    // to the machine's RAM.
    let ram_pages = cache::query_system_ram_pages(info.memmgr_endpoint, ipc_buf).unwrap_or(0);
    let window = || PageWindow::reserve(ram_pages, info.self_aspace);

    let nodes = NodeTable::new(ChargedPages::new(window(), charge_node));
    let opens = Arc::new(Mutex::new(Opens::new(
        window(),
        ChargedPages::new(window(), charge_node),
    )));

    let eviction = Arc::new(EvictionState::new());

    // Spawn the cache-pressure eviction worker. The worker owns
    // outbound `FS_RELEASE_MEMORY` issuance, which it hands to the
    // release watchdogs; main only enqueues. Spawn failure is
    // process-fatal — without the worker, cache pressure cannot
    // be relieved and reads degrade to permanent IO_ERROR once
    // every slot is held.
    {
        let ev = eviction.clone();
        let f = opens.clone();
        if std::thread::Builder::new()
            .name("fatfs-eviction-worker".into())
            .spawn_backed::<HELPER_STACK_TOUCH_BYTES, _, _>(move || {
                eviction::worker_loop(&ev, &f, cache)
            })
            .is_err()
        {
            std::os::seraph::log!(error: "eviction worker spawn failed");
            setup_failed();
        }
    }

    eviction::start_watchdogs();
    spawn_pressure_thread(caps.service);
    spawn_donation_end_thread::<HELPER_STACK_TOUCH_BYTES>("fatfs-donation-end", caps.service);

    // The per-session endpoints' table, and the wake a receive thread sends
    // the service loop when its request found the block device gone (module
    // docs, Dispatch).
    let Some(endpoints) = Endpoints::new()
    else
    {
        std::os::seraph::log!(error: "the endpoint table was refused");
        setup_failed();
    };
    let Ok(wake) = syscall::cap_derive(caps.service, syscall::RIGHTS_EP_SEND)
    else
    {
        std::os::seraph::log!(error: "the wake cap was refused");
        setup_failed();
    };
    let shared = share(Shared {
        caps,
        dispatch: Mutex::new(Dispatch::new(nodes, endpoints)),
        opens,
        cache,
        eviction,
        wake,
    });

    // Every helper's spawn has returned with its stack held (module docs,
    // Helper start), so the driver serves from here.
    service_loop(shared, ipc_buf);
}

/// End the driver for a setup failure the caller has logged, with
/// `EXIT_SETUP_FAILED` (docs/supervision.md § Setup Failure): through
/// `std::process::exit`, since the log sender still holds the line, which an
/// exit by system call would lose.
fn setup_failed() -> !
{
    std::process::exit(ipc::setup_failure::EXIT_SETUP_FAILED.cast_signed())
}

// ── Helper start ───────────────────────────────────────────────────────────

/// Bytes of stack each helper thread touches at its spawn, below the frame
/// of its loop (module docs, Helper start): more than its waits, its wake
/// call, a release's hand-off to a watchdog, a watchdog's call and a log line
/// go down. Each helper's stack is demand-paged, and this lies within the
/// stack's first demand chunk, which the thread's first instruction backs
/// (`std::os::seraph::thread::MAX_STACK_TOUCH_BYTES`).
const HELPER_STACK_TOUCH_BYTES: usize = 32 * 1024;

// ── Memory pressure ────────────────────────────────────────────────────────

/// Set by the pressure thread when memmgr's level turns `Low` or
/// `Critical`; a dispatching thread takes it after its turn's reply
/// ([`release_under_pressure`]).
static RELEASE_PENDING: AtomicBool = AtomicBool::new(false);

/// Start the pressure thread (module docs, Memory pressure) on an unbadged
/// SEND derived from `service`. Logged and skipped when the process is not
/// registered for pressure or the cap or the thread cannot be had: the cache
/// is then kept whatever the level, since the level is advisory.
fn spawn_pressure_thread(service: u64)
{
    if std::os::seraph::memory_pressure_notification().is_none()
    {
        std::os::seraph::log!(
            warn: "not registered for memory pressure"
        );
        return;
    }
    let Ok(wake) = syscall::cap_derive(service, syscall::RIGHTS_EP_SEND)
    else
    {
        std::os::seraph::log!(warn: "memory pressure: no wake cap");
        return;
    };
    if std::thread::Builder::new()
        .name("fatfs-pressure".into())
        .spawn_backed::<HELPER_STACK_TOUCH_BYTES, _, _>(move || pressure_thread(wake))
        .is_err()
    {
        std::os::seraph::log!(
            warn: "pressure thread spawn failed"
        );
        let _ = syscall::cap_delete(wake);
    }
}

/// Wait for memmgr's level to change; at `Low` or `Critical`, mark a release
/// pending and wake the service loop ([`wake_loop`]). A wake at the level
/// the last one read is acted on too, since the changes it carries can have
/// passed through `Normal`, the cache growing again meanwhile. Ends when the
/// wait fails, or when the wake fails, as it does once vfsd has revoked the
/// service endpoint: the service loop's receive then fails too and ends the
/// driver.
fn pressure_thread(wake: u64)
{
    loop
    {
        match std::os::seraph::wait_memory_pressure(None)
        {
            Ok(MemoryPressure::Low | MemoryPressure::Critical) =>
            {}
            // `Normal`: no shortage to act on.
            Ok(_) => continue,
            Err(e) =>
            {
                std::os::seraph::log!(
                    warn: "memory-pressure wait failed, {e}"
                );
                break;
            }
        }
        RELEASE_PENDING.store(true, Ordering::Release);
        if !wake_loop(wake)
        {
            break;
        }
    }
    let _ = syscall::cap_delete(wake);
}

/// Read memmgr's level again, since it can have recovered since the
/// pressure thread's wake, and at `Low` or `Critical` give memmgr back the
/// cache's idle pages. Run by a dispatching thread between turns
/// ([`PageCache::release_idle_pages`]).
fn release_under_pressure(cache: &PageCache, ipc_buf: *mut u64)
{
    let Some(level @ (MemoryPressure::Low | MemoryPressure::Critical)) =
        std::os::seraph::memory_pressure()
    else
    {
        return;
    };
    let released = cache.release_idle_pages(ipc_buf);
    std::os::seraph::log!("memory pressure {level:?}: {released} cache pages given back");
}

// ── Session end ────────────────────────────────────────────────────────────

/// Issue a single bootstrap round against the creator endpoint and assemble
/// [`FatCaps`].
fn bootstrap_caps(info: &StartupInfo, ipc_buf: *mut u64) -> Option<FatCaps>
{
    if info.creator_endpoint == 0
    {
        return None;
    }
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let round = unsafe { ipc::bootstrap::request_round(info.creator_endpoint, ipc_buf) }.ok()?;
    if round.cap_count < 2 || !round.done
    {
        return None;
    }
    Some(FatCaps {
        block_dev: round.caps[0],
        service: round.caps[1],
    })
}

/// Validate the BPB by reading sector 0 through the block cap. Updates
/// `state` in place; returns the IPC reply label to use.
///
/// The device's logical block size and the partition's length come first,
/// from `BLK_GET_GEOMETRY`: the cache addresses one device block per sector,
/// so the BPB's `BytsPerSec` must equal the block size, and the volume may
/// declare no more sectors than the partition holds
/// ([`fat_parse::parse_bpb_geometry`]), and the cache reads no sector past
/// the partition's end ([`PageCache::set_geometry`]). The cache's device
/// buffers are then registered with the block device
/// ([`PageCache::register_regions`]), since every block read goes through
/// them; a refused registration fails the mount with `LIMIT` when the
/// device's region bound refused it, else `IO_ERROR`.
///
/// On a successful FAT32 parse, also loads the `FSInfo` sector (advisory
/// next-free / free-count hints) so the cluster allocator can seed its
/// scan; FAT16 and FAT32 without `FSInfo` leave the hints at the
/// `u32::MAX` sentinel and the allocator scans from cluster 2.
fn validate_bpb(caps: &FatCaps, state: &mut FatState, cache: &PageCache, ipc_buf: *mut u64) -> u64
{
    let Some((block_size, partition_sectors)) = query_geometry(caps.block_dev, ipc_buf)
    else
    {
        return ipc::fs_errors::IO_ERROR;
    };
    cache.set_geometry(block_size, partition_sectors);
    if let Err(code) = PageCache::register_regions(caps.block_dev, ipc_buf)
    {
        return code;
    }
    let mut sector_buf = [0u8; MAX_SECTOR_SIZE];
    if !cache.read_sector(0, &mut sector_buf, ipc_buf)
    {
        return ipc::fs_errors::IO_ERROR;
    }
    // The BPB lies in the sector's first 512 bytes, whatever its size.
    if !bpb::parse_bpb(&sector_buf, block_size, partition_sectors, state)
    {
        return ipc::fs_errors::NOT_FOUND;
    }
    alloc::load_fsinfo(state, cache, ipc_buf);
    ipc::fs_errors::SUCCESS
}

/// The block device's logical block size and the partition's length in
/// those blocks, from `BLK_GET_GEOMETRY` on the partition cap, or `None`
/// when the driver refuses or reports a size that is no FAT sector size
/// ([`fat_parse::is_sector_size`]).
fn query_geometry(block_dev: u64, ipc_buf: *mut u64) -> Option<(u32, u64)>
{
    let msg = IpcMessage::builder(ipc::blk_labels::BLK_GET_GEOMETRY)
        .word(0, u64::from(ipc::BLK_LABELS_VERSION))
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let reply = unsafe { cache::block_call(block_dev, &msg, ipc_buf) }?;
    drop_caps(reply.caps());
    if reply.label != ipc::blk_errors::SUCCESS
    {
        std::os::seraph::log!(warn: "BLK_GET_GEOMETRY refused, label={:#x}", reply.label);
        return None;
    }
    let size = u32::try_from(reply.word(0)).ok()?;
    if !fat_parse::is_sector_size(size as usize)
    {
        std::os::seraph::log!(
            warn: "unsupported device block size {}",
            byte_size::ByteSize(u64::from(size))
        );
        return None;
    }
    Some((size, reply.word(1)))
}

// ── Service loop ───────────────────────────────────────────────────────────

/// The endpoint a request came in on: the driver's service endpoint, or a
/// per-session endpoint vfsd added (services/fs/docs/fs-driver-protocol.md
/// § Per-session endpoints).
#[derive(Clone, Copy)]
struct Ep
{
    /// A cap with `RECEIVE` on the endpoint: what its thread receives on,
    /// and the proof `SYS_ENDPOINT_BADGE` takes of a cap a request carries.
    receive: u64,
    /// An unbadged cap with `SEND`, `GRANT` and `IDENTIFY` on the endpoint
    /// (the service endpoint's own cap, or the SEND vfsd added), which every
    /// cap the driver mints for a request on it derives from.
    mint: u64,
    /// The tag of the filesystem sessions started on it: zero for the
    /// service endpoint (`fs_session::endpoints::tag_of`).
    tag: u64,
}

impl Ep
{
    /// The driver's service endpoint, whose one cap carries every right.
    const fn service(caps: &FatCaps) -> Self
    {
        Self {
            receive: caps.service,
            mint: caps.service,
            tag: 0,
        }
    }
}

/// The caps of a per-session endpoint vfsd added: its receive side and an
/// unbadged `SEND` on it.
struct SessionEndpoint
{
    receive: u64,
    send: u64,
}

/// What a request's dispatch writes, held by one thread at a time
/// ([`Shared::lock`]).
struct Dispatch
{
    state: FatState,
    nodes: NodeTable,
    /// When `FS_SESSION` sweeps the sessions.
    sweeps: SweepSchedule,
    /// The per-session endpoints.
    endpoints: Endpoints<SessionEndpoint>,
    /// The wait set of each set of per-session endpoints, 0 until its first
    /// endpoint is added; each is served by one receive thread
    /// ([`set_loop`]).
    sets: [u64; MAX_ENDPOINT_SETS],
}

impl Dispatch
{
    /// The pre-mount state, with `nodes` and `endpoints`, built on the heap.
    #[inline(never)]
    #[expect(
        clippy::large_stack_frames,
        reason = "the `FatState` it moves into its box, about 4.2 KiB (`FatState::new`), once, on \
                  the main thread's stack before it serves"
    )]
    fn new(nodes: NodeTable, endpoints: Endpoints<SessionEndpoint>) -> Box<Self>
    {
        Box::new(Self {
            state: FatState::new(),
            nodes,
            sweeps: SweepSchedule::new(),
            endpoints,
            sets: [0; MAX_ENDPOINT_SETS],
        })
    }
}

/// Keep `shared` for the driver's life.
fn share(shared: Shared) -> &'static Shared
{
    Box::leak(Box::new(shared))
}

/// What every dispatching thread shares, for the driver's life.
struct Shared
{
    caps: FatCaps,
    /// Taken by a dispatching thread for the whole of a request's turn (module
    /// docs, Dispatch).
    dispatch: Mutex<Box<Dispatch>>,
    /// Shared with the eviction worker.
    opens: Arc<Mutex<Opens>>,
    cache: &'static PageCache,
    eviction: Arc<EvictionState>,
    /// An unbadged `SEND` on the service endpoint, with which a receive
    /// thread whose request found the block device gone wakes the service loop
    /// to end the driver ([`set_loop`]).
    wake: u64,
}

impl Shared
{
    /// Take the driver lock, with a hold of the thread's log lines that ends
    /// once the lock is released (module docs, Dispatch).
    fn lock(&self) -> Turn<'_>
    {
        let lines = std::os::seraph::log::hold();
        Turn {
            dispatch: self.dispatch.lock().unwrap_or_else(PoisonError::into_inner),
            _lines: lines,
        }
    }
}

/// The driver lock, held by the dispatching thread, and the hold of its log
/// lines (module docs, Dispatch).
struct Turn<'a>
{
    /// Declared first, so dropped first: the lock is released before the
    /// held lines are sent.
    dispatch: MutexGuard<'a, Box<Dispatch>>,
    /// The thread's log lines, held while the lock is.
    _lines: std::os::seraph::log::LogHold,
}

impl core::ops::Deref for Turn<'_>
{
    type Target = Dispatch;

    fn deref(&self) -> &Dispatch
    {
        &self.dispatch
    }
}

impl core::ops::DerefMut for Turn<'_>
{
    fn deref_mut(&mut self) -> &mut Dispatch
    {
        &mut self.dispatch
    }
}

/// The service loop: serve the service endpoint, one request a turn, each
/// turn under the driver lock.
///
/// The work between turns runs under the lock too, after the last turn's
/// reply ([`between_turns`]); the block device's loss ends the driver there,
/// once that reply is sent, and since the lock is held, no receive thread is
/// in a turn. A request held `held::SLOW_REQUEST` or longer, from its
/// receipt to the end of its turn, is logged ([`held::HeldRequest`]).
fn service_loop(sh: &'static Shared, ipc_buf: *mut u64) -> !
{
    let ep = Ep::service(&sh.caps);
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_pool::log_recv_failure);
    let mut reply = Reply::new();
    // What the loop undoes when the reply a handler left is not delivered,
    // until that reply is sent.
    let mut pending: Option<Undo> = None;
    loop
    {
        {
            let mut d = sh.lock();
            // The last request found the block device gone, a capability
            // revoked, and has been answered: the device is gone for good, so
            // the driver ends (fs-driver-protocol.md § Loss of the block
            // device).
            if cache::device_gone()
            {
                // The last turn's reply goes out before the exit, alone: a
                // receive could bind a call the exit would fail. A call an
                // earlier flush bound is answered as a failed block access
                // (`Reply::send_last`).
                // SAFETY: ipc_buf is the registered IPC buffer page.
                unsafe { reply.send_last(device_gone_refusal, ipc_buf) };
                // The exit ends the hold with the process: the lines it holds
                // are sent first.
                std::os::seraph::log::send_held();
                std::process::exit(fs_labels::EXIT_DEVICE_GONE.cast_signed());
            }
            between_turns(sh, &mut d, ep, &mut reply, &mut pending, ipc_buf);
        }
        // SAFETY: ipc_buf is the registered IPC buffer page.
        let received = unsafe { next_request(ep.receive, &mut reply, ipc_buf) };
        let mut d = sh.lock();
        settle_pending(&mut pending, &reply, &sh.opens, sh.cache);
        let msg = match received
        {
            Ok(msg) => msg,
            Err(e) =>
            {
                // The guard sleeps, and at a wedge ends the driver after its
                // line: with the lock free, so the receive threads serve
                // meanwhile and the line is not held.
                drop(d);
                guard.on_failure(e);
                continue;
            }
        };
        guard.on_success();
        serve(&msg, ep, &mut d, sh, ipc_buf, &mut reply, &mut pending);
    }
}

/// The work a dispatching thread does after its turn's reply, under the
/// driver lock: the eviction a full cache asked for, a session sweep the
/// donation-end thread marked (module docs, Session end), and a release the
/// pressure thread marked (module docs, Memory pressure). Each sends the
/// thread's reply first, through `ep`, and settles its undo.
fn between_turns(
    sh: &Shared,
    d: &mut Dispatch,
    ep: Ep,
    reply: &mut Reply,
    pending: &mut Option<Undo>,
    ipc_buf: *mut u64,
)
{
    let cache = sh.cache;
    // The last request may have met a full cache on a path that does not
    // hold the opens' lock (relieve_pressure).
    if cache.take_pressure()
    {
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        unsafe { reply.flush(ep.receive, ipc_buf) };
        settle_pending(pending, reply, &sh.opens, cache);
        let req = sh
            .opens
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pick_eviction_candidate();
        if let Some((open, page)) = req
        {
            sh.eviction
                .enqueue(EvictReq::new(open, &OutstandingPage::from_held(page)));
        }
    }
    if take_sweep()
    {
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        unsafe { reply.flush(ep.receive, ipc_buf) };
        settle_pending(pending, reply, &sh.opens, cache);
        sweep_sessions(&sh.opens, &mut d.sweeps, cache);
    }
    if RELEASE_PENDING.swap(false, Ordering::AcqRel)
    {
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        unsafe { reply.flush(ep.receive, ipc_buf) };
        settle_pending(pending, reply, &sh.opens, cache);
        release_under_pressure(cache, ipc_buf);
    }
}

/// A receive thread of the per-session endpoints in the wait set `set`: wait
/// for one to be called, then, under the driver lock, find it, take its call
/// with a receive that does not block, serve it, answer it, and do the work
/// between turns ([`between_turns`]). An endpoint ended since the set
/// reported it is not served, and neither is one whose caller left before the
/// receive. A request that found the block device gone wakes the service
/// loop, which ends the driver (module docs, Dispatch), and the thread ends.
/// The set is never deleted while the driver runs, so its wait fails only
/// when the thread is interrupted, which is waited out, or for good, which
/// ends the driver (docs/ipc-design.md § Receive-Failure Policy): one thread's
/// end alone would leave the set's endpoints unserved.
fn set_loop(sh: &'static Shared, set: u64) -> !
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    if ipc_buf.is_null()
    {
        std::os::seraph::log!(error: "endpoint thread has no registered IPC buffer");
        setup_failed();
    }
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_pool::log_recv_failure);
    let mut reply = Reply::in_wait_set();
    let mut pending: Option<Undo> = None;
    loop
    {
        let token = match syscall::wait_set_wait(set)
        {
            Ok(token) => token,
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        guard.on_success();
        let mut d = sh.lock();
        let found = u16::try_from(token).ok().and_then(|slot| {
            d.endpoints.get(slot).map(|(_, held)| Ep {
                receive: held.receive,
                mint: held.send,
                tag: tag_of(slot),
            })
        });
        let Some(ep) = found
        else
        {
            continue;
        };
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        let Ok(msg) = (unsafe { ipc::ipc_try_recv(ep.receive, ipc_buf) })
        else
        {
            continue;
        };
        serve(&msg, ep, &mut d, sh, ipc_buf, &mut reply, &mut pending);
        // The slot sends alone, so the endpoint is not read.
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        unsafe { reply.flush(ep.receive, ipc_buf) };
        settle_pending(&mut pending, &reply, &sh.opens, sh.cache);
        if cache::device_gone()
        {
            // The service loop exits once it takes the lock: the lines this
            // thread holds, the device's loss among them, are sent first.
            std::os::seraph::log::send_held();
            drop(d);
            let _ = wake_loop(sh.wake);
            syscall::thread_exit();
        }
        between_turns(sh, &mut d, ep, &mut reply, &mut pending, ipc_buf);
    }
}

/// Serve one request that came in on `ep`, under the driver lock `d`.
///
/// Four request shapes share each endpoint:
/// - Unbadged (badge == 0), on the service endpoint alone: vfsd's
///   `FS_MOUNT`, its BPB-validation probe; `FS_UNMOUNT`
///   ([`handle_unmount`]); and the per-session endpoint requests
///   ([`handle_session_endpoint`]).
/// - `NS_LOOKUP` / `NS_FORWARD` / `NS_STAT` / `NS_READDIR` — namespace
///   dispatch via the protocol crate, minting on `ep`.
/// - Per-node `FS_*` requests — badge packs `(NodeId, NamespaceRights)`
///   and the node is resolved through `NodeTable`: `FS_SESSION`, `FS_OPEN`, the stateless
///   file ops (`FS_READ`, `FS_WRITE`, `FS_WRITE_MEMORY`, `FS_TRUNCATE`), and
///   directory mutation (`FS_CREATE`, `FS_REMOVE`, `FS_MKDIR`,
///   `FS_RENAME`).
/// - Per-open `FS_*` requests — badge packs `(open id, NamespaceRights)`
///   with `OPEN_INSTANCE` set and the open is resolved through [`Opens`]:
///   the open's own `FS_READ_MEMORY`, `FS_RELEASE_MEMORY`, and `FS_CLOSE`, and
///   the stateless file ops on the open's node. A session cap, whose badge
///   sets `SESSION` alone, carries no request of its own: the gate refuses
///   it, and `FS_OPEN` reads it from the cap it carries.
///
/// The opens are shared with the eviction worker via a `Mutex`. A turn takes
/// that lock to resolve an open cap; `FS_SESSION` and `FS_OPEN` take it only
/// around a sweep and their records' update, and release it for each memmgr
/// call that takes a session a page; `FS_READ_MEMORY` releases it the same
/// way before it holds it for the whole dispatch, as `FS_RELEASE_MEMORY` and
/// `FS_CLOSE` do. A session page given back is returned to memmgr under the
/// lock. Lock contention with the worker is only material during
/// cache-pressure releases.
#[expect(
    clippy::too_many_lines,
    reason = "one dispatch over every label the driver serves, each arm a call into its handler; \
              splitting it would scatter the dispatch table across functions"
)]
fn serve(
    msg: &IpcMessage,
    ep: Ep,
    d: &mut Dispatch,
    sh: &'static Shared,
    ipc_buf: *mut u64,
    reply: &mut Reply,
    pending: &mut Option<Undo>,
)
{
    let Dispatch {
        state,
        nodes,
        sweeps,
        endpoints,
        sets,
    } = d;
    let opens = &sh.opens;
    let cache = sh.cache;
    let eviction = &*sh.eviction;
    let opcode = msg.label & 0xFFFF;
    // Logs the request when the turn ends, if it was held too long: ahead of
    // the reply when the handler left it for the next receive (`held`
    // module).
    let held = held::HeldRequest::start(opcode);

    // Unbadged service-level requests, which only vfsd sends, and only on
    // the service endpoint: FS_MOUNT, FS_UNMOUNT, and the per-session
    // endpoint requests. On a per-session endpoint an unbadged request is
    // none of them: vfsd mints every cap it sends there, and the driver's own
    // SEND on it carries none.
    if msg.badge == 0 && ep.tag != 0
    {
        reply_dropping_caps(msg, opcode, ipc::fs_errors::UNKNOWN_OPCODE, reply);
        return;
    }
    if msg.badge == 0 && opcode == fs_labels::FS_UNMOUNT
    {
        drop_caps(msg.caps());
        let unmounted = handle_unmount(msg, state, opens, cache, ipc_buf, reply);
        if unmounted
        {
            // The turn ends with the process, which runs no destructor:
            // the held-request check runs first, and the lines the thread
            // holds are sent before the exit.
            drop(held);
            std::os::seraph::log::send_held();
            std::process::exit(fs_labels::EXIT_UNMOUNTED.cast_signed());
        }
        return;
    }
    if msg.badge == 0 && fs_labels::ENDPOINT_LABELS.contains(&opcode)
    {
        handle_session_endpoint(msg, endpoints, sets, sh, reply);
        return;
    }
    if msg.badge == 0
    {
        // FS_MOUNT carries no caps, so none a request carried is kept.
        let code = if opcode == fs_labels::FS_MOUNT
        {
            if msg.word(0) != u64::from(ipc::FS_LABELS_VERSION)
            {
                ipc::fs_errors::LABEL_VERSION_MISMATCH
            }
            else if state.fat_size == 0
            {
                validate_bpb(&sh.caps, state, cache, ipc_buf)
            }
            else
            {
                ipc::fs_errors::SUCCESS
            }
        }
        else
        {
            ipc::fs_errors::UNKNOWN_OPCODE
        };
        reply_dropping_caps(msg, opcode, code, reply);
        return;
    }

    // NS_* requests dispatch through the protocol crate, which owns
    // both the wire-code namespace (NsError) and the rights checks
    // for those opcodes.
    if matches!(
        opcode,
        ns_labels::NS_LOOKUP | ns_labels::NS_FORWARD | ns_labels::NS_STAT | ns_labels::NS_READDIR
    )
    {
        // No NS_* request carries a cap; any it does carry is deleted
        // so a caller cannot fill fatfs's CSpace with them.
        drop_caps(msg.caps());
        let mut backend = FatfsBackend::new(state, cache, ipc_buf, nodes);
        namespace_protocol::dispatch_request(&mut backend, msg, ep.mint, reply);
        return;
    }

    // A label fatfs does not serve is answered so whatever the cap's kind and
    // rights: the rights table below also lists other servers' labels.
    if fat_parse::labels::label_name(opcode).is_none()
    {
        reply_dropping_caps(msg, opcode, ipc::fs_errors::UNKNOWN_OPCODE, reply);
        return;
    }

    // FS_* requests: gate on the rights table, replying with
    // fs_errors codes. `parent_rights` is the caller's
    // per-operation rights ceiling — the cap returned by
    // FS_CREATE/FS_MKDIR must not exceed it, or a caller holding
    // a `MUTATE_DIR`-only parent would silently gain `READ` /
    // `WRITE` / `EXEC` on every child they create. An open cap
    // resolves to its open and the open's node; `open_id` is `None`
    // for a node cap. A label sent on the wrong kind of cap is refused
    // before its rights are checked (fs-driver-protocol.md § Label 18).
    let kind = if is_open_instance(msg.badge)
    {
        CapKind::Open
    }
    else
    {
        CapKind::Node
    };
    if !label_accepts(opcode, kind)
    {
        reply_dropping_caps(msg, opcode, ipc::fs_errors::INVALID_BADGE, reply);
        return;
    }
    let gated = if kind == CapKind::Open
    {
        gate_open(msg.label, msg.badge).map(|(open, rights)| (None, rights, Some(open)))
    }
    else
    {
        gate(msg.label, msg.badge).map(|(node, rights)| (Some(node), rights, None))
    };
    let (node_id, parent_rights, open_ref) = match gated
    {
        Ok((node, rights, open)) =>
        {
            let node = node.or_else(|| {
                let opens_g = opens.lock().unwrap_or_else(PoisonError::into_inner);
                open.and_then(|open| opens_g.node(open))
            });
            let Some(node) = node
            else
            {
                reply_dropping_caps(msg, opcode, ipc::fs_errors::INVALID_BADGE, reply);
                return;
            };
            (node, rights, open)
        }
        Err(err) =>
        {
            let code = match err
            {
                GateError::UnknownLabel => ipc::fs_errors::UNKNOWN_OPCODE,
                GateError::PermissionDenied => ipc::fs_errors::PERMISSION_DENIED,
                GateError::WrongKind => ipc::fs_errors::INVALID_BADGE,
            };
            reply_dropping_caps(msg, opcode, code, reply);
            return;
        }
    };

    // Only FS_SESSION (a charge-only handle), FS_OPEN and FS_CREATE with
    // CREATE_OPEN (a session cap and a release SEND) and FS_WRITE_MEMORY
    // (the source page) take caps; their handlers keep, return, or delete
    // each one. Every other request's caps are deleted here, so no cap a
    // request carries stays in fatfs's CSpace.
    let takes_caps = matches!(
        opcode,
        fs_labels::FS_SESSION | fs_labels::FS_OPEN | fs_labels::FS_WRITE_MEMORY
    ) || (opcode == fs_labels::FS_CREATE
        && msg.label & fs_labels::CREATE_OPEN != 0);
    if !takes_caps
    {
        drop_caps(msg.caps());
    }

    if opcode == fs_labels::FS_READ
    {
        handle_read(node_id, msg, state, nodes, cache, ipc_buf, reply);
        return;
    }

    // Mutation handlers do not need the OpenFile table lock; they
    // operate on the NodeTable + cluster allocator + dir mutation
    // + cache write-through.
    match opcode
    {
        fs_labels::FS_SESSION =>
        {
            // Takes the opens' lock itself, only around a sweep and the
            // session's start: its page request, CSpace top-up, and
            // liveness object's retype call memmgr.
            *pending =
                handle_session_node_cap(node_id, msg, nodes, opens, sweeps, ep, cache, reply);
            return;
        }
        fs_labels::FS_OPEN =>
        {
            // Takes the opens' lock itself, only around the records'
            // update: its CSpace top-up and its session's page request
            // may call memmgr.
            *pending =
                handle_open_node_cap(node_id, parent_rights, msg, nodes, opens, ep, cache, reply);
            return;
        }
        fs_labels::FS_WRITE =>
        {
            handle_write(node_id, msg, state, nodes, cache, ipc_buf, reply);
            return;
        }
        fs_labels::FS_WRITE_MEMORY =>
        {
            handle_write_memory(node_id, msg, state, nodes, cache, ipc_buf, reply);
            return;
        }
        fs_labels::FS_CREATE =>
        {
            // With CREATE_OPEN, takes the opens' lock itself, as FS_OPEN
            // does.
            *pending = handle_create_node_cap(
                node_id,
                parent_rights,
                msg,
                state,
                nodes,
                opens,
                cache,
                ep,
                ipc_buf,
                reply,
            );
            return;
        }
        fs_labels::FS_REMOVE =>
        {
            handle_remove_node_cap(
                node_id, msg, state, nodes, cache, ipc_buf, reply, ep.receive,
            );
            release_orphaned_open_files(nodes, opens, cache);
            return;
        }
        fs_labels::FS_MKDIR =>
        {
            handle_mkdir_node_cap(
                node_id,
                parent_rights,
                msg,
                state,
                nodes,
                cache,
                ep,
                ipc_buf,
                reply,
            );
            return;
        }
        fs_labels::FS_RENAME =>
        {
            handle_rename_node_cap(
                node_id, msg, state, nodes, cache, ipc_buf, reply, ep.receive,
            );
            release_orphaned_open_files(nodes, opens, cache);
            return;
        }
        fs_labels::FS_TRUNCATE =>
        {
            handle_truncate(node_id, msg, state, nodes, cache, ipc_buf, reply);
            return;
        }
        _ =>
        {}
    }

    // A memory-cap read takes general slots for its page's ancestor and,
    // in a session, its record's page: top the CSpace up first, as
    // FS_SESSION and FS_OPEN do, since the pages outstanding across opens,
    // each open bounded alone by the slot ceiling, can outnumber the
    // per-slot ancestors the funding counts.
    if opcode == fs_labels::FS_READ_MEMORY
        && !cache.fund_run_time_headroom(startup_info().self_cspace)
    {
        reply_err(ipc::fs_errors::TOO_MANY_OPEN, reply);
        return;
    }
    // A memory-cap read in a session first makes room for the record of
    // the page it holds, taking the session a page with the lock released, and
    // reads under the lock the room was found under: the eviction worker, which
    // holds that lock alone, could otherwise take a held page off and the
    // room's page with it.
    let mut opens_g = match open_ref
    {
        Some(open) if opcode == fs_labels::FS_READ_MEMORY =>
        {
            match lock_with_held_room(open, opens)
            {
                Ok(locked) => locked,
                Err(code) =>
                {
                    reply_err(code, reply);
                    return;
                }
            }
        }
        _ => opens.lock().unwrap_or_else(PoisonError::into_inner),
    };
    match (opcode, open_ref)
    {
        (fs_labels::FS_READ_MEMORY, Some(open)) =>
        {
            *pending = handle_read_memory_open_cap(
                node_id,
                open,
                msg,
                state,
                nodes,
                &mut opens_g,
                cache,
                ipc_buf,
                eviction,
                reply,
            )
            .map(|cookie| Undo::Page { open, cookie });
        }
        (fs_labels::FS_RELEASE_MEMORY, Some(open)) =>
        {
            handle_release_memory_open_cap(open, msg, &mut opens_g, cache, reply);
        }
        (fs_labels::FS_CLOSE, Some(open)) =>
        {
            handle_close_open_cap(open, &mut opens_g, cache, reply);
        }
        _ =>
        {
            reply.set_status(ipc::fs_errors::UNKNOWN_OPCODE);
        }
    }
}

// ── Per-session endpoints ──────────────────────────────────────────────────

/// `FS_ADD_SESSION_ENDPOINT` and `FS_END_SESSION_ENDPOINT`
/// (services/fs/docs/fs-driver-protocol.md § Label 25, § Label 26), unbadged
/// on the service endpoint: checked against `fs_labels::ENDPOINT_TABLE`, read
/// by `fs_labels::decode_endpoint`, and answered with a status alone. Every
/// cap of a refused request is deleted.
fn handle_session_endpoint(
    msg: &IpcMessage,
    endpoints: &mut Endpoints<SessionEndpoint>,
    sets: &mut [u64; MAX_ENDPOINT_SETS],
    sh: &'static Shared,
    reply: &mut Reply,
)
{
    let admitted = match ipc::gate::gate(&fs_labels::ENDPOINT_TABLE, msg)
    {
        Ok(admitted) => admitted,
        Err(refused) =>
        {
            reply.set(refused.reply());
            return;
        }
    };
    let code = match fs_labels::decode_endpoint(&admitted)
    {
        Ok(EndpointRequest::Add { key, receive, send }) =>
        {
            add_session_endpoint(key, SessionEndpoint { receive, send }, endpoints, sets, sh)
        }
        Ok(EndpointRequest::End { key }) => end_session_endpoint(key, endpoints, sets, sh),
        Err(code) =>
        {
            drop_caps(msg.caps());
            code
        }
    };
    reply.set_status(code);
}

/// Serve `added` under `key`: take it a slot ([`Endpoints::add`]), make
/// its slot's wait set and receive thread when the set has none yet, and
/// join its receive side to the set, the slot its badge; only then is the
/// slot open, for the set's thread to find. Returns the status to answer;
/// every refusal deletes both caps.
fn add_session_endpoint(
    key: u64,
    added: SessionEndpoint,
    endpoints: &mut Endpoints<SessionEndpoint>,
    sets: &mut [u64; MAX_ENDPOINT_SETS],
    sh: &'static Shared,
) -> u64
{
    let SessionEndpoint { receive, send } = added;
    let refuse = |code: u64| {
        drop_caps(&[receive, send]);
        code
    };
    // The badge read proves both caps on one endpoint, the first with
    // RECEIVE, and the second unbadged.
    if syscall::endpoint_badge(receive, send) != Ok(0)
    {
        return refuse(ipc::fs_errors::INVALID_ARGUMENT);
    }
    let joining = match endpoints.add(key, added)
    {
        Ok(joining) => joining,
        Err((_, EndpointRefusal::Exists)) => return refuse(ipc::fs_errors::EXISTS),
        Err((_, EndpointRefusal::Full)) => return refuse(ipc::fs_errors::TOO_MANY_OPEN),
    };
    let slot = joining.slot();
    let Some(set) = endpoint_set(sets, set_of(slot), sh)
    else
    {
        let _ = endpoints.abandon(joining);
        return refuse(ipc::fs_errors::OUT_OF_MEMORY);
    };
    // A receive side in a wait set already cannot join this one.
    if syscall::wait_set_add(set, receive, u64::from(slot)).is_err()
    {
        let _ = endpoints.abandon(joining);
        return refuse(ipc::fs_errors::INVALID_ARGUMENT);
    }
    let _ = endpoints.join(joining);
    ipc::fs_errors::SUCCESS
}

/// The wait set of the set `index` of per-session endpoints: made, with the
/// receive thread that serves it ([`set_loop`]), when its first endpoint is
/// added, and kept for the driver's life. `None` when the set or the
/// thread cannot be made.
fn endpoint_set(
    sets: &mut [u64; MAX_ENDPOINT_SETS],
    index: usize,
    sh: &'static Shared,
) -> Option<u64>
{
    let held = sets.get_mut(index)?;
    if *held != 0
    {
        return Some(*held);
    }
    let members = u32::try_from(ENDPOINTS_PER_SET).ok()?;
    let set = std::os::seraph::object_slab_retype(
        std::os::seraph::wait_set_retype_bytes(u64::from(members)),
        |slab| syscall::wait_set_create(slab, members).ok(),
    )?;
    let spawned = std::thread::Builder::new()
        .name(std::format!("fatfs-endpoints-{index}"))
        .spawn(move || set_loop(sh, set));
    if spawned.is_err()
    {
        let _ = syscall::cap_delete(set);
        return None;
    }
    *held = set;
    Some(set)
}

/// End the per-session endpoint of `key`: take its receive side out of its
/// wait set, delete both caps, and end every filesystem session started on
/// it, with its opens. vfsd has revoked every cap it minted on the endpoint
/// first, so no request reaches those sessions again. Returns the status to
/// answer.
fn end_session_endpoint(
    key: u64,
    endpoints: &mut Endpoints<SessionEndpoint>,
    sets: &[u64; MAX_ENDPOINT_SETS],
    sh: &Shared,
) -> u64
{
    let Some((slot, ended)) = endpoints.end(key)
    else
    {
        return ipc::fs_errors::NOT_FOUND;
    };
    if let Some(&set) = sets.get(set_of(slot))
    {
        let _ = syscall::wait_set_remove(set, ended.receive);
    }
    drop_caps(&[ended.receive, ended.send]);
    sh.opens
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .end_sessions_on(tag_of(slot), sh.cache);
    ipc::fs_errors::SUCCESS
}

/// The kind of cap a badged request arrived on, told apart by the badge's
/// `OPEN_INSTANCE` bit: a node cap (one `NS_LOOKUP`, `FS_CREATE`, or
/// `FS_MKDIR` minted, or the mount's root cap vfsd derives) or an open cap
/// (one `FS_OPEN` minted).
#[derive(Clone, Copy, PartialEq, Eq)]
enum CapKind
{
    Node,
    Open,
}

/// Whether `opcode` may be sent on a cap of `kind`, per
/// services/fs/docs/fs-driver-protocol.md § Label 18. An open's own labels
/// (`FS_READ_MEMORY`, `FS_RELEASE_MEMORY`, `FS_CLOSE`) need an open cap;
/// `FS_OPEN` and directory mutation need a node cap; the stateless file
/// labels take either. `FS_SESSION` needs a node cap
/// (services/fs/docs/fs-driver-protocol.md § Label 23). A misdirected label is
/// answered `INVALID_BADGE`. Any other label fatfs serves passes: a stateless
/// file label, and one that is served unbadged alone, which the rights gate
/// answers `UNKNOWN_OPCODE`.
fn label_accepts(opcode: u64, kind: CapKind) -> bool
{
    match opcode
    {
        fs_labels::FS_READ_MEMORY | fs_labels::FS_RELEASE_MEMORY | fs_labels::FS_CLOSE =>
        {
            kind == CapKind::Open
        }
        fs_labels::FS_SESSION
        | fs_labels::FS_OPEN
        | fs_labels::FS_CREATE
        | fs_labels::FS_REMOVE
        | fs_labels::FS_MKDIR
        | fs_labels::FS_RENAME => kind == CapKind::Node,
        _ => true,
    }
}

/// Delete every cap in `caps` from fatfs's `CSpace`: caps a request carried
/// that its handler neither records nor returns.
fn drop_caps(caps: &[u64])
{
    for &cap in caps
    {
        let _ = syscall::cap_delete(cap);
    }
}

// ── Operation handlers ─────────────────────────────────────────────────────

/// `FS_READ` against a node cap or an open cap, `node_id` being the node
/// either names. Resolves `node_id` against the `NodeTable` and reads from
/// the FAT cluster chain. Inline reads touch no open: no outstanding pages,
/// no release bookkeeping.
fn handle_read(
    node_id: NodeId,
    msg: &IpcMessage,
    state: &mut FatState,
    nodes: &NodeTable,
    cache: &PageCache,
    ipc_buf: *mut u64,
    reply: &mut Reply,
)
{
    let Some(node) = nodes.get(node_id)
    else
    {
        reply.set_status(ipc::fs_errors::INVALID_BADGE);
        return;
    };
    if node.kind != NodeKind::File
    {
        reply.set_status(ipc::fs_errors::INVALID_BADGE);
        return;
    }

    let offset = msg.word(0);
    // The reply carries the count in word 0, so the data fits in the
    // remaining MSG_DATA_WORDS_MAX - 1 words.
    let max_len = msg.word(1).min(((MSG_DATA_WORDS_MAX - 1) * 8) as u64);

    let mut out = [0u8; MAX_SECTOR_SIZE];
    let bytes_read = match read_file_data(
        &fat::FileRead {
            start_cluster: node.cluster,
            file_size: node.size,
            offset,
            max_len,
        },
        state,
        cache,
        ipc_buf,
        &mut out,
    )
    {
        Ok(n) => n,
        Err(e) =>
        {
            reply_err(e.fs_code(), reply);
            return;
        }
    };

    let answer = IpcMessage::builder(ipc::fs_errors::SUCCESS)
        .word(0, bytes_read as u64)
        .bytes(1, out.get(..bytes_read).unwrap_or_default())
        .build();
    reply.set(answer);
}

/// `FS_READ_MEMORY` body, parameterised by the resolved node and the open
/// the page is read for. `handle_read_memory_open_cap` checks both and
/// delegates here for the cluster walk, cache acquisition, two-step cap
/// derivation, and outstanding-page tracking on that open. The file's size
/// and first cluster come from `node`, the node table's current view, so a
/// write or truncate through any cap on the node is seen at once.
///
/// Returns the cookie of the page it handed the client, which the loop
/// gives back if the reply is not delivered ([`Undo::Page`]); `None`
/// when the reply hands over no page.
#[expect(
    clippy::too_many_lines,
    reason = "the read is one sequence (validate, resolve the sector, pin a cache page, mint and \
              record the cap, reply) whose steps share the slot state"
)]
#[expect(
    clippy::too_many_arguments,
    reason = "the request, its node and open, and each piece of driver state the memory-cap read \
              touches (FAT state, opens, cache, block device, IPC buffer, eviction state)"
)]
#[expect(
    clippy::large_stack_frames,
    reason = "the `reply` `IpcMessage`s (568 B each) of its eight reply paths and the builder's \
              copy; on the 32 KiB main-thread stack of fatfs"
)]
fn read_memory_for_open(
    msg: &IpcMessage,
    node: &backend::FatNode,
    open: OpenRef,
    state: &mut FatState,
    opens: &mut Opens,
    cache: &PageCache,
    ipc_buf: *mut u64,
    eviction: &EvictionState,
    reply: &mut Reply,
) -> Option<u64>
{
    let offset = msg.word(0);
    let cookie = msg.word(1);

    if cookie == 0
    {
        // Cookie 0 collides with the OutstandingPage::None sentinel.
        reply.set_status(ipc::fs_errors::BAD_MEMORY_OFFSET);
        return None;
    }

    let Some(left_in_file) = u64::from(node.size).checked_sub(offset).filter(|&n| n > 0)
    else
    {
        // EOF: zero bytes valid, no cap.
        let answer = IpcMessage::builder(ipc::fs_errors::SUCCESS)
            .word(0, 0)
            .word(1, cookie)
            .build();
        reply.set(answer);
        return None;
    };

    // A non-empty file's first cluster comes from its directory entry,
    // untrusted on-disk input; one outside the data region is corrupt.
    let Some(pos) = state
        .file_position(offset)
        .filter(|_| state.is_data_cluster(node.cluster))
    else
    {
        reply_err(ipc::fs_errors::IO_ERROR, reply);
        return None;
    };
    // Walk the cluster chain to find the sector at `offset`, from the open's
    // cursor when it still serves (storage-layout.md, Open table).
    let read_state = ReadState::of(opens, open);
    let (walked, mut cluster) = fat_parse::walk_start(
        read_state.and_then(|s| s.cursor),
        state.chain_epoch,
        node.cluster,
        pos.cluster_index,
    );
    // `offset` is below the `u32` file size, so the walk ends within
    // `u32::MAX / cluster_size` steps even on a cyclic chain.
    for _ in walked..pos.cluster_index
    {
        if let Some(c) = next_cluster(state, cluster, cache, ipc_buf)
        {
            cluster = c;
        }
        else
        {
            // A FAT sector read that met a full cache fails the walk.
            relieve_pressure(opens, cache, eviction);
            reply_err(ipc::fs_errors::IO_ERROR, reply);
            return None;
        }
    }
    let cursor = fat_parse::ChainCursor {
        epoch: state.chain_epoch,
        first_cluster: node.cluster,
        cluster_index: pos.cluster_index,
        cluster,
    };
    // The cursor is where the open's read stands from here; the read
    // continues a sequential scan when `offset` is where its last read ended.
    let read_state = ReadState {
        cursor: Some(cursor),
        ..read_state.unwrap_or_default()
    };
    let sequential = opens.write_state(open, read_state.words()) && read_state.next_read == offset;
    let sector = u64::from(
        state
            .cluster_to_sector(cluster)
            .saturating_add(pos.sector_in_cluster),
    );
    // The file's byte at `offset` lives at memory-cap offset
    // `sector_offset + offset_in_sector` within the returned slot: the
    // sector's place in its page, then the byte's in its sector. For sector-
    // and page-aligned data areas the sector term folds to zero; for
    // misaligned data areas (data area starting mid-page) it is non-zero on
    // the page boundary. The sector lies inside its page, so the byte does
    // and the page holds at least one byte from it; the check only keeps
    // the arithmetic total.
    let (page_base, sector_offset) = cache.page_of(sector);
    let Some((memory_data_offset, page_left)) = sector_offset
        .checked_add(pos.offset_in_sector as u64)
        .and_then(|off| Some((off, PAGE_SIZE.checked_sub(off).filter(|&n| n > 0)?)))
    else
    {
        reply_err(ipc::fs_errors::IO_ERROR, reply);
        return None;
    };

    // A sequential scan that misses fills a run of the pages it reads next
    // (storage-layout.md, Page cache); sizing the run walks the chain, so
    // only a miss pays for it.
    let run = if sequential && !cache.contains_page(page_base)
    {
        read_run_pages(
            &ReadRun {
                cluster,
                pos: &pos,
                sector,
                page_base,
                left_in_file,
            },
            state,
            cache,
            ipc_buf,
        )
    }
    else
    {
        1
    };
    let Some(slot_idx) = cache.acquire_page_run(page_base, run, ipc_buf)
    else
    {
        // Cache pressure, when every slot is held by an outstanding page:
        // the client retries this read on IO_ERROR.
        relieve_pressure(opens, cache, eviction);
        reply.set_status(ipc::fs_errors::IO_ERROR);
        return None;
    };
    let slot_cap = cache.slot_memory_cap(slot_idx);
    if slot_cap == 0
    {
        cache.release_slot(slot_idx);
        reply.set_status(ipc::fs_errors::IO_ERROR);
        return None;
    }

    let Ok(ancestor) = syscall::cap_derive(slot_cap, RIGHTS_MEM_MAP)
    else
    {
        cache.release_slot(slot_idx);
        reply.set_status(ipc::fs_errors::IO_ERROR);
        return None;
    };
    let Ok(child) = syscall::cap_derive(ancestor, RIGHTS_MEM_MAP)
    else
    {
        let _ = syscall::cap_delete(ancestor);
        cache.release_slot(slot_idx);
        reply.set_status(ipc::fs_errors::IO_ERROR);
        return None;
    };

    // From here the client may map the page; the slot is reused only once
    // that mapping is gone (cache module docs § Reuse of a page a client
    // mapped).
    cache.mark_exposed(slot_idx);
    let entry = OutstandingPage {
        cookie,
        slot_idx,
        ancestor_cap: ancestor,
        eviction_queued: false,
    };
    // bytes_valid is bounded by:
    //   - file end:    file_size - offset
    //   - one cluster: cluster_size - offset_in_cluster
    //                  (we only read sectors from one cluster per call)
    //   - memory-cap tail:  PAGE_SIZE - memory_data_offset
    //                  (bytes before memory_data_offset belong to other files
    //                   or the previous cluster's leftover sectors)
    // None bounds a file: the client reads on with further calls.
    let bytes_valid = left_in_file.min(pos.left_in_cluster).min(page_left);
    let ceiling = cache.slot_ceiling();
    // Below the `u32` file size, so it never saturates.
    let next_read = offset.saturating_add(bytes_valid);
    let read_state = ReadState {
        next_read,
        ..read_state
    };
    if !opens.track(open, entry.held(), ceiling, read_state.words())
    {
        let _ = syscall::cap_delete(child);
        let _ = syscall::cap_delete(ancestor);
        cache.release_slot(slot_idx);
        reply.set_status(ipc::fs_errors::TOO_MANY_OPEN);
        return None;
    }

    let answer = IpcMessage::builder(ipc::fs_errors::SUCCESS)
        .word(0, bytes_valid)
        .word(1, cookie)
        .word(2, memory_data_offset)
        .cap(child)
        .build();
    // A reply the client's `CSpace` cannot take leaves the child cap here,
    // and the send deletes it; the loop then gives the page back
    // ([`Undo::Page`]).
    reply.set_or_delete_caps(answer);
    Some(cookie)
}

/// Where a memory-cap read's sector lies, for sizing its run fill
/// ([`read_run_pages`]).
struct ReadRun<'a>
{
    /// The cluster holding the sector.
    cluster: u32,
    /// The read's place in the file.
    pos: &'a fat_parse::FilePosition,
    /// The sector holding the read's first byte.
    sector: u64,
    /// The first sector of that sector's cache page.
    page_base: u64,
    /// Bytes of the file from the read's first byte.
    left_in_file: u64,
}

/// Pages a memory-cap read's miss fills on a sequential scan
/// (storage-layout.md, Page cache): from the read's page through the
/// sectors the chain holds contiguously from the read's cluster on, up to
/// the file's end and the cache's run capacity; at least 1. A FAT read that
/// fails ends the contiguous span there.
fn read_run_pages(
    read: &ReadRun<'_>,
    state: &mut FatState,
    cache: &PageCache,
    ipc_buf: *mut u64,
) -> u64
{
    let max_pages = PageCache::run_capacity();
    if max_pages <= 1
    {
        return 1;
    }
    // Mount refuses a zero sector size or cluster size.
    let spc = NonZeroU64::new(u64::from(state.sectors_per_cluster)).unwrap_or(NonZeroU64::MIN);
    let bps = NonZeroU64::new(u64::from(state.bytes_per_sector)).unwrap_or(NonZeroU64::MIN);
    let spp = cache.sectors_per_page();
    let bound = fat_parse::run_cluster_bound(max_pages, spp, read.pos.sector_in_cluster, spc);
    let clusters = fat_parse::contiguous_clusters(read.cluster, bound, |c| {
        next_cluster(state, c, cache, ipc_buf)
    });
    let chain_end = u64::from(state.cluster_to_sector(read.cluster))
        .saturating_add(u64::from(clusters).saturating_mul(spc.get()));
    let file_end = fat_parse::file_end_sector(
        read.sector,
        read.pos.offset_in_sector as u64,
        read.left_in_file,
        bps,
    );
    fat_parse::run_pages(read.page_base, chain_end.min(file_end), spp, max_pages)
}

/// When a page acquisition found every cache slot held since the last check
/// ([`PageCache::take_pressure`]), queue one held page for eviction
/// ([`Opens::pick_eviction_candidate`]): the eviction worker frees its slot
/// within `eviction::RELEASE_TIMEOUT_MS`, and the client retries the request
/// it was answered `IO_ERROR`. Called before the reply on the memory-cap read
/// path, and before each receive for every other path that reads through the
/// cache (FAT walks, directory reads, inline reads). `None` from the pick
/// means every held page is queued already, or none is held (then the
/// acquisition's failure is a cache-state bug rather than client-held
/// pressure).
fn relieve_pressure(opens: &mut Opens, cache: &PageCache, eviction: &EvictionState)
{
    if cache.take_pressure()
        && let Some((open, page)) = opens.pick_eviction_candidate()
    {
        eviction.enqueue(EvictReq::new(open, &OutstandingPage::from_held(page)));
    }
}

/// `FS_SESSION` against a node cap (services/fs/docs/fs-driver-protocol.md
/// § Label 23): start a session charged through the charge-only handle
/// `caps[0]` carries (any further cap is deleted), in a first page memmgr
/// charges to that handle's node, which the session keeps for its life; reply
/// with a session cap whose badge names it, carrying `RIGHTS_EP_IDENTIFY`
/// beside `SEND`, and the session's liveness cap.
/// The sessions are swept for those whose client is gone when
/// `session_sweeps` says a sweep is due (`fs_session::request::start_session`,
/// which also names each refusal). The success reply is left in `reply`
/// to ride the loop's next receive; a reply the client cannot take moves no
/// cap, the slot deletes both, and the loop ends the session (the returned
/// [`Undo::Session`]).
#[expect(
    clippy::too_many_arguments,
    reason = "the request, its node, and the driver state a session touches (node table, opens and \
              their sweep schedule, endpoint caps, cache, IPC buffer)"
)]
fn handle_session_node_cap(
    node_id: NodeId,
    msg: &IpcMessage,
    nodes: &NodeTable,
    opens: &Mutex<Opens>,
    session_sweeps: &mut SweepSchedule,
    ep: Ep,
    cache: &PageCache,
    reply: &mut Reply,
) -> Option<Undo>
{
    let opcode = fs_labels::FS_SESSION;
    // The mount's root cap names `NodeId(0)`, which the node table never
    // holds; any other id names a node the table must still hold.
    if node_id.raw() != 0 && nodes.get(node_id).is_none()
    {
        reply_dropping_caps(msg, opcode, ipc::fs_errors::INVALID_BADGE, reply);
        return None;
    }
    let Some((&handle, rest)) = msg.caps().split_first()
    else
    {
        reply_err(ipc::fs_errors::INVALID_ARGUMENT, reply);
        return None;
    };
    drop_caps(rest);
    let started = start_session(handle, ep.mint, ep.tag, opens, session_sweeps, cache);
    let Started {
        id,
        session_cap,
        liveness,
    } = match started
    {
        Ok(started) => started,
        Err(code) =>
        {
            reply_err(code, reply);
            return None;
        }
    };
    let answer = IpcMessage::builder(ipc::fs_errors::SUCCESS)
        .cap(session_cap)
        .cap(liveness)
        .build();
    reply.set_or_delete_caps(answer);
    Some(Undo::Session(id))
}

/// `FS_OPEN` against a file node cap (services/fs/docs/fs-driver-protocol.md
/// § Label 18). The open is made in the session the request's session cap
/// names ([`request_session`], [`open_in_session`]), with the release SEND
/// `caps[1]` carries. Returns what the loop undoes when the reply is not
/// delivered.
#[expect(
    clippy::too_many_arguments,
    reason = "the request, its node and rights, and the driver state an open touches (node table, \
              opens, endpoint caps, cache, IPC buffer)"
)]
fn handle_open_node_cap(
    node_id: NodeId,
    rights: NamespaceRights,
    msg: &IpcMessage,
    nodes: &NodeTable,
    opens: &Mutex<Opens>,
    ep: Ep,
    cache: &PageCache,
    reply: &mut Reply,
) -> Option<Undo>
{
    let opcode = fs_labels::FS_OPEN;
    if nodes.get(node_id).is_none_or(|n| n.kind != NodeKind::File)
    {
        reply_dropping_caps(msg, opcode, ipc::fs_errors::INVALID_BADGE, reply);
        return None;
    }
    let (id, release_send) = match request_session(msg, ep.receive)
    {
        Ok(session) => session,
        Err(code) =>
        {
            reply_dropping_caps(msg, opcode, code, reply);
            return None;
        }
    };
    open_in_session(
        id,
        OpenRequest {
            node_id,
            rights,
            service: ep.mint,
            release_send,
        },
        opens,
        cache,
        reply,
    )
}

/// An `FS_OPEN` in the session `session` names: record the open
/// ([`record_open`]) and leave in `reply` an open cap whose badge names the
/// open, to ride the loop's next receive. A reply the client cannot take
/// moves no cap: the slot deletes it, and the loop closes the open (the
/// returned [`Undo::Open`]).
fn open_in_session(
    session: u64,
    open: OpenRequest,
    opens: &Mutex<Opens>,
    cache: &PageCache,
    reply: &mut Reply,
) -> Option<Undo>
{
    let id = match record_open(session, open, opens, cache)
    {
        Ok(id) => id,
        Err(code) =>
        {
            reply_err(code, reply);
            return None;
        }
    };
    let Some(open_cap) = open.mint(id)
    else
    {
        // Closing the open deletes its release SEND.
        opens
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .close(OpenRef(id), cache);
        reply_err(ipc::fs_errors::IO_ERROR, reply);
        return None;
    };
    let answer = IpcMessage::builder(ipc::fs_errors::SUCCESS)
        .cap(open_cap)
        .build();
    reply.set_or_delete_caps(answer);
    Some(Undo::Open(OpenRef(id)))
}

/// `FS_UNMOUNT` (services/fs/docs/fs-driver-protocol.md § Label 19): sweep
/// the sessions whose client is gone, then refuse with `BUSY` and the count
/// of live opens, unless none is left or
/// the request carries `UNMOUNT_FORCE`; a session with no open does not
/// count. Otherwise release every open as `FS_CLOSE` would and end every
/// session, which revokes the client's liveness and page caps and gives the
/// session pages back, write the `FSInfo` hints of a mounted
/// volume, reply, and return `true`, after which the caller ends its turn
/// and exits the process; a refused unmount leaves its refusal in `reply`,
/// for the loop's next receive, and returns `false`. The
/// dispatching thread runs this between requests, so no request of this driver
/// is in flight, as it holds the driver lock; the eviction worker finds the opens gone when it
/// next takes
/// their lock.
fn handle_unmount(
    msg: &IpcMessage,
    state: &mut FatState,
    opens: &Mutex<Opens>,
    cache: &PageCache,
    ipc_buf: *mut u64,
    reply: &mut Reply,
) -> bool
{
    if msg.word(0) != u64::from(ipc::FS_LABELS_VERSION)
    {
        reply_err(ipc::fs_errors::LABEL_VERSION_MISMATCH, reply);
        return false;
    }
    let mut opens_g = opens.lock().unwrap_or_else(PoisonError::into_inner);
    opens_g.sweep_sessions(cache);
    let live = opens_g.live_opens();
    if live != 0 && msg.label & fs_labels::UNMOUNT_FORCE == 0
    {
        drop(opens_g);
        reply.set(
            IpcMessage::builder(ipc::fs_errors::BUSY)
                .word(0, live as u64)
                .build(),
        );
        return false;
    }
    opens_g.release_all(cache);
    drop(opens_g);
    if state.fat_size != 0
    {
        alloc::flush_fsinfo(state, cache, ipc_buf);
    }
    std::os::seraph::log!("unmounted, {live} opens released");
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let _ = unsafe { ipc::ipc_reply(&IpcMessage::new(ipc::fs_errors::SUCCESS), ipc_buf) };
    true
}

/// `FS_READ_MEMORY` against an open cap: the page is tracked
/// on that open and its cooperative release goes to that open's release SEND. Delegates
/// to [`read_memory_for_open`].
#[expect(
    clippy::too_many_arguments,
    reason = "the request, its node and open, plus the driver state `read_memory_for_open` needs, \
              which this handler forwards"
)]
fn handle_read_memory_open_cap(
    node_id: NodeId,
    open: OpenRef,
    msg: &IpcMessage,
    state: &mut FatState,
    nodes: &NodeTable,
    opens: &mut Opens,
    cache: &PageCache,
    ipc_buf: *mut u64,
    eviction: &EvictionState,
    reply: &mut Reply,
) -> Option<u64>
{
    let Some(node) = nodes.get(node_id)
    else
    {
        reply_err(ipc::fs_errors::INVALID_BADGE, reply);
        return None;
    };
    if node.kind != NodeKind::File || opens.node(open).is_none()
    {
        reply_err(ipc::fs_errors::INVALID_BADGE, reply);
        return None;
    }
    read_memory_for_open(
        msg, &node, open, state, opens, cache, ipc_buf, eviction, reply,
    )
}

/// Reply `code` holding none of the caps the request carried: an
/// `FS_WRITE_MEMORY` source page goes back in the reply, as § Label 12
/// promises in every outcome, and any other cap (an `FS_OPEN` session cap or
/// release SEND, an `FS_SESSION` handle) is deleted. Used for requests refused before any cap they
/// carry is recorded or consumed (the dispatching thread's rights-gate and
/// unknown or unbadged label refusals, the cap-kind refusal, and the
/// `FS_OPEN` handler's refusals before it records the SEND) and for
/// `FS_MOUNT`, which carries no caps.
fn reply_dropping_caps(msg: &IpcMessage, opcode: u64, code: u64, reply: &mut Reply)
{
    let mut builder = IpcMessage::builder(code);
    for &cap in msg.caps()
    {
        if opcode == fs_labels::FS_WRITE_MEMORY
        {
            builder = builder.cap(cap);
        }
        else
        {
            let _ = syscall::cap_delete(cap);
        }
    }
    reply.set_or_delete_caps(builder.build());
}

/// `FS_RELEASE_MEMORY` against an open cap: drop the open's outstanding
/// page `data[0]` names. A cookie matching no page of the open is a no-op
/// success (release is idempotent); a closed open is `INVALID_BADGE`.
fn handle_release_memory_open_cap(
    open: OpenRef,
    msg: &IpcMessage,
    opens: &mut Opens,
    cache: &PageCache,
    reply: &mut Reply,
)
{
    let code = if opens.release_held(open, msg.word(0), cache)
    {
        ipc::fs_errors::SUCCESS
    }
    else
    {
        ipc::fs_errors::INVALID_BADGE
    };
    reply_err(code, reply);
}

/// `FS_CLOSE` against an open cap: remove the open, which retires its
/// identifier, and release its pages and release SEND. Other opens of the
/// node are untouched, and the node lives until its entry is removed
/// ([`NodeTable`]); a session lives on with its other opens. The kernel-side
/// cap reference is dropped by the caller's paired `cap_delete`.
fn handle_close_open_cap(open: OpenRef, opens: &mut Opens, cache: &PageCache, reply: &mut Reply)
{
    let code = if opens.close(open, cache)
    {
        ipc::fs_errors::SUCCESS
    }
    else
    {
        ipc::fs_errors::INVALID_BADGE
    };
    reply_err(code, reply);
}

/// Release every open of the node an `FS_REMOVE` or
/// `FS_RENAME` freed ([`NodeTable::take_orphaned_node`]), under the opens'
/// lock the eviction worker shares.
fn release_orphaned_open_files(nodes: &mut NodeTable, opens: &Mutex<Opens>, cache: &PageCache)
{
    let Some(node_id) = nodes.take_orphaned_node()
    else
    {
        return;
    };
    opens
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .close_node(node_id, cache);
}

// ── Write / mutation handlers ──────────────────────────────────────────────

/// Leave the refusal `code` in `reply`, sent with the loop's next receive.
fn reply_err(code: u64, reply: &mut Reply)
{
    reply.set_status(code);
}

/// Send `msg` now, through the loop's slot, for a handler with work after
/// its reply ([`Reply::flush`]: an RT caller fatfs outranks waits behind none
/// of it, and a fair caller, passed onto fatfs's CPU, waits behind it until
/// fatfs parks or an idle CPU pulls it). A handler with no work after its
/// reply but the undo of one not delivered leaves the reply in the slot
/// instead, and the undo to the loop ([`Undo`]): the reply then rides the
/// next receive, which parks, so the caller's wake is placed on fatfs's CPU
/// with fatfs gone (core/kernel/docs/scheduler.md § Thread Assignment).
#[expect(
    clippy::large_types_passed_by_value,
    reason = "`Reply::set` takes the message by value and stores it in the slot, so the move is the hand-off"
)]
fn reply_now(msg: IpcMessage, reply: &mut Reply, service: u64, ipc_buf: *mut u64)
{
    reply.set(msg);
    // A request that found the device gone ends the driver once it is
    // answered, so its reply takes up no further request.
    if cache::device_gone()
    {
        // SAFETY: ipc_buf is the registered IPC buffer page.
        unsafe { reply.send_last(device_gone_refusal, ipc_buf) };
    }
    else
    {
        // SAFETY: ipc_buf is the registered IPC buffer page.
        unsafe { reply.flush(service, ipc_buf) };
    }
}

/// What a success reply left in the loop's slot hands the client, which the
/// loop undoes when that reply does not arrive (the client is gone, or its
/// `CSpace` cannot take the reply's caps), since the client then holds no cap
/// through which to undo it ([`settle_pending`]). The reply is set with
/// [`Reply::set_or_delete_caps`], so its caps are deleted in the send.
#[derive(Clone, Copy)]
enum Undo
{
    /// The page an `FS_READ_MEMORY` reply hands over, held on `open` under
    /// `cookie`: released as `FS_RELEASE_MEMORY` would.
    Page
    {
        open: OpenRef, cookie: u64
    },
    /// The open an `FS_OPEN` or create-open reply names: closed as
    /// `FS_CLOSE` would.
    Open(OpenRef),
    /// The session, by id, an `FS_SESSION` reply names: ended.
    Session(u64),
}

/// After a send of the loop's reply: undo `pending` when the reply it
/// belongs to was not delivered, and clear it either way. A no-op when
/// nothing is pending, or when the reply is still set (a send that found none
/// to send leaves it). It runs before the sending thread's own work after the
/// send, but the service loop sends without the driver lock and settles once
/// it has it again, so another dispatching thread can serve a request, sweep
/// the sessions or give pages back between the reply and its undo. An undo
/// does nothing for what has gone meanwhile: ids of opens and sessions are
/// never used again, and a page is looked up by its cookie in its own open.
fn settle_pending(
    pending: &mut Option<Undo>,
    reply: &Reply,
    opens: &Mutex<Opens>,
    cache: &PageCache,
)
{
    if reply.is_set()
    {
        return;
    }
    let Some(undo) = pending.take()
    else
    {
        return;
    };
    if !reply.undelivered()
    {
        return;
    }
    let mut opens_g = opens.lock().unwrap_or_else(PoisonError::into_inner);
    match undo
    {
        Undo::Page { open, cookie } =>
        {
            opens_g.release_held(open, cookie, cache);
        }
        Undo::Open(open) =>
        {
            opens_g.close(open, cache);
        }
        Undo::Session(id) =>
        {
            opens_g.end_session_by_id(id, cache);
        }
    }
}

/// The status a request the driver took up but will not serve, since the
/// block device is gone, is answered with: a failed block access's, in the
/// wire codes of the request's protocol (fs-driver-protocol.md § Loss of the
/// block device).
fn device_gone_refusal(call: &IpcMessage) -> u64
{
    if matches!(
        call.label & 0xFFFF,
        ns_labels::NS_LOOKUP | ns_labels::NS_FORWARD | ns_labels::NS_STAT | ns_labels::NS_READDIR
    )
    {
        namespace_protocol::NsError::IoError.as_label()
    }
    else
    {
        ipc::fs_errors::IO_ERROR
    }
}

/// Send the refusal `code` now, through the slot: for the handlers whose dispatch turn does more
/// after the reply.
fn reply_err_now(code: u64, reply: &mut Reply, service: u64, ipc_buf: *mut u64)
{
    reply_now(IpcMessage::new(code), reply, service, ipc_buf);
}

/// Resolve a parent-dir `NodeId` to the directory's cluster number.
/// `NodeId(0)` is the root; FAT16 returns the sentinel cluster 0, FAT32
/// returns `state.root_cluster`.
///
/// # Errors
/// The `fs_errors` code to reply: `INVALID_BADGE` when a non-root id is
/// absent from the table or names a file; `IO_ERROR` when it names a
/// directory whose cluster lies outside the data region. That cluster
/// comes from a corrupt directory entry: cluster 0 would name the FAT16
/// fixed root, so serving it would turn a cap on the subdirectory into
/// one on the root.
fn resolve_dir_cluster(node_id: NodeId, state: &FatState, nodes: &NodeTable) -> Result<u32, u64>
{
    if node_id.raw() == 0
    {
        return Ok(match state.fat_type
        {
            bpb::FatType::Fat32 => state.root_cluster,
            bpb::FatType::Fat16 => 0,
        });
    }
    let node = nodes
        .get(node_id)
        .filter(|n| n.kind == NodeKind::Dir)
        .ok_or(ipc::fs_errors::INVALID_BADGE)?;
    if !state.is_data_cluster(node.cluster)
    {
        return Err(ipc::fs_errors::IO_ERROR);
    }
    Ok(node.cluster)
}

/// Common cluster-walk-and-write engine used by `FS_WRITE` and
/// `FS_WRITE_MEMORY`. Walks the file's cluster chain from `offset`, or
/// from the file's old size when that is lower, allocating new clusters as
/// needed, and writes zeros up to `offset`, then `data`, in runs of
/// contiguous sectors of at most a page, one block write each, through
/// [`PageCache::write_run`] (read-modify-write for a sector holding old
/// bytes of the file the write leaves, [`fat_parse::sector_write`]; the
/// sector walk is [`fat_parse::file_write::write_range`]). Returns the
/// file's (possibly-updated) first cluster and its new size.
///
/// The chain is extended only at its end-of-chain marker: a failed FAT
/// read or a corrupt link is an error, never a place to link a new
/// cluster (which would cut the chain's tail off).
///
/// # Errors
/// [`FatError::FileTooLarge`] when the write would end past `u32::MAX`
/// bytes, the largest size a FAT directory entry records, checked before
/// any cluster is allocated; [`FatError::Corrupt`] when the file's first
/// cluster or a chain link lies outside the data region; otherwise the
/// errors of [`allocate_cluster`], [`FatError::Io`] for a failed FAT or
/// data sector read or write, and [`FatError::NoMemory`] when the heap
/// cannot hold the write's run buffer.
fn write_file_bytes(
    start_cluster: u32,
    file_size: u32,
    offset: u64,
    data: &[u8],
    state: &mut FatState,
    cache: &PageCache,
    ipc_buf: *mut u64,
) -> Result<(u32, u32), FatError>
{
    if data.is_empty()
    {
        return Ok((start_cluster, file_size));
    }
    // The client chooses `offset`: bound the end before the walk below
    // allocates one cluster per index up to it.
    let end = offset
        .checked_add(data.len() as u64)
        .and_then(|end| u32::try_from(end).ok())
        .ok_or(FatError::FileTooLarge)?;

    // Bootstrap: if the file currently holds no chain (size 0 / cluster
    // 0), allocate the first cluster now.
    let mut chain_head = start_cluster;
    if chain_head < 2
    {
        chain_head = allocate_cluster(state, None, cache, ipc_buf)?;
    }
    else if !state.is_data_cluster(chain_head)
    {
        // The first cluster comes from the directory entry, untrusted
        // on-disk input.
        return Err(FatError::Corrupt);
    }

    // A write past the file's end writes the gap between the old end and
    // `offset` as zeros, in the same pass as the payload: the clusters and
    // sectors it covers may hold an earlier owner's bytes, and every byte
    // below the new size must read as written or as zero
    // (services/fs/docs/fs-driver-protocol.md § Label 4: `FS_WRITE`).
    let start = offset.min(u64::from(file_size));
    let mut cluster = chain_head;
    let first = state.file_position(start).ok_or(FatError::Corrupt)?;

    // Walk to the cluster holding `start`. When we hit EOC, the current
    // `cluster` is the terminal one — `allocate_cluster(Some(cluster))`
    // links the new cluster after it. `end` fits a `u32`, so the walk ends
    // within `u32::MAX / cluster_size` steps even on a cyclic chain.
    for _ in 0..first.cluster_index
    {
        cluster = next_or_new_cluster(state, cluster, cache, ipc_buf)?;
    }

    // The run buffer: a page, the most one run write carries
    // (`PageCache::write_run`). Heap-allocated to keep the write-path frame
    // within the default 32 KiB stack envelope when release LTO inlines the
    // nested helpers.
    let mut run = bpb::zeroed(PAGE_BYTES)?;
    let geometry = fat_parse::file_write::Geometry {
        sectors_per_cluster: state.sectors_per_cluster,
        bytes_per_sector: state.bytes_per_sector,
    };
    let write = fat_parse::file_write::FileWrite {
        offset,
        old_size: u64::from(file_size),
        data,
    };
    let mut io = CacheIo {
        state,
        cache,
        ipc_buf,
    };
    fat_parse::file_write::write_range(&mut io, geometry, cluster, &write, &mut run).map_err(
        |e| match e
        {
            fat_parse::file_write::WriteError::Geometry => FatError::Corrupt,
            fat_parse::file_write::WriteError::Io(e) => e,
        },
    )?;

    let new_size = file_size.max(end);
    Ok((chain_head, new_size))
}

/// The cluster after `cluster` in its chain, or a cluster allocated and
/// linked after it when `cluster` ends the chain.
///
/// # Errors
/// As [`chain_next`] and [`allocate_cluster`].
fn next_or_new_cluster(
    state: &mut FatState,
    cluster: u32,
    cache: &PageCache,
    ipc_buf: *mut u64,
) -> Result<u32, FatError>
{
    match chain_next(state, cluster, cache, ipc_buf)?
    {
        Some(next) => Ok(next),
        None => allocate_cluster(state, Some(cluster), cache, ipc_buf),
    }
}

/// The driver's side of a file write's sector walk
/// ([`fat_parse::file_write::write_range`]): the chain and the allocator
/// through `state`, the sectors through the page cache.
struct CacheIo<'s>
{
    state: &'s mut FatState,
    cache: &'s PageCache,
    ipc_buf: *mut u64,
}

impl fat_parse::file_write::SectorIo for CacheIo<'_>
{
    type Error = FatError;

    fn next_cluster(&mut self, cluster: u32) -> Result<u32, FatError>
    {
        next_or_new_cluster(self.state, cluster, self.cache, self.ipc_buf)
    }

    fn cluster_sector(&self, cluster: u32) -> u64
    {
        u64::from(self.state.cluster_to_sector(cluster))
    }

    fn read_sector(&mut self, lba: u64, buf: &mut [u8]) -> Result<(), FatError>
    {
        if self.cache.read_sector(lba, buf, self.ipc_buf)
        {
            Ok(())
        }
        else
        {
            Err(FatError::Io)
        }
    }

    fn write_run(&mut self, lba: u64, sectors: &[u8]) -> Result<(), FatError>
    {
        self.cache.write_run(lba, sectors, self.ipc_buf)
    }
}

/// `FS_WRITE` inline write. Badge = file node cap or open cap (must carry
/// `WRITE`), `node_id` the node either names.
/// `label[16..32]` = byte length (≤504), `data[0]` = offset, payload
/// bytes packed from word 1 onward.
fn handle_write(
    node_id: NodeId,
    msg: &IpcMessage,
    state: &mut FatState,
    nodes: &mut NodeTable,
    cache: &PageCache,
    ipc_buf: *mut u64,
    reply: &mut Reply,
)
{
    let Some(node) = nodes.get(node_id)
    else
    {
        reply_err(ipc::fs_errors::INVALID_BADGE, reply);
        return;
    };
    if node.kind != NodeKind::File
    {
        reply_err(ipc::fs_errors::IS_A_DIRECTORY, reply);
        return;
    }
    let byte_len = ((msg.label >> 16) & 0xFFFF) as usize;
    let offset = msg.word(0);
    // The payload follows the offset word.
    let Some(payload) = msg
        .data_bytes()
        .get(8..)
        .and_then(|bytes| bytes.get(..byte_len))
        .filter(|_| byte_len != 0)
    else
    {
        reply_err(ipc::fs_errors::INVALID_ARGUMENT, reply);
        return;
    };

    let (new_cluster, new_size) = match write_file_bytes(
        node.cluster,
        node.size,
        offset,
        payload,
        state,
        cache,
        ipc_buf,
    )
    {
        Ok(r) => r,
        Err(e) =>
        {
            reply_err(e.fs_code(), reply);
            return;
        }
    };

    if (new_cluster != node.cluster || new_size != node.size) && node.loc.sector_lba != 0
    {
        if let Err(e) = update_entry_metadata(node.loc, new_cluster, new_size, cache, ipc_buf)
        {
            reply_err(e.fs_code(), reply);
            return;
        }
        nodes.update_size_and_cluster(node_id, new_cluster, new_size);
    }

    let answer = IpcMessage::builder(ipc::fs_errors::SUCCESS)
        .word(0, byte_len as u64)
        .build();
    reply.set(answer);
}

/// `FS_WRITE_MEMORY`: caller supplies a source Memory cap; data lives
/// at `memory_data_offset..memory_data_offset + byte_count` in the
/// memory cap. The Memory cap is mapped into fatfs's address space at a
/// process-static scratch VA, copied into a heap buffer, and the
/// scratch VA unmapped before the actual writes. The Memory cap is moved
/// back to the caller in the reply. Badge = file node cap or open cap (must
/// carry `WRITE`), `node_id` the node either names.
#[expect(
    clippy::too_many_lines,
    reason = "the memory-cap write is one sequence (validate the request and the carried cap, map \
              it, copy, unmap, write, patch the entry, reply) whose every exit returns the carried \
              cap to the caller in its reply"
)]
fn handle_write_memory(
    node_id: NodeId,
    msg: &IpcMessage,
    state: &mut FatState,
    nodes: &mut NodeTable,
    cache: &PageCache,
    ipc_buf: *mut u64,
    reply: &mut Reply,
)
{
    let src_cap = msg.caps().first().copied().unwrap_or(0);
    // Only the source page is part of the request; any further cap is
    // deleted rather than kept.
    drop_caps(msg.caps().get(1..).unwrap_or(&[]));

    let reply_with = |code: u64, reply: &mut Reply| {
        let mut builder = IpcMessage::builder(code);
        if src_cap != 0
        {
            builder = builder.cap(src_cap);
        }
        reply.set_or_delete_caps(builder.build());
    };

    if src_cap == 0
    {
        reply_with(ipc::fs_errors::IO_ERROR, reply);
        return;
    }
    let Some(node) = nodes.get(node_id)
    else
    {
        reply_with(ipc::fs_errors::INVALID_BADGE, reply);
        return;
    };
    if node.kind != NodeKind::File
    {
        reply_with(ipc::fs_errors::IS_A_DIRECTORY, reply);
        return;
    }

    let offset = msg.word(0);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "fatfs builds only for 64-bit targets, where `usize` holds every `u64`; both \
                  values are range-checked below"
    )]
    let (byte_count, memory_data_offset) = (msg.word(1) as usize, msg.word(2) as usize);
    if byte_count == 0
        || PAGE_BYTES
            .checked_sub(memory_data_offset)
            .is_none_or(|page_left| byte_count > page_left)
    {
        reply_with(ipc::fs_errors::BAD_MEMORY_OFFSET, reply);
        return;
    }

    // Validate the source memory cap: Memory cap with at least MAP rights.
    let Ok(tag_rights) = syscall::cap_info(src_cap, syscall::CAP_INFO_TAG_RIGHTS)
    else
    {
        reply_with(ipc::fs_errors::IO_ERROR, reply);
        return;
    };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "`CAP_INFO_TAG_RIGHTS` packs the `CapTag` byte above the 32 rights bits \
                  (abi/syscall), so the low byte of the shifted value is the tag"
    )]
    let tag = (tag_rights >> 32) as u8;
    let cap_rights = tag_rights & 0xFFFF_FFFF;
    if u64::from(tag) != u64::from(syscall::CAP_TAG_MEMORY)
        || (cap_rights & RIGHTS_MEM_MAP) != RIGHTS_MEM_MAP
    {
        reply_with(ipc::fs_errors::IO_ERROR, reply);
        return;
    }

    let va = write_memory_va();
    if va == 0
    {
        reply_with(ipc::fs_errors::IO_ERROR, reply);
        return;
    }
    let Some(self_aspace) = self_aspace_cap()
    else
    {
        reply_with(ipc::fs_errors::IO_ERROR, reply);
        return;
    };
    // memmgr-issued memory caps carry RIGHTS_ALL (both WRITE and EXECUTE);
    // mem_map with MAP_FROM_CAP (= 0) on such a cap derives both w and
    // x from the cap rights and trips the kernel's W^X check. Derive a
    // sub-cap restricted to RIGHTS_MEM_MAP (no WRITE or EXECUTE) first;
    // delete it after the unmap.
    // Heap-allocated: a 4 KiB on-stack buffer would push the
    // FS_WRITE_MEMORY path past the default 32 KiB stack envelope
    // once it cascades into `write_file_bytes → insert_entry → …`. A heap
    // that cannot hold it is the driver's want of memory.
    let Ok(mut buf) = bpb::zeroed(byte_count)
    else
    {
        reply_with(ipc::fs_errors::OUT_OF_MEMORY, reply);
        return;
    };
    let Ok(restricted_cap) = syscall::cap_derive(src_cap, RIGHTS_MEM_MAP)
    else
    {
        reply_with(ipc::fs_errors::IO_ERROR, reply);
        return;
    };
    // SAFETY: `va` is the page `write_memory_va` reserved from the
    // per-process arena for this handler alone, which runs only on the
    // dispatching thread, under the driver lock; nothing else maps it and no Rust object lies in
    // it.
    let mapped = unsafe {
        std::os::seraph::mem_map_funded(
            restricted_cap,
            self_aspace,
            va,
            0,
            1,
            syscall_abi::MAP_FROM_CAP,
        )
    };
    if let Err(e) = mapped
    {
        let _ = syscall::cap_delete(restricted_cap);
        // The page tables the map needs are funded from the driver's own
        // node: their refusal is the driver's want of memory.
        let code = if e == syscall_abi::SyscallError::OutOfMemory as i64
        {
            ipc::fs_errors::OUT_OF_MEMORY
        }
        else
        {
            ipc::fs_errors::IO_ERROR
        };
        reply_with(code, reply);
        return;
    }

    // SAFETY: va was just mapped read-only for one page (MAP_FROM_CAP on the
    // Map-only cap), until the unmap below, past which the value does not
    // live. The client may write the page meanwhile; fatfs reaches it through
    // this value alone.
    let lent = unsafe { shmem::PeerMemory::new(va as *const u8, PAGE_BYTES) };
    // The range was checked against the page above, so the read is whole.
    let copied = lent.read(memory_data_offset, &mut buf);
    // SAFETY: the same reserved page, read above only through `lent`; no Rust
    // reference into it is live.
    let _ = unsafe { syscall::mem_unmap(self_aspace, va, 1) };
    // Drop the rights-restricted sub-cap we derived to satisfy W^X
    // at mem_map. The original src_cap is unaffected and returns to
    // the caller in the reply.
    let _ = syscall::cap_delete(restricted_cap);
    if copied.is_err()
    {
        reply_with(ipc::fs_errors::BAD_MEMORY_OFFSET, reply);
        return;
    }

    let (new_cluster, new_size) =
        match write_file_bytes(node.cluster, node.size, offset, &buf, state, cache, ipc_buf)
        {
            Ok(r) => r,
            Err(e) =>
            {
                reply_with(e.fs_code(), reply);
                return;
            }
        };

    if (new_cluster != node.cluster || new_size != node.size) && node.loc.sector_lba != 0
    {
        if let Err(e) = update_entry_metadata(node.loc, new_cluster, new_size, cache, ipc_buf)
        {
            reply_with(e.fs_code(), reply);
            return;
        }
        nodes.update_size_and_cluster(node_id, new_cluster, new_size);
    }

    let answer = IpcMessage::builder(ipc::fs_errors::SUCCESS)
        .word(0, byte_count as u64)
        .cap(src_cap)
        .build();
    reply.set_or_delete_caps(answer);
}

/// Lazy process-local VA reservation for `FS_WRITE_MEMORY` source-memory-cap
/// mapping. Returns the VA on success, `0` on reserve failure.
fn write_memory_va() -> u64
{
    use std::sync::OnceLock;
    static VA: OnceLock<u64> = OnceLock::new();
    if let Some(v) = VA.get()
    {
        return *v;
    }
    let Ok(range) = std::os::seraph::reserve_pages(1)
    else
    {
        return 0;
    };
    let va = range.va_start();
    let _ = VA.set(va);
    va
}

/// Locate the current process's `AddressSpace` cap, cached.
fn self_aspace_cap() -> Option<u64>
{
    use std::sync::OnceLock;
    static SELF_ASPACE: OnceLock<u64> = OnceLock::new();
    if let Some(c) = SELF_ASPACE.get()
    {
        return Some(*c);
    }
    let info = startup_info();
    let cap = info.self_aspace;
    if cap != 0
    {
        let _ = SELF_ASPACE.set(cap);
    }
    Some(cap).filter(|&c| c != 0)
}

/// `FS_CREATE`: create a new file in a directory. Badge = parent-dir
/// cap (must carry `MUTATE_DIR`). `label[16..32]` = name length, name
/// from word 0. `parent_rights` is the caller's effective rights on
/// the parent dir; the returned cap is attenuated by it. With
/// `CREATE_OPEN` the file is opened in the same request
/// ([`create_and_open`]); `CREATE_OPEN_EXISTING` without it is refused
/// `INVALID_ARGUMENT`, the caps it carried already deleted. Returns what the
/// loop undoes when a create-open's reply is not delivered.
#[expect(
    clippy::too_many_arguments,
    reason = "an entry point that forwards the request and the driver state to \
              `create_entry_common` or `create_and_open` by the request's flags"
)]
fn handle_create_node_cap(
    node_id: NodeId,
    parent_rights: NamespaceRights,
    msg: &IpcMessage,
    state: &mut FatState,
    nodes: &mut NodeTable,
    opens: &Mutex<Opens>,
    cache: &PageCache,
    ep: Ep,
    ipc_buf: *mut u64,
    reply: &mut Reply,
) -> Option<Undo>
{
    let open = msg.label & fs_labels::CREATE_OPEN != 0;
    let existing = msg.label & fs_labels::CREATE_OPEN_EXISTING != 0;
    if open
    {
        create_and_open(
            node_id,
            parent_rights,
            msg,
            state,
            nodes,
            opens,
            cache,
            ep,
            ipc_buf,
            reply,
        )
    }
    else if existing
    {
        reply_err(ipc::fs_errors::INVALID_ARGUMENT, reply);
        None
    }
    else
    {
        create_entry_common(
            node_id,
            parent_rights,
            msg,
            NewEntryKind::File,
            state,
            nodes,
            cache,
            ep,
            ipc_buf,
            reply,
        );
        None
    }
}

/// `FS_MKDIR`: create a new directory in a directory. It takes neither
/// `FS_CREATE` flag: a request carrying one is refused `INVALID_ARGUMENT`.
#[expect(
    clippy::too_many_arguments,
    reason = "a thin entry point that forwards the request and the driver state to \
              `create_entry_common` with the directory kind"
)]
fn handle_mkdir_node_cap(
    node_id: NodeId,
    parent_rights: NamespaceRights,
    msg: &IpcMessage,
    state: &mut FatState,
    nodes: &mut NodeTable,
    cache: &PageCache,
    ep: Ep,
    ipc_buf: *mut u64,
    reply: &mut Reply,
)
{
    if msg.label & (fs_labels::CREATE_OPEN | fs_labels::CREATE_OPEN_EXISTING) != 0
    {
        reply_err(ipc::fs_errors::INVALID_ARGUMENT, reply);
        return;
    }
    create_entry_common(
        node_id,
        parent_rights,
        msg,
        NewEntryKind::Dir,
        state,
        nodes,
        cache,
        ep,
        ipc_buf,
        reply,
    );
}

/// Rights ceiling of a new entry's cap: `STAT | READ | WRITE | EXEC` for a
/// file, every right for a directory (intermediate-directory composition
/// passes every bit through; per-op gating still checks the leaf).
fn new_entry_rights_ceiling(kind: NewEntryKind) -> NamespaceRights
{
    match kind
    {
        NewEntryKind::Dir => NamespaceRights::ALL,
        NewEntryKind::File => NamespaceRights::from_raw(
            namespace_protocol::rights::STAT
                | namespace_protocol::rights::READ
                | namespace_protocol::rights::WRITE
                | namespace_protocol::rights::EXEC,
        ),
    }
}

/// The name an `FS_CREATE` or `FS_MKDIR` carries: `label[16..32]` bytes
/// from word 0. `None` when it is empty, longer than the message, not a
/// valid name (`namespace_protocol::validate_name`), or one no long name
/// can hold (`fat_parse::is_storable_name`).
fn create_name(msg: &IpcMessage) -> Option<&[u8]>
{
    let name_len = ((msg.label >> 16) & 0xFFFF) as usize;
    msg.data_bytes().get(..name_len).filter(|name| {
        !name.is_empty()
            && namespace_protocol::validate_name(name).is_ok()
            && fat_parse::is_storable_name(name)
    })
}

/// Write a new entry `name` of `kind` in the directory at `parent_cluster`:
/// for a directory, first its cluster, holding `.` and `..`. Returns the
/// entry's start cluster (0 for a file, which starts empty) and its on-disk
/// location. A failure leaves no entry and no claimed cluster, except when
/// the entry's last write failed and the device could not be read back
/// ([`dir::InsertFailure::entry_may_exist`]): the device may then hold the
/// entry, so a directory's cluster stays claimed rather than freed under it
/// (services/fs/fat/docs/crash-safety.md § Write ordering). The error is the
/// `fs_errors` code.
fn make_entry(
    state: &mut FatState,
    parent_cluster: u32,
    name: &[u8],
    kind: NewEntryKind,
    cache: &PageCache,
    ipc_buf: *mut u64,
) -> Result<(u32, DirEntryLocation), u64>
{
    let start_cluster = match kind
    {
        NewEntryKind::File => 0u32,
        NewEntryKind::Dir =>
        {
            // The cluster is written while the FAT still holds it free and
            // only then claimed, as a growing directory's is: a failed write
            // changes no FAT entry, so nothing is left to free, and no
            // claimed cluster ever holds an earlier owner's bytes
            // (services/fs/fat/docs/crash-safety.md § Write ordering).
            alloc::find_free_cluster(state, cache, ipc_buf)
                .and_then(|new_cluster| {
                    write_dot_entries(state, new_cluster, parent_cluster, cache, ipc_buf)?;
                    alloc::claim_cluster(state, new_cluster, None, cache, ipc_buf)?;
                    Ok(new_cluster)
                })
                .map_err(FatError::fs_code)?
        }
    };
    insert_entry(
        state,
        parent_cluster,
        name,
        kind,
        start_cluster,
        0,
        cache,
        ipc_buf,
    )
    .map(|loc| (start_cluster, loc))
    .map_err(|failure| {
        if matches!(kind, NewEntryKind::Dir) && !failure.entry_may_exist
        {
            let _ = alloc::free_cluster_chain(state, start_cluster, cache, ipc_buf);
        }
        failure.error.fs_code()
    })
}

/// A plain `FS_CREATE` or an `FS_MKDIR`: write the entry and reply with a
/// node cap on it.
#[expect(
    clippy::too_many_arguments,
    reason = "the request, the parent node and its rights, the entry kind, and the driver state \
              creation writes through"
)]
fn create_entry_common(
    node_id: NodeId,
    parent_rights: NamespaceRights,
    msg: &IpcMessage,
    kind: NewEntryKind,
    state: &mut FatState,
    nodes: &mut NodeTable,
    cache: &PageCache,
    ep: Ep,
    ipc_buf: *mut u64,
    reply: &mut Reply,
)
{
    // Cap-monotonic attenuation: the child cap carries at most the
    // intersection of the caller's parent rights and the kind ceiling that
    // `backend::lookup` applies on a re-walk. The rights are settled before
    // anything reaches the disk: an empty set (a file created through a
    // parent with none of the file rights) is refused, since a cap with no
    // rights could do nothing (services/fs/docs/fs-driver-protocol.md
    // § Label 13: `FS_CREATE`).
    let child_rights = parent_rights.intersect(new_entry_rights_ceiling(kind));
    if child_rights.is_empty()
    {
        reply_err(ipc::fs_errors::PERMISSION_DENIED, reply);
        return;
    }
    let parent_cluster = match resolve_dir_cluster(node_id, state, nodes)
    {
        Ok(cluster) => cluster,
        Err(code) =>
        {
            reply_err(code, reply);
            return;
        }
    };
    let Some(name) = create_name(msg)
    else
    {
        reply_err(ipc::fs_errors::INVALID_ARGUMENT, reply);
        return;
    };
    // The node's slot is taken before the entry is written, so a node table
    // that cannot grow refuses the create with no entry made.
    if let Err(code) = nodes.reserve()
    {
        reply_err(code, reply);
        return;
    }
    let (start_cluster, loc) = match make_entry(state, parent_cluster, name, kind, cache, ipc_buf)
    {
        Ok(made) => made,
        Err(code) =>
        {
            reply_err(code, reply);
            return;
        }
    };
    let kind_for_node = match kind
    {
        NewEntryKind::File => NodeKind::File,
        NewEntryKind::Dir => NodeKind::Dir,
    };
    // The reservation leaves room, so the allocation does not fail.
    let Some(new_node_id) = nodes.alloc_for_dispatch(backend::FatNode {
        cluster: start_cluster,
        size: 0,
        kind: kind_for_node,
        loc,
    })
    else
    {
        reply_err(ipc::fs_errors::TOO_MANY_OPEN, reply);
        return;
    };
    let badge = pack_badge(new_node_id, child_rights);
    let Ok(new_cap) = syscall::cap_derive_badge(ep.mint, syscall::RIGHTS_EP_SEND_GRANT, badge)
    else
    {
        reply_err(ipc::fs_errors::IO_ERROR, reply);
        return;
    };

    let answer = IpcMessage::builder(ipc::fs_errors::SUCCESS)
        .word(0, kind_for_node as u64)
        .cap(new_cap)
        .build();
    reply.set_or_delete_caps(answer);
}

/// `FS_CREATE` with `CREATE_OPEN` (services/fs/docs/fs-driver-protocol.md
/// § Label 13): create the file and open it in the session the request's
/// `caps[0]` names, or, with `CREATE_OPEN_EXISTING`, open the file of that
/// name when the directory holds one. Everything that can refuse the open
/// (the session cap, the name, the session's room and page, the open's
/// record, the node table's slot, the open cap) is settled before the entry
/// is written ([`prepare_create_open`]), so a refused open leaves no entry. A
/// failed write closes the open. The success reply rides the loop's next
/// receive; one the client cannot take has the loop close the open (the
/// returned [`Undo::Open`]), and the entry stays, as after a plain
/// `FS_CREATE` whose client died.
#[expect(
    clippy::too_many_arguments,
    reason = "the request, the parent node and its rights, and the driver state a create and \
              an open touch (FAT state, node table, opens, endpoint caps, cache, IPC buffer)"
)]
fn create_and_open(
    node_id: NodeId,
    parent_rights: NamespaceRights,
    msg: &IpcMessage,
    state: &mut FatState,
    nodes: &mut NodeTable,
    opens: &Mutex<Opens>,
    cache: &PageCache,
    ep: Ep,
    ipc_buf: *mut u64,
    reply: &mut Reply,
) -> Option<Undo>
{
    let prepared = prepare_create_open(
        node_id,
        parent_rights,
        msg,
        state,
        nodes,
        opens,
        cache,
        ep,
        reply,
    )?;
    // Closing the open deletes its release SEND.
    let mut refuse = |code: u64| {
        let _ = syscall::cap_delete(prepared.open_cap);
        opens
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .close(OpenRef(prepared.id), cache);
        reply_err(code, reply);
    };
    let open_existing = (msg.label & fs_labels::CREATE_OPEN_EXISTING != 0).then_some(parent_rights);
    let node = match file_to_open(
        open_existing,
        prepared.parent_cluster,
        prepared.name,
        state,
        cache,
        ipc_buf,
    )
    {
        Ok(node) => node,
        Err(code) =>
        {
            refuse(code);
            return None;
        }
    };
    // The reservation leaves room, so the allocation does not fail.
    let Some(file_node) = nodes.alloc_for_dispatch(node)
    else
    {
        refuse(ipc::fs_errors::TOO_MANY_OPEN);
        return None;
    };
    opens
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .set_node(OpenRef(prepared.id), file_node);
    // A file the table already held keeps its node, whose size is the
    // current one; the entry's may predate a write.
    let size = nodes.get(file_node).map_or(node.size, |held| held.size);
    let answer = IpcMessage::builder(ipc::fs_errors::SUCCESS)
        .word(0, NodeKind::File as u64)
        .word(1, u64::from(size))
        .cap(prepared.open_cap)
        .build();
    reply.set_or_delete_caps(answer);
    Some(Undo::Open(OpenRef(prepared.id)))
}

/// What [`prepare_create_open`] settled before a create that opens its file
/// writes anything: the parent directory's cluster, the validated name (in
/// the request), the open's id, and its open cap.
struct PreparedCreateOpen<'a>
{
    parent_cluster: u32,
    name: &'a [u8],
    id: u64,
    open_cap: u64,
}

/// The steps of [`create_and_open`] that can refuse the open, in the order
/// fs-driver-protocol.md § Label 13 lists their refusals: the rights the open
/// cap would carry, the session cap, the parent directory, the name, the
/// open's record in the session ([`record_open`], which names the root until
/// the file's node exists), the node table's slot, and the open cap. On a
/// refusal the request's caps are deleted, an open already recorded is
/// closed, the refusal is replied, and `None` returned.
#[expect(
    clippy::too_many_arguments,
    reason = "the request, the parent node and its rights, and the driver state an open's \
              record touches (FAT state, node table, opens, endpoint caps, cache, IPC buffer)"
)]
fn prepare_create_open<'a>(
    node_id: NodeId,
    parent_rights: NamespaceRights,
    msg: &'a IpcMessage,
    state: &FatState,
    nodes: &mut NodeTable,
    opens: &Mutex<Opens>,
    cache: &PageCache,
    ep: Ep,
    reply: &mut Reply,
) -> Option<PreparedCreateOpen<'a>>
{
    let opcode = fs_labels::FS_CREATE;
    // The open cap carries the rights a node cap on the new file would.
    let rights = parent_rights.intersect(new_entry_rights_ceiling(NewEntryKind::File));
    if rights.is_empty()
    {
        reply_dropping_caps(msg, opcode, ipc::fs_errors::PERMISSION_DENIED, reply);
        return None;
    }
    let (session, release_send) = match request_session(msg, ep.receive)
    {
        Ok(session) => session,
        Err(code) =>
        {
            reply_dropping_caps(msg, opcode, code, reply);
            return None;
        }
    };
    // The open names the root until the file's node exists; no request can
    // reach it before then, since its cap is not handed out yet.
    let open = OpenRequest {
        node_id: NodeId::ROOT,
        rights,
        service: ep.mint,
        release_send,
    };
    let parent_cluster = match resolve_dir_cluster(node_id, state, nodes)
    {
        Ok(cluster) => cluster,
        Err(code) =>
        {
            reply_err(open.refuse(code), reply);
            return None;
        }
    };
    let Some(name) = create_name(msg)
    else
    {
        reply_err(open.refuse(ipc::fs_errors::INVALID_ARGUMENT), reply);
        return None;
    };
    let id = match record_open(session, open, opens, cache)
    {
        Ok(id) => id,
        Err(code) =>
        {
            reply_err(code, reply);
            return None;
        }
    };
    let refused = match nodes.reserve()
    {
        Ok(()) => open.mint(id).ok_or(ipc::fs_errors::IO_ERROR),
        Err(code) => Err(code),
    };
    match refused
    {
        Ok(open_cap) => Some(PreparedCreateOpen {
            parent_cluster,
            name,
            id,
            open_cap,
        }),
        Err(code) =>
        {
            // Closing the open deletes its release SEND.
            opens
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .close(OpenRef(id), cache);
            reply_err(code, reply);
            None
        }
    }
}

/// The node a create that opens its file opens. `open_existing` holds the
/// parent cap's rights when the request carries `CREATE_OPEN_EXISTING`: the
/// file `name` names in the directory at `parent_cluster` is then opened when
/// the directory holds one (`IS_A_DIRECTORY` for a directory, and
/// `PERMISSION_DENIED` when those rights lack `LOOKUP`, without which no
/// request resolves a name in the directory). Otherwise the node is a new
/// entry, written by [`make_entry`]. The error is the `fs_errors` code to
/// answer: a directory that could not be read answers its read's error
/// rather than falling into a create.
fn file_to_open(
    open_existing: Option<NamespaceRights>,
    parent_cluster: u32,
    name: &[u8],
    state: &mut FatState,
    cache: &PageCache,
    ipc_buf: *mut u64,
) -> Result<backend::FatNode, u64>
{
    // A directory that could not be read is an error, never "absent": a
    // create past an entry that could not be read would make a duplicate.
    let found = match open_existing
    {
        Some(rights) => find_in_directory(parent_cluster, name, state, cache, ipc_buf)
            .map_err(FatError::fs_code)?
            .map(|found| (rights, found)),
        None => None,
    };
    match found
    {
        Some((rights, _)) if !rights.contains(namespace_protocol::rights::LOOKUP) =>
        {
            Err(ipc::fs_errors::PERMISSION_DENIED)
        }
        Some((_, (entry, _))) if FatfsBackend::entry_kind(&entry) == NodeKind::Dir =>
        {
            Err(ipc::fs_errors::IS_A_DIRECTORY)
        }
        Some((_, (entry, loc))) => Ok(backend::FatNode {
            cluster: entry.cluster,
            size: entry.size,
            kind: NodeKind::File,
            loc,
        }),
        None =>
        {
            let (cluster, loc) = make_entry(
                state,
                parent_cluster,
                name,
                NewEntryKind::File,
                cache,
                ipc_buf,
            )?;
            Ok(backend::FatNode {
                cluster,
                size: 0,
                kind: NodeKind::File,
                loc,
            })
        }
    }
}

/// `FS_REMOVE`: unlink a file or empty directory. Badge = parent-dir
/// cap (must carry `MUTATE_DIR`). Name in label[16..32] + data bytes.
#[expect(
    clippy::too_many_arguments,
    reason = "each argument is state the handler reads or the reply slot it answers through"
)]
fn handle_remove_node_cap(
    node_id: NodeId,
    msg: &IpcMessage,
    state: &mut FatState,
    nodes: &mut NodeTable,
    cache: &PageCache,
    ipc_buf: *mut u64,
    reply: &mut Reply,
    service: u64,
)
{
    let parent_cluster = match resolve_dir_cluster(node_id, state, nodes)
    {
        Ok(cluster) => cluster,
        Err(code) =>
        {
            reply_err_now(code, reply, service, ipc_buf);
            return;
        }
    };
    let name_len = ((msg.label >> 16) & 0xFFFF) as usize;
    let Some(name) = msg.data_bytes().get(..name_len).filter(|_| name_len != 0)
    else
    {
        reply_err_now(ipc::fs_errors::INVALID_ARGUMENT, reply, service, ipc_buf);
        return;
    };

    let (entry, removed_loc) =
        match dir::find_in_directory(parent_cluster, name, state, cache, ipc_buf)
        {
            Ok(Some(found)) => found,
            Ok(None) =>
            {
                reply_err_now(ipc::fs_errors::NOT_FOUND, reply, service, ipc_buf);
                return;
            }
            Err(e) =>
            {
                reply_err_now(e.fs_code(), reply, service, ipc_buf);
                return;
            }
        };
    let is_dir = entry.attr & 0x10 != 0;
    if is_dir
    {
        match directory_is_empty(state, entry.cluster, cache, ipc_buf)
        {
            Ok(true) =>
            {}
            Ok(false) =>
            {
                reply_err_now(ipc::fs_errors::NOT_EMPTY, reply, service, ipc_buf);
                return;
            }
            Err(e) =>
            {
                reply_err_now(e.fs_code(), reply, service, ipc_buf);
                return;
            }
        }
    }

    // A failed removal is settled by where it left the 8.3 slot
    // (services/fs/docs/fs-driver-protocol.md § Label 14: `FS_REMOVE`).
    let removed = match remove_entry(state, parent_cluster, name, cache, ipc_buf)
    {
        Ok(r) => r,
        Err(failure) => match failed_removal_state(&failure, removed_loc, cache, ipc_buf)
        {
            DeviceSlotState::Live =>
            {
                restore_lfn_slots(&failure, removed_loc, cache, ipc_buf);
                reply_err_now(failure.error.fs_code(), reply, service, ipc_buf);
                return;
            }
            DeviceSlotState::Deleted => RemovedEntry {
                start_cluster: entry.cluster,
            },
            DeviceSlotState::Unreadable(e) =>
            {
                nodes.invalidate_for_loc(removed_loc);
                reply_err_now(e.fs_code(), reply, service, ipc_buf);
                return;
            }
        },
    };

    if let Err(e) = free_entry_data(state, &removed, cache, ipc_buf)
    {
        nodes.invalidate_for_loc(removed_loc);
        reply_err_now(e.fs_code(), reply, service, ipc_buf);
        return;
    }

    // Slot-keyed invalidation: NodeTable now dedupes by
    // `DirEntryLocation`, so a stale node for this slot must be
    // dropped before a later FS_CREATE lands here and reuses the
    // slot's bytes.
    let _ = removed;
    nodes.invalidate_for_loc(removed_loc);

    let reply_msg = IpcMessage::new(ipc::fs_errors::SUCCESS);
    reply_now(reply_msg, reply, service, ipc_buf);
}

/// Where a failed removal of the entry whose 8.3 slot is `sfn_loc` left
/// that slot. The removal writes the 8.3 slot last and stops at its first
/// failure, so the slot is still live unless its own write was the one that
/// failed and reached the device; only then is the device read, past the
/// cache, to tell ([`dir::device_slot_state`]). A write that failed for
/// want of the driver's memory ([`FatError::NoMemory`]) changed neither the
/// cache nor the device ([`PageCache::write_run`]).
fn failed_removal_state(
    failure: &dir::RemoveFailure,
    sfn_loc: dir::DirEntryLocation,
    cache: &PageCache,
    ipc_buf: *mut u64,
) -> DeviceSlotState
{
    if failure.error != FatError::NoMemory
        && failure
            .touched
            .last()
            .is_some_and(|slot| slot.loc == sfn_loc)
    {
        dir::device_slot_state(sfn_loc, cache, ipc_buf)
    }
    else
    {
        DeviceSlotState::Live
    }
}

/// Put back the LFN slots a failed removal of the entry whose 8.3 slot is
/// `sfn_loc` marked, so an entry the device still holds keeps its long
/// name. The 8.3 slot itself is left as the device holds it. Best-effort:
/// a slot that cannot be restored stays marked, leaving the entry visible
/// only under its short alias (services/fs/fat/docs/crash-safety.md).
fn restore_lfn_slots(
    failure: &dir::RemoveFailure,
    sfn_loc: dir::DirEntryLocation,
    cache: &PageCache,
    ipc_buf: *mut u64,
)
{
    // One slot at a time, so the restore takes no heap: it runs after a
    // failure that may be the heap's own.
    let mut restored = true;
    for slot in failure.touched.iter().filter(|slot| slot.loc != sfn_loc)
    {
        restored &=
            dir::restore_slot_first_bytes(core::slice::from_ref(slot), cache, ipc_buf).is_ok();
    }
    if !restored
    {
        std::os::seraph::log!(warn: "could not restore an LFN slot after a failed removal");
    }
}

/// The source and destination names of an `FS_RENAME` request, or `None`
/// when the request is malformed: a length of zero, a name past the data, an
/// invalid name, or a destination FAT cannot store. A source no long name can
/// hold names no entry, so it is answered `NOT_FOUND` by the lookup.
fn rename_names(msg: &IpcMessage) -> Option<(&[u8], &[u8])>
{
    #[expect(
        clippy::cast_possible_truncation,
        reason = "fatfs builds only for 64-bit targets, where `usize` holds every `u64`; both \
                  lengths are bounded below"
    )]
    let (src_len, dst_len) = (msg.word(0) as usize, msg.word(1) as usize);
    // Words 0 and 1 hold the lengths (16 bytes); the names follow from word
    // 2. Both lengths are client words: a name past the data is refused.
    let names = msg.data_bytes().get(16..).unwrap_or_default();
    let (src_name, dst_name) = names.split_at_checked(src_len).and_then(|(src, rest)| {
        (src_len != 0 && dst_len != 0).then_some((src, rest.get(..dst_len)?))
    })?;
    let valid = namespace_protocol::validate_name(src_name).is_ok()
        && namespace_protocol::validate_name(dst_name).is_ok()
        && fat_parse::is_storable_name(dst_name);
    valid.then_some((src_name, dst_name))
}

/// `FS_RENAME`: rename an entry within a single directory.
#[expect(
    clippy::too_many_arguments,
    reason = "each argument is state the handler reads or the reply slot it answers through"
)]
fn handle_rename_node_cap(
    node_id: NodeId,
    msg: &IpcMessage,
    state: &mut FatState,
    nodes: &mut NodeTable,
    cache: &PageCache,
    ipc_buf: *mut u64,
    reply: &mut Reply,
    service: u64,
)
{
    let parent_cluster = match resolve_dir_cluster(node_id, state, nodes)
    {
        Ok(cluster) => cluster,
        Err(code) =>
        {
            reply_err_now(code, reply, service, ipc_buf);
            return;
        }
    };
    let Some((src_name, dst_name)) = rename_names(msg)
    else
    {
        reply_err_now(ipc::fs_errors::INVALID_ARGUMENT, reply, service, ipc_buf);
        return;
    };

    let (entry, src_loc) =
        match dir::find_in_directory(parent_cluster, src_name, state, cache, ipc_buf)
        {
            Ok(Some(found)) => found,
            Ok(None) =>
            {
                reply_err_now(ipc::fs_errors::NOT_FOUND, reply, service, ipc_buf);
                return;
            }
            Err(e) =>
            {
                reply_err_now(e.fs_code(), reply, service, ipc_buf);
                return;
            }
        };

    let kind = if entry.attr & 0x10 != 0
    {
        NewEntryKind::Dir
    }
    else
    {
        NewEntryKind::File
    };

    // The destination's node is reserved before its entry is written, so a
    // table that cannot grow refuses the rename with nothing changed, and the
    // renamed path is warm (`backend::NodeTable`, Invariant).
    if let Err(code) = nodes.reserve()
    {
        reply_err_now(code, reply, service, ipc_buf);
        return;
    }

    // Non-atomic: insert destination first, then unlink source.
    // Documented in services/fs/fat/docs/crash-safety.md.
    let dst_loc = match insert_entry(
        state,
        parent_cluster,
        dst_name,
        kind,
        entry.cluster,
        entry.size,
        cache,
        ipc_buf,
    )
    {
        Ok(loc) => loc,
        Err(failure) =>
        {
            reply_err_now(failure.error.fs_code(), reply, service, ipc_buf);
            return;
        }
    };
    if let Err(failure) = remove_entry(state, parent_cluster, src_name, cache, ipc_buf)
    {
        // Settled by where the removal left the source's 8.3 slot
        // (services/fs/docs/fs-driver-protocol.md § Label 16: `FS_RENAME`).
        match failed_removal_state(&failure, src_loc, cache, ipc_buf)
        {
            DeviceSlotState::Live =>
            {
                // The source survives: undo the rename, the destination's
                // run first, so a failure part-way leaves at worst both
                // names, never neither.
                if remove_entry(state, parent_cluster, dst_name, cache, ipc_buf).is_err()
                {
                    std::os::seraph::log!(warn: "could not undo a failed rename's destination");
                }
                restore_lfn_slots(&failure, src_loc, cache, ipc_buf);
                reply_err_now(failure.error.fs_code(), reply, service, ipc_buf);
                return;
            }
            DeviceSlotState::Deleted =>
            {}
            DeviceSlotState::Unreadable(e) =>
            {
                nodes.invalidate_for_loc(src_loc);
                reply_err_now(e.fs_code(), reply, service, ipc_buf);
                return;
            }
        }
    }

    // Drop any cached node referencing the now-deleted source slot.
    // A later FS_WRITE through a held source cap would otherwise
    // patch a `0xE5`-marked entry.
    nodes.invalidate_for_loc(src_loc);
    // The reservation leaves room, so the destination's node is minted.
    let _ = nodes.alloc_for_dispatch(backend::FatNode {
        cluster: entry.cluster,
        size: entry.size,
        kind: match kind
        {
            NewEntryKind::File => NodeKind::File,
            NewEntryKind::Dir => NodeKind::Dir,
        },
        loc: dst_loc,
    });

    let reply_msg = IpcMessage::new(ipc::fs_errors::SUCCESS);
    reply_now(reply_msg, reply, service, ipc_buf);
}

/// `FS_TRUNCATE`: shrink a file to a new length.
///
/// Badge = file node cap or open cap (must carry `WRITE`), `node_id` the
/// node either names. `data[0]` = new length.
/// v1 supports only `new_len == 0`; non-zero replies `IO_ERROR` so
/// the wire shape is forward-compatible with later extend-with-
/// zero-fill semantics tracked by the `ruststd::fs` completeness-gaps
/// Issue.
fn handle_truncate(
    node_id: NodeId,
    msg: &IpcMessage,
    state: &mut FatState,
    nodes: &mut NodeTable,
    cache: &PageCache,
    ipc_buf: *mut u64,
    reply: &mut Reply,
)
{
    let Some(node) = nodes.get(node_id)
    else
    {
        reply_err(ipc::fs_errors::INVALID_BADGE, reply);
        return;
    };
    if node.kind != NodeKind::File
    {
        reply_err(ipc::fs_errors::IS_A_DIRECTORY, reply);
        return;
    }
    let new_len = msg.word(0);
    if new_len != 0
    {
        // v1: only size=0 is supported. Non-zero is the extend-with-
        // zero-fill case which needs new allocator work.
        reply_err(ipc::fs_errors::IO_ERROR, reply);
        return;
    }

    // Detach the chain before freeing it, as FS_REMOVE does: patch the
    // directory entry and the node to first cluster 0, size 0, then free
    // the old chain. A failed free then leaves only an orphan chain, never
    // a live entry on freed clusters that a later allocation would hand to
    // another file (services/fs/fat/docs/crash-safety.md).
    let old_cluster = node.cluster;
    let entry_loc = node.loc;

    if entry_loc.sector_lba != 0
        && let Err(e) = update_entry_metadata(entry_loc, 0, 0, cache, ipc_buf)
    {
        reply_err(e.fs_code(), reply);
        return;
    }
    nodes.update_size_and_cluster(node_id, 0, 0);

    if old_cluster >= 2
        && let Err(e) = alloc::free_cluster_chain(state, old_cluster, cache, ipc_buf)
    {
        reply_err(e.fs_code(), reply);
        return;
    }

    reply.set_status(ipc::fs_errors::SUCCESS);
}
