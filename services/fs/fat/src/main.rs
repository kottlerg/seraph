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
//! session, which holds the pages that open was lent, and resolves to its node
//! for the stateless file ops. A session keeps one liveness Notification for
//! all its opens, and ends, with them, once its client holds no copy of it
//! (`fs_session::sessions::Sessions::sweep_sessions`), at the latest when
//! memmgr signals the end of a donation (module docs, Session end), or when
//! vfsd ends the per-session endpoint it was started on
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
//! refuses a page ([`cache::PageCache::release_idle_pages`]), and the page
//! each session keeps for its next read (`Sessions::release_kept`), and goes on
//! serving; the cache grows again on demand, within what memmgr grants. The
//! service loop receives on the service endpoint, so a revocation of its
//! receive cap ends the driver at its next receive.
//!
//! Helper start: the pressure thread and the donation-end thread are each
//! spawned through `std::os::seraph::thread::BuilderExt::spawn_backed`,
//! whose spawn returns only once the new thread has touched
//! [`HELPER_STACK_TOUCH_BYTES`] of its demand-paged stack; `main` enters
//! the service loop, and so answers `FS_MOUNT`, after every spawn has
//! returned. A helper acts when memory is short, and the first touch of a
//! thread's stack takes pages from memmgr, so each takes its stack pages at
//! start, before the driver serves, and needs no new memory to start acting.
//! A helper whose spawn failed is not waited for.
//!
//! Reaper: a client derives what it likes from its cap on a lent page and its
//! copy of a liveness cap, so a dispatching thread makes at most
//! `fs_session::ends::FIRST_CALLS` calls to end such caps for one request or
//! sweep, and the reaper thread (`fs_session::ends`) ends the rest. fatfs does
//! not start without it, and it too holds its stack pages once its start
//! returns (`cap_reaper::Reaper::start`). No request waits for it: a page it
//! has yet to end stays charged to its client's node.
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
//! ([`cache::PageCache::write_run`]), so a read through any cap finds the
//! bytes of the last write; a page `FS_READ_MEMORY` lent holds a copy, and
//! keeps the bytes of its read. FAT-entry mutations invalidate the per-`FatState`
//! private `cached_fat_sector` to prevent stale FAT chain walks.
//! Crash window discussion lives in
//! `services/fs/fat/docs/crash-safety.md`.

mod alloc;
mod backend;
mod bpb;
mod cache;
mod charge;
mod dir;
mod fat;
mod file;
mod held;

use core::num::NonZeroU64;
use std::os::seraph::thread::BuilderExt;
use std::os::seraph::{MemoryPressure, ObjectGrant, StartupInfo, startup_info};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use alloc::{FatError, allocate_cluster, release_added};
use backend::{FatfsBackend, NodeTable};
use bpb::{FatState, MAX_SECTOR_SIZE};
use cache::PageCache;
use charge::{ChargedPages, SESSION_REQUEST_SLOTS};
use dir::{
    DeviceSlotState, DirEntryLocation, NewEntryKind, RemovedEntry, directory_is_empty,
    find_in_directory, free_entry_data, insert_entry, remove_entry, update_entry_metadata,
    write_dot_entries,
};
use fat::{chain_next, next_cluster, read_file_data};
use fat_parse::file_write;
use file::{Opens, ReadState};
use fs_session::charged::{Held, PageWindow};
use fs_session::donation::{spawn_donation_end_thread, take_sweep, wake_loop};
use fs_session::endpoints::{
    ENDPOINTS_PER_SET, Endpoints, MAX_ENDPOINT_SETS, MAX_SESSION_ENDPOINTS,
    Refusal as EndpointRefusal, index_in_set, set_of, slot_at, tag_of,
};
use fs_session::lent::{self, Lent, LentBytes};
use fs_session::request::{
    OpenRequest, Started, lend_page, record_open, request_session, start_session, sweep_sessions,
};
use fs_session::sweep::SweepSchedule;
use fs_session::tally::{Counts, Limits, Tally};
use ipc::fs_labels::{EndpointOp, EndpointRequest};
use ipc::gate::Admitted;
use ipc::serve::{Reply, next_request};
use ipc::wait_set::WaitSet;
use ipc::{IpcMessage, fs_labels};
use namespace_protocol::driver::{self, CreateOpen, DriverOp, Holder, WriteAt, WriteMemory};
use namespace_protocol::{
    NamespaceRights, NodeId, NodeKind, NodeRequest, OpenRef, pack as pack_badge,
};
use syscall_abi::{PAGE_SIZE, RIGHTS_MEM_MAP};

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
    /// The receive cap of the service endpoint.
    receive: u64,
    /// An unbadged `SEND|GRANT|IDENTIFY` on the service endpoint, which every
    /// cap the driver mints there derives from.
    mint: u64,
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

    // What each client holds of the driver, bounded by the machine's RAM.
    let tally = u16::try_from(MAX_SESSION_ENDPOINTS)
        .ok()
        .and_then(|last| Tally::new(Limits::for_ram(ram_pages), last));
    let Some(tally) = tally
    else
    {
        std::os::seraph::log!(error: "the clients' tally was refused");
        setup_failed();
    };
    let Ok(ends) = fs_session::ends::start("fatfs-reaper", tally)
    else
    {
        std::os::seraph::log!(error: "the reaper thread was refused");
        setup_failed();
    };
    let nodes = NodeTable::new(ChargedPages::new(window(), charge_node, cache), ram_pages);
    // A page a session keeps between reads goes back under memory pressure
    // ([`release_under_pressure`]).
    let opens = Mutex::new(
        Opens::new(
            Held::new(window(), ends),
            ChargedPages::new(window(), charge_node, cache),
        )
        .keeping(),
    );

    spawn_pressure_thread(caps.mint);
    spawn_donation_end_thread::<HELPER_STACK_TOUCH_BYTES>("fatfs-donation-end", caps.mint);

    // The per-session endpoints' table, and the wake a receive thread sends
    // the service loop when its request found the block device gone (module
    // docs, Dispatch).
    let Some(endpoints) = Endpoints::new()
    else
    {
        std::os::seraph::log!(error: "the endpoint table was refused");
        setup_failed();
    };
    let Ok(wake) = syscall::cap_derive(caps.mint, syscall::RIGHTS_EP_SEND)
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
/// call and a log line go down. Each helper's stack is demand-paged, and this lies within the
/// stack's first demand chunk, which the thread's first instruction backs
/// (`std::os::seraph::thread::MAX_STACK_TOUCH_BYTES`).
const HELPER_STACK_TOUCH_BYTES: usize = 32 * 1024;

// ── Memory pressure ────────────────────────────────────────────────────────

/// Set by the pressure thread when memmgr's level turns `Low` or
/// `Critical`; a dispatching thread takes it after its turn's reply
/// ([`release_under_pressure`]).
static RELEASE_PENDING: AtomicBool = AtomicBool::new(false);

/// Start the pressure thread (module docs, Memory pressure) on an unbadged
/// SEND derived from `mint`. Logged and skipped when the process is not
/// registered for pressure or the cap or the thread cannot be had: the cache
/// is then kept whatever the level, since the level is advisory.
fn spawn_pressure_thread(mint: u64)
{
    if std::os::seraph::memory_pressure_notification().is_none()
    {
        std::os::seraph::log!(
            warn: "not registered for memory pressure"
        );
        return;
    }
    let Ok(wake) = syscall::cap_derive(mint, syscall::RIGHTS_EP_SEND)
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
/// wait fails, or when the wake fails, as it does once vfsd has ended the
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
/// cache's idle pages ([`PageCache::release_idle_pages`]) and the page each
/// session keeps for its next read. Run by a dispatching thread between turns.
fn release_under_pressure(opens: &Mutex<Opens>, cache: &PageCache, ipc_buf: *mut u64)
{
    let Some(level @ (MemoryPressure::Low | MemoryPressure::Critical)) =
        std::os::seraph::memory_pressure()
    else
    {
        return;
    };
    opens
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .release_kept();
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
    if round.cap_count < 3 || !round.done
    {
        return None;
    }
    Some(FatCaps {
        block_dev: round.caps[0],
        receive: round.caps[1],
        mint: round.caps[2],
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
    let msg = IpcMessage::new(ipc::blk_labels::BLK_GET_GEOMETRY);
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
    /// An unbadged cap with `SEND`, `GRANT` and `IDENTIFY` on the endpoint,
    /// which every cap the driver mints for a request on it derives from.
    mint: u64,
    /// The tag of the filesystem sessions started on it: zero for the
    /// service endpoint (`fs_session::endpoints::tag_of`).
    tag: u64,
}

impl Ep
{
    /// The driver's service endpoint.
    const fn service(caps: &FatCaps) -> Self
    {
        Self {
            receive: caps.receive,
            mint: caps.mint,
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
    /// The wait set of each set of per-session endpoints, made when its first
    /// endpoint is added; each is served by one receive thread
    /// ([`set_loop`]).
    sets: EndpointSets,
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
            sets: core::array::from_fn(|_| WaitSet::default()),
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
    /// Taken inside the driver lock, by the dispatching thread alone; the
    /// session steps (`fs_session::request`) lock and unlock it themselves.
    opens: Mutex<Opens>,
    cache: &'static PageCache,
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
        settle_pending(&mut pending, &reply, &sh.opens);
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
/// driver lock: a session sweep the donation-end thread marked (module docs,
/// Session end), a release the pressure thread marked (module docs,
/// Memory pressure), and a batch of the node holds ended endpoints left
/// ([`NodeTable::drain`]). Each sends the thread's reply first, through `ep`,
/// and settles its undo.
fn between_turns(
    sh: &Shared,
    d: &mut Dispatch,
    ep: Ep,
    reply: &mut Reply,
    pending: &mut Option<Undo>,
    ipc_buf: *mut u64,
)
{
    if take_sweep()
    {
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        unsafe { reply.flush(ep.receive, ipc_buf) };
        settle_pending(pending, reply, &sh.opens);
        sweep_sessions(&sh.opens, &mut d.sweeps);
    }
    if RELEASE_PENDING.swap(false, Ordering::AcqRel)
    {
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        unsafe { reply.flush(ep.receive, ipc_buf) };
        settle_pending(pending, reply, &sh.opens);
        release_under_pressure(&sh.opens, sh.cache, ipc_buf);
    }
    if d.nodes.has_drain()
    {
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        unsafe { reply.flush(ep.receive, ipc_buf) };
        settle_pending(pending, reply, &sh.opens);
        d.nodes.drain();
    }
}

/// A receive thread of the per-session endpoints in the wait set of index
/// `index`: wait for one to be called, then, under the driver lock, find it,
/// take its call with a receive that does not block, serve it, answer it, and do
/// the work between turns ([`between_turns`]). An endpoint ended since the set
/// reported it is not served, and neither is one whose caller left before the
/// receive, or whose receive side vfsd has revoked. That one is still a member,
/// reported for as long as a call is queued on it, so a stray set is replaced
/// ([`renew_set`]) as soon as it reports, and while memory is short to replace
/// it, the thread sleeps [`RENEW_BACKOFF`] with the lock free before each report
/// it serves. A request that found the block device gone wakes the service loop,
/// which ends the driver (module docs, Dispatch), and the thread ends.
/// A wait or a receive that fails goes to the guard, which paces the next one
/// and ends the driver when the failure lasts (docs/ipc-design.md §
/// Receive-Failure Policy): the set reports a waiting caller again at once,
/// so a receive that keeps failing would otherwise spin. One thread's end
/// alone would leave the set's endpoints unserved.
fn set_loop(sh: &'static Shared, index: usize) -> !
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
    let mut waited = set_now(&sh.lock().sets, index);
    loop
    {
        let token = match syscall::wait_set_wait(waited)
        {
            Ok(token) => token,
            Err(e) =>
            {
                let now = set_now(&sh.lock().sets, index);
                // A set that was replaced ended the wait on it.
                if now == waited
                {
                    guard.on_failure(e);
                }
                waited = now;
                continue;
            }
        };
        let mut d = sh.lock();
        let renewed = {
            let dispatch = &mut *d;
            renew_set(&mut dispatch.sets, index, &dispatch.endpoints)
        };
        if !renewed
        {
            drop(d);
            std::thread::sleep(RENEW_BACKOFF);
            d = sh.lock();
        }
        waited = set_now(&d.sets, index);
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
        let msg = match unsafe { ipc::ipc_try_recv(ep.receive, ipc_buf) }
        {
            Ok(msg) => msg,
            // The caller left before the receive.
            Err(e) if e == syscall_abi::SyscallError::WouldBlock as i64 => continue,
            // vfsd revoked the receive side, and its end is to come.
            Err(e) if e == syscall_abi::SyscallError::InvalidCapability as i64 =>
            {
                guard.on_success();
                if let Some(set) = d.sets.get_mut(index)
                {
                    set.mark_stray();
                }
                continue;
            }
            Err(e) =>
            {
                // With the lock free, as in the service loop: the guard
                // sleeps, and at a wedge ends the driver.
                drop(d);
                guard.on_failure(e);
                continue;
            }
        };
        guard.on_success();
        serve(&msg, ep, &mut d, sh, ipc_buf, &mut reply, &mut pending);
        // The slot sends alone, so the endpoint is not read.
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        unsafe { reply.flush(ep.receive, ipc_buf) };
        settle_pending(&mut pending, &reply, &sh.opens);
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

/// Serve one request that came in on `ep`, under the driver lock `d`: pass it
/// through the request gate on `namespace_protocol::driver::TABLE`, which
/// checks its label, its badge's kind and rights and its word and capability
/// counts, then match the admitted operation. Its badge ([`driver::holder`])
/// names one of:
/// - The un-badged service SEND, admitted here on the service endpoint alone:
///   vfsd's `FS_MOUNT`, its BPB-validation probe; `FS_UNMOUNT`
///   ([`handle_unmount`]); and the per-session endpoint requests
///   ([`handle_session_endpoint`]).
/// - A node, resolved through `NodeTable`: the `NS_*` requests, dispatched
///   via the protocol crate, minting on `ep`; `FS_SESSION`, `FS_OPEN`, the
///   stateless file ops (`FS_READ`, `FS_WRITE`, `FS_WRITE_MEMORY`,
///   `FS_TRUNCATE`), and directory mutation (`FS_CREATE`, `FS_REMOVE`,
///   `FS_MKDIR`, `FS_RENAME`).
/// - An open, resolved through [`Opens`]: the open's own `FS_READ_MEMORY`,
///   `FS_RELEASE_MEMORY`, and `FS_CLOSE`, and the stateless file ops and
///   `NS_STAT` on the open's node.
///
/// A session cap carries no request of its own: no row of the table admits
/// it, and `FS_OPEN` reads it from the cap it carries. The table's other
/// labels, the socket and FIFO ones, name nodes FAT cannot hold and are
/// answered `UNKNOWN_OPCODE`.
///
/// A turn takes the opens' lock to resolve an open cap and around each
/// change of their records, never across a call to memmgr that takes a
/// session a page: the steps of `FS_SESSION`, `FS_OPEN` and
/// `FS_READ_MEMORY` release it for that call (`fs_session::request`). A
/// session page given back is returned to memmgr under the lock.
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
    let opens = &sh.opens;
    let cache = sh.cache;
    // Logs the request when the turn ends, if it was held too long: ahead of
    // the reply when the handler left it for the next receive (`held`
    // module).
    let held = held::HeldRequest::start(msg.label & 0xFFFF);
    let admitted = match ipc::gate::gate(&driver::TABLE, msg)
    {
        Ok(admitted) => admitted,
        Err(refused) =>
        {
            reply.set(refused.reply());
            return;
        }
    };
    let admitted = &admitted;

    // `parent_rights` is the caller's per-operation rights ceiling: the cap
    // FS_CREATE and FS_MKDIR return must not exceed it, or a caller holding a
    // `MUTATE_DIR`-only parent would gain `READ`, `WRITE` or `EXEC` on every
    // child it creates. An open cap resolves to its open and the open's node;
    // `open_ref` is `None` for a node cap.
    let (node_id, parent_rights, open_ref) = match driver::holder(admitted)
    {
        // vfsd mints every cap it sends on a per-session endpoint, and the
        // driver's own SEND there carries no request, so an un-badged one is
        // vfsd's service request on neither.
        Holder::Service if ep.tag != 0 =>
        {
            reply_dropping_caps(admitted, ipc::fs_errors::UNKNOWN_OPCODE, reply);
            return;
        }
        Holder::Service =>
        {
            if serve_service(admitted, d, sh, ipc_buf, reply)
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
        Holder::Node(node, rights) => (node, rights, None),
        Holder::Open(open, rights) =>
        {
            let node = opens
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .node(open);
            let Some(node) = node
            else
            {
                reply_dropping_caps(admitted, driver::dead_open(admitted.label()), reply);
                return;
            };
            (node, rights, Some(open))
        }
    };
    let Dispatch {
        state,
        nodes,
        sweeps,
        ..
    } = d;

    match (admitted.op(), open_ref)
    {
        (DriverOp::Node(op), _) =>
        {
            let mut backend = FatfsBackend::new(state, cache, ipc_buf, nodes, ep.tag);
            namespace_protocol::dispatch_request(
                &mut backend,
                &NodeRequest::resolved(op, node_id, admitted),
                ep.mint,
                reply,
            );
        }
        (DriverOp::Read, _) =>
        {
            handle_read(node_id, admitted, state, nodes, cache, ipc_buf, reply);
        }
        // The mutation handlers take the opens' lock only to close the opens
        // of a node an entry's removal freed: they operate on the NodeTable,
        // the cluster allocator, the directory and the write-through cache.
        (DriverOp::Write, _) =>
        {
            handle_write(node_id, admitted, state, nodes, cache, ipc_buf, reply);
        }
        (DriverOp::WriteMemory, _) =>
        {
            handle_write_memory(node_id, admitted, state, nodes, cache, ipc_buf, reply);
        }
        (DriverOp::Truncate, _) =>
        {
            handle_truncate(node_id, admitted, state, nodes, cache, ipc_buf, reply);
        }
        (DriverOp::Session, None) =>
        {
            // Takes the opens' lock itself, only around a sweep and the
            // session's start: its page request, CSpace top-up, and
            // liveness object's retype call memmgr.
            *pending =
                handle_session_node_cap(node_id, admitted, nodes, opens, sweeps, ep, cache, reply);
        }
        (DriverOp::Open, None) =>
        {
            // Takes the opens' lock itself, only around the records'
            // update: its CSpace top-up and its session's page request
            // may call memmgr.
            *pending = handle_open_node_cap(
                node_id,
                parent_rights,
                admitted,
                nodes,
                opens,
                ep,
                cache,
                reply,
            );
        }
        (DriverOp::Create, None) =>
        {
            // With CREATE_OPEN, takes the opens' lock itself, as FS_OPEN
            // does.
            *pending = handle_create_node_cap(
                node_id,
                parent_rights,
                admitted,
                state,
                nodes,
                opens,
                cache,
                ep,
                ipc_buf,
                reply,
            );
        }
        (DriverOp::Mkdir, None) =>
        {
            handle_mkdir_node_cap(
                node_id,
                parent_rights,
                admitted,
                state,
                nodes,
                cache,
                ep,
                ipc_buf,
                reply,
            );
        }
        (DriverOp::Remove, None) =>
        {
            handle_remove_node_cap(
                node_id, admitted, state, nodes, cache, ipc_buf, reply, ep.receive,
            );
            release_orphaned_open_files(nodes, opens);
        }
        (DriverOp::Rename, None) =>
        {
            handle_rename_node_cap(node_id, admitted, state, nodes, cache, ipc_buf, reply, ep);
            release_orphaned_open_files(nodes, opens);
        }
        (DriverOp::ReadMemory, Some(open)) =>
        {
            *pending = handle_read_memory_open_cap(
                node_id, open, admitted, state, nodes, opens, cache, ep, ipc_buf, reply,
            )
            .map(|cookie| Undo::Page { open, cookie });
        }
        (DriverOp::ReleaseMemory, Some(open)) =>
        {
            handle_release_memory_open_cap(open, admitted, opens, reply);
        }
        (DriverOp::Close, Some(open)) => handle_close_open_cap(open, opens, reply),
        // A FAT volume holds no socket and no FIFO. The rest is never
        // reached: the table admits the service labels only on the un-badged
        // SEND, the open's own labels only on an open cap, and the session,
        // open and directory labels only on a node cap.
        (
            DriverOp::Bind
            | DriverOp::Connect
            | DriverOp::Mkfifo
            | DriverOp::OpenFifoRead
            | DriverOp::OpenFifoWrite
            | DriverOp::Mount
            | DriverOp::Unmount
            | DriverOp::Endpoint(_)
            | DriverOp::Session
            | DriverOp::Open
            | DriverOp::Create
            | DriverOp::Mkdir
            | DriverOp::Remove
            | DriverOp::Rename
            | DriverOp::ReadMemory
            | DriverOp::ReleaseMemory
            | DriverOp::Close,
            _,
        ) => reply_dropping_caps(admitted, ipc::fs_errors::UNKNOWN_OPCODE, reply),
    }
}

/// Serve `admitted`, a request of vfsd's on the un-badged service SEND:
/// `FS_MOUNT`, `FS_UNMOUNT`, or a per-session endpoint request. Returns
/// whether the driver is unmounted, and its process to exit.
fn serve_service(
    admitted: &Admitted<'_, DriverOp>,
    d: &mut Dispatch,
    sh: &'static Shared,
    ipc_buf: *mut u64,
    reply: &mut Reply,
) -> bool
{
    let state = &mut d.state;
    match admitted.op()
    {
        DriverOp::Mount =>
        {
            let code = if state.fat_size == 0
            {
                validate_bpb(&sh.caps, state, sh.cache, ipc_buf)
            }
            else
            {
                ipc::fs_errors::SUCCESS
            };
            reply.set_status(code);
            false
        }
        DriverOp::Unmount => handle_unmount(admitted, state, &sh.opens, sh.cache, ipc_buf, reply),
        DriverOp::Endpoint(op) =>
        {
            handle_session_endpoint(op, admitted, d, sh, reply);
            false
        }
        // The table admits none of these on the un-badged SEND.
        DriverOp::Node(_)
        | DriverOp::Session
        | DriverOp::Open
        | DriverOp::Close
        | DriverOp::Read
        | DriverOp::ReadMemory
        | DriverOp::ReleaseMemory
        | DriverOp::Write
        | DriverOp::WriteMemory
        | DriverOp::Truncate
        | DriverOp::Create
        | DriverOp::Remove
        | DriverOp::Mkdir
        | DriverOp::Rename
        | DriverOp::Bind
        | DriverOp::Connect
        | DriverOp::Mkfifo
        | DriverOp::OpenFifoRead
        | DriverOp::OpenFifoWrite =>
        {
            reply_dropping_caps(admitted, ipc::fs_errors::UNKNOWN_OPCODE, reply);
            false
        }
    }
}

// ── Per-session endpoints ──────────────────────────────────────────────────

/// The wait sets of the per-session endpoints, each with the grant that gives its
/// memory back, when it has one of its own.
type EndpointSets = [WaitSet<Option<ObjectGrant>>; MAX_ENDPOINT_SETS];

const _: () = assert!(ENDPOINTS_PER_SET <= ipc::wait_set::MAX_MEMBERS);

/// How long a set's receive thread waits before it serves on from a stray set
/// it could not replace, so the member it cannot take out does not spin it. A
/// tuning value: it only spaces retries and bounds no capacity.
const RENEW_BACKOFF: Duration = Duration::from_millis(100);

/// The cap of the wait set of index `index`; zero, which names nothing, for one
/// that is not made.
fn set_now(sets: &EndpointSets, index: usize) -> u64
{
    sets.get(index).and_then(WaitSet::cap).unwrap_or(0)
}

/// A new wait set of [`ENDPOINTS_PER_SET`] members, and its grant.
fn new_set() -> Option<(u64, Option<ObjectGrant>)>
{
    let members = u32::try_from(ENDPOINTS_PER_SET).ok()?;
    std::os::seraph::object_slab_retype_reclaimable(
        std::os::seraph::wait_set_retype_bytes(u64::from(members)),
        |slab| syscall::wait_set_create(slab, members).ok(),
    )
}

/// Give back the memory of a deleted wait set.
fn release_set(grant: Option<ObjectGrant>)
{
    if let Some(grant) = grant
    {
        std::os::seraph::object_slab_release(grant);
    }
}

/// Replace the wait set of index `index` when it is stray ([`WaitSet::renew`]):
/// the receive side of each open endpoint in it moves to a new set, and the old
/// one is deleted, which lets the member no cap takes out go. Made under the
/// driver lock, so no thread reads the set meanwhile; its receive thread,
/// waiting on the old one, is woken by that one's end and waits on the new one. A
/// call queued on an endpoint is reported by the set it joins, so none is missed.
/// `false` when a stray set could not be replaced, and stays.
fn renew_set(sets: &mut EndpointSets, index: usize, endpoints: &Endpoints<SessionEndpoint>)
-> bool
{
    let Some(set) = sets.get_mut(index).filter(|set| set.is_stray())
    else
    {
        return true;
    };
    let Some((cap, grant)) = new_set()
    else
    {
        std::os::seraph::log!(warn: "no memory to replace an endpoint wait set");
        return false;
    };
    let old = set.renew(
        cap,
        grant,
        |old, member| {
            let carried = slot_at(index, member).is_some_and(|slot| {
                endpoints.get(slot).is_some_and(|(_, held)| {
                    syscall::wait_set_remove(old, held.receive)
                        .and_then(|()| syscall::wait_set_add(cap, held.receive, u64::from(slot)))
                        .is_ok()
                })
            });
            if !carried
            {
                std::os::seraph::log!(
                    warn: "a per-session endpoint's receive side is gone, it is served no more"
                );
            }
            carried
        },
        |old| {
            let _ = syscall::cap_delete(old);
        },
    );
    release_set(old.flatten());
    true
}

/// `FS_ADD_SESSION_ENDPOINT` and `FS_END_SESSION_ENDPOINT`
/// (services/fs/docs/fs-driver-protocol.md § Label 25, § Label 26), un-badged
/// on the service endpoint: read by `fs_labels::decode_endpoint` and answered
/// with a status alone. Every cap of a refused request is deleted.
fn handle_session_endpoint(
    op: EndpointOp,
    admitted: &Admitted<'_, DriverOp>,
    d: &mut Dispatch,
    sh: &'static Shared,
    reply: &mut Reply,
)
{
    let code = match fs_labels::decode_endpoint(op, admitted.words(), admitted.caps())
    {
        Ok(EndpointRequest::Add { key, receive, send }) =>
        {
            add_session_endpoint(key, SessionEndpoint { receive, send }, d, sh)
        }
        Ok(EndpointRequest::End { key }) => end_session_endpoint(key, d, sh),
        Err(code) =>
        {
            drop_caps(admitted.caps());
            code
        }
    };
    reply.set_status(code);
}

/// Serve `added` under `key`: take it a slot ([`Endpoints::add`]), never one
/// whose last endpoint's node holds are still to be dropped, and one whose tag
/// still counts sessions or slots only when every other is taken; fund the
/// capability slots it holds, leaving those a service's restart needs; make
/// its slot's wait set and receive thread when the set has none yet, and
/// join its receive side to the set, the slot its badge; only then is the
/// slot open, for the set's thread to find. Returns the status to answer;
/// every refusal deletes both caps.
fn add_session_endpoint(
    key: u64,
    added: SessionEndpoint,
    d: &mut Dispatch,
    sh: &'static Shared,
) -> u64
{
    let Dispatch {
        nodes,
        endpoints,
        sets,
        ..
    } = d;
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
    let tally = sh
        .opens
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .tally()
        .clone();
    let free_for = |slot: u16| {
        let tag = tag_of(slot);
        (!nodes.is_draining(tag)).then(|| tally.held(tag) != Counts::default())
    };
    let joining = match endpoints.add(key, added, free_for)
    {
        Ok(joining) => joining,
        Err((_, EndpointRefusal::Exists)) => return refuse(ipc::fs_errors::EXISTS),
        Err((_, EndpointRefusal::Full)) => return refuse(ipc::fs_errors::TOO_MANY_OPEN),
    };
    // The endpoint holds both caps for its life, and its set's wait set and
    // thread theirs for the driver's. No request of the session has to come for
    // vfsd to add it, so they are funded here; after the key is read, since a
    // second sending of an add already carried out is answered `EXISTS`
    // whatever slots are free.
    if !sh
        .cache
        .fund_run_time_headroom(startup_info().self_cspace, SESSION_REQUEST_SLOTS)
    {
        let _ = endpoints.abandon(joining);
        return refuse(ipc::fs_errors::TOO_MANY_OPEN);
    }
    let slot = joining.slot();
    let Some(set) = endpoint_set(sets, set_of(slot), endpoints, sh)
    else
    {
        let _ = endpoints.abandon(joining);
        return refuse(ipc::fs_errors::OUT_OF_MEMORY);
    };
    // A receive side in a wait set already cannot join this one.
    let added = set
        .cap()
        .is_some_and(|cap| syscall::wait_set_add(cap, receive, u64::from(slot)).is_ok());
    if !added
    {
        let _ = endpoints.abandon(joining);
        return refuse(ipc::fs_errors::INVALID_ARGUMENT);
    }
    set.joined(index_in_set(slot));
    let _ = endpoints.join(joining);
    ipc::fs_errors::SUCCESS
}

/// The wait set of the set `index` of per-session endpoints, ready for one
/// more: made, with the receive thread that serves it ([`set_loop`]), when its
/// first endpoint is added, and kept for the driver's life, but replaced when it
/// is stray, whose leftover member may hold the place the endpoint needs.
/// `None` when the set, the thread or the replacement cannot be made.
fn endpoint_set<'a>(
    sets: &'a mut EndpointSets,
    index: usize,
    endpoints: &Endpoints<SessionEndpoint>,
    sh: &'static Shared,
) -> Option<&'a mut WaitSet<Option<ObjectGrant>>>
{
    if !renew_set(sets, index, endpoints)
    {
        return None;
    }
    let set = sets.get_mut(index)?;
    if set.cap().is_some()
    {
        return Some(set);
    }
    let (cap, grant) = new_set()?;
    // The thread reads the set once it takes the driver lock, which the caller
    // holds.
    set.make(cap, grant);
    let spawned = std::thread::Builder::new()
        .name(std::format!("fatfs-endpoints-{index}"))
        .spawn(move || set_loop(sh, index));
    if spawned.is_err()
    {
        if let Some((cap, grant)) = set.unmake()
        {
            let _ = syscall::cap_delete(cap);
            release_set(grant);
        }
        return None;
    }
    Some(set)
}

/// End the per-session endpoint of `key`: take its receive side out of its
/// wait set, which is replaced when vfsd has revoked that side meanwhile
/// ([`renew_set`]), delete both caps, end every filesystem session started on
/// it, with its opens, and then its holds of nodes ([`NodeTable::end_endpoint`]). Under the driver lock no thread is in a request on the
/// endpoint, and with its receive side gone none takes another, so no request
/// reaches those sessions again, whatever caps on it are left. Returns the
/// status to answer.
fn end_session_endpoint(key: u64, d: &mut Dispatch, sh: &Shared) -> u64
{
    let Dispatch {
        nodes,
        endpoints,
        sets,
        ..
    } = d;
    let Some((slot, ended)) = endpoints.end(key)
    else
    {
        return ipc::fs_errors::NOT_FOUND;
    };
    let index = set_of(slot);
    if let Some(set) = sets.get_mut(index)
    {
        set.leave(index_in_set(slot), |cap| {
            syscall::wait_set_remove(cap, ended.receive).is_ok()
        });
    }
    // One that could not be replaced now is at the next add into it, or by its
    // receive thread.
    let _ = renew_set(sets, index, endpoints);
    drop_caps(&[ended.receive, ended.send]);
    sh.opens
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .end_sessions_on(tag_of(slot));
    nodes.end_endpoint(tag_of(slot));
    ipc::fs_errors::SUCCESS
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
/// the FAT cluster chain. Inline reads touch no open and lend no page.
fn handle_read(
    node_id: NodeId,
    admitted: &Admitted<'_, DriverOp>,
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

    let (offset, max_len) = driver::decode_read(admitted);

    let mut out = [0u8; MAX_SECTOR_SIZE];
    let bytes_read = match read_file_data(
        &fat::FileRead {
            start_cluster: node.cluster,
            file_size: node.size,
            offset,
            max_len: max_len as u64,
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

/// The page an `FS_READ_MEMORY` at `offset` of the file `node` lends the
/// client of `open` under `cookie` (`fs_session::lent`), or `None` at or past
/// the file's end: the cluster walk, the cache page the byte lies in, and the
/// copy of the file's bytes in it. The file's size and first cluster come from
/// `node`, the node table's current view, so a write or truncate through any
/// cap on the node is seen at once. The `fs_errors` code to answer otherwise,
/// nothing kept.
#[expect(
    clippy::too_many_arguments,
    reason = "the read's node, open, offset, cookie and endpoint, and each piece of driver state \
              it touches (FAT state, opens, cache, IPC buffer)"
)]
fn lend_file_page(
    node: &backend::FatNode,
    open: OpenRef,
    offset: u64,
    cookie: u64,
    state: &mut FatState,
    opens: &Mutex<Opens>,
    cache: &PageCache,
    endpoint: u64,
    ipc_buf: *mut u64,
) -> Result<Option<Lent>, u64>
{
    let Some(left_in_file) = u64::from(node.size).checked_sub(offset).filter(|&n| n > 0)
    else
    {
        return Ok(None);
    };

    // A non-empty file's first cluster comes from its directory entry,
    // untrusted on-disk input; one outside the data region is corrupt.
    let pos = state
        .file_position(offset)
        .filter(|_| state.is_data_cluster(node.cluster))
        .ok_or(ipc::fs_errors::IO_ERROR)?;
    let lock = || opens.lock().unwrap_or_else(PoisonError::into_inner);
    // Walk the cluster chain to find the sector at `offset`, from the open's
    // cursor when it still serves (storage-layout.md, Open table).
    let read_state = ReadState::of(&lock(), open);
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
        cluster = next_cluster(state, cluster, cache, ipc_buf).ok_or(ipc::fs_errors::IO_ERROR)?;
    }
    // The cursor is where the open's read stands from here; the read
    // continues a sequential scan when `offset` is where its last read ended.
    let read_state = ReadState {
        cursor: Some(fat_parse::ChainCursor {
            epoch: state.chain_epoch,
            first_cluster: node.cluster,
            cluster_index: pos.cluster_index,
            cluster,
        }),
        ..read_state.unwrap_or_default()
    };
    let sequential = lock().write_state(open, read_state.words()) && read_state.next_read == offset;
    let sector = u64::from(
        state
            .cluster_to_sector(cluster)
            .saturating_add(pos.sector_in_cluster),
    );
    // The file's byte at `offset` lies at the sector's place in its cache
    // page, then the byte's in its sector. The sector term is non-zero for
    // a sector that starts no page. The sector lies inside its page, so the
    // byte does and the page holds at least one byte from it; the check only
    // keeps the arithmetic total.
    let (page_base, sector_offset) = cache.page_of(sector);
    let (at, page_left) = sector_offset
        .checked_add(pos.offset_in_sector as u64)
        .and_then(|at| Some((at, PAGE_SIZE.checked_sub(at).filter(|&n| n > 0)?)))
        .ok_or(ipc::fs_errors::IO_ERROR)?;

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
    let slot = cache
        .acquire_page_run(page_base, run, ipc_buf)
        .ok_or(ipc::fs_errors::IO_ERROR)?;
    // The bytes of the file the cache page holds from `at`: up to the file's
    // end, the cluster's, since the next cluster of the chain can lie
    // anywhere, and the page's. The page's other bytes are not the file's to
    // show, so they are not copied and the lent page holds zeros there. None
    // of the bounds is the file's: the client reads on with further calls.
    let bytes = LentBytes {
        at,
        len: left_in_file.min(pos.left_in_cluster).min(page_left),
    };
    let lent = lend_page(open, endpoint, cookie, opens, cache, |page| {
        let run = usize::try_from(bytes.at)
            .ok()
            .zip(usize::try_from(bytes.len).ok())
            .and_then(|(at, len)| Some((at, page.bytes_mut().get_mut(at..at.checked_add(len)?)?)));
        let copied = run.is_some_and(|(at, out)| cache.copy_out(slot, at, out));
        copied
            .then_some(Some(bytes))
            .ok_or(ipc::fs_errors::IO_ERROR)
    });
    cache.release_slot(slot);
    if matches!(lent, Ok(Some(_)))
    {
        let read_state = ReadState {
            // Below the `u32` file size, so it never saturates.
            next_read: offset.saturating_add(bytes.len),
            ..read_state
        };
        lock().write_state(open, read_state.words());
    }
    lent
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

/// `FS_SESSION` against a node cap (services/fs/docs/fs-driver-protocol.md
/// § Label 23): start a session charged through the charge-only handle
/// `caps[0]` carries, in a first page memmgr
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
    admitted: &Admitted<'_, DriverOp>,
    nodes: &NodeTable,
    opens: &Mutex<Opens>,
    session_sweeps: &mut SweepSchedule,
    ep: Ep,
    cache: &PageCache,
    reply: &mut Reply,
) -> Option<Undo>
{
    // The mount's root cap names `NodeId(0)`, which the node table never
    // holds; any other id names a node the table must still hold.
    if node_id.raw() != 0 && nodes.get(node_id).is_none()
    {
        reply_dropping_caps(admitted, ipc::fs_errors::INVALID_BADGE, reply);
        return None;
    }
    // The gate admits one cap at most, and none when its transfer failed.
    let Some(&handle) = admitted.caps().first()
    else
    {
        reply_err(ipc::fs_errors::INVALID_ARGUMENT, reply);
        return None;
    };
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
/// § Label 18). The open is made in the session the request's session cap names
/// ([`request_session`], [`open_in_session`]). Returns what the loop undoes
/// when the reply is not delivered.
#[expect(
    clippy::too_many_arguments,
    reason = "the request, its node and rights, and the driver state an open touches (node table, \
              opens, endpoint caps, cache, IPC buffer)"
)]
fn handle_open_node_cap(
    node_id: NodeId,
    rights: NamespaceRights,
    admitted: &Admitted<'_, DriverOp>,
    nodes: &NodeTable,
    opens: &Mutex<Opens>,
    ep: Ep,
    cache: &PageCache,
    reply: &mut Reply,
) -> Option<Undo>
{
    if nodes.get(node_id).is_none_or(|n| n.kind != NodeKind::File)
    {
        reply_dropping_caps(admitted, ipc::fs_errors::INVALID_BADGE, reply);
        return None;
    }
    let id = match request_session(admitted.caps(), ep.receive)
    {
        Ok(session) => session,
        Err(code) =>
        {
            reply_dropping_caps(admitted, code, reply);
            return None;
        }
    };
    open_in_session(
        id,
        OpenRequest {
            node_id,
            rights,
            service: ep.mint,
            endpoint: ep.tag,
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
        opens
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .close(OpenRef(id));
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
/// session, which gives the session pages back and ends the client's liveness
/// and page caps as far as `fs_session::ends` gets before the exit, write the
/// `FSInfo` hints of a mounted volume, reply, and return `true`, after which the caller ends its turn
/// and exits the process; a refused unmount leaves its refusal in `reply`,
/// for the loop's next receive, and returns `false`. The
/// dispatching thread runs this between requests, so no request of this driver
/// is in flight, as it holds the driver lock.
fn handle_unmount(
    admitted: &Admitted<'_, DriverOp>,
    state: &mut FatState,
    opens: &Mutex<Opens>,
    cache: &PageCache,
    ipc_buf: *mut u64,
    reply: &mut Reply,
) -> bool
{
    let mut opens_g = opens.lock().unwrap_or_else(PoisonError::into_inner);
    opens_g.sweep_sessions();
    let live = opens_g.live_opens();
    if live != 0 && admitted.label() & fs_labels::UNMOUNT_FORCE == 0
    {
        drop(opens_g);
        reply.set(
            IpcMessage::builder(ipc::fs_errors::BUSY)
                .word(0, live as u64)
                .build(),
        );
        return false;
    }
    opens_g.release_all();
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

/// `FS_READ_MEMORY` against an open cap: lend the client the page of the file
/// [`lend_file_page`] copies, held on the open under the request's cookie.
///
/// Returns the cookie of the page the reply hands over, which the loop gives
/// back if the reply is not delivered ([`Undo::Page`]); `None` when the reply
/// hands over no page.
#[expect(
    clippy::too_many_arguments,
    reason = "the request, its node and open, plus the driver state `lend_file_page` needs, \
              which this handler forwards"
)]
fn handle_read_memory_open_cap(
    node_id: NodeId,
    open: OpenRef,
    admitted: &Admitted<'_, DriverOp>,
    state: &mut FatState,
    nodes: &NodeTable,
    opens: &Mutex<Opens>,
    cache: &PageCache,
    ep: Ep,
    ipc_buf: *mut u64,
    reply: &mut Reply,
) -> Option<u64>
{
    let live = opens
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .node(open)
        .is_some();
    let node = nodes
        .get(node_id)
        .filter(|node| live && node.kind == NodeKind::File)
        .ok_or(ipc::fs_errors::INVALID_BADGE);
    let read = node.and_then(|node| {
        let (offset, cookie) = driver::decode_read_memory(admitted)?;
        lend_file_page(
            &node, open, offset, cookie, state, opens, cache, ep.tag, ipc_buf,
        )
        .map(|page| (cookie, page))
    });
    match read
    {
        Ok((cookie, page)) =>
        {
            // A reply the client's `CSpace` cannot take leaves the client's
            // cap here, and the send deletes it; the loop then gives the page
            // back ([`Undo::Page`]).
            reply.set_or_delete_caps(lent::reply(cookie, page));
            page.map(|_| cookie)
        }
        Err(code) =>
        {
            reply_err(code, reply);
            None
        }
    }
}

/// Reply `code` to a request the gate admitted, holding none of the caps it
/// carried: an `FS_WRITE_MEMORY` source page goes back in the reply, as
/// § Label 12 promises of every request the gate admits, and any other cap (an
/// `FS_OPEN` session cap, an `FS_SESSION` handle) is deleted. Used for requests
/// refused before any cap they carry is recorded or consumed.
fn reply_dropping_caps(admitted: &Admitted<'_, DriverOp>, code: u64, reply: &mut Reply)
{
    let mut builder = IpcMessage::builder(code);
    for &cap in admitted.caps()
    {
        if admitted.op() == DriverOp::WriteMemory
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

/// `FS_RELEASE_MEMORY` against an open cap: take back the page `data[0]`
/// names, lent to the open. A cookie matching no page of the open is a no-op
/// success (release is idempotent); a closed open is `INVALID_BADGE`.
fn handle_release_memory_open_cap(
    open: OpenRef,
    admitted: &Admitted<'_, DriverOp>,
    opens: &Mutex<Opens>,
    reply: &mut Reply,
)
{
    let released = opens
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .release_held(open, admitted.word(0));
    let code = if released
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
/// identifier, and take back its pages. Other opens of the node are untouched,
/// and the node lives until its entry is removed ([`NodeTable`]); a session
/// lives on with its other opens. The kernel-side cap reference is dropped by
/// the caller's paired `cap_delete`.
fn handle_close_open_cap(open: OpenRef, opens: &Mutex<Opens>, reply: &mut Reply)
{
    let closed = opens
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .close(open);
    let code = if closed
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
/// `FS_RENAME` freed ([`NodeTable::take_orphaned_node`]).
fn release_orphaned_open_files(nodes: &mut NodeTable, opens: &Mutex<Opens>)
{
    let Some(node_id) = nodes.take_orphaned_node()
    else
    {
        return;
    };
    opens
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .close_node(node_id);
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
/// fatfs parks or fatfs's CPU pushes it to an idle CPU). A handler with no work after its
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
fn settle_pending(pending: &mut Option<Undo>, reply: &Reply, opens: &Mutex<Opens>)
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
            opens_g.release_held(open, cookie);
        }
        Undo::Open(open) =>
        {
            opens_g.close(open);
        }
        Undo::Session(id) =>
        {
            opens_g.end_session_by_id(id);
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
        ipc::ns_labels::NS_LOOKUP
            | ipc::ns_labels::NS_FORWARD
            | ipc::ns_labels::NS_STAT
            | ipc::ns_labels::NS_READDIR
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

/// What a file write left ([`write_file`]).
enum WriteOutcome
{
    /// The payload is in the file.
    Whole,
    /// The payload lies farther past the file's end than one write fills
    /// ([`file_write::GAP_MAX`]): the file is that much longer, now
    /// of this size, and holds nothing of the payload.
    Extended(u32),
}

/// The write `FS_WRITE` and `FS_WRITE_MEMORY` make: `data` at `offset` of the
/// file `node`, whose id is `node_id`. The sectors and the chain are
/// [`write_file_bytes`]'s; then the file's directory entry and its node take
/// the new first cluster and size. When the entry cannot take them, the
/// clusters the write allocated are given back, unless the device may hold the
/// entry that names them ([`dir::UpdateFailure::entry_may_be_new`]): they then
/// stay claimed (services/fs/fat/docs/crash-safety.md § Write ordering). What was
/// written is durable when this returns, on a device that flushes
/// ([`PageCache::flush`]).
///
/// # Errors
/// The `fs_errors` code to reply.
#[expect(
    clippy::too_many_arguments,
    reason = "the file's node, the write's place and bytes, and the driver state it writes through, \
              which fatfs passes unbundled throughout"
)]
fn write_file(
    node_id: NodeId,
    node: &backend::FatNode,
    offset: u64,
    data: &[u8],
    state: &mut FatState,
    nodes: &mut NodeTable,
    cache: &PageCache,
    ipc_buf: *mut u64,
) -> Result<WriteOutcome, u64>
{
    let written = write_file_bytes(node.cluster, node.size, offset, data, state, cache, ipc_buf)
        .map_err(FatError::fs_code)?;
    let cluster = written.first_cluster.unwrap_or(0);
    // The write ends within `u32::MAX`, as `write_file_bytes` checked.
    let size = u32::try_from(written.size).map_err(|_| FatError::FileTooLarge.fs_code())?;
    if cluster != node.cluster || size != node.size
    {
        if let Err(failure) = update_entry_metadata(node.loc, cluster, size, cache, ipc_buf)
        {
            if let Some(added) = written.added
                && !failure.entry_may_be_new
            {
                release_added(state, added, cache, ipc_buf);
            }
            return Err(failure.error.fs_code());
        }
        nodes.update_size_and_cluster(node_id, cluster, size);
    }
    // The entry's write made the data before it durable; without one, this does.
    cache.flush(ipc_buf).map_err(FatError::fs_code)?;
    Ok(
        if written.whole
        {
            WriteOutcome::Whole
        }
        else
        {
            WriteOutcome::Extended(size)
        },
    )
}

/// The bytes of a file write, through [`file_write::write_range`]:
/// from `offset`, or from the file's old size when that is lower, zeros up to
/// `offset`, then `data`, in runs of contiguous sectors of at most a page,
/// one block write each, through [`PageCache::write_run`]. The gap below
/// `offset` is written as zeros because the clusters and sectors it covers may
/// hold an earlier owner's bytes, and every byte below the new size must read
/// as written or as zero (services/fs/docs/fs-driver-protocol.md § Label 4:
/// `FS_WRITE`). A gap past what one write fills leaves `data` unwritten.
///
/// The chain is extended only at its end-of-chain marker, past the clusters
/// the old size needs: a failed FAT read, a corrupt link, or a chain the size
/// runs past is an error, never a place to link a new cluster. A failed write
/// gives back the clusters it allocated.
///
/// # Errors
/// [`FatError::FileTooLarge`] when the write would end past `u32::MAX`
/// bytes, the largest size a FAT directory entry records, checked before
/// any cluster is allocated; [`FatError::Corrupt`] when the file's first
/// cluster or a chain link lies outside the data region, or the chain ends
/// before the clusters the old size needs; otherwise the errors of
/// [`allocate_cluster`], [`FatError::Io`] for a failed FAT or data sector read
/// or write, and [`FatError::NoMemory`] when the heap cannot hold the write's
/// run buffer.
fn write_file_bytes(
    start_cluster: u32,
    file_size: u32,
    offset: u64,
    data: &[u8],
    state: &mut FatState,
    cache: &PageCache,
    ipc_buf: *mut u64,
) -> Result<file_write::Written, FatError>
{
    offset
        .checked_add(data.len() as u64)
        .and_then(|end| u32::try_from(end).ok())
        .ok_or(FatError::FileTooLarge)?;
    // The first cluster comes from the directory entry, untrusted on-disk
    // input; 0 there means the file has no chain.
    let first_cluster = (start_cluster != 0).then_some(start_cluster);
    if first_cluster.is_some_and(|first| !state.is_data_cluster(first))
    {
        return Err(FatError::Corrupt);
    }

    // The run buffer: a page, the most one run write carries
    // (`PageCache::write_run`). Heap-allocated to keep the write-path frame
    // within the default 32 KiB stack envelope when release LTO inlines the
    // nested helpers, and taken before the write allocates a cluster.
    let mut run = bpb::zeroed(PAGE_BYTES)?;
    let geometry = file_write::Geometry {
        sectors_per_cluster: state.sectors_per_cluster,
        bytes_per_sector: state.bytes_per_sector,
    };
    let write = file_write::FileWrite {
        first_cluster,
        offset,
        old_size: u64::from(file_size),
        data,
    };
    let mut io = CacheIo {
        state,
        cache,
        ipc_buf,
    };
    // Each cluster is reached once, by its index below `end`, which fits a
    // `u32`, so the walk ends within `u32::MAX / cluster_size` steps even on a
    // cyclic chain.
    file_write::write_range(&mut io, geometry, &write, &mut run).map_err(|e| match e
    {
        file_write::WriteError::Geometry | file_write::WriteError::ShortChain => FatError::Corrupt,
        file_write::WriteError::Io(e) => e,
    })
}

/// The driver's side of a file write's sector walk
/// ([`file_write::write_range`]): the chain and the allocator
/// through `state`, the sectors through the page cache.
struct CacheIo<'s>
{
    state: &'s mut FatState,
    cache: &'s PageCache,
    ipc_buf: *mut u64,
}

impl file_write::SectorIo for CacheIo<'_>
{
    type Error = FatError;

    fn next_cluster(&mut self, cluster: u32) -> Result<Option<u32>, FatError>
    {
        chain_next(self.state, cluster, self.cache, self.ipc_buf)
    }

    fn allocate(&mut self, last: Option<u32>) -> Result<u32, FatError>
    {
        allocate_cluster(self.state, last, self.cache, self.ipc_buf)
    }

    fn release(&mut self, added: file_write::Added)
    {
        release_added(self.state, added, self.cache, self.ipc_buf);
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
/// `WRITE`), `node_id` the node either names. `label[16..32]` = byte length
/// (≤504), `data[0]` = offset, payload bytes packed from word 1 onward. An
/// append (`WRITE_APPEND`) goes to the node's size, which no other request
/// changes before the write: the turn holds the driver's lock.
fn handle_write(
    node_id: NodeId,
    admitted: &Admitted<'_, DriverOp>,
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
    let (at, payload) = match driver::decode_write(admitted)
    {
        Ok(write) => write,
        Err(code) =>
        {
            reply_err(code, reply);
            return;
        }
    };

    let offset = at.offset(u64::from(node.size));
    match write_file(
        node_id, &node, offset, payload, state, nodes, cache, ipc_buf,
    )
    {
        Ok(outcome) => reply.set(write_answer(&outcome, at, offset, payload.len()).build()),
        Err(code) => reply_err(code, reply),
    }
}

/// The reply to a write of `len` bytes asked for at `at`, which was `offset`,
/// that left `outcome`: `SUCCESS` as [`driver::written_reply`] words it, or
/// `EXTENDED` with the file's new size.
fn write_answer(
    outcome: &WriteOutcome,
    at: WriteAt,
    offset: u64,
    len: usize,
) -> ipc::IpcMessageBuilder
{
    match *outcome
    {
        // The write ends within `u32::MAX`, as `write_file_bytes` checked.
        WriteOutcome::Whole => driver::written_reply(at, len, offset.saturating_add(len as u64)),
        WriteOutcome::Extended(size) =>
        {
            IpcMessage::builder(ipc::fs_errors::EXTENDED).word(0, u64::from(size))
        }
    }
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
    admitted: &Admitted<'_, DriverOp>,
    state: &mut FatState,
    nodes: &mut NodeTable,
    cache: &PageCache,
    ipc_buf: *mut u64,
    reply: &mut Reply,
)
{
    // The gate admits one cap at most, and none when its transfer failed.
    let src_cap = admitted.caps().first().copied().unwrap_or(0);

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

    let WriteMemory {
        at,
        count: byte_count,
        page_offset: memory_data_offset,
    } = match driver::decode_write_memory(admitted)
    {
        Ok(run) => run,
        Err(code) =>
        {
            reply_with(code, reply);
            return;
        }
    };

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

    let offset = at.offset(u64::from(node.size));
    match write_file(node_id, &node, offset, &buf, state, nodes, cache, ipc_buf)
    {
        Ok(outcome) =>
        {
            let answer = write_answer(&outcome, at, offset, byte_count);
            reply.set_or_delete_caps(answer.cap(src_cap).build());
        }
        Err(code) => reply_with(code, reply),
    }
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
/// ([`create_and_open`]); a create without it takes none of the caps it
/// carries. Returns what the loop undoes when a create-open's reply is not
/// delivered.
#[expect(
    clippy::too_many_arguments,
    reason = "an entry point that forwards the request and the driver state to \
              `create_entry_common` or `create_and_open` by the request's flags"
)]
fn handle_create_node_cap(
    node_id: NodeId,
    parent_rights: NamespaceRights,
    admitted: &Admitted<'_, DriverOp>,
    state: &mut FatState,
    nodes: &mut NodeTable,
    opens: &Mutex<Opens>,
    cache: &PageCache,
    ep: Ep,
    ipc_buf: *mut u64,
    reply: &mut Reply,
) -> Option<Undo>
{
    let (name, open) = match entry_name(admitted)
    {
        Ok(named) => named,
        Err(code) =>
        {
            reply_dropping_caps(admitted, code, reply);
            return None;
        }
    };
    if open == CreateOpen::No
    {
        drop_caps(admitted.caps());
        create_entry_common(
            node_id,
            parent_rights,
            name,
            NewEntryKind::File,
            state,
            nodes,
            cache,
            ep,
            ipc_buf,
            reply,
        );
        return None;
    }
    create_and_open(
        node_id,
        parent_rights,
        name,
        open,
        admitted,
        state,
        nodes,
        opens,
        cache,
        ep,
        ipc_buf,
        reply,
    )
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
    admitted: &Admitted<'_, DriverOp>,
    state: &mut FatState,
    nodes: &mut NodeTable,
    cache: &PageCache,
    ep: Ep,
    ipc_buf: *mut u64,
    reply: &mut Reply,
)
{
    let name = match entry_name(admitted)
    {
        Ok((name, _)) => name,
        Err(code) =>
        {
            reply_err(code, reply);
            return;
        }
    };
    create_entry_common(
        node_id,
        parent_rights,
        name,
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

/// The name an `FS_CREATE` or `FS_MKDIR` carries, and how an `FS_CREATE`
/// opens its file ([`driver::decode_named`]). The error is the `fs_errors`
/// code: the decoder's, or `INVALID_ARGUMENT` for a name no long name can
/// hold (`fat_parse::is_storable_name`).
fn entry_name<'a>(admitted: &Admitted<'a, DriverOp>) -> Result<(&'a [u8], CreateOpen), u64>
{
    let (name, open) = driver::decode_named(admitted)?;
    if !fat_parse::is_storable_name(name)
    {
        return Err(ipc::fs_errors::INVALID_ARGUMENT);
    }
    Ok((name, open))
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

/// A plain `FS_CREATE` or an `FS_MKDIR`: write the entry `name` and reply
/// with a node cap on it.
#[expect(
    clippy::too_many_arguments,
    reason = "the parent node and its rights, the entry's name and kind, and the driver state \
              creation writes through"
)]
fn create_entry_common(
    node_id: NodeId,
    parent_rights: NamespaceRights,
    name: &[u8],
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
    // The node's slot is taken before the entry is written, so a node table
    // that cannot grow refuses the create with no entry made.
    if let Err(code) = nodes.reserve(ep.tag)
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
    let node = backend::FatNode {
        cluster: start_cluster,
        size: 0,
        kind: kind_for_node,
        loc,
    };
    let Some(new_node_id) = nodes.alloc_for_dispatch(ep.tag, node)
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
    name: &[u8],
    open: CreateOpen,
    admitted: &Admitted<'_, DriverOp>,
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
        admitted,
        state,
        nodes,
        opens,
        cache,
        ep,
        reply,
    )?;
    let mut refuse = |code: u64| {
        let _ = syscall::cap_delete(prepared.open_cap);
        opens
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .close(OpenRef(prepared.id));
        reply_err(code, reply);
    };
    let open_existing = (open == CreateOpen::NewOrExisting).then_some(parent_rights);
    let node = match file_to_open(
        open_existing,
        prepared.parent_cluster,
        name,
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
    let Some(file_node) = nodes.alloc_for_dispatch(ep.tag, node)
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
/// writes anything: the parent directory's cluster, the open's id, and its
/// open cap.
struct PreparedCreateOpen
{
    parent_cluster: u32,
    id: u64,
    open_cap: u64,
}

/// The steps of [`create_and_open`] that can refuse the open, in the order
/// fs-driver-protocol.md § Label 13 lists their refusals: the rights the open
/// cap would carry, the session cap, the parent directory, the
/// open's record in the session ([`record_open`], which names the root until
/// the file's node exists), the node table's slot, and the open cap. On a
/// refusal the request's caps are deleted, an open already recorded is
/// closed, the refusal is replied, and `None` returned.
#[expect(
    clippy::too_many_arguments,
    reason = "the request, the parent node and its rights, and the driver state an open's \
              record touches (FAT state, node table, opens, endpoint caps, cache, IPC buffer)"
)]
fn prepare_create_open(
    node_id: NodeId,
    parent_rights: NamespaceRights,
    admitted: &Admitted<'_, DriverOp>,
    state: &FatState,
    nodes: &mut NodeTable,
    opens: &Mutex<Opens>,
    cache: &PageCache,
    ep: Ep,
    reply: &mut Reply,
) -> Option<PreparedCreateOpen>
{
    // The open cap carries the rights a node cap on the new file would.
    let rights = parent_rights.intersect(new_entry_rights_ceiling(NewEntryKind::File));
    if rights.is_empty()
    {
        reply_dropping_caps(admitted, ipc::fs_errors::PERMISSION_DENIED, reply);
        return None;
    }
    let session = match request_session(admitted.caps(), ep.receive)
    {
        Ok(session) => session,
        Err(code) =>
        {
            reply_dropping_caps(admitted, code, reply);
            return None;
        }
    };
    // The open names the root until the file's node exists; no request can
    // reach it before then, since its cap is not handed out yet.
    let open = OpenRequest {
        node_id: NodeId::ROOT,
        rights,
        service: ep.mint,
        endpoint: ep.tag,
    };
    let parent_cluster = match resolve_dir_cluster(node_id, state, nodes)
    {
        Ok(cluster) => cluster,
        Err(code) =>
        {
            reply_err(code, reply);
            return None;
        }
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
    let refused = match nodes.reserve(ep.tag)
    {
        Ok(()) => open.mint(id).ok_or(ipc::fs_errors::IO_ERROR),
        Err(code) => Err(code),
    };
    match refused
    {
        Ok(open_cap) => Some(PreparedCreateOpen {
            parent_cluster,
            id,
            open_cap,
        }),
        Err(code) =>
        {
            opens
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .close(OpenRef(id));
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
    admitted: &Admitted<'_, DriverOp>,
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
    let name = match driver::decode_named(admitted)
    {
        Ok((name, _)) => name,
        Err(code) =>
        {
            reply_err_now(code, reply, service, ipc_buf);
            return;
        }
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

/// The source and destination names of an `FS_RENAME` request
/// ([`driver::decode_rename`]). The error is the `fs_errors` code: the
/// decoder's, or `INVALID_ARGUMENT` for a destination no long name can hold.
/// A source no long name can hold names no entry, so it is answered
/// `NOT_FOUND` by the lookup.
fn rename_names<'a>(admitted: &Admitted<'a, DriverOp>) -> Result<(&'a [u8], &'a [u8]), u64>
{
    let (src_name, dst_name) = driver::decode_rename(admitted)?;
    if !fat_parse::is_storable_name(dst_name)
    {
        return Err(ipc::fs_errors::INVALID_ARGUMENT);
    }
    Ok((src_name, dst_name))
}

/// `FS_RENAME`: rename an entry within a single directory.
#[expect(
    clippy::too_many_arguments,
    reason = "each argument is state the handler reads or the reply slot it answers through"
)]
fn handle_rename_node_cap(
    node_id: NodeId,
    admitted: &Admitted<'_, DriverOp>,
    state: &mut FatState,
    nodes: &mut NodeTable,
    cache: &PageCache,
    ipc_buf: *mut u64,
    reply: &mut Reply,
    ep: Ep,
)
{
    let service = ep.receive;
    let request = resolve_dir_cluster(node_id, state, nodes)
        .and_then(|parent| rename_names(admitted).map(|names| (parent, names)));
    let (parent_cluster, (src_name, dst_name)) = match request
    {
        Ok(request) => request,
        Err(code) =>
        {
            reply_err_now(code, reply, service, ipc_buf);
            return;
        }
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
    // renamed path is warm while an endpoint that reached it lives
    // (`backend::NodeTable`, Invariant).
    if let Err(code) = nodes.reserve(ep.tag)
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
    let node = backend::FatNode {
        cluster: entry.cluster,
        size: entry.size,
        kind: match kind
        {
            NewEntryKind::File => NodeKind::File,
            NewEntryKind::Dir => NodeKind::Dir,
        },
        loc: dst_loc,
    };
    let _ = nodes.alloc_for_dispatch(ep.tag, node);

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
    admitted: &Admitted<'_, DriverOp>,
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
    let new_len = admitted.word(0);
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

    if let Err(failure) = update_entry_metadata(entry_loc, 0, 0, cache, ipc_buf)
    {
        reply_err(failure.error.fs_code(), reply);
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
