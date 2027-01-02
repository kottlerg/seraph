// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/src/main.rs

//! Seraph virtual filesystem daemon.
//!
//! vfsd presents a unified virtual filesystem namespace to all other
//! processes via a synthetic system-root cap. A mount installs a
//! badged SEND on the underlying driver's namespace endpoint into
//! `VfsdRootBackend`; clients walk that root via `NS_LOOKUP` and reach
//! per-file node caps directly on the driver. After the walk vfsd is
//! out of the path: file reads, memory-cap requests, and closes go straight
//! from client to driver.
//!
//! vfsd self-mounts the Seraph root partition at `/` (and the boot ESP at
//! `/esp` and the data partitions at their paths) during startup, before
//! serving any request; the runtime `MOUNT` IPC mounts the root or the
//! data role at a path, resolved as the self-mount resolves it, and only
//! test fixtures call it. The swap partition is never mounted:
//! `GET_SWAP_PARTITION` hands its holder a raw partition cap.
//!
//! See `services/vfsd/README.md` for the design and
//! `services/fs/docs/fs-driver-protocol.md` for the driver-side protocol.

mod deadline;
mod driver;
mod endpoint;
mod fallthrough;
mod grants;
mod headroom;
mod hold;
mod lock;
mod partition;
mod restart;
mod role_guids;
mod sessions;
mod watch;
mod worker;
mod worker_pool;

use std::os::seraph::startup_info;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use ipc::fs_labels::UnmountReply;
use ipc::gate::{Admitted, gate};
use ipc::reply::Fault;
use ipc::serve::{Reply, next_request};
use ipc::vfsd_labels::{MAX_MOUNT_PATH, MountRole, VfsdOp};
use ipc::{IpcMessage, blk_labels};
use lock::Locked;
use namespace_protocol::driver::{self as fs_driver, DriverOp, Holder};
use namespace_protocol::{NodeId, NodeRequest, NsError};
use root_backend::{Mount, VfsdRootBackend};
use worker_pool::WorkerPool;

use crate::deadline::{Deadline, FALLTHROUGH_TIMEOUT_MS};
use crate::endpoint::Halves;
use crate::partition::{BlockCalls, BlockFault, Unread};

/// Number of threads that recv on the service endpoint. A concurrency knob
/// that bounds no capacity: a request that finds every handler busy waits in
/// the endpoint's queue for the next free thread. Nothing a handler blocks on,
/// its own IPC or a lock another request holds across its IPC, calls the
/// service endpoint, so the count cannot deadlock: not what a `MOUNT` handler
/// blocks on (the worker pool, procmgr's `CREATE_FROM_FILE`, whose binary
/// reads go to the fs driver that minted the file cap, the `NS_LOOKUP` walk
/// the namespace thread serves, the driver's bootstrap round, within
/// `ipc::bootstrap::ROUNDS_BOUND_MS`, and its `FS_MOUNT` probe, within
/// `driver::PROBE_TIMEOUT_MS`) and what an `UNMOUNT` handler blocks on (the
/// driver's `FS_UNMOUNT` and its death, each within a bound, and procmgr's
/// `DESTROY_PROCESS`), nor
/// the read of the storage statement after a runtime root `MOUNT` (the
/// `NS_LOOKUP` walk to it and procmgr's `READ_VERIFIED`, whose read goes to
/// the root fs driver) nor the discovery of new disks a `MOUNT` and each
/// `GET_SWAP_PARTITION` run before their role lookup: devmgr's `QUERY_DEVICE`,
/// the GPT reads of each new disk and the registration and unregistration of a
/// scratch page around them, with a bounded wait for devmgr to map it, and the
/// forced unmount of a mount on a new disk
/// found withdrawn, which blocks as an `UNMOUNT` does. A `GET_SWAP_PARTITION`
/// handler also waits for the discovery lock, held across one discovery, and
/// for the swap lock, which its holder keeps across a hand-out: one
/// `BLK_RETIRE_PARTITION` and one `REGISTER_PARTITION` call to the block
/// driver and one discovery. A session minter's request
/// (`sessions::serve_minter`) blocks on memmgr and on filesystem drivers: the
/// calls of its own walk, within one [`Deadline`] with the wait for another
/// request that is making the same session's endpoint to a driver, or taking
/// its run (`sessions::drivers::reach`), those of an owner directory's
/// creation, within one for each step, and those of a session's end, within
/// one for each driver. None of devmgr, memmgr, the block drivers and the
/// filesystem drivers calls vfsd's service endpoint.
///
/// A request that waits for a filesystem driver waits out a sleep that holds
/// the driver's disk only while another thread is free ([`hold::Hold`]), so of
/// these threads at most three do. At most three have asked a driver to unmount
/// or begun a `MOUNT`, which are waited for whatever the others do.
const SERVICE_THREAD_COUNT: usize = 4;

/// Number of threads that recv on the namespace endpoint. Two may wait on the
/// root filesystem's driver through a sleep that holds its disk, and the third
/// answers what needs no disk. Nothing they block on calls the namespace
/// endpoint: a fall-through calls the root filesystem's driver and, for the
/// phase, devmgr.
const NAMESPACE_THREAD_COUNT: usize = 3;

// Every path the storage statement names is one vfsd mounts at.
const _: () = assert!(storage_statement::MAX_PATH_LEN <= MAX_MOUNT_PATH);

// ── Data structures ────────────────────────────────────────────────────────

pub struct VfsdCaps
{
    pub procmgr_ep: u64,
    pub memmgr_ep: u64,
    /// The `block` class SEND init requested from devmgr; `QUERY_DEVICE` on
    /// it yields each disk's whole-disk cap.
    pub block_class: u64,
    /// The SEND on devmgr's registry endpoint that carries `PHASE_QUERY` alone.
    pub phase_query: u64,
    pub service_ep: u64,
    pub fatfs_module_cap: u64,
    /// The fatfs module's size in bytes, which its cap, covering whole
    /// pages, does not give: the length of the signed object procmgr
    /// verifies.
    pub fatfs_module_len: u64,
    pub self_aspace: u64,
    /// Worker-owned bootstrap endpoint. Populated after the bootstrap worker
    /// thread is spawned. Main derives badged SEND caps on this slot to hand
    /// to each fatfs child as its creator endpoint.
    pub bootstrap_ep: u64,
    /// The device the firmware booted from, from round 1
    /// (`ipc::vfsd_bootstrap`).
    pub boot_device: ipc::vfsd_bootstrap::BootDevice,
}

// ── Bootstrap ──────────────────────────────────────────────────────────────
//
// init → vfsd bootstrap plan:
//   Round 1 (3 caps, ipc::vfsd_bootstrap::BOOT_DEVICE_WORDS data words):
//     caps[0]: service endpoint (vfsd receives on this)
//     caps[1]: the `block` class SEND on devmgr's registry endpoint
//     caps[2]: a SEND on that endpoint carrying `PHASE_QUERY` alone
//     data:    the boot device record, laid out by `ipc::vfsd_bootstrap`
//   Round 2 (1 cap, 1 data word):
//     caps[0]: fatfs module memory cap
//     data[0]: the module's size in bytes, the signed object's length
//
// log_ep and procmgr_ep arrive via `ProcessInfo`/`StartupInfo`, not through
// this protocol.

/// Pull vfsd's bootstrap caps and boot device record from init. Every failure
/// is logged at error before `None` is returned, so the caller ends the process
/// through [`setup_failed`] with nothing more to log.
fn bootstrap_caps(info: &std::os::seraph::StartupInfo, ipc_buf: *mut u64) -> Option<VfsdCaps>
{
    if info.creator_endpoint == 0
    {
        std::os::seraph::log!(error: "no creator endpoint");
        return None;
    }
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let round1 = unsafe { ipc::bootstrap::request_round(info.creator_endpoint, ipc_buf) }
        .inspect_err(|e| std::os::seraph::log!(error: "bootstrap round refused, label={e:#x}"))
        .ok()?;
    if round1.cap_count < 3 || round1.done
    {
        std::os::seraph::log!(
            error: "bootstrap round 1 malformed, caps={} done={}",
            round1.cap_count,
            round1.done
        );
        return None;
    }
    let Some(boot_device) = round1
        .data
        .get(..round1.data_words)
        .and_then(ipc::vfsd_bootstrap::BootDevice::from_words)
    else
    {
        std::os::seraph::log!(error: "boot device record malformed");
        return None;
    };
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let round2 = unsafe { ipc::bootstrap::request_round(info.creator_endpoint, ipc_buf) }
        .inspect_err(|e| std::os::seraph::log!(error: "bootstrap round refused, label={e:#x}"))
        .ok()?;
    if round2.cap_count < 1 || !round2.done || round2.data_words < 1 || round2.data[0] == 0
    {
        std::os::seraph::log!(
            error: "fatfs module round malformed, caps={} done={} words={}",
            round2.cap_count,
            round2.done,
            round2.data_words
        );
        return None;
    }

    Some(VfsdCaps {
        service_ep: round1.caps[0],
        block_class: round1.caps[1],
        phase_query: round1.caps[2],
        procmgr_ep: info.procmgr_endpoint,
        memmgr_ep: info.memmgr_endpoint,
        fatfs_module_cap: round2.caps[0],
        fatfs_module_len: round2.data[0],
        self_aspace: info.self_aspace,
        bootstrap_ep: 0,
        boot_device,
    })
}

/// Log the boot device init handed over, one line per part.
fn log_boot_device(device: &ipc::vfsd_bootstrap::BootDevice)
{
    match device.esp
    {
        Some(esp) => std::os::seraph::log!(
            "boot ESP: partition={} first_block={} blocks={}",
            esp.partition_number,
            esp.start_lba,
            esp.size_lba
        ),
        None => std::os::seraph::log!("boot ESP: not reported"),
    }
    match device.location
    {
        Some(pci) => std::os::seraph::log!(
            "boot controller: PCI {:04x}:{:02x}:{:02x}.{}",
            pci.segment,
            pci.bus,
            pci.device,
            pci.function
        ),
        None => std::os::seraph::log!("boot controller: not reported"),
    }
}

/// The boot disk among `disks`, the disks held at startup: the one at the
/// location the firmware reported, compared whole, that carries the boot ESP
/// its device path describes (`roles::find_boot_disk`). With none, logs why,
/// with what the firmware reported and where each held disk sits, and
/// returns `None`: then no role resolves on any disk, and the root
/// self-mount fails.
fn identify_boot_disk(
    device: &ipc::vfsd_bootstrap::BootDevice,
    disks: &[partition::Disk],
) -> Option<BootDisk>
{
    let esp = device.esp.map(|esp| roles::PartitionDescriptor {
        type_guid: role_guids::EFI_SYSTEM_PARTITION,
        unique_guid: esp.partition_guid,
        number: esp.partition_number,
        first_lba: esp.start_lba,
        length_lba: esp.size_lba,
    });
    let found = match &esp
    {
        None => Err(String::from("boot ESP not reported")),
        Some(esp) =>
        {
            let held = disks
                .iter()
                .map(|d| (d.location.as_ref(), d.partitions.as_slice()));
            roles::find_boot_disk(device.location.as_ref(), esp, held)
                .map(|index| BootDisk { index, esp: *esp })
                .map_err(|e| e.to_string())
        }
    };
    match found
    {
        Ok(boot) =>
        {
            let disk = disks.get(boot.index);
            std::os::seraph::log!(
                "boot disk found, disk={} location={}",
                disk.map_or(0, |d| d.ordinal),
                Where(disk.and_then(|d| d.location))
            );
            Some(boot)
        }
        Err(why) =>
        {
            std::os::seraph::log!(
                error: "no boot disk: {why}, controller={}",
                Where(device.location)
            );
            if let Some(esp) = &esp
            {
                let guid = storage_statement::format_guid(&esp.unique_guid);
                std::os::seraph::log!(
                    error: "esp_partition={} esp_guid={} esp_first_lba={} esp_length_lba={}",
                    esp.number,
                    core::str::from_utf8(&guid).unwrap_or_default(),
                    esp.first_lba,
                    esp.length_lba
                );
            }
            for d in disks
            {
                std::os::seraph::log!(
                    error: "held_disk={} location={} partitions={}",
                    d.ordinal,
                    Where(d.location),
                    d.partitions.len()
                );
            }
            None
        }
    }
}

/// A disk's or a controller's location, as the log lines write it.
struct Where(Option<ipc::vfsd_bootstrap::PciLocation>);

impl core::fmt::Display for Where
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        match self.0
        {
            Some(pci) => write!(
                f,
                "PCI {:04x}:{:02x}:{:02x}.{}",
                pci.segment, pci.bus, pci.device, pci.function
            ),
            None => f.write_str("none"),
        }
    }
}

// ── Entry point ────────────────────────────────────────────────────────────

/// End vfsd for a setup failure the caller has logged, with
/// `EXIT_SETUP_FAILED` (docs/supervision.md § Setup Failure): through
/// `std::process::exit`, since the log sender still holds the line, which an
/// exit by system call would lose.
fn setup_failed() -> !
{
    std::process::exit(ipc::setup_failure::EXIT_SETUP_FAILED.cast_signed())
}

#[expect(
    clippy::too_many_lines,
    reason = "vfsd's main is the in-order startup transcript — bootstrap caps, worker pool, block \
              class watch, disk discovery, namespace endpoint create, runtime leak, \
              namespace- and watch-thread spawn, service-thread fanout, then the calling \
              thread's own service loop. Each step depends on the prior step's locals; splitting introduces threading \
              those locals through helper arguments without buying any structural clarity"
)]
fn main() -> !
{
    std::os::seraph::log::register_name(b"vfsd");
    // A restart of logd reads its binary through this server under bounded
    // calls, so no log call of it may wait on a dead logd before a reply: its
    // log sender sends its lines (runtime/ruststd/README.md § Held log lines).
    std::os::seraph::log::send_from_thread();
    let info = startup_info();

    #[expect(
        clippy::cast_ptr_alignment,
        reason = "IPC buffer is registered by `std::os::seraph::_start` and page-aligned by the \
                  boot protocol; `info.ipc_buffer` carries the same VA as a `*mut u8` we \
                  reinterpret as `*mut u64` (4 KiB page alignment ≫ u64)"
    )]
    let ipc_buf = info.ipc_buffer.cast::<u64>();

    // A core of vfsd would be written through it, so the crash service
    // must write none: declare it on the core path before it serves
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

    // `bootstrap_caps` has logged why it failed.
    let Some(mut caps) = bootstrap_caps(info, ipc_buf)
    else
    {
        setup_failed();
    };

    std::os::seraph::log!("starting");
    log_boot_device(&caps.boot_device);

    if caps.service_ep == 0 || caps.block_class == 0 || caps.phase_query == 0
    {
        std::os::seraph::log!(error: "missing required endpoints");
        setup_failed();
    }

    // Spawn the worker pool before any MOUNT can arrive.
    let Some(pool) = WorkerPool::new()
    else
    {
        std::os::seraph::log!(emergency: "FATAL: worker pool setup failed");
        setup_failed();
    };
    caps.bootstrap_ep = pool.bootstrap_ep();

    // Every driver's end goes to the reaper, so none is started without it.
    let Ok(reaper) = endpoint::start_reaper()
    else
    {
        std::os::seraph::log!(emergency: "FATAL: reaper thread start failed");
        setup_failed();
    };

    // Watch the block class before the discovery, so a disk withdrawn after
    // it signals the watch thread (`watch::WatchSet`).
    let Some(watch) = watch::WatchSet::new(caps.block_class, ipc_buf)
    else
    {
        std::os::seraph::log!(emergency: "FATAL: block class watch setup failed");
        setup_failed();
    };

    // Hold every block device devmgr serves and parse each one's GPT: the
    // boot disk is found among them, and a statement may name a partition on
    // any of them.
    std::os::seraph::log!(debug: "querying devmgr for block devices");
    let mut discovery =
        partition::Discovery::new(caps.block_class, caps.memmgr_ep, caps.self_aspace);
    let mut disks = discovery.discover(Unread::Wait, ipc_buf);
    // The boot disk is told from every disk at its location, so a disk that may be
    // it and is not read yet, since its driver waits for devmgr, is waited for,
    // logged each minute, until it is read or its driver refuses or fails. Without
    // it there is no root filesystem, so a devmgr that never answers holds the
    // startup here. Any other disk is left to a later discovery.
    while discovery.may_hold_boot_disk(caps.boot_device.location.as_ref())
    {
        let found = discovery.discover(Unread::Wait, ipc_buf);
        if disks.try_reserve(found.len()).is_err()
        {
            std::os::seraph::log!(emergency: "FATAL: no memory to hold the disks");
            setup_failed();
        }
        disks.extend(found);
    }
    if disks.is_empty()
    {
        std::os::seraph::log!(error: "no block device available");
        setup_failed();
    }
    // The boot disk is fixed from the disks held now: the root and `/esp`
    // resolve on it alone, and every other role on it unless the storage
    // statement names its partition (docs/storage.md § GPT Role-GUID
    // Discovery).
    let boot_disk = identify_boot_disk(&caps.boot_device, &disks);

    // Namespace endpoint: separate recv surface for the cap-native
    // protocol (`NS_LOOKUP` / `NS_STAT` / `NS_READDIR`) against vfsd's
    // synthetic root. The service endpoint carries only `MOUNT`, `UNMOUNT`,
    // `GET_SYSTEM_ROOT_CAP` and `GET_SWAP_PARTITION`; the namespace
    // endpoint is separated so
    // its threads serve every walk while the service threads mount.
    let Some(namespace_ep) = std::os::seraph::create_endpoint()
    else
    {
        std::os::seraph::log!(emergency: "FATAL: namespace endpoint creation failed");
        setup_failed();
    };

    // Vfsd-internal system-root cap. Used for vfsd's own walks (e.g.
    // resolving `/system/services/fs/fatfs` before a worker spawns a fresh fatfs
    // instance via procmgr `CREATE_FROM_FILE`). Mirrors the cap shape
    // returned by `GET_SYSTEM_ROOT_CAP` to external callers.
    let badge = namespace_protocol::pack(
        namespace_protocol::NodeId::ROOT,
        namespace_protocol::NamespaceRights::ALL,
    );
    let Ok(system_root_cap) =
        syscall::cap_derive_badge(namespace_ep, syscall::RIGHTS_EP_SEND, badge)
    else
    {
        std::os::seraph::log!(emergency: "FATAL: internal system-root cap derive failed");
        setup_failed();
    };

    let tree = storage_layout_tree();
    let Some(sessions) = tree
        .find(OWNERS_PATH)
        .and_then(|owners| sessions::Sessions::new(caps.self_aspace, owners))
    else
    {
        std::os::seraph::log!(emergency: "FATAL: session table setup failed");
        setup_failed();
    };

    let boot_module_cap = caps.fatfs_module_cap;
    let hold = hold::Hold::new(
        caps.phase_query,
        SERVICE_THREAD_COUNT,
        NAMESPACE_THREAD_COUNT,
    );
    let runtime: &'static VfsdRuntime = Box::leak(Box::new(VfsdRuntime {
        caps,
        discovery: Locked::new(discovery),
        disks: Locked::new(disks),
        watch,
        pool,
        reaper,
        boot_module_cap: Locked::new(boot_module_cap),
        namespace_ep,
        system_root_cap,
        root_backend: Locked::new(tree),
        swap: Locked::new(swap::SwapPartition::new()),
        grants: Locked::new(grant::Grants::new()),
        boot_disk,
        statement: OnceLock::new(),
        sessions,
        hold,
    }));

    // Spawn the namespace threads first: the `/esp` self-mount below
    // takes the VFS spawn path, which re-enters vfsd's namespace endpoint
    // to resolve `/system/services/fs/fatfs`.
    for i in 0..NAMESPACE_THREAD_COUNT
    {
        if std::thread::Builder::new()
            .name(std::format!("vfsd-namespace-{i}"))
            .spawn(move || namespace_loop(runtime))
            .is_err()
        {
            std::os::seraph::log!(emergency: "FATAL: namespace thread spawn failed");
            setup_failed();
        }
    }

    // Self-mount the root filesystem (and the ESP) before any service
    // thread can serve `GET_SYSTEM_ROOT_CAP`, so the seed system-root cap
    // is never handed out against an unmounted root. On failure vfsd still
    // serves: `GET_SYSTEM_ROOT_CAP` replies `NO_MOUNT` so init FATALs
    // promptly rather than blocking forever.
    if !self_mount(runtime, ipc_buf)
    {
        std::os::seraph::log!(warn: "root not mounted");
    }

    // Spawn the service threads. Each runs the same recv/dispatch loop on
    // the shared service endpoint.
    for i in 0..SERVICE_THREAD_COUNT
    {
        let name = std::format!("vfsd-service-{i}");
        if std::thread::Builder::new()
            .name(name)
            .spawn(move || service_loop(runtime))
            .is_err()
        {
            std::os::seraph::log!(emergency: "FATAL: service helper thread spawn failed");
            setup_failed();
        }
    }

    // Main becomes the watch thread: it acts on driver deaths and disk
    // removals. The loss of the root ends vfsd from whichever thread finds
    // it (`watch::root_lost`), since an address-space exit ends the whole
    // process (docs/process-lifecycle.md § Exit reason). A death or a class
    // change from before the loop starts stays pending in the set, so the
    // loop acts on it once it waits.
    std::os::seraph::log!(debug: "entering the watch loop");
    watch::watch_loop(runtime)
}

/// Live state shared by every service-handler thread. `Box::leak`ed at
/// startup so workers and helper threads can reference it as `'static`
/// without per-thread `Arc` clones.
pub struct VfsdRuntime
{
    pub caps: VfsdCaps,
    /// Disk discovery's state: the next ordinal to query. Held across a whole
    /// discovery, so one runs at a time; taken before `disks`, never after it.
    pub discovery: Locked<partition::Discovery>,
    /// Every block device devmgr served vfsd, each with its whole-disk cap
    /// and its used GPT partition entries, in the order found: at startup,
    /// then by the discovery before each runtime role lookup (`find_partition`
    /// and each `GET_SWAP_PARTITION`). A disk devmgr
    /// withdrew stays, marked removed, so a mount record's disk index keeps
    /// naming it. Held only across reads and updates of the table, never
    /// across IPC, and never together with `root_backend`.
    pub disks: Locked<Vec<partition::Disk>>,
    /// The wait set the watch thread waits on (`watch::WatchSet`).
    pub watch: watch::WatchSet,
    pub pool: WorkerPool,
    /// What ends the endpoints the filesystem drivers serve ([`endpoint`]), on
    /// a thread of its own.
    pub reaper: Arc<endpoint::Reaper>,
    /// Boot-module fatfs cap consumed (and zeroed) by the very first MOUNT.
    /// Locked because that MOUNT may land on any handler thread.
    pub boot_module_cap: Locked<u64>,
    /// Un-badged SEND on vfsd's own namespace endpoint. Source of every
    /// node cap minted on the synthetic root (the system-root cap and
    /// any descendants that resolve to vfsd-local nodes — currently
    /// none, since the synthetic root only carries External entries).
    pub namespace_ep: u64,
    /// Badged SEND on `namespace_ep` addressing the synthetic root at
    /// full namespace rights. Vfsd's own copy of the system-root cap,
    /// minted at boot. Used by worker threads to walk the namespace
    /// (e.g. resolving `/system/services/fs/fatfs`) before issuing
    /// `procmgr_labels::CREATE_FROM_FILE`.
    pub system_root_cap: u64,
    /// Synthetic system-root backend. Service handlers append entries
    /// on each successful MOUNT; the namespace dispatchers read on each
    /// `NS_*` request.
    pub root_backend: Locked<VfsdRootBackend>,
    /// The grant cap of the swap partition's current grant, which each
    /// `GET_SWAP_PARTITION` cuts off and registers anew. The lock is held
    /// across a whole hand-out, so one request's registration and another's
    /// cut-off never interleave. It is the outermost lock: taken with none of
    /// the others held, while a hand-out can take any of them under it, since
    /// its discovery may find a disk withdrawn and unmount what was on it.
    pub swap: Locked<swap::SwapPartition>,
    /// The partitions granted to mounts' drivers ([`grants`]). Held only for
    /// a read or an update of the ledger, never across IPC, with no other lock
    /// taken under it, and taken with none held but `swap`.
    pub grants: Locked<grant::Grants>,
    /// The disk the firmware booted from, identified once at startup
    /// ([`identify_boot_disk`]); `None` when there is none, and then no
    /// role resolves on any disk. A disk index in `disks`, which keeps a
    /// removed disk, so it names the same disk for the rest of the boot.
    pub boot_disk: Option<BootDisk>,
    /// The storage statement (`storage_statement::PATH`), read once after
    /// the root mount ([`read_statement`]); unset until then, and read as
    /// naming nothing ([`VfsdRuntime::statement`]).
    pub statement: OnceLock<storage_statement::Statement>,
    /// The session minters' sessions and owners watches
    /// ([`sessions::Sessions`]).
    pub sessions: sessions::Sessions,
    /// What the waits on filesystem drivers share while a sleep holds the
    /// disks. Its locks are taken for a moment each, with no lock taken under
    /// them, and never across the question to devmgr.
    pub hold: hold::Hold,
}

impl VfsdRuntime
{
    /// The storage statement read after the root mount, or the statement
    /// that names nothing before it, or when none was taken.
    fn statement(&self) -> &storage_statement::Statement
    {
        static NOTHING: storage_statement::Statement = storage_statement::Statement::new();
        self.statement.get().unwrap_or(&NOTHING)
    }
}

/// The boot disk: its index in `VfsdRuntime::disks` and the boot ESP the
/// firmware's device path describes, which it carries.
#[derive(Clone, Copy, Debug)]
pub struct BootDisk
{
    pub index: usize,
    pub esp: roles::PartitionDescriptor,
}

// ── Service loop ───────────────────────────────────────────────────────────

/// Service-handler entry. One copy of this loop runs per
/// [`SERVICE_THREAD_COUNT`] thread; all share the [`VfsdRuntime`].
/// The threads let independent requests proceed while one handler waits
/// on a fatfs spawn; correctness does not depend on their count (see
/// [`SERVICE_THREAD_COUNT`]).
///
/// Concurrency invariants. `MOUNT` routes into `do_mount`, and a
/// successful root `MOUNT` then auto-mounts `/esp` and the data paths
/// through `auto_mount_role` ([`after_root_mount`]); all of them reach `do_mount_internal`, which
/// mutates shared runtime state under the `VfsdRuntime` mutexes:
/// - `rt.boot_module_cap` — `Locked`; swapped to zero by the first mount
///   that reaches the driver spawn, whether or not it succeeds.
/// - `rt.root_backend` — `Locked`; the synthetic-root tree's only
///   mutator. `VfsdRootBackend::can_install` and
///   `VfsdRootBackend::install` reject an already-terminal entry, so
///   two concurrent MOUNTs targeting the same path serialise on the
///   lock and the loser sees `can_install` (or, if both pass that
///   check before either installs, `install`) reject. `UNMOUNT`
///   (`do_unmount`) begins a removal under the same lock, and only the
///   request that began it ends it (`restore_mount` or `remove_mount`):
///   meanwhile a `MOUNT` at the path is refused and a second `UNMOUNT`
///   finds the removal under way. The watch thread begins removals under
///   the same lock, after a driver's death or a disk's loss, and restarts
///   after a driver's death, which a restart thread ends under it
///   (`restart`); a restart is refused as a removal under way is. Every
///   remover or restarter takes the mount's death queue out of the watch set
///   in the hold that begins the removal or the restart (the claim rule of
///   `watch`).
/// - `rt.discovery` — `Locked`; held across a discovery of new disks, a
///   `MOUNT`'s or a `GET_SWAP_PARTITION`'s, so one runs at a time.
/// - `rt.disks` — `Locked`; held only across reads and updates of the disk
///   table, taken after `rt.discovery` when both are, and never together
///   with `rt.root_backend`.
/// - `rt.grants` — `Locked`; held only for a read or an update of the
///   ledger, with no other lock taken under it, and taken with none held but
///   `rt.swap`. Of two concurrent MOUNTs
///   of a partition, the second is refused at the ledger
///   (`grants::make`) while the first one's grant of it stands.
///
/// No `do_mount`- or `do_unmount`-touched state is shared without one of
/// these locks. Each is taken with a hold of the thread's log lines, sent
/// once the lock is released (`lock`). `GET_SWAP_PARTITION` holds
/// `rt.swap` across a hand-out, which runs a discovery: it takes
/// `rt.discovery` and then `rt.disks`, and, when it finds a disk withdrawn,
/// unmounts what was on it (`watch::probe_disk`) under `rt.root_backend`,
/// `rt.grants` and the sessions' locks. So `rt.swap` is outermost: nothing
/// takes it while it holds any other of these locks.
fn service_loop(rt: &'static VfsdRuntime) -> !
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    if ipc_buf.is_null()
    {
        std::os::seraph::log!(error: "service thread has no registered IPC buffer");
        syscall::thread_exit();
    }

    let mut guard = ipc::recv_guard::RecvGuard::new(recv_pool::log_recv_failure);
    hold::serve_as(session::hold::Server::Service);
    // The other service threads (`SERVICE_THREAD_COUNT`) receive on the
    // service endpoint too.
    let mut reply = Reply::pooled();
    loop
    {
        // SAFETY: ipc_buf is the thread-registered IPC buffer page.
        let recv = match unsafe { next_request(rt.caps.service_ep, &mut reply, ipc_buf) }
        {
            Ok(recv) => recv,
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        guard.on_success();
        dispatch_service_request(&recv, ipc_buf, rt, &mut reply);
    }
}

/// Serves one request received on the service endpoint: gates it on
/// `vfsd_labels::TABLE`, which refuses a label, word count, badge kind,
/// right or capability count no row admits, then hands it to its operation's
/// handler, which replies.
fn dispatch_service_request(
    recv: &IpcMessage,
    ipc_buf: *mut u64,
    rt: &'static VfsdRuntime,
    reply: &mut Reply,
)
{
    let admitted = match gate(&ipc::vfsd_labels::TABLE, recv)
    {
        Ok(admitted) => admitted,
        Err(refused) =>
        {
            std::os::seraph::log!(
                warn: "service request refused: label={:#x} {:?}",
                recv.label, refused.refusal()
            );
            reply.set(refused.reply());
            return;
        }
    };
    match admitted.op()
    {
        VfsdOp::Mount => handle_mount_request(&admitted, ipc_buf, rt, reply),
        VfsdOp::Unmount => handle_unmount_request(&admitted, ipc_buf, rt, reply),
        VfsdOp::GetSystemRootCap => handle_get_system_root_cap(rt, reply),
        VfsdOp::GetSwapPartition => handle_get_swap_partition(ipc_buf, rt, reply),
        VfsdOp::Minter(op) => sessions::serve_minter(rt, op, &admitted, ipc_buf, reply),
    }
}

// ── Namespace dispatcher ──────────────────────────────────────────────────

/// The loop of each of the [`NAMESPACE_THREAD_COUNT`] threads that serve
/// `NS_*` requests against vfsd's synthetic root.
///
/// Every backend operation is an in-memory walk of one node's children, or of
/// one node's ancestors, under `rt.root_backend`; the only blocking calls are
/// those of a request that falls through, made with no lock held. For one
/// request they end by one [`Deadline`], which waits out a sleep that holds the
/// root filesystem's disk while another of the threads is free: so a request
/// the tree answers alone, and one refused with `Held`, are served meanwhile.
///
/// The threads share that lock and the calls' [`hold::Hold`], and nothing else
/// that changes. [`fallthrough::serve`] makes its calls on the calling
/// thread's own `ipc_buf` page, after the request was copied out of it, and
/// reads only the copied request and the copied replies
/// (`docs/ipc-design.md` § Multi-threaded servers).
fn namespace_loop(rt: &'static VfsdRuntime) -> !
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    if ipc_buf.is_null()
    {
        std::os::seraph::log!(error: "namespace thread has no registered IPC buffer");
        syscall::thread_exit();
    }

    let mut guard = ipc::recv_guard::RecvGuard::new(recv_pool::log_recv_failure);
    hold::serve_as(session::hold::Server::Namespace);
    // The other namespace threads (`NAMESPACE_THREAD_COUNT`) receive on the
    // namespace endpoint too.
    let mut reply = Reply::pooled();
    loop
    {
        // SAFETY: ipc_buf is the thread-registered IPC buffer page.
        let recv = match unsafe { next_request(rt.namespace_ep, &mut reply, ipc_buf) }
        {
            Ok(recv) => recv,
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        guard.on_success();
        let deadline = Deadline::start(&rt.hold);

        let admitted = match gate(&fs_driver::TABLE, &recv)
        {
            Ok(admitted) => admitted,
            Err(refused) =>
            {
                reply.set(refused.reply());
                continue;
            }
        };
        let Some(request) = node_request(&admitted, &mut reply)
        else
        {
            continue;
        };

        // Root-fs entries remain reachable unless a registered mount shadows
        // them (docs/namespace-model.md): what no child of the node covers is
        // the root filesystem's to answer.
        if fallthrough::serve(rt, None, &request, &deadline, ipc_buf, &mut reply)
        {
            continue;
        }

        let mut backend = rt.root_backend.lock();
        // rt.namespace_ep is the un-badged source for child caps minted by
        // the protocol crate's `cap_derive_badge` calls.
        namespace_protocol::dispatch_request(&mut *backend, &request, rt.namespace_ep, &mut reply);
    }
}

/// The namespace request the fs-driver protocol's table admitted as
/// `admitted`. A request of another operation (`FS_*`), which only a
/// filesystem driver serves, is answered `fs_errors::UNKNOWN_OPCODE` with its
/// caps deleted, and is `None`. So is an `NS_STAT` on an open cap, answered
/// [`fs_driver::dead_open`]: vfsd keeps no opens, so the badge names none, and
/// its id is not a node's.
///
/// The gate deletes the caps of a request it refuses and no `NS_*` row
/// admits one, so with the deletion here a caller cannot fill vfsd's
/// `CSpace` with the caps of its requests.
pub(crate) fn node_request<'m>(
    admitted: &Admitted<'m, DriverOp>,
    reply: &mut Reply,
) -> Option<NodeRequest<'m>>
{
    let refusal = match (admitted.op(), fs_driver::holder(admitted))
    {
        (DriverOp::Node(_), Holder::Open(..)) => fs_driver::dead_open(admitted.label()),
        (DriverOp::Node(op), _) => return Some(NodeRequest::new(op, admitted)),
        _ => ipc::fs_errors::UNKNOWN_OPCODE,
    };
    delete_caps(admitted.caps());
    reply.set_status(refusal);
    None
}

/// Delete each capability of `caps`, those of a request vfsd does not take.
pub(crate) fn delete_caps(caps: &[u64])
{
    for &cap in caps
    {
        if cap != 0
        {
            let _ = syscall::cap_delete(cap);
        }
    }
}

// ── System-root cap delivery ─────────────────────────────────────────────

/// Handle [`vfsd_labels::GET_SYSTEM_ROOT_CAP`]: mint a fresh badged SEND
/// on vfsd's namespace endpoint addressing the synthetic root at full
/// rights and reply with it.
///
/// Source for the seed cap init holds at bootstrap and from which all
/// later tier-3 namespace-cap distribution flows. The dispatcher gates
/// this entry on a client badge carrying [`vfsd_labels::SEED_AUTHORITY`]
/// on the caller's service-endpoint cap: holding the right is equivalent to holding
/// the system-root cap, so only consumers explicitly entrusted with
/// seed authority reach this handler.
///
/// Replies [`vfsd_errors::NO_MOUNT`] when the root filesystem is not
/// mounted. vfsd self-mounts root before any service thread starts, so
/// this fires only when the self-mount failed (no `SERAPH_ROOT`
/// partition, or fatfs bring-up failed); init then FATALs instead of
/// receiving a system-root cap that resolves against an empty root.
fn handle_get_system_root_cap(rt: &VfsdRuntime, reply: &mut Reply)
{
    if rt.root_backend.lock().root_mount_cap() == 0
    {
        std::os::seraph::log!(warn: "GET_SYSTEM_ROOT_CAP rejected: root not mounted");
        reply.set_status(ipc::vfsd_errors::NO_MOUNT);
        return;
    }

    let badge = namespace_protocol::pack(
        namespace_protocol::NodeId::ROOT,
        namespace_protocol::NamespaceRights::ALL,
    );
    let answer = if let Ok(cap) =
        syscall::cap_derive_badge(rt.namespace_ep, syscall::RIGHTS_EP_SEND, badge)
    {
        IpcMessage::builder(ipc::vfsd_errors::SUCCESS)
            .cap(cap)
            .build()
    }
    else
    {
        std::os::seraph::log!(warn: "GET_SYSTEM_ROOT_CAP derive failed");
        IpcMessage::new(ipc::vfsd_errors::IO_ERROR)
    };
    reply.set_or_delete_caps(answer);
}

// ── Swap-partition hand-out ─────────────────────────────────────────────────

/// The operations of a swap-partition hand-out, carried out with the held
/// disks' GPTs, the block drivers, and capability syscalls on this thread's
/// IPC buffer.
struct SwapIo<'a>
{
    rt: &'a VfsdRuntime,
    ipc_buf: *mut u64,
}

impl grant::GrantOps for SwapIo<'_>
{
    fn retire(&mut self, cap: u64) -> grant::Step
    {
        PartitionIo(self.ipc_buf).retire(cap)
    }

    fn delete(&mut self, cap: u64)
    {
        PartitionIo(self.ipc_buf).delete(cap);
    }
}

impl swap::SwapOps for SwapIo<'_>
{
    fn lookup(&mut self) -> Result<roles::PartitionLocation, roles::LookupError>
    {
        // The role resolves as a mount role does (docs/storage.md § GPT
        // Role-GUID Discovery): the partition the statement names, on any
        // disk devmgr serves, so the discovery first holds each disk served
        // since the last one; else the boot disk's by type and priority.
        discover_new_disks(self.rt, self.ipc_buf);
        resolve_role(self.rt, Want::Swap)
    }

    fn register(&mut self, location: &roles::PartitionLocation) -> Option<grant::Registration>
    {
        // The lookup ran over `rt.disks`, so its index is in range; a disk
        // removed since holds no cap, and the registration fails.
        let blk_ep = held_disk_cap(self.rt, location.disk)?;
        register_partition(
            blk_ep,
            location.first_lba,
            location.length_lba,
            self.ipc_buf,
        )
    }
}

/// Handle [`vfsd_labels::GET_SWAP_PARTITION`]: hand the caller a
/// `SEND_GRANT` on the swap partition from a grant of its own, cutting off
/// the grant an earlier hand-out made ([`swap::SwapPartition::hand_out`]).
///
/// The dispatcher admits only a client badge carrying `SWAP_AUTHORITY`. Each request
/// resolves and registers the partition, never startup
/// ([`resolve_role`], after [`discover_new_disks`]): the one the storage
/// statement names, else the boot disk's by type and priority. With none,
/// the request replies [`vfsd_errors::NO_MOUNT`]; so does a tie, and a
/// named partition that is no swap partition.
/// A failed cut-off of the previous grant or a failed registration replies
/// [`vfsd_errors::IO_ERROR`].
fn handle_get_swap_partition(ipc_buf: *mut u64, rt: &VfsdRuntime, reply: &mut Reply)
{
    let handed = rt.swap.lock().hand_out(&mut SwapIo { rt, ipc_buf });
    let answer = match handed
    {
        Ok(cap) => IpcMessage::builder(ipc::vfsd_errors::SUCCESS)
            .cap(cap)
            .build(),
        Err(e) =>
        {
            std::os::seraph::log!(warn: "GET_SWAP_PARTITION failed: {e:?}");
            let label = match e
            {
                swap::HandOutError::NoPartition | swap::HandOutError::Ambiguous =>
                {
                    ipc::vfsd_errors::NO_MOUNT
                }
                swap::HandOutError::CutOff | swap::HandOutError::Register =>
                {
                    ipc::vfsd_errors::IO_ERROR
                }
            };
            IpcMessage::new(label)
        }
    };
    // vfsd keeps the grant cap, so a reply that is not delivered deletes the
    // caller's cap and the grant stays for the next hand-out to cut off.
    reply.set_or_delete_caps(answer);
}

// ── MOUNT handler ──────────────────────────────────────────────────────────

/// What a mount of the role a `MOUNT` request names, at `path`, asks
/// [`resolve_role`] for (docs/storage.md § GPT Role-GUID Discovery).
const fn want(role: MountRole, path: &[u8]) -> Want<'_>
{
    match role
    {
        MountRole::Root => Want::Root,
        MountRole::Data => Want::Data(path),
    }
}

/// A partition vfsd mounts or hands out, as [`resolve_role`] resolves it.
#[derive(Clone, Copy, Debug)]
enum Want<'a>
{
    /// The root partition: the boot disk's by type and priority.
    Root,
    /// The boot ESP the firmware's device path describes, on the boot disk.
    Esp,
    /// A data partition mounted at the path: the one the statement names
    /// for the path, else the boot disk's by type and priority.
    Data(&'a [u8]),
    /// The swap partition: the one the statement names, else the boot
    /// disk's by type and priority.
    Swap,
}

impl Want<'_>
{
    /// The GPT partition type GUID the partition carries.
    fn type_guid(self) -> [u8; 16]
    {
        match self
        {
            Want::Root => role_guids::SERAPH_ROOT,
            Want::Esp => role_guids::EFI_SYSTEM_PARTITION,
            Want::Data(_) => role_guids::SERAPH_DATA,
            Want::Swap => role_guids::SERAPH_SWAP,
        }
    }

    /// The partition the statement names for it: its disk and unique GUID.
    fn named(self, statement: &storage_statement::Statement) -> Option<&storage_statement::Named>
    {
        match self
        {
            Want::Root | Want::Esp => None,
            Want::Data(path) => statement.named(storage_statement::Role::Data, Some(path)),
            Want::Swap => statement.named(storage_statement::Role::Swap, None),
        }
    }
}

impl core::fmt::Display for Want<'_>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        match self
        {
            Want::Root => f.write_str("root"),
            Want::Esp => f.write_str("/esp"),
            Want::Data(path) =>
            {
                f.write_str(core::str::from_utf8(path).unwrap_or("<non-UTF-8 path>"))
            }
            Want::Swap => f.write_str("swap"),
        }
    }
}

/// The place a statement's disk field binds a partition to, in the
/// locations devmgr reports for the held disks.
fn bound_disk(disk: storage_statement::Disk) -> roles::BoundDisk<ipc::vfsd_bootstrap::PciLocation>
{
    match disk
    {
        storage_statement::Disk::Boot => roles::BoundDisk::Boot,
        storage_statement::Disk::Pci(at) =>
        {
            roles::BoundDisk::At(ipc::vfsd_bootstrap::PciLocation {
                segment: at.segment,
                bus: at.bus,
                device: at.device,
                function: at.function,
            })
        }
    }
}

/// The disk a statement binds a partition to, as vfsd's lines name it: the
/// boot disk, or the location in the form a disk's line gives it.
struct Bound(storage_statement::Disk);

impl core::fmt::Display for Bound
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        match bound_disk(self.0)
        {
            roles::BoundDisk::Boot => f.write_str("the boot disk"),
            roles::BoundDisk::At(at) => core::fmt::Display::fmt(&Where(Some(at)), f),
        }
    }
}

/// Resolve `want` to a partition, over the held disks (docs/storage.md § GPT
/// Role-GUID Discovery). With no boot disk nothing resolves. The root resolves
/// on the boot disk by type and priority, `/esp` is the boot ESP on the boot
/// disk, and a role the statement names resolves to the named partition on the
/// disk the statement binds it to only (`roles::resolve_named`: the boot disk, or
/// the disks at a PCI location); a role not named resolves on the boot disk by
/// type and priority. A disk neither the boot disk nor named takes no role.
/// Logs the partition it resolved, with its disk's location, or why none: for a
/// named partition seen only on a disk outside its place, that disk.
fn resolve_role(
    rt: &VfsdRuntime,
    want: Want<'_>,
) -> Result<roles::PartitionLocation, roles::LookupError>
{
    let Some(boot) = rt.boot_disk
    else
    {
        std::os::seraph::log!(warn: "{want}: no partition, no boot disk");
        return Err(roles::LookupError::NotFound);
    };
    let named = want
        .named(rt.statement())
        .map(|entry| (entry.disk, entry.guid));
    let disks = rt.disks.lock();
    let on_boot = disks
        .get(boot.index)
        .map_or(&[][..], |d| d.partitions.as_slice());
    let found = match (want, named)
    {
        (Want::Esp, _) if boot.esp.on(on_boot) => Ok(roles::PartitionLocation {
            disk: boot.index,
            first_lba: boot.esp.first_lba,
            length_lba: boot.esp.length_lba,
        }),
        (Want::Esp, _) => Err(roles::LookupError::NotFound),
        (_, Some((disk, guid))) => roles::resolve_named(
            &want.type_guid(),
            &guid,
            &bound_disk(disk),
            boot.index,
            disks
                .iter()
                .map(|d| (d.location.as_ref(), d.partitions.as_slice())),
        ),
        (_, None) => roles::lookup_on_disk(boot.index, &want.type_guid(), on_boot),
    };
    let held = found.map(|location| {
        let disk = disks.get(location.disk);
        (
            location,
            disk.map_or(0, |d| d.ordinal),
            disk.and_then(|d| d.location),
        )
    });
    // The disk outside its place a named partition was seen on.
    let seen = match held
    {
        Err(roles::LookupError::Elsewhere { disk }) =>
        {
            disks.get(disk).map(|d| (d.ordinal, d.location))
        }
        _ => None,
    };
    drop(disks);
    let how = if named.is_some()
    {
        "named by the storage statement"
    }
    else
    {
        "on the boot disk"
    };
    let bound = named.map(|(disk, _)| Bound(disk));
    match held
    {
        Ok((location, ordinal, at)) =>
        {
            std::os::seraph::log!(
                "{want}: partition {how}, first_lba={} disk={ordinal} location={}",
                location.first_lba,
                Where(at)
            );
            Ok(location)
        }
        Err(e) =>
        {
            let why = match e
            {
                roles::LookupError::NotFound => "none found",
                roles::LookupError::DuplicateTie => "tied",
                roles::LookupError::WrongType => "wrong type",
                roles::LookupError::Elsewhere { .. } => "on another disk",
            };
            match (bound, seen)
            {
                (Some(bound), Some((ordinal, at))) => std::os::seraph::log!(
                    warn: "{want}: no partition {how}, bound={bound} seen_disk={ordinal} seen_location={}",
                    Where(at)
                ),
                (Some(bound), None) =>
                {
                    std::os::seraph::log!(warn: "{want}: no partition {how} on {bound}, {why}");
                }
                (None, _) => std::os::seraph::log!(warn: "{want}: no partition {how}, {why}"),
            }
            Err(e)
        }
    }
}

/// Mount the Seraph root partition at `/` during vfsd startup, then read
/// the storage statement and auto-mount the ESP and the data partitions
/// ([`after_root_mount`]).
///
/// Runs on the main thread before any service handler exists, so a
/// `GET_SYSTEM_ROOT_CAP` request can never observe an unmounted root.
/// A namespace dispatcher must already be running: the walk to the
/// statement, and the `/esp` and data mounts, which take the VFS spawn
/// path to resolve `/system/services/fs/fatfs`, re-enter vfsd's namespace
/// endpoint. Returns whether the root mount succeeded; the auto-mounts are
/// best-effort and never gate the return value. With no boot disk the root
/// resolves on no disk and the mount fails.
fn self_mount(rt: &VfsdRuntime, ipc_buf: *mut u64) -> bool
{
    match do_mount_internal(rt, ipc_buf, Want::Root, b"/", Discover::No)
    {
        Ok(caller_root_cap) =>
        {
            // The per-mount caller cap rides back to an IPC caller; the
            // self-mount has none, and vfsd reaches root through the
            // synthetic backend, so drop it.
            log_cap_delete("self-mount caller_root_cap", caller_root_cap);
            std::os::seraph::log!("root self-mounted at /");
            decline_root_disk_restart(rt, ipc_buf);
        }
        Err(code) =>
        {
            std::os::seraph::log!(emergency: "FATAL: root self-mount failed: code={code}");
            return false;
        }
    }

    after_root_mount(rt, ipc_buf);
    true
}

/// Once the root is mounted: read the storage statement, if it has not
/// been read, then auto-mount the boot ESP at `/esp`, each data partition
/// the statement names at its path, and, unless the statement names one for
/// [`OWNERS_PATH`], the boot disk's data partition there. Each auto-mount is
/// best-effort ([`auto_mount_role`]); a skipped mount at [`OWNERS_PATH`]
/// leaves its sealed node empty, and a statement line at `/data`, at or
/// below [`MACHINE_PATH`], or below [`OWNERS_PATH`] is refused
/// ([`storage_layout_tree`]).
fn after_root_mount(rt: &VfsdRuntime, ipc_buf: *mut u64)
{
    if rt.statement.get().is_none()
    {
        // Only the thread that mounted the root reads it; a second root
        // mount is refused, so no other sets it.
        let _ = rt
            .statement
            .set(read_statement(rt, rt.system_root_cap, ipc_buf));
    }
    auto_mount_role(rt, ipc_buf, Want::Esp, b"/esp");
    let statement = rt.statement();
    for entry in statement.entries()
    {
        if let (storage_statement::Role::Data, Some(path)) = (entry.role, &entry.path)
        {
            auto_mount_role(rt, ipc_buf, Want::Data(path.as_bytes()), path.as_bytes());
        }
    }
    if statement
        .named(storage_statement::Role::Data, Some(OWNERS_PATH))
        .is_none()
    {
        auto_mount_role(rt, ipc_buf, Want::Data(OWNERS_PATH), OWNERS_PATH);
    }
}

/// Where the data partition holding owners' storage mounts
/// (docs/filesystem-layout.md § The machine's tree): the boot disk's
/// `SERAPH_DATA` partition unless the storage statement names one for it.
const OWNERS_PATH: &[u8] = b"/data/owners";

/// Where machine state lives on the root filesystem
/// (docs/filesystem-layout.md § The machine's tree).
const MACHINE_PATH: &[u8] = b"/data/machine";

/// vfsd's synthetic root, before any mount, with [`OWNERS_PATH`] sealed
/// (`root_backend::VfsdRootBackend::seal`) and [`MACHINE_PATH`] kept
/// (`root_backend::VfsdRootBackend::keep`) (docs/storage.md § GPT Role-GUID
/// Discovery). Owners' storage is never served from the root filesystem,
/// whether its mount was skipped at boot, is being removed or restarted, or
/// was torn down; and machine state is never moved off it, since no mount is
/// installed at `/data`, at or below `/data/machine`, or below
/// `/data/owners`, whether the storage statement or a runtime `MOUNT` asks
/// for it. A tree that cannot hold the
/// seal or the keep ends vfsd, which serves no root without them.
fn storage_layout_tree() -> VfsdRootBackend
{
    let mut tree = VfsdRootBackend::new();
    if !tree.seal(OWNERS_PATH)
    {
        std::os::seraph::log!(emergency: "FATAL: /data/owners not sealed");
        setup_failed();
    }
    if !tree.keep(MACHINE_PATH)
    {
        std::os::seraph::log!(emergency: "FATAL: /data/machine not kept");
        setup_failed();
    }
    tree
}

/// The storage statement at `storage_statement::PATH`, walked from
/// `root_cap` and read through procmgr's verified read in the configuration
/// role under that path (docs/signing.md § Configuration). A statement that
/// is missing, that procmgr refuses, or that does not parse is logged and
/// names nothing: every role then resolves on the boot disk.
fn read_statement(
    rt: &VfsdRuntime,
    root_cap: u64,
    ipc_buf: *mut u64,
) -> storage_statement::Statement
{
    let path = storage_statement::PATH;
    // LOOKUP on each directory the walk passes, READ on the file.
    let rights = u64::from(namespace_protocol::rights::LOOKUP | namespace_protocol::rights::READ);
    let walked = Deadline::start(&rt.hold).walk(|| {
        // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
        unsafe {
            ns_client::walk_to_file(
                root_cap,
                path.trim_start_matches('/').as_bytes(),
                rights,
                FALLTHROUGH_TIMEOUT_MS,
                ipc_buf,
            )
        }
    });
    let walked = match walked
    {
        Ok(walked) => walked,
        Err(NsError::NotFound) =>
        {
            std::os::seraph::log!("storage statement {path}: none");
            return storage_statement::Statement::new();
        }
        Err(e) =>
        {
            std::os::seraph::log!(warn: "storage statement {path}: not opened, err={e:?}");
            return storage_statement::Statement::new();
        }
    };
    let data = match std::os::seraph::read_verified(
        walked.file_cap,
        walked.size,
        path,
        std::os::seraph::VerifiedRole::Configuration,
    )
    {
        Ok(data) => data,
        Err(e) =>
        {
            std::os::seraph::log!(
                warn: "storage statement {path}: verified read refused, err={:?}",
                e.kind()
            );
            return storage_statement::Statement::new();
        }
    };
    match storage_statement::parse(data.bytes())
    {
        Ok(statement) =>
        {
            for entry in statement.entries()
            {
                let guid = storage_statement::format_guid(&entry.guid);
                std::os::seraph::log!(
                    "storage statement {path}: {} {}names partition {} on {}",
                    entry.role.keyword(),
                    entry
                        .path
                        .as_deref()
                        .map_or(String::new(), |p| format!("{p} ")),
                    core::str::from_utf8(&guid).unwrap_or_default(),
                    Bound(entry.disk)
                );
            }
            statement
        }
        Err(e) =>
        {
            std::os::seraph::log!(warn: "storage statement {path}: refused, {e}");
            storage_statement::Statement::new()
        }
    }
}

/// Decline devmgr's restart of the driver of the disk the root filesystem
/// sits on (`devmgr_labels::DECLINE_RESTART`): the loss of that disk ends
/// vfsd (`watch::root_lost`), so a new instance of its driver would serve
/// no one. Sent from the self-mount, before vfsd serves anything and so
/// before svcmgr, which vfsd's root brings up, hands devmgr its drivers
/// directory, from which point devmgr refuses the request. A failure is
/// logged; devmgr then restarts the driver if it dies, and vfsd ends all the
/// same.
fn decline_root_disk_restart(rt: &VfsdRuntime, ipc_buf: *mut u64)
{
    let disk = rt.root_backend.lock().mounted(NodeId::ROOT).map(|m| m.disk);
    let ordinal = disk.and_then(|disk| rt.disks.lock().get(disk).map(|d| d.ordinal));
    let Some(ordinal) = ordinal
    else
    {
        std::os::seraph::log!(warn: "root disk not found");
        return;
    };
    // SAFETY: ipc_buf is the registered IPC buffer.
    match unsafe { ipc::decline_restart(rt.caps.block_class, ordinal, ipc_buf) }
    {
        Ok(()) => std::os::seraph::log!(debug: "root disk {ordinal}: driver restart declined"),
        Err(e) =>
        {
            std::os::seraph::log!(warn: "root disk {ordinal}: driver restart not declined, {e}");
        }
    }
}

/// Handle a runtime MOUNT request from an authorized client.
///
/// vfsd self-mounts the root, `/esp` and the data partitions at startup
/// ([`self_mount`]); `MOUNT` mounts the root or the data role at a path at
/// runtime. Its in-tree callers are test fixtures alone: svctest and the
/// `hotplug-check` disk fixture. The request's layout is
/// services/vfsd/docs/vfs-ipc-interface.md's (`MOUNT`).
///
/// Delegates to [`do_mount`] for the real work. When the requested role is
/// [`MountRole::Root`], vfsd then reads the storage statement and
/// auto-mounts as the self-mount does ([`after_root_mount`]).
fn handle_mount_request(
    admitted: &Admitted<'_, VfsdOp>,
    ipc_buf: *mut u64,
    rt: &VfsdRuntime,
    reply: &mut Reply,
)
{
    let ipc::vfsd_labels::MountRequest { role, path } =
        match ipc::vfsd_labels::decode_mount(admitted)
        {
            Ok(request) => request,
            Err(code) =>
            {
                std::os::seraph::log!(warn: "MOUNT rejected: no known role or no mount path");
                reply.set_status(code);
                return;
            }
        };

    // The driver of a new mount is read from the root filesystem and reads its
    // own volume, so a mount waits a sleep out before it starts, and every wait it
    // then makes counts as one place, kept to its end: once it has begun it is not
    // given up for the others' sake, with a part of it done.
    let place = Deadline::start(&rt.hold);
    if !(place.clear() && place.keep())
    {
        std::os::seraph::log!(warn: "MOUNT refused: no thread to wait for the disks with");
        reply.set_status(ipc::vfsd_errors::BUSY);
        return;
    }
    let answer = hold::on_own(|| {
        let answer = match do_mount(rt, ipc_buf, role, path)
        {
            Ok(0) => IpcMessage::new(ipc::vfsd_errors::SUCCESS),
            Ok(cap) => IpcMessage::builder(ipc::vfsd_errors::SUCCESS)
                .cap(cap)
                .build(),
            Err(label) => IpcMessage::new(label),
        };

        // Once a root is up, read the storage statement and auto-mount the ESP
        // and the data partitions, as the self-mount does. Best-effort: a
        // failure does not propagate into the root mount's reply.
        if matches!(role, MountRole::Root) && answer.label == ipc::vfsd_errors::SUCCESS
        {
            after_root_mount(rt, ipc_buf);
        }
        answer
    });

    // The caller's root cap is minted for it and kept by no one (the mount
    // record keeps the driver's endpoint), so a reply that is not delivered
    // deletes it.
    reply.set_or_delete_caps(answer);
}

/// Handle an `UNMOUNT` request
/// (`services/vfsd/docs/vfs-ipc-interface.md` § Label 11).
fn handle_unmount_request(
    admitted: &Admitted<'_, VfsdOp>,
    ipc_buf: *mut u64,
    rt: &VfsdRuntime,
    reply: &mut Reply,
)
{
    let answer = match ipc::vfsd_labels::decode_unmount(admitted)
    {
        Ok(request) =>
        {
            let force = if request.force { Force::Yes } else { Force::No };
            do_unmount(rt, ipc_buf, request.path, force)
        }
        Err(code) =>
        {
            std::os::seraph::log!(warn: "UNMOUNT rejected: no mount path");
            IpcMessage::new(code)
        }
    };
    reply.set(answer);
}

/// Bound on the driver's answer to `FS_UNMOUNT`. The driver, which serves
/// one request at a time, answers it after the operation in flight, whose block
/// I/O is bounded only by the device; a driver that has not answered by
/// then is torn down without its cooperation. An `UNMOUNT` counts it from the
/// end of a sleep that held the disk ([`unmount_by_driver`]); the forced unmount
/// of a mount whose disk is lost waits no sleep out ([`force_unmount`]).
///
/// The tightest bound a client puts on a call to a filesystem driver, so
/// fatfs logs a request it held this long (`SLOW_REQUEST` in
/// `services/fs/fat/src/held.rs`, which states the same value): a change
/// here changes that threshold too.
const FS_UNMOUNT_TIMEOUT_MS: u64 = 5000;

/// [`FS_UNMOUNT_TIMEOUT_MS`] as a duration.
const FS_UNMOUNT_TIMEOUT: Duration = Duration::from_millis(FS_UNMOUNT_TIMEOUT_MS);

/// Bound on the wait for a torn-down driver's death to post. A driver that
/// answered `FS_UNMOUNT` exits at once, and one whose receive cap was revoked
/// exits on its next receive; `DESTROY_PROCESS` follows either way, so the
/// bound limits only how long the unmount waits to log the exit reason.
const DRIVER_DEATH_TIMEOUT_MS: u64 = 2000;

/// Whether an unmount goes ahead with files open: the request's
/// `vfsd_labels::UNMOUNT_FORCE` bit, sent on to the driver as
/// `fs_labels::UNMOUNT_FORCE`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Force
{
    No,
    Yes,
}

/// Unmount the mount at `path`, returning the reply for the caller.
///
/// The sequence of `docs/namespace-composition.md` § Unmount: stop
/// lookups crossing the mount; ask the driver to unmount (`FS_UNMOUNT`,
/// forced on [`Force::Yes`]), keeping the mount when it answers `BUSY`
/// to an unforced request; otherwise tear the driver down
/// ([`teardown_mount`]), whether it answered or not; remove the record
/// ([`finish_unmount`]). The mount's death queue leaves the watch set in
/// the hold that begins the removal, and returns to it in the hold that
/// restores a refused one (the claim rule of `watch`).
fn do_unmount(rt: &VfsdRuntime, ipc_buf: *mut u64, path: &[u8], force: Force) -> IpcMessage
{
    let begun = {
        let mut backend = rt.root_backend.lock();
        backend
            .find(path)
            .ok_or(root_backend::UnmountError::NotMounted)
            .and_then(|node| watch::begin_claim(rt, &mut backend, node).map(|mount| (node, mount)))
    };
    let (node, mount) = match begun
    {
        Ok(begun) => begun,
        Err(root_backend::UnmountError::Root) =>
        {
            std::os::seraph::log!(warn: "UNMOUNT rejected: the root mount");
            return IpcMessage::new(ipc::vfsd_errors::UNAUTHORIZED);
        }
        Err(
            e @ (root_backend::UnmountError::NotMounted | root_backend::UnmountError::InProgress),
        ) =>
        {
            std::os::seraph::log!(warn: "UNMOUNT rejected: {e:?}");
            return IpcMessage::new(ipc::vfsd_errors::NO_MOUNT);
        }
    };

    match unmount_by_driver(rt, &mount, force, ipc_buf)
    {
        Unmounted::Kept { open } =>
        {
            // Only this request began the node's unmount, and only it ends
            // the unmount, so the restore finds it under way.
            let restored =
                watch::restore_claim(rt, &mut rt.root_backend.lock(), node, mount.death_queue);
            if !restored
            {
                std::os::seraph::log!(error: "unmount: the refused unmount was not under way");
            }
            // The claims of a disk found removed may have passed this mount
            // while this request held it; its loss ends it as if those
            // claims had found it.
            if watch::unmount_if_removed(rt, mount.disk, mount.death_queue, ipc_buf)
            {
                std::os::seraph::log!(warn: "unmount: the disk was removed during the unmount");
                return IpcMessage::new(ipc::vfsd_errors::NO_MOUNT);
            }
            std::os::seraph::log!(debug: "UNMOUNT refused: {open} files open");
            return IpcMessage::builder(ipc::vfsd_errors::BUSY)
                .word(0, open)
                .build();
        }
        Unmounted::Running => teardown_mount(rt, &mount, ipc_buf),
        Unmounted::Exited => teardown_dead_mount(rt, &mount, ipc_buf),
    }
    finish_unmount(rt, node);
    std::os::seraph::log!("UNMOUNT: done");
    IpcMessage::new(ipc::vfsd_errors::SUCCESS)
}

/// Unmount, with its files open or not, the mount at `node` whose
/// removal the watch thread or a `MOUNT` began after its disk was lost
/// (`watch::claim`): `FS_UNMOUNT` with `fs_labels::UNMOUNT_FORCE`, then the
/// teardown and the record's removal, as [`do_unmount`] does with
/// [`Force::Yes`].
fn force_unmount(rt: &VfsdRuntime, node: NodeId, mount: &Mount, ipc_buf: *mut u64)
{
    if !matches!(
        driver_unmount(mount.clients, Force::Yes, FS_UNMOUNT_TIMEOUT, ipc_buf),
        DriverUnmount::Answered(UnmountReply::Done)
    )
    {
        std::os::seraph::log!(warn: "forced unmount: the driver did not unmount");
    }
    teardown_mount(rt, mount, ipc_buf);
    finish_unmount(rt, node);
    std::os::seraph::log!("forced unmount: done");
}

/// End the removal begun on `node` once its driver is torn down: clear the
/// record. What the mount covered falls through from then on.
fn finish_unmount(rt: &VfsdRuntime, node: NodeId)
{
    let mut backend = rt.root_backend.lock();
    let removed = backend.remove_mount(node);
    sessions::owners_follow(rt, &backend);
    drop(backend);
    if removed.is_none()
    {
        std::os::seraph::log!(error: "unmount: the finished removal was not under way");
    }
}

/// The driver's answer to `FS_UNMOUNT`.
enum DriverUnmount
{
    /// It released every open, or serves on for the live ones.
    Answered(UnmountReply),
    /// It did not answer in time.
    Unanswered,
    /// It answered anything else, or could not be asked.
    Failed,
}

/// How an `UNMOUNT` leaves its mount.
enum Unmounted
{
    /// Kept: `open` files are open on it, or, with none counted, its driver was
    /// not asked, since vfsd has no thread to wait for it with
    /// ([`Deadline::keep`]).
    Kept
    {
        open: u64
    },
    /// To tear down, its driver running or about to exit.
    Running,
    /// To tear down, its driver's death posted and taken from its queue.
    Exited,
}

/// Ask the driver of `mount` to unmount, for an `UNMOUNT`, within
/// [`FS_UNMOUNT_TIMEOUT`]. A sleep that holds its disk is waited out and the
/// driver asked again: one that carried the first request out has exited by
/// then, since it exits however its answer ends. Once the driver was asked, its
/// answer, its exit or its bound ends the unmount, and nothing else: a mount
/// restored under a driver that then exits would be taken for one that died.
fn unmount_by_driver(rt: &VfsdRuntime, mount: &Mount, force: Force, ipc_buf: *mut u64)
-> Unmounted
{
    let deadline = Deadline::within(&rt.hold, FS_UNMOUNT_TIMEOUT);
    if !deadline.keep()
    {
        return Unmounted::Kept { open: 0 };
    }
    let mut exited = false;
    let answer = deadline.again(
        |answer| matches!(answer, DriverUnmount::Unanswered),
        |sending| {
            let death = || syscall::event_try_recv(mount.death_queue).is_ok();
            if let Some(done) = session::hold::unmounted(sending, death)
            {
                exited = true;
                return DriverUnmount::Answered(done);
            }
            driver_unmount(mount.clients, force, deadline.left(), ipc_buf)
        },
    );
    match answer
    {
        _ if exited =>
        {
            std::os::seraph::log!(debug: "unmount: the driver unmounted and exited");
            Unmounted::Exited
        }
        Some(DriverUnmount::Answered(UnmountReply::Busy(open))) if force == Force::No =>
        {
            Unmounted::Kept { open }
        }
        Some(DriverUnmount::Answered(UnmountReply::Done)) =>
        {
            std::os::seraph::log!(debug: "unmount: the driver released its opens");
            Unmounted::Running
        }
        _ =>
        {
            std::os::seraph::log!(warn: "unmount: the driver did not unmount");
            Unmounted::Running
        }
    }
}

/// Send `FS_UNMOUNT` (with `fs_labels::UNMOUNT_FORCE` on [`Force::Yes`])
/// to the driver whose service endpoint's clients' half is `clients`, on a SEND
/// derived for the call, and wait `bound` for its answer.
fn driver_unmount(clients: u64, force: Force, bound: Duration, ipc_buf: *mut u64) -> DriverUnmount
{
    let Ok(send) = syscall::cap_derive(clients, syscall::RIGHTS_EP_SEND)
    else
    {
        std::os::seraph::log!(warn: "unmount: driver SEND cap derive failed");
        return DriverUnmount::Failed;
    };
    let label = match force
    {
        Force::No => ipc::fs_labels::FS_UNMOUNT,
        Force::Yes => ipc::fs_labels::FS_UNMOUNT | ipc::fs_labels::UNMOUNT_FORCE,
    };
    let msg = IpcMessage::new(label);
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { ipc::ipc_call_within(send, &msg, ipc_buf, Some(bound)) };
    log_cap_delete("FS_UNMOUNT send", send);
    if deadline::expired_call(&reply)
    {
        std::os::seraph::log!(warn: "unmount: FS_UNMOUNT not answered in time");
        return DriverUnmount::Unanswered;
    }
    match reply
    {
        Ok(reply) =>
        {
            if let Some(answer) = ipc::fs_labels::unmount_reply(&reply)
            {
                return DriverUnmount::Answered(answer);
            }
            delete_caps(reply.caps());
            std::os::seraph::log!(warn: "unmount: FS_UNMOUNT refused, label={:#x}", reply.label);
            DriverUnmount::Failed
        }
        Err(code) =>
        {
            std::os::seraph::log!(warn: "unmount: FS_UNMOUNT call failed, code={code}");
            DriverUnmount::Failed
        }
    }
}

/// The place in the ledger of the partition `mount` holds.
pub(crate) fn place_of(mount: &Mount) -> grant::Place
{
    grant::Place {
        disk: mount.disk,
        first_lba: mount.first_lba,
    }
}

/// Tear down the driver of a mount whose unmount began: cut off its
/// partition grant ([`grants::end`]), so it reaches the disk no more,
/// its block regions included, a failed cut-off keeping the partition from
/// the next mount; end its service
/// endpoint ([`driver::teardown_driver`]), and with it every cap a
/// client holds on the mount, and then end every session's endpoint to it
/// ([`sessions::instance_gone`]); wait, bounded, for its death to post; then
/// destroy its process ([`destroy_driver`]), which a driver that did not
/// exit needs and one that did takes as a no-op.
fn teardown_mount(rt: &VfsdRuntime, mount: &Mount, ipc_buf: *mut u64)
{
    grants::end(rt, place_of(mount), mount.grant, ipc_buf);
    driver::teardown_driver(rt, Halves::of(mount));
    sessions::instance_gone(rt, mount.instance);
    match syscall::event_recv_timeout(mount.death_queue, DRIVER_DEATH_TIMEOUT_MS)
    {
        Ok(reason) => std::os::seraph::log!(debug: "unmount: driver exited: reason={reason:#x}"),
        Err(code) =>
        {
            std::os::seraph::log!(
                warn: "unmount: no driver death within {DRIVER_DEATH_TIMEOUT_MS} ms, code={code}"
            );
        }
    }
    destroy_driver(mount, ipc_buf);
}

/// Tear down the driver of a mount whose removal began after its death:
/// cut off its partition grant, end its service endpoint and every
/// session's endpoint to it, as [`teardown_mount`] does, and destroy what
/// is left of its process; its death has posted, so nothing is waited for.
fn teardown_dead_mount(rt: &VfsdRuntime, mount: &Mount, ipc_buf: *mut u64)
{
    grants::end(rt, place_of(mount), mount.grant, ipc_buf);
    driver::teardown_driver(rt, Halves::of(mount));
    sessions::instance_gone(rt, mount.instance);
    destroy_driver(mount, ipc_buf);
}

/// Destroy a torn-down driver's process ([`driver::end_child`]), which it may
/// have left already, and delete its death queue.
fn destroy_driver(mount: &Mount, ipc_buf: *mut u64)
{
    driver::end_child(mount.process, ipc_buf);
    log_cap_delete("driver death queue", mount.death_queue);
}

/// One-shot best-effort mount of the partition `want` resolves to at
/// `mount_path` ([`resolve_role`]). When none resolves, the resolution
/// logs why and `mount_path` resolves through the root-fs fall-through. On
/// a match, runs the mount transaction and logs the outcome. Never fatal,
/// unlike the root self-mount, whose failure gates boot. Idempotent if
/// invoked twice: a mount on an already-terminal mount path is rejected by
/// [`VfsdRootBackend::can_install`] before any partition is registered or
/// driver spawned.
fn auto_mount_role(rt: &VfsdRuntime, ipc_buf: *mut u64, want: Want<'_>, mount_path: &[u8])
{
    let shown = core::str::from_utf8(mount_path).unwrap_or("<non-UTF-8 path>");
    match do_mount_internal(rt, ipc_buf, want, mount_path, Discover::No)
    {
        Ok(caller_cap) =>
        {
            // The auto-mount has no IPC caller for the returned badged SEND;
            // vfsd reaches the mount through its synthetic backend.
            log_cap_delete("auto-mount caller cap", caller_cap);
            std::os::seraph::log!("{shown} auto-mounted");
        }
        Err(code) => std::os::seraph::log!(warn: "{shown} not auto-mounted, code={code}"),
    }
}

/// Delete `slot` and log the kernel error code on failure. A no-op on
/// `slot == 0` (sentinel for "no cap held"). Used at every `cap_delete`
/// site whose failure would otherwise be operator-invisible: the kernel
/// reports invalid-slot / table-corruption via the returned code and
/// silent discards leak that notification.
fn log_cap_delete(context: &str, slot: u64)
{
    if slot == 0
    {
        return;
    }
    if let Err(code) = syscall::cap_delete(slot)
    {
        std::os::seraph::log!(warn: "cap_delete of {context} failed, slot={slot} code={code}");
    }
}

/// Whether `path` denotes the mount root — `/`, the empty path, or an
/// all-separator string like `///` — i.e. has no non-empty component.
/// Mirrors [`VfsdRootBackend::install`]'s root-vs-terminal split so the
/// mount transaction stores the matching cap kind for each role: a
/// badged fall-through SEND for the root, the unbadged driver endpoint
/// for a terminal mount.
fn mount_path_is_root(path: &[u8]) -> bool
{
    path.split(|&b| b == b'/').all(<[u8]>::is_empty)
}

/// Mount the partition `role` names at `path`.
///
/// Resolves the role ([`resolve_role`]) after discovering the disks devmgr
/// served since the last discovery ([`find_partition`]), registers
/// the partition bound with the block driver of the disk that holds it,
/// spawns a fatfs driver, and stores the mount's record in
/// [`VfsdRootBackend`]: the driver's namespace endpoint (terminal mounts)
/// or a badged SEND on the root fs (the root mount), through which the
/// system-root cap resolves into the new mount, with the driver's caps and
/// the grant cap (`docs/namespace-composition.md` § Mount record).
///
/// The caller may spell `path` with separators doubled, trailing or none
/// leading: everything below takes its canonical spelling
/// ([`root_backend::canonical_path`]), the one the storage statement names a
/// mount path in, so the role lookup and the tree see one path.
///
/// On success returns a fresh badged SEND for the caller (zero if
/// minting failed; the mount itself still landed). On failure
/// returns the matching `vfsd_errors::*` label.
pub(crate) fn do_mount(
    rt: &VfsdRuntime,
    ipc_buf: *mut u64,
    role: MountRole,
    path: &[u8],
) -> Result<u64, u64>
{
    let Some(path) = root_backend::canonical_path(path)
    else
    {
        std::os::seraph::log!(warn: "mount: no memory for the mount path");
        return Err(ipc::vfsd_errors::TABLE_FULL);
    };
    do_mount_internal(rt, ipc_buf, want(role, &path), &path, Discover::First)
}

/// Whether a mount's role lookup first discovers the disks devmgr served
/// since the last discovery.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Discover
{
    /// Resolve over the held disks alone: the startup self-mount and the
    /// auto-mounts after a root mount.
    No,
    /// Discover first ([`discover_new_disks`]): a runtime `MOUNT`.
    First,
}

/// The partition `want` resolves to ([`resolve_role`]). On
/// [`Discover::First`] the disks devmgr
/// served since the last discovery are held first, so a partition the
/// statement names on a disk added after startup is found. A failure,
/// which the resolution logs, returns `vfsd_errors::NO_MOUNT`; the caller
/// decides what it means (the root self-mount treats it as fatal, an
/// auto-mount skips its path).
fn find_partition(
    rt: &VfsdRuntime,
    ipc_buf: *mut u64,
    want: Want<'_>,
    discover: Discover,
) -> Result<roles::PartitionLocation, u64>
{
    if discover == Discover::First
    {
        discover_new_disks(rt, ipc_buf);
    }
    resolve_role(rt, want).map_err(|_| ipc::vfsd_errors::NO_MOUNT)
}

/// The whole-disk cap of the held disk at `disk`; `None` once it is
/// removed.
pub(crate) fn held_disk_cap(rt: &VfsdRuntime, disk: usize) -> Option<u64>
{
    rt.disks
        .lock()
        .get(disk)
        .map(|d| d.blk_ep)
        .filter(|&ep| ep != 0)
}

/// Query devmgr for the disks it served since the last discovery and hold
/// each one, with those an earlier discovery left unread that can be read now
/// ([`partition::Discovery::discover`]). Disks the table has no
/// room for are left to the next discovery.
fn discover_new_disks(rt: &VfsdRuntime, ipc_buf: *mut u64)
{
    // The discovery lock is held until the new disks are in the table, so a
    // concurrent MOUNT's discovery, which finds none of them, looks them up
    // after they are held.
    let mut discovery = rt.discovery.lock();
    let found = discovery.discover(Unread::Look, ipc_buf);
    hold_new_disks(rt, discovery, found, ipc_buf);
}

/// Append the disks `found`, which `discovery` just found, to the disk
/// table, holding `discovery` until they are, then ask devmgr again
/// whether it serves each one ([`watch::probe_disk`]). When the table has
/// no room, `discovery` keeps them for its next run.
fn hold_new_disks(
    rt: &VfsdRuntime,
    mut discovery: lock::Held<'_, partition::Discovery>,
    found: Vec<partition::Disk>,
    ipc_buf: *mut u64,
)
{
    if found.is_empty()
    {
        return;
    }
    let mut disks = rt.disks.lock();
    let start = disks.len();
    if disks.try_reserve(found.len()).is_err()
    {
        drop(disks);
        std::os::seraph::log!(warn: "no memory to hold {} new disks", found.len());
        discovery.put_back(found);
        return;
    }
    disks.extend(found);
    let end = disks.len();
    drop(disks);
    drop(discovery);
    // devmgr may have withdrawn a disk after discovery asked about it and
    // before it was held, and the watch thread, probing the disks held then,
    // passed it; asking again once it is held closes that window, as a later
    // withdrawal signals a watch that finds it held.
    for disk in start..end
    {
        watch::probe_disk(rt, disk, ipc_buf);
    }
}

/// Shared implementation for both role-driven (`do_mount`) and
/// internally-triggered (`auto_mount_role`) mounts. Takes a [`Want`]
/// directly so callers without a [`MountRole`] (the `/esp` and data
/// auto-mounts) can reuse the transaction body.
#[expect(
    clippy::too_many_lines,
    reason = "the mount-and-publish transaction runs inline. The install pre-check, partition \
              registration with virtio-blk, fatfs spawn, synthetic-root install, and \
              namespace-root cap minting share the `partition` / `fatfs` / `driver_ep` locals, \
              and every failure arm after the spawn releases the mount through \
              `discard_driver`; folding a subset into helpers would thread those locals \
              through and hide which arm releases what"
)]
fn do_mount_internal(
    rt: &VfsdRuntime,
    ipc_buf: *mut u64,
    want: Want<'_>,
    path: &[u8],
    discover: Discover,
) -> Result<u64, u64>
{
    let location = find_partition(rt, ipc_buf, want, discover)?;
    let (partition_lba, partition_len) = (location.first_lba, location.length_lba);
    let place = grant::Place {
        disk: location.disk,
        first_lba: partition_lba,
    };
    std::os::seraph::log!(
        debug: "mount: partition on disk {} first_block={partition_lba} blocks={partition_len}",
        location.disk
    );

    // Reject a mount the synthetic root would refuse (root already mounted,
    // `path` already a mount point, a component the namespace protocol
    // cannot name or that may name the same root-fs entry as a node beside it,
    // or no room for the path's nodes), and a second mount of a partition a mount holds, before
    // registering a partition or spawning a driver for it.
    let (installable, held) = {
        let backend = rt.root_backend.lock();
        (
            backend.can_install(path),
            backend.holds_partition(location.disk, partition_lba),
        )
    };
    if !installable
    {
        std::os::seraph::log!(warn: "mount: mount point taken or path not installable");
        return Err(ipc::vfsd_errors::TABLE_FULL);
    }
    if held
    {
        std::os::seraph::log!(warn: "mount: the partition is already mounted");
        return Err(ipc::vfsd_errors::TABLE_FULL);
    }

    // vfsd hands the driver the partition cap and keeps the grant cap in the
    // mount record, so it can cut the driver off the partition
    // (`docs/namespace-composition.md` § Mount record).
    let granted = grants::make(rt, place, partition_len, ipc_buf).map_err(|why| match why
    {
        grants::NotGranted::Granted => ipc::vfsd_errors::TABLE_FULL,
        grants::NotGranted::Uncut => ipc::vfsd_errors::IO_ERROR,
        grants::NotGranted::Unregistered => ipc::vfsd_errors::SPAWN_FAILED,
    })?;

    // First MOUNT (root) consumes the boot module cap; later mounts pass 0
    // and the spawn path walks vfsd's own system-root cap to /system/services/fs/fatfs
    // and uses procmgr `CREATE_FROM_FILE` via a worker. Hold the lock
    // only across the swap so other handlers can read it (and observe
    // 0) immediately.
    let module_cap_for_spawn = {
        let mut bmc = rt.boot_module_cap.lock();
        let v = *bmc;
        *bmc = 0;
        v
    };

    // `spawn_fatfs_driver` owns the partition cap from here: it is the child's
    // on success and released on failure.
    // The root mount's driver is a reserve node: every binary a reserve
    // service's restart reads goes through it (namespace-composition.md).
    let Some(fatfs) = driver::spawn_fatfs_driver(
        rt,
        path,
        driver::Membership::of_mount(path),
        granted.partition,
        module_cap_for_spawn,
        ipc_buf,
    )
    else
    {
        std::os::seraph::log!(warn: "mount: fatfs spawn failed");
        log_cap_delete("module_cap (spawn-fail)", module_cap_for_spawn);
        grants::end(rt, place, granted.grant, ipc_buf);
        return Err(ipc::vfsd_errors::SPAWN_FAILED);
    };
    let driver_ep = fatfs.send;

    // Root MOUNT succeeded — drop the boot module cap. The IPC has already
    // transferred a derived child to procmgr; this releases vfsd's outer slot.
    log_cap_delete("module_cap (post-spawn)", module_cap_for_spawn);

    // The MOUNT caller receives a full-rights badged SEND on this
    // mount's root (the mounter holds full authority over the mount it
    // requested); internal/auto callers drop it. Revocation is
    // destroy-the-fs-driver: the end of the driver's service endpoint
    // revokes the half every client's cap on it derives from
    // (`endpoint`) — the namespace-model
    // `kill the server` shape (see `docs/namespace-model.md`
    // § Revocation). Per-cap revocation is not supported by this scheme.
    let root_badge = namespace_protocol::pack(
        namespace_protocol::NodeId::ROOT,
        namespace_protocol::NamespaceRights::ALL,
    );
    let caller_root_cap =
        syscall::cap_derive_badge(driver_ep, syscall::RIGHTS_EP_SEND, root_badge).ok();

    // What the backend retains for this mount depends on its role:
    //   - Root mount (`/`): a *badged* full-rights SEND on the root fs,
    //     on which every name that falls through is reached. Each walk is
    //     relayed as an `NS_FORWARD` bounded by
    //     the caller's own rights (`NodeRequest::relay`), so a full-rights
    //     badge here cannot over-grant; `driver_ep` is
    //     not retained, and is deleted once the badged caps exist (they
    //     stay derived from `fatfs.endpoint.clients`).
    //   - Terminal mount (`/esp`, `/data/owners`, …): the *unbadged* driver
    //     endpoint itself. Every `NS_LOOKUP` crossing the mount mints a
    //     freshly-attenuated badged SEND from it (the
    //     `EntryTarget::External` arm of the protocol crate's walk). Storing the
    //     endpoint rather than a pre-badged root cap is what carries
    //     attenuation across the mount boundary: the kernel forbids
    //     re-badging an already-badged cap, so a stored badged cap
    //     could only ever be `cap_derive`-copied at full rights.
    let install_cap = if mount_path_is_root(path)
    {
        let Ok(c) = syscall::cap_derive_badge(driver_ep, syscall::RIGHTS_EP_SEND, root_badge)
        else
        {
            std::os::seraph::log!(warn: "mount: root fall-through cap derive failed");
            // The end of the endpoint also ends `caller_root_cap`.
            discard_driver(rt, &fatfs, place, granted.grant, ipc_buf);
            return Err(ipc::vfsd_errors::IO_ERROR);
        };
        c
    }
    else
    {
        driver_ep
    };

    // Install the mount, its death queue joining the watch set in the same
    // hold (the claim rule of `watch`), so the watch thread sees the driver's
    // death only once the mount is in the tree.
    let installed = {
        let mut backend = rt.root_backend.lock();
        let mount = Mount {
            cap: install_cap,
            receive: fatfs.endpoint.receive,
            clients: fatfs.endpoint.clients,
            process: fatfs.process,
            death_queue: fatfs.death_queue,
            grant: granted.grant,
            disk: location.disk,
            first_lba: partition_lba,
            length_lba: partition_len,
            instance: next_instance(),
        };
        // One driver serves a partition. The ledger kept every other grant of
        // it away since this one was made; a mount of it whose driver died
        // since the check before the spawn gave its grant up for a new one.
        let observed = if backend.holds_partition(location.disk, partition_lba)
        {
            false
        }
        else
        {
            rt.watch.add(&backend, fatfs.death_queue)
        };
        let installed = observed && backend.install(path, mount);
        if observed && !installed
        {
            rt.watch.remove(&backend, fatfs.death_queue);
        }
        sessions::owners_follow(rt, &backend);
        drop(backend);
        installed
    };
    if !installed
    {
        // A concurrent MOUNT took the mount point, the partition, or the last
        // room for a mount or for this path's nodes since the checks before the
        // spawn, or the tree could not grow, or the watch set refused the death
        // queue. The tree is as it was, and the driver goes with its grant.
        // The end of the endpoint ends `install_cap` and `caller_root_cap`,
        // which derive from its clients' half.
        std::os::seraph::log!(warn: "mount: synthetic-root install failed");
        discard_driver(rt, &fatfs, place, granted.grant, ipc_buf);
        return Err(ipc::vfsd_errors::TABLE_FULL);
    }

    if install_cap != driver_ep
    {
        // Root mount: the badged fall-through and caller caps are derived,
        // so the unbadged SEND_GRANT has no further use.
        log_cap_delete("root mount driver_ep", driver_ep);
    }
    // The mount record now holds `fatfs.endpoint`'s halves, the process handle, the
    // death queue and the grant cap for the life of the mount.

    // The claims of a disk found removed may have passed this mount before
    // its install.
    if watch::unmount_if_removed(rt, location.disk, fatfs.death_queue, ipc_buf)
    {
        std::os::seraph::log!(warn: "mount: the disk was removed during the mount");
        log_cap_delete("caller cap (disk removed)", caller_root_cap.unwrap_or(0));
        return Err(ipc::vfsd_errors::NO_MOUNT);
    }

    std::os::seraph::log!(debug: "mount: registered");
    Ok(caller_root_cap.unwrap_or(0))
}

/// Release what a mount transaction holds once it fails after its driver
/// started, or a restart whose new driver took no place in the tree: the
/// partition grant is cut off ([`grants::end`]),
/// cutting the driver off its partition; the driver's service endpoint is ended
/// ([`driver::teardown_driver`]), and with it every cap minted on it; and
/// its process is destroyed ([`driver::end_child`]), since nothing else ends a
/// driver that does not exit by itself, and its death queue deleted.
pub(crate) fn discard_driver(
    rt: &VfsdRuntime,
    fatfs: &driver::FatfsDriver,
    place: grant::Place,
    grant: u64,
    ipc_buf: *mut u64,
)
{
    grants::end(rt, place, grant, ipc_buf);
    driver::teardown_driver(rt, fatfs.endpoint);
    driver::end_child(fatfs.process, ipc_buf);
    log_cap_delete("driver death queue", fatfs.death_queue);
}

/// The operations of a partition cut-off ([`grant::GrantOps`]) on this
/// thread's IPC buffer, the registered IPC buffer page.
pub(crate) struct PartitionIo(pub(crate) *mut u64);

impl grant::GrantOps for PartitionIo
{
    /// `BLK_RETIRE_PARTITION` on `cap`
    /// (`shared/blk-server/README.md` § Label 10:
    /// `BLK_RETIRE_PARTITION`), classified by [`grant::Step::of_retire`].
    /// Anything but its success is logged. A driver that does not answer in
    /// time leaves the grant as a refused retire does.
    fn retire(&mut self, cap: u64) -> grant::Step
    {
        let msg = IpcMessage::new(blk_labels::BLK_RETIRE_PARTITION);
        let reply = BlockCalls::new(self.0).call(cap, &msg).map(|([], [])| ());
        match reply
        {
            Ok(()) =>
            {}
            Err(BlockFault::Reply(Fault::Refused(ipc::blk_errors::OUT_OF_BOUNDS))) =>
            {
                std::os::seraph::log!(debug: "partition grant already retired");
            }
            Err(e) =>
            {
                std::os::seraph::log!(warn: "BLK_RETIRE_PARTITION failed, {e}");
            }
        }
        grant::Step::of_retire(match reply
        {
            Ok(()) => Ok(Ok(())),
            Err(BlockFault::Reply(fault)) => Ok(Err(fault)),
            Err(BlockFault::Call(code)) => Err(code),
        })
    }

    fn delete(&mut self, cap: u64)
    {
        log_cap_delete("grant cap", cap);
    }
}

/// The instance number of the next driver vfsd starts
/// ([`Mount::instance`]): never zero, never reused.
pub(crate) fn next_instance() -> u64
{
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Walk `root_mount_cap` to the directory at `path` (a `/`-prefixed
/// slash-separated component list) and return its cap, which the caller owns
/// ([`ns_client::walk_to_dir_within`]). The walk ends by `deadline`, however
/// many requests it takes: it runs for a request on the namespace thread or a
/// session wait set's, which a driver that answers late, or not at all, must
/// not hold. A sleep that holds the disk is waited out, and the walk made again
/// ([`Deadline::walk`]).
///
/// # Errors
///
/// `NotFound` for an empty path, or when a component names another entry than
/// a directory; the driver's own error when it refuses a request; `IoError`
/// when a request is not answered in time, or its reply is not one the protocol
/// allows; `Held` when the request is [`Deadline::refused`].
fn walk_root_mount_path(
    root_mount_cap: u64,
    path: &[u8],
    deadline: &Deadline<'_>,
    ipc_buf: *mut u64,
) -> Result<u64, NsError>
{
    if path.iter().all(|&b| b == b'/')
    {
        return Err(NsError::NotFound);
    }
    let walked = deadline.walk(|| {
        // SAFETY: ipc_buf is the thread-registered IPC buffer page.
        unsafe {
            ns_client::walk_to_dir_within(
                root_mount_cap,
                path,
                0xFFFF,
                || Some(deadline.left()),
                ipc_buf,
            )
        }
    });
    walked.map_err(|error| {
        if error == NsError::NotADirectory
        {
            NsError::NotFound
        }
        else
        {
            error
        }
    })
}

/// Register a partition bound with the block driver of the disk that holds
/// it, through that disk's whole-disk cap `blk_ep`, and receive back the two
/// caps of the grant it makes: a `SEND_GRANT` cap scoped to that partition and
/// the cap that ends the grant.
///
/// `blk_ep` is itself a badged cap (the `blk_labels::MOUNT_AUTHORITY` cap
/// minted by devmgr), so vfsd cannot mint partition caps locally — the
/// kernel rejects re-badging of a badged source. Partition cap
/// derivation lives server-side in virtio-blk; this call just sends the
/// bounds and consumes the caps from the reply. Each call is a new grant,
/// under an identity no earlier one had. A driver that does not answer in time
/// ([`BlockCalls`]) cannot deliver its late reply, and retires the grant it
/// carried.
pub(crate) fn register_partition(
    blk_ep: u64,
    base_lba: u64,
    length_lba: u64,
    ipc_buf: *mut u64,
) -> Option<grant::Registration>
{
    let msg = IpcMessage::builder(blk_labels::REGISTER_PARTITION)
        .word(0, base_lba)
        .word(1, length_lba)
        .word(2, blk_labels::PARTITION_READ_WRITE)
        .build();
    match BlockCalls::new(ipc_buf).call(blk_ep, &msg)
    {
        Ok(([], [partition, grant])) => Some(grant::Registration { partition, grant }),
        Err(e) =>
        {
            std::os::seraph::log!(warn: "REGISTER_PARTITION failed, {e}");
            None
        }
    }
}
