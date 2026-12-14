// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/src/driver.rs

//! Filesystem driver process spawning.
//!
//! Creates fatfs driver processes via procmgr, over the two spawn paths
//! `services/vfsd/README.md` § Responsibilities (Filesystem driver
//! lifecycle) specifies: the root self-mount spawns from the boot-module
//! fatfs cap (`spawn_via_module`), and every later mount (`spawn_via_vfs`)
//! from the file cap vfsd walks to `/system/services/fs/fatfs` through
//! `CREATE_FROM_FILE`, whose `FS_READ` re-entry the worker pool absorbs so
//! vfsd's main reply path is not blocked.
//!
//! Both paths route the per-child cap delivery through the bootstrap worker
//! so the main thread's `reply_tcb` is never clobbered while servicing the
//! caller's MOUNT. After the worker signals delivery, main sends
//! `FS_MOUNT` (request layout in `services/fs/docs/fs-driver-protocol.md`
//! § Label 10: `FS_MOUNT`) to the new driver as a BPB-validation probe.
//!
//! The `partition_ep` passed in is a derivation of a badged SEND cap on
//! virtio-blk's service endpoint, already registered with virtio-blk against
//! a specific LBA range; vfsd keeps the registered cap in the mount record.
//! fatfs is never handed the whole-disk cap and cannot escape the partition
//! regardless of what sector number it computes.
//!
//! Each driver gets a death queue to whose relay procmgr posts the driver's
//! end (`docs/namespace-composition.md` § Mount record); both spawn paths
//! return the driver's process handle.

use std::os::seraph::process::ArgvEnvCap;

use ipc::{FS_LABELS_VERSION, IpcMessage, fs_labels, procmgr_labels};

use crate::VfsdCaps;
use crate::worker_pool::{
    BootstrapOrder, CreateFromFileOrder, WorkHandle, WorkerPool, delete_bootstrap_caps,
};

/// Where fatfs is installed: the path vfsd walks to start it from the root
/// filesystem, and the name its signed object is verified under, whether
/// vfsd starts it from that file or from the boot module init hands it, a
/// byte copy of the same file.
pub const FATFS_PATH: &str = "/system/services/fs/fatfs";

// The fatfs name fits a create request's name block, so a request built with
// it carries its name.
const _: () = assert!(FATFS_PATH.len() <= procmgr_labels::CREATE_NAME_MAX);

/// A started fatfs driver instance: what the mount record keeps of it
/// (`root_backend::Mount`, `docs/namespace-composition.md` § Mount record).
pub struct FatfsDriver
{
    /// The driver's service endpoint as vfsd created it. Every cap on that
    /// endpoint derives from this slot (the child's receive copy, [`Self::send`],
    /// and the badged caps a mount mints from `send`), so [`teardown_driver`]
    /// on it is the kill-the-server shape of `docs/namespace-model.md`
    /// § Revocation. A failed mount tears the driver down through it; a
    /// mount that lands keeps it in its record.
    pub endpoint: u64,
    /// `SEND_GRANT` derivation of `endpoint`; the mount transaction probes
    /// the driver and mints its badged caps through it.
    pub send: u64,
    /// procmgr's process handle for the driver.
    pub process: u64,
    /// `RECV` on the driver's death queue ([`new_death_queue`]): procmgr
    /// posts the driver's end, with the one exit reason it gives the
    /// process, to the relay derived from it, whichever thread ended it.
    pub death_queue: u64,
}

/// Entries a driver's death queue holds: procmgr posts the driver's end to
/// the relay once, at its reap or destroy, and nothing else posts to it. No
/// thread of the driver is bound to the queue: a thread's own end is the
/// process's only when it is the first (`docs/process-lifecycle.md` § Exit
/// reason), so a binding could post a reason procmgr does not give the
/// driver, ahead of the relay's.
const DEATH_QUEUE_CAPACITY: u32 = 1;

/// Spawn a fatfs driver instance for a partition, to be mounted at
/// `mount_path`, which names it ([`driver_argv`]), and return it.
/// `module_cap` is non-zero only for the root mount; pass zero to use the
/// post-boot path that resolves `/system/services/fs/fatfs` via vfsd's own held
/// namespace cap (`system_root_cap`) and submits `CREATE_FROM_FILE` to
/// procmgr.
///
/// Takes ownership of `partition_ep`, the driver's partition cap: on
/// success it is the child's, and on `None` it has been released along
/// with every cap vfsd derived or received for the spawn, and any child
/// that already started has had its service endpoint revoked. `module_cap`
/// stays the caller's.
///
/// `membership` says whether procmgr creates the driver with
/// `CREATE_RESERVE`, a reserve node
/// (services/vfsd/docs/namespace-composition.md): the caller asks it for the
/// root mount, the driver every binary is read through.
#[expect(
    clippy::too_many_arguments,
    reason = "each argument is a cap or a fact of the spawn the caller holds"
)]
pub fn spawn_fatfs_driver(
    caps: &VfsdCaps,
    pool: &WorkerPool,
    mount_path: &[u8],
    membership: Membership,
    partition_ep: u64,
    module_cap: u64,
    system_root_cap: u64,
    ipc_buf: *mut u64,
) -> Option<FatfsDriver>
{
    if caps.bootstrap_ep == 0
    {
        std::os::seraph::log!(warn: "fatfs spawn: worker thread not initialised");
        let _ = syscall::cap_delete(partition_ep);
        return None;
    }

    // Create fatfs's service endpoint. fatfs receives service calls on a
    // RIGHTS_ALL derivation of it; vfsd keeps the original for teardown.
    let Some(endpoint) = std::os::seraph::create_endpoint()
    else
    {
        let _ = syscall::cap_delete(partition_ep);
        return None;
    };
    let Some(death_queue) = new_death_queue()
    else
    {
        std::os::seraph::log!(warn: "fatfs spawn: death queue creation failed");
        let _ = syscall::cap_delete(partition_ep);
        teardown_driver(endpoint);
        return None;
    };

    let started = start_driver(
        caps,
        pool,
        &DriverCaps {
            endpoint,
            death_queue,
            partition_ep,
            mount_path,
            membership,
        },
        module_cap,
        system_root_cap,
        ipc_buf,
    );
    if let Some((send, process)) = started
    {
        Some(FatfsDriver {
            endpoint,
            send,
            process,
            death_queue,
        })
    }
    else
    {
        teardown_driver(endpoint);
        let _ = syscall::cap_delete(death_queue);
        None
    }
}

/// The caps vfsd made or received for one driver before its spawn, and the
/// path it is mounted at.
struct DriverCaps<'a>
{
    /// The driver's service endpoint, as created.
    endpoint: u64,
    /// `RECV` on the driver's death queue.
    death_queue: u64,
    /// The driver's partition cap, owned by the spawn.
    partition_ep: u64,
    /// The path the driver is mounted at, which names it
    /// ([`driver_argv`]).
    mount_path: &'a [u8],
    /// Whether the driver is created with `CREATE_RESERVE`.
    membership: Membership,
}

/// Whether procmgr creates a filesystem driver in the system reserve.
#[derive(Clone, Copy)]
pub enum Membership
{
    /// A reserve node, created with `CREATE_RESERVE`: the root mount's driver.
    Reserve,
    /// Outside the reserve: every other mount's driver.
    Outside,
}

impl Membership
{
    /// The membership of the driver of the mount at `mount_path`.
    pub fn of_mount(mount_path: &[u8]) -> Self
    {
        if crate::mount_path_is_root(mount_path)
        {
            Self::Reserve
        }
        else
        {
            Self::Outside
        }
    }

    /// The create flag the membership asks procmgr for.
    pub const fn create_flag(self) -> u64
    {
        match self
        {
            Self::Reserve => procmgr_labels::CREATE_RESERVE,
            Self::Outside => 0,
        }
    }
}

/// Revoke and delete a driver's service endpoint: every cap derived from
/// it (the child's receive copy, vfsd's `SEND_GRANT`, and any badged cap
/// minted from that) is invalidated, so a running driver loses its service
/// endpoint and exits, and an unstarted spawn leaves nothing behind.
pub fn teardown_driver(endpoint: u64)
{
    if let Err(code) = syscall::cap_revoke_all(endpoint)
    {
        std::os::seraph::log!(warn: "driver teardown: cap_revoke_all failed, code={code}");
    }
    if let Err(code) = syscall::cap_delete(endpoint)
    {
        std::os::seraph::log!(warn: "driver teardown: cap_delete failed, code={code}");
    }
}

/// Spawn the driver behind `driver.endpoint`, deliver its bootstrap caps,
/// and probe it with `FS_MOUNT`, within [`PROBE_TIMEOUT_MS`]; a child that
/// dies before its bootstrap round ends the wait for it. Returns the
/// `SEND_GRANT` derivation of the endpoint and the driver's process handle on
/// success. On `None`,
/// `driver.partition_ep`, the process handle, and every cap not derived
/// from the endpoint or the death queue are released; the caller revokes
/// the endpoint to release the rest, and deletes the death queue.
fn start_driver(
    caps: &VfsdCaps,
    pool: &WorkerPool,
    driver: &DriverCaps,
    module_cap: u64,
    system_root_cap: u64,
    ipc_buf: *mut u64,
) -> Option<(u64, u64)>
{
    let Some((bootstrap, badged_creator)) =
        new_bootstrap_order(caps, driver.endpoint, driver.partition_ep)
    else
    {
        let _ = syscall::cap_delete(driver.partition_ep);
        return None;
    };

    // Both paths release the order's caps and `badged_creator` on failure.
    let process = if module_cap != 0
    {
        spawn_via_module(
            caps,
            pool,
            bootstrap,
            module_cap,
            badged_creator,
            driver,
            ipc_buf,
        )
    }
    else
    {
        spawn_via_vfs(
            caps,
            pool,
            bootstrap,
            badged_creator,
            driver,
            system_root_cap,
        )
    }?;

    let send = probe_driver(driver.endpoint, ipc_buf);
    if send.is_none()
    {
        // A driver that did not answer the probe in time may still run: end
        // it, which a driver that exited takes as a no-op.
        let destroy = IpcMessage::new(procmgr_labels::DESTROY_PROCESS);
        // SAFETY: ipc_buf is the registered IPC buffer page.
        let _ = unsafe { ipc::ipc_call(process, &destroy, ipc_buf) };
        let _ = syscall::cap_delete(process);
    }
    Some((send?, process))
}

/// Bound on a started driver's answer to its `FS_MOUNT` probe, whose
/// handling reads the volume's boot sector. A driver that died before it
/// received the probe leaves the call unanswered, since vfsd's endpoint
/// original keeps the endpoint alive; the bound turns that, and a driver that
/// does not answer, into a failed spawn.
const PROBE_TIMEOUT_MS: u32 = 10_000;

/// Derive vfsd's `SEND_GRANT` on `endpoint` and probe the driver behind it
/// with `FS_MOUNT`. Returns the derived cap when the driver accepts the
/// probe; on `None` a derived cap is left for the caller's revoke of
/// `endpoint`.
fn probe_driver(endpoint: u64, ipc_buf: *mut u64) -> Option<u64>
{
    // vfsd's SEND_GRANT copy carries the FS_MOUNT BPB-validation probe and
    // the `cap_derive_badge`-ing of the synthetic-root and caller-root caps
    // in `do_mount`.
    let send = syscall::cap_derive(endpoint, syscall::RIGHTS_EP_SEND_GRANT).ok()?;

    // Probe the driver with FS_MOUNT: fatfs validates the FS_LABELS_VERSION
    // handshake and the BPB in its handler and replies with
    // fs_errors::SUCCESS or an error label.
    let mount_msg = IpcMessage::builder(fs_labels::FS_MOUNT)
        .word(0, u64::from(FS_LABELS_VERSION))
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let mount_reply =
        match unsafe { ipc::ipc_call_timeout(send, &mount_msg, ipc_buf, PROBE_TIMEOUT_MS) }
        {
            Ok(reply) => reply,
            Err(code) =>
            {
                std::os::seraph::log!(
                    warn: "fatfs FS_MOUNT probe not answered within {PROBE_TIMEOUT_MS} ms, \
                     code={code}"
                );
                return None;
            }
        };
    if mount_reply.label != 0
    {
        std::os::seraph::log!(warn: "fatfs FS_MOUNT probe refused, label={:#x}", mount_reply.label);
        return None;
    }

    std::os::seraph::log!(debug: "fatfs driver started");
    Some(send)
}

/// Build the bootstrap order for one fatfs child and the badged creator
/// endpoint it will REQUEST on. Returns `None` on any derivation or entropy
/// failure; the caller still owns `partition_ep`, and any child endpoint
/// derived here is released by revoking `endpoint`.
fn new_bootstrap_order(
    caps: &VfsdCaps,
    endpoint: u64,
    partition_ep: u64,
) -> Option<(BootstrapOrder, u64)>
{
    let child_endpoint = syscall::cap_derive(endpoint, syscall::RIGHTS_ALL).ok()?;

    // Allocate a bootstrap badge — a random `u64` from the kernel entropy pool,
    // redrawn off the reserved `0` value (an unbadged SEND carries badge 0) — and
    // a badged SEND on the worker-owned bootstrap endpoint. The child receives the
    // badged cap as its `creator_endpoint` and uses it to fetch its caps via the
    // bootstrap protocol; the bootstrap worker matches by badge value, not index,
    // so a random badge keeps the fatfs-spawn count unguessable.
    let mut badge = syscall::random_u64().ok()?;
    while badge == 0
    {
        badge = syscall::random_u64().ok()?;
    }
    let badged_creator =
        syscall::cap_derive_badge(caps.bootstrap_ep, syscall::RIGHTS_EP_SEND, badge).ok()?;
    let bootstrap = BootstrapOrder {
        badge,
        blk: partition_ep,
        service: child_endpoint,
    };
    Some((bootstrap, badged_creator))
}

/// A driver's death queue: an event queue with room for the relay's post
/// ([`DEATH_QUEUE_CAPACITY`]) and no death-observer node, since nothing is
/// bound to it. Returns the original, or `None` when the queue cannot be
/// created.
fn new_death_queue() -> Option<u64>
{
    let bytes = syscall_abi::event_queue_retype_bytes(u64::from(DEATH_QUEUE_CAPACITY), 0);
    std::os::seraph::object_slab_retype(bytes, |slab| {
        syscall::event_queue_create(slab, DEATH_QUEUE_CAPACITY).ok()
    })
}

/// A `POST`-only derivation of `death_queue`: the relay a create request
/// carries under `CREATE_DEATH_RELAY`, to which procmgr posts the child's
/// end.
pub fn derive_death_relay(death_queue: u64) -> Option<u64>
{
    syscall::cap_derive(death_queue, syscall::RIGHTS_EQ_POST).ok()
}

/// Start a process procmgr created with a death relay
/// ([`derive_death_relay`]).
///
/// `reply_caps` are the caps of the `CREATE_PROCESS` / `CREATE_FROM_FILE`
/// success reply: `[process_handle, child Thread cap]`. Every cap but the
/// process handle is deleted unused: procmgr holds the relay from the create
/// on, so the driver's end posts to its death queue whenever it comes. The
/// process handle is returned for the mount record. A process that cannot be
/// started is destroyed (`DESTROY_PROCESS`) so procmgr does not keep it, and
/// its handle deleted. Returns `None` without any call when the reply
/// carried no process handle.
pub fn start_child(reply_caps: &[u64], ipc_buf: *mut u64) -> Option<u64>
{
    let mut reply = reply_caps.iter().copied();
    let process_handle = reply.next()?;
    for cap in reply
    {
        let _ = syscall::cap_delete(cap);
    }

    let start_msg = IpcMessage::new(procmgr_labels::START_PROCESS);
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer page.
    let start_reply = unsafe { ipc::ipc_call(process_handle, &start_msg, ipc_buf) };
    if matches!(start_reply, Ok(ref r) if r.label == 0)
    {
        return Some(process_handle);
    }
    let destroy_msg = IpcMessage::new(procmgr_labels::DESTROY_PROCESS);
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer page.
    let _ = unsafe { ipc::ipc_call(process_handle, &destroy_msg, ipc_buf) };
    let _ = syscall::cap_delete(process_handle);
    None
}

/// Boot-module spawn path: register the bootstrap order, then issue
/// `CREATE_PROCESS` directly from main and `START_PROCESS`. Used for the
/// root mount only; `/system/services/fs/fatfs` is not yet reachable when this runs.
///
/// Returns the child's process handle once the child holds its bootstrap
/// caps. On `None` no cap of `bootstrap`, no `badged_creator` and no cap
/// derived from `driver`'s death queue is left in vfsd's `CSpace`.
fn spawn_via_module(
    caps: &VfsdCaps,
    pool: &WorkerPool,
    bootstrap: BootstrapOrder,
    module_cap: u64,
    badged_creator: u64,
    driver: &DriverCaps,
    ipc_buf: *mut u64,
) -> Option<u64>
{
    let module_copy = syscall::cap_derive(module_cap, syscall::RIGHTS_ALL).ok();
    let relay = derive_death_relay(driver.death_queue);
    let (Some(module_copy), Some(relay)) = (module_copy, relay)
    else
    {
        for cap in [module_copy, relay].into_iter().flatten()
        {
            let _ = syscall::cap_delete(cap);
        }
        let _ = syscall::cap_delete(badged_creator);
        delete_bootstrap_caps(bootstrap.blk, bootstrap.service);
        return None;
    };

    let badge = bootstrap.badge;
    // A refused order has its caps released by the pool.
    let Some(handle) = pool.submit_bootstrap(bootstrap)
    else
    {
        let _ = syscall::cap_delete(module_copy);
        let _ = syscall::cap_delete(relay);
        let _ = syscall::cap_delete(badged_creator);
        return None;
    };

    let argv_env = driver_argv_env(driver.mount_path);
    let argv_env_flag = if argv_env.is_some()
    {
        procmgr_labels::CREATE_ARGV_ENV
    }
    else
    {
        0
    };
    // Same placement as the on-disk fs-driver spawn path (worker.rs): an
    // fs driver runs at vfsd's own level with a matching band ceiling.
    // Caps: [module, creator, argv_env?, relay]; the module's length rides
    // in data word 0, the argv/env header in words 1..5, the module's bundle
    // entry name in the name block after them, and the relay is the last cap
    // (`services/procmgr/docs/ipc-interface.md` § Label 1).
    let label = procmgr_labels::CREATE_PROCESS
        | argv_env_flag
        | driver.membership.create_flag()
        | procmgr_labels::CREATE_DEATH_RELAY
        | procmgr_labels::create_sched_bits(
            ipc::sched_policy::FS_DRIVER_PRIORITY,
            ipc::sched_policy::FS_DRIVER_PRIORITY,
        );
    let request = || {
        let builder = IpcMessage::builder(label)
            .word(0, caps.fatfs_module_len)
            .cap(module_copy)
            .cap(badged_creator);
        match &argv_env
        {
            Some(env) => builder
                .words(procmgr_labels::CREATE_FIRST_WORD, &env.header_words())
                .cap(env.cap()),
            None => builder,
        }
    };
    // `FATFS_PATH` fits a name block (asserted at its definition); a request
    // without one would still carry every cap, for procmgr to refuse and
    // delete.
    let create_msg = procmgr_labels::with_create_name(request(), label, FATFS_PATH.as_bytes())
        .unwrap_or_else(request)
        .cap(relay)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let create_reply = unsafe { ipc::ipc_call(caps.procmgr_ep, &create_msg, ipc_buf) };
    // procmgr has copied the env by now, or refused the request.
    if let Some(env) = argv_env
    {
        env.settle(create_reply.as_ref().map_or(0, |r| r.label));
    }
    // A call refused before delivery transfers no cap, and an answered one
    // moved all three unless the kernel refused the transfer, which leaves
    // them vfsd's (docs/ipc-design.md § Message Format): each that moved has
    // a stale handle, whose delete fails closed, and each that did not is
    // deleted.
    let _ = syscall::cap_delete(module_copy);
    let _ = syscall::cap_delete(badged_creator);
    let _ = syscall::cap_delete(relay);
    let Ok(create_reply) = create_reply
    else
    {
        std::os::seraph::log!(warn: "fatfs CREATE_PROCESS ipc_call failed");
        pool.abandon_bootstrap(badge, handle);
        return None;
    };
    if create_reply.label != 0
    {
        std::os::seraph::log!(
            warn: "fatfs CREATE_PROCESS refused, label={:#x}",
            create_reply.label
        );
        pool.abandon_bootstrap(badge, handle);
        return None;
    }

    if create_reply.caps().is_empty()
    {
        std::os::seraph::log!(warn: "fatfs CREATE_PROCESS reply missing caps");
        pool.abandon_bootstrap(badge, handle);
        return None;
    }

    let Some(process) = start_child(create_reply.caps(), ipc_buf)
    else
    {
        std::os::seraph::log!(warn: "fatfs START_PROCESS failed");
        pool.abandon_bootstrap(badge, handle);
        return None;
    };

    await_bootstrap(pool, badge, handle, driver.death_queue, process)
}

/// Wait for the bootstrap round of the started child `process`, registered
/// under `badge`, or for the child's death on `death_queue`
/// (`WorkHandle::wait_while_alive`). Returns `process` once the child holds
/// its bootstrap caps; on `None` the order is withdrawn and the process
/// handle deleted.
fn await_bootstrap(
    pool: &WorkerPool,
    badge: u64,
    handle: WorkHandle<bool>,
    death_queue: u64,
    process: u64,
) -> Option<u64>
{
    match handle.wait_while_alive(death_queue)
    {
        Some(true) => Some(process),
        Some(false) =>
        {
            std::os::seraph::log!(warn: "fatfs bootstrap delivery failed");
            let _ = syscall::cap_delete(process);
            None
        }
        None =>
        {
            std::os::seraph::log!(warn: "fatfs died before its bootstrap round");
            pool.abandon_bootstrap(badge, handle);
            let _ = syscall::cap_delete(process);
            None
        }
    }
}

/// The prefix of every fs driver's name: the driver's own name and a colon,
/// before the path it is mounted at ([`driver_argv`]).
const DRIVER_NAME_PREFIX: &[u8] = b"fatfs:";

/// The argv an fs driver mounted at `mount_path` is created with: one
/// string, its name, `fatfs:` and the mount path (`fatfs:/` for the root,
/// `fatfs:/data/owners`), with its terminating NUL. procmgr lists the driver under
/// it, truncated to `svcmgr_labels::NAME_MAX` bytes
/// (`procmgr_labels::LIST_PROCESSES`), so a debugger tells the drivers of
/// the mounts apart.
fn driver_argv(mount_path: &[u8]) -> Vec<u8>
{
    [DRIVER_NAME_PREFIX, mount_path, b"\0"].concat()
}

/// The argv and env an fs driver mounted at `mount_path` is created with:
/// its name ([`driver_argv`]), and vfsd's own level, which every fs driver
/// inherits (`std::os::seraph::log::inherited_level_entry`), as its one env
/// entry while vfsd logs at another level than info. `None`, after a
/// warning, when the cap cannot be built; the driver then has no name and
/// logs at info. Both spawn paths use it.
fn driver_argv_env(mount_path: &[u8]) -> Option<ArgvEnvCap>
{
    let entry = std::os::seraph::log::inherited_level_entry();
    let (env, env_count) = entry.as_deref().map_or((&[][..], 0), |e| (e, 1));
    match ArgvEnvCap::new(&driver_argv(mount_path), 1, env, env_count)
    {
        Ok(argv_env) => argv_env,
        Err(e) =>
        {
            std::os::seraph::log!(warn: "fatfs spawn: argv/env not built, {e}");
            None
        }
    }
}

/// Post-boot spawn path: resolve `/system/services/fs/fatfs` via vfsd's held namespace
/// cap, then hand the resulting file cap plus size hint to an active
/// worker that issues `CREATE_FROM_FILE` and `START_PROCESS` from
/// outside main. The walk runs on the calling thread (cross-thread to
/// vfsd's own namespace dispatcher, so safe); the worker absorbs the
/// procmgr round so a re-entry into vfsd's OPEN does not deadlock the
/// caller's MOUNT reply path.
///
/// Returns the child's process handle once the child holds its bootstrap
/// caps. On `None` no cap of `bootstrap`, no `badged_creator` and no cap
/// derived from `driver`'s death queue is left in vfsd's `CSpace`.
fn spawn_via_vfs(
    caps: &VfsdCaps,
    pool: &WorkerPool,
    bootstrap: BootstrapOrder,
    badged_creator: u64,
    driver: &DriverCaps,
    system_root_cap: u64,
) -> Option<u64>
{
    let (file_cap, file_size) =
        match std::os::seraph::namespace_lookup_file(system_root_cap, FATFS_PATH)
        {
            Ok(p) => p,
            Err(e) =>
            {
                std::os::seraph::log!(
                    warn: "fatfs spawn: NS_LOOKUP /system/services/fs/fatfs failed: {e}"
                );
                let _ = syscall::cap_delete(badged_creator);
                delete_bootstrap_caps(bootstrap.blk, bootstrap.service);
                return None;
            }
        };

    // A refused order has every cap it carries released by the pool, and
    // the worker releases them on each of its failure returns.
    let handle = pool.submit_create_from_file(CreateFromFileOrder {
        procmgr_ep: caps.procmgr_ep,
        file_cap,
        file_size,
        badged_creator,
        death_queue: driver.death_queue,
        argv_env: driver_argv_env(driver.mount_path),
        membership: driver.membership,
        bootstrap,
    })?;

    let process = handle.wait();
    if process.is_none()
    {
        std::os::seraph::log!(warn: "fatfs spawn failed");
    }
    process
}
