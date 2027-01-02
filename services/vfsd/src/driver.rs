// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/src/driver.rs

//! Starting a filesystem driver.
//!
//! Each mount's fatfs driver is a child of vfsd ([`crate::child`]): the root
//! self-mount's starts from the boot module, and every later one from
//! `/system/services/fs/fatfs` (`services/vfsd/README.md` § Responsibilities,
//! Filesystem driver lifecycle). Once it holds its caps, the starting thread sends
//! `FS_MOUNT` (request layout in `services/fs/docs/fs-driver-protocol.md`
//! § Label 10: `FS_MOUNT`) to the new driver as a BPB-validation probe.
//!
//! The `partition_ep` passed in is the partition cap of a grant its disk's
//! driver made of a specific LBA range; vfsd keeps the grant cap, which ends it, in
//! the mount record.
//! fatfs is never handed the whole-disk cap and cannot escape the partition
//! regardless of what sector number it computes.
//!
//! Each driver gets a death queue to whose relay procmgr posts the driver's
//! end (`docs/namespace-composition.md` § Mount record).

use std::time::Duration;

use ipc::{IpcMessage, fs_labels};

use crate::VfsdRuntime;
use crate::child::{
    self, BootModule, Child, Image, Membership, Program, end_child, new_death_queue,
};
use crate::deadline::Deadline;
use crate::endpoint::{self, Halves};
use crate::worker_pool::BootstrapCaps;

/// The filesystem driver.
const FATFS: Program = Program::new("fatfs", "/system/services/fs/fatfs");

/// A started fatfs driver instance: what the mount record keeps of it
/// (`root_backend::Mount`, `docs/namespace-composition.md` § Mount record).
pub struct FatfsDriver
{
    /// The driver's service endpoint. The child's receive cap derives from its
    /// receive half, and every other cap on it ([`Self::send`], the badged caps
    /// a mount mints from `send`, and those the driver mints) from its clients'
    /// half, so [`teardown_driver`] on it is the kill-the-server shape of
    /// `docs/namespace-model.md` § Revocation. A failed mount tears the driver
    /// down through it; a mount that lands keeps it in its record.
    pub endpoint: Halves,
    /// `SEND_GRANT` derivation of `endpoint`'s clients' half; the mount
    /// transaction probes the driver and mints its badged caps through it.
    pub send: u64,
    /// procmgr's process handle for the driver.
    pub process: u64,
    /// `RECV` on the driver's death queue ([`new_death_queue`]): procmgr
    /// posts the driver's end, with the one exit reason it gives the
    /// process, to the relay derived from it, whichever thread ended it.
    pub death_queue: u64,
}

/// Spawn a fatfs driver instance for a partition, to be mounted at
/// `mount_path`, which names it ([`driver_argv`]), and return it.
/// `module` is the boot module, for the root mount alone; any other driver is
/// started from its installed file.
///
/// Takes ownership of `partition_ep`, the driver's partition cap: on
/// success it is the child's, and on `None` it has been released along
/// with every cap vfsd derived or received for the spawn, and any child
/// that already started has had its service endpoint ended
/// ([`teardown_driver`]). `module`'s cap stays the caller's.
///
/// `membership` says whether procmgr creates the driver with
/// `CREATE_RESERVE`, a reserve node
/// (services/vfsd/docs/namespace-composition.md): the caller asks it for the
/// root mount, the driver every binary is read through.
pub fn spawn_fatfs_driver(
    rt: &VfsdRuntime,
    mount_path: &[u8],
    membership: Membership,
    partition_ep: u64,
    module: Option<BootModule>,
    ipc_buf: *mut u64,
) -> Option<FatfsDriver>
{
    // Room for the end of the service endpoint comes before the endpoint, so
    // every driver started can be torn down.
    if !endpoint::promise(&rt.reaper)
    {
        std::os::seraph::log!(warn: "fatfs spawn: no room for the driver's end");
        let _ = syscall::cap_delete(partition_ep);
        return None;
    }
    let Some(endpoint) = std::os::seraph::create_endpoint().and_then(Halves::split)
    else
    {
        endpoint::withdraw(&rt.reaper);
        let _ = syscall::cap_delete(partition_ep);
        return None;
    };
    let Some(death_queue) = new_death_queue()
    else
    {
        std::os::seraph::log!(warn: "fatfs spawn: death queue creation failed");
        let _ = syscall::cap_delete(partition_ep);
        teardown_driver(rt, endpoint);
        return None;
    };

    let started = start_driver(
        rt,
        &DriverCaps {
            endpoint,
            death_queue,
            partition_ep,
            mount_path,
            membership,
        },
        module,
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
        teardown_driver(rt, endpoint);
        let _ = syscall::cap_delete(death_queue);
        None
    }
}

/// The caps vfsd made or received for one driver before its spawn, and the
/// path it is mounted at.
struct DriverCaps<'a>
{
    /// The driver's service endpoint.
    endpoint: Halves,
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
}

/// End a driver's service endpoint: once this returns a running driver takes no
/// call on it ([`Halves::end_service`]), and the reaper ends every other cap on
/// it (vfsd's `SEND_GRANT`, the badged caps minted from that, and those the
/// driver minted), however many its clients derived. A driver that finds its
/// receive cap gone exits, but nothing holds it to that: the caller ends its
/// process too ([`end_child`]).
pub fn teardown_driver(rt: &VfsdRuntime, endpoint: Halves)
{
    endpoint.end_service(&rt.reaper, None);
    endpoint.end_clients(&rt.reaper, None);
}

/// Spawn the driver behind `driver.endpoint`, deliver its bootstrap caps,
/// and probe it with `FS_MOUNT`, within [`PROBE_TIMEOUT_MS`]; the wait
/// for its bootstrap round ends at its death or its bound. The round's caps are,
/// in its order (`services/fs/docs/fs-driver-protocol.md` § Bootstrap caps), the
/// partition cap and the driver's receive and mint caps on its own endpoint.
/// Returns the `SEND_GRANT` derivation of the endpoint and the driver's process
/// handle on success. On `None`, `driver.partition_ep`, the process handle, and
/// every cap not derived from the endpoint or the death queue are released; the
/// caller ends the endpoint to release the rest, and deletes the death queue.
fn start_driver(
    rt: &VfsdRuntime,
    driver: &DriverCaps,
    module: Option<BootModule>,
    ipc_buf: *mut u64,
) -> Option<(u64, u64)>
{
    let Some(service) = driver.endpoint.lend()
    else
    {
        let _ = syscall::cap_delete(driver.partition_ep);
        return None;
    };
    let process = child::spawn(
        &rt.caps,
        &rt.pool,
        &module.map_or(Image::Installed(rt), Image::Module),
        &Child {
            program: FATFS,
            argv: &driver_argv(driver.mount_path),
            membership: driver.membership,
            death_queue: driver.death_queue,
        },
        BootstrapCaps::new([driver.partition_ep, service.receive, service.mint]),
        ipc_buf,
    )?;

    let send = probe_driver(rt, driver.endpoint, ipc_buf);
    if send.is_none()
    {
        // A driver that did not answer the probe in time may still run: end
        // it, which a driver that exited takes as a no-op.
        end_child(process, ipc_buf);
    }
    Some((send?, process))
}

/// Bound on a started driver's answer to its `FS_MOUNT` probe, whose
/// handling reads the volume's boot sector. A driver that died before it
/// received the probe leaves the call unanswered, since vfsd holds the
/// endpoint's receive half; the bound turns that, and a driver that does not
/// answer, into a failed spawn. A sleep that holds the disk is waited out
/// ([`Deadline`]).
const PROBE_TIMEOUT_MS: u32 = 10_000;

/// Derive vfsd's `SEND_GRANT` on `endpoint` and probe the driver behind it
/// with `FS_MOUNT`. Returns the derived cap when the driver accepts the
/// probe; on `None` a derived cap is left for the caller's end of
/// `endpoint`.
fn probe_driver(rt: &VfsdRuntime, endpoint: Halves, ipc_buf: *mut u64) -> Option<u64>
{
    // vfsd's SEND_GRANT copy carries the FS_MOUNT BPB-validation probe and
    // the `cap_derive_badge`-ing of the synthetic-root and caller-root caps
    // in `do_mount`.
    let send = syscall::cap_derive(endpoint.clients, syscall::RIGHTS_EP_SEND_GRANT).ok()?;

    // Probe the driver with FS_MOUNT: fatfs validates the BPB in its handler
    // and replies with fs_errors::SUCCESS or an error label.
    let mount_msg = IpcMessage::new(fs_labels::FS_MOUNT);
    // A second probe reads the sector again.
    let bound = Duration::from_millis(u64::from(PROBE_TIMEOUT_MS));
    let mount_reply = match Deadline::within(&rt.hold, bound).call(send, &mount_msg, ipc_buf)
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
    if let Err(fault) = ipc::reply::take::<0, 0>(&mount_reply, &fs_labels::MOUNT_REFUSALS)
    {
        std::os::seraph::log!(warn: "fatfs FS_MOUNT probe failed: {fault}");
        return None;
    }

    std::os::seraph::log!(debug: "fatfs driver started");
    Some(send)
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
