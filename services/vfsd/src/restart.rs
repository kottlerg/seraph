// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/src/restart.rs

//! Restart of an fs driver that died
//! (`services/vfsd/docs/namespace-composition.md` § Driver restart).
//!
//! The watch thread begins a mount's restart when its driver dies and the
//! mount's restart budget has room (`watch::driver_died`): the tree holds
//! the mount restarting, visible but crossed by no lookup
//! (`VfsdRootBackend::begin_restart`). [`restart_mount`] then tears the dead
//! instance down on the watch thread, ending its service endpoint, so every
//! cap a client held through the mount fails closed, and starts the new
//! driver on a thread of its own ([`respawn`]): the new driver is created
//! from the installed `/system/services/fs/fatfs` through vfsd's own walk, which
//! reads the root filesystem and can block, while the watch thread must stay
//! free to see the root's death and a disk's loss.
//!
//! The new driver serves the same partition through a new grant of it: the dead
//! driver's grant is cut off (`grants::end`: retire, delete), and the restart
//! has the block layer get the partition granted again by its block driver
//! (`grants::make`), waiting for a block layer that is starting again, and
//! hands the new driver its partition cap; the mount keeps the new grant cap
//! from then on. The driver runs on a new service endpoint, with a new death
//! queue. Its record replaces the dead one's in the hold that adds its death
//! queue to the watch set (`VfsdRootBackend::finish_restart`), and clients
//! resolve the mount's path again into it. A restart that cannot start the
//! driver, or finds the disk removed, becomes a removal
//! (`VfsdRootBackend::abandon_restart`), after which the path resolves as after
//! an unmount: to the root filesystem, or, for a sealed path, to an empty
//! directory. The root mount is never restarted: its loss ends vfsd
//! (`watch::root_lost`).

use namespace_protocol::NodeId;
use root_backend::Mount;

use crate::blockd::Wait;
use crate::endpoint::Halves;
use crate::{VfsdRuntime, child, driver, grants};

/// Monotonic time since the first call, in nanoseconds, for the restart budgets
/// of the mounts and of the block layer. Saturates rather than wraps.
pub fn now_ns() -> u64
{
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    let start = START.get_or_init(std::time::Instant::now);
    u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

/// Restart the driver of the mount at `node`, whose restart the watch
/// thread began, `dead` being the dead driver's record.
///
/// On the watch thread: cut off the dead driver's partition grant
/// (`grants::end`: retire it, which ends its partition cap and the block
/// regions registered through it, and delete the grant cap);
/// end its service endpoint (`driver::teardown_driver`), so the reaper ends
/// every cap on it, the caps clients hold through the mount among them;
/// end every session's endpoint to it (`sessions::instance_gone`), so a
/// session's next walk there makes a fresh one with the new driver;
/// destroy what is left of its process; then start [`respawn`] on a thread
/// of its own. A cut-off that failed is tried again there before the new
/// grant (`grants::make`), and the restart abandoned when it fails again, so
/// no new driver takes the partition while an earlier holder's region may be
/// live. A thread that cannot be started abandons the restart here.
pub fn restart_mount(rt: &'static VfsdRuntime, node: NodeId, dead: &Mount, ipc_buf: *mut u64)
{
    grants::end(rt, crate::place_of(dead), dead.grant, ipc_buf);
    driver::teardown_driver(rt, Halves::of(dead));
    crate::sessions::instance_gone(rt, dead.instance);
    crate::destroy_driver(dead, ipc_buf);

    let kept = *dead;
    let spawned = std::thread::Builder::new()
        .name("vfsd-restart".into())
        .spawn(move || respawn(rt, node, &kept));
    if spawned.is_err()
    {
        std::os::seraph::log!(critical: "restart: thread not started");
        abandon(rt, node);
    }
}

/// Start a new driver for the mount at `node` and end its restart; on
/// the restart's own thread. `dead` is the dead driver's record, whose disk
/// and partition the new driver takes over through a new grant. A driver
/// that does not start ([`start_driver`]) abandons the restart.
fn respawn(rt: &'static VfsdRuntime, node: NodeId, dead: &Mount)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    if ipc_buf.is_null()
    {
        std::os::seraph::log!(error: "restart thread has no registered IPC buffer");
        abandon(rt, node);
        return;
    }
    match start_driver(rt, node, dead, ipc_buf)
    {
        Some((path, fatfs, grant)) => land(rt, node, &path, &fatfs, grant, dead, ipc_buf),
        None => abandon(rt, node),
    }
}

/// Start the new driver of the mount at `node`, at its path, which the
/// driver's `argv` names as a mount's does, from the installed
/// `/system/services/fs/fatfs` (`driver::spawn_fatfs_driver` with no boot
/// module), on the partition cap of a new grant of `dead`'s partition, and
/// probe it with `FS_MOUNT`. Returns the mount's path, the started driver and
/// the new grant cap; `None`, logged, when the disk was removed, the path
/// cannot be built, the partition cannot be granted, or the driver does not
/// start, every cap made for it released and the new grant cut off.
fn start_driver(
    rt: &VfsdRuntime,
    node: NodeId,
    dead: &Mount,
    ipc_buf: *mut u64,
) -> Option<(Vec<u8>, driver::FatfsDriver, u64)>
{
    if crate::watch::disk_removed(rt, dead.disk)
    {
        std::os::seraph::log!(warn: "restart: the disk was removed");
        return None;
    }
    let path = rt.root_backend.lock().path_of(node);
    let Some(path) = path
    else
    {
        std::os::seraph::log!(
            critical: "restart: no memory for the mount's path"
        );
        return None;
    };
    let place = crate::place_of(dead);
    let Ok(granted) = grants::make(rt, place, dead.length_lba, Wait::Restart, ipc_buf)
    else
    {
        std::os::seraph::log!(
            critical: "restart: partition not granted"
        );
        return None;
    };
    // `spawn_fatfs_driver` owns the partition cap from here.
    // A restart is never of the root mount, whose driver is a reserve node.
    let Some(fatfs) = driver::spawn_fatfs_driver(
        rt,
        &path,
        child::Membership::Outside,
        granted.partition,
        None,
        ipc_buf,
    )
    else
    {
        std::os::seraph::log!(
            critical: "restart: the driver did not start"
        );
        grants::end(rt, place, granted.grant, ipc_buf);
        return None;
    };
    Some((path, fatfs, granted.grant))
}

/// End the restart of the mount at `node`, at `path`, with the started
/// driver `fatfs` on the new grant `grant`: its record, which keeps `grant`,
/// replaces `dead`'s in the hold that adds its
/// death queue to the watch set (the claim rule of `watch`), so lookups
/// cross into it from then on. Then the disk is checked again
/// (`watch::unmount_if_removed`), since the claims of a disk lost during the
/// restart passed the mount. A death queue the set refuses abandons the
/// restart, the new driver torn down and the new grant cut off.
fn land(
    rt: &VfsdRuntime,
    node: NodeId,
    path: &[u8],
    fatfs: &driver::FatfsDriver,
    grant: u64,
    dead: &Mount,
    ipc_buf: *mut u64,
)
{
    let shown = core::str::from_utf8(path).unwrap_or("<non-UTF-8>");
    // A terminal mount resolves through the unbadged SEND, as a `MOUNT`
    // installs it (`do_mount_internal`).
    let mount = Mount {
        cap: fatfs.send,
        receive: fatfs.endpoint.receive,
        clients: fatfs.endpoint.clients,
        process: fatfs.process,
        death_queue: fatfs.death_queue,
        grant,
        instance: crate::next_instance(),
        ..*dead
    };
    let landed = {
        let mut backend = rt.root_backend.lock();
        let observed = rt.watch.add(&backend, mount.death_queue);
        let finished = observed && backend.finish_restart(node, mount);
        if observed && !finished
        {
            rt.watch.remove(&backend, mount.death_queue);
        }
        drop(backend);
        finished
    };
    if !landed
    {
        // The end of the new endpoint ends `fatfs.send` with it.
        std::os::seraph::log!(
            critical: "restart of {shown}: the new driver is not observed"
        );
        crate::discard_driver(rt, fatfs, crate::place_of(dead), grant, ipc_buf);
        abandon(rt, node);
        return;
    }
    if crate::watch::unmount_if_removed(rt, mount.disk, mount.death_queue, ipc_buf)
    {
        std::os::seraph::log!(warn: "restart of {shown}: the disk was removed during the restart");
        return;
    }
    std::os::seraph::log!(notice: "{shown}: fs driver restarted");
}

/// Turn the restart of the mount at `node` into its removal: the tree
/// takes it as a mount whose removal has begun
/// (`VfsdRootBackend::abandon_restart`), and the removal ends as an
/// unmount's does (`crate::finish_unmount`), so its path falls through to
/// the root filesystem, or, sealed, is an empty directory. The dead driver
/// was torn down, and its partition grant cut off, when the restart began; a
/// new grant is cut off by the step that made it.
fn abandon(rt: &VfsdRuntime, node: NodeId)
{
    if rt.root_backend.lock().abandon_restart(node).is_none()
    {
        std::os::seraph::log!(error: "restart: the abandoned restart was not under way");
        return;
    }
    crate::finish_unmount(rt, node);
}
