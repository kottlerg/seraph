// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/fs_faults/mod.rs

//! fatfs under block-device faults: a fatfs svctest spawns itself, on a RAM
//! volume whose device drops or fails chosen block requests.
//!
//! A write the device refuses leaves fatfs's cache as it was before the
//! write (`PageCache::write_sector`), and a failed removal is settled by
//! where it left the entry's 8.3 slot: live when the failure came before
//! that slot's write, and as the device holds the slot when that write
//! failed (services/fs/docs/fs-driver-protocol.md § Label 14: `FS_REMOVE`
//! and § Label 16: `FS_RENAME`), and a directory grows, and `FS_MKDIR`
//! claims a cluster, only once the cluster is written, and frees it after a
//! failed entry write only when the device shows no entry, succeeding when
//! the failed write reached it (services/fs/fat/docs/crash-safety.md § Write
//! ordering). A rewrite of a
//! page over consecutive clusters is one block write of its sectors, and one
//! the device drops leaves every cached sector of the run as it was
//! (`run_write`). A write past a
//! file's end over a removed file's clusters reads zeros in its gap (§ Label
//! 4: `FS_WRITE`), and a file write that fails gives back the clusters it
//! took (`file_write`). Each case lives in its own directory, and its faults are
//! armed on that directory's single sector, on its file's data sector, or on
//! the cluster the directory grows into or `FS_MKDIR` takes.
//!
//! The driver's end is covered on the same device: a device that fails
//! every request leaves the driver serving, and one whose block capability
//! is revoked ends it once the request in flight is answered
//! (services/fs/docs/fs-driver-protocol.md § Loss of the block device).
//! A directory sector the device fails to read is an error on every request
//! that walks the directory, never an absent name or the end of a listing.
//! `FS_UNMOUNT` is refused `BUSY` while an open is live, and with
//! `UNMOUNT_FORCE` releases the opens and ends the driver (§ Label 19:
//! `FS_UNMOUNT`). A driver whose receive cap on its service endpoint is
//! revoked, as vfsd ends one it cannot use, exits at its next receive
//! (`ipc::recv_guard::EXIT_RECV_WEDGE`), though caps to call it on are left.
//! A device that refuses the driver's region registrations at its region
//! bound fails the mount with `LIMIT` (§ Label 10: `FS_MOUNT`), and one that
//! dies before it has mapped a region ends the driver's wait for it. A driver
//! whose own memory memmgr refuses
//! answers an `FS_SESSION` whose session index cannot have its first page
//! `TOO_MANY_OPEN`, keeps serving, and serves the same request once its
//! memory is given back (`own_memory`; `ipc::fs_errors::TOO_MANY_OPEN`).
//! The volume's last sectors, whose cache page runs past the partition's
//! end, are read and written (`last_page`). A request is answered once what it
//! wrote is out of the device's write cache (`flush`). Every case that ends a driver
//! ends its own.

mod file_write;
mod flush;
mod last_page;
mod own_memory;
mod pressure;
mod ramdisk;
mod run_fill;
mod run_write;

use std::sync::Arc;

use ipc::{IpcMessage, fs_errors, fs_labels, procmgr_errors, procmgr_labels};
use namespace_protocol::{NamespaceRights, NodeId, NsError};

use crate::bootstrap::Caps;
use crate::ipc_util::fs::{
    fs_close, fs_create, fs_mkdir, fs_open, fs_open_in, fs_read_bytes, fs_read_memory, fs_remove,
    fs_rename, fs_session, fs_write_inline,
};
use crate::ipc_util::gate::driver_gate;
use crate::ipc_util::ns::{ns_lookup, ns_readdir};
use crate::phases::fs_sessions::{charge_handle, sub_node};
use crate::phases::node_handle::release_refused;
use crate::runner::Phase;
use ramdisk::{Fault, RamDisk, Registration, SharedDisk, lock};

pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "fs_pressure_release",
            run: pressure::fs_pressure_release_phase,
        },
        Phase {
            name: "fs_run_fill",
            run: run_fill::fs_run_fill_phase,
        },
        Phase {
            name: "fs_block_faults",
            run: fs_block_faults_phase,
        },
    ]
}

/// Badge of fatfs's SEND on the block endpoint.
const BLOCK_CLIENT_BADGE: u64 = 0xB10C;
/// Badge of fatfs's creator SEND, matched by the bootstrap round.
const CREATOR_BADGE: u64 = 0xC4EA;
/// Bytes each case's file holds before its faulted operation.
const CONTENT: &[u8] = b"fs_block_faults content";
/// Slots in one directory sector; one sector is one cluster on the volume.
const SLOTS_PER_SECTOR: usize = 16;
/// Characters one LFN slot holds.
const LFN_CHARS: usize = 13;
/// The FAT16 end-of-chain value fatfs writes.
const FAT16_EOC: u16 = 0xFFFF;
/// Bytes one inline `FS_WRITE` carries and one `FS_READ` asks for.
const CHUNK: usize = 504;
/// How long a case waits for a driver it expects to exit.
const EXIT_WAIT_MS: u64 = 10_000;

/// Every case of the module docs, against one svctest-owned fatfs.
pub fn fs_block_faults_phase(_: &Caps)
{
    let disk = RamDisk::formatted();
    let mut fs = OwnFatfs::start(&disk);

    run_write::run_write_is_one_request_and_rolls_back(&fs, &disk);
    rename_undone_when_sfn_write_dropped(&fs, &disk);
    rename_undone_when_lfn_write_dropped(&fs, &disk);
    rename_done_when_failed_sfn_write_landed(&fs, &disk);
    rename_unsettled_when_device_unreadable(&fs, &disk);
    rename_undone_unread_when_lfn_write_dropped(&fs, &disk);
    remove_kept_when_sfn_write_dropped(&fs, &disk);
    remove_done_when_failed_sfn_write_landed(&fs, &disk);
    remove_unsettled_when_device_unreadable(&fs, &disk);
    remove_kept_unread_when_lfn_write_dropped(&fs, &disk);
    write_dropped_leaves_cache_unchanged(&fs, &disk);
    dir_growth_links_only_zeroed_cluster(&fs, &disk);
    sparse_write_reads_zeros_in_its_gap(&fs, &disk);
    mkdir_dropped_dot_write_claims_no_cluster(&fs, &disk);
    mkdir_done_when_failed_entry_write_landed(&fs, &disk);
    mkdir_unsettled_keeps_its_cluster(&fs, &disk);
    mkdir_dropped_entry_write_frees_its_cluster(&fs, &disk);
    file_write::failed_and_far_writes(&fs, &disk);
    flush::answered_requests_are_durable(&fs, &disk);
    error_replies_keep_driver_serving(&fs, &disk);
    revoked_block_cap_ends_driver(&mut fs, &disk);
    fs.stop();

    failed_directory_read_is_not_absent();
    unmount_busy_while_open_live();
    unmount_forced_releases_opens();
    revoked_service_ends_driver();
    region_limit_fails_mount();
    device_death_ends_the_wait_for_a_region();
    own_memory::session_refused_while_driver_memory_refused();
    last_page::last_page_reads_and_writes();
    flush::device_without_a_flush_is_served();
}

/// Sectors in one page of fatfs's cache, which fills a page by one read
/// from its first sector.
const SECTORS_PER_PAGE: usize = 8;

/// A directory sector the device fails to read is an error on every request
/// that walks the directory, never an absent name or the end of the
/// listing (shared/namespace-protocol/README.md, `NotFound` and `IoError`;
/// services/fs/docs/fs-driver-protocol.md § Label 14: `FS_REMOVE` and
/// § Label 16: `FS_RENAME`): `NS_LOOKUP` and `NS_READDIR` answer
/// `IoError`, `FS_REMOVE` and `FS_RENAME` `IO_ERROR`, and an `FS_CREATE`
/// that opens an existing file answers `IO_ERROR` and creates no entry.
/// Once the device serves again, a missing name is `NotFound`. A second
/// driver mounts the volume the first one wrote, so its cache holds no page
/// of the directory and each request reads it from the device.
fn failed_directory_read_is_not_absent()
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let disk = RamDisk::formatted();
    let first = OwnFatfs::start(&disk);
    // Two directories ahead of the case's put its cluster at the start of a
    // cache page, past the one holding the root's last sectors, so a fault
    // armed on its sector fails the page's fill.
    for pad in [&b"P1"[..], b"P2"]
    {
        let (cap, _) = fs_mkdir(first.root, pad, ipc_buf).expect("F1: FS_MKDIR of a pad");
        let _ = syscall::cap_delete(cap);
    }
    let (dir, lba) = first.case_dir(&disk, b"F1");
    let file = create_with_content(dir, b"F1.TXT");
    let entries = listing(dir);
    let _ = syscall::cap_delete(file);
    let _ = syscall::cap_delete(dir);
    first.stop();

    let fs = OwnFatfs::start(&disk);
    let (dir, _, _) = ns_lookup(fs.root, b"F1", 0xFFFF, ipc_buf).expect("F1: lookup of F1");
    assert_eq!(
        lba % SECTORS_PER_PAGE,
        0,
        "F1: the directory's sector does not start a cache page"
    );
    let fail_next_read = || lock(&disk).arm(lba, 0, Fault::FailRead);
    let io_error = NsError::IoError.as_label();

    fail_next_read();
    let got = ns_lookup(dir, b"F1.TXT", 0xFFFF, ipc_buf).map(|(cap, _, _)| {
        let _ = syscall::cap_delete(cap);
    });
    assert_fired(&disk, "F1 lookup");
    assert_eq!(
        got,
        Err(io_error),
        "F1: NS_LOOKUP in an unreadable directory"
    );

    fail_next_read();
    let got = ns_readdir(dir, 0, ipc_buf).map(|e| e.is_some());
    assert_fired(&disk, "F1 readdir");
    assert_eq!(
        got,
        Err(io_error),
        "F1: NS_READDIR of an unreadable directory"
    );

    fail_next_read();
    let got = fs_remove(dir, b"F1.TXT", ipc_buf);
    assert_fired(&disk, "F1 remove");
    assert_eq!(
        got,
        Err(fs_errors::IO_ERROR),
        "F1: FS_REMOVE in an unreadable directory"
    );

    fail_next_read();
    let got = fs_rename(dir, b"F1.TXT", b"F1NEW.TXT", ipc_buf);
    assert_fired(&disk, "F1 rename");
    assert_eq!(
        got,
        Err(fs_errors::IO_ERROR),
        "F1: FS_RENAME in an unreadable directory"
    );

    let (session, liveness, node) = own_session(dir, "F1: the session's node");
    fail_next_read();
    let got = create_open_existing(dir, b"F1.TXT", session);
    assert_fired(&disk, "F1 create");
    assert_eq!(
        got,
        Err(fs_errors::IO_ERROR),
        "F1: FS_CREATE opening an existing file in an unreadable directory"
    );

    expect_missing(dir, b"F1NEW.TXT", "F1: the rename's destination");
    expect_present(dir, b"F1.TXT", "F1: the file every request failed on");
    assert_eq!(
        listing(dir),
        entries,
        "F1: the directory's entries after the failed requests"
    );
    for cap in [liveness, session, dir]
    {
        let _ = syscall::cap_delete(cap);
    }
    fs.stop();
    release_refused(node, "F1: the session's node");
}

/// The names `NS_READDIR` lists in `dir`, in order.
fn listing(dir: u64) -> Vec<Vec<u8>>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    (0..)
        .map_while(|idx| {
            ns_readdir(dir, idx, ipc_buf)
                .expect("fs_block_faults: NS_READDIR")
                .map(|(_, name)| name)
        })
        .collect()
}

/// `FS_CREATE` of `name` in `dir` with `CREATE_OPEN` and
/// `CREATE_OPEN_EXISTING`, in the session `session` names (a copy of it is
/// moved to the driver); on success the open is closed. The wire error
/// code on failure.
fn create_open_existing(dir: u64, name: &[u8], session: u64) -> Result<(), u64>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let copy = syscall::cap_copy(
        session,
        std::os::seraph::startup_info().self_cspace,
        syscall::RIGHTS_EP_SEND,
    )
    .expect("copying a session cap");
    let label = fs_labels::FS_CREATE
        | fs_labels::CREATE_OPEN
        | fs_labels::CREATE_OPEN_EXISTING
        | ((name.len() as u64) << 16);
    let msg = IpcMessage::builder(label).bytes(0, name).cap(copy).build();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(dir, &msg, ipc_buf) };
    let _ = syscall::cap_delete(copy);
    let reply = reply.map_err(|_| u64::MAX)?;
    for &cap in reply.caps()
    {
        let _ = fs_close(cap, ipc_buf);
        let _ = syscall::cap_delete(cap);
    }
    if reply.label == fs_errors::SUCCESS
    {
        Ok(())
    }
    else
    {
        Err(reply.label)
    }
}

/// A device that refuses fatfs's region registrations at its region bound
/// (`REGION_LIMIT`), as virtio-blk does once a partition holds
/// `MAX_REGIONS_PER_PARTITION` regions, or registers them and then signals that
/// devmgr refused them for want of room, fails the mount with `LIMIT`, the
/// bound named, not with `IO_ERROR`
/// (services/fs/docs/fs-driver-protocol.md § Label 10: `FS_MOUNT`).
fn region_limit_fails_mount()
{
    for registration in [Registration::Refuse, Registration::RefuseLater]
    {
        let disk = RamDisk::formatted();
        lock(&disk).register_regions(registration);
        let (fs, mount) = OwnFatfs::start_mount(&disk);
        assert_eq!(
            mount,
            fs_errors::LIMIT,
            "fs_block_faults: FS_MOUNT on a device out of regions ({registration:?})"
        );
        fs.stop();
    }
}

/// A block device that dies while fatfs waits for its region to be mapped ends
/// that wait: the thread parked on the liveness Notification is not woken by the
/// death, and finds it at its next `BLK_REGION_STATE`. The mount fails `IO_ERROR`
/// and the driver exits, its device gone.
fn device_death_ends_the_wait_for_a_region()
{
    let disk = RamDisk::formatted();
    lock(&disk).register_regions(Registration::DieWaiting { asked: false });
    let (mut fs, mount) = OwnFatfs::start_mount(&disk);
    assert_eq!(
        mount,
        fs_errors::IO_ERROR,
        "fs_block_faults: FS_MOUNT on a device that died before it mapped a region"
    );
    fs.server
        .take()
        .expect("fs_block_faults: the block server's thread")
        .join()
        .expect("fs_block_faults: block server thread panicked");
    fs.expect_exit(
        fs_labels::EXIT_DEVICE_GONE,
        "fs_block_faults: the driver after its device died before it mapped a region",
    );
    fs.stop();
}

/// A device that fails every request answers each of fatfs's block calls
/// with an error reply: the write fails `IO_ERROR`, the driver keeps
/// serving, and once the device serves again so does the write.
fn error_replies_keep_driver_serving(fs: &OwnFatfs, disk: &SharedDisk)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let (dir, _) = fs.case_dir(disk, b"E1");
    let file = create_with_content(dir, b"E1.BIN");

    lock(disk).fail_all();
    let got = fs_write_inline(file, 0, CONTENT, ipc_buf);
    lock(disk).serve_all();
    assert_eq!(
        got,
        Err(fs_errors::IO_ERROR),
        "E1: a write the failing device refused"
    );
    fs.expect_serving("E1: after an error reply");
    assert_eq!(
        fs_write_inline(file, 0, CONTENT, ipc_buf),
        Ok(CONTENT.len() as u64),
        "E1: a write once the device serves again"
    );
    let _ = syscall::cap_delete(file);
    let _ = syscall::cap_delete(dir);
}

/// The device goes away: every capability derived from its endpoint,
/// fatfs's block capability among them, is revoked. The write that finds
/// the capability revoked is answered `IO_ERROR`, and the driver then exits
/// with `fs_labels::EXIT_DEVICE_GONE`.
fn revoked_block_cap_ends_driver(fs: &mut OwnFatfs, disk: &SharedDisk)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let (dir, _) = fs.case_dir(disk, b"D1");
    let file = create_with_content(dir, b"D1.BIN");

    fs.remove_device();
    assert_eq!(
        fs_write_inline(file, 0, CONTENT, ipc_buf),
        Err(fs_errors::IO_ERROR),
        "D1: a write after the device was revoked"
    );
    fs.expect_exit(
        fs_labels::EXIT_DEVICE_GONE,
        "D1: the driver after its device was revoked",
    );
    let _ = syscall::cap_delete(file);
    let _ = syscall::cap_delete(dir);
}

/// The driver's service of its endpoint is ended, as vfsd tears down a driver
/// it cannot use (services/vfsd/src/driver.rs, `teardown_driver`): the
/// receive cap the driver holds is revoked, the caps to call it on still
/// live. The driver's dispatch loop, parked in its receive, finds its cap
/// gone, and the driver exits with `ipc::recv_guard::EXIT_RECV_WEDGE` with no
/// request to answer.
fn revoked_service_ends_driver()
{
    let disk = RamDisk::formatted();
    let fs = OwnFatfs::start(&disk);
    fs.expect_serving("R1: before the revocation");
    fs.end_service();
    fs.expect_exit(
        ipc::recv_guard::EXIT_RECV_WEDGE,
        "R1: the driver after its receive cap was revoked",
    );
    fs.stop();
}

/// A session of `file`'s driver charged to a new sub-node of svctest's:
/// `(session cap, liveness cap, the sub-node's handle)`.
fn own_session(file: u64, what: &str) -> (u64, u64, u64)
{
    let node = sub_node(
        std::os::seraph::startup_info().memmgr_endpoint,
        u64::MAX,
        what,
    );
    let (session, liveness) = fs_session(
        file,
        charge_handle(node, what),
        std::os::seraph::current_ipc_buf(),
    )
    .unwrap_or_else(|e| panic!("{what}: FS_SESSION status {e:#x}"));
    (session, liveness, node)
}

/// `FS_UNMOUNT` without `UNMOUNT_FORCE` while one open is live is refused
/// `BUSY` with a count of 1, an open in a session whose client is gone not
/// counted, and the open keeps working; an `FS_UNMOUNT` that carries a
/// version word is refused by the driver's request gate. Once the open is
/// closed, `FS_UNMOUNT` succeeds and the driver exits with `fs_labels::EXIT_UNMOUNTED`.
fn unmount_busy_while_open_live()
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let disk = RamDisk::formatted();
    let fs = OwnFatfs::start(&disk);
    let live = create_with_content(fs.root, b"U1LIVE.TXT");
    let dead = create_with_content(fs.root, b"U1DEAD.TXT");
    let open = fs_open(live, ipc_buf).expect("U1: FS_OPEN of the live open");
    let (session, dead_liveness, dead_node) = own_session(dead, "U1: the dead session's node");
    let dead_open = fs_open_in(dead, session, ipc_buf).expect("U1: FS_OPEN of the dead open");
    // The dead open's client is gone once no copy of its session's liveness
    // cap is left outside the driver.
    let _ = syscall::cap_delete(dead_liveness);

    let send = fs.service_send();
    driver_gate(send, "svctest's own fatfs", "fs_block_faults")
        .refuses_extra_words(fs_labels::FS_UNMOUNT);
    let _ = syscall::cap_delete(send);
    assert_eq!(
        fs.unmount(0),
        (fs_errors::BUSY, 1),
        "U1: (label, live opens) of FS_UNMOUNT with one live open"
    );
    fs.expect_serving("U1: after BUSY");
    assert_eq!(
        fs_read_bytes(open, 0, CONTENT.len() as u64, ipc_buf).as_deref(),
        Ok(CONTENT),
        "U1: a read through the open after BUSY"
    );
    assert_eq!(
        fs_close(open, ipc_buf),
        fs_errors::SUCCESS,
        "U1: FS_CLOSE of the live open"
    );
    assert_eq!(
        fs.unmount(0).0,
        fs_errors::SUCCESS,
        "U1: FS_UNMOUNT with no live open"
    );
    fs.expect_exit(fs_labels::EXIT_UNMOUNTED, "U1: the driver after FS_UNMOUNT");
    for cap in [open, dead_open, session, live, dead]
    {
        let _ = syscall::cap_delete(cap);
    }
    release_refused(dead_node, "U1: the dead session's node");
    fs.stop();
}

/// `FS_UNMOUNT` with `UNMOUNT_FORCE` while an open is live and holds a
/// page succeeds: before its reply the driver revokes the liveness cap of
/// the open's session and the page cap, and it then exits with `fs_labels::EXIT_UNMOUNTED`.
fn unmount_forced_releases_opens()
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let disk = RamDisk::formatted();
    let fs = OwnFatfs::start(&disk);
    let file = create_with_content(fs.root, b"U2.TXT");
    let (session, liveness, node) = own_session(file, "U2: the session's node");
    let open = fs_open_in(file, session, ipc_buf).expect("U2: FS_OPEN");
    let (page, _) = fs_read_memory(open, 0, 1, ipc_buf).expect("U2: FS_READ_MEMORY");
    assert_ne!(page, 0, "U2: FS_READ_MEMORY returned no page");

    assert_eq!(
        fs.unmount(fs_labels::UNMOUNT_FORCE).0,
        fs_errors::SUCCESS,
        "U2: forced FS_UNMOUNT with a live open"
    );
    assert!(
        !cap_live(liveness),
        "U2: the session's liveness cap outlived the forced unmount"
    );
    assert!(
        !cap_live(page),
        "U2: the open's page cap outlived the forced unmount"
    );
    fs.expect_exit(
        fs_labels::EXIT_UNMOUNTED,
        "U2: the driver after a forced FS_UNMOUNT",
    );
    for cap in [page, liveness, open, session, file]
    {
        let _ = syscall::cap_delete(cap);
    }
    release_refused(node, "U2: the session's node");
    fs.stop();
}

/// The source's only LFN write is dropped, and the device would fail a read
/// of the source's sector: the 8.3 slot was never written, so the rename is
/// undone without reading the device back.
fn rename_undone_unread_when_lfn_write_dropped(fs: &OwnFatfs, disk: &SharedDisk)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let src_name: &[u8] = b"r5_source.txt";
    let (dir, lba) = fs.case_dir(disk, b"R5");
    let src = create_with_content(dir, src_name);
    fill_rest_of_sector(
        dir,
        lfn_slots(src_name)
            .checked_add(3)
            .expect("R5: source slot count"),
    );
    let before = lock(disk).sector(lba).to_vec();

    {
        let mut disk = lock(disk);
        disk.arm(lba, 0, Fault::DropWrite);
        disk.arm(lba, 0, Fault::FailRead);
    }
    let got = fs_rename(dir, src_name, b"R5DST.TXT", ipc_buf);
    assert_only_read_unfired(disk, "R5");
    assert_eq!(
        got,
        Err(fs_errors::IO_ERROR),
        "R5: a rename whose LFN write was dropped"
    );
    assert_eq!(
        lock(disk).sector(lba),
        &before[..],
        "R5: the undone rename left the source's slots changed on disk"
    );
    expect_present(dir, src_name, "R5: source by its long name");
    expect_missing(dir, b"R5DST.TXT", "R5: undone destination");
    assert_eq!(
        fs_read_bytes(src, 0, CONTENT.len() as u64, ipc_buf).as_deref(),
        Ok(CONTENT),
        "R5: a read through the source cap after the undone rename"
    );
    let _ = syscall::cap_delete(src);
    let _ = syscall::cap_delete(dir);
}

/// A removal's only LFN write is dropped, and the device would fail a read
/// of the entry's sector: the 8.3 slot was never written, so the entry is
/// kept, with its node, without reading the device back.
fn remove_kept_unread_when_lfn_write_dropped(fs: &OwnFatfs, disk: &SharedDisk)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let name: &[u8] = b"m4_source.txt";
    let (dir, lba) = fs.case_dir(disk, b"M4");
    let file = create_with_content(dir, name);
    let before = lock(disk).sector(lba).to_vec();

    {
        let mut disk = lock(disk);
        disk.arm(lba, 0, Fault::DropWrite);
        disk.arm(lba, 0, Fault::FailRead);
    }
    let got = fs_remove(dir, name, ipc_buf);
    assert_only_read_unfired(disk, "M4");
    assert_eq!(
        got,
        Err(fs_errors::IO_ERROR),
        "M4: a removal whose LFN write was dropped"
    );
    assert_eq!(
        lock(disk).sector(lba),
        &before[..],
        "M4: the kept entry's slots changed on disk"
    );
    expect_present(dir, name, "M4: kept entry by its long name");
    assert_eq!(
        fs_read_bytes(file, 0, CONTENT.len() as u64, ipc_buf).as_deref(),
        Ok(CONTENT),
        "M4: a read through the kept entry's cap"
    );
    let _ = syscall::cap_delete(file);
    let _ = syscall::cap_delete(dir);
}

/// The source's 8.3 write is dropped after its LFN slot was marked: the
/// rename is undone, the source's slots are as they were on disk, and its
/// node and long name survive.
fn rename_undone_when_sfn_write_dropped(fs: &OwnFatfs, disk: &SharedDisk)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let src_name: &[u8] = b"r1_source.txt";
    let (dir, lba) = fs.case_dir(disk, b"R1");
    let src = create_with_content(dir, src_name);
    fill_rest_of_sector(
        dir,
        lfn_slots(src_name)
            .checked_add(3)
            .expect("R1: source slot count"),
    );
    let before = lock(disk).sector(lba).to_vec();

    // The removal writes the LFN slot, then the 8.3 slot.
    lock(disk).arm(lba, 1, Fault::DropWrite);
    let got = fs_rename(dir, src_name, b"R1DST.TXT", ipc_buf);
    assert_fired(disk, "R1");
    assert_eq!(
        got,
        Err(fs_errors::IO_ERROR),
        "R1: a rename whose 8.3 write was dropped"
    );
    assert_eq!(
        lock(disk).sector(lba),
        &before[..],
        "R1: the undone rename left the source's slots changed on disk"
    );
    expect_present(dir, src_name, "R1: source");
    expect_missing(dir, b"R1DST.TXT", "R1: undone destination");
    assert_eq!(
        fs_read_bytes(src, 0, CONTENT.len() as u64, ipc_buf).as_deref(),
        Ok(CONTENT),
        "R1: a read through the source cap after the undone rename"
    );
    let _ = syscall::cap_delete(src);
    let _ = syscall::cap_delete(dir);
}

/// The second of the source's two LFN writes is dropped, after the first
/// landed: the rename is undone and the partly cleared run restored.
fn rename_undone_when_lfn_write_dropped(fs: &OwnFatfs, disk: &SharedDisk)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let src_name: &[u8] = b"r2_long_source.txt";
    assert_eq!(lfn_slots(src_name), 2);
    let (dir, lba) = fs.case_dir(disk, b"R2");
    let src = create_with_content(dir, src_name);
    fill_rest_of_sector(
        dir,
        lfn_slots(src_name)
            .checked_add(3)
            .expect("R2: source slot count"),
    );
    let before = lock(disk).sector(lba).to_vec();

    lock(disk).arm(lba, 1, Fault::DropWrite);
    let got = fs_rename(dir, src_name, b"R2DST.TXT", ipc_buf);
    assert_fired(disk, "R2");
    assert_eq!(
        got,
        Err(fs_errors::IO_ERROR),
        "R2: a rename whose second LFN write was dropped"
    );
    assert_eq!(
        lock(disk).sector(lba),
        &before[..],
        "R2: the undone rename left the source's LFN run changed on disk"
    );
    expect_present(dir, src_name, "R2: source by its long name");
    expect_missing(dir, b"R2DST.TXT", "R2: undone destination");
    let _ = syscall::cap_delete(src);
    let _ = syscall::cap_delete(dir);
}

/// The source's 8.3 write lands and is reported failed: the rename took
/// effect, so it succeeds and the source's node is dropped.
fn rename_done_when_failed_sfn_write_landed(fs: &OwnFatfs, disk: &SharedDisk)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let (dir, lba) = fs.case_dir(disk, b"R3");
    let src = create_with_content(dir, b"R3SRC.TXT");
    fill_rest_of_sector(dir, 2 + 1);

    lock(disk).arm(lba, 0, Fault::FailAfterWrite);
    let got = fs_rename(dir, b"R3SRC.TXT", b"R3DST.TXT", ipc_buf);
    assert_fired(disk, "R3");
    assert_eq!(
        got,
        Ok(()),
        "R3: a rename whose failed 8.3 write reached the disk"
    );
    expect_missing(dir, b"R3SRC.TXT", "R3: renamed source");
    expect_dropped(src, "R3: the renamed source's cap");
    let (dst, _, _) =
        ns_lookup(dir, b"R3DST.TXT", 0xFFFF, ipc_buf).expect("R3: destination lookup");
    assert_eq!(
        fs_read_bytes(dst, 0, CONTENT.len() as u64, ipc_buf).as_deref(),
        Ok(CONTENT),
        "R3: the destination's content"
    );
    let _ = syscall::cap_delete(dst);
    let _ = syscall::cap_delete(src);
    let _ = syscall::cap_delete(dir);
}

/// The source's 8.3 write is dropped and the device cannot be read back:
/// the rename replies `IO_ERROR` undone nothing, and drops the source's node.
fn rename_unsettled_when_device_unreadable(fs: &OwnFatfs, disk: &SharedDisk)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let (dir, lba) = fs.case_dir(disk, b"R4");
    let src = create_with_content(dir, b"R4SRC.TXT");
    fill_rest_of_sector(dir, 2 + 1);

    {
        let mut disk = lock(disk);
        disk.arm(lba, 0, Fault::DropWrite);
        disk.arm(lba, 0, Fault::FailRead);
    }
    let got = fs_rename(dir, b"R4SRC.TXT", b"R4DST.TXT", ipc_buf);
    assert_fired(disk, "R4");
    assert_eq!(
        got,
        Err(fs_errors::IO_ERROR),
        "R4: a rename whose outcome the device could not show"
    );
    expect_dropped(src, "R4: the unsettled source's cap");
    expect_present(dir, b"R4SRC.TXT", "R4: source, not undone");
    expect_present(dir, b"R4DST.TXT", "R4: destination, not undone");
    let _ = syscall::cap_delete(src);
    let _ = syscall::cap_delete(dir);
}

/// The 8.3 write of a removal is dropped after the LFN slot was marked: the
/// entry stays, with its long name and its node.
fn remove_kept_when_sfn_write_dropped(fs: &OwnFatfs, disk: &SharedDisk)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let name: &[u8] = b"m1_source.txt";
    let (dir, lba) = fs.case_dir(disk, b"M1");
    let file = create_with_content(dir, name);
    let before = lock(disk).sector(lba).to_vec();

    lock(disk).arm(lba, 1, Fault::DropWrite);
    let got = fs_remove(dir, name, ipc_buf);
    assert_fired(disk, "M1");
    assert_eq!(
        got,
        Err(fs_errors::IO_ERROR),
        "M1: a removal whose 8.3 write was dropped"
    );
    assert_eq!(
        lock(disk).sector(lba),
        &before[..],
        "M1: the kept entry's slots changed on disk"
    );
    expect_present(dir, name, "M1: kept entry by its long name");
    assert_eq!(
        fs_read_bytes(file, 0, CONTENT.len() as u64, ipc_buf).as_deref(),
        Ok(CONTENT),
        "M1: a read through the kept entry's cap"
    );
    let _ = syscall::cap_delete(file);
    let _ = syscall::cap_delete(dir);
}

/// The 8.3 write of a removal lands and is reported failed: the removal
/// took effect, so it frees the chain, drops the node, and succeeds.
fn remove_done_when_failed_sfn_write_landed(fs: &OwnFatfs, disk: &SharedDisk)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let (dir, lba) = fs.case_dir(disk, b"M2");
    let file = create_with_content(dir, b"M2SRC.TXT");
    let cluster = first_entry_cluster(disk, lba);
    assert_ne!(lock(disk).fat_entry(cluster), 0, "M2: the file's chain");

    lock(disk).arm(lba, 0, Fault::FailAfterWrite);
    let got = fs_remove(dir, b"M2SRC.TXT", ipc_buf);
    assert_fired(disk, "M2");
    assert_eq!(
        got,
        Ok(()),
        "M2: a removal whose failed 8.3 write reached the disk"
    );
    expect_missing(dir, b"M2SRC.TXT", "M2: removed entry");
    expect_dropped(file, "M2: the removed entry's cap");
    assert_eq!(
        lock(disk).fat_entry(cluster),
        0,
        "M2: the removed entry's chain was not freed"
    );
    let _ = syscall::cap_delete(file);
    let _ = syscall::cap_delete(dir);
}

/// The 8.3 write of a removal is dropped and the device cannot be read back:
/// the removal replies `IO_ERROR` and drops the node of the entry it may
/// have removed.
fn remove_unsettled_when_device_unreadable(fs: &OwnFatfs, disk: &SharedDisk)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let (dir, lba) = fs.case_dir(disk, b"M3");
    let file = create_with_content(dir, b"M3SRC.TXT");

    {
        let mut disk = lock(disk);
        disk.arm(lba, 0, Fault::DropWrite);
        disk.arm(lba, 0, Fault::FailRead);
    }
    let got = fs_remove(dir, b"M3SRC.TXT", ipc_buf);
    assert_fired(disk, "M3");
    assert_eq!(
        got,
        Err(fs_errors::IO_ERROR),
        "M3: a removal whose outcome the device could not show"
    );
    expect_dropped(file, "M3: the unsettled entry's cap");
    expect_present(dir, b"M3SRC.TXT", "M3: entry the device still holds");
    let _ = syscall::cap_delete(file);
    let _ = syscall::cap_delete(dir);
}

/// An in-place `FS_WRITE` whose data write is dropped fails, and a read
/// afterwards returns the bytes from before it, not the cached new ones.
fn write_dropped_leaves_cache_unchanged(fs: &OwnFatfs, disk: &SharedDisk)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let (dir, lba) = fs.case_dir(disk, b"W1");
    let file = create_with_content(dir, b"W1.BIN");
    let data_lba = RamDisk::cluster_lba(first_entry_cluster(disk, lba));
    let new: Vec<u8> = CONTENT.iter().map(u8::to_ascii_uppercase).collect();

    lock(disk).arm(data_lba, 0, Fault::DropWrite);
    let got = fs_write_inline(file, 0, &new, ipc_buf);
    assert_fired(disk, "W1");
    assert_eq!(
        got,
        Err(fs_errors::IO_ERROR),
        "W1: a write the device dropped"
    );
    assert_eq!(
        fs_read_bytes(file, 0, CONTENT.len() as u64, ipc_buf).as_deref(),
        Ok(CONTENT),
        "W1: a read after a dropped write must return the bytes before it"
    );
    let _ = syscall::cap_delete(file);
    let _ = syscall::cap_delete(dir);
}

/// A full directory grows into a freed cluster that still holds two 8.3
/// entries, and the write zeroing it is dropped: the insert fails with the
/// directory's chain unchanged and the cluster still free, so neither stale
/// entry surfaces. A second insert grows the directory into the same
/// cluster, zeroed, and the stale entries stay gone.
fn dir_growth_links_only_zeroed_cluster(fs: &OwnFatfs, disk: &SharedDisk)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let (dir, lba) = fs.case_dir(disk, b"G1");
    let dir_cluster = slot_cluster(disk, lba, 0);
    // "." and "..", then one entry taking every other slot: no slot is
    // free and no end-of-directory marker is left.
    fill_rest_of_sector(dir, 2);

    // A removed file's cluster, holding what reads as two directory
    // entries, is the next one the allocator takes.
    let mut stale = [0u8; 64];
    stale[..11].copy_from_slice(b"GHOST   TXT");
    stale[11] = 0x20;
    stale[32..43].copy_from_slice(b"GHOST2  TXT");
    stale[43] = 0x20;
    let (holder, _) =
        fs_create(fs.root, b"G1STALE.BIN", ipc_buf).expect("G1: stale holder FS_CREATE");
    fs_write_inline(holder, 0, &stale, ipc_buf).expect("G1: stale holder FS_WRITE");
    let (root_lba, root_off) = lock(disk)
        .find_root_sfn(b"G1STALE BIN")
        .expect("G1: stale holder entry not on disk");
    let stale_cluster = slot_cluster(disk, root_lba, root_off / 32);
    fs_remove(fs.root, b"G1STALE.BIN", ipc_buf).expect("G1: stale holder FS_REMOVE");
    let _ = syscall::cap_delete(holder);
    let stale_lba = RamDisk::cluster_lba(stale_cluster);
    assert_eq!(
        lock(disk).sector(stale_lba).get(..64),
        Some(&stale[..]),
        "G1: the freed cluster holds the stale entries"
    );

    lock(disk).arm(stale_lba, 0, Fault::DropWrite);
    let got = fs_create(dir, b"G1NEW.TXT", ipc_buf).map(|(cap, _)| {
        let _ = syscall::cap_delete(cap);
    });
    assert_fired(disk, "G1");
    assert_eq!(
        got,
        Err(fs_errors::IO_ERROR),
        "G1: an insert whose growth zeroing was dropped"
    );
    assert_eq!(
        lock(disk).fat_entry(dir_cluster),
        FAT16_EOC,
        "G1: the failed growth linked a cluster to the directory"
    );
    assert_eq!(
        lock(disk).fat_entry(stale_cluster),
        0,
        "G1: the failed growth left the unzeroed cluster allocated"
    );
    expect_missing(dir, b"GHOST.TXT", "G1: stale entry after the failed growth");

    let (new, _) = fs_create(dir, b"G1NEW.TXT", ipc_buf).expect("G1: FS_CREATE after the fault");
    let _ = syscall::cap_delete(new);
    assert_eq!(
        lock(disk).fat_entry(dir_cluster),
        stale_cluster,
        "G1: the directory grew into another cluster"
    );
    assert_eq!(
        lock(disk).fat_entry(stale_cluster),
        FAT16_EOC,
        "G1: the directory's new cluster ends its chain"
    );
    expect_present(dir, b"G1NEW.TXT", "G1: entry in the grown cluster");
    expect_missing(dir, b"GHOST.TXT", "G1: first stale entry after the growth");
    expect_missing(
        dir,
        b"GHOST2.TXT",
        "G1: second stale entry after the growth",
    );
    let _ = syscall::cap_delete(dir);
}

/// A file takes a removed file's clusters, which still hold its bytes, and
/// is written past its end: `FS_READ` returns zeros for every byte between
/// the old end and the write, in the old last cluster and in the clusters
/// the write took for the gap.
fn sparse_write_reads_zeros_in_its_gap(fs: &OwnFatfs, disk: &SharedDisk)
{
    const STALE: u8 = 0xA5;
    const TAIL: &[u8] = b"tail";
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let (dir, lba) = fs.case_dir(disk, b"S1");

    // A removed file's three clusters, full of STALE, are the next ones
    // the allocator takes.
    let (holder, _) =
        fs_create(fs.root, b"S1STALE.BIN", ipc_buf).expect("S1: stale holder FS_CREATE");
    let stale = vec![STALE; 3 * ramdisk::SECTOR];
    let mut at = 0u64;
    for part in stale.chunks(CHUNK)
    {
        fs_write_inline(holder, at, part, ipc_buf).expect("S1: stale holder FS_WRITE");
        at = at
            .checked_add(part.len() as u64)
            .expect("S1: stale holder offset");
    }
    let (root_lba, root_off) = lock(disk)
        .find_root_sfn(b"S1STALE BIN")
        .expect("S1: stale holder entry not on disk");
    let stale_cluster = slot_cluster(disk, root_lba, root_off / 32);
    fs_remove(fs.root, b"S1STALE.BIN", ipc_buf).expect("S1: stale holder FS_REMOVE");
    let _ = syscall::cap_delete(holder);

    // CONTENT at 0, then TAIL two sectors on: the gap runs from CONTENT's
    // end through the first cluster's tail and the whole second cluster.
    let file = create_with_content(dir, b"S1.BIN");
    assert_eq!(
        first_entry_cluster(disk, lba),
        stale_cluster,
        "S1: the file did not take the removed file's first cluster"
    );
    let mut want = CONTENT.to_vec();
    want.resize(2 * ramdisk::SECTOR + 7, 0);
    let tail_at = want.len();
    want.extend_from_slice(TAIL);
    fs_write_inline(file, tail_at as u64, TAIL, ipc_buf).expect("S1: sparse FS_WRITE");

    let mut got = Vec::new();
    while got.len() < want.len()
    {
        let part = fs_read_bytes(file, got.len() as u64, CHUNK as u64, ipc_buf)
            .expect("S1: FS_READ after the sparse write");
        assert!(!part.is_empty(), "S1: FS_READ ended before the file's size");
        got.extend_from_slice(&part);
    }
    let first_wrong = got.iter().zip(&want).enumerate().find(|(_, (g, w))| g != w);
    assert_eq!(
        first_wrong, None,
        "S1: (byte, (read, written)) of the sparse-written file"
    );
    assert_eq!(got.len(), want.len(), "S1: the file's size");
    let _ = syscall::cap_delete(file);
    let _ = syscall::cap_delete(dir);
}

/// The cluster `FS_MKDIR` takes is a removed file's, and the write of its
/// `.` and `..` entries is dropped: the request fails with the cluster still
/// free, and a retry takes it.
fn mkdir_dropped_dot_write_claims_no_cluster(fs: &OwnFatfs, disk: &SharedDisk)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let stale_cluster = freed_cluster(fs, disk, b"K1STALE.BIN", b"K1STALE BIN", "K1");
    let stale_lba = RamDisk::cluster_lba(stale_cluster);

    lock(disk).arm(stale_lba, 0, Fault::DropWrite);
    let got = fs_mkdir(fs.root, b"K1", ipc_buf).map(|(cap, _)| {
        let _ = syscall::cap_delete(cap);
    });
    assert_fired(disk, "K1");
    assert_eq!(
        got,
        Err(fs_errors::IO_ERROR),
        "K1: a mkdir whose dot-entries write was dropped"
    );
    assert_eq!(
        lock(disk).fat_entry(stale_cluster),
        0,
        "K1: the failed mkdir left its cluster allocated"
    );
    expect_missing(fs.root, b"K1", "K1: directory after the failed mkdir");

    let (dir, lba) = fs.case_dir(disk, b"K1");
    assert_eq!(
        lba, stale_lba,
        "K1: the retried mkdir did not take the freed cluster"
    );
    assert_eq!(
        lock(disk).fat_entry(stale_cluster),
        FAT16_EOC,
        "K1: the new directory's cluster ends its chain"
    );
    let _ = syscall::cap_delete(dir);
}

/// `FS_MKDIR` of `K2SUB` in a case directory whose single sector holds `.`
/// and `..` and then the end-of-directory marker: the insert writes the new
/// marker after the entry's slot, then the entry over the old marker, its
/// last write, which the device takes and reports failed. The insert reads
/// the slot back and finds the entry whole, so the request succeeds and the
/// new directory keeps its cluster.
fn mkdir_done_when_failed_entry_write_landed(fs: &OwnFatfs, disk: &SharedDisk)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let (dir, lba) = fs.case_dir(disk, b"K2");

    lock(disk).arm(lba, 1, Fault::FailAfterWrite);
    let got = fs_mkdir(dir, b"K2SUB", ipc_buf);
    assert_fired(disk, "K2");
    let (sub, _) = got.expect("K2: a mkdir whose failed entry write reached the disk");
    let cluster = slot_cluster(disk, lba, 2);
    assert_eq!(
        lock(disk).fat_entry(cluster),
        FAT16_EOC,
        "K2: the new directory's cluster ends its chain"
    );
    expect_present(dir, b"K2SUB", "K2: the new directory");
    let _ = syscall::cap_delete(sub);
    let _ = syscall::cap_delete(dir);
}

/// As K2, with the entry's write dropped and the device then refusing the
/// read back: the request fails with the entry in doubt, so the cluster it
/// took stays claimed rather than freed under an entry the device may hold.
fn mkdir_unsettled_keeps_its_cluster(fs: &OwnFatfs, disk: &SharedDisk)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let (dir, lba) = fs.case_dir(disk, b"K3");
    let cluster = freed_cluster(fs, disk, b"K3STALE.BIN", b"K3STALE BIN", "K3");

    {
        let mut disk = lock(disk);
        disk.arm(lba, 1, Fault::DropWrite);
        disk.arm(lba, 0, Fault::FailRead);
    }
    let got = fs_mkdir(dir, b"K3SUB", ipc_buf).map(|(cap, _)| {
        let _ = syscall::cap_delete(cap);
    });
    assert_fired(disk, "K3");
    assert_eq!(
        got,
        Err(fs_errors::IO_ERROR),
        "K3: a mkdir whose entry write was dropped and could not be read back"
    );
    assert_eq!(
        lock(disk).fat_entry(cluster),
        FAT16_EOC,
        "K3: the unsettled mkdir freed its cluster"
    );
    expect_missing(dir, b"K3SUB", "K3: directory after the unsettled mkdir");
    let _ = syscall::cap_delete(dir);
}

/// As K2, with the entry's write dropped and the device read back: the slot
/// still holds the old marker, so the request fails and frees its cluster.
fn mkdir_dropped_entry_write_frees_its_cluster(fs: &OwnFatfs, disk: &SharedDisk)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let (dir, lba) = fs.case_dir(disk, b"K4");
    let cluster = freed_cluster(fs, disk, b"K4STALE.BIN", b"K4STALE BIN", "K4");

    lock(disk).arm(lba, 1, Fault::DropWrite);
    let got = fs_mkdir(dir, b"K4SUB", ipc_buf).map(|(cap, _)| {
        let _ = syscall::cap_delete(cap);
    });
    assert_fired(disk, "K4");
    assert_eq!(
        got,
        Err(fs_errors::IO_ERROR),
        "K4: a mkdir whose entry write was dropped"
    );
    assert_eq!(
        lock(disk).fat_entry(cluster),
        0,
        "K4: the failed mkdir left its cluster allocated"
    );
    expect_missing(dir, b"K4SUB", "K4: directory after the failed mkdir");
    let _ = syscall::cap_delete(dir);
}

// ── Case helpers ───────────────────────────────────────────────────────────

/// Create `name` (8.3 entry `sfn`) in the root, write [`CONTENT`] to it and
/// remove it; returns the cluster it held, which the next allocation takes.
fn freed_cluster(fs: &OwnFatfs, disk: &SharedDisk, name: &[u8], sfn: &[u8; 11], case: &str) -> u16
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let (holder, _) = fs_create(fs.root, name, ipc_buf)
        .unwrap_or_else(|code| panic!("{case}: stale holder FS_CREATE: {code}"));
    fs_write_inline(holder, 0, CONTENT, ipc_buf)
        .unwrap_or_else(|code| panic!("{case}: stale holder FS_WRITE: {code}"));
    let (root_lba, root_off) = lock(disk)
        .find_root_sfn(sfn)
        .unwrap_or_else(|| panic!("{case}: stale holder entry not on disk"));
    let cluster = slot_cluster(disk, root_lba, root_off / 32);
    fs_remove(fs.root, name, ipc_buf)
        .unwrap_or_else(|code| panic!("{case}: stale holder FS_REMOVE: {code}"));
    let _ = syscall::cap_delete(holder);
    cluster
}

/// Whether `cap` still names a capability in this `CSpace`: one its
/// deriver revoked does not.
fn cap_live(cap: u64) -> bool
{
    syscall::cap_info(cap, syscall::CAP_INFO_TAG_RIGHTS).is_ok()
}

/// LFN slots fatfs writes for `name`, which is not a strict 8.3 name.
fn lfn_slots(name: &[u8]) -> usize
{
    name.len().div_ceil(LFN_CHARS)
}

/// Create `name` in `dir` and write [`CONTENT`] to it; returns its cap.
fn create_with_content(dir: u64, name: &[u8]) -> u64
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let (cap, _) = fs_create(dir, name, ipc_buf).expect("fs_block_faults: FS_CREATE failed");
    fs_write_inline(cap, 0, CONTENT, ipc_buf).expect("fs_block_faults: FS_WRITE failed");
    cap
}

/// Fill a fresh directory's first sector, whose first `used` slots hold
/// entries, with one entry whose LFN run takes every remaining slot, so a
/// rename's destination lands in another sector and the faults armed on
/// this one count only the source's writes.
fn fill_rest_of_sector(dir: u64, used: usize)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let lfn = SLOTS_PER_SECTOR
        .checked_sub(used)
        .and_then(|free| free.checked_sub(1))
        .expect("fs_block_faults: used slots exceed the sector");
    let filler = vec![
        b'f';
        lfn.checked_mul(LFN_CHARS)
            .expect("fs_block_faults: filler name length")
    ];
    let (cap, _) = fs_create(dir, &filler, ipc_buf).expect("fs_block_faults: filler FS_CREATE");
    let _ = syscall::cap_delete(cap);
}

/// First cluster of the entry in slot 2 (after `.` and `..`) of the
/// directory sector `lba`.
fn first_entry_cluster(disk: &SharedDisk, lba: usize) -> u16
{
    slot_cluster(disk, lba, 2)
}

/// First cluster of the 8.3 entry in slot `slot` of the directory sector
/// `lba`.
fn slot_cluster(disk: &SharedDisk, lba: usize, slot: usize) -> u16
{
    let raw: [u8; 32] = *lock(disk)
        .sector(lba)
        .as_chunks::<32>()
        .0
        .get(slot)
        .expect("fs_block_faults: directory sector has no such slot");
    u16::from_le_bytes([raw[26], raw[27]])
}

/// Every fault the case armed fired: the operation reached the write it
/// meant to fault.
fn assert_fired(disk: &SharedDisk, case: &str)
{
    assert_eq!(
        lock(disk).unfired(),
        Vec::<Fault>::new(),
        "{case}: an armed block fault never fired"
    );
}

/// The case's write fault fired and its read fault did not: the driver
/// settled the failure without reading the device back. Disarms the read.
fn assert_only_read_unfired(disk: &SharedDisk, case: &str)
{
    let mut disk = lock(disk);
    assert_eq!(
        disk.unfired(),
        vec![Fault::FailRead],
        "{case}: the write fault must fire and the read fault must not"
    );
    disk.disarm();
}

fn expect_present(dir: u64, name: &[u8], what: &str)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let (cap, _, _) =
        ns_lookup(dir, name, 0xFFFF, ipc_buf).unwrap_or_else(|e| panic!("{what}: lookup {e}"));
    let _ = syscall::cap_delete(cap);
}

fn expect_missing(dir: u64, name: &[u8], what: &str)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let got = ns_lookup(dir, name, 0xFFFF, ipc_buf).map(|(cap, _, _)| {
        let _ = syscall::cap_delete(cap);
    });
    assert_eq!(
        got,
        Err(NsError::NotFound.as_label()),
        "{what}: lookup must find nothing"
    );
}

/// A cap whose node fatfs dropped names nothing: `FS_READ` replies
/// `INVALID_BADGE`.
fn expect_dropped(cap: u64, what: &str)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    assert_eq!(
        fs_read_bytes(cap, 0, 1, ipc_buf),
        Err(fs_errors::INVALID_BADGE),
        "{what}"
    );
}

// ── The svctest-owned fatfs ────────────────────────────────────────────────

/// A fatfs svctest spawned from `/system/services/fs/fatfs`, as vfsd spawns one
/// (services/fs/docs/fs-driver-protocol.md § Bootstrap caps), mounted on a
/// [`RamDisk`] its own thread serves.
struct OwnFatfs
{
    /// procmgr process handle.
    process: u64,
    /// The receive half of the driver's service endpoint, from which the
    /// driver's own receive cap derives.
    receive: u64,
    /// The clients' half of the driver's service endpoint; the driver's cap to
    /// mint on and every node cap derive from it.
    service: u64,
    /// Full-rights cap on the volume's root directory.
    root: u64,
    /// Event queue bound to the driver's main thread: its exit reason.
    deaths: u64,
    /// memmgr node handle to the driver's budget node (`CREATE_NODE_HANDLE`):
    /// its max and usage.
    node: u64,
    block_ep: u64,
    block_stop: u64,
    block_gone: u64,
    /// The block server, until the device is stopped or removed.
    server: Option<std::thread::JoinHandle<()>>,
}

impl OwnFatfs
{
    fn start(disk: &SharedDisk) -> Self
    {
        let (fs, mount) = Self::start_mount(disk);
        assert_eq!(
            mount,
            fs_errors::SUCCESS,
            "fs_block_faults: FS_MOUNT of the RAM volume"
        );
        fs
    }

    /// Spawn the driver on `disk` and send it `FS_MOUNT`: the driver, and
    /// the mount's reply label.
    fn start_mount(disk: &SharedDisk) -> (Self, u64)
    {
        let ipc_buf = std::os::seraph::current_ipc_buf();
        let block_ep = new_endpoint();
        // GRANT: registering a region lends the device a Memory cap, as
        // virtio-blk's partition caps allow.
        let block_client =
            syscall::cap_derive_badge(block_ep, syscall::RIGHTS_EP_SEND_GRANT, BLOCK_CLIENT_BADGE)
                .expect("fs_block_faults: block SEND derive failed");
        let block_stop =
            syscall::cap_derive_badge(block_ep, syscall::RIGHTS_EP_SEND, ramdisk::STOP_BADGE)
                .expect("fs_block_faults: block stop SEND derive failed");
        let block_gone =
            syscall::cap_derive_badge(block_ep, syscall::RIGHTS_EP_SEND, ramdisk::GONE_BADGE)
                .expect("fs_block_faults: block gone SEND derive failed");
        let server_disk = Arc::clone(disk);
        let server = std::thread::Builder::new()
            .name("fs_faults_blk".into())
            .spawn(move || ramdisk::serve(block_ep, &server_disk))
            .expect("fs_block_faults: block server thread spawn failed");

        let derive = |cap, rights| {
            syscall::cap_derive(cap, rights)
                .expect("fs_block_faults: service endpoint derive failed")
        };
        let clients_rights = syscall::RIGHTS_EP_SEND_GRANT | syscall::RIGHTS_EP_IDENTIFY;
        let original = new_endpoint();
        let receive = derive(original, syscall::RIGHTS_EP_RECEIVE);
        let service = derive(original, clients_rights);
        let _ = syscall::cap_delete(original);
        let child_receive = derive(receive, syscall::RIGHTS_EP_RECEIVE);
        let child_mint = derive(service, clients_rights);
        let creator_ep = new_endpoint();
        let creator = syscall::cap_derive_badge(creator_ep, syscall::RIGHTS_EP_SEND, CREATOR_BADGE)
            .expect("fs_block_faults: creator SEND derive failed");
        let deaths = new_death_queue();
        let (process, node) = spawn_fatfs(creator, deaths);
        // The wait for fatfs's request reads the death queue bound on its main
        // thread at every expiry, so a fatfs that dies before its request
        // fails the phase with its exit reason instead of holding the boot to
        // its deadline.
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        unsafe {
            ipc::bootstrap::serve_round_watched(
                creator_ep,
                CREATOR_BADGE,
                ipc_buf,
                true,
                &[block_client, child_receive, child_mint],
                &[],
                ipc::bootstrap::WATCH_POLL_MS,
                || {
                    syscall::event_try_recv_death(deaths)
                        .ok()
                        .map(|death| death.exit_reason)
                },
            )
        }
        .unwrap_or_else(|failure| {
            panic!("fs_block_faults: fatfs bootstrap round failed: {failure:?}")
        });
        let _ = syscall::cap_delete(creator_ep);

        let send = syscall::cap_derive(service, syscall::RIGHTS_EP_SEND)
            .expect("fs_block_faults: service SEND derive failed");
        let mount = IpcMessage::new(fs_labels::FS_MOUNT);
        // SAFETY: as above.
        let reply = unsafe { ipc::ipc_call(send, &mount, ipc_buf) }
            .expect("fs_block_faults: FS_MOUNT ipc_call failed");
        let _ = syscall::cap_delete(send);
        let root_badge = namespace_protocol::pack(NodeId::ROOT, NamespaceRights::ALL);
        let root = syscall::cap_derive_badge(service, syscall::RIGHTS_EP_SEND, root_badge)
            .expect("fs_block_faults: root cap derive failed");
        (
            Self {
                process,
                receive,
                service,
                root,
                deaths,
                node,
                block_ep,
                block_stop,
                block_gone,
                server: Some(server),
            },
            reply.label,
        )
    }

    /// An un-badged SEND on the driver's service endpoint, the caller's to
    /// delete.
    fn service_send(&self) -> u64
    {
        syscall::cap_derive(self.service, syscall::RIGHTS_EP_SEND)
            .expect("fs_block_faults: service SEND derive failed")
    }

    /// Send `FS_UNMOUNT` with the label flags `flags`; returns the reply's
    /// label and `data[0]`.
    fn unmount(&self, flags: u64) -> (u64, u64)
    {
        let ipc_buf = std::os::seraph::current_ipc_buf();
        let send = self.service_send();
        let msg = IpcMessage::new(fs_labels::FS_UNMOUNT | flags);
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        let reply = unsafe { ipc::ipc_call(send, &msg, ipc_buf) }
            .expect("fs_block_faults: FS_UNMOUNT ipc_call failed");
        let _ = syscall::cap_delete(send);
        (reply.label, reply.word(0))
    }

    /// Take the device away: the block server revokes every capability
    /// derived from its endpoint, the driver's among them, and stops.
    fn remove_device(&mut self)
    {
        let ipc_buf = std::os::seraph::current_ipc_buf();
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        unsafe { ipc::ipc_call(self.block_gone, &IpcMessage::new(0), ipc_buf) }
            .expect("fs_block_faults: removing the block device failed");
        self.server
            .take()
            .expect("fs_block_faults: the block device was already stopped")
            .join()
            .expect("fs_block_faults: block server thread panicked");
    }

    /// End the driver's service of its endpoint: revoke the receive cap it
    /// holds, the caps to call it on still live.
    fn end_service(&self)
    {
        syscall::cap_revoke_all(self.receive)
            .expect("fs_block_faults: revoking the driver's receive cap failed");
    }

    /// The driver's main thread has not exited.
    fn expect_serving(&self, what: &str)
    {
        assert_eq!(
            syscall::event_try_recv_death(self.deaths),
            Err(syscall_abi::SyscallError::WouldBlock as i64),
            "{what}: the driver exited"
        );
    }

    /// The driver's main thread exits, within [`EXIT_WAIT_MS`], with the
    /// voluntary exit `code`.
    fn expect_exit(&self, code: u32, what: &str)
    {
        let death = syscall::event_recv_entry(self.deaths, EXIT_WAIT_MS)
            .map(|entry| syscall::DeathEvent::from_entry(entry).exit_reason);
        assert_eq!(
            death,
            Ok(syscall_abi::encode_exit_code(code)),
            "{what}: exit reason"
        );
    }

    /// `FS_MKDIR` `name` in the root; returns the directory's cap and the
    /// sector of its single cluster.
    fn case_dir(&self, disk: &SharedDisk, name: &[u8]) -> (u64, usize)
    {
        let ipc_buf = std::os::seraph::current_ipc_buf();
        let (cap, _) =
            fs_mkdir(self.root, name, ipc_buf).expect("fs_block_faults: FS_MKDIR failed");
        let mut sfn = [b' '; 11];
        sfn.get_mut(..name.len())
            .expect("fs_block_faults: case name longer than an 8.3 name")
            .copy_from_slice(name);
        let disk = lock(disk);
        let (lba, off) = disk
            .find_root_sfn(&sfn)
            .expect("fs_block_faults: case directory entry not on disk");
        let entry: [u8; 32] = *disk
            .sector(lba)
            .get(off..)
            .and_then(<[u8]>::first_chunk)
            .expect("fs_block_faults: case directory entry past its sector");
        drop(disk);
        let cluster = u16::from_le_bytes([entry[26], entry[27]]);
        (cap, RamDisk::cluster_lba(cluster))
    }

    /// Destroy the driver, whether or not it has exited, then stop and join
    /// the block server unless the device was removed, and take the service
    /// endpoint away as vfsd's teardown does, both halves: every session cap the
    /// driver derived from it, the ones std keeps for the process's life among
    /// them, then names no live endpoint, so std's next
    /// session lookup ends those sessions and releases their sub-nodes.
    fn stop(self)
    {
        let ipc_buf = std::os::seraph::current_ipc_buf();
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        let destroyed = unsafe {
            ipc::ipc_call(
                self.process,
                &IpcMessage::new(procmgr_labels::DESTROY_PROCESS),
                ipc_buf,
            )
        };
        assert!(
            matches!(destroyed, Ok(ref r) if r.label == procmgr_errors::SUCCESS),
            "fs_block_faults: DESTROY_PROCESS of the driver failed"
        );
        if let Some(server) = self.server
        {
            // SAFETY: as above.
            unsafe { ipc::ipc_call(self.block_stop, &IpcMessage::new(0), ipc_buf) }
                .expect("fs_block_faults: stopping the block server failed");
            server
                .join()
                .expect("fs_block_faults: block server thread panicked");
        }
        let _ = syscall::cap_revoke_all(self.service);
        for cap in [
            self.process,
            self.root,
            self.receive,
            self.service,
            self.deaths,
            self.node,
            self.block_stop,
            self.block_gone,
            self.block_ep,
        ]
        {
            let _ = syscall::cap_delete(cap);
        }
    }
}

fn new_endpoint() -> u64
{
    std::os::seraph::create_endpoint().expect("fs_block_faults: endpoint creation failed")
}

/// An event queue with room for the one death its one binding posts.
fn new_death_queue() -> u64
{
    let bytes = syscall_abi::event_queue_retype_bytes(1, 1);
    std::os::seraph::object_slab_retype(bytes, |slab| {
        syscall::event_queue_create_observed(slab, 1, 1).ok()
    })
    .expect("fs_block_faults: death queue creation failed")
}

/// Create and start a fatfs process with `creator` as its creator endpoint
/// (`CREATE_FROM_FILE` with `CREATE_NODE_HANDLE`,
/// services/procmgr/docs/ipc-interface.md), its main thread bound to `deaths`
/// before it starts; returns its process handle and the node handle to its
/// budget node.
fn spawn_fatfs(creator: u64, deaths: u64) -> (u64, u64)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let (file, size) = std::os::seraph::namespace_lookup_file(
        std::os::seraph::root_dir_cap(),
        "/system/services/fs/fatfs",
    )
    .expect("fs_block_faults: lookup of /system/services/fs/fatfs failed");
    let procmgr = std::os::seraph::startup_info().procmgr_endpoint;
    let reply = super::procmgr::create_call(
        procmgr,
        procmgr_labels::CREATE_FROM_FILE | procmgr_labels::CREATE_NODE_HANDLE,
        &[size],
        "/system/services/fs/fatfs",
        &[file, creator],
    )
    .expect("fs_block_faults: CREATE_FROM_FILE ipc_call failed");
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "fs_block_faults: CREATE_FROM_FILE of fatfs"
    );
    let (process, thread, node) = match reply.caps()
    {
        &[process, thread, node] => (process, thread, node),
        other => panic!(
            "fs_block_faults: CREATE_FROM_FILE replied {} caps",
            other.len()
        ),
    };
    syscall::cap_bind_death(thread, deaths, 0)
        .expect("fs_block_faults: binding the driver's death failed");
    let _ = syscall::cap_delete(thread);
    // SAFETY: as above.
    let started = unsafe {
        ipc::ipc_call(
            process,
            &IpcMessage::new(procmgr_labels::START_PROCESS),
            ipc_buf,
        )
    };
    assert!(
        matches!(started, Ok(ref r) if r.label == procmgr_errors::SUCCESS),
        "fs_block_faults: START_PROCESS of fatfs failed"
    );
    (process, node)
}
