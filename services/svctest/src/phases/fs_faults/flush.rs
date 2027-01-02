// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/fs_faults/flush.rs

//! fatfs and its device's write cache
//! (services/fs/docs/fs-driver-protocol.md § Durability).
//!
//! A request that changed the volume is answered with success only once what it
//! wrote is durable, and a write of the volume's structure is sent only once
//! everything before it is, so a loss of power leaves the order
//! services/fs/fat/docs/crash-safety.md § Write ordering states. A flush that
//! fails fails the write it was for. On a device that offers no flush the driver
//! asks once and serves on.

use ipc::{IpcMessage, fs_errors, fs_labels};

use super::ramdisk::{Fault, RamDisk, SharedDisk, lock};
use super::{CONTENT, OwnFatfs, assert_fired, create_with_content, first_entry_cluster};
use crate::ipc_util::fs::{
    fs_create, fs_mkdir, fs_read_bytes, fs_remove, fs_rename, fs_write_inline,
};

/// Every kind of request that changes the volume, each followed by
/// [`assert_durable`].
pub fn answered_requests_are_durable(fs: &OwnFatfs, disk: &SharedDisk)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let (dir, lba) = fs.case_dir(disk, b"L1");
    let _ = lock(disk).take_overtakers();
    assert_durable(disk, "FS_MKDIR of the case's directory");

    let (file, _) = fs_create(dir, b"L1.BIN", ipc_buf).expect("L1: FS_CREATE");
    assert_durable(disk, "FS_CREATE");
    fs_write_inline(file, 0, CONTENT, ipc_buf).expect("L1: the write that takes a cluster");
    assert_durable(disk, "an FS_WRITE that changes the entry");
    fs_write_inline(file, 0, CONTENT, ipc_buf).expect("L1: the rewrite");
    assert_durable(disk, "an FS_WRITE in place");
    // Past one cluster, so the chain is extended between the data's writes.
    let far = super::ramdisk::SECTOR as u64;
    fs_write_inline(file, far, CONTENT, ipc_buf).expect("L1: the write that extends the chain");
    assert_durable(disk, "an FS_WRITE that extends the chain");

    fail_a_flush(disk, file, first_entry_cluster(disk, lba));

    let truncate = IpcMessage::builder(fs_labels::FS_TRUNCATE)
        .word(0, 0)
        .build();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(file, &truncate, ipc_buf) }.expect("L1: FS_TRUNCATE call");
    assert_eq!(reply.label, fs_errors::SUCCESS, "L1: FS_TRUNCATE");
    assert_durable(disk, "FS_TRUNCATE");
    let _ = syscall::cap_delete(file);
    fs_rename(dir, b"L1.BIN", b"L1NEW.BIN", ipc_buf).expect("L1: FS_RENAME");
    assert_durable(disk, "FS_RENAME");
    fs_remove(dir, b"L1NEW.BIN", ipc_buf).expect("L1: FS_REMOVE");
    assert_durable(disk, "FS_REMOVE");
    let (made, _) = fs_mkdir(dir, b"L1DIR", ipc_buf).expect("L1: FS_MKDIR");
    assert_durable(disk, "FS_MKDIR");
    let _ = syscall::cap_delete(made);
    let _ = syscall::cap_delete(dir);
}

/// What the request `what`, answered with success, wrote is durable, and it sent
/// no write of the volume's structure while an earlier write was not.
fn assert_durable(disk: &SharedDisk, what: &str)
{
    let mut disk = lock(disk);
    assert_eq!(
        disk.cached(),
        [],
        "L1: {what} was answered with sectors still in the device's cache"
    );
    assert_eq!(
        disk.take_overtakers(),
        [],
        "L1: {what} sent a write of the volume's structure ahead of a flush"
    );
}

/// A write in place whose flush fails is answered `IO_ERROR`, and the next one
/// makes both durable. A write the device took and reported failed is flushed by
/// the next write too. `first` is the cluster of the file's first sector.
fn fail_a_flush(disk: &SharedDisk, file: u64, first: u16)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    lock(disk).fail_next_flush();
    assert_eq!(
        fs_write_inline(file, 0, CONTENT, ipc_buf),
        Err(fs_errors::IO_ERROR),
        "L1: a write in place whose flush failed"
    );
    assert!(
        !lock(disk).cached().is_empty(),
        "L1: the failed flush left nothing in the device's cache"
    );
    fs_write_inline(file, 0, CONTENT, ipc_buf).expect("L1: the write after the failed flush");
    assert_durable(disk, "the write after a failed flush");

    lock(disk).arm(RamDisk::cluster_lba(first), 0, Fault::FailAfterWrite);
    assert_eq!(
        fs_write_inline(file, 0, CONTENT, ipc_buf),
        Err(fs_errors::IO_ERROR),
        "L1: a write the device took and reported failed"
    );
    assert_fired(disk, "L1");
    fs_write_inline(file, 0, CONTENT, ipc_buf).expect("L1: the write after the failed one");
    assert_durable(disk, "the write after a failed one");
}

/// On a device that offers no flush, fatfs asks for one once, then writes without,
/// and the volume is served as on any other.
pub fn device_without_a_flush_is_served()
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let disk = RamDisk::formatted();
    lock(&disk).offer_no_flush();
    let fs = OwnFatfs::start(&disk);
    let (dir, _) = fs.case_dir(&disk, b"L2");
    let file = create_with_content(dir, b"L2.BIN");
    fs_write_inline(file, 0, CONTENT, ipc_buf).expect("L2: the rewrite");
    assert_eq!(
        fs_read_bytes(file, 0, CONTENT.len() as u64, ipc_buf).as_deref(),
        Ok(CONTENT),
        "L2: a read of a volume whose device offers no flush"
    );
    assert_eq!(
        lock(&disk).flush_refusals(),
        1,
        "L2: the flushes asked of a device that offers none"
    );
    let _ = syscall::cap_delete(file);
    let _ = syscall::cap_delete(dir);
    fs.stop();
}
