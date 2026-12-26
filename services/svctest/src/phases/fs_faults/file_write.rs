// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/fs_faults/file_write.rs

//! What a file write leaves when it fails
//! (services/fs/fat/docs/crash-safety.md § Write ordering).
//!
//! A write that fails gives back the clusters it allocated: one whose data
//! or FAT write the device drops, and one whose directory entry the device
//! drops and still shows as it was. An entry write that reached the device
//! and is reported failed is a success, and one the device then does not read
//! back keeps the clusters, which the entry may name. A reply to a block transfer that
//! carries a capability is no success.

use ipc::fs_errors;

use super::ramdisk::{self, Fault, RamDisk, SharedDisk, lock};
use super::{
    CHUNK, CONTENT, FAT16_EOC, OwnFatfs, assert_fired, create_with_content, first_entry_cluster,
    freed_cluster,
};
use crate::ipc_util::fs::{fs_create, fs_read_bytes, fs_write_inline};

/// Every case of the module docs.
pub fn failed_writes(fs: &OwnFatfs, disk: &SharedDisk)
{
    dropped_data_write_gives_back_the_first_cluster(fs, disk);
    dropped_data_write_gives_back_an_added_cluster(fs, disk);
    dropped_link_write_gives_back_the_cluster(fs, disk);
    dropped_entry_write_gives_back_the_cluster(fs, disk);
    landed_entry_write_is_a_success(fs, disk);
    unsettled_entry_write_keeps_the_cluster(fs, disk);
    transfer_reply_with_a_cap_is_refused(fs, disk);
}

/// The file's whole content, read inline.
fn read_all(file: u64, what: &str) -> Vec<u8>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut got = Vec::new();
    loop
    {
        let part = fs_read_bytes(file, got.len() as u64, CHUNK as u64, ipc_buf)
            .unwrap_or_else(|code| panic!("{what}: FS_READ: {code}"));
        if part.is_empty()
        {
            return got;
        }
        got.extend_from_slice(&part);
    }
}

/// An empty file's first write, its data dropped: the cluster the write took
/// is free again and the entry names none, and the same write then takes it.
fn dropped_data_write_gives_back_the_first_cluster(fs: &OwnFatfs, disk: &SharedDisk)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let (dir, lba) = fs.case_dir(disk, b"A1");
    let cluster = freed_cluster(fs, disk, b"A1STALE.BIN", b"A1STALE BIN", "A1");
    let (file, _) = fs_create(dir, b"A1.BIN", ipc_buf).expect("A1: FS_CREATE");

    lock(disk).arm(RamDisk::cluster_lba(cluster), 0, Fault::DropWrite);
    let got = fs_write_inline(file, 0, CONTENT, ipc_buf);
    assert_fired(disk, "A1");
    assert_eq!(
        got,
        Err(fs_errors::IO_ERROR),
        "A1: a write whose data was dropped"
    );
    assert_eq!(
        lock(disk).fat_entry(cluster),
        0,
        "A1: the failed write left its cluster allocated"
    );

    fs_write_inline(file, 0, CONTENT, ipc_buf).expect("A1: the write after the failed one");
    assert_eq!(
        first_entry_cluster(disk, lba),
        cluster,
        "A1: the write did not take the cluster given back"
    );
    assert_eq!(read_all(file, "A1"), CONTENT, "A1: the file's bytes");
    for cap in [file, dir]
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// A write that adds a cluster to a file's chain, its data dropped: the chain
/// ends where it did, the added cluster is free, and the file is as it was.
fn dropped_data_write_gives_back_an_added_cluster(fs: &OwnFatfs, disk: &SharedDisk)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let (dir, lba) = fs.case_dir(disk, b"A2");
    let file = create_with_content(dir, b"A2.BIN");
    let first = first_entry_cluster(disk, lba);
    let added = freed_cluster(fs, disk, b"A2STALE.BIN", b"A2STALE BIN", "A2");

    // The append starts in the first cluster, so the run write there is the
    // write's first, whether or not the added cluster follows it.
    let more = [0x5Au8; CHUNK];
    lock(disk).arm(RamDisk::cluster_lba(first), 0, Fault::DropWrite);
    let got = fs_write_inline(file, CONTENT.len() as u64, &more, ipc_buf);
    assert_fired(disk, "A2");
    assert_eq!(
        got,
        Err(fs_errors::IO_ERROR),
        "A2: an append whose data was dropped"
    );
    {
        let disk = lock(disk);
        assert_eq!(
            disk.fat_entry(first),
            FAT16_EOC,
            "A2: the failed append left the chain longer"
        );
        assert_eq!(
            disk.fat_entry(added),
            0,
            "A2: the failed append left its cluster allocated"
        );
    }
    assert_eq!(
        read_all(file, "A2"),
        CONTENT,
        "A2: the file after the failed append"
    );

    fs_write_inline(file, CONTENT.len() as u64, &more, ipc_buf)
        .expect("A2: the append after the failed one");
    assert_eq!(
        read_all(file, "A2"),
        [CONTENT, &more].concat(),
        "A2: the file after the append"
    );
    for cap in [file, dir]
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// An append whose new cluster is marked in the FAT and whose link to it the
/// device drops: the mark is undone, and the chain ends where it did.
fn dropped_link_write_gives_back_the_cluster(fs: &OwnFatfs, disk: &SharedDisk)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let (dir, lba) = fs.case_dir(disk, b"A3");
    let file = create_with_content(dir, b"A3.BIN");
    let first = first_entry_cluster(disk, lba);
    let added = freed_cluster(fs, disk, b"A3STALE.BIN", b"A3STALE BIN", "A3");
    let fat_lba = ramdisk::fat_lba(first);
    assert_eq!(
        ramdisk::fat_lba(added),
        fat_lba,
        "A3: both clusters' FAT entries share a sector"
    );

    // The mark is the first write of the sector, the link the second.
    lock(disk).arm(fat_lba, 1, Fault::DropWrite);
    let got = fs_write_inline(file, CONTENT.len() as u64, &[0x5A; CHUNK], ipc_buf);
    assert_fired(disk, "A3");
    assert_eq!(
        got,
        Err(fs_errors::IO_ERROR),
        "A3: an append whose link was dropped"
    );
    let disk = lock(disk);
    assert_eq!(
        (disk.fat_entry(first), disk.fat_entry(added)),
        (FAT16_EOC, 0),
        "A3: (the chain's last entry, the new cluster's) after the failed append"
    );
    drop(disk);
    for cap in [file, dir]
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// A first write whose directory entry the device drops and still shows as it
/// was: the cluster is free again, and the file still empty.
fn dropped_entry_write_gives_back_the_cluster(fs: &OwnFatfs, disk: &SharedDisk)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let (dir, lba) = fs.case_dir(disk, b"A4");
    let cluster = freed_cluster(fs, disk, b"A4STALE.BIN", b"A4STALE BIN", "A4");
    let (file, _) = fs_create(dir, b"A4.BIN", ipc_buf).expect("A4: FS_CREATE");

    lock(disk).arm(lba, 0, Fault::DropWrite);
    let got = fs_write_inline(file, 0, CONTENT, ipc_buf);
    assert_fired(disk, "A4");
    assert_eq!(
        got,
        Err(fs_errors::IO_ERROR),
        "A4: a write whose entry update was dropped"
    );
    let fat_entry = lock(disk).fat_entry(cluster);
    assert_eq!(
        (fat_entry, first_entry_cluster(disk, lba)),
        (0, 0),
        "A4: (the cluster's FAT entry, the entry's first cluster) after the failed write"
    );
    assert_eq!(
        read_all(file, "A4"),
        b"",
        "A4: the file after the failed write"
    );

    fs_write_inline(file, 0, CONTENT, ipc_buf).expect("A4: the write after the failed one");
    assert_eq!(read_all(file, "A4"), CONTENT, "A4: the file's bytes");
    for cap in [file, dir]
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// A first write whose directory entry reaches the device and is reported
/// failed: the driver reads it back and the write succeeds.
fn landed_entry_write_is_a_success(fs: &OwnFatfs, disk: &SharedDisk)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let (dir, lba) = fs.case_dir(disk, b"A5");
    let (file, _) = fs_create(dir, b"A5.BIN", ipc_buf).expect("A5: FS_CREATE");

    lock(disk).arm(lba, 0, Fault::FailAfterWrite);
    let got = fs_write_inline(file, 0, CONTENT, ipc_buf);
    assert_fired(disk, "A5");
    assert_eq!(
        got,
        Ok(CONTENT.len() as u64),
        "A5: a write whose entry update reached the device"
    );
    let cluster = first_entry_cluster(disk, lba);
    assert_eq!(
        lock(disk).fat_entry(cluster),
        FAT16_EOC,
        "A5: the entry's cluster ends its chain"
    );
    assert_eq!(read_all(file, "A5"), CONTENT, "A5: the file's bytes");
    for cap in [file, dir]
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// As A4, with the device then refusing the read back: the entry is in doubt,
/// so the cluster it may name stays claimed.
fn unsettled_entry_write_keeps_the_cluster(fs: &OwnFatfs, disk: &SharedDisk)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let (dir, lba) = fs.case_dir(disk, b"A6");
    let cluster = freed_cluster(fs, disk, b"A6STALE.BIN", b"A6STALE BIN", "A6");
    let (file, _) = fs_create(dir, b"A6.BIN", ipc_buf).expect("A6: FS_CREATE");

    {
        let mut disk = lock(disk);
        disk.arm(lba, 0, Fault::DropWrite);
        disk.arm(lba, 0, Fault::FailRead);
    }
    let got = fs_write_inline(file, 0, CONTENT, ipc_buf);
    assert_fired(disk, "A6");
    assert_eq!(
        got,
        Err(fs_errors::IO_ERROR),
        "A6: a write whose entry update could not be read back"
    );
    assert_eq!(
        lock(disk).fat_entry(cluster),
        FAT16_EOC,
        "A6: the unsettled write freed its cluster"
    );
    for cap in [file, dir]
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// A block transfer answered `SUCCESS` with a capability in the reply, which
/// the protocol does not allow, fails the write that made it, and the next
/// write is served.
fn transfer_reply_with_a_cap_is_refused(fs: &OwnFatfs, disk: &SharedDisk)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let (dir, lba) = fs.case_dir(disk, b"A8");
    let file = create_with_content(dir, b"A8.BIN");
    let data_lba = RamDisk::cluster_lba(first_entry_cluster(disk, lba));

    lock(disk).arm(data_lba, 0, Fault::CapWithWrite);
    let got = fs_write_inline(file, 0, CONTENT, ipc_buf);
    assert_fired(disk, "A8");
    assert_eq!(
        got,
        Err(fs_errors::IO_ERROR),
        "A8: a write whose block reply carried a capability"
    );
    assert_eq!(
        fs_write_inline(file, 0, CONTENT, ipc_buf),
        Ok(CONTENT.len() as u64),
        "A8: the write after it"
    );
    for cap in [file, dir]
    {
        let _ = syscall::cap_delete(cap);
    }
}
