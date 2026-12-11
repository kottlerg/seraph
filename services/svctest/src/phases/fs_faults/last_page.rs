// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/fs_faults/last_page.rs

//! fatfs reads and writes the last sectors of a volume whose partition's
//! length is no multiple of the sectors per cache page, although the page
//! holding them runs past the partition's end, where the device refuses a
//! request: a fill reads up to the end (services/fs/fat/docs/storage-layout.md,
//! Page cache).

use ipc::fs_errors;

use super::ramdisk::{self, LAST_CLUSTER, RamDisk, SharedDisk, TOTAL_SECTORS, lock};
use super::run_fill::{content_byte, scan};
use super::{CHUNK, OwnFatfs};
use crate::ipc_util::fs::{fs_close, fs_open, fs_read_bytes, fs_write_inline};
use crate::ipc_util::ns::ns_lookup;

/// The file's name, and its 8.3 entry as the root directory holds it.
const NAME: &[u8] = b"LASTPAGE.BIN";
const SFN: &[u8; 11] = b"LASTPAGEBIN";
/// Sectors of the file, one cluster each: from the first sector of the cache
/// page before the partition's last one to the volume's last sector.
const FILE_SECTORS: usize = 14;
/// Bytes of the file.
const FILE_BYTES: usize = FILE_SECTORS * ramdisk::SECTOR;
/// Sectors in one cache page.
const SECTORS_PER_PAGE: usize = 4096 / ramdisk::SECTOR;

/// A file laid down on the volume's last clusters, past fatfs, is read
/// through `FS_READ_MEMORY` from its start: a run fill of its two pages
/// that reads up to the partition's end in one request. Its last bytes,
/// written inline, land in the partition's last sector, and a second driver,
/// whose cache holds no page of the file, reads them back inline through a
/// fill of the last page alone, cut at the end the same way.
pub fn last_page_reads_and_writes()
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let last_lba = RamDisk::cluster_lba(LAST_CLUSTER);
    assert_eq!(
        last_lba.checked_add(1),
        Some(TOTAL_SECTORS),
        "L1: the volume's last cluster is not the partition's last sector"
    );
    assert_ne!(
        TOTAL_SECTORS % SECTORS_PER_PAGE,
        0,
        "L1: the partition holds whole cache pages"
    );
    let first_lba = TOTAL_SECTORS
        .checked_sub(FILE_SECTORS)
        .expect("L1: the file fits the volume");
    assert_eq!(
        first_lba % SECTORS_PER_PAGE,
        0,
        "L1: the file does not start a cache page"
    );
    let first_cluster = FILE_SECTORS
        .checked_sub(1)
        .and_then(|n| u16::try_from(n).ok())
        .and_then(|n| LAST_CLUSTER.checked_sub(n))
        .expect("L1: the file's first cluster");
    let content: Vec<u8> = (0..FILE_BYTES).map(|at| content_byte(at, 0)).collect();
    let disk = RamDisk::formatted();
    lock(&disk).place_root_file(SFN, first_cluster, &content);

    let fs = OwnFatfs::start(&disk);
    let (file, _, _) = ns_lookup(fs.root, NAME, 0xFFFF, ipc_buf).expect("L1: lookup of the file");
    let _ = lock(&disk).take_reads();
    let open = fs_open(file, 0, ipc_buf).expect("L1: FS_OPEN");
    let mut cookie = 1;
    assert_eq!(
        scan(open, 0, FILE_BYTES, 0, &mut cookie),
        FILE_BYTES,
        "L1: the memory-cap scan's end"
    );
    let reads = lock(&disk).take_reads();
    assert!(
        reads.contains(&(first_lba, FILE_SECTORS)),
        "L1: no run fill read the file's pages up to the partition's end: {reads:?}"
    );

    let tail = FILE_BYTES
        .checked_sub(CHUNK)
        .expect("L1: the file holds a chunk");
    let new = vec![0xA5u8; CHUNK];
    assert_eq!(
        fs_write_inline(file, tail as u64, &new, ipc_buf),
        Ok(CHUNK as u64),
        "L1: a write of the file's last bytes"
    );
    assert_eq!(
        lock(&disk).sector(last_lba).get(tail % ramdisk::SECTOR..),
        Some(&new[..]),
        "L1: the partition's last sector after the write"
    );
    assert_eq!(fs_close(open, ipc_buf), fs_errors::SUCCESS, "L1: FS_CLOSE");
    let _ = syscall::cap_delete(open);
    let _ = syscall::cap_delete(file);
    fs.stop();

    let fs = OwnFatfs::start(&disk);
    let (file, _, _) = ns_lookup(fs.root, NAME, 0xFFFF, ipc_buf).expect("L1: lookup again");
    let _ = lock(&disk).take_reads();
    assert_eq!(
        fs_read_bytes(file, tail as u64, CHUNK as u64, ipc_buf),
        Ok(new),
        "L1: an inline read of the file's last bytes through a fresh cache"
    );
    expect_last_page_read(&disk, last_lba);
    let _ = syscall::cap_delete(file);
    fs.stop();
}

/// Check that the device served a read of the cache page holding
/// `last_lba`, the partition's last sector, up to the partition's end.
fn expect_last_page_read(disk: &SharedDisk, last_lba: usize)
{
    let base = last_lba
        .checked_sub(last_lba % SECTORS_PER_PAGE)
        .expect("L1: the last page's base");
    let sectors = TOTAL_SECTORS
        .checked_sub(base)
        .expect("L1: the last page's sectors in the partition");
    let reads = lock(disk).take_reads();
    assert!(
        reads.contains(&(base, sectors)),
        "L1: no fill read the last page up to the partition's end: {reads:?}"
    );
}
