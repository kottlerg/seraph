// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/fs_faults/file_write.rs

//! A file write whose block transfer is answered with a capability in the
//! reply, which no transfer's reply may carry (services/drivers/virtio/blk/README.md
//! § Label 8), fails.

use ipc::fs_errors;

use super::ramdisk::{Fault, RamDisk, SharedDisk, lock};
use super::{CONTENT, OwnFatfs, assert_fired, create_with_content, first_entry_cluster};
use crate::ipc_util::fs::fs_write_inline;

/// Every case of the module docs.
pub fn failed_writes(fs: &OwnFatfs, disk: &SharedDisk)
{
    transfer_reply_with_a_cap_is_refused(fs, disk);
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
