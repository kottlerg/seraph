// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/fat/fat-parse/src/labels.rs

//! The labels fatfs serves, by name.

use ipc::{fs_labels, ns_labels};

/// The name of the label with opcode `opcode`, or `None` for one fatfs does
/// not serve on any cap, which its dispatch answers `UNKNOWN_OPCODE` before
/// it reads the cap's kind or rights: the shared rights table
/// (`namespace_protocol::gate`) lists labels other filesystem servers serve
/// too, so it cannot tell them apart.
#[must_use]
pub fn label_name(opcode: u64) -> Option<&'static str>
{
    Some(match opcode
    {
        fs_labels::FS_READ => "FS_READ",
        fs_labels::FS_CLOSE => "FS_CLOSE",
        fs_labels::FS_WRITE => "FS_WRITE",
        fs_labels::FS_READ_MEMORY => "FS_READ_MEMORY",
        fs_labels::FS_RELEASE_MEMORY => "FS_RELEASE_MEMORY",
        fs_labels::FS_MOUNT => "FS_MOUNT",
        fs_labels::FS_WRITE_MEMORY => "FS_WRITE_MEMORY",
        fs_labels::FS_CREATE => "FS_CREATE",
        fs_labels::FS_REMOVE => "FS_REMOVE",
        fs_labels::FS_MKDIR => "FS_MKDIR",
        fs_labels::FS_RENAME => "FS_RENAME",
        fs_labels::FS_TRUNCATE => "FS_TRUNCATE",
        fs_labels::FS_OPEN => "FS_OPEN",
        fs_labels::FS_SESSION => "FS_SESSION",
        fs_labels::FS_UNMOUNT => "FS_UNMOUNT",
        fs_labels::FS_ADD_SESSION_ENDPOINT => "FS_ADD_SESSION_ENDPOINT",
        fs_labels::FS_END_SESSION_ENDPOINT => "FS_END_SESSION_ENDPOINT",
        ns_labels::NS_LOOKUP => "NS_LOOKUP",
        ns_labels::NS_FORWARD => "NS_FORWARD",
        ns_labels::NS_STAT => "NS_STAT",
        ns_labels::NS_READDIR => "NS_READDIR",
        _ => return None,
    })
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a label of the shared rights table that only another
    // filesystem server serves, taken for one of fatfs's: a cap without its
    // right is then answered `PERMISSION_DENIED` in place of
    // `UNKNOWN_OPCODE`.
    #[test]
    fn the_rendezvous_labels_are_not_served()
    {
        for opcode in [
            fs_labels::FS_BIND,
            fs_labels::FS_CONNECT,
            fs_labels::FS_MKFIFO,
            fs_labels::FS_OPEN_FIFO_READ,
            fs_labels::FS_OPEN_FIFO_WRITE,
        ]
        {
            assert_eq!(label_name(opcode), None, "opcode {opcode}");
        }
        assert_eq!(label_name(0), None);
        assert_eq!(label_name(u64::MAX), None);
    }

    // Defect caught: a label vfsd sends fatfs that the slow-request line
    // calls unknown.
    #[test]
    fn the_session_endpoint_labels_are_served()
    {
        for opcode in fs_labels::ENDPOINT_LABELS
        {
            assert!(label_name(opcode).is_some(), "opcode {opcode}");
        }
    }
}
