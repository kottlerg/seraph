// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/fat/fat-parse/src/labels.rs

//! The labels fatfs serves, by name.

use ipc::{fs_labels, ns_labels};

/// The name of the label with opcode `opcode`, for the log line of a request
/// held too long, or `None` for one fatfs does not serve: the request gate
/// refuses a label with no row in `namespace_protocol::driver::TABLE`, and
/// the dispatch answers the socket and FIFO labels, which the table lists for
/// the view service's tmpfs, `UNKNOWN_OPCODE`.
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

    // Defect caught: a label only another filesystem server serves, named as
    // one of fatfs's.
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
        for opcode in [
            fs_labels::FS_ADD_SESSION_ENDPOINT,
            fs_labels::FS_END_SESSION_ENDPOINT,
        ]
        {
            assert!(label_name(opcode).is_some(), "opcode {opcode}");
        }
    }
}
