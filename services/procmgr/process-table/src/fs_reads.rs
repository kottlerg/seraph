// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/fs_reads.rs

//! Bounds for the fs-driver replies procmgr copies from while it reads a
//! signed object from a file cap (`CREATE_FROM_FILE`).
//!
//! The count and offset in an `FS_READ_MEMORY` reply come from the fs
//! driver, which procmgr does not trust with its own memory: an in-page
//! offset or count past the page would make procmgr read past the page it
//! mapped. [`cache_page_range`] rejects such a reply before procmgr copies a
//! byte (see `services/fs/docs/fs-driver-protocol.md` for what the driver
//! promises). Which caps and how many words a reply carries is the reply
//! gate's to judge (`ipc::reply::take`). The read's session is
//! charged to a sub-node of the account the read's buffer is granted on, with
//! a max of [`READ_SESSION_MAX_PAGES`], and a refusal of its charge is
//! answered as [`fs_refusal`] says.

use core::ops::Range;

use ipc::reply::Fault;

/// The max of the sub-node a file read's session is charged to, in pages:
/// 11, what one read costs on a file server that checks what it serves. A
/// driver records the session, the read's one open and the one page procmgr
/// holds at a time in the session's first page
/// (services/fs/docs/fs-driver-protocol.md § Label 23). The view service,
/// which checks each block of an app's file against its seal before it hands
/// it over, also charges the open a page for each level of the file's hash
/// tree, at most `objsig::app::tree::MAX_NODE_LEVELS`, and the page each
/// `FS_READ_MEMORY` copies its checked block into, of which procmgr holds
/// one at a time (services/viewd/docs/apps.md § Charging). The max also bounds
/// what a file server, which procmgr does not trust, can charge the account
/// per read, until the read's session ends. The node is not procmgr's own but
/// the creator's or the sender's, so procmgr sets the bound rather than
/// leaving it to that node.
pub const READ_SESSION_MAX_PAGES: u64 = 2 + objsig::app::tree::MAX_NODE_LEVELS as u64;

// Budget: what one read of a reserve account can take of the system reserve
// (services/memmgr/docs/memory-pool.md § Distribution policy) stays within
// 16 pages.
const _: () = assert!(READ_SESSION_MAX_PAGES <= 16);

/// The refusals of `FS_SESSION`, `FS_OPEN` and `FS_READ_MEMORY` procmgr tells
/// apart ([`fs_refusal`]), as the reply gate takes them.
pub const CHARGE_REFUSALS: [u64; 2] = [ipc::fs_errors::LIMIT, ipc::fs_errors::OUT_OF_MEMORY];

/// The procmgr error for an `FS_SESSION`, `FS_OPEN` or `FS_READ_MEMORY` reply
/// that carries no result: `LIMIT` when the max of the session's node,
/// or of an ancestor's, refused the charge (`fs_errors::LIMIT`),
/// `OUT_OF_MEMORY` when the server refused for want of memory, memmgr's
/// refusal of the session's page or of the server's own memory
/// (`fs_errors::OUT_OF_MEMORY`), which a creator such as svcmgr reads as a
/// refusal its memory wait holds, `IO_ERROR` for every other refusal and for a
/// reply the protocol does not allow.
#[must_use]
pub const fn fs_refusal(fault: Fault) -> u64
{
    match fault
    {
        Fault::Refused(ipc::fs_errors::LIMIT) => ipc::procmgr_errors::LIMIT,
        Fault::Refused(ipc::fs_errors::OUT_OF_MEMORY) => ipc::procmgr_errors::OUT_OF_MEMORY,
        Fault::Refused(_) | Fault::Malformed => ipc::procmgr_errors::IO_ERROR,
    }
}

/// The byte range of a mapped cache page an `FS_READ_MEMORY` reply names:
/// `bytes_valid` bytes starting `data_offset` bytes into the page.
///
/// Returns `None` when the range does not lie within one `page_size` page
/// (including an offset or count whose sum overflows), so procmgr never
/// builds a slice past the single page it mapped.
#[must_use]
pub fn cache_page_range(
    data_offset: usize,
    bytes_valid: usize,
    page_size: usize,
) -> Option<Range<usize>>
{
    let end = data_offset.checked_add(bytes_valid)?;
    (end <= page_size).then_some(data_offset..end)
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// The code procmgr answers a file server's reply of `label` that carries
    /// no word and no cap with.
    fn answered(label: u64) -> Result<(), u64>
    {
        ipc::reply::take::<0, 0>(&ipc::IpcMessage::new(label), &CHARGE_REFUSALS)
            .map(|_| ())
            .map_err(fs_refusal)
    }

    #[test]
    fn a_max_refusal_of_the_read_session_is_procmgr_s_limit()
    {
        assert_eq!(
            answered(ipc::fs_errors::LIMIT),
            Err(ipc::procmgr_errors::LIMIT)
        );
        for label in [
            ipc::fs_errors::INVALID_BADGE,
            ipc::fs_errors::INVALID_ARGUMENT,
            ipc::fs_errors::TOO_MANY_OPEN,
            ipc::fs_errors::IO_ERROR,
        ]
        {
            assert_eq!(answered(label), Err(ipc::procmgr_errors::IO_ERROR));
        }
    }

    #[test]
    fn a_want_of_memory_at_the_read_session_is_procmgr_s_out_of_memory()
    {
        // svcmgr's memory wait holds a restart only on OUT_OF_MEMORY.
        assert_eq!(
            answered(ipc::fs_errors::OUT_OF_MEMORY),
            Err(ipc::procmgr_errors::OUT_OF_MEMORY)
        );
    }

    #[test]
    fn cache_page_range_accepts_a_range_ending_at_the_page_end()
    {
        assert_eq!(cache_page_range(0, 4096, 4096), Some(0..4096));
        assert_eq!(cache_page_range(4000, 96, 4096), Some(4000..4096));
    }

    #[test]
    fn cache_page_range_rejects_a_range_past_the_page_or_overflowing()
    {
        assert_eq!(cache_page_range(4000, 97, 4096), None);
        assert_eq!(cache_page_range(4097, 0, 4096), None);
        assert_eq!(cache_page_range(usize::MAX, 2, 4096), None);
    }
}
