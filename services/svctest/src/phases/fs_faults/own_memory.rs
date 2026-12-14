// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/fs_faults/own_memory.rs

//! fatfs answers a request whose session index cannot grow `TOO_MANY_OPEN`
//! while memmgr refuses the driver's own memory, keeps serving, and serves
//! the request once the memory is given back (`ipc::fs_errors::TOO_MANY_OPEN`;
//! services/fs/docs/fs-driver-protocol.md § Refusals: memory, bounds, and
//! failures, and § Label 23: `FS_SESSION`).
//!
//! A max below the driver's usage, set through the node handle procmgr
//! returns for the driver's budget node, makes memmgr refuse every later
//! charge of the driver's subtree and reclaims nothing
//! (services/memmgr/docs/ipc-interface.md § Label 14: `NODE_SET_MAX`). The
//! sub-node fatfs charges its tables to is in that subtree
//! (services/fs/fat/src/charge.rs), so a new driver's first `FS_SESSION`
//! cannot have the first page of its session index. The index is the
//! driver's per-client bookkeeping, so its refusal is a bound of the
//! driver, `TOO_MANY_OPEN`, however the index would be funded, which lifts
//! here as memory comes back. It is never `OUT_OF_MEMORY`, which for the
//! root driver would show a reserve service's read refused by memory outside
//! the reserve (services/fs/fat/docs/storage-layout.md § Components), nor
//! `IO_ERROR` (a failed device). The session's own page is the client's,
//! charged to a sub-node of svctest's with no max.

use ipc::{IpcMessage, fs_errors, fs_labels, memmgr_errors, memmgr_labels};
use namespace_protocol::{NamespaceRights, NodeId};

use super::{OwnFatfs, RamDisk};
use crate::ipc_util::fs::fs_session;
use crate::phases::fs_sessions::{charge_handle, sub_node};
use crate::phases::node_handle::{expect, node_usage, release_refused};

/// An `FS_SESSION` to a driver whose max is below its usage is refused
/// `TOO_MANY_OPEN`, the driver keeps serving, and the same request succeeds
/// once the max is lifted.
pub(super) fn session_refused_while_driver_memory_refused()
{
    let what = "fs_block_faults: FS_SESSION while the driver's memory is refused";
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let disk = RamDisk::formatted();
    let fs = OwnFatfs::start(&disk);
    let client = sub_node(
        std::os::seraph::startup_info().memmgr_endpoint,
        u64::MAX,
        what,
    );

    // GRANT: the request carries the client's charge-only handle.
    let root = syscall::cap_derive_badge(
        fs.service,
        syscall::RIGHTS_EP_SEND_GRANT,
        namespace_protocol::pack(NodeId::ROOT, NamespaceRights::ALL),
    )
    .expect("fs_block_faults: root SEND|GRANT derive failed");

    let (_, _, subtree) = node_usage(fs.node, what);
    let lowered = subtree / 2;
    expect(
        fs.node,
        memmgr_labels::NODE_SET_MAX,
        &[lowered],
        memmgr_errors::SUCCESS,
        what,
    );
    let handle = charge_handle(client, what);
    let request = IpcMessage::builder(fs_labels::FS_SESSION)
        .cap(handle)
        .build();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    let refused = unsafe { ipc::ipc_call(root, &request, ipc_buf) };
    // A handle a refused transfer left here is freed; a moved one's handle
    // is stale (docs/ipc-design.md § Message Format).
    let _ = syscall::cap_delete(handle);
    let refused = refused.unwrap_or_else(|e| {
        let death = syscall::event_recv_entry(fs.deaths, 1000)
            .map(|entry| syscall::DeathEvent::from_entry(entry).exit_reason);
        panic!("{what}: ipc_call failed ({e}); the driver's death: {death:?}")
    });
    assert_eq!(
        refused.label,
        fs_errors::TOO_MANY_OPEN,
        "{what}: the refusal"
    );
    for &cap in refused.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    fs.expect_serving(what);

    expect(
        fs.node,
        memmgr_labels::NODE_SET_MAX,
        &[u64::MAX],
        memmgr_errors::SUCCESS,
        what,
    );
    let (session, liveness) = fs_session(root, charge_handle(client, what), ipc_buf)
        .unwrap_or_else(|e| panic!("{what}: FS_SESSION after the max was lifted, status {e:#x}"));
    let _ = syscall::cap_delete(liveness);
    let _ = syscall::cap_delete(session);
    let _ = syscall::cap_delete(root);
    fs.stop();
    release_refused(client, what);
}
