// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/ipc_util/fs.rs

//! Raw `fs_labels::*` IPC helpers. Each wraps one wire transaction with
//! a typed signature so phase call sites read as intent.

use crate::ipc_util::ns::{ns_lookup, ns_stat};

/// Walk the per-test `/data/owners/svctest` directory from the std-overlay
/// root-dir cap and return the dir cap.
pub fn svctest_dir_cap(ipc_buf: *mut u64) -> u64
{
    let owners = owners_cap(ipc_buf);
    let (cap, _kind, _) = ns_lookup(owners, b"svctest", 0xFFFF, ipc_buf)
        .expect("ns_lookup /data/owners/svctest failed");
    let _ = syscall::cap_delete(owners);
    cap
}

/// Walk `/data/owners`, the data partition's mount, from the std-overlay
/// root-dir cap, one component a lookup, and return the mount's root cap.
pub fn owners_cap(ipc_buf: *mut u64) -> u64
{
    walk_from_root(&[b"data", b"owners"], "/data/owners", ipc_buf)
}

/// Walk `/system/tests/data`, the directory of the files the file-system
/// tests read, on the root partition, from the std-overlay root-dir cap, one
/// component a lookup, and return its cap.
pub fn tests_data_cap(ipc_buf: *mut u64) -> u64
{
    walk_from_root(
        &[b"system", b"tests", b"data"],
        "/system/tests/data",
        ipc_buf,
    )
}

/// Look up each of `components` in turn from the std-overlay root-dir cap
/// with every right, deleting each cap but the last, which it returns;
/// `path` names the walk in a failure.
pub fn walk_from_root(components: &[&[u8]], path: &str, ipc_buf: *mut u64) -> u64
{
    let mut cap = std::os::seraph::root_dir_cap();
    let mut owned = false;
    for name in components
    {
        let next = ns_lookup(cap, name, 0xFFFF, ipc_buf);
        if owned
        {
            let _ = syscall::cap_delete(cap);
        }
        cap = next
            .unwrap_or_else(|e| panic!("ns_lookup {path} failed at {name:?}: {e:#x}"))
            .0;
        owned = true;
    }
    cap
}

/// `FS_CREATE` returns `(node_cap, kind)` on success. Returns the wire
/// error code on failure.
pub fn fs_create(parent_cap: u64, name: &[u8], ipc_buf: *mut u64) -> Result<(u64, u64), u64>
{
    let label = ipc::fs_labels::FS_CREATE | ((name.len() as u64) << 16);
    let msg = ipc::IpcMessage::builder(label).bytes(0, name).build();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(parent_cap, &msg, ipc_buf) }.map_err(|_| u64::MAX)?;
    if reply.label != ipc::fs_errors::SUCCESS
    {
        return Err(reply.label);
    }
    let cap = *reply.caps().first().ok_or(0u64)?;
    Ok((cap, reply.word(0)))
}

/// `FS_MKDIR`. Same shape as `FS_CREATE`.
pub fn fs_mkdir(parent_cap: u64, name: &[u8], ipc_buf: *mut u64) -> Result<(u64, u64), u64>
{
    let label = ipc::fs_labels::FS_MKDIR | ((name.len() as u64) << 16);
    let msg = ipc::IpcMessage::builder(label).bytes(0, name).build();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(parent_cap, &msg, ipc_buf) }.map_err(|_| u64::MAX)?;
    if reply.label != ipc::fs_errors::SUCCESS
    {
        return Err(reply.label);
    }
    let cap = *reply.caps().first().ok_or(0u64)?;
    Ok((cap, reply.word(0)))
}

/// `FS_REMOVE`. Returns `Ok(())` on success.
pub fn fs_remove(parent_cap: u64, name: &[u8], ipc_buf: *mut u64) -> Result<(), u64>
{
    let label = ipc::fs_labels::FS_REMOVE | ((name.len() as u64) << 16);
    let msg = ipc::IpcMessage::builder(label).bytes(0, name).build();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(parent_cap, &msg, ipc_buf) }.map_err(|_| u64::MAX)?;
    if reply.label != ipc::fs_errors::SUCCESS
    {
        return Err(reply.label);
    }
    Ok(())
}

/// `FS_RENAME` within a single directory. Returns `Ok(())` on success.
pub fn fs_rename(dir_cap: u64, src: &[u8], dst: &[u8], ipc_buf: *mut u64) -> Result<(), u64>
{
    let mut combined = Vec::with_capacity(
        src.len()
            .checked_add(dst.len())
            .expect("fs rename: combined name length overflowed"),
    );
    combined.extend_from_slice(src);
    combined.extend_from_slice(dst);
    let msg = ipc::IpcMessage::builder(ipc::fs_labels::FS_RENAME)
        .word(0, src.len() as u64)
        .word(1, dst.len() as u64)
        .bytes(2, &combined)
        .build();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(dir_cap, &msg, ipc_buf) }.map_err(|_| u64::MAX)?;
    if reply.label != ipc::fs_errors::SUCCESS
    {
        return Err(reply.label);
    }
    Ok(())
}

/// `FS_WRITE` inline: returns `bytes_written`.
pub fn fs_write_inline(
    file_cap: u64,
    offset: u64,
    payload: &[u8],
    ipc_buf: *mut u64,
) -> Result<u64, u64>
{
    let label = ipc::fs_labels::FS_WRITE | ((payload.len() as u64) << 16);
    let msg = ipc::IpcMessage::builder(label)
        .word(0, offset)
        .bytes(1, payload)
        .build();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(file_cap, &msg, ipc_buf) }.map_err(|_| u64::MAX)?;
    if reply.label != ipc::fs_errors::SUCCESS
    {
        return Err(reply.label);
    }
    Ok(reply.word(0))
}

/// Round-trip `FS_READ`: returns the bytes the driver reports.
pub fn fs_read_bytes(
    file_cap: u64,
    offset: u64,
    max_len: u64,
    ipc_buf: *mut u64,
) -> Result<Vec<u8>, u64>
{
    let msg = ipc::IpcMessage::builder(ipc::fs_labels::FS_READ)
        .word(0, offset)
        .word(1, max_len)
        .build();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(file_cap, &msg, ipc_buf) }.map_err(|_| u64::MAX)?;
    if reply.label != ipc::fs_errors::SUCCESS
    {
        return Err(reply.label);
    }
    #[expect(
        clippy::cast_possible_truncation,
        reason = "both Seraph targets are 64-bit, so usize holds every u64 byte count"
    )]
    let n = reply.word(0) as usize;
    // A reply shorter than its length word is a server defect, not an error
    // status: it panics rather than reach a caller that tolerates an `Err`.
    let data = n
        .checked_add(8)
        .and_then(|end| reply.data_bytes().get(8..end))
        .expect("fs read: reply shorter than its length word");
    Ok(data.to_vec())
}

/// `FS_OPEN` on file node cap `node_cap` in svctest's own session with the
/// node's driver, the one std keeps (`std::os::seraph::fs::session_for`,
/// runtime/ruststd/README.md § Filesystem sessions). Returns the open cap, or
/// the wire error code (`u64::MAX` when the session cannot be had or the call
/// fails).
pub fn fs_open(node_cap: u64, ipc_buf: *mut u64) -> Result<u64, u64>
{
    let copy = std::os::seraph::fs::session_for(node_cap).map_err(|_| u64::MAX)?;
    send_open(node_cap, copy, ipc_buf)
}

/// Send `FS_OPEN` on `node_cap` carrying `session`, a session cap copy moved to
/// the driver, in `caps[0]`; it is deleted when the kernel did not move it.
fn send_open(node_cap: u64, session: u64, ipc_buf: *mut u64) -> Result<u64, u64>
{
    let msg = ipc::IpcMessage::builder(ipc::fs_labels::FS_OPEN)
        .cap(session)
        .build();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(node_cap, &msg, ipc_buf) };
    // A cap the kernel did not move is still svctest's; a moved one's
    // handle is stale, and the delete is refused.
    let _ = syscall::cap_delete(session);
    let reply = reply.map_err(|_| u64::MAX)?;
    if reply.label != ipc::fs_errors::SUCCESS
    {
        return Err(reply.label);
    }
    match *reply.caps()
    {
        [open] => Ok(open),
        _ => panic!("FS_OPEN success without exactly one open cap"),
    }
}

/// `FS_SESSION` on node cap `node_cap`, carrying `handle`, a charge-only
/// node handle (moved to fatfs), in `caps[0]`, or no cap when `handle` is 0.
/// Returns `(session cap, liveness cap)`, the reply's `caps[0]` and
/// `caps[1]` (services/fs/docs/fs-driver-protocol.md § Label 23), or the wire
/// error code.
pub fn fs_session(node_cap: u64, handle: u64, ipc_buf: *mut u64) -> Result<(u64, u64), u64>
{
    let mut builder = ipc::IpcMessage::builder(ipc::fs_labels::FS_SESSION);
    if handle != 0
    {
        builder = builder.cap(handle);
    }
    let msg = builder.build();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(node_cap, &msg, ipc_buf) };
    // A handle a failed call or a refused transfer left here is freed; a
    // moved one's handle is stale (docs/ipc-design.md § Message Format).
    if handle != 0
    {
        let _ = syscall::cap_delete(handle);
    }
    let reply = reply.map_err(|_| u64::MAX)?;
    if reply.label != ipc::fs_errors::SUCCESS
    {
        return Err(reply.label);
    }
    match *reply.caps()
    {
        [session, liveness] => Ok((session, liveness)),
        _ => panic!("FS_SESSION success without a session cap and a liveness cap"),
    }
}

/// `FS_OPEN` on file node cap `node_cap` in the session `session` names: a copy
/// of the session cap in `caps[0]`. Returns the open cap, the reply's one cap
/// (services/fs/docs/fs-driver-protocol.md § Label 18), or the wire error code.
pub fn fs_open_in(node_cap: u64, session: u64, ipc_buf: *mut u64) -> Result<u64, u64>
{
    let copy = syscall::cap_copy(
        session,
        std::os::seraph::startup_info().self_cspace,
        syscall::RIGHTS_EP_SEND,
    )
    .map_err(|_| u64::MAX)?;
    send_open(node_cap, copy, ipc_buf)
}

/// `FS_CLOSE` on `cap`; returns the reply label (`u64::MAX` when the call
/// fails).
pub fn fs_close(cap: u64, ipc_buf: *mut u64) -> u64
{
    let msg = ipc::IpcMessage::new(ipc::fs_labels::FS_CLOSE);
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    unsafe { ipc::ipc_call(cap, &msg, ipc_buf) }.map_or(u64::MAX, |r| r.label)
}

/// `FS_READ_MEMORY` on open cap `open` at byte `offset` with `cookie`.
/// Returns `(page_cap, bytes_valid)` (`page_cap` 0 at end of file), or the
/// wire error code.
pub fn fs_read_memory(
    open: u64,
    offset: u64,
    cookie: u64,
    ipc_buf: *mut u64,
) -> Result<(u64, u64), u64>
{
    let msg = ipc::IpcMessage::builder(ipc::fs_labels::FS_READ_MEMORY)
        .word(0, offset)
        .word(1, cookie)
        .build();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(open, &msg, ipc_buf) }.map_err(|_| u64::MAX)?;
    if reply.label != ipc::fs_errors::SUCCESS
    {
        return Err(reply.label);
    }
    Ok((reply.caps().first().copied().unwrap_or(0), reply.word(0)))
}

/// `FS_RELEASE_MEMORY` of `cookie` on open cap `open`; returns the reply
/// label (`u64::MAX` when the call fails).
pub fn fs_release_memory(open: u64, cookie: u64, ipc_buf: *mut u64) -> u64
{
    let msg = ipc::IpcMessage::builder(ipc::fs_labels::FS_RELEASE_MEMORY)
        .word(0, cookie)
        .build();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    unsafe { ipc::ipc_call(open, &msg, ipc_buf) }.map_or(u64::MAX, |r| r.label)
}

/// Send an append of `payload`, an `FS_WRITE` with `WRITE_APPEND`, on
/// `file_cap` with `named` as its word 0, where a plain write names its offset:
/// the bytes written and the end of the file after them, or the driver's
/// status.
pub fn fs_append(
    file_cap: u64,
    named: u64,
    payload: &[u8],
    ipc_buf: *mut u64,
) -> Result<(u64, u64), u64>
{
    use ipc::fs_labels::{FS_WRITE, WRITE_APPEND};
    let label = FS_WRITE | WRITE_APPEND | ((payload.len() as u64) << 16);
    let msg = ipc::IpcMessage::builder(label)
        .word(0, named)
        .bytes(1, payload)
        .build();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(file_cap, &msg, ipc_buf) }.map_err(|_| u64::MAX)?;
    if reply.label != ipc::fs_errors::SUCCESS
    {
        return Err(reply.label);
    }
    Ok((reply.word(0), reply.word(1)))
}

/// Check what the driver `server` answers on two opens of a file it creates in
/// the directory `dir`: an append goes to the file's end as the driver finds it
/// and names no offset (services/fs/docs/fs-driver-protocol.md § Label 4),
/// `NS_STAT` on an open gives its file's length, and on a closed open's cap
/// `NotFound` (§ Label 18). `phase` names the caller in a failure.
pub fn opens_append_and_stat(dir: u64, server: &str, phase: &str, ipc_buf: *mut u64)
{
    let name = b"appended.bin";
    let _ = fs_remove(dir, name, ipc_buf);
    let (node, _) = fs_create(dir, name, ipc_buf)
        .unwrap_or_else(|e| panic!("{phase}: {server}'s FS_CREATE replied {e:#x}"));
    let [first, second] = [(); 2].map(|()| {
        fs_open(node, ipc_buf)
            .unwrap_or_else(|e| panic!("{phase}: {server}'s FS_OPEN replied {e:#x}"))
    });
    let file = namespace_protocol::NodeKind::File as u64;
    for (open, payload, ends) in [
        (first, &b"one"[..], 3),
        (second, &b"two"[..], 6),
        (first, &b"three"[..], 11),
    ]
    {
        assert_eq!(
            fs_append(open, 0, payload, ipc_buf),
            Ok((payload.len() as u64, ends)),
            "{phase}: {server}'s reply to an append that ends at {ends}"
        );
        assert_eq!(
            ns_stat(first, ipc_buf).map(|(size, _, kind)| (size, kind)),
            Ok((ends, file)),
            "{phase}: {server}'s NS_STAT on an open"
        );
    }
    assert_eq!(
        fs_append(first, 3, b"four", ipc_buf),
        Err(ipc::fs_errors::INVALID_ARGUMENT),
        "{phase}: {server}'s reply to an append that names an offset"
    );
    assert_eq!(
        fs_read_bytes(node, 0, 64, ipc_buf).as_deref(),
        Ok(&b"onetwothree"[..]),
        "{phase}: the file {server} appended to"
    );
    assert_eq!(fs_close(first, ipc_buf), ipc::fs_errors::SUCCESS);
    dead_open_refuses_stat(first, server, phase, ipc_buf);
    assert_eq!(fs_close(second, ipc_buf), ipc::fs_errors::SUCCESS);
    for cap in [first, second, node]
    {
        let _ = syscall::cap_delete(cap);
    }
    fs_remove(dir, name, ipc_buf)
        .unwrap_or_else(|e| panic!("{phase}: {server}'s FS_REMOVE replied {e:#x}"));
}

/// Check that the driver `server` answers `NS_STAT` on `closed`, a closed
/// open's cap, `NotFound`: the label's replies carry `NsError` codes.
pub fn dead_open_refuses_stat(closed: u64, server: &str, phase: &str, ipc_buf: *mut u64)
{
    assert_eq!(
        ns_stat(closed, ipc_buf),
        Err(namespace_protocol::NsError::NotFound.as_label()),
        "{phase}: {server}'s NS_STAT on a closed open's cap"
    );
}

/// Check that the driver `server` refuses, by its request gate, an `FS_OPEN` on
/// the node cap `node`, which carries `GRANT`, that carries a second
/// capability, and deletes both: an open is made in a session and takes its cap
/// alone (services/fs/docs/fs-driver-protocol.md § Label 18). `phase` names the
/// caller in a failure.
pub fn second_open_cap_refused(node: u64, server: &str, phase: &str, ipc_buf: *mut u64)
{
    let endpoint = std::os::seraph::create_endpoint()
        .unwrap_or_else(|| panic!("{phase}: creating an endpoint to copy failed"));
    let [first, second] = [(); 2].map(|()| {
        syscall::cap_derive(endpoint, syscall::RIGHTS_EP_SEND)
            .unwrap_or_else(|e| panic!("{phase}: copying the endpoint's cap failed: {e}"))
    });
    let msg = ipc::IpcMessage::builder(ipc::fs_labels::FS_OPEN)
        .cap(first)
        .cap(second)
        .build();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(node, &msg, ipc_buf) }
        .unwrap_or_else(|e| panic!("{phase}: {server}'s FS_OPEN with two caps failed: {e}"));
    assert_eq!(
        (reply.label, ipc::gate::refusal_of(&reply)),
        (
            ipc::gate::REQUEST_REFUSED,
            Some(ipc::gate::Refusal::CapCount)
        ),
        "{phase}: {server}'s FS_OPEN with two caps replied {:#x}",
        reply.label
    );
    // The call moved both caps, so what refers to the endpoint besides
    // svctest's own cap is a cap the driver kept.
    assert_eq!(
        syscall::cap_info(endpoint, syscall::CAP_INFO_SOLE_REFERENCE),
        Ok(1),
        "{phase}: {server} kept a cap of the FS_OPEN it refused"
    );
    let _ = syscall::cap_delete(endpoint);
}
