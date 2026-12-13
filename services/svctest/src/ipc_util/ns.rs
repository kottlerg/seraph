// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/ipc_util/ns.rs

//! Namespace-protocol IPC helpers (`NS_LOOKUP`, `NS_FORWARD`, `NS_STAT`,
//! `NS_READDIR`).

/// Issue `NS_LOOKUP` against `dir_cap` and return `(node_cap, kind, size)`.
pub fn ns_lookup(
    dir_cap: u64,
    name: &[u8],
    requested_rights: u64,
    ipc_buf: *mut u64,
) -> Result<(u64, u64, u64), u64>
{
    let label = ipc::ns_labels::NS_LOOKUP | ((name.len() as u64) << 16);
    let msg = ipc::IpcMessage::builder(label)
        .word(0, requested_rights)
        .bytes(1, name)
        .build();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(dir_cap, &msg, ipc_buf) }
        .map_err(|_| namespace_protocol::NsError::IoError.as_label())?;
    if reply.label != 0
    {
        return Err(reply.label);
    }
    let kind = reply.word(0);
    let size = reply.word(1);
    let cap = *reply.caps().first().ok_or(0u64)?;
    Ok((cap, kind, size))
}

/// Issue one `NS_LOOKUP` of the `/`-separated `path` against `dir_cap` and
/// return `(node_cap, kind, consumed)`, `consumed` being the number of
/// components the server walked; on an error reply, `(label, index)`, the
/// index naming the component that failed
/// (shared/namespace-protocol/README.md § `NS_LOOKUP`).
pub fn ns_lookup_path(
    dir_cap: u64,
    path: &[u8],
    requested_rights: u64,
    ipc_buf: *mut u64,
) -> Result<(u64, u64, u64), (u64, u64)>
{
    let label = ipc::ns_labels::NS_LOOKUP | ((path.len() as u64) << 16);
    let msg = ipc::IpcMessage::builder(label)
        .word(0, requested_rights)
        .bytes(1, path)
        .build();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(dir_cap, &msg, ipc_buf) }
        .map_err(|_| (namespace_protocol::NsError::IoError.as_label(), 0))?;
    if reply.label != 0
    {
        return Err((reply.label, reply.word(0)));
    }
    let cap = *reply.caps().first().ok_or((0u64, 0u64))?;
    Ok((cap, reply.word(0), reply.word(2)))
}

/// Issue one `NS_FORWARD` of the `/`-separated `path`, empty for none, against
/// `node_cap` with the rights word `rights_word`, and return `(node_cap, kind,
/// consumed)`; on an error reply, `(label, index)`
/// (shared/namespace-protocol/README.md § `NS_FORWARD`).
pub fn ns_forward(
    node_cap: u64,
    path: &[u8],
    rights_word: u64,
    ipc_buf: *mut u64,
) -> Result<(u64, u64, u64), (u64, u64)>
{
    let label = ipc::ns_labels::NS_FORWARD | ((path.len() as u64) << 16);
    let msg = ipc::IpcMessage::builder(label)
        .word(0, rights_word)
        .bytes(1, path)
        .build();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(node_cap, &msg, ipc_buf) }
        .map_err(|_| (namespace_protocol::NsError::IoError.as_label(), 0))?;
    if reply.label != 0
    {
        return Err((reply.label, reply.word(0)));
    }
    let cap = *reply.caps().first().ok_or((0u64, 0u64))?;
    Ok((cap, reply.word(0), reply.word(2)))
}

/// Issue `NS_STAT` against `node_cap` and return `(size, mtime, kind)`.
pub fn ns_stat(node_cap: u64, ipc_buf: *mut u64) -> Result<(u64, u64, u64), u64>
{
    let msg = ipc::IpcMessage::new(ipc::ns_labels::NS_STAT);
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(node_cap, &msg, ipc_buf) }
        .map_err(|_| namespace_protocol::NsError::IoError.as_label())?;
    if reply.label != 0
    {
        return Err(reply.label);
    }
    Ok((reply.word(0), reply.word(1), reply.word(2)))
}

/// Issue `NS_READDIR(idx)` against `dir_cap`. Returns `Ok(None)` on
/// `END_OF_DIR`, `Ok(Some((kind, name)))` for a populated entry, and
/// `Err(code)` on protocol error.
pub fn ns_readdir(dir_cap: u64, idx: u64, ipc_buf: *mut u64)
-> Result<Option<(u64, Vec<u8>)>, u64>
{
    let msg = ipc::IpcMessage::builder(ipc::ns_labels::NS_READDIR)
        .word(0, idx)
        .build();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(dir_cap, &msg, ipc_buf) }
        .map_err(|_| namespace_protocol::NsError::IoError.as_label())?;
    if reply.label == ipc::fs_labels::END_OF_DIR
    {
        return Ok(None);
    }
    if reply.label != 0
    {
        return Err(reply.label);
    }
    let kind = reply.word(0);
    #[expect(
        clippy::cast_possible_truncation,
        reason = "name length is bounded by namespace_protocol::MAX_NAME_LEN (255); truncating to \
                  usize is safe on every supported target"
    )]
    let len = reply.word(1) as usize;
    let bytes = reply.data_bytes();
    // Name bytes start at byte 16 (after words 0 and 1).
    let start = 16usize;
    let end = start.saturating_add(len).min(bytes.len());
    let name = bytes
        .get(start..end)
        .expect("ns readdir: reply shorter than its name offset");
    Ok(Some((kind, name.to_vec())))
}
