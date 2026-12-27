// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fixtures/leader/src/named.rs

//! The `peek <name> <path>` command: open the file at `path` under the
//! namespace root the leader's granted table holds under `name` and print
//! the first bytes of it through the file protocol (`FS_OPEN`, `FS_READ`),
//! as svctest's sessiond phase drives it for a session's crash-read
//! capability, `crashd.read`.

use std::fmt::Write as _;

use ipc::{IpcMessage, fs_errors, fs_labels, reply};

/// The bytes the read asks for.
const PEEK_LEN: u64 = 16;

/// The line of `peek <name> <path>`: `peek <name> <path>: <hex>`, the first
/// bytes of the file in lower-case hex, or `peek <name> <path>: <what
/// failed>`, `missing` when the granted table holds nothing under `name`.
pub fn line(args: &[&str]) -> String
{
    let [name, path] = args
    else
    {
        return "leader: usage: peek <name> <path>".to_owned();
    };
    match peek(name, path)
    {
        Ok(bytes) =>
        {
            let mut hex = String::new();
            for byte in bytes
            {
                let _ = write!(hex, "{byte:02x}");
            }
            format!("peek {name} {path}: {hex}")
        }
        Err(what) => format!("peek {name} {path}: {what}"),
    }
}

/// Open `path` under the root granted as `name` and read the start of it:
/// the bytes read, or what failed.
fn peek(name: &str, path: &str) -> Result<Vec<u8>, String>
{
    let root = crate::granted(name).ok_or_else(|| "missing".to_owned())?;
    let (node, _) = std::os::seraph::namespace_lookup_file(root, path)
        .map_err(|e| format!("not found: {e}"))?;
    let open = crate::bundle::open(node);
    let _ = syscall::cap_delete(node);
    let open = open.map_err(|code| format!("not opened: {code:#x}"))?;
    let read = read(open);
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer page.
    let _ = unsafe { ipc::ipc_call(open, &IpcMessage::new(fs_labels::FS_CLOSE), ipc_buf) };
    let _ = syscall::cap_delete(open);
    read
}

/// `FS_READ` of [`PEEK_LEN`] bytes at offset 0 on the open `open`: the
/// bytes the reply carries, or `refused <code>` (`u64::MAX` when the call
/// fails, the reply carries a capability, or its count passes its payload).
fn read(open: u64) -> Result<Vec<u8>, String>
{
    let msg = IpcMessage::builder(fs_labels::FS_READ)
        .word(0, 0)
        .word(1, PEEK_LEN)
        .build();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(open, &msg, ipc_buf) }
        .map_err(|_| format!("refused {:#x}", u64::MAX))?;
    // No reply to it carries a capability; what one delivers is deleted.
    let reply = reply::capless(&reply).map_err(|_| format!("refused {:#x}", u64::MAX))?;
    if reply.label != fs_errors::SUCCESS
    {
        return Err(format!("refused {:#x}", reply.label));
    }
    // The count is word 0 and the payload follows from word 1.
    let count = usize::try_from(reply.word(0)).unwrap_or(usize::MAX);
    count
        .checked_add(8)
        .and_then(|end| reply.data_bytes().get(8..end))
        .map(<[u8]>::to_vec)
        .ok_or_else(|| format!("refused {:#x}", u64::MAX))
}
