// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fixtures/leader/src/bundle.rs

//! The `bundle <path> <block>` command: open the file at `path` in the
//! leader's bundle (`ProcessInfo.bundle_cap`, an app leader's app tree) and
//! read the start of its block 0 and of its block `block` through the
//! file protocol (`FS_OPEN`, `FS_READ`), as svctest's sessiond phase
//! drives it for an app leader whose app's store changes a block. Before the
//! file, it asks for the same of the bundle's own node, a directory, which the
//! protocol refuses `INVALID_BADGE` (services/fs/docs/fs-driver-protocol.md
//! § Label 18, § Label 2).

use ipc::{IpcMessage, fs_errors, fs_labels, reply};

/// The length of a block of an app's file (`objsig::app::tree::BLOCK_LEN`).
const BLOCK_LEN: u64 = 4096;

/// The bytes each read asks for.
const READ_LEN: u64 = 64;

/// The line of `bundle <path> <block>`:
/// `bundle <path>: block 0 <outcome>, block <block> <outcome>`, each outcome
/// `read` or `refused <code>`, or `bundle <path>: <what failed>`.
pub fn line(args: &[&str]) -> String
{
    let [path, block] = args
    else
    {
        return "leader: usage: bundle <path> <block>".to_owned();
    };
    let Ok(block) = block.parse::<u64>()
    else
    {
        return format!("leader: bundle: not a block: {block}");
    };
    match reads(path, block)
    {
        Ok((first, other)) => format!("bundle {path}: block 0 {first}, block {block} {other}"),
        Err(what) => format!("bundle {path}: {what}"),
    }
}

/// Open `path` in the bundle and read at its block 0 and its block
/// `block`: each read's outcome, or what failed before the reads.
fn reads(path: &str, block: u64) -> Result<(String, String), String>
{
    // SAFETY: `process_info_va` is the address of this process's
    // `ProcessInfo` page, mapped read-only for the process's lifetime once
    // `_start` ran, which it has before `main`.
    let info = unsafe { process_abi::process_info_ref(std::os::seraph::process_info_va()) };
    if info.bundle_cap == 0
    {
        return Err("no bundle".to_owned());
    }
    directory_refused(info.bundle_cap)?;
    let (node, _) = std::os::seraph::namespace_lookup_file(info.bundle_cap, path)
        .map_err(|e| format!("not found: {e}"))?;
    let open = open(node);
    let _ = syscall::cap_delete(node);
    let open = open.map_err(|code| format!("not opened: {code:#x}"))?;
    let outcomes = (read(open, 0), read(open, block.saturating_mul(BLOCK_LEN)));
    close(open);
    Ok(outcomes)
}

/// Whether the server of the directory node `directory` refuses an `FS_OPEN`
/// and an `FS_READ` on it `INVALID_BADGE`, as the protocol has it; what it
/// answered otherwise.
fn directory_refused(directory: u64) -> Result<(), String>
{
    let refused = match open(directory)
    {
        Ok(open) =>
        {
            close(open);
            return Err("its directory opened".to_owned());
        }
        Err(code) => (format!("refused {code:#x}"), read(directory, 0)),
    };
    let wanted = format!("refused {:#x}", fs_errors::INVALID_BADGE);
    if refused == (wanted.clone(), wanted)
    {
        return Ok(());
    }
    let (opened, read) = refused;
    Err(format!("its directory's open {opened}, read {read}"))
}

/// `FS_CLOSE` the open `open` and delete its cap, and what the reply, which
/// carries no capability, delivers.
pub(crate) fn close(open: u64)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(open, &IpcMessage::new(fs_labels::FS_CLOSE), ipc_buf) };
    if let Ok(reply) = &reply
    {
        crate::job::delete_caps(reply);
    }
    let _ = syscall::cap_delete(open);
}

/// `FS_OPEN` on the file node `node` in this process's session with its
/// server, the one std keeps: the open cap, or the reply's code (`u64::MAX`
/// when the session cannot be had or the call fails).
pub(crate) fn open(node: u64) -> Result<u64, u64>
{
    let session = std::os::seraph::fs::session_for(node).map_err(|_| u64::MAX)?;
    let msg = IpcMessage::builder(fs_labels::FS_OPEN).cap(session).build();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(node, &msg, ipc_buf) };
    // A cap the kernel moved has a stale handle here, and the delete is
    // refused; one a failed call left is freed.
    let _ = syscall::cap_delete(session);
    let reply = reply.map_err(|_| u64::MAX)?;
    match (reply.label, reply.caps())
    {
        (fs_errors::SUCCESS, &[open]) => Ok(open),
        (code, caps) =>
        {
            for &cap in caps
            {
                let _ = syscall::cap_delete(cap);
            }
            Err(
                if code == fs_errors::SUCCESS
                {
                    u64::MAX
                }
                else
                {
                    code
                },
            )
        }
    }
}

/// `FS_READ` of [`READ_LEN`] bytes at `offset` on `file`, an open or a node:
/// `read`, or `refused <code>` (`u64::MAX` when the call fails or the reply
/// carries a capability).
fn read(file: u64, offset: u64) -> String
{
    let msg = IpcMessage::builder(fs_labels::FS_READ)
        .word(0, offset)
        .word(1, READ_LEN)
        .build();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the calling thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(file, &msg, ipc_buf) };
    // No reply to it carries a capability; what one delivers is deleted.
    match reply.as_ref().map(reply::capless)
    {
        Ok(Ok(reply)) if reply.label == fs_errors::SUCCESS => "read".to_owned(),
        Ok(Ok(reply)) => format!("refused {:#x}", reply.label),
        Ok(Err(_)) | Err(_) => format!("refused {:#x}", u64::MAX),
    }
}
