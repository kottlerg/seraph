// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/ipc_util/mod.rs

//! Raw-IPC helpers shared across phase modules.
//!
//! Each helper wraps one wire-level transaction in a typed signature
//! so phases can express intent without restating the message-builder
//! and reply-decoder boilerplate.

pub mod fs;
pub mod gate;
pub mod ns;
pub mod time;

/// Send procmgr `msg` through `target`, asking again while procmgr refuses it
/// `procmgr_errors::BUSY` (`ipc::procmgr_busy::call`, with no deadline), and
/// return its answer: the call of every svctest request procmgr may refuse so,
/// apart from a phase that checks the refusal itself.
///
/// The caps `msg` names are the caller's as after `ipc::ipc_call` when no
/// refusal came. After one, the request's caps are those the last refusal
/// carried back: the caller's handles are stale, and a cap the last attempt
/// did not move to procmgr is deleted here.
pub fn procmgr_call(target: u64, msg: &ipc::IpcMessage) -> Result<ipc::IpcMessage, i64>
{
    let mut sent = *msg;
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let reply = unsafe {
        ipc::procmgr_busy::call(
            target,
            &mut sent,
            std::os::seraph::current_ipc_buf(),
            || None,
        )
    };
    for &cap in sent.caps()
    {
        if !msg.caps().contains(&cap)
        {
            let _ = syscall::cap_delete(cap);
        }
    }
    reply
}
