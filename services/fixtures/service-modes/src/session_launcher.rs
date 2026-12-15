// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fixtures/service-modes/src/session_launcher.rs

//! The session-launcher test fixture: a supervised service created with a session
//! creator, which relays every request on its service endpoint to procmgr
//! through it (services/fixtures/service-modes/README.md#session-launcher).
//!
//! svcmgr delivers the service endpoint of the name the recipe provides,
//! `ipc::session_launcher_labels::NAME`, in bootstrap slot 0, and the session
//! creator its recipe's `session_creator = yes` asks for in the slot after
//! it. svctest's `procmgr_app_create` phase starts an app's hidden entry
//! through the fixture, which the session creator's `HIDDEN_ENTRY` right
//! admits, and sends a label the kind does not serve, which procmgr's request
//! gate refuses.

use ipc::{IpcMessage, session_launcher_labels as launcher};

/// Bytes of stack the fixture touches at start, below its loop's frame.
const STACK_TOUCH_BYTES: usize = 16 * 1024;

pub fn main() -> !
{
    std::os::seraph::log::register_name(b"session-launcher");
    let info = std::os::seraph::startup_info();
    #[expect(
        clippy::cast_ptr_alignment,
        reason = "the IPC buffer page is 4 KiB-aligned"
    )]
    let ipc_buf = info.ipc_buffer.cast::<u64>();
    // Slot 0 is the service endpoint; the recipe seeds nothing and takes no
    // authority cap, so the session creator follows.
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let [service, session_creator] =
        unsafe { ipc::bootstrap::request_slots::<2>(info.creator_endpoint, ipc_buf) }
            .unwrap_or([0; 2]);
    if service == 0 || session_creator == 0
    {
        std::os::seraph::log!(
            error: "no endpoint (service {}, session creator {})",
            service != 0,
            session_creator != 0
        );
        syscall::thread_exit();
    }
    std::os::seraph::thread::touch_stack::<STACK_TOUCH_BYTES>();
    std::os::seraph::log!("serving");
    serve(service, session_creator, ipc_buf)
}

/// [`ipc::recv_guard::RecvGuard`] hook of the fixture's receive loop: log
/// the first failure of a streak and the fatal one.
fn recv_diag(stage: ipc::recv_guard::RecvFailureStage, err: i64)
{
    match stage
    {
        ipc::recv_guard::RecvFailureStage::First =>
        {
            std::os::seraph::log!(warn: "ipc_recv failing, err={err}");
        }
        ipc::recv_guard::RecvFailureStage::Fatal =>
        {
            std::os::seraph::log!(error: "ipc_recv wedged, err={err}");
        }
    }
}

/// Relay each request on `service` to procmgr through `session_creator` and
/// reply procmgr's reply, or [`launcher::RELAY_FAILED`] when the call failed.
fn serve(service: u64, session_creator: u64, ipc_buf: *mut u64) -> !
{
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_diag);
    loop
    {
        // SAFETY: ipc_buf is the registered IPC buffer page.
        let msg = match unsafe { ipc::ipc_recv(service, ipc_buf) }
        {
            Ok(msg) =>
            {
                guard.on_success();
                msg
            }
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        // SAFETY: ipc_buf is the registered IPC buffer page.
        let reply = match unsafe { ipc::ipc_call(session_creator, &msg, ipc_buf) }
        {
            Ok(reply) =>
            {
                // A cap the call moved has a stale handle, whose delete
                // fails; one a refused transfer left here is freed. A slot
                // the reply's caps took is no request cap's any more
                // (docs/ipc-design.md § Message Format).
                for &cap in msg.caps()
                {
                    if !reply.caps().contains(&cap)
                    {
                        let _ = syscall::cap_delete(cap);
                    }
                }
                reply
            }
            Err(e) =>
            {
                std::os::seraph::log!(warn: "relay of label {:#x} failed, err={e}", msg.label);
                for &cap in msg.caps()
                {
                    let _ = syscall::cap_delete(cap);
                }
                IpcMessage::new(launcher::RELAY_FAILED)
            }
        };
        // SAFETY: ipc_buf is the registered IPC buffer page.
        if unsafe { ipc::ipc_reply(&reply, ipc_buf) }.is_err()
        {
            // The caller is gone, or the transfer was refused: procmgr's
            // caps are still here.
            for &cap in reply.caps()
            {
                let _ = syscall::cap_delete(cap);
            }
        }
    }
}
