// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/free/src/main.rs

//! `free`: write the system's memory, total, used, free and deferred, in
//! KiB, from memmgr's `QUERY_POOL_STATUS` reply. Every process holds the
//! memmgr endpoint the call goes to (`ProcessInfo.memmgr_endpoint_cap`).

use std::io::Write;

use cli_support::{EXIT_FAILURE, report, usage};
use free::Pool;

const TOOL: &str = "free";

fn main()
{
    if std::env::args().len() > 1
    {
        usage(TOOL, "");
    }
    let info = std::os::seraph::startup_info();
    #[expect(
        clippy::cast_ptr_alignment,
        reason = "the IPC buffer is a 4 KiB-aligned page"
    )]
    let ipc_buf = info.ipc_buffer.cast::<u64>();
    let msg = ipc::IpcMessage::new(ipc::memmgr_labels::QUERY_POOL_STATUS);
    // SAFETY: ipc_buf is this thread's registered IPC buffer page, which the
    // runtime set up before main; nothing else uses it during the call.
    let pool = match unsafe { ipc::ipc_call(info.memmgr_endpoint, &msg, ipc_buf) }
    {
        Ok(reply) if reply.label == ipc::memmgr_errors::SUCCESS => Pool {
            total: reply.word(0),
            free: reply.word(3),
            deferred: reply.word(4),
        },
        Ok(reply) =>
        {
            report(
                TOOL,
                "memmgr",
                &format!("QUERY_POOL_STATUS refused ({})", reply.label),
            );
            std::process::exit(EXIT_FAILURE);
        }
        Err(e) =>
        {
            report(TOOL, "memmgr", &format!("QUERY_POOL_STATUS failed ({e})"));
            std::process::exit(EXIT_FAILURE);
        }
    };
    let mut out = std::io::stdout().lock();
    if let Err(e) = out
        .write_all(free::render(pool).as_bytes())
        .and_then(|()| out.flush())
    {
        report(TOOL, "stdout", &e);
        std::process::exit(EXIT_FAILURE);
    }
}
