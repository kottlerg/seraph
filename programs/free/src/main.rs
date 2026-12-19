// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/free/src/main.rs

//! `free`: write memmgr's coarse pool status, the memory-pressure level,
//! whether the draw room is open and whether memmgr evicts for a short
//! committed draw, from its `QUERY_PRESSURE` reply. Every process holds the
//! memmgr endpoint the call goes to (`ProcessInfo.memmgr_endpoint_cap`), and
//! memmgr serves the label on every process's badge.

use std::io::Write;

use cli_support::{EXIT_FAILURE, report, usage};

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
    let msg = ipc::IpcMessage::new(ipc::memmgr_labels::QUERY_PRESSURE);
    // SAFETY: ipc_buf is this thread's registered IPC buffer page, which the
    // runtime set up before main; nothing else uses it during the call.
    let status = match unsafe { ipc::ipc_call(info.memmgr_endpoint, &msg, ipc_buf) }
    {
        Ok(reply) if reply.label == ipc::memmgr_errors::SUCCESS =>
        {
            match ipc::memmgr_labels::decode_pressure(reply.words())
            {
                Some(status) => status,
                None =>
                {
                    report(TOOL, "memmgr", &"QUERY_PRESSURE reply malformed");
                    std::process::exit(EXIT_FAILURE);
                }
            }
        }
        Ok(reply) =>
        {
            report(
                TOOL,
                "memmgr",
                &format!("QUERY_PRESSURE refused ({})", reply.label),
            );
            std::process::exit(EXIT_FAILURE);
        }
        Err(e) =>
        {
            report(TOOL, "memmgr", &format!("QUERY_PRESSURE failed ({e})"));
            std::process::exit(EXIT_FAILURE);
        }
    };
    let mut out = std::io::stdout().lock();
    if let Err(e) = out
        .write_all(free::render(status).as_bytes())
        .and_then(|()| out.flush())
    {
        report(TOOL, "stdout", &e);
        std::process::exit(EXIT_FAILURE);
    }
}
