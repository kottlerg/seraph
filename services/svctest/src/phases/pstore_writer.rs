// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/pstore_writer.rs

//! The `pstore-writer` re-entry role, run by the `pstore-writer` test recipe
//! (`rootfs/system/config/svcmgr/tests/pstore-writer.svc`) that the `pstore-logd`
//! case stages (xtask/README.md § The `pstore-logd` case).
//!
//! The role reads logd's slot table (`QUERY_SLOTS`). With no slot of the
//! previous boot, it logs [`MARKS`] lines, each carrying a nonce it draws,
//! and then the line that counts them, which the case waits for before it
//! makes the kernel fault. With a slot of the previous boot, which logd made
//! for the entries it installed from its persistent store
//! (`services/logd/docs/sinks.md` § Persistent store), it sends pwrmgr
//! `REBOOT`, the orderly end after which the next boot shows none of this
//! one. Every line is at info, so serial shows it whatever the boot's level.

use ipc::log_query::{
    QUERY_OK, SLOT_PREVIOUS, reply_more, reply_status, slot_entry, slots_request,
};

use super::procmgr::try_logd_query_call;

/// The role's argv token, and the display name it logs under
/// ([`crate::reentry::log_name`]).
pub const ROLE: &str = "pstore-writer";

/// How many marked lines the role logs before the case faults the kernel.
pub const MARKS: u32 = 16;

/// The `pstore-writer` role (module documentation). Returns on any other
/// role; on its own it exits, 0 once the marks are logged and 1 on any
/// failure, or ends with the machine's reset.
pub fn reentry_main(role: &str)
{
    if role != ROLE
    {
        return;
    }
    let info = std::os::seraph::startup_info();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let [shutdown, query] = if info.creator_endpoint == 0
    {
        [0, 0]
    }
    else
    {
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer.
        unsafe { ipc::bootstrap::request_slots::<2>(info.creator_endpoint, ipc_buf) }
            .unwrap_or([0, 0])
    };
    if shutdown == 0 || query == 0
    {
        std::os::seraph::log!("seed missing pwrmgr.shutdown={shutdown:#x} logd.query={query:#x}");
        std::process::exit(1);
    }
    let previous = match previous_slots(query)
    {
        Ok(previous) => previous,
        Err(e) =>
        {
            std::os::seraph::log!("slot table read failed: {e}");
            std::process::exit(1);
        }
    };
    if previous == 0
    {
        let nonce = match syscall::random_u64()
        {
            Ok(nonce) => nonce,
            Err(e) =>
            {
                std::os::seraph::log!("nonce draw failed err={e}");
                std::process::exit(1);
            }
        };
        for index in 1..=MARKS
        {
            std::os::seraph::log!("mark index={index} nonce={nonce:#018x}");
        }
        std::os::seraph::log!("marks written count={MARKS} nonce={nonce:#018x}");
        std::process::exit(0);
    }
    std::os::seraph::log!("reboot requested previous_slots={previous}");
    let msg = ipc::IpcMessage::new(ipc::pwrmgr_labels::REBOOT);
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer.
    match unsafe { ipc::ipc_call(shutdown, &msg, ipc_buf) }
    {
        Ok(r) => std::os::seraph::log!("pwrmgr REBOOT answered label={:#x}", r.label),
        Err(e) => std::os::seraph::log!("pwrmgr REBOOT failed err={e}"),
    }
    std::process::exit(1);
}

/// How many slots of the previous boot logd's table holds, read through
/// `query`, a `logd.query` cap, across every `QUERY_SLOTS` page.
fn previous_slots(query: u64) -> Result<usize, String>
{
    let mut previous = 0usize;
    let mut after = None;
    loop
    {
        let reply = try_logd_query_call(query, &slots_request(after))?;
        if reply_status(reply.label) != QUERY_OK
        {
            return Err(format!("QUERY_SLOTS refused, label={:#x}", reply.label));
        }
        let mut index = 0usize;
        while let Some(entry) = slot_entry(&reply, index)
        {
            if entry.state == SLOT_PREVIOUS
            {
                previous = previous.saturating_add(1);
            }
            after = Some(entry.cursor());
            index = index.saturating_add(1);
        }
        if !reply_more(reply.label) || index == 0
        {
            return Ok(previous);
        }
    }
}
