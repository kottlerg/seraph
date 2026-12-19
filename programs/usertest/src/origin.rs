// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/usertest/src/origin.rs

//! The session-origin check, run once the testers have run: logd's slot of
//! usertest, the leader of its session, carries the session's origin.
//! `QUERY_SLOTS` on the `logd.query` seed usertest holds lists the slot
//! usertest registered the name `usertest` for with a session reference and
//! not as a service; a slot of the same session marked a service, the view
//! service's; and another of the session not so marked, a child's of
//! usertest, live or retired. `QUERY_ORIGIN` of the reference reads the
//! session's class, the server class sessiond gives a session it starts at
//! boot, and its profile name, `usertest`, the test profile's
//! (services/logd/docs/sinks.md § Session origin).

use ipc::log_labels::Class;
use ipc::log_query::{
    QUERY_OK, SLOT_LIVE, SlotEntry, origin_entry, origin_request, reply_more, reply_status,
    slot_entry, slots_request,
};

use crate::launch::ipc_call;

/// The name usertest registers with logd, and the test profile's name.
const NAME: &[u8] = b"usertest";

/// Every slot of logd's table, live and retired, read through `query`
/// across every `QUERY_SLOTS` page.
fn slots(query: u64) -> Result<Vec<SlotEntry>, String>
{
    let mut entries = Vec::new();
    let mut after = None;
    loop
    {
        let reply = ipc_call(query, &slots_request(after), "QUERY_SLOTS")?;
        if reply_status(reply.label) != QUERY_OK
        {
            return Err(format!("QUERY_SLOTS replied {:#x}", reply.label));
        }
        let mut index = 0usize;
        while let Some(entry) = slot_entry(&reply, index)
        {
            after = Some(entry.cursor());
            entries.push(entry);
            index = index.saturating_add(1);
        }
        if !reply_more(reply.label) || index == 0
        {
            return Ok(entries);
        }
    }
}

/// Check usertest's slot and the origin it names (see the module
/// documentation).
pub fn check() -> Result<(), String>
{
    let query = std::os::seraph::bootstrap_cap("logd.query")
        .ok_or_else(|| "usertest holds no logd.query".to_string())?;
    let entries = slots(query)?;
    let slot = entries
        .iter()
        .find(|entry| entry.name() == NAME && entry.state == SLOT_LIVE)
        .copied()
        .ok_or_else(|| "QUERY_SLOTS lists no live slot named usertest".to_string())?;
    if slot.session == 0
    {
        return Err("usertest's slot has no session reference".to_string());
    }
    if slot.service
    {
        return Err("usertest's slot is shown as a service of its session".to_string());
    }
    let of_session =
        |entry: &&SlotEntry| entry.session == slot.session && entry.badge != slot.badge;
    if !entries.iter().filter(of_session).any(|entry| entry.service)
    {
        return Err("no slot of the session is its view service's".to_string());
    }
    if !entries
        .iter()
        .filter(of_session)
        .any(|entry| !entry.service)
    {
        return Err("no slot of the session is a child's of usertest".to_string());
    }
    let reply = ipc_call(query, &origin_request(slot.session), "QUERY_ORIGIN")?;
    if reply_status(reply.label) != QUERY_OK
    {
        return Err(format!("QUERY_ORIGIN replied {:#x}", reply.label));
    }
    let origin =
        origin_entry(&reply).ok_or_else(|| "QUERY_ORIGIN replied no origin".to_string())?;
    if origin.class != Class::Server
    {
        return Err(format!(
            "the session's class is {:?}, not Server",
            origin.class
        ));
    }
    if origin.profile.as_bytes() != NAME
    {
        return Err(format!(
            "the session's profile is {:?}, not usertest",
            String::from_utf8_lossy(origin.profile.as_bytes())
        ));
    }
    if origin.ended
    {
        return Err("the session's origin reads ended".to_string());
    }
    Ok(())
}
