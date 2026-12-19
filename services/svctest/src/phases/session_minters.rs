// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/session_minters.rs

//! The test session minters: `vfsd.sessions.test` and `logd.sessions.test`,
//! each a SEND of its server's session-minter kind (`ipc::badge`) over
//! identity 1, on which each server serves only its session-minter labels
//! (the `vfsd_sessions` and `logd_sessions` phases;
//! services/svcmgr/docs/service-definitions.md § `seed`). Only svctest's
//! recipe seeds them.
//!
//! - `vfsd_session_minter`: every client label of vfsd's service endpoint
//!   through `vfsd.sessions.test` replies `UNAUTHORIZED` with no cap, and
//!   the `MOUNT` it asks for is not made. A client SEND reaches no label
//!   outside its rights:
//!   `GET_SYSTEM_ROOT_CAP` and `GET_SWAP_PARTITION` through `vfsd.mount`, and
//!   `MOUNT` through `vfsd.swap`, reply `UNAUTHORIZED` too.
//! - `logd_session_minter`: logd's query, subscription and sink-control
//!   labels through `logd.sessions.test` reply `QUERY_DENIED`, its flush
//!   `FLUSH_DENIED`, and a well-formed record `RECORD_REJECTED`. The minter is
//!   no log sender: once a name, a line and a record are sent through it,
//!   `QUERY_SLOTS` through `logd.query` lists no slot under its badge.

use ipc::IpcMessage;
use ipc::log_query::{QUERY_DENIED, QUERY_OK, reply_more, reply_status, slot_entry, slots_request};

use super::unmount::{UNFORCED, unmount};
use crate::bootstrap::Caps;
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "vfsd_session_minter",
            run: vfsd_session_minter_phase,
        },
        Phase {
            name: "logd_session_minter",
            run: logd_session_minter_phase,
        },
    ]
}

/// Bound on each call: vfsd and logd answer each of these at once. A test wait
/// bound, for a hang.
const CALL_BOUND_MS: u32 = 5000;

/// Send `msg` on `cap` and return the reply, deleting any cap it carries
/// after counting them.
fn call(cap: u64, msg: &IpcMessage, what: &str) -> (u64, usize)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call_timeout(cap, msg, ipc_buf, CALL_BOUND_MS) }
        .unwrap_or_else(|e| panic!("{what}: call not answered within {CALL_BOUND_MS} ms ({e})"));
    for &held in reply.caps()
    {
        let _ = syscall::cap_delete(held);
    }
    (reply.label, reply.caps().len())
}

/// A path no mount names, which a granted `MOUNT` of the data role would
/// install.
const FRESH: &str = "/svctest-session-minter";

/// A `MOUNT` of the data role at [`FRESH`] (vfs-ipc-interface.md § Label 10).
fn mount_request() -> IpcMessage
{
    IpcMessage::builder(ipc::vfsd_labels::MOUNT)
        .word(0, 1)
        .word(1, FRESH.len() as u64)
        .bytes(2, FRESH.as_bytes())
        .build()
}

/// A request of `label` carrying the current `VFSD_LABELS_VERSION`.
fn versioned(label: u64) -> IpcMessage
{
    IpcMessage::builder(label)
        .word(0, u64::from(ipc::VFSD_LABELS_VERSION))
        .build()
}

/// Assert that `msg` on `cap` replies vfsd's `UNAUTHORIZED` with no cap.
fn assert_vfsd_refuses(cap: u64, msg: &IpcMessage, what: &str)
{
    let phase = "vfsd_session_minter";
    let (label, caps) = call(cap, msg, phase);
    assert_eq!(
        (label, caps),
        (ipc::vfsd_errors::UNAUTHORIZED, 0),
        "{phase}: {what} replied {label:#x} with {caps} caps, not UNAUTHORIZED with none"
    );
}

/// Check vfsd's refusals of its session minter and of a client SEND's label
/// outside its rights (see the module documentation).
fn vfsd_session_minter_phase(caps: &Caps)
{
    let phase = "vfsd_session_minter";
    let minter = caps.vfsd_sessions_test;
    assert_ne!(minter, 0, "{phase}: no vfsd.sessions.test seed in slot 26");
    assert_ne!(caps.vfsd_mount, 0, "{phase}: no vfsd.mount seed");
    assert_ne!(caps.vfsd_swap, 0, "{phase}: no vfsd.swap seed");

    assert_vfsd_refuses(minter, &mount_request(), "MOUNT through vfsd.sessions.test");
    let label = unmount(minter, FRESH, UNFORCED).label;
    assert_eq!(
        label,
        ipc::vfsd_errors::UNAUTHORIZED,
        "{phase}: UNMOUNT through vfsd.sessions.test replied {label:#x}"
    );
    for (label, shown) in [
        (ipc::vfsd_labels::GET_SYSTEM_ROOT_CAP, "GET_SYSTEM_ROOT_CAP"),
        (ipc::vfsd_labels::GET_SWAP_PARTITION, "GET_SWAP_PARTITION"),
    ]
    {
        assert_vfsd_refuses(
            minter,
            &versioned(label),
            &format!("{shown} through vfsd.sessions.test"),
        );
        assert_vfsd_refuses(
            caps.vfsd_mount,
            &versioned(label),
            &format!("{shown} through vfsd.mount"),
        );
    }
    assert_vfsd_refuses(caps.vfsd_swap, &mount_request(), "MOUNT through vfsd.swap");
    assert!(
        std::fs::metadata(FRESH).is_err(),
        "{phase}: {FRESH} exists after the refused MOUNTs"
    );
    std::os::seraph::log!("{phase}: vfsd refused its session minter every client label");
}

/// The name the phase registers through `logd.sessions.test`, which no slot may
/// show.
const MINTER_NAME: &[u8] = b"svctest-session-minter";

/// A stream message of `id` carrying `bytes`, at the info level.
fn stream(id: u64, bytes: &[u8]) -> IpcMessage
{
    use ipc::stream_labels::{LEVEL_INFO, length_bits, level_bits};
    let label = id | length_bits(bytes.len()) | level_bits(LEVEL_INFO);
    IpcMessage::builder(label).bytes(0, bytes).build()
}

/// A request of `label` carrying the current `LOG_LABELS_VERSION`.
fn log_versioned(label: u64) -> IpcMessage
{
    IpcMessage::builder(label)
        .word(0, u64::from(ipc::LOG_LABELS_VERSION))
        .build()
}

/// The badges of every slot logd's table holds, read through `query`, a
/// `logd.query` cap, across every `QUERY_SLOTS` page.
fn slot_badges(query: u64, phase: &str) -> Vec<u64>
{
    let mut badges = Vec::new();
    let mut after = None;
    loop
    {
        let reply = super::procmgr::logd_query_call(query, &slots_request(after));
        assert_eq!(
            reply_status(reply.label),
            QUERY_OK,
            "{phase}: QUERY_SLOTS through logd.query refused, label={:#x}",
            reply.label
        );
        let mut index = 0usize;
        while let Some(entry) = slot_entry(&reply, index)
        {
            badges.push(entry.badge);
            after = Some(entry.cursor());
            index = index.saturating_add(1);
        }
        if !reply_more(reply.label) || index == 0
        {
            return badges;
        }
    }
}

/// A builder of one request message.
type Request = fn() -> IpcMessage;

/// Check logd's refusals of its session minter (see the module
/// documentation).
fn logd_session_minter_phase(caps: &Caps)
{
    use ipc::log_labels::{LOG_SUBSCRIBE, QUERY_HISTORY, SINK_SET};
    use ipc::stream_labels::{RECORD_REJECTED, STREAM_BYTES, STREAM_RECORD, STREAM_REGISTER_NAME};

    let phase = "logd_session_minter";
    let minter = caps.logd_sessions_test;
    assert_ne!(minter, 0, "{phase}: no logd.sessions.test seed in slot 27");
    assert_ne!(caps.logd_query, 0, "{phase}: no logd.query seed");

    // Each request is built inside the loop, so the frame holds one message
    // at a time.
    let requests: [(Request, &str); 5] = [
        (|| slots_request(None), "QUERY_SLOTS"),
        (|| log_versioned(QUERY_HISTORY), "QUERY_HISTORY"),
        (|| log_versioned(LOG_SUBSCRIBE), "LOG_SUBSCRIBE"),
        (|| ipc::log_control::list_request(0), "SINK_LIST"),
        (|| log_versioned(SINK_SET), "SINK_SET"),
    ];
    for (request, shown) in requests
    {
        let (label, _) = call(minter, &request(), phase);
        assert_eq!(
            reply_status(label),
            QUERY_DENIED,
            "{phase}: {shown} through logd.sessions.test replied {label:#x}"
        );
    }
    let flush = ipc::log_flush::request(None, ipc::log_flush::Flush::Barrier);
    let (label, _) = call(minter, &flush, phase);
    assert_eq!(
        label,
        ipc::log_flush::FLUSH_DENIED,
        "{phase}: LOG_FLUSH through logd.sessions.test replied {label:#x}"
    );

    let (label, _) = call(minter, &stream(STREAM_REGISTER_NAME, MINTER_NAME), phase);
    assert_eq!(label, 0, "{phase}: STREAM_REGISTER_NAME replied {label:#x}");
    let (label, _) = call(
        minter,
        &stream(STREAM_BYTES, b"session minter line\n"),
        phase,
    );
    assert_eq!(label, 0, "{phase}: STREAM_BYTES replied {label:#x}");
    let record = ipc::log_record::RecordWriter::new(format_args!("session minter record"));
    let (label, _) = call(minter, &stream(STREAM_RECORD, record.as_bytes()), phase);
    assert_eq!(
        label, RECORD_REJECTED,
        "{phase}: a well-formed STREAM_RECORD through logd.sessions.test replied {label:#x}"
    );

    let badges = slot_badges(caps.logd_query, phase);
    assert!(
        !badges.contains(&ipc::log_labels::SESSION_MINTER_TEST_BADGE),
        "{phase}: logd made a slot for its session minter's badge {:#x}",
        ipc::log_labels::SESSION_MINTER_TEST_BADGE
    );
    std::os::seraph::log!(
        "{phase}: logd refused its session minter every label and made it no slot ({} slots)",
        badges.len()
    );
}
