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
//!   through `vfsd.sessions.test` is refused by vfsd's request gate for the
//!   badge's kind, and every client label but `GET_SWAP_PARTITION` through
//!   `vfsd.swap` for the right it lacks.
//! - `logd_session_minter`: every label of logd's master log endpoint but the
//!   minter's own, the stream labels among them, through
//!   `logd.sessions.test` is refused by logd's request gate for the badge's
//!   kind, and the minter's own with a data word or a capability more than
//!   they take. The minter is no log sender: `QUERY_SLOTS` through
//!   `logd.query` then lists no slot under its badge.

use ipc::log_query::{QUERY_OK, reply_more, reply_status, slot_entry, slots_request};
use ipc::vfsd_labels;

use crate::bootstrap::Caps;
use crate::ipc_util::gate::GateCheck;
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

/// Check vfsd's refusals of its session minter and of a client SEND's label
/// outside its rights (see the module documentation).
fn vfsd_session_minter_phase(caps: &Caps)
{
    let phase = "vfsd_session_minter";
    let gate = |send, seed| {
        assert_ne!(send, 0, "{phase}: no {seed} seed");
        GateCheck {
            table: &vfsd_labels::TABLE,
            send,
            server: "vfsd",
            phase,
        }
    };
    let minter = gate(caps.vfsd_sessions_test, "vfsd.sessions.test");
    let swap = gate(caps.vfsd_swap, "vfsd.swap");
    minter.refuses_wrong_kind(vfsd_labels::GET_SWAP_PARTITION);
    for label in [
        vfsd_labels::MOUNT,
        vfsd_labels::UNMOUNT,
        vfsd_labels::GET_SYSTEM_ROOT_CAP,
    ]
    {
        minter.refuses_wrong_kind(label);
        swap.refuses_missing_right(label);
    }
    std::os::seraph::log!("{phase}: vfsd refused its session minter every client label");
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

/// Check logd's refusals of its session minter (see the module
/// documentation).
fn logd_session_minter_phase(caps: &Caps)
{
    use ipc::log_labels::{LABELS, OPEN_SESSION, RESET_SESSIONS, TABLE};

    let phase = "logd_session_minter";
    assert_ne!(
        caps.logd_sessions_test, 0,
        "{phase}: no logd.sessions.test seed in slot 27"
    );
    assert_ne!(caps.logd_query, 0, "{phase}: no logd.query seed");

    let minter = GateCheck {
        table: &TABLE,
        send: caps.logd_sessions_test,
        server: "logd",
        phase,
    };
    for label in LABELS
    {
        if label == OPEN_SESSION || label == RESET_SESSIONS
        {
            minter.refuses_extra_words(label);
            minter.refuses_extra_caps(label);
        }
        else
        {
            minter.refuses_wrong_kind(label);
        }
    }

    let badges = slot_badges(caps.logd_query, phase);
    assert!(
        !badges.contains(&ipc::log_labels::SESSION_MINTER_TEST_BADGE),
        "{phase}: logd made a slot for its session minter's badge {:#x}",
        ipc::log_labels::SESSION_MINTER_TEST_BADGE
    );
    std::os::seraph::log!(
        "{phase}: logd refused its session minter every other label and made it no slot ({} \
         slots)",
        badges.len()
    );
}
