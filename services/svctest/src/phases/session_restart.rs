// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/session_restart.rs

//! A restart of sessiond itself (services/sessiond/README.md § Server
//! endpoints).
//!
//! The phase records the keys of the sessions sessiond lists as stop
//! candidates, then kills sessiond through the debug authority, as
//! `logd_restart` kills logd, and waits for svcmgr's restart of it
//! (`restart = on_failure`), for as long as the restart makes progress
//! (`super::progress`). The next instance holds none of the older
//! sessions: their keys are no longer listed among its stop candidates, it
//! starts the `app-server`, `revoke-server` and `owner-server` sessions
//! again at boot, though the first instance had closed `app-server`, its
//! restart spent, and a new `keep-client` session's call of `app-server:echo`
//! is answered with an identity other than the one the first instance's
//! answered with (`session_servers::keep_across_restart`).

use ipc::stop_labels;

use super::session_endpoints::identity;
use super::sessiond::Session;
use crate::bootstrap::Caps;
use crate::runner::Phase;

/// The phase that kills sessiond; see [`super::all`] for its place.
pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: "sessiond_restart",
        run: sessiond_restart_phase,
    }]
}

/// The phase's name in a failure.
const PHASE: &str = "sessiond_restart";

/// sessiond's process name: the first word of its recipe's `argv`.
const SESSIOND_NAME: &[u8] = b"sessiond";

/// svcmgr's line once it has restarted sessiond
/// (`services/svcmgr/src/restart.rs`).
const RESTARTED_LINE: &[u8] = b"service restarted: sessiond";

/// `app-server`'s rank in the services layer's image policy.
const APP_SERVER_RANK: u32 = 10;

/// `revoke-server`'s rank in the services layer's image policy.
const REVOKE_SERVER_RANK: u32 = 11;

/// `owner-server`'s rank in the services layer's image policy.
const OWNER_SERVER_RANK: u32 = 12;

/// The profile of the client svctest opens.
const CLIENT_PROFILE: &[u8] = b"keep-client";

/// The name the client's SEND on `echo` arrives under.
const USED: &str = "app-server:echo";

/// The bit every session key carries, and no job key
/// (services/sessiond/docs/ipc-interface.md § Names).
const SESSION_KEY_BIT: u64 = 1 << 63;

/// The boot profiles whose sessions the next instance starts again.
const BOOT_AGAIN: [&str; 3] = ["app-server", "revoke-server", "owner-server"];

/// The key of the session of rank `rank`, if one is listed through `send`.
fn key_of(send: u64, rank: u32) -> Option<u64>
{
    super::svcmgr::list_candidates(send, PHASE)
        .into_iter()
        .find(|c| c.rank == stop_labels::rank_session(rank))
        .map(|c| c.key)
}

/// Kill sessiond and check its next instance (see the module documentation).
fn sessiond_restart_phase(caps: &Caps)
{
    let authority = caps.debug_authority;
    assert_ne!(authority, 0, "{PHASE}: no debug authority");
    assert_ne!(caps.logd_query, 0, "{PHASE}: no logd.query seed");
    let operator = super::sessiond::operator(caps, PHASE);
    let before = super::session_servers::keep_identity();
    assert_ne!(
        before, 0,
        "{PHASE}: sessiond_operator recorded no identity of keep-client"
    );
    let send = super::sessiond::stop_send(caps, PHASE);
    let older: Vec<u64> = super::svcmgr::list_candidates(send, PHASE)
        .into_iter()
        .map(|c| c.key)
        .filter(|key| key & SESSION_KEY_BIT != 0)
        .collect();
    assert!(
        !older.is_empty(),
        "{PHASE}: sessiond lists no session before the kill"
    );
    let _ = syscall::cap_delete(send);

    let killed = super::crash::badge_named(authority, SESSIOND_NAME)
        .unwrap_or_else(|| panic!("{PHASE}: LIST_PROCESSES lists no sessiond"));
    let killed_us = super::oom::elapsed_us();
    super::process_kill::kill(authority, killed, "sessiond", PHASE);
    super::logd_restart::await_line_after(caps.logd_query, RESTARTED_LINE, killed_us, PHASE);
    for profile in BOOT_AGAIN
    {
        let line = format!("of profile {profile} started at boot");
        super::logd_restart::await_line_after(caps.logd_query, line.as_bytes(), killed_us, PHASE);
    }

    super::sessiond::forget_interface();
    let send = super::sessiond::stop_send(caps, PHASE);
    let listed = super::svcmgr::list_candidates(send, PHASE);
    assert!(
        older.iter().all(|key| listed.iter().all(|c| c.key != *key)),
        "{PHASE}: the next instance lists a session of the first"
    );
    for (profile, rank) in [
        ("app-server", APP_SERVER_RANK),
        ("revoke-server", REVOKE_SERVER_RANK),
        ("owner-server", OWNER_SERVER_RANK),
    ]
    {
        assert!(
            key_of(send, rank).is_some(),
            "{PHASE}: the next instance lists no session of profile {profile}"
        );
    }
    let _ = syscall::cap_delete(send);

    let mut client = Session::open_profile(operator, CLIENT_PROFILE, PHASE);
    let after = identity(&mut client, USED, PHASE);
    client.close(PHASE);
    assert_ne!(
        after, before,
        "{PHASE}: a client of the next instance's app-server is answered with the recorded identity"
    );
    std::os::seraph::log!("{PHASE}: sessiond restarted and its boot servers started again");
}
