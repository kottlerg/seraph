// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/session_endpoints.rs

//! sessiond's server-session endpoints, a step of the `sessiond_operator`
//! phase (services/sessiond/README.md § Server endpoints).
//!
//! The services layer's `echo-server` profile, a server started at boot,
//! declares the endpoint `echo` with rights 0 and 1, and its leader, the
//! leader fixture, serves it; `echo-client` uses it with right 0, and image
//! policy admits it as a client (`rootfs/system/config/sessiond/tests/`).

use std::time::{Duration, Instant};

use ipc::sessiond_labels::VFSD_ROOT_NAME;
use ipc::stop_labels;

use super::sessiond::{Session, Unstarted};

/// `echo-server`'s rank in the services layer's image policy, by which its
/// session is found among the stop candidates.
const SERVER_RANK: u32 = 9;

/// The profile of the clients svctest opens.
const CLIENT_PROFILE: &[u8] = b"echo-client";

/// The name a client's SEND on `echo` arrives under.
const USED: &str = "echo-server:echo";

/// The name the server's receive side arrives under.
const SERVED: &str = ":echo";

/// How long sessiond may take to revoke a capability once the session or
/// profile it was derived for has ended.
const END_WAIT: Duration = Duration::from_secs(5);

/// - Two sessions of `echo-client` each call `echo`, which the server's
///   leader answers with the caller's badge: the client kind, right 0 alone
///   (the client's `uses` entry), and an identity of each its own, nonzero.
/// - A session of the operator profile, which names no endpoint in `uses`,
///   holds no SEND on `echo` and no receive side.
/// - A copy of a client's SEND that it gave the server is alive while the
///   client runs and dead once its session has ended, as the server finds it.
/// - A stop of `echo-server`'s session, which has no restart, closes its
///   endpoint: the remaining client's SEND is gone, a client opened before
///   and started after is given its vfsd root and no SEND, and a client
///   opened after is given none.
pub(super) fn server_endpoints(operator: u64, send: u64, phase: &str)
{
    let mut first = Session::open_profile(operator, CLIENT_PROFILE, phase);
    let mut second = Session::open_profile(operator, CLIENT_PROFILE, phase);
    let one = identity(&mut first, phase);
    let two = identity(&mut second, phase);
    assert_ne!(
        one, two,
        "{phase}: two clients of {USED} share the identity {one:#x}"
    );

    let mut other = Session::open(operator, phase);
    other.send(&format!("caps {USED} {SERVED}"), phase);
    other.expect(&format!("{USED}=missing {SERVED}=missing"), phase);
    other.close(phase);

    first.send(&format!("give {USED}"), phase);
    let kept = first.line_after(&format!("{USED} kept="), phase);
    assert_eq!(
        probe(&mut second, &kept, phase),
        "alive",
        "{phase}: the kept SEND"
    );
    first.close(phase);
    wait_for(phase, "the ended client's SEND to die", || {
        probe(&mut second, &kept, phase) == "dead"
    });

    let server = super::svcmgr::list_candidates(send, phase)
        .into_iter()
        .find(|c| c.rank == stop_labels::rank_session(SERVER_RANK))
        .map_or_else(
            || panic!("{phase}: no session of profile echo-server"),
            |c| c.key,
        );
    let pending = Unstarted::open(operator, CLIENT_PROFILE, phase);
    let label = super::svcmgr::stop_candidate(send, server);
    assert_eq!(
        label,
        stop_labels::SUCCESS,
        "{phase}: STOP_CANDIDATE(echo-server) replied {label:#x}"
    );
    wait_for(phase, "the closed endpoint's SEND to go", || {
        held_kind(&mut second, phase) == "missing"
    });
    second.close(phase);
    let mut pending = pending.start(operator, phase);
    pending.send(&format!("caps {VFSD_ROOT_NAME} {USED}"), phase);
    pending.expect(
        &format!("{VFSD_ROOT_NAME}=endpoint {USED}=missing creator=gone"),
        phase,
    );
    pending.close(phase);
    let mut late = Session::open_profile(operator, CLIENT_PROFILE, phase);
    assert_eq!(
        held_kind(&mut late, phase),
        "missing",
        "{phase}: a client opened after its server closed holds a SEND"
    );
    late.close(phase);
}

/// The identity of the badge `session`'s leader calls `echo` with, its kind
/// and rights checked.
fn identity(session: &mut Session, phase: &str) -> u64
{
    session.send(&format!("call {USED}"), phase);
    let line = session.line_after(&format!("{USED} identity="), phase);
    let mut words = line.split(' ');
    let identity = words
        .next()
        .and_then(|word| u64::from_str_radix(word.trim_start_matches("0x"), 16).ok())
        .unwrap_or_else(|| panic!("{phase}: no identity in {line:?}"));
    assert_eq!(
        words.collect::<Vec<_>>(),
        ["rights=0x1", "kind=0"],
        "{phase}: the badge of {line:?}"
    );
    assert_ne!(identity, 0, "{phase}: a client's identity is 0");
    identity
}

/// What the server finds of the capability it kept at `kept`: `alive` or
/// `dead`.
fn probe(session: &mut Session, kept: &str, phase: &str) -> String
{
    session.send(&format!("probe {USED} {kept}"), phase);
    session.line_after(&format!("{USED} kept {kept} "), phase)
}

/// The kind of capability `session`'s leader holds under [`USED`].
fn held_kind(session: &mut Session, phase: &str) -> String
{
    session.send(&format!("caps {USED}"), phase);
    let line = session.line_after(&format!("{USED}="), phase);
    line.split(' ').next().unwrap_or_default().to_owned()
}

/// Wait up to [`END_WAIT`] for `done`, failing `phase` on `what`.
fn wait_for(phase: &str, what: &str, mut done: impl FnMut() -> bool)
{
    let started = Instant::now();
    while !done()
    {
        assert!(
            started.elapsed() < END_WAIT,
            "{phase}: waited {END_WAIT:?} for {what}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}
