// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/session_servers.rs

//! sessiond's server sessions that are led by an app, a step of the
//! `sessiond_operator` phase (services/sessiond/README.md § Server endpoints).
//!
//! The services layer's `app-server` profile is a server started at boot,
//! restarted once, whose leader is the server fixture's app
//! (`test.seraph.server`) and which admits `keep-client` to its endpoint
//! `echo` by its own `clients`; `keep-client` uses it with right 0
//! (`rootfs/system/config/sessiond/tests/`). Its endpoint originals are kept
//! over a restart, so a client's SEND reaches the next session. What one
//! client asks of the leader takes neither its job places nor its `CSpace`,
//! and a leader whose receive keeps failing ends.
//!
//! The `revoke-server` profile renews its endpoint originals at each restart
//! (`endpoint_restart = revoke`), so `revoke-client`'s leader holds a
//! resolver under the endpoint's name and resolves a SEND on it, which the
//! next restart revokes.
//!
//! A phase that fills memory takes a [`ServersUp`] first, the wait for the
//! servers an earlier fill had stopped.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ipc::{IpcMessage, procmgr_errors, procmgr_labels, stop_labels};

use super::session_endpoints::identity;
use super::sessiond::Session;
use crate::bootstrap::Caps;
use crate::thread_util::parked_syscall;

/// `app-server`'s rank in the services layer's image policy, by which its
/// session is found among the stop candidates.
const SERVER_RANK: u32 = 10;

/// The profile of the client svctest opens.
const CLIENT_PROFILE: &[u8] = b"keep-client";

/// The name the client's SEND on `echo` arrives under.
const USED: &str = "app-server:echo";

/// How long sessiond may take to start the server's session again after a
/// stop.
const RESTART_WAIT: Duration = Duration::from_secs(5);

/// How long sessiond may take to start `owner-server`'s or
/// `revoke-server`'s session again after a stop, or `owner-server`'s once
/// `/data/owners` is mounted again: its 10 s backoff, which a restart due
/// when the mount returns still waits out, and the start.
const OWNER_RESTART_WAIT: Duration = Duration::from_secs(20);

/// `revoke-server`'s rank in the services layer's image policy.
const REVOKE_RANK: u32 = 11;

/// The profile of `revoke-server`'s client svctest opens.
const REVOKE_CLIENT: &[u8] = b"revoke-client";

/// The name the client's resolver for `revoke-server`'s `echo` arrives
/// under, and the name its leader calls the SEND it resolves by.
const REVOKE_USED: &str = "revoke-server:echo";

/// What the server's leader finds of its own view, as `app-server`'s profile
/// and image grants bound it: `files`, an ask the grants leave out, is not
/// listed at `/` and a lookup of it finds nothing, and `temp`, an ask they
/// grant, is found.
const SERVER_VIEW: &str = "view listed=0 files=not-found temp=found";

/// What `app-server`'s leader answers the requests its gate refuses on a
/// client's badge, by the `refused` command
/// (services/fixtures/leader/README.md § Behaviour).
const SERVER_REFUSALS: &str = "refused unserved=UnknownLabel no-word=WordCount \
                               extra-word=WordCount no-cap=CapCount extra-cap=CapCount deleted=1";

/// The `job` commands one client makes: one over the jobs a view service holds
/// at once (`JOBS_MAX` of `services/viewd/compose/src/jobs/mod.rs`, 16), so a
/// leader that took a job place for each would refuse the last.
const JOB_CALLS: u32 = 17;

/// What `app-server`'s leader answers each of [`JOB_CALLS`].
const JOB_RESOLVED: &str = "job resolve=0x0";

/// The capabilities the server fixture keeps for its clients
/// (services/fixtures/leader/README.md § Behaviour); one more is refused.
const KEPT_MAX: u32 = 16;

/// The slots `keep-client`'s leader is left with by calls whose replies carry
/// a capability it did not ask for, and by calls that fail with one of its own
/// in the message: none.
const NO_LEAKS: &str = "leaks gift=0 give=0 extra-cap=0";

/// The identity `keep-client`'s call of `app-server:echo` was answered with,
/// which the `sessiond_restart` phase compares a later instance's with.
static KEEP_IDENTITY: AtomicU64 = AtomicU64::new(0);

/// The identity [`keep_across_restart`] recorded; 0 when it has not run.
pub(super) fn keep_identity() -> u64
{
    KEEP_IDENTITY.load(Ordering::Relaxed)
}

/// `owner-server`'s rank in the services layer's image policy.
const OWNER_RANK: u32 = 12;

/// How long sessiond may take to log a charge or a hold.
const OWNERS_WAIT: Duration = Duration::from_secs(10);

/// What sessiond logs when a stop of `owner-server`'s session is charged to
/// its restarts, before `(<n> restarts left)`.
const OWNER_CHARGED: &str = "profile owner-server restarts in ";

/// What sessiond logs when `owner-server`'s session ended with the loss of
/// `/data/owners`, before `(<n> restarts left)`: its restart is held, not
/// charged.
const OWNER_HELD: &str =
    "profile owner-server restarts once /data/owners is mounted again, uncharged ";

/// A client of `app-server` calls `echo`; a stop of the server's session,
/// which has restarts left and keeps its endpoint originals, is followed by a
/// session under a new key, and the same client's SEND, called again, is
/// answered with the same identity.
pub(super) fn keep_across_restart(operator: u64, send: u64, phase: &str)
{
    let mut client = Session::open_profile(operator, CLIENT_PROFILE, phase);
    let before = identity(&mut client, USED, phase);
    let first = server_key(send, phase)
        .unwrap_or_else(|| panic!("{phase}: no session of profile app-server"));
    let label = super::svcmgr::stop_candidate(send, first);
    assert_eq!(
        label,
        stop_labels::SUCCESS,
        "{phase}: STOP_CANDIDATE(app-server) replied {label:#x}"
    );
    let started = Instant::now();
    while server_key(send, phase).is_none_or(|key| key == first)
    {
        assert!(
            started.elapsed() < RESTART_WAIT,
            "{phase}: app-server's session did not start again in {RESTART_WAIT:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let after = identity(&mut client, USED, phase);
    assert_eq!(
        after, before,
        "{phase}: the client's identity changed across the server's restart"
    );
    KEEP_IDENTITY.store(after, Ordering::Relaxed);
    client.close(phase);
}

/// A client of `app-server` asks the server's leader what its view holds:
/// only what the profile's asks and the image grants allow
/// ([`SERVER_VIEW`]); and to resolve its own app on a job badge it mints,
/// which its view service answers from the server session's view, as often as
/// the client asks ([`JOB_CALLS`]). It then sends the leader each request its
/// gate refuses on a client's badge ([`SERVER_REFUSALS`]), gives it more
/// capabilities than it keeps ([`KEPT_MAX`]), and is left with no capability
/// by a reply that carries one or by a call that fails ([`NO_LEAKS`]).
pub(super) fn server_view(operator: u64, phase: &str)
{
    let mut client = Session::open_profile(operator, CLIENT_PROFILE, phase);
    client.send(&format!("view {USED}"), phase);
    client.expect(&format!("{USED} {SERVER_VIEW}"), phase);
    // Defect caught: a view service that takes its launches' state again to
    // read a server session's holdings, and so never answers.
    // And a leader that takes a job place for each request.
    for call in 1..=JOB_CALLS
    {
        client.send(&format!("job {USED}"), phase);
        let resolved = client.line_after(&format!("{USED} "), phase);
        assert_eq!(
            resolved, JOB_RESOLVED,
            "{phase}: app-server's leader resolved its own app on a job badge otherwise at \
             request {call}"
        );
    }
    client.send(&format!("refused {USED}"), phase);
    let refused = client.line_after(&format!("{USED} "), phase);
    assert_eq!(
        refused, SERVER_REFUSALS,
        "{phase}: app-server's gate answered a request it refuses otherwise"
    );
    for index in 0..KEPT_MAX
    {
        client.send(&format!("give {USED}"), phase);
        client.expect(&format!("{USED} kept={index}\n"), phase);
    }
    // Defect caught: a server whose CSpace a client fills.
    client.send(&format!("give {USED}"), phase);
    let past = client.line_after(&format!("{USED} "), phase);
    assert_eq!(
        past, "refused 0x1",
        "{phase}: app-server's leader answered a capability past the {KEPT_MAX} it keeps otherwise"
    );
    client.send(&format!("leaks {USED}"), phase);
    let left = client.line_after(&format!("{USED} "), phase);
    assert_eq!(
        left, NO_LEAKS,
        "{phase}: calls of keep-client's leader left it capabilities"
    );
    client.close(phase);
}

/// A leader whose endpoint loop cannot receive (its `wedge` command, which runs
/// the loop the servers run) ends with `EXIT_RECV_WEDGE`, and its session with
/// it, so a server's restart follows, whose session takes the calls that wait
/// on the endpoint sessiond kept.
pub(super) fn wedged_server_ends(operator: u64, phase: &str)
{
    let mut session = Session::open(operator, phase);
    session.send("wedge", phase);
    // Defect caught: a loop that parks its thread on a failed receive, which
    // leaves the process alive and holding the endpoint. That leader reads
    // the `exit` once `wedge` gives up, and ends with status 0.
    let status = session.end(phase);
    assert_eq!(
        status.code(),
        Some(ipc::recv_guard::EXIT_RECV_WEDGE.cast_signed()),
        "{phase}: a leader that cannot receive ended with {status}"
    );
}

/// A client of `revoke-server` resolves a SEND on `echo` and calls it; a
/// stop of the server's session, whose profile renews its endpoints, is
/// followed by a session under a new key, the client's SEND from before it
/// is gone, and a SEND resolved again is answered under a new identity.
pub(super) fn revoke_and_resolve(operator: u64, send: u64, phase: &str)
{
    let mut client = Session::open_profile(operator, REVOKE_CLIENT, phase);
    client.send(&format!("resolve {REVOKE_USED}"), phase);
    client.expect(&format!("{REVOKE_USED} resolved"), phase);
    let before = identity(&mut client, REVOKE_USED, phase);
    let first = server_key_of(send, REVOKE_RANK, phase)
        .unwrap_or_else(|| panic!("{phase}: no session of profile revoke-server"));
    let label = super::svcmgr::stop_candidate(send, first);
    assert_eq!(
        label,
        stop_labels::SUCCESS,
        "{phase}: STOP_CANDIDATE(revoke-server) replied {label:#x}"
    );
    let started = Instant::now();
    while server_key_of(send, REVOKE_RANK, phase).is_none_or(|key| key == first)
    {
        assert!(
            started.elapsed() < OWNER_RESTART_WAIT,
            "{phase}: revoke-server's session did not start again in {OWNER_RESTART_WAIT:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    client.send(&format!("call {REVOKE_USED}"), phase);
    let stale = client.line_after(&format!("{REVOKE_USED} "), phase);
    assert!(
        stale.starts_with("failed"),
        "{phase}: the SEND resolved before revoke-server's restart answered {stale:?}"
    );
    client.send(&format!("resolve {REVOKE_USED}"), phase);
    client.expect(&format!("{REVOKE_USED} resolved"), phase);
    let after = identity(&mut client, REVOKE_USED, phase);
    assert_ne!(
        after, before,
        "{phase}: the SEND resolved after revoke-server's restart kept the identity {before:#x}"
    );
    client.close(phase);
}

/// The boot servers that start again after every stop a run makes, by profile
/// name and rank. Each other boot profile of the services layer has no restart,
/// or one, which the `sessiond_operator` phase spends.
const RESTARTING: [(&str, u32); 2] = [("revoke-server", REVOKE_RANK), ("owner-server", OWNER_RANK)];

/// How long [`ServersUp::await_all`] waits: [`OWNER_RESTART_WAIT`], with room
/// for a start beside the load of the phase before. A test wait bound.
const SERVERS_WAIT: Duration = Duration::from_secs(60);

/// Shows that every server of [`RESTARTING`] ran when it was made. What fills
/// memmgr's pool takes one (`super::swap::Hog`, `super::oom`'s fill through
/// memhog, `super::crashd_hold`'s filler, `super::swapd`'s write-out), and spends it. A
/// hog spends it when it is made, so nothing checks the hog's later fills: a
/// phase that fills to the floor again after it held memory critical, where
/// oomd may have stopped the servers, must wait again first.
///
/// oomd stops the boot servers in a phase that holds memory critical for its
/// grace, and sessiond starts each again 10 s later, once the level it reads is
/// below critical. A fill that begins between that read and the leader's first
/// grant leaves the leader no page for its heap: its runtime logs a `FATAL:`
/// line, which fails the boot.
pub(super) struct ServersUp(());

impl ServersUp
{
    /// Wait, up to [`SERVERS_WAIT`], until sessiond lists a session of each
    /// server and no leader is still starting. Logs how long it waited when
    /// that did not hold at once.
    pub(super) fn await_all(caps: &Caps, phase: &str) -> Self
    {
        assert_ne!(caps.debug_authority, 0, "{phase}: no debug authority");
        let send = super::sessiond::stop_send(caps, phase);
        let started = Instant::now();
        let mut waited = false;
        while let Some(missing) = not_up(send, caps.debug_authority, phase)
        {
            assert!(
                started.elapsed() < SERVERS_WAIT,
                "{phase}: {missing} did not run in {SERVERS_WAIT:?}: the fill would race its start"
            );
            waited = true;
            std::thread::sleep(Duration::from_millis(50));
        }
        let _ = syscall::cap_delete(send);
        if waited
        {
            std::os::seraph::log!(
                "{phase}: boot servers up again after {} ms",
                started.elapsed().as_millis()
            );
        }
        Self(())
    }

    /// Use the wait up: what takes one by value calls this.
    pub(super) fn spend(self)
    {
        let Self(()) = self;
    }
}

/// The first of what [`ServersUp::await_all`] waits for that is not up: a
/// server sessiond lists no session of, or else a leader still starting.
fn not_up(send: u64, authority: u64, phase: &str) -> Option<&'static str>
{
    RESTARTING
        .iter()
        .find(|&&(_, rank)| server_key_of(send, rank, phase).is_none())
        .map(|&(name, _)| name)
        .or_else(|| {
            // An app leader is created without argv, so its name is empty, as
            // is that of a service whose recipe states no argv.
            super::crash::badges_named(authority, b"")
                .into_iter()
                .any(|process| starting(authority, process, phase))
                .then_some("a session's leader")
        })
}

/// Whether `process` may still be making its heap: its main thread runs, or
/// waits in an IPC call, the one syscall a runtime blocks in until its heap is
/// made. A leader with no stdin then parks for good
/// (`services/fixtures/leader`), and a service waits for its work. `false` for
/// a process that refuses the attach: one that has ended since it was listed,
/// or one that has declared itself undebuggable, which no leader here does.
fn starting(authority: u64, process: u64, phase: &str) -> bool
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let call = |msg: &IpcMessage| {
        // SAFETY: ipc_buf is the registered IPC buffer.
        unsafe { ipc::ipc_call(authority, msg, ipc_buf) }
            .unwrap_or_else(|e| panic!("{phase}: call of label {} failed: {e:?}", msg.label))
    };
    let reply = call(
        &IpcMessage::builder(procmgr_labels::ATTACH_PROCESS)
            .word(0, process)
            .word(1, 0)
            .build(),
    );
    if reply.label != procmgr_errors::SUCCESS
    {
        return false;
    }
    // The main thread's cap comes first.
    let starting = reply
        .caps()
        .first()
        .and_then(|&main| parked_syscall(main))
        .is_none_or(|(nr, _)| nr == syscall_abi::SYS_IPC_CALL);
    for &thread in reply.caps()
    {
        let _ = syscall::cap_delete(thread);
    }
    let _ = call(
        &IpcMessage::builder(procmgr_labels::DETACH_PROCESS)
            .word(0, process)
            .build(),
    );
    starting
}

/// The key of `app-server`'s session, if one is listed.
fn server_key(send: u64, phase: &str) -> Option<u64>
{
    server_key_of(send, SERVER_RANK, phase)
}

/// The key of the session of rank `rank`, if one is listed through `send`.
fn server_key_of(send: u64, rank: u32, phase: &str) -> Option<u64>
{
    super::svcmgr::list_candidates(send, phase)
        .into_iter()
        .find(|c| c.rank == stop_labels::rank_session(rank))
        .map(|c| c.key)
}

/// The restarts left that the newest line of logd's history holding `prefix`
/// and stamped at or after `after_us` states, read every 100 ms until one is
/// there, within [`OWNERS_WAIT`].
fn restarts_left(caps: &Caps, prefix: &str, after_us: u64, phase: &str) -> u32
{
    let started = Instant::now();
    loop
    {
        let found = super::procmgr::logd_history_with(caps.logd_query, None, |entry| {
            (entry.us >= after_us)
                .then(|| left_of(entry.bytes, prefix.as_bytes()))
                .flatten()
        })
        .into_iter()
        .flatten()
        .next();
        if let Some(left) = found
        {
            return left;
        }
        assert!(
            started.elapsed() < OWNERS_WAIT,
            "{phase}: sessiond logged no {prefix:?} line in {OWNERS_WAIT:?}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The `<n>` of `... (<n> restarts left)` in `line`, when it holds `prefix`.
fn left_of(line: &[u8], prefix: &[u8]) -> Option<u32>
{
    let at = line.windows(prefix.len()).position(|w| w == prefix)?;
    let rest = line.get(at.checked_add(prefix.len())?..)?;
    let open = rest.iter().position(|&b| b == b'(')?;
    let digits = rest.get(open.checked_add(1)?..)?;
    let end = digits.iter().position(|b| !b.is_ascii_digit())?;
    let tail = digits.get(end..)?;
    if !tail.starts_with(b" restarts left)")
    {
        return None;
    }
    std::str::from_utf8(digits.get(..end)?).ok()?.parse().ok()
}

/// Stop `owner-server`'s session, a stop charged to its restarts, and wait
/// for the next; the restarts left that sessiond logged for the stop.
pub(super) fn owner_server_charged(caps: &Caps, phase: &str) -> u32
{
    let send = super::sessiond::stop_send(caps, phase);
    let first = server_key_of(send, OWNER_RANK, phase)
        .unwrap_or_else(|| panic!("{phase}: no session of profile owner-server"));
    let stopped_us = super::oom::elapsed_us();
    let label = super::svcmgr::stop_candidate(send, first);
    assert_eq!(
        label,
        stop_labels::SUCCESS,
        "{phase}: STOP_CANDIDATE(owner-server) replied {label:#x}"
    );
    let left = restarts_left(caps, OWNER_CHARGED, stopped_us, phase);
    let started = Instant::now();
    while server_key_of(send, OWNER_RANK, phase).is_none_or(|key| key == first)
    {
        assert!(
            started.elapsed() < OWNER_RESTART_WAIT,
            "{phase}: owner-server's session did not start again in {OWNER_RESTART_WAIT:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = syscall::cap_delete(send);
    left
}

/// After the forced unmount that ended `owner-server`'s session, sessiond's
/// line that its restart is held until `/data/owners` is mounted again,
/// uncharged: the restarts left are `left`, those of its last charged stop
/// ([`owner_server_charged`]), stamped at or after `after_us`.
pub(super) fn owner_server_held(caps: &Caps, left: u32, after_us: u64, phase: &str)
{
    let held = restarts_left(caps, OWNER_HELD, after_us, phase);
    assert_eq!(
        held, left,
        "{phase}: owner-server's restart held at the loss of /data/owners was charged"
    );
}

/// After `/data/owners` is mounted again, `owner-server`'s held restart
/// starts a session, listed under the profile's rank within
/// [`OWNER_RESTART_WAIT`].
pub(super) fn owner_server_restarts(caps: &Caps, phase: &str)
{
    let send = super::sessiond::stop_send(caps, phase);
    let started = Instant::now();
    while server_key_of(send, OWNER_RANK, phase).is_none()
    {
        assert!(
            started.elapsed() < OWNER_RESTART_WAIT,
            "{phase}: no session of profile owner-server in {OWNER_RESTART_WAIT:?} once \
             /data/owners was mounted again"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    let _ = syscall::cap_delete(send);
}
