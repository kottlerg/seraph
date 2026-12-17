// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/session_trust.rs

//! The machine scope of a session's tree (docs/signing.md § Scopes;
//! docs/session-supervision.md): sessiond opens the machine's provisioning
//! statement under the roots image policy admits, has procmgr build the
//! tree's set from its trust directory, creates the leader and the view
//! service on the tree creator, and passes the view service the statement in
//! `INIT`, from which it composes the machine set. The test statement and its
//! machine app are the build's (`svctest_fixtures::statements`); the services
//! layer's image policy admits the build's root for it, and two profiles are
//! led by the machine app: `machine-leader`, which names no set, and
//! `machine-unadmitted`, which names the machine set signed as an image set.
//!
//! An image whose build identity held no machine test root carries no test
//! statement, and the phase is skipped.

use std::time::{Duration, Instant};

use ipc::{procmgr_errors, sessiond_labels as sl, viewd_errors};
use svctest_fixtures::statements::{
    self as fixture, BAD_USAGE, IMAGE_SET, MACHINE_APP, MACHINE_ENTRY, MACHINE_LEADER_ENTRY,
    MACHINE_PROFILE, OLDER, OLDER_SEQUENCE, SEQUENCE, UNADMITTED_PROFILE, UNSIGNED,
};

use super::sessiond::{PROMPT, Session, hold_roots, operator};
use crate::bootstrap::Caps;
use crate::runner::Phase;

/// The phase's name, in its messages and skip lines.
const PHASE: &str = "session_trust";

/// How long the phase waits for a line it expects in the log.
const LOG_WAIT: Duration = Duration::from_secs(5);

/// The test statement's files, by their names in its index.
const STATEMENT_FILES: [&str; 3] = ["index", fixture::SET_NAME, fixture::TRUST_NAME];

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: session_trust_phase,
    }]
}

/// The path of the test statement's file `name`.
fn config_path(name: &str) -> String
{
    format!("{}/{name}", fixture::CONFIG_DIR)
}

/// 1. A session of `machine-leader` is led by the machine app, which its
///    view composes from the machine set: its tree is given the machine
///    root, so procmgr creates the leader, which the build root's store does
///    not seal. Its `/apps` lists the machine app, and its view service
///    resolves the app's entry, reading its seal and manifest from the
///    machine store. viewd logs the set's `sequence` composed.
/// 2. With the older statement in place of the test statement, a session's
///    view refuses its machine set, whose `sequence` is below the one this
///    boot has seen, and logs it; the session's `/apps` lists no app of it.
/// 3. With an unsigned index in place of the test statement's, sessiond logs
///    the statement refused, and the leader of a `machine-unadmitted`
///    session, the same machine app, resolved from an image set, is refused
///    by procmgr: the tree holds no machine root.
/// 4. With a trust file that holds the machine test root for the app and
///    data roles in place of the test statement's, under a signed index that
///    names it alone, procmgr refuses sessiond's `TRUST_EXTEND`
///    `TRUST_REFUSED`, which sessiond logs, and the leader of a
///    `machine-unadmitted` session is refused as in step 3.
///
/// The test statement is put back after each step.
fn session_trust_phase(caps: &Caps)
{
    let index = config_path("index");
    if std::fs::metadata(&index).is_err()
    {
        std::os::seraph::log!(
            "phase={PHASE} skipped: {index} absent: the build's identity holds no machine test root"
        );
        return;
    }
    assert_ne!(caps.logd_query, 0, "{PHASE}: no logd.query seed");
    let operator = operator(caps, PHASE);
    machine_leader(operator, caps.logd_query);
    {
        let _older = Swapped::from(OLDER, &STATEMENT_FILES);
        older_refused(operator, caps.logd_query);
    }
    {
        let _unsigned = Swapped::from(UNSIGNED, &["index"]);
        unadmitted(
            operator,
            caps.logd_query,
            "the machine's statement was refused",
            "the unsigned index",
        );
    }
    {
        let _bad_usage = Swapped::from(BAD_USAGE, &["index", fixture::TRUST_NAME]);
        let refused = format!(
            "the machine's trust was not extended to a session, code {:#x}",
            procmgr_errors::TRUST_REFUSED
        );
        unadmitted(
            operator,
            caps.logd_query,
            &refused,
            "the bad-usage trust file",
        );
    }
}

/// The test statement's files `names`, each replaced by the file of the same
/// name of the refusal statement `name` until the value is dropped, which
/// writes each back.
struct Swapped
{
    held: Vec<(String, Vec<u8>)>,
}

impl Swapped
{
    fn from(name: &str, names: &[&str]) -> Self
    {
        let mut held = Vec::with_capacity(names.len());
        for file in names
        {
            let path = config_path(file);
            let bytes =
                std::fs::read(&path).unwrap_or_else(|e| panic!("{PHASE}: reading {path}: {e}"));
            held.push((path, bytes));
        }
        let swapped = Self { held };
        for file in names
        {
            let source = format!("{}/{name}/{file}", fixture::REFUSALS_DIR);
            let bytes =
                std::fs::read(&source).unwrap_or_else(|e| panic!("{PHASE}: reading {source}: {e}"));
            let path = config_path(file);
            std::fs::write(&path, bytes).unwrap_or_else(|e| panic!("{PHASE}: writing {path}: {e}"));
        }
        swapped
    }
}

impl Drop for Swapped
{
    fn drop(&mut self)
    {
        for (path, bytes) in &self.held
        {
            if let Err(e) = std::fs::write(path, bytes)
            {
                std::os::seraph::log!(error: "phase={PHASE}: writing back {path}: {e}");
            }
        }
    }
}

/// Wait until logd's history holds a line holding `text`; fails the phase
/// after [`LOG_WAIT`].
fn logged(query: u64, text: &str, what: &str)
{
    let started = Instant::now();
    loop
    {
        let history = super::procmgr::logd_history(query, None);
        if history
            .iter()
            .any(|(_, bytes)| bytes.windows(text.len()).any(|w| w == text.as_bytes()))
        {
            return;
        }
        assert!(
            started.elapsed() < LOG_WAIT,
            "{PHASE}: {what}: the log holds no {text:?}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The names the leader of `session` lists in `/apps`.
fn apps_listed(session: &mut Session) -> Vec<String>
{
    session.send("ls /apps", PHASE);
    let listed = session.line_after("ls /apps: ", PHASE);
    listed.split(' ').map(str::to_owned).collect()
}

/// `RESOLVE_APP` of `entry` of `identifier` on `resolver`: its reply label.
fn resolve(resolver: u64, identifier: &str, entry: &str) -> u64
{
    let msg = ipc::viewd_labels::resolve_app_message(identifier.as_bytes(), entry.as_bytes())
        .unwrap_or_else(|| panic!("{PHASE}: no RESOLVE_APP of {identifier} {entry}"));
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(resolver, &msg, ipc_buf) }
        .unwrap_or_else(|e| panic!("{PHASE}: RESOLVE_APP of {identifier} {entry}: {e:?}"));
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    reply.label
}

/// Step 1: the machine app leads a session whose tree is given its root.
fn machine_leader(operator: u64, query: u64)
{
    let mut session = Session::open_profile(operator, MACHINE_PROFILE.as_bytes(), PHASE);
    session.expect(PROMPT, PHASE);
    logged(
        query,
        &format!("machine set of sequence {SEQUENCE} composed"),
        "the machine-led session",
    );
    let apps = apps_listed(&mut session);
    assert!(
        apps.iter().any(|name| name == MACHINE_APP),
        "{PHASE}: the machine-led session's /apps lists {apps:?}"
    );
    let [vfsd, owner, view, resolver] = hold_roots(operator, session.key, PHASE);
    for cap in [vfsd, owner, view]
    {
        let _ = syscall::cap_delete(cap);
    }
    for entry in [MACHINE_ENTRY, MACHINE_LEADER_ENTRY]
    {
        let label = resolve(resolver, MACHINE_APP, entry);
        assert_eq!(
            label,
            viewd_errors::SUCCESS,
            "{PHASE}: RESOLVE_APP of {MACHINE_APP} {entry} replied {label:#x}"
        );
    }
    let _ = syscall::cap_delete(resolver);
    session.close(PHASE);
}

/// Step 2: a set older than the boot has seen composes none of its apps.
fn older_refused(operator: u64, query: u64)
{
    let mut session = Session::open_profile(operator, b"app-leader", PHASE);
    session.expect(PROMPT, PHASE);
    logged(
        query,
        &format!("machine set refused: its sequence {OLDER_SEQUENCE} is below {SEQUENCE}"),
        "the older statement",
    );
    let apps = apps_listed(&mut session);
    assert!(
        !apps.iter().any(|name| name == MACHINE_APP),
        "{PHASE}: under the older statement, /apps lists {apps:?}"
    );
    session.close(PHASE);
}

/// Steps 3 and 4: the machine app, resolved from an image set, is refused as
/// the leader of a session whose tree was given no machine root, and the log
/// holds `line`, sessiond's account of why, under `what`.
fn unadmitted(operator: u64, query: u64, line: &str, what: &str)
{
    match Session::try_open_profile(operator, UNADMITTED_PROFILE.as_bytes(), PHASE)
    {
        Ok(session) =>
        {
            let status = session.end(PHASE);
            panic!(
                "{PHASE}: {what}: a {UNADMITTED_PROFILE} session opened (its leader ended \
                 {status}); its set is {IMAGE_SET}"
            );
        }
        Err((label, code)) =>
        {
            assert!(
                label == sl::CREATE_FAILED && code == procmgr_errors::SIGNATURE_REFUSED,
                "{PHASE}: {what}: OPEN_SESSION of {UNADMITTED_PROFILE} replied {label:#x} \
                 ({code:#x}), not CREATE_FAILED (SIGNATURE_REFUSED)"
            );
        }
    }
    logged(query, line, what);
}
