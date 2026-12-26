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
//! layer's image policy admits the build's root for it, and three profiles
//! are led by the machine app: `machine-leader`, which names no set,
//! `machine-unadmitted`, which names the machine set signed as an image set,
//! and `machine-excluded`, which names that set too and whose `trust` rule
//! excludes the machine scope. A fourth, `system-trust`, is led by the leader
//! fixture's app and trusts the system scope alone. A leader's `identity`
//! shows the scope its tree gives its app's root and the root's label
//! (services/procmgr/docs/ipc-interface.md § Label 40: `QUERY_IDENTITY`).
//!
//! An image whose build identity held no machine test root carries no test
//! statement, and the phase is skipped.

use std::time::{Duration, Instant};

use ipc::{procmgr_errors, sessiond_labels as sl, viewd_errors};
use svctest_fixtures::apps::LEADER_APP;
use svctest_fixtures::statements::{
    self as fixture, BAD_USAGE, BUILD_ROOT_LABEL, EXCLUDED_PROFILE, IMAGE_SET, MACHINE_APP,
    MACHINE_ENTRY, MACHINE_LEADER_ENTRY, MACHINE_PROFILE, OLDER, OLDER_SEQUENCE, SEQUENCE,
    SYSTEM_TRUST_PROFILE, TRUST_LABEL, UNADMITTED_PROFILE, UNSIGNED,
};

use super::sessiond::{PROMPT, Session, hold_roots, operator};
use crate::bootstrap::Caps;
use crate::put_back::PutBack;
use crate::runner::Phase;

/// The phase's name, in its messages and skip lines.
const PHASE: &str = "session_trust";

/// How long the phase waits for a line it expects in the log.
const LOG_WAIT: Duration = Duration::from_secs(5);

/// The test statement's files, by their names in its index.
pub(super) const STATEMENT_FILES: [&str; 3] = ["index", fixture::SET_NAME, fixture::TRUST_NAME];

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
///    machine store. viewd logs the set's `sequence` composed. Its
///    `/commands` lists the app's entry, and the leader's identity names the
///    machine scope and the trust file's label.
/// 2. With the older statement in place of the test statement, sessiond
///    refuses it, its `sequence` below that of the statement step 1's session
///    ran on, though no statement is applied yet, and logs it: a session's
///    `/apps` lists no app of its machine set, and the leader of a
///    `machine-unadmitted` session is refused as in step 3, since its trust
///    roots reach no tree.
/// 3. With an unsigned index in place of the test statement's, sessiond logs
///    the statement refused, and the leader of a `machine-unadmitted`
///    session, the same machine app, listed by an image set, is refused: the
///    tree holds no machine root, so the view refuses the app's row and does
///    not resolve it.
/// 4. With a trust file that holds the machine test root for the app and
///    data roles in place of the test statement's, under a signed index that
///    names it alone, procmgr refuses sessiond's `TRUST_EXTEND`
///    `TRUST_REFUSED`, which sessiond logs, and the leader of a
///    `machine-unadmitted` session is refused as in step 3.
/// 5. With the test statement admitted, the leader of a `machine-excluded`
///    session is refused the same way: its profile's `trust` rule excludes
///    the machine scope, so its tree is given no machine root.
/// 6. A `system-trust` session, whose sets list the leader fixture's app and
///    the machine app, lists the first and not the second in `/apps` and
///    `/commands`, a lookup of the machine app finds nothing, and its view
///    service does not resolve it. The leader's identity names the system
///    scope and the boot store's label.
///
/// The test statement is put back after each step ([`Swapped`]), and each line
/// a step expects is one logged since the step began ([`Since`]).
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
        let _older = Swapped::from(PHASE, OLDER, &STATEMENT_FILES);
        older_refused(operator, caps.logd_query);
    }
    {
        let _unsigned = Swapped::from(PHASE, UNSIGNED, &["index"]);
        unadmitted(
            operator,
            caps.logd_query,
            "the machine's statement was refused",
            "the unsigned index",
        );
    }
    {
        let _bad_usage = Swapped::from(PHASE, BAD_USAGE, &["index", fixture::TRUST_NAME]);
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
    excluded(operator, caps.logd_query);
    system_trust(operator, caps.logd_query);
}

/// The test statement's files `names`, each replaced by the file of the same
/// name of the refusal statement `name` until the value is dropped or the run
/// fails ([`PutBack`]); a failure fails `phase`.
pub(super) struct Swapped
{
    _put_back: PutBack,
}

impl Swapped
{
    pub(super) fn from(phase: &'static str, name: &str, names: &[&str]) -> Self
    {
        let put_back = PutBack::new(phase);
        for file in names
        {
            put_back.keep(config_path(file));
        }
        for file in names
        {
            let source = format!("{}/{name}/{file}", fixture::REFUSALS_DIR);
            let bytes =
                std::fs::read(&source).unwrap_or_else(|e| panic!("{phase}: reading {source}: {e}"));
            let path = config_path(file);
            std::fs::write(&path, bytes).unwrap_or_else(|e| panic!("{phase}: writing {path}: {e}"));
        }
        Self {
            _put_back: put_back,
        }
    }
}

/// The part of logd's history logged after one point of a phase. A step takes
/// it before it does what it expects a line of, so a line an earlier step or
/// phase had logged does not stand in for the step's own.
#[derive(Clone, Copy)]
pub(super) struct Since
{
    query: u64,
    /// The newest entry at the point, by its logd-wide sequence number;
    /// `None` when the history held none.
    newest: Option<u64>,
}

impl Since
{
    /// What logd, read through `query`, holds after now.
    pub(super) fn now(query: u64) -> Self
    {
        let mut newest = None;
        super::procmgr::logd_history_each(query, None, |entry| {
            newest = Some(entry.seq);
            false
        });
        Self { query, newest }
    }

    /// Wait until a line logged since the point holds `text`; fails `phase`
    /// after [`LOG_WAIT`].
    pub(super) fn logged(self, phase: &str, text: &str, what: &str)
    {
        let started = Instant::now();
        loop
        {
            let mut found = false;
            super::procmgr::logd_history_each(self.query, None, |entry| {
                if self.newest.is_some_and(|newest| entry.seq <= newest)
                {
                    return false;
                }
                found = entry
                    .bytes
                    .windows(text.len())
                    .any(|w| w == text.as_bytes());
                !found
            });
            if found
            {
                return;
            }
            assert!(
                started.elapsed() < LOG_WAIT,
                "{phase}: {what}: the log holds no {text:?} of this step"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// The names the leader of `session` lists in the directory `dir`.
fn listed(session: &mut Session, dir: &str) -> Vec<String>
{
    session.send(&format!("ls {dir}"), PHASE);
    let listed = session.line_after(&format!("ls {dir}: "), PHASE);
    listed.split(' ').map(str::to_owned).collect()
}

/// The names the leader of `session` lists in `/apps`.
fn apps_listed(session: &mut Session) -> Vec<String>
{
    listed(session, "/apps")
}

/// Assert the leader of `session` answers `identity` with `want`: its
/// app's identifier and entry, the scope its tree gives the app's root and
/// the root's label.
fn expect_identity(session: &mut Session, want: &str, what: &str)
{
    session.send("identity", PHASE);
    let answered = session.line_after("identity: ", PHASE);
    assert_eq!(
        answered.trim_end(),
        want,
        "{PHASE}: the identity of the {what} leader"
    );
}

/// The line the view service logs when it refuses the machine app's row of
/// the image set [`IMAGE_SET`] in a session whose tree holds no machine root.
fn untrusted_line() -> String
{
    format!("{IMAGE_SET}: {MACHINE_APP} refused: this session does not trust its root")
}

/// Assert an `OPEN_SESSION` of `profile`, led by the machine app, fails, as
/// `why` says: its view service, whose tree holds no machine root, refuses
/// the app's row, logs it, and answers the leader's `RESOLVE_APP`
/// `NOT_FOUND`, which `CREATE_FAILED` carries.
fn refused_leader(operator: u64, query: u64, profile: &str, why: &str)
{
    let since = Since::now(query);
    match Session::try_open_profile(operator, profile.as_bytes(), PHASE)
    {
        Ok(session) =>
        {
            let status = session.end(PHASE);
            panic!(
                "{PHASE}: a {profile} session opened {why} (its leader ended {status}); its set \
                 is {IMAGE_SET}"
            );
        }
        Err((label, code)) =>
        {
            assert!(
                label == sl::CREATE_FAILED && code == viewd_errors::NOT_FOUND,
                "{PHASE}: OPEN_SESSION of {profile} {why} replied {label:#x} ({code:#x}), not \
                 CREATE_FAILED (NOT_FOUND)"
            );
        }
    }
    since.logged(PHASE, &untrusted_line(), why);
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
    let since = Since::now(query);
    let mut session = Session::open_profile(operator, MACHINE_PROFILE.as_bytes(), PHASE);
    session.expect(PROMPT, PHASE);
    since.logged(
        PHASE,
        &format!("machine set of sequence {SEQUENCE} composed"),
        "the machine-led session",
    );
    let apps = apps_listed(&mut session);
    assert!(
        apps.iter().any(|name| name == MACHINE_APP),
        "{PHASE}: the machine-led session's /apps lists {apps:?}"
    );
    let commands = listed(&mut session, "/commands");
    assert!(
        commands.iter().any(|name| name == MACHINE_ENTRY),
        "{PHASE}: the machine-led session's /commands lists {commands:?}"
    );
    expect_identity(
        &mut session,
        &format!("{MACHINE_APP} {MACHINE_LEADER_ENTRY} machine {TRUST_LABEL}"),
        "machine-led",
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

/// Step 2: a statement older than one a session of this boot ran on gives a
/// session neither its machine set nor its trust roots.
fn older_refused(operator: u64, query: u64)
{
    let since = Since::now(query);
    let mut session = Session::open_profile(operator, b"app-leader", PHASE);
    session.expect(PROMPT, PHASE);
    since.logged(PHASE, &older_line(), "the older statement");
    let apps = apps_listed(&mut session);
    assert!(
        !apps.iter().any(|name| name == MACHINE_APP),
        "{PHASE}: under the older statement, /apps lists {apps:?}"
    );
    session.close(PHASE);
    unadmitted(operator, query, &older_line(), "the older statement");
}

/// The line sessiond logs when it refuses the older statement.
fn older_line() -> String
{
    format!("the machine's statement of sequence {OLDER_SEQUENCE} is below one applied")
}

/// Steps 2 to 4: the machine app, listed by an image set, is refused as the
/// leader of a session whose tree was given no machine root, and the log
/// holds `line`, sessiond's account of why, under `what`.
fn unadmitted(operator: u64, query: u64, line: &str, what: &str)
{
    let since = Since::now(query);
    refused_leader(operator, query, UNADMITTED_PROFILE, &format!("with {what}"));
    since.logged(PHASE, line, what);
}

/// Step 5: the machine app is refused as the leader of a session whose
/// `trust` rule excludes the machine scope, with the statement admitted.
fn excluded(operator: u64, query: u64)
{
    refused_leader(
        operator,
        query,
        EXCLUDED_PROFILE,
        "with the machine scope excluded",
    );
}

/// Step 6: a session that trusts the system scope alone lists none of the
/// machine app, whose root only the machine scope gives.
fn system_trust(operator: u64, query: u64)
{
    let since = Since::now(query);
    let mut session = Session::open_profile(operator, SYSTEM_TRUST_PROFILE.as_bytes(), PHASE);
    session.expect(PROMPT, PHASE);
    since.logged(PHASE, &untrusted_line(), "the system-trust session");
    let apps = apps_listed(&mut session);
    assert!(
        apps.iter().any(|name| name == LEADER_APP) && !apps.iter().any(|name| name == MACHINE_APP),
        "{PHASE}: the system-trust session's /apps lists {apps:?}"
    );
    let commands = listed(&mut session, "/commands");
    assert!(
        !commands.iter().any(|name| name == MACHINE_ENTRY),
        "{PHASE}: the system-trust session's /commands lists {commands:?}"
    );
    let path = format!("/apps/{MACHINE_APP}");
    session.send(&format!("look {path}"), PHASE);
    let looked = session.line_after(&format!("look {path}: "), PHASE);
    assert_eq!(
        looked.trim_end(),
        "NotFound",
        "{PHASE}: a lookup of {path} in the system-trust session"
    );
    expect_identity(
        &mut session,
        &format!("{LEADER_APP} leader system {BUILD_ROOT_LABEL}"),
        "system-trust",
    );
    let [vfsd, owner, view, resolver] = hold_roots(operator, session.key, PHASE);
    for cap in [vfsd, owner, view]
    {
        let _ = syscall::cap_delete(cap);
    }
    let label = resolve(resolver, MACHINE_APP, MACHINE_ENTRY);
    assert_eq!(
        label,
        viewd_errors::NOT_FOUND,
        "{PHASE}: RESOLVE_APP of {MACHINE_APP} {MACHINE_ENTRY} in the system-trust session \
         replied {label:#x}"
    );
    let _ = syscall::cap_delete(resolver);
    session.close(PHASE);
}
