// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/app_create.rs

//! procmgr's create of a process from an app's entry
//! (`procmgr_labels::CREATE_FROM_APP`, services/procmgr/docs/ipc-interface.md
//! § Label 39) and the identity it records (`QUERY_IDENTITY`, § Label 40),
//! on the fixtures set's apps, whose program is `program-modes`'s `app`
//! mode (services/fixtures/program-modes/README.md § app).
//!
//! The phase names each app by its row in the fixtures set, verified in the
//! configuration role, and passes the store directory the row's seal hash
//! names, as a launcher does (`super::app_read`). A create's reply carries
//! the child's launcher handle alone (`procmgr_labels::LAUNCHER_HANDLE`), and
//! the phase shows what it is refused: the labels of a process handle it does
//! not carry, a label whose right it lacks, and a `NARROW` past its rights.
//! An app child starts once a view installer has committed its view, and
//! runs with the caps that view holds alone (docs/process-lifecycle.md
//! § Creation from an App): the phase creates each child it starts through
//! the host of a `job-leader` session (`super::job_leader`), which has the
//! session's view service launch it into the host's job, so the child runs
//! in a launch view (services/viewd/docs/launch.md). A child that creates
//! apps in turn calls svctest, its creator, for the store directories it
//! creates from, and launches its own children through the job badge its
//! view grants it (`viewd.job`).
//!
//! The session's leader, the fixtures set's hidden entry, which sessiond
//! starts on its session creator (`procmgr_labels::SESSION_CREATOR`), whose
//! `HIDDEN_ENTRY` right admits it, reports that identity to procmgr; from
//! svctest's own creator, the create flag that asks for the kind is refused
//! on `CREATE_FROM_APP`. Through the `session-launcher` fixture, a holder of
//! the kind that relays each request to procmgr on it
//! (`ipc::session_launcher_labels`), the phase shows a label the kind does
//! not serve refused by the gate, and the view installer's refusals that
//! only a holder of the kind reaches; under a set that does not stage the
//! fixture, those checks are skipped.

use ipc::badge::Rights;
use ipc::gate::Refusal;
use ipc::{IpcMessage, procmgr_errors, procmgr_labels, viewd_errors, viewd_labels};
use objsig::app::{Set, store};
use std::os::seraph::process::ArgvEnvCap;
use std::os::seraph::{current_ipc_buf, namespace_lookup_dir, root_dir_cap, startup_info};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use svctest_fixtures::apps::{
    APP_FIXTURES, AppDefect, HIDDEN_APP, HIDDEN_ENTRY, IDENTITY_APP, IDENTITY_ENTRY,
    INTERPRETER_APP, INTERPRETER_ENTRY, PREFIXED_APP, PREFIXED_ENTRY, SCRIPT_APP, SCRIPT_ENTRY,
    SECOND_APP, SECOND_ENTRY, SECOND_PROGRAM, SHOWN_ENTRY, needs_fixture_chain,
};

use svctest_fixtures::Fixture;

use super::app_read::{App, DIRECTORY_RIGHTS, directory_path, evict_seal_cache, fixtures_set, row};
use super::app_view::{View, Views};
use super::fixtures;
use super::job_leader::{Host, JobLeader, LAUNCH_REFUSED};
use super::procmgr::{SPAWN_TARGET_PATH, SessionStall, expect_create, spawn_target_file};
use crate::bootstrap::Caps;
use crate::runner::Phase;

/// The phase's name, in its skip lines.
const PHASE: &str = "procmgr_app_create";

/// The first argument of every child's argv, before its mode.
const ARGV0: &str = "program-modes";

/// A seal path no fixture's seal lists.
const UNLISTED: &str = "bin/not-in-the-seal";

/// The badge of the creator endpoint SEND a create gives a child that calls
/// its creator (`super::interrupt`'s `job` children, and a child that asks
/// for store directories).
const CREATOR_BADGE: u64 = 0xA9;

/// The label of a child's call for the store directories it creates from,
/// which the answer carries in order (services/fixtures/program-modes/src/app.rs).
pub(super) const DIRECTORIES: u64 = 9;

/// The label of a child's call before it creates from its bundle, which the
/// answer gives once procmgr's seal cache holds no root of its app's seal
/// (services/fixtures/program-modes/src/app.rs).
const BUNDLE_READY: u64 = 11;

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: procmgr_app_create_phase,
    }]
}

/// An app of the fixtures set and the entry the phase creates from it.
#[derive(Clone, Copy)]
pub(super) struct Launch<'a>
{
    pub(super) app: App,
    pub(super) identifier: &'a str,
    pub(super) entry: &'a str,
}

impl Launch<'_>
{
    /// The request's target: the entry of the app the row names.
    pub(super) fn target(&self) -> procmgr_labels::AppTarget<'_>
    {
        procmgr_labels::AppTarget::Entry {
            pin: self.app.pin,
            seal_hash: self.app.seal_hash,
            identifier: self.identifier.as_bytes(),
            entry: self.entry.as_bytes(),
        }
    }
}

/// Send `CREATE_FROM_APP` of `target` in the directory of `app`, with the
/// label flags `flags`, the directory of `interpreter` when given, and an
/// argv of [`ARGV0`] and `args`; procmgr's reply. The caps the request
/// carries are gone afterwards, whatever the outcome.
pub(super) fn create_app(
    app: &App,
    target: &procmgr_labels::AppTarget<'_>,
    flags: u64,
    interpreter: Option<&App>,
    args: &[&str],
) -> Reply
{
    create_app_with(app, target, flags, interpreter, None, args)
}

/// [`create_app`], with `creator`, when given, the child's creator endpoint.
pub(super) fn create_app_with(
    app: &App,
    target: &procmgr_labels::AppTarget<'_>,
    flags: u64,
    interpreter: Option<&App>,
    creator: Option<&Creator>,
    args: &[&str],
) -> Reply
{
    create_app_at(
        startup_info().procmgr_endpoint,
        app,
        target,
        (flags, interpreter, creator),
        args,
    )
}

/// [`create_app_with`], the request sent through `endpoint`: procmgr's, or
/// one that relays it to procmgr (`ipc::session_launcher_labels`).
pub(super) fn create_app_at(
    endpoint: u64,
    app: &App,
    target: &procmgr_labels::AppTarget<'_>,
    (flags, interpreter, creator): (u64, Option<&App>, Option<&Creator>),
    args: &[&str],
) -> Reply
{
    let lookup = |app: &App| {
        let path = directory_path(app);
        namespace_lookup_dir(root_dir_cap(), &path, DIRECTORY_RIGHTS)
            .unwrap_or_else(|e| panic!("{PHASE}: look up {path}: {e}"))
    };
    create_app_in(
        endpoint,
        (lookup(app), interpreter.map(lookup)),
        target,
        (flags, creator),
        args,
    )
}

/// [`create_app_at`], from the directory caps `directory` and
/// `interpreter`, which it deletes: store directories, or the view
/// service's trees of the apps.
fn create_app_in(
    endpoint: u64,
    (directory, interpreter): (u64, Option<u64>),
    target: &procmgr_labels::AppTarget<'_>,
    (flags, creator): (u64, Option<&Creator>),
    args: &[&str],
) -> Reply
{
    let mut blob = format!("{ARGV0}\0");
    for arg in args
    {
        blob.push_str(arg);
        blob.push('\0');
    }
    let count = u64::try_from(args.len().saturating_add(1)).expect("an argv count fits a u64");
    let argv_env = ArgvEnvCap::new(blob.as_bytes(), count, b"", 0)
        .unwrap_or_else(|e| panic!("{PHASE}: building an argv cap failed ({e:?})"))
        .expect("a nonempty argv builds a cap");
    let own = if matches!(target, procmgr_labels::AppTarget::OwnProgram { .. })
    {
        procmgr_labels::CREATE_APP_OWN_PROGRAM
    }
    else
    {
        0
    };
    let label = procmgr_labels::CREATE_FROM_APP | procmgr_labels::CREATE_ARGV_ENV | own | flags;
    let builder = IpcMessage::builder(label).words(0, &argv_env.header_words());
    let builder = procmgr_labels::with_app_target(builder, label, target)
        .unwrap_or_else(|| panic!("{PHASE}: {target:?} does not encode"));
    let creator_send = creator.map(Creator::send);
    let caps: Vec<u64> = [
        Some(directory),
        interpreter,
        creator_send,
        Some(argv_env.cap()),
    ]
    .into_iter()
    .flatten()
    .collect();
    let reply = send(
        endpoint,
        &caps.iter().fold(builder, |b, &cap| b.cap(cap)).build(),
    );
    // A cap the call moved has a stale handle, whose delete fails, and one a
    // failed call or a refused transfer left here is freed
    // (docs/ipc-design.md § Message Format).
    for cap in [Some(directory), interpreter, creator_send]
        .into_iter()
        .flatten()
    {
        let _ = syscall::cap_delete(cap);
    }
    argv_env.settle(reply.as_ref().map_or(0, |r| r.label));
    reply
        .unwrap_or_else(|e| panic!("{PHASE}: CREATE_FROM_APP of {target:?}: ipc_call failed ({e})"))
}

/// What procmgr answered a request: its label, its data words and the caps
/// it carried.
pub(super) struct Reply
{
    label: u64,
    words: Vec<u64>,
    caps: Vec<u64>,
}

impl Reply
{
    /// procmgr's reply label.
    pub(super) fn label(&self) -> u64
    {
        self.label
    }

    /// The caps the reply carried.
    pub(super) fn caps(&self) -> &[u64]
    {
        &self.caps
    }

    /// The request gate's refusal the reply carries, if it is one.
    fn refusal(&self) -> Option<Refusal>
    {
        let mut msg = IpcMessage::builder(self.label);
        for (i, &word) in self.words.iter().enumerate()
        {
            msg = msg.word(i, word);
        }
        ipc::gate::refusal_of(&msg.build())
    }
}

/// Send the create `msg` to procmgr through `endpoint`
/// (`crate::ipc_util::procmgr_call`); its answer, or the call's error.
fn send(endpoint: u64, msg: &IpcMessage) -> Result<Reply, i64>
{
    crate::ipc_util::procmgr_call(endpoint, msg).map(|reply| Reply {
        label: reply.label,
        words: reply.words().to_vec(),
        caps: reply.caps().to_vec(),
    })
}

/// Assert `reply` refused the create `what` with `want` and carries no
/// child.
fn expect_refused(reply: &Reply, want: u64, what: &str)
{
    assert_eq!(
        reply.label, want,
        "{PHASE}: {what}: procmgr replied {}, not {want}",
        reply.label
    );
    assert!(
        reply.caps().is_empty(),
        "{PHASE}: {what}: the refusal carried caps"
    );
}

/// The launcher handle of the child `reply` created (`what`, for the
/// messages): the reply's one cap, no capability of the child's threads.
pub(super) fn created(reply: &Reply, what: &str) -> u64
{
    assert!(
        reply.label != LAUNCH_REFUSED,
        "{PHASE}: the view service refused the launch of {what}, code {:#x}",
        reply.words.first().copied().unwrap_or_default()
    );
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "{PHASE}: CREATE_FROM_APP of {what} refused"
    );
    match reply.caps()
    {
        &[handle] => handle,
        other => panic!(
            "{PHASE}: CREATE_FROM_APP of {what} replied {} caps, not its launcher handle alone",
            other.len()
        ),
    }
}

/// An endpoint a child calls its creator on, and a SEND on it badged
/// [`CREATOR_BADGE`] that a create gives the child, with GRANT for a child
/// that passes caps on its calls ([`Creator::granting`]).
pub(super) struct Creator
{
    endpoint: u64,
    rights: u64,
}

impl Creator
{
    pub(super) fn new() -> Self
    {
        Self {
            endpoint: std::os::seraph::create_endpoint()
                .unwrap_or_else(|| panic!("{PHASE}: creating a creator endpoint failed")),
            rights: syscall::RIGHTS_EP_SEND,
        }
    }

    /// A creator whose SEND carries GRANT, so the child's calls may move
    /// caps to the phase.
    pub(super) fn granting() -> Self
    {
        let mut creator = Self::new();
        creator.rights = syscall::RIGHTS_EP_SEND_GRANT;
        creator
    }

    /// The endpoint, which the phase receives the child's calls on.
    pub(super) fn endpoint(&self) -> u64
    {
        self.endpoint
    }

    /// A SEND on the endpoint for one create, which the create moves.
    pub(super) fn send(&self) -> u64
    {
        syscall::cap_derive_badge(self.endpoint, self.rights, CREATOR_BADGE)
            .unwrap_or_else(|e| panic!("{PHASE}: deriving a creator SEND failed ({e})"))
    }
}

impl Drop for Creator
{
    fn drop(&mut self)
    {
        let _ = syscall::cap_delete(self.endpoint);
    }
}

/// The exit reason of the child `handle` once it has exited; `None` while it
/// lives.
pub(super) fn exit_reason(handle: u64) -> Option<u64>
{
    let query = IpcMessage::new(procmgr_labels::QUERY_PROCESS);
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(handle, &query, current_ipc_buf()) }.ok()?;
    (reply.label == procmgr_errors::SUCCESS && reply.word(0) == ipc::procmgr_process_state::EXITED)
        .then(|| reply.word(1))
}

/// Destroy the child `reply` created (`what`), unstarted, and delete the
/// reply's caps.
fn discard(reply: &Reply, what: &str)
{
    let handle = created(reply, what);
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let destroyed = unsafe {
        ipc::ipc_call(
            handle,
            &IpcMessage::new(procmgr_labels::DESTROY_PROCESS),
            current_ipc_buf(),
        )
    };
    assert!(
        destroyed.is_ok_and(|reply| reply.label == procmgr_errors::SUCCESS),
        "{PHASE}: DESTROY_PROCESS of {what}"
    );
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// Start the child `reply` created through the host, launched already, run
/// it to its exit, assert it exited 0, and delete the reply's caps.
pub(super) fn run(reply: &Reply, what: &str)
{
    run_serving(reply, what, None);
}

/// [`run`], for a child that calls `creator` for its store directories
/// ([`DIRECTORIES`]) once started: the answer carries those of `apps`, in
/// order.
fn run_with_directories(reply: &Reply, what: &str, creator: &Creator, apps: &[&App])
{
    run_serving(reply, what, Some((creator, apps)));
}

/// [`run`], for a child that creates from its bundle once started: its call
/// on `creator` ([`BUNDLE_READY`]) is answered once procmgr's seal cache
/// holds no root of the seal of `app`, its own app.
fn run_from_bundle(reply: &Reply, what: &str, creator: &Creator, app: &App)
{
    run_answering(reply, what, || answer_bundle_ready(creator, app, what));
}

/// The body of [`run`] and [`run_with_directories`].
fn run_serving(reply: &Reply, what: &str, directories: Option<(&Creator, &[&App])>)
{
    run_answering(reply, what, || {
        if let Some((creator, apps)) = directories
        {
            answer_directories(creator, apps, what);
        }
    });
}

/// Start the child `reply` created, have `answer` answer its calls, run it
/// to its exit, assert it exited 0, and delete the reply's caps.
fn run_answering(reply: &Reply, what: &str, answer: impl FnOnce())
{
    let handle = created(reply, what);
    super::budget::expect_reply(
        handle,
        &IpcMessage::new(procmgr_labels::START_PROCESS),
        procmgr_errors::SUCCESS,
        &format!("START_PROCESS of {what}"),
    );
    answer();
    let reason = super::budget::finish(handle, what);
    assert_eq!(reason, 0, "{PHASE}: {what} exited with reason {reason:#x}");
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// [`run`], for a child svctest created outside the `job-leader` session:
/// have the `session-launcher` fixture install `view` for it
/// (`super::app_view`) before its start, answer its call for store
/// directories on `creator`, those of `apps`, when given, and release the
/// view's grant once it exits. Under a set that stages the fixture not,
/// destroy the child unstarted and log the skip.
pub(super) fn run_in_view(
    views: Views,
    reply: &Reply,
    what: &str,
    view: View<'_>,
    directories: Option<(&Creator, &[&App])>,
)
{
    if views.launcher().is_none()
    {
        Views::skip(PHASE, what);
        discard(reply, what);
        return;
    }
    let installed = views.install(created(reply, what), view, PHASE, what);
    run_serving(reply, what, directories);
    views.release(installed, PHASE, what);
}

/// Receive the call for store directories ([`DIRECTORIES`]) the child
/// `what` makes on `creator`, and answer it with the store directories of
/// `apps`, in order.
pub(super) fn answer_directories(creator: &Creator, apps: &[&App], what: &str)
{
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let msg = unsafe { ipc::ipc_recv_timeout(creator.endpoint(), current_ipc_buf(), 10_000) }
        .unwrap_or_else(|e| panic!("{PHASE}: {what}: the child never called ({e})"));
    assert_eq!(
        msg.label, DIRECTORIES,
        "{PHASE}: {what}: the child called with label {}, not for its directories",
        msg.label
    );
    for &cap in msg.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    let directories: Vec<u64> = apps
        .iter()
        .map(|app| {
            let path = directory_path(app);
            namespace_lookup_dir(root_dir_cap(), &path, DIRECTORY_RIGHTS)
                .unwrap_or_else(|e| panic!("{PHASE}: look up {path}: {e}"))
        })
        .collect();
    let answer = directories
        .iter()
        .fold(IpcMessage::builder(0), |builder, &cap| builder.cap(cap))
        .build();
    // SAFETY: as above; the receive left a reply pending.
    let replied = unsafe { ipc::ipc_reply(&answer, current_ipc_buf()) };
    // A moved cap's handle is stale, and one a failed reply left here is freed.
    for cap in directories
    {
        let _ = syscall::cap_delete(cap);
    }
    replied.unwrap_or_else(|e| panic!("{PHASE}: {what}: answering its call failed ({e})"));
}

/// Receive the call [`BUNDLE_READY`] the child `what` makes on `creator`,
/// have procmgr verify other seals until its seal cache holds no root of the
/// seal of `app` (`super::app_read::evict_seal_cache`), and answer it.
fn answer_bundle_ready(creator: &Creator, app: &App, what: &str)
{
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let msg = unsafe { ipc::ipc_recv_timeout(creator.endpoint(), current_ipc_buf(), 10_000) }
        .unwrap_or_else(|e| panic!("{PHASE}: {what}: the child never called ({e})"));
    assert_eq!(
        msg.label, BUNDLE_READY,
        "{PHASE}: {what}: the child called with label {}, not before its create",
        msg.label
    );
    for &cap in msg.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    evict_seal_cache(&[app], what);
    // SAFETY: as above; the receive left a reply pending.
    unsafe { ipc::ipc_reply(&IpcMessage::new(0), current_ipc_buf()) }
        .unwrap_or_else(|e| panic!("{PHASE}: {what}: answering its call failed ({e})"));
}

/// Step 3 of the phase, for a job-control handle: the identity app's
/// child, stopped before its start through a job-control handle narrowed
/// from its launcher, runs only once the handle continues it, and the
/// handle's observer is posted the stop and the end. The `CONTINUE` is
/// answered `SUCCESS` and posted before the end, or `INVALID_BADGE` with
/// nothing posted when the child, which ends as soon as it runs, ended
/// during the continue (services/procmgr/docs/ipc-interface.md § Label 42:
/// `CONTINUE`).
fn job_control_handle(apps: &Apps, host: &Host)
{
    use procmgr_labels::{
        CONTINUE, JOB_CONTROL_HANDLE, JOB_CONTROL_RIGHTS, OBSERVE_CAUSE_EXITED,
        OBSERVE_CAUSE_REQUESTED, OBSERVE_EVENT_CONTINUE, OBSERVE_EVENT_END, OBSERVE_EVENT_STOP,
        START_PROCESS, STOP,
    };
    let launch = Launch {
        app: apps.identity,
        identifier: IDENTITY_APP,
        entry: IDENTITY_ENTRY,
    };
    let reply = create_app_at(
        host.relay(),
        &launch.app,
        &launch.target(),
        (0, None, None),
        &["app", "identity", IDENTITY_APP, IDENTITY_ENTRY],
    );
    let what = "the job-controlled identity app";
    let launcher = created(&reply, what);
    let job = narrowed_cap(
        launcher,
        JOB_CONTROL_HANDLE,
        JOB_CONTROL_RIGHTS,
        "a job-control handle",
    );
    job_control_refusals(launcher, job);
    let queue = Observer::bind(job);

    // Stopped before its start, the child does not run until continued.
    expect_status(job, STOP, "STOP on a job-control handle");
    queue.expect(OBSERVE_EVENT_STOP, OBSERVE_CAUSE_REQUESTED, "the stop");
    expect_status(launcher, START_PROCESS, "START_PROCESS of a stopped child");
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert_eq!(
        exit_reason(launcher),
        None,
        "{PHASE}: {what} ran while stopped"
    );
    let continued = call(
        job,
        &IpcMessage::new(CONTINUE),
        "CONTINUE on a job-control handle",
    );
    match continued.label
    {
        procmgr_errors::SUCCESS => queue.expect(
            OBSERVE_EVENT_CONTINUE,
            OBSERVE_CAUSE_REQUESTED,
            "the continue",
        ),
        procmgr_errors::INVALID_BADGE =>
        {}
        other => panic!(
            "{PHASE}: CONTINUE on a job-control handle replied {other:#x}, not SUCCESS, or \
             INVALID_BADGE for an end during the continue"
        ),
    }
    queue.expect(OBSERVE_EVENT_END, OBSERVE_CAUSE_EXITED, "the end");
    let reason = super::budget::finish(launcher, what);
    assert_eq!(reason, 0, "{PHASE}: {what} exited with reason {reason:#x}");

    let _ = syscall::cap_delete(job);
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// A job-control handle `job` is served its own labels alone, each with
/// its right, and is narrowed from the launcher `launcher` only within the
/// launcher rights its rights stand for.
fn job_control_refusals(launcher: u64, job: u64)
{
    use procmgr_labels::{
        JOB_CONTROL_HANDLE, JOB_RIGHT_OBSERVE, JOB_RIGHT_STOP, LAUNCHER_HANDLE,
        LAUNCHER_RIGHT_NARROW, LAUNCHER_RIGHT_OBSERVE, QUERY_PROCESS, START_PROCESS, STOP,
    };
    for (label, what) in [
        (START_PROCESS, "START_PROCESS"),
        (QUERY_PROCESS, "QUERY_PROCESS"),
        (procmgr_labels::NARROW, "NARROW"),
    ]
    {
        expect_refusal(
            job,
            &IpcMessage::new(label),
            Refusal::WrongKind,
            &format!("{what} on a job-control handle"),
        );
    }
    let observer_only = narrowed_cap(
        launcher,
        JOB_CONTROL_HANDLE,
        JOB_RIGHT_OBSERVE,
        "an observing job-control handle",
    );
    expect_refusal(
        observer_only,
        &IpcMessage::new(STOP),
        Refusal::MissingRight,
        "STOP on a job-control handle without its right",
    );
    let observing_launcher = narrowed_cap(
        launcher,
        LAUNCHER_HANDLE,
        LAUNCHER_RIGHT_OBSERVE.union(LAUNCHER_RIGHT_NARROW),
        "an observing launcher",
    );
    let [kind, rights] = procmgr_labels::NarrowRequest {
        kind: JOB_CONTROL_HANDLE,
        rights: JOB_RIGHT_STOP,
    }
    .words();
    let wider = narrow(observing_launcher, kind, rights);
    assert!(
        wider.label == procmgr_errors::UNAUTHORIZED && wider.caps().is_empty(),
        "{PHASE}: NARROW to a job-control STOP from a launcher without STOP replied {}",
        wider.label
    );
    let _ = syscall::cap_delete(observer_only);
    let _ = syscall::cap_delete(observing_launcher);
}

/// The handle a `NARROW` of `sender` to `kind` and `rights` (`what`)
/// gives.
pub(super) fn narrowed_cap(sender: u64, kind: ipc::badge::Kind, rights: Rights, what: &str) -> u64
{
    let [kind, rights] = procmgr_labels::NarrowRequest { kind, rights }.words();
    let reply = narrow(sender, kind, rights);
    match (reply.label, reply.caps())
    {
        (procmgr_errors::SUCCESS, &[cap]) => cap,
        (label, caps) => panic!(
            "{PHASE}: NARROW to {what} replied {label} with {} caps",
            caps.len()
        ),
    }
}

/// Send the data-less `label` on `target` (`what`) and require
/// `SUCCESS`.
fn expect_status(target: u64, label: u64, what: &str)
{
    let reply = call(target, &IpcMessage::new(label), what);
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "{PHASE}: {what} replied {}",
        reply.label
    );
}

/// An event queue bound as an observer of a process.
pub(super) struct Observer
{
    queue: u64,
}

impl Observer
{
    /// The correlator the phase binds observers with.
    const CORRELATOR: u64 = 0x10B4;

    /// A queue bound by `OBSERVE` on `handle`.
    pub(super) fn bind(handle: u64) -> Self
    {
        let queue = std::os::seraph::object_slab_retype(
            syscall_abi::event_queue_retype_bytes(4, 0),
            |slab| syscall::event_queue_create(slab, 4).ok(),
        )
        .unwrap_or_else(|| panic!("{PHASE}: creating an event queue failed"));
        let post = syscall::cap_derive(queue, syscall::RIGHTS_EQ_POST)
            .unwrap_or_else(|e| panic!("{PHASE}: deriving a queue POST failed ({e})"));
        let msg = IpcMessage::builder(procmgr_labels::OBSERVE)
            .word(0, Self::CORRELATOR)
            .cap(post)
            .build();
        let reply = call(handle, &msg, "OBSERVE");
        // A moved cap's handle is stale, and one a refusal left here is freed.
        let _ = syscall::cap_delete(post);
        assert_eq!(
            reply.label,
            procmgr_errors::SUCCESS,
            "{PHASE}: OBSERVE replied {}",
            reply.label
        );
        Self { queue }
    }

    /// Require the next event to be `event` with `cause` and code 0,
    /// tagged with the correlator.
    pub(super) fn expect(&self, event: u8, cause: u8, what: &str)
    {
        self.expect_event(
            procmgr_labels::ObserverEvent {
                event,
                cause,
                code: 0,
                stated: false,
            },
            what,
        );
    }

    /// Require the next event to be `want`, tagged with the correlator.
    pub(super) fn expect_event(&self, want: procmgr_labels::ObserverEvent, what: &str)
    {
        use procmgr_labels::ObserverEvent;
        let entry = syscall::event_recv_entry(self.queue, 10_000)
            .unwrap_or_else(|e| panic!("{PHASE}: {what}: no event posted ({e})"));
        assert!(
            ObserverEvent::decode(entry.payload) == Some(want) && entry.tag == Self::CORRELATOR,
            "{PHASE}: {what}: posted {:#x} tagged {:#x}, not {want:?}",
            entry.payload,
            entry.tag
        );
    }

    /// The next event, when one is queued and tagged with the correlator.
    pub(super) fn next(&self) -> Option<procmgr_labels::ObserverEvent>
    {
        syscall::event_recv_entry(self.queue, u64::MAX)
            .ok()
            .filter(|entry| entry.tag == Self::CORRELATOR)
            .and_then(|entry| procmgr_labels::ObserverEvent::decode(entry.payload))
    }

    /// Require no event to be queued.
    pub(super) fn expect_none(&self, what: &str)
    {
        let got = syscall::event_try_recv(self.queue);
        assert_eq!(
            got,
            Err(syscall_abi::SyscallError::WouldBlock as i64),
            "{PHASE}: {what}: an event was posted"
        );
    }
}

impl Drop for Observer
{
    fn drop(&mut self)
    {
        let _ = syscall::cap_delete(self.queue);
    }
}

/// `QUERY_IDENTITY` of `selector` over `target` (a launcher handle, or
/// svctest's own procmgr cap), and assert procmgr answers the record of
/// `want` (the app, its identifier, its entry and the flags), or none.
fn expect_identity(target: u64, selector: u64, want: Option<(&Launch<'_>, u64)>, what: &str)
{
    let query = IpcMessage::builder(procmgr_labels::QUERY_IDENTITY)
        .word(0, selector)
        .build();
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(target, &query, current_ipc_buf()) }
        .unwrap_or_else(|e| panic!("{PHASE}: QUERY_IDENTITY of {what}: ipc_call failed ({e})"));
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "{PHASE}: QUERY_IDENTITY of {what} refused"
    );
    let answer = procmgr_labels::IdentityAnswer::decode(&reply)
        .unwrap_or_else(|| panic!("{PHASE}: QUERY_IDENTITY of {what}: the reply is malformed"));
    match (answer, want)
    {
        (procmgr_labels::IdentityAnswer::Unrecorded, None) =>
        {}
        (procmgr_labels::IdentityAnswer::Recorded(record), Some((launch, flags))) =>
        {
            assert!(
                record.pin == launch.app.pin
                    && record.seal_hash == launch.app.seal_hash
                    && record.identifier == launch.identifier.as_bytes()
                    && record.entry == launch.entry.as_bytes()
                    && record.flags == flags,
                "{PHASE}: QUERY_IDENTITY {selector} of {what} answered {}/{} flags {:#x}, not \
                 {}/{} flags {flags:#x} under the row's pin and seal hash",
                String::from_utf8_lossy(record.identifier),
                String::from_utf8_lossy(record.entry),
                record.flags,
                launch.identifier,
                launch.entry
            );
        }
        (answer, _) => panic!(
            "{PHASE}: QUERY_IDENTITY {selector} of {what} answered {answer:?}, not {}",
            if want.is_some() { "a record" } else { "none" }
        ),
    }
}

/// The 128 hex digits of `bytes`, as the `app` mode reads a pin or a
/// seal hash.
pub(super) fn hex(bytes: &[u8; 64]) -> String
{
    use core::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// The rows of the fixtures set's launch apps.
struct Apps
{
    identity: App,
    interpreter: App,
    script: App,
    hidden: App,
    second: App,
}

impl Apps
{
    /// The rows, read from `set`.
    fn of(set: &Set<'_>) -> Self
    {
        let get = |identifier| {
            row(set, identifier).unwrap_or_else(|| panic!("{PHASE}: no row of {identifier}"))
        };
        Self {
            identity: get(IDENTITY_APP),
            interpreter: get(INTERPRETER_APP),
            script: get(SCRIPT_APP),
            hidden: get(HIDDEN_APP),
            second: get(SECOND_APP),
        }
    }
}

/// 1. svctest, created from no app, has no identity.
/// 2. The identity app's entry starts, procmgr reports its identity on its
///    handle, and the child finds the same through its own cap. Each child
///    the phase starts is created through the host of a `job-leader`
///    session (`super::job_leader`), which launches it into its job.
/// 3. A launcher handle is refused every label of a process handle it does
///    not carry, and a label whose right it lacks; `NARROW` gives a handle
///    with the rights asked for, within the sender's, and is refused past
///    them, and on any other badge. A job-control handle narrowed from it
///    stops, continues and observes its child, is refused the labels of no
///    right it carries, and is narrowed only from a launcher carrying the
///    launcher rights its rights stand for.
/// 4. The interpreted entry runs the interpreter's program and reports the
///    script's app and the interpreter; a create whose interpreter flag
///    disagrees with the entry is refused `INTERPRETER_REFUSED`.
/// 5. A program of the creator's own app starts from a process of that app,
///    created from its bundle, the view service's tree of the app, with
///    procmgr's seal cache holding no root of the app's seal; it is refused
///    from svctest, which has no identity, and for a path the seal does not
///    list or lists as data. The second app's entry and the interpreted
///    entry start too from the apps' trees in the job leader's view, each
///    with the cache holding no root of their seals: procmgr reads the seal
///    from the tree. The second app's seal lists its files in sub-listings.
///    The interpreted entry's create, of the session's tree, is made while
///    svctest's tree holds the other place, so the view service's
///    verification of each seal at its tree's first reach is refused `BUSY`
///    until svctest's hold ends; the create succeeds, answered after it.
/// 6. A hidden entry starts from a process of its own app and is refused from
///    svctest and from a process of another app.
/// 7. The create flag that asks for a session creator is refused on
///    `CREATE_FROM_APP`, and from svctest's badged creator on the other create
///    labels; the job leader, a hidden entry sessiond started on a session
///    creator, reports that identity, and through the fixture's relay a
///    label the kind does not serve is the gate's refusal.
/// 8. A start before the view's commit is refused `VIEW_PENDING`; through
///    the fixture's relay, `MINT_VIEW_INSTALLER` is refused over a handle
///    without destroy authority, and an installer it mints is refused a
///    round outside its tree, a grant past `process_abi::GRANTED_MAX`, a
///    round after the commit and one after the start. The view service
///    refuses the host's launch of svctest's own child, of a child launched
///    already, and of a started child `NOT_ADMITTED`.
/// 9. A child finds the job badge `viewd.job` in its own granted table,
///    which svctest never held, has the view service answer it, and reads
///    its app's manifest through its bundle.
/// 10. Each refusal fixture is created and answered as its defect says, and
///     every launch app is created again, twice over: more seals than
///     procmgr's seal cache holds, so the second pass verifies seals the
///     first evicted.
fn procmgr_app_create_phase(caps: &Caps)
{
    let data = fixtures_set();
    let set = Set::parse(data.bytes()).expect("app create: the fixtures set parses");
    let apps = Apps::of(&set);

    expect_identity(
        startup_info().procmgr_endpoint,
        procmgr_labels::IDENTITY_OF_APP,
        None,
        "svctest itself",
    );
    let views = Views::of(caps, PHASE);
    let leader = JobLeader::open(caps, PHASE);
    let host = Host::start(&leader, PHASE);
    identity_app(&apps, &host);
    launcher_refusals(&apps);
    job_control_handle(&apps, &host);
    interpreted_entry(&apps, &host);
    own_program(&apps, &host);
    view_tree_creates(&apps, &leader, &host);
    hidden_entry(&apps, &host);
    session_creator(&apps, views, &leader);
    view_refusals(&apps, views);
    launch_refusals(&apps, &host);
    granted_table(&apps, &host);
    launch_all(&set, &apps, &host, Loaded::Run);
    let verified = launch_all(&set, &apps, &host, Loaded::Discard);
    assert!(
        verified > process_table::app_read::SEAL_CACHE_LEN,
        "{PHASE}: {verified} verifying seals do not outnumber the seal cache"
    );
    host.close(PHASE);
    leader.close(PHASE);
}

/// Step 2 of the phase.
fn identity_app(apps: &Apps, host: &Host)
{
    let launch = Launch {
        app: apps.identity,
        identifier: IDENTITY_APP,
        entry: IDENTITY_ENTRY,
    };
    let reply = create_app_at(
        host.relay(),
        &launch.app,
        &launch.target(),
        (0, None, None),
        &["app", "identity", IDENTITY_APP, IDENTITY_ENTRY],
    );
    let handle = created(&reply, "the identity app");
    expect_identity(
        handle,
        procmgr_labels::IDENTITY_OF_APP,
        Some((&launch, procmgr_labels::IDENTITY_RECORDED)),
        "the identity app",
    );
    expect_identity(
        handle,
        procmgr_labels::IDENTITY_OF_INTERPRETER,
        None,
        "the identity app",
    );
    run(&reply, "the identity app");
}

/// Step 3 of the phase.
fn launcher_refusals(apps: &Apps)
{
    let launch = Launch {
        app: apps.identity,
        identifier: IDENTITY_APP,
        entry: IDENTITY_ENTRY,
    };
    let reply = create_app(&launch.app, &launch.target(), 0, None, &[]);
    let handle = created(&reply, "the launcher's refusals");
    refused_labels(handle);
    narrowing(handle, &launch);
    discard(&reply, "the launcher's refusals");
}

/// The labels a launcher `handle` is never served: the namespace, the
/// checkpoint, the process handle's own and the debug labels.
fn refused_labels(handle: u64)
{
    use procmgr_labels::{
        ATTACH_PROCESS, BIND_DEATH_OBSERVER, CHECKPOINT, CONFIGURE_CREATOR, CONFIGURE_NAMESPACE,
        LIST_PROCESSES, SNAPSHOT,
    };
    let root = syscall::cap_copy(
        root_dir_cap(),
        startup_info().self_cspace,
        syscall::RIGHTS_EP_SEND,
    )
    .unwrap_or_else(|e| panic!("{PHASE}: copying the root cap failed ({e})"));
    // The gate deletes the root a refused request carries.
    expect_refusal(
        handle,
        &IpcMessage::builder(CONFIGURE_NAMESPACE).cap(root).build(),
        Refusal::UnknownLabel,
        "CONFIGURE_NAMESPACE on a launcher",
    );
    for (label, what) in [
        (CHECKPOINT, "CHECKPOINT"),
        (CONFIGURE_CREATOR, "CONFIGURE_CREATOR"),
        (BIND_DEATH_OBSERVER, "BIND_DEATH_OBSERVER"),
        (ATTACH_PROCESS, "ATTACH_PROCESS"),
        (SNAPSHOT, "SNAPSHOT"),
        (LIST_PROCESSES, "LIST_PROCESSES"),
    ]
    {
        expect_refusal(
            handle,
            &IpcMessage::new(label),
            Refusal::UnknownLabel,
            &format!("{what} on a launcher"),
        );
    }
}

/// `NARROW` on the launcher `handle` of `launch`'s child: a narrower
/// launcher names the same process and is refused what it lacks, and
/// procmgr refuses a wider one, another kind, a right no launcher defines,
/// and a `NARROW` on a badge that is no launcher.
fn narrowing(handle: u64, launch: &Launch)
{
    use procmgr_labels::{
        DESTROY_PROCESS, IDENTITY_OF_APP, LAUNCHER_HANDLE, LAUNCHER_RIGHT_NARROW,
        LAUNCHER_RIGHT_QUERY, LAUNCHER_RIGHT_START, NarrowRequest, PROCESS_HANDLE, START_PROCESS,
    };
    let query = LAUNCHER_RIGHT_QUERY.union(LAUNCHER_RIGHT_NARROW);
    let [kind, rights] = NarrowRequest {
        kind: LAUNCHER_HANDLE,
        rights: query,
    }
    .words();
    let reply = narrow(handle, kind, rights);
    let narrower = match (reply.label, reply.caps())
    {
        (procmgr_errors::SUCCESS, &[cap]) => cap,
        (label, caps) => panic!(
            "{PHASE}: NARROW to a query launcher replied {label} with {} caps",
            caps.len()
        ),
    };
    // The narrower handle names the same process and is served its rights.
    expect_identity(
        narrower,
        IDENTITY_OF_APP,
        Some((launch, procmgr_labels::IDENTITY_RECORDED)),
        "the narrower launcher",
    );
    for (label, what) in [
        (START_PROCESS, "START_PROCESS"),
        (DESTROY_PROCESS, "DESTROY_PROCESS"),
    ]
    {
        expect_refusal(
            narrower,
            &IpcMessage::new(label),
            Refusal::MissingRight,
            &format!("{what} on a launcher without its right"),
        );
    }
    let wider = query.union(LAUNCHER_RIGHT_START);
    let refused = narrow(narrower, kind, u64::from(wider.raw()));
    assert!(
        refused.label == procmgr_errors::UNAUTHORIZED && refused.caps().is_empty(),
        "{PHASE}: NARROW past the sender's rights replied {}",
        refused.label
    );
    for (kind, rights, what) in [
        (u64::from(PROCESS_HANDLE.code()), 0, "to a process handle"),
        (kind, 1 << 11, "to a right the launcher does not define"),
    ]
    {
        let refused = narrow(narrower, kind, rights);
        assert!(
            refused.label == procmgr_errors::INVALID_ARGUMENT && refused.caps().is_empty(),
            "{PHASE}: NARROW {what} replied {}",
            refused.label
        );
    }
    let _ = syscall::cap_delete(narrower);
    // NARROW is served on a launcher alone.
    expect_refusal(
        startup_info().procmgr_endpoint,
        &IpcMessage::builder(procmgr_labels::NARROW)
            .word(0, kind)
            .word(1, u64::from(Rights::NONE.raw()))
            .build(),
        Refusal::WrongKind,
        "NARROW on svctest's own procmgr cap",
    );
}

/// What procmgr answered a `NARROW` to `kind` and `rights` sent on
/// `target`.
fn narrow(target: u64, kind: u64, rights: u64) -> Reply
{
    let msg = IpcMessage::builder(procmgr_labels::NARROW)
        .word(0, kind)
        .word(1, rights)
        .build();
    call(target, &msg, "NARROW")
}

/// What procmgr answered `msg` sent on `target` (`what`, for the messages).
fn call(target: u64, msg: &IpcMessage, what: &str) -> Reply
{
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    match unsafe { ipc::ipc_call(target, msg, current_ipc_buf()) }
    {
        Ok(reply) => Reply {
            label: reply.label,
            words: reply.words().to_vec(),
            caps: reply.caps().to_vec(),
        },
        Err(e) => panic!("{PHASE}: {what}: ipc_call failed ({e})"),
    }
}

/// Assert procmgr's request gate refused `msg` sent on `target` (`what`)
/// for `want`, with no cap.
fn expect_refusal(target: u64, msg: &IpcMessage, want: Refusal, what: &str)
{
    let reply = call(target, msg, what);
    let refusal = reply.refusal();
    assert!(
        refusal == Some(want) && reply.caps().is_empty(),
        "{PHASE}: {what} was answered {} {refusal:?}, not the gate's {want:?}",
        reply.label
    );
}

/// Step 4 of the phase.
fn interpreted_entry(apps: &Apps, host: &Host)
{
    let script = Launch {
        app: apps.script,
        identifier: SCRIPT_APP,
        entry: SCRIPT_ENTRY,
    };
    let interpreter = Launch {
        app: apps.interpreter,
        identifier: INTERPRETER_APP,
        entry: INTERPRETER_ENTRY,
    };
    let reply = create_app_at(
        host.relay(),
        &script.app,
        &script.target(),
        (
            procmgr_labels::CREATE_APP_INTERPRETER,
            Some(&interpreter.app),
            None,
        ),
        &[
            "app",
            "identity",
            SCRIPT_APP,
            SCRIPT_ENTRY,
            INTERPRETER_APP,
            INTERPRETER_ENTRY,
        ],
    );
    let handle = created(&reply, "the interpreted entry");
    expect_identity(
        handle,
        procmgr_labels::IDENTITY_OF_APP,
        Some((
            &script,
            procmgr_labels::IDENTITY_RECORDED | procmgr_labels::IDENTITY_INTERPRETED,
        )),
        "the interpreted entry",
    );
    expect_identity(
        handle,
        procmgr_labels::IDENTITY_OF_INTERPRETER,
        Some((&interpreter, procmgr_labels::IDENTITY_RECORDED)),
        "the interpreted entry",
    );
    run(&reply, "the interpreted entry");

    expect_refused(
        &create_app(&script.app, &script.target(), 0, None, &[]),
        procmgr_errors::INTERPRETER_REFUSED,
        "an interpreted entry without its interpreter",
    );
    let identity = Launch {
        app: apps.identity,
        identifier: IDENTITY_APP,
        entry: IDENTITY_ENTRY,
    };
    expect_refused(
        &create_app(
            &identity.app,
            &identity.target(),
            procmgr_labels::CREATE_APP_INTERPRETER,
            Some(&interpreter.app),
            &[],
        ),
        procmgr_errors::INTERPRETER_REFUSED,
        "an interpreter for an entry that names none",
    );
}

/// Step 5 of the phase.
fn own_program(apps: &Apps, host: &Host)
{
    let second = Launch {
        app: apps.second,
        identifier: SECOND_APP,
        entry: SECOND_ENTRY,
    };
    expect_refused(
        &create_app(
            &second.app,
            &procmgr_labels::AppTarget::OwnProgram {
                path: SECOND_PROGRAM.as_bytes(),
            },
            0,
            None,
            &[],
        ),
        procmgr_errors::UNAUTHORIZED,
        "an own program from a creator of no app",
    );
    let started = procmgr_errors::SUCCESS.to_string();
    let not_listed = procmgr_errors::NOT_IN_SEAL.to_string();
    for (path, code, then) in [
        (
            SECOND_PROGRAM,
            &started,
            &["app", "identity", SECOND_APP, SECOND_ENTRY, "own"][..],
        ),
        (UNLISTED, &not_listed, &[][..]),
        (store::MANIFEST, &not_listed, &[][..]),
    ]
    {
        let mut args = vec!["app", "own", path, code.as_str()];
        args.extend_from_slice(then);
        let what = format!("the second app creating its own {path}, answered {code}");
        let creator = Creator::granting();
        run_from_bundle(
            &create_app_at(
                host.relay(),
                &second.app,
                &second.target(),
                (0, None, Some(&creator)),
                &args,
            ),
            &what,
            &creator,
            &second.app,
        );
    }
}

/// Step 5 of the phase, from the trees of the job leader's view: the
/// interpreted entry's while svctest's own tree holds a place
/// ([`SessionStall`]).
fn view_tree_creates(apps: &Apps, leader: &JobLeader, host: &Host)
{
    let second = Launch {
        app: apps.second,
        identifier: SECOND_APP,
        entry: SECOND_ENTRY,
    };
    let what = "the second app's entry from its tree";
    evict_seal_cache(&[&second.app], what);
    let reply = create_app_in(
        host.relay(),
        (leader.app_tree(SECOND_APP, PHASE), None),
        &second.target(),
        (0, None),
        &["app", "identity", SECOND_APP, SECOND_ENTRY],
    );
    run(&reply, what);

    let script = Launch {
        app: apps.script,
        identifier: SCRIPT_APP,
        entry: SCRIPT_ENTRY,
    };
    let interpreter = Launch {
        app: apps.interpreter,
        identifier: INTERPRETER_APP,
        entry: INTERPRETER_ENTRY,
    };
    let what = "the interpreted entry from its trees, beside svctest's held create";
    evict_seal_cache(&[&script.app, &interpreter.app], what);
    let trees = (
        leader.app_tree(SCRIPT_APP, PHASE),
        Some(leader.app_tree(INTERPRETER_APP, PHASE)),
    );
    // svctest's tree holds one of procmgr's places for the senders other
    // than the fatal services, and the host's create, of the session's tree,
    // the other, so the view service's verification of each seal at its
    // tree's first reach, made by its own process tree, is refused `BUSY`
    // until the hold ends, and waits it out (`viewd_apps::verify_admitted`).
    let stall = SessionStall::start(startup_info().procmgr_endpoint);
    let released = Arc::new(AtomicBool::new(false));
    let releaser = {
        let released = Arc::clone(&released);
        std::thread::Builder::new()
            .name("tree-hold".into())
            .spawn(move || {
                std::thread::sleep(TREE_HOLD);
                released.store(true, Ordering::Release);
                stall.refuse();
            })
            .unwrap_or_else(|e| panic!("{PHASE}: {what}: the hold's thread spawn failed: {e}"))
    };
    let reply = create_app_in(
        host.relay(),
        trees,
        &script.target(),
        (procmgr_labels::CREATE_APP_INTERPRETER, None),
        &[
            "app",
            "identity",
            SCRIPT_APP,
            SCRIPT_ENTRY,
            INTERPRETER_APP,
            INTERPRETER_ENTRY,
        ],
    );
    let answered_after_release = released.load(Ordering::Acquire);
    releaser
        .join()
        .unwrap_or_else(|_| panic!("{PHASE}: {what}: the hold's thread panicked"));
    // The create reads both seals from the trees, which no request reached
    // before, so it cannot end while the hold lasts; one answered before the
    // release never met the hold, and shows nothing.
    assert!(
        answered_after_release,
        "{PHASE}: {what}: the create was answered while svctest's tree held its place"
    );
    run(&reply, what);
}

/// How long svctest's tree holds its place in [`view_tree_creates`] while
/// the host creates the interpreted entry from its trees: longer than the
/// create takes to reach the view service's trees, and within the view
/// service's wait on procmgr's admission (`viewd_apps::VERIFY_BUSY_WAIT_MS`,
/// 5 s). A test bound: a longer one only slows the phase.
const TREE_HOLD: Duration = Duration::from_secs(2);

/// Step 6 of the phase.
fn hidden_entry(apps: &Apps, host: &Host)
{
    let hidden = Launch {
        app: apps.hidden,
        identifier: HIDDEN_APP,
        entry: HIDDEN_ENTRY,
    };
    expect_refused(
        &create_app(&hidden.app, &hidden.target(), 0, None, &[]),
        procmgr_errors::UNAUTHORIZED,
        "a hidden entry from a creator of no app",
    );
    let pin = hex(&hidden.app.pin);
    let seal_hash = hex(&hidden.app.seal_hash);
    let started = procmgr_errors::SUCCESS.to_string();
    let unauthorized = procmgr_errors::UNAUTHORIZED.to_string();
    let creates = [
        "app",
        "create",
        pin.as_str(),
        seal_hash.as_str(),
        HIDDEN_APP,
        HIDDEN_ENTRY,
    ];
    let mut own_app = creates.to_vec();
    own_app.push(&started);
    own_app.extend_from_slice(&["app", "identity", HIDDEN_APP, HIDDEN_ENTRY]);
    let shown = Launch {
        entry: SHOWN_ENTRY,
        ..hidden
    };
    let creator = Creator::granting();
    run_with_directories(
        &create_app_at(
            host.relay(),
            &shown.app,
            &shown.target(),
            (0, None, Some(&creator)),
            &own_app,
        ),
        "the hidden app creating its hidden entry",
        &creator,
        &[&hidden.app],
    );
    let identity = Launch {
        app: apps.identity,
        identifier: IDENTITY_APP,
        entry: IDENTITY_ENTRY,
    };
    let creator = Creator::granting();
    run_with_directories(
        &create_app_at(
            host.relay(),
            &identity.app,
            &identity.target(),
            (0, None, Some(&creator)),
            &[&creates[..], &[unauthorized.as_str()]].concat(),
        ),
        "the identity app creating another app's hidden entry",
        &creator,
        &[&hidden.app],
    );
}

/// Step 7 of the phase: the session-creator kind. `CREATE_FROM_APP` with the
/// flag that asks for the kind (`CREATE_SESSION_CREATOR`) is refused
/// `INVALID_ARGUMENT`, the label reserving its bit, and so are
/// `CREATE_FROM_FILE` and `CREATE_PROCESS` with it from svctest's badged
/// creator, since procmgr honours it only from a fatal service; each
/// label checks it before it acquires anything, so a spare cap stands in for
/// `CREATE_PROCESS`'s module (as `super::budget` shows for
/// `CREATE_RESERVE`). The job leader of `leader`, the hidden entry that step
/// 6 shows refused to svctest, which sessiond started on its session
/// creator, reports that identity on its own procmgr cap. Through the
/// `session-launcher` fixture's relay on its session creator, when the
/// fixture is staged, `START_PROCESS`, a label the kind does not serve, is
/// the gate's refusal.
fn session_creator(apps: &Apps, views: Views, leader: &JobLeader)
{
    let hidden = Launch {
        app: apps.hidden,
        identifier: HIDDEN_APP,
        entry: HIDDEN_ENTRY,
    };
    expect_refused(
        &create_app(
            &hidden.app,
            &hidden.target(),
            procmgr_labels::CREATE_SESSION_CREATOR,
            None,
            &[],
        ),
        procmgr_errors::INVALID_ARGUMENT,
        "CREATE_FROM_APP with the session-creator flag",
    );
    let procmgr = startup_info().procmgr_endpoint;
    let (file, size) = spawn_target_file();
    expect_create(
        procmgr,
        procmgr_labels::CREATE_FROM_FILE | procmgr_labels::CREATE_SESSION_CREATOR,
        &[size],
        SPAWN_TARGET_PATH,
        &[file],
        procmgr_errors::INVALID_ARGUMENT,
        "CREATE_FROM_FILE with the session-creator flag from a badged creator",
    );
    let spare = syscall::cap_derive(procmgr, syscall::RIGHTS_EP_SEND)
        .unwrap_or_else(|e| panic!("{PHASE}: deriving a spare cap to attach failed ({e})"));
    expect_create(
        procmgr,
        procmgr_labels::CREATE_PROCESS | procmgr_labels::CREATE_SESSION_CREATOR,
        &[size],
        SPAWN_TARGET_PATH,
        &[spare],
        procmgr_errors::INVALID_ARGUMENT,
        "CREATE_PROCESS with the session-creator flag from a badged creator",
    );
    expect_identity(
        leader.relay(),
        procmgr_labels::IDENTITY_OF_APP,
        Some((&hidden, procmgr_labels::IDENTITY_RECORDED)),
        "the job leader, a hidden entry started on a session creator",
    );
    let Some(launcher) = views.launcher()
    else
    {
        fixtures::skip(PHASE, Fixture::SessionLauncher);
        return;
    };
    expect_refusal(
        launcher,
        &IpcMessage::new(procmgr_labels::START_PROCESS),
        Refusal::WrongKind,
        "START_PROCESS on a session creator",
    );
}

/// Step 8 of the phase: the view installer's refusals, on a `spin` child of
/// the identity app. Its `START_PROCESS` before a view is committed is
/// refused `VIEW_PENDING`. Through the fixture's relay on its session
/// creator, when the fixture is staged: `MINT_VIEW_INSTALLER` over a
/// launcher narrowed without `LAUNCHER_RIGHT_DESTROY`, and over a
/// job-control handle, is refused `UNAUTHORIZED`, and over the launcher
/// itself gives an installer whose root is the child. Through it, an
/// `INSTALL_VIEW` for another unstarted app, outside the child's tree, is
/// refused `UNAUTHORIZED`; the child's install takes
/// `process_abi::GRANTED_MAX` grants and is refused the next `LIMIT`; once
/// committed, an `OPEN` is refused `COMMITTED`; the child starts with the
/// full table, and an `OPEN` once it started is refused `ALREADY_STARTED`.
fn view_refusals(apps: &Apps, views: Views)
{
    use procmgr_labels::{INSTALL_COMMIT, START_PROCESS, install_open, install_step};
    let launch = Launch {
        app: apps.identity,
        identifier: IDENTITY_APP,
        entry: IDENTITY_ENTRY,
    };
    let what = "the view refusals' app";
    let reply = create_app(&launch.app, &launch.target(), 0, None, &["app", "spin"]);
    let launcher = created(&reply, what);
    let pending = call(
        launcher,
        &IpcMessage::new(START_PROCESS),
        "START_PROCESS before the view's commit",
    );
    assert_eq!(
        pending.label,
        procmgr_errors::VIEW_PENDING,
        "{PHASE}: START_PROCESS before the view's commit replied {:#x}",
        pending.label
    );
    let Some(relay) = views.launcher()
    else
    {
        fixtures::skip(PHASE, Fixture::SessionLauncher);
        discard(&reply, what);
        return;
    };
    let installer = mint_refusals(relay, launcher);

    let other_what = "another unstarted app";
    let other_reply = create_app(&launch.app, &launch.target(), 0, None, &[]);
    let other = created(&other_reply, other_what);
    expect_round(
        installer,
        &install_open(copy(other), None, None, None),
        procmgr_errors::UNAUTHORIZED,
        "INSTALL_VIEW outside the installer's tree",
    );
    discard(&other_reply, other_what);

    expect_round(
        installer,
        &install_open(copy(launcher), None, None, None),
        procmgr_errors::SUCCESS,
        "the OPEN of the child's install",
    );
    fill_table(installer, launcher);
    expect_round(
        installer,
        &install_step(copy(launcher), INSTALL_COMMIT),
        procmgr_errors::SUCCESS,
        "the COMMIT of the child's install",
    );
    expect_round(
        installer,
        &install_open(copy(launcher), None, None, None),
        procmgr_errors::COMMITTED,
        "INSTALL_VIEW after the commit",
    );
    expect_status(launcher, START_PROCESS, "START_PROCESS after the commit");
    expect_round(
        installer,
        &install_open(copy(launcher), None, None, None),
        procmgr_errors::ALREADY_STARTED,
        "INSTALL_VIEW on a started child",
    );
    let _ = syscall::cap_delete(installer);
    expect_status(
        launcher,
        procmgr_labels::DESTROY_PROCESS,
        "DESTROY_PROCESS of the view refusals' app",
    );
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// Step 8's `MINT_VIEW_INSTALLER` refusals through the fixture's relay
/// `relay`, over handles narrowed from the child's `launcher`; then the
/// installer minted over `launcher` itself.
fn mint_refusals(relay: u64, launcher: u64) -> u64
{
    use procmgr_labels::{
        JOB_CONTROL_HANDLE, JOB_CONTROL_RIGHTS, LAUNCHER_HANDLE, LAUNCHER_RIGHT_QUERY,
        LAUNCHER_RIGHT_START,
    };
    let undestroying = narrowed_cap(
        launcher,
        LAUNCHER_HANDLE,
        LAUNCHER_RIGHT_START.union(LAUNCHER_RIGHT_QUERY),
        "a launcher without DESTROY",
    );
    expect_mint(
        relay,
        undestroying,
        procmgr_errors::UNAUTHORIZED,
        "MINT_VIEW_INSTALLER over a launcher without DESTROY",
    );
    let job = narrowed_cap(
        launcher,
        JOB_CONTROL_HANDLE,
        JOB_CONTROL_RIGHTS,
        "a job-control handle",
    );
    expect_mint(
        relay,
        job,
        procmgr_errors::UNAUTHORIZED,
        "MINT_VIEW_INSTALLER over a job-control handle",
    );
    expect_mint(
        relay,
        copy(launcher),
        procmgr_errors::SUCCESS,
        "MINT_VIEW_INSTALLER over the launcher",
    )
}

/// Step 8's granted table: `process_abi::GRANTED_MAX` grants through
/// `installer` to the child `launcher` names, and the next refused `LIMIT`.
fn fill_table(installer: u64, launcher: u64)
{
    use procmgr_labels::install_grants;
    let procmgr = startup_info().procmgr_endpoint;
    for index in 0..=process_abi::GRANTED_MAX
    {
        let name = format!("grant-{index}");
        let granted = syscall::cap_derive(procmgr, syscall::RIGHTS_EP_SEND)
            .unwrap_or_else(|e| panic!("{PHASE}: deriving a cap to grant failed ({e})"));
        let msg = install_grants(copy(launcher), &[name.as_bytes()], &[granted])
            .unwrap_or_else(|| panic!("{PHASE}: the grant {name} does not encode"));
        let want = if index < process_abi::GRANTED_MAX
        {
            procmgr_errors::SUCCESS
        }
        else
        {
            procmgr_errors::LIMIT
        };
        expect_round(installer, &msg, want, &format!("the grant {name}"));
    }
}

/// A copy of the handle `handle` for one request, which the request moves.
fn copy(handle: u64) -> u64
{
    syscall::cap_derive(handle, syscall::RIGHTS_EP_SEND)
        .unwrap_or_else(|e| panic!("{PHASE}: copying a handle failed ({e})"))
}

/// Send `MINT_VIEW_INSTALLER` over `handle` through the fixture's relay
/// `relay` (`what`), and require `want`: the installer on `SUCCESS`, `0`
/// otherwise.
fn expect_mint(relay: u64, handle: u64, want: u64, what: &str) -> u64
{
    let msg = IpcMessage::builder(procmgr_labels::MINT_VIEW_INSTALLER)
        .cap(handle)
        .build();
    let reply = call(relay, &msg, what);
    let _ = syscall::cap_delete(handle);
    match (reply.label, reply.caps())
    {
        (label, &[installer]) if label == want && want == procmgr_errors::SUCCESS => installer,
        (label, &[]) if label == want && want != procmgr_errors::SUCCESS => 0,
        (label, caps) => panic!(
            "{PHASE}: {what} replied {label:#x} with {} caps, not {want:#x}",
            caps.len()
        ),
    }
}

/// Send the `INSTALL_VIEW` round `msg` on `installer` (`what`) and require
/// `want`. The round's caps are gone afterwards.
fn expect_round(installer: u64, msg: &IpcMessage, want: u64, what: &str)
{
    let reply = call(installer, msg, what);
    for &cap in msg.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    assert_eq!(
        reply.label, want,
        "{PHASE}: {what} replied {:#x}, not {want:#x}",
        reply.label
    );
}

/// Step 8's launches the view service refuses, through the host: the
/// launch of svctest's own child, outside the leader's tree, and of a child
/// of the host's, launched already by the create that made it, once before
/// its start and once after.
fn launch_refusals(apps: &Apps, host: &Host)
{
    let launch = Launch {
        app: apps.identity,
        identifier: IDENTITY_APP,
        entry: IDENTITY_ENTRY,
    };
    let expect_refused_launch = |launcher, what: &str| {
        let code = host.launch(launcher, what, PHASE);
        assert_eq!(
            code,
            viewd_errors::NOT_ADMITTED,
            "{PHASE}: {what} replied {code:#x}, not NOT_ADMITTED"
        );
    };
    let what = "svctest's own child";
    let own = create_app(&launch.app, &launch.target(), 0, None, &[]);
    expect_refused_launch(created(&own, what), "the launch of svctest's own child");
    discard(&own, what);

    let what = "a launched child of the host";
    let reply = create_app_at(
        host.relay(),
        &launch.app,
        &launch.target(),
        (0, None, None),
        &["app", "spin"],
    );
    let launcher = created(&reply, what);
    expect_refused_launch(launcher, "a second launch of a launched child");
    expect_status(
        launcher,
        procmgr_labels::START_PROCESS,
        "START_PROCESS of the launched child",
    );
    expect_refused_launch(launcher, "the launch of a started child");
    expect_status(
        launcher,
        procmgr_labels::DESTROY_PROCESS,
        "DESTROY_PROCESS of the launched child",
    );
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// Step 9 of the phase: a granted capability reaches a child without
/// passing its parent. The view service launches the identity app child of
/// the host with its job badge granted as `viewd_labels::JOB_NAME`, which
/// svctest never holds; the child (the `app` mode's `granted` operation)
/// finds it in its own `ProcessInfo`'s granted table, the view service
/// answers it, and the child looks a file of the app up in its bundle.
fn granted_table(apps: &Apps, host: &Host)
{
    let launch = Launch {
        app: apps.identity,
        identifier: IDENTITY_APP,
        entry: IDENTITY_ENTRY,
    };
    let reply = create_app_at(
        host.relay(),
        &launch.app,
        &launch.target(),
        (0, None, None),
        &["app", "granted", viewd_labels::JOB_NAME, store::MANIFEST],
    );
    run(&reply, "the granted-table child");
}

/// What a pass of step 8 does with the refusal fixture that loads.
#[derive(Clone, Copy)]
enum Loaded
{
    /// Run it, so it reports its identity.
    Run,
    /// Destroy it unstarted.
    Discard,
}

/// Step 10 of the phase, one pass: create every launch app and assert its
/// identity, and every refusal fixture and assert its answer, doing with the
/// fixture that loads what `loaded` says. The number of seals the pass verified.
fn launch_all(set: &Set<'_>, apps: &Apps, host: &Host, loaded: Loaded) -> usize
{
    let mut verified = launch_signed(apps);
    let script = Launch {
        app: apps.script,
        identifier: SCRIPT_APP,
        entry: SCRIPT_ENTRY,
    };
    discard(
        &create_app(
            &script.app,
            &script.target(),
            procmgr_labels::CREATE_APP_INTERPRETER,
            Some(&apps.interpreter),
            &[],
        ),
        SCRIPT_APP,
    );
    verified = verified.saturating_add(2);

    // A pack under an identity without the fixture chain's keys writes none
    // of the apps that need it (`needs_fixture_chain`): their control's row
    // is absent exactly when theirs are.
    let chained = row(set, PREFIXED_APP);
    match chained
    {
        Some(app) =>
        {
            let launch = Launch {
                app,
                identifier: PREFIXED_APP,
                entry: PREFIXED_ENTRY,
            };
            discard(
                &create_app(&app, &launch.target(), 0, None, &[]),
                PREFIXED_APP,
            );
            verified = verified.saturating_add(1);
        }
        None => skip_unchained(PREFIXED_APP),
    }
    for fixture in APP_FIXTURES
    {
        let Some(app) = row(set, fixture.identifier)
        else
        {
            assert!(
                chained.is_none() && needs_fixture_chain(fixture.identifier),
                "{PHASE}: no row of {}",
                fixture.identifier
            );
            skip_unchained(fixture.identifier);
            continue;
        };
        let launch = Launch {
            app,
            identifier: fixture.identifier,
            entry: fixture.entry,
        };
        if expect_fixture(&launch, fixture.defect, apps, (host, loaded))
        {
            verified = verified.saturating_add(1);
        }
    }
    verified
}

/// The first part of [`launch_all`]: create the identity, second and hidden
/// launch apps, assert each one's identity and destroy it. The number of seals
/// the creates verified.
fn launch_signed(apps: &Apps) -> usize
{
    let launches = [
        (apps.identity, IDENTITY_APP, IDENTITY_ENTRY),
        (apps.second, SECOND_APP, SECOND_ENTRY),
        (apps.hidden, HIDDEN_APP, SHOWN_ENTRY),
    ];
    let mut verified: usize = 0;
    for (app, identifier, entry) in launches
    {
        let launch = Launch {
            app,
            identifier,
            entry,
        };
        let reply = create_app(&app, &launch.target(), 0, None, &[]);
        let handle = created(&reply, identifier);
        expect_identity(
            handle,
            procmgr_labels::IDENTITY_OF_APP,
            Some((&launch, procmgr_labels::IDENTITY_RECORDED)),
            identifier,
        );
        discard(&reply, identifier);
        verified = verified.saturating_add(1);
    }
    verified
}

/// Report by name the create of `identifier` skipped because the build
/// identity holds no key of the fixture chain, which signs it.
fn skip_unchained(identifier: &str)
{
    std::os::seraph::log!(
        "phase={PHASE} skipped: {identifier}: the build identity holds no fixture chain keys"
    );
}

/// Create the refusal fixture `launch`, broken as `defect` says, and assert
/// procmgr answers as the defect says: the fixture below the system floor
/// loads, and runs when `loaded` says so, created through `host`, reporting its identity; a broken file,
/// sub-listing or seal hash is refused as `READ_APP_FILE` refuses it; a
/// seal of another pin or identifier than the row's, a broken root or a key
/// outside its prefix `SIGNATURE_REFUSED`; an interpreter the set does not
/// name, or an entry its seal does not mark, `INTERPRETER_REFUSED`. Whether
/// the fixture's seal verifies.
fn expect_fixture(
    launch: &Launch<'_>,
    defect: AppDefect,
    apps: &Apps,
    (host, loaded): (&Host, Loaded),
) -> bool
{
    let (want, interpreter) = match defect
    {
        AppDefect::BelowFloor =>
        {
            let args = ["app", "identity", launch.identifier, launch.entry];
            match loaded
            {
                Loaded::Run => run(
                    &create_app_at(
                        host.relay(),
                        &launch.app,
                        &launch.target(),
                        (0, None, None),
                        &args,
                    ),
                    launch.identifier,
                ),
                Loaded::Discard => discard(
                    &create_app(&launch.app, &launch.target(), 0, None, &args),
                    launch.identifier,
                ),
            }
            return true;
        }
        AppDefect::ChangedFile
        | AppDefect::MissingFile
        | AppDefect::FileLength
        | AppDefect::ListingHash => (procmgr_errors::FILE_MISMATCH, None),
        AppDefect::WrongSealHash => (procmgr_errors::SEAL_MISMATCH, None),
        AppDefect::WrongPin
        | AppDefect::WrongIdentifier
        | AppDefect::LineRole
        | AppDefect::IdentifierOutsidePrefix
        | AppDefect::GroupOutsidePrefix
        | AppDefect::PrefixNotUnder => (procmgr_errors::SIGNATURE_REFUSED, None),
        AppDefect::InterpreterUnnamed | AppDefect::InterpreterUnmarked =>
        {
            (procmgr_errors::INTERPRETER_REFUSED, Some(&apps.interpreter))
        }
    };
    let flags = if interpreter.is_some()
    {
        procmgr_labels::CREATE_APP_INTERPRETER
    }
    else
    {
        0
    };
    expect_refused(
        &create_app(&launch.app, &launch.target(), flags, interpreter, &[]),
        want,
        launch.identifier,
    );
    matches!(
        defect,
        AppDefect::ChangedFile
            | AppDefect::MissingFile
            | AppDefect::FileLength
            | AppDefect::InterpreterUnnamed
            | AppDefect::InterpreterUnmarked
    )
}

/// The image-sharing phase's app check (`super::image_sharing`): two
/// instances of the identity app's entry, one created with
/// `CREATE_PRIVATE_IMAGE`, each writing a page of its own text back through
/// its own Thread cap (the `app` mode's `text` operation), since its creator
/// holds none. The write is refused `InvalidState` in the default instance,
/// whose text is the image object's, and made in the private one, whose text
/// is its own. Each starts through the host of a `job-leader` session of
/// its own (`super::job_leader`), opened through sessiond's operator SEND
/// among `caps`.
pub(super) fn private_app_text(caps: &Caps)
{
    let leader = JobLeader::open(caps, PHASE);
    let host = Host::start(&leader, PHASE);
    let data = fixtures_set();
    let set = Set::parse(data.bytes()).expect("app create: the fixtures set parses");
    let launch = Launch {
        app: Apps::of(&set).identity,
        identifier: IDENTITY_APP,
        entry: IDENTITY_ENTRY,
    };
    for (flags, sharing, what) in [
        (0, "shared", "a shared app instance"),
        (
            procmgr_labels::CREATE_PRIVATE_IMAGE,
            "private",
            "a private app instance",
        ),
    ]
    {
        let reply = create_app_at(
            host.relay(),
            &launch.app,
            &launch.target(),
            (flags, None, None),
            &["app", "text", sharing],
        );
        run(&reply, what);
    }
    host.close(PHASE);
    leader.close(PHASE);
}
