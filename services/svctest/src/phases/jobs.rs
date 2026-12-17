// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/jobs.rs

//! procmgr's jobs (docs/process-lifecycle.md § Jobs and Job Control):
//! `CONFIGURE_TREE`'s job-root mark, the job-root capability's `LIST_JOBS`,
//! and the verbs on a handle naming a job
//! (services/procmgr/docs/ipc-interface.md § Label 51: `CONFIGURE_TREE`,
//! § Label 52: `LIST_JOBS`, § Label 53: `DESTROY_JOB`), and sessiond's
//! listing and stop of a session's jobs (`ipc::stop_labels`).
//!
//! The mark is shown through the `session-launcher` fixture's relay on its
//! session creator, which it needs, on the fixtures set's hidden entry; under
//! a set that stages the fixture not, those checks are skipped by a line
//! that names them. The jobs are a `job-leader` session's
//! (`super::job_leader`): sessiond marks its leader a job root, and each
//! create the leader relays starts a job of its own. Each job's first
//! process is the second app's entry running the `first` operation of
//! program-modes' `app` mode (services/fixtures/program-modes/README.md
//! § app): it creates a program of its own app and the identity app's
//! entry, each running `spin`, launches and starts both, and passes their
//! launchers to svctest.
//!
//! The phase requires:
//!
//! - `CONFIGURE_TREE` marks a process before its start a job root, and its
//!   commit replies the job-root capability, which lists no job; the mark
//!   staged twice is refused `INVALID_ARGUMENT`, a round after the commit
//!   `COMMITTED`, one on a started process `ALREADY_STARTED`, and one on a
//!   process not created on the session creator by its holder (svctest's
//!   own child, a job's first process the session's leader created)
//!   `UNAUTHORIZED`; once the marked process has ended, its job-root
//!   capability lists nothing (`INVALID_BADGE`);
//! - each create of the session's leader starts a job of its own, which the
//!   processes its first process creates, of its own app or another, join:
//!   sessiond lists two jobs of the session under two keys below bit 47,
//!   each with pages, and a `STOP` or a `CONTINUE` on a handle naming one
//!   job reaches its processes, posted to their observers and the job's,
//!   and none of the other job's nor the leader, also once the job's first
//!   process has exited;
//! - sessiond's `STOP_CANDIDATE` of a job's key destroys every process of
//!   the job it names, the job's observer posted its end
//!   (`OBSERVE_CAUSE_JOB_ENDED`); the key, and a key of the listing before,
//!   are then answered `NO_CANDIDATE`;
//! - `DESTROY_PROCESS` on the other job's first process's launcher destroys
//!   that job, its end posted;
//! - the request gate refuses `LIST_JOBS` on a launcher.

use std::time::{Duration, Instant};

use ipc::gate::Refusal;
use ipc::procmgr_labels::{
    self, JOB_CONTROL_HANDLE, JOB_CONTROL_RIGHTS, OBSERVE_CAUSE_DESTROYED, OBSERVE_CAUSE_JOB_ENDED,
    OBSERVE_CAUSE_REQUESTED, OBSERVE_EVENT_CONTINUE, OBSERVE_EVENT_END, OBSERVE_EVENT_STOP,
    ObserverEvent, TreeRound,
};
use ipc::{IpcMessage, procmgr_errors, stop_labels};
use objsig::app::Set;
use std::os::seraph::current_ipc_buf;
use svctest_fixtures::Fixture;
use svctest_fixtures::apps::{
    HIDDEN_APP, HIDDEN_ENTRY, IDENTITY_APP, IDENTITY_ENTRY, SECOND_APP, SECOND_ENTRY,
    SECOND_PROGRAM,
};

use super::app_create::{
    Creator, Launch, Observer, answer_directories, create_app, create_app_at, created, exit_reason,
    hex, narrowed_cap,
};
use super::app_read::{App, fixtures_set, row};
use super::app_view::{View, Views};
use super::job_leader::JobLeader;
use crate::bootstrap::Caps;
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: procmgr_jobs_phase,
    }]
}

const PHASE: &str = "procmgr_jobs";

/// The `first` operation's call carrying its two children's launchers
/// (services/fixtures/program-modes/src/app.rs).
const FIRST_MEMBERS: u64 = 7;

/// The `first` operation's last call, whose answer it exits on.
const FIRST_WAIT: u64 = 8;

/// How long the phase waits for a child's call, or for a process's exit.
const WAIT_MS: u64 = 10_000;

/// How long a stopped process is left before the phase checks it did not
/// run.
const LEFT_FOR: Duration = Duration::from_millis(100);

/// The bit no listing key reaches (`procmgr_labels::LIST_JOBS`).
const KEY_BOUND: u64 = 1 << 47;

/// The rank at and above which sessiond lists a session, below which a job
/// (`ipc::stop_labels`).
const SESSION_RANKS: u64 = 1 << 32;

/// A process of a job: its launcher, the job-control handle its observer is
/// bound on, and the observer.
struct Member
{
    launcher: u64,
    control: u64,
    observer: Observer,
}

/// A job the session's leader created: its first process's launcher, which
/// names the job, a job-control handle narrowed from it, the job's observer,
/// the two processes its first process created, and the first process's
/// creator endpoint and create reply.
struct Job
{
    first: u64,
    control: u64,
    observer: Observer,
    members: [Member; 2],
    creator: Creator,
    reply: super::app_create::Reply,
}

/// The apps the phase creates from.
struct Apps
{
    hidden: App,
    second: App,
    identity: App,
}

/// 1. Through the fixture's relay: a process marked a job root, and the
///    refusals of `CONFIGURE_TREE`; its job root once it has ended.
/// 2. Two jobs of a `job-leader` session, listed; the verbs on one, also
///    after its first process exits.
/// 3. `STOP_CANDIDATE` of one job, and its refusals of an ended job's key
///    and of an earlier listing's.
/// 4. `DESTROY_PROCESS` of the other job.
fn procmgr_jobs_phase(caps: &Caps)
{
    let data = fixtures_set();
    let set = Set::parse(data.bytes()).expect("jobs: the fixtures set parses");
    let get = |identifier| {
        row(&set, identifier).unwrap_or_else(|| panic!("{PHASE}: no row of {identifier}"))
    };
    let apps = Apps {
        hidden: get(HIDDEN_APP),
        second: get(SECOND_APP),
        identity: get(IDENTITY_APP),
    };
    let views = Views::of(caps, PHASE);
    let relay = views.launcher();
    match relay
    {
        Some(relay) => marks(relay, views, &apps),
        None => super::fixtures::skip(PHASE, Fixture::SessionLauncher),
    }

    let leader = JobLeader::open(caps, PHASE);
    let stop = super::sessiond::stop_send(caps, PHASE);
    let a = order_job(&leader, relay, &apps, "job A");
    let b = order_job(&leader, relay, &apps, "job B");
    let first_listing = session_jobs(stop, &leader, "the first listing");
    let &[first_key, other_key] = first_listing.as_slice()
    else
    {
        panic!("{PHASE}: the first listing holds {first_listing:?}, not two jobs");
    };
    assert_ne!(
        first_key, other_key,
        "{PHASE}: two jobs listed under one key"
    );
    across_the_first_exit(&a, &b, &leader);
    let live = stop_one(stop, &leader, &a, &b, [first_key, other_key]);
    destroy_live(live);
    for job in [&a, &b]
    {
        release(job);
    }
    let _ = syscall::cap_delete(stop);
    leader.close(PHASE);
}

/// Step 1, through the fixture's relay `relay`: the hidden entry created
/// there, marked a job root before its start, the mark staged twice, a
/// round after the commit, after a start and outside the tree; the gate's
/// refusal of `LIST_JOBS` on a launcher; and the job root's listing, of no
/// job while the process lives and `INVALID_BADGE` once it has ended.
#[inline(never)]
fn marks(relay: u64, views: Views, apps: &Apps)
{
    let what = "the marked process";
    let launch = Launch {
        app: apps.hidden,
        identifier: HIDDEN_APP,
        entry: HIDDEN_ENTRY,
    };
    let reply = create_app_at(
        relay,
        &apps.hidden,
        &launch.target(),
        (0, None, None),
        &["app", "identity", HIDDEN_APP, HIDDEN_ENTRY],
    );
    let launcher = created(&reply, what);
    expect_round(
        relay,
        launcher,
        TreeRound::JobRoot,
        procmgr_errors::SUCCESS,
        "the job-root mark",
    );
    expect_round(
        relay,
        launcher,
        TreeRound::JobRoot,
        procmgr_errors::INVALID_ARGUMENT,
        "the job-root mark staged twice",
    );
    let root = commit(relay, launcher);
    expect_round(
        relay,
        launcher,
        TreeRound::JobRoot,
        procmgr_errors::COMMITTED,
        "a round after the commit",
    );
    outside_the_tree(relay, &apps.identity);
    after_start(relay, views, &apps.hidden);
    expect_refusal(
        launcher,
        &IpcMessage::builder(procmgr_labels::LIST_JOBS)
            .word(0, 0)
            .build(),
        Refusal::WrongKind,
        "LIST_JOBS on a launcher",
    );
    let before = list_jobs(root, "LIST_JOBS of the marked process's job root");
    assert_eq!(
        (before.label, before.word(0)),
        (procmgr_errors::SUCCESS, 0),
        "{PHASE}: LIST_JOBS of a job root that started no job replied {:#x} with {} jobs",
        before.label,
        before.word(0)
    );
    let installed = views.install(launcher, View::Empty, PHASE, what);
    expect_label(
        launcher,
        procmgr_labels::START_PROCESS,
        procmgr_errors::SUCCESS,
        &format!("START_PROCESS of {what}"),
    );
    let reason = super::budget::finish(launcher, what);
    assert_eq!(reason, 0, "{PHASE}: {what} exited with reason {reason:#x}");
    let after = list_jobs(root, "LIST_JOBS after the marked process's end");
    assert_eq!(
        after.label,
        procmgr_errors::INVALID_BADGE,
        "{PHASE}: LIST_JOBS after the marked process's end replied {:#x}",
        after.label
    );
    views.release(installed, PHASE, what);
    let _ = syscall::cap_delete(root);
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// `LIST_JOBS` of the first page on the job root `root` (`what`):
/// procmgr's reply.
fn list_jobs(root: u64, what: &str) -> IpcMessage
{
    call(
        root,
        &IpcMessage::builder(procmgr_labels::LIST_JOBS)
            .word(0, 0)
            .build(),
        what,
    )
}

/// Step 3: sessiond's `STOP_CANDIDATE` of a job's key in a second listing
/// through its stop SEND `stop` ends the job it names, `a` or `b`, and
/// nothing of the other, which is returned; the key, and a key of the first
/// listing (`first`), are then answered `NO_CANDIDATE`.
#[inline(never)]
fn stop_one<'a>(stop: u64, leader: &JobLeader, a: &'a Job, b: &'a Job, first: [u64; 2]) -> &'a Job
{
    let second_listing = session_jobs(stop, leader, "the second listing");
    let &[key, live_key] = second_listing.as_slice()
    else
    {
        panic!("{PHASE}: the second listing holds {second_listing:?}, not two jobs");
    };
    expect_stop(stop, key, stop_labels::SUCCESS, "STOP_CANDIDATE of a job");
    let (ended, live) = if a.observer.next() == Some(job_end())
    {
        (a, b)
    }
    else
    {
        b.observer
            .expect_event(job_end(), "the end of the job STOP_CANDIDATE named");
        (b, a)
    };
    for member in &ended.members
    {
        member
            .observer
            .expect_event(destroyed(), "a destroyed member's end");
    }
    expect_quiet(live, "STOP_CANDIDATE of the other job");
    expect_stop(
        stop,
        key,
        stop_labels::NO_CANDIDATE,
        "STOP_CANDIDATE of an ended job's key",
    );
    // Of the first listing's two keys, one differs from the live job's
    // redrawn key: the two are distinct.
    let [first_key, other_key] = first;
    let earlier = if first_key == live_key
    {
        other_key
    }
    else
    {
        first_key
    };
    expect_stop(
        stop,
        earlier,
        stop_labels::NO_CANDIDATE,
        "STOP_CANDIDATE of a key of an earlier listing",
    );
    expect_quiet(live, "a refused STOP_CANDIDATE");
    live
}

/// Step 4: `DESTROY_PROCESS` on the launcher of the `live` job's first
/// process ends that job.
#[inline(never)]
fn destroy_live(live: &Job)
{
    expect_label(
        live.first,
        procmgr_labels::DESTROY_PROCESS,
        procmgr_errors::SUCCESS,
        "DESTROY_PROCESS on a handle naming a job",
    );
    for member in &live.members
    {
        member
            .observer
            .expect_event(destroyed(), "a destroyed member's end");
    }
    live.observer
        .expect_event(job_end(), "the job's end after DESTROY_PROCESS");
}

/// Have the session's leader create a job (`what`): the job's first process,
/// started, and the two processes it created. Through the fixture's relay
/// `relay`, when staged, the mark is refused on the first process, which no
/// holder of the session creator created.
fn order_job(leader: &JobLeader, relay: Option<u64>, apps: &Apps, what: &str) -> Job
{
    let (second, identity) = (&apps.second, &apps.identity);
    let (identity_pin, identity_seal) = (hex(&identity.pin), hex(&identity.seal_hash));
    let args = [
        "app",
        "first",
        SECOND_PROGRAM,
        &identity_pin,
        &identity_seal,
        IDENTITY_APP,
        IDENTITY_ENTRY,
    ];
    let launch = Launch {
        app: *second,
        identifier: SECOND_APP,
        entry: SECOND_ENTRY,
    };
    let creator = Creator::granting();
    let reply = create_app_at(
        leader.relay(),
        second,
        &launch.target(),
        (0, None, Some(&creator)),
        &args,
    );
    let first = created(&reply, what);
    if let Some(relay) = relay
    {
        expect_round(
            relay,
            first,
            TreeRound::JobRoot,
            procmgr_errors::UNAUTHORIZED,
            "CONFIGURE_TREE on a job's first process the session's leader created",
        );
    }
    let control = narrowed_cap(first, JOB_CONTROL_HANDLE, JOB_CONTROL_RIGHTS, what);
    let observer = Observer::bind(control);
    expect_label(
        first,
        procmgr_labels::START_PROCESS,
        procmgr_errors::SUCCESS,
        &format!("START_PROCESS of {what}'s first process"),
    );
    answer_directories(&creator, &[second, identity], what);
    let reported = received(&creator, FIRST_MEMBERS, "the first process's members");
    let &[own, other] = reported.caps()
    else
    {
        panic!(
            "{PHASE}: {what}: the first process passed {} caps",
            reported.caps().len()
        );
    };
    answer(&IpcMessage::new(0), "the first process's members");
    let member = |launcher: u64| {
        let control = narrowed_cap(launcher, JOB_CONTROL_HANDLE, JOB_CONTROL_RIGHTS, what);
        Member {
            launcher,
            control,
            observer: Observer::bind(control),
        }
    };
    Job {
        first,
        control,
        observer,
        members: [member(own), member(other)],
        creator,
        reply,
    }
}

/// Step 2's verbs on job `a`: a `STOP` and a `CONTINUE` reach each of its
/// processes and none of `b`'s nor the session's leader (`leader`); its
/// first process, answered while stopped, runs only once continued, and
/// exits; then the verbs still reach the job's two other processes.
fn across_the_first_exit(a: &Job, b: &Job, leader: &JobLeader)
{
    verb(a, b, leader, procmgr_labels::STOP, OBSERVE_EVENT_STOP);
    let _ = received(&a.creator, FIRST_WAIT, "the first process's last call");
    answer(&IpcMessage::new(0), "the first process's last call");
    std::thread::sleep(LEFT_FOR);
    assert_eq!(
        exit_reason(a.first),
        None,
        "{PHASE}: job A's first process ran while its job was stopped"
    );
    verb(
        a,
        b,
        leader,
        procmgr_labels::CONTINUE,
        OBSERVE_EVENT_CONTINUE,
    );
    let start = Instant::now();
    let reason = loop
    {
        if let Some(reason) = exit_reason(a.first)
        {
            break reason;
        }
        assert!(
            start.elapsed() < Duration::from_millis(WAIT_MS),
            "{PHASE}: job A's first process did not exit"
        );
        std::thread::yield_now();
    };
    assert_eq!(
        reason, 0,
        "{PHASE}: job A's first process exited with reason {reason:#x}"
    );
    verb(a, b, leader, procmgr_labels::STOP, OBSERVE_EVENT_STOP);
    verb(
        a,
        b,
        leader,
        procmgr_labels::CONTINUE,
        OBSERVE_EVENT_CONTINUE,
    );
}

/// Send `label` (`STOP` or `CONTINUE`) on job `a`'s handle, and require
/// `event` posted to each of its processes' observers and to the job's,
/// nothing to `b`'s, and the session's leader still answering.
fn verb(a: &Job, b: &Job, leader: &JobLeader, label: u64, event: u8)
{
    expect_label(a.control, label, procmgr_errors::SUCCESS, "a verb on job A");
    for member in &a.members
    {
        member
            .observer
            .expect(event, OBSERVE_CAUSE_REQUESTED, "a verb on a member's job");
    }
    a.observer
        .expect(event, OBSERVE_CAUSE_REQUESTED, "a verb on the job");
    expect_quiet(b, "a verb on the other job");
    assert!(
        leader.answers(),
        "{PHASE}: the session's leader does not answer after a verb on a job it started"
    );
}

/// Require nothing posted to `job`'s observers or its processes'.
fn expect_quiet(job: &Job, what: &str)
{
    job.observer.expect_none(what);
    for member in &job.members
    {
        member.observer.expect_none(what);
    }
}

/// The event a destroyed process's observer is posted.
fn destroyed() -> ObserverEvent
{
    ObserverEvent {
        event: OBSERVE_EVENT_END,
        cause: OBSERVE_CAUSE_DESTROYED,
        code: u32::try_from(syscall_abi::EXIT_KILLED).unwrap_or(u32::MAX),
        stated: false,
    }
}

/// The event a job's observer is posted when its last process ends.
fn job_end() -> ObserverEvent
{
    ObserverEvent {
        event: OBSERVE_EVENT_END,
        cause: OBSERVE_CAUSE_JOB_ENDED,
        code: 0,
        stated: false,
    }
}

/// The keys of the jobs of `leader`'s session, in the order sessiond's
/// `LIST_CANDIDATES` walk through its stop SEND `stop` lists them after
/// the session (`what`): every key nonzero and below bit 47 and every job
/// with pages.
fn session_jobs(stop: u64, leader: &JobLeader, what: &str) -> Vec<u64>
{
    let listed = super::svcmgr::list_candidates(stop, PHASE);
    let at = listed
        .iter()
        .position(|c| c.key == leader.key() && c.rank >= SESSION_RANKS)
        .unwrap_or_else(|| panic!("{PHASE}: {what}: the session is not listed: {listed:?}"));
    let jobs: Vec<_> = listed
        .iter()
        .skip(at.saturating_add(1))
        .take_while(|c| c.rank < SESSION_RANKS)
        .collect();
    for job in &jobs
    {
        assert!(
            job.key != 0 && job.key < KEY_BOUND && job.pages > 0,
            "{PHASE}: {what}: a job listed under key {:#x} with {} pages",
            job.key,
            job.pages
        );
    }
    jobs.iter().map(|job| job.key).collect()
}

/// `STOP_CANDIDATE` of `key` through sessiond's stop SEND `stop` (`what`),
/// and require `want`.
fn expect_stop(stop: u64, key: u64, want: u64, what: &str)
{
    let label = super::svcmgr::stop_candidate(stop, key);
    assert_eq!(
        label, want,
        "{PHASE}: {what}: sessiond replied {label:#x}, not {want:#x}"
    );
}

/// The `CONFIGURE_TREE` round `round` on the process `handle` names,
/// through the fixture's relay `relay` (`what`); procmgr's reply.
fn round(relay: u64, handle: u64, round: TreeRound, what: &str) -> IpcMessage
{
    let copy = syscall::cap_derive(handle, syscall::RIGHTS_EP_SEND)
        .unwrap_or_else(|e| panic!("{PHASE}: {what}: copying the handle failed ({e})"));
    let reply = call(relay, &procmgr_labels::tree_round(copy, round), what);
    // A moved cap's handle is stale, and one a refusal left here is freed.
    let _ = syscall::cap_delete(copy);
    reply
}

/// Send the round `round` as [`round`] does, and require `want` and no
/// cap.
fn expect_round(relay: u64, handle: u64, kind: TreeRound, want: u64, what: &str)
{
    let reply = round(relay, handle, kind, what);
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    assert!(
        reply.label == want && reply.caps().is_empty(),
        "{PHASE}: {what}: procmgr replied {:#x} with {} caps, not {want:#x}",
        reply.label,
        reply.caps().len()
    );
}

/// Commit the configuration of the process `handle` names through `relay`:
/// the job-root capability the commit replies.
fn commit(relay: u64, handle: u64) -> u64
{
    let reply = round(relay, handle, TreeRound::Commit, "the commit");
    match (reply.label, reply.caps())
    {
        (procmgr_errors::SUCCESS, &[root]) => root,
        (label, caps) => panic!(
            "{PHASE}: the commit replied {label:#x} with {} caps, not the job root",
            caps.len()
        ),
    }
}

/// The mark refused `UNAUTHORIZED` on svctest's own child, which no session
/// creator created.
fn outside_the_tree(relay: u64, identity: &App)
{
    let launch = Launch {
        app: *identity,
        identifier: IDENTITY_APP,
        entry: IDENTITY_ENTRY,
    };
    let reply = create_app(identity, &launch.target(), 0, None, &["app", "spin"]);
    let child = created(&reply, "svctest's own child");
    expect_round(
        relay,
        child,
        TreeRound::JobRoot,
        procmgr_errors::UNAUTHORIZED,
        "CONFIGURE_TREE on svctest's own child",
    );
    expect_label(
        child,
        procmgr_labels::DESTROY_PROCESS,
        procmgr_errors::SUCCESS,
        "DESTROY_PROCESS of svctest's own child",
    );
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// The mark refused `ALREADY_STARTED` on a started process the session
/// creator created: the hidden entry, running `spin`.
fn after_start(relay: u64, views: Views, hidden: &App)
{
    let what = "a started process of the session creator";
    let launch = Launch {
        app: *hidden,
        identifier: HIDDEN_APP,
        entry: HIDDEN_ENTRY,
    };
    let reply = create_app_at(
        relay,
        hidden,
        &launch.target(),
        (0, None, None),
        &["app", "spin"],
    );
    let child = created(&reply, what);
    let installed = views.install(child, View::Empty, PHASE, what);
    expect_label(
        child,
        procmgr_labels::START_PROCESS,
        procmgr_errors::SUCCESS,
        &format!("START_PROCESS of {what}"),
    );
    expect_round(
        relay,
        child,
        TreeRound::JobRoot,
        procmgr_errors::ALREADY_STARTED,
        "CONFIGURE_TREE after the start",
    );
    expect_label(
        child,
        procmgr_labels::DESTROY_PROCESS,
        procmgr_errors::SUCCESS,
        &format!("DESTROY_PROCESS of {what}"),
    );
    views.release(installed, PHASE, what);
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// Free what `job` holds, its processes ended.
fn release(job: &Job)
{
    for member in &job.members
    {
        let _ = syscall::cap_delete(member.control);
        let _ = syscall::cap_delete(member.launcher);
    }
    let _ = syscall::cap_delete(job.control);
    for &cap in job.reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// The next call a child makes on `creator`'s endpoint, which must be
/// labelled `label` (`what`).
fn received(creator: &Creator, label: u64, what: &str) -> IpcMessage
{
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let msg = unsafe { ipc::ipc_recv_timeout(creator.endpoint(), current_ipc_buf(), WAIT_MS) }
        .unwrap_or_else(|e| panic!("{PHASE}: {what}: the child never called ({e})"));
    assert_eq!(
        msg.label,
        label,
        "{PHASE}: {what}: the child called with label {} and word {:#x}",
        msg.label,
        msg.word(0)
    );
    msg
}

/// Answer the call svctest last received with `msg` (`what`).
fn answer(msg: &IpcMessage, what: &str)
{
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_reply(msg, current_ipc_buf()) }
        .unwrap_or_else(|e| panic!("{PHASE}: answering {what} failed ({e})"));
}

/// What procmgr answered `msg` sent on `target` (`what`).
fn call(target: u64, msg: &IpcMessage, what: &str) -> IpcMessage
{
    crate::ipc_util::procmgr_call(target, msg)
        .unwrap_or_else(|e| panic!("{PHASE}: {what}: ipc_call failed ({e})"))
}

/// Send the data-less `label` on `target` (`what`) and require `want`.
fn expect_label(target: u64, label: u64, want: u64, what: &str)
{
    let reply = call(target, &IpcMessage::new(label), what);
    assert_eq!(
        reply.label, want,
        "{PHASE}: {what}: procmgr replied {:#x}, not {want:#x}",
        reply.label
    );
}

/// Assert procmgr's request gate refused `msg` sent on `target` (`what`)
/// for `want`.
fn expect_refusal(target: u64, msg: &IpcMessage, want: Refusal, what: &str)
{
    let reply = call(target, msg, what);
    assert_eq!(
        ipc::gate::refusal_of(&reply),
        Some(want),
        "{PHASE}: {what} was answered {:#x}, not the gate's {want:?}",
        reply.label
    );
}
