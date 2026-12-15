// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/jobs.rs

//! procmgr's jobs (docs/process-lifecycle.md § Jobs and Job Control):
//! `CONFIGURE_TREE`'s job-root mark, the job-root capability's `LIST_JOBS`
//! and `DESTROY_JOB`, and the verbs on a handle naming a job
//! (services/procmgr/docs/ipc-interface.md § Label 51: `CONFIGURE_TREE`,
//! § Label 52: `LIST_JOBS`, § Label 53: `DESTROY_JOB`).
//!
//! The job leader is the fixtures set's hidden entry, created through the
//! `session-launcher` fixture's relay on its session creator, which the mark
//! needs, and run as the job-leader app of program-modes' `app` mode (its
//! `leader` operation, services/fixtures/program-modes/README.md § app). On
//! each order the leader creates the second app's entry, a job's first
//! process, running the `first` operation: it creates a program of its own
//! app and the identity app's entry, each running `spin`, starts both, and
//! passes their launchers to svctest. Under a set that stages the fixture
//! not, the phase is skipped by a line that names it.
//!
//! The phase requires:
//!
//! - `CONFIGURE_TREE` marks the leader, before its start, a job root, and
//!   its commit replies the job-root capability; the mark staged twice is
//!   refused `INVALID_ARGUMENT`, a round after the commit `COMMITTED`,
//!   one on a started process `ALREADY_STARTED`, and
//!   one on a process not created on the session creator by its holder
//!   (svctest's own child, the leader's child) `UNAUTHORIZED`;
//! - each create of the leader starts a job of its own, which the processes
//!   its first process creates, of its own app or another, join: `LIST_JOBS`
//!   lists two jobs under two keys below bit 47, each with pages, and a
//!   `STOP` or a `CONTINUE` on a handle naming one job reaches its
//!   processes, posted to their observers and the job's, and none of the
//!   other job's nor the leader, also once the job's first process has
//!   exited;
//! - `DESTROY_JOB` of a key destroys every process of the job it names, the
//!   job's observer posted its end (`OBSERVE_CAUSE_JOB_ENDED`); the key, and a
//!   key of the listing before, are then refused `INVALID_ARGUMENT`;
//! - once the leader has ended, its job-root capability lists nothing
//!   (`INVALID_BADGE`), and `DESTROY_PROCESS` on the other job's first
//!   process's launcher destroys that job, its end posted;
//! - the request gate refuses `LIST_JOBS` on a launcher.

use std::time::{Duration, Instant};

use ipc::gate::Refusal;
use ipc::procmgr_labels::{
    self, JOB_CONTROL_HANDLE, JOB_CONTROL_RIGHTS, OBSERVE_CAUSE_DESTROYED, OBSERVE_CAUSE_JOB_ENDED,
    OBSERVE_CAUSE_REQUESTED, OBSERVE_EVENT_CONTINUE, OBSERVE_EVENT_END, OBSERVE_EVENT_STOP,
    ObserverEvent, TreeRound,
};
use ipc::{IpcMessage, procmgr_errors};
use objsig::app::Set;
use std::os::seraph::current_ipc_buf;
use svctest_fixtures::apps::{
    HIDDEN_APP, HIDDEN_ENTRY, IDENTITY_APP, IDENTITY_ENTRY, SECOND_APP, SECOND_ENTRY,
    SECOND_PROGRAM,
};

use super::app_create::{
    Creator, Launch, Observer, create_app, create_app_at, created, exit_reason, hex, narrowed_cap,
};
use super::app_read::{App, directory_path, fixtures_set, row};
use super::app_view::{Installed, View, Views};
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

/// The `leader` operation's call for an order
/// (services/fixtures/program-modes/src/app.rs).
const LEADER_READY: u64 = 3;

/// The order to create a job's first process, carrying its creator SEND.
const LEADER_CREATE: u64 = 4;

/// The order to exit.
const LEADER_EXIT: u64 = 5;

/// The `leader` operation's call carrying a created child's launcher.
const LEADER_CREATED: u64 = 6;

/// The `first` operation's call carrying its two children's launchers.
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

/// A process of a job: its launcher, the job-control handle its observer is
/// bound on, and the observer.
struct Member
{
    launcher: u64,
    control: u64,
    observer: Observer,
}

/// A job the leader created: its first process's launcher, which names the
/// job, a job-control handle narrowed from it, the job's observer, the two
/// processes its first process created, the first process's creator
/// endpoint, and its view's install.
struct Job
{
    first: u64,
    control: u64,
    observer: Observer,
    members: [Member; 2],
    creator: Creator,
    installed: Installed,
}

/// The job leader: its create's reply, its launcher, its creator endpoint,
/// its job-root capability, a job-control handle on it and the observer
/// bound there, and its view's install.
struct Leader
{
    reply: super::app_create::Reply,
    launcher: u64,
    creator: Creator,
    root: u64,
    control: u64,
    observer: Observer,
    installed: Installed,
}

/// The apps the phase creates from.
struct Apps
{
    hidden: App,
    second: App,
    identity: App,
}

/// 1. The leader, marked a job root, and the refusals of `CONFIGURE_TREE`.
/// 2. Two jobs, listed; the verbs on one, also after its first process
///    exits.
/// 3. `DESTROY_JOB`, and its refusals of an ended job's key and of an
///    earlier listing's.
/// 4. The leader's end, and `DESTROY_PROCESS` of the other job.
fn procmgr_jobs_phase(caps: &Caps)
{
    let views = Views::of(caps, PHASE);
    let Some(relay) = views.launcher()
    else
    {
        Views::skip(PHASE, "the job leader");
        return;
    };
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
    let leader = mark_leader(relay, views, &apps);
    let a = order_job(&leader.creator, relay, views, &apps.second, "job A");
    let b = order_job(&leader.creator, relay, views, &apps.second, "job B");
    let first_listing = list(leader.root, "the first listing");
    let &[(first_key, _), (other_key, _)] = first_listing.as_slice()
    else
    {
        panic!("{PHASE}: the first listing holds {first_listing:?}, not two jobs");
    };
    assert_ne!(
        first_key, other_key,
        "{PHASE}: two jobs listed under one key"
    );
    across_the_first_exit(&a, &b, &leader.observer);
    let live = destroy_one(&leader, &a, &b, [first_key, other_key]);
    end_leader(&leader, live);
    for job in [&a, &b]
    {
        release(job, views);
    }
    views.release(leader.installed, PHASE, "the job leader");
    let _ = syscall::cap_delete(leader.control);
    let _ = syscall::cap_delete(leader.root);
    for &cap in leader.reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// Step 1: the leader created through the fixture's relay `relay`, marked a
/// job root before its start, and started; the refusals of `CONFIGURE_TREE`
/// of the mark staged twice, after the commit, after a start and outside the
/// tree, and the gate's of
/// `LIST_JOBS` on a launcher.
#[inline(never)]
fn mark_leader(relay: u64, views: Views, apps: &Apps) -> Leader
{
    let creator = Creator::granting();
    let reply = create_leader(relay, apps, &creator);
    let launcher = created(&reply, "the job leader");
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
    let control = narrowed_cap(
        launcher,
        JOB_CONTROL_HANDLE,
        JOB_CONTROL_RIGHTS,
        "the leader's job-control handle",
    );
    let observer = Observer::bind(control);
    let installed = views.install(
        launcher,
        View::Creating(&apps.hidden),
        PHASE,
        "the job leader",
    );
    expect_label(
        launcher,
        procmgr_labels::START_PROCESS,
        procmgr_errors::SUCCESS,
        "START_PROCESS of the job leader",
    );
    expect_refusal(
        launcher,
        &IpcMessage::builder(procmgr_labels::LIST_JOBS)
            .word(0, 0)
            .build(),
        Refusal::WrongKind,
        "LIST_JOBS on a launcher",
    );
    Leader {
        reply,
        launcher,
        creator,
        root,
        control,
        observer,
        installed,
    }
}

/// Step 3: `DESTROY_JOB` of a key of a second listing ends the job it names,
/// `a` or `b`, and nothing of the other, which is returned; the key, and
/// a key of the first listing (`first`), are then refused.
#[inline(never)]
fn destroy_one<'a>(leader: &Leader, a: &'a Job, b: &'a Job, first: [u64; 2]) -> &'a Job
{
    let second_listing = list(leader.root, "the second listing");
    let &[(key, _), (live_key, _)] = second_listing.as_slice()
    else
    {
        panic!("{PHASE}: the second listing holds {second_listing:?}, not two jobs");
    };
    expect_destroy_job(leader.root, key, procmgr_errors::SUCCESS, "DESTROY_JOB");
    let (ended, live) = if a.observer.next() == Some(job_end())
    {
        (a, b)
    }
    else
    {
        b.observer
            .expect_event(job_end(), "the end of the job DESTROY_JOB named");
        (b, a)
    };
    for member in &ended.members
    {
        member
            .observer
            .expect_event(destroyed(), "a destroyed member's end");
    }
    expect_quiet(live, "DESTROY_JOB of the other job");
    expect_destroy_job(
        leader.root,
        key,
        procmgr_errors::INVALID_ARGUMENT,
        "DESTROY_JOB of an ended job's key",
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
    expect_destroy_job(
        leader.root,
        earlier,
        procmgr_errors::INVALID_ARGUMENT,
        "DESTROY_JOB of a key of an earlier listing",
    );
    expect_quiet(live, "a refused DESTROY_JOB");
    live
}

/// Step 4: the leader ordered to exit, after which its job-root capability
/// lists nothing; `DESTROY_PROCESS` on the launcher of the `live` job's
/// first process ends that job.
#[inline(never)]
fn end_leader(leader: &Leader, live: &Job)
{
    let _ = received(&leader.creator, LEADER_READY, "the leader's last call");
    answer(&IpcMessage::new(LEADER_EXIT), "the exit order");
    let reason = super::budget::finish(leader.launcher, "the job leader");
    assert_eq!(
        reason, 0,
        "{PHASE}: the job leader exited with reason {reason:#x}"
    );
    let after = call(
        leader.root,
        &IpcMessage::builder(procmgr_labels::LIST_JOBS)
            .word(0, 0)
            .build(),
        "LIST_JOBS after the leader's end",
    );
    assert_eq!(
        after.label,
        procmgr_errors::INVALID_BADGE,
        "{PHASE}: LIST_JOBS after the leader's end replied {:#x}",
        after.label
    );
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

/// The leader's create, through the fixture's relay `relay` with
/// `creator` its creator endpoint: the hidden entry running the `leader`
/// operation over the second app's entry, whose `first` operation creates
/// the second app's own program and the identity app's entry.
fn create_leader(relay: u64, apps: &Apps, creator: &Creator) -> super::app_create::Reply
{
    let (hidden, second, identity) = (&apps.hidden, &apps.second, &apps.identity);
    let (second_dir, identity_dir) = (directory_path(second), directory_path(identity));
    let (second_pin, second_seal) = (hex(&second.pin), hex(&second.seal_hash));
    let (identity_pin, identity_seal) = (hex(&identity.pin), hex(&identity.seal_hash));
    let args: [&str; 15] = [
        "app",
        "leader",
        &second_dir,
        &second_pin,
        &second_seal,
        SECOND_APP,
        SECOND_ENTRY,
        "app",
        "first",
        SECOND_PROGRAM,
        &identity_dir,
        &identity_pin,
        &identity_seal,
        IDENTITY_APP,
        IDENTITY_ENTRY,
    ];
    let launch = Launch {
        app: *hidden,
        identifier: HIDDEN_APP,
        entry: HIDDEN_ENTRY,
    };
    create_app_at(
        relay,
        hidden,
        &launch.target(),
        (0, None, Some(creator)),
        &args,
    )
}

/// Order the leader to create a job (`what`): the job's first process, its
/// view installed and started, and the two processes it created.
fn order_job(leader_creator: &Creator, relay: u64, views: Views, second: &App, what: &str) -> Job
{
    let _ = received(leader_creator, LEADER_READY, "the leader's order call");
    let creator = Creator::granting();
    answer(
        &IpcMessage::builder(LEADER_CREATE)
            .cap(creator.send())
            .build(),
        "the create order",
    );
    let made = received(leader_creator, LEADER_CREATED, "the leader's created call");
    let &[first] = made.caps()
    else
    {
        panic!(
            "{PHASE}: {what}: the leader's create replied {:#x}",
            made.word(0)
        );
    };
    answer(&IpcMessage::new(0), "the leader's created call");
    expect_round(
        relay,
        first,
        TreeRound::JobRoot,
        procmgr_errors::UNAUTHORIZED,
        "CONFIGURE_TREE on the leader's child",
    );
    let control = narrowed_cap(first, JOB_CONTROL_HANDLE, JOB_CONTROL_RIGHTS, what);
    let observer = Observer::bind(control);
    let installed = views.install(first, View::Creating(second), PHASE, what);
    expect_label(
        first,
        procmgr_labels::START_PROCESS,
        procmgr_errors::SUCCESS,
        &format!("START_PROCESS of {what}'s first process"),
    );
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
        installed,
    }
}

/// Step 2's verbs on job `a`: a `STOP` and a `CONTINUE` reach each of its
/// processes and none of `b`'s nor the leader's (`leader`); its first
/// process, answered while stopped, runs only once continued, and exits;
/// then the verbs still reach the job's two other processes.
fn across_the_first_exit(a: &Job, b: &Job, leader: &Observer)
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
/// and nothing to `b`'s nor to the leader's.
fn verb(a: &Job, b: &Job, leader: &Observer, label: u64, event: u8)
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
    leader.expect_none("a verb on a job the leader started");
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

/// The jobs of the job root `root`, a listing's first page: each job's key
/// and pages, every key nonzero and below bit 47 and every job with pages.
fn list(root: u64, what: &str) -> Vec<(u64, u64)>
{
    let reply = call(
        root,
        &IpcMessage::builder(procmgr_labels::LIST_JOBS)
            .word(0, 0)
            .build(),
        what,
    );
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "{PHASE}: {what}: LIST_JOBS replied {:#x}",
        reply.label
    );
    let count = usize::try_from(reply.word(0)).expect("a page count fits a usize");
    let jobs: Vec<(u64, u64)> = (0..count)
        .map(|entry| {
            let mut name = [0u8; ipc::svcmgr_labels::NAME_MAX];
            let (key, _, pages) = procmgr_labels::unpack_job_entry(reply.words(), entry, &mut name)
                .unwrap_or_else(|| panic!("{PHASE}: {what}: entry {entry} does not unpack"));
            (key, pages)
        })
        .collect();
    for &(key, pages) in &jobs
    {
        assert!(
            key != 0 && key < KEY_BOUND && pages > 0,
            "{PHASE}: {what}: a job listed under key {key:#x} with {pages} pages"
        );
    }
    jobs
}

/// `DESTROY_JOB` of `key` on the job root `root` (`what`), and require
/// `want`.
fn expect_destroy_job(root: u64, key: u64, want: u64, what: &str)
{
    let reply = call(
        root,
        &IpcMessage::builder(procmgr_labels::DESTROY_JOB)
            .word(0, key)
            .build(),
        what,
    );
    assert_eq!(
        reply.label, want,
        "{PHASE}: {what}: procmgr replied {:#x}, not {want:#x}",
        reply.label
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
fn release(job: &Job, views: Views)
{
    views.release(job.installed, PHASE, "a job's first process");
    for member in &job.members
    {
        let _ = syscall::cap_delete(member.control);
        let _ = syscall::cap_delete(member.launcher);
    }
    let _ = syscall::cap_delete(job.control);
    let _ = syscall::cap_delete(job.first);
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
