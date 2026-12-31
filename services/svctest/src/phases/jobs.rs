// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/jobs.rs

//! procmgr's jobs (docs/process-lifecycle.md § Jobs and Job Control): the
//! verbs on a handle naming a job (services/procmgr/docs/ipc-interface.md
//! § Label 53: `DESTROY_JOB`), and sessiond's listing and stop of a
//! session's jobs (`ipc::stop_labels`).
//!
//! The jobs are a `job-leader` session's (`super::job_leader`): sessiond
//! marks its leader a job root (`CONFIGURE_TREE`, § Label 51), and each
//! create the leader relays starts a job of its own. The mark's refusals
//! and the job root's `LIST_JOBS` (§ Label 52), which only the holder of
//! the session creator reaches, are host tests of procmgr's job table
//! (`process_table::jobs`). Each job's first
//! process is the second app's entry running the `first` operation of
//! program-modes' `app` mode (services/fixtures/program-modes/README.md
//! § app): it creates a program of its own app and the identity app's
//! entry, each running `spin`, launches and starts both, and passes their
//! launchers to svctest.
//!
//! The phase requires:
//!
//! - each create of the session's leader starts a job of its own, which the
//!   processes its first process creates, of its own app or another, join:
//!   sessiond lists two jobs of the session under two keys below bit 47,
//!   each with pages, and a `STOP` or a `CONTINUE` on a handle naming one
//!   job reaches its processes, posted to their observers and the job's,
//!   and none of the other job's nor the leader, also once the job's first
//!   process has exited; a job observer bound without
//!   `OBSERVE_TRANSITIONS` on a queue of one entry is posted none of the
//!   verbs, and the job's end once it ends, whatever verbs came before;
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
    ObserverEvent,
};
use ipc::{IpcMessage, procmgr_errors, stop_labels};
use objsig::app::Set;
use std::os::seraph::current_ipc_buf;
use svctest_fixtures::apps::{
    IDENTITY_APP, IDENTITY_ENTRY, SECOND_APP, SECOND_ENTRY, SECOND_PROGRAM,
};

use super::app_create::{
    Creator, Launch, Observer, answer_directories, create_app_at, created, exit_reason, hex,
    narrowed_cap,
};
use super::app_read::{App, fixtures_set, row};
use super::job_leader::JobLeader;
use super::progress::Progress;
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

/// How long the phase waits for a child's call, or for the exit of a process
/// that was told to: one step each. A test wait bound.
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
/// its observer of the end alone, on a queue of one entry
/// (`Observer::bind_ends`), the two processes its first process created,
/// and the first process's creator endpoint and create reply.
struct Job
{
    first: u64,
    control: u64,
    observer: Observer,
    ends: Observer,
    members: [Member; 2],
    creator: Creator,
    reply: super::app_create::Reply,
}

/// The apps the phase creates from.
struct Apps
{
    second: App,
    identity: App,
}

/// 1. Two jobs of a `job-leader` session, listed; the verbs on one, also
///    after its first process exits.
/// 2. `STOP_CANDIDATE` of one job, and its refusals of an ended job's key
///    and of an earlier listing's.
/// 3. `DESTROY_PROCESS` of the other job.
fn procmgr_jobs_phase(caps: &Caps)
{
    let data = fixtures_set();
    let set = Set::parse(data.bytes()).expect("jobs: the fixtures set parses");
    let get = |identifier| {
        row(&set, identifier).unwrap_or_else(|| panic!("{PHASE}: no row of {identifier}"))
    };
    let apps = Apps {
        second: get(SECOND_APP),
        identity: get(IDENTITY_APP),
    };
    let leader = JobLeader::open(caps, PHASE);
    let stop = super::sessiond::stop_send(caps, PHASE);
    let a = order_job(&leader, &apps, "job A");
    let b = order_job(&leader, &apps, "job B");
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

/// Which of the jobs `a` and `b` procmgr posts the end of, then the other:
/// the post follows the teardown of the job's members, which goes on after
/// the stop's reply, for as long as the system makes progress ([`Progress`]).
fn first_ended<'a>(a: &'a Job, b: &'a Job) -> (&'a Job, &'a Job)
{
    Progress::start()
        .until(Duration::from_millis(1), |_| {
            [(a, b), (b, a)]
                .into_iter()
                .find(|(ended, _)| ended.observer.next() == Some(job_end()))
        })
        .unwrap_or_else(|why| {
            panic!("{PHASE}: STOP_CANDIDATE of a job: no job's end posted: {why}")
        })
}

/// Step 2: sessiond's `STOP_CANDIDATE` of a job's key in a second listing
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
    let (ended, live) = first_ended(a, b);
    expect_job_end_alone(ended, "the end of the job STOP_CANDIDATE named");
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

/// Step 3: `DESTROY_PROCESS` on the launcher of the `live` job's first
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
    expect_job_end_alone(live, "the job's end after DESTROY_PROCESS");
}

/// Require `job`'s observer of the end alone to hold the job's end and
/// nothing else (`what`): the verbs before it posted it nothing, so its one
/// entry held the end.
fn expect_job_end_alone(job: &Job, what: &str)
{
    job.ends
        .expect_event(job_end(), &format!("{what}, to the ends-only observer"));
    job.ends
        .expect_none(&format!("{what}, after it to the ends-only observer"));
}

/// Have the session's leader create a job (`what`): the job's first process,
/// started, and the two processes it created. The request gate refuses
/// `LIST_JOBS` on the first process's launcher.
fn order_job(leader: &JobLeader, apps: &Apps, what: &str) -> Job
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
    expect_refusal(
        first,
        &IpcMessage::builder(procmgr_labels::LIST_JOBS)
            .word(0, 0)
            .build(),
        Refusal::WrongKind,
        "LIST_JOBS on a launcher",
    );
    let control = narrowed_cap(first, JOB_CONTROL_HANDLE, JOB_CONTROL_RIGHTS, what);
    let observer = Observer::bind(control);
    let ends = Observer::bind_ends(control);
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
        ends,
        members: [member(own), member(other)],
        creator,
        reply,
    }
}

/// Step 1's verbs on job `a`: a `STOP` and a `CONTINUE` reach each of its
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
    a.ends
        .expect_none("a verb on the job, to its ends-only observer");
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
    job.ends.expect_none(what);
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
