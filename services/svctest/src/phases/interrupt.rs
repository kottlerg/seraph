// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/interrupt.rs

//! procmgr's `INTERRUPT`, the per-process event queue `TAKE_EVENTS` takes,
//! and `EXIT_AS` (services/procmgr/docs/ipc-interface.md § Label 43:
//! `INTERRUPT`, § Label 47: `TAKE_EVENTS`, § Label 48: `EXIT_AS`), on the
//! fixtures set's identity app, whose program runs the `spin` and `job`
//! operations of program-modes' `app` mode
//! (services/fixtures/program-modes/README.md § app). The launcher and
//! job-control handles and the observer are `procmgr_app_create`'s
//! (`super::app_create`). The `session-launcher` fixture installs each
//! started child's view before its start (`super::app_view`); under a set
//! that stages the fixture not, the checks that start a child are skipped.
//!
//! The phase requires:
//!
//! - an `INTERRUPT` of a process with no upcall class bound applies the
//!   request's default and answers that it did: `none` leaves the process
//!   running, `stop` stops it, its stop posted with the interrupt's cause
//!   and code, and `destroy` ends it, its end posted with them;
//! - an `INTERRUPT` of a process whose handler is bound is posted, and one
//!   made while the process is stopped with a call in flight neither ends nor
//!   runs it: the call completes after the `CONTINUE`, and the handler takes
//!   the upcall then, its code the first event `TAKE_EVENTS` returns;
//! - interrupts past the queue's bound drop the oldest codes, and
//!   `TAKE_EVENTS` returns how many with the rest, oldest first;
//! - `EXIT_AS` ends the process, its end posted with the cause and code it
//!   states, marked stated, and its exit reason `EXIT_KILLED`;
//! - the request gate refuses `INTERRUPT` on svctest's own procmgr cap and
//!   on a job-control handle without its right, `TAKE_EVENTS` on a
//!   job-control handle and `EXIT_AS` on a launcher; the decoder refuses an
//!   unknown default `INVALID_ARGUMENT`.

use std::time::Duration;

use ipc::gate::Refusal;
use ipc::procmgr_labels::{
    self, EVENTS_MAX, INTERRUPT_DEFAULT_APPLIED, INTERRUPT_POSTED, InterruptDefault,
    InterruptRequest, JOB_CONTROL_HANDLE, JOB_CONTROL_RIGHTS, JOB_RIGHT_OBSERVE,
    OBSERVE_CAUSE_INTERRUPTED, OBSERVE_CAUSE_REQUESTED, OBSERVE_EVENT_CONTINUE, OBSERVE_EVENT_END,
    OBSERVE_EVENT_STOP, ObserverEvent, TakenEvents,
};
use ipc::{IpcMessage, procmgr_errors};
use objsig::app::Set;
use std::os::seraph::{current_ipc_buf, startup_info};
use svctest_fixtures::apps::{IDENTITY_APP, IDENTITY_ENTRY};

use super::app_create::{
    Creator, Launch, Observer, create_app, create_app_with, created, exit_reason, narrowed_cap,
};
use super::app_read::{fixtures_set, row};
use super::app_view::{Installed, View, Views};
use crate::bootstrap::Caps;
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: procmgr_interrupt_phase,
    }]
}

const PHASE: &str = "procmgr_interrupt";

/// The label of the `job` operation's first call, made once its handler is
/// bound (services/fixtures/program-modes/src/app.rs).
const JOB_READY: u64 = 1;

/// The label of the `job` operation's calls that carry the events it took,
/// the words of a `TAKE_EVENTS` reply.
const JOB_EVENTS: u64 = 2;

/// The code of the interrupt the `job` operation's handler takes.
const FIRST_CODE: u32 = 0x51;

/// The code of the first of the interrupts that overrun the queue.
const BURST_CODE: u32 = 0x100;

/// Interrupts past the queue's bound: the codes procmgr drops.
const OVERRUN: usize = 2;

/// The code the `job` operation's `EXIT_AS` states, as an interrupt's.
const STATED_CODE: u32 = 0x5E;

/// How long the phase waits for a child's call.
const WAIT_MS: u64 = 10_000;

/// How long a child is left before the phase checks it did not run, or did
/// not end.
const LEFT_FOR: Duration = Duration::from_millis(100);

/// 1. A process with no upcall class bound: each default of `INTERRUPT`.
/// 2. A process with its handler bound: an interrupt across a stop, the
///    queue's bound, `EXIT_AS`.
/// 3. The refusals.
fn procmgr_interrupt_phase(caps: &Caps)
{
    let data = fixtures_set();
    let set = Set::parse(data.bytes()).expect("interrupt: the fixtures set parses");
    let launch = Launch {
        app: row(&set, IDENTITY_APP).unwrap_or_else(|| panic!("{PHASE}: no row of {IDENTITY_APP}")),
        identifier: IDENTITY_APP,
        entry: IDENTITY_ENTRY,
    };
    let views = Views::of(caps, PHASE);
    if views.launcher().is_some()
    {
        defaults(&launch, views);
        handled(&launch, views);
    }
    else
    {
        Views::skip(PHASE, "the spinning app");
        Views::skip(PHASE, "the handling app");
    }
    refusals(&launch);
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

/// `INTERRUPT` the process `handle` names with `code` and `default`,
/// and require `SUCCESS` with the outcome `want`.
fn interrupt(handle: u64, code: u32, default: InterruptDefault, want: u64, what: &str)
{
    let words = InterruptRequest { code, default }.words();
    let msg = IpcMessage::builder(procmgr_labels::INTERRUPT)
        .words(0, &words)
        .build();
    let reply = call(handle, &msg, what);
    assert!(
        reply.label == procmgr_errors::SUCCESS && reply.word(0) == want,
        "{PHASE}: {what}: procmgr replied {:#x} with outcome {}, not outcome {want}",
        reply.label,
        reply.word(0)
    );
}

/// The event `event` with `cause` and `code`, procmgr's own (not stated).
fn event(event: u8, cause: u8, code: u32) -> ObserverEvent
{
    ObserverEvent {
        event,
        cause,
        code,
        stated: false,
    }
}

/// The spinning app, its view installed and started, a job-control handle
/// on it, and an observer bound on that: the create's reply, its launcher,
/// the handle, the observer and the view's install.
fn spinning(
    launch: &Launch<'_>,
    views: Views,
    what: &str,
) -> (super::app_create::Reply, u64, u64, Observer, Installed)
{
    let reply = create_app(&launch.app, &launch.target(), 0, None, &["app", "spin"]);
    let launcher = created(&reply, what);
    let job = narrowed_cap(
        launcher,
        JOB_CONTROL_HANDLE,
        JOB_CONTROL_RIGHTS,
        "a job-control handle",
    );
    let observer = Observer::bind(job);
    let installed = views.install(launcher, View::Empty, PHASE, what);
    expect_label(
        launcher,
        procmgr_labels::START_PROCESS,
        procmgr_errors::SUCCESS,
        &format!("START_PROCESS of {what}"),
    );
    (reply, launcher, job, observer, installed)
}

/// Step 1: the spinning app binds no upcall class, so each `INTERRUPT`
/// applies its default.
fn defaults(launch: &Launch<'_>, views: Views)
{
    let what = "the spinning app";
    let (reply, launcher, job, observer, installed) = spinning(launch, views, what);

    interrupt(
        job,
        1,
        InterruptDefault::None,
        INTERRUPT_DEFAULT_APPLIED,
        "INTERRUPT with no default",
    );
    std::thread::sleep(LEFT_FOR);
    assert_eq!(
        exit_reason(launcher),
        None,
        "{PHASE}: {what} ended on an interrupt with no default"
    );
    observer.expect_none("an interrupt with no default");

    interrupt(
        launcher,
        2,
        InterruptDefault::Stop,
        INTERRUPT_DEFAULT_APPLIED,
        "INTERRUPT with the stop default, on the launcher",
    );
    observer.expect_event(
        event(OBSERVE_EVENT_STOP, OBSERVE_CAUSE_INTERRUPTED, 2),
        "the interrupt's stop",
    );
    expect_label(
        job,
        procmgr_labels::CONTINUE,
        procmgr_errors::SUCCESS,
        "CONTINUE after the interrupt's stop",
    );
    observer.expect_event(
        event(OBSERVE_EVENT_CONTINUE, OBSERVE_CAUSE_REQUESTED, 0),
        "the continue",
    );

    interrupt(
        job,
        3,
        InterruptDefault::Destroy,
        INTERRUPT_DEFAULT_APPLIED,
        "INTERRUPT with the destroy default",
    );
    observer.expect_event(
        event(OBSERVE_EVENT_END, OBSERVE_CAUSE_INTERRUPTED, 3),
        "the interrupt's end",
    );
    expect_label(
        job,
        procmgr_labels::STOP,
        procmgr_errors::INVALID_BADGE,
        "STOP of the interrupted app",
    );
    views.release(installed, PHASE, what);
    let _ = syscall::cap_delete(job);
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// The next call the `job` child makes on `creator`'s endpoint, which
/// must be labelled `label` (`what`).
fn received(creator: &Creator, label: u64, what: &str) -> IpcMessage
{
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let msg = unsafe { ipc::ipc_recv_timeout(creator.endpoint(), current_ipc_buf(), WAIT_MS) }
        .unwrap_or_else(|e| panic!("{PHASE}: {what}: the child never called ({e})"));
    assert_eq!(
        msg.label, label,
        "{PHASE}: {what}: the child called with label {}",
        msg.label
    );
    msg
}

/// The events the `job` child's next call carries (`what`).
fn taken(creator: &Creator, what: &str) -> TakenEvents
{
    TakenEvents::decode(&received(creator, JOB_EVENTS, what))
        .unwrap_or_else(|| panic!("{PHASE}: {what}: the events do not decode"))
}

/// Answer the call svctest last received.
fn answer(what: &str)
{
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_reply(&IpcMessage::new(0), current_ipc_buf()) }
        .unwrap_or_else(|e| panic!("{PHASE}: answering {what} failed ({e})"));
}

/// Step 2: the `job` child binds its handler, and is interrupted while it
/// is stopped in a call, then past its queue's bound, then ends as
/// `EXIT_AS` states.
fn handled(launch: &Launch<'_>, views: Views)
{
    let what = "the handling app";
    let creator = Creator::new();
    let cause = procmgr_labels::OBSERVE_CAUSE_INTERRUPTED.to_string();
    let stated = STATED_CODE.to_string();
    let reply = create_app_with(
        &launch.app,
        &launch.target(),
        0,
        None,
        Some(&creator),
        &["app", "job", &cause, &stated],
    );
    let launcher = created(&reply, what);
    let job = narrowed_cap(
        launcher,
        JOB_CONTROL_HANDLE,
        JOB_CONTROL_RIGHTS,
        "a job-control handle",
    );
    let observer = Observer::bind(job);
    let installed = views.install(launcher, View::Empty, PHASE, what);
    expect_label(
        launcher,
        procmgr_labels::START_PROCESS,
        procmgr_errors::SUCCESS,
        &format!("START_PROCESS of {what}"),
    );
    received(&creator, JOB_READY, "the ready call");

    across_a_stop(job, launcher, &observer, &creator);
    past_the_bound(job, &creator);

    observer.expect_event(
        ObserverEvent {
            event: OBSERVE_EVENT_END,
            cause: OBSERVE_CAUSE_INTERRUPTED,
            code: STATED_CODE,
            stated: true,
        },
        "the end EXIT_AS states",
    );
    let reason = super::budget::finish(launcher, what);
    assert_eq!(
        reason,
        syscall_abi::EXIT_KILLED,
        "{PHASE}: {what} ended by EXIT_AS with reason {reason:#x}"
    );
    views.release(installed, PHASE, what);
    let _ = syscall::cap_delete(job);
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// Step 2's interrupt of the `job` child stopped in its ready call: posted,
/// the child neither ends nor runs, and its handler takes the upcall once
/// continued, its code the first event the child takes.
fn across_a_stop(job: u64, launcher: u64, observer: &Observer, creator: &Creator)
{
    let what = "the handling app";
    // Stopped with its call in flight, the child takes the upcall only once
    // continued, and the destroy default is not applied.
    expect_label(
        job,
        procmgr_labels::STOP,
        procmgr_errors::SUCCESS,
        "STOP during the call",
    );
    observer.expect_event(
        event(OBSERVE_EVENT_STOP, OBSERVE_CAUSE_REQUESTED, 0),
        "the stop",
    );
    interrupt(
        job,
        FIRST_CODE,
        InterruptDefault::Destroy,
        INTERRUPT_POSTED,
        "INTERRUPT of the stopped child",
    );
    std::thread::sleep(LEFT_FOR);
    assert_eq!(
        exit_reason(launcher),
        None,
        "{PHASE}: {what} ended on an interrupt its handler takes"
    );
    observer.expect_none("an interrupt of the stopped child");
    answer("the ready call");
    expect_label(
        job,
        procmgr_labels::CONTINUE,
        procmgr_errors::SUCCESS,
        "CONTINUE",
    );
    observer.expect_event(
        event(OBSERVE_EVENT_CONTINUE, OBSERVE_CAUSE_REQUESTED, 0),
        "the continue",
    );
    let first = taken(creator, "the first events");
    assert!(
        first.dropped == 0 && first.codes() == [FIRST_CODE],
        "{PHASE}: TAKE_EVENTS returned {} dropped and {:?}, not the interrupt's code",
        first.dropped,
        first.codes()
    );
}

/// Step 2's interrupts past the queue's bound, made while the `job` child
/// is in its events call.
fn past_the_bound(job: u64, creator: &Creator)
{
    // Interrupts past the bound while the child is in its call: the first
    // posts the upcall, the rest find it pending, and the oldest are dropped.
    let total = EVENTS_MAX.checked_add(OVERRUN).expect("a small count");
    let codes: Vec<u32> = (BURST_CODE..).take(total).collect();
    for &code in &codes
    {
        interrupt(
            job,
            code,
            InterruptDefault::Destroy,
            INTERRUPT_POSTED,
            "an interrupt past the bound",
        );
    }
    answer("the first events");
    let burst = taken(creator, "the events past the bound");
    assert!(
        burst.dropped == u64::try_from(OVERRUN).expect("a small count")
            && burst.codes() == codes.get(OVERRUN..).unwrap_or_default(),
        "{PHASE}: TAKE_EVENTS past the bound returned {} dropped and {:?}",
        burst.dropped,
        burst.codes()
    );
    answer("the events past the bound");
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

/// Step 3: the refusals, on an unstarted app's handles.
fn refusals(launch: &Launch<'_>)
{
    let what = "the refusals' app";
    let reply = create_app(&launch.app, &launch.target(), 0, None, &["app", "spin"]);
    let launcher = created(&reply, what);
    let job = narrowed_cap(
        launcher,
        JOB_CONTROL_HANDLE,
        JOB_CONTROL_RIGHTS,
        "a job-control handle",
    );
    let observer_only = narrowed_cap(
        launcher,
        JOB_CONTROL_HANDLE,
        JOB_RIGHT_OBSERVE,
        "an observing job-control handle",
    );
    let words = InterruptRequest {
        code: 0,
        default: InterruptDefault::None,
    }
    .words();
    let interrupt_msg = IpcMessage::builder(procmgr_labels::INTERRUPT)
        .words(0, &words)
        .build();
    expect_refusal(
        startup_info().procmgr_endpoint,
        &interrupt_msg,
        Refusal::WrongKind,
        "INTERRUPT on svctest's own procmgr cap",
    );
    expect_refusal(
        observer_only,
        &interrupt_msg,
        Refusal::MissingRight,
        "INTERRUPT on a job-control handle without its right",
    );
    expect_refusal(
        job,
        &IpcMessage::new(procmgr_labels::TAKE_EVENTS),
        Refusal::WrongKind,
        "TAKE_EVENTS on a job-control handle",
    );
    let exit_as = procmgr_labels::ExitAsRequest {
        cause: procmgr_labels::OBSERVE_CAUSE_EXITED,
        code: 0,
    }
    .words();
    expect_refusal(
        launcher,
        &IpcMessage::builder(procmgr_labels::EXIT_AS)
            .words(0, &exit_as)
            .build(),
        Refusal::WrongKind,
        "EXIT_AS on a launcher",
    );
    unknown_default(job);
    let _ = syscall::cap_delete(observer_only);
    let _ = syscall::cap_delete(job);
    expect_label(
        launcher,
        procmgr_labels::DESTROY_PROCESS,
        procmgr_errors::SUCCESS,
        &format!("DESTROY_PROCESS of {what}"),
    );
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// The decoder refuses an `INTERRUPT` of a default it does not know
/// `INVALID_ARGUMENT`, on the job-control handle `job`.
fn unknown_default(job: u64)
{
    let unknown_default = IpcMessage::builder(procmgr_labels::INTERRUPT)
        .word(0, 0)
        .word(1, InterruptDefault::Destroy.code().saturating_add(1))
        .build();
    let refused = call(job, &unknown_default, "INTERRUPT with an unknown default");
    assert_eq!(
        refused.label,
        procmgr_errors::INVALID_ARGUMENT,
        "{PHASE}: INTERRUPT with an unknown default replied {:#x}",
        refused.label
    );
}
