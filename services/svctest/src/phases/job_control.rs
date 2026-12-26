// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/job_control.rs

//! procmgr's job control on a process handle: `STOP`, `CONTINUE`,
//! `STOP_SELF` and the observers `OBSERVE` binds
//! (services/procmgr/docs/ipc-interface.md § Label 41: `STOP`, § Label 42:
//! `CONTINUE`, § Label 44: `OBSERVE`, § Label 46: `STOP_SELF`), and the
//! arbitration of a stop's hold of a space with a capture's
//! (docs/process-lifecycle.md § Stop, Capture and Dump Holds). The job-control
//! handle a launcher narrows to is `procmgr_app_create`'s
//! (`super::app_create`).
//!
//! The phase requires:
//!
//! - a call a child has in flight across its stop completes after the
//!   `CONTINUE`, with the reply sent while the child was stopped: the child
//!   does not run until then, a second `STOP` posts nothing, and its
//!   observer is posted the stop and its end with its exit code; the
//!   `CONTINUE` is answered `SUCCESS` and posted before the end, or
//!   `INVALID_BADGE` with nothing posted when the child, which ends as soon
//!   as it runs, ended during the continue; a delegate holding the child's own space cap can neither hold nor
//!   release the space while the stop holds it;
//! - `STOP_SELF` stops the caller until a `CONTINUE`, its stop posted with
//!   the caller's own cause;
//! - a destroy of a stopped process ends it, its end posted as a destroy;
//! - a `SNAPSHOT` of a stopped process, and a `CHECKPOINT` of one at its
//!   quiesce point, complete and leave it stopped: the child writes no line
//!   until the `CONTINUE`, which is answered `SUCCESS` and posted;
//! - stops and continues racing captures of the same process are each
//!   answered `SUCCESS` and posted before their reply, and each capture
//!   `SUCCESS`; the last stop stands once the captures beside it have
//!   ended, the child writing no line until its `CONTINUE`;
//! - an observer bound without `OBSERVE_TRANSITIONS` on a queue of one
//!   entry is posted none of the stops and continues made past that entry,
//!   and the end, which the entry holds;
//! - a process takes `OBSERVERS_MAX` observers, each posted its end, and
//!   refuses the next `LIMIT`; `OBSERVE` of a cap that is no event queue
//!   POST, or with a flag procmgr does not define, is refused
//!   `INVALID_ARGUMENT`, and `STOP` and `OBSERVE` on the handle of a
//!   destroyed process `INVALID_BADGE`;
//! - `STOP` is refused on svctest's own procmgr cap and `STOP_SELF` on a
//!   process handle, by procmgr's request gate, and an `INTERRUPT` on the
//!   process handle of an unstarted child applies its destroy default.

use std::time::Duration;

use ipc::gate::Refusal;
use ipc::procmgr_labels::{
    self, OBSERVE_CAUSE_DESTROYED, OBSERVE_CAUSE_EXITED, OBSERVE_CAUSE_REQUESTED,
    OBSERVE_CAUSE_SELF, OBSERVE_EVENT_CONTINUE, OBSERVE_EVENT_END, OBSERVE_EVENT_STOP,
    OBSERVE_TRANSITIONS, ObserverEvent,
};
use ipc::{IpcMessage, memmgr_errors, memmgr_labels, procmgr_errors, procmgr_process_state};
use std::os::seraph::process::ChildExt;
use std::os::seraph::{current_ipc_buf, startup_info};
use syscall_abi::SyscallError;

use super::budget;
use super::checkpoint::Quiescer;
use super::snapshot::{account, snapshot};
use super::swap::{listed_badges, spawned_badge};
use crate::bootstrap::Caps;
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: job_control_phase,
    }]
}

/// Child-mode dispatch for the argv tokens this module owns. A match
/// diverges; on a miss control returns to the caller.
pub fn reentry_main(role: &str)
{
    if role == CALLER_ROLE
    {
        caller_main();
    }
    if role == SELF_STOPPER_ROLE
    {
        self_stopper_main();
    }
}

const PHASE: &str = "procmgr_job_control";

/// argv[1] of the child whose call is in flight across its stop.
const CALLER_ROLE: &str = "job-caller";

/// argv[1] of the child that stops itself.
const SELF_STOPPER_ROLE: &str = "job-self-stopper";

/// The badge of the caller's creator endpoint.
const CALLER_BADGE: u64 = 0x10B;

/// The code the phase's reply gives the caller, which it exits with.
const CALLER_CODE: u64 = 42;

/// The code the self-stopper exits with once its `STOP_SELF` is answered
/// `SUCCESS`.
const SELF_STOPPER_CODE: u64 = 9;

/// Exit codes of a child step that failed: no creator endpoint, the derive
/// of its own space cap refused, the call failed, `STOP_SELF` refused.
const CHILD_NO_ENDPOINT: i32 = 2;
const CHILD_NO_COPY: i32 = 3;
const CHILD_CALL_FAILED: i32 = 4;
const CHILD_STOP_REFUSED: i32 = 5;

/// The correlator the phase binds its observers with.
const CORRELATOR: u64 = 0x0B5E_57ED;

/// Entries an observer queue holds: every observer of one process at once.
const QUEUE_CAPACITY: u32 = 16;

/// How long the phase waits for a child's call, or for an event.
const WAIT_MS: u64 = 10_000;

/// How long a stopped child is left stopped before the phase checks it did
/// not run.
const STOPPED_FOR: Duration = Duration::from_millis(100);

/// Stops and continues the race of captures makes.
const RACE_ROUNDS: u32 = 64;

/// Stops, each followed by a continue, made on a process whose observer
/// asked for its end alone, on a queue of one entry: any one of them posted
/// would fill the queue before the end.
const ENDS_ALONE_ROUNDS: u32 = 8;

// ── The children ────────────────────────────────────────────────────────────

/// The `job-caller` role: call the phase over the creator endpoint with a
/// `RIGHTS_ALL` derive of this process's own space cap, and exit with the
/// code the reply carries.
fn caller_main() -> !
{
    use std::process::exit;

    let info = startup_info();
    if info.creator_endpoint == 0
    {
        exit(CHILD_NO_ENDPOINT);
    }
    let Ok(copy) = syscall::cap_derive(info.self_aspace, syscall::RIGHTS_ALL)
    else
    {
        exit(CHILD_NO_COPY);
    };
    let msg = IpcMessage::builder(1).cap(copy).build();
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    match unsafe { ipc::ipc_call(info.creator_endpoint, &msg, current_ipc_buf()) }
    {
        Ok(reply) => exit(i32::try_from(reply.word(0)).unwrap_or(CHILD_CALL_FAILED)),
        Err(_) => exit(CHILD_CALL_FAILED),
    }
}

/// The `job-self-stopper` role: `STOP_SELF`, and exit with
/// [`SELF_STOPPER_CODE`] once it is answered `SUCCESS`.
fn self_stopper_main() -> !
{
    use std::process::exit;

    let msg = IpcMessage::new(procmgr_labels::STOP_SELF);
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    match unsafe { ipc::ipc_call(startup_info().procmgr_endpoint, &msg, current_ipc_buf()) }
    {
        Ok(reply) if reply.label == procmgr_errors::SUCCESS =>
        {
            exit(i32::try_from(SELF_STOPPER_CODE).unwrap_or(CHILD_STOP_REFUSED));
        }
        Ok(_) => exit(CHILD_STOP_REFUSED),
        Err(_) => exit(CHILD_CALL_FAILED),
    }
}

// ── The phase ───────────────────────────────────────────────────────────────

/// The phase; see the module documentation.
fn job_control_phase(caps: &Caps)
{
    stop_across_a_call();
    stop_self();
    destroy_stopped();
    ends_alone();
    let authority = caps.debug_authority;
    assert_ne!(authority, 0, "{PHASE}: no debug authority");
    captures(authority);
    gate_refusals();
}

/// An event queue, of [`QUEUE_CAPACITY`] entries unless made smaller.
struct Queue
{
    cap: u64,
}

impl Queue
{
    fn new() -> Self
    {
        Self::with_capacity(QUEUE_CAPACITY)
    }

    /// A queue of `entries` entries.
    fn with_capacity(entries: u32) -> Self
    {
        let cap = std::os::seraph::object_slab_retype(
            syscall_abi::event_queue_retype_bytes(u64::from(entries), 0),
            |slab| syscall::event_queue_create(slab, entries).ok(),
        )
        .unwrap_or_else(|| panic!("{PHASE}: creating an event queue failed"));
        Self { cap }
    }

    /// A POST copy of the queue, which an `OBSERVE` moves.
    fn post(&self) -> u64
    {
        syscall::cap_derive(self.cap, syscall::RIGHTS_EQ_POST)
            .unwrap_or_else(|e| panic!("{PHASE}: deriving a queue POST failed ({e})"))
    }

    /// Require the next event to be `want`, tagged with [`CORRELATOR`],
    /// within [`WAIT_MS`].
    fn expect(&self, want: (u8, u8, u64), what: &str)
    {
        let entry = syscall::event_recv_entry(self.cap, WAIT_MS)
            .unwrap_or_else(|e| panic!("{PHASE}: {what}: no event posted ({e})"));
        let got = ObserverEvent::decode(entry.payload);
        let want_event = ObserverEvent {
            event: want.0,
            cause: want.1,
            code: u32::try_from(want.2).expect("a test code fits a u32"),
            stated: false,
        };
        assert!(
            got == Some(want_event) && entry.tag == CORRELATOR,
            "{PHASE}: {what}: posted {:#x} tagged {:#x}, not {want_event:?}",
            entry.payload,
            entry.tag
        );
    }

    /// Require no event to be queued.
    fn expect_none(&self, what: &str)
    {
        let got = syscall::event_try_recv(self.cap);
        assert_eq!(
            got,
            Err(SyscallError::WouldBlock as i64),
            "{PHASE}: {what}: an event was posted"
        );
    }
}

impl Drop for Queue
{
    fn drop(&mut self)
    {
        let _ = syscall::cap_delete(self.cap);
    }
}

/// What procmgr answered `msg` sent on `target` (`what`, for the
/// messages).
fn call(target: u64, msg: &IpcMessage, what: &str) -> IpcMessage
{
    crate::ipc_util::procmgr_call(target, msg)
        .unwrap_or_else(|e| panic!("{PHASE}: {what}: ipc_call failed ({e})"))
}

/// Send the data-less `label` on `handle` and require `want`.
fn expect_label(handle: u64, label: u64, want: u64, what: &str)
{
    let reply = call(handle, &IpcMessage::new(label), what);
    assert_eq!(
        reply.label, want,
        "{PHASE}: {what}: procmgr replied {:#x}, not {want:#x}",
        reply.label
    );
}

/// Bind an observer of the process `handle` names, posting to `post`
/// (moved) with [`CORRELATOR`] each stop and continue beside the end
/// (`OBSERVE_TRANSITIONS`); procmgr's answer.
fn observe(handle: u64, post: u64) -> u64
{
    observe_with(handle, post, OBSERVE_TRANSITIONS)
}

/// Bind an observer of the process `handle` names, posting to `post`
/// (moved) with [`CORRELATOR`], with the flags word `flags`; procmgr's
/// answer.
fn observe_with(handle: u64, post: u64, flags: u64) -> u64
{
    let msg = IpcMessage::builder(procmgr_labels::OBSERVE)
        .words(0, &[CORRELATOR, flags])
        .cap(post)
        .build();
    let reply = call(handle, &msg, "OBSERVE");
    // A moved cap's handle is stale, and one a refusal left here is freed.
    let _ = syscall::cap_delete(post);
    reply.label
}

/// Require the process `handle` names to have run no further: it has not
/// exited after [`STOPPED_FOR`], and `queue` was posted nothing.
fn expect_stopped(handle: u64, queue: &Queue, what: &str)
{
    std::thread::sleep(STOPPED_FOR);
    let reply = call(
        handle,
        &IpcMessage::new(procmgr_labels::QUERY_PROCESS),
        "QUERY_PROCESS",
    );
    assert!(
        reply.label == procmgr_errors::SUCCESS && reply.word(0) != procmgr_process_state::EXITED,
        "{PHASE}: {what} ran while stopped (QUERY_PROCESS replied {:#x}, state {})",
        reply.label,
        reply.word(0)
    );
    queue.expect_none(what);
}

/// A created svctest child in `role` (`what`), with `creator` (moved) as
/// its creator endpoint when given: its process handle and its thread.
fn create(role: &str, creator: Option<u64>, what: &str) -> (u64, u64)
{
    let reply = budget::try_create_role(role, 0, None, None, creator, what);
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "{PHASE}: CREATE_FROM_FILE of {what} replied {:#x}",
        reply.label
    );
    let &[process, thread] = reply.caps()
    else
    {
        panic!(
            "{PHASE}: CREATE_FROM_FILE of {what} replied {} caps",
            reply.caps().len()
        )
    };
    (process, thread)
}

/// The caller child, started and observed on `queue` with the flags word
/// `flags`, with its call received on `endpoint`: its process handle, its
/// thread, and the copy of its own space cap the call carried.
fn caller_in_call(endpoint: u64, (queue, flags): (&Queue, u64), what: &str) -> (u64, u64, u64)
{
    let send = syscall::cap_derive_badge(endpoint, syscall::RIGHTS_EP_SEND_GRANT, CALLER_BADGE)
        .unwrap_or_else(|e| panic!("{PHASE}: deriving the caller's creator endpoint ({e})"));
    let (process, thread) = create(CALLER_ROLE, Some(send), what);
    assert_eq!(
        observe_with(process, queue.post(), flags),
        procmgr_errors::SUCCESS,
        "{PHASE}: OBSERVE of {what}"
    );
    budget::start(process, what);
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let received = unsafe { ipc::ipc_recv_timeout(endpoint, current_ipc_buf(), WAIT_MS) }
        .unwrap_or_else(|e| panic!("{PHASE}: {what} never called ({e})"));
    let &[space] = received.caps()
    else
    {
        panic!("{PHASE}: {what} passed {} caps", received.caps().len())
    };
    (process, thread, space)
}

/// Answer the call svctest last received with `code`.
fn answer(code: u64) -> Result<(), i64>
{
    let reply = IpcMessage::builder(0).word(0, code).build();
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_reply(&reply, current_ipc_buf()) }
}

/// A call in flight across a stop, a second stop, the delegate, and the
/// observer's events; then the refusals on the destroyed process's handle.
fn stop_across_a_call()
{
    let what = "the caller child";
    let refused: Result<(), i64> = Err(SyscallError::InsufficientRights as i64);
    let endpoint = std::os::seraph::create_endpoint()
        .unwrap_or_else(|| panic!("{PHASE}: creating an endpoint failed"));
    let queue = Queue::new();
    let (process, thread, space) = caller_in_call(endpoint, (&queue, OBSERVE_TRANSITIONS), what);

    expect_label(
        process,
        procmgr_labels::STOP,
        procmgr_errors::SUCCESS,
        "STOP",
    );
    queue.expect((OBSERVE_EVENT_STOP, OBSERVE_CAUSE_REQUESTED, 0), "the stop");
    // The stop's hold is procmgr's: a delegate with the child's own space cap
    // can neither take one nor release it.
    assert_eq!(
        syscall::aspace_release(space),
        refused,
        "{PHASE}: a release of a stopped space through the child's own cap"
    );
    assert_eq!(
        syscall::aspace_hold(space),
        refused,
        "{PHASE}: a hold of a stopped space through the child's own cap"
    );
    let _ = syscall::cap_delete(space);
    answer(CALLER_CODE)
        .unwrap_or_else(|e| panic!("{PHASE}: answering the stopped {what} failed ({e})"));
    expect_label(
        process,
        procmgr_labels::STOP,
        procmgr_errors::SUCCESS,
        "a second STOP",
    );
    expect_stopped(process, &queue, what);

    continue_to_end(
        process,
        &queue,
        (OBSERVE_EVENT_END, OBSERVE_CAUSE_EXITED, CALLER_CODE),
        what,
    );
    let reason = budget::finish(process, what);
    assert_eq!(
        reason, CALLER_CODE,
        "{PHASE}: {what} exit reason {reason:#x}: {CHILD_NO_ENDPOINT}=no creator endpoint, \
         {CHILD_NO_COPY}=the derive of its own cap refused, {CHILD_CALL_FAILED}=the call failed"
    );
    queue.expect_none("after the end");

    // The handle names no live process now.
    expect_label(
        process,
        procmgr_labels::STOP,
        procmgr_errors::INVALID_BADGE,
        "STOP of a destroyed process",
    );
    assert_eq!(
        observe(process, queue.post()),
        procmgr_errors::INVALID_BADGE,
        "{PHASE}: OBSERVE of a destroyed process"
    );
    let _ = syscall::cap_delete(thread);
    let _ = syscall::cap_delete(process);
    let _ = syscall::cap_delete(endpoint);
}

/// `STOP_SELF` stops the caller until a `CONTINUE`.
fn stop_self()
{
    let what = "the self-stopper child";
    let queue = Queue::new();
    let (process, thread) = create(SELF_STOPPER_ROLE, None, what);
    assert_eq!(
        observe(process, queue.post()),
        procmgr_errors::SUCCESS,
        "{PHASE}: OBSERVE of {what}"
    );
    budget::start(process, what);
    queue.expect((OBSERVE_EVENT_STOP, OBSERVE_CAUSE_SELF, 0), "the own stop");
    expect_stopped(process, &queue, what);
    continue_to_end(
        process,
        &queue,
        (OBSERVE_EVENT_END, OBSERVE_CAUSE_EXITED, SELF_STOPPER_CODE),
        what,
    );
    let reason = budget::finish(process, what);
    assert_eq!(
        reason, SELF_STOPPER_CODE,
        "{PHASE}: {what} exit reason {reason:#x}: {CHILD_STOP_REFUSED}=STOP_SELF refused, \
         {CHILD_CALL_FAILED}=the call failed"
    );
    let _ = syscall::cap_delete(thread);
    let _ = syscall::cap_delete(process);
}

/// A destroy of a stopped process ends it, posted as a destroy.
fn destroy_stopped()
{
    let what = "the destroyed caller child";
    let endpoint = std::os::seraph::create_endpoint()
        .unwrap_or_else(|| panic!("{PHASE}: creating an endpoint failed"));
    let queue = Queue::new();
    let (process, thread, space) = caller_in_call(endpoint, (&queue, OBSERVE_TRANSITIONS), what);
    let _ = syscall::cap_delete(space);
    expect_label(
        process,
        procmgr_labels::STOP,
        procmgr_errors::SUCCESS,
        "STOP",
    );
    queue.expect((OBSERVE_EVENT_STOP, OBSERVE_CAUSE_REQUESTED, 0), "the stop");
    expect_label(
        process,
        procmgr_labels::DESTROY_PROCESS,
        procmgr_errors::SUCCESS,
        "DESTROY_PROCESS of a stopped process",
    );
    queue.expect(
        (
            OBSERVE_EVENT_END,
            OBSERVE_CAUSE_DESTROYED,
            syscall_abi::EXIT_KILLED,
        ),
        "the destroyed process's end",
    );
    queue.expect_none("after the destroy");
    // The caller is gone; the reply finds no one.
    let _ = answer(0);
    let _ = syscall::cap_delete(thread);
    let _ = syscall::cap_delete(process);
    let _ = syscall::cap_delete(endpoint);
}

/// An observer bound without `OBSERVE_TRANSITIONS` on a queue of one entry:
/// [`ENDS_ALONE_ROUNDS`] stops and continues post it nothing, and the end,
/// posted after them, is the one event the entry holds.
fn ends_alone()
{
    let what = "the ends-only caller child";
    let endpoint = std::os::seraph::create_endpoint()
        .unwrap_or_else(|| panic!("{PHASE}: creating an endpoint failed"));
    let queue = Queue::with_capacity(1);
    let (process, thread, space) = caller_in_call(endpoint, (&queue, 0), what);
    let _ = syscall::cap_delete(space);
    for _ in 0..ENDS_ALONE_ROUNDS
    {
        for (label, name) in [
            (procmgr_labels::STOP, "STOP"),
            (procmgr_labels::CONTINUE, "CONTINUE"),
        ]
        {
            expect_label(
                process,
                label,
                procmgr_errors::SUCCESS,
                &format!("{name} of {what}"),
            );
        }
    }
    queue.expect_none("the stops and continues, to the ends-only observer");
    answer(CALLER_CODE).unwrap_or_else(|e| panic!("{PHASE}: answering {what} failed ({e})"));
    queue.expect(
        (OBSERVE_EVENT_END, OBSERVE_CAUSE_EXITED, CALLER_CODE),
        "the end after the stops and continues",
    );
    let reason = budget::finish(process, what);
    assert_eq!(
        reason, CALLER_CODE,
        "{PHASE}: {what} exit reason {reason:#x}: {CHILD_NO_ENDPOINT}=no creator endpoint, \
         {CHILD_NO_COPY}=the derive of its own cap refused, {CHILD_CALL_FAILED}=the call failed"
    );
    queue.expect_none("after the end, to the ends-only observer");
    let _ = syscall::cap_delete(thread);
    let _ = syscall::cap_delete(process);
    let _ = syscall::cap_delete(endpoint);
}

/// The captures of a stopped process, the race of stops with captures, and
/// the observers' bound, on a quiescer child.
fn captures(authority: u64)
{
    let before = listed_badges(authority);
    let mut child = Quiescer::spawn();
    let badge = spawned_badge(authority, &before, PHASE);
    let handle = child.child.process_handle();
    let queue = Queue::new();
    assert_eq!(
        observe(handle, queue.post()),
        procmgr_errors::SUCCESS,
        "{PHASE}: OBSERVE of the quiescer"
    );
    // A continue of a running process posts nothing.
    expect_label(
        handle,
        procmgr_labels::CONTINUE,
        procmgr_errors::SUCCESS,
        "CONTINUE of a running process",
    );
    queue.expect_none("a continue of a running process");

    // A SNAPSHOT of a stopped process leaves it stopped.
    stop(handle, &queue);
    let reply = snapshot(authority, badge, Some(account()), PHASE);
    expect_captured(&reply, "SNAPSHOT of a stopped process");
    child.say("quiesce 10");
    assert_eq!(
        line_once_resumed(
            &mut child,
            handle,
            &queue,
            "quiescing line after a SNAPSHOT"
        ),
        "quiescing"
    );
    assert_eq!(child.line("snapshot outcome"), "not-captured");

    // A CHECKPOINT of a stopped process at its quiesce point leaves it
    // stopped.
    child.say("forever");
    assert_eq!(child.line("quiescing"), "quiescing");
    let checkpoint = checkpoint_while_stopped(handle, &queue);
    assert!(
        checkpoint.is_complete(),
        "{PHASE}: the checkpoint of a stopped process is incomplete"
    );
    drop(checkpoint);
    assert_eq!(
        line_once_resumed(
            &mut child,
            handle,
            &queue,
            "checkpoint outcome after a CHECKPOINT"
        ),
        "captured"
    );

    race(authority, badge, handle, &queue);
    child.say("quiesce 10");
    assert_eq!(
        line_once_resumed(&mut child, handle, &queue, "quiescing line after the race"),
        "quiescing"
    );
    assert_eq!(child.line("race outcome"), "not-captured");

    observer_bound(handle, &queue);
    child.finish();
    for observer in 0..process_table::observers::OBSERVERS_MAX
    {
        queue.expect(
            (OBSERVE_EVENT_END, OBSERVE_CAUSE_EXITED, 0),
            &format!("the quiescer's end to observer {observer}"),
        );
    }
    queue.expect_none("after the quiescer's end");
}

/// `STOP` the process `handle` names, and require its stop posted.
fn stop(handle: u64, queue: &Queue)
{
    expect_label(
        handle,
        procmgr_labels::STOP,
        procmgr_errors::SUCCESS,
        "STOP",
    );
    queue.expect((OBSERVE_EVENT_STOP, OBSERVE_CAUSE_REQUESTED, 0), "the stop");
}

/// `CONTINUE` the stopped process `handle` names (`what`), and require
/// the continue answered `SUCCESS` and posted: procmgr posts a continue only
/// of a stop its record holds.
fn resume(handle: u64, queue: &Queue, what: &str)
{
    expect_label(
        handle,
        procmgr_labels::CONTINUE,
        procmgr_errors::SUCCESS,
        &format!("CONTINUE {what}"),
    );
    queue.expect(
        (OBSERVE_EVENT_CONTINUE, OBSERVE_CAUSE_REQUESTED, 0),
        &format!("the continue {what}"),
    );
}

/// `CONTINUE` the stopped process `handle` names (`what`), which ends as
/// soon as it runs, and require its end posted as `end`. The child can end,
/// and procmgr reap it, between the release and procmgr's commit of the
/// continue: the continue is then answered `INVALID_BADGE` and not posted
/// (services/procmgr/docs/ipc-interface.md § Label 42: `CONTINUE`), else
/// answered `SUCCESS` and posted before the end.
fn continue_to_end(handle: u64, queue: &Queue, end: (u8, u8, u64), what: &str)
{
    let reply = call(
        handle,
        &IpcMessage::new(procmgr_labels::CONTINUE),
        &format!("CONTINUE of {what}"),
    );
    match reply.label
    {
        procmgr_errors::SUCCESS => queue.expect(
            (OBSERVE_EVENT_CONTINUE, OBSERVE_CAUSE_REQUESTED, 0),
            &format!("the continue of {what}"),
        ),
        procmgr_errors::INVALID_BADGE =>
        {}
        other => panic!(
            "{PHASE}: CONTINUE of {what}: procmgr replied {other:#x}, not SUCCESS, or \
             INVALID_BADGE for an end during the continue"
        ),
    }
    queue.expect(end, &format!("the end of {what}"));
}

/// The quiescer's next line (`what`), read while the process `handle`
/// names is stopped: the child writes none within [`STOPPED_FOR`], so it
/// does not run, and writes it once `resume` has continued it.
fn line_once_resumed(child: &mut Quiescer, handle: u64, queue: &Queue, what: &str) -> String
{
    use std::sync::mpsc::{RecvTimeoutError, channel};

    std::thread::scope(|scope| {
        let (sent, line) = channel();
        scope.spawn(move || {
            let _ = sent.send(child.line(what));
        });
        assert!(
            matches!(
                line.recv_timeout(STOPPED_FOR),
                Err(RecvTimeoutError::Timeout)
            ),
            "{PHASE}: the stopped quiescer wrote its {what}"
        );
        resume(handle, queue, what);
        line.recv_timeout(Duration::from_millis(WAIT_MS))
            .unwrap_or_else(|e| panic!("{PHASE}: no {what} once continued ({e})"))
    })
}

/// Require `reply` (`what`) to be a capture's `SUCCESS`, and release
/// its object.
fn expect_captured(reply: &IpcMessage, what: &str)
{
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "{PHASE}: {what} replied {:#x}",
        reply.label
    );
    let &handle = reply
        .caps()
        .first()
        .unwrap_or_else(|| panic!("{PHASE}: {what} replied no object"));
    let release = IpcMessage::new(memmgr_labels::OBJECT_RELEASE);
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let released = unsafe { ipc::ipc_call(handle, &release, current_ipc_buf()) };
    assert!(
        released.is_ok_and(|r| r.label == memmgr_errors::SUCCESS),
        "{PHASE}: OBJECT_RELEASE of the object of {what}"
    );
    let _ = syscall::cap_delete(handle);
}

/// A complete `CHECKPOINT` of the process `handle` names, taken while
/// it is stopped at its quiesce point, which it is left stopped at. A stop
/// that lands before the child enters its point is continued and made
/// again.
fn checkpoint_while_stopped(handle: u64, queue: &Queue) -> std::os::seraph::checkpoint::Checkpoint
{
    use std::io::ErrorKind;
    use std::os::seraph::checkpoint::take;
    use std::time::Instant;

    let start = Instant::now();
    loop
    {
        stop(handle, queue);
        match take(handle)
        {
            Ok(checkpoint) => return checkpoint,
            Err(e)
                if e.kind() == ErrorKind::ResourceBusy
                    && start.elapsed() < Duration::from_millis(WAIT_MS) =>
            {
                resume(handle, queue, "before the quiesce point");
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(e) => panic!("{PHASE}: CHECKPOINT of the stopped child failed: {e}"),
        }
    }
}

/// Stops and continues on one thread, racing `SNAPSHOT`s of the same
/// process on this one: every request is answered `SUCCESS`, every stop
/// and continue is posted before its reply, and the process is left stopped
/// by the last stop.
fn race(authority: u64, badge: u64, handle: u64, queue: &Queue)
{
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let queue_cap = queue.cap;
    let done = Arc::new(AtomicBool::new(false));
    let stopper = {
        let done = Arc::clone(&done);
        std::thread::spawn(move || {
            let posted = |want: u8| {
                syscall::event_try_recv(queue_cap)
                    .ok()
                    .and_then(ObserverEvent::decode)
                    .is_some_and(|e| e.event == want)
            };
            let mut failure = None;
            for round in 0..RACE_ROUNDS
            {
                for (label, event) in [
                    (procmgr_labels::STOP, OBSERVE_EVENT_STOP),
                    (procmgr_labels::CONTINUE, OBSERVE_EVENT_CONTINUE),
                ]
                {
                    let answer = crate::ipc_util::procmgr_call(handle, &IpcMessage::new(label))
                        .map(|reply| reply.label);
                    if failure.is_none()
                        && (answer != Ok(procmgr_errors::SUCCESS) || !posted(event))
                    {
                        failure = Some((round, label, answer));
                    }
                }
            }
            // A last stop, which the captures still running end beside.
            let answer =
                crate::ipc_util::procmgr_call(handle, &IpcMessage::new(procmgr_labels::STOP))
                    .map(|reply| reply.label);
            if failure.is_none()
                && (answer != Ok(procmgr_errors::SUCCESS) || !posted(OBSERVE_EVENT_STOP))
            {
                failure = Some((RACE_ROUNDS, procmgr_labels::STOP, answer));
            }
            done.store(true, Ordering::Release);
            failure
        })
    };
    let mut captures = 0u32;
    while captures == 0 || !done.load(Ordering::Acquire)
    {
        let reply = snapshot(authority, badge, Some(account()), PHASE);
        expect_captured(&reply, "a SNAPSHOT racing stops");
        captures = captures.saturating_add(1);
    }
    let failure = stopper.join().expect("the stopper thread panicked");
    assert_eq!(
        failure, None,
        "{PHASE}: a stop or a continue racing {captures} captures (round, label, answer)"
    );
    queue.expect_none("after the race");
}

/// Bind observers of `handle`'s process up to `OBSERVERS_MAX`, the first
/// bound already; the next is refused `LIMIT`, and a cap that is no queue
/// POST, or a flags word with a bit procmgr does not define,
/// `INVALID_ARGUMENT`.
fn observer_bound(handle: u64, queue: &Queue)
{
    for observer in 1..process_table::observers::OBSERVERS_MAX
    {
        assert_eq!(
            observe(handle, queue.post()),
            procmgr_errors::SUCCESS,
            "{PHASE}: OBSERVE of observer {observer}"
        );
    }
    assert_eq!(
        observe(handle, queue.post()),
        procmgr_errors::LIMIT,
        "{PHASE}: OBSERVE past OBSERVERS_MAX"
    );
    let recv_only = syscall::cap_derive(queue.cap, syscall::RIGHTS_EQ_RECV)
        .unwrap_or_else(|e| panic!("{PHASE}: deriving a queue RECV failed ({e})"));
    let endpoint = std::os::seraph::create_endpoint()
        .unwrap_or_else(|| panic!("{PHASE}: creating an endpoint failed"));
    for (cap, what) in [(recv_only, "a queue RECV"), (endpoint, "an endpoint")]
    {
        // The refusal of the right kind and right count comes before the
        // bound, so the full process still answers it.
        assert_eq!(
            observe(handle, cap),
            procmgr_errors::INVALID_ARGUMENT,
            "{PHASE}: OBSERVE of {what}"
        );
    }
    assert_eq!(
        observe_with(handle, queue.post(), OBSERVE_TRANSITIONS << 1),
        procmgr_errors::INVALID_ARGUMENT,
        "{PHASE}: OBSERVE with an undefined flag"
    );
}

/// `STOP` on svctest's own procmgr cap and `STOP_SELF` on a process handle
/// are refused by procmgr's request gate.
fn gate_refusals()
{
    let refusal = |target: u64, label: u64| {
        let reply = call(target, &IpcMessage::new(label), "a refused request");
        ipc::gate::refusal_of(&reply)
    };
    assert_eq!(
        refusal(startup_info().procmgr_endpoint, procmgr_labels::STOP),
        Some(Refusal::WrongKind),
        "{PHASE}: STOP on svctest's own procmgr cap"
    );
    let what = "the gate's child";
    let (process, thread) = create(SELF_STOPPER_ROLE, None, what);
    assert_eq!(
        refusal(process, procmgr_labels::STOP_SELF),
        Some(Refusal::WrongKind),
        "{PHASE}: STOP_SELF on a process handle"
    );
    // An unstarted child's thread takes no upcall, so an `INTERRUPT` on its
    // process handle applies its default, the destroy.
    let words = procmgr_labels::InterruptRequest {
        code: 1,
        default: procmgr_labels::InterruptDefault::Destroy,
    }
    .words();
    let reply = call(
        process,
        &IpcMessage::builder(procmgr_labels::INTERRUPT)
            .words(0, &words)
            .build(),
        "INTERRUPT of the unstarted child",
    );
    assert!(
        reply.label == procmgr_errors::SUCCESS
            && reply.word(0) == procmgr_labels::INTERRUPT_DEFAULT_APPLIED,
        "{PHASE}: INTERRUPT of the unstarted child on its process handle replied {:#x} with \
         outcome {}",
        reply.label,
        reply.word(0)
    );
    expect_label(
        process,
        procmgr_labels::STOP,
        procmgr_errors::INVALID_BADGE,
        "STOP of the interrupted child",
    );
    let _ = syscall::cap_delete(thread);
    let _ = syscall::cap_delete(process);
}
