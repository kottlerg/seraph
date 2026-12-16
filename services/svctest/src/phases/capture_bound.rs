// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/capture_bound.rs

//! procmgr's bound on `SNAPSHOT` and `CHECKPOINT`, which call an account
//! their sender presents, among the requests that wait on servers their
//! senders chose (services/procmgr/docs/ipc-interface.md § Requests that wait
//! on a sender's server).
//!
//! The phase spawns a `checkpoint-child` and has it quiesce with no time
//! bound. svctest then serves the account of a `SNAPSHOT` of the child, sent
//! on its debug authority, and holds procmgr's first call on it,
//! `REQUEST_MEMORY_CAPS`, unanswered ([`AccountStall`]). While it is held:
//!
//! - a second `SNAPSHOT` on the authority is refused `BUSY`, carrying back
//!   both caps it carried and keeping no copy of them
//!   (`super::procmgr::expect_busy_returns`): the authority is one sender.
//!
//! svctest then holds a `CHECKPOINT` on the child's process handle the same
//! way, counted under the child. While both are held:
//!
//! - a second `CHECKPOINT` on the handle is refused `BUSY`, as above;
//! - svctest's own `CREATE_FROM_FILE` is refused `BUSY` as above: the
//!   `CHECKPOINT`, counted under the child, holds the one place of svctest's
//!   process tree, of which the child is one (`procmgr_concurrent_spawn`
//!   shows the other senders' places);
//! - a `std::os::seraph::checkpoint::take` of the child, started on a thread
//!   of its own, is refused `BUSY` and sends the request again;
//! - a `READ_MEMBER`, and a `TRUST_EXTEND` through the `session-launcher`
//!   fixture, on the child's process handle, which is no verified-index
//!   handle, are refused `INVALID_BADGE`, never `BUSY`: procmgr checks the
//!   handle before it admits either ([`refused_before_admission`]).
//!
//! The account of the held `CHECKPOINT` then refuses the call, and the
//! `CHECKPOINT` fails `OUT_OF_MEMORY`; the `take` is admitted once the
//! place is free and returns a complete checkpoint, and the child's quiesce
//! returns `Captured`. Last, the account of the held `SNAPSHOT` refuses the
//! call, the `SNAPSHOT` fails `OUT_OF_MEMORY`, and a `SNAPSHOT` on the
//! authority charged to svctest's own account is admitted and succeeds.

use std::os::seraph::checkpoint::take;
use std::os::seraph::process::ChildExt;
use std::os::seraph::{current_ipc_buf, startup_info};
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ipc::{IpcMessage, memmgr_errors, memmgr_labels, procmgr_errors, procmgr_labels};

use crate::bootstrap::Caps;
use crate::phases::app_view::Views;
use crate::phases::checkpoint::Quiescer;
use crate::phases::node_handle::handle_copy;
use crate::phases::procmgr::{
    SPAWN_TARGET_PATH, STALLED_FILE_SIZE, create_request, expect_busy_returns,
};
use crate::phases::procmgr_trust::trust_extend;
use crate::phases::snapshot::{account, snapshot};
use crate::phases::swap::{listed_badges, spawned_badge};
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: capture_bound_phase,
    }]
}

const PHASE: &str = "procmgr_capture_bound";

/// How long a held `CHECKPOINT` may go on being refused `NOT_QUIESCED`
/// before the phase fails it: the child prints its `quiescing` line before
/// it sends its `QUIESCE`. A test wait bound: it limits only how long a
/// child that never quiesces takes to fail the phase.
const POINT_BOUND: Duration = Duration::from_secs(10);

/// How long the phase lets the `take` thread run while the held
/// `CHECKPOINT` keeps the child's place, so that its first request is
/// refused `BUSY`. Its outcome does not depend on the pause: a `take` that
/// first reaches procmgr after the place is free is admitted at once.
const TAKE_HEAD_START: Duration = Duration::from_millis(50);

/// A capture held by its account: a thread of svctest serves the endpoint a
/// SEND on which is the request's account, and holds procmgr's first call on
/// it unanswered until told to refuse it.
struct AccountStall
{
    refuse_tx: mpsc::Sender<()>,
    server: JoinHandle<()>,
    request: JoinHandle<u64>,
    what: &'static str,
}

impl AccountStall
{
    /// Start the server, and a thread that sends procmgr the request
    /// `build` makes around a fresh SEND on the server's endpoint, through
    /// `target`, sending it again while procmgr refuses it `BUSY`
    /// (`crate::ipc_util::procmgr_call`) or `NOT_QUIESCED`. Return once the
    /// server holds procmgr's `REQUEST_MEMORY_CAPS`, so the request is
    /// admitted and in flight.
    fn start(
        target: u64,
        build: impl Fn(u64) -> IpcMessage + Send + 'static,
        what: &'static str,
    ) -> Self
    {
        let endpoint = std::os::seraph::create_endpoint()
            .unwrap_or_else(|| panic!("{PHASE}: {what}: endpoint creation failed"));
        let send = syscall::cap_derive(endpoint, syscall::RIGHTS_EP_SEND)
            .unwrap_or_else(|e| panic!("{PHASE}: {what}: deriving the account's SEND failed: {e}"));

        let (held_tx, held_rx) = mpsc::channel::<u64>();
        let (refuse_tx, refuse_rx) = mpsc::channel::<()>();
        let server = std::thread::Builder::new()
            .name("stalled-account".into())
            .spawn(move || {
                let ipc_buf = current_ipc_buf();
                // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
                let req = unsafe { ipc::ipc_recv(endpoint, ipc_buf) }.unwrap_or_else(|e| {
                    panic!("{PHASE}: {what}: the account's receive failed: {e}")
                });
                for &cap in req.caps()
                {
                    let _ = syscall::cap_delete(cap);
                }
                held_tx
                    .send(req.label)
                    .unwrap_or_else(|_| panic!("{PHASE}: {what}: the account's report failed"));
                refuse_rx
                    .recv()
                    .unwrap_or_else(|_| panic!("{PHASE}: {what}: the account's release failed"));
                let refusal = IpcMessage::new(memmgr_errors::UNAUTHORIZED);
                // procmgr bounds its call on the account; a refusal that
                // finds no caller came past that bound.
                // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
                unsafe { ipc::ipc_reply(&refusal, ipc_buf) }.unwrap_or_else(|e| {
                    panic!("{PHASE}: {what}: the account's refusal found no caller: {e}")
                });
                // Any later call on the account fails: no cap may receive on
                // its endpoint.
                let _ = syscall::cap_delete(endpoint);
            })
            .unwrap_or_else(|e| panic!("{PHASE}: {what}: server thread spawn failed: {e}"));

        let request = std::thread::Builder::new()
            .name("stalled-capture".into())
            .spawn(move || {
                let start = Instant::now();
                loop
                {
                    let account = syscall::cap_derive(send, syscall::RIGHTS_EP_SEND)
                        .unwrap_or_else(|e| panic!("{PHASE}: {what}: copying the account: {e}"));
                    let reply = crate::ipc_util::procmgr_call(target, &build(account))
                        .unwrap_or_else(|e| panic!("{PHASE}: {what}: the call failed ({e})"));
                    // An account a refused transfer left here is freed; a moved
                    // one's handle is stale (docs/ipc-design.md § Message Format).
                    let _ = syscall::cap_delete(account);
                    for &cap in reply.caps()
                    {
                        let _ = syscall::cap_delete(cap);
                    }
                    if reply.label != procmgr_errors::NOT_QUIESCED || start.elapsed() > POINT_BOUND
                    {
                        let _ = syscall::cap_delete(send);
                        break reply.label;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            })
            .unwrap_or_else(|e| panic!("{PHASE}: {what}: request thread spawn failed: {e}"));

        let label = held_rx
            .recv()
            .unwrap_or_else(|_| panic!("{PHASE}: {what}: the account never received a call"));
        assert_eq!(
            label,
            memmgr_labels::REQUEST_MEMORY_CAPS,
            "{PHASE}: {what}: procmgr's first call on the account was label {label}, not \
             REQUEST_MEMORY_CAPS"
        );
        Self {
            refuse_tx,
            server,
            request,
            what,
        }
    }

    /// Refuse the held call, check that the capture fails `OUT_OF_MEMORY`,
    /// and join both threads.
    fn refuse(self)
    {
        let what = self.what;
        self.refuse_tx
            .send(())
            .unwrap_or_else(|_| panic!("{PHASE}: {what}: releasing the account failed"));
        self.server
            .join()
            .unwrap_or_else(|_| panic!("{PHASE}: {what}: the account's server panicked"));
        let code = self
            .request
            .join()
            .unwrap_or_else(|_| panic!("{PHASE}: {what}: the request thread panicked"));
        assert_eq!(
            code,
            procmgr_errors::OUT_OF_MEMORY,
            "{PHASE}: {what} whose account refused replied {code}, not OUT_OF_MEMORY"
        );
    }
}

/// A `SNAPSHOT` of `badge` carrying `caps`, the account first.
fn snapshot_request(badge: u64, caps: &[u64]) -> IpcMessage
{
    caps.iter()
        .fold(
            IpcMessage::builder(procmgr_labels::SNAPSHOT).word(0, badge),
            |b, &cap| b.cap(cap),
        )
        .build()
}

/// A `CHECKPOINT` carrying `caps`, the account first.
fn checkpoint_request(caps: &[u64]) -> IpcMessage
{
    caps.iter()
        .fold(
            IpcMessage::builder(procmgr_labels::CHECKPOINT),
            |b, &cap| b.cap(cap),
        )
        .build()
}

/// While the held captures keep the other senders' places, a request on a
/// cap that is no verified-index handle gets its own refusal, never `BUSY`:
/// procmgr checks the handle of `READ_MEMBER` and of `TRUST_EXTEND` before
/// it admits either (services/procmgr/docs/ipc-interface.md § Requests that
/// wait on a sender's server, **Admission**). `handle` is the child's
/// process handle, a procmgr cap of another kind. The `TRUST_EXTEND` goes
/// through the `session-launcher` fixture, which sends a request refused
/// `BUSY` again with no deadline, so it runs on a thread of its own and an
/// answer missing after [`POINT_BOUND`] fails the phase.
fn refused_before_admission(handle: u64, views: Views)
{
    let msg = procmgr_labels::ReadMemberRequest { name: b"apps.set" }
        .builder()
        .unwrap_or_else(|| panic!("{PHASE}: READ_MEMBER does not encode"))
        .cap(handle_copy(handle))
        .build();
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(startup_info().procmgr_endpoint, &msg, current_ipc_buf()) };
    // A cap the call moved has a stale handle, whose delete fails, and one a
    // refusal carried back is freed (docs/ipc-design.md § Message Format).
    for &cap in msg.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    let label = reply.map(|r| {
        for &cap in r.caps()
        {
            let _ = syscall::cap_delete(cap);
        }
        r.label
    });
    assert!(
        matches!(label, Ok(procmgr_errors::INVALID_BADGE)),
        "{PHASE}: READ_MEMBER on a process handle beside the held captures replied {label:?}, \
         not INVALID_BADGE"
    );

    let Some(launcher) = views.launcher()
    else
    {
        Views::skip(PHASE, "TRUST_EXTEND on a process handle");
        return;
    };
    let (answer_tx, answer_rx) = mpsc::channel();
    std::thread::Builder::new()
        .name("trust-extend".into())
        .spawn(move || {
            let reply = trust_extend(launcher, handle, handle);
            for &cap in reply.caps()
            {
                let _ = syscall::cap_delete(cap);
            }
            let _ = answer_tx.send(reply.label);
        })
        .unwrap_or_else(|e| panic!("{PHASE}: TRUST_EXTEND thread spawn failed: {e}"));
    match answer_rx.recv_timeout(POINT_BOUND)
    {
        Ok(label) => assert_eq!(
            label,
            procmgr_errors::INVALID_BADGE,
            "{PHASE}: TRUST_EXTEND on a process handle beside the held captures replied {label}, \
             not INVALID_BADGE"
        ),
        Err(mpsc::RecvTimeoutError::Timeout) => panic!(
            "{PHASE}: TRUST_EXTEND on a process handle beside the held captures had no answer \
             within {POINT_BOUND:?}: procmgr refused it BUSY, and the fixture sent it again"
        ),
        Err(mpsc::RecvTimeoutError::Disconnected) =>
        {
            panic!("{PHASE}: the TRUST_EXTEND thread ended with no answer")
        }
    }
}

/// The phase; see the module documentation.
fn capture_bound_phase(caps: &Caps)
{
    let authority = caps.debug_authority;
    assert_ne!(authority, 0, "{PHASE}: no debug authority");
    let before = listed_badges(authority);
    let mut child = Quiescer::spawn();
    let badge = spawned_badge(authority, &before, PHASE);
    let handle = child.child.process_handle();
    child.say("forever");
    assert_eq!(child.line("quiescing"), "quiescing");

    let held_snapshot = AccountStall::start(
        authority,
        move |account| snapshot_request(badge, &[account]),
        "the held SNAPSHOT",
    );
    expect_busy_returns(
        authority,
        |caps| snapshot_request(badge, caps),
        "SNAPSHOT beside the held SNAPSHOT",
    );

    let held_checkpoint = AccountStall::start(
        handle,
        |account| checkpoint_request(&[account]),
        "the held CHECKPOINT",
    );
    expect_busy_returns(
        handle,
        checkpoint_request,
        "CHECKPOINT beside the held CHECKPOINT",
    );
    expect_busy_returns(
        startup_info().procmgr_endpoint,
        |caps| {
            create_request(
                procmgr_labels::CREATE_FROM_FILE,
                &[STALLED_FILE_SIZE],
                SPAWN_TARGET_PATH,
                caps,
            )
        },
        "svctest's CREATE_FROM_FILE beside the held SNAPSHOT and CHECKPOINT",
    );
    refused_before_admission(handle, Views::of(caps, PHASE));

    let take_thread = std::thread::Builder::new()
        .name("busy-take".into())
        .spawn(move || take(handle).map(|checkpoint| checkpoint.is_complete()))
        .unwrap_or_else(|e| panic!("{PHASE}: take thread spawn failed: {e}"));
    std::thread::sleep(TAKE_HEAD_START);
    held_checkpoint.refuse();
    let taken = take_thread
        .join()
        .unwrap_or_else(|_| panic!("{PHASE}: the take thread panicked"));
    assert!(
        matches!(taken, Ok(true)),
        "{PHASE}: a take refused BUSY while the held CHECKPOINT kept the child's place \
         returned {taken:?}, not a complete checkpoint"
    );
    assert_eq!(child.line("checkpoint outcome"), "captured");

    held_snapshot.refuse();
    let reply = snapshot(authority, badge, Some(account()), PHASE);
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "{PHASE}: SNAPSHOT after the held SNAPSHOT ended replied {:#x}",
        reply.label
    );
    let &object = reply
        .caps()
        .first()
        .unwrap_or_else(|| panic!("{PHASE}: the SNAPSHOT replied no object"));
    let release = IpcMessage::new(memmgr_labels::OBJECT_RELEASE);
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let released = unsafe { ipc::ipc_call(object, &release, current_ipc_buf()) };
    assert!(
        released.is_ok_and(|r| r.label == memmgr_errors::SUCCESS),
        "{PHASE}: OBJECT_RELEASE of the SNAPSHOT's object"
    );
    let _ = syscall::cap_delete(object);
    child.finish();
}
