// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/ns_replies.rs

//! A walk's client against a namespace server that breaks the protocol.
//!
//! devmgr and vfsd walk trees less-trusted filesystem drivers serve, through
//! `ns_client`, and svcmgr through std (docs/supervision.md § Fatal
//! Services). A thread of svctest serves an endpoint as such a server, and
//! the phase walks one name on it with each client: a reply the protocol
//! allows gives its capability, a success with a capability too many and an
//! error that carries one are refused `IoError`, and after [`ROUNDS`] of each
//! no capability of a refused reply is left in the `CSpace`. A request the
//! server takes and never answers ends `IoError` at the walk's bound, through
//! `ns_client`, whose caller gives one.

use std::os::seraph::namespace_lookup_dir;
use std::time::{Duration, Instant};

use ipc::IpcMessage;
use namespace_protocol::{NodeKind, NsError, rights};

use crate::bootstrap::Caps;
use crate::runner::Phase;

const PHASE: &str = "ns_refused_replies";

/// How many times each client meets each reply.
const ROUNDS: usize = 32;

/// The bound the phase gives a walk the server answers: a test wait bound.
const ANSWERED_MS: u32 = 30_000;

/// The bound the phase gives the walk the server never answers.
const UNANSWERED_MS: u32 = 500;

/// The least time the unanswered walk takes when it waited for its bound and
/// was not refused at once: half of [`UNANSWERED_MS`], which the kernel counts
/// in timer ticks and can end a tick early.
const WAITED: Duration = Duration::from_millis(UNANSWERED_MS as u64 / 2);

/// How long the unanswered walk may take to end: a test wait bound, far past
/// [`UNANSWERED_MS`].
const ENDED_WITHIN: Duration = Duration::from_secs(20);

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: refused_replies_phase,
    }]
}

/// What the server answers an `NS_LOOKUP` with.
#[derive(Clone, Copy)]
enum Answer
{
    /// A directory and its one capability, as the protocol has it.
    Allowed,
    /// The same with a second capability.
    ExtraCap,
    /// The error `NotFound` with a capability.
    ErrorCap,
}

/// The replies one client meets, [`ROUNDS`] times over.
const ANSWERS: [Answer; 3] = [Answer::Allowed, Answer::ExtraCap, Answer::ErrorCap];

/// A capability of svctest's to answer with: a SEND copy of `endpoint`.
fn spare(endpoint: u64) -> u64
{
    syscall::cap_derive(endpoint, syscall::RIGHTS_EP_SEND)
        .unwrap_or_else(|e| panic!("{PHASE}: deriving a capability to answer with failed ({e})"))
}

/// Receive one `NS_LOOKUP` on `endpoint`.
fn receive(endpoint: u64, ipc_buf: *mut u64)
{
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    let request = unsafe { ipc::ipc_recv(endpoint, ipc_buf) }
        .unwrap_or_else(|e| panic!("{PHASE}: the server's receive failed ({e})"));
    assert_eq!(
        request.label & 0xFFFF,
        ipc::ns_labels::NS_LOOKUP,
        "{PHASE}: the walk's request is no NS_LOOKUP"
    );
}

/// Answer the request received last with `answer`.
fn reply(endpoint: u64, answer: Answer, ipc_buf: *mut u64)
{
    let found = || {
        IpcMessage::builder(0)
            .word(0, NodeKind::Dir as u64)
            .word(1, 0)
            .word(2, 1)
            .cap(spare(endpoint))
    };
    let message = match answer
    {
        Answer::Allowed => found().build(),
        Answer::ExtraCap => found().cap(spare(endpoint)).build(),
        Answer::ErrorCap => IpcMessage::builder(NsError::NotFound.as_label())
            .cap(spare(endpoint))
            .build(),
    };
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_reply(&message, ipc_buf) }
        .unwrap_or_else(|e| panic!("{PHASE}: the server's reply failed ({e})"));
}

/// The `CSpace` slots svctest uses.
fn used_slots() -> u64
{
    let cspace = std::os::seraph::startup_info().self_cspace;
    syscall::cap_info(cspace, syscall_abi::CAP_INFO_CSPACE_USED)
        .unwrap_or_else(|e| panic!("{PHASE}: reading the CSpace's used slots failed ({e})"))
}

/// Walk one name on `root` through `ns_client`, within `timeout_ms`.
fn walk(root: u64, timeout_ms: u32) -> Result<u64, NsError>
{
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    unsafe {
        ns_client::walk_to_dir(
            root,
            b"dir",
            u64::from(rights::LOOKUP),
            timeout_ms,
            std::os::seraph::current_ipc_buf(),
        )
    }
}

/// Walk [`ROUNDS`] times through every answer with `walk`, `client` naming it,
/// and assert that the allowed reply alone gives a capability.
fn walk_rounds(client: &str, walk: impl Fn() -> Option<u64>)
{
    for _ in 0..ROUNDS
    {
        for answer in ANSWERS
        {
            match (answer, walk())
            {
                (Answer::Allowed, Some(cap)) =>
                {
                    syscall::cap_delete(cap)
                        .unwrap_or_else(|e| panic!("{PHASE}: {client}: a walked cap ({e})"));
                }
                (Answer::ExtraCap | Answer::ErrorCap, None) =>
                {}
                (Answer::Allowed, None) => panic!("{PHASE}: {client} refused an allowed reply"),
                (Answer::ExtraCap, Some(_)) =>
                {
                    panic!("{PHASE}: {client} took a success with two capabilities")
                }
                (Answer::ErrorCap, Some(_)) => panic!("{PHASE}: {client} took an error's cap"),
            }
        }
    }
}

/// See the module documentation.
fn refused_replies_phase(_caps: &Caps)
{
    let endpoint = std::os::seraph::create_endpoint()
        .unwrap_or_else(|| panic!("{PHASE}: endpoint creation failed"));
    let root = spare(endpoint);
    let (release, released) = std::sync::mpsc::channel::<()>();
    let server = std::thread::spawn(move || {
        let ipc_buf = std::os::seraph::current_ipc_buf();
        // The walk before the count, then both clients' counted rounds.
        let counted = [ANSWERS; 2 * ROUNDS].into_iter().flatten();
        for answer in core::iter::once(Answer::ErrorCap).chain(counted)
        {
            receive(endpoint, ipc_buf);
            reply(endpoint, answer, ipc_buf);
        }
        receive(endpoint, ipc_buf);
        let _ = released.recv();
    });

    // One reply before the count, so what the first walk and the server's
    // start take is not counted as a leak.
    let first = walk(root, ANSWERED_MS);
    assert_eq!(
        first,
        Err(NsError::IoError),
        "{PHASE}: an error reply that carries a capability"
    );
    let before = used_slots();
    walk_rounds("ns_client", || match walk(root, ANSWERED_MS)
    {
        Ok(cap) => Some(cap),
        Err(e) =>
        {
            assert_eq!(e, NsError::IoError, "{PHASE}: ns_client's refusal");
            None
        }
    });
    let after_ns_client = used_slots();
    walk_rounds("std", || {
        namespace_lookup_dir(root, "dir", u64::from(rights::LOOKUP)).ok()
    });
    let after_std = used_slots();
    assert_eq!(
        (after_ns_client, after_std),
        (before, before),
        "{PHASE}: the slots used after ns_client's and std's walks, {before} before them"
    );

    let begun = Instant::now();
    let unanswered = walk(root, UNANSWERED_MS);
    let took = begun.elapsed();
    assert_eq!(
        unanswered,
        Err(NsError::IoError),
        "{PHASE}: a walk the server never answers"
    );
    assert!(
        took >= WAITED && took < ENDED_WITHIN,
        "{PHASE}: a walk bounded at {UNANSWERED_MS} ms ended after {took:?}"
    );
    let _ = release.send(());
    server
        .join()
        .unwrap_or_else(|_| panic!("{PHASE}: the server panicked"));
    for cap in [root, endpoint]
    {
        let _ = syscall::cap_delete(cap);
    }
    std::os::seraph::log!(
        "{PHASE}: {ROUNDS} rounds through each client left no capability, and an unanswered walk \
         ended after {took:?}"
    );
}
