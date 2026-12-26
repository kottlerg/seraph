// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/bootstrap_rounds.rs

//! The request gate of a child's bootstrap rounds (`ipc::bootstrap::TABLE`),
//! which every creator checks a request against.
//!
//! A creator of the system destroys or gives up a child whose request it
//! refuses, so the phase is the creator itself: a thread of its own serves the
//! rounds of an endpoint through `ipc::bootstrap::serve_round_watched`, the
//! serve init, devmgr, svcmgr and std's `Command` run, and the phase sends as
//! the child, through SENDs it mints on that endpoint.

use std::thread;

use ipc::bootstrap::{self, ServeFailure, WATCH_POLL_MS};
use ipc::gate::BadgeLayout;
use ipc::{bootstrap_errors, stop_labels};

use crate::bootstrap::Caps;
use crate::ipc_util::gate::GateCheck;
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: "bootstrap_gate",
        run: bootstrap_gate_phase,
    }]
}

/// The data word of the first round the creator serves; each later round's is
/// one more than the round's before it.
const ROUND_WORD: u64 = 0xB007;

/// A bootstrap endpoint's gate refuses an unknown label, and the request with
/// a word or a cap too many, on the child's badge, and the request on a badge
/// of the stop kind for its kind; a refusal on the child's own badge ends the
/// round it reached, and no other sender's request does. The table's one row
/// asks for no right, no word and no cap, so no other refusal can be reached.
///
/// The creator serves two children in turn on the endpoint, as svcmgr and
/// devmgr do. The first child takes its two rounds, the second child's request
/// answered `NO_CHILD` before each, and then, its rounds ended, asks again
/// while the creator awaits the second child: it is answered `NO_CHILD`, and
/// the second child is served its round.
fn bootstrap_gate_phase(_: &Caps)
{
    let endpoint =
        std::os::seraph::create_endpoint().expect("bootstrap_gate: endpoint creation failed");
    let draw = || bootstrap::draw_child_badge().expect("bootstrap_gate: drawing a badge failed");
    let (badge, next_badge) = (draw(), draw());
    let mint = |badge| {
        syscall::cap_derive_badge(
            endpoint,
            syscall::RIGHTS_EP_SEND | syscall::RIGHTS_EP_GRANT,
            badge,
        )
        .expect("bootstrap_gate: badging a SEND of the endpoint failed")
    };
    let child = mint(badge);
    let next_child = mint(next_badge);
    let stop = mint(stop_labels::STOP_BADGE);

    let creator = thread::spawn(move || {
        serve_until_delivered(
            endpoint,
            &[(badge, false), (badge, true), (next_badge, true)],
        )
    });

    let through = |send| GateCheck::<'_, bootstrap::Op, BadgeLayout> {
        table: &bootstrap::TABLE,
        send,
        server: "the creator",
        phase: "bootstrap_gate",
    };
    let check = through(child);
    check.refuses_unknown_label();
    check.refuses_extra_words(bootstrap::REQUEST);
    check.refuses_extra_caps(bootstrap::REQUEST);
    through(stop).refuses_wrong_kind(bootstrap::REQUEST);

    refused_as_no_child(next_child);
    takes_round(child, ROUND_WORD, false);
    refused_as_no_child(next_child);
    takes_round(child, ROUND_WORD + 1, true);
    refused_as_no_child(child);
    takes_round(next_child, ROUND_WORD + 2, true);

    let refused = creator
        .join()
        .expect("bootstrap_gate: the creator's thread panicked");
    assert_eq!(
        refused,
        [ServeFailure::Refused; 3],
        "bootstrap_gate: the creator's rounds did not end as the refusals ask"
    );
    for cap in [child, next_child, stop, endpoint]
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// Request a round through `send`: the creator answers it with the round of
/// `word`, the child's last when `last`.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "`last` is the round's done flag, compared with the one received"
)]
fn takes_round(send: u64, word: u64, last: bool)
{
    // SAFETY: the buffer is this thread's registered IPC buffer page.
    let round = unsafe { bootstrap::request_round(send, std::os::seraph::current_ipc_buf()) }
        .unwrap_or_else(|code| panic!("bootstrap_gate: the round was refused, code={code:#x}"));
    assert_eq!(
        (
            round.done,
            round.cap_count,
            round.data.get(..round.data_words)
        ),
        (last, 0, Some(&[word][..])),
        "bootstrap_gate: the child's round is not the one its creator served"
    );
}

/// Request a round through `send`, the SEND of a child the creator does not
/// await: it is answered `NO_CHILD`.
fn refused_as_no_child(send: u64)
{
    // SAFETY: the buffer is this thread's registered IPC buffer page.
    let answer = unsafe { bootstrap::request_round(send, std::os::seraph::current_ipc_buf()) };
    assert_eq!(
        answer.map(|round| round.data_words),
        Err(bootstrap_errors::NO_CHILD),
        "bootstrap_gate: a child not awaited was not answered NO_CHILD"
    );
}

/// Serve `rounds` on `endpoint` in turn, each to the child of its badge and
/// its last when its flag is set, again after each request that fails it,
/// until the child has it: how each failed round ended.
fn serve_until_delivered(endpoint: u64, rounds: &[(u64, bool)]) -> Vec<ServeFailure>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut failures = Vec::new();
    for (&(badge, last), word) in rounds.iter().zip(ROUND_WORD..)
    {
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        while let Err(failure) = unsafe {
            bootstrap::serve_round_watched(
                endpoint,
                badge,
                ipc_buf,
                last,
                &[],
                &[word],
                WATCH_POLL_MS,
                || None,
            )
        }
        {
            failures.push(failure);
        }
    }
    failures
}
