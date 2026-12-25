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

/// The data word of the round the creator answers the well-formed request
/// with.
const ROUND_WORD: u64 = 0xB007;

/// A bootstrap endpoint's gate refuses an unknown label, and the request with
/// a word or a cap too many, on the child's badge, and the request on a badge
/// of the stop kind for its kind; each refusal ends the round it reached. The
/// child's next request, well formed, is then served its round. The table's
/// one row asks for no right, no word and no cap, so no other refusal can be
/// reached.
fn bootstrap_gate_phase(_: &Caps)
{
    let endpoint =
        std::os::seraph::create_endpoint().expect("bootstrap_gate: endpoint creation failed");
    let badge = bootstrap::draw_child_badge().expect("bootstrap_gate: drawing a badge failed");
    let mint = |badge| {
        syscall::cap_derive_badge(
            endpoint,
            syscall::RIGHTS_EP_SEND | syscall::RIGHTS_EP_GRANT,
            badge,
        )
        .expect("bootstrap_gate: badging a SEND of the endpoint failed")
    };
    let child = mint(badge);
    let stop = mint(stop_labels::STOP_BADGE);

    let creator = thread::spawn(move || serve_until_delivered(endpoint, badge));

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

    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    let round = unsafe { bootstrap::request_round(child, ipc_buf) }
        .unwrap_or_else(|code| panic!("bootstrap_gate: the round was refused, code={code:#x}"));
    assert_eq!(
        (
            round.done,
            round.cap_count,
            round.data.get(..round.data_words)
        ),
        (true, 0, Some(&[ROUND_WORD][..])),
        "bootstrap_gate: the child's round is not the one its creator served"
    );

    let refused = creator
        .join()
        .expect("bootstrap_gate: the creator's thread panicked");
    let own = ServeFailure::Refused(bootstrap_errors::INVALID);
    assert_eq!(
        refused,
        [
            own,
            own,
            own,
            ServeFailure::Refused(bootstrap_errors::NO_CHILD)
        ],
        "bootstrap_gate: the creator's rounds did not end as the refusals ask"
    );
    for cap in [child, stop, endpoint]
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// Serve one round to the child of `badge` on `endpoint`, again after each
/// request that fails it, until the child has it: how each failed round ended.
fn serve_until_delivered(endpoint: u64, badge: u64) -> Vec<ServeFailure>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut failures = Vec::new();
    loop
    {
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        let served = unsafe {
            bootstrap::serve_round_watched(
                endpoint,
                badge,
                ipc_buf,
                true,
                &[],
                &[ROUND_WORD],
                WATCH_POLL_MS,
                || None,
            )
        };
        match served
        {
            Ok(()) => return failures,
            Err(failure) => failures.push(failure),
        }
    }
}
