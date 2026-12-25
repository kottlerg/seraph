// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/bootstrap_gate.rs

//! The request gate of a creator's bootstrap endpoint
//! (`ipc::bootstrap::TABLE`), through the one serve every creator uses.
//!
//! A thread of svctest serves one child's round, and the phase sends it, in
//! the child's place, what the gate refuses: each refusal fails the round it
//! met, and the request that follows them is served the round.

use ipc::badge::{Badge, Kind, Rights};
use ipc::bootstrap::{self, REQUEST, ServeFailure, WATCH_POLL_MS};
use ipc::bootstrap_errors::{INVALID, NO_CHILD};

use crate::bootstrap::Caps;
use crate::ipc_util::gate::GateCheck;
use crate::runner::Phase;

/// The data word of the round served.
const ROUND_WORD: u64 = 0x5EED;

/// A badge kind the bootstrap table has no row for.
const OTHER_KIND: Kind = Kind::new::<1>();

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: "bootstrap_gate",
        run: bootstrap_gate_phase,
    }]
}

/// Serve the round of the child badged `badge` on `endpoint` until it is
/// delivered; why each serve before that failed.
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

fn bootstrap_gate_phase(_: &Caps)
{
    let endpoint = std::os::seraph::create_endpoint().expect("bootstrap_gate: endpoint");
    let badge = bootstrap::draw_child_badge().expect("bootstrap_gate: child badge");
    let derive = |badge| {
        syscall::cap_derive_badge(endpoint, syscall::RIGHTS_EP_SEND_GRANT, badge)
            .expect("bootstrap_gate: badged SEND")
    };
    let child = derive(badge);
    let other = derive(Badge::with_identity_bits(OTHER_KIND, Rights::NONE, badge).raw());
    let creator = std::thread::Builder::new()
        .name("bootstrap-gate".into())
        .spawn(move || serve_until_delivered(endpoint, badge))
        .expect("bootstrap_gate: creator thread");

    let check = |send| GateCheck {
        table: &bootstrap::TABLE,
        send,
        server: "a creator",
        phase: "bootstrap_gate",
    };
    // The table's one row asks no word and no right, so there is neither a
    // request of too few words nor one short of a right.
    check(child).refuses_unknown_label();
    check(child).refuses_extra_words(REQUEST);
    check(child).refuses_extra_caps(REQUEST);
    check(other).refuses_wrong_kind(REQUEST);

    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    let round = unsafe { bootstrap::request_round(child, ipc_buf) }
        .unwrap_or_else(|code| panic!("bootstrap_gate: the request was refused: {code}"));
    assert!(
        round.done && round.cap_count == 0 && round.data.first() == Some(&ROUND_WORD),
        "bootstrap_gate: the round served was not the creator's"
    );
    let failures = creator
        .join()
        .expect("bootstrap_gate: creator thread panicked");
    assert_eq!(
        failures,
        [
            ServeFailure::Refused(INVALID),
            ServeFailure::Refused(INVALID),
            ServeFailure::Refused(INVALID),
            ServeFailure::Refused(NO_CHILD),
        ],
        "bootstrap_gate: a refused message did not fail its round"
    );
    for cap in [child, other, endpoint]
    {
        let _ = syscall::cap_delete(cap);
    }
}
