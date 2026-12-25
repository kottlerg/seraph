// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/stopsrc_labels.rs

//! The `stopsrc` fixture's service labels (services/fixtures/service-modes/README.md#stopsrc): a
//! supervised stop source of the program class, staged only with svctest,
//! that runs one job child holding memory on request and lists it as its
//! candidate, so svctest's phases drive svcmgr's list of sources and oomd's
//! program class end to end.
//!
//! The fixture serves them on the endpoint of the name its recipe provides,
//! [`NAME`], on any client badge, and serves [`crate::stop_labels`] there as
//! well on a badge of the stop kind
//! [`crate::stop_labels::STOP_AUTHORITY`]; its labels avoid the stop labels'
//! values. Its request gate admits a request by [`TABLE`] and refuses any
//! other with [`crate::gate::REQUEST_REFUSED`], deleting its capabilities.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines a type, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::Kind;
use crate::gate::{BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};
use crate::stop_labels;

/// The name the fixture's recipe provides, as a client badge with no rights
/// (`:client`, `rootfs/system/config/svcmgr/tests/stopsrc.svc`).
pub const NAME: &[u8] = b"stopsrc.ctl";
/// The name the fixture's recipe provides for the badge of [`NAME`] with
/// `GRANT`, through which svctest sends requests whose capabilities the
/// fixture's gate deletes; seed-only, and seeded only by svctest.
pub const GRANT_NAME: &[u8] = b"stopsrc.ctl.test";
/// The name the fixture lists its job under.
pub const JOB_NAME: &[u8] = b"stopsrc-job";
/// No data word. Reply [`SUCCESS`] with data word 0 the instance's nonce, a random
/// value the process draws once at startup, data word 1 the job's state
/// ([`JOB_NONE`], [`JOB_RUNNING`] or [`JOB_STOPPED`]), and data word 2
/// the key the job is listed under, 0 with none.
pub const PROBE: u64 = 1;
/// Start a job: a child process of the fixture that touches `data[0]`
/// pages of heap and waits. Reply [`SUCCESS`] with data word 0 the job's
/// key once the fixture's subtree holds the pages, [`JOB_FAILED`] when
/// the child is not created or does not hold them within 10 s (it is
/// destroyed), and [`BUSY`] while a job runs.
pub const START_JOB: u64 = 2;
/// No data word. Reply [`SUCCESS`], then exit with status 0, which the recipe's
/// `restart = always` restarts: a new instance of the source starts. A
/// running job is left to procmgr, which destroys it with the fixture,
/// since svcmgr creates a stop source contained.
pub const EXIT: u64 = 3;
/// Set the gate (`data[0]` non-zero) or withdraw it (0), and reply
/// [`SUCCESS`]. While set, the fixture lists the gate, under
/// [`GATE_NAME`], after its job at [`RANK_GATE`], and refuses its stop
/// `crate::stop_labels::UNAVAILABLE`: the gate is stopped after every job
/// and session of the program class and before every service, and while it
/// is set an act of oomd's stops no candidate stopped after it. A new
/// instance starts with no gate.
pub const GATE: u64 = 4;
/// The name the fixture lists its gate under.
pub const GATE_NAME: &[u8] = b"stopsrc-gate";
/// The gate's rank in the program class: after every job
/// (`crate::stop_labels::rank_job`) and whole session
/// (`crate::stop_labels::rank_session`) of any rank, `2^33`.
pub const RANK_GATE: u64 = crate::stop_labels::RANK_ABOVE_SESSIONS;
/// [`PROBE`]: no job has run in this instance.
pub const JOB_NONE: u64 = 0;
/// [`PROBE`]: the job runs, and the fixture lists it.
pub const JOB_RUNNING: u64 = 1;
/// [`PROBE`]: a `STOP_CANDIDATE` of the job's key destroyed it.
pub const JOB_STOPPED: u64 = 2;
/// The reply label of a handled request.
pub const SUCCESS: u64 = 0;
/// [`START_JOB`]: the job was not started.
pub const JOB_FAILED: u64 = 2;
/// [`START_JOB`]: a job runs already.
pub const BUSY: u64 = 3;

/// The operations of the fixture's endpoint, one for each label.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op
{
    /// [`PROBE`].
    Probe,
    /// [`START_JOB`].
    StartJob,
    /// [`EXIT`].
    Exit,
    /// [`GATE`].
    Gate,
    /// [`stop_labels::STOP_CANDIDATE`].
    StopCandidate,
    /// [`stop_labels::LIST_CANDIDATES`].
    ListCandidates,
}

/// The row of one of the fixture's own labels: any client badge, `words` data
/// words and no capability.
const fn row(op: Op, opcode: u64, words: u8) -> Row<Op>
{
    Row {
        op,
        opcode,
        mask: WHOLE_LABEL,
        kind: Kind::CLIENT,
        rights: Need::Nothing,
        words: Count::exactly(words),
        caps: Count::exactly(0),
    }
}

/// The endpoint's gate rows: the fixture's labels, and the stop protocol's as
/// every stop source serves them.
const ROWS: [Row<Op>; 6] = {
    let [stop, list] = stop_labels::rows(Op::StopCandidate, Op::ListCandidates);
    [
        row(Op::Probe, PROBE, 0),
        row(Op::StartJob, START_JOB, 1),
        row(Op::Exit, EXIT, 0),
        row(Op::Gate, GATE, 1),
        stop,
        list,
    ]
};

/// The table the fixture's endpoint checks every request against.
pub const TABLE: Table<Op, BadgeLayout> = Table::new(&ROWS);

/// Every label the fixture's endpoint serves.
pub const LABELS: [u64; 6] = [
    PROBE,
    START_JOB,
    EXIT,
    GATE,
    stop_labels::STOP_CANDIDATE,
    stop_labels::LIST_CANDIDATES,
];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS),
    "a stopsrc label has no row, or a row no label"
);

const _: () = core::assert!(
    PROBE != crate::stop_labels::STOP_CANDIDATE
        && PROBE != crate::stop_labels::LIST_CANDIDATES
        && START_JOB != crate::stop_labels::STOP_CANDIDATE
        && START_JOB != crate::stop_labels::LIST_CANDIDATES
        && EXIT != crate::stop_labels::STOP_CANDIDATE
        && EXIT != crate::stop_labels::LIST_CANDIDATES
        && GATE != crate::stop_labels::STOP_CANDIDATE
        && GATE != crate::stop_labels::LIST_CANDIDATES
);

#[cfg(kani)]
mod proofs
{
    //! The endpoint's gate table, through `property::request_gate_holds`.

    use crate::property;

    /// Every label, badge, capability set and request of up to 6 data words is
    /// decided by the table's first check that fails, its badge decoded at its
    /// bits, its capabilities deleted when it is refused, and its reply the
    /// refusal's. The longest loop is the byte compare of the admitted
    /// request's 6 data words with the message's, 48 bytes, so an unwind
    /// bound of 50 covers it, the search of the table's rows and the walks of
    /// the 4 capabilities.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::gate::Refusal;
    use crate::stop_labels::STOP_BADGE;

    // Defect caught: one of the fixture's labels served on the stop kind, or a
    // stop label on a client's; or a request without the word its handler
    // reads, or with a word or a cap it does not.
    #[test]
    fn each_label_is_admitted_on_its_kind_and_words_alone()
    {
        for (label, badge, other, words) in [
            (PROBE, 0, STOP_BADGE, 0),
            (START_JOB, 0, STOP_BADGE, 1),
            (EXIT, 0, STOP_BADGE, 0),
            (GATE, 0, STOP_BADGE, 1),
            (stop_labels::STOP_CANDIDATE, STOP_BADGE, 0, 1),
            (stop_labels::LIST_CANDIDATES, STOP_BADGE, 0, 1),
        ]
        {
            let decide = |badge, words, caps| TABLE.admit(label, badge, words, caps).map(|_| ());
            assert_eq!(decide(badge, words, 0), Ok(()), "label {label}");
            assert_eq!(decide(other, words, 0), Err(Refusal::WrongKind));
            assert_eq!(decide(badge, 1 - words, 0), Err(Refusal::WordCount));
            assert_eq!(decide(badge, words + 1, 0), Err(Refusal::WordCount));
            assert_eq!(decide(badge, words, 1), Err(Refusal::CapCount));
        }
    }
}
