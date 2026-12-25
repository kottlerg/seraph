// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/init_log.rs

//! init-logd's gate on the master log endpoint ([`crate::init_log`]): its
//! table's decision of a request against real-logd's ([`table_holds`]).

use super::Input;
use crate::gate::Refusal;
use crate::init_log::{InitLogOp, TABLE};
use crate::log_labels::{self, HANDOVER_PULL, HANDOVER_RELEASE};

/// The checks of init-logd's gate on `input`, on its badge, and on badge 0.
pub(super) fn holds(input: &Input<'_>)
{
    let msg = input.message();
    for badge in [input.badge(), 0]
    {
        table_holds(msg.label, badge, msg.words().len(), msg.caps().len());
    }
}

/// init-logd's table decides a request of `label` on `badge` with `words`
/// data words and `caps` capabilities so: a handover label only on badge 0,
/// with neither word nor capability; any other label on badge 0 as unknown, or
/// as of the wrong kind when real-logd serves it; and any other label on any
/// other badge as real-logd's table does (`log_labels::TABLE`, which a check
/// of its own holds to its rows), a kind real-logd serves nothing on as the
/// wrong one.
pub(crate) fn table_holds(label: u64, badge: u64, words: usize, caps: usize)
{
    let got = TABLE.admit(label, badge, words, caps).map(|a| a.op);
    let handover = match label
    {
        HANDOVER_PULL => Some(InitLogOp::HandoverPull),
        HANDOVER_RELEASE => Some(InitLogOp::HandoverRelease),
        _ => None,
    };
    let real = log_labels::TABLE
        .admit(label, badge, words, caps)
        .map(|a| InitLogOp::Log(a.op));
    let expected = match (handover, badge)
    {
        (Some(_), 1..) => Err(Refusal::WrongKind),
        (Some(_), 0) if words != 0 => Err(Refusal::WordCount),
        (Some(_), 0) if caps != 0 => Err(Refusal::CapCount),
        (Some(op), 0) => Ok(op),
        (None, 0) if real == Err(Refusal::UnknownLabel) => Err(Refusal::UnknownLabel),
        (None, 0) => Err(Refusal::WrongKind),
        (None, 1..) => real,
    };
    assert!(got == expected, "init-logd's gate misjudged a request");
}
