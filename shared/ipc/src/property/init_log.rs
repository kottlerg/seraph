// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/init_log.rs

//! init-logd's gates on the master log endpoint and on the handover endpoint
//! ([`crate::init_log`]): its tables' decision of a request against
//! real-logd's and the two handover labels ([`table_holds`]).

use super::Input;
use crate::gate::Refusal;
use crate::init_log::{HANDOVER_TABLE, HandoverOp, TABLE};
use crate::log_labels::{self, HANDOVER_PULL, HANDOVER_RELEASE};

/// The checks of init-logd's gates on `input`, on its badge, and on badge 0.
pub(super) fn holds(input: &Input<'_>)
{
    let msg = input.message();
    for badge in [input.badge(), 0]
    {
        table_holds(msg.label, badge, msg.words().len(), msg.caps().len());
    }
}

/// init-logd's tables decide a request of `label` on `badge` with `words`
/// data words and `caps` capabilities so. On the master log endpoint: on
/// badge 0 as unknown, or as of the wrong kind when real-logd serves the
/// label; on any other badge as real-logd's table does (`log_labels::TABLE`,
/// which a check of its own holds to its rows). On the handover endpoint: a
/// handover label only on badge 0, with neither word nor capability, and any
/// other label as unknown.
pub(crate) fn table_holds(label: u64, badge: u64, words: usize, caps: usize)
{
    let got = TABLE.admit(label, badge, words, caps).map(|a| a.op);
    let real = log_labels::TABLE
        .admit(label, badge, words, caps)
        .map(|a| a.op);
    let expected = match badge
    {
        0 if real == Err(Refusal::UnknownLabel) => Err(Refusal::UnknownLabel),
        0 => Err(Refusal::WrongKind),
        1.. => real,
    };
    assert!(got == expected, "init-logd's gate misjudged a request");

    let got = HANDOVER_TABLE
        .admit(label, badge, words, caps)
        .map(|a| a.op);
    let handover = match label
    {
        HANDOVER_PULL => Ok(HandoverOp::Pull),
        HANDOVER_RELEASE => Ok(HandoverOp::Release),
        _ => Err(Refusal::UnknownLabel),
    };
    let expected = handover.and_then(|op| match (badge, words, caps)
    {
        (1.., _, _) => Err(Refusal::WrongKind),
        (0, 1.., _) => Err(Refusal::WordCount),
        (0, 0, 1..) => Err(Refusal::CapCount),
        (0, 0, 0) => Ok(op),
    });
    assert!(got == expected, "the handover's gate misjudged a request");
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use std::vec::Vec;

    use super::super::seeds::badged_seeds;
    use crate::gate::{Refusal, gate_with};
    use crate::init_log::{HANDOVER_TABLE, HandoverOp, TABLE};
    use crate::log_labels::{LogOp, StreamOp};

    // Defect caught: seeds that reach neither a handover label on real-logd's
    // SEND, nor a sender's line, nor a line on the session minter's badge, so
    // the search starts from none of the requests init-logd tells apart.
    #[test]
    fn the_seeds_reach_the_handover_and_a_stream_label()
    {
        let seeds = badged_seeds();
        let handover: Vec<_> = seeds
            .iter()
            .filter_map(|msg| gate_with(&HANDOVER_TABLE, msg, |_| {}).ok())
            .map(|request| request.op())
            .collect();
        for op in [HandoverOp::Pull, HandoverOp::Release]
        {
            assert!(handover.contains(&op), "no seed reaches {op:?}");
        }
        let decided: Vec<_> = seeds
            .iter()
            .map(|msg| {
                gate_with(&TABLE, msg, |_| {})
                    .map(|request| request.op())
                    .map_err(|refused| (msg.label & 0xFFFF, refused.refusal()))
            })
            .collect();
        assert!(decided.contains(&Ok(LogOp::Stream(StreamOp::Bytes))));
        assert!(decided.contains(&Err((
            crate::stream_labels::STREAM_BYTES,
            Refusal::WrongKind
        ))));
    }
}
