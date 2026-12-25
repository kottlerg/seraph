// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/swapd.rs

//! swapd's endpoint: the request gate decides each message on its table
//! (`swapd_labels::TABLE`).

use super::Input;
use crate::swapd_labels;

/// The check of swapd's endpoint on `input`.
pub(super) fn holds(input: &Input<'_>)
{
    input.gate_holds(&swapd_labels::TABLE);
}

#[cfg(test)]
mod tests
{
    use super::super::seeds::{input_message, named_seeds};
    use crate::gate::Refusal;
    use crate::swapd_labels::{SwapdOp, TABLE};

    // Defect caught: seeds that no longer reach a redirected fault past the
    // gate and one on another kind, so the search starts from neither side of
    // the table's one row.
    #[test]
    fn the_seeds_reach_the_redirected_fault_and_its_refusal()
    {
        let decided = |name: &str| {
            let seeds = named_seeds();
            let (_, bytes) = seeds.iter().find(|(seed, _)| seed == name).unwrap();
            let msg = input_message(bytes);
            TABLE
                .admit(msg.label, msg.word(0), msg.word_count(), msg.caps().len())
                .map(|admission| admission.op)
        };
        assert_eq!(decided("gate-swapd-restore-admitted"), Ok(SwapdOp::Restore));
        assert_eq!(
            decided("gate-swapd-restore-wrong-kind"),
            Err(Refusal::WrongKind)
        );
    }
}
