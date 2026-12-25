// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/crashd.rs

//! crashd's request gates: its live-core endpoint's (`crashd_labels::TABLE`) and
//! the one of the endpoints it takes faults on (`crashd_labels::FAULT_TABLE`).
//! A live core's name is read by `svcmgr_labels::unpack_name_block`, which
//! [`super::svcmgr`] checks.

use super::Input;
use crate::crashd_labels;

/// The checks of crashd's protocol on `input`.
pub(super) fn holds(input: &Input<'_>)
{
    input.gate_holds(&crashd_labels::TABLE);
    input.gate_holds(&crashd_labels::FAULT_TABLE);
}

#[cfg(test)]
mod tests
{
    use super::super::seeds::reach;
    use crate::crashd_labels;

    // Defect caught: no seed that reaches a row of each table, so the search
    // starts from no input its gate admits.
    #[test]
    fn a_seed_reaches_a_row_of_each_table()
    {
        assert!(reach(&crashd_labels::TABLE));
        assert!(reach(&crashd_labels::FAULT_TABLE));
    }
}
