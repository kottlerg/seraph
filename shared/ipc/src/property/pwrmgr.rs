// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/pwrmgr.rs

//! pwrmgr's request gate (`pwrmgr_labels::TABLE`).

use super::Input;
use crate::pwrmgr_labels;

/// The checks of pwrmgr's protocol on `input`.
pub(super) fn holds(input: &Input<'_>)
{
    input.gate_holds(&pwrmgr_labels::TABLE);
}

#[cfg(test)]
mod tests
{
    use super::super::seeds::reach;
    use crate::pwrmgr_labels;

    // Defect caught: no seed that reaches a row of the table, so the search
    // starts from no input its gate admits.
    #[test]
    fn a_seed_reaches_a_row_of_the_table()
    {
        assert!(reach(&pwrmgr_labels::TABLE));
    }
}
