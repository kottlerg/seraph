// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/timed.rs

//! timed's request gate (`timed_labels::TABLE`).

use super::Input;
use crate::timed_labels;

/// The checks of timed's protocol on `input`.
pub(super) fn holds(input: &Input<'_>)
{
    input.gate_holds(&timed_labels::TABLE);
}

#[cfg(test)]
mod tests
{
    use super::super::seeds::reach;
    use crate::timed_labels;

    // Defect caught: no seed that reaches a row of the table, so the search
    // starts from no input its gate admits.
    #[test]
    fn a_seed_reaches_a_row_of_the_table()
    {
        assert!(reach(&timed_labels::TABLE));
    }
}
