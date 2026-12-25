// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/iommu.rs

//! The IOMMU drivers' request gate (`iommu_labels::TABLE`).

use super::Input;
use crate::iommu_labels;

/// The checks of the IOMMU drivers' protocol on `input`.
pub(super) fn holds(input: &Input<'_>)
{
    input.gate_holds(&iommu_labels::TABLE);
}

#[cfg(test)]
mod tests
{
    use super::super::seeds::{input_message, named_seeds};
    use super::super::word_of;
    use crate::IpcMessage;
    use crate::gate::gate_with;

    // Defect caught: no seed that reaches a row of the endpoint's table, so
    // the search starts from no input its gate admits.
    #[test]
    fn a_seed_reaches_a_row_of_the_table()
    {
        assert!(named_seeds().iter().any(|(_, bytes)| {
            let msg = input_message(bytes);
            // `ipc_holds` reads an absent `data[0]` as badge 0.
            let msg = IpcMessage {
                badge: word_of(&msg, 0),
                ..msg
            };
            gate_with(&crate::iommu_labels::TABLE, &msg, |_| {}).is_ok()
        }));
    }
}
