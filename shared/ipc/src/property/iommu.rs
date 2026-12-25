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
    use super::super::seeds::reach;

    // Defect caught: no seed that reaches a row of the endpoint's table, so
    // the search starts from no input its gate admits.
    #[test]
    fn a_seed_reaches_a_row_of_the_table()
    {
        assert!(reach(&crate::iommu_labels::TABLE));
    }
}
