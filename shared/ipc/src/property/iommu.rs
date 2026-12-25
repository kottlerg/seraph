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
