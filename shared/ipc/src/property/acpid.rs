// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/acpid.rs

//! acpid's request gate (`acpid_labels::TABLE`).

use super::Input;
use crate::acpid_labels;

/// The checks of acpid's protocol on `input`.
pub(super) fn holds(input: &Input<'_>)
{
    input.gate_holds(&acpid_labels::TABLE);
}
