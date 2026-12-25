// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/pwrmgr.rs

//! pwrmgr's gate over its labels (`pwrmgr_labels`).

use super::{Input, client_gate_holds};
use crate::pwrmgr_labels;

/// The checks of pwrmgr's protocol on `input`.
pub(super) fn holds(input: &Input<'_>)
{
    gate_holds(input.label(), input.badge(), input.more_rights(1));
}

/// [`pwrmgr_labels::served_on`] serves its labels as [`client_gate_holds`] says.
pub(crate) fn gate_holds(opcode: u64, raw: u64, more: u16)
{
    client_gate_holds(
        pwrmgr_labels::served_on,
        &[(
            &[pwrmgr_labels::SHUTDOWN, pwrmgr_labels::REBOOT],
            pwrmgr_labels::SHUTDOWN_AUTHORITY,
        )],
        opcode,
        raw,
        more,
    );
}
