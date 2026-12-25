// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/crashd.rs

//! crashd's gate over its labels (`crashd_labels`).

use super::{Input, client_gate_holds};
use crate::crashd_labels;

/// The checks of crashd's protocol on `input`.
pub(super) fn holds(input: &Input<'_>)
{
    gate_holds(input.label(), input.badge(), input.more_rights(1));
}

/// [`crashd_labels::served_on`] serves its labels as [`client_gate_holds`] says.
pub(crate) fn gate_holds(opcode: u64, raw: u64, more: u16)
{
    client_gate_holds(
        crashd_labels::served_on,
        &[(
            &[crashd_labels::LIVE_CORE],
            crashd_labels::LIVE_CORE_AUTHORITY,
        )],
        opcode,
        raw,
        more,
    );
}
