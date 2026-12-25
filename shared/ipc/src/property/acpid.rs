// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/acpid.rs

//! acpid's gate over its labels (`acpid_labels`).

use super::{Input, client_gate_holds};
use crate::acpid_labels;

/// The checks of acpid's protocol on `input`.
pub(super) fn holds(input: &Input<'_>)
{
    gate_holds(input.label(), input.badge(), input.more_rights(1));
}

/// [`acpid_labels::served_on`] serves its labels as [`client_gate_holds`] says.
pub(crate) fn gate_holds(opcode: u64, raw: u64, more: u16)
{
    client_gate_holds(
        acpid_labels::served_on,
        &[(
            &[
                acpid_labels::SLEEP,
                acpid_labels::RESET,
                acpid_labels::WAIT_EVENT,
                acpid_labels::QUERY_SLEEP,
            ],
            acpid_labels::POWER_AUTHORITY,
        )],
        opcode,
        raw,
        more,
    );
}
