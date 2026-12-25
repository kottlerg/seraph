// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/property/swapd.rs

//! swapd's gate of a redirected fault (`swapd_labels`).

use super::{Input, client_gate_holds};
use crate::swapd_labels;

/// The checks of swapd's fault endpoint on `input`.
pub(super) fn holds(input: &Input<'_>)
{
    gate_holds(input.label(), input.badge(), input.more_rights(1));
}

/// swapd's gate serves a redirected fault as [`client_gate_holds`] says. It
/// names no label: it reads the badge alone, and admits the redirect right
/// over identity 0 alone.
pub(crate) fn gate_holds(opcode: u64, raw: u64, more: u16)
{
    client_gate_holds(
        |_, badge| swapd_labels::redirect_admitted(badge),
        &[(&[opcode], swapd_labels::REDIRECT_AUTHORITY)],
        opcode,
        raw,
        more,
    );
}
