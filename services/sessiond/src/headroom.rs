// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/headroom.rs

//! sessiond's own `CSpace` held above a low-water mark of general slots,
//! through `std::os::seraph::CSpaceHeadroom` (runtime/ruststd/README.md
//! § `CSpace` slot headroom): each session's entry keeps its capabilities for
//! the session's life, so sessiond's slots grow with the sessions it holds.

use sessiond_table::held::{SERVED_MAX, USED_MAX};
use std::os::seraph::{CSpaceHeadroom, startup_info};

/// Threads that can take slots at once: the service threads, the stop
/// thread, the end thread, the boot thread and the view round thread.
const THREADS: u64 = crate::SERVICE_THREADS as u64 + 4;

/// Slots one session's making takes at most: the 35 its entry keeps (its
/// three nodes, its leader's handle and thread, the job root, its SEND on
/// the bootstrap endpoint, its four vfsd capabilities, its owner root, its
/// view service's handle, three endpoints, root and resolver, its
/// session-scratch node, and its parents on server-session endpoints, up to
/// [`SERVED_MAX`] and [`USED_MAX`]), the copies made on the way (the view
/// service's thread, its round's SEND and three copies, the two charge
/// handles and the owner root's copy `INIT` moves, and the leader's creator
/// endpoint), and a named round's window and a received message's caps.
const REQUEST_SLOTS: u64 =
    19 + (SERVED_MAX + USED_MAX) as u64 + 9 + 2 * syscall_abi::MSG_CAP_SLOTS_MAX as u64;

/// General-allocation headroom of sessiond's `CSpace` below which it tops
/// the pool up: a session's making for each thread that can take slots
/// while one tops up. About 360 slots.
const CSPACE_LOW_WATER: u64 = THREADS * REQUEST_SLOTS;

/// Headroom a top-up funds: twice the mark, about 13 slot pages, so a top-up
/// comes only after about 20 more sessions.
const CSPACE_TOPUP_SLOTS: u64 = 2 * CSPACE_LOW_WATER;

/// sessiond's `CSpace` headroom, shared by every sessiond thread.
static HEADROOM: CSpaceHeadroom = CSpaceHeadroom::new(CSPACE_LOW_WATER, CSPACE_TOPUP_SLOTS);

/// Hold sessiond's `CSpace` above [`CSPACE_LOW_WATER`] before a session is
/// made. A run of failed top-ups is logged once, whichever thread's top-up
/// failed.
///
/// Returns `false` when the `CSpace` was short of the mark and its top-up
/// was refused: the session is then not made, so the slots left, and the IPC
/// receive reserve the next top-up's reply needs, stay free.
#[must_use]
pub fn hold() -> bool
{
    let held = HEADROOM.hold(startup_info().self_cspace);
    if HEADROOM.failure_to_report()
    {
        std::os::seraph::log!(warn: "CSpace headroom top-up failed");
    }
    held
}
