// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/src/headroom.rs

//! svcmgr's own `CSpace` held above a low-water mark of general slots
//! (`services/svcmgr/README.md` § `CSpace` headroom), through
//! `std::os::seraph::CSpaceHeadroom`.

use std::os::seraph::{
    CSpaceHeadroom, cspace_slot_headroom, fund_cspace_slot_budget, startup_info,
};

use svcmgr_defs::memory_wait::Waiters;

/// Slots a create takes: the argv/env cap and its copy for procmgr, the
/// badged creator, the walk's directory and file caps, and the four caps of
/// procmgr's reply (process, thread, node handle, session creator).
const CREATE_SLOTS: u64 = 9;

/// Slots the new instance's namespace takes: its root and cwd caps, and the
/// two caps a walk to either holds at once.
const NAMESPACE_SLOTS: u64 = 4;

/// Slots the two death observers and the end queue take: a `POST` copy for
/// each, a grown death set's queue, wait set and their two memory grants, and
/// the end queue and its memory grant.
const OBSERVER_SLOTS: u64 = 9;

/// Slots the persistent endpoints take: the service, the shutdown and the
/// stop endpoint, each with its memory grant and its RECV.
const ENDPOINT_SLOTS: u64 = 9;

/// Slots the bootstrap rounds take beside the recipe's seeds: the log sink's
/// nine caps, the most any service's are.
const ROUND_SLOTS: u64 = 9;

/// Slots the grants the std runtime draws meanwhile for svcmgr's heap take:
/// two messages' worth.
const RUNTIME_SLOTS: u64 = 2 * syscall_abi::MSG_CAP_SLOTS_MAX as u64;

/// Slots the stop thread takes at once: the SENDs of one `LIST_STOP_SOURCES`
/// reply (`crate::stop`). A launch the main thread makes meanwhile takes at
/// most the rest of the mark, so it leaves the stop thread these whatever
/// memory is left.
const STOP_SLOTS: u64 = ipc::svcmgr_labels::LIST_STOP_SOURCES_PAGE as u64;

/// General-allocation headroom of svcmgr's `CSpace` below which it tops the
/// pool up: the slots one launch takes, apart from the recipe's names, which
/// [`hold_for`] adds, and the stop thread's. A request takes fewer than a
/// launch. 52 slots.
const CSPACE_LOW_WATER: u64 = CREATE_SLOTS
    + NAMESPACE_SLOTS
    + OBSERVER_SLOTS
    + ENDPOINT_SLOTS
    + ROUND_SLOTS
    + RUNTIME_SLOTS
    + STOP_SLOTS;

/// Headroom a top-up funds: four times the mark, three or four slot pages, so
/// the launches of a boot, which keep a few caps each, seldom need two.
const CSPACE_TOPUP_SLOTS: u64 = 4 * CSPACE_LOW_WATER;

/// svcmgr's `CSpace` headroom.
static HEADROOM: CSpaceHeadroom = CSpaceHeadroom::new(CSPACE_LOW_WATER, CSPACE_TOPUP_SLOTS);

/// Hold svcmgr's `CSpace` above [`CSPACE_LOW_WATER`]. Logs nothing, since a
/// restart of the log sink, during which no log sink receives, holds it too;
/// the main loop reports a failed top-up ([`hold_and_report`]).
///
/// Returns `false` when the `CSpace` was short of the mark and its top-up
/// was refused.
#[must_use]
pub fn hold() -> bool
{
    HEADROOM.hold(startup_info().self_cspace)
}

/// [`hold`], for the main loop: log a run of failed top-ups once. While the
/// log sink is among `waiters` no log sink receives, so the line of a run is
/// written at the first turn after the wait that finds the run still on
/// ([`Waiters::takes_line`]); a run that ends within the wait writes none.
pub fn hold_and_report(waiters: Waiters)
{
    // Not acted on: a turn's requests keep no cap but a publish's, which
    // holds again and is refused on `false`, as each launch and restart is.
    let _ = hold();
    if waiters.takes_line(|| HEADROOM.failure_to_report())
    {
        std::os::seraph::log!(warn: "CSpace headroom top-up failed");
    }
}

/// [`hold`], for a launch, a restart or a seed cycle's endpoints, with a slot
/// beyond the mark for each of `names`, the names it seeds and provides.
///
/// Returns `false` when a top-up was refused and the slots free do not cover
/// the operation, which then takes none: it fails as refused for memory, so
/// no seed of it is left out for want of a slot, and the IPC receive reserve
/// the next top-up's reply needs stays free.
#[must_use]
pub fn hold_for(names: usize) -> bool
{
    let cspace = startup_info().self_cspace;
    let slots = CSPACE_LOW_WATER.saturating_add(names as u64);
    (hold() && fund_cspace_slot_budget(cspace, slots)) || cspace_slot_headroom(cspace) >= slots
}
