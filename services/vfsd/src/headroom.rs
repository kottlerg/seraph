// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/src/headroom.rs

//! vfsd's own `CSpace` held above a low-water mark of general slots
//! (`services/vfsd/docs/namespace-composition.md` § `CSpace` headroom),
//! through `std::os::seraph::CSpaceHeadroom`.

use std::os::seraph::{CSpaceHeadroom, startup_info};

/// Threads that can take slots at once: the service threads, the namespace
/// threads, a receive thread for each session wait set, the watch thread, the
/// bootstrap worker and the active workers, a restart's thread, and the block
/// layer's supervisor.
const THREADS: u64 = (crate::SERVICE_THREAD_COUNT
    + crate::NAMESPACE_THREAD_COUNT
    + session::MAX_SETS
    + 1
    + 1
    + crate::worker_pool::ACTIVE_WORKER_COUNT
    + 1
    + 1) as u64;

/// Slots one request takes at once at most: the caps it carries, a relay's
/// derivations of them and the caps its reply carries, the caps of the
/// driver's reply to an endpoint's hand-over, and a session's endpoint made
/// for it (the run, the endpoint's two halves, the receive side and the SEND
/// handed the driver, and the driver's service SEND kept with it) with the
/// caps of an anchor's walk (its start, the cap of the component walked, the
/// narrowed cap and the root minted on it), one more than those of the walk of
/// a request that falls through (its start, the cap of the component walked
/// and the directory it is relayed to).
const REQUEST_SLOTS: u64 = 4 * syscall_abi::MSG_CAP_SLOTS_MAX as u64 + 6 + 4;

/// General-allocation headroom of vfsd's `CSpace` below which it tops the
/// pool up: a request's slots for each thread that can take them while one
/// tops up. About 730 slots.
const CSPACE_LOW_WATER: u64 = THREADS * REQUEST_SLOTS;

/// Headroom a top-up funds: twice the mark, about 26 slot pages, so a top-up
/// comes only after about 160 more sessions that each reach a driver.
const CSPACE_TOPUP_SLOTS: u64 = 2 * CSPACE_LOW_WATER;

/// vfsd's `CSpace` headroom, shared by every vfsd thread.
static HEADROOM: CSpaceHeadroom = CSpaceHeadroom::new(CSPACE_LOW_WATER, CSPACE_TOPUP_SLOTS);

/// Hold vfsd's `CSpace` above [`CSPACE_LOW_WATER`] before an operation
/// that keeps slots past its request: `OPEN_SESSION`, the making of a session's
/// endpoint to a driver, an anchor's walk, and a relay that carries caps, whose
/// end the reaper may have to finish. A run of failed top-ups is
/// logged once, whichever thread's top-up failed; no vfsd thread is on
/// logd's path.
///
/// Returns `false` when the `CSpace` was short of the mark and its top-up
/// was refused. The operation then takes no capability it would keep and is
/// refused for memory, so the slots left, and the IPC receive reserve the
/// next top-up's reply needs, stay free.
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
