// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/src/headroom.rs

//! devmgr's own `CSpace` held above its marks of slots and bodies
//! (`services/devmgr/docs/responsibilities.md` § `CSpace` headroom), through
//! `std::os::seraph::CSpaceHeadroom`.

use firmware::headroom::{CSPACE_BODIES, CSPACE_LOW_WATER, CSPACE_TOPUP_SLOTS};
use std::os::seraph::{CSpaceHeadroom, startup_info};

/// devmgr's `CSpace` headroom, shared by every devmgr thread.
static HEADROOM: CSpaceHeadroom =
    CSpaceHeadroom::new(CSPACE_LOW_WATER, CSPACE_TOPUP_SLOTS).with_bodies(CSPACE_BODIES);

/// Hold devmgr's `CSpace` above [`CSPACE_LOW_WATER`], with the arena pages of
/// [`CSPACE_BODIES`] beyond it, before an operation that allocates slots, on
/// any devmgr thread: each control-loop turn, each
/// record's bind before its carves, each driver spawn, each hotplug slot's
/// grant and add job, each registry request that takes slots
/// (`firmware::headroom::registry_takes_slots`), and each DMA request. Logs
/// nothing; the control thread reports a run of failed top-ups, once
/// ([`hold_and_report`]).
///
/// Returns `false` when the `CSpace` was short of a mark and its top-up
/// was refused. The operation then takes no capability it would keep: a
/// record's bind and a driver spawn fail, a hotplug slot's grant waits
/// (`firmware::hotplug::held_grant`), and a hotplug add job, the registry's
/// `WATCH_CLASS` and the DMA thread's `DMA_MAP` are refused
/// (`firmware::headroom`), as is acpid's region grant of a page devmgr does
/// not keep yet (`firmware::acpid::Grants::room`), so the slots left, and the IPC receive reserve
/// the next top-up's reply needs, stay free.
#[must_use]
pub fn hold() -> bool
{
    HEADROOM.hold(startup_info().self_cspace)
}

/// [`hold`], then log a run of failed top-ups, whichever thread's top-up
/// failed, once per run: the control thread's hold, once per turn.
pub fn hold_and_report()
{
    // Not acted on: the turn's own work allocates through the binds and
    // spawns it starts, each of which holds again and fails on `false`.
    let _ = hold();
    if HEADROOM.failure_to_report()
    {
        std::os::seraph::log!(warn: "CSpace headroom top-up failed");
    }
}
