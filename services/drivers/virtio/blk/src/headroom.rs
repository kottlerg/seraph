// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/virtio/blk/src/headroom.rs

//! The driver's own `CSpace` held above a low-water mark of general slots
//! (`services/drivers/virtio/blk/README.md` § `CSpace` headroom), through
//! `std::os::seraph::CSpaceHeadroom`. The driver keeps three capabilities a
//! region and one a partition grant, so what it holds grows with its clients.

use std::os::seraph::{CSpaceHeadroom, cspace_slot_headroom, startup_info};

/// Slots a region's registration takes: the lent Memory cap, its copy for
/// devmgr, which the devmgr thread makes for one region at a time, the region root and
/// the client's copy of it, the liveness Notification and the client's child of it, and a
/// new sweep queue. A partition grant takes three: its endpoint, its partition cap and its grant
/// cap.
const REGISTRATION_SLOTS: u64 = 7;

/// Slots the grants the std runtime draws from memmgr meanwhile take, for the
/// Notification's page, a sweep queue's memory and the heap: a message's worth
/// each.
const RUNTIME_SLOTS: u64 = 3 * syscall_abi::MSG_CAP_SLOTS_MAX as u64;

/// General-allocation headroom of the driver's `CSpace` below which a
/// registration tops the pool up: the slots one takes, which the service
/// loop makes one at a time. 19 slots.
const CSPACE_LOW_WATER: u64 = REGISTRATION_SLOTS + RUNTIME_SLOTS;

/// Headroom a top-up funds: about six times the mark, two slot pages.
const CSPACE_TOPUP_SLOTS: u64 = 112;

/// The driver's `CSpace` headroom.
static HEADROOM: CSpaceHeadroom = CSpaceHeadroom::new(CSPACE_LOW_WATER, CSPACE_TOPUP_SLOTS);

/// Hold the driver's `CSpace` above [`CSPACE_LOW_WATER`] for one registration,
/// of a region or of a partition, or for the unbinding of the device's line,
/// which takes one slot. A run of refused top-ups is logged once.
///
/// Returns `false` when a top-up was refused and the slots free do not cover
/// the registration, which is then refused with nothing taken.
#[must_use]
pub fn hold() -> bool
{
    let cspace = startup_info().self_cspace;
    let held = HEADROOM.hold(cspace);
    if HEADROOM.failure_to_report()
    {
        std::os::seraph::log!(warn: "CSpace headroom top-up failed");
    }
    held || cspace_slot_headroom(cspace) >= CSPACE_LOW_WATER
}
