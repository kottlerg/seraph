// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/iommu/store/src/headroom.rs

//! An IOMMU driver's own `CSpace` held above a low-water mark of general
//! slots, through `std::os::seraph::CSpaceHeadroom`: the service keeps one
//! Memory cap for each range devmgr maps, as many as every confined device's
//! mappings together, and the `CSpace` devmgr's spawn seeded holds a fixed
//! count.

use std::os::seraph::{CSpaceHeadroom, startup_info};

/// Threads of an IOMMU driver that take slots: the service's and the fault
/// poll's.
const THREADS: u64 = 2;

/// Slots one of them takes at once at most: the caps a request carries, and
/// those of memmgr's reply to a grant for table pages or for the heap.
const THREAD_SLOTS: u64 = 2 * syscall_abi::MSG_CAP_SLOTS_MAX as u64;

/// General-allocation headroom of the driver's `CSpace` below which it tops
/// the pool up: what its threads take while one of them tops up. 16 slots.
const CSPACE_LOW_WATER: u64 = THREADS * THREAD_SLOTS;

/// Headroom a top-up funds, about five slot pages: a device that maps to
/// devmgr's bound for one (`MAX_MAPPINGS_PER_DEVICE`, 1088) takes about five
/// top-ups.
const CSPACE_TOPUP_SLOTS: u64 = 256;

/// The driver's `CSpace` headroom, shared by its threads.
static HEADROOM: CSpaceHeadroom = CSpaceHeadroom::new(CSPACE_LOW_WATER, CSPACE_TOPUP_SLOTS);

/// Hold the driver's `CSpace` above [`CSPACE_LOW_WATER`] before it keeps the
/// cap of a range: the room `iommu_core::KernelCaps` asks for. Logs nothing,
/// since the drivers whose disk logd writes through wait on the reply; the
/// refused request's code reaches the driver that asked for the mapping.
///
/// Returns `false` when the `CSpace` was short of the mark and memmgr
/// refused the top-up. The service then keeps no cap, so the slots left, and
/// the IPC receive reserve the next top-up's reply needs, stay free.
#[must_use]
pub fn hold() -> bool
{
    HEADROOM.hold(startup_info().self_cspace)
}
