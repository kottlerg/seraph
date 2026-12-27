// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/devmgr_dma_errors.rs

//! Error replies on devmgr's DMA endpoint ([`devmgr_dma_labels`](crate::devmgr_dma_labels)).

/// Request handled.
pub const SUCCESS: u64 = 0;
/// The request is malformed: a cap that is not a Memory cap or lacks the rights the access needs, or an access word that is
/// zero or sets a bit outside `devmgr_dma_labels::ACCESS_MASK`; or devmgr
/// cannot hold the cap's frames: the cap was revoked, or its region holds
/// a kernel object (`docs/device-management.md` § DMA-Safe Teardown).
pub const INVALID_REQUEST: u64 = 1;
/// The badge names no device devmgr gives DMA: its driver was withdrawn,
/// or the device was never given DMA.
pub const UNAUTHORIZED: u64 = 2;
/// `DMA_UNMAP` names no mapping of the caller's device.
pub const NO_MAPPING: u64 = 4;
/// The device already holds its bound of mappings
/// (`devmgr_firmware::dma::MAX_MAPPINGS_PER_DEVICE`).
pub const TOO_MANY_MAPPINGS: u64 = 5;
/// The device address devmgr would give the frames is in use by another
/// mapping of the device: with no IOMMU, the same frames mapped twice.
pub const ADDRESS_IN_USE: u64 = 6;
/// devmgr could not make the frames reachable: an allocation failed, its
/// own `CSpace` is short of its slot headroom and a top-up was refused, so
/// it cannot keep the cap (services/devmgr/docs/responsibilities.md
/// § `CSpace` headroom), the device's IOVA space or devmgr's hold space
/// holds no free range of the cap's length, the cap spans more than
/// `devmgr_firmware::dma::MAX_MAPPING_BYTES`, or the hold's page tables
/// cannot be funded.
pub const OUT_OF_RESOURCES: u64 = 7;
/// The IOMMU driver that confines the device did not complete the
/// request: it refused it, it timed out, or it died and no restarted
/// instance served in time to take it. A refused `DMA_MAP` gives the driver
/// no device address; a refused `DMA_UNMAP` leaves the mapping standing.
///
/// Once the IOMMU driver timed out on a device's `DMA_MAP`, devmgr refuses
/// that device's later `DMA_MAP`s until the IOMMU driver restarts. When the
/// IOMMU driver dies by a fault or a kill, devmgr restarts it: a request
/// meanwhile waits for the restart and is made on the new instance. devmgr
/// refuses every later `DMA_MAP` of every confined device, and withdraws
/// their drivers, only once it gives the IOMMU driver up: its restart budget
/// is spent, devmgr no longer holds what a restart needs, or the driver
/// exited of its own accord (`docs/device-management.md` § IOMMU Driver
/// Restart).
pub const IOMMU_FAILED: u64 = 8;
