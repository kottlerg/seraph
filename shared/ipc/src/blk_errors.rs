// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/blk_errors.rs

//! Error replies from block device drivers.

/// Request handled.
pub const SUCCESS: u64 = 0;
/// Device returned an error status byte (value is the `VirtIO` status byte).
/// Values 1 (IOERR), 2 (UNSUPP) per `VirtIO` 1.2 §5.2.6.
pub const DEVICE_STATUS_IOERR: u64 = 1;
/// Device returned the `VirtIO` UNSUPP status byte (2): it does not
/// support the request type.
pub const DEVICE_STATUS_UNSUPP: u64 = 2;
/// Read LBA is outside the bounds registered for the caller's badge, or
/// the badge names no registered range (never minted, or retired by
/// `BLK_RETIRE_PARTITION`) or no live region (a region ends at its
/// unregistration, at its partition's retire, at its client's lease end, and
/// when its client revoked the Memory cap it registered).
pub const OUT_OF_BOUNDS: u64 = 3;
/// Partition registration rejected (no authority or bad args).
pub const REGISTER_REJECTED: u64 = 4;
/// Memory cap rejected: a `BLK_REGISTER_REGION` cap missing the rights its
/// access needs, empty, or absent, or an access outside the two the label
/// defines; a region transfer whose offset is not a multiple of the block
/// size, whose run passes the region's end, or that reads into a region the
/// device only reads; also returned when a transfer's `count` is 0 or
/// `count * block_size` exceeds `u32::MAX` (an overflowing multiply
/// included). The `u32` limit is the length field of a `VirtIO` descriptor;
/// a larger transfer takes more requests.
pub const INVALID_MEMORY_CAP: u64 = 5;
/// Caller's compiled `BLK_LABELS_VERSION` does not match the receiver's.
/// `REGISTER_PARTITION`, `BLK_GET_GEOMETRY` and the four region labels
/// carry the caller's version as `data[0]` (with `REGISTER_PARTITION`'s
/// `base_lba` shifted to `data[1]` and `length_lba` to `data[2]`);
/// mismatch here means the caller was built against a different revision of
/// `shared/ipc`.
pub const LABEL_VERSION_MISMATCH: u64 = 6;
/// The request got no usable completion: devmgr refused to map a region
/// for the device for a reason other than room, the device did not complete
/// a transfer within the driver's timeout, published a malformed completion,
/// wrote a status byte outside `VirtIO`'s set, or the chain could not be
/// queued. After a lost request the driver resets the device, so the
/// region is free of device DMA before the reply, and answers every later
/// transfer and `BLK_REGISTER_REGION` with this code (fail-stop).
pub const DEVICE_FAULT: u64 = 7;
/// `BLK_REGISTER_REGION` refused for want of room: the caller's partition
/// already holds `MAX_REGIONS_PER_PARTITION` regions, devmgr refused the
/// mapping (`TOO_MANY_MAPPINGS` at its `MAX_MAPPINGS_PER_DEVICE`;
/// `OUT_OF_RESOURCES` for a region larger than its `MAX_MAPPING_BYTES` or
/// for want of device address space or memory), or the driver could not fund
/// the region's table entry, sweep queue, address range, capabilities or
/// liveness object (its sweep queues at `MAX_SWEEP_QUEUES`, each full,
/// included). A region the caller or another client unregisters frees a
/// partition's room, a device's mapping, and a sweep queue's room once its
/// liveness post is applied; no unregistration makes room for a region
/// larger than `MAX_MAPPING_BYTES`.
pub const REGION_LIMIT: u64 = 8;
/// Unknown opcode on block endpoint.
pub const UNKNOWN_OPCODE: u64 = 0xFF;
