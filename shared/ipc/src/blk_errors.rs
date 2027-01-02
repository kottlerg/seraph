// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/blk_errors.rs

//! Error replies of the block contract (`shared/blk-server/README.md`).

/// Request handled.
pub const SUCCESS: u64 = 0;
/// Device returned an error status byte (value is the `VirtIO` status byte).
/// Values 1 (IOERR), 2 (UNSUPP) per `VirtIO` 1.2 §5.2.6.
pub const DEVICE_STATUS_IOERR: u64 = 1;
/// Device returned the `VirtIO` UNSUPP status byte (2): it does not
/// support the request type.
pub const DEVICE_STATUS_UNSUPP: u64 = 2;
/// Read LBA is outside the bounds registered for the caller's badge, or
/// the badge names no registered range or no live region (a region ends at its
/// unregistration, at its client's lease end, and when its client revoked the
/// Memory cap it registered), or, for `BLK_RETIRE_PARTITION`, a grant already
/// retired.
pub const OUT_OF_BOUNDS: u64 = 3;
/// Partition registration rejected: a range that is empty or past the disk's end, an access the
/// label does not define, or no identity, table entry, endpoint, capability or place among the
/// driver's `MAX_GRANTS` left for it.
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
/// The request got no usable completion: devmgr refused to map the region
/// for the device for a reason other than room (the answer to a transfer on it or
/// a `BLK_REGION_STATE`), the device did not complete
/// a transfer within the driver's timeout, published a malformed completion,
/// wrote a status byte outside `VirtIO`'s set, or the chain could not be
/// queued. After a lost request the driver resets the device, so the
/// region is free of device DMA before the reply, and answers every later
/// transfer and `BLK_REGISTER_REGION` with this code (fail-stop).
pub const DEVICE_FAULT: u64 = 7;
/// Region refused for want of room, in the answer to its `BLK_REGISTER_REGION` or,
/// for devmgr's refusal, to a later request on it: the caller's partition
/// already holds `MAX_REGIONS_PER_PARTITION` regions, or
/// `MAX_UNSETTLED_REGIONS` with the ended ones the driver has not settled yet,
/// devmgr refused the mapping (`TOO_MANY_MAPPINGS` at its `MAX_MAPPINGS_PER_DEVICE`;
/// `OUT_OF_RESOURCES` for a region larger than its `MAX_MAPPING_BYTES` or
/// for want of device address space or memory), or the driver could not fund
/// the region's table entry, sweep queue, address range, capabilities or
/// liveness object (its sweep queues at `MAX_SWEEP_QUEUES`, each full,
/// included). A region its client unregisters frees a place among its
/// partition's live regions at once, a device's mapping once devmgr has withdrawn
/// it, a place in a sweep queue once the client has deleted its liveness cap, and
/// a place among its unsettled ones once the driver has deleted its capabilities
/// too; no unregistration makes room for a region larger than
/// `MAX_MAPPING_BYTES`.
pub const REGION_LIMIT: u64 = 8;
/// The region is registered and serves no transfer yet: devmgr has not mapped it
/// for the device, and the driver has signalled no result on its liveness
/// Notification, or a system sleep holds the device (docs/power-management.md §
/// Devices). The answer to a transfer on it, which then moved nothing, and to a
/// `BLK_REGION_STATE`. It is no sign that the driver failed.
pub const REGION_PENDING: u64 = 9;
/// The request writes, or flushes, through a partition grant that is read-only. It
/// reached no block.
pub const READ_ONLY: u64 = 10;
/// The server's storage cannot say when a write is durable: a flush, which then
/// promises nothing, or a write with `blk_labels::WRITE_FUA`, which wrote nothing.
/// The client's other requests are served.
pub const NO_FLUSH: u64 = 11;
/// A write carries a flag the server does not know. It wrote nothing.
pub const UNKNOWN_FLAG: u64 = 12;
