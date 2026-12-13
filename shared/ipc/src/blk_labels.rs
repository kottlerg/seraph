// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/blk_labels.rs

//! IPC labels for block device drivers.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Badge, Kind, Rights};

/// Right of a client badge on a block driver's service endpoint, right 0 of
/// kind 0 (docs/capability-model.md § Kind and rights pattern): the whole
/// disk. devmgr mints it on the SEND a `QUERY_DEVICE` on the `block` class
/// returns, as the class file grants (`devmgr_labels::driver_badge`). Its holder may
/// invoke [`REGISTER_PARTITION`] and may register regions over the whole
/// disk ([`BLK_REGISTER_REGION`]) to read and write any of its blocks.
/// Several consumers may hold it; it does not encode "is vfsd."
///
/// The driver mints the endpoint's other badges itself: a partition badge,
/// a client badge with no right whose identity is a partition grant's
/// ([`partition_badge`]), and a region badge, of the [`REGION`] kind
/// ([`region_badge`]). The driver keys each table by the full badge value,
/// so no two of them collide.
pub const MOUNT_AUTHORITY: Rights = Rights::bit::<0>();

/// Every right a client badge on a block driver's endpoint may carry:
/// [`MOUNT_AUTHORITY`].
pub const CLIENT_RIGHTS: Rights = MOUNT_AUTHORITY;

/// The region kind of a block driver's endpoint: the badge of a region cap
/// ([`BLK_REGISTER_REGION`]), whose identity names the registration. It
/// carries no right.
pub const REGION: Kind = Kind::new::<1>();

/// Whether `badge` is a whole-disk badge: a client badge carrying
/// [`MOUNT_AUTHORITY`].
#[must_use]
pub const fn is_whole_disk(badge: u64) -> bool
{
    Badge::from_raw(badge).grants(Kind::CLIENT, MOUNT_AUTHORITY)
}

/// The partition badge of grant `identity`: a client badge with no right
/// over it; `None` for identity 0, which the un-badged source's badge
/// carries, for [`crate::devmgr_labels::DRIVER_CLIENT_IDENTITY`], which
/// devmgr's badges on the endpoint carry, or for one past the identity field.
#[must_use]
pub fn partition_badge(identity: u64) -> Option<u64>
{
    if identity <= crate::devmgr_labels::DRIVER_CLIENT_IDENTITY
    {
        return None;
    }
    Badge::new(Kind::CLIENT, Rights::NONE, identity).map(Badge::raw)
}

/// Whether `badge` is one [`partition_badge`] produces: a client badge with
/// no right and an identity above
/// [`crate::devmgr_labels::DRIVER_CLIENT_IDENTITY`].
#[must_use]
pub fn is_partition(badge: u64) -> bool
{
    let b = Badge::from_raw(badge);
    b.kind() == Kind::CLIENT
        && b.rights().raw() == 0
        && b.identity() > crate::devmgr_labels::DRIVER_CLIENT_IDENTITY
}

/// The region badge of registration `identity`: a badge of the [`REGION`]
/// kind over it; `None` for an identity past the identity field.
#[must_use]
pub fn region_badge(identity: u64) -> Option<u64>
{
    Badge::new(REGION, Rights::NONE, identity).map(Badge::raw)
}

/// The registration identity a region badge names; `None` for a badge of
/// another kind or carrying a right.
#[must_use]
pub fn region_identity(badge: u64) -> Option<u64>
{
    let b = Badge::from_raw(badge);
    (b.kind() == REGION && b.rights().raw() == 0).then_some(b.identity())
}

/// Register a partition range, receiving back a badged SEND cap
/// scoped to that partition. Each registration is a new grant under a
/// badge no earlier registration had, until [`BLK_RETIRE_PARTITION`].
///
/// Caller's badge must carry [`MOUNT_AUTHORITY`] ([`is_whole_disk`]). The
/// driver derives the partition cap itself because [`MOUNT_AUTHORITY`] caps
/// are badged and the kernel rejects re-badging of a badged source.
/// Specified, with its replies, in
/// `services/drivers/virtio/blk/README.md` § Label 2:
/// `REGISTER_PARTITION`.
pub const REGISTER_PARTITION: u64 = 2;
// Labels 3 and 4 name no request: every transfer moves through a registered
// region (`BLK_READ_REGION`, `BLK_WRITE_REGION`), with no Memory cap on the
// request, and the driver answers either number `blk_errors::UNKNOWN_OPCODE`,
// as any label it does not serve. The numbers stay unassigned.
/// Report the device's logical block size and the caller's addressable
/// length in blocks: the whole device for a [`MOUNT_AUTHORITY`] badge,
/// the registered partition for a partition badge.
///
/// Request: `data[0]` = caller's `BLK_LABELS_VERSION`. Reply: label
/// `SUCCESS`, `data[0]` = logical block size in bytes (a power of two,
/// 512 to 4096), `data[1]` = length in blocks; `OUT_OF_BOUNDS` for a
/// badge the driver registered no range for; `LABEL_VERSION_MISMATCH`.
/// Specified in `services/drivers/virtio/blk/README.md` § Label 5:
/// `BLK_GET_GEOMETRY`.
pub const BLK_GET_GEOMETRY: u64 = 5;
/// Register a staging buffer with the driver, which maps it for the device
/// once and keeps the mapping until [`BLK_UNREGISTER_REGION`], the end of
/// the client's lease, the retire of the partition it was registered
/// through ([`BLK_RETIRE_PARTITION`]), or devmgr's withdrawal of the
/// driver. Sent on a partition or whole-disk cap.
///
/// Request: `data[0]` = caller's `BLK_LABELS_VERSION`, `data[1]` = the
/// device's access, [`REGION_DEVICE_READS`] or
/// [`REGION_DEVICE_READS_WRITES`]; `caps[0]` = a Memory cap over the
/// region (`MAP`, and `MAP|WRITE` for read-write access), which the caller
/// keeps a copy of. Reply: `caps[0]` = the region cap, a SEND on the
/// driver's endpoint that names this region alone; `caps[1]` = the liveness
/// cap, whose last copy outside the driver ends the registration. Specified,
/// with its replies, in `services/drivers/virtio/blk/README.md` § Label 6:
/// `BLK_REGISTER_REGION`.
pub const BLK_REGISTER_REGION: u64 = 6;
/// Read blocks of the region cap's partition into the region, sent on the
/// region cap: `data[0]` = caller's `BLK_LABELS_VERSION`, `data[1]` = LBA
/// within the partition, `data[2]` = block count, `data[3]` = byte offset in
/// the region, a multiple of the logical block size. The driver makes no call
/// to devmgr. Specified in `services/drivers/virtio/blk/README.md` § Label 7:
/// `BLK_READ_REGION`.
pub const BLK_READ_REGION: u64 = 7;
/// Write blocks of the region cap's partition from the region: the words of
/// [`BLK_READ_REGION`]. Specified in `services/drivers/virtio/blk/README.md`
/// § Label 8: `BLK_WRITE_REGION`.
pub const BLK_WRITE_REGION: u64 = 8;
/// Unregister the region the region cap names, sent on it: `data[0]` =
/// caller's `BLK_LABELS_VERSION`. Once the reply arrives the device reaches
/// no frame of the region, and every copy of the region and liveness caps is
/// revoked. Specified in `services/drivers/virtio/blk/README.md` § Label 9:
/// `BLK_UNREGISTER_REGION`.
pub const BLK_UNREGISTER_REGION: u64 = 9;
/// Retire the partition grant whose cap it is sent on: `data[0]` = caller's
/// `BLK_LABELS_VERSION`. The driver refuses every later request carrying
/// the grant's badge, whenever it was sent, and unregisters every region
/// registered through it as [`BLK_UNREGISTER_REGION`] would, before the
/// reply. Whoever revokes a derivation of a partition cap it kept sends it
/// on that cap next, then deletes the cap; to grant the range again it
/// registers it again. Specified in `services/drivers/virtio/blk/README.md`
/// § Label 10: `BLK_RETIRE_PARTITION`.
pub const BLK_RETIRE_PARTITION: u64 = 10;
/// [`BLK_REGISTER_REGION`] access: the device only reads the region, so
/// the region serves [`BLK_WRITE_REGION`] alone.
pub const REGION_DEVICE_READS: u64 = 1;
/// [`BLK_REGISTER_REGION`] access: the device reads and writes the region,
/// which serves both transfer labels.
pub const REGION_DEVICE_READS_WRITES: u64 = 3;

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a whole-disk, partition or region badge that reads as
    // another of them, or the un-badged 0 or devmgr's badge of a class
    // granting no right read as any of them.
    #[test]
    fn the_three_badges_are_disjoint()
    {
        let whole = crate::devmgr_labels::driver_badge(MOUNT_AUTHORITY);
        let refused = crate::devmgr_labels::driver_badge(Rights::NONE);
        let partition = partition_badge(7).unwrap();
        let region = region_badge(7).unwrap();
        assert!(is_whole_disk(whole) && !is_partition(whole));
        assert_eq!(region_identity(whole), None);
        assert!(!is_whole_disk(partition) && is_partition(partition));
        assert_eq!(region_identity(partition), None);
        assert!(!is_whole_disk(region) && !is_partition(region));
        assert_eq!(region_identity(region), Some(7));
        assert!(!is_whole_disk(0) && !is_partition(0));
        assert_eq!(region_identity(0), None);
        assert!(!is_whole_disk(refused) && !is_partition(refused));
        assert_eq!(partition_badge(0), None);
        assert_eq!(
            partition_badge(crate::devmgr_labels::DRIVER_CLIENT_IDENTITY),
            None
        );
        assert_eq!(partition_badge(crate::badge::IDENTITY_MASK + 1), None);
        assert_eq!(region_badge(crate::badge::IDENTITY_MASK + 1), None);
        let region_with_right = Badge::new(REGION, MOUNT_AUTHORITY, 7).unwrap().raw();
        assert_eq!(region_identity(region_with_right), None);
        assert!(!is_whole_disk(region_with_right));
    }
}
