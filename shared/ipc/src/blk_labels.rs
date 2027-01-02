// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/blk_labels.rs

//! IPC labels of the block contract, which every block server serves, a device's
//! driver first among them (`shared/blk-server/README.md`).
//!
//! A driver's request gate admits a request by [`TABLE`] and refuses any
//! other with [`crate::gate::REQUEST_REFUSED`], deleting its capabilities. A
//! client that does not trust the driver reads each reply through
//! [`crate::reply::take`] with [`REFUSALS`], and waits
//! [`BLK_ANSWER_TIMEOUT_MS`] for it.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Badge, Kind, Rights};
use crate::gate::{BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};

/// Right of a client badge on a block driver's endpoints, right 0 of
/// kind 0 (docs/capability-model.md § Kind and rights pattern): the whole
/// disk. devmgr mints it on the SEND a `QUERY_DEVICE` on the `block` class
/// returns, as the class file grants (`devmgr_labels::driver_badge`). Its holder may
/// invoke [`REGISTER_PARTITION`] and may register regions over the whole
/// disk ([`BLK_REGISTER_REGION`]) to read and write any of its blocks.
/// Several consumers may hold it; it does not encode "is vfsd."
///
/// The driver mints every other badge itself: the grant badge of a partition
/// grant, of the [`GRANT`] kind ([`grant_badge`]), on the service endpoint; the
/// grant's partition badge, a client badge with no right over the same identity
/// ([`partition_badge`]), on an endpoint of the grant's own; and a region
/// badge, of the [`REGION`] kind ([`region_badge`]), on the endpoint of the cap
/// its region was registered on. The driver keys each table by the full badge
/// value, whichever endpoint a badge was minted on, so no two of them collide.
pub const MOUNT_AUTHORITY: Rights = Rights::bit::<0>();

/// Every right a client badge on a block driver's endpoint may carry:
/// [`MOUNT_AUTHORITY`].
pub const CLIENT_RIGHTS: Rights = MOUNT_AUTHORITY;

/// The region kind of a block driver's endpoint: the badge of a region cap
/// ([`BLK_REGISTER_REGION`]), whose identity names the registration. It
/// carries no right.
pub const REGION: Kind = Kind::new::<1>();

/// The kind of the badges a block driver keeps for its own threads' calls to
/// its service endpoint, whose labels are the driver's own
/// (`services/drivers/virtio/blk/README.md` § Internal labels, for virtio-blk). It
/// carries no right, no other process holds a cap of it, and [`TABLE`]
/// serves nothing on it.
pub const DRIVER: Kind = Kind::new::<2>();

/// The grant kind of a block driver's endpoint: the badge of the grant cap
/// [`REGISTER_PARTITION`] returns beside the partition cap, whose identity
/// names the grant. It carries no right, and serves [`BLK_RETIRE_PARTITION`]
/// alone, so whoever registered the partition retires it and no holder of the
/// partition cap does.
pub const GRANT: Kind = Kind::new::<3>();

/// The whole-disk badge of disk `number` of a driver that serves several, counted
/// from 0: a client badge carrying [`MOUNT_AUTHORITY`] over the identity `number`
/// past devmgr's, so disk 0's is the badge devmgr mints
/// (`devmgr_labels::driver_badge`). `None` past the identity field.
#[must_use]
pub fn disk_badge(number: u64) -> Option<u64>
{
    let identity = crate::devmgr_labels::DRIVER_CLIENT_IDENTITY.checked_add(number)?;
    Badge::new(Kind::CLIENT, MOUNT_AUTHORITY, identity).map(Badge::raw)
}

/// The number of the disk whose whole-disk badge `badge` is ([`disk_badge`]);
/// `None` for every other badge.
#[must_use]
pub fn disk_number(badge: u64) -> Option<u64>
{
    if !is_whole_disk(badge)
    {
        return None;
    }
    Badge::from_raw(badge)
        .identity()
        .checked_sub(crate::devmgr_labels::DRIVER_CLIENT_IDENTITY)
}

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

/// The grant badge of grant `identity`: a badge of the [`GRANT`] kind over it;
/// `None` for an identity past the identity field.
#[must_use]
pub fn grant_badge(identity: u64) -> Option<u64>
{
    Badge::new(GRANT, Rights::NONE, identity).map(Badge::raw)
}

/// The region badge of registration `identity`: a badge of the [`REGION`]
/// kind over it; `None` for an identity past the identity field.
#[must_use]
pub fn region_badge(identity: u64) -> Option<u64>
{
    Badge::new(REGION, Rights::NONE, identity).map(Badge::raw)
}

/// Register a partition range, receiving back the partition cap, a badged
/// `SEND_GRANT` cap scoped to that partition on an endpoint of its own, and
/// the grant cap, which retires it. Each registration is a new grant under an
/// identity no earlier registration had, until [`BLK_RETIRE_PARTITION`].
///
/// Request: `data[0]` = the range's first LBA and `data[1]` its length, in logical blocks, and
/// `data[2]` what the partition cap may do for its life, [`PARTITION_READ_ONLY`] or
/// [`PARTITION_READ_WRITE`]; no capability. The range is on the disk the caller's badge names,
/// which must carry [`MOUNT_AUTHORITY`]. The driver derives both caps itself because
/// [`MOUNT_AUTHORITY`] caps are badged and the kernel rejects re-badging of a badged source. The
/// registrant hands the partition cap to the partition's holder and keeps the grant cap. Specified,
/// with its replies, in `shared/blk-server/README.md` § Label 2: `REGISTER_PARTITION`.
pub const REGISTER_PARTITION: u64 = 2;
// Labels 3 and 4 name no request: every transfer moves through a registered
// region (`BLK_READ_REGION`, `BLK_WRITE_REGION`), with no Memory cap on the
// request. The numbers stay unassigned.
/// Report the device's logical block size and the caller's addressable
/// length in blocks: the whole device for a [`MOUNT_AUTHORITY`] badge,
/// the registered partition for a partition badge.
///
/// Request: no data word and no capability. Reply: label `SUCCESS`,
/// `data[0]` = logical block size in bytes (a power of two, 512 to 4096),
/// `data[1]` = length in blocks; `OUT_OF_BOUNDS` for a badge the driver
/// registered no range for.
/// Specified in `shared/blk-server/README.md` § Label 5:
/// `BLK_GET_GEOMETRY`.
pub const BLK_GET_GEOMETRY: u64 = 5;
/// Register a staging buffer with the driver, which maps it for the device
/// once and keeps the mapping until [`BLK_UNREGISTER_REGION`], the end of
/// the client's lease, the retire of the partition it was registered
/// through ([`BLK_RETIRE_PARTITION`]), or devmgr's withdrawal of the
/// driver. Sent on a partition or whole-disk cap.
///
/// Request: `data[0]` = the device's access, [`REGION_DEVICE_READS`] or
/// [`REGION_DEVICE_READS_WRITES`]; `caps[0]` = a Memory cap over the region
/// (`MAP`, and `MAP|WRITE` for read-write access), which the caller keeps a
/// copy of. The table admits a request without the cap too, since the kernel
/// delivers a request whose transfer failed with none (docs/ipc-design.md §
/// Receive-Failure Policy). Reply: `caps[0]` = the region cap, a SEND on the
/// endpoint the request was sent on, which names this region alone; `caps[1]` =
/// the liveness cap, a WAIT on the region's Notification, whose last copy outside
/// the driver ends the registration.
///
/// The reply comes before the region is mapped for the device. The driver
/// signals the Notification with [`REGION_READY`] once it is, or with
/// [`REGION_REFUSED_LIMIT`] or [`REGION_REFUSED_FAULT`], and until then answers a
/// transfer `REGION_PENDING`. A client waits for it with
/// [`crate::blk_region::mapped`], which also ends when the driver dies.
/// Specified, with its replies, in `shared/blk-server/README.md` §
/// Label 6:
/// `BLK_REGISTER_REGION`.
pub const BLK_REGISTER_REGION: u64 = 6;
/// Read blocks of the region cap's partition into the region, sent on the
/// region cap: `data[0]` = LBA within the partition, `data[1]` = block count,
/// `data[2]` = byte offset in the region, a multiple of the logical block size;
/// no capability. The driver makes no call to devmgr. Specified in
/// `shared/blk-server/README.md` § Label 7: `BLK_READ_REGION`.
pub const BLK_READ_REGION: u64 = 7;
/// Write blocks of the region cap's partition from the region: the words of
/// [`BLK_READ_REGION`], then `data[3]` = the write's flags ([`WRITE_FUA`]), a bit
/// that names none refused with `UNKNOWN_FLAG`. Refused with `READ_ONLY` on a
/// region of a read-only partition grant. Specified in `shared/blk-server/README.md`
/// § Label 8: `BLK_WRITE_REGION`.
pub const BLK_WRITE_REGION: u64 = 8;
/// Unregister the region the region cap names, sent on it with no data word and
/// no capability. Once the `SUCCESS` arrives the registration has ended: no
/// request on a copy of its region cap is served.
///
/// The reply comes before the device's access ends. The driver signals the
/// region's Notification with [`REGION_WITHDRAWN`] once the device reaches no frame
/// of the region, or with [`REGION_NOT_WITHDRAWN`] when devmgr did not withdraw the
/// mapping, so the device may still reach the frames; it revokes the copies of the
/// region cap after that, and leaves the client its liveness cap. A client that
/// puts other data in the frames itself waits for `REGION_WITHDRAWN` first
/// ([`crate::blk_region::withdrawn`]). One that gives them back to memmgr need not:
/// devmgr's hold keeps them out of the pool until the device reaches none of them.
/// The client then deletes its liveness cap; until it has, the region counts
/// against its partition's bound. Specified in
/// `shared/blk-server/README.md` § Label 9:
/// `BLK_UNREGISTER_REGION`.
pub const BLK_UNREGISTER_REGION: u64 = 9;
/// Retire the partition grant whose grant cap it is sent on, with no data word
/// and no capability. The driver serves no request of the partition's holder
/// after it, whenever it was sent, and unregisters every region registered
/// through the grant as [`BLK_UNREGISTER_REGION`] would, before the reply. The
/// reply does not say that the device reaches none of their frames: each region's
/// Notification says that. The driver deletes the grant's endpoint, and with it
/// every copy of the partition cap and of its region caps, once it has signalled
/// each of them. To grant the range again its registrant
/// registers it again. Specified
/// in `shared/blk-server/README.md` § Label 10:
/// `BLK_RETIRE_PARTITION`.
pub const BLK_RETIRE_PARTITION: u64 = 10;
/// Ask how the region the region cap names stands, sent on it with no data word
/// and no capability. The reply has no data word: `SUCCESS` for a region that is
/// mapped for the device, `REGION_PENDING` for one that waits for devmgr and for
/// a mapped one while a system sleep holds the device, `REGION_LIMIT` or
/// `DEVICE_FAULT` for one the driver refused, and `OUT_OF_BOUNDS` for one that
/// has ended. The call reaches neither devmgr nor the device. A client that
/// waits for a signal sends it between two waits ([`crate::blk_region`]): it
/// fails once the driver has died. Specified in
/// `shared/blk-server/README.md` § Label 11: `BLK_REGION_STATE`.
pub const BLK_REGION_STATE: u64 = 11;
/// Make every write the server had completed when it received this request
/// durable, then reply. Sent on a partition or whole-disk cap, with no data word
/// and no capability.
///
/// It covers the whole disk, whoever wrote, and says nothing of a write still in
/// flight: a client that needs an order waits for its writes, sends this, and
/// sends the later writes after the reply. Refused with `READ_ONLY` on a read-only
/// partition cap, and with `NO_FLUSH` by a server whose storage cannot say when a
/// write is durable. Specified in `shared/blk-server/README.md` § Label 12:
/// `BLK_FLUSH`.
pub const BLK_FLUSH: u64 = 12;
/// Ask a driver that serves several disks for one of them: `data[0]` = its number,
/// from 0; no capability. Sent on the whole-disk cap devmgr mints, which is disk
/// 0's. Reply: `data[0..3]` = where the disk sits beneath the driver's controller
/// ([`crate::blk_location::SubLocation`]), and, for a disk past the first,
/// `caps[0]` = its whole-disk cap, a `SEND_GRANT` on the service endpoint
/// ([`disk_badge`]); `OUT_OF_BOUNDS` past the last disk. Specified in
/// `shared/blk-server/README.md` § Label 13: `BLK_GET_DISK`.
pub const BLK_GET_DISK: u64 = 13;
/// [`REGISTER_PARTITION`] access: the partition cap serves reads alone. Every
/// write on a region of it and every [`BLK_FLUSH`] on it is refused.
pub const PARTITION_READ_ONLY: u64 = 1;
/// [`REGISTER_PARTITION`] access: the partition cap serves reads, writes and the
/// flush.
pub const PARTITION_READ_WRITE: u64 = 3;
/// [`BLK_WRITE_REGION`] flag: the write is durable before its reply (forced unit
/// access). It says nothing of any other write. Refused with `NO_FLUSH` as
/// [`BLK_FLUSH`] is, and nothing is then written.
pub const WRITE_FUA: u64 = 1 << 0;
/// [`BLK_REGISTER_REGION`] access: the device only reads the region, so
/// the region serves [`BLK_WRITE_REGION`] alone.
pub const REGION_DEVICE_READS: u64 = 1;
/// [`BLK_REGISTER_REGION`] access: the device reads and writes the region,
/// which serves both transfer labels.
pub const REGION_DEVICE_READS_WRITES: u64 = 3;

// The bits a driver signals on a region's liveness Notification. Each region is
// signalled once with a registration's result, unless it ended first, and once
// with its end's.

/// The region is mapped for the device and serves transfers.
pub const REGION_READY: u64 = 1 << 0;
/// The driver refused the region for want of room (`blk_errors::REGION_LIMIT`).
pub const REGION_REFUSED_LIMIT: u64 = 1 << 1;
/// The driver refused the region for another reason (`blk_errors::DEVICE_FAULT`).
pub const REGION_REFUSED_FAULT: u64 = 1 << 2;
/// The region has ended and the device reaches none of its frames.
pub const REGION_WITHDRAWN: u64 = 1 << 3;
/// The region has ended, but devmgr did not withdraw its mapping: the device may
/// still reach its frames.
pub const REGION_NOT_WITHDRAWN: u64 = 1 << 4;

/// How long, in milliseconds, a client that does not trust a block driver
/// (blockd, vfsd) waits for it to answer a request on the driver's service endpoint: on
/// a whole-disk cap, a grant cap, or a region cap of a region registered on a
/// whole-disk cap.
///
/// The driver serves its service endpoint ahead of every partition grant's, so
/// such a request waits for one request of a grant's holder at most, whatever
/// the holders send, a transfer the longest of them. The driver gives a
/// transfer up 50 s after it queued it with the device, resets the device
/// within 5 s, and answers `DEVICE_FAULT`, and it asserts that the two together
/// are below this bound (`services/drivers/virtio/blk/src/io.rs`,
/// `REQUEST_TIMEOUT`), so a device that stalls a transfer does not make its
/// driver miss the bound. No request waits for devmgr: the driver maps and unmaps
/// regions on a thread of its own, so an IOMMU driver that hangs or restarts
/// delays a region's signals alone, and a client asks about such a region with
/// [`BLK_REGION_STATE`]. Nor does one wait for the end of a system sleep that holds
/// the device: the driver answers a transfer `REGION_PENDING` meanwhile and serves
/// the rest (`services/drivers/virtio/blk/README.md` § System Sleep). A driver
/// silent past the bound has therefore failed. A reply past the bound fails at the
/// driver, which takes back the grant or region it carried.
///
/// The bound says nothing of a request on a partition cap or on a region cap
/// registered on one. Such a request waits, besides, for one request of every
/// other grant that has one waiting, each as long as its transfer, so a
/// healthy driver of a slow disk can take longer, and its silence is no reason
/// to give the driver up.
pub const BLK_ANSWER_TIMEOUT_MS: u32 = 60_000;

/// Every code a block driver refuses a request with.
pub const REFUSALS: [u64; 11] = {
    use crate::blk_errors as e;
    [
        e::DEVICE_STATUS_IOERR,
        e::DEVICE_STATUS_UNSUPP,
        e::OUT_OF_BOUNDS,
        e::REGISTER_REJECTED,
        e::INVALID_MEMORY_CAP,
        e::DEVICE_FAULT,
        e::REGION_LIMIT,
        e::REGION_PENDING,
        e::READ_ONLY,
        e::NO_FLUSH,
        e::UNKNOWN_FLAG,
    ]
};

const _: () = core::assert!(crate::blk_errors::SUCCESS == crate::reply::SUCCESS);

/// The operations of the block protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op
{
    /// [`REGISTER_PARTITION`].
    RegisterPartition,
    /// [`BLK_GET_GEOMETRY`].
    GetGeometry,
    /// [`BLK_REGISTER_REGION`].
    RegisterRegion,
    /// [`BLK_READ_REGION`].
    ReadRegion,
    /// [`BLK_WRITE_REGION`].
    WriteRegion,
    /// [`BLK_UNREGISTER_REGION`].
    UnregisterRegion,
    /// [`BLK_RETIRE_PARTITION`].
    RetirePartition,
    /// [`BLK_REGION_STATE`].
    RegionState,
    /// [`BLK_FLUSH`].
    Flush,
    /// [`BLK_GET_DISK`].
    GetDisk,
}

/// A row of the block protocol: `op` on the whole label `opcode`.
const fn row(op: Op, opcode: u64, kind: Kind, rights: Need, words: u8, caps: Count) -> Row<Op>
{
    Row {
        op,
        opcode,
        mask: WHOLE_LABEL,
        kind,
        rights,
        words: Count::exactly(words),
        caps,
    }
}

/// The gate rows of the driver's endpoints, the two transfers, which every read
/// and write of a filesystem sends, first. A label sent on a partition cap or a
/// whole-disk cap asks no right, since a partition badge carries none; whether
/// the badge names a range that stands is the driver's to check.
const ROWS: [Row<Op>; 10] = {
    let none = Count::exactly(0);
    let mount = Need::Every(MOUNT_AUTHORITY);
    [
        row(
            Op::ReadRegion,
            BLK_READ_REGION,
            REGION,
            Need::Nothing,
            3,
            none,
        ),
        row(
            Op::WriteRegion,
            BLK_WRITE_REGION,
            REGION,
            Need::Nothing,
            4,
            none,
        ),
        row(Op::Flush, BLK_FLUSH, Kind::CLIENT, Need::Nothing, 0, none),
        row(
            Op::GetGeometry,
            BLK_GET_GEOMETRY,
            Kind::CLIENT,
            Need::Nothing,
            0,
            none,
        ),
        row(
            Op::RegisterRegion,
            BLK_REGISTER_REGION,
            Kind::CLIENT,
            Need::Nothing,
            1,
            Count::between(0, 1),
        ),
        row(
            Op::UnregisterRegion,
            BLK_UNREGISTER_REGION,
            REGION,
            Need::Nothing,
            0,
            none,
        ),
        row(
            Op::RegisterPartition,
            REGISTER_PARTITION,
            Kind::CLIENT,
            mount,
            3,
            none,
        ),
        row(Op::GetDisk, BLK_GET_DISK, Kind::CLIENT, mount, 1, none),
        row(
            Op::RetirePartition,
            BLK_RETIRE_PARTITION,
            GRANT,
            Need::Nothing,
            0,
            none,
        ),
        row(
            Op::RegionState,
            BLK_REGION_STATE,
            REGION,
            Need::Nothing,
            0,
            none,
        ),
    ]
};

/// The table a block driver checks every request on its service endpoint and
/// on each partition grant's against, but for its own threads' calls ([`DRIVER`]).
pub const TABLE: Table<Op, BadgeLayout> = Table::new(&ROWS);

/// Every label a block driver's endpoints serve its clients.
pub const LABELS: [u64; 10] = [
    REGISTER_PARTITION,
    BLK_GET_GEOMETRY,
    BLK_REGISTER_REGION,
    BLK_READ_REGION,
    BLK_WRITE_REGION,
    BLK_UNREGISTER_REGION,
    BLK_RETIRE_PARTITION,
    BLK_REGION_STATE,
    BLK_FLUSH,
    BLK_GET_DISK,
];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS),
    "a block label has no row, or a row no label"
);

#[cfg(kani)]
mod proofs
{
    //! The endpoint's gate table, through `property::request_gate_holds`.

    use crate::property;

    /// Every label, badge, capability set and request of up to 6 data words is
    /// decided by the table's first check that fails, its badge decoded at its
    /// bits, its capabilities deleted when it is refused, and its reply the
    /// refusal's. The longest loop is the byte compare of the admitted
    /// request's 6 data words with the message's, 48 bytes, so an unwind
    /// bound of 50 covers it, the search of the table's rows and the walks of
    /// the 4 capabilities.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::gate::Refusal;

    // Defect caught: a partition badge minted under the un-badged source's
    // identity or devmgr's, or one of either kind past the identity field.
    #[test]
    fn the_driver_mints_no_badge_another_minter_carries()
    {
        assert_eq!(partition_badge(0), None);
        assert_eq!(
            partition_badge(crate::devmgr_labels::DRIVER_CLIENT_IDENTITY),
            None
        );
        assert_eq!(partition_badge(crate::badge::IDENTITY_MASK + 1), None);
        assert_eq!(region_badge(crate::badge::IDENTITY_MASK + 1), None);
        assert_eq!(grant_badge(crate::badge::IDENTITY_MASK + 1), None);
        let whole = crate::devmgr_labels::driver_badge(MOUNT_AUTHORITY);
        assert!(is_whole_disk(whole));
        for badge in [
            0,
            crate::devmgr_labels::driver_badge(Rights::NONE),
            partition_badge(7).unwrap(),
            region_badge(7).unwrap(),
            grant_badge(7).unwrap(),
            Badge::new(REGION, MOUNT_AUTHORITY, 7).unwrap().raw(),
        ]
        {
            assert!(!is_whole_disk(badge), "badge {badge:#x}");
        }
    }

    // Defect caught: a later disk's badge that another disk's or a grant's is, so a
    // holder reaches blocks of a disk it was not given; or devmgr's badge naming
    // another disk than the first.
    #[test]
    fn each_disks_badge_names_it_alone()
    {
        assert_eq!(
            disk_badge(0),
            Some(crate::devmgr_labels::driver_badge(MOUNT_AUTHORITY))
        );
        for number in [0, 1, 7]
        {
            let badge = disk_badge(number).unwrap();
            assert!(is_whole_disk(badge));
            assert_eq!(disk_number(badge), Some(number));
            assert_ne!(Some(badge), partition_badge(number + 1));
        }
        assert_eq!(disk_badge(crate::badge::IDENTITY_MASK), None);
        for badge in [
            0,
            partition_badge(7).unwrap(),
            region_badge(7).unwrap(),
            grant_badge(7).unwrap(),
            Badge::new(Kind::CLIENT, MOUNT_AUTHORITY, 0).unwrap().raw(),
        ]
        {
            assert_eq!(disk_number(badge), None, "badge {badge:#x}");
        }
    }

    // Defect caught: a partition retired by its holder; a transfer served on a
    // partition or whole-disk cap, or a partition label on a region cap, whose
    // identity is another namespace's; a partition minted without the mount
    // right; a client's request served on the driver's own badge; or a cap
    // admitted that no handler keeps.
    #[test]
    fn each_label_is_admitted_on_its_kind_right_and_counts()
    {
        let whole = crate::devmgr_labels::driver_badge(MOUNT_AUTHORITY);
        let partition = partition_badge(7).unwrap();
        let region = region_badge(7).unwrap();
        let grant = grant_badge(7).unwrap();
        let own = Badge::new(DRIVER, Rights::NONE, 1).unwrap().raw();
        for (label, op, holders, other, words, caps) in [
            (
                REGISTER_PARTITION,
                Op::RegisterPartition,
                &[whole][..],
                region,
                3,
                0,
            ),
            (
                BLK_GET_GEOMETRY,
                Op::GetGeometry,
                &[whole, partition],
                region,
                0,
                0,
            ),
            (
                BLK_REGISTER_REGION,
                Op::RegisterRegion,
                &[whole, partition],
                region,
                1,
                1,
            ),
            (BLK_READ_REGION, Op::ReadRegion, &[region], partition, 3, 0),
            (BLK_WRITE_REGION, Op::WriteRegion, &[region], whole, 4, 0),
            (BLK_FLUSH, Op::Flush, &[whole, partition], region, 0, 0),
            (BLK_GET_DISK, Op::GetDisk, &[whole], region, 1, 0),
            (
                BLK_UNREGISTER_REGION,
                Op::UnregisterRegion,
                &[region],
                partition,
                0,
                0,
            ),
            (
                BLK_RETIRE_PARTITION,
                Op::RetirePartition,
                &[grant],
                partition,
                0,
                0,
            ),
            (
                BLK_REGION_STATE,
                Op::RegionState,
                &[region],
                partition,
                0,
                0,
            ),
        ]
        {
            let decide = |badge, words, caps| {
                TABLE
                    .admit(label, badge, words, caps)
                    .map(|admitted| admitted.op)
            };
            for &holder in holders
            {
                assert_eq!(decide(holder, words, caps), Ok(op), "label {label}");
                assert_eq!(decide(holder, words, 0), Ok(op), "label {label}");
                assert_eq!(decide(holder, words + 1, caps), Err(Refusal::WordCount));
                assert_eq!(decide(holder, words, caps + 1), Err(Refusal::CapCount));
            }
            for refused in [other, own]
            {
                assert_eq!(decide(refused, words, caps), Err(Refusal::WrongKind));
            }
        }
        for (label, words) in [(REGISTER_PARTITION, 3), (BLK_GET_DISK, 1)]
        {
            assert_eq!(
                TABLE.admit(label, partition, words, 0),
                Err(Refusal::MissingRight)
            );
        }
        // A request without its access or its flags word is refused, never read as
        // some access.
        for (label, badge, words) in [
            (REGISTER_PARTITION, whole, 2),
            (BLK_WRITE_REGION, region, 3),
        ]
        {
            assert_eq!(TABLE.admit(label, badge, words, 0), Err(Refusal::WordCount));
        }
        for label in [3, 4]
        {
            assert_eq!(TABLE.admit(label, whole, 0, 0), Err(Refusal::UnknownLabel));
        }
    }
}
