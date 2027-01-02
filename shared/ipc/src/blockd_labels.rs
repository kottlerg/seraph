// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/blockd_labels.rs

//! IPC labels of blockd, the block layer, whose one client is vfsd
//! (`services/blockd/README.md`), and the two records its replies carry: a disk
//! ([`DiskRecord`]) and a partition of its table ([`PartitionRecord`]).
//!
//! blockd parses partition tables, so vfsd does not trust it: vfsd reads each
//! reply through [`crate::reply`] with [`REFUSALS`], decodes the records here, and
//! waits [`ANSWER_TIMEOUT_MS`] for a reply, [`GRANT_TIMEOUT_MS`] for a grant's.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Badge, Kind, Rights};
use crate::blk_location::{SUB_LOCATION_WORDS, SubLocation};
use crate::devmgr_labels::PciLocation;
use crate::gate::{BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};

/// The right of vfsd's badge on blockd's endpoint, right 0 of kind 0
/// (docs/capability-model.md § Kind and rights pattern): every label of it. No
/// other process holds a cap on the endpoint.
pub const DISK_AUTHORITY: Rights = Rights::bit::<0>();

/// The badge of the SEND vfsd keeps on blockd's endpoint.
#[must_use]
pub const fn client_badge() -> u64
{
    Badge::with_identity_bits(Kind::CLIENT, DISK_AUTHORITY, 1).raw()
}

/// Find the disks served since the last settle, drop those devmgr withdrew, and
/// reply once each found disk's table is read, or has had its time.
///
/// Request: `data[0]` = which disks are waited for, [`SETTLE_NEW`] or
/// [`SETTLE_ALL`]; no capability. Reply: `data[0]` = the count of disk records,
/// which [`GET_DISK`] reads by index from 0. Records are added at the end and
/// none is taken away, so an index names one disk for the life of the blockd
/// that answered. The reply comes within [`SETTLE_BOUND_MS`], whatever devmgr and
/// the block servers do; a disk not read by then has the state
/// [`DiskState::Reading`].
pub const SETTLE: u64 = 1;
/// Read a disk's record: `data[0]` = its index; no capability. Reply: the
/// [`DISK_WORDS`] words of a [`DiskRecord`]; `NO_DISK` past the last.
pub const GET_DISK: u64 = 2;
/// Read the partitions of a held disk, in the order of its table: `data[0]` = the
/// disk's index, `data[1]` = the first partition wanted, from 0; no capability.
/// Reply: `data[0]` = how many follow, at most [`PARTITIONS_PER_REPLY`], then
/// [`PARTITION_WORDS`] words of a [`PartitionRecord`] for each, none once
/// `data[1]` is past the last; `NO_DISK` past the last disk, `NOT_HELD` for a disk
/// that is not held.
pub const GET_PARTITIONS: u64 = 3;
/// Have a disk's block server mint a partition grant: `data[0..2]` = the disk
/// ([`DiskId`]), `data[2]` = the partition's first LBA, `data[3]` = its length in
/// logical blocks, `data[4]` = its access, `blk_labels::PARTITION_READ_ONLY` or
/// `PARTITION_READ_WRITE`; no capability. Reply: `caps[0]` = the partition cap,
/// `caps[1]` = the grant cap, as `blk_labels::REGISTER_PARTITION` returns them;
/// blockd keeps no copy of either.
///
/// The range must be a partition of the disk's table, whole: `NO_PARTITION`
/// otherwise. `BLOCK_FAULT` when the block server gave no grant, and `BUSY` when
/// blockd waits for as many as it asks at once.
pub const GRANT_PARTITION: u64 = 4;
/// Register a block server that devmgr did not start, such as a service that
/// stacks a volume on a partition: `data[0]` = the identity its disks are named
/// by, which the caller gives each presenter once, below [`PRESENTER`]; `caps[0]` =
/// a whole-disk cap on it (`blk_labels::BLK_GET_DISK`). Reply: none of either.
/// Its disks are read as a driver's are, and are at no PCI location.
/// `INVALID_REQUEST` for an identity registered already or out of its range.
pub const PRESENT_DISKS: u64 = 5;

/// [`SETTLE`] waits for the disks found at most a few seconds ago: a lookup, whose
/// caller does not wait again for a disk an earlier settle gave up.
pub const SETTLE_NEW: u64 = 1;
/// [`SETTLE`] waits for every disk not read yet: vfsd's start, which has nothing
/// to do before the boot disk is read.
pub const SETTLE_ALL: u64 = 2;

/// The longest blockd takes to answer a [`SETTLE`], in milliseconds. Above the
/// 20 s for which devmgr holds a class query while a driver of the class starts
/// again (docs/limits.md, `WITHDRAWAL_WAIT` and `SETTLE_TIMEOUT`), so a disk whose
/// driver restarts is in the count, and the time one disk's read is then waited
/// for.
pub const SETTLE_BOUND_MS: u32 = 30_000;

/// How long vfsd waits for blockd's reply to any request but a
/// [`GRANT_PARTITION`], in milliseconds. No such request waits for a block server
/// or for devmgr but a [`SETTLE`], within [`SETTLE_BOUND_MS`], so a blockd silent
/// past the bound has failed.
pub const ANSWER_TIMEOUT_MS: u32 = SETTLE_BOUND_MS + 10_000;

/// How long vfsd waits for the reply to a [`GRANT_PARTITION`], in milliseconds:
/// past the time blockd gives the disk's block server.
pub const GRANT_TIMEOUT_MS: u32 = crate::blk_labels::BLK_ANSWER_TIMEOUT_MS + 10_000;

/// The bit of a source word that names a presenter ([`PRESENT_DISKS`]); the rest is
/// its identity. Without it the word is a driver's ordinal in devmgr's `block`
/// class.
pub const PRESENTER: u64 = 1 << 63;

/// The most disks one block server presents. More are not read.
pub const MAX_DISKS_PER_SERVER: u64 = 256;

/// The most partitions of one disk (`gpt::MAX_PARTITIONS`, which blockd asserts
/// equal).
pub const MAX_PARTITIONS: usize = 256;

/// The disk [`GRANT_PARTITION`] names: the block server that serves it, and its
/// number there. It names the disk for the whole boot, over blockd's restarts:
/// devmgr gives an ordinal to one driver, and vfsd an identity to one presenter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskId
{
    /// The driver's ordinal in the `block` class, or a presenter's identity with
    /// [`PRESENTER`] set.
    pub source: u64,
    /// The disk's number (`blk_labels::BLK_GET_DISK`), below
    /// [`MAX_DISKS_PER_SERVER`].
    pub number: u64,
}

impl core::fmt::Display for DiskId
{
    /// A driver's ordinal, `presenter <identity>` for a presenter, then `.<n>` for
    /// a disk past the server's first.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        if self.source & PRESENTER != 0
        {
            f.write_str("presenter ")?;
        }
        core::write!(f, "{}", self.source & !PRESENTER)?;
        if self.number != 0
        {
            core::write!(f, ".{}", self.number)?;
        }
        Ok(())
    }
}

/// How a disk stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DiskState
{
    /// Its block server serves no read yet, or its disks are not all known.
    Reading,
    /// Its table is read; one that could not be read has no partition.
    Held,
    /// devmgr withdrew its driver. It stays so for the rest of the boot.
    Removed,
}

/// Data words of a [`GET_DISK`] reply.
pub const DISK_WORDS: usize = 5 + SUB_LOCATION_WORDS;

/// The bit of the location word that says the disk has a PCI location, above the
/// 32 bits of `PciLocation::word`.
const LOCATED: u64 = 1 << 32;

/// What blockd says of one disk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiskRecord
{
    /// Which disk it is.
    pub id: DiskId,
    /// How it stands.
    pub state: DiskState,
    /// The PCI function its driver is bound to; `None` for a disk of a platform
    /// device or a presenter.
    pub location: Option<PciLocation>,
    /// Its place beneath the controller; `None` for a disk its driver serves
    /// alone.
    pub sub_location: Option<SubLocation>,
    /// The partitions of its table, at most [`MAX_PARTITIONS`]; none unless it is
    /// held.
    pub partitions: usize,
}

impl DiskRecord
{
    /// The reply's data words: the state, the source, the number, the PCI
    /// location, the partition count, then the sub-location's words.
    #[must_use]
    pub fn to_words(&self) -> [u64; DISK_WORDS]
    {
        let state = match self.state
        {
            DiskState::Reading => 1,
            DiskState::Held => 2,
            DiskState::Removed => 3,
        };
        let [kind, first, second] = SubLocation::to_words(self.sub_location);
        [
            state,
            self.id.source,
            self.id.number,
            self.location.map_or(0, |at| LOCATED | at.word()),
            self.partitions as u64,
            kind,
            first,
            second,
        ]
    }

    /// The record `words` carry; `None` for words no record encodes: an unknown
    /// state, a disk number or a partition count past its bound, a count of a
    /// disk not held, or a bit set that no field holds.
    #[must_use]
    pub fn from_words(words: &[u64; DISK_WORDS]) -> Option<Self>
    {
        let &[state, source, number, at, count, kind, first, second] = words;
        let state = match state
        {
            1 => DiskState::Reading,
            2 => DiskState::Held,
            3 => DiskState::Removed,
            _ => return None,
        };
        let location = if at & LOCATED == 0
        {
            if at != 0
            {
                return None;
            }
            None
        }
        else
        {
            Some(PciLocation::from_word(at ^ LOCATED)?)
        };
        let partitions = usize::try_from(count).ok()?;
        if number >= MAX_DISKS_PER_SERVER
            || partitions > MAX_PARTITIONS
            || (partitions != 0 && state != DiskState::Held)
        {
            return None;
        }
        Some(Self {
            id: DiskId { source, number },
            state,
            location,
            sub_location: SubLocation::from_words([kind, first, second])?,
            partitions,
        })
    }
}

/// Data words of one partition in a [`GET_PARTITIONS`] reply.
pub const PARTITION_WORDS: usize = 8;

/// The most partitions one [`GET_PARTITIONS`] reply carries.
pub const PARTITIONS_PER_REPLY: usize = 7;

const _: () = core::assert!(
    PARTITIONS_PER_REPLY * PARTITION_WORDS < syscall_abi::MSG_DATA_WORDS_MAX,
    "a partitions reply does not fit a message"
);

/// One partition of a disk's table, as the table states it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionRecord
{
    /// The partition type GUID, in on-disk byte order; never all zero, which marks
    /// an unused entry.
    pub type_guid: [u8; 16],
    /// The unique partition GUID, in on-disk byte order.
    pub unique_guid: [u8; 16],
    /// The first LBA, in the disk's logical blocks.
    pub first_lba: u64,
    /// The length in logical blocks; never zero, and the range ends inside the
    /// 64-bit block range.
    pub length_lba: u64,
    /// The GPT attribute flags.
    pub attributes: u64,
    /// The 1-based partition number.
    pub number: u32,
}

impl PartitionRecord
{
    /// The record's data words: the type GUID's two, the unique GUID's two, each
    /// little-endian, the first LBA, the length, the attributes and the number.
    #[must_use]
    pub fn to_words(&self) -> [u64; PARTITION_WORDS]
    {
        let (type_low, type_high) = guid_words(&self.type_guid);
        let (unique_low, unique_high) = guid_words(&self.unique_guid);
        [
            type_low,
            type_high,
            unique_low,
            unique_high,
            self.first_lba,
            self.length_lba,
            self.attributes,
            u64::from(self.number),
        ]
    }

    /// The record `words` carry; `None` for words no record encodes: an all-zero
    /// type GUID, an empty range or one past the 64-bit block range, or a number of
    /// zero or wider than 32 bits.
    #[must_use]
    pub fn from_words(words: &[u64; PARTITION_WORDS]) -> Option<Self>
    {
        let &[
            type_low,
            type_high,
            unique_low,
            unique_high,
            first_lba,
            length_lba,
            attributes,
            number,
        ] = words;
        let number = u32::try_from(number).ok().filter(|&number| number != 0)?;
        if type_low | type_high == 0 || first_lba.checked_add(length_lba.checked_sub(1)?).is_none()
        {
            return None;
        }
        Some(Self {
            type_guid: guid_of(type_low, type_high),
            unique_guid: guid_of(unique_low, unique_high),
            first_lba,
            length_lba,
            attributes,
            number,
        })
    }
}

/// The two words of `guid`, its bytes 0 to 7 and 8 to 15, each little-endian.
fn guid_words(guid: &[u8; 16]) -> (u64, u64)
{
    let bits = u128::from_le_bytes(*guid);
    // The low 64 bits, then the high 64.
    ((bits & u128::from(u64::MAX)) as u64, (bits >> 64) as u64)
}

/// The GUID [`guid_words`] gave `low` and `high` of.
fn guid_of(low: u64, high: u64) -> [u8; 16]
{
    (u128::from(low) | (u128::from(high) << 64)).to_le_bytes()
}

/// Every code blockd refuses a request with.
pub const REFUSALS: [u64; 7] = {
    use crate::blockd_errors as e;
    [
        e::NO_DISK,
        e::NOT_HELD,
        e::NO_PARTITION,
        e::BLOCK_FAULT,
        e::BUSY,
        e::OUT_OF_MEMORY,
        e::INVALID_REQUEST,
    ]
};

const _: () = core::assert!(crate::blockd_errors::SUCCESS == crate::reply::SUCCESS);

/// The operations of blockd's protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op
{
    /// [`SETTLE`].
    Settle,
    /// [`GET_DISK`].
    GetDisk,
    /// [`GET_PARTITIONS`].
    GetPartitions,
    /// [`GRANT_PARTITION`].
    GrantPartition,
    /// [`PRESENT_DISKS`].
    PresentDisks,
}

/// A row of blockd's protocol: `op` on the whole label `opcode`, on vfsd's badge.
const fn row(op: Op, opcode: u64, words: u8, caps: u8) -> Row<Op>
{
    Row {
        op,
        opcode,
        mask: WHOLE_LABEL,
        kind: Kind::CLIENT,
        rights: Need::Every(DISK_AUTHORITY),
        words: Count::exactly(words),
        caps: Count::exactly(caps),
    }
}

const ROWS: [Row<Op>; 5] = [
    row(Op::Settle, SETTLE, 1, 0),
    row(Op::GetDisk, GET_DISK, 1, 0),
    row(Op::GetPartitions, GET_PARTITIONS, 2, 0),
    row(Op::GrantPartition, GRANT_PARTITION, 5, 0),
    row(Op::PresentDisks, PRESENT_DISKS, 1, 1),
];

/// The table blockd checks every request on its endpoint against.
pub const TABLE: Table<Op, BadgeLayout> = Table::new(&ROWS);

/// Every label blockd serves.
pub const LABELS: [u64; 5] = [
    SETTLE,
    GET_DISK,
    GET_PARTITIONS,
    GRANT_PARTITION,
    PRESENT_DISKS,
];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS),
    "a blockd label has no row, or a row no label"
);

#[cfg(kani)]
mod proofs
{
    //! blockd's gate table and the records vfsd decodes, through
    //! `crate::property`.

    use super::{DISK_WORDS, PARTITION_WORDS};
    use crate::property;

    /// Every label, badge, capability set and request of up to 6 data words is
    /// decided by the table's first check that fails. The longest loop is the byte
    /// compare of the admitted request's 6 data words with the message's, 48 bytes,
    /// so an unwind bound of 50 covers it.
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

    /// Every word run of a disk record's length is judged and read exactly. The
    /// longest loop compares the record's 64 bytes.
    #[kani::proof]
    #[kani::unwind(65)]
    fn every_disk_record_is_read_exactly()
    {
        let words: [u64; DISK_WORDS] = kani::any();
        property::blockd::disk_record_holds(&words);
    }

    /// Every word run of a partition record's length is judged and read exactly.
    /// The longest loop compares the record's 64 bytes.
    #[kani::proof]
    #[kani::unwind(65)]
    fn every_partition_record_is_read_exactly()
    {
        let words: [u64; PARTITION_WORDS] = kani::any();
        property::blockd::partition_record_holds(&words);
    }
}

#[cfg(test)]
mod tests
{
    extern crate std;

    use std::string::ToString;

    use super::*;
    use crate::gate::Refusal;

    fn disk() -> DiskRecord
    {
        DiskRecord {
            id: DiskId {
                source: 3,
                number: 1,
            },
            state: DiskState::Held,
            location: Some(PciLocation {
                segment: 0x0102,
                bus: 3,
                device: 31,
                function: 7,
            }),
            sub_location: Some(SubLocation::Namespace(2)),
            partitions: 4,
        }
    }

    fn partition() -> PartitionRecord
    {
        PartitionRecord {
            type_guid: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
            unique_guid: [0xff; 16],
            first_lba: 2048,
            length_lba: 1 << 20,
            attributes: 7 << 48,
            number: 2,
        }
    }

    // Defect caught: blockd and vfsd disagreeing on a field's word, so vfsd mounts
    // another range or another disk than the table states.
    #[test]
    fn each_record_reads_back_from_its_words()
    {
        for record in [
            disk(),
            DiskRecord {
                id: DiskId {
                    source: PRESENTER | 7,
                    number: 0,
                },
                state: DiskState::Reading,
                location: None,
                sub_location: None,
                partitions: 0,
            },
            DiskRecord {
                state: DiskState::Removed,
                partitions: 0,
                ..disk()
            },
        ]
        {
            assert_eq!(DiskRecord::from_words(&record.to_words()), Some(record));
        }
        assert_eq!(disk().to_words(), [2, 3, 1, 0x1_0102_03ff, 4, 1, 2, 0]);
        let words = partition().to_words();
        assert_eq!(words[0], 0x0807_0605_0403_0201);
        assert_eq!(words[4..], [2048, 1 << 20, 7 << 48, 2]);
        assert_eq!(PartitionRecord::from_words(&words), Some(partition()));
    }

    // Defect caught: a record a blockd under an attacker's table states, outside
    // what any disk has, taken by vfsd as a disk or a partition.
    #[test]
    fn words_no_record_encodes_are_refused()
    {
        let good = disk().to_words();
        for (at, word) in [
            (0, 0),
            (0, 4),
            // A count of a disk not held.
            (0, 1),
            (0, 3),
            (2, MAX_DISKS_PER_SERVER),
            // A location word without its bit, and one with a bit no field holds.
            (3, 1),
            (3, 1 << 33),
            (4, MAX_PARTITIONS as u64 + 1),
            (5, 9),
        ]
        {
            let mut words = good;
            words[at] = word;
            assert_eq!(
                DiskRecord::from_words(&words),
                None,
                "word {at} = {word:#x}"
            );
        }
        let good = partition().to_words();
        let refused = |changes: &[(usize, u64)]| {
            let mut words = good;
            for &(at, word) in changes
            {
                words[at] = word;
            }
            PartitionRecord::from_words(&words).is_none()
        };
        assert!(refused(&[(0, 0), (1, 0)]));
        assert!(refused(&[(5, 0)]));
        assert!(refused(&[(4, u64::MAX), (5, 2)]));
        assert!(refused(&[(7, 0)]));
        assert!(refused(&[(7, 1 << 32)]));
        // The last block there is.
        assert!(!refused(&[(4, u64::MAX), (5, 1)]));
    }

    // Defect caught: a label served on a cap that is not vfsd's, or admitted with
    // words or capabilities its handler does not read.
    #[test]
    fn each_label_is_admitted_on_vfsds_badge_and_its_counts()
    {
        let other = Badge::new(Kind::CLIENT, Rights::NONE, 1).unwrap().raw();
        for (label, op, words, caps) in [
            (SETTLE, Op::Settle, 1, 0),
            (GET_DISK, Op::GetDisk, 1, 0),
            (GET_PARTITIONS, Op::GetPartitions, 2, 0),
            (GRANT_PARTITION, Op::GrantPartition, 5, 0),
            (PRESENT_DISKS, Op::PresentDisks, 1, 1),
        ]
        {
            let decide = |badge, words, caps| {
                TABLE
                    .admit(label, badge, words, caps)
                    .map(|admitted| admitted.op)
            };
            assert_eq!(decide(client_badge(), words, caps), Ok(op));
            assert_eq!(decide(other, words, caps), Err(Refusal::MissingRight));
            assert_eq!(decide(0, words, caps), Err(Refusal::MissingRight));
            assert_eq!(
                decide(client_badge(), words - 1, caps),
                Err(Refusal::WordCount)
            );
            assert_eq!(
                decide(client_badge(), words, caps + 1),
                Err(Refusal::CapCount)
            );
        }
    }

    // Defect caught: two disks logged under one name.
    #[test]
    fn a_disk_is_named_by_its_source_and_number()
    {
        for (source, number, name) in [
            (0, 0, "0"),
            (3, 2, "3.2"),
            (PRESENTER | 3, 0, "presenter 3"),
            (PRESENTER | 3, 1, "presenter 3.1"),
        ]
        {
            assert_eq!(DiskId { source, number }.to_string(), name);
        }
    }
}
