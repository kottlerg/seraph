// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/blk-server/src/transfer.rs

//! Whether a request that reaches a server's storage is carried out, and on which
//! blocks ([`Grants::admit_transfer`], [`Grants::admit_flush`]).

use ipc::{blk_errors, blk_labels};

use crate::{Geometry, Grants, Mapping, PartitionAccess, Region, Scope};

/// Whether a disk serves requests now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing
{
    /// It does.
    Serving,
    /// A system sleep holds it: a request is carried out after the sleep's end.
    Held,
    /// It is lost for good, its server having failed stop.
    Lost,
}

/// A disk a server presents, as a request on it finds it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Disk
{
    /// Its block size and capacity.
    pub geometry: Geometry,
    /// Whether its storage can say when a write is durable, so that a flush means
    /// something.
    pub flushes: bool,
    /// Whether it serves requests now.
    pub standing: Standing,
}

/// The direction of a transfer on a region, with a write's flags word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Transfer
{
    /// `BLK_READ_REGION`.
    Read,
    /// `BLK_WRITE_REGION`, with its `data[3]`.
    Write
    {
        flags: u64
    },
}

/// What an admitted transfer moves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Run
{
    /// The number of the disk, its place among those given to
    /// [`Grants::admit_transfer`].
    pub disk: u64,
    /// Its first logical block on the disk. The run lies within the disk.
    pub lba: u64,
    /// Where its bytes lie, at the address the region is mapped at.
    pub mapped_at: u64,
    /// Its length in bytes.
    pub len: u32,
    /// Whether its bytes must be durable before the reply: a write with
    /// `blk_labels::WRITE_FUA`, on a disk that flushes.
    pub durable: bool,
}

/// What `REGISTER_PARTITION` asks for, checked: a run of at least one block on a
/// disk of the server, and what its holder may do with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartitionRequest
{
    /// The number of the disk.
    pub disk: u64,
    /// The first logical block.
    pub base_lba: u64,
    /// The length in logical blocks.
    pub length_lba: u64,
    /// What the partition cap may do.
    pub access: PartitionAccess,
}

impl PartitionRequest
{
    /// The registration the data words `[base, length, access]` ask for on the
    /// whole-disk cap of badge `badge`. `None`, which a server answers
    /// `blk_errors::REGISTER_REJECTED`, when the badge names no disk of `disks`, the
    /// range is empty or leaves the disk, or the access is none the label defines.
    #[must_use]
    pub fn read(badge: u64, words: [u64; 3], disks: &[Disk]) -> Option<Self>
    {
        let [base_lba, length_lba, access] = words;
        let disk = blk_labels::disk_number(badge)?;
        let capacity = disk_of(disks, disk)?.geometry.capacity;
        let access = PartitionAccess::from_wire(access)?;
        (length_lba != 0 && base_lba.checked_add(length_lba)? <= capacity).then_some(Self {
            disk,
            base_lba,
            length_lba,
            access,
        })
    }
}

/// The disk numbered `number` of `disks`.
fn disk_of(disks: &[Disk], number: u64) -> Option<&Disk>
{
    disks.get(usize::try_from(number).ok()?)
}

/// What `BLK_GET_DISK` is answered on the cap of badge `badge` for the disk
/// `number` of a server of `disks` disks: the badge of the whole-disk cap to mint,
/// `None` for disk 0, whose cap the client sent the request on.
///
/// # Errors
/// `blk_errors::OUT_OF_BOUNDS` past the last disk, and for the cap of a later disk,
/// whose holder was given that disk alone.
pub fn disk_cap(badge: u64, number: u64, disks: &[Disk]) -> Result<Option<u64>, u64>
{
    if blk_labels::disk_number(badge) != Some(0) || disk_of(disks, number).is_none()
    {
        return Err(blk_errors::OUT_OF_BOUNDS);
    }
    if number == 0
    {
        return Ok(None);
    }
    blk_labels::disk_badge(number)
        .map(Some)
        .ok_or(blk_errors::OUT_OF_BOUNDS)
}

/// The blocks a badge reaches.
struct Reach
{
    disk: u64,
    base_lba: u64,
    length_lba: u64,
    writes: bool,
}

impl<K: Copy, E> Grants<K, E>
{
    /// What `badge` reaches on `disks`, each in its place by its number; `None` for
    /// a badge that reaches nothing ([`Grants::scope`]).
    fn reach<'d>(&self, badge: u64, disks: &'d [Disk]) -> Option<(Reach, &'d Disk)>
    {
        let number = match self.scope(badge)?
        {
            Scope::WholeDisk(number) => number,
            Scope::Partition(bound) => bound.disk,
        };
        let disk = disk_of(disks, number)?;
        let reach = match self.scope(badge)?
        {
            Scope::WholeDisk(_) => Reach {
                disk: number,
                base_lba: 0,
                length_lba: disk.geometry.capacity,
                writes: true,
            },
            Scope::Partition(bound) => Reach {
                disk: number,
                base_lba: bound.base_lba,
                length_lba: bound.length_lba,
                writes: bound.access == PartitionAccess::ReadWrite,
            },
        };
        Some((reach, disk))
    }

    /// The answer to `BLK_GET_GEOMETRY` on the cap of badge `badge`: the disk's
    /// block size, and the length of what the badge reaches as the capacity. `None`
    /// for a badge that reaches nothing.
    #[must_use]
    pub fn geometry_of(&self, badge: u64, disks: &[Disk]) -> Option<Geometry>
    {
        let (reach, disk) = self.reach(badge, disks)?;
        Some(Geometry {
            capacity: reach.length_lba,
            ..disk.geometry
        })
    }

    /// The run a transfer on `region` moves, its data words `[lba, count,
    /// offset]`, the region one [`Grants::region`] gave.
    ///
    /// # Errors
    /// The code the request is answered with, and nothing is moved. What the client
    /// asked wrongly comes before how the storage stands, so a write a read-only
    /// grant refuses is refused whatever the disk does, and a request answered
    /// `REGION_PENDING` is one that serves later.
    pub fn admit_transfer(
        &self,
        region: &Region,
        transfer: Transfer,
        words: [u64; 3],
        disks: &[Disk],
    ) -> Result<Run, u64>
    {
        let [lba, count, offset] = words;
        let (reach, disk) = self
            .reach(region.partition, disks)
            .ok_or(blk_errors::OUT_OF_BOUNDS)?;
        let durable = match transfer
        {
            Transfer::Read => false,
            Transfer::Write { .. } if !reach.writes => return Err(blk_errors::READ_ONLY),
            Transfer::Write { flags } if flags & !blk_labels::WRITE_FUA != 0 =>
            {
                return Err(blk_errors::UNKNOWN_FLAG);
            }
            Transfer::Write { flags } => flags & blk_labels::WRITE_FUA != 0,
        };
        if durable && !disk.flushes
        {
            return Err(blk_errors::NO_FLUSH);
        }
        if !matches!(region.mapping, Mapping::At(_))
        {
            return Err(region.mapping.state());
        }
        if disk.standing == Standing::Lost
        {
            return Err(blk_errors::DEVICE_FAULT);
        }
        if transfer == Transfer::Read && !region.access.device_writes()
        {
            return Err(blk_errors::INVALID_MEMORY_CAP);
        }
        let (mapped_at, len) = region
            .span(disk.geometry, offset, count)
            .ok_or(blk_errors::INVALID_MEMORY_CAP)?;
        let end = lba.checked_add(count).ok_or(blk_errors::OUT_OF_BOUNDS)?;
        if end > reach.length_lba
        {
            return Err(blk_errors::OUT_OF_BOUNDS);
        }
        // The range lies within the disk, as [`PartitionRequest::read`] checked at
        // its registration, and the run within the range.
        let lba = reach
            .base_lba
            .checked_add(lba)
            .ok_or(blk_errors::OUT_OF_BOUNDS)?;
        if disk.standing == Standing::Held
        {
            return Err(blk_errors::REGION_PENDING);
        }
        Ok(Run {
            disk: reach.disk,
            lba,
            mapped_at,
            len,
            durable,
        })
    }

    /// The number of the disk a `BLK_FLUSH` on the cap of badge `badge` covers.
    ///
    /// # Errors
    /// The code the request is answered with, and nothing is flushed.
    pub fn admit_flush(&self, badge: u64, disks: &[Disk]) -> Result<u64, u64>
    {
        let (reach, disk) = self.reach(badge, disks).ok_or(blk_errors::OUT_OF_BOUNDS)?;
        if !reach.writes
        {
            return Err(blk_errors::READ_ONLY);
        }
        if !disk.flushes
        {
            return Err(blk_errors::NO_FLUSH);
        }
        match disk.standing
        {
            Standing::Serving => Ok(reach.disk),
            Standing::Held => Err(blk_errors::REGION_PENDING),
            Standing::Lost => Err(blk_errors::DEVICE_FAULT),
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::{MapRefusal, RegionAccess};

    /// A disk of 1000 blocks of 512 bytes that serves and flushes.
    const DISK: Disk = Disk {
        geometry: Geometry {
            block_size: 512,
            capacity: 1000,
        },
        flushes: true,
        standing: Standing::Serving,
    };

    const WRITE: Transfer = Transfer::Write { flags: 0 };
    const DURABLE: Transfer = Transfer::Write {
        flags: blk_labels::WRITE_FUA,
    };

    /// A grant of blocks 100 to 199 of disk `disk` with `access`, and a region of
    /// 8 blocks on it, mapped at 0x10000.
    fn granted(disk: u64, access: u64) -> (Grants<(), ()>, u64, Region)
    {
        let mut grants = Grants::new();
        let request = PartitionRequest::read(
            blk_labels::disk_badge(disk).unwrap(),
            [100, 100, access],
            &[DISK; 3],
        )
        .unwrap();
        let identity = grants.register_partition(request, ()).unwrap();
        let badge = blk_labels::partition_badge(identity).unwrap();
        let region = Region {
            partition: badge,
            len: 8 * 512,
            mapping: Mapping::At(0x1_0000),
            access: RegionAccess::DeviceReadsWrites,
        };
        (grants, badge, region)
    }

    // Defect caught: a write label a read-only grant lets through, in any form, so a
    // check that must not write can; or its reads refused.
    #[test]
    fn a_read_only_grant_refuses_every_write_label_and_serves_reads()
    {
        let (grants, badge, region) = granted(0, blk_labels::PARTITION_READ_ONLY);
        for standing in [Standing::Serving, Standing::Held, Standing::Lost]
        {
            let disk = [Disk { standing, ..DISK }];
            for write in [WRITE, DURABLE, Transfer::Write { flags: 1 << 9 }]
            {
                assert_eq!(
                    grants.admit_transfer(&region, write, [0, 1, 0], &disk),
                    Err(blk_errors::READ_ONLY)
                );
            }
            assert_eq!(grants.admit_flush(badge, &disk), Err(blk_errors::READ_ONLY));
        }
        assert_eq!(
            grants.admit_transfer(&region, Transfer::Read, [0, 1, 0], &[DISK]),
            Ok(Run {
                disk: 0,
                lba: 100,
                mapped_at: 0x1_0000,
                len: 512,
                durable: false
            })
        );
    }

    // Defect caught: a run placed off its partition's base or its region's offset,
    // or one that leaves the partition, by its start, its end or an overflow, let
    // through to a neighbour's blocks.
    #[test]
    fn a_run_lies_within_its_partition()
    {
        let (grants, _, region) = granted(0, blk_labels::PARTITION_READ_WRITE);
        let admit = |words| grants.admit_transfer(&region, WRITE, words, &[DISK]);
        assert_eq!(
            admit([98, 2, 1024]),
            Ok(Run {
                disk: 0,
                lba: 198,
                mapped_at: 0x1_0400,
                len: 1024,
                durable: false
            })
        );
        for words in [
            [99, 2, 0],
            [100, 1, 0],
            [u64::MAX, 1, 0],
            [u64::MAX - 1, 8, 0],
        ]
        {
            assert_eq!(admit(words), Err(blk_errors::OUT_OF_BOUNDS), "{words:?}");
        }
        for words in [
            [0, 0, 0],
            [0, 9, 0],
            [0, 1, 100],
            [0, 8, 512],
            [0, u64::MAX, 0],
        ]
        {
            assert_eq!(
                admit(words),
                Err(blk_errors::INVALID_MEMORY_CAP),
                "{words:?}"
            );
        }
        let whole = Region {
            partition: blk_labels::disk_badge(0).unwrap(),
            ..region
        };
        let admit = |words| grants.admit_transfer(&whole, WRITE, words, &[DISK]);
        assert_eq!(admit([999, 1, 0]).map(|run| run.lba), Ok(999));
        assert_eq!(admit([999, 2, 0]), Err(blk_errors::OUT_OF_BOUNDS));
    }

    // Defect caught: a flag ignored, so a client that asks for a guarantee it knows
    // and the server does not is told that the write has it; or a durable write
    // that a server which cannot make one answers with success.
    #[test]
    fn a_write_is_durable_only_where_it_asks_and_the_disk_can()
    {
        let (grants, badge, region) = granted(0, blk_labels::PARTITION_READ_WRITE);
        let dull = [Disk {
            flushes: false,
            ..DISK
        }];
        let admit = |write, disk: &[Disk]| {
            grants
                .admit_transfer(&region, write, [0, 1, 0], disk)
                .map(|run| run.durable)
        };
        assert_eq!(admit(WRITE, &[DISK]), Ok(false));
        assert_eq!(admit(DURABLE, &[DISK]), Ok(true));
        assert_eq!(admit(WRITE, &dull), Ok(false));
        assert_eq!(admit(DURABLE, &dull), Err(blk_errors::NO_FLUSH));
        for flags in [2, 3, 1 << 63]
        {
            assert_eq!(
                admit(Transfer::Write { flags }, &[DISK]),
                Err(blk_errors::UNKNOWN_FLAG)
            );
        }
        assert_eq!(grants.admit_flush(badge, &[DISK]), Ok(0));
        assert_eq!(grants.admit_flush(badge, &dull), Err(blk_errors::NO_FLUSH));
    }

    // Defect caught: a transfer let through on a region that is not mapped, on a
    // device that lost a request or while a sleep holds it, or read into a region the
    // device only reads; or a sleep answered as a failure.
    #[test]
    fn a_request_waits_for_its_region_and_its_disk()
    {
        let (grants, badge, region) = granted(0, blk_labels::PARTITION_READ_WRITE);
        let at = |region: Region, transfer, standing| {
            grants
                .admit_transfer(&region, transfer, [0, 1, 0], &[Disk { standing, ..DISK }])
                .map(|_| ())
        };
        let mapped = |mapping| Region { mapping, ..region };
        let pending = Err(blk_errors::REGION_PENDING);
        assert_eq!(at(mapped(Mapping::Pending), WRITE, Standing::Lost), pending);
        assert_eq!(
            at(
                mapped(Mapping::Refused(MapRefusal::Limit)),
                WRITE,
                Standing::Serving
            ),
            Err(blk_errors::REGION_LIMIT)
        );
        assert_eq!(at(region, WRITE, Standing::Held), pending);
        assert_eq!(
            at(region, WRITE, Standing::Lost),
            Err(blk_errors::DEVICE_FAULT)
        );
        let source = Region {
            access: RegionAccess::DeviceReads,
            ..region
        };
        assert_eq!(at(source, WRITE, Standing::Serving), Ok(()));
        assert_eq!(
            at(source, Transfer::Read, Standing::Serving),
            Err(blk_errors::INVALID_MEMORY_CAP)
        );
        let flush = |standing| grants.admit_flush(badge, &[Disk { standing, ..DISK }]);
        assert_eq!(flush(Standing::Held), Err(blk_errors::REGION_PENDING));
        assert_eq!(flush(Standing::Lost), Err(blk_errors::DEVICE_FAULT));
    }

    // Defect caught: a retired grant's region or cap still reaching the disk.
    #[test]
    fn nothing_of_a_retired_grant_reaches_the_disk()
    {
        let (mut grants, badge, region) = granted(0, blk_labels::PARTITION_READ_WRITE);
        let identity = ipc::badge::Badge::from_raw(badge).identity();
        assert_eq!(grants.retire(identity, |_, _, ()| ()), Some(()));
        let refused = blk_errors::OUT_OF_BOUNDS;
        assert_eq!(
            grants.admit_transfer(&region, WRITE, [0, 1, 0], &[DISK]),
            Err(refused)
        );
        assert_eq!(grants.admit_flush(badge, &[DISK]), Err(refused));
        assert_eq!(grants.geometry_of(badge, &[DISK]), None);
    }

    // Defect caught: a request on one disk of a driver that serves several carried
    // out on another, or judged by another's size or standing; or the holder of a
    // later disk given one it was not.
    #[test]
    fn each_disk_of_a_driver_is_reached_through_its_own_caps()
    {
        let small = Disk {
            geometry: Geometry {
                block_size: 4096,
                capacity: 200,
            },
            flushes: false,
            standing: Standing::Lost,
        };
        let disks = [small, DISK];
        let (grants, badge, region) = granted(1, blk_labels::PARTITION_READ_WRITE);
        assert_eq!(
            grants
                .admit_transfer(&region, DURABLE, [0, 8, 0], &disks)
                .map(|run| (run.disk, run.len)),
            Ok((1, 4096))
        );
        assert_eq!(grants.admit_flush(badge, &disks), Ok(1));
        assert_eq!(
            grants.admit_flush(badge, &disks[..1]),
            Err(blk_errors::OUT_OF_BOUNDS)
        );
        let [first, second] = [0, 1].map(|n| blk_labels::disk_badge(n).unwrap());
        assert_eq!(grants.geometry_of(first, &disks), Some(small.geometry));
        assert_eq!(grants.geometry_of(second, &disks), Some(DISK.geometry));
        assert_eq!(
            grants.geometry_of(badge, &disks),
            Some(Geometry {
                block_size: 512,
                capacity: 100
            })
        );
        let register = |badge, base, length| {
            PartitionRequest::read(badge, [base, length, 3], &disks).map(|range| range.disk)
        };
        assert_eq!(register(first, 0, 201), None);
        assert_eq!(register(first, 0, 200), Some(0));
        assert_eq!(register(second, 0, 201), Some(1));
        let refused = Err(blk_errors::OUT_OF_BOUNDS);
        assert_eq!(disk_cap(first, 0, &disks), Ok(None));
        assert_eq!(disk_cap(first, 1, &disks), Ok(Some(second)));
        assert_eq!(disk_cap(first, 2, &disks), refused);
        assert_eq!(disk_cap(second, 0, &disks), refused);
        assert_eq!(disk_cap(badge, 0, &disks), refused);
    }

    // Defect caught: a grant made of blocks that are not on the disk, of none, on a
    // cap that is no disk's, or of an access read as another.
    #[test]
    fn a_registration_names_blocks_of_the_disk_and_a_known_access()
    {
        let whole = blk_labels::disk_badge(0).unwrap();
        let read = |badge, words| PartitionRequest::read(badge, words, &[DISK]);
        assert_eq!(
            read(whole, [999, 1, 1]),
            Some(PartitionRequest {
                disk: 0,
                base_lba: 999,
                length_lba: 1,
                access: PartitionAccess::ReadOnly
            })
        );
        for words in [
            [999, 2, 3],
            [0, 0, 3],
            [u64::MAX, 1, 3],
            [0, u64::MAX, 3],
            [0, 1, 0],
            [0, 1, 2],
            [0, 1, 7],
        ]
        {
            assert_eq!(read(whole, words), None, "{words:?}");
        }
        assert_eq!(read(blk_labels::disk_badge(1).unwrap(), [0, 1, 3]), None);
        assert_eq!(
            read(blk_labels::partition_badge(2).unwrap(), [0, 1, 3]),
            None
        );
    }
}
