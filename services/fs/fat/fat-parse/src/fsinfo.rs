// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/fat/fat-parse/src/fsinfo.rs

//! The `FSInfo` sector of a FAT32 volume (Microsoft FAT specification § 5):
//! the two advisory hints it holds, read and written in place.
//!
//! A disk's writer chooses the sector's bytes, so a hint is believed only as
//! far as it can be true of the volume: [`parse_fsinfo`] reads a free count
//! above the volume's cluster count, or a next-free cluster outside its data
//! region, as unknown. Both stay hints after that, which the FAT itself
//! corrects.

use crate::{MIN_SECTOR_SIZE, is_data_cluster};

/// The signature at byte 0, `FSI_LeadSig`.
pub const LEAD_SIGNATURE: u32 = 0x4161_5252;

/// The signature at byte 484, `FSI_StrucSig`.
pub const STRUCT_SIGNATURE: u32 = 0x6141_7272;

/// The signature at byte 508, `FSI_TrailSig`.
pub const TRAIL_SIGNATURE: u32 = 0xAA55_0000;

/// The value of a hint the sector does not know.
const UNKNOWN: u32 = u32::MAX;

/// The hints of an `FSInfo` sector.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FsInfo
{
    /// The free clusters the volume's last writer counted.
    pub free_clusters: Option<u32>,
    /// The cluster to start a search for a free one at.
    pub next_free: Option<u32>,
}

/// Why a sector is not an `FSInfo` sector.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsInfoError
{
    /// It is shorter than [`MIN_SECTOR_SIZE`].
    Short,
    /// One of its three signatures is another value than the specification's.
    BadSignature
    {
        lead: u32,
        structure: u32,
        trail: u32,
    },
}

/// The hints of the `FSInfo` sector `sector` of a volume of
/// `total_clusters` clusters. A hint is `None` when the sector marks it
/// unknown (`0xFFFF_FFFF`) and when it cannot be true of the volume: a free
/// count above `total_clusters`, a next-free cluster outside the data region.
///
/// # Errors
/// [`FsInfoError::Short`] for fewer than [`MIN_SECTOR_SIZE`] bytes;
/// [`FsInfoError::BadSignature`] when a signature does not match.
pub fn parse_fsinfo(sector: &[u8], total_clusters: u32) -> Result<FsInfo, FsInfoError>
{
    let sector = sector
        .first_chunk::<MIN_SECTOR_SIZE>()
        .ok_or(FsInfoError::Short)?;
    check_signatures(sector)?;
    let free = u32::from_le_bytes([sector[488], sector[489], sector[490], sector[491]]);
    let next = u32::from_le_bytes([sector[492], sector[493], sector[494], sector[495]]);
    Ok(FsInfo {
        // The unknown marker is above every cluster count but its own value,
        // which no FAT32 volume reaches.
        free_clusters: (free <= total_clusters && free != UNKNOWN).then_some(free),
        next_free: is_data_cluster(next, total_clusters).then_some(next),
    })
}

/// Write the hints `info` into the `FSInfo` sector `sector`, `None` as the
/// unknown marker, and change no other byte of it.
///
/// # Errors
/// As [`parse_fsinfo`], with nothing written: hints never go into a sector
/// that is not an `FSInfo` sector.
pub fn write_fsinfo(sector: &mut [u8], info: &FsInfo) -> Result<(), FsInfoError>
{
    let sector = sector
        .first_chunk_mut::<MIN_SECTOR_SIZE>()
        .ok_or(FsInfoError::Short)?;
    check_signatures(sector)?;
    sector[488..492].copy_from_slice(&info.free_clusters.unwrap_or(UNKNOWN).to_le_bytes());
    sector[492..496].copy_from_slice(&info.next_free.unwrap_or(UNKNOWN).to_le_bytes());
    Ok(())
}

/// Whether the three signatures of `sector` are the specification's.
fn check_signatures(sector: &[u8; MIN_SECTOR_SIZE]) -> Result<(), FsInfoError>
{
    let lead = u32::from_le_bytes([sector[0], sector[1], sector[2], sector[3]]);
    let structure = u32::from_le_bytes([sector[484], sector[485], sector[486], sector[487]]);
    let trail = u32::from_le_bytes([sector[508], sector[509], sector[510], sector[511]]);
    if lead == LEAD_SIGNATURE && structure == STRUCT_SIGNATURE && trail == TRAIL_SIGNATURE
    {
        Ok(())
    }
    else
    {
        Err(FsInfoError::BadSignature {
            lead,
            structure,
            trail,
        })
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// An `FSInfo` sector holding `free` and `next`, every other byte 0.
    fn sector(free: u32, next: u32) -> [u8; 512]
    {
        let mut bytes = [0u8; 512];
        bytes[0..4].copy_from_slice(&LEAD_SIGNATURE.to_le_bytes());
        bytes[484..488].copy_from_slice(&STRUCT_SIGNATURE.to_le_bytes());
        bytes[488..492].copy_from_slice(&free.to_le_bytes());
        bytes[492..496].copy_from_slice(&next.to_le_bytes());
        bytes[508..512].copy_from_slice(&TRAIL_SIGNATURE.to_le_bytes());
        bytes
    }

    #[test]
    fn hints_a_volume_can_hold_are_read()
    {
        assert_eq!(
            parse_fsinfo(&sector(70_000, 70_001), 70_000),
            Ok(FsInfo {
                free_clusters: Some(70_000),
                next_free: Some(70_001),
            })
        );
    }

    // Defect caught: a free count above the volume's clusters, which a
    // disk's writer chose, kept and written back as a fact.
    #[test]
    fn hints_a_volume_cannot_hold_are_unknown()
    {
        for (free, next) in [(70_001, 70_002), (u32::MAX, u32::MAX), (u32::MAX - 1, 1)]
        {
            assert_eq!(
                parse_fsinfo(&sector(free, next), 70_000),
                Ok(FsInfo::default()),
                "free={free} next={next}"
            );
        }
    }

    #[test]
    fn a_sector_without_its_signatures_is_neither_read_nor_written()
    {
        for at in [0, 484, 508]
        {
            let mut bytes = sector(5, 6);
            bytes[at] ^= 1;
            let before = bytes;
            let error = parse_fsinfo(&bytes, 70_000).unwrap_err();
            assert!(
                matches!(error, FsInfoError::BadSignature { .. }),
                "byte {at}"
            );
            assert_eq!(write_fsinfo(&mut bytes, &FsInfo::default()), Err(error));
            assert_eq!(bytes, before);
        }
        assert_eq!(parse_fsinfo(&[0; 511], 70_000), Err(FsInfoError::Short));
    }

    #[test]
    fn written_hints_read_back_and_change_no_other_byte()
    {
        let mut bytes = sector(1, 2);
        bytes[100] = 0xA5;
        let info = FsInfo {
            free_clusters: Some(9),
            next_free: None,
        };
        write_fsinfo(&mut bytes, &info).unwrap();
        assert_eq!(parse_fsinfo(&bytes, 70_000), Ok(info));
        let mut expected = sector(9, u32::MAX);
        expected[100] = 0xA5;
        assert_eq!(bytes, expected);
    }
}
