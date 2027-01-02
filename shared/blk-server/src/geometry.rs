// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/blk-server/src/geometry.rs

//! The block size and length a server presents ([`Geometry`]).

/// Largest logical block size a block server presents: one page, the unit every
/// client reads into (a cache page, a partition table's read buffer).
pub const MAX_BLOCK_SIZE: u32 = 4096;

/// The geometry a server presents: its logical block size, and its capacity in
/// those blocks. Every LBA and count on the wire is in logical blocks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry
{
    /// Logical block size in bytes: a power of two from 512 to
    /// [`MAX_BLOCK_SIZE`].
    pub block_size: u32,
    /// Capacity in logical blocks.
    pub capacity: u64,
}

impl Geometry
{
    /// A geometry of `capacity` blocks of `block_size` bytes. `None` for a block
    /// size the contract does not serve: not a power of two, below 512, or above
    /// [`MAX_BLOCK_SIZE`]. A device reports its size, so it is checked rather
    /// than trusted.
    #[must_use]
    pub fn new(block_size: u32, capacity: u64) -> Option<Self>
    {
        (block_size.is_power_of_two() && (512..=MAX_BLOCK_SIZE).contains(&block_size)).then_some(
            Self {
                block_size,
                capacity,
            },
        )
    }

    /// Byte length of a transfer of `block_count` blocks, as the `u32` the
    /// contract bounds it by.
    ///
    /// Returns `None` when `block_count` is 0, when the byte count
    /// overflows `u64`, or when it exceeds `u32::MAX`; the server answers
    /// each with `blk_errors::INVALID_MEMORY_CAP`, as the wire contract
    /// states.
    #[must_use]
    pub fn transfer_len(self, block_count: u64) -> Option<u32>
    {
        if block_count == 0
        {
            return None;
        }
        block_count
            .checked_mul(u64::from(self.block_size))
            .and_then(|n| u32::try_from(n).ok())
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn geometry(block_size: u32) -> Geometry
    {
        Geometry::new(block_size, 1 << 20).expect("supported block size")
    }

    #[test]
    fn transfer_len_rejects_zero_overflowing_and_oversized_counts()
    {
        let g = geometry(512);
        assert_eq!(g.transfer_len(0), None);
        // 2^55 * 512 overflows u64: a bare multiply aborts the server in a
        // dev build and wraps to 0 in release.
        assert_eq!(g.transfer_len(1 << 55), None);
        assert_eq!(g.transfer_len(u64::MAX), None);
        // One block past the u32 descriptor-length bound.
        assert_eq!(g.transfer_len(u64::from(u32::MAX) / 512 + 1), None);
    }

    #[test]
    fn transfer_len_counts_logical_blocks_up_to_the_descriptor_bound()
    {
        assert_eq!(geometry(512).transfer_len(1), Some(512));
        let g = geometry(4096);
        assert_eq!(g.transfer_len(1), Some(4096));
        let max = u64::from(u32::MAX) / 4096;
        assert_eq!(g.transfer_len(max).map(u64::from), Some(max * 4096));
        assert_eq!(g.transfer_len(max + 1), None);
    }

    #[test]
    fn a_block_size_the_contract_does_not_serve_has_no_geometry()
    {
        for bad in [0, 256, 1536, 8192]
        {
            assert_eq!(Geometry::new(bad, 1000), None, "block size {bad}");
        }
    }
}
