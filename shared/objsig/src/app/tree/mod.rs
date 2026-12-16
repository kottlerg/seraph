// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/objsig/src/app/tree/mod.rs

//! The hash tree of a file over one block (docs/signing.md § Seals and
//! Sets): a reader that holds a file's line checks each 4 KiB block it reads
//! against the tree, without reading the whole file first.
//!
//! The file is cut into blocks of [`BLOCK_LEN`] bytes, the last one 1 to
//! [`BLOCK_LEN`] bytes, never padded. Every hash is SHA-512, and every hash
//! is salted with the file's own SHA-512, the line's digest:
//!
//! - a leaf, one per block: SHA-512(`seraph/tree/blk` NUL-padded to 16
//!   bytes || salt || the block's bytes);
//! - a node, over 1 to [`FANOUT`] hashes of the level below, in order:
//!   SHA-512(`seraph/tree/node` (16 bytes) || salt || the hashes); each level
//!   is cut into nodes of [`FANOUT`] hashes from its start, the last node
//!   taking what is left;
//! - the top: the one hash of the first level that holds one, the leaf
//!   itself for a file of one block;
//! - the descriptor, [`DESCRIPTOR_LEN`] bytes: `seraph/tree/v1` NUL-padded
//!   to 16 bytes || the block size (u32, 4096) || the file's length (u64) ||
//!   salt || top.
//!
//! The line holds SHA-512(descriptor), the tree root. The descriptor holds
//! the length, and the length gives the one shape of the tree ([`Geometry`]),
//! so a file of another length (a truncated or extended copy) never verifies
//! against the root; and a leaf, a node and a descriptor are never read as one
//! another, each under its own tag.
//!
//! The nodes below the top are kept beside the file in its tree file
//! ([`stored`]), so a reader checks a block by its path alone.

use crypto::Sha512;

use super::{Digest, TAG_LEN};
use crate::wire;

pub mod stored;

/// The block size, in bytes.
pub const BLOCK_LEN: usize = 4096;

/// The most hashes a node covers: a node's hashes fill one block.
pub const FANOUT: usize = 64;

/// The most levels of nodes a tree has: a file of `u64::MAX` bytes has 2^52
/// blocks, and 64^9 = 2^54 covers them.
pub const MAX_NODE_LEVELS: usize = 9;

/// The length of a descriptor, in bytes.
pub const DESCRIPTOR_LEN: usize = TAG_LEN + 4 + 8 + 64 + 64;

/// The domain tag of a descriptor.
pub const TREE_TAG: [u8; TAG_LEN] = *b"seraph/tree/v1\0\0";

/// The domain tag of a leaf.
pub const LEAF_TAG: [u8; TAG_LEN] = *b"seraph/tree/blk\0";

/// The domain tag of a node.
pub const NODE_TAG: [u8; TAG_LEN] = *b"seraph/tree/node";

/// log2 of [`BLOCK_LEN`].
const BLOCK_SHIFT: u32 = 12;

/// log2 of [`FANOUT`].
const FANOUT_SHIFT: u32 = 6;

const _: () = assert!(1 << BLOCK_SHIFT == BLOCK_LEN && 1 << FANOUT_SHIFT == FANOUT);

/// Why a tree is not built.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreeError
{
    /// The file is empty: a tree covers at least one block.
    Length,
    /// The buffer of a tree file is not as long as the file's tree file.
    Buffer,
}

/// The shape of the tree of a file of one length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry
{
    length: u64,
    blocks: u64,
    levels: u32,
}

impl Geometry
{
    /// The shape of the tree of a file of `length` bytes; `None` for an
    /// empty file.
    #[must_use]
    pub const fn new(length: u64) -> Option<Self>
    {
        let Some(last) = length.checked_sub(1)
        else
        {
            return None;
        };
        let blocks = (last >> BLOCK_SHIFT).saturating_add(1);
        // Bounded by MAX_NODE_LEVELS as well, which a u64 length never
        // reaches past, so a model checker sees the loop end.
        let mut levels = 0u32;
        while (levels as usize) < MAX_NODE_LEVELS && count_at(blocks, levels) > 1
        {
            levels = levels.saturating_add(1);
        }
        Some(Self {
            length,
            blocks,
            levels,
        })
    }

    /// The file's length in bytes.
    #[must_use]
    pub const fn length(&self) -> u64
    {
        self.length
    }

    /// The number of blocks, the leaves.
    #[must_use]
    pub const fn blocks(&self) -> u64
    {
        self.blocks
    }

    /// The number of levels of nodes, at most [`MAX_NODE_LEVELS`]: 0 for a
    /// file of one block, whose leaf is the top.
    #[must_use]
    pub const fn levels(&self) -> u32
    {
        self.levels
    }

    /// The number of hashes at `level`: the blocks at level 0, then the
    /// nodes of each level up, 1 at [`Self::levels`] and above.
    #[must_use]
    pub const fn count(&self, level: u32) -> u64
    {
        count_at(self.blocks, level)
    }

    /// The length of the block at `index`; `None` past the last block.
    #[must_use]
    pub const fn block_len(&self, index: u64) -> Option<usize>
    {
        let Some(last) = self.blocks.checked_sub(1)
        else
        {
            return None;
        };
        if index < last
        {
            Some(BLOCK_LEN)
        }
        else if index == last
        {
            // 1 to BLOCK_LEN: the length less the blocks before the last.
            let tail = self.length.wrapping_sub(last << BLOCK_SHIFT);
            #[expect(
                clippy::cast_possible_truncation,
                reason = "tail is 1 to BLOCK_LEN, which a usize holds"
            )]
            Some(tail as usize)
        }
        else
        {
            None
        }
    }
}

/// The number of hashes at `level` of a tree of `blocks` leaves, `blocks`
/// at least 1: `blocks` divided by [`FANOUT`]^`level`, rounded up.
const fn count_at(blocks: u64, level: u32) -> u64
{
    let shift = level.saturating_mul(FANOUT_SHIFT);
    let below = match blocks.saturating_sub(1).checked_shr(shift)
    {
        Some(below) => below,
        None => 0,
    };
    below.saturating_add(1)
}

/// The leaf of `block`, salted with `salt`.
#[must_use]
pub fn leaf(salt: &Digest, block: &[u8]) -> Digest
{
    let mut hasher = salted(&LEAF_TAG, salt);
    hasher.update(block);
    hasher.finalize()
}

/// The node over `children`, the hashes of the level below in order,
/// salted with `salt`.
#[must_use]
pub fn node(salt: &Digest, children: &[Digest]) -> Digest
{
    let mut hasher = salted(&NODE_TAG, salt);
    for child in children
    {
        hasher.update(child);
    }
    hasher.finalize()
}

/// The descriptor of the tree of a file of `length` bytes, salt `salt` and
/// top `top`.
#[must_use]
pub fn descriptor(length: u64, salt: &Digest, top: &Digest) -> [u8; DESCRIPTOR_LEN]
{
    let block = u32::try_from(BLOCK_LEN).unwrap_or(u32::MAX);
    wire::concat(&[
        &TREE_TAG,
        &block.to_le_bytes(),
        &length.to_le_bytes(),
        salt,
        top,
    ])
}

/// The tree root a line holds: the SHA-512 of the descriptor.
#[must_use]
pub fn root(length: u64, salt: &Digest, top: &Digest) -> Digest
{
    crypto::sha512(&descriptor(length, salt, top))
}

/// A hasher that has taken `tag` and `salt`.
fn salted(tag: &[u8; TAG_LEN], salt: &Digest) -> Sha512
{
    let mut hasher = Sha512::new();
    hasher.update(tag);
    hasher.update(salt);
    hasher
}

/// The tree root of `file`, salted with its SHA-512, which the line holds
/// as its digest: the writer computes it, and a reader that holds the whole
/// file checks it.
///
/// # Errors
///
/// [`TreeError::Length`] for an empty file.
pub fn tree_root(file: &[u8]) -> Result<Digest, TreeError>
{
    let length = u64::try_from(file.len()).map_err(|_| TreeError::Length)?;
    let geometry = Geometry::new(length).ok_or(TreeError::Length)?;
    let salt = crypto::sha512(file);
    let top = subtree(&salt, file, geometry.levels());
    Ok(root(length, &salt, &top))
}

/// The hash at `level` over `bytes`, the blocks a hash at that level
/// covers: their leaf at level 0, else the node over the hashes of the level
/// below, each over the next [`BLOCK_LEN`] · [`FANOUT`]^(`level` − 1)
/// bytes. One frame per level, at most [`MAX_NODE_LEVELS`] + 1 deep.
fn subtree(salt: &Digest, bytes: &[u8], level: u32) -> Digest
{
    let Some(below) = level.checked_sub(1)
    else
    {
        return leaf(salt, bytes);
    };
    let shift = below
        .saturating_mul(FANOUT_SHIFT)
        .saturating_add(BLOCK_SHIFT);
    // A span past a usize is past every file a usize can hold: one child.
    let span = 1usize.checked_shl(shift).unwrap_or(usize::MAX);
    let mut hasher = salted(&NODE_TAG, salt);
    for child in bytes.chunks(span)
    {
        hasher.update(&subtree(salt, child, below));
    }
    hasher.finalize()
}

#[cfg(test)]
mod tests
{
    extern crate std;
    use std::vec::Vec;

    use super::*;

    /// A file of `len` bytes, each its offset's low byte.
    fn file(len: usize) -> Vec<u8>
    {
        (0..len).map(|at| at.to_le_bytes()[0]).collect()
    }

    // Defect caught: a file of one block whose root is not the descriptor's
    // hash over its leaf, or a descriptor that omits a field.
    #[test]
    fn a_one_block_files_top_is_its_leaf()
    {
        let data = file(10);
        let salt = crypto::sha512(&data);
        let top = leaf(&salt, &data);
        assert_eq!(tree_root(&data), Ok(root(10, &salt, &top)));
        let descriptor = descriptor(10, &salt, &top);
        assert_eq!(&descriptor[..TAG_LEN], &TREE_TAG);
        assert_eq!(descriptor[16..20], 4096u32.to_le_bytes());
        assert_eq!(descriptor[20..28], 10u64.to_le_bytes());
        assert_eq!(descriptor[28..92], salt);
        assert_eq!(descriptor[92..], top);
    }

    // Defect caught: a node over more or fewer than 64 hashes, a level that
    // does not take the last node's hashes, or a top taken a level too low
    // or too high.
    #[test]
    fn a_node_covers_sixty_four_hashes_of_the_level_below()
    {
        let data = file(65 * BLOCK_LEN);
        let salt = crypto::sha512(&data);
        let leaves: Vec<Digest> = data
            .chunks(BLOCK_LEN)
            .map(|block| leaf(&salt, block))
            .collect();
        let top = node(
            &salt,
            &[node(&salt, &leaves[..64]), node(&salt, &leaves[64..])],
        );
        assert_eq!(tree_root(&data), Ok(root(65 * 4096, &salt, &top)));
    }

    // Defect caught: a tree of another shape than its length gives, at the
    // block and level boundaries and at the longest file.
    #[test]
    fn the_length_gives_the_shape()
    {
        assert_eq!(Geometry::new(0), None);
        let shape =
            |length| Geometry::new(length).map(|geometry| (geometry.blocks(), geometry.levels()));
        assert_eq!(shape(1), Some((1, 0)));
        assert_eq!(shape(4096), Some((1, 0)));
        assert_eq!(shape(4097), Some((2, 1)));
        assert_eq!(shape(64 * 4096), Some((64, 1)));
        assert_eq!(shape(64 * 4096 + 1), Some((65, 2)));
        assert_eq!(shape(u64::MAX), Some((1 << 52, 9)));
        let geometry = Geometry::new(4097).unwrap();
        assert_eq!(geometry.block_len(0), Some(4096));
        assert_eq!(geometry.block_len(1), Some(1));
        assert_eq!(geometry.block_len(2), None);
        assert_eq!(geometry.count(0), 2);
        assert_eq!(geometry.count(1), 1);
        assert_eq!(geometry.count(14), 1);
    }

    // Defect caught: a truncated or extended copy of a file that verifies
    // against its root, or an empty file given a tree.
    #[test]
    fn a_file_of_another_length_has_another_root()
    {
        let data = file(2 * BLOCK_LEN + 1);
        let root = tree_root(&data).unwrap();
        assert_ne!(tree_root(&data[..data.len() - 1]), Ok(root));
        let mut longer = data.clone();
        longer.push(0);
        assert_ne!(tree_root(&longer), Ok(root));
        assert_eq!(tree_root(&[]), Err(TreeError::Length));
    }

    // Defect caught: a leaf or a node not salted, so one file's subtree
    // stands in another file's tree.
    #[test]
    fn the_salt_enters_every_hash()
    {
        let (one, two) = ([1u8; 64], [2u8; 64]);
        assert_ne!(leaf(&one, b"block"), leaf(&two, b"block"));
        assert_ne!(node(&one, &[[0; 64]]), node(&two, &[[0; 64]]));
        assert_ne!(leaf(&one, &[0; 64]), node(&one, &[[0; 64]]));
    }
}

/// The proof of the tree's shape on every length. The hashes are SHA-512's,
/// which no proof may stub (docs/coding-standards.md § Proof Harnesses), and
/// the property checks the tree root against its reading on every fuzz
/// input. The descriptor's layout has no branch on its fields, so the unit
/// tests and the property check it: its proof on any salt and top passed
/// Kani's 10-minute limit.
#[cfg(kani)]
mod proofs
{
    use crate::property::app as property;

    /// Every length, level and block index is given the shape, the count
    /// and the block length the reading gives. The loops are the levels',
    /// at most 10 steps.
    #[kani::proof]
    #[kani::unwind(12)]
    fn every_length_has_the_shape_of_its_reading()
    {
        property::geometry_holds(kani::any(), kani::any(), kani::any());
    }
}
