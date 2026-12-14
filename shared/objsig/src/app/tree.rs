// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/objsig/src/app/tree.rs

//! The hash tree of a data file over one block (docs/signing.md § Seals and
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

use crypto::Sha512;

use super::{Digest, TAG_LEN};
use crate::wire;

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
        let mut levels = 0u32;
        while count_at(blocks, levels) > 1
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
