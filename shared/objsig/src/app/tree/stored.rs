// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/objsig/src/app/tree/stored.rs

//! The tree file: the nodes of a file's hash tree as a store keeps them
//! beside the file (docs/signing.md § Seals and Sets, Tree file), so a
//! reader checks one block against the line's tree root by reading the
//! block and one node of each level above it, never the whole file.
//!
//! A file of more than one block has a tree of [`Geometry::levels`] levels
//! of nodes, L. Its tree file holds every node but the top: for each level
//! `k` from L − 1 down to 0, the nodes over level `k`'s hashes in order,
//! node `j` being the hashes `64j` to `64j + 63` of level `k` (fewer for
//! the last), level 0's hashes being the leaves. Each node fills one
//! [`BLOCK_LEN`]-byte block of the file from its start, the rest of the
//! block zero, so the file is [`BLOCK_LEN`] bytes a node and every node is
//! one aligned block. The one node of level L − 1 comes first; the reader
//! hashes it with [`super::node`] to the top and checks
//! [`super::root`] over the top against the line's root, then each node
//! below against its parent's hash and each block against its leaf.
//!
//! A tree file is no part of the seal and is trusted for nothing: every
//! node a reader takes from it is checked before it is used.

use super::{BLOCK_LEN, FANOUT, FANOUT_SHIFT, Geometry, MAX_NODE_LEVELS, TreeError, leaf, node};
use crate::app::Digest;

/// The bytes of one hash in a node.
pub const HASH_LEN: usize = 64;

/// The number of nodes over the hashes of `level` of a tree of
/// `geometry`: the hashes of the level above.
#[must_use]
pub const fn nodes(geometry: &Geometry, level: u32) -> u64
{
    geometry.count(level.saturating_add(1))
}

/// The length in bytes of the tree file of a file of `geometry`: 0 for a
/// file of one block, which has no node; `None` when it does not fit a
/// `u64`.
#[must_use]
pub const fn file_len(geometry: &Geometry) -> Option<u64>
{
    match nodes_from(geometry, 0)
    {
        Some(nodes) => nodes.checked_mul(BLOCK_LEN as u64),
        None => None,
    }
}

/// The nodes of the levels `level` to L − 1 of a tree of `geometry`.
const fn nodes_from(geometry: &Geometry, level: u32) -> Option<u64>
{
    let mut total = 0u64;
    let mut at = level;
    // At most MAX_NODE_LEVELS passes, a bound a model checker sees.
    let mut pass = 0;
    while pass < MAX_NODE_LEVELS && at < geometry.levels()
    {
        total = match total.checked_add(nodes(geometry, at))
        {
            Some(total) => total,
            None => return None,
        };
        at = at.saturating_add(1);
        pass = pass.wrapping_add(1);
    }
    Some(total)
}

/// The node over the hashes of `level` that holds the hash at `at` of
/// that level, and the hash's slot in it.
#[must_use]
pub const fn parent(at: u64) -> (u64, usize)
{
    #[expect(
        clippy::cast_possible_truncation,
        reason = "the slot is below FANOUT, which a usize holds"
    )]
    let slot = (at & (FANOUT as u64).wrapping_sub(1)) as usize;
    (at >> FANOUT_SHIFT, slot)
}

/// The node of a tree of `geometry` over the hashes of `level` that holds
/// leaf `block`'s path: `block` divided by [`FANOUT`]^(`level` + 1).
#[must_use]
pub const fn path_node(block: u64, level: u32) -> u64
{
    let shift = level.saturating_add(1).saturating_mul(FANOUT_SHIFT);
    match block.checked_shr(shift)
    {
        Some(node) => node,
        None => 0,
    }
}

/// Where node `index` over the hashes of `level` lies in the tree file of
/// a file of `geometry`: its offset, and its length, [`HASH_LEN`] bytes a
/// hash it holds. `None` for a level at or above L, or a node past the
/// level's last.
#[must_use]
pub const fn place(geometry: &Geometry, level: u32, index: u64) -> Option<(u64, usize)>
{
    if level >= geometry.levels() || index >= nodes(geometry, level)
    {
        return None;
    }
    let Some(above) = nodes_from(geometry, level.saturating_add(1))
    else
    {
        return None;
    };
    let Some(offset) = above.checked_add(index)
    else
    {
        return None;
    };
    let Some(offset) = offset.checked_mul(BLOCK_LEN as u64)
    else
    {
        return None;
    };
    // The hashes of the level from the node's first: FANOUT or fewer.
    let rest = geometry
        .count(level)
        .saturating_sub(index.saturating_mul(FANOUT as u64));
    let hashes = if rest < FANOUT as u64
    {
        rest
    }
    else
    {
        FANOUT as u64
    };
    #[expect(
        clippy::cast_possible_truncation,
        reason = "hashes is at most FANOUT, so the length at most BLOCK_LEN"
    )]
    Some((offset, (hashes as usize).wrapping_mul(HASH_LEN)))
}

/// The node over `hashes`, the bytes of 1 to [`FANOUT`] hashes in order,
/// salted with `salt`; `None` for no hash, more than [`FANOUT`], or bytes
/// that are not whole hashes.
#[must_use]
pub fn node_over(salt: &Digest, hashes: &[u8]) -> Option<Digest>
{
    let (whole, rest) = hashes.as_chunks::<HASH_LEN>();
    if whole.is_empty() || whole.len() > FANOUT || !rest.is_empty()
    {
        return None;
    }
    Some(node(salt, whole))
}

/// Write the tree file of `file` into `out`, which is [`file_len`] bytes
/// for its length: the leaves, salted with the file's SHA-512, then each
/// level of nodes from the one below, each node at its [`place`].
///
/// # Errors
///
/// [`TreeError::Length`] for an empty file, and [`TreeError::Buffer`]
/// when `out` is not as long as the tree file.
pub fn write(file: &[u8], out: &mut [u8]) -> Result<(), TreeError>
{
    let length = u64::try_from(file.len()).map_err(|_| TreeError::Length)?;
    let geometry = Geometry::new(length).ok_or(TreeError::Length)?;
    let want = file_len(&geometry).ok_or(TreeError::Buffer)?;
    if u64::try_from(out.len()).ok() != Some(want)
    {
        return Err(TreeError::Buffer);
    }
    out.fill(0);
    if geometry.levels() == 0
    {
        return Ok(());
    }
    let salt = crypto::sha512(file);
    for (index, block) in (0u64..).zip(file.chunks(BLOCK_LEN))
    {
        put(out, &geometry, 0, index, &leaf(&salt, block))?;
    }
    for level in 1..geometry.levels()
    {
        for index in 0..geometry.count(level)
        {
            let (offset, len) =
                place(&geometry, level.saturating_sub(1), index).ok_or(TreeError::Buffer)?;
            let at = usize::try_from(offset).map_err(|_| TreeError::Buffer)?;
            let children = out
                .get(at..at.saturating_add(len))
                .ok_or(TreeError::Buffer)?;
            let hash = node_over(&salt, children).ok_or(TreeError::Buffer)?;
            put(out, &geometry, level, index, &hash)?;
        }
    }
    Ok(())
}

/// Put `hash`, the hash at `at` of `level`, into its slot of its node in
/// `out`.
fn put(
    out: &mut [u8],
    geometry: &Geometry,
    level: u32,
    at: u64,
    hash: &Digest,
) -> Result<(), TreeError>
{
    let (index, slot) = parent(at);
    let (offset, _) = place(geometry, level, index).ok_or(TreeError::Buffer)?;
    let start = usize::try_from(offset)
        .ok()
        .and_then(|offset| offset.checked_add(slot.checked_mul(HASH_LEN)?))
        .ok_or(TreeError::Buffer)?;
    out.get_mut(start..start.saturating_add(HASH_LEN))
        .ok_or(TreeError::Buffer)?
        .copy_from_slice(hash);
    Ok(())
}

#[cfg(test)]
mod tests
{
    extern crate std;
    use std::vec;
    use std::vec::Vec;

    use super::super::{root, tree_root};
    use super::*;

    fn file(len: usize) -> Vec<u8>
    {
        (0..len).map(|at| u8::try_from(at % 251).unwrap()).collect()
    }

    fn tree_file(data: &[u8]) -> Vec<u8>
    {
        let geometry = Geometry::new(data.len() as u64).unwrap();
        let mut out = vec![0xa5; usize::try_from(file_len(&geometry).unwrap()).unwrap()];
        write(data, &mut out).unwrap();
        out
    }

    // Defect caught: a tree file of another length than its geometry gives,
    // a node left out or counted twice, at the level boundaries.
    #[test]
    fn the_tree_file_holds_one_block_a_node()
    {
        let len = |blocks: u64| file_len(&Geometry::new(blocks * 4096).unwrap());
        assert_eq!(len(1), Some(0));
        assert_eq!(len(2), Some(4096));
        assert_eq!(len(64), Some(4096));
        assert_eq!(len(65), Some(3 * 4096));
        assert_eq!(len(64 * 64), Some(65 * 4096));
        assert_eq!(len(64 * 64 + 1), Some((65 + 2 + 1) * 4096));
        assert_eq!(len(1 << 18), Some((4096 + 64 + 1) * 4096));
    }

    // Defect caught: a node placed where another lies, a level laid out
    // other than top first, or a short node given the length of a full one.
    #[test]
    fn each_node_has_its_own_block_top_first()
    {
        let geometry = Geometry::new(65 * 4096 + 1).unwrap();
        assert_eq!(geometry.levels(), 2);
        assert_eq!(place(&geometry, 1, 0), Some((0, 2 * 64)));
        assert_eq!(place(&geometry, 0, 0), Some((4096, 4096)));
        assert_eq!(place(&geometry, 0, 1), Some((8192, 2 * 64)));
        assert_eq!(place(&geometry, 0, 2), None);
        assert_eq!(place(&geometry, 2, 0), None);
        assert_eq!(path_node(64, 0), 1);
        assert_eq!(path_node(64, 1), 0);
        assert_eq!(parent(65), (1, 1));
    }

    // Defect caught: a tree file whose top node does not hash to the root
    // the line holds, or a node that does not hash to its parent's slot, so
    // a reader refuses a file as sealed; or padding that is not zero.
    #[test]
    fn every_node_checks_up_to_the_root()
    {
        for blocks in [2usize, 64, 65, 130, 64 * 64 + 3]
        {
            let data = file(blocks * BLOCK_LEN - 7);
            let geometry = Geometry::new(data.len() as u64).unwrap();
            let salt = crypto::sha512(&data);
            let stored = tree_file(&data);
            let at = |level: u32, index: u64| {
                let (offset, len) = place(&geometry, level, index).unwrap();
                let offset = usize::try_from(offset).unwrap();
                assert!(
                    stored[offset + len..offset + BLOCK_LEN]
                        .iter()
                        .all(|&b| b == 0)
                );
                &stored[offset..offset + len]
            };
            let top = node_over(&salt, at(geometry.levels() - 1, 0)).unwrap();
            assert_eq!(
                root(geometry.length(), &salt, &top),
                tree_root(&data).unwrap()
            );
            for level in 0..geometry.levels() - 1
            {
                for index in 0..nodes(&geometry, level)
                {
                    let (up, slot) = parent(index);
                    let hash = node_over(&salt, at(level, index)).unwrap();
                    assert_eq!(&at(level + 1, up)[slot * 64..slot * 64 + 64], &hash);
                }
            }
            for (index, block) in data.chunks(BLOCK_LEN).enumerate()
            {
                let (node, slot) = parent(index as u64);
                assert_eq!(&at(0, node)[slot * 64..slot * 64 + 64], &leaf(&salt, block));
            }
        }
    }

    // Defect caught: a tree written into a buffer of another length, or for
    // an empty file; a node over no hash, too many, or a part hash.
    #[test]
    fn a_wrong_buffer_or_node_is_refused()
    {
        let data = file(2 * BLOCK_LEN);
        assert_eq!(write(&data, &mut [0; 4095]), Err(TreeError::Buffer));
        assert_eq!(write(&[], &mut []), Err(TreeError::Length));
        assert_eq!(write(&data[..10], &mut []), Ok(()));
        let salt = [0u8; 64];
        assert_eq!(node_over(&salt, &[]), None);
        assert_eq!(node_over(&salt, &[0; 65]), None);
        assert_eq!(node_over(&salt, &[0; 65 * 64]), None);
        assert!(node_over(&salt, &[0; 64 * 64]).is_some());
    }
}
