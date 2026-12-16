// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/apps/src/check.rs

//! The checks of an app file against its seal line (docs/signing.md § Seals
//! and Sets, § Verifier Discipline): of the whole file as it is read once,
//! block by block ([`FileCheck`]), which gives each block's leaf, and of one
//! block against the leaf kept for it ([`check_block`]), the only way to a
//! [`Checked`] block, the form in which the view service hands a block over.
//!
//! A line commits a data file over one block to its hash tree's root, and
//! any other file to its SHA-512 and length. Either way the view service
//! reads the file once when it is opened, computes the leaf of each block
//! salted with the line's SHA-512 (`objsig::app::tree::leaf`), and checks
//! the whole: the root over the leaves for a line that carries one, the
//! SHA-512 of the bytes otherwise, the length in both. The leaves, once the
//! whole has checked, stand for the line: each later read of a block checks
//! the bytes it hands over against the block's leaf.

use alloc::vec::Vec;

use crypto::Sha512;
use objsig::app::tree::{self, FANOUT, Geometry};

use crate::Digest;
use crate::index::FileLine;

/// Why a file or a block does not check against its line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault
{
    /// A block, or the file, is not as long as the line gives it.
    Length,
    /// A block's leaf, the root over the leaves, or the file's SHA-512 is
    /// not the line's.
    Hash,
    /// The heap could not hold a level of the tree over the leaves.
    Memory,
}

/// What a line commits its file to beside its length.
#[derive(Clone, Copy, Debug)]
enum Commit
{
    /// The hash tree's root.
    Root(Digest),
    /// The SHA-512 of the whole file.
    Whole(Digest),
}

/// The check of one file against its line, fed the file's blocks in order.
///
/// It keeps the nodes of the tree's first level as the leaves come, one
/// for each [`FANOUT`] leaves, and the leaves of the node in progress, so it
/// holds a sixty-fourth of the leaves' bytes, on the heap; the caller keeps each leaf
/// [`Self::take`] gives, which later reads of its block are checked against.
pub struct FileCheck
{
    /// The blocks of the file; `None` for an empty file, which has none.
    geometry: Option<Geometry>,
    /// The line's SHA-512, which salts every leaf and node.
    salt: Digest,
    commit: Commit,
    /// The number of the next block.
    next: u64,
    /// The SHA-512 of the blocks taken, for a [`Commit::Whole`] line.
    whole: Sha512,
    /// The leaves of the first-level node in progress.
    chunk: Vec<Digest>,
    /// The first-level nodes made, for a [`Commit::Root`] line.
    level: Vec<Digest>,
}

impl FileCheck
{
    /// The check of a file against `line`.
    #[must_use]
    pub fn new(line: &FileLine) -> Self
    {
        Self {
            geometry: Geometry::new(line.length),
            salt: line.digest,
            commit: line.tree.map_or(Commit::Whole(line.digest), Commit::Root),
            next: 0,
            whole: Sha512::new(),
            chunk: Vec::new(),
            level: Vec::new(),
        }
    }

    /// The blocks of the file the line gives; `None` for an empty one.
    #[must_use]
    pub const fn geometry(&self) -> Option<Geometry>
    {
        self.geometry
    }

    /// The length of the next block the file must yield; `None` once every
    /// block is taken.
    #[must_use]
    pub fn next_len(&self) -> Option<usize>
    {
        self.geometry?.block_len(self.next)
    }

    /// Take the next block: its leaf.
    ///
    /// # Errors
    ///
    /// [`Fault::Length`] when it is not as long as the line gives the next
    /// block, or every block is taken; [`Fault::Memory`] when the heap
    /// cannot hold another first-level node.
    pub fn take(&mut self, block: &[u8]) -> Result<Digest, Fault>
    {
        if self.next_len() != Some(block.len())
        {
            return Err(Fault::Length);
        }
        let leaf = tree::leaf(&self.salt, block);
        match self.commit
        {
            Commit::Whole(_) => self.whole.update(block),
            Commit::Root(_) =>
            {
                self.chunk
                    .try_reserve_exact(FANOUT.saturating_sub(self.chunk.len()))
                    .map_err(|_| Fault::Memory)?;
                self.chunk.push(leaf);
                if self.chunk.len() == FANOUT
                {
                    self.level.try_reserve(1).map_err(|_| Fault::Memory)?;
                    self.level.push(tree::node(&self.salt, &self.chunk));
                    self.chunk.clear();
                }
            }
        }
        self.next = self.next.saturating_add(1);
        Ok(leaf)
    }

    /// Check the whole once every block is taken.
    ///
    /// # Errors
    ///
    /// [`Fault::Length`] when a block is still to be taken; [`Fault::Hash`]
    /// when the root over the leaves, or the SHA-512 of the blocks, is not the
    /// line's; [`Fault::Memory`] when the heap cannot hold a level of the
    /// tree.
    pub fn finish(self) -> Result<(), Fault>
    {
        if self.next_len().is_some()
        {
            return Err(Fault::Length);
        }
        let held = match self.commit
        {
            Commit::Whole(digest) => self.whole.finalize() == digest,
            Commit::Root(root) =>
            {
                let geometry = self.geometry.ok_or(Fault::Hash)?;
                let top = top(&self.salt, self.level, &self.chunk)?;
                tree::root(geometry.length(), &self.salt, &top) == root
            }
        };
        if held { Ok(()) } else { Err(Fault::Hash) }
    }
}

/// The top of the tree salted with `salt` whose first level is `level`,
/// then the node over `rest`, the leaves past the last whole node: the one
/// hash of the first level that holds one, each level cut into nodes of
/// [`FANOUT`] hashes from its start (`objsig::app::tree`). A file of one
/// block is its leaf; `Hash` for no leaf.
fn top(salt: &Digest, mut level: Vec<Digest>, rest: &[Digest]) -> Result<Digest, Fault>
{
    if level.is_empty()
    {
        return match rest
        {
            [] => Err(Fault::Hash),
            [leaf] => Ok(*leaf),
            leaves => Ok(tree::node(salt, leaves)),
        };
    }
    if !rest.is_empty()
    {
        level.try_reserve(1).map_err(|_| Fault::Memory)?;
        level.push(tree::node(salt, rest));
    }
    while level.len() > 1
    {
        let mut up = Vec::new();
        up.try_reserve_exact(level.len().div_ceil(FANOUT))
            .map_err(|_| Fault::Memory)?;
        up.extend(level.chunks(FANOUT).map(|nodes| tree::node(salt, nodes)));
        level = up;
    }
    level.first().copied().ok_or(Fault::Hash)
}

/// A block whose bytes checked against the leaf kept for it: what the view
/// service hands over, and only a check makes one.
#[derive(Debug)]
pub struct Checked<'b>
{
    bytes: &'b [u8],
}

impl<'b> Checked<'b>
{
    /// The block's bytes.
    #[must_use]
    pub const fn bytes(&self) -> &'b [u8]
    {
        self.bytes
    }
}

/// Check `block`, the bytes read for block `index` of a file of
/// `geometry`, against `kept`, the leaf its file's check gave for that
/// block, `leaf_of` giving the leaf of the bytes.
///
/// # Errors
///
/// [`Fault::Length`] when `block` is not as long as the block `index`
/// is, or the file has no such block; [`Fault::Hash`] when its leaf is not
/// `kept`.
pub fn check_block<'b>(
    geometry: &Geometry,
    index: u64,
    kept: &Digest,
    block: &'b [u8],
    leaf_of: impl FnOnce(&[u8]) -> Digest,
) -> Result<Checked<'b>, Fault>
{
    if geometry.block_len(index) != Some(block.len())
    {
        return Err(Fault::Length);
    }
    if leaf_of(block) != *kept
    {
        return Err(Fault::Hash);
    }
    Ok(Checked { bytes: block })
}

/// [`check_block`] with the leaf of the hash tree salted with `salt`, the
/// line's SHA-512.
///
/// # Errors
///
/// As [`check_block`].
pub fn leaf_check<'b>(
    geometry: &Geometry,
    index: u64,
    kept: &Digest,
    salt: &Digest,
    block: &'b [u8],
) -> Result<Checked<'b>, Fault>
{
    check_block(geometry, index, kept, block, |bytes| {
        tree::leaf(salt, bytes)
    })
}

#[cfg(test)]
mod tests
{
    use objsig::app::LineRole;
    use objsig::app::tree::BLOCK_LEN;

    use super::*;

    fn bytes(len: usize, seed: u8) -> Vec<u8>
    {
        (0..len)
            .map(|at| {
                u8::try_from(at % 251)
                    .unwrap()
                    .wrapping_mul(7)
                    .wrapping_add(seed)
            })
            .collect()
    }

    /// The line a packer writes for `file`: a tree root when `role` and the
    /// length carry one.
    fn line_of(file: &[u8], role: LineRole) -> FileLine
    {
        let length = file.len() as u64;
        FileLine {
            path: b"f".to_vec(),
            role,
            length,
            digest: crypto::sha512(file),
            tree: objsig::app::Line::has_tree(role, length).then(|| tree::tree_root(file).unwrap()),
        }
    }

    /// Run `file` through a check against `line`: the leaves, or the fault.
    fn check(line: &FileLine, file: &[u8]) -> Result<Vec<Digest>, Fault>
    {
        let mut check = FileCheck::new(line);
        let mut leaves = Vec::new();
        let mut rest = file;
        while let Some(len) = check.next_len()
        {
            let (block, after) = rest.split_at(len.min(rest.len()));
            leaves.push(check.take(block)?);
            rest = after;
        }
        if !rest.is_empty()
        {
            return Err(Fault::Length);
        }
        check.finish()?;
        Ok(leaves)
    }

    // Defect caught: a file the packer sealed refused, at a size where the
    // tree's shape changes (one block, a part block, one node, two levels),
    // or a file whose line carries no tree checked against another digest.
    #[test]
    fn a_file_as_sealed_checks_against_its_line()
    {
        for (len, role) in [
            (0, LineRole::Program),
            (100, LineRole::Data),
            (BLOCK_LEN, LineRole::Data),
            (3 * BLOCK_LEN + 100, LineRole::Data),
            (64 * BLOCK_LEN, LineRole::Data),
            (65 * BLOCK_LEN + 1, LineRole::Data),
            (3 * BLOCK_LEN + 100, LineRole::Program),
        ]
        {
            let file = bytes(len, 3);
            let leaves = check(&line_of(&file, role), &file).unwrap();
            assert_eq!(leaves.len(), len.div_ceil(BLOCK_LEN));
        }
    }

    // Defect caught: a file with one block changed after sealing, under a
    // tree root or a SHA-512, admitted when it is opened.
    #[test]
    fn a_file_with_a_block_changed_does_not_check()
    {
        for role in [LineRole::Data, LineRole::Program]
        {
            let file = bytes(3 * BLOCK_LEN + 100, 5);
            let line = line_of(&file, role);
            let mut changed = file.clone();
            changed[2 * BLOCK_LEN + 7] ^= 1;
            assert_eq!(check(&line, &changed), Err(Fault::Hash));
        }
    }

    // Defect caught: a file shorter or longer than its line admitted, at a
    // whole block or within the last one.
    #[test]
    fn a_file_of_another_length_does_not_check()
    {
        let file = bytes(3 * BLOCK_LEN + 100, 9);
        let line = line_of(&file, LineRole::Data);
        for len in [file.len() - 1, 3 * BLOCK_LEN, 2 * BLOCK_LEN]
        {
            assert_eq!(check(&line, &file[..len]), Err(Fault::Length));
        }
        let mut longer = file.clone();
        longer.push(0);
        assert_eq!(check(&line, &longer), Err(Fault::Length));
        let mut check = FileCheck::new(&line);
        assert_eq!(check.take(&file[..BLOCK_LEN - 1]), Err(Fault::Length));
    }

    // Defect caught: a block handed over whose bytes differ from those its
    // file's check read, or one of another length.
    #[test]
    fn a_block_checks_only_as_it_was_read()
    {
        let file = bytes(2 * BLOCK_LEN + 10, 11);
        let line = line_of(&file, LineRole::Data);
        let leaves = check(&line, &file).unwrap();
        let geometry = Geometry::new(line.length).unwrap();
        let last = &file[2 * BLOCK_LEN..];
        let checked = leaf_check(&geometry, 2, &leaves[2], &line.digest, last).unwrap();
        assert_eq!(checked.bytes(), last);
        let mut changed = last.to_vec();
        changed[3] ^= 0x80;
        assert_eq!(
            leaf_check(&geometry, 2, &leaves[2], &line.digest, &changed).unwrap_err(),
            Fault::Hash
        );
        assert_eq!(
            leaf_check(&geometry, 1, &leaves[2], &line.digest, last).unwrap_err(),
            Fault::Length
        );
        assert_eq!(
            leaf_check(&geometry, 3, &leaves[2], &line.digest, last).unwrap_err(),
            Fault::Length
        );
    }
}

#[cfg(kani)]
mod proofs
{
    use objsig::app::tree::BLOCK_LEN;

    use super::*;

    /// A block is handed over only after its check: [`check_block`] gives a
    /// [`Checked`], whose bytes are the block's, exactly when the block is
    /// as long as its place in the file and its leaf is the one kept for it,
    /// whatever the leaf function returns. The file's length and the block's
    /// place are any, so every shape of tree and every block of it is
    /// covered; the block's bytes are a run of one block's buffer, which the
    /// check reads only through the leaf function. Unwind 65: the comparison
    /// of two 64-byte digests is a `memcmp` of 64 passes, and once more to
    /// leave it, more than `Geometry::new`'s loop takes, once per level of
    /// nodes, at most `tree::MAX_NODE_LEVELS` (9) times for a 64-bit length.
    #[kani::proof]
    #[kani::unwind(65)]
    fn a_block_is_handed_over_only_after_its_check()
    {
        static BUFFER: [u8; BLOCK_LEN] = [0; BLOCK_LEN];
        let length: u64 = kani::any();
        let index: u64 = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= BLOCK_LEN);
        let Some(geometry) = Geometry::new(length)
        else
        {
            return;
        };
        let kept: Digest = kani::any();
        let leaf: Digest = kani::any();
        let block = &BUFFER[..len];
        let fits = geometry.block_len(index) == Some(len);
        match check_block(&geometry, index, &kept, block, |_| leaf)
        {
            Ok(checked) =>
            {
                assert!(fits && leaf == kept);
                assert!(checked.bytes().as_ptr() == block.as_ptr() && checked.bytes().len() == len);
            }
            Err(Fault::Length) => assert!(!fits),
            Err(Fault::Hash) => assert!(fits && leaf != kept),
            // A block's check allocates nothing.
            Err(Fault::Memory) => unreachable!(),
        }
    }
}
