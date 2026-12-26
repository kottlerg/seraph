// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/apps/src/check.rs

//! The check of an app file's blocks against its seal line (docs/signing.md
//! § Seals and Sets, § Verifier Discipline): [`FileCheck`], whose
//! [`FileCheck::block`] is the only way to a [`Checked`] block of such a file,
//! the form in which the view service hands bytes over. A file of the seal
//! itself has no line: [`SealFile::check`] checks it whole against what
//! commits it.
//!
//! A line commits a file over one block to its hash tree's root, and a file
//! of one block or none to its SHA-512, its length in both. A block of a
//! file with a tree is checked by its path alone: the nodes above it come
//! from the file's tree file (`objsig::app::tree::stored`), which the store
//! keeps beside the file and the seal does not name, so each node is
//! trusted for nothing until it checks. A node is read into memory only the
//! view service maps (the walk's scratch), hashed there, and compared with
//! the hash its parent holds, or for the top node with the line's root over
//! it; only then is it kept ([`NodeCache`]), and a block is checked against
//! the leaf its kept level-0 node holds. [`FileCheck`] remembers which
//! node of each level is kept, the path of the last block checked, so a
//! read of the next block reads no node until it leaves that node.
//!
//! The hash ([`TreeHash`]) and the cache are parameters, so the proof
//! checks the walk on a model hash.

use alloc::vec::Vec;

use objsig::app::Line;
use objsig::app::tree::{self, Geometry, MAX_NODE_LEVELS, stored};

use crate::Digest;
use crate::index::{FileLine, SealFile};

/// Why a file or a block does not check against its line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fault
{
    /// A block, or the file, is not as long as the line gives it.
    Length,
    /// A block's leaf, or the SHA-512 of a file of one block, is not the
    /// line's.
    Hash,
    /// The tree file is not as long as the line's tree, or a node of it does
    /// not hash to its parent's hash or, the top one, to the line's root;
    /// or the line carries a tree where its length gives none, or none where
    /// it gives one.
    Tree,
    /// The memory a node is kept in could not be had.
    Memory,
    /// A call to the store's server on the file or its tree file failed.
    Store,
}

/// The hashes of a check.
pub trait TreeHash
{
    /// The SHA-512 of a file of one block.
    fn whole(&self, bytes: &[u8]) -> Digest;
    /// The leaf of `block` salted with `salt` (`tree::leaf`).
    fn leaf(&self, salt: &Digest, block: &[u8]) -> Digest;
    /// The node over `hashes`, whole hashes in order, salted with `salt`
    /// (`stored::node_over`).
    fn node(&self, salt: &Digest, hashes: &[u8]) -> Digest;
    /// The tree root of a file of `length` bytes whose top is `top`
    /// (`tree::root`).
    fn root(&self, length: u64, salt: &Digest, top: &Digest) -> Digest;
}

/// SHA-512, as `objsig::app::tree` hashes a tree.
pub struct Sha512Tree;

impl TreeHash for Sha512Tree
{
    fn whole(&self, bytes: &[u8]) -> Digest
    {
        crypto::sha512(bytes)
    }

    fn leaf(&self, salt: &Digest, block: &[u8]) -> Digest
    {
        tree::leaf(salt, block)
    }

    fn node(&self, salt: &Digest, hashes: &[u8]) -> Digest
    {
        // A node the walk reads is 1 to 64 whole hashes (`stored::place`);
        // any other is no node, and its all-zero hash matches none.
        stored::node_over(salt, hashes).unwrap_or([0; 64])
    }

    fn root(&self, length: u64, salt: &Digest, top: &Digest) -> Digest
    {
        tree::root(length, salt, top)
    }
}

/// Where a check keeps the nodes it has checked: one node for each level,
/// in memory only the view service maps.
pub trait NodeCache
{
    /// Keep `node`, checked, for `level`, in place of the one kept there.
    ///
    /// # Errors
    ///
    /// [`Fault::Memory`] when it cannot be kept.
    fn keep(&mut self, level: u32, node: &[u8]) -> Result<(), Fault>;

    /// The hash at `slot` of the node kept for `level`.
    fn hash(&self, level: u32, slot: usize) -> Option<Digest>;
}

/// A [`NodeCache`] on the heap, whose memory outlives a check: the next
/// file's nodes go where the last one's were ([`Self::reserve`]).
#[derive(Default)]
pub struct HeapCache
{
    /// A buffer a level, each of a node's length once reserved.
    nodes: Vec<Vec<u8>>,
}

impl HeapCache
{
    /// Take the memory the nodes of a tree of `levels` levels are kept in,
    /// apart from what is held already, so that no later [`NodeCache::keep`]
    /// of such a tree takes any.
    ///
    /// # Errors
    ///
    /// [`Fault::Memory`] when it cannot be had; what was had stays.
    pub fn reserve(&mut self, levels: u32) -> Result<(), Fault>
    {
        let levels = usize::try_from(levels).map_err(|_| Fault::Memory)?;
        if self.nodes.len() < levels
        {
            self.nodes
                .try_reserve_exact(levels.saturating_sub(self.nodes.len()))
                .map_err(|_| Fault::Memory)?;
            self.nodes.resize_with(levels, Vec::new);
        }
        self.nodes.iter_mut().take(levels).try_for_each(|node| {
            node.clear();
            node.try_reserve_exact(tree::BLOCK_LEN)
                .map_err(|_| Fault::Memory)
        })
    }
}

impl NodeCache for HeapCache
{
    fn keep(&mut self, level: u32, node: &[u8]) -> Result<(), Fault>
    {
        let at = usize::try_from(level).map_err(|_| Fault::Memory)?;
        let kept = self.nodes.get_mut(at).ok_or(Fault::Memory)?;
        // Within what `reserve` took, a node being a block at most.
        if node.len() > kept.capacity()
        {
            return Err(Fault::Memory);
        }
        kept.clear();
        kept.extend_from_slice(node);
        Ok(())
    }

    fn hash(&self, level: u32, slot: usize) -> Option<Digest>
    {
        hash_at(self.nodes.get(usize::try_from(level).ok()?)?, slot)
    }
}

/// The hash at `slot` of the node `node`.
#[must_use]
pub fn hash_at(node: &[u8], slot: usize) -> Option<Digest>
{
    let at = slot.checked_mul(stored::HASH_LEN)?;
    node.get(at..at.checked_add(stored::HASH_LEN)?)?
        .try_into()
        .ok()
}

/// What a check reads and keeps nodes with: the hashes, the cache, the read
/// of the tree file at an offset into a buffer, and the buffer a node is
/// read into and checked in, at least a block long.
pub struct Walk<'w, H, C, R>
{
    /// The hashes.
    pub hash: &'w H,
    /// The nodes kept.
    pub cache: &'w mut C,
    /// Read the tree file from an offset into the whole of a buffer.
    pub read: R,
    /// The buffer a node is read into and checked in.
    pub scratch: &'w mut [u8],
}

/// What a line commits its file to beside its length.
#[derive(Clone, Copy, Debug)]
enum Commit
{
    /// The hash tree's root.
    Root(Digest),
    /// The SHA-512 of a file of one block or none.
    Whole(Digest),
}

/// The check of the blocks of one file against its line, and the nodes it
/// has kept.
pub struct FileCheck
{
    /// The blocks of the file; `None` for an empty file, which has none.
    geometry: Option<Geometry>,
    /// The line's SHA-512, which salts every leaf and node.
    salt: Digest,
    commit: Commit,
    /// The node of each level the cache holds, checked: the path of the last
    /// block checked.
    held: [Option<u64>; MAX_NODE_LEVELS],
}

impl FileCheck
{
    /// The check of a file against `line`.
    ///
    /// # Errors
    ///
    /// [`Fault::Tree`] when the line carries a tree root and its length
    /// gives none, or the other way round, which no parsed seal holds.
    pub fn new(line: &FileLine) -> Result<Self, Fault>
    {
        let commit = match (line.tree, Line::has_tree(line.length))
        {
            (Some(root), true) => Commit::Root(root),
            (None, false) => Commit::Whole(line.digest),
            _ => return Err(Fault::Tree),
        };
        Ok(Self {
            geometry: Geometry::new(line.length),
            salt: line.digest,
            commit,
            held: [None; MAX_NODE_LEVELS],
        })
    }

    /// The blocks of the file the line gives; `None` for an empty one.
    #[must_use]
    pub const fn geometry(&self) -> Option<Geometry>
    {
        self.geometry
    }

    /// The levels of nodes of the file's tree, the nodes a cache keeps at
    /// most: 0 for a file of one block or none, which has no tree.
    #[must_use]
    pub const fn levels(&self) -> u32
    {
        match (self.commit, self.geometry)
        {
            (Commit::Root(_), Some(geometry)) => geometry.levels(),
            _ => 0,
        }
    }

    /// The length the file's tree file must have; `None` for a file with
    /// no tree, or one whose tree file a `u64` cannot measure.
    #[must_use]
    pub const fn tree_len(&self) -> Option<u64>
    {
        match (self.commit, self.geometry)
        {
            (Commit::Root(_), Some(geometry)) => stored::file_len(&geometry),
            _ => None,
        }
    }

    /// Check the tree file, `tree_size` bytes long, as an open does: its
    /// length, and its top node against the line's root, which is then
    /// kept. Nothing for a file with no tree.
    ///
    /// # Errors
    ///
    /// [`Fault::Tree`] when the tree file is not as long as the line's tree
    /// gives, or its top node does not hash to the root; the faults of the
    /// read and of the cache.
    pub fn open<H, C, R>(
        &mut self,
        walk: &mut Walk<'_, H, C, R>,
        tree_size: u64,
    ) -> Result<(), Fault>
    where
        H: TreeHash,
        C: NodeCache,
        R: FnMut(u64, &mut [u8]) -> Result<(), Fault>,
    {
        if self.levels() == 0
        {
            return Ok(());
        }
        if self.tree_len() != Some(tree_size)
        {
            return Err(Fault::Tree);
        }
        let top = self.levels().saturating_sub(1);
        self.descend(walk, 0, top)
    }

    /// Check `block`, the bytes read for block `index`, against the line:
    /// for a file with a tree, the nodes of its path not kept are read,
    /// checked and kept, top down, and the block's leaf compared with the
    /// one its level-0 node holds; for a file of one block, its SHA-512
    /// compared with the line's.
    ///
    /// # Errors
    ///
    /// [`Fault::Length`] when `block` is not as long as the block `index`
    /// is, or the file has no such block; [`Fault::Hash`] when its leaf or
    /// its SHA-512 is not the line's; [`Fault::Tree`] when a node of its path
    /// does not check; the faults of the read and of the cache.
    pub fn block<'b, H, C, R>(
        &mut self,
        walk: &mut Walk<'_, H, C, R>,
        index: u64,
        block: &'b [u8],
    ) -> Result<Checked<'b>, Fault>
    where
        H: TreeHash,
        C: NodeCache,
        R: FnMut(u64, &mut [u8]) -> Result<(), Fault>,
    {
        let geometry = self.geometry.ok_or(Fault::Length)?;
        if geometry.block_len(index) != Some(block.len())
        {
            return Err(Fault::Length);
        }
        let held = match self.commit
        {
            Commit::Whole(digest) => walk.hash.whole(block) == digest,
            Commit::Root(_) =>
            {
                self.descend(walk, index, 0)?;
                let (node, slot) = stored::parent(index);
                if self.held.first() != Some(&Some(node))
                {
                    return Err(Fault::Tree);
                }
                walk.cache.hash(0, slot) == Some(walk.hash.leaf(&self.salt, block))
            }
        };
        if held
        {
            Ok(Checked { bytes: block })
        }
        else
        {
            Err(Fault::Hash)
        }
    }

    /// Keep the nodes of block `index`'s path from the top down to
    /// `lowest`, each read, checked against its parent kept, or the top
    /// against the root, and kept; a node already kept is not read again.
    fn descend<H, C, R>(
        &mut self,
        walk: &mut Walk<'_, H, C, R>,
        index: u64,
        lowest: u32,
    ) -> Result<(), Fault>
    where
        H: TreeHash,
        C: NodeCache,
        R: FnMut(u64, &mut [u8]) -> Result<(), Fault>,
    {
        let geometry = self.geometry.ok_or(Fault::Length)?;
        let Commit::Root(root) = self.commit
        else
        {
            return Err(Fault::Tree);
        };
        let levels = geometry.levels();
        let mut level = levels;
        // One pass a level, at most MAX_NODE_LEVELS: a bound a model checker
        // sees.
        for _ in 0..MAX_NODE_LEVELS
        {
            if level <= lowest
            {
                break;
            }
            level = level.saturating_sub(1);
            let at = stored::path_node(index, level);
            let slot = usize::try_from(level).map_err(|_| Fault::Tree)?;
            if self.held.get(slot) == Some(&Some(at))
            {
                continue;
            }
            // Forgotten before the read: a node that fails leaves none kept.
            *self.held.get_mut(slot).ok_or(Fault::Tree)? = None;
            let (offset, len) = stored::place(&geometry, level, at).ok_or(Fault::Length)?;
            let node = walk.scratch.get_mut(..len).ok_or(Fault::Memory)?;
            (walk.read)(offset, node)?;
            let node: &[u8] = node;
            let hash = walk.hash.node(&self.salt, node);
            let fits = if level.saturating_add(1) == levels
            {
                walk.hash.root(geometry.length(), &self.salt, &hash) == root
            }
            else
            {
                let (parent, in_parent) = stored::parent(at);
                self.held.get(slot.saturating_add(1)) == Some(&Some(parent))
                    && walk.cache.hash(level.saturating_add(1), in_parent) == Some(hash)
            };
            if !fits
            {
                return Err(Fault::Tree);
            }
            walk.cache.keep(level, node)?;
            *self.held.get_mut(slot).ok_or(Fault::Tree)? = Some(at);
        }
        Ok(())
    }
}

impl SealFile
{
    /// Check `bytes`, the whole of the store's file, against what commits
    /// it: for the seal object, that its body's SHA-512 is the seal hash,
    /// its trailer, the signatures over the body, left to the verifier that
    /// reads it; for a sub-listing, that its SHA-512 is its reference's.
    ///
    /// # Errors
    ///
    /// [`Fault::Length`] when `bytes` is not as long as the file;
    /// [`Fault::Hash`] when the object splits into no body and trailer, or
    /// the hash is not the one that commits the file.
    pub fn check<'b>(&self, bytes: &'b [u8]) -> Result<Checked<'b>, Fault>
    {
        if u64::try_from(bytes.len()).ok() != Some(self.length())
        {
            return Err(Fault::Length);
        }
        let held = match self
        {
            Self::Object { body, .. } => objsig::trailer::split(bytes)
                .is_ok_and(|signed| crypto::sha512(signed.body()) == *body),
            Self::Listing { digest, .. } => crypto::sha512(bytes) == *digest,
        };
        if held
        {
            Ok(Checked { bytes })
        }
        else
        {
            Err(Fault::Hash)
        }
    }
}

/// What the view service hands over: a block whose bytes checked against its
/// line ([`FileCheck::block`]), or a seal file checked against what commits it
/// ([`SealFile::check`]); nothing else makes one. A seal object's trailer is
/// among its bytes unchecked: only its body is committed, by the seal hash.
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

#[cfg(test)]
pub(crate) mod tests
{
    use core::cell::Cell;

    use objsig::app::LineRole;
    use objsig::app::tree::BLOCK_LEN;

    use super::*;

    pub(crate) fn bytes(len: usize, seed: u8) -> Vec<u8>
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

    /// The line a packer writes for `file`.
    pub(crate) fn line_of(file: &[u8], role: LineRole) -> FileLine
    {
        let length = file.len() as u64;
        FileLine {
            path: b"f".to_vec(),
            role,
            length,
            digest: crypto::sha512(file),
            tree: Line::has_tree(length).then(|| tree::tree_root(file).unwrap()),
        }
    }

    /// The tree file a packer writes for `file`.
    pub(crate) fn tree_file(file: &[u8]) -> Vec<u8>
    {
        let geometry = Geometry::new(file.len() as u64).unwrap();
        let mut out =
            alloc::vec![0; usize::try_from(stored::file_len(&geometry).unwrap()).unwrap()];
        stored::write(file, &mut out).unwrap();
        out
    }

    /// A store of one file and its tree file, counting the node reads.
    struct Store
    {
        file: Vec<u8>,
        tree: Vec<u8>,
        reads: Cell<usize>,
    }

    impl Store
    {
        fn new(file: Vec<u8>) -> Self
        {
            let tree = if Line::has_tree(file.len() as u64)
            {
                tree_file(&file)
            }
            else
            {
                Vec::new()
            };
            Self {
                file,
                tree,
                reads: Cell::new(0),
            }
        }

        fn read(&self) -> impl FnMut(u64, &mut [u8]) -> Result<(), Fault> + '_
        {
            |offset, out| {
                self.reads.set(self.reads.get() + 1);
                let at = usize::try_from(offset).unwrap();
                out.copy_from_slice(self.tree.get(at..at + out.len()).ok_or(Fault::Tree)?);
                Ok(())
            }
        }

        /// Open against `line`, then check every block in order: each
        /// block's fault, or the open's.
        fn run(&self, line: &FileLine) -> Result<Vec<Result<(), Fault>>, Fault>
        {
            let mut check = FileCheck::new(line)?;
            let mut cache = HeapCache::default();
            cache.reserve(check.levels())?;
            let mut scratch = [0u8; BLOCK_LEN];
            let mut walk = Walk {
                hash: &Sha512Tree,
                cache: &mut cache,
                read: self.read(),
                scratch: &mut scratch,
            };
            check.open(&mut walk, self.tree.len() as u64)?;
            Ok(self
                .file
                .chunks(BLOCK_LEN)
                .enumerate()
                .map(|(index, block)| {
                    check
                        .block(&mut walk, index as u64, block)
                        .map(|checked| assert_eq!(checked.bytes(), block))
                })
                .collect())
        }
    }

    // Defect caught: a file the packer sealed refused, at a size where the
    // tree's shape changes (one block, a part block, one node, two levels,
    // three), program or data.
    #[test]
    fn every_block_of_a_file_as_sealed_checks()
    {
        for (len, role) in [
            (0, LineRole::Program),
            (100, LineRole::Data),
            (BLOCK_LEN, LineRole::Data),
            (3 * BLOCK_LEN + 100, LineRole::Data),
            (64 * BLOCK_LEN, LineRole::Data),
            (65 * BLOCK_LEN + 1, LineRole::Data),
            (3 * BLOCK_LEN + 100, LineRole::Program),
            (64 * 64 * BLOCK_LEN + 1, LineRole::Data),
        ]
        {
            let store = Store::new(bytes(len, 3));
            let results = store.run(&line_of(&store.file, role)).unwrap();
            assert_eq!(results.len(), len.div_ceil(BLOCK_LEN));
            assert!(results.iter().all(Result::is_ok), "{len}");
        }
    }

    // Defect caught: a block changed after sealing handed over, under a
    // tree or a SHA-512, or its neighbours refused with it.
    #[test]
    fn a_changed_block_alone_is_refused()
    {
        for len in [3 * BLOCK_LEN + 100, 1000]
        {
            let mut store = Store::new(bytes(len, 5));
            let line = line_of(&store.file, LineRole::Data);
            let at = len - 7;
            store.file[at] ^= 1;
            let results = store.run(&line).unwrap();
            for (index, result) in results.iter().enumerate()
            {
                let want = if index == at / BLOCK_LEN
                {
                    Err(Fault::Hash)
                }
                else
                {
                    Ok(())
                };
                assert_eq!(*result, want, "{len} {index}");
            }
        }
    }

    // Defect caught: a node of the tree file changed, at any level, used to
    // check a block, or a tree file of another length opened.
    #[test]
    fn a_changed_node_or_tree_file_is_refused()
    {
        let file = bytes(65 * BLOCK_LEN + 1, 9);
        let line = line_of(&file, LineRole::Data);
        // The top node, at offset 0: the open refuses.
        let mut store = Store::new(file.clone());
        store.tree[5] ^= 1;
        assert_eq!(store.run(&line).unwrap_err(), Fault::Tree);
        // The second level-0 node: its blocks alone are refused.
        let mut store = Store::new(file.clone());
        store.tree[2 * BLOCK_LEN + 70] ^= 1;
        let results = store.run(&line).unwrap();
        assert!(results[..64].iter().all(Result::is_ok));
        assert!(results[64..].iter().all(|r| *r == Err(Fault::Tree)));
        // The padding of a short node is never read.
        let mut store = Store::new(file.clone());
        store.tree[2 * BLOCK_LEN + 200] ^= 1;
        assert!(store.run(&line).unwrap().iter().all(Result::is_ok));
        // A tree file one byte short, or one block long.
        for cut in [1, BLOCK_LEN]
        {
            let mut store = Store::new(file.clone());
            store.tree.truncate(store.tree.len() - cut);
            assert_eq!(store.run(&line).unwrap_err(), Fault::Tree);
        }
        // Two level-0 nodes swapped: each in the other's place.
        let mut store = Store::new(file.clone());
        let (one, two) = store.tree.split_at_mut(2 * BLOCK_LEN);
        one[BLOCK_LEN..].swap_with_slice(&mut two[..BLOCK_LEN]);
        let results = store.run(&line).unwrap();
        assert!(results.iter().all(|r| *r == Err(Fault::Tree)));
    }

    // Defect caught: a node read again for every block, so a sequential read
    // costs a node a block; or a node kept across a refusal.
    #[test]
    fn a_kept_node_is_not_read_again()
    {
        let store = Store::new(bytes(130 * BLOCK_LEN, 1));
        let results = store.run(&line_of(&store.file, LineRole::Data)).unwrap();
        assert!(results.iter().all(Result::is_ok));
        // The top at the open, then each of the three level-0 nodes once.
        assert_eq!(store.reads.get(), 4);
    }

    // Defect caught: a block of another length than its place, or past the
    // file's end, handed over; a line whose tree does not match its length
    // admitted.
    #[test]
    fn a_block_of_another_length_or_line_is_refused()
    {
        let store = Store::new(bytes(2 * BLOCK_LEN + 10, 11));
        let line = line_of(&store.file, LineRole::Data);
        let mut check = FileCheck::new(&line).unwrap();
        let mut cache = HeapCache::default();
        cache.reserve(check.levels()).unwrap();
        let mut scratch = [0u8; BLOCK_LEN];
        let mut walk = Walk {
            hash: &Sha512Tree,
            cache: &mut cache,
            read: store.read(),
            scratch: &mut scratch,
        };
        check.open(&mut walk, store.tree.len() as u64).unwrap();
        let last = &store.file[2 * BLOCK_LEN..];
        assert_eq!(check.block(&mut walk, 1, last).unwrap_err(), Fault::Length);
        assert_eq!(check.block(&mut walk, 3, last).unwrap_err(), Fault::Length);
        assert_eq!(check.block(&mut walk, 2, last).unwrap().bytes(), last);
        let short = Store::new(bytes(100, 1));
        let line = line_of(&short.file, LineRole::Data);
        assert_eq!(
            FileCheck::new(&FileLine {
                tree: Some([0; 64]),
                ..line
            })
            .err(),
            Some(Fault::Tree)
        );
        let long = line_of(&store.file, LineRole::Program);
        assert_eq!(
            FileCheck::new(&FileLine { tree: None, ..long }).err(),
            Some(Fault::Tree)
        );
    }

    /// A seal object: `body` and a trailer of one record over it, its
    /// signature unchecked here.
    fn seal_object(body: &[u8]) -> Vec<u8>
    {
        let signature = [0u8; objsig::trailer::SIGNATURE_LEN];
        let records = [objsig::trailer::RecordSpec {
            signer_key_id: [0; objsig::KEY_ID_LEN],
            attrs: objsig::attrs::Attributes {
                body_len: body.len() as u64,
                security_version: 0,
                roles: objsig::RoleSet::of(&[objsig::Role::App]),
                arch: objsig::Arch::X86_64,
                body_hash: crypto::sha512(body),
                name: b"org.example.app",
            },
            certificates: &[],
            signature: &signature,
        }];
        let mut object = alloc::vec![0u8; 64 * 1024];
        object[..body.len()].copy_from_slice(body);
        let len =
            objsig::trailer::encode_trailer(body, &records, &mut object[body.len()..]).unwrap();
        object.truncate(body.len() + len);
        object
    }

    // Defect caught: a seal object whose body is not the row's served as
    // the seal, one of another length served short or long, or a trailer
    // that does not split taken as one; or a changed trailer refused, which
    // the view service cannot judge and procmgr's verification does.
    #[test]
    fn a_seal_object_checks_by_its_bodys_hash_whatever_its_trailer()
    {
        let body = bytes(5000, 3);
        let object = seal_object(&body);
        let file = SealFile::Object {
            length: object.len() as u64,
            body: crypto::sha512(&body),
        };
        assert_eq!(file.check(&object).unwrap().bytes(), &object[..]);
        let mut changed_body = object.clone();
        changed_body[10] ^= 1;
        assert_eq!(file.check(&changed_body).unwrap_err(), Fault::Hash);
        let mut changed_trailer = object.clone();
        let signature_at = object.len() - objsig::trailer::FOOTER_LEN - 1;
        changed_trailer[signature_at] ^= 1;
        assert_eq!(
            file.check(&changed_trailer).unwrap().bytes(),
            &changed_trailer[..]
        );
        assert_eq!(
            file.check(&object[..object.len() - 1]).unwrap_err(),
            Fault::Length
        );
        let unsplit = bytes(object.len(), 9);
        assert_eq!(file.check(&unsplit).unwrap_err(), Fault::Hash);
    }

    // Defect caught: a sub-listing the store changed served as the one the
    // root references, or one of another length served.
    #[test]
    fn a_sub_listing_checks_by_its_references_hash_and_length()
    {
        let listing = bytes(9000, 5);
        let file = SealFile::Listing {
            index: 0,
            length: listing.len() as u64,
            digest: crypto::sha512(&listing),
        };
        assert_eq!(file.check(&listing).unwrap().bytes(), &listing[..]);
        let mut changed = listing.clone();
        changed[8191] ^= 1;
        assert_eq!(file.check(&changed).unwrap_err(), Fault::Hash);
        assert_eq!(file.check(&listing[1..]).unwrap_err(), Fault::Length);
    }
}

/// The proofs of the walk, on a model hash, which no proof may take for
/// SHA-512 (docs/coding-standards.md § Proof Harnesses): each model hash is
/// a function of its input's first byte and length, so a proof checks the
/// comparisons the walk makes, and the host tests and the property check
/// the same walk on SHA-512.
#[cfg(kani)]
mod proofs
{
    use objsig::app::LineRole;
    use objsig::app::tree::BLOCK_LEN;

    use super::*;

    /// A hash of `tag`, the first byte and the length of `bytes`.
    fn model(tag: u8, bytes: &[u8]) -> Digest
    {
        let mut digest = [0u8; 64];
        let len = bytes.len().to_le_bytes();
        digest[0] = tag;
        digest[1] = bytes.first().copied().unwrap_or(0);
        digest[2] = len[0];
        digest[3] = len[1];
        digest
    }

    struct Model;

    impl TreeHash for Model
    {
        fn whole(&self, bytes: &[u8]) -> Digest
        {
            model(1, bytes)
        }

        fn leaf(&self, _: &Digest, block: &[u8]) -> Digest
        {
            model(2, block)
        }

        fn node(&self, _: &Digest, hashes: &[u8]) -> Digest
        {
            model(3, hashes)
        }

        fn root(&self, length: u64, _: &Digest, top: &Digest) -> Digest
        {
            let mut root = *top;
            root[4] = 4;
            root[5] = length.to_le_bytes()[0];
            root
        }
    }

    /// The bytes a harness gives a node: room for the nodes of 8 hashes,
    /// so a harness's tree reads only nodes that short, and a full node
    /// fails its read (`Fault::Memory`) and serves nothing. A full node of
    /// 4096 bytes, and a symbolic file length, take CBMC past CI's memory
    /// (12 GiB); a node's check does not depend on its length, and the
    /// geometry a length gives is objsig's, host-tested there
    /// (`objsig::app::tree::stored`).
    const NODE_ROOM: usize = 8 * stored::HASH_LEN;

    /// Two levels of nodes kept in arrays.
    struct Slots
    {
        nodes: [[u8; NODE_ROOM]; 2],
        lens: [usize; 2],
    }

    impl NodeCache for Slots
    {
        fn keep(&mut self, level: u32, node: &[u8]) -> Result<(), Fault>
        {
            let at = level as usize;
            self.nodes[at][..node.len()].copy_from_slice(node);
            self.lens[at] = node.len();
            Ok(())
        }

        fn hash(&self, level: u32, slot: usize) -> Option<Digest>
        {
            let at = level as usize;
            hash_at(self.nodes.get(at)?.get(..self.lens[at])?, slot)
        }
    }

    /// The nodes `slots` keeps for block `index` of a file of
    /// `geometry` check up to `root`, and `block` against the leaf they
    /// hold: the path a served block must have.
    fn path_holds(slots: &Slots, geometry: &Geometry, index: u64, root: &Digest, block: &[u8])
    {
        let salt = [0u8; 64];
        let levels = geometry.levels();
        assert!(levels <= 2);
        assert!(slots.hash(0, stored::parent(index).1) == Some(Model.leaf(&salt, block)));
        for level in 0..2
        {
            if level >= levels
            {
                break;
            }
            let at = level as usize;
            let hash = Model.node(&salt, &slots.nodes[at][..slots.lens[at]]);
            if level + 1 == levels
            {
                assert!(Model.root(geometry.length(), &salt, &hash) == *root);
            }
            else
            {
                let slot = stored::parent(stored::path_node(index, level)).1;
                assert!(slots.hash(level + 1, slot) == Some(hash));
            }
        }
    }

    /// A check of a file of `length` bytes under `root`, and its blocks.
    fn setup(length: u64, root: &Digest) -> (Geometry, FileCheck)
    {
        let line = FileLine {
            path: Vec::new(),
            role: LineRole::Data,
            length,
            digest: [0; 64],
            tree: Some(*root),
        };
        (
            Geometry::new(length).unwrap(),
            FileCheck::new(&line).unwrap(),
        )
    }

    /// Any bytes for a node the walk reads: the tree file is the store's.
    fn any_node(_: u64, out: &mut [u8]) -> Result<(), Fault>
    {
        let bytes: [u8; NODE_ROOM] = kani::any();
        out.copy_from_slice(&bytes[..out.len()]);
        Ok(())
    }

    /// Read any block of any length through `check`, and when it is served
    /// show that it is the bytes read, at the length of its place, and that
    /// its path in `slots` checks to `root`.
    fn read_any(
        check: &mut FileCheck,
        walk: &mut Walk<'_, Model, Slots, fn(u64, &mut [u8]) -> Result<(), Fault>>,
        geometry: &Geometry,
        root: &Digest,
    )
    {
        let index: u64 = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= BLOCK_LEN);
        let bytes: [u8; BLOCK_LEN] = kani::any();
        let block = &bytes[..len];
        if let Ok(checked) = check.block(walk, index, block)
        {
            assert!(checked.bytes().as_ptr() == block.as_ptr() && checked.bytes().len() == len);
            assert!(geometry.block_len(index) == Some(len));
            path_holds(walk.cache, geometry, index, root, block);
        }
    }

    /// A block is served only after its path checks to the root: whatever
    /// the tree file holds and whatever bytes are read for a block, a
    /// [`Checked`] block is those bytes at the length of its place, and the
    /// node kept for it hashes to the line's root with the block's leaf in
    /// its slot. The first read of a file of 8 blocks, the last short, one
    /// level of nodes (`NODE_ROOM`), at any block. Unwind 65: the comparison of two 64-byte digests
    /// is a `memcmp` of 64 passes, and once more to leave it, more than any
    /// other loop (the levels' at most `tree::MAX_NODE_LEVELS`, 9).
    #[kani::proof]
    #[kani::unwind(65)]
    #[kani::solver(cadical)]
    fn a_block_is_served_only_after_its_path_checks_to_the_root()
    {
        let length: u64 = 8 * BLOCK_LEN as u64 - 100;
        let root: Digest = kani::any();
        let (geometry, mut check) = setup(length, &root);
        let mut slots = Slots {
            nodes: [[0; NODE_ROOM]; 2],
            lens: [0; 2],
        };
        let mut scratch = [0u8; NODE_ROOM];
        let mut walk = Walk {
            hash: &Model,
            cache: &mut slots,
            read: any_node as fn(u64, &mut [u8]) -> Result<(), Fault>,
            scratch: &mut scratch,
        };
        read_any(&mut check, &mut walk, &geometry, &root);
    }

    /// A block a later read serves, with the nodes an earlier read kept, has
    /// its own path checked to the root: each kept node is used only for a
    /// block whose path it lies on, its parent kept, and a node off that
    /// path, or one a failed read forgot, is read and checked again. A file
    /// of 72 blocks, the last short, two levels of nodes, read at any block
    /// and then at any block again: a block of the first level-0 node, which
    /// is full, fails its node's read (`NODE_ROOM`) and leaves that level
    /// kept by none, and one of the second, of 8 hashes, is served on the
    /// top node kept or read again. Unwind 65, as above.
    #[kani::proof]
    #[kani::unwind(65)]
    #[kani::solver(cadical)]
    fn a_later_block_is_served_only_after_its_own_path_checks()
    {
        let length: u64 = 72 * BLOCK_LEN as u64 - 100;
        let root: Digest = kani::any();
        let (geometry, mut check) = setup(length, &root);
        let mut slots = Slots {
            nodes: [[0; NODE_ROOM]; 2],
            lens: [0; 2],
        };
        let mut scratch = [0u8; NODE_ROOM];
        let mut walk = Walk {
            hash: &Model,
            cache: &mut slots,
            read: any_node as fn(u64, &mut [u8]) -> Result<(), Fault>,
            scratch: &mut scratch,
        };
        let first: u64 = kani::any();
        let bytes: [u8; BLOCK_LEN] = kani::any();
        let _ = check.block(
            &mut walk,
            first,
            &bytes[..geometry.block_len(first).unwrap_or(0)],
        );
        read_any(&mut check, &mut walk, &geometry, &root);
    }

    /// A file of one block is served only when its bytes hash to the line's
    /// SHA-512 and are as long as the line, and no node is read for it.
    #[kani::proof]
    #[kani::unwind(65)]
    #[kani::solver(cadical)]
    fn a_one_block_file_is_served_only_after_its_hash()
    {
        let length: u64 = kani::any();
        kani::assume(length <= BLOCK_LEN as u64);
        let digest: Digest = kani::any();
        let line = FileLine {
            path: Vec::new(),
            role: LineRole::Program,
            length,
            digest,
            tree: None,
        };
        let mut check = FileCheck::new(&line).unwrap();
        let mut slots = Slots {
            nodes: [[0; NODE_ROOM]; 2],
            lens: [0; 2],
        };
        let mut scratch = [0u8; NODE_ROOM];
        let mut walk = Walk {
            hash: &Model,
            cache: &mut slots,
            read: |_: u64, _: &mut [u8]| -> Result<(), Fault> { unreachable!() },
            scratch: &mut scratch,
        };
        assert!(check.open(&mut walk, 0).is_ok());
        let index: u64 = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= BLOCK_LEN);
        let bytes: [u8; BLOCK_LEN] = kani::any();
        let block = &bytes[..len];
        if let Ok(checked) = check.block(&mut walk, index, block)
        {
            assert!(checked.bytes().len() == len && len as u64 == length && index == 0);
            assert!(Model.whole(block) == digest);
        }
    }
}
