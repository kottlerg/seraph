// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/apps/src/index.rs

//! The tree an app's seal names ([`Index`]): a directory for each path that
//! a line's path continues past with a `/`, and a file for each line, held
//! with the lines the files are checked against (docs/signing.md § Seals and
//! Sets).
//!
//! An index is built from the lines of a seal procmgr has verified, so a
//! line's path is a seal path (`objsig::app::ident::is_path`). Each
//! component of a path is an entry's name, which must also be one the
//! namespace protocol carries (`namespace_protocol::validate_name`): a seal
//! that names a path both as a file and as a directory, or twice, or a
//! component the protocol does not carry, builds no index. Node 0 is the
//! app's directory; the others are numbered in the byte order of their
//! paths, so a seal builds the same index each time and a node's number
//! names the same node across a rebuild. A directory lists its entries in
//! the byte order of their names.
//!
//! Beside the lines, the app's directory holds the seal's own files
//! ([`SealFile`]): `seal`, the seal object, and `seal.<i>` for each of its
//! sub-listings, at the names the store keeps them under
//! (`objsig::app::store`). The store's writer refuses a line at one of these
//! names (`objsig::app::store::is_reserved`), but the seal's parser accepts
//! it: a seal that carries one builds no index.

use alloc::vec::Vec;
use core::cmp::Ordering;

use objsig::app::store::{LISTING_PREFIX, SEAL};
use objsig::app::{Line, LineRole};

use crate::Digest;

/// The most lines the seal of an app tree holds (docs/limits.md).
pub const LINES_MAX: usize = 1024;

/// The most nodes an app tree holds, its directory included (docs/limits.md).
pub const NODES_MAX: usize = 4096;

/// A seal's line, owned: one file of the app.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileLine
{
    /// The file's path from the app's directory.
    pub path: Vec<u8>,
    /// The file's role.
    pub role: LineRole,
    /// The file's length in bytes.
    pub length: u64,
    /// The SHA-512 of the file, which salts its hash tree.
    pub digest: Digest,
    /// The root of the file's hash tree, when the line carries one.
    pub tree: Option<Digest>,
}

impl FileLine
{
    /// An owned copy of `line`; `None` when the heap cannot hold its path.
    #[must_use]
    pub fn of(line: &Line<'_>) -> Option<Self>
    {
        let mut path = Vec::new();
        path.try_reserve_exact(line.path.len()).ok()?;
        path.extend_from_slice(line.path);
        Some(Self {
            path,
            role: line.role,
            length: line.length,
            digest: *line.digest,
            tree: line.tree.copied(),
        })
    }
}

/// A file of the seal itself, which an app tree serves at the name the store
/// keeps it under, checked whole against what commits it: the seal object
/// against the seal hash of the view's row, a sub-listing against the root's
/// reference to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealFile
{
    /// The seal object, `seal`: `length` bytes, the body and the trailer,
    /// whose body's SHA-512 is `body`.
    Object
    {
        length: u64, body: Digest
    },
    /// The sub-listing at `index`, `seal.<index>`: `length` bytes whose
    /// SHA-512 is `digest`.
    Listing
    {
        index: u32,
        length: u64,
        digest: Digest,
    },
}

impl SealFile
{
    /// The file's length in bytes.
    #[must_use]
    pub const fn length(&self) -> u64
    {
        match *self
        {
            Self::Object { length, .. } | Self::Listing { length, .. } => length,
        }
    }

    /// The file's name in the app's directory; `None` when the heap cannot
    /// hold it.
    #[must_use]
    pub fn name(&self) -> Option<Vec<u8>>
    {
        let mut name = Vec::new();
        match *self
        {
            Self::Object { .. } =>
            {
                name.try_reserve_exact(SEAL.len()).ok()?;
                name.extend_from_slice(SEAL.as_bytes());
            }
            Self::Listing { index, .. } =>
            {
                // A u32 has at most 10 decimal digits.
                let mut digits = [0u8; 10];
                let mut at = digits.len();
                let mut rest = index;
                loop
                {
                    at = at.checked_sub(1)?;
                    *digits.get_mut(at)? = b'0'.saturating_add(u8::try_from(rest % 10).ok()?);
                    rest /= 10;
                    if rest == 0
                    {
                        break;
                    }
                }
                let digits = digits.get(at..)?;
                name.try_reserve_exact(LISTING_PREFIX.len().saturating_add(digits.len()))
                    .ok()?;
                name.extend_from_slice(LISTING_PREFIX.as_bytes());
                name.extend_from_slice(digits);
            }
        }
        Some(name)
    }
}

/// What a node of an app tree is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind
{
    Dir,
    File,
}

/// Why a seal's lines build no index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IndexError
{
    /// More lines than [`LINES_MAX`], or more nodes than [`NODES_MAX`].
    TooLarge,
    /// Two lines of one path, or a path that is a file and a directory.
    Conflict,
    /// A component of a path that is no name the namespace protocol carries.
    Name,
    /// The heap could not hold the index.
    Memory,
}

/// Why a walk or a listing of an index found nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Miss
{
    /// No such node, or no such entry in the directory.
    NotFound,
    /// The node is a file.
    NotDir,
}

/// What a node holds.
#[derive(Clone, Copy, Debug)]
enum What
{
    /// A directory's entries: `count` node numbers from `first` in
    /// [`Index::entries`].
    Dir
    {
        first: u32, count: u32
    },
    /// A file: its line's place in [`Index::lines`].
    File(u32),
    /// A file of the seal: its place in [`Index::seal_files`].
    Seal(u32),
}

/// What a path of [`node_paths`] names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Leaf
{
    Dir,
    /// A line's file, by its place in the lines.
    Line(u32),
    /// A file of the seal, by its place in the seal's files.
    Seal(u32),
}

impl Leaf
{
    const fn is_file(self) -> bool
    {
        !matches!(self, Self::Dir)
    }
}

/// A node: where its name lies in [`Index::names`], and what it holds.
#[derive(Clone, Copy, Debug)]
struct Node
{
    name_at: u32,
    name_len: u32,
    what: What,
}

/// The tree of one app's seal.
#[derive(Debug)]
pub struct Index
{
    nodes: Vec<Node>,
    /// The entries of every directory, each directory's in a run of its own.
    entries: Vec<u32>,
    /// The names of the nodes, one after another.
    names: Vec<u8>,
    /// The seal's lines, in the byte order of their paths.
    lines: Vec<FileLine>,
    /// The seal's own files, as given to [`Index::build`].
    seal_files: Vec<SealFile>,
}

/// A node's path and what it names.
type NodePath<'a> = (&'a [u8], Leaf);

/// A vector of room for `len` items; `Memory` when the heap cannot hold it.
fn with_room<T>(len: usize) -> Result<Vec<T>, IndexError>
{
    let mut held = Vec::new();
    held.try_reserve_exact(len)
        .map_err(|_| IndexError::Memory)?;
    Ok(held)
}

/// The paths of the nodes of `lines` and of the seal's files named
/// `seal_names`, sorted by path: each directory once, each line's file with
/// its place in `lines`, and each seal file with its place in
/// `seal_names`.
fn node_paths<'a>(
    lines: &'a [FileLine],
    seal_names: &'a [Vec<u8>],
) -> Result<Vec<NodePath<'a>>, IndexError>
{
    let mut paths = with_room(NODES_MAX)?;
    let mut previous: &[u8] = &[];
    for (at, line) in lines.iter().enumerate()
    {
        let place = u32::try_from(at).map_err(|_| IndexError::TooLarge)?;
        let path = line.path.as_slice();
        for (end, _) in path.iter().enumerate().filter(|(_, byte)| **byte == b'/')
        {
            let dir = path.get(..end).unwrap_or_default();
            // The lines under one directory lie together, as the lines are in
            // byte order, so a directory the line before lies under is held.
            let held = previous
                .strip_prefix(dir)
                .is_some_and(|rest| rest.first() == Some(&b'/'));
            if !held
            {
                push_path(&mut paths, dir, Leaf::Dir)?;
            }
        }
        push_path(&mut paths, path, Leaf::Line(place))?;
        previous = path;
    }
    for (at, name) in seal_names.iter().enumerate()
    {
        let place = u32::try_from(at).map_err(|_| IndexError::TooLarge)?;
        push_path(&mut paths, name, Leaf::Seal(place))?;
    }
    // A directory before a file of the same path, which the check below
    // finds as one path of two kinds.
    paths.sort_unstable_by(|a, b| a.0.cmp(b.0).then(a.1.is_file().cmp(&b.1.is_file())));
    let mut unique: Vec<NodePath<'_>> = with_room(paths.len())?;
    for (path, leaf) in paths
    {
        match unique.last()
        {
            Some(&(last, held)) if last == path =>
            {
                if leaf.is_file() || held.is_file()
                {
                    return Err(IndexError::Conflict);
                }
            }
            _ => unique.push((path, leaf)),
        }
    }
    Ok(unique)
}

/// Push `path` to `paths`, which holds room for every node but the app's
/// directory: `TooLarge` past it.
fn push_path<'a>(
    paths: &mut Vec<NodePath<'a>>,
    path: &'a [u8],
    leaf: Leaf,
) -> Result<(), IndexError>
{
    if paths.len() >= NODES_MAX.saturating_sub(1)
    {
        return Err(IndexError::TooLarge);
    }
    paths.push((path, leaf));
    Ok(())
}

/// The name of the node at `path`, and the path of its directory (empty for
/// the app's directory).
fn split(path: &[u8]) -> (&[u8], &[u8])
{
    match path.iter().rposition(|&byte| byte == b'/')
    {
        Some(at) => (
            path.get(at.saturating_add(1)..).unwrap_or_default(),
            path.get(..at).unwrap_or_default(),
        ),
        None => (path, &[]),
    }
}

impl Index
{
    /// The index of a seal whose lines are `lines`, in any order, and whose
    /// own files are `seal_files`.
    ///
    /// # Errors
    ///
    /// As [`IndexError`] says; `Conflict` too for two seal files of one
    /// name, or a line of a seal file's name, which the seal's parser accepts
    /// and only the store's writer refuses.
    pub fn build(mut lines: Vec<FileLine>, seal_files: Vec<SealFile>) -> Result<Self, IndexError>
    {
        if lines.len() > LINES_MAX
        {
            return Err(IndexError::TooLarge);
        }
        lines.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        let mut seal_names: Vec<Vec<u8>> = with_room(seal_files.len())?;
        for file in &seal_files
        {
            seal_names.push(file.name().ok_or(IndexError::Memory)?);
        }
        let paths = node_paths(&lines, &seal_names)?;
        let total = paths.len().saturating_add(1);
        // The directory of each node but the app's, by number: node `n` is
        // `paths[n - 1]`, its directory 0 or one plus that directory's place.
        let mut parents: Vec<(u32, u32)> = with_room(paths.len())?;
        let mut nodes: Vec<Node> = with_room(total)?;
        let mut names = with_room(paths.iter().map(|(path, _)| split(path).0.len()).sum())?;
        nodes.push(Node {
            name_at: 0,
            name_len: 0,
            what: What::Dir { first: 0, count: 0 },
        });
        for (at, &(path, leaf)) in paths.iter().enumerate()
        {
            let (name, dir) = split(path);
            if namespace_protocol::validate_name(name).is_err()
            {
                return Err(IndexError::Name);
            }
            let parent = if dir.is_empty()
            {
                0
            }
            else
            {
                // A directory sorts before a file of its path, and only one of
                // the two is held.
                let place = paths
                    .binary_search_by(|(other, leaf)| {
                        other.cmp(&dir).then(
                            if leaf.is_file()
                            {
                                Ordering::Greater
                            }
                            else
                            {
                                Ordering::Equal
                            },
                        )
                    })
                    .map_err(|_| IndexError::Conflict)?;
                u32::try_from(place.saturating_add(1)).map_err(|_| IndexError::TooLarge)?
            };
            let number = u32::try_from(at.saturating_add(1)).map_err(|_| IndexError::TooLarge)?;
            parents.push((parent, number));
            let name_at = u32::try_from(names.len()).map_err(|_| IndexError::TooLarge)?;
            let name_len = u32::try_from(name.len()).map_err(|_| IndexError::TooLarge)?;
            names.extend_from_slice(name);
            nodes.push(Node {
                name_at,
                name_len,
                what: match leaf
                {
                    Leaf::Line(line) => What::File(line),
                    Leaf::Seal(file) => What::Seal(file),
                    Leaf::Dir => What::Dir { first: 0, count: 0 },
                },
            });
        }
        // By directory, then by number, which is the byte order of the paths,
        // so each directory's entries keep that of their names. In place: a
        // stable sort takes a buffer from the heap, which it cannot refuse.
        parents.sort_unstable();
        let mut entries = with_room(parents.len())?;
        for (at, &(parent, number)) in parents.iter().enumerate()
        {
            let first = u32::try_from(at).map_err(|_| IndexError::TooLarge)?;
            let dir = nodes
                .get_mut(usize::try_from(parent).unwrap_or(usize::MAX))
                .ok_or(IndexError::Conflict)?;
            dir.what = match dir.what
            {
                What::Dir { count: 0, .. } => What::Dir { first, count: 1 },
                What::Dir { first, count } => What::Dir {
                    first,
                    count: count.saturating_add(1),
                },
                What::File(_) | What::Seal(_) => return Err(IndexError::Conflict),
            };
            entries.push(number);
        }
        Ok(Self {
            nodes,
            entries,
            names,
            lines,
            seal_files,
        })
    }

    fn node(&self, node: u32) -> Option<&Node>
    {
        self.nodes.get(usize::try_from(node).ok()?)
    }

    fn name(&self, node: &Node) -> &[u8]
    {
        let at = usize::try_from(node.name_at).unwrap_or(usize::MAX);
        let len = usize::try_from(node.name_len).unwrap_or(0);
        self.names
            .get(at..at.saturating_add(len))
            .unwrap_or_default()
    }

    /// The entries of the directory `dir`, by number.
    fn entries_of(&self, dir: u32) -> Result<&[u32], Miss>
    {
        match self.node(dir).ok_or(Miss::NotFound)?.what
        {
            What::Dir { first, count } =>
            {
                let first = usize::try_from(first).unwrap_or(usize::MAX);
                let count = usize::try_from(count).unwrap_or(0);
                Ok(self
                    .entries
                    .get(first..first.saturating_add(count))
                    .unwrap_or_default())
            }
            What::File(_) | What::Seal(_) => Err(Miss::NotDir),
        }
    }

    /// The nodes the index holds, the app's directory included.
    #[must_use]
    pub fn len(&self) -> usize
    {
        self.nodes.len()
    }

    /// Whether the index holds only the app's directory.
    #[must_use]
    pub fn is_empty(&self) -> bool
    {
        self.nodes.len() <= 1
    }

    /// The kind of `node`; `None` when the index holds no such node.
    #[must_use]
    pub fn kind(&self, node: u32) -> Option<Kind>
    {
        Some(match self.node(node)?.what
        {
            What::Dir { .. } => Kind::Dir,
            What::File(_) | What::Seal(_) => Kind::File,
        })
    }

    /// The line of the file `node`; `None` when it is no file a line
    /// names.
    #[must_use]
    pub fn line(&self, node: u32) -> Option<&FileLine>
    {
        match self.node(node)?.what
        {
            What::File(line) => self.lines.get(usize::try_from(line).ok()?),
            What::Dir { .. } | What::Seal(_) => None,
        }
    }

    /// The seal file `node`; `None` when it is no file of the seal.
    #[must_use]
    pub fn seal_file(&self, node: u32) -> Option<SealFile>
    {
        match self.node(node)?.what
        {
            What::Seal(file) => self.seal_files.get(usize::try_from(file).ok()?).copied(),
            What::Dir { .. } | What::File(_) => None,
        }
    }

    /// The size of `node`: a file's length, 0 for a directory; `None` when
    /// the index holds no such node.
    #[must_use]
    pub fn size(&self, node: u32) -> Option<u64>
    {
        match self.node(node)?.what
        {
            What::Dir { .. } => Some(0),
            What::File(_) => self.line(node).map(|line| line.length),
            What::Seal(_) => self.seal_file(node).map(|file| file.length()),
        }
    }

    /// The entry `name` of the directory `dir`: its node and kind.
    ///
    /// # Errors
    ///
    /// [`Miss::NotDir`] when `dir` is a file, [`Miss::NotFound`] when it
    /// holds no such entry or the index no such node.
    pub fn lookup(&self, dir: u32, name: &[u8]) -> Result<(u32, Kind), Miss>
    {
        let entries = self.entries_of(dir)?;
        let at = entries
            .binary_search_by(|&entry| {
                self.node(entry)
                    .map_or(Ordering::Greater, |node| self.name(node).cmp(name))
            })
            .map_err(|_| Miss::NotFound)?;
        let node = entries.get(at).copied().ok_or(Miss::NotFound)?;
        Ok((node, self.kind(node).ok_or(Miss::NotFound)?))
    }

    /// The entry at `index` of the directory `dir` in name order: its name
    /// and kind, `None` past the last.
    ///
    /// # Errors
    ///
    /// As [`Self::lookup`].
    pub fn entry(&self, dir: u32, index: usize) -> Result<Option<(&[u8], Kind)>, Miss>
    {
        let Some(&node) = self.entries_of(dir)?.get(index)
        else
        {
            return Ok(None);
        };
        let held = self.node(node).ok_or(Miss::NotFound)?;
        Ok(Some((
            self.name(held),
            self.kind(node).ok_or(Miss::NotFound)?,
        )))
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn build(lines: Vec<FileLine>) -> Result<Index, IndexError>
    {
        Index::build(lines, Vec::new())
    }

    fn line(path: &str, length: u64) -> FileLine
    {
        FileLine {
            path: path.as_bytes().to_vec(),
            role: LineRole::Data,
            length,
            digest: [0; 64],
            tree: None,
        }
    }

    fn listing(index: &Index, dir: u32) -> Vec<(Vec<u8>, Kind)>
    {
        (0..)
            .map_while(|at| index.entry(dir, at).unwrap())
            .map(|(name, kind)| (name.to_vec(), kind))
            .collect()
    }

    fn listing_of(index: &Index) -> Vec<(Vec<u8>, Kind)>
    {
        listing(index, 0)
    }

    fn walk(index: &Index, path: &str) -> Result<(u32, Kind), Miss>
    {
        let mut at = (0, Kind::Dir);
        for name in path.split('/')
        {
            at = index.lookup(at.0, name.as_bytes())?;
        }
        Ok(at)
    }

    // Defect caught: a directory listed twice, an entry under the wrong
    // directory, or a listing out of name order.
    #[test]
    fn a_seal_builds_a_directory_for_each_prefix_and_lists_entries_in_name_order()
    {
        let index = build(vec![
            line("share/large", 12_388),
            line("manifest", 90),
            line("share/small", 100),
            line("share/deep/x", 1),
            line("share-x", 2),
        ])
        .unwrap();
        assert_eq!(index.len(), 8);
        let root: Vec<_> = listing(&index, 0);
        assert_eq!(
            root,
            [
                (b"manifest".to_vec(), Kind::File),
                (b"share".to_vec(), Kind::Dir),
                (b"share-x".to_vec(), Kind::File),
            ]
        );
        let (share, _) = walk(&index, "share").unwrap();
        let names: Vec<_> = listing(&index, share).into_iter().map(|(n, _)| n).collect();
        assert_eq!(
            names,
            [b"deep".to_vec(), b"large".to_vec(), b"small".to_vec()]
        );
        let (large, kind) = walk(&index, "share/large").unwrap();
        assert_eq!(kind, Kind::File);
        assert_eq!(index.line(large).unwrap().path, b"share/large");
        assert_eq!(index.size(large), Some(12_388));
        assert_eq!(index.size(share), Some(0));
    }

    // Defect caught: a node numbered by the order the seal lists its lines,
    // so a node cap minted before a rebuild names another file after it.
    #[test]
    fn a_seal_builds_the_same_numbers_whatever_the_order_of_its_lines()
    {
        let a = build(vec![line("b/c", 1), line("a", 2), line("b/d", 3)]).unwrap();
        let b = build(vec![line("b/d", 3), line("b/c", 1), line("a", 2)]).unwrap();
        for path in ["a", "b", "b/c", "b/d"]
        {
            assert_eq!(walk(&a, path), walk(&b, path));
        }
    }

    // Defect caught: a name the seal does not hold found, or a walk through a
    // file taken as a directory.
    #[test]
    fn a_walk_finds_only_what_the_seal_names()
    {
        let index = build(vec![line("share/small", 100)]).unwrap();
        assert_eq!(walk(&index, "share/extra"), Err(Miss::NotFound));
        assert_eq!(walk(&index, "shar"), Err(Miss::NotFound));
        assert_eq!(walk(&index, "share/small/x"), Err(Miss::NotDir));
        assert_eq!(index.entry(9, 0), Err(Miss::NotFound));
        let (small, _) = walk(&index, "share/small").unwrap();
        assert_eq!(index.entry(small, 0), Err(Miss::NotDir));
        assert_eq!(index.entry(0, 1), Ok(None));
    }

    // Defect caught: a seal naming one path as a file and a directory, or
    // twice, served as a tree that hides one of them.
    #[test]
    fn a_path_named_as_two_nodes_builds_no_index()
    {
        for lines in [
            vec![line("a", 1), line("a/b", 1)],
            vec![line("a/b", 1), line("a", 1)],
            vec![line("a/b", 1), line("a-c", 1), line("a", 1)],
            vec![line("a", 1), line("a", 2)],
        ]
        {
            assert_eq!(build(lines).unwrap_err(), IndexError::Conflict);
        }
    }

    // Defect caught: a component the namespace protocol refuses served as a
    // name no walk can reach, or past the bounds an index holds.
    #[test]
    fn a_seal_past_the_bounds_or_with_a_name_the_protocol_refuses_builds_no_index()
    {
        assert_eq!(
            build(vec![line("a/../b", 1)]).unwrap_err(),
            IndexError::Name
        );
        let many = (0..=LINES_MAX).map(|n| line(&format!("f{n}"), 1)).collect();
        assert_eq!(build(many).unwrap_err(), IndexError::TooLarge);
        let deep = (0..LINES_MAX)
            .map(|n| line(&format!("d{n}/e/f/g/h/x"), 1))
            .collect();
        assert_eq!(build(deep).unwrap_err(), IndexError::TooLarge);
        let fits = (0..LINES_MAX)
            .map(|n| line(&format!("d/f{n}"), 1))
            .collect();
        assert_eq!(build(fits).unwrap().len(), LINES_MAX + 2);
    }

    // Defect caught: an empty seal's directory refused, so an app of no file
    // but its manifest cannot be listed.
    #[test]
    fn a_seal_of_no_line_builds_an_empty_directory()
    {
        let index = build(Vec::new()).unwrap();
        assert!(index.is_empty());
        assert_eq!(index.entry(0, 0), Ok(None));
        assert_eq!(index.kind(0), Some(Kind::Dir));
    }

    // Defect caught: the seal's own files missing from the app's directory,
    // so a create from a view tree finds no seal, or a sub-listing named
    // other than the store names it, or served at another length.
    #[test]
    fn the_seal_and_its_sub_listings_are_files_of_the_apps_directory()
    {
        let object = SealFile::Object {
            length: 900,
            body: [1; 64],
        };
        let listing = SealFile::Listing {
            index: 12,
            length: 70,
            digest: [2; 64],
        };
        let index = Index::build(
            vec![line("bin/run", 5), line("manifest", 90)],
            vec![object, listing],
        )
        .unwrap();
        assert_eq!(
            listing_of(&index),
            [
                (b"bin".to_vec(), Kind::Dir),
                (b"manifest".to_vec(), Kind::File),
                (b"seal".to_vec(), Kind::File),
                (b"seal.12".to_vec(), Kind::File),
            ]
        );
        let (seal, _) = walk(&index, "seal").unwrap();
        assert_eq!(index.seal_file(seal), Some(object));
        assert_eq!(index.line(seal), None);
        assert_eq!(index.size(seal), Some(900));
        let (sub, _) = walk(&index, "seal.12").unwrap();
        assert_eq!(index.seal_file(sub), Some(listing));
        assert_eq!(index.size(sub), Some(70));
        let (run, _) = walk(&index, "bin/run").unwrap();
        assert_eq!(index.seal_file(run), None);
        assert_eq!(walk(&index, "seal/x"), Err(Miss::NotDir));
    }

    // Defect caught: a line at a seal file's name served in place of the
    // seal, or beside it under one name.
    #[test]
    fn a_line_at_a_seal_files_name_builds_no_index()
    {
        let object = SealFile::Object {
            length: 1,
            body: [0; 64],
        };
        for lines in [vec![line("seal", 1)], vec![line("seal/x", 1)]]
        {
            assert_eq!(
                Index::build(lines, vec![object]).unwrap_err(),
                IndexError::Conflict
            );
        }
        assert_eq!(
            Index::build(Vec::new(), vec![object, object]).unwrap_err(),
            IndexError::Conflict
        );
    }
}
