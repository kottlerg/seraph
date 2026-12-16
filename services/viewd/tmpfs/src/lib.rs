// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/tmpfs/src/lib.rs

//! The trees of the view service's tmpfs backend, as pure host-tested logic
//! (services/viewd/docs/tmpfs.md).
//!
//! A [`Tree`] is one tree of directories and files held in memory: the
//! session scratch (`/temp`), the rendezvous tree (`/runtime`), a job's
//! scratch (`/scratch`), and the owner storage of a `persist = none`
//! profile. Every word a tree holds lies in pages a [`Source`] grants it,
//! which the view service charges to the tree's memmgr node: its node
//! records in a paged array (`fs_session::paged::PagedWords`), a file's
//! data in whole data pages, and a file's map of them in index pages. The
//! tree takes no heap.
//!
//! The tree serves the operations of the fs-driver protocol that do not
//! depend on the session machinery: a lookup, a listing by index, a stat, a
//! create, a remove, a rename within one directory, a read, a write and a
//! truncate, each by a [`NodeRef`] that names a node of one tree under a
//! generation. The rules:
//!
//! - **Names.** An entry's name is one `namespace_protocol::validate_name`
//!   takes; a directory holds a name at most once.
//! - **Ids.** A node is named by its tree, its slot and the slot's
//!   generation. A removed node's slot takes the next generation, so a
//!   reference to it resolves to nothing, and a slot whose generation is spent
//!   is never used again: no reference ever names a node it did not name when
//!   it was made.
//! - **Bounds.** A tree holds at most [`Bounds::nodes`] nodes and
//!   [`Bounds::pages`] pages, its record, index and data pages together; a
//!   create past the first is refused [`Error::TooManyNodes`], a page past
//!   the second [`Error::NoSpace`], and a page the source refuses
//!   [`Error::Refused`].
//! - **Files.** A file reads as the bytes written to it, and as zeros where
//!   no write reached below its size; no page is held past its end. A refused
//!   write or truncate leaves the file's bytes and size as they were.
//!
//! Nothing here makes a syscall: the source maps and gives back the pages.

#![cfg_attr(not(test), no_std)]

mod data;
mod node;
#[cfg(test)]
mod test_source;
mod tree;

pub use data::{FILE_PAGES_MAX, PAGE_BYTES};
pub use tree::Tree;

use fs_session::paged::PageSource;

/// The most nodes one tree holds, its root included: a slot is 16 bits.
pub const NODES_MAX: u32 = 1 << 16;

/// The longest name an entry takes (`namespace_protocol::MAX_NAME_LEN`).
pub const NAME_MAX: usize = namespace_protocol::MAX_NAME_LEN;

/// What a node is.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Kind
{
    /// A directory of entries.
    Dir,
    /// A file of bytes.
    File,
}

/// A refusal of a tree operation.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub enum Error
{
    /// The reference names no live node of the tree: another tree's, or one
    /// removed since.
    Stale,
    /// The directory holds no entry of the name.
    NotFound,
    /// The directory holds an entry of the name already.
    Exists,
    /// A directory operation on a node that is not a directory.
    NotDir,
    /// A file operation on a directory.
    IsDir,
    /// A remove of a directory that holds entries.
    NotEmpty,
    /// A name `namespace_protocol::validate_name` refuses.
    InvalidName,
    /// The tree holds [`Bounds::nodes`] nodes, or no slot is left.
    TooManyNodes,
    /// The tree holds [`Bounds::pages`] pages, or the file would pass
    /// [`FILE_PAGES_MAX`] pages.
    NoSpace,
    /// The source refused a page; the source knows why.
    Refused,
}

/// The bounds of one tree.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct Bounds
{
    /// Nodes held at most, the root included; at most [`NODES_MAX`].
    pub nodes: u32,
    /// Pages held at most: record, index and data pages.
    pub pages: u32,
}

/// One node of one tree, under the generation of its slot. Packs into a
/// `namespace_protocol::NodeId`'s 40 bits: the slot in bits 0 to 15, the
/// generation in bits 16 to 31, the tree in bits 32 to 39.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct NodeRef
{
    /// The tree.
    pub tree: u8,
    /// The slot of the node's record.
    pub slot: u16,
    /// The slot's generation when the node was made.
    pub generation: u16,
}

impl NodeRef
{
    /// The reference as a 40-bit node id.
    #[must_use]
    pub const fn pack(self) -> u64
    {
        let (tree, generation, slot) = (self.tree as u64, self.generation as u64, self.slot as u64);
        (tree << 32) | (generation << 16) | slot
    }

    /// The reference `raw` packs; `None` when a bit past bit 39 is set.
    #[must_use]
    pub const fn unpack(raw: u64) -> Option<Self>
    {
        if raw >> 40 != 0
        {
            return None;
        }
        let (tree, slot, generation) = (
            ((raw >> 32) & 0xFF) as u8,
            (raw & 0xFFFF) as u16,
            ((raw >> 16) & 0xFFFF) as u16,
        );
        Some(Self {
            tree,
            slot,
            generation,
        })
    }
}

/// What a stat of a node reads.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct Stat
{
    /// What the node is.
    pub kind: Kind,
    /// A file's size in bytes; a directory's entries.
    pub size: u64,
}

/// One entry of a directory's listing.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct Entry
{
    name: [u8; NAME_MAX],
    len: u8,
    /// What the entry is.
    pub kind: Kind,
}

impl Entry
{
    /// The entry's name.
    #[must_use]
    pub fn name(&self) -> &[u8]
    {
        self.name.get(..usize::from(self.len)).unwrap_or_default()
    }
}

/// One data page a [`Source`] granted: its number in the source's store,
/// and two words the source keeps with it (what it needs to give it back),
/// which the tree stores beside the number and hands back unchanged.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct DataPage
{
    /// The page's number in the source's [`fs_session::page::PageStore`].
    pub no: u32,
    /// The source's own words.
    pub words: [u64; 2],
}

/// The pages a tree is kept in: record and index pages, of which the source
/// keeps the head words for itself (`PageSource`), and data pages, whole
/// pages whose two words the source gives with each.
pub trait Source: PageSource
{
    /// A data page, every byte zero, mapped; `None` when the source's memory
    /// refused it.
    fn take_data(&mut self) -> Option<DataPage>;

    /// Give back `page`, which [`Self::take_data`] granted; the tree reaches
    /// it no more.
    fn give_data(&mut self, page: DataPage);
}

#[cfg(test)]
mod tests
{
    use super::NodeRef;

    #[test]
    fn a_reference_packs_into_forty_bits_and_back()
    {
        let r = NodeRef {
            tree: 0xFF,
            slot: 0xFFFF,
            generation: 0xFFFF,
        };
        assert_eq!(r.pack(), (1 << 40) - 1);
        assert_eq!(NodeRef::unpack(r.pack()), Some(r));
        assert_eq!(NodeRef::unpack(1 << 40), None);
    }
}

#[cfg(kani)]
mod proofs
{
    use super::NodeRef;

    /// Every reference packs into 40 bits and unpacks to itself, and every
    /// 40-bit id unpacks to the reference that packs to it. Loop-free.
    #[kani::proof]
    fn a_reference_round_trips()
    {
        let r = NodeRef {
            tree: kani::any(),
            slot: kani::any(),
            generation: kani::any(),
        };
        assert!(r.pack() >> 40 == 0);
        assert_eq!(NodeRef::unpack(r.pack()), Some(r));
        let raw: u64 = kani::any();
        match NodeRef::unpack(raw)
        {
            Some(r) => assert_eq!(r.pack(), raw),
            None => assert!(raw >> 40 != 0),
        }
    }
}
