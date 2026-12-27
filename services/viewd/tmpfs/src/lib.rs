// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/tmpfs/src/lib.rs

//! The trees of the view service's tmpfs backend, as pure host-tested logic
//! (services/viewd/docs/tmpfs.md).
//!
//! A [`Tree`] is one tree of directories, files and rendezvous nodes
//! (sockets and FIFOs) held in memory: the
//! session scratch (`/temp`), the rendezvous tree (`/runtime`), a job's
//! scratch (`/scratch`), and the owner storage of a `persist = none`
//! profile. Every word a tree holds lies in pages a [`Source`] grants it,
//! which the view service charges to the tree's memmgr node: its node
//! records in a paged array (`fs_session::paged::PagedWords`), a file's
//! data in whole data pages, a file's map of them in index pages, and a
//! rendezvous node's kernel objects in the pages its [`Object`] holds. The
//! tree takes no heap; what the ended trees of an id leave the next one of it
//! ([`Generations`]) does.
//!
//! The tree serves the operations of the fs-driver protocol that do not
//! depend on the session machinery: a lookup, a listing by index, a stat, a
//! create, a remove, a rename within one directory, a read, a write and a
//! truncate, each by a [`NodeRef`] that names a node of one tree under a
//! generation, and keeps a rendezvous node's [`Object`], which the source
//! makes and destroys. The rules:
//!
//! - **Names.** An entry's name is one `namespace_protocol::validate_name`
//!   takes; a directory holds a name at most once.
//! - **Ids.** A node is named by its tree, its slot and the slot's
//!   generation. A removed node's slot takes the next generation, so a
//!   reference to it resolves to nothing, and a slot whose generation is spent
//!   is never used again: no reference ever names a node it did not name when
//!   it was made. A tree that takes the id of one that ended starts each slot
//!   at the generation the ended tree's next node in it would have taken
//!   ([`Tree::end`], [`Source::first_generation`]), so the rule holds
//!   across the trees of one id. It passes over a slot an earlier tree spent
//!   and holds no record for it, so it pays for its own nodes alone.
//! - **Bounds.** A tree holds at most [`Bounds::nodes`] nodes and
//!   [`Bounds::pages`] pages, its record, index, data and object pages
//!   together; a
//!   create past the first is refused [`Error::TooManyNodes`], a page past
//!   the second [`Error::NoSpace`], and a page the source refuses
//!   [`Error::Refused`].
//! - **Files.** A file reads as the bytes written to it, and as zeros where
//!   no write reached below its size; no page is held past its end. A refused
//!   write or truncate leaves the file's bytes and size as they were.
//! - **Rendezvous nodes.** A socket or a FIFO holds the object the source
//!   made for it from the node's make to its remove, which gives the object
//!   back; a renew swaps it for a new one. Its stat reads size 0.
//!
//! Beside the trees, [`session_pages`] and [`index_pages`] size the windows
//! the endpoints' sessions are mapped in.
//!
//! Nothing here makes a syscall: the source maps and gives back the pages,
//! and makes and destroys the objects.

#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod data;
mod generations;
mod node;
#[cfg(test)]
mod test_source;
mod tree;
mod window;

pub use data::{FILE_PAGES_MAX, PAGE_BYTES};
pub use generations::Generations;
pub use tree::Tree;
pub use window::{SESSION_WINDOW_PAGES_MAX, index_pages, session_pages};

use fs_session::paged::PageSource;

/// The most nodes one tree holds, its root included, and the slots it takes
/// them from: a slot is 16 bits, and the highest is none, since a record links
/// another by its place plus one in 16 bits, 0 being no link.
pub const NODES_MAX: u32 = (1 << 16) - 1;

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
    /// A socket: an endpoint its binder receives on.
    Socket,
    /// A FIFO: a pipe of one ring.
    Fifo,
}

impl Kind
{
    /// The pages the [`Object`] of a node of the kind holds: a socket's
    /// endpoint page; a FIFO's page of notifications and its ring page; none
    /// for a directory or a file.
    #[must_use]
    pub const fn object_pages(self) -> u32
    {
        match self
        {
            Self::Dir | Self::File => 0,
            Self::Socket => 1,
            Self::Fifo => 2,
        }
    }

    /// Whether a node of the kind is a rendezvous node: a socket or a FIFO.
    #[must_use]
    pub const fn is_rendezvous(self) -> bool
    {
        self.object_pages() != 0
    }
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
    /// A file operation on a socket or a FIFO, or a rendezvous operation on
    /// a node that is neither.
    WrongKind,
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
    /// Pages held at most: record, index, data and object pages.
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
    /// The node's slot.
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
    /// A file's size in bytes; a directory's entries; 0 for a socket or a
    /// FIFO.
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

/// The words a rendezvous node keeps of its [`Object`].
pub const OBJECT_WORDS: usize = 7;

/// The kernel objects of a socket or a FIFO, as the [`Source`] made them:
/// the source's own words, which the tree keeps in the node's record and
/// hands back unchanged, holding [`Kind::object_pages`] pages of the
/// node's kind.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub struct Object
{
    /// The source's words.
    pub words: [u64; OBJECT_WORDS],
}

/// The pages a tree is kept in: record and index pages, of which the source
/// keeps the head words for itself (`PageSource`); data pages, whole pages
/// whose two words the source gives with each; and the objects of
/// rendezvous nodes.
pub trait Source: PageSource
{
    /// A data page, every byte zero, mapped; `None` when the source's memory
    /// refused it.
    fn take_data(&mut self) -> Option<DataPage>;

    /// Give back `page`, which [`Self::take_data`] granted; the tree reaches
    /// it no more.
    fn give_data(&mut self, page: DataPage);

    /// The object of a new rendezvous node of `kind`, holding
    /// [`Kind::object_pages`] pages; `None` when the source's memory refused
    /// it, having taken nothing.
    fn take_object(&mut self, kind: Kind) -> Option<Object>;

    /// Give back `object`, which [`Self::take_object`] made for `kind`; the
    /// tree reaches it no more.
    fn give_object(&mut self, kind: Kind, object: Object);

    /// The generation slot `slot` takes when the tree takes it first; `None`
    /// for a spent slot, which the tree never uses. A tree whose id an
    /// earlier tree had answers what [`Tree::end`] reported of that tree, so
    /// each slot starts above every generation the earlier tree gave it and
    /// no reference to the earlier tree names a node of this one. `Some(0)`
    /// by default, for an id no earlier tree had.
    fn first_generation(&self, slot: u16) -> Option<u16>
    {
        let _ = slot;
        Some(0)
    }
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
