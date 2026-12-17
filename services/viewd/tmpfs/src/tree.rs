// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/tmpfs/src/tree.rs

//! [`Tree`]: one tree's nodes, their records, and the operations on them.
//!
//! A directory lists its entries in a doubly linked list of sibling records,
//! in the order they were made: a create appends, so a listing by index sees
//! each entry it has not reached at the same index, and a remove unlinks.
//! The directory keeps a cursor at the entry it listed last, so a listing in
//! order reads each entry once; a remove resets it. A lookup walks the list,
//! comparing each name's hash first.

use fs_session::page::{Page, PageStore};
use fs_session::paged::PagedWords;

use crate::data::{
    INDEX_ENTRIES, PAGE_BYTES, TOP_ENTRIES, copy_in, copy_out, depth_for, index_slot, locate,
    set_index_slot, set_top_entry, slot_page, slot_words, top_entry, top_page, top_word, zero_from,
};
use crate::node::{self, NODE_WORDS};
use crate::{
    Bounds, DataPage, Entry, Error, Kind, NAME_MAX, NODES_MAX, NodeRef, Object, Source, Stat,
};

/// The pages a file of `bytes` bytes spans; `usize::MAX` past the address
/// space, which no map holds.
fn pages_of(bytes: u64) -> usize
{
    usize::try_from(bytes.div_ceil(PAGE_BYTES as u64)).unwrap_or(usize::MAX)
}

/// The page `no` of `src`.
fn page<S: PageStore>(src: &S, no: u32) -> Result<&Page, Error>
{
    src.page(no).ok_or(Error::Stale)
}

/// Mutable access to page `no` of `src`.
fn page_mut<S: PageStore>(src: &mut S, no: u32) -> Result<&mut Page, Error>
{
    src.page_mut(no).ok_or(Error::Stale)
}

/// One tree of directories and files (crate docs).
pub struct Tree
{
    /// The tree's number, in each of its references.
    id: u8,
    bounds: Bounds,
    /// The node records, by slot.
    records: PagedWords,
    /// Slots ever taken: each slot below it is live, free or retired.
    slots: u32,
    /// The first free slot, whose record links the next.
    free: Option<u16>,
    /// Live nodes, the root included.
    nodes: u32,
    /// Pages beside the record pages: the files' index, top and data pages,
    /// and the pages of the rendezvous nodes' objects.
    map_pages: u32,
    /// The root, once [`Self::init`] made it.
    root: NodeRef,
}

impl Tree
{
    /// A tree numbered `id` held within `bounds`; it holds no node until
    /// [`Self::init`] makes its root.
    #[must_use]
    pub const fn new(id: u8, bounds: Bounds) -> Self
    {
        Self {
            id,
            bounds,
            records: PagedWords::new(NODE_WORDS),
            slots: 0,
            free: None,
            nodes: 0,
            map_pages: 0,
            root: NodeRef {
                tree: id,
                slot: 0,
                generation: 0,
            },
        }
    }

    /// Make the tree's root, an empty directory, in the first slot the
    /// source does not answer spent; its reference.
    ///
    /// # Errors
    ///
    /// [`Error::NoSpace`] when the bounds hold no node or no page,
    /// [`Error::Refused`] when the source refuses the first record page,
    /// [`Error::TooManyNodes`] when every slot is spent, and
    /// [`Error::Exists`] when the root is made already.
    pub fn init<S: Source>(&mut self, src: &mut S) -> Result<NodeRef, Error>
    {
        if self.slots != 0
        {
            return Err(Error::Exists);
        }
        if self.bounds.nodes == 0
        {
            return Err(Error::NoSpace);
        }
        let slot = self.take_slot(src)?;
        let generation = node::generation(self.rec(src, slot)?);
        node::make(self.rec_mut(src, slot)?, Kind::Dir, b"", slot, generation);
        self.nodes = 1;
        self.root = NodeRef {
            tree: self.id,
            slot,
            generation,
        };
        Ok(self.root)
    }

    /// The reference of the tree's root.
    #[must_use]
    pub const fn root(&self) -> NodeRef
    {
        self.root
    }

    /// The tree's number.
    #[must_use]
    pub const fn id(&self) -> u8
    {
        self.id
    }

    /// Live nodes, the root included.
    #[must_use]
    pub const fn nodes(&self) -> u32
    {
        self.nodes
    }

    /// Pages the tree holds: its record pages, its files' index, top and
    /// data pages, and its rendezvous nodes' object pages.
    #[must_use]
    pub fn pages_held(&self) -> u32
    {
        u32::try_from(self.records.pages_held())
            .unwrap_or(u32::MAX)
            .saturating_add(self.map_pages)
    }

    /// The stat of `node`.
    ///
    /// # Errors
    ///
    /// [`Error::Stale`] when `node` names no live node of the tree.
    pub fn stat<S: PageStore>(&self, src: &S, node: NodeRef) -> Result<Stat, Error>
    {
        let (slot, kind) = self.live(src, node)?;
        let size = if kind.is_rendezvous()
        {
            0
        }
        else
        {
            node::size(self.rec(src, slot)?)
        };
        Ok(Stat { kind, size })
    }

    /// The entry `name` of directory `dir`: its reference and kind.
    ///
    /// # Errors
    ///
    /// [`Error::Stale`] when `dir` names no live node, [`Error::NotDir`]
    /// when it names a file, and [`Error::NotFound`] when it holds no entry
    /// of the name.
    pub fn lookup<S: PageStore>(
        &self,
        src: &S,
        dir: NodeRef,
        name: &[u8],
    ) -> Result<(NodeRef, Kind), Error>
    {
        let d = self.dir(src, dir)?;
        let slot = self.find(src, d, name)?.ok_or(Error::NotFound)?;
        let rec = self.rec(src, slot)?;
        let kind = node::kind(rec).ok_or(Error::Stale)?;
        Ok((self.reference(slot, rec), kind))
    }

    /// The entry at index `idx` of directory `dir`'s listing, in the order
    /// its entries were made; `None` past the last.
    ///
    /// # Errors
    ///
    /// [`Error::Stale`] and [`Error::NotDir`] as for [`Self::lookup`].
    pub fn entry<S: PageStore>(
        &self,
        src: &mut S,
        dir: NodeRef,
        idx: u32,
    ) -> Result<Option<Entry>, Error>
    {
        let d = self.dir(src, dir)?;
        let rec = self.rec(src, d)?;
        if u64::from(idx) >= node::size(rec)
        {
            return Ok(None);
        }
        let (mut i, mut at) = match node::cursor(rec)
        {
            Some((at_idx, slot)) if at_idx <= idx => (at_idx, Some(slot)),
            Some(_) | None => (0, node::first(rec)),
        };
        while i < idx
        {
            let slot = at.ok_or(Error::Stale)?;
            at = node::next(self.rec(src, slot)?);
            i = i.saturating_add(1);
        }
        let slot = at.ok_or(Error::Stale)?;
        let rec = self.rec(src, slot)?;
        let mut entry = Entry {
            name: [0; NAME_MAX],
            len: 0,
            kind: node::kind(rec).ok_or(Error::Stale)?,
        };
        entry.len = node::name_into(rec, &mut entry.name);
        node::set_cursor(self.rec_mut(src, d)?, Some((idx, slot)));
        Ok(Some(entry))
    }

    /// Make an entry `name` of `kind` in directory `dir`, empty, a socket or
    /// a FIFO with the object the source makes for it; its reference.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidName`] for a name `namespace_protocol::validate_name`
    /// refuses; [`Error::Stale`] and [`Error::NotDir`] as for
    /// [`Self::lookup`]; [`Error::Exists`] when `dir` holds the name;
    /// [`Error::TooManyNodes`] at [`Bounds::nodes`] or with no slot left;
    /// [`Error::NoSpace`] and [`Error::Refused`] when a record page or an
    /// object is needed and the bound or the source refuses it. A refusal
    /// changes nothing.
    pub fn create<S: Source>(
        &mut self,
        src: &mut S,
        dir: NodeRef,
        name: &[u8],
        kind: Kind,
    ) -> Result<NodeRef, Error>
    {
        namespace_protocol::validate_name(name).map_err(|_| Error::InvalidName)?;
        let d = self.dir(src, dir)?;
        if self.find(src, d, name)?.is_some()
        {
            return Err(Error::Exists);
        }
        if self.nodes >= self.bounds.nodes.min(NODES_MAX)
        {
            return Err(Error::TooManyNodes);
        }
        let object = self.take_object(src, kind)?;
        let slot = match self.take_slot(src)
        {
            Ok(slot) => slot,
            Err(e) =>
            {
                if let Some(object) = object
                {
                    self.give_object(src, kind, object);
                }
                return Err(e);
            }
        };
        let generation = node::generation(self.rec(src, slot)?);
        let last = node::last(self.rec(src, d)?);
        let rec = self.rec_mut(src, slot)?;
        node::make(rec, kind, name, d, generation);
        if let Some(object) = object
        {
            node::set_object(rec, object);
        }
        node::set_prev(rec, last);
        match last
        {
            Some(l) => node::set_next(self.rec_mut(src, l)?, Some(slot)),
            None => node::set_first(self.rec_mut(src, d)?, Some(slot)),
        }
        let drec = self.rec_mut(src, d)?;
        node::set_last(drec, Some(slot));
        node::set_size(drec, node::size(drec).saturating_add(1));
        self.nodes = self.nodes.saturating_add(1);
        Ok(NodeRef {
            tree: self.id,
            slot,
            generation,
        })
    }

    /// Remove the entry `name` of directory `dir`, a file, a socket, a FIFO
    /// or an empty directory, giving back a file's pages and a rendezvous
    /// node's object; the removed node's reference, which names nothing from
    /// then on.
    ///
    /// # Errors
    ///
    /// [`Error::Stale`] and [`Error::NotDir`] as for [`Self::lookup`];
    /// [`Error::NotFound`] when `dir` holds no entry of the name; and
    /// [`Error::NotEmpty`] for a directory that holds entries. A refusal
    /// changes nothing.
    pub fn remove<S: Source>(
        &mut self,
        src: &mut S,
        dir: NodeRef,
        name: &[u8],
    ) -> Result<NodeRef, Error>
    {
        let d = self.dir(src, dir)?;
        let slot = self.find(src, d, name)?.ok_or(Error::NotFound)?;
        let rec = self.rec(src, slot)?;
        let removed = self.reference(slot, rec);
        let kind = node::kind(rec).ok_or(Error::Stale)?;
        let object = node::object(rec);
        match kind
        {
            Kind::Dir if node::size(rec) != 0 => return Err(Error::NotEmpty),
            Kind::Dir | Kind::Socket | Kind::Fifo =>
            {}
            Kind::File => self.trim(src, slot, 0)?,
        }
        self.unlink(src, d, slot)?;
        self.free_slot(src, slot, removed.generation)?;
        self.nodes = self.nodes.saturating_sub(1);
        if kind.is_rendezvous()
        {
            self.give_object(src, kind, object);
        }
        Ok(removed)
    }

    /// Rename the entry `from` of directory `dir` to `to`, which it must
    /// not hold; the entry keeps its node and its place in the listing.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidName`] when either name is refused by
    /// `namespace_protocol::validate_name`; [`Error::Stale`] and
    /// [`Error::NotDir`] as for [`Self::lookup`]; [`Error::NotFound`] when
    /// `dir` holds no `from`; and [`Error::Exists`] when it holds `to`,
    /// `from` itself included. A refusal changes nothing.
    pub fn rename<S: PageStore>(
        &self,
        src: &mut S,
        dir: NodeRef,
        from: &[u8],
        to: &[u8],
    ) -> Result<(), Error>
    {
        namespace_protocol::validate_name(from).map_err(|_| Error::InvalidName)?;
        namespace_protocol::validate_name(to).map_err(|_| Error::InvalidName)?;
        let d = self.dir(src, dir)?;
        let slot = self.find(src, d, from)?.ok_or(Error::NotFound)?;
        if self.find(src, d, to)?.is_some()
        {
            return Err(Error::Exists);
        }
        node::set_name(self.rec_mut(src, slot)?, to);
        Ok(())
    }

    /// Read file `file` from byte `offset` into `out`, up to its end;
    /// the bytes read. A hole reads as zeros.
    ///
    /// # Errors
    ///
    /// [`Error::Stale`] when `file` names no live node, and
    /// [`Error::IsDir`] when it names a directory.
    pub fn read<S: PageStore>(
        &self,
        src: &S,
        file: NodeRef,
        offset: u64,
        out: &mut [u8],
    ) -> Result<usize, Error>
    {
        let f = self.file(src, file)?;
        let size = node::size(self.rec(src, f)?);
        let Some(left) = size.checked_sub(offset).filter(|&left| left != 0)
        else
        {
            return Ok(0);
        };
        let n = out.len().min(usize::try_from(left).unwrap_or(usize::MAX));
        let mut done = 0usize;
        while done < n
        {
            let (k, at, chunk) = span(offset, done, n)?;
            let dst = out
                .get_mut(done..done.saturating_add(chunk))
                .ok_or(Error::Stale)?;
            match self.page_at(src, f, k)?
            {
                Some(p) => copy_out(page(src, p.no)?, at, dst),
                None => dst.fill(0),
            }
            done = done.saturating_add(chunk);
        }
        Ok(n)
    }

    /// Write `bytes` into file `file` from byte `offset`, taking the pages
    /// the write reaches; the file grows to the write's end when it ends
    /// short of it, and the bytes between the old end and `offset` read as
    /// zeros.
    ///
    /// # Errors
    ///
    /// [`Error::Stale`] and [`Error::IsDir`] as for [`Self::read`];
    /// [`Error::NoSpace`] when the write would end past [`crate::FILE_PAGES_MAX`]
    /// pages or the tree's page bound refuses a page; and [`Error::Refused`]
    /// when the source refuses one. A refused write leaves the file's bytes
    /// and size as they were, and holds no page past its end.
    pub fn write<S: Source>(
        &mut self,
        src: &mut S,
        file: NodeRef,
        offset: u64,
        bytes: &[u8],
    ) -> Result<(), Error>
    {
        let f = self.file(src, file)?;
        if bytes.is_empty()
        {
            return Ok(());
        }
        let len = u64::try_from(bytes.len()).map_err(|_| Error::NoSpace)?;
        let end = offset.checked_add(len).ok_or(Error::NoSpace)?;
        depth_for(pages_of(end)).ok_or(Error::NoSpace)?;
        let size = node::size(self.rec(src, f)?);
        let first = pages_of(offset.saturating_add(1)).saturating_sub(1);
        let last = pages_of(end).saturating_sub(1);
        for k in first..=last
        {
            if let Err(e) = self.fill(src, f, k)
            {
                self.trim(src, f, size)?;
                return Err(e);
            }
        }
        let mut done = 0usize;
        while done < bytes.len()
        {
            let (k, at, chunk) = span(offset, done, bytes.len())?;
            let p = self.page_at(src, f, k)?.ok_or(Error::Stale)?;
            let part = bytes
                .get(done..done.saturating_add(chunk))
                .ok_or(Error::Stale)?;
            copy_in(page_mut(src, p.no)?, at, part);
            done = done.saturating_add(chunk);
        }
        if end > size
        {
            node::set_size(self.rec_mut(src, f)?, end);
        }
        Ok(())
    }

    /// Set file `file`'s size to `len`: a shorter file gives back the pages
    /// past its new end, and a longer one reads as zeros past its old end,
    /// taking no page.
    ///
    /// # Errors
    ///
    /// [`Error::Stale`] and [`Error::IsDir`] as for [`Self::read`], and
    /// [`Error::NoSpace`] for a length past [`crate::FILE_PAGES_MAX`] pages.
    pub fn truncate<S: Source>(&mut self, src: &mut S, file: NodeRef, len: u64)
    -> Result<(), Error>
    {
        let f = self.file(src, file)?;
        depth_for(pages_of(len)).ok_or(Error::NoSpace)?;
        if len < node::size(self.rec(src, f)?)
        {
            self.trim(src, f, len)?;
        }
        node::set_size(self.rec_mut(src, f)?, len);
        Ok(())
    }

    /// A copy of the page of file `file` that holds byte `offset`, kept as
    /// a hold until [`Self::release_hold`]: the hold's reference, its data
    /// page, and the bytes of the file it holds from its start; `None` at or
    /// past the file's end. The copy is the file's bytes when it is made; a
    /// later write, truncate or remove of the file leaves it as it is.
    ///
    /// # Errors
    ///
    /// [`Error::Stale`] and [`Error::IsDir`] as for [`Self::read`];
    /// [`Error::TooManyNodes`] at [`Bounds::nodes`], since a hold takes a
    /// node's slot; and [`Error::NoSpace`] and [`Error::Refused`] when the
    /// page, or a record page for the hold, is refused. A refusal holds
    /// nothing.
    pub fn hold_copy<S: Source>(
        &mut self,
        src: &mut S,
        file: NodeRef,
        offset: u64,
    ) -> Result<Option<(NodeRef, DataPage, usize)>, Error>
    {
        let f = self.file(src, file)?;
        let size = node::size(self.rec(src, f)?);
        if offset >= size
        {
            return Ok(None);
        }
        if self.nodes >= self.bounds.nodes.min(NODES_MAX)
        {
            return Err(Error::TooManyNodes);
        }
        let k = pages_of(offset.saturating_add(1)).saturating_sub(1);
        let start = u64::try_from(k)
            .ok()
            .and_then(|k| k.checked_mul(PAGE_BYTES as u64))
            .ok_or(Error::Stale)?;
        let valid = usize::try_from(size.saturating_sub(start))
            .unwrap_or(usize::MAX)
            .min(PAGE_BYTES);
        let slot = self.take_slot(src)?;
        let copy = match self.take_data(src)
        {
            Ok(copy) => copy,
            Err(e) =>
            {
                let generation = node::generation(self.rec(src, slot)?);
                self.free_slot(src, slot, generation)?;
                return Err(e);
            }
        };
        if let Some(from) = self.page_at(src, f, k)?
        {
            copy_page(src, from.no, copy.no)?;
        }
        let rec = self.rec_mut(src, slot)?;
        let generation = node::generation(rec);
        node::make_hold(rec, generation, slot_words(copy));
        self.nodes = self.nodes.saturating_add(1);
        Ok(Some((
            NodeRef {
                tree: self.id,
                slot,
                generation,
            },
            copy,
            valid,
        )))
    }

    /// Give back the page of the hold `hold` names, and its slot; `false`
    /// when it names no live hold of the tree.
    pub fn release_hold<S: Source>(&mut self, src: &mut S, hold: NodeRef) -> bool
    {
        if hold.tree != self.id || u32::from(hold.slot) >= self.slots
        {
            return false;
        }
        let Ok(rec) = self.rec(src, hold.slot)
        else
        {
            return false;
        };
        if !node::is_hold(rec) || node::generation(rec) != hold.generation
        {
            return false;
        }
        let words = node::direct(rec);
        self.give_slot(src, words);
        if self.free_slot(src, hold.slot, hold.generation).is_err()
        {
            return false;
        }
        self.nodes = self.nodes.saturating_sub(1);
        true
    }

    /// End the tree: give back every page and object it holds, and call `next` with each slot it has
    /// taken and the generation that slot's next node would take, `None` for
    /// a spent slot: what [`Source::first_generation`] answers for a later
    /// tree of the id, so that no reference to this tree names a node of
    /// that one. The tree holds no node after, and serves no request.
    pub fn end<S: Source>(&mut self, src: &mut S, mut next: impl FnMut(u16, Option<u16>))
    {
        for slot in 0..self.slots
        {
            let Ok(slot) = u16::try_from(slot)
            else
            {
                break;
            };
            let Ok(rec) = self.rec(src, slot)
            else
            {
                next(slot, None);
                continue;
            };
            let generation = node::generation(rec);
            let after = generation.checked_add(1);
            let kind = node::kind(rec);
            let next_generation = if node::is_hold(rec)
            {
                self.give_slot(src, node::direct(rec));
                after
            }
            else
            {
                match kind
                {
                    None if node::retired(rec) => None,
                    // A free slot's record holds the generation its next
                    // node takes.
                    None => Some(generation),
                    Some(Kind::Dir) => after,
                    Some(Kind::File) =>
                    {
                        // A file whose map cannot be read keeps its pages
                        // until the source ends; its slot is spent the same.
                        let _ = self.trim(src, slot, 0);
                        after
                    }
                    Some(kind @ (Kind::Socket | Kind::Fifo)) =>
                    {
                        let object = node::object(rec);
                        self.give_object(src, kind, object);
                        after
                    }
                }
            };
            next(slot, next_generation);
        }
        self.records.shrink(src, 0);
        self.slots = 0;
        self.free = None;
        self.nodes = 0;
        self.bounds.nodes = 0;
    }

    /// The kind and the object of the socket or FIFO `node`.
    ///
    /// # Errors
    ///
    /// [`Error::Stale`] when `node` names no live node of the tree, and
    /// [`Error::WrongKind`] when it names a directory or a file.
    pub fn object<S: PageStore>(&self, src: &S, node: NodeRef) -> Result<(Kind, Object), Error>
    {
        let slot = self.rendezvous(src, node)?;
        let rec = self.rec(src, slot)?;
        Ok((node::kind(rec).ok_or(Error::Stale)?, node::object(rec)))
    }

    /// Write `object`, the socket or FIFO `node`'s object with its source's
    /// words changed, back into its record.
    ///
    /// # Errors
    ///
    /// As for [`Self::object`].
    pub fn set_object<S: PageStore>(
        &self,
        src: &mut S,
        node: NodeRef,
        object: Object,
    ) -> Result<(), Error>
    {
        let slot = self.rendezvous(src, node)?;
        node::set_object(self.rec_mut(src, slot)?, object);
        Ok(())
    }

    /// Give the socket or FIFO `node` a new object of its kind, and give its
    /// old one back; the new object.
    ///
    /// # Errors
    ///
    /// As for [`Self::object`]; [`Error::NoSpace`] and [`Error::Refused`]
    /// when the bound or the source refuses the new object, the old one then
    /// kept.
    pub fn renew<S: Source>(&mut self, src: &mut S, node: NodeRef) -> Result<Object, Error>
    {
        let (kind, old) = self.object(src, node)?;
        let new = self.take_object(src, kind)?.ok_or(Error::WrongKind)?;
        let slot = node.slot;
        match self.rec_mut(src, slot)
        {
            Ok(rec) => node::set_object(rec, new),
            Err(e) =>
            {
                self.give_object(src, kind, new);
                return Err(e);
            }
        }
        self.give_object(src, kind, old);
        Ok(new)
    }

    // ---- records and slots ----

    fn rec<'a, S: PageStore>(&self, src: &'a S, slot: u16) -> Result<&'a [u64], Error>
    {
        self.records
            .record(src, usize::from(slot))
            .ok_or(Error::Stale)
    }

    fn rec_mut<'a, S: PageStore>(&self, src: &'a mut S, slot: u16) -> Result<&'a mut [u64], Error>
    {
        self.records
            .record_mut(src, usize::from(slot))
            .ok_or(Error::Stale)
    }

    /// The reference of the live node in `slot`, whose record is `rec`.
    fn reference(&self, slot: u16, rec: &[u64]) -> NodeRef
    {
        NodeRef {
            tree: self.id,
            slot,
            generation: node::generation(rec),
        }
    }

    /// The slot and kind of the live node `node` names.
    fn live<S: PageStore>(&self, src: &S, node: NodeRef) -> Result<(u16, Kind), Error>
    {
        if node.tree != self.id || u32::from(node.slot) >= self.slots
        {
            return Err(Error::Stale);
        }
        let rec = self.rec(src, node.slot)?;
        let kind = node::kind(rec).ok_or(Error::Stale)?;
        if node::generation(rec) != node.generation
        {
            return Err(Error::Stale);
        }
        Ok((node.slot, kind))
    }

    /// The slot of the live directory `node` names.
    fn dir<S: PageStore>(&self, src: &S, node: NodeRef) -> Result<u16, Error>
    {
        match self.live(src, node)?
        {
            (slot, Kind::Dir) => Ok(slot),
            (_, Kind::File | Kind::Socket | Kind::Fifo) => Err(Error::NotDir),
        }
    }

    /// The slot of the live socket or FIFO `node` names.
    fn rendezvous<S: PageStore>(&self, src: &S, node: NodeRef) -> Result<u16, Error>
    {
        match self.live(src, node)?
        {
            (slot, Kind::Socket | Kind::Fifo) => Ok(slot),
            (_, Kind::Dir | Kind::File) => Err(Error::WrongKind),
        }
    }

    /// The slot of the live file `node` names.
    fn file<S: PageStore>(&self, src: &S, node: NodeRef) -> Result<u16, Error>
    {
        match self.live(src, node)?
        {
            (slot, Kind::File) => Ok(slot),
            (_, Kind::Dir) => Err(Error::IsDir),
            (_, Kind::Socket | Kind::Fifo) => Err(Error::WrongKind),
        }
    }

    /// The slot of directory `d`'s entry `name`, when it holds one. The walk
    /// reads at most as many records as the tree has slots, so a damaged list
    /// cannot hold it.
    fn find<S: PageStore>(&self, src: &S, d: u16, name: &[u8]) -> Result<Option<u16>, Error>
    {
        let hash = node::hash(name);
        let mut at = node::first(self.rec(src, d)?);
        let mut left = self.slots;
        while let Some(slot) = at
        {
            left = left.checked_sub(1).ok_or(Error::Stale)?;
            let rec = self.rec(src, slot)?;
            if node::named(rec, name, hash)
            {
                return Ok(Some(slot));
            }
            at = node::next(rec);
        }
        Ok(None)
    }

    /// A slot for a new node: the first free one, or a new one at the
    /// generation the source names for it, taking a record page when the
    /// records' pages are full. A new slot the source answers spent is
    /// retired as it is taken, and the next one is tried.
    fn take_slot<S: Source>(&mut self, src: &mut S) -> Result<u16, Error>
    {
        if let Some(slot) = self.free
        {
            self.free = node::next(self.rec(src, slot)?);
            return Ok(slot);
        }
        loop
        {
            if self.slots >= NODES_MAX
            {
                return Err(Error::TooManyNodes);
            }
            let slot = u16::try_from(self.slots).map_err(|_| Error::TooManyNodes)?;
            let want = usize::from(slot).saturating_add(1);
            if self.records.capacity() < want
            {
                if self.pages_held() >= self.bounds.pages
                {
                    return Err(Error::NoSpace);
                }
                if !self.records.grow(src, want)
                {
                    return Err(Error::Refused);
                }
                if self.pages_held() > self.bounds.pages
                {
                    self.records.shrink(src, usize::from(slot));
                    return Err(Error::NoSpace);
                }
            }
            let first = src.first_generation(slot);
            node::free(self.rec_mut(src, slot)?, first);
            self.slots = self.slots.saturating_add(1);
            if first.is_some()
            {
                return Ok(slot);
            }
        }
    }

    /// Free `slot`, whose node had `generation`, for the next node, which
    /// takes the next generation. A slot whose generation is spent is retired:
    /// kept out of the free list, so no reference ever names a node it did not
    /// name.
    fn free_slot<S: PageStore>(
        &mut self,
        src: &mut S,
        slot: u16,
        generation: u16,
    ) -> Result<(), Error>
    {
        let free = self.free;
        let rec = self.rec_mut(src, slot)?;
        match generation.checked_add(1)
        {
            Some(g) =>
            {
                node::free(rec, Some(g));
                node::set_next(rec, free);
                self.free = Some(slot);
            }
            None => node::free(rec, None),
        }
        Ok(())
    }

    /// Take `slot` out of directory `d`'s list, and reset its cursor.
    fn unlink<S: PageStore>(&self, src: &mut S, d: u16, slot: u16) -> Result<(), Error>
    {
        let rec = self.rec(src, slot)?;
        let (prev, next) = (node::prev(rec), node::next(rec));
        match prev
        {
            Some(p) => node::set_next(self.rec_mut(src, p)?, next),
            None => node::set_first(self.rec_mut(src, d)?, next),
        }
        match next
        {
            Some(n) => node::set_prev(self.rec_mut(src, n)?, prev),
            None => node::set_last(self.rec_mut(src, d)?, prev),
        }
        let drec = self.rec_mut(src, d)?;
        node::set_size(drec, node::size(drec).saturating_sub(1));
        node::set_cursor(drec, None);
        Ok(())
    }

    // ---- a file's map ----

    /// Page `k` of file `f`; `None` for a hole or past what its map reaches.
    fn page_at<S: PageStore>(&self, src: &S, f: u16, k: usize) -> Result<Option<DataPage>, Error>
    {
        let rec = self.rec(src, f)?;
        let (depth, map) = node::map(rec);
        let Some((t, e)) = locate(depth, k)
        else
        {
            return Ok(None);
        };
        Ok(match depth
        {
            1 => slot_page(node::direct(rec)),
            2 => slot_page(index_slot(page(src, map)?, e)),
            _ => match top_page(top_entry(page(src, map)?, t))
            {
                Some(ip) => slot_page(index_slot(page(src, ip)?, e)),
                None => None,
            },
        })
    }

    /// Fail with [`Error::NoSpace`] when the tree holds its most pages.
    fn room(&self) -> Result<(), Error>
    {
        if self.pages_held() >= self.bounds.pages
        {
            return Err(Error::NoSpace);
        }
        Ok(())
    }

    /// A new index or top page.
    fn take_map_page<S: Source>(&mut self, src: &mut S) -> Result<u32, Error>
    {
        self.room()?;
        let no = src.take().ok_or(Error::Refused)?;
        self.map_pages = self.map_pages.saturating_add(1);
        Ok(no)
    }

    /// A new data page.
    fn take_data<S: Source>(&mut self, src: &mut S) -> Result<DataPage, Error>
    {
        self.room()?;
        let p = src.take_data().ok_or(Error::Refused)?;
        self.map_pages = self.map_pages.saturating_add(1);
        Ok(p)
    }

    /// A new object for a node of `kind`, its pages counted; `None` for a
    /// kind that holds none.
    fn take_object<S: Source>(&mut self, src: &mut S, kind: Kind) -> Result<Option<Object>, Error>
    {
        let pages = kind.object_pages();
        if pages == 0
        {
            return Ok(None);
        }
        if self.pages_held().saturating_add(pages) > self.bounds.pages
        {
            return Err(Error::NoSpace);
        }
        let object = src.take_object(kind).ok_or(Error::Refused)?;
        self.map_pages = self.map_pages.saturating_add(pages);
        Ok(Some(object))
    }

    /// Give back `object`, a node of `kind`'s.
    fn give_object<S: Source>(&mut self, src: &mut S, kind: Kind, object: Object)
    {
        src.give_object(kind, object);
        self.map_pages = self.map_pages.saturating_sub(kind.object_pages());
    }

    /// Give back the index or top page `no`.
    fn give_map_page<S: Source>(&mut self, src: &mut S, no: u32)
    {
        src.give(no);
        self.map_pages = self.map_pages.saturating_sub(1);
    }

    /// Give back the data page of `words`, when they hold one.
    fn give_slot<S: Source>(&mut self, src: &mut S, words: [u64; 3])
    {
        if let Some(p) = slot_page(words)
        {
            src.give_data(p);
            self.map_pages = self.map_pages.saturating_sub(1);
        }
    }

    /// Page `k` of file `f`, deepening its map to reach it and taking the
    /// page for a hole.
    fn fill<S: Source>(&mut self, src: &mut S, f: u16, k: usize) -> Result<DataPage, Error>
    {
        if let Some(held) = self.page_at(src, f, k)?
        {
            return Ok(held);
        }
        let need = depth_for(k.saturating_add(1)).ok_or(Error::NoSpace)?;
        self.deepen(src, f, need)?;
        let (depth, map) = node::map(self.rec(src, f)?);
        let (top, slot) = locate(depth, k).ok_or(Error::NoSpace)?;
        let index = match depth
        {
            1 =>
            {
                let data = self.take_data(src)?;
                node::set_direct(self.rec_mut(src, f)?, slot_words(data));
                return Ok(data);
            }
            2 => map,
            _ =>
            {
                if let Some(ip) = top_page(top_entry(page(src, map)?, top))
                {
                    ip
                }
                else
                {
                    let ip = self.take_map_page(src)?;
                    set_top_entry(page_mut(src, map)?, top, top_word(ip));
                    ip
                }
            }
        };
        let data = self.take_data(src)?;
        set_index_slot(page_mut(src, index)?, slot, slot_words(data));
        Ok(data)
    }

    /// Deepen file `f`'s map to `need`, one level at a time: depth 1 takes
    /// no page, depth 2 an index page holding the depth-1 page as its first
    /// slot, depth 3 a top page holding the index page as its first entry.
    fn deepen<S: Source>(&mut self, src: &mut S, f: u16, need: u8) -> Result<(), Error>
    {
        loop
        {
            let (depth, map) = node::map(self.rec(src, f)?);
            if depth >= need
            {
                return Ok(());
            }
            match depth
            {
                0 => node::set_map(self.rec_mut(src, f)?, 1, 0),
                1 =>
                {
                    let ip = self.take_map_page(src)?;
                    let direct = node::direct(self.rec(src, f)?);
                    set_index_slot(page_mut(src, ip)?, 0, direct);
                    let rec = self.rec_mut(src, f)?;
                    node::set_direct(rec, [0; 3]);
                    node::set_map(rec, 2, ip);
                }
                _ =>
                {
                    let tp = self.take_map_page(src)?;
                    set_top_entry(page_mut(src, tp)?, 0, top_word(map));
                    node::set_map(self.rec_mut(src, f)?, 3, tp);
                }
            }
        }
    }

    /// Give back every page of file `f` past its first `keep` bytes and
    /// every index page left empty, zero the bytes of its last page past
    /// `keep`, and make its map the least depth that holds what is left.
    fn trim<S: Source>(&mut self, src: &mut S, f: u16, keep: u64) -> Result<(), Error>
    {
        let from = pages_of(keep);
        let (depth, map) = node::map(self.rec(src, f)?);
        match depth
        {
            0 =>
            {}
            1 =>
            {
                if from == 0
                {
                    let words = node::direct(self.rec(src, f)?);
                    self.give_slot(src, words);
                    node::set_direct(self.rec_mut(src, f)?, [0; 3]);
                }
            }
            2 => self.trim_index(src, map, from)?,
            _ =>
            {
                for t in 0..TOP_ENTRIES
                {
                    let Some(ip) = top_page(top_entry(page(src, map)?, t))
                    else
                    {
                        continue;
                    };
                    let base = t.saturating_mul(INDEX_ENTRIES);
                    self.trim_index(src, ip, from.saturating_sub(base))?;
                    if index_empty(page(src, ip)?)
                    {
                        self.give_map_page(src, ip);
                        set_top_entry(page_mut(src, map)?, t, 0);
                    }
                }
            }
        }
        let tail = usize::try_from(keep.checked_rem(PAGE_BYTES as u64).unwrap_or(0)).unwrap_or(0);
        if tail != 0
            && let Some(p) = self.page_at(src, f, from.saturating_sub(1))?
        {
            zero_from(page_mut(src, p.no)?, tail);
        }
        self.shallow(src, f)
    }

    /// Give back the data pages of index page `index` from slot `from`.
    fn trim_index<S: Source>(&mut self, src: &mut S, index: u32, from: usize) -> Result<(), Error>
    {
        for e in from..INDEX_ENTRIES
        {
            let words = index_slot(page(src, index)?, e);
            if slot_page(words).is_some()
            {
                self.give_slot(src, words);
                set_index_slot(page_mut(src, index)?, e, [0; 3]);
            }
        }
        Ok(())
    }

    /// The pages file `f`'s map holds up to its last data page.
    fn extent<S: PageStore>(&self, src: &S, f: u16) -> Result<usize, Error>
    {
        let rec = self.rec(src, f)?;
        let (depth, map) = node::map(rec);
        Ok(match depth
        {
            0 => 0,
            1 => usize::from(slot_page(node::direct(rec)).is_some()),
            2 => index_extent(page(src, map)?),
            _ =>
            {
                let top = page(src, map)?;
                let mut extent = 0;
                for t in (0..TOP_ENTRIES).rev()
                {
                    if let Some(ip) = top_page(top_entry(top, t))
                    {
                        let last = index_extent(page(src, ip)?);
                        if last != 0
                        {
                            extent = t.saturating_mul(INDEX_ENTRIES).saturating_add(last);
                            break;
                        }
                    }
                }
                extent
            }
        })
    }

    /// Make file `f`'s map the least depth that holds its data pages.
    fn shallow<S: Source>(&mut self, src: &mut S, f: u16) -> Result<(), Error>
    {
        let want = depth_for(self.extent(src, f)?).ok_or(Error::Stale)?;
        loop
        {
            let (depth, map) = node::map(self.rec(src, f)?);
            if depth <= want
            {
                return Ok(());
            }
            match depth
            {
                1 => node::set_map(self.rec_mut(src, f)?, 0, 0),
                2 =>
                {
                    let first = index_slot(page(src, map)?, 0);
                    self.give_map_page(src, map);
                    let rec = self.rec_mut(src, f)?;
                    node::set_direct(rec, first);
                    node::set_map(rec, 1, 0);
                }
                _ =>
                {
                    let first = top_page(top_entry(page(src, map)?, 0));
                    self.give_map_page(src, map);
                    let rec = self.rec_mut(src, f)?;
                    match first
                    {
                        Some(ip) => node::set_map(rec, 2, ip),
                        None => node::set_map(rec, 0, 0),
                    }
                }
            }
        }
    }
}

/// The page `k` of the byte `done` bytes past `offset`, the byte's offset
/// in it, and the bytes from it to the page's end or to `n`.
fn span(offset: u64, done: usize, n: usize) -> Result<(usize, usize, usize), Error>
{
    let pos = offset
        .checked_add(u64::try_from(done).map_err(|_| Error::Stale)?)
        .ok_or(Error::Stale)?;
    let page = PAGE_BYTES as u64;
    let k = usize::try_from(pos.checked_div(page).unwrap_or(0)).map_err(|_| Error::Stale)?;
    let at = usize::try_from(pos.checked_rem(page).unwrap_or(0)).map_err(|_| Error::Stale)?;
    let chunk = PAGE_BYTES.saturating_sub(at).min(n.saturating_sub(done));
    Ok((k, at, chunk))
}

/// Copy the words of page `from` into page `to`, a stack chunk at a time.
fn copy_page<S: PageStore>(src: &mut S, from: u32, to: u32) -> Result<(), Error>
{
    let mut chunk = [0u64; 64];
    for at in (0..PAGE_BYTES / 8).step_by(chunk.len())
    {
        let end = at.saturating_add(chunk.len());
        chunk.copy_from_slice(page(src, from)?.0.get(at..end).ok_or(Error::Stale)?);
        page_mut(src, to)?
            .0
            .get_mut(at..end)
            .ok_or(Error::Stale)?
            .copy_from_slice(&chunk);
    }
    Ok(())
}

/// Whether index page `index` holds no data page.
fn index_empty(index: &Page) -> bool
{
    index_extent(index) == 0
}

/// The slots of index page `index` up to its last held one.
fn index_extent(index: &Page) -> usize
{
    (0..INDEX_ENTRIES)
        .rev()
        .find(|&e| slot_page(index_slot(index, e)).is_some())
        .map_or(0, |e| e.saturating_add(1))
}

#[cfg(test)]
mod tests
{
    use std::collections::BTreeMap;
    use std::vec::Vec;

    use super::*;
    use crate::FILE_PAGES_MAX;
    use crate::test_source::TestSource;

    const ROOMY: Bounds = Bounds {
        nodes: NODES_MAX,
        pages: u32::MAX,
    };

    fn made(bounds: Bounds, limit: usize) -> (Tree, TestSource, NodeRef)
    {
        let mut src = TestSource::with_limit(limit);
        let mut tree = Tree::new(3, bounds);
        let root = tree.init(&mut src).expect("the root");
        (tree, src, root)
    }

    fn read_all(tree: &Tree, src: &TestSource, f: NodeRef) -> Vec<u8>
    {
        let size = usize::try_from(tree.stat(src, f).expect("a file").size).expect("small");
        let mut out = vec![0xEE; size];
        assert_eq!(tree.read(src, f, 0, &mut out), Ok(size));
        out
    }

    #[test]
    fn a_tree_lists_looks_up_and_removes_its_entries()
    {
        let (mut tr, mut src, root) = made(ROOMY, usize::MAX);
        let a = tr.create(&mut src, root, b"a", Kind::File).expect("a");
        let d = tr.create(&mut src, root, b"d", Kind::Dir).expect("d");
        let b = tr.create(&mut src, d, b"b", Kind::File).expect("b");
        assert_eq!(
            tr.create(&mut src, root, b"a", Kind::Dir),
            Err(Error::Exists)
        );
        assert_eq!(
            tr.create(&mut src, root, b"..", Kind::Dir),
            Err(Error::InvalidName)
        );
        assert_eq!(tr.create(&mut src, a, b"x", Kind::File), Err(Error::NotDir));
        assert_eq!(tr.lookup(&src, root, b"d"), Ok((d, Kind::Dir)));
        assert_eq!(tr.lookup(&src, d, b"b"), Ok((b, Kind::File)));
        assert_eq!(tr.lookup(&src, root, b"b"), Err(Error::NotFound));
        let names: Vec<Vec<u8>> = (0..3)
            .map_while(|i| tr.entry(&mut src, root, i).expect("a dir"))
            .map(|e| e.name().to_vec())
            .collect();
        assert_eq!(names, [b"a".to_vec(), b"d".to_vec()]);
        assert_eq!(tr.remove(&mut src, root, b"d"), Err(Error::NotEmpty));
        assert_eq!(tr.remove(&mut src, d, b"b"), Ok(b));
        assert_eq!(tr.stat(&src, b), Err(Error::Stale));
        assert_eq!(tr.remove(&mut src, root, b"d"), Ok(d));
        // The slot is taken again under the next generation, so the old
        // reference still names nothing.
        let c = tr.create(&mut src, root, b"c", Kind::File).expect("c");
        assert_eq!(c.slot, d.slot);
        assert_ne!(c.generation, d.generation);
        assert_eq!(tr.stat(&src, d), Err(Error::Stale));
        assert_eq!(tr.nodes(), 3);
        // Another tree's reference names nothing here.
        assert_eq!(
            tr.stat(&src, NodeRef { tree: 4, ..root }),
            Err(Error::Stale)
        );
    }

    #[test]
    fn a_rename_keeps_the_node_and_refuses_an_occupied_name()
    {
        let (mut tr, mut src, root) = made(ROOMY, usize::MAX);
        let a = tr.create(&mut src, root, b"a", Kind::File).expect("a");
        tr.create(&mut src, root, b"b", Kind::File).expect("b");
        assert_eq!(tr.rename(&mut src, root, b"a", b"b"), Err(Error::Exists));
        assert_eq!(tr.rename(&mut src, root, b"a", b"a"), Err(Error::Exists));
        assert_eq!(tr.rename(&mut src, root, b"z", b"y"), Err(Error::NotFound));
        assert_eq!(tr.rename(&mut src, root, b"a", b"c"), Ok(()));
        assert_eq!(tr.lookup(&src, root, b"c"), Ok((a, Kind::File)));
        assert_eq!(tr.lookup(&src, root, b"a"), Err(Error::NotFound));
    }

    #[test]
    fn a_file_reads_what_was_written_and_zeros_in_its_holes()
    {
        let (mut tr, mut src, root) = made(ROOMY, usize::MAX);
        let f = tr.create(&mut src, root, b"f", Kind::File).expect("f");
        tr.write(&mut src, f, 3 * 4096 + 10, b"tail")
            .expect("a write");
        tr.write(&mut src, f, 2, b"head").expect("a write");
        let all = read_all(&tr, &src, f);
        assert_eq!(all.len(), 3 * 4096 + 14);
        assert_eq!(&all[2..6], b"head");
        assert_eq!(&all[3 * 4096 + 10..], b"tail");
        assert!(all[6..3 * 4096 + 10].iter().all(|&b| b == 0));
        // Two data pages and one index page: the holes hold none.
        assert_eq!(src.data_held(), 2);
        assert_eq!(src.held(), usize::try_from(tr.pages_held()).expect("small"));
        let mut past = [0u8; 4];
        assert_eq!(tr.read(&src, f, 1 << 40, &mut past), Ok(0));
        assert_eq!(tr.read(&src, root, 0, &mut past), Err(Error::IsDir));
    }

    #[test]
    fn a_truncate_gives_back_the_pages_past_the_end_and_zeros_the_tail()
    {
        let (mut tr, mut src, root) = made(ROOMY, usize::MAX);
        let f = tr.create(&mut src, root, b"f", Kind::File).expect("f");
        tr.write(&mut src, f, 0, &[0xAB; 3 * 4096])
            .expect("a write");
        tr.truncate(&mut src, f, 100).expect("a truncate");
        assert_eq!(src.data_held(), 1);
        tr.truncate(&mut src, f, 5000).expect("a truncate");
        let all = read_all(&tr, &src, f);
        assert!(all[..100].iter().all(|&b| b == 0xAB));
        assert!(all[100..].iter().all(|&b| b == 0));
        tr.truncate(&mut src, f, 0).expect("a truncate");
        assert_eq!(src.data_held(), 0);
        assert_eq!(src.held(), usize::try_from(tr.pages_held()).expect("small"));
        let past = u64::try_from(FILE_PAGES_MAX * PAGE_BYTES).expect("fits") + 1;
        assert_eq!(tr.truncate(&mut src, f, past), Err(Error::NoSpace));
        assert_eq!(tr.write(&mut src, f, past - 1, b"x"), Err(Error::NoSpace));
    }

    #[test]
    fn a_file_reaches_a_top_page_and_gives_it_back()
    {
        let (mut tr, mut src, root) = made(ROOMY, usize::MAX);
        let f = tr.create(&mut src, root, b"f", Kind::File).expect("f");
        let far = u64::try_from(INDEX_ENTRIES * 3 * PAGE_BYTES).expect("fits");
        tr.write(&mut src, f, far, b"far").expect("a write");
        tr.write(&mut src, f, 0, b"near").expect("a write");
        let mut out = [0u8; 3];
        assert_eq!(tr.read(&src, f, far, &mut out), Ok(3));
        assert_eq!(&out, b"far");
        // Two data pages, two index pages and the top page.
        assert_eq!(src.data_held(), 2);
        assert_eq!(tr.pages_held(), 3 + 5);
        tr.truncate(&mut src, f, 4).expect("a truncate");
        assert_eq!(tr.pages_held(), 3 + 1);
        assert_eq!(read_all(&tr, &src, f), b"near");
        tr.remove(&mut src, root, b"f").expect("a remove");
        assert_eq!(src.data_held(), 0);
    }

    #[test]
    fn a_refused_write_leaves_the_file_as_it_was()
    {
        let (mut tr, mut src, root) = made(ROOMY, usize::MAX);
        let f = tr.create(&mut src, root, b"f", Kind::File).expect("f");
        tr.write(&mut src, f, 0, b"kept").expect("a write");
        src.limit = src.held() + 2;
        assert_eq!(
            tr.write(&mut src, f, 0, &[1; 4 * PAGE_BYTES]),
            Err(Error::Refused)
        );
        assert_eq!(read_all(&tr, &src, f), b"kept");
        assert_eq!(src.data_held(), 1);
        assert_eq!(src.held(), usize::try_from(tr.pages_held()).expect("small"));
        // The tree's own bound refuses the same way.
        let (mut tr, mut src, root) = made(Bounds { nodes: 4, pages: 3 }, usize::MAX);
        let f = tr.create(&mut src, root, b"f", Kind::File).expect("f");
        assert_eq!(
            tr.write(&mut src, f, 0, &[1; 2 * PAGE_BYTES]),
            Err(Error::NoSpace)
        );
        assert_eq!(tr.stat(&src, f).map(|s| s.size), Ok(0));
        assert_eq!(src.data_held(), 0);
    }

    #[test]
    fn a_socket_and_a_fifo_hold_their_objects_until_removed()
    {
        let (mut tr, mut src, root) = made(ROOMY, usize::MAX);
        let base = tr.pages_held();
        let s = tr.create(&mut src, root, b"s", Kind::Socket).expect("s");
        let f = tr.create(&mut src, root, b"f", Kind::Fifo).expect("f");
        let file = tr.create(&mut src, root, b"x", Kind::File).expect("x");
        // The empty tree's pages, the socket's page, and the FIFO's two.
        assert_eq!(tr.pages_held(), base + 1 + 2);
        assert_eq!(src.held(), usize::try_from(tr.pages_held()).expect("small"));
        assert_eq!(src.objects_held(), 2);
        assert_eq!(
            tr.stat(&src, s),
            Ok(Stat {
                kind: Kind::Socket,
                size: 0
            })
        );
        assert_eq!(tr.lookup(&src, root, b"f"), Ok((f, Kind::Fifo)));
        assert_eq!(
            tr.entry(&mut src, root, 0).expect("listed").map(|e| e.kind),
            Some(Kind::Socket)
        );
        assert_eq!(tr.read(&src, s, 0, &mut [0; 4]), Err(Error::WrongKind));
        assert_eq!(tr.write(&mut src, f, 0, b"x"), Err(Error::WrongKind));
        assert_eq!(tr.create(&mut src, s, b"y", Kind::File), Err(Error::NotDir));
        assert_eq!(tr.object(&src, file), Err(Error::WrongKind));
        assert_eq!(tr.object(&src, root), Err(Error::WrongKind));

        // The source's words are kept as it writes them.
        let (kind, made_s) = tr.object(&src, s).expect("the socket's");
        assert_eq!(kind, Kind::Socket);
        let mut counted = made_s;
        counted.words[3] = 41;
        tr.set_object(&mut src, s, counted).expect("written");
        assert_eq!(tr.object(&src, s), Ok((Kind::Socket, counted)));
        tr.set_object(&mut src, s, made_s).expect("restored");
        // A rename keeps the node's object.
        tr.rename(&mut src, root, b"s", b"t").expect("renamed");
        assert_eq!(tr.object(&src, s), Ok((Kind::Socket, made_s)));

        let (_, old) = tr.object(&src, f).expect("the FIFO's");
        let new = tr.renew(&mut src, f).expect("renewed");
        assert_ne!(new, old);
        assert_eq!(tr.object(&src, f), Ok((Kind::Fifo, new)));
        assert_eq!(src.objects_held(), 2);
        assert_eq!(tr.pages_held(), base + 1 + 2);

        assert_eq!(tr.remove(&mut src, root, b"t"), Ok(s));
        assert_eq!(tr.remove(&mut src, root, b"f"), Ok(f));
        assert_eq!(src.objects_held(), 0);
        assert_eq!(tr.pages_held(), base);
        assert_eq!(src.held(), usize::try_from(base).expect("small"));
        assert_eq!(tr.object(&src, s), Err(Error::Stale));
        assert_eq!(tr.renew(&mut src, f), Err(Error::Stale));
    }

    #[test]
    fn a_refused_object_changes_nothing()
    {
        // The pages an empty tree holds.
        let base = made(ROOMY, usize::MAX).0.pages_held();
        let held = usize::try_from(base).expect("small");
        // The page bound: the empty tree's pages and the socket's page.
        let (mut tr, mut src, root) = made(
            Bounds {
                nodes: 100,
                pages: base + 1,
            },
            usize::MAX,
        );
        assert_eq!(
            tr.create(&mut src, root, b"f", Kind::Fifo),
            Err(Error::NoSpace)
        );
        let s = tr.create(&mut src, root, b"s", Kind::Socket).expect("s");
        assert_eq!(
            tr.create(&mut src, root, b"t", Kind::Socket),
            Err(Error::NoSpace)
        );
        let (_, kept) = tr.object(&src, s).expect("the socket's");
        assert_eq!(tr.renew(&mut src, s), Err(Error::NoSpace));
        assert_eq!(tr.object(&src, s), Ok((Kind::Socket, kept)));
        assert_eq!(
            (tr.nodes(), src.objects_held(), tr.pages_held()),
            (2, 1, base + 1)
        );
        assert_eq!(tr.lookup(&src, root, b"t"), Err(Error::NotFound));

        // The source refuses the object.
        let (mut tr, mut src, root) = made(ROOMY, held + 1);
        assert_eq!(
            tr.create(&mut src, root, b"f", Kind::Fifo),
            Err(Error::Refused)
        );
        assert_eq!((tr.nodes(), src.objects_held(), src.held()), (1, 0, held));

        // The object is taken, then the record page the slot needs is
        // refused: the object is given back.
        let (mut tr, mut src, root) = made(
            Bounds {
                nodes: 100,
                pages: base + 1,
            },
            usize::MAX,
        );
        let per_page = (512 - fs_session::paged::SOURCE_WORDS) / crate::node::NODE_WORDS;
        for i in 1..per_page
        {
            let name = [b'a', u8::try_from(i).expect("small")];
            tr.create(&mut src, root, &name, Kind::Dir)
                .expect("a directory");
        }
        assert_eq!(tr.pages_held(), base, "the first record page is full");
        assert_eq!(
            tr.create(&mut src, root, b"s", Kind::Socket),
            Err(Error::NoSpace)
        );
        assert_eq!(
            (src.objects_held(), tr.pages_held(), src.held()),
            (0, base, held)
        );
        tr.create(&mut src, root, b"d", Kind::Dir)
            .expect("the second record page");
        assert_eq!(tr.pages_held(), base + 1);
    }

    #[test]
    fn the_node_bound_refuses_a_create()
    {
        let (mut tr, mut src, root) = made(
            Bounds {
                nodes: 2,
                pages: 100,
            },
            usize::MAX,
        );
        tr.create(&mut src, root, b"a", Kind::Dir).expect("a");
        assert_eq!(
            tr.create(&mut src, root, b"b", Kind::Dir),
            Err(Error::TooManyNodes)
        );
        let (mut tr, mut src, _) = made(
            Bounds {
                nodes: 100,
                pages: 3,
            },
            usize::MAX,
        );
        assert_eq!(tr.init(&mut src), Err(Error::Exists));
        let mut empty = Tree::new(1, Bounds { nodes: 1, pages: 2 });
        assert_eq!(empty.init(&mut src), Err(Error::NoSpace));
    }

    #[test]
    fn a_hold_is_a_copy_that_outlives_the_file()
    {
        let (mut tr, mut src, root) = made(ROOMY, usize::MAX);
        let f = tr.create(&mut src, root, b"f", Kind::File).expect("f");
        tr.write(&mut src, f, PAGE_BYTES as u64, b"page one")
            .expect("a write");
        tr.truncate(&mut src, f, PAGE_BYTES as u64 + 10)
            .expect("a truncate");
        let (hold, copy, valid) = tr
            .hold_copy(&mut src, f, 4100)
            .expect("a copy")
            .expect("in the file");
        assert_eq!(valid, 10);
        let mut bytes = [0u8; 10];
        copy_out(src.page(copy.no).expect("held"), 0, &mut bytes);
        assert_eq!(&bytes, b"page one\0\0");
        // A hole is copied as zeros, and past the end there is nothing.
        let (gap, zeros, _) = tr
            .hold_copy(&mut src, f, 0)
            .expect("a copy")
            .expect("in the file");
        assert!(src.page(zeros.no).expect("held").0.iter().all(|&w| w == 0));
        assert_eq!(tr.hold_copy(&mut src, f, PAGE_BYTES as u64 + 10), Ok(None));
        // The hold is no node a request can name, and outlives its file.
        assert_eq!(tr.stat(&src, hold), Err(Error::Stale));
        tr.remove(&mut src, root, b"f").expect("a remove");
        copy_out(src.page(copy.no).expect("held"), 0, &mut bytes);
        assert_eq!(&bytes[..8], b"page one");
        assert_eq!(tr.nodes(), 3);
        assert!(tr.release_hold(&mut src, hold));
        assert!(!tr.release_hold(&mut src, hold));
        assert!(tr.release_hold(&mut src, gap));
        assert_eq!(tr.nodes(), 1);
        assert_eq!(src.data_held(), 0);
        assert_eq!(src.held(), usize::try_from(tr.pages_held()).expect("small"));
        // A hold takes a node of the bound.
        let (mut tr, mut src, root) = made(
            Bounds {
                nodes: 2,
                pages: 100,
            },
            usize::MAX,
        );
        let f = tr.create(&mut src, root, b"f", Kind::File).expect("f");
        tr.write(&mut src, f, 0, b"x").expect("a write");
        assert_eq!(tr.hold_copy(&mut src, f, 0), Err(Error::TooManyNodes));
    }

    /// A node of the reference model.
    #[derive(Clone)]
    enum Model
    {
        Dir(Vec<(Vec<u8>, u64)>),
        File(Vec<u8>),
        /// A socket or a FIFO and the object its record keeps.
        Rendezvous(Kind, Object),
    }

    /// A small deterministic generator.
    struct Rng(u64);

    impl Rng
    {
        fn next(&mut self) -> u64
        {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        fn below(&mut self, n: usize) -> usize
        {
            usize::try_from(self.next() % n as u64).expect("below n")
        }
    }

    const NAMES: [&[u8]; 4] = [b"a", b"bb", b".hidden", b"d-1"];

    /// One run of random operations against the reference model.
    struct Run
    {
        tree: Tree,
        src: TestSource,
        bounds: Bounds,
        root: NodeRef,
        model: BTreeMap<u64, Model>,
        rng: Rng,
    }

    impl Run
    {
        fn new(seed: u64) -> Self
        {
            let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            let limit = 8 + rng.below(40);
            let bounds = Bounds {
                nodes: 2 + u32::try_from(rng.below(20)).expect("small"),
                pages: 4 + u32::try_from(rng.below(40)).expect("small"),
            };
            let (tree, src, root) = made(bounds, limit);
            let mut model = BTreeMap::new();
            model.insert(root.pack(), Model::Dir(Vec::new()));
            Self {
                tree,
                src,
                bounds,
                root,
                model,
                rng,
            }
        }

        /// A node of the model of the kind `dir` asks, at random.
        fn pick(&mut self, kind: Kind) -> Option<u64>
        {
            let ids: Vec<u64> = self
                .model
                .iter()
                .filter(|(_, m)| match (m, kind)
                {
                    (Model::Dir(_), Kind::Dir) | (Model::File(_), Kind::File) => true,
                    (Model::Rendezvous(held, _), kind) => *held == kind,
                    _ => false,
                })
                .map(|(&k, _)| k)
                .collect();
            if ids.is_empty()
            {
                return None;
            }
            Some(ids[self.rng.below(ids.len())])
        }

        fn entries(&self, dir: u64) -> Vec<(Vec<u8>, u64)>
        {
            match self.model.get(&dir)
            {
                Some(Model::Dir(entries)) => entries.clone(),
                _ => panic!("a directory"),
            }
        }

        fn entries_mut(&mut self, dir: u64) -> &mut Vec<(Vec<u8>, u64)>
        {
            match self.model.get_mut(&dir)
            {
                Some(Model::Dir(entries)) => entries,
                _ => panic!("a directory"),
            }
        }

        fn bytes_mut(&mut self, file: u64) -> &mut Vec<u8>
        {
            match self.model.get_mut(&file)
            {
                Some(Model::File(bytes)) => bytes,
                _ => panic!("a file"),
            }
        }

        fn create(&mut self, dir: u64, name: &[u8])
        {
            let kind = [Kind::Dir, Kind::File, Kind::Socket, Kind::Fifo][self.rng.below(4)];
            let held = self.entries(dir).iter().any(|(n, _)| n == name);
            let dref = NodeRef::unpack(dir).expect("40 bits");
            match self.tree.create(&mut self.src, dref, name, kind)
            {
                Ok(made) =>
                {
                    assert!(!held);
                    self.entries_mut(dir).push((name.to_vec(), made.pack()));
                    let node = match kind
                    {
                        Kind::Dir => Model::Dir(Vec::new()),
                        Kind::File => Model::File(Vec::new()),
                        Kind::Socket | Kind::Fifo =>
                        {
                            let (held, object) = self.tree.object(&self.src, made).expect("held");
                            assert_eq!(held, kind);
                            Model::Rendezvous(kind, object)
                        }
                    };
                    assert!(self.model.insert(made.pack(), node).is_none());
                }
                Err(Error::Exists) => assert!(held),
                Err(Error::TooManyNodes | Error::NoSpace | Error::Refused) =>
                {}
                Err(e) => panic!("create refused: {e:?}"),
            }
        }

        fn remove(&mut self, dir: u64, name: &[u8])
        {
            let entries = self.entries(dir);
            let at = entries.iter().position(|(n, _)| n == name);
            let dref = NodeRef::unpack(dir).expect("40 bits");
            match (self.tree.remove(&mut self.src, dref, name), at)
            {
                (Ok(gone), Some(i)) =>
                {
                    assert_eq!(gone.pack(), entries[i].1);
                    self.entries_mut(dir).remove(i);
                    self.model.remove(&gone.pack());
                    assert_eq!(self.tree.stat(&self.src, gone), Err(Error::Stale));
                }
                (Err(Error::NotFound), None) =>
                {}
                (Err(Error::NotEmpty), Some(i)) =>
                {
                    assert_ne!(self.entries(entries[i].1).len(), 0);
                }
                (got, at) => panic!("remove: {got:?} for {at:?}"),
            }
        }

        fn rename(&mut self, dir: u64, name: &[u8])
        {
            let to = NAMES[self.rng.below(NAMES.len())];
            let entries = self.entries(dir);
            let from_at = entries.iter().position(|(n, _)| n == name);
            let to_held = entries.iter().any(|(n, _)| n == to);
            let dref = NodeRef::unpack(dir).expect("40 bits");
            match self.tree.rename(&mut self.src, dref, name, to)
            {
                Ok(()) =>
                {
                    assert!(!to_held);
                    let i = from_at.expect("the entry");
                    self.entries_mut(dir)[i].0 = to.to_vec();
                }
                Err(Error::NotFound) => assert!(from_at.is_none()),
                Err(Error::Exists) => assert!(from_at.is_some() && to_held),
                Err(e) => panic!("rename refused: {e:?}"),
            }
        }

        fn write(&mut self, file: u64)
        {
            let offset = match self.rng.below(4)
            {
                0 => self.rng.below(64),
                1 => self.rng.below(3 * PAGE_BYTES),
                2 => INDEX_ENTRIES * PAGE_BYTES + self.rng.below(9000),
                _ => self.rng.below(20_000),
            };
            let len = self.rng.below(9000);
            let byte = u8::try_from(self.rng.below(255) + 1).expect("a byte");
            let bytes = vec![byte; len];
            let fref = NodeRef::unpack(file).expect("40 bits");
            match self.tree.write(&mut self.src, fref, offset as u64, &bytes)
            {
                Ok(()) if len != 0 =>
                {
                    let data = self.bytes_mut(file);
                    if data.len() < offset + len
                    {
                        data.resize(offset + len, 0);
                    }
                    data[offset..offset + len].fill(byte);
                }
                Ok(()) | Err(Error::NoSpace | Error::Refused) =>
                {}
                Err(e) => panic!("write refused: {e:?}"),
            }
        }

        /// Give a socket or a FIFO a new object.
        fn renew(&mut self, node: u64)
        {
            let r = NodeRef::unpack(node).expect("40 bits");
            let Some(Model::Rendezvous(kind, old)) = self.model.get(&node).cloned()
            else
            {
                panic!("a rendezvous node");
            };
            match self.tree.renew(&mut self.src, r)
            {
                Ok(new) =>
                {
                    assert_ne!(new, old);
                    self.model.insert(node, Model::Rendezvous(kind, new));
                }
                Err(Error::NoSpace | Error::Refused) =>
                {}
                Err(e) => panic!("renew refused: {e:?}"),
            }
        }

        fn truncate(&mut self, file: u64)
        {
            let len = self.rng.below(3 * PAGE_BYTES);
            let fref = NodeRef::unpack(file).expect("40 bits");
            self.tree
                .truncate(&mut self.src, fref, len as u64)
                .expect("a truncate takes no page");
            self.bytes_mut(file).resize(len, 0);
        }

        /// One operation at random, then the check of the whole tree.
        fn step(&mut self, seed: u64)
        {
            let dir = self.pick(Kind::Dir).expect("the root at least");
            let name = NAMES[self.rng.below(NAMES.len())];
            let file = self.pick(Kind::File);
            let kind = [Kind::Socket, Kind::Fifo][self.rng.below(2)];
            let rendezvous = self.pick(kind);
            match (self.rng.below(8), file, rendezvous)
            {
                (0 | 1, ..) => self.create(dir, name),
                (2, ..) => self.remove(dir, name),
                (3, ..) => self.rename(dir, name),
                (4 | 5, Some(file), _) => self.write(file),
                (6, Some(file), _) => self.truncate(file),
                (7, _, Some(node)) => self.renew(node),
                _ =>
                {}
            }
            assert_eq!(self.tree.nodes() as usize, self.model.len(), "seed {seed}");
            assert_eq!(
                self.src.held(),
                self.tree.pages_held() as usize,
                "seed {seed}"
            );
            assert!(self.tree.pages_held() <= self.bounds.pages, "seed {seed}");
            check(&self.tree, &mut self.src, &self.model, self.root.pack());
        }
    }

    /// Check every node of the model against the tree, from `dir`.
    fn check(tree: &Tree, src: &mut TestSource, model: &BTreeMap<u64, Model>, dir: u64)
    {
        let dref = NodeRef::unpack(dir).expect("40 bits");
        let Some(Model::Dir(entries)) = model.get(&dir)
        else
        {
            panic!("a directory");
        };
        assert_eq!(
            tree.stat(src, dref).map(|s| s.size),
            Ok(entries.len() as u64)
        );
        for (i, (name, id)) in entries.iter().enumerate()
        {
            let entry = tree
                .entry(src, dref, u32::try_from(i).expect("small"))
                .expect("a dir")
                .expect("an entry");
            assert_eq!(entry.name(), &name[..]);
            let (found, _) = tree.lookup(src, dref, name).expect("an entry");
            assert_eq!(found.pack(), *id);
            match model.get(id).expect("modelled")
            {
                Model::Dir(_) => check(tree, src, model, *id),
                Model::File(bytes) => assert_eq!(read_all(tree, src, found), *bytes),
                Model::Rendezvous(kind, object) =>
                {
                    assert_eq!(tree.object(src, found), Ok((*kind, *object)));
                    assert_eq!(tree.stat(src, found).map(|s| s.size), Ok(0));
                }
            }
        }
        let past = u32::try_from(entries.len()).expect("small");
        assert_eq!(tree.entry(src, dref, past), Ok(None));
    }

    /// Runs of random operations against a reference model, under bounds and
    /// source limits that refuse some of them: every accepted operation does
    /// what the model does, every refused one changes nothing, the pages the
    /// source holds are the ones the tree counts, and no page outlives the
    /// tree's files.
    #[test]
    fn random_operations_match_the_model()
    {
        for seed in 1..=40u64
        {
            let mut run = Run::new(seed);
            for _ in 0..300
            {
                run.step(seed);
            }
            while let Some(file) = run.pick(Kind::File)
            {
                let fref = NodeRef::unpack(file).expect("40 bits");
                run.tree
                    .truncate(&mut run.src, fref, 0)
                    .expect("a truncate");
                run.model.remove(&file);
            }
            assert_eq!(run.src.data_held(), 0, "seed {seed}");
            let objects = run
                .model
                .values()
                .filter(|m| matches!(m, Model::Rendezvous(..)))
                .count();
            assert_eq!(run.src.objects_held(), objects, "seed {seed}");
            assert_eq!(
                run.src.held(),
                run.tree.pages_held() as usize,
                "seed {seed}"
            );
        }
    }

    /// Every kind of node a tree holds, a removed one and a slot taken many
    /// times: what an ended tree's references can name.
    fn populated(tr: &mut Tree, src: &mut TestSource, root: NodeRef) -> Vec<NodeRef>
    {
        let mut refs = vec![root];
        let f = tr.create(src, root, b"f", Kind::File).expect("f");
        assert_eq!(tr.write(src, f, 0, &[7; PAGE_BYTES + 1]), Ok(()));
        let d = tr.create(src, root, b"d", Kind::Dir).expect("d");
        let s = tr.create(src, d, b"s", Kind::Socket).expect("s");
        let q = tr.create(src, d, b"q", Kind::Fifo).expect("q");
        let (hold, _, _) = tr.hold_copy(src, f, 0).expect("a hold").expect("a page");
        refs.extend([f, d, s, q, hold]);
        for _ in 0..5
        {
            refs.push(tr.create(src, root, b"churn", Kind::File).expect("churn"));
            tr.remove(src, root, b"churn").expect("removed");
        }
        refs
    }

    #[test]
    fn a_tree_of_a_reused_id_names_nothing_its_ended_tree_named()
    {
        let (mut old, mut src, root) = made(ROOMY, usize::MAX);
        let refs = populated(&mut old, &mut src, root);
        let mut next = BTreeMap::new();
        old.end(&mut src, |slot, generation| {
            assert!(
                next.insert(slot, generation).is_none(),
                "slot {slot} reported twice"
            );
        });
        // Every page and object went back, the hold's copy among them.
        assert_eq!((src.held(), src.objects_held()), (0, 0));
        assert_eq!(old.stat(&src, root), Err(Error::Stale));
        src.first = next;
        let mut new = Tree::new(3, ROOMY);
        let new_root = new.init(&mut src).expect("the root");
        let mut made = vec![new_root];
        let mut more = populated(&mut new, &mut src, new_root);
        made.append(&mut more);
        for i in 0..16
        {
            let name = [b'n', b'0' + i];
            made.push(
                new.create(&mut src, new_root, &name, Kind::Dir)
                    .expect("a dir"),
            );
        }
        for old_ref in &refs
        {
            assert_eq!(new.stat(&src, *old_ref), Err(Error::Stale), "{old_ref:?}");
            for made_ref in made.iter().filter(|m| m.slot == old_ref.slot)
            {
                assert!(
                    made_ref.generation > old_ref.generation,
                    "{made_ref:?} {old_ref:?}"
                );
            }
        }
    }

    #[test]
    fn a_spent_slot_is_never_taken()
    {
        let mut src = TestSource::with_limit(usize::MAX);
        src.first = BTreeMap::from([(0, None), (1, Some(9)), (2, None)]);
        let mut tr = Tree::new(3, ROOMY);
        let root = tr.init(&mut src).expect("the root");
        assert_eq!((root.slot, root.generation), (1, 9));
        assert_eq!(tr.root(), root);
        let a = tr.create(&mut src, root, b"a", Kind::File).expect("a");
        assert_eq!((a.slot, a.generation), (3, 0));
        // A slot whose last generation was the highest is spent once more.
        src.first = BTreeMap::from([(0, Some(u16::MAX))]);
        let mut last = Tree::new(4, ROOMY);
        let root = last.init(&mut src).expect("the root");
        assert_eq!((root.slot, root.generation), (0, u16::MAX));
        let mut next = BTreeMap::new();
        last.end(&mut src, |slot, generation| {
            next.insert(slot, generation);
        });
        assert_eq!(next.get(&0), Some(&None));
        src.first = next;
        let mut after = Tree::new(4, ROOMY);
        assert_eq!(after.init(&mut src).map(|r| r.slot), Ok(1));
    }
}
