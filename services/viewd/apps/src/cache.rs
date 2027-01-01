// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/apps/src/cache.rs

//! The files the app trees' reads go through, kept open between requests
//! ([`FileCache`]): the last [`FILES_HELD`] files opened or read, by the
//! node they are served at, each with the memory its check keeps nodes in.
//! Every client's opens and reads share them, so what they hold is bounded
//! whatever the clients hold open: an open of a client is its session's record
//! alone, and a read of a file that is not held opens it again. A client that
//! reads many files in turn makes another's reads open theirs again, and
//! refuses none.
//!
//! A held file proves nothing about a byte: each read checks the blocks it
//! hands over ([`crate::FileCheck`]).

use alloc::boxed::Box;

use crate::check::HeapCache;
use crate::node::AppNode;

/// The files held at once (docs/limits.md).
pub const FILES_HELD: usize = 16;

/// Why a read of a held file failed, with the error it ends in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Failed<E>
{
    /// A call on the store's server failed, as on a file opened before the
    /// server's restart: a file held from before the request is opened again,
    /// once.
    Store(E),
    /// The read is refused: what the file holds does not check, or memory is
    /// short. It is not tried again.
    Refused(E),
}

impl<E> Failed<E>
{
    /// The error, however the read failed.
    fn into_error(self) -> E
    {
        match self
        {
            Self::Store(error) | Self::Refused(error) => error,
        }
    }
}

/// A place for one held file.
struct Slot<F>
{
    /// The file, boxed, and the node it is served at; `None` while none is
    /// held.
    file: Option<(AppNode, Box<F>)>,
    /// The memory of the nodes the file's check keeps, the place's own: the
    /// next file held here keeps its nodes in it.
    nodes: HeapCache,
}

/// The files held, at most [`FILES_HELD`]. See the module docs.
pub struct FileCache<F>
{
    /// Every place, the least recently used first.
    slots: [Slot<F>; FILES_HELD],
}

impl<F> Default for FileCache<F>
{
    fn default() -> Self
    {
        Self {
            slots: core::array::from_fn(|_| Slot {
                file: None,
                nodes: HeapCache::default(),
            }),
        }
    }
}

impl<F> FileCache<F>
{
    /// The place that holds the file served at `node`.
    fn place_of(&self, node: AppNode) -> Option<usize>
    {
        self.slots
            .iter()
            .position(|slot| slot.file.as_ref().is_some_and(|(held, _)| *held == node))
    }

    /// The file served at `node`, when it is held; its place among the
    /// recently used does not change.
    #[must_use]
    pub fn held(&self, node: AppNode) -> Option<&F>
    {
        let slot = self.slots.get(self.place_of(node)?)?;
        slot.file.as_ref().map(|(_, file)| file.as_ref())
    }

    /// The place `at`, made the most recently used.
    fn touch(&mut self, at: usize) -> &mut Slot<F>
    {
        if let Some(used) = self.slots.get_mut(at..)
            && !used.is_empty()
        {
            used.rotate_left(1);
        }
        let [.., last] = &mut self.slots;
        last
    }

    /// The place the file served at `node` is to be held in, made the most
    /// recently used: its own, or an empty one, or that of the file least
    /// recently used.
    fn place_for(&mut self, node: AppNode) -> &mut Slot<F>
    {
        let at = self
            .place_of(node)
            .or_else(|| self.slots.iter().position(|slot| slot.file.is_none()))
            .unwrap_or(0);
        self.touch(at)
    }

    /// Open the file served at `node` with `open`, which is given the
    /// memory its check keeps nodes in, and hold it, in place of the one held
    /// for the node. The file whose place it takes is dropped once the new one
    /// is held, and before this returns: a drop calls the file's store's
    /// server, so it belongs within the bound the caller makes this call under.
    ///
    /// # Errors
    ///
    /// `open`'s error; no file is then held for `node`.
    pub fn open<E>(
        &mut self,
        node: AppNode,
        open: impl FnOnce(&mut HeapCache) -> Result<F, E>,
    ) -> Result<(), E>
    {
        let slot = self.place_for(node);
        let replaced = slot.file.take();
        slot.file = Some((node, Box::new(open(&mut slot.nodes)?)));
        drop(replaced);
        Ok(())
    }

    /// Run `read` on the file served at `node`: the one held, or, when none
    /// is or a call on the held one fails ([`Failed::Store`]), the one `open`
    /// opens, held from then on. A file whose read fails is held no longer. So
    /// a request opens a file once at most, and reads twice at most. The files
    /// no longer held are dropped after the last read, since a drop calls the
    /// store's server.
    ///
    /// # Errors
    ///
    /// `open`'s error, or the last read's.
    pub fn read<R, E>(
        &mut self,
        node: AppNode,
        open: impl FnOnce(&mut HeapCache) -> Result<F, E>,
        mut read: impl FnMut(&mut F, &mut HeapCache) -> Result<R, Failed<E>>,
    ) -> Result<R, E>
    {
        let mut stale = None;
        if let Some(at) = self.place_of(node)
        {
            let slot = self.touch(at);
            if let Some((_, file)) = &mut slot.file
            {
                match read(file, &mut slot.nodes)
                {
                    Ok(done) => return Ok(done),
                    Err(failed) =>
                    {
                        stale = slot.file.take();
                        if let Failed::Refused(error) = failed
                        {
                            return Err(error);
                        }
                    }
                }
            }
        }
        let slot = self.place_for(node);
        let replaced = slot.file.take();
        let mut file = Box::new(open(&mut slot.nodes)?);
        let done = read(&mut file, &mut slot.nodes).map_err(Failed::into_error)?;
        slot.file = Some((node, file));
        drop((stale, replaced));
        Ok(done)
    }
}

#[cfg(test)]
mod tests
{
    use core::cell::Cell;

    use objsig::app::LineRole;
    use objsig::app::tree::BLOCK_LEN;

    use super::*;
    use crate::check::tests::{bytes, line_of, tree_file};
    use crate::{Fault, FileCheck, FileLine, Sha512Tree, Walk};

    /// The answer of a store that is down.
    const DOWN: &str = "down";

    /// A store of files over one block, each with its tree file, whose server
    /// can restart: a file opened before the restart answers no read.
    struct Store
    {
        files: Vec<(Vec<u8>, Vec<u8>, FileLine)>,
        started: Cell<u32>,
        opens: Cell<usize>,
    }

    /// A file of a [`Store`], open.
    struct Open
    {
        file: usize,
        started: u32,
        check: FileCheck,
    }

    impl Store
    {
        fn new(files: usize) -> Self
        {
            let files = (0..files)
                .map(|at| {
                    let file = bytes(66 * BLOCK_LEN + at, u8::try_from(at).unwrap());
                    let line = line_of(&file, LineRole::Data);
                    let tree = tree_file(&file);
                    (file, tree, line)
                })
                .collect();
            Self {
                files,
                started: Cell::new(0),
                opens: Cell::new(0),
            }
        }

        /// Run `with` on the walk of the file `file`'s tree file.
        fn walk<T>(
            &self,
            file: usize,
            nodes: &mut HeapCache,
            with: impl FnOnce(
                &mut Walk<
                    '_,
                    Sha512Tree,
                    HeapCache,
                    &mut dyn FnMut(u64, &mut [u8]) -> Result<(), Fault>,
                >,
            ) -> T,
        ) -> T
        {
            let tree = &self.files[file].1;
            let mut read = |offset: u64, out: &mut [u8]| {
                let at = usize::try_from(offset).unwrap();
                out.copy_from_slice(&tree[at..at + out.len()]);
                Ok(())
            };
            with(&mut Walk {
                hash: &Sha512Tree,
                cache: nodes,
                read: &mut read,
                scratch: &mut [0; BLOCK_LEN],
            })
        }

        fn open(&self, node: AppNode, nodes: &mut HeapCache) -> Result<Open, &'static str>
        {
            self.opens.set(self.opens.get() + 1);
            let file = node.node as usize;
            let (_, tree, line) = &self.files[file];
            let mut check = FileCheck::new(line).unwrap();
            nodes.reserve(check.levels()).unwrap();
            self.walk(file, nodes, |walk| check.open(walk, tree.len() as u64))
                .map_err(|_| "tree")?;
            Ok(Open {
                file,
                started: self.started.get(),
                check,
            })
        }

        /// Block `index` of an open file, checked.
        fn block(
            &self,
            open: &mut Open,
            nodes: &mut HeapCache,
            index: usize,
        ) -> Result<Vec<u8>, Failed<&'static str>>
        {
            if open.started != self.started.get()
            {
                return Err(Failed::Store(DOWN));
            }
            let block = self.files[open.file]
                .0
                .chunks(BLOCK_LEN)
                .nth(index)
                .unwrap();
            self.walk(open.file, nodes, |walk| {
                open.check
                    .block(walk, index as u64, block)
                    .map(|checked| checked.bytes().to_vec())
            })
            .map_err(|_| Failed::Refused("check"))
        }

        /// A client's read of block `index` of the file at `node` through
        /// `cache`.
        fn read(
            &self,
            cache: &mut FileCache<Open>,
            node: AppNode,
            index: usize,
        ) -> Result<Vec<u8>, &'static str>
        {
            cache.read(
                node,
                |nodes| self.open(node, nodes),
                |open, nodes| self.block(open, nodes, index),
            )
        }

        fn stored(&self, node: AppNode, index: usize) -> &[u8]
        {
            self.files[node.node as usize]
                .0
                .chunks(BLOCK_LEN)
                .nth(index)
                .unwrap()
        }
    }

    fn node(file: usize) -> AppNode
    {
        AppNode {
            app: 3,
            node: u32::try_from(file).unwrap(),
        }
    }

    // Defect caught: a held file answered for another, or a check that goes on
    // from the nodes another file left in its place, when two clients read
    // more files than are held in turn; and a client whose open's file was
    // evicted refused.
    #[test]
    fn clients_that_read_more_files_than_are_held_read_their_own_bytes()
    {
        let store = Store::new(FILES_HELD + 5);
        let mut cache = FileCache::default();
        for turn in 0..3
        {
            for file in 0..store.files.len()
            {
                let other = store.files.len() - 1 - file;
                for (file, index) in [(file, turn * 30), (other, 66 - turn)]
                {
                    let index = index.min(65);
                    let read = store.read(&mut cache, node(file), index).unwrap();
                    assert_eq!(read, store.stored(node(file), index), "{file} {index}");
                }
            }
        }
        assert!(store.opens.get() > store.files.len());
    }

    // Defect caught: a file opened again for a read it is held for; and one
    // dropped although it was used after another.
    #[test]
    fn the_file_least_recently_used_goes_first()
    {
        let store = Store::new(FILES_HELD + 1);
        let mut cache = FileCache::default();
        for file in 0..FILES_HELD
        {
            store.read(&mut cache, node(file), 0).unwrap();
        }
        assert_eq!(store.opens.get(), FILES_HELD);
        // The first is used again, so the second is the one the next evicts.
        store.read(&mut cache, node(0), 65).unwrap();
        store.read(&mut cache, node(FILES_HELD), 0).unwrap();
        assert_eq!(store.opens.get(), FILES_HELD + 1);
        assert!(cache.held(node(0)).is_some());
        assert!(cache.held(node(1)).is_none());
    }

    // Defect caught: an open that outlives a restart of its store's server
    // refused for good; or a server that never answers asked again and again
    // in one request.
    #[test]
    fn a_file_of_a_restarted_server_is_opened_again_once()
    {
        let store = Store::new(1);
        let mut cache = FileCache::default();
        store.read(&mut cache, node(0), 0).unwrap();
        store.started.set(1);
        let read = store.read(&mut cache, node(0), 1).unwrap();
        assert_eq!(read, store.stored(node(0), 1));
        assert_eq!(store.opens.get(), 2);
        let mut reads = 0;
        let refused = cache.read(
            node(0),
            |nodes| store.open(node(0), nodes),
            |_, _| -> Result<(), _> {
                reads += 1;
                Err(Failed::Store(DOWN))
            },
        );
        assert_eq!((refused, reads, store.opens.get()), (Err(DOWN), 2, 3));
        // Neither file is held: the next request opens it.
        assert!(cache.held(node(0)).is_none());
        store.read(&mut cache, node(0), 0).unwrap();
    }

    // Defect caught: a file that does not check read again in the same
    // request, or its file kept, so that a store repaired since stays
    // refused; or a byte handed over unchecked because the file is held.
    #[test]
    fn a_changed_file_is_refused_and_held_no_longer()
    {
        let mut store = Store::new(1);
        let mut cache = FileCache::default();
        store.read(&mut cache, node(0), 2).unwrap();
        store.files[0].0[2 * BLOCK_LEN] ^= 1;
        assert_eq!(store.read(&mut cache, node(0), 2), Err("check"));
        assert_eq!(store.opens.get(), 1);
        assert!(cache.held(node(0)).is_none());
        // Its other blocks read, and the block once it is repaired.
        store.read(&mut cache, node(0), 3).unwrap();
        store.files[0].0[2 * BLOCK_LEN] ^= 1;
        store.read(&mut cache, node(0), 2).unwrap();
    }

    // Defect caught: an open that fails, for want of memory or on the store,
    // leaving a file held for its node or a place that is not used again.
    #[test]
    fn a_failed_open_holds_nothing_and_can_be_tried_again()
    {
        let store = Store::new(FILES_HELD);
        let mut cache = FileCache::default();
        for file in 0..FILES_HELD
        {
            store.read(&mut cache, node(file), 0).unwrap();
        }
        let absent = node(FILES_HELD);
        for _ in 0..3
        {
            assert_eq!(cache.open(absent, |_| Err("memory")).err(), Some("memory"));
        }
        assert!(cache.held(absent).is_none());
        // One place was given up, not three.
        assert_eq!(
            (0..FILES_HELD)
                .filter(|&f| cache.held(node(f)).is_some())
                .count(),
            FILES_HELD - 1
        );
        store.read(&mut cache, node(0), 0).unwrap();
        assert_eq!(
            (0..FILES_HELD)
                .filter(|&f| cache.held(node(f)).is_some())
                .count(),
            FILES_HELD
        );
    }

    /// A file that counts its drops.
    struct Counted<'c>(&'c Cell<usize>);

    impl Drop for Counted<'_>
    {
        fn drop(&mut self)
        {
            self.0.set(self.0.get() + 1);
        }
    }

    // Defect caught: a file an opening puts out handed to the caller, whose drop
    // then calls a store's server outside the request's bound, or dropped before
    // the opening.
    #[test]
    fn a_file_an_opening_puts_out_is_dropped_within_it()
    {
        let dropped = Cell::new(0);
        let mut cache = FileCache::default();
        for file in 0..=FILES_HELD
        {
            let opened = cache.open(node(file), |_| {
                assert_eq!(dropped.get(), 0);
                Ok::<_, ()>(Counted(&dropped))
            });
            assert_eq!(opened, Ok(()));
        }
        assert_eq!(dropped.get(), 1);
        // The node's own file, replaced by one opened afresh.
        assert_eq!(
            cache.open(node(FILES_HELD), |_| Ok::<_, ()>(Counted(&dropped))),
            Ok(())
        );
        assert_eq!(dropped.get(), 2);
    }

    // Defect caught: a file dropped, which calls its store's server, before
    // the read that evicted it is done.
    #[test]
    fn an_evicted_file_is_dropped_after_the_read()
    {
        let dropped = Cell::new(0);
        let mut cache = FileCache::default();
        for file in 0..=FILES_HELD
        {
            let read = cache.read(
                node(file),
                |_| Ok::<_, ()>(Counted(&dropped)),
                |_, _| Ok(dropped.get()),
            );
            assert_eq!(read, Ok(0));
        }
        assert_eq!(dropped.get(), 1);
    }
}
