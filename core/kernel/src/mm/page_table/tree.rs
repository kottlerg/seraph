// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/mm/page_table/tree.rs

//! A user tree on host frames, for the tests of the walks and of the edits.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};

use super::*;
use crate::mm::paging::CacheMode;

/// Table frames on the host heap, each frame's host address standing for
/// its physical one. A freed frame stays allocated, so a walk that reads one
/// is reported by [`Space::audit`] and not undefined.
pub struct Arena
{
    pub live: RefCell<BTreeMap<u64, Box<Table>>>,
    pub freed: RefCell<Vec<Box<Table>>>,
    pub kept: RefCell<Vec<u64>>,
    /// Frames left to hand out.
    pub left: Cell<usize>,
}

pub fn new_table() -> Box<Table>
{
    Table::of(&[])
}

pub fn address(table: &Table) -> u64
{
    core::ptr::from_ref(table).expose_provenance() as u64
}

impl Reach for Arena
{
    fn virt(phys: u64) -> u64
    {
        phys
    }
}

impl TableFrames for Arena
{
    const POOLED: bool = true;

    unsafe fn alloc(&self) -> Option<u64>
    {
        self.left.set(self.left.get().checked_sub(1)?);
        let table = new_table();
        let phys = address(&table);
        self.live.borrow_mut().insert(phys, table);
        Some(phys)
    }

    unsafe fn free(&self, phys: u64)
    {
        let table = self.live.borrow_mut().remove(&phys);
        self.freed
            .borrow_mut()
            .push(table.expect("a frame of the arena, freed once"));
    }

    unsafe fn keep_for_demotion(&self, phys: u64)
    {
        self.kept.borrow_mut().push(phys);
    }

    unsafe fn take_kept(&self) -> Option<u64>
    {
        self.kept.borrow_mut().pop()
    }
}

/// A user tree whose root is at `level`.
pub struct Space
{
    root: Box<Table>,
    pub level: usize,
    pub arena: Arena,
}

/// The root levels of the paging modes: three, four and five levels.
pub const LEVELS: [usize; 3] = [2, 3, 4];

/// A 1 GiB-aligned user address whose index at every level from 2 to
/// `level`, the root's, is not 0, so a walk that passes over a level or
/// takes the wrong bits for it leaves the path. The spans below meet it in
/// their middle, so they cross an entry of every level under the root.
pub fn middle(level: usize) -> u64
{
    (2..=level).fold(0, |va, level| va | (3 << (12 + 9 * level)))
}

impl Space
{
    pub fn new(level: usize) -> Self
    {
        Self {
            root: new_table(),
            level,
            arena: Arena {
                live: RefCell::default(),
                freed: RefCell::default(),
                kept: RefCell::default(),
                left: Cell::new(usize::MAX),
            },
        }
    }

    pub fn root(&self) -> Root<'_>
    {
        Root {
            table: &self.root,
            level: self.level,
        }
    }

    pub fn tables(&self) -> UserTables<'_, Arena>
    {
        UserTables {
            root: self.root(),
            frames: &self.arena,
        }
    }

    /// The entry of `va` at `level`, whose table exists.
    pub fn slot(&self, level: usize, va: u64) -> &AtomicU64
    {
        self.tables()
            .find(va, level)
            .expect("a table")
            .slot(level, va)
    }

    /// Promote the window at `window`, as an edit does.
    pub fn promote(&self, window: u64) -> bool
    {
        let Some(table) = self.tables().promote(window)
        else
        {
            return false;
        };
        // SAFETY: `promote` returned the table for this window, and no
        // other thread reads the tree.
        unsafe {
            self.tables()
                .finish_promotion(window, table, &Flushed::of_no_cpu());
        };
        true
    }

    /// The tables under the root, each once, and the number of large leaves.
    pub fn named(&self) -> (BTreeSet<u64>, usize)
    {
        fn visit(table: &Table, level: usize, seen: &mut BTreeSet<u64>, large: &mut usize)
        {
            for word in table.words()
            {
                match Entries::directory(word, level)
                {
                    Directory::Table(phys) =>
                    {
                        assert!(seen.insert(phys), "a table named twice");
                        if level > 1
                        {
                            // SAFETY: a table of the arena, whose memory
                            // outlives the test's walks even once freed.
                            visit(unsafe { Table::at(phys) }, level - 1, seen, large);
                        }
                    }
                    Directory::Leaf => *large += 1,
                    Directory::Absent => (),
                }
            }
        }
        let (mut seen, mut large) = (BTreeSet::new(), 0);
        visit(&self.root, self.level, &mut seen, &mut large);
        (seen, large)
    }

    /// Fail unless the arena's live frames are exactly the tables the tree
    /// names, each once, and one kept frame for each large leaf.
    pub fn audit(&self)
    {
        let (mut seen, large) = self.named();
        let kept = self.arena.kept.borrow();
        assert_eq!(kept.len(), large, "one kept frame for each large leaf");
        for &frame in kept.iter()
        {
            assert!(seen.insert(frame), "a kept frame the tree still names");
        }
        let live: BTreeSet<u64> = self.arena.live.borrow().keys().copied().collect();
        assert_eq!(seen, live, "a leaked frame, or a freed one still in use");
    }
}

pub const WINDOW: u64 = LARGE_PAGE_SIZE;
pub const FRAMES: u64 = 0x1_4000_0000;

pub const RO: PageFlags = PageFlags {
    readable: true,
    writable: false,
    executable: false,
    cache: CacheMode::WriteBack,
};
pub const RW: PageFlags = PageFlags {
    writable: true,
    ..RO
};
pub const RX: PageFlags = PageFlags {
    executable: true,
    ..RO
};
pub const DEVICE: PageFlags = PageFlags {
    cache: CacheMode::Uncacheable,
    ..RW
};
pub const ALL: LeafGrant = LeafGrant {
    writable: true,
    executable: true,
};
pub const NONE: LeafGrant = LeafGrant {
    writable: false,
    executable: false,
};

/// A xorshift generator of a test's operations.
pub struct Random(pub u64);

impl Random
{
    pub fn below(&mut self, end: usize) -> usize
    {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from((self.0 >> 11) % end as u64).expect("below end")
    }
}
