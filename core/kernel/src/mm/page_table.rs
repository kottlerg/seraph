// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/mm/page_table.rs

//! The page-table algorithm of both architectures.
//!
//! An architecture's paging module supplies its encoding of an entry
//! ([`EntryFormat`], as `arch::current::paging::Entries`), its invalidation
//! instructions, and its set-up and activation. Everything that walks a table
//! is here: the kernel's own mappings ([`map_page`], [`map_large_page`]) and
//! every read and edit of a user address space's tables ([`UserTables`]).
//!
//! Nothing here touches a TLB. An edit reports what it changed (a
//! [`MapOutcome`], the frames it cleared, the tables it freed), and the address
//! space owes the invalidation and holds back every frame until it is done
//! (`mm::address_space`).
//!
//! Levels count from 0, the table of 4 KiB leaves, up to the root. A table is
//! an array of atomic words ([`Table`]): the processor sets a leaf's accessed
//! and dirty bits, and on RISC-V the lock-free fault path does, whatever lock
//! the kernel holds.

use core::ops::Range;
use core::sync::atomic::{AtomicU64, Ordering, fence};

use crate::arch::current::paging::{Entries, next_level_boundary, table_index};
use crate::mm::PAGE_SIZE;
use crate::mm::paging::{
    EmptyTables, LARGE_PAGE_SIZE, LeafGrant, MapOutcome, PageFlags, PagingError, PoolState,
    phys_to_virt,
};

/// Entries of one table.
pub const TABLE_ENTRIES: usize = 512;

/// Bytes one page maps, as an address step.
const PAGE: u64 = PAGE_SIZE as u64;

/// Bytes one [`UserTables::map_group`] maps: a 64 KiB Svnapot group on RISC-V,
/// one page on x86-64, which has no groups.
pub const GROUP_BYTES: u64 = (Entries::GROUP_PAGES as u64).wrapping_mul(PAGE);

// ── The encoding ──────────────────────────────────────────────────────────────

/// What a present or absent entry above level 0 is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Directory
{
    /// Not present.
    Absent,
    /// A leaf above level 0.
    Leaf,
    /// The table at this physical address.
    Table(u64),
}

/// An architecture's encoding of a page-table entry, and of the groups of
/// level 0 entries that it lets stand for one larger translation.
///
/// An architecture without groups takes the defaults of the group functions,
/// under which every page is a group of its own.
pub trait EntryFormat
{
    /// The bit an access through a leaf sets.
    const ACCESSED: u64;
    /// The bits a leaf holds as its own while it stands in a group or a
    /// window with others: accessed and dirty, which hardware sets per leaf.
    const OWN: u64;
    /// The mark of a user table's entry that names a table the address space's
    /// own pool funded, which hardware ignores.
    const POOLED: u64;
    /// Pages one group maps.
    const GROUP_PAGES: usize = 1;

    /// Level of the root table under the active paging mode.
    fn root_level() -> usize;
    /// End of the user half: a walk of a whole user tree stops here.
    fn user_half_end() -> u64;

    /// Whether the entry `word` is present.
    fn is_present(word: u64) -> bool;
    /// What the entry `word` of a table at `level`, above 0, is.
    fn directory(word: u64, level: usize) -> Directory;
    /// The physical address in the entry `word`: the table a directory entry
    /// names, or the frame of a leaf in no group.
    fn phys(word: u64) -> u64;

    /// The entry of a kernel table that names the table at `phys`.
    fn table(phys: u64) -> u64;
    /// The entry of a user table that names the table at `phys`.
    fn user_table(phys: u64) -> u64;

    /// A supervisor 4 KiB leaf.
    fn page(phys: u64, flags: PageFlags) -> u64;
    /// A supervisor 2 MiB leaf of level 1.
    fn large_page(phys: u64, flags: PageFlags) -> u64;
    /// A user 4 KiB leaf that records `grant`.
    fn user_page(phys: u64, flags: PageFlags, grant: LeafGrant) -> u64;

    /// The user leaf a permission change to the rights of `flags` makes of
    /// the present user leaf `prior`, which is in no group: its frame, memory
    /// type and grant are kept, whatever `flags.cache` says.
    ///
    /// # Errors
    /// [`PagingError::NotGranted`] when `flags` asks for write or execute that
    /// the leaf's grant lacks.
    fn protected(prior: u64, flags: PageFlags) -> Result<u64, PagingError>;
    /// Whether the user leaf `new` allows every user access `prior` allows.
    fn allows_all_of(new: u64, prior: u64) -> bool;

    /// The bits a window's level 0 leaves share when the first of them,
    /// `first`, is one a 2 MiB user leaf can stand for; `None` otherwise.
    fn window_attrs(first: u64) -> Option<u64>;
    /// Whether the level 0 leaf `word` maps `phys`, a frame at its VA's offset
    /// in a 2 MiB window, with the shared bits `attrs`, its own bits and its
    /// group aside.
    fn maps_alike(word: u64, attrs: u64, phys: u64) -> bool;
    /// The 2 MiB user leaf at `phys` with the shared bits `attrs`.
    fn large_leaf(attrs: u64, phys: u64) -> u64;
    /// The bits of `bits` that a leaf with the attributes of `leaf` takes as its
    /// own.
    fn own_bits(leaf: u64, bits: u64) -> u64;
    /// Whether `word`, a level 1 entry, is a 2 MiB user leaf.
    fn is_user_large_leaf(word: u64) -> bool;
    /// The frame the 2 MiB user leaf `leaf` maps at `va`.
    fn large_leaf_frame(leaf: u64, va: u64) -> u64;
    /// The 4 KiB leaf that the 2 MiB user leaf `leaf` stands for at `va`, in no
    /// group. What every reader of a page of a large leaf reports.
    fn large_leaf_member(leaf: u64, va: u64) -> u64;
    /// The entry a demotion of `leaf` writes at `va`: [`Self::large_leaf_member`],
    /// in its group.
    fn demoted_member(leaf: u64, va: u64) -> u64
    {
        Self::large_leaf_member(leaf, va)
    }

    /// The frame the level 0 leaf `word` maps at `va`, in a group or not.
    fn frame(word: u64, _va: u64) -> u64
    {
        Self::phys(word)
    }
    /// Whether the level 0 entry `word` is a member of a group.
    fn is_grouped(_word: u64) -> bool
    {
        false
    }
    /// Make the group that holds `va`'s leaf in the level 0 table `table` the
    /// pages it stands for, before one of them changes. Each page then holds
    /// the own bits any member held.
    fn part_group(_table: &Table, _va: u64) {}
    /// Make the group that holds `va`, whose page now maps `phys`, one
    /// translation when its leaves allow it.
    fn join_group(_table: &Table, _va: u64, _phys: u64) {}
    /// Write the group at `va` as one translation whose first leaf is `first`;
    /// `false`, writing nothing, when a page of it is mapped.
    fn install_group(_table: &Table, _va: u64, _first: u64) -> bool
    {
        false
    }
    /// Whether the page at `va`, whose level 0 entry is `word`, is present and
    /// may have been accessed: a group answers for each of its pages.
    fn is_accessed(_table: &Table, _va: u64, word: u64) -> bool
    {
        Self::is_present(word) && word & Self::ACCESSED != 0
    }
}

// ── Tables ────────────────────────────────────────────────────────────────────

/// One table: 512 entries, each read and written as an atomic word.
#[repr(C, align(4096))]
pub struct Table([AtomicU64; TABLE_ENTRIES]);

impl Table
{
    /// The table at the virtual address `virt`.
    ///
    /// # Safety
    /// `virt` is the address of a page-aligned table frame that stays one for
    /// `'a` and is reached only as atomic words meanwhile.
    #[inline]
    pub unsafe fn at<'a>(virt: u64) -> &'a Self
    {
        // SAFETY: the caller's contract; the layout is that of 512 words.
        unsafe { &*(virt as *const Self) }
    }

    /// The entry `va` selects at `level`, this table's level.
    #[expect(
        clippy::indexing_slicing,
        reason = "table_index keeps nine bits, so the index is below 512 and no check is emitted"
    )]
    #[inline]
    pub fn slot(&self, level: usize, va: u64) -> &AtomicU64
    {
        &self.0[table_index(level, va)]
    }

    /// The word of the entry `va` selects at `level`, this table's level.
    #[inline]
    pub fn entry(&self, level: usize, va: u64) -> u64
    {
        self.slot(level, va).load(Ordering::Relaxed)
    }

    /// A table that holds `words`, and zeros after them.
    #[cfg(test)]
    #[expect(
        clippy::large_stack_frames,
        reason = "host tests alone build a table by value, on a thread's 2 MiB stack"
    )]
    pub fn of(words: &[u64]) -> Box<Self>
    {
        let table = Box::new(Self([const { AtomicU64::new(0) }; TABLE_ENTRIES]));
        for (slot, &word) in table.0.iter().zip(words)
        {
            slot.store(word, Ordering::Relaxed);
        }
        table
    }

    /// The word of every entry, in VA order.
    #[cfg(test)]
    pub fn words(&self) -> Vec<u64>
    {
        self.0
            .iter()
            .map(|slot| slot.load(Ordering::Relaxed))
            .collect()
    }

    /// Every entry, in VA order.
    #[inline]
    pub fn slots(&self) -> &[AtomicU64; TABLE_ENTRIES]
    {
        &self.0
    }

    /// Whether no entry is present.
    fn is_empty(&self) -> bool
    {
        self.0
            .iter()
            .all(|slot| !Entries::is_present(slot.load(Ordering::Relaxed)))
    }

    /// Whether the first and the last entry of this level 0 table are
    /// present: a window filled in VA order, or in reverse, completes at one
    /// of them, so this rules most incomplete windows out.
    #[inline]
    fn ends_present(&self) -> bool
    {
        let [first, .., last] = &self.0;
        [first, last]
            .iter()
            .all(|slot| Entries::is_present(slot.load(Ordering::Relaxed)))
    }
}

/// The root table of a tree and its level.
#[derive(Clone, Copy)]
pub struct Root<'a>
{
    table: &'a Table,
    level: usize,
}

impl Root<'_>
{
    /// The root at the virtual address `virt`, at the level of the active paging
    /// mode.
    ///
    /// # Safety
    /// As [`Table::at`], for a root the active mode walks.
    #[inline]
    pub unsafe fn at(virt: u64) -> Self
    {
        Self {
            // SAFETY: the caller's contract.
            table: unsafe { Table::at(virt) },
            level: Entries::root_level(),
        }
    }
}

/// The table at level `stop` on the path of `va` under `root`, or `None` when an
/// entry on the path names no table. Reads each entry with `order`: a walk that
/// holds off no writer passes `Acquire`, so that it finds a new table filled.
///
/// # Safety
/// `root` is a live root whose reachable tables stay live as long as it, and
/// `to_virt` gives the address each is reached at.
#[inline]
pub unsafe fn find_table(
    root: Root<'_>,
    va: u64,
    stop: usize,
    order: Ordering,
    to_virt: impl Fn(u64) -> u64,
) -> Option<&Table>
{
    let Root {
        mut table,
        mut level,
    } = root;
    while level > stop
    {
        let Directory::Table(phys) = Entries::directory(table.slot(level, va).load(order), level)
        else
        {
            return None;
        };
        // SAFETY: a directory entry names a live table (caller's contract).
        table = unsafe { Table::at(to_virt(phys)) };
        level = level.wrapping_sub(1);
    }
    Some(table)
}

/// The frame and the leaf of the page `va` under `root`, as
/// [`UserTables::translate`] returns them, each entry above level 0 read with
/// `order`, as [`find_table`] reads it.
///
/// # Safety
/// As [`find_table`].
#[inline]
pub unsafe fn translate(
    root: Root<'_>,
    va: u64,
    order: Ordering,
    to_virt: impl Fn(u64) -> u64,
) -> Option<(u64, u64)>
{
    // SAFETY: the caller's contract.
    let directory = unsafe { find_table(root, va, 1, order, &to_virt) }?;
    let word = directory.slot(1, va).load(order);
    match Entries::directory(word, 1)
    {
        Directory::Table(phys) =>
        {
            // SAFETY: a present directory entry names a live table (caller's
            // contract).
            let leaf = unsafe { Table::at(to_virt(phys)) }.entry(0, va);
            Entries::is_present(leaf).then(|| (Entries::frame(leaf, va), leaf))
        }
        Directory::Leaf if Entries::is_user_large_leaf(word) =>
        {
            let leaf = Entries::large_leaf_member(word, va);
            Some((Entries::phys(leaf), leaf))
        }
        Directory::Leaf | Directory::Absent => None,
    }
}

// ── The kernel's mappings ─────────────────────────────────────────────────────

/// The table at level `stop` on the path of `virt`, building each missing table
/// from `pool`.
fn kernel_table(
    root_va: u64,
    virt: u64,
    stop: usize,
    pool: &mut PoolState,
) -> Result<&'static Table, PagingError>
{
    // SAFETY: root_va is the root under construction, a frame `pool` handed
    // out (map_page's contract).
    let mut table = unsafe { Table::at(root_va) };
    for level in (0..=Entries::root_level())
        .rev()
        .take_while(|&level| level > stop)
    {
        let slot = table.slot(level, virt);
        let word = slot.load(Ordering::Relaxed);
        let phys = if Entries::is_present(word)
        {
            Entries::phys(word)
        }
        else
        {
            let (frame_va, frame) = pool.alloc_frame()?;
            // SAFETY: the pool hands each frame out once, at a writable
            // address, and no entry names it yet.
            unsafe { core::ptr::write_bytes(frame_va as *mut u8, 0, PAGE_SIZE) };
            slot.store(Entries::table(frame), Ordering::Release);
            frame
        };
        // SAFETY: every table under this root is a frame of `pool`, which it
        // resolves (a seed frame through the image, a carve frame through the
        // direct map, which stage 1 maps over the carve).
        table = unsafe { Table::at(pool.phys_to_virt(phys)) };
    }
    Ok(table)
}

/// Map the 4 KiB page `virt` to `phys` with `flags` in the kernel tables under
/// construction at `root_va`, a frame of `pool`, which supplies missing tables.
///
/// # Errors
/// [`PagingError::OutOfFrames`] when `pool` is empty.
pub fn map_page(
    root_va: u64,
    virt: u64,
    phys: u64,
    flags: PageFlags,
    pool: &mut PoolState,
) -> Result<(), PagingError>
{
    kernel_table(root_va, virt, 0, pool)?
        .slot(0, virt)
        .store(Entries::page(phys, flags), Ordering::Relaxed);
    Ok(())
}

/// As [`map_page`], for the 2 MiB page at `virt`.
///
/// # Errors
/// As [`map_page`].
pub fn map_large_page(
    root_va: u64,
    virt: u64,
    phys: u64,
    flags: PageFlags,
    pool: &mut PoolState,
) -> Result<(), PagingError>
{
    kernel_table(root_va, virt, 1, pool)?
        .slot(1, virt)
        .store(Entries::large_page(phys, flags), Ordering::Relaxed);
    Ok(())
}

// ── User tables ───────────────────────────────────────────────────────────────

/// How the frames of a table tree are reached.
pub trait Reach
{
    /// The address the table frame at `phys` is reached at.
    fn virt(phys: u64) -> u64;
}

/// Table frames reached through the direct map.
pub struct DirectMapped;

impl Reach for DirectMapped
{
    #[inline]
    fn virt(phys: u64) -> u64
    {
        phys_to_virt(phys)
    }
}

/// Where a user tree's table frames come from.
pub trait TableFrames: Reach
{
    /// Whether the frames are the address space's own pool, which takes them
    /// back when a table empties and keeps one for each large leaf.
    const POOLED: bool;

    /// A zeroed frame, or `None` when none is left.
    ///
    /// # Safety
    /// The caller holds the tree's lock.
    unsafe fn alloc(&self) -> Option<u64>;

    /// Take back the frame `phys`.
    ///
    /// # Safety
    /// As [`Self::alloc`], which gave the frame; no entry names it, and the
    /// lock is held until no CPU can walk it.
    unsafe fn free(&self, phys: u64);

    /// Keep the frame `phys`, the leaf table a promotion replaced, for the
    /// demotion of a large leaf.
    ///
    /// # Safety
    /// As [`Self::free`], and no CPU can walk the frame any more.
    unsafe fn keep_for_demotion(&self, phys: u64);

    /// A frame [`Self::keep_for_demotion`] kept.
    ///
    /// # Safety
    /// The caller holds the tree's lock.
    unsafe fn take_kept(&self) -> Option<u64>;
}

/// What a harvest does with a large leaf that reads accessed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WarmLargeLeaf
{
    /// Keep it, and clear its accessed bit when the harvest reported its window.
    Keep,
    /// Demote it when the harvest reported a page of it, so that the next
    /// harvest reads each page's own bit.
    Split,
}

/// A user address space's tables, walked and edited while its lock is held.
///
/// A 2 MiB-aligned window whose 512 leaves are one translation may be held as
/// one level 1 leaf: a cache of those leaves, which every function here reads
/// and changes as the leaves it stands for
/// (core/kernel/docs/memory-internals.md § Large Leaves).
pub struct UserTables<'a, S>
{
    root: Root<'a>,
    frames: &'a S,
}

impl<'a, S: TableFrames> UserTables<'a, S>
{
    /// The tables under the root at the virtual address `root_virt`, whose
    /// frames come from `frames`.
    ///
    /// # Safety
    /// `root_virt` is a live user root and `frames` the source of every user
    /// table under it. For `'a` the caller holds the lock every edit of the
    /// tree is made under, or no other CPU can reach the tree.
    #[inline]
    pub unsafe fn new(root_virt: u64, frames: &'a S) -> Self
    {
        Self {
            // SAFETY: the caller's contract.
            root: unsafe { Root::at(root_virt) },
            frames,
        }
    }

    /// The table at the physical address `phys`, which an entry of this tree
    /// names.
    #[inline]
    fn table_at(phys: u64) -> &'a Table
    {
        // SAFETY: a present directory entry names a live table of the tree,
        // which stays one while the lock is held: a frame is freed only once
        // no entry names it, and no caller keeps a reference past that.
        unsafe { Table::at(S::virt(phys)) }
    }

    /// The table at level `stop` on the path of `va`, or `None` when an entry
    /// on the path names no table.
    #[inline]
    fn find(&self, va: u64, stop: usize) -> Option<&'a Table>
    {
        // SAFETY: the tree's tables are live while its lock is held (`new`'s
        // contract). Relaxed: every table was linked under that lock.
        unsafe { find_table(self.root, va, stop, Ordering::Relaxed, S::virt) }
    }

    /// The level 0 table on the path of `va`, building each missing table and
    /// demoting a large leaf that maps `va`.
    #[expect(
        clippy::inline_always,
        reason = "each instance has one caller, which the per-page map inlines at both of its \
                  callers; out of line, every map pays a call for the walk"
    )]
    #[inline(always)]
    fn leaf_table_for_map(&self, va: u64) -> Result<&'a Table, PagingError>
    {
        // The syscall layer keeps user addresses below the user half's end; a
        // root index past it would reach the entries every space shares.
        debug_assert!(table_index(self.root.level, va) < TABLE_ENTRIES / 2);
        let mark = if S::POOLED { Entries::POOLED } else { 0 };
        let Root {
            mut table,
            mut level,
        } = self.root;
        while level > 0
        {
            let slot = table.slot(level, va);
            let phys = match Entries::directory(slot.load(Ordering::Relaxed), level)
            {
                Directory::Table(phys) => phys,
                Directory::Absent =>
                {
                    // SAFETY: the tree's lock is held (`new`'s contract).
                    let frame = unsafe { self.frames.alloc() }.ok_or(PagingError::OutOfFrames)?;
                    // Release: a CPU that walks through the entry finds the
                    // table zeroed.
                    slot.store(Entries::user_table(frame) | mark, Ordering::Release);
                    frame
                }
                // Only a pooled window is promoted, always at level 1.
                Directory::Leaf => self.demote(slot).ok_or(PagingError::OutOfFrames)?,
            };
            table = Self::table_at(phys);
            level = level.wrapping_sub(1);
        }
        Ok(table)
    }

    /// Map the page `va` to the frame `phys` with `flags`, recording `grant`:
    /// what that did to the page, and the frame it mapped before.
    ///
    /// # Errors
    /// [`PagingError::OutOfFrames`] when no frame is left for a table.
    // Inlined into both its callers, a one-page SYS_MEM_MAP's map and each page
    // of a longer one's piece: out of line, every map pays a call and its flags,
    // grant and outcome through memory.
    #[expect(
        clippy::inline_always,
        reason = "the per-page step of a map, inlined at both of its callers (above)"
    )]
    #[inline(always)]
    pub fn map(
        &self,
        va: u64,
        phys: u64,
        flags: PageFlags,
        grant: LeafGrant,
    ) -> Result<(MapOutcome, Option<u64>), PagingError>
    {
        let table = self.leaf_table_for_map(va)?;
        let slot = table.slot(0, va);
        let prior = Self::part(table, va, slot);
        let new = Entries::user_page(phys, flags, grant);
        slot.store(new, Ordering::Relaxed);
        Entries::join_group(table, va, phys);
        let replaced = Entries::is_present(prior).then(|| Entries::phys(prior));
        Ok((classify(prior, new), replaced))
    }

    /// Part the group `va`'s leaf, in `slot` of the level 0 table `table`, is
    /// in, if any, and return the leaf's word: one a caller may replace.
    #[inline]
    fn part(table: &Table, va: u64, slot: &AtomicU64) -> u64
    {
        let word = slot.load(Ordering::Relaxed);
        if !Entries::is_grouped(word)
        {
            return word;
        }
        Entries::part_group(table, va);
        slot.load(Ordering::Relaxed)
    }

    /// Map the [`EntryFormat::GROUP_PAGES`] pages from `va` to the contiguous
    /// frames from `phys`, both aligned to a group, as one group in one
    /// descent: `false`, mapping nothing, when a page of it is mapped already,
    /// no frame is left for a table, or the architecture has no groups.
    pub fn map_group(&self, va: u64, phys: u64, flags: PageFlags, grant: LeafGrant) -> bool
    {
        debug_assert!((va | phys).is_multiple_of(GROUP_BYTES));
        if Entries::GROUP_PAGES == 1
        {
            return false;
        }
        let Ok(table) = self.leaf_table_for_map(va)
        else
        {
            return false;
        };
        Entries::install_group(table, va, Entries::user_page(phys, flags, grant))
    }

    /// Give the page `va` the rights of `flags`, keeping its frame, memory type
    /// and grant. Returns how that changed the page, never
    /// [`MapOutcome::Fresh`], and whether its window may now be one
    /// translation, so worth [`Self::promote`].
    ///
    /// A page of a large leaf whose rights `flags` leaves as they are only sets
    /// the leaf's own bits, as the rewrite of a 4 KiB leaf does, so a protect
    /// of a whole window to the rights it has keeps the large leaf. Any other
    /// demotes it first.
    ///
    /// # Errors
    /// - [`PagingError::NotMapped`] when nothing maps `va`.
    /// - [`PagingError::NotGranted`], changing nothing, when `flags` asks for
    ///   write or execute the leaf's grant lacks.
    /// - [`PagingError::OutOfFrames`] when a demotion finds no frame, which the
    ///   frames kept for demotions exclude.
    // Inlined into both its callers, as `map` is.
    #[expect(
        clippy::inline_always,
        reason = "the per-page step of a protect, inlined at both of its callers (above)"
    )]
    #[inline(always)]
    pub fn protect(&self, va: u64, flags: PageFlags) -> Result<(MapOutcome, bool), PagingError>
    {
        let directory = self.find(va, 1).ok_or(PagingError::NotMapped)?;
        let parent = directory.slot(1, va);
        let word = parent.load(Ordering::Relaxed);
        let (phys, pooled) = if let Directory::Table(phys) = Entries::directory(word, 1)
        {
            (phys, word & Entries::POOLED != 0)
        }
        else if Entries::is_user_large_leaf(word)
        {
            let member = Entries::large_leaf_member(word, va);
            let new = Entries::protected(member, flags)?;
            if (new ^ member) & !Entries::OWN == 0
            {
                // The leaf reads accessed after a protect, as a rewritten 4 KiB
                // leaf does (memory-internals.md § Accessed Bits).
                parent.fetch_or(Entries::own_bits(word, new), Ordering::Relaxed);
                return Ok((MapOutcome::Widen, false));
            }
            (self.demote(parent).ok_or(PagingError::OutOfFrames)?, true)
        }
        else
        {
            return Err(PagingError::NotMapped);
        };

        let table = Self::table_at(phys);
        let slot = table.slot(0, va);
        let prior = Self::part(table, va, slot);
        if !Entries::is_present(prior)
        {
            return Err(PagingError::NotMapped);
        }
        let new = Entries::protected(prior, flags)?;
        let frame = Entries::phys(new);
        slot.store(new, Ordering::Relaxed);
        Entries::join_group(table, va, frame);
        let may_promote =
            pooled && (va ^ frame) & (LARGE_PAGE_SIZE - 1) == 0 && table.ends_present();
        Ok((classify(prior, new), may_promote))
    }

    /// Clear the leaf of the page `va`, demoting a large leaf that maps it
    /// first, and return the frame it mapped. Changes nothing when no table
    /// covers `va`. Frees no table.
    pub fn unmap(&self, va: u64) -> Option<u64>
    {
        let directory = self.find(va, 1)?;
        let parent = directory.slot(1, va);
        let word = parent.load(Ordering::Relaxed);
        let phys = match Entries::directory(word, 1)
        {
            Directory::Table(phys) => phys,
            Directory::Leaf if Entries::is_user_large_leaf(word) => self.demote(parent)?,
            Directory::Leaf | Directory::Absent => return None,
        };
        let table = Self::table_at(phys);
        let slot = table.slot(0, va);
        let prior = Self::part(table, va, slot);
        slot.store(0, Ordering::Relaxed);
        Entries::is_present(prior).then(|| Entries::phys(prior))
    }

    /// Clear every leaf of the `pages` pages from `base`, a span of the user
    /// half, passing the frame of each present one to `on_leaf` in VA order
    /// after its clear, and return the table frames freed.
    ///
    /// An absent table at any level is passed over whole, so an unmapped
    /// stretch costs one entry read for each table it would have held. With
    /// [`EmptyTables::Reclaim`] a table the clear leaves empty is freed to the
    /// pool that funded it: emptiness, not the span, decides, so a table shared
    /// with a live neighbour goes when its last leaf does. A large leaf whose
    /// window the span covers is then cleared whole, and the frame kept for
    /// its demotion is freed in place of its leaf table
    /// ([`EmptyTables::clears_large_leaf_whole`]). Any other is demoted first.
    ///
    /// A freed frame may still be walked by a CPU that cached the entry that
    /// named it, so the caller holds the lock until every CPU has dropped the
    /// span's translations and the cached entries above them.
    pub fn unmap_span(
        &self,
        base: u64,
        pages: usize,
        tables: EmptyTables,
        on_leaf: &mut impl FnMut(u64),
    ) -> usize
    {
        let mut freed = 0;
        let span = span_of(base, pages);
        self.clear_span(
            self.root.table,
            self.root.level,
            span,
            tables,
            &mut freed,
            on_leaf,
        );
        freed
    }

    /// Clear the leaves of `span` under `table`, a table at `level`, as
    /// [`Self::unmap_span`] does, counting the frames freed in `freed`. `table`
    /// itself is its caller's. The recursion is one call for each level.
    fn clear_span(
        &self,
        table: &Table,
        level: usize,
        span: Range<u64>,
        tables: EmptyTables,
        freed: &mut usize,
        on_leaf: &mut impl FnMut(u64),
    )
    {
        let Range { start, end } = span;
        let Some(child_level) = level.checked_sub(1)
        else
        {
            for va in (start..end).step_by(PAGE_SIZE)
            {
                let slot = table.slot(0, va);
                let word = slot.load(Ordering::Relaxed);
                if Entries::is_grouped(word)
                {
                    Entries::part_group(table, va);
                }
                slot.store(0, Ordering::Relaxed);
                if Entries::is_present(word)
                {
                    on_leaf(Entries::frame(word, va));
                }
            }
            return;
        };

        let mut va = start;
        while va < end
        {
            let entry_end = end.min(next_level_boundary(level, va));
            let slot = table.slot(level, va);
            let mut word = slot.load(Ordering::Relaxed);
            if level == 1 && Entries::is_user_large_leaf(word)
            {
                if tables.clears_large_leaf_whole(va, entry_end, LARGE_PAGE_SIZE)
                {
                    self.clear_large_leaf(slot, va, freed, on_leaf);
                    va = entry_end;
                    continue;
                }
                // A failure, which the frames kept for demotions exclude,
                // leaves the window mapped: the entry stays a leaf below.
                let _ = self.demote(slot);
                word = slot.load(Ordering::Relaxed);
            }
            if let Directory::Table(phys) = Entries::directory(word, level)
            {
                let child = Self::table_at(phys);
                self.clear_span(child, child_level, va..entry_end, tables, freed, on_leaf);
                if tables == EmptyTables::Reclaim && word & Entries::POOLED != 0 && child.is_empty()
                {
                    slot.store(0, Ordering::Relaxed);
                    // SAFETY: the lock is held, no entry names the empty table
                    // any more, and its mark says that the pool funded it.
                    unsafe { self.frames.free(phys) };
                    // Bounded by the table frames of the address space.
                    *freed = freed.saturating_add(1);
                }
            }
            va = entry_end;
        }
    }

    /// Clear the large leaf in `slot`, the leaf of the window at `window`, pass
    /// its 512 frames to `on_leaf`, and free the frame kept for its demotion,
    /// counting it in `freed`.
    fn clear_large_leaf(
        &self,
        slot: &AtomicU64,
        window: u64,
        freed: &mut usize,
        on_leaf: &mut impl FnMut(u64),
    )
    {
        let leaf = slot.swap(0, Ordering::Relaxed);
        for page in (window..window.wrapping_add(LARGE_PAGE_SIZE)).step_by(PAGE_SIZE)
        {
            on_leaf(Entries::large_leaf_frame(leaf, page));
        }
        // SAFETY: the tree's lock is held (`new`'s contract).
        let kept = unsafe { self.frames.take_kept() };
        debug_assert!(kept.is_some(), "a large leaf without its demotion frame");
        if let Some(frame) = kept
        {
            // SAFETY: the frame came from the pool, is in no table, and the
            // lock is held.
            unsafe { self.frames.free(frame) };
            *freed = freed.saturating_add(1);
        }
    }

    /// Replace the large leaf in the level 1 entry `slot` with a table of the
    /// 512 leaves it stands for and return the table's physical address;
    /// `None`, changing nothing, when no frame is left.
    ///
    /// The table is built in a frame kept for demotions, of which there is one
    /// for each large leaf, so a demotion does not allocate; without one, which
    /// that invariant excludes, it takes a new frame. The entries are written
    /// before the one swap that links them, so every page of the window stays
    /// mapped throughout. The swap returns the leaf with the own bits set since
    /// it was read, which every entry then takes.
    ///
    /// Owes no invalidation: a cached translation of the large leaf maps each
    /// page as its entry now does, and the change that follows the demotion
    /// invalidates its own page, which drops a cached large translation of it
    /// too (Intel SDM Vol. 3A § 4.10.2.3; RISC-V Privileged Spec § 10.2.1).
    fn demote(&self, slot: &AtomicU64) -> Option<u64>
    {
        let leaf = slot.load(Ordering::Relaxed);
        if !S::POOLED || !Entries::is_user_large_leaf(leaf)
        {
            return None;
        }
        // SAFETY: the tree's lock is held (`new`'s contract).
        let kept = unsafe { self.frames.take_kept() };
        debug_assert!(kept.is_some(), "a large leaf without its demotion frame");
        // SAFETY: as above.
        let phys = kept.or_else(|| unsafe { self.frames.alloc() })?;
        let table = Self::table_at(phys);
        for (offset, entry) in (0..).step_by(PAGE_SIZE).zip(table.slots())
        {
            entry.store(Entries::demoted_member(leaf, offset), Ordering::Relaxed);
        }
        // A walk through the new entry finds the entries written.
        fence(Ordering::Release);
        let last = slot.swap(
            Entries::user_table(phys) | Entries::POOLED,
            Ordering::Relaxed,
        );
        let late = Entries::own_bits(leaf, last & !leaf);
        if late != 0
        {
            for entry in table.slots()
            {
                entry.fetch_or(late, Ordering::Relaxed);
            }
        }
        Some(phys)
    }

    /// Make the 2 MiB window at `window` one large leaf when its 512 leaves are
    /// one translation and its leaf table came from the pool, and return the
    /// replaced table's physical address; `None`, changing nothing, otherwise.
    ///
    /// One store replaces the table with a leaf that maps every page as the
    /// table's entry does, so the window stays mapped throughout. The caller
    /// then drops the space's translations on every CPU that runs it, cached
    /// directory entries included, and only then calls
    /// [`Self::finish_promotion`], all under one hold of the lock.
    pub fn promote(&self, window: u64) -> Option<u64>
    {
        debug_assert!(window.is_multiple_of(LARGE_PAGE_SIZE));
        let slot = self.find(window, 1)?.slot(1, window);
        let word = slot.load(Ordering::Relaxed);
        let Directory::Table(phys) = Entries::directory(word, 1)
        else
        {
            return None;
        };
        let table = Self::table_at(phys);
        if word & Entries::POOLED == 0 || !table.ends_present()
        {
            return None;
        }
        slot.store(large_leaf_of(table)?, Ordering::Relaxed);
        Some(phys)
    }

    /// Close the promotion of `window` that replaced `old_table`, once every CPU
    /// that runs the space has dropped its translations: add to the large leaf
    /// the own bits set in the old table before that, and keep the table's
    /// frame for the leaf's demotion.
    ///
    /// # Safety
    /// `old_table` is what [`Self::promote`] returned for `window` under this hold
    /// of the lock, and no CPU can walk it any more.
    pub unsafe fn finish_promotion(&self, window: u64, old_table: u64)
    {
        let bits = Self::table_at(old_table)
            .slots()
            .iter()
            .fold(0, |bits, slot| bits | slot.load(Ordering::Relaxed));
        if let Some(directory) = self.find(window, 1)
        {
            let slot = directory.slot(1, window);
            let leaf = slot.load(Ordering::Relaxed);
            if Entries::is_user_large_leaf(leaf)
            {
                slot.fetch_or(Entries::own_bits(leaf, bits), Ordering::Relaxed);
            }
        }
        // SAFETY: the lock is held; the frame came from the pool, no entry
        // names it, and no CPU walks it (caller's contract).
        unsafe { self.frames.keep_for_demotion(old_table) };
    }

    /// Pass the VA of each of the `pages` pages from `base` that is mapped and
    /// reads accessed to `on_accessed`, in VA order. A page of a group reads
    /// accessed when any member does, and a page of a large leaf when the leaf
    /// does: hardware records an access on one of them, whichever page it was
    /// to. Changes nothing.
    pub fn read_accessed(&self, base: u64, pages: usize, on_accessed: &mut impl FnMut(u64))
    {
        self.for_each_leaf_slot(
            base,
            pages,
            on_accessed,
            &mut (
                |on_accessed: &mut _, table: &Table, va| {
                    if Entries::is_accessed(table, va, table.entry(0, va))
                    {
                        on_accessed(va);
                    }
                },
                |on_accessed: &mut _, slot: &AtomicU64, span: Range<u64>| {
                    if slot.load(Ordering::Relaxed) & Entries::ACCESSED != 0
                    {
                        for va in span.step_by(PAGE_SIZE)
                        {
                            on_accessed(va);
                        }
                    }
                    false
                },
            ),
        );
    }

    /// Clear the accessed bit of each of the `pages` pages from `base` that is
    /// mapped and that `reported` names (the pages a [`Self::read_accessed`] found
    /// accessed). Returns whether a large leaf was split.
    ///
    /// A group is cleared only when the span covers it and `reported` names each
    /// of its pages: an access to a page the call did not report may be
    /// recorded on a member it would clear, so the group keeps reading
    /// accessed, an over-report and never an under-report. A large leaf follows
    /// the same rule over its window. With [`WarmLargeLeaf::Split`], a large leaf that reads
    /// accessed and holds a reported page is demoted instead, and its leaves
    /// are cleared as the pages they are; the caller then drops the space's
    /// translations on every CPU that runs it, so that none completes an access
    /// through the large leaf without recording it in the page's own leaf.
    ///
    /// Owes no invalidation otherwise
    /// (core/kernel/docs/memory-internals.md § Accessed Bits).
    pub fn clear_accessed(
        &self,
        base: u64,
        pages: usize,
        reported: &impl Fn(u64) -> bool,
        warm: WarmLargeLeaf,
    ) -> bool
    {
        let span = span_of(base, pages);
        let whole = |start: u64, bytes: u64| {
            let end = start.saturating_add(bytes);
            start >= span.start && end <= span.end && (start..end).step_by(PAGE_SIZE).all(reported)
        };
        // The last group judged, by its first VA, and whether it may be cleared.
        let mut judged: Option<(u64, bool)> = None;
        let split = warm == WarmLargeLeaf::Split;
        let mut demoted = false;
        let mut visit = (
            |(): &mut (), table: &Table, va: u64| {
                let slot = table.slot(0, va);
                let word = slot.load(Ordering::Relaxed);
                if !Entries::is_present(word) || !reported(va)
                {
                    return;
                }
                if Entries::is_grouped(word)
                {
                    let group = va & !(GROUP_BYTES - 1);
                    let clearable = match judged
                    {
                        Some((last, clearable)) if last == group => clearable,
                        _ => whole(group, GROUP_BYTES),
                    };
                    judged = Some((group, clearable));
                    if !clearable
                    {
                        return;
                    }
                }
                slot.fetch_and(!Entries::ACCESSED, Ordering::Relaxed);
            },
            |(): &mut (), slot: &AtomicU64, part: Range<u64>| {
                let read = slot.load(Ordering::Relaxed) & Entries::ACCESSED != 0;
                if split && read && part.clone().step_by(PAGE_SIZE).any(reported)
                {
                    let split = self.demote(slot).is_some();
                    demoted |= split;
                    return split;
                }
                if whole(part.start & !(LARGE_PAGE_SIZE - 1), LARGE_PAGE_SIZE)
                {
                    slot.fetch_and(!Entries::ACCESSED, Ordering::Relaxed);
                }
                false
            },
        );
        self.for_each_leaf_slot(base, pages, &mut (), &mut visit);
        demoted
    }

    /// Pass each place of the `pages` pages from `base` a harvest visits to
    /// `visit`, with `state`, in VA order, as [`Self::visit_leaf_slots`] does.
    fn for_each_leaf_slot<T>(
        &self,
        base: u64,
        pages: usize,
        state: &mut T,
        visit: &mut (
            impl FnMut(&mut T, &Table, u64),
            impl FnMut(&mut T, &AtomicU64, Range<u64>) -> bool,
        ),
    )
    {
        let span = span_of(base, pages);
        Self::visit_leaf_slots(self.root.table, self.root.level, span, state, visit);
    }

    /// Pass each place of `span` under `table`, a table at `level`, that a harvest
    /// visits to `visit`, with `state`, the value its two visitors share: each
    /// page a level 0 table covers, with that table, to `visit.0`, and each large
    /// leaf, with the part of the span it maps, to `visit.1`. When `visit.1`
    /// returns `true` it has demoted the leaf, and the walk goes on through the
    /// new table. The page visitor is a closure of its own so that the step a
    /// harvest repeats carries no large-leaf case. The recursion is one call
    /// for each level.
    fn visit_leaf_slots<T>(
        table: &Table,
        level: usize,
        span: Range<u64>,
        state: &mut T,
        visit: &mut (
            impl FnMut(&mut T, &Table, u64),
            impl FnMut(&mut T, &AtomicU64, Range<u64>) -> bool,
        ),
    )
    {
        let Range { start, end } = span;
        let Some(child_level) = level.checked_sub(1)
        else
        {
            for va in (start..end).step_by(PAGE_SIZE)
            {
                (visit.0)(state, table, va);
            }
            return;
        };
        let mut va = start;
        while va < end
        {
            let entry_end = end.min(next_level_boundary(level, va));
            let slot = table.slot(level, va);
            let mut word = slot.load(Ordering::Relaxed);
            if level == 1
                && Entries::is_user_large_leaf(word)
                && (visit.1)(state, slot, va..entry_end)
            {
                word = slot.load(Ordering::Relaxed);
            }
            if let Directory::Table(phys) = Entries::directory(word, level)
            {
                let child = Self::table_at(phys);
                Self::visit_leaf_slots(child, child_level, va..entry_end, state, visit);
            }
            va = entry_end;
        }
    }

    /// The frame and the leaf of the page `va`, or `None` when nothing maps it. A
    /// page of a large leaf reads as the 4 KiB leaf it stands for. A leaf in a
    /// group is returned as its member word.
    #[inline]
    pub fn translate(&self, va: u64) -> Option<(u64, u64)>
    {
        // SAFETY: the tree's tables are live while its lock is held (`new`'s
        // contract), and Relaxed serves as in `find`.
        unsafe { translate(self.root, va, Ordering::Relaxed, S::virt) }
    }

    /// Pass each mapped page of `[start, end)`, a page-aligned span of the user
    /// half, to `on_leaf` in VA order as its VA, frame and leaf word, reading at
    /// most `budget` entries at any level. `on_leaf` returns whether it took the
    /// page; the scan stops at the first it does not. A page of a large leaf is
    /// passed as the 4 KiB leaf it stands for and counts as one entry.
    ///
    /// Returns the first VA not finished: the page not taken, the start of what
    /// the entry the budget stopped before maps, or `end`.
    pub fn scan(
        &self,
        start: u64,
        end: u64,
        budget: usize,
        on_leaf: &mut impl FnMut(u64, u64, u64) -> bool,
    ) -> u64
    {
        let mut left = budget;
        Self::scan_table(
            self.root.table,
            self.root.level,
            start..end,
            &mut left,
            on_leaf,
        )
        .unwrap_or(end)
    }

    /// Scan `span` under `table`, a table at `level`, with `budget` entries left to
    /// read: the VA the scan stopped at, or `None` once the span is scanned. The
    /// recursion is one call for each level.
    fn scan_table(
        table: &Table,
        level: usize,
        span: Range<u64>,
        budget: &mut usize,
        on_leaf: &mut impl FnMut(u64, u64, u64) -> bool,
    ) -> Option<u64>
    {
        let Range { start, end } = span;
        let mut va = start;
        while va < end
        {
            let Some(left) = budget.checked_sub(1)
            else
            {
                return Some(va);
            };
            *budget = left;
            let entry_end = end.min(next_level_boundary(level, va));
            let word = table.entry(level, va);
            if let Some(child_level) = level.checked_sub(1)
            {
                if level == 1 && Entries::is_user_large_leaf(word)
                {
                    for page in (va..entry_end).step_by(PAGE_SIZE)
                    {
                        // Each page costs one entry, as the 4 KiB leaf it stands
                        // for would, so the budget bounds the pages passed.
                        let Some(left) = budget.checked_sub(1)
                        else
                        {
                            return Some(page);
                        };
                        *budget = left;
                        let leaf = Entries::large_leaf_member(word, page);
                        if !on_leaf(page, Entries::phys(leaf), leaf)
                        {
                            return Some(page);
                        }
                    }
                }
                else if let Directory::Table(phys) = Entries::directory(word, level)
                    && let Some(stop) = Self::scan_table(
                        Self::table_at(phys),
                        child_level,
                        va..entry_end,
                        budget,
                        on_leaf,
                    )
                {
                    return Some(stop);
                }
            }
            else if Entries::is_present(word) && !on_leaf(va, Entries::frame(word, va), word)
            {
                return Some(va);
            }
            va = entry_end;
        }
        None
    }

    /// Pass the frames of the first leaf table at or above `from` to `on_leaf`, one
    /// for each mapped page, changing nothing, and return where the next call
    /// goes on; `None` once the user half has no more. A large leaf passes its
    /// 512 frames, as the leaf table it stands for would.
    ///
    /// One step of the frame release of an address space's teardown. A call
    /// reads at most one table of each level and passes at most 512 frames; one
    /// that finds a table with no entry left returns the address past it.
    pub fn next_leaves(&self, from: u64, mut on_leaf: impl FnMut(u64)) -> Option<u64>
    {
        let limit = Entries::user_half_end();
        let Root {
            mut table,
            mut level,
        } = self.root;
        // The end of what `table` maps.
        let mut end = limit;
        let mut va = from;
        while va < end
        {
            let Some(child_level) = level.checked_sub(1)
            else
            {
                for va in (va..end).step_by(PAGE_SIZE)
                {
                    let word = table.entry(0, va);
                    if Entries::is_present(word)
                    {
                        on_leaf(Entries::frame(word, va));
                    }
                }
                break;
            };
            let entry_end = end.min(next_level_boundary(level, va));
            let word = table.entry(level, va);
            if level == 1 && Entries::is_user_large_leaf(word)
            {
                for page in (va..entry_end).step_by(PAGE_SIZE)
                {
                    on_leaf(Entries::large_leaf_frame(word, page));
                }
                end = entry_end;
                break;
            }
            if let Directory::Table(phys) = Entries::directory(word, level)
            {
                table = Self::table_at(phys);
                level = child_level;
                end = entry_end;
                continue;
            }
            va = entry_end;
        }
        (end < limit).then_some(end)
    }
}

/// The addresses of the `pages` pages from `base`, a span of the user half, so
/// that nothing saturates.
#[inline]
fn span_of(base: u64, pages: usize) -> Range<u64>
{
    base..base.saturating_add((pages as u64).saturating_mul(PAGE))
}

/// The large leaf that stands for the 512 leaves of the level 0 table `table`, or
/// `None` when they are not one translation of the kind a large leaf can hold
/// ([`EntryFormat::window_attrs`]), contiguous from a 2 MiB-aligned frame. It holds
/// the own bits any of them holds.
pub fn large_leaf_of(table: &Table) -> Option<u64>
{
    let first = table.entry(0, 0);
    let attrs = Entries::window_attrs(first)?;
    let base = Entries::frame(first, 0);
    if !base.is_multiple_of(LARGE_PAGE_SIZE)
    {
        return None;
    }
    let mut own = 0;
    for (phys, slot) in (base..).step_by(PAGE_SIZE).zip(table.slots())
    {
        let word = slot.load(Ordering::Relaxed);
        if !Entries::maps_alike(word, attrs, phys)
        {
            return None;
        }
        own |= word;
    }
    let leaf = Entries::large_leaf(attrs, base);
    Some(leaf | Entries::own_bits(leaf, own))
}

/// What replacing the leaf `prior`, in no group, by the present leaf `new` did to
/// the page (core/kernel/docs/memory-internals.md § SMP TLB Shootdown).
#[inline]
fn classify(prior: u64, new: u64) -> MapOutcome
{
    debug_assert!(
        !Entries::is_grouped(prior),
        "a group parts before a page of it changes"
    );
    if !Entries::is_present(prior)
    {
        MapOutcome::Fresh
    }
    else if Entries::phys(prior) == Entries::phys(new) && Entries::allows_all_of(new, prior)
    {
        MapOutcome::Widen
    }
    else
    {
        MapOutcome::Replace
    }
}

#[cfg(test)]
mod tests
{
    use std::cell::{Cell, RefCell};
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;
    use crate::arch::current::paging::{user_leaf_flags, user_leaf_grant};
    use crate::mm::paging::CacheMode;

    // ── A tree on host frames ─────────────────────────────────────────────────

    /// Table frames on the host heap, each frame's host address standing for
    /// its physical one. A freed frame stays allocated, so a walk that reads one
    /// is reported by [`Space::audit`] and not undefined.
    struct Arena
    {
        live: RefCell<BTreeMap<u64, Box<Table>>>,
        freed: RefCell<Vec<Box<Table>>>,
        kept: RefCell<Vec<u64>>,
        /// Frames left to hand out.
        left: Cell<usize>,
    }

    fn new_table() -> Box<Table>
    {
        Table::of(&[])
    }

    fn address(table: &Table) -> u64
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
    struct Space
    {
        root: Box<Table>,
        level: usize,
        arena: Arena,
    }

    /// The root levels of the paging modes: three, four and five levels.
    const LEVELS: [usize; 3] = [2, 3, 4];

    /// A 1 GiB-aligned user address whose index at every level from 2 to
    /// `level`, the root's, is not 0, so a walk that passes over a level or
    /// takes the wrong bits for it leaves the path. The spans below meet it in
    /// their middle, so they cross an entry of every level under the root.
    fn middle(level: usize) -> u64
    {
        (2..=level).fold(0, |va, level| va | (3 << (12 + 9 * level)))
    }

    impl Space
    {
        fn new(level: usize) -> Self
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

        fn tables(&self) -> UserTables<'_, Arena>
        {
            UserTables {
                root: Root {
                    table: &self.root,
                    level: self.level,
                },
                frames: &self.arena,
            }
        }

        /// The entry of `va` at `level`, whose table exists.
        fn slot(&self, level: usize, va: u64) -> &AtomicU64
        {
            self.tables()
                .find(va, level)
                .expect("a table")
                .slot(level, va)
        }

        /// Promote the window at `window`, as the address space does.
        fn promote(&self, window: u64) -> bool
        {
            let Some(table) = self.tables().promote(window)
            else
            {
                return false;
            };
            // SAFETY: `promote` returned the table for this window, and no
            // other thread reads the tree.
            unsafe { self.tables().finish_promotion(window, table) };
            true
        }

        /// Fail unless the arena's live frames are exactly the tables the tree
        /// names, each once, and one kept frame for each large leaf.
        fn audit(&self)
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

    const WINDOW: u64 = LARGE_PAGE_SIZE;
    const FRAMES: u64 = 0x1_4000_0000;

    const RO: PageFlags = PageFlags {
        readable: true,
        writable: false,
        executable: false,
        cache: CacheMode::WriteBack,
    };
    const RW: PageFlags = PageFlags {
        writable: true,
        ..RO
    };
    const RX: PageFlags = PageFlags {
        executable: true,
        ..RO
    };
    const DEVICE: PageFlags = PageFlags {
        cache: CacheMode::Uncacheable,
        ..RW
    };
    const ALL: LeafGrant = LeafGrant {
        writable: true,
        executable: true,
    };
    const NONE: LeafGrant = LeafGrant {
        writable: false,
        executable: false,
    };

    /// Map the window at `window` page by page to the frames from `phys`.
    fn fill(space: &Space, window: u64, phys: u64, flags: PageFlags)
    {
        for offset in (0..WINDOW).step_by(PAGE_SIZE)
        {
            let mapped = space
                .tables()
                .map(window + offset, phys + offset, flags, ALL);
            assert_eq!(mapped, Ok((MapOutcome::Fresh, None)));
        }
    }

    fn pages(base: u64, count: usize) -> impl Iterator<Item = u64> + Clone
    {
        (base..base + count as u64 * PAGE).step_by(PAGE_SIZE)
    }

    // ── Every operation against a model ───────────────────────────────────────

    /// What the model holds of a mapped page.
    #[derive(Clone, Copy, Debug, PartialEq)]
    struct Page
    {
        phys: u64,
        flags: PageFlags,
        grant: LeafGrant,
    }

    /// The outcome a replacement of `prior` by `new` owes its page.
    fn outcome(prior: Option<&Page>, new: Page) -> MapOutcome
    {
        match prior
        {
            None => MapOutcome::Fresh,
            Some(prior)
                if prior.phys == new.phys
                    && new.flags.writable >= prior.flags.writable
                    && new.flags.executable >= prior.flags.executable =>
            {
                MapOutcome::Widen
            }
            Some(_) => MapOutcome::Replace,
        }
    }

    /// The xorshift generator of the test's operations.
    struct Random(u64);

    impl Random
    {
        fn below(&mut self, end: usize) -> usize
        {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            usize::try_from((self.0 >> 11) % end as u64).expect("below end")
        }
    }

    /// Four windows whose middle is [`middle`], the model of their pages, and
    /// the operations on both.
    struct Modelled
    {
        space: Space,
        base: u64,
        model: BTreeMap<u64, Page>,
        random: Random,
    }

    impl Modelled
    {
        const PAGES: usize = 4 * 512;

        fn page(&mut self) -> u64
        {
            self.base + self.random.below(Self::PAGES) as u64 * PAGE
        }

        fn window(&mut self) -> u64
        {
            self.base + self.random.below(4) as u64 * WINDOW
        }

        fn flags(&mut self) -> PageFlags
        {
            [RW, RW, RW, RO, RX, DEVICE][self.random.below(6)]
        }

        /// The frame a page takes in the run that lets its window be one leaf.
        fn congruent(&self, va: u64) -> u64
        {
            FRAMES + (va - self.base)
        }

        fn map(&mut self, va: u64, phys: u64, flags: PageFlags, grant: LeafGrant)
        {
            let new = Page { phys, flags, grant };
            let want = outcome(self.model.get(&va), new);
            let prior = self.model.get(&va).map(|page| page.phys);
            let got = self.space.tables().map(va, phys, flags, grant);
            assert_eq!(got, Ok((want, prior)), "{va:#x}");
            self.model.insert(va, new);
        }

        fn protect(&mut self, va: u64, flags: PageFlags)
        {
            let got = self
                .space
                .tables()
                .protect(va, flags)
                .map(|(outcome, _)| outcome);
            let Some(prior) = self.model.get(&va).copied()
            else
            {
                assert_eq!(got, Err(PagingError::NotMapped));
                return;
            };
            if !prior.grant.admits(flags)
            {
                assert_eq!(got, Err(PagingError::NotGranted));
                return;
            }
            let cache = prior.flags.cache;
            let new = Page {
                flags: PageFlags { cache, ..flags },
                ..prior
            };
            assert_eq!(got, Ok(outcome(Some(&prior), new)), "{va:#x}");
            self.model.insert(va, new);
        }

        fn unmap_span(&mut self, base: u64, count: usize, tables: EmptyTables)
        {
            let mut got = Vec::new();
            let live = self.space.arena.live.borrow().len();
            let freed = self
                .space
                .tables()
                .unmap_span(base, count, tables, &mut |phys| got.push(phys));
            let want: Vec<u64> = pages(base, count)
                .filter_map(|va| self.model.remove(&va).map(|page| page.phys))
                .collect();
            assert_eq!(got, want, "the frames of the span, in VA order");
            assert_eq!(live - self.space.arena.live.borrow().len(), freed);
        }

        /// One operation of the random sequence.
        fn step(&mut self)
        {
            match self.random.below(12)
            {
                0..=2 =>
                {
                    let (va, flags) = (self.page(), self.flags());
                    let phys = self.congruent(va) + self.random.below(8) as u64 / 7 * PAGE;
                    let grant = if self.random.below(4) == 0 { NONE } else { ALL };
                    self.map(va, phys, flags, grant);
                }
                3 | 4 =>
                {
                    let (window, flags) = (self.window(), self.flags());
                    for va in pages(window, 512)
                    {
                        self.map(va, self.congruent(va), flags, ALL);
                    }
                    self.space.promote(window);
                }
                5 =>
                {
                    let va = self.page() & !(GROUP_BYTES - 1);
                    let flags = self.flags();
                    let group = pages(va, Entries::GROUP_PAGES);
                    let phys = self.congruent(va);
                    let free = group.clone().all(|va| !self.model.contains_key(&va));
                    let mapped = self.space.tables().map_group(va, phys, flags, ALL);
                    assert_eq!(mapped, free && Entries::GROUP_PAGES > 1);
                    if mapped
                    {
                        for va in group
                        {
                            let phys = self.congruent(va);
                            let grant = ALL;
                            self.model.insert(va, Page { phys, flags, grant });
                        }
                    }
                }
                6 =>
                {
                    let (va, flags) = (self.page(), self.flags());
                    self.protect(va, flags);
                }
                7 =>
                {
                    let (window, flags) = (self.window(), self.flags());
                    for va in pages(window, 512)
                    {
                        self.protect(va, flags);
                    }
                    self.space.promote(window);
                }
                8 =>
                {
                    let va = self.page();
                    let prior = self.model.remove(&va).map(|page| page.phys);
                    assert_eq!(self.space.tables().unmap(va), prior);
                }
                9 | 10 =>
                {
                    let first = self.random.below(Self::PAGES);
                    let base = self.base + first as u64 * PAGE;
                    let count = 1 + self.random.below((Self::PAGES - first).min(700));
                    let tables = [EmptyTables::Keep, EmptyTables::Reclaim];
                    let tables = tables[self.random.below(2)];
                    self.unmap_span(base, count, tables);
                }
                _ =>
                {
                    let window = self.window();
                    self.space.promote(window);
                }
            }
        }

        /// Fail unless every page reads as the model holds it, through a walk to
        /// each and through one scan.
        fn check(&self)
        {
            let tables = self.space.tables();
            let read = |leaf: Option<(u64, u64)>| {
                leaf.map(|(phys, word)| Page {
                    phys,
                    flags: user_leaf_flags(word).expect("a user leaf"),
                    grant: user_leaf_grant(word),
                })
            };
            for va in pages(self.base, Self::PAGES)
            {
                assert_eq!(
                    read(tables.translate(va)),
                    self.model.get(&va).copied(),
                    "{va:#x}"
                );
            }
            let mut scanned = BTreeMap::new();
            let end = self.base + Self::PAGES as u64 * PAGE;
            let stop = tables.scan(self.base, end, usize::MAX, &mut |va, phys, word| {
                scanned.insert(va, read(Some((phys, word))).expect("a page"));
                true
            });
            assert_eq!(stop, end);
            assert_eq!(scanned, self.model);
        }
    }

    // The defects caught: any operation that changes another page than its own,
    // loses a right, a grant or a memory type, reports the wrong outcome or
    // frame, leaks or reuses a table, or leaves a large leaf or a group standing
    // for a page that differs.
    #[test]
    fn every_operation_agrees_with_a_model_of_the_pages()
    {
        for level in LEVELS
        {
            let mut m = Modelled {
                space: Space::new(level),
                base: middle(level) - 2 * WINDOW,
                model: BTreeMap::new(),
                random: Random(0x9E37_79B9_7F4A_7C15 ^ level as u64),
            };
            for _ in 0..400
            {
                m.step();
                m.check();
                m.space.audit();
            }
            m.unmap_span(m.base, Modelled::PAGES, EmptyTables::Reclaim);
            m.space.audit();
            assert!(
                m.space.arena.live.borrow().is_empty(),
                "a reclaiming unmap of everything frees every table"
            );
        }
    }

    // ── Walks ─────────────────────────────────────────────────────────────────

    /// Write `word` as the entry of `va` at `level`, building the tables above
    /// it, beside a bait table each entry of which is a present user leaf:
    /// `word` is given the bait's address.
    fn plant(space: &Space, level: usize, va: u64, word: impl Fn(u64) -> u64) -> Box<Table>
    {
        let bait = Entries::user_page(FRAMES, RW, ALL);
        let bait = Table::of(&[bait; TABLE_ENTRIES]);
        assert_eq!(
            space.tables().map(va, FRAMES, RW, ALL),
            Ok((MapOutcome::Fresh, None))
        );
        space
            .slot(level, va)
            .store(word(address(&bait)), Ordering::Relaxed);
        bait
    }

    // The defects caught: a walk that takes a large leaf for a table, which would
    // return the bait's leaf, and one that takes a supervisor large leaf, or a
    // user one above level 1, for user memory.
    #[test]
    fn a_walk_never_reads_the_frame_of_a_large_leaf_as_a_table()
    {
        for level in LEVELS
        {
            let va = middle(level) + 5 * PAGE;
            let space = Space::new(level);
            let address = |phys| Entries::page(phys, RW) ^ Entries::page(0, RW);
            let supervisor = |bait| Entries::large_page(0, RW) | address(bait);
            let _bait = plant(&space, 1, va, supervisor);
            assert_eq!(space.tables().translate(va), None, "level {level}");
            assert!(space.tables().find(va, 0).is_none(), "level {level}");
            assert_eq!(space.tables().promote(va & !(WINDOW - 1)), None);

            let space = Space::new(level);
            let user = |bait| Entries::large_leaf(Entries::user_page(0, RW, ALL), bait);
            let _bait = plant(&space, 2, va, user);
            assert_eq!(space.tables().translate(va), None, "level {level}");
            assert!(space.tables().find(va, 1).is_none(), "level {level}");
        }
    }

    // The defects caught: a map that builds a table too few or too many, or
    // whose tables a second map does not find.
    #[test]
    fn a_map_builds_one_table_for_each_level_below_the_root()
    {
        for level in LEVELS
        {
            let space = Space::new(level);
            let va = middle(level);
            assert_eq!(
                space.tables().map(va, FRAMES, RW, ALL),
                Ok((MapOutcome::Fresh, None))
            );
            assert_eq!(space.arena.live.borrow().len(), level);
            let next = va + PAGE;
            assert_eq!(
                space.tables().map(next, FRAMES, RW, ALL),
                Ok((MapOutcome::Fresh, None))
            );
            assert_eq!(space.arena.live.borrow().len(), level);
            // An address off the path at the root has no table.
            let other = va ^ (1 << (12 + 9 * level));
            assert!(space.tables().find(other, 1).is_none());
            space.audit();
        }
    }

    // The defects caught: a map that reports success without a table, or that
    // loses the tables it did build.
    #[test]
    fn a_map_without_a_frame_for_a_table_maps_nothing()
    {
        for level in LEVELS
        {
            for left in 0..level
            {
                let space = Space::new(level);
                space.arena.left.set(left);
                let va = middle(level);
                let mapped = space.tables().map(va, FRAMES, RW, ALL);
                assert_eq!(mapped, Err(PagingError::OutOfFrames));
                assert!(!space.tables().map_group(va, FRAMES, RW, ALL));
                assert_eq!(space.tables().translate(va), None);
                space.audit();
            }
        }
    }

    // ── Scans ─────────────────────────────────────────────────────────────────

    /// A tree with four pages, a large leaf, and two pages, in three windows
    /// from [`middle`], and every page's VA and frame, in VA order.
    fn scanned(level: usize) -> (Space, Vec<(u64, u64)>)
    {
        let space = Space::new(level);
        let base = middle(level);
        let mut leaves = Vec::new();
        for page in [0, 1, 2, 511]
        {
            leaves.push((base + page * PAGE, 0x4000_0000 + page * PAGE));
        }
        leaves.extend((0..512).map(|page| (base + WINDOW + page * PAGE, FRAMES + page * PAGE)));
        for page in [0, 5]
        {
            leaves.push((base + 2 * WINDOW + page * PAGE, 0x4100_0000 + page * PAGE));
        }
        for &(va, phys) in &leaves
        {
            assert_eq!(
                space.tables().map(va, phys, RW, ALL),
                Ok((MapOutcome::Fresh, None))
            );
        }
        assert!(space.promote(base + WINDOW));
        (space, leaves)
    }

    /// Scan `space` from `start` to the end of the 1 GiB from [`middle`], taking
    /// each page but `refused`: the pages taken, and where the scan stopped.
    fn scan(
        space: &Space,
        start: u64,
        budget: usize,
        refused: Option<u64>,
    ) -> (Vec<(u64, u64)>, u64)
    {
        let mut got = Vec::new();
        let end = middle(space.level) + (1 << 30);
        let stop = space.tables().scan(start, end, budget, &mut |va, phys, _| {
            if refused == Some(va)
            {
                return false;
            }
            got.push((va, phys));
            true
        });
        (got, stop)
    }

    // The defects caught: a budget that is not honoured, a resume address that
    // passes over a page or repeats one, and a resumed scan that makes no
    // progress.
    #[test]
    fn a_budgeted_scan_resumes_where_it_stopped()
    {
        for level in LEVELS
        {
            let (space, leaves) = scanned(level);
            let end = middle(level) + (1 << 30);
            for budget in [level + 1, level + 2, level + 5, 64, 600]
            {
                let (mut all, mut start) = (Vec::new(), middle(level));
                while start < end
                {
                    let (got, stop) = scan(&space, start, budget, None);
                    assert!(stop > start && got.len() <= budget, "budget {budget}");
                    all.extend(got);
                    start = stop;
                }
                assert_eq!(all, leaves, "level {level}, budget {budget}");
            }
        }
    }

    // The defect caught: a refused page that is passed over instead of being
    // where the scan resumes, a page inside a large leaf included.
    #[test]
    fn a_refused_page_stops_the_scan_at_its_address()
    {
        for level in LEVELS
        {
            let (space, leaves) = scanned(level);
            for refused in [2, 4, 100, 515, 517]
            {
                let at = leaves[refused].0;
                let (got, stop) = scan(&space, middle(level), usize::MAX, Some(at));
                assert_eq!((got.as_slice(), stop), (&leaves[..refused], at));
                let (rest, _) = scan(&space, stop, usize::MAX, None);
                assert_eq!(rest, leaves[refused..]);
            }
        }
    }

    // The defect caught: a large leaf whose pages are not each charged to the
    // budget, so that one entry passes 512 pages under one hold of the lock.
    #[test]
    fn each_page_of_a_large_leaf_costs_one_budget_entry()
    {
        for level in LEVELS
        {
            let (space, leaves) = scanned(level);
            let window = middle(level) + WINDOW;
            for count in [1, 2, 17, 511]
            {
                // One entry at each level from the root to the large leaf's.
                let (got, stop) = scan(&space, window, level + count, None);
                assert_eq!(got, leaves[4..4 + count]);
                assert_eq!(stop, window + count as u64 * PAGE);
            }
        }
    }

    // The defects caught: a teardown walk that passes over a frame, passes one
    // twice, does not end, or passes more than one leaf table in a step.
    #[test]
    fn a_teardown_walk_passes_every_frame_once_a_table_at_a_time()
    {
        // The walk ends at the user half of the active mode.
        let (space, leaves) = scanned(Entries::root_level());
        let (mut got, mut next, mut steps) = (Vec::new(), Some(0), 0);
        while let Some(from) = next
        {
            let before = got.len();
            next = space.tables().next_leaves(from, |phys| got.push(phys));
            assert!(got.len() - before <= TABLE_ENTRIES);
            steps += 1;
            assert!(steps <= 8, "the walk goes on past the last table");
        }
        let want: Vec<u64> = leaves.iter().map(|&(_, phys)| phys).collect();
        assert_eq!(got, want);
    }

    // ── The outcome of a map ──────────────────────────────────────────────────

    // The defects caught: a narrowing or a change of frame classified as one that
    // strands no dangerous translation, which would leave a stale one on another
    // CPU, or a widening classified as one that does.
    #[test]
    fn a_map_is_classified_by_what_a_stale_translation_would_allow()
    {
        let other = FRAMES + 64 * PAGE;
        for (prior, new, phys, want) in [
            (RO, RW, FRAMES, MapOutcome::Widen),
            (RO, RX, FRAMES, MapOutcome::Widen),
            (RW, RW, FRAMES, MapOutcome::Widen),
            (RW, RO, FRAMES, MapOutcome::Replace),
            (RX, RO, FRAMES, MapOutcome::Replace),
            (RX, RW, FRAMES, MapOutcome::Replace),
            (RW, RW, other, MapOutcome::Replace),
            (RO, RW, other, MapOutcome::Replace),
        ]
        {
            let space = Space::new(LEVELS[1]);
            let va = middle(space.level);
            assert_eq!(
                space.tables().map(va, FRAMES, prior, ALL),
                Ok((MapOutcome::Fresh, None))
            );
            let got = space.tables().map(va, phys, new, ALL);
            assert_eq!(got, Ok((want, Some(FRAMES))), "{prior:?} {new:?}");
        }
    }

    // ── Harvests ──────────────────────────────────────────────────────────────

    fn accessed(space: &Space, base: u64, count: usize) -> Vec<u64>
    {
        let mut got = Vec::new();
        space
            .tables()
            .read_accessed(base, count, &mut |va| got.push(va));
        got
    }

    fn clear(space: &Space, base: u64, count: usize, warm: WarmLargeLeaf) -> bool
    {
        space.tables().clear_accessed(base, count, &|_| true, warm)
    }

    // The defects caught: a harvest that clears a member of a group its span
    // cuts, or of one not reported whole, which may hold the only record of an
    // access to a page the harvest did not report; one that clears a page it
    // did not report; and a page of a group that reads unaccessed although the
    // access was recorded on another member.
    #[test]
    fn a_harvest_clears_a_group_whole_or_not_at_all()
    {
        let space = Space::new(LEVELS[1]);
        let base = middle(space.level);
        for va in pages(base, 64)
        {
            let phys = FRAMES + (va - base);
            assert_eq!(
                space.tables().map(va, phys, RW, ALL),
                Ok((MapOutcome::Fresh, None))
            );
        }
        assert_eq!(
            accessed(&space, base, 64),
            pages(base, 64).collect::<Vec<_>>()
        );
        // A span that cuts the second group, and leaves one page of the first
        // unreported.
        let unreported = base + 9 * PAGE;
        space
            .tables()
            .clear_accessed(base, 24, &|va| va != unreported, WarmLargeLeaf::Keep);
        let want: Vec<u64> = if Entries::GROUP_PAGES > 1
        {
            pages(base, 64).collect()
        }
        else
        {
            pages(base, 64)
                .filter(|&va| va == unreported || va >= base + 24 * PAGE)
                .collect()
        };
        assert_eq!(accessed(&space, base, 64), want);
        assert!(!clear(&space, base, 64, WarmLargeLeaf::Keep));
        assert_eq!(accessed(&space, base, 64), []);
        space
            .slot(0, base + 29 * PAGE)
            .fetch_or(Entries::ACCESSED, Ordering::Relaxed);
        let group = (base + 29 * PAGE) & !(GROUP_BYTES - 1);
        let want: Vec<u64> = pages(group, Entries::GROUP_PAGES).collect();
        assert_eq!(accessed(&space, base, 64), want);
        // The same harvest when a reported member alone holds the record of an
        // access to its group: page 5's group has the unreported page, and page
        // 20's the pages past the span.
        assert!(!clear(&space, base, 64, WarmLargeLeaf::Keep));
        for page in [5, 20]
        {
            space
                .slot(0, base + page * PAGE)
                .fetch_or(Entries::ACCESSED, Ordering::Relaxed);
        }
        space
            .tables()
            .clear_accessed(base, 24, &|va| va != unreported, WarmLargeLeaf::Keep);
        let kept = if Entries::GROUP_PAGES > 1 { 32 } else { 0 };
        assert_eq!(
            accessed(&space, base, 64),
            pages(base, kept).collect::<Vec<_>>()
        );
    }

    // The defects caught: a large leaf cleared by a harvest that does not cover
    // its window, or split by one that was not asked to; and a split that loses
    // the accessed state of the pages it does not clear.
    #[test]
    fn a_harvest_keeps_or_splits_a_large_leaf_that_reads_accessed()
    {
        let space = Space::new(LEVELS[1]);
        let base = middle(space.level);
        fill(&space, base, FRAMES, RW);
        assert!(space.promote(base));
        assert!(!clear(&space, base, 256, WarmLargeLeaf::Keep));
        assert_eq!(accessed(&space, base, 512).len(), 512);
        assert!(!clear(&space, base, 512, WarmLargeLeaf::Keep));
        assert_eq!(accessed(&space, base, 512), []);
        assert!(
            !clear(&space, base, 512, WarmLargeLeaf::Split),
            "a leaf not accessed"
        );
        space
            .slot(1, base)
            .fetch_or(Entries::ACCESSED, Ordering::Relaxed);
        assert!(clear(&space, base, 256, WarmLargeLeaf::Split));
        let want: Vec<u64> = pages(base + 256 * PAGE, 256).collect();
        assert_eq!(accessed(&space, base, 512), want);
        space.audit();
    }

    // ── Large leaves ──────────────────────────────────────────────────────────

    // The defects caught: an access recorded in the replaced table, or in the
    // large leaf, that the other form of the window loses.
    #[test]
    fn a_window_keeps_its_accessed_bits_through_a_promotion_and_a_demotion()
    {
        let space = Space::new(LEVELS[1]);
        let base = middle(space.level);
        fill(&space, base, FRAMES, RW);
        clear(&space, base, 512, WarmLargeLeaf::Keep);
        let old = space.tables().promote(base).expect("a uniform window");
        assert_eq!(accessed(&space, base, 512), []);
        // An access that a CPU made through the replaced table before the
        // invalidation.
        // SAFETY: a table of the arena.
        unsafe { Table::at(old) }
            .slot(0, base + 7 * PAGE)
            .fetch_or(Entries::ACCESSED, Ordering::Relaxed);
        // SAFETY: `promote` returned the table, and nothing else reads the tree.
        unsafe { space.tables().finish_promotion(base, old) };
        assert_eq!(accessed(&space, base, 512).len(), 512);
        assert_eq!(space.tables().unmap(base), Some(FRAMES));
        assert_eq!(accessed(&space, base, 512).len(), 511);
        space.audit();
    }

    // The defects caught: a protect of a whole window to the rights it has that
    // splits it, and a window reported as worth a promotion, or not, wrongly.
    #[test]
    fn a_protect_splits_a_large_leaf_only_to_change_it()
    {
        let space = Space::new(LEVELS[1]);
        let base = middle(space.level);
        fill(&space, base, FRAMES, RW);
        assert!(space.promote(base));
        let page = base + 3 * PAGE;
        assert_eq!(
            space.tables().protect(page, RW),
            Ok((MapOutcome::Widen, false))
        );
        assert!(Entries::is_user_large_leaf(
            space.slot(1, base).load(Ordering::Relaxed)
        ));
        assert_eq!(
            space.tables().protect(page, RO),
            Ok((MapOutcome::Replace, true))
        );
        assert!(!space.promote(base), "a page that differs");
        assert_eq!(
            space.tables().protect(page, RW),
            Ok((MapOutcome::Widen, true))
        );
        assert!(space.promote(base));
        space.audit();
    }
}
