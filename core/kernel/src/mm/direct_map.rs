// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/mm/direct_map.rs

//! Edits of single pages of the direct map while every CPU runs.
//!
//! Each page's leaf entry has one writer at a time, the page's owner, which
//! gets the page through the allocator that hands it over and so sees the
//! entry as its last owner left it. An edit is therefore one atomic store and
//! takes no lock ([`DirectMap::set`]), and creates and deletes of kernel
//! stacks on different CPUs never wait for one another here. Two owners whose
//! pages share a leaf table store to different entries of it.
//!
//! The one edit two owners can race is the split of the 2 MiB leaf that maps
//! both their pages. It is made under the lock of the reserve the leaf table
//! comes from ([`TableReserve`]), at most once for each chunk: the directory
//! entry goes from the leaf to the table once and never back. The table is
//! filled before the entry names it, so a walk that finds the table finds
//! every entry, and no entry can have been edited before that, so the fill
//! loses no edit.
//!
//! Tables are read and written as arrays of atomic words, never through a
//! reference to a whole table, since other owners store to its other entries
//! at the same time.
//!
//! What an edit owes to translations a CPU has already cached is the caller's
//! (`mm::stack_guard`).

use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::mm::paging::{LARGE_PAGE_SIZE, PagingError, fill_split_table};
use crate::sync::Spinlock;

/// Bytes of one paging entry.
const ENTRY_BYTES: u64 = 8;

/// Entries of one paging table.
const TABLE_ENTRIES: usize = 512;

/// What a present or absent paging entry above the lowest level is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Directory
{
    /// Not present.
    Absent,
    /// A large leaf.
    Leaf,
    /// The table at this physical address.
    Table(u64),
}

/// An architecture's encoding of the kernel's paging entries.
pub trait EntryFormat
{
    /// The index `virt` selects in a table at `level` (0 is the lowest),
    /// below 512.
    fn index(level: usize, virt: u64) -> usize;
    /// What the entry `word` of a table at `level`, above 0, is.
    fn directory(word: u64, level: usize) -> Directory;
    /// The entry that names the table at `phys`.
    fn table(phys: u64) -> u64;
    /// The 4 KiB leaf that maps the RAM page `phys` as the direct map does.
    fn ram(phys: u64) -> u64;
    /// Whether the 4 KiB leaf `word` is present.
    fn is_present(word: u64) -> bool;
    /// The address the table frame at `phys` is reached at.
    fn table_virt(phys: u64) -> u64;
}

/// The leaf tables that splits of large direct-map leaves consume, and the
/// lock those splits are made under. A leaf lock: nothing is acquired while it
/// is held (`core/kernel/docs/scheduling-internals.md` § Lock Hierarchy).
pub struct TableReserve<F>
{
    lock: Spinlock,
    /// Head of the free list, or 0 when empty. Each free frame's first
    /// 8 bytes hold the next frame's address. Reached only through
    /// [`TableReserve::with`], under `lock`.
    head: UnsafeCell<u64>,
    /// Frames on the list. Diagnostic only.
    remaining: AtomicUsize,
    /// The encoding, whose translation reaches the frames.
    format: PhantomData<F>,
}

// SAFETY: `head` is reached only through `TableReserve::with`, which holds
// `lock` for the access; the other fields are atomic or hold no data.
unsafe impl<F> Sync for TableReserve<F> {}

impl<F: EntryFormat> TableReserve<F>
{
    /// An empty reserve.
    pub const fn new() -> Self
    {
        Self {
            lock: Spinlock::new(),
            head: UnsafeCell::new(0),
            remaining: AtomicUsize::new(0),
            format: PhantomData,
        }
    }

    /// Run `f` with the lock held, handing it the list's head.
    fn with<R>(&self, f: impl FnOnce(&mut u64) -> R) -> R
    {
        // SAFETY: the lock is released below, after `f`, which cannot retain
        // the head past its call.
        let saved = unsafe { self.lock.lock_raw() };
        // SAFETY: the lock is held, so this is the head's only reference.
        let r = f(unsafe { self.head.as_mut_unchecked() });
        // SAFETY: paired with the acquisition above.
        unsafe { self.lock.unlock_raw(saved) };
        r
    }

    /// Add the frame at `frame` to the reserve.
    ///
    /// # Safety
    /// `frame` is a page-aligned RAM frame the caller hands over for good,
    /// reached through `F`'s translation, and in no reserve.
    pub unsafe fn push(&self, frame: u64)
    {
        self.with(|head| {
            // SAFETY: caller contract; the frame's first word is its link.
            unsafe { (F::table_virt(frame) as *mut u64).write(*head) };
            *head = frame;
        });
        self.remaining.fetch_add(1, Ordering::Relaxed);
    }

    /// Take a frame off the list at `head`, or `None` when it is empty.
    fn pop(&self, head: &mut u64) -> Option<u64>
    {
        let frame = *head;
        if frame == 0
        {
            return None;
        }
        // SAFETY: every frame on the list was pushed by `push`, which wrote
        // its link through the same translation.
        *head = unsafe { (F::table_virt(frame) as *const u64).read() };
        self.remaining.fetch_sub(1, Ordering::Relaxed);
        Some(frame)
    }

    /// Frames left in the reserve.
    pub fn remaining(&self) -> usize
    {
        self.remaining.load(Ordering::Relaxed)
    }
}

/// Where a walk of the kernel's tables for one address ended.
enum Walk<'a>
{
    /// An entry on the path is not present.
    Absent,
    /// A large leaf maps the address: its entry, and the level it is at.
    Large(&'a AtomicU64, usize),
    /// A leaf table covers the address: its entry there, present or not.
    Page(&'a AtomicU64),
}

/// The kernel's tables, walked from their root to one page's entry.
pub struct DirectMap<'a, F>
{
    root: u64,
    top: usize,
    reserve: &'a TableReserve<F>,
}

impl<'a, F: EntryFormat> DirectMap<'a, F>
{
    /// The tables under the root table at the physical address `root`, whose
    /// level is `top`. A split takes its leaf table from `reserve`.
    ///
    /// # Safety
    /// `root` and every table under it are live table frames for `'a`, and
    /// the entries of the pages this view edits are written only through views
    /// of the same tables.
    pub const unsafe fn new(root: u64, top: usize, reserve: &'a TableReserve<F>) -> Self
    {
        Self { root, top, reserve }
    }

    /// The entry `virt` selects in the table at the physical address `table`.
    ///
    /// # Safety
    /// `table` is a live table frame at `level`.
    unsafe fn slot(table: u64, level: usize, virt: u64) -> &'a AtomicU64
    {
        let index = F::index(level, virt) % TABLE_ENTRIES;
        // The table's 4 KiB lie in the address space, so the sum does not wrap.
        let entry = F::table_virt(table).wrapping_add((index as u64).wrapping_mul(ENTRY_BYTES));
        // SAFETY: the entry lies in a live, aligned table frame (contract),
        // whose words are reached only as atomics while others edit them.
        unsafe { AtomicU64::from_ptr(entry as *mut u64) }
    }

    /// Walk to the entry of the page at `virt`.
    fn walk(&self, virt: u64) -> Walk<'a>
    {
        let mut table = self.root;
        for level in (1..=self.top).rev()
        {
            // SAFETY: `table` is the root, or a table a present entry names,
            // live by `new`'s contract.
            let slot = unsafe { Self::slot(table, level, virt) };
            // Acquire: pairs with the split's store of the entry, so the
            // table is found filled.
            match F::directory(slot.load(Ordering::Acquire), level)
            {
                Directory::Absent => return Walk::Absent,
                Directory::Leaf => return Walk::Large(slot, level),
                Directory::Table(next) => table = next,
            }
        }
        // SAFETY: as above, at the lowest level.
        Walk::Page(unsafe { Self::slot(table, 0, virt) })
    }

    /// Replace the 2 MiB leaf in `slot`, which maps the chunk at `chunk`, by a
    /// leaf table of the same translation, unless another CPU has done so.
    fn split(&self, slot: &AtomicU64, chunk: u64) -> Result<(), PagingError>
    {
        self.reserve.with(|head| {
            // Relaxed: every store of a split is made under this lock.
            if F::directory(slot.load(Ordering::Relaxed), 1) != Directory::Leaf
            {
                return Ok(());
            }
            let table = self.reserve.pop(head).ok_or(PagingError::OutOfFrames)?;
            // SAFETY: the frame is a page-aligned table's worth of memory, off
            // the reserve and so this CPU's alone until the store below names
            // it, by which time the reference is gone.
            let entries = unsafe { &mut *(F::table_virt(table) as *mut [u64; 512]) };
            fill_split_table(entries, chunk, F::ram);
            // Release: the entries are written before the directory names the
            // table, so a walk through the new entry, a CPU's included, finds
            // them.
            slot.store(F::table(table), Ordering::Release);
            Ok(())
        })
    }

    /// Make `leaf` the 4 KiB entry of the direct-map address `virt` of the
    /// page `phys`, splitting the 2 MiB leaf that maps it first.
    ///
    /// Takes no lock unless that leaf is still whole.
    ///
    /// # Errors
    /// - [`PagingError::NotMapped`] when the direct map does not map `virt`.
    /// - [`PagingError::OutOfFrames`] when a split finds the reserve empty.
    ///
    /// # Safety
    /// `virt` is the direct-map address of the RAM page `phys`, which the
    /// caller owns: no other CPU edits or reads the page's entry until the
    /// caller hands the page over, by a release the next owner acquires. The
    /// caller keeps every access `leaf` forbids off the page, and makes stale
    /// translations of it harmless.
    pub unsafe fn set(&self, virt: u64, phys: u64, leaf: u64) -> Result<(), PagingError>
    {
        let mut walk = self.walk(virt);
        if let Walk::Large(slot, 1) = walk
        {
            self.split(slot, phys & !(LARGE_PAGE_SIZE - 1))?;
            walk = self.walk(virt);
        }
        let Walk::Page(slot) = walk
        else
        {
            return Err(PagingError::NotMapped);
        };
        // Relaxed: only the page's owner reads or writes the entry, and what
        // tells another CPU of the edit is the caller's release after it (the
        // guard epoch, or the page's allocator).
        slot.store(leaf, Ordering::Relaxed);
        Ok(())
    }

    /// Map the page `phys` at `virt` as RAM again, undoing a [`Self::set`].
    ///
    /// # Safety
    /// As [`Self::set`], which gave the page its entry, so its chunk is split.
    pub unsafe fn restore(&self, virt: u64, phys: u64)
    {
        if let Walk::Page(slot) = self.walk(virt)
        {
            // Relaxed: as in `set`.
            slot.store(F::ram(phys), Ordering::Relaxed);
        }
    }

    /// The 4 KiB entry of the kernel address `virt`, or `None` when no leaf
    /// table covers it. A snapshot: an owner may be editing the entry.
    pub fn page_entry(&self, virt: u64) -> Option<u64>
    {
        match self.walk(virt)
        {
            Walk::Page(slot) => Some(slot.load(Ordering::Relaxed)),
            Walk::Absent | Walk::Large(..) => None,
        }
    }

    /// Whether the kernel's tables map `virt`. A snapshot unless the caller
    /// owns the page.
    pub fn is_mapped(&self, virt: u64) -> bool
    {
        match self.walk(virt)
        {
            Walk::Absent => false,
            Walk::Large(..) => true,
            Walk::Page(slot) => F::is_present(slot.load(Ordering::Relaxed)),
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::arch::current::paging::KernelEntries;
    use crate::mm::PAGE_SIZE;

    /// Root level of the tests' tables: a 4-level tree.
    const TOP: usize = 3;
    /// The chunk the tests edit. Its frames are never dereferenced.
    const CHUNK: u64 = 0x4020_0000;
    const PAGE: u64 = PAGE_SIZE as u64;

    /// The kernel's encoding, with the tables at their own addresses.
    struct HostEntries;

    impl EntryFormat for HostEntries
    {
        fn index(level: usize, virt: u64) -> usize
        {
            KernelEntries::index(level, virt)
        }

        fn directory(word: u64, level: usize) -> Directory
        {
            KernelEntries::directory(word, level)
        }

        fn table(phys: u64) -> u64
        {
            KernelEntries::table(phys)
        }

        fn ram(phys: u64) -> u64
        {
            KernelEntries::ram(phys)
        }

        fn is_present(word: u64) -> bool
        {
            KernelEntries::is_present(word)
        }

        fn table_virt(phys: u64) -> u64
        {
            phys
        }
    }

    #[repr(C, align(4096))]
    struct Frame([AtomicU64; TABLE_ENTRIES]);

    /// Zeroed host frames whose addresses serve as physical ones.
    struct Frames
    {
        addrs: Vec<u64>,
        // Keeps the frames alive; they are reached through `addrs`.
        _frames: Vec<Box<Frame>>,
    }

    fn frames(n: usize) -> Frames
    {
        let frames: Vec<Box<Frame>> = (0..n)
            .map(|_| Box::new(Frame([const { AtomicU64::new(0) }; TABLE_ENTRIES])))
            .collect();
        Frames {
            addrs: frames
                .iter()
                .map(|f| (&raw const **f).expose_provenance() as u64)
                .collect(),
            _frames: frames,
        }
    }

    /// A tree mapping [`CHUNK`] by one 2 MiB leaf at its own address, and a
    /// reserve of spare leaf tables.
    struct Tree
    {
        frames: Frames,
        reserve: TableReserve<HostEntries>,
    }

    fn tree(spare: usize) -> Tree
    {
        let frames = frames(TOP + spare);
        let reserve = TableReserve::new();
        for level in (2..=TOP).rev()
        {
            store(
                frames.addrs[TOP - level],
                KernelEntries::index(level, CHUNK),
                KernelEntries::table(frames.addrs[TOP - level + 1]),
            );
        }
        store(
            frames.addrs[TOP - 1],
            KernelEntries::index(1, CHUNK),
            KernelEntries::large_ram(CHUNK),
        );
        for &f in &frames.addrs[TOP..]
        {
            // SAFETY: a live host frame, reached through the identity, that
            // no table names.
            unsafe { reserve.push(f) };
        }
        Tree { frames, reserve }
    }

    fn store(table: u64, index: usize, word: u64)
    {
        let entry = (table as *mut u64).wrapping_add(index);
        // SAFETY: `table` is one of the live frames of `frames`, whose
        // provenance is exposed, and `index` is below 512.
        unsafe { AtomicU64::from_ptr(entry) }.store(word, Ordering::Relaxed);
    }

    impl Tree
    {
        fn map(&self) -> DirectMap<'_, HostEntries>
        {
            // SAFETY: the frames live as long as `self`, and only this view
            // edits their entries.
            unsafe { DirectMap::new(self.frames.addrs[0], TOP, &self.reserve) }
        }
    }

    // The defect caught: an edit in a chunk already split that waits for the
    // reserve's lock. Every thread create and delete would then queue on it,
    // machine-wide. With the lock held here, such an edit never returns.
    #[test]
    fn an_edit_in_a_split_chunk_takes_no_lock()
    {
        let t = tree(1);
        let m = t.map();
        // SAFETY: the test owns every page of the chunk.
        assert_eq!(unsafe { m.set(CHUNK, CHUNK, 0) }, Ok(()));
        // SAFETY: released below, on this thread.
        let saved = unsafe { t.reserve.lock.lock_raw() };
        let page = CHUNK + 7 * PAGE;
        // SAFETY: as above.
        assert_eq!(unsafe { m.set(page, page, 0) }, Ok(()));
        assert!(!m.is_mapped(page) && m.is_mapped(page + PAGE));
        // SAFETY: as above; the page was edited by `set`.
        unsafe { m.restore(page, page) };
        assert_eq!(m.page_entry(page), Some(KernelEntries::ram(page)));
        // SAFETY: paired with the acquisition above.
        unsafe { t.reserve.lock.unlock_raw(saved) };
    }

    // The defects caught: a split that maps a page of the chunk elsewhere or
    // drops one, that edits another page than the one asked for, or that takes
    // a second table for a chunk already split.
    #[test]
    fn the_first_edit_splits_the_chunk_and_keeps_every_other_page()
    {
        let t = tree(2);
        let m = t.map();
        assert!(m.is_mapped(CHUNK) && m.page_entry(CHUNK).is_none());
        let holed = [CHUNK + 5 * PAGE, CHUNK + 511 * PAGE];
        for page in holed
        {
            // SAFETY: the test owns every page of the chunk.
            assert_eq!(unsafe { m.set(page, page, 0) }, Ok(()));
        }
        assert_eq!(t.reserve.remaining(), 1);
        for i in 0..512
        {
            let page = CHUNK + i * PAGE;
            let want = if holed.contains(&page)
            {
                0
            }
            else
            {
                KernelEntries::ram(page)
            };
            assert_eq!(m.page_entry(page), Some(want), "page {i}");
        }
    }

    // The defects caught: an edit that reports success for a page nothing
    // maps, or a split without a table that changes the chunk.
    #[test]
    fn an_edit_reports_an_unmapped_page_and_an_empty_reserve()
    {
        let t = tree(0);
        let m = t.map();
        // SAFETY: the test owns every page of the chunk.
        let edit = unsafe { m.set(CHUNK, CHUNK, 0) };
        assert_eq!(edit, Err(PagingError::OutOfFrames));
        assert!(m.is_mapped(CHUNK), "a failed split changes nothing");
        let other = CHUNK + LARGE_PAGE_SIZE;
        // SAFETY: as above; nothing maps the page.
        let edit = unsafe { m.set(other, other, 0) };
        assert_eq!(edit, Err(PagingError::NotMapped));
        assert!(!m.is_mapped(other));
    }

    // The defect caught: two owners that find the chunk whole at once, where
    // the second's split replaces the first's table and loses its hole.
    #[test]
    fn owners_that_race_to_split_a_chunk_share_one_table()
    {
        const OWNERS: usize = 4;
        let pages = || (0..).map(|i| CHUNK + i * PAGE).take(OWNERS);
        for _ in 0..200
        {
            let t = tree(OWNERS);
            let start = std::sync::Barrier::new(OWNERS);
            std::thread::scope(|s| {
                for page in pages()
                {
                    let (t, start) = (&t, &start);
                    s.spawn(move || {
                        start.wait();
                        // SAFETY: each thread owns its own page of the chunk.
                        assert_eq!(unsafe { t.map().set(page, page, 0) }, Ok(()));
                    });
                }
            });
            assert_eq!(t.reserve.remaining(), OWNERS - 1);
            for page in pages()
            {
                assert_eq!(t.map().page_entry(page), Some(0), "page {page:#x}");
            }
        }
    }
}
