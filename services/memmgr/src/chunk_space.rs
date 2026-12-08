// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/memmgr/src/chunk_space.rs

//! A receive thread's chunk space: its chunk buffer ([`ChunkBuf`]) and its
//! chunk window, a chunk's span of memmgr's address space where the thread
//! alone maps what it reads a chunk from: a compressed chunk's store runs, a
//! raw chunk's runs, or the swap service's buffer holding a slot's bytes
//! (services/memmgr/docs/memory-pool.md § Receive threads). Each thread has
//! its own, so restores, captures and write-outs on several threads map and
//! read at once.
//!
//! The window's page tables are made once, when its thread starts, by a map
//! that funds them and an unmap that keeps them ([`prepare_window`]): every
//! later map at the window finds them in place and draws nothing from
//! memmgr's page-table pool, so it needs no funding and runs with G released
//! (core/kernel/docs/memory-internals.md § Page Table Node Ownership; memmgr
//! never unmaps its own address space with `MEM_UNMAP_RECLAIM_PTS`).

use core::marker::PhantomData;

use free_pool::{DEMAND_CHUNK_PAGES, FreeRun};
use syscall_abi::{MAP_READ, PAGE_SIZE, SyscallError};

use crate::{ChunkBuf, MemLedger, map_self_with, self_aspace};

/// Pages of a chunk window: a chunk's.
const WINDOW_PAGES: u64 = DEMAND_CHUNK_PAGES as u64;

/// Pages of one slot of the chunk-window zone: the window, then an unmapped
/// guard page.
const WINDOW_SLOT_PAGES: u64 = WINDOW_PAGES + 1;

/// Bytes of one slot of the chunk-window zone.
const WINDOW_SLOT_BYTES: u64 = WINDOW_SLOT_PAGES * PAGE_SIZE;

/// Base of the chunk-window zone (the zone map in main.rs): one slot for each
/// CPU, slot `c` the window of the receive thread hard-affine to CPU `c`.
/// Deterministic: nothing but memmgr can read memmgr's address space.
pub(crate) const CHUNK_WINDOW_ZONE_VA: u64 = 0x0000_0001_0100_0000;

/// Exclusive end of the chunk-window zone: a slot for every CPU the kernel
/// can bring up (544 MiB of VA).
pub(crate) const CHUNK_WINDOW_ZONE_END: u64 =
    CHUNK_WINDOW_ZONE_VA + crate::THREAD_SLOTS * WINDOW_SLOT_BYTES;

/// The base of CPU `cpu`'s chunk window.
pub(crate) const fn window_va(cpu: u64) -> u64
{
    CHUNK_WINDOW_ZONE_VA.saturating_add(cpu.saturating_mul(WINDOW_SLOT_BYTES))
}

/// Make the page tables of CPU `cpu`'s chunk window, `cpu` below
/// [`crate::THREAD_SLOTS`]: map a chunk's pages of the Memory cap `cap`, at
/// least that long, at the window, funding the tables from the pool
/// ([`map_self_with`]), then unmap them, which keeps the tables. Called under
/// G once, when the thread's slot is set up, before the thread starts.
/// Returns the window's base, or `None` when the map fails, nothing then
/// left mapped.
pub(crate) fn prepare_window(l: &mut MemLedger, cap: u64, cpu: u64) -> Option<u64>
{
    if cpu >= crate::THREAD_SLOTS
    {
        return None;
    }
    let va = window_va(cpu);
    // SAFETY: the window lies in CPU `cpu`'s slot of the chunk-window zone,
    // memmgr's own, which nothing maps before its thread starts.
    unsafe { map_self_with(l, cap, va, 0, WINDOW_PAGES, MAP_READ) }.ok()?;
    // A plain unmap leaves the page tables the map made.
    // SAFETY: as above; the window holds nothing memmgr runs on.
    let _ = unsafe { syscall::mem_unmap(self_aspace(), va, WINDOW_PAGES) };
    Some(va)
}

/// A receive thread's chunk buffer and chunk window, reached through its
/// `Answer` alone.
pub(crate) struct ChunkSpace
{
    buf: *mut ChunkBuf,
    window: u64,
}

impl ChunkSpace
{
    /// The chunk space of the buffer `buf` and the window at `window`.
    ///
    /// # Safety
    /// `buf` must point to the calling thread's chunk buffer, mapped
    /// read-write for it alone, and `window` be the base of its chunk window,
    /// its page tables made and nothing mapped there ([`prepare_window`]);
    /// nothing but this space reaches either, and the space stays on that
    /// thread.
    pub(crate) const unsafe fn new(buf: *mut ChunkBuf, window: u64) -> Self
    {
        Self { buf, window }
    }

    /// The chunk buffer, borrowed through the space, so no two borrows of it
    /// are live at once.
    pub(crate) fn buf(&mut self) -> &mut ChunkBuf
    {
        self.split().0
    }

    /// The chunk window, borrowed through the space.
    pub(crate) fn window(&mut self) -> Window<'_>
    {
        self.split().1
    }

    /// The chunk buffer and the chunk window, each borrowed through the space.
    pub(crate) fn split(&mut self) -> (&mut ChunkBuf, Window<'_>)
    {
        // SAFETY: [`Self::new`]'s contract maps the buffer read-write for this
        // thread alone and lets nothing but this space reach it; the borrow of
        // `self` keeps the reference unique while it lives.
        let buf = unsafe { &mut *self.buf };
        (
            buf,
            Window {
                va: self.window,
                _space: PhantomData,
            },
        )
    }
}

/// A receive thread's chunk window, borrowed through its [`ChunkSpace`]: a
/// user maps what it reads there, reads it, and unmaps it before the borrow
/// ends, so every use finds the window unmapped.
pub(crate) struct Window<'a>
{
    va: u64,
    _space: PhantomData<&'a mut ChunkSpace>,
}

impl Window<'_>
{
    /// The window's base.
    pub(crate) const fn va(&self) -> u64
    {
        self.va
    }

    /// Map `pages` pages of the Memory cap `cap`, from its page `offset`,
    /// read-only at page `first` of the window. Draws nothing from memmgr's page-table
    /// pool, so it needs no G. A map that fails leaves none of its pages
    /// mapped.
    ///
    /// # Errors
    /// The kernel's error code, or `InvalidArgument` for pages past the
    /// window.
    pub(crate) fn map(&mut self, cap: u64, offset: u64, first: u64, pages: u64) -> Result<(), i64>
    {
        if first.saturating_add(pages) > WINDOW_PAGES
        {
            return Err(SyscallError::InvalidArgument as i64);
        }
        if pages == 0
        {
            return Ok(());
        }
        let va = self.va.saturating_add(first.saturating_mul(PAGE_SIZE));
        // SAFETY: the span lies in this thread's window, memmgr's own VA where
        // no image, stack or IPC page lies, and which only this borrow
        // reaches.
        let mapped = unsafe { syscall::mem_map(cap, self_aspace(), va, offset, pages, MAP_READ) };
        if mapped.is_err()
        {
            // SAFETY: as above.
            let _ = unsafe { syscall::mem_unmap(self_aspace(), va, pages) };
        }
        mapped
    }

    /// Map `runs` in order from the window's base, each whole. Returns their
    /// pages, or `None`, nothing left mapped, when they do not fit the window
    /// or a map fails.
    pub(crate) fn map_runs(&mut self, runs: &[FreeRun]) -> Option<u64>
    {
        let mut at: u64 = 0;
        for run in runs
        {
            if self.map(run.cap_slot, 0, at, run.page_count).is_err()
            {
                self.unmap(WINDOW_PAGES);
                return None;
            }
            at = at.saturating_add(run.page_count);
        }
        Some(at)
    }

    /// Unmap the first `pages` pages of the window, at most the window's,
    /// keeping their page tables.
    pub(crate) fn unmap(&mut self, pages: u64)
    {
        let pages = pages.min(WINDOW_PAGES);
        if pages > 0
        {
            // SAFETY: the span lies in this thread's window, memmgr's own VA,
            // which only this borrow reaches.
            let _ = unsafe { syscall::mem_unmap(self_aspace(), self.va, pages) };
        }
    }
}

// The zone holds a window and its guard page for every CPU.
const _: () = assert!(CHUNK_WINDOW_ZONE_VA.is_multiple_of(PAGE_SIZE));
const _: () = assert!(window_va(crate::THREAD_SLOTS) == CHUNK_WINDOW_ZONE_END);
