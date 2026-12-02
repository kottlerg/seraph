// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/zero_loop.rs

//! The zeroing loop the `SYS_MEMORY_ZERO` interruption cases share
//! (`integration::memory_zero_preempt`, `integration::memory_zero_stop`).
//!
//! A zeroer thread runs [`ZeroLoop::run`]: until the case ends the loop, it
//! writes [`PATTERN`] to the first and the last word of every batch of a
//! piece of [`PIECE_PAGES`] pages, zeroes the whole piece in one call, and
//! records the call's count and then the call. Another CPU watches the loop
//! ([`ZeroLoop::later_call_under_way`]) and acts on the zeroer once a call
//! after the first recorded one is under way: the zeroer is inside a call
//! almost all of the time, so the action finds it there however long the host
//! holds the acting CPU before it lands. The calls recorded before and after
//! the action tell whether the call the action ended came back to user mode
//! before the thread the case judges ran, and the pattern tells which batches
//! that call zeroed ([`ZeroLoop::check_prefix`]).

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use syscall::memory_zero;
use syscall_abi::PAGE_SIZE;

/// Pages of the piece: 32 MiB, 512 batches of 16 pages.
pub const PIECE_PAGES: u64 = 8192;
/// Pages of one batch of `SYS_MEMORY_ZERO` (core/kernel/docs/syscalls.md).
pub const BATCH_PAGES: u64 = 16;
/// Batches of the piece.
const PIECE_BATCHES: u64 = PIECE_PAGES / BATCH_PAGES;
/// The word the first and the last word of every batch hold before a call.
pub const PATTERN: u64 = 0x5A5A_A5A5_3C3C_C3C3;

/// One case's zeroing loop over the piece mapped at its VA.
pub struct ZeroLoop
{
    /// The VA the piece is mapped at.
    va: u64,
    /// Set once the loop is to end: the zeroer tests it before its pattern
    /// writes and before its call.
    quit: AtomicU32,
    /// The calls that returned to user mode and were recorded.
    calls: AtomicU64,
    /// The count of the last recorded call, or `u64::MAX` on an error.
    count: AtomicU64,
}

impl ZeroLoop
{
    /// A loop over the piece mapped at `va`.
    pub const fn new(va: u64) -> Self
    {
        Self {
            va,
            quit: AtomicU32::new(0),
            calls: AtomicU64::new(0),
            count: AtomicU64::new(0),
        }
    }

    /// Clear the loop for an attempt, before its zeroer starts.
    pub fn reset(&self)
    {
        self.quit.store(0, Ordering::Relaxed);
        self.calls.store(0, Ordering::Relaxed);
        self.count.store(0, Ordering::Relaxed);
    }

    /// End the loop at the zeroer's next test of it.
    pub fn quit(&self)
    {
        self.quit.store(1, Ordering::Release);
    }

    /// The calls recorded so far.
    pub fn calls(&self) -> u64
    {
        self.calls.load(Ordering::Acquire)
    }

    /// The count of the last recorded call, or `u64::MAX` on an error.
    pub fn count(&self) -> u64
    {
        self.count.load(Ordering::Relaxed)
    }

    /// Whether the loop is to end.
    fn quitting(&self) -> bool
    {
        self.quit.load(Ordering::Acquire) != 0
    }

    /// The first word of batch `batch`: that of its first page.
    fn batch_head(&self, batch: u64) -> *mut u64
    {
        // Bounded: `batch` < PIECE_BATCHES, so the page lies in the piece.
        self.va
            .wrapping_add(batch.wrapping_mul(BATCH_PAGES).wrapping_mul(PAGE_SIZE))
            as *mut u64
    }

    /// The last word of batch `batch`: that of its last page.
    fn batch_tail(&self, batch: u64) -> *mut u64
    {
        // Bounded: `batch` < PIECE_BATCHES, so the word lies in the piece.
        self.va
            .wrapping_add(
                batch
                    .wrapping_add(1)
                    .wrapping_mul(BATCH_PAGES)
                    .wrapping_mul(PAGE_SIZE),
            )
            .wrapping_sub(8) as *mut u64
    }

    /// Write the pattern to the first and the last word of every batch.
    ///
    /// # Safety
    /// The piece is mapped writable at the loop's VA, no reference covers it,
    /// and no other thread writes it.
    unsafe fn write_pattern(&self)
    {
        for batch in 0..PIECE_BATCHES
        {
            // SAFETY: the word lies in the piece, mapped writable with no
            // reference covering it (contract).
            unsafe { self.batch_head(batch).write_volatile(PATTERN) };
            // SAFETY: as above.
            unsafe { self.batch_tail(batch).write_volatile(PATTERN) };
        }
    }

    /// The zeroer's loop over `piece`, a Memory cap with Map and Write: until
    /// the loop is to end, write the pattern and zero the whole piece in one
    /// call, recording the call's count and then the call.
    ///
    /// # Safety
    /// `piece`'s only mapping is the one at the loop's VA, writable, which no
    /// reference covers, and no other thread writes it while the loop runs.
    pub unsafe fn run(&self, piece: u64)
    {
        while !self.quitting()
        {
            // SAFETY: caller contract.
            unsafe { self.write_pattern() };
            if self.quitting()
            {
                break;
            }
            // SAFETY: the piece's only mapping is the one at the loop's VA,
            // which no reference covers (contract).
            let count = unsafe { memory_zero(piece, 0, PIECE_PAGES) }.unwrap_or(u64::MAX);
            self.count.store(count, Ordering::Relaxed);
            self.calls.fetch_add(1, Ordering::Release);
        }
    }

    /// Whether a call after the first recorded one is under way: a recorded
    /// call, then the first batch's head read as the pattern (a pass of the
    /// pattern writes has begun, which `patterned` keeps between polls), then
    /// as zero (the call after it has stored its first batch). Polled by a
    /// thread on another CPU; `patterned` starts false.
    ///
    /// # Safety
    /// The piece is mapped at the loop's VA, and no reference covers it.
    pub unsafe fn later_call_under_way(&self, patterned: &mut bool) -> bool
    {
        if self.calls() == 0
        {
            return false;
        }
        // SAFETY: the word lies in the piece, mapped with no reference
        // covering it (contract). A word the zeroer is writing may read torn,
        // which is neither zero nor the pattern.
        let head = unsafe { self.batch_head(0).read_volatile() };
        *patterned |= head == PATTERN;
        *patterned && head == 0
    }

    /// Check that the batches below `count` read zero and the rest the
    /// pattern, at their first and last words; the first batch that does not.
    ///
    /// # Safety
    /// The piece is mapped at the loop's VA, no reference covers it, and no
    /// thread writes it.
    pub unsafe fn check_prefix(&self, count: u64) -> Result<(), u64>
    {
        for batch in 0..PIECE_BATCHES
        {
            let want = if batch.wrapping_mul(BATCH_PAGES) < count
            {
                0
            }
            else
            {
                PATTERN
            };
            // SAFETY: the word lies in the piece, mapped with no reference
            // covering it and no writer (contract).
            let head = unsafe { self.batch_head(batch).read_volatile() };
            // SAFETY: as above.
            let tail = unsafe { self.batch_tail(batch).read_volatile() };
            if head != want || tail != want
            {
                return Err(batch);
            }
        }
        Ok(())
    }
}
