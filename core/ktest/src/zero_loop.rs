// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/zero_loop.rs

//! The zeroing loop the `SYS_MEMORY_ZERO` interruption cases share
//! (`integration::memory_zero_preempt`, `integration::memory_zero_stop`).
//!
//! A zeroer thread runs [`ZeroLoop::run`]: until the case ends the loop, it
//! writes [`PATTERN`] to the first and the last word of every batch of a
//! piece of [`PIECE_PAGES`] pages, zeroes the whole piece in one call, and
//! records the call's result and then the call, counting each call as begun
//! just before it makes it. Another CPU watches those counts, never the piece
//! ([`ZeroLoop::later_call_under_way`]), and acts on the zeroer once a call
//! after the first recorded one is under way: the zeroer is inside a call
//! almost all of the time, so the action finds it there however long the host
//! holds the acting CPU before it lands.
//!
//! The call zeroes the piece's batches in order, and the kernel ends an entry
//! of it only between two batches, continuing the call from the first page it
//! did not zero (core/kernel/docs/syscalls.md § Continued Syscalls). While the
//! zeroer is off its CPU, the piece's zeroed prefix ([`ZeroLoop::zeroed_prefix`])
//! tells where in the call it is, and a stopped zeroer's registers tell whether
//! the kernel holds it at a continuation ([`ZeroLoop::continued_at`]).

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use syscall::memory_zero;
use syscall_abi::{PAGE_SIZE, SYS_MEMORY_ZERO};

use crate::alias_span::{ARG0_OFFSET, ARG2_OFFSET, ip_at_syscall};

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
    /// The calls begun: the zeroer counts each just before it makes it.
    begun: AtomicU64,
    /// The calls that returned to user mode and were recorded.
    calls: AtomicU64,
    /// Set once a recorded call returned an error.
    failed: AtomicU32,
}

impl ZeroLoop
{
    /// A loop over the piece mapped at `va`.
    pub const fn new(va: u64) -> Self
    {
        Self {
            va,
            quit: AtomicU32::new(0),
            begun: AtomicU64::new(0),
            calls: AtomicU64::new(0),
            failed: AtomicU32::new(0),
        }
    }

    /// Clear the loop for an attempt, before its zeroer starts.
    pub fn reset(&self)
    {
        self.quit.store(0, Ordering::Relaxed);
        self.begun.store(0, Ordering::Relaxed);
        self.calls.store(0, Ordering::Relaxed);
        self.failed.store(0, Ordering::Relaxed);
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

    /// Whether a recorded call returned an error.
    pub fn failed(&self) -> bool
    {
        self.failed.load(Ordering::Relaxed) != 0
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
    /// and no other thread accesses it.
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
    /// call, recording the call's result and then the call.
    ///
    /// # Safety
    /// `piece`'s only mapping is the one at the loop's VA, writable, which no
    /// reference covers, and no other thread accesses it while the loop runs
    /// but by the volatile reads of [`Self::zeroed_prefix`].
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
            self.begun.fetch_add(1, Ordering::Release);
            // SAFETY: the piece's only mapping is the one at the loop's VA,
            // which no reference covers, and another thread reads it only
            // with volatile reads (contract).
            if unsafe { memory_zero(piece, 0, PIECE_PAGES) }.is_err()
            {
                self.failed.store(1, Ordering::Relaxed);
            }
            self.calls.fetch_add(1, Ordering::Release);
        }
    }

    /// Whether a call after the first recorded one is under way: the zeroer
    /// has begun its second call, so it is inside it, or a few instructions
    /// short of it, unless the call already returned. Polled by a thread on
    /// another CPU, which reads only the loop's atomics and never the piece
    /// while a call may run.
    pub fn later_call_under_way(&self) -> bool
    {
        self.begun.load(Ordering::Acquire) >= 2
    }

    /// The pages of the piece's zeroed prefix: the batches below the first
    /// that does not read zero, at its first and last words, read zero, and
    /// that batch and every one after it read the pattern. `Err` with the
    /// first batch past the prefix that does not read the pattern: the piece
    /// is in the zeroer's pattern writes, or the call did not zero it in
    /// batch order.
    ///
    /// # Safety
    /// The piece is mapped at the loop's VA, no reference covers it, and the
    /// zeroer is off its CPU while this reads: stopped, outranked on its CPU,
    /// or reaped.
    pub unsafe fn zeroed_prefix(&self) -> Result<u64, u64>
    {
        // SAFETY: each word lies in the piece, mapped with no reference
        // covering it and no writer while this reads (contract).
        let word = |at: *mut u64| unsafe { at.read_volatile() };
        let reads = |batch, want| {
            word(self.batch_head(batch)) == want && word(self.batch_tail(batch)) == want
        };
        let prefix = (0..PIECE_BATCHES)
            .find(|&batch| !reads(batch, 0))
            .unwrap_or(PIECE_BATCHES);
        match (prefix..PIECE_BATCHES).find(|&batch| !reads(batch, PATTERN))
        {
            Some(batch) => Err(batch),
            None => Ok(prefix.wrapping_mul(BATCH_PAGES)),
        }
    }

    /// The pages a zeroer's call had zeroed when the kernel held it at a
    /// continuation of it, from the register file `regs` of the stopped
    /// zeroer (as `SYS_THREAD_READ_REGS` returns it) and the handle `piece`
    /// its call names: `Some` when the syscall-number register still holds
    /// `SYS_MEMORY_ZERO`, the instruction pointer is at the syscall
    /// instruction, the handle is unchanged, the offset is advanced to a batch
    /// boundary inside the piece, and the page count reduced by the same pages
    /// (core/kernel/docs/syscalls.md § Continued Syscalls); `None` otherwise.
    ///
    /// The arguments alone do not tell a continuation from the call's final
    /// return on x86-64, which leaves the argument registers as the last entry
    /// found them, advanced, and writes the result to `rax`, the number
    /// register, with `rip` past the instruction.
    pub fn continued_at(piece: u64, regs: &[u8]) -> Option<u64>
    {
        let word = |offset| crate::spawn::reg_word(regs, offset).ok();
        let nr = word(crate::arch::SYSCALL_NR_OFFSET)?;
        let cap = word(ARG0_OFFSET)?;
        let done = word(crate::arch::ARG1_OFFSET)?;
        let left = word(ARG2_OFFSET)?;
        (nr == SYS_MEMORY_ZERO
            && ip_at_syscall(regs)
            && cap == piece
            && done > 0
            && done < PIECE_PAGES
            && done.is_multiple_of(BATCH_PAGES)
            && PIECE_PAGES.checked_sub(done) == Some(left))
        .then_some(done)
    }
}
