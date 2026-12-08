// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/alias_span.rs

//! The aliased span the mapping-call interruption cases share
//! (`integration::mem_unmap_preempt`, `integration::mapping_call_delivery`).
//!
//! An [`AliasSpan`] is a Memory piece of [`ALIAS_PAGES`] pages split off the
//! top of `memory_base` and a fresh address space in which the piece is
//! mapped writable again and again, at every 1 MiB step from [`SPAN_VA`] for
//! the span's pages. Two 1 MiB aliases of the same frames fill each 2 MiB
//! window, so no window is physically contiguous and the kernel never promotes
//! it to a large leaf: every page of the span is a 4 KiB leaf an unmap must
//! clear. No thread runs in the address space, so no mapping of ktest's own
//! changes.
//!
//! [`AliasSpan::all_unmapped`] tells whether an unmap of the whole span did
//! its work: a retype of the piece is refused while any frame of it is mapped
//! anywhere (docs/capability-model.md § Typed Memory), and every alias maps
//! the piece's first page, so one alias left behind refuses it.
//!
//! A call that the kernel continues (core/kernel/docs/syscalls.md § Continued
//! Syscalls) leaves its argument registers advanced, its syscall-number
//! register as the thread entered with it, and its instruction pointer at the
//! syscall instruction; [`AliasSpan::is_continuation`] and [`ip_at_syscall`]
//! read them from a `SYS_THREAD_READ_REGS` frame, as `crate::zero_loop` does
//! for a continued `SYS_MEMORY_ZERO` with [`ip_at_syscall`] and the argument
//! offsets here.

use syscall::{
    cap_create_aspace, cap_create_cspace, cap_delete, cap_info, mem_map, mem_unmap_reclaim,
    memory_merge, memory_split,
};
use syscall_abi::{CAP_INFO_MEMORY_SIZE, MAP_WRITABLE, PAGE_SIZE, SYS_MEM_UNMAP, SyscallError};

use crate::TestContext;

/// Pages of the piece: 1 MiB.
pub const ALIAS_PAGES: u64 = 256;
/// Where the span starts in its address space: 2 MiB aligned, below 2^38, the
/// top of the Sv39 user half, with [`MOST_SPAN_PAGES`] pages above it.
pub const SPAN_VA: u64 = 0x20_0000_0000;
/// Pages of the first span of a case: 2^16 pages (256 MiB).
pub const FIRST_SPAN_PAGES: u64 = 65_536;
/// The most pages a later span of a case has: 2^23 pages (32 GiB). Under KVM
/// the unmap of 2^21 pages ends inside the peer case's bound and that of
/// 2^22 pages only just outlasts it.
pub const MOST_SPAN_PAGES: u64 = 8_388_608;
/// Pages of a 2 MiB piece of a continued call.
const PIECE_PAGES: u64 = 512;
/// Pool pages of the address space beyond the span's leaf tables and the
/// tables above them, one per 512 leaf tables: room for the levels above.
const POOL_SLACK_PAGES: u64 = 16;

/// Byte offset of a syscall's first argument register in a
/// `SYS_THREAD_READ_REGS` frame (`rdi`).
#[cfg(target_arch = "x86_64")]
pub const ARG0_OFFSET: usize = crate::arch::ARG1_OFFSET + 8;
/// Byte offset of a syscall's third argument register (`rdx`).
#[cfg(target_arch = "x86_64")]
pub const ARG2_OFFSET: usize = crate::arch::ARG1_OFFSET - 8;
/// Byte offset of a syscall's first argument register (`a0`).
#[cfg(target_arch = "riscv64")]
pub const ARG0_OFFSET: usize = crate::arch::ARG1_OFFSET - 8;
/// Byte offset of a syscall's third argument register (`a2`).
#[cfg(target_arch = "riscv64")]
pub const ARG2_OFFSET: usize = crate::arch::ARG1_OFFSET + 8;

/// A piece and an address space with the piece mapped at every 1 MiB step of
/// the span; on drop the span is unmapped with its tables reclaimed (a span
/// already unmapped is a no-op), the space is deleted, and the piece merges
/// back into `memory_base`.
pub struct AliasSpan<'a>
{
    ctx: &'a TestContext,
    piece: u64,
    aspace: u64,
    span_pages: u64,
}

impl<'a> AliasSpan<'a>
{
    /// Split the piece, create the space, and map the span of `span_pages`
    /// pages, a multiple of 512.
    ///
    /// # Errors
    /// A fixed message naming the syscall that failed, or a span that is not
    /// a whole number of 2 MiB windows.
    pub fn new(ctx: &'a TestContext, span_pages: u64) -> Result<Self, &'static str>
    {
        if span_pages == 0 || !span_pages.is_multiple_of(PIECE_PAGES)
        {
            return Err("alias_span: the span is not a whole number of 2 MiB windows");
        }
        let size = cap_info(ctx.memory_base, CAP_INFO_MEMORY_SIZE)
            .map_err(|_| "alias_span: cap_info(memory_base, SIZE) failed")?;
        let keep = ALIAS_PAGES
            .checked_mul(PAGE_SIZE)
            .and_then(|bytes| size.checked_sub(bytes))
            .ok_or("alias_span: memory_base is smaller than the piece")?;
        let piece = memory_split(ctx.memory_base, keep)
            .map_err(|_| "alias_span: split the piece off memory_base failed")?;
        // One leaf table per 512 pages, one table above them per 512 leaf
        // tables, and room for the levels above.
        let leaf_tables = span_pages / PIECE_PAGES;
        let pool = leaf_tables
            .saturating_add(leaf_tables.div_ceil(PIECE_PAGES))
            .saturating_add(POOL_SLACK_PAGES);
        let Ok(aspace) = cap_create_aspace(ctx.memory_base, 0, pool)
        else
        {
            if memory_merge(ctx.memory_base, piece).is_err()
            {
                crate::log("alias_span: a piece did not merge back into memory_base");
            }
            return Err("alias_span: create the address space failed");
        };
        // From here the guard's drop releases the space and the piece.
        let span = Self {
            ctx,
            piece,
            aspace,
            span_pages,
        };
        span.map_aliases()?;
        Ok(span)
    }

    /// Map the piece at every 1 MiB step of the span.
    fn map_aliases(&self) -> Result<(), &'static str>
    {
        let step = ALIAS_PAGES * PAGE_SIZE;
        for alias in 0..self.span_pages / ALIAS_PAGES
        {
            let va = alias
                .checked_mul(step)
                .and_then(|offset| SPAN_VA.checked_add(offset))
                .ok_or("alias_span: span address overflows")?;
            // SAFETY: the span is in this fixture's own address space, which
            // no thread runs in, so no mapping of ktest's own changes.
            unsafe { mem_map(self.piece, self.aspace, va, 0, ALIAS_PAGES, MAP_WRITABLE) }
                .map_err(|_| "alias_span: map an alias of the piece failed")?;
        }
        Ok(())
    }

    /// The address space cap.
    #[must_use]
    pub fn aspace(&self) -> u64
    {
        self.aspace
    }

    /// Pages of the span.
    #[must_use]
    pub fn pages(&self) -> u64
    {
        self.span_pages
    }

    /// Whether no frame of the piece is mapped anywhere: a one-page retype
    /// from the piece (the smallest, a `CSpace` of one page, as
    /// `integration::retype_over_mapped_refused` makes it) is refused with
    /// `OutOfMemory` while any frame is mapped, and succeeds once none is;
    /// the object it makes is deleted, which leaves the piece whole for its
    /// merge.
    ///
    /// # Errors
    /// A fixed message when the retype fails otherwise, or its object cannot
    /// be deleted.
    pub fn all_unmapped(&self) -> Result<bool, &'static str>
    {
        match cap_create_cspace(self.piece, 0, 1)
        {
            Ok(cs) =>
            {
                cap_delete(cs).map_err(|_| "alias_span: deleting the probe object failed")?;
                Ok(true)
            }
            Err(e) if e == SyscallError::OutOfMemory as i64 => Ok(false),
            Err(_) => Err("alias_span: the probe retype failed"),
        }
    }

    /// Whether the register file `regs` (as `SYS_THREAD_READ_REGS` returns
    /// it) of a thread held at a continued `SYS_MEM_UNMAP` (flags 0) of the
    /// whole span, made with the aspace cap `arg0_expected`, is the frame of
    /// a continuation and not of the call's final return: the syscall-number
    /// register still holds `SYS_MEM_UNMAP`, the cap is unchanged, the VA is
    /// advanced to a 2 MiB boundary inside the span, and the page count is
    /// reduced by the pages done.
    ///
    /// The arguments alone do not tell the two apart on x86-64: the final
    /// return of an entry that a continuation began writes its result to
    /// `rax`, the number register, and leaves the argument registers as that
    /// entry found them, and that return is a delivery point
    /// (docs/fault-handling.md § Delivery points) with `rip` past the
    /// `syscall` instruction. On riscv64 the result goes to `a0`, the cap's
    /// register.
    #[must_use]
    pub fn is_continuation(&self, arg0_expected: u64, regs: &[u8]) -> bool
    {
        let (Ok(nr), Ok(arg0), Ok(arg1), Ok(arg2)) = (
            crate::spawn::reg_word(regs, crate::arch::SYSCALL_NR_OFFSET),
            crate::spawn::reg_word(regs, ARG0_OFFSET),
            crate::spawn::reg_word(regs, crate::arch::ARG1_OFFSET),
            crate::spawn::reg_word(regs, ARG2_OFFSET),
        )
        else
        {
            return false;
        };
        let Some(done_bytes) = arg1.checked_sub(SPAN_VA)
        else
        {
            return false;
        };
        let done = done_bytes / PAGE_SIZE;
        let Some(left) = self.span_pages.checked_sub(done)
        else
        {
            return false;
        };
        nr == SYS_MEM_UNMAP
            && arg0 == arg0_expected
            && done > 0
            && done < self.span_pages
            && arg1.is_multiple_of(PIECE_PAGES * PAGE_SIZE)
            && arg2 == left
    }
}

impl Drop for AliasSpan<'_>
{
    fn drop(&mut self)
    {
        // SAFETY: the span is in this fixture's own address space, which no
        // thread runs in; an unmapped span is a no-op.
        if unsafe { mem_unmap_reclaim(self.aspace, SPAN_VA, self.span_pages) }.is_err()
        {
            crate::log("alias_span: unmapping the span failed");
        }
        if cap_delete(self.aspace).is_err()
        {
            crate::log("alias_span: deleting the address space failed");
        }
        if memory_merge(self.ctx.memory_base, self.piece).is_err()
        {
            crate::log("alias_span: a piece did not merge back into memory_base");
        }
    }
}

/// Whether the 4 bytes at the instruction pointer of the register file
/// `regs` are the architecture's syscall instruction (x86-64 `syscall`,
/// bytes `0F 05`; riscv64 `ecall`, the word `0x0000_0073`).
#[must_use]
pub fn ip_at_syscall(regs: &[u8]) -> bool
{
    let Ok(ip) = crate::spawn::reg_word(regs, crate::arch::IP_OFFSET)
    else
    {
        return false;
    };
    if ip == 0
    {
        return false;
    }
    #[cfg(target_arch = "x86_64")]
    {
        // SAFETY: the instruction pointer of a ktest thread lies in ktest's
        // own mapped image, which is readable.
        unsafe { core::ptr::read_unaligned(ip as *const u16) == 0x050F }
    }
    #[cfg(target_arch = "riscv64")]
    {
        // SAFETY: the instruction pointer of a ktest thread lies in ktest's
        // own mapped image, which is readable.
        unsafe { core::ptr::read_unaligned(ip as *const u32) == 0x0000_0073 }
    }
}
