// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/mm/user_span.rs

//! Checked spans of user memory.
//!
//! [`UserSpan`] is a byte range that lies in the user range
//! `[USER_VA_FLOOR, user_va_top())`. [`UserSpan::new`] is the only way to make
//! one from an address, and every copy of user memory takes one
//! (`crate::uaccess`, `AddressSpace::copy_caller_memory`,
//! `AddressSpace::copy_user_bytes`, `AddressSpace::pin_source_frames`), so no
//! copy runs on an address nothing checked: SMAP and `sstatus.SUM` gate only
//! user pages, and would let a copy at a kernel-half address through.
//!
//! The type's parameter names the address space the range lies in, [`Caller`]
//! or [`Target`], so a range of one is never copied through the other's tables.
//!
//! The span is checked, not mapped: a copy still finds a page of it unmapped or
//! read-only, and recovers.

use core::marker::PhantomData;
use core::num::NonZeroU64;

use syscall::{SyscallError, USER_VA_FLOOR};

use super::PAGE_SIZE;
use crate::arch::nospec;

/// The calling thread's own address space.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Caller {}

/// The address space a capability argument names, which can be the caller's
/// own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {}

/// A byte range of the user range of the address space `S` names: it starts at
/// or above `USER_VA_FLOOR`, does not wrap, and ends at or below
/// `user_va_top()`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserSpan<S>
{
    base: u64,
    size: usize,
    space: PhantomData<S>,
}

impl<S> UserSpan<S>
{
    /// The span of `size` bytes from `base`, once checked.
    ///
    /// The span returned is also clamped as data
    /// (`nospec::mask_span_u64` against `user_va_top()`): architecturally it is
    /// the one checked, and on a path past a mispredicted check it is empty, at
    /// address 0, so neither a copy nor a walk of page tables reaches the
    /// kernel half (core/kernel/docs/capability-internals.md
    /// § Speculative-Execution Hardening).
    ///
    /// # Errors
    /// `InvalidAddress`: the span starts below `USER_VA_FLOOR`, which a null
    /// pointer does, wraps, or ends above `user_va_top()`.
    pub fn new(base: u64, size: usize) -> Result<Self, SyscallError>
    {
        Self::admit(base, size, super::user_va_top(), nospec::index_mask)
            .ok_or(SyscallError::InvalidAddress)
    }

    /// [`new`](Self::new)'s check and clamp, for a user half that ends at
    /// `top`, with `nospec::index_mask`'s contract given by `index_mask`. Both
    /// are parameters so that the proofs cover every paging mode's top, and
    /// reach no inline assembly, which their checker cannot model.
    fn admit(
        base: u64,
        size: usize,
        top: u64,
        index_mask: impl FnOnce(usize, usize) -> usize,
    ) -> Option<Self>
    {
        let end = base.checked_add(size as u64)?;
        if base < USER_VA_FLOOR || end > top
        {
            return None;
        }
        let (base, size) = nospec::mask_span_with(base, size as u64, top, index_mask);
        Some(Self {
            base,
            // Exact: at most the `usize` it came from.
            size: usize::try_from(size).unwrap_or(0),
            space: PhantomData,
        })
    }

    /// The span's first address.
    pub fn base(self) -> u64
    {
        self.base
    }

    /// The span's length in bytes.
    pub fn size(self) -> usize
    {
        self.size
    }

    /// The span's first address and the first address above it.
    pub fn bounds(self) -> (u64, u64)
    {
        // The span does not wrap.
        (self.base, self.base.wrapping_add(self.size as u64))
    }

    /// The `size` bytes of the span from byte `offset`; `None` when they do
    /// not all lie in it.
    ///
    /// The part is clamped to the span as data, as [`new`](Self::new) clamps
    /// the span to the user half: on a path past a mispredicted check it is
    /// empty, at the span's first address.
    pub fn part(self, offset: usize, size: usize) -> Option<Self>
    {
        self.cut(offset, size, nospec::index_mask)
    }

    /// [`part`](Self::part)'s check and clamp, with `nospec::index_mask`'s
    /// contract given by `index_mask`, as for [`admit`](Self::admit).
    fn cut(
        self,
        offset: usize,
        size: usize,
        index_mask: impl FnOnce(usize, usize) -> usize,
    ) -> Option<Self>
    {
        if offset.checked_add(size)? > self.size
        {
            return None;
        }
        // A span ends in the user half, so its size is below `u64::MAX`, as the
        // clamp asks.
        let (offset, size) =
            nospec::mask_span_with(offset as u64, size as u64, self.size as u64, index_mask);
        Some(Self {
            // Inside the span, which does not wrap.
            base: self.base.wrapping_add(offset),
            // Exact: at most the `usize` it came from.
            size: usize::try_from(size).unwrap_or(0),
            space: PhantomData,
        })
    }

    /// The bytes a copy between the span and a kernel buffer of `buffer` bytes
    /// moves: the shorter of the two, so that it leaves neither. The caller
    /// makes them equal; the span is the shorter only on a path past a
    /// mispredicted check ([`new`](Self::new)).
    pub fn copy_size(self, buffer: usize) -> usize
    {
        debug_assert_eq!(self.size, buffer, "a user copy's span and buffer differ");
        self.size.min(buffer)
    }
}

/// A page of the calling thread's user range, checked when the thread
/// registers it: its IPC buffer, which every later message copies parts of with
/// no further check. One non-zero word, so an `Option` of it is one word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserPage(NonZeroU64);

impl UserPage
{
    /// The page at `base`, once checked.
    ///
    /// # Errors
    /// `InvalidAddress`: `base` is not page-aligned, or the page does not lie
    /// in the user range.
    pub fn new(base: u64) -> Result<Self, SyscallError>
    {
        let page: UserSpan<Caller> = super::user_page_range(base, 1)?;
        NonZeroU64::new(page.base)
            .map(Self)
            .ok_or(SyscallError::InvalidAddress)
    }

    /// The `size` bytes of the page from byte `offset`, cut at the page's end.
    pub fn part(self, offset: usize, size: usize) -> UserSpan<Caller>
    {
        let offset = offset.min(PAGE_SIZE);
        UserSpan {
            // Inside the page, which does not wrap.
            base: self.0.get().wrapping_add(offset as u64),
            size: size.min(PAGE_SIZE.wrapping_sub(offset)),
            space: PhantomData,
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::super::user_va_top;
    use super::*;

    const PAGE: u64 = PAGE_SIZE as u64;

    /// The `(base, size)` of what the constructor makes of `size` bytes from
    /// `base`.
    fn made(base: u64, size: usize) -> Result<(u64, usize), SyscallError>
    {
        UserSpan::<Caller>::new(base, size).map(|span| (span.base(), span.size()))
    }

    // Defect guarded: a span that reaches the kernel half, wraps, or starts at
    // a null or other never-mapped address, given to a copy.
    #[test]
    fn a_span_outside_the_user_range_is_an_invalid_address()
    {
        let top = user_va_top();
        for (base, size) in [
            (0, 1),
            (0, 0),
            (USER_VA_FLOOR - 1, 1),
            (USER_VA_FLOOR - 1, 2),
            (top, 1),
            (top - 1, 2),
            (top + 1, 0),
            (0xFFFF_8000_0000_0000, 16),
            (u64::MAX, 1),
            (u64::MAX - 7, 16),
            (USER_VA_FLOOR, usize::MAX),
        ]
        {
            assert_eq!(
                made(base, size),
                Err(SyscallError::InvalidAddress),
                "{base:#x} {size:#x}"
            );
        }
    }

    // Defect guarded: a bound off by one that refuses the first or the last
    // byte of the user range.
    #[test]
    fn a_span_up_to_either_bound_is_taken_unchanged()
    {
        let top = user_va_top();
        for (base, size) in [
            (USER_VA_FLOOR, 1),
            (top - 1, 1),
            (top - PAGE, PAGE_SIZE),
            (top, 0),
        ]
        {
            assert_eq!(made(base, size), Ok((base, size)), "{base:#x} {size:#x}");
        }
        let whole = usize::try_from(top - USER_VA_FLOOR).unwrap();
        assert_eq!(made(USER_VA_FLOOR, whole), Ok((USER_VA_FLOOR, whole)));
    }

    // Defect guarded: a mispredicted check whose copy still runs on the
    // refused address, which the clamp behind the branch must empty.
    #[test]
    fn the_clamp_empties_a_span_the_check_refuses()
    {
        let top = user_va_top();
        for (base, size) in [(top, 1), (top - 1, 2), (u64::MAX - 7, 16)]
        {
            assert_eq!(nospec::mask_span_u64(base, size, top), (0, 0), "{base:#x}");
        }
    }

    // Defect guarded: a chunk of a span, or the bytes a call wrote of its
    // buffer, that reaches past the span's end.
    #[test]
    fn a_part_lies_in_its_span()
    {
        let span = UserSpan::<Target>::new(0x10_0000, 0x100).unwrap();
        let part = |offset, size| span.part(offset, size).map(|p| (p.base(), p.size()));
        assert_eq!(part(0, 0x100), Some((0x10_0000, 0x100)));
        assert_eq!(part(0xF0, 0x10), Some((0x10_00F0, 0x10)));
        assert_eq!(part(0x100, 0), Some((0x10_0100, 0)));
        assert_eq!(part(0xF0, 0x11), None);
        assert_eq!(part(0x101, 0), None);
        assert_eq!(part(1, usize::MAX), None);
        assert_eq!(span.bounds(), (0x10_0000, 0x10_0100));
    }

    // Defect guarded: a page registered as an IPC buffer that is unaligned, or
    // outside the user range, which no later message checks again; and a
    // registration that costs the thread control block more than one word.
    #[test]
    fn a_registered_page_is_aligned_and_in_the_user_range()
    {
        let top = user_va_top();
        for base in [0, PAGE, USER_VA_FLOOR - PAGE, USER_VA_FLOOR + 8, top]
        {
            assert_eq!(
                UserPage::new(base),
                Err(SyscallError::InvalidAddress),
                "{base:#x}"
            );
        }
        for base in [USER_VA_FLOOR, top - PAGE]
        {
            let page = UserPage::new(base).unwrap();
            assert_eq!(page.part(0, PAGE_SIZE).bounds(), (base, base + PAGE));
        }
        assert_eq!(size_of::<Option<UserPage>>(), size_of::<u64>());
    }

    // Defect guarded: a message part that runs past the registered page.
    #[test]
    fn a_page_part_is_cut_at_the_page_end()
    {
        let page = UserPage::new(0x10_0000).unwrap();
        let part = |offset, size| page.part(offset, size).bounds();
        assert_eq!(part(0x200, 0x40), (0x10_0200, 0x10_0240));
        assert_eq!(part(0xFF8, 0x40), (0x10_0FF8, 0x10_1000));
        assert_eq!(part(usize::MAX, usize::MAX), (0x10_1000, 0x10_1000));
    }
}

/// Bounded proofs of the span types (docs/testing.md § Bounded verification).
/// No harness reaches a loop. Each address, length and user-half top is any
/// value of its type, less the top `u64::MAX` where the clamp is proved, which
/// `nospec::mask_span_u64` excludes, so the proofs hold for every paging mode's
/// top.
#[cfg(kani)]
mod proofs
{
    use super::*;

    /// `nospec::index_mask`'s contract, which its host test checks the inline
    /// assembly against.
    fn index_mask(index: usize, bound: usize) -> usize
    {
        if index < bound { usize::MAX } else { 0 }
    }

    /// Any span the constructor admits, with the top it was checked against.
    fn any_span() -> (UserSpan<Caller>, u64)
    {
        let top = kani::any();
        let span = UserSpan::admit(kani::any(), kani::any(), top, index_mask);
        kani::assume(span.is_some());
        (span.unwrap(), top)
    }

    /// The constructor admits a span exactly when it starts at or above the
    /// floor and ends, without wrapping, at or below the top, and returns it
    /// unchanged. The specification is stated in 128 bits, which no sum of two
    /// 64-bit values wraps.
    #[kani::proof]
    fn a_span_is_admitted_exactly_in_the_user_range()
    {
        let (base, size, top): (u64, usize, u64) = (kani::any(), kani::any(), kani::any());
        let inside = base >= USER_VA_FLOOR && u128::from(base) + size as u128 <= u128::from(top);
        match UserSpan::<Caller>::admit(base, size, top, index_mask)
        {
            Some(span) => assert!(inside && span.base() == base && span.size() == size),
            None => assert!(!inside),
        }
    }

    /// The clamp, taken alone as a mispredicted check leaves it, keeps a span
    /// that ends at or below the top and empties every other to address 0, so
    /// what a transient copy is given never reaches past the top.
    #[kani::proof]
    fn the_clamp_never_passes_the_top()
    {
        let (base, size, top): (u64, u64, u64) = (kani::any(), kani::any(), kani::any());
        // The precondition of `nospec::mask_span_u64`.
        kani::assume(top < u64::MAX);
        let inside = u128::from(base) + u128::from(size) <= u128::from(top);
        let clamped = nospec::mask_span_with(base, size, top, index_mask);
        assert!(clamped == if inside { (base, size) } else { (0, 0) });
        assert!(u128::from(clamped.0) + u128::from(clamped.1) <= u128::from(top));
    }

    /// Any part of any admitted span lies in the span, so in the user range,
    /// and is refused exactly when it would not.
    #[kani::proof]
    fn a_part_of_a_span_stays_in_it()
    {
        let (span, top) = any_span();
        let (offset, size): (usize, usize) = (kani::any(), kani::any());
        let inside = offset as u128 + size as u128 <= span.size() as u128;
        match span.cut(offset, size, index_mask)
        {
            Some(part) =>
            {
                assert!(inside && part.size() == size);
                assert!(part.base() == span.base() + offset as u64);
                assert!(part.base() >= USER_VA_FLOOR && part.bounds().1 <= top);
            }
            None => assert!(!inside),
        }
    }

    /// Any part of a page of the user range lies in that page.
    #[kani::proof]
    fn a_part_of_a_page_stays_in_it()
    {
        let (span, _) = any_span();
        kani::assume(span.size() == PAGE_SIZE);
        let page = UserPage(NonZeroU64::new(span.base()).unwrap());
        let (start, end) = page.part(kani::any(), kani::any()).bounds();
        assert!(span.base() <= start && start <= end && end <= span.bounds().1);
    }
}
