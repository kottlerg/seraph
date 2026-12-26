// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/cap/sub_range.rs

//! The part of a range capability that `SYS_CAP_DERIVE` gives the child.

use syscall::SyscallError;

/// The `offset` and `length` arguments of a derive: a part of the source's
/// range in the unit of its type, relative to the source's start, or the
/// whole of it (core/kernel/docs/syscalls.md § `SYS_CAP_DERIVE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SubRange
{
    offset: u64,
    /// 0 for the whole range.
    length: u64,
}

impl SubRange
{
    /// Decode the two arguments.
    ///
    /// # Errors
    /// `InvalidArgument` for an offset with no length.
    pub const fn from_args(offset: u64, length: u64) -> Result<Self, SyscallError>
    {
        if length == 0 && offset != 0
        {
            return Err(SyscallError::InvalidArgument);
        }
        Ok(Self { offset, length })
    }

    /// Whether the arguments name no part: the only form a source without a
    /// range takes.
    pub const fn is_whole(self) -> bool
    {
        self.length == 0
    }

    /// The child's first unit and its number of units, for a source of
    /// `count` units from `start`.
    ///
    /// # Errors
    /// `InvalidArgument` when the part does not lie inside the source.
    pub fn within(self, start: u64, count: u64) -> Result<(u64, u64), SyscallError>
    {
        if self.is_whole()
        {
            return Ok((start, count));
        }
        let end = self.offset.checked_add(self.length);
        if end.is_none_or(|end| end > count)
        {
            return Err(SyscallError::InvalidArgument);
        }
        // Below the source's end, which its own type holds: no overflow.
        Ok((start.wrapping_add(self.offset), self.length))
    }

    /// [`within`](Self::within) for a source whose child starts and ends on
    /// a page.
    ///
    /// # Errors
    /// As for `within`, and `InvalidArgument` for a part that is not
    /// page-aligned.
    pub fn pages_within(self, start: u64, count: u64) -> Result<(u64, u64), SyscallError>
    {
        const PAGE: u64 = crate::mm::PAGE_SIZE as u64;
        if !self.offset.is_multiple_of(PAGE) || !self.length.is_multiple_of(PAGE)
        {
            return Err(SyscallError::InvalidArgument);
        }
        self.within(start, count)
    }
}

#[cfg(test)]
mod tests
{
    use super::SubRange;
    use syscall::SyscallError;

    fn part(offset: u64, length: u64) -> SubRange
    {
        SubRange::from_args(offset, length).expect("a valid pair")
    }

    // Defect guarded: an offset whose length was left out read as the whole
    // range, which would hand the child more than its deriver named.
    #[test]
    fn an_offset_without_a_length_is_refused()
    {
        assert!(part(0, 0).is_whole());
        assert!(!part(0, 1).is_whole());
        assert_eq!(
            SubRange::from_args(4, 0),
            Err(SyscallError::InvalidArgument)
        );
    }

    // Defect guarded: a child whose start is not the source's plus the offset,
    // or whose last unit the bound drops.
    #[test]
    fn a_part_inside_the_source_starts_at_its_offset()
    {
        assert_eq!(part(0, 0).within(32, 16), Ok((32, 16)));
        assert_eq!(part(0, 16).within(32, 16), Ok((32, 16)));
        assert_eq!(part(0, 1).within(32, 16), Ok((32, 1)));
        assert_eq!(part(15, 1).within(32, 16), Ok((47, 1)));
        // The full I/O port space.
        assert_eq!(part(0xFFFF, 1).within(0, 65536), Ok((0xFFFF, 1)));
    }

    // Defect guarded: a part reaching past the source, by a bound off by one
    // or by an end that wraps, which would widen authority.
    #[test]
    fn a_part_reaching_past_the_source_is_refused()
    {
        for (offset, length) in [
            (0, 17),
            (15, 2),
            (16, 1),
            (17, u64::MAX - 16),
            (u64::MAX, 1),
            (1, u64::MAX),
        ]
        {
            assert_eq!(
                part(offset, length).within(32, 16),
                Err(SyscallError::InvalidArgument),
                "offset {offset:#x}, length {length:#x}"
            );
        }
    }

    // Defect guarded: a child that shares a page with a neighbour's range.
    #[test]
    fn a_part_of_pages_is_page_aligned_at_both_ends()
    {
        let base = 0xFEC0_0000;
        assert_eq!(part(0, 0).pages_within(base, 0x4000), Ok((base, 0x4000)));
        assert_eq!(
            part(0x1000, 0x2000).pages_within(base, 0x4000),
            Ok((base + 0x1000, 0x2000))
        );
        for (offset, length) in [(0x800, 0x1000), (0x1000, 0x800), (0x4000, 0x1000)]
        {
            assert_eq!(
                part(offset, length).pages_within(base, 0x4000),
                Err(SyscallError::InvalidArgument),
                "offset {offset:#x}, length {length:#x}"
            );
        }
    }
}
