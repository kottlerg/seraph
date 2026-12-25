// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/resource.rs

//! Growable table of the ranges devmgr has not handed out, from which it
//! carves per-device capabilities.
//!
//! devmgr holds its MMIO apertures and its Interrupt range as capabilities over
//! contiguous ranges, and narrows them by deriving a child over part of the
//! range (`SYS_CAP_DERIVE` with a range). The kernel lets two children of one
//! capability overlap, so the account of what is handed out is this table's: a
//! [`SpanTable`] records, as [`Span`]s, the parts of each source capability
//! that are not, and a carve takes its range out of the table as it derives the
//! child, so no page or line is given out twice. A range given back is joined
//! with the spans of the same source beside it. Moving and joining ranges touch
//! no capability. The derivation is passed in by the caller, which keeps this
//! module free of syscalls and host-testable.

extern crate alloc;

use alloc::collections::TryReserveError;
use alloc::vec::Vec;

/// A range `[base, end)` of the capability `source`, which starts at
/// `origin`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span<S>
{
    /// The capability the range is part of.
    pub source: S,
    /// First address (or line) of `source`.
    pub origin: u64,
    /// First address (or line) of the range.
    pub base: u64,
    /// One past the last address (or line) of the range. For a source whose
    /// exact end is unknown it is an upper bound; see
    /// [`DeriveError::OutOfRange`].
    pub end: u64,
}

impl<S> Span<S>
{
    /// Where the range starts in `source`, as `SYS_CAP_DERIVE` counts it.
    #[must_use]
    pub const fn offset(&self) -> u64
    {
        self.base.saturating_sub(self.origin)
    }

    /// Addresses (or lines) in the range.
    #[must_use]
    pub const fn size(&self) -> u64
    {
        self.end.saturating_sub(self.base)
    }
}

/// A capability a carve derived, and the range it covers, under which the range
/// is given back ([`SpanTable::give_back`]) once the capability is gone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Carved<S>
{
    /// The derived capability.
    pub cap: S,
    /// The range it covers.
    pub span: Span<S>,
}

/// Why the caller's derivation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeriveError
{
    /// The range does not lie in the source, whose recorded end was only an
    /// upper bound.
    OutOfRange,
    /// Any other failure.
    Failed,
}

/// Why [`SpanTable::carve`] carved nothing. The table is unchanged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CarveError
{
    /// The range is empty, overflows, or no single span covers it.
    NotCovered,
    /// The table could not grow to hold a remainder.
    NoMemory,
    /// The derivation failed.
    Derive,
}

/// Growable table of ranges not handed out, sorted by `base`, non-overlapping.
pub struct SpanTable<S>
{
    spans: Vec<Span<S>>,
}

impl<S: Copy + PartialEq> Default for SpanTable<S>
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl<S: Copy + PartialEq> SpanTable<S>
{
    /// An empty table.
    #[must_use]
    pub const fn new() -> Self
    {
        Self { spans: Vec::new() }
    }

    /// The spans the table holds, sorted by `base`.
    #[must_use]
    pub fn spans(&self) -> &[Span<S>]
    {
        &self.spans
    }

    /// Record the whole range `[base, base + size)` of the capability `source`.
    /// An empty or overflowing range is not recorded and returns `Ok(false)`;
    /// the caller keeps the cap.
    ///
    /// # Errors
    /// Returns the allocation error when the table cannot grow.
    pub fn insert(&mut self, source: S, base: u64, size: u64) -> Result<bool, TryReserveError>
    {
        let Some(end) = base.checked_add(size)
        else
        {
            return Ok(false);
        };
        if size == 0
        {
            return Ok(false);
        }
        self.spans.try_reserve(1)?;
        self.place(Span {
            source,
            origin: base,
            base,
            end,
        });
        Ok(true)
    }

    /// Carve `[base, base + size)`, with its end rounded up to a multiple of
    /// `granule` (clamped to the covering span's end), out of the span that
    /// covers it: `derive` returns the capability over the range it is given,
    /// and the range leaves the table. What the span held below and above it
    /// stays.
    ///
    /// # Errors
    /// [`CarveError::NotCovered`] when the range is empty, overflows, no span
    /// covers it, or `derive` finds it outside the source;
    /// [`CarveError::NoMemory`] when the table cannot grow (nothing was
    /// derived); [`CarveError::Derive`] when the derivation fails.
    pub fn carve(
        &mut self,
        base: u64,
        size: u64,
        granule: u64,
        derive: impl FnOnce(&Span<S>) -> Result<S, DeriveError>,
    ) -> Result<Carved<S>, CarveError>
    {
        let (at, span) = self.locate(base, size, granule)?;
        // Reserved before the derivation, so the cut after it cannot fail.
        self.spans
            .try_reserve(1)
            .map_err(|_| CarveError::NoMemory)?;
        let cap = derive(&span).map_err(|e| match e
        {
            DeriveError::OutOfRange => CarveError::NotCovered,
            DeriveError::Failed => CarveError::Derive,
        })?;
        self.cut(at, &span);
        Ok(Carved { cap, span })
    }

    /// Move `[base, base + size)`, its end rounded up to `granule` as
    /// [`Self::carve`] rounds it, out of this table into `to`, as a span of its
    /// own there. Returns that range, `(base, end)`.
    ///
    /// # Errors
    /// [`CarveError::NotCovered`] as [`Self::carve`], and
    /// [`CarveError::NoMemory`] when either table cannot grow; nothing is moved
    /// then.
    pub fn move_to(
        &mut self,
        to: &mut Self,
        base: u64,
        size: u64,
        granule: u64,
    ) -> Result<(u64, u64), CarveError>
    {
        let (at, span) = self.locate(base, size, granule)?;
        self.spans
            .try_reserve(1)
            .map_err(|_| CarveError::NoMemory)?;
        to.spans.try_reserve(1).map_err(|_| CarveError::NoMemory)?;
        self.cut(at, &span);
        to.place(span);
        Ok((span.base, span.end))
    }

    /// [`Self::move_to`], the moved span then joined in `to` with the spans of
    /// the same source it touches there: how a range goes back to a table of
    /// free ranges. Returns the moved range, `(base, end)`, which the span that
    /// covers it in `to` may reach past.
    ///
    /// # Errors
    /// [`Self::move_to`]'s; nothing is moved or joined then.
    pub fn move_back(
        &mut self,
        to: &mut Self,
        base: u64,
        size: u64,
        granule: u64,
    ) -> Result<(u64, u64), CarveError>
    {
        let (moved, end) = self.move_to(to, base, size, granule)?;
        to.join_around(moved, (0, u64::MAX));
        Ok((moved, end))
    }

    /// Move each range `(base, size)` of `ranges` out of this table into
    /// `to`, as [`Self::move_to`] moves one.
    ///
    /// # Errors
    /// The first failed range's [`CarveError`] ([`CarveError::NoMemory`] when
    /// the tables cannot grow by what the moves need, none made). Each range
    /// moved before it is moved back first ([`Self::move_back`]), so both
    /// tables cover what they covered before.
    pub fn move_all(
        &mut self,
        to: &mut Self,
        ranges: &[(u64, u64)],
        granule: u64,
    ) -> Result<(), CarveError>
    {
        // Each move adds at most one span here (a lower remainder) and one to
        // `to`, and each move back one more here; reserved first, so neither a
        // move nor a move back allocates.
        let moves = ranges.len();
        self.spans
            .try_reserve(moves.saturating_mul(2))
            .map_err(|_| CarveError::NoMemory)?;
        to.spans
            .try_reserve(moves.saturating_add(1))
            .map_err(|_| CarveError::NoMemory)?;
        for (done, &(base, size)) in ranges.iter().enumerate()
        {
            if let Err(e) = self.move_to(to, base, size, granule)
            {
                for &(base, _) in ranges.get(..done).unwrap_or(&[])
                {
                    // A move records its range in `to` as one span from
                    // `base`; moved back whole, with the room reserved above,
                    // it cannot fail.
                    let Some(size) = to.spans.iter().find(|s| s.base == base).map(Span::size)
                    else
                    {
                        continue;
                    };
                    let _ = to.move_back(self, base, size, 1);
                }
                return Err(e);
            }
        }
        Ok(())
    }

    /// Record `span`, a range [`Self::carve`] took whose capability is gone,
    /// and join it with the spans of the same source it touches, as far as the
    /// joined range lies inside `within` (`(base, end)`).
    ///
    /// # Errors
    /// Returns the allocation error when the table cannot grow; nothing is
    /// recorded then.
    pub fn give_back(&mut self, span: Span<S>, within: (u64, u64)) -> Result<(), TryReserveError>
    {
        self.spans.try_reserve(1)?;
        self.place(span);
        self.join_around(span.base, within);
        Ok(())
    }

    /// The span that covers `[base, base + size)`, by its index, and the part of
    /// it a carve of that range takes.
    fn locate(&self, base: u64, size: u64, granule: u64) -> Result<(usize, Span<S>), CarveError>
    {
        let end = base.checked_add(size).ok_or(CarveError::NotCovered)?;
        if size == 0
        {
            return Err(CarveError::NotCovered);
        }
        let (at, whole) = self
            .spans
            .iter()
            .enumerate()
            .find(|(_, s)| s.base <= base && end <= s.end)
            .ok_or(CarveError::NotCovered)?;
        let end = round_up(end, granule).map_or(whole.end, |cut| cut.min(whole.end));
        Ok((
            at,
            Span {
                base,
                end,
                ..*whole
            },
        ))
    }

    /// Take `part`, which [`Self::locate`] returned with `at`, out of the span
    /// at `at`. The caller has reserved room for one more span.
    fn cut(&mut self, at: usize, part: &Span<S>)
    {
        let Some(whole) = self.spans.get_mut(at)
        else
        {
            return;
        };
        let upper = Span {
            base: part.end,
            ..*whole
        };
        whole.end = part.base;
        let (below, above) = (whole.size() > 0, upper.size() > 0);
        match (below, above)
        {
            // `at` indexes a span, so `at + 1` is at most the length.
            (true, true) => self.spans.insert(at.saturating_add(1), upper),
            (true, false) =>
            {}
            (false, true) => *whole = upper,
            (false, false) =>
            {
                self.spans.remove(at);
            }
        }
    }

    /// Insert `span` in order. The caller has reserved its room.
    fn place(&mut self, span: Span<S>)
    {
        let at = self.spans.partition_point(|s| s.base < span.base);
        self.spans.insert(at, span);
    }

    /// Join the span that starts at `base` with the span above it, then with the
    /// span below it, each when both are of one source, they touch, and the
    /// joined range lies inside `within`.
    fn join_around(&mut self, base: u64, within: (u64, u64))
    {
        let at = self.spans.partition_point(|s| s.base < base);
        self.join_pair(at, within);
        if let Some(below) = at.checked_sub(1)
        {
            self.join_pair(below, within);
        }
    }

    /// Join the spans at `lower` and `lower + 1`, as [`Self::join_around`]
    /// says.
    fn join_pair(&mut self, lower: usize, within: (u64, u64))
    {
        let upper = lower.saturating_add(1);
        let Some(&high) = self.spans.get(upper)
        else
        {
            return;
        };
        let Some(low) = self.spans.get_mut(lower)
        else
        {
            return;
        };
        if low.source != high.source
            || low.origin != high.origin
            || low.end != high.base
            || low.base < within.0
            || high.end > within.1
        {
            return;
        }
        low.end = high.end;
        self.spans.remove(upper);
    }
}

/// `value` rounded up to a multiple of `granule` (a `granule` of 0 or 1
/// leaves it unchanged); `None` on overflow.
fn round_up(value: u64, granule: u64) -> Option<u64>
{
    if granule <= 1
    {
        return Some(value);
    }
    value.div_ceil(granule).checked_mul(granule)
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// A capability of the model: its range `(base, end)`.
    type Cap = (u64, u64);

    /// A model of the kernel's ranged derivation: a child over `span.size()`
    /// units from `span.offset()` of the source, refused past its end.
    fn derive_model(span: &Span<Cap>) -> Result<Cap, DeriveError>
    {
        let (base, end) = span.source;
        let from = base + span.offset();
        let to = from + span.size();
        if to > end
        {
            return Err(DeriveError::OutOfRange);
        }
        Ok((from, to))
    }

    fn unasked(_: &Span<Cap>) -> Result<Cap, DeriveError>
    {
        panic!("nothing is derived when the table refuses the carve")
    }

    /// A table of whole sources.
    fn table(sources: &[Cap]) -> SpanTable<Cap>
    {
        let mut t = SpanTable::new();
        for &(b, e) in sources
        {
            assert!(t.insert((b, e), b, e - b).unwrap());
        }
        t
    }

    /// The ranges of the spans, each checked to lie in its source.
    fn ranges(t: &SpanTable<Cap>) -> Vec<(u64, u64)>
    {
        t.spans()
            .iter()
            .map(|s| {
                assert_eq!(s.origin, s.source.0);
                assert!(s.origin <= s.base && s.base < s.end);
                (s.base, s.end)
            })
            .collect()
    }

    #[test]
    fn carve_keeps_both_remainders_past_any_fixed_table_size()
    {
        let mut t = table(&[(0x1_0000, 0x101_0000)]);
        for k in 0..40u64
        {
            let base = 0x1_2000 + k * 0x4000;
            let carved = t.carve(base, 0x1000, 0x1000, derive_model).unwrap();
            assert_eq!(carved.cap, (base, base + 0x1000));
            assert_eq!((carved.span.base, carved.span.end), carved.cap);
        }
        // 40 carves from one aperture leave 41 remainders, every one held.
        let left = ranges(&t);
        assert_eq!(left.len(), 41);
        assert_eq!(left[0], (0x1_0000, 0x1_2000));
    }

    #[test]
    fn a_range_carved_once_is_not_carved_again()
    {
        // The kernel derives a second child over the same range, so the table
        // alone keeps a page from being given out twice.
        let mut t = table(&[(0, 0x4000)]);
        t.carve(0x1000, 0x1000, 0x1000, derive_model).unwrap();
        for (base, size) in [(0x1000, 0x1000), (0, 0x2000), (0x1800, 0x1000), (0, 0x4000)]
        {
            assert_eq!(
                t.carve(base, size, 0x1000, unasked),
                Err(CarveError::NotCovered)
            );
        }
        assert_eq!(ranges(&t), [(0, 0x1000), (0x2000, 0x4000)]);
    }

    #[test]
    fn carve_rounds_the_end_up_to_the_granule_and_clamps_to_the_span()
    {
        let mut t = table(&[(0x1000, 0x5000)]);
        assert_eq!(
            t.carve(0x1000, 0x10, 0x1000, derive_model).unwrap().cap,
            (0x1000, 0x2000)
        );
        assert_eq!(ranges(&t), [(0x2000, 0x5000)]);
        // The rounded end would pass the span: the carve takes the rest.
        let mut t = table(&[(0x1000, 0x1800)]);
        assert_eq!(
            t.carve(0x1000, 0x10, 0x1000, derive_model).unwrap().cap,
            (0x1000, 0x1800)
        );
        assert_eq!(ranges(&t), []);
    }

    #[test]
    fn carve_not_covered_by_one_span_is_refused()
    {
        let mut t = table(&[(0, 0x1000), (0x1000, 0x2000)]);
        // Straddles two spans, lies past every span, is empty, overflows.
        for (base, size) in [(0x800, 0x1000), (0x3000, 1), (0x10, 0), (u64::MAX, 2)]
        {
            assert_eq!(t.carve(base, size, 1, unasked), Err(CarveError::NotCovered));
        }
        assert_eq!(t.spans().len(), 2);
    }

    #[test]
    fn a_failed_derivation_leaves_the_table_unchanged()
    {
        let mut t = table(&[(0, 0x4000)]);
        assert_eq!(
            t.carve(0x1000, 0x1000, 1, |_| Err(DeriveError::Failed)),
            Err(CarveError::Derive)
        );
        assert_eq!(ranges(&t), [(0, 0x4000)]);
    }

    #[test]
    fn lines_are_carved_in_any_order_from_a_range_of_unknown_end()
    {
        // An interrupt range whose end is unknown is recorded with an upper
        // bound; it really ends at line 64.
        let mut t = SpanTable::new();
        assert!(t.insert((0, 64), 0, 1 << 32).unwrap());
        for line in [40, 33, 39, 0]
        {
            assert_eq!(
                t.carve(line, 1, 1, derive_model).unwrap().cap,
                (line, line + 1)
            );
        }
        // A line past the real end is as one the table does not cover, and
        // costs the range nothing.
        let before = ranges(&t);
        assert_eq!(t.carve(64, 1, 1, derive_model), Err(CarveError::NotCovered));
        assert_eq!(ranges(&t), before);
        assert_eq!(before, [(1, 33), (34, 39), (41, 1 << 32)]);
        assert_eq!(t.carve(63, 1, 1, derive_model).unwrap().cap, (63, 64));
    }

    #[test]
    fn insert_keeps_spans_sorted_and_skips_empty_ranges()
    {
        let mut t = SpanTable::new();
        assert!(t.insert((0x5000, 0x6000), 0x5000, 0x1000).unwrap());
        assert!(t.insert((0x1000, 0x2000), 0x1000, 0x1000).unwrap());
        assert!(!t.insert((0x9000, 0x9000), 0x9000, 0).unwrap());
        assert!(!t.insert((0, 0), u64::MAX, 2).unwrap());
        assert_eq!(ranges(&t), [(0x1000, 0x2000), (0x5000, 0x6000)]);
    }

    #[test]
    fn move_to_records_the_range_in_the_other_table()
    {
        let source = (0x8000_0000, 0x8020_0000);
        let mut apertures = table(&[source]);
        let mut held = SpanTable::new();
        // A sub-page range takes its whole page, as a carve rounds it.
        assert_eq!(
            apertures.move_to(&mut held, 0x8000_1000, 0x100, 0x1000),
            Ok((0x8000_1000, 0x8000_2000))
        );
        assert_eq!(ranges(&held), [(0x8000_1000, 0x8000_2000)]);
        // The moved page is no longer the apertures' to carve; a carve from the
        // other table derives it from the aperture.
        assert_eq!(
            apertures.carve(0x8000_1000, 0x1000, 0x1000, unasked),
            Err(CarveError::NotCovered)
        );
        let carved = held
            .carve(0x8000_1000, 0x1000, 0x1000, derive_model)
            .unwrap();
        assert_eq!(carved.cap, (0x8000_1000, 0x8000_2000));
        assert_eq!(carved.span.source, source);
        held.give_back(carved.span, (0, u64::MAX)).unwrap();
        // Moved back, the table covers what it covered before.
        assert_eq!(
            held.move_back(&mut apertures, 0x8000_1000, 0x1000, 0x1000),
            Ok((0x8000_1000, 0x8000_2000))
        );
        assert_eq!(ranges(&held), []);
        assert_eq!(ranges(&apertures), [source]);
        // A range no span covers moves nothing.
        assert_eq!(
            apertures.move_to(&mut held, 0x9000_0000, 0x1000, 0x1000),
            Err(CarveError::NotCovered)
        );
        assert_eq!(ranges(&held), []);
    }

    #[test]
    fn move_all_moves_every_range_or_none()
    {
        let mut apertures = table(&[(0x8000_0000, 0x8020_0000)]);
        let mut held = SpanTable::new();
        assert_eq!(
            apertures.move_all(
                &mut held,
                &[(0x8010_0000, 0x10_0000), (0x8000_0000, 0x100)],
                0x1000,
            ),
            Ok(())
        );
        let moved = [(0x8000_0000, 0x8000_1000), (0x8010_0000, 0x8020_0000)];
        assert_eq!(ranges(&held), moved);
        assert_eq!(ranges(&apertures), [(0x8000_1000, 0x8010_0000)]);

        // A range no span covers fails the whole move: the ranges moved before
        // it are moved back, so both tables hold what they held.
        assert_eq!(
            apertures.move_all(
                &mut held,
                &[
                    (0x8000_4000, 0x1000),
                    (0x8000_2000, 0x1000),
                    (0x9000_0000, 0x1000)
                ],
                0x1000,
            ),
            Err(CarveError::NotCovered)
        );
        assert_eq!(ranges(&held), moved);
        assert_eq!(ranges(&apertures), [(0x8000_1000, 0x8010_0000)]);
    }

    #[test]
    fn a_range_given_back_joins_both_neighbours()
    {
        let mut t = table(&[(0, 0x1_0000)]);
        let carved = t.carve(0x4000, 0x4000, 0x1000, derive_model).unwrap();
        assert_eq!(ranges(&t), [(0, 0x4000), (0x8000, 0x1_0000)]);
        t.give_back(carved.span, (0, u64::MAX)).unwrap();
        assert_eq!(ranges(&t), [(0, 0x1_0000)]);
    }

    #[test]
    fn a_range_given_back_joins_inside_its_bound()
    {
        // A BAR's page span [0x4000, 0x1_0000), its MSI-X table's page carved
        // apart from the rest; the page below the BAR is another function's.
        let mut t = table(&[(0, 0x1_0000)]);
        let msix = t.carve(0x8000, 0x1000, 0x1000, derive_model).unwrap();
        let bar = t.carve(0x4000, 0x4000, 0x1000, derive_model).unwrap();
        let bound = (0x4000, 0x1_0000);
        t.give_back(msix.span, bound).unwrap();
        t.give_back(bar.span, bound).unwrap();
        assert_eq!(ranges(&t), [(0, 0x4000), (0x4000, 0x1_0000)]);
    }

    #[test]
    fn ranges_of_two_sources_stay_apart()
    {
        // Two apertures meet at 0x4000: one derivation cannot cover both.
        let sources = [(0, 0x4000), (0x4000, 0x8000)];
        let mut t = table(&sources);
        let carved = t.carve(0x2000, 0x2000, 0x1000, derive_model).unwrap();
        t.give_back(carved.span, (0, u64::MAX)).unwrap();
        assert_eq!(ranges(&t), sources);
    }
}
