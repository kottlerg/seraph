// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/memmgr/free-pool/src/window.rs

//! The window of pages a demand fault backs (`services/memmgr/docs/memory-pool.md`
//! § Demand faults), chosen from the backed masks of the region's chunks around
//! the faulting page and the region's isolation score.
//!
//! A fault beside a backed page continues a sequential stream: its window runs
//! away from the backed page for about as many pages as the stream already
//! holds, between one chunk and [`WINDOW_MAX`], and ends on a chunk boundary,
//! so every chunk past the faulting one is backed whole. A fault with no backed
//! neighbour backs the hole of its chunk, as a fixed chunk window does, until
//! [`SPARSE_SCORE`] such faults have come in a row; from then on it backs its
//! page alone, until a fault beside a backed page shows a stream again. The
//! masks show where every stream stands, so no stream is recorded and any
//! number of interleaved streams is recognised.

use crate::arena::FrameDesc;
use crate::{DEMAND_CHUNK_PAGES, SUPERPAGE_PAGES};

/// Pages of one chunk, as a page index.
const CHUNK: u64 = DEMAND_CHUNK_PAGES as u64;

/// The most pages one demand fault backs: a multiple of [`DEMAND_CHUNK_PAGES`]
/// and at most the pages one `FILL_REGION` backs under the ledger lock
/// (`FILL_CHUNKS` chunks), so a window's bookkeeping stays one bounded stretch
/// of that lock. A tuning value that bounds no capacity: the smallest window
/// whose cycles per page are within a tenth of the per-page slope of a
/// fault's cycles against its pages, measured with ubench's
/// `fault_fill path=fault` rows of windows of 16, 32, 48 and 64 pages on
/// x86_64 under KVM (docs/limits.md § memmgr).
pub const WINDOW_MAX: u32 = 32;

/// The isolation score at which a region is sparse: after this many faults in
/// a row with no backed neighbour, a fault with no backed neighbour backs its
/// page alone. A tuning value that bounds no capacity: it bounds the pages
/// scattered touches back beyond their own at `SPARSE_SCORE` chunks.
pub const SPARSE_SCORE: u8 = 8;

const _: () =
    assert!(WINDOW_MAX.is_multiple_of(DEMAND_CHUNK_PAGES) && WINDOW_MAX >= DEMAND_CHUNK_PAGES);

/// The most chunk masks one [`fault_span`] reads: the faulting chunk and its
/// two neighbours, the chunks a run of [`WINDOW_MAX`] pages spans, and the
/// chunks a window extends over.
pub const SPAN_READS: u64 = 3 + 2 * (WINDOW_MAX / DEMAND_CHUNK_PAGES) as u64;

/// The most chunks a window spans: [`WINDOW_MAX`] / [`DEMAND_CHUNK_PAGES`].
pub const WINDOW_CHUNKS: usize = (WINDOW_MAX / DEMAND_CHUNK_PAGES) as usize;

// A window's chunks are recorded in one section of G, bounded as one
// `FILL_REGION`'s are.
const _: () = assert!(WINDOW_CHUNKS <= crate::fill::FILL_CHUNKS);

/// The window a demand fault backs, in pages of its region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FaultSpan
{
    /// The window's first page.
    pub first: u64,
    /// The window's page count: at least 1, at most [`WINDOW_MAX`].
    pub pages: u32,
    /// The region's isolation score once the fault is backed.
    pub score: u8,
}

impl FaultSpan
{
    /// The window's pages in the chunk of the faulting page `page`,
    /// `(first, end)`: the part a fault backs first, as a fixed chunk window
    /// backs the chunk's hole.
    #[must_use]
    pub fn in_chunk(&self, page: u64) -> (u64, u64)
    {
        let start = (page / CHUNK).saturating_mul(CHUNK);
        let end = self.first.saturating_add(u64::from(self.pages));
        (self.first.max(start), end.min(start.saturating_add(CHUNK)))
    }

    /// The indexes in the region of the window's chunks past the chunk of the
    /// faulting page `page`, nearest first: the chunks above it for a window
    /// that ascends, below it for one that descends. Each is whole but the
    /// region's short last chunk, and holds no data.
    pub fn further(&self, page: u64) -> impl Iterator<Item = u64>
    {
        let chunk = page / CHUNK;
        let first = self.first / CHUNK;
        let end = self
            .first
            .saturating_add(u64::from(self.pages))
            .div_ceil(CHUNK);
        (chunk.saturating_add(1)..end).chain((first..chunk).rev())
    }

    /// The span cut to the superpage window of the faulting page `page`, in
    /// a region whose first page is page `base` of the address space (its VA
    /// over the page size): its pages outside the run of
    /// [`SUPERPAGE_PAGES`] pages, aligned in the address space, that holds
    /// `page` are dropped. The caller cuts only the span of a region whose
    /// chunks tile its windows ([`crate::chunks_tile_windows`]), so the
    /// faulting page's chunk lies whole in that run, [`Self::in_chunk`] is
    /// unchanged, and only further chunks go.
    #[must_use]
    pub fn within_superpage(self, page: u64, base: u64) -> Self
    {
        const SUPERPAGE: u64 = SUPERPAGE_PAGES as u64;
        let at = base.saturating_add(page);
        let start = at.saturating_sub(at % SUPERPAGE);
        let low = start.saturating_sub(base);
        let high = start.saturating_add(SUPERPAGE).saturating_sub(base);
        let first = self.first.max(low);
        let end = self.first.saturating_add(u64::from(self.pages)).min(high);
        Self {
            first,
            pages: u32::try_from(end.saturating_sub(first)).unwrap_or(0),
            score: self.score,
        }
    }
}

/// The runs that back a demand fault's window, the faulting chunk's first,
/// then each further chunk's ([`FaultSpan::further`]), nearest first: at most
/// [`WINDOW_CHUNKS`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WindowRuns
{
    frames: [FrameDesc; WINDOW_CHUNKS],
    count: usize,
}

impl WindowRuns
{
    /// No runs, for a window's to be written over ([`Self::start`]).
    pub const EMPTY: Self = Self {
        frames: [FrameDesc::EMPTY; WINDOW_CHUNKS],
        count: 0,
    };

    /// Begin the runs of a window whose faulting chunk `frame` backs, in
    /// place of the runs held.
    pub fn start(&mut self, frame: FrameDesc)
    {
        if let Some(first) = self.frames.first_mut()
        {
            *first = frame;
            self.count = 1;
        }
    }

    /// The runs of a window whose faulting chunk `frame` backs.
    #[must_use]
    pub const fn one(frame: FrameDesc) -> Self
    {
        Self {
            frames: [frame; WINDOW_CHUNKS],
            count: 1,
        }
    }

    /// Whether the window holds [`WINDOW_CHUNKS`] runs, and takes no more.
    #[must_use]
    pub const fn is_full(&self) -> bool
    {
        self.count >= WINDOW_CHUNKS
    }

    /// Add the run of the window's next chunk; nothing when the window is
    /// full ([`Self::is_full`]), which its caller checks first.
    pub fn push(&mut self, frame: FrameDesc)
    {
        if let Some(at) = self.frames.get_mut(self.count)
        {
            *at = frame;
            self.count = self.count.saturating_add(1);
        }
    }

    /// The runs, the faulting chunk's first.
    #[must_use]
    pub fn frames(&self) -> &[FrameDesc]
    {
        self.frames.get(..self.count).unwrap_or(&[])
    }
}

/// The window a demand fault at page `page` of a region of `region_pages`
/// pages backs, and the region's isolation score after it, `score` being the
/// score before. `backed` gives a chunk's backed mask by its index in the
/// region, a page's bit set when the page holds data; a chunk of no record is
/// `0`.
///
/// - Page `page - 1` backed and `page + 1` not: the window ascends from
///   the page by the length of the backed run that ends at `page - 1`,
///   between one chunk and [`WINDOW_MAX`] pages, to the last chunk boundary
///   that keeps it within that length, and never short of the end of the
///   page's chunk. The score becomes 0.
/// - Page `page + 1` backed and `page - 1` not: the same, descending.
/// - Both backed: the page. The score becomes 0.
/// - Neither backed: the hole around the page in its chunk while the score is
///   below [`SPARSE_SCORE`], the score going up by one; the page alone once
///   it is there.
///
/// Every window lies in the region and holds no backed page: within the
/// page's chunk it is cut at the nearest backed page, and past that chunk it
/// covers only whole chunks that hold no data, stopping before the first that
/// does. It reads at most [`SPAN_READS`] masks.
///
/// `None` when the page is backed or lies past the region.
#[must_use]
pub fn fault_span(
    page: u64,
    region_pages: u64,
    score: u8,
    backed: impl FnMut(u64) -> u16,
) -> Option<FaultSpan>
{
    span_within(u64::from(WINDOW_MAX), page, region_pages, score, backed)
}

/// [`fault_span`] with `max` pages in place of [`WINDOW_MAX`]: a multiple of
/// [`DEMAND_CHUNK_PAGES`] of at least one chunk.
fn span_within(
    max: u64,
    page: u64,
    region_pages: u64,
    score: u8,
    backed: impl FnMut(u64) -> u16,
) -> Option<FaultSpan>
{
    let mut r = Masks {
        pages: region_pages,
        backed,
        recent: [(u64::MAX, 0); 2],
        next: 0,
    };
    if page >= region_pages
    {
        return None;
    }
    let chunk = page / CHUNK;
    let mask = r.mask(chunk);
    let bit = bit_of(page);
    if mask & bit_mask(bit) != 0
    {
        return None;
    }
    let chunk_start = chunk.saturating_mul(CHUNK);
    let chunk_end = chunk_start.saturating_add(CHUNK).min(region_pages);
    // The hole: the pages around the page in its chunk that hold no data.
    let hole_start = page.saturating_sub(u64::from(clear_below(mask, bit)));
    let hole_end = page
        .saturating_add(u64::from(clear_from(mask, bit)))
        .min(chunk_end);
    let below = page > 0 && r.holds(page.saturating_sub(1), chunk, mask);
    let above = r.holds(page.saturating_add(1), chunk, mask);
    let (first, end, score) = match (below, above)
    {
        (true, false) if hole_end == chunk_end => (page, r.extend_up(page, chunk_end, max), 0),
        (false, true) if hole_start == chunk_start => (
            r.extend_down(page, chunk_start, max),
            page.saturating_add(1),
            0,
        ),
        (true, _) | (_, true) => (hole_start, hole_end, 0),
        (false, false) if score < SPARSE_SCORE => (hole_start, hole_end, score.saturating_add(1)),
        (false, false) => (page, page.saturating_add(1), SPARSE_SCORE),
    };
    // A window holds at most `max` pages, and `max` at most `WINDOW_MAX`.
    let pages = u32::try_from(end.saturating_sub(first)).ok()?;
    Some(FaultSpan {
        first,
        pages,
        score,
    })
}

/// The masks of a region's chunks, read through the caller's `backed`.
struct Masks<F>
{
    pages: u64,
    backed: F,
    /// The last two chunks read and their masks, `u64::MAX` for none: a
    /// window reads the chunk below a fault for its neighbour and again for
    /// the run behind it, and each read of the caller's is a walk of the
    /// chunk table.
    recent: [(u64, u16); 2],
    /// The entry of `recent` the next read replaces.
    next: usize,
}

impl<F: FnMut(u64) -> u16> Masks<F>
{
    /// The backed mask of chunk `chunk`, its bits past the region's end
    /// clear.
    fn mask(&mut self, chunk: u64) -> u16
    {
        let start = chunk.saturating_mul(CHUNK);
        let in_region = u32::try_from(self.pages.saturating_sub(start).min(CHUNK)).unwrap_or(0);
        let valid = u16::MAX
            .checked_shr(DEMAND_CHUNK_PAGES.saturating_sub(in_region))
            .unwrap_or(0);
        let [a, b] = self.recent;
        if a.0 == chunk
        {
            return a.1;
        }
        if b.0 == chunk
        {
            return b.1;
        }
        let mask = (self.backed)(chunk) & valid;
        if let Some(at) = self.recent.get_mut(self.next)
        {
            *at = (chunk, mask);
        }
        self.next ^= 1;
        mask
    }

    /// Whether page `page` holds data, `mask` being the mask of chunk
    /// `chunk`, read already.
    fn holds(&mut self, page: u64, chunk: u64, mask: u16) -> bool
    {
        if page >= self.pages
        {
            return false;
        }
        let of = page / CHUNK;
        let mask = if of == chunk { mask } else { self.mask(of) };
        mask & bit_mask(bit_of(page)) != 0
    }

    /// The length of the backed run that ends just below page `end`,
    /// counted to at most `limit` pages.
    fn run_below(&mut self, end: u64, limit: u64) -> u64
    {
        let mut len: u64 = 0;
        let mut top = end;
        while len < limit && top > 0
        {
            let last = top.saturating_sub(1);
            let chunk = last / CHUNK;
            let bit = bit_of(last);
            // The run's pages in this chunk: the set bits from `bit` down.
            let shift = DEMAND_CHUNK_PAGES.saturating_sub(1).saturating_sub(bit);
            let ones = self
                .mask(chunk)
                .checked_shl(shift)
                .unwrap_or(0)
                .leading_ones();
            len = len.saturating_add(u64::from(ones));
            if ones <= bit
            {
                break;
            }
            top = chunk.saturating_mul(CHUNK);
        }
        len.min(limit)
    }

    /// The length of the backed run that starts at page `start`, counted
    /// to at most `limit` pages.
    fn run_from(&mut self, start: u64, limit: u64) -> u64
    {
        let mut len: u64 = 0;
        let mut at = start;
        while len < limit && at < self.pages
        {
            let chunk = at / CHUNK;
            let bit = bit_of(at);
            let ones = self
                .mask(chunk)
                .checked_shr(bit)
                .unwrap_or(0)
                .trailing_ones();
            len = len.saturating_add(u64::from(ones));
            if bit.saturating_add(ones) < DEMAND_CHUNK_PAGES
            {
                break;
            }
            at = chunk.saturating_add(1).saturating_mul(CHUNK);
        }
        len.min(limit)
    }

    /// The end of an ascending window from `page`, whose chunk ends at
    /// `chunk_end` with no backed page above `page`: the backed run below
    /// the page, between one chunk and `max` pages, rounded down to a chunk
    /// boundary, over whole chunks that hold no data.
    fn extend_up(&mut self, page: u64, chunk_end: u64, max: u64) -> u64
    {
        let reach = self.run_below(page, max).max(CHUNK).min(max);
        let far = (page.saturating_add(reach) / CHUNK).saturating_mul(CHUNK);
        let far = far.min(self.pages);
        let mut end = chunk_end;
        while end < far && self.mask(end / CHUNK) == 0
        {
            // Every chunk is whole but the region's last.
            end = end.saturating_add(CHUNK).min(self.pages);
        }
        end
    }

    /// The start of a descending window that ends at `page`, whose chunk
    /// starts at `chunk_start` with no backed page below `page`: the
    /// backed run above the page, between one chunk and `max` pages, rounded
    /// up to a chunk boundary, over whole chunks that hold no data.
    fn extend_down(&mut self, page: u64, chunk_start: u64, max: u64) -> u64
    {
        let top = page.saturating_add(1);
        let reach = self.run_from(top, max).max(CHUNK).min(max);
        let low = top
            .saturating_sub(reach)
            .div_ceil(CHUNK)
            .saturating_mul(CHUNK);
        let mut first = chunk_start;
        while first > low && self.mask((first / CHUNK).saturating_sub(1)) == 0
        {
            first = first.saturating_sub(CHUNK);
        }
        first
    }
}

/// The bit of page `page` in its chunk's mask.
fn bit_of(page: u64) -> u32
{
    // The remainder is below `DEMAND_CHUNK_PAGES`.
    u32::try_from(page % CHUNK).unwrap_or(0)
}

/// The mask of bit `bit` alone.
fn bit_mask(bit: u32) -> u16
{
    1u16.checked_shl(bit).unwrap_or(0)
}

/// The clear bits of `mask` just below bit `bit`.
fn clear_below(mask: u16, bit: u32) -> u32
{
    match DEMAND_CHUNK_PAGES
        .checked_sub(bit)
        .filter(|&s| s < DEMAND_CHUNK_PAGES)
    {
        Some(shift) => mask
            .checked_shl(shift)
            .unwrap_or(0)
            .leading_zeros()
            .min(bit),
        None => 0,
    }
}

/// The clear bits of `mask` from bit `bit` up, to the mask's top.
fn clear_from(mask: u16, bit: u32) -> u32
{
    let rest = DEMAND_CHUNK_PAGES.saturating_sub(bit);
    mask.checked_shr(bit)
        .unwrap_or(0)
        .trailing_zeros()
        .min(rest)
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// A demand region's chunk masks, faulted the way memmgr backs them: a
    /// touch of an unbacked page backs the window the policy gives, every
    /// page of it at once.
    struct Sim
    {
        masks: Vec<u16>,
        pages: u64,
        score: u8,
        max: u64,
        /// Back the hole of the page's chunk on every fault: a fixed chunk
        /// window, the measure the adaptive window's bounds are stated in.
        flat: bool,
        faults: u64,
        windows: Vec<FaultSpan>,
    }

    impl Sim
    {
        fn new(pages: u64, max: u64) -> Self
        {
            Self {
                masks: vec![0; ix(pages.div_ceil(CHUNK))],
                pages,
                score: 0,
                max,
                flat: false,
                faults: 0,
                windows: Vec::new(),
            }
        }

        fn flat(pages: u64) -> Self
        {
            Self {
                flat: true,
                ..Self::new(pages, CHUNK)
            }
        }

        fn holds(&self, page: u64) -> bool
        {
            self.masks[ix(page / CHUNK)] & bit_mask(bit_of(page)) != 0
        }

        /// Touch `page`; the window its fault backs, if it faulted.
        fn touch(&mut self, page: u64) -> Option<FaultSpan>
        {
            if self.holds(page)
            {
                return None;
            }
            let masks = &self.masks;
            let score = if self.flat { 0 } else { self.score };
            let mut span = span_within(self.max, page, self.pages, score, |c| masks[ix(c)])?;
            if self.flat
            {
                let chunk = page / CHUNK;
                let mask = masks[ix(chunk)];
                let first = page - u64::from(clear_below(mask, bit_of(page)));
                let end = (page + u64::from(clear_from(mask, bit_of(page))))
                    .min((chunk + 1) * CHUNK)
                    .min(self.pages);
                span = FaultSpan {
                    first,
                    pages: u32::try_from(end - first).unwrap(),
                    score: 0,
                };
            }
            for p in span.first..span.first + u64::from(span.pages)
            {
                assert!(!self.holds(p), "window {span:?} covers backed page {p}");
                self.masks[ix(p / CHUNK)] |= bit_mask(bit_of(p));
            }
            self.score = span.score;
            self.faults += 1;
            self.windows.push(span);
            Some(span)
        }

        fn backed_pages(&self) -> u64
        {
            self.masks.iter().map(|m| u64::from(m.count_ones())).sum()
        }

        fn pages_of_windows(&self) -> Vec<u32>
        {
            self.windows.iter().map(|w| w.pages).collect()
        }
    }

    /// A region index as a vector index.
    fn ix(i: u64) -> usize
    {
        usize::try_from(i).unwrap()
    }

    /// The direction a fill or a stream moves in.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Direction
    {
        Up,
        Down,
    }

    /// A deterministic sequence of pseudo-random words, a fixed-seed linear
    /// congruential generator.
    struct Lcg(u64);

    impl Lcg
    {
        fn next(&mut self) -> u64
        {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            self.0 >> 33
        }

        fn below(&mut self, n: u64) -> u64
        {
            self.next() % n
        }
    }

    /// The window maxes the bounds hold at: every value `WINDOW_MAX` may take.
    const MAXES: [u64; 4] = [16, 32, 48, 64];

    #[test]
    fn every_window_holds_the_page_in_the_region_and_only_unbacked_pages_of_whole_further_chunks()
    {
        let mut rng = Lcg(0x236);
        for round in 0..400
        {
            let pages = 6 * CHUNK - round % 3 * 5;
            let masks: Vec<u16> = (0..6)
                .map(|_| match rng.below(5)
                {
                    0 => 0,
                    1 => u16::MAX,
                    2 => u16::MAX << rng.below(16),
                    3 => u16::MAX >> rng.below(16),
                    _ => u16::try_from(rng.next() & 0xFFFF).unwrap(),
                })
                .collect();
            for &max in &MAXES
            {
                for page in 0..pages
                {
                    for score in 0..=SPARSE_SCORE + 1
                    {
                        let mut reads = 0;
                        let read = |c: u64| {
                            reads += 1;
                            assert!(c < pages.div_ceil(CHUNK), "read chunk {c} past the region");
                            masks[ix(c)]
                        };
                        let span = span_within(max, page, pages, score, read);
                        let backed = |p: u64| masks[ix(p / CHUNK)] & bit_mask(bit_of(p)) != 0;
                        let Some(span) = span
                        else
                        {
                            assert!(backed(page), "no window for unbacked page {page}");
                            continue;
                        };
                        let end = span.first + u64::from(span.pages);
                        let chunk_start = page / CHUNK * CHUNK;
                        let chunk_end = (chunk_start + CHUNK).min(pages);
                        assert!(span.first <= page && page < end && end <= pages, "{span:?}");
                        assert!(u64::from(span.pages) <= max, "{span:?}");
                        assert!((span.first..end).all(|p| !backed(p)), "{span:?} {masks:x?}");
                        assert!(
                            span.first >= chunk_start || span.first % CHUNK == 0,
                            "{span:?}"
                        );
                        assert!(
                            end <= chunk_end || end % CHUNK == 0 || end == pages,
                            "{span:?}"
                        );
                        assert!(span.score <= SPARSE_SCORE);
                        assert!(reads <= 3 + 2 * max / CHUNK, "{reads} reads for {span:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn an_ascending_fill_ramps_the_window_from_one_chunk_to_the_max()
    {
        let mut sim = Sim::new(1024, 64);
        (0..1024).for_each(|p| {
            sim.touch(p);
        });
        let windows = sim.pages_of_windows();
        assert_eq!(windows[..4], [16, 16, 32, 64]);
        assert!(windows[4..].iter().all(|&w| w == 64), "{windows:?}");
        assert!(
            sim.windows
                .windows(2)
                .all(|w| w[1].first == w[0].first + u64::from(w[0].pages))
        );
    }

    #[test]
    fn a_descending_fill_ramps_the_window_from_one_chunk_to_the_max()
    {
        let mut sim = Sim::new(1024, 64);
        (0..1024).rev().for_each(|p| {
            sim.touch(p);
        });
        let windows = sim.pages_of_windows();
        assert_eq!(windows[..4], [16, 16, 32, 64]);
        assert!(windows[4..].iter().all(|&w| w == 64), "{windows:?}");
        assert!(
            sim.windows
                .windows(2)
                .all(|w| w[0].first == w[1].first + u64::from(w[1].pages))
        );
    }

    #[test]
    fn a_window_stops_before_a_chunk_that_holds_data()
    {
        // Ascending: a run of 64 pages below the fault, and a page backed
        // in the second chunk above it.
        let mut masks = [u16::MAX, u16::MAX, u16::MAX, u16::MAX, 0, 0b100, 0, 0];
        let up = fault_span(64, 128, 0, |c| masks[ix(c)]).unwrap();
        assert_eq!((up.first, up.pages), (64, 16));
        // Descending: the same, mirrored.
        masks.reverse();
        let down = fault_span(63, 128, 0, |c| masks[ix(c)]).unwrap();
        assert_eq!((down.first, down.pages), (48, 16));
    }

    #[test]
    fn the_run_behind_a_fault_counts_only_pages_contiguous_with_it()
    {
        // Pages 24..31 backed below the fault at 32, page 23 not: a run of 8.
        let short = fault_span(32, 256, 0, |c| [u16::MAX, 0xFF00, 0, 0][ix(c)]).unwrap();
        assert_eq!((short.first, short.pages), (32, 16));
        // Pages 0..31 backed: a run of 32.
        let long = fault_span(32, 256, 0, |c| [u16::MAX, u16::MAX, 0, 0][ix(c)]).unwrap();
        assert_eq!((long.first, long.pages), (32, 32));
        // Descending from 95 over pages 96..105 only: a run of 10.
        let down = fault_span(95, 256, 0, |c| [0, 0, 0, 0, 0, 0, 0x3FF, 0][ix(c)]).unwrap();
        assert_eq!((down.first, down.pages), (80, 16));
    }

    #[test]
    fn isolated_faults_back_their_chunk_hole_until_the_region_turns_sparse()
    {
        let mut sim = Sim::new(4096, 64);
        for i in 0..u64::from(SPARSE_SCORE)
        {
            let span = sim.touch(2 * i * CHUNK + 3).unwrap();
            assert_eq!((span.first, span.pages), (2 * i * CHUNK, 16));
            assert_eq!(span.score, u8::try_from(i + 1).unwrap());
        }
        for page in [40 * CHUNK + 5, 40 * CHUNK + 9, 60 * CHUNK]
        {
            let span = sim.touch(page).unwrap();
            assert_eq!(
                (span.first, span.pages, span.score),
                (page, 1, SPARSE_SCORE)
            );
        }
    }

    #[test]
    fn a_fault_beside_a_backed_page_takes_the_region_out_of_the_sparse_state()
    {
        let mut sim = Sim::new(4096, 64);
        for i in 0..=u64::from(SPARSE_SCORE)
        {
            sim.touch(2 * i * CHUNK + 3);
        }
        assert_eq!(sim.score, SPARSE_SCORE);
        // Page 2 * 8 * 16 + 3 was backed alone; the page above it continues it.
        let next = sim.touch(2 * 8 * CHUNK + 4).unwrap();
        assert_eq!(
            (next.first, next.pages, next.score),
            (2 * 8 * CHUNK + 4, 12, 0)
        );
        let isolated = sim.touch(100 * CHUNK + 7).unwrap();
        assert_eq!(
            (isolated.first, isolated.pages, isolated.score),
            (100 * CHUNK, 16, 1)
        );
    }

    #[test]
    fn a_backed_page_or_a_page_past_the_region_takes_no_window()
    {
        assert_eq!(fault_span(5, 64, 0, |_| 0b10_0000), None);
        assert_eq!(fault_span(64, 64, 0, |_| 0), None);
        // A page past the region's last, short chunk, in that chunk's mask.
        assert_eq!(fault_span(20, 20, 0, |_| 0), None);
    }

    #[test]
    fn a_window_ends_at_the_region_end_and_takes_its_short_last_chunk_whole()
    {
        // A region of 40 pages: the window at 32 ends with the region.
        let mut sim = Sim::new(40, 64);
        (0..40).for_each(|p| {
            sim.touch(p);
        });
        assert_eq!(sim.pages_of_windows(), [16, 16, 8]);
        // A region of 56 pages: the short last chunk is a further chunk.
        let mut sim = Sim::new(56, 64);
        (0..56).for_each(|p| {
            sim.touch(p);
        });
        assert_eq!(sim.pages_of_windows(), [16, 16, 24]);
    }

    #[test]
    fn a_span_cut_to_its_superpage_window_keeps_the_faulting_chunk_and_drops_the_rest()
    {
        let sp = u64::from(SUPERPAGE_PAGES);
        // The region's chunk 0 is the last chunk of a superpage window.
        let base = 3 * sp - CHUNK;
        let up = FaultSpan {
            first: 0,
            pages: 32,
            score: 0,
        };
        let cut = up.within_superpage(0, base);
        assert_eq!((cut.first, cut.pages), (0, 16));
        assert_eq!(cut.in_chunk(0), up.in_chunk(0));
        assert_eq!(cut.further(0).count(), 0);
        // Descending from chunk 1, the first chunk of the next window.
        let down = FaultSpan {
            first: 0,
            pages: 32,
            score: 0,
        };
        let cut = down.within_superpage(CHUNK + 15, base);
        assert_eq!((cut.first, cut.pages), (CHUNK, 16));
        assert_eq!(cut.further(CHUNK + 15).count(), 0);
        // A span inside one window, or of a region on a window's edge, stays.
        let inside = FaultSpan {
            first: CHUNK,
            pages: 32,
            score: 3,
        };
        assert_eq!(inside.within_superpage(CHUNK, base), inside);
        assert_eq!(up.within_superpage(0, 2 * sp), up);
    }

    #[test]
    fn a_window_splits_into_its_part_in_the_faulting_chunk_and_further_chunks_nearest_first()
    {
        // Ascending from page 37: the rest of chunk 2, then chunks 3 and 4.
        let up = FaultSpan {
            first: 37,
            pages: 43,
            score: 0,
        };
        assert_eq!(up.in_chunk(37), (37, 48));
        assert_eq!(up.further(37).collect::<Vec<_>>(), [3, 4]);
        // Descending to page 70: chunks 4 down to 2, nearest first.
        let down = FaultSpan {
            first: 32,
            pages: 39,
            score: 0,
        };
        assert_eq!(down.in_chunk(70), (64, 71));
        assert_eq!(down.further(70).collect::<Vec<_>>(), [3, 2]);
        // A window in one chunk has no further chunk.
        let hole = FaultSpan {
            first: 20,
            pages: 5,
            score: 1,
        };
        assert_eq!(hole.in_chunk(22), (20, 25));
        assert_eq!(hole.further(22).count(), 0);
    }

    #[test]
    fn scattered_touches_back_at_most_128_pages_beyond_their_own()
    {
        // Scattered: no two touches in neighbouring chunks, nor on
        // neighbouring pages.
        for (seed, n) in [(1, 1), (2, 8), (3, 9), (4, 100), (5, 1000)]
        {
            let mut rng = Lcg(seed);
            let mut sim = Sim::new(4096 * CHUNK, u64::from(WINDOW_MAX));
            let mut touched = std::collections::BTreeSet::new();
            while touched.len() < n
            {
                let page = 2 * rng.below(4096 / 2) * CHUNK + 2 * rng.below(CHUNK / 2);
                touched.insert(page);
                sim.touch(page);
            }
            assert!(
                sim.backed_pages() <= n as u64 + 128,
                "{n} touches backed {}",
                sim.backed_pages()
            );
        }
    }

    #[test]
    fn a_sequential_fill_faults_no_more_than_a_chunk_window_and_overshoots_less_than_the_max()
    {
        let region = 4096;
        for max in MAXES
        {
            for direction in [Direction::Up, Direction::Down]
            {
                for start in [0, 5, 16, 37]
                {
                    for len in [1, 15, 16, 17, 100, 1000]
                    {
                        let order: Vec<u64> = if direction == Direction::Down
                        {
                            (region - start - len..region - start).rev().collect()
                        }
                        else
                        {
                            (start..start + len).collect()
                        };
                        let mut sim = Sim::new(region, max);
                        let mut flat = Sim::flat(region);
                        for &p in &order
                        {
                            sim.touch(p);
                            flat.touch(p);
                        }
                        assert!(
                            sim.faults <= flat.faults,
                            "{max} {direction:?} {start} {len}"
                        );
                        let last = *order.last().unwrap();
                        let past = (0..region)
                            .filter(|&p| sim.holds(p))
                            .filter(|&p| {
                                if direction == Direction::Down
                                {
                                    p < last
                                }
                                else
                                {
                                    p > last
                                }
                            })
                            .count() as u64;
                        assert!(past < max, "{max} {direction:?} {start} {len}: {past}");
                    }
                }
            }
        }
    }

    /// The faults of `k` streams that fill segments of `segment` pages of one
    /// region together, each from `offset` pages into its own, in the order
    /// `pick` chooses the next stream to touch; and those of a fixed chunk
    /// window under the same touches.
    fn streams(
        k: u64,
        segment: u64,
        offset: u64,
        direction: Direction,
        mut pick: impl FnMut(u64) -> u64,
    ) -> (u64, u64)
    {
        let region = k * segment;
        let mut sim = Sim::new(region, u64::from(WINDOW_MAX));
        let mut flat = Sim::flat(region);
        let mut done = vec![0; ix(k)];
        let len = segment - offset;
        while done.iter().any(|&d| d < len)
        {
            let s = pick(k);
            if done[ix(s)] == len
            {
                continue;
            }
            let i = done[ix(s)];
            let page = if direction == Direction::Down
            {
                s * segment + segment - 1 - offset - i
            }
            else
            {
                s * segment + offset + i
            };
            sim.touch(page);
            flat.touch(page);
            done[ix(s)] += 1;
        }
        (sim.faults, flat.faults)
    }

    #[test]
    fn interleaved_streams_fault_no_more_than_chunk_windows_but_one_per_start_beyond_eight()
    {
        for k in [2u64, 4, 8, 16]
        {
            let extra = k.saturating_sub(u64::from(SPARSE_SCORE));
            for direction in [Direction::Up, Direction::Down]
            {
                for offset in [0, 3]
                {
                    let mut next = 0;
                    let round_robin = streams(k, 512, offset, direction, |k| {
                        next = (next + 1) % k;
                        next
                    });
                    assert!(
                        round_robin.0 <= round_robin.1 + extra,
                        "{k} {direction:?}: {round_robin:?}"
                    );
                    let mut rng = Lcg(k + offset);
                    let random = streams(k, 512, offset, direction, |k| rng.below(k));
                    assert!(
                        random.0 <= random.1 + extra,
                        "{k} {direction:?}: {random:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn paired_stores_fault_one_whole_chunk_each_at_every_window_max()
    {
        // faultstorm's `paired` layout: store `i` of a thread's slice goes
        // to page 0 of chunk `3 * (i / 2) + i % 2` of the slice, a slice
        // spanning three chunks for each pair.
        let chunks: u64 = 16;
        let span = 3 * chunks.div_ceil(2);
        for max in MAXES
        {
            for threads in [1, 4, 8]
            {
                let mut sim = Sim::new(threads * span * CHUNK, max);
                let mut rng = Lcg(max + threads);
                let mut done = vec![0; ix(threads)];
                while done.iter().any(|&d| d < chunks)
                {
                    let t = rng.below(threads);
                    let i = done[ix(t)];
                    if i == chunks
                    {
                        continue;
                    }
                    let chunk = t * span + 3 * (i / 2) + i % 2;
                    let window = sim.touch(chunk * CHUNK).unwrap();
                    assert_eq!(
                        (window.first, window.pages),
                        (chunk * CHUNK, 16),
                        "{max} {threads}"
                    );
                    done[ix(t)] += 1;
                }
            }
        }
    }

    #[test]
    fn the_bench_patterns_fault_windows_of_one_page_and_of_the_max()
    {
        // ubench's `fault_fill path=fault pages=1`: eight isolated chunk
        // faults turn the region sparse; every later isolated store backs
        // its page alone.
        let mut sim = Sim::new(4096, u64::from(WINDOW_MAX));
        for i in 0..u64::from(SPARSE_SCORE)
        {
            sim.touch(2 * i * CHUNK);
        }
        for i in 0..64
        {
            let page = 32 * CHUNK + 2 * i;
            assert_eq!(sim.touch(page).map(|w| w.pages), Some(1));
        }
        // `pages=WINDOW_MAX`: each store goes to the first page past what the
        // stores before it backed. The window doubles from one chunk while
        // the run below it is shorter than `WINDOW_MAX` (16, 16, 32, ...),
        // and every store past a run of `WINDOW_MAX` backs `WINDOW_MAX`.
        let mut sim = Sim::new(4096, u64::from(WINDOW_MAX));
        let mut page = 0;
        while page < 4096 - u64::from(WINDOW_MAX)
        {
            let window = sim.touch(page).unwrap();
            let want = page.clamp(CHUNK, u64::from(WINDOW_MAX));
            assert_eq!((window.first, u64::from(window.pages)), (page, want));
            page += want;
        }
    }
}

#[cfg(kani)]
mod proofs
{
    use super::*;

    /// The chunks of the proof's region.
    const CHUNKS: usize = 8;

    // Bounds: a region of 1 to 128 pages (8 chunks, the last any length),
    // any backed mask for each chunk, any page and any score. A window and
    // the run behind it reach at most `WINDOW_MAX` pages each side of the
    // page, so 128 pages hold a fault's whole neighbourhood, the
    // `WINDOW_MAX` run behind it and the `WINDOW_MAX` window ahead, in both
    // directions. Each loop runs at most `WINDOW_MAX / 16 + 1` times, 5 at
    // the largest `WINDOW_MAX` its const assert allows (64), so an unwind of 6
    // bounds it.
    #[kani::proof]
    #[kani::unwind(6)]
    fn a_window_holds_the_page_and_only_unbacked_pages_of_whole_further_chunks()
    {
        let masks: [u16; CHUNKS] = kani::any();
        let pages: u64 = kani::any();
        kani::assume(pages >= 1 && pages <= CHUNKS as u64 * CHUNK);
        let page: u64 = kani::any();
        let score: u8 = kani::any();
        let mut reads = 0;
        let span = fault_span(page, pages, score, |c| {
            reads += 1;
            assert!(c < pages.div_ceil(CHUNK));
            masks[c as usize]
        });
        let backed = |p: u64| masks[(p / CHUNK) as usize] & bit_mask(bit_of(p)) != 0;
        let Some(span) = span
        else
        {
            assert!(page >= pages || backed(page));
            return;
        };
        let end = span.first + u64::from(span.pages);
        let chunk_start = page / CHUNK * CHUNK;
        let chunk_end = (chunk_start + CHUNK).min(pages);
        assert!(span.first <= page && page < end && end <= pages);
        assert!(span.pages <= WINDOW_MAX);
        let probe: u64 = kani::any();
        kani::assume(span.first <= probe && probe < end);
        assert!(!backed(probe));
        assert!(span.first >= chunk_start || span.first % CHUNK == 0);
        assert!(end <= chunk_end || end % CHUNK == 0 || end == pages);
        assert!(span.score <= SPARSE_SCORE);
        assert!(reads <= SPAN_READS);
    }
}
