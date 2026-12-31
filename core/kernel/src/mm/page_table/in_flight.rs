// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/mm/page_table/in_flight.rs

//! The spans of an address space whose changed pages other CPUs may still cache.
//!
//! An edit that changed a page records its span before it releases the space's
//! lock and takes it back once its invalidation has returned. An edit that changed
//! nothing asks, under the lock, whether its own span meets one of them
//! (core/kernel/docs/memory-internals.md § Edits of an Address Space).

use core::num::NonZeroU64;
use core::sync::atomic::{AtomicU64, Ordering};

use super::{PAGE, span_of};
use crate::mm::PAGE_SIZE;

/// Spans one space records at once. A CPU has one at most, since an edit runs with
/// preemption disabled, so a machine of this many CPUs never runs out.
const SPANS: usize = 32;

/// One edit in the count of those without a slot, which [`SpansInFlight::held`] keeps
/// above the slots' bits.
const NO_SLOT: NonZeroU64 = NonZeroU64::new(1 << SPANS).expect("a bit");

/// The spans of one space whose invalidation is still to come.
///
/// In this order, the word lies beside the slot most edits take.
#[repr(C)]
pub struct SpansInFlight
{
    /// Bit `i` is set while `spans[i]` is in use; the bits from [`NO_SLOT`] up
    /// count the edits that found no slot. Zero when no invalidation is to come.
    held: AtomicU64,
    /// Each span in use: the address of its first page, with its page count in
    /// the bits below a page's address. Read and written under the space's lock.
    spans: [AtomicU64; SPANS],
}

/// The word of a slot that holds the `pages` pages from `base`, fewer than
/// [`PAGE_SIZE`].
#[inline]
fn word_of(base: u64, pages: usize) -> u64
{
    // The bits below a page's address are free, so the sum has no carry.
    base.wrapping_add(pages as u64)
}

/// What an edit recorded, which [`SpansInFlight::done`] takes back.
pub(super) enum Recorded
{
    /// The first slot, which an edit takes when it finds no other span.
    First,
    /// What an edit that found another span added to [`SpansInFlight::held`]: the
    /// bit of its slot, or [`NO_SLOT`].
    Beside(NonZeroU64),
}

impl Recorded
{
    /// What the edit added to [`SpansInFlight::held`].
    #[inline]
    fn added(self) -> u64
    {
        match self
        {
            Self::First => 1,
            Self::Beside(added) => added.get(),
        }
    }
}

impl SpansInFlight
{
    /// No span.
    pub const fn new() -> Self
    {
        Self {
            held: AtomicU64::new(0),
            spans: [const { AtomicU64::new(0) }; SPANS],
        }
    }

    /// Record the `pages` pages from `base`, whose invalidation is still to come.
    /// The caller holds the space's lock, whose release publishes the record to
    /// the next holder.
    #[inline]
    pub(super) fn record(&self, base: u64, pages: usize) -> Recorded
    {
        let [first, ..] = &self.spans;
        if self.held.load(Ordering::Relaxed) == 0 && pages < PAGE_SIZE
        {
            first.store(word_of(base, pages), Ordering::Relaxed);
            self.held.fetch_add(1, Ordering::Relaxed);
            Recorded::First
        }
        else
        {
            Recorded::Beside(self.take_slot(base, pages))
        }
    }

    /// Put the span in the first slot not in use, if any and if it fits one, and
    /// return what it adds to `held` for it. Out of line, since an edit seldom
    /// finds another's span here.
    #[inline(never)]
    fn take_slot(&self, base: u64, pages: usize) -> NonZeroU64
    {
        // Only a holder of the lock takes a slot, so one free here stays free.
        let slot = self.held.load(Ordering::Relaxed).trailing_ones();
        let added = match (
            self.spans.get(slot as usize),
            NonZeroU64::new(1u64.rotate_left(slot)),
        )
        {
            (Some(span), Some(bit)) if pages < PAGE_SIZE =>
            {
                span.store(word_of(base, pages), Ordering::Relaxed);
                bit
            }
            _ => NO_SLOT,
        };
        self.held.fetch_add(added.get(), Ordering::Relaxed);
        added
    }

    /// Take what an edit recorded back, its invalidation having returned. Needs no lock.
    // Release pairs with the loads in `is_empty` and `meets`: a holder of the lock
    // that finds the span gone comes after its invalidation.
    #[inline]
    pub(super) fn done(&self, recorded: Recorded)
    {
        self.held.fetch_sub(recorded.added(), Ordering::Release);
    }

    /// Whether no span is recorded, so that [`meets`](Self::meets) is `false` for
    /// every one. The caller holds the space's lock.
    #[inline]
    pub(super) fn is_empty(&self) -> bool
    {
        self.held.load(Ordering::Acquire) == 0
    }

    /// Whether the `pages` pages from `base` meet a recorded span, or may meet
    /// that of an edit without a slot. The caller holds the space's lock; on
    /// `false` the invalidation of every change an earlier holder made to the pages
    /// is complete. Out of line, since [`is_empty`](Self::is_empty) spares most
    /// edits the call.
    #[inline(never)]
    pub(super) fn meets(&self, base: u64, pages: usize) -> bool
    {
        let asked = span_of(base, pages);
        let held = self.held.load(Ordering::Acquire);
        if held >= NO_SLOT.get()
        {
            return true;
        }
        let mut left = held;
        // No bit left reads as slot 64, past the last.
        while let Some(span) = self.spans.get(left.trailing_zeros() as usize)
        {
            let span = span.load(Ordering::Relaxed);
            let pages = span & (PAGE - 1);
            let start = span ^ pages;
            let end = start.saturating_add(pages.saturating_mul(PAGE));
            if start < asked.end && asked.start < end
            {
                return true;
            }
            left &= left.wrapping_sub(1);
        }
        false
    }

    /// The edits recorded.
    #[cfg(test)]
    pub(super) fn edits(&self) -> u64
    {
        let held = self.held.load(Ordering::Relaxed);
        u64::from((held % NO_SLOT).count_ones()) + held / NO_SLOT
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    const AT: u64 = 0x4000_0000;

    // Defect caught: a span taken for one page shorter or longer than it is, at
    // either end, so that an edit skips an invalidation it owes or makes one for
    // its neighbour's pages.
    #[test]
    fn a_span_meets_those_that_share_a_page_with_it_and_no_other()
    {
        let spans = SpansInFlight::new();
        assert!(!spans.meets(AT, 10), "nothing is recorded");
        let recorded = spans.record(AT, 10);
        let end = AT + 10 * PAGE;
        for (base, pages, meets) in [
            (AT, 10, true),
            (AT + 4 * PAGE, 1, true),
            (AT - 4 * PAGE, 20, true),
            (AT - 4 * PAGE, 5, true),
            (AT - 4 * PAGE, 4, false),
            (AT - PAGE, 1, false),
            (end - PAGE, 1, true),
            (end - PAGE, 5, true),
            (end, 5, false),
            (end, 1, false),
        ]
        {
            assert_eq!(spans.meets(base, pages), meets, "{base:#x}, {pages} pages");
        }
        spans.done(recorded);
        assert!(!spans.meets(AT, 10), "its invalidation has returned");
        assert_eq!(spans.edits(), 0);
    }

    // Defect caught: a slot past the first that no edit reads, two edits given one
    // slot, or an edit that found none and that no other then learns of.
    #[test]
    fn an_edit_without_a_slot_is_met_by_every_span()
    {
        let spans = SpansInFlight::new();
        let page = |slot: usize| AT + 2 * slot as u64 * PAGE;
        let mut held: Vec<_> = (0..SPANS).map(|slot| spans.record(page(slot), 1)).collect();
        for slot in 0..SPANS
        {
            assert!(spans.meets(page(slot), 1), "slot {slot}");
            assert!(!spans.meets(page(slot) + PAGE, 1), "after slot {slot}");
        }
        let without = [page(SPANS), page(SPANS + 1)].map(|va| spans.record(va, 1));
        assert_eq!(spans.edits(), SPANS as u64 + 2);
        for one in without
        {
            assert!(spans.meets(AT - PAGE, 1), "an edit has no slot");
            spans.done(one);
        }
        assert!(!spans.meets(AT - PAGE, 1), "each edit has a slot again");

        // A slot given back is the next one taken, and holds the new span alone.
        spans.done(held.remove(5));
        assert!(!spans.meets(page(5), 1));
        held.push(spans.record(page(SPANS), 1));
        assert!(spans.meets(page(SPANS), 1) && !spans.meets(page(5), 1));
        assert!(!spans.meets(AT - PAGE, 1), "it took the free slot");
        for one in held
        {
            spans.done(one);
        }
        assert_eq!(spans.edits(), 0);
    }

    // Defect caught: a page count that runs into the address of its span.
    #[test]
    fn a_span_too_long_for_a_slot_is_met_by_every_span()
    {
        let spans = SpansInFlight::new();
        let longest = spans.record(AT, PAGE_SIZE - 1);
        let end = AT + (PAGE_SIZE as u64 - 1) * PAGE;
        assert!(spans.meets(end - PAGE, 1) && !spans.meets(end, 1));
        spans.done(longest);
        let long = spans.record(AT, PAGE_SIZE);
        assert!(spans.meets(AT - PAGE, 1));
        spans.done(long);
        assert_eq!(spans.edits(), 0);
    }
}
