// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/memmgr/free-pool/src/quiescence.rs

//! The quiescence check: whether no process but memmgr can still reach a run's
//! frames, through a capability, a kernel object, or a mapping.
//!
//! Every run joins the free pool through this one check, a donated run
//! ([`crate::Ledger::defer_reachable`]) as well as a reclaimed frame. The
//! kernel's answers come through [`RunProbe`], so the check is host-tested. See
//! `services/memmgr/docs/memory-pool.md` § Reclamation.

use syscall_abi::{CAP_INFO_MEMORY_MAPPINGS_MAX_PAGES, PAGE_SIZE};

use crate::FreeRun;

/// What the kernel answers about the Memory cap of a run. `None` is a query
/// that failed.
pub trait RunProbe
{
    /// Whether `cap` is the only reference to its Memory object.
    fn sole_reference(&self, cap: u64) -> Option<bool>;
    /// The size of the region `cap` names, in bytes.
    fn size(&self, cap: u64) -> Option<u64>;
    /// The bytes of that region no object is retyped from.
    fn available(&self, cap: u64) -> Option<u64>;
    /// The user mappings of the `pages` pages from page `first` of that region,
    /// over every address space. `pages` is at most
    /// `CAP_INFO_MEMORY_MAPPINGS_MAX_PAGES`.
    fn mappings(&self, cap: u64, first: u64, pages: u64) -> Option<u64>;
}

/// The mapping-count windows a quiescence check of `run` reads: the cost unit
/// of a recheck's and a teardown's budget.
#[must_use]
pub fn run_windows(run: &FreeRun) -> u64
{
    run.page_count.div_ceil(CAP_INFO_MEMORY_MAPPINGS_MAX_PAGES)
}

/// Whether no process but memmgr can still reach the frames `run` names
/// through a capability, a kernel object, or a user mapping: memmgr's retained
/// cap is the only reference to its Memory object (no other capability to it,
/// no retype lease, no donation), still covers every page of the run, has no
/// byte retyped, and no address space maps any page of it. The sole-reference
/// answer is read first: once true it stays true, since no one else holds a
/// capability through which to add a reference or a mapping, so the later reads
/// cannot be raced. A query that fails answers no, so the run waits rather than
/// joining the pool.
pub fn quiescent(probe: &impl RunProbe, run: &FreeRun) -> bool
{
    let Some(bytes) = run.page_count.checked_mul(PAGE_SIZE)
    else
    {
        return false;
    };
    probe.sole_reference(run.cap_slot) == Some(true)
        && probe.size(run.cap_slot) == Some(bytes)
        && probe.available(run.cap_slot) == Some(bytes)
        && unmapped(probe, run.cap_slot, run.page_count)
}

/// Whether no address space maps any of the first `pages` pages of the Memory
/// region `cap` names, read window by window.
fn unmapped(probe: &impl RunProbe, cap: u64, pages: u64) -> bool
{
    let mut first = 0;
    while first < pages
    {
        // The loop condition keeps `first` below `pages`.
        let window = pages
            .saturating_sub(first)
            .min(CAP_INFO_MEMORY_MAPPINGS_MAX_PAGES);
        if probe.mappings(cap, first, window) != Some(0)
        {
            return false;
        }
        // `window` is at most `pages - first`, so `first` stays within `pages`.
        first = first.saturating_add(window);
    }
    true
}

#[cfg(test)]
pub(crate) mod tests
{
    use super::*;

    /// A kernel that answers for one region.
    #[derive(Clone, Copy)]
    pub(crate) struct Region
    {
        pub sole: Option<bool>,
        pub size: Option<u64>,
        pub available: Option<u64>,
        /// The one page an address space maps, if any.
        pub mapped_page: Option<u64>,
        pub mappings_fail: bool,
    }

    impl Region
    {
        /// A region of `pages` pages nothing but memmgr reaches.
        pub(crate) fn idle(pages: u64) -> Self
        {
            Self {
                sole: Some(true),
                size: Some(pages * PAGE_SIZE),
                available: Some(pages * PAGE_SIZE),
                mapped_page: None,
                mappings_fail: false,
            }
        }
    }

    impl RunProbe for Region
    {
        fn sole_reference(&self, _: u64) -> Option<bool>
        {
            self.sole
        }

        fn size(&self, _: u64) -> Option<u64>
        {
            self.size
        }

        fn available(&self, _: u64) -> Option<u64>
        {
            self.available
        }

        fn mappings(&self, _: u64, first: u64, pages: u64) -> Option<u64>
        {
            assert!((1..=CAP_INFO_MEMORY_MAPPINGS_MAX_PAGES).contains(&pages));
            let mapped = self
                .mapped_page
                .is_some_and(|p| (first..first + pages).contains(&p));
            (!self.mappings_fail).then_some(u64::from(mapped))
        }
    }

    fn run(pages: u64) -> FreeRun
    {
        FreeRun {
            cap_slot: 9,
            page_count: pages,
            phys_base: 0x10_0000,
        }
    }

    #[test]
    fn a_region_only_memmgr_reaches_is_quiescent()
    {
        assert!(quiescent(&Region::idle(8), &run(8)));
    }

    // Defect caught: a check that skips one of the four conditions, or that
    // takes a failed query for a yes.
    #[test]
    fn each_condition_alone_refuses_the_run()
    {
        let idle = Region::idle(8);
        for refused in [
            Region {
                sole: Some(false),
                ..idle
            },
            Region { sole: None, ..idle },
            Region {
                size: Some(7 * PAGE_SIZE),
                ..idle
            },
            Region { size: None, ..idle },
            Region {
                available: Some(8 * PAGE_SIZE - 64),
                ..idle
            },
            Region {
                available: None,
                ..idle
            },
            Region {
                mapped_page: Some(3),
                ..idle
            },
            Region {
                mappings_fail: true,
                ..idle
            },
        ]
        {
            assert!(!quiescent(&refused, &run(8)));
        }
    }

    // Defect caught: a window walk that stops short of the run's last page or
    // skips the first page of a later window.
    #[test]
    fn a_mapping_is_found_in_every_window_of_a_long_run()
    {
        let window = CAP_INFO_MEMORY_MAPPINGS_MAX_PAGES;
        let pages = 2 * window + 3;
        assert_eq!(run_windows(&run(pages)), 3);
        assert!(quiescent(&Region::idle(pages), &run(pages)));
        for page in [0, window - 1, window, 2 * window, pages - 1]
        {
            let mapped = Region {
                mapped_page: Some(page),
                ..Region::idle(pages)
            };
            assert!(!quiescent(&mapped, &run(pages)), "page {page}");
        }
    }
}
