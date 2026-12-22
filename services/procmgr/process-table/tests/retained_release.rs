// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/tests/retained_release.rs

//! The release of procmgr's retained bodies under memory pressure allocates
//! nothing (services/procmgr/README.md § Image Sharing, Retained bodies). A
//! test of its own binary, since it counts the calls of the process's
//! allocator.

#[cfg(test)]
mod tests
{
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;
    use std::sync::Arc;

    use procmgr_process_table::image_share::{ImageKey, Sharing};
    use procmgr_process_table::retained::{Offer, RetainedBodies};

    thread_local! {
        /// Allocations the current thread made, which the test harness's own
        /// threads do not count in.
        static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
    }

    /// The system allocator, counting each allocation and reallocation.
    struct Counting;

    fn count()
    {
        ALLOCATIONS.with(|n| n.set(n.get().saturating_add(1)));
    }

    // SAFETY: every method forwards its arguments to `System` unchanged, whose
    // contract is the trait's; the count is a `Cell` with no destructor and
    // no allocation of its own.
    unsafe impl GlobalAlloc for Counting
    {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8
        {
            count();
            // SAFETY: the caller upholds `alloc`'s contract.
            unsafe { System.alloc(layout) }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout)
        {
            // SAFETY: the caller upholds `dealloc`'s contract, and `ptr` came
            // from `System`.
            unsafe { System.dealloc(ptr, layout) }
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8
        {
            count();
            // SAFETY: the caller upholds `realloc`'s contract, and `ptr` came
            // from `System`.
            unsafe { System.realloc(ptr, layout, new_size) }
        }
    }

    #[global_allocator]
    static COUNTING: Counting = Counting;

    #[test]
    fn a_release_allocates_nothing()
    {
        let mut table = RetainedBodies::new();
        table.resume();
        for byte in 0..64u8
        {
            let key = ImageKey {
                hash: [byte; 64],
                len: 1,
            };
            let offer = table.offer(&key, Sharing::Shared, 1, &Arc::new(byte));
            assert_eq!(offer, Offer::Kept);
        }
        let before = ALLOCATIONS.with(Cell::get);
        assert_ne!(before, 0, "the allocator counts this thread");
        table.suspend();
        let mut released = 0u32;
        while let Some(body) = table.pop()
        {
            drop(body);
            released = released.saturating_add(1);
        }
        let after = ALLOCATIONS.with(Cell::get);
        assert_eq!((released, after), (64, before));
    }
}
