// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/tests/allocation_free.rs

//! What procmgr does to give memory back allocates nothing, so it is served
//! with none left: the release of its retained bodies under memory pressure
//! (services/procmgr/README.md § Image Sharing, Retained bodies), and the
//! settling of an ended process's verified-index handles and tree creators
//! (`TrustSets::settle`). Tests of a binary of their own, since they count the
//! calls of the process's allocator.

#[cfg(test)]
mod tests
{
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;
    use std::sync::Arc;

    use procmgr_process_table::image_share::{ImageKey, Sharing};
    use procmgr_process_table::retained::{Offer, RetainedBodies};
    use procmgr_process_table::trust_sets::{HeldRun, INDEX_ROOTS_MAX, IndexRecord, TrustSets};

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

    // Defect caught: a list grown to settle an ended process's records, whose
    // refusal by the heap ends procmgr, and every process with it, when a
    // process that filled the memory ends.
    #[test]
    fn the_end_of_a_process_settles_its_trust_records_with_no_allocation()
    {
        let mut sets = TrustSets::new();
        let run = HeldRun::default();
        for _ in 0..8
        {
            sets.add_set(Some(run), 1, 40, ipc::badge::Rights::NONE)
                .unwrap();
        }
        while sets
            .open_index(IndexRecord {
                opener: 40,
                run,
                directory: 2,
                account: 3,
                pins: [[0; 64]; INDEX_ROOTS_MAX],
                pin_count: 0,
                machine_count: 0,
                owner_count: 0,
                sequence: 0,
                verifier: [0; 64],
                digest: [0; 64],
            })
            .is_ok()
        {}
        let opened = sets.handles_of(40);
        let before = ALLOCATIONS.with(Cell::get);
        let closed = sets.settle(40, None).iter().flatten().count();
        let after = ALLOCATIONS.with(Cell::get);
        assert_eq!((closed, after), (opened, before));
        assert_eq!((sets.sets(), sets.take_freed().len()), (0, 8));
    }
}
