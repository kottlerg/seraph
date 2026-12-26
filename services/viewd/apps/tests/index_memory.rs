// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/apps/tests/index_memory.rs

//! An index the heap cannot hold is refused (`IndexError::Memory`), whichever
//! of its allocations the heap refuses, so that only its app has no tree
//! (`services/viewd/docs/apps.md` § Trees). A test of a binary of its own,
//! since it refuses allocations of the process's allocator.

#[cfg(test)]
mod tests
{
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;

    use objsig::app::LineRole;
    use viewd_apps::{FileLine, Index, IndexError};

    thread_local! {
        /// The allocations the current thread makes before each later one is
        /// refused; `None` refuses none. The test harness's own threads keep
        /// `None`.
        static LEFT: Cell<Option<usize>> = const { Cell::new(None) };
    }

    /// The system allocator, refusing the current thread's allocations past
    /// [`LEFT`].
    struct Refusing;

    /// Whether the current thread's next allocation is refused.
    fn refused() -> bool
    {
        LEFT.with(|left| match left.get()
        {
            None => false,
            Some(0) => true,
            Some(n) =>
            {
                left.set(Some(n - 1));
                false
            }
        })
    }

    // SAFETY: every method forwards its arguments to `System` unchanged, whose
    // contract is the trait's, or returns null, which the trait allows an
    // allocation; the count is a `Cell` with no destructor and no allocation of
    // its own.
    unsafe impl GlobalAlloc for Refusing
    {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8
        {
            if refused()
            {
                return std::ptr::null_mut();
            }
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
            if refused()
            {
                return std::ptr::null_mut();
            }
            // SAFETY: the caller upholds `realloc`'s contract, and `ptr` came
            // from `System`.
            unsafe { System.realloc(ptr, layout, new_size) }
        }
    }

    #[global_allocator]
    static REFUSING: Refusing = Refusing;

    /// More lines than a sort orders without a buffer.
    fn lines() -> Vec<FileLine>
    {
        (0..700u32)
            .map(|n| FileLine {
                path: format!("dir{}/file{n}", n % 7).into_bytes(),
                role: LineRole::Data,
                length: 1,
                digest: [0; 64],
                tree: None,
            })
            .collect()
    }

    // Defect caught: an allocation of the build that ends the view service, and
    // the session with it, when the heap refuses it.
    #[test]
    fn a_build_the_heap_refuses_is_an_error()
    {
        let mut refusals = 0usize;
        loop
        {
            let lines = lines();
            LEFT.with(|left| left.set(Some(refusals)));
            let built = Index::build(lines, Vec::new());
            LEFT.with(|left| left.set(None));
            match built
            {
                Err(e) => assert_eq!(e, IndexError::Memory),
                Ok(_) => break,
            }
            refusals += 1;
        }
        assert_ne!(refusals, 0, "the build allocates");
    }
}
