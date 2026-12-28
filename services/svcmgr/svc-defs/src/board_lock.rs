// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/svc-defs/src/board_lock.rs

//! The lock of the stop board ([`crate::stop_board`]), which puts svcmgr's main
//! thread ahead of its stop thread.
//!
//! The stop thread holds the lock across a call to another server, and takes it
//! again at once for the next row of a list. The `Mutex` under it hands the lock
//! to no waiter: it wakes one, and the thread that let go can take the lock
//! again before the woken one runs. So the main thread announces that it waits
//! ([`BoardLock::first`]), and the stop thread, before each hold, pauses while
//! the main thread does ([`BoardLock::yielding`]). A hold the stop thread had
//! already begun, or was about to begin when the main thread announced itself,
//! is the only one the main thread waits for.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// A value two threads share, one of them ahead of the other.
#[derive(Debug, Default)]
pub struct BoardLock<T>
{
    /// Whether the thread that goes first waits for the lock.
    first_waits: AtomicBool,
    value: Mutex<T>,
}

impl<T> BoardLock<T>
{
    /// The lock over `value`, not held.
    pub const fn new(value: T) -> Self
    {
        Self {
            first_waits: AtomicBool::new(false),
            value: Mutex::new(value),
        }
    }

    /// The value, for the one thread that goes first: it waits for at most one
    /// hold of the other's. A thread that panics with the lock ends svcmgr, so a
    /// poisoned lock is never met.
    pub fn first(&self) -> MutexGuard<'_, T>
    {
        self.first_waits.store(true, Ordering::SeqCst);
        let guard = self.value.lock().unwrap_or_else(PoisonError::into_inner);
        self.first_waits.store(false, Ordering::SeqCst);
        guard
    }

    /// The value, for the other thread, which calls `pause` for as long as the
    /// first waits for it.
    pub fn yielding(&self, mut pause: impl FnMut()) -> MutexGuard<'_, T>
    {
        while self.first_waits.load(Ordering::SeqCst)
        {
            pause();
        }
        self.value.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a stop thread that lets go of the board and takes it again
    // ahead of a main thread that waits for it, so the main thread waits
    // through the calls of a whole page.
    #[test]
    fn the_first_thread_waits_for_one_hold_of_the_other()
    {
        for _ in 0..200
        {
            let lock = BoardLock::new(Vec::new());
            std::thread::scope(|scope| {
                let mut held = lock.yielding(std::thread::yield_now);
                held.push("page");
                let main = scope.spawn(|| lock.first().push("main"));
                while !lock.first_waits.load(Ordering::SeqCst)
                {
                    std::thread::yield_now();
                }
                drop(held);
                lock.yielding(std::thread::yield_now).push("page");
                main.join().unwrap();
            });
            assert_eq!(*lock.first(), ["page", "main", "page"]);
        }
    }
}
