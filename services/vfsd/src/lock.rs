// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/src/lock.rs

//! vfsd's state locks, each taken with a hold of the thread's log lines.
//!
//! vfsd makes no log call while it holds a lock its request path needs: a
//! log call can wait on logd for `LOG_CALL_TIMEOUT_MS` while logd is not
//! receiving, and every request that needs the lock would wait behind it
//! (`runtime/ruststd/README.md` § Held log lines). [`Locked::lock`] takes a
//! hold of the thread's log lines (`std::os::seraph::log::hold`) before the
//! mutex, and [`Held`] releases the mutex before it ends the hold, so a line
//! logged under the lock, by vfsd or by a crate it calls, is sent once the
//! lock is free. A path that ends the process under a lock sends the held
//! lines first (`std::os::seraph::log::send_held`).
//!
//! The worker pool's mutexes are plain `std::sync::Mutex`es: each pairs with
//! a `Condvar`, whose wait takes the bare guard, and no log call is made
//! under one.

use std::ops::{Deref, DerefMut};
use std::os::seraph::log::LogHold;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// A mutex taken with a hold of the thread's log lines (module docs).
pub struct Locked<T>(Mutex<T>);

impl<T> Locked<T>
{
    pub const fn new(value: T) -> Self
    {
        Self(Mutex::new(value))
    }

    /// Take the lock, with a hold of the thread's log lines that ends once
    /// the lock is released. A poisoned lock is taken as it was left
    /// (`PoisonError::into_inner`).
    pub fn lock(&self) -> Held<'_, T>
    {
        let lines = std::os::seraph::log::hold();
        Held {
            guard: self.0.lock().unwrap_or_else(PoisonError::into_inner),
            _lines: lines,
        }
    }
}

/// A [`Locked`] mutex's guard and the hold of the thread's log lines taken
/// with it.
pub struct Held<'a, T>
{
    /// Declared first, so dropped first: the lock is released before the
    /// held lines are sent.
    guard: MutexGuard<'a, T>,
    /// The thread's log lines, held while the lock is.
    _lines: LogHold,
}

impl<T> Deref for Held<'_, T>
{
    type Target = T;

    fn deref(&self) -> &T
    {
        &self.guard
    }
}

impl<T> DerefMut for Held<'_, T>
{
    fn deref_mut(&mut self) -> &mut T
    {
        &mut self.guard
    }
}
