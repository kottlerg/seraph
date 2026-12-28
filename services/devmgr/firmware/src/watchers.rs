// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/watchers.rs

//! The watchers of one device class: the Notification caps devmgr signals
//! when the class gains a served driver or one is withdrawn
//! (`devmgr_labels::WATCH_CLASS`,
//! [docs/driver-binding.md](../../../../docs/driver-binding.md) § Device
//! Classes).
//!
//! A class holds at most [`MAX_CLASS_WATCHERS`], and at most
//! [`MAX_HOLDER_WATCHES`] of them for one holder of a class SEND, the client
//! its badge names (`devmgr_labels::class_badge`), so no client takes the
//! places of the others. The list holds cap handles only and makes no
//! syscall: the caller tells it which watchers are gone, and releases the cap
//! of each one it drops.

extern crate alloc;

use alloc::collections::TryReserveError;
use alloc::vec::Vec;

pub use ipc::devmgr_labels::{MAX_CLASS_WATCHERS, MAX_HOLDER_WATCHES};

/// Why [`Watchers::add`] refused a watcher.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatchError
{
    /// The class holds [`MAX_CLASS_WATCHERS`] watchers, or
    /// [`MAX_HOLDER_WATCHES`] of the holder, none of which is gone.
    Full,
    /// There is room, and the list cannot grow: an allocation failed.
    NoMemory,
    /// The class slot names no class ([`crate::classes::Classes::watch`]).
    NoClass,
}

impl WatchError
{
    /// The `devmgr_errors` code `WATCH_CLASS` answers.
    #[must_use]
    pub const fn code(self) -> u64
    {
        match self
        {
            Self::Full => ipc::devmgr_errors::WATCHERS_FULL,
            Self::NoMemory => ipc::devmgr_errors::OUT_OF_RESOURCES,
            Self::NoClass => ipc::devmgr_errors::UNAUTHORIZED,
        }
    }
}

/// One watch: the holder of the class SEND it was registered on, and its
/// Notification cap.
struct Watcher
{
    holder: u32,
    cap: u64,
}

/// The watchers of one class, in registration order.
#[derive(Default)]
pub struct Watchers
{
    list: Vec<Watcher>,
}

impl Watchers
{
    /// A class no one watches.
    #[must_use]
    pub const fn new() -> Self
    {
        Self { list: Vec::new() }
    }

    /// Whether `holder` can have one more watch: it has fewer than
    /// [`MAX_HOLDER_WATCHES`], and the class fewer than
    /// [`MAX_CLASS_WATCHERS`].
    fn has_room(&self, holder: u32) -> bool
    {
        let held = self.list.iter().filter(|w| w.holder == holder).count();
        held < MAX_HOLDER_WATCHES && self.list.len() < MAX_CLASS_WATCHERS
    }

    /// Add the watcher `cap` of `holder`. When the holder or the class is at
    /// its bound, first drop each watcher `gone` holds for, which releases its
    /// cap.
    ///
    /// # Errors
    /// [`WatchError::Full`] when no room is left, [`WatchError::NoMemory`]
    /// when the list cannot grow; `cap` is not recorded and stays the
    /// caller's.
    pub fn add(
        &mut self,
        holder: u32,
        cap: u64,
        gone: impl FnMut(u64) -> bool,
    ) -> Result<(), WatchError>
    {
        self.add_reserving(holder, cap, gone, |list| list.try_reserve(1))
    }

    /// [`Self::add`], growing the list with `reserve`.
    fn add_reserving<R>(
        &mut self,
        holder: u32,
        cap: u64,
        gone: impl FnMut(u64) -> bool,
        reserve: R,
    ) -> Result<(), WatchError>
    where
        R: FnOnce(&mut Vec<Watcher>) -> Result<(), TryReserveError>,
    {
        if !self.has_room(holder)
        {
            self.drop_gone(gone);
        }
        if !self.has_room(holder)
        {
            return Err(WatchError::Full);
        }
        reserve(&mut self.list).map_err(|_| WatchError::NoMemory)?;
        self.list.push(Watcher { holder, cap });
        Ok(())
    }

    /// Visit every watcher: `signal` signals one and returns whether it
    /// stays, or releases one that is gone and returns `false`, which drops
    /// it.
    pub fn signal(&mut self, mut signal: impl FnMut(u64) -> bool)
    {
        self.list.retain(|w| signal(w.cap));
    }

    /// Drop each watcher `gone` holds for, which releases its cap.
    pub fn drop_gone(&mut self, mut gone: impl FnMut(u64) -> bool)
    {
        self.list.retain(|w| !gone(w.cap));
    }

    /// The watchers held.
    #[must_use]
    pub fn len(&self) -> usize
    {
        self.list.len()
    }

    /// Whether no one watches the class.
    #[must_use]
    pub fn is_empty(&self) -> bool
    {
        self.list.is_empty()
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// A class at its bound, one watch for each of the holders 1, 2, ..., the
    /// cap of each its holder's number.
    fn filled() -> Watchers
    {
        let mut w = Watchers::new();
        for (holder, cap) in (1..).zip(1..=MAX_CLASS_WATCHERS as u64)
        {
            assert_eq!(
                w.add(holder, cap, |_| panic!("no sweep below the bounds")),
                Ok(())
            );
        }
        w
    }

    // Defect caught: one holder of a class SEND that takes every watch of the
    // class, so its other consumers are refused for as long as it lives.
    #[test]
    fn a_holder_at_its_share_is_refused_and_leaves_room_for_another()
    {
        let mut w = Watchers::new();
        for cap in 1..=MAX_HOLDER_WATCHES as u64
        {
            assert_eq!(
                w.add(1, cap, |_| panic!("no sweep below the share")),
                Ok(())
            );
        }
        assert_eq!(w.add(1, 50, |_| false), Err(WatchError::Full));
        assert_eq!(w.len(), MAX_HOLDER_WATCHES);
        assert_eq!(w.add(2, 51, |_| panic!("no sweep below the share")), Ok(()));
        // A watch of the holder's found gone makes room in its share.
        assert_eq!(w.add(1, 52, |cap| cap == 1), Ok(()));
        assert_eq!(w.add(1, 53, |_| false), Err(WatchError::Full));
    }

    #[test]
    fn a_registration_past_the_bound_is_refused_while_every_watcher_lives()
    {
        let mut w = filled();
        let mut asked = 0;
        assert_eq!(
            w.add(100, 100, |_| {
                asked += 1;
                false
            }),
            Err(WatchError::Full)
        );
        assert_eq!(asked, MAX_CLASS_WATCHERS);
        assert_eq!(w.len(), MAX_CLASS_WATCHERS);
    }

    // Defect caught: a list that cannot grow answered as a class at its
    // bound, which a client waiting for a device takes as final.
    #[test]
    fn a_list_that_cannot_grow_is_told_apart_from_a_full_class()
    {
        let refuse = |list: &mut Vec<Watcher>| list.try_reserve(usize::MAX);
        let mut w = Watchers::new();
        let refused = w.add_reserving(1, 10, |_| false, refuse).unwrap_err();
        assert_eq!(refused, WatchError::NoMemory);
        assert_eq!(refused.code(), ipc::devmgr_errors::OUT_OF_RESOURCES);
        assert!(w.is_empty());
        let mut full = filled();
        let refused = full.add_reserving(100, 100, |_| false, refuse).unwrap_err();
        assert_eq!(refused.code(), ipc::devmgr_errors::WATCHERS_FULL);
        assert_eq!(full.len(), MAX_CLASS_WATCHERS);
    }

    #[test]
    fn a_full_class_drops_its_gone_watchers_to_admit_one()
    {
        let mut w = filled();
        let mut released = Vec::new();
        assert_eq!(
            w.add(100, 100, |cap| {
                let gone = cap % 2 == 0;
                if gone
                {
                    released.push(cap);
                }
                gone
            }),
            Ok(())
        );
        assert_eq!(released, [2, 4, 6, 8]);
        let mut held = Vec::new();
        w.signal(|cap| {
            held.push(cap);
            true
        });
        assert_eq!(held, [1, 3, 5, 7, 100]);
    }

    #[test]
    fn a_signal_drops_the_watchers_it_finds_gone()
    {
        let mut w = Watchers::new();
        for (holder, cap) in [(1, 10), (1, 11), (2, 12)]
        {
            w.add(holder, cap, |_| false).unwrap();
        }
        let mut signalled = Vec::new();
        w.signal(|cap| {
            signalled.push(cap);
            cap != 11
        });
        assert_eq!(signalled, [10, 11, 12]);
        assert_eq!(w.len(), 2);
        w.drop_gone(|cap| cap == 10);
        assert_eq!(w.len(), 1);
        w.drop_gone(|_| true);
        assert!(w.is_empty());
    }
}
