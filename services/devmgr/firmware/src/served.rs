// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/served.rs

//! The drivers the registry serves for one device class, by instance
//! ordinal.
//!
//! Each settle batch with drivers of a class, once it settles, appends those
//! that reported their device ready to the class's [`Served`] list, in spawn
//! (PCI segment, bus, device, function) order: the boot's first, then each
//! later one, of a restart, a hotplug arrival, `BIND_DRIVERS` or a start after a
//! system sleep, at the next ordinals. An ordinal names its driver for the rest
//! of the boot. A served driver that dies or is withdrawn later
//! ([`Served::withdraw`]) leaves a tombstone at its ordinal, so the ordinals
//! after it keep their drivers and a client probing ordinals `0, 1, ...` (vfsd)
//! skips no live disk. A class with one instance at a time (serial, framebuffer,
//! RTC) has at most one live driver, at its last ordinal, behind a tombstone for
//! each instance before it, so a lookup of such a class goes past the ordinals
//! that answer [`Lookup::Withdrawn`] too.

extern crate alloc;

use alloc::collections::TryReserveError;
use alloc::vec::Vec;

/// What an instance ordinal names.
#[derive(Debug, PartialEq, Eq)]
pub enum Lookup<'a, T>
{
    /// A served driver.
    Live(&'a T),
    /// A driver that was served and has since been withdrawn.
    Withdrawn,
    /// Past the last driver the class served.
    Absent,
}

// A lookup holds only a reference, so it copies whatever `T` is; a derive
// would require `T: Copy`.
impl<T> Clone for Lookup<'_, T>
{
    fn clone(&self) -> Self
    {
        *self
    }
}

impl<T> Copy for Lookup<'_, T> {}

/// One ordinal: the driver's device badge, and its record while it is
/// served.
struct Slot<T>
{
    badge: u64,
    driver: Option<T>,
}

/// The served drivers of one class, in ordinal order.
pub struct Served<T>
{
    slots: Vec<Slot<T>>,
    /// The withdrawals under way of its drivers that may be started again.
    returning: usize,
}

impl<T> Default for Served<T>
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl<T> Served<T>
{
    /// A class that serves no driver.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            slots: Vec::new(),
            returning: 0,
        }
    }

    /// Count the withdrawal of a driver taken out that may be started again,
    /// until [`Self::returned`].
    pub const fn returns(&mut self)
    {
        self.returning = self.returning.saturating_add(1);
    }

    /// Such a withdrawal is over, or no start follows it any more.
    pub const fn returned(&mut self)
    {
        self.returning = self.returning.saturating_sub(1);
    }

    /// The withdrawals under way whose drivers may be started again.
    #[must_use]
    pub const fn returning(&self) -> usize
    {
        self.returning
    }

    /// Reserve room for `additional` more drivers, so a settled batch's
    /// drivers are all recorded.
    ///
    /// # Errors
    /// Returns the allocation error when the list cannot grow.
    pub fn try_reserve(&mut self, additional: usize) -> Result<(), TryReserveError>
    {
        self.slots.try_reserve(additional)
    }

    /// Serve `driver`, under its device `badge`, at the next ordinal.
    ///
    /// # Errors
    /// Returns `driver` unrecorded when no room is reserved for it
    /// ([`try_reserve`](Self::try_reserve)).
    pub fn push(&mut self, badge: u64, driver: T) -> Result<(), T>
    {
        if self.slots.len() == self.slots.capacity()
        {
            return Err(driver);
        }
        self.slots.push(Slot {
            badge,
            driver: Some(driver),
        });
        Ok(())
    }

    /// What `ordinal` names.
    #[must_use]
    pub fn get(&self, ordinal: usize) -> Lookup<'_, T>
    {
        match self.slots.get(ordinal)
        {
            Some(Slot {
                driver: Some(d), ..
            }) => Lookup::Live(d),
            Some(Slot { driver: None, .. }) => Lookup::Withdrawn,
            None => Lookup::Absent,
        }
    }

    /// The served driver at `ordinal`, for the caller to change; `None` when
    /// the ordinal is withdrawn or past the last driver.
    pub fn get_mut(&mut self, ordinal: usize) -> Option<&mut T>
    {
        self.slots.get_mut(ordinal).and_then(|s| s.driver.as_mut())
    }

    /// The ordinals the class has served: its served drivers, withdrawn ones
    /// included, so the first ordinal a later driver takes.
    #[must_use]
    pub fn ordinals(&self) -> usize
    {
        self.slots.len()
    }

    /// Whether a driver is served under `badge`, not withdrawn.
    #[must_use]
    pub fn serves(&self, badge: u64) -> bool
    {
        self.find(badge).is_some()
    }

    /// The driver served under `badge`, not withdrawn; `None` when the class
    /// serves none under it.
    #[must_use]
    pub fn find(&self, badge: u64) -> Option<&T>
    {
        self.slots
            .iter()
            .find(|s| s.badge == badge)
            .and_then(|s| s.driver.as_ref())
    }

    /// The drivers served, not withdrawn, each with its badge, in ordinal
    /// order.
    pub fn iter(&self) -> impl Iterator<Item = (u64, &T)>
    {
        self.slots
            .iter()
            .filter_map(|s| s.driver.as_ref().map(|driver| (s.badge, driver)))
    }

    /// The served driver at the lowest ordinal that is not withdrawn, if
    /// any.
    #[must_use]
    pub fn first_live(&self) -> Option<&T>
    {
        self.slots.iter().find_map(|s| s.driver.as_ref())
    }

    /// Withdraw the served driver under `badge`, leaving a tombstone at its
    /// ordinal, and return its record for the caller to release. Returns
    /// `None` when the class serves no driver under `badge`: another class's
    /// badge, or one already withdrawn.
    pub fn withdraw(&mut self, badge: u64) -> Option<T>
    {
        self.slots
            .iter_mut()
            .find(|s| s.badge == badge)
            .and_then(|s| s.driver.take())
    }

    /// Withdraw every served driver `matches` holds for, leaving a tombstone
    /// at each ordinal, and pass each record to `out` for the caller to
    /// release.
    pub fn withdraw_matching(&mut self, mut matches: impl FnMut(&T) -> bool, mut out: impl FnMut(T))
    {
        for slot in &mut self.slots
        {
            if slot.driver.as_ref().is_some_and(&mut matches)
                && let Some(driver) = slot.driver.take()
            {
                out(driver);
            }
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// A class serving `badges`, each recorded as its own badge.
    fn serving(badges: &[u64]) -> Served<u64>
    {
        let mut s = Served::new();
        s.try_reserve(badges.len()).unwrap();
        for &b in badges
        {
            s.push(b, b).unwrap();
        }
        s
    }

    #[test]
    fn ordinals_name_the_drivers_in_push_order()
    {
        let s = serving(&[7, 3, 9]);
        assert_eq!(s.get(0), Lookup::Live(&7));
        assert_eq!(s.get(1), Lookup::Live(&3));
        assert_eq!(s.get(2), Lookup::Live(&9));
        assert_eq!(s.get(3), Lookup::Absent);
    }

    #[test]
    fn withdrawal_leaves_a_tombstone_and_keeps_later_ordinals()
    {
        // The first of three disks dies after it was served: a probe of
        // ordinals 0, 1, 2 still reaches the other two at their ordinals.
        let mut s = serving(&[1, 2, 3]);
        assert_eq!(s.withdraw(1), Some(1));
        assert_eq!(s.get(0), Lookup::Withdrawn);
        assert_eq!(s.get(1), Lookup::Live(&2));
        assert_eq!(s.get(2), Lookup::Live(&3));
        assert_eq!(s.get(3), Lookup::Absent);
        assert_eq!(s.ordinals(), 3);
        assert_eq!(s.first_live(), Some(&2));
        assert_eq!(s.withdraw(2), Some(2));
        assert_eq!(s.withdraw(3), Some(3));
        assert_eq!(s.first_live(), None);
    }

    // Defect caught: a query of a class that waits for a withdrawal already over,
    // or for none while another is under way.
    #[test]
    fn each_returning_driver_is_counted_until_its_withdrawal_is_over()
    {
        let mut s = serving(&[1, 2]);
        s.returns();
        s.returns();
        s.returned();
        assert_eq!(s.returning(), 1);
        s.returned();
        assert_eq!(s.returning(), 0);
    }

    // Defect caught: a sleep that asks a withdrawn driver, or takes the drivers
    // after a withdrawn one for others.
    #[test]
    fn iter_yields_each_live_driver_with_its_badge()
    {
        let mut s = serving(&[7, 3, 9]);
        assert_eq!(s.withdraw(3), Some(3));
        assert_eq!(s.iter().collect::<Vec<_>>(), [(7, &7), (9, &9)]);
    }

    #[test]
    fn a_badge_is_served_until_its_driver_is_withdrawn()
    {
        let mut s = serving(&[1, 2]);
        assert!(s.serves(1) && s.serves(2));
        assert_eq!(s.find(2), Some(&2));
        assert!(!s.serves(3));
        assert_eq!(s.find(3), None);
        s.withdraw(1);
        assert!(!s.serves(1));
        assert_eq!(s.find(1), None);
        assert!(s.serves(2));
    }

    #[test]
    fn withdrawal_of_an_unknown_or_withdrawn_badge_changes_nothing()
    {
        let mut s = serving(&[1, 2]);
        assert_eq!(s.withdraw(5), None);
        assert_eq!(s.withdraw(2), Some(2));
        assert_eq!(s.withdraw(2), None);
        assert_eq!(s.get(0), Lookup::Live(&1));
        assert_eq!(s.get(1), Lookup::Withdrawn);
    }

    #[test]
    fn withdrawing_the_matching_drivers_tombstones_only_them()
    {
        let mut s = serving(&[1, 2, 3, 4]);
        s.withdraw(4);
        let mut out = Vec::new();
        s.withdraw_matching(|&d| d % 2 == 0 || d == 1, |d| out.push(d));
        assert_eq!(out, [1, 2]);
        assert_eq!(s.get(0), Lookup::Withdrawn);
        assert_eq!(s.get(1), Lookup::Withdrawn);
        assert_eq!(s.get(2), Lookup::Live(&3));
    }

    #[test]
    fn only_a_live_ordinal_is_reached_for_a_change()
    {
        let mut s = serving(&[1, 2]);
        s.withdraw(1);
        assert_eq!(s.get_mut(0), None);
        if let Some(d) = s.get_mut(1)
        {
            *d = 20;
        }
        assert_eq!(s.get(1), Lookup::Live(&20));
        assert_eq!(s.get_mut(2), None);
    }

    #[test]
    fn push_refuses_without_reserved_room()
    {
        let mut s: Served<u64> = Served::new();
        assert_eq!(s.push(1, 10), Err(10));
        s.try_reserve(1).unwrap();
        assert_eq!(s.push(1, 10), Ok(()));
        assert_eq!(s.get(0), Lookup::Live(&10));
    }
}
