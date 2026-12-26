// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/waits.rs

//! The admission of the registry requests that hold a worker while they wait
//! (`services/devmgr/docs/responsibilities.md` § Registry Workers): an acpid
//! request, for the control thread's answer, and a query whose answer a job
//! can still change, for that job.
//!
//! A caller stays bound to the worker that received its request until that
//! worker replies, so a waiting request holds one. [`Waits`] counts them, in
//! all and per badge, and a request past either bound is refused with
//! `ipc::devmgr_errors::BUSY`, which its client retries: one worker is always
//! left for the requests that are answered at once.

use ipc::devmgr_labels::ACPI_CALLERS;

/// The registry's worker count: a concurrency setting, which bounds no
/// capacity (callers beyond it queue on the registry endpoint).
pub const REGISTRY_WORKERS: usize = 4;

/// The most requests that may hold a worker while they wait, in all: every
/// worker but one.
pub const MAX_WAITS: usize = REGISTRY_WORKERS - 1;

/// The most requests of one badge that may hold a worker while they wait: as
/// many as an honest acpid has threads that call devmgr.
pub const MAX_WAITS_PER_BADGE: usize = ACPI_CALLERS;

// One badge never takes every place, so another client's request can wait
// beside it.
const _: () = assert!(MAX_WAITS_PER_BADGE < MAX_WAITS);

/// The requests that hold a worker while they wait, each by its badge.
pub struct Waits
{
    held: [Option<u64>; MAX_WAITS],
    /// The places the workers that run leave: [`MAX_WAITS`] with all of them.
    places: usize,
}

impl Default for Waits
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl Waits
{
    /// No request waiting, for a registry with all its workers.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            held: [None; MAX_WAITS],
            places: MAX_WAITS,
        }
    }

    /// Bound the waiting requests to those `running` workers can hold with
    /// one worker left, at least one: with a single worker a request that
    /// waits holds it, since refusing every such request would leave acpid
    /// unserved for the boot.
    pub fn set_workers(&mut self, running: usize)
    {
        self.places = running.saturating_sub(1).clamp(1, MAX_WAITS);
    }

    /// Take a place for a request of `badge`, which [`Self::leave`] gives
    /// back. Returns `false`, and takes none, when [`MAX_WAITS_PER_BADGE`]
    /// requests of `badge` hold one or no place is free.
    #[must_use]
    pub fn enter(&mut self, badge: u64) -> bool
    {
        let held = self.held.iter().flatten();
        if held.clone().count() >= self.places
            || held.filter(|&&b| b == badge).count() >= MAX_WAITS_PER_BADGE
        {
            return false;
        }
        let Some(place) = self.held.iter_mut().find(|place| place.is_none())
        else
        {
            return false;
        };
        *place = Some(badge);
        true
    }

    /// Give back a place [`Self::enter`] took for a request of `badge`.
    pub fn leave(&mut self, badge: u64)
    {
        if let Some(place) = self.held.iter_mut().find(|place| **place == Some(badge))
        {
            *place = None;
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    #[test]
    fn one_badge_takes_its_share_and_leaves_a_place_for_another()
    {
        let mut waits = Waits::new();
        for _ in 0..MAX_WAITS_PER_BADGE
        {
            assert!(waits.enter(7));
        }
        assert!(!waits.enter(7), "past the badge's share");
        assert!(waits.enter(8), "another badge still waits");
    }

    #[test]
    fn every_badge_together_leaves_one_worker()
    {
        let mut waits = Waits::new();
        let admitted = (0..64u64).filter(|&badge| waits.enter(badge)).count();
        assert_eq!(admitted, REGISTRY_WORKERS - 1);
        waits.leave(0);
        assert!(waits.enter(99), "a place given back is taken again");
        assert!(!waits.enter(100));
    }

    #[test]
    fn a_refused_request_and_an_unknown_badge_change_no_count()
    {
        let mut waits = Waits::new();
        assert!(waits.enter(1));
        assert!(waits.enter(1));
        assert!(!waits.enter(1));
        waits.leave(2);
        assert!(!waits.enter(1), "another badge's leave frees nothing");
        waits.leave(1);
        assert!(waits.enter(1));
    }

    #[test]
    fn fewer_workers_leave_fewer_places_but_never_none()
    {
        for (running, places) in [(4, 3), (3, 2), (2, 1), (1, 1), (0, 1), (usize::MAX, 3)]
        {
            let mut waits = Waits::new();
            waits.set_workers(running);
            let admitted = (0..64u64).filter(|&badge| waits.enter(badge)).count();
            assert_eq!(admitted, places, "{running} workers");
        }
    }
}
