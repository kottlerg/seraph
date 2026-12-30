// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/firmware/src/waits.rs

//! The admission of the registry requests that hold a worker while they wait
//! (`services/devmgr/docs/responsibilities.md` § Registry Workers): an acpid
//! request, for the control thread's answer, and a query whose answer a job
//! can still change, for that job; and a step of a system sleep's device phase,
//! for the control thread to take it.
//!
//! A caller stays bound to the worker that received its request until that
//! worker replies, so a waiting request holds one. [`Waits`] counts them, in
//! all and per badge, and a request past either bound is refused with
//! `ipc::devmgr_errors::BUSY`, which its client retries: one worker is always
//! left for the requests that are answered at once.
//!
//! A query that would find no driver of its class also waits for a withdrawal
//! after which one may be started again, whose length the withdrawn driver
//! chose, so at most [`WITHDRAWAL_WAIT`] ([`query_wait`]).
//!
//! A query of a driver withdrawn for a sleep waits until the phase is over, and
//! the phase needs the workers to get there: a step has a place of its own, and
//! the queries leave one to acpid, whose requests the way into the sleep makes.

use core::time::Duration;

use ipc::devmgr_labels::ACPI_CALLERS;

use crate::withdrawal::WITHDRAWAL_WAIT;

/// The registry's worker count: a concurrency setting, which bounds no
/// capacity (callers beyond it queue on the registry endpoint).
pub const REGISTRY_WORKERS: usize = 5;

/// The most requests that may hold a worker while they wait, beside a step of
/// the device phase: every worker but that step's and one.
pub const MAX_WAITS: usize = REGISTRY_WORKERS - 2;

/// The most of them that may be queries.
pub const MAX_QUERY_WAITS: usize = MAX_WAITS - 1;

/// The most requests of one badge that may hold a worker while they wait: as
/// many as an honest acpid has threads that call devmgr.
pub const MAX_WAITS_PER_BADGE: usize = ACPI_CALLERS;

// One badge never takes every place, so another client's request can wait
// beside it.
const _: () = assert!(MAX_WAITS_PER_BADGE < MAX_WAITS);

/// What a query that would find no driver of its class does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryWait
{
    /// Answer that there is none.
    Answer,
    /// Wait for a job to be done.
    Job,
    /// Wait this long for a withdrawal to be over.
    Withdrawal(Duration),
}

/// What such a query does while `jobs` jobs are not done and `returning`
/// drivers of its class that may be started again are being withdrawn
/// ([`crate::served::Served::returning`]), having waited `waited` for
/// withdrawals alone. A job ends in a bounded time. How long a withdrawal takes
/// is its driver's choice, so past [`WITHDRAWAL_WAIT`] in all the query is
/// answered, and a later start signals the class's watchers.
#[must_use]
pub const fn query_wait(jobs: usize, returning: usize, waited: Duration) -> QueryWait
{
    if jobs > 0
    {
        return QueryWait::Job;
    }
    match WITHDRAWAL_WAIT.checked_sub(waited)
    {
        Some(left) if returning > 0 && !left.is_zero() => QueryWait::Withdrawal(left),
        _ => QueryWait::Answer,
    }
}

/// A request that waits, by what it waits for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind
{
    /// The control thread's answer to acpid.
    Acpi,
    /// The jobs that can change a query's answer.
    Query,
}

/// The requests that hold a worker while they wait, each by its badge.
pub struct Waits
{
    held: [Option<(u64, Kind)>; MAX_WAITS],
    /// A step of the device phase waits.
    step: bool,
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
            step: false,
            places: MAX_WAITS,
        }
    }

    /// Bound the waiting requests to those `running` workers can hold with
    /// one worker left beside a step's, at least one: with a single worker a
    /// request that waits holds it, since refusing every such request would
    /// leave acpid unserved for the boot.
    pub fn set_workers(&mut self, running: usize)
    {
        self.places = running.saturating_sub(2).clamp(1, MAX_WAITS);
    }

    /// Take a place for a request of `badge` that waits for `kind`, which
    /// [`Self::leave`] gives back. Returns `false`, and takes none, when
    /// [`MAX_WAITS_PER_BADGE`] requests of `badge` hold one, no place is free,
    /// or a query would take the last that queries leave
    /// ([`MAX_QUERY_WAITS`]).
    #[must_use]
    pub fn enter(&mut self, badge: u64, kind: Kind) -> bool
    {
        let held = self.held.iter().flatten();
        let queries = held.clone().filter(|&&(_, k)| k == Kind::Query).count();
        if held.clone().count() >= self.places
            || held.filter(|&&(b, _)| b == badge).count() >= MAX_WAITS_PER_BADGE
            || kind == Kind::Query && queries >= self.query_places()
        {
            return false;
        }
        let Some(place) = self.held.iter_mut().find(|place| place.is_none())
        else
        {
            return false;
        };
        *place = Some((badge, kind));
        true
    }

    /// How many places queries may hold: all but one, and the only one.
    fn query_places(&self) -> usize
    {
        self.places.saturating_sub(1).max(1)
    }

    /// Give back a place [`Self::enter`] took for a request of `badge` that
    /// waited for `kind`.
    pub fn leave(&mut self, badge: u64, kind: Kind)
    {
        let held = Some((badge, kind));
        if let Some(place) = self.held.iter_mut().find(|place| **place == held)
        {
            *place = None;
        }
    }

    /// Take the one place of a step of the device phase, which
    /// [`Self::leave_step`] gives back; `false` while another step holds it.
    #[must_use]
    pub fn enter_step(&mut self) -> bool
    {
        !core::mem::replace(&mut self.step, true)
    }

    /// Give the step's place back.
    pub fn leave_step(&mut self)
    {
        self.step = false;
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// How many of 64 badges' requests that wait for `kind` are admitted.
    fn admitted(waits: &mut Waits, kind: Kind) -> usize
    {
        (0..64u64).filter(|&badge| waits.enter(badge, kind)).count()
    }

    #[test]
    fn one_badge_takes_its_share_and_leaves_a_place_for_another()
    {
        let mut waits = Waits::new();
        for _ in 0..MAX_WAITS_PER_BADGE
        {
            assert!(waits.enter(7, Kind::Acpi));
        }
        assert!(!waits.enter(7, Kind::Acpi), "past the badge's share");
        assert!(waits.enter(8, Kind::Query), "another badge still waits");
    }

    // Defect caught: a query held as long as a withdrawn driver chose, or one
    // answered while a job may still start a driver.
    #[test]
    fn a_query_waits_for_a_withdrawal_only_so_long_and_for_every_job()
    {
        let past = WITHDRAWAL_WAIT + Duration::from_secs(1);
        assert_eq!(query_wait(0, 0, Duration::ZERO), QueryWait::Answer);
        assert_eq!(
            query_wait(0, 1, Duration::ZERO),
            QueryWait::Withdrawal(WITHDRAWAL_WAIT)
        );
        assert_eq!(
            query_wait(0, 2, Duration::from_secs(9)),
            QueryWait::Withdrawal(Duration::from_secs(1))
        );
        for waited in [WITHDRAWAL_WAIT, past]
        {
            assert_eq!(query_wait(0, 1, waited), QueryWait::Answer);
            assert_eq!(query_wait(1, 1, waited), QueryWait::Job);
        }
    }

    // Defect caught: a step of the phase with no worker to receive it, or none
    // left for the requests answered at once.
    #[test]
    fn every_request_that_waits_and_a_step_leave_one_worker()
    {
        let mut waits = Waits::new();
        let taken = admitted(&mut waits, Kind::Acpi);
        assert!(waits.enter_step());
        assert!(!waits.enter_step(), "one step at a time");
        assert_eq!(taken + 1, REGISTRY_WORKERS - 1);
        waits.leave_step();
        assert!(waits.enter_step());
        waits.leave(0, Kind::Acpi);
        assert!(waits.enter(99, Kind::Acpi), "a place given back is taken");
        assert!(!waits.enter(100, Kind::Acpi));
    }

    // Defect caught: the queries of withdrawn drivers, which wait until the
    // phase is over, holding every place acpid needs to take the machine down.
    #[test]
    fn queries_leave_a_place_to_acpid()
    {
        let mut waits = Waits::new();
        assert_eq!(admitted(&mut waits, Kind::Query), MAX_QUERY_WAITS);
        assert!(waits.enter(99, Kind::Acpi));
        assert!(!waits.enter(100, Kind::Acpi));
    }

    #[test]
    fn a_refused_request_and_an_unknown_badge_change_no_count()
    {
        let mut waits = Waits::new();
        assert!(waits.enter(1, Kind::Acpi));
        assert!(waits.enter(1, Kind::Query));
        assert!(!waits.enter(1, Kind::Acpi));
        waits.leave(2, Kind::Acpi);
        assert!(!waits.enter(1, Kind::Acpi), "another badge's leave");
        waits.leave(1, Kind::Acpi);
        assert!(waits.enter(1, Kind::Acpi));
    }

    #[test]
    fn fewer_workers_leave_fewer_places_but_never_none()
    {
        for (running, places, queries) in [
            (5, 3, 2),
            (4, 2, 1),
            (3, 1, 1),
            (2, 1, 1),
            (1, 1, 1),
            (0, 1, 1),
            (usize::MAX, 3, 2),
        ]
        {
            for (kind, most) in [(Kind::Acpi, places), (Kind::Query, queries)]
            {
                let mut waits = Waits::new();
                waits.set_workers(running);
                assert_eq!(
                    admitted(&mut waits, kind),
                    most,
                    "{kind:?}, {running} workers"
                );
            }
        }
    }
}
