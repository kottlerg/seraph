// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/compose/src/forwards/mod.rs

//! The admission of the calls a job's requests make to servers the view
//! service does not control (`services/viewd/docs/view.md` § Threads).
//!
//! A call through a forwarded entry waits on its server for up to the view
//! service's call bound, so a wedged server holds every thread that calls
//! it. Two pools bound what a job's calls can hold, each admitting a call
//! before it is made and answering one past its bounds at once, with no
//! call:
//!
//! - [`Forwards`], a launch view's forwards and walks to forwarded entries
//!   on the namespace threads: [`FORWARDS_PER_JOB`] a job, and
//!   [`LAUNCH_FORWARDS_MAX`] in all, so [`LEADER_SHARE`] of the
//!   [`NAMESPACE_THREADS`] never waits on a server a job reached. The
//!   session view's walks are not counted.
//! - [`LaunchWalks`], the walks to a child's working directory outside the
//!   tmpfs trees the jobs threads make for a job's launch: [`WALKS_PER_JOB`] a job, and
//!   [`LAUNCH_WALKS_MAX`] in all, one less than the [`JOB_THREADS`], so one
//!   jobs thread never waits on a server and serves every request that
//!   calls none.
//!
//! Nothing here makes a syscall.

#[cfg(test)]
mod tests;

/// The threads that receive on the view service's namespace endpoint.
pub const NAMESPACE_THREADS: usize = 4;

/// The namespace threads no launch view's call holds: the leader's walks
/// always find one.
pub const LEADER_SHARE: usize = 1;

/// The calls one job's launch views make through forwarded entries at once.
pub const FORWARDS_PER_JOB: usize = 2;

/// The calls every launch view of a session makes through forwarded entries
/// at once.
pub const LAUNCH_FORWARDS_MAX: usize = NAMESPACE_THREADS - LEADER_SHARE;

/// The threads that receive on the jobs endpoint, which every launch view's
/// job badge is minted on.
pub const JOB_THREADS: usize = 3;

/// The walks to a child's working directory the jobs threads make at once:
/// one jobs thread is left that waits on no server.
pub const LAUNCH_WALKS_MAX: usize = JOB_THREADS - 1;

/// The walks to a child's working directory one job's launches make at once.
pub const WALKS_PER_JOB: usize = 1;

const _: () = assert!(LEADER_SHARE >= 1 && FORWARDS_PER_JOB < LAUNCH_FORWARDS_MAX);
const _: () = assert!(LAUNCH_WALKS_MAX >= 1 && WALKS_PER_JOB < LAUNCH_WALKS_MAX);

/// A launch view's calls through forwarded entries in flight.
pub type Forwards = Admissions<LAUNCH_FORWARDS_MAX, FORWARDS_PER_JOB>;

/// The jobs threads' walks to a child's working directory in flight.
pub type LaunchWalks = Admissions<LAUNCH_WALKS_MAX, WALKS_PER_JOB>;

/// Why a call was not admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused
{
    /// Its job has its share of the pool's calls in flight.
    Job,
    /// The pool's calls are all in flight.
    Shared,
}

/// One admitted call, released by [`Admissions::release`].
#[derive(Debug, PartialEq, Eq)]
#[must_use = "an admission is held until it is released"]
pub struct Admitted
{
    slot: usize,
}

/// A pool of at most `MAX` calls in flight, at most `PER_JOB` of one job,
/// each held by its job's serial.
#[derive(Debug)]
pub struct Admissions<const MAX: usize, const PER_JOB: usize>
{
    in_flight: [Option<u32>; MAX],
}

impl<const MAX: usize, const PER_JOB: usize> Default for Admissions<MAX, PER_JOB>
{
    fn default() -> Self
    {
        Self::new()
    }
}

impl<const MAX: usize, const PER_JOB: usize> Admissions<MAX, PER_JOB>
{
    /// No call in flight.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            in_flight: [None; MAX],
        }
    }

    /// Admit a call of the job `job`.
    ///
    /// # Errors
    ///
    /// [`Refused::Job`] when the job has `PER_JOB` calls in flight, else
    /// [`Refused::Shared`] when the pool has `MAX`.
    pub fn admit(&mut self, job: u32) -> Result<Admitted, Refused>
    {
        if self.of_job(job) >= PER_JOB
        {
            return Err(Refused::Job);
        }
        let (slot, free) = self
            .in_flight
            .iter_mut()
            .enumerate()
            .find(|(_, held)| held.is_none())
            .ok_or(Refused::Shared)?;
        *free = Some(job);
        Ok(Admitted { slot })
    }

    /// Whether [`Self::admit`] would admit a call of the job `job` now: a
    /// check that holds nothing, made before work the admission's refusal
    /// would waste.
    #[must_use]
    pub fn admits(&self, job: u32) -> bool
    {
        self.of_job(job) < PER_JOB && self.in_flight() < MAX
    }

    /// End the call `admitted`.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "taking the admission by value ends it: a call released once cannot be released \
                  again to free another call's slot"
    )]
    pub fn release(&mut self, admitted: Admitted)
    {
        let Admitted { slot } = admitted;
        if let Some(held) = self.in_flight.get_mut(slot)
        {
            *held = None;
        }
    }

    /// The calls of the job `job` in flight.
    #[must_use]
    pub fn of_job(&self, job: u32) -> usize
    {
        self.in_flight
            .iter()
            .filter(|held| **held == Some(job))
            .count()
    }

    /// The calls in flight.
    #[must_use]
    pub fn in_flight(&self) -> usize
    {
        self.in_flight.iter().filter(|held| held.is_some()).count()
    }
}
