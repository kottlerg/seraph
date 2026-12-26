// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/compose/src/jobs/mod.rs

//! The jobs and launch views a view service holds, and what ends each
//! (`services/viewd/docs/launch.md` § Lifetimes).
//!
//! [`Table`] holds each job and each launch view with what the view service
//! keeps of it, a value of the caller's, and counts the processes a view is
//! installed on, or held for (`Lifetime`). Every change that ends one takes
//! it out of the table and hands it back in the same call: under the caller's
//! lock, no process joins a view between the count that ends it and its
//! removal, and the caller revokes what it was handed once the lock is
//! dropped.
//!
//! A process takes a [`Place`] before its install: one of the observers bound
//! on the event queue procmgr posts the ends to. A place is given back when
//! its observer was not bound ([`Table::failed`]), and otherwise when the
//! observer's end is received ([`Table::ended`]), whether its view lives or not:
//! one whose view was freed first, as a launch's refused after its bind, is
//! posted its end all the same. procmgr posts such an observer its end alone,
//! one entry in its life (services/procmgr/docs/ipc-interface.md § Label 44),
//! so a queue with an entry for each place never refuses a post.
//!
//! The places are the jobs': each job holds at most its share, live processes
//! and refused launches together, and a job starts only while the queue has a
//! whole share left for it beside those of the jobs held and the places jobs
//! that ended left behind ([`Table::start`]). A job at its share is refused
//! alone: every other job, and the next one the leader starts, still has its
//! own. A view holds a place for its process, but for the view of a job's first
//! process once that process ended, so a job's share bounds its views too, to
//! one more.
//!
//! A view's serial names it in a node id, a job badge and an observer's tag, so
//! the serial of a view that a process was, or may have been, given is never
//! reused. That of a launch refused before its observer was bound is: no process
//! holds a cap naming it and no end is posted for it ([`Table::failed`]). Each
//! job is guaranteed [`VIEWS_GUARANTEED`] serials, and takes more only while
//! they leave that many for each of the jobs a session holds, so no job's
//! launches spend the serials of the others.
//!
//! Nothing here makes a syscall.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

#[cfg(test)]
mod tests;

/// The bits of a job's or a launch view's serial: a job badge's identity is
/// the job's serial, then its view's, and a node id the view's serial, then
/// its node.
pub const SERIAL_BITS: u32 = 24;

/// Jobs the view service holds at once (docs/limits.md).
pub const JOBS_MAX: usize = 16;

/// A job's share of the places: the processes the view service observes for
/// it at once, each a launched or a same-app child under one of its launch
/// views (docs/limits.md).
pub const PROCESSES_PER_JOB: u32 = 96;

/// Entries the event queue holds, and the places a session has: the
/// observers bound on the queue, or held for a bind, whose end the view
/// service has not received (docs/limits.md).
pub const EVENTS: u32 = 2048;

// Every job held has its share, and as many places again are left for those
// of jobs that ended before their observers did: at least one share.
const _: () = assert!(EVENTS as usize >= (JOBS_MAX + 1) * PROCESSES_PER_JOB as usize);

/// The launch views each job may launch in its life, whatever the other jobs
/// launch: a job past them takes a serial only while more than as many for
/// each of [`JOBS_MAX`] jobs are left (docs/limits.md).
pub const VIEWS_GUARANTEED: u32 = 1 << 16;

const _: () = assert!((JOBS_MAX as u64) * (VIEWS_GUARANTEED as u64) < 1 << SERIAL_BITS);

/// What bounds a [`Table`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds
{
    /// Jobs held at once.
    pub jobs: usize,
    /// Places one job takes at once.
    pub share: u32,
    /// Places taken at once: the event queue's entries.
    pub places: u32,
    /// The last serial of a job, and of a launch view.
    pub serials: u32,
    /// The launch views each job is guaranteed.
    pub guaranteed: u32,
}

impl Bounds
{
    /// A session's.
    pub const SESSION: Self = Self {
        jobs: JOBS_MAX,
        share: PROCESSES_PER_JOB,
        places: EVENTS,
        serials: (1 << SERIAL_BITS) - 1,
        guaranteed: VIEWS_GUARANTEED,
    };
}

impl Bounds
{
    /// The view serials kept for the jobs still within their guarantee.
    fn reserve(&self) -> u32
    {
        u32::try_from(self.jobs)
            .unwrap_or(u32::MAX)
            .saturating_mul(self.guaranteed)
    }
}

/// The identity of a job badge of the job `job` and the view `view`, 0 for the
/// session view, the leader's.
#[must_use]
pub fn identity(job: u32, view: u32) -> u64
{
    (u64::from(job) << SERIAL_BITS) | u64::from(view)
}

/// The job and the view a job badge's `identity` names.
#[must_use]
pub fn names(identity: u64) -> (u32, u32)
{
    let mask = (1u64 << SERIAL_BITS) - 1;
    let serial = |bits: u64| u32::try_from(bits & mask).unwrap_or(u32::MAX);
    (serial(identity >> SERIAL_BITS), serial(identity))
}

/// What ends a launch view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ends
{
    /// Its job's end: the view of a job's first process, which procmgr
    /// observes through its job.
    WithJob,
    /// The end of its last process.
    WithProcess,
}

/// The end procmgr posted to a launch view's observers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Posted
{
    /// A job's end (`OBSERVE_CAUSE_JOB_ENDED`), posted to the view of the
    /// job's first process.
    JobEnded,
    /// One observed process's end.
    ProcessEnded,
}

/// The bit of an observer's correlator, above every [`identity`], that marks a
/// same-app child's (`INHERIT_VIEW`): procmgr binds a child's observer to
/// its job when the child is a job's first process, and that job is not
/// necessarily its view's, so an end posted to it, a job's end included, is
/// one process's ([`posted`]). Only the observer of a job's first process,
/// which `LAUNCH_VIEW` binds, frees a job.
const INHERITED: u64 = 1 << (2 * SERIAL_BITS);

/// How a child came under a launch view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Joined
{
    /// `LAUNCH_VIEW`, the view composed for it.
    Launched,
    /// `INHERIT_VIEW`, a same-app child under its creator's view.
    Inherited,
}

/// The job and the launch view a post tagged `tag` is for, and the end it is,
/// of `cause` as procmgr's cause reads: an end posted to a same-app child's
/// observer ([`INHERITED`]) is one process's.
fn posted(tag: u64, cause: Posted) -> (u32, u32, Posted)
{
    let (job, view) = names(tag);
    let end = if tag & INHERITED == 0
    {
        cause
    }
    else
    {
        Posted::ProcessEnded
    };
    (job, view, end)
}

/// What an end frees.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Freed
{
    /// Nothing: the view still has a process, or it ends with its job.
    Nothing,
    /// The view.
    View,
    /// The view's job, and every view in it.
    Job,
}

/// The processes a launch view is installed on, or held for, that have not
/// ended, and what ends it: the process it was launched for, and each
/// same-app child installed under it (`INHERIT_VIEW`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Lifetime
{
    ends: Ends,
    processes: u32,
}

impl Lifetime
{
    /// The view of one launched process, ended at `ends`.
    const fn launched(ends: Ends) -> Self
    {
        Self { ends, processes: 1 }
    }

    /// One more process is installed under the view.
    const fn inherit(&mut self)
    {
        self.processes = self.processes.saturating_add(1);
    }

    /// A process of the view ended, or one held for it is known never to be
    /// observed: the view of a job's first process lives on until its job
    /// ends, and any other is freed with its last process.
    const fn left(&mut self) -> Freed
    {
        self.processes = self.processes.saturating_sub(1);
        match self.ends
        {
            Ends::WithProcess if self.processes == 0 => Freed::View,
            Ends::WithProcess | Ends::WithJob => Freed::Nothing,
        }
    }

    /// procmgr posted an end to the view's observers: the job's end, posted
    /// to the view of the job's first process, frees the job, and any other
    /// is one process's ([`Self::left`]).
    const fn ended(&mut self, posted: Posted) -> Freed
    {
        match (self.ends, posted)
        {
            (Ends::WithJob, Posted::JobEnded) => Freed::Job,
            (Ends::WithJob | Ends::WithProcess, Posted::ProcessEnded)
            | (Ends::WithProcess, Posted::JobEnded) => self.left(),
        }
    }
}

/// The place of one process about to be installed under a launch view, from
/// [`Table::launch`] or [`Table::join`]: given up once, by [`Table::installed`] or
/// [`Table::failed`].
#[derive(Debug, PartialEq, Eq)]
#[must_use = "a place is held until its install's outcome is told"]
pub struct Place
{
    job: u32,
    view: u32,
    joined: Joined,
}

impl Place
{
    /// The serial of the launch view.
    #[must_use]
    pub const fn view(&self) -> u32
    {
        self.view
    }

    /// The correlator of the process's observer: the [`identity`] of its job
    /// and view, with [`INHERITED`] for a same-app child.
    #[must_use]
    pub fn correlator(&self) -> u64
    {
        let identity = identity(self.job, self.view);
        match self.joined
        {
            Joined::Launched => identity,
            Joined::Inherited => identity | INHERITED,
        }
    }
}

/// How the bind of an observer a place was held for ended, when its install
/// failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Bind
{
    /// procmgr refused the bind, or the call was never made: no end is
    /// posted.
    Refused,
    /// procmgr bound the observer, or the call failed after it may have
    /// reached procmgr, which then posts the end: no call tells which, so
    /// the place is kept, for the session when procmgr did not bind it.
    Bound,
}

/// Why a job, a launch view or a process was not admitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused<E>
{
    /// No such job is held, or no such view of it.
    Stale,
    /// A bound is reached.
    Limit,
    /// The caller could not make what it keeps.
    Make(E),
}

/// What an end took out of the table.
#[derive(Debug, PartialEq, Eq)]
pub enum Ended<J, V>
{
    /// Nothing.
    Nothing,
    /// One launch view.
    View(Gone<V>),
    /// A job, by its serial, and every launch view in it.
    Job(u32, J, Vec<V>),
}

/// A launch view taken out of the table.
#[derive(Debug, PartialEq, Eq)]
pub struct Gone<V>
{
    /// Its job's serial.
    pub job: u32,
    /// Its serial.
    pub view: u32,
    /// What the caller kept of it.
    pub kept: V,
}

/// A job held.
#[derive(Debug)]
struct Job<J>
{
    kept: J,
    /// Whether its first process was launched.
    launched: bool,
    /// The places it holds, of its share.
    places: u32,
    /// The serials its launch views took and did not give back.
    serials: u32,
}

/// A launch view held.
#[derive(Debug)]
struct View<V>
{
    kept: V,
    job: u32,
    lifetime: Lifetime,
}

/// The jobs and launch views of a session, `J` what the caller keeps of a
/// job and `V` of a view. A job's serial is never reused, nor a view's that a
/// process was given, so an end or a cap of one no longer held names nothing.
#[derive(Debug)]
pub struct Table<J, V>
{
    bounds: Bounds,
    jobs: BTreeMap<u32, Job<J>>,
    views: BTreeMap<u32, View<V>>,
    next_job: u32,
    next_view: u32,
    /// The serials below `next_view` given back, taken before it is: at most
    /// one for each launch refused at once.
    given_back: Vec<u32>,
    /// The places the jobs that ended left taken: those of the observers
    /// whose end is not received.
    left: u32,
}

impl<J, V> Table<J, V>
{
    /// No job and no launch view, within `bounds`.
    #[must_use]
    pub const fn new(bounds: Bounds) -> Self
    {
        Self {
            bounds,
            jobs: BTreeMap::new(),
            views: BTreeMap::new(),
            next_job: 1,
            next_view: 1,
            given_back: Vec::new(),
            left: 0,
        }
    }

    /// Start a job, `make` making what is kept of it from its serial, and
    /// what the call returns.
    ///
    /// # Errors
    ///
    /// [`Refused::Limit`] past a bound, or when the places the ended jobs left
    /// taken leave no share for one more job beside those held, and what `make` fails with; nothing
    /// is held then.
    pub fn start<T, E>(
        &mut self,
        make: impl FnOnce(u32) -> Result<(J, T), E>,
    ) -> Result<T, Refused<E>>
    {
        let serial = self.next_job;
        if self.jobs.len() >= self.bounds.jobs
            || serial > self.bounds.serials
            || !self.has_a_share()
        {
            return Err(Refused::Limit);
        }
        let (kept, beside) = make(serial).map_err(Refused::Make)?;
        self.next_job = serial.saturating_add(1);
        self.jobs.insert(
            serial,
            Job {
                kept,
                launched: false,
                places: 0,
                serials: 0,
            },
        );
        Ok(beside)
    }

    /// Hold a launch view in the job `job`, freed at `ends`, for the process
    /// it is composed for, `make` making what is kept of it from its serial:
    /// the process's place, and what `make` returns beside.
    ///
    /// # Errors
    ///
    /// [`Refused::Stale`] when the job is not held, [`Refused::Limit`] when it
    /// holds its share of the places or no serial is left for it, and what `make` fails with; nothing is held then.
    pub fn launch<T, E>(
        &mut self,
        job: u32,
        ends: Ends,
        make: impl FnOnce(u32) -> Result<(V, T), E>,
    ) -> Result<(Place, T), Refused<E>>
    {
        let left = self.serials_left();
        let holder = self.jobs.get_mut(&job).ok_or(Refused::Stale)?;
        let guaranteed = holder.serials < self.bounds.guaranteed;
        if holder.places >= self.bounds.share
            || left == 0
            || !(guaranteed || left > self.bounds.reserve())
        {
            return Err(Refused::Limit);
        }
        let serial = self.given_back.last().copied().unwrap_or(self.next_view);
        let (kept, beside) = make(serial).map_err(Refused::Make)?;
        holder.places = holder.places.saturating_add(1);
        holder.serials = holder.serials.saturating_add(1);
        if self.given_back.pop().is_none()
        {
            self.next_view = serial.saturating_add(1);
        }
        self.views.insert(
            serial,
            View {
                kept,
                job,
                lifetime: Lifetime::launched(ends),
            },
        );
        let place = Place {
            job,
            view: serial,
            joined: Joined::Launched,
        };
        Ok((place, beside))
    }

    /// Hold the launch view `view` of the job `job` for one more process, a
    /// same-app child: its place, and what `make` makes from what is kept of
    /// the view.
    ///
    /// # Errors
    ///
    /// [`Refused::Stale`] when no such view of the job is held,
    /// [`Refused::Limit`] when the job holds its share of the places, and what
    /// `make` fails with; nothing is held then.
    pub fn join<T, E>(
        &mut self,
        job: u32,
        view: u32,
        make: impl FnOnce(&V) -> Result<T, E>,
    ) -> Result<(Place, T), Refused<E>>
    {
        let holder = self.jobs.get_mut(&job).ok_or(Refused::Stale)?;
        let held = self
            .views
            .get_mut(&view)
            .filter(|held| held.job == job)
            .ok_or(Refused::Stale)?;
        if holder.places >= self.bounds.share
        {
            return Err(Refused::Limit);
        }
        let beside = make(&held.kept).map_err(Refused::Make)?;
        held.lifetime.inherit();
        holder.places = holder.places.saturating_add(1);
        let place = Place {
            job,
            view,
            joined: Joined::Inherited,
        };
        Ok((place, beside))
    }

    /// Whether the places hold one more share beside that of each job held
    /// and the places ended jobs left taken.
    fn has_a_share(&self) -> bool
    {
        u32::try_from(self.jobs.len())
            .ok()
            .and_then(|held| held.checked_add(1)?.checked_mul(self.bounds.share))
            .and_then(|shares| shares.checked_add(self.left))
            .is_some_and(|taken| taken <= self.bounds.places)
    }

    /// The view serials left: those never taken, and those given back.
    fn serials_left(&self) -> u32
    {
        let given_back = u32::try_from(self.given_back.len()).unwrap_or(u32::MAX);
        self.bounds
            .serials
            .saturating_add(1)
            .saturating_sub(self.next_view)
            .saturating_add(given_back)
    }

    /// Give back a place of the job `job`, or one it left when it ended.
    fn give_back(&mut self, job: u32)
    {
        let places = self
            .jobs
            .get_mut(&job)
            .map_or(&mut self.left, |job| &mut job.places);
        *places = places.saturating_sub(1);
    }

    /// The process `place` is held for was installed, its observer bound: its
    /// end gives the place back ([`Self::ended`]). The first process of a job
    /// launched is the job's ([`Self::launched`]).
    #[expect(
        clippy::needless_pass_by_value,
        reason = "taking the place by value ends it: an install's outcome is told once"
    )]
    pub fn installed(&mut self, place: Place)
    {
        if place.joined == Joined::Launched
            && let Some(job) = self.jobs.get_mut(&place.job)
        {
            job.launched = true;
        }
    }

    /// The install of the process `place` is held for failed: the launch view
    /// it ends, a launched process's own, or a same-app child's when it was the
    /// view's last. The place of a refused `bind` is given back. One bound, or
    /// possibly so, keeps it until its end is received, and a same-app child so
    /// observed keeps its view until then too.
    ///
    /// The serial of a launched process's view is given back with its place: no
    /// install is committed before its observer is bound, so no process was
    /// given a cap that names the view, and no end is posted that does.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "taking the place by value ends it: an install's outcome is told once"
    )]
    pub fn failed(&mut self, place: Place, bind: Bind) -> Option<Gone<V>>
    {
        if bind == Bind::Refused
        {
            self.give_back(place.job);
            if place.joined == Joined::Launched
            {
                self.given_back.push(place.view);
                if let Some(job) = self.jobs.get_mut(&place.job)
                {
                    job.serials = job.serials.saturating_sub(1);
                }
            }
        }
        let freed = match place.joined
        {
            Joined::Launched => Freed::View,
            Joined::Inherited if bind == Bind::Bound => Freed::Nothing,
            Joined::Inherited => self
                .views
                .get_mut(&place.view)
                .map_or(Freed::Nothing, |view| view.lifetime.left()),
        };
        if freed == Freed::View
        {
            self.take(place.view)
        }
        else
        {
            None
        }
    }

    /// procmgr posted an end of `cause` to the observer tagged `tag`, a
    /// [`Place::correlator`]: its place is given back, a process's end takes
    /// its view out once it was the view's last, and the end of a job, posted
    /// to the view of its first process, takes out the job and every view in
    /// it. An end for a view no longer held takes nothing.
    pub fn ended(&mut self, tag: u64, cause: Posted) -> Ended<J, V>
    {
        let (job, serial, posted) = posted(tag, cause);
        self.give_back(job);
        let Some(view) = self.views.get_mut(&serial).filter(|view| view.job == job)
        else
        {
            return Ended::Nothing;
        };
        match view.lifetime.ended(posted)
        {
            Freed::Nothing => Ended::Nothing,
            Freed::View => self.take(serial).map_or(Ended::Nothing, Ended::View),
            Freed::Job => self.take_job(job),
        }
    }

    /// Take the launch view `serial` out.
    fn take(&mut self, serial: u32) -> Option<Gone<V>>
    {
        self.views.remove(&serial).map(|view| Gone {
            job: view.job,
            view: serial,
            kept: view.kept,
        })
    }

    /// Take the job `serial` out, and every launch view in it.
    fn take_job(&mut self, serial: u32) -> Ended<J, V>
    {
        let Some(job) = self.jobs.remove(&serial)
        else
        {
            return Ended::Nothing;
        };
        self.left = self.left.saturating_add(job.places);
        let views = self
            .views
            .extract_if(.., |_, view| view.job == serial)
            .map(|(_, view)| view.kept)
            .collect();
        Ended::Job(serial, job.kept, views)
    }

    /// What is kept of the job `job`; `None` when it is not held.
    #[must_use]
    pub fn job(&self, job: u32) -> Option<&J>
    {
        self.jobs.get(&job).map(|job| &job.kept)
    }

    /// Whether the job `job` is held and its first process was launched.
    #[must_use]
    pub fn launched(&self, job: u32) -> bool
    {
        self.jobs.get(&job).is_some_and(|job| job.launched)
    }

    /// Whether the calls made in the launch views of the job `job` are counted
    /// against it (`crate::forwards`): all but those of a job held whose first
    /// process was not launched. A job that ended counts as well: a call that
    /// read its view before the end is a launch view's all the same.
    #[must_use]
    pub fn counts(&self, job: u32) -> bool
    {
        self.jobs.get(&job).is_none_or(|job| job.launched)
    }

    /// What is kept of the launch view `view`; `None` when it is not held.
    #[must_use]
    pub fn view(&self, view: u32) -> Option<&V>
    {
        self.views.get(&view).map(|view| &view.kept)
    }

    /// What is kept of the launch view `view` of the job `job`; `None` when
    /// no such view of the job is held.
    #[must_use]
    pub fn view_of(&self, job: u32, view: u32) -> Option<&V>
    {
        self.views
            .get(&view)
            .filter(|held| held.job == job)
            .map(|held| &held.kept)
    }

    /// The places taken: each job's, and those left.
    #[cfg(test)]
    fn places(&self) -> u32
    {
        self.jobs
            .values()
            .fold(self.left, |count, job| count.saturating_add(job.places))
    }
}
