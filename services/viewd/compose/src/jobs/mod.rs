// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/compose/src/jobs/mod.rs

//! The jobs and launch views a view service holds, and what ends each
//! (`services/viewd/docs/launch.md` § Lifetimes).
//!
//! [`Table`] holds each job and each launch view with what the view service
//! keeps of it, a value of the caller's, and counts the processes a view is
//! installed on, or held for ([`Lifetime`]). Every change that ends one takes it out of
//! the table and hands it back in the same call: under the caller's lock, no
//! process joins a view between the count that ends it and its removal, and
//! the caller revokes what it was handed once the lock is dropped.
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

/// Launch views the view service holds at once (docs/limits.md).
pub const LAUNCH_VIEWS_MAX: usize = 64;

/// Processes the view service observes at once, each launched or
/// same-app child of a launch view (docs/limits.md).
pub const PROCESSES_MAX: usize = 96;

/// Entries the event queue holds, and the places a session has: the
/// observers bound on the queue, or held for a bind, whose end the view
/// service has not received (docs/limits.md).
pub const EVENTS: u32 = 256;

const _: () = assert!(PROCESSES_MAX >= LAUNCH_VIEWS_MAX);
// Each process observed holds a place, so the places refuse no launch the
// processes admit while no observer outlives its view.
const _: () = assert!(EVENTS as usize >= PROCESSES_MAX);

/// What bounds a [`Table`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds
{
    /// Jobs held at once.
    pub jobs: usize,
    /// Launch views held at once.
    pub views: usize,
    /// Processes the launch views count at once.
    pub processes: usize,
    /// Places taken at once: the event queue's entries.
    pub places: u32,
    /// The last serial of a job, and of a launch view.
    pub serials: u32,
}

impl Bounds
{
    /// A session's.
    pub const SESSION: Self = Self {
        jobs: JOBS_MAX,
        views: LAUNCH_VIEWS_MAX,
        processes: PROCESSES_MAX,
        places: EVENTS,
        serials: (1 << SERIAL_BITS) - 1,
    };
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

/// The bit of an observer's correlator, above every serial, that marks a
/// same-app child's (`INHERIT_VIEW`): procmgr binds a child's observer to
/// its job when the child is a job's first process, and that job is not
/// necessarily its view's, so an end posted to it, a job's end included, is
/// one process's ([`posted`]). Only the observer of a job's first process,
/// which `LAUNCH_VIEW` binds, frees a job.
const INHERITED: u64 = 1 << 32;

/// How a child came under a launch view.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Joined
{
    /// `LAUNCH_VIEW`, the view composed for it.
    Launched,
    /// `INHERIT_VIEW`, a same-app child under its creator's view.
    Inherited,
}

/// The launch view a post tagged `tag` is for, and the end it is, of
/// `cause` as procmgr's cause reads: an end posted to a same-app child's
/// observer ([`INHERITED`]) is one process's. `None` for a tag no
/// [`Place::correlator`] makes.
fn posted(tag: u64, cause: Posted) -> Option<(u32, Posted)>
{
    let serial = u32::try_from(tag & !INHERITED).ok()?;
    if tag & INHERITED == 0
    {
        Some((serial, cause))
    }
    else
    {
        Some((serial, Posted::ProcessEnded))
    }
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

    /// The correlator of the process's observer: the view's serial, with
    /// [`INHERITED`] for a same-app child.
    #[must_use]
    pub fn correlator(&self) -> u64
    {
        let serial = u64::from(self.view);
        match self.joined
        {
            Joined::Launched => serial,
            Joined::Inherited => serial | INHERITED,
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
/// job and `V` of a view. A serial is never reused, so an end or a cap of
/// one no longer held names nothing.
#[derive(Debug)]
pub struct Table<J, V>
{
    bounds: Bounds,
    jobs: BTreeMap<u32, Job<J>>,
    views: BTreeMap<u32, View<V>>,
    next_job: u32,
    next_view: u32,
    /// The places taken.
    places: u32,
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
            places: 0,
        }
    }

    /// Start a job, `make` making what is kept of it from its serial, and
    /// what the call returns.
    ///
    /// # Errors
    ///
    /// [`Refused::Limit`] past a bound, and what `make` fails with; nothing
    /// is held then.
    pub fn start<T, E>(
        &mut self,
        make: impl FnOnce(u32) -> Result<(J, T), E>,
    ) -> Result<T, Refused<E>>
    {
        let serial = self.next_job;
        if self.jobs.len() >= self.bounds.jobs || serial > self.bounds.serials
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
    /// [`Refused::Stale`] when the job is not held, [`Refused::Limit`] past a
    /// bound, and what `make` fails with; nothing is held then.
    pub fn launch<T, E>(
        &mut self,
        job: u32,
        ends: Ends,
        make: impl FnOnce(u32) -> Result<(V, T), E>,
    ) -> Result<(Place, T), Refused<E>>
    {
        if !self.jobs.contains_key(&job)
        {
            return Err(Refused::Stale);
        }
        let serial = self.next_view;
        if self.views.len() >= self.bounds.views
            || !self.admits_process()
            || serial > self.bounds.serials
        {
            return Err(Refused::Limit);
        }
        let (kept, beside) = make(serial).map_err(Refused::Make)?;
        self.next_view = serial.saturating_add(1);
        self.views.insert(
            serial,
            View {
                kept,
                job,
                lifetime: Lifetime::launched(ends),
            },
        );
        self.places = self.places.saturating_add(1);
        let place = Place {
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
    /// [`Refused::Limit`] past a bound, and what `make` fails with; nothing is
    /// held then.
    pub fn join<T, E>(
        &mut self,
        job: u32,
        view: u32,
        make: impl FnOnce(&V) -> Result<T, E>,
    ) -> Result<(Place, T), Refused<E>>
    {
        let admitted = self.admits_process();
        let held = self
            .views
            .get_mut(&view)
            .filter(|held| held.job == job)
            .ok_or(Refused::Stale)?;
        if !admitted
        {
            return Err(Refused::Limit);
        }
        let beside = make(&held.kept).map_err(Refused::Make)?;
        held.lifetime.inherit();
        self.places = self.places.saturating_add(1);
        let place = Place {
            view,
            joined: Joined::Inherited,
        };
        Ok((place, beside))
    }

    /// Whether one more process fits the bounds.
    fn admits_process(&self) -> bool
    {
        self.processes() < self.bounds.processes && self.places < self.bounds.places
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
        let job = match (place.joined, self.views.get(&place.view))
        {
            (Joined::Launched, Some(view)) => view.job,
            _ => return,
        };
        if let Some(job) = self.jobs.get_mut(&job)
        {
            job.launched = true;
        }
    }

    /// The install of the process `place` is held for failed: the launch view
    /// it ends, a launched process's own, or a same-app child's when it was the
    /// view's last. The place of a refused `bind` is given back. One bound, or
    /// possibly so, keeps it until its end is received, and a same-app child so
    /// observed keeps its view until then too.
    #[expect(
        clippy::needless_pass_by_value,
        reason = "taking the place by value ends it: an install's outcome is told once"
    )]
    pub fn failed(&mut self, place: Place, bind: Bind) -> Option<Gone<V>>
    {
        if bind == Bind::Refused
        {
            self.places = self.places.saturating_sub(1);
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
        self.places = self.places.saturating_sub(1);
        let Some((serial, posted)) = posted(tag, cause)
        else
        {
            return Ended::Nothing;
        };
        let Some(view) = self.views.get_mut(&serial)
        else
        {
            return Ended::Nothing;
        };
        let job = view.job;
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

    /// The processes the launch views are installed on, or held for, that
    /// have not ended.
    fn processes(&self) -> usize
    {
        self.views.values().fold(0usize, |count, view| {
            count.saturating_add(view.lifetime.processes as usize)
        })
    }

    /// The places taken.
    #[cfg(test)]
    const fn places(&self) -> u32
    {
        self.places
    }
}
