// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/launch/mod.rs

//! Jobs and launch views (services/viewd/docs/launch.md).
//!
//! `JOB_BADGE` starts a job: the leader names the job's ceiling as session
//! paths, each checked against its view (`viewd_compose::launch::ceiling`), and
//! receives a job badge, a SEND of kind `viewd_labels::JOB` whose identity
//! names the job and the view of its holder, the session view for the leader's.
//! The leader's badges are minted on the request endpoint, whose one receiver
//! serves sessiond and the leader alone; a launch view's on the jobs endpoint,
//! which [`crate::JOB_THREADS`] threads of their own serve, so no job's request
//! holds a thread the leader's needs. `LAUNCH_VIEW` on a job badge composes the
//! view of a child `CREATE_FROM_APP` made: the child's app as procmgr recorded
//! it, mapped by a set row of the session; its manifest, read under the
//! recorded seal and checked against it; and the session paths the launcher
//! names, each held by the launcher's view, asked by the entry under an ask the
//! rules grant and within the job's ceiling, and with
//! `viewd_labels::LAUNCH_ASKS` each of the entry's own path asks the launcher's
//! view holds (`viewd_compose::launch::grant`). A resolve on a job badge reads
//! the view the badge names ([`resolvable`]). The launch view is a record the
//! namespace threads read (`crate::tree`), its nodes those of the session view
//! at the same paths, and the view service installs it on the child itself
//! (`INSTALL_VIEW`, through the installer sessiond hands over in
//! `ADOPT_LEADER`), with a job badge naming the new view in the child's granted
//! table (`viewd_labels::JOB_NAME`), and beside it a copy of each of the
//! session's named capabilities the child's entry asks for under an ask the
//! launch's rules grant (`viewd_compose::named`).
//!
//! Every badge the view service hands out is a copy of an original it keeps:
//! the leader's of each job, and one per launch view. procmgr posts the end
//! of each launched process, and of each job, to one event queue a thread of
//! its own drains ([`start`]): a process's end frees its launch view, a
//! job's end frees the job and every view in it, and each freed badge's
//! original is revoked, so no copy outlives what it names. A serial is
//! never reused in a session, so a node cap of a freed view names nothing.
//! Each observer's end carries its view's serial, and every observer is
//! bound to be posted its end alone, so the queue holds an entry for each
//! observer bound whose end is not yet received ([`Observers`]). The first
//! process of a job is observed through the job, as procmgr binds an
//! observer on a handle that names a job to the job, so its view lives
//! until the job ends.
//!
//! `INHERIT_VIEW` on a job badge naming a launch view installs that view on a
//! same-app child of its holder: a program of the view's own app that procmgr
//! records as such (`procmgr_labels::IDENTITY_OWN_PROGRAM`), or an agent of a
//! process of that app (`procmgr_labels::IDENTITY_AGENT`), which `LAUNCH_VIEW`
//! refuses, since its record names its creator's entry. The child is observed
//! itself, and a view lives while any process it is installed on runs
//! (`viewd_compose::launch::Lifetime`), so it outlives its launcher while a
//! same-app descendant runs; the view of a job's first process still ends with
//! its job. Before any call on the launcher handle, the kernel confirms that it
//! is procmgr's, so no call waits on a server the caller chose. procmgr then
//! makes the view service a handle of its own to the child ([`calls::Child`]),
//! which the launcher cannot revoke, and confirms on it that the child is one
//! of the leader's tree that has not started.
//!
//! A launch whose paths lie beyond its job's ceiling, or are covered only by an
//! ask the rules leave to consent, is referred to the leader instead
//! (services/viewd/docs/launch.md § Referrals): the view service records a
//! ticket (`viewd_compose::referral`) and answers `PENDING` at once, holding no
//! thread; the leader reads and refuses the referrals with `REFERRALS` on its
//! resolver, and the launcher reads the end with `TICKET` on its job badge. A
//! ticket's timeout is seen at the next touch of the tickets, at the time of
//! [`now_ms`]. The signals the launchers and the leader hand over are sent and
//! deleted only after the lock is dropped ([`settle`]), and those of a freed
//! view's or job's tickets are deleted with them.
//!
//! # Locks
//!
//! The jobs and views sit under one lock, held for a lookup or a change and
//! never across a call; the badges are minted and revoked under it, which
//! are syscalls, not calls. What is read of the state with the lock held is
//! read from the state the caller locked: the lock is not reentrant.

mod calls;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Instant;

use app_manifest::{Ask, Compat, Declarations, Manifest};
use ipc::badge::Badge;
use ipc::gate::Admitted;
use ipc::viewd_labels::{self as vl, ViewOp};
use ipc::{IpcMessage, procmgr_labels, viewd_errors};
use objsig::app::seal::{Callers, Seal};
use viewd_compose::forwards::LaunchWalks;
use viewd_compose::launch::{
    self as compose, Access, Bind, CwdRefusal, Ends, Entry, Freed, Grant, Groups, Holdings, Joined,
    Launched, LaunchedBy, Launcher, Lifetime, Observers, Own, Posted, Refusal, ServerView,
};
use viewd_compose::named;
use viewd_compose::referral::{self, Answer, End, Referrals, Released};
use viewd_compose::rules::{AskText, Rule, Rules};

use crate::tmpfs::pages::JobScratch;
use crate::tree::Viewd;

/// Launch views the view service holds at once; a `LAUNCH_VIEW` past it is
/// refused `LIMIT` (docs/limits.md).
pub(crate) const LAUNCH_VIEWS_MAX: usize = 64;

/// Jobs the view service holds at once; a `JOB_BADGE` past it is refused
/// `LIMIT` (docs/limits.md).
pub(crate) const JOBS_MAX: usize = 16;

/// The bits of a job's or a launch view's serial: a job badge's identity is
/// the job's serial, then its view's, and a node id the view's serial, then
/// its node (`crate::tree`).
pub(crate) const SERIAL_BITS: u32 = 24;
/// The first serial past those a session takes: a session that has made
/// that many jobs, or launch views, makes no more.
const SERIAL_END: u32 = 1 << SERIAL_BITS;

/// Processes the view service observes at once, each launched or
/// inherited child of a launch view; a `LAUNCH_VIEW` or an `INHERIT_VIEW`
/// past it is refused `LIMIT` (docs/limits.md).
pub(crate) const PROCESSES_MAX: usize = 96;

const _: () = assert!(PROCESSES_MAX >= LAUNCH_VIEWS_MAX);

/// Entries the event queue holds, and the observers bound on it whose end
/// the view service has not received ([`Observers`]): procmgr posts each
/// its end alone, one entry, so the queue never refuses a post; a
/// `LAUNCH_VIEW` or an `INHERIT_VIEW` past it is refused `LIMIT`
/// (services/viewd/docs/launch.md § Bounds).
const EVENTS: u32 = 256;

// Each process observed holds an observer, so the observers refuse no
// launch the processes admit while no observer outlives its view.
const _: () = assert!(EVENTS as usize >= PROCESSES_MAX);

// A launcher sends a launch refused `CWD_BUSY` again for the protocol's
// bound. Each call of a walk is bounded by `CALL_TIMEOUT_MS`, and a walk
// ends at the first call its server does not answer, so a walk a stalled
// server holds frees its place within one bound; the protocol's wait covers
// two, a freed place taken once by another launch first.
const _: () = assert!(vl::BUSY_WAIT_MS >= 2 * crate::walk::CALL_TIMEOUT_MS as u64);

// The tickets' bounds are the protocol's, and a session holds at most a
// job's quota for each job it holds.
const _: () = assert!(
    referral::REFERRALS_PER_JOB == vl::REFERRALS_PER_JOB
        && referral::REFERRAL_TIMEOUT_MS == vl::REFERRAL_TIMEOUT_MS
        && referral::REFERRALS_PER_JOB * JOBS_MAX == 64
);

/// What a launch view holds, as the namespace threads read it.
pub(crate) struct Served
{
    /// The entries granted, `/tmp`, and the app's own storage.
    pub(crate) grant: Grant,
    /// The apps `/apps` lists when the grant holds no `/apps`: the child's
    /// own, its interpreter's, those its entry's `views` names and those
    /// its launcher passed, by their index in the session view, ascending.
    pub(crate) apps: Vec<usize>,
    /// The child's own app.
    pub(crate) owned: Owned,
    /// Its job's `/scratch`.
    pub(crate) scratch: JobScratch,
    /// Its job's serial, which its calls through forwarded entries are
    /// counted against (`viewd_compose::forwards`).
    pub(crate) job: u32,
    /// The rules of its job's creation path: the stricter of its child's
    /// own and those of the view it was launched from, a job's first
    /// process's its own (`viewd_compose::rules`). A launch from it applies
    /// them, and a same-app child it is installed on runs under them.
    pub(crate) rules: Rules,
}

/// What a view holds of its own app: `/self`, and, as its entry declares,
/// the app's settings, its container and its groups.
pub(crate) struct Owned
{
    /// The app's index in the session view.
    pub(crate) app: usize,
    /// What its entry's declarations hold.
    pub(crate) own: Own,
    /// The app's groups, by their index in the session's table, held when
    /// it declares `storage`; in the manifest's order.
    pub(crate) groups: Vec<usize>,
}

/// What `ADOPT_LEADER` handed over beside the installer.
struct Adopted
{
    /// The session's instance, its profile's name, which keys its
    /// containers.
    instance: Vec<u8>,
    /// The leader's own app.
    leader: Owned,
    /// In a server session whose leader's entry is not granted `apps`, the
    /// apps its view's `/apps` lists, by their index in the session view,
    /// ascending, as a launch view's of the entry would ([`listed`]); `None`
    /// for every app of the session view.
    server_apps: Option<Vec<usize>>,
}

/// A launch view the view service holds.
struct LaunchView
{
    served: Arc<Served>,
    /// Its job's serial.
    job: u32,
    /// The original of the job badge its processes are granted.
    badge: u64,
    /// The processes it is installed on, and what ends it.
    lifetime: Lifetime,
}

/// A job the view service holds.
struct Job
{
    /// What the leader named when it started the job.
    ceiling: Holdings,
    /// The original of the leader's job badge.
    badge: u64,
    /// Whether the job's first process was launched.
    launched: bool,
    /// The job's `/scratch`, ended with the job.
    scratch: JobScratch,
}

/// The jobs and launch views, and the installer.
struct State
{
    installer: Option<u64>,
    jobs: BTreeMap<u32, Job>,
    views: BTreeMap<u32, LaunchView>,
    next_job: u32,
    next_view: u32,
    /// The launches referred to the leader.
    referrals: Referrals,
    /// The observers bound on the event queue, or held for a bind, whose
    /// end has not been received.
    observers: Observers,
    /// In a server session (`viewd_labels::VIEW_SERVER`), what its view
    /// holds, once `ADOPT_LEADER` composed it from the leader's entry.
    server: Option<ServerView>,
}

impl State
{
    /// Whether the job `job` holds, and the view `view` of it is held:
    /// the leader's, 0, or a live launch view of the job.
    fn holds(&self, job: u32, view: u32) -> bool
    {
        self.jobs.contains_key(&job)
            && (view == 0 || self.views.get(&view).is_some_and(|held| held.job == job))
    }
}

/// The jobs and launch views of one session.
pub(crate) struct Launches
{
    state: Mutex<State>,
    /// The event queue procmgr posts the ends to, once [`start`] made it.
    events: OnceLock<u64>,
    /// What `ADOPT_LEADER` handed over, once it did.
    adopted: OnceLock<Adopted>,
    /// The jobs endpoint a launch view's job badge is minted on, once its
    /// threads serve it.
    jobs: OnceLock<u64>,
    /// The jobs threads' walks to a child's working directory in flight
    /// (`viewd_compose::forwards::LaunchWalks`). Its own lock, held for an
    /// admission or a release and never across a call, and never with the
    /// other.
    walks: Mutex<LaunchWalks>,
    /// The groups the session's views hold. Its own lock, held for a lookup
    /// or a change and never across a call, and never with the other.
    groups: Mutex<Groups>,
}

impl State
{
    /// The processes the launch views are installed on, or held for, that
    /// have not ended.
    fn processes(&self) -> usize
    {
        self.views.values().fold(0usize, |count, view| {
            count.saturating_add(view.lifetime.processes() as usize)
        })
    }
}

impl Launches
{
    /// No job and no launch view.
    pub(crate) const fn new() -> Self
    {
        Self {
            state: Mutex::new(State {
                installer: None,
                jobs: BTreeMap::new(),
                views: BTreeMap::new(),
                next_job: 1,
                next_view: 1,
                referrals: Referrals::new(),
                observers: Observers::new(EVENTS),
                server: None,
            }),
            events: OnceLock::new(),
            adopted: OnceLock::new(),
            jobs: OnceLock::new(),
            walks: Mutex::new(LaunchWalks::new()),
            groups: Mutex::new(Groups::new()),
        }
    }

    /// The session's instance, once `ADOPT_LEADER` named it.
    pub(crate) fn instance(&self) -> Option<&[u8]>
    {
        self.adopted
            .get()
            .map(|adopted| adopted.instance.as_slice())
    }

    /// The leader's own app, once `ADOPT_LEADER` read it.
    pub(crate) fn leader(&self) -> Option<&Owned>
    {
        self.adopted.get().map(|adopted| &adopted.leader)
    }

    /// The apps a server session's view lists at `/apps`, once
    /// `ADOPT_LEADER` read its leader's entry; `None` before, in any other
    /// session, and when the entry is granted `apps`: every app of the session
    /// view.
    pub(crate) fn server_apps(&self) -> Option<&[usize]>
    {
        self.adopted.get()?.server_apps.as_deref()
    }

    /// What a server session's view holds, once `ADOPT_LEADER` composed it;
    /// `None` before, and in any other session.
    pub(crate) fn server_holdings(&self) -> Option<Holdings>
    {
        self.state().server.as_ref().map(|server| server.holdings)
    }

    /// Hold the volume `name` the session placed at `index` in a server
    /// session's view, when its leader's entry asks for it.
    pub(crate) fn place_server_volume(&self, index: usize, name: &[u8])
    {
        if let Some(server) = self.state().server.as_mut()
        {
            server.place(index, name);
        }
    }

    /// The root pin and the name of the group at `index` in the session's
    /// table.
    pub(crate) fn group(&self, index: usize) -> Option<(objsig::enrol::Pin, Vec<u8>)>
    {
        self.groups
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(index)
            .map(|(pin, group)| (*pin, group.to_vec()))
    }

    /// Run `f` on the session's table of groups.
    fn with_groups<T>(&self, f: impl FnOnce(&mut Groups) -> T) -> T
    {
        f(&mut self.groups.lock().unwrap_or_else(PoisonError::into_inner))
    }

    fn state(&self) -> MutexGuard<'_, State>
    {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// What the launch view `serial` holds; `None` when no live view has
    /// it.
    pub(crate) fn served(&self, serial: u32) -> Option<Arc<Served>>
    {
        self.state()
            .views
            .get(&serial)
            .map(|view| Arc::clone(&view.served))
    }

    /// Whether the calls in the views of the job `job` are counted against
    /// it (`viewd_compose::forwards`): once its first process was launched.
    /// Before, the job holds no process, its first one not yet started
    /// (`calls::check_child`), so the only call in its view is the view
    /// service's own walk to that process's working directory, the leader's
    /// launch's, which is not counted.
    pub(crate) fn counts(&self, job: u32) -> bool
    {
        self.state().jobs.get(&job).is_some_and(|job| job.launched)
    }

    /// Whether `ADOPT_LEADER` was answered already.
    fn adopted(&self) -> bool
    {
        self.state().installer.is_some()
    }

    /// Keep `installer`, the view installer over the leader, what
    /// `adopted` states, and in a server session what its view holds.
    ///
    /// # Errors
    ///
    /// `ALREADY_ADOPTED` when an installer is kept already; the caller
    /// deletes it.
    fn adopt(
        &self,
        installer: u64,
        (adopted, server): (Adopted, Option<ServerView>),
    ) -> Result<(), u64>
    {
        let mut state = self.state();
        if state.installer.is_some() || self.adopted.set(adopted).is_err()
        {
            return Err(viewd_errors::ALREADY_ADOPTED);
        }
        state.installer = Some(installer);
        state.server = server;
        drop(state);
        Ok(())
    }

    /// Start a job of the ceiling `ceiling` whose `/scratch` is `scratch`:
    /// a copy of its leader's badge, minted on `request`.
    fn make_job(&self, request: u64, ceiling: Holdings, scratch: JobScratch) -> Result<u64, u64>
    {
        let mut state = self.state();
        let serial = state.next_job;
        if state.jobs.len() >= JOBS_MAX || serial >= SERIAL_END
        {
            return Err(viewd_errors::LIMIT);
        }
        let rights = vl::JOB_RIGHT_LAUNCH.union(vl::JOB_RIGHT_LEADER);
        let (badge, copy) = mint(request, rights, serial, 0)?;
        state.next_job = serial.saturating_add(1);
        state.jobs.insert(
            serial,
            Job {
                ceiling,
                badge,
                launched: false,
                scratch,
            },
        );
        drop(state);
        Ok(copy)
    }

    /// The `/scratch` of the job `job`.
    ///
    /// # Errors
    ///
    /// `STALE_JOB` when the job has ended.
    fn scratch(&self, job: u32) -> Result<JobScratch, u64>
    {
        self.state()
            .jobs
            .get(&job)
            .map(|job| job.scratch)
            .ok_or(viewd_errors::STALE_JOB)
    }

    /// Run `walk`, the walk to a child's working directory, for a launch of
    /// the job `by_job` names once the jobs threads' walks admit it, or for
    /// the leader's, `None`, at once: its outcome, or `None` when it was not
    /// admitted and not run, which the launch answers `CWD_BUSY`.
    fn walk_cwd<T>(&self, by_job: Option<u32>, walk: impl FnOnce() -> T) -> Option<T>
    {
        let Some(job) = by_job
        else
        {
            return Some(walk());
        };
        let admitted = self
            .walks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .admit(job)
            .ok()?;
        let walked = walk();
        self.walks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .release(admitted);
        Some(walked)
    }

    /// Refuse a launch of the job `by_job` names whose walk to the working
    /// directory `cwd` [`Self::walk_cwd`] would not admit now, once the request
    /// decodes and its badge resolves and before the launch calls procmgr, so
    /// that a launcher that sends it again while other walks wait costs the
    /// jobs threads one short request each time. A launch the later steps would
    /// refuse or refer is therefore answered `CWD_BUSY` first, and meets that
    /// answer once a walk ends. The admission of the walk itself still decides
    /// for a launch that reaches it: a place taken meanwhile refuses it there.
    ///
    /// # Errors
    ///
    /// `CWD_BUSY` for a working directory outside the tmpfs trees, of a
    /// job's launch, that its job's or the session's walks in flight would
    /// not admit.
    fn check_walk(&self, cwd: Option<&[u8]>, by_job: Option<u32>) -> Result<(), u64>
    {
        let (Some(path), Some(job)) = (cwd, by_job)
        else
        {
            return Ok(());
        };
        let admits = || {
            self.walks
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .admits(job)
        };
        if path.is_empty() || !crate::tree::may_wait_outside(path) || admits()
        {
            Ok(())
        }
        else
        {
            Err(viewd_errors::CWD_BUSY)
        }
    }

    /// Mint every later launch view's job badge on `jobs`, the jobs
    /// endpoint, whose threads serve it.
    pub(crate) fn serve_jobs_on(&self, jobs: u64)
    {
        let _ = self.jobs.set(jobs);
    }

    /// Hold the launch view `served` in the job `job`, freed at `ends`: its
    /// serial and a copy of the job badge its process is granted, minted on
    /// the jobs endpoint.
    ///
    /// # Errors
    ///
    /// `LIMIT` past a bound, and `OUT_OF_MEMORY` when the badge cannot be
    /// minted or no jobs endpoint is served.
    fn make_view(&self, job: u32, served: Served, ends: Ends) -> Result<(u32, u64), u64>
    {
        let jobs = *self.jobs.get().ok_or(viewd_errors::OUT_OF_MEMORY)?;
        let mut state = self.state();
        let serial = state.next_view;
        if state.views.len() >= LAUNCH_VIEWS_MAX
            || state.processes() >= PROCESSES_MAX
            || serial >= SERIAL_END
        {
            return Err(viewd_errors::LIMIT);
        }
        let (badge, copy) = mint(jobs, vl::JOB_RIGHT_LAUNCH, job, serial)?;
        state.next_view = serial.saturating_add(1);
        state.views.insert(
            serial,
            LaunchView {
                served: Arc::new(served),
                job,
                badge,
                lifetime: Lifetime::launched(ends),
            },
        );
        drop(state);
        Ok((serial, copy))
    }

    /// The own app of the launch view `serial` of the job `job`.
    ///
    /// # Errors
    ///
    /// `STALE_JOB` when no live view of the job has the serial.
    fn view_app(&self, job: u32, serial: u32) -> Result<usize, u64>
    {
        self.state()
            .views
            .get(&serial)
            .filter(|view| view.job == job)
            .map(|view| view.served.owned.app)
            .ok_or(viewd_errors::STALE_JOB)
    }

    /// Hold the launch view `serial` of the job `job` for one more process:
    /// a copy of the job badge its processes are granted.
    ///
    /// # Errors
    ///
    /// `STALE_JOB` when no live view of the job has the serial, `LIMIT`
    /// past [`PROCESSES_MAX`], and `OUT_OF_MEMORY` when the copy cannot be
    /// made.
    fn join(&self, job: u32, serial: u32) -> Result<u64, u64>
    {
        let mut state = self.state();
        let observed = state.processes();
        let view = state
            .views
            .get_mut(&serial)
            .filter(|view| view.job == job)
            .ok_or(viewd_errors::STALE_JOB)?;
        if observed >= PROCESSES_MAX
        {
            return Err(viewd_errors::LIMIT);
        }
        let copy = syscall::cap_derive(view.badge, syscall::RIGHTS_EP_SEND_GRANT)
            .map_err(|_| viewd_errors::OUT_OF_MEMORY)?;
        view.lifetime.inherit();
        drop(state);
        Ok(copy)
    }

    /// A process held for the launch view `serial` is never observed: the
    /// view is freed when it was its last.
    fn left(&self, serial: u32)
    {
        let freed = self
            .state()
            .views
            .get_mut(&serial)
            .map_or(Freed::Nothing, |view| view.lifetime.left());
        if freed == Freed::View
        {
            self.free_view(serial);
        }
    }

    /// Free the launch view `serial`, its badge's copies revoked and its
    /// tickets released.
    fn free_view(&self, serial: u32)
    {
        let mut state = self.state();
        let freed = state.views.remove(&serial);
        let released = freed
            .as_ref()
            .map(|view| state.referrals.free_view(view.job, serial));
        drop(state);
        if let Some(view) = freed
        {
            revoke(view.badge);
        }
        settle(released.unwrap_or_default());
    }

    /// Refer the launch of `identity`'s entry on the badge of job and view
    /// `badge`, of the entries `referred`: its ticket.
    ///
    /// # Errors
    ///
    /// `STALE_JOB` when the job or the view has ended since the launch read
    /// its caller, and `REFERRALS_FULL` when the job holds its quota of
    /// tickets.
    fn refer(
        &self,
        badge: (u32, u32),
        referred: Holdings,
        identity: &calls::Identity,
    ) -> Result<u64, u64>
    {
        let names = (identity.identifier.as_slice(), identity.entry.as_slice());
        let mut state = self.state();
        // The drain thread frees a job or a view, and its tickets, under
        // this lock; one freed while the launch called procmgr gets none.
        if !state.holds(badge.0, badge.1)
        {
            return Err(viewd_errors::STALE_JOB);
        }
        let (outcome, released) = state.referrals.refer(badge, referred, names, now_ms());
        drop(state);
        settle(released);
        outcome.map_err(|referral::Full| viewd_errors::REFERRALS_FULL)
    }

    /// Free the job `serial` and every launch view in it, each badge's
    /// copies revoked, and its tickets released: the job's `/scratch`, for
    /// the caller to end.
    fn free_job(&self, serial: u32) -> Option<JobScratch>
    {
        let mut freed = Vec::new();
        let released;
        let mut scratch = None;
        {
            let mut state = self.state();
            released = state.referrals.free_job(serial);
            if let Some(job) = state.jobs.remove(&serial)
            {
                freed.push(job.badge);
                scratch = Some(job.scratch);
            }
            state.views.retain(|_, view| {
                let kept = view.job != serial;
                if !kept
                {
                    freed.push(view.badge);
                }
                kept
            });
        }
        for badge in freed
        {
            revoke(badge);
        }
        settle(released);
        scratch
    }

    /// An observer of the launch view whose serial `tag` carries was posted
    /// an end of `cause`: the observer's place is freed, a process's end
    /// frees its view once it was the view's last, and a job's end
    /// (`OBSERVE_CAUSE_JOB_ENDED`), posted to the view of the job's first
    /// process, frees the job and every view in it: the job's `/scratch`
    /// then, for the caller to end. An end posted to a same-app child's
    /// observer (`compose::INHERITED`) is one process's, a job's included,
    /// since that child's job is not necessarily the view's. An end for a
    /// serial no live view holds, as from the observer of a launch refused
    /// after its bind, frees no view: a serial is never reused.
    fn ended(&self, tag: u64, cause: u8) -> Option<JobScratch>
    {
        let cause = if cause == procmgr_labels::OBSERVE_CAUSE_JOB_ENDED
        {
            Posted::JobEnded
        }
        else
        {
            Posted::ProcessEnded
        };
        let mut guard = self.state();
        let state = &mut *guard;
        let mut held = None;
        let view = compose::posted(tag, cause).and_then(|(serial, posted)| {
            let view = state.views.get_mut(&serial)?;
            held = Some((serial, view.job));
            Some((&mut view.lifetime, posted))
        });
        let freed = state.observers.received(view);
        drop(guard);
        match (freed, held)
        {
            (Freed::View, Some((serial, _))) =>
            {
                self.free_view(serial);
                None
            }
            (Freed::Job, Some((_, job))) => self.free_job(job),
            (Freed::View | Freed::Job | Freed::Nothing, _) => None,
        }
    }
}

/// Mint an original of the job badge of `rights` naming the job `job` and
/// the view `view` on `endpoint`, and a copy of it to hand out.
fn mint(endpoint: u64, rights: ipc::badge::Rights, job: u32, view: u32) -> Result<(u64, u64), u64>
{
    let identity = (u64::from(job) << SERIAL_BITS) | u64::from(view);
    let badge = Badge::new(vl::JOB, rights, identity).ok_or(viewd_errors::LIMIT)?;
    let original = syscall::cap_derive_badge(endpoint, syscall::RIGHTS_EP_SEND_GRANT, badge.raw())
        .map_err(|_| viewd_errors::OUT_OF_MEMORY)?;
    let Ok(copy) = syscall::cap_derive(original, syscall::RIGHTS_EP_SEND_GRANT)
    else
    {
        let _ = syscall::cap_delete(original);
        return Err(viewd_errors::OUT_OF_MEMORY);
    };
    Ok((original, copy))
}

/// Revoke every copy of the badge original `original`, then delete it.
fn revoke(original: u64)
{
    if let Err(e) = syscall::cap_revoke_all(original)
    {
        std::os::seraph::log!(warn: "launch: a job badge's revoke failed ({e})");
    }
    let _ = syscall::cap_delete(original);
}

/// The job and the view a job badge's identity `identity` names.
fn badge_names(identity: u64) -> (u32, u32)
{
    let mask = (1u64 << SERIAL_BITS) - 1;
    let serial = |bits: u64| u32::try_from(bits & mask).unwrap_or(u32::MAX);
    (serial(identity >> SERIAL_BITS), serial(identity))
}

/// The code a launch answers the refusal `refusal` with.
const fn refusal_code(refusal: &Refusal<'_>) -> u64
{
    match refusal
    {
        Refusal::Unknown(_) => viewd_errors::INVALID_ARGUMENT,
        Refusal::NotInView(_) => viewd_errors::NOT_IN_VIEW,
        Refusal::NotAsked(_) => viewd_errors::NOT_ASKED,
        Refusal::NotDeclared(_) => viewd_errors::NOT_DECLARED,
    }
}

/// Answer the `JOB_BADGE` `admitted` on `viewd`'s view: the reply carrying
/// a copy of the new job's leader badge, minted on `request`. The job's
/// `/scratch` is charged through the charge-only handle the request
/// carries, which the view service holds until the job ends, and deletes
/// on a refusal.
///
/// # Errors
///
/// As `viewd_labels::JOB_BADGE` states.
pub(crate) fn job_badge(
    viewd: &Viewd,
    admitted: &Admitted<'_, ViewOp>,
    request: u64,
) -> Result<IpcMessage, u64>
{
    let handle = admitted.caps().first().copied().unwrap_or(0);
    let started = job_ceiling(viewd, admitted)
        .and_then(|ceiling| Ok((ceiling, viewd.start_scratch(handle)?)));
    let (ceiling, scratch) = match started
    {
        Ok(started) => started,
        Err(code) =>
        {
            let _ = syscall::cap_delete(handle);
            return Err(code);
        }
    };
    match viewd.launches().make_job(request, ceiling, scratch)
    {
        Ok(copy) => Ok(IpcMessage::builder(viewd_errors::SUCCESS).cap(copy).build()),
        Err(code) =>
        {
            viewd.end_scratch(scratch);
            Err(code)
        }
    }
}

/// The ceiling the `JOB_BADGE` `admitted` names.
fn job_ceiling(viewd: &Viewd, admitted: &Admitted<'_, ViewOp>) -> Result<Holdings, u64>
{
    let paths = vl::decode_paths(admitted)?;
    let volume = |name: &[u8]| viewd.volume_index(name);
    let space = |name: &[u8]| viewd.space_index(name);
    let placed = compose::Placed {
        volume: &volume,
        space: &space,
    };
    compose::ceiling(paths.iter(), &viewd.session_holdings(), placed).map_err(|r| refusal_code(&r))
}

/// Answer the `ADOPT_LEADER` `admitted` on `viewd`'s view: keep its
/// installer and its instance, and find the leader's own app on its
/// launcher copy, as a launch finds a child's.
///
/// # Errors
///
/// As `viewd_labels::ADOPT_LEADER` states; the installer is deleted, and
/// the launcher handle on every path.
pub(crate) fn adopt_leader(
    viewd: &Viewd,
    admitted: &Admitted<'_, ViewOp>,
    ipc_buf: *mut u64,
) -> Result<(), u64>
{
    // The gate admits exactly the installer and the launcher handle.
    let &[installer, query] = admitted.caps()
    else
    {
        return Err(viewd_errors::INVALID_ARGUMENT);
    };
    let outcome = adopted(viewd, admitted, query, ipc_buf)
        .and_then(|adopted| viewd.launches().adopt(installer, adopted));
    let _ = syscall::cap_delete(query);
    if outcome.is_err()
    {
        let _ = syscall::cap_delete(installer);
    }
    outcome
}

/// What the `ADOPT_LEADER` `admitted` hands over beside its installer:
/// its instance, and the leader's own app, read on the launcher handle
/// `query` its request carries; in a server session, what its view holds,
/// composed from the leader's entry before the leader runs
/// (`viewd_compose::launch::server_view`).
fn adopted(
    viewd: &Viewd,
    admitted: &Admitted<'_, ViewOp>,
    query: u64,
    ipc_buf: *mut u64,
) -> Result<(Adopted, Option<ServerView>), u64>
{
    let instance = vl::decode_adopt(admitted)?;
    if !viewd_compose::is_instance(instance)
    {
        return Err(viewd_errors::INVALID_ARGUMENT);
    }
    if viewd.launches().adopted()
    {
        return Err(viewd_errors::ALREADY_ADOPTED);
    }
    // The leader's app is procmgr's record, never sessiond's word: an
    // unrecorded one is refused.
    let identity = calls::identity(query, procmgr_labels::IDENTITY_OF_APP, ipc_buf)?
        .ok_or(viewd_errors::NOT_ADMITTED)?;
    let app = admitted_app(viewd, &identity)?;
    let (manifest, object) = sealed(viewd, app, &identity, calls::Order::First, ipc_buf)?;
    let stated = stated(viewd, &manifest, &object, &identity.entry)?;
    let leader = owned(viewd, app, stated.declares, &stated.groups)?;
    let server = viewd.is_server().then(|| {
        let rules = entry_rules(viewd, &identity, &stated.asks);
        let asked = Launched {
            identifier: &identity.identifier,
            asks: &stated.asks,
            declares: stated.declares,
            tmp: stated.tmp,
        };
        let volume = |name: &[u8]| viewd.volume_index(name);
        let space = |name: &[u8]| viewd.space_index(name);
        let placed = compose::Placed {
            volume: &volume,
            space: &space,
        };
        compose::server_view(asked, viewd.session(), &rules, placed)
    });
    let server_apps = match &server
    {
        Some(server) if server.holdings.access(Entry::Apps).is_none() =>
        {
            let interpreter = interpreter_of(viewd, query, &identity, ipc_buf)?;
            Some(listed(viewd, (app, interpreter), &stated.views, &[]))
        }
        _ => None,
    };
    let adopted = Adopted {
        instance: instance.to_vec(),
        leader,
        server_apps,
    };
    Ok((adopted, server))
}

/// What a view of the app at `app`, whose entry declares `declares`,
/// holds of its own app: its groups `groups` held when it holds
/// `storage`.
///
/// # Errors
///
/// `LIMIT` when the groups do not fit the session's table.
fn owned(viewd: &Viewd, app: usize, declares: Declarations, groups: &[&[u8]])
-> Result<Owned, u64>
{
    let own = Own::of(declares, viewd.session());
    let pin = viewd.view().apps().get(app).map(|held| held.pin);
    let groups = match pin
    {
        Some(pin) if own.storage => viewd
            .launches()
            .with_groups(|table| table.hold(&pin, groups.iter().copied()))
            .ok_or(viewd_errors::LIMIT)?,
        _ => Vec::new(),
    };
    Ok(Owned { app, own, groups })
}

/// What a `LAUNCH_VIEW` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome
{
    /// The child's view is installed.
    Installed,
    /// The launch was referred to the leader under the ticket.
    Referred(u64),
}

/// Answer the `LAUNCH_VIEW` `admitted` on `viewd`'s view: compose the
/// child's launch view and install it, its job badge minted on the jobs
/// endpoint, or refer the launch to the leader. The launcher handle the
/// request carries is deleted.
///
/// # Errors
///
/// As `viewd_labels::LAUNCH_VIEW` states.
pub(crate) fn launch_view(
    viewd: &Viewd,
    admitted: &Admitted<'_, ViewOp>,
    ipc_buf: *mut u64,
) -> Result<Outcome, u64>
{
    let launcher = admitted.caps().first().copied().unwrap_or(0);
    let outcome = launch(viewd, admitted, launcher, ipc_buf);
    let _ = syscall::cap_delete(launcher);
    outcome
}

/// Answer the `INHERIT_VIEW` `admitted` on `viewd`'s view: install the
/// launch view its job badge names on the same-app child its launcher
/// handle names. The handle is deleted.
///
/// # Errors
///
/// As `viewd_labels::INHERIT_VIEW` states.
pub(crate) fn inherit_view(
    viewd: &Viewd,
    admitted: &Admitted<'_, ViewOp>,
    ipc_buf: *mut u64,
) -> Result<(), u64>
{
    let launcher = admitted.caps().first().copied().unwrap_or(0);
    let outcome = inherit(viewd, admitted, launcher, ipc_buf);
    let _ = syscall::cap_delete(launcher);
    outcome
}

/// The install of the launch view `admitted`'s job badge names on
/// `launcher`'s child, with the floor's entries the view holds.
fn inherit(
    viewd: &Viewd,
    admitted: &Admitted<'_, ViewOp>,
    launcher: u64,
    ipc_buf: *mut u64,
) -> Result<(), u64>
{
    let cwd = vl::decode_inherit(admitted)?
        .map(|path| launch_cwd(path, LaunchedBy::Job))
        .transpose()?;
    let records = viewd.launches();
    let installer = records.state().installer.ok_or(viewd_errors::NOT_ADOPTED)?;
    let (job, serial) = badge_names(admitted.identity());
    // The leader's badge names the session view, which no child runs under.
    if serial == 0
    {
        return Err(viewd_errors::NOT_INHERITABLE);
    }
    let app = records.view_app(job, serial)?;
    records.check_walk(cwd, Some(job))?;
    let child = calls::check_child(installer, launcher, ipc_buf)?;
    let identity = calls::identity(launcher, procmgr_labels::IDENTITY_OF_APP, ipc_buf)?;
    if !identity
        .as_ref()
        .is_some_and(|identity| inheritable(viewd, identity, app))
    {
        return Err(viewd_errors::NOT_INHERITABLE);
    }
    let job_badge = records.join(job, serial)?;
    // The child holds the floor as its launcher does, and nothing else of
    // the session's named capabilities.
    let floor: Vec<(&[u8], u64)> = viewd.named().floor().collect();
    install(
        viewd,
        (installer, child),
        (
            serial,
            compose::correlator(serial, Joined::Inherited),
            job_badge,
            app,
        ),
        (cwd, Some(job), &floor),
        ipc_buf,
    )
    .map_err(|failed| {
        // An observer bound, or possibly bound, before the failure posts the
        // child's end, which releases the view's hold of it then.
        if !failed.observed
        {
            records.left(serial);
        }
        failed.code
    })
}

/// Whether the child procmgr recorded as `identity` runs under a launch
/// view of the app at `app`: a program of that app's own seal
/// (`procmgr_labels::IDENTITY_OWN_PROGRAM`) or an agent of a process of
/// that app (`procmgr_labels::IDENTITY_AGENT`), whose record a set row of
/// the session maps to the app. Every child `INHERIT_VIEW` admits passes
/// here.
fn inheritable(viewd: &Viewd, identity: &calls::Identity, app: usize) -> bool
{
    identity.flags & (procmgr_labels::IDENTITY_OWN_PROGRAM | procmgr_labels::IDENTITY_AGENT) != 0
        && admitted_app(viewd, identity).is_ok_and(|admitted| admitted == app)
}

/// What a launch reads of its job badge: the job's ceiling, the launcher's
/// view, and whether the launch is the leader's.
struct Caller
{
    job: u32,
    ceiling: Holdings,
    holdings: Holdings,
    /// The apps the launcher's `/apps` lists, by their index in the
    /// session view, ascending; `None` for every app of the session view.
    apps: Option<Vec<usize>>,
    /// The rules of the launcher view's creation path; `None` on the
    /// leader's badge, whose launch is its job's first process.
    path: Option<Rules>,
    leader: bool,
}

impl Caller
{
    /// Whether the launcher's view holds `/apps/<identifier>`.
    fn holds_app(&self, viewd: &Viewd, identifier: &[u8]) -> bool
    {
        viewd.view().app(identifier).is_some_and(|(index, _)| {
            self.apps
                .as_ref()
                .is_none_or(|apps| apps.binary_search(&index).is_ok())
        })
    }
}

/// The caller a job badge of `identity` and `rights` names.
///
/// # Errors
///
/// `STALE_JOB` when its job or its view has ended, or the view is not of
/// the job; `JOB_LAUNCHED` on the leader's badge of a job whose first
/// process was launched.
fn caller_of(viewd: &Viewd, identity: u64, rights: ipc::badge::Rights) -> Result<Caller, u64>
{
    let (job, view) = badge_names(identity);
    let leader = rights.contains(vl::JOB_RIGHT_LEADER);
    let state = viewd.launches().state();
    let held = state.jobs.get(&job).ok_or(viewd_errors::STALE_JOB)?;
    if view == 0 && held.launched
    {
        return Err(viewd_errors::JOB_LAUNCHED);
    }
    let ceiling = held.ceiling;
    let (holdings, apps) = view_in(viewd, &state, job, view)?;
    // `view_in` found the view of the job, or the session view for 0.
    let path = state
        .views
        .get(&view)
        .map(|launched| launched.served.rules.clone());
    drop(state);
    Ok(Caller {
        job,
        ceiling,
        holdings,
        apps,
        path,
        leader,
    })
}

/// The holdings of the view `view` of the job `job`, the session view for
/// view 0, and the apps its `/apps` lists, by their index in the session
/// view, ascending; `None` for every app of the session view.
///
/// # Errors
///
/// `STALE_JOB` when `state` holds no such view of the job.
fn view_in(
    viewd: &Viewd,
    state: &State,
    job: u32,
    view: u32,
) -> Result<(Holdings, Option<Vec<usize>>), u64>
{
    if view == 0
    {
        let apps = viewd.launches().server_apps().map(<[usize]>::to_vec);
        let server = state.server.as_ref().map(|server| server.holdings);
        return Ok((viewd.holdings_over(server), apps));
    }
    let launched = state
        .views
        .get(&view)
        .filter(|launched| launched.job == job)
        .ok_or(viewd_errors::STALE_JOB)?;
    let served = &launched.served;
    let holdings = served.grant.holdings;
    let apps = holdings
        .access(compose::Entry::Apps)
        .is_none()
        .then(|| served.apps.clone());
    Ok((holdings, apps))
}

/// What a resolve on the job badge of `identity` answers from: whether the
/// view the badge names holds `/commands`, and the apps its `/apps` lists
/// as [`view_in`] gives them. A resolve launches nothing, so the leader's
/// badge resolves in the session view after its job's first launch too.
///
/// # Errors
///
/// `STALE_JOB` when the badge's job or view has ended, or the view is not
/// of the job.
pub(crate) fn resolvable(viewd: &Viewd, identity: u64) -> Result<(bool, Option<Vec<usize>>), u64>
{
    let (job, view) = badge_names(identity);
    let state = viewd.launches().state();
    if !state.jobs.contains_key(&job)
    {
        return Err(viewd_errors::STALE_JOB);
    }
    let held = view_in(viewd, &state, job, view);
    drop(state);
    let (holdings, apps) = held?;
    Ok((holdings.access(compose::Entry::Commands).is_some(), apps))
}

/// The index in the session view of the app `identity` names: a set row of
/// the session maps its identifier, pin and seal hash.
///
/// # Errors
///
/// `NOT_ADMITTED` when none does.
fn admitted_app(viewd: &Viewd, identity: &calls::Identity) -> Result<usize, u64>
{
    viewd
        .view()
        .app(&identity.identifier)
        .filter(|(_, app)| app.pin == identity.pin && app.seal_hash == identity.seal_hash)
        .map(|(index, _)| index)
        .ok_or(viewd_errors::NOT_ADMITTED)
}

/// What the launched entry's manifest states for its launch: its asks, its
/// declarations, its `compat = tmp`, its callers, the indexes of the apps
/// its `views` names that the session view holds, and its app's groups.
struct Stated<'a>
{
    asks: Vec<Ask<'a>>,
    declares: Declarations,
    tmp: bool,
    callers: Callers,
    views: Vec<usize>,
    groups: Vec<&'a [u8]>,
}

/// The grant of a child whose app is `identifier` and whose entry states
/// `stated`, launched by `caller` naming `paths` and granting `grants`
/// under `rules`: kept out of [`launch`], whose frame would otherwise hold
/// the composition's beside the install's.
///
/// # Errors
///
/// The code of the first path's `compose::Refusal`.
#[inline(never)]
fn composed<'a>(
    viewd: &Viewd,
    caller: &Caller,
    stated: &Stated<'_>,
    (identifier, rules): (&[u8], &Rules),
    (paths, grants): (&vl::Paths<'a>, compose::Grants),
) -> Result<compose::Composed<'a>, u64>
{
    let asked = Launched {
        identifier,
        asks: &stated.asks,
        declares: stated.declares,
        tmp: stated.tmp,
    };
    let holds_app = |identifier: &[u8]| caller.holds_app(viewd, identifier);
    let volume = |name: &[u8]| viewd.volume_index(name);
    let space = |name: &[u8]| viewd.space_index(name);
    let from = Launcher {
        session: viewd.session(),
        holdings: &caller.holdings,
        holds_app: &holds_app,
        volume: &volume,
        space: &space,
        ceiling: &caller.ceiling,
        rules,
    };
    compose::grant(asked, paths.iter(), grants, from).map_err(|r| refusal_code(&r))
}

/// The rules a launch of the child `identity` by `caller` applies: the
/// child's own (`rules::SessionRules::rules`, its grant's or the defaults),
/// made stricter by the rules of the launcher view's creation path. Each ask
/// of its machine grant beyond the grants ceiling's line for its root's scope
/// is logged, as is each of `asks`, the child's entry's, that its own rules
/// withhold, beyond its grant: it is taken as not made.
fn launch_rules(
    viewd: &Viewd,
    caller: &Caller,
    identity: &calls::Identity,
    asks: &[Ask<'_>],
) -> Rules
{
    let own = entry_rules(viewd, identity, asks);
    match &caller.path
    {
        Some(path) => own.stricter(path),
        None => own,
    }
}

/// The rules the session's grants set over the entry `identity` names,
/// whose asks are `asks`; each machine grant's ask beyond the ceiling and
/// each ask beyond the entry's grant is logged.
fn entry_rules(viewd: &Viewd, identity: &calls::Identity, asks: &[Ask<'_>]) -> Rules
{
    let session = viewd.rules();
    let (identifier, entry) = (&identity.identifier, &identity.entry);
    let own = session.rules(&identity.pin, identifier, entry);
    for ask in session.beyond_ceiling(&identity.pin, identifier, entry)
    {
        std::os::seraph::log!(
            warn: "{} {}: machine grant's ask {} beyond the ceiling, not granted",
            String::from_utf8_lossy(identifier),
            String::from_utf8_lossy(entry),
            AskText(&ask)
        );
    }
    for ask in own.withheld(asks)
    {
        std::os::seraph::log!(
            warn: "{} {}: ask {} beyond its grant, withheld",
            String::from_utf8_lossy(identifier),
            String::from_utf8_lossy(entry),
            AskText(ask)
        );
    }
    own
}

/// The named capabilities a launch of the child `identity` under `rules`
/// installs: the floor's entries the view holds (`Table::floor`), then
/// those it grants of the ones `asks`, its entry's, ask for, each name with
/// the view's original, which the install copies
/// (`viewd_compose::named::granted`). Each ask left out is logged.
fn named_grants<'a>(
    viewd: &Viewd,
    identity: &calls::Identity,
    asks: &[Ask<'a>],
    rules: &Rules,
) -> Vec<(&'a [u8], u64)>
{
    let mut given: Vec<(&'a [u8], u64)> = viewd.named().floor().collect();
    for (name, outcome) in named::granted(viewd.named(), asks, rules)
    {
        let why = match outcome
        {
            named::Outcome::Given(cap) =>
            {
                given.push((name, cap));
                continue;
            }
            named::Outcome::NotGranted(Rule::OnConsent) => "left to consent",
            named::Outcome::NotGranted(_) => "withheld",
            named::Outcome::NotHeld => "not held by the session",
            named::Outcome::NoRoom => "past the granted table",
        };
        std::os::seraph::log!(
            warn: "{} {}: named capability {} {why}, not granted",
            String::from_utf8_lossy(&identity.identifier),
            String::from_utf8_lossy(&identity.entry),
            String::from_utf8_lossy(name)
        );
    }
    given
}

/// What a launch of `request` grants beside the paths it names.
const fn grants_of(request: &vl::LaunchRequest<'_>) -> compose::Grants
{
    if request.asks
    {
        compose::Grants::NamedAndAsks
    }
    else
    {
        compose::Grants::Named
    }
}

/// The identity `launcher`'s child runs as, the index of its app in
/// `viewd`'s view, and its interpreter's when the child is interpreted.
///
/// A helper of [`launch`], whose frame stays under the crate's
/// `stack-size-threshold` with these records out of it.
fn launched_app(
    viewd: &Viewd,
    launcher: u64,
    ipc_buf: *mut u64,
) -> Result<(calls::Identity, usize, Option<usize>), u64>
{
    let identity = calls::identity(launcher, procmgr_labels::IDENTITY_OF_APP, ipc_buf)?
        .ok_or(viewd_errors::NOT_ADMITTED)?;
    // An agent's record names its creator's app and entry, which are not
    // its own: launched, it would hold that entry's grants. It runs only
    // under its creator's view (`INHERIT_VIEW`, [`inheritable`]).
    if identity.flags & procmgr_labels::IDENTITY_AGENT != 0
    {
        return Err(viewd_errors::NOT_ADMITTED);
    }
    let own = admitted_app(viewd, &identity)?;
    let interpreter = interpreter_of(viewd, launcher, &identity, ipc_buf)?;
    Ok((identity, own, interpreter))
}

/// The index in `viewd`'s view of the app of the interpreter of the process
/// `launcher` names, whose identity is `identity`; `None` when it is not
/// interpreted.
///
/// # Errors
///
/// `NOT_ADMITTED` when procmgr records no interpreter of an interpreted
/// process, or the view holds no app of it.
fn interpreter_of(
    viewd: &Viewd,
    launcher: u64,
    identity: &calls::Identity,
    ipc_buf: *mut u64,
) -> Result<Option<usize>, u64>
{
    if identity.flags & procmgr_labels::IDENTITY_INTERPRETED == 0
    {
        return Ok(None);
    }
    let record = calls::identity(launcher, procmgr_labels::IDENTITY_OF_INTERPRETER, ipc_buf)?
        .ok_or(viewd_errors::NOT_ADMITTED)?;
    admitted_app(viewd, &record).map(Some)
}

/// The launch of `launcher`'s child on the job badge `admitted` carries.
fn launch(
    viewd: &Viewd,
    admitted: &Admitted<'_, ViewOp>,
    launcher: u64,
    ipc_buf: *mut u64,
) -> Result<Outcome, u64>
{
    let request_read = vl::decode_launch(admitted)?;
    // The leader's `/scratch` is not its job's: a working directory there
    // names another tree in the child.
    let cwd = request_read
        .cwd
        .map(|path| launch_cwd(path, launched_by(admitted)))
        .transpose()?;
    let records = viewd.launches();
    let installer = records.state().installer.ok_or(viewd_errors::NOT_ADOPTED)?;
    let caller = caller_of(viewd, admitted.identity(), admitted.rights())?;
    // The leader's launch is its job's first process, observed through the
    // job, and its walk is admitted at once; any other is observed itself.
    let first = admitted_is_leader(admitted);
    let by_job = (!first).then_some(caller.job);
    records.check_walk(cwd, by_job)?;
    let child = calls::check_child(installer, launcher, ipc_buf)?;
    let (identity, own, interpreter) = launched_app(viewd, launcher, ipc_buf)?;
    // A job's launch is served on a jobs thread, whose read yields to the
    // leader's and sessiond's on the main thread.
    let order = if caller.leader
    {
        calls::Order::First
    }
    else
    {
        calls::Order::Yields
    };
    let (manifest, object) = sealed(viewd, own, &identity, order, ipc_buf)?;
    let stated = stated(viewd, &manifest, &object, &identity.entry)?;
    if stated.callers == Callers::Leader && !caller.leader
    {
        return Err(viewd_errors::LEADER_ONLY);
    }
    let rules = launch_rules(viewd, &caller, &identity, &stated.asks);
    let composed = composed(
        viewd,
        &caller,
        &stated,
        (&identity.identifier, &rules),
        (&request_read.paths, grants_of(&request_read)),
    )?;
    // A launch naming an entry beyond the ceiling, or on consent, installs
    // nothing and holds nothing of the caller's: the leader answers its ticket.
    if !composed.referred.is_empty()
    {
        let badge = (caller.job, badge_names(admitted.identity()).1);
        return records
            .refer(badge, composed.referred, &identity)
            .map(Outcome::Referred);
    }
    let apps = listed(viewd, (own, interpreter), &stated.views, &composed.passed);
    let owned = owned(viewd, own, stated.declares, &stated.groups)?;
    let given = named_grants(viewd, &identity, &stated.asks, &rules);
    let ends = if first
    {
        Ends::WithJob
    }
    else
    {
        Ends::WithProcess
    };
    let served = Served {
        grant: composed.grant,
        apps,
        owned,
        scratch: records.scratch(caller.job)?,
        job: caller.job,
        rules,
    };
    let (serial, job_badge) = records.make_view(caller.job, served, ends)?;
    let outcome = install(
        viewd,
        (installer, child),
        (
            serial,
            compose::correlator(serial, Joined::Launched),
            job_badge,
            own,
        ),
        (cwd, by_job, &given),
        ipc_buf,
    );
    match outcome
    {
        Ok(()) if first =>
        {
            if let Some(job) = records.state().jobs.get_mut(&caller.job)
            {
                job.launched = true;
            }
            Ok(Outcome::Installed)
        }
        Ok(()) => Ok(Outcome::Installed),
        Err(failed) =>
        {
            records.free_view(serial);
            Err(failed.code)
        }
    }
}

/// Answer the `REFERRALS` `admitted` on `viewd`'s view, from the leader:
/// the reply.
///
/// # Errors
///
/// As `viewd_labels::REFERRALS` states; the request's cap is deleted on
/// every path but a kept signal's.
pub(crate) fn referrals(viewd: &Viewd, admitted: &Admitted<'_, ViewOp>) -> Result<IpcMessage, u64>
{
    let request = vl::decode_referrals(admitted).inspect_err(|_| {
        for &cap in admitted.caps()
        {
            let _ = syscall::cap_delete(cap);
        }
    })?;
    let records = viewd.launches();
    let success = || IpcMessage::builder(viewd_errors::SUCCESS).build();
    match request
    {
        vl::ReferralsRequest::Next { after } =>
        {
            // Read before the launches' lock, never held with the volumes'.
            let placed = viewd.volumes_placed();
            let mut state = records.state();
            let (found, released) = state.referrals.next(after, now_ms());
            let reply = found.and_then(|ticket| {
                let (read_write, read_only) = masks(&ticket.referred, placed);
                vl::ReferralAnswer {
                    ticket: ticket.serial,
                    read_write,
                    read_only,
                    identifier: &ticket.identifier,
                    entry: &ticket.entry,
                }
                .reply()
            });
            drop(state);
            settle(released);
            reply.ok_or(viewd_errors::NOT_FOUND)
        }
        vl::ReferralsRequest::Refuse { ticket } =>
        {
            let (refused, released) = records.state().referrals.refuse(ticket, now_ms());
            settle(released);
            refused.then(success).ok_or(viewd_errors::NOT_FOUND)
        }
        vl::ReferralsRequest::Watch { signal } =>
        {
            if !is_signal(signal)
            {
                let _ = syscall::cap_delete(signal);
                return Err(viewd_errors::INVALID_ARGUMENT);
            }
            let released = records.state().referrals.watch(signal, now_ms());
            settle(released);
            Ok(success())
        }
    }
}

/// Answer the `TICKET` `admitted` on `viewd`'s view, from a launcher: the
/// reply's code, as `viewd_labels::TICKET` states. The request's signal is
/// kept while the ticket is pending and deleted on every other path.
pub(crate) fn ticket(viewd: &Viewd, admitted: &Admitted<'_, ViewOp>) -> u64
{
    let request = vl::decode_ticket(admitted);
    let drop_signal = || {
        if let Some(signal) = request.signal
        {
            let _ = syscall::cap_delete(signal);
        }
    };
    if request.signal.is_some_and(|signal| !is_signal(signal))
    {
        drop_signal();
        return viewd_errors::INVALID_ARGUMENT;
    }
    let badge = badge_names(admitted.identity());
    let mut state = viewd.launches().state();
    if !state.holds(badge.0, badge.1)
    {
        drop(state);
        drop_signal();
        return viewd_errors::STALE_JOB;
    }
    let (answer, released) = state
        .referrals
        .read(badge, request.ticket, request.signal, now_ms());
    drop(state);
    settle(released);
    match answer
    {
        None => viewd_errors::NOT_FOUND,
        Some(Answer::Pending) => viewd_errors::PENDING,
        Some(Answer::Ended(End::Refused)) => viewd_errors::REFERRAL_REFUSED,
        Some(Answer::Ended(End::TimedOut)) => viewd_errors::REFERRAL_TIMED_OUT,
    }
}

/// Milliseconds on the monotonic clock since the first call, the time the
/// tickets' deadlines are kept in.
fn now_ms() -> u64
{
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    let epoch = EPOCH.get_or_init(Instant::now);
    u64::try_from(epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// Act on the signals the tickets let go of: send each ended ticket's
/// launcher its bit and delete its signal, delete each signal no one keeps,
/// and send the leader's its bit. Called with the state's lock dropped;
/// each send is a non-blocking syscall, and a signal whose Notification is
/// gone fails it, which changes nothing.
fn settle(released: Released)
{
    for signal in released.signal
    {
        let _ = syscall::notification_send(signal, vl::REFERRAL_SIGNALLED);
        let _ = syscall::cap_delete(signal);
    }
    for cap in released.delete
    {
        let _ = syscall::cap_delete(cap);
    }
    if let Some(leader) = released.leader
    {
        let _ = syscall::notification_send(leader, vl::REFERRAL_SIGNALLED);
    }
}

/// Whether `cap` is a signal: a capability to a Notification carrying the
/// notify right alone, so the view service holds no wait on a caller's
/// Notification.
fn is_signal(cap: u64) -> bool
{
    syscall::cap_info(cap, syscall::CAP_INFO_TAG_RIGHTS).is_ok_and(|info| {
        info >> 32 == u64::from(syscall::CAP_TAG_NOTIFICATION)
            && info & u64::from(u32::MAX) == syscall::RIGHTS_NTF_NOTIFY
    })
}

/// The read-write and read-only `REFERRED_*` masks of `referred`, of a
/// session holding `placed` volumes: a volume's bit is
/// `REFERRED_VOLUMES_SHIFT` above its index, set only for one placed, and a
/// space's `REFERRED_SPACES_SHIFT` above its, which a launch refers only
/// for a space the session holds, at most `SPACES_MAX`.
fn masks(referred: &Holdings, placed: usize) -> (u64, u64)
{
    let mut masks = (0, 0);
    let mut put = |bit: u64, access: Option<Access>| match access
    {
        Some(Access::ReadWrite) => masks.0 |= bit,
        Some(Access::ReadOnly) => masks.1 |= bit,
        None =>
        {}
    };
    put(vl::REFERRED_WHOLE, referred.whole());
    for entry in Entry::ALL
    {
        put(referred_bit(entry), referred.access(entry));
    }
    let placed = placed.min(vl::VOLUMES_MAX);
    let held = (1u64 << placed).wrapping_sub(1);
    let (read_write, read_only) = referred.volumes();
    masks.0 |= (read_write & held) << vl::REFERRED_VOLUMES_SHIFT;
    masks.1 |= (read_only & held) << vl::REFERRED_VOLUMES_SHIFT;
    let spaces = (1u64 << vl::SPACES_MAX) - 1;
    let (read_write, read_only) = referred.spaces();
    masks.0 |= (read_write & spaces) << vl::REFERRED_SPACES_SHIFT;
    masks.1 |= (read_only & spaces) << vl::REFERRED_SPACES_SHIFT;
    masks
}

// A volume's `REFERRED_*` bit lies within the mask `Holdings` keeps it in.
const _: () = assert!(vl::VOLUMES_MAX <= compose::VOLUMES_HELD_MAX);
// A space's `REFERRED_*` bit lies within the mask `Holdings` keeps it in.
const _: () = assert!(vl::SPACES_MAX <= compose::SPACES_HELD_MAX);

/// The `REFERRED_*` bit of `entry`.
const fn referred_bit(entry: Entry) -> u64
{
    match entry
    {
        Entry::Apps => vl::REFERRED_APPS,
        Entry::Commands => vl::REFERRED_COMMANDS,
        Entry::Files => vl::REFERRED_FILES,
        Entry::SettingsCommon => vl::REFERRED_SETTINGS_COMMON,
        Entry::Temp => vl::REFERRED_TEMP,
        Entry::Runtime => vl::REFERRED_RUNTIME,
    }
}

/// The working directory `path` a launch names, below the root of the
/// child's view.
///
/// # Errors
///
/// `INVALID_ARGUMENT` for a path that is not absolute or holds an empty,
/// `.` or `..` component, and `CWD_REFUSED` for one under `/self`, or
/// under `/scratch` from the job's leader.
fn launch_cwd(path: &[u8], by: LaunchedBy) -> Result<&[u8], u64>
{
    compose::cwd(path, by).map_err(|refusal| match refusal
    {
        CwdRefusal::Invalid => viewd_errors::INVALID_ARGUMENT,
        CwdRefusal::UnderSelf | CwdRefusal::OtherScratch => viewd_errors::CWD_REFUSED,
    })
}

/// The apps a launch view's `/apps` lists, ascending, each once: the
/// launched app `own`, its interpreter's app, the apps `viewed` its manifest
/// views, and those of the identifiers `passed` the launch passes down the
/// job that `session`'s view holds.
fn listed(
    session: &Viewd,
    (own, interpreter): (usize, Option<usize>),
    viewed: &[usize],
    passed: &[&[u8]],
) -> Vec<usize>
{
    let passed = passed
        .iter()
        .filter_map(|identifier| session.view().app(identifier).map(|(index, _)| index));
    let mut apps: Vec<usize> = [Some(own), interpreter]
        .into_iter()
        .flatten()
        .chain(viewed.iter().copied())
        .chain(passed)
        .collect();
    apps.sort_unstable();
    apps.dedup();
    apps
}

/// Who sent the `LAUNCH_VIEW` `admitted`: the job's leader on its job badge,
/// or a process of the job on its launch view's.
fn launched_by(admitted: &Admitted<'_, ViewOp>) -> LaunchedBy
{
    if admitted_is_leader(admitted)
    {
        LaunchedBy::Leader
    }
    else
    {
        LaunchedBy::Job
    }
}

/// Whether `admitted` was sent on the leader's job badge, which names the
/// session view.
fn admitted_is_leader(admitted: &Admitted<'_, ViewOp>) -> bool
{
    badge_names(admitted.identity()).1 == 0
}

/// The manifest of the app at `app` that `identity` records, read from its
/// store directory in the order `order` (`calls::read_manifest`), and its
/// seal object.
///
/// # Errors
///
/// `NOT_ADMITTED` for an app the view holds no directory of, `IO_ERROR`
/// when either cannot be read, and `MANIFEST_REFUSED` for a seal refused;
/// each logged.
fn sealed(
    viewd: &Viewd,
    app: usize,
    identity: &calls::Identity,
    order: calls::Order,
    ipc_buf: *mut u64,
) -> Result<(Vec<u8>, Vec<u8>), u64>
{
    let directory = viewd.app_directory(app).ok_or(viewd_errors::NOT_ADMITTED)?;
    let manifest = calls::read_manifest(&directory, identity, order, ipc_buf)?;
    let object = crate::resolve::seal_object(viewd, app).map_err(|code| {
        std::os::seraph::log!(warn: "launch: the app's seal is refused, code {code:#x}");
        if code == viewd_errors::IO_ERROR
        {
            code
        }
        else
        {
            viewd_errors::MANIFEST_REFUSED
        }
    })?;
    Ok((manifest, object))
}

/// What `manifest`, read under the seal `object` holds, states for the
/// entry `entry`.
///
/// # Errors
///
/// `MANIFEST_REFUSED` when the seal or the manifest does not decode, the
/// manifest disagrees with the seal, or it states no such entry; each
/// logged.
fn stated<'a>(
    viewd: &Viewd,
    manifest: &'a [u8],
    object: &[u8],
    entry: &[u8],
) -> Result<Stated<'a>, u64>
{
    let refused = |why: &str| {
        std::os::seraph::log!(warn: "launch: the manifest is refused: {why}");
        viewd_errors::MANIFEST_REFUSED
    };
    let signed = objsig::trailer::split(object).map_err(|_| refused("the seal does not split"))?;
    let seal = Seal::parse(signed.body()).map_err(|_| refused("the seal does not decode"))?;
    let manifest = Manifest::decode(manifest).map_err(|_| refused("it does not decode"))?;
    app_manifest::agree(&manifest, &seal).map_err(|_| refused("it disagrees with the seal"))?;
    let entry = manifest
        .entry(entry)
        .ok_or_else(|| refused("it states no such entry"))?;
    let apps = entry
        .views()
        .iter()
        .filter_map(|identifier| viewd.view().app(identifier).map(|(index, _)| index))
        .collect();
    Ok(Stated {
        asks: entry.asks().collect(),
        declares: entry.declares,
        tmp: entry.compat().any(|compat| compat == Compat::Tmp),
        callers: entry.callers,
        views: apps,
        groups: manifest.groups().iter().collect(),
    })
}

/// Install the launch view `serial` on `child` through `installer`, granting it
/// `job_badge` and a copy of each of `named`, the named capabilities its launch
/// grants, each with the view's original: its root the view's, its bundle the
/// tree of the app `own`, its working directory the directory at `cwd` below
/// the view's root when it names one, and its end posted under `tag`
/// (`compose::correlator`). A job's launch, `by_job` naming the job, walks to a
/// working directory that may wait on a server outside the view service
/// (`crate::tree::may_wait_outside`) only once the jobs threads' walks admit it
/// (`viewd_compose::forwards::LaunchWalks`), and its calls through forwarded
/// entries are counted against the job; the leader's, made before the job has a
/// process, is counted in neither (`Launches::counts`), and one under a tmpfs
/// tree's root waits on no server outside.
///
/// # Errors
///
/// `CWD_ABSENT` for a working directory the view does not hold, `CWD_BUSY` when
/// its walk, or a forward of it, is not admitted, `LIMIT` when the event
/// queue's observers are all held ([`Observers`]), `IO_ERROR` when the walk
/// fails, and those of `calls::install`, each with whether the child's observer
/// was bound.
fn install(
    viewd: &Viewd,
    (installer, child): (u64, calls::Child),
    (serial, tag, job_badge, own): (u32, u64, u64, usize),
    (cwd, by_job, named): (Option<&[u8]>, Option<u32>, &calls::Granted<'_>),
    ipc_buf: *mut u64,
) -> Result<(), calls::Failed>
{
    let mut staged: Vec<u64> = vec![job_badge];
    let fail = |staged: &[u64], code| {
        for &cap in staged
        {
            let _ = syscall::cap_delete(cap);
        }
        calls::Failed {
            code,
            observed: false,
        }
    };
    let Some(&queue) = viewd.launches().events.get()
    else
    {
        return Err(fail(&staged, viewd_errors::OUT_OF_MEMORY));
    };
    let Some(root) = viewd.launch_root(serial)
    else
    {
        return Err(fail(&staged, viewd_errors::OUT_OF_MEMORY));
    };
    staged.push(root);
    let Some(bundle) = viewd.bundle(own)
    else
    {
        return Err(fail(&staged, viewd_errors::OUT_OF_MEMORY));
    };
    staged.push(bundle);
    // The working directory is walked in the child's own view, so a path
    // it does not hold is absent, whatever the launcher's view holds.
    let cwd = match cwd
    {
        None => None,
        Some([]) => match viewd.launch_root(serial)
        {
            Some(cap) => Some(cap),
            None => return Err(fail(&staged, viewd_errors::OUT_OF_MEMORY)),
        },
        Some(path) => match viewd.launches().walk_cwd(
            by_job.filter(|_| crate::tree::may_wait_outside(path)),
            || crate::walk::directory(root, path, crate::LEADER_RIGHTS, ipc_buf),
        )
        {
            Some(Ok(cap)) => Some(cap),
            // Not admitted among the jobs threads' walks, or among the
            // launch views' forwards once it reached the child's view.
            None | Some(Err(crate::walk::Unreached::Busy)) =>
            {
                return Err(fail(&staged, viewd_errors::CWD_BUSY));
            }
            Some(Err(crate::walk::Unreached::Absent)) =>
            {
                return Err(fail(&staged, viewd_errors::CWD_ABSENT));
            }
            Some(Err(crate::walk::Unreached::Failed)) =>
            {
                return Err(fail(&staged, viewd_errors::IO_ERROR));
            }
        },
    };
    // The observer's place is held before its bind, and kept from then
    // until its end is received, whatever becomes of its view.
    if !viewd.launches().state().observers.hold()
    {
        staged.extend(cwd);
        return Err(fail(&staged, viewd_errors::LIMIT));
    }
    let outcome = calls::install(
        installer,
        child,
        calls::Staged {
            root,
            cwd,
            bundle,
            job: job_badge,
        },
        named,
        (queue, tag),
        ipc_buf,
    );
    let bind = match outcome
    {
        Err(failed) if !failed.observed => Bind::Refused,
        Ok(()) | Err(_) => Bind::Bound,
    };
    viewd.launches().state().observers.bound(bind);
    outcome
}

/// Make the event queue procmgr posts the ends of launched processes and
/// jobs to, and start the thread that drains it. A queue or a thread that
/// cannot be made is logged, and every `LAUNCH_VIEW` is then refused
/// `OUT_OF_MEMORY` or never freed.
pub(crate) fn start(viewd: &'static Viewd)
{
    let queue = std::os::seraph::object_slab_retype(
        std::os::seraph::event_queue_retype_bytes(u64::from(EVENTS), 0),
        |slab| syscall::event_queue_create(slab, EVENTS).ok(),
    );
    let Some(queue) = queue
    else
    {
        std::os::seraph::log!(error: "launch: no event queue: no launch view is installed");
        return;
    };
    let started = std::thread::Builder::new().spawn(move || drain(viewd, queue));
    match started
    {
        Ok(_) =>
        {
            let _ = viewd.launches().events.set(queue);
        }
        Err(e) =>
        {
            std::os::seraph::log!(error: "launch: no event thread ({e}): no launch view is installed");
        }
    }
}

/// Receive the ends procmgr posts to `queue` for `viewd`'s view, for
/// viewd's lifetime: each frees its observer's place, a job's end the job,
/// and a process's end its view once its last process ended. procmgr posts
/// these observers no stop or continue.
fn drain(viewd: &'static Viewd, queue: u64) -> !
{
    loop
    {
        let entry = match syscall::event_recv_entry(queue, 0)
        {
            Ok(entry) => entry,
            Err(e) =>
            {
                std::os::seraph::log!(error: "launch: the event queue failed ({e})");
                syscall::thread_exit();
            }
        };
        let Some(event) = procmgr_labels::ObserverEvent::decode(entry.payload)
        else
        {
            continue;
        };
        if event.event != procmgr_labels::OBSERVE_EVENT_END
        {
            continue;
        }
        // The job's `/scratch` ends after its badges are revoked, so no new
        // launch view of the job forwards to it meanwhile.
        if let Some(scratch) = viewd.launches().ended(entry.tag, event.cause)
        {
            viewd.end_scratch(scratch);
        }
    }
}
