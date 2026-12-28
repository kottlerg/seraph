// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/jobs.rs

//! The jobs of the process tree and the tree configuration that makes a job
//! root (docs/process-lifecycle.md § Jobs and Job Control, § Tree Attributes;
//! services/procmgr/docs/ipc-interface.md § Label 51: `CONFIGURE_TREE`,
//! § Label 52: `LIST_JOBS`, § Label 53: `DESTROY_JOB`).
//!
//! A job is a set of processes under one job id: a create by a process a
//! tree configuration marked a job root draws a fresh id and starts a job
//! whose first process is the child; every other create inherits its
//! creator's id, and a re-parenting changes no id. procmgr keeps one record
//! per job ([`Job`]) from its first create to the end of its last process's
//! teardown, keyed by its first process's badge, which a handle naming the
//! job carries as its identity and which no process takes while the record
//! stands. The job is live, and a handle names it, while a process of it lives
//! that no destroy has marked, or a create of one is in progress that none
//! has. The id is a counter of the table's, never reused in a boot and
//! never on the wire.

use alloc::vec::Vec;

use ipc::procmgr_errors;
use ipc::procmgr_labels::{LogSource, TreeRound};

use crate::names::ProcessName;
use crate::observers::{Observer, Observers};
use crate::{InsertError, ProcessEntry, ProcessTable};

/// The bits a listing key is drawn in: below bit 47, so no key is a
/// bootstrap identity's or carries sessiond's session-key bit, and a key is
/// as unguessable as a process badge.
pub const JOB_KEY_MASK: u64 = (1u64 << 47) - 1;

/// Draws of a key that may meet a live job's key before a listing gives up
/// (`OUT_OF_MEMORY`): each meets one with a chance of the live jobs over
/// 2^47, so the bound is never reached but by a random source that repeats.
const KEY_DRAWS_MAX: usize = 8;

/// One job: its id, its root, its first process, its listing key, its count
/// of members and its observers.
#[derive(Debug)]
pub struct Job
{
    /// The job id, never `0`.
    pub id: u64,
    /// The badge of the job root whose create started the job; `0` once
    /// the root has ended, so no later process of that badge lists it.
    pub root: u64,
    /// The badge of the job's first process, the identity of a handle naming
    /// the job.
    pub first: u64,
    /// The key the root's latest listing gave the job; `0` before one.
    pub key: u64,
    /// The entries, the teardowns that run and the creates in progress that
    /// carry the id; the record goes when it reaches `0`.
    members: usize,
    /// Whether the job is live, which [`ProcessTable::list_jobs`] works out
    /// for every job in one walk; meaningless outside it.
    live: bool,
    /// Whether the last job verb was a `STOP`, so a member started from
    /// then on starts held.
    pub stopped: bool,
    /// Whether a `STOP` or `CONTINUE` of the job is acting on its members
    /// ([`ProcessTable::begin_job_verb`]), or a start of a member is holding it
    /// for the job's stop ([`ProcessTable::begin_start`]); the next waits for
    /// its end, so every member ends a verb in the state the job's last verb
    /// set.
    busy: bool,
    /// The first process's name, which a listing carries after its end.
    pub name: ProcessName,
    /// The job's observers (`OBSERVE` on a handle naming the job).
    pub observers: Observers,
}

/// What one hold of a destroy of a job did ([`ProcessTable::doom_job`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct JobDoom
{
    /// Whether the hold found a create of the job in progress, or a member no
    /// destroy had marked.
    pub found: bool,
    /// The member with the lowest badge of those that had ended and stay
    /// unmarked, for the caller to reap; `None` when none is left.
    pub ended: Option<u64>,
}

/// A job verb [`ProcessTable::begin_job_verb`] began: the job's id, the
/// members to act on, and whether it changed the job's state, so the job's
/// observers are posted its event.
#[derive(Debug, PartialEq, Eq)]
pub struct JobVerb
{
    /// The job's id, which [`ProcessTable::end_job_verb`] takes.
    pub id: u64,
    /// The badges of the members to act on ([`ProcessTable::job_members`]).
    pub members: Vec<u64>,
    /// Whether the verb changed whether the job is stopped.
    pub changed: bool,
}

/// A verb on a job that sets its state ([`ProcessTable::begin_job_verb`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum JobVerbKind
{
    /// `STOP`: the job is stopped.
    Stop,
    /// `CONTINUE`: the job is not stopped.
    Continue,
}

/// How a member is started ([`ProcessTable::begin_start`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartStep
{
    /// Start it, under the same hold of the table lock.
    Start,
    /// A verb of its job is acting: wait for its end and ask again.
    Wait,
    /// Its job is stopped: hold its space as `STOP` does, start it only once
    /// that hold is made, and then end the verb this began on the job, whose
    /// id it is ([`ProcessTable::end_job_verb`]).
    Hold(u64),
}

/// The answer to a verb made on each member of a job, from the reply code
/// the verb ended with on each. A member it answers `INVALID_BADGE` for ended
/// or is being destroyed, and is passed over.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemberAnswers
{
    /// Whether a member was served.
    served: bool,
    /// The first other code a member was refused with.
    refused: Option<u64>,
}

impl MemberAnswers
{
    /// Count the member the verb ended with `code` on.
    pub fn add(&mut self, code: u64)
    {
        match code
        {
            procmgr_errors::SUCCESS => self.served = true,
            procmgr_errors::INVALID_BADGE =>
            {}
            code =>
            {
                self.refused.get_or_insert(code);
            }
        }
    }

    /// The answer to a `STOP` or a `CONTINUE`: the first code a member was
    /// refused with, so no caller takes a job for stopped while a member
    /// runs, else `SUCCESS`, with no member left too, since the job's state
    /// is recorded.
    #[must_use]
    pub fn state_verb(self) -> u64
    {
        self.refused.unwrap_or(procmgr_errors::SUCCESS)
    }

    /// The answer to an `INTERRUPT`: the first code a member was refused
    /// with, else `SUCCESS` when a member was interrupted.
    ///
    /// # Errors
    /// That code, and `INVALID_BADGE` when no member was left to interrupt.
    pub fn interrupt(self) -> Result<(), u64>
    {
        match self.refused
        {
            Some(code) => Err(code),
            None if self.served => Ok(()),
            None => Err(procmgr_errors::INVALID_BADGE),
        }
    }
}

/// Whether a handle of kind `kind` names a job when its identity is a live
/// job's first process's badge: a process handle, a launcher handle or a
/// job-control handle, each a handle of the child it names. A process's own
/// SEND (kind 0), whose identity is its own badge too,
/// names the process alone, so a first process's `STOP_SELF` or exit acts
/// on itself.
#[must_use]
pub fn names_job(kind: ipc::badge::Kind) -> bool
{
    use ipc::procmgr_labels::{JOB_CONTROL_HANDLE, LAUNCHER_HANDLE, PROCESS_HANDLE};
    kind == PROCESS_HANDLE || kind == LAUNCHER_HANDLE || kind == JOB_CONTROL_HANDLE
}

/// A process's place in the jobs and the session trees
/// (`ProcessEntry::tree`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TreePlace
{
    /// The id of the process's job, `0` for none: a fresh one when its
    /// creator is a job root, else its creator's ([`ProcessTable::join_job`]);
    /// [`ProcessTable::insert`] sets it from the create's reservation.
    pub job: u64,
    /// The id of the process's tree, under which the bound on the requests
    /// waiting on servers their senders chose shares its places
    /// ([`crate::client_waits`]) and the ended processes take their turns
    /// ([`crate::teardowns`]): a fresh one when the process was created on
    /// a session creator or a tree creator, or by a fatal service or the
    /// un-badged creator, else its creator's ([`ProcessTable::reserve_badge`]).
    /// So a session is two trees, its leader's with everything the leader
    /// creates and its view service's, since both are created on the session's
    /// creator; and each process a fatal service started is one with everything
    /// it creates. A counter of the table's, from 1, never reused in a boot and
    /// never on the wire; a re-parenting changes no id.
    /// [`ProcessTable::insert`] sets it from the create's reservation.
    pub id: u64,
    /// Set when the process was created on a session creator
    /// (`procmgr_labels::SESSION_CREATOR`): it roots a session tree, which
    /// that creator's holder may configure (`CONFIGURE_TREE`,
    /// [`ProcessTable::configure_tree`]). [`ProcessTable::insert`] sets it
    /// from the create's reservation.
    pub session_root: bool,
    /// Set when a committed tree configuration marked the process a job
    /// root: each of its creates starts a job of its own.
    pub job_root: bool,
    /// The attributes the process's tree carries, which every child of the
    /// process inherits at its insert.
    pub attrs: TreeAttrs,
    /// What the rounds of the process's tree configuration staged.
    pub config: TreeConfig,
    /// The anchor set the process verifies apps against beside the boot
    /// store, whose hold it keeps until its end (`crate::trust_sets`): its
    /// creator's, or that of the tree creator its create came on; `None` for
    /// none. [`ProcessTable::insert`] sets it from the create's reservation,
    /// and no request changes it.
    pub trust_set: Option<u64>,
}

impl TreePlace
{
    /// The place a create gives its entry before the insert, which
    /// [`ProcessTable::insert`] completes: the private image set when the
    /// create's label asked it (`private_image`), which the insert keeps only
    /// on a session root, and gives the child its creator's tree attributes
    /// otherwise.
    #[must_use]
    #[expect(
        clippy::fn_params_excessive_bools,
        reason = "private_image is data: whether the create's label carries CREATE_PRIVATE_IMAGE"
    )]
    pub fn asked(private_image: bool) -> Self
    {
        Self {
            attrs: TreeAttrs {
                private_image,
                ..TreeAttrs::default()
            },
            ..Self::default()
        }
    }
}

/// The attributes a session tree carries down to every process created in
/// it (docs/process-lifecycle.md § Tree Attributes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TreeAttrs
{
    /// The private-image tree attribute: each create from the process is
    /// loaded private, whatever its label says
    /// ([`ProcessTable::creates_private`]). Before the insert, the create
    /// sets it when its label asked `procmgr_labels::CREATE_PRIVATE_IMAGE`;
    /// [`ProcessTable::insert`] keeps that only for a session root, and sets
    /// it for every child of a marked creator.
    pub private_image: bool,
    /// The marks a committed tree configuration sets, which every child of
    /// a marked creator inherits at its insert.
    pub marks: TreeMarks,
    /// The session tree attribute: the process roots a session tree or was
    /// created in one. [`ProcessTable::insert`] sets it for a session root
    /// and for every child of a marked creator, and nothing clears it; a
    /// process created in a session is not given the full pool status
    /// ([`ProcessTable::creates_in_session`]).
    pub session: bool,
}

/// The marks a session's tree configuration stages (`CONFIGURE_TREE`), and
/// which its commit applies to the tree's attributes
/// ([`TreeAttrs::marks`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TreeMarks
{
    /// The no-opt-out mark (`TREE_NO_OPT_OUT`): the process may not declare
    /// itself undebuggable or core-less ([`ProcessTable::opt_out`]).
    pub no_opt_out: bool,
    /// The unsealed mark (`TREE_UNSEALED`): a process of the tree may create
    /// agents (`procmgr_labels::CREATE_UNSEALED`) as
    /// [`ProcessTable::agent_identity`] rules.
    pub unsealed: bool,
}

/// The tree configuration of a process a session creator created
/// (`CONFIGURE_TREE`): what its rounds staged and whether it was committed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TreeConfig
{
    /// A `TREE_JOB_ROOT` round staged the job-root mark.
    job_root: bool,
    /// The marks its `TREE_NO_OPT_OUT` and `TREE_UNSEALED` rounds staged.
    marks: TreeMarks,
    /// The log source a `TREE_LOG_SOURCE` round staged; the endpoint of a
    /// session's is the entry's `ProcessEntry::log_source`.
    log: LogConfig,
    /// A `TREE_COMMIT` round applied the configuration; no round follows.
    committed: bool,
}

/// The log source a session root's configuration states
/// (`procmgr_labels::TREE_LOG_SOURCE`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum LogConfig
{
    /// No `TREE_LOG_SOURCE` round yet.
    #[default]
    Unset,
    /// The system's master log endpoint.
    System,
    /// The session's log endpoint, the process a client of it.
    Session,
    /// The session's log endpoint, the process a service of the session.
    Service,
}

/// The `log_send_cap` procmgr installs at a process's start
/// ([`TreePlace::log_at_start`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogStart
{
    /// None at the start: the create installed it, from its creator's
    /// source.
    AtCreate,
    /// A client badge over the process's badge on the master log endpoint.
    System,
    /// A client badge over the process's badge on the session's endpoint,
    /// `ProcessEntry::log_source`.
    Session,
    /// A session-service badge (`log_labels::SESSION_SERVICE`) over the
    /// process's badge on the session's endpoint.
    Service,
}

impl TreePlace
{
    /// What the start of the process installs as its `log_send_cap`: a
    /// session root's from the log source its committed configuration
    /// states, nothing for any other process, whose create installed it.
    ///
    /// # Errors
    /// `LOG_SOURCE_UNSET` for a session root whose configuration is not
    /// committed or states no log source: procmgr gives it none by default.
    pub fn log_at_start(&self) -> Result<LogStart, u64>
    {
        if !self.session_root
        {
            return Ok(LogStart::AtCreate);
        }
        if !self.config.committed
        {
            return Err(procmgr_errors::LOG_SOURCE_UNSET);
        }
        match self.config.log
        {
            LogConfig::Unset => Err(procmgr_errors::LOG_SOURCE_UNSET),
            LogConfig::System => Ok(LogStart::System),
            LogConfig::Session => Ok(LogStart::Session),
            LogConfig::Service => Ok(LogStart::Service),
        }
    }
}

impl ProcessTable
{
    /// The job the child `first` of a create from `creator` joins, which the
    /// reservation records ([`Self::reserve_badge`]): a fresh one, whose
    /// record is made here, when the creator is a job root, else the
    /// creator's, counted one more member; `0` for none.
    pub(crate) fn join_job(&mut self, creator: u64, first: u64) -> Result<u64, InsertError>
    {
        let Some((job_root, id)) = self
            .find_by_badge(creator)
            .map(|c| (c.tree.job_root, c.tree.job))
        else
        {
            return Ok(0);
        };
        if job_root
        {
            self.jobs
                .try_reserve(1)
                .map_err(|_| InsertError::OutOfMemory)?;
            self.last_job = self.last_job.saturating_add(1);
            self.jobs.push(Job {
                id: self.last_job,
                root: creator,
                first,
                key: 0,
                members: 1,
                live: false,
                stopped: false,
                busy: false,
                name: ProcessName::EMPTY,
                observers: Observers::default(),
            });
            return Ok(self.last_job);
        }
        if let Some(job) = self.jobs.iter_mut().find(|j| j.id == id && id != 0)
        {
            job.members = job.members.saturating_add(1);
        }
        Ok(id)
    }

    /// Whether `badge` is the first process's of a job whose record stands.
    pub(crate) fn is_job_first(&self, badge: u64) -> bool
    {
        self.jobs.iter().any(|j| j.first == badge && badge != 0)
    }

    /// Whether the job `id` is live: a member no destroy has marked lives, or
    /// a create of one that none has is in progress.
    fn is_live_job(&self, id: u64) -> bool
    {
        id != 0
            && (self
                .entries
                .iter()
                .any(|e| e.tree.job == id && !e.is_marked())
                || self.pending.iter().any(|p| p.job == id && !p.doomed))
    }

    /// Work out [`Job::live`] of every job, in one walk of the entries and
    /// the creates in progress.
    fn find_live_jobs(&mut self)
    {
        self.jobs.iter_mut().for_each(|j| j.live = false);
        let members = self
            .entries
            .iter()
            .filter(|e| !e.is_marked())
            .map(|e| e.tree.job)
            .chain(self.pending.iter().filter(|p| !p.doomed).map(|p| p.job));
        for id in members.filter(|id| *id != 0)
        {
            // Sorted: ids are drawn in ascending order and a removal keeps it.
            if let Ok(idx) = self.jobs.binary_search_by_key(&id, |j| j.id)
                && let Some(job) = self.jobs.get_mut(idx)
            {
                job.live = true;
            }
        }
    }

    /// Count one member less of the job `id` (`0`: none); when none is
    /// left the record goes, and its observers are returned for the post of
    /// its end, `OBSERVE_CAUSE_JOB_ENDED`.
    pub(crate) fn leave_job(&mut self, id: u64) -> Vec<Observer>
    {
        let Some(idx) = self.jobs.iter().position(|j| j.id == id && id != 0)
        else
        {
            return Vec::new();
        };
        let ended = self.jobs.get_mut(idx).is_some_and(|job| {
            job.members = job.members.saturating_sub(1);
            job.members == 0
        });
        if !ended
        {
            return Vec::new();
        }
        self.jobs.remove(idx).observers.take()
    }

    /// Take their root from the jobs of the job root `root`, whose teardown
    /// took it out of the table, so a job-root cap of its badge names none of
    /// them.
    pub(crate) fn unroot_jobs(&mut self, root: u64)
    {
        self.jobs
            .iter_mut()
            .filter(|j| j.root == root)
            .for_each(|j| j.root = 0);
    }

    /// The live job a handle of identity `first` names: the job whose first
    /// process's badge it is.
    #[must_use]
    pub fn job_named(&self, first: u64) -> Option<&Job>
    {
        self.jobs
            .iter()
            .find(|j| j.first == first && first != 0)
            .filter(|j| self.is_live_job(j.id))
    }

    /// The badges of the live members of the job `id` no destroy has
    /// marked, in badge order; `OUT_OF_MEMORY` when the heap cannot hold
    /// them.
    ///
    /// # Errors
    /// `OUT_OF_MEMORY` when the heap refuses the list.
    pub fn job_members(&self, id: u64) -> Result<Vec<u64>, u64>
    {
        let mut members = Vec::new();
        for entry in self
            .entries
            .iter()
            .filter(|e| e.tree.job == id && id != 0 && !e.is_marked())
        {
            members
                .try_reserve(1)
                .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
            members.push(entry.badge);
        }
        Ok(members)
    }

    /// The badges of the top members of the job `id`: its live members whose
    /// parent is no member, so every member is one of them or below exactly
    /// one of them. Their subtrees' pages are the job's pages (`LIST_JOBS`).
    ///
    /// # Errors
    /// `OUT_OF_MEMORY` when the heap refuses the list.
    pub fn job_top_members(&self, id: u64) -> Result<Vec<u64>, u64>
    {
        let mut tops = Vec::new();
        for entry in self
            .entries
            .iter()
            .filter(|e| e.tree.job == id && id != 0 && e.end.is_none())
        {
            let parent_member = self
                .find_by_badge(entry.parent)
                .is_some_and(|p| p.tree.job == id);
            if !parent_member
            {
                tops.try_reserve(1)
                    .map_err(|_| procmgr_errors::OUT_OF_MEMORY)?;
                tops.push(entry.badge);
            }
        }
        Ok(tops)
    }

    /// Bind `observer` to the job a handle of identity `first` names.
    ///
    /// # Errors
    /// `INVALID_BADGE` when it names no live job; `LIMIT` at
    /// [`crate::observers::OBSERVERS_MAX`]; `OUT_OF_MEMORY` when the heap
    /// refuses it. The caller keeps the queue of a refused observer.
    pub fn observe_job(&mut self, first: u64, observer: Observer) -> Result<(), u64>
    {
        let id = self
            .job_named(first)
            .map(|j| j.id)
            .ok_or(procmgr_errors::INVALID_BADGE)?;
        let job = self
            .jobs
            .iter_mut()
            .find(|j| j.id == id)
            .ok_or(procmgr_errors::INVALID_BADGE)?;
        job.observers
            .add(observer)
            .map_err(crate::observers::ObserveRefusal::code)
    }

    /// Begin a `STOP` or a `CONTINUE` (`verb`) of the job
    /// a handle of identity `first` names: record the job's state, so a
    /// member started from then on starts as it says, and take the members
    /// to act on. `Ok(None)` while another verb of the job is acting
    /// ([`Self::end_job_verb`] ends it): the caller waits and asks again.
    ///
    /// # Errors
    /// `INVALID_BADGE` when `first` names no live job; `OUT_OF_MEMORY`
    /// when the heap cannot hold the members, with nothing changed.
    pub fn begin_job_verb(&mut self, first: u64, verb: JobVerbKind)
    -> Result<Option<JobVerb>, u64>
    {
        let stopped = verb == JobVerbKind::Stop;
        let (id, busy) = self
            .job_named(first)
            .map(|j| (j.id, j.busy))
            .ok_or(procmgr_errors::INVALID_BADGE)?;
        if busy
        {
            return Ok(None);
        }
        let members = self.job_members(id)?;
        let job = self
            .jobs
            .iter_mut()
            .find(|j| j.id == id)
            .ok_or(procmgr_errors::INVALID_BADGE)?;
        let changed = job.stopped != stopped;
        job.stopped = stopped;
        job.busy = true;
        Ok(Some(JobVerb {
            id,
            members,
            changed,
        }))
    }

    /// End the verb [`Self::begin_job_verb`] or [`Self::begin_start`] began on
    /// the job `id`; a job that has ended since changes nothing.
    pub fn end_job_verb(&mut self, id: u64)
    {
        if let Some(job) = self.jobs.iter_mut().find(|j| j.id == id && id != 0)
        {
            job.busy = false;
        }
    }

    /// Begin a destroy of the job `id`: mark every member doomed, with
    /// everything below it and every create one of them has in progress, and
    /// every create in progress that joins the job
    /// ([`Self::doom_job_creates`]), so from this hold on none of them adds a
    /// member. A member `ended` finds already ended is left for the caller to
    /// end as its reap would ([`Self::end_process`]), one at a time
    /// ([`JobDoom::ended`]), unless it is below a marked one.
    ///
    /// The marks read each entry a fixed number of times, whatever the job's
    /// members, and `ended` is asked once of each member not yet marked.
    pub fn doom_job(&mut self, id: u64, mut ended: impl FnMut(&ProcessEntry) -> bool) -> JobDoom
    {
        if id == 0
        {
            return JobDoom::default();
        }
        let turn = self.begin_marks();
        let mut found = self.doom_job_creates(id);
        for entry in self
            .entries
            .iter_mut()
            .filter(|e| e.tree.job == id && !e.is_marked())
        {
            found = true;
            if !ended(entry)
            {
                entry.doom(turn);
            }
        }
        let _ = self.doom_descendants(turn);
        JobDoom {
            found,
            ended: self
                .entries
                .iter()
                .find(|e| e.tree.job == id && !e.is_marked())
                .map(|e| e.badge),
        }
    }

    /// Mark every create in progress that joins the job `id` doomed, so
    /// its insert is refused ([`Self::insert`]) and the job ends with its
    /// release, whatever its creator: a create whose creator ended in flight
    /// is in no subtree a destroy of a member marks. Returns whether one was
    /// marked.
    pub fn doom_job_creates(&mut self, id: u64) -> bool
    {
        let mut doomed = false;
        for pending in self.pending.iter_mut().filter(|p| p.job == id && id != 0)
        {
            pending.doomed = true;
            doomed = true;
        }
        doomed
    }

    /// Whether the process `badge` may be started.
    ///
    /// # Errors
    /// The `START_PROCESS` refusal, in this order: `INVALID_BADGE` for no
    /// live process, or one a destroy has marked; `ALREADY_STARTED`;
    /// `VIEW_PENDING` ([`Self::view_ready`]); `LOG_SOURCE_UNSET`
    /// ([`TreePlace::log_at_start`]).
    pub fn start_refusal(&self, badge: u64) -> Result<(), u64>
    {
        let entry = self
            .find_by_badge(badge)
            .filter(|entry| !entry.doomed)
            .ok_or(procmgr_errors::INVALID_BADGE)?;
        if entry.started
        {
            return Err(procmgr_errors::ALREADY_STARTED);
        }
        if !self.view_ready(badge)
        {
            return Err(procmgr_errors::VIEW_PENDING);
        }
        entry.tree.log_at_start().map(|_| ())
    }

    /// How `START_PROCESS` starts the process `badge`, whose job's last verb
    /// says whether it starts held ([`StartStep`]). A start that holds it is
    /// one more verb of the job, so no `STOP` or `CONTINUE` of the job acts
    /// between the hold and the start.
    ///
    /// # Errors
    /// As [`Self::start_refusal`]'s, before anything of the job is read, so a
    /// refused start changes nothing.
    pub fn begin_start(&mut self, badge: u64) -> Result<StartStep, u64>
    {
        self.start_refusal(badge)?;
        let id = self.find_by_badge(badge).map_or(0, |entry| entry.tree.job);
        let Some(job) = self.jobs.iter_mut().find(|j| j.id == id && id != 0)
        else
        {
            return Ok(StartStep::Start);
        };
        if job.busy
        {
            return Ok(StartStep::Wait);
        }
        if !job.stopped
        {
            return Ok(StartStep::Start);
        }
        job.busy = true;
        Ok(StartStep::Hold(id))
    }

    /// The observers of the job `id`, for the post of a job verb.
    pub fn job_observers(&self, id: u64) -> impl Iterator<Item = &Observer>
    {
        self.jobs
            .iter()
            .filter(move |j| j.id == id && id != 0)
            .flat_map(|j| j.observers.iter())
    }

    /// Whether `root` is a live process a tree configuration marked a job
    /// root.
    fn is_job_root(&self, root: u64) -> bool
    {
        self.find_by_badge(root).is_some_and(|e| e.tree.job_root)
    }

    /// One page of the listing of the jobs of the job root `root` after the
    /// key `after` (`None`: the listing's first page), in ascending key
    /// order, into `out`: each job's key, id and first process's name.
    /// Returns the count written. The first page draws a fresh key for each
    /// of the root's jobs from `draw`, masked to [`JOB_KEY_MASK`], nonzero
    /// and unique among the keys of every live job, so a key of an earlier
    /// listing, or another root's, names none of this root's jobs. A job made
    /// between two pages carries no key of this listing and is not listed.
    ///
    /// # Errors
    /// `INVALID_BADGE` when `root` is no live job root; `OUT_OF_MEMORY`
    /// when `draw` fails, or gives no fresh key in [`KEY_DRAWS_MAX`] draws.
    pub fn list_jobs(
        &mut self,
        root: u64,
        after: Option<u64>,
        mut draw: impl FnMut() -> Option<u64>,
        out: &mut [(u64, u64, ProcessName)],
    ) -> Result<usize, u64>
    {
        if !self.is_job_root(root)
        {
            return Err(procmgr_errors::INVALID_BADGE);
        }
        self.find_live_jobs();
        if after.is_none()
        {
            for idx in 0..self.jobs.len()
            {
                if self.jobs.get(idx).is_none_or(|j| j.root != root || !j.live)
                {
                    continue;
                }
                let key = self.fresh_key(&mut draw)?;
                if let Some(job) = self.jobs.get_mut(idx)
                {
                    job.key = key;
                }
            }
        }
        let mut cursor = after.unwrap_or(0);
        let mut count = 0usize;
        for slot in out.iter_mut()
        {
            let Some(next) = self
                .jobs
                .iter()
                .filter(|j| j.root == root && j.live && j.key > cursor)
                .min_by_key(|j| j.key)
            else
            {
                break;
            };
            *slot = (next.key, next.id, next.name);
            cursor = next.key;
            // `count` counts the slots of `out`, so it cannot overflow.
            count = count.saturating_add(1);
        }
        Ok(count)
    }

    /// A key no live job carries, nonzero, within [`JOB_KEY_MASK`].
    fn fresh_key(&self, draw: &mut impl FnMut() -> Option<u64>) -> Result<u64, u64>
    {
        for _ in 0..KEY_DRAWS_MAX
        {
            let key = draw().ok_or(procmgr_errors::OUT_OF_MEMORY)? & JOB_KEY_MASK;
            if key != 0 && self.jobs.iter().all(|j| j.key != key)
            {
                return Ok(key);
            }
        }
        Err(procmgr_errors::OUT_OF_MEMORY)
    }

    /// The id of the live job of the job root `root` the root's latest
    /// listing gave the key `key`.
    ///
    /// # Errors
    /// `INVALID_BADGE` when `root` is no live job root; `INVALID_ARGUMENT`
    /// when no live job of it carries the key.
    pub fn job_of_key(&self, root: u64, key: u64) -> Result<u64, u64>
    {
        if !self.is_job_root(root)
        {
            return Err(procmgr_errors::INVALID_BADGE);
        }
        self.jobs
            .iter()
            .find(|j| j.root == root && j.key == key && key != 0)
            .map(|j| j.id)
            .filter(|id| self.is_live_job(*id))
            .ok_or(procmgr_errors::INVALID_ARGUMENT)
    }

    /// Serve one `CONFIGURE_TREE` round from the session creator held by
    /// `holder` for the process `target`. A commit that applies the
    /// job-root mark first calls `mint`, which mints the job root the reply
    /// carries; its refusal is the round's, with nothing changed. A
    /// `TREE_LOG_SOURCE` round of a session's source keeps its endpoint as
    /// the entry's `ProcessEntry::log_source`, which the entry's teardown
    /// deletes; on a refusal the caller deletes it. Returns whether the commit
    /// applied the mark (and `mint` made the cap).
    ///
    /// # Errors
    /// In the order checked: `INVALID_BADGE` when `target` names no live
    /// process, or one a destroy has marked; `UNAUTHORIZED` when the holder
    /// did not create it on its session creator (its parent is not the
    /// holder, or it was not created on the kind); `ALREADY_STARTED` after
    /// its start; `COMMITTED` after its commit; `INVALID_ARGUMENT` for a
    /// mark or a log source staged twice, or a session's source whose endpoint
    /// is `0`, which would record a session's source and name none; `mint`'s
    /// code.
    pub fn configure_tree(
        &mut self,
        holder: u64,
        target: u64,
        round: TreeRound,
        mint: impl FnOnce() -> Result<(), u64>,
    ) -> Result<bool, u64>
    {
        let entry = self
            .find_mut_by_badge(target)
            .filter(|e| !e.doomed)
            .ok_or(procmgr_errors::INVALID_BADGE)?;
        if entry.parent != holder || holder == 0 || !entry.tree.session_root
        {
            return Err(procmgr_errors::UNAUTHORIZED);
        }
        if entry.started
        {
            return Err(procmgr_errors::ALREADY_STARTED);
        }
        if entry.tree.config.committed
        {
            return Err(procmgr_errors::COMMITTED);
        }
        match round
        {
            TreeRound::JobRoot if entry.tree.config.job_root =>
            {
                Err(procmgr_errors::INVALID_ARGUMENT)
            }
            TreeRound::JobRoot =>
            {
                entry.tree.config.job_root = true;
                Ok(false)
            }
            TreeRound::NoOptOut if entry.tree.config.marks.no_opt_out =>
            {
                Err(procmgr_errors::INVALID_ARGUMENT)
            }
            TreeRound::NoOptOut =>
            {
                entry.tree.config.marks.no_opt_out = true;
                Ok(false)
            }
            TreeRound::Unsealed if entry.tree.config.marks.unsealed =>
            {
                Err(procmgr_errors::INVALID_ARGUMENT)
            }
            TreeRound::Unsealed =>
            {
                entry.tree.config.marks.unsealed = true;
                Ok(false)
            }
            TreeRound::LogSource(_) if entry.tree.config.log != LogConfig::Unset =>
            {
                Err(procmgr_errors::INVALID_ARGUMENT)
            }
            TreeRound::LogSource(LogSource::Session { endpoint: 0, .. }) =>
            {
                Err(procmgr_errors::INVALID_ARGUMENT)
            }
            TreeRound::LogSource(source) =>
            {
                entry.tree.config.log = match source
                {
                    LogSource::System => LogConfig::System,
                    LogSource::Session { endpoint, service } =>
                    {
                        entry.log_source = endpoint;
                        if service
                        {
                            LogConfig::Service
                        }
                        else
                        {
                            LogConfig::Session
                        }
                    }
                };
                Ok(false)
            }
            TreeRound::Commit =>
            {
                let marked = entry.tree.config.job_root;
                if marked
                {
                    mint()?;
                }
                entry.tree.config.committed = true;
                entry.tree.job_root = marked;
                entry.tree.attrs.marks = entry.tree.config.marks;
                Ok(marked)
            }
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::names::NameCapture;
    use crate::teardowns::Teardown;
    use crate::tests::{drain, end_and_take, entry_with_badge, exited, stop};
    use crate::{CreateAnswer, CreateOn, ProcessTable};

    const HOLDER: u64 = 0x10;
    const LEADER: u64 = 0x20;

    fn named(name: &[u8]) -> ProcessName
    {
        let mut capture = NameCapture::default();
        capture.feed(name);
        capture.feed(&[0]);
        capture.name()
    }

    /// Create `badge` from `creator` as procmgr does: reserve, then insert.
    fn create(table: &mut ProcessTable, badge: u64, creator: u64, on: CreateOn)
    {
        assert_eq!(table.reserve_badge(badge, creator, on), Ok(()));
        let entry = ProcessEntry {
            name: named(&badge.to_le_bytes()[..1]),
            ..entry_with_badge(badge)
        };
        assert_eq!(table.insert(entry), Ok(()));
    }

    /// End `badge` as a reap does; returns the observers of a job it ended.
    fn end(table: &mut ProcessTable, badge: u64) -> Vec<Observer>
    {
        end_and_take(table, badge).1
    }

    fn job_of(table: &ProcessTable, badge: u64) -> u64
    {
        table.find_by_badge(badge).map_or(0, |e| e.tree.job)
    }

    /// The holder, a session root it created, marked a job root by a
    /// committed configuration.
    fn table_with_root() -> ProcessTable
    {
        let mut table = ProcessTable::new();
        assert_eq!(table.insert(entry_with_badge(HOLDER)), Ok(()));
        create(&mut table, LEADER, HOLDER, CreateOn::SessionCreator);
        let staged = table.configure_tree(HOLDER, LEADER, TreeRound::JobRoot, || {
            panic!("a stage mints nothing")
        });
        assert_eq!(staged, Ok(false));
        assert_eq!(
            table.configure_tree(HOLDER, LEADER, TreeRound::Commit, || Ok(())),
            Ok(true)
        );
        table
    }

    /// Create `badge` from `creator` as [`create`] does, its label asking
    /// for the private image.
    fn create_private(table: &mut ProcessTable, badge: u64, creator: u64, on: CreateOn)
    {
        assert_eq!(table.reserve_badge(badge, creator, on), Ok(()));
        let mut entry = entry_with_badge(badge);
        entry.tree.attrs.private_image = true;
        assert_eq!(table.insert(entry), Ok(()));
    }

    fn private(table: &ProcessTable, badge: u64) -> bool
    {
        table
            .find_by_badge(badge)
            .is_some_and(|e| e.tree.attrs.private_image)
    }

    // Defect caught: a session's leader asking for the private image while a
    // child it creates attaches the shared one, or a create that asks for it
    // off a session creator marking a tree, so its children too load private.
    #[test]
    fn a_private_image_asked_on_a_session_creator_marks_the_tree()
    {
        let mut table = ProcessTable::new();
        assert_eq!(table.insert(entry_with_badge(HOLDER)), Ok(()));
        create_private(&mut table, LEADER, HOLDER, CreateOn::SessionCreator);
        assert!(private(&table, LEADER) && table.creates_private(LEADER));
        // Every create below the leader is marked, whatever its label asked.
        create(&mut table, 0x30, LEADER, CreateOn::Other);
        create(&mut table, 0x31, 0x30, CreateOn::Other);
        assert!(private(&table, 0x30) && private(&table, 0x31));
        assert!(table.creates_private(0x31));
        // The holder is not marked, so its other creates share.
        assert!(!table.creates_private(HOLDER));
        create(&mut table, 0x40, HOLDER, CreateOn::SessionCreator);
        create(&mut table, 0x41, 0x40, CreateOn::Other);
        assert!(!private(&table, 0x40) && !private(&table, 0x41));
        // Asked off a session creator, the create alone is private.
        create_private(&mut table, 0x42, 0x40, CreateOn::Other);
        assert!(!private(&table, 0x42) && !table.creates_private(0x42));
        create(&mut table, 0x43, 0x42, CreateOn::Other);
        assert!(!private(&table, 0x43));
        assert!(!table.creates_private(0x99));
    }

    // Defect caught: a process created in a session registered with the full
    // pool status, one outside every session registered without it, or the
    // attribute lost a generation down the tree.
    #[test]
    fn a_session_root_and_everything_below_it_create_in_session()
    {
        let mut table = ProcessTable::new();
        assert_eq!(table.insert(entry_with_badge(HOLDER)), Ok(()));
        assert!(!table.creates_in_session(HOLDER, CreateOn::Other));
        assert!(!table.creates_in_session(0, CreateOn::Other));
        assert!(table.creates_in_session(HOLDER, CreateOn::SessionCreator));
        create(&mut table, LEADER, HOLDER, CreateOn::SessionCreator);
        create(&mut table, 0x30, LEADER, CreateOn::Other);
        create(&mut table, 0x31, 0x30, CreateOn::Other);
        for badge in [LEADER, 0x30, 0x31]
        {
            assert!(
                table
                    .find_by_badge(badge)
                    .is_some_and(|e| e.tree.attrs.session),
                "{badge:#x}"
            );
            assert!(
                table.creates_in_session(badge, CreateOn::Other),
                "{badge:#x}"
            );
        }
        // The holder's other creates, and a badge no entry holds, are outside.
        create(&mut table, 0x40, HOLDER, CreateOn::Other);
        assert!(!table.creates_in_session(0x40, CreateOn::Other));
        assert!(!table.creates_in_session(0x99, CreateOn::Other));
    }

    // Defect caught: a session whose profile denies the opt-out whose leader,
    // or a process below it, still declares itself undebuggable or
    // core-less; the mark applied before the commit or staged twice.
    #[test]
    fn a_committed_no_opt_out_mark_is_inherited_and_refuses_the_declarations()
    {
        let mut table = ProcessTable::new();
        assert_eq!(table.insert(entry_with_badge(HOLDER)), Ok(()));
        create(&mut table, LEADER, HOLDER, CreateOn::SessionCreator);
        let round = |t: &mut ProcessTable, r| t.configure_tree(HOLDER, LEADER, r, || Ok(()));
        assert_eq!(round(&mut table, TreeRound::NoOptOut), Ok(false));
        assert_eq!(
            round(&mut table, TreeRound::NoOptOut),
            Err(procmgr_errors::INVALID_ARGUMENT)
        );
        assert_eq!(table.opt_out(LEADER), Ok(()), "staged, not committed");
        // No job root staged, so the commit mints nothing.
        assert_eq!(
            table.configure_tree(HOLDER, LEADER, TreeRound::Commit, || panic!("no mint")),
            Ok(false)
        );
        assert_eq!(table.opt_out(LEADER), Err(procmgr_errors::UNAUTHORIZED));
        create(&mut table, 0x30, LEADER, CreateOn::Other);
        create(&mut table, 0x31, 0x30, CreateOn::Other);
        assert_eq!(table.opt_out(0x31), Err(procmgr_errors::UNAUTHORIZED));
        // Outside the marked tree the declarations stand.
        assert_eq!(table.opt_out(HOLDER), Ok(()));
        create(&mut table, 0x40, HOLDER, CreateOn::SessionCreator);
        assert_eq!(table.opt_out(0x40), Ok(()));
        assert_eq!(table.opt_out(0x99), Err(procmgr_errors::INVALID_BADGE));
        // Defect caught: a restore of a declared process refused to the
        // un-badged creator as if it named no process.
        assert_eq!(table.opt_out(0), Err(procmgr_errors::INVALID_BADGE));
        assert_eq!(table.restores_declared(0), Ok(()));
        assert_eq!(table.restores_declared(HOLDER), Ok(()));
        assert_eq!(
            table.restores_declared(LEADER),
            Err(procmgr_errors::UNAUTHORIZED)
        );
        assert_eq!(
            table.restores_declared(0x99),
            Err(procmgr_errors::INVALID_BADGE)
        );
    }

    /// Record on `badge` the identity of an entry of `identifier`, whose
    /// seal carries `runs-unsealed` when `runner` is.
    fn give_app(table: &mut ProcessTable, badge: u64, identifier: &[u8], runner: Runner)
    {
        let app = crate::app_create::AppRecord::new(&[1; 64], &[2; 64], identifier, b"run");
        let identity = crate::app_create::AppIdentity {
            creates_agents: runner == Runner::Unsealed,
            ..crate::app_create::AppIdentity::new(app.unwrap(), None)
        };
        table.find_mut_by_badge(badge).expect("live entry").app = Some(identity);
    }

    /// Whether an entry's seal carries `runs-unsealed` ([`give_app`]).
    #[derive(Clone, Copy, PartialEq)]
    enum Runner
    {
        Unsealed,
        Sealed,
    }

    // Defect caught: an agent created in a tree whose profile does not allow
    // unsealed code, or by its leader, or by an entry whose seal does not
    // carry runs-unsealed; the mark applied before the commit, staged twice,
    // or not inherited, so an agent of an admitted process may not create
    // the agents its creator could; an agent recorded as other than its
    // creator's app.
    #[test]
    fn a_committed_unsealed_mark_admits_agents_below_the_leader_alone()
    {
        let mut table = ProcessTable::new();
        assert_eq!(table.insert(entry_with_badge(HOLDER)), Ok(()));
        create(&mut table, LEADER, HOLDER, CreateOn::SessionCreator);
        let round = |t: &mut ProcessTable, r| t.configure_tree(HOLDER, LEADER, r, || Ok(()));
        assert_eq!(round(&mut table, TreeRound::Unsealed), Ok(false));
        assert_eq!(
            round(&mut table, TreeRound::Unsealed),
            Err(procmgr_errors::INVALID_ARGUMENT)
        );
        assert_eq!(round(&mut table, TreeRound::JobRoot), Ok(false));
        give_app(&mut table, LEADER, b"test.seraph.leader", Runner::Unsealed);
        create(&mut table, 0x30, LEADER, CreateOn::Other);
        give_app(&mut table, 0x30, b"test.seraph.runner", Runner::Unsealed);
        let refused = Err(procmgr_errors::UNAUTHORIZED);
        assert_eq!(
            table.agent_identity(0x30).map(|_| ()),
            refused,
            "created before the commit"
        );
        assert_eq!(round(&mut table, TreeRound::Commit), Ok(true));
        assert_eq!(
            table.agent_identity(LEADER).map(|_| ()),
            refused,
            "a job root"
        );
        create(&mut table, 0x31, LEADER, CreateOn::Other);
        give_app(&mut table, 0x31, b"test.seraph.runner", Runner::Unsealed);
        let agent = table.agent_identity(0x31).expect("admitted");
        assert!(agent.agent && agent.creates_agents && agent.interpreter.is_none());
        assert_eq!(agent.app.identifier(), b"test.seraph.runner");
        create(&mut table, 0x32, 0x31, CreateOn::Other);
        table.find_mut_by_badge(0x32).expect("live entry").app = Some(agent);
        assert!(table.agent_identity(0x32).is_ok(), "an agent's agent");
        create(&mut table, 0x33, LEADER, CreateOn::Other);
        give_app(&mut table, 0x33, b"test.seraph.plain", Runner::Sealed);
        assert_eq!(
            table.agent_identity(0x33).map(|_| ()),
            refused,
            "no runs-unsealed"
        );
        create(&mut table, 0x34, LEADER, CreateOn::Other);
        assert_eq!(
            table.agent_identity(0x34).map(|_| ()),
            refused,
            "no identity"
        );
        // Outside the marked tree no entry creates an agent.
        create(&mut table, 0x40, HOLDER, CreateOn::SessionCreator);
        assert_eq!(
            round(&mut table, TreeRound::Commit),
            Err(procmgr_errors::COMMITTED)
        );
        create(&mut table, 0x41, 0x40, CreateOn::Other);
        give_app(&mut table, 0x41, b"test.seraph.runner", Runner::Unsealed);
        assert_eq!(
            table.agent_identity(0x41).map(|_| ()),
            refused,
            "unmarked tree"
        );
        assert_eq!(table.agent_identity(0x99).map(|_| ()), refused, "no entry");
    }

    // Defect caught: a session's source whose endpoint is 0 recorded, so the
    // process starts with no log capability and its children take one on the
    // system's log.
    #[test]
    fn a_session_source_without_an_endpoint_is_refused()
    {
        let mut table = ProcessTable::new();
        assert_eq!(table.insert(entry_with_badge(HOLDER)), Ok(()));
        create(&mut table, LEADER, HOLDER, CreateOn::SessionCreator);
        for service in [false, true]
        {
            let source = |endpoint| TreeRound::LogSource(LogSource::Session { endpoint, service });
            assert_eq!(
                table.configure_tree(HOLDER, LEADER, source(0), || Ok(())),
                Err(procmgr_errors::INVALID_ARGUMENT)
            );
        }
        let entry = table.find_by_badge(LEADER).expect("live entry");
        assert_eq!(entry.tree.config.log, LogConfig::Unset);
        assert_eq!(entry.log_source, 0);
    }

    // Defect caught: a session root started with no log source stated, so
    // its lines take an origin its creator never chose; a source staged
    // twice, or one staged after the commit; a session source's endpoint not
    // kept for the start's mint and the children's; a process off a session
    // creator refused its start, though its create installed its cap.
    #[test]
    fn a_session_root_starts_only_on_a_committed_log_source()
    {
        let mut table = ProcessTable::new();
        assert_eq!(table.insert(entry_with_badge(HOLDER)), Ok(()));
        create(&mut table, LEADER, HOLDER, CreateOn::SessionCreator);
        let at_start = |t: &ProcessTable, b| t.find_by_badge(b).map(|e| e.tree.log_at_start());
        let unset = Some(Err(procmgr_errors::LOG_SOURCE_UNSET));
        assert_eq!(at_start(&table, LEADER), unset, "nothing stated");
        let round = |t: &mut ProcessTable, b, r| t.configure_tree(HOLDER, b, r, || Ok(()));
        let session = TreeRound::LogSource(LogSource::Session {
            endpoint: 0x77,
            service: false,
        });
        assert_eq!(round(&mut table, LEADER, session), Ok(false));
        assert_eq!(at_start(&table, LEADER), unset, "staged, not committed");
        assert_eq!(
            round(&mut table, LEADER, TreeRound::LogSource(LogSource::System)),
            Err(procmgr_errors::INVALID_ARGUMENT)
        );
        assert_eq!(round(&mut table, LEADER, TreeRound::Commit), Ok(false));
        assert_eq!(at_start(&table, LEADER), Some(Ok(LogStart::Session)));
        assert_eq!(
            table.find_by_badge(LEADER).map(|e| e.log_source),
            Some(0x77)
        );
        // The view service: a service of the session.
        create(&mut table, 0x40, HOLDER, CreateOn::SessionCreator);
        let service = TreeRound::LogSource(LogSource::Session {
            endpoint: 0x78,
            service: true,
        });
        assert_eq!(round(&mut table, 0x40, service), Ok(false));
        assert_eq!(round(&mut table, 0x40, TreeRound::Commit), Ok(false));
        assert_eq!(at_start(&table, 0x40), Some(Ok(LogStart::Service)));
        // The configuration reader: the system's source, no endpoint kept.
        create(&mut table, 0x50, HOLDER, CreateOn::SessionCreator);
        let system = TreeRound::LogSource(LogSource::System);
        assert_eq!(round(&mut table, 0x50, system), Ok(false));
        assert_eq!(round(&mut table, 0x50, TreeRound::Commit), Ok(false));
        assert_eq!(at_start(&table, 0x50), Some(Ok(LogStart::System)));
        assert_eq!(table.find_by_badge(0x50).map(|e| e.log_source), Some(0));
        assert_eq!(
            round(&mut table, 0x50, system),
            Err(procmgr_errors::COMMITTED)
        );
        // A commit that states no source leaves the process unstartable.
        create(&mut table, 0x60, HOLDER, CreateOn::SessionCreator);
        assert_eq!(round(&mut table, 0x60, TreeRound::Commit), Ok(false));
        assert_eq!(at_start(&table, 0x60), unset);
        // Off a session creator the create installed the cap.
        create(&mut table, 0x30, LEADER, CreateOn::Other);
        assert_eq!(at_start(&table, 0x30), Some(Ok(LogStart::AtCreate)));
        assert_eq!(at_start(&table, HOLDER), Some(Ok(LogStart::AtCreate)));
    }

    // Defect caught: a create whose creator ends before its insert taking its
    // parent's attributes, outside the marked tree, in place of its creator's.
    #[test]
    fn a_child_takes_the_attributes_its_creator_had_at_the_reservation()
    {
        let mut table = ProcessTable::new();
        assert_eq!(table.insert(entry_with_badge(HOLDER)), Ok(()));
        create_private(&mut table, LEADER, HOLDER, CreateOn::SessionCreator);
        assert_eq!(table.reserve_badge(0x30, LEADER, CreateOn::Other), Ok(()));
        assert_eq!(end(&mut table, LEADER), []);
        assert_eq!(table.insert(entry_with_badge(0x30)), Ok(()));
        assert!(private(&table, 0x30));
        assert!(
            table
                .find_by_badge(0x30)
                .is_some_and(|e| e.tree.attrs.session)
        );
    }

    fn observer(queue: u64) -> Observer
    {
        Observer {
            queue,
            correlator: queue,
            transitions: true,
        }
    }

    fn listing(
        table: &mut ProcessTable,
        root: u64,
        keys: &mut impl Iterator<Item = u64>,
    ) -> Vec<(u64, u64)>
    {
        let mut out = [(0, 0, ProcessName::EMPTY); 4];
        let count = table
            .list_jobs(root, None, || keys.next(), &mut out)
            .expect("a live root lists");
        out.iter()
            .take(count)
            .map(|&(key, id, _)| (key, id))
            .collect()
    }

    // Defect caught: a job root's creates sharing a job id, a member's create
    // drawing a fresh id, the root itself in a job of its own, or a job named
    // other than after its first process.
    #[test]
    fn a_job_roots_creates_start_jobs_and_their_creates_inherit_them()
    {
        let mut table = table_with_root();
        assert_eq!(job_of(&table, LEADER), 0);
        create(&mut table, 0x30, LEADER, CreateOn::Other);
        create(&mut table, 0x40, LEADER, CreateOn::Other);
        create(&mut table, 0x31, 0x30, CreateOn::Other);
        create(&mut table, 0x32, 0x31, CreateOn::Other);
        let (a, b) = (job_of(&table, 0x30), job_of(&table, 0x40));
        assert!(a != 0 && b != 0 && a != b);
        assert_eq!(job_of(&table, 0x31), a);
        assert_eq!(job_of(&table, 0x32), a);
        assert_eq!(
            table.job_named(0x30).map(|j| (j.id, j.root)),
            Some((a, LEADER))
        );
        assert_eq!(table.job_named(0x30).map(|j| j.name), Some(named(&[0x30])));
        assert!(table.job_named(0x31).is_none());
        assert_eq!(table.job_members(a), Ok(vec![0x30, 0x31, 0x32]));
        // A process created outside a job root's tree is in no job.
        create(&mut table, 0x50, HOLDER, CreateOn::Other);
        create(&mut table, 0x51, 0x50, CreateOn::Other);
        assert_eq!(job_of(&table, 0x51), 0);
    }

    // Defect caught: a job ended, or its first badge handed to a new
    // process, while a member lives; a member re-parented out of its job or
    // counted twice in the job's pages; the job's end not handed over when
    // its last member, a create in progress among them, ends.
    #[test]
    fn a_job_lives_until_its_last_member_and_a_reparented_member_counts_once()
    {
        let mut table = table_with_root();
        create(&mut table, 0x30, LEADER, CreateOn::Other);
        create(&mut table, 0x31, 0x30, CreateOn::Other);
        create(&mut table, 0x32, 0x31, CreateOn::Other);
        let a = job_of(&table, 0x30);
        assert_eq!(table.observe_job(0x30, observer(0x900)), Ok(()));
        assert_eq!(table.job_top_members(a), Ok(vec![0x30]));
        // The first process ends: its child takes the root as its parent and
        // keeps its job, and is a top member, the only one.
        assert_eq!(end(&mut table, 0x30), []);
        assert_eq!(
            table.find_by_badge(0x31).map(|e| (e.parent, e.tree.job)),
            Some((LEADER, a))
        );
        assert_eq!(table.job_top_members(a), Ok(vec![0x31]));
        assert!(table.job_named(0x30).is_some());
        assert!(table.badge_in_use(0x30));
        assert_eq!(
            table.reserve_badge(0x30, LEADER, CreateOn::Other),
            Err(InsertError::BadgeInUse)
        );
        // A member whose member parent ends is a top member beside the other.
        assert_eq!(end(&mut table, 0x31), []);
        assert_eq!(table.job_top_members(a), Ok(vec![0x32]));
        // A create in progress keeps the job alive past its creator.
        assert_eq!(table.reserve_badge(0x33, 0x32, CreateOn::Other), Ok(()));
        assert_eq!(end(&mut table, 0x32), []);
        assert!(table.job_named(0x30).is_some());
        assert_eq!(table.release_badge(0x33), vec![observer(0x900)]);
        assert!(table.job_named(0x30).is_none());
        assert!(!table.badge_in_use(0x30));
    }

    // Defect caught: a job's end handed over at the refusal of its last
    // create, or at the end of its refused child's teardown, while the
    // teardown of a member still runs, so the job's observers are posted its
    // end before that member's is posted and its memory is back.
    #[test]
    fn a_job_ends_after_the_teardown_of_every_member()
    {
        for inserted in [false, true]
        {
            let mut table = table_with_root();
            create(&mut table, 0x30, LEADER, CreateOn::Other);
            let a = job_of(&table, 0x30);
            assert_eq!(table.observe_job(0x30, observer(0x900)), Ok(()));
            assert_eq!(table.reserve_badge(0x31, 0x30, CreateOn::Other), Ok(()));
            if inserted
            {
                let mut child = entry_with_badge(0x31);
                child.unanswered = true;
                assert_eq!(table.insert(child), Ok(()));
            }
            assert!(table.doom_job(a, |_| false).found);
            stop(&mut table, 0x30);
            assert!(matches!(
                table.next_teardown(),
                Some(Teardown::Process(e)) if e.badge == 0x30
            ));
            // The create is refused and ends while the member's teardown runs.
            if inserted
            {
                assert_eq!(table.answer_create(0x31, || true), CreateAnswer::Refused);
                assert!(table.take_refused(0x31, |_| ()).is_some());
                assert_eq!(table.end_refused(0x31), []);
            }
            else
            {
                assert_eq!(table.release_badge(0x31), []);
            }
            assert!(table.badge_in_use(0x30));
            assert_eq!(table.end_teardown(0x30), [observer(0x900)]);
            assert!(!table.badge_in_use(0x30));
            assert_eq!(table.end_teardown(0x30), []);
        }
    }

    // Defect caught: a refused child counted out of its job before its own
    // teardown ends, the member's having ended first; or one a held reclaim
    // counts out a second time, so the job ends while a member lives.
    #[test]
    fn a_job_counts_each_teardown_out_once_at_its_end()
    {
        let mut table = table_with_root();
        create(&mut table, 0x30, LEADER, CreateOn::Other);
        create(&mut table, 0x31, 0x30, CreateOn::Other);
        create(&mut table, 0x32, 0x31, CreateOn::Other);
        assert_eq!(table.observe_job(0x30, observer(0x900)), Ok(()));
        assert!(table.take_refused(0x32, |_| ()).is_some());
        table.entry_mut(0x31).expect("inserted").started = true;
        assert_eq!(table.arm_dma_hold(0x31), Ok(()));
        assert!(table.end_process(0x31, exited(0), |_| {}));
        stop(&mut table, 0x31);
        let Some(Teardown::Process(held)) = table.next_teardown()
        else
        {
            panic!("0x31's teardown may begin");
        };
        assert!(table.holds_mut().park(&held));
        assert_eq!(table.end_teardown(0x31), []);
        assert!(table.release_hold(0x31));
        assert!(matches!(table.next_teardown(), Some(Teardown::Reclaim(_))));
        assert_eq!(table.end_teardown(0x31), []);
        // The first process and the refused child are left.
        assert_eq!(end(&mut table, 0x30), []);
        assert_eq!(table.end_refused(0x32), [observer(0x900)]);
    }

    // Defect caught: a destroy of a job that leaves a create of the job in
    // progress, whose creator ended in flight, to complete after the destroy
    // answered, so the job outlives it.
    #[test]
    fn a_job_destroy_dooms_the_jobs_creates_in_progress()
    {
        let mut table = table_with_root();
        create(&mut table, 0x30, LEADER, CreateOn::Other);
        create(&mut table, 0x31, 0x30, CreateOn::Other);
        let a = job_of(&table, 0x30);
        assert_eq!(table.observe_job(0x30, observer(0x900)), Ok(()));
        assert_eq!(table.reserve_badge(0x34, 0x31, CreateOn::Other), Ok(()));
        // The creator and the first process exit: the create is in no
        // member's subtree, and no live member is left to destroy.
        assert_eq!(end(&mut table, 0x31), []);
        assert_eq!(end(&mut table, 0x30), []);
        assert!(table.job_named(0x30).is_some());
        assert_eq!(
            table.doom_job(a, |_| panic!("no member is left to ask of")),
            JobDoom {
                found: true,
                ended: None
            }
        );
        assert_eq!(
            table.insert(entry_with_badge(0x34)),
            Err(InsertError::CreatorEnded)
        );
        assert_eq!(table.release_badge(0x34), vec![observer(0x900)]);
        assert!(table.job_named(0x30).is_none());
        // A job with no create in progress dooms nothing, nor another job's.
        create(&mut table, 0x40, LEADER, CreateOn::Other);
        assert_eq!(table.reserve_badge(0x41, LEADER, CreateOn::Other), Ok(()));
        assert!(!table.doom_job_creates(job_of(&table, 0x40)));
        assert!(!table.doom_job_creates(0));
        assert_eq!(table.doom_job(0, |_| false), JobDoom::default());
    }

    // Defect caught: a destroy of a job that marks one member's subtree at a
    // time, so the members it has not reached go on creating members and the
    // destroy never ends.
    #[test]
    fn a_job_destroy_marks_every_member_at_once()
    {
        let mut table = table_with_root();
        create(&mut table, 0x30, LEADER, CreateOn::Other);
        create(&mut table, 0x31, 0x30, CreateOn::Other);
        create(&mut table, 0x32, 0x30, CreateOn::Other);
        let a = job_of(&table, 0x30);
        // The first process ends, so its children are two subtrees.
        assert_eq!(end(&mut table, 0x30), []);
        assert_eq!(table.job_top_members(a), Ok(vec![0x31, 0x32]));
        assert_eq!(
            table.doom_job(a, |_| false),
            JobDoom {
                found: true,
                ended: None
            }
        );
        for member in [0x31, 0x32]
        {
            assert_eq!(
                table.reserve_badge(0x40, member, CreateOn::Other),
                Err(InsertError::CreatorEnded)
            );
        }
        // The job is live for no request from the mark on, and its badge is
        // no other process's until its last member's teardown.
        assert!(table.job_named(0x30).is_none());
        assert!(table.badge_in_use(0x30));
        assert_eq!(
            table.observe_job(0x30, observer(0x900)),
            Err(procmgr_errors::INVALID_BADGE)
        );
        let taken = drain(&mut table);
        assert_eq!(
            taken.iter().map(|e| e.badge).collect::<Vec<_>>(),
            [0x31, 0x32]
        );
        assert!(!table.badge_in_use(0x30));
        // The root and its other processes are not the job's.
        assert!(table.find_by_badge(LEADER).is_some_and(|e| !e.doomed));
        assert_eq!(table.doom_job(a, |_| false), JobDoom::default());
    }

    // Defect caught: a member that had ended torn down as a destroyed one,
    // or left out of the destroy, so whether the reaper or the destroy came
    // first changes its end.
    #[test]
    fn a_job_destroy_leaves_ended_members_to_their_reap()
    {
        let mut table = table_with_root();
        create(&mut table, 0x30, LEADER, CreateOn::Other);
        create(&mut table, 0x31, 0x30, CreateOn::Other);
        create(&mut table, 0x32, 0x31, CreateOn::Other);
        let a = job_of(&table, 0x30);
        // 0x30 has ended; 0x32 has too, below 0x31, which runs.
        let mut has_ended = |e: &ProcessEntry| matches!(e.badge, 0x30 | 0x32);
        assert_eq!(
            table.doom_job(a, &mut has_ended),
            JobDoom {
                found: true,
                ended: Some(0x30)
            }
        );
        assert!(
            [0x31, 0x32]
                .iter()
                .all(|&b| table.find_by_badge(b).is_some_and(|e| e.doomed))
        );
        assert_eq!(end(&mut table, 0x30), []);
        assert_eq!(table.doom_job(a, &mut has_ended), JobDoom::default());
    }

    // Defect caught: a job's end posted while a member lives, or not at all
    // when its last member ends; an ended root still listing its jobs.
    #[test]
    fn the_last_members_end_hands_over_the_jobs_observers_and_a_roots_end_unlists()
    {
        let mut table = table_with_root();
        create(&mut table, 0x30, LEADER, CreateOn::Other);
        create(&mut table, 0x31, 0x30, CreateOn::Other);
        assert_eq!(table.observe_job(0x30, observer(0x900)), Ok(()));
        assert_eq!(
            table.observe_job(0x31, observer(0x901)),
            Err(procmgr_errors::INVALID_BADGE)
        );
        assert_eq!(end(&mut table, 0x31), []);
        assert_eq!(end(&mut table, 0x30), vec![observer(0x900)]);
        create(&mut table, 0x40, LEADER, CreateOn::Other);
        let mut keys = [5, 6].into_iter();
        assert_eq!(listing(&mut table, LEADER, &mut keys).len(), 1);
        assert_eq!(end(&mut table, LEADER), []);
        assert!(table.job_named(0x40).is_some_and(|j| j.root == 0));
        let mut out = [(0, 0, ProcessName::EMPTY); 4];
        assert_eq!(
            table.list_jobs(LEADER, None, || Some(9), &mut out),
            Err(procmgr_errors::INVALID_BADGE)
        );
        assert_eq!(
            table.job_of_key(LEADER, 5),
            Err(procmgr_errors::INVALID_BADGE)
        );
    }

    // Defect caught: a listing key reused across live jobs, zero, or past
    // 47 bits; a key surviving the next listing's first page; a page out of
    // key order or resuming at the wrong job; another root's job listed.
    #[test]
    fn listing_keys_are_fresh_unique_and_redrawn_at_each_first_page()
    {
        let mut table = table_with_root();
        create(&mut table, 0x30, LEADER, CreateOn::Other);
        create(&mut table, 0x40, LEADER, CreateOn::Other);
        create(&mut table, 0x50, LEADER, CreateOn::Other);
        let (a, b, c) = (
            job_of(&table, 0x30),
            job_of(&table, 0x40),
            job_of(&table, 0x50),
        );
        // A zero draw and a repeated draw are drawn again; the mask is applied.
        let mut keys = [0, 7, 7, (1 << 47) | 3, 2].into_iter();
        let first = listing(&mut table, LEADER, &mut keys);
        let ids: Vec<u64> = first.iter().map(|&(_, id)| id).collect();
        assert_eq!(
            first.iter().map(|&(key, _)| key).collect::<Vec<_>>(),
            vec![2, 3, 7]
        );
        assert_eq!(ids, vec![c, b, a]);
        assert_eq!(table.job_of_key(LEADER, 7), Ok(a));
        // A resumed page starts after its key and draws nothing.
        let mut out = [(0, 0, ProcessName::EMPTY); 4];
        let count = table
            .list_jobs(
                LEADER,
                Some(3),
                || panic!("a resumed page draws no key"),
                &mut out,
            )
            .expect("a live root lists");
        assert_eq!((count, out[0].0), (1, 7));
        // A job made between two pages carries no key of the listing.
        create(&mut table, 0x60, LEADER, CreateOn::Other);
        let count = table
            .list_jobs(
                LEADER,
                Some(0),
                || panic!("a resumed page draws no key"),
                &mut out,
            )
            .expect("a live root lists");
        assert_eq!(count, 3);
        // The next listing's first page redraws every key.
        let mut keys = [11, 12, 13, 14].into_iter();
        assert_eq!(listing(&mut table, LEADER, &mut keys).len(), 4);
        assert_eq!(
            table.job_of_key(LEADER, 7),
            Err(procmgr_errors::INVALID_ARGUMENT)
        );
        assert_eq!(
            table.job_of_key(LEADER, 0),
            Err(procmgr_errors::INVALID_ARGUMENT)
        );
        assert_eq!(table.job_of_key(LEADER, 11), Ok(a));
        // Draws that never give a fresh key, and a failed draw, fail the page.
        let mut out = [(0, 0, ProcessName::EMPTY); 4];
        assert_eq!(
            table.list_jobs(LEADER, None, || Some(12), &mut out),
            Err(procmgr_errors::OUT_OF_MEMORY)
        );
        assert_eq!(
            table.list_jobs(LEADER, None, || None, &mut out),
            Err(procmgr_errors::OUT_OF_MEMORY)
        );
        // A process that is no job root lists nothing.
        assert_eq!(
            table.list_jobs(0x30, None, || Some(1), &mut out),
            Err(procmgr_errors::INVALID_BADGE)
        );
    }

    // Defect caught: a tree configuration accepted from another holder, for
    // a process not created on a session creator, after its start or its
    // commit; a refusal checked out of order; a mark applied with no job
    // root minted, or a failed mint leaving the configuration committed.
    #[test]
    fn a_tree_configuration_is_refused_in_order_and_commits_once()
    {
        let mut table = ProcessTable::new();
        assert_eq!(table.insert(entry_with_badge(HOLDER)), Ok(()));
        create(&mut table, LEADER, HOLDER, CreateOn::SessionCreator);
        create(&mut table, 0x21, HOLDER, CreateOn::Other);
        let ok = || Ok(());
        assert_eq!(
            table.configure_tree(HOLDER, 0x99, TreeRound::JobRoot, ok),
            Err(procmgr_errors::INVALID_BADGE)
        );
        assert_eq!(
            table.configure_tree(0x77, LEADER, TreeRound::JobRoot, ok),
            Err(procmgr_errors::UNAUTHORIZED)
        );
        assert_eq!(
            table.configure_tree(HOLDER, 0x21, TreeRound::JobRoot, ok),
            Err(procmgr_errors::UNAUTHORIZED)
        );
        assert_eq!(
            table.configure_tree(HOLDER, LEADER, TreeRound::JobRoot, ok),
            Ok(false)
        );
        assert_eq!(
            table.configure_tree(HOLDER, LEADER, TreeRound::JobRoot, ok),
            Err(procmgr_errors::INVALID_ARGUMENT)
        );
        assert_eq!(
            table.configure_tree(HOLDER, LEADER, TreeRound::Commit, || {
                Err(procmgr_errors::OUT_OF_MEMORY)
            }),
            Err(procmgr_errors::OUT_OF_MEMORY)
        );
        assert!(
            table
                .find_by_badge(LEADER)
                .is_some_and(|e| !e.tree.job_root)
        );
        assert_eq!(
            table.configure_tree(HOLDER, LEADER, TreeRound::Commit, ok),
            Ok(true)
        );
        assert!(table.find_by_badge(LEADER).is_some_and(|e| e.tree.job_root));
        assert_eq!(
            table.configure_tree(HOLDER, LEADER, TreeRound::Commit, ok),
            Err(procmgr_errors::COMMITTED)
        );
        // A commit with nothing staged mints nothing; after the start every
        // round is refused, before the commit's own refusal.
        create(&mut table, 0x22, HOLDER, CreateOn::SessionCreator);
        assert_eq!(
            table.configure_tree(HOLDER, 0x22, TreeRound::Commit, || panic!("nothing staged")),
            Ok(false)
        );
        if let Some(entry) = table.find_mut_by_badge(0x22)
        {
            entry.started = true;
        }
        assert_eq!(
            table.configure_tree(HOLDER, 0x22, TreeRound::JobRoot, ok),
            Err(procmgr_errors::ALREADY_STARTED)
        );
        // A destroy's mark reads as no live process.
        assert!(table.doom_subtree(LEADER));
        assert_eq!(
            table.configure_tree(HOLDER, LEADER, TreeRound::Commit, ok),
            Err(procmgr_errors::INVALID_BADGE)
        );
    }

    // Defect caught: two verbs of one job acting at once, a verb's state not
    // recorded for a member started later, or the job's observers posted a
    // verb that changed nothing.
    #[test]
    fn job_verbs_record_the_jobs_state_one_at_a_time()
    {
        let mut table = table_with_root();
        create(&mut table, 0x30, LEADER, CreateOn::Other);
        create(&mut table, 0x31, 0x30, CreateOn::Other);
        let a = job_of(&table, 0x30);
        let begun = table.begin_job_verb(0x30, JobVerbKind::Stop);
        assert_eq!(
            begun,
            Ok(Some(JobVerb {
                id: a,
                members: vec![0x30, 0x31],
                changed: true,
            }))
        );
        assert_eq!(table.begin_job_verb(0x30, JobVerbKind::Continue), Ok(None));
        table.end_job_verb(a);
        let again = table.begin_job_verb(0x30, JobVerbKind::Stop);
        assert!(again.is_ok_and(|v| v.is_some_and(|v| !v.changed)));
        table.end_job_verb(a);
        assert!(
            table
                .begin_job_verb(0x30, JobVerbKind::Continue)
                .is_ok_and(|v| v.is_some_and(|v| v.changed))
        );
        assert_eq!(
            table.begin_job_verb(0x31, JobVerbKind::Stop),
            Err(procmgr_errors::INVALID_BADGE)
        );
    }

    // Defect caught: a member of a stopped job started with no hold of its
    // space, or started while a verb of its job acts, so a CONTINUE between
    // the hold and the start leaves it held in a running job.
    #[test]
    fn a_start_in_a_stopped_job_is_a_verb_of_the_job_that_holds_first()
    {
        let mut table = table_with_root();
        create(&mut table, 0x30, LEADER, CreateOn::Other);
        create(&mut table, 0x31, 0x30, CreateOn::Other);
        let a = job_of(&table, 0x30);
        assert_eq!(table.begin_start(0x31), Ok(StartStep::Start));
        // LEADER, a job root, is in no job.
        assert_eq!(job_of(&table, LEADER), 0);
        assert!(
            table
                .begin_job_verb(0x30, JobVerbKind::Stop)
                .is_ok_and(|v| v.is_some())
        );
        assert_eq!(table.begin_start(0x31), Ok(StartStep::Wait));
        table.end_job_verb(a);
        assert_eq!(table.begin_start(0x31), Ok(StartStep::Hold(a)));
        assert_eq!(table.begin_job_verb(0x30, JobVerbKind::Continue), Ok(None));
        table.end_job_verb(a);
        assert!(
            table
                .begin_job_verb(0x30, JobVerbKind::Continue)
                .is_ok_and(|v| v.is_some())
        );
        table.end_job_verb(a);
        assert_eq!(table.begin_start(0x31), Ok(StartStep::Start));
    }

    // Defect caught: a start the label refuses holding the process's space,
    // or marking its job busy with no verb to end.
    #[test]
    fn a_refused_start_changes_nothing_of_the_job()
    {
        let mut table = table_with_root();
        create(&mut table, 0x30, LEADER, CreateOn::Other);
        create(&mut table, 0x31, 0x30, CreateOn::Other);
        create(&mut table, 0x32, 0x30, CreateOn::Other);
        create(&mut table, 0x33, 0x30, CreateOn::Other);
        create(&mut table, 0x34, 0x30, CreateOn::SessionCreator);
        let a = job_of(&table, 0x30);
        assert!(matches!(
            table.begin_job_verb(0x30, JobVerbKind::Stop),
            Ok(Some(_))
        ));
        table.end_job_verb(a);
        if let Some(entry) = table.find_mut_by_badge(0x31)
        {
            entry.started = true;
        }
        if let Some(entry) = table.find_mut_by_badge(0x32)
        {
            entry.doomed = true;
        }
        for (badge, code) in [
            (0x99, procmgr_errors::INVALID_BADGE),
            (0x31, procmgr_errors::ALREADY_STARTED),
            (0x32, procmgr_errors::INVALID_BADGE),
            (0x34, procmgr_errors::LOG_SOURCE_UNSET),
        ]
        {
            assert_eq!(table.begin_start(badge), Err(code), "{badge:#x}");
        }
        assert_eq!(table.begin_start(0x33), Ok(StartStep::Hold(a)));
    }

    // Defect caught: a STOP, a CONTINUE or an INTERRUPT of a job answered
    // SUCCESS while a member's refusal left it running, or refused because a
    // member ended meanwhile; an INTERRUPT of a job with no member left
    // answered as posted.
    #[test]
    fn a_job_verb_answers_the_first_refusal_of_a_live_member()
    {
        use procmgr_errors::{INVALID_BADGE, OUT_OF_MEMORY, SPACE_HELD, SUCCESS};
        let answers = |codes: &[u64]| {
            let mut answers = MemberAnswers::default();
            for &code in codes
            {
                answers.add(code);
            }
            (answers.state_verb(), answers.interrupt())
        };
        assert_eq!(answers(&[SUCCESS, INVALID_BADGE]), (SUCCESS, Ok(())));
        assert_eq!(
            answers(&[SUCCESS, SPACE_HELD, INVALID_BADGE, OUT_OF_MEMORY, SUCCESS]),
            (SPACE_HELD, Err(SPACE_HELD))
        );
        for none_left in [&[][..], &[INVALID_BADGE, INVALID_BADGE]]
        {
            assert_eq!(answers(none_left), (SUCCESS, Err(INVALID_BADGE)));
        }
    }

    // Defect caught: a process's own SEND, or a kind that names no child,
    // reading as a handle of the job its badge's process is the first of.
    #[test]
    fn only_a_handle_of_a_child_names_a_job()
    {
        use ipc::badge::Kind;
        use ipc::procmgr_labels::{
            JOB_CONTROL_HANDLE, JOB_ROOT, LAUNCHER_HANDLE, PROCESS_HANDLE, SESSION_CREATOR,
            VIEW_INSTALLER,
        };
        for kind in [PROCESS_HANDLE, LAUNCHER_HANDLE, JOB_CONTROL_HANDLE]
        {
            assert!(names_job(kind));
        }
        for kind in [Kind::new::<0>(), SESSION_CREATOR, VIEW_INSTALLER, JOB_ROOT]
        {
            assert!(!names_job(kind));
        }
    }

    /// The size services/procmgr/docs/ipc-interface.md § Jobs and
    /// services/memmgr/docs/memory-pool.md (Server-side charges) state for
    /// procmgr's record of a job: a change here changes those figures.
    #[test]
    fn the_job_record_has_the_documented_size()
    {
        assert_eq!(core::mem::size_of::<Job>(), 144);
    }

    // Defect caught: a tree a process outside the fatal services can make
    // by a create of its own, so one session spreads over many trees and
    // takes a place of the bound on waiting requests for each; a session
    // member, or a service's child, outside its creator's tree; an id that a
    // re-parenting changes; or an id reused, so a new tree shares an old one's
    // place or queue entry.
    #[test]
    fn a_session_creator_or_a_fatal_creator_roots_a_tree_and_other_creates_inherit()
    {
        let mut table = ProcessTable::new();
        let fatal = ProcessEntry {
            fatal: true,
            ..entry_with_badge(0x08)
        };
        assert_eq!(table.insert(fatal), Ok(()));
        create(&mut table, HOLDER, 0, CreateOn::Other);
        create(&mut table, 0x11, HOLDER, CreateOn::Other);
        create(&mut table, LEADER, HOLDER, CreateOn::SessionCreator);
        create(&mut table, 0x21, LEADER, CreateOn::Other);
        create(&mut table, 0x22, 0x21, CreateOn::Other);
        create(&mut table, 0x31, 0x08, CreateOn::Other);
        create(&mut table, 0x32, 0x08, CreateOn::Other);
        create(&mut table, 0x33, 0x31, CreateOn::Other);
        let id = |table: &ProcessTable, badge| table.find_by_badge(badge).map(|e| e.tree.id);
        let holder = id(&table, HOLDER);
        let session = id(&table, LEADER);
        let first = id(&table, 0x31);
        assert_eq!(id(&table, 0x11), holder);
        assert_eq!((id(&table, 0x21), id(&table, 0x22)), (session, session));
        assert_eq!(id(&table, 0x33), first);
        let mut ids = [holder, session, first, id(&table, 0x32)];
        ids.sort_unstable();
        assert!(
            ids.windows(2).all(|w| w[0] < w[1]) && ids[0] > Some(0),
            "{ids:?}"
        );
        // 0x22 is re-parented to the leader and keeps its tree.
        let _ = end(&mut table, 0x21);
        assert_eq!(table.find_by_badge(0x22).map(|e| e.parent), Some(LEADER));
        assert_eq!(id(&table, 0x22), session);
        // A tree ended draws no id again.
        for badge in [0x22, LEADER]
        {
            let _ = end(&mut table, badge);
        }
        create(&mut table, 0x23, HOLDER, CreateOn::SessionCreator);
        assert!(id(&table, 0x23) > ids[3]);
    }
}
