// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/shell/src/launch.rs

//! How the shell starts a command, and what it reads to show the app a
//! command is. The capabilities the process holds decide its launcher
//! ([`Launcher::of_process`]): a session's leader holds its view service's
//! `viewd.resolver` and starts each command in a job of its own; a job's
//! process holds `viewd.job`, which its spawns launch on; a process that
//! holds neither spawns files alone (runtime/ruststd/README.md § Spawning).
//!
//! A leader's job (services/viewd/docs/launch.md § Jobs and badges) has the
//! ceiling `/`, the leader's whole view, so a command's asks are bounded by
//! the launch's rules alone; its `/scratch` is charged to a sub-node of the
//! shell's memory node. A launch the view service refers waits for the
//! leader's answer, which no person can give at a terminal yet: the shell's
//! referral thread refuses each referral as it comes ([`refuse_referrals`]),
//! so a launch fails at once on an ask the rules leave to consent and no
//! grant gives, neither the image's nor, within the grants ceiling, the
//! machine's.

use std::collections::BTreeMap;
use std::io;
use std::os::seraph::process::CommandExt;
use std::process::{Child, Command};

use ipc::procmgr_labels::{self, QueryRootRequest, RootScope};
use ipc::viewd_labels::{self, Paths, ReferralAnswer, ReferralsRequest, ResolveAnswer};
use ipc::{IpcMessage, memmgr_errors, memmgr_labels, procmgr_errors, viewd_errors};
use shell_path::{
    Identity, JobAfterRefusal, JobOrigin, Refusal, app_path, command_name, job_after_refusal,
};

/// The ceiling of every job the shell starts: the root, the leader's whole
/// view.
const CEILING: &[u8] = b"/";

/// How this process starts a command, by the capabilities it holds.
pub enum Launcher
{
    /// A session's leader, holding `viewd.resolver`: a job per command.
    Leader(Jobs),
    /// A job's process, holding `viewd.job`, which its spawns take.
    Job(u64),
    /// A process holding neither: it spawns files alone.
    Files,
}

/// A leader's jobs: the resolver they are started on, the memory node their
/// `/scratch` is charged to, and the job started and not yet launched.
pub struct Jobs
{
    resolver: u64,
    node: Option<u64>,
    /// A job no launch has used, kept for the next command: a job the view
    /// service has installed no view for never ends, so a refused launch
    /// does not spend one of the session's jobs.
    unlaunched: Option<u64>,
}

impl Launcher
{
    /// The launcher of this process: a leader's when it holds
    /// `viewd.resolver`, whose referral thread it starts; a job's process's
    /// when it holds `viewd.job`; otherwise one that spawns files alone.
    #[must_use]
    pub fn of_process() -> Self
    {
        if let Some(resolver) = std::os::seraph::bootstrap_cap(viewd_labels::RESOLVER_NAME)
        {
            let spawned = std::thread::Builder::new()
                .name("referrals".into())
                .spawn(move || refuse_referrals(resolver));
            if let Err(e) = spawned
            {
                std::os::seraph::log!(warn: "the referral thread did not start: {e}");
            }
            return Self::Leader(Jobs {
                resolver,
                node: None,
                unlaunched: None,
            });
        }
        match std::os::seraph::bootstrap_cap(viewd_labels::JOB_NAME)
        {
            Some(job) => Self::Job(job),
            None => Self::Files,
        }
    }

    /// The capability a command's name is resolved on: the leader's
    /// resolver or the process's `viewd.job`; `None` for a process that
    /// holds neither.
    #[must_use]
    pub fn resolver(&self) -> Option<u64>
    {
        match self
        {
            Self::Leader(jobs) => Some(jobs.resolver),
            Self::Job(job) => Some(*job),
            Self::Files => None,
        }
    }

    /// Spawn `command`. A leader
    /// launches each command on a job of its own: a command, an app's file,
    /// or a file no seal names, which std launches as the runner, `seraph.run`
    /// (runtime/ruststd/README.md § Spawning). A job whose
    /// badge launches nothing more (`JOB_LAUNCHED`, `STALE_JOB`, or a badge
    /// revoked when its job ended, which std reports as
    /// `ErrorKind::StaleNetworkFileHandle`) is dropped, and
    /// the launch made once more on a new one when the job was kept from an
    /// earlier command; after any other refusal the job is kept
    /// ([`job_after_refusal`]). Every other spawn is std's alone.
    ///
    /// # Errors
    ///
    /// Those of [`Command::spawn`], and a job the view service does not
    /// start.
    pub fn spawn(&mut self, command: &mut Command) -> io::Result<Child>
    {
        let Self::Leader(jobs) = self
        else
        {
            return command.spawn();
        };
        let origin = if jobs.unlaunched.is_some()
        {
            JobOrigin::Kept
        }
        else
        {
            JobOrigin::New
        };
        let spawned = command.job_badge(jobs.job()?).spawn();
        let e = match spawned
        {
            Ok(child) =>
            {
                jobs.launched();
                return Ok(child);
            }
            Err(e) => e,
        };
        let refusal = if is_spent(&e)
        {
            Refusal::SpentJob
        }
        else
        {
            Refusal::Other
        };
        match job_after_refusal(origin, refusal)
        {
            JobAfterRefusal::Keep => Err(e),
            JobAfterRefusal::Drop =>
            {
                jobs.launched();
                Err(e)
            }
            JobAfterRefusal::Retry =>
            {
                jobs.launched();
                let again = command.job_badge(jobs.job()?).spawn();
                if again.as_ref().map_or_else(is_spent, |_| true)
                {
                    jobs.launched();
                }
                again
            }
        }
    }

    /// The identity of the app the absolute path `path` launches, a command
    /// or an app's file, with its root's scope and label; `None` for a path
    /// launched from its file, or one this process cannot resolve.
    ///
    /// # Errors
    ///
    /// When a call to the view service or to procmgr fails.
    pub fn identity_of(&self, path: &str) -> io::Result<Option<Shown>>
    {
        let Some(resolver) = self.resolver()
        else
        {
            return Ok(None);
        };
        let message = if let Some(name) = command_name(path)
        {
            viewd_labels::resolve_message(name.as_bytes())
        }
        else if let Some((identifier, exec)) = app_path(path)
        {
            viewd_labels::resolve_exec_message(identifier.as_bytes(), exec.as_bytes())
        }
        else
        {
            return Ok(None);
        };
        let Some(message) = message
        else
        {
            return Ok(None);
        };
        let Some(entry) = resolve(resolver, &message)?
        else
        {
            return Ok(None);
        };
        let (scope, label) = root_scope(&entry.pin)?;
        Ok(Some(Shown {
            entry,
            scope,
            label,
        }))
    }
}

/// Whether `e` is the refusal of a job badge that launches nothing more:
/// std maps `JOB_LAUNCHED`, `STALE_JOB` and a call on a revoked badge, a
/// job that ended, and no other refusal, to
/// `ErrorKind::StaleNetworkFileHandle`.
fn is_spent(e: &io::Error) -> bool
{
    e.kind() == io::ErrorKind::StaleNetworkFileHandle
}

impl Jobs
{
    /// The kept unlaunched job, or a new one.
    fn job(&mut self) -> io::Result<u64>
    {
        if let Some(job) = self.unlaunched
        {
            return Ok(job);
        }
        let paths = Paths::new(&[CEILING]).ok_or_else(|| io::Error::other("the job's ceiling"))?;
        let charge = self.charge()?;
        let reply = call(
            self.resolver,
            &viewd_labels::job_badge_message(&paths, charge),
            "JOB_BADGE",
        );
        // A call that delivered the handle took it, and its delete then fails;
        // one that did not left it here.
        let _ = syscall::cap_delete(charge);
        let reply = reply?;
        match (reply.label, reply.caps())
        {
            (viewd_errors::SUCCESS, &[job]) =>
            {
                self.unlaunched = Some(job);
                Ok(job)
            }
            (label, _) =>
            {
                delete_caps(&reply);
                Err(io::Error::other(format!("JOB_BADGE replied {label:#x}")))
            }
        }
    }

    /// Forget the kept job, which a launch used or the view service refused:
    /// the shell holds no badge of a launched job.
    fn launched(&mut self)
    {
        if let Some(job) = self.unlaunched.take()
        {
            let _ = syscall::cap_delete(job);
        }
    }

    /// A charge-only handle of the jobs' node (`NODE_CHARGE_HANDLE`), which
    /// `JOB_BADGE` hands the view service. The node is a sub-node of the
    /// shell's own with no max of its own (`CREATE_SUB_NODE`), made on first
    /// use.
    fn charge(&mut self) -> io::Result<u64>
    {
        let node = if let Some(node) = self.node
        {
            node
        }
        else
        {
            let msg = IpcMessage::builder(memmgr_labels::CREATE_SUB_NODE)
                .word(0, u64::MAX)
                .word(1, 0)
                .build();
            let memmgr = std::os::seraph::startup_info().memmgr_endpoint;
            let node = one_cap(&call(memmgr, &msg, "CREATE_SUB_NODE")?, "CREATE_SUB_NODE")?;
            self.node = Some(node);
            node
        };
        let msg = IpcMessage::new(memmgr_labels::NODE_CHARGE_HANDLE);
        one_cap(
            &call(node, &msg, "NODE_CHARGE_HANDLE")?,
            "NODE_CHARGE_HANDLE",
        )
    }
}

/// The one cap of memmgr's `SUCCESS` reply `reply` to `what`.
fn one_cap(reply: &IpcMessage, what: &str) -> io::Result<u64>
{
    match (reply.label, reply.caps())
    {
        (memmgr_errors::SUCCESS, &[cap]) => Ok(cap),
        (label, _) =>
        {
            delete_caps(reply);
            Err(io::Error::other(format!("{what} replied {label:#x}")))
        }
    }
}

/// An app's entry a name or a path resolves to: its identifier, its entry's
/// name and its root's pin.
pub struct Resolved
{
    identifier: Vec<u8>,
    entry: Vec<u8>,
    pin: [u8; 64],
}

/// A resolved entry with its root's scope and label, as procmgr answers
/// them.
pub struct Shown
{
    entry: Resolved,
    scope: u64,
    label: Vec<u8>,
}

impl Shown
{
    /// The identity to show.
    #[must_use]
    pub fn identity(&self) -> Identity<'_>
    {
        Identity {
            identifier: &self.entry.identifier,
            entry: &self.entry.entry,
            scope: self.scope,
            label: &self.label,
        }
    }
}

/// The entry the resolve request `message` names, resolved on `resolver`
/// (`RESOLVE_COMMAND` or `RESOLVE_APP`); `None` when the view service
/// answers other than `SUCCESS`. The directory caps of the reply are
/// deleted: the shell reads no app through them.
///
/// # Errors
///
/// When the call fails.
fn resolve(resolver: u64, message: &IpcMessage) -> io::Result<Option<Resolved>>
{
    let reply = call(resolver, message, "RESOLVE")?;
    let answer = if reply.label == viewd_errors::SUCCESS
    {
        ResolveAnswer::from_reply(&reply).map(|answer| Resolved {
            identifier: answer.identifier.to_vec(),
            entry: answer.entry.to_vec(),
            pin: answer.pin,
        })
    }
    else
    {
        None
    };
    delete_caps(&reply);
    Ok(answer)
}

/// The scope this process's tree gives the root of `pin`, and its label,
/// as procmgr answers `QUERY_ROOT`.
///
/// # Errors
///
/// When the call fails or procmgr refuses it.
fn root_scope(pin: &[u8; 64]) -> io::Result<(u64, Vec<u8>)>
{
    let mut builder = IpcMessage::builder(procmgr_labels::QUERY_ROOT);
    let request = QueryRootRequest { pin: *pin };
    for (index, word) in request.words().into_iter().enumerate()
    {
        builder = builder.word(index, word);
    }
    let procmgr = std::os::seraph::startup_info().procmgr_endpoint;
    let reply = call(procmgr, &builder.build(), "QUERY_ROOT")?;
    delete_caps(&reply);
    if reply.label != procmgr_errors::SUCCESS
    {
        return Err(io::Error::other(format!(
            "QUERY_ROOT replied {:#x}",
            reply.label
        )));
    }
    RootScope::decode(&reply, 0)
        .map(|root| (root.scope, root.label.to_vec()))
        .ok_or_else(|| io::Error::other("QUERY_ROOT replied no scope"))
}

/// The identities of the commands `names` lists, each resolved on
/// `resolver`, with its root's scope and label; `None` for a name the view
/// service does not resolve. Each root is asked of procmgr once.
///
/// # Errors
///
/// When a call fails, or procmgr refuses one.
pub fn identities(resolver: u64, names: &[String]) -> io::Result<Vec<Option<Shown>>>
{
    let mut roots: BTreeMap<[u8; 64], (u64, Vec<u8>)> = BTreeMap::new();
    let mut shown = Vec::with_capacity(names.len());
    for name in names
    {
        let Some(message) = viewd_labels::resolve_message(name.as_bytes())
        else
        {
            shown.push(None);
            continue;
        };
        let Some(entry) = resolve(resolver, &message)?
        else
        {
            shown.push(None);
            continue;
        };
        let (scope, label) = if let Some(root) = roots.get(&entry.pin)
        {
            root.clone()
        }
        else
        {
            let root = root_scope(&entry.pin)?;
            roots.insert(entry.pin, root.clone());
            root
        };
        shown.push(Some(Shown {
            entry,
            scope,
            label,
        }));
    }
    Ok(shown)
}

/// Serve the leader's referrals on `resolver`: watch them with a
/// notification's signal (`REFERRAL_WATCH`), and at each signal read every
/// pending referral (`REFERRAL_NEXT`) and refuse it (`REFERRAL_REFUSE`),
/// logging which app's entry was refused. A terminal shell asks no person's
/// consent, so a launch with an ask the rules leave to consent, which neither
/// an image grant nor a machine grant gives, is refused at once rather than at
/// the referral's deadline. Returns when the watch cannot be set up or the view
/// service stops answering.
fn refuse_referrals(resolver: u64)
{
    let notification =
        std::os::seraph::object_slab_retype(std::os::seraph::NOTIFICATION_RETYPE_BYTES, |slab| {
            syscall::cap_create_notification(slab).ok()
        });
    let Some(notification) = notification
    else
    {
        std::os::seraph::log!(warn: "referrals: no notification");
        return;
    };
    if watch_referrals(resolver, notification)
    {
        while refuse_pending(resolver) && syscall::notification_wait(notification).is_ok()
        {}
    }
    let _ = syscall::cap_delete(notification);
}

/// Have the view service signal `notification` at each referral
/// (`REFERRAL_WATCH`); whether it does. A failure is logged.
fn watch_referrals(resolver: u64, notification: u64) -> bool
{
    let Ok(signal) = syscall::cap_derive(notification, syscall::RIGHTS_NTF_NOTIFY)
    else
    {
        std::os::seraph::log!(warn: "referrals: the signal did not copy");
        return false;
    };
    let watch = viewd_labels::referrals_message(ReferralsRequest::Watch { signal });
    let reply = call(resolver, &watch, "REFERRALS");
    // As `Jobs::job`'s charge: gone when the call delivered it.
    let _ = syscall::cap_delete(signal);
    match reply
    {
        Ok(reply) =>
        {
            delete_caps(&reply);
            if reply.label != viewd_errors::SUCCESS
            {
                std::os::seraph::log!(warn: "referrals: WATCH replied {:#x}", reply.label);
            }
            reply.label == viewd_errors::SUCCESS
        }
        Err(e) =>
        {
            std::os::seraph::log!(warn: "referrals: {e}");
            false
        }
    }
}

/// Refuse every referral pending on `resolver`; `false` when the view
/// service stops answering, which ends the referral thread.
fn refuse_pending(resolver: u64) -> bool
{
    loop
    {
        let next = viewd_labels::referrals_message(ReferralsRequest::Next { after: 0 });
        let Ok(reply) = call(resolver, &next, "REFERRALS")
        else
        {
            return false;
        };
        delete_caps(&reply);
        let Some(answer) = ReferralAnswer::from_reply(&reply)
        else
        {
            // None pending.
            return true;
        };
        std::os::seraph::log!(
            info: "referrals: refused {} {}: no consent is asked at a terminal",
            String::from_utf8_lossy(answer.identifier),
            String::from_utf8_lossy(answer.entry)
        );
        let refuse = viewd_labels::referrals_message(ReferralsRequest::Refuse {
            ticket: answer.ticket,
        });
        match call(resolver, &refuse, "REFERRALS")
        {
            Ok(reply) =>
            {
                delete_caps(&reply);
                // A ticket that is gone ended on its own; any other refusal
                // would read the same referral again.
                if reply.label != viewd_errors::SUCCESS && reply.label != viewd_errors::NOT_FOUND
                {
                    return false;
                }
            }
            Err(_) => return false,
        }
    }
}

/// The IPC call of `msg` on `cap`, named `what` in its error.
fn call(cap: u64, msg: &IpcMessage, what: &str) -> io::Result<IpcMessage>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page, which
    // nothing else on the thread uses during the call.
    unsafe { ipc::ipc_call(cap, msg, ipc_buf) }
        .map_err(|e| io::Error::other(format!("{what} failed ({e})")))
}

/// Delete every cap `reply` carries.
fn delete_caps(reply: &IpcMessage)
{
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
}
