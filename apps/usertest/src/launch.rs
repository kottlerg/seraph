// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/usertest/src/launch.rs

//! The launch checks: usertest, the leader of its session, launches the
//! programs set's launch apps (`test.seraph.asks.*`, `test.seraph.declares.*`)
//! through the view service and checks each child's view, then what the test
//! profile's image grants grant and withhold, and the referral of an ask the
//! default rules leave to consent, which usertest answers as the leader, then
//! the refusals of a launch and of a job, then the referrals of a launch
//! beyond its job's ceiling, then the volume usertest places under
//! `/volumes` and the launches that name it.
//! The cases follow apps/usertest/README.md § Launch views.

use ipc::viewd_labels::{
    self, LaunchRequest, Paths, ReferralAnswer, ReferralsRequest, ResolveAnswer, TicketRequest,
};
use ipc::{
    IpcMessage, memmgr_errors, memmgr_labels, procmgr_errors, procmgr_labels,
    procmgr_process_state, viewd_errors,
};
use std::io::Read as _;
use std::os::seraph::process::{ArgvEnvCap, CommandExt};
use std::os::seraph::{current_ipc_buf, startup_info};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::report;

/// How long a launched child may run before the check gives up on it.
const CHILD_EXIT_TIMEOUT: Duration = Duration::from_secs(60);

/// The argument a child's argv starts with, before its mode.
const ARGV0: &str = "program-modes";

/// A launch the checks make and expect to succeed.
pub(crate) struct Launch
{
    /// The identifier of the launch app; its last component is its entry's
    /// name.
    pub(crate) identifier: &'static str,
    /// The job's ceiling.
    pub(crate) ceiling: &'static [&'static str],
    /// The paths the launch names.
    pub(crate) paths: &'static [&'static str],
    /// The working directory the launch names, if any.
    pub(crate) cwd: Option<&'static str>,
    /// The checks the child runs on its view.
    pub(crate) checks: &'static [&'static str],
    /// Whether a second launch on the job badge is tried and refused too.
    pub(crate) again: bool,
}

/// The launches that succeed, in order.
const LAUNCHES: [Launch; 15] = [
    Launch {
        identifier: "test.seraph.asks.none",
        ceiling: &[],
        paths: &[],
        cwd: None,
        checks: &[
            "lists:/:apps,scratch,self",
            "lists:/apps:test.seraph.asks.none",
            "lists:/self:bundle",
            "same:/self/bundle:/apps/test.seraph.asks.none",
            "absent:/files",
            "absent:/tmp",
            "absent:/settings",
            "absent:/containers",
            "absent:/groups",
        ],
        again: true,
    },
    Launch {
        identifier: "test.seraph.asks.files",
        ceiling: &["/files"],
        paths: &["/files"],
        cwd: None,
        checks: &["lists:/:apps,files,scratch,self", "writable:/files"],
        again: false,
    },
    Launch {
        identifier: "test.seraph.asks.namespace-read",
        ceiling: &["/files", "/temp"],
        paths: &["/files", "/temp"],
        cwd: None,
        checks: &[
            "lists:/:apps,files,temp,scratch,self",
            "readonly:/files",
            "readonly:/temp",
        ],
        again: false,
    },
    Launch {
        identifier: "test.seraph.asks.temp",
        ceiling: &["/temp"],
        paths: &["/temp"],
        cwd: Some("/temp"),
        checks: &[
            "lists:/:apps,temp,scratch,self",
            "writable:/temp",
            "absent:/tmp",
            "cwd:/temp",
        ],
        again: false,
    },
    Launch {
        identifier: "test.seraph.asks.temp-tmp",
        ceiling: &["/temp"],
        paths: &["/temp"],
        cwd: None,
        checks: &[
            "lists:/:apps,temp,tmp,scratch,self",
            "writable:/tmp",
            "writable:/temp",
        ],
        again: false,
    },
    Launch {
        identifier: "test.seraph.asks.tmp-only",
        ceiling: &[],
        paths: &[],
        cwd: None,
        checks: &["lists:/:apps,scratch,self", "absent:/tmp"],
        again: false,
    },
    Launch {
        identifier: "test.seraph.asks.home",
        ceiling: &["/settings/common"],
        paths: &["/settings/common"],
        cwd: None,
        checks: &[
            "lists:/:apps,settings,scratch,self",
            "lists:/settings:common",
            "writable:/settings/common",
            "absent:/commands",
            "absent:/runtime",
        ],
        again: false,
    },
    Launch {
        identifier: "test.seraph.asks.commands",
        ceiling: &["/commands", "/runtime"],
        paths: &["/commands", "/runtime"],
        cwd: None,
        checks: &[
            "lists:/:apps,commands,runtime,scratch,self",
            "readonly:/commands",
            "writable:/runtime",
            "absent:/settings",
        ],
        again: false,
    },
    Launch {
        identifier: "test.seraph.asks.none",
        ceiling: &[],
        paths: &["/apps/test.seraph.asks.files"],
        cwd: None,
        checks: &[
            "lists:/apps:test.seraph.asks.none,test.seraph.asks.files",
            "readonly:/apps/test.seraph.asks.files",
        ],
        again: false,
    },
    Launch {
        identifier: "test.seraph.asks.none",
        ceiling: &[],
        paths: &[],
        cwd: Some("/apps/test.seraph.asks.none"),
        checks: &["here:/apps/test.seraph.asks.none"],
        again: false,
    },
    Launch {
        identifier: "test.seraph.asks.capability",
        ceiling: &[],
        paths: &[],
        cwd: None,
        checks: &["holds:pwrmgr.deny", "lacks:pwrmgr.shutdown"],
        again: false,
    },
    Launch {
        identifier: "test.seraph.asks.ungranted",
        ceiling: &[],
        paths: &[],
        cwd: None,
        checks: &["lacks:pwrmgr.deny", "clock:timed", "unregistered:timed"],
        again: false,
    },
    Launch {
        identifier: "test.seraph.declares.storage",
        ceiling: &[],
        paths: &[
            "/settings/test.seraph.declares.storage",
            "/containers/test.seraph.declares.storage",
        ],
        cwd: None,
        checks: &[
            "lists:/:apps,settings,containers,groups,scratch,self",
            "lists:/self:bundle,settings,state,cache",
            "lists:/settings:test.seraph.declares.storage",
            "lists:/containers:test.seraph.declares.storage",
            "lists:/containers/test.seraph.declares.storage:state,cache",
            "lists:/groups:test.seraph.declares.shared",
            "same:/self/bundle:/apps/test.seraph.declares.storage",
            "same:/self/settings:/settings/test.seraph.declares.storage",
            "same:/self/state:/containers/test.seraph.declares.storage/state",
            "same:/self/cache:/containers/test.seraph.declares.storage/cache",
            "writable:/self/state",
            "writable:/groups/test.seraph.declares.shared",
            "absent:/settings/common",
            "absent:/files",
        ],
        again: false,
    },
    Launch {
        identifier: "test.seraph.declares.settings",
        ceiling: &[],
        paths: &[],
        cwd: None,
        checks: &[
            "lists:/:apps,settings,scratch,self",
            "lists:/self:bundle,settings",
            "lists:/settings:test.seraph.declares.settings",
            "same:/self/settings:/settings/test.seraph.declares.settings",
            "writable:/self/settings",
            "absent:/containers",
            "absent:/groups",
        ],
        again: false,
    },
    Launch {
        identifier: "test.seraph.broken",
        ceiling: &[],
        paths: &[],
        cwd: None,
        checks: &[
            "lists:/self:bundle",
            "unreadable:/self/bundle/share/block",
            "unreadable:/self/bundle/share/short",
            "absent:/self/bundle/share/unnamed",
        ],
        again: false,
    },
];

/// A launch the checks make and expect the view service to refuse.
struct Refusal
{
    /// The case's name.
    what: &'static str,
    /// The identifier of the launch app.
    identifier: &'static str,
    /// The paths the launch names.
    paths: &'static [&'static str],
    /// The working directory the launch names, if any.
    cwd: Option<&'static str>,
    /// The code the view service answers.
    code: u64,
}

/// The ceiling of the job the refusals share.
const REFUSAL_CEILING: [&str; 1] = ["/temp"];

/// The refusals of an app's launch, in order.
const REFUSALS: [Refusal; 12] = [
    Refusal {
        what: "launch refused: not asked",
        identifier: "test.seraph.asks.none",
        paths: &["/files"],
        cwd: None,
        code: viewd_errors::NOT_ASKED,
    },
    Refusal {
        what: "launch refused: unknown path",
        identifier: "test.seraph.asks.temp",
        paths: &["/nowhere"],
        cwd: None,
        code: viewd_errors::INVALID_ARGUMENT,
    },
    Refusal {
        what: "launch refused: another app's settings",
        identifier: "test.seraph.declares.storage",
        paths: &["/settings/test.seraph.declares.settings"],
        cwd: None,
        code: viewd_errors::NOT_DECLARED,
    },
    Refusal {
        what: "launch refused: a container not declared",
        identifier: "test.seraph.declares.settings",
        paths: &["/containers/test.seraph.declares.settings"],
        cwd: None,
        code: viewd_errors::NOT_DECLARED,
    },
    Refusal {
        what: "launch refused: a tree the caller's view does not hold",
        identifier: "test.seraph.asks.none",
        paths: &["/apps/test.seraph.absent"],
        cwd: None,
        code: viewd_errors::NOT_IN_VIEW,
    },
    Refusal {
        what: "launch refused: a working directory the child's view does not hold",
        identifier: "test.seraph.asks.temp",
        paths: &["/temp"],
        cwd: Some("/files"),
        code: viewd_errors::CWD_ABSENT,
    },
    Refusal {
        what: "launch refused: a working directory under /self",
        identifier: "test.seraph.asks.none",
        paths: &[],
        cwd: Some("/self/bundle"),
        code: viewd_errors::CWD_REFUSED,
    },
    Refusal {
        what: "launch refused: a working directory under the leader's /scratch",
        identifier: "test.seraph.asks.none",
        paths: &[],
        cwd: Some("/scratch"),
        code: viewd_errors::CWD_REFUSED,
    },
    Refusal {
        what: "launch refused: a working directory under /scratch, below it",
        identifier: "test.seraph.asks.none",
        paths: &[],
        cwd: Some("/scratch/d"),
        code: viewd_errors::CWD_REFUSED,
    },
    Refusal {
        what: "launch refused: a working directory with ..",
        identifier: "test.seraph.asks.temp",
        paths: &["/temp"],
        cwd: Some("/temp/../files"),
        code: viewd_errors::INVALID_ARGUMENT,
    },
    Refusal {
        what: "launch refused: an ask beyond the image grant, not asked",
        identifier: BEYOND_APP,
        paths: &["/settings/common"],
        cwd: None,
        code: viewd_errors::NOT_ASKED,
    },
    Refusal {
        what: "launch refused: a manifest that disagrees with the seal",
        identifier: "test.seraph.disagrees",
        paths: &[],
        cwd: None,
        code: viewd_errors::MANIFEST_REFUSED,
    },
];

/// Run the launch cases and log each verdict; the count of failed cases is
/// returned.
pub fn check() -> usize
{
    let Some(resolver) = std::os::seraph::bootstrap_cap(viewd_labels::RESOLVER_NAME)
    else
    {
        return report(
            "launch: no viewd.resolver",
            Err("the session leader holds no resolver".to_string()),
        );
    };
    let mut failed = 0usize;
    for launch in &LAUNCHES
    {
        let what = format!(
            "launch {} {}{}",
            launch.identifier,
            launch.paths.join(","),
            launch.cwd.map_or_default(|cwd| format!(" in {cwd}"))
        );
        let mut extra = 0usize;
        let verdict = succeeds(resolver, launch, &mut extra);
        failed = failed
            .saturating_add(extra)
            .saturating_add(report(&what, verdict));
    }
    failed
        .saturating_add(check_rules(resolver))
        .saturating_add(check_refusals(resolver))
        .saturating_add(check_referrals(resolver))
        .saturating_add(check_volumes(resolver))
        .saturating_add(report(
            "apps: one client's opens refuse no other's",
            opens_beside_a_holder(resolver),
        ))
        .saturating_add(crate::inherit::check(resolver))
        .saturating_add(crate::spawn::check(resolver))
        .saturating_add(crate::runtime::check(resolver))
        .saturating_add(report(
            "launch: the cost of a LAUNCH_VIEW",
            launch_cost(resolver),
        ))
}

/// The `LAUNCH_VIEW`s [`launch_cost`] times.
const COST_LAUNCHES: usize = 8;

/// Time [`COST_LAUNCHES`] `LAUNCH_VIEW`s of the leader's, each of a child
/// of `test.seraph.asks.none` created for it, as the first process of a job
/// of its own, and log their median and their longest: the cost of a launch
/// in the view service, `docs/limits.md`'s figure. Each child is destroyed
/// unstarted, which ends its job.
fn launch_cost(resolver: u64) -> Result<(), String>
{
    let paths = paths_of(&[])?;
    let mut taken = Vec::with_capacity(COST_LAUNCHES);
    for _ in 0..COST_LAUNCHES
    {
        let job =
            job_badge(resolver, &paths)?.map_err(|code| format!("JOB_BADGE refused {code:#x}"))?;
        let created = create_app(resolver, "test.seraph.asks.none", &["spin"]);
        let timed = created.and_then(|handle| {
            let started = Instant::now();
            let code = launch_view(job, (&paths, None), handle);
            let elapsed = started.elapsed();
            destroy(handle);
            code.and_then(|code| expect(code, viewd_errors::SUCCESS))
                .map(|()| elapsed)
        });
        let _ = syscall::cap_delete(job);
        taken.push(timed?);
    }
    taken.sort_unstable();
    let median = taken.get(COST_LAUNCHES / 2).copied().unwrap_or_default();
    let longest = taken.last().copied().unwrap_or_default();
    std::os::seraph::log!(
        "launch cost: median {} us, longest {} us of {COST_LAUNCHES} LAUNCH_VIEWs",
        median.as_micros(),
        longest.as_micros()
    );
    Ok(())
}

/// The paths `names` spell, as `ipc` takes them.
pub(crate) fn paths_of<'a>(names: &[&'a str]) -> Result<Paths<'a>, String>
{
    let bytes: Vec<&[u8]> = names.iter().map(|name| name.as_bytes()).collect();
    Paths::new(&bytes).ok_or_else(|| format!("the paths {names:?} do not encode"))
}

/// Call `target` with `msg`: the reply, whose caps the caller owns. The caps
/// `msg` carries are gone afterwards: one the call moved has a stale handle,
/// whose delete fails, and one a failed call left here is freed
/// (docs/ipc-design.md § Message Format).
pub(crate) fn ipc_call(target: u64, msg: &IpcMessage, what: &str) -> Result<IpcMessage, String>
{
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let answer = unsafe { ipc::ipc_call(target, msg, current_ipc_buf()) };
    for &cap in msg.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    answer.map_err(|e| format!("{what} failed ({e})"))
}

/// Delete the caps of `reply`.
pub(crate) fn delete_caps(reply: &IpcMessage)
{
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// The node every job's `/scratch` is charged to: a sub-node of
/// usertest's own with no max of its own (`CREATE_SUB_NODE`), made on first
/// use, whose handle state lives as usertest does.
fn jobs_node() -> Result<u64, String>
{
    static NODE: OnceLock<u64> = OnceLock::new();
    if let Some(&node) = NODE.get()
    {
        return Ok(node);
    }
    let msg = IpcMessage::builder(memmgr_labels::CREATE_SUB_NODE)
        .word(0, u64::MAX)
        .word(1, 0)
        .build();
    let reply = ipc_call(startup_info().memmgr_endpoint, &msg, "CREATE_SUB_NODE")?;
    match (reply.label, reply.caps())
    {
        (memmgr_errors::SUCCESS, &[node]) => Ok(*NODE.get_or_init(|| node)),
        (label, _) =>
        {
            delete_caps(&reply);
            Err(format!("CREATE_SUB_NODE replied {label:#x}"))
        }
    }
}

/// The pages charged to [`jobs_node`] but for its metadata: those of the
/// jobs' `/scratch`es. memmgr rechecks the pages it holds back while an
/// address space maps them first (`RELEASE_MEMORY_CAPS` of no grant).
pub(crate) fn scratch_pages() -> Result<u64, String>
{
    let recheck = IpcMessage::builder(memmgr_labels::RELEASE_MEMORY_CAPS)
        .word(0, 0)
        .build();
    let reply = ipc_call(
        startup_info().memmgr_endpoint,
        &recheck,
        "RELEASE_MEMORY_CAPS",
    )?;
    if reply.label != memmgr_errors::SUCCESS
    {
        return Err(format!("RELEASE_MEMORY_CAPS replied {:#x}", reply.label));
    }
    let usage = ipc_call(
        jobs_node()?,
        &IpcMessage::new(memmgr_labels::NODE_QUERY_USAGE),
        "NODE_QUERY_USAGE",
    )?;
    if usage.label != memmgr_errors::SUCCESS
    {
        return Err(format!("NODE_QUERY_USAGE replied {:#x}", usage.label));
    }
    Ok(usage.word(0).saturating_sub(usage.word(6)))
}

/// A charge-only handle of [`jobs_node`] (`NODE_CHARGE_HANDLE`), for a
/// `JOB_BADGE` to hand the view service.
fn job_charge() -> Result<u64, String>
{
    let reply = ipc_call(
        jobs_node()?,
        &IpcMessage::new(memmgr_labels::NODE_CHARGE_HANDLE),
        "NODE_CHARGE_HANDLE",
    )?;
    match (reply.label, reply.caps())
    {
        (memmgr_errors::SUCCESS, &[charge]) => Ok(charge),
        (label, _) =>
        {
            delete_caps(&reply);
            Err(format!("NODE_CHARGE_HANDLE replied {label:#x}"))
        }
    }
}

/// Start a job with the ceiling `paths`, its `/scratch` charged to
/// [`jobs_node`]: the code the view service answers, and on `SUCCESS` the
/// job badge.
pub(crate) fn job_badge(resolver: u64, paths: &Paths<'_>) -> Result<Result<u64, u64>, String>
{
    let reply = ipc_call(
        resolver,
        &viewd_labels::job_badge_message(paths, job_charge()?),
        "JOB_BADGE",
    )?;
    if reply.label != viewd_errors::SUCCESS
    {
        delete_caps(&reply);
        return Ok(Err(reply.label));
    }
    match reply.caps()
    {
        &[badge] => Ok(Ok(badge)),
        caps =>
        {
            delete_caps(&reply);
            Err(format!("JOB_BADGE replied {} caps", caps.len()))
        }
    }
}

/// The entry name of the app `identifier`: its last component.
fn entry_of(identifier: &str) -> &str
{
    identifier.rsplit('.').next().unwrap_or(identifier)
}

/// Resolve the entry of the app `identifier` (`RESOLVE_APP`): the app's
/// directory, which the caller owns, and the pin and seal hash of its
/// entry.
pub(crate) fn resolve_app(
    resolver: u64,
    identifier: &str,
) -> Result<(u64, [u8; 64], [u8; 64]), String>
{
    let entry = entry_of(identifier);
    let request = viewd_labels::resolve_app_message(identifier.as_bytes(), entry.as_bytes())
        .ok_or_else(|| format!("RESOLVE_APP of {identifier} {entry} does not encode"))?;
    let reply = ipc_call(resolver, &request, "RESOLVE_APP")?;
    if reply.label != viewd_errors::SUCCESS
    {
        delete_caps(&reply);
        return Err(format!("RESOLVE_APP replied {:#x}", reply.label));
    }
    let Some(answer) = ResolveAnswer::from_reply(&reply)
    else
    {
        delete_caps(&reply);
        return Err("RESOLVE_APP replied a malformed answer".to_string());
    };
    let Some((&directory, rest)) = reply.caps().split_first()
    else
    {
        return Err("RESOLVE_APP replied no directory".to_string());
    };
    // An interpreter's directory is no use to the create.
    for &cap in rest
    {
        let _ = syscall::cap_delete(cap);
    }
    Ok((directory, answer.pin, answer.seal_hash))
}

/// Create the entry of the app `identifier` with `argv` after [`ARGV0`]:
/// the child's launcher handle.
fn create_app(resolver: u64, identifier: &str, argv: &[&str]) -> Result<u64, String>
{
    create_app_with(resolver, identifier, argv, None)
}

/// [`create_app`], with `creator`, when given, the child's creator
/// endpoint, which is gone afterwards.
pub(crate) fn create_app_with(
    resolver: u64,
    identifier: &str,
    argv: &[&str],
    creator: Option<u64>,
) -> Result<u64, String>
{
    let (directory, pin, seal_hash) = match resolve_app(resolver, identifier)
    {
        Ok(found) => found,
        Err(reason) =>
        {
            if let Some(creator) = creator
            {
                let _ = syscall::cap_delete(creator);
            }
            return Err(reason);
        }
    };
    let target = procmgr_labels::AppTarget::Entry {
        pin,
        seal_hash,
        identifier: identifier.as_bytes(),
        entry: entry_of(identifier).as_bytes(),
    };
    // The create moves the directory, whatever its outcome.
    create_child(directory, &target, creator, argv)
}

/// Send `CREATE_FROM_APP` of `target` with the app's directory `directory`,
/// `creator`, when given, the child's creator endpoint, and `argv` after
/// [`ARGV0`]: the child's launcher handle. `directory` and `creator` are
/// gone afterwards.
fn create_child(
    directory: u64,
    target: &procmgr_labels::AppTarget<'_>,
    creator: Option<u64>,
    argv: &[&str],
) -> Result<u64, String>
{
    let gone = || {
        let _ = syscall::cap_delete(directory);
        if let Some(creator) = creator
        {
            let _ = syscall::cap_delete(creator);
        }
    };
    let mut blob = String::from(ARGV0);
    blob.push('\0');
    for arg in argv
    {
        blob.push_str(arg);
        blob.push('\0');
    }
    let count = u64::try_from(argv.len().saturating_add(1)).unwrap_or(u64::MAX);
    let argv_env = match ArgvEnvCap::new(blob.as_bytes(), count, b"", 0)
    {
        Ok(Some(argv_env)) => argv_env,
        Ok(None) =>
        {
            gone();
            return Err("a nonempty argv built no cap".to_string());
        }
        Err(e) =>
        {
            gone();
            return Err(format!("building the argv cap: {e:?}"));
        }
    };
    let answer = send_create(directory, creator, &argv_env, target);
    gone();
    argv_env.settle(answer.as_ref().map_or(0, |(label, _)| *label));
    let (label, caps) = answer.map_err(|e| format!("CREATE_FROM_APP failed ({e})"))?;
    match (label, caps.as_slice())
    {
        (procmgr_errors::SUCCESS, &[handle]) => Ok(handle),
        (label, caps) =>
        {
            for &cap in caps
            {
                let _ = syscall::cap_delete(cap);
            }
            Err(format!(
                "CREATE_FROM_APP replied {label:#x} with {} caps",
                caps.len()
            ))
        }
    }
}

/// The `CREATE_FROM_APP` call of [`create_child`], with `creator` the
/// child's creator endpoint when given: procmgr's reply label and caps, or
/// the call's error. `INVALID_ARGUMENT` with no call for a
/// target that does not encode.
fn send_create(
    directory: u64,
    creator: Option<u64>,
    argv_env: &ArgvEnvCap,
    target: &procmgr_labels::AppTarget<'_>,
) -> Result<(u64, Vec<u64>), i64>
{
    let label = procmgr_labels::CREATE_FROM_APP | procmgr_labels::CREATE_ARGV_ENV;
    let builder = IpcMessage::builder(label).words(0, &argv_env.header_words());
    let Some(builder) = procmgr_labels::with_app_target(builder, label, target)
    else
    {
        return Ok((procmgr_errors::INVALID_ARGUMENT, Vec::new()));
    };
    let sent: Vec<u64> = [Some(directory), creator, Some(argv_env.cap())]
        .into_iter()
        .flatten()
        .collect();
    let mut msg = sent.iter().fold(builder, |b, &cap| b.cap(cap)).build();
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let answer = unsafe {
        ipc::procmgr_busy::call(
            startup_info().procmgr_endpoint,
            &mut msg,
            current_ipc_buf(),
            std::os::seraph::call_time_left,
        )
    };
    // After a `BUSY` refusal the request's caps are those it carried back:
    // stale once the last attempt moved them, and deleted here otherwise.
    if msg.caps() != sent.as_slice()
    {
        for &cap in msg.caps()
        {
            let _ = syscall::cap_delete(cap);
        }
    }
    answer.map(|reply| (reply.label, reply.caps().to_vec()))
}

/// Call the child `handle` names with a message labelled `label`: its first
/// two data words, when procmgr replies `SUCCESS`.
pub(crate) fn call(handle: u64, label: u64, what: &str) -> Result<[u64; 2], String>
{
    let reply = ipc_call(handle, &IpcMessage::new(label), what)?;
    if reply.label == procmgr_errors::SUCCESS
    {
        Ok([reply.word(0), reply.word(1)])
    }
    else
    {
        Err(format!("{what} replied {:#x}", reply.label))
    }
}

/// Destroy the child `handle` names and delete the handle.
pub(crate) fn destroy(handle: u64)
{
    let _ = call(handle, procmgr_labels::DESTROY_PROCESS, "DESTROY_PROCESS");
    let _ = syscall::cap_delete(handle);
}

/// Launch the child `handle` names into `job` with `paths` and the working
/// directory `cwd`: the code the view service answers. The call moves a
/// copy of the launcher handle with the Send right alone, all the view
/// service asks of it; the handle stays.
pub(crate) fn launch_view(
    job: u64,
    (paths, cwd): (&Paths<'_>, Option<&str>),
    handle: u64,
) -> Result<u64, String>
{
    let copy = syscall::cap_derive(handle, syscall::RIGHTS_EP_SEND)
        .map_err(|e| format!("copying the launcher handle failed ({e})"))?;
    let Some(msg) = viewd_labels::launch_view_message(paths, cwd.map(str::as_bytes), copy)
    else
    {
        let _ = syscall::cap_delete(copy);
        return Err(format!("the working directory {cwd:?} does not encode"));
    };
    let reply = ipc_call(job, &msg, "LAUNCH_VIEW")?;
    delete_caps(&reply);
    Ok(reply.label)
}

/// Check the view service answered `want`, naming the code it answered
/// otherwise.
pub(crate) fn expect(found: u64, want: u64) -> Result<(), String>
{
    if found == want
    {
        Ok(())
    }
    else
    {
        Err(format!(
            "the view service replied {found:#x}, not {want:#x}"
        ))
    }
}

/// Start the child `handle` names, wait for its exit, destroy it, and check
/// it exited 0.
fn run(handle: u64) -> Result<(), String>
{
    let outcome = run_to_exit(handle);
    destroy(handle);
    match outcome
    {
        Ok(0) => Ok(()),
        Ok(reason) => Err(format!("the child exited with reason {reason:#x}")),
        Err(reason) => Err(reason),
    }
}

/// Start the child `handle` names and wait for its exit: its reason.
fn run_to_exit(handle: u64) -> Result<u64, String>
{
    call(handle, procmgr_labels::START_PROCESS, "START_PROCESS")?;
    wait_exit(handle)
}

/// Wait for the started child `handle` names to exit: its reason.
pub(crate) fn wait_exit(handle: u64) -> Result<u64, String>
{
    let start = Instant::now();
    loop
    {
        let [state, reason] = call(handle, procmgr_labels::QUERY_PROCESS, "QUERY_PROCESS")?;
        if state == procmgr_process_state::EXITED
        {
            return Ok(reason);
        }
        if start.elapsed() > CHILD_EXIT_TIMEOUT
        {
            return Err("the child did not exit".to_string());
        }
        std::thread::yield_now();
    }
}

/// One launch that succeeds: a job of its own with the launch's paths as its
/// ceiling, the app's entry created with the checks, the launch, and the
/// child run to its exit. A second launch the job refuses is a case of its
/// own, added to `failed`.
pub(crate) fn succeeds(resolver: u64, launch: &Launch, failed: &mut usize) -> Result<(), String>
{
    let ceiling = paths_of(launch.ceiling)?;
    let job =
        job_badge(resolver, &ceiling)?.map_err(|code| format!("JOB_BADGE replied {code:#x}"))?;
    let outcome = paths_of(launch.paths)
        .and_then(|paths| launch_and_run(resolver, job, launch, &paths, failed));
    let _ = syscall::cap_delete(job);
    outcome
}

/// The launch [`other_job_scratch`] makes: a job of its own, whose
/// `/scratch` is empty and writable.
const OTHER_JOB_SCRATCH: Launch = Launch {
    identifier: "test.seraph.asks.none",
    ceiling: &[],
    paths: &[],
    cwd: None,
    checks: &["lists:/scratch:", "writable:/scratch"],
    again: false,
};

/// Launch a child in a job of its own, whose `/scratch` is empty and
/// takes a write, and check it runs to a clean exit. A case [`succeeds`]
/// reports beside its verdict fails this one too.
pub(crate) fn other_job_scratch(resolver: u64) -> Result<(), String>
{
    let mut failed = 0usize;
    succeeds(resolver, &OTHER_JOB_SCRATCH, &mut failed)?;
    match failed
    {
        0 => Ok(()),
        failed => Err(format!("{failed} further cases of its launch failed")),
    }
}

/// The part of [`succeeds`] that holds `job`.
fn launch_and_run(
    resolver: u64,
    job: u64,
    launch: &Launch,
    paths: &Paths<'_>,
    failed: &mut usize,
) -> Result<(), String>
{
    let mut argv = vec!["view"];
    argv.extend_from_slice(launch.checks);
    let handle = create_app(resolver, launch.identifier, &argv)?;
    let launched = launch_view(job, (paths, launch.cwd), handle)
        .and_then(|code| expect(code, viewd_errors::SUCCESS));
    if let Err(reason) = launched
    {
        destroy(handle);
        return Err(reason);
    }
    if launch.again
    {
        let verdict = second_launch(resolver, job, launch);
        *failed = failed.saturating_add(report("launch: a job's second leader launch", verdict));
    }
    if launch.identifier == SCOPED
    {
        let verdict = system_root(handle, launch.identifier);
        *failed = failed.saturating_add(report("launch: a launched app's root scope", verdict));
    }
    run(handle)
}

/// The launch whose child's identity [`system_root`] checks.
const SCOPED: &str = "test.seraph.asks.none";

/// `QUERY_IDENTITY` of the launched child `handle` names, created from the
/// app `identifier` of the programs set, which the build root seals: procmgr
/// answers its record with the system scope, the boot store's, and the
/// root's label (services/procmgr/docs/ipc-interface.md § Label 40:
/// `QUERY_IDENTITY`).
fn system_root(handle: u64, identifier: &str) -> Result<(), String>
{
    let query = IpcMessage::builder(procmgr_labels::QUERY_IDENTITY)
        .word(0, procmgr_labels::IDENTITY_OF_APP)
        .build();
    let reply = ipc_call(handle, &query, "QUERY_IDENTITY")?;
    delete_caps(&reply);
    if reply.label != procmgr_errors::SUCCESS
    {
        return Err(format!("QUERY_IDENTITY replied {:#x}", reply.label));
    }
    match procmgr_labels::IdentityAnswer::decode(&reply)
    {
        Some(procmgr_labels::IdentityAnswer::Recorded(record))
            if record.identifier == identifier.as_bytes()
                && record.root.scope == procmgr_labels::TRUST_SCOPE_SYSTEM
                && !record.root.label.is_empty() =>
        {
            Ok(())
        }
        answer => Err(format!(
            "QUERY_IDENTITY answered {answer:?}, not {identifier} under a system root"
        )),
    }
}

/// Create a second child of `launch`'s entry and launch it into `job`, whose
/// first launch succeeded: the view service refuses it `JOB_LAUNCHED`.
fn second_launch(resolver: u64, job: u64, launch: &Launch) -> Result<(), String>
{
    let paths = paths_of(launch.paths)?;
    let handle = create_app(resolver, launch.identifier, &["view"])?;
    let verdict = launch_view(job, (&paths, None), handle)
        .and_then(|code| expect(code, viewd_errors::JOB_LAUNCHED));
    destroy(handle);
    verdict
}

/// The refusals: one job with the ceiling [`REFUSAL_CEILING`] takes each
/// launch of [`REFUSALS`] and the launch of a program that is no app, and a
/// job with a path no entry names is refused.
fn check_refusals(resolver: u64) -> usize
{
    let ceiling = match paths_of(&REFUSAL_CEILING)
    {
        Ok(ceiling) => ceiling,
        Err(reason) => return report("launch refusals: the ceiling", Err(reason)),
    };
    let job = match job_badge(resolver, &ceiling)
    {
        Ok(Ok(job)) => job,
        Ok(Err(code)) =>
        {
            return report(
                "launch refusals: the job",
                Err(format!("JOB_BADGE replied {code:#x}")),
            );
        }
        Err(reason) => return report("launch refusals: the job", Err(reason)),
    };
    let mut failed = 0usize;
    for refusal in &REFUSALS
    {
        failed = failed.saturating_add(report(refusal.what, refused(resolver, job, refusal)));
    }
    failed = failed.saturating_add(report(
        "launch refused: a launcher no server answers",
        unanswered(job),
    ));
    failed = failed.saturating_add(report(
        "launch refused: a launcher without the narrow right",
        unnarrowable(resolver, job),
    ));
    failed = failed.saturating_add(report(
        "launch: a launcher revoked during its launch leaves no install open",
        revoked_launchers(resolver),
    ));
    let _ = syscall::cap_delete(job);
    failed.saturating_add(report(
        "job refused: unknown path",
        unknown_job_path(resolver),
    ))
}

/// Create the entry `refusal` names and launch it into `job`: the view
/// service refuses it with the code `refusal` names.
fn refused(resolver: u64, job: u64, refusal: &Refusal) -> Result<(), String>
{
    let paths = paths_of(refusal.paths)?;
    let handle = create_app(resolver, refusal.identifier, &["view"])?;
    let verdict =
        launch_view(job, (&paths, refusal.cwd), handle).and_then(|code| expect(code, refusal.code));
    destroy(handle);
    verdict
}

/// How long the view service may take to refuse a launcher handle that is
/// an endpoint no server answers: well under its calls' 10 s bound, which a
/// call on that endpoint would wait out.
const UNANSWERED_REFUSAL: Duration = Duration::from_secs(5);

/// Launch an endpoint usertest makes and never answers, in place of a
/// launcher handle, into `job`: the view service refuses it `NOT_ADMITTED`
/// within [`UNANSWERED_REFUSAL`], having called no server the caller chose.
fn unanswered(job: u64) -> Result<(), String>
{
    let endpoint =
        std::os::seraph::create_endpoint().ok_or_else(|| "an endpoint was not made".to_string())?;
    let started = Instant::now();
    let verdict = paths_of(&[]).and_then(|paths| {
        launch_view(job, (&paths, None), endpoint)
            .and_then(|code| expect(code, viewd_errors::NOT_ADMITTED))
    });
    let took = started.elapsed();
    let _ = syscall::cap_delete(endpoint);
    verdict?;
    if took < UNANSWERED_REFUSAL
    {
        Ok(())
    }
    else
    {
        Err(format!("the refusal took {} ms", took.as_millis()))
    }
}

/// Launch a launch app's child into `job` on a launcher handle with every
/// right but `LAUNCHER_RIGHT_NARROW`: the view service, which narrows the
/// handle to one of its own, refuses it `NOT_ADMITTED`.
fn unnarrowable(resolver: u64, job: u64) -> Result<(), String>
{
    let paths = paths_of(&[])?;
    let handle = create_app(resolver, "test.seraph.asks.none", &["view"])?;
    let verdict = without_narrow(handle).and_then(|narrowed| {
        let launched = launch_view(job, (&paths, None), narrowed);
        let _ = syscall::cap_delete(narrowed);
        launched.and_then(|code| expect(code, viewd_errors::NOT_ADMITTED))
    });
    destroy(handle);
    verdict
}

/// A launcher handle of the child `handle` names with every right but
/// `LAUNCHER_RIGHT_NARROW` (`NARROW`).
fn without_narrow(handle: u64) -> Result<u64, String>
{
    let rights =
        procmgr_labels::LAUNCHER_RIGHTS.raw() & !procmgr_labels::LAUNCHER_RIGHT_NARROW.raw();
    let msg = IpcMessage::builder(procmgr_labels::NARROW)
        .word(0, u64::from(procmgr_labels::LAUNCHER_HANDLE.code()))
        .word(1, u64::from(rights))
        .build();
    let reply = ipc_call(handle, &msg, "NARROW")?;
    if let (procmgr_errors::SUCCESS, &[narrowed]) = (reply.label, reply.caps())
    {
        return Ok(narrowed);
    }
    delete_caps(&reply);
    Err(format!("NARROW replied {:#x}", reply.label))
}

/// The launches [`revoked_launchers`] revokes the launcher of.
const REVOKED_LAUNCHES: u32 = 96;

/// Launch children on launcher handles revoked while the view service serves
/// the launch, and launch each child whose launch failed again, on a handle
/// nothing revokes: it is answered `SUCCESS`. A child whose install a revoke
/// left open is refused `NOT_ADMITTED` for as long as it lives, and counts
/// against the installs open on the leader's root.
///
/// A revoke before the view service is done with the handle fails the launch,
/// and one after does not. Each comes a step later than the last when the last
/// failed its launch and a step earlier otherwise, the steps halved at each
/// turn down to a sixty-fourth of a launch, so that they gather about the end
/// of the launch, the rounds of its install, whatever the machine's speed.
fn revoked_launchers(resolver: u64) -> Result<(), String>
{
    // The first launch reads what later ones find held.
    revoked_launch(resolver, None)?;
    let (_, took) = revoked_launch(resolver, None)?;
    let part = |whole: Duration, parts: u32| whole.checked_div(parts).unwrap_or_default();
    let least = part(took, 64);
    let (mut after, mut step) = (part(took, 2), part(took, 4));
    let mut before = None;
    for _ in 0..REVOKED_LAUNCHES
    {
        let (code, _) = revoked_launch(resolver, Some(after))?;
        let failed = code != viewd_errors::SUCCESS;
        if before.is_some_and(|before| before != failed)
        {
            step = part(step, 2).max(least);
        }
        after = if failed
        {
            after.saturating_add(step)
        }
        else
        {
            after.saturating_sub(step)
        };
        before = Some(failed);
    }
    Ok(())
}

/// Launch a child, the first process of a job of its own, on a copy of its
/// launcher handle, and `after` this long into the launch, when it is given,
/// revoke the copy; then, when the launch failed, launch the child again,
/// which must succeed. The first launch's code and how long it took. The
/// child is destroyed, and its job with it.
fn revoked_launch(resolver: u64, after: Option<Duration>) -> Result<(u64, Duration), String>
{
    let job = crate::inherit::job_of(resolver, &[])?;
    let launched = create_app(resolver, "test.seraph.asks.none", &["view"]).and_then(|handle| {
        let outcome = revoke_during(job, handle, after).and_then(|(code, took)| {
            if code != viewd_errors::SUCCESS
            {
                let again = paths_of(&[])
                    .and_then(|paths| launch_view(job, (&paths, None), handle))
                    .and_then(|code| expect(code, viewd_errors::SUCCESS));
                again.map_err(|e| {
                    format!("revoked {after:?} into it, a launch answered {code:#x}; again, {e}")
                })?;
            }
            Ok((code, took))
        });
        destroy(handle);
        outcome
    });
    let _ = syscall::cap_delete(job);
    launched
}

/// The launch of [`revoked_launch`] into `job` of the child `handle` names,
/// with its handle's copy revoked: the view service's code, `NOT_ADMITTED`
/// too for a launch whose copy was gone before it was sent, and how long the
/// launch took.
fn revoke_during(job: u64, handle: u64, after: Option<Duration>)
-> Result<(u64, Duration), String>
{
    let sent = syscall::cap_derive(handle, syscall::RIGHTS_EP_SEND)
        .map_err(|e| format!("copying the launcher handle failed ({e})"))?;
    let (started_tx, started_rx) = std::sync::mpsc::channel();
    let launch = std::thread::spawn(move || {
        let started = Instant::now();
        let _ = started_tx.send(started);
        let paths = paths_of(&[])?;
        let code = launch_view(job, (&paths, None), sent);
        Ok::<_, String>((code, started.elapsed()))
    });
    let mut revoked = Ok(());
    if let (Some(after), Ok(started)) = (after, started_rx.recv())
    {
        // A sleep would end later than the moment asked for.
        while started.elapsed() < after
        {
            std::thread::yield_now();
        }
        revoked = syscall::cap_revoke_all(sent);
    }
    let joined = launch.join();
    let _ = syscall::cap_delete(sent);
    revoked.map_err(|e| format!("revoking the launcher's copies failed ({e})"))?;
    let (code, took) = joined.map_err(|_| "the launching thread panicked".to_string())??;
    match (code, after)
    {
        (Ok(code), _) => Ok((code, took)),
        // The revoke took the copy before the kernel took the call.
        (Err(_), Some(_)) => Ok((viewd_errors::NOT_ADMITTED, took)),
        (Err(reason), None) => Err(reason),
    }
}

/// The program of [`OPENS_BESIDE`]'s child, in the app tree the opens are of.
const OPENED: &str = "/apps/test.seraph.asks.none/bin/none";

/// The opens usertest holds while the child of [`OPENS_BESIDE`] makes its own.
const OPENS_HELD: usize = 300;

/// The launch whose child reads its own program whole, then opens it 200
/// times and ends without closing one.
const OPENS_BESIDE: Launch = Launch {
    identifier: "test.seraph.asks.none",
    ceiling: &[],
    paths: &[],
    cwd: None,
    checks: &["reads:/apps/test.seraph.asks.none/bin/none", "opens:200"],
    again: false,
};

/// Hold [`OPENS_HELD`] opens of a file of an app tree while a child in
/// another job reads that tree and opens a file of it as often as
/// [`OPENS_BESIDE`] says; the first and the last open then read the whole
/// file.
fn opens_beside_a_holder(resolver: u64) -> Result<(), String>
{
    // Each open is a node cap in this process's CSpace, and takes a second
    // slot while it is made.
    let slots = u64::try_from(OPENS_HELD).map_err(|e| e.to_string())?;
    if !std::os::seraph::fund_cspace_slot_budget(
        startup_info().self_cspace,
        slots.saturating_add(8),
    )
    {
        return Err(format!("no slots for {OPENS_HELD} opens"));
    }
    let mut held = Vec::new();
    while held.len() < OPENS_HELD
    {
        let file = std::fs::File::open(OPENED)
            .map_err(|e| format!("open {} of {OPENED}: {e}", held.len().saturating_add(1)))?;
        held.push(file);
    }
    let mut failed = 0usize;
    succeeds(resolver, &OPENS_BESIDE, &mut failed)?;
    let program = std::fs::read(OPENED).map_err(|e| format!("{OPENED} not read: {e}"))?;
    for mut file in [held.first(), held.last()].into_iter().flatten()
    {
        let mut read = Vec::new();
        file.read_to_end(&mut read)
            .map_err(|e| format!("a held open of {OPENED} does not read: {e}"))?;
        if read != program
        {
            return Err(format!("a held open of {OPENED} reads other bytes"));
        }
    }
    match failed
    {
        0 => Ok(()),
        failed => Err(format!("{failed} further cases of its launch failed")),
    }
}

/// A job whose ceiling holds a path no entry names is refused
/// `INVALID_ARGUMENT` and no badge.
fn unknown_job_path(resolver: u64) -> Result<(), String>
{
    let paths = paths_of(&["/nowhere"])?;
    match job_badge(resolver, &paths)?
    {
        Err(code) => expect(code, viewd_errors::INVALID_ARGUMENT),
        Ok(job) =>
        {
            let _ = syscall::cap_delete(job);
            Err("a job badge was made".to_string())
        }
    }
}

/// The launch app the referral checks launch: its entry, `files`, asks
/// `files`, which a job of the ceiling [`REFUSAL_CEILING`] does not hold.
const REFERRED_APP: &str = "test.seraph.asks.files";

/// How long a check waits for a signal the view service sends at once.
const SIGNAL_WAIT_MS: u64 = 2000;

/// The referrals: a job of the ceiling [`REFUSAL_CEILING`] launches
/// [`REFERRED_APP`] naming `/files` again and again, and usertest, the
/// leader, answers on its resolver.
fn check_referrals(resolver: u64) -> usize
{
    let stray = report(
        "referral: a stray cap, or a signal that can wait, is refused and deleted",
        stray_caps(resolver),
    );
    let setup = paths_of(&REFUSAL_CEILING).and_then(|ceiling| {
        let job = job_badge(resolver, &ceiling)?
            .map_err(|code| format!("JOB_BADGE replied {code:#x}"))?;
        match (notification(), notification())
        {
            (Some(leader), Some(launcher)) => Ok((job, leader, launcher)),
            (leader, launcher) =>
            {
                for cap in [Some(job), leader, launcher].into_iter().flatten()
                {
                    let _ = syscall::cap_delete(cap);
                }
                Err("a Notification was not made".to_string())
            }
        }
    });
    let (job, leader, launcher) = match setup
    {
        Ok(setup) => setup,
        Err(reason) =>
        {
            return stray.saturating_add(report("referral: the job and the signals", Err(reason)));
        }
    };
    let mut children = Vec::new();
    let mut failed = stray.saturating_add(report(
        "referral: the leader reads and refuses a launch beyond the ceiling",
        refused_referral(resolver, job, (leader, launcher), &mut children),
    ));
    let (quota, timeout) = queued_referrals(resolver, job, launcher, &mut children);
    failed = failed
        .saturating_add(report("referral: a job past its ticket quota", quota))
        .saturating_add(report(
            "referral: an unanswered referral times out",
            timeout,
        ));
    for handle in children
    {
        destroy(handle);
    }
    for cap in [job, leader, launcher]
    {
        let _ = syscall::cap_delete(cap);
    }
    failed
}

/// The requests [`stray_caps`] sends: each with the cap it carries, a copy
/// of the Notification at its rights, the code the view service answers,
/// and its name.
const STRAY_CASES: [(u64, u64, &str); 3] = [
    (
        syscall::RIGHTS_NTF_NOTIFY,
        viewd_errors::INVALID_ARGUMENT,
        "REFERRAL_NEXT",
    ),
    (
        syscall::RIGHTS_NTF_NOTIFY,
        ipc::gate::REQUEST_REFUSED,
        "RESOLVE_COMMAND",
    ),
    (
        syscall::RIGHTS_NTF_NOTIFY | syscall::RIGHTS_NTF_WAIT,
        viewd_errors::INVALID_ARGUMENT,
        "REFERRAL_WATCH",
    ),
];

/// The leader sends on `resolver` requests carrying a cap the view service
/// does not keep, a copy of a new Notification: a `REFERRAL_NEXT`, whose
/// verb takes none, which the decoder refuses; a `RESOLVE_COMMAND`, whose
/// row takes none, which the gate refuses; and a `REFERRAL_WATCH` whose
/// signal also carries the wait right. Each is refused, and the view service
/// deleted the copy: the Notification's own cap is its sole reference again.
fn stray_caps(resolver: u64) -> Result<(), String>
{
    let notification = notification().ok_or("a Notification was not made")?;
    let mut outcome = Ok(());
    for (rights, want, what) in STRAY_CASES
    {
        outcome = stray_cap(resolver, notification, rights, what)
            .and_then(|code| expect(code, want))
            .and_then(|()| {
                (syscall::cap_info(notification, syscall::CAP_INFO_SOLE_REFERENCE) == Ok(1))
                    .then_some(())
                    .ok_or_else(|| "the view service kept the cap".to_string())
            })
            .map_err(|reason| format!("{what} with a stray cap: {reason}"));
        if outcome.is_err()
        {
            break;
        }
    }
    let _ = syscall::cap_delete(notification);
    outcome
}

/// Send the request `what` of [`STRAY_CASES`] on `resolver`, carrying a
/// copy of `notification` at `rights`: the code the view service answers.
#[inline(never)]
fn stray_cap(resolver: u64, notification: u64, rights: u64, what: &str) -> Result<u64, String>
{
    let mut msg = match what
    {
        "RESOLVE_COMMAND" => viewd_labels::resolve_message(b"stray")
            .ok_or_else(|| "the request does not encode".to_string())?,
        "REFERRAL_WATCH" => viewd_labels::referrals_message(ReferralsRequest::Watch { signal: 0 }),
        _ => viewd_labels::referrals_message(ReferralsRequest::Next { after: 0 }),
    };
    let copy = syscall::cap_derive(notification, rights)
        .map_err(|e| format!("copying the Notification failed ({e})"))?;
    msg.replace_caps(&[copy]);
    let reply = ipc_call(resolver, &msg, what)?;
    delete_caps(&reply);
    Ok(reply.label)
}

/// A new Notification, at every right.
fn notification() -> Option<u64>
{
    std::os::seraph::object_slab_retype(std::os::seraph::NOTIFICATION_RETYPE_BYTES, |slab| {
        syscall::cap_create_notification(slab).ok()
    })
}

/// A copy of `notification` that signals it alone.
fn signal_of(notification: u64) -> Result<u64, String>
{
    syscall::cap_derive(notification, syscall::RIGHTS_NTF_NOTIFY)
        .map_err(|e| format!("copying a signal failed ({e})"))
}

/// Whether the view service signalled `notification` within
/// [`SIGNAL_WAIT_MS`].
fn signalled(notification: u64, whose: &str) -> Result<(), String>
{
    match syscall::notification_wait_timeout(notification, SIGNAL_WAIT_MS)
    {
        Ok(bits) if bits & viewd_labels::REFERRAL_SIGNALLED != 0 => Ok(()),
        Ok(bits) => Err(format!("{whose}'s signal carried {bits:#x}")),
        Err(e) => Err(format!("waiting on {whose}'s signal failed ({e})")),
    }
}

/// Create a child of [`REFERRED_APP`], kept in `children`, and launch it
/// into `job` naming `/files`: the ticket of the `PENDING` the view service
/// answers.
fn refer(resolver: u64, job: u64, children: &mut Vec<u64>) -> Result<u64, String>
{
    let paths = paths_of(&["/files"])?;
    let handle = create_app(resolver, REFERRED_APP, &["view"])?;
    children.push(handle);
    let copy = syscall::cap_derive(handle, syscall::RIGHTS_EP_SEND_GRANT)
        .map_err(|e| format!("copying the launcher handle failed ({e})"))?;
    let Some(msg) = viewd_labels::launch_view_message(&paths, None, copy)
    else
    {
        let _ = syscall::cap_delete(copy);
        return Err("the launch does not encode".to_string());
    };
    let reply = ipc_call(job, &msg, "LAUNCH_VIEW")?;
    delete_caps(&reply);
    viewd_labels::pending_ticket(&reply)
        .ok_or_else(|| format!("LAUNCH_VIEW replied {:#x}, not a ticket", reply.label))
}

/// The app the test profile's image grants grant fewer asks than its
/// entry, `beyond`, asks: it asks `files home` and is granted `files`.
const BEYOND_APP: &str = "test.seraph.asks.beyond";

/// The app whose entry, `consent`, asks `files`, which no image grant
/// names, so the default rules leave the ask to consent.
const CONSENT_APP: &str = "test.seraph.asks.consent";

/// How long a check waits for a line the view service logs to reach logd's
/// history.
const LOG_WAIT: Duration = Duration::from_secs(5);

/// The default rules and the test profile's image grants
/// (docs/application-model.md § Asks and declarations, § Grants): an image
/// grant's asks granted and the ask beyond it withheld, logged; an ask the
/// rules leave to consent referred, the leader's refusal leaving it absent.
/// The count of failed cases.
fn check_rules(resolver: u64) -> usize
{
    report(
        "rules: an image grant's ask granted, the ask beyond it withheld and logged",
        beyond_grant(resolver),
    )
    .saturating_add(report(
        "rules: an ask left to consent is referred, and refused it is absent",
        consent_refused(resolver),
    ))
}

/// Launch [`BEYOND_APP`] with its own asks into a job whose ceiling holds
/// `/files` and `/settings/common`: the child holds `/files` and no
/// `/settings`, the launch is not referred, and the view service logged
/// the withheld `home`. The refusals launch the app too, and log the same
/// line, so this runs before them, and finds no such line before its launch.
fn beyond_grant(resolver: u64) -> Result<(), String>
{
    let withheld = format!("{BEYOND_APP} beyond: ask home beyond its grant, withheld");
    if viewd_lines(resolver)?.contains(&withheld)
    {
        return Err(format!(
            "logd's history holds {withheld:?} before the launch"
        ));
    }
    let ceiling = paths_of(&["/files", "/settings/common"])?;
    let job =
        job_badge(resolver, &ceiling)?.map_err(|code| format!("JOB_BADGE replied {code:#x}"))?;
    let outcome = (|| {
        let checks = [
            "view",
            "lists:/:apps,files,scratch,self",
            "writable:/files",
            "absent:/settings",
        ];
        let handle = create_app(resolver, BEYOND_APP, &checks)?;
        let launched =
            launch_asks(job, handle).and_then(|reply| expect(reply.label, viewd_errors::SUCCESS));
        if let Err(reason) = launched
        {
            destroy(handle);
            return Err(reason);
        }
        run(handle)?;
        logged(resolver, &withheld)
    })();
    let _ = syscall::cap_delete(job);
    outcome
}

/// Launch [`CONSENT_APP`] with its own asks into a job whose ceiling holds
/// `/files`: the launch is referred, the leader reads the referral and
/// refuses it, and the launcher reads the refusal; launched again naming
/// nothing, the child holds no `/files`.
fn consent_refused(resolver: u64) -> Result<(), String>
{
    let job = job_badge(resolver, &paths_of(&["/files"])?)?
        .map_err(|code| format!("JOB_BADGE replied {code:#x}"))?;
    let outcome = (|| {
        let handle = create_app(resolver, CONSENT_APP, &["view"])?;
        // A referred launch leaves its child unstarted, for its launcher to
        // destroy.
        let reply = launch_asks(job, handle);
        destroy(handle);
        let reply = reply?;
        let referred = viewd_labels::pending_ticket(&reply)
            .ok_or_else(|| format!("LAUNCH_VIEW replied {:#x}, not a ticket", reply.label))?;
        next_is(resolver, referred, CONSENT_APP)?;
        let refuse = ReferralsRequest::Refuse { ticket: referred };
        expect(referrals(resolver, refuse)?, viewd_errors::SUCCESS)?;
        expect(ticket(job, referred, None)?, viewd_errors::REFERRAL_REFUSED)?;
        let checks = ["view", "lists:/:apps,scratch,self", "absent:/files"];
        let handle = create_app(resolver, CONSENT_APP, &checks)?;
        let launched = paths_of(&[])
            .and_then(|paths| launch_view(job, (&paths, None), handle))
            .and_then(|code| expect(code, viewd_errors::SUCCESS));
        if let Err(reason) = launched
        {
            destroy(handle);
            return Err(reason);
        }
        run(handle)
    })();
    let _ = syscall::cap_delete(job);
    outcome
}

/// Launch the child `handle` names into `job`, naming no path, with its
/// entry's own path asks (`viewd_labels::LAUNCH_ASKS`): the view service's
/// reply, whose caps are deleted.
fn launch_asks(job: u64, handle: u64) -> Result<IpcMessage, String>
{
    let paths = paths_of(&[])?;
    let copy = syscall::cap_derive(handle, syscall::RIGHTS_EP_SEND_GRANT)
        .map_err(|e| format!("copying the launcher handle failed ({e})"))?;
    let request = LaunchRequest {
        paths,
        cwd: None,
        asks: true,
    };
    let Some(msg) = request.message(copy)
    else
    {
        let _ = syscall::cap_delete(copy);
        return Err("the launch does not encode".to_string());
    };
    let reply = ipc_call(job, &msg, "LAUNCH_VIEW")?;
    delete_caps(&reply);
    Ok(reply)
}

/// The command that reads logd's history: `log`, whose entry asks
/// `logd.read`, its session's read capability, which the test profile's image
/// grants grant it.
const LOG_COMMAND: &str = "/commands/log";

/// The view service's last [`LOG_LINES`] lines in logd's history. usertest, an
/// app leading its session, holds `timed` and `viewd.resolver` by name and no
/// `logd.read`, so each read runs [`LOG_COMMAND`] on a job of its own and
/// returns what it shows.
fn viewd_lines(resolver: u64) -> Result<String, String>
{
    let job = job_badge(resolver, &paths_of(&[])?)?
        .map_err(|code| format!("JOB_BADGE replied {code:#x}"))?;
    let output = Command::new(LOG_COMMAND)
        .args(["--sender", "viewd", "-n", LOG_LINES])
        .job_badge(job)
        .stderr(Stdio::null())
        .output();
    let _ = syscall::cap_delete(job);
    let output = output.map_err(|e| format!("{LOG_COMMAND} not spawned: {e}"))?;
    if !output.status.success()
    {
        return Err(format!("{LOG_COMMAND} exited {}", output.status));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// Whether [`viewd_lines`] holds one holding `text`, within [`LOG_WAIT`].
fn logged(resolver: u64, text: &str) -> Result<(), String>
{
    let started = Instant::now();
    loop
    {
        if viewd_lines(resolver)?.contains(text)
        {
            return Ok(());
        }
        if started.elapsed() > LOG_WAIT
        {
            return Err(format!("logd's history holds no {text:?}"));
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// How many of the view service's last lines [`viewd_lines`] reads.
const LOG_LINES: &str = "64";

/// Send `REFERRALS` `request` on `resolver`: the code the view service
/// answers.
#[inline(never)]
fn referrals(resolver: u64, request: ReferralsRequest) -> Result<u64, String>
{
    let reply = ipc_call(
        resolver,
        &viewd_labels::referrals_message(request),
        "REFERRALS",
    )?;
    delete_caps(&reply);
    Ok(reply.label)
}

/// Read the first pending referral on `resolver` (`REFERRAL_NEXT`): it is
/// `ticket`'s, of the app `identifier`'s entry asking `/files` read-write
/// alone.
#[inline(never)]
fn next_is(resolver: u64, ticket: u64, identifier: &str) -> Result<(), String>
{
    let next = ipc_call(
        resolver,
        &viewd_labels::referrals_message(ReferralsRequest::Next { after: 0 }),
        "REFERRALS",
    )?;
    delete_caps(&next);
    let read = ReferralAnswer::from_reply(&next).is_some_and(|answer| {
        answer.ticket == ticket
            && answer.read_write == viewd_labels::REFERRED_FILES
            && answer.read_only == 0
            && answer.identifier == identifier.as_bytes()
            && answer.entry == entry_of(identifier).as_bytes()
    });
    if read
    {
        Ok(())
    }
    else
    {
        Err(format!(
            "REFERRALS NEXT replied {:#x}, not the referral of {ticket}",
            next.label
        ))
    }
}

/// Send `TICKET` of `ticket` on `job`, with a signal of `notification`
/// when it names one: the code the view service answers.
fn ticket(job: u64, ticket: u64, notification: Option<u64>) -> Result<u64, String>
{
    let signal = notification.map(signal_of).transpose()?;
    let reply = ipc_call(
        job,
        &viewd_labels::ticket_message(TicketRequest { ticket, signal }),
        "TICKET",
    )?;
    delete_caps(&reply);
    Ok(reply.label)
}

/// The leader watches its referrals with `leader`'s signal, is signalled
/// for a launch beyond the ceiling, reads it, and refuses it; the launcher,
/// which read its ticket pending with `launcher`'s signal, is signalled and
/// reads the refusal once.
fn refused_referral(
    resolver: u64,
    job: u64,
    (leader, launcher): (u64, u64),
    children: &mut Vec<u64>,
) -> Result<(), String>
{
    let watch = ReferralsRequest::Watch {
        signal: signal_of(leader)?,
    };
    expect(referrals(resolver, watch)?, viewd_errors::SUCCESS)?;
    let referred = refer(resolver, job, children)?;
    signalled(leader, "the leader")?;
    next_is(resolver, referred, REFERRED_APP)?;
    expect(
        ticket(job, referred, Some(launcher))?,
        viewd_errors::PENDING,
    )?;
    let refuse = ReferralsRequest::Refuse { ticket: referred };
    expect(referrals(resolver, refuse)?, viewd_errors::SUCCESS)?;
    signalled(launcher, "the launcher")?;
    expect(ticket(job, referred, None)?, viewd_errors::REFERRAL_REFUSED)?;
    expect(ticket(job, referred, None)?, viewd_errors::NOT_FOUND)?;
    expect(referrals(resolver, refuse)?, viewd_errors::NOT_FOUND)
}

/// Fill `job`'s quota of tickets, the first read pending with
/// `launcher`'s signal: one more launch is refused `REFERRALS_FULL`, a
/// ticket is not read on another job's badge, and the first, unanswered,
/// ends timed out once its timeout has passed, signalling `launcher` as
/// it is read. The quota's verdict, then the timeout's.
fn queued_referrals(
    resolver: u64,
    job: u64,
    launcher: u64,
    children: &mut Vec<u64>,
) -> (Result<(), String>, Result<(), String>)
{
    let first = match refer(resolver, job, children)
    {
        Ok(first) => first,
        Err(reason) => return (Err(reason.clone()), Err(reason)),
    };
    let queued = Instant::now();
    let quota = (|| {
        expect(ticket(job, first, Some(launcher))?, viewd_errors::PENDING)?;
        for _ in 1..viewd_labels::REFERRALS_PER_JOB
        {
            refer(resolver, job, children)?;
        }
        let paths = paths_of(&["/files"])?;
        let handle = create_app(resolver, REFERRED_APP, &["view"])?;
        children.push(handle);
        expect(
            launch_view(job, (&paths, None), handle)?,
            viewd_errors::REFERRALS_FULL,
        )?;
        let other = job_badge(resolver, &paths_of(&REFUSAL_CEILING)?)?
            .map_err(|code| format!("JOB_BADGE replied {code:#x}"))?;
        let elsewhere = ticket(other, first, None);
        let _ = syscall::cap_delete(other);
        expect(elsewhere?, viewd_errors::NOT_FOUND)
    })();
    let timeout = (|| {
        // The view service keeps no timer: the launcher waits out the
        // timeout on its signal, then reads the end.
        let bound = Duration::from_millis(viewd_labels::REFERRAL_TIMEOUT_MS);
        while queued.elapsed() <= bound
        {
            let left = bound.saturating_sub(queued.elapsed());
            let wait = u64::try_from(left.as_millis()).unwrap_or(u64::MAX).max(1);
            let _ = syscall::notification_wait_timeout(launcher, wait);
        }
        expect(ticket(job, first, None)?, viewd_errors::REFERRAL_TIMED_OUT)?;
        signalled(launcher, "the launcher")
    })();
    (quota, timeout)
}

/// The name usertest places its volume at, which `test.seraph.asks.volume`
/// asks (`volume:media`).
const VOLUME: &str = "media";

/// The directory usertest makes in `/temp` and places as its volume, by its
/// path below the root.
const VOLUME_DIR: &str = "temp/usertest-volume";

/// The file usertest writes in its volume before placing it, and its bytes.
const VOLUME_FILE: (&str, &[u8]) = ("placed", b"a placed volume");

/// The launches that succeed once the volume is placed, in order.
const VOLUME_LAUNCHES: [Launch; 3] = [
    Launch {
        identifier: "test.seraph.asks.volume",
        ceiling: &["/volumes/media"],
        paths: &["/volumes/media"],
        cwd: None,
        checks: &[
            "lists:/:apps,volumes,scratch,self",
            "lists:/volumes:media",
            "lists:/volumes/media:placed",
            "writable:/volumes/media",
        ],
        again: false,
    },
    Launch {
        identifier: "test.seraph.asks.none",
        ceiling: &[],
        paths: &[],
        cwd: None,
        checks: &[
            "lists:/:apps,scratch,self",
            "notfound:/volumes",
            "notfound:/volumes/media",
        ],
        again: false,
    },
    Launch {
        identifier: "test.seraph.asks.namespace-read",
        ceiling: &["/"],
        paths: &["/"],
        cwd: None,
        checks: &["lists:/volumes:media", "readonly:/volumes/media"],
        again: false,
    },
];

/// The refusals of a launch naming a volume, on a job of the ceiling
/// [`REFUSAL_CEILING`].
const VOLUME_REFUSALS: [Refusal; 2] = [
    Refusal {
        what: "launch refused: a volume the session has not placed",
        identifier: "test.seraph.asks.volume",
        paths: &["/volumes/absent"],
        cwd: None,
        code: viewd_errors::NOT_IN_VIEW,
    },
    Refusal {
        what: "launch refused: a volume not asked",
        identifier: "test.seraph.asks.none",
        paths: &["/volumes/media"],
        cwd: None,
        code: viewd_errors::NOT_ASKED,
    },
];

/// The names `ADD_VOLUME` refuses `INVALID_ARGUMENT`, each with its case.
const INVALID_VOLUME_NAMES: [(&str, &str); 4] = [
    ("volume refused: an empty name", ""),
    ("volume refused: the name .", "."),
    ("volume refused: the name ..", ".."),
    ("volume refused: a name holding a separator", "media/card"),
];

/// The volumes: usertest, the leader, mints a placer on its resolver and
/// places a directory it made in `/temp` at `/volumes/media`, after the
/// refusals of a name and a root; then launches name the volume.
fn check_volumes(resolver: u64) -> usize
{
    let setup = volume_placer(resolver).and_then(|placer| match volume_dir()
    {
        Ok(dir) => Ok((placer, dir)),
        Err(reason) =>
        {
            let _ = syscall::cap_delete(placer);
            Err(reason)
        }
    });
    let (placer, dir) = match setup
    {
        Ok(setup) => setup,
        Err(reason) => return report("volume: the placer and the directory", Err(reason)),
    };
    let mut failed = 0usize;
    for (what, name) in INVALID_VOLUME_NAMES
    {
        let verdict = add_volume(placer, name.as_bytes(), Some(dir))
            .and_then(|code| expect(code, viewd_errors::INVALID_ARGUMENT));
        failed = failed.saturating_add(report(what, verdict));
    }
    failed = failed
        .saturating_add(report(
            "volume refused: a root that is no endpoint",
            not_an_endpoint(placer),
        ))
        .saturating_add(report(
            "volume refused: a request but ADD_VOLUME on a placer",
            wrong_label(placer),
        ));
    let added = add_volume(placer, VOLUME.as_bytes(), Some(dir))
        .and_then(|code| expect(code, viewd_errors::SUCCESS))
        .and_then(|()| session_volume());
    let held = added.is_ok();
    failed = failed.saturating_add(report("volume: ADD_VOLUME places a root", added));
    if held
    {
        let again = add_volume(placer, VOLUME.as_bytes(), Some(dir))
            .and_then(|code| expect(code, viewd_errors::ALREADY_PLACED));
        failed = failed
            .saturating_add(report("volume refused: a name already placed", again))
            .saturating_add(volume_launches(resolver))
            .saturating_add(crate::inherit::wedged_forwards(resolver, placer));
    }
    for cap in [placer, dir]
    {
        let _ = syscall::cap_delete(cap);
    }
    failed
}

/// Mint a volume placer on `resolver`, the leader's (`VOLUME_PLACER`).
pub(crate) fn volume_placer(resolver: u64) -> Result<u64, String>
{
    let reply = ipc_call(
        resolver,
        &IpcMessage::new(viewd_labels::VOLUME_PLACER),
        "VOLUME_PLACER",
    )?;
    match (reply.label, reply.caps())
    {
        (viewd_errors::SUCCESS, &[placer]) => Ok(placer),
        (label, caps) =>
        {
            delete_caps(&reply);
            Err(format!(
                "VOLUME_PLACER replied {label:#x} with {} caps",
                caps.len()
            ))
        }
    }
}

/// Make [`VOLUME_DIR`] with [`VOLUME_FILE`] in it: a node cap on it.
fn volume_dir() -> Result<u64, String>
{
    let path = format!("/{VOLUME_DIR}");
    std::fs::create_dir(&path).map_err(|e| format!("{path} not made: {e}"))?;
    let (name, bytes) = VOLUME_FILE;
    std::fs::write(format!("{path}/{name}"), bytes)
        .map_err(|e| format!("{path}/{name} not written: {e}"))?;
    std::os::seraph::namespace_lookup_dir(std::os::seraph::root_dir_cap(), VOLUME_DIR, 0xFFFF)
        .map_err(|e| format!("{path} not walked to: {e}"))
}

/// Send `ADD_VOLUME` of `name` on `placer`, carrying a copy of `root`,
/// or a Notification when `root` is `None`: the code the view service
/// answers. An empty name is sent as a name block of length 0.
#[inline(never)]
pub(crate) fn add_volume(placer: u64, name: &[u8], root: Option<u64>) -> Result<u64, String>
{
    let cap = match root
    {
        Some(root) => syscall::cap_derive(root, syscall::RIGHTS_EP_SEND_GRANT)
            .map_err(|e| format!("copying the root failed ({e})"))?,
        None => notification().ok_or_else(|| "a Notification was not made".to_string())?,
    };
    let builder = IpcMessage::builder(viewd_labels::ADD_VOLUME).word(0, name.len() as u64);
    let builder = if name.is_empty()
    {
        builder.word(1, 0)
    }
    else
    {
        builder.bytes(1, name)
    };
    let reply = ipc_call(placer, &builder.cap(cap).build(), "ADD_VOLUME")?;
    delete_caps(&reply);
    Ok(reply.label)
}

/// `ADD_VOLUME` with a Notification for its root is refused
/// `INVALID_ARGUMENT`.
fn not_an_endpoint(placer: u64) -> Result<(), String>
{
    expect(
        add_volume(placer, b"notification", None)?,
        viewd_errors::INVALID_ARGUMENT,
    )
}

/// `VOLUME_PLACER` and `REFERRALS` sent on `placer` are refused by the
/// request gate as of the wrong kind.
fn wrong_label(placer: u64) -> Result<(), String>
{
    wrong_kind(placer, &IpcMessage::new(viewd_labels::VOLUME_PLACER))?;
    wrong_kind(
        placer,
        &viewd_labels::referrals_message(ReferralsRequest::Next { after: 0 }),
    )
}

/// `msg` sent on `placer` is refused by the request gate as of the wrong
/// kind.
#[inline(never)]
fn wrong_kind(placer: u64, msg: &IpcMessage) -> Result<(), String>
{
    let reply = ipc_call(placer, msg, "a request on the placer")?;
    delete_caps(&reply);
    if reply.label == ipc::gate::REQUEST_REFUSED
        && reply.word(0) == ipc::gate::Refusal::WrongKind.code()
    {
        Ok(())
    }
    else
    {
        Err(format!(
            "label {:#x} replied {:#x} {:#x}, not refused as of the wrong kind",
            msg.label,
            reply.label,
            reply.word(0)
        ))
    }
}

/// The session view lists the volume, and reads [`VOLUME_FILE`] in it.
fn session_volume() -> Result<(), String>
{
    let listed = std::fs::read_dir("/volumes")
        .map_err(|e| format!("/volumes not read: {e}"))?
        .any(|entry| entry.is_ok_and(|entry| entry.file_name() == VOLUME));
    if !listed
    {
        return Err(format!("/volumes does not list {VOLUME}"));
    }
    let (name, bytes) = VOLUME_FILE;
    let path = format!("/volumes/{VOLUME}/{name}");
    match std::fs::read(&path)
    {
        Ok(read) if read == bytes => Ok(()),
        Ok(read) => Err(format!("{path} reads {read:?}")),
        Err(e) => Err(format!("{path} not read: {e}")),
    }
}

/// The launches that name the placed volume: [`VOLUME_LAUNCHES`], then
/// [`VOLUME_REFUSALS`] on one job of the ceiling [`REFUSAL_CEILING`], then
/// the referral of the volume beyond that ceiling. The count of failed
/// cases.
fn volume_launches(resolver: u64) -> usize
{
    let mut failed = 0usize;
    for launch in &VOLUME_LAUNCHES
    {
        let what = format!("launch {} {}", launch.identifier, launch.paths.join(","));
        let verdict = succeeds(resolver, launch, &mut failed);
        failed = failed.saturating_add(report(&what, verdict));
    }
    let job = paths_of(&REFUSAL_CEILING).and_then(|ceiling| {
        job_badge(resolver, &ceiling)?.map_err(|code| format!("JOB_BADGE replied {code:#x}"))
    });
    let job = match job
    {
        Ok(job) => job,
        Err(reason) =>
        {
            return failed.saturating_add(report("volume launches: the job", Err(reason)));
        }
    };
    for refusal in &VOLUME_REFUSALS
    {
        failed = failed.saturating_add(report(refusal.what, refused(resolver, job, refusal)));
    }
    failed = failed.saturating_add(report(
        "referral: a volume beyond the ceiling",
        volume_referral(resolver, job),
    ));
    let _ = syscall::cap_delete(job);
    failed
}

/// Launch `test.seraph.asks.volume` naming the volume into `job`, whose
/// ceiling does not hold it: the launch answers `PENDING`, the leader reads
/// the referral with the volume's bit read-write, its index 0 as the
/// session's first volume, and refuses it.
fn volume_referral(resolver: u64, job: u64) -> Result<(), String>
{
    let paths = paths_of(&["/volumes/media"])?;
    let handle = create_app(resolver, "test.seraph.asks.volume", &["view"])?;
    let verdict = (|| {
        let copy = syscall::cap_derive(handle, syscall::RIGHTS_EP_SEND_GRANT)
            .map_err(|e| format!("copying the launcher handle failed ({e})"))?;
        let Some(msg) = viewd_labels::launch_view_message(&paths, None, copy)
        else
        {
            let _ = syscall::cap_delete(copy);
            return Err("the launch does not encode".to_string());
        };
        let reply = ipc_call(job, &msg, "LAUNCH_VIEW")?;
        delete_caps(&reply);
        let referred = viewd_labels::pending_ticket(&reply)
            .ok_or_else(|| format!("LAUNCH_VIEW replied {:#x}, not a ticket", reply.label))?;
        let after = referred.saturating_sub(1);
        let next = ipc_call(
            resolver,
            &viewd_labels::referrals_message(ReferralsRequest::Next { after }),
            "REFERRALS",
        )?;
        delete_caps(&next);
        let volume = 1 << viewd_labels::REFERRED_VOLUMES_SHIFT;
        let read = ReferralAnswer::from_reply(&next).is_some_and(|answer| {
            answer.ticket == referred && answer.read_write == volume && answer.read_only == 0
        });
        let refuse = ReferralsRequest::Refuse { ticket: referred };
        let refused = referrals(resolver, refuse);
        if !read
        {
            return Err(format!(
                "REFERRALS NEXT replied {:#x}, not the volume's referral",
                next.label
            ));
        }
        expect(refused?, viewd_errors::SUCCESS)
    })();
    destroy(handle);
    verdict
}
