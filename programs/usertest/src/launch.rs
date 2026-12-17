// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/usertest/src/launch.rs

//! The launch checks: usertest, the leader of its session, launches the
//! programs set's launch apps (`test.seraph.asks.*`, `test.seraph.declares.*`)
//! through the view service and checks each child's view, then the refusals
//! of a launch and of a job.
//! The cases follow programs/usertest/README.md § Launch views.

use ipc::viewd_labels::{self, Paths, ResolveAnswer};
use ipc::{IpcMessage, procmgr_errors, procmgr_labels, procmgr_process_state, viewd_errors};
use std::os::seraph::process::{ArgvEnvCap, ChildExt};
use std::os::seraph::{current_ipc_buf, startup_info};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::report;

/// How long a launched child may run before the check gives up on it.
const CHILD_EXIT_TIMEOUT: Duration = Duration::from_secs(60);

/// The argument a child's argv starts with, before its mode.
const ARGV0: &str = "program-modes";

/// A launch the checks make and expect to succeed.
struct Launch
{
    /// The identifier of the launch app; its last component is its entry's
    /// name.
    identifier: &'static str,
    /// The job's ceiling.
    ceiling: &'static [&'static str],
    /// The paths the launch names.
    paths: &'static [&'static str],
    /// The working directory the launch names, if any.
    cwd: Option<&'static str>,
    /// The checks the child runs on its view.
    checks: &'static [&'static str],
    /// Whether a second launch on the job badge is tried and refused too.
    again: bool,
}

/// The launches that succeed, in order.
const LAUNCHES: [Launch; 13] = [
    Launch {
        identifier: "test.seraph.asks.none",
        ceiling: &[],
        paths: &[],
        cwd: None,
        checks: &[
            "lists:/:apps,self",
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
        checks: &["lists:/:apps,files,self", "writable:/files"],
        again: false,
    },
    Launch {
        identifier: "test.seraph.asks.namespace-read",
        ceiling: &["/files", "/temp"],
        paths: &["/files", "/temp"],
        cwd: None,
        checks: &[
            "lists:/:apps,files,temp,self",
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
            "lists:/:apps,temp,self",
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
            "lists:/:apps,temp,tmp,self",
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
        checks: &["lists:/:apps,self", "absent:/tmp"],
        again: false,
    },
    Launch {
        identifier: "test.seraph.asks.home",
        ceiling: &["/settings/common"],
        paths: &["/settings/common"],
        cwd: None,
        checks: &[
            "lists:/:apps,settings,self",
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
            "lists:/:apps,commands,runtime,self",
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
        identifier: "test.seraph.declares.storage",
        ceiling: &[],
        paths: &[
            "/settings/test.seraph.declares.storage",
            "/containers/test.seraph.declares.storage",
        ],
        cwd: None,
        checks: &[
            "lists:/:apps,settings,containers,groups,self",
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
            "lists:/:apps,settings,self",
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
const REFUSALS: [Refusal; 10] = [
    Refusal {
        what: "launch refused: not asked",
        identifier: "test.seraph.asks.none",
        paths: &["/files"],
        cwd: None,
        code: viewd_errors::NOT_ASKED,
    },
    Refusal {
        what: "launch refused: beyond the ceiling",
        identifier: "test.seraph.asks.files",
        paths: &["/files"],
        cwd: None,
        code: viewd_errors::BEYOND_CEILING,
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
        what: "launch refused: a working directory with ..",
        identifier: "test.seraph.asks.temp",
        paths: &["/temp"],
        cwd: Some("/temp/../files"),
        code: viewd_errors::INVALID_ARGUMENT,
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
        .saturating_add(check_refusals(resolver))
        .saturating_add(crate::inherit::check(resolver))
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

/// Start a job with the ceiling `paths`: the code the view service answers,
/// and on `SUCCESS` the job badge.
pub(crate) fn job_badge(resolver: u64, paths: &Paths<'_>) -> Result<Result<u64, u64>, String>
{
    let reply = ipc_call(
        resolver,
        &viewd_labels::job_badge_message(paths),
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
/// copy of the launcher handle with the Send and Grant rights the view
/// service asks of it; the handle stays.
pub(crate) fn launch_view(
    job: u64,
    (paths, cwd): (&Paths<'_>, Option<&str>),
    handle: u64,
) -> Result<u64, String>
{
    launch_view_with(job, (paths, cwd), handle, syscall::RIGHTS_EP_SEND_GRANT)
}

/// [`launch_view`] with a copy of the launcher handle that carries
/// `rights`.
fn launch_view_with(
    job: u64,
    (paths, cwd): (&Paths<'_>, Option<&str>),
    handle: u64,
    rights: u64,
) -> Result<u64, String>
{
    let copy = syscall::cap_derive(handle, rights)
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
fn succeeds(resolver: u64, launch: &Launch, failed: &mut usize) -> Result<(), String>
{
    let ceiling = paths_of(launch.ceiling)?;
    let job =
        job_badge(resolver, &ceiling)?.map_err(|code| format!("JOB_BADGE replied {code:#x}"))?;
    let outcome = paths_of(launch.paths)
        .and_then(|paths| launch_and_run(resolver, job, launch, &paths, failed));
    let _ = syscall::cap_delete(job);
    outcome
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
    run(handle)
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
    failed = failed.saturating_add(report("launch refused: not an app", not_an_app(job)));
    failed = failed.saturating_add(report(
        "launch refused: a launcher no server answers",
        unanswered(job),
    ));
    failed = failed.saturating_add(report(
        "launch refused: a launcher without Grant",
        send_only(resolver, job),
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

/// Launch `/programs/echo`, a program of no app, into `job`: the view
/// service refuses it `NOT_ADMITTED`.
fn not_an_app(job: u64) -> Result<(), String>
{
    let mut child = Command::new("/programs/echo")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("/programs/echo not spawned: {e}"))?;
    let verdict = paths_of(&[]).and_then(|paths| {
        launch_view(job, (&paths, None), child.process_handle())
            .and_then(|code| expect(code, viewd_errors::NOT_ADMITTED))
    });
    child
        .wait()
        .map_err(|e| format!("/programs/echo not waited for: {e}"))?;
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

/// Launch a launch app's child into `job` on a copy of its launcher handle
/// that carries Send alone: the view service, which moves a cap through the
/// handle to observe the child, refuses it `NOT_ADMITTED`.
fn send_only(resolver: u64, job: u64) -> Result<(), String>
{
    let paths = paths_of(&[])?;
    let handle = create_app(resolver, "test.seraph.asks.none", &["view"])?;
    let verdict = launch_view_with(job, (&paths, None), handle, syscall::RIGHTS_EP_SEND)
        .and_then(|code| expect(code, viewd_errors::NOT_ADMITTED));
    destroy(handle);
    verdict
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
