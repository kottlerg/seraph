// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/usertest/src/inherit.rs

//! The nested-launch checks: a launch view's process creates children and has
//! the view service install a view for them, through the job badge in its
//! granted table (`program-modes app`'s `inherit`, `inherit-refused` and
//! `launch` operations). usertest serves each child the calls it makes on its
//! creator endpoint. The cases follow apps/usertest/README.md § Launch
//! views.

use core::fmt::Write as _;
use ipc::viewd_labels;
use ipc::{IpcMessage, fs_labels, procmgr_errors, procmgr_labels, viewd_errors};
use std::os::seraph::{current_ipc_buf, namespace_lookup_dir, root_dir_cap};
use std::sync::mpsc;
use std::time::{Duration, Instant};
use syscall_abi::SyscallError;

use crate::launch::{
    add_volume, call, create_app_with, delete_caps, destroy, expect, ipc_call, job_badge,
    launch_view, other_job_scratch, paths_of, resolve_app, scratch_pages, wait_exit,
};
use crate::report;
use crate::tmpfs::{self, Caps, End};

/// The label of a child's call for the store directories it creates from;
/// the answer carries them in order.
const DIRECTORIES: u64 = 9;

/// The label of a child's call that passes the launcher handle of a child it
/// created and did not start.
const INHERITED: u64 = 10;

/// The label of a child's call that carries a directory cap on its job's
/// `/scratch/d`, answered once it has been checked.
const SCRATCH_HELD: u64 = 12;

/// The label of a child's call answered once the wedged volume's server holds
/// both forwards, and of its call answered once the leader's checks ran.
const WEDGED_READY: u64 = 13;
const WEDGED_CHECKED: u64 = 14;

/// The operations of `program-modes app` the wedged volume's first processes
/// run: a walk and a launch in flight, and two walks.
const WEDGED: &str = "wedged";
const WEDGED_WALKS: &str = "wedged-walks";

/// The `NsError::NotFound` label, the error reply a namespace server gives
/// (usertest does not depend on `namespace-protocol`).
const NS_NOT_FOUND: u64 = 1;

/// How long the wedged volume's server may take to receive both forwards of
/// the job's first process, and the third, of another job's.
const WEDGED_HELD_WAIT: Duration = Duration::from_secs(3);

/// How long the view service waits on a forward (`viewd`'s
/// `CALL_TIMEOUT_MS`): every check made while the forwards are held ends
/// within it of the first, or the forwards no longer hold what the case
/// claims.
const VIEWD_CALL_TIMEOUT: Duration = Duration::from_secs(10);

/// The calls the slow server answers, and how long after it received each:
/// each answer comes within the view service's bound, and a walk of as many
/// components takes longer than that bound.
const SLOW_CALLS: u32 = 3;
const SLOW_ANSWER: Duration = Duration::from_secs(4);

const _: () = assert!(
    SLOW_ANSWER.as_secs() < VIEWD_CALL_TIMEOUT.as_secs()
        && SLOW_CALLS as u64 * SLOW_ANSWER.as_secs() > VIEWD_CALL_TIMEOUT.as_secs()
);

/// How long a leader check made while the forwards are held may take.
const LEADER_CHECK_LIMIT: Duration = Duration::from_secs(5);

/// The badge of the SEND on the creator endpoint a child is given.
const CREATOR_BADGE: u64 = 0xA9;

/// How long a child may take to make its next call on its creator endpoint.
const CALL_WAIT_MS: u64 = 30_000;

/// How long a job may take to end once its members are destroyed.
const JOB_END_TIMEOUT: Duration = Duration::from_secs(10);

/// The app whose entry the launch cases create the children of.
const FILES_APP: &str = "test.seraph.asks.files";

/// An endpoint a child calls its creator on, which usertest serves.
struct Creator
{
    endpoint: u64,
}

impl Creator
{
    fn new() -> Result<Self, String>
    {
        std::os::seraph::create_endpoint()
            .map(|endpoint| Self { endpoint })
            .ok_or_else(|| "a creator endpoint was not made".to_string())
    }

    /// A SEND with GRANT on the endpoint for one create, which the create
    /// moves.
    fn send(&self) -> Result<u64, String>
    {
        syscall::cap_derive_badge(self.endpoint, syscall::RIGHTS_EP_SEND_GRANT, CREATOR_BADGE)
            .map_err(|e| format!("deriving a creator SEND failed ({e})"))
    }
}

impl Drop for Creator
{
    fn drop(&mut self)
    {
        let _ = syscall::cap_delete(self.endpoint);
    }
}

/// The 128 hex digits of `bytes`, as the `app` mode reads a pin or a seal
/// hash.
fn hex(bytes: &[u8; 64]) -> String
{
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// A nested case: a child of `launcher` that runs `operation` of the `app`
/// mode on the entry of `target`.
struct Nested
{
    /// The case's name.
    what: &'static str,
    /// The app whose entry runs the operation.
    launcher: &'static str,
    /// The ceiling of the job and the paths the launch grants.
    paths: &'static [&'static str],
    /// The operation, one of `inherit-refused` and `launch`.
    operation: &'static str,
    /// The app and the entry the operation creates.
    target: (&'static str, &'static str),
    /// The code `launch` expects of the view service, and the arguments
    /// after it; none for `inherit-refused`.
    launch: Option<(u64, &'static [&'static str])>,
}

/// The nested cases that start no grandchild of the launcher's own app.
const NESTED: [Nested; 3] = [
    Nested {
        what: "inherit refused: another app's child",
        launcher: "test.seraph.asks.none",
        paths: &[],
        operation: "inherit-refused",
        target: (FILES_APP, "files"),
        launch: None,
    },
    Nested {
        what: "launch refused: a callers = leader entry on a job badge",
        launcher: "test.seraph.asks.none",
        paths: &[],
        operation: "launch",
        target: (FILES_APP, "files"),
        launch: Some((viewd_errors::LEADER_ONLY, &[])),
    },
    Nested {
        what: "launch: a nested launch",
        launcher: FILES_APP,
        paths: &["/files"],
        operation: "launch",
        target: ("test.seraph.nested", "nested"),
        launch: Some((
            viewd_errors::SUCCESS,
            &["view", "lists:/:apps,scratch,self", "absent:/files"],
        )),
    },
];

/// Run the inherit and nested-launch cases and log each verdict; the count
/// of failed cases is returned.
pub fn check(resolver: u64) -> usize
{
    let mut failed = report(
        "inherit refused: the leader's badge",
        leader_refused(resolver),
    );
    failed = failed.saturating_add(report(
        "inherit: a launch view outlives its launcher",
        outlives(resolver),
    ));
    for case in &NESTED
    {
        failed = failed.saturating_add(report(case.what, nested(resolver, case)));
    }
    failed.saturating_add(report(
        "scratch: a job's processes share its /scratch",
        job_scratch(resolver),
    ))
}

/// A job of ceiling `ceiling`: its badge.
pub(crate) fn job_of(resolver: u64, ceiling: &[&str]) -> Result<u64, String>
{
    let ceiling = paths_of(ceiling)?;
    job_badge(resolver, &ceiling)?.map_err(|code| format!("JOB_BADGE replied {code:#x}"))
}

/// `INHERIT_VIEW` on the leader's badge, with a copy of the badge as the
/// launcher: the view service refuses it `NOT_INHERITABLE`.
fn leader_refused(resolver: u64) -> Result<(), String>
{
    let job = job_of(resolver, &[])?;
    let verdict = inherit_on_leader(job);
    let _ = syscall::cap_delete(job);
    verdict
}

/// The part of [`leader_refused`] that holds `job`.
fn inherit_on_leader(job: u64) -> Result<(), String>
{
    let copy = syscall::cap_derive(job, syscall::RIGHTS_EP_SEND_GRANT)
        .map_err(|e| format!("copying the badge failed ({e})"))?;
    let Some(msg) = viewd_labels::inherit_view_message(None, copy)
    else
    {
        let _ = syscall::cap_delete(copy);
        return Err("INHERIT_VIEW does not encode".to_string());
    };
    let reply = ipc_call(job, &msg, "INHERIT_VIEW")?;
    delete_caps(&reply);
    expect(reply.label, viewd_errors::NOT_INHERITABLE)
}

/// Answer the pending caller with `msg`; its caps are gone afterwards.
fn answer(msg: &IpcMessage) -> Result<(), String>
{
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let sent = unsafe { ipc::ipc_reply(msg, current_ipc_buf()) };
    // A cap the reply moved has a stale handle, whose delete fails.
    for &cap in msg.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    sent.map_err(|e| format!("the answer to the child failed ({e})"))
}

/// The answer to the call [`DIRECTORIES`]: the store directory of each app
/// of `apps`, in order, each from its own `RESOLVE_APP`.
fn directories_answer(resolver: u64, apps: &[&str]) -> Result<IpcMessage, String>
{
    let mut caps = Vec::new();
    for app in apps
    {
        match resolve_app(resolver, app)
        {
            Ok((directory, _, _)) => caps.push(directory),
            Err(reason) =>
            {
                for cap in caps
                {
                    let _ = syscall::cap_delete(cap);
                }
                return Err(reason);
            }
        }
    }
    Ok(caps
        .iter()
        .fold(IpcMessage::builder(procmgr_errors::SUCCESS), |b, &cap| {
            b.cap(cap)
        })
        .build())
}

/// Receive the calls of the child `creator` serves, up to the last one it
/// makes: [`DIRECTORIES`], answered with the store directories of
/// `directories`, and, when `kept` is given, [`INHERITED`], answered
/// `SUCCESS`, whose cap is left in `kept`. Each wait is bounded by
/// [`CALL_WAIT_MS`].
fn serve(
    creator: &Creator,
    resolver: u64,
    directories: &[&str],
    mut kept: Option<&mut Option<u64>>,
) -> Result<(), String>
{
    let mut answered = false;
    let waiting = |kept: &Option<&mut Option<u64>>| kept.as_ref().is_some_and(|cap| cap.is_none());
    while !answered || waiting(&kept)
    {
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
        let msg =
            unsafe { ipc::ipc_recv_timeout(creator.endpoint, current_ipc_buf(), CALL_WAIT_MS) }
                .map_err(|e| format!("the child made no call ({e})"))?;
        match msg.label
        {
            DIRECTORIES if !answered =>
            {
                delete_caps(&msg);
                match directories_answer(resolver, directories)
                {
                    Ok(reply) => answer(&reply)?,
                    Err(reason) =>
                    {
                        let _ = answer(&IpcMessage::new(procmgr_errors::INVALID_ARGUMENT));
                        return Err(reason);
                    }
                }
                answered = true;
            }
            INHERITED if waiting(&kept) =>
            {
                if let (&[cap], Some(slot)) = (msg.caps(), kept.as_deref_mut())
                {
                    *slot = Some(cap);
                    answer(&IpcMessage::new(procmgr_errors::SUCCESS))?;
                }
                else
                {
                    delete_caps(&msg);
                    let _ = answer(&IpcMessage::new(procmgr_errors::INVALID_ARGUMENT));
                    return Err(format!("INHERITED carried {} caps", msg.caps().len()));
                }
            }
            label =>
            {
                delete_caps(&msg);
                let _ = answer(&IpcMessage::new(procmgr_errors::INVALID_ARGUMENT));
                return Err(format!("the child called with the label {label}"));
            }
        }
    }
    Ok(())
}

/// Check the child `handle` names exited with reason 0, destroying it.
fn exited_clean(handle: u64) -> Result<(), String>
{
    let reason = wait_exit(handle);
    destroy(handle);
    match reason?
    {
        0 => Ok(()),
        reason => Err(format!("the child exited with reason {reason:#x}")),
    }
}

/// Create the entry of `launcher` with `argv` and a creator endpoint,
/// launch it on `job` with `paths`, and start it: its launcher handle.
fn create_launch_start(
    resolver: u64,
    job: u64,
    creator: &Creator,
    (launcher, paths): (&str, &[&str]),
    argv: &[&str],
) -> Result<u64, String>
{
    let handle = create_app_with(resolver, launcher, argv, Some(creator.send()?))?;
    let started = paths_of(paths)
        .and_then(|paths| launch_view(job, (&paths, None), handle))
        .and_then(|code| expect(code, viewd_errors::SUCCESS))
        .and_then(|()| call(handle, procmgr_labels::START_PROCESS, "START_PROCESS").map(|_| ()));
    match started
    {
        Ok(()) => Ok(handle),
        Err(reason) =>
        {
            destroy(handle);
            Err(reason)
        }
    }
}

/// A launch view outlives its launcher: a child of `test.seraph.asks.files`
/// creates a program of its own app, has it inherit its view, and passes the
/// handle up; once the launcher is gone, the grandchild starts and runs, and
/// the job ends.
fn outlives(resolver: u64) -> Result<(), String>
{
    let job = job_of(resolver, &["/files"])?;
    let verdict = outlives_in(resolver, job).and_then(|()| await_job_end(job));
    let _ = syscall::cap_delete(job);
    verdict
}

/// The part of [`outlives`] that holds `job`.
fn outlives_in(resolver: u64, job: u64) -> Result<(), String>
{
    let creator = Creator::new()?;
    let argv = [
        "app",
        "inherit",
        "bin/files",
        "view",
        "lists:/:apps,files,scratch,self",
        "writable:/files",
        "same:/self/bundle:/apps/test.seraph.asks.files",
    ];
    let launcher = create_launch_start(resolver, job, &creator, (FILES_APP, &["/files"]), &argv)?;
    let mut kept = None;
    if let Err(reason) = serve(&creator, resolver, &[FILES_APP], Some(&mut kept))
    {
        destroy(launcher);
        if let Some(grandchild) = kept
        {
            destroy(grandchild);
        }
        return Err(reason);
    }
    // `serve` returns only once the launcher passed the handle.
    let Some(grandchild) = kept
    else
    {
        destroy(launcher);
        return Err("the launcher passed no handle".to_string());
    };
    // The launcher's handle is kept until the grandchild has run: the
    // launcher is its job's first process, so its handle names the job while
    // the grandchild lives, and a destroy on it destroys every member, the
    // grandchild included.
    let verdict = match wait_exit(launcher)
    {
        Ok(0) => run_grandchild(grandchild),
        Ok(reason) =>
        {
            destroy(grandchild);
            Err(format!("the launcher exited with reason {reason:#x}"))
        }
        Err(reason) =>
        {
            destroy(grandchild);
            Err(reason)
        }
    };
    destroy(launcher);
    verdict
}

/// Start the grandchild `handle` names once its launcher has exited, and
/// check it exits 0, destroying it.
fn run_grandchild(handle: u64) -> Result<(), String>
{
    match call(handle, procmgr_labels::START_PROCESS, "START_PROCESS")
    {
        Ok(_) => exited_clean(handle),
        Err(reason) =>
        {
            destroy(handle);
            Err(reason)
        }
    }
}

/// Send `LAUNCH_VIEW` on the leader badge `job` until the job it names has
/// ended: the view service revokes a job's badges at its end, so the call
/// fails `InvalidCapability`, or, in the window before the revoke, it
/// answers `STALE_JOB`. It answers `JOB_LAUNCHED` while the job lives; the
/// wait is bounded by [`JOB_END_TIMEOUT`]. The launcher handle each launch
/// names is a copy of an endpoint no server answers, which the view service
/// reads only after the job.
fn await_job_end(job: u64) -> Result<(), String>
{
    let endpoint =
        std::os::seraph::create_endpoint().ok_or_else(|| "an endpoint was not made".to_string())?;
    let verdict = poll_job_end(job, endpoint);
    let _ = syscall::cap_delete(endpoint);
    verdict
}

/// The polling of [`await_job_end`], `endpoint` the cap each launch names a
/// copy of.
fn poll_job_end(job: u64, endpoint: u64) -> Result<(), String>
{
    let paths = paths_of(&[])?;
    let start = Instant::now();
    loop
    {
        let copy = syscall::cap_derive(endpoint, syscall::RIGHTS_EP_SEND_GRANT)
            .map_err(|e| format!("copying the endpoint failed ({e})"))?;
        let Some(msg) = viewd_labels::launch_view_message(&paths, None, copy)
        else
        {
            let _ = syscall::cap_delete(copy);
            return Err("LAUNCH_VIEW does not encode".to_string());
        };
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
        let answer = unsafe { ipc::ipc_call(job, &msg, current_ipc_buf()) };
        let _ = syscall::cap_delete(copy);
        match answer
        {
            Err(e) if e == SyscallError::InvalidCapability as i64 => return Ok(()),
            Err(e) => return Err(format!("LAUNCH_VIEW failed ({e})")),
            Ok(reply) =>
            {
                delete_caps(&reply);
                match reply.label
                {
                    viewd_errors::STALE_JOB => return Ok(()),
                    viewd_errors::JOB_LAUNCHED =>
                    {}
                    code => return Err(format!("the view service replied {code:#x}")),
                }
            }
        }
        if start.elapsed() > JOB_END_TIMEOUT
        {
            return Err("the job did not end".to_string());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Create the entry of `case.launcher` with the arguments of `case`,
/// launch it, serve its calls, and check it exits 0.
fn nested(resolver: u64, case: &Nested) -> Result<(), String>
{
    let job = job_of(resolver, case.paths)?;
    let verdict = nested_in(resolver, job, case);
    let _ = syscall::cap_delete(job);
    verdict
}

/// The part of [`nested`] that holds `job`.
fn nested_in(resolver: u64, job: u64, case: &Nested) -> Result<(), String>
{
    let (target, entry) = case.target;
    let (directory, pin, seal_hash) = resolve_app(resolver, target)?;
    let _ = syscall::cap_delete(directory);
    let (pin, seal_hash) = (hex(&pin), hex(&seal_hash));
    let code = case.launch.map(|(code, _)| code.to_string());
    let mut argv = vec!["app", case.operation, &pin, &seal_hash, target, entry];
    if let (Some((_, rest)), Some(code)) = (case.launch, &code)
    {
        argv.push(code);
        argv.extend_from_slice(rest);
    }
    let creator = Creator::new()?;
    let handle = create_launch_start(resolver, job, &creator, (case.launcher, case.paths), &argv)?;
    if let Err(reason) = serve(&creator, resolver, &[target], None)
    {
        destroy(handle);
        return Err(reason);
    }
    exited_clean(handle)
}

/// Receive the calls of the `scratch` child `creator` serves: [`DIRECTORIES`],
/// answered with the store directory of `test.seraph.nested`, and
/// [`SCRATCH_HELD`], whose cap is left in `kept`; while the child waits for
/// the answer, the cap holds the job's `keep`, usertest keeps the rings of
/// FIFOs it made and removed there mapped ([`keep_rings`]) and a job of its
/// own has an empty `/scratch`, and then the call is answered `SUCCESS`. Each
/// wait is bounded by [`CALL_WAIT_MS`].
fn serve_scratch(creator: &Creator, resolver: u64, kept: &mut Kept) -> Result<(), String>
{
    let mut directories = false;
    while kept.directory.is_none()
    {
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
        let msg =
            unsafe { ipc::ipc_recv_timeout(creator.endpoint, current_ipc_buf(), CALL_WAIT_MS) }
                .map_err(|e| format!("the child made no call ({e})"))?;
        match msg.label
        {
            DIRECTORIES if !directories =>
            {
                delete_caps(&msg);
                match directories_answer(resolver, &["test.seraph.nested"])
                {
                    Ok(reply) => answer(&reply)?,
                    Err(reason) =>
                    {
                        let _ = answer(&IpcMessage::new(procmgr_errors::INVALID_ARGUMENT));
                        return Err(reason);
                    }
                }
                directories = true;
            }
            SCRATCH_HELD if directories =>
            {
                let &[cap] = msg.caps()
                else
                {
                    delete_caps(&msg);
                    let _ = answer(&IpcMessage::new(procmgr_errors::INVALID_ARGUMENT));
                    return Err(format!("SCRATCH_HELD carried {} caps", msg.caps().len()));
                };
                kept.directory = Some(cap);
                let checked = holds_keep(cap)
                    .and_then(|()| keep_rings(cap, &mut kept.rings))
                    .and_then(|()| other_job_scratch(resolver));
                let code = if checked.is_ok()
                {
                    procmgr_errors::SUCCESS
                }
                else
                {
                    procmgr_errors::INVALID_ARGUMENT
                };
                answer(&IpcMessage::new(code))?;
                checked?;
            }
            label =>
            {
                delete_caps(&msg);
                let _ = answer(&IpcMessage::new(procmgr_errors::INVALID_ARGUMENT));
                return Err(format!("the child called with the label {label}"));
            }
        }
    }
    Ok(())
}

/// What [`job_scratch`] keeps of the job's `/scratch/d` past the job.
#[derive(Default)]
struct Kept
{
    /// The directory cap the job's first process passes.
    directory: Option<u64>,
    /// The mapped rings of the FIFOs made and removed in it.
    rings: Vec<End>,
}

/// The FIFOs [`keep_rings`] makes.
const RINGS_KEPT: u8 = 3;

/// Make [`RINGS_KEPT`] FIFOs in `directory`, one after the other, map the
/// ring of each from its read end, and remove it: `rings` keeps them mapped.
fn keep_rings(directory: u64, rings: &mut Vec<End>) -> Result<(), String>
{
    for _ in 0..RINGS_KEPT
    {
        let mut caps = Caps(Vec::new());
        let name: (&[u8], &[u64]) = (b"ring", &[]);
        let made = tmpfs::call(
            directory,
            fs_labels::FS_MKFIFO,
            name,
            "FS_MKFIFO in the job's /scratch/d",
            &mut caps,
        )?;
        let node = made.cap(0, "FS_MKFIFO in the job's /scratch/d")?;
        rings.push(End::open(node, fs_labels::FS_OPEN_FIFO_READ, &mut caps)?);
        tmpfs::call(
            directory,
            fs_labels::FS_REMOVE,
            name,
            "FS_REMOVE of a FIFO in the job's /scratch/d",
            &mut caps,
        )?;
    }
    Ok(())
}

/// Once the job is ended, its FIFOs' rings are readable where usertest maps
/// them, and their pages are charged to the job's node; unmapped, their
/// charge goes, with no other job started, within [`JOB_END_TIMEOUT`].
fn rings_go_back(rings: Vec<End>) -> Result<(), String>
{
    if !rings.iter().all(End::holds_ring)
    {
        return Err("a mapped ring reads other bytes after the job's end".to_string());
    }
    let kept = u64::from(RINGS_KEPT);
    let mapped = scratch_pages()?;
    let Some(rest) = mapped.checked_sub(kept)
    else
    {
        return Err(format!(
            "{mapped} pages charged for the jobs' /scratch while {kept} of its rings are mapped"
        ));
    };
    drop(rings);
    let start = Instant::now();
    loop
    {
        let left = scratch_pages()?;
        if left <= rest
        {
            return Ok(());
        }
        if start.elapsed() > JOB_END_TIMEOUT
        {
            return Err(format!(
                "{left} pages stay charged for the jobs' /scratch, not {rest}, once no end maps \
                 the {kept} rings"
            ));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Check `directory` holds the file `keep`.
fn holds_keep(directory: u64) -> Result<(), String>
{
    let (file, _) = std::os::seraph::namespace_lookup_file(directory, "keep")
        .map_err(|e| format!("keep not in the job's /scratch/d: {e}"))?;
    let _ = syscall::cap_delete(file);
    Ok(())
}

/// Receive one call on `receive`, tell `held` when it began to hold it
/// unanswered, and once `go` is signalled or dropped answer it `NotFound`.
fn hold_forward(
    receive: u64,
    held: &mpsc::Sender<Instant>,
    go: &mpsc::Receiver<()>,
) -> Result<(), String>
{
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let msg = unsafe { ipc::ipc_recv_timeout(receive, current_ipc_buf(), CALL_WAIT_MS) }
        .map_err(|e| format!("the wedged server received no forward ({e})"))?;
    delete_caps(&msg);
    let _ = held.send(Instant::now());
    let _ = go.recv_timeout(Duration::from_secs(60));
    answer(&IpcMessage::new(NS_NOT_FOUND))
}

/// Run `check` and fail when it took longer than [`LEADER_CHECK_LIMIT`].
fn leader_bounded(what: &str, check: impl FnOnce() -> Result<(), String>) -> Result<(), String>
{
    let started = Instant::now();
    check()?;
    if started.elapsed() > LEADER_CHECK_LIMIT
    {
        return Err(format!("{what} took {:?}", started.elapsed()));
    }
    Ok(())
}

/// The verdicts of the leader's walk of `/temp`, of its launch of a child
/// of another job, and of its launch with a working directory on a
/// forwarded entry once every launch view's forward is held.
type LeaderChecks = (Result<(), String>, Result<(), String>, Result<(), String>);

/// The leader's first checks while the wedged forwards are held: a walk of
/// `/temp` and the launch of a child of another job run to its exit.
fn leader_checks(resolver: u64) -> (Result<(), String>, Result<(), String>)
{
    let walk = leader_bounded("the walk of /temp", || {
        namespace_lookup_dir(root_dir_cap(), "temp", 0xFFFF)
            .map(|cap| {
                let _ = syscall::cap_delete(cap);
            })
            .map_err(|e| format!("/temp not walked: {e}"))
    });
    let launch = nested(
        resolver,
        &Nested {
            what: "",
            launcher: FILES_APP,
            paths: &["/files"],
            operation: "launch",
            target: ("test.seraph.nested", "nested"),
            launch: Some((
                viewd_errors::SUCCESS,
                &["view", "lists:/:apps,scratch,self", "absent:/files"],
            )),
        },
    );
    (walk, launch)
}

/// Hold the last of the forwards launch views share: start, as the first
/// process of a job of its own granted `/volumes/wedged`, a child of
/// `test.seraph.asks.volume` that walks `/volumes/wedged/z`, and wait until
/// the wedged server holds its walk. The child's handle, for the caller to
/// see exit once the forwards are answered.
fn third_hold(resolver: u64, held: &mpsc::Receiver<Instant>) -> Result<u64, String>
{
    let job = job_of(resolver, &["/volumes/wedged"])?;
    let started = (|| {
        let handle = create_app_with(
            resolver,
            "test.seraph.asks.volume",
            &["view", "notfound:/volumes/wedged/z"],
            None,
        )?;
        let launched = paths_of(&["/volumes/wedged"])
            .and_then(|paths| launch_view(job, (&paths, None), handle))
            .and_then(|code| expect(code, viewd_errors::SUCCESS))
            .and_then(|()| call(handle, procmgr_labels::START_PROCESS, "START_PROCESS").map(|_| ()))
            .and_then(|()| {
                held.recv_timeout(WEDGED_HELD_WAIT)
                    .map(|_| ())
                    .map_err(|_| "the wedged server held no third job's walk".to_string())
            });
        match launched
        {
            Ok(()) => Ok(handle),
            Err(reason) =>
            {
                destroy(handle);
                Err(reason)
            }
        }
    })();
    let _ = syscall::cap_delete(job);
    started
}

/// The leader's `LAUNCH_VIEW` of a child of `test.seraph.asks.files`,
/// granted `/files` with `/files` its working directory, as the first
/// process of a job of its own, destroyed unstarted: answered `SUCCESS`.
fn leader_cwd_launch(resolver: u64) -> Result<(), String>
{
    let job = job_of(resolver, &["/files"])?;
    let verdict = create_app_with(resolver, FILES_APP, &["view"], None).and_then(|handle| {
        let launched = paths_of(&["/files"])
            .and_then(|paths| launch_view(job, (&paths, Some("/files")), handle))
            .and_then(|code| expect(code, viewd_errors::SUCCESS));
        destroy(handle);
        launched
    });
    let _ = syscall::cap_delete(job);
    verdict
}

/// Serve the calls of the wedged volume's first process `creator`, running
/// `operation`, until [`WEDGED_CHECKED`] is answered: the verdicts of the
/// leader's checks, which it makes for `wedged` alone.
fn serve_wedged(
    creator: &Creator,
    resolver: u64,
    operation: &str,
    held: &mpsc::Receiver<Instant>,
    release: &mut Vec<mpsc::Sender<()>>,
) -> Result<Option<LeaderChecks>, String>
{
    let mut directories = false;
    let mut first_held = None;
    loop
    {
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
        let msg =
            unsafe { ipc::ipc_recv_timeout(creator.endpoint, current_ipc_buf(), CALL_WAIT_MS) }
                .map_err(|e| format!("the child made no call ({e})"))?;
        delete_caps(&msg);
        match msg.label
        {
            DIRECTORIES if !directories =>
            {
                let apps = ["test.seraph.nested"; 2];
                match directories_answer(resolver, &apps)
                {
                    Ok(reply) => answer(&reply)?,
                    Err(reason) =>
                    {
                        let _ = answer(&IpcMessage::new(procmgr_errors::INVALID_ARGUMENT));
                        return Err(reason);
                    }
                }
                directories = true;
            }
            WEDGED_READY if directories =>
            {
                let started = Instant::now();
                let both = (0..2).try_for_each(|count| {
                    let at = held
                        .recv_timeout(WEDGED_HELD_WAIT.saturating_sub(started.elapsed()))
                        .map_err(|_| {
                            format!("the wedged server held {count} of the two forwards")
                        })?;
                    first_held = Some(first_held.map_or(at, |first: Instant| first.min(at)));
                    Ok::<(), String>(())
                });
                let code = if both.is_ok()
                {
                    procmgr_errors::SUCCESS
                }
                else
                {
                    procmgr_errors::INVALID_ARGUMENT
                };
                answer(&IpcMessage::new(code))?;
                both?;
            }
            WEDGED_CHECKED if directories =>
            {
                let checks = if operation == WEDGED
                {
                    held_checks(resolver, held, release, first_held).map(Some)
                }
                else
                {
                    release.clear();
                    Ok(None)
                };
                answer(&IpcMessage::new(procmgr_errors::SUCCESS))?;
                return checks;
            }
            label =>
            {
                let _ = answer(&IpcMessage::new(procmgr_errors::INVALID_ARGUMENT));
                return Err(format!("the child called with the label {label}"));
            }
        }
    }
}

/// The leader's checks while the wedged forwards are held, the first held
/// at `first_held`, ended by clearing `release`: their verdicts, or why
/// they show nothing, ended past the view service's wait on the first
/// forward.
///
/// A helper of [`serve_wedged`], whose frame stays under the crate's
/// `stack-size-threshold` with these checks out of it.
fn held_checks(
    resolver: u64,
    held: &mpsc::Receiver<Instant>,
    release: &mut Vec<mpsc::Sender<()>>,
    first_held: Option<Instant>,
) -> Result<LeaderChecks, String>
{
    // On a thread of their own: a call this thread received is answered
    // only by this thread, and only while it receives no other, and the
    // launch the checks make serves its child's.
    let (walk, launch) = std::thread::spawn(move || leader_checks(resolver))
        .join()
        .map_err(|_| "the leader's checks panicked".to_string())?;
    // Once a third job's walk holds the last forward launch views share, the
    // leader's launch naming `/files` as its working directory, whose walk is
    // the view service's own and is not counted.
    let third = third_hold(resolver, held);
    let cwd = match &third
    {
        Ok(_) => leader_bounded("the launch with its working directory on /files", || {
            leader_cwd_launch(resolver)
        }),
        Err(reason) => Err(reason.clone()),
    };
    let ended = first_held.map(|first| first.elapsed());
    release.clear();
    // The third job's child finds its walk not found once it is answered.
    let cwd = match third
    {
        Ok(handle) => cwd.and(exited_clean(handle)),
        Err(_) => cwd,
    };
    if let Some(ended) = ended.filter(|&ended| ended >= VIEWD_CALL_TIMEOUT)
    {
        return Err(format!(
            "the checks ended {ended:?} after the first forward was held, past the view \
             service's {VIEWD_CALL_TIMEOUT:?} wait on it: the forwards were no longer held"
        ));
    }
    Ok((walk, launch, cwd))
}

/// A wedged volume's server holds only its job's forwards: the volume `wedged`
/// is an endpoint whose receiver threads hold the forwards they receive
/// unanswered until the checks end, and the first process of a job granted it
/// (`program-modes app`'s `wedged`) checks its further walk and launch are
/// refused, and that a walk std sends again is answered once a held one ends.
/// While the forwards are held, the leader's walk of `/temp` and its launch of
/// a child of another job answer, and, once a third job's walk holds the last
/// forward launch views share, so does its launch with its working directory on
/// `/files`; all within the view service's wait on the first forward. Then the
/// first process of another job (`wedged-walks`) holds its two forwards with
/// plain walks, so its launch, admitted among the walks of launches, meets the
/// forwards' bound and is answered `CWD_BUSY`. Last, the server answers each
/// call late but in time, one component at a time ([`slow_walk`]). The count
/// of failed cases.
pub(crate) fn wedged_forwards(resolver: u64, placer: u64) -> usize
{
    let Some(receive) = std::os::seraph::create_endpoint()
    else
    {
        return report(
            "volume: a wedged server holds only its job's forwards",
            Err("an endpoint was not made".to_string()),
        );
    };
    let mut failed = 0usize;
    let (verdict, checks, walks) = wedged_run(resolver, placer, receive);
    failed = failed.saturating_add(report(
        "volume slow: a launch's walk ends within one bound, whatever its calls",
        slow_walk(resolver, receive),
    ));
    let _ = syscall::cap_delete(receive);
    if let Some((walk, launch, cwd)) = checks
    {
        failed = failed
            .saturating_add(report("volume wedged: the leader walks /temp", walk))
            .saturating_add(report(
                "volume wedged: the leader launches a child of another job",
                launch,
            ))
            .saturating_add(report(
                "volume wedged: the leader launches into /files with the forwards all held",
                cwd,
            ));
    }
    failed
        .saturating_add(report(
            "volume wedged: a launch beside two held walks is answered CWD_BUSY",
            walks,
        ))
        .saturating_add(report(
            "volume: a wedged server holds only its job's forwards",
            verdict,
        ))
}

/// The leader's `LAUNCH_VIEW` of a child of `test.seraph.asks.volume` whose
/// working directory is three directories below `/volumes/wedged`, whose
/// server on `receive` answers each call [`SLOW_ANSWER`] after it received
/// it, one component consumed: every call is answered within the view
/// service's bound and the three together are not, so the walk ends at its
/// bound and the launch is refused `IO_ERROR`. The child is destroyed
/// unstarted.
///
/// The defect caught: a walk bounded a call at a time, whose server holds the
/// thread that serves the leader for as many bounds as the path has components.
fn slow_walk(resolver: u64, receive: u64) -> Result<(), String>
{
    let server = std::thread::spawn(move || {
        for _ in 0..SLOW_CALLS
        {
            // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
            let msg = unsafe { ipc::ipc_recv_timeout(receive, current_ipc_buf(), CALL_WAIT_MS) }
                .map_err(|e| format!("the slow server received no call ({e})"))?;
            delete_caps(&msg);
            std::thread::sleep(SLOW_ANSWER);
            let directory = syscall::cap_derive(receive, syscall::RIGHTS_EP_SEND_GRANT)
                .map_err(|e| format!("copying the slow server's endpoint failed ({e})"))?;
            // A directory reached by one component of the request's path.
            let reply = IpcMessage::builder(0)
                .word(0, 1)
                .word(1, 0)
                .word(2, 1)
                .cap(directory)
                .build();
            // The last caller's wait ends before its answer, which then finds
            // no caller.
            let _ = answer(&reply);
        }
        Ok::<(), String>(())
    });
    let verdict = job_of(resolver, &["/volumes/wedged"]).and_then(|job| {
        let launched = create_app_with(resolver, "test.seraph.asks.volume", &["view"], None)
            .and_then(|handle| {
                let code = paths_of(&["/volumes/wedged"]).and_then(|paths| {
                    launch_view(job, (&paths, Some("/volumes/wedged/a/b/c")), handle)
                });
                destroy(handle);
                expect(code?, viewd_errors::IO_ERROR)
            });
        let _ = syscall::cap_delete(job);
        launched
    });
    let answered = server
        .join()
        .map_err(|_| "the slow server panicked".to_string())?;
    verdict.and(answered)
}

/// The body of [`wedged_forwards`] with the server's endpoint `receive`:
/// the first process's verdict, the leader's checks, when they ran, and the
/// verdict of the first process that holds two walks.
fn wedged_run(
    resolver: u64,
    placer: u64,
    receive: u64,
) -> (Result<(), String>, Option<LeaderChecks>, Result<(), String>)
{
    let added = add_volume(placer, b"wedged", Some(receive))
        .and_then(|code| expect(code, viewd_errors::SUCCESS));
    if let Err(reason) = added
    {
        return (Err(reason.clone()), None, Err(reason));
    }
    // The job's first process's two forwards, the third job's walk, and the
    // first process's walk that std sends again until one of them ends.
    let (verdict, checks) = wedged_round(resolver, receive, 4, WEDGED);
    let (walks, _) = wedged_round(resolver, receive, 2, WEDGED_WALKS);
    (verdict, checks, walks)
}

/// Hold `count` forwards on `receive`, each on a thread of its own, while the
/// first process of a job runs `operation`: its verdict, and the leader's
/// checks, when they ran.
fn wedged_round(
    resolver: u64,
    receive: u64,
    count: usize,
    operation: &str,
) -> (Result<(), String>, Option<LeaderChecks>)
{
    let (held_tx, held_rx) = mpsc::channel();
    let mut release = Vec::new();
    let mut threads = Vec::new();
    for _ in 0..count
    {
        let (go_tx, go_rx) = mpsc::channel();
        release.push(go_tx);
        let held = held_tx.clone();
        threads.push(std::thread::spawn(move || {
            hold_forward(receive, &held, &go_rx)
        }));
    }
    drop(held_tx);
    let mut checks = None;
    let outcome = wedged_child(resolver, operation, &held_rx, &mut release, &mut checks);
    release.clear();
    let joined = threads.into_iter().try_for_each(|thread| {
        thread
            .join()
            .map_err(|_| "a receiving thread panicked".to_string())?
    });
    let verdict = match (outcome, joined)
    {
        (Err(reason), Err(server)) => Err(format!("{reason}; {server}")),
        (outcome, joined) => outcome.and(joined),
    };
    (verdict, checks)
}

/// Start the first process of the job granted `/volumes/wedged`, running
/// `operation`, serve it and check it exits 0.
fn wedged_child(
    resolver: u64,
    operation: &str,
    held: &mpsc::Receiver<Instant>,
    release: &mut Vec<mpsc::Sender<()>>,
    checks: &mut Option<LeaderChecks>,
) -> Result<(), String>
{
    let job = job_of(resolver, &["/volumes/wedged"])?;
    let verdict = (|| {
        // The first process is the volume app's, launched by the leader; the
        // children it launches are the nested app's, which any caller may
        // launch and which asks the volume too.
        let target = "test.seraph.asks.volume";
        let nested = "test.seraph.nested";
        let (directory, pin, seal_hash) = resolve_app(resolver, nested)?;
        let _ = syscall::cap_delete(directory);
        let (pin, seal_hash) = (hex(&pin), hex(&seal_hash));
        let argv = ["app", operation, &pin, &seal_hash, nested, "nested"];
        let creator = Creator::new()?;
        let handle = create_launch_start(
            resolver,
            job,
            &creator,
            (target, &["/volumes/wedged"]),
            &argv,
        )?;
        match serve_wedged(&creator, resolver, operation, held, release)
        {
            Ok(done) => *checks = done,
            Err(reason) =>
            {
                release.clear();
                destroy(handle);
                return Err(reason);
            }
        }
        exited_clean(handle)
    })();
    let _ = syscall::cap_delete(job);
    verdict
}

/// A job's processes share its `/scratch`: the first process of a job of
/// `test.seraph.nested` writes files there, binds a socket and launches a
/// child with `/scratch/d` as its working directory; the child reads what
/// the first process wrote and calls the socket. While the child waits, a job
/// of its own has an empty `/scratch`; once the job has ended, a cap on the
/// job's `/scratch/d` answers not found, and the rings of FIFOs removed from
/// it go back once usertest maps them no more ([`rings_go_back`]).
fn job_scratch(resolver: u64) -> Result<(), String>
{
    let job = job_of(resolver, &[])?;
    let mut kept = Kept::default();
    let verdict = job_scratch_in(resolver, job, &mut kept)
        .and_then(|()| rings_go_back(core::mem::take(&mut kept.rings)));
    let _ = syscall::cap_delete(job);
    if let Some(cap) = kept.directory
    {
        let _ = syscall::cap_delete(cap);
    }
    verdict
}

/// The part of [`job_scratch`] that holds `job`, up to its end; the
/// directory cap the first process passes and the rings are left in `kept`.
fn job_scratch_in(resolver: u64, job: u64, kept: &mut Kept) -> Result<(), String>
{
    let target = "test.seraph.nested";
    let (directory, pin, seal_hash) = resolve_app(resolver, target)?;
    let _ = syscall::cap_delete(directory);
    let (pin, seal_hash) = (hex(&pin), hex(&seal_hash));
    let argv = ["app", "scratch", &pin, &seal_hash, target, "nested"];
    let creator = Creator::new()?;
    let handle = create_launch_start(
        resolver,
        job,
        &creator,
        ("test.seraph.asks.none", &[]),
        &argv,
    )?;
    if let Err(reason) = serve_scratch(&creator, resolver, kept)
    {
        destroy(handle);
        return Err(reason);
    }
    exited_clean(handle)?;
    await_job_end(job)?;
    let cap = kept
        .directory
        .ok_or_else(|| "the first process passed no directory".to_string())?;
    let start = Instant::now();
    loop
    {
        match std::os::seraph::namespace_lookup_file(cap, "keep")
        {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(format!("keep in the ended job's tree: {e}")),
            Ok((file, _)) =>
            {
                let _ = syscall::cap_delete(file);
            }
        }
        if start.elapsed() > JOB_END_TIMEOUT
        {
            return Err("the job's /scratch/d answered after the job's end".to_string());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}
