// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fixtures/program-modes/src/app.rs

//! The `app` mode: the program of the test set's launch apps, which svctest's
//! `procmgr_app_create`, `procmgr_interrupt`, `procmgr_jobs` and
//! `image_sharing` phases create through procmgr's `CREATE_FROM_APP`
//! (services/procmgr/docs/ipc-interface.md § Label 39). An app child runs
//! with the caps its view holds alone (docs/process-lifecycle.md § Creation
//! from an App): svctest creates each child it starts through a process of
//! the `job-leader` session (`crate::relay`), which has the view service
//! launch it, so its view is a launch view, holding its app's tree as its
//! bundle and the job badge `viewd.job` in its granted table
//! (services/viewd/docs/launch.md). Its operation is the second argument:
//!
//! - `identity <identifier> <entry> <exec> [own | agent | <interpreter> <interpreter entry>]`:
//!   ask procmgr for this process's own identity (`QUERY_IDENTITY`, § Label 40)
//!   and check it names the app and entry given, interpreted by the
//!   interpreter given, run as a program of its creator's app (`own`), or
//!   run as an agent of it (`agent`, a child of `CREATE_UNSEALED`, § Label
//!   62); and check its `ProcessInfo` names the executable it runs
//!   (`process_abi::ProcessInfo::exec_name`) as the seal path `exec` of the
//!   interpreter given, or else of the app given, or, in an agent, names no
//!   seal path and `exec` as the path its creator walked
//!   (`process_abi::ProcessInfo::agent_exec`).
//! - `create <pin> <seal hash> <identifier> <entry> <code> [argv]`: create the
//!   entry of the app named by the pin and seal hash in hex and the
//!   identifier, from the store directory its creator answers it
//!   ([`DIRECTORIES`]), and check procmgr answers `code`; on `0`
//!   (`SUCCESS`), launch the child into this process's job through its
//!   `viewd.job`, start it through the launcher handle the reply carries,
//!   with `argv` after its `program-modes`, and check it exits 0.
//! - `own <path> <code> [argv]`: the same for the program at `path` of this
//!   process's own app (`CREATE_APP_OWN_PROGRAM`), from its bundle, once its
//!   creator answers [`BUNDLE_READY`]. The child runs under this process's
//!   view (`INHERIT_VIEW`).
//! - `inherit <path> [argv]`: create the program at `path` of this process's
//!   own app with `argv` after its `program-modes`, `INHERIT_VIEW` it on this
//!   process's `viewd.job`, check the view service answers `SUCCESS`, pass the
//!   child's launcher handle to its creator in one call ([`INHERITED`]),
//!   and return without starting the child.
//! - `inherit-refused <pin> <seal hash> <identifier> <entry>`: create that
//!   entry, `INHERIT_VIEW` it on this process's `viewd.job`, check the view
//!   service answers `NOT_INHERITABLE`, and destroy the child.
//! - `launch <pin> <seal hash> <identifier> <entry> <code> [argv]`: create
//!   that entry, `LAUNCH_VIEW` it, granting no path, on this process's
//!   `viewd.job`, and check the view service answers `code`; on `0`
//!   (`SUCCESS`), start the child with `argv` after its `program-modes`, wait
//!   for its exit and check it exits 0; otherwise destroy it.
//! - `granted <name> <file>`: find the entry `name` in this process's own
//!   granted table (`process_abi::ProcessInfo::granted_cap`), which its
//!   creator never held, check the view service answers it, refusing
//!   `NOT_ADMITTED` the `LAUNCH_VIEW` of an endpoint that is no launcher
//!   handle, and look `file` up in this process's bundle.
//! - `scratch <pin> <seal hash> <identifier> <entry>`: the first process of a
//!   job usertest starts. Write files and a directory in the job's own
//!   `/scratch` and bind a socket there, create the entry (running
//!   `scratch-member`), launch it into the job with `/scratch/d` as its
//!   working directory, pass its creator a directory cap on `/scratch/d`
//!   ([`SCRATCH_HELD`]), start the child, answer its call on the socket, and
//!   check it exits 0.
//! - `wedged <pin> <seal hash> <identifier> <entry>`: the first process of a
//!   job usertest starts, whose launch granted `/volumes/wedged`, a volume
//!   whose server holds the forwards it receives unanswered. Walk to
//!   `/volumes/wedged/a` on one thread, and on another create the entry and
//!   `LAUNCH_VIEW` it on this process's `viewd.job`, naming `/volumes/wedged`
//!   with `/volumes/wedged/b` as its working directory, answered `CWD_ABSENT` once the server
//!   answers, and destroy the child. Once its creator answers
//!   ([`WEDGED_READY`]) that the server holds both forwards, check that a walk
//!   to `/volumes/wedged/c` under a call deadline of 1 s fails
//!   `ResourceBusy`, std having sent it again until then, and that a second
//!   `LAUNCH_VIEW` of the entry with that working directory answers
//!   `CWD_BUSY`, each within 5 s. Walk to `/volumes/wedged/d` with no deadline
//!   on another thread, which std sends again until the server answered a held
//!   forward and which then answers not found, and spawn this program with
//!   `std::process::Command` on another thread, its working directory its
//!   own app's tree, whose walk the held one keeps from being admitted; pass
//!   its creator the call [`WEDGED_CHECKED`], which it answers once its own
//!   checks ran and the server answered the held forwards; check the first
//!   walk answers not found and the spawn's child exits 0, std having sent
//!   its refused `INHERIT_VIEW` again until the held walk ended.
//! - `wedged-walks <pin> <seal hash> <identifier> <entry>`: the first process
//!   of a job as `wedged`'s. Walk to `/volumes/wedged/a` and to
//!   `/volumes/wedged/b`, each on a thread of its own, which hold the job's
//!   two forwards and no walk of a launch; once its creator answers
//!   ([`WEDGED_READY`]) that the server holds both, check that a `LAUNCH_VIEW`
//!   of the entry with the working directory `/volumes/wedged/c` answers
//!   `CWD_BUSY` within 5 s; pass its creator the call [`WEDGED_CHECKED`], and
//!   check both walks answer not found.
//! - `scratch-member`: the child of `scratch`. Read back the file the first
//!   process wrote in `/scratch`, write in its working directory
//!   `/scratch/d`, check its granted table holds `viewd.job`, and call the
//!   socket in `/scratch`.
//! - `text shared | private`: write a page of this program's text back
//!   unchanged through its own Thread cap (`THREAD_MEM_TEXT`), and check the
//!   write is refused `InvalidState` in an instance whose text is the shared
//!   image's (`shared`) and made in one whose text is its own (`private`).
//! - `spin`: compute without a syscall until ended, with no upcall class
//!   bound, the process an `INTERRUPT` applies its default to (§ Label 43).
//! - `job <cause> <code>`: bind its main thread's upcall class to a handler
//!   thread of its own, and call its creator over its creator endpoint
//!   ([`JOB_READY`]), the creator interrupting it during the call; once the
//!   interrupt's upcall reaches the handler, take its queued events
//!   (`TAKE_EVENTS`, § Label 47), check the upcall's code is the first, and
//!   pass them to its creator ([`JOB_EVENTS`]), twice; then end as
//!   `EXIT_AS` states `cause` and `code` (§ Label 48).
//! - `host`: relay its creator's procmgr requests as a member of its job,
//!   launching each child its creates make into the job (`crate::relay`).
//! - `first <path> <pin> <seal hash> <identifier> <entry>`: the first process
//!   of a job the session's leader created. From the two store directories
//!   its creator answers it, of its own app and of the app the rest names, it
//!   creates the program at `path` of its own app and the entry the rest
//!   names, each running `spin`, installs its own view on the first
//!   (`INHERIT_VIEW`) and launches the second into its job through its
//!   `viewd.job`, and starts each, passes both launcher handles to its creator
//!   ([`FIRST_MEMBERS`]), and exits once its creator answers its next call
//!   ([`FIRST_WAIT`]).
//!
//! It exits 0 when every check holds and with a code of its own, after a
//! line on stderr, when one does not.

use ipc::{
    IpcMessage, fs_errors, fs_labels, procmgr_errors, procmgr_labels, procmgr_process_state,
    viewd_errors, viewd_labels,
};
use std::os::seraph::process::ArgvEnvCap;
use std::os::seraph::{
    current_ipc_buf, namespace_lookup_dir, namespace_lookup_file, process_info_va, root_dir_cap,
    startup_info,
};
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Exit code: the arguments name no operation or do not parse.
const EXIT_USAGE: u8 = 3;

/// Exit code: the recorded identity is not the one the arguments name.
const EXIT_IDENTITY: u8 = 4;

/// Exit code: procmgr answered the create other than the arguments expect.
const EXIT_CREATE: u8 = 5;

/// Exit code: the created child did not exit 0.
const EXIT_CHILD: u8 = 6;

/// Exit code: a call to procmgr, or a lookup, failed.
const EXIT_CALL: u8 = 7;

/// Exit code: the write of this program's text was answered other than the
/// arguments expect.
const EXIT_TEXT: u8 = 8;

/// Exit code: the `job` operation's upcall did not arrive, or its code is
/// not the first event `TAKE_EVENTS` took.
const EXIT_EVENTS: u8 = 9;

/// Exit code: the granted table or the bundle is not as the child's launch
/// view holds it, or the view service refused a child's launch.
const EXIT_VIEW: u8 = 10;

/// The label of the `job` operation's first call to its creator, during
/// which the creator interrupts it.
const JOB_READY: u64 = 1;

/// The label of the `job` operation's calls that pass its creator the
/// events it took, the words of a `TAKE_EVENTS` reply.
const JOB_EVENTS: u64 = 2;

/// The label of the `first` operation's call that carries its two
/// children's launcher handles.
const FIRST_MEMBERS: u64 = 7;

/// The label of the `first` operation's last call, whose answer it exits
/// on.
const FIRST_WAIT: u64 = 8;

/// The label of the call of the `create`, `first`, `inherit`,
/// `inherit-refused` and `launch` operations for the store directories they
/// create from, which the answer carries in order.
const DIRECTORIES: u64 = 9;

/// The label of the `inherit` operation's call that carries the launcher
/// handle of the child it created and did not start.
const INHERITED: u64 = 10;

/// The label of the call of the `own` operation before it creates from this
/// process's bundle, which the creator answers once it has had procmgr's seal
/// cache refilled with other apps' seals, so that the create reads the seal
/// from the bundle.
const BUNDLE_READY: u64 = 11;

/// The label of the `scratch` operation's call that carries a directory cap
/// on its job's `/scratch/d`, answered `SUCCESS` once its creator has
/// checked it, before the operation starts its child.
const SCRATCH_HELD: u64 = 12;

/// The label of the `wedged` and `wedged-walks` operations' call that their
/// creator answers once the volume's server holds both forwards the
/// operation's threads made.
const WEDGED_READY: u64 = 13;

/// The label of the `wedged` and `wedged-walks` operations' call that their
/// creator answers once its own checks, which `wedged` alone has, ran and the
/// server is to answer the held forwards.
const WEDGED_CHECKED: u64 = 14;

/// How long a walk or a launch the `wedged` operation checks may take to be
/// refused.
const WEDGED_REFUSAL: Duration = Duration::from_secs(5);

/// The working directory of the `wedged` operation's launches.
const WEDGED_CWD: &[u8] = b"/volumes/wedged/b";

/// The call deadline of the walk the `wedged` operation makes past the
/// bound: std sends it again until its next pause would reach it.
const WEDGED_WALK_LEFT: Duration = Duration::from_secs(1);

/// The bytes the `scratch` operation and its child write and read back.
const SCRATCH_BYTES: [u8; 16] = *b"seraph-job-share";

/// How long the `scratch` operation waits for its child's call on the socket.
const SOCKET_WAIT_MS: u64 = 30_000;

/// How long the `job` operation waits for its upcall.
const UPCALL_TIMEOUT: Duration = Duration::from_secs(10);

/// Upcalls the `job` operation's handler thread has taken.
static UPCALLS: AtomicU64 = AtomicU64::new(0);

/// The code of the first upcall the handler took; `u64::MAX` until then.
static FIRST_UPCALL: AtomicU64 = AtomicU64::new(u64::MAX);

/// How long a created child may run before this process gives up on it.
const CHILD_EXIT_TIMEOUT: Duration = Duration::from_secs(60);

/// The argument a child's argv starts with, before its mode.
const ARGV0: &str = "program-modes";

/// Run the operation `std::env::args()` names after the mode.
pub fn main() -> ExitCode
{
    let args: Vec<String> = std::env::args().skip(2).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let outcome = match args.split_first()
    {
        Some((&"identity", rest)) => identity(rest),
        Some((&"create", rest)) => create(rest),
        Some((&"own", rest)) => own(rest),
        Some((&"inherit", rest)) => inherit(rest),
        Some((&"inherit-refused", rest)) => inherit_refused(rest),
        Some((&"launch", rest)) => launch(rest),
        Some((&"granted", rest)) => granted(rest),
        Some((&"scratch", rest)) => scratch(rest),
        Some((&"wedged", rest)) => wedged(rest),
        Some((&"wedged-walks", rest)) => wedged_walks(rest),
        Some((&"scratch-member", [])) => scratch_member(),
        Some((&"text", [sharing])) => text(sharing),
        Some((&"spin", [])) => spin(),
        Some((&"job", rest)) => job(rest),
        Some((&"host", [])) => crate::relay::host(),
        Some((&"first", rest)) => first(rest),
        _ => Err(fail(EXIT_USAGE, &format!("app: no operation {args:?}"))),
    };
    outcome.map_or_else(ExitCode::from, |()| ExitCode::SUCCESS)
}

/// Print `what` on stderr and return `code`.
fn fail(code: u8, what: &str) -> u8
{
    eprintln!("program-modes app: {what}");
    code
}

/// Check this process's own identity against `args`.
fn identity(args: &[&str]) -> Result<(), u8>
{
    let (identifier, entry, exec, rest) = match args
    {
        [identifier, entry, exec, rest @ ..] => (*identifier, *entry, *exec, rest),
        _ => return Err(fail(EXIT_USAGE, "identity: no identifier, entry and exec")),
    };
    let (flags, interpreter) = match rest
    {
        [] => (procmgr_labels::IDENTITY_RECORDED, None),
        ["own"] => (
            procmgr_labels::IDENTITY_RECORDED | procmgr_labels::IDENTITY_OWN_PROGRAM,
            None,
        ),
        ["agent"] => (
            procmgr_labels::IDENTITY_RECORDED | procmgr_labels::IDENTITY_AGENT,
            None,
        ),
        [interpreter, interpreter_entry] => (
            procmgr_labels::IDENTITY_RECORDED | procmgr_labels::IDENTITY_INTERPRETED,
            Some((*interpreter, *interpreter_entry)),
        ),
        _ => return Err(fail(EXIT_USAGE, "identity: the arguments after the exec")),
    };
    let exec_app = interpreter.map_or(identifier, |(interpreter, _)| interpreter);
    let named = process_info().exec_name();
    if flags & procmgr_labels::IDENTITY_AGENT != 0
    {
        let walked = process_info().agent_exec();
        if named.is_some() || walked != Some(exec.as_bytes())
        {
            return Err(fail(
                EXIT_IDENTITY,
                &format!(
                    "identity: an agent's ProcessInfo names the seal path {}, and the path {:?}, \
                     not {exec}",
                    named.is_some(),
                    walked.map(|path| path.escape_ascii().to_string())
                ),
            ));
        }
    }
    else if named != Some((exec_app.as_bytes(), exec.as_bytes()))
    {
        return Err(fail(
            EXIT_IDENTITY,
            &format!(
                "identity: ProcessInfo names the executable {:?}, not {exec_app} {exec}",
                named.map(|(app, path)| (
                    app.escape_ascii().to_string(),
                    path.escape_ascii().to_string()
                ))
            ),
        ));
    }
    let endpoint = startup_info().procmgr_endpoint;
    expect_record(
        endpoint,
        procmgr_labels::IDENTITY_OF_APP,
        Some((identifier, entry, flags)),
    )?;
    expect_record(
        endpoint,
        procmgr_labels::IDENTITY_OF_INTERPRETER,
        interpreter
            .map(|(identifier, entry)| (identifier, entry, procmgr_labels::IDENTITY_RECORDED)),
    )
}

/// Ask procmgr over `endpoint` for the record `selector` names, and check
/// it is `want` (its identifier, its entry and its flags), or that there is
/// none when `want` is `None`.
fn expect_record(endpoint: u64, selector: u64, want: Option<(&str, &str, u64)>) -> Result<(), u8>
{
    let query = IpcMessage::builder(procmgr_labels::QUERY_IDENTITY)
        .word(0, selector)
        .build();
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(endpoint, &query, current_ipc_buf()) }
        .map_err(|e| fail(EXIT_CALL, &format!("QUERY_IDENTITY failed ({e})")))?;
    if reply.label != procmgr_errors::SUCCESS
    {
        return Err(fail(
            EXIT_CALL,
            &format!("QUERY_IDENTITY {selector} replied {}", reply.label),
        ));
    }
    let answer = procmgr_labels::IdentityAnswer::decode(&reply);
    let holds = match (answer, want)
    {
        (Some(procmgr_labels::IdentityAnswer::Unrecorded), None) => true,
        (
            Some(procmgr_labels::IdentityAnswer::Recorded(record)),
            Some((identifier, entry, flags)),
        ) =>
        {
            record.identifier == identifier.as_bytes()
                && record.entry == entry.as_bytes()
                && record.flags == flags
        }
        _ => false,
    };
    if holds
    {
        Ok(())
    }
    else
    {
        Err(fail(
            EXIT_IDENTITY,
            &format!("QUERY_IDENTITY {selector} answered {answer:?}, not {want:?}"),
        ))
    }
}

/// Create the entry `args` names and check procmgr's answer.
fn create(operands: &[&str]) -> Result<(), u8>
{
    let &[pin, seal_hash, identifier, entry, code, ref argv @ ..] = operands
    else
    {
        return Err(fail(EXIT_USAGE, "create: too few arguments"));
    };
    let target = entry_target([pin, seal_hash, identifier, entry], "create")?;
    let &[directory] = directories(1, "create")?.as_slice()
    else
    {
        return Err(fail(EXIT_CALL, "create: not one directory"));
    };
    create_and_run(directory, &target, code, argv)
}

/// Create the program of this process's own app that `args` names and check
/// procmgr's answer.
fn own(operands: &[&str]) -> Result<(), u8>
{
    let [path, code, argv @ ..] = operands
    else
    {
        return Err(fail(EXIT_USAGE, "own: too few arguments"));
    };
    let target = procmgr_labels::AppTarget::OwnProgram {
        path: path.as_bytes(),
    };
    create_and_run(bundle_directory("own")?, &target, code, argv)
}

/// A copy of this process's bundle, the view service's tree of its own app
/// in its launch view, to create from, once its creator has answered
/// [`BUNDLE_READY`] (`what` naming the operation).
fn bundle_directory(what: &str) -> Result<u64, u8>
{
    let bundle = process_info().bundle_cap;
    if bundle == 0
    {
        return Err(fail(EXIT_VIEW, &format!("{what}: no bundle")));
    }
    let answer = order(creator_endpoint(what)?, &IpcMessage::new(BUNDLE_READY))?;
    for &cap in answer.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    syscall::cap_derive(bundle, syscall::RIGHTS_EP_SEND_GRANT).map_err(|e| {
        fail(
            EXIT_CALL,
            &format!("{what}: copying the bundle failed ({e})"),
        )
    })
}

/// The job badge this process's granted table holds (`what` naming the
/// operation).
fn job_badge(what: &str) -> Result<u64, u8>
{
    granted_entry(viewd_labels::JOB_NAME)
        .ok_or_else(|| fail(EXIT_VIEW, &format!("{what}: no viewd.job in the table")))
}

/// The one launcher handle of a create's reply (`label`, `caps`), which
/// must be `SUCCESS`; the caps are deleted when it is not.
fn created_handle(label: u64, caps: &[u64], what: &str) -> Result<u64, u8>
{
    if let (procmgr_errors::SUCCESS, &[handle]) = (label, caps)
    {
        return Ok(handle);
    }
    for &cap in caps
    {
        let _ = syscall::cap_delete(cap);
    }
    Err(fail(
        EXIT_CREATE,
        &format!(
            "{what}: CREATE_FROM_APP replied {label} with {} caps",
            caps.len()
        ),
    ))
}

/// Destroy the child whose launcher handle is `handle`, and delete the
/// handle.
fn discard(handle: u64)
{
    let _ = call(
        handle,
        procmgr_labels::DESTROY_PROCESS,
        None,
        "DESTROY_PROCESS",
    );
    let _ = syscall::cap_delete(handle);
}

/// A copy of `handle` with `rights`.
fn copy_handle(handle: u64, rights: u64) -> Result<u64, u8>
{
    syscall::cap_derive(handle, rights).map_err(|e| {
        fail(
            EXIT_CALL,
            &format!("copying the child's handle failed ({e})"),
        )
    })
}

/// The `inherit` operation; see the module documentation.
fn inherit(operands: &[&str]) -> Result<(), u8>
{
    let [path, argv @ ..] = operands
    else
    {
        return Err(fail(EXIT_USAGE, "inherit: no path"));
    };
    let job = job_badge("inherit")?;
    let creator = creator_endpoint("inherit")?;
    let target = procmgr_labels::AppTarget::OwnProgram {
        path: path.as_bytes(),
    };
    let &[directory] = directories(1, "inherit")?.as_slice()
    else
    {
        return Err(fail(EXIT_CALL, "inherit: not one directory"));
    };
    let (label, caps) = create_child(directory, &target, None, argv)?;
    let handle = created_handle(label, &caps, "inherit")?;
    let code = copy_handle(handle, syscall::RIGHTS_EP_SEND_GRANT)
        .and_then(|launcher| inherit_view(job, launcher, "inherit"));
    match code
    {
        Ok(viewd_errors::SUCCESS) =>
        {}
        Ok(code) =>
        {
            discard(handle);
            return Err(fail(
                EXIT_VIEW,
                &format!("inherit: INHERIT_VIEW replied {code:#x}"),
            ));
        }
        Err(code) =>
        {
            discard(handle);
            return Err(code);
        }
    }
    // The call moves the handle to the creator, which keeps the child.
    creator_call(creator, &IpcMessage::builder(INHERITED).cap(handle).build())
}

/// The `inherit-refused` operation; see the module documentation.
fn inherit_refused(operands: &[&str]) -> Result<(), u8>
{
    let &[pin, seal_hash, identifier, entry] = operands
    else
    {
        return Err(fail(EXIT_USAGE, "inherit-refused: not an entry"));
    };
    let target = entry_target([pin, seal_hash, identifier, entry], "inherit-refused")?;
    let job = job_badge("inherit-refused")?;
    let &[directory] = directories(1, "inherit-refused")?.as_slice()
    else
    {
        return Err(fail(EXIT_CALL, "inherit-refused: not one directory"));
    };
    let (label, caps) = create_child(directory, &target, None, &[])?;
    let handle = created_handle(label, &caps, "inherit-refused")?;
    let code = copy_handle(handle, syscall::RIGHTS_EP_SEND_GRANT)
        .and_then(|launcher| inherit_view(job, launcher, "inherit-refused"));
    discard(handle);
    match code?
    {
        viewd_errors::NOT_INHERITABLE => Ok(()),
        code => Err(fail(
            EXIT_VIEW,
            &format!("inherit-refused: INHERIT_VIEW replied {code:#x}"),
        )),
    }
}

/// The `launch` operation; see the module documentation.
fn launch(operands: &[&str]) -> Result<(), u8>
{
    let &[pin, seal_hash, identifier, entry, code, ref argv @ ..] = operands
    else
    {
        return Err(fail(EXIT_USAGE, "launch: too few arguments"));
    };
    let target = entry_target([pin, seal_hash, identifier, entry], "launch")?;
    let want: u64 = code
        .parse()
        .map_err(|_| fail(EXIT_USAGE, &format!("the code {code} is not a number")))?;
    let job = job_badge("launch")?;
    let &[directory] = directories(1, "launch")?.as_slice()
    else
    {
        return Err(fail(EXIT_CALL, "launch: not one directory"));
    };
    let (label, caps) = create_child(directory, &target, None, argv)?;
    let handle = created_handle(label, &caps, "launch")?;
    let answered = copy_handle(handle, syscall::RIGHTS_EP_SEND_GRANT)
        .and_then(|launcher| launch_view(job, launcher, None, "launch"));
    match answered
    {
        Ok(code) if code == want =>
        {}
        Ok(code) =>
        {
            discard(handle);
            return Err(fail(
                EXIT_VIEW,
                &format!("launch: LAUNCH_VIEW replied {code:#x}, not {want:#x}"),
            ));
        }
        Err(code) =>
        {
            discard(handle);
            return Err(code);
        }
    }
    if want != viewd_errors::SUCCESS
    {
        discard(handle);
        return Ok(());
    }
    let outcome = call(handle, procmgr_labels::START_PROCESS, None, "START_PROCESS")
        .and_then(|_| wait_exit(handle));
    if outcome.is_err()
    {
        discard(handle);
    }
    else
    {
        let _ = syscall::cap_delete(handle);
    }
    outcome
}

/// The `count` store directories the creator answers the call
/// [`DIRECTORIES`] with (`what` naming the operation), in order.
fn directories(count: usize, what: &str) -> Result<Vec<u64>, u8>
{
    let creator = creator_endpoint(what)?;
    let answer = order(creator, &IpcMessage::new(DIRECTORIES))?;
    let caps = answer.caps().to_vec();
    if caps.len() == count
    {
        Ok(caps)
    }
    else
    {
        for &cap in &caps
        {
            let _ = syscall::cap_delete(cap);
        }
        Err(fail(
            EXIT_CALL,
            &format!("{what}: the creator answered {} directories", caps.len()),
        ))
    }
}

/// This process's own `ProcessInfo` page.
fn process_info() -> &'static process_abi::ProcessInfo
{
    // SAFETY: `process_info_va` is the address of this process's
    // `ProcessInfo` page, mapped read-only for the process's lifetime once
    // `_start` ran, which it has before `main`.
    unsafe { process_abi::process_info_ref(process_info_va()) }
}

/// The cap this process's granted table holds under `name`, if any.
pub(crate) fn granted_entry(name: &str) -> Option<u64>
{
    process_info().granted_cap(name.as_bytes())
}

/// Check the granted table and the bundle `args` name; see the module
/// documentation.
fn granted(args: &[&str]) -> Result<(), u8>
{
    let [name, file] = args
    else
    {
        return Err(fail(EXIT_USAGE, "granted: no name and file"));
    };
    let info = process_info();
    let cap = info
        .granted_cap(name.as_bytes())
        .ok_or_else(|| fail(EXIT_VIEW, &format!("granted: no entry {name} in the table")))?;
    let endpoint = std::os::seraph::create_endpoint()
        .ok_or_else(|| fail(EXIT_CALL, "granted: creating an endpoint failed"))?;
    let refused = launch_view(cap, endpoint, None, "granted");
    let _ = syscall::cap_delete(endpoint);
    match refused?
    {
        viewd_errors::NOT_ADMITTED =>
        {}
        code =>
        {
            return Err(fail(
                EXIT_VIEW,
                &format!("granted: LAUNCH_VIEW of an endpoint on {name} replied {code:#x}"),
            ));
        }
    }
    if info.bundle_cap == 0
    {
        return Err(fail(EXIT_VIEW, "granted: no bundle"));
    }
    let (file_cap, _) = namespace_lookup_file(info.bundle_cap, file).map_err(|e| {
        fail(
            EXIT_VIEW,
            &format!("granted: looking up {file} in the bundle: {e}"),
        )
    })?;
    let _ = syscall::cap_delete(file_cap);
    Ok(())
}

/// The `scratch` operation; see the module documentation.
fn scratch(operands: &[&str]) -> Result<(), u8>
{
    let &[pin, seal_hash, identifier, entry] = operands
    else
    {
        return Err(fail(EXIT_USAGE, "scratch: not an entry"));
    };
    let target = entry_target([pin, seal_hash, identifier, entry], "scratch")?;
    let job = job_badge("scratch")?;
    let &[directory] = directories(1, "scratch")?.as_slice()
    else
    {
        return Err(fail(EXIT_CALL, "scratch: not one directory"));
    };
    let receive = fill_scratch()?;
    let outcome = scratch_child(job, directory, &target, receive);
    let _ = syscall::cap_delete(receive);
    outcome
}

/// The `wedged` operation; see the module documentation.
fn wedged(operands: &[&str]) -> Result<(), u8>
{
    let &[pin, seal_hash, identifier, entry] = operands
    else
    {
        return Err(fail(EXIT_USAGE, "wedged: not an entry"));
    };
    let target = entry_target([pin, seal_hash, identifier, entry], "wedged")?;
    let job = job_badge("wedged")?;
    let &[first_directory, second_directory] = directories(2, "wedged")?.as_slice()
    else
    {
        return Err(fail(EXIT_CALL, "wedged: not two directories"));
    };
    std::thread::scope(|scope| {
        let walk = scope.spawn(|| {
            namespace_lookup_dir(root_dir_cap(), "volumes/wedged/a", 0xFFFF).map(|cap| {
                let _ = syscall::cap_delete(cap);
            })
        });
        let launch = scope.spawn(|| wedged_launch(job, first_directory, &target, WEDGED_CWD));
        let checked = wedged_checks(job, second_directory, &target);
        let walked = walk.join();
        let launched = launch.join();
        checked?;
        match walked
        {
            Ok(Err(e)) if e.kind() == std::io::ErrorKind::NotFound =>
            {}
            Ok(outcome) =>
            {
                return Err(fail(
                    EXIT_VIEW,
                    &format!("wedged: the held walk of /volumes/wedged/a answered {outcome:?}"),
                ));
            }
            Err(_) => return Err(fail(EXIT_CALL, "wedged: the walking thread panicked")),
        }
        match launched
        {
            Ok(Ok(viewd_errors::CWD_ABSENT)) => Ok(()),
            Ok(Ok(code)) => Err(fail(
                EXIT_VIEW,
                &format!("wedged: the held LAUNCH_VIEW replied {code:#x}, not CWD_ABSENT"),
            )),
            Ok(Err(code)) => Err(code),
            Err(_) => Err(fail(EXIT_CALL, "wedged: the launching thread panicked")),
        }
    })
}

/// Create the entry of `target` from `directory`, `LAUNCH_VIEW` it on `job`
/// naming `/volumes/wedged`, with `cwd` as its working directory, and destroy
/// it without starting it: the code the view service answers.
fn wedged_launch(
    job: u64,
    directory: u64,
    target: &procmgr_labels::AppTarget<'_>,
    cwd: &[u8],
) -> Result<u64, u8>
{
    let (label, caps) = create_child(directory, target, None, &["app", "spin"])?;
    let handle = created_handle(label, &caps, "wedged")?;
    let answered = copy_handle(handle, syscall::RIGHTS_EP_SEND_GRANT).and_then(|launcher| {
        launch_view_naming(job, launcher, (&[b"/volumes/wedged"], Some(cwd)), "wedged")
    });
    discard(handle);
    answered
}

/// The `wedged-walks` operation; see the module documentation.
fn wedged_walks(operands: &[&str]) -> Result<(), u8>
{
    let &[pin, seal_hash, identifier, entry] = operands
    else
    {
        return Err(fail(EXIT_USAGE, "wedged-walks: not an entry"));
    };
    let target = entry_target([pin, seal_hash, identifier, entry], "wedged-walks")?;
    let job = job_badge("wedged-walks")?;
    let creator = creator_endpoint("wedged-walks")?;
    let &[directory, spare] = directories(2, "wedged-walks")?.as_slice()
    else
    {
        return Err(fail(EXIT_CALL, "wedged-walks: not two directories"));
    };
    let _ = syscall::cap_delete(spare);
    std::thread::scope(|scope| {
        let first = scope.spawn(|| held_walk("volumes/wedged/a"));
        let second = scope.spawn(|| held_walk("volumes/wedged/b"));
        let checked = told(creator, WEDGED_READY, "WEDGED_READY").and_then(|()| {
            let started = Instant::now();
            let code = wedged_launch(job, directory, &target, b"/volumes/wedged/c")?;
            if code != viewd_errors::CWD_BUSY
            {
                return Err(fail(
                    EXIT_VIEW,
                    &format!("wedged-walks: the launch replied {code:#x}, not CWD_BUSY"),
                ));
            }
            within(started, "the launch beside two walks")
        });
        // Whatever the check found, the creator is told, and answers the walks.
        let done = told(creator, WEDGED_CHECKED, "WEDGED_CHECKED");
        let walked = [first.join(), second.join()]
            .into_iter()
            .try_for_each(|walk| {
                walk.map_err(|_| fail(EXIT_CALL, "wedged-walks: a walking thread panicked"))?
            });
        checked.and(done).and(walked)
    })
}

/// Walk to `path`, which the wedged server holds and then answers not found.
fn held_walk(path: &str) -> Result<(), u8>
{
    match namespace_lookup_dir(root_dir_cap(), path, 0xFFFF)
    {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(fail(
            EXIT_VIEW,
            &format!("the held walk of {path} failed: {e}"),
        )),
        Ok(cap) =>
        {
            let _ = syscall::cap_delete(cap);
            Err(fail(
                EXIT_VIEW,
                &format!("the held walk of {path} succeeded"),
            ))
        }
    }
}

/// Call `creator` with `label` (`what`), and check it answers success.
fn told(creator: u64, label: u64, what: &str) -> Result<(), u8>
{
    let answer = order(creator, &IpcMessage::new(label))?;
    for &cap in answer.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    if answer.label == procmgr_errors::SUCCESS
    {
        return Ok(());
    }
    Err(fail(
        EXIT_CALL,
        &format!("{what} answered {}", answer.label),
    ))
}

/// The checks of the `wedged` operation made while the two forwards are
/// held, with `directory` the store directory the second launch creates from.
fn wedged_checks(job: u64, directory: u64, target: &procmgr_labels::AppTarget<'_>)
-> Result<(), u8>
{
    let creator = creator_endpoint("wedged")?;
    let ready = order(creator, &IpcMessage::new(WEDGED_READY))?;
    for &cap in ready.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    // Every step runs, so that the creator is always told the checks are
    // over and answers the held forwards.
    let started = Instant::now();
    let deadline = started.checked_add(WEDGED_WALK_LEFT).unwrap_or(started);
    let walked = std::os::seraph::with_call_deadline(deadline, || {
        namespace_lookup_dir(root_dir_cap(), "volumes/wedged/c", 0xFFFF)
    });
    let walk = match walked
    {
        Err(e) if e.kind() == std::io::ErrorKind::ResourceBusy => Ok(()),
        Ok(cap) =>
        {
            let _ = syscall::cap_delete(cap);
            Err(fail(
                EXIT_VIEW,
                "wedged: the walk beyond the bound succeeded",
            ))
        }
        Err(e) => Err(fail(
            EXIT_VIEW,
            &format!("wedged: the walk beyond the bound failed {e}, not ResourceBusy"),
        )),
    };
    let walk = walk.and_then(|()| within(started, "the walk beyond the bound"));
    let (launch, waited, spawned, done) = std::thread::scope(|scope| {
        let spawned = scope.spawn(waiting_spawn);
        let waited = scope.spawn(waiting_walk);
        let started = Instant::now();
        let launch = wedged_launch(job, directory, target, WEDGED_CWD).and_then(|code| {
            if code == viewd_errors::CWD_BUSY
            {
                within(started, "the launch beyond the bound")
            }
            else
            {
                Err(fail(
                    EXIT_VIEW,
                    &format!("wedged: the launch beyond the bound replied {code:#x}, not CWD_BUSY"),
                ))
            }
        });
        let done = order(creator, &IpcMessage::new(WEDGED_CHECKED));
        (launch, waited.join(), spawned.join(), done)
    });
    let done = done?;
    let spawned = spawned
        .map_err(|_| fail(EXIT_CALL, "wedged: the spawning thread panicked"))
        .and_then(|spawned| spawned);
    let waited = waited
        .map_err(|_| fail(EXIT_CALL, "wedged: the waiting thread panicked"))
        .and_then(|waited| waited);
    for &cap in done.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    if done.label != procmgr_errors::SUCCESS
    {
        return Err(fail(
            EXIT_CALL,
            &format!("wedged: WEDGED_CHECKED answered {}", done.label),
        ));
    }
    if ready.label != procmgr_errors::SUCCESS
    {
        return Err(fail(
            EXIT_CALL,
            &format!("wedged: WEDGED_READY answered {}", ready.label),
        ));
    }
    walk.and(launch).and(waited).and(spawned)
}

/// Walk to `/volumes/wedged/d` with no call deadline while the job's two
/// forwards are held: std sends the walk, answered `Busy`, again until a held
/// one ends, and the server then answers it not found.
fn waiting_walk() -> Result<(), u8>
{
    match namespace_lookup_dir(root_dir_cap(), "volumes/wedged/d", 0xFFFF)
    {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(fail(
            EXIT_VIEW,
            &format!("wedged: the waiting walk failed {e}, not not found"),
        )),
        Ok(cap) =>
        {
            let _ = syscall::cap_delete(cap);
            Err(fail(EXIT_VIEW, "wedged: the waiting walk succeeded"))
        }
    }
}

/// Spawn this process's own program with `std::process::Command`, running
/// `view pwd:<tree>` with its own app's tree as its working directory, a
/// walk outside the tmpfs trees, which the view service does not admit while
/// the job's walk is held: std sends the refused `INHERIT_VIEW` again until
/// that walk ends, and the child exits 0.
fn waiting_spawn() -> Result<(), u8>
{
    let exe = std::env::current_exe()
        .map_err(|e| fail(EXIT_CALL, &format!("wedged: current_exe failed: {e}")))?;
    // `/apps/<identifier>/<path>`: the root, `apps` and the identifier.
    let tree: std::path::PathBuf = exe.components().take(3).collect();
    let status = std::process::Command::new(&exe)
        .arg("view")
        .arg(format!("pwd:{}", tree.display()))
        .current_dir(&tree)
        .status();
    match status
    {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(fail(
            EXIT_VIEW,
            &format!("wedged: the spawn in {} exited {status}", tree.display()),
        )),
        Err(e) => Err(fail(
            EXIT_VIEW,
            &format!("wedged: the spawn in {} failed: {e}", tree.display()),
        )),
    }
}

/// Check that what started at `started` was refused within
/// [`WEDGED_REFUSAL`] (`what`, for the message).
fn within(started: Instant, what: &str) -> Result<(), u8>
{
    if started.elapsed() > WEDGED_REFUSAL
    {
        return Err(fail(
            EXIT_VIEW,
            &format!("wedged: {what} took {:?}", started.elapsed()),
        ));
    }
    Ok(())
}

/// Write the files and the directory of the `scratch` operation in `/scratch`
/// and bind the socket `sock` there: the socket's receive cap.
fn fill_scratch() -> Result<u64, u8>
{
    let write = |path: &str| {
        std::fs::write(path, SCRATCH_BYTES)
            .map_err(|e| fail(EXIT_VIEW, &format!("scratch: writing {path}: {e}")))
    };
    write("/scratch/shared")?;
    std::fs::create_dir("/scratch/d")
        .map_err(|e| fail(EXIT_VIEW, &format!("scratch: creating /scratch/d: {e}")))?;
    write("/scratch/d/keep")?;
    let dir = namespace_lookup_dir(root_dir_cap(), "scratch", 0xFFFF)
        .map_err(|e| fail(EXIT_VIEW, &format!("scratch: looking up /scratch: {e}")))?;
    let name: &[u8] = b"sock";
    let msg = IpcMessage::builder(fs_labels::FS_BIND | ((name.len() as u64) << 16))
        .bytes(0, name)
        .build();
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(dir, &msg, current_ipc_buf()) };
    let _ = syscall::cap_delete(dir);
    let reply = reply.map_err(|e| fail(EXIT_CALL, &format!("scratch: FS_BIND failed ({e})")))?;
    let receive = reply.caps().get(1).copied();
    for &cap in reply.caps()
    {
        if Some(cap) != receive
        {
            let _ = syscall::cap_delete(cap);
        }
    }
    match (reply.label, receive)
    {
        (fs_errors::SUCCESS, Some(receive)) => Ok(receive),
        (label, receive) =>
        {
            if let Some(receive) = receive
            {
                let _ = syscall::cap_delete(receive);
            }
            Err(fail(
                EXIT_CALL,
                &format!("scratch: FS_BIND replied {label:#x}"),
            ))
        }
    }
}

/// Create the child of the `scratch` operation from `directory`, run it as
/// that operation describes with `receive` the socket's receive cap, and
/// discard it on a failure.
fn scratch_child(
    job: u64,
    directory: u64,
    target: &procmgr_labels::AppTarget<'_>,
    receive: u64,
) -> Result<(), u8>
{
    let (label, caps) = create_child(directory, target, None, &["app", "scratch-member"])?;
    let handle = created_handle(label, &caps, "scratch")?;
    let outcome = scratch_run(job, handle, receive);
    if outcome.is_err()
    {
        discard(handle);
    }
    else
    {
        let _ = syscall::cap_delete(handle);
    }
    outcome
}

/// Launch the created child `handle` names into the job with `/scratch/d` as
/// its working directory, hand its creator a cap on that directory, start
/// the child, answer its call on `receive`, and wait for its exit.
fn scratch_run(job: u64, handle: u64, receive: u64) -> Result<(), u8>
{
    let launcher = copy_handle(handle, syscall::RIGHTS_EP_SEND_GRANT)?;
    match launch_view(job, launcher, Some(b"/scratch/d"), "scratch")?
    {
        viewd_errors::SUCCESS =>
        {}
        code =>
        {
            return Err(fail(
                EXIT_VIEW,
                &format!("scratch: LAUNCH_VIEW replied {code:#x}"),
            ));
        }
    }
    let held = namespace_lookup_dir(root_dir_cap(), "scratch/d", 0xFFFF)
        .map_err(|e| fail(EXIT_VIEW, &format!("scratch: looking up scratch/d: {e}")))?;
    let answer = order(
        creator_endpoint("scratch")?,
        &IpcMessage::builder(SCRATCH_HELD).cap(held).build(),
    )?;
    for &cap in answer.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    if answer.label != procmgr_errors::SUCCESS
    {
        return Err(fail(
            EXIT_CALL,
            &format!("scratch: SCRATCH_HELD answered {}", answer.label),
        ));
    }
    call(handle, procmgr_labels::START_PROCESS, None, "START_PROCESS")?;
    answer_socket(receive)?;
    wait_exit(handle)
}

/// Receive the child's one call on the socket's receive cap `receive` and
/// answer it with its word 0 plus one.
fn answer_socket(receive: u64) -> Result<(), u8>
{
    let buf = current_ipc_buf();
    // SAFETY: `buf` is this thread's registered IPC buffer page.
    let msg = unsafe { ipc::ipc_recv_timeout(receive, buf, SOCKET_WAIT_MS) }
        .map_err(|e| fail(EXIT_CALL, &format!("scratch: no call on the socket ({e})")))?;
    for &cap in msg.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    let reply = IpcMessage::builder(fs_errors::SUCCESS)
        .word(0, msg.word(0).wrapping_add(1))
        .build();
    // SAFETY: as above; the receive left a reply pending.
    unsafe { ipc::ipc_reply(&reply, buf) }
        .map_err(|e| fail(EXIT_CALL, &format!("scratch: answering the socket ({e})")))
}

/// The `scratch-member` operation; see the module documentation.
fn scratch_member() -> Result<(), u8>
{
    let view = |what: String| fail(EXIT_VIEW, &format!("scratch-member: {what}"));
    let shared = std::fs::read("/scratch/shared")
        .map_err(|e| view(format!("reading /scratch/shared: {e}")))?;
    if shared != SCRATCH_BYTES
    {
        return Err(view(format!("/scratch/shared holds {shared:?}")));
    }
    std::fs::write("here", SCRATCH_BYTES)
        .map_err(|e| view(format!("writing here in the working directory: {e}")))?;
    let here = std::fs::read("/scratch/d/here")
        .map_err(|e| view(format!("reading /scratch/d/here: {e}")))?;
    if here != SCRATCH_BYTES
    {
        return Err(view(format!("/scratch/d/here holds {here:?}")));
    }
    std::fs::remove_file("/scratch/d/here")
        .map_err(|e| view(format!("removing /scratch/d/here: {e}")))?;
    if granted_entry(viewd_labels::JOB_NAME).is_none()
    {
        return Err(view("no viewd.job in the granted table".to_string()));
    }
    call_socket().map_err(view)
}

/// Connect to the socket `sock` in `/scratch` and call it with word 41: its
/// answer's word 0 must be 42.
fn call_socket() -> Result<(), String>
{
    let (node, _) = namespace_lookup_file(root_dir_cap(), "scratch/sock")
        .map_err(|e| format!("looking up scratch/sock: {e}"))?;
    let connect = IpcMessage::new(fs_labels::FS_CONNECT);
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let connected = unsafe { ipc::ipc_call(node, &connect, current_ipc_buf()) };
    let _ = syscall::cap_delete(node);
    let connected = connected.map_err(|e| format!("FS_CONNECT failed ({e})"))?;
    let send = connected.caps().first().copied();
    for &cap in connected.caps().iter().skip(1)
    {
        let _ = syscall::cap_delete(cap);
    }
    let Some(send) = send.filter(|_| connected.label == fs_errors::SUCCESS)
    else
    {
        return Err(format!("FS_CONNECT replied {:#x}", connected.label));
    };
    let answered = call_word(send);
    let _ = syscall::cap_delete(send);
    match answered
    {
        Ok((fs_errors::SUCCESS, 42)) => Ok(()),
        Ok((label, word)) => Err(format!("the socket answered {label:#x}, word 0 {word}")),
        Err(e) => Err(format!("the call on the socket failed ({e})")),
    }
}

/// Call `send` with the word 41: the answer's label and word 0.
fn call_word(send: u64) -> Result<(u64, u64), i64>
{
    let msg = IpcMessage::builder(0).word(0, 41).build();
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_call(send, &msg, current_ipc_buf()) }
        .map(|reply| (reply.label, reply.word(0)))
}

/// The 64 bytes `hex` spells in 128 hex digits.
fn digest(hex: &str) -> Option<[u8; 64]>
{
    let mut out = [0u8; 64];
    if hex.len() != out.len().checked_mul(2)?
    {
        return None;
    }
    let (pairs, _) = hex.as_bytes().as_chunks::<2>();
    for (byte, pair) in out.iter_mut().zip(pairs)
    {
        let pair = core::str::from_utf8(pair).ok()?;
        *byte = u8::from_str_radix(pair, 16).ok()?;
    }
    Some(out)
}

/// Send `CREATE_FROM_APP` of `target` with the app's store directory
/// `directory`, which is gone afterwards, and `argv` after [`ARGV0`],
/// check procmgr answers `code`, and on `SUCCESS` run the child to its exit.
fn create_and_run(
    directory: u64,
    target: &procmgr_labels::AppTarget<'_>,
    code: &str,
    argv: &[&str],
) -> Result<(), u8>
{
    let want: u64 = code.parse().map_err(|_| {
        let _ = syscall::cap_delete(directory);
        fail(EXIT_USAGE, &format!("the code {code} is not a number"))
    })?;
    let (label, caps) = create_child(directory, target, None, argv)?;
    let outcome = if label != want
    {
        Err(fail(
            EXIT_CREATE,
            &format!("CREATE_FROM_APP of {target:?} replied {label}, not {want}"),
        ))
    }
    else if want != procmgr_errors::SUCCESS
    {
        Ok(())
    }
    else if let &[handle] = caps.as_slice()
    {
        run(handle, target)
    }
    else
    {
        Err(fail(
            EXIT_CREATE,
            &format!("CREATE_FROM_APP replied {} caps", caps.len()),
        ))
    };
    for cap in caps
    {
        let _ = syscall::cap_delete(cap);
    }
    outcome
}

/// Send `CREATE_FROM_APP` of `target` as [`create_and_run`] does, with
/// `creator`, when given, the child's creator endpoint: procmgr's reply
/// label and caps. The caps the request carries are gone afterwards,
/// `directory_cap` and `creator` among them.
fn create_child(
    directory_cap: u64,
    target: &procmgr_labels::AppTarget<'_>,
    creator: Option<u64>,
    argv: &[&str],
) -> Result<(u64, Vec<u64>), u8>
{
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
        Ok(None) => return Err(fail(EXIT_CALL, "a nonempty argv built no cap")),
        Err(e) =>
        {
            let _ = syscall::cap_delete(directory_cap);
            return Err(fail(EXIT_CALL, &format!("building the argv cap: {e:?}")));
        }
    };
    let answer = send_create(directory_cap, creator, &argv_env, target);
    // The directory and creator caps are gone whatever the outcome: one the
    // call moved has a stale handle, whose delete fails, and one a failed
    // call left here is freed (docs/ipc-design.md § Message Format).
    let _ = syscall::cap_delete(directory_cap);
    if let Some(creator) = creator
    {
        let _ = syscall::cap_delete(creator);
    }
    argv_env.settle(answer.as_ref().map_or(0, |(label, _)| *label));
    answer.map_err(|e| fail(EXIT_CALL, &format!("CREATE_FROM_APP failed ({e})")))
}

/// The `CREATE_FROM_APP` call of [`create_child`], with `creator` the
/// child's creator endpoint when given: procmgr's reply label and caps, or
/// the call's error. `INVALID_ARGUMENT` with no call for a target that does
/// not encode.
fn send_create(
    directory_cap: u64,
    creator: Option<u64>,
    argv_env: &ArgvEnvCap,
    target: &procmgr_labels::AppTarget<'_>,
) -> Result<(u64, Vec<u64>), i64>
{
    let own = if matches!(target, procmgr_labels::AppTarget::OwnProgram { .. })
    {
        procmgr_labels::CREATE_APP_OWN_PROGRAM
    }
    else
    {
        0
    };
    let label = procmgr_labels::CREATE_FROM_APP | procmgr_labels::CREATE_ARGV_ENV | own;
    let builder = IpcMessage::builder(label).words(0, &argv_env.header_words());
    let Some(builder) = procmgr_labels::with_app_target(builder, label, target)
    else
    {
        return Ok((procmgr_errors::INVALID_ARGUMENT, Vec::new()));
    };
    let sent: Vec<u64> = [Some(directory_cap), creator, Some(argv_env.cap())]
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

/// Call `target` with a message labelled `label` carrying `cap` when
/// given, and check procmgr replies `SUCCESS`; its first two data words. The
/// cap is gone afterwards, whatever the outcome.
fn call(target: u64, label: u64, cap: Option<u64>, what: &str) -> Result<[u64; 2], u8>
{
    let builder = IpcMessage::builder(label);
    let msg = match cap
    {
        Some(cap) => builder.cap(cap),
        None => builder,
    }
    .build();
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(target, &msg, current_ipc_buf()) };
    if let Some(cap) = cap
    {
        let _ = syscall::cap_delete(cap);
    }
    match reply
    {
        Ok(reply) if reply.label == procmgr_errors::SUCCESS => Ok([reply.word(0), reply.word(1)]),
        Ok(reply) => Err(fail(EXIT_CALL, &format!("{what} replied {}", reply.label))),
        Err(e) => Err(fail(EXIT_CALL, &format!("{what} failed ({e})"))),
    }
}

/// Whether a child of `target` runs under its creator's view: a program
/// of the creator's own app.
const fn inherits(target: &procmgr_labels::AppTarget<'_>) -> bool
{
    matches!(target, procmgr_labels::AppTarget::OwnProgram { .. })
}

/// Start the child of `target` whose launcher handle is `handle`
/// ([`start`]), wait for its exit, destroy it, and check it exited 0.
fn run(handle: u64, target: &procmgr_labels::AppTarget<'_>) -> Result<(), u8>
{
    start(handle, target)?;
    wait_exit(handle)
}

/// Wait for the started child whose launcher handle is `handle` to exit,
/// destroy it, and check it exited 0.
fn wait_exit(handle: u64) -> Result<(), u8>
{
    let start = Instant::now();
    let reason = loop
    {
        let [state, reason] = call(handle, procmgr_labels::QUERY_PROCESS, None, "QUERY_PROCESS")?;
        if state == procmgr_process_state::EXITED
        {
            break reason;
        }
        if start.elapsed() > CHILD_EXIT_TIMEOUT
        {
            return Err(fail(EXIT_CHILD, "the child did not exit"));
        }
        std::thread::yield_now();
    };
    call(
        handle,
        procmgr_labels::DESTROY_PROCESS,
        None,
        "DESTROY_PROCESS",
    )?;
    if reason == 0
    {
        Ok(())
    }
    else
    {
        Err(fail(
            EXIT_CHILD,
            &format!("the child exited with reason {reason:#x}"),
        ))
    }
}

/// Launch the created child whose launcher handle is `handle` into this
/// process's job, through the job badge its granted table holds under
/// `viewd_labels::JOB_NAME` (`LAUNCH_VIEW` granting no path, or, for a
/// program of this process's own app (`target`, [`inherits`]),
/// `INHERIT_VIEW`, the child running under this process's view); then start
/// it through `handle`.
fn start(handle: u64, target: &procmgr_labels::AppTarget<'_>) -> Result<(), u8>
{
    let copy = |rights| {
        syscall::cap_derive(handle, rights).map_err(|e| {
            fail(
                EXIT_CALL,
                &format!("copying the child's handle failed ({e})"),
            )
        })
    };
    let job = granted_entry(viewd_labels::JOB_NAME)
        .ok_or_else(|| fail(EXIT_VIEW, "no viewd.job granted"))?;
    let launcher = copy(syscall::RIGHTS_EP_SEND_GRANT)?;
    let (code, what) = if inherits(target)
    {
        (
            inherit_view(job, launcher, "the child's install")?,
            "INHERIT_VIEW",
        )
    }
    else
    {
        (
            launch_view(job, launcher, None, "the child's launch")?,
            "LAUNCH_VIEW",
        )
    };
    if code != viewd_errors::SUCCESS
    {
        return Err(fail(
            EXIT_VIEW,
            &format!("{what} of the child replied {code:#x}"),
        ));
    }
    call(handle, procmgr_labels::START_PROCESS, None, "START_PROCESS").map(|_| ())
}

/// `LAUNCH_VIEW` of `launcher`, granting no path and naming the working
/// directory `cwd` when given, on the job badge `job` (`what`, for the
/// messages): the view service's code. `launcher` is gone
/// afterwards.
fn launch_view(job: u64, launcher: u64, cwd: Option<&[u8]>, what: &str) -> Result<u64, u8>
{
    launch_view_naming(job, launcher, (&[], cwd), what)
}

/// [`launch_view`] naming `paths` for the child.
fn launch_view_naming(
    job: u64,
    launcher: u64,
    (paths, cwd): (&[&[u8]], Option<&[u8]>),
    what: &str,
) -> Result<u64, u8>
{
    let Some(msg) = viewd_labels::Paths::new(paths)
        .and_then(|paths| viewd_labels::launch_view_message(&paths, cwd, launcher))
    else
    {
        let _ = syscall::cap_delete(launcher);
        return Err(fail(EXIT_CALL, &format!("{what}: the paths do not encode")));
    };
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let answer = unsafe { ipc::ipc_call(job, &msg, current_ipc_buf()) };
    // The view service deletes the handle on every path; one a failed call
    // left here is freed.
    let _ = syscall::cap_delete(launcher);
    let reply =
        answer.map_err(|e| fail(EXIT_CALL, &format!("{what}: LAUNCH_VIEW failed ({e})")))?;
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    Ok(reply.label)
}

/// `INHERIT_VIEW` of `launcher`, naming no working directory, on the job
/// badge `job` (`what`, for the messages): the view service's code.
/// `launcher` is gone afterwards.
fn inherit_view(job: u64, launcher: u64, what: &str) -> Result<u64, u8>
{
    let Some(msg) = viewd_labels::inherit_view_message(None, launcher)
    else
    {
        let _ = syscall::cap_delete(launcher);
        return Err(fail(
            EXIT_CALL,
            &format!("{what}: the request does not encode"),
        ));
    };
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let answer = unsafe { ipc::ipc_call(job, &msg, current_ipc_buf()) };
    // The view service deletes the handle on every path; one a failed call
    // left here is freed.
    let _ = syscall::cap_delete(launcher);
    let reply =
        answer.map_err(|e| fail(EXIT_CALL, &format!("{what}: INHERIT_VIEW failed ({e})")))?;
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    Ok(reply.label)
}

/// Write the first bytes of the page of this program's text that holds
/// [`text`] back unchanged, and check the write is answered as `sharing`
/// (`shared` or `private`) says.
fn text(sharing: &str) -> Result<(), u8>
{
    let want = match sharing
    {
        "shared" => Err(syscall_abi::SyscallError::InvalidState as i64),
        "private" => Ok(()),
        _ => return Err(fail(EXIT_USAGE, &format!("text: no sharing {sharing}"))),
    };
    #[expect(
        clippy::fn_to_numeric_cast_any,
        reason = "the address of this function's code names a page of the program's text"
    )]
    let page = (text as fn(&str) -> Result<(), u8>) as usize as u64 & !(syscall_abi::PAGE_SIZE - 1);
    let thread = startup_info().self_thread;
    let mut saved = [0u8; 4];
    syscall::thread_read_mem(thread, page, &mut saved)
        .map_err(|e| fail(EXIT_CALL, &format!("reading the text page failed ({e})")))?;
    // SAFETY: the write puts back the bytes the page holds, code this program
    // runs there, and this process's one thread is in the call while the
    // kernel writes them.
    let wrote =
        unsafe { syscall::thread_write_mem(thread, page, &saved, syscall_abi::THREAD_MEM_TEXT) };
    if wrote == want
    {
        Ok(())
    }
    else
    {
        Err(fail(
            EXIT_TEXT,
            &format!("a {sharing} text write answered {wrote:?}, not {want:?}"),
        ))
    }
}

/// Compute without a syscall until the process is ended.
fn spin() -> !
{
    loop
    {
        core::hint::spin_loop();
    }
}

/// The `job` operation; see the module documentation.
fn job(args: &[&str]) -> Result<(), u8>
{
    let [cause, code] = args
    else
    {
        return Err(fail(EXIT_USAGE, "job: no cause and code"));
    };
    let (Ok(cause), Ok(code)) = (cause.parse::<u8>(), code.parse::<u32>())
    else
    {
        return Err(fail(
            EXIT_USAGE,
            "job: the cause or the code is not a number",
        ));
    };
    let creator = startup_info().creator_endpoint;
    if creator == 0
    {
        return Err(fail(EXIT_CALL, "job: no creator endpoint"));
    }
    let endpoint = std::os::seraph::create_endpoint()
        .ok_or_else(|| fail(EXIT_CALL, "job: creating the upcall endpoint failed"))?;
    std::thread::spawn(move || upcall_handler(endpoint));
    syscall::thread_set_fault_handler(
        startup_info().self_thread,
        endpoint,
        syscall_abi::FAULT_CLASS_UPCALL,
    )
    .map_err(|e| {
        fail(
            EXIT_CALL,
            &format!("job: binding the upcall class failed ({e})"),
        )
    })?;

    creator_call(creator, &IpcMessage::new(JOB_READY))?;
    // The upcall posted while the call was in flight is taken once it returns.
    let start = Instant::now();
    while UPCALLS.load(Ordering::Acquire) == 0
    {
        if start.elapsed() > UPCALL_TIMEOUT
        {
            return Err(fail(EXIT_EVENTS, "job: no upcall arrived"));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let taken = take_events()?;
    let first = FIRST_UPCALL.load(Ordering::Acquire);
    if taken.codes().first().map(|&c| u64::from(c)) != Some(first)
    {
        return Err(fail(
            EXIT_EVENTS,
            &format!(
                "job: the upcall's code {first} is not the first event of {:?}",
                taken.codes()
            ),
        ));
    }
    report(creator, &taken)?;
    // The creator interrupts it past the queue's bound during that call.
    report(creator, &take_events()?)?;

    let words = procmgr_labels::ExitAsRequest { cause, code }.words();
    let msg = IpcMessage::builder(procmgr_labels::EXIT_AS)
        .words(0, &words)
        .build();
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let answer = unsafe { ipc::ipc_call(startup_info().procmgr_endpoint, &msg, current_ipc_buf()) };
    // A process `EXIT_AS` ended takes no reply.
    Err(fail(
        EXIT_CALL,
        &format!(
            "job: EXIT_AS was answered {:?}",
            answer.map(|reply| reply.label)
        ),
    ))
}

/// The `job` operation's handler thread: take each upcall on `endpoint`,
/// note it, and resume the thread it stopped.
fn upcall_handler(endpoint: u64)
{
    let ipc_buf = current_ipc_buf();
    loop
    {
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        let Ok(msg) = (unsafe { ipc::ipc_recv(endpoint, ipc_buf) })
        else
        {
            return;
        };
        if msg.label == syscall_abi::FAULT_LABEL && msg.word(0) == syscall_abi::FAULT_KIND_UPCALL
        {
            let _ = FIRST_UPCALL.compare_exchange(
                u64::MAX,
                msg.word(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            );
            UPCALLS.fetch_add(1, Ordering::Release);
        }
        let resume = IpcMessage::new(syscall_abi::FAULT_REPLY_RESUME);
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        let _ = unsafe { ipc::ipc_reply(&resume, ipc_buf) };
    }
}

/// This process's queued events, taken by `TAKE_EVENTS` on its own cap.
fn take_events() -> Result<procmgr_labels::TakenEvents, u8>
{
    let msg = IpcMessage::new(procmgr_labels::TAKE_EVENTS);
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(startup_info().procmgr_endpoint, &msg, current_ipc_buf()) }
        .map_err(|e| fail(EXIT_CALL, &format!("TAKE_EVENTS failed ({e})")))?;
    if reply.label != procmgr_errors::SUCCESS
    {
        return Err(fail(
            EXIT_CALL,
            &format!("TAKE_EVENTS replied {}", reply.label),
        ));
    }
    procmgr_labels::TakenEvents::decode(&reply)
        .ok_or_else(|| fail(EXIT_EVENTS, "TAKE_EVENTS replied a malformed list"))
}

/// Pass `taken` to the creator over `creator` ([`JOB_EVENTS`]).
fn report(creator: u64, taken: &procmgr_labels::TakenEvents) -> Result<(), u8>
{
    let (words, count) = taken.words();
    let msg = IpcMessage::builder(JOB_EVENTS)
        .words(0, words.get(..count).unwrap_or_default())
        .build();
    creator_call(creator, &msg)
}

/// Call the creator over `creator` with `msg`, and wait for its answer.
fn creator_call(creator: u64, msg: &IpcMessage) -> Result<(), u8>
{
    order(creator, msg).map(|answer| {
        for &cap in answer.caps()
        {
            let _ = syscall::cap_delete(cap);
        }
    })
}

/// Call the creator over `creator` with `msg`: its answer. The caps `msg`
/// carries are gone afterwards, whatever the outcome.
fn order(creator: u64, msg: &IpcMessage) -> Result<IpcMessage, u8>
{
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let answer = unsafe { ipc::ipc_call(creator, msg, current_ipc_buf()) };
    // A cap the call moved has a stale handle, whose delete fails, and one a
    // failed call left here is freed (docs/ipc-design.md § Message Format).
    for &cap in msg.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    answer.map_err(|e| {
        fail(
            EXIT_CALL,
            &format!("the call {} to the creator failed ({e})", msg.label),
        )
    })
}

/// The creator endpoint the `create`, `own` and `first` operations call,
/// `what` naming the operation.
fn creator_endpoint(what: &str) -> Result<u64, u8>
{
    let creator = startup_info().creator_endpoint;
    if creator == 0
    {
        return Err(fail(EXIT_CALL, &format!("{what}: no creator endpoint")));
    }
    Ok(creator)
}

/// The entry `args` names: its pin and seal hash in hex, its identifier
/// and its entry name (`what` naming the operation).
fn entry_target<'a>(args: [&'a str; 4], what: &str) -> Result<procmgr_labels::AppTarget<'a>, u8>
{
    let [pin, seal_hash, identifier, entry] = args;
    let (Some(pin), Some(seal_hash)) = (digest(pin), digest(seal_hash))
    else
    {
        return Err(fail(
            EXIT_USAGE,
            &format!("{what}: a pin or seal hash is not 128 hex digits"),
        ));
    };
    Ok(procmgr_labels::AppTarget::Entry {
        pin,
        seal_hash,
        identifier: identifier.as_bytes(),
        entry: entry.as_bytes(),
    })
}

/// The `first` operation; see the module documentation.
fn first(args: &[&str]) -> Result<(), u8>
{
    let &[path, pin, seal_hash, identifier, entry] = args
    else
    {
        return Err(fail(EXIT_USAGE, "first: not a path and an entry"));
    };
    let other = entry_target([pin, seal_hash, identifier, entry], "first")?;
    let creator = creator_endpoint("first")?;
    let own = procmgr_labels::AppTarget::OwnProgram {
        path: path.as_bytes(),
    };
    let &[own_directory, other_directory] = directories(2, "first")?.as_slice()
    else
    {
        return Err(fail(EXIT_CALL, "first: not two directories"));
    };
    let mut members = Vec::new();
    for (directory, target) in [(own_directory, &own), (other_directory, &other)]
    {
        let (label, caps) = create_child(directory, target, None, &["app", "spin"])?;
        let &[handle] = caps.as_slice()
        else
        {
            for &cap in &caps
            {
                let _ = syscall::cap_delete(cap);
            }
            return Err(fail(
                EXIT_CREATE,
                &format!("first: CREATE_FROM_APP of {target:?} replied {label}"),
            ));
        };
        members.push(handle);
        start(handle, target)?;
    }
    let msg = members
        .iter()
        .fold(IpcMessage::builder(FIRST_MEMBERS), |b, &cap| b.cap(cap))
        .build();
    creator_call(creator, &msg)?;
    creator_call(creator, &IpcMessage::new(FIRST_WAIT))
}
