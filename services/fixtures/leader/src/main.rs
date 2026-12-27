// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fixtures/leader/src/main.rs

//! The session leader of the services layer's sessions: the leader every
//! profile of the services layer (`rootfs/system/config/sessiond/tests/`)
//! names but `job-leader` and `job-leader-sealed`, whose leader is a
//! program-modes binary that takes none of the commands below
//! (services/fixtures/program-modes/README.md § job leader), and
//! `other-hidden`, whose leader never starts. So those sessions need no
//! program of the image (services/fixtures/leader/README.md § Role).
//!
//! It reads `\n`-terminated lines from stdin and prints the prompt
//! [`PROMPT`] before each command. `echo <args...>` prints its arguments
//! separated by single spaces, `caps <names...>` prints what sessiond gave it
//! under each name in its granted table, and whether it still holds its
//! creator endpoint, `look <path>` prints how a lookup of the path answers,
//! `text` prints the address of a page of its own text it has run, `call`,
//! `give`, `probe`, `resolve`, `view`, `job`, `refused` and `leaks` speak to an
//! endpoint its granted table holds a SEND or a resolver on, and `wedge` serves
//! one it cannot receive on (`endpoint`), `write`,
//! `read`, `rm` and `ls` act on files of its own view through `std::fs` (`files`),
//! `bundle` reads blocks of a file of an app leader's bundle (`bundle`),
//! `peek <name> <path>` prints the first bytes of a file under the namespace
//! root its granted table holds under the name (`named`),
//! `identity` prints the app procmgr records it was created from, with the
//! scope its tree gives the app's root and the root's label, `log <args...>`
//! writes its arguments as one line to its log capability, the session's log
//! endpoint, and prints `log: sent` once the write has returned, `exit` ends it
//! with status 0, and a command holding a `/` starts the app executable at
//! that path as a job on a job badge minted on its resolver (`job`), with the
//! rest of the line as its arguments: the job's stdout and stderr are copied
//! to the leader's, and each later line is forwarded to the job's stdin until
//! the job ends, after which the leader prompts again. Any other command prints
//! `leader: command not found: <cmd>` to stderr. End of input ends it.
//!
//! The stdin lock is owned by a reader thread that feeds the main loop over
//! a channel, and a waiter thread posts a job's end onto the same channel,
//! so a job that never reads its stdin does not leave the leader blocked in
//! a read when the job ends.
//!
//! A leader given no stdin, that of a session sessiond starts at boot, which
//! no interface hands streams, parks for good: its session lasts until
//! sessiond or a stop source ends it.

use std::fmt::Write as _;
use std::io::{BufRead, Read, Write};
use std::os::seraph::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread;

mod bundle;
mod endpoint;
mod files;
mod job;
mod named;

/// The prompt printed before each command.
const PROMPT: &[u8] = b"$ ";

/// An input line (its newline included), the end of input, or the end of
/// the running job.
enum Event
{
    Line(String),
    Eof,
    JobEnded,
}

fn main()
{
    endpoint::serve_if_given();
    if std::os::seraph::startup_info().stdin_memory_cap == 0
    {
        park();
    }
    let (tx, rx) = channel::<Event>();
    let reader_tx = tx.clone();
    thread::spawn(move || read_lines(&reader_tx));
    serve(&rx, &tx);
}

/// Wait for good: a leader with no stdin ends only when its session does.
fn park() -> !
{
    loop
    {
        thread::park();
    }
}

/// Send each stdin line to the main loop, then the end of input.
fn read_lines(tx: &Sender<Event>)
{
    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    loop
    {
        let mut line = String::new();
        match reader.read_line(&mut line)
        {
            Ok(0) | Err(_) =>
            {
                let _ = tx.send(Event::Eof);
                return;
            }
            Ok(_) =>
            {
                if tx.send(Event::Line(line)).is_err()
                {
                    return;
                }
            }
        }
    }
}

/// Prompt, read a command, run it; return on `exit` or the end of input.
fn serve(rx: &Receiver<Event>, tx: &Sender<Event>)
{
    let mut out = std::io::stdout();
    let mut jobs = job::Jobs::new();
    loop
    {
        if out.write_all(PROMPT).is_err() || out.flush().is_err()
        {
            return;
        }
        let line = match rx.recv()
        {
            Ok(Event::Line(line)) => line,
            Ok(Event::Eof | Event::JobEnded) | Err(_) => return,
        };
        let mut words = line.split_whitespace();
        let Some(command) = words.next()
        else
        {
            continue;
        };
        let args: Vec<&str> = words.collect();
        match command
        {
            "exit" => return,
            "echo" =>
            {
                let _ = writeln!(out, "{}", args.join(" "));
                let _ = out.flush();
            }
            "caps" =>
            {
                let _ = writeln!(out, "{}", caps_line(&args));
                let _ = out.flush();
            }
            "look" =>
            {
                let _ = writeln!(out, "{}", look_line(args.first().copied().unwrap_or("/")));
                let _ = out.flush();
            }
            "call" | "give" | "probe" | "resolve" | "view" | "job" | "refused" | "leaks" =>
            {
                let _ = writeln!(out, "{}", endpoint_line(command, &args));
                let _ = out.flush();
            }
            "wedge" =>
            {
                let _ = writeln!(out, "{}", endpoint::wedge_line());
                let _ = out.flush();
            }
            "text" =>
            {
                let _ = writeln!(out, "text {:#x}", ran_page());
                let _ = out.flush();
            }
            "log" =>
            {
                std::os::seraph::log!("{}", args.join(" "));
                let _ = writeln!(out, "log: sent");
                let _ = out.flush();
            }
            "identity" =>
            {
                let _ = writeln!(out, "{}", identity_line());
                let _ = out.flush();
            }
            "bundle" =>
            {
                let _ = writeln!(out, "{}", bundle::line(&args));
                let _ = out.flush();
            }
            "peek" =>
            {
                let _ = writeln!(out, "{}", named::line(&args));
                let _ = out.flush();
            }
            "write" | "read" | "rm" | "ls" =>
            {
                let _ = writeln!(out, "{}", files::line(command, &args));
                let _ = out.flush();
            }
            path if path.contains('/') =>
            {
                if run_job(&mut jobs, path, &args, rx, tx)
                {
                    return;
                }
            }
            other => eprint_line(&format!("leader: command not found: {other}")),
        }
    }
}

/// `<name>=<kind>` for each of `names`, the kind of the capability the
/// granted table holds under it
/// (`notification`, `event-queue`, `endpoint`, `other`, or `missing`), then
/// `creator=held` or `creator=gone`: whether the slot of the creator
/// endpoint still names a capability.
fn caps_line(names: &[&str]) -> String
{
    let tag = |cap: u64| {
        syscall::cap_info(cap, syscall_abi::CAP_INFO_TAG_RIGHTS)
            .ok()
            .and_then(|packed| u8::try_from(packed >> 32).ok())
    };
    let mut line = String::new();
    for name in names
    {
        let kind = match granted(name).and_then(tag)
        {
            None => "missing",
            Some(syscall_abi::CAP_TAG_NOTIFICATION) => "notification",
            Some(syscall_abi::CAP_TAG_EVENT_QUEUE) => "event-queue",
            Some(syscall_abi::CAP_TAG_ENDPOINT) => "endpoint",
            Some(_) => "other",
        };
        let _ = write!(line, "{name}={kind} ");
    }
    let creator = std::os::seraph::startup_info().creator_endpoint;
    let held = creator != 0 && tag(creator).is_some();
    line.push_str(if held { "creator=held" } else { "creator=gone" });
    line
}

/// The capability the granted table of the leader's process holds under
/// `name`.
fn granted(name: &str) -> Option<u64>
{
    // SAFETY: `process_info_va` is the address of this process's
    // `ProcessInfo` page, mapped read-only for the process's lifetime once
    // `_start` ran, which it has before `main`.
    let info = unsafe { process_abi::process_info_ref(std::os::seraph::process_info_va()) };
    info.granted_cap(name.as_bytes())
}

/// The name of the trust scope `scope` (`procmgr_labels::RootScope`).
fn scope_name(scope: u64) -> &'static str
{
    use ipc::procmgr_labels::{TRUST_SCOPE_MACHINE, TRUST_SCOPE_OWNER, TRUST_SCOPE_SYSTEM};
    match scope
    {
        TRUST_SCOPE_SYSTEM => "system",
        TRUST_SCOPE_MACHINE => "machine",
        TRUST_SCOPE_OWNER => "owner",
        _ => "none",
    }
}

/// `identity: <identifier> <entry> <scope> <label>`: procmgr's answer to
/// `QUERY_IDENTITY` of the leader's own app on its own procmgr cap, the scope
/// its tree gives the app's root and the root's label last, as it may hold
/// spaces; `identity: none` for a leader created from no app, and
/// `identity: refused <code>` or `identity: malformed` otherwise.
fn identity_line() -> String
{
    use ipc::procmgr_labels::{IDENTITY_OF_APP, IdentityAnswer, QUERY_IDENTITY};
    let query = ipc::IpcMessage::builder(QUERY_IDENTITY)
        .word(0, IDENTITY_OF_APP)
        .build();
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let reply = unsafe {
        ipc::ipc_call(
            std::os::seraph::startup_info().procmgr_endpoint,
            &query,
            std::os::seraph::current_ipc_buf(),
        )
    };
    let reply = match reply
    {
        Ok(reply) if ipc::reply::capless(&reply).is_err() =>
        {
            return String::from("identity: malformed");
        }
        Ok(reply) if reply.label == ipc::procmgr_errors::SUCCESS => reply,
        Ok(reply) => return format!("identity: refused {}", reply.label),
        Err(e) => return format!("identity: refused {e:?}"),
    };
    match IdentityAnswer::decode(&reply)
    {
        Some(IdentityAnswer::Recorded(record)) => format!(
            "identity: {} {} {} {}",
            String::from_utf8_lossy(record.identifier),
            String::from_utf8_lossy(record.entry),
            scope_name(record.root.scope),
            String::from_utf8_lossy(record.root.label)
        ),
        Some(IdentityAnswer::Unrecorded) => String::from("identity: none"),
        None => String::from("identity: malformed"),
    }
}

/// `look <path>: found`, or `look <path>: <error kind>` for a lookup of
/// `path` that is refused or finds nothing.
fn look_line(path: &str) -> String
{
    match std::fs::metadata(path)
    {
        Ok(_) => format!("look {path}: found"),
        Err(e) => format!("look {path}: {:?}", e.kind()),
    }
}

/// The line of an endpoint command: `call <name>`, `give <name>`,
/// `probe <name> <index>`, `resolve <name>`, `view <name>`, `job <name>`,
/// `refused <name>` or `leaks <name>` (`endpoint`).
fn endpoint_line(command: &str, args: &[&str]) -> String
{
    match (command, args)
    {
        ("call", [name]) => endpoint::call_line(name),
        ("give", [name]) => endpoint::give_line(name),
        ("probe", [name, index]) => endpoint::probe_line(name, index),
        ("resolve", [name]) => endpoint::resolve_line(name),
        ("view", [name]) => endpoint::view_line(name),
        ("job", [name]) => endpoint::job_line(name),
        ("refused", [name]) => endpoint::refused_line(name),
        ("leaks", [name]) => endpoint::leaks_line(name),
        _ => format!(
            "leader: usage: {command} <name>{}",
            if command == "probe" { " <index>" } else { "" }
        ),
    }
}

/// The address of the page of [`serve`]'s first instruction: a page of the
/// leader's text it has run, so present, which svctest's image-sharing phase
/// writes through a debugger's text route.
fn ran_page() -> u64
{
    (serve as *const () as u64) & !(syscall_abi::PAGE_SIZE - 1)
}

/// Write `msg` and a newline to stderr; a failed write is dropped.
fn eprint_line(msg: &str)
{
    let mut err = std::io::stderr();
    let _ = err.write_all(msg.as_bytes());
    let _ = err.write_all(b"\n");
    let _ = err.flush();
}

/// Start the app executable at `path` as a job on a job badge minted for it,
/// copy its output to the leader's, and forward each later line to its stdin
/// until it ends. Returns `true` when the input ended while the job ran.
fn run_job(
    jobs: &mut job::Jobs,
    path: &str,
    args: &[&str],
    rx: &Receiver<Event>,
    tx: &Sender<Event>,
) -> bool
{
    let badge = match jobs.mint(job::CEILING)
    {
        Ok(badge) => badge,
        Err(e) =>
        {
            eprint_line(&format!("leader: {path}: {e}"));
            return false;
        }
    };
    let spawned = Command::new(path)
        .args(args)
        .job_badge(badge)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    // A badge is spent by one launch, whatever its outcome.
    let _ = syscall::cap_delete(badge);
    let mut child = match spawned
    {
        Ok(child) => child,
        Err(e) =>
        {
            eprint_line(&format!("leader: {path}: {e}"));
            return false;
        }
    };
    let mut stdin = child.stdin.take();
    let out_pump = child
        .stdout
        .take()
        .map(|src| thread::spawn(move || pump(src, std::io::stdout())));
    let err_pump = child
        .stderr
        .take()
        .map(|src| thread::spawn(move || pump(src, std::io::stderr())));
    let waiter_tx = tx.clone();
    let waiter = thread::spawn(move || {
        let _ = child.wait();
        let _ = waiter_tx.send(Event::JobEnded);
    });

    let mut eof = false;
    loop
    {
        match rx.recv()
        {
            Ok(Event::Line(line)) =>
            {
                let broken = stdin.as_mut().is_some_and(|sink| {
                    sink.write_all(line.as_bytes()).is_err() || sink.flush().is_err()
                });
                if broken
                {
                    drop(stdin.take());
                }
            }
            Ok(Event::Eof) =>
            {
                eof = true;
                drop(stdin.take());
            }
            Ok(Event::JobEnded) | Err(_) => break,
        }
    }
    drop(stdin.take());
    let _ = waiter.join();
    for pump in [out_pump, err_pump].into_iter().flatten()
    {
        let _ = pump.join();
    }
    eof
}

/// Copy `from` to `to` until the end or an error, flushing each chunk.
fn pump<R: Read, W: Write>(mut from: R, mut to: W)
{
    let mut buf = [0u8; 512];
    loop
    {
        match from.read(&mut buf)
        {
            Ok(0) | Err(_) => return,
            Ok(n) =>
            {
                let Some(chunk) = buf.get(..n)
                else
                {
                    return;
                };
                if to.write_all(chunk).is_err() || to.flush().is_err()
                {
                    return;
                }
            }
        }
    }
}
