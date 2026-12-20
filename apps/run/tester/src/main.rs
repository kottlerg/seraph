// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/run/tester/src/main.rs

//! Per-program tester for the runner, `seraph.run`'s entry `run`, and the
//! agent side of every usertest case of code with no signer
//! (docs/signing.md § Code with no signer). See
//! [docs/testing.md](../../../../docs/testing.md) § Per-program tester
//! protocol.
//!
//! The runner admits only a leader's launch, so the tester does in its own
//! process what the runner does: its entry, like the runner's, carries
//! `runs-unsealed` and asks the runner's asks, and usertest's tree is
//! flagged unsealed, so a file it spawns with `std::process::Command` runs as
//! its agent. Its entry declares `storage` besides, so the agent's
//! `/self/state` is shown to be its creator's container. The file is a copy
//! of the tester's own executable in its job's `/scratch`, which, run with
//! the first argument `agent`, checks the process it runs in
//! ([`agent`]). The shell's tester and usertest copy the same executable
//! from usertest's app for their agents.

use std::process::{Command, ExitCode};

use ipc::{IpcMessage, procmgr_errors, procmgr_labels};

/// usertest's app, whose entry `run` this tester is.
const CREATOR_APP: &str = "test.seraph.usertest";

/// The tester's entry.
const CREATOR_ENTRY: &str = "run";

/// Where the tester copies its executable, the file its agent is created
/// from.
const AGENT_FILE: &str = "/scratch/agent";

/// The file the tester writes in its container, which its agent reads.
const MARKER: &str = "/self/state/agent-marker";

/// The marker's contents.
const MARKER_TEXT: &str = "written by the agent's creator";

fn main() -> ExitCode
{
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (who, outcome) = match args.split_first()
    {
        Some((mode, rest)) if mode == "agent" => ("run-tester agent", agent(rest)),
        Some(_) => ("run-tester", Err(format!("no mode {args:?}"))),
        None => ("run-tester", tester()),
    };
    match outcome
    {
        Ok(()) =>
        {
            println!("[{who}] PASS");
            ExitCode::SUCCESS
        }
        Err(why) =>
        {
            println!("[{who}] FAIL {why}");
            ExitCode::FAILURE
        }
    }
}

/// The tester: write the marker in its container, copy its executable to
/// [`AGENT_FILE`], and spawn it, which creates its agent; the agent checks
/// it runs as an agent of this entry from that path, under this process's
/// view: its `/self/state` holds the marker, which is its creator's
/// container's, `/containers` and `/apps` hold only the creator's app's,
/// `/settings`, absent from this process's view, is absent from its own, and,
/// with `/self/state` its working directory, it creates an agent in turn,
/// whose working directory is that directory's name in the session.
fn tester() -> Result<(), String>
{
    if std::fs::metadata("/settings").is_ok()
    {
        return Err("the tester's own view holds /settings".to_owned());
    }
    std::fs::write(MARKER, MARKER_TEXT).map_err(|e| format!("writing {MARKER}: {e}"))?;
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let body = std::fs::read(&exe).map_err(|e| format!("reading {}: {e}", exe.display()))?;
    std::fs::write(AGENT_FILE, body).map_err(|e| format!("writing {AGENT_FILE}: {e}"))?;
    let container_marker = format!("/containers/{CREATOR_APP}/state/agent-marker");
    let status = Command::new(AGENT_FILE)
        .args(["agent", CREATOR_APP, CREATOR_ENTRY, AGENT_FILE])
        .arg(format!("reads:{MARKER}={MARKER_TEXT}"))
        .arg(format!("reads:{container_marker}={MARKER_TEXT}"))
        .arg(format!("lists:/containers={CREATOR_APP}"))
        .arg(format!("lists:/apps={CREATOR_APP}"))
        .arg("absent:/settings")
        .arg(format!(
            "spawns:/self/state=/containers/{CREATOR_APP}/state"
        ))
        .status()
        .map_err(|e| format!("spawning {AGENT_FILE}: {e}"))?;
    let _ = std::fs::remove_file(AGENT_FILE);
    let _ = std::fs::remove_file(MARKER);
    if status.success()
    {
        Ok(())
    }
    else
    {
        Err(format!("the agent exited {status}"))
    }
}

/// The agent: `<identifier> <entry> <exe> <check>...`. procmgr's record of
/// this process (`QUERY_IDENTITY`) is an agent of the entry `<entry>` of
/// `<identifier>`, `current_exe` is `<exe>`, the path it was created
/// from, and each check holds: `present:<path>` and `absent:<path>`, a
/// path its view holds or does not; `reads:<path>=<text>`, a file holding
/// `<text>`; `lists:<dir>=<name>,...`, a directory holding exactly those
/// names; `cwd:<path>`, its working directory; `spawns:<dir>=<cwd>`, an
/// agent it creates from `<dir>` ([`spawns`]).
fn agent(args: &[String]) -> Result<(), String>
{
    let [identifier, entry, exe, checks @ ..] = args
    else
    {
        return Err("agent: no identifier, entry and exe".to_owned());
    };
    expect_agent_of(identifier, entry)?;
    let current = std::env::current_exe().map_err(|e| format!("agent: current_exe: {e}"))?;
    if current.as_os_str() != exe.as_str()
    {
        return Err(format!(
            "agent: current_exe is {}, not {exe}",
            current.display()
        ));
    }
    for check in checks
    {
        match check.strip_prefix("spawns:")
        {
            Some(operand) => spawns(operand, identifier, entry, exe),
            None => check_one(check),
        }
        .map_err(|why| format!("agent: {check}: {why}"))?;
    }
    Ok(())
}

/// The check `spawns:<dir>=<cwd>` ([`agent`]): with `<dir>` its working
/// directory, the agent creates an agent of its own from `exe`, which checks
/// that it is an agent of the same entry whose working directory is `<cwd>`,
/// the name of `<dir>` in the session.
fn spawns(operand: &str, identifier: &str, entry: &str, exe: &str) -> Result<(), String>
{
    let (dir, cwd) = operand.split_once('=').ok_or("no =")?;
    std::env::set_current_dir(dir).map_err(|e| format!("not entered ({e})"))?;
    let status = Command::new(exe)
        .args(["agent", identifier, entry, exe])
        .arg(format!("cwd:{cwd}"))
        .status()
        .map_err(|e| format!("not spawned ({e})"))?;
    if status.success()
    {
        Ok(())
    }
    else
    {
        Err(format!("its agent exited {status}"))
    }
}

/// Ask procmgr for this process's record and check it names the entry
/// `entry` of `identifier`, flagged an agent's.
fn expect_agent_of(identifier: &str, entry: &str) -> Result<(), String>
{
    let query = IpcMessage::builder(procmgr_labels::QUERY_IDENTITY)
        .word(0, procmgr_labels::IDENTITY_OF_APP)
        .build();
    let endpoint = std::os::seraph::startup_info().procmgr_endpoint;
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(endpoint, &query, std::os::seraph::current_ipc_buf()) }
        .map_err(|e| format!("agent: QUERY_IDENTITY failed ({e})"))?;
    if reply.label != procmgr_errors::SUCCESS
    {
        return Err(format!("agent: QUERY_IDENTITY replied {:#x}", reply.label));
    }
    let want = procmgr_labels::IDENTITY_RECORDED | procmgr_labels::IDENTITY_AGENT;
    match procmgr_labels::IdentityAnswer::decode(&reply)
    {
        Some(procmgr_labels::IdentityAnswer::Recorded(record))
            if record.identifier == identifier.as_bytes()
                && record.entry == entry.as_bytes()
                && record.flags == want =>
        {
            Ok(())
        }
        Some(procmgr_labels::IdentityAnswer::Recorded(record)) => Err(format!(
            "agent: recorded as {} {} with flags {:#x}, not an agent of {identifier} {entry}",
            record.identifier.escape_ascii(),
            record.entry.escape_ascii(),
            record.flags
        )),
        Some(procmgr_labels::IdentityAnswer::Unrecorded) =>
        {
            Err("agent: procmgr records no identity".to_owned())
        }
        None => Err("agent: the QUERY_IDENTITY reply does not decode".to_owned()),
    }
}

/// Run the check `check` ([`agent`]).
fn check_one(check: &str) -> Result<(), String>
{
    let (kind, operand) = check.split_once(':').ok_or("no kind")?;
    match kind
    {
        "present" => std::fs::metadata(operand)
            .map(|_| ())
            .map_err(|e| format!("not found ({e})")),
        "absent" => match std::fs::metadata(operand)
        {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("refused {e}, not NotFound")),
            Ok(_) => Err("present".to_owned()),
        },
        "reads" =>
        {
            let (path, text) = operand.split_once('=').ok_or("no =")?;
            let read = std::fs::read_to_string(path).map_err(|e| format!("not read ({e})"))?;
            if read == text
            {
                Ok(())
            }
            else
            {
                Err(format!("reads {read:?}"))
            }
        }
        "lists" =>
        {
            let (dir, names) = operand.split_once('=').ok_or("no =")?;
            let mut listed = std::fs::read_dir(dir)
                .map_err(|e| format!("not listed ({e})"))?
                .map(|entry| {
                    entry
                        .map(|entry| entry.file_name().to_string_lossy().into_owned())
                        .map_err(|e| format!("not listed ({e})"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            let mut want: Vec<&str> = names.split(',').collect();
            listed.sort_unstable();
            want.sort_unstable();
            if listed == want
            {
                Ok(())
            }
            else
            {
                Err(format!("lists {listed:?}"))
            }
        }
        "cwd" => match std::env::current_dir()
        {
            Ok(dir) if dir.as_os_str() == operand => Ok(()),
            Ok(dir) => Err(format!("is {}", dir.display())),
            Err(e) => Err(format!("unknown ({e})")),
        },
        _ => Err("no such check".to_owned()),
    }
}
