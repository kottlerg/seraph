// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/shell/src/main.rs

//! Minimal interactive shell (#112): the entry `shell` of the app
//! `seraph.shell`, which leads the operator session sessiond opens for
//! `services/terminal`.
//!
//! Reads `\n`-terminated lines from stdin, runs the built-ins (`help`,
//! `exit`, `cd`, `commands`), and otherwise starts an external command:
//! `/commands/<name>` for a bare name, what a path names for a command holding
//! a `/`. A command or an app's file is launched through the session's view
//! service, a leader's in a job of its own ([`launch`]); the shell refuses an
//! entry that presents `display`, and shows the identity of an app whose root
//! is not of the system scope before it runs. Commands such as `ls`, `cat`,
//! `echo` and `pwd` are the entries of the app `seraph.commands`
//! (apps/README.md). stdin/stdout/stderr are the terminal's stdio pipes,
//! and children are spawned through `std::process::Command`. The terminal
//! renders no prompt; the shell owns the `$ ` prompt.
//!
//! I/O structure. A dedicated reader thread owns the process stdin lock and
//! feeds lines to the main loop over an `mpsc` channel; the main loop never
//! reads stdin directly. When an external child runs, a per-child waiter
//! thread posts the child's exit onto the same channel and two pump threads
//! relay the child's stdout/stderr to the shell's own stdout/stderr. The main
//! loop then forwards subsequent input lines to the child's stdin until it
//! exits. The reader/waiter split is what lets the shell forward stdin without
//! wedging: a blocked stdin read cannot be cancelled, so a child that never
//! reads stdin (e.g. `hello`) would otherwise hang the shell until
//! the next input line. This is the interim stand-in for a shared-tty /
//! foreground-process-group model; real job control is #29.
//!
//! Paths are resolved lexically by the `shell-path` crate (`resolve_path`) against
//! an absolute working directory the shell owns: absolute and cwd-relative inputs
//! both work, including
//! `.`/`..`, and `cd` keeps the process working directory, its capability and
//! its recorded path, in lockstep, so each child starts in it, an entry that
//! asks no part of the namespace aside, and reads its path from
//! `std::env::current_dir`. Limitations
//! (v0.0.1): no pipes/redirection, quoting/escaping, variable expansion,
//! globbing, or job control.

mod launch;

use std::io::{BufRead, Read, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread;

use launch::Launcher;
use shell_path::{
    COMMANDS_DIR, Identity, app_path, asks_no_namespace, command_path, display_entry,
    identity_line, listing_line, manifest_path, resolve_path, shows_identity,
};

/// The prompt. The terminal renders none, so the shell prints its own.
const PROMPT: &[u8] = b"$ ";

/// An input line's bytes (newline included), end-of-input, or an external
/// child's exit, delivered to the main loop from the reader / per-child waiter
/// threads.
enum Event
{
    Line(Vec<u8>),
    Eof,
    ChildExited,
}

fn main()
{
    std::os::seraph::log::register_name(b"shell");

    // The shell tracks its own absolute cwd string (see `repl`) and resolves
    // every path to absolute before calling `std`. Seed the process cwd cap at
    // the namespace root so external children inherit it.
    if let Err(e) = std::env::set_current_dir("/")
    {
        std::os::seraph::log!(warn: "set_current_dir(\"/\") failed: {e}");
    }

    let mut launcher = Launcher::of_process();
    let (tx, rx) = channel::<Event>();
    let reader_tx = tx.clone();
    thread::spawn(move || stdin_reader(&reader_tx));

    repl(&mut launcher, &rx, &tx);
}

/// Own the process stdin lock and forward each line (newline included) to the
/// main loop, then signal end-of-input. A line is bytes, so one that is not
/// UTF-8 is no end of input. Never reads on behalf of a child
/// directly — the main loop decides whether a line is a command or child input.
fn stdin_reader(tx: &Sender<Event>)
{
    let stdin = std::io::stdin();
    let mut reader = stdin.lock();
    loop
    {
        let mut line = Vec::new();
        match reader.read_until(b'\n', &mut line)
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

/// Prompt, read a command, dispatch. Returns when stdin closes or on `exit`.
/// A command line that is not UTF-8 names no command: it is an error line.
fn repl(launcher: &mut Launcher, rx: &Receiver<Event>, tx: &Sender<Event>)
{
    let mut out = std::io::stdout();
    // Authoritative absolute working directory. `cd` and command paths
    // resolve relative inputs against it; `cd` keeps the process working
    // directory in lockstep, which children inherit.
    let mut cwd = String::from("/");
    loop
    {
        if out.write_all(PROMPT).is_err() || out.flush().is_err()
        {
            return;
        }
        let raw = match rx.recv()
        {
            Ok(Event::Line(line)) => line,
            Ok(Event::Eof | Event::ChildExited) | Err(_) => return,
        };
        let Ok(text) = std::str::from_utf8(&raw)
        else
        {
            eprint_line("shell: the command line is not UTF-8");
            continue;
        };
        let trimmed = text.trim();
        if trimmed.is_empty()
        {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let Some(cmd) = parts.next()
        else
        {
            continue;
        };
        let args: Vec<&str> = parts.collect();

        match cmd
        {
            "exit" => return,
            "help" => help(&mut out),
            "cd" => cd(&mut cwd, &args),
            "commands" => commands(launcher, &mut out),
            _ =>
            {
                if run_external(launcher, cmd, &args, &cwd, rx, tx)
                {
                    return; // stdin reached EOF while the child ran
                }
            }
        }
    }
}

/// Write an error line to stderr. Write failures are unrecoverable here and
/// dropped — the REPL continues regardless of a command's outcome.
fn eprint_line(msg: &str)
{
    let mut err = std::io::stderr();
    let _ = err.write_all(msg.as_bytes());
    let _ = err.write_all(b"\n");
    let _ = err.flush();
}

/// `help` — list the built-ins. The first line is a stable marker the terminal
/// interactive test (`xtask/src/commands/test/terminal.rs`) asserts on.
fn help(out: &mut std::io::Stdout)
{
    let text = "shell built-ins:\n\
                help            show this help\n\
                exit            exit the shell\n\
                cd <path>       change directory\n\
                commands        list the commands with their apps and roots\n\
                <name> [args]   run the command /commands/<name> (ls, cat, pwd, echo, ...)\n\
                <path> [args]   run the app's entry or the program at <path>\n";
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
}

/// `cd <path>` — change directory. Resolves `path` against `cwd` to an absolute
/// path, validates it via `set_current_dir` (which also updates the process cwd
/// cap that children inherit), and on success records it as the new `cwd`.
fn cd(cwd: &mut String, args: &[&str])
{
    if args.len() != 1
    {
        eprint_line("cd: usage: cd <path>");
        return;
    }
    let Some(&arg) = args.first()
    else
    {
        return;
    };
    let target = resolve_path(cwd, arg);
    match std::env::set_current_dir(&target)
    {
        Ok(()) => *cwd = target,
        Err(e) => eprint_line(&format!("cd: {arg}: {e}")),
    }
}

/// `commands` — list each name of `/commands` with the app and entry it
/// launches and that app's root's scope and label, which procmgr answers
/// (docs/signing.md § Showing scope), one line each ([`listing_line`]).
fn commands(launcher: &Launcher, out: &mut std::io::Stdout)
{
    let Some(resolver) = launcher.resolver()
    else
    {
        eprint_line("commands: this shell holds no view service to resolve a command on");
        return;
    };
    let mut names: Vec<String> = match std::fs::read_dir(COMMANDS_DIR)
    {
        Ok(entries) => entries
            .filter_map(Result::ok)
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect(),
        Err(e) =>
        {
            eprint_line(&format!("commands: {COMMANDS_DIR}: {e}"));
            return;
        }
    };
    names.sort_unstable();
    let shown = match launch::identities(resolver, &names)
    {
        Ok(shown) => shown,
        Err(e) =>
        {
            eprint_line(&format!("commands: {e}"));
            return;
        }
    };
    let mut text = String::new();
    for (name, shown) in names.iter().zip(&shown)
    {
        if let Some(shown) = shown
        {
            text.push_str(&listing_line(name.as_bytes(), &shown.identity()));
        }
        else
        {
            text.push_str(name);
            text.push_str(": not resolved");
        }
        text.push('\n');
    }
    let _ = out.write_all(text.as_bytes());
    let _ = out.flush();
}

/// Whether the shell refuses to start the absolute path `path`, typed as
/// `cmd`, before any spawn, writing why: a path that names nothing (`command
/// not found`), or an app's entry that presents `display`, which a terminal
/// does not show, read from the app's manifest ([`display_entry`]). A
/// manifest the shell cannot read leaves the launch to the view service.
fn refused(cmd: &str, path: &str) -> bool
{
    if let Err(e) = std::fs::metadata(path)
    {
        if e.kind() == std::io::ErrorKind::NotFound
        {
            eprint_line(&format!("shell: command not found: {cmd}"));
        }
        else
        {
            eprint_line(&format!("shell: {cmd}: {e}"));
        }
        return true;
    }
    let Some((identifier, exec)) = app_path(path)
    else
    {
        return false;
    };
    let Ok(manifest) = std::fs::read(manifest_path(identifier))
    else
    {
        return false;
    };
    match display_entry(&manifest, exec)
    {
        Some(entry) =>
        {
            eprint_line(&format!(
                "shell: {cmd}: entry {} presents display; the shell starts terminal and none \
                 entries",
                String::from_utf8_lossy(entry)
            ));
            true
        }
        None => false,
    }
}

/// Whether the entry `identity` names starts at `/`, read from its app's
/// manifest ([`asks_no_namespace`]). A manifest the shell cannot read leaves
/// the working directory to the view service.
fn starts_at_root(identity: &Identity<'_>) -> bool
{
    std::str::from_utf8(identity.identifier)
        .ok()
        .and_then(|identifier| std::fs::read(manifest_path(identifier)).ok())
        .is_some_and(|manifest| asks_no_namespace(&manifest, identity.entry))
}

/// Start the command `cmd` names ([`command_path`]) through `launcher`, relay
/// its stdout/stderr to the shell's, and forward subsequent input lines to its
/// stdin until it exits. A launch of an app whose root is not of the system
/// scope first writes its identity ([`identity_line`]). An entry that asks no
/// part of the namespace starts at `/` ([`asks_no_namespace`]), every other
/// child in the shell's working directory. A spawn that fails
/// writes the error std reports, the view service's for a launch it refuses
/// (one whose working directory is absent from the child's view among them),
/// and starts nothing. Returns `true` if stdin reached EOF while the child ran
/// (the caller ends the session).
fn run_external(
    launcher: &mut Launcher,
    cmd: &str,
    args: &[&str],
    cwd: &str,
    rx: &Receiver<Event>,
    tx: &Sender<Event>,
) -> bool
{
    let path = command_path(cwd, cmd);
    if refused(cmd, &path)
    {
        return false;
    }
    let mut command = Command::new(&path);
    match launcher.identity_of(&path)
    {
        Ok(Some(shown)) =>
        {
            let identity = shown.identity();
            if shows_identity(identity.scope)
            {
                let mut out = std::io::stdout();
                let _ = writeln!(out, "{}", identity_line(&identity));
                let _ = out.flush();
            }
            if starts_at_root(&identity)
            {
                command.current_dir("/");
            }
        }
        Ok(None) =>
        {}
        Err(e) => std::os::seraph::log!(warn: "{cmd}: its identity is not shown: {e}"),
    }
    command
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = match launcher.spawn(&mut command)
    {
        Ok(child) => child,
        Err(e) =>
        {
            eprint_line(&format!("shell: {cmd}: {e}"));
            return false;
        }
    };

    let mut child_stdin = child.stdin.take();
    let out_pump = child
        .stdout
        .take()
        .map(|src| thread::spawn(move || pump(src, std::io::stdout())));
    let err_pump = child
        .stderr
        .take()
        .map(|src| thread::spawn(move || pump(src, std::io::stderr())));

    // Reap the child on its own thread and post the exit edge onto the shared
    // channel, so the main loop can wake on either an input line or the exit.
    let waiter_tx = tx.clone();
    let waiter = thread::spawn(move || {
        let _ = child.wait();
        let _ = waiter_tx.send(Event::ChildExited);
    });

    let mut eof = false;
    loop
    {
        match rx.recv()
        {
            Ok(Event::Line(line)) =>
            {
                let mut broken = false;
                if let Some(sink) = child_stdin.as_mut()
                {
                    broken = sink.write_all(&line).is_err() || sink.flush().is_err();
                }
                if broken
                {
                    drop(child_stdin.take()); // child closed its stdin
                }
            }
            Ok(Event::Eof) =>
            {
                eof = true;
                drop(child_stdin.take()); // deliver EOF to the child
            }
            Ok(Event::ChildExited) | Err(_) => break,
        }
    }

    drop(child_stdin.take());
    let _ = waiter.join();
    if let Some(handle) = out_pump
    {
        let _ = handle.join();
    }
    if let Some(handle) = err_pump
    {
        let _ = handle.join();
    }
    eof
}

/// Copy `from` to `to` until EOF or error, flushing each chunk so output
/// reaches the display promptly.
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
                // A count past the buffer breaks the `Read` contract; it ends
                // the copy as a read error does.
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
