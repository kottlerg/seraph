// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/shell/tester/src/main.rs

//! Per-program tester for `/commands/shell`. Drives one shell over piped
//! stdin and stdout, a command at a time, and checks its built-ins, the
//! commands it launches in its working directory, stdin forwarding to a
//! child, its refusals, and its error lines. See
//! [docs/testing.md](../../../../docs/testing.md) § Per-program tester
//! protocol.
//!
//! The shell runs in the tester's job, launched on its `viewd.job` with the
//! whole namespace its entry asks for, and launches its commands into the same
//! job, whose `/scratch` every one of them holds: the tester's fixture file
//! lies there, and the turns that run a command on a path stay in it. A
//! command launched by the shell takes the rules folded along the job's
//! path, under which the shell's `namespace` grant covers the
//! `namespace:read` a reader asks, so `ls /` lists the namespace.
//!
//! Each turn writes one command line and reads the shell's stdout up to its
//! next `$ ` prompt, which the shell writes only once the command is done
//! (a child's exit and the last of its output). A turn must end before the
//! next line goes: the shell forwards input lines to a running child's
//! stdin, so a line written while a child runs is that child's input. The
//! stdin-forwarding turn uses this: it writes the child's line with the
//! command.
//!
//! There is no terminal here, so nothing echoes the typed commands; the
//! prompt and the commands' output are the only bytes on the shell's stdout.
//!
//! The test profile flags the tree unsealed and the shell's entry carries
//! `runs-unsealed`, so a file the shell runs is its agent
//! (docs/signing.md § Code with no signer): the tester copies the runner's
//! tester, whose `agent` mode checks the process it runs in
//! (apps/run/README.md § Tester), to its job's `/scratch` as such a file.

#![expect(
    clippy::expect_used,
    reason = "a per-program tester is test code, where unwrap and expect are permitted \
              (docs/coding-standards.md § Error Handling): a failed spawn, read, or wait must \
              abort the tester, and the panic's non-zero exit is its FAIL verdict"
)]

use std::io::{Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::thread::JoinHandle;

/// The fixture file the tester writes in its job's scratch, which the
/// shell's commands read.
const FIXTURE: &str = "/scratch/test.txt";

/// The fixture file's contents.
const FIXTURE_TEXT: &str = "shell-tester-marker\n";

/// A directory of the session's `/files`, which the shell's view holds and
/// the view of an entry that asks nothing does not.
const FILES_DIR: &str = "/files/usertest-shell";

/// The directory of the executables of the test app whose entries are the
/// shell's targets: `display`, which presents `display` and which it refuses,
/// and `plain`, which asks nothing.
const TARGETS: &str = "/apps/test.seraph.shell.targets/bin";

/// An entry any caller may launch that asks `files` alone, so its view holds a
/// part of the namespace and no `/commands`.
const FILES_ENTRY: &str = "/apps/test.seraph.nested.files/bin/nested-files";

/// The executable the tester copies to [`AGENT_FILE`]: the runner's tester,
/// a file of usertest's app.
const AGENT_SOURCE: &str = "/self/bundle/testers/run";

/// The file the shell runs as its agent.
const AGENT_FILE: &str = "/scratch/a.out";

/// The shell's prompt, which ends each turn's output.
const PROMPT: &[u8] = b"$ ";

/// One running shell, driven a turn at a time.
struct Shell
{
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: ChildStdout,
    stderr: JoinHandle<String>,
}

impl Shell
{
    /// Launch `/commands/shell` and read up to its first prompt.
    fn start() -> Self
    {
        let mut child = Command::new("/commands/shell")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn /commands/shell");
        let stdin = child.stdin.take();
        let stdout = child.stdout.take().expect("piped stdout");
        // Drained on its own thread, so a full stderr pipe cannot stall the
        // shell while stdout is read.
        let mut err = child.stderr.take().expect("piped stderr");
        let stderr = std::thread::spawn(move || {
            let mut bytes = Vec::new();
            err.read_to_end(&mut bytes).expect("read shell stderr");
            String::from_utf8_lossy(&bytes).into_owned()
        });
        let mut shell = Self {
            child,
            stdin,
            stdout,
            stderr,
        };
        let first = shell.read_to_prompt();
        if !first.is_empty()
        {
            fail("output before the first prompt", &first);
        }
        shell
    }

    /// Write `input` (one or more lines) and return the stdout up to the
    /// next prompt, the prompt left out.
    fn turn(&mut self, input: &str) -> String
    {
        self.turn_bytes(input.as_bytes())
    }

    /// [`Self::turn`] with `input` as bytes, which need not be UTF-8.
    fn turn_bytes(&mut self, input: &[u8]) -> String
    {
        let stdin = self.stdin.as_mut().expect("the shell's stdin is open");
        stdin.write_all(input).expect("write a command line");
        stdin.flush().expect("flush a command line");
        self.read_to_prompt()
    }

    /// The stdout up to the next prompt; end-of-output before one fails the
    /// tester with what was read.
    fn read_to_prompt(&mut self) -> String
    {
        let mut bytes = Vec::new();
        let mut buf = [0u8; 256];
        while !bytes.ends_with(PROMPT)
        {
            let n = self.stdout.read(&mut buf).expect("read shell stdout");
            if n == 0
            {
                fail(
                    "the shell's stdout ended before a prompt",
                    &String::from_utf8_lossy(&bytes),
                );
            }
            bytes.extend_from_slice(buf.get(..n).expect("a read within the buffer"));
        }
        bytes.truncate(bytes.len().saturating_sub(PROMPT.len()));
        String::from_utf8_lossy(&bytes).into_owned()
    }

    /// Close stdin, so the shell exits on end-of-input; return its stderr
    /// and whether it exited cleanly.
    fn finish(mut self) -> (String, bool)
    {
        drop(self.stdin.take());
        let mut rest = Vec::new();
        self.stdout
            .read_to_end(&mut rest)
            .expect("read shell stdout");
        let status = self.child.wait().expect("wait /commands/shell");
        let errors = self.stderr.join().expect("join the stderr reader");
        (errors, status.success())
    }
}

fn fail(msg: &str, out: &str) -> !
{
    println!("[shell-tester] FAIL {msg}");
    println!("[shell-tester] captured: {out:?}");
    std::process::exit(1);
}

/// Fail with `msg` unless one of `out`'s lines is `line`.
fn expect_line(out: &str, line: &str, msg: &str)
{
    if !out.lines().any(|l| l.trim_end() == line)
    {
        fail(msg, out);
    }
}

fn main()
{
    std::fs::write(FIXTURE, FIXTURE_TEXT).expect("write the fixture file");
    let agent = std::fs::read(AGENT_SOURCE).expect("read the agent's file");
    std::fs::write(AGENT_FILE, agent).expect("write the agent's file");
    if std::fs::metadata(FILES_DIR).is_err()
    {
        std::fs::create_dir(FILES_DIR).expect("create the /files directory");
    }
    let mut sh = Shell::start();
    check_paths(&mut sh);
    check_launches(&mut sh);
    check_agent(&mut sh);
    check_directories(&mut sh);
    check_refusals(&mut sh);
    check_failed_commands(&mut sh);
    let (err, ok) = sh.finish();
    check_error_lines(&err);
    if !ok
    {
        fail("the shell exited non-zero at end-of-input", &err);
    }
    std::fs::remove_file(FIXTURE).expect("remove the fixture file");
    std::fs::remove_file(AGENT_FILE).expect("remove the agent's file");
    std::fs::remove_dir(FILES_DIR).expect("remove the /files directory");

    println!("[shell-tester] PASS");
}

/// The turns that run a command on a path: the working directory a child
/// learns, a relative `cd`, and operands resolved through the path.
fn check_paths(sh: &mut Shell)
{
    // Defect guarded: a bare name not launched as the command `/commands`
    // names, or its arguments not passed.
    let out = sh.turn("echo hello-shell\n");
    expect_line(&out, "hello-shell", "echo output missing");

    // Defect guarded: a child that does not learn its working directory's
    // path (the spawner's PWD entry), so pwd fails in every child. The
    // shell starts at the root, a path with no components.
    let out = sh.turn("pwd\n");
    expect_line(&out, "/", "pwd in a child is not the root `/`");

    // Defect guarded: a child given the shell's working directory as a
    // capability but not as a path: `ls` with no operand, a relative file
    // operand and a `..` operand all resolve through the path.
    let out = sh.turn("cd /scratch\n");
    if !out.is_empty()
    {
        fail("cd /scratch wrote output", &out);
    }
    let out = sh.turn("pwd\n");
    expect_line(&out, "/scratch", "pwd after `cd /scratch` is not /scratch");
    let out = sh.turn("ls\n");
    expect_line(
        &out,
        "test.txt",
        "no-operand `ls` in /scratch did not list `test.txt`",
    );
    let out = sh.turn("cat test.txt\n");
    expect_line(
        &out,
        "shell-tester-marker",
        "relative `cat test.txt` content missing",
    );
    let out = sh.turn("ls ..\n");
    expect_line(&out, "scratch", "`ls ..` from /scratch missed `scratch`");

    // Defect guarded: a relative `cd` not followed by the child's working
    // directory.
    sh.turn("cd ..\n");
    sh.turn("cd scratch\n");
    let out = sh.turn("pwd\n");
    expect_line(
        &out,
        "/scratch",
        "pwd after relative `cd scratch` is not /scratch",
    );

    // Defect guarded: a command the shell launches withheld the
    // `namespace:read` its grant line's `namespace` covers, so it reads
    // nothing outside its job's `/scratch`.
    let out = sh.turn("ls /\n");
    expect_line(&out, "files", "`ls /` from the shell does not list files");
}

/// The turns that launch a command, an app's entry by its path with its
/// stdin forwarded, and `commands`.
fn check_launches(sh: &mut Shell)
{
    let out = sh.turn("hello\n");
    if !out.contains("hello from seraph userspace")
    {
        fail("hello's output missing", &out);
    }

    // Defect guarded: input lines not forwarded to a running child. The
    // command is an app's entry given by its path, which proves such a path
    // launches; stdiotest uppercases the line it reads.
    let out = sh.turn("/apps/test.seraph.stdiotest/bin/stdiotest\nhello-stdio\n");
    if !out.contains("shouted: HELLO-STDIO")
    {
        fail(
            "stdin not forwarded to child (uppercased echo missing)",
            &out,
        );
    }
    if !out.contains("PASS")
    {
        fail("stdiotest PASS marker missing", &out);
    }

    // Defect guarded: `commands` not naming each command's app, entry and
    // root, or the shell holding no resolve on its job.
    let out = sh.turn("commands\n");
    if !out
        .lines()
        .any(|l| l.starts_with("hello: seraph.hello hello, system root "))
    {
        fail("`commands` did not name hello's app and system root", &out);
    }
}

/// The turn that runs a file no seal names, by a path relative to the
/// working directory: the shell creates it as its agent, an agent of the
/// entry `shell` of `seraph.shell` created from the file's absolute path,
/// under the shell's view, whose `/self/bundle` is the shell's app's.
fn check_agent(sh: &mut Shell)
{
    // Defect guarded: a file a shell runs in a tree flagged unsealed refused,
    // run with another identity than an agent of the shell's entry, or under
    // another view than the shell's.
    sh.turn("cd /scratch\n");
    let out = sh.turn(&format!(
        "./a.out agent seraph.shell shell {AGENT_FILE} present:/self/bundle/bin/shell \
         present:{FIXTURE}\n"
    ));
    expect_line(
        &out,
        "[run-tester agent] PASS",
        "a file the shell runs is not its agent under its view",
    );
}

/// The turns that start an entry that asks nothing from a directory its view
/// does not hold: a command, and an app's entry by its path, which checks its
/// own working directory and writes a line on stderr when it differs
/// ([`check_error_lines`]).
fn check_directories(sh: &mut Shell)
{
    sh.turn(&format!("cd {FILES_DIR}\n"));

    // Defect guarded: an entry that asks no part of the namespace started in
    // the shell's working directory, which its view does not hold, so `echo`
    // and `date` fail anywhere but in a directory every view holds.
    let out = sh.turn("echo from-files\n");
    expect_line(&out, "from-files", "echo did not run from /files");
    sh.turn(&format!("{TARGETS}/plain view pwd:/\n"));

    // Defect guarded: an entry that asks the namespace moved out of the
    // working directory with it.
    let out = sh.turn("pwd\n");
    expect_line(&out, FILES_DIR, "pwd did not run in the working directory");
    sh.turn("cd /scratch\n");
}

/// The turns the shell refuses before a child starts: an entry that
/// presents `display`, and a launch whose working directory the child's
/// view does not hold. Their error lines are [`check_error_lines`]'s.
fn check_refusals(sh: &mut Shell)
{
    // Defect guarded: an entry that presents `display` started from a
    // terminal shell.
    let display = format!("{TARGETS}/display");
    let out = sh.turn(&format!("{display}\n"));
    if out.lines().any(|l| !l.starts_with("shell: running "))
    {
        fail("a display entry wrote output", &out);
    }

    // Defect guarded: a launch whose working directory the child's view does
    // not hold started anyway, or its refusal not reported.
    sh.turn("cd /commands\n");
    let out = sh.turn(&format!("{FILES_ENTRY} view\n"));
    if out.lines().any(|l| !l.starts_with("shell: running "))
    {
        fail(
            "a launch with its working directory absent wrote output",
            &out,
        );
    }
    sh.turn("cd /scratch\n");
}

/// The turns of a command that fails, each followed by one the shell must
/// still read.
fn check_failed_commands(sh: &mut Shell)
{
    // Defect guarded: a command naming no program, a bare name `/commands`
    // does not hold, or a file that is no program, that ends the shell or
    // writes no error line.
    let absent = format!("{TARGETS}/absent");
    for (command, after) in [
        (absent.as_str(), "after-missing-path"),
        ("absent", "after-missing-name"),
        (FIXTURE, "after-not-a-program"),
    ]
    {
        sh.turn(&format!("{command}\n"));
        let out = sh.turn(&format!("echo {after}\n"));
        expect_line(
            &out,
            after,
            "the shell did not read on after a failed command",
        );
    }

    // Defect guarded: a line that is not UTF-8 taken for the end of input,
    // which ends the shell.
    let out = sh.turn_bytes(b"\xc3\n");
    if !out.is_empty()
    {
        fail("a line that is not UTF-8 wrote output", &out);
    }
    let out = sh.turn("echo after-not-utf8\n");
    expect_line(
        &out,
        "after-not-utf8",
        "the shell did not read on after a line that is not UTF-8",
    );
}

/// The shell's stderr `err` holds an error line for each failed or refused
/// command, and no line of a refused launch's program.
fn check_error_lines(err: &str)
{
    let display = format!("{TARGETS}/display");
    let plain = format!("{TARGETS}/plain");
    let absent = format!("{TARGETS}/absent");
    for line in [
        "shell: command not found: absent".to_owned(),
        format!("shell: command not found: {absent}"),
        "shell: the command line is not UTF-8".to_owned(),
    ]
    {
        expect_line(err, &line, "an error line for a failed command is missing");
    }
    let error_of = |cmd: &str, holds: &dyn Fn(&str) -> bool| {
        err.lines().any(|l| {
            l.strip_prefix("shell: ")
                .and_then(|l| l.strip_prefix(cmd))
                .is_some_and(holds)
        })
    };
    if !error_of(FIXTURE, &|_| true)
    {
        fail("no error line for a file that is no program", err);
    }
    if !error_of(&display, &|rest| rest.contains("presents display"))
    {
        fail("no refusal line for an entry that presents display", err);
    }
    if !error_of(FILES_ENTRY, &|rest| rest.contains("CWD_ABSENT"))
    {
        fail(
            "no CWD_ABSENT line for a launch with its working directory absent",
            err,
        );
    }
    if error_of(&plain, &|_| true)
    {
        fail("an entry that asks nothing did not start from /files", err);
    }
    // A refused program started, or `plain` started elsewhere than at `/`.
    if err.lines().any(|l| l.starts_with("program-modes"))
    {
        fail("a program started that should not have, or not at /", err);
    }
}
