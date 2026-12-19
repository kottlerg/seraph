// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// programs/shell/tester/src/main.rs

//! Per-program tester for `/programs/shell`. Drives one shell over piped
//! stdin and stdout, a command at a time, and checks its built-ins, the
//! programs it runs in its working directory, stdin forwarding to a child,
//! and its error lines. See [docs/testing.md](../../../../docs/testing.md)
//! § Per-program tester protocol.
//!
//! The shell it starts is a file's child, which holds neither a view
//! service's resolver nor a job's `viewd.job`, so it launches no command of
//! `/commands`: each program runs by its path under `/programs`, and a bare
//! name is checked only for the error line of a name `/commands` does not
//! hold.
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

#![expect(
    clippy::expect_used,
    reason = "a per-program tester is test code, where unwrap and expect are permitted \
              (docs/coding-standards.md § Error Handling): a failed spawn, read, or wait must \
              abort the tester, and the panic's non-zero exit is its FAIL verdict"
)]

use std::io::{Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::thread::JoinHandle;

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
    /// Spawn `/programs/shell` and read up to its first prompt.
    fn start() -> Self
    {
        let mut child = Command::new("/programs/shell")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn /programs/shell");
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
        let stdin = self.stdin.as_mut().expect("the shell's stdin is open");
        stdin
            .write_all(input.as_bytes())
            .expect("write a command line");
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
        let status = self.child.wait().expect("wait /programs/shell");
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
    let mut sh = Shell::start();

    // Defect guarded: a command line not run as the program its path names,
    // or its arguments not passed.
    let out = sh.turn("/programs/echo hello-shell\n");
    expect_line(&out, "hello-shell", "echo output missing");

    // Defect guarded: a child that does not learn its working directory's
    // path (the spawner's PWD entry), so pwd fails in every child. The
    // shell starts at the root, a path with no components.
    let out = sh.turn("/programs/pwd\n");
    expect_line(&out, "/", "pwd in a child is not the root `/`");

    // `ls /` lists the session view's entries: the read-only `programs` the
    // test profile's leader adds and the owner's `files`.
    let out = sh.turn("/programs/ls /\n");
    expect_line(&out, "programs", "ls / did not list `programs`");
    expect_line(&out, "files", "ls / did not list `files`");

    // Defect guarded: a relative `cd` not followed by the child's working
    // directory.
    let out = sh.turn("cd programs\n");
    if !out.is_empty()
    {
        fail("cd programs wrote output", &out);
    }
    let out = sh.turn("/programs/pwd\n");
    expect_line(
        &out,
        "/programs",
        "pwd after relative `cd programs` is not /programs",
    );

    // Defect guarded: `..` not returning to the root, or a relative operand
    // of a child not opened in the shell's working directory.
    sh.turn("cd ..\n");
    let out = sh.turn("/programs/ls programs\n");
    expect_line(
        &out,
        "shell",
        "relative `ls programs` after `cd ..` did not list `shell`",
    );
    expect_line(
        &out,
        "ls",
        "relative `ls programs` after `cd ..` did not list `ls`",
    );

    // Defect guarded: a child given the shell's working directory as a
    // capability but not as a path: `ls` with no operand, a relative file
    // operand and a `..` operand all resolve through the path.
    sh.turn("cd /system/tests/data\n");
    let out = sh.turn("/programs/ls\n");
    expect_line(
        &out,
        "test.txt",
        "no-operand `ls` in /system/tests/data did not list `test.txt`",
    );
    let out = sh.turn("/programs/cat test.txt\n");
    expect_line(
        &out,
        "srv-test-marker",
        "relative `cat test.txt` content missing",
    );
    let out = sh.turn("/programs/ls ..\n");
    expect_line(&out, "fixtures", "`ls ..` missed /system/tests");

    let out = sh.turn("/programs/hello\n");
    if !out.contains("hello from seraph userspace")
    {
        fail("external /programs/hello output missing", &out);
    }

    // Defect guarded: input lines not forwarded to a running child. The
    // command is given as a path, which proves a path runs; stdiotest
    // uppercases the line it reads.
    let out = sh.turn("/system/tests/fixtures/programs/stdiotest\nhello-stdio\n");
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

    // Defect guarded: a command naming no program, a bare name `/commands`
    // does not hold, or a file that is no program, that ends the shell or
    // writes no error line.
    for (command, after) in [
        (
            "/system/tests/fixtures/programs/absent",
            "after-missing-path",
        ),
        ("absent", "after-missing-name"),
        ("/system/tests/data/test.txt", "after-not-a-program"),
    ]
    {
        sh.turn(&format!("{command}\n"));
        let out = sh.turn(&format!("/programs/echo {after}\n"));
        expect_line(
            &out,
            after,
            "the shell did not read on after a failed command",
        );
    }

    let (err, ok) = sh.finish();
    for line in [
        "shell: command not found: absent",
        "shell: command not found: /system/tests/fixtures/programs/absent",
    ]
    {
        expect_line(&err, line, "an error line for a missing program is missing");
    }
    if !err
        .lines()
        .any(|l| l.starts_with("shell: ") && l.contains("/system/tests/data/test.txt"))
    {
        fail("no error line for a file that is no program", &err);
    }
    if !ok
    {
        fail("the shell exited non-zero at end-of-input", &err);
    }

    println!("[shell-tester] PASS");
}
