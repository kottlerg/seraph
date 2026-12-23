// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/std_runtime.rs

//! std's runtime in a process of its own (runtime/ruststd/README.md § Pipes,
//! § Spawning, § Log sender, § Checkpoint). Each phase spawns this binary in
//! one of the roles below:
//!
//! - `std_output`: `Command::output` of a child that fills its stderr's ring
//!   many times over before it writes its stdout, and then its stdout before
//!   its stderr again, returns every byte of both; of a child that reads its
//!   stdin to the end, it returns, with the stdin left at its default and with
//!   it piped;
//! - `std_shared_stdout`: two threads that write one stdout, one through a
//!   `File` at `/dev/stdout` and one through `println!`, lose no byte;
//! - `std_closed_stdout`: a line a child writes after its stdout's reader is
//!   gone fails `BrokenPipe`, in `std::io::Stdout`;
//! - `std_command_caps`: a `Command` deletes the namespace and
//!   working-directory caps it holds when one replaces another and when it is
//!   dropped, a spawn that failed before it included;
//! - `std_log_sender_quiesce`: a quiesce of a process whose log sender holds a
//!   line is refused `ResourceBusy`; one whose sender can send every line it
//!   holds is checkpointed, and the process restored from it logs by its own
//!   calls and through a log sender it starts.

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::os::seraph::checkpoint::{Quiesced, quiesce};
use std::os::seraph::process::{ChildExt, CommandExt};
use std::os::seraph::root_dir_cap;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use crate::bootstrap::Caps;
use crate::phases::checkpoint::take_at_point;
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "std_output",
            run: output_phase,
        },
        Phase {
            name: "std_shared_stdout",
            run: shared_stdout_phase,
        },
        Phase {
            name: "std_closed_stdout",
            run: closed_stdout_phase,
        },
        Phase {
            name: "std_command_caps",
            run: command_caps_phase,
        },
        Phase {
            name: "std_log_sender_quiesce",
            run: log_sender_quiesce_phase,
        },
    ]
}

/// Child-mode dispatch for the argv tokens this module owns. A match
/// diverges; on a miss control returns to the caller.
pub fn reentry_main(role: &str)
{
    match role
    {
        OUTPUT_ROLE => output_child(),
        STDIN_ROLE => stdin_child(),
        SHARED_ROLE => shared_child(),
        CLOSED_ROLE => closed_child(),
        SENDER_ROLE => sender_child(),
        _ =>
        {}
    }
}

/// argv[1] of the child that writes both streams past their rings.
const OUTPUT_ROLE: &str = "std-output-child";

/// argv[1] of the child that reads its stdin to the end.
const STDIN_ROLE: &str = "std-stdin-child";

/// argv[1] of the child whose two threads write its stdout.
const SHARED_ROLE: &str = "std-shared-child";

/// argv[1] of the child that writes a stdout nobody reads.
const CLOSED_ROLE: &str = "std-closed-child";

/// argv[1] of the child with a log sender that quiesces.
const SENDER_ROLE: &str = "std-sender-child";

/// The binary each child runs.
const BINARY: &str = "/system/tests/svctest";

/// The bytes the `std_output` child writes to a stream at once: many of a
/// stdio ring's.
const STREAM_BYTES: usize = 64 * 1024;

/// The writes each thread of the `std_shared_stdout` child makes, and the
/// bytes of each: no divisor of a ring's size, so the writes wrap it.
const SHARED_WRITES: usize = 400;
const FILE_WRITE: usize = 97;
const PRINT_WRITE: usize = 61;

/// Exit code of a child whose own check failed.
const EXIT_CHECK: i32 = 3;

/// The lines the `std_log_sender_quiesce` child logs before a quiesce with no
/// time to send them, and how often it tries: a sender that another CPU runs
/// can have sent them all by then.
const BURST: u32 = 32;
const BURST_TRIES: u32 = 50;

/// How long the child's quiesce waits for its checkpoint.
const POINT_BOUND: Duration = Duration::from_secs(10);

/// The lines the restored child logs.
const RESTORED_BY_CALL: &str = "std_log_sender_quiesce: restored, sent by the thread's call";
const RESTORED_BY_SENDER: &str = "std_log_sender_quiesce: restored, sent by a log sender";

/// This binary in the role `role`.
fn child(role: &str) -> Command
{
    let mut command = Command::new(BINARY);
    command.arg(role);
    command
}

fn output_child() -> !
{
    let (mut out, mut err) = (std::io::stdout(), std::io::stderr());
    let written = err
        .write_all(&vec![b'e'; STREAM_BYTES])
        .and_then(|()| out.write_all(&vec![b'o'; STREAM_BYTES]))
        .and_then(|()| out.flush())
        .and_then(|()| err.write_all(b"end"));
    std::process::exit(if written.is_ok() { 0 } else { EXIT_CHECK });
}

fn stdin_child() -> !
{
    let mut read = Vec::new();
    match std::io::stdin().read_to_end(&mut read)
    {
        Ok(count) =>
        {
            println!("read {count}");
            std::process::exit(0)
        }
        Err(_) => std::process::exit(EXIT_CHECK),
    }
}

/// See the module documentation.
fn output_phase(_: &Caps)
{
    let output = child(OUTPUT_ROLE)
        .output()
        .unwrap_or_else(|e| panic!("std_output: output of the writer failed: {e}"));
    assert!(
        output.status.success(),
        "std_output: the writer exited {}",
        output.status
    );
    assert!(
        output.stdout.len() == STREAM_BYTES && output.stdout.iter().all(|&b| b == b'o'),
        "std_output: {} stdout bytes, or not all the child's, of {STREAM_BYTES}",
        output.stdout.len()
    );
    let (filled, end) = output
        .stderr
        .split_at_checked(STREAM_BYTES)
        .unwrap_or_else(|| {
            panic!(
                "std_output: {} stderr bytes of {STREAM_BYTES} and the end",
                output.stderr.len()
            )
        });
    assert!(
        filled.iter().all(|&b| b == b'e') && end == b"end",
        "std_output: the stderr bytes are not the child's, ending {end:?}"
    );

    for (what, piped) in [("at its default", false), ("piped", true)]
    {
        let mut command = child(STDIN_ROLE);
        if piped
        {
            command.stdin(Stdio::piped());
        }
        let output = command.output().unwrap_or_else(|e| {
            panic!("std_output: output of the reader, its stdin {what}, failed: {e}")
        });
        assert!(
            output.status.success() && output.stdout == b"read 0\n",
            "std_output: the reader, its stdin {what}, exited {} and wrote {:?}",
            output.status,
            String::from_utf8_lossy(&output.stdout)
        );
    }
    std::os::seraph::log!(
        "std_output: both streams whole past their rings, and a stdin at its end"
    );
}

fn shared_child() -> !
{
    let writer = std::thread::spawn(|| -> std::io::Result<()> {
        let mut file = std::fs::File::options().write(true).open("/dev/stdout")?;
        for _ in 0..SHARED_WRITES
        {
            file.write_all(&[b'f'; FILE_WRITE])?;
        }
        Ok(())
    });
    let line = "p".repeat(PRINT_WRITE);
    for _ in 0..SHARED_WRITES
    {
        println!("{line}");
    }
    let written = writer.join();
    std::process::exit(
        if matches!(written, Ok(Ok(())))
        {
            0
        }
        else
        {
            EXIT_CHECK
        },
    );
}

/// See the module documentation.
fn shared_stdout_phase(_: &Caps)
{
    let output = child(SHARED_ROLE)
        .output()
        .unwrap_or_else(|e| panic!("std_shared_stdout: output of the child failed: {e}"));
    assert!(
        output.status.success(),
        "std_shared_stdout: the child exited {}",
        output.status
    );
    let mut counts = [0usize; 256];
    for &byte in &output.stdout
    {
        if let Some(count) = counts.get_mut(usize::from(byte))
        {
            *count = count.saturating_add(1);
        }
    }
    let count = |byte: u8| counts.get(usize::from(byte)).copied().unwrap_or(0);
    let got = (count(b'f'), count(b'p'), count(b'\n'), output.stdout.len());
    let want = (
        SHARED_WRITES * FILE_WRITE,
        SHARED_WRITES * PRINT_WRITE,
        SHARED_WRITES,
        SHARED_WRITES * (FILE_WRITE + PRINT_WRITE + 1),
    );
    assert_eq!(
        got, want,
        "std_shared_stdout: the File's bytes, println's, its newlines and all of them"
    );
    std::os::seraph::log!("std_shared_stdout: {} bytes of two writers whole", got.3);
}

fn closed_child() -> !
{
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    // The line's end makes `Stdout` write it.
    let refused = matches!(
        writeln!(std::io::stdout(), "a line nobody reads"),
        Err(e) if e.kind() == ErrorKind::BrokenPipe
    );
    std::process::exit(if refused { 0 } else { EXIT_CHECK });
}

/// See the module documentation.
fn closed_stdout_phase(_: &Caps)
{
    let mut closed = child(CLOSED_ROLE)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("std_closed_stdout: spawning the child failed: {e}"));
    drop(closed.stdout.take());
    closed
        .stdin
        .take()
        .expect("std_closed_stdout: the child's stdin is piped")
        .write_all(b"write\n")
        .unwrap_or_else(|e| panic!("std_closed_stdout: releasing the child failed: {e}"));
    let status = closed
        .wait()
        .unwrap_or_else(|e| panic!("std_closed_stdout: waiting for the child failed: {e}"));
    assert!(
        status.success(),
        "std_closed_stdout: the child exited {status}: its line to a closed stdout did not fail \
         BrokenPipe"
    );
    std::os::seraph::log!("std_closed_stdout: a line to a closed stdout failed BrokenPipe");
}

/// A copy of this process's root directory cap, for a `Command` to own.
fn root_copy() -> u64
{
    syscall::cap_derive(root_dir_cap(), syscall::RIGHTS_EP_SEND_GRANT)
        .unwrap_or_else(|e| panic!("std_command_caps: copying the root directory cap: {e}"))
}

/// Whether `cap` still names a capability of this process.
fn live(cap: u64) -> bool
{
    syscall::cap_derive(cap, syscall::RIGHTS_EP_SEND_GRANT)
        .is_ok_and(|copy| syscall::cap_delete(copy).is_ok())
}

/// See the module documentation.
fn command_caps_phase(_: &Caps)
{
    type Give = fn(&mut Command, u64) -> &mut Command;
    let gives: [(&str, Give); 2] = [
        ("namespace_cap", |command, cap| command.namespace_cap(cap)),
        ("cwd_dir_cap", |command, cap| command.cwd_dir_cap(cap)),
    ];
    for (what, give) in gives
    {
        let (first, second) = (root_copy(), root_copy());
        let mut command = Command::new("/system/tests/no-such-program");
        give(&mut command, first);
        give(&mut command, second);
        assert!(
            !live(first) && live(second),
            "std_command_caps: {what}: a second cap did not replace the first"
        );
        assert!(
            command.spawn().is_err(),
            "std_command_caps: {what}: a spawn of no program ran"
        );
        drop(command);
        assert!(
            !live(second),
            "std_command_caps: {what}: the cap outlived its Command"
        );
    }
    std::os::seraph::log!(
        "std_command_caps: a Command's caps deleted as they are replaced and dropped"
    );
}

fn sender_child() -> !
{
    std::os::seraph::log::send_from_thread();
    let refused = (0..BURST_TRIES).any(|_| {
        for n in 0..BURST
        {
            std::os::seraph::log!("std_log_sender_quiesce: line {n} the sender holds");
        }
        matches!(quiesce(Duration::ZERO), Err(e) if e.kind() == ErrorKind::ResourceBusy)
    });
    println!("held {}", if refused { "refused" } else { "accepted" });
    std::os::seraph::log!("std_log_sender_quiesce: a line the quiesce sends first");
    match quiesce(POINT_BOUND)
    {
        Ok(Quiesced::Captured) => println!("captured"),
        Ok(Quiesced::Restored(_)) =>
        {
            std::os::seraph::log!("{RESTORED_BY_CALL}");
            std::os::seraph::log::send_from_thread();
            std::os::seraph::log!("{RESTORED_BY_SENDER}");
            println!("restored");
        }
        Ok(Quiesced::NotCaptured) => println!("not captured"),
        Err(e) => println!("refused {e}"),
    }
    std::process::exit(0);
}

/// The next line of `child`'s stdout `from`, trimmed.
fn next_line(from: &mut impl BufRead) -> String
{
    let mut line = String::new();
    from.read_line(&mut line)
        .unwrap_or_else(|e| panic!("std_log_sender_quiesce: reading the child's line: {e}"));
    line.trim().to_owned()
}

/// `command` spawned with its stdout piped, and that stdout.
fn spawn_reading(command: &mut Command, what: &str) -> (Child, impl BufRead + use<>)
{
    let mut child = command
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("std_log_sender_quiesce: spawning {what} failed: {e}"));
    let stdout = child
        .stdout
        .take()
        .expect("std_log_sender_quiesce: the child's stdout is piped");
    (child, BufReader::new(stdout))
}

/// Require `child` to exit with status 0.
fn exits_cleanly(mut child: Child, what: &str)
{
    let status = child
        .wait()
        .unwrap_or_else(|e| panic!("std_log_sender_quiesce: waiting for {what} failed: {e}"));
    assert!(
        status.success(),
        "std_log_sender_quiesce: {what} exited {status}"
    );
}

/// See the module documentation.
fn log_sender_quiesce_phase(caps: &Caps)
{
    assert_ne!(
        caps.logd_query, 0,
        "std_log_sender_quiesce: no logd.query seed"
    );
    let (original, mut stdout) = spawn_reading(&mut child(SENDER_ROLE), "the child");
    assert_eq!(
        next_line(&mut stdout),
        "held refused",
        "std_log_sender_quiesce: a quiesce while the log sender held lines"
    );
    let checkpoint = take_at_point(original.process_handle());
    assert_eq!(
        next_line(&mut stdout),
        "captured",
        "std_log_sender_quiesce: a quiesce that gave the log sender time"
    );
    exits_cleanly(original, "the child");

    let mut restore = Command::new(BINARY);
    restore.restore(checkpoint.handle());
    let (restored, mut stdout) = spawn_reading(&mut restore, "the restore");
    assert_eq!(
        next_line(&mut stdout),
        "restored",
        "std_log_sender_quiesce: the restored child's quiesce"
    );
    exits_cleanly(restored, "the restored child");
    let history = super::procmgr::logd_history(caps.logd_query, None);
    for line in [RESTORED_BY_CALL, RESTORED_BY_SENDER]
    {
        assert!(
            history.iter().any(|(_, bytes)| bytes
                .windows(line.len())
                .any(|window| window == line.as_bytes())),
            "std_log_sender_quiesce: {line:?} did not reach logd"
        );
    }
    std::os::seraph::log!(
        "std_log_sender_quiesce: refused while the sender held lines, captured once it sent them, \
         and the restored process logged"
    );
}
