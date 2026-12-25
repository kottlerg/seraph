// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// apps/hello/tester/src/main.rs

//! Per-program tester for `/commands/hello`. Launches it with a piped stdout,
//! asserts the expected line appears, and asserts a clean exit. Before that,
//! it checks the named capability its entry asks for, `pwrmgr.deny`, which
//! the test profile's image grants grant it: it finds the cap by name, and
//! pwrmgr refuses it `SHUTDOWN`. It then runs `/commands/log`, which its
//! job's grants leave with neither of logd's authorities, and checks the
//! refusal. See [docs/testing.md](../../../docs/testing.md) for the protocol.
//!
//! After checking the cap it writes [`STDERR_BLOCK_BYTES`] to its own stderr while its stdout
//! is open, which the usertest orchestrator must drain while it waits on
//! stdout (apps/usertest/README.md); an orchestrator that does not leaves
//! this tester blocked on a full pipe ring and the run hangs.

#![expect(
    clippy::expect_used,
    reason = "a per-program tester is test code, where unwrap and expect are permitted \
              (docs/coding-standards.md § Error Handling): a failed spawn, read, or wait must \
              abort the tester, and the panic's non-zero exit is its FAIL verdict"
)]

use std::io::{Read, Write};
use std::process::{Command, Stdio};

const EXPECTED_LINE: &str = "hello from seraph userspace";

/// Bytes written to stderr before the stdout check: twice the 2048-byte pipe
/// ring (`RING_CAPACITY` in `runtime/ruststd/src/sys/pipe/seraph.rs`), so
/// the writes cannot complete unless the reader drains them.
const STDERR_BLOCK_BYTES: usize = 4096;

/// Length of each stderr line, its newline included.
const STDERR_LINE_BYTES: usize = 1024;

fn main()
{
    check_named_cap();

    // Defect guarded: an orchestrator that reads a tester's stdout to its end
    // before it drains the tester's stderr, so a tester whose stderr fills its
    // pipe ring blocks and the run hangs.
    let line = "e".repeat(STDERR_LINE_BYTES - 1);
    let mut stderr = std::io::stderr().lock();
    for _ in 0..STDERR_BLOCK_BYTES / STDERR_LINE_BYTES
    {
        writeln!(stderr, "{line}").expect("write the stderr block");
    }
    drop(stderr);

    let mut child = Command::new("/commands/hello")
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn /commands/hello");

    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut bytes = Vec::new();
    stdout
        .read_to_end(&mut bytes)
        .expect("read /commands/hello stdout");

    let status = child.wait().expect("wait /commands/hello");
    let out = String::from_utf8_lossy(&bytes);

    let line_present = out.lines().any(|l| l.contains(EXPECTED_LINE));
    if !line_present
    {
        println!("[hello-tester] FAIL expected line missing: {EXPECTED_LINE:?}");
        println!("[hello-tester] captured stdout: {out:?}");
        std::process::exit(1);
    }
    if !status.success()
    {
        println!("[hello-tester] FAIL non-zero exit: {:?}", status.code());
        std::process::exit(2);
    }

    check_no_log_authority();

    println!("[hello-tester] PASS");
}

/// Run `/commands/log -n 1` in this tester's job and check it refused for
/// want of an authority. Defect guarded: a command launched in a job given
/// the asks of its own entry beyond what the job's creation path grants: the
/// test profile grants `seraph.log` both of logd's authorities, and this
/// tester's entry `pwrmgr.deny` alone, so the stricter of the two leaves
/// `log` neither.
fn check_no_log_authority()
{
    let output = Command::new("/commands/log")
        .args(["-n", "1"])
        .output()
        .expect("run /commands/log");
    let err = String::from_utf8_lossy(&output.stderr);
    if output.status.code() != Some(1) || !err.lines().any(|l| l == "log: no log authority")
    {
        println!(
            "[hello-tester] FAIL log in this job not refused for want of an authority: exit {:?}, stderr {err:?}",
            output.status.code()
        );
        std::process::exit(3);
    }
}

/// Find the named capability this tester's entry asks for, `pwrmgr.deny`,
/// and check it is that cap: pwrmgr's request gate refuses its `SHUTDOWN` for
/// the right its badge lacks.
/// Defect guarded: an ask of a tester's entry that its grant line grants
/// not reaching the tester, or reaching it as another capability.
fn check_named_cap()
{
    let Some(deny) = std::os::seraph::bootstrap_cap("pwrmgr.deny")
    else
    {
        println!("[hello-tester] FAIL pwrmgr.deny not received");
        std::process::exit(6);
    };
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let msg = ipc::IpcMessage::builder(ipc::pwrmgr_labels::SHUTDOWN)
        .word(0, 0)
        .build();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    match unsafe { ipc::ipc_call(deny, &msg, ipc_buf) }
    {
        Ok(reply)
            if reply.label == ipc::gate::REQUEST_REFUSED
                && ipc::gate::refusal_of(&reply) == Some(ipc::gate::Refusal::MissingRight) =>
        {}
        Ok(reply) =>
        {
            println!(
                "[hello-tester] FAIL pwrmgr.deny's SHUTDOWN answered {:#x}, not refused for its missing right",
                reply.label
            );
            std::process::exit(7);
        }
        Err(e) =>
        {
            println!("[hello-tester] FAIL pwrmgr.deny's SHUTDOWN call failed: {e}");
            std::process::exit(8);
        }
    }
}
