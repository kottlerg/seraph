// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/pipes.rs

//! Kernel pipe object surface (Stdio piped, death-bridge EOF).

use std::os::seraph::process::ChildExt;

use crate::bootstrap::Caps;
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "pipes",
            run: pipes_phase,
        },
        Phase {
            name: "pipe_fault_eof",
            run: pipe_fault_eof_phase,
        },
    ]
}

/// Bound on the 1 ms polls of a piped `try_wait` after the child's stdout
/// reached EOF. A test wait bound: it limits only how long the phase waits
/// before it fails.
const TRY_WAIT_POLLS: u32 = 5000;

#[expect(
    clippy::too_many_lines,
    reason = "the phase is a sequence of independent numbered scenarios sharing one log narrative"
)]
pub fn pipes_phase(_: &Caps)
{
    use std::io::{Read, Write};
    use std::process::{Command, Stdio};

    // ── (1) spawn-target capture ─────────────────────────────────────────────
    {
        let mut child = Command::new("/tests/fixtures/programs/spawn-target")
            .stdout(Stdio::piped())
            .spawn()
            .expect("spawn /tests/fixtures/programs/spawn-target (piped) failed");
        let mut stdout_bytes = Vec::new();
        {
            let mut out = child
                .stdout
                .take()
                .expect("piped child must have stdout handle");
            out.read_to_end(&mut stdout_bytes)
                .expect("read_to_end on spawn-target stdout failed");
        }
        let body = String::from_utf8_lossy(&stdout_bytes);
        for line in body.lines()
        {
            std::os::seraph::log!("spawn-target: {line}");
        }
        assert!(
            !stdout_bytes.is_empty(),
            "spawn-target produced no stdout bytes — pipe wiring broken"
        );
        let status = child.wait().expect("spawn-target wait failed");
        assert!(
            status.success(),
            "spawn-target did not exit cleanly: {status}"
        );
        std::os::seraph::log!(
            "pipes: spawn-target capture ok ({} bytes)",
            stdout_bytes.len()
        );
    }

    // ── (2) stdiotest round-trip ──────────────────────────────────────
    {
        let mut child = Command::new("/tests/fixtures/programs/stdiotest")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn /tests/fixtures/programs/stdiotest (piped) failed");

        // The child blocks on stdin until the write below, so it is alive:
        // a piped `try_wait` must report that without blocking.
        assert!(
            child
                .try_wait()
                .expect("stdiotest try_wait (alive) failed")
                .is_none(),
            "stdiotest try_wait reported an exit before its stdin was written"
        );

        {
            let mut stdin = child
                .stdin
                .take()
                .expect("piped child must have stdin handle");
            stdin
                .write_all(b"hello\n")
                .expect("write to stdiotest stdin failed");
        }

        let mut stdout_bytes = Vec::new();
        {
            let mut out = child
                .stdout
                .take()
                .expect("piped child must have stdout handle");
            out.read_to_end(&mut stdout_bytes)
                .expect("read_to_end on stdiotest stdout failed");
        }
        let body = String::from_utf8_lossy(&stdout_bytes);
        for line in body.lines()
        {
            std::os::seraph::log!("stdiotest: {line}");
        }
        // Defect guarded: a stdin-to-stdout round trip that drops, truncates or
        // reorders the child's three reply lines (byte count, uppercase echo,
        // PASS marker) for the probe written above.
        let lines: Vec<&str> = body.lines().map(str::trim).collect();
        assert_eq!(
            lines,
            ["got 6 bytes: \"hello\"", "shouted: HELLO", "PASS"],
            "stdiotest stdout is not the expected three-line reply: {body:?}"
        );

        if let Some(mut err) = child.stderr.take()
        {
            let mut stderr_bytes = Vec::new();
            err.read_to_end(&mut stderr_bytes)
                .expect("read_to_end on stdiotest stderr failed");
            if !stderr_bytes.is_empty()
            {
                let body = String::from_utf8_lossy(&stderr_bytes);
                for line in body.lines()
                {
                    std::os::seraph::log!("stdiotest.err: {line}");
                }
            }
        }

        // Poll the piped `try_wait` until it reports the exit.
        let mut status = None;
        for _ in 0..TRY_WAIT_POLLS
        {
            status = child.try_wait().expect("stdiotest try_wait failed");
            if status.is_some()
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let status = status.expect("stdiotest try_wait never reported the exit");
        assert!(status.success(), "stdiotest did not exit cleanly: {status}");
        std::os::seraph::log!("pipes: stdiotest round-trip ok");
    }

    // ── (3) Command::output() round-trip ──────────────────────────────
    {
        let output = Command::new("/tests/fixtures/programs/spawn-target")
            .output()
            .expect("Command::output on spawn-target failed");
        assert!(
            output.status.success(),
            "spawn-target via output() did not exit cleanly: {}",
            output.status
        );
        assert!(
            !output.stdout.is_empty(),
            "Command::output captured zero stdout bytes"
        );
        std::os::seraph::log!(
            "pipes: Command::output ok ({} stdout, {} stderr)",
            output.stdout.len(),
            output.stderr.len(),
        );
    }

    std::os::seraph::log!("pipes phase passed");
}

#[expect(
    clippy::cast_sign_loss,
    reason = "ExitStatus::code() returns i32; exit_reason is always non-negative in practice"
)]
pub fn pipe_fault_eof_phase(_: &Caps)
{
    use std::io::Read;
    use std::process::{Command, Stdio};
    use syscall::EXIT_FAULT_BASE;

    use crate::arch::current::STORE_PAGE_FAULT;

    let mut child = Command::new(super::PROGRAM_MODES_PATH)
        .arg("pipefault")
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn program-modes pipefault failed");

    let id = child.process_handle();
    std::os::seraph::log!("spawned program-modes pipefault handle={id:#x}");

    let mut stdout = child.stdout.take().expect("piped stdout missing");
    let mut bytes = Vec::new();
    let n = stdout
        .read_to_end(&mut bytes)
        .expect("read_to_end on pipefault stdout failed");
    assert_eq!(
        n,
        bytes.len(),
        "read_to_end length mismatch ({n} vs {})",
        bytes.len()
    );
    assert!(
        bytes.starts_with(b"prefix\n"),
        "pipefault stdout missing prefix: {:?}",
        String::from_utf8_lossy(&bytes)
    );
    std::os::seraph::log!(
        "pipe_fault_eof: drained {} bytes, EOF observed without hang",
        bytes.len()
    );

    let status = child.wait().expect("pipefault wait failed");
    let raw = status
        .code()
        .expect("pipefault ExitStatus must carry a code") as u64;
    // The fixture's store to an unmapped page is the one fault it makes: any
    // other reason (an abort's trap, an illegal instruction) means it did not
    // die by that store.
    let page_fault = EXIT_FAULT_BASE + STORE_PAGE_FAULT;
    assert_eq!(
        raw, page_fault,
        "expected pipefault's store page fault, exit_reason {page_fault:#x}, got {raw:#x}"
    );

    {
        let ipc_buf = std::os::seraph::current_ipc_buf();
        let query = ipc::IpcMessage::new(ipc::procmgr_labels::QUERY_PROCESS);
        // SAFETY: `ipc_buf` is the kernel-registered IPC buffer page.
        let reply = unsafe { ipc::ipc_call(id, &query, ipc_buf) }
            .expect("QUERY_PROCESS for pipefault failed");
        assert_eq!(reply.label, ipc::procmgr_errors::SUCCESS);
        let state = reply.word(0);
        let exit_reason = reply.word(1);
        assert_eq!(
            state,
            ipc::procmgr_process_state::EXITED,
            "expected EXITED for faulted piped child, got {state}"
        );
        assert_eq!(
            exit_reason, raw,
            "auto-reap exit_reason {exit_reason:#x} disagrees with spawner-observed {raw:#x}"
        );
    }

    std::os::seraph::log!("pipe_fault_eof phase passed (exit_reason={raw:#x})");
}
