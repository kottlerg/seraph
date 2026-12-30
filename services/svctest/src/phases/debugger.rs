// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/debugger.rs

//! Phases of what a debugger does to threads.
//!
//! `debugger` spawns `/system/tests/fixtures/programs/debugger` once and asserts
//! that it printed `PASS` and exited cleanly: its debugger thread took the
//! debuggee's breakpoint, inspected and modified its memory, single-stepped
//! it, and async-broke it with an upcall, then debugged a debuggee process
//! through its memory and a breakpoint in its text.
//!
//! `suspended_in_call` holds two of svctest's own threads with
//! [`Suspended`], as other phases hold a service's: a server, then the
//! client whose call it left unanswered. It also holds one that has ended.
//!
//! `suspended_again` holds a thread again and again, each time before it has
//! run since it was let go, and `suspended_twice` one that is held already.

use std::io::Read;
use std::os::seraph::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use ipc::IpcMessage;
use syscall_abi::{CAP_INFO_THREAD_UPCALL, SyscallError, THREAD_UPCALL_IN_CALL};

use crate::bootstrap::Caps;
use crate::runner::Phase;
use crate::suspend::Suspended;

pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "debugger",
            run: debugger_phase,
        },
        Phase {
            name: "suspended_in_call",
            run: suspended_in_call_phase,
        },
        Phase {
            name: "suspended_again",
            run: suspended_again_phase,
        },
        Phase {
            name: "suspended_twice",
            run: suspended_twice_phase,
        },
    ]
}

pub fn debugger_phase(_: &Caps)
{
    // A private image: the fixture writes breakpoints in its own text, which
    // needs text frames it alone maps (the fixture's README.md § Private
    // images).
    let mut child = Command::new("/system/tests/fixtures/programs/debugger")
        .private_image(true)
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn /system/tests/fixtures/programs/debugger");
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut bytes = Vec::new();
    stdout
        .read_to_end(&mut bytes)
        .expect("read /system/tests/fixtures/programs/debugger stdout");
    let status = child
        .wait()
        .expect("wait /system/tests/fixtures/programs/debugger");
    let out = String::from_utf8_lossy(&bytes);
    if !out.lines().any(|l| l.trim() == "PASS")
    {
        std::os::seraph::log!("debugger: stdout: {out:?}");
        panic!("debugger: PASS marker missing");
    }
    assert!(
        status.success(),
        "debugger: exited non-clean: {:?}",
        status.code()
    );
}

/// The label of the client's last request, which ends the server.
const LAST: u64 = 1;

/// How long the client's calls may take to be seen: a bound for a hang.
const SEEN_BOUND: Duration = Duration::from_secs(10);

/// How long the held client is watched for an instruction it must not run.
const WATCHED: Duration = Duration::from_millis(50);

/// A thread in a call that its server, held first, does not answer counts as
/// suspended: it runs no instruction while the server is held, nor once the
/// server has run on and answered, when its upcall is delivered instead. It
/// goes on when it is let go. Let go while still in the call, it can be held
/// again. The client is seen in its call only after the
/// server is held, so no answer can end that call before the client is held.
/// A thread that has ended counts as suspended too.
fn suspended_in_call_phase(_: &Caps)
{
    let what = "suspended_in_call";
    let endpoint = std::os::seraph::create_endpoint().expect("suspended_in_call: an endpoint");
    let send = syscall::cap_derive(endpoint, syscall::RIGHTS_EP_SEND)
        .expect("suspended_in_call: a SEND on it");
    // The calls answered, which the client alone counts, and its order to end.
    let answered = AtomicU64::new(0);
    let end = AtomicBool::new(false);
    let more_than = |n: u64| {
        let start = Instant::now();
        while answered.load(Ordering::Acquire) <= n
        {
            assert!(
                start.elapsed() < SEEN_BOUND,
                "{what}: the client had no more than {n} calls answered within {SEEN_BOUND:?}"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    };
    std::thread::scope(|scope| {
        let (server_tx, server_rx) = mpsc::channel();
        let (client_tx, client_rx) = mpsc::channel();
        scope.spawn(move || {
            let _ = server_tx.send(std::os::seraph::thread::current_thread_cap());
            serve_until_last(endpoint);
        });
        let (ended, count) = (&end, &answered);
        scope.spawn(move || {
            let _ = client_tx.send(std::os::seraph::thread::current_thread_cap());
            call_until(send, ended, count);
        });
        let server = server_rx
            .recv()
            .expect("suspended_in_call: the server's cap");
        let client = client_rx
            .recv()
            .expect("suspended_in_call: the client's cap");
        // Both are in their loops, which hold nothing svctest's main thread needs.
        more_than(0);

        let held_server = Suspended::new(&[server], what);
        let start = Instant::now();
        while !syscall::cap_info(client, CAP_INFO_THREAD_UPCALL)
            .is_ok_and(|flags| flags & THREAD_UPCALL_IN_CALL != 0)
        {
            assert!(
                start.elapsed() < SEEN_BOUND,
                "{what}: the client was in no call within {SEEN_BOUND:?}"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        // Let go in its call, its upcall still pending, and held again.
        drop(Suspended::new(&[client], what));
        let held_client = Suspended::new(&[client], what);
        let before = answered.load(Ordering::Acquire);
        std::thread::sleep(WATCHED);
        drop(held_server);
        held_client.await_delivered(what);
        std::thread::sleep(WATCHED);
        let after = answered.load(Ordering::Acquire);
        drop(held_client);
        assert_eq!(after, before, "{what}: the held client ran on");
        more_than(before);
        end.store(true, Ordering::Release);

        let (ended_tx, ended_rx) = mpsc::channel();
        let unjoined = scope.spawn(move || {
            let _ = ended_tx.send(std::os::seraph::thread::current_thread_cap());
        });
        let ended = ended_rx
            .recv()
            .expect("suspended_in_call: the ended thread's cap");
        let start = Instant::now();
        while ipc::bootstrap::thread_cap_death(ended).is_none()
        {
            assert!(
                start.elapsed() < SEEN_BOUND,
                "{what}: the third thread did not end within {SEEN_BOUND:?}"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(Suspended::new(&[ended], what));
        let _ = unjoined.join();
    });
    let _ = syscall::cap_delete(send);
    let _ = syscall::cap_delete(endpoint);
    std::os::seraph::log!(
        "suspended_in_call: a client held in a call to a held server, answered={}",
        answered.load(Ordering::Acquire)
    );
}

/// The affinity that lets a thread run on any CPU.
const AFFINITY_ANY: u32 = u32::MAX;

/// The CPU `suspended_again` shares with the thread it holds.
const SHARED_CPU: u32 = 0;

/// How many times `suspended_again` lets the thread go and holds it again. One
/// would do when no slice ends and no wait comes between the two.
const AGAIN: usize = 50;

/// A thread let go and held again before it has run is held as one that ran
/// is: the upcall it was let go from does not come back to stand before the
/// new one. The two threads share a CPU at one level, so the held thread, let
/// go, does not run until this one waits, which it does only once it has
/// posted the next upcall. The thread runs on at the end.
fn suspended_again_phase(_: &Caps)
{
    let what = "suspended_again";
    let endpoint = std::os::seraph::create_endpoint().expect("suspended_again: an endpoint");
    let send = syscall::cap_derive(endpoint, syscall::RIGHTS_EP_SEND)
        .expect("suspended_again: a SEND on it");
    super::threading::pin_self(SHARED_CPU);
    std::thread::scope(|scope| {
        let (tx, rx) = mpsc::channel();
        scope.spawn(move || {
            super::threading::pin_self(SHARED_CPU);
            let _ = tx.send(std::os::seraph::thread::current_thread_cap());
            serve_until_last(endpoint);
        });
        let server = rx.recv().expect("suspended_again: the server's cap");
        let mut held = Suspended::new(&[server], what);
        for _ in 0..AGAIN
        {
            drop(held);
            held = Suspended::new(&[server], what);
        }
        drop(held);
        call_until(send, &AtomicBool::new(true), &AtomicU64::new(0));
    });
    let main = std::os::seraph::thread::current_thread_cap();
    syscall::thread_set_affinity(main, AFFINITY_ANY)
        .unwrap_or_else(|e| panic!("{what}: unpinning the main thread ({e})"));
    std::thread::yield_now();
    let _ = syscall::cap_delete(send);
    let _ = syscall::cap_delete(endpoint);
    std::os::seraph::log!("suspended_again: held a thread {AGAIN} times more before it ran");
}

/// A thread held already is held by a second holder too: the first holder's
/// upcall, in delivery when the second binds its endpoint, is delivered again
/// there with the second's pending behind it, and the second holds the thread
/// all the same. A holder whose thread returns from a call between its bind and
/// its post meets the same state. The thread runs on at the end.
fn suspended_twice_phase(_: &Caps)
{
    let what = "suspended_twice";
    let endpoint = std::os::seraph::create_endpoint().expect("suspended_twice: an endpoint");
    let send = syscall::cap_derive(endpoint, syscall::RIGHTS_EP_SEND)
        .expect("suspended_twice: a SEND on it");
    std::thread::scope(|scope| {
        let (tx, rx) = mpsc::channel();
        scope.spawn(move || {
            let _ = tx.send(std::os::seraph::thread::current_thread_cap());
            serve_until_last(endpoint);
        });
        let server = rx.recv().expect("suspended_twice: the server's cap");
        let first = Suspended::new(&[server], what);
        first.await_delivered(what);
        let second = Suspended::new(&[server], what);
        second.await_delivered(what);
        drop(first);
        drop(second);
        call_until(send, &AtomicBool::new(true), &AtomicU64::new(0));
    });
    let _ = syscall::cap_delete(send);
    let _ = syscall::cap_delete(endpoint);
    std::os::seraph::log!("suspended_twice: held a thread that was held already");
}

/// Answer each request on `endpoint`, up to the one labelled [`LAST`].
/// Allocates nothing. A receive ends `Interrupted` when this thread is held in
/// it, and is made again.
fn serve_until_last(endpoint: u64)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    loop
    {
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        let request = match unsafe { ipc::ipc_recv(endpoint, ipc_buf) }
        {
            Ok(request) => request,
            Err(e) if e == SyscallError::Interrupted as i64 => continue,
            Err(e) => panic!("suspended_in_call: the server's receive failed ({e})"),
        };
        // SAFETY: as above.
        unsafe { ipc::ipc_reply(&IpcMessage::new(0), ipc_buf) }
            .unwrap_or_else(|e| panic!("suspended_in_call: the server's reply failed ({e})"));
        if request.label == LAST
        {
            return;
        }
    }
}

/// Call on `send` and count each answer in `answered`, until `end` is set,
/// and then once more, with [`LAST`]. Allocates nothing.
fn call_until(send: u64, end: &AtomicBool, answered: &AtomicU64)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    loop
    {
        let last = end.load(Ordering::Acquire);
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        unsafe { ipc::ipc_call(send, &IpcMessage::new(u64::from(last) * LAST), ipc_buf) }
            .unwrap_or_else(|e| panic!("suspended_in_call: the client's call failed ({e})"));
        if last
        {
            return;
        }
        answered.fetch_add(1, Ordering::AcqRel);
    }
}
