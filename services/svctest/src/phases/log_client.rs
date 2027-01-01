// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/log_client.rs

//! The `shared/log` client against a log receiver that stops answering.
//!
//! Every log call is bounded (`log::LOG_CALL_TIMEOUT_MS`), and once one times
//! out the process's later calls are bounded by
//! `log::LOG_CALL_UNANSWERED_TIMEOUT_MS` until a call is answered again, so a
//! wedged or dead logd costs a sender one long bound and then a short one per
//! line, and the sender keeps running. The receiver here is an endpoint of
//! svctest's own: one thread receives a call on it and never answers, and
//! nothing receives on it after that, so the first call times out waiting for
//! its reply and the later ones waiting for a receiver. The calls go through
//! this binary's own copy of the `log` crate with the endpoint's cap passed
//! explicitly, so svctest's real log stream (std's copy, on logd) is
//! untouched.
//!
//! A hold of a thread's log lines (`std::os::seraph::log::hold`) queues them
//! until its outermost hold ends, and a panic under a hold sends the queue
//! before its own message (`log_hold`).

use std::os::seraph::current_ipc_buf;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use ipc::stream_labels::LEVEL_INFO;

use crate::bootstrap::Caps;
use crate::runner::Phase;

/// Log calls made after the first has timed out; together they must take
/// less than the one bound the first call waited out.
const LATER_CALLS: u32 = 20;

pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "log_wedged_receiver",
            run: wedged_receiver_phase,
        },
        Phase {
            name: "log_hold",
            run: log_hold_phase,
        },
        Phase {
            name: "log_sender",
            run: log_sender_phase,
        },
    ]
}

/// The lines `log_hold` logs on svctest's own stream under nested holds.
const OWN_HELD: &[u8] = b"log_hold: held line ";

/// The lines `program-modes heldpanic` logs under its hold, and its panic.
const CHILD_HELD: &[u8] = b"heldpanic: held line ";
const CHILD_PANIC: &[u8] = b"heldpanic: panic under the hold";

/// The lines `program-modes senderpanic` logs, the count of them, and its
/// panic.
const SENDER_LINE: &[u8] = b"senderpanic: line ";
const SENDER_LINES: u32 = 27;
const SENDER_PANIC: &[u8] = b"senderpanic: panic after the sender's lines";

/// Whether `haystack` holds `needle`.
fn contains(haystack: &[u8], needle: &[u8]) -> bool
{
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// The number after `prefix` in a history entry's `bytes`, when it holds
/// `prefix`.
fn numbered(bytes: &[u8], prefix: &[u8]) -> Option<u32>
{
    let at = bytes.windows(prefix.len()).position(|w| w == prefix)?;
    let rest = bytes.get(at.checked_add(prefix.len())?..)?;
    let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    std::str::from_utf8(rest.get(..digits)?).ok()?.parse().ok()
}

/// The numbers of the history's lines that hold `prefix`, oldest first, and
/// each one's index in `history` (newest first).
fn numbered_lines(history: &[(u8, Vec<u8>)], prefix: &[u8]) -> Vec<(usize, u32)>
{
    let mut lines: Vec<(usize, u32)> = history
        .iter()
        .enumerate()
        .filter_map(|(i, (_, bytes))| numbered(bytes, prefix).map(|n| (i, n)))
        .collect();
    lines.reverse();
    lines
}

/// A hold of the thread's log lines (`std::os::seraph::log::hold`, which
/// fatfs takes with its driver lock): lines logged under nested holds reach
/// logd only once the outermost hold ends, in order; and a panic under a
/// hold, in `program-modes heldpanic`, sends the queued lines, in order,
/// before its own message.
fn log_hold_phase(caps: &Caps)
{
    use std::process::Command;

    assert_ne!(caps.logd_query, 0, "log_hold: no logd.query seed");
    let query = caps.logd_query;

    let outer = std::os::seraph::log::hold();
    {
        let _inner = std::os::seraph::log::hold();
        std::os::seraph::log!("log_hold: held line 0");
    }
    std::os::seraph::log!("log_hold: held line 1");
    let meanwhile = numbered_lines(&super::procmgr::logd_history(query, None), OWN_HELD);
    drop(outer);
    let after = numbered_lines(&super::procmgr::logd_history(query, None), OWN_HELD);
    assert!(
        meanwhile.is_empty(),
        "log_hold: {} held lines reached logd before the outermost hold ended",
        meanwhile.len()
    );
    let order: Vec<u32> = after.iter().map(|&(_, n)| n).collect();
    assert_eq!(
        order,
        [0, 1],
        "log_hold: the held lines reached logd as {order:?}, not once each in order"
    );

    let mut child = Command::new(super::PROGRAM_MODES_PATH)
        .arg("heldpanic")
        .spawn()
        .expect("log_hold: spawn program-modes heldpanic");
    let status = child.wait().expect("log_hold: heldpanic wait");
    assert!(
        !status.success(),
        "log_hold: heldpanic exited cleanly ({status}), not by its panic"
    );
    let history = super::procmgr::logd_history(query, None);
    let held = numbered_lines(&history, CHILD_HELD);
    let order: Vec<u32> = held.iter().map(|&(_, n)| n).collect();
    assert_eq!(
        order,
        [0, 1, 2],
        "log_hold: heldpanic's held lines reached logd as {order:?}, not in order"
    );
    let panic_at = history
        .iter()
        .position(|(_, bytes)| contains(bytes, CHILD_PANIC))
        .expect("log_hold: heldpanic's panic line is not in logd's history");
    // Newest first: the panic line comes after the held lines when its index
    // is below theirs.
    assert!(
        held.iter().all(|&(i, _)| panic_at < i),
        "log_hold: heldpanic's panic line reached logd before its held lines"
    );
    std::os::seraph::log!(
        "log_hold: held lines sent in order at the outermost end, and before a panic's"
    );
}

/// A process whose log sender sends its lines
/// (`std::os::seraph::log::send_from_thread`; runtime/ruststd/README.md § Held
/// log lines says which servers start one): in `program-modes senderpanic`,
/// every line it logs, and the lines it held when it panicked, reach logd once
/// each, in order, and before the panic's message.
fn log_sender_phase(caps: &Caps)
{
    use std::process::Command;

    assert_ne!(caps.logd_query, 0, "log_sender: no logd.query seed");
    let mut child = Command::new(super::PROGRAM_MODES_PATH)
        .arg("senderpanic")
        .spawn()
        .expect("log_sender: spawn program-modes senderpanic");
    let status = child.wait().expect("log_sender: senderpanic wait");
    assert!(
        !status.success(),
        "log_sender: senderpanic exited cleanly ({status}), not by its panic"
    );
    let history = super::procmgr::logd_history(caps.logd_query, None);
    let lines = numbered_lines(&history, SENDER_LINE);
    let order: Vec<u32> = lines.iter().map(|&(_, n)| n).collect();
    let expected: Vec<u32> = (0..SENDER_LINES).collect();
    assert_eq!(
        order, expected,
        "log_sender: senderpanic's lines reached logd as {order:?}, not once each in order"
    );
    let panic_at = history
        .iter()
        .position(|(_, bytes)| contains(bytes, SENDER_PANIC))
        .expect("log_sender: senderpanic's panic line is not in logd's history");
    // Newest first: the panic line comes after the numbered lines when its
    // index is below theirs.
    assert!(
        lines.iter().all(|&(i, _)| panic_at < i),
        "log_sender: senderpanic's panic line reached logd before its lines"
    );
    std::os::seraph::log!(
        "log_sender: the sender's lines and a held queue sent in order, before a panic's"
    );
}

fn wedged_receiver_phase(_: &Caps)
{
    let endpoint = std::os::seraph::create_endpoint().expect("log_wedged_receiver: an endpoint");

    let (received_tx, received_rx) = mpsc::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let wedged = std::thread::spawn(move || {
        let ipc_buf = current_ipc_buf();
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        unsafe { ipc::ipc_recv(endpoint, ipc_buf) }
            .expect("log_wedged_receiver: the receiver's ipc_recv");
        let _ = received_tx.send(());
        // Leave the call unanswered, and receive nothing more, until the
        // phase is done; the thread's exit then releases the binding.
        let _ = release_rx.recv();
    });

    let ipc_buf = current_ipc_buf();
    let line = b"svctest: a line to a receiver that never answers\n";

    let start = Instant::now();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    unsafe { log::write_bytes(endpoint, ipc_buf, LEVEL_INFO, line) };
    let first = start.elapsed();
    let bound = Duration::from_millis(u64::from(log::LOG_CALL_TIMEOUT_MS));
    assert!(
        first
            >= bound
                .checked_mul(9)
                .expect("log_wedged_receiver: bound overflowed")
                .checked_div(10)
                .expect("log_wedged_receiver: bound divide by zero"),
        "log_wedged_receiver: the first call returned after {first:?}, before its {bound:?} bound"
    );

    let start = Instant::now();
    for _ in 0..LATER_CALLS
    {
        // SAFETY: as above.
        unsafe { log::write_bytes(endpoint, ipc_buf, LEVEL_INFO, line) };
    }
    let later = start.elapsed();
    std::os::seraph::log!(
        "log_wedged_receiver: first={first:?} later_calls={LATER_CALLS} later={later:?}"
    );
    assert!(
        later < bound,
        "log_wedged_receiver: {LATER_CALLS} calls after a timeout took {later:?}, not under one \
         {bound:?} bound"
    );

    assert!(
        received_rx.recv_timeout(bound).is_ok(),
        "log_wedged_receiver: the receiver never received a call"
    );
    let _ = release_tx.send(());
    wedged
        .join()
        .expect("log_wedged_receiver: the receiver thread");
    syscall::cap_delete(endpoint).expect("log_wedged_receiver: deleting the endpoint");
}
