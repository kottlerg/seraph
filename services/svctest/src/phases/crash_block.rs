// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/crash_block.rs

//! A crash report reaches the log whole though the logd that took its lines
//! dies with them unwritten (`services/crashd/docs/block-format.md`
//! § Delivery).
//!
//! crashd writes a report to the logd that serves and sends the whole of it
//! again to the next one once the first has ended. The history of a logd
//! instance holds only what that instance took (`ORIGIN_LIVE`), so a complete
//! block in the next instance's history is one crashd sent again. Two ways to
//! lose it are made, on an image that stages crashd:
//!
//! - **The report of logd's own fault, its serial sink held**
//!   ([`kill_logd`], in the `logd_restart` phase, whose kill it uses). The
//!   serial driver is stopped before the kill, so nothing of the block reaches
//!   serial before crashd declines the fault and logd dies. The stop outlasts
//!   logd's stall bound (`SINK_STALL_MS`), after which logd answers a flush
//!   `FLUSHED` with the lines unwritten, so a crashd that took that answer for
//!   the block written would lose it. A child process named `logd`
//!   ([`Decoy`]) runs from before the kill until the next instance holds the
//!   block: that a process of that name was there all along must not pass for
//!   the same logd.
//! - **The report of another process, logd replaced while crashd is at it**
//!   (the `logd_crash_block` phase). logd's serial writer thread is suspended
//!   while it has nothing to write ([`hold_writer`]), so the sink is not
//!   stalled and holds its senders, and nothing of what logd takes is written. A
//!   child then faults. logd takes the head of the child's block, up to the hold
//!   window, and refuses the rest, so crashd waits with that head in no log but
//!   logd's memory. Once logd's history shows it, the phase ends logd with no
//!   report of crashd's: it binds the exception class of logd's main thread to an
//!   endpoint of its own, as a debugger does, sends the thread to an unmapped
//!   address, and declines the fault itself, so svcmgr restarts logd while
//!   crashd is at the child's report.
//!
//! Each wait on the restart ends as [`Progress`] says. crashd waits on a logd
//! that serves for at most `OWED_BOUND` after the decline
//! (`services/crashd/src/main.rs`), and gives the block up then. A phase that
//! has not seen the block's head within [`HEAD_WITHIN`] of the fault therefore
//! lets the writer run and begins again with another child, so a slow host does
//! not turn that bound into a failure.

use std::time::{Duration, Instant};

use ipc::log_flush::FlushAnswer;
use ipc::log_query::ORIGIN_LIVE;
use ipc::{IpcMessage, procmgr_labels};
use logd_codec::sink::SINK_STALL_MS;
use svctest_fixtures::CRASHD_STAGED_PATH;
use syscall_abi::{FAULT_CLASS_EXCEPTION, FAULT_LABEL, FAULT_REPLY_KILL};

use super::logd_restart::{LOGD_NAME, attach};
use super::progress::Progress;
use super::{budget, crash, logd_sinks};
use crate::bootstrap::Caps;
use crate::suspend::{Suspended, Suspender};

/// The interval at which a wait looks again.
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// The name of the child whose fault the `logd_crash_block` phase reports, its
/// `argv[0]`.
const FAULTING_NAME: &str = "svctest-crash-block";

/// The role of that child: fault.
const FAULTING_ROLE: &str = "crash-block-fault";

/// The role of the child named `logd`: run until it is destroyed.
const DECOY_ROLE: &str = "crash-block-decoy";

/// How long after the child's fault the head of its block may come into logd's
/// history for the phase to use it: half of crashd's bound on a logd that
/// serves, 5 s after the decline, which leaves the rest for the kill. A test
/// wait bound.
const HEAD_WITHIN: Duration = Duration::from_millis(2500);

/// How long a flush must stay pending behind a suspended thread for that thread
/// to be the serial writer, idle when it was suspended: past the stall bound,
/// after which a sink whose writer is in a write holds no flush.
const HELD_FOR: Duration = Duration::from_millis(SINK_STALL_MS as u64 + 200);

/// How long the phase waits for the fault it makes logd take. A test wait
/// bound.
const FAULT_WITHIN_MS: u64 = 30_000;

/// Child-mode dispatch for this module's roles ([`crate::reentry`]).
pub fn reentry_main(role: &str)
{
    match role
    {
        FAULTING_ROLE =>
        {
            // SAFETY: the read is meant to fault: address 8 lies in the first
            // page, which no process has mapped, so it reads no object.
            let _ = unsafe { std::ptr::read_volatile(std::ptr::without_provenance::<u8>(8)) };
            panic!("logd_crash_block: a read of the first page did not fault");
        }
        DECOY_ROLE => run_until_destroyed(),
        _ =>
        {}
    }
}

/// Run until procmgr destroys the process.
fn run_until_destroyed() -> !
{
    loop
    {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

/// Whether the image stages crashd, without which no block is written.
fn crashd_staged(phase: &str) -> bool
{
    super::svcmgr::recipe_staged(CRASHD_STAGED_PATH, phase)
}

/// The complete block about the process `badge` that the logd serving now took
/// itself, if its history, read for `progress`, holds one.
fn block_of(progress: &mut Progress, badge: u64) -> Option<crash_report::Block>
{
    let mut lines: Vec<(u64, String)> = Vec::new();
    let read = progress.read(|entry| {
        if entry.origin == ORIGIN_LIVE
            && let Ok(text) = core::str::from_utf8(entry.bytes)
            && text.contains(crash_report::FIELD_TAG)
        {
            lines.push((entry.seq, text.trim_end().to_string()));
        }
    });
    if !read
    {
        return None;
    }
    lines.sort_unstable();
    let log: Vec<String> = lines.into_iter().map(|(_, line)| line).collect();
    let badge = badge.to_string();
    crash_report::parse(&log.join("\n"))
        .into_iter()
        .find(|block| block.get("badge") == Some(badge.as_str()) && block.check() == Ok(()))
}

/// Whether the logd serving now took the line of a block that names the process
/// `badge`, one of the block's first, by its history, read for `progress`.
fn head_taken(progress: &mut Progress, badge: u64) -> bool
{
    let named = format!(" badge={badge}");
    let mut taken = false;
    progress.read(|entry| {
        taken |= entry.origin == ORIGIN_LIVE
            && core::str::from_utf8(entry.bytes).is_ok_and(|text| {
                text.contains(crash_report::FIELD_TAG) && text.trim_end().ends_with(&named)
            });
    });
    taken
}

/// Wait until the logd that serves has taken the whole block about `badge`
/// itself.
fn await_block(query: u64, badge: u64, phase: &str)
{
    let mut progress = Progress::new(query);
    while block_of(&mut progress, badge).is_none()
    {
        if let Some(why) = progress.ended()
        {
            panic!(
                "{phase}: logd's next instance holds no complete crash report about process \
                 {badge:#x}, whose lines the last one took and died with: {why}"
            );
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Wait until procmgr no longer lists `process`.
fn await_unlisted(caps: &Caps, process: u64, phase: &str)
{
    let progress = Progress::new(caps.logd_query);
    while crash::find_listed(caps.debug_authority, |badge, _| badge == process).is_some()
    {
        if let Some(why) = progress.ended()
        {
            panic!("{phase}: LIST_PROCESSES still lists the killed logd: {why}");
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Create `svctest <role>` with `name` as its `argv[0]`, which procmgr lists it
/// by: its process handle and badge. It is not started.
fn create_named(authority: u64, name: &str, role: &str, phase: &str) -> (u64, u64)
{
    let before = crash::badges_named(authority, name.as_bytes());
    let reply = budget::try_create_named(name, role, 0, None, None, None, phase);
    let &[process, thread] = reply.caps()
    else
    {
        panic!(
            "{phase}: creating the {role} child replied {:#x} with {} caps",
            reply.label,
            reply.caps().len()
        )
    };
    let _ = syscall::cap_delete(thread);
    let badge = crash::badges_named(authority, name.as_bytes())
        .into_iter()
        .find(|badge| !before.contains(badge))
        .unwrap_or_else(|| panic!("{phase}: LIST_PROCESSES lists no new {name}"));
    (process, badge)
}

/// A running child process named `logd`, until [`Decoy::end`].
struct Decoy
{
    process: u64,
}

impl Decoy
{
    fn start(authority: u64, phase: &str) -> Self
    {
        let name = core::str::from_utf8(LOGD_NAME).expect("logd's name is text");
        let (process, _) = create_named(authority, name, DECOY_ROLE, phase);
        budget::start(process, DECOY_ROLE);
        Self { process }
    }

    fn end(self)
    {
        budget::destroy_reclaimed(self.process, DECOY_ROLE);
        let _ = syscall::cap_delete(self.process);
    }
}

/// The `logd_restart` phase's kill of logd, the process `killed`: with its
/// serial sink held and another process named `logd` running, wait for the
/// next instance to hold the whole report of it (see the module
/// documentation). Whether the report was checked, which it is on an image that
/// stages crashd. Writes no log line after the kill, as that phase requires
/// until its own first one.
pub(super) fn kill_logd(caps: &Caps, killed: u64, phase: &str) -> bool
{
    let authority = caps.debug_authority;
    if !crashd_staged(phase)
    {
        super::logd_restart::kill(authority, killed, phase);
        return false;
    }
    let decoy = Decoy::start(authority, phase);
    logd_sinks::flush_while_running(caps, phase, logd_sinks::FLUSH_TIMEOUT)
        .unwrap_or_else(|e| panic!("{e}"));
    let (serial, threads) = logd_sinks::attach_serial(authority);
    let stopped = logd_sinks::stop(&threads, "serial");
    super::logd_restart::kill(authority, killed, phase);
    await_unlisted(caps, killed, phase);
    drop(stopped);
    logd_sinks::detach(authority, serial, threads, "serial");
    await_block(caps.logd_query, killed, phase);
    decoy.end();
    true
}

/// See the module documentation.
pub(super) fn logd_crash_block_phase(caps: &Caps)
{
    let phase = "logd_crash_block";
    let authority = caps.debug_authority;
    assert_ne!(authority, 0, "{phase}: no debug authority");
    assert_ne!(caps.logd_query, 0, "{phase}: no logd.query seed");
    assert_ne!(caps.logd_flush, 0, "{phase}: no logd.flush seed");
    assert_ne!(caps.logd_control, 0, "{phase}: no logd.control seed");
    if !crashd_staged(phase)
    {
        std::os::seraph::log!("{phase}: skipped: no crashd");
        return;
    }
    let logd = crash::badge_named(authority, LOGD_NAME)
        .unwrap_or_else(|| panic!("{phase}: LIST_PROCESSES lists no logd"));
    let (threads, _) = attach(authority, logd, phase);
    let main = *threads
        .first()
        .unwrap_or_else(|| panic!("{phase}: the attach returned no main thread"));
    let fault = LogdFault::bind(main, phase);

    let mut progress = Progress::new(caps.logd_query);
    let (held, faulted, child, badge) = loop
    {
        let held = hold_writer(caps, &threads, phase);
        let (child, badge) = create_named(authority, FAULTING_NAME, FAULTING_ROLE, phase);
        let faulted = Instant::now();
        budget::start(child, FAULTING_ROLE);
        let mut taken = false;
        while !taken && faulted.elapsed() < HEAD_WITHIN
        {
            taken = head_taken(&mut progress, badge);
            std::thread::sleep(Duration::from_millis(1));
        }
        if taken
        {
            break (held, faulted, child, badge);
        }
        drop(held);
        end_faulted(child);
        if let Some(why) = progress.ended()
        {
            panic!(
                "{phase}: logd took no line of the crash report within {HEAD_WITHIN:?} of the \
                 fault: {why}"
            );
        }
    };
    fault.kill(main, phase);
    let within = faulted.elapsed();
    await_unlisted(caps, logd, phase);
    drop(held);
    for cap in threads
    {
        let _ = syscall::cap_delete(cap);
    }
    await_block(caps.logd_query, badge, phase);
    end_faulted(child);
    super::logd_restart::await_restart(caps.logd_query, authority, logd, phase);
    std::os::seraph::log!(
        "{phase}: logd died {} ms after a fault, with the report's head unwritten, and its next \
         instance took the report whole",
        within.as_millis()
    );
}

/// Wait for the faulted child `child` to die, and destroy it.
fn end_faulted(child: u64)
{
    let _ = budget::finish(child, FAULTING_ROLE);
    let _ = syscall::cap_delete(child);
}

/// Suspend logd's serial writer, one of the `threads` of its attach, while it
/// has nothing to write. Which of them it is shows in the flush barrier: with
/// the writer suspended between two writes, the sink is served and behind, so
/// a flush stays pending past the stall bound ([`HELD_FOR`]), and with any
/// other thread suspended the sink writes on, or logd answers nothing. A writer
/// suspended within a write stalls its sink, and is tried again.
fn hold_writer(caps: &Caps, threads: &[u64], phase: &str) -> Suspended
{
    let mut progress = Progress::new(caps.logd_query);
    loop
    {
        for &thread in threads.iter().skip(1)
        {
            logd_sinks::flush_while_running(caps, phase, logd_sinks::FLUSH_TIMEOUT)
                .unwrap_or_else(|e| panic!("{e}"));
            let held = Suspended::new(&[thread], phase);
            if flush_stays_pending(caps.logd_flush)
            {
                return held;
            }
        }
        progress.look();
        if let Some(why) = progress.ended()
        {
            panic!("{phase}: no thread of logd's holds a flush while it is suspended: {why}");
        }
    }
}

/// Whether a flush asked now, behind a line svctest logs, stays pending for
/// [`HELD_FOR`].
fn flush_stays_pending(flush: u64) -> bool
{
    let start = Instant::now();
    if !matches!(
        logd_sinks::send_taken(
            b"logd_crash_block: a line for the held serial writer",
            ipc::stream_labels::LEVEL_INFO,
            "serial writer held",
            0,
        ),
        Ok(())
    )
    {
        return false;
    }
    let mut token = None;
    while start.elapsed() < HELD_FOR
    {
        match logd_sinks::flush_answer(flush, token)
        {
            Ok(FlushAnswer::Pending { token: given, .. }) => token = (given != 0).then_some(given),
            Ok(FlushAnswer::Flushed { .. } | FlushAnswer::Gone) | Err(_) => return false,
        }
        std::thread::sleep(POLL_INTERVAL);
    }
    true
}

/// The exception class of logd's main thread bound to an endpoint of
/// svctest's, so svctest declines the thread's next fault and crashd writes no
/// report of it.
struct LogdFault
{
    endpoint: u64,
    send: u64,
}

impl LogdFault
{
    fn bind(main: u64, phase: &str) -> Self
    {
        let endpoint = std::os::seraph::create_endpoint()
            .unwrap_or_else(|| panic!("{phase}: a debugger endpoint"));
        let badge = ipc::badge::Badge::with_identity_bits(
            procmgr_labels::DEBUGGER_BINDING,
            ipc::badge::Rights::NONE,
            1,
        );
        let send = syscall::cap_derive_badge(endpoint, syscall::RIGHTS_EP_SEND, badge.raw())
            .unwrap_or_else(|e| panic!("{phase}: a debugger SEND ({e})"));
        syscall::thread_set_fault_handler(main, send, FAULT_CLASS_EXCEPTION)
            .unwrap_or_else(|e| panic!("{phase}: binding logd's main thread ({e})"));
        Self { endpoint, send }
    }

    /// Send `main` to an address nothing maps, and decline its fault, of
    /// which logd dies.
    fn kill(self, main: u64, phase: &str)
    {
        Suspender::new(phase).fault(main, phase);
        let ipc_buf = std::os::seraph::current_ipc_buf();
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        let msg = unsafe { ipc::ipc_recv_timeout(self.endpoint, ipc_buf, FAULT_WITHIN_MS) }
            .unwrap_or_else(|e| panic!("{phase}: no fault of logd's main thread ({e})"));
        assert_eq!(msg.label, FAULT_LABEL, "{phase}: not a fault message");
        // SAFETY: as above.
        unsafe { ipc::ipc_reply(&IpcMessage::new(FAULT_REPLY_KILL), ipc_buf) }
            .unwrap_or_else(|e| panic!("{phase}: declining logd's fault ({e})"));
        let _ = syscall::cap_delete(self.send);
        let _ = syscall::cap_delete(self.endpoint);
    }
}
