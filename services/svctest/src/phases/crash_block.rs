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
//! block in the next instance's history is one crashd sent again. Three ways to
//! lose it are made, on an image that stages crashd:
//!
//! - **The report of logd's own fault, memory critical** ([`await_report`], of
//!   the `logd_reserve` phase's kill). The phase sees, while memory is critical,
//!   how long procmgr lists the killed logd and when the next one first answers,
//!   and asks for the block only once the level has fallen, since that allocates.
//!   It also faults another process after logd, whose block crashd writes after
//!   logd's: an id that a block's line gives another process is never taken for
//!   that of logd's.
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
//! Each wait on the restart ends as [`Progress`] says. crashd's own bounds are
//! times (`services/crashd/src/main.rs`), so on a slow host it may give a block
//! up, as it documents, and that is no failure of what is tested. The phases
//! tell that apart from a block lost otherwise by when each step was made after
//! the fault:
//!
//! - crashd waits for procmgr's teardown of the declined process for
//!   `TEARDOWN_BOUND`, 1 s. A logd that dies of its own fault answers until its
//!   threads are stopped, and with its sink stalled it answers a flush
//!   `FLUSHED`, so past that bound crashd may take the block for written and
//!   sends nothing again. In `logd_reserve` and `logd_restart`, a block missing
//!   with no cut line is not checked when procmgr listed the killed logd for
//!   [`TORN_DOWN_WITHIN`] or more after its main thread ended, which the phase
//!   sees through its cap of the thread: that logd may have taken the kernel's
//!   line of the decline too, and the next one then never holds it.
//! - crashd waits on a logd that serves for `OWED_BOUND`, 5 s, after the
//!   decline. `logd_crash_block` that has not seen the block's head within
//!   [`HEAD_WITHIN`] of the fault lets the writer run, waits until logd has the
//!   whole block of that child, and begins again with another: crashd sends the
//!   rest of a block after the decline, and the next hold of the writer would
//!   stop it. When crashd gave that block up instead, its cut line stamped
//!   [`OWED_FOR`] after the fault or later, the host is too slow for the check,
//!   and the phase ends there, with that block the one it did not check. When
//!   logd was dead only [`OWED_FOR`] after the fault or later, crashd may have
//!   given the block up before, and a missing block is not checked.
//! - crashd sends a block again for `AGAIN_BOUND`, 10 s, after the decline,
//!   logd's restart included, and then logs what it gives up, the block's cut
//!   line. A block missing from a next instance that first answered within
//!   [`SERVED_WITHIN`] of the fault fails the phase, with a cut line or without:
//!   crashd had half its bound left, or more, for some fifty lines. From one that
//!   answered later, so also from one that answered just inside crashd's bound,
//!   the block is not checked once the history holds its cut line, stamped
//!   [`AGAIN_FOR`] after the fault or later, so a crashd that gives up early
//!   still fails the phase; and without that line it fails too. From one that
//!   first answered later than [`AGAIN_FOR`] and took no line of the block it is
//!   not checked, cut line or not: crashd gives that line 2 s, after which it is
//!   lost with no logd to take it. So a crashd that sends no block again is not
//!   caught on a host where logd's restart passes [`AGAIN_FOR`].
//!
//! A whole block is the check made, however late it comes: a phase goes by the
//! time alone only once crashd can send none any more, [`DELIVERS_FOR`] after the
//! fault, and only when the next instance holds no line of the block. A line there
//! shows that crashd did send the block again. It is then required whole, or cut
//! by crashd's line as above. A phase that has not checked the block logs that,
//! with the block's id and the time, and goes on. The lines crashd sent before it
//! gave a block up are in the log, so the host's check of the log's blocks
//! (`xtask/src/crash_check.rs`) reads that line, and accepts the block of its id
//! without its last lines.

use std::time::{Duration, Instant};

use ipc::log_flush::FlushAnswer;
use ipc::log_query::ORIGIN_LIVE;
use ipc::{IpcMessage, procmgr_labels};
use logd_codec::sink::SINK_STALL_MS;
use svctest_fixtures::CRASHD_STAGED_PATH;
use syscall_abi::{
    CAP_INFO_THREAD_STATE, FAULT_CLASS_EXCEPTION, FAULT_LABEL, FAULT_REPLY_KILL,
    THREAD_STATE_EXITED,
};

use super::logd_restart::{LOGD_NAME, attach};
use super::oom::elapsed_us;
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

/// crashd's `OWED_BOUND`, which begins at the decline and so ends no sooner than
/// this after the fault.
const OWED_FOR: Duration = Duration::from_secs(5);

/// crashd's `AGAIN_BOUND`, which begins and ends so too: a cut line of a block
/// sent again is stamped no sooner after the fault.
const AGAIN_FOR: Duration = Duration::from_secs(10);

/// How long after the fault crashd sends a block's lines at the most: 2 s for
/// the report before the decline, 1 s for the teardown after it, and
/// [`AGAIN_FOR`] (`FAULT_BOUND`, `TEARDOWN_BOUND`, `AGAIN_BOUND`).
const DELIVERS_FOR: Duration = Duration::from_secs(13);

/// How long after the fault the next logd instance may first answer for the
/// block to be required of it: half of [`AGAIN_FOR`], which leaves the rest for
/// the block's lines. A test wait bound.
const SERVED_WITHIN: Duration = Duration::from_secs(5);

/// How long after its main thread ended the killed logd may be listed for the
/// block to be required of the next one: half of crashd's `TEARDOWN_BOUND`, 1 s,
/// and not all of it. crashd's wait begins at its decline, and the thread ends
/// only once it has run after that, so crashd's bound may have passed when the
/// time measured here is still short of it. A test wait bound.
const TORN_DOWN_WITHIN: Duration = Duration::from_millis(500);

/// What the kernel's line of a fault crashd declined holds before the block's
/// id, in hexadecimal.
const DECLINED_TAG: &str = "handler declined, reason=0x";

/// What a phase logs of the report of logd's fault on an image without crashd.
const NO_CRASHD: &str = "is not checked: no crashd";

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

/// A fault crashd reports: the process, when it was made to fault, and what is
/// known of its block and its decline.
struct Reported
{
    badge: u64,
    /// Microseconds since boot, no later than the fault.
    at_us: u64,
    /// The block's id, once a line of the block named the process.
    id: Option<String>,
    /// The id of the first fault since that the kernel logged as declined by
    /// crashd, or, when the last logd died with that line, of the first block
    /// crashd logged as cut: of those whose block names no other process.
    first_id: Option<String>,
    /// How long the process was listed after its main thread ended, when it is
    /// the logd that took the block.
    listed_for: Option<Duration>,
    /// How long after the fault logd's next instance first answered, when the
    /// phase saw that before it asked for the block.
    answered: Option<Duration>,
    /// How long after the fault the logd that took the block's head was dead,
    /// when the fault was not its own.
    logd_dead: Option<Duration>,
}

impl Reported
{
    fn new(badge: u64) -> Self
    {
        Self {
            badge,
            at_us: elapsed_us(),
            id: None,
            first_id: None,
            listed_for: None,
            answered: None,
            logd_dead: None,
        }
    }

    /// The time from the fault to `us`, microseconds since boot.
    fn until(&self, us: u64) -> Duration
    {
        Duration::from_micros(us.saturating_sub(self.at_us))
    }

    /// The time since the fault.
    fn elapsed(&self) -> Duration
    {
        self.until(elapsed_us())
    }

    /// The block's id, when known: that of a block whose lines name the process,
    /// or that of the first fault since.
    fn block_id(&self) -> Option<&str>
    {
        self.id.as_deref().or(self.first_id.as_deref())
    }

    /// What a phase logs of a block it did not check, for the reason `why`. The
    /// host's check of the log's blocks reads the id.
    fn unchecked(&self, why: &str) -> String
    {
        let id = self.block_id().unwrap_or("unknown");
        format!("is {}{id}: {why}", crash_report::UNCHECKED_TAG)
    }

    /// Keep the block's id when `line`, one of a block's, names the process, and
    /// whether it does.
    fn named_in(&mut self, line: &str) -> bool
    {
        let named = block_badge(line).filter(|(_, badge)| *badge == self.badge.to_string());
        if let Some((id, _)) = named
        {
            self.id = Some(id.to_string());
        }
        named.is_some()
    }
}

/// The block id and the badge of `line`, when it is a block's line that names
/// the process.
fn block_badge(line: &str) -> Option<(&str, &str)>
{
    let (_, field) = line.split_once(crash_report::FIELD_TAG)?;
    let (id, field) = field.trim_end().strip_prefix(" id=")?.split_once(' ')?;
    Some((id, field.strip_prefix("badge=")?))
}

/// What the history of the logd that serves shows of a block.
struct Seen
{
    /// It took the complete block itself.
    whole: bool,
    /// It took a line of the block itself.
    taken: bool,
    /// How long after the fault crashd logged the block's cut line.
    cut: Option<Duration>,
}

/// What the logd serving now holds of the block of `fault`, by its history,
/// read for `progress`; `None` when no logd answered the read in full.
fn look_for(progress: &mut Progress, fault: &mut Reported) -> Option<Seen>
{
    let mut lines: Vec<(u64, String)> = Vec::new();
    let mut declines: Vec<(u64, String)> = Vec::new();
    let mut cuts: Vec<(u64, String)> = Vec::new();
    let read = progress.read(|entry| {
        let Ok(text) = core::str::from_utf8(entry.bytes)
        else
        {
            return;
        };
        let text = text.trim_end();
        if entry.origin == ORIGIN_LIVE && text.contains(crash_report::FIELD_TAG)
        {
            lines.push((entry.seq, text.to_string()));
        }
        else if entry.us >= fault.at_us
            && let Some((_, id)) = text.split_once(DECLINED_TAG)
        {
            // The kernel writes the id without leading zeroes.
            declines.push((entry.us, format!("{id:0>16}")));
        }
        else if entry.us >= fault.at_us
            && let Some((_, line)) = text.split_once("report id=")
            && let Some((id, _)) = line.split_once(" cut: ")
        {
            cuts.push((entry.us, id.to_string()));
        }
    });
    if !read
    {
        return None;
    }
    lines.sort_unstable();
    for (_, line) in &lines
    {
        fault.named_in(line);
    }
    declines.sort_unstable();
    cuts.sort_unstable();
    let badge = fault.badge.to_string();
    // Another process can fault after this one, and the last logd can have died
    // with the line of this one's decline.
    let may_be_ours = |id: &String| {
        !lines
            .iter()
            .filter_map(|(_, line)| block_badge(line))
            .any(|(named, other)| named == id && other != badge)
    };
    let first = |of: &[(u64, String)]| {
        of.iter()
            .map(|(_, id)| id)
            .find(|id| may_be_ours(id))
            .cloned()
    };
    fault.first_id = first(&declines)
        .or(fault.first_id.take().filter(may_be_ours))
        .or_else(|| first(&cuts));
    let cut = fault.block_id().and_then(|cut| {
        cuts.iter()
            .find(|(_, id)| id == cut)
            .map(|&(us, _)| fault.until(us))
    });
    // With no id known, any block's line is taken for one of this block's.
    let id = fault.block_id().unwrap_or_default();
    let ours = [
        crash_report::BEGIN_TAG,
        crash_report::FIELD_TAG,
        crash_report::END_TAG,
    ]
    .map(|tag| format!("{tag} id={id}"));
    let taken = lines
        .iter()
        .any(|(_, line)| ours.iter().any(|start| line.contains(start)));
    let log: Vec<String> = lines.into_iter().map(|(_, line)| line).collect();
    let whole = crash_report::parse(&log.join("\n"))
        .iter()
        .any(|block| block.get("badge") == Some(badge.as_str()) && block.check() == Ok(()));
    Some(Seen { whole, taken, cut })
}

/// Whether the logd serving now took the line of a block that names the process
/// of `fault`, one of the block's first, by its history, read for `progress`.
fn head_taken(progress: &mut Progress, fault: &mut Reported) -> bool
{
    let mut taken = false;
    progress.read(|entry| {
        taken |= entry.origin == ORIGIN_LIVE
            && core::str::from_utf8(entry.bytes).is_ok_and(|text| fault.named_in(text));
    });
    taken
}

/// Wait until the logd that serves has taken the whole block of `fault` itself,
/// or it shows that crashd's bound was too short for the restart (see the
/// module documentation). What came of the block, as the phase logs it.
fn await_block(query: u64, fault: &mut Reported, phase: &str) -> String
{
    let mut progress = Progress::new(query);
    let mut served = fault.answered;
    let mut cut: Option<Duration> = None;
    let mut taken = false;
    loop
    {
        let asked = fault.elapsed();
        if let Some(seen) = look_for(&mut progress, fault)
        {
            if seen.whole
            {
                return "reached logd's next instance whole".to_string();
            }
            let after = *served.get_or_insert_with(|| fault.elapsed());
            cut = seen.cut;
            taken = seen.taken;
            if let Some(cut) = cut
                && after > SERVED_WITHIN
                && cut >= AGAIN_FOR
            {
                return fault.unchecked(&format!(
                    "logd's next instance first answered {} ms after the fault, and crashd gave \
                     the report up at {} ms, its bound past",
                    after.as_millis(),
                    cut.as_millis()
                ));
            }
            // A line there shows that crashd sent the block again.
            let silent = asked >= DELIVERS_FOR && !taken;
            if silent && after > AGAIN_FOR
            {
                return fault.unchecked(&format!(
                    "logd's next instance first answered {} ms after the fault, past crashd's \
                     bound",
                    after.as_millis()
                ));
            }
            if silent
                && let Some(dead) = fault.logd_dead
                && dead >= OWED_FOR
            {
                return fault.unchecked(&format!(
                    "logd was dead only {} ms after the fault, when crashd may have given the \
                     report up",
                    dead.as_millis()
                ));
            }
            if silent
                && cut.is_none()
                && let Some(listed) = fault.listed_for
                && listed >= TORN_DOWN_WITHIN
            {
                return fault.unchecked(&format!(
                    "logd was listed for {} ms after its main thread ended, when crashd may have \
                     taken the report for written",
                    listed.as_millis()
                ));
            }
        }
        if let Some(why) = progress.ended()
        {
            panic!(
                "{phase}: logd's next instance holds no complete crash report about process \
                 {:#x}; times after the fault: its first answer {served:?}, crashd's cut line \
                 {cut:?}; the killed logd was listed for {:?} after its end; the next one took \
                 lines of the report: {taken}: {why}",
                fault.badge, fault.listed_for
            );
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Wait until the logd that serves has the whole block of `fault`, whose child
/// the phase gives up, or crashd has logged it as cut with its bound past: what
/// the phase then logs of it (see the module documentation), `None` for a whole
/// one.
fn await_given_up(query: u64, fault: &mut Reported, phase: &str) -> Option<String>
{
    let mut progress = Progress::new(query);
    loop
    {
        if let Some(seen) = look_for(&mut progress, fault)
        {
            if seen.whole
            {
                return None;
            }
            if let Some(cut) = seen.cut
            {
                assert!(
                    cut >= OWED_FOR,
                    "{phase}: crashd gave the crash report about process {:#x} up {} ms after \
                     the fault, before its bound on a logd that serves",
                    fault.badge,
                    cut.as_millis()
                );
                return Some(fault.unchecked(&format!(
                    "logd had not taken its head {} ms after the fault, and crashd gave the \
                     report up at {} ms, its bound past",
                    HEAD_WITHIN.as_millis(),
                    cut.as_millis()
                )));
            }
        }
        if let Some(why) = progress.ended()
        {
            panic!(
                "{phase}: logd holds neither the complete crash report about process {:#x} nor \
                 crashd's line that it is cut: {why}",
                fault.badge
            );
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Whether the thread of the cap `thread` has not ended. procmgr's teardown
/// revokes the cap of an attach, which reads as ended too.
pub(super) fn runs(thread: u64) -> bool
{
    syscall::cap_info(thread, CAP_INFO_THREAD_STATE)
        .is_ok_and(|packed| packed >> 32 != u64::from(THREAD_STATE_EXITED))
}

/// Wait until procmgr no longer lists `process`, with `each` called before each
/// look.
fn await_unlisted(caps: &Caps, process: u64, phase: &str, mut each: impl FnMut())
{
    let progress = Progress::new(caps.logd_query);
    loop
    {
        each();
        if crash::find_listed(caps.debug_authority, |badge, _| badge == process).is_none()
        {
            return;
        }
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
/// documentation). The time of the kill, in microseconds since boot, and what
/// came of the report, as the phase logs it. Writes no log line after the kill,
/// as that phase requires until its own first one.
pub(super) fn kill_logd(caps: &Caps, killed: u64, phase: &str) -> (u64, String)
{
    let authority = caps.debug_authority;
    if !crashd_staged(phase)
    {
        let killed_us = elapsed_us();
        super::logd_restart::kill(authority, killed, phase);
        return (killed_us, NO_CRASHD.to_string());
    }
    let decoy = Decoy::start(authority, phase);
    logd_sinks::flush_while_running(caps, phase, logd_sinks::FLUSH_TIMEOUT)
        .unwrap_or_else(|e| panic!("{e}"));
    let (serial, threads) = logd_sinks::attach_serial(authority);
    let stopped = logd_sinks::stop(&threads, "serial");
    let (attached, _) = attach(authority, killed, phase);
    let main = *attached
        .first()
        .unwrap_or_else(|| panic!("{phase}: the attach returned no main thread"));
    let suspender = Suspender::new(phase);
    let mut fault = Reported::new(killed);
    suspender.fault(main, phase);
    let mut ran = Instant::now();
    await_unlisted(caps, killed, phase, || {
        let now = Instant::now();
        if runs(main)
        {
            ran = now;
        }
    });
    fault.listed_for = Some(ran.elapsed());
    for cap in attached
    {
        let _ = syscall::cap_delete(cap);
    }
    drop(stopped);
    logd_sinks::detach(authority, serial, threads, "serial");
    let came = await_block(caps.logd_query, &mut fault, phase);
    decoy.end();
    (fault.at_us, came)
}

/// What the `logd_reserve` phase saw of its kill of logd while memory was
/// critical, where it may not allocate or log.
pub(super) struct Killed
{
    /// The killed logd's badge.
    pub badge: u64,
    /// Microseconds since boot, no later than the fault.
    pub at_us: u64,
    /// How long that logd was listed after its main thread ended, when a walk
    /// no longer listed it.
    pub listed_for: Option<Duration>,
    /// When the next instance first answered a read, in microseconds since boot.
    pub answered_us: Option<u64>,
}

/// Wait for logd's next instance to hold the whole report of `killed`, or to
/// show that crashd's bound was too short for the restart (see the module
/// documentation). What came of the report, as the phase logs it.
pub(super) fn await_report(query: u64, killed: &Killed, phase: &str) -> String
{
    if !crashd_staged(phase)
    {
        return NO_CRASHD.to_string();
    }
    let mut fault = Reported::new(killed.badge);
    fault.at_us = killed.at_us;
    fault.listed_for = killed.listed_for;
    fault.answered = killed.answered_us.map(|us| fault.until(us));
    await_block(query, &mut fault, phase)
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
    let mut progress = Progress::new(caps.logd_query);
    // The writer, once the first hold has found it: a later one would else stop
    // logd's other threads in turn while crashd may be at a report.
    let mut writer = None;
    let (held, mut fault, child) = loop
    {
        let (held, found) = match writer
        {
            None => hold_writer(caps, threads.get(1..).unwrap_or_default(), phase),
            Some(writer) => hold_writer(caps, &[writer], phase),
        };
        writer = Some(found);
        let (child, badge) = create_named(authority, FAULTING_NAME, FAULTING_ROLE, phase);
        let mut fault = Reported::new(badge);
        budget::start(child, FAULTING_ROLE);
        let mut taken = false;
        while !taken && fault.elapsed() < HEAD_WITHIN
        {
            taken = head_taken(&mut progress, &mut fault);
            std::thread::sleep(Duration::from_millis(1));
        }
        if taken
        {
            break (held, fault, child);
        }
        drop(held);
        let cut = await_given_up(caps.logd_query, &mut fault, phase);
        end_faulted(child);
        if let Some(cut) = cut
        {
            super::logd_restart::detach(authority, logd, threads, phase);
            std::os::seraph::log!("{phase}: the report of a child's fault {cut}");
            return;
        }
        if let Some(why) = progress.ended()
        {
            panic!(
                "{phase}: logd took no line of the crash report within {HEAD_WITHIN:?} of the \
                 fault: {why}"
            );
        }
    };
    LogdFault::bind(main, phase).kill(main, phase);
    await_unlisted(caps, logd, phase, || ());
    let dead = fault.elapsed();
    fault.logd_dead = Some(dead);
    drop(held);
    for cap in threads
    {
        let _ = syscall::cap_delete(cap);
    }
    let came = await_block(caps.logd_query, &mut fault, phase);
    end_faulted(child);
    super::logd_restart::await_restart(caps.logd_query, authority, logd, phase);
    std::os::seraph::log!(
        "{phase}: logd was dead {} ms after a fault, with the report's head unwritten; the report \
         {came}",
        dead.as_millis()
    );
}

/// Wait for the faulted child `child` to die, and destroy it.
fn end_faulted(child: u64)
{
    let _ = budget::finish(child, FAULTING_ROLE);
    let _ = syscall::cap_delete(child);
}

/// Suspend logd's serial writer, one of `threads`, caps of its attach, while it
/// has nothing to write, and return it with its cap. Which of them it is shows
/// in the flush barrier: with the writer suspended between two writes, the sink
/// is served and behind, so a flush stays pending past the stall bound
/// ([`HELD_FOR`]), and with any other thread suspended the sink writes on, or
/// logd answers nothing. A writer suspended within a write stalls its sink, and
/// is tried again.
fn hold_writer(caps: &Caps, threads: &[u64], phase: &str) -> (Suspended, u64)
{
    let mut progress = Progress::new(caps.logd_query);
    loop
    {
        for &thread in threads
        {
            logd_sinks::flush_while_running(caps, phase, logd_sinks::FLUSH_TIMEOUT)
                .unwrap_or_else(|e| panic!("{e}"));
            let held = Suspended::new(&[thread], phase);
            if flush_stays_pending(caps.logd_flush)
            {
                return (held, thread);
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
