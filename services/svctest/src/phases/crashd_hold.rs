// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/crashd_hold.rs

//! The crash service's hold of a fault memmgr declined for want of memory
//! (services/crashd/docs/operation.md § Hold), driven through the `oom-` modes
//! of `/system/tests/fixtures/programs/crashme`.
//!
//! `crashd_oom_hold` fills memory down to the growth floor and has a fixture's
//! write held: memory given back within the stall resumes it ([`check_resume`]),
//! and a stall that passes first ends it as memmgr's own decline would: a
//! crash report for a process with no exception handler of its own
//! ([`check_reported`]), the process's own handler for one that has it, and a
//! failed syscall for a kernel copy's fault ([`check_handed_on`]).
//!
//! `crashd_hold_share` has one process fill every slot of the hold and checks
//! that another process's fault is held all the same.
//!
//! `crashd_hold_forged` has a process give the crash service a fault that
//! carries memmgr's decline code though memmgr never saw it, and checks that the
//! crash service reports it and holds nothing.

use std::io::{BufRead, BufReader, Write};
use std::ops::Range;
use std::process::{Child, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use super::crashd::{cores, is_fault_exit};
use super::procmgr::{logd_history_each, logd_newest_seq};
use super::progress::Progress;
use super::session_servers::ServersUp;
use crate::bootstrap::Caps;
use crate::runner::Phase;

/// The hold phases, which the phase order places after the swap phases
/// (`super::all`).
pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "crashd_oom_hold",
            run: oom_hold_phase,
        },
        Phase {
            name: "crashd_hold_share",
            run: hold_share_phase,
        },
        Phase {
            name: "crashd_hold_forged",
            run: hold_forged_phase,
        },
    ]
}

/// The fixture.
const CRASHME: &str = "/system/tests/fixtures/programs/crashme";
/// How long the filler keeps the pool full after `full` for the fault that
/// resumes: well inside the stall `crashd_stall` names.
const RESUME_FILL_MS: u64 = 1000;
/// How long a fault that resumes was held at least: half of
/// [`RESUME_FILL_MS`], the rest being the filler's tick and the phase's
/// write after `full`.
const RESUME_HELD_MIN_MS: u64 = 500;
/// How long the filler keeps the pool full in the share phase: past the
/// crowd's holds and the other process's, and inside the stall.
const SHARE_FILL_MS: u64 = 3000;
/// How long the share phase waits for the crowd to fill every slot, well
/// inside [`SHARE_FILL_MS`].
const CROWD_WAIT: Duration = Duration::from_millis(1500);
/// Attempts of the share phase at a hold of every slot: one is lost when a stop
/// oomd makes resumes the crowd's faults while the other process's arrives.
const SHARE_ATTEMPTS: u32 = 5;
/// How long the phase waits for a fixture to exit, past the stall for the
/// fixtures whose hold times out.
const OOM_WAIT: Duration = Duration::from_secs(30);
/// How often the phase reads a child's state, or logd's history, while it waits.
const POLL: Duration = Duration::from_millis(20);
/// Bytes of stack the phase touches before a window, below its frame.
const STACK_TOUCH_BYTES: usize = 16 * 1024;
/// The least a hold that timed out lasted falls short of the stall by at most
/// this, both ends of it read in whole milliseconds by two processes.
const CLOCK_SLACK_MS: u64 = 2;
/// The pages a fixture reaches: 4096, 256 chunks. No process the phase ends
/// frees memory between the filler's `full` and the writes, but memmgr goes on
/// evicting at `CRITICAL`, and once the restore headroom has reached the
/// reserve each eviction it completes frees pages above the growth floor until
/// the filler's next top-up takes them back (services/memmgr/docs/memory-pool.md
/// § Eviction). A stop oomd makes during the writes opens more: the stopped
/// process's frames, and, while the restore headroom is short of the reserve,
/// a fall of the growth floor by its swapped pages, so up to its whole
/// footprint, memhog's being its fill's 2 MiB ballast, which an eviction for a
/// short committed draw can have left swapped, and its runtime's pages. Each
/// write's fault backs a chunk, so the writes spend those pages faster than
/// the filler's tick takes them back, and outnumber them several times over,
/// so memmgr declines a write past them after the last stop too.
const TOUCH_PAGES: u64 = 4096;
/// Bytes of a page.
const PAGE_BYTES: u64 = syscall_abi::PAGE_SIZE;
/// memmgr's decline codes for want of memory (services/memmgr/docs/ipc-interface.md
/// § Kernel-origin fault message), which the crash service holds a fault for.
const MEMORY_CODES: [u64; 4] = [6, 7, 8, 11];

/// The part of the crash service's line for a fault it holds.
const HELD_LINE: &[u8] = b"fault held: ";
/// The part of its line for a hold it cut to free a slot.
const CUT_LINE: &[u8] = b"fault hold cut: slot needed";
/// The part of its line for a hold whose stall passed.
const TIMED_OUT_LINE: &[u8] = b"fault hold timed out";
/// The start of a field line of a crash report.
const CRASH_LINE: &[u8] = b"CRASH id=";

/// A crashme mode that reaches the pages of a region of its own, between its
/// `ready` and its exit.
pub(super) struct Faulter
{
    phase: String,
    mode: String,
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    line: String,
    /// The addresses it reaches. The runtime places them in an arena of a
    /// random base, so a line that names one is about this process.
    region: Range<u64>,
    /// logd's sending cap for history reads, and the newest entry before the
    /// child was spawned.
    query: u64,
    since: u64,
}

impl Faulter
{
    /// Spawn crashme with `args`, its mode first, for `phase`, and wait for its
    /// `ready`, which it prints with `pages` pages registered from the address
    /// it names and its buffers made.
    pub(super) fn start(phase: &str, query: u64, args: &[&str], pages: u64) -> Self
    {
        let mode = args.join(" ");
        let since = logd_newest_seq(query);
        let mut child = Command::new(CRASHME)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("{phase}: spawn {CRASHME} {mode}: {e:?}"));
        let mut stdin = child.stdin.take().expect("piped stdin");
        let mut stdout = BufReader::new(child.stdout.take().expect("piped stdout"));
        let mut line = String::with_capacity(256);
        stdin
            .write_all(b"start\n")
            .unwrap_or_else(|e| panic!("{phase}: write to {mode}: {e:?}"));
        stdout
            .read_line(&mut line)
            .unwrap_or_else(|e| panic!("{phase}: read {mode}: {e:?}"));
        let base = line
            .trim()
            .strip_prefix("ready region=0x")
            .and_then(|hex| u64::from_str_radix(hex, 16).ok())
            .unwrap_or_else(|| panic!("{phase}: {mode}: expected ready, read {line:?}"));
        line.clear();
        Self {
            phase: phase.to_owned(),
            mode,
            child,
            stdin,
            stdout,
            line,
            region: base..base.saturating_add(pages.saturating_mul(PAGE_BYTES)),
            query,
            since,
        }
    }

    /// Have it reach its pages. Allocates nothing.
    pub(super) fn go(&mut self)
    {
        if let Err(e) = self.stdin.write_all(b"go\n")
        {
            panic!("{}: write to {}: {e:?}", self.phase, self.mode);
        }
    }

    /// Have a mode that keeps its pages exit.
    fn end(&mut self)
    {
        if let Err(e) = self.stdin.write_all(b"end\n")
        {
            panic!("{}: write to {}: {e:?}", self.phase, self.mode);
        }
    }

    /// Lines of logd's history since the child's spawn that hold `needle` and
    /// name an address of `part` of its region. Allocates nothing.
    fn logged_in(&self, needle: &[u8], part: &Range<u64>) -> usize
    {
        let mut lines = 0usize;
        logd_history_each(self.query, None, |entry| {
            if entry.seq <= self.since
            {
                return false;
            }
            lines = lines.saturating_add(usize::from(names(entry.bytes, needle, part)));
            true
        });
        lines
    }

    /// Lines since the child's spawn that hold `needle` and name an address of
    /// its region. Allocates nothing.
    pub(super) fn logged(&self, needle: &[u8]) -> usize
    {
        self.logged_in(needle, &self.region)
    }

    /// Whether [`Self::logged`] counts a line, read until it does or for
    /// `bound`. Allocates nothing.
    fn await_logged(&self, needle: &[u8], bound: Duration) -> bool
    {
        let start = Instant::now();
        loop
        {
            if self.logged(needle) > 0
            {
                return true;
            }
            if start.elapsed() > bound
            {
                return false;
            }
            std::thread::sleep(POLL);
        }
    }

    /// Wait for a line [`Self::logged`] counts, which the crash service logs
    /// after its reply: the reason once [`Progress`] ends the wait first. A
    /// failed read is read again.
    fn await_line(&self, needle: &[u8]) -> Result<(), String>
    {
        Progress::new(self.query).until(POLL, |progress| {
            let mut held = false;
            progress.read(|entry| {
                held |= entry.seq > self.since && names(entry.bytes, needle, &self.region);
            });
            held.then_some(())
        })
    }

    /// Whether each of `threads` equal parts of the region has a fault the crash
    /// service logged held, read until each has or for [`CROWD_WAIT`].
    /// Allocates nothing.
    fn await_each_held(&self, threads: u64) -> bool
    {
        let bytes = self.region.end.saturating_sub(self.region.start);
        let part = bytes.checked_div(threads).unwrap_or(bytes);
        let start = Instant::now();
        loop
        {
            let held = (0..threads).all(|n| {
                let from = self.region.start.saturating_add(n.saturating_mul(part));
                self.logged_in(HELD_LINE, &(from..from.saturating_add(part))) > 0
            });
            if held || start.elapsed() > CROWD_WAIT
            {
                return held;
            }
            std::thread::sleep(POLL);
        }
    }

    /// Whether the child has exited, and how.
    pub(super) fn exited(&mut self) -> Option<ExitStatus>
    {
        self.child.try_wait().expect("try_wait")
    }

    /// Wait for the child's exit up to `bound`, killing it and failing past
    /// that, and read the line it printed after its `ready`.
    pub(super) fn finish(&mut self, bound: Duration) -> ExitStatus
    {
        let status = wait_within(&mut self.child, &self.phase, &self.mode, bound);
        let _ = self.stdout.read_line(&mut self.line);
        status
    }

    /// The line the child printed after its `ready`, as [`Self::finish`] read
    /// it.
    pub(super) fn line(&self) -> &str
    {
        self.line.trim()
    }

    /// The milliseconds the child's line gives after `held_ms=`, when the line
    /// starts with `what`.
    pub(super) fn held_ms(&self, what: &str) -> Option<u64>
    {
        self.line()
            .strip_prefix(what)?
            .rsplit_once("held_ms=")?
            .1
            .parse()
            .ok()
    }

    /// End the child whatever it is at.
    fn discard(mut self)
    {
        let _ = self.child.kill();
        let _ = self.finish(OOM_WAIT);
    }
}

/// Whether `haystack` holds `needle`.
fn contains(haystack: &[u8], needle: &[u8]) -> bool
{
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Whether the line `bytes` holds `needle` and names an address in `part`.
fn names(bytes: &[u8], needle: &[u8], part: &Range<u64>) -> bool
{
    contains(bytes, needle) && address_of(bytes).is_some_and(|addr| part.contains(&addr))
}

/// The address the line `bytes` gives after ` addr=0x`.
fn address_of(bytes: &[u8]) -> Option<u64>
{
    const KEY: &[u8] = b" addr=0x";
    let at = bytes.windows(KEY.len()).position(|w| w == KEY)?;
    let hex = bytes.get(at.checked_add(KEY.len())?..)?;
    let end = hex
        .iter()
        .position(|b| !b.is_ascii_hexdigit())
        .unwrap_or(hex.len());
    u64::from_str_radix(core::str::from_utf8(hex.get(..end)?).ok()?, 16).ok()
}

/// Start `crashme oom-fill <hold_ms>` for `phase`, with the boot servers up,
/// and wait for its `full`: the pool is then full down to the growth floor, and memmgr declines a demand
/// fault of any process outside it.
#[expect(
    clippy::zombie_processes,
    reason = "the child is returned at `full`, and the caller waits on it (`wait_within`)"
)]
fn start_filler(up: ServersUp, phase: &str, hold_ms: u64) -> Child
{
    up.spend();
    let mut child = Command::new(CRASHME)
        .arg("oom-fill")
        .arg(hold_ms.to_string())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("{phase}: spawn {CRASHME} oom-fill: {e:?}"));
    let mut stdout = BufReader::new(child.stdout.take().expect("piped stdout"));
    let mut line = String::new();
    loop
    {
        line.clear();
        if stdout.read_line(&mut line).expect("read oom-fill stdout") == 0
        {
            let status = wait_within(&mut child, phase, "oom-fill", OOM_WAIT);
            panic!("{phase}: oom-fill: exited before full: {status}");
        }
        if line.trim() == "full"
        {
            return child;
        }
    }
}

/// Wait for `child` up to `bound`, killing it and failing past that.
fn wait_within(child: &mut Child, phase: &str, what: &str, bound: Duration) -> ExitStatus
{
    let start = Instant::now();
    loop
    {
        if let Some(status) = child.try_wait().expect("try_wait")
        {
            return status;
        }
        if start.elapsed() > bound
        {
            let _ = child.kill();
            panic!("{phase}: {what}: still running after {bound:?}");
        }
        std::thread::sleep(POLL);
    }
}

/// The stall crashd's staged recipe sets.
fn stall(phase: &str) -> Duration
{
    super::oom::crashd_stall(phase).map_or_else(
        || panic!("{phase}: crashd's recipe is not staged or holds no fault"),
        Duration::from_millis,
    )
}

/// The cases of the hold's end: resumed, and timed out with a crash report and
/// without one.
fn oom_hold_phase(caps: &Caps)
{
    let phase = "crashd_oom_hold";
    let stall = stall(phase);
    check_resume(caps, phase);
    check_reported(caps, phase, stall);
    check_handed_on(caps, phase, stall);
}

/// A fixture writes the pages of a demand region while a filler keeps the pool
/// full down to the growth floor and gives it back within the stall: the writes
/// complete, and the fixture prints how long the held one took.
///
/// Between the filler's `full` and its exit the phase allocates nothing and
/// touches no new stack page, since a fault of its own would be held too.
fn check_resume(caps: &Caps, phase: &str)
{
    let up = ServersUp::await_all(caps, phase);
    let mut toucher = start_toucher(phase, caps.logd_query, "oom-touch");
    std::os::seraph::thread::touch_stack::<STACK_TOUCH_BYTES>();
    let mut filler = start_filler(up, phase, RESUME_FILL_MS);
    toucher.go();
    let status = toucher.finish(OOM_WAIT);
    let fill = wait_within(&mut filler, phase, "oom-fill (resume)", OOM_WAIT);
    assert!(fill.success(), "{phase}: oom-fill (resume): {fill}");
    assert!(
        status.success()
            && toucher
                .held_ms("touched ")
                .is_some_and(|ms| ms >= RESUME_HELD_MIN_MS),
        "{phase}: oom-touch (resume): {status}, {:?}: the write was not held and resumed",
        toucher.line()
    );
}

/// Start the mode `mode`, which reaches [`TOUCH_PAGES`] pages.
fn start_toucher(phase: &str, query: u64, mode: &str) -> Faulter
{
    Faulter::start(phase, query, &[mode, &TOUCH_PAGES.to_string()], TOUCH_PAGES)
}

/// The filler's window for a case whose holds time out: longer than the phase
/// waits in it, two waits of `bound` at most, so only the phase's kill ends it.
fn fill_past(bound: Duration) -> u64
{
    u64::try_from(bound.saturating_mul(4).as_millis()).unwrap_or(u64::MAX)
}

/// End the filler of a case whose holds time out, which fails the phase when it
/// ended before.
fn end_filler(filler: &mut Child, phase: &str)
{
    let filling = filler.try_wait().expect("try_wait").is_none();
    let _ = filler.kill();
    let _ = wait_within(filler, phase, "oom-fill (timeout)", OOM_WAIT);
    assert!(
        filling,
        "{phase}: oom-fill (timeout): exited before the holds ended"
    );
}

/// `oom-touch`, whose exception class is bound to the crash endpoint, reaches
/// its pages while a filler holds the pool until it has ended, so its hold
/// times out, and the fault goes on as memmgr's decline would have: it dies of
/// the fault, reported, at least the stall after its go, with no core written,
/// since memory was still critical.
///
/// oomd stops its candidates while the level reads `CRITICAL`, a grace and
/// then a cooldown apart, and a stop that frees memory ends the hold it finds;
/// the fixture's next access is then held anew. The filler therefore keeps the
/// pool full until the fixture has ended, and the phase then kills it: only
/// the last hold has to outlast the stall. The fixture has a fill to itself,
/// since another's exit frees memory: at the end of its hold that would let
/// the crash service write the core.
fn check_reported(caps: &Caps, phase: &str, stall: Duration)
{
    let up = ServersUp::await_all(caps, phase);
    let bound = OOM_WAIT.saturating_add(stall);
    let before = cores();
    let mut toucher = start_toucher(phase, caps.logd_query, "oom-touch");
    std::os::seraph::thread::touch_stack::<STACK_TOUCH_BYTES>();
    let mut filler = start_filler(up, phase, fill_past(bound));
    let start = Instant::now();
    toucher.go();
    let died = toucher.finish(bound);
    let died_after = start.elapsed();
    end_filler(&mut filler, phase);
    assert!(
        is_fault_exit(died) && died_after >= stall,
        "{phase}: oom-touch (timeout): {died} after {died_after:?}: the fault was not held and \
         declined"
    );
    toucher.await_line(CRASH_LINE).unwrap_or_else(|why| {
        panic!("{phase}: oom-touch (timeout): no crash report names an address it wrote: {why}")
    });
    let new: Vec<String> = cores().difference(&before).cloned().collect();
    assert!(
        new.is_empty(),
        "{phase}: oom-touch (timeout): a core was written while memory was critical: {new:?}"
    );
}

/// Two fixtures whose faults go to no crash report reach their pages while a
/// filler holds the pool until both holds have timed out, as in
/// [`check_reported`]:
///
/// - `oom-handle`, whose exception class is its own, receives the fault with
///   one of memmgr's codes for want of memory, at least the stall after it
///   began the write;
/// - `oom-copy`, whose fault is a kernel copy's, has its syscall fail with
///   `InvalidAddress` no sooner, and its thread lives.
///
/// Each keeps its pages until the phase ends it, after the filler, so the end
/// of one's hold frees nothing that ends the other's. The phase reads the ends
/// in the crash service's lines.
fn check_handed_on(caps: &Caps, phase: &str, stall: Duration)
{
    let up = ServersUp::await_all(caps, phase);
    let bound = OOM_WAIT.saturating_add(stall);
    let least = u64::try_from(stall.as_millis())
        .unwrap_or(u64::MAX)
        .saturating_sub(CLOCK_SLACK_MS);
    let mut handler = start_toucher(phase, caps.logd_query, "oom-handle");
    let mut copier = start_toucher(phase, caps.logd_query, "oom-copy");
    std::os::seraph::thread::touch_stack::<STACK_TOUCH_BYTES>();
    let mut filler = start_filler(up, phase, fill_past(bound));
    handler.go();
    copier.go();
    let handler_timed_out = handler.await_logged(TIMED_OUT_LINE, bound);
    let copier_timed_out = copier.await_logged(TIMED_OUT_LINE, bound);
    end_filler(&mut filler, phase);
    assert!(
        handler_timed_out && copier_timed_out,
        "{phase}: holds timed out: oom-handle {handler_timed_out}, oom-copy {copier_timed_out}"
    );
    handler.end();
    copier.end();
    let own_exit = handler.finish(OOM_WAIT);
    let copy_exit = copier.finish(OOM_WAIT);
    let reason = handler
        .line()
        .strip_prefix("handled reason=")
        .and_then(|rest| rest.split(' ').next()?.parse::<u64>().ok());
    assert!(
        own_exit.success()
            && reason.is_some_and(|code| MEMORY_CODES.contains(&code))
            && handler.held_ms("handled ").is_some_and(|ms| ms >= least),
        "{phase}: oom-handle (timeout): {own_exit}, {:?}: its own handler did not receive the held \
         fault with memmgr's code",
        handler.line()
    );
    assert!(
        copy_exit.success()
            && copier
                .held_ms("copy refused ")
                .is_some_and(|ms| ms >= least),
        "{phase}: oom-copy (timeout): {copy_exit}, {:?}: the held copy did not fail with \
         InvalidAddress",
        copier.line()
    );
}

/// One process does not take the slots another needs. `oom-crowd` has a thread
/// for each slot of the hold and each of them faults, so the crash service
/// holds a fault of that one process in every slot; then `oom-touch` faults
/// too, and is held and resumed when the filler gives memory back, one of the
/// crowd's holds being cut for it, which ends the crowd's process.
fn hold_share_phase(caps: &Caps)
{
    let phase = "crashd_hold_share";
    let stall = stall(phase);
    assert!(
        stall > Duration::from_millis(SHARE_FILL_MS),
        "{phase}: crashd's {stall:?} stall ends inside the {SHARE_FILL_MS} ms fill"
    );
    let shared = (0..SHARE_ATTEMPTS).any(|_| share_once(caps, phase));
    assert!(
        shared,
        "{phase}: in none of {SHARE_ATTEMPTS} attempts did oom-touch's fault find every slot held"
    );
}

/// One attempt of [`hold_share_phase`]: whether the other process's fault found
/// every slot held. It fails the phase when that process's write was not held
/// and resumed, whether or not it did.
fn share_once(caps: &Caps, phase: &str) -> bool
{
    let up = ServersUp::await_all(caps, phase);
    let query = caps.logd_query;
    let threads = oom_hold::SLOTS as u64;
    let mut crowd = Faulter::start(
        phase,
        query,
        &["oom-crowd", &threads.to_string(), &TOUCH_PAGES.to_string()],
        TOUCH_PAGES,
    );
    let mut toucher = start_toucher(phase, query, "oom-touch");
    std::os::seraph::thread::touch_stack::<STACK_TOUCH_BYTES>();
    let mut filler = start_filler(up, phase, SHARE_FILL_MS);
    crowd.go();
    if !crowd.await_each_held(threads)
    {
        let _ = filler.kill();
        let _ = wait_within(&mut filler, phase, "oom-fill", OOM_WAIT);
        crowd.discard();
        toucher.discard();
        return false;
    }
    toucher.go();
    let held_exit = toucher.finish(OOM_WAIT);
    let crowded = crowd.finish(OOM_WAIT);
    let fill = wait_within(&mut filler, phase, "oom-fill", OOM_WAIT);
    assert!(fill.success(), "{phase}: oom-fill: {fill}");
    assert!(
        held_exit.success() && toucher.held_ms("touched ").is_some(),
        "{phase}: oom-touch: {held_exit}, {:?}: another process's faults took the slot its own \
         needed",
        toucher.line()
    );
    if toucher.logged(HELD_LINE) == 0 || crowd.await_line(CUT_LINE).is_err()
    {
        return false;
    }
    assert!(
        is_fault_exit(crowded),
        "{phase}: oom-crowd: {crowded}: a cut hold did not end it"
    );
    true
}

/// The reason word of a fault message says memmgr declined the fault for want
/// of memory only when memmgr's own decline carries it: a process whose own
/// handler forwards a fault memmgr never saw, with each such code, is reported
/// and killed, and its fault is not held.
fn hold_forged_phase(caps: &Caps)
{
    let phase = "crashd_hold_forged";
    for code in MEMORY_CODES
    {
        let mut forger =
            Faulter::start(phase, caps.logd_query, &["oom-forge", &code.to_string()], 1);
        let status = forger.finish(OOM_WAIT);
        assert!(
            is_fault_exit(status),
            "{phase}: oom-forge {code}: {status}, {:?}: the forged fault did not end it",
            forger.line()
        );
        forger.await_line(CRASH_LINE).unwrap_or_else(|why| {
            panic!("{phase}: oom-forge {code}: no crash report names the address it wrote: {why}")
        });
        assert_eq!(
            forger.logged(HELD_LINE),
            0,
            "{phase}: oom-forge {code}: the crash service held the forged fault"
        );
    }
}
