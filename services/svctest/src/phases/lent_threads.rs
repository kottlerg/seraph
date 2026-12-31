// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/lent_threads.rs

//! What a debugger derives from the thread caps an attach hands it costs no
//! other client of procmgr's more than a bounded part of it, and all of it ends
//! with procmgr's own caps (services/procmgr/docs/ipc-interface.md § Label 20:
//! `ATTACH_PROCESS`, § Label 21: `DECLARE_NO_DEBUG`).
//!
//! `procmgr_lent_threads` attaches to a `lent-threads` child, derives copies of
//! a registered thread's cap, and lets the thread exit: the attach that then
//! finds it gone is answered while most of the copies still stand, and they
//! end after it. That is the order of two events and not a time, and the
//! thread that reads it runs at a strict-priority level ([`MEASURE_LEVEL`]),
//! above procmgr's retire thread while that ends the copies, so it holds on a
//! machine of one CPU too. Then the child declares itself undebuggable with
//! copies left below two threads that run, more than one request ends: at its
//! `SUCCESS` no copy is left, and neither thread is bound to svctest, their
//! debugger.

use std::io::{BufRead, BufReader, Write};
use std::os::seraph::startup_info;
use std::os::seraph::thread::BuilderExt;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use ipc::{IpcMessage, procmgr_errors, procmgr_labels};
use syscall_abi::{
    CAP_INFO_TAG_RIGHTS, CAP_INFO_THREAD_STATE, FAULT_CLASS_EXCEPTION, FAULT_CLASS_UPCALL,
    RIGHTS_THREAD_OBSERVE, SyscallError, THREAD_STATE_EXITED,
};

use crate::bootstrap::Caps;
use crate::phases::crash::DEBUGGER_BADGE;
use crate::phases::destroy_share::MEASURE_LEVEL;
use crate::phases::memory_objects::call;
use crate::phases::swap::{listed_badges, spawned_badge};
use crate::phases::unmount::{assert_copies_end, derive_many, is_live};
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: "procmgr_lent_threads",
        run: lent_threads_phase,
    }]
}

/// Child-mode dispatch for the argv token this module owns. A match
/// diverges; on a miss control returns to the caller.
pub fn reentry_main(role: &str)
{
    if role == CHILD_ROLE
    {
        child_main();
    }
}

const PHASE: &str = "procmgr_lent_threads";

/// argv[1] of the child the phase debugs.
const CHILD_ROLE: &str = "lent-threads";

/// Copies the phase derives from the cap of a thread that then exits: a revoke
/// to their end takes at least 64 calls of at most 256 capabilities each
/// (core/kernel/docs/syscalls.md § `SYS_CAP_REVOKE`).
const DERIVED: usize = 16_384;

/// Slots the phase takes beside its copies.
const CSPACE_MARGIN: u64 = 64;

/// Copies between two that the phase reads when the attach is answered: the
/// most one of the retire thread's calls ends, so the reads take a small part
/// of the time the copies' end does.
const SAMPLE_STEP: usize = 256;

/// The most rounds with an exiting thread. One round in which the copies
/// outlive the attach is enough: a host that takes the reading thread's CPU
/// away for a round only adds rounds, and a procmgr that ends the copies in
/// the attach leaves none in any.
const ROUNDS: u32 = 16;

/// At most one part in this many of the copies read may have ended when the
/// attach is answered.
const ENDED_SHARE: usize = 4;

/// Copies below the first thread at the declaration: more than the
/// `process_table::retire::DECLARE_REVOKES` calls of one request end.
const DECLARED: usize = 5_000;

/// Copies below the second, more than two calls end.
const DECLARED_SECOND: usize = 600;

/// How long the child waits for a thread it let go to exit. A test wait bound.
const EXIT_TIMEOUT: Duration = Duration::from_secs(20);

/// A thread the child parked: its cap, what lets it go, and its handle, kept
/// so the runtime does not reclaim the thread, which would revoke procmgr's cap.
struct Parked
{
    cap: u64,
    release: mpsc::Sender<()>,
    runs: bool,
    _handle: std::thread::JoinHandle<()>,
}

impl Parked
{
    fn spawn() -> Self
    {
        let (cap_tx, cap_rx) = mpsc::channel();
        let (release, parked) = mpsc::channel::<()>();
        let handle = std::thread::spawn(move || {
            let _ = cap_tx.send(std::os::seraph::thread::current_thread_cap());
            let _ = parked.recv();
        });
        Self {
            cap: cap_rx.recv().expect("lent-threads: the thread's cap"),
            release,
            runs: true,
            _handle: handle,
        }
    }

    /// Let the thread go and wait until it has exited.
    fn exit(&mut self)
    {
        self.runs = false;
        let _ = self.release.send(());
        let start = Instant::now();
        while syscall::cap_info(self.cap, CAP_INFO_THREAD_STATE)
            .is_ok_and(|packed| (packed >> 32) as u32 != THREAD_STATE_EXITED)
        {
            assert!(
                start.elapsed() < EXIT_TIMEOUT,
                "lent-threads: a thread did not exit"
            );
            let _ = syscall::thread_yield();
        }
    }
}

/// The `lent-threads` role: one line of stdin a step, each answered with one.
/// `spawn` parks another registered thread, `exit` ends the newest, and
/// `declare` declares the process undebuggable and answers with procmgr's reply
/// and the number of bindings left on the parked threads. Exits 0 at the end of
/// stdin.
fn child_main() -> !
{
    let mut parked: Vec<Parked> = Vec::new();
    for line in std::io::stdin().lines()
    {
        let line = line.expect("lent-threads: a step");
        match line.as_str()
        {
            "spawn" => parked.push(Parked::spawn()),
            "exit" =>
            {
                let thread = parked
                    .iter_mut()
                    .rfind(|t| t.runs)
                    .expect("lent-threads: no parked thread");
                thread.exit();
            }
            "declare" =>
            {
                // SAFETY: this thread's registered IPC buffer page.
                let label = unsafe {
                    ipc::declare_no_debug(
                        startup_info().procmgr_endpoint,
                        std::os::seraph::current_ipc_buf(),
                    )
                }
                .unwrap_or(u64::MAX);
                let bound = parked
                    .iter()
                    .filter(|t| t.runs)
                    .flat_map(|t| [FAULT_CLASS_EXCEPTION, FAULT_CLASS_UPCALL].map(|c| (t.cap, c)))
                    .filter(|(cap, class)| {
                        syscall::thread_get_fault_handler(*cap, *class) != Ok(None)
                    })
                    .count();
                println!("declare {label:#x} bound {bound}");
                continue;
            }
            other => panic!("lent-threads: no step {other:?}"),
        }
        println!("{line}");
    }
    for thread in &parked
    {
        let _ = thread.release.send(());
    }
    std::process::exit(0);
}

/// The `lent-threads` child and its badge.
struct Debuggee
{
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    badge: u64,
}

impl Debuggee
{
    fn spawn(authority: u64) -> Self
    {
        let before = listed_badges(authority);
        let mut child = Command::new("/system/tests/svctest")
            .arg(CHILD_ROLE)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("{PHASE}: spawning the child failed: {e}"));
        let stdin = child.stdin.take().expect("the child's stdin is piped");
        let stdout = BufReader::new(child.stdout.take().expect("the child's stdout is piped"));
        Self {
            child,
            stdin,
            stdout,
            badge: spawned_badge(authority, &before, PHASE),
        }
    }

    /// Send `step` and return the child's answer.
    fn ask(&mut self, step: &str) -> String
    {
        writeln!(self.stdin, "{step}")
            .and_then(|()| self.stdin.flush())
            .unwrap_or_else(|e| panic!("{PHASE}: writing {step:?} to the child failed: {e}"));
        let mut line = String::new();
        self.stdout
            .read_line(&mut line)
            .unwrap_or_else(|e| panic!("{PHASE}: reading the child's answer failed: {e}"));
        line.trim_end().to_owned()
    }

    /// [`Self::ask`], the step's own name being the answer.
    fn step(&mut self, step: &str)
    {
        assert_eq!(self.ask(step), step, "{PHASE}: the child's answer");
    }

    /// Attach to the child: the caps of its registered threads, the main
    /// thread's deleted, which must be `registered`.
    fn attach(&self, authority: u64, registered: usize) -> Vec<u64>
    {
        let request = IpcMessage::builder(procmgr_labels::ATTACH_PROCESS)
            .word(0, self.badge)
            .word(1, 0)
            .build();
        let reply = call(authority, &request, PHASE);
        assert_eq!(
            reply.label,
            procmgr_errors::SUCCESS,
            "{PHASE}: ATTACH_PROCESS of the child"
        );
        let (&main, threads) = reply.caps().split_first().expect("the main thread's cap");
        let _ = syscall::cap_delete(main);
        assert_eq!(
            (reply.word(0), threads.len()),
            (reply.caps().len() as u64, registered),
            "{PHASE}: the count and the registered threads the attach listed"
        );
        threads.to_vec()
    }

    /// Close the child's stdin and require its exit with status 0.
    fn finish(mut self)
    {
        drop(self.stdin);
        let status = self.child.wait().expect("wait of the child");
        assert!(status.success(), "{PHASE}: the child exited {status:?}");
    }
}

/// See the module documentation.
fn lent_threads_phase(caps: &Caps)
{
    let authority = caps.debug_authority;
    assert_ne!(authority, 0, "{PHASE}: no debug authority delivered");
    assert!(
        std::os::seraph::fund_cspace_slot_budget(
            startup_info().self_cspace,
            CSPACE_MARGIN.saturating_add(DERIVED as u64)
        ),
        "{PHASE}: funding svctest's CSpace"
    );
    let mut child = Debuggee::spawn(authority);
    let mut child = std::thread::Builder::new()
        .spawn_at_priority(MEASURE_LEVEL, move || {
            exited_threads(authority, &mut child);
            child
        })
        .unwrap_or_else(|e| panic!("{PHASE}: spawning the measuring thread failed: {e}"))
        .join()
        .unwrap_or_else(|_| panic!("{PHASE}: the measuring thread panicked"));
    declaration(authority, &mut child);
    child.finish();
}

/// The attach that finds a thread gone below whose cap [`DERIVED`] copies lie
/// is answered with at most one part in [`ENDED_SHARE`] of them ended, and
/// lists the thread no more; every copy ends after it. Runs at
/// [`MEASURE_LEVEL`].
fn exited_threads(authority: u64, child: &mut Debuggee)
{
    let read = DERIVED.div_ceil(SAMPLE_STEP);
    let (mut ended, mut round) = (read, 0u32);
    while round < ROUNDS && ended.saturating_mul(ENDED_SHARE) > read
    {
        round = round.saturating_add(1);
        child.step("spawn");
        let thread = *child
            .attach(authority, 1)
            .first()
            .expect("procmgr_lent_threads: the registered thread's cap");
        let mut copies = derive_many(thread, RIGHTS_THREAD_OBSERVE, DERIVED, PHASE);
        child.step("exit");
        child.attach(authority, 0);
        let gone = copies
            .iter()
            .step_by(SAMPLE_STEP)
            .filter(|&&copy| !is_live(copy))
            .count();
        ended = ended.min(gone);
        copies.push(thread);
        assert_copies_end(&copies, PHASE);
    }
    std::os::seraph::log!(
        "{PHASE}: {DERIVED} copies, {ended} of the {read} read ended when the attach was \
         answered, in {round} rounds"
    );
    assert!(
        ended.saturating_mul(ENDED_SHARE) <= read,
        "{PHASE}: {ended} of {read} copies read had ended when the attach was answered, more \
         than one part in {ENDED_SHARE}, in each of {round} rounds: the attach waited for \
         their end"
    );
}

/// The child declares itself undebuggable with copies below the caps of two of
/// its threads, whose classes svctest bound as their debugger: at the child's
/// `SUCCESS` svctest holds no cap of either, and neither class of either is bound.
fn declaration(authority: u64, child: &mut Debuggee)
{
    child.step("spawn");
    child.step("spawn");
    let threads = child.attach(authority, 2);
    let endpoint =
        std::os::seraph::create_endpoint().expect("procmgr_lent_threads: a debugger endpoint");
    let send = syscall::cap_derive_badge(endpoint, syscall::RIGHTS_EP_SEND, DEBUGGER_BADGE)
        .expect("procmgr_lent_threads: a debugger SEND");
    let mut held = threads.clone();
    for (&thread, count) in threads.iter().zip([DECLARED, DECLARED_SECOND])
    {
        syscall::thread_set_fault_handler(thread, send, FAULT_CLASS_EXCEPTION | FAULT_CLASS_UPCALL)
            .expect("procmgr_lent_threads: binding a thread of the child");
        held.extend(derive_many(thread, RIGHTS_THREAD_OBSERVE, count, PHASE));
    }
    assert_eq!(
        child.ask("declare"),
        format!("declare {:#x} bound 0", procmgr_errors::SUCCESS),
        "{PHASE}: the child's declaration with a debugger attached"
    );
    let left = held
        .iter()
        .filter(|&&cap| {
            syscall::cap_info(cap, CAP_INFO_TAG_RIGHTS)
                != Err(SyscallError::InvalidCapability as i64)
        })
        .count();
    assert_eq!(
        left,
        0,
        "{PHASE}: of {} caps of the declared child's threads, those left at its SUCCESS",
        held.len()
    );
    for cap in [send, endpoint]
    {
        let _ = syscall::cap_delete(cap);
    }
}
