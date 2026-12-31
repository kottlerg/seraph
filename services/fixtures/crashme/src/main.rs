// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fixtures/crashme/src/main.rs

//! Test fixture that dies on a fault on purpose, for the crash report its
//! death leaves in the system log.
//!
//! `crashme vm` writes to the null page, a page fault memmgr cannot back;
//! `crashme exception` executes an illegal instruction, and `crashme
//! exception-on-line` does once svctest sends it a line on stdin. `crashme
//! worker` dies of the illegal instruction on a spawned thread while a sibling is
//! held fault-blocked at the same instruction, so the report must tell the
//! two apart. `crashme registry-main` and `crashme registry-worker` fault on
//! the main thread and on a spawned one with threads registered, parked,
//! exited, and joined around them, for svctest's attach checks. Each first
//! logs under the log name `crashme`, so logd's reclaim line at its death
//! names it, and reaches the fault two calls deep, so the report's stack walk
//! has frames to find. `crashme registry-declare` does not fault: it checks
//! that declaring itself undebuggable unbinds a registered thread's crash
//! binding as well as the main thread's, and exits 0 when it does.
//! `crashme debugger-tag` does not fault either: svctest, a debugger, sets
//! each of its steps up and lets it go on with a line on stdin, and it checks
//! what procmgr does with a debugger's binding. `crashme oom-fill`, `oom-touch`,
//! `oom-crowd`, `oom-handle`, `oom-copy` and `oom-forge` drive the crash
//! service's hold of a fault memmgr declined for want of memory, under the log
//! name `crashme-oom` (the `oom` module), and `crashme oom-hold` holds memory as
//! a job of an operator session for oomd to stop. `crashme live` does not fault: it runs with
//! threads registered and known bytes in memory while the crash service writes
//! a live core of it, and checks that it ran on unchanged; `crashme
//! live-no-core` declares itself on the core path first, so the crash service
//! refuses that core; `crashme live-declare` declares itself on a line on stdin,
//! which svctest sends while the crash service's snapshot of it is under way.
//! `crashme declare` does not fault: it declares itself undebuggable and on
//! the core path and prints procmgr's reply to each, which svctest reads for
//! a job of a session whose profile allows the opt-out and of one whose
//! profile does not. `crashme forge` does not fault: it writes a complete
//! crash block, of the form the crash service writes, on its own log cap,
//! which logd keeps as its own line and never in a crash report's slot. See
//! services/fixtures/crashme/README.md.

mod arch;
mod oom;

use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ipc::{IpcMessage, procmgr_errors, procmgr_labels};
use syscall_abi::{
    CAP_INFO_THREAD_STATE, FAULT_CLASS_EXCEPTION, FAULT_CLASS_UPCALL, RIGHTS_THREAD_OBSERVE,
    THREAD_STATE_EXITED,
};

/// The fault the fixture dies of.
#[derive(Clone, Copy)]
enum Mode
{
    /// A write to the null page.
    Vm,
    /// An illegal instruction.
    Exception,
}

/// Parked threads `worker` spawns before its faulting thread, so the
/// faulting thread's index in procmgr's attach list lies past the first
/// page of `ipc::procmgr_labels::ATTACH_THREADS_PAGE` caps.
const WORKER_PARKED: usize = ipc::procmgr_labels::ATTACH_THREADS_PAGE;

/// How long the fixture waits, at most, for a thread it let exit to finish
/// exiting.
const EXIT_TIMEOUT: Duration = Duration::from_secs(5);

fn main()
{
    let arg = std::env::args().nth(1).unwrap_or_default();
    if arg.starts_with("oom-")
    {
        // Not `crashme`: the crash-report check ties the faulting modes'
        // blocks to that name.
        std::os::seraph::log::register_name(b"crashme-oom");
    }
    else
    {
        std::os::seraph::log::register_name(b"crashme");
    }
    match arg.as_str()
    {
        "vm" => fault_here(&arg, Mode::Vm),
        "exception" => fault_here(&arg, Mode::Exception),
        "exception-on-line" => exception_on_line(&arg),
        "worker" => worker(&arg),
        "registry-main" => registry_main(&arg),
        "registry-worker" => registry_worker(&arg),
        "registry-declare" => registry_declare(),
        "debugger-tag" => debugger_tag(),
        "live" => live(),
        "live-no-core" => live_no_core(),
        "live-declare" => live_declare(),
        "declare" => declare(),
        "forge" => forge(std::env::args().nth(2).as_deref()),
        "oom-fill" => oom::fill(std::env::args().nth(2).as_deref()),
        "oom-touch" => oom::touch(std::env::args().nth(2).as_deref()),
        "oom-crowd" => oom::crowd(
            std::env::args().nth(2).as_deref(),
            std::env::args().nth(3).as_deref(),
        ),
        "oom-handle" => oom::handle(std::env::args().nth(2).as_deref()),
        "oom-copy" => oom::copy(std::env::args().nth(2).as_deref()),
        "oom-forge" => oom::forge(std::env::args().nth(2).as_deref()),
        "oom-hold" => oom::hold(std::env::args().nth(2).as_deref()),
        _ =>
        {
            println!(
                "usage: crashme vm|exception|exception-on-line|worker|registry-main|registry-worker\
                 |registry-declare|debugger-tag|live|live-no-core|live-declare|declare|forge <id>\
                 |oom-fill <ms>|oom-touch <pages>|oom-crowd <threads> <pages>|oom-handle <pages>\
                 |oom-copy <pages>|oom-forge <code>|oom-hold <pages>"
            );
            std::process::exit(2);
        }
    }
}

/// The text address the `forge` block names, for its instruction pointer,
/// image and walk.
const TEXT: u64 = 0x1000_1000;

/// Write a complete crash block of id `arg` (hexadecimal, so the tester
/// finds its lines by it) about a process of badge 0 on the fixture's own log
/// cap (`crash_report::BlockLines`, as the crash service writes its blocks),
/// print `forged whole` when the log took every line and `forged cut`
/// otherwise, and exit 0 for a whole block and 1 for a cut one.
fn forge(arg: Option<&str>) -> !
{
    let Some(id) = arg.and_then(|id| u64::from_str_radix(id, 16).ok())
    else
    {
        println!("usage: crashme forge <id>");
        std::process::exit(2);
    };
    let regs = [0u64; arch::current::REGS_WORDS];
    let report = crash_report::Report {
        id,
        badge: 0,
        arch: arch::current::ARCH,
        thread: crash_report::Thread::Main,
        status: crash_report::Status::Complete,
        fault: crash_report::Fault::Exception {
            code: syscall_abi::FAULT_EXC_ILLEGAL_INSTRUCTION,
            aux: 0,
        },
        ip: TEXT,
        image: Some(crash_report::Image {
            load_bias: TEXT,
            text_start: TEXT,
            text_end: 0x1000_2000,
        }),
        regs: &regs,
        code: &[0, 0],
        frames: &[TEXT],
    };
    let mut lines = crash_report::BlockLines::of(&report);
    let whole = lines.send_until_refused(|line| {
        std::os::seraph::log::emit_line(ipc::stream_labels::LEVEL_NOTICE, line)
    });
    println!("forged {}", if whole { "whole" } else { "cut" });
    std::process::exit(i32::from(!whole));
}

/// Announce the fault on the log and stdout, then take it as `mode` says.
fn fault_here(arg: &str, mode: Mode) -> !
{
    std::os::seraph::log!("faulting ({arg})");
    println!("faulting ({arg})");
    outer(mode);
}

/// Print `ready`, wait for a line on stdin, and execute the illegal instruction.
fn exception_on_line(arg: &str) -> !
{
    println!("ready");
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    fault_here(arg, Mode::Exception);
}

/// A thread parked until its sender drops or sends, returned once it runs.
/// The runtime registers a thread with procmgr before it runs its code, so
/// the thread is registered (or refused) by then, and an attach after it
/// lists the thread in its place.
fn park() -> (mpsc::Sender<()>, JoinHandle<()>)
{
    let (tx, rx) = mpsc::channel::<()>();
    let (ready_tx, ready) = mpsc::channel::<()>();
    let handle = std::thread::spawn(move || {
        let _ = ready_tx.send(());
        let _ = rx.recv();
    });
    ready
        .recv()
        .unwrap_or_else(|_| fail("a parked thread did not start"));
    (tx, handle)
}

/// Fault on a spawned thread while another is fault-blocked at the same
/// instruction: a holder thread receives the first worker's fault on an
/// endpoint the main thread bound its exception class to, and keeps it
/// unanswered; the second worker's fault, past `WORKER_PARKED` parked
/// threads, reaches the crash service.
fn worker(arg: &str)
{
    let endpoint =
        std::os::seraph::create_endpoint().unwrap_or_else(|| fail("worker: no endpoint"));
    let (held_tx, held_rx) = mpsc::channel::<()>();
    let _holder = std::thread::spawn(move || hold_one_fault(endpoint, held_tx));

    let (cap_tx, cap_rx) = mpsc::channel();
    let (go_tx, go_rx) = mpsc::channel::<()>();
    let _first = std::thread::spawn(move || {
        let _ = cap_tx.send(std::os::seraph::thread::current_thread_cap());
        let _ = go_rx.recv();
        outer(Mode::Exception);
    });
    let first = cap_rx
        .recv()
        .unwrap_or_else(|_| fail("worker: no thread cap"));
    if syscall::thread_set_fault_handler(first, endpoint, FAULT_CLASS_EXCEPTION).is_err()
    {
        fail("worker: binding the first worker's exception class");
    }
    let _ = go_tx.send(());
    held_rx
        .recv()
        .unwrap_or_else(|_| fail("worker: the first worker's fault was not held"));

    let parked: Vec<_> = (0..WORKER_PARKED).map(|_| park()).collect();
    std::os::seraph::log!("faulting ({arg})");
    println!("faulting ({arg})");
    let second = std::thread::spawn(|| {
        outer(Mode::Exception);
    });
    let _ = second.join();
    drop(parked);
}

/// Receive one fault on `endpoint`, tell the main thread, and never answer
/// it, so its thread stays fault-blocked until the process dies. The thread
/// receives nothing more, which would cancel the held fault. A failed
/// receive drops `held` unsent, so the main thread's wait fails and the
/// fixture reports the setup failure.
fn hold_one_fault(endpoint: u64, held: mpsc::Sender<()>) -> !
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    if unsafe { ipc::ipc_recv(endpoint, ipc_buf) }.is_ok()
    {
        let _ = held.send(());
    }
    drop(held);
    loop
    {
        std::thread::park();
    }
}

/// Fault on the main thread with two parked threads registered and a
/// detached one exited, which the attach must not list.
fn registry_main(arg: &str)
{
    let parked = [park(), park()];
    let (watch_tx, watch_rx) = mpsc::channel();
    drop(std::thread::spawn(move || {
        let own = std::os::seraph::thread::current_thread_cap();
        let _ = watch_tx.send(syscall::cap_derive(own, RIGHTS_THREAD_OBSERVE).ok());
    }));
    let watch = watch_rx
        .recv()
        .ok()
        .flatten()
        .unwrap_or_else(|| fail("registry-main: no watch cap on the detached thread"));
    wait_gone(watch);
    let _keep = parked;
    fault_here(arg, Mode::Exception);
}

/// Wait until the thread `watch` observes has exited, or the cap is gone
/// (the reaper's reclaim revokes it), at most [`EXIT_TIMEOUT`].
fn wait_gone(watch: u64)
{
    let start = Instant::now();
    while syscall::cap_info(watch, CAP_INFO_THREAD_STATE)
        .is_ok_and(|packed| (packed >> 32) as u32 != THREAD_STATE_EXITED)
    {
        if start.elapsed() > EXIT_TIMEOUT
        {
            fail("a detached thread did not exit");
        }
        let _ = syscall::thread_yield();
    }
}

/// Check that `DECLARE_NO_DEBUG` unbinds a registered thread's crash
/// binding, which procmgr made under a badge of the thread's own, with the
/// main thread's. Exits 0 when it does, 1 when it does not.
fn registry_declare()
{
    let (cap_tx, cap_rx) = mpsc::channel();
    let (stop, parked) = mpsc::channel::<()>();
    let worker = std::thread::spawn(move || {
        let _ = cap_tx.send(std::os::seraph::thread::current_thread_cap());
        let _ = parked.recv();
    });
    let thread = cap_rx
        .recv()
        .unwrap_or_else(|_| fail("registry-declare: no thread cap"));
    let main = std::os::seraph::thread::current_thread_cap();
    let binding = |cap| {
        syscall::thread_get_fault_handler(cap, FAULT_CLASS_EXCEPTION)
            .ok()
            .flatten()
    };
    let (main_before, thread_before) = (binding(main), binding(thread));
    let procmgr = std::os::seraph::startup_info().procmgr_endpoint;
    // SAFETY: the main thread's registered IPC buffer page.
    let declared = unsafe { ipc::declare_no_debug(procmgr, std::os::seraph::current_ipc_buf()) }
        == Ok(procmgr_errors::SUCCESS);
    let (main_after, thread_after) = (binding(main), binding(thread));
    let _ = stop.send(());
    let _ = worker.join();
    let pass = declared
        && main_before.is_some()
        && thread_before.is_some()
        && thread_before != main_before
        && main_after.is_none()
        && thread_after.is_none();
    println!(
        "registry-declare: {} (main {main_before:x?} -> {main_after:x?}, thread {thread_before:x?} \
         -> {thread_after:x?}, declared {declared})",
        if pass { "PASS" } else { "FAIL" }
    );
    std::process::exit(i32::from(!pass));
}

/// Send `DECLARE_NO_DEBUG`, then `DECLARE_NO_CORE`, and print the label of
/// each reply (`u64::MAX` for a call that failed):
/// `declare: no-debug=<label> no-core=<label>`. Exits 0 whatever procmgr
/// replied: the labels are the result svctest reads.
fn declare()
{
    let procmgr = std::os::seraph::startup_info().procmgr_endpoint;
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: the main thread's registered IPC buffer page.
    let no_debug = unsafe { ipc::declare_no_debug(procmgr, ipc_buf) }.unwrap_or(u64::MAX);
    let request = IpcMessage::new(procmgr_labels::DECLARE_NO_CORE);
    // SAFETY: as above.
    let no_core =
        unsafe { ipc::ipc_call(procmgr, &request, ipc_buf) }.map_or(u64::MAX, |r| r.label);
    println!("declare: no-debug={no_debug:#x} no-core={no_core:#x}");
    std::process::exit(0);
}

/// What procmgr does with a debugger's binding, in the steps svctest's
/// `crash_endpoint` phase sets up, each let go by a line on stdin: with the
/// main thread bound under a debugger's binding and no debugger watched, a
/// thread spawned now copies that binding, and its registration binds it to
/// the crash endpoint under a crash badge of its own and unbinds the upcall
/// class; with a debugger attached and watched, the declaration unbinds the
/// main thread's exception and upcall classes the debugger bound. svctest
/// then checks that the watch's end binds nothing back, and closes stdin.
/// Exits 0 when both of this process's checks hold, 1 when either does not.
fn debugger_tag()
{
    let next = || {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line).is_ok_and(|n| n > 0)
    };
    let binding = |cap, class| syscall::thread_get_fault_handler(cap, class).ok().flatten();
    if !next()
    {
        fail("debugger-tag: no first step");
    }
    let (cap_tx, cap_rx) = mpsc::channel();
    let (stop, parked) = mpsc::channel::<()>();
    let worker = std::thread::spawn(move || {
        let _ = cap_tx.send(std::os::seraph::thread::current_thread_cap());
        let _ = parked.recv();
    });
    let thread = cap_rx
        .recv()
        .unwrap_or_else(|_| fail("debugger-tag: no thread cap"));
    let (exception, upcall) = (
        binding(thread, FAULT_CLASS_EXCEPTION),
        binding(thread, FAULT_CLASS_UPCALL),
    );
    // A crash badge is of kind THREAD_CRASH_BINDING
    // (services/procmgr/docs/ipc-interface.md § REGISTER_THREAD).
    let taken_back = exception.is_some_and(|b| {
        ipc::badge::Badge::from_raw(b).kind() == ipc::procmgr_labels::THREAD_CRASH_BINDING
    }) && upcall.is_none();
    println!(
        "debugger-tag: registration took the binding back: {taken_back} \
         ({exception:x?}, {upcall:x?})"
    );

    if !next()
    {
        fail("debugger-tag: no second step");
    }
    let main = std::os::seraph::thread::current_thread_cap();
    // SAFETY: the main thread's registered IPC buffer page.
    let declared = unsafe {
        ipc::declare_no_debug(
            std::os::seraph::startup_info().procmgr_endpoint,
            std::os::seraph::current_ipc_buf(),
        )
    } == Ok(procmgr_errors::SUCCESS);
    let unbound = declared
        && binding(main, FAULT_CLASS_EXCEPTION).is_none()
        && binding(main, FAULT_CLASS_UPCALL).is_none();
    println!("debugger-tag: the declaration unbound the debugger: {unbound}");

    let _ = next();
    let _ = stop.send(());
    let _ = worker.join();
    std::process::exit(i32::from(!(taken_back && unbound)));
}

/// Threads `live` parks beside its main thread, each registered with
/// procmgr, so a live core of it records more than one thread.
const LIVE_PARKED: usize = 2;

/// The word `live` fills its marked page with, which its core holds.
const LIVE_MARK: u64 = 0x4c49_5645_434f_5245;

/// Run while a crash service writes a live core of this process: park
/// [`LIVE_PARKED`] registered threads, fill a page of the heap with
/// [`LIVE_MARK`], print `ready mark=<address>`, and wait for a line on
/// stdin. Then check that every parked thread is still parked and the page
/// still holds the mark, print `live: PASS` or `live: FAIL`, and exit 0 when
/// both hold, 1 when either does not.
fn live()
{
    let parked: Vec<_> = (0..LIVE_PARKED).map(|_| park()).collect();
    let words = usize::try_from(syscall_abi::PAGE_SIZE / 8).unwrap_or(512);
    let mark = std::hint::black_box(vec![LIVE_MARK; words]);
    println!("ready mark={:#x}", mark.as_ptr() as u64);
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    let held = mark.iter().all(|&w| w == LIVE_MARK);
    let running = parked.iter().all(|(_, handle)| !handle.is_finished());
    let pass = held && running;
    println!(
        "live: {} (mark held {held}, threads parked {running})",
        if pass { "PASS" } else { "FAIL" }
    );
    for (stop, handle) in parked
    {
        drop(stop);
        let _ = handle.join();
    }
    std::process::exit(i32::from(!pass));
}

/// Declare this process on the core path (`DECLARE_NO_CORE`): whether procmgr
/// took it.
fn declare_no_core() -> bool
{
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    unsafe {
        ipc::ipc_call(
            std::os::seraph::startup_info().procmgr_endpoint,
            &IpcMessage::new(procmgr_labels::DECLARE_NO_CORE),
            std::os::seraph::current_ipc_buf(),
        )
    }
    .is_ok_and(|r| r.label == procmgr_errors::SUCCESS)
}

/// Run while a crash service is asked for a live core of this process after
/// it declared itself on the core path: send `DECLARE_NO_CORE`, print
/// `ready` when procmgr took it, and wait for a line on stdin, then exit 0.
/// Exits 1 when procmgr refused the declaration.
fn live_no_core()
{
    if !declare_no_core()
    {
        println!("live-no-core: FAIL (DECLARE_NO_CORE was refused)");
        std::process::exit(1);
    }
    println!("ready");
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    std::process::exit(0);
}

/// Run while a crash service is asked for a live core of this process, and
/// declare itself on the core path part way through: print `ready`, wait for
/// a line on stdin, send `DECLARE_NO_CORE`, print `declared` once procmgr
/// took it, then wait for another line and exit 0. Exits 1 when procmgr
/// refused the declaration.
fn live_declare()
{
    println!("ready");
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    if !declare_no_core()
    {
        println!("live-declare: FAIL (DECLARE_NO_CORE was refused)");
        std::process::exit(1);
    }
    println!("declared");
    line.clear();
    let _ = std::io::stdin().read_line(&mut line);
    std::process::exit(0);
}

/// Fault on a spawned thread after joining its sibling, which the attach
/// must not list.
fn registry_worker(arg: &str)
{
    let (gone_tx, gone) = park();
    let (go_tx, go_rx) = mpsc::channel::<()>();
    let faulting = std::thread::spawn(move || {
        let _ = go_rx.recv();
        outer(Mode::Exception);
    });
    drop(gone_tx);
    let _ = gone.join();
    std::os::seraph::log!("faulting ({arg})");
    println!("faulting ({arg})");
    let _ = go_tx.send(());
    let _ = faulting.join();
}

/// Report a setup failure and exit with a code that is not a fault's.
fn fail(what: &str) -> !
{
    println!("crashme: {what}");
    std::process::exit(3);
}

/// The first of the two calls the fault happens under.
#[inline(never)]
fn outer(mode: Mode) -> !
{
    inner(std::hint::black_box(mode))
}

/// Fault as `mode` says.
#[inline(never)]
fn inner(mode: Mode) -> !
{
    if let Mode::Vm = mode
    {
        // SAFETY: deliberately invalid: the write faults, memmgr cannot back
        // the null page, and the thread dies before the write returns.
        unsafe {
            core::ptr::write_volatile(core::ptr::null_mut::<u64>(), 0x0BAD_C0DE);
        }
    }
    arch::current::illegal_instruction()
}
