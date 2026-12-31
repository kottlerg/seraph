// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/crash.rs

//! procmgr's crash endpoint end to end, with svctest as the crash service
//! (`services/procmgr/docs/ipc-interface.md` § Crash Endpoint and Debug
//! Authority): svctest's recipe sets `debug_authority = yes`, and the
//! `crash-endpoint` set's boot stages no crashd, so the endpoint is free to take.
//!
//! The phase registers a `crash-registrant` child as the crash service, by a
//! copy of that child's own procmgr cap, and holds the endpoint for it. It is
//! refused a second registration, and one that names no live process
//! ([`registers_live_processes_alone`]), and receives faults on the endpoint
//! until the forwarded page fault of a `crashme vm` child: it attaches to each
//! fault's process and knows the child's when the attached main thread's
//! register file equals the child's own, both held at the fault. It declines
//! every fault, that of `crashme vm` with the child held for a dump
//! (`HOLD_FAULTED`), which ends the child all the same. Two more children check
//! the registry procmgr keeps of the threads the runtime spawns
//! (`REGISTER_THREAD`): `crashme registry-main`, whose main-thread fault's
//! attach lists its two parked threads and not the one that exited, and on
//! which the phase then acts as a crash service that holds it for a dump
//! ([`dump_session`]) and as a debugger ([`debugger_session`]: `LIST_PROCESSES`
//! names it, and `DETACH_PROCESS`, then the death of an attach's watch thread,
//! restore a parked thread's crash binding), and `crashme registry-worker`,
//! whose spawned thread faults under a crash badge of its own, which names its
//! process and the thread, its joined sibling no longer listed. A
//! `crash-foreign-registrar` child then registers the thread of another
//! process, whose fault the phase takes with the registrar held for a dump
//! ([`foreign_dump`]): the decline ends the other process, and the registrar
//! runs on though the dumper lives. `crashme debugger-tag` then checks, with
//! svctest as its debugger ([`debugger_tag_check`]), that a thread that
//! registers with a gone debugger's binding is bound back to the crash
//! endpoint, and that a declaration unbinds an attached debugger and leaves no
//! watch to bind the process back. procmgr then refuses a registration from
//! svctest, which declared itself undebuggable. It then ends the registrant,
//! after which procmgr takes the endpoint back: a `crashme exception` child it
//! spawns dies of its fault though svctest receives nothing. A second
//! registration then succeeds, and is given back the same way, with a thread of
//! svctest still waiting in a receive on it: the take-back ends that receive
//! with `Interrupted`, a third registration succeeds without waiting for the
//! thread, and the second's cap receives nothing more. With crashd staged (a
//! manual boot of any other set) the endpoint is taken and the phase checks
//! only the refusal.

use std::io::Write;
use std::os::seraph::process::ChildExt;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use ipc::{IpcMessage, procmgr_errors, procmgr_labels};
use syscall_abi::{
    CAP_INFO_THREAD_STATE, EXIT_FAULT_BASE, EXIT_KILLED, FAULT_CLASS_EXCEPTION, FAULT_CLASS_UPCALL,
    FAULT_FORWARD_REASON_WORD, FAULT_KIND_VM, FAULT_LABEL, FAULT_REPLY_KILL, RIGHTS_THREAD,
    RIGHTS_THREAD_OBSERVE, SyscallError, THREAD_REGS_FAULT, THREAD_STATE_EXITED,
};

use crate::arch::current::REGS_SIZE;
use crate::bootstrap::Caps;
use crate::phases::budget;
use crate::suspend::{Regs, Suspended};

/// Faults the phase receives, at most, while it waits for its child's:
/// crasher, co-staged, faults on every spawn, and its faults reach the
/// endpoint too.
const MAX_FAULTS: usize = 32;

/// How long the phase waits for a released helper to exit.
const HELPER_EXIT_TIMEOUT: Duration = Duration::from_secs(5);

/// argv[1] of the child whose process a registration names
/// ([`registrant_main`]).
const REGISTRANT_ROLE: &str = "crash-registrant";

/// The badge of a registrant child's creator endpoint.
const REGISTRANT_BADGE: u64 = 0x43_5253;

/// How long the phase waits for a call of a registrant child. A test wait
/// bound.
const REGISTRANT_CALL_MS: u64 = 60_000;

/// Exit code of a registrant child that has no creator endpoint, cannot copy
/// its procmgr cap, or whose call failed.
const REGISTRANT_FAILED: i32 = 2;

/// argv[1] of the child that registers a thread of another process
/// ([`foreign_registrar_main`]).
const FOREIGN_REGISTRAR_ROLE: &str = "crash-foreign-registrar";

/// argv[1] of the process whose thread it registers, which faults
/// ([`foreign_main`]).
const FOREIGN_ROLE: &str = "crash-foreign";

/// How long the phase waits for the registrar to run on once the thread its
/// dump was of is gone. A test wait bound.
const FOREIGN_RELEASE_TIMEOUT: Duration = Duration::from_secs(20);

/// Child-mode dispatch for the argv tokens this module owns. A match
/// diverges; on a miss control returns to the caller.
pub fn reentry_main(role: &str)
{
    match role
    {
        REGISTRANT_ROLE => registrant_main(),
        FOREIGN_REGISTRAR_ROLE => foreign_registrar_main(),
        FOREIGN_ROLE => foreign_main(),
        _ => (),
    }
}

/// The `crash-foreign` role: fault on a page nothing maps.
fn foreign_main() -> !
{
    // SAFETY: the read is meant to fault: address 8 lies in the first page,
    // which no process has mapped, so it reads no object.
    let _ = unsafe { std::ptr::read_volatile(std::ptr::without_provenance::<u8>(8)) };
    panic!("crash_endpoint: a read of the first page did not fault");
}

/// The `crash-foreign-registrar` role: create a `crash-foreign` process, bind
/// its thread's exception class under this process's own badge, so procmgr
/// takes the thread for one of this process, register it, start it, and exit
/// once the phase writes a line.
fn foreign_registrar_main() -> !
{
    let what = "the crash-foreign child";
    let own = std::os::seraph::startup_info().procmgr_endpoint;
    let reply = budget::try_create_role(FOREIGN_ROLE, 0, None, None, None, what);
    let &[process, thread] = reply.caps()
    else
    {
        panic!(
            "crash_endpoint: CREATE_FROM_FILE of {what} replied {:#x}",
            reply.label
        )
    };
    syscall::thread_set_fault_handler(thread, own, FAULT_CLASS_EXCEPTION)
        .unwrap_or_else(|e| panic!("crash_endpoint: binding {what}'s thread failed ({e})"));
    let copy = syscall::cap_derive(thread, RIGHTS_THREAD)
        .unwrap_or_else(|e| panic!("crash_endpoint: deriving {what}'s thread failed ({e})"));
    budget::expect_reply(
        own,
        &IpcMessage::builder(procmgr_labels::REGISTER_THREAD)
            .cap(copy)
            .build(),
        procmgr_errors::SUCCESS,
        "REGISTER_THREAD of the crash-foreign child's thread",
    );
    budget::start(process, what);
    let read = std::io::stdin().read_line(&mut String::new());
    std::process::exit(i32::from(!matches!(read, Ok(n) if n > 0)));
}

/// The `crash-registrant` role: hand the phase a copy of this process's own
/// procmgr cap over the creator endpoint, call it once more, and exit when
/// that call is answered.
fn registrant_main() -> !
{
    let info = std::os::seraph::startup_info();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let Ok(own) = syscall::cap_derive(info.procmgr_endpoint, syscall::RIGHTS_EP_SEND)
    else
    {
        std::process::exit(REGISTRANT_FAILED);
    };
    let hand_over = IpcMessage::builder(1).cap(own).build();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    let handed = unsafe { ipc::ipc_call(info.creator_endpoint, &hand_over, ipc_buf) };
    // SAFETY: as above.
    let ended = unsafe { ipc::ipc_call(info.creator_endpoint, &IpcMessage::new(2), ipc_buf) };
    std::process::exit(
        if handed.is_ok() && ended.is_ok()
        {
            0
        }
        else
        {
            REGISTRANT_FAILED
        },
    )
}

/// A child process svctest registers as the crash service, and whose exit
/// gives the endpoint back.
struct Registrant
{
    process: u64,
    /// The endpoint the child calls.
    calls: u64,
    /// The copy of the child's own procmgr cap it handed over.
    own: u64,
}

impl Registrant
{
    fn spawn() -> Self
    {
        const WHAT: &str = "the crash-registrant child";
        let calls = std::os::seraph::create_endpoint()
            .expect("crash_endpoint: creating the registrant's endpoint");
        let send =
            syscall::cap_derive_badge(calls, syscall::RIGHTS_EP_SEND_GRANT, REGISTRANT_BADGE)
                .expect("crash_endpoint: deriving the registrant's endpoint");
        let reply = budget::try_create_role(REGISTRANT_ROLE, 0, None, None, Some(send), WHAT);
        let &[process, thread] = reply.caps()
        else
        {
            panic!(
                "crash_endpoint: creating {WHAT} replied {:#x} with {} caps",
                reply.label,
                reply.caps().len()
            )
        };
        let _ = syscall::cap_delete(thread);
        budget::start(process, WHAT);
        let handed = Self::take_call(calls);
        let &[own] = handed.caps()
        else
        {
            panic!(
                "crash_endpoint: {WHAT} handed over {} caps",
                handed.caps().len()
            )
        };
        Self {
            process,
            calls,
            own,
        }
    }

    /// Receive one call of the child on `calls` and answer it.
    fn take_call(calls: u64) -> IpcMessage
    {
        let ipc_buf = std::os::seraph::current_ipc_buf();
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        let msg = unsafe { ipc::ipc_recv_timeout(calls, ipc_buf, REGISTRANT_CALL_MS) }
            .expect("crash_endpoint: a call of the registrant child");
        // SAFETY: as above.
        unsafe { ipc::ipc_reply(&IpcMessage::new(0), ipc_buf) }
            .expect("crash_endpoint: answering the registrant child");
        msg
    }

    /// `REGISTER_CRASH_SERVICE` with the child as the service; the reply.
    fn register(&self, authority: u64) -> IpcMessage
    {
        let copy = syscall::cap_derive(self.own, syscall::RIGHTS_EP_SEND)
            .expect("crash_endpoint: copying the registrant's procmgr cap");
        register(authority, copy)
    }

    /// End the child and wait until procmgr reports it exited, so procmgr's
    /// check before it serves any following request finds it gone and takes
    /// the endpoint back; then destroy it. Returns its procmgr cap, which
    /// names no process any more.
    fn end(self) -> u64
    {
        Self::take_call(self.calls);
        assert_eq!(
            budget::finish(self.process, "the crash-registrant child"),
            0,
            "crash_endpoint: the registrant child's exit"
        );
        let _ = syscall::cap_delete(self.process);
        let _ = syscall::cap_delete(self.calls);
        self.own
    }
}

/// A helper thread whose cap names it as a dump's or an attach's watch, and
/// whose exit ends that.
struct WatchThread
{
    thread: u64,
    /// A second observe cap on the helper, kept to see it exit.
    watch: u64,
    release: mpsc::Sender<()>,
    handle: std::thread::JoinHandle<()>,
}

impl WatchThread
{
    fn spawn() -> Self
    {
        let (cap_tx, cap_rx) = mpsc::channel();
        let (release, release_rx) = mpsc::channel::<()>();
        let handle = std::thread::spawn(move || {
            cap_tx
                .send(std::os::seraph::thread::current_thread_cap())
                .expect("crash_endpoint: publishing the helper's cap");
            let _ = release_rx.recv();
        });
        let own = cap_rx.recv().expect("crash_endpoint: the helper's cap");
        let thread = syscall::cap_derive(own, RIGHTS_THREAD_OBSERVE)
            .expect("crash_endpoint: deriving the helper's cap");
        let watch = syscall::cap_derive(own, RIGHTS_THREAD_OBSERVE)
            .expect("crash_endpoint: deriving the helper's watch cap");
        Self {
            thread,
            watch,
            release,
            handle,
        }
    }

    /// End the helper and wait until its watch cap shows it gone, exited or
    /// the cap revoked, so procmgr's check before it serves any following
    /// request finds it gone, and ends the dump or restores the attached
    /// process's crash bindings. The join's reclaim revokes every cap derived
    /// from the helper's, the watch cap and the one procmgr keeps among them
    /// (runtime/ruststd/README.md § Thread capability).
    fn end(self)
    {
        let _ = self.release.send(());
        self.handle
            .join()
            .expect("crash_endpoint: joining the helper");
        let start = Instant::now();
        loop
        {
            match syscall::cap_info(self.watch, CAP_INFO_THREAD_STATE)
            {
                Ok(packed) if (packed >> 32) as u32 != THREAD_STATE_EXITED =>
                {}
                _ => break,
            }
            assert!(
                start.elapsed() < HELPER_EXIT_TIMEOUT,
                "crash_endpoint: the helper did not exit"
            );
            let _ = syscall::thread_yield();
        }
        let _ = syscall::cap_delete(self.watch);
    }
}

/// How long [`StaleReceiver`]'s receive waits when nothing ends it: past the
/// take-back of its cap and the registration after that, which waits for
/// procmgr's decliner, `PARK_CHECK_MS` (100 ms) at most on an idle machine.
const STALE_RECEIVE_MS: u64 = 5_000;

/// A thread of a crash service that is gone, waiting in a receive its cap was
/// taken back under.
struct StaleReceiver(std::thread::JoinHandle<Result<(), i64>>);

impl StaleReceiver
{
    /// Receive on `endpoint` on a thread of its own, and return once it is
    /// about to wait. A fault it takes is declined.
    fn wait_on(endpoint: u64) -> Self
    {
        let (ready, waiting) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            let ipc_buf = std::os::seraph::current_ipc_buf();
            let _ = ready.send(());
            // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
            unsafe { ipc::ipc_recv_timeout(endpoint, ipc_buf, STALE_RECEIVE_MS) }.map(|_| {
                // SAFETY: as above.
                let _ = unsafe { ipc::ipc_reply(&IpcMessage::new(FAULT_REPLY_KILL), ipc_buf) };
            })
        });
        waiting
            .recv()
            .expect("crash_endpoint: starting the stale receiver");
        // Past the send above only the receive is left; let it park.
        std::thread::sleep(Duration::from_millis(100));
        Self(handle)
    }

    /// The receive's end: `Ok` when it took a message.
    fn end(self) -> Result<(), i64>
    {
        self.0
            .join()
            .expect("crash_endpoint: joining the stale receiver")
    }
}

/// Call `cap` with `msg` and return the reply.
fn call(cap: u64, msg: &IpcMessage, what: &str) -> IpcMessage
{
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_call(cap, msg, std::os::seraph::current_ipc_buf()) }
        .unwrap_or_else(|e| panic!("crash_endpoint: {what}: ipc_call failed ({e})"))
}

/// A capability that names no live process registers nothing: a Thread cap,
/// which procmgr cannot tell whose it is, a cap on another endpoint, and
/// `ended` (moved), the procmgr cap of a process that is gone.
fn registers_live_processes_alone(authority: u64, ended: u64)
{
    let watch = WatchThread::spawn();
    assert_eq!(
        register(authority, watch.thread).label,
        procmgr_errors::INVALID_ARGUMENT,
        "crash_endpoint: a registration with a Thread cap"
    );
    watch.end();
    let endpoint =
        std::os::seraph::create_endpoint().expect("crash_endpoint: creating another endpoint");
    let send = syscall::cap_derive(endpoint, syscall::RIGHTS_EP_SEND)
        .expect("crash_endpoint: deriving another endpoint's cap");
    assert_eq!(
        register(authority, send).label,
        procmgr_errors::INVALID_ARGUMENT,
        "crash_endpoint: a registration with a cap on another endpoint"
    );
    let _ = syscall::cap_delete(endpoint);
    assert_eq!(
        register(authority, ended).label,
        procmgr_errors::INVALID_BADGE,
        "crash_endpoint: a registration of a process that is gone"
    );
}

/// `REGISTER_CRASH_SERVICE` with `service` (moved), for a registration to
/// succeed a copy of the service's own procmgr cap; the reply.
fn register(authority: u64, service: u64) -> IpcMessage
{
    call(
        authority,
        &IpcMessage::builder(procmgr_labels::REGISTER_CRASH_SERVICE)
            .cap(service)
            .build(),
        "REGISTER_CRASH_SERVICE",
    )
}

/// The registers of a thread held at a fault or in an upcall's delivery, or
/// `None` for any other: one that runs does not read, and one blocked in a
/// syscall reads as such.
fn held_regs(thread: u64) -> Option<Regs>
{
    let mut regs = [0u8; REGS_SIZE];
    let read = syscall::thread_read_regs(thread, 0, &mut regs).ok()?;
    (read.held == THREAD_REGS_FAULT).then_some(regs)
}

/// Spawn `/system/tests/fixtures/programs/crashme <mode>`.
fn crashme(mode: &str) -> std::process::Child
{
    Command::new("/system/tests/fixtures/programs/crashme")
        .arg(mode)
        .stdout(Stdio::null())
        .spawn()
        .expect("crash_endpoint: spawning crashme")
}

/// Check that `child` died of a fault.
#[expect(
    clippy::cast_sign_loss,
    reason = "exit reasons are non-negative; the cast preserves them"
)]
fn expect_fault_death(mut child: std::process::Child, what: &str)
{
    let status = child.wait().expect("crash_endpoint: waiting for crashme");
    let reason = status.code().map(|c| c as u64);
    assert!(
        reason.is_some_and(|r| (EXIT_FAULT_BASE..EXIT_KILLED).contains(&r)),
        "crash_endpoint: {what}: crashme exited {status}, not of a fault"
    );
}

/// The fault of a `crashme` child the phase takes, and what it checks of
/// the attach that reaches it.
#[derive(Clone, Copy)]
enum ChildFault
{
    /// `crashme vm`: its main thread's forwarded page fault; the child holds
    /// its main thread alone.
    MainVm,
    /// `crashme registry-main`: its main thread's fault, with two parked
    /// threads registered and a detached one exited, which is not listed.
    RegistryMain,
    /// `crashme registry-worker`: a spawned thread's fault after its sibling
    /// was joined, which is not listed; the fault's badge is the thread's
    /// crash badge, which names its process and it.
    RegistryWorker,
}

impl ChildFault
{
    /// Whether the fault `msg`, whose attach replied `reply`, is the
    /// child's: the attached main thread and the child's hold the same
    /// registers. A spawned thread faults while the child's main thread runs,
    /// so for its fault the main thread is suspended for the look, and runs
    /// on after it: when the fault is another process's, the child goes on to
    /// release its faulting thread.
    fn is_childs(self, msg: &IpcMessage, reply: &IpcMessage, child_thread: u64) -> bool
    {
        if reply.label != procmgr_errors::SUCCESS
        {
            return false;
        }
        let mut suspended = None;
        if let ChildFault::RegistryWorker = self
        {
            if msg.badge == reply.word(procmgr_labels::ATTACH_WORD_PROCESS_BADGE)
            {
                return false;
            }
            let what = "crash_endpoint: the child's main thread";
            let held = Suspended::new(&[child_thread], what);
            held.await_delivered(what);
            suspended = Some(held);
        }
        let same = reply.caps().first().is_some_and(|&thread| {
            let regs = held_regs(thread);
            regs.is_some() && regs == held_regs(child_thread)
        });
        drop(suspended);
        same
    }

    /// Check the attach `reply` to the child's fault `msg`.
    fn check(self, msg: &IpcMessage, reply: &IpcMessage)
    {
        let named = reply.word(procmgr_labels::ATTACH_WORD_NAMED_THREAD);
        let process = reply.word(procmgr_labels::ATTACH_WORD_PROCESS_BADGE);
        match self
        {
            ChildFault::MainVm =>
            {
                assert_eq!(reply.word(0), 1, "crash_endpoint: attached thread count");
                assert_eq!(msg.word(0), FAULT_KIND_VM, "crash_endpoint: fault kind");
                assert!(
                    msg.word_count() > FAULT_FORWARD_REASON_WORD,
                    "crash_endpoint: the page fault did not come forwarded by the pager"
                );
            }
            ChildFault::RegistryMain =>
            {
                assert_eq!(
                    reply.word(0),
                    3,
                    "crash_endpoint: the main thread and two parked ones, not the exited one"
                );
                assert_eq!(
                    named, 0,
                    "crash_endpoint: a process badge names the main thread"
                );
                assert_eq!(process, msg.badge, "crash_endpoint: the process badge");
                for &thread in reply.caps()
                {
                    let packed = syscall::cap_info(thread, CAP_INFO_THREAD_STATE)
                        .expect("crash_endpoint: a listed thread's state");
                    assert_ne!(
                        (packed >> 32) as u32,
                        THREAD_STATE_EXITED,
                        "crash_endpoint: an exited thread is listed"
                    );
                }
            }
            ChildFault::RegistryWorker =>
            {
                assert_eq!(
                    reply.word(0),
                    2,
                    "crash_endpoint: the main thread and the faulting one, not the joined one"
                );
                assert_eq!(
                    named, 1,
                    "crash_endpoint: the crash badge names the spawned thread"
                );
                assert!(
                    reply.caps().get(1).copied().and_then(held_regs).is_some(),
                    "crash_endpoint: the named thread is not fault-blocked"
                );
            }
        }
    }
}

/// The dump of a registered thread that runs in another process's space: take
/// the fault of the thread a `crash-foreign-registrar` child registered, hold
/// the registrar for its dump (`HOLD_FAULTED` under the thread's crash badge)
/// and decline the fault, which ends the other process. The dumper lives on,
/// so what gives the registrar back is that the thread is gone while the
/// registrar's space is not, which procmgr finds at the latest once it has torn
/// the other process down, with no request of the phase: the registrar then
/// reads the line the phase wrote and exits.
fn foreign_dump(endpoint: u64, authority: u64)
{
    let mut child = Command::new("/system/tests/svctest")
        .arg(FOREIGN_REGISTRAR_ROLE)
        .stdin(Stdio::piped())
        .spawn()
        .expect("crash_endpoint: spawning the foreign registrar");
    let mut stdin = child.stdin.take().expect("the registrar's stdin is piped");
    let registrar = child.main_thread_cap();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let dumper = WatchThread::spawn();
    let mut held = false;
    for _ in 0..MAX_FAULTS
    {
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        let msg = unsafe { ipc::ipc_recv(endpoint, ipc_buf) }
            .expect("crash_endpoint: ipc_recv on the crash endpoint");
        // A fault under a crash badge is of a registered thread, and the one
        // thread that faults so here is the registrar's: crasher's faults are
        // its main thread's.
        held =
            procmgr_labels::THREAD_CRASH_BINDING == ipc::badge::Badge::from_raw(msg.badge).kind();
        if held
        {
            assert_eq!(
                hold_faulted(authority, msg.badge, dumper.thread),
                procmgr_errors::SUCCESS,
                "crash_endpoint: the dump of a registered thread of another space"
            );
            let mut word = [0u8; 8];
            syscall::thread_read_regs(registrar, 0, &mut word).unwrap_or_else(|e| {
                panic!("crash_endpoint: reading the registrar held for a dump ({e})")
            });
        }
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        unsafe { ipc::ipc_reply(&IpcMessage::new(FAULT_REPLY_KILL), ipc_buf) }
            .expect("crash_endpoint: declining a fault");
        if held
        {
            break;
        }
    }
    assert!(
        held,
        "crash_endpoint: the foreign thread's fault never arrived"
    );
    stdin
        .write_all(b"go\n")
        .expect("crash_endpoint: writing to the registrar");
    let start = Instant::now();
    let status = loop
    {
        if let Some(status) = child
            .try_wait()
            .expect("crash_endpoint: waiting for the registrar")
        {
            break status;
        }
        assert!(
            start.elapsed() < FOREIGN_RELEASE_TIMEOUT,
            "crash_endpoint: the registrar stays held by the dump of a thread that is gone"
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    assert!(
        status.success(),
        "crash_endpoint: the foreign registrar exited {status:?}"
    );
    dumper.end();
}

/// Receive faults on `endpoint`, declining each, until `child`'s `fault`.
/// Each fault's process is attached to (`ATTACH_PROCESS`, by the fault's
/// badge), and [`ChildFault::is_childs`] tells the child's apart from those
/// of other processes (crasher, co-staged, faults on every spawn). The fault
/// of [`ChildFault::MainVm`] is declined with the child held for its dump:
/// returns the dumper then, which the caller ends once the child is dead.
fn take_child_fault(
    endpoint: u64,
    authority: u64,
    child: &std::process::Child,
    fault: ChildFault,
) -> Option<WatchThread>
{
    let mut dumper = None;
    let child_thread = child.main_thread_cap();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    for _ in 0..MAX_FAULTS
    {
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        let msg = unsafe { ipc::ipc_recv(endpoint, ipc_buf) }
            .expect("crash_endpoint: ipc_recv on the crash endpoint");
        assert_eq!(
            msg.label, FAULT_LABEL,
            "crash_endpoint: not a fault message"
        );
        let reply = call(
            authority,
            &IpcMessage::builder(procmgr_labels::ATTACH_PROCESS)
                .word(0, msg.badge)
                .word(1, 0)
                .build(),
            "ATTACH_PROCESS",
        );
        let ours = fault.is_childs(&msg, &reply, child_thread);
        if ours
        {
            fault.check(&msg, &reply);
            let process = reply.word(procmgr_labels::ATTACH_WORD_PROCESS_BADGE);
            match fault
            {
                ChildFault::MainVm =>
                {
                    dumper = Some(held_for_dump(authority, process));
                }
                ChildFault::RegistryMain =>
                {
                    dump_session(authority, process, reply.caps());
                    debugger_session(authority, process, reply.caps());
                }
                ChildFault::RegistryWorker =>
                {}
            }
        }
        for &cap in reply.caps()
        {
            let _ = syscall::cap_delete(cap);
        }
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        unsafe { ipc::ipc_reply(&IpcMessage::new(FAULT_REPLY_KILL), ipc_buf) }
            .expect("crash_endpoint: declining a fault");
        if ours
        {
            return dumper;
        }
    }
    panic!("crash_endpoint: the child's fault never arrived");
}

/// The badge a debugger's binding carries in [`debugger_session`]: procmgr's
/// debugger binding kind over identity 1, as procmgr requires of a debugger.
pub(super) const DEBUGGER_BADGE: u64 = ipc::badge::Badge::with_identity_bits(
    procmgr_labels::DEBUGGER_BINDING,
    ipc::badge::Rights::NONE,
    1,
)
.raw();

/// The badge `thread`'s exception class is bound under.
fn exception_badge(thread: u64, what: &str) -> Option<u64>
{
    class_badge(thread, FAULT_CLASS_EXCEPTION, what)
}

/// The badge `thread`'s `class` is bound under.
fn class_badge(thread: u64, class: u64, what: &str) -> Option<u64>
{
    syscall::thread_get_fault_handler(thread, class)
        .unwrap_or_else(|e| panic!("crash_endpoint: {what}: reading the binding ({e})"))
}

/// Walk `LIST_PROCESSES` for `process`; its name.
fn listed_name(authority: u64, process: u64) -> Option<Vec<u8>>
{
    find_listed(authority, |badge, _| badge == process).map(|(_, name)| name)
}

/// Walk `LIST_PROCESSES` for the first live process named `name`; its badge.
pub(crate) fn badge_named(authority: u64, name: &[u8]) -> Option<u64>
{
    find_listed(authority, |_, listed| listed == name).map(|(badge, _)| badge)
}

/// Walk `LIST_PROCESSES` for every live process named `name`; their badges.
pub(crate) fn badges_named(authority: u64, name: &[u8]) -> Vec<u64>
{
    let badges = core::cell::RefCell::new(Vec::new());
    let _ = find_listed(authority, |badge, listed| {
        if listed == name
        {
            badges.borrow_mut().push(badge);
        }
        false
    });
    badges.into_inner()
}

/// Walk `LIST_PROCESSES` for the first entry `matches` accepts; its badge
/// and name.
pub(crate) fn find_listed(
    authority: u64,
    matches: impl Fn(u64, &[u8]) -> bool,
) -> Option<(u64, Vec<u8>)>
{
    let mut cursor = None;
    loop
    {
        let reply = call(
            authority,
            &IpcMessage::builder(procmgr_labels::LIST_PROCESSES)
                .word(0, u64::from(cursor.is_some()))
                .word(1, cursor.unwrap_or(0))
                .build(),
            "LIST_PROCESSES",
        );
        assert_eq!(
            reply.label,
            procmgr_errors::SUCCESS,
            "crash_endpoint: LIST_PROCESSES with the authority"
        );
        let words = reply.words();
        let count = usize::try_from(words.first().copied().unwrap_or(0)).unwrap_or(0);
        let mut name = [0u8; ipc::svcmgr_labels::NAME_MAX];
        for i in 0..count
        {
            let (badge, len) = procmgr_labels::unpack_list_entry(words, i, &mut name)
                .expect("crash_endpoint: a LIST_PROCESSES entry");
            let entry_name = name
                .get(..len)
                .expect("crash_endpoint: a LIST_PROCESSES name length within NAME_MAX");
            if matches(badge, entry_name)
            {
                return Some((badge, entry_name.to_vec()));
            }
            cursor = Some(badge);
        }
        if count < procmgr_labels::LIST_PROCESSES_PAGE
        {
            return None;
        }
    }
}

/// `HOLD_FAULTED` naming the faulted thread `named`, with `watch` as the
/// dumper's thread; the reply's label.
fn hold_faulted(authority: u64, named: u64, watch: u64) -> u64
{
    call(
        authority,
        &IpcMessage::builder(procmgr_labels::HOLD_FAULTED)
            .word(0, named)
            .cap(watch)
            .build(),
        "HOLD_FAULTED",
    )
    .label
}

/// Hold `process`, whose main thread's fault svctest received, for a dump of a
/// new dumper's; the dumper.
fn held_for_dump(authority: u64, process: u64) -> WatchThread
{
    let dumper = WatchThread::spawn();
    assert_eq!(
        hold_faulted(authority, process, dumper.thread),
        procmgr_errors::SUCCESS,
        "crash_endpoint: the dump of a process at its fault"
    );
    dumper
}

/// What a crash service does to `crashme registry-main`, its main thread held
/// at its fault and `threads` the caps its attach returned: it names a parked
/// thread, at no fault, for a dump, and is refused; it holds the process
/// for the dump of the main thread's fault, where every thread reads, and no
/// second dump and no debugger is let in; and it dies, after which procmgr's
/// check before its next request ends the dump, since svctest still holds
/// the fault. [`debugger_session`]'s attach then finds no dump.
fn dump_session(authority: u64, process: u64, threads: &[u64])
{
    let parked = *threads
        .get(1)
        .expect("crash_endpoint: a parked thread's cap");
    let crash_badge = exception_badge(parked, "a parked thread")
        .expect("crash_endpoint: a registered thread bound to the crash endpoint");
    let refused = |named: u64, code: u64, what: &str| {
        let other = WatchThread::spawn();
        assert_eq!(
            hold_faulted(authority, named, other.thread),
            code,
            "crash_endpoint: {what}"
        );
        other.end();
    };

    refused(
        crash_badge,
        procmgr_errors::INVALID_ARGUMENT,
        "a dump of a thread at no fault",
    );
    let dumper = held_for_dump(authority, process);
    for &thread in threads
    {
        let mut word = [0u8; 8];
        syscall::thread_read_regs(thread, 0, &mut word)
            .unwrap_or_else(|e| panic!("crash_endpoint: reading a thread of a dump ({e})"));
    }
    refused(process, procmgr_errors::SPACE_HELD, "a second dump");
    let debugger = WatchThread::spawn();
    assert_eq!(
        attach_watched(authority, process, &debugger).label,
        procmgr_errors::SPACE_HELD,
        "crash_endpoint: a debugger's attach to a process held for its dump"
    );
    debugger.end();
    dumper.end();
}

/// `ATTACH_PROCESS` to `process` with `debugger` as the watch; the reply.
fn attach_watched(authority: u64, process: u64, debugger: &WatchThread) -> IpcMessage
{
    call(
        authority,
        &IpcMessage::builder(procmgr_labels::ATTACH_PROCESS)
            .word(0, process)
            .word(1, 0)
            .cap(debugger.thread)
            .build(),
        "ATTACH_PROCESS with a watch",
    )
}

/// What a debugger does to `crashme registry-main`, its main thread held at
/// its fault and `threads` the caps its attach returned: it finds the
/// process by name (`LIST_PROCESSES`), binds a parked thread's exception and
/// upcall classes to an endpoint of its own, and hands the thread back
/// (`DETACH_PROCESS`), which restores the crash binding and unbinds the
/// upcall class; then it attaches with a watch, binds the thread again, and
/// dies, its watch thread exiting, after which procmgr's check before its
/// next request does the same unasked. procmgr leaves the main thread,
/// whose binding is already its own, so the fault stays svctest's to
/// decline.
fn debugger_session(authority: u64, process: u64, threads: &[u64])
{
    assert_eq!(
        listed_name(authority, process).as_deref(),
        Some(&b"/system/tests/fixtures/programs/crashme"[..]),
        "crash_endpoint: LIST_PROCESSES names the child by its argv[0]"
    );
    let parked = *threads
        .get(1)
        .expect("crash_endpoint: a parked thread's cap");
    let crash_badge = exception_badge(parked, "a parked thread")
        .expect("crash_endpoint: a registered thread bound to the crash endpoint");
    let endpoint = std::os::seraph::create_endpoint().expect("crash_endpoint: a debugger endpoint");
    let send = syscall::cap_derive_badge(endpoint, syscall::RIGHTS_EP_SEND, DEBUGGER_BADGE)
        .expect("crash_endpoint: a debugger SEND");
    let bind = || {
        syscall::thread_set_fault_handler(parked, send, FAULT_CLASS_EXCEPTION | FAULT_CLASS_UPCALL)
            .expect("crash_endpoint: binding the parked thread");
        assert_eq!(
            exception_badge(parked, "the debugger's bind"),
            Some(DEBUGGER_BADGE)
        );
    };
    let upcall_unbound = |what: &str| {
        assert_eq!(
            class_badge(parked, FAULT_CLASS_UPCALL, what),
            None,
            "crash_endpoint: {what} leaves the debugger's upcall binding"
        );
    };

    bind();
    let reply = call(
        authority,
        &IpcMessage::builder(procmgr_labels::DETACH_PROCESS)
            .word(0, process)
            .build(),
        "DETACH_PROCESS",
    );
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "crash_endpoint: DETACH_PROCESS with the authority"
    );
    assert_eq!(
        exception_badge(parked, "after DETACH_PROCESS"),
        Some(crash_badge),
        "crash_endpoint: DETACH_PROCESS restores the crash badge"
    );
    upcall_unbound("DETACH_PROCESS");

    let debugger = WatchThread::spawn();
    let reply = attach_watched(authority, process, &debugger);
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "crash_endpoint: an attach with a watch"
    );
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    let dumper = WatchThread::spawn();
    assert_eq!(
        hold_faulted(authority, process, dumper.thread),
        procmgr_errors::INVALID_ARGUMENT,
        "crash_endpoint: a dump of a process a debugger is attached to"
    );
    dumper.end();
    bind();
    debugger.end();
    // procmgr's check before it serves the request finds the watch gone.
    let _ = listed_name(authority, process);
    assert_eq!(
        exception_badge(parked, "after the watch's exit"),
        Some(crash_badge),
        "crash_endpoint: the debugger's death restores the crash badge"
    );
    upcall_unbound("the debugger's death");
    let _ = syscall::cap_delete(send);
    let _ = syscall::cap_delete(endpoint);
}

/// How long the phase waits, at most, for a child to act on a step.
const STEP_TIMEOUT: Duration = Duration::from_secs(5);

/// Drive `crashme debugger-tag`, as a debugger that binds its main thread
/// under a debugger's binding (`procmgr_labels::DEBUGGER_BINDING`): first with
/// no debugger watched, so the thread the child then spawns, which copies
/// that binding, is bound back to the crash endpoint at its registration;
/// then attached with a watch, after which the child declares itself
/// undebuggable, which unbinds the debugger's bindings, and the watch's end
/// binds nothing back. The child checks its side and exits 0 when it holds.
fn debugger_tag_check(authority: u64)
{
    use std::io::{BufRead, BufReader, Write};

    let mut child = Command::new("/system/tests/fixtures/programs/crashme")
        .arg("debugger-tag")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("crash_endpoint: spawning crashme debugger-tag");
    let main = child.main_thread_cap();
    let mut steps = child
        .stdin
        .take()
        .expect("crash_endpoint: the child's stdin");
    let mut report = BufReader::new(
        child
            .stdout
            .take()
            .expect("crash_endpoint: the child's stdout"),
    );
    let mut line = String::new();
    let endpoint = std::os::seraph::create_endpoint().expect("crash_endpoint: a debugger endpoint");
    let send = syscall::cap_derive_badge(endpoint, syscall::RIGHTS_EP_SEND, DEBUGGER_BADGE)
        .expect("crash_endpoint: a debugger SEND");
    let bind = || {
        syscall::thread_set_fault_handler(main, send, FAULT_CLASS_EXCEPTION | FAULT_CLASS_UPCALL)
            .expect("crash_endpoint: binding the child's main thread");
    };

    // No debugger is watched for the child: its next thread registers with
    // a gone debugger's binding.
    bind();
    writeln!(steps).expect("crash_endpoint: the first step");
    // The child's report of the first step: its thread has registered, before
    // the attach below watches a debugger.
    report
        .read_line(&mut line)
        .expect("crash_endpoint: the child's first report");
    assert!(
        line.contains("took the binding back: true"),
        "crash_endpoint: a registration with a gone debugger's binding: {line}"
    );

    let process = badge_named(authority, b"/system/tests/fixtures/programs/crashme")
        .expect("crash_endpoint: LIST_PROCESSES lists crashme debugger-tag");
    let debugger = WatchThread::spawn();
    let reply = call(
        authority,
        &IpcMessage::builder(procmgr_labels::ATTACH_PROCESS)
            .word(0, process)
            .word(1, 0)
            .cap(debugger.thread)
            .build(),
        "ATTACH_PROCESS of crashme debugger-tag",
    );
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "crash_endpoint: an attach with a watch to crashme debugger-tag"
    );
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    bind();
    writeln!(steps).expect("crash_endpoint: the second step");
    let start = Instant::now();
    while exception_badge(main, "the declaring child").is_some()
    {
        assert!(
            start.elapsed() < STEP_TIMEOUT,
            "crash_endpoint: the declaration left the debugger's binding"
        );
        let _ = syscall::thread_yield();
    }
    debugger.end();
    // procmgr's check before it serves the request finds the watch gone,
    // had the declaration left it.
    let _ = listed_name(authority, process);
    assert_eq!(
        exception_badge(main, "after the watch's end"),
        None,
        "crash_endpoint: a declared process was bound back when its debugger's watch ended"
    );
    drop(steps);
    line.clear();
    let _ = report.read_line(&mut line);
    assert!(
        line.contains("unbound the debugger: true"),
        "crash_endpoint: the declaration while a debugger is attached: {line}"
    );
    let status = child
        .wait()
        .expect("crash_endpoint: waiting for crashme debugger-tag");
    assert!(
        status.success(),
        "crash_endpoint: crashme debugger-tag exited {status}"
    );
    let _ = syscall::cap_delete(send);
    let _ = syscall::cap_delete(endpoint);
}

/// svctest declared itself undebuggable, so procmgr refuses to register a
/// thread of it (`REGISTER_THREAD`, `NOT_ATTACHABLE`), as its runtime's
/// first registration found, and first unbinds the thread as the declaration
/// unbinds a declared process's threads: a helper thread bound under the
/// debugger's binding comes back unbound.
fn expect_registration_refused()
{
    let (cap_tx, cap_rx) = mpsc::channel();
    let (release, release_rx) = mpsc::channel::<()>();
    let helper = std::thread::spawn(move || {
        cap_tx
            .send(std::os::seraph::thread::current_thread_cap())
            .expect("crash_endpoint: publishing the helper's cap");
        let _ = release_rx.recv();
    });
    let own = cap_rx.recv().expect("crash_endpoint: the helper's cap");
    let endpoint = std::os::seraph::create_endpoint().expect("crash_endpoint: a debugger endpoint");
    let send = syscall::cap_derive_badge(endpoint, syscall::RIGHTS_EP_SEND, DEBUGGER_BADGE)
        .expect("crash_endpoint: a debugger SEND");
    syscall::thread_set_fault_handler(own, send, FAULT_CLASS_EXCEPTION | FAULT_CLASS_UPCALL)
        .expect("crash_endpoint: binding the helper under a debugger's binding");
    let thread = syscall::cap_derive(own, RIGHTS_THREAD)
        .expect("crash_endpoint: deriving a thread cap to register");
    let procmgr = std::os::seraph::startup_info().procmgr_endpoint;
    let reply = call(
        procmgr,
        &IpcMessage::builder(procmgr_labels::REGISTER_THREAD)
            .cap(thread)
            .build(),
        "REGISTER_THREAD",
    );
    assert_eq!(
        reply.label,
        procmgr_errors::NOT_ATTACHABLE,
        "crash_endpoint: a registration from a process that declared no-debug"
    );
    assert_eq!(
        (
            exception_badge(own, "the refused helper"),
            class_badge(own, FAULT_CLASS_UPCALL, "the refused helper")
        ),
        (None, None),
        "crash_endpoint: a refused registration of a declared process left a debugger's binding"
    );
    let _ = release.send(());
    helper.join().expect("crash_endpoint: joining the helper");
    let _ = syscall::cap_delete(send);
    let _ = syscall::cap_delete(endpoint);
}

#[expect(
    clippy::large_stack_frames,
    reason = "the request and reply `IpcMessage`s of its calls (568 B each) and the builder's \
              copy; on the 32 KiB main-thread stack of svctest"
)]
pub fn crash_endpoint_phase(caps: &Caps)
{
    let authority = caps.debug_authority;
    assert_ne!(authority, 0, "crash_endpoint: no debug authority delivered");

    let first = Registrant::spawn();
    let reply = first.register(authority);
    if reply.label == procmgr_errors::CRASH_SERVICE_PRESENT
    {
        let _ = syscall::cap_delete(first.end());
        std::os::seraph::log!("crash_endpoint: refusal checked with a crash service registered");
        return;
    }
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "crash_endpoint: registration"
    );
    let endpoint = *reply
        .caps()
        .first()
        .expect("crash_endpoint: registration returned no RECV cap");

    let second = Registrant::spawn();
    assert_eq!(
        second.register(authority).label,
        procmgr_errors::CRASH_SERVICE_PRESENT,
        "crash_endpoint: a second registration while the first lives"
    );
    registers_live_processes_alone(authority, second.end());

    let child = crashme("vm");
    let dumper = take_child_fault(endpoint, authority, &child, ChildFault::MainVm);
    expect_fault_death(child, "while registered");
    dumper
        .expect("crash_endpoint: the dumper of the child")
        .end();
    let child = crashme("registry-main");
    take_child_fault(endpoint, authority, &child, ChildFault::RegistryMain);
    expect_fault_death(child, "registry-main");
    let child = crashme("registry-worker");
    take_child_fault(endpoint, authority, &child, ChildFault::RegistryWorker);
    expect_fault_death(child, "registry-worker");
    foreign_dump(endpoint, authority);
    debugger_tag_check(authority);
    expect_registration_refused();

    // The registrant's exit gives the endpoint back: the next procmgr
    // request finds it gone, and procmgr's decliner declines the fault.
    let _ = syscall::cap_delete(first.end());
    expect_fault_death(crashme("exception"), "after the take-back");

    let again = Registrant::spawn();
    let reply = again.register(authority);
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "crash_endpoint: registration after the take-back"
    );
    let stale = *reply
        .caps()
        .first()
        .expect("crash_endpoint: the second registration returned no RECV cap");
    let receiver = StaleReceiver::wait_on(stale);
    let _ = syscall::cap_delete(again.end());
    let third = Registrant::spawn();
    let start = Instant::now();
    let reply = third.register(authority);
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "crash_endpoint: registration over a waiting receiver"
    );
    assert!(
        start.elapsed() < Duration::from_millis(STALE_RECEIVE_MS),
        "crash_endpoint: the registration waited for the stale receiver"
    );
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let after = unsafe { ipc::ipc_try_recv(stale, std::os::seraph::current_ipc_buf()) };
    assert!(
        matches!(after, Err(e) if e == SyscallError::InvalidCapability as i64),
        "crash_endpoint: a RECV cap taken back still receives"
    );
    assert_eq!(
        receiver.end(),
        Err(SyscallError::Interrupted as i64),
        "crash_endpoint: the take-back did not end the receive waiting under the cap"
    );
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    let _ = syscall::cap_delete(third.end());
    // A request, before which procmgr's check takes the endpoint back.
    let reply = call(
        authority,
        &IpcMessage::builder(procmgr_labels::ATTACH_PROCESS)
            .word(0, 0)
            .word(1, 0)
            .build(),
        "ATTACH_PROCESS of no process",
    );
    assert_eq!(
        reply.label,
        procmgr_errors::INVALID_BADGE,
        "crash_endpoint: attach to a badge no process carries"
    );
    let _ = syscall::cap_delete(endpoint);
}
