// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/src/crash.rs

//! The crash endpoint: the exception-class handler endpoint of every process
//! procmgr creates, until the process declares itself undebuggable
//! (`DECLARE_NO_DEBUG`), and who receives on it.
//!
//! procmgr creates the endpoint at startup and binds each such process's
//! main thread to it at creation, badged with the process badge; the runtime
//! copies the binding onto every thread the process spawns. While no crash
//! service is registered, procmgr's decliner thread receives on it and
//! declines every fault, so a fault takes the outcome it has with no handler.
//! A crash service that registers (`REGISTER_CRASH_SERVICE`) receives a
//! `RECV` cap on it, and the decliner parks; when that service is gone, the
//! decliner receives again, faults already queued included
//! (`services/procmgr/docs/ipc-interface.md` § `REGISTER_CRASH_SERVICE`).
//!
//! The decliner is a thread of its own so that a receive on the endpoint
//! never waits behind procmgr's request workers. The handover sends nothing on
//! the endpoint, which a thread of an earlier crash service can still be
//! waiting on (below) and would then take: the worker serving the
//! registration signals the decliner ([`park_decliner`]), which looks for the
//! signal between two receives, so it parks holding no fault, and signals
//! back. Its receive waits [`PARK_CHECK_MS`] at most, so the worker waits on
//! procmgr's own thread alone, for a bounded time. The faults still queued
//! are the new service's. No stop is involved, and no fault is ever left with
//! a decliner that does not run.
//!
//! The service's `RECV` cap is derived from one procmgr keeps
//! ([`Registrant`]) and revokes when it takes the endpoint back, so no later
//! receive of that service succeeds. A receive a thread of it was already
//! waiting in does not end, since procmgr's own cap still carries the right:
//! that thread, if it outlives the registered one, can take one fault after
//! the take-back, and the faulting thread waits until it answers or ends. The
//! service could hold the same fault while it was registered, and its debug
//! authority stops any process it can hold a fault of.
//!
//! A registration, its undoing, and the check that takes the endpoint back
//! run on procmgr's request workers and on its reaper thread, so each holds
//! [`REGISTRATION`] throughout: two registrations cannot both find no
//! registrant, and a check cannot take back a registration whose park call
//! is still in flight. An undoing runs after its registration released the
//! lock, so it names the registration by its generation ([`Registered`]) and
//! undoes nothing once a check has taken that one back.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use ipc::IpcMessage;
use ipc::procmgr_labels::{CRASH_TABLE, CrashOp};
use ipc::serve::{Reply, next_request_timeout};
use process_table::crash_registrant::{Registrant, Registration};
use syscall_abi::{FAULT_FORWARD_REASON_WORD, FAULT_KIND_VM, FAULT_REPLY_KILL, SyscallError};

/// The crash endpoint (procmgr's full cap on it); 0 when it could not be
/// created, and no process is then bound to it.
static ENDPOINT: AtomicU64 = AtomicU64::new(0);

/// The notification the parked decliner waits on.
static WAKE: AtomicU64 = AtomicU64::new(0);

/// The notification that asks the decliner to park.
static PARK: AtomicU64 = AtomicU64::new(0);

/// The notification the decliner signals once it has parked.
static PARKED: AtomicU64 = AtomicU64::new(0);

/// How long, in milliseconds, one receive of the decliner waits before it
/// looks for a request to park, and so about the longest a registration waits
/// for it. A tuning value that bounds no capacity: the decliner wakes this
/// often while no crash service is registered, and not at all once one is.
const PARK_CHECK_MS: u64 = 100;

/// The registered crash service: its Thread cap and the source of its `RECV`
/// cap in procmgr's `CSpace`, and its registration's generation
/// ([`Registrant`]). Held by [`register`],
/// [`unregister`] and [`check_registrant`] for their whole run, apart from
/// their log lines, which follow its release. [`register`] holds it across
/// its wait for the decliner to park ([`park_decliner`]): the decliner,
/// procmgr's own thread, parks without taking any lock, so the wait cannot be
/// on the lock's holder.
static REGISTRATION: Mutex<Registrant> = Mutex::new(Registrant::new());

fn lock_registration() -> MutexGuard<'static, Registrant>
{
    REGISTRATION.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The crash endpoint, 0 when there is none.
pub fn endpoint() -> u64
{
    ENDPOINT.load(Ordering::Acquire)
}

/// Create the crash endpoint and start the decliner on it. A failure leaves
/// no endpoint, and processes are then created with their exception class
/// unbound, as before the endpoint existed; it is logged.
pub fn start()
{
    let Some(ep) = std::os::seraph::create_endpoint()
    else
    {
        std::os::seraph::log!(warn: "crash endpoint not created");
        return;
    };
    let notification = || {
        std::os::seraph::object_slab_retype(std::os::seraph::NOTIFICATION_RETYPE_BYTES, |s| {
            syscall::cap_create_notification(s).ok()
        })
        .unwrap_or(0)
    };
    let signals = Signals {
        park: notification(),
        parked: notification(),
        wake: notification(),
    };
    let caps = [ep, signals.park, signals.parked, signals.wake];
    if caps.contains(&0)
    {
        caps.into_iter().for_each(delete_nonzero);
        std::os::seraph::log!(warn: "crash decliner notifications not created");
        return;
    }
    if std::thread::Builder::new()
        .name("crash-decliner".into())
        .spawn(move || decline_loop(ep, signals))
        .is_err()
    {
        caps.into_iter().for_each(delete_nonzero);
        std::os::seraph::log!(warn: "crash decliner not started");
        return;
    }
    PARK.store(signals.park, Ordering::Release);
    PARKED.store(signals.parked, Ordering::Release);
    WAKE.store(signals.wake, Ordering::Release);
    // Published only once a receiver exists, so no process is bound to an
    // endpoint nobody serves.
    ENDPOINT.store(ep, Ordering::Release);
}

/// The notifications of the handover, as [`PARK`], [`PARKED`] and [`WAKE`].
#[derive(Clone, Copy)]
struct Signals
{
    park: u64,
    parked: u64,
    wake: u64,
}

/// Wait until `notification` is signalled. A wait the kernel cancels is
/// waited again; only a signal ends it.
fn await_signal(notification: u64)
{
    while !matches!(syscall::notification_wait(notification), Ok(bits) if bits != 0)
    {}
}

/// Have the decliner park, and wait until it has: it holds no fault then, and
/// receives none until [`release`] wakes it. The caller holds
/// [`REGISTRATION`] and has found no service registered, so the decliner is
/// receiving, or about to after the wake of the last take-back.
fn park_decliner()
{
    let _ = syscall::notification_send(PARK.load(Ordering::Acquire), 1);
    await_signal(PARKED.load(Ordering::Acquire));
}

/// The decliner: receive each message on the crash endpoint and check it
/// against [`CRASH_TABLE`]; decline a fault, and refuse what no row admits.
/// Before each receive, which waits [`PARK_CHECK_MS`] at most, look for a
/// request to park, and park until procmgr takes the endpoint back. It is the
/// endpoint's one serving thread while it receives ([`Reply::new`]): a decline
/// ends its turn and rides the next receive, or goes alone before a park.
fn decline_loop(ep: u64, signals: Signals) -> !
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_pool::log_recv_failure);
    let mut slot = Reply::new();
    let mut msg = IpcMessage::new(0);
    loop
    {
        if matches!(syscall::notification_try_wait(signals.park), Ok(bits) if bits != 0)
        {
            // The last decline goes alone (`send_last`): a receive with it
            // could bind a fault, which the parked decliner would hold from
            // the crash service. No flush ran, so the slot holds no call to
            // refuse.
            // SAFETY: ipc_buf is this thread's registered IPC buffer page.
            unsafe { slot.send_last(|_| FAULT_REPLY_KILL, ipc_buf) };
            let _ = syscall::notification_send(signals.parked, 1);
            await_signal(signals.wake);
            continue;
        }
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        match unsafe { next_request_timeout(ep, &mut slot, ipc_buf, PARK_CHECK_MS, &mut msg) }
        {
            Ok(()) => guard.on_success(),
            Err(e) if e == SyscallError::WouldBlock as i64 => continue,
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        }
        match ipc::gate::gate(&CRASH_TABLE, &msg).map(|admitted| admitted.op())
        {
            Ok(CrashOp::Fault) => slot.set(decline(&msg)),
            Err(refused) => slot.set(refused.reply()),
        }
    }
}

/// The decline of the fault `msg`, as if no handler were bound: a forwarded
/// virtual-memory fault with the pager's reason, which the kernel prints as
/// it did when the pager declined it, and an exception with no reason.
fn decline(msg: &IpcMessage) -> IpcMessage
{
    let forwarded = msg.word(0) == FAULT_KIND_VM && msg.word_count() > FAULT_FORWARD_REASON_WORD;
    if forwarded
    {
        IpcMessage::builder(FAULT_REPLY_KILL)
            .word(0, msg.word(FAULT_FORWARD_REASON_WORD))
            .build()
    }
    else
    {
        IpcMessage::new(FAULT_REPLY_KILL)
    }
}

/// Why [`register`] refuses a crash service.
pub enum RegisterRefusal
{
    /// No crash endpoint exists, or no thread cap came with the request.
    NoEndpointOrThread,
    /// A registered crash service still lives.
    Present,
    /// The `RECV` cap for the service could not be derived.
    OutOfSlots,
}

/// A registration [`register`] made: the `RECV` cap to reply with, and the
/// generation [`unregister`] undoes it by.
pub struct Registered
{
    /// The `RECV` cap on the crash endpoint, in procmgr's `CSpace`.
    pub recv: u64,
    generation: u64,
}

/// Register the crash service whose main thread `thread_cap` names (moved
/// into procmgr's `CSpace` by the request): park the decliner, then return
/// the `RECV` cap on the crash endpoint to reply with. `thread_cap` is kept
/// to tell when the service is gone ([`check_registrant`]); on a refusal it
/// is deleted.
///
/// # Errors
/// The [`RegisterRefusal`] that refuses it.
pub fn register(thread_cap: u64) -> Result<Registered, RegisterRefusal>
{
    let ep = endpoint();
    if ep == 0 || thread_cap == 0
    {
        delete_nonzero(thread_cap);
        return Err(RegisterRefusal::NoEndpointOrThread);
    }
    let mut registration = lock_registration();
    let took_back = take_back_if_gone(&mut registration);
    let registered = register_locked(&mut registration, ep, thread_cap);
    drop(registration);
    if took_back
    {
        log_taken_back();
    }
    registered
}

/// [`register`]'s registration, on the [`REGISTRATION`] record the caller
/// holds locked, once the endpoint is known to exist.
fn register_locked(
    registrant: &mut Registrant,
    ep: u64,
    thread_cap: u64,
) -> Result<Registered, RegisterRefusal>
{
    if registrant.thread() != 0
    {
        delete_nonzero(thread_cap);
        return Err(RegisterRefusal::Present);
    }
    let Ok(source) = syscall::cap_derive(ep, syscall_abi::RIGHTS_EP_RECEIVE)
    else
    {
        delete_nonzero(thread_cap);
        return Err(RegisterRefusal::OutOfSlots);
    };
    let Ok(recv) = syscall::cap_derive(source, syscall_abi::RIGHTS_EP_RECEIVE)
    else
    {
        let _ = syscall::cap_delete(source);
        delete_nonzero(thread_cap);
        return Err(RegisterRefusal::OutOfSlots);
    };
    park_decliner();
    let generation = registrant.register(Registration {
        thread: thread_cap,
        source,
    });
    Ok(Registered { recv, generation })
}

/// Take the receive side back when the registered crash service is gone:
/// its thread cap revoked (procmgr's teardown of the service revokes every
/// cap derived from its main thread) or its thread exited. procmgr's reaper
/// calls it on every pass, which the service's death wakes; a request
/// worker calls it before it serves each request, since a registered thread
/// other than its process's main thread posts no death when it exits; and
/// the worker that destroys a process calls it after the teardown.
pub fn check_registrant()
{
    let mut registration = lock_registration();
    let took_back = take_back_if_gone(&mut registration);
    drop(registration);
    if took_back
    {
        log_taken_back();
    }
}

/// [`check_registrant`]'s check, on the [`REGISTRATION`] record the caller
/// holds locked. Returns whether it took the endpoint back, which the caller
/// logs ([`log_taken_back`]) once it releases the lock.
fn take_back_if_gone(registrant: &mut Registrant) -> bool
{
    let thread = registrant.thread();
    if thread == 0
    {
        return false;
    }
    let gone = match syscall::cap_info(thread, syscall_abi::CAP_INFO_THREAD_STATE)
    {
        Ok(packed) => (packed >> 32) as u32 == syscall_abi::THREAD_STATE_EXITED,
        Err(_) => true,
    };
    if gone && let Some(registration) = registrant.take_back()
    {
        release(registration);
    }
    gone
}

/// The log line of a take-back [`take_back_if_gone`] made, logged after
/// [`REGISTRATION`] is released.
fn log_taken_back()
{
    std::os::seraph::log!(warn: "crash service gone");
}

/// Undo `registered`, whose `RECV` cap never reached the service (the reply
/// carrying it failed): forget the registrant and give the endpoint back to
/// the decliner, so no fault waits on a receiver that holds nothing. A
/// registration a check has already taken back, and any registration made
/// after it, is left as it is. [`REGISTRATION`] is held through [`release`],
/// as by every take-back.
pub fn unregister(registered: &Registered)
{
    let mut registration = lock_registration();
    if let Some(taken) = registration.take_back_generation(registered.generation)
    {
        release(taken);
    }
}

/// Revoke the `RECV` cap of `taken`, the registration just taken back,
/// delete procmgr's caps of it, and wake the parked decliner, which receives
/// again, the faults queued for the service first. The caller holds
/// [`REGISTRATION`], under which it took it back.
fn release(taken: Registration)
{
    let _ = syscall::cap_revoke_all(taken.source);
    let _ = syscall::cap_delete(taken.source);
    let _ = syscall::cap_delete(taken.thread);
    let _ = syscall::notification_send(WAKE.load(Ordering::Acquire), 1);
}

fn delete_nonzero(cap: u64)
{
    if cap != 0
    {
        let _ = syscall::cap_delete(cap);
    }
}
