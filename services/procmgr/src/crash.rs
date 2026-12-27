// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/src/crash.rs

//! The crash endpoint: the exception-class handler endpoint of every process
//! procmgr creates, until the process declares itself undebuggable
//! (`DECLARE_NO_DEBUG`), and who receives on it.
//!
//! procmgr creates the endpoint at startup and binds each such process's
//! main thread to it at creation, badged with the process badge; the kernel
//! starts each thread the process creates in its own address space with its
//! creator's binding (`SYS_CAP_CREATE_THREAD`). While no crash
//! service is registered, procmgr's decliner thread receives on it and
//! declines every fault, so a fault takes the outcome it has with no handler.
//! A crash service that registers (`REGISTER_CRASH_SERVICE`) receives a
//! `RECV` cap on it, and the decliner parks; when that service is gone, the
//! decliner receives again, faults already queued included
//! (`services/procmgr/docs/ipc-interface.md` § `REGISTER_CRASH_SERVICE`).
//!
//! The decliner is a thread of its own so that a receive on the endpoint
//! never waits behind procmgr's request workers. The handover sends nothing on
//! the endpoint: the worker serving the registration signals the decliner
//! ([`park_decliner`]), which looks for the signal between two receives, so it
//! parks holding no fault, and signals back. Its receive waits
//! [`PARK_CHECK_MS`] at most, so the worker waits on procmgr's own thread
//! alone, for a bounded time. The faults still queued are the new service's.
//! No stop is involved, and no fault is ever left with a decliner that does
//! not run.
//!
//! The service's `RECV` cap is derived from one procmgr keeps
//! ([`Registrant`]) and revokes when it takes the endpoint back. The revoke
//! ends every receive waiting on the endpoint (docs/ipc-design.md
//! § Endpoints), so a thread that outlives the service takes no fault once
//! the decliner receives again.
//!
//! That revoke takes as long as the copies the service made of its cap, so
//! nothing that serves a request makes it. A take-back only leaves the caps in
//! the record and wakes the decliner, which releases them with no lock held,
//! at the level of every release a client sizes ([`at_release_priority`]),
//! before it receives again ([`release_taken_back`]). Until then the faults
//! wait, and a new registration waits for it, [`RELEASE_WAIT`] at most.
//!
//! A registration, its undoing, and the check that takes the endpoint back
//! run on procmgr's request workers and on its reaper thread, on one record
//! ([`REGISTRATION`]). Every worker makes the check before it serves a request,
//! so no lock is held while a registration waits for the decliner: the
//! registration claims the record first ([`Registrant::claim`]), which refuses
//! a second one and leaves a check nothing to take back, waits, and then
//! records its service. The service can have ended during the wait, whose
//! death a check then passed over, so the registration makes the check itself
//! once it recorded it. An undoing runs later still, so it names the
//! registration by its generation ([`Registered`]) and undoes nothing once a
//! check has taken that one back.
//!
//! The registered service is a process, which the request names by a copy of
//! that process's own procmgr cap, and procmgr watches its main thread through
//! a cap of its own. A Thread cap from the sender would not do: procmgr cannot
//! ask whose thread it is, and one that outlives the service would keep the
//! endpoint from the decliner for good.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use ipc::IpcMessage;
use ipc::procmgr_labels::{CRASH_TABLE, CrashOp};
use ipc::serve::{Reply, next_request_timeout};
use process_table::crash_registrant::{Registrant, Registration};
use syscall_abi::{FAULT_FORWARD_REASON_WORD, FAULT_KIND_VM, FAULT_REPLY_KILL, SyscallError};

use crate::process::{CapGuard, at_release_priority};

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

/// The longest a registration waits for the decliner to release the caps of
/// the crash service before it, whose end came first, before it is refused as
/// one made while that service lived ([`RegisterRefusal::Present`]). A tuning
/// value that bounds no capacity: the release of a service that made no copy
/// of its cap takes microseconds of the fair class's time, and the wait keeps
/// one request worker.
const RELEASE_WAIT: Duration = Duration::from_millis(1000);

/// The registered crash service: its Thread cap and the source of its `RECV`
/// cap in procmgr's `CSpace`, and its registration's generation
/// ([`Registrant`]). Every worker takes this lock before it serves a request,
/// so each holder only reads and changes the record and makes syscalls that
/// take no time a client chooses: no revoke, no wait for the decliner to park
/// ([`park_decliner`]) or to release ([`RELEASED`]), and no log line is made
/// under it.
static REGISTRATION: Mutex<Registrant> = Mutex::new(Registrant::new());

/// Signalled when the decliner has released the caps of a registration taken
/// back; waited on with [`REGISTRATION`].
static RELEASED: Condvar = Condvar::new();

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
/// receives none until a take-back wakes it ([`wake_decliner`]). The caller
/// holds the claim on [`REGISTRATION`]'s record, so no other registration
/// signals or waits meanwhile, and the decliner is receiving, or about to after
/// the wake of the last take-back.
fn park_decliner()
{
    let _ = syscall::notification_send(PARK.load(Ordering::Acquire), 1);
    await_signal(PARKED.load(Ordering::Acquire));
}

/// The decliner: receive each message on the crash endpoint and check it
/// against [`CRASH_TABLE`]; decline a fault, and refuse what no row admits.
/// Before each receive, which waits [`PARK_CHECK_MS`] at most, look for a
/// request to park, and park until procmgr takes the endpoint back, whose caps
/// it then releases ([`release_taken_back`]). It is the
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
            release_taken_back();
            continue;
        }
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        match unsafe { next_request_timeout(ep, &mut slot, ipc_buf, PARK_CHECK_MS, &mut msg) }
        {
            Ok(()) => guard.on_success(),
            // A receive that waited its whole bound worked, and ends a streak
            // of failures as a message does.
            Err(e) if e == SyscallError::WouldBlock as i64 =>
            {
                guard.on_success();
                continue;
            }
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
    /// No crash endpoint exists.
    NoEndpoint,
    /// The service has ended.
    Ended,
    /// A registered crash service still lives, another registration is
    /// being made, or the caps of the last service are still being released
    /// after [`RELEASE_WAIT`].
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

/// Register as the crash service the process whose main thread `thread`
/// names, a cap procmgr derived from its own of that thread: park the
/// decliner, then return the `RECV` cap on the crash endpoint to reply with.
/// `thread` is kept to tell when the service is gone ([`check_registrant`]);
/// on a refusal it is deleted. Every refusal known before the park is made
/// before it, so a request that is refused costs the decliner nothing.
///
/// # Errors
/// The [`RegisterRefusal`] that refuses it.
pub fn register(thread: CapGuard) -> Result<Registered, RegisterRefusal>
{
    let ep = endpoint();
    if ep == 0
    {
        return Err(RegisterRefusal::NoEndpoint);
    }
    if is_gone(thread.cap())
    {
        return Err(RegisterRefusal::Ended);
    }
    let mut registration = lock_registration();
    let took_back = take_back_if_gone(&mut registration);
    let (mut registration, _) = RELEASED
        .wait_timeout_while(registration, RELEASE_WAIT, |r| r.releasing().is_some())
        .unwrap_or_else(PoisonError::into_inner);
    let claimed = registration.claim();
    drop(registration);
    if took_back
    {
        log_taken_back();
    }
    if !claimed
    {
        return Err(RegisterRefusal::Present);
    }
    let Some((source, recv)) = derive_recv(ep)
    else
    {
        lock_registration().unclaim();
        return Err(RegisterRefusal::OutOfSlots);
    };
    park_decliner();
    let mut registration = lock_registration();
    let generation = registration.register(Registration {
        thread: thread.disarm(),
        source,
    });
    let ended = take_back_if_gone(&mut registration);
    drop(registration);
    if ended
    {
        // The decliner revokes `recv` with its source.
        log_taken_back();
        return Err(RegisterRefusal::Ended);
    }
    Ok(Registered { recv, generation })
}

/// A `RECV` cap on the crash endpoint `ep` that procmgr keeps, and the one
/// derived from it for the service; `None`, with neither made, when a derive
/// fails.
fn derive_recv(ep: u64) -> Option<(u64, u64)>
{
    let source = syscall::cap_derive(ep, syscall_abi::RIGHTS_EP_RECEIVE).ok()?;
    let Ok(recv) = syscall::cap_derive(source, syscall_abi::RIGHTS_EP_RECEIVE)
    else
    {
        let _ = syscall::cap_delete(source);
        return None;
    };
    Some((source, recv))
}

/// Whether `thread`, a cap of a service's main thread, names a thread that is
/// gone: exited, or its cap revoked by the teardown of its process, which
/// revokes every cap derived from that thread's.
fn is_gone(thread: u64) -> bool
{
    match syscall::cap_info(thread, syscall_abi::CAP_INFO_THREAD_STATE)
    {
        Ok(packed) => (packed >> 32) as u32 == syscall_abi::THREAD_STATE_EXITED,
        Err(_) => true,
    }
}

/// Take the receive side back when the registered crash service is gone
/// ([`is_gone`]). procmgr's reaper calls it on every pass, which the service's
/// death wakes; a request worker calls it before it serves each request, so a
/// request made once the service has exited finds the endpoint taken back; and
/// a teardown thread calls it after each teardown.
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
/// holds locked. Returns whether it took the endpoint back, for the decliner
/// to release what the service held, which the caller logs
/// ([`log_taken_back`]) once it releases the lock.
fn take_back_if_gone(registrant: &mut Registrant) -> bool
{
    let thread = registrant.thread();
    if thread == 0
    {
        return false;
    }
    let taken = is_gone(thread) && registrant.take_back();
    if taken
    {
        wake_decliner();
    }
    taken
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
/// after it, is left as it is.
pub fn unregister(registered: &Registered)
{
    let mut registration = lock_registration();
    if registration.take_back_generation(registered.generation)
    {
        wake_decliner();
    }
}

/// Wake the parked decliner after a take-back: it releases the caps the
/// record holds ([`release_taken_back`]) and receives again, the faults queued
/// for the service first.
fn wake_decliner()
{
    let _ = syscall::notification_send(WAKE.load(Ordering::Acquire), 1);
}

/// Revoke the `RECV` cap of the registration taken back, delete procmgr's
/// caps of it, and free the record for the next one. The decliner's step
/// after its wake. The release runs with no lock held; the record names the
/// caps meanwhile, so no other thread releases them and no registration
/// claims it.
fn release_taken_back()
{
    let taken = lock_registration().releasing();
    let Some(taken) = taken
    else
    {
        return;
    };
    at_release_priority(|| {
        let _ = syscall::cap_revoke_all(taken.source);
        let _ = syscall::cap_delete(taken.source);
        let _ = syscall::cap_delete(taken.thread);
    });
    lock_registration().released();
    RELEASED.notify_all();
}

fn delete_nonzero(cap: u64)
{
    if cap != 0
    {
        let _ = syscall::cap_delete(cap);
    }
}
