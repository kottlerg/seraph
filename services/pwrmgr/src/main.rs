// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/pwrmgr/src/main.rs

//! Seraph power manager — userspace authority for platform shutdown, reboot
//! and sleep.
//!
//! pwrmgr is a svcmgr-launched provider. It owns the shutdown policy: on
//! x86-64 it reaches the ACPI sleep and reset registers through acpid, which
//! runs the AML and holds the FADT's register blocks, and holds one register
//! of its own, for the core-death power-off below and the kernel's sleep call:
//! `PM1a_CNT`'s port block or, on a hardware-reduced platform,
//! `SLEEP_CONTROL_REG`, either a port it binds or a page it maps into its
//! address space for its whole life; on RISC-V it drives SBI SRST, and has the
//! kernel make SBI SUSP, through a `SbiControl` derivation it acquires from
//! devmgr at startup. svcmgr publishes a `SHUTDOWN_AUTHORITY`-badged SEND
//! (`pwrmgr.shutdown`), and in a svctest or test image its test twins
//! (`pwrmgr.deny`, no right, and `pwrmgr.shutdown.test`, with `GRANT`), on
//! pwrmgr's service endpoint; the recipes that seed `pwrmgr.shutdown` hold the
//! authority, and svcmgr calls it as the shutdown actuator. It publishes a
//! `SUSPEND_AUTHORITY`-badged one too (`pwrmgr.suspend`), whose holder may have
//! the machine sleep ([`system_sleep`]).
//!
//! Its threads: the main thread, which holds the core-death power-off and waits
//! for what asks for it ([`stand_by`]); [`WORKERS`] receivers, which serve the
//! requests ([`serve`]), more than one so that a `SHUTDOWN` is served while a
//! sleep is under way; and one that waits on acpid for the power button and
//! powers the platform off when it is pressed ([`power_button`]).
//!
//! As the shutdown actuator pwrmgr also owns the death of the core set
//! (docs/supervision.md § Core Set and System Death): svcmgr serves it a
//! receive-only derivation of the core-death queue, which the death observers
//! of svcmgr's, memmgr's and procmgr's main threads and address spaces post
//! to, and pwrmgr's main thread waits on that queue. An entry is a core death,
//! and pwrmgr powers the platform off at once: svcmgr creates it pinned, so it
//! takes no page fault, and the power-off allocates nothing ([`pwrmgr::guard`])
//! and logs nothing, and the one service it calls is logd's flush barrier, for
//! at most logd's stall bound, whose failure or silence only ends that wait, so
//! it holds no matter which member died.
//!
//! Before a requested power-off or reset (a `SHUTDOWN`, a `REBOOT` or the
//! power button) pwrmgr ends every operator session, through its
//! `sessiond.shutdown` seed, for at most
//! `sessiond_labels::SHUTDOWN_GRACE_CEILING_MS` ([`end_sessions`]), so the
//! lines sessiond logs as it ends them are in the log the flush below writes.
//!
//! Before every power-off and reset but one, and before a sleep, pwrmgr waits on
//! logd's flush barrier (`LOG_FLUSH`, through its `logd.flush` seed;
//! [`drain_log`]), so the lines logged before it, the test harness's pass marker
//! and crash reports among them, reach the serial console before the machine
//! stops. The exception is the power-off after a sleep whose devices did not
//! come back ([`system_sleep`]): it makes no flush, since the console and the
//! disk can be among those devices, so the last lines before it can be lost. A
//! `SHUTDOWN`
//! without `SHUTDOWN_AFTER_FAILURE`, a `REBOOT` and the power button are an
//! orderly end, and that wait, and acpid's before its writes, asks for it:
//! logd then clears its persistent store, so the next boot shows no previous
//! boot. When the power-off or
//! reset returns, pwrmgr asks logd to reopen the store
//! ([`orderly_end_failed`]). A `SHUTDOWN` with that flag, svcmgr's
//! after a critical service is permanently down, and the power-off of a core
//! death are no orderly end, and leave the store for the next boot to show.
//!
//! See `services/pwrmgr/README.md` for the design and future-scope
//! sketch.

mod arch;
mod caps;
mod power_button;
mod system_sleep;

use arch::current::{Actuator, PowerOff};
use core::sync::atomic::{AtomicU64, Ordering};
use ipc::gate::Admitted;
use ipc::log_flush::Flush;
use ipc::pwrmgr_labels::Op;
use ipc::recv_guard::RecvGuard;
use ipc::reply;
use ipc::serve::Reply;
use ipc::{IpcMessage, pwrmgr_errors, pwrmgr_labels, sessiond_labels};
use pwrmgr::guard::AllocGuard;
use pwrmgr::suspend::Presses;
use recv_pool::RecvPool;
use std::alloc::System;
use std::os::seraph::startup_info;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};
use system_sleep::Sleep;

/// pwrmgr's allocator, guarded so the core-death power-off can check that it
/// allocates nothing ([`core_died`]).
#[global_allocator]
static ALLOCATOR: AllocGuard<System> = AllocGuard::new(System, thread_identity);

/// The calling thread's identity for [`ALLOCATOR`]: the address of its IPC
/// buffer, which each thread registers before it runs code of pwrmgr's and
/// which no two live threads share. Read from thread-local storage, so it
/// allocates nothing.
fn thread_identity() -> usize
{
    std::os::seraph::current_ipc_buf().addr()
}

/// How long pwrmgr waits after a power-off or reset request returns before
/// treating it as failed. A platform that acts on the request stops
/// executing well within this (QEMU at once); the wait keeps the error
/// reply from racing a reset that lands shortly after the request returns.
const RESET_GRACE: Duration = Duration::from_secs(1);

/// The bound on the wait for logd's flush barrier before a requested
/// power-off or reset: a log call's own bound, which logd's answers to the
/// lines logged before it keep within.
const FLUSH_BOUND_MS: u32 = log::LOG_CALL_TIMEOUT_MS;

/// What the bounded steps of a SHUTDOWN that fails add up to before its reply:
/// the end of the sessions and their resumption, the two log flushes of an
/// orderly end, the platform's own call and the wait after it.
const SHUTDOWN_STEPS_MS: u64 = 2 * sessiond_labels::SHUTDOWN_GRACE_CEILING_MS
    + 2 * FLUSH_BOUND_MS as u64
    + arch::current::ACTUATION_BOUND_MS as u64
    + RESET_GRACE.as_secs() * 1000;

const _: () = assert!(
    2 * SHUTDOWN_STEPS_MS <= pwrmgr_labels::SHUTDOWN_ANSWER_TIMEOUT_MS as u64,
    "svcmgr's bound on SHUTDOWN is under twice what pwrmgr may take to answer"
);

/// The bound on that wait before the power-off of a core death: logd's
/// stall bound, after which its serial sink counts as stalled and the flush
/// answers at once, so a log that cannot be written holds the power-off no
/// longer than that.
const CORE_DEATH_FLUSH_BOUND_MS: u32 = logd_codec::sink::SINK_STALL_MS;

/// pwrmgr's `logd.flush` seed, `0` when absent: set once at start, before
/// any thread that powers off or resets runs.
static LOG_FLUSH: AtomicU64 = AtomicU64::new(0);

/// pwrmgr's `sessiond.shutdown` seed, `0` when absent: set once at start,
/// before any thread that powers off or resets runs.
static SESSIONS: AtomicU64 = AtomicU64::new(0);

fn main() -> !
{
    std::os::seraph::log::register_name(b"pwrmgr");
    let info = startup_info();

    #[expect(
        clippy::cast_ptr_alignment,
        reason = "IPC buffer is page-aligned (4 KiB) by the boot protocol, satisfying u64 alignment"
    )]
    let ipc_buf = info.ipc_buffer.cast::<u64>();

    let Some(bootstrap) = caps::request_bootstrap(info, ipc_buf)
    else
    {
        std::os::seraph::log!(error: "bootstrap failed");
        syscall::thread_exit();
    };

    if bootstrap.service_ep == 0
    {
        std::os::seraph::log!(error: "no service endpoint");
        syscall::thread_exit();
    }
    LOG_FLUSH.store(bootstrap.log_flush, Ordering::Relaxed);
    SESSIONS.store(bootstrap.sessions, Ordering::Relaxed);

    // Resolve the actuation state. `None` means the platform authority
    // could not be resolved; pwrmgr still serves so callers get a clean
    // error rather than a hung ipc_call.
    let actuator = arch::current::resolve(&bootstrap, ipc_buf);
    let power_off = arch::current::resolve_power_off(actuator.as_ref(), ipc_buf);
    let wait = observe(bootstrap.core_death, power_off.as_ref());
    let sleep = power_off
        .as_ref()
        .filter(|_| bootstrap.devmgr_sleep != 0 && bootstrap.acpid_power != 0)
        .map(|power_off| Sleep {
            devmgr: bootstrap.devmgr_sleep,
            acpid: bootstrap.acpid_power,
            authority: power_off.sleep_authority(),
        });
    if sleep.is_none()
    {
        std::os::seraph::log!(warn: "no system sleep: a seed or its register is missing");
    }
    let power = Arc::new(Power {
        actuator,
        sleep,
        presses: Mutex::new(Presses::new()),
        ending: Mutex::new(()),
        main_thread: wait.as_ref().map_or(0, |wait| wait.power_off),
    });

    let served = Arc::clone(&power);
    let pool = RecvPool::new(
        bootstrap.service_ep,
        pwrmgr_labels::TABLE,
        recv_pool::log_recv_failure,
        move |request: &Admitted<'_, Op>, ipc_buf: recv_pool::IpcBuf, reply: &mut Reply| {
            serve(request, &served, ipc_buf.as_ptr(), reply);
        },
    );
    if let Err(e) = pool.spawn("pwrmgr", WORKERS)
    {
        std::os::seraph::log!(error: "{} of {WORKERS} receivers run: {}", e.running, e.error);
        if e.running == 0 && wait.is_some()
        {
            // svcmgr starts pwrmgr again.
            std::process::exit(1);
        }
    }
    if actuator.is_some()
    {
        power_button::watch(bootstrap.acpid_power, &power);
        std::os::seraph::log!("ready");
    }
    else
    {
        std::os::seraph::log!(warn: "ready without a shutdown actuator");
    }
    match wait
    {
        Some(wait) =>
        {
            // The last step that can wait on a core member is behind this
            // thread, so a death from the line on is acted on.
            log_armed(bootstrap.core_death, power_off.as_ref());
            pool.open();
            stand_by(
                &wait,
                bootstrap.core_death,
                power_off.as_ref(),
                &power,
                ipc_buf,
            )
        }
        // Nothing for this thread to wait for: it receives too.
        None => pool.serve_on_current(),
    }
}

/// Receivers on pwrmgr's service endpoint: a request that ends the system is
/// served beside a `SUSPEND`, which a receiver serves for as long as the sleep
/// lasts. A further `SUSPEND` is answered at once.
const WORKERS: usize = 2;

/// What pwrmgr's threads share.
struct Power
{
    /// The authority a requested power-off or reset takes. `None` when it could
    /// not be resolved.
    actuator: Option<Actuator>,
    /// The authority of a sleep. `None` without a seed or the kernel's
    /// authority.
    sleep: Option<Sleep>,
    /// Whether a sleep and an end of the system are under way, by which a press
    /// of the power button is read. Never held across a call.
    presses: Mutex<Presses>,
    /// Held through one end of the system ([`Self::end`]): two at once would
    /// resume the sessions the other ends.
    ending: Mutex<()>,
    /// The notification that has the main thread power off at once
    /// ([`stand_by`]), 0 without one.
    main_thread: u64,
}

impl Power
{
    fn presses(&self) -> MutexGuard<'_, Presses>
    {
        self.presses.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Have the main thread power off at once; whether it was told to.
    fn request_power_off(&self) -> bool
    {
        self.main_thread != 0 && syscall::notification_send(self.main_thread, 1).is_ok()
    }

    /// End the system: the sessions first, then the log flushed as `flush`, and
    /// then `actuate`, which powers off or resets. Returns only when the
    /// platform keeps running, the sessions and the log's store then as before.
    /// The caller has counted the end in [`Self::presses`], which this ends.
    fn end(&self, flush: Flush, actuate: impl FnOnce(&Actuator))
    {
        if let Some(act) = &self.actuator
        {
            let _one = self.ending.lock().unwrap_or_else(PoisonError::into_inner);
            end_sessions();
            drain_log(FLUSH_BOUND_MS, flush);
            actuate(act);
            resume_sessions();
            // Only an orderly end's flush cleared the persistent store.
            if flush == Flush::OrderlyEnd
            {
                orderly_end_failed();
            }
        }
        self.presses().end_failed();
    }
}

/// Serve one request the request gate admits (`pwrmgr_labels::TABLE`).
/// `SHUTDOWN` and `REBOOT` return only when they are refused or the platform
/// keeps running, `SUSPEND` once the machine is awake, each with its reply, the
/// turn's last act, left in `reply`.
fn serve(request: &Admitted<'_, Op>, power: &Power, ipc_buf: *mut u64, reply: &mut Reply)
{
    match request.op()
    {
        Op::Shutdown =>
        {
            let flags = request.word(0);
            let Some(flush) = pwrmgr_labels::shutdown_flush(flags)
            else
            {
                std::os::seraph::log!(warn: "SHUTDOWN refused: unknown flags {flags:#x}");
                reply.set_status(pwrmgr_errors::INVALID_REQUEST);
                return;
            };
            power.presses().end_began();
            if flush == Flush::OrderlyEnd
            {
                std::os::seraph::log!("SHUTDOWN requested");
            }
            else
            {
                std::os::seraph::log!("SHUTDOWN requested after a failure");
            }
            power.end(flush, |act| {
                arch::current::shutdown(act, flush, ipc_buf);
            });
            // Reached here → no actuator or shutdown failed. Reply so
            // the caller does not hang on its ipc_call.
            reply.set_status(pwrmgr_errors::INVALID_REQUEST);
        }
        Op::Reboot =>
        {
            power.presses().end_began();
            std::os::seraph::log!("REBOOT requested");
            power.end(Flush::OrderlyEnd, |act| {
                arch::current::reboot(act, Flush::OrderlyEnd, ipc_buf);
            });
            reply.set_status(pwrmgr_errors::INVALID_REQUEST);
        }
        Op::Suspend => reply.set_status(system_sleep::suspend(power, request.word(0), ipc_buf)),
    }
}

/// Wait-set badge of the core-death queue.
const WAKE_CORE_DEATH: u64 = 0;
/// Wait-set badge of the notification [`Power::request_power_off`] signals.
const WAKE_POWER_OFF: u64 = 1;
/// Members of the wait set: the core-death queue and the notification.
const WAIT_SET_MEMBERS: u32 = 2;

/// What the main thread waits on.
struct Wait
{
    set: u64,
    /// The notification that asks for the power-off, 0 without one.
    power_off: u64,
}

/// The main thread's part from here on: power off at once when a core member
/// dies ([`core_died`]), or when the devices did not come back from a sleep
/// ([`Power::request_power_off`]). It is this thread's to do since the x86-64
/// port is bound to it. A power-off for the second reason that does not take
/// effect is the asking thread's to follow up.
fn stand_by(
    wait: &Wait,
    core_death: u64,
    power_off: Option<&PowerOff>,
    power: &Power,
    ipc_buf: *mut u64,
) -> !
{
    let mut guard = RecvGuard::new(recv_pool::log_recv_failure);
    loop
    {
        match syscall::wait_set_wait(wait.set)
        {
            Ok(WAKE_CORE_DEATH) =>
            {
                guard.on_success();
                core_died(core_death, power_off, power.actuator.as_ref(), ipc_buf);
            }
            Ok(_) =>
            {
                guard.on_success();
                if syscall::notification_try_wait(wait.power_off).is_ok()
                    && let Some(power_off) = power_off
                {
                    arch::current::power_off_now(power_off);
                }
            }
            Err(e) => guard.on_failure(e),
        }
    }
}

/// Make the wait set over the notification that asks for `power_off`, when it
/// is held, and `core_death`, the receive-only derivation of the core-death
/// queue. `None`, logged, when there is neither or the set cannot be made: a
/// core death then goes unobserved.
fn observe(core_death: u64, power_off: Option<&PowerOff>) -> Option<Wait>
{
    if core_death == 0
    {
        std::os::seraph::log!(error: "no core-death queue");
    }
    let notification = power_off
        .and_then(|_| {
            std::os::seraph::object_slab_retype(
                std::os::seraph::NOTIFICATION_RETYPE_BYTES,
                |slab| syscall::cap_create_notification(slab).ok(),
            )
        })
        .unwrap_or(0);
    let members = [
        (core_death, WAKE_CORE_DEATH),
        (notification, WAKE_POWER_OFF),
    ];
    if members.iter().all(|&(cap, _)| cap == 0)
    {
        return None;
    }
    let set = std::os::seraph::object_slab_retype(
        std::os::seraph::wait_set_retype_bytes(u64::from(WAIT_SET_MEMBERS)),
        |slab| syscall::wait_set_create(slab, WAIT_SET_MEMBERS).ok(),
    )
    .unwrap_or(0);
    let joined = set != 0
        && members
            .iter()
            .filter(|&&(cap, _)| cap != 0)
            .all(|&(cap, badge)| syscall::wait_set_add(set, cap, badge).is_ok());
    if !joined
    {
        // Deleting the set removes the members it took.
        for cap in [set, notification].into_iter().filter(|&cap| cap != 0)
        {
            let _ = syscall::cap_delete(cap);
        }
        std::os::seraph::log!(error: "core-death wait set not made");
        return None;
    }
    Some(Wait {
        set,
        power_off: notification,
    })
}

/// Log whether the core-death power-off `power_off` is armed, the wait set over
/// `core_death` being made ([`observe`]): the queue is observed, the power-off
/// is held, and pwrmgr has no pager, so it takes no page fault on memmgr. The
/// `shutdown` case's death boots wait for the armed line before they kill
/// memmgr or procmgr, so the main thread logs it only when nothing is left
/// before [`stand_by`] that waits on either, as the start of a thread does.
/// When the power-off is held but pwrmgr is demand-paged it still runs on a core
/// death; when it is not held a core death takes the ordinary shutdown.
fn log_armed(core_death: u64, power_off: Option<&PowerOff>)
{
    if core_death == 0
    {
        // `observe` logged it.
        return;
    }
    let pinned = startup_info().pager_endpoint_cap == 0;
    match (power_off.is_some(), pinned)
    {
        (true, true) => std::os::seraph::log!("core-death power-off armed"),
        (true, false) =>
        {
            std::os::seraph::log!(error: "core-death power-off not armed: demand-paged");
        }
        (false, _) =>
        {
            std::os::seraph::log!(error: "core-death power-off not armed: no immediate power-off");
        }
    }
}

/// A core member has died: drain the entries its observers posted to
/// `core_death` and power the platform off through `power_off`, the
/// architecture's immediate power-off, with [`ALLOCATOR`] armed against this
/// thread. Nothing between the wake and the power-off allocates, frees or
/// logs, and the one service it calls is logd's flush barrier ([`drain_log`]),
/// for at most [`CORE_DEATH_FLUSH_BOUND_MS`], whose refusal, failure or
/// silence only ends that wait; so it needs neither memmgr, a dead member's
/// pages, nor any service that waits on them. Only when the platform keeps running, or
/// no immediate power-off is held, does pwrmgr disarm, drain what was posted
/// since, log each entry of the first entry's member as the end it is (its
/// main thread's or its address space's, which can carry different reasons:
/// `pwrmgr::core_death`), and
/// take the ordinary shutdown through `actuator` (acpid's `SLEEP(5)` on
/// x86-64, which runs `\_PTS`), as a `SHUTDOWN` request does; when that too
/// fails it logs it and serves on.
fn core_died(
    core_death: u64,
    power_off: Option<&PowerOff>,
    actuator: Option<&Actuator>,
    ipc_buf: *mut u64,
)
{
    let next = || {
        syscall::event_try_recv_death(core_death)
            .ok()
            .map(|d| (d.correlator, d.exit_reason))
    };
    ALLOCATOR.arm();
    let mut deaths = pwrmgr::core_death::Deaths::new();
    deaths.drain(next);
    if let Some(power_off) = power_off
    {
        drain_log(CORE_DEATH_FLUSH_BOUND_MS, Flush::Barrier);
        arch::current::power_off_now(power_off);
    }
    ALLOCATOR.disarm();

    deaths.drain(next);
    let first = deaths.first().and_then(|d| d.member);
    let member = first.map_or("a core member", pwrmgr::core_death::CoreMember::name);
    std::os::seraph::log!(emergency: "{member} died");
    for d in deaths.of(first)
    {
        std::os::seraph::log!(
            emergency: "end={} exit_reason={:#x}",
            d.end.name(),
            d.exit_reason
        );
    }
    if power_off.is_some()
    {
        std::os::seraph::log!(error: "core-death power-off did not take effect");
    }
    match actuator
    {
        Some(act) =>
        {
            drain_log(CORE_DEATH_FLUSH_BOUND_MS, Flush::Barrier);
            arch::current::shutdown(act, Flush::Barrier, ipc_buf);
        }
        None => std::os::seraph::log!(error: "no shutdown actuator to power off"),
    }
}

/// Wait, for at most `bound_ms`, until logd has written the lines it took
/// before the wait to the sinks that hold the log (its flush barrier,
/// `ipc::log_labels::LOG_FLUSH`, through [`LOG_FLUSH`]), so a power-off or
/// reset that follows does not cut them off, nor a sleep hold them back;
/// `flush` is the request's kind, the orderly end of a requested power-off or
/// reset or a plain barrier.
/// Returns at once without the
/// seed, and as soon as logd answers flushed, refuses, or does not answer;
/// the steps are `ipc::log_flush::wait`'s. A logd that dies within the wait is
/// followed by its next instance, which takes the flush, its kind included. How
/// the wait ended changes nothing: the machine stops or sleeps either way, and
/// before a power-off or reset a line about it would need a flush of its own.
/// Logs, allocates and frees nothing,
/// since the core-death power-off runs it with [`ALLOCATOR`] armed: the
/// request and reply are on the stack, and the clock and the sleep are
/// system calls.
pub(crate) fn drain_log(bound_ms: u32, flush: Flush)
{
    let cap = LOG_FLUSH.load(Ordering::Relaxed);
    if cap == 0
    {
        return;
    }
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let start = Instant::now();
    let _ = ipc::log_flush::wait(
        bound_ms,
        flush,
        || u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
        |request, timeout| unsafe { ipc::ipc_call_timeout(cap, request, ipc_buf, timeout) }.ok(),
        |ms| std::thread::sleep(Duration::from_millis(ms)),
    );
}

/// End every operator session before a requested power-off or reset:
/// `END_SESSIONS` through [`SESSIONS`], for at most
/// `sessiond_labels::SHUTDOWN_GRACE_CEILING_MS`, after which pwrmgr goes on
/// whether or not sessiond has answered. Returns at once without the seed
/// (an image without sessiond). The power-off of a core death does not call
/// it: it calls no service but logd's flush barrier.
fn end_sessions()
{
    let cap = SESSIONS.load(Ordering::Relaxed);
    if cap == 0
    {
        return;
    }
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let bound = u32::try_from(sessiond_labels::SHUTDOWN_GRACE_CEILING_MS).unwrap_or(u32::MAX);
    let request = IpcMessage::new(sessiond_labels::END_SESSIONS);
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
    match unsafe { ipc::ipc_call_timeout(cap, &request, ipc_buf, bound) }
    {
        Ok(reply) => match reply::take::<1, 0>(&reply, &[])
        {
            Ok(([ended], [])) => std::os::seraph::log!("sessions ended: {ended}"),
            Err(fault) => std::os::seraph::log!(warn: "sessions not ended: {fault}"),
        },
        Err(e) => std::os::seraph::log!(warn: "sessions not ended, err={e}"),
    }
}

/// The power-off or reset [`end_sessions`] came before returned, and the
/// platform runs on: `RESUME_SESSIONS` through [`SESSIONS`], for at most
/// `sessiond_labels::SHUTDOWN_GRACE_CEILING_MS`, so sessiond admits opens
/// again and the machine keeps its interfaces' logins. Returns at once
/// without the seed.
fn resume_sessions()
{
    let cap = SESSIONS.load(Ordering::Relaxed);
    if cap == 0
    {
        return;
    }
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let bound = u32::try_from(sessiond_labels::SHUTDOWN_GRACE_CEILING_MS).unwrap_or(u32::MAX);
    let request = IpcMessage::new(sessiond_labels::RESUME_SESSIONS);
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
    match unsafe { ipc::ipc_call_timeout(cap, &request, ipc_buf, bound) }
    {
        Ok(reply) => match reply::take::<0, 0>(&reply, &[])
        {
            Ok(_) => std::os::seraph::log!("sessions resumed"),
            Err(fault) => std::os::seraph::log!(warn: "sessions not resumed: {fault}"),
        },
        Err(e) => std::os::seraph::log!(warn: "sessions not resumed, err={e}"),
    }
}

/// The orderly end pwrmgr asked for did not happen: the power-off or reset
/// returned and the platform runs on. A flush with `RESUME` tells logd to
/// reopen its persistent store, which the orderly end's flush cleared, so a
/// failure that follows is kept for the next boot
/// (`services/logd/docs/sinks.md` § Persistent store, The orderly end).
fn orderly_end_failed()
{
    drain_log(FLUSH_BOUND_MS, Flush::Resume);
}

/// Wait out [`RESET_GRACE`] after a power-off or reset request (`op`) that
/// returned, then log that it did not take effect. The arch routine then
/// returns, and `main` replies `pwrmgr_errors::INVALID_REQUEST`, so the
/// caller is answered whenever the platform keeps running. Blocks in
/// `thread_sleep`, which is legal in user mode on every architecture.
pub(crate) fn await_reset(op: &str)
{
    std::thread::sleep(RESET_GRACE);
    std::os::seraph::log!(error: "{op} did not take effect");
}
