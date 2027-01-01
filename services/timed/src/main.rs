// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/timed/src/main.rs

//! Seraph wall-clock service.
//!
//! Resolves the platform RTC via [`devmgr_labels::QUERY_DEVICE`] on the
//! `rtc` class SEND its definition seeds, reads the current wall-clock
//! time, computes a fixed offset against the kernel monotonic clock, and
//! serves [`timed_labels::GET_WALL_TIME`] from `offset +
//! system_info(ElapsedUs)`. The monotonic clock stands while the machine
//! sleeps, so the first request after a wake has the RTC read again. A
//! thread of its own resolves and reads the RTC, so a devmgr that is slow to
//! serve the RTC's driver, or a driver that holds the read, delays the wall
//! clock and one that hangs costs it, but neither keeps timed from serving.

use ipc::gate::gate;
use ipc::serve::{Reply, next_request};
use ipc::timed_labels::Op;
use ipc::{ClassCallError, IpcMessage, rtc_errors, rtc_labels, timed_errors, timed_labels};
use std::os::seraph::startup_info;
use std::sync::mpsc;
use std::time::Duration;
use syscall_abi::SystemInfoType;
use timed::{Clock, Outcome, Reading, State, Uptime, read_offset};

/// How long timed waits for the wall clock before it serves, and how long the
/// first request after a wake waits for the clock to be read again. It bounds
/// only what a client's request waits while devmgr serves no RTC driver or the
/// driver holds the read: a query that finds none waits for devmgr's whole
/// drivers-directory job, which has no fixed length on a slow disk, a driver
/// kept through a sleep answers once it is resumed, and a clock read later is
/// served from then on. A healthy boot under full emulation has the clock
/// within about 10 s of its start.
const CLOCK_WAIT: Duration = Duration::from_secs(60);

// ── Bootstrap ──────────────────────────────────────────────────────────────

struct BootCaps
{
    service_ep: u64,
    rtc_class: u64,
}

fn bootstrap_caps(creator_endpoint: u64, ipc_buf: *mut u64) -> Option<BootCaps>
{
    if creator_endpoint == 0
    {
        return None;
    }
    // SAFETY: ipc_buf is the registered IPC buffer page.
    // Only the present caps ride, named by each round's presence word; an
    // absent slot decodes as `0`. Both slots are required.
    let [service_ep, rtc_class] =
        unsafe { ipc::bootstrap::request_slots::<2>(creator_endpoint, ipc_buf) }.ok()?;
    if service_ep == 0 || rtc_class == 0
    {
        return None;
    }
    Some(BootCaps {
        service_ep,
        rtc_class,
    })
}

// ── RTC query ──────────────────────────────────────────────────────────────

/// Why an order gave no clock.
enum Failure
{
    /// devmgr serves no RTC driver, or refused.
    NoDriver(ClassCallError),
    /// The call of the driver failed.
    Call(i64),
    /// The driver refused, or its reply is none the protocol allows.
    Reply(ipc::reply::Fault),
    /// The machine slept in each read.
    Slept,
}

impl std::fmt::Display for Failure
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result
    {
        match self
        {
            Self::NoDriver(e) => write!(f, "no RTC driver, {e}"),
            Self::Call(e) => write!(f, "RTC read failed, err={e}"),
            Self::Reply(fault) => write!(f, "RTC read failed, {fault}"),
            Self::Slept => f.write_str("RTC read failed, the machine slept in each"),
        }
    }
}

/// Read the clock of the RTC driver behind `rtc_cap`: microseconds since the
/// Unix epoch.
///
/// The call has no bound. The driver is kept through a system sleep and holds
/// its requests from its `SUSPEND` to its `RESUME`
/// (docs/power-management.md § What a client sees), for as long as the device
/// phase lasts, and the call ends with an error when devmgr withdraws the
/// driver.
fn query_rtc(rtc_cap: u64, ipc_buf: *mut u64) -> Result<u64, Failure>
{
    let request = IpcMessage::new(rtc_labels::RTC_GET_EPOCH_TIME);
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(rtc_cap, &request, ipc_buf) }.map_err(Failure::Call)?;
    let ([rtc_us], []) =
        ipc::reply::take::<1, 0>(&reply, &[rtc_errors::READ_FAILED]).map_err(Failure::Reply)?;
    Ok(rtc_us)
}

// ── Service loop ───────────────────────────────────────────────────────────

/// The kernel's monotonic clock.
struct Kernel;

impl Uptime for Kernel
{
    fn now(&self) -> u64
    {
        syscall::system_info(SystemInfoType::ElapsedUs as u64).unwrap_or(0)
    }

    fn woke_at(&self) -> u64
    {
        syscall::system_info(SystemInfoType::WokeAtUs as u64).unwrap_or(0)
    }
}

/// Answer a single request, once the request gate admits it
/// (`timed_labels::TABLE`), leaving the reply for the loop's next receive.
/// With no wall time, because the RTC gave none or has not yet since the boot or
/// the last wake, the answer is `WALL_CLOCK_UNAVAILABLE`.
fn handle_request(msg: &IpcMessage, clock: &mut Clock, reply: &mut Reply)
{
    let request = match gate(&timed_labels::TABLE, msg)
    {
        Ok(request) => request,
        Err(refused) =>
        {
            reply.set(refused.reply());
            return;
        }
    };
    let answer = match request.op()
    {
        // `GET_WALL_TIME` replies one `u64` of microseconds since the Unix
        // epoch, which spans about 584 000 years.
        Op::GetWallTime => match clock.wall_time(&Kernel, CLOCK_WAIT)
        {
            Some(now) => IpcMessage::builder(timed_errors::SUCCESS)
                .word(0, now)
                .build(),
            None => IpcMessage::new(timed_errors::WALL_CLOCK_UNAVAILABLE),
        },
    };
    reply.set(answer);
}

fn service_loop(service_ep: u64, ipc_buf: *mut u64, mut clock: Clock) -> !
{
    match clock.state()
    {
        State::Known(_) => std::os::seraph::log!("ready"),
        State::Failed(_) | State::Gone =>
        {
            std::os::seraph::log!(warn: "ready without a wall clock");
        }
        State::Ordered =>
        {
            std::os::seraph::log!(warn: "ready, the wall clock not resolved yet");
        }
    }
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_pool::log_recv_failure);
    let mut reply = Reply::new();
    loop
    {
        // SAFETY: ipc_buf is the registered IPC buffer page.
        let msg = match unsafe { next_request(service_ep, &mut reply, ipc_buf) }
        {
            Ok(msg) => msg,
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        guard.on_success();
        handle_request(&msg, &mut clock, &mut reply);
    }
}

// ── Entry ──────────────────────────────────────────────────────────────────

/// Resolve the RTC driver's SEND through `rtc_class`, the `rtc` class SEND:
/// the class's first live driver (`ipc::first_device_from`), which passes an
/// ordinal devmgr answers `WITHDRAWN`. devmgr serves a restarted driver at the
/// class's next ordinal, so the instance that serves now is found whether the
/// driver was restarted before timed's start or since. The calls have no bound,
/// since devmgr's honest answer has none.
fn resolve_rtc_cap(rtc_class: u64, ipc_buf: *mut u64) -> Result<u64, Failure>
{
    // SAFETY: ipc_buf is the registered IPC buffer page.
    unsafe { ipc::first_device_from(rtc_class, 0, ipc_buf) }
        .map(|(_, cap)| cap)
        .map_err(Failure::NoDriver)
}

/// Resolve the RTC via devmgr and compute the wall-clock offset
/// ([`read_offset`]).
///
/// Runs on the resolving thread ([`start_resolving`]), which waits on devmgr
/// and on the driver without a bound.
fn compute_offset(rtc_class: u64, ipc_buf: *mut u64) -> Result<Reading, Failure>
{
    let rtc_cap = resolve_rtc_cap(rtc_class, ipc_buf)?;
    let reading = read_offset(&Kernel, || query_rtc(rtc_cap, ipc_buf));
    let _ = syscall::cap_delete(rtc_cap);
    reading?.ok_or(Failure::Slept)
}

/// Take `orders`, and answer each with the offset read through `rtc_class`
/// ([`compute_offset`]) or that there is none. The first failure since a read
/// that succeeded is logged, and not those after it.
fn resolve(rtc_class: u64, orders: &mpsc::Receiver<()>, outcomes: &mpsc::Sender<Outcome>)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut failing = false;
    while orders.recv().is_ok()
    {
        let computed = compute_offset(rtc_class, ipc_buf);
        if let Err(why) = &computed
            && !failing
        {
            std::os::seraph::log!(warn: "{why}");
        }
        failing = computed.is_err();
        // The service loop, which holds the receiver, runs for good.
        let _ = outcomes.send(computed.map_err(|_| Kernel.now()));
    }
}

/// Start the thread that reads the wall clock through `rtc_class`
/// ([`resolve`]), the first read ordered. A thread that cannot be had, logged,
/// leaves no clock.
fn start_resolving(rtc_class: u64) -> Clock
{
    let (orders, taken) = mpsc::channel();
    let (give, outcomes) = mpsc::channel();
    let spawned = std::thread::Builder::new().spawn(move || resolve(rtc_class, &taken, &give));
    if let Err(e) = spawned
    {
        std::os::seraph::log!(warn: "RTC thread not started, {e}");
    }
    Clock::new(orders, outcomes)
}

fn main() -> !
{
    std::os::seraph::log::register_name(b"timed");
    let info = startup_info();

    #[expect(
        clippy::cast_ptr_alignment,
        reason = "the IPC buffer page is 4 KiB-aligned, stricter than u64"
    )]
    let ipc_buf = info.ipc_buffer.cast::<u64>();

    let Some(caps) = bootstrap_caps(info.creator_endpoint, ipc_buf)
    else
    {
        std::os::seraph::log!(error: "bootstrap caps missing");
        syscall::thread_exit();
    };

    let mut clock = start_resolving(caps.rtc_class);
    clock.wait(CLOCK_WAIT);

    service_loop(caps.service_ep, ipc_buf, clock);
}
