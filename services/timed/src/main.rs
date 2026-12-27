// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/timed/src/main.rs

//! Seraph wall-clock service.
//!
//! Resolves the platform RTC via [`devmgr_labels::QUERY_DEVICE`] on the
//! `rtc` class SEND its definition seeds, reads the current wall-clock
//! time once, computes a fixed offset against the kernel monotonic
//! clock, and serves [`timed_labels::GET_WALL_TIME`] from `offset +
//! system_info(ElapsedUs)` thereafter. A thread of its own resolves and
//! reads the RTC, so a devmgr that is slow to serve the RTC's driver delays
//! the wall clock and one that hangs costs it, but neither keeps timed from
//! serving.

use ipc::gate::gate;
use ipc::serve::{Reply, next_request};
use ipc::timed_labels::Op;
use ipc::{IpcMessage, rtc_errors, rtc_labels, timed_errors, timed_labels};
use std::os::seraph::startup_info;
use std::sync::mpsc;
use std::time::Duration;
use syscall_abi::SystemInfoType;
use timed::Clock;

/// How long timed waits for the wall clock before it serves. It bounds only
/// what a client's first request waits while devmgr serves no RTC driver:
/// a query that finds none waits for devmgr's whole drivers-directory job,
/// which has no fixed length on a slow disk, and a clock resolved later is
/// served from then on. A healthy boot under full emulation has the clock
/// within about 10 s of its start.
const CLOCK_WAIT: Duration = Duration::from_secs(60);

/// The bound on the RTC driver's answer to the one read of its clock. A
/// driver answers in milliseconds, and one whose clock is stuck answers
/// `READ_FAILED` once its bounded attempts are spent.
const RTC_READ_TIMEOUT_MS: u32 = 5_000;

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

/// Read the clock of the RTC driver behind `rtc_cap`: microseconds since the
/// Unix epoch. `None`, logged, when the driver gives no time: it refused, its
/// reply is none the protocol allows, or it did not answer within
/// [`RTC_READ_TIMEOUT_MS`].
fn query_rtc(rtc_cap: u64, ipc_buf: *mut u64) -> Option<u64>
{
    let request = IpcMessage::new(rtc_labels::RTC_GET_EPOCH_TIME);
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let reply =
        match unsafe { ipc::ipc_call_timeout(rtc_cap, &request, ipc_buf, RTC_READ_TIMEOUT_MS) }
        {
            Ok(reply) => reply,
            Err(e) =>
            {
                std::os::seraph::log!(warn: "RTC read failed, err={e}");
                return None;
            }
        };
    match ipc::reply::take::<1, 0>(&reply, &[rtc_errors::READ_FAILED])
    {
        Ok(([rtc_us], [])) => Some(rtc_us),
        Err(fault) =>
        {
            std::os::seraph::log!(warn: "RTC read failed, {fault}");
            None
        }
    }
}

// ── Service loop ───────────────────────────────────────────────────────────

fn kernel_elapsed_us() -> u64
{
    syscall::system_info(SystemInfoType::ElapsedUs as u64).unwrap_or(0)
}

/// Answer a single request, once the request gate admits it
/// (`timed_labels::TABLE`), leaving the reply for the loop's next receive.
/// With no offset, because the RTC gave none or has not yet, the answer is
/// `WALL_CLOCK_UNAVAILABLE`.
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
    let answer = match (request.op(), clock.offset())
    {
        (Op::GetWallTime, Some(off)) =>
        {
            // `GET_WALL_TIME` replies one `u64` of microseconds since the
            // Unix epoch, which spans about 584 000 years.
            let now = off.wrapping_add(kernel_elapsed_us());
            IpcMessage::builder(timed_errors::SUCCESS)
                .word(0, now)
                .build()
        }
        (Op::GetWallTime, None) => IpcMessage::new(timed_errors::WALL_CLOCK_UNAVAILABLE),
    };
    reply.set(answer);
}

fn service_loop(service_ep: u64, ipc_buf: *mut u64, mut clock: Clock) -> !
{
    match clock
    {
        Clock::Known(_) => std::os::seraph::log!("ready"),
        Clock::Absent => std::os::seraph::log!(warn: "ready without a wall clock"),
        Clock::Resolving(_) =>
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
/// class's next ordinal, so a timed started after an RTC driver restart finds
/// the new instance there. The calls have no bound, since devmgr's honest
/// answer has none. `None`, logged, when devmgr serves no RTC driver or
/// refuses.
fn resolve_rtc_cap(rtc_class: u64, ipc_buf: *mut u64) -> Option<u64>
{
    // SAFETY: ipc_buf is the registered IPC buffer page.
    match unsafe { ipc::first_device_from(rtc_class, 0, ipc_buf) }
    {
        Ok((_, cap)) => Some(cap),
        Err(e) =>
        {
            std::os::seraph::log!(warn: "no RTC driver, {e}");
            None
        }
    }
}

/// Resolve the RTC via devmgr and compute the wall-clock offset.
/// Returns `None` if any step fails (devmgr unreachable, no RTC, RTC
/// read error, no answer to the read within its bound); the service then
/// runs in `WALL_CLOCK_UNAVAILABLE` mode.
///
/// Brackets the RTC IPC with two `ElapsedUs` reads so the kernel-side
/// moment of the RTC sample is approximated as the midpoint of the
/// roundtrip; subtracting that midpoint from the RTC value removes
/// most of the IPC-roundtrip bias from the resulting offset.
///
/// Runs on the resolving thread ([`start_resolving`]), which waits on devmgr
/// without a bound.
fn compute_offset(rtc_class: u64, ipc_buf: *mut u64) -> Option<u64>
{
    let rtc_cap = resolve_rtc_cap(rtc_class, ipc_buf)?;
    let kernel_pre = kernel_elapsed_us();
    let rtc_us = query_rtc(rtc_cap, ipc_buf);
    let kernel_post = kernel_elapsed_us();
    let _ = syscall::cap_delete(rtc_cap);
    let rtc_us = rtc_us?;
    let kernel_mid = kernel_pre.wrapping_add(kernel_post.wrapping_sub(kernel_pre) / 2);
    Some(rtc_us.wrapping_sub(kernel_mid))
}

/// Start the thread that resolves the wall clock through `rtc_class`
/// ([`compute_offset`]). A thread that cannot be had, logged, leaves no clock.
fn start_resolving(rtc_class: u64) -> Clock
{
    let (offset, resolved) = mpsc::channel();
    let spawned = std::thread::Builder::new().spawn(move || {
        if let Some(computed) = compute_offset(rtc_class, std::os::seraph::current_ipc_buf())
        {
            // The service loop, which holds the receiver, runs for good.
            let _ = offset.send(computed);
        }
    });
    if let Err(e) = spawned
    {
        std::os::seraph::log!(warn: "RTC thread not started, {e}");
    }
    Clock::Resolving(resolved)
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
