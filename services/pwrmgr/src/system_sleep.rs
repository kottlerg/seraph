// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/pwrmgr/src/system_sleep.rs

//! The system sleep: `SUSPEND`, served on a request thread ([`suspend`]). The
//! order of its steps is `pwrmgr::suspend`'s; this module makes the calls, on
//! devmgr through the `devmgr.sleep` seed, on acpid through `acpid.power`, and
//! on the kernel with the architecture's sleep authority
//! ([`PowerOff::sleep_authority`](crate::arch::current::PowerOff::sleep_authority)).

use std::time::{Duration, Instant};

use ipc::log_flush::Flush;
use ipc::{
    IpcMessage, acpid_errors, acpid_labels, devmgr_busy, devmgr_errors, pwrmgr_errors, reply,
};
use pwrmgr::suspend::{self, ENTRY_BOUND_MS, End, Machine, Outcome, Step};

use crate::Power;

/// How long devmgr may take for one step before it counts as hung: three
/// times the 60 s it waits for one driver, the longest wait of a step
/// (docs/power-management.md § Failure after the wake).
const STEP_BOUND_MS: u32 = 180_000;

/// How long acpid may take for one of its parts of a sleep, the evaluation of
/// the firmware's `\_PTS` or `\_WAK` among them.
const ACPID_BOUND_MS: u32 = 30_000;

const _: () = assert!(
    (ACPID_BOUND_MS as u64) < ENTRY_BOUND_MS,
    "acpid's bound leaves the kernel's sleep call no time"
);

/// How long after acpid's last acknowledgement of a sleep, or after its abort,
/// a press of the power button is dropped: the press that woke the machine, or
/// one made while the devices were coming back, reaches pwrmgr within it
/// (docs/power-management.md § Wake Sources).
const PRESS_WINDOW: Duration = Duration::from_secs(1);

/// What pwrmgr holds to take the machine through a sleep.
#[derive(Clone, Copy)]
pub struct Sleep
{
    /// The `devmgr.sleep` seed: `SLEEP_AUTHORITY` on devmgr's registry.
    pub devmgr: u64,
    /// The `acpid.power` seed.
    pub acpid: u64,
    /// The authority of the kernel's sleep call.
    pub authority: u64,
}

/// Serve a `SUSPEND` with a wake after `delay_ms`, 0 for none: its status,
/// once the machine is awake and a press shuts it down again.
pub fn suspend(power: &Power, delay_ms: u64, ipc_buf: *mut u64) -> u64
{
    let Some(sleep) = power.sleep
    else
    {
        std::os::seraph::log!(warn: "SUSPEND refused: no sleep authority");
        return pwrmgr_errors::NOT_SUPPORTED;
    };
    if !power.presses().begin()
    {
        std::os::seraph::log!("SUSPEND refused: busy");
        return pwrmgr_errors::BUSY;
    }
    std::os::seraph::log!("SUSPEND requested, delay_ms={delay_ms}");
    // The serial driver is withdrawn next, so what is logged before is written
    // first. No orderly end: the log goes on.
    crate::drain_log(crate::FLUSH_BOUND_MS, Flush::Barrier);
    let outcome = suspend::run(
        &mut Calls {
            power,
            sleep,
            ipc_buf,
            start: Instant::now(),
        },
        delay_ms,
    );
    match outcome
    {
        Outcome::Woke => std::os::seraph::log!("woke from the sleep: devices back"),
        Outcome::PowerOff => power_off(power, ipc_buf),
        Outcome::NoWakeSource
        | Outcome::Interrupted
        | Outcome::DevicesRefused
        | Outcome::NotSupported
        | Outcome::Failed =>
        {
            std::os::seraph::log!(warn: "no sleep, or no whole wake: {outcome:?}");
        }
    }
    std::thread::sleep(PRESS_WINDOW);
    power.presses().finish();
    outcome.status()
}

/// The devices are down for good: power off at once, by the core-death
/// power-off, which needs none of them, on the main thread, which holds its
/// port. No flush comes before it, since the disk and the console can be among
/// the devices that are down. When the machine still runs after
/// [`crate::RESET_GRACE`], take the ordinary shutdown, abrupt. Returns only when
/// that fails too.
fn power_off(power: &Power, ipc_buf: *mut u64)
{
    std::os::seraph::log!(emergency: "devices not back: powering off");
    if power.request_power_off()
    {
        crate::await_reset("power-off after a failed wake");
    }
    if let Some(act) = &power.actuator
    {
        crate::arch::current::shutdown(act, Flush::Barrier, ipc_buf);
    }
}

/// The calls of one sleep.
struct Calls<'a>
{
    power: &'a Power,
    sleep: Sleep,
    ipc_buf: *mut u64,
    start: Instant,
}

impl Calls<'_>
{
    /// Call acpid with `msg`, for at most [`ACPID_BOUND_MS`]; a failure is
    /// logged as `what`'s.
    fn acpid(&self, msg: &IpcMessage, what: &str) -> Result<IpcMessage, i64>
    {
        // SAFETY: `ipc_buf` is the calling thread's registered IPC buffer.
        let reply =
            unsafe { ipc::ipc_call_timeout(self.sleep.acpid, msg, self.ipc_buf, ACPID_BOUND_MS) };
        match &reply
        {
            Ok(reply) if reply.label == acpid_errors::SUCCESS =>
            {}
            Ok(reply) =>
            {
                std::os::seraph::log!(warn: "{what} refused, code={}", reply.label);
            }
            Err(e) => std::os::seraph::log!(error: "{what} failed, err={e}"),
        }
        reply
    }

    /// Call acpid with a request whose reply is a status alone.
    fn acpid_status(&self, msg: &IpcMessage, what: &str)
    {
        if let Ok(answer) = self.acpid(msg, what)
            && answer.label == acpid_errors::SUCCESS
            && let Err(fault) = reply::take::<0, 0>(&answer, &[])
        {
            std::os::seraph::log!(error: "{what} not answered: {fault}");
        }
    }
}

impl Machine for Calls<'_>
{
    fn step(&mut self, step: Step) -> Result<IpcMessage, i64>
    {
        let request = step.request();
        // SAFETY: `ipc_buf` is the calling thread's registered IPC buffer.
        let reply = unsafe {
            devmgr_busy::call(
                self.sleep.devmgr,
                &request,
                self.ipc_buf,
                Some(STEP_BOUND_MS),
            )
        };
        match &reply
        {
            Ok(reply) if reply.label == devmgr_errors::SUCCESS =>
            {}
            Ok(reply) =>
            {
                std::os::seraph::log!(warn: "device step refused: {step:?} code={}", reply.label);
            }
            Err(e) => std::os::seraph::log!(error: "device step failed: {step:?} err={e}"),
        }
        reply
    }

    fn prepare(&mut self, sources: u64) -> Result<IpcMessage, i64>
    {
        let request = IpcMessage::builder(acpid_labels::SLEEP_PREPARE)
            .word(0, sources)
            .build();
        self.acpid(&request, "SLEEP_PREPARE")
    }

    fn enter(&mut self, operand: u64) -> Result<(), i64>
    {
        syscall::system_sleep(self.sleep.authority, operand)
            .inspect_err(|e| std::os::seraph::log!(warn: "the kernel refused the sleep, err={e}"))
    }

    fn left(&mut self, end: End)
    {
        let request = IpcMessage::builder(acpid_labels::SLEEP_LEFT)
            .word(0, u64::from(end == End::Woke))
            .build();
        self.acpid_status(&request, "SLEEP_LEFT");
    }

    fn done(&mut self)
    {
        self.acpid_status(&IpcMessage::new(acpid_labels::SLEEP_DONE), "SLEEP_DONE");
    }

    fn cancelled(&self) -> bool
    {
        self.power.presses().cancelled()
    }

    fn commit(&mut self) -> bool
    {
        self.power.presses().commit()
    }

    fn now_ms(&self) -> u64
    {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn delete(&mut self, cap: u64)
    {
        reply::delete(cap);
    }
}
