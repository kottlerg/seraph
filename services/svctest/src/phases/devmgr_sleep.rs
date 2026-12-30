// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/devmgr_sleep.rs

//! The device phase of a system sleep, up to a driver that refuses it
//! (docs/power-management.md § Devices).
//!
//! The block driver refuses, so a phase opened on `devmgr.sleep` always ends in
//! a refusal, and the abort that follows takes the machine back. The phase
//! asserts that devmgr gives the steps to the sleep authority alone, takes none
//! out of order, withdraws the serial, input, hwrng and framebuffer drivers and
//! has the RTC driver suspend before it asks the block one, and after the abort
//! serves each driver withdrawn again at a later ordinal of its class, as often
//! as it is asked, while the block and RTC drivers' capabilities from before
//! still reach drivers that serve. The RTC driver sets its alarm for the delay
//! each time, and says at the abort whether it passed and its line's
//! notification was signalled, which only the interrupt does while no CPU
//! stops.
//!
//! The `device-sleep` role takes the same phase and abort on a machine whose
//! `hwrng` driver is the TPM's, for the `tpm` case.
//!
//! A thread keeps the serial driver at its registers until devmgr withdraws it,
//! and logd's history must hold no crash report of a driver that ends in the
//! phase: a driver withdrawn while it runs ends without a fault.
//!
//! The serial driver is withdrawn from the first steps to the abort's end, so
//! no line reaches the console meanwhile: logd holds them and writes them when
//! the driver is back. That holds for a failure in between too, since devmgr
//! ends the phase of an owner that sends no step for
//! `devmgr_labels::STEP_TIMEOUT_MS`.

use std::cell::RefCell;
use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ipc::devmgr_labels::{ABORT_STEP, BIND_DRIVERS, SLEEP_STEP, WAKE_STEP};
use ipc::serial_labels::{SERIAL_WRITE_BYTES, SERIAL_WRITE_SENT};
use ipc::{IpcMessage, blk_labels, devmgr_errors, rtc_errors, rtc_labels, serial_errors};

use crate::bootstrap::Caps;
use crate::phases::crash::find_listed;
use crate::phases::devmgr::{await_class, query_class, registry_check};
use crate::phases::drivers::hwrng_read;
use crate::phases::procmgr::{logd_history_with, logd_newest_seq};
use crate::runner::Phase;

const PHASE: &str = "devmgr_sleep_refused";

/// The role of the `device-sleep` test recipe
/// (`rootfs/system/config/svcmgr/tests/device-sleep.svc`), which the `tpm`
/// case stages.
pub const ROLE: &str = "device-sleep";

/// More steps than any machine's drivers take.
const MAX_STEPS: usize = 256;

/// How long the RTC driver's lines may take to reach logd's history.
const LOGGED_BOUND: Duration = Duration::from_secs(10);

/// The directory of the drivers devmgr starts, which their process names begin
/// with.
const DRIVER_DIR: &[u8] = b"/system/services/drivers/";

/// The bound on one write to the serial driver: past the driver's stall bound
/// (`TX_STALL_MS`, 1 s), so the driver ends a write first, however slow the
/// host.
const WRITE_MS: u32 = 30_000;

/// What the RTC's alarm does between the `SUSPEND` that sets it and the abort.
#[derive(Clone, Copy)]
enum Alarm
{
    Passes,
    Pends,
}

impl Alarm
{
    /// The delay of the timed wake.
    const fn delay_ms(self) -> u64
    {
        match self
        {
            Self::Passes => 1_000,
            Self::Pends => 3_600_000,
        }
    }

    /// How long the phase waits before it aborts: past the up to 2 s by which
    /// an alarm may be late.
    const fn wait(self) -> Duration
    {
        match self
        {
            Self::Passes => Duration::from_secs(4),
            Self::Pends => Duration::ZERO,
        }
    }

    /// What the RTC driver logs at the abort.
    const fn outcome(self) -> &'static str
    {
        match self
        {
            Self::Passes => "wake alarm: passed, line signalled",
            Self::Pends => "wake alarm: not passed",
        }
    }
}

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: sleep_refused_phase,
    }]
}

/// Send the step `label` on `send`, again while devmgr is `BUSY`: the reply's
/// status and whether another step follows. A `SLEEP_STEP` asks for a timed
/// wake after `delay_ms`.
fn step(send: u64, label: u64, delay_ms: u64) -> (u64, bool)
{
    let msg = if label == SLEEP_STEP
    {
        IpcMessage::builder(label).word(0, delay_ms).build()
    }
    else
    {
        IpcMessage::new(label)
    };
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::devmgr_busy::call(send, &msg, ipc_buf, None) }
        .unwrap_or_else(|e| panic!("device phase: step {label} failed: {e}"));
    (reply.label, reply.words().first() == Some(&1))
}

/// Send the step `label` until its status is not `SUCCESS` or none follows:
/// how many succeeded, and the last status.
fn steps(send: u64, label: u64, delay_ms: u64) -> (usize, u64)
{
    for taken in 0..MAX_STEPS
    {
        let (status, more) = step(send, label, delay_ms);
        if status != devmgr_errors::SUCCESS
        {
            return (taken, status);
        }
        if !more
        {
            return (taken.saturating_add(1), status);
        }
    }
    panic!("device phase: step {label} has no end after {MAX_STEPS}");
}

/// The first live driver of `class`, waited for: its ordinal and a SEND on it.
fn live(class: u64, what: &str) -> (u64, u64)
{
    let waited = await_class(class, what)
        .unwrap_or_else(|l| panic!("{PHASE}: no {what} driver served (status {l:#x})"));
    let _ = syscall::cap_delete(waited);
    served(class, what).unwrap_or_else(|| panic!("{PHASE}: no {what} driver served"))
}

/// The first driver of `class` that is live now: its ordinal and a SEND on it.
fn served(class: u64, what: &str) -> Option<(u64, u64)>
{
    let mut ordinal = 0;
    loop
    {
        match query_class(class, ordinal, what)
        {
            Ok(cap) => return Some((ordinal, cap)),
            Err(devmgr_errors::WITHDRAWN) => ordinal = ordinal.saturating_add(1),
            Err(devmgr_errors::NO_DEVICE) => return None,
            Err(status) => panic!("{PHASE}: {what} ordinal {ordinal} status {status:#x}"),
        }
    }
}

/// A driver served before the phase.
struct Before
{
    class: u64,
    what: &'static str,
    ordinal: u64,
}

/// The drivers served before the phase that devmgr withdraws for it: but for
/// the `hwrng` one where it is the TPM's.
fn served_before(caps: &Caps) -> Vec<Before>
{
    let framebuffer = served(caps.framebuffer_deny_class, "framebuffer");
    if framebuffer.is_none()
    {
        std::os::seraph::log!("{PHASE}: framebuffer case skipped: no framebuffer driver");
    }
    [
        (caps.serial_class, "serial", None),
        (caps.input_class, "input", None),
        (caps.hwrng_class, "hwrng", None),
        (caps.framebuffer_deny_class, "framebuffer", framebuffer),
    ]
    .into_iter()
    .filter(|(_, what, found)| *what != "framebuffer" || found.is_some())
    .map(|(class, what, found)| {
        let (ordinal, cap) = found.unwrap_or_else(|| live(class, what));
        let _ = syscall::cap_delete(cap);
        Before {
            class,
            what,
            ordinal,
        }
    })
    .collect()
}

/// Whether the driver `before` serves on after the phase, which the TPM's alone
/// does; any other must be served again at a later ordinal of its class.
fn kept(before: &Before) -> bool
{
    let &Before {
        class,
        what,
        ordinal,
    } = before;
    // The query waits for the driver's start, which the abort's end set off.
    match query_class(class, ordinal, what)
    {
        Ok(cap) =>
        {
            let _ = syscall::cap_delete(cap);
            assert_eq!(
                what, "hwrng",
                "{PHASE}: the {what} driver was not withdrawn"
            );
            return true;
        }
        Err(status) => assert_eq!(
            status,
            devmgr_errors::WITHDRAWN,
            "{PHASE}: the {what} driver from before the phase"
        ),
    }
    let (again, cap) = live(class, what);
    let _ = syscall::cap_delete(cap);
    assert!(
        again > ordinal,
        "{PHASE}: the {what} driver is served at a new ordinal"
    );
    false
}

/// Assert that the RTC driver logged, after the entry `since` of logd's
/// history, that it set `alarm` and then what became of it.
fn assert_alarm(query: u64, since: u64, alarm: Alarm)
{
    let expected = [
        format!("wake alarm: set for {} ms", alarm.delay_ms()),
        alarm.outcome().to_owned(),
    ];
    let begun = Instant::now();
    loop
    {
        let mut logged: Vec<String> = logd_history_with(query, None, |entry| {
            (entry.seq > since && entry.bytes.starts_with(b"wake alarm: "))
                .then(|| String::from_utf8_lossy(entry.bytes).into_owned())
        })
        .into_iter()
        .flatten()
        .collect();
        logged.reverse();
        if logged == expected
        {
            return;
        }
        assert!(
            begun.elapsed() < LOGGED_BOUND,
            "{PHASE}: the RTC driver logged {logged:?}, not {expected:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Assert that the driver `cap` reaches, `what`, answers `label` with
/// `success`.
fn assert_serves(cap: u64, label: u64, success: u64, what: &str)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(cap, &IpcMessage::new(label), ipc_buf) }
        .unwrap_or_else(|e| panic!("{PHASE}: the {what} driver was not kept: {e}"));
    assert_eq!(reply.label, success, "{PHASE}: the {what} driver's status");
}

/// The badges of the drivers that run now.
fn drivers_running(authority: u64) -> Vec<u64>
{
    let badges = RefCell::new(Vec::new());
    let _ = find_listed(authority, |badge, name| {
        if name.starts_with(DRIVER_DIR)
        {
            badges.borrow_mut().push(badge);
        }
        false
    });
    badges.into_inner()
}

/// Keep the serial driver at its registers until it is withdrawn: a thread
/// asks it again and again to see a write of no bytes leave the UART, for
/// which its transmitter reads the line status, and no byte reaches the
/// console. Returns once the driver has answered the first write. The thread
/// ends at the first write not answered `SUCCESS`.
fn keep_serial_busy(caps: &Caps) -> JoinHandle<()>
{
    let (_, serial) = live(caps.serial_class, "serial");
    let (answered, first) = mpsc::channel();
    let writer = std::thread::spawn(move || {
        let ipc_buf = std::os::seraph::current_ipc_buf();
        let write = IpcMessage::new(SERIAL_WRITE_BYTES | SERIAL_WRITE_SENT);
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        while unsafe { ipc::ipc_call_timeout(serial, &write, ipc_buf, WRITE_MS) }
            .is_ok_and(|reply| reply.label & 0xFFFF == serial_errors::SUCCESS)
        {
            // The phase takes the first alone, and leaves the channel.
            let _ = answered.send(());
        }
        let _ = syscall::cap_delete(serial);
    });
    // The sender goes with the thread, whose write is bounded.
    first
        .recv()
        .unwrap_or_else(|_| panic!("{PHASE}: the serial driver answered no write"));
    writer
}

/// The process badge a crash report's line `CRASH id=<id> badge=<badge>`
/// names (services/crashd/docs/block-format.md § Fields).
fn reported_badge(line: &[u8]) -> Option<u64>
{
    let field = line.strip_prefix(b"CRASH id=")?.get(16..)?;
    let badge = field.strip_prefix(b" badge=")?;
    core::str::from_utf8(badge).ok()?.parse().ok()
}

/// Assert that logd holds, after the entry `since` of its history, no crash
/// report of a driver of `before` that has ended since, which devmgr withdrew.
fn assert_none_crashed(caps: &Caps, since: u64, before: &[u64])
{
    let running = drivers_running(caps.debug_authority);
    let withdrawn: Vec<u64> = before
        .iter()
        .copied()
        .filter(|badge| !running.contains(badge))
        .collect();
    assert!(!withdrawn.is_empty(), "{PHASE}: no driver's process ended");
    let crashed: Vec<u64> = logd_history_with(caps.logd_query, None, |entry| {
        (entry.seq > since)
            .then(|| reported_badge(entry.bytes))
            .flatten()
            .filter(|badge| withdrawn.contains(badge))
    })
    .into_iter()
    .flatten()
    .collect();
    assert!(
        crashed.is_empty(),
        "{PHASE}: crash reports of withdrawn drivers {crashed:?}"
    );
}

/// Take the phase up to the driver that refuses it and back: every driver
/// withdrawn is served again, none left a crash report, and the RTC's `alarm`
/// was set.
fn refused_once(caps: &Caps, alarm: Alarm)
{
    let send = caps.devmgr_sleep;
    let before = served_before(caps);
    let drivers = drivers_running(caps.debug_authority);
    let since = logd_newest_seq(caps.logd_query);
    let writer = keep_serial_busy(caps);

    let delay_ms = alarm.delay_ms();
    let (taken, status) = steps(send, SLEEP_STEP, delay_ms);
    let refused = step(send, SLEEP_STEP, delay_ms);
    let woken = step(send, WAKE_STEP, 0);
    std::thread::sleep(alarm.wait());
    let (aborted, ended) = steps(send, ABORT_STEP, 0);
    assert_eq!(
        status,
        devmgr_errors::DRIVER_REFUSED,
        "{PHASE}: the block driver refuses"
    );
    for (what, answer) in [("sleep", refused), ("wake", woken)]
    {
        assert_eq!(
            answer,
            (devmgr_errors::OUT_OF_ORDER, false),
            "{PHASE}: a {what} step after a refused one"
        );
    }
    // The RTC's driver, and the TPM's where there is one.
    let suspended = before
        .iter()
        .filter(|driver| kept(driver))
        .count()
        .saturating_add(1);
    assert_eq!(
        (aborted, ended),
        (suspended.saturating_add(1), devmgr_errors::SUCCESS),
        "{PHASE}: the abort resumes each driver that suspended and the one that refused"
    );
    assert!(
        taken > before.len(),
        "{PHASE}: {taken} drivers withdrawn or suspended before the block one was asked"
    );
    assert_alarm(caps.logd_query, since, alarm);
    writer
        .join()
        .unwrap_or_else(|_| panic!("{PHASE}: the serial driver's writer panicked"));
    assert_none_crashed(caps, since, &drivers);
    std::os::seraph::log!("{PHASE}: withdrawn={}", taken.saturating_sub(suspended));
}

/// The `device-sleep` role: drain the bootstrap round (`devmgr.sleep`,
/// `devmgr.class.hwrng`), wait for the `hwrng` driver, take the device phase as
/// far as it goes and abort it, and read the driver, which serves on when it is
/// the TPM's. Exits 1 on a missing seed. Returns on any other role.
pub fn reentry_main(role: &str)
{
    if role != ROLE
    {
        return;
    }
    let info = std::os::seraph::startup_info();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let seeds = if info.creator_endpoint == 0
    {
        None
    }
    else
    {
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer.
        unsafe { ipc::bootstrap::request_slots::<2>(info.creator_endpoint, ipc_buf) }.ok()
    };
    let Some([send, hwrng_class]) = seeds.filter(|seeds| !seeds.contains(&0))
    else
    {
        std::os::seraph::log!("device-sleep fixture: a seed is missing");
        std::process::exit(1);
    };
    let driver = await_class(hwrng_class, "hwrng")
        .unwrap_or_else(|l| panic!("device-sleep fixture: no hwrng driver (status {l:#x})"));
    let (taken, _) = steps(send, SLEEP_STEP, 0);
    let (_, ended) = steps(send, ABORT_STEP, 0);
    assert_eq!(
        ended,
        devmgr_errors::SUCCESS,
        "device-sleep fixture: the abort"
    );
    let mut bytes = [0u8; 16];
    let read = hwrng_read(driver, &mut bytes);
    std::os::seraph::log!("device-sleep fixture: aborted after {taken} steps, hwrng read={read}");
    std::process::exit(0);
}

fn sleep_refused_phase(caps: &Caps)
{
    let send = caps.devmgr_sleep;
    let sleep = registry_check(send, "devmgr.sleep", PHASE);
    sleep.refuses_missing_right(BIND_DRIVERS);
    sleep.refuses_too_few_words(SLEEP_STEP);
    let registry = registry_check(caps.devmgr_registry, "devmgr.registry", PHASE);
    for label in [SLEEP_STEP, WAKE_STEP, ABORT_STEP]
    {
        sleep.refuses_extra_words(label);
        registry.refuses_missing_right(label);
    }
    for label in [WAKE_STEP, ABORT_STEP]
    {
        assert_eq!(
            step(send, label, 0),
            (devmgr_errors::OUT_OF_ORDER, false),
            "{PHASE}: step {label} with no phase open"
        );
    }

    let (_, block) = live(caps.block_class, "block");
    let (_, rtc) = live(caps.rtc_class, "rtc");
    // One more than a restart budget admits in its window, so a start after the
    // phase that was charged would leave a driver withdrawn.
    for _ in 0..restart_budget::RESTART_BURST
    {
        refused_once(caps, Alarm::Pends);
    }
    refused_once(caps, Alarm::Passes);
    assert_serves(
        block,
        blk_labels::BLK_GET_GEOMETRY,
        ipc::blk_errors::SUCCESS,
        "block",
    );
    assert_serves(
        rtc,
        rtc_labels::RTC_GET_EPOCH_TIME,
        rtc_errors::SUCCESS,
        "rtc",
    );
    for cap in [block, rtc]
    {
        let _ = syscall::cap_delete(cap);
    }
}
