// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/devmgr_sleep.rs

//! The whole device phase of a system sleep, with no sleep in it
//! (docs/power-management.md § Devices).
//!
//! devmgr takes the steps after a wake on a machine that did not sleep, so the
//! phase opens one on `devmgr.sleep`, takes every step before the sleep, and
//! ends it by the steps after the wake, or by the abort. It asserts that devmgr
//! gives the steps to the sleep authority alone, takes none out of order,
//! withdraws the serial, input, hwrng and framebuffer drivers and serves each
//! again at a later ordinal of its class, as often as it is asked, while the
//! block and RTC drivers' capabilities from before still reach drivers that
//! serve. The RTC driver sets its alarm for the delay each time, and says when
//! it is resumed whether it passed and its line's notification was signalled,
//! which only the interrupt does while no CPU stops.
//!
//! A thread writes and reads files throughout on the disk that holds the root
//! filesystem ([`FileLoad`]), so the block driver suspends with requests under
//! way, and each must come back with its data. While the disk is held, a holder of
//! its whole-disk cap is answered at once whatever it asks ([`HeldDisk`]).
//!
//! A thread keeps the serial driver at its registers until devmgr withdraws it,
//! and logd's history must hold no crash report of a driver that ends in the
//! phase: a driver withdrawn while it runs ends without a fault.
//!
//! The `device-sleep` role takes the phase to its last step before the sleep and
//! aborts it, on a machine whose `hwrng` driver is the TPM's, for the `tpm` case.
//!
//! The serial driver is withdrawn from the first steps to the phase's end, so
//! no line reaches the console meanwhile: logd holds them and writes them when
//! the driver is back. A panic shuts the machine down before that, its message
//! unwritten, so the phase asserts nothing until the drivers withdrawn serve
//! again, and [`FileLoad`] keeps its failure until then. After a step devmgr
//! refused, the phase aborts and waits for them ([`await_back`]) before it
//! fails.

use std::cell::RefCell;
use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread::JoinHandle;
use std::time::Duration;

use ipc::devmgr_labels::{ABORT_STEP, BIND_DRIVERS, SLEEP_STEP, WAKE_STEP};
use ipc::serial_labels::{SERIAL_WRITE_BYTES, SERIAL_WRITE_SENT};
use ipc::{IpcMessage, blk_labels, devmgr_errors, rtc_errors, rtc_labels, serial_errors};

use crate::bootstrap::Caps;
use crate::phases::blk_regions::HeldDisk;
use crate::phases::crash::find_listed;
use crate::phases::devmgr::{await_class, query_class, registry_check};
use crate::phases::drivers::hwrng_read;
use crate::phases::procmgr::{logd_history_with, logd_newest_seq};
use crate::phases::progress::Progress;
use crate::runner::Phase;

const PHASE: &str = "devmgr_sleep";

/// The role of the `device-sleep` test recipe
/// (`rootfs/system/config/svcmgr/tests/device-sleep.svc`), which the `tpm`
/// case stages.
pub const ROLE: &str = "device-sleep";

/// More steps than any machine's drivers take.
const MAX_STEPS: usize = 256;

/// The file [`FileLoad`] writes.
const LOAD_FILE: &str = "/data/owners/svctest/sleep_load.bin";

/// The file of the root filesystem [`FileLoad`] reads.
const ROOT_FILE: &str = "/system/services/vfsd";

/// The bytes a round of [`FileLoad`] writes, and reads of each file.
const LOAD_BYTES: usize = 64 * 1024;

/// How long a round of [`FileLoad`], which logs nothing, may take on a disk that
/// serves. A test wait bound.
const ROUND_STALL: Duration = Duration::from_mins(1);

/// The directory of the drivers devmgr starts, which their process names begin
/// with.
pub(super) const DRIVER_DIR: &[u8] = b"/system/services/drivers/";

/// The bound on one write to the serial driver: past the driver's stall bound
/// (`TX_STALL_MS`, 1 s), so the driver ends a write first, however slow the
/// host.
const WRITE_MS: u32 = 30_000;

/// What the RTC's alarm does between the `SUSPEND` that sets it and the
/// `RESUME`.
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

    /// How long the phase waits before it ends: past the up to 2 s by which
    /// an alarm may be late.
    const fn wait(self) -> Duration
    {
        match self
        {
            Self::Passes => Duration::from_secs(4),
            Self::Pends => Duration::ZERO,
        }
    }

    /// What the RTC driver logs when it is resumed.
    const fn outcome(self) -> &'static str
    {
        match self
        {
            Self::Passes => "wake alarm: passed, line signalled",
            Self::Pends => "wake alarm: no match held",
        }
    }
}

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: sleep_phase,
    }]
}

/// Send the step `label` on `send`, again while devmgr is `BUSY`: the reply's
/// status and whether another step follows. A `SLEEP_STEP` asks for a timed
/// wake after `delay_ms`.
pub(super) fn step(send: u64, label: u64, delay_ms: u64) -> (u64, bool)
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
pub(super) fn steps(send: u64, label: u64, delay_ms: u64) -> (usize, u64)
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
pub(super) fn live(class: u64, what: &str) -> (u64, u64)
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
pub(super) struct Before
{
    class: u64,
    what: &'static str,
    ordinal: u64,
}

/// The drivers served before the phase that devmgr withdraws for it: but for
/// the `hwrng` one where it is the TPM's.
pub(super) fn served_before(caps: &Caps) -> Vec<Before>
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
pub(super) fn kept(before: &Before) -> bool
{
    let &Before {
        class,
        what,
        ordinal,
    } = before;
    // The query waits for the driver's start, which the phase's end set off.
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

/// Wait until a driver of the class of each of `before` is served, after a phase
/// that devmgr may have refused: it starts again each one it withdrew, and the
/// others serve on. The serial driver is the first, so a failure from there on
/// reaches the console.
pub(super) fn await_back(before: &[Before])
{
    for &Before { class, what, .. } in before
    {
        let (_, cap) = live(class, what);
        let _ = syscall::cap_delete(cap);
    }
}

/// Assert that the RTC driver logged, after the entry `since` of logd's
/// history, that it set `alarm` and then what became of it, waited for while the
/// system makes progress.
fn assert_alarm(query: u64, since: u64, alarm: Alarm)
{
    let expected = [
        format!("wake alarm: set for {} ms", alarm.delay_ms()),
        alarm.outcome().to_owned(),
    ];
    let mut logged: Vec<String> = Vec::new();
    let waited = Progress::new(query).until(Duration::from_millis(50), |progress| {
        logged.clear();
        let read = progress.read(|entry| {
            if entry.seq > since && entry.bytes.starts_with(b"wake alarm: ")
            {
                logged.push(String::from_utf8_lossy(entry.bytes).into_owned());
            }
        });
        logged.reverse();
        (read && logged == expected).then_some(())
    });
    if let Err(why) = waited
    {
        panic!("{PHASE}: the RTC driver logged {logged:?}, not {expected:?}: {why}");
    }
}

/// Assert that the driver `cap` reaches, `what`, answers `label` with
/// `success`.
pub(super) fn assert_serves(cap: u64, label: u64, success: u64, what: &str)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(cap, &IpcMessage::new(label), ipc_buf) }
        .unwrap_or_else(|e| panic!("{PHASE}: the {what} driver was not kept: {e}"));
    assert_eq!(reply.label, success, "{PHASE}: the {what} driver's status");
}

/// The byte `at` of what round `round` of a [`FileLoad`] writes.
fn load_byte(round: u64, at: usize) -> u8
{
    let [low, ..] = round.wrapping_mul(31).wrapping_add(at as u64).to_le_bytes();
    low
}

/// A thread that writes and reads files on the disk the drivers under test
/// serve, from [`Self::start`] to [`Self::stop`], so that a `SUSPEND` finds
/// requests under way: each round writes a file of [`LOAD_BYTES`] bytes on
/// `/data`, syncs it, reads it back, and reads a part of a file of the root
/// filesystem. Any error, and any byte that is not what it wrote or what the
/// root's file held before, ends the thread, which keeps the failure for
/// [`Self::await_round`] and [`Self::stop`]: a panic of its own would end svctest
/// with the serial driver withdrawn and nothing to print it. So both are called
/// only while that driver serves.
pub(super) struct FileLoad
{
    rounds: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    failure: Arc<Mutex<Option<String>>>,
    thread: JoinHandle<()>,
}

impl FileLoad
{
    pub(super) fn start() -> Self
    {
        let rounds = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let failure = Arc::new(Mutex::new(None));
        let thread = std::thread::spawn({
            let (rounds, stop) = (Arc::clone(&rounds), Arc::clone(&stop));
            let failure = Arc::clone(&failure);
            move || {
                if let Err(why) = Self::run(&rounds, &stop)
                {
                    *failure.lock().unwrap_or_else(PoisonError::into_inner) = Some(why);
                }
            }
        });
        Self {
            rounds,
            stop,
            failure,
            thread,
        }
    }

    /// The thread: round after round until `stop` is set, each counted in
    /// `rounds`; what failed, when something did.
    fn run(rounds: &AtomicU64, stop: &AtomicBool) -> Result<(), String>
    {
        let root = std::fs::read(ROOT_FILE).map_err(|e| format!("reading {ROOT_FILE}: {e}"))?;
        if root.is_empty()
        {
            return Err(format!("{ROOT_FILE} is empty"));
        }
        while !stop.load(Ordering::Acquire)
        {
            let round = rounds.load(Ordering::Relaxed);
            Self::round(round, &root).map_err(|why| format!("round {round}: {why}"))?;
            rounds.fetch_add(1, Ordering::Release);
        }
        std::fs::remove_file(LOAD_FILE).map_err(|e| format!("removing {LOAD_FILE}: {e}"))
    }

    fn round(round: u64, root: &[u8]) -> Result<(), String>
    {
        let written: Vec<u8> = (0..LOAD_BYTES).map(|at| load_byte(round, at)).collect();
        let mut file =
            std::fs::File::create(LOAD_FILE).map_err(|e| format!("creating {LOAD_FILE}: {e}"))?;
        file.write_all(&written)
            .and_then(|()| file.sync_all())
            .map_err(|e| format!("writing {LOAD_FILE}: {e}"))?;
        drop(file);
        let read = std::fs::read(LOAD_FILE).map_err(|e| format!("reading {LOAD_FILE}: {e}"))?;
        if read != written
        {
            return Err(format!("{LOAD_FILE} changed"));
        }

        let parts = root.len().div_ceil(LOAD_BYTES);
        let part = usize::try_from(round)
            .ok()
            .and_then(|round| round.checked_rem(parts))
            .unwrap_or(0);
        let want = root
            .chunks(LOAD_BYTES)
            .nth(part)
            .expect("the part is one of the file's");
        let mut got = vec![0u8; want.len()];
        let offset = part.saturating_mul(LOAD_BYTES) as u64;
        std::fs::File::open(ROOT_FILE)
            .and_then(|mut file| {
                file.seek(SeekFrom::Start(offset))?;
                file.read_exact(&mut got)
            })
            .map_err(|e| format!("reading {ROOT_FILE}: {e}"))?;
        if got != want
        {
            return Err(format!("{ROOT_FILE} changed"));
        }
        Ok(())
    }

    /// Why the thread ended, when something failed in it.
    fn failed(&self) -> Option<String>
    {
        self.failure
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Wait until a whole round that began after this call is done, each round's
    /// end being a step of the wait, and fail on a round that failed.
    pub(super) fn await_round(&self)
    {
        let mut ended = self.rounds.load(Ordering::Acquire);
        // The one under way, and the next.
        let done = ended.saturating_add(2);
        Progress::start()
            .stalled_after(ROUND_STALL)
            .until(Duration::from_millis(5), |progress| {
                let now = self.rounds.load(Ordering::Acquire);
                if now != ended
                {
                    ended = now;
                    progress.step();
                }
                self.failed().map(Err).or((now >= done).then_some(Ok(())))
            })
            .unwrap_or_else(|why| panic!("{PHASE}: the files' round did not end: {why}"))
            .unwrap_or_else(|why: String| panic!("{PHASE}: {why}"));
    }

    /// End the thread, its last round done and its file removed, and fail on a
    /// round that failed: how many were done.
    pub(super) fn stop(self) -> u64
    {
        let failure = Arc::clone(&self.failure);
        self.stop.store(true, Ordering::Release);
        self.thread
            .join()
            .unwrap_or_else(|_| panic!("{PHASE}: the files' thread panicked"));
        let failed = failure
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(why) = failed
        {
            panic!("{PHASE}: {why}");
        }
        self.rounds.load(Ordering::Acquire)
    }
}

/// The badges of the drivers that run now.
pub(super) fn drivers_running(authority: u64) -> Vec<u64>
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
pub(super) fn assert_none_crashed(caps: &Caps, since: u64, before: &[u64])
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

/// How a phase whose every function is quiet ends.
#[derive(Clone, Copy)]
enum End
{
    /// By the steps after a wake, which devmgr takes on a machine that did not
    /// sleep too.
    Woken,
    /// By the abort.
    Aborted,
}

/// Take the whole phase and end it by `end`, with `load` under way: every kept
/// driver suspends and serves again, a client of the block driver on `disk` sees
/// it held and not failed, every driver withdrawn is served again, none left a
/// crash report, and the RTC's `alarm` was set. Nothing is asserted before the
/// drivers withdrawn serve again, whose failure the console would miss.
fn whole_once(caps: &Caps, disk: u64, load: &FileLoad, alarm: Alarm, end: End)
{
    let send = caps.devmgr_sleep;
    let before = served_before(caps);
    let drivers = drivers_running(caps.debug_authority);
    let since = logd_newest_seq(caps.logd_query);
    let held = HeldDisk::new(disk);
    load.await_round();
    let writer = keep_serial_busy(caps);

    let delay_ms = alarm.delay_ms();
    let (taken, status) = steps(send, SLEEP_STEP, delay_ms);
    if status != devmgr_errors::SUCCESS
    {
        // devmgr takes nothing but the abort after a step it refused.
        let (_, ended) = steps(send, ABORT_STEP, 0);
        await_back(&before);
        panic!(
            "{PHASE}: the step before the sleep after {taken} others: status {status:#x}, and the \
             abort's {ended:#x}"
        );
    }
    let past_last = step(send, SLEEP_STEP, delay_ms);
    let rounds = load.rounds.load(Ordering::Acquire);
    let answers = held.ask(disk);
    std::thread::sleep(alarm.wait());
    let moved = load.rounds.load(Ordering::Acquire).saturating_sub(rounds);
    let (label, other) = match end
    {
        End::Woken => (WAKE_STEP, ABORT_STEP),
        End::Aborted => (ABORT_STEP, WAKE_STEP),
    };
    let first = step(send, label, 0);
    let crossed = step(send, other, 0);
    let (_, ended) = steps(send, label, 0);
    let kept = before.iter().filter(|driver| kept(driver)).count();

    assert_eq!(
        first,
        (devmgr_errors::SUCCESS, true),
        "{PHASE}: the first step {label} once every function is quiet"
    );
    for (what, answer) in [
        ("sleep step after the last", past_last),
        ("crossed step", crossed),
    ]
    {
        assert_eq!(
            answer,
            (devmgr_errors::OUT_OF_ORDER, false),
            "{PHASE}: a {what}"
        );
    }
    assert_eq!(ended, devmgr_errors::SUCCESS, "{PHASE}: the end");
    answers.assert();
    held.assert_kept();
    load.await_round();
    // The round whose requests were done when the disk went down can end, and
    // none after it.
    assert!(moved <= 1, "{PHASE}: {moved} rounds on a disk that is held");
    // Beside each driver withdrawn, the RTC's and the block one, the TPM's
    // where there is one being among `before`, and the last step.
    assert!(
        taken >= before.len().saturating_add(3),
        "{PHASE}: {taken} steps for {} drivers withdrawn and two kept",
        before.len()
    );
    assert_alarm(caps.logd_query, since, alarm);
    writer
        .join()
        .unwrap_or_else(|_| panic!("{PHASE}: the serial driver's writer panicked"));
    assert_none_crashed(caps, since, &drivers);
    std::os::seraph::log!("{PHASE}: steps={taken} hwrng_kept={kept}");
}

/// The `device-sleep` role: drain the bootstrap round (`devmgr.sleep`,
/// `devmgr.class.hwrng`, `logd.query`), wait for the `hwrng` driver while the
/// system makes progress ([`super::progress`]), take every step before the
/// sleep and abort the phase, and read the driver, which serves on when it is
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
        unsafe { ipc::bootstrap::request_slots::<3>(info.creator_endpoint, ipc_buf) }.ok()
    };
    let Some([send, hwrng_class, logd_query]) = seeds.filter(|seeds| !seeds.contains(&0))
    else
    {
        std::os::seraph::log!("device-sleep fixture: a seed is missing");
        std::process::exit(1);
    };
    super::progress::arm(logd_query);
    let driver = await_class(hwrng_class, "hwrng")
        .unwrap_or_else(|l| panic!("device-sleep fixture: no hwrng driver (status {l:#x})"));
    let (taken, quiet) = steps(send, SLEEP_STEP, 0);
    let (_, ended) = steps(send, ABORT_STEP, 0);
    assert_eq!(
        (quiet, ended),
        (devmgr_errors::SUCCESS, devmgr_errors::SUCCESS),
        "device-sleep fixture: the last step and the abort"
    );
    let mut bytes = [0u8; 16];
    let read = hwrng_read(driver, &mut bytes);
    std::os::seraph::log!("device-sleep fixture: aborted after {taken} steps, hwrng read={read}");
    std::process::exit(0);
}

fn sleep_phase(caps: &Caps)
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
    let load = FileLoad::start();
    // One more than a restart budget admits in its window, so a start after the
    // phase that was charged would leave a driver withdrawn.
    for _ in 0..restart_budget::RESTART_BURST
    {
        whole_once(caps, block, &load, Alarm::Pends, End::Woken);
    }
    whole_once(caps, block, &load, Alarm::Passes, End::Woken);
    whole_once(caps, block, &load, Alarm::Pends, End::Aborted);
    let rounds = load.stop();
    std::os::seraph::log!("{PHASE}: rounds={rounds}");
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
