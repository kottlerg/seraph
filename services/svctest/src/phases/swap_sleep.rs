// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/swap_sleep.rs

//! The disk tier across the device phase of a system sleep
//! (services/memmgr/docs/memory-pool.md § Disk tier, A system sleep), with no
//! sleep in it, as in [`super::devmgr_sleep`]: from the block driver's
//! `SUSPEND` to its `RESUME` swapd's requests wait in the driver's queue.
//!
//! The phase puts chunks of `memmgr_swap`'s fixture on disk, with no other
//! process's chunk there, takes every step before the sleep, and then has the
//! hog hold the level at `CRITICAL` at the growth floor, where swapd writes. It
//! requires that:
//!
//! * swapd takes one slot, and the slots free and the bytes on disk then stay
//!   as they are: the write waits, and no other follows it;
//! * the fixture's read of a chunk on disk stays unanswered;
//! * procmgr, svcmgr, devmgr, vfsd, pwrmgr and, where there is one, acpid answer
//!   meanwhile, and memmgr makes a process's range resident;
//! * every step after the wake succeeds at the growth floor, the new IOMMU
//!   driver among them, which takes its memory from the system reserve;
//! * the fixture's read is then answered, and every page of the fixture reads
//!   its pattern;
//! * no process that ran at the phase's start has ended but the drivers devmgr
//!   withdraws, each of which is served again.
//!
//! It first requires each process a wake runs through to be a node of the
//! system reserve ([`check_membership`]), so none of them has a page on disk or
//! is refused memory at the growth floor.
//!
//! oomd is suspended from before the level first reads `CRITICAL` until it no
//! longer does, so it ends no process ([`OomdHeld`]). None of these is
//! asserted between the first step and the last, nor before the serial driver
//! serves again: a panic shuts the machine down, and without that driver its
//! message reaches no console. devmgr ends a phase whose owner sends no step for
//! `devmgr_labels::STEP_TIMEOUT_MS`, which a slow host may take, and swapd may
//! there begin no write in the time the round has for it: such a round shows
//! nothing and is made again, [`ROUNDS`] at most.

use std::cell::RefCell;
use std::os::seraph::current_ipc_buf;
use std::time::{Duration, Instant};

use ipc::devmgr_labels::{ABORT_STEP, SLEEP_STEP, WAKE_STEP};
use ipc::gate::REQUEST_REFUSED;
use ipc::{IpcMessage, devmgr_errors, memmgr_labels, procmgr_errors, procmgr_labels};

use super::critical_creates::ROOT_DRIVER;
use super::devmgr_sleep::{Before, DRIVER_DIR, kept, served_before, step, steps};
use super::process_kill::IOMMU_NAME;
use super::session_servers::ServersUp;
use super::swap::{
    CHUNK_LEN, Fill, Fixture, HOG_TICK, Hog, OomdHeld, Ready, main_pages, make_resident,
    phase_baseline, pool, settle_resident, start_fixture,
};
use super::swap_client::{await_normal, disk_and_free};
use super::swapd::{STORAGE_NAMES, SWAPD_NAME, first_pending_chunk, to_disk};
use crate::bootstrap::Caps;
use crate::runner::Phase;

const PHASE: &str = "swap_sleep";

/// How many rounds the phase makes until one holds the disk throughout.
const ROUNDS: u32 = 3;

/// How long swapd has to begin a write once the level reads `CRITICAL`: under
/// `devmgr_labels::STEP_TIMEOUT_MS` with the rest of the round. A test wait
/// bound.
const WRITE_BEGINS: Duration = Duration::from_secs(20);

/// How long the disk must then stay as it is: many times what one write or read
/// takes on a disk that serves.
const HELD_QUIET: Duration = Duration::from_secs(1);

/// How long a service has to answer while the disk is held. A test wait bound.
const ANSWER_MS: u32 = 5_000;

/// How long the phase waits for the fixture's answer after each step after the
/// wake, so that it comes with the level still at the growth floor, before
/// devmgr starts the withdrawn drivers.
const RESUME_PAUSE: Duration = Duration::from_secs(1);

/// A timed wake no round reaches.
const WAKE_DELAY_MS: u64 = 3_600_000;

/// What [`next_line`] gives for a fixture that has closed its stdout.
const CLOSED: &str = "stdout closed";

/// A label no service has a row for.
const UNSERVED: u64 = 0xFFFE;

/// The services asked while the disk is held.
const ASKED: usize = 6;

/// The names of the drivers devmgr keeps through a sleep, which must live on.
const KEPT_DRIVERS: [&[u8]; 3] = [
    b"/system/services/drivers/virtio-blk",
    crate::arch::current::RTC_DRIVER_NAME,
    b"/system/services/drivers/tpm",
];

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: swap_sleep_phase,
    }]
}

/// Require each process a wake runs through to be a node of the system reserve,
/// by its attach flags (`ATTACH_FLAG_RESERVE`), so its pages are never evicted
/// and its growth is not refused at the growth floor. procmgr and memmgr, which
/// have no pager and are in the boot records, are not attached to.
fn check_membership(authority: u64)
{
    let mut names: Vec<&[u8]> = vec![b"svcmgr", b"vfsd", b"pwrmgr", ROOT_DRIVER, SWAPD_NAME];
    names.extend(STORAGE_NAMES.map(str::as_bytes));
    // It runs only where the platform has an IOMMU.
    if super::crash::badge_named(authority, IOMMU_NAME.as_bytes()).is_some()
    {
        names.push(IOMMU_NAME.as_bytes());
    }
    for name in names
    {
        let shown = String::from_utf8_lossy(name);
        let badges = super::crash::badges_named(authority, name);
        assert!(
            !badges.is_empty(),
            "{PHASE}: LIST_PROCESSES lists no {shown}"
        );
        for badge in badges
        {
            assert_ne!(
                attach_flags(authority, badge) & procmgr_labels::ATTACH_FLAG_RESERVE,
                0,
                "{PHASE}: {shown}, which a wake runs through, is outside the system reserve"
            );
        }
    }
}

/// What `ATTACH_PROCESS` of `process` says of it (`ATTACH_WORD_FLAGS`). The
/// attach is let go of.
fn attach_flags(authority: u64, process: u64) -> u64
{
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    let reply = unsafe {
        ipc::ipc_call(
            authority,
            &IpcMessage::builder(procmgr_labels::ATTACH_PROCESS)
                .word(0, process)
                .word(1, 0)
                .build(),
            current_ipc_buf(),
        )
    }
    .unwrap_or_else(|e| panic!("{PHASE}: ATTACH_PROCESS ipc_call failed ({e})"));
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "{PHASE}: ATTACH_PROCESS of {process:#x} refused"
    );
    let flags = reply.word(procmgr_labels::ATTACH_WORD_FLAGS);
    super::logd_restart::detach(authority, process, reply.caps().to_vec(), PHASE);
    flags
}

/// The badge and the name of every process that runs now.
fn running(authority: u64) -> Vec<(u64, Vec<u8>)>
{
    let listed = RefCell::new(Vec::new());
    let _ = super::crash::find_listed(authority, |badge, name| {
        listed.borrow_mut().push((badge, name.to_vec()));
        false
    });
    listed.into_inner()
}

/// Require every process of `before` to run still, but for the drivers devmgr
/// withdraws for the phase, and a next IOMMU driver where there was one.
fn require_no_death(authority: u64, before: &[(u64, Vec<u8>)])
{
    let after = running(authority);
    let ended: Vec<String> = before
        .iter()
        .filter(|(badge, _)| !after.iter().any(|(live, _)| live == badge))
        .filter(|(_, name)| {
            !name.starts_with(DRIVER_DIR) || KEPT_DRIVERS.contains(&name.as_slice())
        })
        .map(|(badge, name)| format!("{} ({badge:#x})", String::from_utf8_lossy(name)))
        .collect();
    assert!(
        ended.is_empty(),
        "{PHASE}: processes that ran at the start have ended: {ended:?}"
    );
    let iommu = |listed: &[(u64, Vec<u8>)]| {
        listed
            .iter()
            .find(|(_, name)| name == IOMMU_NAME.as_bytes())
            .map(|&(badge, _)| badge)
    };
    if let Some(old) = iommu(before)
    {
        assert!(
            iommu(&after).is_some_and(|new| new != old),
            "{PHASE}: no next IOMMU driver after the phase"
        );
    }
}

/// Whether the server of `send` answers a request its gate refuses, within
/// [`ANSWER_MS`]. Allocates nothing.
fn answers(send: u64) -> bool
{
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    unsafe {
        ipc::ipc_call_timeout(
            send,
            &IpcMessage::new(UNSERVED),
            current_ipc_buf(),
            ANSWER_MS,
        )
    }
    .is_ok_and(|reply| reply.label == REQUEST_REFUSED)
}

/// What the phase saw while the disk was held.
struct Held
{
    /// The pages on disk and the slots free once the disk was held.
    start: (u64, u64),
    /// The same once a slot was taken, or [`WRITE_BEGINS`] passed.
    begun: (u64, u64),
    /// The same [`HELD_QUIET`] later.
    end: (u64, u64),
    /// The level then.
    level: u64,
    /// Whether a chunk of the fixture's was on disk, and it was told to read it.
    reads: bool,
    /// What the fixture had answered by then ([`next_line`]).
    early: Option<String>,
    /// Whether each service asked answered.
    answered: [bool; ASKED],
    /// procmgr's label for a process's whole range made resident.
    resident: u64,
}

/// The fixture's next line if one arrives within `wait`, or [`CLOSED`] once it
/// has ended: a panic here would shut the machine down with the serial driver
/// withdrawn, and its message would reach no console.
fn next_line(fixture: &mut Fixture, wait: Duration) -> Option<String>
{
    let line = fixture.line_or_end(wait)?;
    Some(line.unwrap_or_else(|_| CLOSED.to_owned()))
}

/// With the disk held, have the fixture read a chunk that is on disk, take the
/// level to the growth floor and hold it there until swapd has begun a write,
/// and see what moves and who answers.
fn hold(
    authority: u64,
    asked: &[u64; ASKED],
    logd: u64,
    hog: &mut Hog,
    fixture: &mut Fixture,
    ready: &Ready,
    process: u64,
) -> Held
{
    let start = disk_and_free();
    // The walk restores the chunks before it from RAM. swapd's read of this one
    // waits, as the fixture's does.
    let on_disk = first_pending_chunk(authority, process, ready);
    if let Some(chunk) = on_disk
    {
        fixture.send(&format!("touch {chunk:x}"));
    }

    let filling = Instant::now();
    let _ = hog.fill_to_floor();
    let mut begun = disk_and_free();
    while begun.1 == start.1 && filling.elapsed() < WRITE_BEGINS
    {
        std::thread::sleep(HOG_TICK);
        let _ = hog.fill_to_floor();
        begun = disk_and_free();
    }
    let answered = asked.map(|send| send == 0 || answers(send));
    let top = syscall::user_va_top().unwrap_or(0);
    let resident = make_resident(authority, logd, 0, top);
    let early = next_line(fixture, HELD_QUIET);
    let _ = hog.fill_to_floor();
    Held {
        start,
        begun,
        end: disk_and_free(),
        level: pool().level,
        reads: on_disk.is_some(),
        early,
        answered,
        resident,
    }
}

/// Take the steps after the wake, with the level at the growth floor until the
/// fixture has answered: the first step's answer, the last one's status, and
/// the fixture's line when it came between the steps.
fn wake(send: u64, hog: &mut Hog, fixture: &mut Fixture) -> ((u64, bool), u64, Option<String>)
{
    let first = step(send, WAKE_STEP, 0);
    let (mut status, mut more) = first;
    let mut touched = None;
    while status == devmgr_errors::SUCCESS && more
    {
        if touched.is_none()
        {
            touched = next_line(fixture, RESUME_PAUSE);
            if touched.is_some()
            {
                hog.release_from_critical();
            }
        }
        (status, more) = step(send, WAKE_STEP, 0);
    }
    (first, status, touched)
}

/// One round: chunks of the fixture on disk, the disk held, and the machine
/// brought back. Returns whether the disk was held throughout, every
/// requirement on it met; `false` when devmgr had ended the phase itself, or
/// swapd had begun no write by then.
fn round(
    caps: &Caps,
    hog: &mut Hog,
    fixture: &mut Fixture,
    ready: &Ready,
    process: u64,
    logd: u64,
) -> bool
{
    let authority = caps.debug_authority;
    let send = caps.devmgr_sleep;
    let up = ServersUp::await_all(caps, PHASE);
    let oomd = OomdHeld::new(authority);
    let on_disk = to_disk(up, authority, hog, fixture, ready, process, &[]);
    let withdrawn: Vec<Before> = served_before(caps);
    let asked = [
        authority,
        caps.svcmgr_grant,
        caps.devmgr_registry,
        caps.vfsd_deny,
        caps.pwrmgr_noauth,
        caps.acpid_power_test,
    ];
    hog.fill_to_low();

    let began = Instant::now();
    let (_, quiet) = steps(send, SLEEP_STEP, WAKE_DELAY_MS);
    if quiet != devmgr_errors::SUCCESS
    {
        let _ = steps(send, ABORT_STEP, 0);
        panic!("{PHASE}: a step before the sleep: status {quiet:#x}");
    }
    let held = hold(authority, &asked, logd, hog, fixture, ready, process);
    let held_for = began.elapsed();
    let (first, last, touched) = wake(send, hog, fixture);
    let at_floor = touched.is_some();

    hog.release_from_critical();
    hog.release_all();
    oomd.release();
    await_normal();
    for driver in &withdrawn
    {
        let _ = kept(driver);
    }
    assert!(
        held.reads,
        "{PHASE}: no chunk of the main region replied pending"
    );
    let line = touched
        .or_else(|| held.early.clone())
        .unwrap_or_else(|| fixture.line(None, "touch"));
    assert_eq!(
        line.trim(),
        "touched ok",
        "{PHASE}: the fixture's read of a chunk that was on disk"
    );
    if first == (devmgr_errors::OUT_OF_ORDER, false)
    {
        std::os::seraph::log!(
            "{PHASE}: devmgr ended the phase, whose steps before the wake took {} ms; again",
            held_for.as_millis()
        );
        return false;
    }

    assert_eq!(
        (first, last),
        ((devmgr_errors::SUCCESS, true), devmgr_errors::SUCCESS),
        "{PHASE}: the first and the last step after the wake"
    );
    assert_eq!(
        held.level,
        memmgr_labels::PRESSURE_CRITICAL,
        "{PHASE}: the level while the disk was held"
    );
    if held.begun == held.start
    {
        std::os::seraph::log!("{PHASE}: swapd began no write at the growth floor; again");
        return false;
    }
    assert_eq!(
        held.begun,
        (held.start.0, held.start.1.saturating_sub(1)),
        "{PHASE}: the pages on disk and the slots free once swapd began a write"
    );
    assert_eq!(
        held.end, held.begun,
        "{PHASE}: the pages on disk and the slots free moved while the disk was held"
    );
    assert_eq!(
        held.early, None,
        "{PHASE}: the fixture read a chunk from a disk that was held"
    );
    assert_eq!(
        held.answered, [true; ASKED],
        "{PHASE}: procmgr, svcmgr, devmgr, vfsd, pwrmgr and acpid answered while the disk was held"
    );
    assert_eq!(
        held.resident,
        procmgr_errors::SUCCESS,
        "{PHASE}: MAKE_RESIDENT of logd's range while the disk was held"
    );
    std::os::seraph::log!(
        "{PHASE}: on_disk={} chunks held_ms={} answered_at_floor={at_floor}",
        on_disk / CHUNK_LEN,
        held_for.as_millis()
    );
    true
}

/// The phase (see the module documentation).
fn swap_sleep_phase(caps: &Caps)
{
    let authority = caps.debug_authority;
    assert_ne!(authority, 0, "{PHASE}: no debug authority");
    let began = Instant::now();
    check_membership(authority);

    let mut hog = Hog::new(ServersUp::await_all(caps, PHASE));
    let _ = settle_resident(authority, PHASE, None);
    let baseline = phase_baseline(PHASE);
    let logd = super::crash::badge_named(authority, b"logd")
        .unwrap_or_else(|| panic!("{PHASE}: LIST_PROCESSES lists no logd"));
    let reserve = pool().reserve_pages();
    let (mut fixture, ready, process) = start_fixture(authority, main_pages(reserve), Fill::Page);
    let before = running(authority);

    assert!(
        (0..ROUNDS).any(|_| round(caps, &mut hog, &mut fixture, &ready, process, logd)),
        "{PHASE}: none of {ROUNDS} rounds held the disk with a write of swapd's begun"
    );

    fixture.send("verify");
    let verdict = fixture.line(None, "verify");
    assert_eq!(
        verdict.trim(),
        "ok",
        "{PHASE}: the fixture's verify answered {verdict:?}"
    );
    require_no_death(authority, &before);
    fixture.send("exit");
    let status = fixture.exit_status();
    assert!(status.success(), "{PHASE}: the fixture exited {status:?}");
    let _ = settle_resident(authority, PHASE, Some(&baseline));
    std::os::seraph::log!("{PHASE}: took {} ms", began.elapsed().as_millis());
}
