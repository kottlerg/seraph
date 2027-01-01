// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/destroy_share.rs

//! procmgr's answers and stops while it tears down processes that hold many
//! capabilities (services/procmgr/README.md § Process Ends).
//!
//! The time the teardown of a process takes grows with the capabilities it
//! holds, which its client chose. The phase starts [`HOARDS`] children of its
//! own that each hold [`HOARD_CAPS`] (`cap-hoard`), and a job of a
//! `job-leader` session, a process tree of its own, with [`MEMBERS`] processes
//! that compute without a syscall, more than the machine has CPUs. It destroys
//! the children one after another, then the job, and requires, each by the
//! order of two events and not by a time:
//!
//! - every destroy of a child is answered before the end of the first of them
//!   is posted, so no request worker runs a teardown;
//! - every member of the job is stopped before the end of the last child is
//!   posted, so a stop waits for no teardown, though the reply to the job's
//!   destroy promises none of them stopped and their threads hold every CPU.
//!   A member reads `EXITED` to `QUERY_PROCESS` once procmgr has settled its
//!   stop.
//!
//! The thread that measures runs at a strict-priority level
//! ([`MEASURE_LEVEL`]), so the members do not keep it from a CPU, and a
//! teardown's release, which runs in the fair class
//! (`ipc::sched_policy::PROCMGR_RELEASE_PRIORITY`), does for one syscall at
//! most: on a machine of one CPU too, the phase sends its destroys and reads
//! the stops while a child is torn down.

use std::io::Read;
use std::os::seraph::process::ChildExt;
use std::os::seraph::thread::BuilderExt;
use std::os::seraph::{create_endpoint, fund_cspace_slot_budget, startup_info};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use ipc::{IpcMessage, procmgr_errors, procmgr_labels};
use objsig::app::Set;
use svctest_fixtures::apps::{IDENTITY_APP, IDENTITY_ENTRY};

use super::app_create::{Launch, Reply, create_app_at, created, exit_reason};
use super::app_read::{fixtures_set, row};
use super::budget::{EndPost, expect_reply};
use super::job_leader::{Host, JobLeader};
use crate::bootstrap::Caps;
use crate::runner::Phase;

const PHASE: &str = "procmgr_destroy_share";

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: destroy_share,
    }]
}

/// argv[1] of a child that holds [`HOARD_CAPS`] capabilities until it is
/// destroyed.
const HOARD_ROLE: &str = "cap-hoard";

/// The children whose teardown takes long.
const HOARDS: usize = 3;

/// The capabilities each of them holds. A slot is 72 bytes, so the three pay
/// for about 165 MiB of slots.
const HOARD_CAPS: u32 = 800_000;

/// The slots a hoard pays for at a time.
const HOARD_FUND: u64 = 8192;

/// The byte a hoard writes once it holds its capabilities.
const HOARD_READY: u8 = b'!';

/// The processes of the job beside its first.
const MEMBERS: usize = 16;

/// The level of the measuring thread: the top of svctest's band
/// (svctest.svc's `sched_max`), above every fair thread.
pub(super) const MEASURE_LEVEL: u8 = 21;

/// How long the phase waits for the members to stop. A test wait bound.
const STOP_WAIT: Duration = Duration::from_secs(30);

/// Child-mode dispatch for the argv token this module owns. A match
/// diverges; on a miss control returns to the caller.
pub fn reentry_main(role: &str)
{
    if role == HOARD_ROLE
    {
        hoard_main();
    }
}

/// The hoard: derive one endpoint cap [`HOARD_CAPS`] times, say so on stdout,
/// and park.
fn hoard_main() -> !
{
    let own = startup_info().self_cspace;
    let endpoint = create_endpoint().unwrap_or_else(|| panic!("{PHASE}: no endpoint"));
    let mut funded = 0;
    for _ in 0..HOARD_CAPS
    {
        if funded == 0
        {
            assert!(
                fund_cspace_slot_budget(own, HOARD_FUND),
                "{PHASE}: a hoard's slots were not funded"
            );
            funded = HOARD_FUND;
        }
        funded = funded.saturating_sub(1);
        syscall::cap_derive(endpoint, syscall::RIGHTS_EP_SEND)
            .unwrap_or_else(|e| panic!("{PHASE}: a hoard's derive failed ({e})"));
    }
    print!("{}", char::from(HOARD_READY));
    let _ = std::io::Write::flush(&mut std::io::stdout());
    loop
    {
        std::thread::park();
    }
}

/// A child that holds its capabilities.
fn start_hoard() -> Child
{
    let mut child = Command::new("/system/tests/svctest")
        .arg(HOARD_ROLE)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("{PHASE}: spawning a hoard failed: {e}"));
    let mut ready = [0u8; 1];
    child
        .stdout
        .as_mut()
        .expect("the hoard's stdout is piped")
        .read_exact(&mut ready)
        .unwrap_or_else(|e| panic!("{PHASE}: a hoard never held its capabilities: {e}"));
    assert_eq!(ready, [HOARD_READY], "{PHASE}: a hoard's ready byte");
    child
}

/// A process of the host's job, launched and not started, which computes
/// until it is ended.
fn create_member(host: &Host, launch: &Launch) -> Reply
{
    create_app_at(
        host.relay(),
        &launch.app,
        &launch.target(),
        (0, None, None),
        &["app", "spin"],
    )
}

/// When each step of [`measure`] was done, from its start.
struct Steps
{
    /// The last destroy of a hoard answered.
    answered: Duration,
    /// Every member stopped.
    stopped: Duration,
    /// The last hoard's end posted.
    torn_down: Duration,
}

/// Destroy the processes of `hoards` one after another, whose ends `ends`
/// observes, then the job `job` names, and wait until each member of
/// `members` is stopped; see the module documentation.
fn measure(hoards: &[u64], mut ends: Vec<EndPost>, job: u64, members: &[u64]) -> Steps
{
    let start = Instant::now();
    let destroy = |handle, what: &str| {
        expect_reply(
            handle,
            &IpcMessage::new(procmgr_labels::DESTROY_PROCESS),
            procmgr_errors::SUCCESS,
            &format!("DESTROY_PROCESS of {what}"),
        );
    };
    for &hoard in hoards
    {
        destroy(hoard, "a hoard");
    }
    let answered = start.elapsed();
    assert!(
        !ends.iter_mut().any(EndPost::posted),
        "{PHASE}: a hoard was torn down before the destroys of all were answered, {answered:?} \
         after the first was sent"
    );
    destroy(job, "the job");
    while !members.iter().all(|&member| exit_reason(member).is_some())
    {
        assert!(
            start.elapsed() < STOP_WAIT,
            "{PHASE}: a member of the destroyed job still runs"
        );
        std::thread::yield_now();
    }
    let stopped = start.elapsed();
    assert!(
        !ends.iter_mut().all(EndPost::posted),
        "{PHASE}: the hoards were torn down before the job's members were stopped, {stopped:?} \
         after the first destroy was sent"
    );
    for end in ends
    {
        end.wait("a hoard");
    }
    Steps {
        answered,
        stopped,
        torn_down: start.elapsed(),
    }
}

/// See the module documentation.
fn destroy_share(caps: &Caps)
{
    let data = fixtures_set();
    let set = Set::parse(data.bytes()).expect("destroy_share: the fixtures set parses");
    let launch = Launch {
        app: row(&set, IDENTITY_APP).unwrap_or_else(|| panic!("{PHASE}: no row of the app")),
        identifier: IDENTITY_APP,
        entry: IDENTITY_ENTRY,
    };
    let leader = JobLeader::open(caps, PHASE);
    let host = Host::start(&leader, PHASE);
    let members: Vec<Reply> = (0..MEMBERS)
        .map(|_| create_member(&host, &launch))
        .collect();
    let launchers: Vec<u64> = members.iter().map(|m| created(m, "a member")).collect();
    let job_end = EndPost::of(host.launcher(), "the job");
    let mut hoards: Vec<Child> = (0..HOARDS).map(|_| start_hoard()).collect();
    let handles: Vec<u64> = hoards.iter().map(ChildExt::process_handle).collect();
    let ends: Vec<EndPost> = handles.iter().map(|&h| EndPost::of(h, "a hoard")).collect();
    // Last, since they take every CPU.
    for &launcher in &launchers
    {
        expect_reply(
            launcher,
            &IpcMessage::new(procmgr_labels::START_PROCESS),
            procmgr_errors::SUCCESS,
            "START_PROCESS of a member",
        );
    }

    let job = host.launcher();
    let steps = std::thread::Builder::new()
        .spawn_at_priority(MEASURE_LEVEL, move || {
            measure(&handles, ends, job, &launchers)
        })
        .unwrap_or_else(|e| panic!("{PHASE}: spawning the measuring thread failed: {e}"))
        .join()
        .unwrap_or_else(|_| panic!("{PHASE}: the measuring thread panicked"));
    std::os::seraph::log!(
        "{PHASE}: hoards={HOARDS} members={MEMBERS} answered_us={} stopped_us={} torn_down_us={}",
        steps.answered.as_micros(),
        steps.stopped.as_micros(),
        steps.torn_down.as_micros()
    );

    job_end.wait("the job");
    for hoard in &mut hoards
    {
        let _ = hoard.wait();
    }
    for &cap in members.iter().flat_map(Reply::caps)
    {
        let _ = syscall::cap_delete(cap);
    }
    host.release();
    leader.close(PHASE);
}
