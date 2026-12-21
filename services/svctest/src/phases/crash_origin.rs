// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/crash_origin.rs

//! The crash service's blocks and cores by their process's origin
//! (services/crashd/docs/block-format.md, services/crashd/docs/core-format.md).
//!
//! - `crash_origin`, run with the crash service's svctest recipe staged
//!   (rootfs/system/config/svcmgr/tests/crashd.svc), which names crashme for
//!   cores and sets `CORE_DIR_BYTES`. Step 0: a line svctest sends on a
//!   named log `SEND` past its call deadline
//!   (`std::os::seraph::log::emit_line_on`, crashd's call for a block's
//!   lines) is reported not taken and is not in the history; the same call
//!   with no deadline is taken. Then:
//!   1. A job of an operator session faults (`crashme vm`). Its block lands
//!      in one new slot logd flags `crash_report` and names `crash-report`,
//!      keyed by the crash-report badge over the job's identity, under the
//!      session's origin: `QUERY_ORIGIN` of the slot's session reference
//!      reads the operator profile, class `interactive` and an owner, and
//!      the slot's history holds the block from `CRASH-BEGIN` to its
//!      `CRASH-END`. The one new core carries that owner in its name.
//!   2. A job of the session writes a complete block on its own log cap
//!      (`crashme forge`): its lines are in an unflagged slot's history, and
//!      no new slot is flagged.
//!   3. svctest's own children, processes of the system, fault (`crashme
//!      vm`) until a dump evicts a core of the system's, so the system holds
//!      the most bytes of any owner. Then jobs of the session fault until one's
//!      core has evicted a core of the system's and a later one's, or the same,
//!      a core of the session's owner. Each loop is bounded by the faults the
//!      budget and its smallest core allow. At every dump,
//!      the directory after the dump is the directory before it, less what
//!      `core_file::store::evict` chooses from the names and sizes alone
//!      for the new core's owner and size under the recipe's budget, plus the
//!      new core; the system keeps a core throughout.
//!   4. An app svctest creates as crashme in its `oom-hold` mode is ended by
//!      `INTERRUPT` with the destroy default: its observer sees the end by
//!      that interrupt, and it leaves no new core and no new flagged slot.

use std::collections::BTreeSet;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use core_file::store::{self, Held, Owner};
use ipc::log_labels::{CRASH_REPORT_NAME, Class, crash_report_badge};
use ipc::log_query::{CrashOrigin, SlotEntry};
use ipc::procmgr_labels::{
    self, INTERRUPT_DEFAULT_APPLIED, InterruptDefault, InterruptRequest, JOB_CONTROL_HANDLE,
    JOB_CONTROL_RIGHTS, OBSERVE_CAUSE_INTERRUPTED, OBSERVE_EVENT_END, ObserverEvent,
};
use ipc::{IpcMessage, procmgr_errors, stream_labels};
use objsig::app::Set;
use svctest_fixtures::apps::{CRASHME_APP, CRASHME_ENTRY};

use super::app_create::{Launch, Observer, create_app_at, created, narrowed_cap};
use super::app_read::{fixtures_set, row};
use super::crash_reports::{assert_crash_slot, origin_of};
use super::job_leader::{Host, JobLeader};
use super::logd_sessions::slots;
use super::procmgr::logd_history_with;
use super::sessiond::{OPERATOR_PROFILE, PROMPT, Session, crashme_path};
use crate::bootstrap::Caps;
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: crash_origin_phase,
    }]
}

const PHASE: &str = "crash_origin";

/// The id of the block step 2's job writes.
const FORGED_ID: u64 = 0x5eed_f0f6_ed00_0001;

/// How long a step waits for a fault's core to appear: a test wait bound,
/// long against the dump of a small fixture.
const CORE_WAIT: Duration = Duration::from_secs(20);

/// The pause between polls of the directory.
const POLL: Duration = Duration::from_millis(20);

/// crashme as a program of the system's tree, which svctest runs as its
/// child.
const CRASHME_PROGRAM: &str = "/system/tests/fixtures/programs/crashme";

/// The pages step 4's app holds.
const HOLD_PAGES: &str = "4";

/// How long step 4 leaves its app before the interrupt, so it is running.
const SETTLE: Duration = Duration::from_millis(200);

/// One core in the directory: its name and what eviction reads of it.
#[derive(Clone)]
struct Core
{
    name: String,
    held: Held,
}

/// See the module documentation.
fn crash_origin_phase(caps: &Caps)
{
    let query = caps.logd_query;
    assert_ne!(query, 0, "{PHASE}: no logd.query seed");
    let budget = super::oom::crashd_env("CORE_DIR_BYTES", PHASE)
        .and_then(|bytes| bytes.parse::<u64>().ok())
        .unwrap_or_else(|| panic!("{PHASE}: the staged crashd recipe sets no CORE_DIR_BYTES"));
    deadline_bound(query);
    let mut session = Session::open(super::sessiond::operator(caps, PHASE), PHASE);
    session.expect(PROMPT, PHASE);
    let owner = session_fault(&mut session, query);
    forged(&mut session, query);
    evictions(&mut session, owner, budget);
    session.send("exit", PHASE);
    let status = session.wait(PHASE);
    assert!(status.success(), "{PHASE}: the leader's exit gave {status}");
    interrupted(caps, query);
    std::os::seraph::log!(
        "{PHASE}: blocks in their sessions' flagged slots, cores under their owners, \
         evicted by owner, none for an interrupt"
    );
}

/// Step 0: a line on a named log `SEND` under a call deadline already
/// passed is neither sent nor reported taken
/// (`std::os::seraph::log::emit_line_on`, the call crashd writes a block on
/// a crash report's `SEND` with), while the same call with no deadline is
/// taken: std's call deadline bounds it.
fn deadline_bound(query: u64)
{
    let cap = std::os::seraph::startup_info().log_send_cap;
    assert_ne!(cap, 0, "{PHASE}: step 0: svctest holds no log cap");
    let late = format!("{PHASE}: a line past its call deadline");
    let taken = std::os::seraph::with_call_deadline(Instant::now(), || {
        std::os::seraph::log::emit_line_on(cap, stream_labels::LEVEL_NOTICE, &late)
    });
    assert!(
        !taken,
        "{PHASE}: step 0: a line past its call deadline was reported taken"
    );
    let free = format!("{PHASE}: a line within no call deadline");
    assert!(
        std::os::seraph::log::emit_line_on(cap, stream_labels::LEVEL_NOTICE, &free),
        "{PHASE}: step 0: a line within no call deadline was not taken"
    );
    let held: Vec<String> = logd_history_with(query, None, |entry| {
        String::from_utf8_lossy(entry.bytes).into_owned()
    });
    assert!(
        held.iter().any(|line| line.starts_with(&free)),
        "{PHASE}: step 0: the history holds no line sent within no deadline"
    );
    assert!(
        !held.iter().any(|line| line.starts_with(&late)),
        "{PHASE}: step 0: the history holds the line sent past its deadline"
    );
}

/// Step 1: the session's owner, as the core's name carries it.
fn session_fault(session: &mut Session, query: u64) -> Owner
{
    let before_slots = serials(&slots(query, PHASE));
    let before = listing();
    fault(session);
    let shown = slots(query, PHASE);
    let flagged: Vec<&SlotEntry> = shown
        .iter()
        .filter(|e| e.crash_report && !before_slots.contains(&e.serial))
        .collect();
    let [report] = flagged[..]
    else
    {
        panic!(
            "{PHASE}: step 1: {} new flagged slots, not one",
            flagged.len()
        );
    };
    assert_crash_slot(report, "the fault's block", PHASE);
    let job = shown
        .iter()
        .find(|e| {
            !e.crash_report
                && !before_slots.contains(&e.serial)
                && crash_report_badge(e.badge) == report.badge
        })
        .unwrap_or_else(|| {
            panic!(
                "{PHASE}: step 1: no new slot of the job under the flagged slot's badge {:#x}",
                report.badge
            )
        });
    assert_eq!(
        job.session, report.session,
        "{PHASE}: step 1: the block's slot and its job's are of other sessions"
    );
    assert_ne!(
        report.session, 0,
        "{PHASE}: step 1: the block's slot is of no session"
    );
    let origin = origin_of(query, report.session, "of the block's slot", PHASE);
    assert_eq!(
        origin.profile(),
        OPERATOR_PROFILE,
        "{PHASE}: step 1: the block's origin profile"
    );
    assert_eq!(
        origin.class,
        Class::Interactive,
        "{PHASE}: step 1: the block's origin class"
    );
    let lines = history_of(query, report.serial);
    let id = lines
        .iter()
        .find_map(|line| line.strip_prefix("CRASH-BEGIN id=")?.get(..16))
        .unwrap_or_else(|| panic!("{PHASE}: step 1: the block's slot holds no CRASH-BEGIN"));
    assert!(
        lines
            .iter()
            .any(|line| line.starts_with(&format!("CRASH-END id={id} "))),
        "{PHASE}: step 1: the block's slot holds no CRASH-END of block {id}"
    );
    let owner = Owner::of(Some(CrashOrigin::Session {
        class: origin.class,
        owner: origin.owner,
    }));
    let new = new_core(&before, &listing());
    assert_eq!(
        new.held.owner,
        owner,
        "{PHASE}: step 1: the core {} is not filed under the session's owner {}",
        new.name,
        owner.field()
    );
    owner
}

/// Step 2: a block a job writes on its own log cap.
fn forged(session: &mut Session, query: u64)
{
    let before = serials(&slots(query, PHASE));
    session.send(&format!("{} forge {FORGED_ID:016x}", crashme_path()), PHASE);
    session.expect("forged whole", PHASE);
    session.expect(PROMPT, PHASE);
    let shown = slots(query, PHASE);
    let flagged: Vec<u64> = shown
        .iter()
        .filter(|e| e.crash_report && !before.contains(&e.serial))
        .map(|e| e.serial)
        .collect();
    assert!(
        flagged.is_empty(),
        "{PHASE}: step 2: a block on the job's own cap made flagged slots {flagged:?}"
    );
    // Any of the block's lines: the job's slot keeps only its last
    // per-slot bound of entries, which at the byte bound's floor is shorter
    // than a block, so its head may be gone.
    let id = format!(" id={FORGED_ID:016x}");
    let holders: BTreeSet<u64> = logd_history_with(query, None, |entry| {
        (
            entry.serial,
            String::from_utf8_lossy(entry.bytes).into_owned(),
        )
    })
    .into_iter()
    .filter(|(_, line)| line.starts_with("CRASH") && line.contains(&id))
    .map(|(serial, _)| serial)
    .collect();
    assert!(
        !holders.is_empty(),
        "{PHASE}: step 2: no history holds the forged block"
    );
    for serial in holders
    {
        let slot = shown
            .iter()
            .find(|e| e.serial == serial)
            .unwrap_or_else(|| panic!("{PHASE}: step 2: no slot of serial {serial}"));
        assert!(
            !slot.crash_report && slot.name() != CRASH_REPORT_NAME,
            "{PHASE}: step 2: the forged block is in a crash report's slot"
        );
    }
}

/// Step 3: faults of the system's until a dump evicts a core of the
/// system's, so the system holds the most bytes of any owner; then faults
/// of the session's `owner` until a dump has evicted a core of the system's
/// and a later one, or the same, a core of the owner's. Each dump is checked
/// against the eviction rule.
fn evictions(session: &mut Session, owner: Owner, budget: u64)
{
    let mut smallest = u64::MAX;
    let mut faults: u64 = 0;
    loop
    {
        let (new, chosen) = checked_dump(budget, system_fault);
        assert_eq!(
            new.held.owner,
            Owner::System,
            "{PHASE}: step 3: the core {} of svctest's crashme is not filed under the system",
            new.name
        );
        smallest = smallest.min(new.held.bytes);
        faults = faults.saturating_add(1);
        if chosen.iter().any(|held| held.owner == Owner::System)
        {
            break;
        }
        assert!(
            faults <= fault_bound(budget, smallest),
            "{PHASE}: step 3: {faults} faults of the system's evicted no core of the system's \
             under {budget} bytes"
        );
    }
    let mut system_evicted = false;
    let mut faults: u64 = 0;
    loop
    {
        let (new, chosen) = checked_dump(budget, || fault(session));
        assert_eq!(
            new.held.owner, owner,
            "{PHASE}: step 3: the core {} is not filed under the session's owner",
            new.name
        );
        smallest = smallest.min(new.held.bytes);
        faults = faults.saturating_add(1);
        system_evicted |= chosen.iter().any(|held| held.owner == Owner::System);
        if system_evicted && chosen.iter().any(|held| held.owner == owner)
        {
            return;
        }
        assert!(
            faults <= fault_bound(budget, smallest),
            "{PHASE}: step 3: {faults} faults of the session's evicted {} of the system's and \
             none of the session's after it",
            if system_evicted { "a core" } else { "no core" }
        );
    }
}

/// The most faults one loop of step 3 makes, each fault's core at least
/// `smallest` bytes: no core leaves until the cores pass `budget`, which
/// takes at most `budget / smallest + 1` faults, and from then on each dump
/// evicts the largest owner's cores, so the faulting owner holds the most
/// bytes, and loses a core of its own, within as many again.
fn fault_bound(budget: u64, smallest: u64) -> u64
{
    budget
        .checked_div(smallest)
        .unwrap_or(budget)
        .saturating_add(1)
        .saturating_mul(2)
}

/// Run `fault_once`, find its one new core, and require the directory after
/// it to be the one before it less what `core_file::store::evict` chooses
/// for that core under `budget`, plus the core, the system keeping a core;
/// the new core and the cores evicted.
fn checked_dump(budget: u64, fault_once: impl FnOnce()) -> (Core, Vec<Held>)
{
    let before = listing();
    fault_once();
    let after = listing();
    let new = new_core(&before, &after);
    let held: Vec<Held> = before.iter().map(|core| core.held).collect();
    let chosen = store::evict(&held, new.held.owner, new.held.bytes, budget)
        .unwrap_or_else(|e| panic!("{PHASE}: step 3: no room for {}: {e:?}", new.name));
    let gone: BTreeSet<&str> = chosen
        .iter()
        .filter_map(|&i| before.get(i))
        .map(|core| core.name.as_str())
        .collect();
    let mut want: BTreeSet<&str> = before
        .iter()
        .map(|core| core.name.as_str())
        .filter(|name| !gone.contains(name))
        .collect();
    want.insert(new.name.as_str());
    let got: BTreeSet<&str> = after.iter().map(|core| core.name.as_str()).collect();
    assert_eq!(
        got, want,
        "{PHASE}: step 3: the directory after {} is not the rule's choice under {budget} bytes",
        new.name
    );
    assert!(
        after.iter().any(|core| core.held.owner == Owner::System),
        "{PHASE}: step 3: a fault evicted every core of the system's"
    );
    let evicted = chosen
        .iter()
        .filter_map(|&i| before.get(i))
        .map(|core| core.held)
        .collect();
    (new, evicted)
}

/// Run `crashme vm` as svctest's child, a process of the system, and
/// require it to die.
fn system_fault()
{
    let status = Command::new(CRASHME_PROGRAM)
        .arg("vm")
        .stdout(Stdio::null())
        .status()
        .unwrap_or_else(|e| panic!("{PHASE}: step 3: run crashme vm: {e:?}"));
    assert!(
        !status.success(),
        "{PHASE}: step 3: svctest's crashme vm exited cleanly"
    );
}

/// Step 4: an app ended by `INTERRUPT`.
fn interrupted(caps: &Caps, query: u64)
{
    let data = fixtures_set();
    let set = Set::parse(data.bytes()).expect("crash_origin: the fixtures set parses");
    let launch = Launch {
        app: row(&set, CRASHME_APP).unwrap_or_else(|| panic!("{PHASE}: no row of {CRASHME_APP}")),
        identifier: CRASHME_APP,
        entry: CRASHME_ENTRY,
    };
    let before_slots = serials(&slots(query, PHASE));
    let before = listing();
    let leader = JobLeader::open(caps, PHASE);
    let host = Host::start(&leader, PHASE);
    let reply = create_app_at(
        host.relay(),
        &launch.app,
        &launch.target(),
        (0, None, None),
        &["oom-hold", HOLD_PAGES],
    );
    let launcher = created(&reply, "the held app");
    let job = narrowed_cap(
        launcher,
        JOB_CONTROL_HANDLE,
        JOB_CONTROL_RIGHTS,
        "a job-control handle",
    );
    let observer = Observer::bind(job);
    expect_label(
        launcher,
        procmgr_labels::START_PROCESS,
        procmgr_errors::SUCCESS,
        "START_PROCESS of the held app",
    );
    std::thread::sleep(SETTLE);
    let code = 0x0c;
    let words = InterruptRequest {
        code,
        default: InterruptDefault::Destroy,
    }
    .words();
    let msg = IpcMessage::builder(procmgr_labels::INTERRUPT)
        .words(0, &words)
        .build();
    let answer = procmgr(job, &msg, "INTERRUPT with the destroy default");
    assert!(
        answer.label == procmgr_errors::SUCCESS && answer.word(0) == INTERRUPT_DEFAULT_APPLIED,
        "{PHASE}: step 4: INTERRUPT replied {:#x} with outcome {}; the app's exit reason {:?}",
        answer.label,
        answer.word(0),
        super::app_create::exit_reason(launcher)
    );
    observer.expect_event(
        ObserverEvent {
            event: OBSERVE_EVENT_END,
            cause: OBSERVE_CAUSE_INTERRUPTED,
            code,
            stated: false,
        },
        "the interrupt's end",
    );
    let _ = syscall::cap_delete(job);
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    host.close(PHASE);
    leader.close(PHASE);
    let new: Vec<String> = names(&listing())
        .difference(&names(&before))
        .cloned()
        .collect();
    assert!(
        new.is_empty(),
        "{PHASE}: step 4: the interrupt left the cores {new:?}"
    );
    let flagged: Vec<u64> = slots(query, PHASE)
        .iter()
        .filter(|e| e.crash_report && !before_slots.contains(&e.serial))
        .map(|e| e.serial)
        .collect();
    assert!(
        flagged.is_empty(),
        "{PHASE}: step 4: the interrupt left the flagged slots {flagged:?}"
    );
}

/// Run `crashme vm` in `session` and wait for its prompt after the death.
fn fault(session: &mut Session)
{
    session.send(&format!("{} vm", crashme_path()), PHASE);
    session.expect("faulting (vm)", PHASE);
    session.expect(PROMPT, PHASE);
}

/// The one core in [`listing`] that `before` does not hold, waited for
/// up to [`CORE_WAIT`]; `after` is the listing to search first.
fn new_core(before: &[Core], after: &[Core]) -> Core
{
    let old = names(before);
    let deadline = Instant::now()
        .checked_add(CORE_WAIT)
        .expect("crash_origin: deadline overflowed");
    let mut seen = after.to_vec();
    loop
    {
        let new: Vec<&Core> = seen
            .iter()
            .filter(|core| !old.contains(&core.name))
            .collect();
        match new[..]
        {
            [core] => return core.clone(),
            [] if Instant::now() < deadline => std::thread::sleep(POLL),
            _ => panic!(
                "{PHASE}: the fault left {} new cores, not one, within {CORE_WAIT:?}",
                new.len()
            ),
        }
        seen = listing();
    }
}

/// The complete cores of the directory, as eviction reads them: each
/// name's sequence number and owner, and its size.
fn listing() -> Vec<Core>
{
    std::fs::read_dir(super::crashd::CORE_DIR)
        .unwrap_or_else(|e| panic!("{PHASE}: read the core directory: {e:?}"))
        .filter_map(|item| {
            let item = item.unwrap_or_else(|e| panic!("{PHASE}: read a core entry: {e:?}"));
            let name = item.file_name().to_string_lossy().into_owned();
            let entry = store::classify(&name).filter(|e| e.kind == store::Kind::Core)?;
            let bytes = item.metadata().map_or(0, |m| m.len());
            Some(Core {
                held: Held {
                    seq: entry.seq,
                    owner: entry.owner,
                    bytes,
                },
                name,
            })
        })
        .collect()
}

/// The names of `cores`.
fn names(cores: &[Core]) -> BTreeSet<String>
{
    cores.iter().map(|core| core.name.clone()).collect()
}

/// The serials of `entries`.
fn serials(entries: &[SlotEntry]) -> BTreeSet<u64>
{
    entries.iter().map(|e| e.serial).collect()
}

/// The lines of the slot of `serial`, oldest first, without their newlines.
fn history_of(query: u64, serial: u64) -> Vec<String>
{
    let mut lines: Vec<String> = logd_history_with(query, None, |entry| {
        (
            entry.serial,
            String::from_utf8_lossy(entry.bytes).into_owned(),
        )
    })
    .into_iter()
    .filter(|&(of, _)| of == serial)
    .map(|(_, line)| line.trim_end().to_owned())
    .collect();
    lines.reverse();
    lines
}

/// What procmgr answered `msg` sent on `target` (`what`).
fn procmgr(target: u64, msg: &IpcMessage, what: &str) -> IpcMessage
{
    crate::ipc_util::procmgr_call(target, msg)
        .unwrap_or_else(|e| panic!("{PHASE}: {what}: ipc_call failed ({e})"))
}

/// Send the data-less `label` on `target` (`what`) and require `want`.
fn expect_label(target: u64, label: u64, want: u64, what: &str)
{
    let reply = procmgr(target, &IpcMessage::new(label), what);
    assert_eq!(
        reply.label, want,
        "{PHASE}: {what}: procmgr replied {:#x}, not {want:#x}",
        reply.label
    );
}
