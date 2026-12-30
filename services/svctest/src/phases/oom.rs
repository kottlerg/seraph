// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/oom.rs

//! The out-of-memory policy end to end (services/oomd/docs/operation.md): the
//! `memhog` fixture fills memmgr's pool down to its growth floor, and oomd
//! stops it once the level has read `CRITICAL` for its grace, or, with
//! `OOMD_STOP=no`, nothing stops it. With the `stopsrc` fixture staged, oomd
//! first stops the job that stop source lists, since the program class is
//! stopped before the service class. svctest opens an operator session whose
//! leader runs a job larger than `stopsrc`'s, and oomd stops that job first,
//! then `stopsrc`'s, then the sessions, then the fixture
//! (docs/session-supervision.md). oomd and sessiond are of the default service
//! set, which svctest requires staged ([`super::fixtures`]).

use std::cell::Cell;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use ipc::memhog_labels as hog;
use ipc::stopsrc_labels as src;
use std::os::seraph::MemoryPressure;
use svctest_fixtures::Fixture;

use super::crashd_hold::Faulter;
use super::fixtures;
use super::progress::Progress;
use super::session_servers::ServersUp;
use super::sessiond::crashme_path;
use crate::bootstrap::Caps;
use crate::ipc_util::gate::GateCheck;
use crate::runner::Phase;

/// oomd's recipe, of the default service set, which svctest requires staged
/// ([`super::fixtures`]).
pub(super) const OOMD_RECIPE: &str = "/system/config/svcmgr/services/oomd.svc";

/// crashd's recipe, when the image starts crashd.
const CRASHD_RECIPE: &str = svctest_fixtures::CRASHD_STAGED_PATH;

/// How long a wait for the level, or for what oomd's stops change, goes on
/// with nothing logged: past oomd's grace and its cooldown between two stops,
/// and memmgr's reclaim of what a stop ended, none of which logs. A test wait
/// bound.
const LEVEL_STALL: Duration = Duration::from_secs(60);

/// How often the phase reads the level, or logd's history, while it waits.
const LEVEL_POLL: Duration = Duration::from_millis(20);

/// How long past oomd's grace and cooldown the no-stop case watches the level
/// stay `CRITICAL` with the fixture running.
const NO_STOP_MARGIN_MS: u64 = 2000;

/// How long the phase waits for the `oom-touch` child to exit once the
/// level has fallen. A test wait bound.
const CHILD_WAIT: Duration = Duration::from_secs(30);

/// Bytes of stack the phase touches before the fill, below its frame.
const STACK_TOUCH_BYTES: usize = 16 * 1024;

/// The prefix of oomd's line for a stop of the fixture.
const STOP_LINE: &[u8] = b"stopped memhog: ";

/// The prefix of oomd's line for a stop of `stopsrc`'s job.
const JOB_STOP_LINE: &[u8] = b"stopped stopsrc-job: ";

/// The pages of the job the stop case has `stopsrc` start: few, so its stop
/// leaves the level `CRITICAL` while memhog tops its fill up.
const JOB_PAGES: u64 = 64;

/// The prefix of oomd's line for a stop of the session's job.
const HOLD_STOP_LINE: &[u8] = b"stopped /apps/test.seraph.crashme/bin/crashme: ";

/// The prefix of oomd's line for a stop of a session.
const SESSION_STOP_LINE: &[u8] = b"stopped session ";

/// The pages of the job the stop case has its session's leader start: more
/// than [`JOB_PAGES`] by far, so oomd stops it before `stopsrc`'s.
const HOLD_PAGES: u64 = 512;

/// The prefix of oomd's line naming the candidate it would stop. In advice mode
/// nothing is stopped, so each line names the first of oomd's stop order: the
/// operator session while one is open.
const ADVICE_LINE: &[u8] = b"would stop ";

/// The part of crashd's line for a fault it holds.
const HELD_LINE: &[u8] = b"held: memory critical";

/// The part of crashd's line for a held fault it resumed.
const RESUMED_LINE: &[u8] = b"fault resumed: ";

/// The pages of the demand region the `oom-touch` child writes, one after
/// another. A stop frees its candidate's pages above the growth floor, where a
/// process outside the reserve is granted them until memhog's next top-up
/// (`mem_fill::TICK_MS`) takes them back, and a session's stop frees more than
/// these. The child's go therefore waits for that top-up ([`await_full`]), and
/// the writes spend only what another process frees between it and the next
/// one, far fewer pages than these, so a later write is the one memmgr declines
/// and crashd holds.
const TOUCH_PAGES: u64 = 2 * HOLD_PAGES;

pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "oom_policy",
            run: oom_policy_phase,
        },
        Phase {
            name: "oomd_stop_in_restart",
            run: oomd_stop_in_restart_phase,
        },
    ]
}

/// What oomd's recipe sets, as oomd reads it (`oomd_policy`).
fn oomd_config(phase: &str) -> oomd_policy::Config
{
    let recipe = recipe_text(OOMD_RECIPE, phase)
        .unwrap_or_else(|| panic!("{phase}: {OOMD_RECIPE} is not staged"));
    let grace = oomd_policy::parse_ms(
        env_value(&recipe, "OOMD_GRACE_MS"),
        oomd_policy::GRACE_DEFAULT_MS,
    );
    let cooldown = oomd_policy::parse_ms(
        env_value(&recipe, "OOMD_COOLDOWN_MS"),
        oomd_policy::COOLDOWN_DEFAULT_MS,
    );
    oomd_policy::Config {
        grace_ms: grace.value,
        cooldown_ms: cooldown.value,
        mode: oomd_policy::parse_stop(env_value(&recipe, "OOMD_STOP")).value,
    }
}

/// crashd's stall, when crashd runs and holds a fault declined for want of
/// memory: its recipe is staged and sets a non-zero `CRASHD_OOM_STALL_MS`.
pub(super) fn crashd_stall(phase: &str) -> Option<u64>
{
    recipe_text(CRASHD_RECIPE, phase).and_then(|recipe| {
        env_value(&recipe, "CRASHD_OOM_STALL_MS")
            .and_then(|ms| ms.parse::<u64>().ok())
            .filter(|&ms| ms != 0)
    })
}

/// The value the staged crashd recipe's `env` line gives `key`; `None`
/// when the recipe is not staged or sets no such key.
pub(super) fn crashd_env(key: &str, phase: &str) -> Option<String>
{
    recipe_text(CRASHD_RECIPE, phase).and_then(|recipe| env_value(&recipe, key).map(str::to_owned))
}

/// The text of the recipe at `path`, read as svcmgr reads it: through
/// procmgr's verified read in the configuration role, so the body is the
/// signed recipe less its trailer (docs/signing.md § Configuration); `None`
/// when it is not staged.
fn recipe_text(path: &str, phase: &str) -> Option<String>
{
    use std::os::seraph::{VerifiedRole, namespace_lookup_file, read_verified, root_dir_cap};
    super::svcmgr::recipe_staged(path, phase).then(|| {
        let (cap, size) = namespace_lookup_file(root_dir_cap(), path)
            .unwrap_or_else(|e| panic!("{phase}: look up {path}: {e:?}"));
        let verified = read_verified(cap, size, path, VerifiedRole::Configuration)
            .unwrap_or_else(|e| panic!("{phase}: verified read of {path}: {e:?}"));
        String::from_utf8(verified.bytes().to_vec())
            .unwrap_or_else(|e| panic!("{phase}: {path} is not UTF-8: {e:?}"))
    })
}

/// The value the recipe text `recipe`'s `env` line gives `key`.
fn env_value<'a>(recipe: &'a str, key: &str) -> Option<&'a str>
{
    recipe
        .lines()
        .filter_map(|line| line.split_once('='))
        .filter(|(name, _)| name.trim() == "env")
        .flat_map(|(_, value)| value.split_whitespace())
        .find_map(|pair| pair.strip_prefix(key)?.strip_prefix('='))
}

/// The out-of-memory policy, with the `memhog` fixture staged; the phase
/// skips when the staged set does not declare it, which leaves no service
/// oomd may stop.
///
/// With oomd's `OOMD_STOP` not `no` (the stop case): the
/// fixture fills the pool up to the reserve; the level falls back to
/// `NORMAL`; the fixture's next instance answers with a new nonce and no
/// pages held; and oomd's log holds one new line for the stop, after the
/// level had read `CRITICAL` for at least its grace. With `stopsrc.svc`
/// staged, the phase first has that stop source exit, so the instance svcmgr
/// restarts started after oomd, and start a job of [`JOB_PAGES`]: oomd stops
/// the job at its first act, before memhog at a later one, and the fixture
/// reports the job stopped. The phase opens an operator session whose leader
/// runs `crashme oom-hold` [`HOLD_PAGES`]:
/// oomd stops that job first, as the largest of the program class, then
/// `stopsrc`'s, then the sessions, then the fixture, and the session's relay
/// gives its leader's end. With crashd holding faults and `stopsrc` staged,
/// the phase sets `stopsrc`'s gate (`ipc::stopsrc_labels::GATE`), a candidate
/// oomd tries after every session and fails to stop, and a child
/// (`/system/tests/fixtures/programs/crashme oom-touch` [`TOUCH_PAGES`]) writes the pages
/// of a demand region in turn while the pool is full, once sessiond lists no
/// candidate and memhog has taken back what oomd's stops freed ([`await_full`]).
/// No stop frees memory while the gate is set, so a write is
/// declined and crashd holds it; once crashd logs that, the phase withdraws
/// the gate, oomd's next act stops memhog, and crashd resumes the write, so
/// crashd logs one more held and one more resumed fault and the child exits
/// 0. crashd's stall must outlast the time from the gate's withdrawal to
/// memhog's stop, at most the longer of oomd's grace and its cooldown.
/// Without `stopsrc` staged the phase logs its skip of the held write.
///
/// With `OOMD_STOP=no` (the no-stop case): the level stays `CRITICAL` past
/// oomd's grace and cooldown with the same instance of the fixture running and
/// no stop line logged, and at least one line naming a candidate it would
/// stop; svctest then stops the fixture itself,
/// through its stop authority, by the key svcmgr listed it under before the
/// fill, and the level falls back to `NORMAL`.
///
/// In both cases procmgr, which retains an app's body before the fill, has
/// released it once the level has fallen, and retains it again at the next
/// create (`super::app_create::RetainedProbe`), and memhog's gate refuses,
/// before the fill, a label it does not serve and a word too many.
///
/// Between the fill and the fall of the level the phase allocates nothing and
/// touches no new stack page: a fault of its own would be declined or held.
fn oom_policy_phase(caps: &Caps)
{
    let phase = "oom_policy";
    if !fixtures::staged(Fixture::Memhog)
    {
        fixtures::skip(phase, Fixture::Memhog);
        return;
    }
    let config = oomd_config(phase);
    await_restart_room(phase);
    let up = ServersUp::await_all(caps, phase);
    await_level(MemoryPressure::Normal, phase, "before the fill");
    let fixture = super::svcmgr::provided_endpoint(hog::NAME, phase);
    let (first, idle) = probe(fixture, phase, "PROBE before the fill");
    assert_eq!(
        idle, 0,
        "{phase}: memhog holds {idle} pages before the fill"
    );
    // A name's SEND carries no `GRANT`, and no row of the table asks a word or
    // a right, so these are the refusals it can draw.
    let gate = GateCheck {
        table: &hog::TABLE,
        send: fixture,
        server: "memhog",
        phase,
    };
    gate.refuses_unknown_label();
    gate.refuses_extra_words(hog::PROBE);
    let retained = super::app_create::RetainedProbe::new();
    retained.await_retained();
    let before = Lines::read(caps.logd_query);

    if config.mode == oomd_policy::Mode::Stop
    {
        stop_case(caps, up, fixture, config, before, phase);
    }
    else
    {
        no_stop_case(caps, up, fixture, config, first, before, phase);
    }

    check_restarted(fixture, first, phase, "PROBE after the stop");
    let _ = syscall::cap_delete(fixture);
    assert!(
        !retained.retained(),
        "{phase}: procmgr still held a body it retained before the shortage"
    );
    retained.await_retained();
}

/// The stop case of [`oom_policy_phase`].
fn stop_case(
    caps: &Caps,
    up: ServersUp,
    fixture: u64,
    config: oomd_policy::Config,
    before: Lines,
    phase: &str,
)
{
    let job = fixtures::staged(Fixture::Stopsrc).then(|| Job::start(phase));
    let session = Held::start(caps, phase);
    let stall_ms = crashd_stall(phase);
    if stall_ms.is_some() && job.is_none()
    {
        // The held write needs the gate (`Toucher`).
        fixtures::skip(phase, Fixture::Stopsrc);
    }
    let mut toucher = stall_ms.zip(job.as_ref()).map(|(stall_ms, job)| {
        // The gate is withdrawn once the write is held, after the level last
        // rose to `CRITICAL` and after oomd's last act, so oomd stops memhog
        // at most the longer of its grace and its cooldown later
        // (services/oomd/docs/operation.md § Ladder): the grace when the level
        // fell below `CRITICAL` after the last stop, as `await_full` allows.
        let span_ms = config.grace_ms.max(config.cooldown_ms);
        assert!(
            stall_ms > span_ms,
            "{phase}: crashd's {stall_ms} ms stall does not outlast the {span_ms} ms oomd takes \
             from the gate's withdrawal to its stop of memhog"
        );
        let _ = src_call(job.fixture, src::GATE, &[1], phase, "stopsrc GATE set");
        Toucher::start(caps, phase)
    });
    std::os::seraph::thread::touch_stack::<STACK_TOUCH_BYTES>();
    let pages = hog_call(up, fixture, phase);
    // The write waits for oomd to have stopped every program, so that a stop
    // of one frees no memory while it is held. With the gate set, oomd's acts
    // after that stop nothing; once memhog's top-up has taken back the last
    // stop's pages, one of the toucher's writes is declined and held; only then
    // is the gate withdrawn, which leaves memhog's stop to free memory.
    session.await_no_candidate(phase);
    if let Some((toucher, job)) = toucher.as_mut().zip(job.as_ref())
    {
        await_full(phase);
        toucher.0.go();
        toucher.await_held(phase);
        let _ = src_call(
            job.fixture,
            src::GATE,
            &[0],
            phase,
            "stopsrc GATE withdrawn",
        );
    }
    let fell_after = await_level(MemoryPressure::Normal, phase, "after the fill");

    let held_ms = toucher.map(|toucher| toucher.finish(phase));
    // oomd logs its line after the stop, and crashd its line after the
    // resume, so either can land after the level has fallen.
    let after = Lines::await_where(before.query, |now| {
        now.stops > before.stops
            && (held_ms.is_none() || now.resumed > before.resumed)
            && (job.is_none() || now.job_stops > before.job_stops)
            && now.hold_stops > before.hold_stops
    });
    if let Some(job) = &job
    {
        job.finish(&before, &after, phase);
    }
    let sessions = session.finish(&before, &after, job.as_ref(), phase);
    let stops = after.stops.saturating_sub(before.stops);
    assert_eq!(
        stops, 1,
        "{phase}: oomd logged {stops} stops of memhog for one episode (level fell after \
         {fell_after:?})"
    );
    assert_eq!(
        after.advice, before.advice,
        "{phase}: oomd advised in its stop mode"
    );
    let critical_ms = after.last_stop_critical_ms.unwrap_or(0);
    assert!(
        critical_ms >= config.grace_ms,
        "{phase}: oomd stopped memhog after {critical_ms} ms critical, inside its {} ms grace",
        config.grace_ms
    );
    if let Some(held_ms) = held_ms
    {
        assert!(
            after.held > before.held,
            "{phase}: crashd held none of oom-touch's {TOUCH_PAGES} writes: each found a free page"
        );
        assert!(
            after.resumed > before.resumed,
            "{phase}: crashd logged no resumed fault for oom-touch's held write"
        );
        std::os::seraph::log!(
            "oom_policy: memhog stopped, hogged={pages} pages critical={critical_ms} ms \
             sessions_stopped_first={sessions} held={held_ms} ms"
        );
    }
    else
    {
        std::os::seraph::log!(
            "oom_policy: memhog stopped, hogged={pages} pages critical={critical_ms} ms \
             sessions_stopped_first={sessions}, crashd not holding"
        );
    }
}

/// The no-stop case of [`oom_policy_phase`]: oomd advises (`config` with
/// `OOMD_STOP=no`).
fn no_stop_case(
    caps: &Caps,
    up: ServersUp,
    fixture: u64,
    config: oomd_policy::Config,
    first: u64,
    before: Lines,
    phase: &str,
)
{
    let watch_ms = config
        .grace_ms
        .saturating_add(config.cooldown_ms)
        .saturating_add(NO_STOP_MARGIN_MS);
    let stop_cap = caps.stop_authority;
    assert_ne!(
        stop_cap, 0,
        "{phase}: no stop-authority cap (stop_authority = yes)"
    );
    let key = super::svcmgr::list_candidates(stop_cap, phase)
        .iter()
        .find(|c| c.name == "memhog")
        .map_or(0, |c| c.key);
    std::os::seraph::thread::touch_stack::<STACK_TOUCH_BYTES>();
    let pages = hog_call(up, fixture, phase);
    let _ = syscall::thread_sleep(watch_ms);
    let level = std::os::seraph::memory_pressure();
    let (same, held) = probe(fixture, phase, "PROBE past the grace");
    // The fixture's next instance is idle, so the level the fixture held
    // falls once it is stopped below.
    let label = super::svcmgr::stop_candidate(stop_cap, key);
    let _ = await_level(MemoryPressure::Normal, phase, "after svctest's stop");
    assert_eq!(
        level,
        Some(MemoryPressure::Critical),
        "{phase}: the level fell within {watch_ms} ms of the fill with no stop"
    );
    assert_eq!(
        same, first,
        "{phase}: memhog was stopped with no stop allowed"
    );
    assert!(
        held >= pages,
        "{phase}: memhog holds {held} of its {pages} pages"
    );
    assert_eq!(
        label,
        ipc::stop_labels::SUCCESS,
        "{phase}: STOP_CANDIDATE(memhog) replied {label:#x}"
    );
    let after = Lines::await_where(before.query, |now| now.advice > before.advice);
    assert_eq!(
        after.stops, before.stops,
        "{phase}: oomd stopped memhog with no stop allowed"
    );
    let advice = after.advice.saturating_sub(before.advice);
    assert!(advice >= 1, "{phase}: oomd named nothing it would stop");
    std::os::seraph::log!(
        "oom_policy: OOMD_STOP=no, memhog held {pages} pages for {watch_ms} ms, advice={advice}"
    );
}

/// The fixture's nonce and the pages it holds, read through `fixture`;
/// `what` names the read in a failure. Allocates nothing.
fn probe(fixture: u64, phase: &str, what: &str) -> (u64, u64)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(fixture, &ipc::IpcMessage::new(hog::PROBE), ipc_buf) }
        .unwrap_or_else(|e| panic!("{phase}: {what} call failed: {e:?}"));
    assert_eq!(
        reply.label,
        hog::SUCCESS,
        "{phase}: {what} reply {:#x}",
        reply.label
    );
    (reply.word(0), reply.word(1))
}

/// The `memhog` fixture, as a phase whose `during` runs inside a
/// [`critical_window`] checks that the instance that filled memory still holds it.
pub(super) struct Hog
{
    fixture: u64,
    nonce: u64,
}

impl Hog
{
    /// The instance that serves now, before the window's fill.
    pub(super) fn find(phase: &str) -> Self
    {
        let fixture = super::svcmgr::provided_endpoint(hog::NAME, phase);
        let (nonce, _) = probe(fixture, phase, "PROBE before the window");
        Self { fixture, nonce }
    }

    /// Whether that instance answers within `bound_ms` (not 0) that it holds
    /// pages. An instance svcmgr has stopped does not, and its next one has
    /// another nonce. Allocates nothing and writes no log line.
    pub(super) fn holds(&self, bound_ms: u32) -> bool
    {
        let msg = ipc::IpcMessage::new(hog::PROBE);
        let ipc_buf = std::os::seraph::current_ipc_buf();
        // SAFETY: ipc_buf is the registered IPC buffer.
        unsafe { ipc::ipc_call_timeout(self.fixture, &msg, ipc_buf, bound_ms) }.is_ok_and(|reply| {
            reply.label == hog::SUCCESS && reply.word(0) == self.nonce && reply.word(1) > 0
        })
    }
}

impl Drop for Hog
{
    fn drop(&mut self)
    {
        let _ = syscall::cap_delete(self.fixture);
    }
}

/// The file that holds the boot-fault fixture's next instance before its
/// bootstrap round, and the one that instance writes once it is held
/// (`services/fixtures/service-modes/src/crasher.rs` `BOOT_FAULT_HOLD`,
/// `BOOT_FAULT_HELD`, there named in the fixture's own namespace).
const BOOT_HOLD: &str = "/data/machine/state/crasher-boot/hold";
const BOOT_HELD: &str = "/data/machine/state/crasher-boot/held";

/// The longest the stop of the fixture may take while svcmgr's main thread is
/// held: the bound of oomd's calls (`services/oomd/src/source.rs` `CALL_TIMEOUT_MS`).
const STOP_BOUND_MS: u32 = 2000;

/// How long the phase waits for svcmgr's main thread to answer, which it must
/// not while it is held.
const HELD_CALL_MS: u32 = 200;

/// How long svcmgr waits on the held instance's round before it ends it
/// (`ipc::bootstrap::ROUNDS_BOUND_MS`): the phase must have checked what it
/// checks by then.
const HOLD_BOUND: Duration = Duration::from_millis(ipc::bootstrap::ROUNDS_BOUND_MS);

/// What the phase leaves of the hold, past the bounds of its own calls, for the
/// last read of logd's history and the removal of the hold.
const HOLD_SLACK_MS: u64 = 600;

/// How long after the hold began the phase waits for oomd's act on
/// `stopsrc`'s gate: until what is left of [`HOLD_BOUND`] is the query, the
/// stop and the probe the phase then makes. oomd makes one act per cooldown
/// from its grace on, and stops the sessions of the boot servers, which it
/// ranks below the gate, first (services/oomd/docs/operation.md § Ladder).
const ACT_WAIT_MS: u64 = ipc::bootstrap::ROUNDS_BOUND_MS
    - 2 * HELD_CALL_MS as u64
    - STOP_BOUND_MS as u64
    - HOLD_SLACK_MS;

/// The parts of oomd's line for a stop of `stopsrc`'s gate, which `stopsrc`
/// refuses: the act read svcmgr's list of stop sources, and the source's.
const GATE_STOP_LINE: &[u8] = b"stop of stopsrc-gate failed: ";

/// oomd's line for a list of sources svcmgr left unanswered.
const UNANSWERED_LINE: &[u8] = b"svcmgr: stop sources not read: ";

/// What the phase saw while svcmgr's main thread was held.
#[derive(Clone, Copy, Default)]
struct WhileHeld
{
    /// svcmgr's main thread answered a request.
    answered: bool,
    /// The reply label of the stop of memhog, when one came in time.
    stop: Option<u64>,
    /// memhog's instance still held its pages after the stop.
    kept: bool,
    /// Microseconds since boot when the hold was removed.
    released_us: u64,
}

/// svcmgr lists and stops while its main thread is inside a restart
/// (services/svcmgr/docs/ipc-interface.md § Stop authority). With the
/// boot-fault fixture's hold set, the phase has a worker of the fixture fault,
/// so svcmgr's main thread waits on the next instance's bootstrap round; the
/// level then reads `CRITICAL`, with `stopsrc`'s gate set, until oomd's act
/// reaches the gate. Before the hold ends:
///
/// - svcmgr's service endpoint must leave a query unanswered, so the main
///   thread is held;
/// - oomd's act must have read svcmgr's list of stop sources and named the gate
///   that `stopsrc` lists, by the stamp of its line;
/// - svcmgr must stop memhog for svctest, a stop-authority holder too, within
///   the bound of oomd's calls, and memhog's instance must be gone.
///
/// Once the hold ends, the level must fall and both fixtures run again: the
/// main thread routed the death of the instance the stop thread stopped.
///
/// Skips when the staged set does not declare the fixtures it uses, and with
/// `OOMD_STOP=no`, with which oomd reads no list.
fn oomd_stop_in_restart_phase(caps: &Caps)
{
    let phase = "oomd_stop_in_restart";
    for fixture in [Fixture::Memhog, Fixture::Stopsrc, Fixture::CrasherBoot]
    {
        if !fixtures::staged(fixture)
        {
            fixtures::skip(phase, fixture);
            return;
        }
    }
    let config = oomd_config(phase);
    if config.mode != oomd_policy::Mode::Stop
    {
        std::os::seraph::log!("phase={phase} skipped: OOMD_STOP=no");
        return;
    }
    assert_ne!(
        caps.stop_authority, 0,
        "{phase}: no stop-authority cap (stop_authority = yes)"
    );
    let up = ServersUp::await_all(caps, phase);
    let crasher = super::svcmgr::provided_endpoint(super::svcmgr::BOOT_FAULT_NAME, phase);
    let nonce = super::svcmgr::probe_nonce(crasher, phase, "PROBE_INSTANCE before the hold");
    let memhog = Hog::find(phase);
    let key = super::svcmgr::list_candidates(caps.stop_authority, phase)
        .iter()
        .find(|c| c.name == "memhog")
        .map_or_else(
            || panic!("{phase}: svcmgr lists no memhog candidate"),
            |c| c.key,
        );
    // The next instance is to wait, not to die: the token, which
    // `svcmgr_boot_death` leaves for a later boot of the image, is taken away
    // here and put back below.
    let token = super::svcmgr::BOOT_FAULT_TOKEN;
    if super::svcmgr::recipe_staged(token, phase)
    {
        std::fs::remove_file(token).unwrap_or_else(|e| panic!("{phase}: removing {token}: {e}"));
    }
    let since = super::procmgr::logd_newest_seq(caps.logd_query);
    // Set as the hold begins: the window first waits for memhog's restart
    // budget and for the level, which are no part of the hold.
    let begun_us = Cell::new(0);
    let mut seen = WhileHeld::default();
    let before_fill = || {
        begun_us.set(elapsed_us());
        hold_svcmgr(crasher, phase);
    };
    critical_window_after(caps, up, phase, before_fill, || {
        await_gate_stop(caps.logd_query, since, begun_us.get());
        seen.answered = super::svcmgr::answers_query(HELD_CALL_MS);
        seen.stop = super::svcmgr::stop_candidate_within(caps.stop_authority, key, STOP_BOUND_MS);
        seen.kept = memhog.holds(HELD_CALL_MS);
        seen.released_us = elapsed_us();
        // A hold that is not removed fails the phase at the restarted
        // fixture's nonce or its lines below, not here, where nothing may panic
        // with memory full.
        let _ = std::fs::remove_file(BOOT_HOLD);
    });
    drop(memhog);
    let took = check_while_held(caps, begun_us.get(), seen, phase);
    let next = super::svcmgr::probe_nonce(crasher, phase, "PROBE_INSTANCE after the hold");
    assert_ne!(
        next, nonce,
        "{phase}: the fixture's instance still answered"
    );
    let _ = syscall::cap_delete(crasher);
    std::fs::remove_file(BOOT_HELD)
        .unwrap_or_else(|e| panic!("{phase}: removing {BOOT_HELD}: {e}"));
    std::fs::write(token, b"").unwrap_or_else(|e| panic!("{phase}: writing {token}: {e}"));
    std::os::seraph::log!(
        "{phase}: memhog stopped while svcmgr's main thread was held, hold={} ms",
        took.as_millis()
    );
}

/// Have svcmgr's main thread wait on a bootstrap round: write the hold and have
/// a worker of the boot-fault fixture behind `crasher` fault, and return once
/// its next instance is held.
fn hold_svcmgr(crasher: u64, phase: &str)
{
    std::fs::write(BOOT_HOLD, b"").unwrap_or_else(|e| panic!("{phase}: writing {BOOT_HOLD}: {e}"));
    super::svcmgr::fault_worker(crasher, phase);
    Progress::start()
        .until(LEVEL_POLL, |_| std::fs::metadata(BOOT_HELD).ok())
        .unwrap_or_else(|why| {
            panic!("{phase}: the fixture's next instance is not held after the fault: {why}")
        });
}

/// Wait until logd's history holds, past the entry numbered `since`, oomd's
/// line for a stop of `stopsrc`'s gate, or for [`ACT_WAIT_MS`] from `begun_us`
/// after boot. A read that fails is made again; [`check_while_held`] fails the
/// phase when the line never came. Allocates nothing and writes no log line.
fn await_gate_stop(query: u64, since: u64, begun_us: u64)
{
    let until_us = begun_us.saturating_add(ACT_WAIT_MS.saturating_mul(1000));
    let mut named = false;
    while !named && elapsed_us() < until_us
    {
        let _ = super::procmgr::logd_history_quiet(query, HELD_CALL_MS, |entry| {
            named = entry.seq > since && contains(entry.bytes, GATE_STOP_LINE);
            entry.seq > since && !named
        });
        if !named
        {
            std::thread::sleep(LEVEL_POLL);
        }
    }
}

/// Check `seen` and oomd's lines of the hold that began `begun_us` after boot
/// ([`oomd_stop_in_restart_phase`]), and return how long the hold lasted.
fn check_while_held(caps: &Caps, begun_us: u64, seen: WhileHeld, phase: &str) -> Duration
{
    let took = Duration::from_micros(seen.released_us.saturating_sub(begun_us));
    assert!(
        took < HOLD_BOUND,
        "{phase}: the hold lasted {took:?}, past the {HOLD_BOUND:?} svcmgr waits for a round"
    );
    assert!(
        !seen.answered,
        "{phase}: svcmgr's service endpoint answered a query while its main thread was held"
    );
    assert_eq!(
        seen.stop,
        Some(ipc::stop_labels::SUCCESS),
        "{phase}: STOP_CANDIDATE(memhog) while svcmgr's main thread was held"
    );
    assert!(
        !seen.kept,
        "{phase}: memhog still held its pages after its stop"
    );
    let unanswered = Progress::new(caps.logd_query)
        .until(LEVEL_POLL, |progress| {
            let (mut stops, mut unanswered) = (0usize, 0usize);
            let read = progress.read(|entry| {
                if entry.us >= begun_us && entry.us <= seen.released_us
                {
                    let stop = contains(entry.bytes, GATE_STOP_LINE);
                    stops = stops.saturating_add(usize::from(stop));
                    let left = contains(entry.bytes, UNANSWERED_LINE);
                    unanswered = unanswered.saturating_add(usize::from(left));
                }
            });
            (read && stops > 0).then_some(unanswered)
        })
        .unwrap_or_else(|why| {
            panic!(
                "{phase}: oomd's act read no stop source while svcmgr's main thread was held: {why}"
            )
        });
    assert_eq!(
        unanswered, 0,
        "{phase}: svcmgr left oomd's request for its stop sources unanswered"
    );
    took
}

/// Whether the staged set holds what a [`critical_window`] needs:
/// `stopsrc`, whose gate holds oomd off the fixture, when oomd's recipe sets
/// its stop mode. Logs the phase's skip, naming `stopsrc`, when it does not.
pub(super) fn gate_staged(phase: &str) -> bool
{
    let staged =
        oomd_config(phase).mode != oomd_policy::Mode::Stop || fixtures::staged(Fixture::Stopsrc);
    if !staged
    {
        fixtures::skip(phase, Fixture::Stopsrc);
    }
    staged
}

/// Hold the level at `CRITICAL` for `phase`, which has awaited the boot
/// servers ([`ServersUp`]), through the `memhog` fixture, which the staged set
/// must declare ([`super::fixtures`]): wait for room in the fixture's restart
/// budget ([`await_restart_room`]) and for
/// `NORMAL`, have the fixture fill the pool down to the growth floor, run
/// `during` once the level reads `CRITICAL`, have the fixture stopped once
/// `during` has returned, and wait for the level to fall back to `NORMAL`.
/// With oomd's stop mode, `stopsrc`'s gate (`ipc::stopsrc_labels::GATE`), set
/// before the fill, holds every act of oomd's off the fixture, a service,
/// until svctest withdraws it after `during`, and oomd's next act then stops
/// the fixture, so nothing `during` waits for races oomd's grace. svcmgr lists
/// the stop sources whatever its main thread does
/// ([`oomd_stop_in_restart_phase`]), so no restart in the window has oomd miss
/// the gate. The staged set must then declare `stopsrc` ([`gate_staged`]).
/// Otherwise svctest stops the fixture itself after `during`, through its stop
/// authority. The fixture's next instance must then answer with a new nonce and no pages.
///
/// From the fill to the fixture's stop the fixture holds the pool at the growth
/// floor, so a process outside the system reserve takes no free page, except
/// the pages another process frees in the window, which the fixture takes back
/// only at its next tick (`mem_fill::TICK_MS`). Fails `phase` when the level
/// does not read `CRITICAL` after the fill, or `NORMAL` after the window,
/// before [`Progress`] ends the wait. `during`, the reads of the level and the
/// stop must allocate nothing and write no log line; the stack they use is
/// touched before the fill.
pub(super) fn critical_window(caps: &Caps, up: ServersUp, phase: &str, during: impl FnOnce())
{
    critical_window_after(caps, up, phase, || {}, during);
}

/// [`critical_window`], with `before_fill` run right before the fill, once the
/// phase has made its last call of svcmgr before the window's end.
fn critical_window_after(
    caps: &Caps,
    up: ServersUp,
    phase: &str,
    before_fill: impl FnOnce(),
    during: impl FnOnce(),
)
{
    let stops = oomd_config(phase).mode == oomd_policy::Mode::Stop;
    await_restart_room(phase);
    await_level(MemoryPressure::Normal, phase, "before the fill");
    let fixture = super::svcmgr::provided_endpoint(hog::NAME, phase);
    let (first, idle) = probe(fixture, phase, "PROBE before the fill");
    assert_eq!(
        idle, 0,
        "{phase}: memhog holds {idle} pages before the fill"
    );
    let own_stop = (!stops).then(|| {
        let cap = caps.stop_authority;
        assert_ne!(
            cap, 0,
            "{phase}: no stop-authority cap (stop_authority = yes)"
        );
        let key = super::svcmgr::list_candidates(cap, phase)
            .iter()
            .find(|c| c.name == "memhog")
            .map_or_else(
                || panic!("{phase}: svcmgr lists no memhog candidate"),
                |c| c.key,
            );
        (cap, key)
    });
    let gate = stops.then(|| {
        assert!(
            fixtures::staged(Fixture::Stopsrc),
            "{phase}: oomd stops memhog, and no stopsrc is staged to hold it off"
        );
        let source = super::svcmgr::provided_endpoint(src::NAME, phase);
        let _ = src_call(source, src::GATE, &[1], phase, "stopsrc GATE set");
        source
    });
    before_fill();
    std::os::seraph::thread::touch_stack::<STACK_TOUCH_BYTES>();
    let _ = hog_call(up, fixture, phase);
    await_level(MemoryPressure::Critical, phase, "after the fill");
    during();
    if let Some(source) = gate
    {
        let _ = src_call(source, src::GATE, &[0], phase, "stopsrc GATE withdrawn");
        let _ = syscall::cap_delete(source);
    }
    if let Some((cap, key)) = own_stop
    {
        let label = super::svcmgr::stop_candidate(cap, key);
        assert_eq!(
            label,
            ipc::stop_labels::SUCCESS,
            "{phase}: STOP_CANDIDATE(memhog) replied {label:#x}"
        );
    }
    await_level(MemoryPressure::Normal, phase, "after the window");
    check_restarted(fixture, first, phase, "PROBE after the window");
    let _ = syscall::cap_delete(fixture);
}

/// When each of memhog's last restarts was seen, oldest first: as many as its
/// restart budget grants in one window.
static RESTARTS: Mutex<[Option<Instant>; restart_budget::RESTART_BURST as usize]> =
    Mutex::new([None; restart_budget::RESTART_BURST as usize]);

/// Check that memhog's instance behind `fixture` is the one that followed the
/// stop of `first` and holds nothing, and note its restart for
/// [`await_restart_room`]; `what` names the read in a failure.
fn check_restarted(fixture: u64, first: u64, phase: &str, what: &str)
{
    let (next, pages) = probe(fixture, phase, what);
    assert_ne!(next, first, "{phase}: the hogging instance still answered");
    assert_eq!(
        pages, 0,
        "{phase}: memhog's next instance holds {pages} pages"
    );
    let mut restarts = RESTARTS.lock().unwrap_or_else(PoisonError::into_inner);
    restarts.rotate_left(1);
    if let Some(newest) = restarts.last_mut()
    {
        *newest = Some(Instant::now());
    }
}

/// Wait until memhog's restart budget has room for the restart that follows
/// this phase's stop, so that memhog serves the next phase too. svcmgr
/// restarts it [`restart_budget::RESTART_BURST`] times in one window and then
/// leaves it down, and a fast host runs more of the phases that stop it than
/// that in one window. svcmgr charges a restart before the phase sees it, so
/// once the oldest of the last `RESTART_BURST` is a window old, at most
/// `RESTART_BURST - 1` charges fall in any window that is still open.
fn await_restart_room(phase: &str)
{
    let window = Duration::from_nanos(restart_budget::RESTART_WINDOW_NS);
    let restarts = *RESTARTS.lock().unwrap_or_else(PoisonError::into_inner);
    let left = restarts
        .first()
        .copied()
        .flatten()
        .and_then(|oldest| window.checked_sub(oldest.elapsed()));
    if let Some(left) = left
    {
        std::os::seraph::log!(
            "{phase}: waiting {} ms for memhog's restart budget",
            left.as_millis()
        );
        std::thread::sleep(left);
    }
}

/// Microseconds since boot, the clock logd stamps each history entry with
/// (`ElapsedUs`).
pub(super) fn elapsed_us() -> u64
{
    syscall::system_info(syscall_abi::SystemInfoType::ElapsedUs as u64)
        .unwrap_or_else(|e| panic!("system_info(ElapsedUs) failed ({e})"))
}

/// Have the fixture fill the pool down to the growth floor, with the boot
/// servers up: the pages it holds once the level has settled at `CRITICAL`.
/// Allocates nothing.
fn hog_call(up: ServersUp, fixture: u64, phase: &str) -> u64
{
    up.spend();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(fixture, &ipc::IpcMessage::new(hog::HOG), ipc_buf) }
        .unwrap_or_else(|e| panic!("{phase}: HOG call failed: {e:?}"));
    assert_eq!(
        reply.label,
        hog::SUCCESS,
        "{phase}: HOG reply {:#x}",
        reply.label
    );
    reply.word(0)
}

/// Wait for memhog to have taken back what oomd's stops freed: memmgr can
/// promise a process outside the reserve nothing more (`mem_fill::available`,
/// what memhog's top-up takes) and the level reads `CRITICAL`. A write made
/// before that top-up, after a stop, is granted the stop's pages, so the stop
/// case's toucher waits for it. Allocates nothing until it fails.
fn await_full(phase: &str)
{
    let mut left = None;
    let full = Progress::start()
        .stalled_after(LEVEL_STALL)
        .until(LEVEL_POLL, |_| {
            left = mem_fill::available();
            (left == Some(0)
                && std::os::seraph::memory_pressure() == Some(MemoryPressure::Critical))
            .then_some(())
        });
    if let Err(why) = full
    {
        panic!(
            "{phase}: memmgr can still promise {left:?} pages, or the level is not CRITICAL, \
             after sessiond listed no candidate: {why}"
        );
    }
}

/// Wait for the level to read `level`, and return how long it took; `when`
/// names the wait in a failure. Allocates nothing until it fails.
fn await_level(level: MemoryPressure, phase: &str, when: &str) -> Duration
{
    let start = Instant::now();
    let mut read = None;
    let reached = Progress::start()
        .stalled_after(LEVEL_STALL)
        .until(LEVEL_POLL, |_| {
            read = std::os::seraph::memory_pressure();
            (read == Some(level)).then(|| start.elapsed())
        });
    reached.unwrap_or_else(|why| {
        panic!("{phase}: the level read {read:?}, not {level:?}, {when}: {why}")
    })
}

/// The counts of the log lines the phase reads, across logd's history.
#[derive(Clone, Copy)]
struct Lines
{
    query: u64,
    /// oomd's stops of the fixture.
    stops: usize,
    /// oomd's stops of `stopsrc`'s job.
    job_stops: usize,
    /// Whether the newest stop of the job was logged before the newest stop
    /// of the fixture.
    job_first: bool,
    /// oomd's stops of the session's job.
    hold_stops: usize,
    /// oomd's stops of sessions.
    session_stops: usize,
    /// Where in the history, newest first, the newest stop of the session's
    /// job, of `stopsrc`'s job and of the fixture, and the newest and the
    /// oldest stop of a session, sit.
    at: Positions,
    /// oomd's advice lines, each naming a candidate it would stop.
    advice: usize,
    /// crashd's held faults.
    held: usize,
    /// crashd's resumed held faults.
    resumed: usize,
    /// The milliseconds critical the newest stop line gives.
    last_stop_critical_ms: Option<u64>,
}

impl Lines
{
    /// The counts once `done` holds of them, read every [`LEVEL_POLL`]; the
    /// last counts read when [`Progress`] ends the wait first.
    fn await_where(query: u64, done: impl Fn(&Self) -> bool) -> Self
    {
        let mut last = None;
        let _ = Progress::new(query).until(LEVEL_POLL, |progress| {
            let mut history = Vec::new();
            if !progress.read(|entry| history.push((entry.kind, entry.bytes.to_vec())))
            {
                return None;
            }
            let lines = Self::of(query, &history);
            last = Some(lines);
            done(&lines).then_some(())
        });
        last.unwrap_or_else(|| Self::read(query))
    }

    /// The counts in logd's history now, read through `query`.
    fn read(query: u64) -> Self
    {
        Self::of(query, &super::procmgr::logd_history(query, None))
    }

    /// The counts in `history`, newest first, which `query` read.
    fn of(query: u64, history: &[(u8, Vec<u8>)]) -> Self
    {
        let count = |needle: &[u8]| {
            history
                .iter()
                .filter(|(_, bytes)| contains(bytes, needle))
                .count()
        };
        // Newest first: the first stop line is the last logged.
        let newest = |needle: &[u8]| {
            history
                .iter()
                .position(|(_, bytes)| contains(bytes, needle))
        };
        let last_stop_critical_ms = history
            .iter()
            .find(|(_, bytes)| contains(bytes, STOP_LINE))
            .and_then(|(_, bytes)| critical_ms(bytes));
        // Newest first: the line logged first sits further down.
        let oldest = |needle: &[u8]| {
            history
                .iter()
                .rposition(|(_, bytes)| contains(bytes, needle))
        };
        let job_first = matches!(
            (newest(JOB_STOP_LINE), newest(STOP_LINE)),
            (Some(job), Some(hog)) if job > hog
        );
        Self {
            query,
            stops: count(STOP_LINE),
            job_stops: count(JOB_STOP_LINE),
            job_first,
            hold_stops: count(HOLD_STOP_LINE),
            session_stops: count(SESSION_STOP_LINE),
            at: Positions {
                hold: newest(HOLD_STOP_LINE),
                job: newest(JOB_STOP_LINE),
                hog: newest(STOP_LINE),
                session_newest: newest(SESSION_STOP_LINE),
                session_oldest: oldest(SESSION_STOP_LINE),
            },
            advice: count(ADVICE_LINE),
            held: count(HELD_LINE),
            resumed: count(RESUMED_LINE),
            last_stop_critical_ms,
        }
    }
}

/// Positions in logd's history, newest first, of oomd's stop lines; see
/// [`Lines::at`].
#[derive(Clone, Copy)]
struct Positions
{
    hold: Option<usize>,
    job: Option<usize>,
    hog: Option<usize>,
    session_newest: Option<usize>,
    session_oldest: Option<usize>,
}

/// The milliseconds an oomd stop line gives the level as critical for:
/// `... critical_ms=<ms>`.
fn critical_ms(line: &[u8]) -> Option<u64>
{
    let text = core::str::from_utf8(line).ok()?;
    let (_, rest) = text.split_once("critical_ms=")?;
    rest.split(' ').next()?.parse().ok()
}

/// Whether `needle` occurs in `haystack`.
fn contains(haystack: &[u8], needle: &[u8]) -> bool
{
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// The job the stop case has the `stopsrc` fixture start: the SEND on the
/// fixture's provided name, and the job's key.
struct Job
{
    fixture: u64,
    key: u64,
}

impl Job
{
    /// Have the fixture exit, wait for its restarted instance's new nonce,
    /// then have that instance start a job of [`JOB_PAGES`]. svcmgr starts
    /// the new instance after oomd, so oomd finds the source only by its walk
    /// at the act.
    fn start(phase: &str) -> Self
    {
        let fixture = super::svcmgr::provided_endpoint(src::NAME, phase);
        let (first, _, _) = src_call(fixture, src::PROBE, &[], phase, "stopsrc PROBE");
        let _ = src_call(fixture, src::EXIT, &[], phase, "stopsrc EXIT");
        let (next, state, _) =
            src_call(fixture, src::PROBE, &[], phase, "stopsrc PROBE after EXIT");
        assert!(
            next != first && state == src::JOB_NONE,
            "{phase}: stopsrc did not restart (nonce {first:#x} then {next:#x}, job {state})"
        );
        let (key, _, _) = src_call(
            fixture,
            src::START_JOB,
            &[JOB_PAGES],
            phase,
            "stopsrc START_JOB",
        );
        Self { fixture, key }
    }

    /// Check that oomd logged one stop of the job, before its stop of memhog,
    /// and that the fixture reports the job stopped.
    fn finish(&self, before: &Lines, after: &Lines, phase: &str)
    {
        let stops = after.job_stops.saturating_sub(before.job_stops);
        assert!(
            stops == 1 && after.job_first,
            "{phase}: oomd logged {stops} stops of stopsrc's job, first: {}",
            after.job_first
        );
        let (_, state, key) = src_call(self.fixture, src::PROBE, &[], phase, "stopsrc PROBE");
        assert!(
            state == src::JOB_STOPPED && key == 0,
            "{phase}: stopsrc's job {} reads state {state}, key {key}",
            self.key
        );
        let _ = syscall::cap_delete(self.fixture);
    }
}

/// Call `label` with the data words `words` on the `stopsrc` fixture: the
/// reply's first three data words. Fails `phase` on a reply other than `SUCCESS`.
pub(super) fn src_call(
    fixture: u64,
    label: u64,
    words: &[u64],
    phase: &str,
    what: &str,
) -> (u64, u64, u64)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let msg = ipc::IpcMessage::builder(label).words(0, words).build();
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(fixture, &msg, ipc_buf) }
        .unwrap_or_else(|e| panic!("{phase}: {what} call failed: {e:?}"));
    assert_eq!(
        reply.label,
        src::SUCCESS,
        "{phase}: {what} reply {:#x}",
        reply.label
    );
    (reply.word(0), reply.word(1), reply.word(2))
}

/// The operator session the stop case opens, whose leader runs
/// `crashme oom-hold` [`HOLD_PAGES`]: a job of the program class larger
/// than `stopsrc`'s.
struct Held
{
    session: super::sessiond::Session,
    /// sessiond's stop SEND, read before the fill so the poll of its
    /// candidates allocates nothing.
    send: u64,
}

impl Held
{
    /// Open the session and start its job; return once the job holds its
    /// pages.
    fn start(caps: &Caps, phase: &str) -> Self
    {
        let send = super::sessiond::stop_send(caps, phase);
        let mut session = super::sessiond::Session::open(caps.sessiond_operator, phase);
        session.send(&format!("{} oom-hold {HOLD_PAGES}", crashme_path()), phase);
        session.expect(&format!("holding {HOLD_PAGES}"), phase);
        Self { session, send }
    }

    /// Wait for sessiond to list no candidate: oomd has stopped every session
    /// and job, or the level has fallen first, which the checks after report.
    /// Allocates nothing until it fails.
    fn await_no_candidate(&self, phase: &str)
    {
        Progress::start()
            .stalled_after(LEVEL_STALL)
            .until(LEVEL_POLL, |_| {
                (super::sessiond::candidate_count(self.send, phase) == 0
                    || std::os::seraph::memory_pressure() != Some(MemoryPressure::Critical))
                .then_some(())
            })
            .unwrap_or_else(|why| {
                panic!("{phase}: sessiond still lists candidates after the fill: {why}")
            });
    }

    /// Check that oomd stopped the session's job once, first, before
    /// `stopsrc`'s job when that ran (`job`), every session after the
    /// jobs and before the fixture, and that the session ended: the number
    /// of sessions oomd stopped.
    fn finish(self, before: &Lines, after: &Lines, job: Option<&Job>, phase: &str) -> usize
    {
        let hold_stops = after.hold_stops.saturating_sub(before.hold_stops);
        assert_eq!(
            hold_stops, 1,
            "{phase}: oomd logged {hold_stops} stops of the session's job"
        );
        let at = after.at;
        let before_hog = |pos: Option<usize>| matches!((pos, at.hog), (Some(p), Some(h)) if p > h);
        assert!(
            before_hog(at.hold),
            "{phase}: oomd stopped the session's job after memhog"
        );
        let last_job = if job.is_some()
        {
            assert!(
                matches!((at.hold, at.job), (Some(h), Some(j)) if h > j),
                "{phase}: oomd stopped stopsrc's smaller job before the session's"
            );
            at.job
        }
        else
        {
            at.hold
        };
        let sessions = after.session_stops.saturating_sub(before.session_stops);
        if sessions > 0
        {
            assert!(
                matches!((last_job, at.session_oldest), (Some(j), Some(s)) if j > s)
                    && before_hog(at.session_newest),
                "{phase}: oomd stopped a session before a job, or after memhog"
            );
        }
        let status = self.session.wait(phase);
        assert!(
            !status.success(),
            "{phase}: the session's leader exited cleanly while oomd stopped programs"
        );
        let _ = syscall::cap_delete(self.send);
        sessions
    }
}

/// A `crashme oom-touch` [`TOUCH_PAGES`] child, between its `ready` and its
/// exit.
struct Toucher(Faulter);

impl Toucher
{
    /// Start the child and wait for its `ready`, which it prints with its
    /// demand region registered and its buffers made.
    fn start(caps: &Caps, phase: &str) -> Self
    {
        Self(Faulter::start(
            phase,
            caps.logd_query,
            &["oom-touch", &TOUCH_PAGES.to_string()],
            TOUCH_PAGES,
        ))
    }

    /// Wait for crashd's line that it holds a write of the child's, read from
    /// logd's history; fail at once when the child exits with no such line, its
    /// writes all served. Allocates nothing until it fails.
    fn await_held(&mut self, phase: &str)
    {
        let mut progress = Progress::start().stalled_after(LEVEL_STALL);
        while self.0.logged(HELD_LINE) == 0
        {
            if let Some(status) = self.0.exited()
            {
                // crashd's line can reach the history after a death it caused.
                assert!(
                    self.0.logged(HELD_LINE) > 0,
                    "{phase}: oom-touch {status} before crashd held any of its {TOUCH_PAGES} \
                     writes: each found a free page"
                );
                return;
            }
            progress.look();
            if let Some(why) = progress.ended()
            {
                panic!(
                    "{phase}: crashd held none of oom-touch's {TOUCH_PAGES} writes after the go, \
                     with oomd stopping nothing past stopsrc's gate: {why}"
                );
            }
            std::thread::sleep(LEVEL_POLL);
        }
    }

    /// Wait for the child's exit, once the level has fallen: how long its
    /// longest write took, the one crashd held. The child prints the line when
    /// its writes complete, and dies of the fault, printing none, when the hold
    /// times out.
    fn finish(mut self, phase: &str) -> u64
    {
        let status = self.0.finish(CHILD_WAIT);
        match self.0.held_ms("touched ")
        {
            Some(ms) if status.success() => ms,
            _ => panic!(
                "{phase}: oom-touch {status}, {:?}: its write was not held and resumed",
                self.0.line()
            ),
        }
    }
}
