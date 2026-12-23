// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/sessiond.rs

//! sessiond (services/sessiond/docs/ipc-interface.md): the profiles it loads
//! and starts at boot, read from its log, and svctest as an interface, opening sessions through its `sessiond.operator`
//! seed, and as a holder of svcmgr's stop authority, listing and stopping
//! them through the stop SEND svcmgr hands it for sessiond. The sessions are
//! of the services layer's profiles, which `cargo xtask mkdisk --svctest`
//! stages from `rootfs/system/config/sessiond/tests/`, each led by the leader
//! fixture; svctest's interface is `remote` to image policy.
//!
//! [`Session`] is shared with the [`oom`](super::oom) and
//! [`image_sharing`](super::image_sharing) phases.

use std::io::{Read, Write};
use std::os::seraph::process::SessionStdio;
use std::process::{ChildStderr, ChildStdin, ChildStdout, ExitStatus};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use ipc::gate::{REQUEST_REFUSED, Refusal, refusal_of};
use ipc::{IpcMessage, procmgr_errors, procmgr_labels, sessiond_labels as sl, stop_labels};
use syscall::EXIT_KILLED;

use logd_slot_table::PER_SLOT_HISTORY_MIN;

use crate::bootstrap::Caps;
use crate::runner::Phase;
use svctest_fixtures::apps::{CRASHME_APP, CRASHME_EXEC, LEADER_APP, LEADER_ENTRY};

/// The profile svctest's sessions are of unless a step names another: image
/// policy binds it to svctest's interface, with no rank.
pub(super) const OPERATOR_PROFILE: &[u8] = b"operator";

/// A profile image policy binds to svctest's interface that uses owner
/// storage and requires the `required` server, which uses it too.
const NEEDS_SERVER_PROFILE: &[u8] = b"needs-server";

/// The private profile's rank `r` in the services layer's image policy; the
/// operator profile takes none, so its sessions rank `RANK_SESSION` and their
/// jobs `RANK_JOB`.
const PRIVATE_RANK: u32 = 5;

/// The server profile's rank `r` in the services layer's image policy, by
/// which svctest finds its session among the candidates.
const SERVER_RANK: u32 = 7;

/// How long the restart step waits for the server's session to start again:
/// far past its profile's 100 ms backoff.
const RESTART_WAIT: Duration = Duration::from_secs(5);

/// The required profile's rank `r` in the services layer's image policy, by
/// which svctest finds its session among the candidates.
const REQUIRED_RANK: u32 = 6;

/// The dependent profile's rank `r` in the services layer's image policy.
const DEPENDENT_RANK: u32 = 8;

/// How long the requires step waits for both sessions to start again: far
/// past the required profile's 2 s backoff.
const REQUIRES_WAIT: Duration = Duration::from_secs(10);

/// The path of the leader fixture's executable in its own view, by which
/// procmgr names the job the leader starts of its own entry.
pub(super) fn leader_path() -> String
{
    format!("/apps/{LEADER_APP}/bin/{LEADER_ENTRY}")
}

/// The marker the session phase has the leader echo.
const ECHO_MARKER: &str = "sessiond-echo-ok";

/// The leader's prompt.
pub(super) const PROMPT: &str = "$ ";

/// The pages the session phase's job holds.
const PHASE_JOB_PAGES: u64 = 16;

/// The path procmgr names a job of the leader by: the first word of the
/// argv the leader creates it with, the executable of the fixtures set's
/// crashme app in the leader's view.
pub(super) fn crashme_path() -> String
{
    format!("/apps/{CRASHME_APP}/{CRASHME_EXEC}")
}

/// The sessions the many-sessions step runs at once: more than the 16 a
/// fixed table held.
const MANY_SESSIONS: usize = 20;

/// How long the held step waits after sending its registration before it
/// calls the stop endpoint, so the registration has reached a service thread.
/// The outcome does not rest on it: sessiond cannot answer the held request
/// before svctest posts its end queue, whenever it took it.
const HOLD_SETTLE: Duration = Duration::from_millis(100);

/// Whether sessiond has answered the held registration.
static HELD_ANSWERED: AtomicBool = AtomicBool::new(false);

/// The end queue svctest registered with procmgr; 0 until it has.
static END_QUEUE: AtomicU64 = AtomicU64::new(0);

/// The nonce sessiond knows svctest by; 0 until it has registered.
static NONCE: AtomicU64 = AtomicU64::new(0);

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: "sessiond_operator",
        run: sessiond_phase,
    }]
}

/// The phase that reads what sessiond did with the services layer's
/// profiles at its start, from sessiond's log: first of the ordered phases,
/// while the log still holds sessiond's start, before any phase opens a
/// session.
pub fn profile_phases() -> &'static [Phase]
{
    &[Phase {
        name: "sessiond_profiles",
        run: profiles_phase,
    }]
}

/// What the view service of profile `required`'s session logs once it has
/// taken the profile's image grants.
const REQUIRED_GRANTS_TAKEN: &str = "image grants /system/config/grants/required.grants taken";

/// What the view service of profile `app-server`'s session logs once it has
/// taken the profile's image grants.
const APP_SERVER_GRANTS_TAKEN: &str = "image grants /system/config/grants/app-server.grants taken";

/// What sessiond logs of the boot profile `other-hidden`, whose leader names
/// an entry the app does not hold: its view service answers the
/// `RESOLVE_APP` of the entry `NOT_FOUND`, so sessiond sends no create, ends
/// the session and does not start the profile, one line each.
const OTHER_HIDDEN_REFUSED: [&str; 3] = [
    "an app leader (test.seraph.server leader) was not made",
    " ended: its leader was not made",
    "profile other-hidden not started, code=",
];

/// What sessiond logs once it has started a boot session, after the
/// session's number and `of profile <name>`.
const STARTED_AT_BOOT: &str = " started at boot";

/// The services layer's profiles whose sessions sessiond starts at boot, one
/// line each ([`STARTED_AT_BOOT`]): the ones whose file says `start = boot`
/// and which sessiond takes and starts (`bound-boot` and `restart-unbounded`
/// it refuses, and `other-hidden` it cannot start
/// ([`OTHER_HIDDEN_REFUSED`])).
const BOOT_PROFILES: [&str; 7] = [
    "echo-server",
    "required",
    "dependent",
    "server",
    "app-server",
    "revoke-server",
    "owner-server",
];

/// What sessiond logs once it has loaded its profiles and the owner registry
/// and started its threads: the last line of its start. Its boot thread,
/// started before it, may log a boot session's start ahead of it.
const LOAD_DONE: &str = "serving sessions of ";

/// The refusals sessiond logs at its start, which the profiles phase checks.
const LOAD_REFUSALS: [&str; 6] = [
    "/system/config/profiles/bound-boot.profile refused against image policy",
    "/system/config/profiles/restart-unbounded.profile refused at line",
    "/system/config/profiles/memory-unbounded.profile refused: its view service needs a finite \
     memory_max",
    "/system/config/grants/server.grants refused at line 4",
    "/system/config/grants/bound-boot.grants refused: no profile bound-boot was taken",
    "/system/config/profiles/unadmitted.profile refused: it uses app-server:echo, which no profile \
     taken serves it",
];

/// How long the profiles phase waits for sessiond to have started its boot
/// sessions.
const BOOT_WAIT: Duration = Duration::from_secs(30);

/// How often the profiles phase reads logd's history while it waits for
/// sessiond's start.
const LOAD_POLL: Duration = Duration::from_millis(10);

/// How often the profiles phase reads logd's history while it waits for the
/// boot sessions.
const BOOT_POLL: Duration = Duration::from_millis(100);

/// Whether `bytes` holds `text`.
fn holds(bytes: &[u8], text: &str) -> bool
{
    bytes.windows(text.len()).any(|w| w == text.as_bytes())
}

/// Whether the entry `bytes` is one sessiond logs of a boot profile, started
/// or not, which its boot thread may log before sessiond's start is done.
fn of_boot_profile(bytes: &[u8]) -> bool
{
    holds(bytes, STARTED_AT_BOOT) || OTHER_HIDDEN_REFUSED.iter().any(|text| holds(bytes, text))
}

/// One entry of logd's history as the profiles phase reads it.
struct Logged
{
    /// The entry's logd-wide sequence number.
    seq: u64,
    /// The serial of the slot the entry is of.
    serial: u64,
    /// The entry's bytes.
    bytes: Vec<u8>,
}

/// logd's whole history, oldest first, read across every `QUERY_HISTORY`
/// page. logd drops only a slot's oldest entry, and only once the slot holds
/// its per-slot bound, so a slot that drops an entry before or while this
/// read walks it shows at least that many entries in the read: the entries
/// it held when the walk reached it, and those it took after.
fn history_up(query: u64) -> Vec<Logged>
{
    use ipc::log_query::{
        HistoryEntries, HistoryRequest, QUERY_OK, Walk, reply_more, reply_status,
    };
    let mut history = Vec::new();
    let mut req = HistoryRequest {
        badge: None,
        walk: Walk::Up { from: 0, epoch: 0 },
        least: None,
    };
    loop
    {
        let reply = super::procmgr::logd_query_call(query, &req.message());
        assert_eq!(
            reply_status(reply.label),
            QUERY_OK,
            "sessiond_profiles: logd refused a history page"
        );
        for entry in HistoryEntries::new(&reply)
        {
            req.walk = Walk::Up {
                from: entry.seq.saturating_add(1),
                epoch: 0,
            };
            history.push(Logged {
                seq: entry.seq,
                serial: entry.serial,
                bytes: entry.bytes.to_vec(),
            });
        }
        if !reply_more(reply.label)
        {
            return history;
        }
    }
}

/// Read logd's history ([`history_up`]) until `done` accepts it, every
/// `poll`; `phase` fails with `what` once the phase has run [`BOOT_WAIT`]
/// since `started`.
fn read_history_until(
    query: u64,
    started: std::time::Instant,
    poll: Duration,
    phase: &str,
    what: &str,
    done: impl Fn(&[Logged]) -> bool,
) -> Vec<Logged>
{
    loop
    {
        let history = history_up(query);
        if done(&history)
        {
            return history;
        }
        assert!(
            started.elapsed() < BOOT_WAIT,
            "{phase}: {what} in {BOOT_WAIT:?}"
        );
        std::thread::sleep(poll);
    }
}

/// Fail `phase` unless one of `entries`, sessiond's in logd's history,
/// holds `text`.
fn assert_logged(entries: &[&Logged], text: &str, phase: &str)
{
    assert!(
        entries.iter().any(|entry| holds(&entry.bytes, text)),
        "{phase}: sessiond's log holds no {text:?}"
    );
}

/// The services layer's profiles as sessiond loaded and started them, from
/// its log:
///
/// - each of the two refusals of profile validation: `bound-boot`, which
///   starts at boot and which image policy binds to an interface, and
///   `restart-unbounded`, a restart limit with no backoff;
/// - the refusal of `memory-unbounded` at load: a `services_share` with no
///   finite `memory_max` above it, which leaves the session's view service
///   bounded by nothing below the session's own;
/// - the refusals of two image grants files: `server`'s, whose lines are
///   out of order, and `bound-boot`'s, of a profile sessiond did not take;
/// - the owner of `operator` derived from the profile, whatever the owner
///   registry holds ([`image_owner_derived`]);
/// - `required`'s image grants, which sessiond took, taken by its session's
///   view service at the digest sessiond passed it;
/// - `required` started at boot before `dependent`, which requires it,
///   though its name sorts after and so its file is read after.
///
/// logd retains a sender's newest entries only, at least
/// [`PER_SLOT_HISTORY_MIN`] of them. The phase reads sessiond's start (the
/// first four items) once sessiond has logged its last line ([`LOAD_DONE`]),
/// and nothing orders that read before the lines of the boot profiles, one for
/// each started ([`BOOT_PROFILES`]) and three for the one that is not
/// ([`OTHER_HIDDEN_REFUSED`]), so sessiond's start and those lines together
/// must stay below the bound. The phase fails on every boot, with the count
/// and the bound, when they reach it, and when the read shows sessiond's slot
/// at the bound, where logd may have dropped its oldest line; a line missing from a
/// slot below the bound was never logged. The boot sessions it reads from a
/// later read.
fn profiles_phase(caps: &Caps)
{
    let phase = "sessiond_profiles";
    assert_ne!(caps.logd_query, 0, "{phase}: no logd.query seed");
    let started = std::time::Instant::now();
    let load = read_history_until(
        caps.logd_query,
        started,
        LOAD_POLL,
        phase,
        "sessiond did not finish its start",
        |history| history.iter().any(|entry| holds(&entry.bytes, LOAD_DONE)),
    );
    // Oldest first: the last match is the line of sessiond's last start.
    let Some(done) = load
        .iter()
        .rev()
        .find(|entry| holds(&entry.bytes, LOAD_DONE))
    else
    {
        panic!("{phase}: the read taken once it held {LOAD_DONE:?} holds none");
    };
    let sessiond: Vec<&Logged> = load
        .iter()
        .filter(|entry| entry.serial == done.serial)
        .collect();
    let held = sessiond.len();
    assert!(
        held < PER_SLOT_HISTORY_MIN,
        "{phase}: logd's history holds {held} of sessiond's entries, and logd retains a \
         sender's newest {PER_SLOT_HISTORY_MIN} at its per-slot bound's floor (512 MiB of RAM \
         or less), so it may have dropped the oldest lines of sessiond's start"
    );
    let start = sessiond
        .iter()
        .filter(|entry| entry.seq <= done.seq && !of_boot_profile(&entry.bytes))
        .count();
    let boot = BOOT_PROFILES
        .len()
        .saturating_add(OTHER_HIDDEN_REFUSED.len());
    assert!(
        start.saturating_add(boot) < PER_SLOT_HISTORY_MIN,
        "{phase}: sessiond's start holds {start} lines and its boot profiles log {boot}, which \
         reach the {PER_SLOT_HISTORY_MIN} entries logd retains of a sender at its per-slot bound's floor \
         (512 MiB of RAM or less): a read after the boot profiles' lines may find the oldest \
         lines of the start dropped"
    );
    for refusal in LOAD_REFUSALS
    {
        assert_logged(&sessiond, refusal, phase);
    }
    image_owner_derived(&sessiond, phase);
    let boot = read_history_until(
        caps.logd_query,
        started,
        BOOT_POLL,
        phase,
        "sessiond did not start every boot session, refuse other-hidden's start, or take required's \
         and app-server's image grants,",
        |history| {
            let seen = |text: &str| history.iter().any(|entry| holds(&entry.bytes, text));
            BOOT_PROFILES
                .iter()
                .all(|name| seen(&format!("of profile {name}{STARTED_AT_BOOT}")))
                && seen(REQUIRED_GRANTS_TAKEN)
                && seen(APP_SERVER_GRANTS_TAKEN)
                && OTHER_HIDDEN_REFUSED.iter().all(|text| seen(text))
        },
    );
    let first = |name: &str| {
        let text = format!("of profile {name}{STARTED_AT_BOOT}");
        boot.iter().position(|entry| holds(&entry.bytes, &text))
    };
    let required = first("required");
    let dependent = first("dependent");
    assert!(
        dependent > required,
        "{phase}: profile dependent started before the profile it requires"
    );
}

/// The owner of the image profile `operator`, as sessiond logged it at its
/// load among `entries`, its own: derived by svctest from the pin of the
/// root that verified the profile's file and the profile's name. The owner
/// registry holds no image profile's owner: an image whose build wrote the
/// test statement holds the build's registry
/// (`svctest_fixtures::statements::REGISTRY_RECORDS`), of four records and one
/// damaged record, which sessiond logged read; any other holds none, and
/// sessiond logged it absent.
fn image_owner_derived(entries: &[&Logged], phase: &str)
{
    use sessiond_owners::{Label, OwnerId, PATH};
    use std::os::seraph::{VerifiedRole, namespace_lookup_file, read_verified, root_dir_cap};
    use svctest_fixtures::statements::CONFIG_DIR;
    let statement = std::fs::metadata(format!("{CONFIG_DIR}/index")).is_ok();
    let registry = std::fs::metadata(PATH);
    let read = if statement
    {
        assert!(
            registry.is_ok(),
            "{phase}: no owner registry is at {PATH} beside the test statement"
        );
        "owner registry read, records=4 damaged=1"
    }
    else
    {
        assert!(
            registry.is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound),
            "{phase}: an owner registry is present at {PATH}"
        );
        "owner registry absent"
    };
    assert_logged(entries, read, phase);
    let path = "/system/config/profiles/operator.profile";
    let (cap, size) = namespace_lookup_file(root_dir_cap(), path)
        .unwrap_or_else(|e| panic!("{phase}: look up {path}: {e:?}"));
    let verified = read_verified(cap, size, path, VerifiedRole::Configuration)
        .unwrap_or_else(|e| panic!("{phase}: verified read of {path}: {e:?}"));
    let label = Label::new(OPERATOR_PROFILE).unwrap();
    let hex = OwnerId::of_image_profile(verified.root_pin(), &label).hex();
    // sessiond reports each owner as `<profile>=<owner>` among several on a
    // line (`sessiond_owners::owner_lines`).
    let line = format!("operator={}", std::str::from_utf8(&hex).unwrap());
    assert_logged(entries, &line, phase);
}

/// sessiond's operator SEND, which svctest's recipe seeds: sessiond is of
/// the default service set, which svctest requires staged
/// ([`super::fixtures`]), so a missing seed fails `phase`.
pub(super) fn operator(caps: &Caps, phase: &str) -> u64
{
    assert_ne!(
        caps.sessiond_operator, 0,
        "{phase}: no sessiond.operator seed: sessiond did not publish its operator SEND"
    );
    caps.sessiond_operator
}

/// sessiond's stop SEND, from svcmgr's `LIST_STOP_SOURCES` through the stop
/// authority; the caller deletes it.
pub(super) fn stop_send(caps: &Caps, phase: &str) -> u64
{
    let mut found = 0;
    for (name, _, send) in super::svcmgr::list_stop_sources(caps.stop_authority, phase)
    {
        if name == "sessiond" && found == 0
        {
            found = send;
        }
        else
        {
            let _ = syscall::cap_delete(send);
        }
    }
    assert_ne!(found, 0, "{phase}: svcmgr lists no stop SEND for sessiond");
    found
}

/// The number of candidates the first `LIST_CANDIDATES` page through
/// `send` holds. Allocates nothing, so a phase can poll it while memory is
/// critical.
pub(super) fn candidate_count(send: u64, phase: &str) -> u64
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let msg = IpcMessage::builder(stop_labels::LIST_CANDIDATES)
        .word(0, 0)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(send, &msg, ipc_buf) }
        .unwrap_or_else(|e| panic!("{phase}: LIST_CANDIDATES call failed: {e:?}"));
    assert_eq!(
        reply.label,
        stop_labels::SUCCESS,
        "{phase}: LIST_CANDIDATES through sessiond's stop SEND replied {:#x}",
        reply.label
    );
    reply.word(0)
}

/// Call `label` on `cap` with the data words `words` and the caps `caps`:
/// the reply's label and first data word. Its own frame holds the message.
#[inline(never)]
fn call(cap: u64, label: u64, words: &[u64], caps: &[u64], phase: &str) -> (u64, u64)
{
    let mut builder = IpcMessage::builder(label).words(0, words);
    for &held in caps
    {
        builder = builder.cap(held);
    }
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(cap, &builder.build(), ipc_buf) }
        .unwrap_or_else(|e| panic!("{phase}: call of label {label} failed: {e:?}"));
    (reply.label, reply.word(0))
}

/// Call `OPEN_SESSION` on `cap` with the data words `words` and the relay
/// `relay`: the reply's label and its first two data words, the key and the
/// profile opened on `SUCCESS`. Its own frame holds the message.
#[inline(never)]
fn open_call(cap: u64, words: &[u64], relay: u64, phase: &str) -> (u64, u64, u64)
{
    let msg = IpcMessage::builder(sl::OPEN_SESSION)
        .words(0, words)
        .cap(relay)
        .build();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(cap, &msg, ipc_buf) }
        .unwrap_or_else(|e| panic!("{phase}: OPEN_SESSION failed: {e:?}"));
    (reply.label, reply.word(0), reply.word(1))
}

/// Call `label` on `cap` with the data words `words` and the caps `caps`, a
/// request sessiond's gate refuses: fails `phase` unless the reply is
/// `REQUEST_REFUSED` with `reason` and no cap. The gate deletes `caps`. Its
/// own frame holds the message.
#[inline(never)]
fn expect_refused(
    cap: u64,
    label: u64,
    words: &[u64],
    caps: &[u64],
    reason: Refusal,
    what: &str,
    phase: &str,
)
{
    let mut builder = IpcMessage::builder(label).words(0, words);
    for &held in caps
    {
        builder = builder.cap(held);
    }
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(cap, &builder.build(), ipc_buf) }
        .unwrap_or_else(|e| panic!("{phase}: call of label {label} failed: {e:?}"));
    assert_eq!(
        (reply.label, refusal_of(&reply)),
        (REQUEST_REFUSED, Some(reason)),
        "{phase}: {what} (label {label}) replied {:#x} with data[0] {}",
        reply.label,
        reply.word(0)
    );
    assert!(
        reply.caps().is_empty(),
        "{phase}: the refusal of {what} (label {label}) carried a cap"
    );
}

/// The nonce svctest is registered with sessiond under, registering an end
/// queue with procmgr, and the interface with sessiond, on the first call.
fn nonce(operator: u64, phase: &str) -> u64
{
    let nonce = NONCE.load(Ordering::Relaxed);
    if nonce != 0
    {
        return nonce;
    }
    if END_QUEUE.load(Ordering::Relaxed) == 0
    {
        let queue = std::os::seraph::object_slab_retype(
            std::os::seraph::event_queue_retype_bytes(1, 0),
            |slab| syscall::event_queue_create(slab, 1).ok(),
        )
        .unwrap_or_else(|| panic!("{phase}: end queue creation failed"));
        let post = syscall::cap_derive(queue, syscall::RIGHTS_EQ_POST)
            .unwrap_or_else(|e| panic!("{phase}: POST derivation failed: {e}"));
        let (label, _) = call(
            std::os::seraph::startup_info().procmgr_endpoint,
            procmgr_labels::REGISTER_END_QUEUE,
            &[0],
            &[post],
            phase,
        );
        assert_eq!(
            label,
            procmgr_errors::SUCCESS,
            "{phase}: REGISTER_END_QUEUE replied {label:#x}"
        );
        END_QUEUE.store(queue, Ordering::Relaxed);
    }
    let queue = END_QUEUE.load(Ordering::Relaxed);
    let register = |nonce: u64| {
        let recv = syscall::cap_derive(queue, syscall::RIGHTS_EQ_RECV)
            .unwrap_or_else(|e| panic!("{phase}: RECV derivation failed: {e}"));
        call(operator, sl::REGISTER_INTERFACE, &[nonce], &[recv], phase).0
    };
    let nonce = fresh_nonce(phase);
    let label = register(nonce);
    assert_eq!(
        label,
        sl::SUCCESS,
        "{phase}: REGISTER_INTERFACE replied {label:#x}"
    );
    let label = register(nonce);
    assert_eq!(
        label,
        sl::INVALID_ARGUMENT,
        "{phase}: a second REGISTER_INTERFACE under one nonce replied {label:#x}"
    );
    NONCE.store(nonce, Ordering::Relaxed);
    nonce
}

/// Forget the interface svctest registered, so the next open registers it
/// again: a restarted sessiond knows no nonce an earlier instance took, and
/// answers it `UNKNOWN_INTERFACE`.
pub(super) fn forget_interface()
{
    NONCE.store(0, Ordering::Relaxed);
}

/// A nonzero random nonce.
fn fresh_nonce(phase: &str) -> u64
{
    loop
    {
        let nonce =
            syscall::random_u64().unwrap_or_else(|e| panic!("{phase}: random_u64 failed: {e}"));
        if nonce != 0
        {
            return nonce;
        }
    }
}

/// `OPEN_SESSION`'s data words for an open of `profile` by the interface
/// registered under `nonce` (`sessiond_labels::pack_open`).
fn open_words(nonce: u64, profile: &[u8]) -> Vec<u64>
{
    let (words, count) = sl::pack_open(nonce, profile)
        .unwrap_or_else(|| panic!("a profile name of {} bytes does not pack", profile.len()));
    words.get(..count).unwrap_or_default().to_vec()
}

/// `OPEN_SESSION` of `profile` under `nonce` with a relay of its own: the
/// reply's label. A refused open hands no stream over, so the relay's end is
/// let go at once.
fn open_label(operator: u64, nonce: u64, profile: &[u8], phase: &str) -> u64
{
    let stray = SessionStdio::new().unwrap_or_else(|e| panic!("{phase}: SessionStdio::new: {e}"));
    let relay = stray
        .relay()
        .unwrap_or_else(|e| panic!("{phase}: relay derivation: {e}"));
    let (label, _) = call(
        operator,
        sl::OPEN_SESSION,
        &open_words(nonce, profile),
        &[relay],
        phase,
    );
    stray.refused();
    label
}

/// A session svctest opened and started, and its leader's streams.
pub(super) struct Session
{
    pub(super) key: u64,
    streams: SessionStdio,
    stdin: ChildStdin,
    stdout: ChildStdout,
    _stderr: ChildStderr,
    /// What the leader's stdout gave since the last [`Self::expect`] matched.
    seen: Vec<u8>,
    /// The profile `OPEN_SESSION` replied it opened: `sl::OPENED_ASKED`, or
    /// `sl::OPENED_RECOVERY` for the interface's recovery console.
    pub(super) opened: u64,
}

/// A session opened and handed its streams, its leader not yet started.
pub(super) struct Unstarted
{
    nonce: u64,
    key: u64,
    streams: SessionStdio,
    /// `OPEN_SESSION`'s `data[1]`, as [`Session::opened`].
    opened: u64,
}

impl Unstarted
{
    /// Open a session of the profile `profile` through the operator SEND
    /// `operator` and hand its streams over, without starting its leader;
    /// fails `phase` on any refusal.
    pub(super) fn open(operator: u64, profile: &[u8], phase: &str) -> Self
    {
        Self::open_under(operator, nonce(operator, phase), profile, phase)
    }

    /// [`Self::open`], for the interface registered under `nonce`; fails
    /// `phase` when sessiond opened another profile in place of `profile`.
    fn open_under(operator: u64, nonce: u64, profile: &[u8], phase: &str) -> Self
    {
        let unstarted = Self::try_open_under(operator, nonce, profile, phase).unwrap_or_else(
            |(label, code)| {
                panic!(
                    "{phase}: OPEN_SESSION of {:?} replied {label:#x} ({code})",
                    String::from_utf8_lossy(profile)
                )
            },
        );
        assert_eq!(
            unstarted.opened,
            sl::OPENED_ASKED,
            "{phase}: OPEN_SESSION of {:?} opened another profile",
            String::from_utf8_lossy(profile)
        );
        unstarted
    }

    /// [`Self::open_under`], an `OPEN_SESSION` refusal returned: its label
    /// and `data[0]`. A refused open hands no stream over.
    fn try_open_under(
        operator: u64,
        nonce: u64,
        profile: &[u8],
        phase: &str,
    ) -> Result<Self, (u64, u64)>
    {
        let mut streams =
            SessionStdio::new().unwrap_or_else(|e| panic!("{phase}: SessionStdio::new: {e}"));
        let relay = streams
            .relay()
            .unwrap_or_else(|e| panic!("{phase}: relay derivation: {e}"));
        let (label, key, opened) = open_call(operator, &open_words(nonce, profile), relay, phase);
        if label != sl::SUCCESS
        {
            return Err((label, key));
        }
        for direction in [
            procmgr_labels::PIPE_DIR_STDIN,
            procmgr_labels::PIPE_DIR_STDOUT,
            procmgr_labels::PIPE_DIR_STDERR,
        ]
        {
            let ring = streams
                .handoff(direction)
                .unwrap_or_else(|| panic!("{phase}: no stream caps for direction {direction}"));
            let words = [nonce, key, direction, streams.ring_capacity()];
            let (label, code) = call(operator, sl::SESSION_STDIO, &words, &ring, phase);
            assert_eq!(
                label,
                sl::SUCCESS,
                "{phase}: SESSION_STDIO({direction}) replied {label:#x} ({code})"
            );
        }
        Ok(Self {
            nonce,
            key,
            streams,
            opened,
        })
    }

    /// Start the session's leader through the operator SEND `operator`;
    /// fails `phase` on a refusal.
    pub(super) fn start(mut self, operator: u64, phase: &str) -> Session
    {
        let (label, code) = call(
            operator,
            sl::START_SESSION,
            &[self.nonce, self.key],
            &[],
            phase,
        );
        assert_eq!(
            label,
            sl::SUCCESS,
            "{phase}: START_SESSION replied {label:#x} ({code})"
        );
        let stdin = self.streams.take_stdin().expect("the leader's stdin end");
        let stdout = self.streams.take_stdout().expect("the leader's stdout end");
        let stderr = self.streams.take_stderr().expect("the leader's stderr end");
        Session {
            key: self.key,
            streams: self.streams,
            stdin,
            stdout,
            _stderr: stderr,
            seen: Vec::with_capacity(1024),
            opened: self.opened,
        }
    }
}

impl Session
{
    /// Open, hand over the streams of, and start a session of
    /// [`OPERATOR_PROFILE`] through the operator SEND `operator`; fails
    /// `phase` on any refusal.
    pub(super) fn open(operator: u64, phase: &str) -> Self
    {
        Self::open_profile(operator, OPERATOR_PROFILE, phase)
    }

    /// [`Self::open`], of the profile `profile`.
    pub(super) fn open_profile(operator: u64, profile: &[u8], phase: &str) -> Self
    {
        Self::open_under(operator, nonce(operator, phase), profile, phase)
    }

    /// [`Self::open_profile`], for the interface registered under `nonce`.
    fn open_under(operator: u64, nonce: u64, profile: &[u8], phase: &str) -> Self
    {
        Unstarted::open_under(operator, nonce, profile, phase).start(operator, phase)
    }

    /// [`Self::open`], an `OPEN_SESSION` refusal returned: its label and
    /// `data[0]`.
    pub(super) fn try_open(operator: u64, phase: &str) -> Result<Self, (u64, u64)>
    {
        Self::try_open_profile(operator, OPERATOR_PROFILE, phase)
    }

    /// [`Self::try_open`], of the profile `profile`.
    pub(super) fn try_open_profile(
        operator: u64,
        profile: &[u8],
        phase: &str,
    ) -> Result<Self, (u64, u64)>
    {
        Self::try_open_under(operator, nonce(operator, phase), profile, phase)
    }

    /// [`Self::open_under`], an `OPEN_SESSION` refusal returned: its label
    /// and `data[0]`. A refused open hands no stream over.
    fn try_open_under(
        operator: u64,
        nonce: u64,
        profile: &[u8],
        phase: &str,
    ) -> Result<Self, (u64, u64)>
    {
        Unstarted::try_open_under(operator, nonce, profile, phase)
            .map(|unstarted| unstarted.start(operator, phase))
    }

    /// End the session by its leader's `exit`, which must give status 0.
    pub(super) fn close(mut self, phase: &str)
    {
        self.send("exit", phase);
        let status = self.wait(phase);
        assert!(status.success(), "{phase}: the leader's exit gave {status}");
    }

    /// End the session by its leader's `exit`, or by whatever ended it
    /// first: the status its relay gives.
    pub(super) fn end(mut self, phase: &str) -> ExitStatus
    {
        let _ = self
            .stdin
            .write_all(b"exit\n")
            .and_then(|()| self.stdin.flush());
        self.wait(phase)
    }

    /// Write `line` and a newline to the leader's stdin.
    pub(super) fn send(&mut self, line: &str, phase: &str)
    {
        let written = self
            .stdin
            .write_all(line.as_bytes())
            .and_then(|()| self.stdin.write_all(b"\n"))
            .and_then(|()| self.stdin.flush());
        written.unwrap_or_else(|e| panic!("{phase}: write to the session's leader: {e}"));
    }

    /// Read the leader's stdout until it has given `text`, and drop what it
    /// gave up to it.
    pub(super) fn expect(&mut self, text: &str, phase: &str)
    {
        let needle = text.as_bytes();
        let mut buf = [0u8; 256];
        loop
        {
            if let Some(at) = self.seen.windows(needle.len()).position(|w| w == needle)
            {
                self.seen.drain(..at.saturating_add(needle.len()));
                return;
            }
            let n = self
                .stdout
                .read(&mut buf)
                .unwrap_or_else(|e| panic!("{phase}: read of the session's stdout: {e}"));
            assert_ne!(
                n,
                0,
                "{phase}: the session's stdout ended before {text:?}; it gave {:?}",
                String::from_utf8_lossy(&self.seen)
            );
            self.seen
                .extend_from_slice(buf.get(..n).unwrap_or_default());
        }
    }

    /// Read the leader's stdout until it has given `prefix`, and return the
    /// rest of that line.
    pub(super) fn line_after(&mut self, prefix: &str, phase: &str) -> String
    {
        self.expect(prefix, phase);
        let mut buf = [0u8; 256];
        loop
        {
            if let Some(end) = self.seen.iter().position(|&byte| byte == b'\n')
            {
                let line = String::from_utf8_lossy(self.seen.get(..end).unwrap_or_default())
                    .trim()
                    .to_owned();
                self.seen.drain(..=end);
                return line;
            }
            let n = self
                .stdout
                .read(&mut buf)
                .unwrap_or_else(|e| panic!("{phase}: read of the session's stdout: {e}"));
            assert_ne!(
                n, 0,
                "{phase}: the session's stdout ended within the line after {prefix:?}"
            );
            self.seen
                .extend_from_slice(buf.get(..n).unwrap_or_default());
        }
    }

    /// Wait for the leader's end through the relay.
    pub(super) fn wait(mut self, phase: &str) -> ExitStatus
    {
        self.streams
            .wait()
            .unwrap_or_else(|e| panic!("{phase}: the session's relay was not read: {e}"))
    }
}

/// sessiond's request gates, a session's life through the relay, and the
/// list and stop of its candidates through svcmgr's stop authority.
///
/// - Each endpoint's gate refuses, with `REQUEST_REFUSED`, its reason and no
///   cap: a label sessiond does not define, the service endpoint's labels
///   through sessiond's stop SEND, and the stop labels through the operator
///   SEND (each a label its endpoint does not serve: the stop SEND is on the
///   stop endpoint, whose table holds the stop labels alone); the operator
///   labels through the public `sessiond.deny`, the client kind without
///   `OPERATOR_AUTHORITY`, and `END_SESSIONS` and `RESUME_SESSIONS` through
///   it and through the operator SEND, neither carrying `SHUTDOWN_AUTHORITY`
///   (a missing right);
///   `REGISTER_INTERFACE` with a second data word, as a client of the
///   versioned protocol sent it (the word count); and `REGISTER_INTERFACE`
///   without its cap and `OPEN_SESSION` with a second one (the cap count).
/// - `OPEN_SESSION` under a nonce sessiond never registered replies
///   `UNKNOWN_INTERFACE`; a second `REGISTER_INTERFACE` under one nonce
///   replies `INVALID_ARGUMENT`.
/// - A cap of the wrong type or rights replies `INVALID_ARGUMENT`: a POST
///   cap as `REGISTER_INTERFACE`'s end queue, a RECV cap as
///   `OPEN_SESSION`'s relay, and a notification in `SESSION_STDIO`'s
///   memory slot, which also ends the session, so its relay is posted.
/// - A session opened and started runs its leader: it echoes a
///   line. The session is listed with `RANK_SESSION` under the key
///   `OPEN_SESSION` gave, and the job the leader runs
///   (`crashme oom-hold`) with `RANK_JOB`, under the path it was created
///   from and with at least the pages it holds. `STOP_CANDIDATE` of the job
///   leaves the leader answering; the leader's `exit` ends the session, whose
///   relay gives status 0, and its key is no candidate after.
/// - `STOP_CANDIDATE` of a second session's key ends it, and its relay
///   gives `EXIT_KILLED`.
/// - The stop endpoint answers `LIST_CANDIDATES` while a `REGISTER_INTERFACE`
///   on the service endpoint is held: under `HOLD_NONCE`, which the
///   services layer's recipe has sessiond hold until svctest posts the end
///   queue the request carries, so the stop reply comes while the held
///   request is unanswered.
/// - [`MANY_SESSIONS`] sessions, more than a fixed table of 16 held, run at
///   once, and each ends on its leader's exit.
/// - A leader finds by name, in its granted table, the two capabilities the
///   services layer's sessiond gives every leader, a Notification and an
///   `EventQueue` (`HOLD_NOTIFICATION_NAME`, `HOLD_QUEUE_NAME`), and its
///   view service's resolver (`viewd_labels::RESOLVER_NAME`), and holds no
///   creator endpoint.
/// - A session sessiond opened has a vfsd endpoint of its own: a copy of
///   its vfsd root (`HOLD_ROOTS`) serves vfsd's tree, and it, a node
///   reached through it, and the copies of its owner root, its view's root
///   and its resolver are dead once the session has ended ([`vfsd_roots`]).
/// - A session's view, as `HOLD_ROOTS` copies its root and its view
///   service's resolver, lists what its profile gives it, answers an entry
///   it does not hold not found, and refuses a request on the endpoint of
///   the other kind ([`session_view`]); a session of the `composed`
///   profile logs its sets' command-name clash and its refusal of the
///   composition set's row under another root ([`composition`]); a job at its session's jobs-node max leaves the
///   view service serving ([`jobs_max`]).
/// - A session of the `app-leader` profile is led by the fixtures set's
///   leader app, whose root is its view, which holds no `/system` and no
///   `/programs`; the leader finds the services layer's named capabilities
///   and its view service's resolver in its granted table, its bundle is the view's
///   app tree, which refuses the block of the app's file the store
///   changes, and its view service's resolver answers
///   `RESOLVE_APP` for the leader app and not found for an app or an entry
///   no set names ([`app_leader`]).
/// - A job of a session whose profile sets `administration = machine` and
///   whose image grants name `crashd.read` reads a core through it; one of a
///   session whose grants do not name it, or whose profile does not set it,
///   holds none ([`super::session_crash::crash_read`]).
/// - Server-session endpoints serve their clients each under a badge of its
///   own, and none to a session whose profile does not use them, and are
///   revoked at a client's end and at the server's last
///   ([`super::session_endpoints::server_endpoints`]).
/// - A server's leader started from its profile's hidden entry finds in its
///   view only what the profile's asks and its image grants allow, and
///   resolves its own app on a job badge it mints
///   ([`super::session_servers::server_view`]).
/// - A restart of a server whose profile keeps its endpoint originals
///   serves its clients' SENDs under their identities
///   ([`super::session_servers::keep_across_restart`]).
/// - A restart of a server whose profile renews its endpoint originals
///   revokes its clients' SENDs, and a client resolves a new one under a new
///   identity ([`super::session_servers::revoke_and_resolve`]).
fn sessiond_phase(caps: &Caps)
{
    let phase = "sessiond_operator";
    let operator = operator(caps, phase);
    let send = stop_send(caps, phase);
    bindings(caps, operator, phase);
    restart(send, phase);
    requires_restart(caps, send, phase);
    opt_out(operator, phase);
    private_image(caps.debug_authority, operator, send, phase);
    gates(operator, send, phase);
    cap_checks(operator, phase);
    held_stop(operator, send, phase);
    many_sessions(operator, phase);
    session_life(operator, send, phase);
    session_stop(operator, send, phase);
    named_caps(operator, phase);
    vfsd_roots(operator, phase);
    composition(caps, operator, phase);
    app_leader(operator, phase);
    super::session_crash::crash_read(operator, phase);
    jobs_max(operator, phase);
    super::session_endpoints::server_endpoints(operator, send, phase);
    super::session_servers::server_view(operator, phase);
    super::session_servers::keep_across_restart(operator, send, phase);
    super::session_servers::revoke_and_resolve(operator, send, phase);
    super::session_scratch::scratch_trees(operator, phase);
    let _ = syscall::cap_delete(send);
}

/// The opens image policy refuses `PROFILE_REFUSED`, each logged: of a
/// profile it binds to no interface, of one that starts at boot, of one
/// refused at load, and of one the image does not hold.
fn bindings(caps: &Caps, operator: u64, phase: &str)
{
    let nonce = nonce(operator, phase);
    for (profile, what) in [
        (
            &b"unbound"[..],
            "a profile image policy binds to no interface",
        ),
        (b"server", "a profile that starts at boot"),
        (b"bound-boot", "a profile refused at load"),
        (b"absent", "a profile the image does not hold"),
    ]
    {
        let got = open_label(operator, nonce, profile, phase);
        assert_eq!(
            got,
            sl::PROFILE_REFUSED,
            "{phase}: OPEN_SESSION of {what} replied {got:#x}"
        );
    }
    let logged = super::procmgr::logd_history(caps.logd_query, None)
        .iter()
        .any(|(_, bytes)| holds(bytes, "an open of profile \"unbound\" refused"));
    assert!(
        logged,
        "{phase}: sessiond logged no refused open of profile unbound"
    );
}

/// A stop of the server profile's session, as oomd's, spends its one
/// restart: the session starts again after its backoff, under a new key;
/// a stop of that one leaves it ended.
fn restart(send: u64, phase: &str)
{
    let server = |phase: &str| {
        super::svcmgr::list_candidates(send, phase)
            .into_iter()
            .find(|c| c.rank == stop_labels::rank_session(SERVER_RANK))
            .map(|c| c.key)
    };
    let first = server(phase).unwrap_or_else(|| panic!("{phase}: no session of profile server"));
    let label = super::svcmgr::stop_candidate(send, first);
    assert_eq!(
        label,
        stop_labels::SUCCESS,
        "{phase}: STOP_CANDIDATE(server) replied {label:#x}"
    );
    let started = std::time::Instant::now();
    let second = loop
    {
        if let Some(key) = server(phase).filter(|&key| key != first)
        {
            break key;
        }
        assert!(
            started.elapsed() < RESTART_WAIT,
            "{phase}: the server's session did not start again in {RESTART_WAIT:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let label = super::svcmgr::stop_candidate(send, second);
    assert_eq!(
        label,
        stop_labels::SUCCESS,
        "{phase}: STOP_CANDIDATE of the restarted server replied {label:#x}"
    );
    // Ten backoffs: a restart charged nothing would have started by now.
    std::thread::sleep(Duration::from_secs(1));
    assert_eq!(
        server(phase),
        None,
        "{phase}: the server's session started again past its restart limit"
    );
}

/// A stop of the `required` profile's boot session, then of the `dependent`
/// profile's, which requires it: dependent's restart falls due after its
/// 100 ms backoff, while required waits out its 2 s one, so dependent's start
/// waits, logged, until required's session has started again, and then
/// starts. Each restart is the profile's one.
fn requires_restart(caps: &Caps, send: u64, phase: &str)
{
    let session = |rank: u32| {
        super::svcmgr::list_candidates(send, phase)
            .into_iter()
            .find(|c| c.rank == stop_labels::rank_session(rank))
            .map(|c| c.key)
    };
    for (rank, profile) in [(REQUIRED_RANK, "required"), (DEPENDENT_RANK, "dependent")]
    {
        let key =
            session(rank).unwrap_or_else(|| panic!("{phase}: no session of profile {profile}"));
        let label = super::svcmgr::stop_candidate(send, key);
        assert_eq!(
            label,
            stop_labels::SUCCESS,
            "{phase}: STOP_CANDIDATE({profile}) replied {label:#x}"
        );
    }
    // The log is newest first, so the newest entry of a text is its first,
    // and a lower position a later entry. The wait ends on the log line of
    // dependent's start after its wait, which the boot thread writes once the
    // start is settled, so the session is listed by then too.
    let started = std::time::Instant::now();
    let (wait, required, dependent) = loop
    {
        let history = super::procmgr::logd_history(caps.logd_query, None);
        let newest = |text: &str| history.iter().position(|(_, bytes)| holds(bytes, text));
        let wait = newest("profile dependent not started: it waits for a profile it requires");
        let dependent = newest("of profile dependent started at boot");
        if let Some((wait, dependent)) = wait.zip(dependent).filter(|&(w, d)| d < w)
        {
            break (
                wait,
                newest("of profile required started at boot"),
                dependent,
            );
        }
        assert!(
            started.elapsed() < REQUIRES_WAIT,
            "{phase}: sessiond logged no wait of profile dependent's restart followed by its start in {REQUIRES_WAIT:?}"
        );
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(
        required.is_some_and(|required| dependent < required && required < wait),
        "{phase}: profile dependent started again before the profile it requires"
    );
    for (rank, profile) in [(REQUIRED_RANK, "required"), (DEPENDENT_RANK, "dependent")]
    {
        assert!(
            session(rank).is_some(),
            "{phase}: profile {profile} has no session after its restart"
        );
    }
}

/// A job of a session whose profile sets `debug_opt_out = no` is refused
/// `DECLARE_NO_DEBUG` and `DECLARE_NO_CORE` (`UNAUTHORIZED`); a job of an
/// operator session, whose profile allows the opt-out, is answered
/// `SUCCESS`.
fn opt_out(operator: u64, phase: &str)
{
    for (profile, answer) in [
        (&b"no-opt-out"[..], procmgr_errors::UNAUTHORIZED),
        (OPERATOR_PROFILE, procmgr_errors::SUCCESS),
    ]
    {
        let mut session = Session::open_profile(operator, profile, phase);
        session.expect(PROMPT, phase);
        session.send(&format!("{} declare", crashme_path()), phase);
        let line = session.line_after("declare: ", phase);
        assert_eq!(
            line,
            format!("no-debug={answer:#x} no-core={answer:#x}"),
            "{phase}: a job of profile {:?} was answered",
            String::from_utf8_lossy(profile)
        );
        session.expect(PROMPT, phase);
        session.send("exit", phase);
        let status = session.wait(phase);
        assert!(status.success(), "{phase}: the leader's exit gave {status}");
    }
}

/// A leader of a session whose profile sets `private_image = yes`, and a job
/// it starts, run a private copy of their image: a text write of a page each
/// has run, made through a debugger's attach, succeeds. The same write on a
/// leader of an operator session and on its job, which share the image
/// object's text, is refused `InvalidState`
/// (services/procmgr/README.md § Image Sharing). The private profile's rank in
/// image policy, `r`, places its session at `2^32 + r` among the stop
/// candidates and its job at `r`.
fn private_image(authority: u64, operator: u64, send: u64, phase: &str)
{
    assert_ne!(authority, 0, "{phase}: no debug-authority seed");
    let shared = Err(syscall_abi::SyscallError::InvalidState as i64);
    for (profile, wrote) in [(&b"private"[..], Ok(())), (OPERATOR_PROFILE, shared)]
    {
        let name = String::from_utf8_lossy(profile).into_owned();
        let before = super::swap::listed_badges(authority);
        let mut session = Session::open_profile(operator, profile, phase);
        session.expect(PROMPT, phase);
        // The leader, an app sessiond creates with no argv, is listed nameless.
        let leader = new_process(authority, &before, b"", phase);
        session.send("text", phase);
        let page = text_page(&session.line_after("text ", phase), phase);
        write_ran_page(
            authority,
            leader,
            page,
            wrote,
            &format!("the {name} leader"),
        );
        session.expect(PROMPT, phase);
        let before = super::swap::listed_badges(authority);
        session.send(&leader_path(), phase);
        session.expect(PROMPT, phase);
        let job = new_process(authority, &before, leader_path().as_bytes(), phase);
        if profile != OPERATOR_PROFILE
        {
            ranked(send, session.key, PRIVATE_RANK, phase);
        }
        session.send("text", phase);
        let page = text_page(&session.line_after("text ", phase), phase);
        write_ran_page(
            authority,
            job,
            page,
            wrote,
            &format!("the {name} leader's job"),
        );
        session.expect(PROMPT, phase);
        session.send("exit", phase);
        session.expect(PROMPT, phase);
        session.send("exit", phase);
        let status = session.wait(phase);
        assert!(status.success(), "{phase}: the leader's exit gave {status}");
    }
}

/// The session `key` is listed among the stop candidates at
/// `2^32 + rank`, and a job of a leader at `rank`.
fn ranked(send: u64, key: u64, rank: u32, phase: &str)
{
    let listed = super::svcmgr::list_candidates(send, phase);
    assert!(
        listed
            .iter()
            .any(|c| c.key == key && c.rank == (1u64 << 32) + u64::from(rank)),
        "{phase}: the session {key:#x} is not listed at 2^32 + {rank}: {listed:?}"
    );
    assert!(
        listed
            .iter()
            .any(|c| c.rank == u64::from(rank) && c.name == leader_path()),
        "{phase}: the session's job is not listed at {rank}: {listed:?}"
    );
}

/// The one process named `name` that `LIST_PROCESSES` lists and did not
/// in `before`.
fn new_process(authority: u64, before: &[u64], name: &[u8], phase: &str) -> u64
{
    let new: Vec<u64> = super::crash::badges_named(authority, name)
        .into_iter()
        .filter(|badge| !before.contains(badge))
        .collect();
    let [badge] = new[..]
    else
    {
        panic!(
            "{phase}: LIST_PROCESSES lists {new:#x?} as new processes named {:?}",
            String::from_utf8_lossy(name)
        );
    };
    badge
}

/// The address the leader's `text` command printed.
fn text_page(printed: &str, phase: &str) -> u64
{
    printed
        .strip_prefix("0x")
        .and_then(|hex| u64::from_str_radix(hex, 16).ok())
        .unwrap_or_else(|| panic!("{phase}: the leader's text command printed {printed:?}"))
}

/// Attach to `process` and write the bytes at `page`, a text page it ran,
/// back unchanged through the kernel's text route, which must give `wrote`:
/// `Ok` when its text is private, `InvalidState` when it is the image
/// object's.
fn write_ran_page(authority: u64, process: u64, page: u64, wrote: Result<(), i64>, what: &str)
{
    let threads = super::swap::attach(authority, process, what);
    let thread = threads.first().copied().unwrap_or_default();
    let mut saved = [0u8; 4];
    syscall::thread_read_mem(thread, page, &mut saved)
        .unwrap_or_else(|e| panic!("sessiond_operator: a read of {what}'s text gave {e}"));
    // SAFETY: the write lands in the attached process's address space, not
    // svctest's, and writes back the bytes read there.
    let got =
        unsafe { syscall::thread_write_mem(thread, page, &saved, syscall_abi::THREAD_MEM_TEXT) };
    super::swap::detach(authority, process, &threads, what);
    assert_eq!(
        got, wrote,
        "sessiond_operator: a text write of a page {what} ran"
    );
}

/// The gates' refusals by label and right, and the refusal of an open under
/// an unregistered nonce.
fn gates(operator: u64, send: u64, phase: &str)
{
    let deny = std::os::seraph::registry::lookup(ipc::published_names::SESSIOND_DENY)
        .unwrap_or_else(|| panic!("{phase}: sessiond.deny must resolve"));
    expect_refused(
        operator,
        0,
        &[],
        &[],
        Refusal::UnknownLabel,
        "a label sessiond does not define",
        phase,
    );
    for label in sl::SERVICE_LABELS
    {
        expect_refused(
            send,
            label,
            &[],
            &[],
            Refusal::UnknownLabel,
            "a service-endpoint label through the stop SEND",
            phase,
        );
    }
    for label in [sl::END_SESSIONS, sl::RESUME_SESSIONS]
    {
        expect_refused(
            operator,
            label,
            &[],
            &[],
            Refusal::MissingRight,
            "a shutdown label through the operator SEND",
            phase,
        );
    }
    for label in [
        sl::REGISTER_INTERFACE,
        sl::OPEN_SESSION,
        sl::SESSION_STDIO,
        sl::START_SESSION,
        sl::END_SESSIONS,
        sl::RESUME_SESSIONS,
        sl::HOLD_ROOTS,
    ]
    {
        expect_refused(
            deny,
            label,
            &[],
            &[],
            Refusal::MissingRight,
            "an operator label through sessiond.deny",
            phase,
        );
    }
    let _ = syscall::cap_delete(deny);
    for label in stop_labels::LABELS
    {
        expect_refused(
            operator,
            label,
            &[0],
            &[],
            Refusal::UnknownLabel,
            "a stop label through the operator SEND",
            phase,
        );
    }
    let got = open_label(operator, fresh_nonce(phase), OPERATOR_PROFILE, phase);
    assert_eq!(
        got,
        sl::UNKNOWN_INTERFACE,
        "{phase}: OPEN_SESSION under an unregistered nonce replied {got:#x}"
    );
}

/// `OPEN_SESSION`'s refusals by shape: a second cap, and no profile name.
fn open_shapes(operator: u64, nonce: u64, phase: &str)
{
    let queue = END_QUEUE.load(Ordering::Relaxed);
    let derive = |rights: u64| {
        syscall::cap_derive(queue, rights)
            .unwrap_or_else(|e| panic!("{phase}: derivation of rights {rights:#x} failed: {e}"))
    };
    expect_refused(
        operator,
        sl::OPEN_SESSION,
        &open_words(nonce, OPERATOR_PROFILE),
        &[
            derive(syscall::RIGHTS_EQ_POST),
            derive(syscall::RIGHTS_EQ_POST),
        ],
        Refusal::CapCount,
        "OPEN_SESSION with a second cap",
        phase,
    );
    expect_refused(
        operator,
        sl::OPEN_SESSION,
        &[nonce],
        &[derive(syscall::RIGHTS_EQ_POST)],
        Refusal::WordCount,
        "OPEN_SESSION with no profile name",
        phase,
    );
}

/// The gate's refusals by word and cap count, and the checks sessiond makes
/// of each cap an interface hands it: one of the wrong rights or type is
/// refused before sessiond keeps or forwards it.
fn cap_checks(operator: u64, phase: &str)
{
    let nonce = nonce(operator, phase);
    let queue = END_QUEUE.load(Ordering::Relaxed);
    let derive = |rights: u64| {
        syscall::cap_derive(queue, rights)
            .unwrap_or_else(|e| panic!("{phase}: derivation of rights {rights:#x} failed: {e}"))
    };
    expect_refused(
        operator,
        sl::REGISTER_INTERFACE,
        &[fresh_nonce(phase), 2],
        &[derive(syscall::RIGHTS_EQ_RECV)],
        Refusal::WordCount,
        "REGISTER_INTERFACE with a second data word",
        phase,
    );
    expect_refused(
        operator,
        sl::REGISTER_INTERFACE,
        &[fresh_nonce(phase)],
        &[],
        Refusal::CapCount,
        "REGISTER_INTERFACE without its cap",
        phase,
    );
    open_shapes(operator, nonce, phase);
    let (got, _) = call(
        operator,
        sl::REGISTER_INTERFACE,
        &[fresh_nonce(phase)],
        &[derive(syscall::RIGHTS_EQ_POST)],
        phase,
    );
    assert_eq!(
        got,
        sl::INVALID_ARGUMENT,
        "{phase}: REGISTER_INTERFACE with a POST cap replied {got:#x}"
    );
    let (got, _) = call(
        operator,
        sl::OPEN_SESSION,
        &open_words(nonce, OPERATOR_PROFILE),
        &[derive(syscall::RIGHTS_EQ_RECV)],
        phase,
    );
    assert_eq!(
        got,
        sl::INVALID_ARGUMENT,
        "{phase}: OPEN_SESSION with a RECV cap replied {got:#x}"
    );
    let mut streams =
        SessionStdio::new().unwrap_or_else(|e| panic!("{phase}: SessionStdio::new: {e}"));
    let relay = streams
        .relay()
        .unwrap_or_else(|e| panic!("{phase}: relay derivation: {e}"));
    let (label, key) = call(
        operator,
        sl::OPEN_SESSION,
        &open_words(nonce, OPERATOR_PROFILE),
        &[relay],
        phase,
    );
    assert_eq!(
        label,
        sl::SUCCESS,
        "{phase}: OPEN_SESSION replied {label:#x} ({key})"
    );
    let direction = procmgr_labels::PIPE_DIR_STDIN;
    let [memory, data, space] = streams
        .handoff(direction)
        .unwrap_or_else(|| panic!("{phase}: no stream caps for direction {direction}"));
    let words = [nonce, key, direction, streams.ring_capacity()];
    let (got, _) = call(
        operator,
        sl::SESSION_STDIO,
        &words,
        &[data, memory, space],
        phase,
    );
    assert_eq!(
        got,
        sl::INVALID_ARGUMENT,
        "{phase}: SESSION_STDIO with a notification as its memory cap replied {got:#x}"
    );
    // The refusal ended the session: its relay is posted.
    let _ = streams
        .wait()
        .unwrap_or_else(|e| panic!("{phase}: the refused session's relay was not read: {e}"));
}

/// The stop endpoint answers while a request on the service endpoint is held:
/// a `REGISTER_INTERFACE` under `HOLD_NONCE`, sent from a thread of its own,
/// which sessiond does not answer before svctest posts the end queue the
/// request carries. The `LIST_CANDIDATES` reply through the stop SEND comes
/// first; the post then lets the held registration finish.
fn held_stop(operator: u64, send: u64, phase: &'static str)
{
    let queue = std::os::seraph::object_slab_retype(
        std::os::seraph::event_queue_retype_bytes(1, 0),
        |slab| syscall::event_queue_create(slab, 1).ok(),
    )
    .unwrap_or_else(|| panic!("{phase}: held end queue creation failed"));
    let post = syscall::cap_derive(queue, syscall::RIGHTS_EQ_POST)
        .unwrap_or_else(|e| panic!("{phase}: POST derivation failed: {e}"));
    let recv = syscall::cap_derive(queue, syscall::RIGHTS_EQ_RECV)
        .unwrap_or_else(|e| panic!("{phase}: RECV derivation failed: {e}"));
    let held = std::thread::spawn(move || {
        let (label, _) = call(
            operator,
            sl::REGISTER_INTERFACE,
            &[sl::HOLD_NONCE],
            &[recv],
            phase,
        );
        HELD_ANSWERED.store(true, Ordering::Release);
        label
    });
    std::thread::sleep(HOLD_SETTLE);
    let _ = candidate_count(send, phase);
    assert!(
        !HELD_ANSWERED.load(Ordering::Acquire),
        "{phase}: sessiond answered the held registration before its end queue was posted"
    );
    syscall::event_post(post, 0).unwrap_or_else(|e| panic!("{phase}: held post failed: {e}"));
    let label = held
        .join()
        .unwrap_or_else(|_| panic!("{phase}: the held registration's thread panicked"));
    assert_eq!(
        label,
        sl::SUCCESS,
        "{phase}: the held REGISTER_INTERFACE replied {label:#x}"
    );
    let _ = syscall::cap_delete(post);
}

/// [`MANY_SESSIONS`] sessions open and run at once; each ends on its
/// leader's exit, with status 0.
fn many_sessions(operator: u64, phase: &str)
{
    let mut sessions = Vec::with_capacity(MANY_SESSIONS);
    for _ in 0..MANY_SESSIONS
    {
        let mut session = Session::open(operator, phase);
        session.expect(PROMPT, phase);
        sessions.push(session);
    }
    for mut session in sessions
    {
        session.send("exit", phase);
        let status = session.wait(phase);
        assert!(status.success(), "{phase}: a leader's exit gave {status}");
    }
}

/// A session's life: it runs, it and its job are listed, the job is stopped,
/// and the leader's exit ends it.
fn session_life(operator: u64, send: u64, phase: &str)
{
    // How long sessiond may take to end the session once its leader exits.
    const END_WAIT: Duration = Duration::from_secs(5);
    let mut session = Session::open(operator, phase);
    session.send(&format!("echo {ECHO_MARKER}"), phase);
    session.expect(ECHO_MARKER, phase);
    session.send(
        &format!("{} oom-hold {PHASE_JOB_PAGES}", crashme_path()),
        phase,
    );
    session.expect(&format!("holding {PHASE_JOB_PAGES}"), phase);
    let listed = super::svcmgr::list_candidates(send, phase);
    assert!(
        listed
            .iter()
            .any(|c| c.key == session.key && c.rank == stop_labels::RANK_SESSION),
        "{phase}: the session {:#x} is not listed: {listed:?}",
        session.key
    );
    let job = listed
        .iter()
        .find(|c| c.rank == stop_labels::RANK_JOB && c.name == crashme_path())
        .unwrap_or_else(|| panic!("{phase}: the session's job is not listed: {listed:?}"));
    assert!(
        job.pages >= PHASE_JOB_PAGES,
        "{phase}: the job lists {} pages, under the {PHASE_JOB_PAGES} it holds",
        job.pages
    );
    let label = super::svcmgr::stop_candidate(send, job.key);
    assert_eq!(
        label,
        stop_labels::SUCCESS,
        "{phase}: STOP_CANDIDATE(job) replied {label:#x}"
    );
    // The leader forwards a line to its job until it has seen the job end, and
    // prompts once it has.
    session.expect(PROMPT, phase);
    session.send(&format!("echo {ECHO_MARKER}"), phase);
    session.expect(ECHO_MARKER, phase);
    session.send("exit", phase);
    let key = session.key;
    let status = session.wait(phase);
    assert!(status.success(), "{phase}: the leader's exit gave {status}");
    // The relay carries the leader's exit before sessiond takes it off its
    // death queue, and until then the session is started, so a stop of its
    // key would end it: wait for sessiond to stop listing it.
    let exited = std::time::Instant::now();
    while super::svcmgr::list_candidates(send, phase)
        .iter()
        .any(|c| c.key == key)
    {
        assert!(
            exited.elapsed() < END_WAIT,
            "{phase}: sessiond still lists the session {key:#x} {END_WAIT:?} after its leader's exit"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let label = super::svcmgr::stop_candidate(send, key);
    assert_eq!(
        label,
        stop_labels::NO_CANDIDATE,
        "{phase}: STOP_CANDIDATE of the ended session replied {label:#x}"
    );
}

/// A leader finds the services layer's two named capabilities, each of its
/// kind, and its view service's resolver in its granted table, and holds no
/// creator endpoint.
fn named_caps(operator: u64, phase: &str)
{
    let mut session = Session::open(operator, phase);
    session.expect(PROMPT, phase);
    session.send(
        &format!(
            "caps {} {} {}",
            sl::HOLD_NOTIFICATION_NAME,
            sl::HOLD_QUEUE_NAME,
            ipc::viewd_labels::RESOLVER_NAME
        ),
        phase,
    );
    session.expect(
        &format!(
            "{}=notification {}=event-queue {}=endpoint creator=gone",
            sl::HOLD_NOTIFICATION_NAME,
            sl::HOLD_QUEUE_NAME,
            ipc::viewd_labels::RESOLVER_NAME
        ),
        phase,
    );
    session.send("exit", phase);
    let status = session.wait(phase);
    assert!(
        status.success(),
        "{phase}: the named-caps leader's exit gave {status}"
    );
}

/// How long the composition phase waits for the view service's notices in
/// logd's history. A test wait bound: the notices are logged before `INIT`
/// replies, so before the open does.
const NOTICE_WAIT: Duration = Duration::from_secs(5);

/// A session of the `composed` profile, whose sets are the image set and
/// both of the services layer's test sets, in that order. The fixtures set's
/// identity app and the composition set's twin both export the command name
/// `identity`: the view service logs it and lists it at `/commands` only
/// under the two qualified names. The composition set names the identity app
/// under another root pin: the view service logs that row refused, and the
/// fixtures set's root keeps the app. With the test statement staged, that
/// pin is the machine test root's, which the session's tree trusts, so the
/// row is refused as a second root; without it, the root is one the tree
/// does not trust, and the row is refused as untrusted. The view gives the app's store
/// directory `READ` and `EXEC` and its settings directory `WRITE`
/// ([`reached_with`]).
fn composition(caps: &Caps, operator: u64, phase: &str)
{
    use svctest_fixtures::apps::{COMMAND_TWIN_APP, IDENTITY_APP, IDENTITY_ENTRY, TestSet};

    assert_ne!(caps.logd_query, 0, "{phase}: no logd.query seed");
    let session = Session::open_profile(operator, b"composed", phase);
    let [_, _, view, _] = hold_roots(operator, session.key, phase);
    let notices = [
        format!(
            "command {IDENTITY_ENTRY} exported by two or more apps: listed only under their \
             qualified names"
        ),
        if std::fs::metadata(format!(
            "{}/index",
            svctest_fixtures::statements::CONFIG_DIR
        ))
        .is_ok()
        {
            format!(
                "{}: {IDENTITY_APP} under a second root refused",
                TestSet::Composition.set_path()
            )
        }
        else
        {
            format!(
                "{}: {IDENTITY_APP} refused: this session does not trust its root",
                TestSet::Composition.set_path()
            )
        },
    ];
    let started = std::time::Instant::now();
    while !notices.iter().all(|notice| {
        super::procmgr::logd_history(caps.logd_query, None)
            .iter()
            .any(|(_, bytes)| holds(bytes, notice))
    })
    {
        assert!(
            started.elapsed() < NOTICE_WAIT,
            "{phase}: logd's history holds not every one of {notices:?}"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let rights = u64::from(namespace_protocol::NamespaceRights::ALL.raw());
    let (commands, _, _) = crate::ipc_util::ns::ns_lookup(view, b"commands", rights, ipc_buf)
        .unwrap_or_else(|e| panic!("{phase}: NS_LOOKUP of commands on the view replied {e:#x}"));
    let listed = super::fs_ipc::listing(commands, ipc_buf);
    let _ = syscall::cap_delete(commands);
    for app in [IDENTITY_APP, COMMAND_TWIN_APP]
    {
        let qualified = format!("{app}:{IDENTITY_ENTRY}");
        assert!(
            listed.iter().any(|name| name == qualified.as_bytes()),
            "{phase}: /commands does not list {qualified}"
        );
    }
    assert!(
        !listed.iter().any(|name| name == IDENTITY_ENTRY.as_bytes()),
        "{phase}: /commands lists {IDENTITY_ENTRY}, which two apps export"
    );
    {
        use namespace_protocol::rights::{EXEC, READ, WRITE};
        reached_with(view, b"apps", IDENTITY_APP, READ | EXEC, phase);
        reached_with(view, b"settings", IDENTITY_APP, WRITE, phase);
    }
    let _ = syscall::cap_delete(view);
    session.close(phase);
}

/// A session of the `app-leader` profile, led by the hidden entry of the
/// fixtures set's leader app, which sessiond resolves on the session's view
/// service and creates from the set's row. The leader's root is its view: `/`
/// lists neither `system` nor `programs`, which an app's view never holds,
/// and a lookup of `/programs` answers not found. Its granted table holds the
/// services layer's two named capabilities and its view service's resolver; its
/// `CREATE_FROM_APP` carries no creator endpoint, so `caps` reports
/// `creator=gone`. Its bundle is the view's `/apps/<identifier>`: through it
/// the leader reads block 0 of the app's file whose block 1 the store
/// changes, and is refused that block `IO_ERROR`. The session's resolver answers
/// `RESOLVE_APP` of the leader app with its store directory, and an
/// identifier or an entry no set names `NOT_FOUND`. The session view serves
/// the app leader the storage its entry declares ([`own_storage`]).
fn app_leader(operator: u64, phase: &str)
{
    use svctest_fixtures::apps::{LEADER_APP, LEADER_ENTRY};

    let mut session = Session::open_profile(operator, b"app-leader", phase);
    session.expect(PROMPT, phase);
    // The directory is named by its entry name: the services layer's sources
    // name no install path of the programs layer.
    let programs = "programs";
    session.send("ls /", phase);
    let listed = session.line_after("ls /: ", phase);
    let names: Vec<&str> = listed.split(' ').collect();
    assert!(
        !names.contains(&"system") && !names.contains(&programs),
        "{phase}: the app leader's root lists {listed:?}"
    );
    session.send(&format!("look /{programs}"), phase);
    session.expect(&format!("look /{programs}: NotFound"), phase);
    session.send(
        &format!(
            "caps {} {} {}",
            sl::HOLD_NOTIFICATION_NAME,
            sl::HOLD_QUEUE_NAME,
            ipc::viewd_labels::RESOLVER_NAME
        ),
        phase,
    );
    // Read the line and compare it, so a wrong line fails the phase where
    // `expect` would wait on for text that never comes.
    let caps = session.line_after(&format!("{}=", sl::HOLD_NOTIFICATION_NAME), phase);
    assert_eq!(
        caps,
        format!(
            "notification {}=event-queue {}=endpoint creator=gone",
            sl::HOLD_QUEUE_NAME,
            ipc::viewd_labels::RESOLVER_NAME
        ),
        "{phase}: the app leader's caps"
    );
    bundle_reads(&mut session, phase);
    own_storage(&mut session, phase);
    let [_, _, view, resolver] = hold_roots(operator, session.key, phase);
    let _ = syscall::cap_delete(view);
    for (identifier, entry, wanted) in [
        (LEADER_APP, LEADER_ENTRY, ipc::viewd_errors::SUCCESS),
        (
            "test.seraph.absent",
            LEADER_ENTRY,
            ipc::viewd_errors::NOT_FOUND,
        ),
        (LEADER_APP, "absent", ipc::viewd_errors::NOT_FOUND),
    ]
    {
        let msg = ipc::viewd_labels::resolve_app_message(identifier.as_bytes(), entry.as_bytes())
            .unwrap_or_else(|| panic!("{phase}: no RESOLVE_APP of {identifier} {entry}"));
        let ipc_buf = std::os::seraph::current_ipc_buf();
        // SAFETY: ipc_buf is the registered IPC buffer.
        let reply = unsafe { ipc::ipc_call(resolver, &msg, ipc_buf) }
            .unwrap_or_else(|e| panic!("{phase}: RESOLVE_APP of {identifier} {entry}: {e:?}"));
        let caps = reply.caps().len();
        for &cap in reply.caps()
        {
            let _ = syscall::cap_delete(cap);
        }
        assert_eq!(
            reply.label, wanted,
            "{phase}: RESOLVE_APP of {identifier} {entry} replied {:#x}",
            reply.label
        );
        assert_eq!(
            caps,
            usize::from(wanted == ipc::viewd_errors::SUCCESS),
            "{phase}: RESOLVE_APP of {identifier} {entry} carried {caps} capabilities"
        );
    }
    let _ = syscall::cap_delete(resolver);
    session.send("exit", phase);
    let status = session.wait(phase);
    assert!(
        status.success(),
        "{phase}: the app leader's exit gave {status}"
    );
}

/// The app leader of `session` reads through its bundle, the view's app tree
/// whose blocks the view service checks against the seal: block 0 of the
/// leader app's changed file is read, and the block its store changes is
/// refused `IO_ERROR`. Apart from [`app_leader`], whose frame it would
/// widen past the stack-frame bound.
#[inline(never)]
fn bundle_reads(session: &mut Session, phase: &str)
{
    use svctest_fixtures::apps::{LEADER_CHANGED_BLOCK, LEADER_CHANGED_FILE};

    let block = LEADER_CHANGED_BLOCK;
    session.send(&format!("bundle {LEADER_CHANGED_FILE} {block}"), phase);
    let reads = session.line_after(&format!("bundle {LEADER_CHANGED_FILE}: "), phase);
    assert_eq!(
        reads,
        format!(
            "block 0 read, block {block} refused {:#x}",
            ipc::fs_errors::IO_ERROR
        ),
        "{phase}: the app leader's reads through its bundle"
    );
}

/// The app leader of `session`, whose entry declares `storage` and
/// `settings`, holds them in the session view: `/self` lists its bundle,
/// settings, state and cache; `/containers/<identifier>` its state and
/// cache, the same directories, so a file written through `/self/state`
/// reads back through the container; and `/groups` the group its app names.
/// Apart from [`app_leader`], whose frame it would widen past the
/// stack-frame bound.
#[inline(never)]
fn own_storage(session: &mut Session, phase: &str)
{
    use svctest_fixtures::apps::{LEADER_APP, LEADER_GROUP};

    let container = format!("/containers/{LEADER_APP}");
    for (dir, wanted) in [
        ("/self", "bundle cache settings state".to_string()),
        (container.as_str(), "cache state".to_string()),
        ("/groups", LEADER_GROUP.to_string()),
    ]
    {
        session.send(&format!("ls {dir}"), phase);
        let listed = session.line_after(&format!("ls {dir}: "), phase);
        assert_eq!(listed, wanted, "{phase}: the app leader's {dir} lists");
    }
    let probe = "/self/state/probe";
    let through = format!("{container}/state/probe");
    session.send(&format!("write {probe} own"), phase);
    session.expect(&format!("wrote {probe}"), phase);
    session.send(&format!("read {through}"), phase);
    let read = session.line_after(&format!("read {through} "), phase);
    assert_eq!(read, "own", "{phase}: {through} reads the leader's {probe}");
    session.send(&format!("rm {probe}"), phase);
    session.expect(&format!("removed {probe}"), phase);
}

/// The view of root `view` gives `/<dir>/<name>` the rights `wanted`: a
/// lookup asking for them alone is answered. A walk narrows each step by
/// its parent's rights, so a directory of the view that carries fewer than
/// its entries refuses it `PermissionDenied`.
fn reached_with(view: u64, dir: &[u8], name: &str, wanted: u32, phase: &str)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let all = u64::from(namespace_protocol::NamespaceRights::ALL.raw());
    let shown = String::from_utf8_lossy(dir);
    let (parent, _, _) = crate::ipc_util::ns::ns_lookup(view, dir, all, ipc_buf)
        .unwrap_or_else(|e| panic!("{phase}: NS_LOOKUP of {shown} on the view replied {e:#x}"));
    let reached =
        crate::ipc_util::ns::ns_lookup(parent, name.as_bytes(), u64::from(wanted), ipc_buf);
    let _ = syscall::cap_delete(parent);
    let (entry, _, _) = reached.unwrap_or_else(|e| {
        panic!("{phase}: NS_LOOKUP of /{shown}/{name} for rights {wanted:#x} replied {e:#x}")
    });
    let _ = syscall::cap_delete(entry);
}

/// A job at its session's jobs-node max: a session of the `jobs-max` profile,
/// whose jobs node holds 16 MiB, runs `crashme oom-hold` of 32 MiB, which
/// reaches the max and dies (a fault at a budget node's max is the process's
/// own limit, which crashd does not hold). The leader still answers, and the
/// view service, charged to the services node, still serves the session's
/// view.
fn jobs_max(operator: u64, phase: &str)
{
    /// Pages of 4 KiB past the profile's 16 MiB jobs node.
    const PAST_THE_MAX: u64 = 8192;

    let mut session = Session::open_profile(operator, b"jobs-max", phase);
    let [_, _, view, _] = hold_roots(operator, session.key, phase);
    session.expect(PROMPT, phase);
    session.send(
        &format!("{} oom-hold {PAST_THE_MAX}", crashme_path()),
        phase,
    );
    // The leader prompts again once the job has ended; a job that held its
    // pages would print its holding line and never end.
    session.expect(PROMPT, phase);
    session.send(&format!("echo {ECHO_MARKER}"), phase);
    session.expect(ECHO_MARKER, phase);
    assert!(
        serves_a_directory(view),
        "{phase}: the view service does not serve the view once a job reached the jobs node's max"
    );
    let _ = syscall::cap_delete(view);
    session.close(phase);
}

/// A session stopped through the stop SEND: its relay gives `EXIT_KILLED`.
fn session_stop(operator: u64, send: u64, phase: &str)
{
    let mut stopped = Session::open(operator, phase);
    stopped.send(&format!("echo {ECHO_MARKER}"), phase);
    stopped.expect(ECHO_MARKER, phase);
    let label = super::svcmgr::stop_candidate(send, stopped.key);
    assert_eq!(
        label,
        stop_labels::SUCCESS,
        "{phase}: STOP_CANDIDATE(session) replied {label:#x}"
    );
    let status = stopped.wait(phase);
    assert_eq!(
        status.code().and_then(|c| u64::try_from(c).ok()),
        Some(EXIT_KILLED),
        "{phase}: the stopped session's relay gave {status}"
    );
}

/// How long a step waits for a session's capabilities to die after its
/// leader's end, which sessiond acts on once procmgr has posted it.
pub(super) const ROOT_DEATH_WAIT: Duration = Duration::from_secs(5);

/// How long a step waits for vfsd's owners notice to reach sessiond.
const OWNERS_WAIT: Duration = Duration::from_secs(10);

/// The interval at which a step looks again for what it waits for.
pub(super) const POLL: Duration = Duration::from_millis(10);

/// Whether `cap` is served: a call of `NS_STAT` on it is answered with a
/// directory's attributes.
pub(super) fn serves_a_directory(cap: u64) -> bool
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    crate::ipc_util::ns::ns_stat(cap, ipc_buf).is_ok_and(|(_, _, kind)| kind == 1)
}

/// The capabilities `HOLD_ROOTS` copies of the running session `key`: its
/// vfsd root, its owner root, the root of its view and its view service's
/// resolver.
pub(super) fn hold_roots(operator: u64, key: u64, phase: &str) -> [u64; 4]
{
    let held = held_roots(operator, key, phase);
    <[u64; 4]>::try_from(held.as_slice()).unwrap_or_else(|_| {
        panic!(
            "{phase}: HOLD_ROOTS carried {} capabilities, not 4",
            held.len()
        )
    })
}

/// The root of the view of the running session `key`, whose profile keeps
/// its owner's storage in memory (`persist = none`): the second of the
/// three capabilities `HOLD_ROOTS` copies of such a session, after its vfsd
/// root and before its resolver, which are deleted.
pub(super) fn view_root(operator: u64, key: u64, phase: &str) -> u64
{
    let held = held_roots(operator, key, phase);
    let &[vfsd_root, view_root, resolver] = held.as_slice()
    else
    {
        panic!(
            "{phase}: HOLD_ROOTS of a session without owner storage carried {} capabilities, not 3",
            held.len()
        );
    };
    let _ = syscall::cap_delete(vfsd_root);
    let _ = syscall::cap_delete(resolver);
    view_root
}

/// The capabilities `HOLD_ROOTS` copies of the running session `key`, in
/// order.
fn held_roots(operator: u64, key: u64, phase: &str) -> Vec<u64>
{
    let nonce = nonce(operator, phase);
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let msg = IpcMessage::builder(sl::HOLD_ROOTS)
        .word(0, nonce)
        .word(1, key)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(operator, &msg, ipc_buf) }
        .unwrap_or_else(|e| panic!("{phase}: HOLD_ROOTS failed: {e:?}"));
    assert_eq!(
        reply.label,
        sl::SUCCESS,
        "{phase}: HOLD_ROOTS replied {:#x}",
        reply.label
    );
    reply.caps().to_vec()
}

/// Whether `cap` is answered at all: a call of `NS_STAT` on it returns,
/// whatever its reply.
pub(super) fn answers(cap: u64) -> bool
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the registered IPC buffer.
    unsafe { ipc::ipc_call(cap, &IpcMessage::new(ipc::ns_labels::NS_STAT), ipc_buf) }.is_ok()
}

/// A session sessiond opened has a vfsd endpoint of its own and a view
/// service: `HOLD_ROOTS` copies the session's vfsd root, which serves vfsd's
/// root directory and resolves `/system`; the root of its owner's directory
/// under `/data/owners`, which serves a directory that holds no `system`;
/// and the root of its view and its view service's resolver, which
/// [`session_view`] checks. Once the leader's exit ends the session, every
/// one is dead (sessiond revoked the parent of every capability vfsd minted
/// for the session and the originals of both of the view service's
/// endpoints), and `HOLD_ROOTS` of the ended key replies `NO_SESSION`.
fn vfsd_roots(operator: u64, phase: &str)
{
    let nonce = nonce(operator, phase);
    let session = Session::open(operator, phase);
    let key = session.key;
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let [root, owner_root, view, resolver] = hold_roots(operator, key, phase);
    assert!(
        serves_a_directory(root),
        "{phase}: the session's vfsd root does not serve a directory"
    );
    let (system, kind, _) = crate::ipc_util::ns::ns_lookup(
        root,
        b"system",
        u64::from(namespace_protocol::NamespaceRights::ALL.raw()),
        ipc_buf,
    )
    .unwrap_or_else(|e| {
        panic!("{phase}: NS_LOOKUP of system on the session's root replied {e:#x}")
    });
    assert_eq!(
        kind, 1,
        "{phase}: system on the session's root is no directory"
    );
    // The operator profile uses owner storage: the second root is its
    // owner's directory under /data/owners, which vfsd made on the owner's
    // first session and which holds no system directory.
    assert!(
        serves_a_directory(owner_root),
        "{phase}: the session's owner root does not serve a directory"
    );
    assert!(
        crate::ipc_util::ns::ns_lookup(
            owner_root,
            b"system",
            u64::from(namespace_protocol::NamespaceRights::ALL.raw()),
            ipc_buf,
        )
        .is_err(),
        "{phase}: the session's owner root resolves system: it is not the owner's directory"
    );
    session_view(view, resolver, phase);
    session.close(phase);
    let caps = [root, owner_root, view, resolver, system];
    let start = std::time::Instant::now();
    while caps.iter().any(|&cap| answers(cap))
    {
        assert!(
            start.elapsed() < ROOT_DEATH_WAIT,
            "{phase}: a capability of the ended session's vfsd endpoint or view service still \
             answers"
        );
        std::thread::sleep(POLL);
    }
    let (label, _) = call(operator, sl::HOLD_ROOTS, &[nonce, key], &[], phase);
    assert_eq!(
        label,
        sl::NO_SESSION,
        "{phase}: HOLD_ROOTS of the ended session replied {label:#x}"
    );
    for cap in caps
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// The names the root of an operator session's view lists, in order: the
/// profile uses owner storage, and its leader's app entry holds its storage,
/// so the view holds that app's container, groups and `/self`.
const OPERATOR_VIEW_ROOT: [&[u8]; 11] = [
    b"apps",
    b"commands",
    b"files",
    b"settings",
    b"containers",
    b"groups",
    b"temp",
    b"runtime",
    b"volumes",
    b"scratch",
    b"self",
];

/// The view of an operator session, of root `view`, and its view service's
/// resolver `resolver`: its root lists [`OPERATOR_VIEW_ROOT`]; `files` is
/// the owner's directory, which holds no `system`; `data`, an entry the
/// session does not hold, is not found; a namespace request on the resolver,
/// which is the request endpoint's, and `RESOLVE_COMMAND` on the view's
/// root, which is the namespace endpoint's, are each refused by kind.
fn session_view(view: u64, resolver: u64, phase: &str)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let rights = u64::from(namespace_protocol::NamespaceRights::ALL.raw());
    let listed = super::fs_ipc::listing(view, ipc_buf);
    assert_eq!(
        listed,
        OPERATOR_VIEW_ROOT.map(<[u8]>::to_vec),
        "{phase}: the session view's root lists {:?}",
        listed
            .iter()
            .map(|name| String::from_utf8_lossy(name))
            .collect::<Vec<_>>()
    );
    let (files, kind, _) = crate::ipc_util::ns::ns_lookup(view, b"files", rights, ipc_buf)
        .unwrap_or_else(|e| panic!("{phase}: NS_LOOKUP of files on the view replied {e:#x}"));
    assert_eq!(kind, 1, "{phase}: files on the view is no directory");
    assert!(
        crate::ipc_util::ns::ns_lookup(files, b"system", rights, ipc_buf).is_err(),
        "{phase}: the view's files resolves system: it is not the owner's directory"
    );
    let _ = syscall::cap_delete(files);
    assert_eq!(
        crate::ipc_util::ns::ns_lookup(view, b"data", rights, ipc_buf).err(),
        Some(namespace_protocol::NsError::NotFound.as_label()),
        "{phase}: data, which the session does not hold, is not answered not found"
    );
    refused_by_kind(
        resolver,
        &IpcMessage::new(ipc::ns_labels::NS_STAT),
        "NS_STAT on the view service's request endpoint",
        phase,
    );
    let name = b"identity";
    refused_by_kind(
        view,
        &IpcMessage::builder(ipc::viewd_labels::RESOLVE_COMMAND)
            .word(0, name.len() as u64)
            .bytes(1, name)
            .build(),
        "RESOLVE_COMMAND on the view service's namespace endpoint",
        phase,
    );
}

/// `msg`, `what`, on `cap` is refused by the request gate for its badge's
/// kind.
#[inline(never)]
fn refused_by_kind(cap: u64, msg: &IpcMessage, what: &str, phase: &str)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(cap, msg, ipc_buf) }
        .unwrap_or_else(|e| panic!("{phase}: {what} failed: {e:?}"));
    assert_eq!(
        refusal_of(&reply),
        Some(Refusal::WrongKind),
        "{phase}: {what} replied {:#x} ({})",
        reply.label,
        reply.word(0)
    );
}

/// A session of the operator profile, which uses owner storage, opened, and
/// the root of its view, which `HOLD_ROOTS` copies: for
/// [`assert_view_reresolved`].
pub(super) fn open_with_view(caps: &Caps, phase: &str) -> (Session, u64)
{
    let operator = operator(caps, phase);
    let session = Session::open(operator, phase);
    let [root, owner_root, view, resolver] = hold_roots(operator, session.key, phase);
    for cap in [root, owner_root, resolver]
    {
        let _ = syscall::cap_delete(cap);
    }
    (session, view)
}

/// The view of root `view`, of a session of the operator profile, walks
/// into its owner's storage: its `files` is found and lists. After a
/// restart of the owner mount's driver, the view service's held capability
/// of `files` is dead, so this walk shows the view service walked to it again
/// through the session's vfsd root.
pub(super) fn assert_view_reresolved(view: u64, phase: &str)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let rights = u64::from(namespace_protocol::NamespaceRights::ALL.raw());
    let (files, kind, _) = crate::ipc_util::ns::ns_lookup(view, b"files", rights, ipc_buf)
        .unwrap_or_else(|e| panic!("{phase}: NS_LOOKUP of files on the view replied {e:#x}"));
    assert_eq!(kind, 1, "{phase}: files on the view is no directory");
    let listed = crate::ipc_util::ns::ns_readdir(files, 0, ipc_buf);
    assert!(
        listed.is_ok(),
        "{phase}: NS_READDIR of the view's files replied {listed:?}"
    );
    let _ = syscall::cap_delete(files);
}

/// A session of the operator profile, which uses owner storage, opened and
/// running before `/data/owners` is torn down, for [`assert_hung_up`].
pub(super) fn open_owner_session(caps: &Caps, phase: &str) -> Session
{
    let mut session = Session::open(operator(caps, phase), phase);
    session.send(&format!("echo {ECHO_MARKER}"), phase);
    session.expect(ECHO_MARKER, phase);
    session
}

/// Once `/data/owners` is torn down, sessiond hangs up `session`, which
/// holds owner storage: it interrupts the leader with `HANGUP_CODE` and ends
/// the session at its profile's `hangup_grace` at the latest, so its relay
/// gives an end the leader's `exit` did not.
pub(super) fn assert_hung_up(session: Session, phase: &str)
{
    let status = session.wait(phase);
    assert!(
        !status.success(),
        "{phase}: the session that held owner storage ended by its own exit"
    );
    std::os::seraph::log!("{phase}: the loss of /data/owners hung up the session ({status})");
}

/// Once `/data/owners` is torn down, vfsd's notice reaches sessiond within
/// [`OWNERS_WAIT`], and sessiond answers an open of the operator profile,
/// which uses owner storage, with a session of the interface's recovery
/// console, the services layer's `scratch` (image policy's
/// `recovery.remote`), its reply saying so (`sl::OPENED_RECOVERY`): its
/// leader runs and keeps a file of its owner's storage in memory, and a
/// second open beside it, and an open of `needs-server`, whose required
/// server waits for the mount too, are answered so too. A session
/// of the operator profile opened before the notice reached sessiond is ended
/// by its leader's exit or by its hangup, and an `OWNERS_ABSENT` refusal is
/// of an open the loss overtook.
pub(super) fn assert_recovery_console(caps: &Caps, phase: &str)
{
    let operator = operator(caps, phase);
    let start = std::time::Instant::now();
    let mut session = loop
    {
        match Session::try_open(operator, phase)
        {
            Ok(session) if session.opened == sl::OPENED_RECOVERY => break session,
            // A session opened before the notice reached sessiond may be
            // hung up before its exit.
            Ok(session) =>
            {
                assert_eq!(
                    session.opened,
                    sl::OPENED_ASKED,
                    "{phase}: OPEN_SESSION replied an unknown profile opened"
                );
                let _ = session.end(phase);
            }
            Err((sl::OWNERS_ABSENT, _)) => (),
            Err((label, code)) =>
            {
                panic!("{phase}: OPEN_SESSION without /data/owners replied {label:#x} ({code})")
            }
        }
        assert!(
            start.elapsed() < OWNERS_WAIT,
            "{phase}: sessiond opened no recovery console without /data/owners"
        );
        std::thread::sleep(POLL);
    };
    session.send(&format!("echo {ECHO_MARKER}"), phase);
    session.expect(ECHO_MARKER, phase);
    session.send("write /files/recovery recovery-bytes", phase);
    session.expect("wrote /files/recovery\n", phase);
    session.send("read /files/recovery", phase);
    session.expect("read /files/recovery recovery-bytes\n", phase);
    // No other profile starts: an open beside the running recovery console
    // is answered with another.
    let again = Session::try_open(operator, phase).unwrap_or_else(|(label, code)| {
        panic!("{phase}: a second OPEN_SESSION without /data/owners replied {label:#x} ({code})")
    });
    assert_eq!(
        again.opened,
        sl::OPENED_RECOVERY,
        "{phase}: an open without /data/owners started the operator profile"
    );
    again.close(phase);
    // The owners' absence comes before a requirement: a profile whose
    // required server waits for /data/owners too is answered with the
    // recovery console, never refused NOT_READY.
    let dependent = Session::try_open_under(
        operator,
        nonce(operator, phase),
        NEEDS_SERVER_PROFILE,
        phase,
    )
    .unwrap_or_else(|(label, code)| {
        panic!(
            "{phase}: OPEN_SESSION of needs-server without /data/owners replied {label:#x} ({code})"
        )
    });
    assert_eq!(
        dependent.opened,
        sl::OPENED_RECOVERY,
        "{phase}: an open of needs-server without /data/owners started needs-server"
    );
    dependent.close(phase);
    session.close(phase);
    std::os::seraph::log!("{phase}: sessiond opens the recovery console without /data/owners");
}

/// Once `/data/owners` is mounted again, vfsd's second notice reaches
/// sessiond within [`OWNERS_WAIT`], and a session of the operator profile
/// opens and runs again; until then an open is answered with the recovery
/// console, ended at once, or refused `OWNERS_ABSENT`.
pub(super) fn assert_owners_returned(caps: &Caps, phase: &str)
{
    let operator = operator(caps, phase);
    let start = std::time::Instant::now();
    let mut session = loop
    {
        match Session::try_open(operator, phase)
        {
            Ok(session) if session.opened == sl::OPENED_ASKED => break session,
            Ok(recovery) =>
            {
                recovery.close(phase);
                assert!(
                    start.elapsed() < OWNERS_WAIT,
                    "{phase}: sessiond still opens the recovery console with /data/owners mounted"
                );
                std::thread::sleep(POLL);
            }
            Err((sl::OWNERS_ABSENT, _)) =>
            {
                assert!(
                    start.elapsed() < OWNERS_WAIT,
                    "{phase}: sessiond still refuses opens with /data/owners mounted"
                );
                std::thread::sleep(POLL);
            }
            Err((label, code)) =>
            {
                panic!(
                    "{phase}: OPEN_SESSION with /data/owners mounted replied {label:#x} ({code})"
                )
            }
        }
    };
    session.send(&format!("echo {ECHO_MARKER}"), phase);
    session.expect(ECHO_MARKER, phase);
    session.close(phase);
    std::os::seraph::log!("{phase}: sessiond opens sessions with /data/owners mounted again");
}
