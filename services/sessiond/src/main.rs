// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/main.rs

//! sessiond: the supervisor of operator sessions
//! (services/sessiond/README.md, docs/session-supervision.md).
//!
//! Every session is started from a profile: at start sessiond reads the image's
//! profiles, image policy and image grants through procmgr's verified read and
//! keeps the profiles it takes (`profiles`). An interface (the terminal)
//! registers itself and opens a session of a profile image policy binds to its
//! id through the SEND svcmgr publishes as `sessiond.operator`
//! (`ipc::sessiond_labels`); sessiond starts each profile that starts at boot
//! itself, in `requires` order, and restarts a server's session within its
//! profile's limit. For each session sessiond makes a budget node under its
//! own, outside the system reserve, with a services node and a jobs node under
//! it (`sessiond_config::launch`), and creates the session's leader, the app
//! entry its profile names, from the session's sets, charged to the jobs node
//! and contained, so a leader's end destroys every process it started. An
//! interface hands it the leader's stdio pipes and death relay, and sessiond
//! starts the leader, whose namespace root, its session view's root, was
//! installed at its create. pwrmgr ends every session before the machine goes
//! down (`sessiond_labels::END_SESSIONS`): sessiond posts each leader the
//! terminate code and waits its profile's grace first.
//!
//! It holds vfsd's and logd's session minters, seeded as `vfsd.sessions` and
//! `logd.sessions`, `timed`'s endpoint, seeded as `timed`, which each session's
//! leader and every process its view service installs are given by name
//! (`process_abi::FLOOR_NAMES`) and without which it starts, its sessions then
//! without a wall clock, a SEND to ask devmgr for the device phases of system
//! sleeps, seeded as `devmgr.phase` (`sleeps`), of which each view service is
//! given a copy and without which it starts too, a server then given up at its
//! bound whatever holds its disk, and the session creator its recipe's
//! `session_creator` key has svcmgr deliver (`procmgr_labels::SESSION_CREATOR`),
//! on which it creates every leader. It does not start without the two session
//! minters and the session creator. On vfsd's minter (`vfsd`) it
//! makes each session's vfsd endpoint and root, from which the session's view
//! service composes its view, and revokes them at the session's end; it watches
//! `/data/owners`, hangs up every session that holds owner storage when vfsd
//! reports the mount there torn down, and starts no profile that uses owner
//! storage until vfsd reports it mounted again. On logd's minter (`logd`) it
//! opens each session's log endpoint, the log source procmgr mints the
//! session's processes' log capabilities from, so logd shows each line with the
//! session's origin, and ends it at the session's end.
//!
//! sessiond is a stop source of the program class: on its stop endpoint, the
//! one its recipe's `stop_endpoint` key has svcmgr create, it lists every
//! started session and each leader's children, its jobs, and stops one by its
//! key. A job goes first (`stop_labels::rank_job`), then a whole session
//! (`stop_labels::rank_session`), each at its profile's rank in image
//! policy. It refuses to open a session while memory is critical, and
//! restarts none before the level falls, so a stop of a session is not
//! undone before then; the stop spends one of the profile's restarts.
//!
//! Each session's leader is an app, and takes its named capabilities in its
//! granted table, which sessiond's install of its view fills: sessiond's
//! named entries, the session's resolver and the capabilities the session
//! holds on server-session endpoints (`named`, `service`).
//!
//! Every request passes the request gate (`ipc::gate`) on its endpoint's
//! table before a handler sees it: `sessiond_labels::SERVICE_TABLE`,
//! `SHUTDOWN_TABLE` or `STOP_TABLE`, `bootstrap::TABLE` on the endpoints the
//! view services' and the configuration reader's named rounds are served on,
//! and `RESOLVE_TABLE` on the resolve endpoint.
//!
//! # Threads and locks
//!
//! [`SERVICE_THREADS`] service threads wait on one wait set over the service
//! endpoint, the death queues procmgr posts each leader's end to, vfsd's owners
//! Notification, and each interface's end queue, each wait bounded by the
//! earliest armed hangup deadline, after which the thread ends the sessions
//! whose deadline passed; the main thread is the stop thread, the stop
//! endpoint's one receiver. The shutdown thread is the shutdown endpoint's one
//! receiver, on which pwrmgr alone holds a SEND, so no caller of the service
//! endpoint, however many threads it calls from, stands ahead of `END_SESSIONS`
//! or `RESUME_SESSIONS`. The end thread tells vfsd of each session's end
//! (`vfsd::Vfsd::serve_ends`), so no other thread waits on vfsd at a session's
//! end; the log end thread tells logd (`logd::Logd::serve_ends`), and the
//! restart thread opens the sessions' log endpoints again on a logd that
//! follows one that ended (`logd::Logd::serve_restarts`). The resolve thread is
//! the resolve endpoint's one receiver (`resolve`), and takes the tables' lock
//! only to pin and release a session and to keep a resolved parent. The
//! reaper's thread ends what a revoke of another's left of a capability others
//! derive from (`ends`). A thread that arms a deadline waits next with it in
//! view, so a deadline is acted on by its time, or once that thread's request
//! in hand is done. Each thread calls on its own IPC buffer ([`calls::call`])
//! and sends each reply before it waits again. The boot thread starts the boot
//! profiles, then waits on [`Sessiond::changed`] for a restart to fall due, or
//! for the profiles a waiting start requires to start.
//!
//! - [`Sessiond::tables`] holds the sessions, the interfaces and each
//!   profile's restarts. No thread
//!   holds it across a syscall, an IPC call or a heap allocation: every
//!   section under it is a call into the `sessiond-table` crate, whose
//!   operations make no syscall and allocate nothing, and the session table
//!   grows by storage made outside it.
//! - An entry's capabilities are used only under a pin on its slot, and
//!   deleted by the thread whose unpin gives the entry back, once it is
//!   retired and its last pin is gone (`sessiond_table::Slots`), so no thread
//!   calls on a capability slot another thread deleted.
//! - [`Sessiond::deaths`] holds the death queues and the wait set. Every thread
//!   that opens a session takes it, a service thread, the boot thread and the
//!   thread that applies a statement, and a service thread to wait and to
//!   drain; the stop thread never does, and no thread does with the tables'
//!   lock held.
//! - The stop thread takes no lock but the tables', the configuration
//!   reader's (`statement::Reader::running`) and the reaper's (`cap_reaper`,
//!   held across no syscall and no heap allocation), and waits otherwise only
//!   in its calls to procmgr and memmgr, which never call sessiond. It holds
//!   the reader's lock across its calls on the reader; the read holds it only
//!   to set or clear the running reader, across no call. A request on the
//!   service endpoint, however slow, delays a stop by at most one section under
//!   the tables' lock or one such set or clear. The stop path allocates
//!   nothing: its reply is built in a fixed array, its stack is touched at
//!   start, and the thread parks once at start, so the notification its locks
//!   wait on is made before memory runs short.
//! - The shutdown thread, from its receipt of a request to its reply, takes
//!   no lock but the tables', the reaper's and the log queue's, none of which a
//!   thread holds across a call, and its calls are to procmgr and memmgr, which
//!   never call sessiond: the ends it makes post to the end threads' queues. It
//!   never takes [`Sessiond::owners`], [`Sessiond::deaths`],
//!   [`Sessiond::registry`] or the reader's locks, which a service thread holds
//!   while it waits on another process. It waits for what other threads do in
//!   two places alone, each bounded: for the sessions to end, by their
//!   profiles' longest grace, after which it ends the rest itself, and for the
//!   log sender (`service::SHUTDOWN_LOG_MS`).

mod calls;
mod deadline;
mod endpoints;
mod ends;
mod headroom;
mod logd;
mod machine;
mod named;
mod owners;
mod profiles;
mod resolve;
mod scratch;
mod service;
mod sleeps;
mod spaces;
mod state;
mod statement;
mod stop;
mod trust;
mod vfsd;
mod view;

use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use death_set::DeathSet;
use ipc::gate::{Admitted, gate};
use ipc::recv_guard::RecvGuard;
use ipc::serve::{Reply, next_request};
use ipc::{IpcMessage, sessiond_labels as sl};
use sessiond_table::{Flight, HangUp, IN_FLIGHT, Limits, Session, Storage, Tables};
use syscall_abi::SyscallError;

/// Interfaces sessiond holds at once (docs/limits.md): the room of the
/// interface table and of the wait set's members beside the endpoint and the
/// death queues. Every interface is a service whose recipe seeds the operator
/// SEND, so the count is the image's.
const INTERFACE_MAX: usize = 16;

/// Interfaces registered on one badge at once (docs/limits.md): half the
/// table, so the holder of one name leaves the others room.
const INTERFACES_PER_BADGE: usize = 8;

/// Interface slots kept for interfaces registered with the console right
/// (docs/limits.md).
const CONSOLE_INTERFACES: usize = 2;

/// Sessions one badge holds at once, over all its interfaces
/// (docs/limits.md); the session table grows to hold every badge's.
const SESSIONS_PER_BADGE: usize = 64;

/// Session slots kept for interfaces registered with the console right
/// (docs/limits.md).
const CONSOLE_RESERVE: usize = 2;

/// The threads that serve the service endpoint, the death queues and the
/// interfaces' end queues (docs/limits.md). At most [`IN_FLIGHT`] of them sit
/// in requests a holder of the operator SEND makes that call another server
/// ([`Sessiond::dispatch`]). Two more are left whatever those wait for: one
/// in the power-off call of a profile whose `on_exit` is `shutdown`, which
/// waits while pwrmgr's `END_SESSIONS` runs, and one that drains the deaths
/// that step waits for. A fixed count, not one per CPU.
const SERVICE_THREADS: usize = 4;

const _: () = assert!(
    SERVICE_THREADS >= IN_FLIGHT + 2,
    "requests in flight could hold the thread that drains the deaths a shutdown waits for"
);

/// The bootstrap slots sessiond asks svcmgr for: its service endpoint, its
/// two session minters, `timed`'s endpoint, its SEND to ask devmgr for device
/// phases, the usertest image's test seeds
/// (`sessiond_labels::TEST_SEEDS`, under `TEST_SEEDS_ARG` alone), its
/// session creator, its stop endpoint and its shutdown endpoint. Without the
/// argument the last three follow that SEND, and the last slots are absent.
const SLOTS_MAX: usize = 8 + ipc::sessiond_labels::TEST_SEEDS.len();

/// Ring entries of each death queue: procmgr posts each leader's end alone,
/// since sessiond's `OBSERVE` asks for no stop or continue; a post a full
/// ring drops is found by the resync (docs/limits.md).
const DEATH_ENTRIES: u32 = 64;

/// Observer nodes of the first death queue: procmgr's observer of a leader
/// takes none, so the first queue holds every observer; a further queue,
/// which a bind that finds every queue out of nodes makes, has twice the last
/// one's.
const DEATH_OBSERVERS: u32 = 32;

/// Wait-set badge of the service endpoint.
const WAKE_ENDPOINT: u64 = 0;
/// Wait-set badge of every death queue.
const WAKE_DEATH: u64 = 1;
/// Wait-set badge of the Notification vfsd sets the owners notices on.
const WAKE_OWNERS: u64 = 2;
/// Wait-set badge of the end queue of the interface in slot 0; slot `n`
/// takes `WAKE_INTERFACE + n`.
const WAKE_INTERFACE: u64 = 3;

/// Bytes of stack the stop thread and the shutdown thread each touch at start,
/// below their loops' frames, so their paths fault no new stack page while
/// memory is critical.
const STACK_TOUCH_BYTES: usize = 16 * 1024;

/// How long the threads that wait on vfsd's and logd's end queues wait after
/// a failed wait or a refused call before they try again.
const WAIT_RETRY_MS: u64 = 100;

/// How many times an open grows the session table before it refuses: a
/// growth another thread's opens use up first is followed by one more.
const GROW_TRIES: usize = 3;

/// sessiond's state, shared by every thread.
struct Sessiond
{
    /// The service endpoint's RECV.
    service: u64,
    /// The stop endpoint's RECV, which the stop thread alone receives on.
    stop: u64,
    /// The shutdown endpoint's RECV, which the shutdown thread alone receives
    /// on.
    shutdown: u64,
    /// The session creator, a SEND|GRANT on procmgr of the session-creator kind
    /// (`procmgr_labels::SESSION_CREATOR`) over sessiond's own process: a
    /// session's view service (`calls::create_process`) and its leader
    /// (`calls::create_from_app`) are created on it, or on the session's tree creator
    /// `TRUST_EXTEND` on it mints (`crate::trust`) when the session has one.
    session_creator: u64,
    /// The capabilities every leader's granted table holds, and the floor's
    /// and test seeds the view services take.
    named: named::Named,
    /// sessiond's side of vfsd's session minter: each session's vfsd
    /// endpoint, the end queue the end thread drains, and the owners watch.
    vfsd: vfsd::Vfsd,
    /// sessiond's side of logd's session minter: each session's log
    /// endpoint, the end queue the log end thread drains, and logd's end
    /// queue the restart thread waits on.
    logd: logd::Logd,
    /// The endpoints the taken server profiles declare, and the identities
    /// of their clients' badges.
    endpoints: endpoints::Endpoints,
    /// What a capability others derive from is made and ended through.
    ends: ends::Ends,
    /// The origin of sessiond's millisecond clock, on which the hangup
    /// deadlines are kept.
    epoch: Instant,
    /// The profiles sessiond took, and the order the boot profiles start in.
    loaded: profiles::Loaded,
    /// The sessions, the interfaces and each profile's restarts.
    tables: Mutex<Tables>,
    /// Held by the thread that reads vfsd's state of `/data/owners`, on an
    /// owners notice or on an owner root refused `NO_MOUNT`, from the time
    /// it takes the notice or reads the state until it has applied that
    /// state, so each state is applied in the order it was read: a stale state applied after a
    /// newer one would leave the mount counted absent while it is there.
    /// Taken with no other lock held; the tables' lock is taken under it.
    owners: Mutex<()>,
    /// Notified, under no lock, after each session's end and each restart
    /// charged, and after each session's start: the boot thread waits on it
    /// for a restart to fall due or a waiting start's requirements to start,
    /// and the shutdown step for the sessions to end.
    changed: Condvar,
    /// The death queues and the wait set, with the service endpoint and the
    /// interfaces' end queues as its members.
    deaths: Mutex<DeathSet>,
    /// Whether the services layer's test hooks are on: `argv[1]` is
    /// `sessiond_labels::HOLD_ARG`, which only that layer's recipe gives. A
    /// registration under `sessiond_labels::HOLD_NONCE` is then held, and
    /// every leader's granted table holds the two held capabilities.
    hold: bool,
    /// The view services' named rounds, which the view round thread serves.
    view_rounds: view::ViewRounds,
    /// The machine's statement as image policy admits it, the permits of
    /// its open handles, and the two bounds its `sequence` is judged by: the
    /// floor, the highest sessiond applied, and the mark, the highest a
    /// session of this boot was started on.
    trust: trust::Trust,
    /// The configuration reader (`statement`).
    reader: statement::Reader,
    /// The owner registry, read at start, to which each machine profile's new
    /// owner is added (`machine`). Taken only by the thread that reads a
    /// statement, under the reader's lock held for the whole read and no other
    /// (`statement::Reader`).
    registry: Mutex<sessiond_owners::Registry>,
}

/// The capabilities of sessiond's bootstrap slots, as [`Slots::read`] places
/// them.
struct Slots
{
    service: u64,
    vfsd_sessions: u64,
    logd_sessions: u64,
    /// `timed`'s endpoint; 0 when svcmgr did not resolve it.
    timed: u64,
    /// The SEND on devmgr's registry that carries `devmgr_labels::PHASE_QUERY`
    /// alone; 0 when svcmgr did not resolve it.
    phase: u64,
    /// The usertest image's test seeds, in the order of
    /// `sessiond_labels::TEST_SEEDS`; each 0 when not seeded.
    test_seeds: [u64; sl::TEST_SEEDS.len()],
    session_creator: u64,
    stop: u64,
    shutdown: u64,
}

/// The slot of `timed`'s endpoint, after the service endpoint and the two
/// session minters.
const TIMED_SLOT: usize = 3;

/// The slot of the SEND that asks devmgr for device phases, after `timed`'s
/// endpoint.
const PHASE_SLOT: usize = TIMED_SLOT + 1;

/// The slot of the first test seed, after that SEND.
const FIRST_TEST_SEED_SLOT: usize = PHASE_SLOT + 1;

impl Slots
{
    /// Place `slots`: the service endpoint, vfsd's and logd's session minters,
    /// `timed`'s endpoint, the device-phase SEND, `seeded` test seeds (all of
    /// them when the recipe's argument is `sessiond_labels::TEST_SEEDS_ARG`,
    /// otherwise none), then the session creator, the stop endpoint and the
    /// shutdown endpoint. A slot past the end reads as 0.
    fn read(slots: &[u64], seeded: usize) -> Self
    {
        let slot = |index: usize| slots.get(index).copied().unwrap_or(0);
        let creator = FIRST_TEST_SEED_SLOT.saturating_add(seeded);
        Self {
            service: slot(0),
            vfsd_sessions: slot(1),
            logd_sessions: slot(2),
            timed: slot(TIMED_SLOT),
            phase: slot(PHASE_SLOT),
            test_seeds: core::array::from_fn(|i| {
                if i < seeded
                {
                    slot(FIRST_TEST_SEED_SLOT.saturating_add(i))
                }
                else
                {
                    0
                }
            }),
            session_creator: slot(creator),
            stop: slot(creator.saturating_add(1)),
            shutdown: slot(creator.saturating_add(2)),
        }
    }

    /// Whether sessiond can start on these slots; logs what is missing when
    /// not.
    fn complete(&self) -> bool
    {
        if self.service == 0 || self.stop == 0 || self.shutdown == 0
        {
            std::os::seraph::log!(
                error: "no endpoint (service {}, stop {}, shutdown {})",
                self.service != 0,
                self.stop != 0,
                self.shutdown != 0
            );
            return false;
        }
        // The session minters stay in sessiond's capability space for its
        // lifetime, the authority per-session namespace and log endpoints
        // are minted from; sessiond does not start without both.
        if self.vfsd_sessions == 0 || self.logd_sessions == 0
        {
            std::os::seraph::log!(
                error: "no session minter (vfsd.sessions {}, logd.sessions {})",
                self.vfsd_sessions != 0,
                self.logd_sessions != 0
            );
            return false;
        }
        // Every leader and view service is created on the session creator
        // or on a tree creator it mints; sessiond does not start without it.
        if self.session_creator == 0
        {
            std::os::seraph::log!(error: "no session creator");
            return false;
        }
        // timed is no critical service: its absence leaves the sessions
        // without a wall clock, as timed's own failure would.
        if self.timed == 0
        {
            std::os::seraph::log!(warn: "no timed: sessions run without a wall clock");
        }
        true
    }
}

/// Spawn the threads that tell vfsd and logd of the sessions' ends and the
/// logd restart thread; end sessiond when one does not start.
fn spawn_end_threads(sessiond: &'static Sessiond)
{
    // Without the end thread no session's end reaches vfsd, which then holds
    // every ended session until sessiond's next instance resets them.
    if let Err(e) = headroom::spawn(headroom::Thread::End, move || sessiond.vfsd.serve_ends())
    {
        std::os::seraph::log!(error: "end thread not started: {e}");
        setup_failed();
    }
    // Without the log end thread no session's end reaches logd, which then
    // serves every ended session until sessiond's next instance resets them.
    if let Err(e) = headroom::spawn(headroom::Thread::LogEnd, move || sessiond.logd.serve_ends())
    {
        std::os::seraph::log!(error: "log end thread not started: {e}");
        setup_failed();
    }
    // Without the restart thread the sessions' log endpoints go unserved
    // once logd restarts, and their processes' lines are kept nowhere.
    if let Err(e) = headroom::spawn(headroom::Thread::LogdRestart, move || {
        sessiond.logd.serve_restarts()
    })
    {
        std::os::seraph::log!(error: "logd restart thread not started: {e}");
        setup_failed();
    }
}

/// Spawn the shutdown thread; end sessiond when it does not start: without it
/// no `END_SESSIONS` is answered, so every shutdown waits pwrmgr's deadline out
/// and ends no session.
fn spawn_shutdown(sessiond: &'static Sessiond)
{
    if let Err(e) = headroom::spawn(headroom::Thread::Shutdown, move || {
        prepare_for_low_memory();
        sessiond.serve_shutdown()
    })
    {
        std::os::seraph::log!(error: "shutdown thread not started: {e}");
        setup_failed();
    }
}

/// Make ready the calling thread, the stop thread or the shutdown thread, to
/// serve while memory is critical: touch its stack, and park once for no time,
/// which makes the thread's notification and does not block, so a wait for the
/// tables' lock later allocates nothing. The shutdown thread runs this after
/// the service threads start, and from then on sessiond's start may wait for
/// nothing but the CPU, since ubench measures as soon as a service thread
/// answers it (services/ubench/README.md § Settled CPU).
fn prepare_for_low_memory()
{
    std::os::seraph::thread::touch_stack::<STACK_TOUCH_BYTES>();
    std::thread::park_timeout(Duration::ZERO);
}

/// Start the thread that serves the resolve endpoint, when sessiond made
/// one: without it a client of a revoke-shaped endpoint takes no SEND on it,
/// and every other session runs.
fn spawn_resolve(sessiond: &'static Sessiond)
{
    let resolve = sessiond.endpoints.resolve_endpoint();
    if resolve != 0
        && let Err(e) = headroom::spawn(headroom::Thread::Resolve, move || {
            sessiond.serve_resolves(resolve)
        })
    {
        std::os::seraph::log!(error: "resolve thread not started: {e}");
    }
}

/// A badge's place among the requests in flight
/// (`sessiond_table::Tables::admit`), given back when dropped.
struct InFlight<'a>
{
    sessiond: &'a Sessiond,
    badge: u64,
}

impl<'a> InFlight<'a>
{
    /// Take a place for the badge of `request`; `None` when there is none
    /// for it.
    fn take(sessiond: &'a Sessiond, request: &Admitted<'_, sl::ServiceOp>) -> Option<Self>
    {
        let badge = request.badge();
        let console = request.rights().contains(sl::CONSOLE_AUTHORITY);
        // Made only once admitted: its drop gives a place back.
        sessiond
            .tables()
            .admit(Flight { badge, console })
            .then(|| Self { sessiond, badge })
    }
}

impl Drop for InFlight<'_>
{
    fn drop(&mut self)
    {
        self.sessiond.tables().land(self.badge);
    }
}

/// End sessiond for a setup failure its caller has logged, with
/// `EXIT_SETUP_FAILED` (docs/supervision.md § Setup Failure): through
/// `std::process::exit`, since the log sender still holds the line, which an
/// exit by system call would lose.
pub(crate) fn setup_failed() -> !
{
    std::process::exit(ipc::setup_failure::EXIT_SETUP_FAILED.cast_signed())
}

/// The reaper, and vfsd's and logd's session minters, on the seeds
/// `vfsd_sessions` and `logd_sessions`, whose sessions' parents it ends;
/// `None`, logged, when one of them does not start.
fn start_minters(
    vfsd_sessions: u64,
    logd_sessions: u64,
) -> Option<(vfsd::Vfsd, logd::Logd, ends::Ends)>
{
    let ends = ends::Ends::start()
        .inspect_err(|e| std::os::seraph::log!(error: "reaper thread not started: {e}"))
        .ok()?;
    let vfsd = vfsd::Vfsd::start(vfsd_sessions, ends.clone())?;
    let logd = logd::Logd::start(logd_sessions, ends.clone())?;
    Some((vfsd, logd, ends))
}

fn main() -> !
{
    std::os::seraph::log::register_name(b"sessiond");
    // logd takes a line in its own time; no thread that serves a request, a
    // stop or a session's end waits for it.
    std::os::seraph::log::send_from_thread();
    let info = std::os::seraph::startup_info();
    #[expect(
        clippy::cast_ptr_alignment,
        reason = "the IPC buffer page is 4 KiB-aligned"
    )]
    let ipc_buf = info.ipc_buffer.cast::<u64>();
    let arg = std::env::args().nth(1);
    let hold = arg.as_deref() == Some(sl::HOLD_ARG);
    let test_seeds = arg.as_deref() == Some(sl::TEST_SEEDS_ARG);
    // Slot 0 is the service endpoint, then the recipe's seeds: vfsd's and
    // logd's session minters (`vfsd.sessions`, `logd.sessions`), timed's
    // endpoint (`timed`), the SEND that asks devmgr for device phases
    // (`devmgr.phase`), and under `TEST_SEEDS_ARG` the usertest image's
    // test seeds after them
    // (`sessiond_labels::TEST_SEEDS`); the recipe takes no authority cap,
    // so the session creator follows, then the stop endpoint, and the shutdown
    // endpoint last.
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let slots =
        unsafe { ipc::bootstrap::request_slots::<SLOTS_MAX>(info.creator_endpoint, ipc_buf) }
            .unwrap_or([0; SLOTS_MAX]);
    let slots = Slots::read(&slots, if test_seeds { sl::TEST_SEEDS.len() } else { 0 });
    if !slots.complete()
    {
        setup_failed();
    }
    let Slots {
        service,
        vfsd_sessions,
        logd_sessions,
        timed,
        phase,
        test_seeds: seeds,
        session_creator,
        stop,
        shutdown,
    } = slots;
    prepare_for_low_memory();
    sleeps::learn(phase);
    let named = if hold
    {
        named::Named::held()
    }
    else
    {
        Some(named::Named::none())
    }
    .and_then(|named| named.with_test_seeds(seeds).with_timed(timed));
    let held_seeds = named.as_ref().map_or(0, named::Named::test_seeds_held);
    let mut loaded = profiles::load(held_seeds);
    let mut registry = owners::report(&loaded);
    spaces::image(&mut loaded, &mut registry);
    let Some((vfsd, logd, ends)) = start_minters(vfsd_sessions, logd_sessions)
    else
    {
        setup_failed();
    };
    let Some(sessiond) = named.and_then(|named| {
        Sessiond::start(
            (service, stop, shutdown, session_creator),
            phase,
            (loaded, registry),
            (named, hold),
            vfsd,
            logd,
            ends,
        )
    })
    else
    {
        setup_failed();
    };
    let spawned = (0..SERVICE_THREADS)
        .filter(|_| {
            headroom::spawn(headroom::Thread::Service, move || sessiond.serve())
                .inspect_err(|e| std::os::seraph::log!(warn: "service thread not started: {e}"))
                .is_ok()
        })
        .count();
    if spawned == 0
    {
        std::os::seraph::log!(error: "no service thread started");
        setup_failed();
    }
    spawn_shutdown(sessiond);
    spawn_end_threads(sessiond);
    // Without the view round thread no view service starts, so no session.
    if let Err(e) = headroom::spawn(headroom::Thread::ViewRound, move || {
        sessiond.view_rounds.serve()
    })
    {
        std::os::seraph::log!(error: "view round thread not started: {e}");
        setup_failed();
    }
    spawn_resolve(sessiond);
    // After the view round thread, which each session's view service takes its
    // round from.
    if let Err(e) = headroom::spawn(headroom::Thread::Boot, move || sessiond.run_boot())
    {
        std::os::seraph::log!(error: "boot thread not started, no session starts at boot: {e}");
    }
    std::os::seraph::log!(
        "serving sessions of {} profiles on {spawned} service threads",
        sessiond.loaded.records.len()
    );
    sessiond.serve_stops()
}

impl Sessiond
{
    /// Make the death set, with the service endpoint and `vfsd`'s owners
    /// Notification in its wait set, and the tables, with the restarts of the
    /// profiles in `loaded` and vfsd's state of `/data/owners`, the leaders'
    /// granted tables holding `named`, for the service endpoint's RECV
    /// `service`, the stop endpoint's `stop`, the shutdown endpoint's
    /// `shutdown` and the session creator `session_creator`, the view services
    /// given copies of `phase` (0 for none), under the services
    /// layer's `hold` or not; `None`, logged, when one of them cannot be made
    /// or the state cannot be read. Made on the heap and kept for the life of
    /// sessiond, so no copy of it is on `main`'s stack.
    fn start(
        (service, stop, shutdown, session_creator): (u64, u64, u64, u64),
        phase: u64,
        (loaded, registry): (profiles::Loaded, sessiond_owners::Registry),
        (named, hold): (named::Named, bool),
        vfsd: vfsd::Vfsd,
        logd: logd::Logd,
        ends: ends::Ends,
    ) -> Option<&'static Self>
    {
        // The interfaces' end queues and the owners Notification.
        let members = u32::try_from(INTERFACE_MAX.saturating_add(1)).ok()?;
        let Some(deaths) = DeathSet::new(
            service,
            WAKE_ENDPOINT,
            members,
            WAKE_DEATH,
            DEATH_ENTRIES,
            DEATH_OBSERVERS,
        )
        else
        {
            std::os::seraph::log!(error: "death queue or wait set not made");
            return None;
        };
        // The watch is made before the state is read, so a change after the
        // read sets a notice.
        if deaths.add_member(vfsd.owners(), WAKE_OWNERS).is_err()
        {
            std::os::seraph::log!(error: "owners notification not added to the wait set");
            return None;
        }
        let Some(owners) = vfsd.owners_state()
        else
        {
            std::os::seraph::log!(error: "vfsd's state of /data/owners not read");
            return None;
        };
        // The keys' generations start at a draw of this instance's own, so a
        // stop source's key an earlier instance handed out names none of
        // this one's candidates but by chance (`Slots::seeded`).
        let seed = syscall::random_u64().unwrap_or_else(|e| {
            std::os::seraph::log!(warn: "session key seed not drawn, err={e}");
            0
        });
        let mut tables = Tables::new(
            seed,
            Limits {
                interfaces_per_badge: INTERFACES_PER_BADGE,
                console_interfaces: CONSOLE_INTERFACES,
                sessions_per_badge: SESSIONS_PER_BADGE,
                console_sessions: CONSOLE_RESERVE,
            },
        );
        // The interface table's room is fixed, as the wait set's room for
        // their end queues is; the session table grows from empty.
        let Some(room) = Storage::with_capacity(INTERFACE_MAX)
        else
        {
            std::os::seraph::log!(error: "interface table not made");
            return None;
        };
        drop(tables.interfaces.adopt(room));
        // Only a server restarts, and a server starts at boot.
        let mut restarts = Vec::new();
        if restarts.try_reserve_exact(loaded.records.len()).is_err()
        {
            std::os::seraph::log!(error: "restart table not made");
            return None;
        }
        restarts.extend(loaded.records.iter().map(statement::restarts_of));
        tables.restarts = restarts;
        let view_rounds = view::ViewRounds::new(ends.clone(), phase)?;
        let _ = tables.owners_read(vfsd::mount_of(&owners), owners.losses);
        if !owners.present
        {
            std::os::seraph::log!(warn: "/data/owners is not mounted: no profile that uses owner storage starts");
        }
        let endpoints =
            endpoints::Endpoints::make(&loaded.records, endpoints::draw_key(), ends.clone());
        let trust = trust::Trust::new(loaded.machine.as_ref(), trust::Floor::read());
        Some(Box::leak(Box::new(Self {
            service,
            stop,
            shutdown,
            session_creator,
            named,
            vfsd,
            logd,
            endpoints,
            ends: ends.clone(),
            epoch: Instant::now(),
            loaded,
            tables: Mutex::new(tables),
            owners: Mutex::new(()),
            changed: Condvar::new(),
            deaths: Mutex::new(deaths),
            hold,
            view_rounds,
            trust,
            reader: statement::Reader::new(seed, ends),
            registry: Mutex::new(registry),
        })))
    }

    /// The tables, locked. A thread that panicked under the lock left every
    /// table whole (each section is one call into the table crate), so a
    /// poisoned lock is taken as it is.
    fn tables(&self) -> MutexGuard<'_, Tables>
    {
        self.tables.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The owner registry, locked. Each section is one apply's attach, which
    /// leaves the registry whole when it fails, so a poisoned lock is taken
    /// as it is.
    fn registry(&self) -> MutexGuard<'_, sessiond_owners::Registry>
    {
        self.registry.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The death set, locked; taken by a service thread and by any thread that
    /// opens a session, never by the stop or the shutdown thread and never
    /// with the tables' lock held. The tables' lock may be taken under it, so that a lost
    /// member's badge names the interface it was added for
    /// ([`Self::wait_set`]), and that a queue is added for an interface still
    /// registered ([`Self::register`]).
    fn deaths(&self) -> MutexGuard<'_, DeathSet>
    {
        self.deaths.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A service thread: serve the service endpoint, end the sessions whose
    /// leaders ended, the sessions of interfaces that ended, and those whose
    /// hangup's grace ran out. The endpoint is shared with the other service
    /// threads, so the slot sends each reply alone ([`Reply::pooled`]),
    /// before the next wait.
    fn serve(&self) -> !
    {
        let ipc_buf = std::os::seraph::current_ipc_buf();
        let mut reply = Reply::pooled();
        let mut waits = RecvGuard::new(recv_pool::log_recv_failure);
        let mut receives = RecvGuard::new(recv_pool::log_recv_failure);
        loop
        {
            // SAFETY: ipc_buf is this thread's registered IPC buffer page.
            unsafe { reply.flush(self.service, ipc_buf) };
            // The set changes when the death queues outgrow it or a revoked
            // end queue is dropped from it, and the old one is deleted, which
            // ends the waits on it.
            let wait_set = self.wait_set();
            let woke = syscall::wait_set_wait_timeout(wait_set, self.wait_bound_ms());
            self.end_expired();
            if woke.is_ok() || woke == Err(SyscallError::WouldBlock as i64)
            {
                waits.on_success();
            }
            match woke
            {
                Ok(WAKE_ENDPOINT) =>
                {
                    // SAFETY: ipc_buf is this thread's registered IPC buffer
                    // page.
                    match unsafe { ipc::ipc_try_recv(self.service, ipc_buf) }
                    {
                        Ok(msg) =>
                        {
                            receives.on_success();
                            // A reply not delivered takes no cap of sessiond's
                            // with it (`HOLD_ROOTS`'s copies).
                            reply.set_or_delete_caps(self.dispatch(&msg));
                        }
                        // Another thread took the request the wake reported,
                        // or its caller gave up.
                        Err(e) if e == SyscallError::WouldBlock as i64 =>
                        {}
                        Err(e) => receives.on_failure(e),
                    }
                }
                Ok(WAKE_DEATH) => self.drain_deaths(),
                Ok(WAKE_OWNERS) => self.owners_woke(),
                Ok(badge) =>
                {
                    let slot =
                        usize::try_from(badge.saturating_sub(WAKE_INTERFACE)).unwrap_or(usize::MAX);
                    self.interface_woke(slot);
                }
                Err(e) if e == SyscallError::WouldBlock as i64 =>
                {}
                Err(_) if self.deaths().ws_cap() != wait_set =>
                {}
                Err(e) => waits.on_failure(e),
            }
        }
    }

    /// Answer one request on the service endpoint: the gate refuses what
    /// `SERVICE_TABLE` does not admit, its caps deleted. An admitted request
    /// that calls another server holds one of the places in flight while its
    /// handler runs, given back before the reply is sent, so a caller's next
    /// request finds it free; one that finds none is answered `BUSY` at once,
    /// its caps moved back. The others answer from sessiond's own state. An
    /// admitted request's caps are deleted after its
    /// handler, but those it keeps or moves, which it clears from `caps`.
    fn dispatch(&self, msg: &IpcMessage) -> IpcMessage
    {
        let request = match gate(&sl::SERVICE_TABLE, msg)
        {
            Ok(request) => request,
            Err(refused) => return refused.reply(),
        };
        let counted = match request.op()
        {
            sl::ServiceOp::Open
            | sl::ServiceOp::Stdio
            | sl::ServiceOp::Start
            | sl::ServiceOp::ReadStatement => true,
            sl::ServiceOp::Register | sl::ServiceOp::HoldRoots => false,
        };
        let _place = if counted
        {
            let Some(place) = InFlight::take(self, &request)
            else
            {
                return request
                    .caps()
                    .iter()
                    .fold(IpcMessage::builder(sl::BUSY), |reply, &cap| reply.cap(cap))
                    .build();
            };
            Some(place)
        }
        else
        {
            None
        };
        let mut caps = [0u64; syscall_abi::MSG_CAP_SLOTS_MAX];
        for (slot, &cap) in caps.iter_mut().zip(request.caps())
        {
            *slot = cap;
        }
        let reply = match request.op()
        {
            sl::ServiceOp::Register => self.register(&request, &mut caps),
            sl::ServiceOp::Open => self.open(&request, &mut caps),
            sl::ServiceOp::Stdio => self.stdio(&request, &mut caps),
            sl::ServiceOp::Start => self.start_session(&request),
            sl::ServiceOp::HoldRoots => self.hold_roots(&request),
            sl::ServiceOp::ReadStatement => self.read_statement_hook(request.word(0)),
        };
        for cap in caps.into_iter().filter(|&cap| cap != 0)
        {
            let _ = syscall::cap_delete(cap);
        }
        reply
    }

    /// The stop thread: serve the stop endpoint, whose one receiver it is, so
    /// it sends each reply with its next receive ([`Reply::new`]).
    fn serve_stops(&self) -> !
    {
        let ipc_buf = std::os::seraph::current_ipc_buf();
        let mut reply = Reply::new();
        let mut receives = RecvGuard::new(recv_pool::log_recv_failure);
        loop
        {
            // SAFETY: ipc_buf is this thread's registered IPC buffer page.
            match unsafe { next_request(self.stop, &mut reply, ipc_buf) }
            {
                Ok(msg) =>
                {
                    receives.on_success();
                    reply.set(self.dispatch_stop(&msg));
                }
                Err(e) => receives.on_failure(e),
            }
        }
    }

    /// Answer one request on the stop endpoint: the gate refuses what
    /// `STOP_TABLE` does not admit, its caps deleted; no admitted request
    /// carries a cap.
    fn dispatch_stop(&self, msg: &IpcMessage) -> IpcMessage
    {
        match gate(&sl::STOP_TABLE, msg)
        {
            Ok(request) => match request.op()
            {
                sl::StopOp::List => self.list(request.word(0)),
                sl::StopOp::Stop => self.stop(request.word(0)),
            },
            Err(refused) => refused.reply(),
        }
    }

    /// The shutdown thread: serve the shutdown endpoint, whose one receiver it
    /// is, so it sends each reply with its next receive ([`Reply::new`]).
    fn serve_shutdown(&self) -> !
    {
        let ipc_buf = std::os::seraph::current_ipc_buf();
        let mut reply = Reply::new();
        let mut receives = RecvGuard::new(recv_pool::log_recv_failure);
        loop
        {
            // SAFETY: ipc_buf is this thread's registered IPC buffer page.
            match unsafe { next_request(self.shutdown, &mut reply, ipc_buf) }
            {
                Ok(msg) =>
                {
                    receives.on_success();
                    reply.set(self.dispatch_shutdown(&msg));
                }
                Err(e) => receives.on_failure(e),
            }
        }
    }

    /// Answer one request on the shutdown endpoint: the gate refuses what
    /// `SHUTDOWN_TABLE` does not admit, its caps deleted; no admitted request
    /// carries a cap.
    fn dispatch_shutdown(&self, msg: &IpcMessage) -> IpcMessage
    {
        match gate(&sl::SHUTDOWN_TABLE, msg)
        {
            Ok(request) => match request.op()
            {
                sl::ShutdownOp::End => self.end_sessions(),
                sl::ShutdownOp::Resume => self.resume_sessions(),
            },
            Err(refused) => refused.reply(),
        }
    }

    // ── Session ends, shared by every thread ─────────────────────────────

    /// Give up a pin on the session in `slot`, and delete what its entry
    /// holds when that gives the entry back.
    fn release_session(&self, slot: usize)
    {
        let entry = self.tables().sessions.unpin(slot);
        if let Some(session) = entry
        {
            self.finish(&session);
        }
    }

    /// End what an ended session's entry holds: its view service destroyed
    /// and its endpoints ended first (`view::end`), then its vfsd endpoint
    /// closed, every capability vfsd minted for the session ended with the
    /// parent and the endpoint's original queued for the end thread's
    /// `END_SESSION` (`vfsd::Vfsd::close`); its log endpoint closed alike,
    /// every process's log capability ended with the parent and the
    /// original queued for the log end thread (`logd::Logd::close`); the
    /// parents of its copies on server-session endpoints, ended with every
    /// capability derived from them, its tree creator, released
    /// (`trust::release`), the leader's handle and job-root capability, and its
    /// budget nodes, released, the sub-nodes first. vfsd's page of the session
    /// stays charged to the services node until vfsd frees it: a node outlives
    /// its handle while a charge refers to it.
    fn finish(&self, session: &Session)
    {
        view::end(&self.ends, &session.view);
        self.vfsd.close(
            &vfsd::Opened {
                endpoint: session.vfsd_endpoint,
                parent: session.vfsd_parent,
                session: session.vfsd_session,
                root: session.vfsd_root,
            },
            &[session.vfsd_root, session.owner_root],
        );
        self.logd.close(&logd::Opened {
            endpoint: session.log_endpoint,
            parent: session.log_parent,
        });
        self.endpoints.release_held(&session.held);
        trust::release(session.tree);
        for cap in [session.handle, session.jobs]
        {
            if cap != 0
            {
                let _ = syscall::cap_delete(cap);
            }
        }
        for node in [session.jobs_node, session.services_node, session.node]
        {
            if node != 0
            {
                calls::release_node(node);
            }
        }
    }

    /// End the session in `slot`, retired and pinned for the caller (`why`, for
    /// the log): destroy its leader, whose relay procmgr then posts, with every
    /// process the leader started, give up the pin, charge the end to its
    /// profile's restarts, and notify [`Self::changed`]. The entry's caps are
    /// deleted by the last pin's holder ([`finish`]).
    fn end_retired(&self, slot: usize, why: &str)
    {
        let hung_up = self
            .tables()
            .sessions
            .at(slot)
            .map_or(HangUp::Other, |s| s.hung_up);
        let profile = self.close_retired(slot, why);
        self.charge_restart(profile, hung_up);
        self.changed.notify_all();
    }

    /// Destroy the leader of the session in `slot`, retired and pinned for
    /// the caller, give up the pin and log the end (`why`): the index of
    /// the session's profile.
    fn close_retired(&self, slot: usize, why: &str) -> usize
    {
        let (handle, profile) = self
            .tables()
            .sessions
            .at(slot)
            .map_or((0, usize::MAX), |s| (s.handle, s.profile));
        // A session whose open has not made its leader yet holds none: its
        // opener destroys the leader it makes, finding the session retired.
        if handle != 0
        {
            calls::destroy_process(handle);
        }
        self.release_session(slot);
        std::os::seraph::log!("session {slot} ended: {why}");
        profile
    }

    /// End the session `key` names (`why`, for the log); `false` when no
    /// live session holds `key`.
    fn end_session(&self, key: u64, why: &str) -> bool
    {
        let retired = self.tables().retire_session(key);
        retired
            .inspect(|&slot| self.end_retired(slot, why))
            .is_some()
    }

    /// End the session `key` names (`why`, for the log) as
    /// [`Self::end_session`] does, but charge none of its profile's
    /// restarts: its open found `/data/owners` lost, and a boot start is
    /// held for the mount's return instead (`Unmade::OwnersAbsent`).
    fn end_held(&self, key: u64, why: &str)
    {
        let retired = self.tables().retire_session(key);
        if let Some(slot) = retired
        {
            let _ = self.close_retired(slot, why);
            self.changed.notify_all();
        }
    }
}
