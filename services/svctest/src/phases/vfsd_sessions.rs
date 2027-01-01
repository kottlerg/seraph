// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/vfsd_sessions.rs

//! vfsd's session minter, through `vfsd.sessions.test`: a SEND of vfsd's
//! session-minter kind over identity 1
//! (`ipc::vfsd_labels::SESSION_MINTER_TEST_BADGE`), which svctest's recipe
//! seeds in place of sessiond's `vfsd.sessions`, so the phases' sessions,
//! watches and reset touch none of sessiond's
//! (services/vfsd/docs/vfs-ipc-interface.md § Session minter).
//!
//! Each session is opened as docs/capability-model.md § Per-session endpoint
//! pattern describes: svctest makes the endpoint and keeps its original, hands
//! vfsd a receive-only copy and a `SEND|GRANT` derived from a `SEND|GRANT`
//! parent it keeps, and a charge-only handle to a node of its own.
//!
//! - `vfsd_session_open_end`: a session whose minting SEND lacks `GRANT`, and
//!   one whose receive side is a Notification or an endpoint cap without
//!   `RECEIVE`, are refused `INVALID_ARGUMENT`, as is one whose charge-only
//!   handle is a SEND on an endpoint of svctest's own, which memmgr knows no
//!   node by. The session's record page is charged to that node; a root vfsd
//!   mints on the session endpoint carries `GRANT` and is served; revoking the
//!   parent kills the minting SEND and every root and anchor root minted from
//!   it while vfsd still receives on the endpoint, which a SEND svctest derives
//!   from the original shows; `END_SESSION` then takes the receive side out of
//!   vfsd's wait set, which the same SEND shows unanswered, and the page leaves
//!   the node. A second end of the id, and an id never opened, reply
//!   `NO_SESSION`. The dead-cap check covers the caps vfsd mints on the session
//!   endpoint: roots, anchor roots and the synthetic nodes reached from them,
//!   and the caps a fs driver mints on the session's own endpoint to it, which
//!   the next phase covers.
//! - `vfsd_session_driver_caps`: an anchor root in the root filesystem and
//!   an owner root on the `/data/owners` mount are vfsd's, minted on the
//!   session's endpoint, and every cap reached through them is the driver's
//!   mint on an endpoint vfsd made for that session and driver
//!   (services/vfsd/docs/namespace-composition.md § Per-session driver
//!   endpoints): a node walked to from the anchor, the filesystem-session cap
//!   `FS_SESSION` replies there and the open cap `FS_OPEN` replies in that
//!   session. The session's first reach of a driver charges the run its
//!   endpoints are made from to the session's node. Revoking the parent kills
//!   the roots; `END_SESSION` ends the driver's service of its caps, and so the
//!   filesystem session, whose page leaves the node it was charged to; vfsd's
//!   reaper then ends the caps, with every cap the session derived from one of
//!   them, and gives the run back. svctest keeps the endpoint's object alive
//!   past that, so memmgr defers the run: its pages stay charged until svctest
//!   lets go and memmgr looks at the run again
//!   (services/memmgr/docs/memory-pool.md § Reclamation). The driver's reaper
//!   ends the filesystem session's liveness cap with every copy the client
//!   derived from its own.
//! - `vfsd_session_copies_end_apart`: a session derives [`TREE`] caps from a
//!   node on its endpoint to the root filesystem's driver, and `END_SESSION` is
//!   answered while most of them still stand, so their end keeps no thread
//!   below vfsd's level from the CPU (`unmount::assert_copies_end_apart`). Every
//!   one ends after it, and the session's pages leave its node.
//! - `vfsd_session_end_behind_a_tree`: a session with [`LARGE_TREE`] derived caps
//!   is ended, then one with a single cap, while a thread of svctest's spins in
//!   the fair class, the reaper's class. The small session's caps end while the
//!   large one's are still ending: vfsd's reaper gives each end one turn, so a
//!   client waits for one call on another's tree, not for the tree
//!   (shared/cap-reaper/README.md § The level).
//! - `vfsd_session_receive_revoked`: svctest revokes the receive side it
//!   handed vfsd and queues a call on the session's endpoint, which the wait
//!   set vfsd serves the session from still reports. vfsd's receive threads
//!   all come to wait again with the call still queued, rather than taking the
//!   report over and over, and a second session of the set is served.
//! - `vfsd_session_silent_driver`: with every thread of the `/esp` driver
//!   suspended, a `PATH_ROOT` at `/esp` holds one session's first reach of
//!   that driver under way. Meanwhile a walk of a second session, which holds
//!   its endpoint to the root filesystem, and the first reach of the root
//!   filesystem by a third are answered within [`UNSTALLED`]. The `PATH_ROOT`
//!   succeeds once the driver runs again.
//! - `vfsd_session_driver_sets`: [`SET_AND_ONE`] sessions, more than one
//!   receive set of fatfs's per-session endpoints holds, each reach the
//!   `/data/owners` driver on an endpoint of their own and are served; the
//!   phase logs the pages the sessions' records and runs charge to their
//!   nodes and how long the opens and reaches took.
//! - `vfsd_session_driver_restart`: svctest kills the `/data/owners`
//!   driver under a live session, with vfsd's threads that create a driver
//!   stopped ([`HeldStarts`]), so the restart begins and cannot end. vfsd then
//!   refuses every request on the session's owner root `IoError`, never
//!   `NotFound`, which would say the directory is gone. Once the threads run
//!   again vfsd ends the restart: the directory walked to from that root on
//!   the dead driver stays dead, and the session's next walk from the root and
//!   its next `OWNER_ROOT` succeed on a fresh endpoint to the new driver.
//!   svctest's cwd is set to `/data/owners` again.
//! - `vfsd_session_roots`: a walk from a session's root at `/` crosses the
//!   `/esp` mount, whose driver the session does not reach yet, and again once
//!   it does. `PATH_ROOT` of a synthetic directory is served
//!   by vfsd, `/data/owners` within it an empty directory; a root inside a
//!   filesystem is an anchor whose requests vfsd relays to the driver, and
//!   vfsd refuses there an `NS_LOOKUP` of no name `InvalidName`, and an
//!   `FS_CREATE` on a cap of fewer rights than the anchor's in the
//!   filesystem protocol's code, `PERMISSION_DENIED`;
//!   `/data/owners` and below are refused `UNAUTHORIZED`, a relative path
//!   and rights outside the namespace rights `INVALID_ARGUMENT`, a missing
//!   directory `NOT_FOUND`. `OWNER_ROOT` makes the owner's directory with
//!   `files/` and `settings/` on a first session and finds it on a second.
//! - `vfsd_session_reset`: `RESET_SESSIONS` ends every session of its
//!   minter and replies their count; each ended id then replies
//!   `NO_SESSION`. A minter label on a SEND of another kind (`vfsd.mount`,
//!   `vfsd.deny`) is refused by the request gate for its kind. A minter's
//!   refusal of another minter's session id, and the bound on watches, are
//!   host-tested (services/vfsd/session).
//! - `vfsd_session_bounds`: a session's root at each of `MAX_ANCHORS`
//!   different rights is an anchor of its own, one more is refused
//!   `TABLE_FULL`, a held one is minted again, and a second session takes an
//!   anchor. Sessions opened one after another are refused `TABLE_FULL` no
//!   later than `MAX_SESSIONS`, the refused one's node charged nothing, and
//!   the end of one makes room for one.
//! - `vfsd_owners_watch`: a watch's Notification is set `OWNERS_LOST` when
//!   `/data/owners` is force-unmounted and `OWNERS_RETURNED` when it is
//!   mounted again; `OWNERS_STATE` reads the mount absent between, with the
//!   losses counted one up, `OWNER_ROOT` replies `NO_MOUNT` then, and an
//!   owner root made before it, whose directory no walk finds, `NotFound`. The
//!   phase waits for sessiond to read the unmount before it mounts again,
//!   and for it to read the mount before it ends
//!   (`unmount::await_sessiond_unmount`, `unmount::await_sessiond_mount`),
//!   and then for `owner-server`'s session, which the unmount ended and
//!   whose restart sessiond held, to start again
//!   (`session_servers::owner_server_restarts`), so the phases after it find
//!   that server started.
//!   `UNWATCH_OWNERS` ends the watch, and a second one replies
//!   `NO_SESSION`.

use std::os::seraph::thread::BuilderExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use ipc::IpcMessage;
use ipc::gate::{REQUEST_REFUSED, Refusal, refusal_of};
use ipc::vfsd_errors;
use ipc::vfsd_labels::{
    MAX_ANCHORS, MAX_SESSIONS, MinterRequest, OWNERS_LOST, OWNERS_RETURNED, OwnerId, OwnersState,
    RootPath, SessionId, minter_message,
};
use ipc::{memmgr_labels, procmgr_errors, procmgr_labels};
use namespace_protocol::{NamespaceRights, NsError, forward_rights_word, rights};

use super::destroy_share::MEASURE_LEVEL;
use super::fs_sessions::{charge_handle, sub_node};
use super::memmgr::{await_deferred_at_least, recheck_deferred, settled_deferred_bytes};
use super::node_handle::{expect, handle_of, node_usage, notification};
use super::progress::Progress;
use super::unmount::{
    OWNERS, TREE, assert_copies_end, assert_copies_end_apart, await_sessiond_mount,
    await_sessiond_unmount, data_drivers, derive_copies, derive_many, force_unmount_data,
    fund_copies, is_live, mount_data, new_data_driver, set_cwd_to_owners,
};
use crate::bootstrap::Caps;
use crate::ipc_util::fs::{fs_create, fs_open_in, fs_session};
use crate::ipc_util::ns::{ns_forward, ns_lookup, ns_stat};
use crate::runner::Phase;
use crate::suspend::Suspended;

pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "vfsd_session_open_end",
            run: open_end_phase,
        },
        Phase {
            name: "vfsd_session_roots",
            run: roots_phase,
        },
        Phase {
            name: "vfsd_session_driver_caps",
            run: driver_caps_phase,
        },
        Phase {
            name: "vfsd_session_copies_end_apart",
            run: copies_end_apart_phase,
        },
        Phase {
            name: "vfsd_session_end_behind_a_tree",
            run: end_behind_a_tree_phase,
        },
        Phase {
            name: "vfsd_session_receive_revoked",
            run: receive_revoked_phase,
        },
        Phase {
            name: "vfsd_session_silent_driver",
            run: silent_driver_phase,
        },
        Phase {
            name: "vfsd_session_driver_sets",
            run: driver_sets_phase,
        },
        Phase {
            name: "vfsd_session_driver_restart",
            run: driver_restart_phase,
        },
        Phase {
            name: "vfsd_session_bounds",
            run: bounds_phase,
        },
        Phase {
            name: "vfsd_session_reset",
            run: reset_phase,
        },
        Phase {
            name: "vfsd_owners_watch",
            run: owners_watch_phase,
        },
    ]
}

/// Bound on each call to the minter or on a session cap. vfsd answers each at
/// once, `OWNER_ROOT` after at most a few driver calls. A test wait bound, for
/// a hang.
const CALL_BOUND_MS: u32 = 30_000;

/// How long a SEND on a session's endpoint waits for an answer once vfsd no
/// longer receives on it: a test wait bound, long against vfsd's answer to a
/// session request.
const UNSERVED_BOUND_MS: u32 = 500;

/// How long a phase waits for one step of vfsd's: a thread of its seen in a
/// syscall, the charge of a session's first reach, or an owners notice. A test
/// wait bound.
const SETTLE_WAIT: Duration = Duration::from_secs(30);

/// The filesystem driver instances one session reaches on endpoints of its
/// own (docs/limits.md § vfsd and namespace, `MAX_SESSION_DRIVERS`).
const SESSION_DRIVERS: u64 = 8;

/// The pages a session's first reach of a driver charges its node: the
/// contiguous run its [`SESSION_DRIVERS`] endpoints are retyped from, at this
/// boot's retype class of an endpoint, which the CPU count sets (one page up to
/// 1696 CPUs, eight above;
/// services/vfsd/docs/namespace-composition.md § Per-session driver endpoints).
fn run_pages(what: &str) -> u64
{
    let endpoint = std::os::seraph::endpoint_retype_bytes()
        .unwrap_or_else(|| panic!("{what}: the kernel gave no endpoint retype size"));
    SESSION_DRIVERS
        .saturating_mul(syscall_abi::retype_class_bytes(endpoint))
        .div_ceil(syscall_abi::PAGE_SIZE)
}

/// The max of the node [`driver_caps_phase`]'s filesystem session is charged
/// to, in pages: above the page its session and its open take.
const FS_NODE_MAX: u64 = 4;

/// The max of the node each session is charged to, in pages: its record page
/// and its endpoints' run.
fn node_max(what: &str) -> u64
{
    run_pages(what).saturating_add(1)
}

/// Every namespace right, the rights each root asks for.
pub(super) const ALL: u32 = NamespaceRights::ALL.raw();

/// The owner the roots phase opens a directory for.
const OWNER: OwnerId = OwnerId(*b"svctest-owner-01");

/// How many sessions [`driver_sets_phase`] holds at once: one more than
/// the per-session endpoints of one fatfs receive set
/// (services/fs/fat/README.md), so at least one is served by a second set.
const SET_AND_ONE: usize = 65;

/// The name vfsd gives the driver of its `/esp` mount (`LIST_PROCESSES`).
pub(super) const ESP_DRIVER_NAME: &[u8] = b"fatfs:/esp";

/// How long a session's walk may take, at most, while another session waits on
/// a silent driver: half the bound vfsd ends that wait by
/// (docs/limits.md § vfsd and namespace, `FALLTHROUGH_TIMEOUT_MS`), so a walk
/// that waited for it fails.
const UNSTALLED: Duration = Duration::from_secs(5);

/// How many looks in a row, [`LOOK_INTERVAL`] apart, must find the same number
/// of vfsd's threads waiting on a wait set for the number to be settled.
const SETTLED_LOOKS: u32 = 5;

/// The time between two looks at vfsd's threads, or at what memmgr holds.
const LOOK_INTERVAL: Duration = Duration::from_millis(10);

/// The name vfsd is listed under (`LIST_PROCESSES`).
const VFSD_NAME: &[u8] = b"vfsd";

/// The threads of vfsd that create a filesystem driver, each taking one
/// queued create at a time: `ACTIVE_WORKER_COUNT` of
/// `services/vfsd/src/worker_pool.rs`.
const DRIVER_STARTERS: usize = 2;

/// vfsd's other threads that wait on a condition variable while idle: the
/// reaper's (`services/vfsd/src/endpoint.rs`), which vfsd starts once its
/// workers have registered (`WorkerPool::new` of
/// `services/vfsd/src/worker_pool.rs`), so it is listed after them.
const VFSD_REAPERS: usize = 1;

/// The index in vfsd's thread list (`ATTACH_PROCESS`) past its main thread
/// and its log sender, which registers before vfsd spawns another thread
/// (runtime/ruststd/README.md § Runtime threads).
const VFSD_WORKERS_FROM: usize = 2;

/// How many times [`driver_restart_phase`] sends each request on the owner
/// root while the restart is held.
const HELD_ROUNDS: u32 = 8;

/// Call `cap` with `msg`, bounded by [`CALL_BOUND_MS`].
pub(super) fn call(cap: u64, msg: &IpcMessage, what: &str) -> IpcMessage
{
    call_within(cap, msg, what, CALL_BOUND_MS)
}

/// The answer to `msg` on `cap` within `bound_ms`; a call not answered by
/// then, or that fails, panics with `what`.
fn call_within(cap: u64, msg: &IpcMessage, what: &str, bound_ms: u32) -> IpcMessage
{
    // SAFETY: current_ipc_buf is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_call_timeout(cap, msg, std::os::seraph::current_ipc_buf(), bound_ms) }
        .unwrap_or_else(|e| panic!("{what}: call not answered within {bound_ms} ms ({e})"))
}

/// The answer to `msg` on `cap` within what is left of the wait `progress`
/// bounds ([`call_within`]).
fn call_in(progress: &Progress, cap: u64, msg: &IpcMessage, what: &str) -> IpcMessage
{
    // 0 would wait without bound.
    call_within(cap, msg, what, progress.left_ms().max(1))
}

/// Send `request` on the minter, assert the reply's label is `want`, and
/// return the reply.
fn minter_call(minter: u64, request: &MinterRequest, want: u64, what: &str) -> IpcMessage
{
    let reply = call(minter, &minter_message(request), what);
    assert_eq!(
        reply.label, want,
        "{what}: vfsd replied {:#x}, not {want:#x}",
        reply.label
    );
    reply
}

/// The one cap of a minter reply that carries a root.
fn root_of(reply: &IpcMessage, what: &str) -> u64
{
    match reply.caps()
    {
        &[root] => root,
        other => panic!("{what}: the reply carried {} caps", other.len()),
    }
}

/// A session svctest opened, and the caps it keeps for it.
pub(super) struct Session
{
    /// The session's id.
    id: SessionId,
    /// The endpoint's original, with every right.
    original: u64,
    /// The parent of the SEND vfsd mints on.
    parent: u64,
    /// The node the record page is charged to.
    node: u64,
}

/// Open a session on a new endpoint through `minter`.
pub(super) fn open(minter: u64, what: &str) -> Session
{
    open_with(
        minter,
        syscall::RIGHTS_EP_SEND_GRANT,
        vfsd_errors::SUCCESS,
        what,
    )
    .unwrap_or_else(|| panic!("{what}: the session did not open"))
}

/// Open a session on a new endpoint through `minter`, the parent and the
/// SEND handed vfsd derived at `rights`, asserting `OPEN_SESSION` replies
/// `want`; `None`, its caps deleted, when that is a refusal.
fn open_with(minter: u64, rights: u64, want: u64, what: &str) -> Option<Session>
{
    let (session, label) = match try_open(minter, rights, what)
    {
        Ok(session) => (Some(session), vfsd_errors::SUCCESS),
        Err(label) => (None, label),
    };
    assert_eq!(
        label, want,
        "{what}: vfsd replied {label:#x} to OPEN_SESSION, not {want:#x}"
    );
    session
}

/// Open a session on a new endpoint through `minter`, the parent and the
/// SEND handed vfsd derived at `rights`; `OPEN_SESSION`'s refusal, the
/// request's caps deleted.
fn try_open(minter: u64, rights: u64, what: &str) -> Result<Session, u64>
{
    let original = endpoint(what);
    let receive = derive(original, syscall::RIGHTS_EP_RECEIVE, what);
    open_on(minter, original, receive, rights, what)
}

/// A new endpoint's original cap.
pub(super) fn endpoint(what: &str) -> u64
{
    std::os::seraph::create_endpoint().unwrap_or_else(|| panic!("{what}: endpoint creation failed"))
}

/// A child of `cap` at `rights`.
pub(super) fn derive(cap: u64, rights: u64, what: &str) -> u64
{
    syscall::cap_derive(cap, rights)
        .unwrap_or_else(|e| panic!("{what}: deriving a cap at {rights:#x} failed ({e})"))
}

/// Open a session on the endpoint `original` through `minter`, handing vfsd
/// `receive` as its receive side and a SEND whose parent, and itself, are
/// derived at `rights`; `OPEN_SESSION`'s refusal, the request's caps and
/// `original` deleted.
fn open_on(
    minter: u64,
    original: u64,
    receive: u64,
    rights: u64,
    what: &str,
) -> Result<Session, u64>
{
    let parent = syscall::cap_derive(original, rights)
        .unwrap_or_else(|e| panic!("{what}: deriving the SEND parent failed ({e})"));
    let mint = syscall::cap_derive(parent, rights)
        .unwrap_or_else(|e| panic!("{what}: deriving the minting SEND failed ({e})"));
    let reply = expect(
        std::os::seraph::startup_info().memmgr_endpoint,
        memmgr_labels::CREATE_SUB_NODE,
        &[node_max(what), 0],
        ipc::memmgr_errors::SUCCESS,
        what,
    );
    let node = handle_of(&reply, what);
    let reply = expect(
        node,
        memmgr_labels::NODE_CHARGE_HANDLE,
        &[],
        ipc::memmgr_errors::SUCCESS,
        what,
    );
    let charge = handle_of(&reply, what);
    let request = MinterRequest::Open {
        receive,
        mint,
        charge,
    };
    let reply = call(minter, &minter_message(&request), what);
    if reply.label != vfsd_errors::SUCCESS
    {
        for cap in [parent, original, node]
        {
            let _ = syscall::cap_delete(cap);
        }
        return Err(reply.label);
    }
    let id = SessionId::from_word(reply.word(0))
        .unwrap_or_else(|| panic!("{what}: the reply's id {:#x} is no id", reply.word(0)));
    Ok(Session {
        id,
        original,
        parent,
        node,
    })
}

/// Whether `cap` carries `GRANT`, so a request on it can carry caps.
fn grants(cap: u64) -> bool
{
    syscall::cap_info(cap, syscall::CAP_INFO_TAG_RIGHTS)
        .is_ok_and(|info| info & syscall::RIGHTS_EP_GRANT != 0)
}

/// End `session` as its minter does: revoke the parent, then `END_SESSION`.
pub(super) fn end(minter: u64, session: &Session, what: &str)
{
    syscall::cap_revoke_all(session.parent)
        .unwrap_or_else(|e| panic!("{what}: revoking the parent failed ({e})"));
    minter_call(
        minter,
        &MinterRequest::End {
            session: session.id,
        },
        vfsd_errors::SUCCESS,
        what,
    );
    for cap in [session.parent, session.original, session.node]
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// A root of `session` at `path`, asserting `PATH_ROOT` replies `want`;
/// the root when it is `SUCCESS`.
pub(super) fn path_root(
    minter: u64,
    session: &Session,
    path: &str,
    rights: u32,
    want: u64,
) -> Option<u64>
{
    let what = format!("PATH_ROOT {path}");
    let path = RootPath::new(path.as_bytes()).unwrap_or_else(|| panic!("{what}: no root path"));
    let reply = minter_call(
        minter,
        &MinterRequest::PathRoot {
            session: session.id,
            rights,
            path,
        },
        want,
        &what,
    );
    (want == vfsd_errors::SUCCESS).then(|| root_of(&reply, &what))
}

/// The `PATH_ROOT` of `session` at `path` with every right.
pub(super) fn path_root_request(session: &Session, path: &str) -> Box<IpcMessage>
{
    Box::new(minter_message(&MinterRequest::PathRoot {
        session: session.id,
        rights: ALL,
        path: RootPath::new(path.as_bytes()).unwrap_or_else(|| panic!("{path}: no root path")),
    }))
}

/// The root of `owner`'s directory on `session`, asserting `OWNER_ROOT`
/// replies `want`.
fn owner_root(minter: u64, session: &Session, owner: OwnerId, want: u64) -> Option<u64>
{
    let what = "OWNER_ROOT";
    let reply = minter_call(
        minter,
        &MinterRequest::OwnerRoot {
            session: session.id,
            rights: ALL,
            owner,
        },
        want,
        what,
    );
    (want == vfsd_errors::SUCCESS).then(|| root_of(&reply, what))
}

/// Assert that `dir` holds the directory `name`.
fn assert_dir(dir: u64, name: &str, what: &str)
{
    let (cap, kind, _) = ns_lookup(
        dir,
        name.as_bytes(),
        u64::from(ALL),
        std::os::seraph::current_ipc_buf(),
    )
    .unwrap_or_else(|e| panic!("{what}: NS_LOOKUP of {name} replied {e:#x}"));
    let _ = syscall::cap_delete(cap);
    assert_eq!(kind, 1, "{what}: {name} is no directory");
}

/// Assert that `cap` is a live directory cap: `NS_STAT` through it reads a
/// directory.
pub(super) fn assert_live_dir(cap: u64, what: &str)
{
    let (_, _, kind) = ns_stat(cap, std::os::seraph::current_ipc_buf())
        .unwrap_or_else(|e| panic!("{what}: NS_STAT replied {e:#x}"));
    assert_eq!(kind, 1, "{what}: NS_STAT read no directory");
}

/// Whether a call on `cap` is answered within `bound_ms`.
fn answered(cap: u64, bound_ms: u32) -> bool
{
    let msg = IpcMessage::new(ipc::ns_labels::NS_STAT);
    // SAFETY: current_ipc_buf is this thread's registered IPC buffer page.
    let reply =
        unsafe { ipc::ipc_call_timeout(cap, &msg, std::os::seraph::current_ipc_buf(), bound_ms) };
    if let Ok(reply) = &reply
    {
        for &held in reply.caps()
        {
            let _ = syscall::cap_delete(held);
        }
    }
    reply.is_ok()
}

/// Call `look` until what it reads is 0: how far a count is from the one a
/// phase waits for, which vfsd's reaper, the drivers and memmgr move without
/// logging it. A look nearer to it than every one before is a step of the wait
/// ([`Progress::until_none`]); once none comes, panic with `left`.
fn await_nearing(look: impl FnMut() -> u64, left: &str)
{
    Progress::start()
        .until_none(LOOK_INTERVAL, look)
        .unwrap_or_else(|why| panic!("{left}; {why}"));
}

/// Wait until the node `node` holds `pages` pages, or panic with `left`, what
/// stayed charged. Each look rechecks memmgr's deferred list: a run released
/// while its last reference was still being dropped stays charged until
/// something makes memmgr look at it again
/// (services/memmgr/docs/memory-pool.md § Reclamation).
fn await_node(node: u64, pages: u64, phase: &str, left: &str)
{
    await_nearing(
        || {
            recheck_deferred();
            node_usage(node, phase).2.abs_diff(pages)
        },
        &format!("{phase}: {left}"),
    );
}

/// The test minter's cap, asserted present.
pub(super) fn minter_of(caps: &Caps, phase: &str) -> u64
{
    assert_ne!(
        caps.vfsd_sessions_test, 0,
        "{phase}: no vfsd.sessions.test seed in slot 26"
    );
    caps.vfsd_sessions_test
}

/// See the module documentation.
fn open_end_phase(caps: &Caps)
{
    let phase = "vfsd_session_open_end";
    let minter = minter_of(caps, phase);
    let refused = open_with(
        minter,
        syscall::RIGHTS_EP_SEND,
        vfsd_errors::INVALID_ARGUMENT,
        "OPEN_SESSION with a minting SEND without GRANT",
    );
    assert!(refused.is_none());
    refused_receive_sides(minter, phase);
    refused_charge_handle(minter, phase);
    let session = open(minter, phase);
    assert_eq!(
        node_usage(session.node, phase).2,
        1,
        "{phase}: the record page is not charged to the session's node"
    );

    let local = path_root(minter, &session, "/data", ALL, vfsd_errors::SUCCESS).unwrap_or(0);
    assert_live_dir(local, "the /data root");
    let anchor = path_root(minter, &session, "/system", ALL, vfsd_errors::SUCCESS).unwrap_or(0);
    assert_live_dir(anchor, "the /system anchor root");
    for (root, shown) in [(local, "/data root"), (anchor, "/system anchor root")]
    {
        assert!(
            grants(root),
            "{phase}: the {shown} lacks GRANT, so no request on it carries caps"
        );
    }
    let probe = syscall::cap_derive(session.original, syscall::RIGHTS_EP_SEND)
        .unwrap_or_else(|e| panic!("{phase}: deriving a SEND from the original failed ({e})"));

    syscall::cap_revoke_all(session.parent)
        .unwrap_or_else(|e| panic!("{phase}: revoking the parent failed ({e})"));
    for (root, shown) in [(local, "/data root"), (anchor, "/system anchor root")]
    {
        assert!(
            !answered(root, CALL_BOUND_MS),
            "{phase}: the {shown} outlived the revoke of its parent"
        );
        let _ = syscall::cap_delete(root);
    }
    assert!(
        answered(probe, CALL_BOUND_MS),
        "{phase}: vfsd stopped receiving on the session's endpoint before END_SESSION"
    );

    minter_call(
        minter,
        &MinterRequest::End {
            session: session.id,
        },
        vfsd_errors::SUCCESS,
        "END_SESSION",
    );
    assert!(
        !answered(probe, UNSERVED_BOUND_MS),
        "{phase}: vfsd still receives on the session's endpoint after END_SESSION"
    );
    await_node(
        session.node,
        0,
        phase,
        "the record page stayed charged to the node after END_SESSION",
    );
    minter_call(
        minter,
        &MinterRequest::End {
            session: session.id,
        },
        vfsd_errors::NO_SESSION,
        "a second END_SESSION",
    );
    let never = IpcMessage::builder(ipc::vfsd_labels::END_SESSION)
        .word(0, 1023 | (0xBEEF << 16))
        .build();
    let label = call(minter, &never, "END_SESSION of an id never opened").label;
    assert_eq!(
        label,
        vfsd_errors::NO_SESSION,
        "{phase}: END_SESSION of an id never opened replied {label:#x}"
    );
    for cap in [probe, session.parent, session.original, session.node]
    {
        let _ = syscall::cap_delete(cap);
    }
    std::os::seraph::log!(
        "{phase}: the parent's revoke killed the roots minted on the session endpoint, and \
         END_SESSION took the receive side out and the page off the node"
    );
}

/// Require vfsd to refuse `OPEN_SESSION` a receive side that is a Notification,
/// or an endpoint cap that cannot receive.
fn refused_receive_sides(minter: u64, phase: &str)
{
    let (signalled, notify) = notification();
    syscall::notification_send(notify, 1)
        .unwrap_or_else(|e| panic!("{phase}: signalling the Notification failed ({e})"));
    let of_notification = derive(signalled, syscall::RIGHTS_NTF_WAIT, phase);
    let original = endpoint(phase);
    let send_only = derive(original, syscall::RIGHTS_EP_SEND, phase);
    for (receive, original, shown) in [
        (of_notification, endpoint(phase), "a Notification"),
        (send_only, original, "an endpoint cap without RECEIVE"),
    ]
    {
        let what = format!("OPEN_SESSION with {shown} as its receive side");
        let refused = open_on(
            minter,
            original,
            receive,
            syscall::RIGHTS_EP_SEND_GRANT,
            &what,
        )
        .err();
        assert_eq!(
            refused,
            Some(vfsd_errors::INVALID_ARGUMENT),
            "{phase}: {what}"
        );
    }
    for cap in [notify, signalled]
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// `OPEN_SESSION` whose charge-only handle is a SEND on an endpoint that is not
/// memmgr's, its other caps sound, is refused `INVALID_ARGUMENT`: the caller's
/// fault, not a shortage it may retry.
fn refused_charge_handle(minter: u64, phase: &str)
{
    let what = "OPEN_SESSION with an endpoint's SEND as its charge-only handle";
    let original = endpoint(phase);
    let request = MinterRequest::Open {
        receive: derive(original, syscall::RIGHTS_EP_RECEIVE, phase),
        mint: derive(original, syscall::RIGHTS_EP_SEND_GRANT, phase),
        charge: derive(original, syscall::RIGHTS_EP_SEND, phase),
    };
    minter_call(minter, &request, vfsd_errors::INVALID_ARGUMENT, what);
    let _ = syscall::cap_delete(original);
}

/// See the module documentation.
fn roots_phase(caps: &Caps)
{
    let phase = "vfsd_session_roots";
    let minter = minter_of(caps, phase);
    let session = open(minter, phase);

    let top = path_root(minter, &session, "/", ALL, vfsd_errors::SUCCESS).unwrap_or(0);
    assert_dir(top, "esp", "the / root, whose walk crosses the /esp mount");
    assert_dir(
        top,
        "esp",
        "the / root, once the session reaches the driver",
    );
    let _ = syscall::cap_delete(top);

    let data = path_root(minter, &session, "/data", ALL, vfsd_errors::SUCCESS).unwrap_or(0);
    assert_dir(data, "owners", "the /data root");
    let _ = syscall::cap_delete(data);

    let system = path_root(minter, &session, "/system", ALL, vfsd_errors::SUCCESS).unwrap_or(0);
    assert_live_dir(system, "the /system anchor root");
    assert_dir(system, "config", "the /system anchor root");
    let again = path_root(minter, &session, "/system", ALL, vfsd_errors::SUCCESS).unwrap_or(0);
    assert_live_dir(again, "a second /system anchor root");
    assert_anchor_refusals(system);
    for cap in [system, again]
    {
        let _ = syscall::cap_delete(cap);
    }

    for (path, want) in [
        ("/data/owners", vfsd_errors::UNAUTHORIZED),
        ("/data/owners/svctest", vfsd_errors::UNAUTHORIZED),
        ("data", vfsd_errors::INVALID_ARGUMENT),
        ("/svctest-no-such-directory", vfsd_errors::NOT_FOUND),
    ]
    {
        path_root(minter, &session, path, ALL, want);
    }
    path_root(
        minter,
        &session,
        "/data",
        u32::MAX,
        vfsd_errors::INVALID_ARGUMENT,
    );

    let first = owner_root(minter, &session, OWNER, vfsd_errors::SUCCESS).unwrap_or(0);
    assert_dir(first, "files", "the owner root");
    assert_dir(first, "settings", "the owner root");
    let _ = syscall::cap_delete(first);
    let second_session = open(minter, phase);
    let second = owner_root(minter, &second_session, OWNER, vfsd_errors::SUCCESS).unwrap_or(0);
    assert_dir(second, "files", "the owner root of a second session");
    let _ = syscall::cap_delete(second);

    end(minter, &second_session, phase);
    end(minter, &session, phase);
    std::os::seraph::log!("{phase}: vfsd served and refused each root as its path asks");
}

/// vfsd's own refusals on the anchor root `anchor`, of every right: an
/// `NS_LOOKUP` of no name, and an `FS_CREATE` on a cap of the anchor at fewer
/// rights, each in the codes of the request's protocol
/// (services/vfsd/docs/vfs-ipc-interface.md § Sessions).
fn assert_anchor_refusals(anchor: u64)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let empty = ns_lookup(anchor, b"", u64::from(ALL), ipc_buf);
    assert_eq!(
        empty,
        Err(NsError::InvalidName.as_label()),
        "an NS_LOOKUP of no name on an anchor"
    );
    let fewer = NamespaceRights::from_raw(rights::LOOKUP | rights::STAT | rights::MUTATE_DIR);
    let (narrow, _, _) = ns_forward(anchor, b"", forward_rights_word(fewer, fewer), ipc_buf)
        .unwrap_or_else(|(e, _)| panic!("an NS_FORWARD of no path on an anchor replied {e:#x}"));
    assert_live_dir(narrow, "the anchor at fewer rights");
    let created = fs_create(narrow, b"SVCTEST.TMP", ipc_buf);
    let _ = syscall::cap_delete(narrow);
    assert_eq!(
        created,
        Err(ipc::fs_errors::PERMISSION_DENIED),
        "an FS_CREATE on an anchor's cap of fewer rights"
    );
}

/// See the module documentation.
fn bounds_phase(caps: &Caps)
{
    let phase = "vfsd_session_bounds";
    let minter = minter_of(caps, phase);
    let session = open(minter, phase);
    let root = |session: &Session, rights: u32, want: u64| {
        if let Some(root) = path_root(minter, session, "/system", rights, want)
        {
            let _ = syscall::cap_delete(root);
        }
    };
    // Each value is a set of rights of its own, within the namespace rights.
    let mut rights = 1..=ALL;
    for right in rights.by_ref().take(MAX_ANCHORS)
    {
        root(&session, right, vfsd_errors::SUCCESS);
    }
    let one_more = rights
        .next()
        .unwrap_or_else(|| panic!("{phase}: no more sets of rights than anchors"));
    root(&session, one_more, vfsd_errors::TABLE_FULL);
    root(&session, 1, vfsd_errors::SUCCESS);
    let other = open(minter, phase);
    root(&other, one_more, vfsd_errors::SUCCESS);
    end(minter, &other, phase);

    // The sessions of the image's own minters are in the table too.
    let mut held = vec![session];
    let refusal = loop
    {
        match try_open(minter, syscall::RIGHTS_EP_SEND_GRANT, phase)
        {
            Ok(session) => held.push(session),
            Err(label) => break label,
        }
        assert!(
            held.len() <= MAX_SESSIONS,
            "{phase}: vfsd opened {} sessions, past its bound of {MAX_SESSIONS}",
            held.len()
        );
    };
    assert_eq!(
        refusal,
        vfsd_errors::TABLE_FULL,
        "{phase}: OPEN_SESSION beside {} sessions replied {refusal:#x}",
        held.len()
    );
    let last = held
        .pop()
        .unwrap_or_else(|| panic!("{phase}: no session is held"));
    end(minter, &last, phase);
    let opened = held.len().saturating_add(1);
    held.push(open(minter, phase));
    for session in &held
    {
        end(minter, session, phase);
    }
    std::os::seraph::log!(
        "{phase}: vfsd refused an anchor past {MAX_ANCHORS} and a session past {opened} of \
         svctest's"
    );
}

/// See the module documentation.
fn reset_phase(caps: &Caps)
{
    let phase = "vfsd_session_reset";
    let minter = minter_of(caps, phase);
    let sessions = [open(minter, phase), open(minter, phase)];
    let reply = minter_call(
        minter,
        &MinterRequest::Reset,
        vfsd_errors::SUCCESS,
        "RESET_SESSIONS",
    );
    assert_eq!(
        reply.word(0),
        2,
        "{phase}: RESET_SESSIONS ended {} sessions, not the minter's 2",
        reply.word(0)
    );
    for session in &sessions
    {
        minter_call(
            minter,
            &MinterRequest::End {
                session: session.id,
            },
            vfsd_errors::NO_SESSION,
            "END_SESSION after RESET_SESSIONS",
        );
        for cap in [session.parent, session.original, session.node]
        {
            let _ = syscall::cap_delete(cap);
        }
    }
    for (cap, shown) in [
        (caps.vfsd_mount, "vfsd.mount"),
        (caps.vfsd_deny, "vfsd.deny"),
    ]
    {
        assert_ne!(cap, 0, "{phase}: no {shown} seed");
        let reply = call(cap, &minter_message(&MinterRequest::OwnersState), shown);
        assert_eq!(
            (reply.label, refusal_of(&reply)),
            (REQUEST_REFUSED, Some(Refusal::WrongKind)),
            "{phase}: OWNERS_STATE through {shown} replied {:#x} with data[0] {}",
            reply.label,
            reply.word(0)
        );
    }
    std::os::seraph::log!("{phase}: RESET_SESSIONS ended the minter's 2 sessions");
}

/// See the module documentation.
fn copies_end_apart_phase(caps: &Caps)
{
    let phase = "vfsd_session_copies_end_apart";
    let minter = minter_of(caps, phase);
    fund_copies(TREE, phase);
    let end_session = move |_| {
        let holding = Holding::open(minter, TREE, phase);
        let asked = Instant::now();
        holding.end(minter);
        let answered = asked.elapsed();
        let copies = holding.copies.clone();
        (copies, answered, holding)
    };
    assert_copies_end_apart(phase, end_session, move |_, holding| holding.settle(phase));
}

/// A session that holds a node on its endpoint to the root filesystem's driver.
struct Holding
{
    session: Session,
    tests: u64,
    /// Caps derived from the node's, then the node's own.
    copies: Vec<u64>,
}

impl Holding
{
    /// Open a session, and derive `count` caps from the cap of a node it reaches.
    fn open(minter: u64, count: usize, phase: &str) -> Self
    {
        let session = open(minter, phase);
        let tests =
            path_root(minter, &session, "/system/tests", ALL, vfsd_errors::SUCCESS).unwrap_or(0);
        let ipc_buf = std::os::seraph::current_ipc_buf();
        let (file, _, _) = ns_lookup(tests, b"svctest", u64::from(ALL), ipc_buf)
            .unwrap_or_else(|e| panic!("{phase}: NS_LOOKUP replied {e:#x}"));
        let mut copies = derive_many(file, syscall::RIGHTS_EP_SEND, count, phase);
        copies.push(file);
        Self {
            session,
            tests,
            copies,
        }
    }

    /// `END_SESSION`, which must succeed.
    fn end(&self, minter: u64)
    {
        minter_call(
            minter,
            &MinterRequest::End {
                session: self.session.id,
            },
            vfsd_errors::SUCCESS,
            "END_SESSION",
        );
    }

    /// Wait until the ended session's pages have left its node, and delete its
    /// caps.
    fn settle(self, phase: &str)
    {
        let Session {
            node,
            parent,
            original,
            ..
        } = self.session;
        await_node(
            node,
            0,
            phase,
            "the record page or the endpoints' run stayed charged after the copies ended",
        );
        for cap in [self.tests, parent, original, node]
        {
            let _ = syscall::cap_delete(cap);
        }
    }
}

/// Copies the large session of [`end_behind_a_tree_phase`] derives: at least 256
/// calls of the revoke, several timer ticks of the reaper's time, so the phase's
/// thread, which wakes on a tick, looks while they are ending.
const LARGE_TREE: usize = 4 * TREE;

/// Copies between two of the large session's that the phase reads.
const LARGE_STEP: usize = 1024;

/// The most rounds of that phase. One round in which the small session's end
/// passes the large one's is enough: a host that takes the reading thread's CPU
/// away only adds rounds, and a reaper that ends one capability before the next
/// has ended every copy by then in each.
const BEHIND_ROUNDS: u32 = 16;

/// How long that phase waits for the small session's end: a test wait bound.
const BEHIND_WAIT: Duration = Duration::from_secs(60);

/// See the module documentation.
fn end_behind_a_tree_phase(caps: &Caps)
{
    let phase = "vfsd_session_end_behind_a_tree";
    let minter = minter_of(caps, phase);
    fund_copies(LARGE_TREE, phase);
    // The large session's owner, at svctest's own level of the fair class.
    let owner_runs = Arc::new(AtomicBool::new(true));
    let runs = Arc::clone(&owner_runs);
    let owner = std::thread::spawn(move || {
        while runs.load(Ordering::Relaxed)
        {
            std::hint::spin_loop();
        }
    });
    let measured = std::thread::Builder::new()
        .spawn_at_priority(MEASURE_LEVEL, move || {
            let mut best = 0;
            for round in 1..=BEHIND_ROUNDS
            {
                let large = Holding::open(minter, LARGE_TREE, phase);
                let small = Holding::open(minter, 1, phase);
                large.end(minter);
                small.end(minter);
                let handed = Instant::now();
                while small.copies.iter().any(|&copy| is_live(copy))
                {
                    assert!(
                        handed.elapsed() < BEHIND_WAIT,
                        "{phase}: the small session's caps outlived it"
                    );
                    std::thread::sleep(Duration::from_millis(1));
                }
                let took = handed.elapsed();
                let left = large
                    .copies
                    .iter()
                    .step_by(LARGE_STEP)
                    .filter(|&&copy| is_live(copy))
                    .count();
                assert_copies_end(&large.copies, phase);
                let all = handed.elapsed();
                std::os::seraph::log!(
                    "{phase}: round {round}: the small session's end took {} us, {left} of the \
                     large one's copies read left then, all ended after {} us",
                    took.as_micros(),
                    all.as_micros()
                );
                large.settle(phase);
                small.settle(phase);
                best = best.max(left);
                if left > 0
                {
                    break;
                }
            }
            best
        })
        .unwrap_or_else(|e| panic!("{phase}: spawning the measuring thread failed: {e}"))
        .join();
    owner_runs.store(false, Ordering::Relaxed);
    let _ = owner.join();
    let left = measured.unwrap_or_else(|_| panic!("{phase}: the measuring thread panicked"));
    assert!(
        left > 0,
        "{phase}: in each of {BEHIND_ROUNDS} rounds every copy of the large session's had ended \
         before the small one's: its end waited for the tree, not for one turn"
    );
}

/// Copies of a filesystem session's liveness cap [`driver_caps_phase`] derives:
/// past what one `SYS_CAP_REVOKE` covers.
const LIVENESS_COPIES: usize = 600;

/// Bind this thread's upcall class to `endpoint`, or unbind it for 0. A
/// binding keeps a reference on the endpoint's object, whatever becomes of the
/// caps on it (docs/fault-handling.md § Liveness), and nothing sends this
/// thread an upcall while [`driver_caps_phase`] holds one.
fn hold_endpoint(endpoint: u64, what: &str)
{
    let own = std::os::seraph::thread::current_thread_cap();
    syscall::thread_set_fault_handler(own, endpoint, syscall_abi::FAULT_CLASS_UPCALL)
        .unwrap_or_else(|e| panic!("{what}: binding this thread's upcall class failed ({e})"));
}

/// Assert that the pages of the ended `session` leave its node once this thread
/// lets go of the endpoint it holds, of which `run` pages stay charged until
/// then, and that the filesystem session's page leaves `fs_node`.
fn assert_pages_settle(session: &Session, fs_node: u64, run: u64, held_floor: u64, phase: &str)
{
    // Until vfsd's reaper has released the run of the endpoint, which memmgr then
    // finds reachable.
    await_deferred_at_least(held_floor, phase);
    assert_eq!(
        node_usage(session.node, phase).2,
        run,
        "{phase}: the pages charged to the session's node while its endpoint's object lives"
    );
    hold_endpoint(0, phase);
    await_node(
        fs_node,
        0,
        phase,
        "the filesystem session's page outlived the session's endpoint",
    );
    await_node(
        session.node,
        0,
        phase,
        "the record page or the endpoints' run stayed charged after END_SESSION",
    );
}

/// See the module documentation.
fn driver_caps_phase(caps: &Caps)
{
    let phase = "vfsd_session_driver_caps";
    let minter = minter_of(caps, phase);
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let session = open(minter, phase);
    let opened_pages = node_usage(session.node, phase).2;

    let tests =
        path_root(minter, &session, "/system/tests", ALL, vfsd_errors::SUCCESS).unwrap_or(0);
    let run = node_usage(session.node, phase)
        .2
        .saturating_sub(opened_pages);
    assert_eq!(
        run,
        run_pages(phase),
        "{phase}: the pages the first reach of a driver charged to the session's node"
    );
    let (file, _, _) = ns_lookup(tests, b"svctest", u64::from(ALL), ipc_buf)
        .unwrap_or_else(|e| panic!("{phase}: NS_LOOKUP of svctest replied {e:#x}"));
    let fs_node = sub_node(
        std::os::seraph::startup_info().memmgr_endpoint,
        FS_NODE_MAX,
        phase,
    );
    let (fs_session_cap, liveness) = fs_session(file, charge_handle(fs_node, phase), ipc_buf)
        .unwrap_or_else(|e| panic!("{phase}: FS_SESSION replied {e:#x}"));
    // The driver goes on serving after the session's end, so nothing but its
    // own revoke of its liveness cap ends these, past what one call covers.
    let mut copies = derive_many(liveness, 0, LIVENESS_COPIES, phase);
    let _ = syscall::cap_delete(liveness);
    let opened = fs_open_in(file, fs_session_cap, ipc_buf)
        .unwrap_or_else(|e| panic!("{phase}: FS_OPEN replied {e:#x}"));
    copies.extend(derive_copies(opened, phase));
    let owner = owner_root(minter, &session, OWNER, vfsd_errors::SUCCESS).unwrap_or(0);
    // vfsd's roots are minted on the session's endpoint, the driver's caps on
    // the session's endpoint to the driver, which END_SESSION ends.
    let roots = [
        (tests, "the /system/tests anchor root"),
        (owner, "the owner root"),
    ];
    let drivers = [
        (file, "the node walked to from the anchor"),
        (fs_session_cap, "the filesystem-session cap"),
        (opened, "the open cap"),
    ];
    let held = [roots[0], roots[1], drivers[0], drivers[1], drivers[2]];
    for (cap, shown) in held
    {
        assert!(
            answered(cap, CALL_BOUND_MS),
            "{phase}: {shown} is not served while the session lives"
        );
    }
    assert_eq!(
        node_usage(session.node, phase).2,
        opened_pages.saturating_add(run),
        "{phase}: a second driver's endpoint charged the session's node again"
    );

    // The binding outlives every cap on the endpoint, so memmgr finds its run
    // reachable when vfsd's reaper releases it.
    hold_endpoint(file, phase);
    let held_floor =
        settled_deferred_bytes().saturating_add(run.saturating_mul(syscall_abi::PAGE_SIZE));
    syscall::cap_revoke_all(session.parent)
        .unwrap_or_else(|e| panic!("{phase}: revoking the parent failed ({e})"));
    for (cap, shown) in roots
    {
        assert!(
            !answered(cap, UNSERVED_BOUND_MS),
            "{phase}: {shown} outlived the revoke of the session's parent"
        );
    }
    minter_call(
        minter,
        &MinterRequest::End {
            session: session.id,
        },
        vfsd_errors::SUCCESS,
        "END_SESSION",
    );
    for (cap, shown) in drivers
    {
        assert!(
            !answered(cap, UNSERVED_BOUND_MS),
            "{phase}: {shown} is served after END_SESSION"
        );
    }
    assert_copies_end(&copies, phase);
    assert_pages_settle(&session, fs_node, run, held_floor, phase);
    for (cap, _) in held
    {
        let _ = syscall::cap_delete(cap);
    }
    for cap in [fs_node, session.parent, session.original, session.node]
    {
        let _ = syscall::cap_delete(cap);
    }
    std::os::seraph::log!(
        "{phase}: the parent's revoke killed the session's roots and END_SESSION every driver cap, run={run} pages"
    );
}

/// How many of `threads` wait on a wait set, once [`SETTLED_LOOKS`] looks in a
/// row find the same number and `enough` accepts it, within [`SETTLE_WAIT`].
/// A thread whose set always has a member to report never waits, so it is not
/// counted.
fn settled_waits(threads: &[u64], enough: impl Fn(usize) -> bool, phase: &str) -> usize
{
    let start = Instant::now();
    let mut last = 0;
    let mut looks = 0u32;
    loop
    {
        let waiting = threads
            .iter()
            .filter(|&&thread| {
                crate::thread_util::parked_syscall(thread)
                    .is_some_and(|(nr, _)| nr == syscall_abi::SYS_WAIT_SET_WAIT)
            })
            .count();
        looks = if waiting == last
        {
            looks.saturating_add(1)
        }
        else
        {
            1
        };
        last = waiting;
        if looks >= SETTLED_LOOKS && enough(waiting)
        {
            return waiting;
        }
        assert!(
            start.elapsed() < SETTLE_WAIT,
            "{phase}: {waiting} of vfsd's {} threads wait on a wait set after {SETTLE_WAIT:?}",
            threads.len()
        );
        std::thread::sleep(LOOK_INTERVAL);
    }
}

/// See the module documentation.
fn receive_revoked_phase(caps: &Caps)
{
    let phase = "vfsd_session_receive_revoked";
    let minter = minter_of(caps, phase);
    let authority = caps.debug_authority;
    assert_ne!(authority, 0, "{phase}: no debug authority");
    // The receive side vfsd is handed is the child of one svctest keeps, whose
    // revoke reaches vfsd's alone.
    let original = endpoint(phase);
    let kept = derive(original, syscall::RIGHTS_EP_RECEIVE, phase);
    let receive = derive(kept, syscall::RIGHTS_EP_RECEIVE, phase);
    let session = open_on(
        minter,
        original,
        receive,
        syscall::RIGHTS_EP_SEND_GRANT,
        phase,
    )
    .unwrap_or_else(|e| panic!("{phase}: OPEN_SESSION replied {e:#x}"));
    let other = open(minter, phase);
    let beside = path_root(minter, &other, "/data", ALL, vfsd_errors::SUCCESS).unwrap_or(0);
    let probe = derive(original, syscall::RIGHTS_EP_SEND, phase);
    assert!(
        answered(probe, CALL_BOUND_MS),
        "{phase}: the session is not served before the revoke"
    );

    let vfsd = super::crash::badge_named(authority, VFSD_NAME)
        .unwrap_or_else(|| panic!("{phase}: LIST_PROCESSES lists no vfsd"));
    let threads = threads_of(authority, vfsd, phase);
    // The thread that watches the drivers, and one for each set of sessions.
    let before = settled_waits(&threads, |waiting| waiting >= 2, phase);

    syscall::cap_revoke_all(kept)
        .unwrap_or_else(|e| panic!("{phase}: revoking the receive side failed ({e})"));
    let (publish, published) = std::sync::mpsc::channel();
    let caller = std::thread::spawn(move || {
        publish
            .send(std::os::seraph::thread::current_thread_cap())
            .unwrap_or_else(|e| panic!("publishing the caller's thread cap: {e}"));
        answered(probe, CALL_BOUND_MS)
    });
    let calling = published
        .recv()
        .unwrap_or_else(|e| panic!("{phase}: the caller's thread cap: {e}"));
    let start = Instant::now();
    while !crate::thread_util::parked_in_syscall(calling, syscall_abi::SYS_IPC_CALL, probe)
    {
        assert!(
            start.elapsed() < SETTLE_WAIT,
            "{phase}: the call on the endpoint was never queued"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    settled_waits(&threads, |waiting| waiting >= before, phase);
    assert_live_dir(beside, "a root of another session of the set");

    // The end of the original, the last cap that receives, ends the call.
    end(minter, &session, phase);
    let _ = syscall::cap_delete(kept);
    let served = caller
        .join()
        .unwrap_or_else(|_| panic!("{phase}: the queued call's thread panicked"));
    assert!(
        !served,
        "{phase}: vfsd answered on a receive side that was revoked"
    );
    for cap in threads.into_iter().chain([probe, beside])
    {
        let _ = syscall::cap_delete(cap);
    }
    end(minter, &other, phase);
    std::os::seraph::log!(
        "{phase}: vfsd's {before} threads on a wait set waited again with a call queued on an \
         endpoint whose receive side was revoked"
    );
}

/// See the module documentation.
fn silent_driver_phase(caps: &Caps)
{
    let phase = "vfsd_session_silent_driver";
    let minter = minter_of(caps, phase);
    let authority = caps.debug_authority;
    assert_ne!(authority, 0, "{phase}: no debug authority");
    let first = open(minter, phase);
    let [second, third] = [open(minter, phase), open(minter, phase)];
    let [reached, unreached] = [&second, &third]
        .map(|session| path_root(minter, session, "/", ALL, vfsd_errors::SUCCESS).unwrap_or(0));
    // `/` is synthetic, and `system` in it is the root filesystem's.
    assert_dir(reached, "system", "the second session's first walk");
    let first_node = first.node;
    let record = node_usage(first_node, phase).2;

    let driver = super::crash::badge_named(authority, ESP_DRIVER_NAME)
        .unwrap_or_else(|| panic!("{phase}: no driver of /esp is listed"));
    let threads = threads_of(authority, driver, phase);
    let silent = Suspended::new(&threads, phase);
    let begun = Instant::now();
    let waiting = std::thread::spawn(move || {
        let root = path_root(minter, &first, "/esp", ALL, vfsd_errors::SUCCESS).unwrap_or(0);
        (first, root)
    });
    // The first reach charges the session's node before it asks the driver.
    let started = Instant::now();
    while node_usage(first_node, phase).2 == record
    {
        assert!(
            started.elapsed() < SETTLE_WAIT,
            "{phase}: the first session's reach of the /esp driver never began"
        );
        std::thread::yield_now();
    }
    for (root, shown) in [
        (reached, "a session that reaches the root driver"),
        (unreached, "a session's first reach of the root driver"),
    ]
    {
        let asked = Instant::now();
        assert_dir(root, "system", shown);
        let took = asked.elapsed();
        assert!(
            took < UNSTALLED,
            "{phase}: {shown} was answered after {took:?}, another session waiting on a silent \
             driver"
        );
    }
    assert!(
        !waiting.is_finished(),
        "{phase}: PATH_ROOT /esp was answered with its driver suspended"
    );
    let held = begun.elapsed();
    drop(silent);
    let (first, esp) = waiting
        .join()
        .unwrap_or_else(|_| panic!("{phase}: PATH_ROOT /esp failed once its driver ran again"));
    assert_live_dir(esp, "the /esp root once its driver runs again");
    for cap in threads.into_iter().chain([esp, reached, unreached])
    {
        let _ = syscall::cap_delete(cap);
    }
    for session in [&first, &second, &third]
    {
        end(minter, session, phase);
    }
    std::os::seraph::log!(
        "{phase}: two sessions walked the root filesystem while a third waited on a silent driver \
         for {held:?}"
    );
}

/// See the module documentation.
fn driver_sets_phase(caps: &Caps)
{
    let phase = "vfsd_session_driver_sets";
    let minter = minter_of(caps, phase);
    let begun = Instant::now();
    let sessions: Vec<Session> = (0..SET_AND_ONE).map(|_| open(minter, phase)).collect();
    let roots: Vec<u64> = sessions
        .iter()
        .map(|session| owner_root(minter, session, OWNER, vfsd_errors::SUCCESS).unwrap_or(0))
        .collect();
    let elapsed = begun.elapsed().as_millis();
    for &root in &roots
    {
        assert_live_dir(root, "an owner root of one of the sessions");
    }
    let pages: u64 = sessions
        .iter()
        .map(|session| node_usage(session.node, phase).2)
        .sum();
    for root in roots
    {
        let _ = syscall::cap_delete(root);
    }
    for session in &sessions
    {
        end(minter, session, phase);
    }
    std::os::seraph::log!(
        "{phase}: {SET_AND_ONE} sessions reached the /data/owners driver on endpoints of their \
         own, pages={pages} on their nodes, opened and reached in {elapsed} ms"
    );
}

/// vfsd's threads that create a filesystem driver, suspended: vfsd begins the
/// restart of a driver that dies, tears the dead one down, and then waits for
/// one of them to create the new one, with no bound, so the restart stays
/// under way until [`HeldStarts::release`]. No other request of vfsd's uses
/// them but a `MOUNT` (`services/vfsd/src/worker_pool.rs`).
struct HeldStarts
{
    /// The threads' caps.
    threads: Vec<u64>,
    /// What keeps them from running.
    suspended: Suspended,
}

/// The caps of vfsd's [`DRIVER_STARTERS`] threads that create a driver, and
/// of its [`VFSD_REAPERS`] others that wait on a condition variable while
/// idle.
///
/// Idle, they are the threads of vfsd past [`VFSD_WORKERS_FROM`] parked in
/// `SYS_NOTIFICATION_WAIT`: the list is in the order the threads registered in,
/// and the reapers register after the others. Its other threads wait in a
/// receive or on the watch set. A thread that waits for a lock parks there too,
/// for as long as the lock is held, so the look is made again until it finds
/// those threads alone, within [`SETTLE_WAIT`].
fn idle_waiters(authority: u64, phase: &str) -> (Vec<u64>, Vec<u64>)
{
    let vfsd = super::crash::badge_named(authority, VFSD_NAME)
        .unwrap_or_else(|| panic!("{phase}: LIST_PROCESSES lists no vfsd"));
    let listed = threads_of(authority, vfsd, phase);
    let start = Instant::now();
    let mut starters = loop
    {
        let parked: Vec<u64> = listed
            .iter()
            .copied()
            .skip(VFSD_WORKERS_FROM)
            .filter(|&thread| {
                crate::thread_util::parked_syscall(thread)
                    .is_some_and(|(nr, _)| nr == syscall_abi::SYS_NOTIFICATION_WAIT)
            })
            .collect();
        if parked.len() == DRIVER_STARTERS + VFSD_REAPERS
        {
            break parked;
        }
        assert!(
            start.elapsed() < SETTLE_WAIT,
            "{phase}: {} of vfsd's {} threads wait on a condition variable, not {}",
            parked.len(),
            listed.len(),
            DRIVER_STARTERS + VFSD_REAPERS
        );
        std::thread::sleep(Duration::from_millis(10));
    };
    for cap in listed
    {
        if !starters.contains(&cap)
        {
            let _ = syscall::cap_delete(cap);
        }
    }
    let reapers = starters.split_off(DRIVER_STARTERS);
    (starters, reapers)
}

/// The caps of vfsd's reaper threads.
pub(super) fn vfsd_reapers(authority: u64, phase: &str) -> Vec<u64>
{
    let (starters, reapers) = idle_waiters(authority, phase);
    for cap in starters
    {
        let _ = syscall::cap_delete(cap);
    }
    reapers
}

impl HeldStarts
{
    /// Find the threads ([`idle_waiters`]) and suspend them.
    fn hold(authority: u64, phase: &str) -> Self
    {
        let (threads, reapers) = idle_waiters(authority, phase);
        for cap in reapers
        {
            let _ = syscall::cap_delete(cap);
        }
        let suspended = Suspended::new(&threads, phase);
        Self { threads, suspended }
    }

    /// Let the threads run on.
    fn release(self)
    {
        drop(self.suspended);
        for thread in self.threads
        {
            let _ = syscall::cap_delete(thread);
        }
    }
}

/// The caps of every thread `ATTACH_PROCESS` lists for `process`, in its
/// order: the main thread, then the others as they registered.
pub(super) fn threads_of(authority: u64, process: u64, phase: &str) -> Vec<u64>
{
    let mut threads = Vec::new();
    list_threads_after(authority, process, &mut threads, phase);
    threads
}

/// Add to `threads`, the first caps `ATTACH_PROCESS` lists for `process`, those
/// of the threads after them.
pub(super) fn list_threads_after(authority: u64, process: u64, threads: &mut Vec<u64>, phase: &str)
{
    loop
    {
        let request = IpcMessage::builder(procmgr_labels::ATTACH_PROCESS)
            .word(0, process)
            .word(1, threads.len() as u64)
            .build();
        let page = call(authority, &request, "ATTACH_PROCESS");
        assert_eq!(
            page.label,
            procmgr_errors::SUCCESS,
            "{phase}: ATTACH_PROCESS replied {:#x}",
            page.label
        );
        if page.caps().is_empty()
        {
            return;
        }
        threads.extend_from_slice(page.caps());
    }
}

/// The label vfsd refuses an `NS_STAT` of `root` with, `None` when it answers
/// it, within what is left of the wait `progress` bounds.
fn refusal(progress: &Progress, root: u64) -> Option<u64>
{
    let stat = IpcMessage::new(ipc::ns_labels::NS_STAT);
    let reply = call_in(progress, root, &stat, "NS_STAT of the owner root");
    (reply.label != 0).then_some(reply.label)
}

/// Send requests on `root`, an owner root whose driver was killed under
/// [`HeldStarts`], and require vfsd to refuse them `IoError`: `NS_STAT` until
/// the first refusal, since the driver can answer one before it dies, which
/// takes as long as the system makes progress ([`Progress`]), and from then on
/// every `NS_STAT` and every walk. Returns how many it refused.
fn refused_while_held(root: u64, phase: &str) -> u32
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let io_error = NsError::IoError.as_label();
    let first = Progress::start()
        .until(Duration::from_millis(1), |progress| refusal(progress, root))
        .unwrap_or_else(|why| {
            panic!("{phase}: the owner root is still served after its driver was killed: {why}")
        });
    assert_eq!(
        first, io_error,
        "{phase}: the first refusal on the owner root after its driver was killed"
    );
    let mut refused = 1u32;
    for _ in 0..HELD_ROUNDS
    {
        let stat = ns_stat(root, ipc_buf).map(|_| ());
        let walk = ns_lookup(root, b"files", u64::from(ALL), ipc_buf).map(|(cap, _, _)| {
            let _ = syscall::cap_delete(cap);
        });
        for (answer, shown) in [(stat, "an NS_STAT"), (walk, "an NS_LOOKUP")]
        {
            assert_eq!(
                answer,
                Err(io_error),
                "{phase}: {shown} on the owner root while its driver restarts"
            );
            refused = refused.saturating_add(1);
        }
    }
    refused
}

/// See the module documentation.
fn driver_restart_phase(caps: &Caps)
{
    let phase = "vfsd_session_driver_restart";
    let minter = minter_of(caps, phase);
    let authority = caps.debug_authority;
    assert_ne!(authority, 0, "{phase}: no debug authority");
    let session = open(minter, phase);
    let root = owner_root(minter, &session, OWNER, vfsd_errors::SUCCESS).unwrap_or(0);
    // The node walked to from the root is the driver's cap, on the session's
    // endpoint to the driver; the root is vfsd's anchor, which outlives it.
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let (before, _, _) = ns_lookup(root, b"files", u64::from(ALL), ipc_buf)
        .unwrap_or_else(|e| panic!("{phase}: NS_LOOKUP of files replied {e:#x}"));
    assert!(
        answered(before, CALL_BOUND_MS),
        "{phase}: the owner's files directory is not served before the restart"
    );

    let seen = data_drivers(authority);
    let &[driver] = seen.as_slice()
    else
    {
        panic!(
            "{phase}: {} processes are listed as the {OWNERS} driver",
            seen.len()
        );
    };
    let held = HeldStarts::hold(authority, phase);
    super::logd_restart::kill(
        authority,
        driver,
        "vfsd_session_driver_restart: the /data/owners fatfs",
    );
    let refused = refused_while_held(root, phase);
    assert!(
        new_data_driver(authority, &seen).is_none(),
        "{phase}: vfsd created a driver with the threads that create one stopped"
    );
    held.release();
    let after = owner_root_after_restart(minter, &session, root, authority, &seen, phase);
    assert!(
        !answered(before, UNSERVED_BOUND_MS),
        "{phase}: the files directory from the dead driver is still served"
    );
    assert_dir(
        root,
        "files",
        "the owner root, walked again after the restart",
    );
    assert_dir(after, "settings", "the owner root after the restart");
    for cap in [before, root, after]
    {
        let _ = syscall::cap_delete(cap);
    }
    end(minter, &session, phase);
    set_cwd_to_owners();
    std::os::seraph::log!(
        "{phase}: {refused} requests refused IoError during the restart, and the session's next \
         walk reached the restarted driver"
    );
}

/// `OWNER_ROOT` on `session` once a driver of [`OWNERS`] other than the
/// `seen` ones is listed and the call succeeds, however long the restart takes
/// while the system makes progress ([`Progress`]). An `NS_STAT` of `root`, an
/// owner root of the session, that vfsd refuses until then must be refused
/// `IoError`.
fn owner_root_after_restart(
    minter: u64,
    session: &Session,
    root: u64,
    authority: u64,
    seen: &[u64],
    phase: &str,
) -> u64
{
    let request = minter_message(&MinterRequest::OwnerRoot {
        session: session.id,
        rights: ALL,
        owner: OWNER,
    });
    let mut last = None;
    Progress::start()
        .until(Duration::from_millis(10), |progress| {
            if let Some(refused) = refusal(progress, root)
            {
                assert_eq!(
                    refused,
                    NsError::IoError.as_label(),
                    "{phase}: an NS_STAT of the owner root while its driver restarts"
                );
            }
            new_data_driver(authority, seen)?;
            let reply = call_in(progress, minter, &request, "OWNER_ROOT");
            if reply.label == vfsd_errors::SUCCESS
            {
                return Some(root_of(&reply, "OWNER_ROOT after the restart"));
            }
            for &cap in reply.caps()
            {
                let _ = syscall::cap_delete(cap);
            }
            last = Some(reply.label);
            None
        })
        .unwrap_or_else(|why| {
            panic!("{phase}: no OWNER_ROOT succeeded after the kill (last reply {last:#x?}): {why}")
        })
}

/// `OWNERS_STATE` through `minter`.
fn owners_state(minter: u64) -> OwnersState
{
    let reply = call(
        minter,
        &minter_message(&MinterRequest::OwnersState),
        "OWNERS_STATE",
    );
    OwnersState::from_reply(&reply)
        .unwrap_or_else(|| panic!("OWNERS_STATE replied {:#x}", reply.label))
}

/// Wait up to [`SETTLE_WAIT`] for `bit` on the Notification `sig`.
fn await_notice(sig: u64, bit: u64, what: &str)
{
    let ms = u64::try_from(SETTLE_WAIT.as_millis()).unwrap_or(u64::MAX - 1);
    let bits = syscall::notification_wait_timeout(sig, ms)
        .unwrap_or_else(|e| panic!("{what}: no owners notice in {SETTLE_WAIT:?} ({e})"));
    assert_eq!(bits & bit, bit, "{what}: the notice's bits are {bits:#x}");
}

/// See the module documentation.
fn owners_watch_phase(caps: &Caps)
{
    let phase = "vfsd_owners_watch";
    let minter = minter_of(caps, phase);
    let (sig, notify) = notification();
    let reply = minter_call(
        minter,
        &MinterRequest::Watch {
            notification: notify,
        },
        vfsd_errors::SUCCESS,
        "WATCH_OWNERS",
    );
    let watch = reply.word(0);
    let before = owners_state(minter);
    assert!(
        before.present,
        "{phase}: OWNERS_STATE reads {OWNERS} absent"
    );
    let session = open(minter, phase);
    let root = owner_root(minter, &session, OWNER, vfsd_errors::SUCCESS).unwrap_or(0);

    force_unmount_data(caps);
    await_notice(sig, OWNERS_LOST, "the unmount of /data/owners");
    let lost = owners_state(minter);
    assert_eq!(
        lost,
        OwnersState {
            present: false,
            losses: before.losses.saturating_add(1),
        },
        "{phase}: OWNERS_STATE after the unmount"
    );
    owner_root(minter, &session, OWNER, vfsd_errors::NO_MOUNT);
    assert_eq!(
        ns_stat(root, std::os::seraph::current_ipc_buf()),
        Err(NsError::NotFound.as_label()),
        "{phase}: an owner root while {OWNERS} is unmounted"
    );
    let _ = syscall::cap_delete(root);
    await_sessiond_unmount(caps, phase);

    mount_data(caps, OWNERS);
    set_cwd_to_owners();
    await_notice(sig, OWNERS_RETURNED, "the remount of /data/owners");
    assert!(
        owners_state(minter).present,
        "{phase}: OWNERS_STATE reads {OWNERS} absent after the remount"
    );
    await_sessiond_mount(caps, phase);
    super::session_servers::owner_server_restarts(caps, phase);

    end(minter, &session, phase);
    for want in [vfsd_errors::SUCCESS, vfsd_errors::NO_SESSION]
    {
        let label = call(
            minter,
            &minter_message(&MinterRequest::Unwatch { watch }),
            "UNWATCH_OWNERS",
        )
        .label;
        assert_eq!(label, want, "{phase}: UNWATCH_OWNERS replied {label:#x}");
    }
    let _ = syscall::cap_delete(sig);
    std::os::seraph::log!("{phase}: the watch saw /data/owners lost and returned");
}
