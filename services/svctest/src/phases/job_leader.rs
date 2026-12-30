// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/job_leader.rs

//! The `job-leader` session, through which svctest starts its app children
//! as processes of a session. svctest is a service, outside every session,
//! and a child `CREATE_FROM_APP` makes starts only once a view installer has
//! committed its view (`procmgr_errors::VIEW_PENDING`,
//! services/procmgr/docs/ipc-interface.md § Label 50), which only sessiond,
//! the session creator's holder, mints: so the children start in a session,
//! launched by its view service, as an app's processes start
//! (docs/testing.md § Harnesses in sessions).
//!
//! svctest opens a session of the services layer's `job-leader` profile
//! (`rootfs/system/config/sessiond/tests/job-leader.profile`), whose leader is
//! the fixtures set's hidden entry running program-modes with no argument: a
//! relay (services/fixtures/program-modes/README.md § job leader) that binds
//! a socket in its view's `/runtime`. svctest takes the session's view root
//! through sessiond's `HOLD_ROOTS`, connects to the socket, and sends its
//! requests through it: the leader makes each as its own on procmgr, and
//! launches the child of a create into a job of the view service's of its
//! own before it answers, so svctest starts the child through its launcher
//! handle. Each child the leader creates starts a job of the session
//! (sessiond marks the leader a job root); the jobs phase uses that
//! (`super::jobs`). A child that is to be one process alone, not a job,
//! is created through the [`Host`], a job's first process the leader
//! launched, which relays in the same way and launches each child into its
//! job as a member. A program-role `CREATE_PROCESS` relayed through the
//! leader is refused ([`program_create_refused`]).

use std::time::Duration;

use ipc::{IpcMessage, fs_errors, fs_labels, procmgr_errors, procmgr_labels};
use objsig::app::Set;
use std::os::seraph::{current_ipc_buf, namespace_lookup_dir, namespace_lookup_file};
use svctest_fixtures::apps::{IDENTITY_APP, IDENTITY_ENTRY};

use super::app_create::{Creator, Launch, Reply, create_app_at, created};
use super::app_read::{DIRECTORY_RIGHTS, fixtures_set, row};
use super::progress::Progress;
use super::sessiond::Session;
use crate::bootstrap::Caps;

/// The profile of the session.
const PROFILE: &[u8] = b"job-leader";

/// The socket the leader binds, from the view's root.
const SOCKET: &str = "runtime/job-leader";

/// The label of the host's call that passes svctest a SEND on the endpoint
/// it relays from (services/fixtures/program-modes/src/relay.rs).
const HOST_READY: u64 = 10;

/// The relay's answer to a create whose launch the view service refused,
/// its code in `data[0]`.
pub(super) const LAUNCH_REFUSED: u64 = 0x1_0000;

/// The order to launch the launcher handle it carries into the relay's job.
const RELAY_LAUNCH: u64 = 0x1_0001;

/// The order to end the relay.
const RELAY_EXIT: u64 = 0x1_0002;

/// The order to install the host's launch view on the child of the launcher
/// handle it carries (`INHERIT_VIEW`).
const RELAY_INHERIT: u64 = 0x1_0004;

/// How long svctest waits for the host's ready call.
const WAIT: Duration = Duration::from_secs(10);

/// An open session of the `job-leader` profile, the root of its view, and
/// the SEND svctest relays through its leader.
pub(super) struct JobLeader
{
    session: Session,
    root: u64,
    relay: u64,
}

impl JobLeader
{
    /// Open a session of the profile through sessiond's operator SEND among
    /// `caps`, and connect to its leader's socket (`phase`, for the
    /// messages).
    ///
    /// # Panics
    ///
    /// When sessiond refuses the session, or the leader binds no socket before
    /// [`Progress`] ends the wait.
    pub(super) fn open(caps: &Caps, phase: &str) -> Self
    {
        Self::open_profile(caps, PROFILE, phase)
    }

    /// [`JobLeader::open`], a session of the profile `profile`, whose leader
    /// is the job-leader profile's.
    pub(super) fn open_profile(caps: &Caps, profile: &[u8], phase: &str) -> Self
    {
        let operator = super::sessiond::operator(caps, phase);
        let session = Session::open_profile(operator, profile, phase);
        let root = super::sessiond::view_root(operator, session.key, phase);
        let relay = connect(root, phase);
        Self {
            session,
            root,
            relay,
        }
    }

    /// The tree `/apps/<identifier>` of the session's view: the view
    /// service's tree of the app, served from its store directory and
    /// checked against its seal (services/viewd/docs/apps.md); the caller
    /// deletes it.
    pub(super) fn app_tree(&self, identifier: &str, phase: &str) -> u64
    {
        let path = format!("apps/{identifier}");
        namespace_lookup_dir(self.root, &path, DIRECTORY_RIGHTS)
            .unwrap_or_else(|e| panic!("{phase}: look up {path} in the job leader's view: {e}"))
    }

    /// The SEND svctest relays a request through, which the leader sends
    /// procmgr as its own.
    pub(super) fn relay(&self) -> u64
    {
        self.relay
    }

    /// The session's key, which sessiond lists it under.
    pub(super) fn key(&self) -> u64
    {
        self.session.key
    }

    /// Whether the leader answers a relayed request within two seconds: one
    /// that a stop of the leader would hold.
    pub(super) fn answers(&self) -> bool
    {
        let msg = IpcMessage::builder(procmgr_labels::QUERY_IDENTITY)
            .word(0, procmgr_labels::IDENTITY_OF_APP)
            .build();
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
        unsafe { ipc::ipc_call_timeout(self.relay, &msg, current_ipc_buf(), 2000) }
            .is_ok_and(|reply| reply.label == procmgr_errors::SUCCESS)
    }

    /// End the relay, and require the session's end to give status 0.
    pub(super) fn close(self, phase: &str)
    {
        let _ = syscall::cap_delete(self.root);
        order_exit(self.relay, "the job leader", phase);
        let _ = syscall::cap_delete(self.relay);
        let status = self.session.wait(phase);
        assert!(
            status.success(),
            "{phase}: the job leader's session ended with {status}"
        );
    }
}

/// The host: a job's first process the leader launched, an entry of the
/// fixtures set (the identity app's, unless [`Host::start_as`] names
/// another) running the `host` operation of program-modes' `app` mode,
/// which relays svctest's requests as a member of its job and launches each
/// child a create of it makes into the job, a process of its own.
pub(super) struct Host
{
    reply: Reply,
    launcher: u64,
    relay: u64,
    _creator: Creator,
}

impl Host
{
    /// Create the host through `leader`, start it, and take the SEND it
    /// passes (`phase`, for the messages).
    pub(super) fn start(leader: &JobLeader, phase: &str) -> Self
    {
        Self::start_as(leader, IDENTITY_APP, IDENTITY_ENTRY, phase)
    }

    /// [`Host::start`], the host the entry `entry` of the fixtures set's
    /// app `identifier`, whose executable is program-modes. The leader's
    /// relay launches the host before it answers the create, so its start finds
    /// a committed view.
    pub(super) fn start_as(leader: &JobLeader, identifier: &str, entry: &str, phase: &str) -> Self
    {
        let data = fixtures_set();
        let set = Set::parse(data.bytes())
            .unwrap_or_else(|_| panic!("{phase}: the fixtures set does not parse"));
        let launch = Launch {
            app: row(&set, identifier).unwrap_or_else(|| panic!("{phase}: no row of {identifier}")),
            identifier,
            entry,
        };
        let creator = Creator::granting();
        let reply = create_app_at(
            leader.relay(),
            &launch.app,
            &launch.target(),
            (0, None, Some(&creator)),
            &["app", "host"],
        );
        let launcher = created(&reply, "the host");
        let started = call(
            launcher,
            &IpcMessage::new(procmgr_labels::START_PROCESS),
            "START_PROCESS of the host",
            phase,
        );
        assert_eq!(
            started.label,
            procmgr_errors::SUCCESS,
            "{phase}: START_PROCESS of the host replied {:#x}",
            started.label
        );
        let timeout = u64::try_from(WAIT.as_millis()).unwrap_or(u64::MAX);
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
        let ready =
            unsafe { ipc::ipc_recv_timeout(creator.endpoint(), current_ipc_buf(), timeout) }
                .unwrap_or_else(|e| panic!("{phase}: the host never called ({e})"));
        let relay = match (ready.label, ready.caps())
        {
            (HOST_READY, &[relay]) => relay,
            (label, caps) => panic!(
                "{phase}: the host called with label {label} and {} caps",
                caps.len()
            ),
        };
        // SAFETY: as above; the receive left a reply pending.
        unsafe { ipc::ipc_reply(&IpcMessage::new(0), current_ipc_buf()) }
            .unwrap_or_else(|e| panic!("{phase}: answering the host failed ({e})"));
        Self {
            reply,
            launcher,
            relay,
            _creator: creator,
        }
    }

    /// The SEND svctest relays a request through, which the host sends
    /// procmgr as its own.
    pub(super) fn relay(&self) -> u64
    {
        self.relay
    }

    /// `LAUNCH_VIEW` of the child whose launcher handle is `launcher` into
    /// the host's job: the view service's code (`what`, in `phase`, for
    /// the messages).
    pub(super) fn launch(&self, launcher: u64, what: &str, phase: &str) -> u64
    {
        self.order(RELAY_LAUNCH, launcher, what, phase)
    }

    /// `INHERIT_VIEW` of the host's own launch view on the child whose
    /// launcher handle is `launcher`: the view service's code (`what`, in
    /// `phase`, for the messages).
    pub(super) fn inherit(&self, launcher: u64, what: &str, phase: &str) -> u64
    {
        self.order(RELAY_INHERIT, launcher, what, phase)
    }

    /// The order `label` carrying a copy of `launcher`: the relay's answer.
    fn order(&self, label: u64, launcher: u64, what: &str, phase: &str) -> u64
    {
        let copy = syscall::cap_derive(launcher, syscall::RIGHTS_EP_SEND_GRANT)
            .unwrap_or_else(|e| panic!("{phase}: {what}: copying the handle failed ({e})"));
        let reply = call(
            self.relay,
            &IpcMessage::builder(label).cap(copy).build(),
            what,
            phase,
        );
        // A moved cap's handle is stale, and one a failed call left here is
        // freed.
        let _ = syscall::cap_delete(copy);
        reply.label
    }

    /// The host's launcher handle, which names its job.
    pub(super) fn launcher(&self) -> u64
    {
        self.launcher
    }

    /// Delete the caps of the host, which was destroyed.
    pub(super) fn release(self)
    {
        let _ = syscall::cap_delete(self.relay);
        for &cap in self.reply.caps()
        {
            let _ = syscall::cap_delete(cap);
        }
    }

    /// End the host, and require it to exit 0.
    pub(super) fn close(self, phase: &str)
    {
        order_exit(self.relay, "the host", phase);
        let _ = syscall::cap_delete(self.relay);
        let reason = super::budget::finish(self.launcher, "the host");
        assert_eq!(
            reason, 0,
            "{phase}: the host exited with reason {reason:#x}"
        );
        for &cap in self.reply.caps()
        {
            let _ = syscall::cap_delete(cap);
        }
    }
}

/// A program-role create from a process of a session is refused: svctest
/// relays a `CREATE_PROCESS` of `/system/tests/fixtures/programs/spawn-target`,
/// from a memory grant built as the create-verification step builds it,
/// through `leader`, which sends it on procmgr as its own, and the reply is
/// `SIGNATURE_REFUSED` with no child (`phase`, for the messages).
///
/// # Panics
///
/// When the reply is not that refusal, or carries a child.
pub(super) fn program_create_refused(leader: &JobLeader, phase: &str)
{
    let image = std::fs::read(super::procmgr::SPAWN_TARGET_PATH)
        .unwrap_or_else(|e| panic!("{phase}: reading the spawn-target program failed: {e}"));
    let len = image.len() as u64;
    let pages = len.div_ceil(syscall_abi::PAGE_SIZE);
    let (grant, region_id) =
        super::memmgr::try_request_contiguous(u32::try_from(pages).expect("page count fits u32"))
            .unwrap_or_else(|label| panic!("{phase}: REQUEST_MEMORY_CAPS status {label:#x}"));
    super::procmgr::edit_grant(grant, pages, image.len(), &|dst| {
        dst.copy_from_slice(&image);
    });
    // Defect guarded: a process of a session creates a program of the
    // services layer's image, which only a service outside every session may.
    let reply = super::procmgr::create_process_of_grant_at(
        leader.relay(),
        grant,
        len,
        Some(super::procmgr::SPAWN_TARGET_PATH),
    );
    super::memmgr::release_grant(grant, region_id);
    assert_eq!(
        reply.label,
        procmgr_errors::SIGNATURE_REFUSED,
        "{phase}: a program CREATE_PROCESS from a session process replied {}",
        reply.label
    );
    assert!(
        reply.caps().is_empty(),
        "{phase}: the refused program create carried {} caps: it made a child",
        reply.caps().len()
    );
}

/// Connect to the leader's socket from the view root `root`, waiting for the
/// leader to bind it: the SEND `FS_CONNECT` gives.
fn connect(root: u64, phase: &str) -> u64
{
    let mut last = None;
    let node = Progress::start()
        .until(Duration::from_millis(10), |_| {
            match namespace_lookup_file(root, SOCKET)
            {
                Ok((node, _)) => Some(node),
                Err(e) =>
                {
                    last = Some(e);
                    None
                }
            }
        })
        .unwrap_or_else(|why| {
            panic!("{phase}: the job leader bound no /{SOCKET} (last lookup {last:?}): {why}")
        });
    let reply = call(
        node,
        &IpcMessage::new(fs_labels::FS_CONNECT),
        "FS_CONNECT",
        phase,
    );
    let _ = syscall::cap_delete(node);
    match (reply.label, reply.caps())
    {
        (fs_errors::SUCCESS, &[send]) => send,
        (label, caps) => panic!(
            "{phase}: FS_CONNECT to /{SOCKET} replied {label:#x} with {} caps",
            caps.len()
        ),
    }
}

/// Order the relay `relay` (`what`) to end, and require `SUCCESS`.
fn order_exit(relay: u64, what: &str, phase: &str)
{
    let reply = call(relay, &IpcMessage::new(RELAY_EXIT), what, phase);
    assert_eq!(
        reply.label,
        procmgr_errors::SUCCESS,
        "{phase}: the exit order to {what} replied {:#x}",
        reply.label
    );
}

/// The reply to `msg` sent on `target` (`what`, in `phase`, for the
/// messages).
fn call(target: u64, msg: &IpcMessage, what: &str, phase: &str) -> IpcMessage
{
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer page.
    unsafe { ipc::ipc_call(target, msg, current_ipc_buf()) }
        .unwrap_or_else(|e| panic!("{phase}: {what}: ipc_call failed ({e})"))
}
