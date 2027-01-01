// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/held_clients.rs

//! The clients of a filesystem driver other than vfsd, for the device phase
//! [`super::vfsd_held_disk`] holds: each has one operation to do while the disks
//! are held past every bound it puts on a file server, and must do it
//! (docs/power-management.md § What a client sees).
//!
//! - procmgr creates a process from a file node looked up before the phase, so
//!   that its reads are what waits.
//! - std walks to a program, and procmgr creates it.
//! - sessiond opens a session: it walks to the session's view service and to the
//!   leader, and has procmgr create both.
//! - A session's view service reads a block of an app's file, looked up before
//!   the phase.
//! - Another session's view service resolves a file of an app it has not reached
//!   before, so that it walks to the app's store, has procmgr verify the seal and
//!   reads it.
//! - svcmgr restarts the `crasher-worker` fixture, when it is staged.
//! - crashd writes the core of a `crashme` started before the phase. Its bound on
//!   a core is the longest of all, so it sets how long the disks are held.
//!
//! What each needs is prepared before the phase, and nothing is asserted in it.

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ipc::{IpcMessage, procmgr_errors, procmgr_labels};
use namespace_protocol::NamespaceRights;
use svctest_fixtures::Fixture;
use svctest_fixtures::apps::{CRASHME_APP, CRASHME_EXEC, IDENTITY_APP, IDENTITY_EXEC};

use super::crash::badges_named;
use super::critical_creates::discard_child;
use super::procmgr::{SPAWN_TARGET_PATH, create_call, spawn_target_file};
use super::sessiond::{Session, open_with_view, operator};
use super::vfsd_held_disk::{PHASE, Timed, timed};
use super::{crashd, fixtures, svcmgr};
use crate::bootstrap::Caps;
use crate::ipc_util::fs::fs_read_bytes;
use crate::ipc_util::ns::ns_lookup_path;

/// How long the fixture svcmgr restarts has to be gone after its fault, for
/// crashd to have ended its report before `crashme` faults: past crashd's bounds
/// on a report whose log no sink writes (docs/limits.md § crashd).
const GONE: Duration = Duration::from_secs(15);

/// How long the look for it is put off each time.
const POLL: Duration = Duration::from_millis(50);

/// The bytes read of the app's file.
const READ_BYTES: u64 = 64;

/// The first bytes of a program's file.
const PROGRAM_MAGIC: &[u8] = b"\x7fELF";

/// The name `LIST_PROCESSES` gives an instance of the fixture, its recipe's
/// `argv`.
const SERVICE_NAME: &[u8] = b"service-modes";

/// What the leader echoes once its session runs.
const MARKER: &str = "held-disk-echo-ok";

/// The `crasher-worker` fixture before the phase.
struct Service
{
    fixture: u64,
    nonce: u64,
}

/// What the clients need, had before the phase.
pub(super) struct Prepared
{
    /// `spawn-target`'s node and its size.
    program: (u64, u64),
    operator: u64,
    /// A session that runs, and the node of an app's file in its view, with the
    /// file's first bytes.
    reading: Session,
    app_file: u64,
    app_bytes: Vec<u8>,
    /// Another, and the root of an app's tree in its view, which the view service
    /// mints without a look at the store. Not the view of `reading`, whose one
    /// thread for the apps the read holds.
    reaching: Session,
    app_root: u64,
    service: Option<Service>,
    crashing: Child,
    cores: BTreeSet<String>,
}

/// The node at `path` below `dir`, a view's directory.
fn reach(dir: u64, path: &str) -> Result<u64, (u64, u64)>
{
    let rights = u64::from(NamespaceRights::ALL.raw());
    let ipc_buf = std::os::seraph::current_ipc_buf();
    ns_lookup_path(dir, path.as_bytes(), rights, ipc_buf).map(|(node, ..)| node)
}

/// The first bytes of the app file `node`, or its server's refusal.
fn read_app(node: u64) -> Result<Vec<u8>, u64>
{
    fs_read_bytes(node, 0, READ_BYTES, std::os::seraph::current_ipc_buf())
}

impl Prepared
{
    /// Boxed, so that the frames of the phase stay small.
    pub(super) fn new(caps: &Caps) -> Box<Self>
    {
        let operator = operator(caps, PHASE);
        let session_with = |path: &str| {
            let (session, view) = open_with_view(caps, PHASE);
            let node = reach(view, path)
                .unwrap_or_else(|(e, at)| panic!("{PHASE}: {path} in a view: {e:#x} at {at}"));
            let _ = syscall::cap_delete(view);
            (session, node)
        };
        let (reading, app_file) = session_with(&format!("apps/{CRASHME_APP}/{CRASHME_EXEC}"));
        let app_bytes = read_app(app_file)
            .unwrap_or_else(|e| panic!("{PHASE}: reading {CRASHME_APP}'s file: {e:#x}"));
        let (reaching, app_root) = session_with(&format!("apps/{IDENTITY_APP}"));
        let service = fixtures::staged(Fixture::CrasherWorker).then(|| {
            let fixture = svcmgr::worker_fixture(PHASE);
            let nonce = svcmgr::probe_nonce(fixture, PHASE, "PROBE_INSTANCE before the phase");
            Service { fixture, nonce }
        });
        let cores = crashd::cores();
        Box::new(Self {
            program: spawn_target_file(),
            operator,
            reading,
            app_file,
            app_bytes,
            reaching,
            app_root,
            service,
            crashing: start_crashme(),
            cores,
        })
    }

    /// Have the service fault, and wait until it is gone, for at most [`GONE`]:
    /// svcmgr then has its restart to do, and crashd has no report left. Called
    /// with the disks held.
    pub(super) fn end_service(&self, caps: &Caps) -> bool
    {
        let Some(service) = &self.service
        else
        {
            return true;
        };
        let listed = || badges_named(caps.debug_authority, SERVICE_NAME);
        let before = listed();
        svcmgr::fault_worker(service.fixture, PHASE);
        let faulted = Instant::now();
        while faulted.elapsed() < GONE
        {
            let now = listed();
            if before.iter().any(|badge| !now.contains(badge))
            {
                return true;
            }
            std::thread::sleep(POLL);
        }
        false
    }

    /// Have every client begin its operation.
    pub(super) fn send(self: Box<Self>) -> Box<Sent>
    {
        let Self {
            program: (file, size),
            operator,
            reading,
            app_file,
            app_bytes,
            reaching,
            app_root,
            service,
            mut crashing,
            cores,
        } = *self;
        let created = timed(move || {
            create_call(
                std::os::seraph::startup_info().procmgr_endpoint,
                procmgr_labels::CREATE_FROM_FILE,
                &[size],
                SPAWN_TARGET_PATH,
                &[file],
            )
        });
        let ran = timed(|| {
            Command::new(SPAWN_TARGET_PATH)
                .stdout(Stdio::null())
                .spawn()
                .and_then(|mut child| child.wait())
        });
        let opened = timed(move || Session::try_open(operator, PHASE));
        let read = timed(move || read_app(app_file));
        let reached = timed(move || reach(app_root, IDENTITY_EXEC));
        let let_go = crashing
            .stdin
            .take()
            .ok_or(std::io::ErrorKind::BrokenPipe.into())
            .and_then(|mut stdin| stdin.write_all(b"\n"));
        let crashed = timed(move || let_go.and_then(|()| crashing.wait()));
        Box::new(Sent {
            created,
            ran,
            opened,
            reading,
            read,
            app_file,
            app_bytes,
            reaching,
            app_root,
            reached,
            service,
            crashed,
            cores,
        })
    }
}

/// `crashme`, started and waiting for a line to fault.
fn start_crashme() -> Child
{
    let mut child = Command::new("/system/tests/fixtures/programs/crashme")
        .arg("exception-on-line")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap_or_else(|e| panic!("{PHASE}: spawning crashme: {e}"));
    let mut stdout = BufReader::new(child.stdout.take().expect("piped stdout"));
    let mut line = String::new();
    stdout
        .read_line(&mut line)
        .unwrap_or_else(|e| panic!("{PHASE}: reading crashme's stdout: {e}"));
    assert_eq!(line, "ready\n", "{PHASE}: crashme did not start");
    // It writes a line more before it faults, which a closed pipe would fail.
    child.stdout = Some(stdout.into_inner());
    child
}

/// The operations under way.
pub(super) struct Sent
{
    created: JoinHandle<Timed<Result<IpcMessage, i64>>>,
    ran: JoinHandle<Timed<std::io::Result<ExitStatus>>>,
    opened: JoinHandle<Timed<Result<Session, (u64, u64)>>>,
    reading: Session,
    read: JoinHandle<Timed<Result<Vec<u8>, u64>>>,
    app_file: u64,
    app_bytes: Vec<u8>,
    reaching: Session,
    app_root: u64,
    reached: JoinHandle<Timed<Result<u64, (u64, u64)>>>,
    service: Option<Service>,
    crashed: JoinHandle<Timed<std::io::Result<ExitStatus>>>,
    cores: BTreeSet<String>,
}

/// The result of `what`, which must have waited for at least `least`.
fn waited<T>(what: &str, operation: JoinHandle<Timed<T>>, least: Duration) -> T
{
    let (result, took) = operation
        .join()
        .unwrap_or_else(|_| panic!("{PHASE}: the thread of {what} panicked"));
    assert!(took >= least, "{PHASE}: {what} did not wait: {took:?}");
    std::os::seraph::log!("{PHASE}: {what} took {} ms", took.as_millis());
    result
}

impl Sent
{
    /// Assert, once the phase is over, that each client did its operation, and
    /// that each waited for at least `least`, which the disks were held for.
    pub(super) fn assert_done(self: Box<Self>, least: Duration)
    {
        let created = waited("procmgr's create", self.created, least)
            .unwrap_or_else(|e| panic!("{PHASE}: CREATE_FROM_FILE failed: {e}"));
        assert_eq!(
            created.label,
            procmgr_errors::SUCCESS,
            "{PHASE}: CREATE_FROM_FILE in the phase"
        );
        discard_child(&created);

        let ran = waited("a program's spawn", self.ran, least)
            .unwrap_or_else(|e| panic!("{PHASE}: spawning {SPAWN_TARGET_PATH}: {e}"));
        assert!(ran.success(), "{PHASE}: {SPAWN_TARGET_PATH} gave {ran}");

        let mut session = waited("sessiond's open of a session", self.opened, least)
            .unwrap_or_else(|(label, code)| {
                panic!("{PHASE}: OPEN_SESSION replied {label:#x} ({code})")
            });
        session.send(&format!("echo {MARKER}"), PHASE);
        session.expect(MARKER, PHASE);
        session.close(PHASE);

        let read = waited("a view's read of an app", self.read, least);
        assert_eq!(
            read,
            Ok(self.app_bytes),
            "{PHASE}: an app's file read in the phase"
        );
        let _ = syscall::cap_delete(self.app_file);
        self.reading.close(PHASE);

        let reached = waited("a view's first reach of an app", self.reached, least).unwrap_or_else(
            |(e, at)| panic!("{PHASE}: {IDENTITY_EXEC} of an app in the phase: {e:#x} at {at}"),
        );
        let program = read_app(reached);
        assert!(
            matches!(&program, Ok(bytes) if bytes.starts_with(PROGRAM_MAGIC)),
            "{PHASE}: the file of an app reached in the phase: {program:x?}"
        );
        for cap in [reached, self.app_root]
        {
            let _ = syscall::cap_delete(cap);
        }
        self.reaching.close(PHASE);

        if let Some(Service { fixture, nonce }) = self.service
        {
            let next = svcmgr::probe_restarted(fixture, PHASE, "PROBE_INSTANCE after the phase");
            assert_ne!(
                next, nonce,
                "{PHASE}: the service was not restarted in the phase"
            );
            svcmgr::assert_worker_recorded(next, PHASE);
            let _ = syscall::cap_delete(fixture);
        }

        let status = waited("crashd's core", self.crashed, least)
            .unwrap_or_else(|e| panic!("{PHASE}: letting crashme go: {e}"));
        crashd::assert_new_core(&self.cores, status, PHASE);
    }
}
