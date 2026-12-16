// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/critical_creates.rs

//! Process creation while memory is critical (`services/procmgr/docs/ipc-interface.md` § Label 13,
//! `services/svcmgr/docs/restart-protocol.md`).
//!
//! The checks the `logd_reserve` phase makes in its window
//! (`super::logd_restart`), while the `memhog` fixture holds the pool at the
//! system reserve ([`super::oom::critical_window`]). They share that window
//! because svcmgr restarts memhog at most three times a window
//! (`services/svcmgr/docs/service-definitions.md` § `restart`), and the boot's
//! other memhog windows spend them.
//!
//! The window runs check 5's walks first, then checks 1, 2 and 4, then the
//! kill of logd, then check 3's fault, whose call is bounded by the time the
//! phase leaves after the kill, so nothing unbounded runs between the kill
//! and the window's end (`super::logd_restart`).
//!
//! 1. svctest's own `CREATE_FROM_FILE` of `/system/tests/fixtures/programs/spawn-target`, which is
//!    outside the reserve, is refused with `OUT_OF_MEMORY`, and no other label:
//!    svcmgr's memory wait for a restart holds only that label, so a create
//!    outside the reserve that failed otherwise would be a hard failure there.
//!    The checks destroy each child they manage to create and wait for
//!    memhog's next tick to take back the frames the destroy freed, and try
//!    up to [`ATTEMPTS`] times.
//! 2. A reserve creator's `CREATE_FROM_FILE | CREATE_RESERVE`, made by the
//!    `reserve-creator` fixture (`reserve-creator.svc`, a service in the
//!    system reserve), succeeds while memory is critical.
//! 3. The `crasher-worker` fixture's service restart, started by its worker's
//!    fault inside the window, is held and made: its next instance answers
//!    after the window with a new nonce.
//! 4. The reserve creator's create of a binary renamed into place before the
//!    window, which it walks to inside it, succeeds: a rename mints the
//!    destination's node, so the walk is warm and the driver takes no page
//!    of its node table for it (`services/fs/fat/src/backend.rs`
//!    `NodeTable`, **Invariant: a path once walked is warm**). svctest
//!    cannot write the root volume, so the binary is a copy of
//!    `spawn-target` renamed into place on `/data/owners`, whose driver runs the
//!    same code.
//! 5. svctest's walks of the [`COLD_NAMES`] cold-name files on the root
//!    volume, which nothing walks before the window and which come first in
//!    it, before the kill of logd, each succeed or are refused
//!    `OutOfResources`, and at least one is refused: their nodes need a new
//!    page of the root filesystem driver's node table, which the driver
//!    charges to a sub-node outside the system reserve, so memmgr refuses it
//!    although the driver itself is a reserve node. After the window the first
//!    name refused walks, so a refused walk leaves no entry behind. The walks
//!    precede every step of the window that frees frames (the kill, the
//!    destroys of the children of checks 1 and 2, the worker's fault), since
//!    memhog takes back freed frames only at its next tick and memmgr serves a
//!    page from them to any node meanwhile: a walk in that gap would take its
//!    node table's page from them and succeed. The phase's line reports how
//!    long the walks took (`cold_walks_ms`), the time they delay the kill.
//!
//! Before the window the phase also requires the root mount's filesystem
//! driver (`fatfs:/`) to be a reserve node and the `/data/owners` mount's
//! (`fatfs:/data/owners`) not to be (`ATTACH_FLAG_RESERVE`): every process a
//! reserve service's restart reads its binary through is a reserve node
//! (services/memmgr/docs/memory-pool.md § Distribution policy).
//!
//! Checks 2 and 4 run when the staged fixture set declares `reserve-creator`,
//! check 3 when it declares `crasher-worker` ([`super::fixtures`]); each
//! check left out logs the skip line. Everything the window needs is allocated before it
//! ([`Checks::prepare`]), and the window's steps ([`Checks::creates`],
//! [`Checks::fault_worker`], [`Checks::cold_walks`]) allocate nothing and
//! log nothing.

use ipc::{IpcMessage, procmgr_errors, procmgr_labels, restart_probe_labels as probe};
use namespace_protocol::NsError;
use svctest_fixtures::{COLD_NAMES, Fixture, cold_name};

use super::fixtures;

/// The name the reserve-creator fixture provides.
const RESERVE_NAME: &[u8] = b"svctest.reserve";

/// Have the reserve-creator fixture, a sender in the system reserve that is
/// not a fatal service, ask one reserve `CREATE_FROM_FILE` of `spawn-target`
/// (its `PREPARE`, then its `CREATE_ONCE`) and destroy any child made;
/// procmgr's reply label, `SUCCESS` for a child made. `None` when the staged
/// fixture set does not declare the fixture (the skip is the caller's to log).
pub(super) fn reserve_create_once(phase: &str) -> Option<u64>
{
    if !fixtures::staged(Fixture::ReserveCreator)
    {
        return None;
    }
    let fixture = super::svcmgr::provided_endpoint(RESERVE_NAME, phase);
    assert_eq!(
        call_label(fixture, PREPARE),
        0,
        "{phase}: the reserve-creator fixture failed to look up its file caps"
    );
    let label = call_label(fixture, CREATE_ONCE);
    let _ = syscall::cap_delete(fixture);
    Some(label)
}

/// Role token of the reserve-creator fixture ([`reentry_main`]).
const FIXTURE_ROLE: &str = "reserve-creator";

/// The fixture's request that looks up its file caps, replied 0.
const PREPARE: u64 = 1;

/// The fixture's request that makes a reserve create, replied with procmgr's
/// reply label (0, `SUCCESS`, for a child made).
const CREATE: u64 = 2;

/// The fixture's request that walks to the renamed binary
/// ([`RENAMED_COMPONENTS`]) and makes a reserve create of it, replied as
/// [`CREATE`] is, or [`WALK_FAILED`].
const CREATE_RENAMED: u64 = 3;

/// The fixture's request that makes a reserve create as [`CREATE`] does, but
/// sends it once: a `BUSY` refusal is its reply, where [`CREATE`] sends the
/// request again until procmgr admits it (`ipc::procmgr_busy`).
const CREATE_ONCE: u64 = 4;

/// What the fixture does with procmgr's `BUSY` refusal of its create.
#[derive(Clone, Copy)]
enum OnBusy
{
    /// Send the request again until procmgr admits it.
    Retry,
    /// Reply with the refusal.
    Refuse,
}

/// The fixture's reply when its walk to the renamed binary failed.
const WALK_FAILED: u64 = 0xFD;

/// The path svctest copies `spawn-target` to before it renames the copy into
/// place at [`RENAMED_PATH`].
const STAGED_PATH: &str = "/data/owners/svctest/reserve-staged";

/// The path of the binary renamed into place (check 4).
const RENAMED_PATH: &str = "/data/owners/svctest/reserve-target";

/// The components of [`RENAMED_PATH`], which the fixture walks one by one.
const RENAMED_COMPONENTS: [&[u8]; 4] = [b"data", b"owners", b"svctest", b"reserve-target"];

/// The process names of the root mount's filesystem driver and the `/data/owners`
/// mount's (`LIST_PROCESSES`).
const ROOT_DRIVER: &[u8] = b"fatfs:/";
const DATA_DRIVER: &[u8] = b"fatfs:/data/owners";

/// The label recorded for a cold walk that succeeded.
const WALKED: u64 = 0;

/// The fixture's reply when it holds no file cap to create from.
const NO_FILE: u64 = 0xFE;

/// The fixture's reply to a request it does not know, or when procmgr returned
/// no reply.
const CREATE_FAILED: u64 = 0xFF;

/// The label recorded for a call that returned no reply.
const NO_REPLY: u64 = u64::MAX;

/// The file caps of `/system/tests/fixtures/programs/spawn-target` each side looks up before the
/// window, and so the most creates it makes in one.
const ATTEMPTS: usize = 4;

/// The ticks of memhog (`mem_fill::TICK_MS`) the phase sleeps after a destroy,
/// so memhog takes back what the destroy freed.
const TAKE_BACK_TICKS: u64 = 3;

/// The file caps of `/system/tests/fixtures/programs/spawn-target` and their sizes, as
/// `spawn_target_file` returns them; `(0, 0)` for a cap spent or deleted.
type Files = [(u64, u64); ATTEMPTS];

/// Look up [`ATTEMPTS`] file caps of `/system/tests/fixtures/programs/spawn-target`.
fn lookup_files() -> Files
{
    let mut files = [(0, 0); ATTEMPTS];
    for slot in &mut files
    {
        *slot = super::procmgr::spawn_target_file();
    }
    files
}

/// A raw `CREATE_FROM_FILE` of `/system/tests/fixtures/programs/spawn-target` with `flags` added to
/// the label, from `file` of `size` bytes, and `busy` what to do with a
/// `BUSY` refusal: procmgr's reply, or `None` when the call returned none.
/// Allocates nothing.
fn create_spawn_target(file: u64, size: u64, flags: u64, busy: OnBusy) -> Option<IpcMessage>
{
    let procmgr = std::os::seraph::startup_info().procmgr_endpoint;
    let label = procmgr_labels::CREATE_FROM_FILE | flags;
    match busy
    {
        OnBusy::Retry => super::procmgr::create_call(
            procmgr,
            label,
            &[size],
            super::procmgr::SPAWN_TARGET_PATH,
            &[file],
        )
        .ok(),
        OnBusy::Refuse =>
        {
            let msg = super::procmgr::create_request(
                label,
                &[size],
                super::procmgr::SPAWN_TARGET_PATH,
                &[file],
            );
            // SAFETY: the calling thread's registered IPC buffer page.
            let reply =
                unsafe { ipc::ipc_call(procmgr, &msg, std::os::seraph::current_ipc_buf()) }.ok();
            // The call moved the request's caps, or a failed call left them
            // here: deleting each frees what is left (`create_call`).
            for &cap in msg.caps()
            {
                let _ = syscall::cap_delete(cap);
            }
            reply
        }
    }
}

/// Destroy the unstarted child a `SUCCESS` create `reply` carries, through
/// its process handle, and delete the reply's caps. Allocates nothing.
fn discard_child(reply: &IpcMessage)
{
    if let Some(&process) = reply.caps().first()
    {
        let ipc_buf = std::os::seraph::current_ipc_buf();
        // SAFETY: ipc_buf is the registered IPC buffer.
        let _ = unsafe {
            ipc::ipc_call(
                process,
                &IpcMessage::new(procmgr_labels::DESTROY_PROCESS),
                ipc_buf,
            )
        };
    }
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// Walk `components` from this process's root, one `NS_LOOKUP` each: the
/// last node's cap and its size hint, or the error label of the step that
/// failed. Deletes every cap but the last's. Allocates nothing.
fn walk<'a>(components: impl IntoIterator<Item = &'a [u8]>) -> Result<(u64, u64), u64>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut node = std::os::seraph::root_dir_cap();
    let mut held = false;
    let mut size = 0;
    for name in components
    {
        let step = crate::ipc_util::ns::ns_lookup(node, name, 0xFFFF, ipc_buf);
        if held
        {
            let _ = syscall::cap_delete(node);
        }
        let (next, _, next_size) = step?;
        node = next;
        size = next_size;
        held = true;
    }
    Ok((node, size))
}

/// Require the root mount's filesystem driver to be a reserve node and the
/// `/data/owners` mount's not to be, by their attach flags (`ATTACH_FLAG_RESERVE`).
fn check_driver_membership(authority: u64, phase: &str)
{
    for (name, reserve) in [(ROOT_DRIVER, true), (DATA_DRIVER, false)]
    {
        let shown = String::from_utf8_lossy(name);
        let badge = super::crash::badge_named(authority, name)
            .unwrap_or_else(|| panic!("{phase}: LIST_PROCESSES lists no {shown}"));
        let (threads, flags) = super::logd_restart::attach(authority, badge, phase);
        for cap in threads
        {
            let _ = syscall::cap_delete(cap);
        }
        let member = flags & procmgr_labels::ATTACH_FLAG_RESERVE != 0;
        assert_eq!(
            member,
            reserve,
            "{phase}: {shown}'s budget node is {} the system reserve; vfsd creates the root \
             mount's filesystem driver, and only it, with CREATE_RESERVE",
            if member { "in" } else { "outside" }
        );
    }
}

/// Copy `spawn-target` to [`STAGED_PATH`] and rename the copy into place at
/// [`RENAMED_PATH`], over what an earlier run left there.
fn stage_renamed(phase: &str)
{
    let image = std::fs::read(super::procmgr::SPAWN_TARGET_PATH)
        .unwrap_or_else(|e| panic!("{phase}: reading spawn-target failed ({e})"));
    let _ = std::fs::remove_file(RENAMED_PATH);
    std::fs::write(STAGED_PATH, &image)
        .unwrap_or_else(|e| panic!("{phase}: writing {STAGED_PATH} failed ({e})"));
    std::fs::rename(STAGED_PATH, RENAMED_PATH).unwrap_or_else(|e| {
        panic!("{phase}: renaming {STAGED_PATH} to {RENAMED_PATH} failed ({e})")
    });
}

/// Call `fixture` with `label` and no data: the reply's label, or
/// [`NO_REPLY`]. Allocates nothing.
fn call_label(fixture: u64, label: u64) -> u64
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the registered IPC buffer.
    unsafe { ipc::ipc_call(fixture, &IpcMessage::new(label), ipc_buf) }
        .map_or(NO_REPLY, |reply| reply.label)
}

/// [`call_label`] bounded by `bound_ms`, which is not 0: a call not
/// answered within it is [`NO_REPLY`]. Allocates nothing.
fn call_label_within(fixture: u64, label: u64, bound_ms: u32) -> u64
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the registered IPC buffer.
    unsafe { ipc::ipc_call_timeout(fixture, &IpcMessage::new(label), ipc_buf, bound_ms) }
        .map_or(NO_REPLY, |reply| reply.label)
}

/// Make up to [`ATTEMPTS`] creates of svctest's own, one from each of `files`,
/// recording each reply label in `labels`, and stop at the first that is not
/// `SUCCESS`: the creates made. Destroys each child a create makes, and
/// sleeps so memhog takes back what the destroy freed. Allocates nothing.
fn own_creates(files: &Files, labels: &mut [u64; ATTEMPTS]) -> usize
{
    let mut made: usize = 0;
    for (&(file, size), slot) in files.iter().zip(labels.iter_mut())
    {
        made = made.saturating_add(1);
        let label = match create_spawn_target(file, size, 0, OnBusy::Retry)
        {
            Some(reply) =>
            {
                if reply.label == procmgr_errors::SUCCESS
                {
                    discard_child(&reply);
                    // memhog takes back what the destroy freed.
                    let _ = syscall::thread_sleep(TAKE_BACK_TICKS * mem_fill::TICK_MS);
                }
                reply.label
            }
            None => NO_REPLY,
        };
        *slot = label;
        if label != procmgr_errors::SUCCESS
        {
            break;
        }
    }
    made
}

/// What the checks hold from before the window to after it.
pub(super) struct Checks
{
    /// The file caps of svctest's own creates.
    files: Files,
    /// The reserve-creator fixture's endpoint, when it is staged.
    creator: Option<u64>,
    /// The worker-fault fixture's endpoint and its first instance's nonce,
    /// when it is staged.
    worker: Option<(u64, u64)>,
    /// The reply label of each of svctest's own creates.
    labels: [u64; ATTEMPTS],
    /// How many of svctest's own creates were made.
    attempts: usize,
    /// The reserve creator's reply label.
    creator_label: Option<u64>,
    /// The worker-fault fixture's reply to `PROBE_FAULT_WORKER`.
    worker_label: Option<u64>,
    /// The reserve creator's reply to [`CREATE_RENAMED`].
    renamed_label: Option<u64>,
    /// The cap of the cold-name files' directory.
    cold_dir: u64,
    /// The outcome of each cold walk: [`WALKED`], the error label, or
    /// [`NO_REPLY`] for a walk not made.
    cold: [u64; COLD_NAMES],
    /// How long the cold walks took, in milliseconds.
    cold_walks_ms: u128,
}

impl Checks
{
    /// Check the filesystem drivers' membership, look up the file caps and
    /// the cold-name files' directory, stage the renamed binary, and reach
    /// each staged fixture, before the window. `authority` is svctest's
    /// debug authority.
    pub(super) fn prepare(phase: &str, authority: u64) -> Self
    {
        check_driver_membership(authority, phase);
        let files = lookup_files();
        let (cold_dir, _) = walk(
            svctest_fixtures::COLD_NAMES_DIR
                .split('/')
                .map(str::as_bytes),
        )
        .unwrap_or_else(|label| {
            panic!(
                "{phase}: the walk to /{} failed ({label:#x})",
                svctest_fixtures::COLD_NAMES_DIR
            )
        });
        let creator = fixtures::staged(Fixture::ReserveCreator).then(|| {
            stage_renamed(phase);
            let fixture = super::svcmgr::provided_endpoint(RESERVE_NAME, phase);
            let label = call_label(fixture, PREPARE);
            assert_eq!(
                label, 0,
                "{phase}: the reserve creator's PREPARE replied {label:#x}"
            );
            fixture
        });
        let worker = fixtures::staged(Fixture::CrasherWorker).then(|| {
            let fixture = super::svcmgr::worker_fixture(phase);
            let nonce = super::svcmgr::probe_nonce(fixture, phase, "first PROBE_INSTANCE");
            (fixture, nonce)
        });
        Self {
            files,
            creator,
            worker,
            labels: [NO_REPLY; ATTEMPTS],
            attempts: 0,
            creator_label: None,
            worker_label: None,
            renamed_label: None,
            cold_dir,
            cold: [NO_REPLY; COLD_NAMES],
            cold_walks_ms: 0,
        }
    }

    /// Checks 1, 2 and 4, inside the window, after the cold walks and before
    /// the kill of logd. Allocates nothing and logs nothing.
    pub(super) fn creates(&mut self)
    {
        self.attempts = own_creates(&self.files, &mut self.labels);
        if let Some(fixture) = self.creator
        {
            self.creator_label = Some(call_label(fixture, CREATE));
            self.renamed_label = Some(call_label(fixture, CREATE_RENAMED));
        }
    }

    /// Check 5's walks, first in the window, before any step that frees
    /// frames (see the module documentation). Allocates nothing and logs
    /// nothing.
    pub(super) fn cold_walks(&mut self)
    {
        let start = std::time::Instant::now();
        let ipc_buf = std::os::seraph::current_ipc_buf();
        for (index, slot) in self.cold.iter_mut().enumerate()
        {
            let name = cold_name(index);
            *slot = match crate::ipc_util::ns::ns_lookup(self.cold_dir, &name, 0xFFFF, ipc_buf)
            {
                Ok((cap, _, _)) =>
                {
                    let _ = syscall::cap_delete(cap);
                    WALKED
                }
                Err(label) => label,
            };
        }
        self.cold_walks_ms = start.elapsed().as_millis();
    }

    /// Check 3's fault, inside the window, after the kill of logd: its call
    /// is bounded by `bound_ms`, which is not 0, so the window's end after
    /// the kill stays bounded, and one not answered within it fails the check
    /// after the window. Allocates nothing and logs nothing.
    pub(super) fn fault_worker(&mut self, bound_ms: u32)
    {
        if let Some((fixture, _)) = self.worker
        {
            self.worker_label = Some(call_label_within(
                fixture,
                probe::PROBE_FAULT_WORKER,
                bound_ms,
            ));
        }
    }

    /// Judge the three checks after the window, awaiting the worker-fault
    /// fixture's next instance, and log the outcome.
    pub(super) fn finish(self, phase: &str)
    {
        for &(file, _) in self.files.iter().skip(self.attempts)
        {
            let _ = syscall::cap_delete(file);
        }
        let attempts = self.attempts;
        let last = self
            .labels
            .get(attempts.saturating_sub(1))
            .copied()
            .unwrap_or(NO_REPLY);
        assert_ne!(
            last,
            procmgr_errors::SUCCESS,
            "{phase}: memory never ran short of svctest's create ({attempts} created)"
        );
        assert_eq!(
            last,
            procmgr_errors::OUT_OF_MEMORY,
            "{phase}: CREATE_FROM_FILE outside the reserve while memory was critical replied \
             {last:#x}, not OUT_OF_MEMORY (svcmgr's memory wait holds only OUT_OF_MEMORY)"
        );
        if let Some(label) = self.creator_label
        {
            assert_eq!(
                label, 0,
                "{phase}: a reserve creator's CREATE_FROM_FILE | CREATE_RESERVE while memory was \
                 critical replied {label:#x}"
            );
        }
        if let Some(label) = self.renamed_label
        {
            assert_eq!(
                label, 0,
                "{phase}: a reserve creator's walk to {RENAMED_PATH}, renamed into place before \
                 the window, and its CREATE_FROM_FILE | CREATE_RESERVE while memory was critical \
                 replied {label:#x} ({WALK_FAILED:#x}: the walk failed)"
            );
            let _ = std::fs::remove_file(RENAMED_PATH);
        }
        let refused = self.judge_cold_walks(phase);
        if let (Some((fixture, first)), Some(label)) = (self.worker, self.worker_label)
        {
            assert_eq!(
                label,
                probe::SUCCESS,
                "{phase}: PROBE_FAULT_WORKER replied {label:#x} ({NO_REPLY:#x}: no reply within \
                 its bound)"
            );
            std::os::seraph::log!("{phase}: awaiting crasher-worker's restart");
            let next =
                super::svcmgr::probe_nonce(fixture, phase, "PROBE_INSTANCE after the window");
            assert_ne!(
                next, first,
                "{phase}: the same crasher-worker instance answered after its worker faulted"
            );
        }
        if let Some(fixture) = self.creator
        {
            let _ = syscall::cap_delete(fixture);
        }
        if let Some((fixture, _)) = self.worker
        {
            let _ = syscall::cap_delete(fixture);
        }
        let shown = |staged: bool| if staged { "ok" } else { "not staged" };
        std::os::seraph::log!(
            "{phase}: creates at critical memory, attempts={attempts} reserve_create={} \
             renamed_create={} worker_restart={} cold_walks_refused={refused}/{COLD_NAMES} \
             cold_walks_ms={}",
            shown(self.creator.is_some()),
            shown(self.creator.is_some()),
            shown(self.worker.is_some()),
            self.cold_walks_ms
        );
        if self.creator.is_none()
        {
            fixtures::skip(phase, Fixture::ReserveCreator);
        }
        if self.worker.is_none()
        {
            fixtures::skip(phase, Fixture::CrasherWorker);
        }
    }
}

impl Checks
{
    /// Judge check 5 after the window: every cold walk succeeded or was
    /// refused `OutOfResources`, at least one was refused, and the first name
    /// refused walks now. Returns how many were refused.
    fn judge_cold_walks(&self, phase: &str) -> usize
    {
        let out_of_resources = NsError::OutOfResources.as_label();
        let name = |index: usize| String::from_utf8_lossy(&cold_name(index)).into_owned();
        if let Some((index, &label)) = self
            .cold
            .iter()
            .enumerate()
            .find(|&(_, &label)| label != WALKED && label != out_of_resources)
        {
            panic!(
                "{phase}: the walk of the cold name {} while memory was critical replied \
                 {label:#x}, neither success nor OutOfResources ({out_of_resources:#x})",
                name(index)
            );
        }
        let refused = self
            .cold
            .iter()
            .filter(|&&label| label == out_of_resources)
            .count();
        let first = self
            .cold
            .iter()
            .position(|&label| label == out_of_resources)
            .unwrap_or_else(|| {
                panic!(
                    "{phase}: all {COLD_NAMES} walks of cold names succeeded while memory was \
                     critical, so fatfs:/ took the new pages of its node table from the system \
                     reserve"
                )
            });
        let ipc_buf = std::os::seraph::current_ipc_buf();
        match crate::ipc_util::ns::ns_lookup(self.cold_dir, &cold_name(first), 0xFFFF, ipc_buf)
        {
            Ok((cap, _, _)) =>
            {
                let _ = syscall::cap_delete(cap);
            }
            Err(label) => panic!(
                "{phase}: the cold name {}, whose walk was refused while memory was critical, \
                 does not walk after the window ({label:#x})",
                name(first)
            ),
        }
        let _ = syscall::cap_delete(self.cold_dir);
        refused
    }
}

/// Child-mode dispatch for this module's role ([`crate::reentry`]).
pub fn reentry_main(role: &str)
{
    if role == FIXTURE_ROLE
    {
        fixture_main();
    }
}

/// [`ipc::recv_guard::RecvGuard`] hook of the fixture's receive loop: the
/// words of `recv_pool::log_recv_failure` at info, the level of a line of a
/// fixture svctest runs (services/logd/docs/ipc-interface.md § Levels).
fn recv_diag(stage: ipc::recv_guard::RecvFailureStage, err: i64)
{
    match stage
    {
        ipc::recv_guard::RecvFailureStage::First =>
        {
            std::os::seraph::log!("receive failing, err={err}");
        }
        ipc::recv_guard::RecvFailureStage::Fatal =>
        {
            std::os::seraph::log!("receive wedged, err={err}");
        }
    }
}

/// The reserve-creator fixture: serve [`PREPARE`], [`CREATE`], [`CREATE_ONCE`]
/// and [`CREATE_RENAMED`] on the
/// endpoint its recipe provides, which svcmgr delivers in bootstrap slot 0.
/// Its node is a reserve node, so it may allocate.
fn fixture_main() -> !
{
    // svctest's main registered the fixture's own name, its role, before the
    // role dispatch (`crate::reentry::log_name`), so the phases that count
    // the live log slots named `svctest` find svctest's alone.
    let info = std::os::seraph::startup_info();
    #[expect(
        clippy::cast_ptr_alignment,
        reason = "the IPC buffer page is 4 KiB-aligned"
    )]
    let ipc_buf = info.ipc_buffer.cast::<u64>();
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let service = unsafe { ipc::bootstrap::request_slots::<1>(info.creator_endpoint, ipc_buf) }
        .map_or(0, |[cap]| cap);
    if service == 0
    {
        std::os::seraph::log!(info: "no service endpoint");
        syscall::thread_exit();
    }
    std::os::seraph::log!("serving");
    let mut files: Files = [(0, 0); ATTEMPTS];
    let mut next = 0;
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_diag);
    loop
    {
        // SAFETY: ipc_buf is the registered IPC buffer page.
        let msg = match unsafe { ipc::ipc_recv_timeout(service, ipc_buf, 0) }
        {
            Ok(msg) =>
            {
                guard.on_success();
                msg
            }
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        for &cap in msg.caps()
        {
            let _ = syscall::cap_delete(cap);
        }
        let label = match msg.label
        {
            PREPARE =>
            {
                for &(file, _) in &files
                {
                    if file != 0
                    {
                        let _ = syscall::cap_delete(file);
                    }
                }
                files = lookup_files();
                next = 0;
                0
            }
            CREATE => reserve_create(&mut files, &mut next, OnBusy::Retry),
            CREATE_ONCE => reserve_create(&mut files, &mut next, OnBusy::Refuse),
            CREATE_RENAMED => renamed_create(),
            _ => CREATE_FAILED,
        };
        // SAFETY: ipc_buf is the registered IPC buffer page.
        let _ = unsafe { ipc::ipc_reply(&IpcMessage::new(label), ipc_buf) };
    }
}

/// Make a reserve create from the next held file cap, `busy` saying what to
/// do with a `BUSY` refusal, destroy the unstarted child, and return the
/// fixture's reply label: procmgr's, [`NO_FILE`] with no file cap held,
/// [`CREATE_FAILED`] when the call returned no reply.
fn reserve_create(files: &mut Files, next: &mut usize, busy: OnBusy) -> u64
{
    let Some(slot) = files.get_mut(*next).filter(|slot| slot.0 != 0)
    else
    {
        return NO_FILE;
    };
    let (file, size) = core::mem::take(slot);
    *next = next.saturating_add(1);
    let Some(reply) = create_spawn_target(file, size, procmgr_labels::CREATE_RESERVE, busy)
    else
    {
        std::os::seraph::log!(info: "CREATE_FROM_FILE | CREATE_RESERVE returned no reply");
        return CREATE_FAILED;
    };
    if reply.label == procmgr_errors::SUCCESS
    {
        discard_child(&reply);
    }
    else
    {
        // A refusal's caps: none, or the file cap a `BUSY` refusal
        // (`OnBusy::Refuse`) carries back.
        for &cap in reply.caps()
        {
            let _ = syscall::cap_delete(cap);
        }
    }
    reply.label
}

/// Walk to the renamed binary ([`RENAMED_COMPONENTS`]), make a reserve create
/// of it, destroy the unstarted child, and return the fixture's reply label:
/// procmgr's, [`WALK_FAILED`] when the walk failed, [`CREATE_FAILED`] when
/// the call returned no reply.
fn renamed_create() -> u64
{
    let (file, size) = match walk(RENAMED_COMPONENTS)
    {
        Ok(found) => found,
        Err(label) =>
        {
            std::os::seraph::log!(info: "the walk to the renamed binary failed, label={label:#x}");
            return WALK_FAILED;
        }
    };
    let Some(reply) =
        create_spawn_target(file, size, procmgr_labels::CREATE_RESERVE, OnBusy::Retry)
    else
    {
        std::os::seraph::log!(info: "CREATE_FROM_FILE | CREATE_RESERVE of the renamed binary returned no reply");
        return CREATE_FAILED;
    };
    if reply.label == procmgr_errors::SUCCESS
    {
        discard_child(&reply);
    }
    reply.label
}
