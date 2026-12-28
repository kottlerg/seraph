// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/src/restart.rs

//! Service death handling and restart logic.
//!
//! Whether a crashed service is restarted is decided solely by its restart
//! policy + budget; `system_critical` decides only what happens once the
//! service is permanently down (continue, or graceful shutdown). On restart
//! svcmgr re-creates the process via procmgr, replays the recipe's
//! argv/env/cwd/seed surfaces, its scheduling fields (`priority`,
//! `sched_max`), its create flags (`reserve`, the node handle an
//! `oom_stop` service is created with, and the containment of a
//! `stop_source` service), its log-sink flag and its
//! debug-, stop-, entropy- and PMU-authority caps, binds the new instance's death observers
//! before it starts, and serves its bootstrap.
//!
//! Bootstrap delivery re-resolves the recipe's `seed` caps (the log-sink
//! service instead gets a round minted from the reserved log-sink sources).
//! log and procmgr endpoints arrive via `ProcessInfo`, so they are not part
//! of the restart cap set.

use crate::definitions::launch::{
    LaunchKind, assemble_boot_caps, delete_caps, mint_logd_boot_caps, push_last_recvs,
    resolve_seeds, serve_boot_slots,
};
use crate::definitions::reconcile::ServiceTable;
use crate::definitions::{build_blob, cwd_rights};
use crate::service::{POLICY_ALWAYS, POLICY_ON_FAILURE, RestartRecipe, RestartRetry, ServiceEntry};
use ipc::bootstrap::{RoundEnd, ServeFailure};
use ipc::{IpcMessage, procmgr_errors, procmgr_labels};
use std::os::seraph::process::ArgvEnvCap;
use svcmgr_defs::DeathTag;
use svcmgr_defs::boot_round::{HungInBootstrap, round_deadline_ns};
use svcmgr_defs::emergency::PRINT_BOUND_MS;
use svcmgr_defs::held_lines::{Down, Hangs, HeldLines, KillOf, Line, Service, SinkHeld};
use svcmgr_defs::launch_retry::{LAUNCH_RETRY_LIMIT, LaunchRetry, RELEASE_BOUND_MS};
use svcmgr_defs::memory_wait::{
    CreateCause, CreateFailure, CreateStep, MemoryWait, MemoryWaits, Refused, Retry, WaitPath,
    WalkError,
};
use svcmgr_defs::sink_watch::{
    Destroy, Hang, HungLine, InitLogd, KillLines, Killed, Kind, SINK_DESTROY_BOUND_MS, SinkStart,
    kill_lines, not_destroyed_lines,
};
use syscall_abi::SyscallError;

/// Outcome of [`handle_death`], routed by the caller (`dispatch_deaths`
/// in `main.rs`) to either continue, log degradation, or initiate a
/// graceful system shutdown through the shutdown actuator.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DeathOutcome
{
    /// Service was successfully restarted.
    Restarted,
    /// Service is marked inactive; system continues degraded.
    Degraded,
    /// Service was `system_critical` and svcmgr cannot recover it
    /// (restart not attempted, budget exhausted, or restart failed).
    /// Caller must ask the shutdown actuator to power the system off.
    Unrecoverable,
    /// procmgr refused the restart's create for want of memory, or the log
    /// sink's create failed in any way: the service is inactive, holds no
    /// instance, and waits in the memory wait (`svcmgr_defs::memory_wait`),
    /// which [`retry_memory_wait`] retries.
    WaitingForMemory,
    /// The restart's create failed because the service's binary was not read,
    /// or was not made because the last instance was not torn down
    /// ([`CreateFailure::retried_later`]): the service is inactive, holds no
    /// instance, and waits in the launch retry (`svcmgr_defs::launch_retry`),
    /// which [`retry_launch`] retries.
    WaitingForRetry,
}

/// Result of a successful `CREATE_FROM_FILE` reply, shared by the
/// restart path and the post-handover launch path.
pub struct CreatedProcess
{
    pub process_handle: u64,
    pub thread_cap: u64,
    pub child_badge: u64,
    /// The node handle of the child's budget node, the reply's cap after the
    /// thread and before the session creator ([`reply_tail_caps`]), when the
    /// create asked for it (`procmgr_labels::CREATE_NODE_HANDLE`); `0`
    /// otherwise. The caller releases it on every path that destroys the child.
    pub node_handle: u64,
    /// The session creator, a SEND|GRANT on procmgr of the session-creator kind
    /// over the child, the reply's last cap, when the create asked for it
    /// (`procmgr_labels::CREATE_SESSION_CREATOR`); `0` otherwise. The caller
    /// delivers it in the child's bootstrap rounds, or deletes it on every
    /// path that does not reach them.
    pub session_creator: u64,
}

/// Draw a fresh bootstrap badge ([`ipc::bootstrap::draw_child_badge`]) and mint
/// a SEND on `bootstrap_ep` with it for a soon-to-spawn child, as the badge
/// and the cap. Every child that receives its bootstrap rounds on svcmgr's
/// `bootstrap_ep` gets its own badge, and svcmgr matches each round to its
/// service by the exact badge value, never by index. Returns `None` if the
/// entropy draw or the cap derivation fails.
pub fn mint_child_creator(bootstrap_ep: u64) -> Option<(u64, u64)>
{
    let badge = ipc::bootstrap::draw_child_badge()?;
    let badged = syscall::cap_derive_badge(bootstrap_ep, syscall::RIGHTS_EP_SEND, badge).ok()?;
    Some((badge, badged))
}

/// Argv and env blobs seeded into a child at `CREATE_FROM_FILE` time.
///
/// Each blob is NUL-separated and NUL-terminated (the shape procmgr's
/// `CREATE_ARGV_ENV` checks); `count` is the number of entries in the blob.
/// An empty blob with `count = 0` skips that surface entirely — the child
/// inherits no argv / no env from svcmgr.
#[derive(Default, Clone, Copy)]
pub struct StartupBlobs<'a>
{
    pub argv: &'a [u8],
    pub argv_count: u64,
    pub env: &'a [u8],
    pub env_count: u64,
}

/// Mint a `DEBUG_AUTHORITY` `SEND|GRANT` on procmgr for a `debug_authority`
/// service's bootstrap round, from the un-badged procmgr source init endows:
/// a client badge carrying the debug right over identity 0, which names no
/// process; `GRANT` because `REGISTER_CRASH_SERVICE` transfers a cap. `0`
/// when the source is absent or the derive fails, and the slot is then absent.
pub(crate) fn mint_debug_authority(ctx: &RestartCtx) -> u64
{
    if ctx.procmgr_death_auth_source == 0
    {
        return 0;
    }
    let badge = ipc::badge::Badge::with_identity_bits(
        ipc::badge::Kind::CLIENT,
        procmgr_labels::DEBUG_AUTHORITY,
        0,
    );
    syscall::cap_derive_badge(
        ctx.procmgr_death_auth_source,
        syscall::RIGHTS_EP_SEND_GRANT,
        badge.raw(),
    )
    .unwrap_or(0)
}

/// Mint a SEND of the stop kind (`STOP_AUTHORITY`, badged `STOP_BADGE`) on
/// svcmgr's own stop endpoint for a
/// `stop_authority` service's bootstrap round. `0` when the derive fails,
/// and the slot is then absent.
pub(crate) fn mint_stop_authority(ctx: &RestartCtx) -> u64
{
    syscall::cap_derive_badge(
        ctx.stop_ep,
        syscall::RIGHTS_EP_SEND,
        ipc::stop_labels::STOP_BADGE,
    )
    .unwrap_or(0)
}

/// Derive the `EntropyControl` copy carrying `Contribute` for the
/// `entropy_authority` service's bootstrap round, from the source init
/// endows. `0` when the source is absent or the derive fails, and the slot is
/// then absent.
pub(crate) fn mint_entropy_authority(ctx: &RestartCtx) -> u64
{
    if ctx.entropy_source == 0
    {
        return 0;
    }
    syscall::cap_derive(ctx.entropy_source, syscall::RIGHTS_ENTROPY_CONTRIBUTE).unwrap_or(0)
}

/// Derive the `PmuControl` copy carrying `Configure` for the `pmu_authority`
/// service's bootstrap round, from the source init endows. `0` when the
/// source is absent or deleted or the derive fails, and the slot is then
/// absent.
pub(crate) fn mint_pmu_authority(ctx: &RestartCtx) -> u64
{
    let source = ctx.pmu_source.get();
    if source == 0
    {
        return 0;
    }
    syscall::cap_derive(source, syscall::RIGHTS_PMU_CONFIGURE).unwrap_or(0)
}

/// Delete the `PmuControl` source once the recipes are read, when no
/// recipe svcmgr keeps sets `pmu_authority` and no first launch of one waits,
/// to be retried or held (`ServiceTable::launch_waits`): no launch can then
/// ask for a copy, and svcmgr holds no authority it does not hand on. A later
/// [`mint_pmu_authority`] finds it absent.
pub(crate) fn delete_unheld_pmu_source(ctx: &RestartCtx, table: &ServiceTable)
{
    if table.recipes.iter().flatten().any(|r| r.pmu_authority)
        || table.launch_waits(|def| def.pmu_authority)
    {
        return;
    }
    let source = ctx.pmu_source.replace(0);
    if source != 0
    {
        let _ = syscall::cap_delete(source);
        std::os::seraph::log!(debug: "PmuControl source deleted");
    }
}

/// Mint a receive-only derivation of the core-death queue, which the death
/// observers of svcmgr, memmgr and procmgr post to, for the bootstrap round
/// of the shutdown actuator, which powers the system off on an entry
/// (docs/supervision.md § Core Set and System Death). `0` when svcmgr has no
/// such queue or the derive fails, and the slot is then absent.
pub(crate) fn mint_core_death_recv(ctx: &RestartCtx) -> u64
{
    if ctx.core_death_queue == 0
    {
        return 0;
    }
    syscall::cap_derive(ctx.core_death_queue, syscall::RIGHTS_EQ_RECV).unwrap_or(0)
}

/// The `CREATE_FROM_FILE` request labelled `label` for `file` (its file
/// cap, its size, and the path walked to it, the name it is verified under),
/// with creator endpoint `badged_creator` and the argv/env cap when present.
/// Caps: `[file_cap, badged_creator, argv_env?]`; the header rides in data
/// words 1..5, after `file_size`, and the path in the name block after them.
/// `None` when the path does not fit a name block.
#[expect(
    clippy::large_stack_frames,
    reason = "the builder's by-value copies (568 B each) across the header and the name block, and \
              the built `IpcMessage`; on the 32 KiB main-thread stack of svcmgr"
)]
fn create_msg(
    label: u64,
    file: (u64, u64, &str),
    badged_creator: u64,
    argv_env: Option<&ArgvEnvCap>,
) -> Option<IpcMessage>
{
    let (file_cap, file_size, path) = file;
    let mut builder = IpcMessage::builder(label)
        .word(0, file_size)
        .cap(file_cap)
        .cap(badged_creator);
    if let Some(cap) = argv_env
    {
        builder = builder
            .words(procmgr_labels::CREATE_FIRST_WORD, &cap.header_words())
            .cap(cap.cap());
    }
    Some(procmgr_labels::with_create_name(builder, label, path.as_bytes())?.build())
}
/// Walk svcmgr's root for `path`, then call procmgr `CREATE_FROM_FILE`.
/// Returns the freshly created (suspended) process, or the cause of the
/// failure (each arm logged; its class [`CreateFailure::NotRead`] when the
/// binary was not read) when the argv/env cap cannot be built
/// (`std::os::seraph::process::ArgvEnvCap`: blobs past the argv/env region,
/// which the `.svc` parser already refuses, or a run memmgr will not fund), the bootstrap-badge mint fails, svcmgr has
/// no root cap, the walk fails, or the create call fails in transport, in
/// procmgr, or with a reply short of its two caps. Every failed arm releases
/// the file and badged-creator caps it still holds, and the short-reply arm destroys the child procmgr created.
/// An error reply carries no handle to destroy and needs none: when procmgr
/// created the child but the reply's cap transfer into svcmgr's `CSpace`
/// failed, svcmgr receives `IPC_REPLY_TRANSFER_FAILED` with zero caps, and
/// procmgr destroys the child it could not hand over.
/// Caller is responsible for `CONFIGURE_NAMESPACE`, bootstrap delivery, and
/// `START_PROCESS`.
///
/// `path` is interpreted relative to svcmgr's own `root_dir_cap`
/// (universal), so callers pass paths exactly
/// as they appear in `.svc` files — e.g. `"/system/services/logd"`.
///
/// `blobs` carries argv/env for the child. Both paths build them from
/// the recipe: launch from the parsed `Definition`, restart from the
/// stored [`RestartRecipe`]. A caller with no recipe (defensive) passes
/// [`StartupBlobs::default`] for empty surfaces.
///
/// `label_bits` are the create label's fields beyond the opcode and
/// `CREATE_ARGV_ENV`, which its caller builds from the recipe
/// (`procmgr_labels::create_sched_bits` with the create flags): its scheduling
/// fields, whose values above svcmgr's own band ceiling make procmgr reject the
/// create with `INVALID_ARGUMENT`, and its create flags
/// (`svcmgr_defs::create_flags`). With `CREATE_NODE_HANDLE` among them the
/// reply carries the child's node handle after the thread, before the session
/// creator when `CREATE_SESSION_CREATOR` is among them too
/// ([`reply_tail_caps`]), returned in [`CreatedProcess::node_handle`]; a reply
/// without it is logged and the child runs with none.
pub fn walk_and_create_from_file(
    path: &str,
    blobs: StartupBlobs<'_>,
    label_bits: u64,
    procmgr_ep: u64,
    bootstrap_ep: u64,
    ipc_buf: *mut u64,
) -> Result<CreatedProcess, CreateCause>
{
    create_from_file(
        path,
        blobs,
        label_bits,
        (procmgr_ep, bootstrap_ep, ipc_buf),
        FailureLine::Written,
    )
    .inspect_err(|cause| {
        if cause.failure() == CreateFailure::OutOfMemory
        {
            std::os::seraph::log!(warn: "create: {path:?} refused for want of memory");
        }
    })
}

/// Whether a create, from the walk to its binary to the new instance's start,
/// writes the lines of its failed steps. Every create does but the log sink's
/// restart: while it runs no log sink receives, so a line would wait in the
/// log sender's queue, and be lost there when no next instance follows. Its
/// cause rides the line svcmgr logs once a next instance runs, or prints when
/// none does, instead (`svcmgr_defs::memory_wait::WaitedLine`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum FailureLine
{
    /// The create writes them.
    Written,
    /// The create writes none; the caller keeps the cause.
    Carried,
}

impl FailureLine
{
    /// Write the restart's line of its failed `step` for `name`, unless
    /// [`FailureLine::Carried`].
    fn restart_step_failed(self, name: &str, step: &str)
    {
        if self == FailureLine::Written
        {
            std::os::seraph::log!(warn: "restart {name}: {step} failed");
        }
    }
}

/// [`walk_and_create_from_file`], returning the cause of a failure: the step
/// that failed, how, and when (`svcmgr_defs::memory_wait::CreateCause`), whose
/// class the launch and restart paths decide on (`svcmgr_defs::memory_wait`,
/// `svcmgr_defs::launch_retry`). `lines` says whether it writes the line of a
/// failed step ([`FailureLine`]); a refusal for want of memory it never logs,
/// which the caller logs once per create it decides and not on each timed
/// retry of a memory wait, which at `CRITICAL` the retry limit does not bound.
fn create_from_file(
    path: &str,
    blobs: StartupBlobs<'_>,
    label_bits: u64,
    (procmgr_ep, bootstrap_ep, ipc_buf): (u64, u64, *mut u64),
    lines: FailureLine,
) -> Result<CreatedProcess, CreateCause>
{
    let started_ns = crate::now_ns();
    let failed = |step| CreateCause::since(step, started_ns, crate::now_ns());
    let written = lines == FailureLine::Written;
    // The argv/env cap holds both blobs; `ArgvEnvCap::settle` once the
    // create call returns gives its run back to memmgr (procmgr has copied
    // the blobs by then, or refused the request), or withholds it on
    // `ARGV_ENV_STILL_MAPPED`.
    let argv_env = match ArgvEnvCap::new(blobs.argv, blobs.argv_count, blobs.env, blobs.env_count)
    {
        Ok(cap) => cap,
        Err(e) =>
        {
            if written
            {
                std::os::seraph::log!(warn: "create: {path:?} argv/env cap failed: {e}");
            }
            return Err(failed(CreateStep::Prepare));
        }
    };

    let Some((child_badge, badged_creator)) = mint_child_creator(bootstrap_ep)
    else
    {
        if written
        {
            std::os::seraph::log!(warn: "create: bootstrap badge mint failed");
        }
        return Err(failed(CreateStep::Prepare));
    };

    let root_cap = std::os::seraph::root_dir_cap();
    if root_cap == 0
    {
        if written
        {
            std::os::seraph::log!(warn: "create: no root_dir_cap configured");
        }
        let _ = syscall::cap_delete(badged_creator);
        return Err(failed(CreateStep::Prepare));
    }
    // Made once: a walk the bound ends is a binary not read, whose create the
    // launch retry makes again (`svcmgr_defs::launch_retry`).
    let walked =
        crate::bounded_file::once(|| std::os::seraph::namespace_lookup_file(root_cap, path));
    let (file_cap, file_size) = match walked
    {
        Ok(p) => p,
        Err(e) =>
        {
            let error = WalkError::of(e.kind());
            if written && error.logged()
            {
                std::os::seraph::log!(warn: "create: NS_LOOKUP {path:?} failed: {e}");
            }
            let _ = syscall::cap_delete(badged_creator);
            return Err(failed(CreateStep::Walk(error)));
        }
    };

    let argv_env_flag = if argv_env.is_some()
    {
        procmgr_labels::CREATE_ARGV_ENV
    }
    else
    {
        0
    };
    let label = procmgr_labels::CREATE_FROM_FILE | label_bits | argv_env_flag;

    let Some(mut create_msg) = create_msg(
        label,
        (file_cap, file_size, path),
        badged_creator,
        argv_env.as_ref(),
    )
    else
    {
        if written
        {
            std::os::seraph::log!(warn: "create: {path:?} too long a name to verify");
        }
        delete_caps(&[file_cap, badged_creator]);
        return Err(failed(CreateStep::Prepare));
    };

    // procmgr may refuse the request BUSY while requests of other senders
    // wait on their own servers; svcmgr asks again after a pause until it is
    // admitted, in no arrival order (ipc::procmgr_busy).
    // SAFETY: `ipc_buf` is the registered IPC buffer.
    let reply = unsafe { ipc::procmgr_busy::call(procmgr_ep, &mut create_msg, ipc_buf, || None) };
    if let Some(argv_env) = argv_env
    {
        argv_env.settle(reply.as_ref().map_or(0, |r| r.label));
    }
    // A failed call may leave the caps of its last attempt in svcmgr's
    // CSpace: a transport error, or a post-block refusal that delivers the
    // request with zero caps and draws an error reply. Deleting a slot the
    // kernel already transferred is a generation-checked no-op.
    delete_caps(create_msg.caps());
    let reply = match reply
    {
        Ok(r) => r,
        Err(e) =>
        {
            if written
            {
                std::os::seraph::log!(warn: "create: CREATE_FROM_FILE call failed, err={e}");
            }
            return Err(failed(CreateStep::Call(e)));
        }
    };
    created_from_reply(&reply, (path, label_bits), child_badge, ipc_buf, lines).map_err(failed)
}

/// The process procmgr's `CREATE_FROM_FILE` reply `reply` hands over, for a
/// create of `path` with `label_bits` ([`create_from_file`]), or the step
/// that failed: on an error label, the reply's caps are deleted; on a success reply short of its two caps, the child procmgr
/// created is destroyed. The caps after those two are the ones `label_bits`
/// asked for ([`reply_tail_caps`]). `lines` says whether the failure's line is written
/// ([`FailureLine`]); a refusal for want of memory has none here.
fn created_from_reply(
    reply: &IpcMessage,
    (path, label_bits): (&str, u64),
    child_badge: u64,
    ipc_buf: *mut u64,
    lines: FailureLine,
) -> Result<CreatedProcess, CreateStep>
{
    let written = lines == FailureLine::Written;
    if reply.label != 0
    {
        delete_caps(reply.caps());
        if written && reply.label == procmgr_errors::SIGNATURE_REFUSED
        {
            std::os::seraph::log!(warn: "create: {path:?} refused: its signature did not verify");
        }
        else if written && reply.label != procmgr_errors::OUT_OF_MEMORY
        {
            std::os::seraph::log!(warn: "create: CREATE_FROM_FILE returned {:#x}", reply.label);
        }
        return Err(CreateStep::Refused(reply.label));
    }
    let reply_caps = reply.caps();
    let &[process_handle, thread_cap, ..] = reply_caps
    else
    {
        if written
        {
            std::os::seraph::log!(warn: "create: reply missing caps");
        }
        // A label-0 reply means procmgr created the child; destroy it
        // through whatever handle arrived. Slot 0 stands in for an absent
        // thread cap.
        if let Some(&process_handle) = reply_caps.first()
        {
            destroy_partial_child(process_handle, 0, ipc_buf);
        }
        return Err(CreateStep::Start);
    };
    let (node_handle, session_creator) = reply_tail_caps(path, label_bits, reply_caps);
    Ok(CreatedProcess {
        process_handle,
        thread_cap,
        child_badge,
        node_handle,
        session_creator,
    })
}

/// The caps a create reply `reply_caps` carries after the process handle and
/// the thread, in procmgr's order: the node handle when `label_bits` asked
/// for one (`CREATE_NODE_HANDLE`), then the session creator when it asked
/// for one (`CREATE_SESSION_CREATOR`). svcmgr asks for no release token
/// (`CREATE_DMA_HOLD`), which would come before them. Each is `0` when not
/// asked for, or when the reply carries none, which is logged.
fn reply_tail_caps(path: &str, label_bits: u64, reply_caps: &[u64]) -> (u64, u64)
{
    let mut tail = reply_caps.get(2..).unwrap_or(&[]).iter().copied();
    let mut take = |flag: u64, what: &str| {
        if label_bits & flag == 0
        {
            return 0;
        }
        let cap = tail.next().unwrap_or(0);
        if cap == 0
        {
            std::os::seraph::log!(warn: "create: {path:?} reply carries no {what}");
        }
        cap
    };
    let node_handle = take(procmgr_labels::CREATE_NODE_HANDLE, "node handle");
    let session_creator = take(procmgr_labels::CREATE_SESSION_CREATOR, "session creator");
    (node_handle, session_creator)
}

/// Send `START_PROCESS` via the badged process handle, its failure's line
/// written as `lines` says ([`FailureLine`]). Shared by the restart path and
/// the post-handover launch path.
pub(crate) fn start_process(process_handle: u64, ipc_buf: *mut u64, lines: FailureLine) -> bool
{
    let start_msg = IpcMessage::new(procmgr_labels::START_PROCESS);
    // SAFETY: `ipc_buf` is the registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(process_handle, &start_msg, ipc_buf) };
    if !matches!(reply, Ok(r) if r.label == 0)
    {
        if lines == FailureLine::Written
        {
            std::os::seraph::log!(warn: "START_PROCESS failed");
        }
        return false;
    }
    true
}

/// Endpoints and IPC state needed by restart paths. Holds nothing per-service,
/// so the same instance is reused across all death events.
pub struct RestartCtx
{
    pub procmgr_ep: u64,
    /// svcmgr's own stop endpoint (`crate::stop`), from which it mints a
    /// `stop_authority = yes` service's SEND of the stop kind (`STOP_AUTHORITY`).
    pub stop_ep: u64,
    pub bootstrap_ep: u64,
    pub ipc_buf: *mut u64,
    /// The death-notification queues. A restarted service's observers are
    /// bound here under its slot and its new instance, so the routing in
    /// `dispatch_deaths` lands on the same `ServiceEntry` and drops a late
    /// post of the dead instance.
    pub deaths: death_set::DeathSet,
    /// Reserved master-log endpoint source. svcmgr mints real-logd's RECV from
    /// it on every (re)launch.
    pub master_log_source: u64,
    /// Un-badged SEND on init-logd's handover endpoint, from which svcmgr
    /// mints real-logd's one-shot SEND on the first launch and on a restart
    /// until procmgr reports init reaped. `0` when init endowed none, and
    /// from the first restart after the reap, which deletes it. init-logd
    /// revokes it as it exits, so no copy is minted from then on either.
    pub log_handover_source: core::cell::Cell<u64>,
    /// Badge-0 `SEND|GRANT` source on procmgr's service endpoint. svcmgr mints
    /// real-logd's `DEATH_EQ_AUTHORITY` `SEND|GRANT` cap from it, and a
    /// `debug_authority = yes` service's `DEBUG_AUTHORITY` `SEND|GRANT` cap.
    pub procmgr_death_auth_source: u64,
    /// `KernelLog` source carrying `Read`. svcmgr derives real-logd's copy
    /// from it on every (re)launch. `0` when init endowed none.
    pub kernel_log_source: u64,
    /// The persistent-store region's `Memory` source carrying Map and
    /// Write. svcmgr derives real-logd's copy from it on every (re)launch.
    /// `0` when init endowed none.
    pub pstore_memory_source: u64,
    /// `EntropyControl` source carrying `Contribute`, from which svcmgr
    /// derives the `entropy_authority = yes` service's copy on every launch
    /// ([`mint_entropy_authority`]). `0` when init endowed none.
    pub entropy_source: u64,
    /// `PmuControl` source carrying `Configure`, from which svcmgr derives
    /// the `pmu_authority = yes` service's copy on every launch
    /// ([`mint_pmu_authority`]). `0` when init endowed none, and from the
    /// end of the recipe scan when no recipe holds the key
    /// ([`delete_unheld_pmu_source`]).
    pub pmu_source: core::cell::Cell<u64>,
    /// The core-death queue, which the death observers of svcmgr's own main
    /// thread and address space and of memmgr's and procmgr's post to
    /// (`observe_core_deaths` in `main.rs`), from which svcmgr mints the
    /// shutdown actuator's receive-only derivation on every launch
    /// ([`mint_core_death_recv`]). `0` when it could not be made.
    pub core_death_queue: u64,
    /// The Notification memmgr signals on a change of its pressure level
    /// (`std::os::seraph::memory_pressure_notification`), in svcmgr's main
    /// wait set, which wakes a restart that waits for memory
    /// ([`retry_memory_wait`]). `0` when svcmgr has none, or could not add it
    /// to the wait set; no restart then waits for memory but the log sink's,
    /// which waits on any failure of its create (`WaitPath::LogSink`).
    pub pressure_notification: u64,
    /// svcmgr's side of the memory wait (`svcmgr_defs::memory_wait`): whether
    /// it has the Notification, and memmgr's level as it last read it, which
    /// arms the main loop's retry timer.
    pub memory_waits: core::cell::Cell<MemoryWaits>,
    /// The Notification the log sink signals once its console writers are
    /// open, in svcmgr's main wait set, which ends the wait of the serial
    /// clients (`svcmgr_defs::serial_clients`). svcmgr derives a signal-only
    /// copy of it into every log-sink bootstrap round
    /// (`definitions::launch::mint_logd_boot_caps`). `0` when it could not be
    /// made or added to the wait set; no serial client then waits.
    pub sink_open_notification: u64,
    /// svcmgr's record of the running log-sink instance's start
    /// (`svcmgr_defs::sink_watch`): set once its bootstrap round is served,
    /// dropped when its death is routed or it is killed
    /// ([`RestartCtx::drop_sink_start`]). `None` while no instance runs.
    pub sink_start: core::cell::Cell<Option<SinkStart>>,
    /// The held lines of the log-sink death the running instance restarted,
    /// until svcmgr logs them, or prints them on the serial driver
    /// (`crate::emergency`) at the report of an instance that does not open
    /// its gate, at its kill, or at its death ([`SinkHeld`]). `None` for a
    /// first launch.
    pub sink_held: core::cell::Cell<Option<SinkHeld>>,
    /// The hangs of the log-sink instances svcmgr killed ([`kill_hung_sink`])
    /// since the held lines were last written or printed: the routed
    /// instance's and the last one killed during its bootstrap
    /// (`svcmgr_defs::held_lines::Hangs`), which the held lines of the
    /// death name (`HeldLines::hangs`). Empty when no kill waits for them.
    pub sink_hang: core::cell::Cell<Hangs>,
    /// How the lines of that kill are written
    /// (`svcmgr_defs::sink_watch::kill_lines`): set with [`Self::sink_hang`]
    /// by [`kill_hung_sink`], and read when its destroy is not made or not
    /// answered and the log sink ends down ([`permanent_death_outcome`]).
    pub sink_kill_lines: core::cell::Cell<KillLines>,
    /// The open Notification carried the console writers' bit when svcmgr
    /// cleared it before a log-sink instance's start
    /// ([`RestartCtx::clear_sink_open`]): the main loop passes it to the
    /// serial clients' wait as a signal, since the writers opened before the
    /// instance died still release them.
    pub writers_opened: core::cell::Cell<bool>,
    /// What svcmgr knows of init-logd (`svcmgr_defs::sink_watch::InitLogd`):
    /// whether it is certain to serve the log endpoint, folded from each
    /// log-sink instance's record when svcmgr drops it
    /// ([`RestartCtx::drop_sink_start`], [`kill_hung_round`]) and from each
    /// procmgr answer that init is reaped ([`RestartCtx::fold_init_reap`]).
    pub init_logd: core::cell::Cell<InitLogd>,
}

impl RestartCtx
{
    /// Clear the open Notification before a log-sink instance starts, so a
    /// bit the last instance sent is not read as the next one's step
    /// (`svcmgr_defs::sink_watch`). A console writers' bit is kept for the
    /// serial clients' wait ([`RestartCtx::writers_opened`]).
    pub(crate) fn clear_sink_open(&self)
    {
        let _ = self.take_sink_open();
    }

    /// Read and clear the open Notification's bits, `0` when svcmgr holds
    /// none. A console writers' bit is kept for the serial clients' wait
    /// ([`RestartCtx::writers_opened`]).
    fn take_sink_open(&self) -> u64
    {
        if self.sink_open_notification == 0
        {
            return 0;
        }
        let bits = syscall::notification_try_wait(self.sink_open_notification).unwrap_or(0);
        if svcmgr_defs::serial_clients::writers_open(bits)
        {
            self.writers_opened.set(true);
        }
        bits
    }

    /// Drop the running log-sink instance's record, at the routing of its
    /// death or at its kill: read the open Notification once more, before
    /// the next start clears it, so a step bit the instance sent since the
    /// last read is not missed, and fold the record into what svcmgr knows of
    /// init-logd (`InitLogd::after`).
    pub(crate) fn drop_sink_start(&self)
    {
        let Some(start) = self.sink_start.get()
        else
        {
            return;
        };
        let bits = self.take_sink_open();
        self.fold_init_logd(start, bits);
        self.sink_start.set(None);
    }

    /// Fold the record `start` of a log-sink instance svcmgr drops, with
    /// `bits` its last read of the open Notification, into what it knows of
    /// init-logd ([`RestartCtx::init_logd`]).
    pub(crate) fn fold_init_logd(&self, start: SinkStart, bits: u64)
    {
        let last_read = (self.sink_open_notification != 0).then(|| (bits, crate::now_ns()));
        self.init_logd
            .set(self.init_logd.get().after(start, last_read));
    }

    /// Fold procmgr's `QUERY_INIT_REAP` reply into what svcmgr knows of
    /// init-logd (`InitLogd::after_reap`), and return the reply.
    pub(crate) fn fold_init_reap(&self, reply: Option<(u64, u64)>) -> Option<(u64, u64)>
    {
        self.init_logd.set(self.init_logd.get().after_reap(reply));
        reply
    }

    /// What svcmgr knows of init-logd now: while its record says init-logd
    /// serves, procmgr is asked whether init is reaped, since init-logd can
    /// end with no step bit svcmgr reads (its own death, or a release by an
    /// instance whose step source was not minted).
    pub(crate) fn init_logd_now(&self) -> InitLogd
    {
        if self.init_logd.get() == InitLogd::Serves
        {
            self.fold_init_reap(init_reaped(self));
        }
        self.init_logd.get()
    }

    /// Record a log-sink instance of `kind` created at `created_ns`, whose
    /// bootstrap round was served now. With no open Notification svcmgr
    /// reads none of its steps, so the kill does not watch it past its round
    /// (`SinkStart::without_steps`).
    pub(crate) fn sink_started(&self, kind: Kind, created_ns: u64)
    {
        let mut start = SinkStart::new(kind, self.init_logd.get(), created_ns);
        if self.sink_open_notification == 0
        {
            start = start.without_steps();
        }
        start.round_served(crate::now_ns());
        self.sink_start.set(Some(start));
    }
}

/// Handle a service death detected via event queue notification.
///
/// Restart is decided solely by [`should_restart`] (restart policy +
/// budget + restart source). When the service ends up permanently down
/// — restart not attempted or failed — `system_critical` alone decides
/// whether the system can continue without it. Marks the service
/// inactive if not restarted, and releases the dead instance
/// ([`release_instance`]). A `restart = never` service takes this path on
/// every death, its clean exit included: its death is logged as any other's,
/// and it is never restarted. For the log-sink service (`recipe.log_sink`)
/// the death's lines are written only once the new instance runs, or, when
/// no instance follows, at once with the down lines
/// ([`permanent_death_outcome`]; `services/svcmgr/docs/restart-protocol.md`
/// § Supervision hierarchy). `tag` is the death tag the routed post
/// carried: the restarted instance's observers are bound under the same slot
/// and the next instance, so its death routes back to the same
/// `ServiceEntry` and a late post of this instance is dropped.
///
/// A restarted instance that dies during its bootstrap rounds
/// ([`Respawn::DiedInBootstrap`]) is a death of its own, decided here the
/// same way, its restart charged to the same budget, so the budget bounds the
/// repeats. Its late posts carry an instance already routed and are dropped.
///
/// A create procmgr refuses for want of memory moves the restart into the
/// memory wait (`svcmgr_defs::memory_wait`), which [`retry_memory_wait`]
/// retries, unless the service may not wait; a create that failed because
/// the binary was not read, or that waits for the teardown of the last
/// instance, moves it into the launch retry (`svcmgr_defs::launch_retry`),
/// which [`retry_launch`] retries, unless it is the log sink's; every other
/// failure ends the service down. The log sink's restart enters the wait on
/// any failure of its create. `waited` is the log sink's wait when a retry of
/// it made an instance that died during its bootstrap
/// ([`retry_memory_wait`]): its death's held lines then name the death the
/// wait restarted, count the instances that died since, and report the wait,
/// and a further wait carries its count of timed retries on, so the log
/// sink's whole wait stays within `LOG_SINK_RETRY_LIMIT`, and the failure
/// that entered the first wait, which its line names. `None` for a routed
/// death.
///
/// Returns a [`DeathOutcome`] the caller routes:
///
/// * `Restarted` — service is back up; supervision loop continues.
/// * `Degraded` — service is permanently down but `system_critical` is
///   false; the system continues without it.
/// * `Unrecoverable` — `system_critical` service that restart cannot
///   recover. Caller must initiate the graceful-shutdown path (the
///   shutdown request through the shutdown actuator's declared name).
/// * `WaitingForMemory` — the restart waits for memory, the service down
///   meanwhile; the caller does nothing more.
/// * `WaitingForRetry` — the restart waits to make its create again, its
///   binary not read or its last instance not torn down
///   (`svcmgr_defs::launch_retry`), the service down meanwhile; the caller does
///   nothing more.
pub fn handle_death(
    svc: &mut ServiceEntry,
    exit_reason: u64,
    ctx: &RestartCtx,
    tag: DeathTag,
    recipe: Option<&RestartRecipe>,
    registry: &mut registry::Registry,
    waited: Option<MemoryWait>,
) -> DeathOutcome
{
    // The log sink's death leaves the master log endpoint with no receiver
    // until its next instance runs. A line svcmgr logged before then would
    // wait in its log sender's queue, which gives nothing back: when no
    // instance follows, svcmgr could no longer print it. For the log-sink
    // service, svcmgr therefore writes this death's lines once the new
    // instance has started and been served its bootstrap round. When no
    // instance follows, it writes them at once with the down lines
    // (`permanent_death_outcome`): logged while svcmgr knows init-logd serves
    // the endpoint, else printed on the serial driver.
    let lines = if matches!(recipe, Some(r) if r.log_sink)
    {
        // The dead instance's start record goes with it, folded into what
        // svcmgr knows of init-logd, and the lines it owed, which no receiver
        // will take, are printed.
        ctx.drop_sink_start();
        print_owed_lines(svc, ctx, registry);
        DeathLines::Held
    }
    else
    {
        DeathLines::Written
    };
    // The routed death (for a death after a wait, the one the wait
    // restarted), and the deaths of the instances that died during their
    // bootstrap since, with the reason of the last.
    let routed_reason = waited.map_or(exit_reason, |w| w.exit_reason);
    let mut exit_reason = exit_reason;
    let mut bootstrap_deaths: u32 = waited.map_or(0, |w| w.bootstrap_deaths.saturating_add(1));
    let wait_report = waited.map(|w| w.waited());
    // The held lines of the instance that lived through its bootstrap.
    let held = loop
    {
        if lines == DeathLines::Written
        {
            log_death(svc, exit_reason);
        }

        let held = HeldLines {
            hangs: ctx.sink_hang.get(),
            routed_reason,
            bootstrap_deaths,
            last_reason: exit_reason,
            waited: wait_report,
        };
        if let Err(down) = should_restart(svc, exit_reason, lines)
        {
            return end_down(svc, ctx, registry, lines, held, down);
        }

        if lines == DeathLines::Written
        {
            log_line(&Line::Restarting {
                service: svc.name_str(),
                attempt: svc.restart_count.saturating_add(1),
            });
        }

        let respawn = restart_process(svc, ctx, tag.slot, recipe, registry);
        if let Respawn::NotDestroyed(down) = respawn
        {
            return end_down(svc, ctx, registry, lines, held, down);
        }
        if let Respawn::Failed(cause) = respawn
        {
            svc.active = false;
            if cause.failure().retried_later() && lines == DeathLines::Written
            {
                return restart_later(svc, ctx, registry, (0, cause), exit_reason, held);
            }
            let Some(mut wait) =
                refused_create(ctx, Refused::Decided { exit_reason }, cause, recipe)
            else
            {
                if cause.failure() == CreateFailure::OutOfMemory
                {
                    std::os::seraph::log!(
                        warn: "restart of {} refused for want of memory",
                        svc.name_str()
                    );
                }
                return permanent_death_outcome(svc, ctx, registry, lines, held, Down::GivenUp);
            };
            if lines == DeathLines::Held
            {
                wait.carry(routed_reason, bootstrap_deaths, exit_reason, wait_report);
            }
            svc.memory_wait = Some(wait);
            // The log sink's wait writes its line with the held ones, once a
            // next instance runs (`retry_memory_wait`).
            if lines == DeathLines::Written
            {
                std::os::seraph::log!(
                    warn: "restart of {} waits for memory",
                    svc.name_str()
                );
            }
            return DeathOutcome::WaitingForMemory;
        }
        // A restart count cannot meaningfully exceed its type, so it
        // saturates; an instance that started counts, whether or not it lived
        // through its bootstrap.
        svc.restart_count = svc.restart_count.saturating_add(1);
        let Respawn::DiedInBootstrap(reason) = respawn
        else
        {
            break held;
        };
        if lines == DeathLines::Written
        {
            std::os::seraph::log!(warn: "{} died in bootstrap", svc.name_str());
        }
        bootstrap_deaths = bootstrap_deaths.saturating_add(1);
        exit_reason = reason;
    };

    if lines == DeathLines::Held
    {
        write_held_lines(svc, ctx, held);
    }
    else
    {
        std::os::seraph::log!(notice: "service restarted: {}", svc.name_str());
    }
    DeathOutcome::Restarted
}

/// Retry the restart of `svc`, in table slot `slot`, that waits for memory
/// ([`ServiceEntry::memory_wait`]), as `retry` (a signal's or the timer's)
/// makes due: make its create again, charging the budget nothing, since the
/// death it restarts was charged when the restart was decided
/// (`svcmgr_defs::memory_wait`). A new instance that runs ends the wait; one
/// that dies during its bootstrap is a new death, decided by [`handle_death`]
/// and charged; a refusal for want of memory waits again, until the timed
/// retries reach their limit, except procmgr's `OUT_OF_MEMORY` for a reserve
/// service, whose reserve it shows spent; any other failure leaves the service
/// permanently down. The log sink's wait takes any refusal and writes no line
/// until a next instance runs, then the death's held lines and its own, as
/// [`handle_death`] writes them; when none follows it writes them at once
/// with the given-up line and the last line, as [`permanent_death_outcome`]
/// writes them: logged while svcmgr knows init-logd serves the log endpoint,
/// printed on the serial driver otherwise. `None` when
/// the service waits for nothing, or `retry` does not reach its wait
/// ([`Retry::applies_to`]).
pub fn retry_memory_wait(
    svc: &mut ServiceEntry,
    ctx: &RestartCtx,
    slot: u32,
    recipe: Option<&RestartRecipe>,
    registry: &mut registry::Registry,
    retry: Retry,
) -> Option<DeathOutcome>
{
    let wait = svc.memory_wait.take_if(|wait| retry.applies_to(wait))?;
    let lines = if wait.log_sink
    {
        DeathLines::Held
    }
    else
    {
        DeathLines::Written
    };
    if !retry.timed && lines == DeathLines::Written
    {
        std::os::seraph::log!(
            debug: "restart of {} retried: memory level fell",
            svc.name_str()
        );
    }
    // The held lines of the death the wait restarts, with what the wait
    // reports of itself.
    let held = |waited| HeldLines {
        hangs: ctx.sink_hang.get(),
        routed_reason: wait.exit_reason,
        bootstrap_deaths: wait.bootstrap_deaths,
        last_reason: wait.last_exit_reason,
        waited: Some(waited),
    };
    match restart_process(svc, ctx, slot, recipe, registry)
    {
        Respawn::NotDestroyed(down) =>
        {
            let held = held(wait.waited());
            Some(end_down(svc, ctx, registry, lines, held, down))
        }
        Respawn::Failed(cause) =>
        {
            let refused = Refused::Retried { wait, retry };
            if let Some(wait) = refused_create(ctx, refused, cause, recipe)
            {
                svc.memory_wait = Some(wait);
                return Some(DeathOutcome::WaitingForMemory);
            }
            if cause.failure() == CreateFailure::OutOfMemory && lines == DeathLines::Written
            {
                if wait.reaches_limit(retry)
                {
                    std::os::seraph::log!(
                        warn: "restart of {} given up: no memory after {} timed retries",
                        svc.name_str(),
                        svcmgr_defs::memory_wait::MEMORY_RETRY_LIMIT
                    );
                }
                else
                {
                    std::os::seraph::log!(
                        warn: "restart of {} refused for want of memory",
                        svc.name_str()
                    );
                }
            }
            let held = held(wait.retried(retry).waited());
            Some(permanent_death_outcome(
                svc,
                ctx,
                registry,
                lines,
                held,
                Down::GivenUp,
            ))
        }
        Respawn::Started =>
        {
            svc.active = true;
            svc.restart_count = svc.restart_count.saturating_add(1);
            if lines == DeathLines::Held
            {
                write_held_lines(svc, ctx, held(wait.waited()));
            }
            else
            {
                std::os::seraph::log!(notice: "service restarted: {}", svc.name_str());
            }
            Some(DeathOutcome::Restarted)
        }
        Respawn::DiedInBootstrap(reason) =>
        {
            svc.active = true;
            svc.restart_count = svc.restart_count.saturating_add(1);
            if lines == DeathLines::Written
            {
                std::os::seraph::log!(warn: "{} died in bootstrap", svc.name_str());
            }
            let tag = DeathTag {
                slot,
                instance: svc.instance,
            };
            let waited = (lines == DeathLines::Held).then_some(wait);
            Some(handle_death(
                svc, reason, ctx, tag, recipe, registry, waited,
            ))
        }
    }
}

/// The retry that follows attempt `made` (0 for the launch or restart
/// itself) of the create of `service`, whose failure `failure` is one retried
/// later (`svcmgr_defs::launch_retry`), logged; `None`, logged, once the
/// retries are given up. Shared by the first launch and the restart.
pub(crate) fn later_retry(service: &str, made: u32, failure: CreateFailure) -> Option<LaunchRetry>
{
    let why = if failure == CreateFailure::NotReleased
    {
        "last instance not torn down"
    }
    else
    {
        "binary not read"
    };
    let Some(retry) = LaunchRetry::after(made, crate::now_ns())
    else
    {
        std::os::seraph::log!(warn: "{service}: {why} after {LAUNCH_RETRY_LIMIT} retries");
        return None;
    };
    std::os::seraph::log!(
        warn: "{service}: {why}, retry={} limit={LAUNCH_RETRY_LIMIT} delay={} ms",
        retry.retry(),
        retry.delay_ms()
    );
    Some(retry)
}

/// The outcome of the restart of `svc` whose attempt `made` (0 for the
/// restart itself) failed for `cause`, one retried later, the death it
/// restarts having exit reason `exit_reason`: the launch retry
/// (`svcmgr_defs::launch_retry`), which [`retry_launch`] makes when it is
/// due, or, once its retries are given up, the service permanently down, its
/// lines `held`. Not for the log sink, whose restart waits on any failure in
/// its memory wait.
fn restart_later(
    svc: &mut ServiceEntry,
    ctx: &RestartCtx,
    registry: &mut registry::Registry,
    (made, cause): (u32, CreateCause),
    exit_reason: u64,
    held: HeldLines,
) -> DeathOutcome
{
    svc.active = false;
    if let Some(retry) = later_retry(svc.name_str(), made, cause.failure())
    {
        svc.launch_retry = Some(RestartRetry { retry, exit_reason });
        return DeathOutcome::WaitingForRetry;
    }
    permanent_death_outcome(svc, ctx, registry, DeathLines::Written, held, Down::GivenUp)
}

/// Make the restart of `svc`, in table slot `slot`, that waits in the launch
/// retry ([`ServiceEntry::launch_retry`]) when its retry is due at `now_ns`:
/// make its create again, charging the budget nothing, since the death it
/// restarts was charged when the restart was decided. A new instance that runs
/// ends the retry; one that dies during its bootstrap is a new death, decided
/// by [`handle_death`] and charged. A create that again fails for a cause
/// retried later waits for the next retry, and leaves the service permanently
/// down once the retries are given up; one refused for want of memory enters the memory
/// wait as a decided restart's refusal does; any other failure leaves the
/// service permanently down. `None` when the service waits for no retry, or
/// its retry is not due.
pub fn retry_launch(
    svc: &mut ServiceEntry,
    ctx: &RestartCtx,
    slot: u32,
    recipe: Option<&RestartRecipe>,
    registry: &mut registry::Registry,
    now_ns: u64,
) -> Option<DeathOutcome>
{
    let RestartRetry { retry, exit_reason } = svc.launch_retry.take_if(|r| r.retry.due(now_ns))?;
    std::os::seraph::log!(
        debug: "{}: launch retried, retry={} limit={LAUNCH_RETRY_LIMIT}",
        svc.name_str(),
        retry.retry()
    );
    let held = HeldLines {
        hangs: ctx.sink_hang.get(),
        routed_reason: exit_reason,
        bootstrap_deaths: 0,
        last_reason: exit_reason,
        waited: None,
    };
    match restart_process(svc, ctx, slot, recipe, registry)
    {
        Respawn::NotDestroyed(down) => Some(end_down(
            svc,
            ctx,
            registry,
            DeathLines::Written,
            held,
            down,
        )),
        Respawn::Failed(cause) if cause.failure().retried_later() => Some(restart_later(
            svc,
            ctx,
            registry,
            (retry.retry(), cause),
            exit_reason,
            held,
        )),
        Respawn::Failed(cause) =>
        {
            if let Some(wait) = refused_create(ctx, Refused::Decided { exit_reason }, cause, recipe)
            {
                svc.memory_wait = Some(wait);
                std::os::seraph::log!(
                    warn: "restart of {} waits for memory",
                    svc.name_str()
                );
                return Some(DeathOutcome::WaitingForMemory);
            }
            if cause.failure() == CreateFailure::OutOfMemory
            {
                std::os::seraph::log!(
                    warn: "restart of {} refused for want of memory",
                    svc.name_str()
                );
            }
            Some(permanent_death_outcome(
                svc,
                ctx,
                registry,
                DeathLines::Written,
                held,
                Down::GivenUp,
            ))
        }
        Respawn::Started =>
        {
            svc.active = true;
            svc.restart_count = svc.restart_count.saturating_add(1);
            std::os::seraph::log!(notice: "service restarted: {}", svc.name_str());
            Some(DeathOutcome::Restarted)
        }
        Respawn::DiedInBootstrap(reason) =>
        {
            svc.active = true;
            svc.restart_count = svc.restart_count.saturating_add(1);
            std::os::seraph::log!(warn: "{} died in bootstrap", svc.name_str());
            let tag = DeathTag {
                slot,
                instance: svc.instance,
            };
            Some(handle_death(svc, reason, ctx, tag, recipe, registry, None))
        }
    }
}

/// Where procmgr's refusal of a restart's create leaves it
/// (`svcmgr_defs::memory_wait::MemoryWaits::on_refusal`): `Some` the memory
/// wait it is in, `None` permanently down. A refusal for want of memory
/// records memmgr's level first, which arms or disarms the main loop's retry
/// timer. A reserve service waits only on a walk refused for memory, which
/// the root filesystem's charge outside the reserve answers; the log sink
/// waits on any failure (`WaitPath`).
fn refused_create(
    ctx: &RestartCtx,
    refused: Refused,
    cause: CreateCause,
    recipe: Option<&RestartRecipe>,
) -> Option<MemoryWait>
{
    let mut waits = ctx.memory_waits.get();
    if cause.failure() == CreateFailure::OutOfMemory
    {
        waits.record_level(pressure_level());
        ctx.memory_waits.set(waits);
    }
    let path = match recipe
    {
        Some(r) if r.log_sink => WaitPath::LogSink,
        Some(r) if r.reserve => WaitPath::Reserve,
        _ => WaitPath::Ordinary,
    };
    waits.on_refusal(refused, cause, path)
}

/// memmgr's memory-pressure level (`memmgr_labels::PRESSURE_*`), or `None`
/// when memmgr does not answer.
pub(crate) fn pressure_level() -> Option<u64>
{
    use std::os::seraph::MemoryPressure;
    match std::os::seraph::memory_pressure()?
    {
        MemoryPressure::Normal => Some(ipc::memmgr_labels::PRESSURE_NORMAL),
        MemoryPressure::Low => Some(ipc::memmgr_labels::PRESSURE_LOW),
        MemoryPressure::Critical => Some(ipc::memmgr_labels::PRESSURE_CRITICAL),
        _ => None,
    }
}

/// Whether [`handle_death`] writes a death's lines as it goes, or holds them
/// until the service's next instance runs: the log-sink service's lines are
/// held, since no logd receives until then.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DeathLines
{
    /// Written as the handler goes.
    Written,
    /// Held until the next instance runs; written with the down lines when
    /// none follows ([`permanent_death_outcome`]).
    Held,
}

/// Hold the log sink's lines once its next instance runs
/// ([`DeathLines::Held`]) until a receiver takes them ([`SinkHeld`]): log them
/// now when init-logd is certain to receive on the log endpoint while the
/// instance starts (`SinkStart::receives_before_gate`), after it has made room
/// for them in the log sender's queue ([`log_with_room`]), and otherwise keep them owed
/// ([`RestartCtx::sink_held`]) for svcmgr to log at the instance's gate
/// (`crate::log_gate_lines`) or print first. Either way, tell the log client
/// now that the receiver restarted: a call the dead instance left unanswered
/// cut the later ones to a bound a new instance can answer after, and the
/// sender sends a line again that it called for in vain, so that line would
/// arrive twice (`services/svcmgr/docs/restart-protocol.md` § Log sink start
/// and emergency print).
fn write_held_lines(svc: &ServiceEntry, ctx: &RestartCtx, held: HeldLines)
{
    ctx.sink_hang.set(Hangs::default());
    std::os::seraph::log::receiver_restarted();
    let mut owed = SinkHeld::new(held, svc.restart_count);
    if ctx
        .sink_start
        .get()
        .is_none_or(|start| start.receives_before_gate())
    {
        log_with_room(|| log_held(svc.name_str(), &mut owed));
    }
    ctx.sink_held.set(Some(owed));
}

/// Log the lines about the log sink's death or hang with `lines`, at most
/// `GATE_LINES_MAX` of them, holding the turn at logging
/// (`crate::log_turn`), once the log sender's queue has room for them, since the
/// queue drops the newest line when it is full: with none, the sender first
/// sends what it holds to init-logd. For the lines logged while init-logd serves the log endpoint: no
/// instance's gate follows at which svcmgr could log them later, and a print
/// would land beside init-logd's lines. It waits on init-logd, not on logd, and
/// for `PRINT_BOUND_MS` at most, as a print of the lines would take; what
/// init-logd has not taken by then is dropped and counted, so the lines fit: the
/// turn is not held over that wait, which would have a stop wait with it, and
/// the stop thread's one line a request cannot fill the queue between the two.
pub(crate) fn log_with_room(lines: impl FnOnce())
{
    let turn = crate::log_turn::with_room().unwrap_or_else(|| {
        send_queued();
        crate::log_turn::take()
    });
    lines();
    drop(turn);
}

/// Give the log sender up to `PRINT_BOUND_MS` to send what it holds
/// (`std::os::seraph::log::flush`).
pub(crate) fn send_queued()
{
    let now = std::time::Instant::now();
    let bound = now.checked_add(std::time::Duration::from_millis(u64::from(PRINT_BOUND_MS)));
    std::os::seraph::with_call_deadline(bound.unwrap_or(now), std::os::seraph::log::flush);
}

/// Log the log sink's held lines when they are still owed ([`SinkHeld::take`]):
/// tell the log client that the receiver restarted, since the log sender's
/// calls may have timed out on the dead instance or on this one before its
/// gate, and a call too short for this one's answer sends its line twice, then
/// the lines (`HeldLines::restarted`), the restart's attempt and the restart
/// last. The caller has made sure that the log sender's queue has room for them
/// (`GATE_LINES_MAX`).
pub(crate) fn log_held(service: &str, held: &mut SinkHeld)
{
    let Some((lines, attempt)) = held.take()
    else
    {
        return;
    };
    std::os::seraph::log::receiver_restarted();
    for line in lines.restarted(service, attempt)
    {
        log_line(&line);
    }
    std::os::seraph::log!(notice: "service restarted: {service}");
}

/// Print on the serial driver the held lines the log sink's instance owed
/// when it died before its gate ([`SinkHeld`]), or after it while the log
/// sender's queue still had no room for them (`crate::log_gate_lines`): no log
/// sink may take a line now, so svcmgr writes the UART itself
/// (`crate::emergency`).
fn print_owed_lines(svc: &ServiceEntry, ctx: &RestartCtx, registry: &mut registry::Registry)
{
    let Some(mut held) = ctx.sink_held.get()
    else
    {
        return;
    };
    let Some((lines, _)) = held.take()
    else
    {
        return;
    };
    ctx.sink_held.set(Some(held));
    crate::emergency::print(registry, ctx.ipc_buf, lines.died(svc.name_str()));
}

/// Log the death of `svc` and its exit reason.
fn log_death(svc: &ServiceEntry, exit_reason: u64)
{
    log_line(&Line::Died {
        service: svc.name_str(),
    });
    log_line(&Line::ExitReason { exit_reason });
}

/// Log `line` at its level (`svcmgr_defs::held_lines`).
pub(crate) fn log_line(line: &Line<'_>)
{
    use ipc::stream_labels::{LEVEL_ALERT, LEVEL_CRITICAL, LEVEL_DEBUG, LEVEL_ERROR, LEVEL_WARN};
    match line.level()
    {
        LEVEL_ALERT => std::os::seraph::log!(alert: "{line}"),
        LEVEL_CRITICAL => std::os::seraph::log!(critical: "{line}"),
        LEVEL_ERROR => std::os::seraph::log!(error: "{line}"),
        LEVEL_WARN => std::os::seraph::log!(warn: "{line}"),
        LEVEL_DEBUG => std::os::seraph::log!(debug: "{line}"),
        _ => std::os::seraph::log!("{line}"),
    }
}

/// Outcome when a service is permanently down (restart not attempted,
/// budget exhausted, or restart failed). `system_critical` alone decides
/// whether the system can continue without it: `true` → `Unrecoverable`
/// (caller initiates graceful shutdown); `false` → `Degraded` (continue).
/// `down` says why, and whether the service ended as its policy wants or was
/// lost, which sets the level of a non-critical service's line. With
/// [`DeathLines::Held`] (the log-sink service) svcmgr writes the held lines
/// of the death (`held`), why, and the last line before the caller starts
/// any shutdown: it logs them while init-logd is certain to serve the log
/// endpoint ([`RestartCtx::init_logd_now`], which asks procmgr while the
/// record says [`InitLogd::Serves`]), since it is
/// then the UART's only userspace writer; otherwise no log sink may take a
/// line, and it prints them on the serial driver itself
/// (`crate::emergency`). After a kill whose destroy procmgr did not
/// answer or refused (`Down::NotDestroyed`) it asks procmgr nothing: it
/// writes them as the kill's lines say
/// (`svcmgr_defs::sink_watch::not_destroyed_lines`). No instance follows, so
/// the end queue of the last one is released with no wait for its post.
fn permanent_death_outcome(
    svc: &mut ServiceEntry,
    ctx: &RestartCtx,
    registry: &mut registry::Registry,
    lines: DeathLines,
    held: HeldLines,
    down: Down,
) -> DeathOutcome
{
    release_end_queue(svc);
    if lines == DeathLines::Held
    {
        ctx.sink_hang.set(Hangs::default());
    }
    let held_lines = || held.down(service_of(svc), down);
    match (lines, down)
    {
        (DeathLines::Written, _) => log_line(&down.last_line(service_of(svc))),
        // A procmgr that did not destroy a hung log-sink instance is not
        // called again, so the lines go as the kill's say
        // (`svcmgr_defs::sink_watch::not_destroyed_lines`), with no question
        // to procmgr.
        (DeathLines::Held, Down::NotDestroyed { .. }) =>
        {
            crate::emergency::write(
                not_destroyed_lines(ctx.sink_kill_lines.get()),
                registry,
                ctx.ipc_buf,
                held_lines(),
            );
        }
        (DeathLines::Held, Down::Policy | Down::NoPath | Down::BudgetSpent | Down::GivenUp)
            if ctx.init_logd_now() == InitLogd::Serves =>
        {
            log_with_room(|| {
                for line in held_lines()
                {
                    log_line(&line);
                }
            });
        }
        (DeathLines::Held, Down::Policy | Down::NoPath | Down::BudgetSpent | Down::GivenUp) =>
        {
            crate::emergency::print(registry, ctx.ipc_buf, held_lines());
        }
    }
    if svc.system_critical
    {
        DeathOutcome::Unrecoverable
    }
    else
    {
        DeathOutcome::Degraded
    }
}

/// `svc` as the lines of its permanent death name it.
fn service_of(svc: &ServiceEntry) -> Service<'_>
{
    Service {
        name: svc.name_str(),
        critical: svc.system_critical,
    }
}

/// Whether the restart policy `policy` restarts a service that died with
/// `exit_reason`.
fn policy_restarts(policy: u8, exit_reason: u64) -> bool
{
    match policy
    {
        POLICY_ALWAYS => true,
        POLICY_ON_FAILURE => exit_reason >= syscall_abi::EXIT_FAULT_BASE,
        _ => false,
    }
}

/// Determine whether a service should be restarted based on its policy and
/// its windowed restart budget, charging the budget when it is restarted.
/// `Err` says why not; with [`DeathLines::Written`] its line is logged here,
/// with [`DeathLines::Held`] (the log-sink service) it is printed with the
/// held lines ([`permanent_death_outcome`]).
fn should_restart(svc: &mut ServiceEntry, exit_reason: u64, lines: DeathLines) -> Result<(), Down>
{
    let refused = if !policy_restarts(svc.restart_policy, exit_reason)
    {
        Down::Policy
    }
    else if svc.vfs_path.is_empty()
    {
        Down::NoPath
    }
    else if !svc
        .restart_budget
        .try_charge(svc.budget_clock.at(crate::now_ns()))
    {
        Down::BudgetSpent
    }
    else
    {
        return Ok(());
    };
    if lines == DeathLines::Written
    {
        log_line(&refused.line(service_of(svc)));
    }
    Err(refused)
}

/// What [`restart_process`] made of a service's next instance.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Respawn
{
    /// The instance runs and took its bootstrap rounds.
    Started,
    /// The instance started and died during its bootstrap rounds, with this
    /// exit reason, or hung in them past their deadline (`EXIT_KILLED`). The entry names it, and the next restart releases it as it
    /// releases any dead instance.
    DiedInBootstrap(u64),
    /// A step failed, for this cause: the new child, if one was created, is
    /// destroyed, and the entry names no instance.
    Failed(CreateCause),
    /// A log-sink instance hung before its bootstrap request and procmgr did
    /// not destroy it ([`kill_hung_sink`]): the log sink ends down with no
    /// further call to procmgr. The entry names the instance, whose process
    /// handle is released.
    NotDestroyed(Down),
}

/// Release svcmgr's hold on the dead instance of `svc`: the instance taken off
/// the stop thread's board (`crate::stop::withdraw`), then `DESTROY_PROCESS`,
/// at whose reply no thread of it runs and after which procmgr reclaims its
/// kernel objects (thread, address space, `CSpace`, `ProcessInfo` memory cap),
/// whose `CSpace` teardown cascades the memory caps handed to the dead process
/// via `REQUEST_MEMORY_CAPS` (which procmgr no longer holds caps on) back into
/// memmgr's pool; then delete its process handle, its exited thread, for an
/// instance init created by raw syscalls its address space, and the node handle
/// of its budget node, which memmgr refuses once it is gone. Each is zeroed, so
/// a second call does nothing. Run before a restart creates the next instance,
/// which waits for the reclaim ([`await_release`]), and when a death leaves the
/// service permanently down, so an entry no instance follows holds none of the
/// dead one's objects. A service init created by raw syscalls (memmgr, procmgr)
/// has no process handle; every other service holds the handle its launch, its
/// last restart, or init's endowment (devmgr, vfsd) recorded. The destroy of an
/// instance procmgr already reaped changes nothing.
fn release_instance(svc: &mut ServiceEntry, ctx: &RestartCtx)
{
    if svc.process_handle != 0
    {
        crate::stop::withdraw(svc.process_handle);
        let destroy_msg = IpcMessage::new(procmgr_labels::DESTROY_PROCESS);
        // SAFETY: ctx.ipc_buf is the registered IPC buffer.
        let _ = unsafe { ipc::ipc_call(svc.process_handle, &destroy_msg, ctx.ipc_buf) };
        let _ = syscall::cap_delete(svc.process_handle);
        svc.process_handle = 0;
    }
    for cap in [
        &mut svc.thread_cap,
        &mut svc.aspace_cap,
        &mut svc.node_handle,
    ]
    {
        if *cap != 0
        {
            let _ = syscall::cap_delete(*cap);
            *cap = 0;
        }
    }
}

/// Wait for the end of the instance [`release_instance`] destroyed, up to
/// [`RELEASE_BOUND_MS`]: procmgr posts it to the entry's end queue once it has
/// reclaimed what the instance and every process below it held. Returns `true`,
/// the queue released, once it is posted, and at once for an entry with no
/// queue; `false` when the bound passed first, the queue kept for the next
/// attempt's wait.
fn await_release(svc: &mut ServiceEntry) -> bool
{
    if svc.end_queue == 0
    {
        return true;
    }
    let deadline_ns = crate::now_ns().saturating_add(RELEASE_BOUND_MS.saturating_mul(1_000_000));
    loop
    {
        let left_ns = deadline_ns.saturating_sub(crate::now_ns());
        if left_ns == 0
        {
            return false;
        }
        match syscall::event_recv_timeout(svc.end_queue, left_ns.div_ceil(1_000_000))
        {
            Err(e) if e == SyscallError::Interrupted as i64 =>
            {}
            Err(e) if e == SyscallError::WouldBlock as i64 => return false,
            // Each instance has a queue of its own, so any post is its end; a
            // queue that answers otherwise will post nothing.
            Ok(_) | Err(_) => break,
        }
    }
    release_end_queue(svc);
    true
}

/// Delete the end queue of `svc`, if it holds one: procmgr's post of an end
/// it has yet to make then goes nowhere.
fn release_end_queue(svc: &mut ServiceEntry)
{
    if svc.end_queue != 0
    {
        let _ = syscall::cap_delete(svc.end_queue);
        svc.end_queue = 0;
    }
}

/// Whether svcmgr may call procmgr, as far as the caller knows: memmgr and
/// procmgr are alive (`substrate_alive` in `main.rs`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Procmgr
{
    Callable,
    Down,
}

/// Kill a log-sink instance of service `name`, started as `start`, that hung
/// before its bootstrap request, while svcmgr's round waited for it: write
/// the hang first, since the destroy takes the instance's retained lines with
/// it, then destroy it ([`kill_hung_sink`]). The hang is logged when
/// init-logd is certain to serve the log endpoint beside the instance
/// (`SinkStart::receives_before_gate`); it is printed on the serial driver
/// otherwise (`crate::emergency`), since no log sink may take svcmgr's
/// lines. The record is folded into what svcmgr knows of init-logd
/// ([`RestartCtx::fold_init_logd`]), as every dropped record is.
/// procmgr has just answered the instance's create and start. `of` says
/// whose death the kill is: a first launch's instance's, which the caller
/// routes, or one a restart made, a death during its bootstrap
/// (`svcmgr_defs::held_lines::KillOf`).
pub(crate) fn kill_hung_round(
    name: &str,
    start: SinkStart,
    process_handle: &mut u64,
    ctx: &RestartCtx,
    registry: &mut registry::Registry,
    of: KillOf,
) -> Killed
{
    let hang = start.hang(crate::now_ns());
    // The instance was not served its round, so it holds no copy of the
    // open Notification and sent no step bit: no bit is read for it.
    ctx.fold_init_logd(start, 0);
    let lines = kill_lines(&start, hang.reached);
    let line = Line::Hung(HungLine {
        service: name,
        hang,
    });
    crate::emergency::write(lines, registry, ctx.ipc_buf, [line]);
    kill_hung_sink(process_handle, Procmgr::Callable, ctx, (of, hang), lines)
}

/// Kill a hung log-sink instance whose process handle is `process_handle`:
/// `DESTROY_PROCESS` bounded by [`SINK_DESTROY_BOUND_MS`], made only when
/// procmgr is [`Procmgr::Callable`] and the handle is held. The handle is deleted and zeroed whatever the outcome, so no later
/// release destroys the instance again, and `hang`, with the destroy's time
/// when procmgr answered, is kept for the held lines as a kill of its kind
/// (`Hangs::record`, [`RestartCtx::sink_hang`]), with `lines`, how the caller wrote the
/// hang ([`RestartCtx::sink_kill_lines`]). No call here waits on procmgr past
/// that bound: the instance is not on the stop thread's board
/// (`crate::stop::publish`), so its lock is not taken. Returns what follows (`Destroy::killed`):
/// the death to route, or the log sink down. The caller has printed the hang
/// first, since the destroy takes the instance's retained lines with it.
pub(crate) fn kill_hung_sink(
    process_handle: &mut u64,
    procmgr: Procmgr,
    ctx: &RestartCtx,
    (of, hang): (KillOf, Hang),
    lines: KillLines,
) -> Killed
{
    let started_ns = crate::now_ns();
    let call = (procmgr == Procmgr::Callable && *process_handle != 0).then(|| {
        let destroy = IpcMessage::new(procmgr_labels::DESTROY_PROCESS);
        // SAFETY: ctx.ipc_buf is the registered IPC buffer.
        unsafe {
            ipc::ipc_call_timeout(
                *process_handle,
                &destroy,
                ctx.ipc_buf,
                SINK_DESTROY_BOUND_MS,
            )
        }
        .map(|reply| reply.label)
    });
    if *process_handle != 0
    {
        // No log-sink instance is on the stop thread's board
        // (`crate::stop::publish`), whose lock that thread can hold across a call
        // to a procmgr that does not answer.
        let _ = syscall::cap_delete(*process_handle);
        *process_handle = 0;
    }
    let destroy = Destroy::read(call);
    let destroy_ms = (destroy == Destroy::Answered).then(|| {
        crate::now_ns()
            .saturating_sub(started_ns)
            .div_ceil(1_000_000)
    });
    ctx.sink_hang
        .set(ctx.sink_hang.get().record(of, Hang { destroy_ms, ..hang }));
    ctx.sink_kill_lines.set(lines);
    destroy.killed()
}

/// End the log sink down after a kill procmgr did not answer or refused
/// ([`kill_hung_sink`]): the entry inactive, its instance released with no
/// call to procmgr (its process handle is already released), and the held
/// lines of the kill, its hang first, written with `down`'s as the kill's
/// lines say ([`permanent_death_outcome`]).
pub(crate) fn hung_sink_down(
    svc: &mut ServiceEntry,
    ctx: &RestartCtx,
    registry: &mut registry::Registry,
    down: Down,
) -> DeathOutcome
{
    let held = HeldLines {
        hangs: Hangs::default(),
        routed_reason: syscall_abi::EXIT_KILLED,
        bootstrap_deaths: 0,
        last_reason: syscall_abi::EXIT_KILLED,
        waited: None,
    };
    end_down(svc, ctx, registry, DeathLines::Held, held, down)
}

/// End `svc` down for good for `down`: the entry inactive, its instance
/// released ([`release_instance`]), and its lines and outcome
/// ([`permanent_death_outcome`]), the held ones naming the hangs of the
/// instances svcmgr killed (`Hangs`), those since `held` was taken included.
fn end_down(
    svc: &mut ServiceEntry,
    ctx: &RestartCtx,
    registry: &mut registry::Registry,
    lines: DeathLines,
    held: HeldLines,
    down: Down,
) -> DeathOutcome
{
    svc.active = false;
    release_instance(svc, ctx);
    let held = HeldLines {
        hangs: ctx.sink_hang.get(),
        ..held
    };
    permanent_death_outcome(svc, ctx, registry, lines, held, down)
}

/// Release the dead instance ([`release_instance`]), wait for its teardown
/// ([`await_release`]; past the bound no create is made, a
/// `CreateStep::Release` failure), create a new process via procmgr with its end
/// queue ([`create_process`]), bind its death observers (its main thread's, and
/// its address space's through procmgr) under the slot's next instance, start it, put it, unless it
/// is the log sink's, on the stop thread's board (`crate::stop::publish`), and serve its bootstrap
/// rounds, in which a stop is a death as any other. The observers are bound
/// before `START_PROCESS`, so no death of the new instance precedes them.
/// Returns [`Respawn::Started`] on success, and
/// [`Respawn::DiedInBootstrap`] when the instance dies before its rounds
/// reach it ([`serve_boot_slots`]); on a failure after the create the new
/// child is destroyed and the entry holds no instance (`process_handle` and
/// `thread_cap` zero), [`Respawn::Failed`]. The entry then keeps the failed
/// child's `end_queue`, bound first after the create ([`create_process`]), so a
/// further attempt waits for its teardown too; [`permanent_death_outcome`]
/// releases it when none follows.
///
/// The log sink's budget clock ([`ServiceEntry::budget_clock`]) stands still
/// from the first attempt that failed until the one that starts an instance.
fn restart_process(
    svc: &mut ServiceEntry,
    ctx: &RestartCtx,
    slot: u32,
    recipe: Option<&RestartRecipe>,
    registry: &mut registry::Registry,
) -> Respawn
{
    let began_ns = crate::now_ns();
    let respawn = attempt_restart(svc, ctx, slot, recipe, registry);
    if matches!(recipe, Some(r) if r.log_sink)
    {
        match respawn
        {
            Respawn::Started | Respawn::DiedInBootstrap(_) =>
            {
                svc.budget_clock.attempt_started(began_ns);
            }
            Respawn::Failed(_) => svc.budget_clock.attempt_failed(began_ns),
            Respawn::NotDestroyed(_) =>
            {}
        }
    }
    respawn
}

/// Release the dead instance of `svc` and wait for its teardown; the cause of
/// the failure when it outlasts the bound.
fn release_previous(svc: &mut ServiceEntry, ctx: &RestartCtx) -> Result<(), CreateCause>
{
    release_instance(svc, ctx);
    let started_ns = crate::now_ns();
    if await_release(svc)
    {
        return Ok(());
    }
    Err(CreateCause::since(
        CreateStep::Release,
        started_ns,
        crate::now_ns(),
    ))
}

/// The steps of [`restart_process`].
fn attempt_restart(
    svc: &mut ServiceEntry,
    ctx: &RestartCtx,
    slot: u32,
    recipe: Option<&RestartRecipe>,
    registry: &mut registry::Registry,
) -> Respawn
{
    if let Err(cause) = release_previous(svc, ctx)
    {
        return Respawn::Failed(cause);
    }

    let started_ns = crate::now_ns();
    let started = || CreateCause::since(CreateStep::Start, started_ns, crate::now_ns());
    let lines = failure_line(recipe);
    let CreatedProcess {
        process_handle,
        thread_cap: new_thread_cap,
        child_badge,
        node_handle,
        session_creator,
    } = match create_process(svc, recipe, ctx)
    {
        Ok(created) => created,
        Err(cause) => return Respawn::Failed(cause),
    };

    let instance = svc.instance.wrapping_add(1);
    let tag = DeathTag { slot, instance };
    if !bind_death_observers(ctx, new_thread_cap, process_handle, tag.correlator())
    {
        lines.restart_step_failed(svc.name_str(), "death observer bind");
        destroy_partial_child(process_handle, new_thread_cap, ctx.ipc_buf);
        delete_caps(&[node_handle, session_creator]);
        return Respawn::Failed(started());
    }
    svc.process_handle = process_handle;
    svc.thread_cap = new_thread_cap;
    svc.node_handle = node_handle;
    svc.instance = instance;
    // The entry names the new instance from here; a failure below destroys it
    // and leaves the entry holding none.
    let fail = |svc: &mut ServiceEntry| {
        destroy_partial_child(process_handle, new_thread_cap, ctx.ipc_buf);
        delete_caps(&[node_handle]);
        svc.process_handle = 0;
        svc.thread_cap = 0;
        svc.node_handle = 0;
        Respawn::Failed(started())
    };

    let log_sink = matches!(recipe, Some(r) if r.log_sink);
    if log_sink
    {
        ctx.clear_sink_open();
    }
    let created_ns = crate::now_ns();
    if !start_process(process_handle, ctx.ipc_buf, lines)
    {
        delete_caps(&[session_creator]);
        return fail(svc);
    }
    if !log_sink
    {
        crate::stop::publish(tag, svc);
    }

    let Some((boot_caps, sink_kind)) =
        restart_boot_caps(svc, ctx, (recipe, session_creator), registry)
    else
    {
        return fail(svc);
    };

    // The rounds end at their deadline: the log sink's kill deadline
    // (`SinkStart::kill_deadline_ns`), every other service's bound.
    let sink = sink_kind.map(|kind| SinkStart::new(kind, ctx.init_logd.get(), created_ns));
    let deadline_ns = round_deadline_ns(created_ns, sink.as_ref());
    let stoppable = (!log_sink).then_some(tag);
    match serve_boot_slots(
        ctx,
        child_badge,
        new_thread_cap,
        &boot_caps,
        deadline_ns,
        stoppable,
    )
    {
        Ok(()) =>
        {}
        Err(RoundEnd::Stopped(())) =>
        {
            delete_caps(&boot_caps);
            return hung_in_bootstrap(svc, ctx, registry, sink, created_ns);
        }
        Err(RoundEnd::Failed(ServeFailure::ChildDied(exit_reason))) =>
        {
            // The caps of the rounds not served are still svcmgr's (delete of
            // an already-transferred slot is a no-op). The entry keeps the
            // dead instance for the caller to route.
            delete_caps(&boot_caps);
            return Respawn::DiedInBootstrap(exit_reason);
        }
        Err(RoundEnd::Failed(ServeFailure::Refused)) =>
        {
            lines.restart_step_failed(svc.name_str(), "bootstrap serve");
            // A round MOVES its caps on success; on failure they may or
            // may not have been consumed. Best-effort delete is safe
            // (delete of an already-transferred slot is a no-op). The
            // started child was answered an error, or is still blocked in its
            // request when the receive itself failed; destroy it.
            delete_caps(&boot_caps);
            return fail(svc);
        }
    }

    if let Some(kind) = sink_kind
    {
        ctx.sink_started(kind, created_ns);
    }
    svc.bootstrap_badge = child_badge;
    Respawn::Started
}

/// The outcome of a restart whose bootstrap rounds reached their deadline
/// before a request of the new instance of `svc`, created at `created_ns`,
/// was received. A service other than the log sink dies in its bootstrap as killed,
/// and the entry keeps the instance, which the next release destroys; the log
/// sink (`sink`, its start) is killed as [`kill_hung_round`] says.
fn hung_in_bootstrap(
    svc: &mut ServiceEntry,
    ctx: &RestartCtx,
    registry: &mut registry::Registry,
    sink: Option<SinkStart>,
    created_ns: u64,
) -> Respawn
{
    let Some(start) = sink
    else
    {
        let line = HungInBootstrap::new(svc.name_str(), created_ns, crate::now_ns());
        std::os::seraph::log!(warn: "{line}");
        return Respawn::DiedInBootstrap(syscall_abi::EXIT_KILLED);
    };
    let mut handle = svc.process_handle;
    let killed = kill_hung_round(
        svc.name_str(),
        start,
        &mut handle,
        ctx,
        registry,
        KillOf::Bootstrap,
    );
    svc.process_handle = handle;
    match killed
    {
        Killed::Route { exit_reason } => Respawn::DiedInBootstrap(exit_reason),
        Killed::Down(down) => Respawn::NotDestroyed(down),
    }
}

/// Assemble the restart bootstrap cap set for `svc`, with, for the log sink,
/// the kind of its start (`svcmgr_defs::sink_watch::Kind`). Returns `None`,
/// with the resolved seeds released, when a RECV derive fails; the
/// caller then destroys the new child.
///
/// The log-sink service (real-logd) gets a freshly-minted round from the
/// reserved log-sink sources. While procmgr does not report init reaped
/// ([`init_reaped`]), init-logd may still serve the log endpoint: the last
/// instance can have died anywhere before its `HANDOVER_RELEASE` reached
/// init-logd, even before its bootstrap request. The round is then the first
/// launch's, and with its `HANDOVER_PULL` SEND the restarted logd takes the
/// handover and releases init-logd, which would otherwise write the UART
/// beside it; an init-logd that has exited has revoked svcmgr's source of the
/// SEND, so the round then carries none. Once init is reaped the round
/// carries no SEND either, and the restarted logd takes over the log endpoint
/// directly. Senders are unaffected: their SENDs target the endpoint object,
/// and svcmgr's reserved source kept it alive across the crash.
///
/// Otherwise the recipe's `seed = ...` names are re-resolved from the
/// registry, in declaration order — byte-for-byte the positional set first
/// launch delivered (empty for a recipe with no seeds, such as the
/// init-endowed substrate's). A `provides` service's
/// own service-endpoint RECV leads as cap[0]; the endpoint persists on the
/// entry, so a fresh RECV reattaches the restarted instance to the same object
/// consumers already hold a SEND on. A missing RECV would shift the seeds down
/// into cap[0], where the child expects its service RECV, so it fails the
/// restart instead, as it fails first launch.
///
/// `session_creator` is the session creator of the new instance's create
/// reply, `0` for a recipe without `session_creator = yes`; it rides the slot
/// after the authority caps and the core-death RECV, and is deleted with them
/// on a failure. The log sink, which the parser keeps from the key, takes
/// none.
fn restart_boot_caps(
    svc: &ServiceEntry,
    ctx: &RestartCtx,
    (recipe, session_creator): (Option<&RestartRecipe>, u64),
    registry: &mut registry::Registry,
) -> Option<(Vec<u64>, Option<Kind>)>
{
    if matches!(recipe, Some(r) if r.log_sink)
    {
        // A reaped init also tells svcmgr that init-logd no longer serves.
        let (kind, sink_kind) =
            if svcmgr_defs::log_sink_handover_owed(ctx.fold_init_reap(init_reaped(ctx)))
            {
                (LaunchKind::First, Kind::HandoverRestart)
            }
            else
            {
                let _ = syscall::cap_delete(ctx.log_handover_source.replace(0));
                (LaunchKind::Restart, Kind::Restart)
            };
        return Some((mint_logd_boot_caps(ctx, kind, registry), Some(sink_kind)));
    }

    let mut restart_caps: Vec<u64> = match recipe
    {
        Some(r) => resolve_seeds(&r.seed, svc.name_str(), registry),
        None => Vec::new(),
    };
    // A debug-authority holder's authority cap rides the slot after its
    // seeds, as on first launch.
    if matches!(recipe, Some(r) if r.debug_authority)
    {
        restart_caps.push(mint_debug_authority(ctx));
    }
    // A stop-authority holder's cap rides the slot after those.
    if matches!(recipe, Some(r) if r.stop_authority)
    {
        restart_caps.push(mint_stop_authority(ctx));
    }
    // The entropy-authority holder's cap rides the slot after those.
    if matches!(recipe, Some(r) if r.entropy_authority)
    {
        restart_caps.push(mint_entropy_authority(ctx));
    }
    // The PMU-authority holder's cap rides the slot after those.
    if matches!(recipe, Some(r) if r.pmu_authority)
    {
        restart_caps.push(mint_pmu_authority(ctx));
    }
    // The shutdown actuator's receive-only derivation of the core-death queue
    // rides the slot after those, so each instance observes the core set.
    if matches!(recipe, Some(r) if r.shutdown_actuator)
    {
        restart_caps.push(mint_core_death_recv(ctx));
    }
    // A `session_creator = yes` service's session creator, from this
    // instance's create reply, rides the slot after those, as on first launch.
    if session_creator != 0
    {
        restart_caps.push(session_creator);
    }
    // A RECV on the stop endpoint, then one on the shutdown endpoint, ride the
    // last slots of a service that has them, as on first launch, derived from
    // the sources the entry holds.
    if let Err(endpoint) =
        push_last_recvs(&mut restart_caps, svc.stop_endpoint, svc.shutdown_endpoint)
    {
        std::os::seraph::log!(
            warn: "restart {}: {endpoint} RECV derive failed",
            svc.name_str()
        );
        delete_caps(&restart_caps);
        return None;
    }

    let provided_recv = if svc.provided_endpoint != 0
    {
        let Ok(recv) = syscall::cap_derive(svc.provided_endpoint, syscall::RIGHTS_EP_RECEIVE)
        else
        {
            std::os::seraph::log!(warn: "restart {}: provider RECV derive failed", svc.name_str());
            delete_caps(&restart_caps);
            return None;
        };
        recv
    }
    else
    {
        0
    };
    Some((assemble_boot_caps(provided_recv, restart_caps), None))
}

/// procmgr's `QUERY_INIT_REAP` reply, its label and data word 0 (whether the
/// init reap has run), or `None` when the call failed
/// (`services/procmgr/docs/ipc-interface.md` § `QUERY_INIT_REAP`).
/// [`svcmgr_defs::log_sink_handover_owed`] reads it.
fn init_reaped(ctx: &RestartCtx) -> Option<(u64, u64)>
{
    let query = IpcMessage::new(procmgr_labels::QUERY_INIT_REAP);
    // SAFETY: ctx.ipc_buf is the registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(ctx.procmgr_ep, &query, ctx.ipc_buf) }.ok()?;
    Some((reply.label, reply.word(0)))
}

/// The [`FailureLine`] of a restart with `recipe`: [`FailureLine::Carried`]
/// for the log sink's, [`FailureLine::Written`] for every other.
fn failure_line(recipe: Option<&RestartRecipe>) -> FailureLine
{
    if recipe.is_some_and(|r| r.log_sink)
    {
        FailureLine::Carried
    }
    else
    {
        FailureLine::Written
    }
}

/// Spawn a fresh instance of `svc` via procmgr from its recorded
/// `vfs_path` ([`create_from_file`]), with the recipe's create
/// flags, once svcmgr's `CSpace` has headroom for the restart
/// ([`crate::headroom::hold_for`]) and the queue its end is posted to is made
/// ([`make_end_queue`]); `CreateStep::Headroom` when either is refused, with no
/// process made. First after the create, procmgr takes the queue
/// ([`watch_end`]) and the entry its `end_queue`, which held none
/// ([`await_release`]): whatever step fails from there on, here or in the
/// caller, the next attempt waits for the destroyed child's teardown. The one
/// child it does not wait for is one whose queue procmgr refused. Then it
/// applies the per-service namespace policy recorded at registration via
/// `CONFIGURE_NAMESPACE`. On a failure after the create the child is
/// destroyed and its node handle released. The error is the cause of the
/// failure ([`create_from_file`]), a failure after the create its
/// `CreateStep::Start`. For the log sink's restart it writes no line of a
/// failed step of its own or of the create ([`FailureLine::Carried`]).
fn create_process(
    svc: &mut ServiceEntry,
    recipe: Option<&RestartRecipe>,
    ctx: &RestartCtx,
) -> Result<CreatedProcess, CreateCause>
{
    let started_ns = crate::now_ns();
    let failed = |step| CreateCause::since(step, started_ns, crate::now_ns());
    let lines = failure_line(recipe);
    if svc.vfs_path.is_empty()
    {
        if lines == FailureLine::Written
        {
            std::os::seraph::log!(warn: "restart {}: no vfs_path", svc.name_str());
        }
        return Err(failed(CreateStep::Prepare));
    }
    if !crate::headroom::hold_for(recipe.map_or(0, |r| r.seed.len()))
    {
        return Err(failed(CreateStep::Headroom));
    }
    let Some(end_queue) = make_end_queue()
    else
    {
        return Err(failed(CreateStep::Headroom));
    };
    // Replay argv/env from the stored recipe so the respawned child gets the
    // same startup surfaces first launch built. The blobs must outlive the
    // create call — `StartupBlobs` borrows them.
    let (argv_blob, argv_count) = recipe.map_or_else(|| (Vec::new(), 0), |r| build_blob(&r.argv));
    let (env_blob, env_count) = recipe.map_or_else(|| (Vec::new(), 0), |r| build_blob(&r.env));
    let blobs = StartupBlobs {
        argv: &argv_blob,
        argv_count,
        env: &env_blob,
        env_count,
    };
    let label_bits = recipe.map_or(0, |r| {
        procmgr_labels::create_sched_bits(r.priority, r.sched_max)
            | svcmgr_defs::create_flags(
                r.reserve,
                r.oom_stop,
                r.stop_source.is_some(),
                r.shutdown_actuator,
                r.private_image,
                r.session_creator,
            )
    });
    let created = create_from_file(
        svc.vfs_path.as_str(),
        blobs,
        label_bits,
        (ctx.procmgr_ep, ctx.bootstrap_ep, ctx.ipc_buf),
        lines,
    )
    .inspect_err(|_| delete_caps(&[end_queue]))?;
    if !watch_end(end_queue, created.process_handle, ctx.ipc_buf)
    {
        lines.restart_step_failed(svc.name_str(), "end queue bind");
        delete_caps(&[end_queue]);
        destroy_partial_child(created.process_handle, created.thread_cap, ctx.ipc_buf);
        delete_caps(&[created.node_handle, created.session_creator]);
        return Err(failed(CreateStep::Start));
    }
    svc.end_queue = end_queue;

    let cwd = recipe.and_then(|r| r.cwd.as_deref());
    let state = recipe.is_some_and(|r| r.state);
    let child = (created.process_handle, created.thread_cap);
    if !apply_namespace_policy(svc, (cwd, state), child, ctx, lines)
    {
        delete_caps(&[created.node_handle, created.session_creator]);
        return Err(failed(CreateStep::Start));
    }

    Ok(created)
}

/// Apply the namespace policy recorded on `svc` to a freshly-created
/// (suspended) child. Restart's namespace resolver: it walks svcmgr's own
/// `root_dir_cap` (universal after init's Phase-3 handover) to derive the
/// child's namespace cap and feeds it to [`configure_namespace_caps`],
/// which first launch reaches through `definitions::launch`'s own
/// `configure_namespace`.
///
/// * `NS_POLICY_NONE` → skip `CONFIGURE_NAMESPACE`; the child's
///   `system_root_cap` stays zero (`Unsupported` on absolute-path
///   fs ops in std).
/// * `NS_POLICY_UNIVERSAL` → `cap_copy` of svcmgr's own root with
///   `RIGHTS_EP_SEND`.
/// * `NS_POLICY_SUBTREE` → walk svcmgr's root for the stored
///   subtree path with the stored rights mask, hand the resulting
///   directory cap to the child.
///
/// `cwd` is the recipe's optional working-directory path, walked and
/// delivered alongside the namespace cap by [`configure_namespace_caps`]
/// so relative `std::fs` ops resolve identically across restarts. It is
/// `None` for `NS_POLICY_NONE` (the parser forbids `cwd` there). `state`
/// is the recipe's `state = yes`: the service's state directory is created,
/// when absent, before the namespace walk ([`ensure_state_dir`]); the parser
/// forbids it under `NS_POLICY_NONE`.
///
/// On any failure the partial child is destroyed and `false` is
/// returned (caller treats handle as no longer usable); `lines` says whether
/// the failure's line is written ([`FailureLine`]). `child` is the child's
/// process handle and thread cap.
pub(crate) fn apply_namespace_policy(
    svc: &ServiceEntry,
    (cwd, state): (Option<&str>, bool),
    (process_handle, thread_cap): (u64, u64),
    ctx: &RestartCtx,
    lines: FailureLine,
) -> bool
{
    let written = lines == FailureLine::Written;
    if svc.ns_policy_kind == ipc::svcmgr_labels::NS_POLICY_NONE
    {
        return true;
    }
    // Before the walk, which a subtree on the directory needs to find.
    if state && !ensure_state_dir(svc.name_str(), lines)
    {
        destroy_partial_child(process_handle, thread_cap, ctx.ipc_buf);
        return false;
    }

    let root_cap = std::os::seraph::root_dir_cap();
    if root_cap == 0
    {
        if written
        {
            std::os::seraph::log!(warn: "ns policy: no root_dir_cap for CONFIGURE_NAMESPACE");
        }
        destroy_partial_child(process_handle, thread_cap, ctx.ipc_buf);
        return false;
    }
    let Some(info) = std::os::seraph::try_startup_info()
    else
    {
        if written
        {
            std::os::seraph::log!(warn: "ns policy: no startup info for cap_copy");
        }
        destroy_partial_child(process_handle, thread_cap, ctx.ipc_buf);
        return false;
    };

    let ns_cap = match svc.ns_policy_kind
    {
        ipc::svcmgr_labels::NS_POLICY_UNIVERSAL =>
        {
            let Ok(c) = syscall::cap_copy(root_cap, info.self_cspace, syscall::RIGHTS_EP_SEND)
            else
            {
                if written
                {
                    std::os::seraph::log!(warn: "ns policy: cap_copy of root for child failed");
                }
                destroy_partial_child(process_handle, thread_cap, ctx.ipc_buf);
                return false;
            };
            c
        }
        ipc::svcmgr_labels::NS_POLICY_SUBTREE =>
        {
            let path_str = svc.ns_subtree_path.as_str();
            let rights = u64::from(svc.ns_subtree_rights);
            match crate::bounded_file::persisted(|| {
                std::os::seraph::namespace_lookup_dir(root_cap, path_str, rights)
            })
            {
                Ok(c) => c,
                Err(e) =>
                {
                    if written
                    {
                        std::os::seraph::log!(warn: "ns policy: subtree walk {path_str:?} failed: {e}");
                    }
                    destroy_partial_child(process_handle, thread_cap, ctx.ipc_buf);
                    return false;
                }
            }
        }
        _ =>
        {
            if written
            {
                std::os::seraph::log!(warn: "ns policy: unknown ns_policy_kind {}", svc.ns_policy_kind);
            }
            destroy_partial_child(process_handle, thread_cap, ctx.ipc_buf);
            return false;
        }
    };

    let subtree_rights = (svc.ns_policy_kind == ipc::svcmgr_labels::NS_POLICY_SUBTREE)
        .then_some(svc.ns_subtree_rights);
    configure_namespace_caps(
        ns_cap,
        cwd,
        cwd_rights(subtree_rights),
        root_cap,
        (process_handle, thread_cap),
        ctx,
        lines,
    )
}

/// Create the state directory of the service `name`
/// (`svcmgr_defs::state_dir`, under `/data/machine/state` on the root
/// partition) when it is absent, as its recipe's `state = yes` asks, before
/// the launch or restart walks the service's namespace. The directory is made
/// through svcmgr's own root, the universal root init hands over, whose
/// rights svcmgr already holds and copies to a `namespace = universal`
/// child; no other authority is used. Returns `false` when the directory
/// can be neither made nor found, the failure's line written as `lines`
/// says ([`FailureLine`]).
pub(crate) fn ensure_state_dir(name: &str, lines: FailureLine) -> bool
{
    let written = lines == FailureLine::Written;
    let Some(dir) = svcmgr_defs::state_dir(name)
    else
    {
        if written
        {
            std::os::seraph::log!(warn: "state dir of {name}: no memory for its path");
        }
        return false;
    };
    // Looked up before it is made: the filesystem takes a cluster for a new
    // directory before it finds the name taken, so on a full volume a create
    // alone fails for a directory that is there.
    // A create whose answer never came may have made it, which the next try
    // finds.
    let made = crate::bounded_file::persisted(|| match std::fs::metadata(&dir)
    {
        Ok(found) if found.is_dir() => Ok(()),
        Ok(_) => Err(std::io::Error::from(std::io::ErrorKind::NotADirectory)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => match std::fs::create_dir(&dir)
        {
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            outcome => outcome,
        },
        Err(e) => Err(e),
    });
    match made
    {
        Ok(()) => true,
        Err(e) =>
        {
            if written
            {
                std::os::seraph::log!(warn: "state dir {dir:?} not made: {e}");
            }
            false
        }
    }
}

/// Walk the optional `cwd` against `root_cap` requesting `cwd_rights`
/// ([`cwd_rights`] of the namespace shape), then deliver the namespace
/// cap (and the cwd cap, when present) to the suspended child via
/// `CONFIGURE_NAMESPACE`. Shared by the restart path
/// ([`apply_namespace_policy`]) and the launch path
/// ([`crate::definitions::launch`]) so both install cwd identically and
/// own the same cleanup. `ns_cap` is consumed (deleted) here regardless
/// of outcome — the kernel transfers it on the IPC. On any failure the
/// partial child (`child`, its process handle and thread cap) is destroyed
/// and `false` is returned, the failure's line written as `lines` says
/// ([`FailureLine`]).
pub(crate) fn configure_namespace_caps(
    ns_cap: u64,
    cwd: Option<&str>,
    cwd_rights: u32,
    root_cap: u64,
    (process_handle, thread_cap): (u64, u64),
    ctx: &RestartCtx,
    lines: FailureLine,
) -> bool
{
    let written = lines == FailureLine::Written;
    // cwd is walked from svcmgr's universal root; the `.svc` parser keeps a
    // subtree recipe's cwd inside the subtree, and `cwd_rights` keeps the cap
    // within the subtree's rights (service-definitions.md § cwd).
    let cwd_cap = if let Some(cwd_path) = cwd
    {
        match crate::bounded_file::persisted(|| {
            std::os::seraph::namespace_lookup_dir(root_cap, cwd_path, u64::from(cwd_rights))
        })
        {
            Ok(c) => c,
            Err(e) =>
            {
                if written
                {
                    std::os::seraph::log!(warn: "ns policy: cwd walk {cwd_path:?} failed: {e}");
                }
                let _ = syscall::cap_delete(ns_cap);
                destroy_partial_child(process_handle, thread_cap, ctx.ipc_buf);
                return false;
            }
        }
    }
    else
    {
        0
    };

    let mut builder = IpcMessage::builder(procmgr_labels::CONFIGURE_NAMESPACE).cap(ns_cap);
    if cwd_cap != 0
    {
        builder = builder.cap(cwd_cap);
    }
    let ns_msg = builder.build();
    // SAFETY: ctx.ipc_buf is the registered IPC buffer.
    let ns_reply = unsafe { ipc::ipc_call(process_handle, &ns_msg, ctx.ipc_buf) };
    // The kernel transferred the caps on the IPC regardless of the reply
    // label; release svcmgr's source slots unconditionally.
    let _ = syscall::cap_delete(ns_cap);
    if cwd_cap != 0
    {
        let _ = syscall::cap_delete(cwd_cap);
    }
    match ns_reply
    {
        Ok(r) if r.label == 0 => true,
        Ok(r) =>
        {
            if written
            {
                std::os::seraph::log!(warn: "ns policy: CONFIGURE_NAMESPACE returned {:#x}", r.label);
            }
            destroy_partial_child(process_handle, thread_cap, ctx.ipc_buf);
            false
        }
        Err(_) =>
        {
            if written
            {
                std::os::seraph::log!(warn: "ns policy: CONFIGURE_NAMESPACE call failed");
            }
            destroy_partial_child(process_handle, thread_cap, ctx.ipc_buf);
            false
        }
    }
}

/// Tear down a partially-created child: take it off the stop thread's board,
/// where a started one is, send `DESTROY_PROCESS` over its
/// badged handle and release procmgr-side cap slots. Called when a step
/// between procmgr's CREATE and START fails and the partial child must
/// be reaped before the supervision loop retries.
pub(crate) fn destroy_partial_child(process_handle: u64, thread_cap: u64, ipc_buf: *mut u64)
{
    crate::stop::withdraw(process_handle);
    let destroy_msg = IpcMessage::new(procmgr_labels::DESTROY_PROCESS);
    // SAFETY: ipc_buf is the registered IPC buffer.
    let _ = unsafe { ipc::ipc_call(process_handle, &destroy_msg, ipc_buf) };
    let _ = syscall::cap_delete(process_handle);
    let _ = syscall::cap_delete(thread_cap);
}

/// Bind both death observers of a new instance under `correlator`: one on its
/// main thread (`thread_cap`), and one on its address space, which procmgr
/// binds on svcmgr's behalf through `process_handle` ([`bind_fault_observer`]),
/// so the first terminal fault or process exit of any of its threads reaches
/// svcmgr. True when both are bound. Shared by the launch and restart paths,
/// which call it before `START_PROCESS`.
pub(crate) fn bind_death_observers(
    ctx: &RestartCtx,
    thread_cap: u64,
    process_handle: u64,
    correlator: u64,
) -> bool
{
    ctx.deaths.bind_thread(thread_cap, correlator).is_ok()
        && bind_fault_observer(&ctx.deaths, process_handle, correlator, ctx.ipc_buf)
}

/// A new queue for a process's end ([`watch_end`]), of the one entry an end is;
/// `None` when memmgr refuses its memory.
fn make_end_queue() -> Option<u64>
{
    std::os::seraph::object_slab_retype(std::os::seraph::event_queue_retype_bytes(1, 0), |slab| {
        syscall::event_queue_create(slab, 1).ok()
    })
}

/// [`watch_end`] with a queue of its own. `None`, the queue released, when it
/// cannot be made or procmgr does not take it.
pub(crate) fn observe_end(process_handle: u64, ipc_buf: *mut u64) -> Option<u64>
{
    let queue = make_end_queue()?;
    if !watch_end(queue, process_handle, ipc_buf)
    {
        let _ = syscall::cap_delete(queue);
        return None;
    }
    Some(queue)
}

/// Have procmgr post the end of the process `process_handle` names to `queue`
/// (`procmgr_labels::OBSERVE`), which a restart waits on ([`await_release`]).
/// False, the queue left to the caller, when procmgr does not take it.
fn watch_end(queue: u64, process_handle: u64, ipc_buf: *mut u64) -> bool
{
    syscall::cap_derive(queue, syscall::RIGHTS_EQ_POST).is_ok_and(|post| {
        let msg = IpcMessage::builder(procmgr_labels::OBSERVE)
            .word(0, 0)
            .cap(post)
            .build();
        // SAFETY: `ipc_buf` is svcmgr's registered IPC buffer.
        let reply = unsafe { ipc::ipc_call(process_handle, &msg, ipc_buf) };
        // The copy is gone whatever the outcome, as in [`bind_fault_observer`]:
        // a refused transfer leaves it here though the call is answered.
        let _ = syscall::cap_delete(post);
        reply.is_ok_and(|reply| reply.label == procmgr_errors::SUCCESS)
    })
}

/// The exit reason of a service the kernel shows dead in the caps svcmgr holds
/// on it, else `None`: its main thread's state through `thread_cap` and, when
/// `aspace_cap` is non-zero (memmgr and procmgr), its address space's retained
/// terminal end (`svcmgr_defs::death_caps::caps_death` decodes both). A zero
/// `thread_cap` is not read.
pub(crate) fn caps_death(thread_cap: u64, aspace_cap: u64) -> Option<u64>
{
    let thread_state = (thread_cap != 0)
        .then(|| syscall::cap_info(thread_cap, syscall_abi::CAP_INFO_THREAD_STATE));
    let aspace_end =
        (aspace_cap != 0).then(|| syscall::cap_info(aspace_cap, syscall_abi::CAP_INFO_ASPACE_END));
    svcmgr_defs::death_caps::caps_death(thread_state, aspace_end)
}

/// The exit reason of the process `process_handle` names when procmgr reports
/// it dead (`procmgr_labels::QUERY_PROCESS`), else `None`. procmgr answers
/// `EXITED` before it reaps the process, and for a while after, with the
/// address space's retained terminal end, else the main thread's reason,
/// read at its first `EXITED` answer, which fixes it for later answers and
/// the teardown, or else at the reap or destroy;
/// `UNKNOWN` (no entry) reads as `EXIT_KILLED`. A failed or refused call is
/// `None`. The caller holds procmgr alive, since the call blocks until procmgr
/// answers.
pub(crate) fn queried_death(process_handle: u64, ipc_buf: *mut u64) -> Option<u64>
{
    match query_process(process_handle, ipc_buf)?
    {
        (ipc::procmgr_process_state::EXITED, reason) => Some(reason),
        (ipc::procmgr_process_state::UNKNOWN, _) => Some(syscall_abi::EXIT_KILLED),
        _ => None,
    }
}

/// The exit reason to route the death post `posted` of the process
/// `process_handle` names with: procmgr's, from its `QUERY_PROCESS` answer,
/// as `ipc::procmgr_process_state::process_reason` chooses. The caller holds
/// procmgr alive, since the call blocks until procmgr answers.
pub(crate) fn process_reason(process_handle: u64, posted: u64, ipc_buf: *mut u64) -> u64
{
    ipc::procmgr_process_state::process_reason(query_process(process_handle, ipc_buf), posted)
}

/// procmgr's `QUERY_PROCESS` answer for `process_handle`: its state word
/// and its reason word; `None` for a failed or refused call.
fn query_process(process_handle: u64, ipc_buf: *mut u64) -> Option<(u64, u64)>
{
    let msg = IpcMessage::new(procmgr_labels::QUERY_PROCESS);
    // SAFETY: `ipc_buf` is svcmgr's registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(process_handle, &msg, ipc_buf) }.ok()?;
    (reply.label == procmgr_errors::SUCCESS).then(|| (reply.word(0), reply.word(1)))
}

/// Have procmgr bind one of svcmgr's death queues as a terminal-end death
/// observer, posting `correlator`, on the address space of the child
/// `process_handle` names (`procmgr_labels::BIND_DEATH_OBSERVER`), through a
/// `POST` copy of the queue the call transfers. The death set picks the queue
/// as for a thread bind: procmgr's `OUT_OF_MEMORY` reply (the queue has no free
/// observer node) moves the bind to another queue, or grows the set. True
/// when procmgr bound it; false, any copy released, when the copy cannot be
/// derived or the call fails or is refused (a child procmgr already tore down
/// among the causes).
pub(crate) fn bind_fault_observer(
    deaths: &death_set::DeathSet,
    process_handle: u64,
    correlator: u64,
    ipc_buf: *mut u64,
) -> bool
{
    deaths
        .bind_with(|queue| {
            let post = syscall::cap_derive(queue, syscall::RIGHTS_EQ_POST)?;
            let msg = IpcMessage::builder(procmgr_labels::BIND_DEATH_OBSERVER)
                .word(0, correlator)
                .cap(post)
                .build();
            // SAFETY: `ipc_buf` is svcmgr's registered IPC buffer.
            let reply = unsafe { ipc::ipc_call(process_handle, &msg, ipc_buf) };
            // The copy is gone whatever the outcome: one the call moved has
            // a stale handle, whose delete fails, and one a failed call or a
            // refused transfer left here is freed (docs/ipc-design.md
            // § Message Format). procmgr deletes the copy it received on
            // every reply.
            let _ = syscall::cap_delete(post);
            match reply
            {
                Ok(reply) if reply.label == procmgr_errors::SUCCESS => Ok(()),
                Ok(reply) if reply.label == procmgr_errors::OUT_OF_MEMORY =>
                {
                    Err(SyscallError::OutOfMemory as i64)
                }
                Ok(_) => Err(SyscallError::InvalidArgument as i64),
                Err(e) => Err(e),
            }
        })
        .is_ok()
}
