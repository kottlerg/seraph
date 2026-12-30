// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/src/spawn.rs

//! Driver process spawning with per-device capability delivery via bootstrap.
//!
//! Creates driver processes via procmgr, then serves the driver's bootstrap
//! over IPC to deliver its per-device capability set: the bound record's
//! resource list ([`driver_binding::resources`]), for every driver the IOMMU
//! driver included. log + procmgr caps arrive via `ProcessInfo` and are not
//! part of this protocol.

use std::os::seraph::process::ArgvEnvCap;
use std::time::{Duration, Instant};

use driver_binding::resources::{
    END_SLOTS, Endpoints, IommuUnit, MAX_IOMMU_UNITS, Resource, Round,
};
use ipc::bootstrap::{ROUNDS_BOUND_MS, RoundEnd, ServeFailure};
use ipc::{IpcMessage, procmgr_errors, procmgr_labels};

/// The image a driver is created from (`procmgr_labels::CREATE_PROCESS`): a
/// Memory cap devmgr derived for this one create, on a boot module it holds,
/// on its own copy of the IOMMU driver's module, or on the run procmgr read a
/// drivers-directory file into and verified (`decls::VerifiedImage`); the
/// object's exact size in bytes; and the name procmgr verifies its signature
/// under, a module's bundle entry name or a file's install path. The create
/// call transfers the cap to procmgr, which deletes it on success and
/// failure; on any failure before that transfer, [`spawn_bound_driver`]
/// deletes it on the caller's behalf: a retained boot-module cap is a live
/// derivation child of init's donated pool-run source and pins that run
/// unsplittable.
#[derive(Clone, Copy)]
pub struct CreateSource<'a>
{
    pub cap: u64,
    pub size: u64,
    pub name: &'a [u8],
}

/// RAII guard for a boot-module Memory cap not yet consumed by a successful
/// `CREATE_PROCESS`. While armed, `Drop` `cap_delete`s the slot.
///
/// A retained module cap is a live `cap_derive` child of init's donated
/// pool-run source, so leaving it held pins that run unsplittable (a later
/// demand fault landing on it is then wrongly killed). Guarding it releases the
/// cap on every not-consumed exit — a skipped spawn (e.g. headless framebuffer,
/// absent virtio device) or any failure before `CREATE_PROCESS` moves the cap
/// to procmgr. Call [`disarm`](Self::disarm) once an inner spawn step has taken
/// over the cap's lifecycle, so the cap is not deleted twice. Once the
/// `CREATE_PROCESS` `ipc_call` returns, the guard is dropped: a cap the call
/// moved has a stale handle, whose delete fails on the slot's generation even
/// when the slot holds another cap by then, and one a failed call or a refused
/// transfer left devmgr's is freed (docs/ipc-design.md § Message Format).
pub struct ModuleCapGuard(u64);

impl ModuleCapGuard
{
    /// Arm a guard over `slot` (0 = nothing to guard).
    pub fn new(slot: u64) -> Self
    {
        Self(slot)
    }

    /// Disarm: the cap's ownership has moved on; do not delete on drop.
    pub fn disarm(&mut self)
    {
        self.0 = 0;
    }
}

impl Drop for ModuleCapGuard
{
    fn drop(&mut self)
    {
        if self.0 != 0
        {
            let _ = syscall::cap_delete(self.0);
        }
    }
}

/// RAII guard for a child created via `CREATE_PROCESS` whose bootstrap has not
/// yet reached its final `done` round. `Drop` releases the caller-side
/// `thread_cap` slot delivered in the `CREATE_PROCESS` reply, the
/// `process_handle` slot unless [`keep_held`](Self::keep_held) took it, and
/// the `release_token` slot (a
/// `CREATE_DMA_HOLD` child's) unless [`keep_held`](Self::keep_held) took it.
/// While still armed, `Drop` additionally sends `DESTROY_PROCESS` over the
/// badged `process_handle` first ([`destroy_child`]), so procmgr reaps the
/// orphan (thread, cspace, aspace torn down; pages returned to memmgr) instead
/// of leaving it hung in `request_round`.
struct ChildGuard
{
    process_handle: u64,
    thread_cap: u64,
    release_token: u64,
    ipc_buf: *mut u64,
    destroy: bool,
}

impl ChildGuard
{
    /// Arm a guard over a freshly-created child's reply caps; `release_token`
    /// is 0 for a child created without `CREATE_DMA_HOLD`.
    fn new(process_handle: u64, thread_cap: u64, release_token: u64, ipc_buf: *mut u64) -> Self
    {
        Self {
            process_handle,
            thread_cap,
            release_token,
            ipc_buf,
            destroy: true,
        }
    }

    /// The child was started: keep it alive and hand its process handle and
    /// its release token (0 for a child without a hold) to the caller, which
    /// keeps the handle at least until the driver's settle batch settles (to
    /// destroy a driver that never reports ready) or withdraws the started
    /// driver at once when its bootstrap failed, and releases the hold once
    /// the device is confirmed stopped, or deletes the token to keep the
    /// hold for the boot. `Drop` still frees the thread cap.
    fn keep_held(mut self) -> HeldChild
    {
        self.destroy = false;
        HeldChild {
            process_handle: core::mem::take(&mut self.process_handle),
            release_token: core::mem::take(&mut self.release_token),
        }
    }
}

impl Drop for ChildGuard
{
    fn drop(&mut self)
    {
        if self.destroy
        {
            destroy_child(self.process_handle, self.ipc_buf);
        }
        else if self.process_handle != 0
        {
            let _ = syscall::cap_delete(self.process_handle);
        }
        if self.thread_cap != 0
        {
            let _ = syscall::cap_delete(self.thread_cap);
        }
        if self.release_token != 0
        {
            let _ = syscall::cap_delete(self.release_token);
        }
    }
}

/// The two procmgr caps devmgr keeps for a started `CREATE_DMA_HOLD` driver:
/// its badged process handle, and its release token, the third cap of the
/// create reply, on which alone procmgr serves `RELEASE_HOLD`
/// (`services/procmgr/docs/ipc-interface.md` § Label 3), so no copy of the
/// driver's own procmgr cap can release its memory early.
#[derive(Clone, Copy)]
pub struct HeldChild
{
    /// devmgr's slot of the child's badged process handle.
    pub process_handle: u64,
    /// devmgr's slot of the child's release token, the only cap procmgr
    /// serves `RELEASE_HOLD` on.
    pub release_token: u64,
}

/// Destroy a child through its badged `process_handle` (`DESTROY_PROCESS`:
/// procmgr tears down its thread, `CSpace`, and address space, which drops
/// every capability it holds and returns its pages, unless the child was
/// created with `CREATE_DMA_HOLD` and started, whose pages procmgr then holds
/// until a `RELEASE_HOLD` this function never sends) and release the handle.
/// A child that has already died is a no-op for procmgr.
pub fn destroy_child(process_handle: u64, ipc_buf: *mut u64)
{
    send_destroy(process_handle, ipc_buf);
    let _ = syscall::cap_delete(process_handle);
}

/// Destroy a held child as [`destroy_child`] does and delete its release
/// token without sending the release: its device is not confirmed stopped,
/// so procmgr keeps its pages held for the rest of the boot.
pub fn destroy_held(child: HeldChild, ipc_buf: *mut u64)
{
    destroy_child(child.process_handle, ipc_buf);
    let _ = syscall::cap_delete(child.release_token);
}

/// Destroy a `CREATE_DMA_HOLD` child as [`destroy_child`] does, then release
/// its held pages ([`release_held`]), and release both caps. Called only once
/// the child's device can no longer reach them. Returns whether procmgr took
/// the release.
pub fn destroy_and_release(child: HeldChild, ipc_buf: *mut u64) -> bool
{
    send_destroy(child.process_handle, ipc_buf);
    let released = release_held(child.release_token, ipc_buf);
    let _ = syscall::cap_delete(child.process_handle);
    let _ = syscall::cap_delete(child.release_token);
    released
}

/// Release the held pages of a `CREATE_DMA_HOLD` child to memmgr
/// (`RELEASE_HOLD` on its release token), keeping the token. Called only
/// after [`send_destroy`], and once the child's device can no longer reach
/// the pages: procmgr takes the release from the destroy's reply on, whether
/// or not it has torn the child down (services/procmgr/README.md § Process
/// Ends), and memmgr has the pages back once it has. Returns whether procmgr
/// took the release; `false` is logged.
pub fn release_held(release_token: u64, ipc_buf: *mut u64) -> bool
{
    let release_msg = IpcMessage::new(procmgr_labels::RELEASE_HOLD);
    // SAFETY: ipc_buf is the registered IPC buffer.
    let released = unsafe { ipc::ipc_call(release_token, &release_msg, ipc_buf) };
    let released = matches!(released, Ok(r) if r.label == 0);
    if !released
    {
        std::os::seraph::log!(warn: "driver memory hold not released");
    }
    released
}

/// Send `DESTROY_PROCESS` on `process_handle`, keeping the handle. procmgr
/// replies success whatever the child's state, and no thread of the child
/// runs from the reply on (`services/procmgr/docs/ipc-interface.md` § Label
/// 8); a call that failed is logged.
pub fn send_destroy(process_handle: u64, ipc_buf: *mut u64)
{
    let destroy_msg = IpcMessage::new(procmgr_labels::DESTROY_PROCESS);
    // SAFETY: ipc_buf is the registered IPC buffer.
    if let Err(e) = unsafe { ipc::ipc_call(process_handle, &destroy_msg, ipc_buf) }
    {
        std::os::seraph::log!(warn: "driver not destroyed: {}", e);
    }
}

/// procmgr's `QUERY_PROCESS` answer for the child `process_handle` names:
/// its state word and its reason word
/// (`ipc::procmgr_process_state`); `None` for a failed or refused call.
pub fn query_process(process_handle: u64, ipc_buf: *mut u64) -> Option<(u64, u64)>
{
    let msg = IpcMessage::new(procmgr_labels::QUERY_PROCESS);
    // SAFETY: every caller passes devmgr's registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(process_handle, &msg, ipc_buf) }.ok()?;
    (reply.label == ipc::procmgr_errors::SUCCESS).then(|| (reply.word(0), reply.word(1)))
}

/// Have procmgr bind `eq` as a terminal-end death observer on the address
/// space of the child `process_handle` names, with `correlator`
/// (`procmgr_labels::BIND_DEATH_OBSERVER`), through a `POST` copy of `eq`
/// that the call transfers.
///
/// # Errors
/// `OutOfMemory` when procmgr refused the bind for want of a free node in
/// `eq`'s pool (`procmgr_errors::OUT_OF_MEMORY`), which a death set takes
/// as a reason to try another queue; `InvalidState` when the copy cannot
/// be derived (a `SYS_CAP_DERIVE` `OutOfMemory` is devmgr's own `CSpace`
/// running out, not the queue, so it must not move the bind on), when the
/// call fails, or when procmgr refuses the bind otherwise (the child torn
/// down already among the causes). The copy is released whatever the
/// outcome.
fn bind_fault_observer(
    process_handle: u64,
    eq: u64,
    correlator: u64,
    ipc_buf: *mut u64,
) -> Result<(), i64>
{
    let post = syscall::cap_derive(eq, syscall::RIGHTS_EQ_POST)
        .map_err(|_| syscall_abi::SyscallError::InvalidState as i64)?;
    let msg = IpcMessage::builder(procmgr_labels::BIND_DEATH_OBSERVER)
        .word(0, correlator)
        .cap(post)
        .build();
    // SAFETY: every caller passes devmgr's registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(process_handle, &msg, ipc_buf) };
    // The copy is gone whatever the outcome: one the call moved has a stale
    // handle, whose delete fails, and one a failed call or a refused
    // transfer left here is freed (docs/ipc-design.md § Message Format).
    let _ = syscall::cap_delete(post);
    match reply
    {
        Ok(reply) if reply.label == 0 => Ok(()),
        Ok(reply) if reply.label == ipc::procmgr_errors::OUT_OF_MEMORY =>
        {
            Err(syscall_abi::SyscallError::OutOfMemory as i64)
        }
        Ok(_) | Err(_) => Err(syscall_abi::SyscallError::InvalidState as i64),
    }
}

/// The argv and env a driver is created with: its create `name` (its bundle
/// entry name or install path) as its one argument, under which procmgr lists
/// it to a debugger (`procmgr_labels::LIST_PROCESSES`); and devmgr's own
/// level, which every driver inherits
/// (`std::os::seraph::log::inherited_level_entry`), as its one env entry,
/// none while devmgr logs at info. `None`, after a warning, when the cap
/// cannot be built; the driver then is listed with no name and logs at info.
fn driver_argv_env(name: &[u8]) -> Option<ArgvEnvCap>
{
    let mut args = name.to_vec();
    args.push(0);
    let entry = std::os::seraph::log::inherited_level_entry();
    let (env, env_count) = entry.as_deref().map_or((&[][..], 0), |entry| (entry, 1));
    match ArgvEnvCap::new(&args, 1, env, env_count)
    {
        Ok(argv_env) => argv_env,
        Err(e) =>
        {
            std::os::seraph::log!(warn: "driver spawn: argv and env not built, err={e}");
            None
        }
    }
}

/// The priority level a driver granted `tier` is created at
/// ([`BoundSpawnConfig::priority`]).
pub fn tier_priority(tier: driver_binding::decl::Tier) -> u8
{
    match tier
    {
        driver_binding::decl::Tier::Boot => ipc::sched_policy::BOOT_DRIVER_PRIORITY,
        driver_binding::decl::Tier::Auxiliary => ipc::sched_policy::AUX_DRIVER_PRIORITY,
    }
}

/// The most resources one bound driver is delivered: every range of a PCI
/// function's BARs (`driver_binding::resources::MAX_PCI_RANGES`) and either
/// its wired line or the most message-signaled vectors a declaration
/// requests, one `Interrupt` resource each.
pub const MAX_BOUND_RESOURCES: usize =
    driver_binding::resources::MAX_PCI_RANGES + driver_binding::decl::MAX_MSI_VECTORS as usize;

/// What devmgr needs to start a driver it has bound to a device and deliver
/// it the device's resource list (docs/driver-binding.md § Binding).
pub struct BoundSpawnConfig<'a>
{
    pub procmgr_ep: u64,
    pub bootstrap_ep: u64,
    /// ELF source for the child ([`CreateSource`]), its cap consumed by the
    /// spawn.
    pub source: CreateSource<'a>,
    /// The device's resources, each with the cap devmgr keeps for it, from
    /// which the driver's copy is derived; at most [`MAX_BOUND_RESOURCES`].
    pub resources: &'a [Resource],
    /// The remapping units of an IOMMU record, each with the index in
    /// `resources` of the first resource of its group: its unit round is
    /// served before that resource's round, or before the end round for an
    /// index of `resources.len()`, carrying a copy of the unit's anchor,
    /// which devmgr keeps. At most `MAX_IOMMU_UNITS`, the indices in order;
    /// empty for every record but the IOMMU record.
    pub units: &'a [(usize, IommuUnit)],
    /// devmgr's copy of the device's DMA capability
    /// ([`crate::dma::DmaGrant::cap`]) for a DMA declaration; `None` for a
    /// driver given no DMA capability.
    pub dma_cap: Option<u64>,
    /// Whether the driver is created `CREATE_PINNED` and `CREATE_DMA_HOLD`:
    /// its device performs DMA into its memory (a DMA declaration given a
    /// DMA capability, or the IOMMU driver, whose units walk its table
    /// pages).
    pub held: bool,
    /// Whether the driver is created `CREATE_PHYS_ACCESS`
    /// (`firmware::binding::Grants::phys_access`).
    pub phys_access: bool,
    /// Whether the driver is created `CREATE_RESERVE`, inside memmgr's system
    /// reserve (`firmware::binding::Grants::reserve`); procmgr honours it
    /// because devmgr's own budget node is a reserve node.
    pub reserve: bool,
    pub service_ep: u64,
    /// The endpoint a kept driver takes devmgr's power requests on
    /// (`driver_binding::resources::SLOT_CONTROL`), of which it is given a
    /// copy; 0 for a driver whose declaration is not `kept`.
    pub control_ep: u64,
    /// Endpoint the driver's devmgr query cap is a `device_badge`-badged
    /// SEND on: the private driver endpoint of the driver's settle batch
    /// ([`crate::settle::SettleBatch::driver_ep`]).
    pub query_ep: u64,
    /// The watch the driver's death observers are bound on, with
    /// `device_badge` as the correlator: devmgr's driver death queues
    /// ([`crate::settle::DriverWatch`]).
    pub watch: &'a crate::settle::DriverWatch,
    /// A second event queue the driver's death observers post to, with the
    /// same correlator, for a driver whose death a devmgr thread other than
    /// the control thread must see at once: the IOMMU death watch's
    /// (`crate::iommu`). `None` for every other driver.
    pub watch_eq: Option<u64>,
    pub device_badge: u64,
    /// Priority level the driver is created at; its band ceiling equals
    /// its level (a driver never spawns further processes). Rides the
    /// create label's scheduling fields; must not exceed devmgr's own band
    /// ceiling (`sched_policy::DEVMGR_BAND_MAX`) or procmgr rejects the
    /// spawn.
    pub priority: u8,
}

/// How a driver spawn ended ([`spawn_bound_driver`]).
pub enum DriverSpawn
{
    /// The driver completed its bootstrap: what the caller keeps of it.
    Bootstrapped(HeldChild),
    /// The driver was started but its bootstrap failed after it, so it may
    /// hold the device's caps: what the caller keeps of it, through which it
    /// withdraws the driver from the device and destroys it as a live
    /// driver.
    Unbootstrapped(HeldChild),
    /// procmgr refused the create with this reply label: it created
    /// nothing. The caller retries a refusal a later create can outlive
    /// (`firmware::restart::create_retryable`).
    Refused(u64),
    /// The spawn failed before the driver started, other than by a refusal
    /// of the create; the child, if created, is torn down and its pages
    /// returned.
    Failed,
}

impl DriverSpawn
{
    /// procmgr's reply label for a [`DriverSpawn::Refused`] create; `None`
    /// for any other outcome.
    #[must_use]
    pub fn refusal(&self) -> Option<u64>
    {
        match *self
        {
            Self::Refused(label) => Some(label),
            Self::Bootstrapped(_) | Self::Unbootstrapped(_) | Self::Failed => None,
        }
    }
}

/// Delete every cap in `caps` that is not 0.
fn delete_all(caps: &[u64])
{
    for &cap in caps.iter().filter(|&&c| c != 0)
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// The resource round of `resource` carrying `copy`, the driver's copy of
/// its cap.
fn resource_round(resource: &Resource, copy: u64) -> Option<Round>
{
    match *resource
    {
        Resource::Mmio {
            bar,
            phys,
            bytes,
            offset,
            ..
        } => Some(Round::mmio_at(copy, bar, phys, bytes, offset)),
        Resource::IoPort { base, count, .. } => Some(Round::io_port(copy, base, count)),
        Resource::Interrupt {
            kind, vector, mode, ..
        } => Round::interrupts(kind, vector, mode, &[copy]),
    }
}

/// Serve `round` of a resource list on `bootstrap_ep` to the child whose
/// bootstrap badge is `child_badge` and whose main thread `thread_cap`
/// names; false, logged, when it could not be encoded (`None`) or served, or
/// the child died or `deadline` passed before the round reached it.
///
/// The wait for the child's request is watched
/// (`ipc::bootstrap::serve_round_until`): every
/// `ipc::bootstrap::WATCH_POLL_MS` devmgr reads the child's main thread
/// through `thread_cap`, then the clock, so neither a driver that dies after
/// its start and before a request nor a live one that sends none holds the
/// devmgr thread that binds it for good. A `deadline` of `None`, a time the
/// clock cannot name, reads as passed.
fn serve_list_round(
    bootstrap_ep: u64,
    child_badge: u64,
    thread_cap: u64,
    deadline: Option<Instant>,
    ipc_buf: *mut u64,
    round: Option<Round>,
) -> bool
{
    let Some(round) = round
    else
    {
        std::os::seraph::log!(warn: "driver resource round not encodable");
        return false;
    };
    // SAFETY: every caller passes devmgr's registered IPC buffer.
    let served = unsafe {
        ipc::bootstrap::serve_round_until(
            bootstrap_ep,
            child_badge,
            ipc_buf,
            round.done(),
            round.caps(),
            round.data(),
            ipc::bootstrap::WATCH_POLL_MS,
            || ipc::bootstrap::thread_cap_death(thread_cap),
            || deadline.is_none_or(|at| Instant::now() >= at).then_some(()),
        )
    };
    match served
    {
        Ok(()) => true,
        Err(RoundEnd::Stopped(())) =>
        {
            std::os::seraph::log!(
                warn: "driver hung in bootstrap, after={} ms",
                ROUNDS_BOUND_MS
            );
            false
        }
        Err(RoundEnd::Failed(ServeFailure::ChildDied(reason))) =>
        {
            std::os::seraph::log!(
                warn: "driver died in bootstrap, exit reason {reason:#x}"
            );
            false
        }
        Err(RoundEnd::Failed(ServeFailure::Refused)) =>
        {
            std::os::seraph::log!(warn: "driver bootstrap round failed");
            false
        }
    }
}

/// Start a driver devmgr has bound to a device record and deliver it the
/// record's resource list ([`driver_binding::resources`]): one non-terminal
/// round per resource, in `config.resources`' order, each carrying a copy of
/// its cap, with each IOMMU unit's round before the first resource of its
/// group, then the terminal round carrying the service endpoint, the devmgr
/// query cap (a SEND on `query_ep` badged `device_badge`, through which the
/// driver fetches its device info and reports ready), and, for a DMA
/// declaration, the DMA capability. Once the end round is served it binds
/// two death observers on `watch`, and two to `watch_eq` when given, each
/// with correlator `device_badge`, so devmgr sees the driver's death, before
/// it reports ready or after it is served: one on the driver's main thread,
/// which an exit or a fault of that thread posts, and one on its address
/// space, bound by procmgr (`procmgr_labels::BIND_DEATH_OBSERVER`), which the
/// first terminal end of any of its threads posts. procmgr's teardown of the
/// driver after a fault or exit of another thread stops the main thread with
/// no post, so the address-space observer is the only one that sees that
/// death; a fault or exit of the main thread that is the driver's first
/// terminal end posts to both.
///
/// A `held` driver is created `CREATE_PINNED`, since its device may write
/// its memory before a demand fault could back it, and `CREATE_DMA_HOLD`,
/// since it may write it after the driver dies until devmgr has stopped its
/// DMA; procmgr then holds its pages after it is torn down until devmgr
/// releases them on its release token ([`release_held`]). Any other
/// driver is created demand-paged, with no hold and no release token. A
/// `phys_access` driver is created `CREATE_PHYS_ACCESS`, and a `reserve` one
/// `CREATE_RESERVE`.
///
/// Returns [`DriverSpawn::Bootstrapped`] with the child's badged process
/// handle and release token (0 without a hold) ([`HeldChild`]), which the
/// caller keeps to withdraw the driver through;
/// [`DriverSpawn::Unbootstrapped`] with them when a round or the death
/// observer's bind failed after the start, the driver's death before one of
/// its requests and a list not served whole within
/// `ipc::bootstrap::ROUNDS_BOUND_MS` of the start among the round failures
/// ([`serve_list_round`]);
/// [`DriverSpawn::Refused`] with procmgr's reply label when it refused the
/// create; and [`DriverSpawn::Failed`], the child torn down, on any other
/// failure before the start.
#[expect(
    clippy::too_many_lines,
    reason = "one spawn transaction: derive the per-child caps, create and start the child, and \
              serve its rounds against one shared IPC buffer; every derived slot must be released \
              on a partial failure, and the linear presentation matches the bootstrap protocol \
              one-to-one"
)]
#[expect(
    clippy::large_stack_frames,
    reason = "the `derived` cap array (76 `u64`s, 608 B), the `create_msg`, `reply` and \
              `start_msg` `IpcMessage`s (568 B each) and the create builder's copy, and the \
              resource-list rounds (`Round`, 568 B \
              each, each built just before it is served) and their messages (568 B each); on the \
              32 KiB main-thread stack of devmgr"
)]
pub fn spawn_bound_driver(config: &BoundSpawnConfig, ipc_buf: *mut u64) -> DriverSpawn
{
    let held = crate::headroom::hold();
    // Release the source ELF cap on every exit before the create call, and
    // once the call returns: a cap the call moved has a stale handle, whose
    // delete fails.
    let source_guard = ModuleCapGuard::new(config.source.cap);
    if !held
    {
        std::os::seraph::log!(warn: "driver spawn: CSpace short of its headroom");
        return DriverSpawn::Failed;
    }

    if config.resources.len() > MAX_BOUND_RESOURCES
    {
        std::os::seraph::log!(warn: "driver spawn: more than {} resources", MAX_BOUND_RESOURCES);
        return DriverSpawn::Failed;
    }
    // Each unit's round goes before the first resource of its group, so the
    // driver numbers the units in this order only when their groups are.
    let units_ordered = config
        .units
        .windows(2)
        .all(|pair| matches!(pair, [(a, _), (b, _)] if a <= b));
    if config.units.len() > MAX_IOMMU_UNITS
        || !units_ordered
        || config
            .units
            .last()
            .is_some_and(|(at, _)| *at > config.resources.len())
    {
        std::os::seraph::log!(warn: "driver spawn: IOMMU units out of order or past their bound");
        return DriverSpawn::Failed;
    }
    let Some(child_badge) = ipc::bootstrap::draw_child_badge()
    else
    {
        std::os::seraph::log!(warn: "driver spawn: entropy draw failed");
        return DriverSpawn::Failed;
    };
    let Ok(badged_creator) =
        syscall::cap_derive_badge(config.bootstrap_ep, syscall::RIGHTS_EP_SEND, child_badge)
    else
    {
        std::os::seraph::log!(warn: "driver spawn: badged creator derivation failed");
        return DriverSpawn::Failed;
    };

    let held = config.held;
    let mut flags = 0;
    if held
    {
        flags |= procmgr_labels::CREATE_PINNED | procmgr_labels::CREATE_DMA_HOLD;
    }
    if config.phys_access
    {
        flags |= procmgr_labels::CREATE_PHYS_ACCESS;
    }
    if config.reserve
    {
        flags |= procmgr_labels::CREATE_RESERVE;
    }
    let sched_bits = procmgr_labels::create_sched_bits(config.priority, config.priority);
    // Caps: [source, creator, argv_env?]. Data word 0 is the object's size,
    // the argv/env header (when present) follows at
    // `procmgr_labels::CREATE_FIRST_WORD`, and the name block follows the
    // header (`procmgr_labels::with_create_name`).
    let CreateSource {
        cap: source_cap,
        size,
        name,
    } = config.source;
    let argv_env = driver_argv_env(name);
    if argv_env.is_some()
    {
        flags |= procmgr_labels::CREATE_ARGV_ENV;
    }
    let label = procmgr_labels::CREATE_PROCESS | flags | sched_bits;
    let builder = IpcMessage::builder(label)
        .word(0, size)
        .cap(source_cap)
        .cap(badged_creator);
    let builder = match &argv_env
    {
        Some(env) => builder
            .words(procmgr_labels::CREATE_FIRST_WORD, &env.header_words())
            .cap(env.cap()),
        None => builder,
    };
    let Some(builder) = procmgr_labels::with_create_name(builder, label, name)
    else
    {
        std::os::seraph::log!(warn: "driver spawn: name not sendable");
        let _ = syscall::cap_delete(badged_creator);
        return DriverSpawn::Failed;
    };
    let create_msg = builder.build();
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(config.procmgr_ep, &create_msg, ipc_buf) };
    // procmgr has copied the env by now, or refused the request.
    if let Some(env) = argv_env
    {
        env.settle(reply.as_ref().map_or(0, |r| r.label));
    }
    // Neither the source nor the badged creator stays devmgr's, whatever the
    // outcome: a cap the call moved has a stale handle, whose delete fails,
    // and one a failed call or a refused transfer left here is freed
    // (docs/ipc-design.md § Message Format).
    let _ = syscall::cap_delete(badged_creator);
    drop(source_guard);
    // A failed call is no refusal, and is never retried: the call can end
    // after procmgr acted on it (a stop of devmgr's thread interrupting it),
    // so devmgr cannot tell whether a child was created, and a retry could
    // create a second one.
    let Ok(reply) = reply
    else
    {
        std::os::seraph::log!(warn: "driver create call failed");
        return DriverSpawn::Failed;
    };
    if reply.label == procmgr_errors::SIGNATURE_REFUSED
    {
        std::os::seraph::log!(
            warn: "{}: not started, signature refused",
            core::str::from_utf8(name).unwrap_or("driver")
        );
        return DriverSpawn::Refused(reply.label);
    }
    if reply.label != 0
    {
        std::os::seraph::log!(warn: "driver create failed, err={}", reply.label);
        return DriverSpawn::Refused(reply.label);
    }

    // [process handle, thread], and the release token of a held child.
    let reply_caps = reply.caps();
    let (process_handle, thread_cap, release_token) = match (held, reply_caps)
    {
        (true, &[p, t, r]) => (p, t, r),
        (false, &[p, t]) => (p, t, 0),
        _ =>
        {
            std::os::seraph::log!(warn: "driver create reply carries the wrong caps");
            delete_all(reply_caps);
            return DriverSpawn::Failed;
        }
    };
    // Tear down the child (and free its reply-cap slots) on any failure
    // before the end round completes; disarmed on success.
    let child_guard = ChildGuard::new(process_handle, thread_cap, release_token, ipc_buf);

    // Derive every per-child cap. Deleting a slot a served round already
    // transferred is a no-op, so `derived` is released whole on any later
    // failure.
    let mut derived = [0u64; MAX_BOUND_RESOURCES + END_SLOTS];
    for (slot, resource) in derived.iter_mut().zip(config.resources)
    {
        // A driver's Interrupt cap binds and acknowledges its source and no
        // more: the authority to mint message-signaled targets
        // (`RIGHTS_IRQ_MINT`) stays with devmgr.
        let rights = match resource
        {
            Resource::Interrupt { .. } => syscall::RIGHTS_IRQ_NOTIFY,
            Resource::Mmio { .. } | Resource::IoPort { .. } => syscall::RIGHTS_ALL,
        };
        let Ok(copy) = syscall::cap_derive(resource.cap(), rights)
        else
        {
            std::os::seraph::log!(warn: "driver resource cap derivation failed");
            delete_all(&derived);
            return DriverSpawn::Failed;
        };
        *slot = copy;
    }
    // The end slots follow the resource slots. The check at entry bounds the
    // resources by `MAX_BOUND_RESOURCES`, so every end slot is in `derived`.
    let count = config.resources.len();
    let Ok(service_copy) = syscall::cap_derive(config.service_ep, syscall::RIGHTS_ALL)
    else
    {
        std::os::seraph::log!(warn: "driver service endpoint derivation failed");
        delete_all(&derived);
        return DriverSpawn::Failed;
    };
    if let Some(slot) = derived.get_mut(count)
    {
        *slot = service_copy;
    }
    let Ok(query_copy) = syscall::cap_derive_badge(
        config.query_ep,
        syscall::RIGHTS_EP_SEND,
        config.device_badge,
    )
    else
    {
        std::os::seraph::log!(warn: "driver devmgr query cap derivation failed");
        delete_all(&derived);
        return DriverSpawn::Failed;
    };
    if let Some(slot) = derived.get_mut(count.saturating_add(1))
    {
        *slot = query_copy;
    }
    let dma_copy = match config.dma_cap
    {
        Some(dma) =>
        {
            let Ok(copy) = syscall::cap_derive(dma, syscall::RIGHTS_EP_SEND_GRANT)
            else
            {
                std::os::seraph::log!(warn: "driver DMA cap derivation failed");
                delete_all(&derived);
                return DriverSpawn::Failed;
            };
            copy
        }
        None => 0,
    };
    if let Some(slot) = derived.get_mut(count.saturating_add(2))
    {
        *slot = dma_copy;
    }
    let control_copy = match config.control_ep
    {
        0 => 0,
        control =>
        {
            let Ok(copy) = syscall::cap_derive(control, syscall::RIGHTS_EP_RECEIVE)
            else
            {
                std::os::seraph::log!(warn: "driver control endpoint derivation failed");
                delete_all(&derived);
                return DriverSpawn::Failed;
            };
            copy
        }
    };
    if let Some(slot) = derived.get_mut(count.saturating_add(3))
    {
        *slot = control_copy;
    }

    let start_msg = IpcMessage::new(procmgr_labels::START_PROCESS);
    // SAFETY: ipc_buf is the registered IPC buffer.
    let start_ok = matches!(
        unsafe { ipc::ipc_call(process_handle, &start_msg, ipc_buf) },
        Ok(r) if r.label == 0
    );
    if !start_ok
    {
        std::os::seraph::log!(warn: "driver START_PROCESS failed");
        delete_all(&derived);
        return DriverSpawn::Failed;
    }

    // The resource rounds, each unit's round before the first resource of
    // its group, then the end round, each built just before it is served.
    // One deadline ends them all, so a driver that asks for each late gains no
    // more time than one that asks for none.
    let deadline = Instant::now().checked_add(Duration::from_millis(ROUNDS_BOUND_MS));
    let serve = |round| {
        serve_list_round(
            config.bootstrap_ep,
            child_badge,
            thread_cap,
            deadline,
            ipc_buf,
            round,
        )
    };
    let served = 'rounds: {
        for at in 0..=count
        {
            for (_, unit) in config.units.iter().filter(|(first, _)| *first == at)
            {
                // devmgr keeps each unit's anchor for the boot; the driver
                // is given a copy.
                let Ok(anchor) = syscall::cap_derive(unit.anchor, syscall::RIGHTS_ALL)
                else
                {
                    std::os::seraph::log!(warn: "IOMMU unit anchor derivation failed");
                    break 'rounds false;
                };
                if !serve(Round::iommu_unit_carrying(unit, anchor))
                {
                    let _ = syscall::cap_delete(anchor);
                    break 'rounds false;
                }
            }
            if let Some((resource, &copy)) = config.resources.get(at).zip(derived.get(at))
                && !serve(resource_round(resource, copy))
            {
                break 'rounds false;
            }
        }
        serve(Some(Round::end(&Endpoints {
            service: service_copy,
            devmgr_query: query_copy,
            dma: dma_copy,
            control: control_copy,
        })))
    };
    if !served
    {
        delete_all(&derived);
        return DriverSpawn::Unbootstrapped(child_guard.keep_held());
    }

    // Observe the driver's death from here on. Bound only once every round
    // has succeeded, so the death queues take posts only from the drivers a
    // roster records; a child that already died or faulted posts at once.
    let badge = config.device_badge;
    let bound = config.watch.bind_thread(thread_cap, badge).is_ok()
        && config
            .watch
            .bind_with(|eq| bind_fault_observer(process_handle, eq, badge, ipc_buf))
            .is_ok()
        && config.watch_eq.is_none_or(|eq| {
            syscall::cap_bind_death(thread_cap, eq, badge).is_ok()
                && bind_fault_observer(process_handle, eq, badge, ipc_buf).is_ok()
        });
    if !bound
    {
        std::os::seraph::log!(warn: "driver death observer bind failed");
        return DriverSpawn::Unbootstrapped(child_guard.keep_held());
    }
    std::os::seraph::log!(debug: "driver started");
    DriverSpawn::Bootstrapped(child_guard.keep_held())
}
