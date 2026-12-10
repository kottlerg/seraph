// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/src/dma.rs

//! devmgr's DMA endpoint: the DMA capability of each DMA-capable device's
//! driver, and the thread that serves it.
//!
//! [`DmaService::start`] creates the endpoint and the thread that receives on it. For each
//! DMA-capable device devmgr carves, [`DmaService::grant`] registers the device in the shared
//! [`DmaTable`] with its confinement and derives a SEND on the endpoint badged with the device's
//! badge, which devmgr keeps and from which it derives the driver's copy
//! (`driver_binding::resources::SLOT_DMA`). The thread serves `DMA_MAP`, `DMA_UNMAP`, and
//! `DMA_FAULTS` (`ipc::devmgr_dma_labels`) on its own, at the boot drivers' level
//! (`BOOT_DRIVER_PRIORITY`, above devmgr's), so a driver's mapping never waits for the control
//! thread: that thread makes nested calls (a `READ_VERIFIED` of a driver image reads it through
//! virtio-blk, whose one thread may be blocked in a `DMA_MAP` for a region another client
//! registers) and settles a batch whose drivers map their rings before they report ready.
//!
//! A device the IOMMU confines gets an IOVA from its own IOVA space for each
//! mapping, and the thread has the IOMMU driver install the mapping (`MAP`,
//! with a derivation of the carried Memory cap) before it replies, and
//! withdraw it (`UNMAP`) before it deletes the cap; an unconfined device's
//! device address is its frames' physical address. An upcall never cuts an
//! IOMMU call (`crate::iommu`'s `call_on`) short, so a debugger's all-stop of
//! devmgr waits for the driver's reply. The table is shared with
//! the control thread, which withdraws a device's grant
//! ([`DmaGrant::withdraw`], which blocks a confined device in the IOMMU and
//! hands back the Memory caps of the device's standing mappings, deleted only
//! once the device can no longer reach them: [`Withdrawal`]). Either thread
//! holds its lock only around table operations, never across an IPC of its
//! own (a table operation's heap growth may call memmgr), and a mapping is
//! pending in the table while its IOMMU call is in flight, so a withdrawal
//! meanwhile neither races the commit nor deletes the cap the call carries.
//! While the IOMMU driver restarts, the thread's `MAP` and `UNMAP` wait for
//! the restarted instance, and a call the dead instance answered, or left
//! unanswered, is made again on it ([`install`], [`remove`]).
//!
//! The frames of every mapping are held for as long as the device may reach
//! them by a mapping no lender can withdraw: [`HoldSpace`], an address space
//! devmgr creates here, holds no thread and gives no one, maps each mapping's
//! frames read-only before the device is given them, and unmaps them only
//! once the device can no longer reach them. A lender's revoke takes devmgr's
//! cap with it, but not that mapping, so memmgr keeps the frames out of its
//! pool, and the kernel refuses to retype them into kernel objects, until it
//! is gone. See `docs/device-management.md` § DMA Authorisation, § DMA-Safe
//! Teardown and § IOMMU Driver Restart.

use std::os::seraph::thread::BuilderExt;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use std::collections::TryReserveError;

use firmware::dma::{
    Confinement, DeviceReplay, DmaTable, IommuBlock, MapError, Mapping, ReservedRange, UnmapError,
    check_access,
};
use firmware::pci::FileUnreached;
use ipc::recv_guard::RecvGuard;
use ipc::serve::{Reply, next_request};
use ipc::{IpcMessage, devmgr_dma_errors, devmgr_dma_labels, iommu_errors};

use crate::iommu::{Iommu, IommuClient};

/// The shared table, locked. A poisoned lock means the other thread panicked
/// mid-operation; every table operation leaves the table consistent before it
/// can panic, so the table is used as it stands.
fn lock(table: &Mutex<DmaTable>) -> MutexGuard<'_, DmaTable>
{
    table.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What the DMA thread and the grants share: the table, the requester ID of
/// each device given DMA, and, once the IOMMU driver reports ready, the
/// IOMMU devmgr calls it through.
///
/// Each lock is held only around a table operation, never across an IPC,
/// and neither while the other is taken. The IOMMU client's link lock is
/// taken inside the table's when the DMA thread records the outcome of an
/// IOMMU call (`IommuClient::serves`); it takes no lock itself.
struct Shared
{
    table: Mutex<DmaTable>,
    /// Where each mapping's frames are held while the device may reach them.
    hold: HoldSpace,
    /// `(device badge, requester ID)` of each device given DMA and not
    /// withdrawn, for `DMA_FAULTS`.
    requesters: Mutex<Vec<(u64, u64)>>,
    iommu: OnceLock<Arc<Iommu>>,
}

impl Shared
{
    /// The client the IOMMU driver is called through, once it is ready.
    fn client(&self) -> Option<&Arc<IommuClient>>
    {
        self.iommu.get().map(|i| i.client())
    }

    /// Drop the requester ID of the device `badge`, given DMA no longer.
    fn forget(&self, badge: u64)
    {
        self.requesters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .retain(|e| e.0 != badge);
    }

    /// The requester ID of the device given DMA as `badge`.
    fn requester(&self, badge: u64) -> Option<u64>
    {
        self.requesters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|e| e.0 == badge)
            .map(|e| e.1)
    }
}

/// Pages the hold space is created with: its wrapper, its root page table,
/// and two pages its first mappings' page tables draw on before a top-up.
const HOLD_INIT_PAGES: u64 = 4;

/// Page-table top-ups one hold map makes at most when the map finds the
/// hold space's page-table pool exhausted, as `std::os::seraph::mem_map_funded`
/// makes for a map into devmgr's own address space.
const HOLD_MAP_TOP_UPS: u32 = 4;

/// devmgr's hold space: an address space that maps the frames of each DMA
/// mapping, read-only, from before the device is given them until it can no
/// longer reach them (`docs/device-management.md` § DMA-Safe Teardown).
///
/// A user mapping outlives the revoke of the cap it was made through
/// (`core/kernel/docs/syscalls.md` § `SYS_CAP_REVOKE`), so the hold is what
/// a lender cannot take back: while it stands, memmgr counts the frames
/// mapped and keeps them out of its pool (memory-pool.md § Reclamation,
/// condition 4), and the kernel refuses every retype over them
/// (syscalls.md § Capability Syscalls).
///
/// No thread may ever run in the space: it could read every frame lent to a
/// device, and an unmap would have to shoot down the CPUs it ran on. The
/// kernel cannot refuse one, since creating a thread needs only `Map` on its
/// address space, which the holds need too; this type is the whole
/// guarantee. It keeps the space's only capability private and gives it to
/// no call but `SYS_MEM_MAP` and `SYS_MEM_UNMAP`, through [`Self::map`] and
/// [`Self::unmap`]. An accessor, or any other use of `aspace`, breaks the
/// DMA teardown contract (`docs/device-management.md` § DMA-Safe Teardown).
struct HoldSpace
{
    /// The space's only capability, with `RIGHTS_AS_MAP` alone.
    aspace: u64,
}

impl HoldSpace
{
    /// Create the space from a dedicated memmgr grant and keep a `Map`-only
    /// derivation of its capability, the creation's own (which carries
    /// `Control`) deleted. `None` when the grant, the creation or the
    /// derivation fails.
    fn create() -> Option<Self>
    {
        let created = std::os::seraph::object_slab_retype(
            HOLD_INIT_PAGES.saturating_mul(syscall_abi::PAGE_SIZE),
            |memory| syscall::cap_create_aspace(memory, 0, HOLD_INIT_PAGES).ok(),
        )?;
        let derived = syscall::cap_derive(created, syscall::RIGHTS_AS_MAP);
        let _ = syscall::cap_delete(created);
        derived.ok().map(|aspace| Self { aspace })
    }

    /// Map the frames of `mapping`'s cap, the whole of its region, read-only
    /// at its hold address, funding the space's page tables from devmgr's
    /// memory when the map finds them short.
    ///
    /// # Errors
    /// The `devmgr_dma_errors` code for the request: `OUT_OF_RESOURCES`
    /// when the page tables cannot be funded; `INVALID_REQUEST` for any other
    /// refusal, among them a cap its lender has revoked and a region whose
    /// bytes are retyped into kernel objects. A refused map can leave pages
    /// mapped; the caller unmaps the span ([`Self::unmap`]).
    fn map(&self, mapping: &Mapping) -> Result<(), u64>
    {
        let pages = mapping.len.div_ceil(syscall_abi::PAGE_SIZE);
        let out_of_memory = syscall_abi::SyscallError::OutOfMemory as i64;
        let mut top_ups = 0;
        loop
        {
            // SAFETY: the span lies in the hold space, which is not the
            // calling program's address space and in which no thread runs, so
            // the map changes nothing devmgr runs on (`syscall::mem_map`
            // § Safety).
            let mapped = unsafe {
                syscall::mem_map(
                    mapping.cap,
                    self.aspace,
                    mapping.hold_va,
                    0,
                    pages,
                    syscall::MAP_READ,
                )
            };
            match mapped
            {
                Ok(()) => return Ok(()),
                Err(e)
                    if e == out_of_memory
                        && top_ups < HOLD_MAP_TOP_UPS
                        && std::os::seraph::fund_aspace_pt_budget(self.aspace, pages) =>
                {
                    top_ups = top_ups.saturating_add(1);
                }
                Err(e) if e == out_of_memory => return Err(devmgr_dma_errors::OUT_OF_RESOURCES),
                Err(_) => return Err(devmgr_dma_errors::INVALID_REQUEST),
            }
        }
    }

    /// Unmap `mapping`'s span from the hold space; whether it is unmapped.
    fn unmap(&self, mapping: &Mapping) -> bool
    {
        let pages = mapping.len.div_ceil(syscall_abi::PAGE_SIZE);
        // SAFETY: as for `Self::map`: the span lies in the hold space, which
        // no thread of devmgr's runs in (`syscall::mem_unmap` § Safety).
        unsafe { syscall::mem_unmap(self.aspace, mapping.hold_va, pages) }.is_ok()
    }
}

impl Drop for HoldSpace
{
    fn drop(&mut self)
    {
        let _ = syscall::cap_delete(self.aspace);
    }
}

/// Let go of `mapping`'s hold once the device can no longer reach its
/// frames: unmap them from the hold space and free the range for a later
/// mapping. A range whose unmap fails stays taken, its frames held, for the
/// rest of the boot. Called with the table unlocked.
fn release_hold(shared: &Shared, mapping: &Mapping)
{
    if shared.hold.unmap(mapping)
    {
        lock(&shared.table).release_hold(mapping.hold_va);
    }
    else
    {
        std::os::seraph::log!(
            warn: "DMA hold at {:#x} not unmapped",
            mapping.hold_va
        );
    }
}

/// Keep `mapping`'s hold for the rest of the boot: the IOMMU may map the
/// range at a point this thread does not see, until a withdrawal that raced
/// its IOMMU call has its `BLOCK` land, after a `MAP` the unit timed out on
/// ([`Installed::Unknown`]), or until a restart of the IOMMU driver commits
/// after the instance that took the call died with its outcome unrecorded.
fn keep_hold(badge: u64, mapping: &Mapping)
{
    std::os::seraph::log!(
        warn: "device {}: DMA mapping at {:#x} held for the boot",
        badge,
        mapping.device_addr
    );
}

/// devmgr's DMA endpoint, its serving thread, and the state it shares with
/// that thread.
pub struct DmaService
{
    ep: u64,
    shared: Arc<Shared>,
}

impl DmaService
{
    /// Create the DMA endpoint and start the thread that serves it. `None`,
    /// logged, when the endpoint or the thread cannot be created.
    pub fn start() -> Option<Self>
    {
        let Some(ep) = crate::create_service_endpoint()
        else
        {
            std::os::seraph::log!(warn: "DMA endpoint not created");
            return None;
        };
        let Some(hold) = HoldSpace::create()
        else
        {
            std::os::seraph::log!(warn: "DMA hold space not created");
            let _ = syscall::cap_delete(ep);
            return None;
        };
        let shared = Arc::new(Shared {
            table: Mutex::new(DmaTable::new(std::os::seraph::user_va_top())),
            hold,
            requesters: Mutex::new(Vec::new()),
            iommu: OnceLock::new(),
        });
        let served = Arc::clone(&shared);
        // At the boot drivers' level, above devmgr's own: virtio-blk, the
        // root-disk path, blocks on this thread at each region's
        // registration and unregistration (a mount's, a sweep's), so a
        // thread below it would let any runnable thread between the two
        // levels delay that path (`ipc::sched_policy`). One inversion stays,
        // bounded: the thread shares the table's lock with the control
        // thread (24), and while it holds it in a `grant` or `withdraw` (a
        // table operation, which may grow the table through memmgr) a thread
        // at 25 can preempt it and so delay this one, for at most that
        // operation (core/kernel/docs/scheduler.md § Priority Inversion
        // Mitigation).
        if std::thread::Builder::new()
            .name("dma".into())
            .spawn_at_priority(ipc::sched_policy::BOOT_DRIVER_PRIORITY, move || {
                serve(ep, &served);
            })
            .is_err()
        {
            std::os::seraph::log!(warn: "DMA thread not started");
            let _ = syscall::cap_delete(ep);
            return None;
        }
        Some(Self { ep, shared })
    }

    /// What a restarted IOMMU driver is given again
    /// ([`DmaTable::replay`]), read under the table's lock: the restart
    /// runs once a death has stopped the DMA thread recording IOMMU
    /// outcomes in the table (`IommuClient::serves`), so no mapping changes
    /// state between this read and the restarted instance's commit, but for
    /// a withdrawal, which the restart, on the same control thread, does not
    /// interleave.
    ///
    /// # Errors
    /// The list cannot grow.
    pub fn replay(&self) -> Result<Vec<DeviceReplay>, TryReserveError>
    {
        lock(&self.shared.table).replay()
    }

    /// Route every confined device's mappings through the IOMMU driver
    /// `iommu` calls, and answer `DMA_FAULTS` from the faults it takes, from
    /// now on. Set once, before the first confined grant.
    pub fn set_iommu(&self, iommu: Arc<Iommu>)
    {
        let _ = self.shared.iommu.set(iommu);
    }

    /// Give the device `device_badge`, of requester ID `requester_id`
    /// (`crate::iommu::requester_id`), DMA with `confinement` and the
    /// firmware-reserved ranges its domain maps (`reserved`): register it in
    /// the table, so no mapping's IOVA overlaps a reserved range, and derive
    /// its DMA capability, a SEND on the DMA endpoint badged `device_badge`,
    /// which the returned grant keeps; a confined device's faults are counted
    /// for it from zero from then on (`Iommu::track_faults`). `None`,
    /// logged, when the tables cannot grow or the derivation fails; nothing is
    /// registered then.
    pub fn grant(
        &self,
        device_badge: u64,
        requester_id: u64,
        confinement: Confinement,
        reserved: &[ReservedRange],
    ) -> Option<DmaGrant>
    {
        {
            let mut requesters = self
                .shared
                .requesters
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if requesters.try_reserve(1).is_err()
            {
                std::os::seraph::log!(
                    warn: "device {}: not given DMA, DMA table full",
                    device_badge
                );
                return None;
            }
            requesters.push((device_badge, requester_id));
        }
        if lock(&self.shared.table)
            .register(device_badge, confinement, reserved)
            .is_err()
        {
            std::os::seraph::log!(warn: "device {}: not given DMA, DMA table full", device_badge);
            self.shared.forget(device_badge);
            return None;
        }
        let Ok(cap) =
            syscall::cap_derive_badge(self.ep, syscall::RIGHTS_EP_SEND_GRANT, device_badge)
        else
        {
            std::os::seraph::log!(warn: "device {}: DMA capability not derived", device_badge);
            lock(&self.shared.table).withdraw(device_badge);
            self.shared.forget(device_badge);
            return None;
        };
        let confined = confinement != Confinement::Unconfined;
        if confined && let Some(iommu) = self.shared.iommu.get()
        {
            iommu.track_faults(requester_id);
        }
        Some(DmaGrant {
            cap,
            device_badge,
            requester_id,
            confined,
            shared: Arc::clone(&self.shared),
        })
    }
}

/// One device's DMA capability, kept by devmgr, and its place in the table.
pub struct DmaGrant
{
    cap: u64,
    device_badge: u64,
    /// The device's requester ID, whose faults the IOMMU counts for it while
    /// it is confined and not withdrawn.
    requester_id: u64,
    confined: bool,
    shared: Arc<Shared>,
}

impl DmaGrant
{
    /// devmgr's copy of the device's DMA capability, from which it derives
    /// the driver's.
    pub fn cap(&self) -> u64
    {
        self.cap
    }

    /// Whether the IOMMU confines the device.
    pub fn confined(&self) -> bool
    {
        self.confined
    }

    /// Make the interrupt file whose page is at `file` reachable by the
    /// device's message-signaled writes, where its IOMMU domain translates
    /// them (riscv64): hold the page out of the device's IOVA space
    /// ([`DmaTable::hold_interrupt_file`]), then have the IOMMU driver map it
    /// in the device's domain at its own address (`MAP_MSI`), once per file.
    /// An unconfined device reaches every file already. Returns `Ok(true)`
    /// when this call mapped the file, which the domain then keeps for its
    /// life (`UNMAP` refuses it; only its `BLOCK` removes it), and
    /// `Ok(false)` when the device reached it already. Fails, logged, with
    /// [`FileUnreached::Refused`] when the table refuses the page, no IOMMU
    /// driver is known or none serves (a restart runs), or the driver refuses
    /// `MAP_MSI`, the page then let go of; with [`FileUnreached::Unknown`]
    /// when a `MAP_MSI` call made fails with `HARDWARE_TIMEOUT` ([`FileUnreached::of_map_msi`]), whose call may have mapped the file before its
    /// instance died, the page then held for the domain's life as a mapped
    /// one is.
    pub fn reach_interrupt_file(&self, file: u64) -> Result<bool, FileUnreached>
    {
        let held = {
            let mut table = lock(&self.shared.table);
            match table.confinement(self.device_badge)
            {
                Some(Confinement::Domain { handle, .. }) => table
                    .hold_interrupt_file(self.device_badge, file)
                    .map(|newly| newly.then_some(handle)),
                _ =>
                {
                    return if self.confined
                    {
                        Err(FileUnreached::Refused)
                    }
                    else
                    {
                        Ok(false)
                    };
                }
            }
        };
        let handle = match held
        {
            Ok(Some(handle)) => handle,
            Ok(None) => return Ok(false),
            Err(e) =>
            {
                std::os::seraph::log!(
                    warn: "device {}: interrupt file {:#x} not held, err={:?}",
                    self.device_badge,
                    file,
                    e
                );
                return Err(FileUnreached::Refused);
            }
        };
        // With no client, or no instance serving, no `MAP_MSI` was sent, so
        // nothing was mapped.
        let failed = match self.shared.client().and_then(|c| c.map_msi(handle, file))
        {
            Some(Ok(())) => return Ok(true),
            Some(Err(code)) =>
            {
                std::os::seraph::log!(
                    warn: "device {}: interrupt file {:#x} not mapped, err={}",
                    self.device_badge,
                    file,
                    code
                );
                Some(code)
            }
            None =>
            {
                std::os::seraph::log!(
                    warn: "device {}: interrupt file {:#x} not mapped, no IOMMU driver serving",
                    self.device_badge,
                    file
                );
                None
            }
        };
        let unreached = FileUnreached::of_map_msi(failed);
        if unreached == FileUnreached::Refused
        {
            lock(&self.shared.table).release_interrupt_file(self.device_badge, file);
        }
        Err(unreached)
    }

    /// Withdraw the device's DMA: revoke every copy of its DMA capability
    /// derived from devmgr's (the driver's), remove the device and its
    /// mappings from the table, so a request already queued is refused, and
    /// block a confined device in the IOMMU (`BLOCK`), after which its faults
    /// are no longer counted for it (`Iommu::untrack_faults`). Returns the
    /// [`Withdrawal`]: whether the IOMMU now blocks the device's DMA, which
    /// lets its driver's frames be released without the device confirmed
    /// quiet (`docs/device-management.md` § DMA-Safe Teardown),
    /// [`IommuBlock::NotBlocked`] for an unconfined device, one already
    /// withdrawn, and one whose block the IOMMU driver did not complete
    /// ([`Withdrawal::block`]); and the Memory cap devmgr kept for each
    /// standing mapping, which keeps the mapped frames out of memmgr's pool
    /// until the caller settles it. A second withdrawal finds nothing.
    pub fn withdraw(&self) -> Withdrawal
    {
        if syscall::cap_revoke_all(self.cap).is_err()
        {
            std::os::seraph::log!(
                warn: "device {}: DMA capability not fully revoked",
                self.device_badge
            );
        }
        let withdrawn = lock(&self.shared.table).withdraw(self.device_badge);
        self.shared.forget(self.device_badge);
        let Some(withdrawn) = withdrawn
        else
        {
            return Withdrawal {
                device_badge: self.device_badge,
                blocked: false,
                mappings: Vec::new(),
                shared: Arc::clone(&self.shared),
            };
        };
        let blocked = match (withdrawn.confinement, self.shared.client())
        {
            (Confinement::Domain { handle, .. }, Some(client)) => client.block_withdrawn(handle),
            _ => false,
        };
        if self.confined && !blocked
        {
            std::os::seraph::log!(warn: "device {} not blocked in the IOMMU", self.device_badge);
        }
        // After the block: a fault the device raises from now on, until it is
        // stopped or its slot powered off, is charged to no record.
        if self.confined
            && let Some(iommu) = self.shared.iommu.get()
        {
            iommu.untrack_faults(self.requester_id);
        }
        Withdrawal {
            device_badge: self.device_badge,
            blocked,
            mappings: withdrawn.mappings,
            shared: Arc::clone(&self.shared),
        }
    }

    /// Withdraw the device's DMA ([`Self::withdraw`]), delete the mappings'
    /// Memory caps, and delete devmgr's copy of its capability. For a device
    /// whose driver never ran, or one a withdrawal has settled already, so
    /// the withdrawal finds no mapping a device may still reach.
    pub fn release(&self)
    {
        self.withdraw().release();
        let _ = syscall::cap_delete(self.cap);
    }
}

/// What [`DmaGrant::withdraw`] took from a device: whether the IOMMU blocks
/// it, and the standing mappings, each with the Memory cap devmgr kept for it
/// and its hold. The hold maps the frames in devmgr's hold space
/// ([`HoldSpace`]), so while it stands memmgr keeps them out of its pool
/// (services/memmgr/docs/memory-pool.md § Reclamation), whoever else releases
/// or revokes them; devmgr lets go of the holds and deletes the caps only
/// once the device can no longer reach the frames
/// (`docs/device-management.md` § DMA-Safe Teardown). Dropping a withdrawal
/// unsettled keeps its holds and caps, as [`Self::quarantine`] does.
#[must_use]
pub struct Withdrawal
{
    device_badge: u64,
    blocked: bool,
    mappings: Vec<Mapping>,
    shared: Arc<Shared>,
}

impl Withdrawal
{
    /// Whether the IOMMU now blocks the device's DMA.
    pub fn block(&self) -> IommuBlock
    {
        if self.blocked
        {
            IommuBlock::Blocked
        }
        else
        {
            IommuBlock::NotBlocked
        }
    }

    /// Let go of the holds and delete the kept Memory caps: the device can no
    /// longer reach the frames, since the IOMMU blocks it or it is confirmed
    /// stopped.
    pub fn release(self)
    {
        release_mappings(&self.shared, self.mappings);
    }

    /// Keep the holds and the Memory caps for the rest of the boot: the
    /// device was not confirmed stopped and may still write the frames, so
    /// they stay out of memmgr's pool beside the driver's quarantined memory.
    pub fn quarantine(self)
    {
        if !self.mappings.is_empty()
        {
            std::os::seraph::log!(
                warn: "device {}: {} DMA mappings' frames kept for the boot",
                self.device_badge,
                self.mappings.len()
            );
        }
    }
}

/// The DMA thread: receive on `ep` for the rest of the boot and serve each
/// request against `shared`.
fn serve(ep: u64, shared: &Shared)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    if ipc_buf.is_null()
    {
        std::os::seraph::log!(error: "DMA thread not serving: no IPC buffer");
        return;
    }
    let mut guard = RecvGuard::new(recv_pool::log_recv_failure);
    let mut slot = Reply::new();
    #[expect(
        clippy::infinite_loop,
        reason = "the thread returns early when it has no IPC buffer, so `serve` cannot be `-> !`; \
                  the receive loop itself never ends"
    )]
    loop
    {
        // SAFETY: ipc_buf is this thread's registered IPC buffer.
        let msg = match unsafe { next_request(ep, &mut slot, ipc_buf) }
        {
            Ok(msg) => msg,
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        guard.on_success();
        if !crate::headroom::hold()
            && let Some(code) = firmware::headroom::dma_refusal(msg.label)
        {
            release_caps(msg.caps());
            slot.set_status(code);
            continue;
        }
        match msg.label
        {
            devmgr_dma_labels::DMA_MAP => handle_map(&msg, shared, ep, ipc_buf, &mut slot),
            devmgr_dma_labels::DMA_FAULTS =>
            {
                release_caps(msg.caps());
                let reply_msg = if msg.word(0) == u64::from(ipc::DEVMGR_DMA_LABELS_VERSION)
                {
                    faults(shared, msg.badge)
                }
                else
                {
                    IpcMessage::new(devmgr_dma_errors::LABEL_VERSION_MISMATCH)
                };
                slot.set(reply_msg);
            }
            devmgr_dma_labels::DMA_UNMAP =>
            {
                release_caps(msg.caps());
                let code = if msg.word(0) == u64::from(ipc::DEVMGR_DMA_LABELS_VERSION)
                {
                    unmap(shared, msg.badge, msg.word(1))
                }
                else
                {
                    devmgr_dma_errors::LABEL_VERSION_MISMATCH
                };
                slot.set_status(code);
            }
            _ =>
            {
                release_caps(msg.caps());
                slot.set_status(devmgr_dma_errors::UNKNOWN_OPCODE);
            }
        }
    }
}

/// Serve a `DMA_MAP` on `ep`: map the carried Memory cap, which devmgr keeps
/// while the mapping stands, and reply its device address. A refused request
/// deletes the cap. The reply is sent now, from the slot of the endpoint's one
/// receiving thread ([`Reply::flush`]), so that a reply the caller cannot take
/// ([`Reply::undelivered`]) undoes the mapping, and deletes the cap, before
/// the next request is served.
fn handle_map(msg: &IpcMessage, shared: &Shared, ep: u64, ipc_buf: *mut u64, slot: &mut Reply)
{
    let Some((&cap, extra)) = msg.caps().split_first()
    else
    {
        slot.set_status(devmgr_dma_errors::INVALID_REQUEST);
        return;
    };
    release_caps(extra);
    let device_addr = match map(msg, cap, shared)
    {
        Ok(device_addr) => device_addr,
        Err(code) =>
        {
            let _ = syscall::cap_delete(cap);
            slot.set_status(code);
            return;
        }
    };
    slot.set(
        IpcMessage::builder(devmgr_dma_errors::SUCCESS)
            .word(0, device_addr)
            .build(),
    );
    // SAFETY: ipc_buf is this thread's registered IPC buffer.
    unsafe { slot.flush(ep, ipc_buf) };
    if slot.undelivered()
    {
        let _ = unmap(shared, msg.badge, device_addr);
    }
}

/// Check a `DMA_MAP` of `cap`, reserve its device address, have the IOMMU
/// driver install it for a confined device, and commit it; the device
/// address of its first byte, or the `devmgr_dma_errors` code to reply.
fn map(msg: &IpcMessage, cap: u64, shared: &Shared) -> Result<u64, u64>
{
    if msg.word(0) != u64::from(ipc::DEVMGR_DMA_LABELS_VERSION)
    {
        return Err(devmgr_dma_errors::LABEL_VERSION_MISMATCH);
    }
    let invalid = devmgr_dma_errors::INVALID_REQUEST;
    let access = msg.word(1);
    let tag_rights = syscall::cap_info(cap, syscall::CAP_INFO_TAG_RIGHTS).map_err(|_| invalid)?;
    // CAP_INFO_TAG_RIGHTS packs the tag above bit 32 and the rights below it.
    if tag_rights >> 32 != u64::from(syscall::CAP_TAG_MEMORY)
    {
        return Err(invalid);
    }
    check_access(access, tag_rights & 0xFFFF_FFFF).map_err(map_error_code)?;
    let len = syscall::cap_info(cap, syscall::CAP_INFO_MEMORY_SIZE).map_err(|_| invalid)?;
    let confinement = lock(&shared.table)
        .confinement(msg.badge)
        .ok_or(devmgr_dma_errors::UNAUTHORIZED)?;
    let handle = match confinement
    {
        Confinement::Domain { handle, .. } => Some(handle),
        Confinement::Unconfined => None,
    };
    // Unconfined: with no IOMMU between the device and memory, the device
    // reaches the frames only at their physical address. A confined device's
    // address is an IOVA, and devmgr reads no physical address for it. The
    // driver's cap lacks RIGHTS_MEM_PHYS, so devmgr presents its own
    // credential (`crate::phys`).
    let phys = if handle.is_none()
    {
        Some(syscall::cap_info_phys_base(cap, crate::phys::credential()).map_err(|_| invalid)?)
    }
    else
    {
        None
    };
    let mapping = lock(&shared.table)
        .reserve(msg.badge, cap, len, access, phys)
        .map_err(map_error_code)?;
    // Hold the frames before the device can be given them: from here a
    // revoke of the cap leaves them mapped in the hold space, and a revoke
    // that came first refuses the map (`SYS_MEM_MAP`).
    if let Err(code) = shared.hold.map(&mapping)
    {
        release_hold(shared, &mapping);
        lock(&shared.table).abort(msg.badge, mapping.device_addr);
        return Err(code);
    }
    let committed = match handle
    {
        Some(handle) => match install(shared, msg.badge, handle, &mapping)
        {
            Installed::Committed => true,
            Installed::Withdrawn => false,
            Installed::Refused(code) =>
            {
                release_hold(shared, &mapping);
                return Err(code);
            }
            Installed::Unknown =>
            {
                keep_hold(msg.badge, &mapping);
                return Err(devmgr_dma_errors::IOMMU_FAILED);
            }
        },
        None => lock(&shared.table).commit(msg.badge, mapping.device_addr),
    };
    if !committed
    {
        // Withdrawn while the IOMMU call was in flight: the withdrawal's
        // BLOCK removes whatever the call installed, at a point this thread
        // does not see, so a confined device's frames stay held. An
        // unconfined device was given no address.
        if handle.is_some()
        {
            keep_hold(msg.badge, &mapping);
        }
        else
        {
            release_hold(shared, &mapping);
        }
        return Err(devmgr_dma_errors::UNAUTHORIZED);
    }
    Ok(mapping.device_addr)
}

/// The `DMA_FAULTS` reply for the device `badge`: whether an IOMMU confines
/// it, and for a confined one the faults devmgr has taken for it and the
/// latest's IOVA, after a take of the IOMMU driver's recorded faults
/// ([`Iommu::log_faults`]), made with no lock of [`Shared`] held.
fn faults(shared: &Shared, badge: u64) -> IpcMessage
{
    let Some(confinement) = lock(&shared.table).confinement(badge)
    else
    {
        return IpcMessage::new(devmgr_dma_errors::UNAUTHORIZED);
    };
    let (confined, count, last) = match (confinement, shared.iommu.get())
    {
        (Confinement::Unconfined, _) => (0, 0, 0),
        (Confinement::Domain { .. }, iommu) =>
        {
            let (count, last) = match (shared.requester(badge), iommu)
            {
                (Some(rid), Some(i)) => i.log_faults(rid),
                _ => (0, 0),
            };
            (devmgr_dma_labels::DMA_CONFINED, count, last)
        }
    };
    IpcMessage::builder(devmgr_dma_errors::SUCCESS)
        .word(0, confined)
        .word(1, count)
        .word(2, last)
        .build()
}

/// How [`install`] ended.
enum Installed
{
    /// The range is installed and the mapping committed.
    Committed,
    /// The device was withdrawn while the call was in flight; the
    /// withdrawal's `BLOCK` removes whatever the call installed.
    Withdrawn,
    /// Nothing is installed: an instance that still served refused the
    /// range with an error other than `HARDWARE_TIMEOUT`, with the
    /// `devmgr_dma_errors` code to reply, or no instance served to take the
    /// call. The mapping is aborted.
    Refused(u64),
    /// The device may reach the range at a point this thread does not see.
    /// Either an instance that still served refused it with
    /// `HARDWARE_TIMEOUT`: the unit did not complete a flush or an
    /// invalidation, so the entries the map wrote may stand, or the ones it
    /// undid stay cached. Or no serving instance recorded the outcome of a
    /// call that was made and none served again to take it once more, so the
    /// dead instance may have installed the range, and the units translate
    /// through its tables until a restart commits. The mapping is aborted,
    /// and after a timeout the device's later mappings are refused until a
    /// restart replays the table (`DmaTable::abort_failed`), so a device
    /// keeps at most one such hold per instance.
    Unknown,
}

/// Have the IOMMU driver install `mapping`, pending in the table for the
/// device `badge`, in the domain `handle`, moving it a derivation of the
/// mapping's cap, and commit it ([`Installed`]). The outcome is recorded under the
/// table's lock only while the instance called still serves
/// ([`IommuClient::serves`]), a `HARDWARE_TIMEOUT` only once the
/// instance's death watch has had the time to report it dead
/// ([`IommuClient::await_death_report`]): once a death has moved the client
/// on, the restart's replay leaves this pending mapping out, so the call is
/// made again on the instance that serves next, at most
/// [`crate::iommu::CALL_ATTEMPTS`] times.
fn install(shared: &Shared, badge: u64, handle: u64, mapping: &Mapping) -> Installed
{
    let addr = mapping.device_addr;
    let mut called = false;
    if let Some(client) = shared.client()
    {
        for _ in 0..crate::iommu::CALL_ATTEMPTS
        {
            let Some(ep) = client.await_serving()
            else
            {
                break;
            };
            called = true;
            let result = IommuClient::map_on(ep, handle, addr, mapping.access, mapping.cap);
            if result == Err(iommu_errors::HARDWARE_TIMEOUT)
            {
                client.await_death_report(ep);
            }
            let recorded = {
                let mut table = lock(&shared.table);
                client.serves(ep).then(|| match result
                {
                    Ok(()) =>
                    {
                        if table.commit(badge, addr)
                        {
                            Installed::Committed
                        }
                        else
                        {
                            Installed::Withdrawn
                        }
                    }
                    Err(iommu_errors::HARDWARE_TIMEOUT) =>
                    {
                        table.abort_failed(badge, addr);
                        Installed::Unknown
                    }
                    Err(code) =>
                    {
                        table.abort(badge, addr);
                        Installed::Refused(match code
                        {
                            iommu_errors::OUT_OF_RESOURCES => devmgr_dma_errors::OUT_OF_RESOURCES,
                            _ => devmgr_dma_errors::IOMMU_FAILED,
                        })
                    }
                })
            };
            if let Some(recorded) = recorded
            {
                return recorded;
            }
        }
    }
    lock(&shared.table).abort(badge, addr);
    if called
    {
        Installed::Unknown
    }
    else
    {
        Installed::Refused(devmgr_dma_errors::IOMMU_FAILED)
    }
}

/// Withdraw the device `badge`'s standing mapping at `device_addr`: have the
/// IOMMU driver remove it for a confined device, then let go of its hold and
/// delete devmgr's cap;
/// the `devmgr_dma_errors` code to reply. A failed IOMMU `UNMAP` leaves the
/// mapping standing.
fn unmap(shared: &Shared, badge: u64, device_addr: u64) -> u64
{
    let begun = lock(&shared.table).begin_unmap(badge, device_addr);
    let (mapping, confinement) = match begun
    {
        Ok(found) => found,
        Err(UnmapError::UnknownDevice) => return devmgr_dma_errors::UNAUTHORIZED,
        Err(UnmapError::NoMapping) => return devmgr_dma_errors::NO_MAPPING,
    };
    let removal = match confinement
    {
        Confinement::Domain { handle, .. } => remove(shared, badge, handle, device_addr),
        Confinement::Unconfined =>
        {
            lock(&shared.table).finish_unmap(badge, device_addr);
            Removal::Removed
        }
    };
    match removal
    {
        Removal::Removed =>
        {
            release_hold(shared, &mapping);
            let _ = syscall::cap_delete(mapping.cap);
            devmgr_dma_errors::SUCCESS
        }
        Removal::Standing => devmgr_dma_errors::IOMMU_FAILED,
        Removal::Withdrawn =>
        {
            // Its BLOCK withdraws every range, at a point this thread does
            // not see, so the frames stay held; the cap the table no longer
            // holds is this thread's.
            keep_hold(badge, &mapping);
            let _ = syscall::cap_delete(mapping.cap);
            devmgr_dma_errors::IOMMU_FAILED
        }
    }
}

/// How an unmap the table began ended.
enum Removal
{
    /// The range is removed and the table's unmap finished.
    Removed,
    /// The driver did not remove it: the mapping stands again.
    Standing,
    /// The driver did not remove it, and the device was withdrawn meanwhile.
    Withdrawn,
}

/// Have the IOMMU driver remove the range at `device_addr` of the domain
/// `handle`, whose unmap the table began for the device `badge`, and finish
/// or restore the unmap in the table. As [`install`] does, the outcome is
/// recorded only while the instance called still serves: the restart's
/// replay gives the next instance a mapping whose unmap is in flight, so the
/// call is made again on it.
fn remove(shared: &Shared, badge: u64, handle: u64, device_addr: u64) -> Removal
{
    if let Some(client) = shared.client()
    {
        for _ in 0..crate::iommu::CALL_ATTEMPTS
        {
            let Some(ep) = client.await_serving()
            else
            {
                break;
            };
            let result = IommuClient::unmap_on(ep, handle, device_addr);
            if result == Err(iommu_errors::HARDWARE_TIMEOUT)
            {
                client.await_death_report(ep);
            }
            let recorded = {
                let mut table = lock(&shared.table);
                client.serves(ep).then(|| {
                    if result.is_ok()
                    {
                        table.finish_unmap(badge, device_addr);
                        Removal::Removed
                    }
                    else
                    {
                        restore(&mut table, badge, device_addr)
                    }
                })
            };
            if let Some(removal) = recorded
            {
                return removal;
            }
        }
    }
    restore(&mut lock(&shared.table), badge, device_addr)
}

/// Restore the mapping at `device_addr` of the device `badge`, whose unmap
/// failed.
fn restore(table: &mut DmaTable, badge: u64, device_addr: u64) -> Removal
{
    if table.restore(badge, device_addr)
    {
        Removal::Standing
    }
    else
    {
        Removal::Withdrawn
    }
}

/// Let go of the hold of each removed mapping and delete the Memory cap
/// devmgr kept for it. Called with the table unlocked.
fn release_mappings(shared: &Shared, mappings: impl IntoIterator<Item = Mapping>)
{
    for m in mappings
    {
        release_hold(shared, &m);
        let _ = syscall::cap_delete(m.cap);
    }
}

/// The `devmgr_dma_errors` code a refused mapping replies.
fn map_error_code(e: MapError) -> u64
{
    match e
    {
        MapError::UnknownDevice => devmgr_dma_errors::UNAUTHORIZED,
        MapError::InvalidRequest | MapError::InsufficientRights =>
        {
            devmgr_dma_errors::INVALID_REQUEST
        }
        MapError::TooMany => devmgr_dma_errors::TOO_MANY_MAPPINGS,
        MapError::AddressInUse => devmgr_dma_errors::ADDRESS_IN_USE,
        MapError::IommuFailed => devmgr_dma_errors::IOMMU_FAILED,
        MapError::TooLarge | MapError::NoAddressSpace | MapError::OutOfMemory =>
        {
            devmgr_dma_errors::OUT_OF_RESOURCES
        }
    }
}

/// Delete caps a request carried that the label does not take.
fn release_caps(caps: &[u64])
{
    for &c in caps
    {
        let _ = syscall::cap_delete(c);
    }
}
