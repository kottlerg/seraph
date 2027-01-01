// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/iommu/vtd/src/main.rs

//! The VT-d IOMMU driver (`iommu-vtd`).
//!
//! devmgr spawns it first at boot, before any DMA-capable driver, and
//! delivers it in its resource list one register range per VT-d remapping
//! unit it found in the ACPI DMAR, with the functions the unit translates
//! (`iommu_core::delivery`), and the anchor page devmgr keeps for each. The
//! driver maps each unit's registers and anchor, programs every unit with
//! its anchor as an empty root table and turns translation on
//! ([`backend::Vtd`]), so every function a unit translates reaches nothing
//! until devmgr attaches it; then it reports ready and serves
//! `ipc::iommu_labels` for devmgr ([`iommu_core::service`]), with a second
//! thread polling the units' fault records. A unit that cannot be set up
//! turns every unit off again and the driver exits without reporting ready,
//! so devmgr runs DMA unconfined. A driver devmgr restarts after a death
//! adopts the units instead, translating from their anchors through the dead
//! instance's tables until devmgr's replay commits, and one that cannot
//! adopt them exits leaving them as they stand, for devmgr to fail the
//! IOMMU. See `docs/device-management.md` § IOMMU Discovery and Programming
//! and § IOMMU Driver Restart.

mod arch;
mod backend;

use recv_pool::log_recv_failure;
use std::sync::{Arc, Mutex, PoisonError};

use iommu_core::Start;
use iommu_core::delivery::{Delivery, Registers};
use iommu_core::service::{self, KernelCaps, Lock, Service};
use iommu_store::{Flush, Store, headroom};
use iommu_vtd::regs;
use std::os::seraph::{reserve_pages, startup_info};
use syscall_abi::PAGE_SIZE;

use backend::{Unit, Vtd};

// ── Declaration ────────────────────────────────────────────────────────────

// What devmgr binds this driver to and how it starts it
// (docs/driver-binding.md § Driver Declarations): the IOMMU family record
// of the platform's remapping table, which devmgr binds before any device
// driver.
driver_binding::driver_declaration!(driver_binding::decl::Declaration {
    name: "iommu-vtd",
    class: None,
    matches: &[driver_binding::decl::Match::IommuFamily("dmar")],
    instance_limit: Some(1),
    interrupt: driver_binding::decl::Interrupt::NONE,
    dma: true,
    dma_width: None,
    phys_access: true,
    reset: driver_binding::decl::Reset::None,
    tier: driver_binding::decl::Tier::Boot,
    kept: false,
});

/// The driver's one [`Service`], shared by the service loop and the fault
/// poll thread.
struct Shared(Mutex<Service<Vtd, KernelCaps>>);

impl Lock<Service<Vtd, KernelCaps>> for Shared
{
    fn with<R>(&self, f: impl FnOnce(&mut Service<Vtd, KernelCaps>) -> R) -> R
    {
        // A poisoned lock means the other thread panicked mid-request; the
        // service is used as it stands, since the hardware keeps translating
        // whatever its tables hold.
        let mut guard = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        f(&mut guard)
    }
}

/// Map `registers` into the driver's own address space; the base of the
/// mapping, or `None`, logged, when it cannot be mapped.
fn map_registers(aspace: u64, registers: Registers) -> Option<u64>
{
    let Ok(range) = reserve_pages(registers.pages)
    else
    {
        std::os::seraph::log!(error: "register window: no VA");
        return None;
    };
    let va = range.va_start();
    // SAFETY: `range` is a fresh reservation of the cap's pages from the
    // per-process arena, never returned, so the VA stays the registers' for
    // the driver's life; the backend reaches them only through raw volatile
    // accesses (`mmio_map` § Safety).
    let mapped =
        unsafe { std::os::seraph::mmio_map_funded(aspace, registers.cap, va, registers.pages) };
    if let Err(e) = mapped
    {
        std::os::seraph::log!(error: "register window: mmio_map failed, err={e}");
        return None;
    }
    Some(va)
}

/// How table writes reach the units whose registers are mapped at `regs`:
/// with no write-back when every unit's page walks snoop the processor
/// caches, read from each unit's `ECAP` (the store's fence and the fence
/// before each register write order them), and written back with
/// [`arch::current::flush`] otherwise.
fn table_flush(regs: &[u64]) -> Flush
{
    let coherent = regs.iter().all(|&va| {
        // SAFETY: `va` maps a unit's register set, whose `ECAP` (8 bytes at
        // 0x10) lies in its first page, so the sum does not saturate; reached
        // only through a raw volatile access.
        let ecap =
            unsafe { core::ptr::read_volatile(va.saturating_add(regs::ECAP as u64) as *const u64) };
        regs::coherent(ecap)
    });
    if coherent
    {
        Flush::Coherent
    }
    else
    {
        Flush::Writeback(arch::current::flush)
    }
}

fn faults_dropped(count: u64)
{
    std::os::seraph::log!(warn: "fault queue full: {} faults dropped", count);
}

/// Log that `units` units translate, set up or adopted as `start` says.
fn log_started(start: Start, units: u64)
{
    match start
    {
        Start::Reset => std::os::seraph::log!("{} units translating", units),
        Start::Adopt => std::os::seraph::log!("{} units adopted", units),
    }
}

/// Declare the driver on the core path before it serves
/// (`procmgr_labels::DECLARE_NO_CORE`): devmgr maps a filesystem driver's
/// transfer buffers through it, and the mount waits for that, so a core written
/// while it is held can wait on it. A refusal leaves its core to the crash
/// service's dump bound.
///
/// # Safety
/// `ipc_buf` is the calling thread's registered IPC buffer.
unsafe fn declare_no_core(procmgr: u64, ipc_buf: *mut u64)
{
    // SAFETY: the caller's contract.
    let _ = unsafe {
        ipc::ipc_call(
            procmgr,
            &ipc::IpcMessage::new(ipc::procmgr_labels::DECLARE_NO_CORE),
            ipc_buf,
        )
    };
}

/// End the driver for a setup failure the caller has logged, with
/// `EXIT_SETUP_FAILED` (docs/supervision.md § Setup Failure): through
/// `std::process::exit`, since the log sender still holds the line, which an
/// exit by system call would lose.
fn setup_failed() -> !
{
    std::process::exit(ipc::setup_failure::EXIT_SETUP_FAILED.cast_signed())
}

fn main() -> !
{
    std::os::seraph::log::register_name(b"iommu-vtd");
    // devmgr waits on every reply, within a bound, and a line can come before
    // one, so no log call of the driver may wait on logd: its log sender sends
    // its lines (runtime/ruststd/README.md § Held log lines).
    std::os::seraph::log::send_from_thread();
    let info = startup_info();
    #[expect(
        clippy::cast_ptr_alignment,
        reason = "the IPC buffer page is 4 KiB-aligned"
    )]
    let ipc_buf = info.ipc_buffer.cast::<u64>();

    // SAFETY: ipc_buf is this thread's registered IPC buffer.
    unsafe { declare_no_core(info.procmgr_endpoint, ipc_buf) };

    // SAFETY: ipc_buf is this thread's registered IPC buffer.
    let list = match unsafe { driver_binding::resources::receive(info.creator_endpoint, ipc_buf) }
    {
        Ok(list) => list,
        Err(e) =>
        {
            std::os::seraph::log!(error: "bootstrap failed, {:?}", e);
            setup_failed();
        }
    };
    let mut boot = match Delivery::from_list(&list)
    {
        Ok(boot) => boot,
        Err(e) =>
        {
            std::os::seraph::log!(error: "resource list refused, {:?}", e);
            setup_failed();
        }
    };
    let mut mapped = Vec::new();
    for &r in &boot.registers
    {
        let Some(va) = map_registers(info.self_aspace, r)
        else
        {
            setup_failed();
        };
        mapped.push(va);
    }
    let mut store = Store::new(info.memmgr_endpoint, info.self_aspace, table_flush(&mapped));
    let mut units = Vec::new();
    for ((r, &va), unit) in boot.registers.iter().zip(&mapped).zip(&boot.units.0)
    {
        let Some(anchor) = store.adopt(unit.anchor, 1)
        else
        {
            std::os::seraph::log!(error: "anchor not mapped");
            setup_failed();
        };
        // The delivery bounds `pages` to `MAX_UNIT_REGISTER_PAGES`, so the
        // product does not saturate.
        units.push(Unit::new(va, r.pages.saturating_mul(PAGE_SIZE), anchor));
    }
    boot.units.adopt_standing(|| units.iter().all(Unit::stands));
    let start = boot.units.start();
    // SAFETY: ipc_buf is this thread's registered IPC buffer.
    let Some(caps) = (unsafe { KernelCaps::new(info.memmgr_endpoint, ipc_buf, headroom::hold) })
    else
    {
        std::os::seraph::log!(error: "no physical-address credential");
        setup_failed();
    };
    let Some(mut svc) = Service::new(Vtd::new(units, store, start), caps, boot.units)
    else
    {
        std::os::seraph::log!(error: "no memory for the service");
        setup_failed();
    };
    if let Err((unit, e)) = svc.init()
    {
        match start
        {
            Start::Reset => std::os::seraph::log!(error:
                "unit {} not set up, {:?}", unit, e
            ),
            Start::Adopt => std::os::seraph::log!(error:
                "unit {} not adopted, {:?}", unit, e
            ),
        }
        setup_failed();
    }
    log_started(start, mapped.len() as u64);

    let shared = Arc::new(Shared(Mutex::new(svc)));
    let poller = Arc::clone(&shared);
    if std::thread::Builder::new()
        .name("faults".into())
        .spawn(move || service::poll_faults(&*poller, faults_dropped))
        .is_err()
    {
        std::os::seraph::log!(warn:
            "fault poll thread not started"
        );
    }

    // SAFETY: ipc_buf is this thread's registered IPC buffer.
    if let Err(e) = unsafe { ipc::report_driver_ready(boot.devmgr_query, ipc_buf) }
    {
        std::os::seraph::log!(error: "DRIVER_READY failed, {}", e);
        shared.with(Service::disable);
        setup_failed();
    }
    // SAFETY: ipc_buf is this thread's registered IPC buffer.
    unsafe { service::serve(boot.service_ep, ipc_buf, &*shared, log_recv_failure) }
}
