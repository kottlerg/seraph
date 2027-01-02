// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/virtio/blk/src/main.rs

//! Seraph `VirtIO` block device driver.
//!
//! Receives the MMIO caps of the BARs the device's register regions name and
//! the device's interrupt (MSI-X vector 0, or the wired line) in the resource
//! list devmgr delivers the driver it binds to the device, by the declaration
//! below, and the `VirtioPciStartupInfo` startup message from devmgr.
//! Initialises the `VirtIO` device via the modern PCI transport,
//! sets up a split virtqueue, and serves partition registration
//! (`REGISTER_PARTITION`), the device geometry (`BLK_GET_GEOMETRY`), and
//! registered regions (`BLK_REGISTER_REGION`, `BLK_READ_REGION`,
//! `BLK_WRITE_REGION`, `BLK_UNREGISTER_REGION`, `BLK_RETIRE_PARTITION`)
//! over IPC: every block transfer moves through a region the client
//! registered, which the driver maps for the device once.
//! A thread of its own makes the calls to devmgr that map and unmap the regions
//! ([`dma::Dma`]), so no client waits for devmgr behind another's region.
//! A sweeper thread unregisters the region of a client that holds no
//! liveness cap any more ([`start_sweeper`]), and a reaper thread deletes the
//! capabilities of the regions and partition grants that ended ([`Reaper`]).
//! A control thread takes devmgr's `SUSPEND` and `RESUME` and passes each to
//! the service loop, which takes the device down between two requests and
//! answers its service endpoint until it is up again ([`virtio_blk::Hold`]).

mod device;
mod dma;
mod headroom;
mod io;

use blk_server::{
    Delivery, Geometry, Grants, Mapping, Placement, Post, Region, RegionAccess, RegionId,
    RegionRefusal, Report, Scope, SweepQueues,
};
use cap_reaper::{End, Reap};
use ipc::badge::Badge;
use ipc::blk_labels::Op;
use ipc::gate::{Admitted, gate};
use ipc::serve::{Reply, next_request_timeout};
use ipc::{IpcMessage, blk_labels, devmgr_labels, memmgr_errors, memmgr_labels};
use std::os::seraph::{ObjectGrant, StartupInfo, reserve_pages, startup_info};
use std::sync::Arc;
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};
use syscall_abi::PAGE_SIZE;
use virtio_blk::{Hold, IoOutcome, OwnOp, Relay, Relayed, RequestTiming};
use virtio_core::bootstrap::{DeliveredDevice, DeviceInterrupt};
use virtio_core::pci::PciTransport;
use virtio_core::virtqueue::{self, SplitVirtqueue};
use virtio_core::{RegisterLayout, VirtioPciStartupInfo};

use crate::device::{BoundInterrupt, BringUpError, IsrThread, Setup};
use crate::dma::Dma;
use crate::io::IoLayout;

// ── Declaration ────────────────────────────────────────────────────────────

/// The block device's device-specific configuration (`VirtIO` 1.2 § 5.2.4),
/// which the driver reads: its declaration requires the region, and so does
/// the register layout it maps.
const DEVICE_CONFIG: virtio_core::VirtioDeviceConfig = virtio_core::VirtioDeviceConfig::Required;

// What devmgr binds this driver to and how it starts it
// (docs/driver-binding.md § Driver Declarations).
driver_binding::driver_declaration!(driver_binding::decl::Declaration {
    name: "virtio-blk",
    class: Some("block"),
    matches: &[
        driver_binding::decl::Match::PciId {
            vendor: 0x1AF4,
            device: 0x1001
        },
        driver_binding::decl::Match::PciId {
            vendor: 0x1AF4,
            device: 0x1042
        }
    ],
    instance_limit: None,
    // One MSI-X vector for the requestq, the only queue; configuration
    // changes are routed to no vector.
    interrupt: driver_binding::decl::Interrupt {
        need: driver_binding::decl::InterruptNeed::Required,
        msi_vectors: 1
    },
    dma: true,
    dma_width: None,
    phys_access: false,
    reset: driver_binding::decl::Reset::VirtioStatus {
        device_config: DEVICE_CONFIG
    },
    tier: driver_binding::decl::Tier::Boot,
    kept: true,
});

// ── Constants ──────────────────────────────────────────────────────────────

/// Queue size we request (capped to the device max, which a split ring
/// keeps a power of two).
///
/// The driver keeps one request in flight: the service loop receives one
/// IPC request, submits its three-descriptor chain, waits for that chain's
/// completion, and replies before it receives the next. The request depth is
/// 1 by design, so the queue is sized to one chain (three descriptors,
/// rounded up to the power of two four), and the rings fit one page. Deeper
/// queueing would need replies decoupled from the receive loop, which no
/// client's synchronous `ipc_call` would use.
const QUEUE_SIZE: u16 = 4;

/// [`PAGE_SIZE`] as a `usize`, for the byte count of a one-page fill.
#[expect(
    clippy::cast_possible_truncation,
    reason = "PAGE_SIZE is 4096, which every `usize` holds"
)]
const PAGE_BYTES: usize = PAGE_SIZE as usize;

// ── Driver caps from bootstrap protocol ────────────────────────────────────
//
// devmgr delivers the resource list `virtio_core::bootstrap` reads: the BAR
// ranges with their BAR indices and offsets, the interrupt (MSI-X vector 0 or
// the wired line with its mode word), then the service endpoint, the
// per-device devmgr query endpoint, and the device's DMA capability. log_ep
// and procmgr_ep arrive via `ProcessInfo`/`StartupInfo`, not through this
// protocol.

struct DriverCaps
{
    /// What devmgr delivered; its BAR ranges are mapped from here.
    bars: DeliveredDevice,
    /// The device's interrupt, `None` when devmgr delivered none.
    interrupt: Option<DeviceInterrupt>,
    memmgr_ep: u64,
    service_ep: u64,
    devmgr_ep: u64,
    /// The device's DMA capability (`driver_binding::resources::SLOT_DMA`),
    /// through which every buffer the device reaches is mapped.
    dma_ep: u64,
    self_aspace: u64,
    /// RECV on the endpoint devmgr suspends and resumes the driver through.
    control_ep: u64,
}

fn bootstrap_caps(info: &StartupInfo, ipc_buf: *mut u64) -> Option<DriverCaps>
{
    let creator = info.creator_endpoint;
    if creator == 0
    {
        std::os::seraph::log!(error: "no creator endpoint");
        return None;
    }

    // SAFETY: `ipc_buf` is the registered IPC buffer for this thread.
    let Some(device) = (unsafe { DeliveredDevice::receive(creator, ipc_buf) })
    else
    {
        std::os::seraph::log!(error: "device resources not received");
        return None;
    };
    if device.dma == 0
    {
        std::os::seraph::log!(error: "no DMA capability delivered");
        return None;
    }

    Some(DriverCaps {
        interrupt: device.interrupt,
        service_ep: device.service,
        memmgr_ep: info.memmgr_endpoint,
        devmgr_ep: device.devmgr_query,
        dma_ep: device.dma,
        self_aspace: info.self_aspace,
        control_ep: device.control,
        bars: device,
    })
}

/// Map every delivered BAR range into one register window laid out as
/// `layout` says, after checking the ranges are the layout's own
/// ([`RegisterLayout::place`]). Returns the window's virtual address; exits
/// on any failure (the device cannot be driven without its registers).
fn map_register_window(caps: &DriverCaps, layout: &RegisterLayout) -> u64
{
    let ranges = caps.bars.ranges();
    let Some(placed) = layout.place(ranges)
    else
    {
        std::os::seraph::log!(error: "delivered BARs do not match the device's register regions");
        setup_failed();
    };
    let window_pages = layout.window_pages();
    // The BAR mappings live for the driver process's lifetime; the
    // reservation is intentionally never returned to the arena (the
    // ReservedRange has no Drop impl, so falling out of scope is a no-op).
    let Ok(window) = reserve_pages(window_pages)
    else
    {
        std::os::seraph::log!(error: "BAR reserve_pages failed");
        setup_failed();
    };
    let window_va = window.va_start();
    for (range, &offset) in ranges.iter().zip(&placed)
    {
        let Some(range_va) = window_va.checked_add(offset)
        else
        {
            std::os::seraph::log!(error: "BAR range past the address space");
            setup_failed();
        };
        let range_pages = range.bytes.div_ceil(PAGE_SIZE);
        // SAFETY: `window` is a fresh reservation of `window_pages` pages
        // from the per-process arena, and `place` put this range's pages at
        // `offset` inside its BAR's share of it, overlapping no other
        // range's, so the whole-cap mapping covers VA no Rust object or IPC
        // page occupies. `PciTransport` reaches the BARs only through its raw
        // volatile accessors, never a reference, and the reservation is
        // never returned, so the VA stays reserved for the driver's lifetime
        // (`mmio_map` § Safety).
        let mapped = unsafe {
            std::os::seraph::mmio_map_funded(caps.self_aspace, range.cap, range_va, range_pages)
        };
        if let Err(e) = mapped
        {
            std::os::seraph::log!(error: "BAR mmio_map failed, err={e}");
            setup_failed();
        }
    }
    window_va
}

// ── Device info query via devmgr IPC ──────────────────────────────────────

/// Query devmgr for `VirtIO` PCI capability locations via IPC.
///
/// The driver's devmgr endpoint is badged — the badge identifies the
/// device. Devmgr replies in the generic `QUERY_DEVICE_INFO` schema:
/// `word[0]` = kind, `word[1]` = version, `word[2]` = `byte_len`,
/// payload bytes packed into the subsequent data words. The driver
/// verifies kind/version before deserialising.
fn query_device_info(devmgr_ep: u64, ipc_buf: *mut u64) -> VirtioPciStartupInfo
{
    let request = IpcMessage::new(devmgr_labels::QUERY_DEVICE_INFO);
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = match unsafe { ipc::ipc_call(devmgr_ep, &request, ipc_buf) }
    {
        Ok(reply) => reply,
        Err(e) =>
        {
            std::os::seraph::log!(error: "QUERY_DEVICE_INFO failed, err={e}");
            setup_failed();
        }
    };
    if reply.label != 0
    {
        std::os::seraph::log!(error: "QUERY_DEVICE_INFO refused, label={:#x}", reply.label);
        setup_failed();
    }
    match VirtioPciStartupInfo::from_device_info(reply.words())
    {
        Ok(info) => info,
        Err(e) =>
        {
            std::os::seraph::log!(error: "{}", e.describe());
            setup_failed();
        }
    }
}

/// Report the device set up to devmgr (`ipc::report_driver_ready` on the
/// devmgr query cap), immediately before the service loop: devmgr serves
/// this driver's service endpoint only after the report. Logs the
/// `ReadyError` and exits when the call fails or devmgr refuses the report,
/// since devmgr then serves no client this driver.
fn report_ready(devmgr_ep: u64, ipc_buf: *mut u64)
{
    // SAFETY: ipc_buf is the registered IPC buffer.
    if let Err(e) = unsafe { ipc::report_driver_ready(devmgr_ep, ipc_buf) }
    {
        std::os::seraph::log!(error: "DRIVER_READY failed, {e}");
        setup_failed();
    }
}

// ── Memory-cap allocation via memmgr IPC ────────────────────────────────────────

/// Request a single contiguous Memory cap covering `page_count` pages from
/// memmgr. Returns the cap's slot on success. The device reaches the pages
/// only once they are mapped for it ([`virtio_core::dma::map`]).
fn request_memory_caps(memmgr_ep: u64, page_count: u64, ipc_buf: *mut u64) -> Option<u64>
{
    let arg = page_count | (u64::from(memmgr_labels::REQUIRE_CONTIGUOUS) << 32);
    let request = IpcMessage::builder(memmgr_labels::REQUEST_MEMORY_CAPS)
        .word(0, arg)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(memmgr_ep, &request, ipc_buf) }.ok()?;
    if reply.label != memmgr_errors::SUCCESS
    {
        return None;
    }

    // REQUIRE_CONTIGUOUS guarantees exactly one cap covering page_count pages.
    if reply.word(0) != 1
    {
        for &c in reply.caps()
        {
            let _ = syscall::cap_delete(c);
        }
        return None;
    }
    reply.caps().first().copied()
}

// ── Device initialisation ──────────────────────────────────────────────────

/// The result of a step of the device's bring-up; exits, logging why, on a
/// failure, since the driver then has no device to serve.
fn brought_up<T>(step: Result<T, BringUpError>) -> T
{
    match step
    {
        Ok(done) => done,
        Err(e) =>
        {
            std::os::seraph::log!(error: "{e}");
            setup_failed();
        }
    }
}

/// Allocate the backing DMA memory for the virtqueue rings, map it into the
/// driver's address space, and map it for the device. Returns
/// `(ring_addr, ring_va)`, `ring_addr` the rings' device address.
fn allocate_and_map_rings(queue_size: u16, caps: &DriverCaps, ipc_buf: *mut u64) -> (u64, u64)
{
    let ring_pages = virtqueue::ring_pages(queue_size) as u64;
    let Some(ring_memory) = request_memory_caps(caps.memmgr_ep, ring_pages, ipc_buf)
    else
    {
        std::os::seraph::log!(error: "ring memory not allocated");
        setup_failed();
    };
    // The ring mapping lives for the driver process's lifetime; the
    // reservation is intentionally never returned to the arena (the
    // ReservedRange has no Drop impl, so falling out of scope is a no-op).
    let Ok(ring_range) = reserve_pages(ring_pages)
    else
    {
        std::os::seraph::log!(error: "ring reserve_pages failed");
        setup_failed();
    };
    let ring_va = ring_range.va_start();
    // SAFETY: `ring_range` is a fresh reservation from the per-process arena,
    // owned here for the mapping's life: VA no Rust object or IPC page
    // occupies.
    let mapped = unsafe {
        std::os::seraph::mem_map_funded(
            ring_memory,
            caps.self_aspace,
            ring_va,
            0,
            ring_pages,
            syscall::MAP_WRITABLE,
        )
    };
    if let Err(e) = mapped
    {
        std::os::seraph::log!(error: "ring mem_map failed, err={e}");
        setup_failed();
    }
    let Some(ring_bytes) = ring_pages
        .checked_mul(PAGE_SIZE)
        .and_then(|bytes| usize::try_from(bytes).ok())
    else
    {
        std::os::seraph::log!(error: "{ring_pages} ring pages past the address width");
        setup_failed();
    };
    // SAFETY: ring_va is mapped writable, ring_pages * PAGE_SIZE bytes.
    unsafe {
        core::ptr::write_bytes(ring_va as *mut u8, 0, ring_bytes);
    }
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let ring_addr = unsafe {
        virtio_core::dma::map(
            caps.dma_ep,
            ring_memory,
            virtio_core::dma::DEVICE_READS_WRITES,
            ipc_buf,
        )
    };
    let ring_addr = match ring_addr
    {
        Ok(device_addr) => device_addr,
        Err(e) =>
        {
            std::os::seraph::log!(error: "ring memory not mapped for the device, {e}");
            setup_failed();
        }
    };
    (ring_addr, ring_va)
}

/// Set up virtqueue 0 (requestq): allocate ring DMA memory, map it, program
/// the device, and return a `SplitVirtqueue`, its notification offset, and the
/// rings' device address. Exits on any failure (no recovery path).
fn setup_virtqueue(
    transport: &PciTransport,
    interrupt: DeviceInterrupt,
    caps: &DriverCaps,
    ipc_buf: *mut u64,
) -> (SplitVirtqueue, u16, u64)
{
    let queue_size = brought_up(device::size_queue(transport, QUEUE_SIZE));
    let (ring_addr, ring_va) = allocate_and_map_rings(queue_size, caps, ipc_buf);
    brought_up(device::start_queue(
        transport, queue_size, ring_addr, interrupt,
    ));

    // Save notification offset for this queue before changing selection.
    let queue_notify_off = transport.queue_notify_off();
    if !transport.doorbell_in_region(queue_notify_off)
    {
        std::os::seraph::log!(error: "queue doorbell outside the notification region");
        setup_failed();
    }

    let Some((desc_va, avail_va, used_va)) = virtqueue::ring_addresses(ring_va, queue_size)
    else
    {
        std::os::seraph::log!(error: "ring virtual addresses past the address space");
        setup_failed();
    };

    // SAFETY: ring memory is zeroed, properly sized, and exclusively owned.
    // Pointers are aligned: desc_va is page-aligned; avail_va is at desc_va +
    // queue_size*16 (always 2-byte aligned); used_va is at avail_va + 4 + 2*queue_size
    // (always 4-byte aligned for VirtqUsedElem).
    let vq = unsafe {
        SplitVirtqueue::new(
            desc_va as *mut virtqueue::VirtqDesc,
            avail_va as *mut virtqueue::VirtqAvail,
            used_va as *mut virtqueue::VirtqUsed,
            queue_size,
        )
    };
    let Some(vq) = vq
    else
    {
        std::os::seraph::log!(error: "requestq unusable, size={queue_size}");
        setup_failed();
    };

    (vq, queue_notify_off, ring_addr)
}

/// Allocate the data buffer page for block I/O, map it into the driver's
/// address space and for the device, and return its `IoLayout`.
fn setup_io_buffer(caps: &DriverCaps, ipc_buf: *mut u64) -> IoLayout
{
    let Some(data_memory) = request_memory_caps(caps.memmgr_ep, 1, ipc_buf)
    else
    {
        std::os::seraph::log!(error: "data memory not allocated");
        setup_failed();
    };
    // The data mapping lives for the driver process's lifetime; the
    // reservation falls out of scope as a no-op (ReservedRange has no
    // Drop impl).
    let Ok(data_range) = reserve_pages(1)
    else
    {
        std::os::seraph::log!(error: "data reserve_pages failed");
        setup_failed();
    };
    let data_va = data_range.va_start();
    // SAFETY: `data_range` is a fresh reservation from the per-process arena,
    // owned here for the mapping's life: VA no Rust object or IPC page
    // occupies.
    let mapped = unsafe {
        std::os::seraph::mem_map_funded(
            data_memory,
            caps.self_aspace,
            data_va,
            0,
            1,
            syscall::MAP_WRITABLE,
        )
    };
    if let Err(e) = mapped
    {
        std::os::seraph::log!(error: "data mem_map failed, err={e}");
        setup_failed();
    }

    // Fill data buffer with sentinel pattern (0xAA) to detect untouched regions.
    // SAFETY: data_va is mapped writable, one page.
    unsafe { core::ptr::write_bytes(data_va as *mut u8, 0xAA, PAGE_BYTES) };

    // SAFETY: ipc_buf is the registered IPC buffer page.
    let data_addr = unsafe {
        virtio_core::dma::map(
            caps.dma_ep,
            data_memory,
            virtio_core::dma::DEVICE_READS_WRITES,
            ipc_buf,
        )
    };
    let data_addr = match data_addr
    {
        Ok(device_addr) => device_addr,
        Err(e) =>
        {
            std::os::seraph::log!(error: "data memory not mapped for the device, {e}");
            setup_failed();
        }
    };
    let Some(layout) = IoLayout::new(data_va, data_addr)
    else
    {
        std::os::seraph::log!(error: "data page addresses past the address width");
        setup_failed();
    };
    layout
}

// ── Service loop ───────────────────────────────────────────────────────────

/// Long-lived driver runtime state: the data-buffer layout, virtqueue, PCI
/// transport, IRQ plumbing, and partition table that every request needs.
pub struct BlkRuntime<'a>
{
    pub layout: &'a IoLayout,
    pub vq: &'a mut SplitVirtqueue,
    pub transport: &'a PciTransport,
    pub queue_notify_off: u16,
    /// Notification the interrupt-service thread signals after each
    /// delivery it acknowledged and each interrupt its timed ISR read finds
    /// ([`start_isr_thread`]); the request path waits on it.
    pub completion: u64,
    /// When the interrupt-service thread last signalled `completion`, which
    /// it records before each signal; a slow request's line reads it.
    pub relays: Arc<io::Relays>,
    /// Un-badged cap on this driver's service endpoint, which the grant caps
    /// and the region caps of whole-disk registrants are derived from, and
    /// which anchors each partition grant's endpoint
    /// ([`grant_endpoint`]).
    pub service_ep: u64,
    /// The wait set over the service endpoint and every live grant's endpoint,
    /// which the service loop waits on ([`next_turn`]); a member's badge is its
    /// grant's partition badge, and [`SERVICE_MEMBER`] the service endpoint's.
    wait_set: u64,
    /// The thread that maps each registered region for the device and unmaps it
    /// at its end.
    dma: Arc<Dma>,
    /// The partition grants and the registered regions, with the
    /// capabilities the driver keeps for each region. Only this thread
    /// touches it: the sweeper thread hands it each post as a request
    /// ([`start_sweeper`]).
    grants: Grants<RegionCaps, GrantEndpoint>,
    /// The event queues the regions' liveness bindings post to, made as
    /// registrations need them ([`SweepQueues`]).
    sweep: SweepQueues,
    /// The wait set over the sweep queues, which the sweeper thread waits on
    /// ([`start_sweeper`]); each queue's member badge is its capability.
    sweep_set: u64,
    /// The reaper thread's queue, which every ended region's capabilities and
    /// every retired grant's endpoint are handed to.
    reaper: Arc<Reaper>,
    /// Logical block size and capacity; every wire LBA and count is in
    /// these blocks.
    geometry: Geometry,
    /// Set once [`quiesce_device`] has reset the device after a lost
    /// request; every later transfer is answered `DEVICE_FAULT`.
    device_faulted: bool,
    /// What the device was set up with, for each `RESUME` to set it up again.
    setup: Setup,
    /// The interrupt-service thread, which stands still while the device is
    /// down.
    isr: IsrThread,
    /// The device's interrupt, which is unbound while the device is down.
    interrupt: BoundInterrupt,
    /// Whether a system sleep holds the device.
    hold: Hold,
}

/// Start the interrupt-service thread, which runs
/// [`virtio_core::isr::serve_until_paused`] over `irq_notification`, the
/// notification `interrupt` is bound to: it acknowledges every delivery of a
/// wired line at once, a request in flight or not, and signals `completion` for
/// the request path, recording each signal's time in `relays` first. Each time
/// the service loop pauses it, it says so and waits to be started again, with
/// the interrupt as it is bound then. `None` when the thread did not start.
fn start_isr_thread(
    transport: PciTransport,
    mut interrupt: DeviceInterrupt,
    irq_notification: u64,
    completion: u64,
    relays: Arc<io::Relays>,
) -> Option<IsrThread>
{
    let (say_stopped, stopped) = channel();
    let (start, started) = channel();
    std::thread::Builder::new()
        .spawn(move || {
            loop
            {
                virtio_core::isr::serve_until_paused(
                    &transport,
                    interrupt,
                    irq_notification,
                    || {
                        relays.stamp();
                        let _ = syscall::notification_send(completion, 1);
                    },
                    isr_line_report,
                    isr_diag,
                );
                // The other ends are the service loop's, which never returns.
                if say_stopped.send(()).is_err()
                {
                    return;
                }
                let Ok(bound) = started.recv()
                else
                {
                    return;
                };
                interrupt = bound;
            }
        })
        .ok()?;
    Some(IsrThread {
        notification: irq_notification,
        stopped,
        start,
        parked: false,
    })
}

/// Line-report hook of the interrupt-service loop: one line at its wired
/// line's first delivery, at a run of interrupts the line did not deliver, and
/// at the line's next delivery after such a run.
fn isr_line_report(report: virtio_core::isr::LineReport)
{
    match report
    {
        virtio_core::isr::LineReport::FirstDelivery { ended_run } =>
        {
            std::os::seraph::log!("interrupt: first delivery on the wired line");
            if let Some(interrupts) = ended_run
            {
                std::os::seraph::log!(
                    "interrupt: delivery resumed on the wired line after {interrupts} interrupts"
                );
            }
        }
        virtio_core::isr::LineReport::Undelivered { interrupts } =>
        {
            std::os::seraph::log!(
                warn: "interrupt: no delivery on the wired line for {interrupts} interrupts"
            );
        }
        virtio_core::isr::LineReport::Resumed { interrupts } =>
        {
            std::os::seraph::log!(
                "interrupt: delivery resumed on the wired line after {interrupts} interrupts"
            );
        }
    }
}

/// Diagnostic hook of the interrupt-service loop's `RecvGuard`: one line at
/// the start of a failure streak, one more before the fatal exit, which this
/// hook makes itself, with the guard's code, so the log sender sends that line
/// first.
fn isr_diag(stage: ipc::recv_guard::RecvFailureStage, err: i64)
{
    match stage
    {
        ipc::recv_guard::RecvFailureStage::First =>
        {
            std::os::seraph::log!(warn: "interrupt: receive failing, err={err}");
        }
        ipc::recv_guard::RecvFailureStage::Fatal =>
        {
            std::os::seraph::log!(error: "interrupt: receive wedged, err={err}");
            std::process::exit(ipc::recv_guard::EXIT_RECV_WEDGE.cast_signed());
        }
    }
}

/// A client's request the gate admitted.
type Request<'a> = Admitted<'a, Op>;

/// The badge of the service endpoint's member in the service loop's wait set,
/// which no partition badge is.
const SERVICE_MEMBER: u64 = 0;

/// Create the service loop's wait set, with room for every grant's endpoint
/// beside the service endpoint, which it adds. Exits when it cannot be made,
/// since the driver would then serve no partition.
fn service_wait_set(service_ep: u64) -> u64
{
    let members = syscall_abi::WAIT_SET_MAX_MEMBERS;
    let set = std::os::seraph::object_slab_retype(
        std::os::seraph::wait_set_retype_bytes(u64::from(members)),
        |slab| syscall::wait_set_create(slab, members).ok(),
    );
    let Some(set) = set
    else
    {
        std::os::seraph::log!(error: "service wait set not created");
        setup_failed();
    };
    if let Err(e) = syscall::wait_set_add(set, service_ep, SERVICE_MEMBER)
    {
        std::os::seraph::log!(error: "service endpoint not added to its wait set, err={e}");
        setup_failed();
    }
    set
}

/// Send `reply`'s reply when one is set, settle the grant it carried
/// ([`Grants::settle_delivery`]), and receive the next request into `msg`
/// (README § Service order): the service endpoint's when one waits there, or else
/// one request of the endpoint whose turn it is among those that hold any,
/// which the wait set returns in rotation. `Ok(false)` when the endpoint it
/// returned was drained meanwhile, or is the service endpoint, which the next
/// turn tries first.
///
/// While a system sleep holds the device ([`Hold`]) the service endpoint alone is
/// received on, so a grant's requests wait on its endpoint until the device is
/// up.
///
/// The set is asked anew each turn and the member looked up in the grants as
/// they are, so an endpoint retired in the turn before is never received on.
fn next_turn(
    rt: &mut BlkRuntime,
    reply: &mut Reply,
    ipc_buf: *mut u64,
    msg: &mut IpcMessage,
) -> Result<bool, i64>
{
    let mut receive = |endpoint: u64, reply: &mut Reply, timeout_ms: u64| {
        // SAFETY: ipc_buf is the registered IPC buffer page.
        let got = unsafe { next_request_timeout(endpoint, reply, ipc_buf, timeout_ms, msg) };
        match got
        {
            Ok(()) => Ok(true),
            Err(e) if e == syscall_abi::SyscallError::WouldBlock as i64 => Ok(false),
            Err(e) => Err(e),
        }
    };
    let got = receive(rt.service_ep, reply, syscall::WAIT_TRY_ONCE);
    // The last turn's reply is sent, whether or not a request came: a
    // partition grant whose reply did not reach its caller is retired before
    // any request is served.
    let delivery = if reply.undelivered()
    {
        Delivery::Lost
    }
    else
    {
        Delivery::Delivered
    };
    if let Some((badge, endpoint)) = rt.grants.settle_delivery(delivery)
    {
        end_grant(rt.wait_set, &rt.dma, badge, endpoint);
    }
    if got?
    {
        return Ok(true);
    }
    if rt.hold.held()
    {
        // 0: with no bound.
        return receive(rt.service_ep, reply, 0);
    }
    let member = syscall::wait_set_wait(rt.wait_set)?;
    match rt.grants.endpoint(member)
    {
        Some(endpoint) => receive(endpoint.cap, reply, syscall::WAIT_TRY_ONCE),
        None => Ok(false),
    }
}

/// Handle incoming IPC requests on the service endpoint and on the partition
/// grants' ([`next_turn`]).
fn service_loop(ipc_buf: *mut u64, rt: &mut BlkRuntime) -> !
{
    std::os::seraph::log!("ready");
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_pool::log_recv_failure);
    let mut reply = Reply::in_wait_set();
    let mut msg = IpcMessage::new(0);
    loop
    {
        match next_turn(rt, &mut reply, ipc_buf, &mut msg)
        {
            Ok(true) => guard.on_success(),
            Ok(false) => continue,
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        }

        // The driver's own threads send on badges of a kind no client's cap
        // carries, which has a table of its own.
        if Badge::from_raw(msg.badge).kind() == blk_labels::DRIVER
        {
            match gate(&virtio_blk::OWN_TABLE, &msg)
            {
                Ok(admitted) => match admitted.op()
                {
                    OwnOp::Sweep => handle_sweep(&admitted, rt, &mut reply),
                    OwnOp::Mapped => handle_mapped(&admitted, rt, &mut reply),
                    OwnOp::Suspend =>
                    {
                        let (hold, code) = rt.hold.suspend(|| rt.take_down());
                        rt.hold = hold;
                        reply.set_status(code);
                    }
                    OwnOp::Resume =>
                    {
                        let (hold, code) = rt.hold.resume(|| rt.bring_up());
                        rt.hold = hold;
                        reply.set_status(code);
                    }
                },
                Err(refused) => reply.set(refused.reply()),
            }
            continue;
        }
        match gate(&blk_labels::TABLE, &msg)
        {
            Ok(admitted) => serve(&admitted, rt, &mut reply),
            Err(refused) => reply.set(refused.reply()),
        }
    }
}

/// Serve the request `msg` the gate admitted.
fn serve(msg: &Request<'_>, rt: &mut BlkRuntime, reply: &mut Reply)
{
    match msg.op()
    {
        Op::ReadRegion =>
        {
            reply.set_status(region_transfer(msg, rt, io::IoDirection::Read));
        }
        Op::WriteRegion =>
        {
            reply.set_status(region_transfer(msg, rt, io::IoDirection::Write));
        }
        Op::GetGeometry => handle_get_geometry(msg, rt, reply),
        Op::RegisterRegion => handle_register_region(msg, rt, reply),
        Op::UnregisterRegion => handle_unregister_region(msg, rt, reply),
        Op::RegionState => handle_region_state(msg, rt, reply),
        Op::RegisterPartition => handle_register_partition(msg, rt, reply),
        Op::RetirePartition => handle_retire_partition(msg, rt, reply),
    }
}

/// Delete every cap in `caps` from the driver's `CSpace`: caps a handler
/// was given or made and neither keeps nor returns, which would otherwise
/// accumulate there for the driver's lifetime.
fn drop_caps(caps: &[u64])
{
    for &cap in caps
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// A checked region transfer, for its slow-request line: its direction, its
/// first `VirtIO` sector, its length in logical blocks, and the region cap's
/// badge.
struct Transfer
{
    dir: io::IoDirection,
    sector: u64,
    block_count: u64,
    badge: u64,
}

/// Log `transfer` while it is still in flight `so_far` after its submission,
/// once it has been for [`virtio_blk::STALLED_REQUEST`] (README § Slow
/// requests).
fn log_in_flight(transfer: &Transfer, so_far: Duration)
{
    std::os::seraph::log!(
        warn: "request in flight: {} blocks={} sector={} badge={:#x} time={} ms",
        transfer.dir.name(),
        transfer.block_count,
        transfer.sector,
        transfer.badge,
        so_far.as_millis()
    );
}

/// Log `transfer` when its `timing` reached [`virtio_blk::SLOW_REQUEST`]
/// (README § Slow requests).
fn log_if_slow(transfer: &Transfer, timing: &RequestTiming)
{
    if timing.is_slow()
    {
        std::os::seraph::log!(
            warn: "slow request: {} blocks={} sector={} badge={:#x} {timing}",
            transfer.dir.name(),
            transfer.block_count,
            transfer.sector,
            transfer.badge
        );
    }
}

/// The size in bytes of the Memory cap `mem_cap`, checked to carry the
/// `required` rights: `MAP`, and `MAP|WRITE` when the device writes into it;
/// `Err` carries `INVALID_MEMORY_CAP` for any other cap.
fn memory_cap_size(mem_cap: u64, required: u64) -> Result<u64, u64>
{
    let invalid = ipc::blk_errors::INVALID_MEMORY_CAP;
    let tag_rights =
        syscall::cap_info(mem_cap, syscall::CAP_INFO_TAG_RIGHTS).map_err(|_| invalid)?;
    // The tag is the high half whole: a tag word with bits past the tag's
    // `u8` set names no Memory cap, rather than truncating to one.
    let tag = tag_rights >> 32;
    let rights = tag_rights & 0xFFFF_FFFF;
    if tag != u64::from(syscall::CAP_TAG_MEMORY) || (rights & required) != required
    {
        return Err(invalid);
    }
    syscall::cap_info(mem_cap, syscall::CAP_INFO_MEMORY_SIZE).map_err(|_| invalid)
}

/// Resolve the run of `block_count` logical blocks starting at
/// caller-relative `lba` to its absolute starting LBA, checking that the
/// whole run lies within the caller badge's partition or the device:
/// [`resolve_lba`] checks one LBA, so the run's inclusive end is checked too.
fn resolve_run(badge: u64, lba: u64, block_count: u64, rt: &BlkRuntime) -> Result<u64, u64>
{
    let absolute = resolve_lba(badge, lba, rt)?;
    let last_relative = lba.saturating_add(block_count.saturating_sub(1));
    if resolve_lba(badge, last_relative, rt).is_err()
    {
        return Err(ipc::blk_errors::OUT_OF_BOUNDS);
    }
    Ok(absolute)
}

/// Stop the device after it lost a request, so the device reaches no
/// region's frames through the lost chain, before the request is answered.
///
/// A reset the device acknowledges ends its access to the virtqueue and the
/// buffers it describes (`VirtIO` 1.2 §2.4.1). The driver then fails stop:
/// `device_faulted` answers every later transfer with `DEVICE_FAULT`, so a
/// client gets an error rather than a call nobody receives. A device that
/// does not acknowledge the reset may still DMA into the region, so the
/// driver exits without replying rather than tell the client the transfer
/// ended while the device may still write; the region's frames stay out of
/// memmgr's pool until devmgr's withdrawal of the driver lets them go
/// (docs/device-management.md § DMA-Safe Teardown).
fn quiesce_device(rt: &mut BlkRuntime)
{
    if !device::reset(rt.transport)
    {
        std::os::seraph::log!(error: "request lost, device reset unacknowledged");
        // Not a bare thread exit, which would not wait for the log sender to
        // send the line above.
        std::process::exit(1);
    }
    std::os::seraph::log!(error: "request lost, device reset and faulted");
    rt.device_faulted = true;
}

/// Translate a caller-supplied, partition-relative LBA (in logical blocks)
/// into an absolute device LBA, enforcing per-badge partition bounds.
/// Returns a [`blk_errors`] code on rejection.
///
/// Badge semantics:
/// * A client badge carrying [`MOUNT_AUTHORITY`] → whole-disk read;
///   bounded only by device capacity. Held by callers (currently just
///   vfsd) that need to walk the partition table before partitioning is
///   complete.
/// * A partition badge (`blk_labels::partition_badge`) issued by
///   [`handle_register_partition`]; bounded by the registered partition,
///   and refused once retired.
/// * Any other badge, 0 among them → rejected.
fn resolve_lba(badge: u64, lba: u64, rt: &BlkRuntime) -> Result<u64, u64>
{
    let bound = match rt.grants.scope(badge)
    {
        // MOUNT_AUTHORITY holders read the whole disk directly,
        // bounded only by device capacity.
        Some(Scope::WholeDisk) if lba < rt.geometry.capacity => return Ok(lba),
        Some(Scope::Partition(bound)) => bound,
        Some(Scope::WholeDisk) | None => return Err(ipc::blk_errors::OUT_OF_BOUNDS),
    };
    if lba >= bound.length_lba
    {
        return Err(ipc::blk_errors::OUT_OF_BOUNDS);
    }
    let absolute = bound.base_lba.saturating_add(lba);
    if absolute >= rt.geometry.capacity
    {
        return Err(ipc::blk_errors::OUT_OF_BOUNDS);
    }
    Ok(absolute)
}

/// Handle a `REGISTER_PARTITION` request.
///
/// Authority: the gate admits a client badge carrying [`MOUNT_AUTHORITY`]
/// alone. A partition badge carries no right: it is already
/// partition-scoped and has no authority to create additional scopes.
///
/// Data words: `[base_lba, length_lba]`, in logical
/// blocks. The driver registers the range as a new grant under a fresh badge
/// ([`Grants::register_partition`]) on an endpoint of its own
/// ([`grant_endpoint`]), which joins the service loop's wait set, and returns
/// the partition cap, a `SEND_GRANT` on that endpoint badged with the
/// partition badge, in `caps[0]` of the reply, and the grant cap, a `SEND` on
/// the service endpoint badged with the grant badge, in `caps[1]`.
/// Server-side derivation is required because
/// [`MOUNT_AUTHORITY`] caps are badged and the kernel rejects
/// re-badging of a badged source — the caller cannot mint partition
/// caps itself.
fn handle_register_partition(msg: &Request<'_>, rt: &mut BlkRuntime, out: &mut Reply)
{
    let base_lba = msg.word(0);
    let length_lba = msg.word(1);

    // Bound must fit inside device capacity.
    let end = base_lba.saturating_add(length_lba);
    let made = (end <= rt.geometry.capacity)
        .then(|| make_grant(rt, base_lba, length_lba))
        .flatten();
    let Some((identity, partition_cap, grant_cap)) = made
    else
    {
        out.set_status(ipc::blk_errors::REGISTER_REJECTED);
        return;
    };

    // The reply carries the grant's only caps: when it is not delivered, the
    // send deletes them and the service loop's next turn retires the grant
    // (`Grants::settle_delivery`).
    let reply = IpcMessage::builder(ipc::blk_errors::SUCCESS)
        .cap(partition_cap)
        .cap(grant_cap)
        .build();
    out.set_or_delete_caps(reply);
    rt.grants.await_delivery(identity);
}

/// What the driver keeps for a partition grant: its endpoint, and the memory
/// run the endpoint was made from when that run is the endpoint's alone, to be
/// given back once the endpoint is gone.
struct GrantEndpoint
{
    cap: u64,
    run: Option<ObjectGrant>,
}

/// Make the endpoint a grant's holder sends on, beneath the driver's service
/// endpoint in the derivation tree (`SYS_CAP_CREATE`'s anchor), so devmgr's
/// revoke of the service endpoint at the driver's withdrawal takes it and
/// every cap minted from it (docs/device-management.md § DMA-Safe Teardown).
///
/// # Errors
/// The kernel's refusal, or 0 when the endpoint's memory was not had.
fn grant_endpoint(service_ep: u64) -> Result<GrantEndpoint, i64>
{
    let mut refusal = 0;
    let made = std::os::seraph::endpoint_retype_bytes().and_then(|bytes| {
        std::os::seraph::object_slab_retype_reclaimable(bytes, |slab| {
            syscall::cap_create_endpoint_anchored(slab, service_ep)
                .map_err(|e| refusal = e)
                .ok()
        })
    });
    made.map(|(cap, run)| GrantEndpoint { cap, run })
        .ok_or(refusal)
}

/// Make a grant of `[base_lba, base_lba + length_lba)`, which lies on the
/// device: the capability slots it takes ([`headroom::hold`]), room in the
/// devmgr thread's and the reaper's queues for its end, its endpoint, its entry in the
/// table, its two caps, and its endpoint's place in the service loop's wait set. Returns its
/// identity, its partition cap and its grant cap; `None`, with the step logged
/// and nothing of the grant left but what the reaper still has to delete, when
/// a step fails.
fn make_grant(rt: &mut BlkRuntime, base_lba: u64, length_lba: u64) -> Option<(u64, u64, u64)>
{
    if !headroom::hold()
    {
        std::os::seraph::log!(warn: "partition grant not made: no capability slots");
        return None;
    }
    settle_reaped(rt);
    if !job_room(rt) || !rt.reaper.promise()
    {
        std::os::seraph::log!(warn: "partition grant not made: no room for its end");
        return None;
    }
    let endpoint = match grant_endpoint(rt.service_ep)
    {
        Ok(endpoint) => endpoint,
        Err(e) =>
        {
            std::os::seraph::log!(warn: "partition grant not made: no endpoint, err={e}");
            rt.reaper.withdraw();
            return None;
        }
    };
    let cap = endpoint.cap;
    let identity = match rt.grants.register_partition(base_lba, length_lba, endpoint)
    {
        Ok(identity) => identity,
        Err(refused) =>
        {
            std::os::seraph::log!(
                warn: "partition grant not made: the range is empty or the table full"
            );
            // Nothing was derived from it.
            drop_caps(&[refused.cap]);
            if let Some(run) = refused.run
            {
                std::os::seraph::object_slab_release(run);
            }
            rt.reaper.withdraw();
            return None;
        }
    };
    // The table mints no identity past the badge's field.
    let badge = blk_labels::partition_badge(identity).unwrap_or(0);
    let partition_cap = syscall::cap_derive_badge(cap, syscall::RIGHTS_EP_SEND_GRANT, badge);
    let grant_cap = syscall::cap_derive_badge(
        rt.service_ep,
        syscall::RIGHTS_EP_SEND,
        blk_labels::grant_badge(identity).unwrap_or(0),
    );
    let joined = syscall::wait_set_add(rt.wait_set, cap, badge);
    if let (Ok(partition_cap), Ok(grant_cap), Ok(())) = (partition_cap, grant_cap, joined)
    {
        return Some((identity, partition_cap, grant_cap));
    }
    std::os::seraph::log!(
        warn: "partition grant not made: partition cap {partition_cap:?}, grant cap {grant_cap:?}, \
         member {joined:?}"
    );
    drop_caps(&[partition_cap.unwrap_or(0), grant_cap.unwrap_or(0)]);
    if let Some(endpoint) = rt.grants.retire(identity, |_, _, _| {})
    {
        end_grant(rt.wait_set, &rt.dma, badge, endpoint);
    }
    None
}

/// Make room among the devmgr thread's jobs for one more grant or region beside
/// those the driver holds something for ([`Grants::held`]).
fn job_room(rt: &BlkRuntime) -> bool
{
    rt.dma.room_for(rt.grants.held().saturating_add(1))
}

/// End the endpoint of the grant whose partition badge was `badge`, which has
/// left the table: take it from the service loop's wait set, so no request
/// queued on it is served, and hand it to the reaper thread, which deletes it
/// with every copy of the grant's partition cap and region caps, once the
/// outcome of each region of the grant is signalled ([`Dma::end_grant`]). The
/// callers still queued on it then fail.
fn end_grant(wait_set: u64, dma: &Dma, badge: u64, endpoint: GrantEndpoint)
{
    // Refused for a grant whose registration failed before its endpoint
    // joined the set.
    let _ = syscall::wait_set_remove(wait_set, endpoint.cap);
    dma.end_grant(
        badge,
        Reap::new(
            Ending::Grant {
                badge,
                run: endpoint.run,
            },
            [(endpoint.cap, End::Revoke), (0, End::Delete)],
        ),
    );
}

/// Handle a `BLK_GET_GEOMETRY` request: reply the logical block size and
/// the caller's addressable length in blocks, the whole device for a
/// [`MOUNT_AUTHORITY`] badge and the registered range for a partition badge.
///
/// A badge naming no range (never registered, or retired) is answered
/// `OUT_OF_BOUNDS`. The geometry is fixed for the device's life, so a client
/// reads it once.
///
/// [`MOUNT_AUTHORITY`]: ipc::blk_labels::MOUNT_AUTHORITY
fn handle_get_geometry(msg: &Request<'_>, rt: &BlkRuntime, out: &mut Reply)
{
    let length = match rt.grants.scope(msg.badge())
    {
        Some(Scope::WholeDisk) => Some(rt.geometry.capacity),
        Some(Scope::Partition(bound)) => Some(bound.length_lba),
        None => None,
    };
    out.set(match length
    {
        Some(length) => IpcMessage::builder(ipc::blk_errors::SUCCESS)
            .word(0, u64::from(rt.geometry.block_size))
            .word(1, length)
            .build(),
        None => IpcMessage::new(ipc::blk_errors::OUT_OF_BOUNDS),
    });
}

// ── Registered regions ─────────────────────────────────────────────────────

/// What the driver keeps for a registered region: the Memory cap the client
/// sent, from which devmgr's copy for the mapping is derived; the region root,
/// the badged SEND the client's region cap is derived from; and the parent of
/// the region's liveness Notification, on which the driver signals the client,
/// whose child carries WAIT alone. The reaper ends the first two at the region's
/// end; the third is kept until the client's child is gone, so an outcome is never
/// taken from it, and the service loop deletes it then.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RegionCaps
{
    memory: u64,
    root: u64,
    liveness: u64,
}

/// What an end handed to the reaper thread is of.
enum Ending
{
    /// The capabilities of the region that was registered under this
    /// identifier, but for its liveness cap.
    Region(RegionId),
    /// The endpoint of the retired grant whose partition badge was `badge`, with
    /// the memory run to give back once it is gone ([`GrantEndpoint`]).
    Grant
    {
        badge: u64,
        run: Option<ObjectGrant>,
    },
}

/// What the reaper thread reports finished ([`settle_reaped`]).
enum Reaped
{
    /// The end of the region that was registered under this identifier.
    Region(RegionId),
    /// The end of the retired grant whose partition badge this was.
    Grant(u64),
}

/// The reaper of ended regions' capabilities and retired grants' endpoints.
///
/// A client derives what it likes from its partition cap, its region cap and its
/// Memory cap, so how long a revoke or a delete of them takes is the client's
/// choice. The service loop therefore ends the region's or grant's place in the
/// table itself, and leaves the capabilities to this thread, which gets them once
/// the device's reach has ended ([`Dma`]).
type Reaper = cap_reaper::Reaper<Ending, Reaped, 2>;

/// Start the reaper thread. Exits when it cannot be started, since the
/// capabilities of ended regions and grants would then accumulate.
fn start_reaper() -> Arc<Reaper>
{
    let reaper = Reaper::start("blk-reap", |ending, _| {
        Some(match ending
        {
            Ending::Region(id) => Reaped::Region(id),
            Ending::Grant { badge, run } =>
            {
                if let Some(run) = run
                {
                    std::os::seraph::object_slab_release(run);
                }
                Reaped::Grant(badge)
            }
        })
    });
    let Ok(reaper) = reaper
    else
    {
        std::os::seraph::log!(error: "region reaper thread not started");
        setup_failed();
    };
    reaper
}

/// Take what the reaper thread has done, so each region it finished with whose
/// client has dropped its liveness cap is charged to that client no more, and each
/// grant with no such region left counts against [`blk_server::MAX_GRANTS`] no
/// more.
fn settle_reaped(rt: &mut BlkRuntime)
{
    while let Some(done) = rt.reaper.take_done()
    {
        match done
        {
            Reaped::Region(id) =>
            {
                if let Some(kept) = rt.grants.reaped(id)
                {
                    drop_caps(&[kept.liveness]);
                }
            }
            Reaped::Grant(badge) => rt.grants.grant_reaped(badge),
        }
    }
}

/// Handle a `BLK_REGISTER_REGION` request (README § Label 6:
/// `BLK_REGISTER_REGION`): register the region the Memory cap in `caps[0]`
/// covers ([`register_region`]) and reply its region cap and its liveness
/// cap, before devmgr has mapped it. A refused request deletes the Memory cap, of which
/// the client keeps its own copy.
fn handle_register_region(msg: &Request<'_>, rt: &mut BlkRuntime, out: &mut Reply)
{
    // A request whose cap transfer failed arrives with none; slot 0 names no
    // Memory cap, so it is refused as one.
    let mem_cap = msg.caps().first().copied().unwrap_or(0);
    match register_region(msg, mem_cap, rt)
    {
        // A reply the client cannot take deletes both caps; the liveness
        // child's deletion leaves its parent the sole reference, whose post
        // unregisters the region.
        Ok((region_cap, liveness_cap)) => out.set_or_delete_caps(
            IpcMessage::builder(ipc::blk_errors::SUCCESS)
                .cap(region_cap)
                .cap(liveness_cap)
                .build(),
        ),
        Err(code) =>
        {
            drop_caps(&[mem_cap]);
            out.set_status(code);
        }
    }
}

/// Register the region `mem_cap` covers for the caller's partition, and
/// return the client's region cap and liveness cap; `Err` carries the
/// `blk_errors` code to reply.
///
/// The caller is a partition or whole-disk badge, and the access `data[0]`
/// names needs `MAP`, and `MAP|WRITE` when the device writes. The region
/// takes an identifier and the room for its entry in the [`RegionTable`],
/// room in the devmgr thread's queue for its mapping and its end and in the
/// reaper's for its capabilities, and a place in a sweep queue
/// ([`sweep_queue`]), so it is paid for before it is made live and handed over to
/// be mapped for the device ([`make_region`]). Each step that fails undoes the
/// ones before it, and every refusal for want of room is `REGION_LIMIT`. The
/// driver keeps `mem_cap` while the region stands.
///
/// [`RegionTable`]: blk_server::RegionTable
fn register_region(msg: &Request<'_>, mem_cap: u64, rt: &mut BlkRuntime)
-> Result<(u64, u64), u64>
{
    // A whole-disk or registered partition badge, a retired one refused.
    let partition = msg.badge();
    if rt.grants.scope(partition).is_none()
    {
        return Err(ipc::blk_errors::OUT_OF_BOUNDS);
    }
    if rt.device_faulted
    {
        return Err(ipc::blk_errors::DEVICE_FAULT);
    }
    let access = RegionAccess::from_wire(msg.word(0)).ok_or(ipc::blk_errors::INVALID_MEMORY_CAP)?;
    let required = if access.device_writes()
    {
        syscall::RIGHTS_MEM_MAP_RW
    }
    else
    {
        syscall::RIGHTS_MEM_MAP
    };
    let len = memory_cap_size(mem_cap, required)?;
    if len == 0
    {
        return Err(ipc::blk_errors::INVALID_MEMORY_CAP);
    }
    if !headroom::hold()
    {
        return Err(ipc::blk_errors::REGION_LIMIT);
    }
    settle_reaped(rt);
    let id = rt
        .grants
        .admit_region(partition)
        .map_err(|refusal| match refusal
        {
            RegionRefusal::NoScope => ipc::blk_errors::OUT_OF_BOUNDS,
            RegionRefusal::Limit => ipc::blk_errors::REGION_LIMIT,
        })?;
    if !job_room(rt) || !rt.reaper.promise()
    {
        return Err(ipc::blk_errors::REGION_LIMIT);
    }
    let region = Region {
        partition,
        mapping: Mapping::Pending,
        len,
        access,
    };
    let made = make_region(rt, id, mem_cap, region);
    if made.is_err()
    {
        rt.reaper.withdraw();
    }
    made
}

/// The steps of [`register_region`] once `region` is admitted as `id`: make its
/// capabilities ([`region_caps`]), make it live, and hand it to the devmgr thread
/// to be mapped.
fn make_region(
    rt: &mut BlkRuntime,
    id: RegionId,
    mem_cap: u64,
    region: Region,
) -> Result<(u64, u64), u64>
{
    let queue = sweep_queue(rt).ok_or(ipc::blk_errors::REGION_LIMIT)?;
    // A holder's region cap is minted on its grant's endpoint, so its transfers
    // wait their grant's turn, and a whole-disk registrant's on the service
    // endpoint.
    let endpoint = rt
        .grants
        .endpoint(region.partition)
        .map_or(rt.service_ep, |grant| grant.cap);
    let (kept, region_cap, liveness_cap) =
        region_caps(endpoint, id, mem_cap, queue).ok_or(ipc::blk_errors::REGION_LIMIT)?;
    // The binding is made: it awaits its post on `queue`, which `place`
    // found with room.
    let _ = rt.sweep.bound(queue);
    if let Err(kept) = rt.grants.insert_region(id, region, kept)
    {
        // `admit` took the identifier and the entry's room, and nothing has
        // changed the table since; refused all the same, the binding's post
        // names no live region and is dropped.
        // The caller deletes `mem_cap` with the refusal; no client has held
        // the caps made here.
        drop_caps(&[region_cap, kept.root, liveness_cap, kept.liveness]);
        return Err(ipc::blk_errors::REGION_LIMIT);
    }
    rt.dma.map_region(region.partition, id, kept, region.access);
    Ok((region_cap, liveness_cap))
}

/// Make the capabilities of the region `id` names: the region root, a SEND
/// on `endpoint` badged [`RegionId::badge`], and the client's copy
/// of it; and the liveness Notification's parent and its child, which carries
/// WAIT alone, the parent bound to the sweep queue `queue` with the region's correlator
/// (`SYS_CAP_BIND_SOLE_REFERENCE`) last, so a region whose capabilities exist
/// is always bound. Returns what the driver keeps, with `memory` among it,
/// and the client's two caps; `None`, with every cap made here deleted and
/// no binding made, when a derivation, the Notification's funding, or the
/// binding fails.
fn region_caps(
    endpoint: u64,
    id: RegionId,
    memory: u64,
    queue: u64,
) -> Option<(RegionCaps, u64, u64)>
{
    let root = syscall::cap_derive_badge(endpoint, syscall::RIGHTS_EP_SEND, id.badge()).ok()?;
    let Ok(region_cap) = syscall::cap_derive(root, syscall::RIGHTS_EP_SEND)
    else
    {
        drop_caps(&[root]);
        return None;
    };
    let liveness =
        std::os::seraph::object_slab_retype(std::os::seraph::NOTIFICATION_RETYPE_BYTES, |slab| {
            syscall::cap_create_notification(slab).ok()
        });
    let Some(liveness) = liveness
    else
    {
        drop_caps(&[region_cap, root]);
        return None;
    };
    // The client waits on its copy for what the driver signals, and cannot
    // signal it. A wait holds no reference that keeps the binding from posting.
    let child = syscall::cap_derive(liveness, syscall::RIGHTS_NTF_WAIT).ok();
    let bound = child.is_some()
        && syscall::cap_bind_sole_reference(liveness, queue, id.correlator()).is_ok();
    let Some(child) = child.filter(|_| bound)
    else
    {
        drop_caps(&[child.unwrap_or(0), liveness, region_cap, root]);
        return None;
    };
    Some((
        RegionCaps {
            memory,
            root,
            liveness,
        },
        region_cap,
        child,
    ))
}

/// Run the transfer a `BLK_READ_REGION` (`dir` = [`io::IoDirection::Read`])
/// or `BLK_WRITE_REGION` (`dir` = [`io::IoDirection::Write`]) request on a
/// region cap names (README § Label 7: `BLK_READ_REGION`), and return the
/// reply label.
///
/// `data[0]` is the LBA within the region's partition, `data[1]` the block
/// count and `data[2]` the byte offset in the region; the run must lie within
/// the partition and within the region ([`Region::span`]), and a read needs a
/// region the device writes. The chain is programmed at the region's device
/// address plus the offset, with no call to devmgr; a region devmgr has not
/// mapped answers how it stands ([`Mapping::state`]), and while a system sleep
/// holds the device any other is `REGION_PENDING`. A request the device
/// loses quiesces it ([`quiesce_device`]); the region stays registered. A
/// request slower than [`virtio_blk::SLOW_REQUEST`] is logged with its
/// device time (README § Slow requests).
///
/// A region whose kept Memory cap no longer answers `cap_info` is
/// ended ([`Dma::end_region`]) and the request answered
/// `OUT_OF_BOUNDS`, before the device is programmed: its client revoked the
/// cap it registered, devmgr's copy with it. devmgr holds the frames out of
/// memmgr's pool until the unregistration's `DMA_UNMAP`
/// (docs/device-management.md § DMA-Safe Teardown), so the check is what
/// ends such a region at its next transfer, rather than once its client
/// unregisters it or dies.
fn region_transfer(msg: &Request<'_>, rt: &mut BlkRuntime, dir: io::IoDirection) -> u64
{
    let Some(id) = RegionId::from_correlator(msg.identity())
    else
    {
        return ipc::blk_errors::OUT_OF_BOUNDS;
    };
    let Some((region, memory)) = rt
        .grants
        .region(id)
        .map(|(region, kept)| (*region, kept.memory))
    else
    {
        return ipc::blk_errors::OUT_OF_BOUNDS;
    };
    if syscall::cap_info(memory, syscall::CAP_INFO_MEMORY_SIZE).is_err()
    {
        if let Some((region, kept)) = rt.grants.remove_region(id)
        {
            std::os::seraph::log!(warn: "region ended: registered Memory cap revoked");
            rt.dma.end_region(id, &region, kept);
        }
        return ipc::blk_errors::OUT_OF_BOUNDS;
    }
    if !matches!(region.mapping, Mapping::At(_))
    {
        return region.mapping.state();
    }
    if rt.device_faulted
    {
        return ipc::blk_errors::DEVICE_FAULT;
    }
    if matches!(dir, io::IoDirection::Read) && !region.access.device_writes()
    {
        return ipc::blk_errors::INVALID_MEMORY_CAP;
    }
    let (lba, block_count, offset) = (msg.word(0), msg.word(1), msg.word(2));
    let Some((data_addr, data_len)) = region.span(rt.geometry, offset, block_count)
    else
    {
        return ipc::blk_errors::INVALID_MEMORY_CAP;
    };
    // The run's first LBA is below the capacity, so its sector fits.
    let sector = resolve_run(region.partition, lba, block_count, rt).and_then(|absolute| {
        virtio_blk::device_sector(rt.geometry, absolute).ok_or(ipc::blk_errors::OUT_OF_BOUNDS)
    });
    let sector = match sector
    {
        Ok(s) => s,
        Err(code) => return code,
    };
    if rt.hold.held()
    {
        return ipc::blk_errors::REGION_PENDING;
    }
    let transfer = Transfer {
        dir,
        sector,
        block_count,
        badge: msg.badge(),
    };
    let submitted = Instant::now();
    let mut device = io::Device {
        vq: &mut *rt.vq,
        transport: rt.transport,
        queue_notify_off: rt.queue_notify_off,
        completion: rt.completion,
        relays: &rt.relays,
    };
    let (outcome, waits) = io::submit_and_wait(
        rt.layout,
        dir,
        sector,
        data_addr,
        data_len,
        &mut device,
        |so_far| log_in_flight(&transfer, so_far),
    );
    let ended = Instant::now();
    if outcome == IoOutcome::Lost
    {
        quiesce_device(rt);
    }
    let timing = RequestTiming {
        device: ended.duration_since(submitted),
        waits,
    };
    log_if_slow(&transfer, &timing);
    outcome.outcome().reply_label()
}

/// Handle a `BLK_UNREGISTER_REGION` request on a region cap (README § Label
/// 9: `BLK_UNREGISTER_REGION`): take the region from the table, so no later
/// request on it is served, and have the device's access to it withdrawn
/// ([`Dma::end_region`]), which its client is told on the region's liveness cap
/// once it is. Served after a lost request too, since the reset device reaches
/// nothing. A badge naming no live region is answered `OUT_OF_BOUNDS`.
fn handle_unregister_region(msg: &Request<'_>, rt: &mut BlkRuntime, out: &mut Reply)
{
    let removed = RegionId::from_correlator(msg.identity())
        .and_then(|id| Some((id, rt.grants.remove_region(id)?)));
    out.set_status(match removed
    {
        Some((id, (region, kept))) =>
        {
            rt.dma.end_region(id, &region, kept);
            ipc::blk_errors::SUCCESS
        }
        None => ipc::blk_errors::OUT_OF_BOUNDS,
    });
}

/// Handle a `BLK_REGION_STATE` request on a region cap (README § Label 11:
/// `BLK_REGION_STATE`): how the region stands ([`Hold::state`]), or
/// `OUT_OF_BOUNDS` for a badge naming no live region. A driver whose device is
/// lost holds nothing back: a transfer says so.
fn handle_region_state(msg: &Request<'_>, rt: &BlkRuntime, out: &mut Reply)
{
    out.set_status(
        RegionId::from_correlator(msg.identity())
            .and_then(|id| rt.grants.region(id))
            .map_or(ipc::blk_errors::OUT_OF_BOUNDS, |(region, _)| {
                let hold = if rt.device_faulted
                {
                    Hold::Serving
                }
                else
                {
                    rt.hold
                };
                hold.state(region.mapping)
            }),
    );
}

/// Handle a `BLK_RETIRE_PARTITION` request on a grant cap (README § Label 10:
/// `BLK_RETIRE_PARTITION`): retire the grant it names ([`Grants::retire`]),
/// end every region registered through it as `BLK_UNREGISTER_REGION`
/// would ([`Dma::end_region`]), and end its endpoint ([`end_grant`]), so no
/// request of its holder is served, whenever it was sent, all before the
/// reply. A retired grant's cap is answered `OUT_OF_BOUNDS`. Served after a
/// lost request too, since the reset device reaches nothing.
fn handle_retire_partition(msg: &Request<'_>, rt: &mut BlkRuntime, out: &mut Reply)
{
    let dma = &rt.dma;
    let retired = rt.grants.retire(msg.identity(), |id, region, kept| {
        dma.end_region(id, &region, kept);
    });
    out.set_status(match retired
    {
        Some(endpoint) =>
        {
            // The table retired it, so its identity makes a badge.
            let badge = blk_labels::partition_badge(msg.identity()).unwrap_or(0);
            end_grant(rt.wait_set, dma, badge, endpoint);
            ipc::blk_errors::SUCCESS
        }
        None => ipc::blk_errors::OUT_OF_BOUNDS,
    });
}

/// Handle the sweeper's [`virtio_blk::SWEEP`] request: `data[1]` names
/// the sweep queue the post came from, whose binding awaits no longer
/// ([`SweepQueues::posted`]), and `data[0]` carries the post's correlator
/// ([`Grants::post`]). A live region's post means its client holds no
/// liveness cap any more, its process gone or its cap deleted, so the region
/// is ended ([`Dma::end_region`]); the post of an ended region the reaper has
/// finished with leaves its liveness cap to be deleted, the driver's the last.
fn handle_sweep(msg: &Admitted<'_, OwnOp>, rt: &mut BlkRuntime, out: &mut Reply)
{
    let _ = rt.sweep.posted(msg.word(1));
    match rt.grants.post(msg.word(0))
    {
        Post::Ended(id, region, kept) => rt.dma.end_region(id, &region, kept),
        Post::Settled(kept) => drop_caps(&[kept.liveness]),
        Post::Stale =>
        {}
    }
    out.set_status(ipc::blk_errors::SUCCESS);
}

/// Handle the devmgr thread's [`virtio_blk::MAPPED`] report: record devmgr's
/// answer for the region `data[0]` names ([`Grants::report`]) and signal it to the
/// region's client. A region that has ended is left to the thread, which the
/// answer `OUT_OF_BOUNDS` tells so.
fn handle_mapped(msg: &Admitted<'_, OwnOp>, rt: &mut BlkRuntime, out: &mut Reply)
{
    let reported = RegionId::from_correlator(msg.word(0))
        .zip(Mapping::from_wire([msg.word(1), msg.word(2)]))
        .map(|(id, mapping)| (mapping, rt.grants.report(id, mapping)));
    out.set_status(match reported
    {
        Some((mapping, Report::Recorded(kept))) =>
        {
            // The parent carries every right.
            let _ = syscall::notification_send(kept.liveness, mapping.signal());
            ipc::blk_errors::SUCCESS
        }
        Some((_, Report::Ended)) => ipc::blk_errors::OUT_OF_BOUNDS,
        Some((_, Report::Known)) | None => ipc::blk_errors::SUCCESS,
    });
}

/// A sweep queue with room for one more region's liveness binding: one
/// already made, or one made now at the capacity [`SweepQueues::place`]
/// asks for, from the driver's own memory, and added to the sweeper's wait
/// set with its capability as its badge. `None`, with nothing made, when the
/// driver holds [`blk_server::MAX_SWEEP_QUEUES`] full queues, or the queue
/// cannot be funded, added or recorded; the registration is then refused
/// `REGION_LIMIT`.
fn sweep_queue(rt: &mut BlkRuntime) -> Option<u64>
{
    let capacity = match rt.sweep.place()
    {
        Placement::Queue(queue) => return Some(queue),
        Placement::Grow(capacity) => capacity,
        Placement::Full => return None,
    };
    let entries = u64::from(capacity);
    // A queue past the shared slab's sizes takes a memmgr grant of its own,
    // which a queue the driver keeps holds for the driver's life, and which a
    // queue it gives up returns.
    let (queue, grant) = std::os::seraph::object_slab_retype_reclaimable(
        std::os::seraph::event_queue_retype_bytes(entries, entries),
        |slab| syscall::event_queue_create_observed(slab, capacity, capacity).ok(),
    )?;
    let give_up = |grant: Option<std::os::seraph::ObjectGrant>| {
        let _ = syscall::cap_delete(queue);
        if let Some(grant) = grant
        {
            std::os::seraph::object_slab_release(grant);
        }
    };
    // The sweeper finds a queue only through the wait set, and receives on it
    // only once the set returns its badge, so the queue is recorded before it
    // is added.
    if !rt.sweep.add(queue, capacity)
    {
        give_up(grant);
        return None;
    }
    if syscall::wait_set_add(rt.sweep_set, queue, queue).is_err()
    {
        let _ = rt.sweep.forget(queue);
        give_up(grant);
        return None;
    }
    Some(queue)
}

/// Create the wait set over the sweep queues every region's liveness binding
/// posts to ([`sweep_queue`] makes the queues as registrations need them),
/// and start the sweeper thread, which waits on it and hands each post to the
/// service loop as a [`virtio_blk::SWEEP`] request on a SEND of its own,
/// badged [`virtio_blk::SWEEPER_BADGE`], so every change to the region table
/// is made on the service loop's thread and no lock is held across a device
/// wait. The set holds
/// [`blk_server::MAX_SWEEP_QUEUES`] members. Returns the set; exits when
/// the set, the SEND or the thread cannot be made, since a region would then
/// outlive its client.
fn start_sweeper(service_ep: u64) -> u64
{
    let members = blk_server::MAX_SWEEP_QUEUES;
    let set = std::os::seraph::object_slab_retype(
        std::os::seraph::wait_set_retype_bytes(u64::from(members)),
        |slab| syscall::wait_set_create(slab, members).ok(),
    );
    let Some(set) = set
    else
    {
        std::os::seraph::log!(error: "region sweep wait set not created");
        setup_failed();
    };
    let sweep_ep = match syscall::cap_derive_badge(
        service_ep,
        syscall::RIGHTS_EP_SEND,
        virtio_blk::SWEEPER_BADGE,
    )
    {
        Ok(cap) => cap,
        Err(e) =>
        {
            std::os::seraph::log!(error: "region sweeper endpoint cap not derived, err={e}");
            setup_failed();
        }
    };
    let started = std::thread::Builder::new()
        .name("blk-sweep".into())
        .spawn(move || sweep(set, sweep_ep));
    if started.is_err()
    {
        std::os::seraph::log!(error: "region sweeper thread not started");
        setup_failed();
    }
    set
}

/// The sweeper thread ([`start_sweeper`]): wait for a sweep queue to hold a
/// post, receive what it holds without blocking, and forward each post's
/// correlator and the queue to the service loop, which replies once it has
/// applied it. A queue that holds more is returned by the wait set again. An
/// interrupted wait is retried. Any other failure ends the thread with an
/// error line: the regions registered then stay until their clients
/// unregister them.
fn sweep(set: u64, sweep_ep: u64)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let interrupted = syscall_abi::SyscallError::Interrupted as i64;
    let would_block = syscall_abi::SyscallError::WouldBlock as i64;
    loop
    {
        let queue = match syscall::wait_set_wait(set)
        {
            Ok(queue) => queue,
            Err(e) if e == interrupted => continue,
            Err(e) =>
            {
                std::os::seraph::log!(error: "region sweep wait failed, err={e}");
                return;
            }
        };
        match syscall::event_recv_entry(queue, syscall_abi::WAIT_TRY_ONCE)
        {
            Ok(entry) =>
            {
                let request = IpcMessage::builder(virtio_blk::SWEEP)
                    .word(0, entry.tag)
                    .word(1, queue)
                    .build();
                // SAFETY: ipc_buf is this thread's IPC buffer page, which the
                // runtime's thread start registered.
                if let Err(e) = unsafe { ipc::ipc_call(sweep_ep, &request, ipc_buf) }
                {
                    std::os::seraph::log!(warn: "region post not delivered, tag={:#x} err={e}", entry.tag);
                }
            }
            // The readiness lapsed between the wait and the receive.
            Err(e) if e == would_block || e == interrupted =>
            {}
            Err(e) =>
            {
                std::os::seraph::log!(error: "region sweep queue receive failed, err={e}");
                return;
            }
        }
    }
}

// ── Entry point ────────────────────────────────────────────────────────────

/// Start the devmgr thread ([`Dma`]) over the device's DMA capability `dma_ep`,
/// with a SEND of its own on the service endpoint `service_ep`, badged
/// [`virtio_blk::DMA_BADGE`]. Exits when it cannot be started, since no region
/// would be mapped.
fn start_dma(dma_ep: u64, service_ep: u64, reaper: Arc<Reaper>) -> Arc<Dma>
{
    let report_ep =
        match syscall::cap_derive_badge(service_ep, syscall::RIGHTS_EP_SEND, virtio_blk::DMA_BADGE)
        {
            Ok(cap) => cap,
            Err(e) =>
            {
                std::os::seraph::log!(error: "devmgr thread's endpoint cap not derived, err={e}");
                setup_failed();
            }
        };
    let Some(dma) = Dma::start(dma_ep, report_ep, reaper)
    else
    {
        std::os::seraph::log!(error: "devmgr thread not started");
        setup_failed();
    };
    dma
}

/// Bind the device's `interrupt` to a new notification and start the
/// interrupt-service thread over it, with a copy of the register window at
/// `window_va` laid out as `layout` says; returns the completion notification
/// the thread signals, the record of its signals, and the service loop's hold on
/// the thread and on the binding. Exits on any failure, since the driver cannot
/// wait for its device without it.
fn start_interrupts(
    interrupt: DeviceInterrupt,
    window_va: u64,
    layout: &RegisterLayout,
) -> (u64, Arc<io::Relays>, IsrThread, BoundInterrupt)
{
    let relays = Arc::new(io::Relays::new());
    let irq_notification = create_notification("IRQ notification");
    let completion = create_notification("completion notification");
    let mut bound = BoundInterrupt::new(interrupt, irq_notification);
    let Ok(interrupt) = bound.bind()
    else
    {
        std::os::seraph::log!(error: "interrupt not bound");
        setup_failed();
    };
    // The interrupt-service thread acknowledges every delivery of a wired
    // line from here on, a request in flight or not, so this driver never
    // holds a shared line masked. Its transport is a copy over the same
    // register window.
    let isr = start_isr_thread(
        PciTransport::new(window_va, layout),
        interrupt,
        irq_notification,
        completion,
        Arc::clone(&relays),
    );
    let Some(isr) = isr
    else
    {
        std::os::seraph::log!(error: "interrupt-service thread not started");
        setup_failed();
    };
    (completion, relays, isr, bound)
}

/// Start the control thread, which passes devmgr's `SUSPEND` and `RESUME` on
/// `control_ep` to the service loop, on a SEND of its own on the service
/// endpoint `service_ep`, badged [`virtio_blk::POWER_BADGE`]. Exits when it
/// cannot be started, since devmgr would then wait for it in every sleep.
fn start_power(control_ep: u64, service_ep: u64)
{
    let relay_ep = match syscall::cap_derive_badge(
        service_ep,
        syscall::RIGHTS_EP_SEND,
        virtio_blk::POWER_BADGE,
    )
    {
        Ok(cap) => cap,
        Err(e) =>
        {
            std::os::seraph::log!(error: "power thread's endpoint cap not derived, err={e}");
            setup_failed();
        }
    };
    let relay = Relay::new(move |label, bound| relay_verb(relay_ep, label, bound));
    if let Err(e) = driver_power::start(control_ep, relay)
    {
        std::os::seraph::log!(error: "power thread not started, {e}");
        setup_failed();
    }
}

/// Send the verb `label` to the service loop on `relay_ep` from the control
/// thread, waiting at most `bound` for its answer.
fn relay_verb(relay_ep: u64, label: u64, bound: Option<Duration>) -> Relayed
{
    const WOULD_BLOCK: i64 = syscall_abi::SyscallError::WouldBlock as i64;
    const INTERRUPTED: i64 = syscall_abi::SyscallError::Interrupted as i64;
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is this thread's IPC buffer page, which the runtime's
    // thread start registered.
    match unsafe { ipc::ipc_call_within(relay_ep, &IpcMessage::new(label), ipc_buf, bound) }
    {
        Ok(reply) => Relayed::Answered(reply.label),
        Err(WOULD_BLOCK) => Relayed::Withdrawn,
        Err(INTERRUPTED) => Relayed::Interrupted,
        Err(e) =>
        {
            std::os::seraph::log!(error: "power request not served, err={e}");
            Relayed::Lost
        }
    }
}

/// Create a notification object; exits, logging `what`, when it cannot be
/// created, since the driver cannot wait for its device without it.
fn create_notification(what: &str) -> u64
{
    let notification =
        std::os::seraph::object_slab_retype(std::os::seraph::NOTIFICATION_RETYPE_BYTES, |slab| {
            syscall::cap_create_notification(slab).ok()
        });
    let Some(notification) = notification
    else
    {
        std::os::seraph::log!(error: "{what} not created");
        setup_failed();
    };
    notification
}

/// Declare this driver on the core path before it serves
/// (`procmgr_labels::DECLARE_NO_CORE`): a core of a block driver would be
/// written through it, so the crash service must write none. A refusal
/// leaves its core to the crash service's dump bound.
fn declare_no_core(procmgr: u64, ipc_buf: *mut u64)
{
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let _ = unsafe {
        ipc::ipc_call(
            procmgr,
            &ipc::IpcMessage::new(ipc::procmgr_labels::DECLARE_NO_CORE),
            ipc_buf,
        )
    };
}

/// End the process with `EXIT_SETUP_FAILED` after a setup failure its caller
/// logged (docs/supervision.md § Setup Failure). The exit is std's, which
/// waits, within a bound, for the log sender to send that line;
/// `ipc::setup_failure::exit` would lose it.
fn setup_failed() -> !
{
    std::process::exit(ipc::setup_failure::EXIT_SETUP_FAILED.cast_signed())
}

fn main() -> !
{
    std::os::seraph::log::register_name(b"virtio-blk");
    // A restart of logd reads its binary through this server under bounded
    // calls, so no log call of it may wait on a dead logd before a reply: its
    // log sender sends its lines (runtime/ruststd/README.md § Held log lines).
    std::os::seraph::log::send_from_thread();
    let info = startup_info();

    // IPC buffer was registered by `std::os::seraph::_start`; no need to
    // re-register. `info.ipc_buffer` is page-aligned by the boot protocol,
    // so reinterpreting as `*mut u64` satisfies alignment.
    #[expect(
        clippy::cast_ptr_alignment,
        reason = "the IPC buffer page is 4 KiB-aligned, stricter than u64"
    )]
    let ipc_buf = info.ipc_buffer.cast::<u64>();

    declare_no_core(info.procmgr_endpoint, ipc_buf);

    // Bootstrap caps from devmgr. log + procmgr + stdio are wired by
    // `std::os::seraph::_start` from `ProcessInfo`.
    let Some(caps) = bootstrap_caps(info, ipc_buf)
    else
    {
        setup_failed();
    };

    std::os::seraph::log!("starting");
    if caps.memmgr_ep == 0
    {
        std::os::seraph::log!(error: "no memmgr endpoint");
        setup_failed();
    }

    // Query devmgr for VirtIO PCI capability locations via IPC.
    if caps.devmgr_ep == 0
    {
        std::os::seraph::log!(error: "no devmgr query endpoint");
        setup_failed();
    }
    let pci_info = query_device_info(caps.devmgr_ep, ipc_buf);

    // Map every BAR the register regions name into one register window.
    let Some(layout) = pci_info.register_layout(DEVICE_CONFIG)
    else
    {
        std::os::seraph::log!(error: "device presents no complete set of register regions");
        setup_failed();
    };
    let window_va = map_register_window(&caps, &layout);

    // Create PCI transport and initialise device.
    let transport = PciTransport::new(window_va, &layout);
    let Some(interrupt) = caps.interrupt
    else
    {
        std::os::seraph::log!(error: "no interrupt delivered");
        setup_failed();
    };
    std::os::seraph::log!(debug: "interrupt: {}", interrupt.describe());
    let negotiated = brought_up(device::negotiate(&transport, interrupt));
    let geometry = negotiated.geometry;
    std::os::seraph::log!(
        "disk: blocks={} block_size={}",
        geometry.capacity,
        byte_size::ByteSize(u64::from(geometry.block_size))
    );

    // Set up virtqueue and data buffer.
    let (mut vq, queue_notify_off, ring_addr) =
        setup_virtqueue(&transport, interrupt, &caps, ipc_buf);
    device::go(&transport);

    // Set up interrupt-driven completion.
    let (completion, relays, isr, bound) = start_interrupts(interrupt, window_va, &layout);

    // Set up I/O buffer (driver-owned page hosting request header at offset
    // 0 and status byte at offset 1024). Data segments live in the regions
    // clients register, so the driver makes no smoke-read of its own; the
    // first client read (vfsd's GPT header) serves as the first-use check.
    let layout = setup_io_buffer(&caps, ipc_buf);

    // Enter service loop.
    if caps.service_ep == 0
    {
        std::os::seraph::log!(error: "no service endpoint delivered");
        setup_failed();
    }

    let sweep_set = start_sweeper(caps.service_ep);
    let reaper = start_reaper();
    let mut rt = BlkRuntime {
        layout: &layout,
        vq: &mut vq,
        transport: &transport,
        queue_notify_off,
        completion,
        relays,
        service_ep: caps.service_ep,
        wait_set: service_wait_set(caps.service_ep),
        dma: start_dma(caps.dma_ep, caps.service_ep, Arc::clone(&reaper)),
        grants: Grants::new(),
        sweep: SweepQueues::new(),
        sweep_set,
        reaper,
        geometry,
        device_faulted: false,
        setup: Setup {
            negotiated,
            ring_addr,
            interrupt,
        },
        isr,
        interrupt: bound,
        hold: Hold::default(),
    };
    start_power(caps.control_ep, caps.service_ep);
    report_ready(caps.devmgr_ep, ipc_buf);
    service_loop(ipc_buf, &mut rt);
}
