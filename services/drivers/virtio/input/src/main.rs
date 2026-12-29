// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/virtio/input/src/main.rs

//! Seraph `VirtIO` input (keyboard) device driver.
//!
//! Receives the MMIO caps of the BARs the device's register regions name, an
//! optional interrupt (MSI-X vector 0, or the wired line), and the
//! `VirtioPciStartupInfo` startup message from devmgr — the same PCI bring-up
//! path as the sibling block driver.
//! Initialises the device via the modern PCI transport, posts receive buffers
//! to the event virtqueue, decodes `EV_KEY` events into the shared keysym
//! stream ([`ipc::keysym`]), and serves blocking reads over IPC.
//!
//! This is the virtio-input *backend*; a future USB-HID or PS-2 keyboard
//! driver is a sibling that decodes its own raw codes into the same keysym
//! ABI and declares the same `input` class, which consumers query with
//! [`devmgr_labels::QUERY_DEVICE`], so they never learn the transport.

mod decode;
mod input;

use ipc::gate::gate;
use ipc::serve::{Reply, next_request};
use ipc::{
    IpcMessage, devmgr_labels, input_errors, input_labels, keysym, memmgr_errors, memmgr_labels,
};
use std::os::seraph::{StartupInfo, reserve_pages, startup_info};
use std::time::Instant;
use syscall_abi::PAGE_SIZE;
use virtio_core::bootstrap::{DeliveredDevice, DeviceInterrupt};
use virtio_core::pci::PciTransport;
use virtio_core::virtqueue::{self, SplitVirtqueue};
use virtio_core::{
    RegisterLayout, STATUS_ACKNOWLEDGE, STATUS_DRIVER, STATUS_DRIVER_OK, STATUS_FEATURES_OK,
    VirtioPciStartupInfo,
};

use crate::decode::ModifierState;
use crate::input::{Completion, EventRing};

// ── Declaration ────────────────────────────────────────────────────────────

/// The input device's device-specific configuration (`VirtIO` 1.2 § 5.8.4),
/// which the driver reads: its declaration requires the region, and so does
/// the register layout it maps.
const DEVICE_CONFIG: virtio_core::VirtioDeviceConfig = virtio_core::VirtioDeviceConfig::Required;

// What devmgr binds this driver to and how it starts it
// (docs/driver-binding.md § Driver Declarations).
driver_binding::driver_declaration!(driver_binding::decl::Declaration {
    name: "virtio-input",
    class: Some("input"),
    matches: &[
        driver_binding::decl::Match::PciId {
            vendor: 0x1AF4,
            device: 0x1012
        },
        driver_binding::decl::Match::PciId {
            vendor: 0x1AF4,
            device: 0x1052
        }
    ],
    instance_limit: None,
    // One MSI-X vector for the eventq, the only queue; configuration changes
    // are routed to no vector.
    interrupt: driver_binding::decl::Interrupt {
        need: driver_binding::decl::InterruptNeed::Optional,
        msi_vectors: 1
    },
    dma: true,
    dma_width: None,
    phys_access: false,
    reset: driver_binding::decl::Reset::VirtioStatus {
        device_config: DEVICE_CONFIG
    },
    tier: driver_binding::decl::Tier::Auxiliary,
    kept: false,
});

// ── Constants ──────────────────────────────────────────────────────────────

/// Per-iteration timeout on the read-path wait, in milliseconds. When an
/// interrupt is bound the wait wakes when the interrupt-service thread signals
/// `wake`; the bounded timeout also re-drains the used ring every tick, so the
/// driver works whether or not an interrupt is available (devmgr delivers none
/// when it can give the device none, and a device may refuse the eventq's
/// MSI-X vector). At 20 ms the poll-only fallback stays well above human
/// typing rates.
const POLL_INTERVAL_MS: u64 = 20;

/// [`PAGE_SIZE`] as a `usize`, for the byte count of a one-page fill.
#[expect(
    clippy::cast_possible_truncation,
    reason = "PAGE_SIZE is 4096, which every `usize` holds"
)]
const PAGE_BYTES: usize = PAGE_SIZE as usize;

// ── Driver caps from bootstrap protocol ────────────────────────────────────
//
// devmgr delivers the resource list `virtio_core::bootstrap` reads, as for
// virtio-blk: the BAR ranges with their BAR indices and offsets, the
// interrupt (MSI-X vector 0 or the wired line with its mode word; absent when
// devmgr could give the device none), then the service endpoint, the
// per-device devmgr query endpoint, and the device's DMA capability. log_ep
// and procmgr_ep arrive via `ProcessInfo`/`StartupInfo`.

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
    /// through which the rings and event buffers are mapped for the device.
    dma_ep: u64,
    self_aspace: u64,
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
        ipc::setup_failure::exit();
    };
    let window_pages = layout.window_pages();
    // The BAR mappings live for the driver process's lifetime; the
    // reservation is intentionally never returned to the arena (the
    // ReservedRange has no Drop impl, so falling out of scope is a no-op).
    let Ok(window) = reserve_pages(window_pages)
    else
    {
        std::os::seraph::log!(error: "BAR reserve_pages failed");
        ipc::setup_failure::exit();
    };
    let window_va = window.va_start();
    for (range, &offset) in ranges.iter().zip(&placed)
    {
        let Some(range_va) = window_va.checked_add(offset)
        else
        {
            std::os::seraph::log!(error: "BAR range past the address space");
            ipc::setup_failure::exit();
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
            ipc::setup_failure::exit();
        }
    }
    window_va
}

// ── Device info query via devmgr IPC ──────────────────────────────────────

/// Query devmgr for `VirtIO` PCI capability locations. Identical generic
/// `QUERY_DEVICE_INFO` schema as virtio-blk; the badge identifies the device.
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
            ipc::setup_failure::exit();
        }
    };
    if reply.label != 0
    {
        std::os::seraph::log!(error: "QUERY_DEVICE_INFO refused, label={:#x}", reply.label);
        ipc::setup_failure::exit();
    }
    match VirtioPciStartupInfo::from_device_info(reply.words())
    {
        Ok(info) => info,
        Err(e) =>
        {
            std::os::seraph::log!(error: "{}", e.describe());
            ipc::setup_failure::exit();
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
        ipc::setup_failure::exit();
    }
}

// ── Memory-cap allocation via memmgr IPC ────────────────────────────────────

/// Request a single contiguous Memory cap covering `page_count` pages from
/// memmgr. Returns the cap's slot. The device reaches the pages only once
/// they are mapped for it ([`virtio_core::dma::map_or_exit`]).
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

// ── Device + virtqueue setup ────────────────────────────────────────────────

/// Initialise the device through the standard sequence (`VirtIO` 1.2 §3.1.1):
/// reset, acknowledge, negotiate features. virtio-input exposes no feature
/// bits the driver needs beyond `VIRTIO_F_VERSION_1`, and the driver accepts
/// `VIRTIO_F_ACCESS_PLATFORM`, since it programs only device addresses.
fn init_device(transport: &PciTransport)
{
    // The reset wait is bounded on the monotonic clock
    // (`virtio_core::pci::RESET_TIMEOUT`).
    let start = Instant::now();
    if !transport.try_reset(|| start.elapsed())
    {
        std::os::seraph::log!(error: "device reset unacknowledged");
        ipc::setup_failure::exit();
    }
    transport.set_status(STATUS_ACKNOWLEDGE);
    transport.set_status(STATUS_ACKNOWLEDGE | STATUS_DRIVER);

    // Accept VIRTIO_F_VERSION_1, required for modern devices, and
    // VIRTIO_F_ACCESS_PLATFORM, since every address the driver programs is a
    // device address devmgr returned.
    if transport
        .negotiate_features(|device_features| {
            device_features
                & (virtio_core::VIRTIO_F_VERSION_1 | virtio_core::VIRTIO_F_ACCESS_PLATFORM)
        })
        .is_none()
    {
        std::os::seraph::log!(error: "feature negotiation failed");
        ipc::setup_failure::exit();
    }
}

/// Negotiate the eventq (queue 0) size against the device maximum.
fn configure_queue_size(transport: &PciTransport) -> u16
{
    transport.queue_select(0);
    let max_size = transport.queue_max_size();
    let queue_size = input::EVENT_QUEUE_SIZE.min(max_size);
    transport.queue_set_size(queue_size);
    queue_size
}

/// Allocate the virtqueue ring DMA memory, map it into the driver's address
/// space and for the device. Returns `(ring_addr, ring_va)`, `ring_addr` the
/// rings' device address.
fn allocate_and_map_rings(queue_size: u16, caps: &DriverCaps, ipc_buf: *mut u64) -> (u64, u64)
{
    let ring_pages = virtqueue::ring_pages(queue_size) as u64;
    let Some(ring_memory) = request_memory_caps(caps.memmgr_ep, ring_pages, ipc_buf)
    else
    {
        std::os::seraph::log!(error: "ring memory not allocated");
        ipc::setup_failure::exit();
    };
    let Ok(ring_range) = reserve_pages(ring_pages)
    else
    {
        std::os::seraph::log!(error: "ring reserve_pages failed");
        ipc::setup_failure::exit();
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
        ipc::setup_failure::exit();
    }
    let Some(ring_bytes) = ring_pages
        .checked_mul(PAGE_SIZE)
        .and_then(|bytes| usize::try_from(bytes).ok())
    else
    {
        std::os::seraph::log!(error: "{ring_pages} ring pages past the address width");
        ipc::setup_failure::exit();
    };
    // SAFETY: ring_va is mapped writable, ring_pages * PAGE_SIZE bytes.
    unsafe {
        core::ptr::write_bytes(ring_va as *mut u8, 0, ring_bytes);
    }
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let ring_addr = unsafe {
        virtio_core::dma::map_or_exit(caps.dma_ep, ring_memory, ipc_buf, |e| {
            std::os::seraph::log!(error: "ring memory not mapped for the device, {e}");
        })
    };
    (ring_addr, ring_va)
}

/// Program the descriptor/avail/used ring device addresses into the
/// transport, route the queue to the driver's `interrupt`
/// ([`PciTransport::route_queue`]), and mark the queue ready. Returns the
/// interrupt the queue signals: `interrupt`, or `None` when the device
/// refuses the queue's MSI-X vector, which leaves the read path polling.
fn program_transport_rings(
    transport: &PciTransport,
    queue_size: u16,
    ring_addr: u64,
    interrupt: Option<DeviceInterrupt>,
) -> Option<DeviceInterrupt>
{
    let Some((desc_addr, avail_addr, used_addr)) = virtqueue::ring_addresses(ring_addr, queue_size)
    else
    {
        std::os::seraph::log!(error: "ring device addresses past the address width");
        ipc::setup_failure::exit();
    };

    transport.queue_set_rings(desc_addr, avail_addr, used_addr);
    let routed = transport.route_queue(interrupt);
    if !routed
    {
        std::os::seraph::log!(warn: "device refused the eventq's MSI-X vector");
    }

    transport.queue_set_ready(1);
    interrupt.filter(|_| routed)
}

/// Set up the eventq (queue 0): allocate/map ring DMA, program the device
/// with the queue routed to `interrupt`, and build a `SplitVirtqueue` +
/// notification offset, with the interrupt the queue signals
/// ([`program_transport_rings`]).
fn setup_virtqueue(
    transport: &PciTransport,
    caps: &DriverCaps,
    interrupt: Option<DeviceInterrupt>,
    ipc_buf: *mut u64,
) -> (SplitVirtqueue, u16, Option<DeviceInterrupt>)
{
    let queue_size = configure_queue_size(transport);
    let (ring_addr, ring_va) = allocate_and_map_rings(queue_size, caps, ipc_buf);
    let interrupt = program_transport_rings(transport, queue_size, ring_addr, interrupt);

    let queue_notify_off = transport.queue_notify_off();
    if !transport.doorbell_in_region(queue_notify_off)
    {
        std::os::seraph::log!(error: "queue doorbell outside the notification region");
        ipc::setup_failure::exit();
    }

    let Some((desc_va, avail_va, used_va)) = virtqueue::ring_addresses(ring_va, queue_size)
    else
    {
        std::os::seraph::log!(error: "ring virtual addresses past the address space");
        ipc::setup_failure::exit();
    };

    // SAFETY: ring memory is zeroed, correctly sized, and exclusively owned;
    // the offsets keep each region naturally aligned (same layout virtio-blk
    // relies on).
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
        std::os::seraph::log!(error: "eventq unusable, size={queue_size}");
        ipc::setup_failure::exit();
    };

    (vq, queue_notify_off, interrupt)
}

/// Allocate a single DMA page to back the event receive buffers, and map it
/// into the driver's address space and for the device.
fn setup_event_buffers(caps: &DriverCaps, buf_count: u16, ipc_buf: *mut u64) -> EventRing
{
    let Some(mem) = request_memory_caps(caps.memmgr_ep, 1, ipc_buf)
    else
    {
        std::os::seraph::log!(error: "event buffer memory not allocated");
        ipc::setup_failure::exit();
    };
    let Ok(range) = reserve_pages(1)
    else
    {
        std::os::seraph::log!(error: "event buffer reserve_pages failed");
        ipc::setup_failure::exit();
    };
    let va = range.va_start();
    // SAFETY: `range` is a fresh reservation from the per-process arena,
    // owned here for the mapping's life: VA no Rust object or IPC page
    // occupies.
    let mapped = unsafe {
        std::os::seraph::mem_map_funded(mem, caps.self_aspace, va, 0, 1, syscall::MAP_WRITABLE)
    };
    if let Err(e) = mapped
    {
        std::os::seraph::log!(error: "event buffer mem_map failed, err={e}");
        ipc::setup_failure::exit();
    }
    // SAFETY: va is mapped writable, one page.
    unsafe {
        core::ptr::write_bytes(va as *mut u8, 0, PAGE_BYTES);
    }
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let addr = unsafe {
        virtio_core::dma::map_or_exit(caps.dma_ep, mem, ipc_buf, |e| {
            std::os::seraph::log!(error: "event buffer page not mapped for the device, {e}");
        })
    };
    EventRing::new(va, addr, buf_count)
}

// ── Service loop ───────────────────────────────────────────────────────────

/// Long-lived driver runtime: the event virtqueue, transport, IRQ plumbing,
/// receive-buffer ring, and modifier-decode state.
struct InputRuntime
{
    vq: SplitVirtqueue,
    transport: PciTransport,
    queue_notify_off: u16,
    /// Notification the read loop waits on: signalled by the
    /// interrupt-service thread after each delivery it acknowledged and each
    /// interrupt its timed ISR read finds ([`start_isr_thread`]), never
    /// signalled when no IRQ is bound, in which case the bounded wait is a
    /// timed poll.
    wake: u64,
    ring: EventRing,
    mods: ModifierState,
}

/// The batch of the last read's reply ([`virtio_input::LastBatch`]).
type LastBatch = virtio_input::LastBatch<{ keysym::INPUT_MAX_EVENTS_PER_READ }>;

/// Handle `INPUT_READ_EVENTS`: reply with the batch `last` keeps when the
/// reply that carried it reached no reader, else with the next events
/// ([`read_events`]).
fn handle_read_events(rt: &mut InputRuntime, last: &mut LastBatch, out: &mut Reply)
{
    let events = last.answer(|events| read_events(rt, events));
    out.set(
        IpcMessage::builder(input_errors::SUCCESS)
            .word(0, events.len() as u64)
            .words(1, events)
            .build(),
    );
}

/// Drain and decode pending events into `events`, blocking until at least one
/// keysym is produced. Returns the count of them.
fn read_events(
    rt: &mut InputRuntime,
    events: &mut [u64; keysym::INPUT_MAX_EVENTS_PER_READ],
) -> usize
{
    let mut count = 0usize;

    loop
    {
        let mut reposted = false;
        while let Some(entry) = events.get_mut(count)
        {
            let Some(completion) = rt.ring.drain(&mut rt.vq)
            else
            {
                break;
            };
            reposted = true;
            // A short completion carries no event; its buffer is re-posted.
            if let Completion::Event(ev) = completion
                && let Some(decoded) = rt.mods.decode(ev)
            {
                *entry = keysym::pack_event(decoded.keysym, decoded.modifiers, decoded.pressed);
                // `count` indexed an entry, so it is below the array's
                // length: no saturation.
                count = count.saturating_add(1);
            }
        }
        if reposted
        {
            // The drained buffers were re-posted; tell the device.
            rt.transport.notify(0, rt.queue_notify_off);
        }
        if count > 0
        {
            return count;
        }
        // Wait for input. When an interrupt is bound the interrupt-service
        // thread signals `wake` on each interrupt, having read the ISR and
        // acknowledged a wired line's delivery; otherwise this is a timed
        // poll. The bounded wait re-drains every tick, so an absent interrupt
        // cannot wedge the read.
        let _ = syscall::notification_wait_timeout(rt.wake, POLL_INTERVAL_MS);
    }
}

/// Bind `interrupt` to a fresh notification and start the interrupt-service
/// thread over it, with its own transport over the same register window: it
/// runs [`virtio_core::isr::serve_interrupts`], acknowledging every delivery
/// of a wired line at once, a read in flight or not, so this driver never
/// holds a shared line masked, and signalling `wake` for the read loop. Exits
/// on any failure.
fn start_interrupts(interrupt: DeviceInterrupt, window_va: u64, layout: &RegisterLayout, wake: u64)
{
    let irq_notification =
        std::os::seraph::object_slab_retype(std::os::seraph::NOTIFICATION_RETYPE_BYTES, |slab| {
            syscall::cap_create_notification(slab).ok()
        });
    let Some(irq_notification) = irq_notification
    else
    {
        std::os::seraph::log!(error: "IRQ notification not created");
        ipc::setup_failure::exit();
    };
    if let Err(e) = syscall::irq_register(interrupt.cap(), irq_notification, interrupt.mode())
    {
        std::os::seraph::log!(error: "irq_register failed, err={e}");
        ipc::setup_failure::exit();
    }
    let transport = PciTransport::new(window_va, layout);
    let started = std::thread::Builder::new()
        .spawn(move || {
            virtio_core::isr::serve_interrupts(
                &transport,
                interrupt,
                irq_notification,
                || {
                    let _ = syscall::notification_send(wake, 1);
                },
                isr_line_report,
                isr_diag,
            )
        })
        .is_ok();
    if !started
    {
        std::os::seraph::log!(error: "interrupt-service thread not started");
        ipc::setup_failure::exit();
    }
    // irq_register leaves a wired line's entry masked; the first ack unmasks
    // it. An MSI-X target is never masked.
    if let DeviceInterrupt::Wired { cap, .. } = interrupt
    {
        let _ = syscall::irq_ack(cap);
    }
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
/// the start of a failure streak, one more before the fatal exit.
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
        }
    }
}

fn service_loop(service_ep: u64, ipc_buf: *mut u64, rt: &mut InputRuntime) -> !
{
    std::os::seraph::log!("ready");
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_pool::log_recv_failure);
    let mut reply = Reply::new();
    let mut last = LastBatch::new();
    loop
    {
        // SAFETY: ipc_buf is the registered IPC buffer page.
        let received = unsafe { next_request(service_ep, &mut reply, ipc_buf) };
        // The last reply is sent by now, whether or not a request came.
        last.settle(reply.undelivered());
        let msg = match received
        {
            Ok(msg) => msg,
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        guard.on_success();

        match gate(&input_labels::TABLE, &msg)
        {
            Ok(admitted) => match admitted.op()
            {
                input_labels::Op::ReadEvents => handle_read_events(rt, &mut last, &mut reply),
            },
            Err(refused) => reply.set(refused.reply()),
        }
    }
}

// ── Entry point ────────────────────────────────────────────────────────────

fn main() -> !
{
    std::os::seraph::log::register_name(b"virtio-input");
    let info = startup_info();

    #[expect(
        clippy::cast_ptr_alignment,
        reason = "the IPC buffer page is 4 KiB-aligned, stricter than u64"
    )]
    let ipc_buf = info.ipc_buffer.cast::<u64>();

    let Some(caps) = bootstrap_caps(info, ipc_buf)
    else
    {
        ipc::setup_failure::exit();
    };

    std::os::seraph::log!("starting");
    if caps.memmgr_ep == 0
    {
        std::os::seraph::log!(error: "no memmgr endpoint");
        ipc::setup_failure::exit();
    }
    if caps.devmgr_ep == 0
    {
        std::os::seraph::log!(error: "no devmgr query endpoint");
        ipc::setup_failure::exit();
    }

    let pci_info = query_device_info(caps.devmgr_ep, ipc_buf);

    // Map every BAR the register regions name into one register window.
    let Some(layout) = pci_info.register_layout(DEVICE_CONFIG)
    else
    {
        std::os::seraph::log!(error: "device presents no complete set of register regions");
        ipc::setup_failure::exit();
    };
    let window_va = map_register_window(&caps, &layout);

    let transport = PciTransport::new(window_va, &layout);
    init_device(&transport);
    let interrupt = caps
        .interrupt
        .filter(|_| transport.route_config(caps.interrupt));

    // Set up the eventq and its receive buffers.
    let (mut vq, queue_notify_off, interrupt) =
        setup_virtqueue(&transport, &caps, interrupt, ipc_buf);
    let buf_count = vq.queue_size();
    let mut ring = setup_event_buffers(&caps, buf_count, ipc_buf);
    ring.post_all(&mut vq);

    // DRIVER_OK.
    transport
        .set_status(STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK);

    // Create the notification the read path waits on (`wake`). The interrupt
    // is optional: devmgr delivers none when it can give the device none, a
    // device may refuse the eventq's MSI-X vector, and the read path polls
    // the eventq regardless. With an interrupt, bind a second notification to
    // it and start the interrupt-service thread, which acknowledges every
    // delivery of a wired line and signals `wake`; otherwise the bounded wait
    // degrades to timed polling.
    let create_notification = || {
        std::os::seraph::object_slab_retype(std::os::seraph::NOTIFICATION_RETYPE_BYTES, |slab| {
            syscall::cap_create_notification(slab).ok()
        })
    };
    let Some(wake) = create_notification()
    else
    {
        std::os::seraph::log!(error: "wake notification not created");
        ipc::setup_failure::exit();
    };
    if let Some(interrupt) = interrupt
    {
        std::os::seraph::log!(debug: "interrupt: {}", interrupt.describe());
        start_interrupts(interrupt, window_va, &layout, wake);
    }
    else
    {
        std::os::seraph::log!(warn: "no interrupt delivered, polling the eventq");
    }

    // Tell the device its event buffers are available.
    transport.notify(0, queue_notify_off);

    if caps.service_ep == 0
    {
        std::os::seraph::log!(error: "no service endpoint delivered");
        ipc::setup_failure::exit();
    }

    let mut rt = InputRuntime {
        vq,
        transport,
        queue_notify_off,
        wake,
        ring,
        mods: ModifierState::new(),
    };
    report_ready(caps.devmgr_ep, ipc_buf);
    service_loop(caps.service_ep, ipc_buf, &mut rt);
}
