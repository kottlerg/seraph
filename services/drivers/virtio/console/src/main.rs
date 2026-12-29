// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/virtio/console/src/main.rs

//! Seraph `VirtIO` console device driver: the debug port.
//!
//! Receives the MMIO caps of the BARs the device's register regions name, an
//! optional interrupt (MSI-X vector 0, or the wired line), and the
//! `VirtioPciStartupInfo` startup message from devmgr, the same PCI bring-up
//! path as the sibling input driver. Drives
//! the device's port 0 through its receive queue (virtqueue 0) and transmit
//! queue (virtqueue 1), without `VIRTIO_CONSOLE_F_MULTIPORT`, and serves the
//! serial protocol ([`serial_labels`]) on two endpoints, each with a thread
//! and a queue of its own. The main thread serves the service endpoint: a
//! write sends the bytes through the transmit queue. The receive thread serves
//! the receive side ([`receive_side`]): a read drains what the receive queue
//! holds, and an RX-notify registration has the interrupt-service thread
//! signal the client's notification. A read never waits behind a write.
//!
//! devmgr hands the endpoint only to a holder of the `debug-port` class SEND
//! (`devmgr_labels::QUERY_DEVICE`): this is the debug port, not a
//! console. Any driver that serves the same protocol (a UART driver on
//! hardware) can stand in for it, so the consumer never learns the
//! transport.

use ipc::gate::gate;
use ipc::serial_labels::{MESSAGE_BYTES, TX_STALL_MS};
use ipc::serve::{Reply, next_request};
use ipc::{IpcMessage, devmgr_labels, memmgr_errors, memmgr_labels, serial_errors, serial_labels};
use std::os::seraph::{StartupInfo, reserve_pages, startup_info};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};
use syscall_abi::PAGE_SIZE;
use virtio_console::{RxQueue, Transmit};
use virtio_core::bootstrap::{DeliveredDevice, DeviceInterrupt};
use virtio_core::pci::PciTransport;
use virtio_core::virtqueue::{self, SplitVirtqueue};
use virtio_core::{
    RegisterLayout, STATUS_ACKNOWLEDGE, STATUS_DRIVER, STATUS_DRIVER_OK, STATUS_FEATURES_OK,
    VirtioPciStartupInfo,
};

// ── Declaration ────────────────────────────────────────────────────────────

/// The console device's device-specific configuration (`VirtIO` 1.2 § 5.3.4),
/// which the driver reads: its declaration requires the region, and so does
/// the register layout it maps.
const DEVICE_CONFIG: virtio_core::VirtioDeviceConfig = virtio_core::VirtioDeviceConfig::Required;

// What devmgr binds this driver to and how it starts it
// (docs/driver-binding.md § Driver Declarations).
driver_binding::driver_declaration!(driver_binding::decl::Declaration {
    name: "virtio-console",
    class: Some("debug-port"),
    matches: &[
        driver_binding::decl::Match::PciId {
            vendor: 0x1AF4,
            device: 0x1003
        },
        driver_binding::decl::Match::PciId {
            vendor: 0x1AF4,
            device: 0x1043
        }
    ],
    instance_limit: Some(1),
    // One MSI-X vector for both queues: the one interrupt-service thread
    // serves them alike. Configuration changes are routed to no vector.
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

/// Port 0's receive queue.
const RX_QUEUE: u16 = 0;
/// Port 0's transmit queue.
const TX_QUEUE: u16 = 1;

/// Receive buffers posted to the receive queue, each [`RX_BUFFER_BYTES`]
/// long, together one DMA page. A power of two, as the queue size must be;
/// the queue takes fewer when the device offers fewer.
const RX_BUFFERS: u16 = 8;
/// Bytes per receive buffer, as the descriptor's length field takes it: one
/// read reply's worth.
const RX_BUFFER_LEN: u32 = 512;
/// [`RX_BUFFER_LEN`] as a byte count.
const RX_BUFFER_BYTES: usize = RX_BUFFER_LEN as usize;
const _: () = assert!(RX_BUFFERS as u64 * RX_BUFFER_LEN as u64 <= PAGE_SIZE);

const _: () = assert!(RX_BUFFER_BYTES == MESSAGE_BYTES);

/// The transmit queue's size: one write is in flight at a time.
const TX_QUEUE_SIZE: u16 = 1;

/// How long, in milliseconds, a write waits for the device between looks at
/// the transmit queue's used ring. The interrupt-service thread's signal
/// ends the wait early; with no interrupt the wait is a timed poll.
const TX_POLL_MS: u64 = 5;

/// The bytes received and not yet read: the device's filled buffers are
/// copied here and re-posted ([`RxQueue`]). Twice a read reply, so a read
/// that leaves a buffer's tail queued still takes the next buffer whole.
type Received = RxQueue<{ 2 * RX_BUFFER_BYTES }>;

// ── Driver caps from bootstrap protocol ────────────────────────────────────
//
// devmgr delivers the resource list `virtio_core::bootstrap` reads, as for
// the input driver: the BAR ranges with their BAR indices and offsets, the
// interrupt (MSI-X vector 0 or the wired line with its mode word; absent when
// devmgr could give the device none), then the service endpoint, the
// per-device devmgr query endpoint, and the device's DMA capability.

struct DriverCaps
{
    /// What devmgr delivered; its BAR ranges are mapped from here.
    bars: DeliveredDevice,
    /// The device's interrupt, `None` when devmgr delivered none.
    interrupt: Option<DeviceInterrupt>,
    memmgr_ep: u64,
    service_ep: u64,
    devmgr_ep: u64,
    /// The device's DMA capability, through which the rings and buffers are
    /// mapped for the device.
    dma_ep: u64,
    self_aspace: u64,
}

fn bootstrap_caps(info: &StartupInfo, ipc_buf: *mut u64) -> Option<DriverCaps>
{
    let creator = info.creator_endpoint;
    if creator == 0
    {
        return None;
    }
    // SAFETY: `ipc_buf` is the registered IPC buffer for this thread.
    let device = unsafe { DeliveredDevice::receive(creator, ipc_buf) }?;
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
/// ([`RegisterLayout::place`]). Returns the window's virtual address.
fn map_register_window(caps: &DriverCaps, layout: &RegisterLayout) -> u64
{
    let ranges = caps.bars.ranges();
    let Some(placed) = layout.place(ranges)
    else
    {
        std::os::seraph::log!(error: "delivered BARs do not match the device's register regions");
        syscall::thread_exit();
    };
    let window_pages = layout.window_pages();
    // The BAR mappings live for the driver process's lifetime; the
    // reservation is never returned to the arena.
    let Ok(window) = reserve_pages(window_pages)
    else
    {
        std::os::seraph::log!(error: "BAR reserve_pages failed");
        syscall::thread_exit();
    };
    let window_va = window.va_start();
    for (range, &offset) in ranges.iter().zip(&placed)
    {
        let Some(range_va) = window_va.checked_add(offset)
        else
        {
            std::os::seraph::log!(error: "BAR range past the address space");
            syscall::thread_exit();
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
            syscall::thread_exit();
        }
    }
    window_va
}

/// Query devmgr for the device's `VirtIO` PCI capability locations: the
/// generic `QUERY_DEVICE_INFO` schema of every `VirtIO` driver.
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
            syscall::thread_exit();
        }
    };
    if reply.label != 0
    {
        std::os::seraph::log!(error: "QUERY_DEVICE_INFO refused, label={:#x}", reply.label);
        syscall::thread_exit();
    }
    match VirtioPciStartupInfo::from_device_info(reply.words())
    {
        Ok(info) => info,
        Err(e) =>
        {
            std::os::seraph::log!(error: "{}", e.describe());
            syscall::thread_exit();
        }
    }
}

// ── DMA memory ──────────────────────────────────────────────────────────────

/// `pages` pages of memory, zeroed and mapped writable into the driver and
/// for the device: the virtual address and the device address.
struct DmaPages
{
    va: u64,
    addr: u64,
}

/// Allocate `pages` contiguous pages from memmgr, map them writable into the
/// driver, zero them, and map them for the device through the DMA
/// capability.
fn dma_pages(caps: &DriverCaps, pages: u64, what: &str, ipc_buf: *mut u64) -> DmaPages
{
    let arg = pages | (u64::from(memmgr_labels::REQUIRE_CONTIGUOUS) << 32);
    let request = IpcMessage::builder(memmgr_labels::REQUEST_MEMORY_CAPS)
        .word(0, arg)
        .build();
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(caps.memmgr_ep, &request, ipc_buf) };
    let memory = match reply
    {
        Ok(r) if r.label == memmgr_errors::SUCCESS && r.word(0) == 1 && !r.caps().is_empty() =>
        {
            r.caps().first().copied().unwrap_or(0)
        }
        Ok(r) =>
        {
            for &c in r.caps()
            {
                let _ = syscall::cap_delete(c);
            }
            std::os::seraph::log!(error: "{}: no contiguous memory", what);
            syscall::thread_exit();
        }
        Err(e) =>
        {
            std::os::seraph::log!(error: "{}: memmgr call failed, err={e}", what);
            syscall::thread_exit();
        }
    };
    let Ok(range) = reserve_pages(pages)
    else
    {
        std::os::seraph::log!(error: "{}: reserve_pages failed", what);
        syscall::thread_exit();
    };
    let va = range.va_start();
    let Some(bytes) = pages
        .checked_mul(PAGE_SIZE)
        .and_then(|bytes| usize::try_from(bytes).ok())
    else
    {
        std::os::seraph::log!(error: "{}: {} pages past the address width", what, pages);
        syscall::thread_exit();
    };
    // SAFETY: `range` is a fresh reservation from the per-process arena,
    // owned here for the mapping's life: VA no Rust object or IPC page
    // occupies.
    let mapped = unsafe {
        std::os::seraph::mem_map_funded(
            memory,
            caps.self_aspace,
            va,
            0,
            pages,
            syscall::MAP_WRITABLE,
        )
    };
    if let Err(e) = mapped
    {
        std::os::seraph::log!(error: "{}: mem_map failed, err={e}", what);
        syscall::thread_exit();
    }
    // SAFETY: va is mapped writable, pages * PAGE_SIZE bytes.
    unsafe {
        core::ptr::write_bytes(va as *mut u8, 0, bytes);
    }
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let addr = unsafe {
        virtio_core::dma::map_or_exit(caps.dma_ep, memory, ipc_buf, |e| {
            std::os::seraph::log!(error: "{}: not mapped for the device, {}", what, e);
        })
    };
    DmaPages { va, addr }
}

// ── Device and virtqueue setup ──────────────────────────────────────────────

/// Initialise the device through the standard sequence (`VirtIO` 1.2
/// §3.1.1): reset, acknowledge, negotiate features. The driver takes none of
/// the console's own features: no `VIRTIO_CONSOLE_F_MULTIPORT`, so the
/// device carries port 0 alone on queues 0 and 1; no `VIRTIO_CONSOLE_F_SIZE`
/// or `EMERG_WRITE`, which a byte transport does not use. It accepts
/// `VIRTIO_F_VERSION_1` and `VIRTIO_F_ACCESS_PLATFORM`, since it programs
/// only device addresses.
fn init_device(transport: &PciTransport)
{
    // The reset wait is bounded on the monotonic clock
    // (`virtio_core::pci::RESET_TIMEOUT`).
    let start = Instant::now();
    if !transport.try_reset(|| start.elapsed())
    {
        std::os::seraph::log!(error: "device reset unacknowledged");
        syscall::thread_exit();
    }
    transport.set_status(STATUS_ACKNOWLEDGE);
    transport.set_status(STATUS_ACKNOWLEDGE | STATUS_DRIVER);
    if transport
        .negotiate_features(|device_features| {
            device_features
                & (virtio_core::VIRTIO_F_VERSION_1 | virtio_core::VIRTIO_F_ACCESS_PLATFORM)
        })
        .is_none()
    {
        std::os::seraph::log!(error: "feature negotiation failed");
        syscall::thread_exit();
    }
}

/// One virtqueue: its ring and its doorbell.
struct Queue
{
    vq: SplitVirtqueue,
    index: u16,
    notify_off: u16,
}

#[expect(
    clippy::non_send_fields_in_send_ty,
    reason = "`SplitVirtqueue` does not say that its rings are its own; this queue's are, as \
              the comment below says"
)]
// SAFETY: `vq`'s raw pointers, all that keeps a `Queue` from being `Send`,
// reach its ring memory alone, whose mapping belongs to the process and lasts
// as long, and which `setup_queue` allocates for this queue and hands to
// nothing else but the device. So a move of the queue to another thread moves
// the driver's only access to it.
unsafe impl Send for Queue {}

/// Set up virtqueue `index` at no more than `wanted` entries: size it against
/// the device's maximum, allocate and map its rings, program them, route the
/// queue to the driver's `interrupt` ([`PciTransport::route_queue`]), and
/// mark it ready. Returns the queue and whether the device took the routing.
fn setup_queue(
    transport: &PciTransport,
    caps: &DriverCaps,
    interrupt: Option<DeviceInterrupt>,
    index: u16,
    wanted: u16,
    ipc_buf: *mut u64,
) -> (Queue, bool)
{
    transport.queue_select(index);
    let size = wanted.min(transport.queue_max_size());
    transport.queue_set_size(size);
    let rings = dma_pages(caps, virtqueue::ring_pages(size) as u64, "rings", ipc_buf);

    let (Some((desc, avail, used)), Some((desc_va, avail_va, used_va))) = (
        virtqueue::ring_addresses(rings.addr, size),
        virtqueue::ring_addresses(rings.va, size),
    )
    else
    {
        std::os::seraph::log!(error: "ring addresses past the address width");
        syscall::thread_exit();
    };
    transport.queue_set_rings(desc, avail, used);
    let routed = transport.route_queue(interrupt);
    transport.queue_set_ready(1);

    let notify_off = transport.queue_notify_off();
    if !transport.doorbell_in_region(notify_off)
    {
        std::os::seraph::log!(error: "queue doorbell outside the notification region");
        syscall::thread_exit();
    }
    // SAFETY: the ring memory is zeroed, sized for `size` entries, and owned
    // by this queue for the driver's life; the offsets keep each region
    // naturally aligned (the layout every VirtIO driver here relies on).
    let vq = unsafe {
        SplitVirtqueue::new(
            desc_va as *mut virtqueue::VirtqDesc,
            avail_va as *mut virtqueue::VirtqAvail,
            used_va as *mut virtqueue::VirtqUsed,
            size,
        )
    };
    let Some(vq) = vq
    else
    {
        std::os::seraph::log!(error: "queue {} unusable, size={}", index, size);
        syscall::thread_exit();
    };
    (
        Queue {
            vq,
            index,
            notify_off,
        },
        routed,
    )
}

// ── Runtime ─────────────────────────────────────────────────────────────────

/// The receive side: the receive queue and the bytes it delivered, owned by
/// the receive thread.
struct Receiver
{
    /// The receive thread's own transport over the register window; it rings
    /// the receive queue's doorbell alone.
    transport: PciTransport,
    rx: Queue,
    /// The receive buffers' page; buffer `i` is at `i * RX_BUFFER_BYTES`.
    rx_buffers: DmaPages,
    /// Descriptor head to receive-buffer index, for the buffers posted.
    rx_slot_for_head: [u16; RX_BUFFERS as usize],
    received: Received,
    /// The client's RX notification, 0 until one is registered, shared with the
    /// interrupt-service thread; `None` when no interrupt is bound, and so
    /// nothing would signal it.
    rx_notify: Option<Arc<Mutex<u64>>>,
}

/// The transmit side: the transmit queue and its one buffer, owned by the main
/// thread.
struct Transmitter
{
    transport: PciTransport,
    tx: Queue,
    /// The transmit buffer's page. The device reads it from [`Self::send`]
    /// until it completes the transmission, so it is written only while none is
    /// in flight.
    tx_buffer: DmaPages,
    /// The head of the transmission in flight.
    in_flight: Option<u16>,
    /// Signalled by the interrupt-service thread on each interrupt of the
    /// device; a write waits on it for its completion.
    wake: u64,
}

/// Receive buffer `slot`'s offset in the receive page.
fn rx_buffer_offset(slot: u16) -> u64
{
    // `slot` is below RX_BUFFERS, and RX_BUFFERS buffers fit one page: no
    // saturation.
    u64::from(slot).saturating_mul(u64::from(RX_BUFFER_LEN))
}

impl Receiver
{
    /// The receive side over the queue `rx`, with every buffer of
    /// `rx_buffers` the queue takes posted; the device is not yet notified.
    fn new(
        transport: PciTransport,
        rx: Queue,
        rx_buffers: DmaPages,
        rx_notify: Option<Arc<Mutex<u64>>>,
    ) -> Box<Self>
    {
        let mut receiver = Box::new(Self {
            transport,
            rx,
            rx_buffers,
            rx_slot_for_head: [0; RX_BUFFERS as usize],
            received: Received::new(),
            rx_notify,
        });
        for slot in 0..receiver.rx.vq.queue_size()
        {
            receiver.post_rx(slot);
        }
        receiver
    }

    /// Notify the device of the posted buffers and start the receive thread,
    /// which serves `receive`. Ends the process when it cannot be started.
    fn start(self: Box<Self>, receive: u64)
    {
        self.transport.notify(self.rx.index, self.rx.notify_off);
        if std::thread::Builder::new()
            .spawn(move || self.run(receive))
            .is_err()
        {
            std::os::seraph::log!(error: "receive thread not started");
            ipc::setup_failure::exit();
        }
    }

    /// Post receive buffer `slot` to the receive queue.
    fn post_rx(&mut self, slot: u16)
    {
        // The receive page's device range holds every buffer: no saturation.
        let addr = self.rx_buffers.addr.saturating_add(rx_buffer_offset(slot));
        if let Some(head) = self.rx.vq.add_chain(&[(addr, RX_BUFFER_LEN, true)])
            && let Some(entry) = self.rx_slot_for_head.get_mut(usize::from(head))
        {
            // add_chain returns a head below the queue size of at most
            // RX_BUFFERS, so the entry exists.
            *entry = slot;
        }
    }

    /// Move the bytes of every filled receive buffer into `received` while it
    /// has room for a whole buffer, re-posting each; notify the device when
    /// any buffer went back to it.
    fn drain_rx(&mut self)
    {
        let mut reposted = false;
        while self.received.free() >= RX_BUFFER_BYTES
        {
            let (head, len) = match self.rx.vq.poll_used()
            {
                Ok(Some(used)) => used,
                Ok(None) => break,
                // A used element naming no posted buffer, or an index past
                // the posted ones: consumed, nothing to copy.
                Err(_) => continue,
            };
            // poll_used returns only outstanding heads, below the queue size
            // of at most RX_BUFFERS, so the entry exists.
            let Some(&slot) = self.rx_slot_for_head.get(usize::from(head))
            else
            {
                continue;
            };
            // The receive page's mapping holds every buffer: no saturation.
            let base = self.rx_buffers.va.saturating_add(rx_buffer_offset(slot));
            // The length is device-written: clamp it to the buffer.
            let len = usize::try_from(len).map_or(RX_BUFFER_BYTES, |l| l.min(RX_BUFFER_BYTES));
            let mut copy = [0u8; RX_BUFFER_BYTES];
            // SAFETY: the buffer lies inside the mapped receive page
            // (slot < RX_BUFFERS, and the page holds RX_BUFFERS buffers), which
            // stays mapped. The device has returned it, and poll_used's
            // acquire fence ordered its writes before this read; a device that
            // writes it again changes at most the copy, and the driver never
            // stores to it.
            let buffer = unsafe { shmem::PeerMemory::new(base as *const u8, RX_BUFFER_BYTES) };
            if let Some(bytes) = copy.get_mut(..len)
                && buffer.read(0, bytes).is_ok()
            {
                self.received.push(bytes);
            }
            self.post_rx(slot);
            reposted = true;
        }
        if reposted
        {
            self.transport.notify(self.rx.index, self.rx.notify_off);
        }
    }

    /// Take the received bytes, up to one reply.
    fn read(&mut self) -> IpcMessage
    {
        self.drain_rx();
        let mut buf = [0u8; MESSAGE_BYTES];
        let n = self.received.pop(&mut buf);
        // A read may have left buffers the queue had no room for; take them
        // now that it has.
        self.drain_rx();
        serial_labels::received(buf.get(..n).unwrap_or(&buf))
    }

    /// Have the interrupt-service thread signal `notification` on each
    /// interrupt from now on, replacing (and deleting) an earlier one. Refused
    /// when no interrupt is bound, since nothing would signal it, or when the
    /// registration carried no notification the driver may signal; the earlier
    /// one stays.
    #[expect(
        clippy::significant_drop_tightening,
        reason = "the `rx_notify` guard is held over the delete of the replaced cap, so the \
                  interrupt-service thread never signals a slot that is deleted or reused"
    )]
    fn register_rx_notify(&self, notification: Option<u64>) -> IpcMessage
    {
        let Some(notification) = notification
        else
        {
            return IpcMessage::new(serial_errors::REGISTER_FAILED);
        };
        let Some(client) = &self.rx_notify
        else
        {
            let _ = syscall::cap_delete(notification);
            return IpcMessage::new(serial_errors::REGISTER_FAILED);
        };
        // The lock is held across the delete, so the interrupt-service thread
        // never sends on the old cap's slot once it is deleted or reused.
        let mut client = client.lock().unwrap_or_else(PoisonError::into_inner);
        let old = core::mem::replace(&mut *client, notification);
        if old != 0
        {
            let _ = syscall::cap_delete(old);
        }
        IpcMessage::new(serial_errors::SUCCESS)
    }

    /// Serve the receive side for the driver's life.
    fn run(mut self: Box<Self>, receive: u64) -> !
    {
        serve_endpoint(receive, |msg, reply| {
            reply.set(match gate(&serial_labels::RECEIVE_TABLE, msg)
            {
                Ok(admitted) => match admitted.op()
                {
                    serial_labels::ReceiveOp::Read => self.read(),
                    serial_labels::ReceiveOp::RegisterRxNotify =>
                    {
                        self.register_rx_notify(serial_labels::rx_notification(&admitted))
                    }
                },
                Err(refused) => refused.reply(),
            });
        })
    }
}

impl Transmit for Transmitter
{
    /// Wait on the used ring for the transmission in flight, for
    /// [`TX_STALL_MS`]. The device is looked at once more after the bound.
    fn settle(&mut self) -> bool
    {
        let Some(head) = self.in_flight
        else
        {
            return true;
        };
        let start = Instant::now();
        loop
        {
            let over = start.elapsed() >= Duration::from_millis(TX_STALL_MS);
            match self.tx.vq.poll_used()
            {
                Ok(Some((done, _))) if done == head =>
                {
                    self.in_flight = None;
                    return true;
                }
                _ if over => return false,
                // Another element (none is outstanding but this one's) or
                // one naming no posted chain: consumed; look again.
                Ok(Some(_)) | Err(_) =>
                {}
                Ok(None) =>
                {
                    let _ = syscall::notification_wait_timeout(self.wake, TX_POLL_MS);
                }
            }
        }
    }

    /// Copy `bytes` (at most [`MESSAGE_BYTES`]) to the transmit buffer and
    /// post it.
    fn send(&mut self, bytes: &[u8]) -> bool
    {
        let n = bytes.len().min(MESSAGE_BYTES);
        // At most MESSAGE_BYTES, so the conversion cannot fail.
        let len = u32::try_from(n).unwrap_or(0);
        if self.in_flight.is_some()
        {
            return false;
        }
        // SAFETY: the transmit page is mapped writable for the driver's life
        // and holds MESSAGE_BYTES; no transmission is in flight, so the
        // device is not reading it.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.tx_buffer.va as *mut u8, n);
        }
        self.in_flight = self.tx.vq.add_chain(&[(self.tx_buffer.addr, len, false)]);
        if self.in_flight.is_none()
        {
            return false;
        }
        self.transport.notify(self.tx.index, self.tx.notify_off);
        true
    }
}

// ── Interrupt service ───────────────────────────────────────────────────────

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

/// Diagnostic hook of the interrupt-service loop's `RecvGuard`.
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

/// Create a notification object.
fn create_notification() -> Option<u64>
{
    std::os::seraph::object_slab_retype(std::os::seraph::NOTIFICATION_RETYPE_BYTES, |slab| {
        syscall::cap_create_notification(slab).ok()
    })
}

/// Bind `interrupt` to a fresh notification and start the interrupt-service
/// thread over it, with its own transport over the same register window: it
/// runs `virtio_core::isr::serve_interrupts`, signalling both `wake` and,
/// once a client has registered one, its RX notification.
fn start_interrupts(
    interrupt: DeviceInterrupt,
    window_va: u64,
    layout: &RegisterLayout,
    wake: u64,
    rx_notify: &Arc<Mutex<u64>>,
)
{
    let Some(irq_notification) = create_notification()
    else
    {
        std::os::seraph::log!(error: "IRQ notification not created");
        syscall::thread_exit();
    };
    if let Err(e) = syscall::irq_register(interrupt.cap(), irq_notification, interrupt.mode())
    {
        std::os::seraph::log!(error: "irq_register failed, err={e}");
        syscall::thread_exit();
    }
    let transport = PciTransport::new(window_va, layout);
    let rx_notify = Arc::clone(rx_notify);
    let signal = move || {
        let _ = syscall::notification_send(wake, 1);
        // Sent under the lock, so a registration cannot delete the cap
        // between the read of its slot and the send.
        let client = rx_notify.lock().unwrap_or_else(PoisonError::into_inner);
        if *client != 0
        {
            let _ = syscall::notification_send(*client, 1);
        }
    };
    let started = std::thread::Builder::new()
        .spawn(move || {
            virtio_core::isr::serve_interrupts(
                &transport,
                interrupt,
                irq_notification,
                signal,
                isr_line_report,
                isr_diag,
            )
        })
        .is_ok();
    if !started
    {
        std::os::seraph::log!(error: "interrupt-service thread not started");
        syscall::thread_exit();
    }
    // irq_register leaves a wired line's entry masked; the first ack unmasks
    // it. An MSI-X target is never masked.
    if let DeviceInterrupt::Wired { cap, .. } = interrupt
    {
        let _ = syscall::irq_ack(cap);
    }
}

// ── Endpoints ───────────────────────────────────────────────────────────────

/// Make the receive side, the endpoint the read operations are served on,
/// beneath the driver's service endpoint in the derivation tree
/// (`SYS_CAP_CREATE`'s anchor), so devmgr's revoke of the service endpoint at
/// the driver's withdrawal takes it and every client's SEND on it.
fn receive_side(service_ep: u64) -> Option<u64>
{
    std::os::seraph::object_slab_retype(std::os::seraph::endpoint_retype_bytes()?, |slab| {
        syscall::cap_create_endpoint_anchored(slab, service_ep).ok()
    })
}

/// Serve `endpoint`, whose one receiver the calling thread is, for the
/// driver's life: `handle` leaves each request's answer in the reply.
fn serve_endpoint(endpoint: u64, mut handle: impl FnMut(&IpcMessage, &mut Reply)) -> !
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_pool::log_recv_failure);
    let mut reply = Reply::new();
    loop
    {
        // SAFETY: ipc_buf is this thread's registered IPC buffer page.
        let msg = match unsafe { next_request(endpoint, &mut reply, ipc_buf) }
        {
            Ok(msg) => msg,
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        guard.on_success();
        handle(&msg, &mut reply);
    }
}

// ── Entry point ─────────────────────────────────────────────────────────────

/// Declare this process undebuggable to procmgr
/// (`procmgr_labels::DECLARE_NO_DEBUG`), before it spawns a thread: the GDB
/// stub talks to its host through this driver, so a stub attached to it would
/// stop the threads it then waits on for every packet. A refusal leaves it
/// debuggable.
fn declare_no_debug(procmgr: u64, ipc_buf: *mut u64)
{
    let request = IpcMessage::new(ipc::procmgr_labels::DECLARE_NO_DEBUG);
    // SAFETY: ipc_buf is the registered IPC buffer page.
    let _ = unsafe { ipc::ipc_call(procmgr, &request, ipc_buf) };
}

fn main() -> !
{
    std::os::seraph::log::register_name(b"virtio-console");
    let info = startup_info();

    #[expect(
        clippy::cast_ptr_alignment,
        reason = "the IPC buffer page is 4 KiB-aligned, stricter than u64"
    )]
    let ipc_buf = info.ipc_buffer.cast::<u64>();

    declare_no_debug(info.procmgr_endpoint, ipc_buf);

    let Some(caps) = bootstrap_caps(info, ipc_buf)
    else
    {
        syscall::thread_exit();
    };
    if caps.memmgr_ep == 0 || caps.devmgr_ep == 0 || caps.service_ep == 0
    {
        std::os::seraph::log!(error: "no memmgr, devmgr or service endpoint delivered");
        syscall::thread_exit();
    }

    let pci_info = query_device_info(caps.devmgr_ep, ipc_buf);
    let Some(layout) = pci_info.register_layout(DEVICE_CONFIG)
    else
    {
        std::os::seraph::log!(error: "device presents no complete set of register regions");
        syscall::thread_exit();
    };
    let window_va = map_register_window(&caps, &layout);
    let transport = PciTransport::new(window_va, &layout);
    init_device(&transport);

    let interrupt = caps
        .interrupt
        .filter(|_| transport.route_config(caps.interrupt));
    let (rx, rx_routed) = setup_queue(&transport, &caps, interrupt, RX_QUEUE, RX_BUFFERS, ipc_buf);
    let (tx, tx_routed) = setup_queue(
        &transport,
        &caps,
        interrupt,
        TX_QUEUE,
        TX_QUEUE_SIZE,
        ipc_buf,
    );
    if interrupt.is_some() && !(rx_routed && tx_routed)
    {
        std::os::seraph::log!(warn: "device refused a queue's MSI-X vector");
    }
    let interrupt = interrupt.filter(|_| rx_routed && tx_routed);
    let rx_buffers = dma_pages(&caps, 1, "receive buffers", ipc_buf);
    let tx_buffer = dma_pages(&caps, 1, "transmit buffer", ipc_buf);
    let Some(wake) = create_notification()
    else
    {
        std::os::seraph::log!(error: "wake notification not created");
        syscall::thread_exit();
    };
    let Some(receive) = receive_side(caps.service_ep)
    else
    {
        std::os::seraph::log!(error: "receive endpoint not created");
        syscall::thread_exit();
    };
    let rx_notify = interrupt.map(|_| Arc::new(Mutex::new(0)));

    let receiver = Receiver::new(
        PciTransport::new(window_va, &layout),
        rx,
        rx_buffers,
        rx_notify.clone(),
    );
    transport
        .set_status(STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK);

    // The interrupt is optional: with none (devmgr delivered none, or the
    // device refused a queue's MSI-X vector), a write's wait is a timed poll
    // and a client's RX wait relies on its own bounded timeout.
    if let Some((interrupt, rx_notify)) = interrupt.zip(rx_notify.as_ref())
    {
        std::os::seraph::log!(debug: "interrupt: {}", interrupt.describe());
        start_interrupts(interrupt, window_va, &layout, wake, rx_notify);
    }
    else
    {
        std::os::seraph::log!(warn: "no interrupt delivered, polling the queues");
    }
    receiver.start(receive);

    // SAFETY: ipc_buf is the registered IPC buffer.
    if let Err(e) = unsafe { ipc::report_driver_ready(caps.devmgr_ep, ipc_buf) }
    {
        std::os::seraph::log!(error: "DRIVER_READY failed, {e}");
        // The receive thread runs: end the process, so it goes with it and
        // devmgr sees the driver die.
        ipc::setup_failure::exit();
    }
    std::os::seraph::log!("ready");
    let mut transmitter = Transmitter {
        transport,
        tx,
        tx_buffer,
        in_flight: None,
        wake,
    };
    serve_endpoint(caps.service_ep, |msg, reply| {
        // The write waits until the device has taken the bytes, so it answers a
        // request that asks for that (`SERIAL_WRITE_SENT`) as any other.
        serial_labels::serve(msg, receive, reply, |write| {
            virtio_console::write(&mut transmitter, write.bytes)
        });
    })
}
