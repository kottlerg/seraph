// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/virtio/blk/src/io.rs

//! Block I/O request submission and completion for the `VirtIO` block driver.
//!
//! Provides the descriptor chain layout for `VirtIO` block read and write
//! requests (`VirtIO` 1.2 section 5.2.6) and a single submit/wait helper
//! parameterised over direction.
//!
//! `IoLayout` owns the driver's permanent 1-page DMA buffer. The request header (offset 0, 16
//! bytes) and status byte (offset 1024, 1 byte) live there permanently. The data segment,
//! `count * block_size` bytes for a request of `count` logical blocks, lies in a region the client
//! registered, which the driver mapped for the device once at registration; no Memory cap comes
//! with a request. [`IoLayout::read_chain`] / [`IoLayout::write_chain`] parameterise the data
//! segment's device address (the region's, at the transfer's offset) and length. Every address a
//! chain carries is a device address devmgr returned for the frames (`virtio_core::dma`), never a
//! physical one. The driver's own page never holds bulk data.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use virtio_blk::{COMPLETION_CHECK, IoOutcome, RELAY_GRACE_MS, STALLED_REQUEST, WaitTrace};
use virtio_core::pci::PciTransport;
use virtio_core::virtqueue::SplitVirtqueue;

/// Block request type: read (`VirtIO` 1.2 section 5.2.6).
const VIRTIO_BLK_T_IN: u32 = 0;
/// Block request type: write (`VirtIO` 1.2 section 5.2.6).
const VIRTIO_BLK_T_OUT: u32 = 1;

/// Direction of a block I/O request.
#[derive(Copy, Clone)]
pub enum IoDirection
{
    /// Sector read: device DMAs data into the registered region.
    Read,
    /// Sector write: device DMAs data out of the registered region.
    Write,
}

impl IoDirection
{
    /// The direction's name in a log line.
    pub fn name(self) -> &'static str
    {
        match self
        {
            IoDirection::Read => "read",
            IoDirection::Write => "write",
        }
    }
}

/// Block request header (`VirtIO` 1.2 section 5.2.6).
#[repr(C)]
pub struct VirtioBlkReqHeader
{
    pub req_type: u32,
    pub reserved: u32,
    pub sector: u64,
}

/// Device-address/virtual layout for the driver's permanent DMA page.
///
/// Hosts the request header (offset 0, 16 bytes) and status byte (offset 1024, 1 byte). The data
/// segment, `count * block_size` bytes for a request of `count` logical blocks, lies in a
/// registered region and is supplied per-request (address and length) via
/// [`read_chain`](IoLayout::read_chain) and [`write_chain`](IoLayout::write_chain).
pub struct IoLayout
{
    /// Virtual address of the mapped page.
    data_va: u64,
    /// Device address of the mapped page, as devmgr returned it.
    data_addr: u64,
    /// Virtual address of the status byte.
    status_va: u64,
    /// Device address of the status byte.
    status_addr: u64,
}

/// Offset of the status byte in the driver's DMA page.
const STATUS_OFFSET: u64 = 1024;

impl IoLayout
{
    /// The layout of the page mapped at `data_va` and, for the device, at
    /// `data_addr`. `None` when the status byte's address is past `u64`.
    pub fn new(data_va: u64, data_addr: u64) -> Option<Self>
    {
        Some(Self {
            data_va,
            data_addr,
            status_va: data_va.checked_add(STATUS_OFFSET)?,
            status_addr: data_addr.checked_add(STATUS_OFFSET)?,
        })
    }

    fn header_va(&self) -> *mut VirtioBlkReqHeader
    {
        self.data_va as *mut VirtioBlkReqHeader
    }

    /// Descriptor chain for a block read request whose data segment lands at
    /// `data_addr` and is `data_len` bytes long (`data_len` must be a
    /// non-zero multiple of the logical block size).
    ///
    /// Three-element chain: header (readable), data (writable, at the
    /// data segment's device address), status (writable). The header and
    /// status segments stay in the driver's own DMA page.
    pub fn read_chain(&self, data_addr: u64, data_len: u32) -> [(u64, u32, bool); 3]
    {
        [
            (self.data_addr, 16, false), // request header
            (data_addr, data_len, true), // data buffer (device writes)
            (self.status_addr, 1, true), // status byte (device writes)
        ]
    }

    /// Descriptor chain for a block write request whose data segment is
    /// sourced from `data_addr` and is `data_len` bytes long (`data_len`
    /// must be a non-zero multiple of the logical block size).
    ///
    /// Mirror of [`Self::read_chain`] with the data segment's writable flag flipped: the device
    /// reads from the registered region and writes only the completion status byte in the driver's
    /// page.
    pub fn write_chain(&self, data_addr: u64, data_len: u32) -> [(u64, u32, bool); 3]
    {
        [
            (self.data_addr, 16, false),  // request header
            (data_addr, data_len, false), // data buffer (device reads)
            (self.status_addr, 1, true),  // status byte (device writes)
        ]
    }

    /// Prepare a read or write request starting at `VirtIO` sector `sector`
    /// (512-byte units, whatever the logical block size).
    ///
    /// Writes the block request header and resets the status byte.
    pub fn prepare(&self, dir: IoDirection, sector: u64)
    {
        let req_type = match dir
        {
            IoDirection::Read => VIRTIO_BLK_T_IN,
            IoDirection::Write => VIRTIO_BLK_T_OUT,
        };
        #[expect(
            clippy::multiple_unsafe_ops_per_block,
            reason = "every write is to a field of the request header at `header_va`, which \
                      lies inside the mapped data page"
        )]
        // SAFETY: header_va is within the mapped data page, properly aligned.
        unsafe {
            (*self.header_va()).req_type = req_type;
            (*self.header_va()).reserved = 0;
            (*self.header_va()).sector = sector;
        }
        // VirtIO 1.2 spec §5.2.6.1: device writes status 0 (ok), 1 (ioerr),
        // or 2 (unsupp). 0xFF is outside this range and serves as a "not yet
        // completed" sentinel. A spec-conformant device never writes 0xFF.
        // SAFETY: status_va is within the mapped data page.
        unsafe { core::ptr::write_volatile(self.status_va as *mut u8, 0xFF) };
    }

    /// Read the device status byte after request completion: a `VirtIO`
    /// status (`VIRTIO_BLK_S_*`), or the 0xFF sentinel `prepare` wrote when
    /// the device wrote none.
    pub fn read_status(&self) -> u8
    {
        // SAFETY: status_va is within the mapped data page.
        unsafe { core::ptr::read_volatile(self.status_va as *const u8) }
    }
}

/// How long a request may take before it is treated as timed out, measured
/// on the monotonic clock: a wait that returns early (a stop and restart
/// interrupts it) costs a re-poll, not part of the budget. A tuning value
/// that bounds no capacity: it decides only when a lost request is given up
/// on.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(50);

// A request on the service endpoint waits behind one request of a partition
// grant's holder at most, whatever the holders send, and a transfer lasts at
// most this and the reset that follows a lost one. A request that makes a call
// to devmgr is not covered: a `DMA_MAP` or `DMA_UNMAP` waits for an IOMMU
// driver that hangs or restarts, which can outlast the client's bound
// (README § Service order).
const _: () = assert!(
    REQUEST_TIMEOUT.as_millis() + virtio_core::pci::RESET_TIMEOUT.as_millis()
        < ipc::blk_labels::BLK_ANSWER_TIMEOUT_MS as u128,
    "a client would give the driver up before the driver gives a lost transfer up"
);

/// When the interrupt-service thread last relayed an interrupt to the request
/// path: the thread stamps it before it signals the completion notification,
/// and the request path reads it at each check of the used ring, so a slow
/// request's line says when its interrupt reached the driver
/// ([`WaitTrace::relay_at`]).
pub struct Relays
{
    /// The time the stamps count from.
    epoch: Instant,
    /// Microseconds from `epoch` to the last relay, plus one; 0 before any.
    last_us: AtomicU64,
}

impl Relays
{
    pub fn new() -> Self
    {
        Self {
            epoch: Instant::now(),
            last_us: AtomicU64::new(0),
        }
    }

    /// Record a relay now. The store is ordered before the signal that
    /// follows it, so the request path's read after the wake sees it.
    pub fn stamp(&self)
    {
        let us = u64::try_from(self.epoch.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.last_us.store(us.saturating_add(1), Ordering::Release);
    }

    /// The last relay's time from `since`, when it came at or after `since`.
    pub fn since(&self, since: Instant) -> Option<Duration>
    {
        let stamp = self.last_us.load(Ordering::Acquire).checked_sub(1)?;
        self.epoch
            .checked_add(Duration::from_micros(stamp))?
            .checked_duration_since(since)
    }
}

/// The device's handles a request needs: the virtqueue, the transport and
/// its doorbell, the completion notification the interrupt-service thread
/// signals, and the record of its relays.
pub struct Device<'a>
{
    pub vq: &'a mut SplitVirtqueue,
    pub transport: &'a PciTransport,
    pub queue_notify_off: u16,
    pub completion: u64,
    pub relays: &'a Relays,
}

/// Submit a read or write request and wait for its completion via the
/// completion notification, returning how the request ended and the trace of
/// its completion waits and used-ring checks.
///
/// [`IoOutcome::Completed`] carries the status byte of the completion of the
/// submitted chain. [`IoOutcome::NotQueued`] means the chain never reached
/// the device. [`IoOutcome::Lost`] means no completion of the submitted chain
/// arrived within [`REQUEST_TIMEOUT`], or the used ring published one the
/// virtqueue refused or one naming another chain: the request may still be
/// in flight, and the caller must quiesce the device before it answers the
/// request.
///
/// `data_addr` is the device address of the data segment: the registered
/// region's device address at the transfer's offset. `data_len` is `count * block_size`
/// for `count` consecutive logical blocks starting at `VirtIO` sector
/// `sector`; the device transfers the entire run in one descriptor chain.
///
/// Polls the used ring, then waits on the completion notification for at
/// most [`COMPLETION_CHECK`] of what is left of [`REQUEST_TIMEOUT`]
/// ([`virtio_blk::completion_wait_ms`]), until the interrupt-service thread
/// signals an interrupt (it has already read the ISR and acknowledged a wired
/// line's delivery) or the wait ends, and polls again. The notification keeps
/// a signal sent before the wait, so a completion that lands between the poll
/// and the wait ends the wait at once. Each poll and each wait's result go
/// into the returned [`WaitTrace`]. A completion a poll finds after a wait
/// no interrupt ended is given [`RELAY_GRACE_MS`] for its interrupt before
/// the trace is returned. Once the request has been in flight for
/// [`STALLED_REQUEST`], `stalled` is called once with the time so far.
pub fn submit_and_wait(
    layout: &IoLayout,
    dir: IoDirection,
    sector: u64,
    data_addr: u64,
    data_len: u32,
    device: &mut Device<'_>,
    mut stalled: impl FnMut(Duration),
) -> (IoOutcome, WaitTrace)
{
    let mut trace = WaitTrace::default();
    layout.prepare(dir, sector);

    let chain = match dir
    {
        IoDirection::Read => layout.read_chain(data_addr, data_len),
        IoDirection::Write => layout.write_chain(data_addr, data_len),
    };
    let Some(head) = device.vq.add_chain(&chain)
    else
    {
        return (IoOutcome::NotQueued, trace);
    };

    // VirtIO 1.2 §2.9.3 "Driver Notifications": a full memory barrier is
    // required between the avail-ring idx update (DMA memory) and the
    // notification MMIO write, so the device observes the new avail index
    // before servicing the notify. Without this the device can observe
    // notify first, find avail.idx unchanged, and not raise completion
    // IRQ. Release ordering before the idx write is already enforced inside
    // `add_chain`; this SeqCst fence pairs writes to DMA memory with the
    // subsequent MMIO write.
    core::sync::atomic::fence(core::sync::atomic::Ordering::SeqCst);
    device.transport.notify(0, device.queue_notify_off);

    let start = Instant::now();
    let mut reported = false;
    loop
    {
        let at = start.elapsed();
        if let Some(outcome) = completed(device.vq, head, layout)
        {
            trace.found(at, device.relays.since(start));
            if matches!(outcome, IoOutcome::Completed { .. }) && trace.awaits_relay()
            {
                // The wait's own result does not matter: a relay in it is read
                // from the record, and none leaves the completion unsignalled.
                let _ = syscall::notification_wait_timeout(device.completion, RELAY_GRACE_MS);
                trace.late_relay(device.relays.since(start));
            }
            return (outcome, trace);
        }
        trace.empty(at);
        if !reported && at >= STALLED_REQUEST
        {
            reported = true;
            stalled(at);
        }
        let Some(wait_ms) = virtio_blk::completion_wait_ms(REQUEST_TIMEOUT, COMPLETION_CHECK, at)
        else
        {
            // No completion within the bound: the request may still be in
            // flight.
            return (IoOutcome::Lost, trace);
        };
        // Ok(0) is a timeout, after which the next poll and the bound decide;
        // Err means the cap path failed, and polling until the bound is all
        // that is left. Either way the trace records it.
        trace.record(syscall::notification_wait_timeout(
            device.completion,
            wait_ms,
        ));
    }
}

/// Poll the used ring once for the completion of the chain at `head`.
///
/// `None` while the device has published nothing. The driver keeps one
/// request outstanding, so any published element other than a valid
/// completion of `head` (one the virtqueue refuses, or one naming another
/// chain) is a device fault and ends the request as [`IoOutcome::Lost`].
fn completed(vq: &mut SplitVirtqueue, head: u16, layout: &IoLayout) -> Option<IoOutcome>
{
    match vq.poll_used()
    {
        Ok(None) => None,
        Ok(Some((done, _len))) if done == head => Some(IoOutcome::Completed {
            status: layout.read_status(),
        }),
        Ok(Some(_)) | Err(_) => Some(IoOutcome::Lost),
    }
}
