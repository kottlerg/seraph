// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/virtio/blk/src/device.rs

//! The device's bring-up (`VirtIO` 1.2 § 3.1.1), one for the driver's start
//! and for each `RESUME` after a system sleep, whose device kept no state; and
//! how the driver takes the device down for one ([`BlkRuntime::take_down`]).

use std::fmt;
use std::sync::mpsc::{Receiver, Sender};
use std::time::Instant;

use blk_server::Geometry;
use driver_power::Failed;
use virtio_blk::{IoOutcome, LineBinding, LineCalls, Request};
use virtio_core::bootstrap::DeviceInterrupt;
use virtio_core::pci::{ConfigError, PciTransport};
use virtio_core::virtqueue;
use virtio_core::{STATUS_ACKNOWLEDGE, STATUS_DRIVER, STATUS_DRIVER_OK, STATUS_FEATURES_OK};

use crate::BlkRuntime;

/// Why a step of the bring-up failed.
pub enum BringUpError
{
    Reset,
    Features,
    Config(ConfigError),
    BlockSize(u32),
    ConfigVector,
    QueueSize(u16),
    RingAddresses,
    QueueVector,
    /// The device that came back is not the one the clients hold: it accepted
    /// other features, or reports another geometry or a smaller queue.
    Changed,
}

impl fmt::Display for BringUpError
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        match self
        {
            Self::Reset => f.write_str("device reset unacknowledged"),
            Self::Features => f.write_str("feature negotiation failed"),
            Self::Config(e) => write!(f, "device geometry unreadable: {}", e.describe()),
            Self::BlockSize(size) => write!(
                f,
                "unsupported logical block size {}",
                byte_size::ByteSize(u64::from(*size))
            ),
            Self::ConfigVector => f.write_str("device refused the configuration vector"),
            Self::QueueSize(size) => write!(f, "requestq too small for a request, size={size}"),
            Self::RingAddresses => f.write_str("ring device addresses past the address width"),
            Self::QueueVector => f.write_str("device refused the requestq's MSI-X vector"),
            Self::Changed => f.write_str("the device is not the one the clients hold"),
        }
    }
}

/// What the device and the driver agreed on: the features accepted and the
/// geometry.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Negotiated
{
    features: u64,
    pub geometry: Geometry,
}

impl Negotiated
{
    /// Whether the device serves a flush.
    pub const fn flushes(&self) -> bool
    {
        self.features & virtio_blk::VIRTIO_BLK_F_FLUSH != 0
    }
}

/// Reset the device, waiting at most `virtio_core::pci::RESET_TIMEOUT` on
/// the monotonic clock for the reset to be acknowledged.
pub fn reset(transport: &PciTransport) -> bool
{
    let start = Instant::now();
    transport.try_reset(|| start.elapsed())
}

/// Take the device from any state through reset, acknowledge and feature
/// negotiation, read the geometry (the capacity, and the logical block size
/// when the device offers `VIRTIO_BLK_F_BLK_SIZE`), and route its
/// configuration interrupt.
pub fn negotiate(
    transport: &PciTransport,
    interrupt: DeviceInterrupt,
) -> Result<Negotiated, BringUpError>
{
    if !reset(transport)
    {
        return Err(BringUpError::Reset);
    }
    transport.set_status(STATUS_ACKNOWLEDGE);
    transport.set_status(STATUS_ACKNOWLEDGE | STATUS_DRIVER);

    let features = transport
        .negotiate_features(|device_features| {
            // VIRTIO_F_VERSION_1, required for modern devices;
            // VIRTIO_F_ACCESS_PLATFORM, since every address the driver programs
            // is a device address devmgr returned; and the block features the
            // driver uses, of those the device offers.
            (device_features
                & (virtio_core::VIRTIO_F_VERSION_1 | virtio_core::VIRTIO_F_ACCESS_PLATFORM))
                | virtio_blk::block_features(device_features)
        })
        .ok_or(BringUpError::Features)?;

    // Both fields lie in the device configuration region the device reports;
    // a region too short for one is refused, never read past. The capacity's
    // two words and the block size are read in one read between two reads of
    // the configuration generation, so they come from one configuration
    // (`VirtIO` 1.2 § 2.5.1).
    let config = || {
        if features & virtio_blk::VIRTIO_BLK_F_BLK_SIZE == 0
        {
            Ok::<_, ConfigError>((transport.config_read_u64(0)?, None))
        }
        else
        {
            let [lo, hi, blk_size] =
                transport.config_read_words([0, 4, virtio_blk::CONFIG_BLK_SIZE_OFFSET])?;
            Ok((u64::from(lo) | (u64::from(hi) << 32), Some(blk_size)))
        }
    };
    let (capacity, blk_size) = config().map_err(BringUpError::Config)?;
    let geometry = virtio_blk::geometry(capacity, blk_size)
        .ok_or(BringUpError::BlockSize(blk_size.unwrap_or(512)))?;
    if !transport.route_config(Some(interrupt))
    {
        return Err(BringUpError::ConfigVector);
    }
    Ok(Negotiated { features, geometry })
}

/// Select the requestq and give it at most `wanted` descriptors; returns how
/// many it has. An error when it cannot hold one request's chain, which every
/// request needs.
pub fn size_queue(transport: &PciTransport, wanted: u16) -> Result<u16, BringUpError>
{
    transport.queue_select(0);
    let queue_size = wanted.min(transport.queue_max_size());
    if queue_size < virtio_blk::MAX_CHAIN
    {
        return Err(BringUpError::QueueSize(queue_size));
    }
    transport.queue_set_size(queue_size);
    Ok(queue_size)
}

/// Give the requestq, sized by [`size_queue`], its zeroed rings at the device
/// address `ring_addr`, route it to the driver's interrupt
/// ([`PciTransport::route_queue`]), and mark it ready. A device that refuses
/// the queue's MSI-X vector would signal no completion, and the driver requires
/// one.
pub fn start_queue(
    transport: &PciTransport,
    queue_size: u16,
    ring_addr: u64,
    interrupt: DeviceInterrupt,
) -> Result<(), BringUpError>
{
    let (desc_addr, avail_addr, used_addr) =
        virtqueue::ring_addresses(ring_addr, queue_size).ok_or(BringUpError::RingAddresses)?;
    transport.queue_set_rings(desc_addr, avail_addr, used_addr);
    if !transport.route_queue(Some(interrupt))
    {
        return Err(BringUpError::QueueVector);
    }
    transport.queue_set_ready(1);
    Ok(())
}

/// Let the device serve its queue.
pub fn go(transport: &PciTransport)
{
    transport
        .set_status(STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_FEATURES_OK | STATUS_DRIVER_OK);
}

/// What the driver set its device up with, to set it up again with the same.
pub struct Setup
{
    pub negotiated: Negotiated,
    /// The rings' device address.
    pub ring_addr: u64,
    pub interrupt: DeviceInterrupt,
}

/// Bind `cap` to `notification` in `mode`; whether it is bound. One that is
/// bound to it already stays so.
fn register(cap: u64, notification: u64, mode: u64) -> bool
{
    syscall::irq_register(cap, notification, mode)
        .inspect_err(|e| std::os::seraph::log!(error: "irq_register failed, err={e}"))
        .is_ok()
}

/// The calls that bind a wired line to the notification.
pub struct WiredLine
{
    notification: u64,
    /// The mode the line is routed in.
    mode: u64,
}

impl LineCalls for WiredLine
{
    fn derive(&mut self, line: u64) -> Option<u64>
    {
        syscall::cap_derive(line, syscall::RIGHTS_IRQ_NOTIFY)
            .inspect_err(|e| {
                std::os::seraph::log!(error: "interrupt capability not derived, err={e}");
            })
            .ok()
    }

    fn register(&mut self, cap: u64) -> bool
    {
        register(cap, self.notification, self.mode)
    }

    fn acknowledge(&mut self, cap: u64)
    {
        let _ = syscall::irq_ack(cap);
    }

    fn delete(&mut self, cap: u64) -> bool
    {
        syscall::cap_delete(cap).is_ok()
    }
}

/// The device's interrupt as the driver binds it to its notification.
pub enum BoundInterrupt
{
    /// A wired line, which other devices can share, bound while the device
    /// serves.
    Wired
    {
        line: LineBinding<WiredLine>,
        mode: u64,
    },
    /// An MSI-X vector, which is the device's alone and owes no
    /// acknowledgement, bound for good.
    MsiX
    {
        cap: u64, notification: u64
    },
}

impl BoundInterrupt
{
    /// `interrupt`, which devmgr delivered, not yet bound to `notification`.
    pub const fn new(interrupt: DeviceInterrupt, notification: u64) -> Self
    {
        match interrupt
        {
            DeviceInterrupt::Wired { cap, mode } => Self::Wired {
                line: LineBinding::new(WiredLine { notification, mode }, cap),
                mode,
            },
            DeviceInterrupt::MsiX { cap } => Self::MsiX { cap, notification },
        }
    }

    /// Bind the interrupt if it is not bound, and return it with the capability
    /// that is, for the interrupt-service thread to acknowledge through. The
    /// first acknowledgement is made here, which unmasks a wired line at the
    /// controller (I/O APIC or APLIC); an MSI-X target is never masked.
    ///
    /// # Errors
    /// The interrupt is not bound.
    pub fn bind(&mut self) -> Result<DeviceInterrupt, Failed>
    {
        match self
        {
            Self::Wired { line, mode } =>
            {
                let cap = line.bind()?;
                Ok(DeviceInterrupt::Wired { cap, mode: *mode })
            }
            Self::MsiX { cap, notification } => register(*cap, *notification, 0)
                .then_some(DeviceInterrupt::MsiX { cap: *cap })
                .ok_or(Failed),
        }
    }

    /// Unbind a wired line ([`LineBinding::unbind`]).
    fn unbind(&mut self) -> Result<(), Failed>
    {
        match self
        {
            Self::Wired { line, .. } => line.unbind(),
            Self::MsiX { .. } => Ok(()),
        }
    }
}

/// The interrupt-service thread, as the service loop stops it while the device
/// is down and starts it again.
pub struct IsrThread
{
    /// The notification the device's interrupt is bound to.
    pub notification: u64,
    /// The thread says here that it has stopped.
    pub stopped: Receiver<()>,
    /// The thread waits here, stopped, for its start, with the interrupt it is
    /// to serve.
    pub start: Sender<DeviceInterrupt>,
    pub parked: bool,
}

impl IsrThread
{
    /// Have the thread acknowledge the interrupts delivered so far and stop,
    /// and wait until it has. False when the thread is gone.
    fn park(&mut self) -> bool
    {
        if !self.parked
        {
            self.parked = syscall::notification_send(self.notification, virtio_core::isr::PAUSE)
                .is_ok()
                && self.stopped.recv().is_ok();
        }
        self.parked
    }

    /// Have a stopped thread serve `interrupt`, which is bound again. A delivery
    /// still pending on the notification from before the stop is served as one
    /// with nothing behind it.
    fn unpark(&mut self, interrupt: DeviceInterrupt) -> bool
    {
        if self.parked
        {
            self.parked = self.start.send(interrupt).is_err();
        }
        !self.parked
    }
}

impl BlkRuntime<'_>
{
    /// Take the device down for a system sleep, with no request in flight: have it make the writes
    /// it completed durable, since it may lose its power and no client knows to ask, then reset it,
    /// then stop the interrupt-service thread, in that order, so no interrupt of the device comes
    /// after the last one the thread acknowledges, then unbind a wired line, on which another
    /// device's still can ([`LineBinding`]).
    ///
    /// # Errors
    /// The device is not quiet.
    pub fn take_down(&mut self) -> Result<(), Failed>
    {
        if !self.flush_for_sleep()
        {
            std::os::seraph::log!(error: "suspend failed, writes not flushed");
            return Err(Failed);
        }
        if !reset(self.transport)
        {
            std::os::seraph::log!(error: "suspend failed, {}", BringUpError::Reset);
            return Err(Failed);
        }
        if !self.isr.park()
        {
            std::os::seraph::log!(error: "suspend failed, interrupt-service thread not stopped");
            return Err(Failed);
        }
        // The unbind derives a capability, which needs one slot; the derivation says
        // whether there is one.
        let _ = crate::headroom::hold();
        if self.interrupt.unbind().is_err()
        {
            std::os::seraph::log!(error: "suspend failed, interrupt line not unbound");
            return Err(Failed);
        }
        Ok(())
    }

    /// Flush the device for a system sleep; whether every write it completed is
    /// durable, or as durable as a device that serves no flush makes it. True for one
    /// that lost a request, which serves nothing any more.
    ///
    /// The flush gets [`driver_power::DRAIN_BOUND`], past which devmgr was answered
    /// that the driver is busy. One that outlasts it, or that fails, refuses the
    /// sleep, and the reset of the `RESUME` after that ends its chain.
    fn flush_for_sleep(&mut self) -> bool
    {
        if self.device_faulted || !self.setup.negotiated.flushes()
        {
            return true;
        }
        let logged = crate::Logged {
            request: Request::Flush,
            block_count: 0,
            badge: virtio_blk::POWER_BADGE,
        };
        let (outcome, _) = crate::run_request(self, &logged, driver_power::DRAIN_BOUND);
        outcome
            == IoOutcome::Completed {
                status: virtio_blk::VIRTIO_BLK_S_OK,
            }
    }

    /// Set the device up again after [`Self::take_down`], and only then bind its
    /// interrupt and start the interrupt-service thread. One that lost a request
    /// before the sleep is reset alone, and serves no transfer after it either.
    ///
    /// # Errors
    /// The device does not serve as it did.
    pub fn bring_up(&mut self) -> Result<(), Failed>
    {
        let up = if self.device_faulted
        {
            reset(self.transport)
                .then_some(())
                .ok_or(BringUpError::Reset)
        }
        else
        {
            self.set_up_again()
        };
        if let Err(e) = up
        {
            std::os::seraph::log!(error: "resume failed, {e}");
            return Err(Failed);
        }
        let Ok(interrupt) = self.interrupt.bind()
        else
        {
            std::os::seraph::log!(error: "resume failed, interrupt not bound");
            return Err(Failed);
        };
        if !self.isr.unpark(interrupt)
        {
            std::os::seraph::log!(error: "resume failed, interrupt-service thread gone");
            return Err(Failed);
        }
        Ok(())
    }

    /// The bring-up over the rings and the queue the driver has. The queue's
    /// doorbell lies in the register window checked at the start, whose layout
    /// the device's capabilities fix.
    fn set_up_again(&mut self) -> Result<(), BringUpError>
    {
        let interrupt = self.setup.interrupt;
        if negotiate(self.transport, interrupt)? != self.setup.negotiated
        {
            return Err(BringUpError::Changed);
        }
        let queue_size = self.vq.queue_size();
        if size_queue(self.transport, queue_size)? != queue_size
        {
            return Err(BringUpError::Changed);
        }
        // The reset is acknowledged: the device writes nothing into the rings.
        self.vq.restart();
        start_queue(self.transport, queue_size, self.setup.ring_addr, interrupt)?;
        go(self.transport);
        Ok(())
    }
}
