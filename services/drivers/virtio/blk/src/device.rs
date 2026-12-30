// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/virtio/blk/src/device.rs

//! The device's bring-up (`VirtIO` 1.2 § 3.1.1), one for the driver's start
//! and for each `RESUME` after a system sleep, whose device kept no state; and
//! how the driver takes the device down for one ([`BlkRuntime::take_down`]).

use std::fmt;
use std::sync::mpsc::{Receiver, Sender};
use std::time::Instant;

use driver_power::Failed;
use virtio_blk::Geometry;
use virtio_core::bootstrap::DeviceInterrupt;
use virtio_core::pci::{ConfigError, PciTransport};
use virtio_core::virtqueue;
use virtio_core::{STATUS_ACKNOWLEDGE, STATUS_DRIVER, STATUS_DRIVER_OK, STATUS_FEATURES_OK};

use crate::BlkRuntime;

/// The descriptors of one request's chain, which the device's queue has to hold.
const CHAIN: u16 = 3;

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
            // is a device address devmgr returned; and the block-size report when
            // the device offers it.
            device_features
                & (virtio_core::VIRTIO_F_VERSION_1
                    | virtio_core::VIRTIO_F_ACCESS_PLATFORM
                    | virtio_blk::VIRTIO_BLK_F_BLK_SIZE)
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
    let geometry = Geometry::new(capacity, blk_size)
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
    if queue_size < CHAIN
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

/// The interrupt-service thread, as the service loop stops it while the device
/// is down and starts it again.
pub struct IsrThread
{
    /// The notification the device's interrupt is bound to.
    pub notification: u64,
    /// The thread says here that it has stopped.
    pub stopped: Receiver<()>,
    /// The thread waits here, stopped, for its start.
    pub start: Sender<()>,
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

    /// Have a stopped thread serve again. An interrupt delivered meanwhile is
    /// still pending on the notification, and is acknowledged now.
    fn unpark(&mut self) -> bool
    {
        if self.parked
        {
            self.parked = self.start.send(()).is_err();
        }
        !self.parked
    }
}

impl BlkRuntime<'_>
{
    /// Take the device down for a system sleep, with no request in flight:
    /// reset it, then stop the interrupt-service thread, in that order, so no
    /// interrupt of the device comes after the last one the thread acknowledges.
    ///
    /// # Errors
    /// The device is not quiet.
    pub fn take_down(&mut self) -> Result<(), Failed>
    {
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
        Ok(())
    }

    /// Set the device up again after [`Self::take_down`], and only then start
    /// the interrupt-service thread. One that lost a request before the sleep is
    /// reset alone, and serves no transfer after it either.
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
        if !self.isr.unpark()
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
