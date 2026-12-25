// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/serial_labels.rs

//! IPC labels of the serial protocol: byte write, byte read, and RX-notify
//! registration on a byte transport.
//!
//! Two drivers serve it. The serial (UART) driver (`services/drivers/serial`)
//! owns the platform UART hardware authority (an `IoPort` for COM1 on x86-64,
//! an `Mmio` for the QEMU `virt` NS16550 at its platform-static address on
//! RISC-V) and is the sole driver-mediated path for userspace console serial
//! bytes in both directions; devmgr hands clients a cap on it badged with
//! [`serial_labels::WRITE_AUTHORITY`](crate::serial_labels::WRITE_AUTHORITY) | [`serial_labels::READ_AUTHORITY`](crate::serial_labels::READ_AUTHORITY) via
//! [`devmgr_labels::QUERY_DEVICE`](crate::devmgr_labels::QUERY_DEVICE) on the `serial` class. The virtio-console
//! driver (`services/drivers/virtio/console`) serves the debug port, handed
//! out the same way on the `debug-port` class. Line-control and flow-control
//! surfaces are planned but unimplemented (see the driver `README.md`); they
//! are not on the wire.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::badge::{Badge, Kind, Rights};

/// Write bytes to the transport (the UART, or the debug port).
///
/// The payload byte length rides bits 16-31 of the label, the bytes are packed
/// via `.bytes(0, …)` into the data words, and the receiver reads
/// `byte_len.div_ceil(8)` words. The length field is not
/// [`stream_labels::STREAM_BYTES`]'s, which is 10 bits wide with other fields
/// above it. The caller's badge must carry [`WRITE_AUTHORITY`]. Reply: empty
/// body, status code in the reply label.
///
/// The reply means the bytes are queued in order behind every earlier
/// write: the serial driver answers once they are in its transmit ring, and
/// the transmit interrupt drains the ring. A caller that must know its bytes
/// are on the line (output a power-off or reset may follow) sets
/// [`SERIAL_WRITE_SENT`]. A write that waits on a transmitter that makes no
/// progress (a full ring, or a `SERIAL_WRITE_SENT` wait) is answered
/// [`super::serial_errors::STALLED`] after the driver's stall bound, with
/// `data[0]` the count of the call's bytes the driver took: written, or in
/// its transmit ring to be written. Those bytes are never sent again; the
/// rest, if any, were not taken.
///
/// # Label encoding
/// - Bits 0-15: label ID (`SERIAL_WRITE_BYTES`)
/// - Bits 16-31: byte length of the payload in this call (0..=512).
/// - Bit 32: [`SERIAL_WRITE_SENT`].
///
/// 512 is the whole data area (`MSG_DATA_WORDS_MAX * 8`); callers split a
/// longer write over more calls.
pub const SERIAL_WRITE_BYTES: u64 = 1;

/// Flag of [`SERIAL_WRITE_BYTES`]: the reply waits until the write's bytes,
/// and every byte queued before them, have left the transport. The serial
/// driver answers once the UART reports its transmitter empty (LSR TEMT:
/// the transmit FIFO and the shift register), so nothing of the write is
/// left in the UART when a power-off cuts it. A zero-length write with the
/// flag is a barrier for everything written before it. logd's writer sends
/// each line as plain chunks and sets the flag only on the zero-length
/// barrier that ends the line, so the line is on the wire before logd moves
/// on to the next. The virtio-console driver answers every write once the device has
/// taken it, and needs no flag.
pub const SERIAL_WRITE_SENT: u64 = 1 << 32;

/// Read the bytes currently received: the UART receive FIFO, or the debug
/// port's received bytes.
///
/// Non-blocking: the driver drains whatever is ready and replies at once,
/// possibly with zero bytes. Callers that want to sleep until input arrives
/// register a notification via [`SERIAL_REGISTER_RX_NOTIFY`] and wait on it
/// between reads. Request: empty body; the caller's badge must carry
/// [`READ_AUTHORITY`].
///
/// Reply ([`super::serial_errors::SUCCESS`]): the byte count rides bits
/// 16-31 of the reply label (0..=512), the bytes are packed via
/// `.bytes(0, …)` into the data words (the same wire shape as
/// [`SERIAL_WRITE_BYTES`], in the reply direction).
pub const SERIAL_READ_BYTES: u64 = 2;

/// Register a notification kicked when receive data becomes ready.
///
/// Request: the client's notification cap in cap slot 0; the caller's badge
/// must carry [`READ_AUTHORITY`]. The driver keeps the notification and
/// signals it when received bytes arrive: the serial (UART) driver from its
/// transmitter thread, which takes bytes out of the UART on its receive
/// interrupt, the virtio-console driver from its interrupt-service thread on
/// each interrupt of its device. A later registration replaces the
/// notification kept before. Either way a client loops: drain with
/// `SERIAL_READ_BYTES`, then wait on its notification with a bounded
/// timeout, so an interrupt the driver lost (the serial driver's x86 UART
/// line is edge-triggered, mode 0) is recovered by the timeout-driven
/// re-drain. Reply: empty body, status in the reply label
/// ([`super::serial_errors::REGISTER_FAILED`] if the driver has no
/// interrupt to signal from, or the cap is not a notification it may
/// signal).
pub const SERIAL_REGISTER_RX_NOTIFY: u64 = 3;

/// Right of a client badge on a serial driver's service endpoint, right 0 of
/// kind 0 (docs/capability-model.md § Kind and rights pattern). devmgr mints
/// it on the SEND a [`devmgr_labels::QUERY_DEVICE`] on the `serial` and
/// `debug-port` classes returns, as the class file grants; it gates
/// [`SERIAL_WRITE_BYTES`].
pub const WRITE_AUTHORITY: Rights = Rights::bit::<0>();

/// Right 1 of a client badge on a serial driver's service endpoint, gating
/// [`SERIAL_READ_BYTES`] and [`SERIAL_REGISTER_RX_NOTIFY`]. The `serial`
/// and `debug-port` class files grant it beside [`WRITE_AUTHORITY`].
pub const READ_AUTHORITY: Rights = Rights::bit::<1>();

/// Every right a client badge on a serial driver's endpoint may carry:
/// [`WRITE_AUTHORITY`] and [`READ_AUTHORITY`].
pub const CLIENT_RIGHTS: Rights = WRITE_AUTHORITY.union(READ_AUTHORITY);

/// Whether a serial driver serves the label whose ID (bits 0-15) is `label`
/// on `badge`: [`SERIAL_WRITE_BYTES`] on a client badge carrying
/// [`WRITE_AUTHORITY`], [`SERIAL_READ_BYTES`] and
/// [`SERIAL_REGISTER_RX_NOTIFY`] on one carrying [`READ_AUTHORITY`]; no
/// other label.
#[must_use]
pub const fn served_on(label: u64, badge: u64) -> bool
{
    let badge = Badge::from_raw(badge);
    match label
    {
        SERIAL_WRITE_BYTES => badge.grants(Kind::CLIENT, WRITE_AUTHORITY),
        SERIAL_READ_BYTES | SERIAL_REGISTER_RX_NOTIFY => badge.grants(Kind::CLIENT, READ_AUTHORITY),
        _ => false,
    }
}

#[cfg(kani)]
mod proofs
{
    //! The contract of the endpoint's gate (`crate::property`) on every label,
    //! badge and added rights.

    use crate::property;

    /// The gate serves each label on a client badge with its right alone, and
    /// adding a right to a badge never refuses a label. Loops only over the
    /// fixed label table.
    #[kani::proof]
    fn the_gate_serves_by_kind_and_additive_rights()
    {
        property::drivers::serial_gate_holds(kani::any(), kani::any(), kani::any());
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a gate that serves the write label on the read right or
    // a read label on the write right, serves a label on another kind or on
    // the un-badged 0, or refuses one its right admits.
    #[test]
    fn the_gate_serves_each_label_on_its_kind_and_right()
    {
        let write = Badge::new(Kind::CLIENT, WRITE_AUTHORITY, 1).unwrap().raw();
        let read = Badge::new(Kind::CLIENT, READ_AUTHORITY, 1).unwrap().raw();
        let both = Badge::new(Kind::CLIENT, CLIENT_RIGHTS, 1).unwrap().raw();
        let other_kind = Badge::new(Kind::new::<1>(), Rights::first::<12>(), 1)
            .unwrap()
            .raw();
        for label in 0..=0x40
        {
            let reads = label == SERIAL_READ_BYTES || label == SERIAL_REGISTER_RX_NOTIFY;
            assert_eq!(
                served_on(label, write),
                label == SERIAL_WRITE_BYTES,
                "label {label}"
            );
            assert_eq!(served_on(label, read), reads, "label {label}");
            assert_eq!(
                served_on(label, both),
                reads || label == SERIAL_WRITE_BYTES,
                "label {label}"
            );
            assert!(!served_on(label, other_kind), "label {label}");
            assert!(!served_on(label, 0), "label {label}");
        }
    }
}
