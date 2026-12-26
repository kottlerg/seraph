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
//!
//! Either driver's request gate admits a request by [`TABLE`] and refuses any
//! other with [`crate::gate::REQUEST_REFUSED`], deleting its capabilities.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use syscall_abi::MSG_DATA_WORDS_MAX;

use crate::badge::{Kind, Rights};
use crate::gate::{Admitted, BadgeLayout, Count, Need, Row, Table, WHOLE_LABEL};
use crate::serial_errors;

/// Write bytes to the transport (the UART, or the debug port).
///
/// The payload byte length rides bits 16-31 of the label, and the bytes are
/// packed via `.bytes(0, …)` into the data words, which must carry them all:
/// [`decode_write`] reads the request, and the driver answers a length past
/// the words with [`super::serial_errors::BAD_LENGTH`], having written
/// nothing. The length field is not
/// [`stream_labels::STREAM_BYTES`]'s, which is 10 bits wide with other fields
/// above it. The request carries no capability, and the caller's badge must
/// carry [`WRITE_AUTHORITY`]. Reply: empty body, status code in the reply
/// label.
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
/// between reads. Request: no data word and no capability; the caller's badge
/// must carry [`READ_AUTHORITY`].
///
/// Reply ([`super::serial_errors::SUCCESS`]): the byte count rides bits
/// 16-31 of the reply label (0..=512), the bytes are packed via
/// `.bytes(0, …)` into the data words (the same wire shape as
/// [`SERIAL_WRITE_BYTES`], in the reply direction).
pub const SERIAL_READ_BYTES: u64 = 2;

/// Register a notification kicked when receive data becomes ready.
///
/// Request: no data word, and the client's notification cap in cap slot 0; the
/// caller's badge must carry [`READ_AUTHORITY`]. The table admits a request
/// without the cap too, since the kernel delivers a request whose transfer
/// failed with none (docs/ipc-design.md § Receive-Failure Policy). The driver
/// keeps the notification and signals it when received bytes arrive: the serial
/// (UART) driver from its transmitter thread, which takes bytes out of the UART
/// on its receive interrupt, the virtio-console driver from its
/// interrupt-service thread on each interrupt of its device. A later
/// registration replaces the notification kept before. Either way a client
/// loops: drain with `SERIAL_READ_BYTES`, then wait on its notification with
/// a bounded timeout, so an interrupt the driver lost (the serial driver's x86
/// UART line is edge-triggered, mode 0) is recovered by the timeout-driven
/// re-drain. Reply: empty body, status in the reply label
/// ([`super::serial_errors::REGISTER_FAILED`] if the driver has no
/// interrupt to signal from, no cap was delivered, or the cap is not a
/// notification it may signal).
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

/// The operations of the serial protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op
{
    /// [`SERIAL_WRITE_BYTES`].
    Write,
    /// [`SERIAL_READ_BYTES`].
    Read,
    /// [`SERIAL_REGISTER_RX_NOTIFY`].
    RegisterRxNotify,
}

/// The label bits of a write's payload length: 16 to 31.
pub(crate) const LENGTH_FIELD: u64 = 0xFFFF << 16;

/// A whole message's data words.
#[expect(
    clippy::cast_possible_truncation,
    reason = "MSG_DATA_WORDS_MAX is 64, within u8"
)]
pub(crate) const ALL_WORDS: u8 = MSG_DATA_WORDS_MAX as u8;

/// The endpoint's gate rows, the write, which every console line sends, first.
const ROWS: [Row<Op>; 3] = [
    Row {
        op: Op::Write,
        opcode: SERIAL_WRITE_BYTES,
        mask: !(LENGTH_FIELD | SERIAL_WRITE_SENT),
        kind: Kind::CLIENT,
        rights: Need::Every(WRITE_AUTHORITY),
        words: Count::between(0, ALL_WORDS),
        caps: Count::exactly(0),
    },
    Row {
        op: Op::Read,
        opcode: SERIAL_READ_BYTES,
        mask: WHOLE_LABEL,
        kind: Kind::CLIENT,
        rights: Need::Every(READ_AUTHORITY),
        words: Count::exactly(0),
        caps: Count::exactly(0),
    },
    Row {
        op: Op::RegisterRxNotify,
        opcode: SERIAL_REGISTER_RX_NOTIFY,
        mask: WHOLE_LABEL,
        kind: Kind::CLIENT,
        rights: Need::Every(READ_AUTHORITY),
        words: Count::exactly(0),
        caps: Count::between(0, 1),
    },
];

/// The table a serial driver checks every request on its service endpoint
/// against.
pub const TABLE: Table<Op, BadgeLayout> = Table::new(&ROWS);

/// Every label a serial driver's service endpoint serves.
pub const LABELS: [u64; 3] = [
    SERIAL_WRITE_BYTES,
    SERIAL_READ_BYTES,
    SERIAL_REGISTER_RX_NOTIFY,
];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS),
    "a serial label has no row, or a row no label"
);

/// A [`SERIAL_WRITE_BYTES`] request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Write<'m>
{
    /// The bytes to write.
    pub bytes: &'m [u8],
    /// Whether the reply waits until they have left the transport
    /// ([`SERIAL_WRITE_SENT`]).
    pub sent: bool,
}

/// The write `admitted`, an [`Op::Write`], asks for.
///
/// # Errors
///
/// [`serial_errors::BAD_LENGTH`] when the label's length is past the bytes
/// the data words carry.
pub fn decode_write<'m>(admitted: &Admitted<'m, Op>) -> Result<Write<'m>, u64>
{
    let bytes =
        payload(admitted.label(), admitted.data_bytes()).ok_or(serial_errors::BAD_LENGTH)?;
    Ok(Write {
        bytes,
        sent: admitted.label() & SERIAL_WRITE_SENT != 0,
    })
}

/// The payload of a byte write of `label`, whose length rides
/// [`LENGTH_FIELD`]: that many bytes of `data`, the bytes of the request's
/// data words, from its front; `None` when `data` holds fewer.
pub(crate) fn payload(label: u64, data: &[u8]) -> Option<&[u8]>
{
    // The field is 16 bits wide, so its value fits any `usize`.
    let len = usize::try_from((label & LENGTH_FIELD) >> 16).ok()?;
    data.get(..len)
}

#[cfg(kani)]
mod proofs
{
    //! The endpoint's gate table, through `property::request_gate_holds`,
    //! and the read of a write.

    use crate::property;

    /// Every label, badge, capability set and request of up to 6 data words is
    /// decided by the table's first check that fails, its badge decoded at its
    /// bits, its capabilities deleted when it is refused, and its reply the
    /// refusal's. The longest loop is the byte compare of the admitted
    /// request's 6 data words with the message's, 48 bytes, so an unwind
    /// bound of 50 covers it, the search of the table's rows and the walks of
    /// the 4 capabilities.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// A write of any label, badge and up to 6 data words is read as the bytes
    /// its length names, or refused when the words carry fewer. The payload is
    /// compared by its place, so the unwind bound of 50 of the gate's proof,
    /// which decides the same request here, covers every loop.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_write_is_read_as_its_length_of_bytes()
    {
        property::drivers::serial_write_holds(&property::any_message::<6>());
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::badge::Badge;
    use crate::gate::Refusal;

    // Defect caught: a row that serves the write label on the read right or a
    // read label on the write right, one that serves another kind or the
    // un-badged 0, or one that takes a cap its operation does not keep.
    #[test]
    fn each_label_is_admitted_on_its_right_alone()
    {
        let badge = |kind, rights| Badge::new(kind, rights, 1).unwrap().raw();
        let write = badge(Kind::CLIENT, WRITE_AUTHORITY);
        let read = badge(Kind::CLIENT, READ_AUTHORITY);
        let other_kind = badge(Kind::new::<1>(), Rights::first::<12>());
        for (label, op, holder, lacking, caps) in [
            (
                SERIAL_WRITE_BYTES | SERIAL_WRITE_SENT | LENGTH_FIELD,
                Op::Write,
                write,
                read,
                0,
            ),
            (SERIAL_READ_BYTES, Op::Read, read, write, 0),
            (
                SERIAL_REGISTER_RX_NOTIFY,
                Op::RegisterRxNotify,
                read,
                write,
                1,
            ),
        ]
        {
            let decide = |badge, words, caps| {
                TABLE
                    .admit(label, badge, words, caps)
                    .map(|admitted| admitted.op)
            };
            assert_eq!(decide(holder, 0, caps), Ok(op), "label {label:#x}");
            assert_eq!(decide(holder, 0, 0), Ok(op), "label {label:#x}");
            assert_eq!(decide(lacking, 0, 0), Err(Refusal::MissingRight));
            assert_eq!(decide(0, 0, 0), Err(Refusal::MissingRight));
            assert_eq!(decide(other_kind, 0, 0), Err(Refusal::WrongKind));
            assert_eq!(decide(holder, 0, caps + 1), Err(Refusal::CapCount));
        }
        let words = |label, words| {
            TABLE
                .admit(label, read, words, 0)
                .map(|admitted| admitted.op)
        };
        assert_eq!(words(SERIAL_READ_BYTES, 1), Err(Refusal::WordCount));
        assert_eq!(words(SERIAL_REGISTER_RX_NOTIFY, 1), Err(Refusal::WordCount));
        // The label's bits above the length and the flag name no request.
        assert_eq!(
            TABLE.admit(SERIAL_WRITE_BYTES | (1 << 33), write, 0, 0),
            Err(Refusal::UnknownLabel)
        );
    }

    // Defect caught: a length cut to the bytes delivered, so a client believes
    // bytes written that it never sent, or one read past its 16 bits.
    #[test]
    fn a_payload_is_its_labels_length_and_never_past_the_words()
    {
        let data = *b"abcdefgh";
        let label = |len: u64| SERIAL_WRITE_BYTES | SERIAL_WRITE_SENT | (len << 16);
        assert_eq!(payload(label(0), &data), Some(&b""[..]));
        assert_eq!(payload(label(5), &data), Some(&b"abcde"[..]));
        assert_eq!(payload(label(8), &data), Some(&data[..]));
        assert_eq!(payload(label(9), &data), None);
        assert_eq!(payload(label(0xFFFF), &data), None);
        assert_eq!(payload(label(1), &[]), None);
    }
}
