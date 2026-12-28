// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/serial_labels.rs

//! IPC labels of the serial protocol: byte write, byte read, and RX-notify
//! registration on a byte transport.
//!
//! A driver serves it on two endpoints. Its service endpoint takes the writes
//! ([`SERIAL_WRITE_BYTES`]), which can wait on the transmitter. The receive
//! side, a second endpoint the driver makes, takes the reads
//! ([`SERIAL_READ_BYTES`]) and the registrations
//! ([`SERIAL_REGISTER_RX_NOTIFY`]), so no number of waiting writes keeps a
//! read waiting. A client asks for a SEND on it once for each instance of the
//! driver ([`SERIAL_OPEN_RECEIVE`], [`open_receive`]).
//!
//! Two drivers serve it. The serial (UART) driver (`services/drivers/serial`)
//! owns the platform UART hardware authority (an `IoPort` for COM1 on x86-64,
//! an `Mmio` for the QEMU `virt` NS16550 at its platform-static address on
//! RISC-V) and is the sole driver-mediated path for userspace console serial
//! bytes in both directions; devmgr hands clients a cap on it badged with
//! [`WRITE_AUTHORITY`] | [`READ_AUTHORITY`] via
//! [`devmgr_labels::QUERY_DEVICE`](crate::devmgr_labels::QUERY_DEVICE) on the
//! `serial` class. The virtio-console driver
//! (`services/drivers/virtio/console`) serves the debug port, handed out the
//! same way on the `debug-port` class. Line-control and flow-control
//! surfaces are planned but unimplemented (see the driver `README.md`); they
//! are not on the wire.
//!
//! Either driver's request gates admit a request by [`TABLE`] on the service
//! endpoint and by [`RECEIVE_TABLE`] on the receive side, and refuse any
//! other with [`crate::gate::REQUEST_REFUSED`], deleting its capabilities.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use syscall_abi::{
    CAP_INFO_TAG_RIGHTS, CAP_TAG_NOTIFICATION, MSG_DATA_WORDS_MAX, RIGHTS_NTF_NOTIFY,
};

use crate::badge::{Kind, Rights};
use crate::devmgr_labels::driver_badge;
use crate::gate::{
    Admitted, BadgeLayout, Count, Need, REQUEST_REFUSED, Row, Table, WHOLE_LABEL, gate,
};
use crate::reply::{self, Fault};
use crate::serve::Reply;
use crate::{IpcMessage, serial_errors};

/// How long, in milliseconds, a write waits on a transmitter that makes no
/// progress before it is answered [`super::serial_errors::STALLED`], on
/// either driver: logd's sink stall bound (`SINK_STALL_MS`), so a stalled
/// UART is reported by its driver no later than logd would give up on it
/// (`docs/limits.md`).
pub const TX_STALL_MS: u64 = 1000;

/// The most bytes one message carries either way: a whole message's data
/// words. A client splits a longer write, and reads more with further reads.
pub const MESSAGE_BYTES: usize = MSG_DATA_WORDS_MAX * 8;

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
/// write: the serial driver answers once they are in its transmit ring, which
/// the transmit interrupt drains, and the virtio-console driver once the
/// device has taken them. A caller that must know its bytes are on the line
/// (output a power-off or reset may follow) sets [`SERIAL_WRITE_SENT`]. A
/// write that waits on a transmitter that makes no progress is answered
/// [`super::serial_errors::STALLED`] after [`TX_STALL_MS`], with `data[0]`
/// the count of the call's bytes the driver took: written, or held by it or
/// its device to be written. Those bytes are never sent again; the
/// rest, if any, were not taken. [`write_reply`] reads the reply.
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
/// on to the next. The virtio-console driver answers every write once the
/// device has taken it, and needs no flag.
pub const SERIAL_WRITE_SENT: u64 = 1 << 32;

/// Read the bytes currently received: the UART receive FIFO, or the debug
/// port's received bytes.
///
/// Non-blocking: the driver drains whatever is ready and replies at once,
/// possibly with zero bytes. Callers that want to sleep until input arrives
/// register a notification via [`SERIAL_REGISTER_RX_NOTIFY`] and wait on it
/// between reads. Request, on the receive side ([`SERIAL_OPEN_RECEIVE`]): no
/// data word and no capability; the caller's badge must carry
/// [`READ_AUTHORITY`].
///
/// Reply ([`super::serial_errors::SUCCESS`]): the byte count rides bits
/// 16-31 of the reply label (0..=512), the bytes are packed via
/// `.bytes(0, …)` into the data words (the same wire shape as
/// [`SERIAL_WRITE_BYTES`], in the reply direction), which are as many as the
/// bytes take, and it carries no capability: [`read_reply`] reads it.
pub const SERIAL_READ_BYTES: u64 = 2;

/// Register a notification kicked when receive data becomes ready.
///
/// Request, on the receive side ([`SERIAL_OPEN_RECEIVE`]): no data word, and
/// the client's notification cap in cap slot 0; the caller's badge must carry
/// [`READ_AUTHORITY`]. The table admits a request without the cap too, since
/// the kernel delivers a request whose transfer failed with none
/// (docs/ipc-design.md § Receive-Failure Policy). The driver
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

/// Ask for a SEND on the driver's receive side, the endpoint
/// [`SERIAL_READ_BYTES`] and [`SERIAL_REGISTER_RX_NOTIFY`] are served on.
///
/// Request, on the service endpoint: no data word and no capability; the
/// caller's badge must carry [`READ_AUTHORITY`]. Reply
/// ([`super::serial_errors::SUCCESS`]): one capability, a SEND with the grant
/// right a registration's transfer needs, badged with [`READ_AUTHORITY`]
/// alone; or [`super::serial_errors::OPEN_FAILED`]. The capability ends with
/// the driver, so a client that takes up another instance of it opens that
/// one's receive side.
pub const SERIAL_OPEN_RECEIVE: u64 = 4;

/// Right of a client badge on a serial driver's service endpoint, right 0 of
/// kind 0 (docs/capability-model.md § Kind and rights pattern). devmgr mints
/// it on the SEND a [`devmgr_labels::QUERY_DEVICE`] on the `serial` and
/// `debug-port` classes returns, as the class file grants; it gates
/// [`SERIAL_WRITE_BYTES`].
pub const WRITE_AUTHORITY: Rights = Rights::bit::<0>();

/// Right 1 of a client badge on a serial driver's service endpoint, gating
/// [`SERIAL_OPEN_RECEIVE`], and the one right of the badge on the receive side,
/// gating [`SERIAL_READ_BYTES`] and [`SERIAL_REGISTER_RX_NOTIFY`]. The `serial`
/// and `debug-port` class files grant it beside [`WRITE_AUTHORITY`].
pub const READ_AUTHORITY: Rights = Rights::bit::<1>();

/// Every right a client badge on a serial driver's endpoint may carry:
/// [`WRITE_AUTHORITY`] and [`READ_AUTHORITY`].
pub const CLIENT_RIGHTS: Rights = WRITE_AUTHORITY.union(READ_AUTHORITY);

/// The operations of a serial driver's service endpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op
{
    /// [`SERIAL_WRITE_BYTES`].
    Write,
    /// [`SERIAL_OPEN_RECEIVE`].
    OpenReceive,
}

/// The operations of a serial driver's receive side.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiveOp
{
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

/// The service endpoint's gate rows, the write, which every console line sends,
/// first.
const ROWS: [Row<Op>; 2] = [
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
        op: Op::OpenReceive,
        opcode: SERIAL_OPEN_RECEIVE,
        mask: WHOLE_LABEL,
        kind: Kind::CLIENT,
        rights: Need::Every(READ_AUTHORITY),
        words: Count::exactly(0),
        caps: Count::exactly(0),
    },
];

/// The receive side's gate rows, the read, which every wake of a client sends,
/// first.
const RECEIVE_ROWS: [Row<ReceiveOp>; 2] = [
    Row {
        op: ReceiveOp::Read,
        opcode: SERIAL_READ_BYTES,
        mask: WHOLE_LABEL,
        kind: Kind::CLIENT,
        rights: Need::Every(READ_AUTHORITY),
        words: Count::exactly(0),
        caps: Count::exactly(0),
    },
    Row {
        op: ReceiveOp::RegisterRxNotify,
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

/// The table a serial driver checks every request on its receive side against.
pub const RECEIVE_TABLE: Table<ReceiveOp, BadgeLayout> = Table::new(&RECEIVE_ROWS);

/// Every label a serial driver's service endpoint serves.
pub const LABELS: [u64; 2] = [SERIAL_WRITE_BYTES, SERIAL_OPEN_RECEIVE];

/// Every label a serial driver's receive side serves.
pub const RECEIVE_LABELS: [u64; 2] = [SERIAL_READ_BYTES, SERIAL_REGISTER_RX_NOTIFY];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS) && RECEIVE_TABLE.serves_labels(&RECEIVE_LABELS),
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

/// Serve `msg`, a request on a serial driver's service endpoint, and leave its
/// answer in `reply`. `write` makes a write: `Ok` once the driver has it as
/// [`SERIAL_WRITE_BYTES`] says, `Err` with the bytes taken when it stalled. A
/// client that asks for the receive side gets a SEND on `receive_side`, the
/// driver's second endpoint, deleted again when the reply does not reach it.
pub fn serve(
    msg: &IpcMessage,
    receive_side: u64,
    reply: &mut Reply,
    write: impl FnOnce(Write<'_>) -> Result<(), usize>,
)
{
    match gate(&TABLE, msg)
    {
        Ok(admitted) => match admitted.op()
        {
            Op::Write => reply.set(match decode_write(&admitted).map(write)
            {
                Ok(Ok(())) => IpcMessage::new(serial_errors::SUCCESS),
                Ok(Err(taken)) => stalled(taken),
                Err(code) => IpcMessage::new(code),
            }),
            Op::OpenReceive => reply.set_or_delete_caps(receive_side_reply(receive_side)),
        },
        Err(refused) => reply.set(refused.reply()),
    }
}

/// The answer to a [`SERIAL_READ_BYTES`] that took `bytes`, at most a whole
/// message's 512.
#[must_use]
pub fn received(bytes: &[u8]) -> IpcMessage
{
    // At most 512, so the count fits the label's 16 bits.
    IpcMessage::builder(serial_errors::SUCCESS | ((bytes.len() as u64) << 16))
        .bytes(0, bytes)
        .build()
}

/// The answer to a write whose wait on the transmitter ended with `taken` of
/// its bytes taken: [`serial_errors::STALLED`] with that count.
fn stalled(taken: usize) -> IpcMessage
{
    IpcMessage::builder(serial_errors::STALLED)
        .word(0, taken as u64)
        .build()
}

/// How many of a write's `len` bytes the driver took, by `reply`, its answer
/// to the [`SERIAL_WRITE_BYTES`]: all of them, or the count of a
/// [`serial_errors::STALLED`], whose caller may send the rest.
///
/// # Errors
///
/// [`Fault::Refused`] for a bare [`serial_errors::BAD_LENGTH`] or the request
/// gate's refusal ([`REQUEST_REFUSED`] with its reason), [`Fault::Malformed`]
/// for any other reply, a count past `len` among them; every capability the
/// reply delivered is deleted first.
pub fn write_reply(reply: &IpcMessage, len: usize) -> Result<usize, Fault>
{
    write_reply_with(reply, len, |cap| {
        // As in [`read_reply`].
        let _ = syscall::cap_delete(cap);
    })
}

/// [`write_reply`], deleting each capability of a reply it does not take with
/// `delete`.
pub(crate) fn write_reply_with(
    reply: &IpcMessage,
    len: usize,
    delete: impl FnMut(u64),
) -> Result<usize, Fault>
{
    if reply.caps().is_empty()
    {
        match (reply.label, reply.words())
        {
            (serial_errors::SUCCESS, []) => return Ok(len),
            (serial_errors::STALLED, &[taken]) =>
            {
                if let Ok(taken) = usize::try_from(taken)
                    && taken <= len
                {
                    return Ok(taken);
                }
            }
            _ =>
            {}
        }
    }
    Err(reply::refuse(
        reply,
        &[serial_errors::BAD_LENGTH, REQUEST_REFUSED],
        delete,
    ))
}

/// The driver's answer to a [`SERIAL_OPEN_RECEIVE`]: a SEND derived from
/// `receive_side`, its receive endpoint, badged with [`READ_AUTHORITY`] alone.
fn receive_side_reply(receive_side: u64) -> IpcMessage
{
    syscall::cap_derive_badge(
        receive_side,
        syscall::RIGHTS_EP_SEND_GRANT,
        driver_badge(READ_AUTHORITY),
    )
    .map_or_else(
        |_| IpcMessage::new(serial_errors::OPEN_FAILED),
        |send| {
            IpcMessage::builder(serial_errors::SUCCESS)
                .cap(send)
                .build()
        },
    )
}

/// Write `bytes` through `driver`, a SEND whose badge carries
/// [`WRITE_AUTHORITY`], in as many messages as they take. The bytes a stalled
/// write did not take are sent again until the driver takes them, so a
/// transmitter that makes no progress holds the caller.
///
/// # Errors
///
/// The status of the failed call or the fault of the refused or malformed
/// reply that ended the write: the bytes after it are not written.
///
/// # Safety
/// As for [`open_receive`].
pub unsafe fn write_all(driver: u64, bytes: &[u8], ipc_buf: *mut u64) -> Result<(), WriteError>
{
    for chunk in bytes.chunks(MESSAGE_BYTES)
    {
        let mut rest = chunk;
        while !rest.is_empty()
        {
            // SAFETY: `ipc_buf` per this function's contract.
            let taken = unsafe { write_once(driver, rest, ipc_buf) }?;
            rest = rest.get(taken..).unwrap_or_default();
        }
    }
    Ok(())
}

/// The [`SERIAL_WRITE_BYTES`] of `bytes`, at most [`MESSAGE_BYTES`].
fn write_request(bytes: &[u8]) -> IpcMessage
{
    IpcMessage::builder(SERIAL_WRITE_BYTES | ((bytes.len() as u64) << 16))
        .bytes(0, bytes)
        .build()
}

/// Send one write of `bytes`, at most [`MESSAGE_BYTES`], and return how many of
/// them the driver took.
///
/// # Errors
///
/// As for [`write_all`].
///
/// # Safety
/// As for [`open_receive`].
unsafe fn write_once(driver: u64, bytes: &[u8], ipc_buf: *mut u64) -> Result<usize, WriteError>
{
    // SAFETY: `ipc_buf` per this function's contract.
    let reply = match unsafe { crate::ipc_call(driver, &write_request(bytes), ipc_buf) }
    {
        Ok(reply) => reply,
        Err(e) => return Err(WriteError::Call(e)),
    };
    write_reply(&reply, bytes.len()).map_err(WriteError::Reply)
}

/// Why [`write_all`] ended before its last byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteError
{
    /// The call failed, with the syscall's error.
    Call(i64),
    /// The reply took no bytes.
    Reply(Fault),
}

/// A client's receive side of the serial driver it follows: the SEND of the
/// instance it last read from, opened on the first read from each instance,
/// and the notification registered there.
pub struct ReceiveSide
{
    /// The notification the client waits on, 0 when it has none.
    notification: u64,
    /// The SEND, and the generation of the driver it leads to.
    open: Option<(u64, u64)>,
}

impl ReceiveSide
{
    /// No receive side open yet; `notification`, 0 for none, is registered with
    /// each that is.
    #[must_use]
    pub const fn new(notification: u64) -> Self
    {
        Self {
            notification,
            open: None,
        }
    }

    /// Read the bytes received by the driver behind `driver`, its SEND and its
    /// generation, into `buf`, and return their count. `None` when the read
    /// failed, or the open before it: the next read opens the receive side
    /// again.
    ///
    /// # Safety
    /// As for [`open_receive`].
    pub unsafe fn read(
        &mut self,
        driver: (u64, u64),
        buf: &mut [u8; MESSAGE_BYTES],
        ipc_buf: *mut u64,
    ) -> Option<usize>
    {
        // SAFETY: `ipc_buf` per this function's contract.
        let side = unsafe { self.side(driver, ipc_buf) }?;
        // SAFETY: as above.
        let reply = unsafe { crate::ipc_call(side, &IpcMessage::new(SERIAL_READ_BYTES), ipc_buf) };
        let taken = reply.ok().and_then(|reply| {
            let bytes = read_reply(&reply).ok()?;
            buf.get_mut(..bytes.len())?.copy_from_slice(bytes);
            Some(bytes.len())
        });
        if taken.is_none()
        {
            self.close();
        }
        taken
    }

    /// The SEND on the receive side of the driver `(driver, generation)`: the
    /// one held, or, for an instance none is held of, one opened now, with the
    /// notification registered. A refused registration leaves the client's
    /// bounded wait to find the bytes.
    ///
    /// # Safety
    /// As for [`open_receive`].
    unsafe fn side(&mut self, (driver, generation): (u64, u64), ipc_buf: *mut u64) -> Option<u64>
    {
        if let Some((side, of)) = self.open
            && of == generation
        {
            return Some(side);
        }
        self.close();
        // SAFETY: `ipc_buf` per this function's contract.
        let side = unsafe { open_receive(driver, ipc_buf) }?;
        self.open = Some((side, generation));
        if self.notification != 0
        {
            // SAFETY: as above.
            let _ = unsafe { register_rx_notify(side, self.notification, ipc_buf) };
        }
        Some(side)
    }

    /// Give up the SEND held.
    fn close(&mut self)
    {
        if let Some((side, _)) = self.open.take()
        {
            // A dead driver's is already revoked, and its delete then fails.
            let _ = syscall::cap_delete(side);
        }
    }
}

/// Ask the serial driver behind `driver`, a SEND whose badge carries
/// [`READ_AUTHORITY`], for its receive side ([`SERIAL_OPEN_RECEIVE`]): a SEND
/// the caller then owns, or `None` when the driver is gone or gave none.
///
/// # Safety
/// `ipc_buf` must point to the calling thread's 4 KiB-aligned IPC buffer
/// page as given to `syscall::cap_create_thread`.
#[must_use]
pub unsafe fn open_receive(driver: u64, ipc_buf: *mut u64) -> Option<u64>
{
    // SAFETY: `ipc_buf` per this function's contract.
    let reply =
        unsafe { crate::ipc_call(driver, &IpcMessage::new(SERIAL_OPEN_RECEIVE), ipc_buf) }.ok()?;
    let ([], [receive_side]) =
        reply::take(&reply, &[serial_errors::OPEN_FAILED, REQUEST_REFUSED]).ok()?;
    Some(receive_side)
}

/// Register a copy of `notification`, which the caller keeps to wait on, as
/// the receive notification of the driver whose receive side `receive_side`
/// is ([`SERIAL_REGISTER_RX_NOTIFY`]): whether the driver took it. A client
/// it was not taken from polls on its bounded wait.
///
/// # Safety
/// As for [`open_receive`].
#[must_use]
pub unsafe fn register_rx_notify(receive_side: u64, notification: u64, ipc_buf: *mut u64) -> bool
{
    // IPC moves capabilities, so a copy is sent, with the one right the
    // driver uses.
    let Ok(copy) = syscall::cap_derive(notification, syscall::RIGHTS_NTF_NOTIFY)
    else
    {
        return false;
    };
    let request = IpcMessage::builder(SERIAL_REGISTER_RX_NOTIFY)
        .cap(copy)
        .build();
    // SAFETY: `ipc_buf` per this function's contract.
    let reply = unsafe { crate::ipc_call(receive_side, &request, ipc_buf) };
    // The copy is gone whatever the outcome: one the call moved has a stale
    // handle, whose delete fails, and one a failed call or a refused transfer
    // left here is freed (docs/ipc-design.md § Message Format).
    let _ = syscall::cap_delete(copy);
    reply.is_ok_and(|reply| {
        reply::take::<0, 0>(&reply, &[serial_errors::REGISTER_FAILED, REQUEST_REFUSED]).is_ok()
    })
}

/// The notification `admitted`, a [`ReceiveOp::RegisterRxNotify`], carries,
/// which the driver then owns: `None` when its transfer delivered none, or
/// when what it delivered is not a notification the driver may signal, which
/// is deleted.
#[must_use]
pub fn rx_notification(admitted: &Admitted<'_, ReceiveOp>) -> Option<u64>
{
    let &cap = admitted.caps().first()?;
    if syscall::cap_info(cap, CAP_INFO_TAG_RIGHTS).is_ok_and(signalable)
    {
        return Some(cap);
    }
    // As in [`read_reply`].
    let _ = syscall::cap_delete(cap);
    None
}

/// Whether `info`, a capability's `CAP_INFO_TAG_RIGHTS` word, is that of a
/// notification its holder may signal.
const fn signalable(info: u64) -> bool
{
    info >> 32 == CAP_TAG_NOTIFICATION as u64 && info & RIGHTS_NTF_NOTIFY != 0
}

/// The bytes of `reply`, a serial driver's answer to a
/// [`SERIAL_READ_BYTES`].
///
/// # Errors
///
/// [`Fault::Refused`] for the request gate's refusal ([`REQUEST_REFUSED`] with
/// its reason), [`Fault::Malformed`] for any other reply that is not a success
/// with exactly the words its label's length takes and no capability; every
/// capability the reply delivered is deleted first.
pub fn read_reply(reply: &IpcMessage) -> Result<&[u8], Fault>
{
    read_reply_with(reply, |cap| {
        // A delete that fails leaves nothing the client can act on: the slot
        // is already empty or the CSpace gone.
        let _ = syscall::cap_delete(cap);
    })
}

/// [`read_reply`], deleting each capability of a reply it does not take with
/// `delete`.
pub(crate) fn read_reply_with(reply: &IpcMessage, delete: impl FnMut(u64)) -> Result<&[u8], Fault>
{
    if reply.label & !LENGTH_FIELD == serial_errors::SUCCESS
        && reply.caps().is_empty()
        && let Some(bytes) = payload(reply.label, reply.data_bytes())
        && bytes.len().div_ceil(8) == reply.word_count()
    {
        return Ok(bytes);
    }
    Err(reply::refuse(reply, &[REQUEST_REFUSED], delete))
}

#[cfg(kani)]
mod proofs
{
    //! The gate tables of the two endpoints, through
    //! `property::request_gate_holds`, and the reads of a write, of its reply
    //! and of a read's reply.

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

    /// The receive side's table, as
    /// [`every_request_is_decided_by_the_first_failing_check`].
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_receive_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::RECEIVE_TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// A write's reply of any label, capability set and up to 6 data words, for
    /// a write of any length, is taken as a count within that length or not
    /// at all, its capabilities deleted. The longest loop is the walk of the 4
    /// capabilities, so an unwind bound of 5 covers it.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_write_reply_is_taken_as_a_count_within_the_write()
    {
        property::drivers::serial_write_reply_holds(&property::any_message::<6>(), kani::any());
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

    /// A read's reply of any label, capability set and up to 6 data words is
    /// taken as the bytes its length names when the words are exactly theirs
    /// and it carries no capability, and else not at all, its capabilities
    /// deleted. The bytes are compared by their place, so the longest loop is
    /// the walk of the 4 capabilities, and an unwind bound of 5 covers it.
    #[kani::proof]
    #[kani::unwind(5)]
    fn every_read_reply_is_taken_whole_or_not_at_all()
    {
        property::drivers::serial_read_reply_holds(&property::any_message::<6>());
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::badge::Badge;
    use crate::gate::Refusal;

    /// Whether `table` admits `label` as `op`, with up to `caps` capabilities, on
    /// the badge `holder` and refuses it on `lacking`, on the un-badged 0, on
    /// another kind and with one capability more.
    fn admitted_on_its_right_alone<O: Copy + core::fmt::Debug + PartialEq>(
        table: &Table<O, BadgeLayout>,
        (label, op): (u64, O),
        (holder, lacking): (u64, u64),
        caps: usize,
    )
    {
        let other_kind = Badge::new(Kind::new::<1>(), Rights::first::<12>(), 1)
            .unwrap()
            .raw();
        let decide = |badge, caps| {
            table
                .admit(label, badge, 0, caps)
                .map(|admitted| admitted.op)
        };
        assert_eq!(decide(holder, caps), Ok(op), "label {label:#x}");
        assert_eq!(decide(holder, 0), Ok(op), "label {label:#x}");
        assert_eq!(decide(lacking, 0), Err(Refusal::MissingRight));
        assert_eq!(decide(0, 0), Err(Refusal::MissingRight));
        assert_eq!(decide(other_kind, 0), Err(Refusal::WrongKind));
        assert_eq!(decide(holder, caps + 1), Err(Refusal::CapCount));
    }

    // Defect caught: a row that serves the write label on the read right or a
    // read label on the write right, one that serves another kind or the
    // un-badged 0, or one that takes a cap its operation does not keep; or a
    // read served on the service endpoint, where it waits behind the writes.
    #[test]
    fn each_label_is_admitted_on_its_right_alone()
    {
        let badge = |rights| Badge::new(Kind::CLIENT, rights, 1).unwrap().raw();
        let (write, read) = (badge(WRITE_AUTHORITY), badge(READ_AUTHORITY));
        let whole_write = SERIAL_WRITE_BYTES | SERIAL_WRITE_SENT | LENGTH_FIELD;
        admitted_on_its_right_alone(&TABLE, (whole_write, Op::Write), (write, read), 0);
        admitted_on_its_right_alone(
            &TABLE,
            (SERIAL_OPEN_RECEIVE, Op::OpenReceive),
            (read, write),
            0,
        );
        admitted_on_its_right_alone(
            &RECEIVE_TABLE,
            (SERIAL_READ_BYTES, ReceiveOp::Read),
            (read, write),
            0,
        );
        admitted_on_its_right_alone(
            &RECEIVE_TABLE,
            (SERIAL_REGISTER_RX_NOTIFY, ReceiveOp::RegisterRxNotify),
            (read, write),
            1,
        );
        let refused = |label, badge, words| TABLE.admit(label, badge, words, 0).err();
        assert_eq!(
            refused(SERIAL_OPEN_RECEIVE, read, 1),
            Some(Refusal::WordCount)
        );
        // The label's bits above the length and the flag name no request.
        assert_eq!(
            refused(SERIAL_WRITE_BYTES | (1 << 33), write, 0),
            Some(Refusal::UnknownLabel)
        );
        for label in RECEIVE_LABELS
        {
            assert_eq!(
                RECEIVE_TABLE.admit(label, read, 1, 0).err(),
                Some(Refusal::WordCount)
            );
            assert_eq!(refused(label, read, 0), Some(Refusal::UnknownLabel));
        }
        for label in LABELS
        {
            assert_eq!(
                RECEIVE_TABLE.admit(label, badge(CLIENT_RIGHTS), 0, 0).err(),
                Some(Refusal::UnknownLabel)
            );
        }
    }

    // Defect caught: a capability that is no notification, or one the driver
    // may only wait on, kept as the client's receive notification in place of
    // the working one.
    #[test]
    fn only_a_notification_the_driver_may_signal_stands_as_one()
    {
        let info = |tag: u8, rights: u64| (u64::from(tag) << 32) | rights;
        let both = RIGHTS_NTF_NOTIFY | syscall_abi::RIGHTS_NTF_WAIT;
        assert!(signalable(info(CAP_TAG_NOTIFICATION, RIGHTS_NTF_NOTIFY)));
        assert!(signalable(info(CAP_TAG_NOTIFICATION, both)));
        assert!(!signalable(info(
            CAP_TAG_NOTIFICATION,
            syscall_abi::RIGHTS_NTF_WAIT
        )));
        assert!(!signalable(info(
            syscall_abi::CAP_TAG_ENDPOINT,
            syscall_abi::RIGHTS_EP_SEND
        )));
        assert!(!signalable(info(
            syscall_abi::CAP_TAG_MEMORY,
            u64::from(u32::MAX)
        )));
    }

    // Defect caught: a stalled write's bytes sent again though the driver took
    // them, a count past the write taken at its word, so the client's next
    // slice starts past its end, or the capabilities of a reply left in the
    // client's CSpace.
    #[test]
    fn a_write_reply_is_a_count_within_the_write_or_its_capabilities_are_deleted()
    {
        extern crate std;

        let reply = |label: u64, words: &[u64], caps: &[u64]| {
            caps.iter()
                .fold(IpcMessage::builder(label).words(0, words), |b, &c| b.cap(c))
                .build()
        };
        let cases = [
            (reply(serial_errors::SUCCESS, &[], &[]), Ok(10)),
            (stalled(0), Ok(0)),
            (stalled(10), Ok(10)),
            (stalled(11), Err(Fault::Malformed)),
            (stalled(usize::MAX), Err(Fault::Malformed)),
            (
                reply(serial_errors::STALLED, &[], &[]),
                Err(Fault::Malformed),
            ),
            (
                reply(serial_errors::STALLED, &[3], &[7, 8]),
                Err(Fault::Malformed),
            ),
            (
                reply(serial_errors::SUCCESS, &[3], &[]),
                Err(Fault::Malformed),
            ),
            (
                reply(serial_errors::SUCCESS, &[], &[7]),
                Err(Fault::Malformed),
            ),
            (
                reply(serial_errors::BAD_LENGTH, &[], &[]),
                Err(Fault::Refused(serial_errors::BAD_LENGTH)),
            ),
            (
                IpcMessage::builder(REQUEST_REFUSED)
                    .word(0, Refusal::WordCount.code())
                    .build(),
                Err(Fault::Refused(REQUEST_REFUSED)),
            ),
            (IpcMessage::new(REQUEST_REFUSED), Err(Fault::Malformed)),
        ];
        for (msg, expected) in cases
        {
            let mut deleted = std::vec::Vec::new();
            let got = write_reply_with(&msg, 10, |cap| deleted.push(cap));
            assert_eq!(got, expected, "label {:#x}", msg.label);
            assert_eq!(deleted, msg.caps(), "label {:#x}", msg.label);
        }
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

    // Defect caught: the capabilities of a driver's reply left in the client's
    // CSpace, or a length read past the words the reply carries.
    #[test]
    fn a_read_reply_is_taken_whole_or_its_capabilities_are_deleted()
    {
        extern crate std;

        let reply = |status: u64, len: u64, words: &[u64], caps: &[u64]| {
            caps.iter()
                .fold(
                    IpcMessage::builder(status | (len << 16)).words(0, words),
                    |b, &c| b.cap(c),
                )
                .build()
        };
        let word = u64::from_le_bytes(*b"abcdefgh");
        let full = [word; MSG_DATA_WORDS_MAX];
        let cases = [
            (reply(0, 0, &[], &[]), Ok(0)),
            (reply(0, 5, &[word], &[]), Ok(5)),
            (reply(0, 8, &[word], &[]), Ok(8)),
            (reply(0, 512, &full, &[]), Ok(512)),
            (reply(0, 5, &[word], &[7]), Err(Fault::Malformed)),
            (reply(0, 0, &[], &[7, 8, 9, 10]), Err(Fault::Malformed)),
            (reply(0, 9, &[word], &[]), Err(Fault::Malformed)),
            (reply(0, 0xFFFF, &full, &[]), Err(Fault::Malformed)),
            (reply(0, 8, &[word, word], &[]), Err(Fault::Malformed)),
            (reply(1 << 32, 5, &[word], &[7]), Err(Fault::Malformed)),
            (
                reply(serial_errors::STALLED, 0, &[], &[7]),
                Err(Fault::Malformed),
            ),
            (
                IpcMessage::builder(REQUEST_REFUSED)
                    .word(0, Refusal::WordCount.code())
                    .build(),
                Err(Fault::Refused(REQUEST_REFUSED)),
            ),
            (IpcMessage::new(REQUEST_REFUSED), Err(Fault::Malformed)),
        ];
        for (msg, expected) in cases
        {
            let mut deleted = std::vec::Vec::new();
            let got = read_reply_with(&msg, |cap| deleted.push(cap));
            let expected = expected.map(|n: usize| &msg.data_bytes()[..n]);
            assert_eq!(got, expected, "label {:#x}", msg.label);
            let left: &[u64] = if expected.is_ok() { &[] } else { msg.caps() };
            assert_eq!(deleted, left, "label {:#x}", msg.label);
        }
    }
}
