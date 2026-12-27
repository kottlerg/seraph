// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/serial_errors.rs

//! Error replies of the serial protocol (`serial_labels`), from either driver
//! that serves it.

/// Request handled.
pub const SUCCESS: u64 = 0;
/// `SERIAL_WRITE_BYTES` named more bytes in its label than its data words
/// carry. Nothing was written.
pub const BAD_LENGTH: u64 = 2;
/// `SERIAL_REGISTER_RX_NOTIFY` could not arrange for the notification to
/// be signalled: the driver has no interrupt to signal from, no
/// notification cap was supplied, or the cap is not a notification the
/// driver may signal.
pub const REGISTER_FAILED: u64 = 4;
/// `SERIAL_WRITE_BYTES` waited on a transmitter that made no progress for
/// the stall bound (`serial_labels::TX_STALL_MS`): the UART took no byte or
/// did not empty, or the console device did not complete a transmission.
/// `data[0]` counts the write's bytes the driver took and will still write,
/// which the client does not send again.
pub const STALLED: u64 = 6;
/// `SERIAL_OPEN_RECEIVE` gave no capability: the driver could not derive one.
/// The client may ask again.
pub const OPEN_FAILED: u64 = 7;
