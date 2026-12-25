// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/serial_errors.rs

//! Error replies from the serial device driver.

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
/// the serial driver's stall bound (`TX_STALL_MS`, `docs/limits.md`): the
/// UART took no byte, or did not empty. The write's bytes were not queued
/// when the transmit ring stayed full; with `SERIAL_WRITE_SENT` they may be
/// queued and are not yet known to have left the UART.
pub const STALLED: u64 = 6;
