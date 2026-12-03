// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/logd/codec/src/sink_open.rs

//! The bits logd signals svcmgr's log-sink open Notification with, the
//! Notification svcmgr gives it in slot 7 of its bootstrap round
//! (`services/svcmgr/docs/service-definitions.md` § Serial clients). Each bit
//! names one event, and svcmgr tests each by its own bit, so a bit added for
//! another event releases nothing that waits on this one.

/// logd's console writers are open, so init-logd writes the UART no more:
/// svcmgr launches the serial clients
/// (`svcmgr_defs::serial_clients::writers_open`).
pub const CONSOLE_WRITERS_OPEN: u64 = 1 << 0;
