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

/// logd's owner thread has started (`Owner::spawn` returned): it receives
/// once its gate opens. svcmgr reads the step a log-sink instance reached
/// from it (`svcmgr_defs::sink_watch`).
pub const OWNER_STARTED: u64 = 1 << 1;

/// logd's owner thread's gate is open: the owner receives on the log
/// endpoint, and the instance serves. The last bit logd sends; it deletes the
/// Notification's cap after it (`svcmgr_defs::sink_watch`).
pub const GATE_OPEN: u64 = 1 << 2;
