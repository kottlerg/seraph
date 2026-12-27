// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/src/log_turn.rs

//! The turn svcmgr's two threads take at logging lines that share the log
//! sender's queue.
//!
//! The main thread logs the lines about the log sink's own death only when the
//! queue has room for all of them, since it drops the newest line when it is
//! full. The sender only takes lines off the queue, so what can take that room
//! before the lines are on it is a line of the stop thread's. The stop thread
//! therefore logs each line in its turn, and the main thread holds the turn from
//! its look at the room to its last line. The main thread's other lines need no
//! turn: it cannot log them in between.
//!
//! A turn is held across no call but the log calls themselves, which wait on no
//! one while the log sender runs.

use std::sync::{Mutex, MutexGuard, PoisonError};

use svcmgr_defs::sink_watch::GATE_LINES_MAX;

static TURN: Mutex<()> = Mutex::new(());

/// The turn, held until it is dropped. A thread that panics with it ends
/// svcmgr, so a poisoned lock is never met.
pub(crate) fn take() -> MutexGuard<'static, ()>
{
    TURN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The turn, when the log sender's queue has room for `GATE_LINES_MAX` lines,
/// which it keeps for the holder's.
pub(crate) fn with_room() -> Option<MutexGuard<'static, ()>>
{
    let turn = take();
    std::os::seraph::log::queue_takes(GATE_LINES_MAX).then_some(turn)
}
