// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fixtures/program-modes/src/heldpanic.rs

//! A panic under a hold of the thread's log lines
//! (`std::os::seraph::log::hold`): the mode logs `HELD_LINES` numbered lines
//! under a hold, which queues them, then panics with the hold still taken.
//! The panic path sends the queue before the panic's own message, so the
//! numbered lines reach the log in order and before the panic line.
//!
//! Driven by `services/svctest`'s `log_hold` phase, which spawns this mode,
//! waits for its exit, and reads the order from logd's history
//! (services/fixtures/program-modes/README.md#heldpanic).

/// The lines logged under the hold.
pub const HELD_LINES: u32 = 3;

#[expect(
    clippy::panic,
    reason = "the fixture's purpose is a panic under a hold of the thread's log lines"
)]
pub fn main()
{
    let _held = std::os::seraph::log::hold();
    for n in 0..HELD_LINES
    {
        std::os::seraph::log!("heldpanic: held line {n}");
    }
    panic!("heldpanic: panic under the hold");
}
