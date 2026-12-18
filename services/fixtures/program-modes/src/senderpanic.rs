// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fixtures/program-modes/src/senderpanic.rs

//! A panic in a process whose log sender sends its lines
//! (`std::os::seraph::log::send_from_thread`): the mode starts the sender,
//! logs `LINES` numbered lines, which the sender's queue takes in order, then
//! `HELD_LINES` more under a hold, and panics with the hold still taken. The
//! panic path moves the held lines to the sender's queue, waits for the sender
//! to send it, and sends the rest itself before the panic's own message, so
//! every numbered line reaches the log once, in order, and before the panic
//! line.
//!
//! Driven by `services/svctest`'s `log_sender` phase, which spawns this
//! mode, waits for its exit, and reads the order from logd's history
//! (services/fixtures/program-modes/README.md#senderpanic).

/// The lines logged before the hold.
pub const LINES: u32 = 24;

/// The lines logged under the hold, after the first `LINES`.
pub const HELD_LINES: u32 = 3;

#[expect(
    clippy::panic,
    reason = "the fixture's purpose is a panic in a process whose log sender sends its lines"
)]
pub fn main()
{
    std::os::seraph::log::send_from_thread();
    for n in 0..LINES
    {
        std::os::seraph::log!("senderpanic: line {n}");
    }
    let _held = std::os::seraph::log::hold();
    for n in LINES..LINES + HELD_LINES
    {
        std::os::seraph::log!("senderpanic: line {n}");
    }
    panic!("senderpanic: panic after the sender's lines");
}
