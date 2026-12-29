// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fixtures/service-modes/src/hang.rs

//! The hang test fixture: a service that starts and then waits until it is
//! destroyed (services/fixtures/service-modes/README.md#hang). It stands in
//! for a service another one waits on, such as sessiond's configuration
//! reader.

use std::time::Duration;

pub fn main() -> !
{
    std::os::seraph::log::register_name(b"hang");
    std::os::seraph::log!("waiting to be destroyed");
    loop
    {
        std::thread::sleep(Duration::from_secs(3600));
    }
}
