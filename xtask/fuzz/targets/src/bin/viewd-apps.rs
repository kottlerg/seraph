// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/fuzz/targets/src/bin/viewd-apps.rs

//! The fuzz target of the view service's app trees (`services/viewd/apps`):
//! its property `viewd_apps_holds` over inputs read as a request's label,
//! badge and data words, the badge's node id, and the bytes of a store file
//! checked against its seal line.

#[cfg(fuzzing)]
fn main()
{
    fuzz_engine::main(&fuzz_engine::Target {
        name: "viewd-apps",
        inputs: Some("services/viewd/apps/fuzz/viewd-apps"),
        // A label, a badge and the 64 data words a message carries.
        max_len: (2 + 64) * 8,
        property: viewd_apps::property::viewd_apps_holds,
    })
}

#[cfg(not(fuzzing))]
fn main()
{
    eprintln!("a fuzz target runs only as `cargo xtask fuzz` builds it");
    std::process::exit(2);
}
