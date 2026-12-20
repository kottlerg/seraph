// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/fuzz/targets/src/bin/crashd-store.rs

//! The fuzz target of crashd's core directory (`services/crashd/core-file`,
//! `store`): its property `core_store_holds` over inputs read as file names
//! and as an eviction scenario.

#[cfg(fuzzing)]
fn main()
{
    fuzz_engine::main(&fuzz_engine::Target {
        name: "crashd-store",
        inputs: Some("services/crashd/core-file/fuzz/crashd-store"),
        // Several names of up to a session owner's field and a label, or a
        // scenario of 64 cores.
        max_len: 5 + 64 * 4,
        property: crashd_core_file::property::core_store_holds,
    })
}

#[cfg(not(fuzzing))]
fn main()
{
    eprintln!("a fuzz target runs only as `cargo xtask fuzz` builds it");
    std::process::exit(2);
}
