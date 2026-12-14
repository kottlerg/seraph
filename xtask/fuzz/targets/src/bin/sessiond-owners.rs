// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/fuzz/targets/src/bin/sessiond-owners.rs

//! The fuzz target of sessiond's owner registry
//! (`services/sessiond/owners`): its property `owner_registry_holds` over
//! inputs read as records and as the registry's file.

#[cfg(fuzzing)]
fn main()
{
    fuzz_engine::main(&fuzz_engine::Target {
        name: "sessiond-owners",
        inputs: Some("services/sessiond/owners/fuzz/sessiond-owners"),
        // Six records: a key and an owner held twice, damage among records
        // that decode, and a short last record.
        max_len: 6 * 256,
        property: sessiond_owners::property::owner_registry_holds,
    })
}

#[cfg(not(fuzzing))]
fn main()
{
    eprintln!("a fuzz target runs only as `cargo xtask fuzz` builds it");
    std::process::exit(2);
}
