// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/fuzz/targets/src/bin/devmgr-acpid.rs

//! The fuzz target of devmgr's decoder of acpid's requests
//! (`services/devmgr/firmware`): its property `acpid_holds` over a label and
//! the data words of a message.

#[cfg(fuzzing)]
fn main()
{
    fuzz_engine::main(&fuzz_engine::Target {
        name: "devmgr-acpid",
        inputs: Some("services/devmgr/firmware/fuzz/devmgr-acpid"),
        // A label byte and the 64 data words of the longest message.
        max_len: 513,
        property: devmgr_firmware::property::acpid_holds,
    })
}

#[cfg(not(fuzzing))]
fn main()
{
    eprintln!("a fuzz target runs only as `cargo xtask fuzz` builds it");
    std::process::exit(2);
}
