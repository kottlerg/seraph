// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/fuzz/targets/src/bin/procmgr-create.rs

//! The fuzz target of the decoders of procmgr's create requests
//! (`services/procmgr/process-table`): its property `create_request_holds`
//! over inputs read as a request's label and data words, the sizes of its
//! argv/env cap and region, and the blobs the cap carries.

#[cfg(fuzzing)]
fn main()
{
    fuzz_engine::main(&fuzz_engine::Target {
        name: "procmgr-create",
        inputs: Some("services/procmgr/process-table/fuzz/procmgr-create"),
        // The 28 bytes before the data words, the 64 words a message carries,
        // and blobs past the longest process name.
        max_len: 28 + 64 * 8 + 256,
        property: procmgr_process_table::property::create_request_holds,
    })
}

#[cfg(not(fuzzing))]
fn main()
{
    eprintln!("a fuzz target runs only as `cargo xtask fuzz` builds it");
    std::process::exit(2);
}
