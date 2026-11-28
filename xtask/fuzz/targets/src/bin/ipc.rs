// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/fuzz/targets/src/bin/ipc.rs

//! The fuzz target of the IPC decoders (`shared/ipc`): its property
//! `ipc_holds` over inputs read as a record's payload and a snapshot
//! object's bytes, and as a received message's words.

#[cfg(fuzzing)]
fn main()
{
    fuzz_engine::main(&fuzz_engine::Target {
        name: "ipc",
        inputs: Some("shared/ipc/fuzz/ipc"),
        // The label, shape and capability words, then a whole message's
        // data words, `MAX_INPUT` bytes in all; a record's payload of up to
        // `RECORD_MAX_BYTES` fits in it.
        max_len: ipc::property::MAX_INPUT,
        property: ipc::property::ipc_holds,
    })
}

#[cfg(not(fuzzing))]
fn main()
{
    eprintln!("a fuzz target runs only as `cargo xtask fuzz` builds it");
    std::process::exit(2);
}
