// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/fuzz/targets/src/bin/pstore.rs

//! The fuzz target of logd's reader of the persistent-store ring a previous
//! boot left (`services/logd/codec`): its property `pstore_holds` over inputs
//! read as a ring image.

#[cfg(fuzzing)]
fn main()
{
    fuzz_engine::main(&fuzz_engine::Target {
        name: "pstore",
        inputs: Some("services/logd/codec/fuzz/pstore"),
        // The longest ring the property reads: three of the longest records
        // and more, so a walk wraps the data area's end.
        max_len: logd_codec::property::RING_BYTES_MAX,
        property: logd_codec::property::pstore_holds,
    })
}

#[cfg(not(fuzzing))]
fn main()
{
    eprintln!("a fuzz target runs only as `cargo xtask fuzz` builds it");
    std::process::exit(2);
}
