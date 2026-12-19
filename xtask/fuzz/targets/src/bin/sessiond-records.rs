// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/fuzz/targets/src/bin/sessiond-records.rs

//! The fuzz target of sessiond's codec of the fixed-form records the
//! configuration reader writes (`services/sessiond/config`, `record`): its
//! property `sessiond_records_holds` over inputs read as a header, as a
//! record, and as a profile file written as a record and decoded back.

#[cfg(fuzzing)]
fn main()
{
    fuzz_engine::main(&fuzz_engine::Target {
        name: "sessiond-records",
        inputs: Some("services/sessiond/config/fuzz/sessiond-records"),
        // A record is one page and its input the selector byte before it;
        // a profile file read as one is far shorter.
        max_len: 4097,
        property: sessiond_config::property::sessiond_records_holds,
    })
}

#[cfg(not(fuzzing))]
fn main()
{
    eprintln!("a fuzz target runs only as `cargo xtask fuzz` builds it");
    std::process::exit(2);
}
