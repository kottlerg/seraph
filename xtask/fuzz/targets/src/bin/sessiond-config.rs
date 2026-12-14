// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/fuzz/targets/src/bin/sessiond-config.rs

//! The fuzz target of sessiond's decoders of image profiles, image policy
//! and image grants (`services/sessiond/config`): its property
//! `sessiond_config_holds` over inputs read as a profile, as image policy, as
//! image grants, and line by line as each value.

#[cfg(fuzzing)]
fn main()
{
    fuzz_engine::main(&fuzz_engine::Target {
        name: "sessiond-config",
        inputs: Some("services/sessiond/config/fuzz/sessiond-config"),
        // A profile that sets every key with a comment on each is about
        // 600 bytes, and an image policy of a few interfaces and ranks
        // less; 2 KiB holds both in one input, with room for long lists.
        max_len: 2048,
        property: sessiond_config::property::sessiond_config_holds,
    })
}

#[cfg(not(fuzzing))]
fn main()
{
    eprintln!("a fuzz target runs only as `cargo xtask fuzz` builds it");
    std::process::exit(2);
}
