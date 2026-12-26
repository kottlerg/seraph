// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/fuzz/targets/src/bin/svcmgr-defs.rs

//! The fuzz target of svcmgr's recipe and class-file parsers and of its
//! decoders of a stop request's words (`services/svcmgr/svc-defs`): its
//! property `svcmgr_defs_holds` over inputs read as a recipe, a class file,
//! `provides` entries, `grants` values, and stop keys and list cursors.

#[cfg(fuzzing)]
fn main()
{
    fuzz_engine::main(&fuzz_engine::Target {
        name: "svcmgr-defs",
        inputs: Some("services/svcmgr/svc-defs/fuzz/svcmgr-defs"),
        // The longest shipped recipe, svctest's, is about 8 KiB of comments
        // and keys; 2 KiB holds every key of a recipe with its comments cut,
        // and many entries and `grants` lines.
        max_len: 2048,
        property: svcmgr_defs::property::svcmgr_defs_holds,
    })
}

#[cfg(not(fuzzing))]
fn main()
{
    eprintln!("a fuzz target runs only as `cargo xtask fuzz` builds it");
    std::process::exit(2);
}
