// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/fuzz/targets/src/bin/app-manifest.rs

//! The fuzz target of the decoder of an app's manifest
//! (`shared/app-manifest`): its property `manifest_holds`.

#[cfg(fuzzing)]
fn main()
{
    fuzz_engine::main(&fuzz_engine::Target {
        name: "app-manifest",
        inputs: Some("shared/app-manifest/fuzz/app-manifest"),
        // One byte past the longest manifest, 64 KiB (MANIFEST_MAX), so the
        // refusal of one past its bound is reached.
        max_len: 65_537,
        property: app_manifest::property::manifest_holds,
    })
}

#[cfg(not(fuzzing))]
fn main()
{
    eprintln!("a fuzz target runs only as `cargo xtask fuzz` builds it");
    std::process::exit(2);
}
