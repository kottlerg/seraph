// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/fuzz/targets/src/bin/objsig-app.rs

//! The fuzz target of the parsers of an app's formats (`shared/objsig`'s
//! `app`): its property `app_holds` over inputs read as each name form, a
//! seal root, a set root, a sub-listing of lines and of rows, a file under
//! its hash tree, and a name under prefixes.

#[cfg(fuzzing)]
fn main()
{
    fuzz_engine::main(&fuzz_engine::Target {
        name: "objsig-app",
        inputs: Some("shared/objsig/fuzz/objsig-app"),
        // One byte past the largest structure, a sub-listing of 64 KiB
        // (LISTING_MAX), so the refusal of one past its bound is reached.
        max_len: 65_537,
        property: objsig::property::app_holds,
    })
}

#[cfg(not(fuzzing))]
fn main()
{
    eprintln!("a fuzz target runs only as `cargo xtask fuzz` builds it");
    std::process::exit(2);
}
