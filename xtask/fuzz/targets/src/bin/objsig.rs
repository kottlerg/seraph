// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/fuzz/targets/src/bin/objsig.rs

//! The fuzz target of the signed-object and trust-store parsers
//! (`shared/objsig`): its property `objsig_holds` over inputs read as a
//! signed object, signed attributes, a certificate, a trust store, an
//! enrolled store, a trust request, and a directory or bundle index.

#[cfg(fuzzing)]
fn main()
{
    fuzz_engine::main(&fuzz_engine::Target {
        name: "objsig",
        inputs: Some("shared/objsig/fuzz/objsig"),
        // Room past the largest seed, an object of a record of a three-key
        // chain (14,422 bytes), for a second record of two version-3
        // certificates (14,446 bytes at least), and past a trust store of
        // three anchors (6,090 bytes).
        max_len: 32_768,
        property: objsig::property::objsig_holds,
    })
}

#[cfg(not(fuzzing))]
fn main()
{
    eprintln!("a fuzz target runs only as `cargo xtask fuzz` builds it");
    std::process::exit(2);
}
