// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/fuzz/targets/src/bin/fat-volume.rs

//! The fuzz target of the directory walks of the FAT decoders
//! (`services/fs/fat/fat-parse`): its property `volume_holds` over inputs read
//! as a whole small volume, whose FAT and directories the input lays out.

#[cfg(fuzzing)]
fn main()
{
    fuzz_engine::main(&fuzz_engine::Target {
        name: "fat-volume",
        inputs: Some("services/fs/fat/fat-parse/fuzz/fat-volume"),
        // A header, a FAT, and the sectors of the root area and the first
        // clusters.
        max_len: fatfs_parse::property::VOLUME_BYTES,
        property: fatfs_parse::property::volume_holds,
    })
}

#[cfg(not(fuzzing))]
fn main()
{
    eprintln!("a fuzz target runs only as `cargo xtask fuzz` builds it");
    std::process::exit(2);
}
