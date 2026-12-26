// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/fuzz/targets/src/bin/devmgr-worker.rs

//! The fuzz target of devmgr's decoders of the requests its registry workers
//! and its DMA thread answer (`services/devmgr/firmware`): its property
//! `worker_holds` over the rights of a capability and the data words of a
//! message.

#[cfg(fuzzing)]
fn main()
{
    fuzz_engine::main(&fuzz_engine::Target {
        name: "devmgr-worker",
        inputs: Some("services/devmgr/firmware/fuzz/devmgr-worker"),
        // The rights and the 64 data words of the longest message.
        max_len: 520,
        property: devmgr_firmware::property::worker_holds,
    })
}

#[cfg(not(fuzzing))]
fn main()
{
    eprintln!("a fuzz target runs only as `cargo xtask fuzz` builds it");
    std::process::exit(2);
}
