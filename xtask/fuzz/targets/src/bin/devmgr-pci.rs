// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/fuzz/targets/src/bin/devmgr-pci.rs

//! The fuzz target of devmgr's scan of PCI configuration space
//! (`services/devmgr/firmware`): its property `pci_holds` over functions of
//! any header, BARs and capability list, and over a device that answers each
//! read with any bytes.

#[cfg(fuzzing)]
fn main()
{
    fuzz_engine::main(&fuzz_engine::Target {
        name: "devmgr-pci",
        inputs: Some("services/devmgr/firmware/fuzz/devmgr-pci"),
        // Room past 8 functions of 298 bytes each, the most the property
        // places, for the answers of a device that answers as it likes.
        max_len: 4096,
        property: devmgr_firmware::property::pci_holds,
    })
}

#[cfg(not(fuzzing))]
fn main()
{
    eprintln!("a fuzz target runs only as `cargo xtask fuzz` builds it");
    std::process::exit(2);
}
