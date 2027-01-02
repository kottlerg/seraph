// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/fuzz/targets/src/bin/vfsd-roles.rs

//! The fuzz target of vfsd's choice of a role's partition
//! (`services/vfsd/roles`): its property `roles_hold` over inputs read as
//! the partition records of one disk.

#[cfg(fuzzing)]
fn main()
{
    fuzz_engine::main(&fuzz_engine::Target {
        name: "vfsd-roles",
        inputs: Some("services/vfsd/roles/fuzz/vfsd-roles"),
        // Sixteen records of 8 words: twice as many as the property takes as the
        // wanted one.
        max_len: 16 * 64,
        property: vfsd_roles::property::roles_hold,
    })
}

#[cfg(not(fuzzing))]
fn main()
{
    eprintln!("a fuzz target runs only as `cargo xtask fuzz` builds it");
    std::process::exit(2);
}
