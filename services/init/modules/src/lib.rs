// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/init/modules/src/lib.rs

//! The boot modules init uses itself, those it hands to vfsd, and those it
//! forwards to devmgr (`services/init/docs/bootstrap.md`).
//!
//! A module is named by the install path its signature names (docs/signing.md
//! § Signed Attributes). The crate performs no IPC and issues no syscalls, so it
//! stays host-testable
//! ([coding-standards.md](../../../../docs/coding-standards.md#d-testing-invariants)).

#![cfg_attr(not(test), no_std)]

use init_protocol::{InitModuleName, module_name_str};

/// memmgr, which init loads itself.
pub const MEMMGR: &[u8] = b"/system/services/memmgr";
/// procmgr, which init loads itself.
pub const PROCMGR: &[u8] = b"/system/services/procmgr";
/// devmgr, which init starts through procmgr.
pub const DEVMGR: &[u8] = b"/system/services/devmgr";
/// vfsd, which init starts through procmgr.
pub const VFSD: &[u8] = b"/system/services/vfsd";
/// The root filesystem's driver, which vfsd starts.
pub const FATFS: &[u8] = b"/system/services/fs/fatfs";
/// The block layer, which vfsd starts.
pub const BLOCKD: &[u8] = b"/system/services/blockd";
/// The log levels of the services init starts, which init reads.
pub const LOG_LEVELS: &[u8] = b"/system/config/init/log-levels.conf";

/// The modules vfsd starts before the root filesystem is mounted, in the order of
/// round 2 of its bootstrap (`ipc::vfsd_bootstrap`).
pub const VFSD_MODULES: [&[u8]; 2] = [FATFS, BLOCKD];

/// The modules init uses itself or hands to the service it starts them through.
const BOOTSTRAP_MODULES: [&[u8]; 8] = [
    PROCMGR,
    MEMMGR,
    DEVMGR,
    VFSD,
    FATFS,
    BLOCKD,
    LOG_LEVELS,
    boot_protocol::TRUST_STORE_MODULE,
];

/// Whether init forwards the module `entry` names to devmgr: every one but those
/// it uses itself, those vfsd starts ([`VFSD_MODULES`]) and the trust store, which
/// procmgr alone receives.
#[must_use]
pub fn to_devmgr(entry: &InitModuleName) -> bool
{
    !BOOTSTRAP_MODULES.contains(&module_name_str(&entry.name))
}

#[cfg(test)]
mod tests
{
    use init_protocol::{INIT_MODULE_NAME_LEN, find_module_slot};

    use super::*;

    /// The name table of a boot whose modules are `names`, each in the slot of its
    /// place.
    fn table(names: &[&[u8]]) -> Vec<InitModuleName>
    {
        names
            .iter()
            .zip(1..)
            .map(|(name, slot)| {
                let mut padded = [0u8; INIT_MODULE_NAME_LEN];
                padded[..name.len()].copy_from_slice(name);
                InitModuleName { slot, name: padded }
            })
            .collect()
    }

    /// The modules of an x86-64 boot of the `init` harness, in its list's order
    /// (`rootfs/system/config/bundle/init.x86_64.list`), and the trust store.
    const MODULES: [&[u8]; 11] = [
        PROCMGR,
        DEVMGR,
        VFSD,
        BLOCKD,
        b"/system/services/drivers/virtio-blk",
        FATFS,
        MEMMGR,
        b"/system/services/drivers/iommu-vtd",
        LOG_LEVELS,
        b"/system/config/boot/policy.conf",
        b"trust-store",
    ];

    // Defect caught: a module vfsd starts left out of the exceptions, which devmgr
    // would then read as a driver without a declaration, or a driver or the
    // boot-time policy withheld from devmgr.
    #[test]
    fn devmgr_gets_the_drivers_and_the_policy_alone()
    {
        let table = table(&MODULES);
        let forwarded: Vec<&[u8]> = table
            .iter()
            .filter(|entry| to_devmgr(entry))
            .map(|entry| module_name_str(&entry.name))
            .collect();
        assert_eq!(
            forwarded,
            [
                b"/system/services/drivers/virtio-blk".as_slice(),
                b"/system/services/drivers/iommu-vtd",
                b"/system/config/boot/policy.conf",
            ]
        );
    }

    // Defect caught: a name that only begins with, or ends in, a module init keeps
    // taken for it.
    #[test]
    fn a_name_is_matched_whole()
    {
        for entry in table(&[
            b"/system/services/blockd2",
            b"/system/services/block",
            b"blockd",
            b"/data/system/services/blockd",
        ])
        {
            assert!(to_devmgr(&entry));
        }
    }

    // Defect caught: the block layer and the root's filesystem driver handed to
    // vfsd in another order than it reads them in, or not found in the bundle.
    #[test]
    fn vfsd_gets_the_filesystem_driver_then_the_block_layer()
    {
        let slots = VFSD_MODULES.map(|name| find_module_slot(&table(&MODULES), name));
        assert_eq!(slots, [Some(6), Some(4)]);
    }
}
