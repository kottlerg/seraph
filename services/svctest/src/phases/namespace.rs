// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/namespace.rs

//! vfsd / namespace-protocol surface.
//!
//! Hosts the child-mode entries `sandbox_child_main` and
//! `fixtures_child_main`, spawned by `ns_sandbox_phase` and
//! `ns_fixtures_subtree_phase` respectively.

use crate::bootstrap::Caps;
use crate::ipc_util::fs::tests_data_cap;
use crate::ipc_util::gate::driver_gate;
use crate::ipc_util::ns::{ns_forward, ns_lookup, ns_lookup_path, ns_readdir, ns_stat};
use crate::runner::Phase;

/// Phases that run before the FS-IPC and FS-std clusters.
pub fn early() -> &'static [Phase]
{
    &[
        Phase {
            name: "ns",
            run: ns_phase,
        },
        Phase {
            name: "ns_system_root",
            run: ns_system_root_phase,
        },
        Phase {
            name: "ns_mount_boundary",
            run: ns_mount_boundary_phase,
        },
        Phase {
            name: "ns_gate",
            run: ns_gate_phase,
        },
    ]
}

/// Phases that run after the FS clusters.
pub fn late() -> &'static [Phase]
{
    &[
        Phase {
            name: "ns_multi_component",
            run: ns_multi_component_phase,
        },
        Phase {
            name: "ns_forward",
            run: ns_forward_phase,
        },
        Phase {
            name: "ns_sandbox",
            run: ns_sandbox_phase,
        },
        Phase {
            name: "ns_fixtures_subtree",
            run: ns_fixtures_subtree_phase,
        },
        Phase {
            name: "ns_startup_cwd",
            run: ns_startup_cwd_phase,
        },
    ]
}

/// Child-mode dispatch for argv tokens this module owns. Matching
/// arms diverge via the child function's `std::process::exit`; on a
/// miss control returns to the caller.
pub fn reentry_main(role: &str)
{
    match role
    {
        "sandbox-child" => sandbox_child_main(),
        "fixtures-child" => fixtures_child_main(),
        _ =>
        {}
    }
}

fn sandbox_child_main() -> !
{
    let root = std::os::seraph::root_dir_cap();
    if root == 0
    {
        std::process::exit(3);
    }
    // The delivered root cap *is* the stat-only `/system/tests/data` node
    // (namespace_cap overrides system_root_cap), so `test.txt` is `/test.txt`
    // from this root.
    // A stat-only cap must deny the read with PermissionDenied.
    match std::fs::File::open("/test.txt")
    {
        Ok(_) => std::process::exit(1),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => std::process::exit(0),
        Err(e) =>
        {
            std::os::seraph::log!("sandbox-child: open failed, kind={:?}", e.kind());
            std::process::exit(2)
        }
    }
}

fn fixtures_child_main() -> !
{
    let root = std::os::seraph::root_dir_cap();
    if root == 0
    {
        std::process::exit(4);
    }
    if std::fs::File::open("/spawn-target").is_err()
    {
        std::process::exit(1);
    }
    match std::fs::File::open("/system/tests/data/test.txt")
    {
        Ok(_) => std::process::exit(2),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied,
            ) =>
        {
            std::process::exit(0)
        }
        Err(_) => std::process::exit(3),
    }
}

/// Walk `root` -> `system` -> `tests` -> `fixtures` -> `programs` one `NS_LOOKUP` per component,
/// asking `last_rights` of the final hop and full rights of the others, deleting each intermediate
/// cap. The result must be a directory.
fn walk_fixture_programs(root: u64, last_rights: u64, ipc_buf: *mut u64) -> u64
{
    let mut dir = root;
    for (i, name) in [
        &b"system"[..],
        &b"tests"[..],
        &b"fixtures"[..],
        &b"programs"[..],
    ]
    .into_iter()
    .enumerate()
    {
        let rights = if i == 3 { last_rights } else { 0xFFFF };
        let cap = match ns_lookup(dir, name, rights, ipc_buf)
        {
            Ok((cap, kind, _size)) =>
            {
                assert_eq!(
                    kind,
                    1,
                    "expected {} to be a directory (kind=1)",
                    core::str::from_utf8(name).unwrap()
                );
                cap
            }
            Err(code) => panic!(
                "NS_LOOKUP({}) failed: code={code}",
                core::str::from_utf8(name).unwrap()
            ),
        };
        if dir != root
        {
            let _ = syscall::cap_delete(dir);
        }
        dir = cap;
    }
    dir
}

#[expect(
    clippy::too_many_lines,
    reason = "one sequence of namespace-protocol checks (lookup, stat, readdir, case-insensitive \
              lookup, not-found, rights denial) that share the `/system/tests/fixtures/programs` cap the \
              first walk returns until the phase's final delete"
)]
pub fn ns_phase(caps: &Caps)
{
    use namespace_protocol::{NamespaceRights, rights};

    let root_fs = caps.root_fs;
    if root_fs == 0
    {
        std::os::seraph::log!("phase=ns skipped: no root-fs cap");
        return;
    }

    let ipc_buf = std::os::seraph::current_ipc_buf();

    let programs_cap = walk_fixture_programs(root_fs, 0xFFFF, ipc_buf);
    std::os::seraph::log!("ns: NS_LOOKUP /system/tests/fixtures/programs ok");

    let (size, _mtime, kind) = ns_stat(programs_cap, ipc_buf)
        .expect("NS_STAT on /system/tests/fixtures/programs must succeed");
    assert_eq!(
        kind, 1,
        "/system/tests/fixtures/programs stat: kind must be Dir"
    );
    let _ = size;
    std::os::seraph::log!("ns: NS_STAT /system/tests/fixtures/programs ok");

    let mut readdir_names: Vec<Vec<u8>> = Vec::new();
    for idx in 0..32u64
    {
        match ns_readdir(programs_cap, idx, ipc_buf)
        {
            Ok(Some((entry_kind, name))) =>
            {
                std::os::seraph::log!(
                    "ns: readdir[{idx}] kind={entry_kind} name={:?}",
                    core::str::from_utf8(&name).unwrap_or("<non-utf8>")
                );
                readdir_names.push(name);
            }
            Ok(None) => break,
            Err(code) =>
            {
                panic!("NS_READDIR(/system/tests/fixtures/programs, {idx}) failed: code={code}")
            }
        }
    }
    for expected in [
        &b"spawn-target"[..],
        &b"leader"[..],
        &b"program-modes"[..],
        &b"stdiotest"[..],
    ]
    {
        assert!(
            readdir_names.iter().any(|n| n.as_slice() == expected),
            "NS_READDIR did not surface {:?} verbatim under /system/tests/fixtures/programs \
             (LFN-canonical regression — saw {:?})",
            core::str::from_utf8(expected).unwrap(),
            readdir_names
                .iter()
                .map(|n| core::str::from_utf8(n).unwrap_or("<non-utf8>"))
                .collect::<Vec<_>>(),
        );
    }
    std::os::seraph::log!(
        "ns: NS_READDIR /system/tests/fixtures/programs saw lowercase LFN-canonical names"
    );

    let spawn_target_cap = match ns_lookup(programs_cap, b"SPAWN-TARGET", 0xFFFF, ipc_buf)
    {
        Ok((cap, kind, _size)) =>
        {
            assert_eq!(
                kind, 0,
                "expected /system/tests/fixtures/programs/SPAWN-TARGET to be a file (kind=0)"
            );
            cap
        }
        Err(code) =>
        {
            panic!(
                "NS_LOOKUP(/system/tests/fixtures/programs, \"SPAWN-TARGET\") failed: code={code}"
            )
        }
    };
    let _ = ns_stat(spawn_target_cap, ipc_buf).expect("NS_STAT on SPAWN-TARGET must succeed");
    let _ = syscall::cap_delete(spawn_target_cap);
    std::os::seraph::log!("ns: NS_LOOKUP /system/tests/fixtures/programs/SPAWN-TARGET ok");

    match ns_lookup(root_fs, b"nonexistent_xyz", 0xFFFF, ipc_buf)
    {
        Ok(_) => panic!("NS_LOOKUP for nonexistent name unexpectedly succeeded"),
        Err(code) =>
        {
            assert_eq!(
                code,
                namespace_protocol::NsError::NotFound.as_label(),
                "expected NOT_FOUND for nonexistent lookup, got {code}"
            );
        }
    }
    std::os::seraph::log!("ns: NS_LOOKUP nonexistent → NOT_FOUND");

    let stat_only = NamespaceRights::from_raw(rights::STAT).raw();
    let limited_cap = walk_fixture_programs(root_fs, u64::from(stat_only), ipc_buf);
    match ns_lookup(limited_cap, b"SPAWN-TARGET", 0xFFFF, ipc_buf)
    {
        Ok(_) => panic!("NS_LOOKUP through STAT-only cap unexpectedly succeeded"),
        Err(code) =>
        {
            assert_eq!(
                code,
                ipc::gate::REQUEST_REFUSED,
                "expected the gate's refusal of a STAT-only cap's lookup, got {code}"
            );
        }
    }
    let _ = syscall::cap_delete(limited_cap);
    std::os::seraph::log!("ns: NS_LOOKUP without LOOKUP right refused");

    let _ = syscall::cap_delete(programs_cap);
}

/// The request gate of the fs-driver protocol's table, on both servers that
/// decide by it: vfsd, through the system root, and fatfs, through
/// `/system/tests/data`. Each refuses, of the `NS_*` labels and of the `FS_*`
/// ones, a label no driver serves, a data word too few and one too many, a
/// label of an open cap and one of the un-badged service cap on a node cap, and
/// each label a `STAT`-only cap lacks the right for. The fatfs cap carries
/// `GRANT`, so there every request carries capabilities, the ones past the
/// count included, and fatfs deletes them; vfsd's half of that is the
/// `vfsd_namespace_stray_caps` phase's.
fn ns_gate_phase(_: &Caps)
{
    use ipc::{fs_labels, ns_labels};
    use namespace_protocol::{NamespaceRights, forward_rights_word, rights};

    let phase = "ns_gate";
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let system_root = std::os::seraph::root_dir_cap();
    assert_ne!(system_root, 0, "{phase}: root_dir_cap() returned 0");
    let data = tests_data_cap(ipc_buf);
    let stat = NamespaceRights::from_raw(rights::STAT);
    for (node, server) in [(system_root, "vfsd"), (data, "fatfs")]
    {
        let gate = driver_gate(node, server, phase);
        gate.refuses_unknown_label();
        gate.refuses_too_few_words(ns_labels::NS_LOOKUP);
        gate.refuses_too_few_words(fs_labels::FS_READ);
        gate.refuses_extra_words(ns_labels::NS_STAT);
        gate.refuses_extra_words(fs_labels::FS_READ);
        gate.refuses_wrong_kind(fs_labels::FS_CLOSE);
        gate.refuses_wrong_kind(fs_labels::FS_MOUNT);
        let (stat_only, _, _) = ns_forward(node, b"", forward_rights_word(stat, stat), ipc_buf)
            .unwrap_or_else(|(code, _)| {
                panic!("{phase}: a re-mint of {server}'s node at STAT replied {code:#x}")
            });
        let gate = driver_gate(stat_only, server, phase);
        for label in [
            ns_labels::NS_LOOKUP,
            ns_labels::NS_READDIR,
            fs_labels::FS_READ,
            fs_labels::FS_WRITE,
            fs_labels::FS_CREATE,
        ]
        {
            gate.refuses_missing_right(label);
        }
        let _ = syscall::cap_delete(stat_only);
    }
    let gate = driver_gate(data, "fatfs", phase);
    for label in [
        ns_labels::NS_LOOKUP,
        ns_labels::NS_FORWARD,
        ns_labels::NS_STAT,
        ns_labels::NS_READDIR,
        fs_labels::FS_READ,
        fs_labels::FS_SESSION,
        fs_labels::FS_OPEN,
        fs_labels::FS_CREATE,
    ]
    {
        gate.refuses_extra_caps(label);
    }
    let _ = syscall::cap_delete(data);
    std::os::seraph::log!("{phase}: vfsd and fatfs refused each request and deleted its caps");
}

pub fn ns_system_root_phase(_: &Caps)
{
    let system_root_cap = std::os::seraph::root_dir_cap();
    assert!(
        system_root_cap != 0,
        "root_dir_cap() returned 0 — ProcessInfo.system_root_cap was \
         not delivered (init→procmgr→child plumbing regression)"
    );
    std::os::seraph::log!("ns_system_root: root_dir_cap()={system_root_cap}");

    let ipc_buf = std::os::seraph::current_ipc_buf();

    let esp_cap = match ns_lookup(system_root_cap, b"esp", 0xFFFF, ipc_buf)
    {
        Ok((cap, kind, _size)) =>
        {
            assert_eq!(
                kind, 1,
                "expected /esp to be a directory through the synthetic root"
            );
            cap
        }
        Err(code) => panic!("NS_LOOKUP(system_root, \"esp\") failed: code={code}"),
    };
    std::os::seraph::log!("ns_system_root: NS_LOOKUP esp ok");

    let (_size, _mtime, kind) =
        ns_stat(esp_cap, ipc_buf).expect("NS_STAT on /esp synthetic-root cap must succeed");
    assert_eq!(kind, 1, "/esp stat: kind must be Dir");
    std::os::seraph::log!("ns_system_root: NS_STAT esp ok");

    match ns_lookup(system_root_cap, b"nonexistent_xyz", 0xFFFF, ipc_buf)
    {
        Ok(_) => panic!("NS_LOOKUP through synthetic root for absent name unexpectedly succeeded"),
        Err(code) =>
        {
            assert_eq!(
                code,
                namespace_protocol::NsError::NotFound.as_label(),
                "expected NOT_FOUND for absent synthetic-root name, got {code}"
            );
        }
    }
    std::os::seraph::log!("ns_system_root: absent → NOT_FOUND");

    let _ = syscall::cap_delete(esp_cap);

    system_root_readdir_index_bound(system_root_cap, ipc_buf);
}

/// `NS_READDIR` on the synthetic root lists its local mount (`/esp`) and
/// the root-fs entries behind its fall-through, and answers `END_OF_DIR`
/// for every index beyond `u32`. An index of `2^32 + i` that vfsd
/// truncated to `i` would return the `i`-th entry instead.
fn system_root_readdir_index_bound(system_root_cap: u64, ipc_buf: *mut u64)
{
    let mut names: Vec<Vec<u8>> = Vec::new();
    for idx in 0..256u64
    {
        match ns_readdir(system_root_cap, idx, ipc_buf)
        {
            Ok(Some((_kind, name))) => names.push(name),
            Ok(None) => break,
            Err(code) => panic!("NS_READDIR(system_root, {idx}) failed: code={code}"),
        }
    }
    for expected in [&b"esp"[..], &b"system"[..]]
    {
        assert!(
            names.iter().any(|n| n.as_slice() == expected),
            "NS_READDIR of the synthetic root did not list {:?} (merged local + \
             fall-through enumeration regression)",
            core::str::from_utf8(expected).unwrap_or("<non-utf8>"),
        );
    }
    std::os::seraph::log!(
        "ns_system_root: NS_READDIR root listed {} merged entries",
        names.len()
    );

    let listed = names.len() as u64;
    for idx in (0..=listed)
        .map(|i| {
            (1u64 << 32)
                .checked_add(i)
                .expect("ns_system_root: readdir index overflowed")
        })
        .chain([u64::MAX])
    {
        match ns_readdir(system_root_cap, idx, ipc_buf)
        {
            Ok(None) =>
            {}
            Ok(Some((_kind, name))) => panic!(
                "NS_READDIR(system_root, {idx:#x}) returned {:?}, expected END_OF_DIR \
                 (readdir index truncated to u32?)",
                core::str::from_utf8(&name).unwrap_or("<non-utf8>")
            ),
            Err(code) => panic!("NS_READDIR(system_root, {idx:#x}) failed: code={code}"),
        }
    }
    std::os::seraph::log!("ns_system_root: NS_READDIR index beyond u32 -> END_OF_DIR");
}

pub fn ns_mount_boundary_phase(_: &Caps)
{
    let system_root_cap = std::os::seraph::root_dir_cap();
    assert!(
        system_root_cap != 0,
        "ns_mount_boundary: root_dir_cap() returned 0"
    );

    let ipc_buf = std::os::seraph::current_ipc_buf();

    // Transparent root-fs delegation: paths that are not shadowed by a
    // mount on the synthetic root must resolve through the root fs.
    // /system/config lives on the root partition and reaches
    // `/system/config/svcmgr/services/logd.svc` through delegation (the only mount
    // on the synthetic root is /esp).
    let (system_cap, kind, _size) = ns_lookup(system_root_cap, b"system", 0xFFFF, ipc_buf)
        .expect("ns_mount_boundary: NS_LOOKUP(system_root, \"system\") failed");
    assert_eq!(
        kind, 1,
        "ns_mount_boundary: /system must be Dir (transparent root delegation regression?)"
    );
    let (config_cap, kind, _size) = ns_lookup(system_cap, b"config", 0xFFFF, ipc_buf)
        .expect("ns_mount_boundary: NS_LOOKUP(system, \"config\") failed");
    assert_eq!(kind, 1, "ns_mount_boundary: /system/config must be Dir");
    std::os::seraph::log!("ns_mount_boundary: NS_LOOKUP /system/config ok");

    let (svcmgr_cap, kind, _size) = ns_lookup(config_cap, b"svcmgr", 0xFFFF, ipc_buf)
        .expect("ns_mount_boundary: NS_LOOKUP(config, \"svcmgr\") failed");
    assert_eq!(
        kind, 1,
        "ns_mount_boundary: /system/config/svcmgr must be Dir"
    );
    let (services_cap, kind, _size) = ns_lookup(svcmgr_cap, b"services", 0xFFFF, ipc_buf)
        .expect("ns_mount_boundary: NS_LOOKUP(svcmgr, \"services\") failed");
    assert_eq!(
        kind, 1,
        "ns_mount_boundary: /system/config/svcmgr/services must be Dir"
    );

    let (file_cap, kind, size_hint) = ns_lookup(services_cap, b"logd.svc", 0xFFFF, ipc_buf)
        .expect("ns_mount_boundary: NS_LOOKUP(services, \"logd.svc\") failed");
    assert_eq!(
        kind, 0,
        "ns_mount_boundary: /system/config/svcmgr/services/logd.svc must be File"
    );
    std::os::seraph::log!(
        "ns_mount_boundary: NS_LOOKUP logd.svc ok, size_hint={}",
        byte_size::ByteSize(size_hint)
    );

    let (size, _mtime, kind) =
        ns_stat(file_cap, ipc_buf).expect("ns_mount_boundary: NS_STAT logd.svc failed");
    assert_eq!(kind, 0, "ns_mount_boundary: stat kind must be File");
    assert!(size > 0, "ns_mount_boundary: logd.svc size must be > 0");

    let _ = syscall::cap_delete(file_cap);
    let _ = syscall::cap_delete(services_cap);
    let _ = syscall::cap_delete(svcmgr_cap);
    let _ = syscall::cap_delete(config_cap);
    let _ = syscall::cap_delete(system_cap);
}

pub fn ns_multi_component_phase(_: &Caps)
{
    let system_root_cap = std::os::seraph::root_dir_cap();
    assert!(
        system_root_cap != 0,
        "ns_multi_component: root_dir_cap() returned 0"
    );

    let ipc_buf = std::os::seraph::current_ipc_buf();

    // `/esp` is a terminal mount on the EFI System Partition (vfsd
    // auto-mounts it after root). The original multi-component root-
    // partition self-mount (mounts.conf-driven) is gone; this phase now
    // exercises single-component terminal mount + walk-into-mount.
    let (esp_cap, kind, _) = ns_lookup(system_root_cap, b"esp", 0xFFFF, ipc_buf)
        .expect("ns_multi_component: NS_LOOKUP(/, esp) failed");
    assert_eq!(
        kind, 1,
        "ns_multi_component: /esp must be Dir (terminal mount)"
    );
    std::os::seraph::log!("ns_multi_component: NS_LOOKUP /esp ok");

    let (efi_cap, kind, _) = ns_lookup(esp_cap, b"EFI", 0xFFFF, ipc_buf)
        .expect("ns_multi_component: NS_LOOKUP(/esp, EFI) failed");
    assert_eq!(kind, 1, "ns_multi_component: /esp/EFI must be Dir");
    let _ = syscall::cap_delete(efi_cap);
    let _ = syscall::cap_delete(esp_cap);
    std::os::seraph::log!("ns_multi_component: NS_LOOKUP /esp/EFI ok");

    multi_component_lookups(system_root_cap, ipc_buf);

    // `/system/tests/data/test.txt` resolves on the root filesystem, which
    // the in-tree image carries the fixture on. The marker check is
    // content-only.
    let body = std::fs::read_to_string("/system/tests/data/test.txt")
        .expect("ns_multi_component: std::fs::read_to_string(/system/tests/data/test.txt) failed");
    assert!(
        body.contains("srv-test-marker"),
        "ns_multi_component: marker missing from /system/tests/data/test.txt body: {body:?}"
    );
}

/// One `NS_LOOKUP` of several components walks as far as the server that
/// answers it owns them (shared/namespace-protocol/README.md § `NS_LOOKUP`):
/// at the system root, vfsd stops at a mount and forwards a root-fs path
/// whole to the root fs, which walks all of it; and std's walk of a path the
/// root fs owns costs one call.
fn multi_component_lookups(system_root_cap: u64, ipc_buf: *mut u64)
{
    use namespace_protocol::{NodeKind, NsError};

    let dir = NodeKind::Dir as u64;
    // `esp` is a mount: the walk stops there, and `EFI` is the mount's.
    let (esp_cap, kind, consumed) = ns_lookup_path(system_root_cap, b"esp/EFI", 0xFFFF, ipc_buf)
        .expect("ns_multi_component: NS_LOOKUP(/, esp/EFI) failed");
    assert_eq!(
        (kind, consumed),
        (dir, 1),
        "ns_multi_component: esp/EFI must stop at the /esp mount"
    );
    let (efi_cap, kind, consumed) = ns_lookup_path(esp_cap, b"EFI", 0xFFFF, ipc_buf)
        .expect("ns_multi_component: NS_LOOKUP(/esp, EFI) after the stop failed");
    assert_eq!((kind, consumed), (dir, 1));
    let _ = syscall::cap_delete(efi_cap);
    let _ = syscall::cap_delete(esp_cap);
    std::os::seraph::log!("ns_multi_component: NS_LOOKUP esp/EFI stops at the mount ok");

    // `system` is the root fs's: vfsd forwards the whole path, which the
    // root fs walks in the one call.
    let (fs_cap, kind, consumed) =
        ns_lookup_path(system_root_cap, b"system/services/fs", 0xFFFF, ipc_buf)
            .expect("ns_multi_component: NS_LOOKUP(/, system/services/fs) failed");
    assert_eq!(
        (kind, consumed),
        (dir, 3),
        "ns_multi_component: system/services/fs must resolve in one request"
    );
    let _ = syscall::cap_delete(fs_cap);

    let missing = ns_lookup_path(
        system_root_cap,
        b"system/services/no_such/x",
        0xFFFF,
        ipc_buf,
    );
    assert_eq!(
        missing.err(),
        Some((NsError::NotFound.as_label(), 2)),
        "ns_multi_component: system/services/no_such/x must fail at component 2"
    );
    std::os::seraph::log!("ns_multi_component: NS_LOOKUP through the root-fs forward ok");

    let before = std::os::seraph::fs::ns_lookup_calls();
    let meta = std::fs::metadata("/system/services/fs/fatfs")
        .expect("ns_multi_component: std::fs::metadata(/system/services/fs/fatfs) failed");
    let calls = std::os::seraph::fs::ns_lookup_calls().wrapping_sub(before);
    assert!(
        meta.is_file(),
        "ns_multi_component: /system/services/fs/fatfs must be a file"
    );
    assert_eq!(
        calls, 1,
        "ns_multi_component: std's walk of /system/services/fs/fatfs must make one NS_LOOKUP"
    );
    std::os::seraph::log!(
        "ns_multi_component: std walks /system/services/fs/fatfs in one NS_LOOKUP ok"
    );
}

/// `NS_FORWARD` (shared/namespace-protocol/README.md § `NS_FORWARD`) on the
/// system root and on the root fs: with no path it re-mints the addressed
/// node at the rights in common, so a holder attenuates its own cap; with a
/// path, vfsd relays it through its fall-through and the root fs walks it as
/// a cap of the badge's rights within the bound would.
pub fn ns_forward_phase(_: &Caps)
{
    use namespace_protocol::rights::{LOOKUP, READ, READDIR, STAT};
    use namespace_protocol::{NamespaceRights, NodeKind, NsError, forward_rights_word};

    let system_root_cap = std::os::seraph::root_dir_cap();
    assert!(
        system_root_cap != 0,
        "ns_forward: root_dir_cap() returned 0"
    );
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let word = |requested: u32, bound: u32| {
        forward_rights_word(
            NamespaceRights::from_raw(requested),
            NamespaceRights::from_raw(bound),
        )
    };
    let all = NamespaceRights::ALL.raw();
    let denied = NsError::PermissionDenied.as_label();

    // No path, on vfsd: the system root re-minted at STAT alone, which then
    // stats but walks nothing.
    let (stat_root, _, consumed) = ns_forward(system_root_cap, b"", word(STAT, all), ipc_buf)
        .expect("ns_forward: NS_FORWARD(/, no path, STAT) failed");
    assert_eq!(consumed, 0, "ns_forward: a re-mint consumes no component");
    ns_stat(stat_root, ipc_buf).expect("ns_forward: NS_STAT on the re-minted root failed");
    driver_gate(stat_root, "vfsd", "ns_forward").refuses_missing_right(ipc::ns_labels::NS_LOOKUP);
    // Nothing in common with the badge: no cap.
    assert_eq!(
        ns_forward(stat_root, b"", word(READ, all), ipc_buf).err(),
        Some((denied, 0)),
        "ns_forward: a re-mint with no right in common must be refused"
    );
    let _ = syscall::cap_delete(stat_root);
    std::os::seraph::log!("ns_forward: re-mint of the system root at STAT ok");

    // A path through vfsd's fall-through, bounded to LOOKUP | STAT |
    // READDIR: the root fs walks it in the one relayed call, and the cap it
    // mints carries no READ.
    let bound = LOOKUP | STAT | READDIR;
    let (fs_cap, kind, consumed) = ns_forward(
        system_root_cap,
        b"system/services/fs/fatfs",
        word(all, bound),
        ipc_buf,
    )
    .expect("ns_forward: NS_FORWARD(/, system/services/fs/fatfs) failed");
    assert_eq!(
        (kind, consumed),
        (NodeKind::File as u64, 4),
        "ns_forward: system/services/fs/fatfs must resolve in one relayed request"
    );
    ns_stat(fs_cap, ipc_buf).expect("ns_forward: NS_STAT on the bounded file cap failed");
    assert_eq!(
        ns_forward(fs_cap, b"", word(READ, all), ipc_buf).err(),
        Some((denied, 0)),
        "ns_forward: a file cap bounded without READ must not re-mint READ"
    );
    let _ = syscall::cap_delete(fs_cap);
    std::os::seraph::log!("ns_forward: bounded walk through the fall-through ok");

    // A bound without LOOKUP walks nothing, refused at component 0 by the
    // root fs behind the fall-through; a reserved bit is refused.
    assert_eq!(
        ns_forward(
            system_root_cap,
            b"system/services",
            word(all, STAT),
            ipc_buf
        )
        .err(),
        Some((denied, 0)),
        "ns_forward: a bound without LOOKUP must be refused at component 0"
    );
    assert_eq!(
        ns_forward(system_root_cap, b"system", 1 << 30, ipc_buf).err(),
        Some((NsError::NotSupported.as_label(), 0)),
        "ns_forward: a reserved bit must be refused"
    );
    std::os::seraph::log!("ns_forward: refusals ok");
}

pub fn ns_sandbox_phase(_: &Caps)
{
    use namespace_protocol::{NamespaceRights, rights};
    use std::os::seraph::process::CommandExt;

    let root = std::os::seraph::root_dir_cap();
    if root == 0
    {
        std::os::seraph::log!("phase=ns_sandbox skipped: no root_dir_cap");
        return;
    }

    let ipc_buf = std::os::seraph::current_ipc_buf();

    let stat_only = NamespaceRights::from_raw(rights::STAT).raw();
    let tests =
        crate::ipc_util::fs::walk_from_root(&[b"system", b"tests"], "/system/tests", ipc_buf);
    let attenuated = match ns_lookup(tests, b"data", u64::from(stat_only), ipc_buf)
    {
        Ok((cap, _kind, _size)) => cap,
        Err(code) => panic!("ns_sandbox: walk-attenuate /system/tests/data failed: code={code}"),
    };
    let _ = syscall::cap_delete(tests);

    let mut cmd = std::process::Command::new("/system/tests/svctest");
    cmd.arg("sandbox-child");
    cmd.namespace_cap(attenuated);
    let status = cmd
        .status()
        .expect("ns_sandbox: spawn /system/tests/svctest sandbox-child failed");

    assert!(
        status.success(),
        "ns_sandbox: child exit status {status:?}; expected exit code 0 (PermissionDenied \
         observed). 1 = open succeeded (attenuation failed), 2 = different error, 3 = no \
         system_root_cap delivered to child"
    );
}

pub fn ns_fixtures_subtree_phase(_: &Caps)
{
    use namespace_protocol::{NamespaceRights, rights};
    use std::os::seraph::process::CommandExt;

    let root = std::os::seraph::root_dir_cap();
    if root == 0
    {
        std::os::seraph::log!("phase=ns_fixtures_subtree skipped: no root_dir_cap");
        return;
    }

    let programs_rights =
        NamespaceRights::from_raw(rights::LOOKUP | rights::STAT | rights::READ).raw();
    let programs_cap = match std::os::seraph::namespace_lookup_dir(
        root,
        "/system/tests/fixtures/programs",
        u64::from(programs_rights),
    )
    {
        Ok(c) => c,
        Err(e) =>
        {
            panic!(
                "ns_fixtures_subtree: walk-attenuate /system/tests/fixtures/programs failed: {e}"
            )
        }
    };

    // "/" names the anchor itself, which no hop narrows: a narrowed request
    // is refused rather than answered with the anchor's full rights.
    let err = std::os::seraph::namespace_lookup_dir(root, "/", u64::from(programs_rights))
        .expect_err("ns_fixtures_subtree: a narrowed walk of / must not return the anchor");
    assert_eq!(
        err.kind(),
        std::io::ErrorKind::InvalidInput,
        "ns_fixtures_subtree: narrowed walk of / must be InvalidInput, got {err:?}"
    );

    let mut cmd = std::process::Command::new("/system/tests/svctest");
    cmd.arg("fixtures-child");
    cmd.namespace_cap(programs_cap);
    let status = cmd
        .status()
        .expect("ns_fixtures_subtree: spawn /system/tests/svctest fixtures-child failed");

    assert!(
        status.success(),
        "ns_fixtures_subtree: child exit status {status:?}; expected 0. \
         1 = /spawn-target open failed (cap not rooted at /system/tests/fixtures/programs), \
         2 = /system/tests/data/test.txt unexpectedly opened (cap not attenuated), \
         3 = /system/tests/data/test.txt failed with unexpected error kind, \
         4 = no system_root_cap delivered to child"
    );
}

pub fn ns_startup_cwd_phase(_: &Caps)
{
    let cwd = std::os::seraph::current_dir_cap();
    assert_ne!(
        cwd, 0,
        "ns_startup_cwd: init did not install a startup cwd cap via CONFIGURE_NAMESPACE",
    );

    let ipc_buf = std::os::seraph::current_ipc_buf();

    let (dir_cap, kind, _size) = ns_lookup(cwd, b"svctest", 0xFFFF, ipc_buf).expect(
        "ns_startup_cwd: NS_LOOKUP svctest from startup cwd cap failed — cwd cap \
         does not address /data/owners",
    );
    assert_eq!(
        kind, 1,
        "ns_startup_cwd: svctest should be a directory (kind=1), got {kind}",
    );
    let _ = syscall::cap_delete(dir_cap);
}

// There is no ns_fallthrough_attenuation_phase here: the in-tree boot has
// no multi-component mount, so the scenario it would exercise — fall-through
// caps minted under a synthetic intermediate (an outer dir present only
// because a deeper mount falls within it) respecting parent-cap attenuation
// — is not reachable. Re-introducing this coverage requires a
// multi-component mount fixture; tracked as issue #139.
