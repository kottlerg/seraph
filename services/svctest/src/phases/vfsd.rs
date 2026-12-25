// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/vfsd.rs

//! vfsd service surface: the refusals of the request gate of vfsd's service
//! endpoint (services/vfsd/docs/vfs-ipc-interface.md § Request table) and the
//! rejection paths of `MOUNT` (§ Label 10). No phase makes an admitted
//! `GET_SWAP_PARTITION`: the partition is swapd's, and a hand-out would revoke
//! its cap. The hand-out's reach is exercised by swapd itself, and the revoke of
//! an earlier holder by vfsd-swap's host tests.
//!
//! svctest holds four SENDs on vfsd's service endpoint, all seed-only:
//! `vfsd.mount`, a client badge carrying `MOUNT_AUTHORITY`, `vfsd.deny`, a
//! client badge with no right, `vfsd.swap`, a client badge carrying
//! `SWAP_AUTHORITY`, and `vfsd.sessions.test`, a session-minter badge, which
//! the `vfsd_sessions` and session-minter phases use too. Every `MOUNT` case
//! leaves the mount table as it found it: a mounted path, a mounted partition
//! at a fresh path and a short path install nothing and spawn no driver, which
//! each checks through the replies and the mounted filesystems afterwards.

use ipc::vfsd_labels;

use super::unmount::data_named_for_data_path;
use crate::bootstrap::Caps;
use crate::ipc_util::gate::GateCheck;
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "vfsd_gate",
            run: gate_phase,
        },
        Phase {
            name: "vfsd_mount_rejects_mounted_paths",
            run: mount_rejects_mounted_paths_phase,
        },
        Phase {
            name: "vfsd_mount_rejects_mounted_partition",
            run: mount_rejects_mounted_partition_phase,
        },
        Phase {
            name: "vfsd_mount_short_path",
            run: mount_short_path_phase,
        },
    ]
}

/// `MountRole` wire bytes (vfs-ipc-interface.md § Label 10).
const ROLE_ROOT: u64 = 0;
const ROLE_DATA: u64 = 1;

/// Repeated rejected mounts: vfsd checks the mount point before it
/// registers a partition or spawns a driver, so every round must reply
/// `TABLE_FULL`; a rejection that started a spawn first would show as
/// `SPAWN_FAILED` (or another error) in a later round, or as a mount that
/// no longer answers.
const REJECT_ROUNDS: usize = 6;

/// A `MOUNT` request for `role` at `path`, with `path_len` as the stated
/// path length (normally `path.len()`).
fn mount_request(role: u64, path: &[u8], path_len: u64) -> ipc::IpcMessage
{
    ipc::IpcMessage::builder(ipc::vfsd_labels::MOUNT)
        .word(0, role)
        .word(1, path_len)
        .bytes(2, path)
        .build()
}

/// Send `msg` on `cap` and return the reply label, asserting it carries no
/// cap (none of these cases may yield a mount's namespace SEND).
fn mount_reply(cap: u64, msg: &ipc::IpcMessage, what: &str) -> u64
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(cap, msg, ipc_buf) }
        .unwrap_or_else(|_| panic!("{what}: MOUNT ipc_call failed"));
    assert!(
        reply.caps().is_empty(),
        "{what}: refused MOUNT carried a cap"
    );
    reply.label
}

/// The filesystems vfsd mounted at startup still answer: the root and the
/// ESP list, and the data tree resolves.
fn assert_mounts_answer(what: &str)
{
    for dir in ["/", "/esp"]
    {
        assert!(
            std::fs::read_dir(dir).is_ok(),
            "{what}: read_dir({dir}) failed after the refused MOUNTs"
        );
    }
    assert!(
        std::fs::metadata("/data/owners/svctest").is_ok_and(|m| m.is_dir()),
        "{what}: /data/owners/svctest no longer resolves as a directory"
    );
}

/// The request gate of vfsd's service endpoint refuses a label it does not
/// serve; a `MOUNT` of too few data words; a version word on
/// `GET_SWAP_PARTITION`; each client label through a badge without its right,
/// `vfsd.deny` and `vfsd.mount`; a session-minter label through a client badge;
/// and, through `vfsd.sessions.test`, whose cap carries `GRANT`, a capability
/// too many, which it deletes. The client labels through a session minter are
/// the `vfsd_session_minter` phase's.
fn gate_phase(caps: &Caps)
{
    let phase = "vfsd_gate";
    let gate = |send, seed| {
        assert_ne!(send, 0, "{phase}: no {seed} seed");
        GateCheck {
            table: &vfsd_labels::TABLE,
            send,
            server: "vfsd",
            phase,
        }
    };
    let mount = gate(caps.vfsd_mount, "vfsd.mount");
    mount.refuses_unknown_label();
    mount.refuses_too_few_words(vfsd_labels::MOUNT);
    mount.refuses_wrong_kind(vfsd_labels::OPEN_SESSION);
    mount.refuses_missing_right(vfsd_labels::GET_SYSTEM_ROOT_CAP);
    mount.refuses_missing_right(vfsd_labels::GET_SWAP_PARTITION);
    let deny = gate(caps.vfsd_deny, "vfsd.deny");
    for label in [
        vfsd_labels::MOUNT,
        vfsd_labels::UNMOUNT,
        vfsd_labels::GET_SYSTEM_ROOT_CAP,
        vfsd_labels::GET_SWAP_PARTITION,
    ]
    {
        deny.refuses_missing_right(label);
    }
    gate(caps.vfsd_swap, "vfsd.swap").refuses_extra_words(vfsd_labels::GET_SWAP_PARTITION);
    let minter = gate(caps.vfsd_sessions_test, "vfsd.sessions.test");
    minter.refuses_unknown_label();
    minter.refuses_extra_caps(vfsd_labels::END_SESSION);
    std::os::seraph::log!("{phase}: vfsd's gate refused each request and deleted its caps");
}

/// `MOUNT` of the root role at `/` and of the data role at `/esp`, both
/// already mount points, replies `TABLE_FULL` in every one of
/// `REJECT_ROUNDS` rounds, and the mounted filesystems still answer
/// afterwards. With the data partition named for `/data/owners` alone
/// ([`data_named_for_data_path`]) the data role at `/esp` resolves on the
/// boot disk, which carries no data partition, so the data role is asked
/// at `/data/owners`, where it resolves and the mount point is taken.
fn mount_rejects_mounted_paths_phase(caps: &Caps)
{
    assert_ne!(caps.vfsd_mount, 0, "vfsd_mount_rejects: no vfsd.mount seed");
    let data_path = if data_named_for_data_path()
    {
        super::unmount::OWNERS
    }
    else
    {
        "/esp"
    };
    for round in 0..REJECT_ROUNDS
    {
        for (role, path) in [(ROLE_ROOT, "/"), (ROLE_DATA, data_path)]
        {
            let msg = mount_request(role, path.as_bytes(), path.len() as u64);
            let label = mount_reply(caps.vfsd_mount, &msg, "vfsd_mount_rejects");
            assert_eq!(
                label,
                ipc::vfsd_errors::TABLE_FULL,
                "MOUNT at mounted {path} (round {round}) must reply TABLE_FULL (got {label:#x})"
            );
        }
    }
    assert_mounts_answer("vfsd_mount_rejects");
}

/// `MOUNT` of the data role at a fresh path, while the data partition is
/// mounted at `/data/owners`, replies `TABLE_FULL` in every one of
/// `REJECT_ROUNDS` rounds and installs nothing: one driver serves a
/// partition (vfs-ipc-interface.md § Label 10). A second driver over the
/// partition would show as `SUCCESS` and a path that resolves. With the
/// data partition named for `/data/owners` alone ([`data_named_for_data_path`])
/// the fresh path resolves on the boot disk, which carries no data
/// partition, and each round replies `NO_MOUNT` instead: a partition the
/// statement names takes the role at its own path only.
fn mount_rejects_mounted_partition_phase(caps: &Caps)
{
    const FRESH: &str = "/svctest-data-again";
    assert_ne!(
        caps.vfsd_mount, 0,
        "vfsd_mount_rejects_partition: no vfsd.mount seed"
    );
    let (expected, name) = if data_named_for_data_path()
    {
        (ipc::vfsd_errors::NO_MOUNT, "NO_MOUNT")
    }
    else
    {
        (ipc::vfsd_errors::TABLE_FULL, "TABLE_FULL")
    };
    for round in 0..REJECT_ROUNDS
    {
        let msg = mount_request(ROLE_DATA, FRESH.as_bytes(), FRESH.len() as u64);
        let label = mount_reply(caps.vfsd_mount, &msg, "vfsd_mount_rejects_partition");
        assert_eq!(
            label, expected,
            "MOUNT of the data role at {FRESH} (round {round}) must reply {name} (got \
             {label:#x})"
        );
    }
    assert!(
        std::fs::metadata(FRESH).is_err(),
        "vfsd_mount_rejects_partition: {FRESH} exists after a refused MOUNT"
    );
    assert_mounts_answer("vfsd_mount_rejects_partition");
}

/// `MOUNT` whose stated path length exceeds the path bytes the data words
/// carry replies `NOT_FOUND` (an invalid path length) instead of mounting a
/// NUL-padded name.
fn mount_short_path_phase(caps: &Caps)
{
    assert_ne!(
        caps.vfsd_mount, 0,
        "vfsd_mount_short_path: no vfsd.mount seed"
    );
    // One data word of path bytes (8), against a stated length of 20.
    let msg = mount_request(ROLE_DATA, b"/short", 20);
    let label = mount_reply(caps.vfsd_mount, &msg, "vfsd_mount_short_path");
    assert_eq!(
        label,
        ipc::vfsd_errors::NOT_FOUND,
        "MOUNT with path_len past its data must reply NOT_FOUND (got {label:#x})"
    );
    assert_mounts_answer("vfsd_mount_short_path");
}
