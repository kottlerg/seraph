// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/block_layer.rs

//! The death of the block layer, blockd, under vfsd's supervision
//! (docs/storage.md § Block Layer).
//!
//! The data partition is unmounted and blockd killed while vfsd's threads that
//! create a process are stopped, so no other blockd starts: a `MOUNT` fails at once
//! with `vfsd_errors::NO_BLOCK_LAYER`, and the root filesystem, whose driver holds
//! its own grant from the disk's driver, serves on. Once the threads run, vfsd
//! starts another blockd, which reads the disks again, and the `MOUNT` succeeds.
//!
//! blockd is then killed until vfsd logs that the restart budget is spent. From
//! then on a `MOUNT` is refused the same way, and both filesystems serve on. No
//! blockd runs after the phase, so a phase that mounts, or has swapd take its
//! partition again, comes before it.
//!
//! Each blockd the phase kills, the boot module's first and then those started from
//! the installed file, must be a node of the system reserve (`ATTACH_FLAG_RESERVE`).

use std::time::{Duration, Instant};

use ipc::{procmgr_labels, vfsd_errors};

use crate::bootstrap::Caps;
use crate::phases::crash::{badge_named, find_listed};
use crate::phases::progress::Progress;
use crate::phases::unmount::{
    DATA_FILE, OWNERS, await_sessiond_mount, await_sessiond_unmount, force_unmount_data,
    mount_data_label, set_cwd_to_owners,
};
use crate::phases::vfsd_sessions::HeldStarts;
use crate::runner::Phase;

const PHASE: &str = "vfsd_block_layer_death";

/// The name vfsd gives the block layer's process.
const NAME: &[u8] = b"blockd";

/// A file of the root filesystem, of the program a restart reads.
const ROOT_FILE: &str = "/system/services/blockd";

/// The file the phase writes on the root filesystem, and the one it writes on the
/// data partition.
const ROOT_SCRATCH: &str = "/data/machine/svctest_block.bin";
const DATA_SCRATCH: &str = "/data/owners/svctest/block.bin";

/// A mount path no mount is at.
const FREE_PATH: &str = "/svctest-block-layer";

/// vfsd's line once another blockd serves. Kept in sync with `restarts` in
/// `services/vfsd/src/blockd.rs`.
const RESTARTED: &[u8] = b"block layer restarted";

/// vfsd's line once it starts no other blockd. Kept in sync with `restarts` in
/// `services/vfsd/src/blockd.rs`.
const SPENT: &[u8] = b"block layer not restarted: restart budget spent";

/// How long a `MOUNT` that finds no block layer may take: it waits for no
/// restart, which vfsd's other callers do for `RESTART_WAIT`
/// (docs/limits.md § vfsd and namespace). A test wait bound.
const AT_ONCE: Duration = Duration::from_secs(5);

/// The pause between two looks.
const LOOK_INTERVAL: Duration = Duration::from_millis(10);

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: death_phase,
    }]
}

/// See the module documentation.
fn death_phase(caps: &Caps)
{
    let authority = caps.debug_authority;
    assert_ne!(authority, 0, "{PHASE}: no debug authority");
    force_unmount_data(caps);
    await_sessiond_unmount(caps, PHASE);

    let first = badge_named(authority, NAME)
        .unwrap_or_else(|| panic!("{PHASE}: LIST_PROCESSES lists no blockd"));
    let held = HeldStarts::hold(authority, PHASE);
    kill(authority, first);
    assert_refused(caps, OWNERS, "with the block layer dead");
    assert_serves(ROOT_FILE, ROOT_SCRATCH, "with the block layer dead");
    assert!(
        badge_named(authority, NAME).is_none(),
        "{PHASE}: vfsd created a blockd with the threads that create one stopped"
    );
    held.release();

    let restarting = Instant::now();
    Progress::start()
        .until(LOOK_INTERVAL, |_| {
            let label = mount_data_label(caps, OWNERS);
            assert!(
                matches!(label, vfsd_errors::SUCCESS | vfsd_errors::NO_BLOCK_LAYER),
                "{PHASE}: MOUNT during the restart replied {label:#x}"
            );
            (label == vfsd_errors::SUCCESS).then_some(())
        })
        .unwrap_or_else(|why| panic!("{PHASE}: no MOUNT succeeded after the restart: {why}"));
    let restarted_in = restarting.elapsed().as_millis();
    await_sessiond_mount(caps, PHASE);
    assert_serves(DATA_FILE, DATA_SCRATCH, "after the restart");
    set_cwd_to_owners();

    let kills = spend_budget(authority);
    assert_refused(caps, FREE_PATH, "with the restart budget spent");
    assert_serves(ROOT_FILE, ROOT_SCRATCH, "with the restart budget spent");
    assert_serves(DATA_FILE, DATA_SCRATCH, "with the restart budget spent");
    std::os::seraph::log!(
        "{PHASE}: a MOUNT served {restarted_in} ms after the restart began; budget spent after \
         {kills} more kills"
    );
}

/// Kill each blockd vfsd starts once it serves, until vfsd logs that it starts no
/// other, and return how many kills that took. The first restart's window may have
/// passed before the kills here begin, or pass among them on a slow host, and each
/// window allows `RESTART_BURST` restarts anew: the kills end as soon as one window
/// holds them all.
fn spend_budget(authority: u64) -> u32
{
    let mut kills = 0u32;
    // The first restart's line, which vfsd logs after it serves a `MOUNT` again.
    let mut served = await_restart(None, kills);
    while let Some(line) = served
    {
        let blockd = badge_named(authority, NAME)
            .unwrap_or_else(|| panic!("{PHASE}: no blockd is listed after {kills} kills"));
        kill(authority, blockd);
        kills = kills.saturating_add(1);
        served = await_restart(Some(line), kills);
    }
    assert!(
        kills >= restart_budget::RESTART_BURST,
        "{PHASE}: vfsd gave up after {kills} more kills, fewer than its budget allows"
    );
    kills
}

/// Wait until vfsd logs that another blockd serves, in a line past the sequence
/// number `after` in logd's history: that line's number, or `None` once vfsd logs
/// that it starts no other. A blockd that serves has declared itself on the core
/// path, which [`kill`] requires; one that is only listed may not have.
fn await_restart(after: Option<u64>, kills: u32) -> Option<u64>
{
    let holds = |bytes: &[u8], line: &[u8]| bytes.windows(line.len()).any(|at| at == line);
    Progress::start()
        .until(LOOK_INTERVAL, |progress| {
            let mut spent = false;
            let mut served = None;
            progress.read(|entry| {
                spent |= holds(entry.bytes, SPENT);
                if holds(entry.bytes, RESTARTED) && after.is_none_or(|after| entry.seq > after)
                {
                    served = served.max(Some(entry.seq));
                }
            });
            if spent
            {
                return Some(None);
            }
            served.map(Some)
        })
        .unwrap_or_else(|why| {
            panic!("{PHASE}: neither a restart nor the spent budget after {kills} kills: {why}")
        })
}

/// Kill the blockd `process`, which must be a node of the system reserve whichever
/// image vfsd started it from, since swapd's start waits for one
/// (services/memmgr/docs/memory-pool.md § Distribution policy), and wait until it is
/// not listed.
fn kill(authority: u64, process: u64)
{
    let flags = super::logd_restart::kill(authority, process, "vfsd_block_layer_death: blockd");
    assert_ne!(
        flags & procmgr_labels::ATTACH_FLAG_RESERVE,
        0,
        "{PHASE}: blockd's budget node is outside the system reserve"
    );
    Progress::start()
        .until(LOOK_INTERVAL, |_| {
            find_listed(authority, |badge, _| badge == process)
                .is_none()
                .then_some(())
        })
        .unwrap_or_else(|why| panic!("{PHASE}: the killed blockd is still listed: {why}"));
}

/// A `MOUNT` of the data partition at `path` must be refused
/// `NO_BLOCK_LAYER` at once; `when` names the state.
fn assert_refused(caps: &Caps, path: &str, when: &str)
{
    let asked = Instant::now();
    let label = mount_data_label(caps, path);
    let took = asked.elapsed();
    assert_eq!(
        label,
        vfsd_errors::NO_BLOCK_LAYER,
        "{PHASE}: MOUNT at {path} {when} replied {label:#x}"
    );
    assert!(
        took < AT_ONCE,
        "{PHASE}: MOUNT at {path} {when} was refused only after {took:?}"
    );
}

/// The filesystem of both paths must serve: the file at `path` reads, whole and not
/// empty, and a file written at `scratch` reads back, then is removed. `when`
/// names the state.
fn assert_serves(path: &str, scratch: &str, when: &str)
{
    let bytes = std::fs::read(path)
        .unwrap_or_else(|e| panic!("{PHASE}: reading {path} {when} failed: {e}"));
    assert!(!bytes.is_empty(), "{PHASE}: {path} is empty {when}");
    std::fs::write(scratch, when)
        .unwrap_or_else(|e| panic!("{PHASE}: writing {scratch} {when} failed: {e}"));
    let back = std::fs::read(scratch)
        .unwrap_or_else(|e| panic!("{PHASE}: reading {scratch} {when} failed: {e}"));
    assert_eq!(
        back,
        when.as_bytes(),
        "{PHASE}: {scratch} reads back other bytes {when}"
    );
    std::fs::remove_file(scratch)
        .unwrap_or_else(|e| panic!("{PHASE}: removing {scratch} {when} failed: {e}"));
}
