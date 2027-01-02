// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/unmount.rs

//! vfsd's `UNMOUNT` (services/vfsd/docs/vfs-ipc-interface.md § Label 11) on
//! the data partition: its refusals, `BUSY` with a file open and success with
//! `FORCE` (the driver's unmount line, logged under its lock, reaching logd
//! before it exits), the `StaleNetworkFileHandle` std reports on every cap
//! the unmount killed, the end of what a client derived from one of them, the
//! fall-through to the root filesystem while unmounted, a remount,
//! and what a client that mapped a lent page reads across a forced unmount;
//! then vfsd's restart of the mount's fs driver when it dies, and the
//! teardown of the mount once its restart budget is spent
//! (services/vfsd/docs/namespace-composition.md § Driver restart).
//!
//! While the data partition is unmounted, `/data/owners` is vfsd's empty
//! synthetic directory, never the root filesystem's: no path, in any case or
//! spelling the root's FAT driver would match, reaches the copy of the
//! partition's files the image puts on the root filesystem as a decoy
//! (docs/storage.md § GPT Role-GUID Discovery).
//!
//! vfsd's owners notices reach sessiond: once the forced unmount, and the
//! teardown after the restart budget is spent, have removed the mount at
//! `/data/owners`, sessiond hangs up the session that held owner storage and
//! answers an open of a profile that uses owner storage with a session of the
//! interface's recovery console, its reply saying so, and once the partition
//! is mounted there again it opens the profile asked for, whose session runs
//! (services/sessiond/docs/ipc-interface.md § `OPEN_SESSION`).
//!
//! The phases run in order and leave `/data/owners` mounted again, with
//! svctest's cwd set to it, as the phases before them found it.

use std::io::{BufRead, Read, Seek, SeekFrom, Write};
use std::os::seraph::thread::BuilderExt;
use std::os::seraph::{current_ipc_buf, startup_info};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ipc::gate::{Refusal, refusal_of};

use crate::bootstrap::Caps;
use crate::ipc_util::fs::{fs_open, fs_read_memory};
use crate::ipc_util::ns::ns_lookup;
use crate::phases::destroy_share::MEASURE_LEVEL;
use crate::phases::logd_restart::contains;
use crate::phases::progress::Progress;
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "vfsd_unmount_refusals",
            run: unmount_refusals_phase,
        },
        Phase {
            name: "vfsd_unmount_busy_then_forced",
            run: unmount_busy_then_forced_phase,
        },
        Phase {
            name: "vfsd_unmount_falls_through",
            run: unmount_falls_through_phase,
        },
        Phase {
            name: "vfsd_unmount_remount",
            run: unmount_remount_phase,
        },
        Phase {
            name: "vfsd_unmount_stale_mapping",
            run: unmount_stale_mapping_phase,
        },
        Phase {
            name: "vfsd_driver_death",
            run: driver_death_phase,
        },
    ]
}

/// The process name vfsd gives the fs driver it starts for a mount at
/// [`OWNERS`]: `fatfs:` and the mount path.
const DATA_DRIVER_NAME: &[u8] = b"fatfs:/data/owners";

/// Where the data partition mounts, owners' storage.
pub(super) const OWNERS: &str = "/data/owners";

/// A directory of the data partition, svctest's own, which is not found
/// below [`OWNERS`] while the partition is unmounted.
const DATA_DIR: &str = "/data/owners/svctest";

/// A file of the data partition (16 KiB), the one the phases read, hold open,
/// and map. A read of at most `READ_INLINE_THRESHOLD` bytes takes std's
/// inline path, a read of a page its memory-cap path.
pub(super) const DATA_FILE: &str = "/data/owners/svctest/large.bin";

/// [`DATA_FILE`] relative to svctest's cwd, [`OWNERS`].
const DATA_FILE_RELATIVE: &str = "svctest/large.bin";

/// Paths that differ from [`DATA_FILE`] only in case or by a trailing dot,
/// which the root filesystem's FAT driver would resolve to the decoy copy of
/// it the image carries on the root: vfsd relays none of them, mounted or
/// not.
const DECOY_SPELLINGS: [&str; 3] = [
    "/data/OWNERS/svctest/large.bin",
    "/DATA/owners/svctest/large.bin",
    "/data/owners./svctest/large.bin",
];

/// The machine-state directory, on the root filesystem: it resolves whether
/// or not the data partition is mounted.
const MACHINE_DIR: &str = "/data/machine";

/// The interval at which [`driver_death_phase`] looks for the restart or the
/// teardown.
const DEATH_POLL: Duration = Duration::from_millis(10);

/// How long [`remount_data_after_teardown`] sends its `MOUNT` again. A fixed
/// bound, since vfsd logs each `MOUNT` it refuses, so logd's history grows
/// whether or not the teardown moves. What is left of the teardown by then is
/// the end of a dead driver's grant, endpoints and process, a small part of the
/// restarts and the session's open the phase has waited for. A test wait bound.
const REMOUNT_WAIT: Duration = Duration::from_secs(30);

/// `MountRole::Data` (vfs-ipc-interface.md § Label 10).
const ROLE_DATA: u64 = 1;

/// A directory of the root filesystem that svcmgr does not scan (its recipes
/// are staged from it at build time), over which the data partition is
/// mounted to show the fall-through to a directory that exists.
pub(super) const SHADOWED_DIR: &str = "/system/config/svcmgr/tests";

/// Whether a storage statement is staged on the root filesystem. Only
/// `mkdisk --split-data` stages one, naming the data partition of the second
/// disk for [`OWNERS`]; vfsd then resolves the data role at any other path on
/// the boot disk, which carries no data partition, so the partition mounts
/// at [`OWNERS`] alone and a phase that mounts it elsewhere cannot run
/// (docs/storage.md § GPT Role-GUID Discovery).
pub(super) fn data_named_for_data_path() -> bool
{
    std::fs::metadata(storage_statement::PATH).is_ok()
}

/// A file of [`SHADOWED_DIR`] on the root filesystem.
const SHADOWED_FILE: &str = "/system/config/svcmgr/tests/svctest.svc";

/// Other spellings of [`SHADOWED_FILE`]'s directory, each of which the root
/// filesystem's FAT driver would resolve to the directory under a mount there.
const SHADOWED_SPELLINGS: [&str; 2] = [
    "/system/config/svcmgr/TESTS/svctest.svc",
    "/system/config/svcmgr/tests./svctest.svc",
];

/// A mount path below directories the root filesystem lacks.
const UNBACKED_MOUNT: &str = "/svctest-unbacked/dir/data";

/// The directory above [`UNBACKED_MOUNT`]'s last component.
const UNBACKED_PARENT: &str = "/svctest-unbacked/dir";

/// Child role of [`unmount_stale_mapping_phase`].
const STALE_MAP_CHILD_ROLE: &str = "stale-map-child";

/// Bytes of the mapped page the stale-mapping child compares.
const MAPPED_BYTES: usize = 16;

/// The label flags of a forced `UNMOUNT`.
const FORCED: u64 = ipc::vfsd_labels::UNMOUNT_FORCE;

/// The label flags of an unforced `UNMOUNT`.
pub(super) const UNFORCED: u64 = 0;

/// An `UNMOUNT` request for `path` with the label flags `flags`
/// ([`FORCED`] or [`UNFORCED`]), carrying `path_len` as stated.
pub(super) fn unmount_request(path: &[u8], path_len: u64, flags: u64) -> ipc::IpcMessage
{
    ipc::IpcMessage::builder(ipc::vfsd_labels::UNMOUNT | flags)
        .word(0, path_len)
        .bytes(1, path)
        .build()
}

/// Send `UNMOUNT` of `path` on `cap` and return the reply.
pub(super) fn unmount(cap: u64, path: &str, flags: u64) -> ipc::IpcMessage
{
    let msg = unmount_request(path.as_bytes(), path.len() as u64, flags);
    call(cap, &msg, "UNMOUNT")
}

/// Send `msg` on `cap`, asserting the call goes through and the reply
/// carries no cap.
fn call(cap: u64, msg: &ipc::IpcMessage, what: &str) -> ipc::IpcMessage
{
    let ipc_buf = current_ipc_buf();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(cap, msg, ipc_buf) }
        .unwrap_or_else(|_| panic!("{what}: ipc_call failed"));
    assert!(reply.caps().is_empty(), "{what}: reply carried a cap");
    reply
}

/// Mount the data partition at `path` through `caps.vfsd_mount`, asserting
/// `SUCCESS`, and drop the namespace SEND the reply carries.
pub(super) fn mount_data(caps: &Caps, path: &str)
{
    let label = mount_data_label(caps, path);
    assert_eq!(
        label,
        ipc::vfsd_errors::SUCCESS,
        "MOUNT of the data partition at {path} must succeed (got {label:#x})"
    );
}

/// The reply label of a `MOUNT` of the data partition at `path` through
/// `caps.vfsd_mount`, the namespace SEND a reply carries dropped.
pub(super) fn mount_data_label(caps: &Caps, path: &str) -> u64
{
    let msg = ipc::IpcMessage::builder(ipc::vfsd_labels::MOUNT)
        .word(0, ROLE_DATA)
        .word(1, path.len() as u64)
        .bytes(2, path.as_bytes())
        .build();
    let ipc_buf = current_ipc_buf();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(caps.vfsd_mount, &msg, ipc_buf) }
        .unwrap_or_else(|_| panic!("MOUNT of the data partition at {path}: ipc_call failed"));
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    reply.label
}

/// The line `vfsd_unmount_busy_then_forced` logs before its forced unmount,
/// which fatfs's unmount line follows in logd's history.
const UNMOUNT_MARK: &str = "vfsd_unmount_busy_then_forced: forcing the unmount";

/// The start of the line fatfs logs under its driver lock when it unmounts,
/// just before it exits.
const UNMOUNTED_LINE: &[u8] = b"unmounted, ";

/// How many caps a phase derives from one cap on an endpoint vfsd or sessiond
/// ends: past the 256 descendants the kernel frees in one batch of a revoke
/// (`MAX_REVOKE_EDITS`), so the server's reaper has some to end.
const COPIES: usize = 600;

/// How long the copies' server may go on ending none of them. A test wait
/// bound.
const COPIES_WAIT: Duration = Duration::from_secs(30);

/// Derive [`COPIES`] caps from `cap`, a client's cap on an endpoint its
/// server ends, as a client may.
pub(super) fn derive_copies(cap: u64, phase: &str) -> Vec<u64>
{
    derive_many(cap, syscall::RIGHTS_EP_SEND, COPIES, phase)
}

/// Derive `count` caps with `rights` from `cap`, a client's cap whose end is
/// its server's, as a client may.
pub(super) fn derive_many(cap: u64, rights: u64, count: usize, phase: &str) -> Vec<u64>
{
    (0..count)
        .map(|n| {
            syscall::cap_derive(cap, rights)
                .unwrap_or_else(|e| panic!("{phase}: copy {n} of a client's cap ({e})"))
        })
        .collect()
}

/// Copies [`assert_copies_end_apart`] is given a round: a revoke to their end
/// takes at least 64 calls of at most 256 capabilities each
/// (core/kernel/docs/syscalls.md § `SYS_CAP_REVOKE`), where a request of the
/// server's makes one.
pub(super) const TREE: usize = 16_384;

/// Copies a phase derives whose thread, which wakes on a timer tick, looks while
/// they are ending: at least 256 calls of the revoke, several ticks of the time
/// of whatever ends them.
pub(super) const LARGE_TREE: usize = 4 * TREE;

/// Slots a phase that derives [`TREE`] copies takes beside them.
const CSPACE_MARGIN: u64 = 64;

/// Room in svctest's `CSpace` for `count` copies and what their phase takes beside
/// them.
pub(super) fn fund_copies(count: usize, phase: &str)
{
    assert!(
        std::os::seraph::fund_cspace_slot_budget(
            std::os::seraph::startup_info().self_cspace,
            CSPACE_MARGIN.saturating_add(count as u64)
        ),
        "{phase}: funding svctest's CSpace for {count} copies"
    );
}

/// Copies between two that [`assert_copies_end_apart`] reads: the most one
/// call ends, so the reads take a small part of the time the copies' end does.
const SAMPLE_STEP: usize = 256;

/// The most rounds of [`assert_copies_end_apart`]. One round in which the
/// copies outlive the reply is enough: a host that takes the reading thread's
/// CPU away for a round only adds rounds, and a server that ends the copies
/// before its client runs leaves none in any.
const APART_ROUNDS: u64 = 16;

/// At most one part in this many of the copies read may have ended at the
/// reply.
const ENDED_SHARE: usize = 4;

/// Assert that a server answers the request that ends a client's cap while
/// most of the [`TREE`] copies the client derived from it still stand, and that
/// every one ends after it. `request` derives the copies of its round, makes the
/// request and returns them once it is answered, with how long the answer took
/// and what `settle` takes when they have ended. Both run at [`MEASURE_LEVEL`],
/// the lowest strict-priority level: on a machine of one CPU a server that ends
/// the copies on any thread above it, whichever answered, has ended all of them
/// when `request` returns.
pub(super) fn assert_copies_end_apart<T: 'static>(
    phase: &'static str,
    mut request: impl FnMut(u64) -> (Vec<u64>, Duration, T) + Send + 'static,
    mut settle: impl FnMut(u64, T) + Send + 'static,
)
{
    let read = TREE.div_ceil(SAMPLE_STEP);
    let (ended, rounds) = std::thread::Builder::new()
        .spawn_at_priority(MEASURE_LEVEL, move || {
            let (mut ended, mut round) = (read, 0);
            while round < APART_ROUNDS && ended.saturating_mul(ENDED_SHARE) > read
            {
                round = round.saturating_add(1);
                let (copies, answered, rest) = request(round);
                let begun = Instant::now();
                let gone = copies
                    .iter()
                    .take(TREE)
                    .step_by(SAMPLE_STEP)
                    .filter(|&&copy| !is_live(copy))
                    .count();
                ended = ended.min(gone);
                assert_copies_end(&copies, phase);
                std::os::seraph::log!(
                    "{phase}: round {round}: answered after {} us, the last copy ended {} us later",
                    answered.as_micros(),
                    begun.elapsed().as_micros()
                );
                settle(round, rest);
            }
            (ended, round)
        })
        .unwrap_or_else(|e| panic!("{phase}: spawning the measuring thread failed: {e}"))
        .join()
        .unwrap_or_else(|_| panic!("{phase}: the measuring thread panicked"));
    std::os::seraph::log!(
        "{phase}: {TREE} copies, {ended} of the {read} read ended at the reply, in {rounds} rounds"
    );
    assert!(
        ended.saturating_mul(ENDED_SHARE) <= read,
        "{phase}: {ended} of {read} copies read had ended at the reply, more than one part in \
         {ENDED_SHARE}, in each of {rounds} rounds: the client waited for their end"
    );
}

/// How long [`left_at_first_end`] waits for a first copy to end: a test wait
/// bound.
const FIRST_END_WAIT: Duration = Duration::from_secs(60);

/// Read `copies` until one has ended, and return how many stand then. Between
/// two reads the calling thread sleeps for `pause`. With none it never blocks, so
/// on a machine of one CPU it reads the first end as soon as whatever ends them
/// lets a thread of its level run; but it then keeps the levels below its own
/// from that CPU, so a thread above the fair class that waits for one of these
/// pauses.
pub(super) fn left_at_first_end(copies: &[u64], pause: Option<Duration>, phase: &str) -> usize
{
    let left = || copies.iter().filter(|&&copy| is_live(copy)).count();
    let begun = Instant::now();
    loop
    {
        if left() < copies.len()
        {
            // The pass that saw it can have begun before the end did, and read
            // the copies before that.
            return left();
        }
        assert!(
            begun.elapsed() < FIRST_END_WAIT,
            "{phase}: no copy ended in {FIRST_END_WAIT:?}"
        );
        if let Some(pause) = pause
        {
            std::thread::sleep(pause);
        }
    }
}

/// Assert that the thread that counted `left` of `read` copies with
/// [`left_at_first_end`] had the only CPU of a one-CPU machine while `server`,
/// at a level above it, still had most of them to end. On more CPUs the two run
/// side by side, the host decides what the thread sees, and the count is only
/// logged.
pub(super) fn assert_end_shared_the_cpu(left: usize, read: usize, server: &str, phase: &str)
{
    let cpus = syscall::system_info(syscall_abi::SystemInfoType::CpuCount as u64)
        .unwrap_or_else(|e| panic!("{phase}: the CPU count ({e})"));
    std::os::seraph::log!(
        "{phase}: {left} of the {read} copies read left when the first was seen gone, {cpus} CPUs"
    );
    assert!(
        cpus > 1 || left > read / 2,
        "{phase}: {left} of {read} copies read were left when a thread below {server} first ran \
         after their end began: it waited for their end"
    );
}

/// Whether `copy`, a cap of svctest's, still names what it was derived from.
pub(super) fn is_live(copy: u64) -> bool
{
    syscall::cap_info(copy, syscall::CAP_INFO_TAG_RIGHTS)
        != Err(syscall_abi::SyscallError::InvalidCapability as i64)
}

/// Wait until every cap of `copies` has ended with the cap it was derived
/// from, which the server may still be at when it has answered, in its reaper
/// or in further calls. Each copy that ends is progress, so the wait lasts as
/// long as the host makes the revoke, and fails once none has ended for
/// [`COPIES_WAIT`].
pub(super) fn assert_copies_end(copies: &[u64], phase: &str)
{
    let mut live = copies.to_vec();
    let mut moved = Instant::now();
    loop
    {
        let before = live.len();
        live.retain(|&copy| is_live(copy));
        if live.is_empty()
        {
            return;
        }
        if live.len() < before
        {
            moved = Instant::now();
        }
        assert!(
            moved.elapsed() < COPIES_WAIT,
            "{phase}: {} of {} copies of a client's cap outlived what they were derived from",
            live.len(),
            copies.len()
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Assert that fatfs's unmount line reaches logd after [`UNMOUNT_MARK`]: the
/// driver exits holding its lock, and sends the lines it held under it
/// first (services/fs/fat/README.md § Dispatch), after its reply to the
/// unmount, so the line can still be on its way.
fn assert_unmount_line(caps: &Caps)
{
    assert_ne!(
        caps.logd_query, 0,
        "vfsd_unmount_busy_then_forced: no logd.query seed"
    );
    let mut progress = Progress::new(caps.logd_query);
    loop
    {
        // Entries are stamped as they are emitted, so the driver's line is
        // stamped after the mark's, whatever order logd received them in.
        let mut mark: Option<u64> = None;
        let mut unmounted: Option<u64> = None;
        let read = progress.read(|entry| {
            if entry.origin != ipc::log_query::ORIGIN_LIVE
            {
                // An earlier boot's entry, stamped on that boot's clock.
            }
            else if contains(entry.bytes, UNMOUNT_MARK.as_bytes())
            {
                mark = mark.max(Some(entry.us));
            }
            else if contains(entry.bytes, UNMOUNTED_LINE)
                && contains(entry.bytes, b"opens released")
            {
                unmounted = unmounted.max(Some(entry.us));
            }
        });
        if read && mark.is_some() && unmounted >= mark
        {
            return;
        }
        if let Some(why) = progress.ended()
        {
            panic!(
                "vfsd_unmount_busy_then_forced: logd's history holds no unmount line of fatfs's \
                 stamped after the mark (stamped {mark:?}): {why}"
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Force-unmount [`OWNERS`], asserting `SUCCESS`.
pub(super) fn force_unmount_data(caps: &Caps)
{
    let reply = unmount(caps.vfsd_mount, OWNERS, FORCED);
    assert_eq!(
        reply.label,
        ipc::vfsd_errors::SUCCESS,
        "forced UNMOUNT of {OWNERS} must succeed (got {:#x})",
        reply.label
    );
}

/// Assert none of [`DECOY_SPELLINGS`] resolves, and [`MACHINE_DIR`] does;
/// `when` names the state of the mount.
fn assert_decoy_unreachable(when: &str)
{
    for path in DECOY_SPELLINGS
    {
        assert_eq!(
            std::fs::metadata(path).map_err(|e| e.kind()).err(),
            Some(std::io::ErrorKind::NotFound),
            "{path} must not resolve {when}: it names the root filesystem's decoy"
        );
    }
    assert!(
        std::fs::metadata(MACHINE_DIR).is_ok_and(|m| m.is_dir()),
        "{MACHINE_DIR} must resolve as a directory {when}"
    );
}

/// Assert `result` failed with `StaleNetworkFileHandle`.
fn assert_stale<T: std::fmt::Debug>(result: std::io::Result<T>, what: &str)
{
    match result
    {
        Err(e) => assert_eq!(
            e.kind(),
            std::io::ErrorKind::StaleNetworkFileHandle,
            "{what} after the forced unmount: want StaleNetworkFileHandle, got {e:?}"
        ),
        Ok(v) => panic!("{what} after the forced unmount succeeded: {v:?}"),
    }
}

/// `UNMOUNT` refusals, none of which unmounts anything: forced and not on
/// `vfsd.deny`, whose badge the request gate finds without the right; of `/`
/// (`UNAUTHORIZED`: the root is never unmounted); of a path no mount is at
/// (`NO_MOUNT`); and with a path length past the bytes the request carries
/// (`NOT_FOUND`).
fn unmount_refusals_phase(caps: &Caps)
{
    assert_ne!(
        caps.vfsd_mount, 0,
        "vfsd_unmount_refusals: no vfsd.mount seed"
    );
    assert_ne!(
        caps.vfsd_deny, 0,
        "vfsd_unmount_refusals: no vfsd.deny seed"
    );
    let expected = std::fs::read(DATA_FILE).expect("read the data file");
    assert_decoy_unreachable("with the data partition mounted");

    for flags in [UNFORCED, FORCED]
    {
        assert_eq!(
            refusal_of(&unmount(caps.vfsd_deny, OWNERS, flags)),
            Some(Refusal::MissingRight),
            "UNMOUNT (flags {flags:#x}) without MOUNT_AUTHORITY"
        );
    }
    let label = unmount(caps.vfsd_mount, "/", FORCED).label;
    assert_eq!(
        label,
        ipc::vfsd_errors::UNAUTHORIZED,
        "UNMOUNT of / must reply UNAUTHORIZED (got {label:#x})"
    );
    for path in ["/svctest-no-mount", "/system/config", "/data", MACHINE_DIR]
    {
        let label = unmount(caps.vfsd_mount, path, FORCED).label;
        assert_eq!(
            label,
            ipc::vfsd_errors::NO_MOUNT,
            "UNMOUNT of {path}, no mount point, must reply NO_MOUNT (got {label:#x})"
        );
    }
    // Two data words of path bytes (16), against a stated length of 28.
    let short = unmount_request(OWNERS.as_bytes(), 28, FORCED);
    let label = call(caps.vfsd_mount, &short, "UNMOUNT (short path)").label;
    assert_eq!(
        label,
        ipc::vfsd_errors::NOT_FOUND,
        "UNMOUNT with path_len past its data must reply NOT_FOUND (got {label:#x})"
    );

    assert_eq!(
        std::fs::read(DATA_FILE).expect("read the data file after the refusals"),
        expected,
        "{DATA_FILE} changed across refused UNMOUNTs"
    );
}

/// With files open on [`OWNERS`], an unforced `UNMOUNT` replies `BUSY`
/// with the open count and keeps the mount; a forced one succeeds, after
/// which sessiond hangs up the session that held owner storage and opens the
/// recovery console in place of a profile that uses it, and
/// every cap the unmount killed then fails in std with
/// `StaleNetworkFileHandle`:
/// an open `File` on the inline and the memory-cap read paths, a `ReadDir`
/// made before, and a relative path through the cwd svctest set to
/// [`OWNERS`].
fn unmount_busy_then_forced_phase(caps: &Caps)
{
    let expected = std::fs::read(DATA_FILE).expect("read the data file");
    let mut small = std::fs::File::open(DATA_FILE).expect("open the data file");
    let mut large = std::fs::File::open(DATA_FILE).expect("open the data file again");
    let mut listing = std::fs::read_dir(OWNERS).expect("read_dir of the mount");
    let copies = derive_copies(
        std::os::seraph::current_dir_cap(),
        "vfsd_unmount_busy_then_forced",
    );

    let reply = unmount(caps.vfsd_mount, OWNERS, UNFORCED);
    assert_eq!(
        reply.label,
        ipc::vfsd_errors::BUSY,
        "UNMOUNT of {OWNERS} with files open must reply BUSY (got {:#x})",
        reply.label
    );
    assert!(
        reply.word(0) >= 2,
        "BUSY must count svctest's two open files (counted {})",
        reply.word(0)
    );
    let mut text = Vec::new();
    small
        .read_to_end(&mut text)
        .expect("read the data file through the open File after BUSY");
    assert_eq!(text, expected, "{DATA_FILE} changed across a BUSY UNMOUNT");
    assert!(
        std::fs::metadata(DATA_FILE_RELATIVE).is_ok_and(|m| m.is_file()),
        "the relative path {DATA_FILE_RELATIVE} no longer resolves after BUSY"
    );

    let owned = super::sessiond::open_owner_session(caps, "vfsd_unmount_busy_then_forced");
    let left = super::session_servers::owner_server_charged(caps, "vfsd_unmount_busy_then_forced");
    let forced_us = super::oom::elapsed_us();
    std::os::seraph::log!("{UNMOUNT_MARK}");
    force_unmount_data(caps);
    assert_unmount_line(caps);
    super::sessiond::assert_recovery_console(caps, "vfsd_unmount_busy_then_forced");
    super::sessiond::assert_hung_up(owned, "vfsd_unmount_busy_then_forced");
    super::session_servers::owner_server_held(
        caps,
        left,
        forced_us,
        "vfsd_unmount_busy_then_forced",
    );
    small.seek(SeekFrom::Start(0)).expect("seek the data file");
    let mut inline = [0u8; 8];
    assert_stale(
        small.read(&mut inline),
        "an inline read of the open data file",
    );
    let mut page = vec![0u8; 4096];
    assert_stale(large.read(&mut page), "a frame read of the open data file");
    assert_stale(
        listing.next().expect("a ReadDir reports its failure"),
        "the next entry of a ReadDir made before",
    );
    assert_stale(
        std::fs::metadata(DATA_FILE_RELATIVE),
        "metadata of a path relative to the cwd",
    );
    assert_stale(
        std::fs::File::create("svctest-unmount-create"),
        "a create relative to the cwd",
    );
    assert_copies_end(&copies, "vfsd_unmount_busy_then_forced");
    drop(small);
    drop(large);
    drop(listing);
    std::os::seraph::log!(
        "vfsd_unmount_busy_then_forced: unmount refused BUSY with {} handles open",
        reply.word(0)
    );
}

/// The names `dir` lists.
fn names(dir: &str) -> Vec<String>
{
    std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read_dir {dir}: {e:?}"))
        .map(|e| {
            e.unwrap_or_else(|e| panic!("an entry of {dir}: {e:?}"))
                .file_name()
                .into_string()
                .expect("UTF-8 name")
        })
        .collect()
}

/// Assert `path` is not found; `why` says why it must not resolve.
fn assert_not_found(path: &str, why: &str)
{
    assert_eq!(
        std::fs::metadata(path).map_err(|e| e.kind()).err(),
        Some(std::io::ErrorKind::NotFound),
        "{path} must be not found: {why}"
    );
}

/// Unmount the data partition from `path`, with nothing open on it.
fn unmount_data(caps: &Caps, path: &str)
{
    let reply = unmount(caps.vfsd_mount, path, UNFORCED);
    assert_eq!(
        reply.label,
        ipc::vfsd_errors::SUCCESS,
        "UNMOUNT of {path} with nothing open must succeed (got {:#x})",
        reply.label
    );
}

/// With [`OWNERS`] unmounted it is vfsd's empty synthetic directory: it
/// resolves as a directory that lists nothing, [`DATA_DIR`] below it is not
/// found, though the root filesystem carries a decoy copy of it, and none of
/// [`DECOY_SPELLINGS`] resolves either, while `/data` still lists `machine`
/// from the root filesystem beside `owners`. A mount of the data partition,
/// though it is free, is refused where no mount may be
/// ([`assert_mounts_refused`]), and it shadows a directory the root filesystem
/// has ([`shadowing_mount`]) and mounts below directories it lacks
/// ([`unbacked_mount`]). With the data partition named for [`OWNERS`] alone
/// ([`data_named_for_data_path`]) the phase ends before those mounts.
fn unmount_falls_through_phase(caps: &Caps)
{
    assert!(
        std::fs::metadata(OWNERS).is_ok_and(|m| m.is_dir()),
        "unmounted {OWNERS} must stay a directory"
    );
    assert_eq!(
        names(OWNERS),
        Vec::<String>::new(),
        "unmounted {OWNERS} must list nothing"
    );
    assert_not_found(DATA_DIR, "the data partition is unmounted");
    assert_decoy_unreachable("with the data partition unmounted");
    let data = names("/data");
    assert!(
        data.iter().any(|n| n == "owners") && data.iter().any(|n| n == "machine"),
        "/data must list owners and machine while {OWNERS} is unmounted (lists {data:?})"
    );

    if data_named_for_data_path()
    {
        std::os::seraph::log!(
            "vfsd_unmount_falls_through: shadow case skipped: storage statement names the data \
             partition for /data/owners"
        );
        return;
    }
    assert_mounts_refused(caps);
    let data_text = shadowing_mount(caps);
    unbacked_mount(caps, &data_text);
    std::os::seraph::log!(
        "vfsd_unmount_falls_through: {SHADOWED_DIR} visible again with {OWNERS} unmounted"
    );
}

/// A mount of the free data partition is refused (`TABLE_FULL`) at `/data`, at
/// and below [`MACHINE_DIR`], and at a path that spells `data`, `owners` or
/// `machine` another way, which the root filesystem's FAT driver would resolve
/// to the same directory; [`MACHINE_DIR`] still resolves.
fn assert_mounts_refused(caps: &Caps)
{
    for path in [
        "/data",
        MACHINE_DIR,
        "/data/machine/log",
        "/data/OWNERS",
        "/data/owners.",
        "/DATA/svctest",
        "/data/Machine",
    ]
    {
        let label = mount_data_label(caps, path);
        assert_eq!(
            label,
            ipc::vfsd_errors::TABLE_FULL,
            "MOUNT of the free data partition at {path} must reply TABLE_FULL (got {label:#x})"
        );
    }
    assert!(
        std::fs::metadata(MACHINE_DIR).is_ok_and(|m| m.is_dir()),
        "{MACHINE_DIR} must resolve after the refused mounts"
    );
}

/// Mounted over [`SHADOWED_DIR`], a directory the root filesystem has, the data
/// partition shadows that directory, in every spelling ([`SHADOWED_SPELLINGS`])
/// and in the listing of the directory above it. The tree around it still
/// resolves, and a name absent there is still not found. The directory's own
/// entries come back through the fall-through once it is unmounted. Returns
/// the text of the data partition's [`DATA_FILE_RELATIVE`].
fn shadowing_mount(caps: &Caps) -> Vec<u8>
{
    let svc = std::fs::read(SHADOWED_FILE).expect("read the shadowed file before the mount");
    mount_data(caps, SHADOWED_DIR);
    let shadowed_test = format!("{SHADOWED_DIR}/{DATA_FILE_RELATIVE}");
    let data_text =
        std::fs::read(&shadowed_test).expect("read the data file through the shadowing mount");
    assert!(
        !data_text.is_empty(),
        "the data partition's {DATA_FILE_RELATIVE} is empty"
    );
    assert_not_found(SHADOWED_FILE, "a mount is over its directory");
    for path in SHADOWED_SPELLINGS
    {
        assert_not_found(
            path,
            "it names the root filesystem's directory under the mount",
        );
    }
    let mut beside = names("/system/config/svcmgr");
    beside.retain(|n| n.eq_ignore_ascii_case("tests") || n == "services");
    beside.sort();
    assert_eq!(
        beside,
        ["services", "tests"],
        "/system/config/svcmgr must list the mount once, beside services"
    );
    assert_not_found(
        "/system/config/svcmgr/svctest-absent",
        "the root filesystem has no such name beside the mount",
    );
    assert!(
        std::fs::metadata("/system/config/svcmgr/services").is_ok_and(|m| m.is_dir()),
        "/system/config/svcmgr/services no longer resolves beside the mount"
    );
    assert!(
        names("/").iter().any(|n| n == "system"),
        "/ does not list system with a mount below it"
    );

    unmount_data(caps, SHADOWED_DIR);
    assert_eq!(
        std::fs::read(SHADOWED_FILE).expect("read the shadowed file after the unmount"),
        svc,
        "{SHADOWED_FILE} differs after the unmount"
    );
    assert_not_found(&shadowed_test, "the data partition is unmounted again");
    data_text
}

/// Mounted at [`UNBACKED_MOUNT`], below directories the root filesystem lacks,
/// the data partition's file reads as `data_text`, those directories hold the
/// mount and nothing else, and they are gone once it is unmounted.
fn unbacked_mount(caps: &Caps, data_text: &[u8])
{
    mount_data(caps, UNBACKED_MOUNT);
    let unbacked_test = format!("{UNBACKED_MOUNT}/{DATA_FILE_RELATIVE}");
    assert!(
        std::fs::read(&unbacked_test).expect("read the data file through the unbacked mount")
            == data_text,
        "{unbacked_test} differs from the file read through {SHADOWED_DIR}"
    );
    assert_eq!(
        names(UNBACKED_PARENT),
        ["data"],
        "{UNBACKED_PARENT}, which the root filesystem lacks, must list the mount alone"
    );
    assert_not_found(
        &format!("{UNBACKED_PARENT}/svctest-absent"),
        "the root filesystem lacks its directory",
    );
    unmount_data(caps, UNBACKED_MOUNT);
    assert_not_found(UNBACKED_PARENT, "nothing is mounted below it");
}

/// [`OWNERS`] with a doubled and a trailing separator: another spelling of the
/// same mount path, for which the storage statement's partition for [`OWNERS`]
/// is mounted too. On the split-data layout the statement names the second
/// disk's partition and the boot disk has no data partition, so a `MOUNT` that
/// looks the spelling itself up finds none.
const OWNERS_RESPELT: &str = "/data//owners/";

/// The data partition mounts at [`OWNERS`] again, asked for as
/// [`OWNERS_RESPELT`]: sessiond opens sessions
/// of a profile that uses owner storage again, its files read as before the
/// unmount, none of [`DECOY_SPELLINGS`] resolves, and svctest's cwd is set to
/// it again.
fn unmount_remount_phase(caps: &Caps)
{
    mount_data(caps, OWNERS_RESPELT);
    super::sessiond::assert_owners_returned(caps, "vfsd_unmount_remount");
    super::session_servers::owner_server_restarts(caps, "vfsd_unmount_remount");
    let text = std::fs::read(DATA_FILE).expect("read the data file after the remount");
    assert!(!text.is_empty(), "{DATA_FILE} is empty after the remount");
    assert_decoy_unreachable("with the data partition mounted again");
    set_cwd_to_owners();
    assert_eq!(
        std::fs::read(DATA_FILE_RELATIVE).expect("read the data file relative to the restored cwd"),
        text,
        "{DATA_FILE_RELATIVE} differs relative to the restored cwd"
    );
}

/// Set svctest's cwd to [`OWNERS`], as its recipe starts it, after a remount.
pub(super) fn set_cwd_to_owners()
{
    std::env::set_current_dir(OWNERS)
        .unwrap_or_else(|e| panic!("set_current_dir({OWNERS}) after the remount: {e:?}"));
}

/// A child maps a page lent of [`DATA_FILE`] read-only and records its
/// bytes; [`OWNERS`] is force-unmounted under it, which revokes the page's caps
/// and ends the driver; the child then reads the page again. An established
/// mapping outlives the revoke of the cap it was made through
/// (docs/capability-model.md § Revocation), so the child must read the same
/// stale bytes and exit 0; a fault would kill it. [`OWNERS`] is mounted
/// again afterwards, each step once sessiond has read the one before
/// ([`await_sessiond_unmount`], [`await_sessiond_mount`]).
fn unmount_stale_mapping_phase(caps: &Caps)
{
    let mut child = Command::new("/system/tests/svctest")
        .arg(STALE_MAP_CHILD_ROLE)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn the stale-map child");
    let mut stdin = child.stdin.take().expect("the child's stdin");
    let mut stdout = std::io::BufReader::new(child.stdout.take().expect("the child's stdout"));
    let mut line = String::new();
    stdout
        .read_line(&mut line)
        .expect("read the child's ready line");
    assert_eq!(
        line.trim(),
        "mapped",
        "the stale-map child did not map its page (its line: {line:?})"
    );

    force_unmount_data(caps);
    stdin
        .write_all(b"go\n")
        .expect("tell the child to read again");
    drop(stdin);
    let status = child.wait().expect("wait for the stale-map child");
    let outcome = match status.code()
    {
        Some(0) => "stale bytes readable",
        Some(3) => "bytes changed",
        _ => "no voluntary exit (fault or kill)",
    };
    std::os::seraph::log!(
        "vfsd_unmount_stale_mapping: read after a forced unmount: {outcome}, status={status}"
    );
    assert!(
        status.success(),
        "the child must read its mapped page's stale bytes after the forced unmount: {outcome} \
         ({status})"
    );

    await_sessiond_unmount(caps, "vfsd_unmount_stale_mapping");
    mount_data(caps, OWNERS);
    set_cwd_to_owners();
    await_sessiond_mount(caps, "vfsd_unmount_stale_mapping");
}

/// Return once sessiond has read the unmount of [`OWNERS`] that svctest made:
/// it answers an open of the operator profile with the recovery console
/// ([`super::sessiond::assert_recovery_console`]). sessiond decides an open
/// of a profile that uses owner storage from the state of the mount its
/// watcher last read on vfsd's notice, which trails vfsd's replies, and counts
/// a loss it reads late as a loss even once the mount is back, hanging up the
/// sessions that hold owner storage then. A phase that mounts [`OWNERS`] again
/// waits for this first, so a session opened after the remount is not hung up
/// by a late read of the unmount.
pub(super) fn await_sessiond_unmount(caps: &Caps, phase: &str)
{
    super::sessiond::assert_recovery_console(caps, phase);
}

/// Return once sessiond has read the mount of [`OWNERS`] that svctest made
/// again after [`await_sessiond_unmount`]: it opens a session of the operator
/// profile ([`super::sessiond::assert_owners_returned`]). A phase that mounts
/// [`OWNERS`] again waits for this before it opens a session of a profile that
/// uses owner storage, or before it ends, so the phases after it find sessiond
/// reading the mount.
pub(super) fn await_sessiond_mount(caps: &Caps, phase: &str)
{
    super::sessiond::assert_owners_returned(caps, phase);
}

/// vfsd restarts the fs driver of a mount below `/` that dies, as long as
/// the mount's restart budget allows, then tears the mount down and keeps its
/// disk.
///
/// [`OWNERS`] is mounted again, which gives it a whole budget, and its
/// driver is found by name (`LIST_PROCESSES`): the one process named
/// `fatfs:/data/owners` not listed before. Each of the unmount and the mount
/// is awaited until sessiond has read it ([`await_sessiond_unmount`],
/// [`await_sessiond_mount`]) before the session below is opened.
/// `RESTART_BURST` times, with a file open on the mount,
/// svctest kills the driver through an attach (`logd_restart::kill`), the
/// first time by a worker thread's exit and then its main thread's, with
/// another code (`thread_exits::end_two`), after which vfsd's line about the
/// death must carry the worker's code, the driver's one exit reason; and
/// vfsd starts another: a new `fatfs:/data/owners` is listed and
/// [`DATA_FILE`] reads again by its path, while it is never not found
/// meanwhile, and the file open on the dead driver fails with
/// `StaleNetworkFileHandle`. A session of the operator profile, opened before
/// the first death, walks into its owner's storage through its view after
/// it ([`super::sessiond::assert_view_reresolved`]). The next death, within
/// the budget's window, finds the budget spent: vfsd tears the mount down without the driver,
/// [`OWNERS`] is its empty synthetic directory again, [`DATA_DIR`] is not
/// found and none of [`DECOY_SPELLINGS`] resolves, sessiond answers an open
/// of a profile that uses owner storage with the `scratch` recovery console,
/// its reply carrying `OPENED_RECOVERY`, and a `MOUNT` at [`OWNERS`], which
/// vfsd refuses until the teardown ends, then succeeds on the same disk,
/// which vfsd still holds, after which sessiond opens the operator profile
/// again. svctest's
/// cwd is set to [`OWNERS`] again.
fn driver_death_phase(caps: &Caps)
{
    let authority = caps.debug_authority;
    assert_ne!(authority, 0, "vfsd_driver_death: no debug authority");
    force_unmount_data(caps);
    await_sessiond_unmount(caps, "vfsd_driver_death");
    let mut seen = data_drivers(authority);
    mount_data(caps, OWNERS);
    let mut driver = new_data_driver(authority, &seen)
        .expect("vfsd_driver_death: LIST_PROCESSES lists no new fatfs after the MOUNT");
    await_sessiond_mount(caps, "vfsd_driver_death");
    let (session, view) = super::sessiond::open_with_view(caps, "vfsd_driver_death");
    super::sessiond::assert_view_reresolved(view, "vfsd_driver_death");
    let mut session = Some(session);
    let first_kill = Instant::now();
    for restart in 1..=restart_budget::RESTART_BURST
    {
        let mut open = std::fs::File::open(DATA_FILE).expect("open the data file");
        seen.push(driver);
        if restart == 1
        {
            end_from_a_worker(authority, driver);
        }
        else
        {
            super::logd_restart::kill(
                authority,
                driver,
                "vfsd_driver_death: the /data/owners fatfs",
            );
        }
        driver = await_restart(caps, &seen, restart);
        if restart == 1
        {
            require_worker_reason(caps.logd_query);
            super::sessiond::assert_view_reresolved(view, "vfsd_driver_death");
            if let Some(session) = session.take()
            {
                session.close("vfsd_driver_death");
            }
            let _ = syscall::cap_delete(view);
        }
        let mut bytes = [0u8; 8];
        assert_stale(
            open.read(&mut bytes),
            "a read of a file open on the dead driver's mount",
        );
    }
    let restarted_in = first_kill.elapsed().as_millis();

    let mut open = std::fs::File::open(DATA_FILE).expect("open the data file");
    seen.push(driver);
    super::logd_restart::kill(
        authority,
        driver,
        "vfsd_driver_death: the /data/owners fatfs",
    );
    let fell_through = await_teardown(caps, &seen, first_kill);
    assert_decoy_unreachable("once vfsd tore the mount down");
    super::sessiond::assert_recovery_console(caps, "vfsd_driver_death");
    remount_data_after_teardown(caps);
    super::sessiond::assert_owners_returned(caps, "vfsd_driver_death");
    let mut bytes = [0u8; 8];
    assert_stale(
        open.read(&mut bytes),
        "a read of a file open on the dead driver's mount",
    );
    drop(open);
    let text = std::fs::read(DATA_FILE).expect("read the data file after the remount");
    assert!(!text.is_empty(), "{DATA_FILE} is empty after the remount");
    set_cwd_to_owners();
    std::os::seraph::log!(
        "vfsd_driver_death: restart budget spent, restarts={} restarted_in={restarted_in} ms \
         fell_through={fell_through} ms",
        restart_budget::RESTART_BURST
    );
}

/// The exit code the first death's worker thread ends the driver with.
const WORKER_EXIT_CODE: u32 = 43;

/// The exit code the first death's main thread exits with after the worker
/// ended the driver.
const MAIN_EXIT_CODE: u32 = 44;

/// End the [`OWNERS`] driver `driver` from a worker thread, with
/// `SYS_ASPACE_EXIT` of [`WORKER_EXIT_CODE`], and then have its main thread
/// exit with [`MAIN_EXIT_CODE`] (`thread_exits::end_two`): the driver's end
/// is the worker's, and the main thread's own end, which posts to its
/// thread's observers, carries the other code.
fn end_from_a_worker(authority: u64, driver: u64)
{
    super::thread_exits::end_two(
        authority,
        driver,
        MAIN_EXIT_CODE,
        WORKER_EXIT_CODE,
        "vfsd_driver_death: the /data/owners fatfs",
    );
}

/// Require vfsd's newest line about a mount's driver's death in logd's history,
/// through `query`, to carry the reason of the worker's end,
/// [`WORKER_EXIT_CODE`]: the driver's one exit reason, which procmgr posts
/// to the relay, and not its main thread's.
fn require_worker_reason(query: u64)
{
    const DIED: &[u8] = b"fs driver died, ";
    let history = super::procmgr::logd_history(query, None);
    let line = history
        .iter()
        .map(|(_, bytes)| bytes)
        .find(|bytes| bytes.windows(DIED.len()).any(|w| w == DIED))
        .expect("vfsd_driver_death: no vfsd line about the driver's death in logd's history");
    let want = format!(
        "exit_reason={:#x}",
        syscall_abi::encode_exit_code(WORKER_EXIT_CODE)
    );
    assert!(
        line.windows(want.len()).any(|w| w == want.as_bytes()),
        "vfsd_driver_death: vfsd logged {:?} for a driver a worker ended with exit code \
         {WORKER_EXIT_CODE}, before its main thread exited with {MAIN_EXIT_CODE}",
        String::from_utf8_lossy(line)
    );
}

/// The badges of the processes `LIST_PROCESSES` lists as the [`OWNERS`]
/// mount's fs driver.
pub(super) fn data_drivers(authority: u64) -> Vec<u64>
{
    let listed = core::cell::RefCell::new(Vec::new());
    let _ = super::crash::find_listed(authority, |badge, name| {
        if name == DATA_DRIVER_NAME
        {
            listed.borrow_mut().push(badge);
        }
        false
    });
    listed.into_inner()
}

/// The badge of a process listed as the [`OWNERS`] mount's fs driver that
/// is not in `seen`.
pub(super) fn new_data_driver(authority: u64, seen: &[u64]) -> Option<u64>
{
    super::crash::find_listed(authority, |badge, name| {
        name == DATA_DRIVER_NAME && !seen.contains(&badge)
    })
    .map(|(badge, _)| badge)
}

/// Wait for vfsd's `restart`-th restart of the [`OWNERS`] driver, whose
/// earlier instances are `seen`, and return the new driver's badge: once a
/// driver not in `seen` is listed and [`DATA_FILE`] reads by its path.
/// Until then [`DATA_FILE`] must not be not found, which would be the mount's
/// teardown. The restart creates the driver from the root filesystem, so the
/// wait lasts as long as the system makes progress ([`Progress`]).
fn await_restart(caps: &Caps, seen: &[u64], restart: u32) -> u64
{
    let mut progress = Progress::new(caps.logd_query);
    loop
    {
        match std::os::seraph::with_call_deadline(progress.deadline(), || std::fs::read(DATA_FILE))
        {
            Ok(text) =>
            {
                assert!(
                    !text.is_empty(),
                    "vfsd_driver_death: {DATA_FILE} is empty after restart {restart}"
                );
                if let Some(driver) = new_data_driver(caps.debug_authority, seen)
                {
                    return driver;
                }
            }
            Err(e) => assert_ne!(
                e.kind(),
                std::io::ErrorKind::NotFound,
                "vfsd_driver_death: {DATA_FILE} was not found during restart {restart}"
            ),
        }
        progress.look();
        if let Some(why) = progress.ended()
        {
            panic!(
                "vfsd_driver_death: restart {restart} of the {OWNERS} driver did not end: {why}"
            );
        }
        std::thread::sleep(DEATH_POLL);
    }
}

/// Wait for vfsd to tear [`OWNERS`] down after a death that finds its
/// restart budget spent, the budget's window having opened at `first_kill`
/// or later: once [`DATA_DIR`] is not found below an [`OWNERS`] that is
/// still a directory, vfsd's empty synthetic one, however long that takes while
/// the system makes progress ([`Progress`]). A new driver listed instead,
/// beside the earlier ones `seen`, is a restart past the budget while the
/// window since `first_kill` has not passed, and a phase that missed its
/// precondition once it has. Returns how long the teardown took, in
/// milliseconds.
fn await_teardown(caps: &Caps, seen: &[u64], first_kill: Instant) -> u128
{
    let start = Instant::now();
    let mut progress = Progress::new(caps.logd_query);
    let deadline = progress.deadline();
    let window = Duration::from_nanos(restart_budget::RESTART_WINDOW_NS);
    let torn_down = || {
        std::os::seraph::with_call_deadline(deadline, || {
            matches!(
                std::fs::metadata(DATA_DIR).map_err(|e| e.kind()),
                Err(std::io::ErrorKind::NotFound)
            ) && std::fs::metadata(OWNERS).is_ok_and(|m| m.is_dir())
        })
    };
    while !torn_down()
    {
        if new_data_driver(caps.debug_authority, seen).is_some()
        {
            // vfsd charged each restart after its kill, so every charge fell
            // within the time since the first kill: inside the window, this
            // restart is past the budget; past it, the window may have
            // refilled, and the phase did not test the budget.
            let since = first_kill.elapsed();
            assert!(
                since >= window,
                "vfsd_driver_death: vfsd restarted the {OWNERS} driver past its budget, {since:?} \
                 after the first kill, within the {window:?} window"
            );
            panic!(
                "vfsd_driver_death: the kills spanned {since:?}, past the budget's {window:?} \
                 window, so the budget was not tested"
            );
        }
        progress.look();
        if let Some(why) = progress.ended()
        {
            panic!(
                "vfsd_driver_death: {DATA_DIR} still resolves after its driver died with the \
                 budget spent: {why}"
            );
        }
        std::thread::sleep(DEATH_POLL);
    }
    start.elapsed().as_millis()
}

/// Mount the data partition at [`OWNERS`] once vfsd has ended the teardown of
/// the mount there: `TABLE_FULL` while the removal is under way, then
/// `SUCCESS`, within [`REMOUNT_WAIT`].
fn remount_data_after_teardown(caps: &Caps)
{
    let msg = ipc::IpcMessage::builder(ipc::vfsd_labels::MOUNT)
        .word(0, ROLE_DATA)
        .word(1, OWNERS.len() as u64)
        .bytes(2, OWNERS.as_bytes())
        .build();
    let ipc_buf = current_ipc_buf();
    let start = Instant::now();
    loop
    {
        // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
        let reply = unsafe { ipc::ipc_call(caps.vfsd_mount, &msg, ipc_buf) }
            .unwrap_or_else(|_| panic!("vfsd_driver_death: MOUNT ipc_call failed"));
        for &cap in reply.caps()
        {
            let _ = syscall::cap_delete(cap);
        }
        if reply.label == ipc::vfsd_errors::SUCCESS
        {
            return;
        }
        assert_eq!(
            reply.label,
            ipc::vfsd_errors::TABLE_FULL,
            "vfsd_driver_death: MOUNT at {OWNERS} after the death must succeed once the teardown \
             ends (got {:#x}; NO_MOUNT: the disk was taken as removed)",
            reply.label
        );
        assert!(
            start.elapsed() < REMOUNT_WAIT,
            "vfsd_driver_death: the teardown of {OWNERS} did not end within {REMOUNT_WAIT:?}"
        );
        std::thread::sleep(DEATH_POLL);
    }
}

/// Run the child mode for `role` if this module owns it.
pub fn reentry_main(role: &str)
{
    if role == STALE_MAP_CHILD_ROLE
    {
        stale_map_child_main();
    }
}

/// The `stale-map-child`: open [`DATA_FILE`], take its first page with
/// `FS_READ_MEMORY`, map it read-only, record its first [`MAPPED_BYTES`] bytes,
/// and print `mapped`; then, once stdin gives a line, read the page again. Exit
/// codes: 0 = the same bytes, 3 = other bytes, 2 = the setup failed. A fault on
/// the read kills it.
fn stale_map_child_main() -> !
{
    let ipc_buf = current_ipc_buf();
    let Some((va, before)) = map_test_page(ipc_buf)
    else
    {
        std::process::exit(2)
    };
    println!("mapped");
    let _ = std::io::stdout().flush();
    let mut go = String::new();
    let _ = std::io::stdin().lock().read_line(&mut go);
    let after = read_mapped(va);
    std::process::exit(if after == before { 0 } else { 3 })
}

/// Map a page lent of the start of [`DATA_FILE`] read-only and return the
/// page's address with its first [`MAPPED_BYTES`] bytes.
fn map_test_page(ipc_buf: *mut u64) -> Option<(u64, [u8; MAPPED_BYTES])>
{
    let mut node = std::os::seraph::root_dir_cap();
    for name in DATA_FILE.split('/').filter(|n| !n.is_empty())
    {
        node = ns_lookup(node, name.as_bytes(), 0xFFFF, ipc_buf).ok()?.0;
    }
    let open = fs_open(node, ipc_buf).ok()?;
    let (page, valid) = fs_read_memory(open, 0, 1, ipc_buf).ok()?;
    if page == 0 || valid < MAPPED_BYTES as u64
    {
        return None;
    }
    let range = std::os::seraph::reserve_pages(1).ok()?;
    // SAFETY: `range` is a fresh page reservation from the per-process arena,
    // owned here: VA no Rust object or IPC page occupies.
    unsafe {
        std::os::seraph::mem_map_funded(
            page,
            startup_info().self_aspace,
            range.va_start(),
            0,
            1,
            syscall::MAP_READ,
        )
    }
    .ok()?;
    // The mapping and its reservation stay for the process's life: the page
    // is read again after the unmount.
    let va = range.va_start();
    Some((va, read_mapped(va)))
}

/// The first [`MAPPED_BYTES`] bytes of the page mapped at `va`.
fn read_mapped(va: u64) -> [u8; MAPPED_BYTES]
{
    let mut bytes = [0u8; MAPPED_BYTES];
    for (i, b) in bytes.iter_mut().enumerate()
    {
        // `va` maps one readable page, and `i` is below MAPPED_BYTES, within
        // it, so the address is in that page.
        let at = (va as *const u8).wrapping_add(i);
        // SAFETY: `at` is in the readable page mapped at `va`.
        *b = unsafe { core::ptr::read_volatile(at) };
    }
    bytes
}
