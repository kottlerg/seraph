// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fixtures/hotplug-check/src/disk.rs

//! The disk mode (`hotplug-check disk`): vfsd's handling of a disk removed
//! and added again behind a PCI Express root port, and of the loss of its
//! root filesystem's driver.
//!
//! `cargo xtask test hotplug` boots the split-data layout with the data disk
//! behind the root port, so vfsd mounts its data partition at `/data/owners`
//! at startup. The fixture finds the root mount's driver by its name
//! (`fatfs:/`, `LIST_PROCESSES`), writes a file under `/data/owners` and keeps it
//! open, and logs [`REMOVE_MARKER`]. The host removes the disk while the
//! mount's driver is idle: the fixture makes no call that reaches it, so
//! only vfsd's watch on the block class can see the loss. The fixture checks
//! that vfsd marks the disk removed (`MOUNT` answers `NO_MOUNT` where it
//! answered `TABLE_FULL`, `/data/owners` taken), that the mount is torn down
//! (its file is not found under `/data/owners`, which vfsd keeps as an empty
//! directory, never served from the root filesystem), and that the open file
//! fails with `StaleNetworkFileHandle`; logs
//! [`READD_MARKER`]; and, once the host has added the disk again, mounts it
//! through a fresh `MOUNT`, which vfsd answers `NO_MOUNT` until devmgr
//! serves the disk and then finds it by querying devmgr first, and reads its
//! file back. Before it adds the disk again, the host adds a copy of it,
//! taken before the boot, behind its second port, at a location the storage
//! statement does not name, and requires vfsd's line that `/data/owners`'s named
//! partition is seen there and not taken: meanwhile `MOUNT` answers
//! `NO_MOUNT`, and a mount before the disk is back fails the case on the
//! host. Once the disk is back at its location, `MOUNT` takes it beside the
//! copy, and the file the fixture wrote, which the copy does not hold, reads
//! back. It logs [`MOUNTED_MARKER`].
//!
//! It then suspends every thread of the root mount's driver by an upcall,
//! through an attach with the debug authority it holds: a lookup at `/` that falls through
//! to the stopped driver ends in an error within vfsd's bound, and a read
//! under `/data/owners` still answers. It logs its verdict and, on a pass, kills
//! the root mount's driver: it points the main thread's instruction pointer
//! at an unmapped address and lets the threads run on. vfsd exits on the
//! loss of its root, and svcmgr shuts the system down; the host checks both.

use std::io::Read;
use std::time::{Duration, Instant};

use ipc::{IpcMessage, procmgr_errors, procmgr_labels, vfsd_errors, vfsd_labels};

use syscall_abi::{
    CAP_INFO_THREAD_UPCALL, FAULT_CLASS_UPCALL, FAULT_REPLY_RESUME, THREAD_REGS_FAULT,
    THREAD_UPCALL_PENDING, UPCALL_ANY_INSTRUCTION,
};

use crate::arch::current::{IP_OFFSET, REGS_SIZE};
use crate::{FAIL_MARKER, PASS_MARKER};

/// Logged once the fixture knows the root mount's driver and holds a file
/// open under `/data/owners`: the host removes the disk behind the port on
/// seeing it. Kept in sync with `xtask/src/commands/test/hotplug.rs`.
const REMOVE_MARKER: &str =
    "HOLDING a file open on /data/owners; READY for the removal of its disk";

/// Logged once vfsd marked the removed disk removed and tore its mount
/// down: the host adds the disk again on seeing it. Kept in sync with
/// `xtask/src/commands/test/hotplug.rs`.
const READD_MARKER: &str = "TORN DOWN /data/owners, its disk removed; READY for the re-added disk";

/// Logged once the fixture mounted `/data/owners` on the re-added disk,
/// beside the copy of it the host added before it. Kept in sync with
/// `xtask/src/commands/test/hotplug.rs`.
const MOUNTED_MARKER: &str = "MOUNTED /data/owners on the re-added disk beside the copy of it";

/// The process name vfsd gives the root mount's driver: `fatfs:` and the
/// mount path.
const ROOT_DRIVER_NAME: &[u8] = b"fatfs:/";

/// `MountRole::Data` (`services/vfsd/docs/vfs-ipc-interface.md` § Label 10).
const ROLE_DATA: u64 = 1;

/// Where the fixture mounts the data partition.
const MOUNT_PATH: &[u8] = b"/data/owners";

/// The file the fixture writes on the data disk and reads back.
const FILE_PATH: &str = "/data/owners/hotplug-check.txt";

/// What [`FILE_PATH`] holds.
const FILE_BYTES: &[u8] = b"hotplug-check: written before the removal\n";

/// A path at `/` that names no mount, so its lookup falls through to the
/// root filesystem's driver.
const FALLTHROUGH_PATH: &str = "/hotplug-check-absent";

/// How long the fixture waits for vfsd to mount the re-added disk: past two
/// hot-adds, the copy's and then the disk's, each with devmgr's poller
/// period, the link wait, and the driver's settle, and the host's wait for
/// vfsd's line on the copy between them.
const DISK_WAIT: Duration = Duration::from_mins(4);

/// How long the fixture waits for vfsd to mark the removed disk removed and
/// tear its mount down: past the poller's period and the attention button's
/// five-second abort window.
const TEARDOWN_WAIT: Duration = Duration::from_mins(1);

/// How long a lookup that falls through to the stopped root driver may take:
/// vfsd's bound on the call (`FALLTHROUGH_TIMEOUT_MS`, 10 s) with room for a
/// loaded host.
const FALLTHROUGH_LIMIT: Duration = Duration::from_secs(30);

/// The interval at which the fixture polls.
const POLL: Duration = Duration::from_millis(200);

/// An address no process maps (the first page), which the root driver's
/// main thread is pointed at.
const UNMAPPED_IP: u64 = 0;

/// How long the root driver's threads may take to be suspended. One in a call
/// is suspended at the call's return.
const SUSPEND_WAIT: Duration = Duration::from_secs(10);

/// Run the disk mode and log its verdict; on a pass, kill the root mount's
/// driver.
pub fn run(info: &std::os::seraph::StartupInfo, ipc_buf: *mut u64)
{
    match check(info, ipc_buf)
    {
        Ok(stopped) =>
        {
            std::os::seraph::log!(
                "{PASS_MARKER}: /data/owners torn down at its disk's removal with its driver idle and \
                 its disk marked removed, its open file stale; mounted again on the re-added \
                 disk through MOUNT beside a copy of it at another location; \
                 with the root driver stopped a lookup at / ended in {:?} after {} ms and /data/owners \
                 answered; killing the root driver",
                stopped.fallthrough,
                stopped.took.as_millis()
            );
            if let Err(why) = kill(&stopped.threads, stopped.suspended)
            {
                std::os::seraph::log!("{FAIL_MARKER}: killing the root driver: {why}");
            }
            release(&stopped.threads);
        }
        Err(why) => std::os::seraph::log!("{FAIL_MARKER}: {why}"),
    }
}

/// The root mount's driver, stopped, and what the fall-through lookup did.
struct Stopped
{
    /// The thread caps the attach returned, the main thread first.
    threads: Vec<u64>,
    /// What keeps the threads from running.
    suspended: Suspended,
    /// The error the fall-through lookup ended in.
    fallthrough: std::io::ErrorKind,
    /// How long it took.
    took: Duration,
}

/// The checks of the module documentation, up to and including the stopped
/// root driver; the stopped driver, or why a check failed.
fn check(info: &std::os::seraph::StartupInfo, ipc_buf: *mut u64) -> Result<Stopped, String>
{
    declare_no_debug(info.procmgr_endpoint, ipc_buf)?;
    let (mount, authority) = bootstrap_seeds(info.creator_endpoint, ipc_buf)
        .ok_or("no vfsd.mount seed and debug authority")?;
    let root = find_named(authority, ROOT_DRIVER_NAME, ipc_buf)?
        .ok_or("LIST_PROCESSES lists no fatfs:/, the root mount's driver")?;

    std::fs::write(FILE_PATH, FILE_BYTES).map_err(|e| format!("writing {FILE_PATH}: {e}"))?;
    read_back("after its write")?;
    // Opened and not read, so the read after the removal starts at offset 0
    // and must reach the driver.
    let mut open =
        std::fs::File::open(FILE_PATH).map_err(|e| format!("opening {FILE_PATH}: {e}"))?;
    std::os::seraph::log!("{REMOVE_MARKER}");

    await_removed(mount, ipc_buf)?;
    match open.read(&mut [0u8; 8])
    {
        Err(e) if e.kind() == std::io::ErrorKind::StaleNetworkFileHandle =>
        {}
        other =>
        {
            return Err(format!(
                "a read of the file open on the removed disk gave {other:?}, not \
                 StaleNetworkFileHandle"
            ));
        }
    }
    drop(open);
    std::os::seraph::log!("{READD_MARKER}");

    mount_when_served(mount, ipc_buf, "the re-added disk")?;
    // The copy was taken before the boot: the file is on the data disk alone.
    read_back("after the re-add beside the copy of its disk")?;
    std::os::seraph::log!("{MOUNTED_MARKER}");
    let _ = syscall::cap_delete(mount);

    let threads = attach(authority, root, ipc_buf)?;
    let checked = Suspended::new(&threads)
        .and_then(|suspended| look_up_stopped().map(|found| (suspended, found)));
    if checked.is_err()
    {
        release(&threads);
    }
    let (suspended, (fallthrough, took)) = checked?;
    Ok(Stopped {
        threads,
        suspended,
        fallthrough,
        took,
    })
}

/// Declare the fixture undebuggable, as every holder of the debug authority
/// does (`procmgr_labels::DECLARE_NO_DEBUG`), before it spawns a thread.
fn declare_no_debug(procmgr: u64, ipc_buf: *mut u64) -> Result<(), String>
{
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe {
        ipc::ipc_call(
            procmgr,
            &IpcMessage::new(procmgr_labels::DECLARE_NO_DEBUG),
            ipc_buf,
        )
    }
    .map_err(|e| format!("DECLARE_NO_DEBUG failed ({e})"))?;
    if reply.label == procmgr_errors::SUCCESS
    {
        Ok(())
    }
    else
    {
        Err(format!("DECLARE_NO_DEBUG refused ({:#x})", reply.label))
    }
}

/// Pull the bootstrap round: slot 0 is the recipe's `seed = vfsd.mount`,
/// slot 1 the debug authority `debug_authority = yes` delivers after it.
fn bootstrap_seeds(creator_ep: u64, ipc_buf: *mut u64) -> Option<(u64, u64)>
{
    if creator_ep == 0
    {
        return None;
    }
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let [mount, authority] =
        unsafe { ipc::bootstrap::request_slots::<2>(creator_ep, ipc_buf) }.ok()?;
    (mount != 0 && authority != 0).then_some((mount, authority))
}

/// Walk `LIST_PROCESSES` for the first live process named `name`; its
/// badge.
fn find_named(authority: u64, name: &[u8], ipc_buf: *mut u64) -> Result<Option<u64>, String>
{
    let mut cursor = None;
    loop
    {
        let request = IpcMessage::builder(procmgr_labels::LIST_PROCESSES)
            .word(0, u64::from(cursor.is_some()))
            .word(1, cursor.unwrap_or(0))
            .build();
        // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
        let reply = unsafe { ipc::ipc_call(authority, &request, ipc_buf) }
            .map_err(|e| format!("LIST_PROCESSES failed ({e})"))?;
        if reply.label != procmgr_errors::SUCCESS
        {
            return Err(format!("LIST_PROCESSES refused ({:#x})", reply.label));
        }
        let words = reply.words();
        let count = usize::try_from(words.first().copied().unwrap_or(0)).unwrap_or(0);
        let mut listed = [0u8; ipc::svcmgr_labels::NAME_MAX];
        for i in 0..count
        {
            let (badge, len) = procmgr_labels::unpack_list_entry(words, i, &mut listed)
                .ok_or("a malformed LIST_PROCESSES entry")?;
            if listed.get(..len) == Some(name)
            {
                return Ok(Some(badge));
            }
            cursor = Some(badge);
        }
        if count < procmgr_labels::LIST_PROCESSES_PAGE
        {
            return Ok(None);
        }
    }
}

/// Send `MOUNT` of the data partition at [`MOUNT_PATH`] on `mount`; the
/// reply's label. A cap the reply carries is deleted.
fn mount_data(mount: u64, ipc_buf: *mut u64) -> Result<u64, String>
{
    let request = IpcMessage::builder(vfsd_labels::MOUNT)
        .word(0, ROLE_DATA)
        .word(1, MOUNT_PATH.len() as u64)
        .bytes(2, MOUNT_PATH)
        .build();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(mount, &request, ipc_buf) }
        .map_err(|e| format!("MOUNT failed ({e})"))?;
    for &cap in reply.caps()
    {
        let _ = syscall::cap_delete(cap);
    }
    Ok(reply.label)
}

/// Mount the data partition at `/data/owners` once devmgr serves the disk that
/// holds it, `what`: `NO_MOUNT` until then, within [`DISK_WAIT`]. Each
/// `MOUNT` has vfsd query devmgr for the disks served since its last query
/// before it looks the role up.
fn mount_when_served(mount: u64, ipc_buf: *mut u64, what: &str) -> Result<(), String>
{
    let start = Instant::now();
    loop
    {
        match mount_data(mount, ipc_buf)?
        {
            vfsd_errors::SUCCESS => return Ok(()),
            vfsd_errors::NO_MOUNT if start.elapsed() < DISK_WAIT => std::thread::sleep(POLL),
            vfsd_errors::NO_MOUNT =>
            {
                return Err(format!(
                    "MOUNT at /data/owners found no data partition within {DISK_WAIT:?} of waiting for \
                     {what}"
                ));
            }
            label =>
            {
                return Err(format!(
                    "MOUNT at /data/owners on {what} answered {label:#x}"
                ));
            }
        }
    }
}

/// Wait for vfsd to mark the removed disk removed and tear its mount down:
/// `MOUNT` at `/data/owners` answers `TABLE_FULL` while the mount stands on a
/// disk vfsd holds as present, and `NO_MOUNT` once vfsd holds the disk
/// removed, with no other disk holding the partition, which reaches no
/// driver; then, once the mount is torn down, [`FILE_PATH`] is not found and
/// `/data/owners` is still a directory: vfsd keeps it as an empty directory
/// and never serves it from the root filesystem (docs/storage.md § GPT
/// Role-GUID Discovery). A lookup of the file before the teardown reaches
/// the mount's driver, after vfsd has seen the disk's loss.
fn await_removed(mount: u64, ipc_buf: *mut u64) -> Result<(), String>
{
    let start = Instant::now();
    let in_time = || {
        if start.elapsed() < TEARDOWN_WAIT
        {
            std::thread::sleep(POLL);
            Ok(())
        }
        else
        {
            Err(format!(
                "the removal was not handled within {TEARDOWN_WAIT:?}"
            ))
        }
    };
    loop
    {
        match mount_data(mount, ipc_buf)?
        {
            vfsd_errors::NO_MOUNT => break,
            vfsd_errors::TABLE_FULL =>
            {
                in_time().map_err(|e| format!("{e}: MOUNT at /data/owners answers TABLE_FULL"))?;
            }
            label =>
            {
                return Err(format!(
                    "MOUNT at /data/owners after the removal answered {label:#x}, not TABLE_FULL or \
                     NO_MOUNT"
                ));
            }
        }
    }
    loop
    {
        match std::fs::metadata(FILE_PATH)
        {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
            _ => in_time().map_err(|e| format!("{e}: {FILE_PATH} still resolves"))?,
        }
    }
    match std::fs::metadata("/data/owners")
    {
        Ok(meta) if meta.is_dir() => Ok(()),
        other => Err(format!(
            "/data/owners after the teardown gave {other:?}, not the empty directory vfsd keeps"
        )),
    }
}

/// Read [`FILE_PATH`] back, `when` naming the step in a failure.
fn read_back(when: &str) -> Result<(), String>
{
    let bytes = std::fs::read(FILE_PATH).map_err(|e| format!("reading {FILE_PATH} {when}: {e}"))?;
    if bytes == FILE_BYTES
    {
        Ok(())
    }
    else
    {
        Err(format!(
            "{FILE_PATH} {when} holds {} other bytes",
            bytes.len()
        ))
    }
}

/// Attach to the process `process` (`ATTACH_PROCESS`); the caps of its
/// threads, the main thread first.
fn attach(authority: u64, process: u64, ipc_buf: *mut u64) -> Result<Vec<u64>, String>
{
    let request = IpcMessage::builder(procmgr_labels::ATTACH_PROCESS)
        .word(0, process)
        .word(1, 0)
        .build();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(authority, &request, ipc_buf) }
        .map_err(|e| format!("ATTACH_PROCESS of the root driver failed ({e})"))?;
    let threads = reply.caps().to_vec();
    if reply.label != procmgr_errors::SUCCESS || threads.is_empty()
    {
        release(&threads);
        return Err(format!(
            "ATTACH_PROCESS of the root driver answered {:#x} with {} thread(s)",
            reply.label,
            threads.len()
        ));
    }
    Ok(threads)
}

/// The threads of the root driver suspended, each in the delivery of an upcall
/// posted to it (`docs/fault-handling.md` § Asynchronous Upcalls), queued on
/// an endpoint of this process's. Dropping it deletes the endpoints, which
/// drops the upcalls, and the threads run on.
struct Suspended
{
    /// The endpoint of the main thread's delivery.
    main: u64,
    /// The endpoint of every other thread's.
    others: u64,
}

impl Suspended
{
    /// Suspend each of `threads`, the main thread first, and wait until the
    /// last is, within [`SUSPEND_WAIT`].
    fn new(threads: &[u64]) -> Result<Self, String>
    {
        let endpoint = || std::os::seraph::create_endpoint().ok_or("creating an upcall endpoint");
        let main = endpoint()?;
        let others = endpoint().inspect_err(|_| release(&[main]))?;
        // Built now, so its drop deletes both whatever fails below.
        let suspended = Self { main, others };
        for (i, &thread) in threads.iter().enumerate()
        {
            let endpoint = if i == 0 { main } else { others };
            syscall::thread_set_fault_handler(thread, endpoint, FAULT_CLASS_UPCALL)
                .map_err(|e| format!("binding a thread's upcall class ({e})"))?;
            syscall::thread_post_upcall(thread, 0, UPCALL_ANY_INSTRUCTION)
                .map_err(|e| format!("posting a thread an upcall ({e})"))?;
        }
        let start = Instant::now();
        while !threads.iter().copied().all(is_suspended)
        {
            if start.elapsed() > SUSPEND_WAIT
            {
                return Err(format!(
                    "a thread of the root driver was not suspended within {SUSPEND_WAIT:?}"
                ));
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        Ok(suspended)
    }
}

impl Drop for Suspended
{
    fn drop(&mut self)
    {
        release(&[self.main, self.others]);
    }
}

/// Whether `thread` is suspended in the delivery of the upcall posted to it,
/// which took the pending upcall.
fn is_suspended(thread: u64) -> bool
{
    let mut word = [0u8; 8];
    syscall::cap_info(thread, CAP_INFO_THREAD_UPCALL)
        .is_ok_and(|flags| flags & THREAD_UPCALL_PENDING == 0)
        && syscall::thread_read_regs(thread, 0, &mut word)
            .is_ok_and(|read| read.held == THREAD_REGS_FAULT)
}

/// With the root driver's threads suspended, look up [`FALLTHROUGH_PATH`],
/// which falls through to it, and read [`FILE_PATH`] under the healthy mount;
/// the error the lookup ended in and how long it took.
fn look_up_stopped() -> Result<(std::io::ErrorKind, Duration), String>
{
    let start = Instant::now();
    let looked_up = std::fs::metadata(FALLTHROUGH_PATH);
    let took = start.elapsed();
    let kind = match looked_up
    {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => e.kind(),
        other =>
        {
            return Err(format!(
                "a lookup of {FALLTHROUGH_PATH} with the root driver stopped gave {other:?}, \
                 not an error of the call"
            ));
        }
    };
    if took > FALLTHROUGH_LIMIT
    {
        return Err(format!(
            "a lookup of {FALLTHROUGH_PATH} with the root driver stopped took {took:?}, past \
             {FALLTHROUGH_LIMIT:?}"
        ));
    }
    read_back("with the root driver stopped")?;
    Ok((kind, took))
}

/// Kill the root driver, its `threads` `suspended`: receive the delivery of its
/// main thread, the first of them, point the thread at [`UNMAPPED_IP`], and
/// let every thread run on, so the main thread takes a fault no handler
/// resolves.
fn kill(threads: &[u64], suspended: Suspended) -> Result<(), String>
{
    let &main = threads.first().ok_or("no main thread")?;
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page. The
    // delivery is queued, so the receive does not wait.
    unsafe { ipc::ipc_recv(suspended.main, ipc_buf) }
        .map_err(|e| format!("receiving its main thread's upcall ({e})"))?;
    let mut regs = [0u8; REGS_SIZE];
    syscall::thread_read_regs(main, 0, &mut regs)
        .map_err(|e| format!("reading its main thread's registers ({e})"))?;
    regs.get_mut(IP_OFFSET..IP_OFFSET + 8)
        .ok_or("the instruction pointer lies outside the register file")?
        .copy_from_slice(&UNMAPPED_IP.to_ne_bytes());
    // SAFETY: the thread is the attached driver's, bound to its address
    // space, so the frame it resumes on touches none of this process's
    // memory; the write only makes it fault.
    unsafe { syscall::thread_write_regs(main, &regs) }
        .map_err(|e| format!("writing its instruction pointer ({e})"))?;
    // SAFETY: as for the receive above.
    unsafe { ipc::ipc_reply(&IpcMessage::new(FAULT_REPLY_RESUME), ipc_buf) }
        .map_err(|e| format!("resuming its main thread ({e})"))?;
    drop(suspended);
    Ok(())
}

/// Delete the caps `caps`.
fn release(caps: &[u64])
{
    for &cap in caps
    {
        let _ = syscall::cap_delete(cap);
    }
}
