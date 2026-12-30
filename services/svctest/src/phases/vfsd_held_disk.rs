// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/vfsd_held_disk.rs

//! vfsd's clients while the device phase of a system sleep holds the disks
//! (docs/power-management.md § What a client sees), with no sleep in it.
//!
//! A filesystem driver whose disk is held answers nothing, and the phase here
//! holds the disks past every bound vfsd puts on such a driver
//! (docs/limits.md § vfsd and namespace). Each of vfsd's clients must see a
//! delay and no failure (services/vfsd/docs/namespace-composition.md
//! § A held disk): two lookups at once in the root filesystem through vfsd's
//! own root, one through a session's root, and an `UNMOUNT` of the data
//! partition with a file of it open, which vfsd refuses as it would have done
//! with no phase, the driver the same process and the file whole. A lookup of a
//! mount point, which asks no driver, is answered at once while the others
//! wait, both before their bound has passed and after it.
//!
//! A thread for each of the two filesystems writes a file without end
//! ([`Writer`]), so each driver has a transfer under way when the disk goes
//! down, and serves nobody else until it is back.
//!
//! devmgr answers `QUERY_DEVICE_PHASE` before, in and after the phase, on a
//! `block` class SEND alone.

use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ipc::devmgr_labels::{ABORT_STEP, DevicePhase, SLEEP_STEP};
use ipc::{ClassCallError, devmgr_errors, vfsd_errors};
use namespace_protocol::NamespaceRights;

use crate::bootstrap::Caps;
use crate::ipc_util::ns::ns_lookup;
use crate::phases::devmgr_sleep::{kept, served_before, steps};
use crate::phases::unmount::{OWNERS, UNFORCED, data_drivers, unmount};
use crate::phases::vfsd_sessions::{end, minter_of, open, path_root};
use crate::runner::Phase;

const PHASE: &str = "vfsd_held_disk";

/// How long the phase holds the disks once the requests are sent: past the
/// longest bound of vfsd on a filesystem driver, 10 s
/// (docs/limits.md § vfsd and namespace, `FALLTHROUGH_TIMEOUT_MS`).
const HOLD: Duration = Duration::from_secs(14);

/// When, after the requests are sent, their bound has passed.
const PAST_BOUND: Duration = Duration::from_secs(12);

/// How long the lookup that asks no driver may take, at most: half the bound,
/// so one that waited for a held driver's fails.
const UNSTALLED: Duration = Duration::from_secs(5);

/// How long no round of a [`Writer`] ends, for its driver to be held.
const SETTLED: Duration = Duration::from_millis(500);

/// The bound on devmgr's answer to a query of the phase, which waits for
/// nothing. A test wait bound.
const QUERY_MS: u32 = 5_000;

/// The files the writers write, on the root filesystem and on the data
/// partition.
const FILES: [&str; 2] = [
    "/data/machine/svctest_held.bin",
    "/data/owners/svctest/held.bin",
];

/// A directory of the root filesystem.
const ROOT_DIR: &[u8] = b"system";

/// The mount point vfsd's root resolves with no driver asked.
const MOUNT_POINT: &[u8] = b"esp";

/// The bytes of a [`Writer`]'s file.
const FILE_BYTES: usize = 4096;

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: held_disk_phase,
    }]
}

/// A thread that writes the whole of one open file and syncs it, again and
/// again, until it is stopped or a round fails. It keeps the failure for
/// [`Writer::finish`]: a panic of its own would end svctest in the phase, with
/// the serial driver withdrawn and nothing to print it.
struct Writer
{
    path: &'static str,
    rounds: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    thread: JoinHandle<std::io::Result<()>>,
}

impl Writer
{
    /// Start on `path`, once it is written for the first time.
    fn start(path: &'static str) -> Self
    {
        let mut file =
            std::fs::File::create(path).unwrap_or_else(|e| panic!("{PHASE}: creating {path}: {e}"));
        Self::write(&mut file, 0).unwrap_or_else(|e| panic!("{PHASE}: writing {path}: {e}"));
        let rounds = Arc::new(AtomicU64::new(1));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = std::thread::spawn({
            let (rounds, stop) = (Arc::clone(&rounds), Arc::clone(&stop));
            move || {
                while !stop.load(Ordering::Acquire)
                {
                    Self::write(&mut file, rounds.load(Ordering::Relaxed))?;
                    rounds.fetch_add(1, Ordering::Release);
                }
                Ok(())
            }
        });
        Self {
            path,
            rounds,
            stop,
            thread,
        }
    }

    /// What round `round` writes.
    fn content(round: u64) -> Vec<u8>
    {
        round
            .to_le_bytes()
            .into_iter()
            .cycle()
            .take(FILE_BYTES)
            .collect()
    }

    fn write(file: &mut std::fs::File, round: u64) -> std::io::Result<()>
    {
        file.seek(SeekFrom::Start(0))?;
        file.write_all(&Self::content(round))?;
        file.sync_all()
    }

    fn rounds(&self) -> u64
    {
        self.rounds.load(Ordering::Acquire)
    }

    /// End the thread, and assert that no round failed and that the file holds
    /// what the last one wrote. Removes the file.
    fn finish(self)
    {
        let path = self.path;
        self.stop.store(true, Ordering::Release);
        self.thread
            .join()
            .unwrap_or_else(|_| panic!("{PHASE}: the writer of {path} panicked"))
            .unwrap_or_else(|e| panic!("{PHASE}: a write of {path} failed: {e}"));
        let last = self.rounds.load(Ordering::Acquire).saturating_sub(1);
        let mut read = Vec::new();
        std::fs::File::open(path)
            .and_then(|mut file| file.read_to_end(&mut read))
            .unwrap_or_else(|e| panic!("{PHASE}: reading {path}: {e}"));
        assert!(
            read == Self::content(last),
            "{PHASE}: {path} does not hold what round {last} wrote"
        );
        std::fs::remove_file(path).unwrap_or_else(|e| panic!("{PHASE}: removing {path}: {e}"));
    }
}

/// Wait until no round of a writer ends any more, its driver held.
fn await_held(writers: &[Writer])
{
    let rounds = || writers.iter().map(Writer::rounds).collect::<Vec<_>>();
    loop
    {
        let before = rounds();
        std::thread::sleep(SETTLED);
        if rounds() == before
        {
            return;
        }
    }
}

/// Run `request` on a thread of its own: its result, and how long it took.
fn timed<T: Send + 'static>(request: impl FnOnce() -> T + Send + 'static) -> JoinHandle<Timed<T>>
{
    std::thread::spawn(move || {
        let sent = Instant::now();
        (request(), sent.elapsed())
    })
}

/// The kind of what `NS_LOOKUP` of `name` in `dir` finds, or its refusal.
fn lookup(dir: u64, name: &[u8]) -> Result<u64, u64>
{
    let (cap, kind, _) = ns_lookup(
        dir,
        name,
        u64::from(NamespaceRights::ALL.raw()),
        std::os::seraph::current_ipc_buf(),
    )?;
    let _ = syscall::cap_delete(cap);
    Ok(kind)
}

/// What devmgr answers to `QUERY_DEVICE_PHASE` on the class SEND `class`.
fn device_phase(class: u64) -> Result<DevicePhase, ClassCallError>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    unsafe { ipc::query_device_phase(class, ipc_buf, QUERY_MS) }
}

/// A request's result, and how long it took.
type Timed<T> = (T, Duration);

/// What the clients saw of one phase.
struct Seen
{
    /// The statuses of the last step before the sleep and of the abort's.
    steps: (u64, u64),
    /// How long the disks were held once the requests were sent.
    held: Duration,
    /// The phase's whole length.
    lasted: Duration,
    /// devmgr's answers in the phase and after it.
    answers: [Result<DevicePhase, ClassCallError>; 2],
    /// The lookups of the mount point before the requests' bound has passed and
    /// after it.
    local: [Timed<Result<u64, u64>>; 2],
    /// The lookups through a held driver.
    lookups: [JoinHandle<Timed<Result<u64, u64>>>; 3],
    /// The `UNMOUNT`'s reply: its label and its count of open files.
    refused: JoinHandle<Timed<(u64, u64)>>,
}

/// Open a phase, send each client's request once `writers` are held, and abort
/// the phase past the bound. Nothing is asserted meanwhile: the serial driver is
/// withdrawn, and the console would miss it.
fn hold(caps: &Caps, session_root: u64, writers: &[Writer]) -> Seen
{
    let root = std::os::seraph::root_dir_cap();
    let begun = Instant::now();
    let (_, quiet) = steps(caps.devmgr_sleep, SLEEP_STEP, 0);
    await_held(writers);
    let sent = Instant::now();
    let lookups = [root, root, session_root].map(|dir| timed(move || lookup(dir, ROOT_DIR)));
    let mount_cap = caps.vfsd_mount;
    let refused = timed(move || {
        let reply = unmount(mount_cap, OWNERS, UNFORCED);
        (reply.label, reply.word(0))
    });
    let during = device_phase(caps.block_class);
    let local = [Duration::from_secs(1), PAST_BOUND].map(|at| {
        std::thread::sleep(at.saturating_sub(sent.elapsed()));
        let asked = Instant::now();
        (lookup(root, MOUNT_POINT), asked.elapsed())
    });
    std::thread::sleep(HOLD.saturating_sub(sent.elapsed()));
    let held = sent.elapsed();
    let (_, ended) = steps(caps.devmgr_sleep, ABORT_STEP, 0);
    let after = device_phase(caps.block_class);
    Seen {
        steps: (quiet, ended),
        held,
        lasted: begun.elapsed(),
        answers: [during, after],
        local,
        lookups,
        refused,
    }
}

impl Seen
{
    /// Assert what devmgr answered, and that no lookup that asks no driver
    /// waited for a held one.
    fn assert_phase(&self)
    {
        assert_eq!(
            self.steps,
            (devmgr_errors::SUCCESS, devmgr_errors::SUCCESS),
            "{PHASE}: the last step before the sleep and the abort"
        );
        let [during, after] = &self.answers;
        assert_eq!(
            *during,
            Ok(DevicePhase::Open),
            "{PHASE}: the answer in the phase"
        );
        match *after
        {
            Ok(DevicePhase::Ended { ago_ms }) => assert!(
                u128::from(ago_ms) <= self.lasted.as_millis(),
                "{PHASE}: the phase ended {ago_ms} ms ago, before it began"
            ),
            other => panic!("{PHASE}: the answer after the phase: {other:?}"),
        }
        for (found, took) in &self.local
        {
            assert_eq!(
                *found,
                Ok(1),
                "{PHASE}: the mount point, asked in the phase"
            );
            assert!(
                *took < UNSTALLED,
                "{PHASE}: a lookup that asks no driver took {took:?}"
            );
        }
    }

    /// Assert that each request a held driver serves waited past its bound and
    /// was then served.
    fn assert_served(self)
    {
        for (which, lookup) in ["root", "root", "session"].into_iter().zip(self.lookups)
        {
            let (found, took) = lookup
                .join()
                .unwrap_or_else(|_| panic!("{PHASE}: a lookup's thread panicked"));
            assert_eq!(
                found,
                Ok(1),
                "{PHASE}: a lookup on the {which} root, after {took:?}"
            );
            assert!(
                took >= PAST_BOUND,
                "{PHASE}: a lookup on the {which} root did not wait: {took:?}"
            );
        }
        let ((label, open_files), took) = self
            .refused
            .join()
            .unwrap_or_else(|_| panic!("{PHASE}: the unmount's thread panicked"));
        assert_eq!(
            label,
            vfsd_errors::BUSY,
            "{PHASE}: UNMOUNT with a file open, after {took:?}"
        );
        assert!(open_files >= 1, "{PHASE}: UNMOUNT counts no open file");
        assert!(
            took >= PAST_BOUND,
            "{PHASE}: UNMOUNT did not wait: {took:?}"
        );
    }
}

/// devmgr refuses the query on another class than `block`, and answers that no
/// phase is open.
fn assert_idle(caps: &Caps)
{
    assert_eq!(
        device_phase(caps.serial_class),
        Err(ClassCallError::Refused(devmgr_errors::INVALID_REQUEST)),
        "{PHASE}: the phase asked on another class than block"
    );
    let idle = device_phase(caps.block_class)
        .unwrap_or_else(|e| panic!("{PHASE}: no answer before the phase: {e:?}"));
    assert_ne!(idle, DevicePhase::Open, "{PHASE}: a phase is open already");
}

/// See the module documentation.
fn held_disk_phase(caps: &Caps)
{
    assert_idle(caps);
    let minter = minter_of(caps, PHASE);
    let session = open(minter, PHASE);
    let all = NamespaceRights::ALL.raw();
    let session_root = path_root(minter, &session, "/", all, vfsd_errors::SUCCESS)
        .unwrap_or_else(|| panic!("{PHASE}: no session root"));
    let withdrawn = served_before(caps);
    let drivers = data_drivers(caps.debug_authority);
    assert_eq!(drivers.len(), 1, "{PHASE}: drivers of {OWNERS}");
    let writers = FILES.map(Writer::start);

    let seen = hold(caps, session_root, &writers);
    for before in &withdrawn
    {
        let _ = kept(before);
    }
    let held = seen.held;
    seen.assert_phase();
    seen.assert_served();
    for writer in writers
    {
        writer.finish();
    }
    assert_eq!(
        data_drivers(caps.debug_authority),
        drivers,
        "{PHASE}: the driver of {OWNERS} is another process"
    );
    end(minter, &session, PHASE);
    let _ = syscall::cap_delete(session_root);
    std::os::seraph::log!("{PHASE}: held for {} ms", held.as_millis());
}
