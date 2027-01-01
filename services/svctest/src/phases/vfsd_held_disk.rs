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
//! own root, one through a session's root, two roots of a session on directories
//! of the root filesystem, and an `UNMOUNT` of the data partition with a file of
//! it open, which vfsd refuses as it would have done with no phase, the driver the
//! same process and the file whole. The `UNMOUNT` hides the data partition while
//! it waits, so it is sent once the clients that need the partition have long
//! asked for it. A lookup of a mount point, which asks no driver, is answered at
//! once while the others wait, both before their bound has passed and after it.
//! More requests wait on vfsd's service endpoint than it lets into a phase, so one
//! at least is refused `BUSY` and sent again until the phase is over.
//!
//! The other clients of a filesystem driver have an operation each to do in the
//! same phase ([`super::held_clients`]), and crashd's bound on a core, the
//! longest of all, sets how long the disks are held.
//!
//! A thread for each of the two filesystems writes a file without end
//! ([`Writer`]), so each driver has a transfer under way when the disk goes
//! down, and serves nobody else until it is back.
//!
//! devmgr answers `QUERY_DEVICE_PHASE` before, in and after the phase, on the
//! `devmgr.phase` SEND.

use std::io::{Read, Seek, SeekFrom, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ipc::devmgr_labels::{ABORT_STEP, DevicePhase, SLEEP_STEP};
use ipc::{ClassCallError, IpcMessage, devmgr_errors, vfsd_errors};
use namespace_protocol::{NamespaceRights, NsError};

use crate::bootstrap::Caps;
use crate::ipc_util::ns::ns_lookup;
use crate::phases::devmgr_sleep::{Before, await_back, kept, served_before, step, steps};
use crate::phases::held_clients::{Prepared, Sent};
use crate::phases::unmount::{OWNERS, UNFORCED, data_drivers, unmount_request};
use crate::phases::vfsd_sessions::{end, minter_of, open, path_root, path_root_request};
use crate::runner::Phase;

pub(super) const PHASE: &str = "vfsd_held_disk";

/// How long the phase holds the disks once the requests are sent: past the
/// longest bound of a client on its files, crashd's 60 s on a core
/// (docs/limits.md § crashd, `DUMP_BOUND`), which begins once crashd has logged
/// its report, within 2 s (`FAULT_BOUND`).
const HOLD: Duration = Duration::from_secs(65);

/// When, after the requests are sent, vfsd's longest bound on a filesystem
/// driver has passed, 10 s (docs/limits.md § vfsd and namespace,
/// `FALLTHROUGH_TIMEOUT_MS`).
const PAST_BOUND: Duration = Duration::from_secs(12);

/// When, after the requests are sent, the phase's owner is heard again: devmgr
/// ends the phase of an owner it does not hear for 60 s
/// (docs/limits.md § devmgr, `STEP_TIMEOUT_MS`).
const HEARD_AGAIN: Duration = Duration::from_secs(30);

/// When, after the requests are sent, the `UNMOUNT` and the second root are: a
/// session's open, which needs the partition the `UNMOUNT` hides, takes its
/// place at vfsd within milliseconds.
const SENT_LATE: Duration = HEARD_AGAIN;

/// The least time a request must have waited, which began once the others
/// were sent: past every bound.
const WAITED: Duration = Duration::from_secs(64);

/// [`WAITED`] for the requests sent at [`SENT_LATE`], past every bound of
/// vfsd's too.
const WAITED_LATE: Duration = WAITED.saturating_sub(SENT_LATE);

/// How long the lookup that asks no driver may take, at most: half the bound,
/// so one that waited for a held driver's fails.
const UNSTALLED: Duration = Duration::from_secs(5);

/// How long no round of a [`Writer`] ends, for its driver to be held.
const SETTLED: Duration = Duration::from_millis(500);

/// How long the rounds of the [`Writer`]s may go on once devmgr has answered the
/// last step before the sleep, whose block driver takes no request then: past
/// the one under way, on the slowest host. A test wait bound.
const HELD_WITHIN: Duration = Duration::from_secs(30);

/// The bound on devmgr's answer to a query of the phase, which waits for
/// nothing. A test wait bound.
const QUERY_MS: u32 = 5_000;

/// The pause before a request vfsd refused to keep a thread free is made again.
const ASK_AGAIN: Duration = Duration::from_millis(100);

/// The files the writers write, on the root filesystem and on the data
/// partition.
const FILES: [&str; 2] = [
    "/data/machine/svctest_held.bin",
    "/data/owners/svctest/held.bin",
];

/// The directories of the root filesystem a session's roots are asked at, one
/// with the other requests and one at [`SENT_LATE`].
const ROOTS: [&str; 2] = ["/system", "/data/machine"];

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

/// Wait until no round of a writer ends any more, its driver held: why not, when
/// a writer has ended or its rounds go on for [`HELD_WITHIN`]. It panics nowhere,
/// since the serial driver is withdrawn.
fn await_held(writers: &[Writer]) -> Result<(), String>
{
    let rounds = || writers.iter().map(Writer::rounds).collect::<Vec<_>>();
    let start = Instant::now();
    loop
    {
        let before = rounds();
        std::thread::sleep(SETTLED);
        if let Some(writer) = writers.iter().find(|writer| writer.thread.is_finished())
        {
            return Err(format!("the writer of {} ended", writer.path));
        }
        if rounds() == before
        {
            return Ok(());
        }
        if start.elapsed() >= HELD_WITHIN
        {
            return Err(format!("the writers' rounds went on for {HELD_WITHIN:?}"));
        }
    }
}

/// Run `request` on a thread of its own: its result, and how long it took.
pub(super) fn timed<T: Send + 'static>(
    request: impl FnOnce() -> T + Send + 'static,
) -> JoinHandle<Timed<T>>
{
    std::thread::spawn(move || {
        let sent = Instant::now();
        (request(), sent.elapsed())
    })
}

/// The kind of what `NS_LOOKUP` of `name` in `dir` finds, or its refusal. Asked
/// again after a `Held`, as every client does: vfsd gives it for a request that
/// would take its last free thread into the phase, which the clients here can
/// bring it to. It gives none once the phase is over, so this ends.
fn lookup(dir: u64, name: &[u8]) -> Result<u64, u64>
{
    loop
    {
        match ns_lookup(
            dir,
            name,
            u64::from(NamespaceRights::ALL.raw()),
            std::os::seraph::current_ipc_buf(),
        )
        {
            Ok((cap, kind, _)) =>
            {
                let _ = syscall::cap_delete(cap);
                return Ok(kind);
            }
            Err(e) if e == NsError::Held.as_label() => std::thread::sleep(ASK_AGAIN),
            Err(e) => return Err(e),
        }
    }
}

/// What a request on vfsd's service endpoint came to.
struct Asked
{
    /// The reply's label, or why there was none.
    label: Result<u64, i64>,
    /// The reply's first word.
    word: u64,
    /// The first of its caps, 0 for none.
    cap: u64,
    /// How often vfsd refused it first, to keep a thread free.
    refusals: u32,
}

/// Send `request` on `endpoint`, again after each `BUSY` that counts no open file,
/// which vfsd gives as it gives a lookup's `Held`. It panics nowhere, since the
/// disks are held.
fn ask(endpoint: u64, request: &IpcMessage) -> Asked
{
    let mut refusals = 0u32;
    loop
    {
        // SAFETY: current_ipc_buf is this thread's registered IPC buffer page.
        let reply = unsafe { ipc::ipc_call(endpoint, request, std::os::seraph::current_ipc_buf()) };
        let (label, word, cap) = match &reply
        {
            Ok(reply) => (
                Ok(reply.label),
                reply.word(0),
                reply.caps().first().copied().unwrap_or(0),
            ),
            Err(e) => (Err(*e), 0, 0),
        };
        if (label, word) != (Ok(vfsd_errors::BUSY), 0)
        {
            return Asked {
                label,
                word,
                cap,
                refusals,
            };
        }
        refusals = refusals.saturating_add(1);
        std::thread::sleep(ASK_AGAIN);
    }
}

/// What devmgr answers to `QUERY_DEVICE_PHASE` on `send`.
pub(super) fn device_phase(send: u64) -> Result<DevicePhase, ClassCallError>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is this thread's registered IPC buffer page.
    unsafe { ipc::query_device_phase(send, ipc_buf, QUERY_MS) }
}

/// A request's result, and how long it took.
pub(super) type Timed<T> = (T, Duration);

/// What the clients saw of one phase.
struct Seen
{
    /// The statuses of the last step before the sleep and of the abort's.
    steps: (u64, u64),
    /// The statuses of the steps taken only for devmgr to hear the owner.
    heard: [u64; 2],
    /// Whether the faulted service was gone before the requests were sent.
    service_gone: bool,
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
    /// The `UNMOUNT`.
    unmounted: JoinHandle<Timed<Asked>>,
    /// The roots of [`ROOTS`].
    roots: [JoinHandle<Timed<Asked>>; 2],
    /// The operations of the other clients.
    clients: Box<Sent>,
}

/// Open a phase, send each client's request once `writers` are held, those for
/// `roots` on the session minter among them, and abort the phase past the bound.
/// Nothing is asserted meanwhile: the serial driver is withdrawn, and the console
/// would miss it.
///
/// # Errors
/// Why the disks were not held, the phase aborted with no request sent: a step
/// devmgr refused, or writers it did not hold.
fn hold(
    caps: &Caps,
    session_root: u64,
    roots: [Box<IpcMessage>; 2],
    writers: &[Writer],
    clients: Box<Prepared>,
) -> Result<Box<Seen>, String>
{
    let root = std::os::seraph::root_dir_cap();
    let begun = Instant::now();
    let (_, quiet) = steps(caps.devmgr_sleep, SLEEP_STEP, 0);
    let held = if quiet == devmgr_errors::SUCCESS
    {
        await_held(writers)
    }
    else
    {
        Err(format!("a step before the sleep has status {quiet:#x}"))
    };
    if let Err(why) = held
    {
        let (_, ended) = steps(caps.devmgr_sleep, ABORT_STEP, 0);
        return Err(format!("{why}; the abort's status is {ended:#x}"));
    }
    let service_gone = clients.end_service(caps);
    let hear = || step(caps.devmgr_sleep, SLEEP_STEP, 0).0;
    let heard = hear();
    let sent = Instant::now();
    let clients = clients.send();
    let lookups = [root, root, session_root].map(|dir| timed(move || lookup(dir, ROOT_DIR)));
    let (minter, mount_cap) = (caps.vfsd_sessions_test, caps.vfsd_mount);
    let [first, second] = roots;
    let first = timed(move || ask(minter, &first));
    let during = device_phase(caps.devmgr_phase);
    let local = [Duration::from_secs(1), PAST_BOUND].map(|at| {
        std::thread::sleep(at.saturating_sub(sent.elapsed()));
        let asked = Instant::now();
        (lookup(root, MOUNT_POINT), asked.elapsed())
    });
    std::thread::sleep(SENT_LATE.saturating_sub(sent.elapsed()));
    let unmounted = timed(move || {
        let request = unmount_request(OWNERS.as_bytes(), OWNERS.len() as u64, UNFORCED);
        ask(mount_cap, &request)
    });
    let roots = [first, timed(move || ask(minter, &second))];
    let heard = [heard, hear()];
    std::thread::sleep(HOLD.saturating_sub(sent.elapsed()));
    let held = sent.elapsed();
    let (_, ended) = steps(caps.devmgr_sleep, ABORT_STEP, 0);
    let after = device_phase(caps.devmgr_phase);
    Ok(Box::new(Seen {
        steps: (quiet, ended),
        heard,
        service_gone,
        held,
        lasted: begun.elapsed(),
        answers: [during, after],
        local,
        lookups,
        unmounted,
        roots,
        clients,
    }))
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
        assert_eq!(
            self.heard,
            [devmgr_errors::OUT_OF_ORDER; 2],
            "{PHASE}: a step past the last one"
        );
        assert!(
            self.service_gone,
            "{PHASE}: the service that faulted was not gone in time"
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
                took >= WAITED,
                "{PHASE}: a lookup on the {which} root did not wait: {took:?}"
            );
        }
        assert_service_requests(self.unmounted, self.roots);
        self.clients.assert_done(WAITED);
    }
}

/// What the request `what` came to, which must have waited for `least`.
fn answered(what: &str, asked: JoinHandle<Timed<Asked>>, least: Duration) -> Asked
{
    let (asked, took) = asked
        .join()
        .unwrap_or_else(|_| panic!("{PHASE}: the thread of {what} panicked"));
    assert!(took >= least, "{PHASE}: {what} did not wait: {took:?}");
    std::os::seraph::log!(
        "{PHASE}: {what} took {} ms, refused {} times",
        took.as_millis(),
        asked.refusals
    );
    asked
}

/// Assert that the `UNMOUNT` and the roots, on vfsd's service endpoint, were
/// served after the phase, and that vfsd kept a thread of the endpoint out of it.
fn assert_service_requests(
    unmounted: JoinHandle<Timed<Asked>>,
    roots: [JoinHandle<Timed<Asked>>; 2],
)
{
    let unmounted = answered("UNMOUNT", unmounted, WAITED_LATE);
    assert_eq!(
        unmounted.label,
        Ok(vfsd_errors::BUSY),
        "{PHASE}: UNMOUNT with a file open"
    );
    assert!(unmounted.word >= 1, "{PHASE}: UNMOUNT counts no open file");
    let mut refusals = unmounted.refusals;
    for ((path, root), least) in ROOTS.into_iter().zip(roots).zip([WAITED, WAITED_LATE])
    {
        let root = answered(path, root, least);
        assert_eq!(
            root.label,
            Ok(vfsd_errors::SUCCESS),
            "{PHASE}: PATH_ROOT {path}"
        );
        assert_ne!(root.cap, 0, "{PHASE}: PATH_ROOT {path} gave no root");
        let _ = syscall::cap_delete(root.cap);
        refusals = refusals.saturating_add(root.refusals);
    }
    assert!(
        refusals >= 1,
        "{PHASE}: vfsd kept no service thread out of the phase"
    );
}

/// devmgr answers that no phase is open.
fn assert_idle(caps: &Caps)
{
    let idle = device_phase(caps.devmgr_phase)
        .unwrap_or_else(|e| panic!("{PHASE}: no answer before the phase: {e:?}"));
    assert_ne!(idle, DevicePhase::Open, "{PHASE}: a phase is open already");
}

/// Fail the phase for `why`, the phase of the devices aborted, once the drivers
/// `withdrawn` serve again. A writer that failed says first what it was.
fn fail_unheld(withdrawn: &[Before], writers: [Writer; 2], why: &str) -> !
{
    await_back(withdrawn);
    for writer in writers
        .into_iter()
        .filter(|writer| writer.thread.is_finished())
    {
        writer.finish();
    }
    panic!("{PHASE}: the disks were not held: {why}");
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
    let clients = Prepared::new(caps);
    let writers = FILES.map(Writer::start);
    let roots = ROOTS.map(|path| path_root_request(&session, path));

    let seen = match hold(caps, session_root, roots, &writers, clients)
    {
        Ok(seen) => seen,
        Err(why) => fail_unheld(&withdrawn, writers, &why),
    };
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
