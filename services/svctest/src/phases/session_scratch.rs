// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/session_scratch.rs

//! A session's in-memory trees, a step of the `sessiond_operator` phase
//! (services/viewd/docs/tmpfs.md): `/temp`, `/runtime` and the leader's
//! `/scratch`, which every session's view holds, and the owner storage of a
//! profile with `persist = none`, which its view keeps in memory.
//!
//! A socket and a FIFO bound in a session's `/runtime` die with their nodes
//! ([`rendezvous_removed`]) and with the session ([`rendezvous_end`]).
//!
//! The leader fixture, as the session's leader, acts on them through
//! `std::fs` on its own namespace root, its session's view
//! (services/fixtures/leader/README.md § Behaviour); svctest holds the view's
//! root through `HOLD_ROOTS` and walks it to each tree's root.

use std::time::{Duration, Instant};

use svctest_fixtures::apps::{LEADER_APP, LEADER_ENTRY};

use super::fs_lent_pages::{IMAGE_BYTES, image_read_fits_its_max};
use super::progress::Progress;
use super::sessiond::{POLL, Session, answers, hold_roots, serves_a_directory};
use super::unmount::{assert_copies_end, derive_many};
use crate::ipc_util::fs::{
    dead_open_refuses_stat, fs_close, fs_create, fs_open, fs_remove, fs_write_inline,
    opens_append_and_stat, second_open_cap_refused,
};
use crate::ipc_util::ns::{ns_lookup, ns_readdir, ns_stat};

/// The services layer's profile whose sessions keep their owner's storage in
/// memory (`rootfs/system/config/sessiond/tests/scratch.profile`).
const IN_MEMORY_PROFILE: &[u8] = b"scratch";

/// The trees of the session's view held in memory, in the order its root
/// lists them.
const TREES: [&[u8]; 3] = [b"temp", b"runtime", b"scratch"];

/// How long [`spawn_parked`] waits for its thread to park in a syscall the
/// thread runs straight to: one step. A test wait bound.
const PARK_WAIT: Duration = Duration::from_secs(30);

/// The step: [`trees_apart`], then [`rendezvous_removed`], then
/// [`rendezvous_end`], then [`owner_in_memory`].
pub(super) fn scratch_trees(operator: u64, phase: &str)
{
    trees_apart(operator, phase);
    rendezvous_removed(operator, phase);
    rendezvous_end(operator, phase);
    owner_in_memory(operator, phase);
}

/// Run `line` on the leader of `session` and read the line it prints.
fn run(session: &mut Session, line: &str, printed: &str, phase: &str)
{
    session.send(line, phase);
    session.expect(printed, phase);
}

/// Check that the server of the view's writable trees, of whose roots `tree` is
/// one, and the server of its app trees each refuse an `FS_OPEN` that carries a
/// second capability, and what each answers to an open's `NS_STAT` and to an
/// image's read.
fn servers_answer_opens(view: u64, tree: u64, phase: &str)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let rights = u64::from(namespace_protocol::NamespaceRights::ALL.raw());
    let (apps, _, _) = crate::ipc_util::ns::ns_lookup(view, b"apps", rights, ipc_buf)
        .unwrap_or_else(|e| panic!("{phase}: NS_LOOKUP of apps on the view replied {e:#x}"));
    // `/apps` is the view's own directory; each app's tree under it is the app
    // server's.
    let (app, _, _) = crate::ipc_util::ns::ns_lookup(apps, LEADER_APP.as_bytes(), rights, ipc_buf)
        .unwrap_or_else(|e| panic!("{phase}: NS_LOOKUP of apps/{LEADER_APP} replied {e:#x}"));
    second_open_cap_refused(tree, "the view's tree server", phase, ipc_buf);
    second_open_cap_refused(app, "the view's app server", phase, ipc_buf);
    app_open_stats(app, phase, ipc_buf);
    image_reads_fit_their_max(tree, app, phase, ipc_buf);
    for cap in [apps, app]
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// Check `NS_STAT` on an open of the first file the app tree `app` lists: what
/// it answers on the file's node, and `NotFound` once the open is closed.
fn app_open_stats(app: u64, phase: &str, ipc_buf: *mut u64)
{
    let file = namespace_protocol::NodeKind::File as u64;
    let name = (0..)
        .map_while(|at| ns_readdir(app, at, ipc_buf).expect("NS_READDIR on an app tree"))
        .find_map(|(kind, name)| (kind == file).then_some(name))
        .unwrap_or_else(|| panic!("{phase}: the app tree lists no file"));
    let rights = u64::from(namespace_protocol::NamespaceRights::ALL.raw());
    let (node, _, size) = ns_lookup(app, &name, rights, ipc_buf)
        .unwrap_or_else(|e| panic!("{phase}: NS_LOOKUP of an app's file replied {e:#x}"));
    let open = fs_open(node, ipc_buf)
        .unwrap_or_else(|e| panic!("{phase}: FS_OPEN of an app's file replied {e:#x}"));
    let stat = ns_stat(open, ipc_buf);
    assert_eq!(
        stat,
        ns_stat(node, ipc_buf),
        "{phase}: an app file's NS_STAT"
    );
    assert!(
        stat.is_ok_and(|(len, _, kind)| len == size && kind == file),
        "{phase}: NS_STAT on an open of an app's file of {size} bytes replied {stat:?}"
    );
    assert_eq!(fs_close(open, ipc_buf), ipc::fs_errors::SUCCESS);
    dead_open_refuses_stat(open, "the view's app server", phase, ipc_buf);
    for cap in [open, node]
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// A read of an image at the max procmgr sets for it
/// ([`image_read_fits_its_max`]), of a file written in the tmpfs tree `tree`
/// and of the executable of the app whose tree `app` is.
fn image_reads_fit_their_max(tree: u64, app: u64, phase: &str, ipc_buf: *mut u64)
{
    let name = b"image.bin";
    let chunk = [0x5Au8; 256];
    let (file, _) = fs_create(tree, name, ipc_buf)
        .unwrap_or_else(|e| panic!("{phase}: FS_CREATE in a tmpfs tree replied {e:#x}"));
    for at in (0..IMAGE_BYTES).step_by(chunk.len())
    {
        assert_eq!(
            fs_write_inline(file, at as u64, &chunk, ipc_buf),
            Ok(chunk.len() as u64),
            "{phase}: a write of a tmpfs file at {at}"
        );
    }
    image_read_fits_its_max(file, "a tmpfs tree", ipc_buf);
    fs_remove(tree, name, ipc_buf)
        .unwrap_or_else(|e| panic!("{phase}: FS_REMOVE in a tmpfs tree replied {e:#x}"));

    let rights = u64::from(namespace_protocol::NamespaceRights::ALL.raw());
    let (bin, _, _) = ns_lookup(app, b"bin", rights, ipc_buf)
        .unwrap_or_else(|e| panic!("{phase}: NS_LOOKUP of an app's bin replied {e:#x}"));
    let (program, _, _) = ns_lookup(bin, LEADER_ENTRY.as_bytes(), rights, ipc_buf)
        .unwrap_or_else(|e| panic!("{phase}: NS_LOOKUP of an app's program replied {e:#x}"));
    image_read_fits_its_max(program, "an app tree", ipc_buf);
    for cap in [file, bin, program]
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// A session of the operator profile, whose owner storage is on disk:
///
/// - its leader writes a file in `/temp` and reads it back, writes one in
///   `/scratch` and one in `/runtime`, and each tree lists its own file
///   alone, so no tree is another's directory; the `/temp` file removed
///   reads as missing;
/// - the server of these trees, and the one of the view's app trees, each
///   refuse an `FS_OPEN` that carries a second capability, and each answers
///   `NS_STAT` on an open and serves a file of several pages at the max
///   procmgr sets for the read of an image;
/// - two opens and two `File`s of one file in `/temp` append in turn and see
///   each other's changes, as on fatfs;
/// - the root of each tree, walked to from the view's root, serves a
///   directory while the session runs, and none answers once the session
///   has ended: sessiond revoked the original of the view service's tmpfs
///   endpoint, on which every capability of the trees is minted.
fn trees_apart(operator: u64, phase: &str)
{
    let mut session = Session::open(operator, phase);
    let [root, owner_root, view, resolver] = hold_roots(operator, session.key, phase);
    for cap in [root, owner_root, resolver]
    {
        let _ = syscall::cap_delete(cap);
    }
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let rights = u64::from(namespace_protocol::NamespaceRights::ALL.raw());
    let roots = TREES.map(|tree| {
        let (cap, kind, _) = crate::ipc_util::ns::ns_lookup(view, tree, rights, ipc_buf)
            .unwrap_or_else(|e| {
                panic!(
                    "{phase}: NS_LOOKUP of {} on the view replied {e:#x}",
                    String::from_utf8_lossy(tree)
                )
            });
        assert_eq!(
            kind,
            1,
            "{phase}: {} on the view is no directory",
            String::from_utf8_lossy(tree)
        );
        cap
    });
    servers_answer_opens(view, roots[0], phase);
    opens_append_and_stat(roots[0], "the view's tree server", phase, ipc_buf);
    super::fs_std::files_of_one_file_in(roots[0], phase);
    let _ = syscall::cap_delete(view);
    run(
        &mut session,
        "write /temp/notes temp-bytes",
        "wrote /temp/notes\n",
        phase,
    );
    run(
        &mut session,
        "read /temp/notes",
        "read /temp/notes temp-bytes\n",
        phase,
    );
    run(
        &mut session,
        "write /scratch/work scratch-bytes",
        "wrote /scratch/work\n",
        phase,
    );
    run(
        &mut session,
        "write /runtime/meet runtime-bytes",
        "wrote /runtime/meet\n",
        phase,
    );
    run(&mut session, "ls /temp", "ls /temp: notes\n", phase);
    run(&mut session, "ls /scratch", "ls /scratch: work\n", phase);
    run(&mut session, "ls /runtime", "ls /runtime: meet\n", phase);
    run(
        &mut session,
        "read /scratch/work",
        "read /scratch/work scratch-bytes\n",
        phase,
    );
    run(
        &mut session,
        "rm /temp/notes",
        "removed /temp/notes\n",
        phase,
    );
    run(
        &mut session,
        "read /temp/notes",
        "read /temp/notes missing\n",
        phase,
    );
    for (tree, &cap) in TREES.iter().zip(&roots)
    {
        assert!(
            serves_a_directory(cap),
            "{phase}: the root of {} does not serve a directory while its session runs",
            String::from_utf8_lossy(tree)
        );
    }
    session.close(phase);
    // sessiond ends the session once procmgr has posted its leader's end.
    Progress::start()
        .until_none(POLL, || count(roots.iter().filter(|&&cap| answers(cap))))
        .unwrap_or_else(|why| {
            panic!("{phase}: a root of the ended session's in-memory trees still answers; {why}")
        });
    for cap in roots
    {
        let _ = syscall::cap_delete(cap);
    }
}

/// One request of the filesystem protocol on `cap`, with `name` as its
/// bytes when it is not empty, which `what` asserts replies `SUCCESS`: the
/// reply's first `N` caps and its word 0.
fn fs_caps<const N: usize>(
    cap: u64,
    label: u64,
    name: &[u8],
    what: &str,
    phase: &str,
) -> ([u64; N], u64)
{
    let msg = if name.is_empty()
    {
        ipc::IpcMessage::new(label)
    }
    else
    {
        ipc::IpcMessage::builder(label | ((name.len() as u64) << 16))
            .bytes(0, name)
            .build()
    };
    // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
    let reply = unsafe { ipc::ipc_call(cap, &msg, std::os::seraph::current_ipc_buf()) }
        .unwrap_or_else(|e| panic!("{phase}: {what} call failed, {e}"));
    assert_eq!(
        reply.label,
        ipc::fs_errors::SUCCESS,
        "{phase}: {what} did not reply SUCCESS"
    );
    let caps = reply.caps();
    let held = core::array::from_fn(|i| {
        *caps
            .get(i)
            .unwrap_or_else(|| panic!("{phase}: {what} reply carries no cap {i}"))
    });
    (held, reply.word(0))
}

/// How many `caps` gives, as the count a wait takes.
fn count<T>(caps: impl Iterator<Item = T>) -> u64
{
    u64::try_from(caps.count()).unwrap_or(u64::MAX)
}

/// Whether `cap` is refused `InvalidCapability` by a rights query, the
/// probe `SYS_CAP_INFO` answers for a slot that holds nothing.
fn is_gone(cap: u64) -> bool
{
    syscall::cap_info(cap, syscall::CAP_INFO_TAG_RIGHTS)
        == Err(syscall_abi::SyscallError::InvalidCapability as i64)
}

/// A thread running `body`, whose thread cap it publishes first, and the
/// handle to join; returns once the thread is parked in syscall `nr` with
/// first argument `arg0`, within [`PARK_WAIT`].
fn spawn_parked<T: Send + 'static>(
    nr: u64,
    arg0: u64,
    what: &str,
    phase: &str,
    body: impl FnOnce() -> T + Send + 'static,
) -> std::thread::JoinHandle<T>
{
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = std::thread::spawn(move || {
        tx.send(std::os::seraph::thread::current_thread_cap())
            .expect("publishing the thread's cap");
        body()
    });
    let thread = rx.recv().expect("the thread's cap");
    let start = Instant::now();
    while !crate::thread_util::parked_in_syscall(thread, nr, arg0)
    {
        assert!(
            !handle.is_finished(),
            "{phase}: {what} returned before the session ended"
        );
        assert!(
            start.elapsed() < PARK_WAIT,
            "{phase}: {what} was never parked in its syscall"
        );
        std::thread::sleep(POLL);
    }
    handle
}

/// The caps svctest holds on a socket and a FIFO it made in a session's
/// `/runtime`.
struct Rendezvous
{
    /// The socket's node cap.
    socket: u64,
    /// The FIFO's node cap.
    fifo: u64,
    /// The socket's send cap (`FS_CONNECT`) and receive cap (`FS_BIND`),
    /// then the read end's ring, wait and notify caps and the write end's.
    held: [(&'static str, u64); 8],
    /// The ring's capacity, as `FS_OPEN_FIFO_READ` replied it.
    capacity: u64,
}

impl Rendezvous
{
    /// A socket and a FIFO made on `runtime`, connected to and opened at
    /// both ends.
    fn make(runtime: u64, phase: &str) -> Self
    {
        use ipc::fs_labels::{
            FS_BIND, FS_CONNECT, FS_MKFIFO, FS_OPEN_FIFO_READ, FS_OPEN_FIFO_WRITE,
        };
        let ([socket, receive], _) = fs_caps(runtime, FS_BIND, b"meet-socket", "FS_BIND", phase);
        let ([send], _) = fs_caps(socket, FS_CONNECT, b"", "FS_CONNECT", phase);
        let ([fifo], _) = fs_caps(runtime, FS_MKFIFO, b"meet-fifo", "FS_MKFIFO", phase);
        let ([ring, wait, notify], capacity) =
            fs_caps(fifo, FS_OPEN_FIFO_READ, b"", "FS_OPEN_FIFO_READ", phase);
        let ([w_ring, w_wait, w_notify], _) =
            fs_caps(fifo, FS_OPEN_FIFO_WRITE, b"", "FS_OPEN_FIFO_WRITE", phase);
        Self {
            socket,
            fifo,
            held: [
                ("the socket's send cap", send),
                ("the socket's receive cap", receive),
                ("the read end's ring cap", ring),
                ("the read end's wait cap", wait),
                ("the read end's notify cap", notify),
                ("the write end's ring cap", w_ring),
                ("the write end's wait cap", w_wait),
                ("the write end's notify cap", w_notify),
            ],
            capacity,
        }
    }

    const fn send(&self) -> u64
    {
        self.held[0].1
    }

    const fn read_ring(&self) -> u64
    {
        self.held[2].1
    }

    const fn read_wait(&self) -> u64
    {
        self.held[3].1
    }

    /// Wait until every held cap is refused `InvalidCapability`, each one that
    /// goes a step of the wait ([`Progress`]). At the session's end the ring caps die at the view
    /// service's death, when memmgr revokes them, the others at the session's
    /// revoke; at the removal of the nodes the view service's reaper ends all.
    fn await_gone(&self, phase: &str)
    {
        let alive = || self.held.iter().filter(|&&(_, cap)| !is_gone(cap));
        Progress::start()
            .until_none(POLL, || count(alive()))
            .unwrap_or_else(|why| {
                let names: Vec<&str> = alive().map(|&(name, _)| name).collect();
                panic!("{phase}: after their end, still held: {names:?}; {why}")
            });
    }

    /// Delete every cap held.
    fn delete(self)
    {
        for (_, cap) in self.held
        {
            let _ = syscall::cap_delete(cap);
        }
        for cap in [self.socket, self.fifo]
        {
            let _ = syscall::cap_delete(cap);
        }
    }
}

/// A ring page mapped into svctest's address space.
struct RingMapping
{
    range: std::os::seraph::ReservedRange,
    va: u64,
}

impl RingMapping
{
    /// Map `ring`, writable, at a page reserved for it.
    fn map(ring: u64, phase: &str) -> Self
    {
        let range = std::os::seraph::reserve_pages(1)
            .unwrap_or_else(|_| panic!("{phase}: no VA for the read end's ring"));
        let va = range.va_start();
        // SAFETY: `va` is a page reserved here that maps nothing else; no
        // Rust object or IPC buffer lies in it.
        unsafe {
            syscall::mem_map(
                ring,
                std::os::seraph::startup_info().self_aspace,
                va,
                0,
                1,
                syscall_abi::MAP_WRITABLE,
            )
        }
        .unwrap_or_else(|e| panic!("{phase}: the read end's ring was not mapped, {e}"));
        Self { range, va }
    }

    /// The capacity the ring's header holds.
    fn capacity(&self) -> u64
    {
        // SAFETY: `va` maps the ring page until `Self::unmap`, aligned for
        // the header, whose fields are atomics, so a shared reference admits
        // the ends' concurrent stores.
        let header = unsafe { &*(self.va as *const shmem::SpscHeader) };
        u64::from(header.capacity.load(std::sync::atomic::Ordering::Acquire))
    }

    /// Unmap the ring and give its page back.
    fn unmap(self)
    {
        // SAFETY: the mapping of `va` is this one's, and no reference into
        // it outlives `Self::capacity`.
        let _ =
            unsafe { syscall::mem_unmap(std::os::seraph::startup_info().self_aspace, self.va, 1) };
        std::os::seraph::unreserve_pages(self.range);
    }
}

/// Whether `ring` maps again, at a page reserved for the attempt.
fn maps_again(ring: u64, phase: &str) -> bool
{
    let again = std::os::seraph::reserve_pages(1)
        .unwrap_or_else(|_| panic!("{phase}: no VA for the second map of the ring"));
    // SAFETY: the page is reserved here and holds nothing else.
    let mapped = unsafe {
        syscall::mem_map(
            ring,
            std::os::seraph::startup_info().self_aspace,
            again.va_start(),
            0,
            1,
            syscall_abi::MAP_WRITABLE,
        )
    };
    if mapped.is_ok()
    {
        // SAFETY: the mapping just made is this function's.
        let _ = unsafe {
            syscall::mem_unmap(
                std::os::seraph::startup_info().self_aspace,
                again.va_start(),
                1,
            )
        };
    }
    std::os::seraph::unreserve_pages(again);
    mapped.is_ok()
}

/// The root of `/runtime` of the session `key` names, walked to from its
/// view, every other root `HOLD_ROOTS` hands over deleted.
fn runtime_root(operator: u64, key: u64, phase: &str) -> u64
{
    let [root, owner_root, view, resolver] = hold_roots(operator, key, phase);
    for cap in [root, owner_root, resolver]
    {
        let _ = syscall::cap_delete(cap);
    }
    let rights = u64::from(namespace_protocol::NamespaceRights::ALL.raw());
    let looked = crate::ipc_util::ns::ns_lookup(
        view,
        b"runtime",
        rights,
        std::os::seraph::current_ipc_buf(),
    );
    let _ = syscall::cap_delete(view);
    let (runtime, kind, _) = looked
        .unwrap_or_else(|e| panic!("{phase}: NS_LOOKUP of runtime on the view replied {e:#x}"));
    assert_eq!(kind, 1, "{phase}: runtime on the view is no directory");
    runtime
}

/// Copies [`rendezvous_removed`] derives from each cap it was handed: past what
/// one `SYS_CAP_REVOKE` covers.
const RENDEZVOUS_COPIES: usize = 600;

/// `FS_REMOVE` of a socket and of a FIFO in a session's `/runtime`, from each of
/// whose send, receive, ring, wait and notify caps svctest derived more copies
/// than one call of a revoke covers, ends every cap handed out and every copy,
/// while the session and its view service run on: names removed, both are made
/// again and served.
fn rendezvous_removed(operator: u64, phase: &str)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let session = Session::open(operator, phase);
    let runtime = runtime_root(operator, session.key, phase);
    let made = Rendezvous::make(runtime, phase);
    let copies: Vec<u64> = made
        .held
        .iter()
        .flat_map(|&(name, cap)| {
            let rights = syscall::cap_info(cap, syscall::CAP_INFO_TAG_RIGHTS)
                .unwrap_or_else(|e| panic!("{phase}: the rights of {name}, {e}"));
            derive_many(cap, rights & 0xFFFF_FFFF, RENDEZVOUS_COPIES, phase)
        })
        .collect();
    for name in [b"meet-socket".as_slice(), b"meet-fifo"]
    {
        crate::ipc_util::fs::fs_remove(runtime, name, ipc_buf)
            .unwrap_or_else(|e| panic!("{phase}: FS_REMOVE of a rendezvous node replied {e:#x}"));
    }
    made.await_gone(phase);
    assert_copies_end(&copies, phase);
    made.delete();
    let again = Rendezvous::make(runtime, phase);
    again.delete();
    let _ = syscall::cap_delete(runtime);
    session.close(phase);
}

/// A socket and a FIFO svctest makes in a session's `/runtime` end with the
/// session, from outside the session's tree:
///
/// - the socket's endpoint and the FIFO's two notifications are created
///   beneath the view service's copy of the tmpfs endpoint, so the revoke at
///   the session's end ends every cap handed out on them, and memmgr revokes
///   the FIFO's ring page at the view service's death: every held cap (the
///   socket's send and receive, both ends' ring, wait and notify) is refused
///   `InvalidCapability` once the session has ended;
/// - a call on the socket's send cap, which no receiver takes, and a wait on
///   the read end's data notification, both parked when the session ends,
///   return `NoReceiver` and `Interrupted` (docs/ipc-design.md,
///   core/kernel/docs/ipc-internals.md on a Notification's teardown);
/// - the read end's ring cap, mapped before the end, cannot be mapped again,
///   and the earlier mapping still reads the capacity in the ring's header.
fn rendezvous_end(operator: u64, phase: &str)
{
    use syscall_abi::SyscallError;

    let session = Session::open(operator, phase);
    let runtime = runtime_root(operator, session.key, phase);
    let made = Rendezvous::make(runtime, phase);
    let _ = syscall::cap_delete(runtime);
    let ring = RingMapping::map(made.read_ring(), phase);
    assert_eq!(
        ring.capacity(),
        made.capacity,
        "{phase}: the ring header's capacity differs from the one FS_OPEN_FIFO_READ replied"
    );
    let send = made.send();
    let caller = spawn_parked(
        syscall_abi::SYS_IPC_CALL,
        send,
        "the call on the socket",
        phase,
        move || {
            // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
            unsafe {
                ipc::ipc_call(
                    send,
                    &ipc::IpcMessage::new(0),
                    std::os::seraph::current_ipc_buf(),
                )
            }
            .map(|_| ())
        },
    );
    let wait = made.read_wait();
    let waiter = spawn_parked(
        syscall_abi::SYS_NOTIFICATION_WAIT,
        wait,
        "the wait on the read end",
        phase,
        move || syscall::notification_wait(wait),
    );
    session.close(phase);
    made.await_gone(phase);
    assert_eq!(
        caller.join().expect("the caller thread panicked"),
        Err(SyscallError::NoReceiver as i64),
        "{phase}: the parked call on the socket did not return NoReceiver"
    );
    assert_eq!(
        waiter.join().expect("the waiter thread panicked"),
        Err(SyscallError::Interrupted as i64),
        "{phase}: the parked wait on the read end did not return Interrupted"
    );
    assert!(
        !maps_again(made.read_ring(), phase),
        "{phase}: the read end's ring cap mapped after the session ended"
    );
    assert_eq!(
        ring.capacity(),
        made.capacity,
        "{phase}: the earlier mapping of the ring no longer reads its capacity"
    );
    ring.unmap();
    made.delete();
}

/// Two sessions of the `scratch` profile, `persist = none`, one after the
/// other: the first's leader writes `/files/kept` and reads it back, and
/// the second's finds it missing, since each session's owner storage is its
/// view's own, in memory, and ends with it.
fn owner_in_memory(operator: u64, phase: &str)
{
    let mut first = Session::open_profile(operator, IN_MEMORY_PROFILE, phase);
    run(
        &mut first,
        "write /files/kept kept-bytes",
        "wrote /files/kept\n",
        phase,
    );
    run(
        &mut first,
        "read /files/kept",
        "read /files/kept kept-bytes\n",
        phase,
    );
    first.close(phase);
    let mut second = Session::open_profile(operator, IN_MEMORY_PROFILE, phase);
    run(
        &mut second,
        "read /files/kept",
        "read /files/kept missing\n",
        phase,
    );
    second.close(phase);
}
