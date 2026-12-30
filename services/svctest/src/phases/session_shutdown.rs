// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/session_shutdown.rs

//! sessiond's shutdown endpoint while the holder of an operator SEND holds
//! every service thread (services/sessiond/README.md § Service threads):
//! `END_SESSIONS` is answered within `SHUTDOWN_GRACE_CEILING_MS`, pwrmgr's
//! deadline on it, and `RESUME_SESSIONS` after it, through svctest's
//! `sessiond.shutdown` seed, while a request on the service endpoint waits
//! past that deadline.
//!
//! The threads are held through the services layer's two hooks:
//! `READ_STATEMENT` in the mode `READ_HANG`, whose thread waits on another
//! process with the configuration reader's locks held, and `REGISTER_INTERFACE`
//! under `HOLD_NONCE`, which waits for an entry on an end queue of svctest's.
//!
//! `END_SESSIONS` ends the boot servers' sessions, which stay ended, so no
//! phase after this one may need them. The phase runs against the instance
//! `sessiond_restart` left, so the seeded SEND is also shown to reach the
//! shutdown endpoint of a sessiond svcmgr restarted.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ipc::{IpcMessage, sessiond_labels as sl, stop_labels};
use svctest_fixtures::statements::CONFIG_DIR;

use super::progress::Progress;
use super::sessiond::{PROMPT, Session, call, fresh_nonce, operator, stop_send};
use crate::bootstrap::Caps;
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: PHASE,
        run: shutdown_phase,
    }]
}

/// The phase's name in a failure.
const PHASE: &str = "sessiond_shutdown";

/// The threads that each send a held registration: past the service threads
/// sessiond has (docs/limits.md, `SERVICE_THREADS`), so every one is held and
/// the rest of the registrations wait on the service endpoint.
const HOLDERS: usize = 8;

/// How long the phase waits once every holder is about to call, so that the
/// registrations are on the service endpoint before the request sent to show
/// it held. A registration that arrives later leaves that request a free
/// thread, and the phase fails.
const HOLD_SETTLE: Duration = Duration::from_millis(100);

/// The name sessiond lists its configuration reader under.
const READER_NAME: &str = "sessiond-reader";

/// The bound of a shutdown request, pwrmgr's.
const CEILING: Duration = Duration::from_millis(sl::SHUTDOWN_GRACE_CEILING_MS);

/// Hold every service thread, and end and resume the sessions meanwhile (see
/// the module documentation):
///
/// 1. A session of svctest's runs.
/// 2. A read whose reader hangs holds one service thread, in an image that
///    carries the test statement; [`HOLDERS`] held registrations hold the
///    others. A further request on the service endpoint waits.
/// 3. `END_SESSIONS` replies `SUCCESS` within the ceiling, having ended the
///    session of step 1, and `RESUME_SESSIONS` replies `SUCCESS` within it,
///    the read still in hand. The further request is unanswered once it has
///    waited the ceiling out.
/// 4. The held requests are let go and each is answered; a session opens again.
fn shutdown_phase(caps: &Caps)
{
    let operator = operator(caps, PHASE);
    let shutdown = caps.sessiond_shutdown;
    assert_ne!(
        shutdown, 0,
        "{PHASE}: no sessiond.shutdown seed: sessiond did not publish its shutdown SEND"
    );
    let stop = stop_send(caps, PHASE);
    let mut session = Session::open(operator, PHASE);
    session.expect(PROMPT, PHASE);

    let reader = HungReader::start(operator, stop);
    let held = Held::start(operator);
    let probe = Probe::start(operator, held.queue(0));

    let ended = ask(shutdown, sl::END_SESSIONS, "END_SESSIONS");
    assert_ne!(ended, 0, "{PHASE}: END_SESSIONS ended no session");
    ask(shutdown, sl::RESUME_SESSIONS, "RESUME_SESSIONS");
    if let Some(reader) = &reader
    {
        assert!(
            !reader.thread.is_finished(),
            "{PHASE}: the hanging read was answered before the sessions ended"
        );
    }
    let _ = session.wait(PHASE);
    std::thread::sleep(CEILING.saturating_sub(probe.sent.elapsed()));
    assert!(
        !probe.thread.is_finished(),
        "{PHASE}: a request on the service endpoint was answered: {HOLDERS} registrations left a \
         service thread free"
    );

    held.release();
    if let Some(reader) = reader
    {
        reader.stop(stop);
    }
    probe.finish();
    let _ = syscall::cap_delete(stop);
    Session::open(operator, PHASE).close(PHASE);
}

/// Send `label`, named `what`, through `shutdown` with pwrmgr's deadline: the
/// reply's first data word. Fails the phase when the reply is not `SUCCESS` or
/// does not come by then.
fn ask(shutdown: u64, label: u64, what: &str) -> u64
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let bound = u32::try_from(sl::SHUTDOWN_GRACE_CEILING_MS).unwrap_or(u32::MAX);
    let sent = Instant::now();
    // SAFETY: ipc_buf is the registered IPC buffer.
    let reply = unsafe { ipc::ipc_call_timeout(shutdown, &IpcMessage::new(label), ipc_buf, bound) };
    let took = sent.elapsed();
    let reply = reply.unwrap_or_else(|e| {
        panic!("{PHASE}: {what} not answered with every service thread held: {e} after {took:?}")
    });
    assert_eq!(
        reply.label,
        sl::SUCCESS,
        "{PHASE}: {what} replied {:#x}",
        reply.label
    );
    std::os::seraph::log!(
        "{PHASE}: {what} answered in {} ms with every service thread held",
        took.as_millis()
    );
    reply.word(0)
}

/// A `READ_STATEMENT` whose reader hangs, on a thread of its own.
struct HungReader
{
    /// The key sessiond lists the reader under.
    key: u64,
    thread: JoinHandle<(u64, u64)>,
}

impl HungReader
{
    /// Send the read, and wait until sessiond lists its reader through the
    /// stop SEND `stop`: its service thread then waits on that process.
    /// `None`, logged, in an image that carries no statement to read.
    fn start(operator: u64, stop: u64) -> Option<Self>
    {
        let index = format!("{CONFIG_DIR}/index");
        if std::fs::metadata(&index).is_err()
        {
            std::os::seraph::log!(
                "{PHASE}: no read held: {index} absent: the build's identity holds no machine test root"
            );
            return None;
        }
        let thread = std::thread::spawn(move || {
            call(operator, sl::READ_STATEMENT, &[sl::READ_HANG], &[], PHASE)
        });
        let mut progress = Progress::start();
        loop
        {
            let listed = super::svcmgr::list_candidates(stop, PHASE);
            if let Some(reader) = listed.iter().find(|c| c.name == READER_NAME)
            {
                return Some(Self {
                    key: reader.key,
                    thread,
                });
            }
            assert!(
                !thread.is_finished(),
                "{PHASE}: the read of the hanging reader returned before sessiond listed it"
            );
            progress.look();
            if let Some(why) = progress.ended()
            {
                panic!("{PHASE}: sessiond lists no hanging reader: {why}");
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Stop the reader, which ends the read: refused for the reader's end.
    fn stop(self, stop: u64)
    {
        let label = super::svcmgr::stop_candidate(stop, self.key);
        assert_eq!(
            label,
            stop_labels::SUCCESS,
            "{PHASE}: the hanging reader's stop replied {label:#x}"
        );
        let answer = self
            .thread
            .join()
            .unwrap_or_else(|_| panic!("{PHASE}: the hanging read's thread panicked"));
        assert_eq!(
            answer,
            (sl::STATEMENT_REFUSED, sl::REFUSED_READER),
            "{PHASE}: the stopped reader's read replied so"
        );
    }
}

/// The registrations [`HOLDERS`] threads send, each held until an entry
/// arrives on its queue.
struct Held
{
    /// svctest's capability to each registration's end queue.
    queues: Vec<u64>,
    threads: Vec<JoinHandle<u64>>,
}

impl Held
{
    /// Send them, and wait until they are on the service endpoint.
    fn start(operator: u64) -> Self
    {
        let calling = Arc::new(AtomicUsize::new(0));
        let mut queues = Vec::with_capacity(HOLDERS);
        let mut threads = Vec::with_capacity(HOLDERS);
        for _ in 0..HOLDERS
        {
            let queue = std::os::seraph::object_slab_retype(
                std::os::seraph::event_queue_retype_bytes(1, 0),
                |slab| syscall::event_queue_create(slab, 1).ok(),
            )
            .unwrap_or_else(|| panic!("{PHASE}: held end queue creation failed"));
            let recv = syscall::cap_derive(queue, syscall::RIGHTS_EQ_RECV)
                .unwrap_or_else(|e| panic!("{PHASE}: RECV derivation failed: {e}"));
            let calling = Arc::clone(&calling);
            queues.push(queue);
            threads.push(std::thread::spawn(move || {
                calling.fetch_add(1, Ordering::AcqRel);
                call(
                    operator,
                    sl::REGISTER_INTERFACE,
                    &[sl::HOLD_NONCE],
                    &[recv],
                    PHASE,
                )
                .0
            }));
        }
        while calling.load(Ordering::Acquire) < HOLDERS
        {
            std::thread::sleep(Duration::from_millis(1));
        }
        std::thread::sleep(HOLD_SETTLE);
        Self { queues, threads }
    }

    /// The end queue of registration `index`.
    fn queue(&self, index: usize) -> u64
    {
        self.queues.get(index).copied().unwrap_or(0)
    }

    /// Post every queue: the first registration sessiond then takes holds the
    /// nonce, which refuses the others.
    fn release(self)
    {
        for &queue in &self.queues
        {
            syscall::event_post(queue, 0)
                .unwrap_or_else(|e| panic!("{PHASE}: post to a held end queue failed: {e}"));
        }
        let mut taken = 0usize;
        for thread in self.threads
        {
            let label = thread
                .join()
                .unwrap_or_else(|_| panic!("{PHASE}: a held registration's thread panicked"));
            match label
            {
                sl::SUCCESS => taken = taken.saturating_add(1),
                sl::INVALID_ARGUMENT => (),
                other => panic!("{PHASE}: a held REGISTER_INTERFACE replied {other:#x}"),
            }
        }
        assert_eq!(
            taken, 1,
            "{PHASE}: {taken} registrations took the one nonce"
        );
    }
}

/// A request on the service endpoint that sessiond refuses as soon as a
/// service thread takes it, sent once the threads are held.
struct Probe
{
    sent: Instant,
    thread: JoinHandle<u64>,
}

impl Probe
{
    /// Send a registration whose capability, on `queue`, has the wrong right,
    /// and return once it is on its way.
    fn start(operator: u64, queue: u64) -> Self
    {
        let post = syscall::cap_derive(queue, syscall::RIGHTS_EQ_POST)
            .unwrap_or_else(|e| panic!("{PHASE}: POST derivation failed: {e}"));
        let calling = Arc::new(AtomicBool::new(false));
        let started = Arc::clone(&calling);
        let words = [fresh_nonce(PHASE)];
        let thread = std::thread::spawn(move || {
            started.store(true, Ordering::Release);
            call(operator, sl::REGISTER_INTERFACE, &words, &[post], PHASE).0
        });
        while !calling.load(Ordering::Acquire)
        {
            std::thread::sleep(Duration::from_millis(1));
        }
        Self {
            sent: Instant::now(),
            thread,
        }
    }

    /// The request is answered once the threads are let go.
    fn finish(self)
    {
        let label = self
            .thread
            .join()
            .unwrap_or_else(|_| panic!("{PHASE}: the waiting request's thread panicked"));
        assert_eq!(
            label,
            sl::INVALID_ARGUMENT,
            "{PHASE}: the waiting REGISTER_INTERFACE replied {label:#x}"
        );
    }
}
