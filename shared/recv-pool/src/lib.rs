// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/recv-pool/src/lib.rs

//! The worker-pool receive helper of multi-threaded std services: several
//! threads receive on one endpoint, each on its own IPC buffer page, and run
//! one handler per request the endpoint's gate table admits.
//!
//! Each worker passes every message it receives through the request gate
//! ([`ipc::gate`]) on the table the pool was built with, and answers a refused
//! one itself, so a handler receives an [`Admitted`] request and no message
//! the table does not admit.
//!
//! The rules a server's threads follow (each thread on its own page, a
//! nested call on that page after the request is copied out, a reply before
//! the next receive, no lock held across a nested call whose callee can call
//! back) are `docs/ipc-design.md` § Multi-threaded servers. This crate keeps
//! the first by construction: a handler receives the [`IpcBuf`] of the thread
//! running it, and an `IpcBuf` cannot leave that thread. Each worker's loop
//! is guarded as `docs/ipc-design.md` § Receive-Failure Policy says
//! ([`RecvGuard`]), and sends the reply its handler leaves with the receive of
//! the next request ([`ipc::serve`]). A worker whose thread has no registered
//! IPC buffer page (the runtime's registration of the page failed) exits its
//! thread without receiving, and the process and the other workers go on. The
//! thread cannot log, since a line is sent on that page, so
//! [`RecvPool::spawn`] reports it to its caller; the hook, whose
//! [`RecvFailureStage::Fatal`] means the process exits, is not told.
//!
//! [`log_recv_failure`] is the guard's default diagnostic hook for a std
//! service, a pool's or any other blocking receive loop's: it logs the two
//! lines of a failure streak in the words every service uses for them, and
//! ends the process after the fatal one.
//!
//! The crate spawns `std` threads, so it compiles only for seraph.

#![cfg(target_os = "seraph")]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ipc::gate::{self, Admitted, Layout, Table};
use ipc::recv_guard::{EXIT_RECV_WEDGE, RecvFailureStage, RecvGuard};
use ipc::serve::{Reply, next_request};

/// The default `RecvGuard` diagnostic hook: the first failure of a streak at
/// warn, and the fatal one at error, after which it ends the process itself,
/// with [`EXIT_RECV_WEDGE`], and does not return ([`end_wedged`]).
pub fn log_recv_failure(stage: RecvFailureStage, err: i64)
{
    match stage
    {
        RecvFailureStage::First => std::os::seraph::log!(warn: "receive failing, err={err}"),
        RecvFailureStage::Fatal => end_wedged(err),
    }
}

/// Log the fatal line and end the process through `std::process::exit`,
/// which gives a process whose log sender sends its lines
/// (`std::os::seraph::log::send_from_thread`) the time to send them, this one
/// last; the guard's own exit would leave them unsent. The line and the exit
/// share one deadline of [`log::LOG_CALL_TIMEOUT_MS`], so a log receiver that
/// answers nothing holds the end back no longer than that, whatever number of
/// lines is queued: the lines unsent by then are lost.
fn end_wedged(err: i64) -> !
{
    let end = || {
        std::os::seraph::log!(error: "receive wedged, err={err}");
        std::process::exit(EXIT_RECV_WEDGE.cast_signed())
    };
    let bound = Duration::from_millis(u64::from(log::LOG_CALL_TIMEOUT_MS));
    match Instant::now().checked_add(bound)
    {
        Some(deadline) => std::os::seraph::with_call_deadline(deadline, end),
        None => end(),
    }
}

/// The calling thread's registered IPC buffer page.
///
/// The only way to get one is [`Self::current`] on the thread it names. The
/// raw pointer it holds makes it neither `Send` nor `Sync`, so it cannot be
/// moved or shared into another thread, nor kept in a `static`: a handler
/// cannot reach any page but its own thread's.
#[derive(Clone, Copy)]
pub struct IpcBuf
{
    ptr: *mut u64,
}

impl IpcBuf
{
    /// The calling thread's registered IPC buffer page, or `None` when the
    /// thread has none.
    #[must_use]
    pub fn current() -> Option<Self>
    {
        let ptr = std::os::seraph::current_ipc_buf();
        if ptr.is_null()
        {
            None
        }
        else
        {
            Some(Self { ptr })
        }
    }

    /// The page, for the `ipc` wrappers, whose safety contract ("the calling
    /// thread's registered IPC buffer page") it meets on the thread that
    /// obtained it, the only thread that can hold it.
    #[must_use]
    pub fn as_ptr(self) -> *mut u64
    {
        self.ptr
    }
}

/// What every worker of a pool shares.
struct Shared<Op: 'static, L, H>
{
    /// RECV on the endpoint the workers receive on.
    endpoint: u64,
    /// The gate table every request on the endpoint is checked against.
    table: Table<Op, L>,
    /// The `RecvGuard` diagnostic hook.
    diag: fn(RecvFailureStage, i64),
    handler: H,
    /// `false` until [`RecvPool::open`]; a worker waits for it before its
    /// first receive.
    open: Mutex<bool>,
    /// Signalled, with `open` held, when a worker starts and when the gate
    /// opens.
    changed: Condvar,
}

/// A pool of threads receiving on one endpoint.
///
/// Each worker receives a request, checks it against the endpoint's gate
/// table, and calls the handler with the [`Admitted`] request, the worker's
/// own [`IpcBuf`] and the worker's [`Reply`], a pool thread's slot
/// ([`Reply::pooled`]). A request the table does not admit reaches no
/// handler: the gate deletes its capabilities, and the worker answers it with
/// the refusal. The request is already copied out of the page
/// (`ipc::IpcMessage`), so the handler may make nested calls on that page. The
/// handler ends its turn with its reply left in the [`Reply`]
/// ([`Reply::set`]), which the worker sends with its next receive in one
/// `SYS_IPC_REPLY_RECV`; or, when it has work after the reply, it sets the
/// reply and sends it first with [`Reply::flush`], which from a pool
/// thread's slot sends it alone, so a call waiting on the endpoint stays
/// queued for the next free worker rather than wait for this one's work; or
/// it deliberately leaves the caller unanswered, which the worker's next
/// receive then releases (`docs/ipc-design.md` § The Call/Reply Model).
///
/// Workers start behind a gate: [`Self::spawn`] starts threads that wait,
/// and [`Self::open`] (or [`Self::serve_on_current`]) lets them receive. A
/// spawned thread's start in the runtime can wait on procmgr (its thread
/// registration, `runtime/ruststd/README.md` § Thread registration), and
/// [`Self::spawn`] returns only once every worker it spawned has started
/// running its code. So a service that procmgr may be waiting on spawns its
/// workers while something else still serves the endpoint, and opens the gate
/// when it takes the endpoint over.
///
/// The worker count is a concurrency setting of the service. It bounds no
/// capacity: callers beyond it queue on the endpoint.
pub struct RecvPool<Op: 'static, L, H>
{
    shared: Arc<Shared<Op, L, H>>,
}

/// A failed [`RecvPool::spawn`]: the workers that started serving keep
/// running.
#[derive(Debug)]
pub struct SpawnError
{
    /// Workers this call started that serve.
    pub running: usize,
    /// Why a thread could not be spawned, or, when every thread was, why a
    /// worker exited at its start (it had no IPC buffer page).
    pub error: std::io::Error,
}

/// What the workers of one [`RecvPool::spawn`] call count, each with the
/// gate's lock held: those that started, and those of them that exited at
/// once for want of an IPC buffer page.
#[derive(Default)]
struct Started
{
    started: AtomicUsize,
    pageless: AtomicUsize,
}

impl<Op, L, H> RecvPool<Op, L, H>
where
    Op: Copy + Send + Sync + 'static,
    L: Layout + Send + Sync + 'static,
    H: Fn(&Admitted<'_, Op>, IpcBuf, &mut Reply) + Send + Sync + 'static,
{
    /// A pool with no workers and a closed start gate, serving the requests on
    /// `endpoint` (a RECV capability) that `table` admits with `handler`.
    /// `diag` is each worker's `RecvGuard` hook.
    #[must_use]
    pub fn new(
        endpoint: u64,
        table: Table<Op, L>,
        diag: fn(RecvFailureStage, i64),
        handler: H,
    ) -> Self
    {
        Self {
            shared: Arc::new(Shared {
                endpoint,
                table,
                diag,
                handler,
                open: Mutex::new(false),
                changed: Condvar::new(),
            }),
        }
    }

    /// Spawn `count` workers named `<name>-<i>`, and return once each has
    /// started running its code. They receive once the gate is open. Returns
    /// `count`.
    ///
    /// # Errors
    ///
    /// [`SpawnError`] when a thread cannot be spawned, or a worker exited at
    /// its start because its thread has no IPC buffer page, with the number of
    /// workers this call started that serve.
    pub fn spawn(&self, name: &str, count: usize) -> Result<usize, SpawnError>
    {
        let mut failed = None;
        let mut running: usize = 0;
        // This call's own workers count themselves started here, so a spawn
        // on another thread of the same pool neither holds nor releases it.
        let started = Arc::new(Started::default());
        for i in 0..count
        {
            let shared = Arc::clone(&self.shared);
            let mine = Arc::clone(&started);
            match std::thread::Builder::new()
                .name(format!("{name}-{i}"))
                .spawn(move || serve(&shared, Some(&mine)))
            {
                // Counts this call's threads, at most `count`, so it does
                // not saturate.
                Ok(_) => running = running.saturating_add(1),
                Err(error) =>
                {
                    failed = Some(error);
                    break;
                }
            }
        }
        let mut gate = self.lock_gate();
        // A worker counts itself with `open` held and then signals, so the
        // check under the lock misses no start.
        while started.started.load(Ordering::Relaxed) < running
        {
            gate = self
                .shared
                .changed
                .wait(gate)
                .unwrap_or_else(PoisonError::into_inner);
        }
        drop(gate);
        let pageless = started.pageless.load(Ordering::Relaxed);
        // Every pageless worker is one of `running`, so this cannot saturate.
        let serving = running.saturating_sub(pageless);
        match failed
        {
            None if pageless == 0 => Ok(count),
            None => Err(SpawnError {
                running: serving,
                error: std::io::Error::other("receive worker has no IPC buffer page"),
            }),
            Some(error) => Err(SpawnError {
                running: serving,
                error,
            }),
        }
    }

    fn lock_gate(&self) -> MutexGuard<'_, bool>
    {
        self.shared
            .open
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Open the gate: every worker, spawned or still to be spawned, receives.
    pub fn open(&self)
    {
        *self.lock_gate() = true;
        self.shared.changed.notify_all();
    }

    /// Open the gate and make the calling thread one more worker.
    pub fn serve_on_current(self) -> !
    {
        self.open();
        serve(&self.shared, None)
    }
}

/// A worker: count itself in `started` (the counts of the [`RecvPool::spawn`]
/// call that spawned it, `None` for [`RecvPool::serve_on_current`]), as
/// pageless too when its thread has no IPC buffer page, and then exit; or wait
/// for the gate, then receive and handle requests for the life of the process.
/// The calling thread of `serve_on_current` with no page exits unreported:
/// nothing waits on it to report to.
fn serve<Op, L, H>(shared: &Shared<Op, L, H>, started: Option<&Started>) -> !
where
    Op: Copy,
    L: Layout,
    H: Fn(&Admitted<'_, Op>, IpcBuf, &mut Reply),
{
    let page = IpcBuf::current();
    let mut gate = shared.open.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(started) = started
    {
        if page.is_none()
        {
            started.pageless.fetch_add(1, Ordering::Relaxed);
        }
        started.started.fetch_add(1, Ordering::Relaxed);
    }
    shared.changed.notify_all();
    let Some(buf) = page
    else
    {
        drop(gate);
        syscall::thread_exit();
    };
    while !*gate
    {
        gate = shared
            .changed
            .wait(gate)
            .unwrap_or_else(PoisonError::into_inner);
    }
    drop(gate);

    let mut guard = RecvGuard::new(shared.diag);
    let mut reply = Reply::pooled();
    loop
    {
        // SAFETY: `buf` is this thread's registered IPC buffer page.
        let msg = match unsafe { next_request(shared.endpoint, &mut reply, buf.as_ptr()) }
        {
            Ok(msg) => msg,
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        guard.on_success();
        match gate::gate(&shared.table, &msg)
        {
            Ok(req) => (shared.handler)(&req, buf, &mut reply),
            Err(refused) => reply.set(refused.reply()),
        }
    }
}
