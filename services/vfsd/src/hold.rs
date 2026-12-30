// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/src/hold.rs

//! The device phases of system sleeps, as every wait on a filesystem driver
//! shares them (`services/vfsd/docs/namespace-composition.md` § A held disk).
//!
//! [`Hold`] asks devmgr whether a phase is open, one thread for all that wait,
//! and counts the threads of vfsd's two shared endpoints that wait for drivers.
//! The rule it serves is the host-tested `session::hold`, and each request's
//! wait is a [`crate::deadline::Deadline`].

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use ipc::devmgr_labels::DevicePhase;
use session::hold::{Asking, POLL, Phase, Places, Turn};

/// Bound on devmgr's answer. A registry worker answers from a record, whatever
/// the phase is at, so only a devmgr that serves nothing passes it.
const ANSWER_TIMEOUT_MS: u32 = 5_000;

/// Which requests a thread serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Server
{
    /// One of the service endpoint's.
    Service,
    /// One of the namespace endpoint's.
    Namespace,
    /// Those of neither: a session wait set's thread, a restart's, and the main
    /// thread. No other thread waits behind it, so it may wait a phase out.
    Own,
}

std::thread_local! {
    static SERVER: Cell<Server> = const { Cell::new(Server::Own) };
}

/// The calling thread serves `server`'s endpoint from here on.
pub fn serve_as(server: Server)
{
    SERVER.set(server);
}

/// What the calling thread serves.
pub fn server() -> Server
{
    SERVER.get()
}

/// What the waits on filesystem drivers share.
pub struct Hold
{
    /// The `block` class SEND on devmgr's registry.
    block_class: u64,
    /// The start of the clock the rule counts on.
    base: Instant,
    asking: Mutex<Asking>,
    /// Signalled at each answer.
    answered: Condvar,
    /// Whether devmgr's last question went unanswered, so a run of them is
    /// logged once.
    silent: AtomicBool,
    service: Mutex<Places>,
    namespace: Mutex<Places>,
}

impl Hold
{
    /// The state of a vfsd whose endpoints have `service` and `namespace`
    /// threads, with no wait under way.
    pub fn new(block_class: u64, service: usize, namespace: usize) -> Self
    {
        Self {
            block_class,
            base: Instant::now(),
            asking: Mutex::new(Asking::new()),
            answered: Condvar::new(),
            silent: AtomicBool::new(false),
            service: Mutex::new(Places::new(service)),
            namespace: Mutex::new(Places::new(namespace)),
        }
    }

    /// The time on the rule's clock.
    pub fn now(&self) -> Duration
    {
        self.base.elapsed()
    }

    /// The places of `server`'s endpoint; `None` for a thread of none.
    fn places(&self, server: Server) -> Option<MutexGuard<'_, Places>>
    {
        let places = match server
        {
            Server::Service => &self.service,
            Server::Namespace => &self.namespace,
            Server::Own => return None,
        };
        Some(places.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// As `Places::enter`: a request on `server`'s thread waits for drivers from
    /// here to its [`Hold::leave`], unless this is `false`.
    pub fn enter(&self, server: Server) -> bool
    {
        self.places(server).is_none_or(|mut places| places.enter())
    }

    /// As `Places::take`.
    pub fn take(&self, server: Server)
    {
        if let Some(mut places) = self.places(server)
        {
            places.take();
        }
    }

    /// As `Places::keep`, for a request that entered.
    pub fn keep(&self, server: Server) -> bool
    {
        self.places(server).is_none_or(|mut places| places.keep())
    }

    /// As `Places::stay`: after `false` the request holds no place.
    pub fn stay(&self, server: Server) -> bool
    {
        self.places(server).is_none_or(|mut places| places.stay())
    }

    /// As `Places::leave`.
    pub fn leave(&self, server: Server)
    {
        if let Some(mut places) = self.places(server)
        {
            places.leave();
        }
    }

    /// As `Places::leave_kept`.
    pub fn leave_kept(&self, server: Server)
    {
        if let Some(mut places) = self.places(server)
        {
            places.leave_kept();
        }
    }

    /// What devmgr answers to a question asked at `since` or later: another
    /// thread's when there is one, else this one's. A devmgr that does not answer
    /// within [`ANSWER_TIMEOUT_MS`] is one that knows of no phase, so a driver is
    /// then given up at its bound.
    pub fn phase(&self, since: Duration) -> Phase
    {
        let mut asking = self.asking.lock().unwrap_or_else(PoisonError::into_inner);
        loop
        {
            match asking.turn(since)
            {
                Turn::Known(phase) => return phase,
                Turn::Wait =>
                {
                    asking = self
                        .answered
                        .wait(asking)
                        .unwrap_or_else(PoisonError::into_inner);
                }
                Turn::Ask =>
                {
                    drop(asking);
                    let asked = self.now();
                    let phase = self.ask();
                    self.asking
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .answered(asked, phase);
                    self.answered.notify_all();
                    return phase;
                }
            }
        }
    }

    /// Ask devmgr. The end of a phase is counted back from the answer's
    /// arrival, so a slow one gives the driver more time, not less.
    fn ask(&self) -> Phase
    {
        // SAFETY: the calling thread's registered IPC buffer.
        let answer = unsafe {
            ipc::query_device_phase(
                self.block_class,
                std::os::seraph::current_ipc_buf(),
                ANSWER_TIMEOUT_MS,
            )
        };
        let was_silent = self.silent.swap(answer.is_err(), Ordering::Relaxed);
        match answer
        {
            Ok(DevicePhase::Open) => Phase::Open,
            Ok(DevicePhase::Ended { ago_ms }) => Phase::Ended {
                at: self.now().saturating_sub(Duration::from_millis(ago_ms)),
            },
            Ok(DevicePhase::Never) => Phase::Unknown,
            Err(e) =>
            {
                if !was_silent
                {
                    std::os::seraph::log!(
                        warn: "devmgr did not say whether a sleep holds the disks, {e}"
                    );
                }
                Phase::Unknown
            }
        }
    }
}

/// Wait [`POLL`]; a sleep cut short only asks again sooner.
pub fn pause()
{
    std::thread::sleep(POLL);
}
