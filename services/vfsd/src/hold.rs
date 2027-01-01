// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/src/hold.rs

//! The device phases of system sleeps, as every wait on a filesystem driver
//! shares them (`services/vfsd/docs/namespace-composition.md` § A held disk).
//!
//! [`Hold`] asks devmgr whether a phase is open, one thread for all that wait
//! (`held_disk::Sleeps`), and counts the threads of vfsd's two shared endpoints
//! that wait for drivers. The rule it serves is the host-tested `held-disk`
//! crate's, and each request's wait is a [`crate::deadline::Deadline`].

use std::cell::Cell;
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use held_disk::{Phase, Sleeps};
use session::hold::Places;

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
    /// The questions to devmgr, on the SEND that carries `PHASE_QUERY`.
    sleeps: Sleeps,
    service: Mutex<Places>,
    namespace: Mutex<Places>,
}

impl Hold
{
    /// The state of a vfsd whose endpoints have `service` and `namespace`
    /// threads, with no wait under way.
    pub fn new(phase_query: u64, service: usize, namespace: usize) -> Self
    {
        Self {
            sleeps: Sleeps::new(phase_query),
            service: Mutex::new(Places::new(service)),
            namespace: Mutex::new(Places::new(namespace)),
        }
    }

    /// The time on the rule's clock.
    pub fn now(&self) -> Duration
    {
        self.sleeps.now()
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

    /// As `Sleeps::phase`.
    pub fn phase(&self, since: Duration) -> Phase
    {
        self.sleeps.phase(since)
    }
}
