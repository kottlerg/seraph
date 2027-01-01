// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/src/endpoint.rs

//! An endpoint vfsd makes for a filesystem driver to serve, held as two halves
//! ([`Halves`]), and the reaper that ends them
//! (`services/vfsd/docs/namespace-composition.md` § Revocation).
//!
//! A client derives what it likes from a capability on the endpoint, so how long
//! a revoke of the clients' half takes is the clients' choice, and no thread of
//! vfsd that serves a request makes one: it hands the half to the [`Reaper`].
//! The driver alone derives from the receive half, so a revoke of that one ends
//! the driver's service of the endpoint at once, whatever the clients derived.
//!
//! The same reaper finishes the end of a cap a relay lent a driver that did not
//! answer (`crate::sessions`), of which the driver derives what it likes.

use std::convert::Infallible;
use std::io;
use std::sync::Arc;

use cap_reaper::{End, Reap};
use root_backend::Mount;

use crate::sessions::{self, Run};

/// What an end keeps until it is finished: the run of the session whose
/// endpoint a half is of, or nothing for a driver's service endpoint and for a
/// relay's cap.
type Keeps = Option<Arc<Run>>;

/// The reaper of the halves and of the relays' caps. Its thread gives a
/// session's run back once the session's record and every half of an endpoint
/// retyped from the run have let go of it.
pub type Reaper = cap_reaper::Reaper<Keeps, Infallible, 1>;

/// The rights of the clients' half: a cap a client is given derives from it with
/// a badge and `SEND`, or `SEND|GRANT`, and its holder tells such a cap from a
/// foreign one by `IDENTIFY`.
const CLIENTS_RIGHTS: u64 = syscall::RIGHTS_EP_SEND_GRANT | syscall::RIGHTS_EP_IDENTIFY;

/// Start the reaper's thread.
///
/// # Errors
///
/// The thread cannot be started.
pub fn start_reaper() -> io::Result<Arc<Reaper>>
{
    Reaper::start("vfsd-reaper", |keeps: Keeps, _| {
        if let Some(run) = keeps
        {
            sessions::let_go(run, std::os::seraph::current_ipc_buf());
        }
        None
    })
}

/// Promise `reaper`'s room for the end of one endpoint's halves, before the
/// endpoint is made; `false`, promising nothing, when the heap cannot grow.
/// [`Halves::end_service`] and [`Halves::end_clients`] use half of it each, and
/// [`withdraw`] takes it back.
#[must_use]
pub fn promise(reaper: &Reaper) -> bool
{
    if !reaper.promise()
    {
        return false;
    }
    if !reaper.promise()
    {
        reaper.withdraw();
        return false;
    }
    true
}

/// Take back what [`promise`] promised for an endpoint that was not made.
pub fn withdraw(reaper: &Reaper)
{
    reaper.withdraw();
    reaper.withdraw();
}

/// vfsd's two caps on an endpoint a filesystem driver serves, neither derived
/// from the other.
#[derive(Clone, Copy, Debug)]
pub struct Halves
{
    /// `RECEIVE`: the cap the driver receives on derives from it, and nothing
    /// that reaches a client does. While vfsd holds it, a call on the endpoint
    /// waits, whatever becomes of the driver.
    pub receive: u64,
    /// `SEND|GRANT|IDENTIFY`, unbadged: the cap the driver mints on, and every
    /// cap on the endpoint a client is given, derive from it.
    pub clients: u64,
}

/// The two caps on an endpoint a driver is handed ([`Halves::lend`]).
pub struct Lent
{
    /// `RECEIVE`, what the driver receives on.
    pub receive: u64,
    /// `SEND|GRANT|IDENTIFY`, unbadged, what the driver mints on.
    pub mint: u64,
}

impl Halves
{
    /// The halves of the service endpoint of `mount`'s driver.
    pub const fn of(mount: &Mount) -> Self
    {
        Self {
            receive: mount.receive,
            clients: mount.clients,
        }
    }

    /// The halves of the endpoint `original` names, which is deleted. `None`,
    /// the endpoint gone, when a derivation fails.
    pub fn split(original: u64) -> Option<Self>
    {
        let receive = syscall::cap_derive(original, syscall::RIGHTS_EP_RECEIVE).ok();
        let clients = syscall::cap_derive(original, CLIENTS_RIGHTS).ok();
        // Each derived cap is its own root once the original is gone.
        let _ = syscall::cap_delete(original);
        if let (Some(receive), Some(clients)) = (receive, clients)
        {
            return Some(Self { receive, clients });
        }
        for cap in [receive, clients].into_iter().flatten()
        {
            let _ = syscall::cap_delete(cap);
        }
        None
    }

    /// The caps to hand the driver; `None`, neither made, when a derivation
    /// fails.
    pub fn lend(self) -> Option<Lent>
    {
        let receive = syscall::cap_derive(self.receive, syscall::RIGHTS_EP_RECEIVE).ok()?;
        let Ok(mint) = syscall::cap_derive(self.clients, CLIENTS_RIGHTS)
        else
        {
            let _ = syscall::cap_delete(receive);
            return None;
        };
        Some(Lent { receive, mint })
    }

    /// End the driver's service of the endpoint: once this returns, the driver
    /// takes no call on it, and the calls that wait on it have failed. One revoke
    /// covers a driver's one cap. Of a driver that derived more than a call covers,
    /// `reaper` ends the rest, and the calls fail in the turn it gets there. What
    /// `keeps` keeps is let go of here when the half has ended here.
    pub fn end_service(self, reaper: &Reaper, keeps: Keeps)
    {
        let ended = reaper.begin(Reap::new(keeps, [(self.receive, End::Revoke)]));
        if let Some((Some(run), _)) = ended
        {
            sessions::let_go(run, std::os::seraph::current_ipc_buf());
        }
    }

    /// End every cap a client holds on the endpoint, and the driver's to mint
    /// on, on `reaper`'s thread.
    pub fn end_clients(self, reaper: &Reaper, keeps: Keeps)
    {
        reaper.hand(Reap::new(keeps, [(self.clients, End::Revoke)]));
    }
}
