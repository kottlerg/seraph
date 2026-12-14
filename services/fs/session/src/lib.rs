// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/session/src/lib.rs

//! The sessions, opens and held pages of a filesystem driver
//! (services/fs/docs/fs-driver-protocol.md § Label 18, § Label 23), which
//! every driver keeps the same way: the records in pages each session's
//! client pays for, an id per session and open that is never reused, a held
//! page per `FS_READ_MEMORY` whose cap the driver can revoke on its own, and
//! the end of a session once its client holds no copy of its liveness cap.
//!
//! The pure part is compiled everywhere and host-tested: the record pool
//! ([`pool::SessionPool`]), the paged tables its index lies in ([`paged`]),
//! the schedule of the sweeps for sessions whose client is gone
//! ([`sweep::SweepSchedule`]), and the table of the per-session endpoints vfsd
//! hands the driver ([`endpoints::Endpoints`]). The part that makes the memmgr calls and holds
//! the caps compiles only for seraph: the charged pages ([`charged`]), the
//! driver's table of sessions ([`sessions::Sessions`]), the steps of the
//! session requests ([`request`]), and the thread that learns of the end of
//! a donation ([`donation`]). What the driver supplies is [`Driver`] and the
//! words of driver state each open keeps (README.md § The driver's part).

#![cfg_attr(not(any(test, feature = "test-source", target_os = "seraph")), no_std)]

extern crate alloc;

#[cfg(target_os = "seraph")]
pub mod charged;
#[cfg(target_os = "seraph")]
pub mod donation;
pub mod endpoints;
pub mod page;
pub mod paged;
pub mod pool;
#[cfg(test)]
mod pool_model;
#[cfg(target_os = "seraph")]
pub mod request;
#[cfg(target_os = "seraph")]
pub mod sessions;
pub mod sweep;

/// What a driver gives the session machinery: the release of what backs a
/// held page, and the `CSpace` slots a request takes. Both are called on the
/// thread that holds the driver lock, the first with the sessions locked
/// (README.md § The driver's part).
pub trait Driver
{
    /// Drop the driver's hold on the page `backing` names, the word the
    /// driver gave with the page when it was held ([`pool::HeldPage::backing`]).
    /// Called once per held page the crate releases, after the client's cap
    /// on it is revoked and its ancestor deleted; it takes no memory and
    /// cannot fail. A page taken off with [`sessions::Sessions::take_held`]
    /// is not given to it: that caller revokes and deletes the ancestor and
    /// drops the backing itself.
    fn release_backing(&self, backing: u64);

    /// Make free the `CSpace` slots one session request takes (a page cap,
    /// a liveness Notification and its copy, a minted cap). `false` when they
    /// cannot be had, which the request answers `TOO_MANY_OPEN`.
    fn fund_headroom(&self) -> bool;
}
