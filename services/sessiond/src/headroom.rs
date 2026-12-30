// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/headroom.rs

//! sessiond's own `CSpace` held above a low-water mark of general slots,
//! through `std::os::seraph::CSpaceHeadroom` (runtime/ruststd/README.md
//! § `CSpace` slot headroom): each session's entry keeps its capabilities for
//! the session's life, so sessiond's slots grow with the sessions it holds.

use sessiond_table::Session;
use std::os::seraph::{CSpaceHeadroom, startup_info};
use syscall_abi::MSG_CAP_SLOTS_MAX;

use crate::{Sessiond, calls, endpoints, logd, trust, vfsd, view};

/// A kind of sessiond thread, each of which takes slots of sessiond's `CSpace`:
/// each thread but the main one, the stop thread, and the reaper's, which takes
/// no slot (`crate::ends`), is spawned through [`spawn`], naming its kind, and
/// [`THREADS`] counts every kind in [`Thread::ALL`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Thread
{
    /// A service thread, [`crate::SERVICE_THREADS`] of them; a
    /// `READ_STATEMENT` reads on a thread of its own while its service
    /// thread waits, so the two count as one.
    Service,
    /// The stop thread, sessiond's main thread.
    Stop,
    /// The shutdown thread (`Sessiond::serve_shutdown`).
    Shutdown,
    /// The end thread (`vfsd::Vfsd::serve_ends`).
    End,
    /// The log end thread (`logd::Logd::serve_ends`).
    LogEnd,
    /// The logd restart thread (`logd::Logd::serve_restarts`).
    LogdRestart,
    /// The view round thread (`view::ViewRounds::serve`).
    ViewRound,
    /// The boot thread (`Sessiond::run_boot`).
    Boot,
    /// The statement thread, which reads the statement at boot
    /// (`Sessiond::read_at_boot`).
    Statement,
    /// The resolve thread (`Sessiond::serve_resolves`).
    Resolve,
}

impl Thread
{
    /// Every kind.
    pub const ALL: [Self; 10] = [
        Self::Service,
        Self::Stop,
        Self::Shutdown,
        Self::End,
        Self::LogEnd,
        Self::LogdRestart,
        Self::ViewRound,
        Self::Boot,
        Self::Statement,
        Self::Resolve,
    ];

    /// The kind's name, which its threads are given, so a panic names it.
    const fn name(self) -> &'static str
    {
        match self
        {
            Self::Service => "service",
            Self::Stop => "main",
            Self::Shutdown => "shutdown",
            Self::End => "end",
            Self::LogEnd => "log end",
            Self::LogdRestart => "logd restart",
            Self::ViewRound => "view round",
            Self::Boot => "boot",
            Self::Statement => "statement",
            Self::Resolve => "resolve",
        }
    }

    /// How many threads of the kind run at once.
    const fn count(self) -> usize
    {
        match self
        {
            Self::Service => crate::SERVICE_THREADS,
            Self::Stop
            | Self::Shutdown
            | Self::End
            | Self::LogEnd
            | Self::LogdRestart
            | Self::ViewRound
            | Self::Boot
            | Self::Statement
            | Self::Resolve => 1,
        }
    }
}

/// Spawn a thread of the kind `kind`, named by it, running `f`, detached.
///
/// # Errors
///
/// The spawn's error.
pub fn spawn<F, T>(kind: Thread, f: F) -> std::io::Result<()>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    std::thread::Builder::new()
        .name(kind.name().into())
        .spawn(f)
        .map(drop)
}

/// Threads that can take slots at once: every kind's count.
const THREADS: u64 = {
    let mut threads = 0usize;
    let mut rest: &[Thread] = &Thread::ALL;
    while let [kind, tail @ ..] = rest
    {
        threads = threads.saturating_add(kind.count());
        rest = tail;
    }
    threads as u64
};

/// Slots one session's making takes at most, each term the named count of
/// a step's slots, summed whether or not the step gives its slots back before
/// the next: every capability the entry keeps ([`Session::CAPS`]), then
/// those taken on the way, the vfsd and logd opens', the statement's, the space roots, up to
/// [`sessiond_config::spaces::SPACES_MAX`], held through the view service's
/// start, its start's, the app leader's create, view install, tree
/// configuration and observation, and its adoption by the view service; the
/// endpoints a `revoke` profile's session replenishes; and the caps of the
/// request that asked for the session and of a reply. Each
/// other kind of [`Thread`] takes fewer slots at once than a session's
/// making: a logd restart's receive copy of one session's endpoint at a time, an end's
/// badged SEND, a round's reply, the statement reader's process, its
/// rounds and its handle, or a resolve's parent and copy. A resolved parent
/// stays in its session's entry, which [`Session::CAPS`] counts, but is made
/// after the session, so a resolve that makes one holds the mark too
/// (`crate::resolve`).
const REQUEST_SLOTS: u64 = Session::CAPS as u64
    + vfsd::Vfsd::OPEN_SLOTS
    + logd::Logd::OPEN_SLOTS
    + trust::Trust::OPEN_SLOTS
    + sessiond_config::spaces::SPACES_MAX as u64
    + view::START_SLOTS
    + Sessiond::APP_LEADER_SLOTS
    + calls::CREATE_FROM_APP_SLOTS
    + calls::INSTALL_VIEW_SLOTS
    + calls::CONFIGURE_TREE_SLOTS
    + calls::OBSERVE_SLOTS
    + view::ADOPT_SLOTS
    + endpoints::Endpoints::REPLENISH_SLOTS
    + 2 * MSG_CAP_SLOTS_MAX as u64;

/// General-allocation headroom of sessiond's `CSpace` below which it tops
/// the pool up: a session's making for each thread that can take slots
/// while one tops up. About 1780 slots.
const CSPACE_LOW_WATER: u64 = THREADS * REQUEST_SLOTS;

/// Headroom a top-up funds: twice the mark, about 64 slot pages, so a top-up
/// comes only after about 40 more sessions.
const CSPACE_TOPUP_SLOTS: u64 = 2 * CSPACE_LOW_WATER;

/// sessiond's `CSpace` headroom, shared by every sessiond thread.
static HEADROOM: CSpaceHeadroom = CSpaceHeadroom::new(CSPACE_LOW_WATER, CSPACE_TOPUP_SLOTS);

/// Hold sessiond's `CSpace` above [`CSPACE_LOW_WATER`] before a session, or a
/// session's resolved parent, is made. A run of failed top-ups is logged once,
/// whichever thread's top-up failed.
///
/// Returns `false` when the `CSpace` was short of the mark and its top-up
/// was refused: the caller then makes nothing, so the slots left, and the IPC
/// receive reserve the next top-up's reply needs, stay free.
#[must_use]
pub fn hold() -> bool
{
    let held = HEADROOM.hold(startup_info().self_cspace);
    if HEADROOM.failure_to_report()
    {
        std::os::seraph::log!(warn: "CSpace headroom top-up failed");
    }
    held
}
