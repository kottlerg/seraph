// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/src/bound.rs

//! The bound on what one request waits for servers of files.
//!
//! Every wait on a server the view does not trust is bounded, and the bound is
//! the request's, however many calls it makes and however late each is
//! answered. It counts only time in which no system sleep holds the disks
//! (docs/power-management.md § What a client sees): what a device phase held is
//! made again once the phase is over, with the whole bound from its end. So only
//! what may be made twice goes through a [`Bound`]: a lookup, a creation that a
//! lookup follows, a read.
//!
//! No thread of the view service is kept free of these waits. Nothing that ends
//! a phase needs a view, so what a view answers from memory may wait with the
//! rest until the disks are back.

use std::sync::OnceLock;
use std::time::Duration;

use held_disk::{Sleeps, Wait};
use ipc::IpcMessage;
use namespace_protocol::NsError;
use syscall_abi::SyscallError;

/// The bound on a walk, on a namespace request with the walk and the forwards
/// it makes, on the read of a seal file, and on each other call a launch
/// makes: a server that does not answer in it answers with an error.
pub(crate) const CALL_TIMEOUT_MS: u32 = 10_000;

static SLEEPS: OnceLock<Sleeps> = OnceLock::new();

/// Take the SEND of the bootstrap round that carries `PHASE_QUERY`, before any
/// request is served; without one, a server is given up at its bound whatever
/// holds its disk.
pub(crate) fn learn_phases(phase_query: Option<u64>)
{
    if phase_query.is_none()
    {
        std::os::seraph::log!(warn: "no SEND to ask devmgr for device phases");
    }
    let _ = SLEEPS.set(Sleeps::new(phase_query.unwrap_or(0)));
}

/// The bootstrap round's [`Sleeps`]; until it is learned no phase is known of.
fn sleeps() -> &'static Sleeps
{
    SLEEPS.get_or_init(|| Sleeps::new(0))
}

/// Whether requests that are admitted wait for disks a sleep holds, so that one
/// that is not admitted waits for the same: its client is told so, and does not
/// count the time against the bound on its repeats.
pub(crate) fn is_held() -> bool
{
    sleeps().is_open()
}

/// The time one call of a launch is given: [`CALL_TIMEOUT_MS`], or what remains
/// of the calling thread's call deadline when that is less, zero once it has
/// passed, when no call is made.
pub(crate) fn call_left() -> Duration
{
    let bound = Duration::from_millis(u64::from(CALL_TIMEOUT_MS));
    std::os::seraph::call_time_left().map_or(bound, |left| left.min(bound))
}

/// The waits of one request on servers of files.
pub(crate) struct Bound(Wait<'static>);

impl Bound
{
    /// The bound of a request that begins now and may wait `ms`, a device phase
    /// not counted.
    pub(crate) fn start(ms: u32) -> Self
    {
        Self(Wait::start(sleeps(), Duration::from_millis(u64::from(ms))))
    }

    /// The time left, or that to the calling thread's call deadline when it is
    /// less; zero once either has passed.
    pub(crate) fn left(&self) -> Duration
    {
        let left = self.0.left();
        std::os::seraph::call_time_left().map_or(left, |thread| thread.min(left))
    }

    /// Whether to make again what a server left undone: an open phase is waited
    /// out, and the bound then counts from its end.
    pub(crate) fn goes_on(&self) -> bool
    {
        self.0.goes_on()
    }

    /// Call `cap` with `msg`, which carries no cap and may be carried out twice,
    /// within the time left. `ipc_buf` is the calling thread's registered IPC
    /// buffer.
    ///
    /// # Errors
    /// As `ipc::ipc_call_within`.
    pub(crate) fn call(
        &self,
        cap: u64,
        msg: &IpcMessage,
        ipc_buf: *mut u64,
    ) -> Result<IpcMessage, i64>
    {
        self.call_until(cap, msg, ipc_buf, |_| false)
    }

    /// [`Self::call`] for an `NS_LOOKUP`, made again too when a phase makes its
    /// server answer `Held`, as vfsd does to keep a thread free.
    ///
    /// # Errors
    /// As `ipc::ipc_call_within`.
    pub(crate) fn lookup(
        &self,
        cap: u64,
        msg: &IpcMessage,
        ipc_buf: *mut u64,
    ) -> Result<IpcMessage, i64>
    {
        self.call_until(cap, msg, ipc_buf, |reply| {
            reply.label == NsError::Held.as_label()
        })
    }

    /// Call `cap` with `msg` until a reply is not `held`, or the request is given
    /// up.
    fn call_until(
        &self,
        cap: u64,
        msg: &IpcMessage,
        ipc_buf: *mut u64,
        held: impl Fn(&IpcMessage) -> bool,
    ) -> Result<IpcMessage, i64>
    {
        loop
        {
            // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
            let reply = unsafe { ipc::ipc_call_within(cap, msg, ipc_buf, Some(self.left())) };
            let again = match &reply
            {
                Ok(reply) => held(reply) && self.0.held_off(),
                Err(e) => *e == SyscallError::WouldBlock as i64 && self.goes_on(),
            };
            if !again
            {
                return reply;
            }
            if let Ok(refusal) = &reply
            {
                for &cap in refusal.caps()
                {
                    let _ = syscall::cap_delete(cap);
                }
            }
        }
    }

    /// The outcome of `op`, whose calls on this thread end within the time left,
    /// made again after a failure that is `unread` and that a phase overlapped.
    ///
    /// # Errors
    /// `op`'s last.
    pub(crate) fn run<T, E>(
        &self,
        unread: impl Fn(&E) -> bool,
        op: impl FnMut() -> Result<T, E>,
    ) -> Result<T, E>
    {
        self.0.run(unread, op)
    }
}
