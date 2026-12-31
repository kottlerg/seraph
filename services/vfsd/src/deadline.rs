// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/vfsd/src/deadline.rs

//! The bound on what one request waits for filesystem drivers.
//!
//! A driver is less trusted than vfsd, so every wait on one is bounded, and
//! the bound is the request's, not the call's: a request that makes several
//! calls (an endpoint's hand-over, a walk, the relay itself) gives each only
//! the time the ones before it left, so it holds the thread that serves it
//! for [`FALLTHROUGH_TIMEOUT_MS`] at most, however many calls it makes. An
//! operation that must reach every driver whatever the others do, the end of
//! sessions, has the bound for each driver instead (`session::waits::Waits`).
//!
//! The bound counts only time in which no system sleep holds the disks
//! (`services/vfsd/docs/namespace-composition.md` § A held disk): a call it
//! ended is made again when a device phase overlapped the wait, the phase
//! waited out first and the whole bound counted from its end. A request that
//! cannot be made twice waits an open phase out before it is made
//! ([`Deadline::call_once`]). A thread that is its endpoint's last free one
//! waits no phase out: its request ends as one that is not answered, and
//! [`Deadline::refused`] tells it from one whose driver was given up.

use std::cell::Cell;
use std::time::Duration;

use held_disk::{Next, Phase, Sending, expired, held_off};
use ipc::IpcMessage;
use namespace_protocol::NsError;
use syscall_abi::SyscallError;

use crate::hold::{Hold, Server, server};

/// Bound on what one request waits for filesystem drivers. The namespace
/// threads serve every walk of the system's tree, and a session wait set's
/// thread every session of the set, so a driver that stops answering would
/// otherwise hold up every request behind the ones waiting on it, those into
/// healthy mounts included.
pub const FALLTHROUGH_TIMEOUT_MS: u32 = ipc::fs_labels::FS_ANSWER_TIMEOUT_MS;

/// [`FALLTHROUGH_TIMEOUT_MS`] as a duration.
pub const FALLTHROUGH_TIMEOUT: Duration = Duration::from_millis(FALLTHROUGH_TIMEOUT_MS as u64);

/// The code of a call its bound ended.
const EXPIRED: i64 = SyscallError::WouldBlock as i64;

/// Whether its bound ended the call that came to `answer`.
pub fn expired_call(answer: &Result<IpcMessage, i64>) -> bool
{
    matches!(answer, Err(EXPIRED))
}

/// The waits of one request on filesystem drivers, which end
/// [`FALLTHROUGH_TIMEOUT_MS`] after [`Deadline::start`], or the time given to
/// [`Deadline::within`] after it, a device phase in between not counted.
///
/// The request takes a place of its endpoint at its first wait and keeps it
/// until this is dropped or it is refused.
pub struct Deadline<'a>
{
    hold: &'a Hold,
    server: Server,
    began: Cell<Duration>,
    bound: Duration,
    /// It holds a place.
    placed: Cell<bool>,
    /// It is not given up for the others' sake ([`Deadline::keep`]).
    kept: Cell<bool>,
    refused: Cell<bool>,
}

impl<'a> Deadline<'a>
{
    /// The deadline of a request the calling thread received now. A thread has
    /// one at a time, since each takes a place of its endpoint.
    pub fn start(hold: &'a Hold) -> Self
    {
        Self::within(hold, FALLTHROUGH_TIMEOUT)
    }

    /// The deadline `bound` from now.
    pub fn within(hold: &'a Hold, bound: Duration) -> Self
    {
        Self {
            hold,
            server: server(),
            began: Cell::new(hold.now()),
            bound,
            placed: Cell::new(false),
            kept: Cell::new(false),
            refused: Cell::new(false),
        }
    }

    /// The time left; zero once the deadline has passed.
    pub fn left(&self) -> Duration
    {
        self.bound
            .saturating_sub(self.hold.now().saturating_sub(self.began.get()))
    }

    /// Whether the request was given up to keep a thread free while a phase is
    /// open, its driver not taken for a failed one.
    pub fn refused(&self) -> bool
    {
        self.refused.get()
    }

    /// The error of a request that no driver answered: `Held`, on which a client
    /// asks again, for one given up to keep a thread free.
    pub fn error(&self) -> NsError
    {
        if self.refused()
        {
            NsError::Held
        }
        else
        {
            NsError::IoError
        }
    }

    /// Take the request's place, at its first wait. `false`, the request
    /// [`Deadline::refused`], when it would take the endpoint's last free thread
    /// into an open phase.
    pub fn enter(&self) -> bool
    {
        if self.refused() || self.placed.get()
        {
            return !self.refused();
        }
        if !self.hold.enter(self.server)
        {
            if self.hold.phase(self.hold.now()) == Phase::Open
            {
                self.refused.set(true);
                return false;
            }
            self.hold.take(self.server);
        }
        self.placed.set(true);
        true
    }

    /// Take the request's place for good, before a sending that leaves something
    /// to end: from here on it waits every phase out and is never
    /// [`Deadline::refused`]. `false`, the request refused with nothing sent, when
    /// it may not enter, or when as many others of the endpoint keep theirs as
    /// leave one thread.
    pub fn keep(&self) -> bool
    {
        if self.kept.get() || !self.enter()
        {
            return self.kept.get();
        }
        if self.hold.keep(self.server)
        {
            self.kept.set(true);
        }
        else
        {
            self.refused.set(true);
            self.leave();
        }
        self.kept.get()
    }

    /// Leave the place, if it holds one.
    fn leave(&self)
    {
        if self.placed.replace(false)
        {
            if self.kept.replace(false)
            {
                self.hold.leave_kept(self.server);
            }
            else
            {
                self.hold.leave(self.server);
            }
        }
    }

    /// Ask what holds the driver, an open phase waited out.
    fn wait_out(&self) -> Next
    {
        self.counts_from(expired(self, self.began.get(), self.bound))
    }

    /// Take what the rule decided.
    fn counts_from(&self, next: Next) -> Next
    {
        match next
        {
            Next::GiveUp =>
            {}
            Next::NoPlace => self.refused.set(true),
            Next::Again { began } => self.began.set(began),
        }
        next
    }

    /// Whether to make a request again that ended unanswered. An open phase is
    /// waited out, and the bound then counts from its end. The time left is not
    /// asked: the kernel ends a call on its own tick, which can be a little
    /// before this clock has the bound passed.
    pub fn goes_on(&self) -> bool
    {
        !self.refused() && matches!(self.wait_out(), Next::Again { .. })
    }

    /// Whether to make a request again that was answered `Held`
    /// (`held_disk::held_off`).
    fn held_off(&self) -> bool
    {
        let next = held_off(self, self.began.get(), self.bound);
        matches!(self.counts_from(next), Next::Again { .. })
    }

    /// Wait an open phase out before a request that cannot be made twice.
    /// `false`, the request [`Deadline::refused`], when it may not wait.
    pub fn clear(&self) -> bool
    {
        self.enter() && !matches!(self.wait_out(), Next::NoPlace)
    }

    /// Call `cap` with `msg`, which carries no cap and may be carried out twice,
    /// within the time left. `ipc_buf` is the calling thread's registered IPC
    /// buffer.
    ///
    /// # Errors
    ///
    /// As `ipc::ipc_call_within`: `WouldBlock` when the deadline ended the
    /// call, or had passed before it, nothing then sent, and when the request is
    /// [`Deadline::refused`].
    pub fn call(&self, cap: u64, msg: &IpcMessage, ipc_buf: *mut u64) -> Result<IpcMessage, i64>
    {
        let mut answer = if self.enter()
        {
            // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
            unsafe { ipc::ipc_call_within(cap, msg, ipc_buf, Some(self.left())) }
        }
        else
        {
            Err(EXPIRED)
        };
        if expired_call(&answer)
        {
            self.call_again(cap, msg, ipc_buf, &mut answer);
        }
        answer
    }

    /// The further calls of [`Deadline::call`], whose first ended unanswered.
    /// Apart from it, and into `answer`, so that an answered call hands its
    /// message over once: each copy of one is some hundred instructions, which
    /// every lookup that reaches a driver would pay.
    #[cold]
    fn call_again(
        &self,
        cap: u64,
        msg: &IpcMessage,
        ipc_buf: *mut u64,
        answer: &mut Result<IpcMessage, i64>,
    )
    {
        while expired_call(answer) && self.goes_on()
        {
            // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
            *answer = unsafe { ipc::ipc_call_within(cap, msg, ipc_buf, Some(self.left())) };
        }
    }

    /// [`Deadline::call`] for a request that is made once: it carries a cap, or
    /// a second one could undo or repeat what the first did. An open phase is
    /// waited out before it. One that a phase begins to hold after it was
    /// received ends at the bound, its outcome unknown.
    ///
    /// # Errors
    ///
    /// As [`Deadline::call`].
    pub fn call_once(
        &self,
        cap: u64,
        msg: &IpcMessage,
        ipc_buf: *mut u64,
    ) -> Result<IpcMessage, i64>
    {
        if !self.clear()
        {
            return Err(EXPIRED);
        }
        // SAFETY: ipc_buf is the calling thread's registered IPC buffer.
        unsafe { ipc::ipc_call_within(cap, msg, ipc_buf, Some(self.left())) }
    }

    /// Make `attempt`, which bounds its waits by [`Deadline::left`], again for as
    /// long as `unanswered` holds of what it came to and the deadline goes on.
    /// `None`, nothing attempted, when the request is [`Deadline::refused`] its
    /// place.
    pub fn again<T>(
        &self,
        unanswered: impl Fn(&T) -> bool,
        mut attempt: impl FnMut(Sending) -> T,
    ) -> Option<T>
    {
        if !self.enter()
        {
            return None;
        }
        let mut last = None;
        held_disk::send(
            |sending| {
                let came_to = attempt(sending);
                if unanswered(&came_to)
                {
                    last = Some(came_to);
                    return None;
                }
                Some(came_to)
            },
            || self.goes_on(),
        )
        .or(last)
    }

    /// Make the walk `attempt` again after an `IoError`, which one its bound
    /// ended gives, and after a `Held`, which vfsd's own namespace answers for a
    /// phase and which is asked again within the bound. One that a driver answers
    /// with an error of its own is given up at once with no phase since it began,
    /// and after one more walk with one.
    ///
    /// # Errors
    ///
    /// The walk's, and `Held` for one that is [`Deadline::refused`].
    pub fn walk<T>(&self, mut attempt: impl FnMut() -> Result<T, NsError>) -> Result<T, NsError>
    {
        if !self.enter()
        {
            return Err(self.error());
        }
        loop
        {
            match attempt()
            {
                Err(e @ (NsError::IoError | NsError::Held)) =>
                {
                    let again = if e == NsError::Held
                    {
                        self.held_off()
                    }
                    else
                    {
                        self.goes_on()
                    };
                    if !again
                    {
                        return Err(if self.refused() { NsError::Held } else { e });
                    }
                }
                walked => return walked,
            }
        }
    }
}

impl Drop for Deadline<'_>
{
    fn drop(&mut self)
    {
        self.leave();
    }
}

impl held_disk::Waiter for Deadline<'_>
{
    fn now(&self) -> Duration
    {
        self.hold.now()
    }

    fn phase(&self, since: Duration) -> Phase
    {
        self.hold.phase(since)
    }

    fn may_stay(&self) -> bool
    {
        let stays = self.kept.get() || self.hold.stay(self.server);
        if !stays
        {
            self.placed.set(false);
        }
        stays
    }

    fn pause(&self)
    {
        held_disk::pause();
    }
}
