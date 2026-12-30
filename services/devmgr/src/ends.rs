// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/src/ends.rs

//! The ends of the capabilities others derive from: each device capability a
//! driver was given a copy of, and each endpoint of a driver or a settle batch.
//! The control thread gives each one bounded call, and devmgr's reaper thread
//! carries on what that left (`shared/cap-reaper`), so what a driver derived
//! delays only its own withdrawal.

use std::sync::Arc;

use cap_reaper::{End, Incomplete, Reap};
use firmware::withdrawal::{Class, Copies, Ends};

/// What an end is of.
#[derive(Clone, Copy)]
enum Of
{
    /// An endpoint, whose end nothing waits for.
    Endpoint,
    /// A capability on the device the withdrawal of this id takes.
    Device
    {
        withdrawal: u64, class: Class
    },
}

/// The end of the copies of a device's capability the reaper carried on.
pub struct Ended
{
    /// The withdrawal that waits for it.
    pub withdrawal: u64,
    pub class: Class,
    pub copies: Copies,
}

/// What the end `of` left, a failed one logged.
fn left(of: Of, result: Result<(), Incomplete>) -> Copies
{
    if result.is_ok()
    {
        return Copies::Gone;
    }
    match of
    {
        Of::Endpoint => std::os::seraph::log!(warn: "copies of a driver's endpoint not revoked"),
        Of::Device { class, .. } => std::os::seraph::log!(
            warn: "copies of a device's capability not revoked, class={:?}",
            class
        ),
    }
    Copies::Left
}

/// devmgr's reaper.
pub struct Reaper(Arc<cap_reaper::Reaper<Of, Ended, 1>>);

impl Reaper
{
    /// Start the reaper's thread, which signals `job_note`, the control
    /// thread's job notification, once an end a withdrawal waits for is there
    /// to take; `None`, logged, when it cannot be started.
    pub fn start(job_note: u64) -> Option<Self>
    {
        let started = cap_reaper::Reaper::start_signalled(
            "devmgr-reaper",
            |of, result| {
                let copies = left(of, result);
                match of
                {
                    Of::Endpoint => None,
                    Of::Device { withdrawal, class } => Some(Ended {
                        withdrawal,
                        class,
                        copies,
                    }),
                }
            },
            move || {
                let _ = syscall::notification_send(job_note, 1);
            },
        );
        match started
        {
            Ok(reaper) => Some(Self(reaper)),
            Err(e) =>
            {
                std::os::seraph::log!(error: "reaper thread not started, err={}", e);
                None
            }
        }
    }

    /// Room for `ends` ends, before what they will end is given away; `None`
    /// when the heap cannot grow.
    pub fn room(&self, ends: usize) -> Option<Room>
    {
        let mut room = Room {
            reaper: Arc::clone(&self.0),
            left: 0,
        };
        for _ in 0..ends
        {
            if !room.reaper.promise()
            {
                return None;
            }
            room.left = room.left.saturating_add(1);
        }
        Some(room)
    }

    /// Take one end the reaper carried on to its last call; `None` when none
    /// is left to take.
    pub fn take_ended(&self) -> Option<Ended>
    {
        self.0.take_done()
    }
}

/// Room promised for a count of ends. What is not used is given back when it is
/// dropped.
pub struct Room
{
    reaper: Arc<cap_reaper::Reaper<Of, Ended, 1>>,
    left: usize,
}

impl Room
{
    /// Give the end of `cap` its first call; `None` when the reaper carries it
    /// on, else what it left. With no room left the end is not made.
    fn begin(&mut self, of: Of, cap: u64, end: End) -> Option<Copies>
    {
        let Some(rest) = self.left.checked_sub(1)
        else
        {
            return Some(left(of, Err(Incomplete)));
        };
        self.left = rest;
        self.reaper
            .begin(Reap::new(of, [(cap, end)]))
            .map(|(_, result)| left(of, result))
    }

    /// End every copy derived from `cap`, of `class`, a capability on the
    /// device `withdrawal` takes, and keep `cap`; what that left, or that the
    /// withdrawal waits for it, noted in `ends`.
    pub fn end_copies(&mut self, cap: u64, withdrawal: u64, class: Class, ends: &mut Ends)
    {
        match self.begin(Of::Device { withdrawal, class }, cap, End::Descendants)
        {
            Some(copies) => ends.came_out(class, copies),
            None => ends.wait_for(class),
        }
    }

    /// End `endpoint` and every copy derived from it, which nothing waits
    /// for; 0 names none.
    pub fn end_endpoint(&mut self, endpoint: u64)
    {
        if endpoint != 0
        {
            let _ = self.begin(Of::Endpoint, endpoint, End::Revoke);
        }
    }
}

impl Drop for Room
{
    fn drop(&mut self)
    {
        for _ in 0..self.left
        {
            self.reaper.withdraw();
        }
    }
}
