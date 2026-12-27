// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/log-follow/src/follower.rs

//! A follower's kernel objects: the subscription on `logd.query` or
//! `logd.follow`, and the wait for its signal or its end
//! (services/logd/docs/ipc-interface.md § Subscriptions).

use ipc::log_query::{Subscribed, subscribe_request};
use syscall_abi::SyscallError;

use crate::{Call, Error};

/// The wait-set badge of the subscription's signal.
const WAKE_SIGNAL: u64 = 1;

/// The wait-set badge of the event queue the token's observer posts to.
const WAKE_END: u64 = 2;

/// Observer nodes, and entries, of the event queue: the current
/// subscription's binding, and an ended one's whose post is still to come.
const OBSERVERS: u32 = 4;

/// The Notification logd signals, the event queue the token's
/// sole-reference observer posts to, and the wait set of the two.
pub struct Follower
{
    signal: u64,
    events: u64,
    wait: u64,
    /// The current subscription's binding of the token's observer, the
    /// correlator its post carries; a post of an earlier one is stale.
    binding: u64,
    token: u64,
}

impl Follower
{
    /// Make the three objects; `None` when memmgr funds none of them.
    #[must_use]
    pub fn new() -> Option<Self>
    {
        use std::os::seraph::{
            NOTIFICATION_RETYPE_BYTES, event_queue_retype_bytes, object_slab_retype,
            wait_set_retype_bytes,
        };
        let signal = object_slab_retype(NOTIFICATION_RETYPE_BYTES, |slab| {
            syscall::cap_create_notification(slab).ok()
        })?;
        let events = object_slab_retype(
            event_queue_retype_bytes(u64::from(OBSERVERS), u64::from(OBSERVERS)),
            |slab| syscall::event_queue_create_observed(slab, OBSERVERS, OBSERVERS).ok(),
        )?;
        let wait = object_slab_retype(wait_set_retype_bytes(2), |slab| {
            syscall::wait_set_create(slab, 2).ok()
        })?;
        syscall::wait_set_add(wait, signal, WAKE_SIGNAL).ok()?;
        syscall::wait_set_add(wait, events, WAKE_END).ok()?;
        Some(Self {
            signal,
            events,
            wait,
            binding: 0,
            token: 0,
        })
    }

    /// Subscribe through `call`, ending the subscription held, and observe
    /// the new token, whose fall to this reference says logd has gone or
    /// ended the subscription (services/logd/docs/ipc-interface.md
    /// § Subscriptions).
    ///
    /// # Errors
    /// [`Error::Call`] for a failed call or syscall, [`Error::Refused`] with
    /// logd's status for a refused subscription, [`Error::Malformed`] for a
    /// reply that is neither ([`Subscribed::take`]).
    pub fn subscribe(&mut self, call: &mut Call<'_>) -> Result<Subscribed, Error>
    {
        if self.token != 0
        {
            // The token is this process's own slot; a failed delete leaves a
            // subscription logd ends when this process exits.
            let _ = syscall::cap_delete(self.token);
            self.token = 0;
        }
        let signal =
            syscall::cap_derive(self.signal, syscall::RIGHTS_NTF_NOTIFY).map_err(Error::Call)?;
        let reply = call(&subscribe_request(signal));
        // The call moves the derived signal to logd. One that failed before
        // logd received it, or was delivered without its capability, leaves
        // it here; a handle that moved is stale and its delete fails
        // harmlessly.
        let _ = syscall::cap_delete(signal);
        let sub = Subscribed::take(&reply.map_err(Error::Call)?)?;
        self.token = sub.token;
        self.binding = self.binding.wrapping_add(1);
        syscall::cap_bind_sole_reference(sub.token, self.events, self.binding)
            .map_err(Error::Call)?;
        Ok(sub)
    }

    /// Wait for the next wake: `true` once logd has retained entries,
    /// `false` once the current subscription's token has fallen to this
    /// reference.
    ///
    /// # Errors
    /// [`Error::Call`] for a wait that fails other than interrupted.
    pub fn wait(&self) -> Result<bool, Error>
    {
        loop
        {
            match syscall::wait_set_wait(self.wait)
            {
                Ok(WAKE_SIGNAL) =>
                {
                    // Clear the signal before the read, so an entry retained
                    // during the read wakes the next wait.
                    let _ = syscall::notification_try_wait(self.signal);
                    return Ok(true);
                }
                Ok(WAKE_END) =>
                {
                    if self.current_ended()
                    {
                        return Ok(false);
                    }
                }
                Ok(_) => (),
                // An upcall or a stop interrupts the wait; it is taken again.
                Err(e) if e == SyscallError::Interrupted as i64 => (),
                Err(e) => return Err(Error::Call(e)),
            }
        }
    }

    /// Take every post the event queue holds; whether one is the current
    /// binding's.
    #[must_use]
    pub fn current_ended(&self) -> bool
    {
        let mut ended = false;
        while let Ok(post) = syscall::event_recv_entry(self.events, syscall_abi::WAIT_TRY_ONCE)
        {
            ended |= post.tag == self.binding;
        }
        ended
    }
}
