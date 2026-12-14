// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/procmgr/process-table/src/client_waits.rs

//! The requests procmgr has in flight on servers its senders chose: each
//! waits on a file server a caller-supplied cap names, holding one of
//! procmgr's request workers while it does (docs/supervision.md § Fatal
//! Services, rule 3). An app request (`READ_APP_FILE`) is admitted only
//! while its sender has none in flight already and the requests waiting so
//! in all leave a worker that never waits on such a server; a
//! `CREATE_FROM_FILE` or `READ_VERIFIED` is counted in that total but never
//! refused by it, since their callers do not retry a refusal
//! (docs/threat-model.md § IPC Handlers).

/// The most requests waiting on a server a sender chose, in all: one fewer
/// than procmgr's request workers (`RECV_WORKERS`, 4), which procmgr's
/// main checks against its own constant.
pub const WAITS_MAX: usize = 3;

/// The kind of a request that waits on a server its sender chose.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Waiter
{
    /// An app request of the sender `badge`: bounded per sender and in all.
    App
    {
        /// The sender's badge.
        badge: u64,
    },
    /// A `CREATE_FROM_FILE` or `READ_VERIFIED` request: counted in all.
    File,
}

/// Why [`ClientWaits::enter`] refused an app request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitRefusal
{
    /// The sender has an app request in flight already.
    SenderBusy,
    /// [`WAITS_MAX`] requests wait on servers their senders chose.
    Full,
}

/// The requests in flight on servers their senders chose.
#[derive(Clone, Debug, Default)]
pub struct ClientWaits
{
    /// The badges of the app requests in flight, one slot each.
    apps: [Option<u64>; WAITS_MAX],
    /// The requests in flight, of every kind.
    total: usize,
}

impl ClientWaits
{
    /// No request in flight.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            apps: [None; WAITS_MAX],
            total: 0,
        }
    }

    /// Count the request `waiter` in flight, until [`Self::leave`].
    ///
    /// # Errors
    ///
    /// For an app request, [`WaitRefusal::SenderBusy`] when its sender has
    /// one in flight, and [`WaitRefusal::Full`] when [`WAITS_MAX`] requests
    /// are in flight; nothing is counted then. A file request is always
    /// counted.
    pub fn enter(&mut self, waiter: Waiter) -> Result<(), WaitRefusal>
    {
        match waiter
        {
            Waiter::App { badge } =>
            {
                if self.apps.contains(&Some(badge))
                {
                    return Err(WaitRefusal::SenderBusy);
                }
                if self.total >= WAITS_MAX
                {
                    return Err(WaitRefusal::Full);
                }
                let slot = self
                    .apps
                    .iter_mut()
                    .find(|slot| slot.is_none())
                    .ok_or(WaitRefusal::Full)?;
                *slot = Some(badge);
            }
            Waiter::File =>
            {}
        }
        self.total = self.total.saturating_add(1);
        Ok(())
    }

    /// The request `waiter`, which [`Self::enter`] counted, is done.
    pub fn leave(&mut self, waiter: Waiter)
    {
        if let Waiter::App { badge } = waiter
            && let Some(slot) = self.apps.iter_mut().find(|slot| **slot == Some(badge))
        {
            *slot = None;
        }
        self.total = self.total.saturating_sub(1);
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a sender with two app requests waiting at once, so one
    // client holds two workers on servers it chose.
    #[test]
    fn a_sender_has_one_app_request_in_flight()
    {
        let mut waits = ClientWaits::new();
        let one = Waiter::App { badge: 7 };
        assert_eq!(waits.enter(one), Ok(()));
        assert_eq!(waits.enter(one), Err(WaitRefusal::SenderBusy));
        assert_eq!(waits.enter(Waiter::App { badge: 8 }), Ok(()));
        waits.leave(one);
        assert_eq!(waits.enter(one), Ok(()));
    }

    // Defect caught: app requests taking the last worker, so procmgr serves
    // no one while they wait; or file requests left out of the total; or a
    // file request refused, which its callers do not retry.
    #[test]
    fn app_requests_leave_a_worker_free_of_every_waiting_request()
    {
        let mut waits = ClientWaits::new();
        assert_eq!(waits.enter(Waiter::File), Ok(()));
        assert_eq!(waits.enter(Waiter::File), Ok(()));
        assert_eq!(waits.enter(Waiter::App { badge: 1 }), Ok(()));
        assert_eq!(
            waits.enter(Waiter::App { badge: 2 }),
            Err(WaitRefusal::Full)
        );
        assert_eq!(waits.enter(Waiter::File), Ok(()));
        waits.leave(Waiter::File);
        assert_eq!(
            waits.enter(Waiter::App { badge: 2 }),
            Err(WaitRefusal::Full)
        );
        waits.leave(Waiter::File);
        assert_eq!(waits.enter(Waiter::App { badge: 2 }), Ok(()));
    }
}
