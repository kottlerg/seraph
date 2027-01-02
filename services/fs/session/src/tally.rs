// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/fs/session/src/tally.rs

//! What each of a driver's clients holds of the driver: sessions, and the
//! capability slots their sessions take of its `CSpace` ([`Tally`]; README.md
//! § Bounds on a client).
//!
//! A client is the endpoint its requests come in on, by its tag
//! (`crate::endpoints::tag_of`; zero for the service endpoint). The service
//! endpoint has a share of its own that no session endpoint can take, and the
//! session endpoints divide another by [`share::admits`].
//!
//! A slot is counted from before the request that needs it asks memmgr for a
//! page until the capability in it is gone: one the reaper has still to end
//! counts against its client meanwhile, and a page that would not unmap, which
//! the driver holds until it exits, counts until then.

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use crate::share;

/// Slots a session holds beside its further pages: its charge-only handle, the
/// parent of its liveness cap, and its first page.
pub const SESSION_SLOTS: u64 = 3;

/// The most one share holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limits
{
    /// Sessions.
    pub sessions: u64,
    /// Capability slots, every session's own included.
    pub slots: u64,
}

impl Limits
{
    /// The limits of each share on a machine of `ram_pages` pages of RAM:
    /// a slot for 8 pages and a session for 32 ([`share::limit_ram`]).
    #[must_use]
    pub const fn for_ram(ram_pages: u64) -> Self
    {
        let ram = share::limit_ram(ram_pages);
        Self {
            sessions: ram / 32,
            slots: ram / 8,
        }
    }
}

/// What a capability the driver holds counts as, given back once it is gone.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Charge
{
    /// Nothing: the driver's own, or an object no client bound counts.
    None,
    /// A slot of the client of this tag.
    Slot(u16),
    /// The slot of a liveness cap, and the session it is of, of the client of
    /// this tag.
    Session(u16),
}

/// A client's tag as [`Charge`] keeps it. Every tag fits
/// (`crate::endpoints`).
fn short(tag: u64) -> u16
{
    u16::try_from(tag).unwrap_or(u16::MAX)
}

impl Charge
{
    /// A slot of the client `tag`.
    #[must_use]
    pub fn slot(tag: u64) -> Self
    {
        Self::Slot(short(tag))
    }

    /// The liveness cap of a session of the client `tag`.
    #[must_use]
    pub fn session(tag: u64) -> Self
    {
        Self::Session(short(tag))
    }
}

/// What one client, or one share, holds.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Counts
{
    /// Sessions.
    pub sessions: u64,
    /// Capability slots.
    pub slots: u64,
}

impl Counts
{
    fn add(&mut self, more: Self)
    {
        self.sessions = self.sessions.saturating_add(more.sessions);
        self.slots = self.slots.saturating_add(more.slots);
    }

    fn sub(&mut self, less: Self)
    {
        self.sessions = self.sessions.saturating_sub(less.sessions);
        self.slots = self.slots.saturating_sub(less.slots);
    }
}

struct Inner
{
    limits: Limits,
    /// What the session endpoints hold together.
    shared: Counts,
    /// What each client holds, by its tag.
    clients: Vec<Counts>,
}

/// The counts of every client of a driver, shared by the threads that take and
/// give back what they count. Its lock is taken last, and held for no call.
#[derive(Clone)]
pub struct Tally(Arc<Mutex<Inner>>);

impl Tally
{
    /// No client holds anything; the tags run to `last_tag`, and `limits`
    /// bound each share. `None` when the heap cannot hold the counts.
    #[must_use]
    pub fn new(limits: Limits, last_tag: u16) -> Option<Self>
    {
        let count = usize::from(last_tag).saturating_add(1);
        let mut clients = Vec::new();
        clients.try_reserve_exact(count).ok()?;
        clients.resize(count, Counts::default());
        Some(Self(Arc::new(Mutex::new(Inner {
            limits,
            shared: Counts::default(),
            clients,
        }))))
    }

    fn inner(&self) -> MutexGuard<'_, Inner>
    {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Count a new session of the client `tag`; `None` past a bound.
    #[must_use]
    pub fn claim_session(&self, tag: u64) -> Option<Claim>
    {
        self.claim(
            tag,
            Counts {
                sessions: 1,
                slots: SESSION_SLOTS,
            },
        )
    }

    /// Count a further page of a session of the client `tag`; `None` past a
    /// bound.
    #[must_use]
    pub fn claim_slot(&self, tag: u64) -> Option<Claim>
    {
        self.claim(
            tag,
            Counts {
                sessions: 0,
                slots: 1,
            },
        )
    }

    fn claim(&self, tag: u64, more: Counts) -> Option<Claim>
    {
        let mut inner = self.inner();
        let (limits, shared) = (inner.limits, inner.shared);
        let held = inner.clients.get_mut(usize::try_from(tag).ok()?)?;
        let admitted = if tag == 0
        {
            held.sessions.saturating_add(more.sessions) <= limits.sessions
                && held.slots.saturating_add(more.slots) <= limits.slots
        }
        else
        {
            // A page of a session asks nothing of the sessions' bound.
            (more.sessions == 0
                || share::admits(
                    limits.sessions,
                    shared.sessions,
                    held.sessions,
                    more.sessions,
                ))
                && share::admits(limits.slots, shared.slots, held.slots, more.slots)
        };
        if !admitted
        {
            return None;
        }
        held.add(more);
        if tag != 0
        {
            inner.shared.add(more);
        }
        drop(inner);
        Some(Claim {
            tally: self.clone(),
            tag,
            held: more,
        })
    }

    fn sub(&self, tag: u64, less: Counts)
    {
        let mut inner = self.inner();
        let Some(held) = usize::try_from(tag)
            .ok()
            .and_then(|tag| inner.clients.get_mut(tag))
        else
        {
            return;
        };
        held.sub(less);
        if tag != 0
        {
            inner.shared.sub(less);
        }
    }

    /// Count `charge`, whose capability is gone, no more.
    pub fn give(&self, charge: Charge)
    {
        let (tag, sessions) = match charge
        {
            Charge::None => return,
            Charge::Slot(tag) => (tag, 0),
            Charge::Session(tag) => (tag, 1),
        };
        self.sub(u64::from(tag), Counts { sessions, slots: 1 });
    }

    /// What the client `tag` holds.
    #[must_use]
    pub fn held(&self, tag: u64) -> Counts
    {
        usize::try_from(tag)
            .ok()
            .and_then(|tag| self.inner().clients.get(tag).copied())
            .unwrap_or_default()
    }
}

/// What a request counted ahead of taking it: given back when dropped, unless
/// the request took it ([`Self::keep`]).
#[must_use]
pub struct Claim
{
    tally: Tally,
    tag: u64,
    held: Counts,
}

impl Claim
{
    /// The client the claim counts against.
    #[must_use]
    pub const fn tag(&self) -> u64
    {
        self.tag
    }

    /// The request took what the claim counts, which [`Tally::give`] gives
    /// back from now on.
    pub fn keep(mut self)
    {
        self.held = Counts::default();
    }
}

impl Drop for Claim
{
    fn drop(&mut self)
    {
        if self.held != Counts::default()
        {
            self.tally.sub(self.tag, self.held);
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    const LIMITS: Limits = Limits {
        sessions: 16,
        slots: 80,
    };

    fn tally() -> Tally
    {
        Tally::new(LIMITS, 4).unwrap()
    }

    /// Claims of `tag` until one is refused.
    fn fill(mut claim: impl FnMut() -> Option<Claim>) -> u64
    {
        let mut taken = 0;
        while let Some(claim) = claim()
        {
            claim.keep();
            taken += 1;
        }
        taken
    }

    #[test]
    fn a_session_at_its_bound_refuses_no_other_client()
    {
        let t = tally();
        assert_eq!(fill(|| t.claim_session(1)), 4);
        assert!(t.claim_session(2).is_some());
        assert!(t.claim_slot(2).is_some());
        assert_eq!(fill(|| t.claim_session(0)), LIMITS.sessions);
    }

    #[test]
    fn slots_bind_apart_from_sessions()
    {
        let t = tally();
        t.claim_session(1).unwrap().keep();
        assert_eq!(fill(|| t.claim_slot(1)), LIMITS.slots / 4 - SESSION_SLOTS);
        assert!(t.claim_session(1).is_none());
        assert!(t.claim_session(2).is_some());
        // The service endpoint's share is its own.
        assert_eq!(fill(|| t.claim_slot(0)), LIMITS.slots);
        assert!(t.claim_slot(2).is_some());
    }

    #[test]
    fn what_ends_is_counted_no_more()
    {
        let t = tally();
        drop(t.claim_session(1));
        assert_eq!(t.held(1), Counts::default());
        t.claim_session(1).unwrap().keep();
        t.claim_slot(1).unwrap().keep();
        assert_eq!(
            t.held(1),
            Counts {
                sessions: 1,
                slots: 4
            }
        );
        t.give(Charge::session(1));
        t.give(Charge::None);
        for _ in 0..3
        {
            t.give(Charge::slot(1));
        }
        assert_eq!(t.held(1), Counts::default());
        assert_eq!(t.inner().shared, Counts::default());
    }

    #[test]
    fn a_tag_past_the_last_is_refused()
    {
        let t = tally();
        assert!(t.claim_session(5).is_none());
        t.give(Charge::slot(5));
        assert_eq!(t.held(5), Counts::default());
    }

    #[test]
    fn a_small_machine_has_the_floor()
    {
        assert_eq!(Limits::for_ram(0), Limits::for_ram(1 << 16));
        assert_eq!(
            Limits::for_ram(1 << 17),
            Limits {
                sessions: 4096,
                slots: 16384
            }
        );
    }
}
