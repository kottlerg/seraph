// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/table/src/tables.rs

//! [`Tables`]: sessiond's sessions and interfaces, and the rules an open meets
//! before it takes a session slot (services/sessiond/README.md § Tables).
//!
//! sessiond holds one `Tables` behind one lock, and every operation here runs
//! under it and allocates nothing (the session table grows by a
//! [`crate::Storage`] made outside the lock). An open takes its session slot
//! before any leader is made, so the quota and the reserve are decided once,
//! when the slot is taken:
//!
//! - **Quota.** An interface holds at most [`Limits::per_interface`]
//!   sessions, so no interface fills the table.
//! - **Console reserve.** [`Limits::console_reserve`] slots are kept for the
//!   sessions of interfaces that registered with the console right: an open
//!   from any other interface is admitted only when the free slots after it
//!   still cover the part of the reserve the console does not use, so a
//!   local-console login finds a slot when the table cannot grow.
//! - **Closing.** Once the shutdown step has begun ([`Tables::close`]), no
//!   open is admitted.
//!
//! A session's leader takes its named capabilities in bootstrap rounds on the
//! per-session SEND its entry holds ([`Session::bootstrap`]), whose badge's
//! identity names the session ([`crate::bootstrap_identity`]). Each round
//! takes the next window of sessiond's named entries
//! ([`Tables::take_round`]); the last one takes the SEND out of the entry for
//! its taker to revoke. A started session's rounds are bounded by a deadline
//! ([`Tables::arm`]): a count of the armed deadlines keeps
//! [`Tables::next_deadline`] free while none is armed, and
//! [`Tables::retire_expired`] retires a session whose deadline has passed.

use crate::slots::Slots;

/// A session: its leader, created and maybe started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Session
{
    /// The key of its interface in the interface table.
    pub interface: u64,
    /// The handle of its budget node; 0 until the open has made it.
    pub node: u64,
    /// The leader's process handle; 0 until the open has made it.
    pub handle: u64,
    /// The leader's main-thread cap; 0 until the open has made it.
    pub thread: u64,
    /// The leader's job-root capability (`procmgr_labels::JOB_ROOT`), which
    /// lists and destroys the jobs the leader starts; 0 until the open has
    /// made it.
    pub jobs: u64,
    /// Whether `START_SESSION` started the leader.
    pub started: bool,
    /// Whether it holds a slot of the console reserve's class.
    pub console: bool,
    /// Whether a request of its interface's is working on it: an open that
    /// has not made its leader yet, or a `SESSION_STDIO` or `START_SESSION`
    /// in its call to procmgr. No second such request takes it meanwhile.
    pub busy: bool,
    /// The per-session SEND on sessiond's bootstrap endpoint the leader's
    /// creator endpoint descends from, which sessiond revokes and deletes when
    /// the rounds end, or with the entry; 0 before the open has made it, and
    /// once the last round took it.
    pub bootstrap: u64,
    /// The named entries the leader's rounds have taken.
    pub served: usize,
    /// When the leader's rounds must have ended, in milliseconds of sessiond's
    /// monotonic clock; 0 while no deadline is armed.
    pub deadline_ms: u64,
}

/// A registered interface.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Interface
{
    /// The nonce it named itself by.
    pub nonce: u64,
    /// A RECV cap on the queue procmgr posts its end to.
    pub end_queue: u64,
    /// Whether it registered with the console right.
    pub console: bool,
    /// The sessions it holds, counted against [`Limits::per_interface`].
    pub sessions: usize,
}

/// The bounds an open meets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits
{
    /// The sessions one interface holds at most.
    pub per_interface: usize,
    /// The session slots kept for interfaces with the console right.
    pub console_reserve: usize,
}

/// Why an open took no slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused
{
    /// The shutdown step has begun.
    Closing,
    /// No live interface has the key.
    UnknownInterface,
    /// The interface holds its quota of sessions.
    Quota,
    /// No slot is free to this interface: the table is full, or the free
    /// slots are the console's reserve.
    Full,
}

/// One bootstrap round [`Tables::take_round`] gave a session's leader.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Round
{
    /// The session's key.
    pub key: u64,
    /// The first named entry the round carries.
    pub from: usize,
    /// The named entries it carries.
    pub count: usize,
    /// The per-session SEND, taken out of the entry, when this is the last
    /// round: its taker revokes and deletes it. 0 for any other round.
    pub ended: u64,
}

impl Round
{
    /// Whether this is the leader's last round.
    #[must_use]
    pub const fn done(&self) -> bool
    {
        self.ended != 0
    }
}

/// sessiond's sessions and interfaces.
pub struct Tables
{
    /// The sessions, which grow on demand.
    pub sessions: Slots<Session>,
    /// The interfaces, whose room is fixed when sessiond starts.
    pub interfaces: Slots<Interface>,
    limits: Limits,
    /// The live sessions of the console reserve's class.
    console_live: usize,
    /// The live sessions whose rounds' deadline is armed.
    armed: usize,
    closing: bool,
}

impl Tables
{
    /// Empty tables whose keys draw from `seed` (`Slots::seeded`), the
    /// interfaces' from a value of their own.
    #[must_use]
    pub const fn new(seed: u64, limits: Limits) -> Self
    {
        Self {
            sessions: Slots::seeded(seed),
            interfaces: Slots::seeded(seed.rotate_left(32)),
            limits,
            console_live: 0,
            armed: 0,
            closing: false,
        }
    }

    /// The key of the live interface registered under `nonce`.
    #[must_use]
    pub fn interface_of(&self, nonce: u64) -> Option<u64>
    {
        if nonce == 0
        {
            return None;
        }
        self.interfaces.find(|i| i.nonce == nonce)
    }

    /// The reserve slots the console does not use.
    fn unused_reserve(&self) -> usize
    {
        self.limits
            .console_reserve
            .saturating_sub(self.console_live)
    }

    /// The free session slots an open from `interface` needs: one, and for an
    /// interface without the console right the reserve's unused part too.
    fn room_for(&self, interface: &Interface) -> usize
    {
        if interface.console
        {
            1
        }
        else
        {
            self.unused_reserve().saturating_add(1)
        }
    }

    /// The capacity the session table has to grow to before an open from the
    /// interface `interface` names can take a slot; `None` when it has the
    /// room, or the interface is not live.
    #[must_use]
    pub fn room_wanted(&self, interface: u64) -> Option<usize>
    {
        let room = self.room_for(self.interfaces.get(interface)?);
        self.sessions.wants(room)
    }

    /// Take a session slot for the interface `interface` names, its entry
    /// busy and holding no cap yet, and count it against the interface's quota
    /// and the reserve; its key.
    ///
    /// # Errors
    /// The [`Refused`] that holds, checked in its order.
    pub fn open(&mut self, interface: u64) -> Result<u64, Refused>
    {
        if self.closing
        {
            return Err(Refused::Closing);
        }
        let entry = *self
            .interfaces
            .get(interface)
            .ok_or(Refused::UnknownInterface)?;
        if entry.sessions >= self.limits.per_interface
        {
            return Err(Refused::Quota);
        }
        if self.sessions.free() < self.room_for(&entry)
        {
            return Err(Refused::Full);
        }
        let key = self
            .sessions
            .insert(Session {
                interface,
                console: entry.console,
                busy: true,
                ..Session::default()
            })
            .map_err(|_| Refused::Full)?;
        if let Some(owner) = self.interfaces.get_mut(interface)
        {
            owner.sessions = owner.sessions.saturating_add(1);
        }
        if entry.console
        {
            self.console_live = self.console_live.saturating_add(1);
        }
        Ok(key)
    }

    /// Retire the session `key` names, as [`Slots::retire`] does, and stop
    /// counting it against its interface's quota and the reserve; its slot,
    /// pinned for the caller, who ends what its entry holds and unpins it.
    pub fn retire_session(&mut self, key: u64) -> Option<usize>
    {
        let slot = self.sessions.retire(key)?;
        let session = *self.sessions.at(slot)?;
        if let Some(owner) = self.interfaces.get_mut(session.interface)
        {
            owner.sessions = owner.sessions.saturating_sub(1);
        }
        if session.console
        {
            self.console_live = self.console_live.saturating_sub(1);
        }
        if session.deadline_ms != 0
        {
            self.armed = self.armed.saturating_sub(1);
        }
        Some(slot)
    }

    /// Retire the first live session for which `which` holds, as
    /// [`Self::retire_session`] does.
    pub fn retire_first(&mut self, which: impl FnMut(&Session) -> bool) -> Option<usize>
    {
        let key = self.sessions.find(which)?;
        self.retire_session(key)
    }

    // ── Bootstrap rounds ─────────────────────────────────────────────────

    /// The key of the live session whose bootstrap identity is `identity`
    /// ([`crate::bootstrap_identity`]).
    #[must_use]
    pub fn session_of_identity(&self, identity: u64) -> Option<u64>
    {
        let key = self.sessions.key_at(crate::slot_of_key(identity))?;
        (crate::bootstrap_identity(key) == identity).then_some(key)
    }

    /// Take the next round of the leader of the session whose bootstrap
    /// identity is `identity`: up to `window` of the `total` named entries,
    /// from the first its rounds have not taken. The last round, the one that
    /// reaches `total`, takes the per-session SEND out of the entry and
    /// disarms the deadline. `None` when no live session has the identity or
    /// its rounds have ended.
    pub fn take_round(&mut self, identity: u64, total: usize, window: usize) -> Option<Round>
    {
        let key = self.session_of_identity(identity)?;
        let session = self.sessions.get_mut(key)?;
        if session.bootstrap == 0
        {
            return None;
        }
        let from = session.served.min(total);
        let count = total.saturating_sub(from).min(window);
        session.served = from.saturating_add(count);
        let mut ended = 0;
        if session.served >= total
        {
            ended = core::mem::take(&mut session.bootstrap);
            if core::mem::take(&mut session.deadline_ms) != 0
            {
                self.armed = self.armed.saturating_sub(1);
            }
        }
        Some(Round {
            key,
            from,
            count,
            ended,
        })
    }

    /// Arm the deadline of the leader's rounds of the session `key` names at
    /// `deadline_ms` (nonzero), when its rounds have not ended and none is
    /// armed; `false` when it is not armed.
    pub fn arm(&mut self, key: u64, deadline_ms: u64) -> bool
    {
        let Some(session) = self.sessions.get_mut(key)
        else
        {
            return false;
        };
        if deadline_ms == 0 || session.bootstrap == 0 || session.deadline_ms != 0
        {
            return false;
        }
        session.deadline_ms = deadline_ms;
        self.armed = self.armed.saturating_add(1);
        true
    }

    /// The earliest armed deadline of a live session; `None`, without a walk,
    /// while none is armed.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64>
    {
        if self.armed == 0
        {
            return None;
        }
        self.sessions
            .iter()
            .map(|(_, s)| s.deadline_ms)
            .filter(|&deadline| deadline != 0)
            .min()
    }

    /// Retire the first live session whose deadline is armed and at or before
    /// `now_ms`, as [`Self::retire_session`] does; its slot, pinned for the
    /// caller. `None`, without a walk, while no deadline is armed.
    pub fn retire_expired(&mut self, now_ms: u64) -> Option<usize>
    {
        if self.armed == 0
        {
            return None;
        }
        let key = self
            .sessions
            .find(|s| s.deadline_ms != 0 && s.deadline_ms <= now_ms)?;
        self.retire_session(key)
    }

    /// Begin the shutdown step: no open is admitted from now on.
    pub const fn close(&mut self)
    {
        self.closing = true;
    }

    /// End the shutdown step: the power-off or reset it came before did not
    /// take effect, so opens are admitted again.
    pub const fn reopen(&mut self)
    {
        self.closing = false;
    }

    /// Whether the shutdown step has begun.
    #[must_use]
    pub const fn is_closing(&self) -> bool
    {
        self.closing
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::slots::Storage;

    const LIMITS: Limits = Limits {
        per_interface: 3,
        console_reserve: 2,
    };

    /// Tables with room for `sessions` sessions and four interfaces, and an
    /// interface of each class.
    fn tables(sessions: usize) -> (Tables, u64, u64)
    {
        let mut t = Tables::new(7, LIMITS);
        let _ = t.sessions.adopt(Storage::with_capacity(sessions).unwrap());
        let _ = t.interfaces.adopt(Storage::with_capacity(4).unwrap());
        let other = t
            .interfaces
            .insert(Interface {
                nonce: 1,
                ..Interface::default()
            })
            .unwrap();
        let console = t
            .interfaces
            .insert(Interface {
                nonce: 2,
                console: true,
                ..Interface::default()
            })
            .unwrap();
        (t, other, console)
    }

    /// Retire `key` with no other pin, as an end does.
    fn end(t: &mut Tables, key: u64)
    {
        let slot = t.retire_session(key).unwrap();
        assert!(t.sessions.unpin(slot).is_some());
    }

    // Defect caught: one interface taking every session slot, so the next
    // interface's open is refused (the global cap the quota replaces).
    #[test]
    fn an_interface_holds_its_quota_and_no_more_until_one_ends()
    {
        let (mut t, other, _) = tables(16);
        let keys: Vec<u64> = (0..3).map(|_| t.open(other).unwrap()).collect();
        assert_eq!(t.open(other), Err(Refused::Quota));
        assert_eq!(t.interfaces.get(other).unwrap().sessions, 3);
        end(&mut t, keys[1]);
        assert_eq!(t.interfaces.get(other).unwrap().sessions, 2);
        t.open(other).unwrap();
    }

    // Defect caught: an interface without the console right taking the last
    // free slots, so a local-console login is refused when the table cannot
    // grow.
    #[test]
    fn the_console_reserve_is_kept_from_other_interfaces()
    {
        let (mut t, other, console) = tables(4);
        // Four slots, two of them the console's: two for anyone else.
        t.open(other).unwrap();
        t.open(other).unwrap();
        assert_eq!(t.open(other), Err(Refused::Full));
        assert_eq!(t.room_wanted(other), Some(8));
        let first = t.open(console).unwrap();
        t.open(console).unwrap();
        assert_eq!(t.open(console), Err(Refused::Full));
        assert_eq!(t.room_wanted(console), Some(8));
        // A console session that ends gives its slot back to the console's
        // reserve, not to the others.
        end(&mut t, first);
        assert_eq!(t.open(other), Err(Refused::Full));
        t.open(console).unwrap();
    }

    #[test]
    fn a_console_session_past_the_reserve_counts_as_any_other()
    {
        let (mut t, other, console) = tables(5);
        for _ in 0..3
        {
            t.open(console).unwrap();
        }
        // The reserve is used, so the two free slots are anyone's.
        assert_eq!(t.room_wanted(other), None);
        t.open(other).unwrap();
        t.open(other).unwrap();
        assert_eq!(t.open(other), Err(Refused::Full));
    }

    #[test]
    fn an_open_names_a_live_interface_and_none_after_closing()
    {
        let (mut t, other, _) = tables(8);
        assert_eq!(t.open(other ^ 1), Err(Refused::UnknownInterface));
        let slot = t.interfaces.retire(other).unwrap();
        let _ = t.interfaces.unpin(slot);
        assert_eq!(t.open(other), Err(Refused::UnknownInterface));
        assert_eq!(t.room_wanted(other), None);
        let (mut t, other, console) = tables(8);
        let key = t.open(other).unwrap();
        t.close();
        assert!(t.is_closing());
        assert_eq!(t.open(console), Err(Refused::Closing));
        // Closing retires nothing by itself; the shutdown step does.
        assert!(t.sessions.get(key).is_some());
        let slot = t.retire_first(|_| true).unwrap();
        assert_eq!(t.sessions.unpin(slot).map(|s| s.interface), Some(other));
        assert_eq!(t.retire_first(|_| true), None);
        // A power-off that did not take effect admits opens again.
        t.reopen();
        assert!(!t.is_closing());
        t.open(console).unwrap();
    }

    #[test]
    fn interfaces_are_found_by_a_nonzero_nonce()
    {
        let (t, other, console) = tables(1);
        assert_eq!(t.interface_of(1), Some(other));
        assert_eq!(t.interface_of(2), Some(console));
        assert_eq!(t.interface_of(0), None);
        assert_eq!(t.interface_of(3), None);
    }

    /// Tables with one open session of `other` whose entry holds the
    /// per-session SEND `7`; its key.
    fn with_rounds() -> (Tables, u64)
    {
        let (mut t, other, _) = tables(8);
        let key = t.open(other).unwrap();
        t.sessions.get_mut(key).unwrap().bootstrap = 7;
        (t, key)
    }

    // Defect caught: a leader's request naming another session, or a stale
    // session, by an identity that is not the session's own.
    #[test]
    fn a_session_is_found_by_its_identity_alone()
    {
        let (mut t, key) = with_rounds();
        let identity = crate::bootstrap_identity(key);
        assert_eq!(t.session_of_identity(identity), Some(key));
        assert_eq!(t.session_of_identity(identity ^ (1 << 40)), None);
        assert_eq!(t.session_of_identity(identity ^ 1), None);
        end(&mut t, key);
        assert_eq!(t.session_of_identity(identity), None);
    }

    // Defect caught: a round repeating or skipping entries, a last round that
    // leaves the SEND in the entry (so the leader keeps asking), or a round
    // served after the last.
    #[test]
    fn rounds_take_each_window_once_and_the_last_takes_the_send()
    {
        let (mut t, key) = with_rounds();
        let identity = crate::bootstrap_identity(key);
        assert!(t.arm(key, 100));
        let first = t.take_round(identity, 6, 4).unwrap();
        assert_eq!(
            (first.key, first.from, first.count, first.done()),
            (key, 0, 4, false)
        );
        assert_eq!(t.next_deadline(), Some(100));
        let last = t.take_round(identity, 6, 4).unwrap();
        assert_eq!((last.from, last.count, last.ended), (4, 2, 7));
        assert_eq!(t.sessions.get(key).unwrap().bootstrap, 0);
        assert_eq!(t.next_deadline(), None);
        assert_eq!(t.take_round(identity, 6, 4), None);
        // A deadline armed once the rounds ended is not armed.
        assert!(!t.arm(key, 200));
        assert_eq!(t.next_deadline(), None);
    }

    #[test]
    fn a_leader_with_no_named_entry_takes_one_empty_last_round()
    {
        let (mut t, key) = with_rounds();
        let round = t.take_round(crate::bootstrap_identity(key), 0, 4).unwrap();
        assert_eq!((round.from, round.count, round.ended), (0, 0, 7));
    }

    // Defect caught: a leader that never asks keeping its session, or a
    // deadline still counted after its session ended, so every later wait
    // walks the table.
    #[test]
    fn an_expired_deadline_retires_its_session_and_disarms()
    {
        let (mut t, key) = with_rounds();
        assert!(t.arm(key, 100));
        assert!(!t.arm(key, 50), "armed twice");
        assert_eq!(t.retire_expired(99), None);
        let slot = t.retire_expired(100).unwrap();
        assert_eq!(t.next_deadline(), None);
        assert_eq!(t.retire_expired(u64::MAX), None);
        let entry = t.sessions.unpin(slot).unwrap();
        assert_eq!(
            entry.bootstrap, 7,
            "the entry keeps the SEND for its finish"
        );
        // A session ended otherwise disarms too.
        let (mut t, key) = with_rounds();
        assert!(t.arm(key, 100));
        end(&mut t, key);
        assert_eq!(t.next_deadline(), None);
        assert_eq!(t.retire_expired(u64::MAX), None);
    }
}
