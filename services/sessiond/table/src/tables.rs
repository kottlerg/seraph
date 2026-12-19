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
//!   open is admitted, and no session is restarted.
//!
//! A session sessiond starts at boot ([`Tables::open_boot`]) has no
//! interface: it counts against no quota and takes no slot of the reserve.
//! Each session names its profile by the index sessiond gave it at load; a
//! profile that restarts has its count of restarts left and the time of its
//! next restart here ([`Restarts`]), and a boot profile whose start waits
//! for a profile it requires to start is marked there.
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
//!
//! The tables keep what vfsd last reported of `/data/owners`
//! ([`Tables::owners_read`]): while no mount is there, a profile that uses
//! owner storage takes no slot, and its start at boot or on a restart is held
//! until one is again. A loss hangs up every session that holds owner storage
//! ([`Session::owner_root`]); its end is bounded by a second deadline,
//! [`Session::hangup_ms`], counted and expired with the rounds'.

use crate::held::Held;
use crate::slots::Slots;

/// A session: its leader, created and maybe started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Session
{
    /// The key of its interface in the interface table; 0, which no key is,
    /// for a session started at boot.
    pub interface: u64,
    /// The index of its profile among the profiles sessiond loaded.
    pub profile: usize,
    /// Its profile's rank `r` in image policy, which ranks the session and
    /// its jobs on the stop list (`stop_labels::rank_session`, `rank_job`).
    pub rank: u32,
    /// The handle of its budget node; 0 until the open has made it.
    pub node: u64,
    /// The handle of its services node, under its budget node; 0 until the
    /// open has made it.
    pub services_node: u64,
    /// The handle of its jobs node, under its budget node, to which the
    /// leader is charged; 0 until the open has made it.
    pub jobs_node: u64,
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
    /// The test seeds of sessiond's its profile's `seeds` key gives the
    /// leader by name, bit `i` for `sessiond_labels::TEST_SEEDS[i]`; 0 for
    /// none, as in every image but the usertest image.
    pub seeds: u8,
    /// When the leader's rounds must have ended, in milliseconds of sessiond's
    /// monotonic clock; 0 while no deadline is armed.
    pub deadline_ms: u64,
    /// The original of the session's vfsd endpoint, which sessiond made; 0
    /// until the open has made it.
    pub vfsd_endpoint: u64,
    /// The `SEND|GRANT` parent of the SEND vfsd mints the session's
    /// capabilities from: its revoke ends each of them. 0 until the open has
    /// made it.
    pub vfsd_parent: u64,
    /// The session's id in vfsd (`vfsd_labels::SessionId`'s word); 0 until
    /// `OPEN_SESSION` has replied it.
    pub vfsd_session: u64,
    /// The session's vfsd root, at `/`, a copy of which the leader's named
    /// rounds give it; 0 until the open has made it.
    pub vfsd_root: u64,
    /// The root of the session's owner directory: the session holds owner
    /// storage while it is not 0.
    pub owner_root: u64,
    /// The original of the session's log endpoint, which sessiond made; 0
    /// until the open has made it.
    pub log_endpoint: u64,
    /// The `SEND|GRANT` parent of the log source procmgr mints each of the
    /// session's processes' log capabilities from: its revoke ends each of
    /// them. 0 until the open has made it.
    pub log_parent: u64,
    /// The session's tree creator (`procmgr_labels::TREE_CREATOR`), on
    /// which its view service and its leader are created, each with the set
    /// of the machine's statement; 0 when the session holds none, and its
    /// processes are created on the session creator.
    pub tree: u64,
    /// When a session hung up by the loss of owner storage is ended, in
    /// milliseconds of sessiond's monotonic clock; 0 while it is not hung up.
    pub hangup_ms: u64,
    /// The parents of the leader's copies on server-session endpoints, whose
    /// revoke ends each copy; none until the open has made them.
    pub held: Held,
    /// What sessiond holds of the session's view service.
    pub view: ViewCaps,
}

/// What sessiond holds of a session's view service
/// (services/sessiond/src/view.rs); each 0 until the open has made it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ViewCaps
{
    /// The view service's process handle.
    pub handle: u64,
    /// The original of its request endpoint, which sessiond made: its revoke
    /// ends sessiond's SEND on it and every launcher's.
    pub request: u64,
    /// The original of its namespace endpoint, which sessiond made: its
    /// revoke ends every node capability the view service minted for the
    /// session.
    pub namespace: u64,
    /// The leader's root, the view's root node `INIT` replied, installed as
    /// the leader's root at its start.
    pub root: u64,
    /// A launcher's SEND on the request endpoint
    /// (`viewd_labels::RESOLVER`), a copy of which the leader's named rounds
    /// give it.
    pub resolver: u64,
    /// The original of its tmpfs endpoint, which sessiond made: its revoke
    /// ends every node, open and session capability of the view's in-memory
    /// trees.
    pub tmpfs: u64,
    /// The original of its apps endpoint, which sessiond made: its revoke
    /// ends every node, open and session capability of the view's app trees.
    pub apps: u64,
    /// The session-scratch node, under the jobs node, which the view's
    /// `/temp`, `/runtime` and in-memory owner storage are charged to.
    pub scratch: u64,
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
    /// The id image policy binds profiles to it by
    /// (`sessiond_labels::interface_id`); `None` for an interface whose
    /// rights give none, which opens no profile.
    pub id: Option<&'static str>,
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

/// A profile's restarts: how many are left in this boot, and when the next
/// is due; and whether its start waits for a profile it requires to start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Restarts
{
    /// The restarts left; 0 for a profile that does not restart.
    pub left: u32,
    /// When the next restart is due, in milliseconds of sessiond's monotonic
    /// clock; 0 while none is.
    pub due_ms: u64,
    /// Whether the profile's start, at boot or a restart, is held until every
    /// profile it requires has a started session and the owner storage it
    /// uses is present ([`Tables::hold_start`]).
    pub waiting: bool,
}

impl Restarts
{
    /// A profile's restarts, `limit` of them in one boot.
    #[must_use]
    pub const fn new(limit: u32) -> Self
    {
        Self {
            left: limit,
            due_ms: 0,
            waiting: false,
        }
    }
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

/// Whether a mount is at `/data/owners`, as vfsd reports it
/// ([`Tables::owners_read`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnersMount
{
    /// A filesystem is mounted at `/data/owners`.
    Mounted,
    /// Nothing is: `/data/owners` is vfsd's empty synthetic directory.
    Absent,
}

/// Whether a profile's sessions use owner storage, which
/// [`Tables::may_start`] holds back while it is absent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnerStorage
{
    /// They keep their owner's storage under `/data/owners`.
    Used,
    /// They keep nothing there.
    Unused,
}

/// Which deadline of a session [`Tables::retire_expired`] found passed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expired
{
    /// Its leader's rounds outlived [`Session::deadline_ms`].
    Rounds,
    /// Its hangup's grace ended at [`Session::hangup_ms`].
    Hangup,
}

/// What a read of vfsd's owners state changed ([`Tables::owners_read`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct OwnersChange
{
    /// The mount at `/data/owners` was torn down since the last read: every
    /// session that holds owner storage is hung up.
    pub lost: bool,
    /// A mount is at `/data/owners` again: the starts held for it are due.
    pub returned: bool,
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
    /// The restarts of each loaded profile, by its index; set when sessiond
    /// has loaded its profiles and never grown after.
    pub restarts: alloc::vec::Vec<Restarts>,
    limits: Limits,
    /// The live sessions of the console reserve's class.
    console_live: usize,
    /// The armed deadlines of live sessions: rounds' and hangups'.
    armed: usize,
    closing: bool,
    /// Whether a mount was at `/data/owners` at vfsd's last report.
    owners_present: bool,
    /// The losses of `/data/owners` vfsd had counted at its last report.
    owners_losses: u64,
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
            restarts: alloc::vec::Vec::new(),
            limits,
            console_live: 0,
            armed: 0,
            closing: false,
            owners_present: false,
            owners_losses: 0,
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

    /// The capacity the session table has to grow to before a session
    /// started at boot can take a slot; `None` when it has the room.
    #[must_use]
    pub fn room_wanted_boot(&self) -> Option<usize>
    {
        self.sessions.wants(self.unused_reserve().saturating_add(1))
    }

    /// Take a session slot for a session of the profile `profile`, of rank
    /// `rank`, that sessiond starts at boot, with no interface: its entry
    /// busy and holding no cap yet, counted against no quota, and admitted
    /// only when the free slots after it still cover the reserve's unused
    /// part; its key.
    ///
    /// # Errors
    /// [`Refused::Closing`] once the shutdown step has begun;
    /// [`Refused::Full`] when no slot is free to it.
    pub fn open_boot(&mut self, profile: usize, rank: u32) -> Result<u64, Refused>
    {
        if self.closing
        {
            return Err(Refused::Closing);
        }
        if self.sessions.free() < self.unused_reserve().saturating_add(1)
        {
            return Err(Refused::Full);
        }
        self.sessions
            .insert(Session {
                profile,
                rank,
                busy: true,
                ..Session::default()
            })
            .map_err(|_| Refused::Full)
    }

    /// Take a session slot for a session of the profile `profile`, of rank
    /// `rank`, for the interface `interface` names, its entry busy and
    /// holding no cap yet, and count it against the interface's quota and
    /// the reserve; its key.
    ///
    /// # Errors
    /// The [`Refused`] that holds, checked in its order.
    pub fn open(&mut self, interface: u64, profile: usize, rank: u32) -> Result<u64, Refused>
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
                profile,
                rank,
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
        for armed in [session.deadline_ms, session.hangup_ms]
        {
            if armed != 0
            {
                self.armed = self.armed.saturating_sub(1);
            }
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

    /// The view service of the session whose bootstrap identity is
    /// `identity` ended: the key of the session to hang up, its view filled
    /// in. `None` for a session still being made, whose open asks procmgr
    /// once it has filled the entry in, or ends the session on a failed
    /// start, and for no live session.
    #[must_use]
    pub fn view_ended(&self, identity: u64) -> Option<u64>
    {
        let key = self.session_of_identity(identity)?;
        self.sessions
            .get(key)
            .filter(|s| s.view.handle != 0)
            .map(|_| key)
    }

    /// Take the next round of the leader of the session whose bootstrap
    /// identity is `identity`: up to `window` of its named entries, from the
    /// first its rounds have not taken. It has `base` of them, the ones every
    /// leader's rounds carry, then one for each test seed its profile gives
    /// the leader ([`Session::seeds`]), then one for each capability its
    /// entry holds on a server-session endpoint ([`Held::named`]). The last
    /// round, the one that
    /// reaches `total`, takes the per-session SEND out of the entry and
    /// disarms the deadline. `None` when no live session has the identity or
    /// its rounds have ended.
    pub fn take_round(&mut self, identity: u64, base: usize, window: usize) -> Option<Round>
    {
        let key = self.session_of_identity(identity)?;
        let session = self.sessions.get_mut(key)?;
        if session.bootstrap == 0
        {
            return None;
        }
        let seeds = usize::try_from(session.seeds.count_ones()).unwrap_or(usize::MAX);
        let total = base
            .saturating_add(seeds)
            .saturating_add(session.held.named());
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

    /// The earliest armed deadline of a live session, its rounds' or its
    /// hangup's; `None`, without a walk, while none is armed.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64>
    {
        if self.armed == 0
        {
            return None;
        }
        self.sessions
            .iter()
            .flat_map(|(_, s)| [s.deadline_ms, s.hangup_ms])
            .filter(|&deadline| deadline != 0)
            .min()
    }

    /// Retire the first live session one of whose deadlines is armed and at
    /// or before `now_ms`, as [`Self::retire_session`] does: its slot, pinned
    /// for the caller, and which deadline passed, its hangup's first. `None`,
    /// without a walk, while no deadline is armed.
    pub fn retire_expired(&mut self, now_ms: u64) -> Option<(usize, Expired)>
    {
        if self.armed == 0
        {
            return None;
        }
        let passed = |deadline: u64| deadline != 0 && deadline <= now_ms;
        let key = self
            .sessions
            .find(|s| passed(s.deadline_ms) || passed(s.hangup_ms))?;
        let why = if self.sessions.get(key).is_some_and(|s| passed(s.hangup_ms))
        {
            Expired::Hangup
        }
        else
        {
            Expired::Rounds
        };
        self.retire_session(key).map(|slot| (slot, why))
    }

    // ── Owner storage ────────────────────────────────────────────────────

    /// Take vfsd's report of `/data/owners`: whether a mount is there
    /// (`mount`), and the losses it has counted since it started. A loss is a count that
    /// moved, which a coalesced notice may hide, or a mount gone; a return is
    /// a mount there that was not, or one there again after a loss.
    pub fn owners_read(&mut self, mount: OwnersMount, losses: u64) -> OwnersChange
    {
        let present = mount == OwnersMount::Mounted;
        let moved = losses != self.owners_losses;
        let change = OwnersChange {
            lost: moved || (self.owners_present && !present),
            returned: present && (moved || !self.owners_present),
        };
        self.owners_present = present;
        self.owners_losses = losses;
        change
    }

    /// Take a report of `/data/owners` that could not be read: owner
    /// storage counts as absent, so no profile that uses it starts, until a
    /// report is read; no session is hung up, since no loss was reported.
    pub const fn owners_unknown(&mut self)
    {
        self.owners_present = false;
    }

    /// Whether a mount was at `/data/owners` at vfsd's last report.
    #[must_use]
    pub const fn owners_present(&self) -> bool
    {
        self.owners_present
    }

    /// The losses of `/data/owners` counted at vfsd's last report: read
    /// before an owner root is minted, and given to [`Self::owners_held`]
    /// when the session that holds the root is filled in.
    #[must_use]
    pub const fn owners_losses(&self) -> u64
    {
        self.owners_losses
    }

    /// Whether an owner root minted after a report that counted `losses`
    /// stands: a mount is there at the last report and no loss was read
    /// since. A session filled in after a loss it did not see is refused,
    /// since the loss's hangup may have passed its entry.
    #[must_use]
    pub const fn owners_held(&self, losses: u64) -> bool
    {
        self.owners_present && self.owners_losses == losses
    }

    /// Hang up the session `key` names: its end armed at `deadline_ms`
    /// (nonzero), when it is live and not hung up already; `false` when it
    /// is not armed.
    pub fn hang_up(&mut self, key: u64, deadline_ms: u64) -> bool
    {
        let Some(session) = self.sessions.get_mut(key)
        else
        {
            return false;
        };
        if deadline_ms == 0 || session.hangup_ms != 0
        {
            return false;
        }
        session.hangup_ms = deadline_ms;
        self.armed = self.armed.saturating_add(1);
        true
    }

    /// Whether a live session of the profile `profile` has started: a
    /// profile that requires it may be opened.
    #[must_use]
    pub fn has_started(&self, profile: usize) -> bool
    {
        self.sessions
            .iter()
            .any(|(_, s)| s.profile == profile && s.started)
    }

    // ── Restarts ─────────────────────────────────────────────────────────

    /// Whether the profile `profile` will not restart again: the shutdown
    /// step has begun, or no restart of it is left and none is due. A profile
    /// with no restart entry has none.
    #[must_use]
    pub fn restarts_spent(&self, profile: usize) -> bool
    {
        self.closing
            || self
                .restarts
                .get(profile)
                .is_none_or(|r| r.left == 0 && r.due_ms == 0)
    }

    /// Charge an end of a session of the profile `profile` to its restarts
    /// at `now_ms`: when the shutdown step has not begun and one is left,
    /// spend it and make the next restart due `backoff_ms` later; whether a
    /// restart is due. A stop is charged as any other end, so a stopped
    /// server does not return at once to the memory it was stopped for.
    pub fn charge_restart(&mut self, profile: usize, now_ms: u64, backoff_ms: u64) -> bool
    {
        let closing = self.closing;
        let Some(restarts) = self.restarts.get_mut(profile)
        else
        {
            return false;
        };
        if closing || restarts.left == 0 || restarts.due_ms != 0
        {
            return false;
        }
        restarts.left = restarts.left.saturating_sub(1);
        restarts.due_ms = now_ms.saturating_add(backoff_ms).max(1);
        true
    }

    /// The earliest restart due; `None` when none is.
    #[must_use]
    pub fn next_restart(&self) -> Option<u64>
    {
        self.restarts
            .iter()
            .map(|r| r.due_ms)
            .filter(|&due| due != 0)
            .min()
    }

    /// Take the first restart due at or before `now_ms`: its profile's
    /// index, the restart no longer due. `None` when none is due, and once
    /// the shutdown step has begun.
    pub fn take_due_restart(&mut self, now_ms: u64) -> Option<usize>
    {
        if self.closing
        {
            return None;
        }
        let profile = self
            .restarts
            .iter()
            .position(|r| r.due_ms != 0 && r.due_ms <= now_ms)?;
        if let Some(restarts) = self.restarts.get_mut(profile)
        {
            restarts.due_ms = 0;
        }
        Some(profile)
    }

    /// Hold the start of the profile `profile`, at boot or a restart, which
    /// a profile it requires with no started session, or the absence of
    /// owner storage it uses, keeps from starting, until [`Self::take_ready`]
    /// finds it ready. A restart it holds was spent when the session ended,
    /// so the wait spends none. Nothing is held once the shutdown step has
    /// begun.
    pub fn hold_start(&mut self, profile: usize)
    {
        let closing = self.closing;
        if let Some(restarts) = self.restarts.get_mut(profile)
        {
            restarts.waiting = !closing;
        }
    }

    /// Whether the profile `profile` may start now: each of its `requires`
    /// has a started session, and owner storage is present when its
    /// sessions use it (`storage`).
    #[must_use]
    pub fn may_start(&self, requires: &[usize], storage: OwnerStorage) -> bool
    {
        (storage == OwnerStorage::Unused || self.owners_present)
            && requires.iter().all(|&req| self.has_started(req))
    }

    /// Take the first profile whose start is held ([`Self::hold_start`])
    /// and which may start ([`Self::may_start`]), `profile_of` giving each
    /// profile's `requires` and whether it uses owner storage: its index, no
    /// longer held. `None` when none is ready, and once the shutdown step has
    /// begun.
    pub fn take_ready<'a>(
        &mut self,
        profile_of: impl Fn(usize) -> (&'a [usize], OwnerStorage),
    ) -> Option<usize>
    {
        if self.closing
        {
            return None;
        }
        let profile = (0..self.restarts.len()).find(|&profile| {
            let (requires, storage) = profile_of(profile);
            self.restarts.get(profile).is_some_and(|r| r.waiting)
                && self.may_start(requires, storage)
        })?;
        if let Some(restarts) = self.restarts.get_mut(profile)
        {
            restarts.waiting = false;
        }
        Some(profile)
    }

    /// Begin the shutdown step: no open is admitted from now on, every
    /// restart due is dropped, its restart spent, and every start waiting
    /// for a profile it requires is dropped.
    pub fn close(&mut self)
    {
        self.closing = true;
        for restarts in &mut self.restarts
        {
            restarts.due_ms = 0;
            restarts.waiting = false;
        }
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
        let keys: Vec<u64> = (0..3).map(|_| t.open(other, 0, 0).unwrap()).collect();
        assert_eq!(t.open(other, 0, 0), Err(Refused::Quota));
        assert_eq!(t.interfaces.get(other).unwrap().sessions, 3);
        end(&mut t, keys[1]);
        assert_eq!(t.interfaces.get(other).unwrap().sessions, 2);
        t.open(other, 0, 0).unwrap();
    }

    // Defect caught: an interface without the console right taking the last
    // free slots, so a local-console login is refused when the table cannot
    // grow.
    #[test]
    fn the_console_reserve_is_kept_from_other_interfaces()
    {
        let (mut t, other, console) = tables(4);
        // Four slots, two of them the console's: two for anyone else.
        t.open(other, 0, 0).unwrap();
        t.open(other, 0, 0).unwrap();
        assert_eq!(t.open(other, 0, 0), Err(Refused::Full));
        assert_eq!(t.room_wanted(other), Some(8));
        let first = t.open(console, 0, 0).unwrap();
        t.open(console, 0, 0).unwrap();
        assert_eq!(t.open(console, 0, 0), Err(Refused::Full));
        assert_eq!(t.room_wanted(console), Some(8));
        // A console session that ends gives its slot back to the console's
        // reserve, not to the others.
        end(&mut t, first);
        assert_eq!(t.open(other, 0, 0), Err(Refused::Full));
        t.open(console, 0, 0).unwrap();
    }

    #[test]
    fn a_console_session_past_the_reserve_counts_as_any_other()
    {
        let (mut t, other, console) = tables(5);
        for _ in 0..3
        {
            t.open(console, 0, 0).unwrap();
        }
        // The reserve is used, so the two free slots are anyone's.
        assert_eq!(t.room_wanted(other), None);
        t.open(other, 0, 0).unwrap();
        t.open(other, 0, 0).unwrap();
        assert_eq!(t.open(other, 0, 0), Err(Refused::Full));
    }

    #[test]
    fn an_open_names_a_live_interface_and_none_after_closing()
    {
        let (mut t, other, _) = tables(8);
        assert_eq!(t.open(other ^ 1, 0, 0), Err(Refused::UnknownInterface));
        let slot = t.interfaces.retire(other).unwrap();
        let _ = t.interfaces.unpin(slot);
        assert_eq!(t.open(other, 0, 0), Err(Refused::UnknownInterface));
        assert_eq!(t.room_wanted(other), None);
        let (mut t, other, console) = tables(8);
        let key = t.open(other, 0, 0).unwrap();
        t.close();
        assert!(t.is_closing());
        assert_eq!(t.open(console, 0, 0), Err(Refused::Closing));
        // Closing retires nothing by itself; the shutdown step does.
        assert!(t.sessions.get(key).is_some());
        let slot = t.retire_first(|_| true).unwrap();
        assert_eq!(t.sessions.unpin(slot).map(|s| s.interface), Some(other));
        assert_eq!(t.retire_first(|_| true), None);
        // A power-off that did not take effect admits opens again.
        t.reopen();
        assert!(!t.is_closing());
        t.open(console, 0, 0).unwrap();
    }

    // Defect caught: a boot session counted against an interface's quota,
    // or taking the console's reserve, or opened after the shutdown step
    // began.
    #[test]
    fn a_boot_session_has_no_interface_and_leaves_the_reserve()
    {
        let (mut t, other, _) = tables(3);
        let key = t.open_boot(4, 9).unwrap();
        let session = *t.sessions.get(key).unwrap();
        assert_eq!(
            (session.interface, session.profile, session.rank),
            (0, 4, 9)
        );
        assert_eq!(t.interfaces.get(other).unwrap().sessions, 0);
        // One slot is left, the console's reserve wants two.
        assert_eq!(t.open_boot(4, 9), Err(Refused::Full));
        assert_eq!(t.room_wanted_boot(), Some(6));
        // An interface's end retires none of the boot sessions.
        assert_eq!(t.retire_first(|s| s.interface == other), None);
        t.close();
        assert_eq!(t.open_boot(4, 9), Err(Refused::Closing));
    }

    // Defect caught: a profile that requires another opened while that
    // one's session has not started, or still after it ended.
    #[test]
    fn a_profile_has_started_while_a_started_session_of_it_lives()
    {
        let (mut t, _, _) = tables(8);
        let key = t.open_boot(2, 0).unwrap();
        assert!(!t.has_started(2));
        t.sessions.get_mut(key).unwrap().started = true;
        assert!(t.has_started(2));
        assert!(!t.has_started(1));
        end(&mut t, key);
        assert!(!t.has_started(2));
    }

    // Defect caught: a restart past the profile's limit, a stop or an end
    // not charged, two restarts due at once for one profile, or a restart
    // due once the shutdown step began.
    #[test]
    fn each_end_spends_one_restart_until_none_is_left()
    {
        let (mut t, _, _) = tables(8);
        t.restarts = vec![Restarts::default(), Restarts::new(2)];
        assert!(!t.charge_restart(0, 10, 5), "a profile with no restart");
        assert!(!t.charge_restart(7, 10, 5), "no such profile");
        assert!(t.charge_restart(1, 10, 5));
        assert!(!t.charge_restart(1, 11, 5), "one restart due at a time");
        assert_eq!(t.next_restart(), Some(15));
        assert_eq!(t.take_due_restart(14), None);
        assert_eq!(t.take_due_restart(15), Some(1));
        assert_eq!(t.next_restart(), None);
        assert!(t.charge_restart(1, 20, 5));
        assert_eq!(t.take_due_restart(25), Some(1));
        assert!(!t.charge_restart(1, 30, 5), "the limit is spent");
        assert_eq!(t.restarts[1].left, 0);
        let (mut t, _, _) = tables(8);
        t.restarts = vec![Restarts::new(3)];
        assert!(t.charge_restart(0, 10, 5));
        t.close();
        assert_eq!(t.next_restart(), None, "the shutdown drops a due restart");
        assert_eq!(t.take_due_restart(u64::MAX), None);
        assert!(!t.charge_restart(0, 20, 5));
        assert_eq!(t.restarts[0].left, 2);
    }

    // Defect caught: a boot profile whose start or restart came while a
    // profile it requires had no started session never started, or started
    // before that profile had, or twice, or once the shutdown step began.
    #[test]
    fn a_waiting_start_is_taken_once_what_it_requires_has_started()
    {
        let requirements: [&[usize]; 3] = [&[], &[0], &[0, 1]];
        let of = |profile: usize| {
            (
                requirements.get(profile).copied().unwrap_or_default(),
                OwnerStorage::Unused,
            )
        };
        let (mut t, _, _) = tables(8);
        t.restarts = vec![Restarts::new(1), Restarts::new(1), Restarts::default()];
        assert_eq!(t.take_ready(of), None, "nothing waits");
        t.hold_start(1);
        t.hold_start(2);
        t.hold_start(9);
        assert_eq!(t.take_ready(of), None, "profile 0 has no session");
        let required = t.open_boot(0, 0).unwrap();
        assert_eq!(t.take_ready(of), None, "profile 0 has not started");
        t.sessions.get_mut(required).unwrap().started = true;
        assert_eq!(t.take_ready(of), Some(1));
        assert_eq!(t.take_ready(of), None, "profile 1 is taken once");
        let dependent = t.open_boot(1, 0).unwrap();
        t.sessions.get_mut(dependent).unwrap().started = true;
        assert_eq!(t.take_ready(of), Some(2));
        // A restart taken while its requirement is in its own backoff waits,
        // and its count is not spent again.
        end(&mut t, required);
        end(&mut t, dependent);
        assert!(t.charge_restart(1, 10, 5));
        assert_eq!(t.take_due_restart(15), Some(1));
        t.hold_start(1);
        assert_eq!(t.take_ready(of), None, "profile 0 is down");
        assert_eq!(t.restarts[1].left, 0);
        let required = t.open_boot(0, 0).unwrap();
        t.sessions.get_mut(required).unwrap().started = true;
        assert_eq!(t.take_ready(of), Some(1));
        t.hold_start(1);
        t.close();
        assert!(!t.restarts[1].waiting, "the shutdown drops a waiting start");
        assert_eq!(t.take_ready(of), None);
        t.hold_start(2);
        assert!(!t.restarts[2].waiting, "nothing waits once closing");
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
        let key = t.open(other, 0, 0).unwrap();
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

    // Defect caught: a server's endpoints closed while a restart of it is
    // still due or left, or kept open once none will come.
    #[test]
    fn restarts_are_spent_only_with_none_left_and_none_due_or_when_closing()
    {
        let mut t = Tables::new(0, LIMITS);
        t.restarts = vec![Restarts::new(1), Restarts::default()];
        assert!(!t.restarts_spent(0), "one is left");
        assert!(t.charge_restart(0, 10, 5));
        assert!(!t.restarts_spent(0), "the last is due");
        assert_eq!(t.take_due_restart(15), Some(0));
        assert!(t.restarts_spent(0));
        assert!(t.restarts_spent(1), "none was ever left");
        assert!(t.restarts_spent(2), "no entry");
        let mut closing = Tables::new(0, LIMITS);
        closing.restarts = vec![Restarts::new(1)];
        closing.close();
        assert!(closing.restarts_spent(0));
    }

    // Defect caught: a session's held capabilities on server-session
    // endpoints left out of its rounds' total, so its leader's last round
    // ends before they are given, or counted for another session.
    #[test]
    fn rounds_carry_the_session_s_held_capabilities_after_the_base()
    {
        let (mut t, key) = with_rounds();
        let identity = crate::bootstrap_identity(key);
        {
            let held = &mut t.sessions.get_mut(key).unwrap().held;
            held.served[0] = 30;
            held.used[2] = 31;
        }
        let first = t.take_round(identity, 3, 4).unwrap();
        assert_eq!((first.from, first.count, first.ended), (0, 4, 0));
        let last = t.take_round(identity, 3, 4).unwrap();
        assert_eq!((last.from, last.count, last.ended), (4, 1, 7));
        assert!(t.take_round(identity, 3, 4).is_none());
    }

    // Defect caught: the test seeds a profile gives its leader left out of
    // its rounds' total, so its last round ends before they are given.
    #[test]
    fn rounds_carry_the_profile_s_test_seeds_after_the_base()
    {
        let (mut t, key) = with_rounds();
        let identity = crate::bootstrap_identity(key);
        t.sessions.get_mut(key).unwrap().seeds = 0b1110;
        let first = t.take_round(identity, 2, 4).unwrap();
        assert_eq!((first.from, first.count, first.ended), (0, 4, 0));
        let last = t.take_round(identity, 2, 4).unwrap();
        assert_eq!((last.from, last.count, last.ended), (4, 1, 7));
        assert!(t.take_round(identity, 2, 4).is_none());
    }

    // Defect caught: the end of a view service its open destroyed on a
    // failed start hanging up the session the open ends, or a filled-in
    // session's view service's end, or another session's, mistaken.
    #[test]
    fn a_view_service_end_hangs_up_a_filled_in_session_alone()
    {
        let (mut t, key) = with_rounds();
        let identity = crate::bootstrap_identity(key);
        assert_eq!(t.view_ended(identity), None);
        t.sessions.get_mut(key).unwrap().view.handle = 9;
        assert_eq!(t.view_ended(identity), Some(key));
        assert_eq!(t.view_ended(identity ^ 1), None);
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
        let (slot, why) = t.retire_expired(100).unwrap();
        assert_eq!(why, Expired::Rounds);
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

    // Defect caught: a loss hidden by coalesced notice bits (the mount back
    // before sessiond read the state) not hanging up the sessions whose owner
    // roots died, or a first report of a mount read as no return, so a start
    // held for it stays held.
    #[test]
    fn an_owners_report_reads_a_moved_count_as_a_loss()
    {
        let (mut t, _, _) = tables(4);
        assert!(!t.owners_present());
        let none = OwnersChange::default();
        let back = OwnersChange {
            lost: false,
            returned: true,
        };
        let gone = OwnersChange {
            lost: true,
            returned: false,
        };
        assert_eq!(
            t.owners_read(OwnersMount::Mounted, 0),
            back,
            "the first report of a mount"
        );
        assert!(t.owners_present());
        assert_eq!(t.owners_read(OwnersMount::Mounted, 0), none);
        assert_eq!(t.owners_read(OwnersMount::Absent, 1), gone);
        assert!(!t.owners_present());
        assert_eq!(t.owners_read(OwnersMount::Absent, 1), none);
        assert_eq!(t.owners_read(OwnersMount::Mounted, 1), back);
        assert_eq!(
            t.owners_read(OwnersMount::Mounted, 2),
            OwnersChange {
                lost: true,
                returned: true,
            },
            "a loss and a return between two reads"
        );
        assert_eq!(
            t.owners_read(OwnersMount::Absent, 2),
            gone,
            "a mount gone uncounted yet"
        );
        // A report that could not be read holds starts and hangs up nothing;
        // the next one read decides.
        assert_eq!(t.owners_read(OwnersMount::Mounted, 2), back);
        t.owners_unknown();
        assert!(!t.owners_present());
        assert_eq!(t.owners_read(OwnersMount::Mounted, 2), back);
        // A restarted sessiond's first read of a count vfsd has moved hangs up
        // nothing it holds, and is a loss all the same.
        let (mut t, _, _) = tables(4);
        assert_eq!(t.owners_read(OwnersMount::Absent, 3), gone);
    }

    // Defect caught: a session whose owner root was minted before a loss,
    // and filled in after the loss's hangup passed its entry, starting with
    // that root on a lost mount and never hung up.
    #[test]
    fn an_owner_root_minted_before_a_loss_does_not_stand()
    {
        let (mut t, _, _) = tables(4);
        let _ = t.owners_read(OwnersMount::Mounted, 0);
        let losses = t.owners_losses();
        assert!(t.owners_held(losses));
        let _ = t.owners_read(OwnersMount::Absent, 1);
        assert!(!t.owners_held(losses), "a loss read since");
        let _ = t.owners_read(OwnersMount::Mounted, 1);
        assert!(!t.owners_held(losses), "a loss and a return read since");
        assert!(
            t.owners_held(t.owners_losses()),
            "a root minted after the return"
        );
        t.owners_unknown();
        assert!(!t.owners_held(t.owners_losses()), "a report not read");
    }

    // Defect caught: a start held for owner storage taken while it is absent,
    // or kept held once it is back, or a profile without owner storage held
    // by its absence.
    #[test]
    fn a_start_held_for_owner_storage_is_taken_on_its_return()
    {
        let of = |profile: usize| {
            let storage = if profile == 0
            {
                OwnerStorage::Used
            }
            else
            {
                OwnerStorage::Unused
            };
            (&[][..], storage)
        };
        let (mut t, _, _) = tables(4);
        t.restarts = vec![Restarts::new(1), Restarts::new(1)];
        assert!(!t.may_start(&[], OwnerStorage::Used));
        assert!(t.may_start(&[], OwnerStorage::Unused));
        t.hold_start(0);
        t.hold_start(1);
        assert_eq!(t.take_ready(of), Some(1), "profile 1 uses no owner storage");
        assert_eq!(t.take_ready(of), None, "owner storage is absent");
        let _ = t.owners_read(OwnersMount::Mounted, 0);
        assert_eq!(t.take_ready(of), Some(0));
        assert_eq!(t.take_ready(of), None);
        let _ = t.owners_read(OwnersMount::Absent, 1);
        assert!(!t.may_start(&[], OwnerStorage::Used));
    }

    // Defect caught: a hung-up session never ended, ended by its rounds'
    // deadline's reckoning, or its hangup still counted after it ended, so a
    // later wait is bounded by a deadline no session holds.
    #[test]
    fn a_hung_up_session_ends_at_its_grace()
    {
        let (mut t, key) = with_rounds();
        assert!(t.arm(key, 500));
        assert!(t.hang_up(key, 100));
        assert!(!t.hang_up(key, 50), "hung up twice");
        assert!(!t.hang_up(key ^ 1, 50), "no session has the key");
        assert_eq!(t.next_deadline(), Some(100));
        assert_eq!(t.retire_expired(99), None);
        let (slot, why) = t.retire_expired(100).unwrap();
        assert_eq!(why, Expired::Hangup);
        assert_eq!(t.next_deadline(), None, "both deadlines leave with it");
        assert_eq!(t.retire_expired(u64::MAX), None);
        let _ = t.sessions.unpin(slot);
        // The rounds' end disarms their deadline and leaves the hangup's.
        let (mut t, key) = with_rounds();
        assert!(t.arm(key, 500));
        assert!(t.hang_up(key, 900));
        let round = t.take_round(crate::bootstrap_identity(key), 0, 4).unwrap();
        assert!(round.done());
        assert_eq!(t.next_deadline(), Some(900));
        assert_eq!(t.retire_expired(899), None);
        assert_eq!(
            t.retire_expired(900).map(|(_, why)| why),
            Some(Expired::Hangup)
        );
        assert_eq!(t.next_deadline(), None);
    }
}
