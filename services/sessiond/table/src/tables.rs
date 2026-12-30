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
//! - **Quota.** A badge holds at most [`Limits::sessions_per_badge`]
//!   sessions, over all its interfaces, so no holder of an operator SEND
//!   fills the table by registering under more nonces.
//! - **Console reserve.** [`Limits::console_sessions`] slots are kept for the
//!   sessions of interfaces that registered with the console right: an open
//!   from any other interface is admitted only when the free slots after it
//!   still cover the part of the reserve the console does not use, so a
//!   local-console login finds a slot when the table cannot grow.
//! - **Restart reserve.** One slot is kept for each profile that restarts
//!   and has no live session, until it will not start again
//!   ([`Restarts::reserved`]): every open but such a profile's own at boot
//!   or a restart is admitted only when the free slots after it still cover
//!   the reserve's unused part, so a server's restart finds a slot when the
//!   table cannot grow, and a server whose restarts are spent keeps none.
//! - **Closing.** Once the shutdown step has begun ([`Tables::close`]), no
//!   open is admitted, and no session is restarted.
//!
//! An interface is its badge's, named by the badge and the nonce it chose, so
//! a nonce means nothing on another badge ([`Tables::interface_of`]). The
//! interface table, whose room is fixed, is shared the same way: a badge holds
//! at most [`Limits::interfaces_per_badge`] interfaces, and
//! [`Limits::console_interfaces`] slots are kept for interfaces with the
//! console right ([`Tables::register`]).
//!
//! A request that waits on another process holds one of [`IN_FLIGHT`] places
//! while it is served ([`Tables::admit`]), one place a badge, and one of them
//! is kept for a badge with the console right: so requests on operator SENDs
//! hold that many of sessiond's service threads at most, however many are
//! sent.
//!
//! A session sessiond starts at boot ([`Tables::open_boot`]) has no
//! interface: it counts against no quota and takes no slot of the console's
//! reserve.
//! Each session names its profile by the index sessiond gave it at load; a
//! profile that restarts has its count of restarts left and the time of its
//! next restart here ([`Restarts`]), and a boot profile whose start waits
//! for a profile it requires to start is marked there.
//!
//! A session's view service, and its leader's resolvers of revoke-shaped
//! endpoints, are named by its bootstrap identity
//! ([`crate::bootstrap_identity`]), which badges what sessiond gives them on
//! its own endpoints; [`Tables::session_of_identity`] finds the session it
//! names.
//!
//! The tables keep what vfsd last reported of `/data/owners`
//! ([`Tables::owners_read`]): while no mount is there, a profile that uses
//! owner storage takes no slot, and its start at boot or on a restart is held
//! until one is again. A loss hangs up every session that holds owner storage
//! ([`Session::owner_root`]); its end is bounded by a deadline,
//! [`Session::hangup_ms`]: a count of the armed deadlines keeps
//! [`Tables::next_deadline`] free while none is armed, and
//! [`Tables::retire_expired`] retires a session whose deadline has passed.

use crate::held::{Held, SERVED_MAX, USED_MAX};
use crate::slots::Slots;

/// The requests that wait on another process served at once
/// ([`Tables::admit`]).
pub const IN_FLIGHT: usize = 2;

/// The places of [`IN_FLIGHT`] kept for a badge with the console right.
const CONSOLE_IN_FLIGHT: usize = 1;

/// The reserve whose class a session's slot is of.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Reserve
{
    /// Neither: an ordinary slot.
    #[default]
    None,
    /// The console reserve's: a session of the console interface.
    Console,
    /// The restart reserve's: a session of a profile that restarts.
    Restart,
}

/// Why a session was hung up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum HangUp
{
    /// Its view service ended, or sessiond ended it otherwise.
    #[default]
    Other,
    /// `/data/owners` was lost: its end is charged to no restart.
    OwnersLost,
}

/// A session: its leader, created and maybe started.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Session
{
    /// The key of its interface in the interface table; 0, which no key is,
    /// for a session started at boot.
    pub interface: u64,
    /// The badge of its interface, which its session is counted against
    /// ([`Limits::sessions_per_badge`]); 0, which no operator SEND carries,
    /// for a session started at boot.
    pub badge: u64,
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
    /// The leader's job-root capability (`procmgr_labels::JOB_ROOT`), which
    /// lists and destroys the jobs the leader starts; 0 until the open has
    /// made it.
    pub jobs: u64,
    /// Whether `START_SESSION` started the leader.
    pub started: bool,
    /// The reserve whose class its slot is of.
    pub reserve: Reserve,
    /// Why it was hung up: for the loss of `/data/owners`, its end is
    /// charged to no restart ([`Tables::hang_up`]).
    pub hung_up: HangUp,
    /// Whether a request of its interface's is working on it: an open that
    /// has not made its leader yet, or a `SESSION_STDIO` or `START_SESSION`
    /// in its call to procmgr. No second such request takes it meanwhile.
    pub busy: bool,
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
    /// The session's vfsd root, at `/`, from which its view service composes
    /// its view; 0 until the open has made it.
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
    /// (`viewd_labels::RESOLVER`), a copy of which the leader's granted table
    /// holds.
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

impl ViewCaps
{
    /// How many capabilities [`Self::caps`] lists.
    pub const CAPS: usize = 8;

    /// Every capability sessiond holds of the view service. The destructure
    /// names each field, so a field added to `ViewCaps` fails the build here
    /// until it is listed or set aside, and [`Self::CAPS`], which
    /// sessiond's `CSpace` headroom counts, follows the list.
    #[must_use]
    pub const fn caps(&self) -> [u64; Self::CAPS]
    {
        let Self {
            handle,
            request,
            namespace,
            root,
            resolver,
            tmpfs,
            apps,
            scratch,
        } = *self;
        [
            handle, request, namespace, root, resolver, tmpfs, apps, scratch,
        ]
    }
}

/// How many of a [`Session`]'s own fields are capabilities, its held parents
/// and its view's apart.
const SESSION_OWN_CAPS: usize = 12;

impl Session
{
    /// How many capabilities [`Self::caps`] lists: the session's own, its
    /// parents on server-session endpoints, up to [`SERVED_MAX`] and twice
    /// [`USED_MAX`] (a used parent and a resolved one), and its view's.
    pub const CAPS: usize = SESSION_OWN_CAPS + SERVED_MAX + 2 * USED_MAX + ViewCaps::CAPS;

    /// Every capability the entry keeps, 0 for one not made: what one
    /// session's entry holds of sessiond's `CSpace` for the session's life
    /// (services/sessiond/src/headroom.rs). The destructure names each
    /// field, so a field added to `Session` fails the build here until it is
    /// listed as a capability or set aside as none, and [`Self::CAPS`]
    /// follows the list.
    #[expect(
        clippy::unneeded_field_pattern,
        reason = "each field that is no capability is named, not left to `..`, so a field \
                  added to `Session` fails the build until it is classified"
    )]
    pub fn caps(&self) -> impl Iterator<Item = u64>
    {
        let Self {
            interface: _,
            badge: _,
            profile: _,
            rank: _,
            node,
            services_node,
            jobs_node,
            handle,
            jobs,
            started: _,
            reserve: _,
            hung_up: _,
            busy: _,
            vfsd_endpoint,
            vfsd_parent,
            vfsd_session: _,
            vfsd_root,
            owner_root,
            log_endpoint,
            log_parent,
            tree,
            hangup_ms: _,
            held,
            view,
        } = *self;
        let own: [u64; SESSION_OWN_CAPS] = [
            node,
            services_node,
            jobs_node,
            handle,
            jobs,
            vfsd_endpoint,
            vfsd_parent,
            vfsd_root,
            owner_root,
            log_endpoint,
            log_parent,
            tree,
        ];
        own.into_iter()
            .chain(held.served)
            .chain(held.used)
            .chain(held.resolved)
            .chain(view.caps())
    }
}

/// A registered interface.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Interface
{
    /// The badge of the SEND it registered on, which it is counted against
    /// ([`Limits::interfaces_per_badge`]).
    pub badge: u64,
    /// The nonce it named itself by, its own among its badge's interfaces.
    pub nonce: u64,
    /// A RECV cap on the queue procmgr posts its end to.
    pub end_queue: u64,
    /// Whether it registered with the console right.
    pub console: bool,
    /// The id image policy binds profiles to it by
    /// (`sessiond_labels::interface_id`); `None` for an interface whose
    /// rights give none, which opens no profile.
    pub id: Option<&'static str>,
}

/// The bounds a registration and an open meet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits
{
    /// The interfaces one badge holds at most.
    pub interfaces_per_badge: usize,
    /// The interface slots kept for interfaces with the console right.
    pub console_interfaces: usize,
    /// The sessions one badge holds at most, over all its interfaces.
    pub sessions_per_badge: usize,
    /// The session slots kept for interfaces with the console right.
    pub console_sessions: usize,
}

/// Why a registration took no slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unregistered
{
    /// The nonce is 0, or a live interface of the badge has it.
    Nonce,
    /// The badge holds its quota of interfaces.
    Quota,
    /// No slot is free to this interface: the table is full, or the free
    /// slots are the ones kept for the console.
    Full,
}

/// Whether the end queue of an interface just registered is in the wait set
/// ([`watch_end_queue`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Watched
{
    /// It is: the interface's end wakes a thread.
    Added,
    /// It is not, and no source of it is left: the interface ended meanwhile.
    Ended,
    /// The set refused it, the interface still registered.
    Refused,
}

/// Put the end queue of an interface the caller registered and pinned
/// ([`Tables::register_pinned`]) into the wait set, under the lock the set's
/// members change under, which the caller holds throughout: `add` puts it in
/// and says whether the set took it, `live` whether the interface is still
/// registered, and `remove` takes it out.
///
/// A thread that ends the interface retires it first and then takes its queue
/// out under the same lock. One that came before `add` found no member to
/// take out, so `live` is read after it; one that retires the interface later
/// finds the member.
pub fn watch_end_queue(
    add: impl FnOnce() -> bool,
    live: impl FnOnce() -> bool,
    remove: impl FnOnce(),
) -> Watched
{
    if !add()
    {
        return Watched::Refused;
    }
    if live()
    {
        return Watched::Added;
    }
    remove();
    Watched::Ended
}

/// A request that holds a place while it is served ([`Tables::admit`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flight
{
    /// The badge the request came on.
    pub badge: u64,
    /// Whether that badge carries the console right.
    pub console: bool,
}

/// How a request's work on a session ended ([`Tables::settle`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settled
{
    /// The leader is made, or its stdio installed: not started yet.
    Pending,
    /// The leader was started.
    Started,
}

/// A session [`Tables::hang_up`] hung up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hung
{
    /// Its leader has started: the caller posts it the hangup code.
    Started,
    /// Its leader has not, or a request is starting it: that request posts the
    /// code once the leader has started ([`Tables::settle`]).
    Unstarted,
}

/// Why an open took no slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused
{
    /// The shutdown step has begun.
    Closing,
    /// No live interface has the key.
    UnknownInterface,
    /// The interface's badge holds its quota of sessions.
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
    /// Whether one slot of the restart reserve is kept for the profile's
    /// session: set for a profile that restarts, and cleared once it will not
    /// start again, at an end that leaves no restart left or due, or that
    /// comes once the shutdown step has begun ([`Tables::charge_restart`]),
    /// and when the shutdown step drops its due restart or its held start
    /// ([`Tables::close`]), or a start of it taken before the step began
    /// ([`Tables::open_boot`], [`Tables::hold_start`]).
    pub reserved: bool,
    /// The restarts left; 0 for a profile that does not restart.
    pub left: u32,
    /// When the next restart is due, in milliseconds of sessiond's monotonic
    /// clock; 0 while none is.
    pub due_ms: u64,
    /// Whether the profile's start, at boot or a restart, is held until every
    /// profile it requires has a started session and the owner storage it
    /// uses is present ([`Tables::hold_start`]).
    pub waiting: bool,
    /// Whether the shutdown step dropped the profile's due restart, its held
    /// start or a start of it taken before the step began, and
    /// [`Tables::take_dropped`] has not reported it: the profile will not
    /// start again, so its declared endpoints are to be closed.
    pub dropped: bool,
}

impl Restarts
{
    /// A profile's restarts, `limit` of them in one boot.
    #[must_use]
    pub const fn new(limit: u32) -> Self
    {
        Self {
            reserved: limit != 0,
            left: limit,
            due_ms: 0,
            waiting: false,
            dropped: false,
        }
    }

    /// Drop the profile's start for the shutdown step: it will not start
    /// again, so its slot of the restart reserve is given up, and the drop is
    /// kept for [`Tables::take_dropped`].
    const fn drop_start(&mut self)
    {
        self.due_ms = 0;
        self.waiting = false;
        self.reserved = false;
        self.dropped = true;
    }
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

/// sessiond's sessions and interfaces.
pub struct Tables
{
    /// The sessions, which grow on demand.
    pub sessions: Slots<Session>,
    /// The interfaces, whose room is fixed when sessiond starts.
    pub interfaces: Slots<Interface>,
    /// The restarts of each loaded profile, by its index: set at start for
    /// the image profiles, and replaced once, under the tables' lock, when a
    /// statement is applied, by a longer vector made outside it with the
    /// machine profiles' entries after the image's.
    pub restarts: alloc::vec::Vec<Restarts>,
    limits: Limits,
    /// The live sessions of the console reserve's class.
    console_live: usize,
    /// The live sessions of the restart reserve's class.
    reserved_live: usize,
    /// The armed hangup deadlines of live sessions.
    armed: usize,
    /// The places of the requests being served ([`Self::admit`]).
    flights: [Option<Flight>; IN_FLIGHT],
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
            reserved_live: 0,
            armed: 0,
            flights: [None; IN_FLIGHT],
            closing: false,
            owners_present: false,
            owners_losses: 0,
        }
    }

    /// The key of the live interface `badge` registered under `nonce`;
    /// `None` for a nonce registered on another badge alone.
    #[must_use]
    pub fn interface_of(&self, badge: u64, nonce: u64) -> Option<u64>
    {
        if nonce == 0
        {
            return None;
        }
        self.interfaces
            .find(|i| i.badge == badge && i.nonce == nonce)
    }

    /// Take an interface slot for `interface`, counted against its badge's
    /// quota and, for one without the console right, admitted only when the
    /// free slots after it still cover the slots kept for the console that no
    /// live console interface holds; its key.
    ///
    /// # Errors
    /// The [`Unregistered`] that holds, checked in its order.
    pub fn register(&mut self, interface: Interface) -> Result<u64, Unregistered>
    {
        if interface.nonce == 0
            || self
                .interface_of(interface.badge, interface.nonce)
                .is_some()
        {
            return Err(Unregistered::Nonce);
        }
        let mut theirs = 0usize;
        let mut consoles = 0usize;
        for (_, live) in self.interfaces.iter()
        {
            theirs = theirs.saturating_add(usize::from(live.badge == interface.badge));
            consoles = consoles.saturating_add(usize::from(live.console));
        }
        if theirs >= self.limits.interfaces_per_badge
        {
            return Err(Unregistered::Quota);
        }
        let kept = if interface.console
        {
            0
        }
        else
        {
            self.limits.console_interfaces.saturating_sub(consoles)
        };
        if self.interfaces.free() <= kept
        {
            return Err(Unregistered::Full);
        }
        self.interfaces
            .insert(interface)
            .map_err(|_| Unregistered::Full)
    }

    /// [`Self::register`], the slot pinned for the caller too: its key and the
    /// slot, whose entry the caller may use until it gives the pin up
    /// ([`Slots::unpin`]), though another thread ends the interface meanwhile.
    ///
    /// # Errors
    /// As [`Self::register`].
    pub fn register_pinned(&mut self, interface: Interface) -> Result<(u64, usize), Unregistered>
    {
        let key = self.register(interface)?;
        // A slot just filled is live and has no other pin.
        let slot = self.interfaces.pin(key).ok_or(Unregistered::Full)?;
        Ok((key, slot))
    }

    /// Take a place for `flight`, a request that waits on another process:
    /// `false`, nothing taken, while a request on its badge holds one, while
    /// every place is held, or while the free places are the ones kept for the
    /// console. The caller gives the place up with [`Self::land`].
    #[must_use]
    pub fn admit(&mut self, flight: Flight) -> bool
    {
        if self
            .flights
            .iter()
            .flatten()
            .any(|f| f.badge == flight.badge)
        {
            return false;
        }
        let consoles = self.flights.iter().flatten().filter(|f| f.console).count();
        let free = self.flights.iter().filter(|f| f.is_none()).count();
        let kept = if flight.console
        {
            0
        }
        else
        {
            CONSOLE_IN_FLIGHT.saturating_sub(consoles)
        };
        if free <= kept
        {
            return false;
        }
        let Some(place) = self.flights.iter_mut().find(|f| f.is_none())
        else
        {
            return false;
        };
        *place = Some(flight);
        true
    }

    /// Give up the place [`Self::admit`] took for a request on `badge`.
    pub fn land(&mut self, badge: u64)
    {
        for place in &mut self.flights
        {
            if place.is_some_and(|f| f.badge == badge)
            {
                *place = None;
            }
        }
    }

    /// The live sessions of `badge`'s interfaces.
    fn sessions_of(&self, badge: u64) -> usize
    {
        self.sessions
            .iter()
            .filter(|(_, s)| s.interface != 0 && s.badge == badge)
            .count()
    }

    /// The reserve slots the console does not use.
    fn unused_reserve(&self) -> usize
    {
        self.limits
            .console_sessions
            .saturating_sub(self.console_live)
    }

    /// The restart reserve's slots no live session of its class holds: one
    /// for each profile that restarts, less those of its live sessions.
    fn unused_restart_reserve(&self) -> usize
    {
        self.restarts
            .iter()
            .filter(|r| r.reserved)
            .count()
            .saturating_sub(self.reserved_live)
    }

    /// Whether a session of the profile `profile` is of the restart
    /// reserve's class.
    fn is_reserved(&self, profile: usize) -> bool
    {
        self.restarts.get(profile).is_some_and(|r| r.reserved)
    }

    /// The free session slots an open from `interface` needs: one and the
    /// restart reserve's unused part, and for an interface without the
    /// console right the console reserve's unused part too.
    fn room_for(&self, interface: &Interface) -> usize
    {
        let console = if interface.console
        {
            0
        }
        else
        {
            self.unused_reserve()
        };
        console
            .saturating_add(self.unused_restart_reserve())
            .saturating_add(1)
    }

    /// The free session slots a boot start of the profile `profile` needs:
    /// one and the console reserve's unused part, and for a profile that
    /// does not restart the restart reserve's unused part too.
    fn room_for_boot(&self, profile: usize) -> usize
    {
        let restart = if self.is_reserved(profile)
        {
            0
        }
        else
        {
            self.unused_restart_reserve()
        };
        self.unused_reserve()
            .saturating_add(restart)
            .saturating_add(1)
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

    /// The capacity the session table has to grow to before a session of
    /// the profile `profile` started at boot can take a slot; `None` when it
    /// has the room.
    #[must_use]
    pub fn room_wanted_boot(&self, profile: usize) -> Option<usize>
    {
        self.sessions.wants(self.room_for_boot(profile))
    }

    /// Take a session slot for a session of the profile `profile`, of rank
    /// `rank`, that sessiond starts at boot, with no interface: its entry
    /// busy and holding no cap yet, counted against no quota, and admitted
    /// only when the free slots after it still cover the console reserve's
    /// unused part, and the restart reserve's unless the profile restarts;
    /// its key.
    ///
    /// # Errors
    /// [`Refused::Closing`] once the shutdown step has begun, the start
    /// dropped, the profile's slot of the restart reserve given up
    /// ([`Restarts::reserved`]) and the drop kept for
    /// [`Self::take_dropped`]; [`Refused::Full`] when no slot is free to it,
    /// which leaves its restarts as they were, for the caller to charge
    /// ([`Self::charge_restart`]).
    pub fn open_boot(&mut self, profile: usize, rank: u32) -> Result<u64, Refused>
    {
        if self.closing
        {
            // The start is dropped, and no session of the profile lives.
            if let Some(restarts) = self.restarts.get_mut(profile)
            {
                restarts.drop_start();
            }
            return Err(Refused::Closing);
        }
        if self.sessions.free() < self.room_for_boot(profile)
        {
            return Err(Refused::Full);
        }
        let reserved = self.is_reserved(profile);
        let key = self
            .sessions
            .insert(Session {
                profile,
                rank,
                reserve: if reserved
                {
                    Reserve::Restart
                }
                else
                {
                    Reserve::None
                },
                busy: true,
                ..Session::default()
            })
            .map_err(|_| Refused::Full)?;
        if reserved
        {
            self.reserved_live = self.reserved_live.saturating_add(1);
        }
        Ok(key)
    }

    /// Take a session slot for a session of the profile `profile`, of rank
    /// `rank`, for the interface `interface` names, its entry busy and
    /// holding no cap yet, counted against the quota of the interface's badge
    /// and the reserve; its key.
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
        if self.sessions_of(entry.badge) >= self.limits.sessions_per_badge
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
                badge: entry.badge,
                profile,
                rank,
                reserve: if entry.console
                {
                    Reserve::Console
                }
                else
                {
                    Reserve::None
                },
                busy: true,
                ..Session::default()
            })
            .map_err(|_| Refused::Full)?;
        if entry.console
        {
            self.console_live = self.console_live.saturating_add(1);
        }
        Ok(key)
    }

    /// Retire the session `key` names, as [`Slots::retire`] does, and stop
    /// counting it against its badge's quota and the reserve; its slot,
    /// pinned for the caller, who ends what its entry holds and unpins it.
    pub fn retire_session(&mut self, key: u64) -> Option<usize>
    {
        let slot = self.sessions.retire(key)?;
        let session = *self.sessions.at(slot)?;
        match session.reserve
        {
            Reserve::Console => self.console_live = self.console_live.saturating_sub(1),
            Reserve::Restart => self.reserved_live = self.reserved_live.saturating_sub(1),
            Reserve::None =>
            {}
        }
        if session.hangup_ms != 0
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

    // ── Bootstrap identities and deadlines ──────────────────────────────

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

    /// The earliest armed hangup deadline of a live session; `None`, without
    /// a walk, while none is armed.
    #[must_use]
    pub fn next_deadline(&self) -> Option<u64>
    {
        if self.armed == 0
        {
            return None;
        }
        self.sessions
            .iter()
            .map(|(_, s)| s.hangup_ms)
            .filter(|&deadline| deadline != 0)
            .min()
    }

    /// Retire the first live session whose hangup deadline is armed and at or
    /// before `now_ms`, as [`Self::retire_session`] does: its slot, pinned for
    /// the caller. `None`, without a walk, while no deadline is armed.
    pub fn retire_expired(&mut self, now_ms: u64) -> Option<usize>
    {
        if self.armed == 0
        {
            return None;
        }
        let key = self
            .sessions
            .find(|s| s.hangup_ms != 0 && s.hangup_ms <= now_ms)?;
        self.retire_session(key)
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
    /// (nonzero), when it is live and not hung up already, marked
    /// [`Session::hung_up`] with `why`; `None` when it is not armed, and
    /// otherwise who posts its leader the hangup code. Whether the leader has
    /// started is read under the lock that arms the deadline, and a leader
    /// started later finds it armed ([`Self::settle`]), so each started
    /// leader is posted the code exactly once.
    pub fn hang_up(&mut self, key: u64, deadline_ms: u64, why: HangUp) -> Option<Hung>
    {
        let session = self.sessions.get_mut(key)?;
        if deadline_ms == 0 || session.hangup_ms != 0
        {
            return None;
        }
        session.hangup_ms = deadline_ms;
        session.hung_up = why;
        self.armed = self.armed.saturating_add(1);
        Some(
            if session.started
            {
                Hung::Started
            }
            else
            {
                Hung::Unstarted
            },
        )
    }

    /// Take the session `key` names for a request's work: its slot, pinned,
    /// its entry busy, when it is of the interface `interface` (0: it was
    /// started at boot), has not started, is not hung up, and no other
    /// request works on it. The caller gives it back with [`Self::settle`] and
    /// an unpin.
    pub fn claim(&mut self, key: u64, interface: u64) -> Option<usize>
    {
        self.sessions
            .get(key)
            .filter(|s| s.interface == interface && !s.started && !s.busy && s.hangup_ms == 0)?;
        let slot = self.sessions.pin(key)?;
        self.sessions.get_mut(key)?.busy = true;
        Some(slot)
    }

    /// End a request's work on the session `key` names: no longer busy, and
    /// started when `settled` says so. Whether the caller now posts the leader
    /// the hangup code: the session was hung up while the request started it,
    /// and the hangup found no started leader ([`Self::hang_up`]).
    #[must_use]
    pub fn settle(&mut self, key: u64, settled: Settled) -> bool
    {
        let Some(session) = self.sessions.get_mut(key)
        else
        {
            return false;
        };
        session.busy = false;
        if settled == Settled::Pending || session.started
        {
            return false;
        }
        session.started = true;
        session.hangup_ms != 0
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

    /// Charge an end of a session of the profile `profile`, or a start of it
    /// refused for want of a slot ([`Refused::Full`]), to its restarts at
    /// `now_ms`: when the shutdown step has not begun and one is left, spend
    /// it and make the next restart due `backoff_ms` later; whether a restart
    /// is due. A stop is charged as any other end, so a stopped server does
    /// not return at once to the memory it was stopped for. A charge after
    /// which the profile will not start again, none left and none due or the
    /// shutdown step begun, gives up its slot of the restart reserve
    /// ([`Restarts::reserved`]).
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
            if closing || restarts.due_ms == 0
            {
                restarts.reserved = false;
            }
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
    /// begun: the start is dropped, and the profile, which will not start
    /// again, gives up its slot of the restart reserve
    /// ([`Restarts::reserved`]) and is reported by [`Self::take_dropped`].
    pub fn hold_start(&mut self, profile: usize)
    {
        let closing = self.closing;
        if let Some(restarts) = self.restarts.get_mut(profile)
        {
            if closing
            {
                restarts.drop_start();
            }
            else
            {
                restarts.waiting = true;
            }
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
    /// for a profile it requires is dropped; a profile whose restart or
    /// start is dropped will not start again, gives up its slot of the
    /// restart reserve ([`Restarts::reserved`]) and is reported by
    /// [`Self::take_dropped`].
    pub fn close(&mut self)
    {
        self.closing = true;
        for restarts in &mut self.restarts
        {
            if restarts.due_ms != 0 || restarts.waiting
            {
                restarts.drop_start();
            }
        }
    }

    /// Take the first profile whose start the shutdown step dropped and that
    /// was not reported yet: its index. It will not start again, also once
    /// [`Self::reopen`] admits opens, so its declared endpoints are closed.
    /// `None` when none is left.
    pub fn take_dropped(&mut self) -> Option<usize>
    {
        let (profile, restarts) = self
            .restarts
            .iter_mut()
            .enumerate()
            .find(|(_, restarts)| restarts.dropped)?;
        restarts.dropped = false;
        Some(profile)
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
        interfaces_per_badge: 2,
        console_interfaces: 1,
        sessions_per_badge: 3,
        console_sessions: 2,
    };

    /// The badge of the interface without the console right.
    const OTHER: u64 = 0x10;
    /// The badge of the console's.
    const CONSOLE: u64 = 0x20;

    /// An interface of `badge` under `nonce`, with the console right when
    /// `badge` is the console's.
    fn interface(badge: u64, nonce: u64) -> Interface
    {
        Interface {
            badge,
            nonce,
            console: badge == CONSOLE,
            ..Interface::default()
        }
    }

    /// A request on `badge`, which has no console right.
    fn remote(badge: u64) -> Flight
    {
        Flight {
            badge,
            console: false,
        }
    }

    /// A request on `badge`, which has the console right.
    fn local(badge: u64) -> Flight
    {
        Flight {
            badge,
            console: true,
        }
    }

    /// Tables with room for `sessions` sessions and four interfaces, and an
    /// interface of each class.
    fn tables(sessions: usize) -> (Tables, u64, u64)
    {
        let mut t = Tables::new(7, LIMITS);
        let _ = t.sessions.adopt(Storage::with_capacity(sessions).unwrap());
        let _ = t.interfaces.adopt(Storage::with_capacity(4).unwrap());
        let other = t.register(interface(OTHER, 1)).unwrap();
        let console = t.register(interface(CONSOLE, 2)).unwrap();
        (t, other, console)
    }

    /// Retire `key` with no other pin, as an end does.
    fn end(t: &mut Tables, key: u64)
    {
        let slot = t.retire_session(key).unwrap();
        assert!(t.sessions.unpin(slot).is_some());
    }

    // Defect caught: one holder of an operator SEND taking more than its share
    // of the session slots, under one nonce or under two.
    #[test]
    fn a_badge_holds_its_quota_of_sessions_over_all_its_nonces()
    {
        let (mut t, other, console) = tables(16);
        let second = t.register(interface(OTHER, 7)).unwrap();
        let keys = [
            t.open(other, 0, 0).unwrap(),
            t.open(second, 0, 0).unwrap(),
            t.open(second, 0, 0).unwrap(),
        ];
        assert_eq!(t.open(other, 0, 0), Err(Refused::Quota));
        assert_eq!(t.open(second, 0, 0), Err(Refused::Quota));
        // Another badge has a share of its own.
        t.open(console, 0, 0).unwrap();
        end(&mut t, keys[1]);
        t.open(other, 0, 0).unwrap();
        assert_eq!(t.open(second, 0, 0), Err(Refused::Quota));
        // The sessions of an interface that ended count until they end too.
        let slot = t.interfaces.retire(second).unwrap();
        assert!(t.interfaces.unpin(slot).is_some());
        assert_eq!(t.open(other, 0, 0), Err(Refused::Quota));
        end(&mut t, keys[2]);
        t.open(other, 0, 0).unwrap();
    }

    // Defect caught: one holder of an operator SEND taking every interface
    // slot under nonces it invents, so the local console finds none.
    #[test]
    fn a_badge_holds_its_quota_of_interfaces_and_leaves_the_consoles_room()
    {
        let mut t = Tables::new(7, LIMITS);
        let _ = t.interfaces.adopt(Storage::with_capacity(4).unwrap());
        let first = t.register(interface(OTHER, 1)).unwrap();
        t.register(interface(OTHER, 2)).unwrap();
        assert_eq!(t.register(interface(OTHER, 3)), Err(Unregistered::Quota));
        // A second badge takes the slot left beside the console's, and is
        // refused the console's.
        t.register(interface(0x11, 1)).unwrap();
        assert_eq!(t.register(interface(0x11, 2)), Err(Unregistered::Full));
        t.register(interface(CONSOLE, 1)).unwrap();
        assert_eq!(t.register(interface(CONSOLE, 2)), Err(Unregistered::Full));
        // The console holds its slot, so a slot freed is anyone's.
        let slot = t.interfaces.retire(first).unwrap();
        assert_eq!(
            t.register(interface(0x11, 2)),
            Err(Unregistered::Full),
            "the slot is still pinned"
        );
        assert!(t.interfaces.unpin(slot).is_some());
        t.register(interface(0x11, 2)).unwrap();
    }

    // Defect caught: a remote badge that holds all the sessions and
    // interfaces it can leaving the console no slot in one of the tables.
    #[test]
    fn the_console_opens_beside_a_badge_that_took_all_it_can()
    {
        let limits = Limits {
            interfaces_per_badge: 8,
            sessions_per_badge: 64,
            ..LIMITS
        };
        let mut t = Tables::new(7, limits);
        let _ = t.sessions.adopt(Storage::with_capacity(4).unwrap());
        let _ = t.interfaces.adopt(Storage::with_capacity(4).unwrap());
        let mut keys = Vec::new();
        for nonce in 1..9
        {
            keys.extend(t.register(interface(OTHER, nonce)));
        }
        assert_eq!(keys.len(), 3);
        let opened = keys
            .iter()
            .filter(|&&key| t.open(key, 0, 0).is_ok())
            .count();
        assert_eq!(opened, 2);
        let console = t.register(interface(CONSOLE, 1)).unwrap();
        t.open(console, 0, 0).unwrap();
        t.open(console, 0, 0).unwrap();
    }

    // Defect caught: a holder of one operator SEND naming, and so using or
    // blocking, the interface another badge registered.
    #[test]
    fn a_nonce_is_its_badges_alone()
    {
        let (mut t, other, console) = tables(4);
        assert_eq!(t.interface_of(OTHER, 1), Some(other));
        assert_eq!(t.interface_of(CONSOLE, 2), Some(console));
        assert_eq!(t.interface_of(CONSOLE, 1), None);
        assert_eq!(t.interface_of(OTHER, 2), None);
        assert_eq!(t.interface_of(OTHER, 0), None);
        assert_eq!(t.register(interface(OTHER, 1)), Err(Unregistered::Nonce));
        assert_eq!(t.register(interface(OTHER, 0)), Err(Unregistered::Nonce));
        let theirs = t.register(interface(OTHER, 2)).unwrap();
        assert_ne!(theirs, console);
        assert_eq!(t.interface_of(CONSOLE, 2), Some(console));
    }

    // Defect caught: a holder of operator SENDs holding every thread that
    // serves requests, or the place kept for the console.
    #[test]
    fn a_badge_has_one_request_in_flight_and_the_console_a_place()
    {
        let mut t = Tables::new(7, LIMITS);
        assert!(t.admit(remote(OTHER)));
        assert!(!t.admit(remote(OTHER)), "a second request of the badge");
        assert!(!t.admit(remote(0x11)), "the console's place");
        assert!(t.admit(local(CONSOLE)));
        assert!(!t.admit(local(CONSOLE)));
        assert!(!t.admit(local(0x21)), "every place is held");
        t.land(OTHER);
        // The console holds the place kept for it, so this one is anyone's.
        assert!(t.admit(remote(0x11)));
        t.land(CONSOLE);
        assert!(!t.admit(remote(OTHER)), "the console's place again");
        t.land(OTHER);
        assert!(
            !t.admit(remote(0x11)),
            "a landing of a badge that held none"
        );
        t.land(0x11);
        assert!(t.admit(local(0x20)));
        assert!(t.admit(local(0x21)));
        assert!(!t.admit(remote(OTHER)));
    }

    // Defect caught: an interface without the console right taking the last
    // free slots, so a local-console login is refused when the table cannot
    // grow.
    // Defect caught: an end queue left in the wait set, with no capability to
    // take it out by, when a thread ends the interface between its insert in
    // the table and its queue's entry in the set; or a queue whose capability
    // is given back while the registration still uses it.
    #[test]
    fn an_interface_that_ends_while_it_registers_leaves_no_end_queue_behind()
    {
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        enum Ends
        {
            BeforeTheAdd,
            BeforeTheCheck,
            AfterTheCheck,
            Never,
        }
        const QUEUE: u64 = 0x77;

        for ends in [
            Ends::BeforeTheAdd,
            Ends::BeforeTheCheck,
            Ends::AfterTheCheck,
            Ends::Never,
        ]
        {
            let tables = core::cell::RefCell::new(tables(4).0);
            let set = core::cell::RefCell::new(Vec::new());
            let (key, slot) = tables
                .borrow_mut()
                .register_pinned(Interface {
                    end_queue: QUEUE,
                    ..interface(0x11, 1)
                })
                .unwrap();
            // The ending thread: it retires the interface at once, and takes
            // the queue out when it gets the set's lock.
            let retire = || {
                let pin = tables.borrow_mut().interfaces.retire(key);
                assert_eq!(pin, Some(slot));
            };
            let take_out = || set.borrow_mut().retain(|&q| q != QUEUE);
            let give_up = || tables.borrow_mut().interfaces.unpin(slot);

            if ends == Ends::BeforeTheAdd
            {
                retire();
                take_out();
                assert_eq!(give_up(), None, "the registration still holds the queue");
            }
            let watched = watch_end_queue(
                || {
                    set.borrow_mut().push(QUEUE);
                    if ends == Ends::BeforeTheCheck
                    {
                        retire();
                    }
                    true
                },
                || tables.borrow().interfaces.get(key).is_some(),
                take_out,
            );
            if ends == Ends::AfterTheCheck
            {
                retire();
            }
            if matches!(ends, Ends::BeforeTheCheck | Ends::AfterTheCheck)
            {
                take_out();
                assert_eq!(give_up(), None, "the registration still holds the queue");
            }
            let expected = match ends
            {
                Ends::BeforeTheAdd | Ends::BeforeTheCheck => Watched::Ended,
                Ends::AfterTheCheck | Ends::Never => Watched::Added,
            };
            assert_eq!(watched, expected, "{ends:?}");
            assert_eq!(set.borrow().is_empty(), ends != Ends::Never, "{ends:?}");
            let given_back = give_up().map(|i| i.end_queue);
            let expected = (ends != Ends::Never).then_some(QUEUE);
            assert_eq!(given_back, expected, "{ends:?}");
        }

        let refused = watch_end_queue(|| false, || unreachable!(), || unreachable!());
        assert_eq!(refused, Watched::Refused);
    }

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
        // One slot is left, the console's reserve wants two.
        assert_eq!(t.open_boot(4, 9), Err(Refused::Full));
        assert_eq!(t.room_wanted_boot(4), Some(6));
        // An interface's end retires none of the boot sessions.
        assert_eq!(t.retire_first(|s| s.interface == other), None);
        t.close();
        assert_eq!(t.open_boot(4, 9), Err(Refused::Closing));
    }

    // Defect caught: an interface's open, or a boot start of a profile that
    // does not restart, taking the slot a server's restart needs, so the
    // restart is refused when the table cannot grow; or the reserve kept
    // for a server whose session lives.
    #[test]
    fn the_restart_reserve_is_kept_for_each_server_without_a_session()
    {
        let (mut t, other, console) = tables(4);
        t.restarts = vec![Restarts::new(2), Restarts::default()];
        // Four slots: the console's two, the server's one, one for others.
        t.open(other, 1, 0).unwrap();
        assert_eq!(t.open(other, 1, 0), Err(Refused::Full));
        assert_eq!(t.room_wanted(other), Some(8));
        assert_eq!(t.open_boot(1, 0), Err(Refused::Full));
        assert_eq!(t.room_wanted_boot(1), Some(8));
        let first = t.open(console, 1, 0).unwrap();
        t.open(console, 1, 0).unwrap();
        assert_eq!(t.open(console, 1, 0), Err(Refused::Full));
        assert_eq!(t.room_wanted(console), Some(8));
        // The server's start takes the slot kept for it.
        assert_eq!(t.room_wanted_boot(0), None);
        let server = t.open_boot(0, 0).unwrap();
        assert_eq!(t.sessions.get(server).unwrap().reserve, Reserve::Restart);
        // While its session lives nothing is kept for it.
        end(&mut t, first);
        t.open(console, 1, 0).unwrap();
        // Its end keeps the slot for its restart again.
        end(&mut t, server);
        assert_eq!(t.open(console, 1, 0), Err(Refused::Full));
        t.open_boot(0, 0).unwrap();
    }

    // Defect caught: a server whose restarts are spent, or whose restart the
    // shutdown step dropped, keeping its slot of the restart reserve for the
    // rest of the boot, so an open is refused a slot no restart will take.
    #[test]
    fn a_server_that_will_not_start_again_keeps_no_reserved_slot()
    {
        // Four slots: the console's two, the server's one, one for others.
        let (mut t, other, _) = tables(4);
        t.restarts = vec![Restarts::new(1), Restarts::default()];
        let first = t.open(other, 1, 0).unwrap();
        let server = t.open_boot(0, 0).unwrap();
        end(&mut t, first);
        end(&mut t, server);
        assert!(t.charge_restart(0, 10, 5));
        t.open(other, 1, 0).unwrap();
        assert_eq!(
            t.open(other, 1, 0),
            Err(Refused::Full),
            "its restart is due"
        );
        assert_eq!(t.take_due_restart(15), Some(0));
        let server = t.open_boot(0, 0).unwrap();
        end(&mut t, server);
        assert!(!t.charge_restart(0, 20, 5), "the limit is spent");
        assert!(!t.restarts[0].reserved);
        t.open(other, 1, 0).unwrap();
        // Three slots: the console's two and the server's one.
        let (mut t, other, _) = tables(3);
        t.restarts = vec![Restarts::new(2)];
        let server = t.open_boot(0, 0).unwrap();
        end(&mut t, server);
        assert!(t.charge_restart(0, 10, 5));
        assert_eq!(
            t.open(other, 1, 0),
            Err(Refused::Full),
            "its restart is due"
        );
        t.close();
        t.reopen();
        t.open(other, 1, 0).unwrap();
        // A server that ends once the shutdown step has begun, or whose held
        // start it drops, will not start again either.
        let (mut t, other, _) = tables(3);
        t.restarts = vec![Restarts::new(2)];
        let server = t.open_boot(0, 0).unwrap();
        t.close();
        end(&mut t, server);
        assert!(!t.charge_restart(0, 10, 5));
        t.reopen();
        t.open(other, 1, 0).unwrap();
        let (mut t, other, _) = tables(3);
        t.restarts = vec![Restarts::new(2)];
        t.hold_start(0);
        assert_eq!(t.open(other, 1, 0), Err(Refused::Full), "its start is held");
        t.close();
        t.reopen();
        t.open(other, 1, 0).unwrap();
        // A restart taken before the shutdown step began, and refused or
        // held once it has, is dropped as well.
        for held in [false, true]
        {
            let (mut t, other, _) = tables(3);
            t.restarts = vec![Restarts::new(2)];
            let server = t.open_boot(0, 0).unwrap();
            end(&mut t, server);
            assert!(t.charge_restart(0, 10, 5));
            assert_eq!(t.take_due_restart(15), Some(0));
            t.close();
            if held
            {
                t.hold_start(0);
            }
            else
            {
                assert_eq!(t.open_boot(0, 0), Err(Refused::Closing));
            }
            t.reopen();
            t.open(other, 1, 0).unwrap();
        }
    }

    // Defect caught: a restart refused a slot on a full table forgotten, so
    // the server never starts again and keeps the slot reserved for it.
    #[test]
    fn a_restart_refused_a_slot_is_charged_and_due_again()
    {
        let (mut t, _, _) = tables(1);
        t.restarts = vec![Restarts::new(2)];
        assert_eq!(t.open_boot(0, 0), Err(Refused::Full));
        assert!(t.charge_restart(0, 10, 5));
        assert_eq!(t.take_due_restart(15), Some(0), "due again");
        assert_eq!(t.open_boot(0, 0), Err(Refused::Full));
        assert!(t.charge_restart(0, 20, 5));
        assert_eq!(t.take_due_restart(25), Some(0));
        assert_eq!(t.open_boot(0, 0), Err(Refused::Full));
        assert!(!t.charge_restart(0, 30, 5), "the limit is spent");
        assert!(!t.restarts[0].reserved, "and its reserved slot given up");
        assert!(t.restarts_spent(0));
    }

    // Defect caught: a profile whose start the shutdown step dropped never
    // reported, so its declared endpoints stay open after a shutdown that
    // did not take effect and its clients wait for a server that will not
    // start; or one reported twice, or while its session still lives.
    #[test]
    fn a_dropped_start_is_reported_once()
    {
        let (mut t, _, _) = tables(8);
        t.restarts = vec![Restarts::new(2); 5];
        assert!(t.charge_restart(0, 10, 5));
        t.hold_start(1);
        let live = t.open_boot(2, 0).unwrap();
        assert_eq!(t.take_dropped(), None, "the shutdown has not begun");
        t.close();
        assert_eq!(t.take_dropped(), Some(0), "a restart due");
        assert_eq!(t.take_dropped(), Some(1), "a start held");
        assert_eq!(t.take_dropped(), None);
        // Starts taken before the shutdown step began.
        assert_eq!(t.open_boot(3, 0), Err(Refused::Closing));
        t.hold_start(4);
        t.reopen();
        assert_eq!(t.take_dropped(), Some(3));
        assert_eq!(t.take_dropped(), Some(4));
        assert_eq!(t.take_dropped(), None);
        assert!(t.sessions.get(live).is_some());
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

    /// Tables with one open session of `other`; its key.
    fn with_session() -> (Tables, u64)
    {
        let (mut t, other, _) = tables(8);
        let key = t.open(other, 0, 0).unwrap();
        (t, key)
    }

    // Defect caught: a leader's request naming another session, or a stale
    // session, by an identity that is not the session's own.
    #[test]
    fn a_session_is_found_by_its_identity_alone()
    {
        let (mut t, key) = with_session();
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

    // Defect caught: the end of a view service its open destroyed on a
    // failed start hanging up the session the open ends, or a filled-in
    // session's view service's end, or another session's, mistaken.
    #[test]
    fn a_view_service_end_hangs_up_a_filled_in_session_alone()
    {
        let (mut t, key) = with_session();
        let identity = crate::bootstrap_identity(key);
        assert_eq!(t.view_ended(identity), None);
        t.sessions.get_mut(key).unwrap().view.handle = 9;
        assert_eq!(t.view_ended(identity), Some(key));
        assert_eq!(t.view_ended(identity ^ 1), None);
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

    // Defect caught: a hung-up session never ended, or its hangup still
    // counted after it ended, so a later wait is bounded by a deadline no
    // session holds, or every later wait walks the table.
    #[test]
    fn a_hung_up_session_ends_at_its_grace()
    {
        let (mut t, key) = with_session();
        assert_eq!(t.next_deadline(), None);
        assert_eq!(
            t.hang_up(key, 100, HangUp::OwnersLost),
            Some(Hung::Unstarted)
        );
        assert_eq!(t.sessions.get(key).unwrap().hung_up, HangUp::OwnersLost);
        assert_eq!(t.hang_up(key, 50, HangUp::Other), None, "hung up twice");
        assert_eq!(
            t.hang_up(key ^ 1, 50, HangUp::Other),
            None,
            "no session has the key"
        );
        assert_eq!(t.next_deadline(), Some(100));
        assert_eq!(t.retire_expired(99), None);
        let slot = t.retire_expired(100).unwrap();
        assert_eq!(t.next_deadline(), None, "the deadline leaves with it");
        assert_eq!(t.retire_expired(u64::MAX), None);
        let _ = t.sessions.unpin(slot);
        // A session ended otherwise disarms too.
        let (mut t, key) = with_session();
        assert!(t.hang_up(key, 900, HangUp::Other).is_some());
        assert_eq!(t.next_deadline(), Some(900));
        end(&mut t, key);
        assert_eq!(t.next_deadline(), None);
        assert_eq!(t.retire_expired(u64::MAX), None);
    }

    // Defect caught: a session hung up before its leader starts, or while it
    // starts, running without the hangup code until its deadline destroys it.
    #[test]
    fn a_started_leader_is_owed_the_hangup_code_exactly_once()
    {
        let started = |t: &Tables, key| t.sessions.get(key).unwrap().started;
        let claimed = || {
            let (mut t, key) = with_session();
            let interface = t.sessions.get(key).unwrap().interface;
            assert_eq!(t.claim(key, interface), None, "its open works on it");
            assert!(!t.settle(key, Settled::Pending));
            assert_eq!(t.claim(key, interface ^ 1), None, "another's");
            let slot = t.claim(key, interface).unwrap();
            assert_eq!(t.claim(key, interface), None, "a request works on it");
            (t, key, interface, slot)
        };
        // Hung up after its start: the hangup posts.
        let (mut t, key, interface, slot) = claimed();
        assert!(!t.settle(key, Settled::Started));
        assert!(t.sessions.unpin(slot).is_none());
        assert_eq!(t.claim(key, interface), None, "it has started");
        assert_eq!(t.hang_up(key, 9, HangUp::Other), Some(Hung::Started));
        // Hung up while it starts: the start posts, once.
        let (mut t, key, _, _) = claimed();
        assert_eq!(t.hang_up(key, 9, HangUp::Other), Some(Hung::Unstarted));
        assert!(t.settle(key, Settled::Started));
        assert!(started(&t, key));
        assert!(!t.settle(key, Settled::Started));
        // Hung up before its start: no request starts it.
        let (mut t, key, interface, slot) = claimed();
        assert!(!t.settle(key, Settled::Pending));
        assert!(t.sessions.unpin(slot).is_none());
        assert_eq!(t.hang_up(key, 9, HangUp::Other), Some(Hung::Unstarted));
        assert_eq!(t.claim(key, interface), None);
        assert!(!started(&t, key));
        // Its start failed, or its session ended meanwhile: nothing is owed.
        assert!(!t.settle(key, Settled::Pending));
        end(&mut t, key);
        assert!(!t.settle(key, Settled::Started));
    }

    // Defect caught: a capability field of the entry left out of the count
    // sessiond's CSpace headroom keeps per session, or a field that is no
    // capability (an id, a key, a deadline) counted as one, so the low-water
    // mark falls short of, or overstates, what each session's entry holds.
    #[test]
    fn session_caps_list_every_capability_field_once()
    {
        let view = ViewCaps {
            handle: 101,
            request: 102,
            namespace: 103,
            root: 104,
            resolver: 105,
            tmpfs: 106,
            apps: 107,
            scratch: 108,
        };
        let held = Held {
            served: core::array::from_fn(|i| 200 + i as u64),
            used: core::array::from_fn(|i| 300 + i as u64),
            resolved: core::array::from_fn(|i| 400 + i as u64),
            resolved_on: core::array::from_fn(|i| 500 + i as u64),
        };
        let session = Session {
            interface: 1,
            badge: 6,
            profile: 2,
            rank: 3,
            node: 11,
            services_node: 12,
            jobs_node: 13,
            handle: 14,
            jobs: 15,
            started: true,
            reserve: Reserve::Restart,
            hung_up: HangUp::OwnersLost,
            busy: true,
            vfsd_endpoint: 16,
            vfsd_parent: 17,
            vfsd_session: 4,
            vfsd_root: 18,
            owner_root: 19,
            log_endpoint: 20,
            log_parent: 21,
            tree: 22,
            hangup_ms: 5,
            held,
            view,
        };
        let mut caps: Vec<u64> = session.caps().collect();
        assert_eq!(caps.len(), Session::CAPS);
        caps.sort_unstable();
        let mut expected: Vec<u64> = (11..=22)
            .chain(held.served)
            .chain(held.used)
            .chain(held.resolved)
            .chain(101..=108)
            .collect();
        expected.sort_unstable();
        assert_eq!(caps, expected);
        assert_eq!(view.caps().len(), ViewCaps::CAPS);
    }
}
