// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/endpoints.rs

//! The endpoints server profiles declare, and what sessiond derives from
//! them for each session (services/sessiond/README.md § Server endpoints).
//!
//! sessiond makes each endpoint a taken profile declares at its start and
//! holds the original for the profile, across the profile's sessions. A
//! session of a server profile is given a receive-only parent on each, and a
//! session of a profile that uses one a `SEND|GRANT` parent badged with the
//! client kind, the rights its `uses` entry names and an identity drawn for
//! it (`sessiond_table::identity`); the entry holds each parent
//! (`sessiond_table::held::Held`) and the leader's granted table carries a copy,
//! so the end of the parent at the session's end removes the copy and
//! every capability derived from it.
//!
//! Each original and each parent is made and ended through `crate::ends`: what
//! one revoke does not cover ends on the reaper's thread, after the call that
//! ended the capability returned.
//!
//! A profile is closed when its session ends with no restart left: its
//! originals are ended, and every client's SEND with them. The mark is set
//! before that, and a client's parent made while the close runs is ended by its
//! maker when the maker finds the mark after the derive, so no parent outlives
//! the close. A derive from an original that is deleted by then fails on the
//! handle's generation.
//!
//! A profile whose `endpoint_restart` is `revoke` is renewed at each end of its
//! session that a restart follows: each original is replaced by its spare, an
//! endpoint made for it beforehand, and the old one ended, every SEND a client
//! held with it (docs/supervision.md § Restart Shapes). The spares are made
//! while a session of the profile is made (`Endpoints::replenish`), so a
//! renewal, which the stop thread may run, creates nothing. A client session
//! holds no SEND on such an endpoint at its open: its entry's used parent is
//! its resolver, a SEND on sessiond's resolve endpoint badged with the
//! session's bootstrap identity and the `uses` entry's index, which its
//! leader's granted table copies under the endpoint's name. Each
//! `RESOLVE_ENDPOINT` on it (`crate::resolve`) hands out a copy of the entry's
//! resolved parent, made from the current original with an identity drawn for
//! it by the first resolve after each renewal: the entry holds the original its
//! resolved parent was made from, and the resolve makes another when the
//! renewal replaced that one. Every derive from an original reads it again
//! afterwards and derives anew when a renewal replaced it meanwhile
//! (`derived`), so no capability survives on an endpoint a renewal ended; a
//! renewal runs before the server's restart is made due, so its next session
//! opens on the new originals.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use ipc::badge::{Badge, Kind, Rights};
use sessiond_table::held::{Held, SERVED_MAX, Side, USED_MAX};
use sessiond_table::identity::{Identities, KEY_LEN};

use sessiond_config::profile::EndpointRestart;

use crate::ends::Ends;
use crate::profiles::{Record, Use};

const _: () = assert!(
    sessiond_config::endpoints::ENDPOINTS_MAX == SERVED_MAX
        && sessiond_config::endpoints::USES_MAX == USED_MAX,
    "a session's held parents do not cover a profile's endpoints and uses"
);

const _: () = assert!(
    ipc::sessiond_labels::RESOLVER_RIGHTS.raw()
        == (1u16 << sessiond_config::endpoints::USES_MAX) - 1,
    "a resolver's rights do not name each of a profile's uses entries"
);

/// An endpoint a server profile declares.
struct Declared
{
    /// The name its receive side takes in the leader's granted table:
    /// `:<endpoint>`.
    name: String,
    /// Its current original; 0 when it was not made, and once the
    /// profile is closed.
    original: AtomicU64,
    /// The endpoint the next renewal puts in the original's place, of a
    /// profile that renews its endpoints; 0 when none is made, from a renewal
    /// until the next session's making, and once the profile is closed.
    spare: AtomicU64,
}

/// A profile's endpoints.
struct Profile
{
    /// The endpoints it declares, in its `endpoints` order.
    declared: Vec<Declared>,
    /// Whether its originals are ended, so no session is given a
    /// capability derived from them.
    closed: AtomicBool,
    /// Whether each end of its session that a restart follows renews its
    /// originals (`endpoint_restart = revoke`), so its clients resolve
    /// them through sessiond.
    revoke: bool,
}

/// The endpoints every taken profile declares, and the identities of the
/// clients' badges.
pub struct Endpoints
{
    /// By the index of each image profile's record.
    profiles: Vec<Profile>,
    /// By the index of each machine profile's record less the image
    /// profiles' count, set once when sessiond applies a statement.
    machine: OnceLock<Vec<Profile>>,
    /// The identities sessiond draws for the clients' badges.
    identities: Identities,
    /// Whether a key was drawn, so endpoints are made.
    keyed: bool,
    /// The original of the resolve endpoint, on which each client session's
    /// resolvers are minted (`crate::resolve`); 0 when it was not made.
    resolve: u64,
    /// What the originals, the spares and the sessions' parents are made and
    /// ended through.
    ends: Ends,
}

impl Endpoints
{
    /// The slots [`Self::replenish`] takes at most: an original and a spare
    /// for each endpoint a profile declares.
    pub const REPLENISH_SLOTS: u64 = 2 * SERVED_MAX as u64;

    /// Make each endpoint `records` declare, no spare yet, with the key `key`
    /// for the clients' identities. An endpoint not made is logged, and neither its
    /// server's sessions nor its clients are given a capability on it; with
    /// no key none is made, since identities drawn under a key that is not
    /// secret would let two servers correlate a client.
    pub fn make(records: &[Record], key: Option<[u8; KEY_LEN]>, ends: Ends) -> Self
    {
        let create = || {
            key.is_some()
                .then(std::os::seraph::create_endpoint)
                .flatten()
        };
        let resolve = create().unwrap_or_else(|| {
            if key.is_some()
            {
                std::os::seraph::log!(
                    error: "the resolve endpoint not made: no revoke-shaped endpoint is served"
                );
            }
            0
        });
        Self {
            profiles: declare(records, &|| ends.make(create)),
            machine: OnceLock::new(),
            identities: Identities::new(key.unwrap_or([0; KEY_LEN])),
            keyed: key.is_some(),
            resolve,
            ends,
        }
    }

    /// The original of the resolve endpoint, which the resolve thread
    /// receives on; 0 when it was not made.
    pub const fn resolve_endpoint(&self) -> u64
    {
        self.resolve
    }

    /// Make each endpoint the machine profiles' `records` declare, as
    /// [`Self::make`] makes the image profiles'; once, when sessiond applies
    /// a statement.
    pub fn make_machine(&self, records: &[Record])
    {
        let keyed = self.keyed;
        let _ = self.machine.set(declare(records, &|| {
            keyed
                .then(|| self.ends.make(std::os::seraph::create_endpoint))
                .flatten()
        }));
    }

    /// The endpoints of the profile of index `profile`.
    fn profile(&self, profile: usize) -> Option<&Profile>
    {
        self.profiles.get(profile).or_else(|| {
            let at = profile.checked_sub(self.profiles.len())?;
            self.machine.get()?.get(at)
        })
    }

    /// Derive the parents a session of the profile `profile` holds, whose
    /// record is `record`, whose key is `key` and whose session ids the log
    /// names `slot`: a receive-only one on each endpoint the profile
    /// declares, and on each it uses a `SEND|GRANT` one badged for the
    /// session, or its resolver when the server's profile renews its
    /// endpoints ([`Self::resolver`]). One not made is logged and left 0, and
    /// the session runs without it.
    pub fn open(&self, profile: usize, record: &Record, key: u64, slot: usize) -> Held
    {
        let mut held = Held::default();
        if let Some(own) = self.profile(profile)
            && !own.closed.load(Ordering::SeqCst)
        {
            for (declared, parent) in own.declared.iter().zip(held.served.iter_mut())
            {
                *parent = self
                    .derived(own, declared, syscall::RIGHTS_EP_RECEIVE, None)
                    .map_or(0, |(parent, _)| parent);
            }
        }
        for (index, (used, parent)) in record.uses.iter().zip(held.used.iter_mut()).enumerate()
        {
            let Some(server) = self.profile(used.server)
            else
            {
                continue;
            };
            if server.revoke
            {
                *parent = self.resolver(key, index);
                if *parent == 0
                {
                    std::os::seraph::log!(
                        warn: "session {slot}: its resolver of {} was not made",
                        used.name
                    );
                }
                continue;
            }
            let Some(declared) = server
                .declared
                .get(used.endpoint)
                .filter(|d| d.original.load(Ordering::SeqCst) != 0)
                .filter(|_| !server.closed.load(Ordering::SeqCst))
            else
            {
                std::os::seraph::log!(
                    warn: "session {slot}: {} not served, its server is closed or its endpoint not made",
                    used.name
                );
                continue;
            };
            let badge = self
                .identities
                .draw()
                .and_then(|identity| Badge::new(Kind::CLIENT, used.rights, identity));
            let Some(badge) = badge
            else
            {
                std::os::seraph::log!(error: "session {slot}: no identity left for {}", used.name);
                continue;
            };
            *parent = self
                .derived(
                    server,
                    declared,
                    syscall::RIGHTS_EP_SEND_GRANT,
                    Some(badge.raw()),
                )
                .map_or(0, |(parent, _)| parent);
            if *parent == 0
            {
                std::os::seraph::log!(warn: "session {slot}: its SEND on {} was not made", used.name);
            }
        }
        held
    }

    /// The resolver of the session `key` names for its `uses` entry of
    /// index `index`: a SEND on the resolve endpoint badged with the client
    /// kind, the entry's index as its one right and the session's bootstrap
    /// identity; 0 when none was made.
    fn resolver(&self, key: u64, index: usize) -> u64
    {
        let right = u32::try_from(index)
            .ok()
            .and_then(|index| 1u16.checked_shl(index))
            .and_then(Rights::from_raw);
        let badge = right.and_then(|right| {
            Badge::new(Kind::CLIENT, right, sessiond_table::bootstrap_identity(key))
        });
        match badge
        {
            Some(badge) if self.resolve != 0 => self
                .ends
                .make(|| {
                    syscall::cap_derive_badge(self.resolve, syscall::RIGHTS_EP_SEND, badge.raw())
                        .ok()
                })
                .unwrap_or(0),
            _ => 0,
        }
    }

    /// A new resolved parent for the `uses` entry `used`, whose server's
    /// profile renews its endpoints: a `SEND|GRANT` on the endpoint's current
    /// original, badged with the client kind, the entry's rights and an
    /// identity drawn for it ([`Self::derived`]), and that original.
    ///
    /// # Errors
    /// `ENDPOINT_CLOSED` when the server's profile is closed, `CREATE_FAILED`
    /// when the endpoint is not made, which the server's next restart makes
    /// again, no identity is left or the derive fails.
    pub fn resolved_parent(&self, used: &Use) -> Result<(u64, u64), u64>
    {
        let server = self
            .profile(used.server)
            .ok_or(ipc::sessiond_labels::ENDPOINT_CLOSED)?;
        let declared = server
            .declared
            .get(used.endpoint)
            .ok_or(ipc::sessiond_labels::ENDPOINT_CLOSED)?;
        let badge = self
            .identities
            .draw()
            .and_then(|identity| Badge::new(Kind::CLIENT, used.rights, identity))
            .ok_or(ipc::sessiond_labels::CREATE_FAILED)?;
        self.derived(
            server,
            declared,
            syscall::RIGHTS_EP_SEND_GRANT,
            Some(badge.raw()),
        )
    }

    /// The current original of the endpoint the `uses` entry `used` names; 0
    /// when none is made or its profile is closed.
    pub fn original(&self, used: &Use) -> u64
    {
        self.profile(used.server)
            .and_then(|server| server.declared.get(used.endpoint))
            .map_or(0, |declared| declared.original.load(Ordering::SeqCst))
    }

    /// The name of the held capability `side` of a session of the profile
    /// `profile` whose record is `record`, as its leader's granted table names it.
    pub fn name<'a>(&'a self, profile: usize, record: &'a Record, side: Side) -> Option<&'a str>
    {
        match side
        {
            Side::Served(index) => self
                .profile(profile)?
                .declared
                .get(index)
                .map(|declared| declared.name.as_str()),
            Side::Used(index) => record.uses.get(index).map(|used| used.name.as_str()),
        }
    }

    /// Close the profile `profile`, which will not start again: its
    /// originals and spares ended, with every capability derived from them;
    /// `false` when it declares none or was closed
    /// already.
    pub fn close(&self, profile: usize) -> bool
    {
        let Some(closing) = self.profile(profile)
        else
        {
            return false;
        };
        if closing.declared.is_empty() || closing.closed.swap(true, Ordering::SeqCst)
        {
            return false;
        }
        for declared in &closing.declared
        {
            for endpoint in [&declared.original, &declared.spare]
            {
                self.ends.end(endpoint.swap(0, Ordering::SeqCst));
            }
        }
        true
    }

    /// Renew the endpoints of the profile `profile`, whose session ended and
    /// which restarts, when its `endpoint_restart` is `revoke`: each original
    /// replaced by its spare, then the old one ended, and with it the RECV
    /// its ended session held and every SEND a client held on it. `false` when
    /// the profile keeps its endpoints, declares none, or is closed. Nothing is
    /// created here, since the stop thread runs it for a session it stops, on a
    /// machine short of memory. An endpoint with no spare is logged and left 0:
    /// its clients' resolves answer `CREATE_FAILED` until the profile's next
    /// session is made ([`Self::replenish`]).
    pub fn renew(&self, profile: usize, record: &Record) -> bool
    {
        let Some(renewed) = self.profile(profile)
        else
        {
            return false;
        };
        if !renewed.revoke || renewed.declared.is_empty() || renewed.closed.load(Ordering::SeqCst)
        {
            return false;
        }
        for (declared, endpoint) in renewed.declared.iter().zip(&record.endpoints)
        {
            let spare = declared.spare.swap(0, Ordering::SeqCst);
            if spare == 0
            {
                std::os::seraph::log!(error: "endpoint {}:{endpoint} had no spare", record.name);
            }
            self.ends
                .end(declared.original.swap(spare, Ordering::SeqCst));
        }
        true
    }

    /// Make what the endpoints of the profile `profile`, whose record is
    /// `record` and a session of which is being made, lack when its
    /// `endpoint_restart` is `revoke`: an original a renewal left unmade, and
    /// the spare the next renewal takes. One not made is logged, and the
    /// next session's making tries again.
    pub fn replenish(&self, profile: usize, record: &Record)
    {
        let Some(own) = self.profile(profile).filter(|own| own.revoke && self.keyed)
        else
        {
            return;
        };
        for (declared, endpoint) in own.declared.iter().zip(&record.endpoints)
        {
            if !(self.fill(own, &declared.original) && self.fill(own, &declared.spare))
            {
                std::os::seraph::log!(
                    error: "endpoint {}:{endpoint} or its spare not made",
                    record.name
                );
            }
        }
    }

    /// Put a new endpoint in `slot`, an original or a spare of `owner`, when it
    /// holds none and the profile is not closed; `false` when none could be made.
    fn fill(&self, owner: &Profile, slot: &AtomicU64) -> bool
    {
        if slot.load(Ordering::SeqCst) != 0 || owner.closed.load(Ordering::SeqCst)
        {
            return true;
        }
        let Some(made) = self.ends.make(std::os::seraph::create_endpoint)
        else
        {
            return false;
        };
        let put = |from, to| {
            slot.compare_exchange(from, to, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        };
        // The close sets its mark before it empties the slots, so an endpoint put
        // in after it emptied this one finds the mark and is taken out again.
        if !put(0, made) || (owner.closed.load(Ordering::SeqCst) && put(made, 0))
        {
            self.ends.end(made);
        }
        true
    }

    /// A capability with `rights`, and `badge` when given, derived from
    /// `declared`'s current original, of the profile `owner`, and that original.
    /// The original is read again after the derive: when a renewal or the close
    /// replaced it meanwhile, the derived capability may hang off an endpoint that
    /// has ended, or escape its revoke by the delete that follows it, so it is
    /// ended and the derive made again from the current original. Read
    /// unchanged after the derive, the original was replaced, if at all, after
    /// it, and its end ends the capability.
    ///
    /// # Errors
    /// `ENDPOINT_CLOSED` when the profile is closed, `CREATE_FAILED` when the
    /// endpoint is not made, the derive fails, or the original keeps changing.
    fn derived(
        &self,
        owner: &Profile,
        declared: &Declared,
        rights: u64,
        badge: Option<u64>,
    ) -> Result<(u64, u64), u64>
    {
        for _ in 0..DERIVE_TRIES
        {
            // The original is read before the mark, which the close sets before
            // it empties the original, so an original the close emptied is
            // answered as closed, not as one that was not made.
            let original = declared.original.load(Ordering::SeqCst);
            if owner.closed.load(Ordering::SeqCst)
            {
                return Err(ipc::sessiond_labels::ENDPOINT_CLOSED);
            }
            if original == 0
            {
                return Err(ipc::sessiond_labels::CREATE_FAILED);
            }
            let made = self.ends.make(|| {
                match badge
                {
                    Some(badge) => syscall::cap_derive_badge(original, rights, badge),
                    None => syscall::cap_derive(original, rights),
                }
                .ok()
            });
            let current = declared.original.load(Ordering::SeqCst);
            match made
            {
                // The close ran across the derive when its mark is found.
                Some(cap) if current == original && owner.closed.load(Ordering::SeqCst) =>
                {
                    self.ends.end(cap);
                    return Err(ipc::sessiond_labels::ENDPOINT_CLOSED);
                }
                Some(cap) if current == original => return Ok((cap, original)),
                Some(cap) => self.ends.end(cap),
                None if current == original => return Err(ipc::sessiond_labels::CREATE_FAILED),
                None =>
                {}
            }
        }
        Err(ipc::sessiond_labels::CREATE_FAILED)
    }

    /// End every parent `held` holds, its resolved parents among them: the
    /// session's leader's copies, and every capability derived from them, go
    /// with them.
    pub fn release_held(&self, held: &Held)
    {
        for cap in held.parents()
        {
            self.ends.end(cap);
        }
    }
}

/// Each endpoint `records` declare, made by `create`, which makes none when
/// no key was drawn; one not made is logged and left 0.
fn declare(records: &[Record], create: &dyn Fn() -> Option<u64>) -> Vec<Profile>
{
    records
        .iter()
        .map(|record| {
            let declared = record
                .endpoints
                .iter()
                .map(|endpoint| {
                    let made = create();
                    let original = made.unwrap_or_else(|| {
                        std::os::seraph::log!(
                            error: "endpoint {}:{} not made",
                            record.name,
                            endpoint
                        );
                        0
                    });
                    Declared {
                        name: format!(":{endpoint}"),
                        original: AtomicU64::new(original),
                        spare: AtomicU64::new(0),
                    }
                })
                .collect();
            Profile {
                declared,
                closed: AtomicBool::new(false),
                revoke: record.endpoint_restart == EndpointRestart::Revoke,
            }
        })
        .collect()
}

/// The key of this instance's identities, drawn from the kernel's random
/// source; `None`, logged, when a draw fails.
pub fn draw_key() -> Option<[u8; KEY_LEN]>
{
    let mut key = [0u8; KEY_LEN];
    for chunk in key.as_chunks_mut::<8>().0
    {
        let word = syscall::random_u64()
            .inspect_err(|e| {
                std::os::seraph::log!(error: "the endpoints' identity key was not drawn, err={e}");
            })
            .ok()?;
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    Some(key)
}

/// How many times [`Endpoints::derived`] derives again from an original a renewal
/// replaced across its derive before it gives up: a renewal runs once for
/// each end of the server's session, so two in a row are already rare.
const DERIVE_TRIES: usize = 4;
