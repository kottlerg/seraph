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
//! so the revoke of the parent at the session's end removes the copy and
//! every capability derived from it.
//!
//! A profile is closed when its session ends with no restart left: its
//! originals are revoked, which ends every client's SEND, and deleted. The
//! mark is set before the revoke, and a client's parent made while the
//! close runs is revoked by its maker when the maker finds the mark after
//! the derive, so no parent outlives the close. A derive from an original
//! the close has deleted fails on the handle's generation.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use ipc::badge::{Badge, Kind};
use sessiond_table::held::{Held, SERVED_MAX, Side, USED_MAX};
use sessiond_table::identity::{Identities, KEY_LEN};

use crate::profiles::Record;

const _: () = assert!(
    sessiond_config::endpoints::ENDPOINTS_MAX == SERVED_MAX
        && sessiond_config::endpoints::USES_MAX == USED_MAX,
    "a session's held parents do not cover a profile's endpoints and uses"
);

/// An endpoint a server profile declares.
struct Declared
{
    /// The name its receive side takes in the leader's granted table:
    /// `:<endpoint>`.
    name: String,
    /// Its original; 0 when it was not made.
    original: u64,
}

/// A profile's endpoints.
struct Profile
{
    /// The endpoints it declares, in its `endpoints` order.
    declared: Vec<Declared>,
    /// Whether its originals are revoked, so no session is given a
    /// capability derived from them.
    closed: AtomicBool,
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
}

impl Endpoints
{
    /// Make each endpoint `records` declare, with the key `key` for the
    /// clients' identities. An endpoint not made is logged, and neither its
    /// server's sessions nor its clients are given a capability on it; with
    /// no key none is made, since identities drawn under a key that is not
    /// secret would let two servers correlate a client.
    pub fn make(records: &[Record], key: Option<[u8; KEY_LEN]>) -> Self
    {
        Self {
            profiles: declare(records, &|| {
                key.is_some()
                    .then(std::os::seraph::create_endpoint)
                    .flatten()
            }),
            machine: OnceLock::new(),
            identities: Identities::new(key.unwrap_or([0; KEY_LEN])),
            keyed: key.is_some(),
        }
    }

    /// Make each endpoint the machine profiles' `records` declare, as
    /// [`Self::make`] makes the image profiles'; once, when sessiond applies
    /// a statement.
    pub fn make_machine(&self, records: &[Record])
    {
        let keyed = self.keyed;
        let _ = self.machine.set(declare(records, &|| {
            keyed.then(std::os::seraph::create_endpoint).flatten()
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
    /// record is `record` and whose session ids the log names `slot`: a
    /// receive-only one on each endpoint the profile declares, and a
    /// `SEND|GRANT` one, badged for the session, on each it uses. One not
    /// made is logged and left 0, and the session runs without it.
    pub fn open(&self, profile: usize, record: &Record, slot: usize) -> Held
    {
        let mut held = Held::default();
        if let Some(own) = self.profile(profile)
            && !own.closed.load(Ordering::SeqCst)
        {
            for (declared, parent) in own.declared.iter().zip(held.served.iter_mut())
            {
                if declared.original == 0
                {
                    continue;
                }
                let made = syscall::cap_derive(declared.original, syscall::RIGHTS_EP_RECEIVE);
                *parent = kept(own, made.ok());
            }
        }
        for (used, parent) in record.uses.iter().zip(held.used.iter_mut())
        {
            let Some(server) = self.profile(used.server)
            else
            {
                continue;
            };
            let original = server.declared.get(used.endpoint).map_or(0, |d| d.original);
            if original == 0 || server.closed.load(Ordering::SeqCst)
            {
                std::os::seraph::log!(
                    warn: "session {slot}: {} not served, its server is closed",
                    used.name
                );
                continue;
            }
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
            let made =
                syscall::cap_derive_badge(original, syscall::RIGHTS_EP_SEND_GRANT, badge.raw());
            *parent = kept(server, made.ok());
            if *parent == 0
            {
                std::os::seraph::log!(warn: "session {slot}: its SEND on {} was not made", used.name);
            }
        }
        held
    }

    /// The name of the held capability `side` of a session of the profile
    /// `profile` whose record is `record`, as its leader's granted table names it.
    pub fn name<'a>(&'a self, profile: usize, record: &'a Record, side: Side) -> Option<&'a str>
    {
        match side
        {
            Side::Served(index) => self
                .profiles
                .get(profile)?
                .declared
                .get(index)
                .map(|declared| declared.name.as_str()),
            Side::Used(index) => record.uses.get(index).map(|used| used.name.as_str()),
        }
    }

    /// Close the profile `profile`, whose session ended with no restart
    /// left: its originals revoked, ending every capability derived from
    /// them, and deleted; `false` when it declares none or was closed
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
            if declared.original != 0
            {
                release(declared.original);
            }
        }
        true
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
                        original,
                    }
                })
                .collect();
            Profile {
                declared,
                closed: AtomicBool::new(false),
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

/// `made`, a parent derived from an original of `profile`, kept when
/// the profile is not closed; revoked and deleted, and 0, when the close
/// ran across its derive.
fn kept(profile: &Profile, made: Option<u64>) -> u64
{
    let Some(parent) = made
    else
    {
        return 0;
    };
    if profile.closed.load(Ordering::SeqCst)
    {
        release(parent);
        return 0;
    }
    parent
}

/// Revoke and delete `cap`, so every capability derived from it goes with
/// it.
fn release(cap: u64)
{
    let _ = syscall::cap_revoke_all(cap);
    let _ = syscall::cap_delete(cap);
}

/// Revoke and delete every parent `held` holds: the session's leader's
/// copies, and every capability derived from them, go with them.
pub fn release_held(held: &Held)
{
    for (_, cap) in held.caps()
    {
        release(cap);
    }
}
