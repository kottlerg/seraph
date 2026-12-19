// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/rounds.rs

//! The leaders' named bootstrap rounds (services/sessiond/README.md
//! § Bootstrap rounds), served on the bootstrap endpoint by the service
//! threads, and the deadline that bounds them.
//!
//! Each session's entry holds a per-session SEND on the bootstrap endpoint,
//! badged with the session's bootstrap identity
//! (`sessiond_table::bootstrap_identity`); the leader's creator endpoint is a
//! copy of it that procmgr installs (`procmgr_labels::CONFIGURE_CREATOR`). A
//! request takes the next window of sessiond's named entries under the
//! tables' lock and is answered at once, so no thread waits on a leader. The
//! last round takes the SEND out of the entry, and its taker revokes and
//! deletes it, which removes the leader's copy: no leader holds a SEND on the
//! endpoint once its rounds end. A started leader whose rounds have not ended
//! by `sessiond_labels::LEADER_ROUND_DEADLINE_MS` is ended with its session.
//!
//! The rounds carry sessiond's named entries, `timed`'s endpoint among
//! them (`process_abi::TIMED_NAME`, the floor's), then the session's own: its
//! vfsd root, as `sessiond_labels::VFSD_ROOT_NAME`, and a launcher's SEND on
//! its view service's request endpoint, as `viewd_labels::RESOLVER_NAME`,
//! then, in the usertest image, a copy of each of sessiond's test seeds its
//! profile's `seeds` key names, under its name in
//! `sessiond_labels::TEST_SEEDS`, then a copy of each capability its entry
//! holds on a server-session endpoint, under the name `crate::endpoints` gives it, each a copy of what
//! the session's entry holds, derived under a pin on the session's slot so no
//! session's end deletes it meanwhile. A held capability whose copy cannot be
//! derived, one its server profile's close has revoked, is left out of its
//! round, which carries the rest.

use std::time::Instant;

use ipc::badge::{Badge, Kind, Rights};
use ipc::gate::gate;
use ipc::{IpcMessage, bootstrap, bootstrap_errors, sessiond_labels as sl, viewd_labels};
use syscall_abi::MSG_CAP_SLOTS_MAX;

use sessiond_table::{Expired, Round, Session};

use crate::Sessiond;

/// The capabilities every leader's named rounds give it, each under its name:
/// originals sessiond holds for its lifetime, of which each leader receives a
/// derived copy. `timed`'s endpoint, under `process_abi::TIMED_NAME`, when
/// svcmgr resolved sessiond's `timed` seed: the floor's wall clock, which
/// the view service is handed too ([`Named::floor`]). Under
/// `sessiond_labels::HOLD_ARG` besides, a Notification and an `EventQueue`
/// the leader fixture finds by name.
pub struct Named
{
    entries: Vec<(&'static str, u64)>,
    /// The usertest image's test seeds, by their index in
    /// `sessiond_labels::TEST_SEEDS`; each 0 when sessiond does not hold it.
    test_seeds: [u64; sl::TEST_SEEDS.len()],
}

/// Ring entries of the held `EventQueue`.
const HOLD_QUEUE_ENTRIES: u32 = 4;

impl Named
{
    /// No named entry: the rounds of an instance without the test hooks.
    pub const fn none() -> Self
    {
        Self {
            entries: Vec::new(),
            test_seeds: [0; sl::TEST_SEEDS.len()],
        }
    }

    /// These entries with the test seeds `seeds`, by their index in
    /// `sessiond_labels::TEST_SEEDS`, 0 for one not held.
    pub fn with_test_seeds(self, seeds: [u64; sl::TEST_SEEDS.len()]) -> Self
    {
        Self {
            test_seeds: seeds,
            ..self
        }
    }

    /// These entries with `timed`'s endpoint `timed` under
    /// `process_abi::TIMED_NAME`, unchanged when `timed` is 0; `None`,
    /// logged, when the entry's memory cannot be had.
    pub fn with_timed(mut self, timed: u64) -> Option<Self>
    {
        if timed == 0
        {
            return Some(self);
        }
        if self.entries.try_reserve(1).is_err()
        {
            std::os::seraph::log!(error: "the timed entry was not made");
            return None;
        }
        self.entries.push((process_abi::TIMED_NAME, timed));
        Some(self)
    }

    /// The floor's entries held (`process_abi::FLOOR_NAMES`), each name with
    /// sessiond's original: what the session's view service is handed in
    /// `NAMED_CAPS` (`crate::view`), which every install it makes carries.
    pub fn floor(&self) -> impl Iterator<Item = (&'static str, u64)> + '_
    {
        self.entries
            .iter()
            .copied()
            .filter(|&(name, _)| process_abi::FLOOR_NAMES.contains(&name))
    }

    /// The test seeds held, bit `i` for `sessiond_labels::TEST_SEEDS[i]`.
    pub fn test_seeds_held(&self) -> u8
    {
        self.test_seeds
            .iter()
            .enumerate()
            .filter(|&(_, &cap)| cap != 0)
            .fold(0, |mask, (i, _)| {
                mask | 1u8
                    .checked_shl(u32::try_from(i).unwrap_or(u32::MAX))
                    .unwrap_or(0)
            })
    }

    /// The test seed sessiond powers off with, `pwrmgr.shutdown`; 0 when it
    /// does not hold it.
    pub fn shutdown_seed(&self) -> u64
    {
        self.test_seeds
            .get(sl::TEST_SEED_SHUTDOWN)
            .copied()
            .unwrap_or(0)
    }

    /// The test seeds the mask `seeds` names that sessiond holds, in the order
    /// of `sessiond_labels::TEST_SEEDS`: each name and sessiond's seed, which
    /// the session's view service takes (`crate::view`).
    pub fn test_seeds(&self, seeds: u8) -> impl Iterator<Item = (&'static str, u64)> + '_
    {
        (0..sl::TEST_SEEDS.len())
            .map_while(move |nth| self.test_seed(nth, seeds))
            .filter(|&(_, cap)| cap != 0)
    }

    /// The `nth` of the test seeds the mask `seeds` gives a leader, in the
    /// order of `sessiond_labels::TEST_SEEDS`: its name and sessiond's seed.
    fn test_seed(&self, nth: usize, seeds: u8) -> Option<(&'static str, u64)>
    {
        sl::TEST_SEEDS
            .iter()
            .zip(self.test_seeds)
            .enumerate()
            .filter(|&(i, _)| {
                seeds
                    .checked_shr(u32::try_from(i).unwrap_or(u32::MAX))
                    .unwrap_or(0)
                    & 1
                    != 0
            })
            .nth(nth)
            .map(|(_, (&name, cap))| (name, cap))
    }

    /// The two held originals of an instance given `HOLD_ARG`; `None`,
    /// logged, when one of them cannot be made.
    pub fn held() -> Option<Self>
    {
        let notification = std::os::seraph::object_slab_retype(
            std::os::seraph::NOTIFICATION_RETYPE_BYTES,
            |slab| syscall::cap_create_notification(slab).ok(),
        );
        let queue = std::os::seraph::object_slab_retype(
            std::os::seraph::event_queue_retype_bytes(u64::from(HOLD_QUEUE_ENTRIES), 0),
            |slab| syscall::event_queue_create(slab, HOLD_QUEUE_ENTRIES).ok(),
        );
        let (Some(notification), Some(queue)) = (notification, queue)
        else
        {
            std::os::seraph::log!(error: "the held named capabilities were not made");
            return None;
        };
        Some(Self {
            entries: vec![
                (sl::HOLD_NOTIFICATION_NAME, notification),
                (sl::HOLD_QUEUE_NAME, queue),
            ],
            test_seeds: [0; sl::TEST_SEEDS.len()],
        })
    }

    /// The named entries every leader's rounds carry: sessiond's, and the
    /// session's two after them.
    pub fn len(&self) -> usize
    {
        self.entries.len().saturating_add(2)
    }

    /// The entries of an app leader's granted table, each name with the
    /// original its copy is derived from: sessiond's, then the session's
    /// launcher SEND on its view service's request endpoint, `resolver`, as
    /// `viewd_labels::RESOLVER_NAME`. An app's root is its view, so the
    /// session's vfsd root is not among them.
    pub fn granted(&self, resolver: u64) -> Vec<(&'static str, u64)>
    {
        self.entries
            .iter()
            .copied()
            .chain(core::iter::once((viewd_labels::RESOLVER_NAME, resolver)))
            .collect()
    }

    /// The named entry at `index` of those every leader's rounds carry, its
    /// name and the original its copy is derived from, `root` the session's
    /// vfsd root and `resolver` its launcher's SEND on its view service's
    /// request endpoint.
    fn entry(&self, index: usize, (root, resolver): (u64, u64)) -> Option<(&'static str, u64)>
    {
        match (
            self.entries.get(index),
            index.checked_sub(self.entries.len()),
        )
        {
            (Some(&entry), _) => Some(entry),
            (None, Some(0)) => Some((sl::VFSD_ROOT_NAME, root)),
            (None, Some(1)) => Some((viewd_labels::RESOLVER_NAME, resolver)),
            (None, _) => None,
        }
    }
}

/// Milliseconds since `epoch` on the monotonic clock, at least 1, so a
/// deadline taken from it is never the 0 that reads as none.
pub fn now_ms(epoch: Instant) -> u64
{
    u64::try_from(epoch.elapsed().as_millis())
        .unwrap_or(u64::MAX)
        .max(1)
}

/// A session's per-session SEND on the bootstrap endpoint `bootstrap`,
/// badged with the client kind, no right, and the session's bootstrap
/// identity; 0 when it cannot be made.
pub fn leader_send(bootstrap: u64, key: u64) -> u64
{
    Badge::new(
        Kind::CLIENT,
        Rights::NONE,
        sessiond_table::bootstrap_identity(key),
    )
    .and_then(|badge| {
        syscall::cap_derive_badge(bootstrap, syscall::RIGHTS_EP_SEND, badge.raw()).ok()
    })
    .unwrap_or(0)
}

impl Sessiond
{
    /// Answer one request on the bootstrap endpoint: the gate refuses what
    /// `BOOTSTRAP_TABLE` does not admit, with its caps deleted, and an
    /// admitted request takes its leader's next round, `NO_CHILD` when its
    /// badge names no session whose rounds go on. The reply's caps are copies
    /// the reply moves, deleted when it is not delivered.
    pub(crate) fn dispatch_bootstrap(&self, msg: &IpcMessage) -> IpcMessage
    {
        let request = match gate(&sl::BOOTSTRAP_TABLE, msg)
        {
            Ok(request) => request,
            Err(refused) => return refused.reply(),
        };
        let mut tables = self.tables();
        let taken = tables
            .take_round(request.identity(), self.named.len(), MSG_CAP_SLOTS_MAX)
            .map(|round| {
                let slot = tables.sessions.pin(round.key);
                let session = slot
                    .and_then(|slot| tables.sessions.at(slot))
                    .copied()
                    .unwrap_or_default();
                (round, slot, session)
            });
        drop(tables);
        let Some((round, slot, session)) = taken
        else
        {
            return IpcMessage::new(bootstrap_errors::NO_CHILD);
        };
        let reply = if slot.is_some()
        {
            self.named_round(&round, &session)
        }
        else
        {
            IpcMessage::new(bootstrap_errors::INVALID)
        };
        if let Some(slot) = slot
        {
            self.release_session(slot);
        }
        if round.done()
        {
            // The leader's copy descends from it: no SEND on the endpoint
            // is left to the leader once its rounds end, and none by the
            // time its call returns. Its call is parked on this thread's
            // reply, not on the cap, so the revoke leaves the reply to come.
            let _ = syscall::cap_revoke_all(round.ended);
            let _ = syscall::cap_delete(round.ended);
        }
        reply
    }

    /// The named entry at `index` of the session `session`'s rounds: one
    /// every leader's rounds carry, past them one of the test seeds its
    /// profile gives the leader (`Session::seeds`), and past those one its
    /// entry holds on a server-session endpoint (`Held::nth`).
    fn session_entry<'a>(&'a self, index: usize, session: &'a Session) -> Option<(&'a str, u64)>
    {
        let base = self.named.len();
        if index < base
        {
            return self
                .named
                .entry(index, (session.vfsd_root, session.view.resolver));
        }
        let past = index.saturating_sub(base);
        let seeds = usize::try_from(session.seeds.count_ones()).unwrap_or(usize::MAX);
        if past < seeds
        {
            return self.named.test_seed(past, session.seeds);
        }
        let (side, cap) = session.held.nth(past.saturating_sub(seeds))?;
        let record = self.loaded.record(session.profile)?;
        let name = self.endpoints.name(session.profile, record, side)?;
        Some((name, cap))
    }

    /// The reply carrying `round`'s window of the named entries of the
    /// session `session`, each cap a copy derived from sessiond's original or
    /// from what the session's entry holds. An entry the session's entry
    /// holds whose copy is not derived is logged and left out: its parent is
    /// one its server profile's close revoked, and the session runs without
    /// it. `INVALID` when another entry's copy or the packing fails, every
    /// copy made deleted.
    fn named_round(&self, round: &Round, session: &Session) -> IpcMessage
    {
        let base = self.named.len();
        let mut names: [&[u8]; MSG_CAP_SLOTS_MAX] = [&[]; MSG_CAP_SLOTS_MAX];
        let mut caps = [0u64; MSG_CAP_SLOTS_MAX];
        let mut made = 0usize;
        let mut whole = true;
        for index in round.from..round.from.saturating_add(round.count)
        {
            let Some((name, original)) = self.session_entry(index, session)
            else
            {
                whole = false;
                break;
            };
            let copy = match syscall::cap_derive(original, syscall::RIGHTS_ALL)
            {
                Ok(copy) => copy,
                Err(_) if index >= base =>
                {
                    std::os::seraph::log!(warn: "a leader's {name} is left out of its rounds");
                    continue;
                }
                Err(_) =>
                {
                    whole = false;
                    break;
                }
            };
            let (Some(name_slot), Some(cap_slot)) = (names.get_mut(made), caps.get_mut(made))
            else
            {
                let _ = syscall::cap_delete(copy);
                whole = false;
                break;
            };
            *name_slot = name.as_bytes();
            *cap_slot = copy;
            made = made.saturating_add(1);
        }
        let caps = caps.get(..made).unwrap_or_default();
        let packed = whole
            .then(|| bootstrap::pack_named(names.get(..made).unwrap_or_default(), caps))
            .flatten();
        let Some(packed) = packed
        else
        {
            std::os::seraph::log!(warn: "a leader's named round was not made");
            for &cap in caps
            {
                let _ = syscall::cap_delete(cap);
            }
            return IpcMessage::new(bootstrap_errors::INVALID);
        };
        let label =
            bootstrap::pack_reply_label(round.done(), packed.caps().len(), packed.data().len());
        let mut builder = IpcMessage::builder(label).words(0, packed.data());
        for &cap in packed.caps()
        {
            builder = builder.cap(cap);
        }
        builder.build()
    }

    /// End every session whose leader's rounds outlived their deadline.
    pub(crate) fn end_expired(&self)
    {
        loop
        {
            let now = now_ms(self.epoch);
            let expired = self.tables().retire_expired(now);
            let Some((slot, why)) = expired
            else
            {
                return;
            };
            let why = match why
            {
                Expired::Rounds => "its leader did not take its capabilities",
                Expired::Hangup => "its hangup's grace ran out",
            };
            self.end_retired(slot, why);
        }
    }

    /// How long a service thread waits for its next wake: until the earliest
    /// armed deadline, at least 1 ms, or with no bound (0) when none is armed.
    pub(crate) fn wait_bound_ms(&self) -> u64
    {
        let deadline = self.tables().next_deadline();
        deadline.map_or(0, |deadline| {
            deadline.saturating_sub(now_ms(self.epoch)).max(1)
        })
    }
}
