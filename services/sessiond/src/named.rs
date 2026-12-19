// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/src/named.rs

//! The capabilities sessiond gives every session by name
//! (services/sessiond/README.md § Role): the entries of each app
//! leader's granted table, and the floor's and test seeds its view service
//! takes.
//!
//! An app leader's granted table holds sessiond's named entries, `timed`'s
//! endpoint among them (`process_abi::TIMED_NAME`, the floor's), then a
//! launcher's SEND on its view service's request endpoint, as
//! `viewd_labels::RESOLVER_NAME`, then a copy of each capability the
//! session's entry holds on a server-session endpoint, under the name
//! `crate::endpoints` gives it (`crate::service`). A profile's endpoints
//! and uses together fit in what the table holds past the first two
//! (`sessiond_config::endpoints::LEADER_GRANTS_MAX`), which sessiond-config
//! refuses at load; [`LEADER_GRANTS_RESERVED`]'s assertion keeps the first
//! two within the reserve it leaves.
use ipc::{sessiond_labels as sl, viewd_labels};
use sessiond_config::endpoints::LEADER_GRANTS_RESERVED;

/// The capabilities every leader's granted table holds, each under its name:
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

/// The named entries of an instance given `HOLD_ARG` ([`Named::held`]).
const HOLD_ENTRIES: usize = 2;

// The most entries [`Named::granted`] puts before a session's held
// capabilities: the held ones and each of the floor's, then the resolver,
// which takes a reserved entry of its own (hence `<`). A profile's endpoints
// and uses fill the rest of the granted table, which sessiond-config bounds
// by the reserve this checks.
const _: () = assert!(
    HOLD_ENTRIES + process_abi::FLOOR_NAMES.len() < LEADER_GRANTS_RESERVED,
    "sessiond's granted entries outgrow sessiond-config's LEADER_GRANTS_RESERVED"
);

impl Named
{
    /// No named entry: those of an instance without the test hooks.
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

    /// The `nth` of the test seeds the mask `seeds` names, in the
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
        let entries: [(&'static str, u64); HOLD_ENTRIES] = [
            (sl::HOLD_NOTIFICATION_NAME, notification),
            (sl::HOLD_QUEUE_NAME, queue),
        ];
        Some(Self {
            entries: entries.to_vec(),
            test_seeds: [0; sl::TEST_SEEDS.len()],
        })
    }

    /// The entries of an app leader's granted table that sessiond holds for
    /// every session, each name with the original its copy is derived from:
    /// sessiond's, then the session's launcher SEND on its view service's
    /// request endpoint, `resolver`, as `viewd_labels::RESOLVER_NAME`. An
    /// app's root is its view, so the session's vfsd root is not among them.
    pub fn granted(&self, resolver: u64) -> Vec<(&'static str, u64)>
    {
        self.entries
            .iter()
            .copied()
            .chain(core::iter::once((viewd_labels::RESOLVER_NAME, resolver)))
            .collect()
    }
}
