// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/sessiond/config/src/launch.rs

//! What a profile asks of the start of one of its sessions
//! (docs/session-supervision.md § Profiles): the session's budget nodes, the
//! split of `memory_max` and `services_share`, and the options of its
//! leader's create.

use ipc::procmgr_labels;

/// Bytes of the page memmgr counts a node's max in.
pub const PAGE_BYTES: u64 = 4096;

/// A node max for memmgr: `u64::MAX` for none.
pub const NO_MAX: u64 = u64::MAX;

/// The maxima, in pages, of a session's three budget nodes, [`NO_MAX`] for
/// none: the session's node, under it the services node, where the session's
/// own services run, and the jobs node, to which the leader and every process
/// it starts are charged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget
{
    /// The session node's max: `memory_max`.
    pub session: u64,
    /// The services node's max: `services_share`.
    pub services: u64,
    /// The jobs node's max: `memory_max` less `services_share`, or the
    /// whole `memory_max` when no share is set.
    pub jobs: u64,
}

/// The pages `bytes` fills, rounded up; [`NO_MAX`] for none.
const fn pages(bytes: Option<u64>) -> u64
{
    match bytes
    {
        Some(bytes) => bytes.div_ceil(PAGE_BYTES),
        None => NO_MAX,
    }
}

/// The budget nodes of a session of a profile whose `memory_max` is
/// `memory_max` and `services_share` `services_share`, in bytes. A profile
/// decoder takes holds a share below a finite max; a share at or above it
/// gives the jobs node no page.
#[must_use]
pub const fn budget(memory_max: Option<u64>, services_share: Option<u64>) -> Budget
{
    let jobs = match (memory_max, services_share)
    {
        (Some(max), Some(share)) => pages(Some(max.saturating_sub(share))),
        (Some(max), None) => pages(Some(max)),
        (None, _) => NO_MAX,
    };
    Budget {
        session: pages(memory_max),
        services: pages(services_share),
        jobs,
    }
}

/// The share of the jobs node's max the session-scratch node takes: its max
/// is the jobs node's divided by this (docs/limits.md).
pub const SCRATCH_SHARE: u64 = 4;

/// The max, in pages, of the session-scratch node under a jobs node of max
/// `jobs` pages: a [`SCRATCH_SHARE`]th of it, at least a page; [`NO_MAX`]
/// under a jobs node with none. The view service charges the session's
/// `/temp`, `/runtime` and in-memory owner storage to it, so they take at
/// most that share of what the session's jobs may hold.
#[must_use]
pub const fn scratch_quota(jobs: u64) -> u64
{
    if jobs == NO_MAX
    {
        return NO_MAX;
    }
    let share = jobs / SCRATCH_SHARE;
    if share == 0 { 1 } else { share }
}

/// Whether a profile of `memory_max` `memory_max` and `services_share`
/// `services_share`, in bytes, bounds its session's view service
/// (docs/session-supervision.md § Profiles, Validation at load): every
/// session has one, in its services node, so a profile states a finite
/// `memory_max` and a `services_share` below it, which leaves the jobs node
/// at least a page.
#[must_use]
pub const fn bounds_view(memory_max: Option<u64>, services_share: Option<u64>) -> bool
{
    match (memory_max, services_share)
    {
        (Some(max), Some(share)) => share < max,
        _ => false,
    }
}

/// The options of a create sessiond makes on its session creator or on a
/// session's tree creator: the `CREATE_FROM_FILE` of a session's view service
/// and of the configuration reader ([`Self::label`]), the reader's on the
/// session creator alone, or the `CREATE_FROM_APP` of a leader's app entry
/// ([`Self::app_label`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaderCreate
{
    /// The profile sets `private_image`: the create carries
    /// `CREATE_PRIVATE_IMAGE`, which procmgr records on the leader's tree so
    /// that every process of the session is loaded from a private image of
    /// its program.
    pub private_image: bool,
    /// An interface handed a death relay: the create carries
    /// `CREATE_DEATH_RELAY`. A session started at boot has none.
    pub relay: bool,
    /// The leader's priority, and its band ceiling.
    pub priority: u8,
}

impl LeaderCreate
{
    /// The create's label: suspended, its argv given, charged to the node
    /// the request carries and contained, at the priority, with the flags
    /// the options ask.
    #[must_use]
    pub const fn label(self) -> u64
    {
        let mut label = procmgr_labels::CREATE_FROM_FILE
            | procmgr_labels::CREATE_ARGV_ENV
            | procmgr_labels::CREATE_CHARGE_NODE
            | procmgr_labels::CREATE_CONTAIN
            | procmgr_labels::create_sched_bits(self.priority, self.priority);
        if self.relay
        {
            label |= procmgr_labels::CREATE_DEATH_RELAY;
        }
        if self.private_image
        {
            label |= procmgr_labels::CREATE_PRIVATE_IMAGE;
        }
        label
    }

    /// The label of the `CREATE_FROM_APP` that creates an app leader from an
    /// entry that is not interpreted: [`Self::label`]'s flags under
    /// `CREATE_FROM_APP`'s opcode, but `CREATE_ARGV_ENV`. An app leader
    /// takes no argv: procmgr records its entry on it, which
    /// `QUERY_IDENTITY` answers, and the create's caps, the app's
    /// directory, an interpreted entry's interpreter's, the charge node's
    /// handle and the relay, then fill a message's four slots.
    #[must_use]
    pub const fn app_label(self) -> u64
    {
        (self.label() & !procmgr_labels::CREATE_APP_OPCODE_MASK & !procmgr_labels::CREATE_ARGV_ENV)
            | procmgr_labels::CREATE_FROM_APP
    }

    /// The label of the `CREATE_FROM_APP` that creates an app leader from an
    /// interpreted entry: [`Self::app_label`]'s, with
    /// `CREATE_APP_INTERPRETER`.
    #[must_use]
    pub const fn interpreted_app_label(self) -> u64
    {
        self.app_label() | procmgr_labels::CREATE_APP_INTERPRETER
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    // Defect caught: a session-scratch node as large as the jobs node, so a
    // session's scratch can take what its jobs need, or one of no page, so
    // the view's first scratch page is refused.
    #[test]
    fn the_scratch_node_takes_a_share_of_the_jobs_node()
    {
        assert_eq!(scratch_quota(4096), 1024);
        assert_eq!(scratch_quota(3), 1);
        assert_eq!(scratch_quota(NO_MAX), NO_MAX);
    }

    // Defect caught: the jobs node given the session's whole max beside the
    // services' share, so the two together overrun the session, or a size
    // rounded down, so a node takes a page less than the profile states.
    #[test]
    fn the_jobs_node_takes_the_max_less_the_share()
    {
        let mib = 1 << 20;
        assert_eq!(
            budget(Some(64 * mib), Some(16 * mib)),
            Budget {
                session: 16384,
                services: 4096,
                jobs: 12288,
            }
        );
        assert_eq!(
            budget(Some(64 * mib), None),
            Budget {
                session: 16384,
                services: NO_MAX,
                jobs: 16384,
            }
        );
        assert_eq!(
            budget(None, Some(mib)),
            Budget {
                session: NO_MAX,
                services: 256,
                jobs: NO_MAX,
            }
        );
        assert_eq!(budget(Some(PAGE_BYTES + 1), None).session, 2);
        assert_eq!(budget(Some(mib), Some(mib)).jobs, 0);
    }

    // Defect caught: a profile whose view service no max bounds taken at
    // load, so its session's services node, or its whole session, grows
    // without bound; or a bounded profile refused.
    #[test]
    fn only_a_share_below_a_finite_max_bounds_the_view()
    {
        let mib = 1 << 20;
        assert!(bounds_view(Some(64 * mib), Some(8 * mib)));
        assert!(!bounds_view(None, Some(8 * mib)));
        assert!(!bounds_view(Some(64 * mib), None));
        assert!(!bounds_view(None, None));
        assert!(!bounds_view(Some(mib), Some(mib)));
    }

    // Defect caught: a private-image profile's leader created shared, so its
    // session's processes share text with every other instance; a relay
    // flag on a boot session's create, which carries no relay cap; a
    // leader's create under another opcode, without the profile's flags,
    // with a flag CREATE_FROM_APP refuses, or with the interpreter flag its
    // entry does not call for; a leader's create asking more
    // caps than a message carries, as an interpreted entry's with an argv
    // and a relay does.
    #[test]
    fn the_leader_label_carries_what_the_profile_and_the_opener_ask()
    {
        let plain = LeaderCreate {
            private_image: false,
            relay: false,
            priority: 5,
        };
        let base = plain.label();
        assert_eq!(base & procmgr_labels::CREATE_PRIVATE_IMAGE, 0);
        assert_eq!(base & procmgr_labels::CREATE_DEATH_RELAY, 0);
        assert_ne!(base & procmgr_labels::CREATE_CONTAIN, 0);
        assert_ne!(base & procmgr_labels::CREATE_CHARGE_NODE, 0);
        let both = LeaderCreate {
            private_image: true,
            relay: true,
            ..plain
        };
        assert_eq!(
            both.label(),
            base | procmgr_labels::CREATE_PRIVATE_IMAGE | procmgr_labels::CREATE_DEATH_RELAY
        );
        let app = both.app_label();
        assert_eq!(
            app & procmgr_labels::CREATE_APP_OPCODE_MASK,
            procmgr_labels::CREATE_FROM_APP
        );
        assert_eq!(
            app & !procmgr_labels::CREATE_APP_OPCODE_MASK,
            both.label()
                & !procmgr_labels::CREATE_APP_OPCODE_MASK
                & !procmgr_labels::CREATE_ARGV_ENV
        );
        assert_eq!(app & procmgr_labels::CREATE_APP_REFUSED, 0);
        assert_eq!(
            both.interpreted_app_label(),
            app | procmgr_labels::CREATE_APP_INTERPRETER
        );
        // The caps the label's flags call for: the app's directory, then one
        // for each flag that takes a cap of its own.
        let caps = |label: u64| {
            [
                procmgr_labels::CREATE_APP_INTERPRETER,
                procmgr_labels::CREATE_CHARGE_NODE,
                procmgr_labels::CREATE_ARGV_ENV,
                procmgr_labels::CREATE_DEATH_RELAY,
            ]
            .into_iter()
            .filter(|&flag| label & flag != 0)
            .count()
            .saturating_add(1)
        };
        for options in [plain, both]
        {
            for label in [options.app_label(), options.interpreted_app_label()]
            {
                assert!(caps(label) <= syscall_abi::MSG_CAP_SLOTS_MAX);
            }
        }
        let lowest = LeaderCreate {
            priority: 0,
            ..plain
        };
        assert_eq!(
            base & !lowest.label(),
            procmgr_labels::create_sched_bits(5, 5) & !procmgr_labels::create_sched_bits(0, 0)
        );
    }
}
