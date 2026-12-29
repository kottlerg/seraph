// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/entropyd.rs

//! The entropy-contribution path end to end: svcmgr gives entropyd the
//! `EntropyControl` copy its `entropy_authority` recipe names, entropyd reads
//! the virtio-rng driver through the `hwrng` class, and the kernel accepts the
//! bytes through `SYS_ENTROPY_CONTRIBUTE`.
//!
//! entropyd logs one line once the kernel has accepted its first contribution,
//! and only then, so the line in logd's history is the evidence. svctest holds
//! no `EntropyControl` cap of its own: svcmgr gives the authority to one
//! service.
//!
//! The boot's entropyd logs its line to init-logd, whose ring keeps the newest
//! 16 KiB, so another sender's lines can take its place before logd takes the
//! ring over (the `initflood` fixture's do when the handover comes late). The
//! phase therefore ends that entropyd through the debug authority, and awaits
//! the line of the instance svcmgr restarts under the recipe's
//! `restart = on_failure`, which logs to logd itself. The line is read from
//! the history of that instance's badge, so no earlier one can stand for it,
//! and it shows that the restart delivered the `EntropyControl` copy again.
//! Runs before the `logd_restart` phase, which replaces logd's table.

use std::time::Duration;

use crate::bootstrap::Caps;
use crate::phases::progress::Progress;
use crate::runner::Phase;

/// entropyd's process name, its recipe's `argv`.
const NAME: &[u8] = b"entropyd";

/// The start of entropyd's line for its first accepted contribution.
const ACCEPTED_LINE: &[u8] = b"entropy contribution accepted: ";

/// How often the processes and logd's history are read while the phase waits.
const POLL_INTERVAL: Duration = Duration::from_millis(50);

pub fn phases() -> &'static [Phase]
{
    &[Phase {
        name: "entropyd_contribution",
        run: contribution_phase,
    }]
}

/// End entropyd, and wait for the first-contribution line of the instance
/// svcmgr restarts, in logd's history, for as long as the restart makes
/// progress ([`Progress`]).
fn contribution_phase(caps: &Caps)
{
    assert!(
        caps.logd_query != 0,
        "entropyd_contribution: no logd.query cap"
    );
    assert!(
        caps.debug_authority != 0,
        "entropyd_contribution: no debug authority"
    );
    let ended = super::crash::badge_named(caps.debug_authority, NAME)
        .expect("entropyd_contribution: LIST_PROCESSES lists no entropyd");
    super::logd_sinks::kill(caps.debug_authority, ended, "entropyd");
    let mut progress = Progress::new(caps.logd_query);
    loop
    {
        let next = super::crash::badges_named(caps.debug_authority, NAME)
            .into_iter()
            .find(|&badge| badge != ended);
        if next.is_some_and(|badge| contribution_logged(caps.logd_query, badge))
        {
            return;
        }
        progress.look();
        if let Some(why) = progress.ended()
        {
            panic!(
                "entropyd_contribution: no accepted contribution logged by the restarted entropyd \
                 (badge {next:?}): {why}"
            );
        }
        std::thread::sleep(POLL_INTERVAL);
    }
}

/// Whether logd's history of `badge` holds the first-contribution line. A
/// process that has logged nothing has no slot, so none is read for it.
fn contribution_logged(query: u64, badge: u64) -> bool
{
    super::procmgr::logd_slots(query)
        .iter()
        .any(|&(sender, ..)| sender == badge)
        && super::procmgr::logd_history_with(query, Some(badge), |entry| {
            entry.bytes.starts_with(ACCEPTED_LINE)
        })
        .into_iter()
        .any(|hit| hit)
}
