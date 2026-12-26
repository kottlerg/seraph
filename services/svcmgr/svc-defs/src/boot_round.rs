// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/svc-defs/src/boot_round.rs

//! The deadline of svcmgr's bootstrap rounds of a child it started, on its
//! launch and on every restart (`services/svcmgr/docs/restart-protocol.md`
//! § Shared spawn primitives). svcmgr serves the rounds on its only thread,
//! so a live child that never sends its bootstrap request would hold every
//! death, stop and restart svcmgr makes; the rounds therefore end at a
//! deadline, and svcmgr routes a child from which it has received no request by
//! then as a death with `EXIT_KILLED`.

use core::fmt;

use crate::sink_watch::{SINK_STEP_BOUND_MS, SinkStart};

/// Nanoseconds per millisecond.
const NS_PER_MS: u64 = 1_000_000;

/// The longest, in milliseconds, from a child's `START_PROCESS` to the end of
/// its last bootstrap round before svcmgr ends the rounds and routes the
/// child as hung, for every service but the log sink, whose rounds end at its
/// kill deadline ([`SinkStart::kill_deadline_ns`]): the bound every fatal
/// service keeps for a child it creates.
pub const BOOTSTRAP_ROUND_BOUND_MS: u64 = ipc::bootstrap::ROUNDS_BOUND_MS;

// The same step, a runtime's start to its bootstrap request, that
// `SINK_STEP_BOUND_MS` bounds for the log sink's first step, so one measured
// value sets both (docs/limits.md).
const _: () = assert!(BOOTSTRAP_ROUND_BOUND_MS == SINK_STEP_BOUND_MS);

/// [`BOOTSTRAP_ROUND_BOUND_MS`] in nanoseconds.
const BOOTSTRAP_ROUND_BOUND_NS: u64 = BOOTSTRAP_ROUND_BOUND_MS * NS_PER_MS;

/// The deadline, on svcmgr's monotonic clock in nanoseconds, of the bootstrap
/// rounds of a child svcmgr started at `started_ns`, over all its rounds:
/// the log sink's kill deadline when `sink` is its start record, and
/// `started_ns` plus [`BOOTSTRAP_ROUND_BOUND_MS`] for every other service.
#[must_use]
pub const fn round_deadline_ns(started_ns: u64, sink: Option<&SinkStart>) -> u64
{
    if let Some(start) = sink
        && let Some(kill) = start.kill_deadline_ns()
    {
        return kill;
    }
    started_ns.saturating_add(BOOTSTRAP_ROUND_BOUND_NS)
}

/// The text of a [`HungInBootstrap`] line after the service's name.
const HUNG_IN_BOOTSTRAP: &str = " hung in bootstrap, after=";

/// svcmgr's line when a child's bootstrap rounds end at their deadline with
/// no request received from it: `<service> hung in bootstrap, after=<t> ms`, `<t>`
/// the milliseconds from its `START_PROCESS`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HungInBootstrap<'a>
{
    pub service: &'a str,
    pub after_ms: u64,
}

impl<'a> HungInBootstrap<'a>
{
    /// The line for `service`, started at `started_ns` and ended at `now_ns`.
    #[must_use]
    pub const fn new(service: &'a str, started_ns: u64, now_ns: u64) -> Self
    {
        Self {
            service,
            after_ms: now_ns.saturating_sub(started_ns).div_ceil(NS_PER_MS),
        }
    }
}

impl fmt::Display for HungInBootstrap<'_>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        write!(f, "{}{HUNG_IN_BOOTSTRAP}{} ms", self.service, self.after_ms)
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::sink_watch::{InitLogd, Kind};

    const MS: u64 = NS_PER_MS;

    // The defect caught (#1474): only the log sink's rounds had a deadline,
    // so a live child of any other service that never sent its bootstrap
    // request held svcmgr's only thread for the rest of the boot.
    #[test]
    fn every_service_s_rounds_end_at_a_deadline()
    {
        assert_eq!(
            round_deadline_ns(5 * MS, None),
            5 * MS + BOOTSTRAP_ROUND_BOUND_MS * MS
        );
        assert_eq!(round_deadline_ns(u64::MAX - 1, None), u64::MAX);
    }

    #[test]
    fn the_log_sink_s_rounds_end_at_its_kill_deadline()
    {
        let start = SinkStart::new(Kind::Launch, InitLogd::Serves, 7 * MS);
        assert_eq!(
            round_deadline_ns(7 * MS, Some(&start)),
            start
                .kill_deadline_ns()
                .expect("a start not yet killed has a kill deadline")
        );
        // One measured value bounds both: before its round the log sink's
        // deadline is the same bound from its start.
        assert_eq!(
            round_deadline_ns(7 * MS, Some(&start)),
            round_deadline_ns(7 * MS, None)
        );
    }

    #[test]
    fn the_hung_line_names_the_service_and_the_time()
    {
        let line = HungInBootstrap::new("vfsd", 2 * MS, 2 * MS + 12_000 * MS + 1);
        assert_eq!(line.to_string(), "vfsd hung in bootstrap, after=12001 ms");
    }
}
