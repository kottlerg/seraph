// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/svc-defs/src/sink_watch.rs

//! svcmgr's record of one log-sink instance's start: when svcmgr created it,
//! when its bootstrap round was served, and when svcmgr read each step bit
//! the instance signals on the log-sink open Notification
//! (`logd_codec::sink_open`). From it svcmgr names the step an instance
//! reached ([`Reached`]), logs the time to each step once the gate opens
//! ([`SinkStart::times`]), and watches a restarted instance that has no
//! handover source for its gate ([`SinkStart::poll`]): one that has not
//! opened it within [`SINK_OPEN_BOUND_MS`] of its round is reported on the
//! console once, with the step it reached
//! (`services/svcmgr/docs/restart-protocol.md` § Log sink start and emergency print).
//!
//! A time is the one at which svcmgr read the bit, not the one at which the
//! instance sent it: bits sent between two reads are read together.

use core::fmt;

use logd_codec::sink_open::{CONSOLE_WRITERS_OPEN, GATE_OPEN, OWNER_STARTED};

use crate::serial_clients::SINK_OPEN_BOUND_MS;

/// Nanoseconds per millisecond.
const NS_PER_MS: u64 = 1_000_000;

/// [`SINK_OPEN_BOUND_MS`] in nanoseconds.
const SINK_OPEN_BOUND_NS: u64 = SINK_OPEN_BOUND_MS * NS_PER_MS;

/// How svcmgr started a log-sink instance.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind
{
    /// The first launch, from the reconciliation; its round carries a
    /// handover source.
    Launch,
    /// A restart whose round carries a handover source: procmgr had not yet
    /// reported init reaped, so init-logd still serves the log endpoint.
    HandoverRestart,
    /// A restart whose round carries no handover source: nobody receives on
    /// the log endpoint until the instance's gate opens. The only kind
    /// [`SinkStart::poll`] watches.
    Restart,
}

impl Kind
{
    /// The kind's name in svcmgr's open line.
    #[must_use]
    pub const fn name(self) -> &'static str
    {
        match self
        {
            Self::Launch => "launch",
            Self::HandoverRestart => "handover-restart",
            Self::Restart => "restart",
        }
    }
}

/// The last step of its start a log-sink instance is known to have reached.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Reached
{
    /// svcmgr created the instance; its bootstrap round is not yet served.
    Created,
    /// svcmgr served its bootstrap round.
    Round,
    /// Its owner thread started ([`OWNER_STARTED`]).
    Owner,
    /// Its console writers are open ([`CONSOLE_WRITERS_OPEN`]).
    Writers,
    /// Its gate is open ([`GATE_OPEN`]): it serves.
    Gate,
}

impl Reached
{
    /// The step's name in svcmgr's lines.
    #[must_use]
    pub const fn name(self) -> &'static str
    {
        match self
        {
            Self::Created => "created",
            Self::Round => "round",
            Self::Owner => "owner",
            Self::Writers => "writers",
            Self::Gate => "gate",
        }
    }
}

/// Where svcmgr's watch of a restarted log sink's gate stands
/// ([`SinkStart::poll`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Watch
{
    /// Nothing to wait for: the instance is not watched, its gate is open, or
    /// the report was made.
    Idle,
    /// The main loop waits at most `ms` milliseconds, at least 1.
    Wait
    {
        ms: u64
    },
    /// The bound passed with the gate closed as far as svcmgr has read: read
    /// the open Notification, pass its bits to [`SinkStart::on_bits`], then
    /// call [`SinkStart::report`].
    Due,
}

/// The milliseconds from an instance's creation to each step svcmgr has read,
/// `None` for a step not yet read.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct StepTimes
{
    pub round_ms: Option<u64>,
    pub owner_ms: Option<u64>,
    pub writers_ms: Option<u64>,
    pub gate_ms: Option<u64>,
}

/// The text of an [`OpenLine`] before the service's name, which svctest
/// matches.
pub const OPEN_START: &str = "log sink open: ";

/// svcmgr's line when a log-sink instance's gate opens:
/// `log sink open: <service> kind=<kind> round=<t> owner=<t> writers=<t>
/// gate=<t>`, each `<t>` the time from the instance's creation to the step
/// (`12 ms`), `-` for a step whose bit svcmgr did not read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct OpenLine<'a>
{
    pub service: &'a str,
    pub kind: Kind,
    pub times: StepTimes,
}

/// A step's time in an [`OpenLine`].
struct Ms(Option<u64>);

impl fmt::Display for Ms
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        match self.0
        {
            Some(ms) => write!(f, "{ms} ms"),
            None => f.write_str("-"),
        }
    }
}

impl fmt::Display for OpenLine<'_>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        let StepTimes {
            round_ms,
            owner_ms,
            writers_ms,
            gate_ms,
        } = self.times;
        write!(
            f,
            "{OPEN_START}{} kind={} round={} owner={} writers={} gate={}",
            self.service,
            self.kind.name(),
            Ms(round_ms),
            Ms(owner_ms),
            Ms(writers_ms),
            Ms(gate_ms)
        )
    }
}

/// svcmgr's line when a watched log-sink instance has not opened its gate
/// within [`SINK_OPEN_BOUND_MS`] of its round:
/// `log sink not open: <service> reached=<step> bound=<ms> ms`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct NotOpenLine<'a>
{
    pub service: &'a str,
    pub reached: Reached,
}

impl fmt::Display for NotOpenLine<'_>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        write!(
            f,
            "log sink not open: {} reached={} bound={SINK_OPEN_BOUND_MS} ms",
            self.service,
            self.reached.name()
        )
    }
}

/// svcmgr's record of one log-sink instance's start, on its monotonic clock
/// in nanoseconds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SinkStart
{
    kind: Kind,
    created_ns: u64,
    round_ns: Option<u64>,
    owner_ns: Option<u64>,
    writers_ns: Option<u64>,
    gate_ns: Option<u64>,
    /// The watch's report was made.
    reported: bool,
}

/// `at` as the milliseconds since `from`, rounded up.
const fn since_ms(from: u64, at: Option<u64>) -> Option<u64>
{
    match at
    {
        Some(at) => Some(at.saturating_sub(from).div_ceil(NS_PER_MS)),
        None => None,
    }
}

impl SinkStart
{
    /// An instance of `kind` that svcmgr created at `now_ns`.
    #[must_use]
    pub const fn new(kind: Kind, now_ns: u64) -> Self
    {
        Self {
            kind,
            created_ns: now_ns,
            round_ns: None,
            owner_ns: None,
            writers_ns: None,
            gate_ns: None,
            reported: false,
        }
    }

    /// The kind the instance was started as.
    #[must_use]
    pub const fn kind(&self) -> Kind
    {
        self.kind
    }

    /// svcmgr served the instance's bootstrap round at `now_ns`.
    pub const fn round_served(&mut self, now_ns: u64)
    {
        if self.round_ns.is_none()
        {
            self.round_ns = Some(now_ns);
        }
    }

    /// svcmgr read `bits` from the open Notification at `now_ns`. Each step
    /// bit read for the first time records `now_ns`; a bit no step defines is
    /// ignored. Returns whether this read opened the gate.
    pub const fn on_bits(&mut self, bits: u64, now_ns: u64) -> bool
    {
        if bits & OWNER_STARTED != 0 && self.owner_ns.is_none()
        {
            self.owner_ns = Some(now_ns);
        }
        if bits & CONSOLE_WRITERS_OPEN != 0 && self.writers_ns.is_none()
        {
            self.writers_ns = Some(now_ns);
        }
        if bits & GATE_OPEN != 0 && self.gate_ns.is_none()
        {
            self.gate_ns = Some(now_ns);
            return true;
        }
        false
    }

    /// The last step the instance is known to have reached.
    #[must_use]
    pub const fn reached(&self) -> Reached
    {
        if self.gate_ns.is_some()
        {
            Reached::Gate
        }
        else if self.writers_ns.is_some()
        {
            Reached::Writers
        }
        else if self.owner_ns.is_some()
        {
            Reached::Owner
        }
        else if self.round_ns.is_some()
        {
            Reached::Round
        }
        else
        {
            Reached::Created
        }
    }

    /// The time from the instance's creation to each step read so far.
    #[must_use]
    pub const fn times(&self) -> StepTimes
    {
        StepTimes {
            round_ms: since_ms(self.created_ns, self.round_ns),
            owner_ms: since_ms(self.created_ns, self.owner_ns),
            writers_ms: since_ms(self.created_ns, self.writers_ns),
            gate_ms: since_ms(self.created_ns, self.gate_ns),
        }
    }

    /// Where the watch of the instance's gate stands at `now_ns`. Only a
    /// [`Kind::Restart`] instance whose round was served is watched; its
    /// deadline is [`SINK_OPEN_BOUND_MS`] after the round. The report comes
    /// once: after [`SinkStart::report`] has made it the watch is idle.
    #[must_use]
    pub const fn poll(&self, now_ns: u64) -> Watch
    {
        let Some(round_ns) = self.round_ns
        else
        {
            return Watch::Idle;
        };
        if !matches!(self.kind, Kind::Restart) || self.gate_ns.is_some() || self.reported
        {
            return Watch::Idle;
        }
        let deadline_ns = round_ns.saturating_add(SINK_OPEN_BOUND_NS);
        if now_ns >= deadline_ns
        {
            return Watch::Due;
        }
        let left = deadline_ns.saturating_sub(now_ns).div_ceil(NS_PER_MS);
        Watch::Wait {
            ms: if left == 0 { 1 } else { left },
        }
    }

    /// After a [`Watch::Due`], once svcmgr has read the open Notification
    /// and passed its bits to [`SinkStart::on_bits`]: the step to report
    /// when the gate is still closed at `now_ns`, the report then made and the
    /// watch idle from now on; `None` when that read opened the gate or the
    /// watch is not due. A gate bit the instance sent before the deadline,
    /// while svcmgr was busy, so cancels the report.
    pub const fn report(&mut self, now_ns: u64) -> Option<Reached>
    {
        if !matches!(self.poll(now_ns), Watch::Due)
        {
            return None;
        }
        self.reported = true;
        Some(self.reached())
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    const MS: u64 = NS_PER_MS;

    #[test]
    fn the_step_reached_follows_the_bits_read()
    {
        let mut start = SinkStart::new(Kind::Restart, 0);
        assert_eq!(start.reached(), Reached::Created);
        start.round_served(MS);
        assert_eq!(start.reached(), Reached::Round);
        assert!(!start.on_bits(OWNER_STARTED, 2 * MS));
        assert_eq!(start.reached(), Reached::Owner);
        assert!(!start.on_bits(CONSOLE_WRITERS_OPEN, 3 * MS));
        assert_eq!(start.reached(), Reached::Writers);
        assert!(start.on_bits(GATE_OPEN, 4 * MS));
        assert_eq!(start.reached(), Reached::Gate);
        // The gate opens once.
        assert!(!start.on_bits(GATE_OPEN, 5 * MS));
    }

    #[test]
    fn bits_read_together_take_one_time_and_an_unknown_bit_is_ignored()
    {
        let mut start = SinkStart::new(Kind::Launch, 10 * MS);
        start.round_served(12 * MS);
        assert!(!start.on_bits(1 << 40, 13 * MS));
        assert_eq!(start.reached(), Reached::Round);
        assert!(start.on_bits(OWNER_STARTED | CONSOLE_WRITERS_OPEN | GATE_OPEN, 20 * MS));
        assert_eq!(
            start.times(),
            StepTimes {
                round_ms: Some(2),
                owner_ms: Some(10),
                writers_ms: Some(10),
                gate_ms: Some(10),
            }
        );
    }

    #[test]
    fn a_later_read_keeps_the_first_time_of_a_step()
    {
        let mut start = SinkStart::new(Kind::Restart, 0);
        start.round_served(MS);
        start.round_served(9 * MS);
        let _ = start.on_bits(OWNER_STARTED, 2 * MS);
        let _ = start.on_bits(OWNER_STARTED | CONSOLE_WRITERS_OPEN, 3 * MS);
        let times = start.times();
        assert_eq!(times.round_ms, Some(1));
        assert_eq!(times.owner_ms, Some(2));
        assert_eq!(times.writers_ms, Some(3));
        assert_eq!(times.gate_ms, None);
    }

    #[test]
    fn times_round_up_to_the_millisecond()
    {
        let mut start = SinkStart::new(Kind::Restart, 0);
        start.round_served(1);
        assert_eq!(start.times().round_ms, Some(1));
    }

    #[test]
    fn only_a_restart_with_no_handover_source_is_watched()
    {
        for kind in [Kind::Launch, Kind::HandoverRestart]
        {
            let mut start = SinkStart::new(kind, 0);
            start.round_served(0);
            assert_eq!(start.poll(SINK_OPEN_BOUND_NS + MS), Watch::Idle);
        }
    }

    #[test]
    fn the_watch_starts_at_the_round()
    {
        let start = SinkStart::new(Kind::Restart, 0);
        assert_eq!(start.poll(SINK_OPEN_BOUND_NS * 4), Watch::Idle);
        let mut start = start;
        start.round_served(2 * MS);
        assert_eq!(
            start.poll(3 * MS),
            Watch::Wait {
                ms: SINK_OPEN_BOUND_MS - 1
            }
        );
        assert_eq!(
            start.poll(2 * MS + SINK_OPEN_BOUND_NS - 1),
            Watch::Wait { ms: 1 }
        );
    }

    #[test]
    fn the_bound_reports_once_with_the_step_reached()
    {
        let mut start = SinkStart::new(Kind::Restart, 0);
        start.round_served(0);
        let _ = start.on_bits(OWNER_STARTED, MS);
        assert_eq!(start.poll(SINK_OPEN_BOUND_NS), Watch::Due);
        assert_eq!(start.report(SINK_OPEN_BOUND_NS), Some(Reached::Owner));
        assert_eq!(start.poll(SINK_OPEN_BOUND_NS + MS), Watch::Idle);
        assert_eq!(start.report(SINK_OPEN_BOUND_NS + MS), None);
    }

    // The defect caught (PR #1943's review): the watch reported the step from
    // the bits svcmgr had read before its wait, so a gate opened within the
    // bound while svcmgr was busy was reported not open. The report follows
    // the read made at the deadline.
    #[test]
    fn a_gate_read_at_the_deadline_cancels_the_report()
    {
        let mut start = SinkStart::new(Kind::Restart, 0);
        start.round_served(0);
        let _ = start.on_bits(OWNER_STARTED, MS);
        assert_eq!(start.poll(SINK_OPEN_BOUND_NS + MS), Watch::Due);
        assert!(start.on_bits(CONSOLE_WRITERS_OPEN | GATE_OPEN, SINK_OPEN_BOUND_NS + MS));
        assert_eq!(start.report(SINK_OPEN_BOUND_NS + MS), None);
        assert_eq!(start.poll(SINK_OPEN_BOUND_NS + 2 * MS), Watch::Idle);
    }

    #[test]
    fn no_report_before_the_deadline()
    {
        let mut start = SinkStart::new(Kind::Restart, 0);
        assert_eq!(start.report(SINK_OPEN_BOUND_NS), None);
        start.round_served(0);
        assert_eq!(start.report(SINK_OPEN_BOUND_NS - 1), None);
        assert_eq!(start.report(SINK_OPEN_BOUND_NS), Some(Reached::Round));
    }

    #[test]
    fn an_open_gate_ends_the_watch()
    {
        let mut start = SinkStart::new(Kind::Restart, 0);
        start.round_served(0);
        assert!(start.on_bits(OWNER_STARTED | CONSOLE_WRITERS_OPEN | GATE_OPEN, MS));
        assert_eq!(start.poll(SINK_OPEN_BOUND_NS * 2), Watch::Idle);
    }

    #[test]
    fn the_open_line_gives_each_step_time()
    {
        let mut start = SinkStart::new(Kind::Restart, 0);
        start.round_served(3 * MS);
        let _ = start.on_bits(OWNER_STARTED, 41 * MS);
        let _ = start.on_bits(CONSOLE_WRITERS_OPEN | GATE_OPEN, 45 * MS);
        let line = OpenLine {
            service: "logd",
            kind: start.kind(),
            times: start.times(),
        };
        assert_eq!(
            line.to_string(),
            "log sink open: logd kind=restart round=3 ms owner=41 ms writers=45 ms gate=45 ms"
        );
        assert!(line.to_string().starts_with(OPEN_START));
        let unread = OpenLine {
            service: "logd",
            kind: Kind::HandoverRestart,
            times: StepTimes {
                gate_ms: Some(9),
                ..StepTimes::default()
            },
        };
        assert_eq!(
            unread.to_string(),
            "log sink open: logd kind=handover-restart round=- owner=- writers=- gate=9 ms"
        );
    }

    #[test]
    fn the_not_open_line_names_the_step_and_the_bound()
    {
        let line = NotOpenLine {
            service: "logd",
            reached: Reached::Owner,
        };
        assert_eq!(
            line.to_string(),
            "log sink not open: logd reached=owner bound=8000 ms"
        );
    }

    #[test]
    fn the_step_bits_are_distinct()
    {
        assert_eq!(OWNER_STARTED & CONSOLE_WRITERS_OPEN, 0);
        assert_eq!(OWNER_STARTED & GATE_OPEN, 0);
        assert_eq!(CONSOLE_WRITERS_OPEN & GATE_OPEN, 0);
        assert!(Reached::Created < Reached::Round && Reached::Writers < Reached::Gate);
    }
}
