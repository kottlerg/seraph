// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/svc-defs/src/sink_watch.rs

//! svcmgr's record of one log-sink instance's start: when svcmgr created it,
//! when its bootstrap round was served, and when svcmgr read each step bit
//! the instance signals on the log-sink open Notification
//! (`logd_codec::sink_open`). From it svcmgr names the step an instance
//! reached ([`Reached`]), logs the time to each step once the gate opens
//! ([`SinkStart::times`]), and keeps two deadlines ([`SinkStart::poll`]):
//!
//! - **The report:** a restarted instance that has no handover source and has
//!   not opened its gate within [`SINK_OPEN_BOUND_MS`] of its round is
//!   reported on the console once, with the step it reached; so is any
//!   instance whose steps svcmgr cannot read ([`SinkStart::without_steps`])
//!   and that may have no receiver before its gate, at the same bound.
//! - **The kill:** an instance of any kind whose start stops advancing is
//!   killed as hung ([`SinkStart::kill_deadline_ns`]): at its last step plus
//!   [`SINK_STEP_BOUND_MS`], and at its creation plus [`SINK_START_CAP_MS`]
//!   at the latest. svcmgr's destroy of it is bounded by
//!   [`SINK_DESTROY_BOUND_MS`], and what follows is [`Destroy::killed`].
//!
//! The rules are `services/svcmgr/docs/restart-protocol.md` § Log sink start
//! and emergency print, and § Hung log sink.
//!
//! A time is the one at which svcmgr read the bit, not the one at which the
//! instance sent it: bits sent between two reads are read together.

use core::fmt;

use ipc::procmgr_errors;
use logd_codec::sink_open::{CONSOLE_WRITERS_OPEN, GATE_OPEN, OWNER_STARTED};
use syscall_abi::{EXIT_KILLED, SyscallError};

use crate::held_lines::Down;
use crate::serial_clients::{HANDOVER_ATTEMPTS_MS, SINK_OPEN_BOUND_MS};

/// Nanoseconds per millisecond.
const NS_PER_MS: u64 = 1_000_000;

/// [`SINK_OPEN_BOUND_MS`] in nanoseconds.
const SINK_OPEN_BOUND_NS: u64 = SINK_OPEN_BOUND_MS * NS_PER_MS;

/// The longest, in milliseconds, a log-sink instance's start stays at one
/// step before svcmgr kills it as hung: from its creation, or from the last
/// step svcmgr read, to the next ([`SinkStart::kill_deadline_ns`]). A tuning
/// bound, twice the worst healthy step measured under load and at least the
/// [`HANDOVER_ATTEMPTS_MS`] the writers step of an instance with a handover
/// source may take (docs/limits.md).
pub const SINK_STEP_BOUND_MS: u64 = 12_000;

/// The longest, in milliseconds, from a log-sink instance's creation to its
/// gate before svcmgr kills it as hung, however its start advances. Set by
/// the restart budget: `RESTART_BURST` kills, each this cap, one whole
/// write of the kill's lines (`crate::emergency::PRINT_BOUND_MS`),
/// [`SINK_DESTROY_BOUND_MS`], the wait for the killed instance's teardown
/// (`crate::launch_retry::RELEASE_BOUND_MS`) and the worst create, fit in one
/// `RESTART_WINDOW_NS`, so a hang that persists ends the log sink down
/// within `2 x RESTART_BURST - 1` kills (docs/limits.md). A restart that waits
/// after a failed attempt adds nothing to the window, which runs on
/// `crate::budget_clock`.
pub const SINK_START_CAP_MS: u64 = 13_000;

/// The bound, in milliseconds, on svcmgr's `DESTROY_PROCESS` of a hung
/// log-sink instance ([`Destroy`]). A tuning bound above the measured destroy
/// times (docs/limits.md).
pub const SINK_DESTROY_BOUND_MS: u32 = 2_000;

const _: () = assert!(SINK_STEP_BOUND_MS >= HANDOVER_ATTEMPTS_MS);
const _: () = assert!(SINK_STEP_BOUND_MS <= SINK_START_CAP_MS);

/// [`SINK_STEP_BOUND_MS`] in nanoseconds.
const SINK_STEP_BOUND_NS: u64 = SINK_STEP_BOUND_MS * NS_PER_MS;

/// [`SINK_START_CAP_MS`] in nanoseconds.
const SINK_START_CAP_NS: u64 = SINK_START_CAP_MS * NS_PER_MS;

/// How svcmgr started a log-sink instance.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind
{
    /// The first launch, from the reconciliation, before which no instance can
    /// have released init-logd; its round carries a handover source.
    Launch,
    /// A restart before procmgr has reported init reaped: init-logd may still
    /// serve the log endpoint ([`InitLogd`] says whether it is certain to), so
    /// the round carries a handover source, unless init-logd has already
    /// exited and so revoked the one svcmgr mints it from.
    HandoverRestart,
    /// A restart whose round carries no handover source: nobody receives on
    /// the log endpoint until the instance's gate opens. The only kind whose
    /// start svcmgr reports ([`Due::Report`]) while it reads the instance's
    /// steps; with none to read, every instance that may have no receiver
    /// before its gate is reported ([`SinkStart::without_steps`]). The kill
    /// watches every kind.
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

    /// Whether an instance of this kind is given a handover source when
    /// init-logd still serves: every kind but [`Kind::Restart`], whose instance
    /// is the log endpoint's only possible receiver and takes nothing before
    /// its gate opens. A [`Kind::HandoverRestart`] after init-logd's exit has
    /// none, so true alone does not say that a handover follows.
    #[must_use]
    pub const fn has_handover_source(self) -> bool
    {
        !matches!(self, Self::Restart)
    }
}

/// What svcmgr knows of init-logd, the log endpoint's receiver until a
/// handover releases it (`services/svcmgr/docs/restart-protocol.md`
/// § Supervision hierarchy). init-logd exits on an acknowledged
/// `HANDOVER_RELEASE`, which only an instance with a handover source sends,
/// and that instance signals [`OWNER_STARTED`] before its first handover call;
/// procmgr reports init reaped only some time after the exit, and that report
/// also ends the fact ([`InitLogd::after_reap`]), since init-logd can end
/// with no step bit svcmgr reads. The fact is
/// sticky: once an instance may have released init-logd, no later read makes
/// it certain again.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InitLogd
{
    /// No instance with a handover source is known to have started its
    /// owner thread, and procmgr has not reported init reaped: init-logd
    /// serves the log endpoint, and takes svcmgr's lines at once.
    Serves,
    /// An instance with a handover source may have released init-logd: a
    /// line svcmgr logs before a next instance's gate may go to an endpoint
    /// no one drains.
    MayBeReleased,
}

impl InitLogd
{
    /// The fact once svcmgr drops the record `start` of a log-sink instance,
    /// at the routing of its death or at its kill. `last_read` is svcmgr's
    /// last read of the open Notification, made before the next start clears
    /// it: its bits and the time, passed to [`SinkStart::on_bits`], so a step
    /// bit sent since the read before is not missed; `None` when svcmgr holds
    /// no Notification. An instance with a handover source may have released
    /// init-logd once it is known to have reached its owner step, or, with no
    /// Notification to read that step from, once its round was served.
    #[must_use]
    pub const fn after(self, start: SinkStart, last_read: Option<(u64, u64)>) -> Self
    {
        let mut start = start;
        let released = match last_read
        {
            Some((bits, now_ns)) =>
            {
                let _ = start.on_bits(bits, now_ns);
                matches!(
                    start.reached(),
                    Reached::Owner | Reached::Writers | Reached::Gate
                )
            }
            None => !matches!(start.reached(), Reached::Created),
        };
        if released && start.kind.has_handover_source()
        {
            Self::MayBeReleased
        }
        else
        {
            self
        }
    }

    /// The fact once svcmgr reads procmgr's `QUERY_INIT_REAP` reply
    /// (`reap_reply`, as [`crate::log_sink_handover_owed`] takes it). init
    /// reaped means init-logd has exited, whatever ended it: a release no
    /// step bit told svcmgr of (an instance whose step source was not
    /// minted), or init-logd's own death. Any other answer leaves the fact as
    /// it was.
    #[must_use]
    pub fn after_reap(self, reap_reply: Option<(u64, u64)>) -> Self
    {
        if crate::log_sink_handover_owed(reap_reply)
        {
            self
        }
        else
        {
            Self::MayBeReleased
        }
    }
}

/// How svcmgr writes the lines of a hung log-sink instance's kill.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KillLines
{
    /// Logged, through init-logd: no one takes the lines once a handover,
    /// the instance's own or an earlier one's, has released it
    /// ([`kill_lines`] and [`not_destroyed_lines`] say when).
    Logged,
    /// Printed on the serial driver (`crate::emergency`).
    Printed,
    /// Printed on the serial driver, and logged instead when no write of the
    /// print reached a driver, so no byte of it can land beside init-logd's
    /// (`crate::emergency`): the down lines of a kill at the owner step whose
    /// destroy is not made or not answered ([`not_destroyed_lines`]).
    PrintedElseLogged,
    /// Not written at the kill: the hang goes with the held lines of the
    /// death the kill routes (`crate::held_lines::HeldLines::hang`), which
    /// svcmgr writes where the log endpoint's receiver is known. Its down
    /// lines, when the destroy is not made or not answered and there is no
    /// death to route, go as [`not_destroyed_lines`] says.
    Held,
}

/// How svcmgr writes the lines of a hung instance's kill (its hang line, and
/// its down lines when its destroy is not made or not answered):
///
/// - [`KillLines::Logged`] for an instance init-logd stands beside
///   ([`SinkStart::receives_before_gate`]) killed before its owner bit.
/// - [`KillLines::Held`] for such an instance killed after its owner bit
///   and before its writers opened, since its handover may or may not have
///   released init-logd.
/// - [`KillLines::Printed`] for every other: an instance with no init-logd
///   certain to be beside it (of kind [`Kind::Restart`], or started once an
///   earlier instance may have released init-logd, [`InitLogd`]), and one
///   whose writers opened, after init-logd acknowledged its release or after
///   its handover attempts ended with none, when init-logd still serves.
///
/// Before its owner bit an instance has not begun its handover, so init-logd
/// serves the log endpoint and is the UART's only userspace writer
/// (`docs/console-model.md` § Ownership across the boot lifecycle): it takes
/// the lines at once and writes them whole. Between its owner bit and its
/// writers a log call could go to an endpoint no one drains, and a print
/// could land beside init-logd's lines, so the kill writes neither.
#[must_use]
pub const fn kill_lines(start: &SinkStart, reached: Reached) -> KillLines
{
    if !start.receives_before_gate()
    {
        return KillLines::Printed;
    }
    match reached
    {
        Reached::Created | Reached::Round => KillLines::Logged,
        Reached::Owner => KillLines::Held,
        Reached::Writers | Reached::Gate => KillLines::Printed,
    }
}

/// How svcmgr writes the down lines of a kill written as `kill` says when
/// its destroy is not made or not answered, so that the log sink ends down
/// with no death to route and no question to procmgr: as the kill's, and for
/// [`KillLines::Held`], with no later delivery left, printed, or logged when
/// the print reaches no serial driver ([`KillLines::PrintedElseLogged`]).
/// After the instance's owner bit a log call could go to an endpoint no one
/// drains, since its handover may have released init-logd, and these are the
/// last lines before a critical log sink's shutdown; the print lands beside
/// init-logd's last lines only when init-logd still serves: when the hang
/// lies inside the handover, when the instance's writers opened after its
/// handover attempts ended with no acknowledgement, or when an earlier
/// instance reached its owner step and died before init-logd acknowledged
/// its release ([`InitLogd`])
/// (`docs/console-model.md` § Ownership across the boot lifecycle). With no
/// driver to print on nothing can land beside them, and init-logd, when it
/// still serves, writes the logged lines.
#[must_use]
pub const fn not_destroyed_lines(kill: KillLines) -> KillLines
{
    match kill
    {
        KillLines::Logged => KillLines::Logged,
        KillLines::Printed | KillLines::PrintedElseLogged => KillLines::Printed,
        KillLines::Held => KillLines::PrintedElseLogged,
    }
}

/// The most lines svcmgr logs at a log-sink instance's gate: the held lines
/// ([`crate::held_lines::HELD_LINES_MAX`]), `service restarted`, and the open
/// line ([`OpenLine`]). The log sender's queue drops the newest line when it is
/// full, and a queue filled while no log sink received is still full when the
/// gate opens, so svcmgr first asks it for room for this many
/// (`std::os::seraph::log::queue_takes`).
pub const GATE_LINES_MAX: usize = crate::held_lines::HELD_LINES_MAX + 2;

/// How long, in milliseconds, svcmgr waits before it asks the log sender's
/// queue again for room for the lines it owes at an open gate
/// ([`GATE_LINES_MAX`]). A tuning bound: an instance that serves empties the
/// queue in less, and the main loop wakes for it only while lines are owed.
pub const GATE_LINES_RETRY_MS: u64 = 100;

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

/// Where svcmgr's watch of a log-sink instance's start stands
/// ([`SinkStart::poll`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Watch
{
    /// Nothing to wait for: the gate is open, or the report and the kill are
    /// each made or not owed.
    Idle,
    /// The main loop waits at most `ms` milliseconds, at least 1.
    Wait
    {
        ms: u64
    },
    /// A deadline passed with the gate closed as far as svcmgr has read: read
    /// the open Notification, pass its bits to [`SinkStart::on_bits`], then
    /// call [`SinkStart::due`].
    Due,
}

/// What a deadline that passed owes ([`SinkStart::due`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Due
{
    /// The report of an instance owed one whose gate is still closed
    /// ([`NotOpenLine`]), with the step it reached.
    Report(Reached),
    /// The kill of a hung instance ([`Kill`]).
    Kill(Kill),
}

/// The kill of a hung log-sink instance: its hang, and whether svcmgr prints
/// it ([`HungLine`]) before its destroy, which takes the instance's retained
/// lines with it: when the report was not made.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Kill
{
    pub hang: Hang,
    pub print: bool,
}

/// A hung log-sink instance as svcmgr names it: the step it reached, the
/// milliseconds from its creation to the kill, and once svcmgr has destroyed
/// it, the milliseconds procmgr took to answer the destroy.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Hang
{
    pub reached: Reached,
    pub after_ms: u64,
    pub destroy_ms: Option<u64>,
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

/// The text of an [`OpenLine`] between the service's name and its kind.
const OPEN_KIND: &str = " kind=";

/// The text of an [`OpenLine`] before its gate time, its last field.
const OPEN_GATE: &str = " gate=";

/// The unit after a step's time in an [`OpenLine`].
const OPEN_MS: &str = " ms";

/// svcmgr's line when a log-sink instance's gate opens:
/// `log sink open: <service> kind=<kind> round=<t> owner=<t> writers=<t>
/// gate=<t>`, each `<t>` the time from the instance's creation to the step
/// (`12 ms`), `-` for a step whose bit svcmgr did not read. svctest's
/// `logd_reserve` phase reads the gate time back with [`read_open_gate_ms`],
/// so a reworded line cannot leave that phase matching nothing.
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
            Some(ms) => write!(f, "{ms}{OPEN_MS}"),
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
            "{OPEN_START}{}{OPEN_KIND}{} round={} owner={} writers={}{OPEN_GATE}{}",
            self.service,
            self.kind.name(),
            Ms(round_ms),
            Ms(owner_ms),
            Ms(writers_ms),
            Ms(gate_ms)
        )
    }
}

/// The gate time, in milliseconds, of the first [`OpenLine`] for `service`
/// that `text` holds, wherever in `text` it starts; `None` when it holds
/// none, or that line's gate reads `-`.
#[must_use]
pub fn read_open_gate_ms(text: &[u8], service: &[u8]) -> Option<u64>
{
    let start = OPEN_START.as_bytes();
    let mut rest = text;
    while let Some(at) = find(rest, start)
    {
        rest = rest
            .get(at.saturating_add(start.len())..)
            .unwrap_or_default();
        let Some(fields) = rest
            .strip_prefix(service)
            .and_then(|tail| tail.strip_prefix(OPEN_KIND.as_bytes()))
        else
        {
            continue;
        };
        let gate = OPEN_GATE.as_bytes();
        let time = fields.get(find(fields, gate)?.saturating_add(gate.len())..)?;
        let digits = time.iter().take_while(|b| b.is_ascii_digit()).count();
        let (ms, unit) = time.split_at_checked(digits)?;
        if ms.is_empty() || !unit.starts_with(OPEN_MS.as_bytes())
        {
            return None;
        }
        return ms.iter().try_fold(0u64, |n, &d| {
            n.checked_mul(10)?
                .checked_add(u64::from(d.checked_sub(b'0')?))
        });
    }
    None
}

/// The offset of the first `needle` in `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize>
{
    haystack.windows(needle.len()).position(|w| w == needle)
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

/// svcmgr's line when it kills a hung log-sink instance:
/// `log sink hung: <service> reached=<step> after=<ms> ms`, and
/// ` destroy=<ms> ms` after it once procmgr answered the destroy.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HungLine<'a>
{
    pub service: &'a str,
    pub hang: Hang,
}

impl fmt::Display for HungLine<'_>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        write!(
            f,
            "log sink hung: {} reached={} after={} ms",
            self.service,
            self.hang.reached.name(),
            self.hang.after_ms
        )?;
        match self.hang.destroy_ms
        {
            Some(ms) => write!(f, " destroy={ms} ms"),
            None => Ok(()),
        }
    }
}

/// How procmgr answered svcmgr's `DESTROY_PROCESS` of a hung log-sink
/// instance, bounded by [`SINK_DESTROY_BOUND_MS`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Destroy
{
    /// procmgr destroyed the process.
    Answered,
    /// No answer within the bound.
    Unanswered,
    /// procmgr refused the destroy, the call failed otherwise, or svcmgr
    /// could not call procmgr.
    Refused,
}

/// What svcmgr does once it has killed, or tried to kill, a hung log-sink
/// instance ([`Destroy::killed`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Killed
{
    /// Route the instance's death with `exit_reason` through the restart
    /// protocol.
    Route
    {
        exit_reason: u64
    },
    /// End the log sink down for `Down`, with no further call to procmgr:
    /// a procmgr that did not destroy the instance cannot be relied on to
    /// create the next.
    Down(Down),
}

impl Destroy
{
    /// The destroy as svcmgr read it: `None` when svcmgr could not call
    /// procmgr (the substrate is down, or svcmgr holds no process handle of
    /// the instance), else the call's reply label or its error.
    #[must_use]
    pub const fn read(call: Option<Result<u64, i64>>) -> Self
    {
        match call
        {
            Some(Ok(label)) if label == procmgr_errors::SUCCESS => Self::Answered,
            Some(Err(e)) if e == SyscallError::WouldBlock as i64 => Self::Unanswered,
            _ => Self::Refused,
        }
    }

    /// What follows the destroy: an answered one routes the death as
    /// `EXIT_KILLED`, as any death is routed; an unanswered or refused one
    /// ends the log sink down.
    #[must_use]
    pub const fn killed(self) -> Killed
    {
        match self
        {
            Self::Answered => Killed::Route {
                exit_reason: EXIT_KILLED,
            },
            Self::Unanswered => Killed::Down(Down::NotDestroyed { answered: false }),
            Self::Refused => Killed::Down(Down::NotDestroyed { answered: true }),
        }
    }
}

/// svcmgr's record of one log-sink instance's start, on its monotonic clock
/// in nanoseconds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SinkStart
{
    kind: Kind,
    init_logd: InitLogd,
    created_ns: u64,
    round_ns: Option<u64>,
    owner_ns: Option<u64>,
    writers_ns: Option<u64>,
    gate_ns: Option<u64>,
    /// The watch's report was made, or is owed no more.
    reported: bool,
    /// The kill was due and taken.
    killed: bool,
    /// svcmgr holds no open Notification, so it reads none of the
    /// instance's steps after its round ([`SinkStart::without_steps`]).
    steps_unread: bool,
    /// Whether svcmgr logged the lines it writes at the gate.
    gate_lines: GateLines,
}

/// The lines svcmgr logs once a log-sink instance's gate is open
/// ([`SinkStart::gate_lines_owed`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum GateLines
{
    Unwritten,
    Logged,
}

/// The later of `last` and `at`, `last` when `at` is `None`.
const fn later(last: u64, at: Option<u64>) -> u64
{
    match at
    {
        Some(at) if at > last => at,
        _ => last,
    }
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
    /// An instance of `kind` that svcmgr created at `now_ns`, when it knew
    /// `init_logd` of init-logd.
    #[must_use]
    pub const fn new(kind: Kind, init_logd: InitLogd, now_ns: u64) -> Self
    {
        Self {
            kind,
            init_logd,
            created_ns: now_ns,
            round_ns: None,
            owner_ns: None,
            writers_ns: None,
            gate_ns: None,
            reported: false,
            killed: false,
            steps_unread: false,
            gate_lines: GateLines::Unwritten,
        }
    }

    /// The record of an instance whose steps svcmgr cannot read, since it
    /// holds no open Notification to give it: a healthy start would not
    /// advance past its round, so the kill bounds the round alone. The
    /// report is still made at its deadline, for an instance of kind
    /// [`Kind::Restart`] and for any that may have no receiver before its
    /// gate ([`SinkStart::receives_before_gate`]).
    #[must_use]
    pub const fn without_steps(self) -> Self
    {
        let mut start = self;
        start.steps_unread = true;
        start
    }

    /// The kind the instance was started as.
    #[must_use]
    pub const fn kind(&self) -> Kind
    {
        self.kind
    }

    /// Whether the log endpoint certainly has a receiver while the instance
    /// starts, up to its owner step: init-logd, for an instance with a
    /// handover source ([`Kind::has_handover_source`]) started while
    /// init-logd served ([`InitLogd::Serves`]). Otherwise a line svcmgr logs
    /// before the instance's gate may have no receiver until the gate opens, and
    /// waits in the log sender's queue, where svcmgr can no longer print it.
    #[must_use]
    pub const fn receives_before_gate(&self) -> bool
    {
        self.kind.has_handover_source() && matches!(self.init_logd, InitLogd::Serves)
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

    /// Whether svcmgr still owes the lines it logs once the gate is open: the
    /// held lines, when it has not written them yet, and the open line. They
    /// are owed from the read of the gate bit until
    /// [`SinkStart::gate_lines_logged`], since svcmgr logs them only when its
    /// log sender's queue has room for all of them ([`GATE_LINES_MAX`]).
    #[must_use]
    pub const fn gate_lines_owed(&self) -> bool
    {
        self.gate_ns.is_some() && matches!(self.gate_lines, GateLines::Unwritten)
    }

    /// svcmgr logged the lines it owed at the gate.
    pub const fn gate_lines_logged(&mut self)
    {
        self.gate_lines = GateLines::Logged;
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

    /// The report's deadline: [`SINK_OPEN_BOUND_MS`] after the round of a
    /// [`Kind::Restart`] instance, and of any instance whose steps svcmgr
    /// cannot read ([`SinkStart::without_steps`]) and that may have no
    /// receiver before its gate ([`SinkStart::receives_before_gate`]): the
    /// report is then the only write of the lines it holds to a gate svcmgr
    /// never reads. `None` for another, before the round, and once the gate
    /// is open or the report made.
    const fn report_deadline_ns(&self) -> Option<u64>
    {
        let Some(round_ns) = self.round_ns
        else
        {
            return None;
        };
        let owed = matches!(self.kind, Kind::Restart)
            || (self.steps_unread && !self.receives_before_gate());
        if !owed || self.gate_ns.is_some() || self.reported
        {
            return None;
        }
        Some(round_ns.saturating_add(SINK_OPEN_BOUND_NS))
    }

    /// The time the instance's start last advanced: its creation, its round,
    /// or the read of its last step bit.
    const fn last_step_ns(&self) -> u64
    {
        later(
            later(later(self.created_ns, self.round_ns), self.owner_ns),
            self.writers_ns,
        )
    }

    /// The kill's deadline, for every kind: the earlier of the last step
    /// plus [`SINK_STEP_BOUND_MS`] and the creation plus
    /// [`SINK_START_CAP_MS`]; `None` once the gate is open or the kill taken.
    /// A start that advances is so killed only at the cap, and one stuck at a
    /// step one step bound after it reached it. Before the round it bounds
    /// svcmgr's bootstrap round of the instance, and it ends at the round of
    /// an instance whose steps svcmgr cannot read ([`SinkStart::without_steps`]).
    #[must_use]
    pub const fn kill_deadline_ns(&self) -> Option<u64>
    {
        if self.gate_ns.is_some() || self.killed || (self.steps_unread && self.round_ns.is_some())
        {
            return None;
        }
        let step = self.last_step_ns().saturating_add(SINK_STEP_BOUND_NS);
        let cap = self.created_ns.saturating_add(SINK_START_CAP_NS);
        Some(if step < cap { step } else { cap })
    }

    /// Where the watch of the instance's start stands at `now_ns`: the
    /// earlier of the report's deadline and the kill's.
    #[must_use]
    pub const fn poll(&self, now_ns: u64) -> Watch
    {
        let deadline_ns = match (self.report_deadline_ns(), self.kill_deadline_ns())
        {
            (Some(report), Some(kill)) =>
            {
                if report < kill
                {
                    report
                }
                else
                {
                    kill
                }
            }
            (Some(at), None) | (None, Some(at)) => at,
            (None, None) => return Watch::Idle,
        };
        if now_ns >= deadline_ns
        {
            return Watch::Due;
        }
        let left = deadline_ns.saturating_sub(now_ns).div_ceil(NS_PER_MS);
        Watch::Wait {
            ms: if left == 0 { 1 } else { left },
        }
    }

    /// The instance as hung at `now_ns`: the step it reached, and the time
    /// since its creation.
    #[must_use]
    pub const fn hang(&self, now_ns: u64) -> Hang
    {
        Hang {
            reached: self.reached(),
            after_ms: now_ns.saturating_sub(self.created_ns).div_ceil(NS_PER_MS),
            destroy_ms: None,
        }
    }

    /// After a [`Watch::Due`], once svcmgr has read the open Notification
    /// and passed its bits to [`SinkStart::on_bits`]: what is owed at
    /// `now_ns`, then recorded as made; `None` when that read opened the
    /// gate or nothing is due. The kill comes before the report when both are
    /// due, and carries the print when the report was not made. A gate bit
    /// the instance sent before a deadline, while svcmgr was busy, so cancels
    /// the report and the kill. Each is made once.
    pub const fn due(&mut self, now_ns: u64) -> Option<Due>
    {
        if let Some(kill) = self.kill_deadline_ns()
            && now_ns >= kill
        {
            self.killed = true;
            let print = !self.reported;
            self.reported = true;
            return Some(Due::Kill(Kill {
                hang: self.hang(now_ns),
                print,
            }));
        }
        if let Some(report) = self.report_deadline_ns()
            && now_ns >= report
        {
            self.reported = true;
            return Some(Due::Report(self.reached()));
        }
        None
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
        let mut start = SinkStart::new(Kind::Restart, InitLogd::Serves, 0);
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
        let mut start = SinkStart::new(Kind::Launch, InitLogd::Serves, 10 * MS);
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
        let mut start = SinkStart::new(Kind::Restart, InitLogd::Serves, 0);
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
        let mut start = SinkStart::new(Kind::Restart, InitLogd::Serves, 0);
        start.round_served(1);
        assert_eq!(start.times().round_ms, Some(1));
    }

    #[test]
    fn only_a_restart_with_no_handover_source_is_reported()
    {
        for kind in [Kind::Launch, Kind::HandoverRestart]
        {
            let mut start = SinkStart::new(kind, InitLogd::Serves, 0);
            start.round_served(0);
            assert_eq!(
                start.poll(SINK_OPEN_BOUND_NS + MS),
                Watch::Wait {
                    ms: SINK_STEP_BOUND_MS - SINK_OPEN_BOUND_MS - 1
                },
                "only the kill's deadline is armed"
            );
            assert_eq!(start.due(SINK_OPEN_BOUND_NS + MS), None);
        }
    }

    #[test]
    fn the_report_starts_at_the_round()
    {
        let start = SinkStart::new(Kind::Restart, InitLogd::Serves, 0);
        assert_eq!(
            start.poll(SINK_OPEN_BOUND_NS),
            Watch::Wait {
                ms: SINK_STEP_BOUND_MS - SINK_OPEN_BOUND_MS
            },
            "before the round, only the kill's deadline is armed"
        );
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
        let mut start = SinkStart::new(Kind::Restart, InitLogd::Serves, 0);
        start.round_served(0);
        let _ = start.on_bits(OWNER_STARTED, MS);
        assert_eq!(start.poll(SINK_OPEN_BOUND_NS), Watch::Due);
        assert_eq!(
            start.due(SINK_OPEN_BOUND_NS),
            Some(Due::Report(Reached::Owner))
        );
        // The kill's deadline stays armed.
        assert_eq!(
            start.poll(SINK_OPEN_BOUND_NS + MS),
            Watch::Wait {
                ms: SINK_STEP_BOUND_MS - SINK_OPEN_BOUND_MS
            }
        );
        assert_eq!(start.due(SINK_OPEN_BOUND_NS + MS), None);
    }

    // The defect caught (PR #1943's review): the watch reported the step from
    // the bits svcmgr had read before its wait, so a gate opened within the
    // bound while svcmgr was busy was reported not open. The report follows
    // the read made at the deadline.
    #[test]
    fn a_gate_read_at_the_deadline_cancels_the_report()
    {
        let mut start = SinkStart::new(Kind::Restart, InitLogd::Serves, 0);
        start.round_served(0);
        let _ = start.on_bits(OWNER_STARTED, MS);
        assert_eq!(start.poll(SINK_OPEN_BOUND_NS + MS), Watch::Due);
        assert!(start.on_bits(CONSOLE_WRITERS_OPEN | GATE_OPEN, SINK_OPEN_BOUND_NS + MS));
        assert_eq!(start.due(SINK_OPEN_BOUND_NS + MS), None);
        assert_eq!(start.poll(SINK_OPEN_BOUND_NS + 2 * MS), Watch::Idle);
    }

    /// The held lines of a death, for the tests of their write.
    const HELD: crate::held_lines::HeldLines = crate::held_lines::HeldLines {
        hangs: crate::held_lines::Hangs {
            routed: None,
            bootstrap: None,
        },
        routed_reason: EXIT_KILLED,
        bootstrap_deaths: 0,
        last_reason: EXIT_KILLED,
        waited: None,
    };

    #[test]
    fn only_an_instance_with_a_handover_source_takes_lines_before_its_gate()
    {
        let start = |kind, init_logd| SinkStart::new(kind, init_logd, 0);
        assert!(start(Kind::Launch, InitLogd::Serves).receives_before_gate());
        assert!(start(Kind::HandoverRestart, InitLogd::Serves).receives_before_gate());
        assert!(!start(Kind::Restart, InitLogd::Serves).receives_before_gate());
        // An instance started once init-logd may have been released has no
        // certain receiver before its gate, whatever its kind.
        for kind in [Kind::Launch, Kind::HandoverRestart, Kind::Restart]
        {
            assert!(!start(kind, InitLogd::MayBeReleased).receives_before_gate());
        }
    }

    // The defect caught (#1474): an instance with a handover source that
    // reached its owner step may have released init-logd, which exits on the
    // release before procmgr reports init reaped, so the next instance was
    // given a handover source and svcmgr's lines were logged to an endpoint
    // no one drained. svcmgr folds each dropped record into what it knows of
    // init-logd, once it has read the open Notification a last time.
    #[test]
    fn a_routed_death_after_the_owner_step_may_have_released_init_logd()
    {
        let mut start = SinkStart::new(Kind::Launch, InitLogd::Serves, 0);
        start.round_served(MS);
        // The owner bit was sent but not yet read when the death is routed:
        // the last read before the record is dropped finds it.
        assert_eq!(
            InitLogd::Serves.after(start, Some((0, 2 * MS))),
            InitLogd::Serves
        );
        assert_eq!(
            InitLogd::Serves.after(start, Some((OWNER_STARTED, 2 * MS))),
            InitLogd::MayBeReleased
        );
        // The next instance then has no certain receiver before its gate,
        // and the lines of its kill at any step are printed.
        let next = SinkStart::new(Kind::HandoverRestart, InitLogd::MayBeReleased, 3 * MS);
        assert!(!next.receives_before_gate());
        assert_eq!(kill_lines(&next, Reached::Created), KillLines::Printed);
    }

    #[test]
    fn a_kill_after_the_owner_step_may_have_released_init_logd()
    {
        // The main loop's kill, after which a destroy not made or not
        // answered ends the log sink down with lines written from the fact.
        let mut start = SinkStart::new(Kind::HandoverRestart, InitLogd::Serves, 0);
        start.round_served(MS);
        let _ = start.on_bits(OWNER_STARTED, 2 * MS);
        assert!(matches!(
            start.due(2 * MS + SINK_STEP_BOUND_NS),
            Some(Due::Kill(_))
        ));
        assert_eq!(
            InitLogd::Serves.after(start, Some((0, 3 * MS))),
            InitLogd::MayBeReleased
        );
        for destroy in [Destroy::Unanswered, Destroy::Refused]
        {
            assert!(matches!(destroy.killed(), Killed::Down(_)));
        }
    }

    #[test]
    fn a_kill_or_death_before_the_owner_step_leaves_init_logd_serving()
    {
        // The kill of a round that waited (the record never served), and a
        // death after the round with no owner bit read.
        let created = SinkStart::new(Kind::Launch, InitLogd::Serves, 0);
        assert_eq!(
            InitLogd::Serves.after(created, Some((0, MS))),
            InitLogd::Serves
        );
        assert_eq!(InitLogd::Serves.after(created, None), InitLogd::Serves);
        let mut round = SinkStart::new(Kind::HandoverRestart, InitLogd::Serves, 0);
        round.round_served(MS);
        assert_eq!(
            InitLogd::Serves.after(round, Some((0, 2 * MS))),
            InitLogd::Serves
        );
        // With no Notification to read the owner step from, a served round
        // is enough.
        assert_eq!(InitLogd::Serves.after(round, None), InitLogd::MayBeReleased);
    }

    #[test]
    fn a_reported_reap_ends_init_logd_serving_and_no_other_answer_does()
    {
        let ok = ipc::procmgr_errors::SUCCESS;
        assert_eq!(
            InitLogd::Serves.after_reap(Some((ok, 1))),
            InitLogd::MayBeReleased
        );
        assert_eq!(InitLogd::Serves.after_reap(Some((ok, 0))), InitLogd::Serves);
        assert_eq!(InitLogd::Serves.after_reap(None), InitLogd::Serves);
        assert_eq!(
            InitLogd::Serves.after_reap(Some((ok | (8 << 16), 1))),
            InitLogd::MayBeReleased
        );
        assert_eq!(
            InitLogd::MayBeReleased.after_reap(Some((ok, 0))),
            InitLogd::MayBeReleased
        );
    }

    #[test]
    fn only_a_handover_source_releases_init_logd_and_the_fact_is_sticky()
    {
        let mut restart = SinkStart::new(Kind::Restart, InitLogd::Serves, 0);
        restart.round_served(MS);
        let all = OWNER_STARTED | CONSOLE_WRITERS_OPEN | GATE_OPEN;
        assert_eq!(
            InitLogd::Serves.after(restart, Some((all, 2 * MS))),
            InitLogd::Serves
        );
        let created = SinkStart::new(Kind::Launch, InitLogd::Serves, 0);
        assert_eq!(
            InitLogd::MayBeReleased.after(created, Some((0, MS))),
            InitLogd::MayBeReleased
        );
    }

    // The defect caught (PR #2020's review): a restarted instance's held lines
    // logged at its round, to an instance that takes nothing before its gate,
    // where the report and the kill can no longer print them. They are owed
    // until the gate, whenever it opens before the report, and taken there
    // once.
    #[test]
    fn a_gate_before_the_report_takes_the_owed_lines_once()
    {
        let round = MS;
        let mut at_ms = 0;
        while at_ms < SINK_OPEN_BOUND_MS
        {
            let gate = round + at_ms * MS;
            let mut start = SinkStart::new(Kind::Restart, InitLogd::Serves, 0);
            start.round_served(round);
            let mut held = crate::held_lines::SinkHeld::new(HELD, 2);
            assert!(held.owed());
            assert!(start.on_bits(OWNER_STARTED | CONSOLE_WRITERS_OPEN | GATE_OPEN, gate));
            assert_eq!(
                held.take(),
                Some((HELD, 2)),
                "gate {at_ms} ms after the round"
            );
            assert_eq!(start.due(round + SINK_OPEN_BOUND_NS), None);
            assert_eq!(held.take(), None);
            at_ms += 500;
        }
    }

    #[test]
    fn a_report_takes_the_owed_lines_and_a_later_gate_none()
    {
        let mut start = SinkStart::new(Kind::Restart, InitLogd::Serves, 0);
        start.round_served(0);
        let mut held = crate::held_lines::SinkHeld::new(HELD, 2);
        assert_eq!(start.poll(SINK_OPEN_BOUND_NS), Watch::Due);
        assert_eq!(
            start.due(SINK_OPEN_BOUND_NS),
            Some(Due::Report(Reached::Round))
        );
        // The report prints them.
        assert_eq!(held.take(), Some((HELD, 2)));
        assert!(start.on_bits(GATE_OPEN, SINK_OPEN_BOUND_NS + MS));
        assert!(!held.owed());
        assert_eq!(held.take(), None);
    }

    #[test]
    fn no_report_before_the_deadline()
    {
        let mut start = SinkStart::new(Kind::Restart, InitLogd::Serves, 0);
        assert_eq!(start.due(SINK_OPEN_BOUND_NS), None);
        start.round_served(0);
        assert_eq!(start.due(SINK_OPEN_BOUND_NS - 1), None);
        assert_eq!(
            start.due(SINK_OPEN_BOUND_NS),
            Some(Due::Report(Reached::Round))
        );
    }

    #[test]
    fn an_open_gate_ends_the_watch()
    {
        let mut start = SinkStart::new(Kind::Restart, InitLogd::Serves, 0);
        start.round_served(0);
        assert!(start.on_bits(OWNER_STARTED | CONSOLE_WRITERS_OPEN | GATE_OPEN, MS));
        assert_eq!(start.poll(SINK_OPEN_BOUND_NS * 2), Watch::Idle);
    }

    #[test]
    fn the_open_line_gives_each_step_time()
    {
        let mut start = SinkStart::new(Kind::Restart, InitLogd::Serves, 0);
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
    fn an_open_line_reads_back_its_gate_time_within_a_history_entry()
    {
        let line = OpenLine {
            service: "logd",
            kind: Kind::Restart,
            times: StepTimes {
                round_ms: Some(3),
                owner_ms: Some(41),
                writers_ms: Some(45),
                gate_ms: Some(2699),
            },
        };
        // A history entry may hold the line after other text, another
        // service's open line among it.
        let entry = format!("{OPEN_START}logdx kind=restart gate=1 ms; {line}");
        assert_eq!(read_open_gate_ms(entry.as_bytes(), b"logd"), Some(2699));
    }

    #[test]
    fn an_open_line_with_no_gate_read_or_of_another_service_gives_no_time()
    {
        let line = |service, gate_ms| {
            OpenLine {
                service,
                kind: Kind::Restart,
                times: StepTimes {
                    gate_ms,
                    ..StepTimes::default()
                },
            }
            .to_string()
        };
        assert_eq!(
            read_open_gate_ms(line("logd", None).as_bytes(), b"logd"),
            None
        );
        assert_eq!(
            read_open_gate_ms(line("logd2", Some(5)).as_bytes(), b"logd"),
            None
        );
        assert_eq!(read_open_gate_ms(b"log sink not open: logd", b"logd"), None);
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

    const STEP: u64 = SINK_STEP_BOUND_NS;
    const CAP: u64 = SINK_START_CAP_NS;

    /// The hang of an instance that reached `reached`, killed `after_ns`
    /// after its creation at 0.
    const fn hang(reached: Reached, after_ns: u64) -> Hang
    {
        Hang {
            reached,
            after_ms: after_ns.div_ceil(MS),
            destroy_ms: None,
        }
    }

    /// The kill of [`hang`] that prints.
    const fn kill(reached: Reached, after_ns: u64) -> Due
    {
        Due::Kill(Kill {
            hang: hang(reached, after_ns),
            print: true,
        })
    }

    /// The kill of [`hang`] that does not print: the report was made.
    const fn kill_reported(reached: Reached, after_ns: u64) -> Due
    {
        Due::Kill(Kill {
            hang: hang(reached, after_ns),
            print: false,
        })
    }

    // The defect caught (#1896): a log-sink instance that hung before its
    // gate held the log endpoint for the rest of the boot, since svcmgr acted
    // only on its death.
    #[test]
    fn a_start_stuck_at_each_step_is_killed_one_step_bound_after_it()
    {
        // The step reached, and the bits that bring the instance there 1 ms
        // after its round at 1 ms.
        for (reached, bits) in [
            (Reached::Round, 0),
            (Reached::Owner, OWNER_STARTED),
            (Reached::Writers, OWNER_STARTED | CONSOLE_WRITERS_OPEN),
        ]
        {
            for kind in [Kind::Launch, Kind::HandoverRestart, Kind::Restart]
            {
                let mut start = SinkStart::new(kind, InitLogd::Serves, 0);
                start.round_served(MS);
                let _ = start.on_bits(bits, 2 * MS);
                let at = if bits == 0 { MS } else { 2 * MS } + STEP;
                assert_eq!(
                    start.kill_deadline_ns(),
                    Some(at),
                    "{kind:?} at {reached:?}"
                );
                if kind == Kind::Restart
                {
                    let _ = start.due(SINK_OPEN_BOUND_NS + MS);
                }
                assert_eq!(start.due(at - 1), None);
                assert_eq!(start.poll(at - 1), Watch::Wait { ms: 1 });
                assert_eq!(start.poll(at), Watch::Due);
                assert_eq!(
                    start.due(at),
                    if kind == Kind::Restart
                    {
                        Some(kill_reported(reached, at))
                    }
                    else
                    {
                        Some(kill(reached, at))
                    }
                );
            }
        }
    }

    #[test]
    fn a_start_stuck_before_its_round_is_killed_one_step_bound_after_its_creation()
    {
        let mut start = SinkStart::new(Kind::Restart, InitLogd::Serves, 5 * MS);
        assert_eq!(start.kill_deadline_ns(), Some(5 * MS + STEP));
        assert_eq!(
            start.due(5 * MS + STEP),
            Some(Due::Kill(Kill {
                hang: Hang {
                    reached: Reached::Created,
                    after_ms: SINK_STEP_BOUND_MS,
                    destroy_ms: None,
                },
                print: true,
            }))
        );
    }

    #[test]
    fn a_start_that_advances_is_killed_at_the_cap()
    {
        let mut start = SinkStart::new(Kind::Launch, InitLogd::Serves, 0);
        // Each step comes just inside the step bound of the last.
        start.round_served(STEP - MS);
        let _ = start.on_bits(OWNER_STARTED, CAP - MS);
        assert_eq!(start.kill_deadline_ns(), Some(CAP));
        assert_eq!(start.due(CAP - 1), None);
        assert_eq!(start.due(CAP), Some(kill(Reached::Owner, CAP)));
    }

    #[test]
    fn the_kill_prints_only_when_the_report_was_not_made()
    {
        // Reported at the round's bound: the kill does not print again.
        let mut start = SinkStart::new(Kind::Restart, InitLogd::Serves, 0);
        start.round_served(0);
        assert_eq!(
            start.due(SINK_OPEN_BOUND_NS),
            Some(Due::Report(Reached::Round))
        );
        assert_eq!(start.due(STEP), Some(kill_reported(Reached::Round, STEP)));

        // A report and a kill due at once: the kill, which prints.
        let mut start = SinkStart::new(Kind::Restart, InitLogd::Serves, 0);
        start.round_served(CAP - SINK_OPEN_BOUND_NS);
        assert_eq!(start.due(CAP), Some(kill(Reached::Round, CAP)));
        assert_eq!(
            start.due(CAP + MS),
            None,
            "the report is not made after the kill"
        );
    }

    #[test]
    fn the_kill_is_made_once_and_ends_the_watch()
    {
        let mut start = SinkStart::new(Kind::Launch, InitLogd::Serves, 0);
        assert_eq!(start.due(STEP), Some(kill(Reached::Created, STEP)));
        assert_eq!(start.kill_deadline_ns(), None);
        assert_eq!(start.poll(CAP * 2), Watch::Idle);
        assert_eq!(start.due(CAP * 2), None);
    }

    // The read at the deadline comes before the decision, as for the report:
    // a gate opened while svcmgr was busy is no hang.
    #[test]
    fn a_gate_read_at_the_kill_deadline_cancels_the_kill()
    {
        let mut start = SinkStart::new(Kind::HandoverRestart, InitLogd::Serves, 0);
        start.round_served(MS);
        assert_eq!(start.poll(CAP), Watch::Due);
        assert!(start.on_bits(OWNER_STARTED | CONSOLE_WRITERS_OPEN | GATE_OPEN, CAP));
        assert_eq!(start.due(CAP), None);
        assert_eq!(start.kill_deadline_ns(), None);
        assert_eq!(start.poll(CAP * 2), Watch::Idle);
    }

    // A step read late, at the deadline, re-arms the kill one step bound
    // later, within the cap.
    #[test]
    fn a_step_read_at_the_kill_deadline_rearms_it()
    {
        let mut start = SinkStart::new(Kind::Launch, InitLogd::Serves, 0);
        start.round_served(MS);
        let _ = start.on_bits(OWNER_STARTED, MS + STEP);
        assert_eq!(start.due(MS + STEP), None);
        assert_eq!(start.kill_deadline_ns(), Some(CAP));
    }

    // With no open Notification svcmgr reads no step: the kill bounds the
    // round alone, and a kind owed the report still gets it.
    #[test]
    fn with_no_steps_to_read_the_kill_bounds_the_round_alone()
    {
        let mut start = SinkStart::new(Kind::Launch, InitLogd::Serves, 0).without_steps();
        assert_eq!(start.kill_deadline_ns(), Some(STEP));
        start.round_served(MS);
        assert_eq!(start.kill_deadline_ns(), None);
        assert_eq!(start.poll(CAP * 2), Watch::Idle);
        assert_eq!(start.due(CAP * 2), None);

        let mut restart = SinkStart::new(Kind::Restart, InitLogd::Serves, 0).without_steps();
        restart.round_served(MS);
        assert_eq!(restart.kill_deadline_ns(), None);
        assert!(matches!(restart.poll(MS), Watch::Wait { .. }));
    }

    // With no open Notification, an instance that holds its lines to a gate
    // svcmgr never reads is reported at the bound, which prints them; one
    // init-logd is certain to serve beside is not, and kind `restart`'s report
    // is the same with steps read or not.
    #[test]
    fn with_no_steps_to_read_an_instance_holding_its_lines_is_reported()
    {
        let mut held =
            SinkStart::new(Kind::HandoverRestart, InitLogd::MayBeReleased, 0).without_steps();
        held.round_served(MS);
        assert_eq!(held.kill_deadline_ns(), None);
        assert_eq!(held.report_deadline_ns(), Some(MS + SINK_OPEN_BOUND_NS));
        assert_eq!(
            held.due(MS + SINK_OPEN_BOUND_NS),
            Some(Due::Report(Reached::Round))
        );
        assert_eq!(held.poll(CAP * 2), Watch::Idle);
        assert_eq!(held.due(CAP * 2), None);

        let mut served = SinkStart::new(Kind::HandoverRestart, InitLogd::Serves, 0).without_steps();
        served.round_served(MS);
        assert_eq!(served.report_deadline_ns(), None);
        assert_eq!(served.poll(CAP * 2), Watch::Idle);

        // Steps read: a handover-restart is still not reported.
        let mut read = SinkStart::new(Kind::HandoverRestart, InitLogd::MayBeReleased, 0);
        read.round_served(MS);
        assert_eq!(read.report_deadline_ns(), None);

        for restart in [
            SinkStart::new(Kind::Restart, InitLogd::Serves, 0),
            SinkStart::new(Kind::Restart, InitLogd::Serves, 0).without_steps(),
        ]
        {
            let mut restart = restart;
            restart.round_served(MS);
            assert_eq!(restart.report_deadline_ns(), Some(MS + SINK_OPEN_BOUND_NS));
        }
    }

    #[test]
    fn a_kill_writes_its_lines_only_where_their_writer_is_known()
    {
        for kind in [Kind::Launch, Kind::HandoverRestart]
        {
            let start = SinkStart::new(kind, InitLogd::Serves, 0);
            assert_eq!(kill_lines(&start, Reached::Created), KillLines::Logged);
            assert_eq!(kill_lines(&start, Reached::Round), KillLines::Logged);
            assert_eq!(kill_lines(&start, Reached::Owner), KillLines::Held);
            assert_eq!(kill_lines(&start, Reached::Writers), KillLines::Printed);
        }
        // With no receiver certain before the gate (kind restart, or an
        // earlier instance that may have released init-logd), every kill's
        // lines are printed.
        for reached in [
            Reached::Created,
            Reached::Round,
            Reached::Owner,
            Reached::Writers,
        ]
        {
            for start in [
                SinkStart::new(Kind::Restart, InitLogd::Serves, 0),
                SinkStart::new(Kind::Launch, InitLogd::MayBeReleased, 0),
                SinkStart::new(Kind::HandoverRestart, InitLogd::MayBeReleased, 0),
            ]
            {
                assert_eq!(kill_lines(&start, reached), KillLines::Printed);
            }
        }
    }

    // At the owner step the kill writes nothing. An answered destroy routes a
    // death whose held lines open with the hang; one not made or not answered
    // ends the log sink down with its down lines printed at once, or logged
    // when the print reaches no serial driver.
    #[test]
    fn a_hang_at_the_owner_step_goes_with_the_held_lines_or_the_down_lines()
    {
        use crate::held_lines::{HeldLines, Line};

        for kind in [Kind::Launch, Kind::HandoverRestart]
        {
            let kill = kill_lines(&SinkStart::new(kind, InitLogd::Serves, 0), Reached::Owner);
            assert_eq!(kill, KillLines::Held);

            let hang = Hang {
                reached: Reached::Owner,
                after_ms: 12_001,
                destroy_ms: Some(3),
            };
            let held = HeldLines {
                hangs: crate::held_lines::Hangs::default()
                    .record(crate::held_lines::KillOf::Routed, hang),
                routed_reason: syscall_abi::EXIT_KILLED,
                bootstrap_deaths: 0,
                last_reason: syscall_abi::EXIT_KILLED,
                waited: None,
            };
            let first = held.restarted("logd", 1).next();
            assert!(matches!(first, Some(Line::Hung(HungLine { hang: h, .. })) if h == hang));

            assert_eq!(not_destroyed_lines(kill), KillLines::PrintedElseLogged);
        }
        assert_eq!(not_destroyed_lines(KillLines::Logged), KillLines::Logged);
        assert_eq!(not_destroyed_lines(KillLines::Printed), KillLines::Printed);
    }

    #[test]
    fn the_hung_line_names_the_step_and_the_times()
    {
        let mut line = HungLine {
            service: "logd",
            hang: Hang {
                reached: Reached::Writers,
                after_ms: 12_001,
                destroy_ms: None,
            },
        };
        assert_eq!(
            line.to_string(),
            "log sink hung: logd reached=writers after=12001 ms"
        );
        line.hang.destroy_ms = Some(4);
        assert_eq!(
            line.to_string(),
            "log sink hung: logd reached=writers after=12001 ms destroy=4 ms"
        );
    }

    #[test]
    fn an_answered_destroy_routes_the_death_as_a_kill()
    {
        let read = Destroy::read(Some(Ok(procmgr_errors::SUCCESS)));
        assert_eq!(read, Destroy::Answered);
        assert_eq!(
            read.killed(),
            Killed::Route {
                exit_reason: EXIT_KILLED
            }
        );
    }

    #[test]
    fn an_unanswered_destroy_ends_the_sink_down()
    {
        let read = Destroy::read(Some(Err(SyscallError::WouldBlock as i64)));
        assert_eq!(read, Destroy::Unanswered);
        assert_eq!(
            read.killed(),
            Killed::Down(Down::NotDestroyed { answered: false })
        );
    }

    #[test]
    fn a_refused_or_uncalled_destroy_ends_the_sink_down()
    {
        for call in [
            Some(Ok(procmgr_errors::SUCCESS + 1)),
            Some(Err(SyscallError::InvalidCapability as i64)),
            None,
        ]
        {
            let read = Destroy::read(call);
            assert_eq!(read, Destroy::Refused, "{call:?}");
            assert_eq!(
                read.killed(),
                Killed::Down(Down::NotDestroyed { answered: true })
            );
        }
    }

    /// The worst create of a log-sink instance, in milliseconds, that the
    /// budget's arithmetic takes: the measured worst, rounded up
    /// (docs/limits.md, the `SINK_START_CAP_MS` row).
    const WORST_CREATE_MS: u64 = 2_000;

    /// The longest, in milliseconds, from one hung instance's creation to
    /// the next's: the cap, one whole print (the report's, which can run past
    /// the cap, or the kill's, made only when the report was not), the
    /// destroy's bound, the wait for its teardown and the worst create.
    fn kill_ms() -> u64
    {
        SINK_START_CAP_MS
            + u64::from(crate::emergency::PRINT_BOUND_MS)
            + u64::from(SINK_DESTROY_BOUND_MS)
            + crate::launch_retry::RELEASE_BOUND_MS
            + WORST_CREATE_MS
    }

    // Defect caught: the lines svcmgr logs at the gate given up when the log
    // sender's queue has no room at the read that opened it, owed before it,
    // which arms a timer for a gate still closed, or logged twice.
    #[test]
    fn the_gate_s_lines_are_owed_from_the_gate_until_they_are_logged()
    {
        let mut start = SinkStart::new(Kind::Restart, InitLogd::MayBeReleased, 0);
        start.round_served(MS);
        assert!(!start.on_bits(OWNER_STARTED | CONSOLE_WRITERS_OPEN, 2 * MS));
        assert!(!start.gate_lines_owed());
        assert!(start.on_bits(GATE_OPEN, 3 * MS));
        assert!(start.gate_lines_owed());
        assert!(!start.on_bits(GATE_OPEN, 4 * MS));
        assert!(start.gate_lines_owed(), "a later read keeps them owed");
        start.gate_lines_logged();
        assert!(!start.gate_lines_owed());
        assert!(!start.on_bits(GATE_OPEN, 5 * MS));
        assert!(!start.gate_lines_owed());
    }

    // A hang that persists is ended down by the restart budget only when
    // `RESTART_BURST` kills fit in one window: otherwise the window reopens
    // between kills and the hung instance is restarted for good.
    #[test]
    fn restart_burst_kills_fit_in_one_restart_window()
    {
        use restart_budget::{RESTART_BURST, RESTART_WINDOW_NS};

        let kill_ms = kill_ms();
        assert_eq!(kill_ms, 19_500);
        assert!(
            u64::from(RESTART_BURST) * kill_ms < RESTART_WINDOW_NS / NS_PER_MS,
            "{RESTART_BURST} x {kill_ms} ms"
        );
    }

    // The budget's window opens at the first restart after the last window
    // passed, so a window the restarts before the hang opened can take a kill
    // and pass before the next: a hang that persists then ends down at the
    // fifth kill, `2 x RESTART_BURST - 1`, and never later, whatever the
    // budget held when it began, however quickly its kills come, and however
    // long each restart waits: not at all, for one retry after a teardown that
    // outlasted the bound, or for every retry the wait has, each with the bound
    // run out, or with a create as slow as the worst.
    #[test]
    fn a_hang_that_persists_ends_down_within_twice_the_burst_less_one_kills()
    {
        use crate::budget_clock::BudgetClock;
        use restart_budget::{RESTART_BURST, RESTART_WINDOW_NS, RestartBudget};

        const S: u64 = 1_000_000_000;
        let retry_ms = crate::memory_wait::MEMORY_RETRY_MS + crate::launch_retry::RELEASE_BOUND_MS;
        let retries = u64::from(crate::memory_wait::LOG_SINK_RETRY_LIMIT);
        let waits = [
            0,
            crate::launch_retry::RELEASE_BOUND_MS + retry_ms,
            retries * retry_ms,
            retries * (retry_ms + WORST_CREATE_MS),
        ];
        let most = 2 * RESTART_BURST - 1;
        let base = 10 * RESTART_WINDOW_NS;
        let mut worst = 0;
        // `first_launch`: the hung instance is a first launch, which charges
        // nothing and follows no restart. Otherwise its restart is charged at
        // `base`, after `earlier` restarts charged when the open window
        // opened.
        for first_launch in [true, false]
        {
            let earliest = if first_launch { 1 } else { RESTART_BURST };
            for earlier in 0..earliest
            {
                for opened_s in 0..=RESTART_WINDOW_NS / S
                {
                    let gaps = [kill_ms() * NS_PER_MS, kill_ms() * NS_PER_MS / 2, S];
                    for (gap, wait_ms) in gaps
                        .into_iter()
                        .flat_map(|gap| waits.map(|wait_ms| (gap, wait_ms)))
                    {
                        let mut clock = BudgetClock::new();
                        let mut budget = RestartBudget::new();
                        for _ in 0..earlier
                        {
                            assert!(budget.try_charge(base - opened_s * S));
                        }
                        if !first_launch && !budget.try_charge(base)
                        {
                            continue;
                        }
                        let mut kills = 0;
                        let mut now = base;
                        loop
                        {
                            now += gap;
                            kills += 1;
                            if !budget.try_charge(clock.at(now))
                            {
                                break;
                            }
                            if wait_ms != 0
                            {
                                clock.attempt_failed(now);
                                now += wait_ms * NS_PER_MS;
                            }
                            clock.attempt_started(now);
                            assert!(kills <= most, "restarted past {most} kills");
                        }
                        assert!(kills <= most, "{kills} kills");
                        worst = worst.max(kills);
                    }
                }
            }
        }
        assert_eq!(worst, most);
    }
}
