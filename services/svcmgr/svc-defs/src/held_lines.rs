// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/svc-defs/src/held_lines.rs

//! The lines svcmgr writes of a service's death and its restart decision, as
//! data: each [`Line`] has its level and its text, so svcmgr logs the same
//! words on every path. For the log sink, whose lines svcmgr holds until a
//! next instance runs (`services/svcmgr/docs/restart-protocol.md`
//! § Supervision hierarchy), [`HeldLines`] gives the lines to log once one
//! runs, and the lines svcmgr writes when none will: logged while svcmgr
//! knows init-logd serves, else printed to the serial driver itself
//! (`crate::emergency`).

use core::fmt;

use ipc::stream_labels::{
    LEVEL_ALERT, LEVEL_CRITICAL, LEVEL_DEBUG, LEVEL_ERROR, LEVEL_INFO, LEVEL_WARN,
};

use crate::memory_wait::{Waited, WaitedLine};
use crate::sink_watch::{Hang, HungLine, NotOpenLine};

/// One line svcmgr writes of a death, a restart decision, or the log sink's
/// start.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Line<'a>
{
    /// `service died: <service>`.
    Died
    {
        service: &'a str
    },
    /// The exit reason of the death the line before names.
    ExitReason
    {
        exit_reason: u64
    },
    /// `count` instances died during their bootstrap since the death, the
    /// last with `last_reason`.
    BootstrapDeaths
    {
        service: &'a str,
        count: u32,
        last_reason: u64,
    },
    /// The log sink's restart was made by its memory wait ([`WaitedLine`]).
    Waited(WaitedLine<'a>),
    /// The restart's attempt.
    Restarting
    {
        service: &'a str, attempt: u32
    },
    /// The restart policy wants no restart for this death.
    PolicyNoRestart
    {
        service: &'a str
    },
    /// The service has no binary path to restart from.
    NoPath
    {
        service: &'a str
    },
    /// The restart budget is spent, at alert for a critical service.
    BudgetSpent
    {
        service: &'a str, critical: bool
    },
    /// The log sink's restart was given up: its create failed and its wait
    /// ended.
    GivenUp
    {
        service: &'a str
    },
    /// The log sink's restart was given up: procmgr did not answer the
    /// destroy of its hung instance within its bound, or refused it.
    NotDestroyed
    {
        service: &'a str, answered: bool
    },
    /// A critical service is down for good: svcmgr starts the graceful
    /// shutdown.
    Unrecoverable
    {
        service: &'a str
    },
    /// A non-critical service is down for good, at critical when it was
    /// lost rather than ended by its policy.
    Down
    {
        service: &'a str, lost: bool
    },
    /// A log-sink instance svcmgr reports did not open its gate within its bound
    /// ([`NotOpenLine`]).
    NotOpen(NotOpenLine<'a>),
    /// svcmgr killed a hung log-sink instance ([`HungLine`]).
    Hung(HungLine<'a>),
}

impl Line<'_>
{
    /// The line's level, an `ipc::stream_labels::LEVEL_*` code.
    #[must_use]
    pub const fn level(&self) -> u64
    {
        match self
        {
            Self::Died { .. } | Self::ExitReason { .. } | Self::PolicyNoRestart { .. } =>
            {
                LEVEL_INFO
            }
            Self::Down { lost, .. } =>
            {
                if *lost
                {
                    LEVEL_CRITICAL
                }
                else
                {
                    LEVEL_INFO
                }
            }
            Self::BudgetSpent { critical, .. } =>
            {
                if *critical
                {
                    LEVEL_ALERT
                }
                else
                {
                    LEVEL_WARN
                }
            }
            Self::BootstrapDeaths { .. }
            | Self::Waited(_)
            | Self::NoPath { .. }
            | Self::GivenUp { .. }
            | Self::NotDestroyed { .. } => LEVEL_WARN,
            Self::Restarting { .. } => LEVEL_DEBUG,
            Self::Unrecoverable { .. } => LEVEL_ALERT,
            Self::NotOpen(_) | Self::Hung(_) => LEVEL_ERROR,
        }
    }
}

impl fmt::Display for Line<'_>
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result
    {
        match self
        {
            Self::Died { service } => write!(f, "service died: {service}"),
            Self::ExitReason { exit_reason } => write!(f, "  exit_reason={exit_reason:#018x}"),
            Self::BootstrapDeaths {
                service,
                count,
                last_reason,
            } => write!(
                f,
                "{service} died in bootstrap, count={count} last_exit_reason={last_reason:#018x}"
            ),
            Self::Waited(line) => line.fmt(f),
            Self::Restarting { service, attempt } =>
            {
                write!(f, "restarting {service}, attempt {attempt}")
            }
            Self::PolicyNoRestart { service } => write!(f, "not restarted by policy: {service}"),
            Self::NoPath { service } => write!(f, "restart {service}: no vfs_path"),
            Self::BudgetSpent { service, .. } => write!(f, "restart budget spent: {service}"),
            Self::GivenUp { service } => write!(f, "restart of {service} given up: create failed"),
            Self::NotDestroyed { service, answered } =>
            {
                let how = if *answered { "refused" } else { "unanswered" };
                write!(f, "restart of {service} given up: destroy {how}")
            }
            Self::Unrecoverable { service } =>
            {
                write!(f, "critical service unrecoverable: {service}")
            }
            Self::Down { service, .. } => write!(f, "service down: {service}"),
            Self::NotOpen(line) => line.fmt(f),
            Self::Hung(line) => line.fmt(f),
        }
    }
}

/// Why a service is down for good.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Down
{
    /// Its restart policy wants no restart for the death.
    Policy,
    /// It has no binary path to restart from.
    NoPath,
    /// Its restart budget is spent.
    BudgetSpent,
    /// Its restart's create failed and the restart was not retried, or its
    /// retries ended.
    GivenUp,
    /// procmgr did not destroy its hung instance: no answer within the
    /// destroy's bound (`answered` false), or a refusal
    /// (`crate::sink_watch::Destroy`).
    NotDestroyed
    {
        answered: bool
    },
}

/// A service as the lines of its permanent death name it: its name, and
/// whether it is system-critical.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Service<'a>
{
    pub name: &'a str,
    pub critical: bool,
}

impl Down
{
    /// Whether the service was lost: its policy wanted a restart that svcmgr
    /// could not make.
    #[must_use]
    pub const fn lost(self) -> bool
    {
        !matches!(self, Self::Policy)
    }

    /// The line that says why `service` is down.
    #[must_use]
    pub const fn line(self, service: Service<'_>) -> Line<'_>
    {
        let Service { name, critical } = service;
        match self
        {
            Self::Policy => Line::PolicyNoRestart { service: name },
            Self::NoPath => Line::NoPath { service: name },
            Self::BudgetSpent => Line::BudgetSpent {
                service: name,
                critical,
            },
            Self::GivenUp => Line::GivenUp { service: name },
            Self::NotDestroyed { answered } => Line::NotDestroyed {
                service: name,
                answered,
            },
        }
    }

    /// The last line of `service` down for good: the graceful shutdown for a
    /// critical one, `service down` otherwise, at critical when it was lost.
    #[must_use]
    pub const fn last_line(self, service: Service<'_>) -> Line<'_>
    {
        let Service { name, critical } = service;
        if critical
        {
            Line::Unrecoverable { service: name }
        }
        else
        {
            Line::Down {
                service: name,
                lost: self.lost(),
            }
        }
    }
}

/// Whose death a kill of a hung log-sink instance is ([`Hangs::record`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KillOf
{
    /// The instance whose death svcmgr routes next: one its main loop
    /// killed, or a first launch's instance killed before its bootstrap
    /// request.
    Routed,
    /// An instance a restart made that hung before its bootstrap request,
    /// one of the deaths during their bootstrap that the routed death's
    /// held lines count.
    Bootstrap,
}

/// The kills of hung log-sink instances whose lines the held lines of one
/// death carry (`services/svcmgr/docs/restart-protocol.md` § Hung log
/// sink): the kill of the routed instance, and the last kill of an instance
/// that hung during its bootstrap since. A kill of one kind never replaces
/// the other's: after a kill at the owner step the routed hang's line is the
/// hang's only write, so a later kill during the restart's bootstrap must
/// not drop it.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Hangs
{
    /// The routed instance's hang ([`KillOf::Routed`]).
    pub routed: Option<Hang>,
    /// The last hang of an instance killed during its bootstrap
    /// ([`KillOf::Bootstrap`]), whose line svcmgr wrote at the kill; the
    /// held lines give it again with the destroy's time.
    pub bootstrap: Option<Hang>,
}

impl Hangs
{
    /// `self` with `hang` recorded as a kill `of` that kind, replacing only
    /// the earlier hang of the same kind.
    #[must_use]
    pub const fn record(self, of: KillOf, hang: Hang) -> Self
    {
        match of
        {
            KillOf::Routed => Self {
                routed: Some(hang),
                ..self
            },
            KillOf::Bootstrap => Self {
                bootstrap: Some(hang),
                ..self
            },
        }
    }
}

/// The facts of a log sink's death that svcmgr holds until a next instance
/// runs: the hangs svcmgr killed instances for ([`Hangs`]); the routed
/// death's reason, the instances that died during their bootstrap since, the
/// last one's reason, and what the memory wait that made the restart reports
/// of itself, if one did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HeldLines
{
    pub hangs: Hangs,
    pub routed_reason: u64,
    pub bootstrap_deaths: u32,
    pub last_reason: u64,
    pub waited: Option<Waited>,
}

/// The most lines [`HeldLines`] gives for one outcome.
pub const HELD_LINES_MAX: usize = 8;

impl HeldLines
{
    /// The line of the routed instance's hang when there was one, the lines
    /// of the death itself, then of the bootstrap deaths, the last bootstrap
    /// kill's hang, and the wait when there were any.
    fn death<'a>(&self, service: &'a str) -> [Option<Line<'a>>; 6]
    {
        let hung = |hang: Option<Hang>| hang.map(|hang| Line::Hung(HungLine { service, hang }));
        [
            hung(self.hangs.routed),
            Some(Line::Died { service }),
            Some(Line::ExitReason {
                exit_reason: self.routed_reason,
            }),
            (self.bootstrap_deaths != 0).then_some(Line::BootstrapDeaths {
                service,
                count: self.bootstrap_deaths,
                last_reason: self.last_reason,
            }),
            hung(self.hangs.bootstrap),
            self.waited
                .map(|waited| Line::Waited(WaitedLine { service, waited })),
        ]
    }

    /// The lines of the death alone, for the report of a restarted instance
    /// that did not open its gate (`crate::sink_watch::NotOpenLine`).
    pub fn died<'a>(&self, service: &'a str) -> impl Iterator<Item = Line<'a>> + use<'a>
    {
        self.death(service).into_iter().flatten()
    }

    /// The lines svcmgr logs once a next instance of `service` runs, its
    /// restart's `attempt` last.
    pub fn restarted<'a>(
        &self,
        service: &'a str,
        attempt: u32,
    ) -> impl Iterator<Item = Line<'a>> + use<'a>
    {
        let [hung, died, reason, bootstrap, bootstrap_hung, waited] = self.death(service);
        [
            hung,
            died,
            reason,
            bootstrap,
            bootstrap_hung,
            waited,
            Some(Line::Restarting { service, attempt }),
            None,
        ]
        .into_iter()
        .flatten()
    }

    /// The lines svcmgr prints when `service` is down for
    /// good for `down`: the death's, why, and the last line.
    pub fn down<'a>(
        &self,
        service: Service<'a>,
        down: Down,
    ) -> impl Iterator<Item = Line<'a>> + use<'a>
    {
        let [hung, died, reason, bootstrap, bootstrap_hung, waited] = self.death(service.name);
        [
            hung,
            died,
            reason,
            bootstrap,
            bootstrap_hung,
            waited,
            Some(down.line(service)),
            Some(down.last_line(service)),
        ]
        .into_iter()
        .flatten()
    }
}

/// The held lines of the log-sink death the running instance restarted, with
/// the restart's attempt, and whether svcmgr still owes them
/// (`services/svcmgr/docs/restart-protocol.md` § Supervision hierarchy).
/// svcmgr writes them once, by whichever comes first: it logs them when the
/// endpoint has a receiver, at once for an instance whose start had
/// init-logd certain to receive and at its gate for any other
/// (`crate::sink_watch::SinkStart::receives_before_gate`), or prints
/// the death's lines on the serial driver at the report of a gate still
/// closed, at the instance's kill, or at its death. A line once logged is in
/// the log sender's queue, which gives nothing back, so a line logged to an
/// instance that takes nothing could no longer be printed, and is lost when
/// no instance follows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SinkHeld
{
    lines: HeldLines,
    attempt: u32,
    owed: bool,
}

impl SinkHeld
{
    /// The held lines `lines` of a restart, its `attempt`, owed.
    #[must_use]
    pub const fn new(lines: HeldLines, attempt: u32) -> Self
    {
        Self {
            lines,
            attempt,
            owed: true,
        }
    }

    /// The lines and the attempt to write now, when they are still owed:
    /// they are owed no more. `None` once they were taken.
    pub const fn take(&mut self) -> Option<(HeldLines, u32)>
    {
        if !self.owed
        {
            return None;
        }
        self.owed = false;
        Some((self.lines, self.attempt))
    }

    /// Whether the lines are still owed.
    #[must_use]
    pub const fn owed(&self) -> bool
    {
        self.owed
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::memory_wait::{CreateCause, CreateStep, WalkError};
    use crate::sink_watch::Reached;

    const KILLED: u64 = 0x2000;
    const FAULT: u64 = 0x1_0000_0003;

    fn texts<'a>(lines: impl Iterator<Item = Line<'a>>) -> Vec<(u64, String)>
    {
        lines.map(|l| (l.level(), l.to_string())).collect()
    }

    const HELD: HeldLines = HeldLines {
        hangs: Hangs {
            routed: None,
            bootstrap: None,
        },
        routed_reason: KILLED,
        bootstrap_deaths: 0,
        last_reason: KILLED,
        waited: None,
    };

    #[test]
    fn a_plain_restart_gives_the_death_and_the_attempt()
    {
        assert_eq!(
            texts(HELD.restarted("logd", 2)),
            [
                (LEVEL_INFO, "service died: logd".to_owned()),
                (LEVEL_INFO, "  exit_reason=0x0000000000002000".to_owned()),
                (LEVEL_DEBUG, "restarting logd, attempt 2".to_owned()),
            ]
        );
    }

    #[test]
    fn bootstrap_deaths_and_a_wait_add_their_lines()
    {
        let held = HeldLines {
            bootstrap_deaths: 2,
            last_reason: FAULT,
            waited: Some(Waited {
                timed_retries: 3,
                first_cause: CreateCause {
                    step: CreateStep::Walk(WalkError::Io),
                    elapsed_ms: 10_004,
                },
            }),
            ..HELD
        };
        assert_eq!(
            texts(held.restarted("logd", 4)),
            [
                (LEVEL_INFO, "service died: logd".to_owned()),
                (LEVEL_INFO, "  exit_reason=0x0000000000002000".to_owned()),
                (
                    LEVEL_WARN,
                    "logd died in bootstrap, count=2 last_exit_reason=0x0000000100000003"
                        .to_owned()
                ),
                (
                    LEVEL_WARN,
                    "restart of logd waited 3 timed retries, first_failure=not-read \
                     step=walk error=io elapsed_ms=10004"
                        .to_owned()
                ),
                (LEVEL_DEBUG, "restarting logd, attempt 4".to_owned()),
            ]
        );
        // A wait that took no timed retry still says so.
        let held = HeldLines {
            waited: Some(Waited {
                timed_retries: 0,
                first_cause: CreateCause {
                    step: CreateStep::Start,
                    elapsed_ms: 0,
                },
            }),
            ..HELD
        };
        assert_eq!(held.restarted("logd", 1).count(), 4);
    }

    #[test]
    fn each_down_reason_ends_with_its_line_and_the_last_line()
    {
        let tail = |down, critical| {
            let all = texts(HELD.down(
                Service {
                    name: "logd",
                    critical,
                },
                down,
            ));
            all.get(2..).map_or_else(Vec::new, <[_]>::to_vec)
        };
        assert_eq!(
            tail(Down::BudgetSpent, true),
            [
                (LEVEL_ALERT, "restart budget spent: logd".to_owned()),
                (
                    LEVEL_ALERT,
                    "critical service unrecoverable: logd".to_owned()
                ),
            ]
        );
        assert_eq!(
            tail(Down::BudgetSpent, false),
            [
                (LEVEL_WARN, "restart budget spent: logd".to_owned()),
                (LEVEL_CRITICAL, "service down: logd".to_owned()),
            ]
        );
        assert_eq!(
            tail(Down::Policy, false),
            [
                (LEVEL_INFO, "not restarted by policy: logd".to_owned()),
                (LEVEL_INFO, "service down: logd".to_owned()),
            ]
        );
        assert_eq!(
            tail(Down::NoPath, false),
            [
                (LEVEL_WARN, "restart logd: no vfs_path".to_owned()),
                (LEVEL_CRITICAL, "service down: logd".to_owned()),
            ]
        );
        assert_eq!(
            tail(Down::GivenUp, true),
            [
                (
                    LEVEL_WARN,
                    "restart of logd given up: create failed".to_owned()
                ),
                (
                    LEVEL_ALERT,
                    "critical service unrecoverable: logd".to_owned()
                ),
            ]
        );
    }

    #[test]
    fn no_outcome_gives_more_than_the_maximum()
    {
        let full = HeldLines {
            hangs: Hangs {
                routed: Some(Hang {
                    reached: Reached::Owner,
                    after_ms: 12_000,
                    destroy_ms: Some(3),
                }),
                bootstrap: Some(Hang {
                    reached: Reached::Created,
                    after_ms: 12_000,
                    destroy_ms: Some(4),
                }),
            },
            bootstrap_deaths: 1,
            waited: Some(Waited {
                timed_retries: 1,
                first_cause: CreateCause {
                    step: CreateStep::Start,
                    elapsed_ms: 0,
                },
            }),
            ..HELD
        };
        assert!(full.restarted("logd", 1).count() <= HELD_LINES_MAX);
        assert_eq!(
            full.down(
                Service {
                    name: "logd",
                    critical: true
                },
                Down::GivenUp
            )
            .count(),
            HELD_LINES_MAX
        );
    }

    #[test]
    fn only_a_policy_end_is_not_lost()
    {
        assert!(!Down::Policy.lost());
        assert!(Down::NoPath.lost() && Down::BudgetSpent.lost() && Down::GivenUp.lost());
        assert!(Down::NotDestroyed { answered: false }.lost());
    }

    #[test]
    fn a_hang_comes_first_in_the_held_lines()
    {
        let held = HeldLines {
            hangs: Hangs::default().record(
                KillOf::Routed,
                Hang {
                    reached: Reached::Round,
                    after_ms: 12_001,
                    destroy_ms: Some(3),
                },
            ),
            ..HELD
        };
        assert_eq!(
            texts(held.restarted("logd", 1)),
            [
                (
                    LEVEL_ERROR,
                    "log sink hung: logd reached=round after=12001 ms destroy=3 ms".to_owned()
                ),
                (LEVEL_INFO, "service died: logd".to_owned()),
                (LEVEL_INFO, "  exit_reason=0x0000000000002000".to_owned()),
                (LEVEL_DEBUG, "restarting logd, attempt 1".to_owned()),
            ]
        );
        assert_eq!(held.died("logd").count(), 3);
    }

    #[test]
    fn a_bootstrap_kill_keeps_the_routed_hang()
    {
        // A kill at the owner step, whose hang line is written nowhere else,
        // then a restarted instance killed before its bootstrap request.
        let owner = Hang {
            reached: Reached::Owner,
            after_ms: 12_002,
            destroy_ms: Some(3),
        };
        let created = Hang {
            reached: Reached::Created,
            after_ms: 12_003,
            destroy_ms: Some(4),
        };
        let hangs = Hangs::default()
            .record(KillOf::Routed, owner)
            .record(KillOf::Bootstrap, created);
        assert_eq!(hangs.routed, Some(owner));
        assert_eq!(hangs.bootstrap, Some(created));
        let held = HeldLines {
            hangs,
            bootstrap_deaths: 1,
            ..HELD
        };
        let owner_line = (
            LEVEL_ERROR,
            "log sink hung: logd reached=owner after=12002 ms destroy=3 ms".to_owned(),
        );
        let created_line = (
            LEVEL_ERROR,
            "log sink hung: logd reached=created after=12003 ms destroy=4 ms".to_owned(),
        );
        let bootstrap_line = (
            LEVEL_WARN,
            "logd died in bootstrap, count=1 last_exit_reason=0x0000000000002000".to_owned(),
        );
        assert_eq!(
            texts(held.restarted("logd", 2)),
            [
                owner_line.clone(),
                (LEVEL_INFO, "service died: logd".to_owned()),
                (LEVEL_INFO, "  exit_reason=0x0000000000002000".to_owned()),
                bootstrap_line.clone(),
                created_line.clone(),
                (LEVEL_DEBUG, "restarting logd, attempt 2".to_owned()),
            ]
        );
        let down = texts(held.down(
            Service {
                name: "logd",
                critical: true,
            },
            Down::BudgetSpent,
        ));
        assert_eq!(down.first(), Some(&owner_line));
        assert!(down.contains(&created_line));
        // A second bootstrap kill replaces only the first one's.
        let later = Hang {
            after_ms: 12_004,
            ..created
        };
        let hangs = hangs.record(KillOf::Bootstrap, later);
        assert_eq!((hangs.routed, hangs.bootstrap), (Some(owner), Some(later)));
    }

    #[test]
    fn a_destroy_not_made_ends_with_its_line()
    {
        let service = Service {
            name: "logd",
            critical: true,
        };
        let line = |answered| {
            let down = Down::NotDestroyed { answered };
            (down.line(service).level(), down.line(service).to_string())
        };
        assert_eq!(
            line(false),
            (
                LEVEL_WARN,
                "restart of logd given up: destroy unanswered".to_owned()
            )
        );
        assert_eq!(
            line(true),
            (
                LEVEL_WARN,
                "restart of logd given up: destroy refused".to_owned()
            )
        );
    }
}
