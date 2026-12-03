// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/svc-defs/src/held_lines.rs

//! The lines svcmgr writes of a service's death and its restart decision, as
//! data: each [`Line`] has its level and its text, so svcmgr logs the same
//! words on every path. For the log sink, whose lines svcmgr holds until a
//! next instance runs (`services/svcmgr/docs/restart-protocol.md`
//! § Supervision hierarchy), [`HeldLines`] gives the lines to log once one
//! runs, and the lines svcmgr writes when none will: logged while init-logd
//! may still serve, else printed to the serial driver itself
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
    PolicyNoRestart,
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
    /// A restarted log sink did not open its gate within its bound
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
            Self::Died { .. } | Self::ExitReason { .. } | Self::PolicyNoRestart => LEVEL_INFO,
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
            Self::Unrecoverable { .. } | Self::NotOpen(_) | Self::Hung(_) => LEVEL_ERROR,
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
                "{service} died during its bootstrap {count} time(s), last \
                 exit_reason={last_reason:#018x}"
            ),
            Self::Waited(line) => line.fmt(f),
            Self::Restarting { service, attempt } =>
            {
                write!(f, "restarting {service}, attempt {attempt}")
            }
            Self::PolicyNoRestart => f.write_str("restart policy says no restart"),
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
                write!(
                    f,
                    "critical service unrecoverable: {service}; initiating graceful shutdown"
                )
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
            Self::Policy => Line::PolicyNoRestart,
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

/// The facts of a log sink's death that svcmgr holds until a next instance
/// runs: the hang svcmgr killed an instance for since the routed death, if
/// it did; the routed death's reason, the instances that died during their
/// bootstrap since, the last one's reason, and what the memory wait that made
/// the restart reports of itself, if one did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct HeldLines
{
    pub hang: Option<Hang>,
    pub routed_reason: u64,
    pub bootstrap_deaths: u32,
    pub last_reason: u64,
    pub waited: Option<Waited>,
}

/// The most lines [`HeldLines`] gives for one outcome.
pub const HELD_LINES_MAX: usize = 7;

impl HeldLines
{
    /// Whether svcmgr tells its log client that the receiver restarted as soon
    /// as the next instance starts (`log::receiver_restarted`), so a line it
    /// writes before that instance's gate waits for it under the first call's
    /// bound: unless svcmgr killed an instance as hung since the routed death.
    /// After such a kill a line written before the gate keeps the bound a call
    /// the hung instance left unanswered set, as it would have before the
    /// restart, so a next instance that hangs too holds svcmgr's main loop no
    /// longer than the watch of its start counts
    /// (`services/svcmgr/docs/restart-protocol.md` § Hung log sink).
    #[must_use]
    pub const fn receiver_restarted_at_start(&self) -> bool
    {
        self.hang.is_none()
    }

    /// The line of the hang when there was one, the lines of the death
    /// itself, then of the bootstrap deaths and the wait when there were any.
    fn death<'a>(&self, service: &'a str) -> [Option<Line<'a>>; 5]
    {
        [
            self.hang.map(|hang| Line::Hung(HungLine { service, hang })),
            Some(Line::Died { service }),
            Some(Line::ExitReason {
                exit_reason: self.routed_reason,
            }),
            (self.bootstrap_deaths != 0).then_some(Line::BootstrapDeaths {
                service,
                count: self.bootstrap_deaths,
                last_reason: self.last_reason,
            }),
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
        let [hung, died, reason, bootstrap, waited] = self.death(service);
        [
            hung,
            died,
            reason,
            bootstrap,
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
        let [hung, died, reason, bootstrap, waited] = self.death(service.name);
        [
            hung,
            died,
            reason,
            bootstrap,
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
/// endpoint has a receiver, at once for an instance with a handover source
/// and at its gate for one with none (`crate::sink_watch::Kind`), or prints
/// the death's lines on the serial driver at the report of a gate still
/// closed, at the instance's kill, or at its death. A line logged to an
/// instance that takes nothing would wait out the log client's first-call
/// bound on svcmgr's only thread and be dropped.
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
    use crate::memory_wait::CreateFailure;
    use crate::sink_watch::Reached;

    const KILLED: u64 = 0x2000;
    const FAULT: u64 = 0x1_0000_0003;

    fn texts<'a>(lines: impl Iterator<Item = Line<'a>>) -> Vec<(u64, String)>
    {
        lines.map(|l| (l.level(), l.to_string())).collect()
    }

    const HELD: HeldLines = HeldLines {
        hang: None,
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
                first_failure: CreateFailure::OutOfMemory,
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
                    "logd died during its bootstrap 2 time(s), last exit_reason=0x0000000100000003"
                        .to_owned()
                ),
                (
                    LEVEL_WARN,
                    "restart of logd waited 3 timed retries, first_failure=out-of-memory"
                        .to_owned()
                ),
                (LEVEL_DEBUG, "restarting logd, attempt 4".to_owned()),
            ]
        );
        // A wait that took no timed retry still says so.
        let held = HeldLines {
            waited: Some(Waited {
                timed_retries: 0,
                first_failure: CreateFailure::Other,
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
                    LEVEL_ERROR,
                    "critical service unrecoverable: logd; initiating graceful shutdown".to_owned()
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
                (LEVEL_INFO, "restart policy says no restart".to_owned()),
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
                    LEVEL_ERROR,
                    "critical service unrecoverable: logd; initiating graceful shutdown".to_owned()
                ),
            ]
        );
    }

    #[test]
    fn the_receiver_restarts_at_the_start_unless_an_instance_was_killed_as_hung()
    {
        assert!(HELD.receiver_restarted_at_start());
        let after_bootstrap_deaths = HeldLines {
            bootstrap_deaths: 2,
            last_reason: FAULT,
            ..HELD
        };
        assert!(after_bootstrap_deaths.receiver_restarted_at_start());
        let after_hang = HeldLines {
            hang: Some(Hang {
                reached: Reached::Round,
                after_ms: 12_000,
                destroy_ms: Some(3),
            }),
            ..HELD
        };
        assert!(!after_hang.receiver_restarted_at_start());
    }

    #[test]
    fn no_outcome_gives_more_than_the_maximum()
    {
        let full = HeldLines {
            hang: Some(Hang {
                reached: Reached::Owner,
                after_ms: 12_000,
                destroy_ms: Some(3),
            }),
            bootstrap_deaths: 1,
            waited: Some(Waited {
                timed_retries: 1,
                first_failure: CreateFailure::Other,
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
            hang: Some(Hang {
                reached: Reached::Round,
                after_ms: 12_001,
                destroy_ms: Some(3),
            }),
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
