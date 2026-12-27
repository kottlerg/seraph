// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svcmgr/svc-defs/src/stop.rs

//! The eligibility rule of svcmgr's stop of a service
//! (`stop_labels::STOP_CANDIDATE` on svcmgr's stop endpoint): which supervised
//! services svcmgr stops for a stop-authority holder; the classes a
//! `stop_source` recipe names; and the cursor of the lists svcmgr serves such
//! a holder ([`ListCursor`]).
//!
//! One decision table, [`stop_refusal`], read from the facts svcmgr holds on
//! a service ([`StopFacts`]). svcmgr applies it to each request, and the
//! `.svc` parser applies it to a recipe that sets `oom_stop = yes`, so a
//! recipe the rule would refuse is rejected when it is read. The rule is
//! specified in `services/svcmgr/docs/service-definitions.md` § `oom_stop`.

use core::ops::Range;

/// What svcmgr knows of a supervised service when it decides a stop.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each field is one independent input of the eligibility table, which the table \
              names by row"
)]
pub struct StopFacts
{
    /// svcmgr launched the service from its recipe. A service init started
    /// (memmgr, procmgr, devmgr, vfsd) is supervised but was not launched by
    /// svcmgr.
    pub launched: bool,
    /// The recipe's `restart = never`.
    pub restart_never: bool,
    /// The recipe's `critical = yes`.
    pub critical: bool,
    /// The recipe gives the service a core role: `log_sink`,
    /// `debug_authority`, `stop_authority`, `entropy_authority`,
    /// `pmu_authority`, `reserve`, `shutdown_actuator`, or `stop_source` (see
    /// [`core_role`]).
    pub core_role: bool,
    /// The recipe's `oom_stop = yes`.
    pub oom_stop: bool,
}

/// Why svcmgr refuses to stop a service, most informative first: the order
/// of the variants is the order [`stop_refusal`] tests them in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopRefusal
{
    /// init started the service; svcmgr only binds it.
    NotLaunched,
    /// `restart = never`: a stop would end the service for good.
    RestartNever,
    /// `critical = yes`: the system is not viable without it.
    Critical,
    /// The service holds a core role ([`core_role`]).
    CoreRole,
    /// The recipe does not set `oom_stop = yes`.
    NotOptedIn,
}

impl StopRefusal
{
    /// The reason as svcmgr logs it, and as the parser reports a recipe the
    /// rule refuses.
    #[must_use]
    pub const fn reason(self) -> &'static str
    {
        match self
        {
            Self::NotLaunched => "not launched by svcmgr",
            Self::RestartNever => "restart = never",
            Self::Critical => "critical = yes",
            Self::CoreRole =>
            {
                "holds a core role (log_sink, debug_authority, stop_authority, \
                 entropy_authority, pmu_authority, reserve, shutdown_actuator or stop_source)"
            }
            Self::NotOptedIn => "oom_stop is not yes",
        }
    }
}

/// Whether a recipe's keys give its service a core role, which the
/// eligibility rule never stops: the system log sink, the holders of
/// procmgr's debug authority, of the stop authority, of the kernel's
/// entropy-contribution authority and of its performance counters, a service
/// in the system reserve, the shutdown actuator, and a stop source, which
/// holds kill authority over processes of its own.
#[must_use]
#[expect(
    clippy::fn_params_excessive_bools,
    clippy::too_many_arguments,
    reason = "each argument is one recipe key the rule reads, one per core role"
)]
pub const fn core_role(
    log_sink: bool,
    debug_authority: bool,
    stop_authority: bool,
    entropy_authority: bool,
    pmu_authority: bool,
    reserve: bool,
    shutdown_actuator: bool,
    stop_source: bool,
) -> bool
{
    log_sink
        || debug_authority
        || stop_authority
        || entropy_authority
        || pmu_authority
        || reserve
        || shutdown_actuator
        || stop_source
}

/// The class a `stop_source = <class>` recipe names: the class svcmgr gives
/// the source in `svcmgr_labels::LIST_STOP_SOURCES`, read from the recipe and
/// never from the source. Specified in
/// `services/svcmgr/docs/service-definitions.md` § `stop_source`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopClass
{
    /// `program`: the programs of sessions.
    Program,
}

impl StopClass
{
    /// The class a recipe value names; `None` for any other value.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self>
    {
        match value
        {
            "program" => Some(Self::Program),
            _ => None,
        }
    }

    /// The class's code on the wire (`ipc::stop_labels`).
    #[must_use]
    pub const fn code(self) -> u64
    {
        match self
        {
            Self::Program => ipc::stop_labels::CLASS_PROGRAM,
        }
    }
}

/// The cursor of a `stop_labels::LIST_CANDIDATES` or a
/// `svcmgr_labels::LIST_STOP_SOURCES` on svcmgr's stop endpoint: the table
/// slot its page starts at. Its caller, a stop-authority holder svcmgr trusts
/// less, chooses the word, so any value is a cursor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListCursor(u64);

impl ListCursor
{
    /// The cursor a request's word `asked` is.
    #[must_use]
    pub const fn new(asked: u64) -> Self
    {
        Self(asked)
    }

    /// The slots of a table of `len` slots the page examines, in order: from
    /// the cursor's to the table's end, none when the cursor lies past it.
    #[must_use]
    pub fn slots(self, len: usize) -> Range<usize>
    {
        let start = usize::try_from(self.0).unwrap_or(usize::MAX);
        start.min(len)..len
    }

    /// The cursor the reply gives for the next page, whose examination starts
    /// at slot `stopped`: the first slot this page did not examine, or the
    /// table's length when it reached the end. It is greater than this cursor,
    /// as the lists promise their caller; only the largest one, which no walk
    /// reaches, is answered with itself.
    #[must_use]
    pub fn next(self, stopped: usize) -> u64
    {
        (stopped as u64).max(self.0.saturating_add(1))
    }
}

/// The eligibility rule: `None` when svcmgr may stop the service `facts`
/// describe, else the first reason, in [`StopRefusal`]'s order, that refuses
/// it.
///
/// | launched | restart | critical | core role | `oom_stop` | result |
/// |---|---|---|---|---|---|
/// | no | any | any | any | any | [`StopRefusal::NotLaunched`] |
/// | yes | never | any | any | any | [`StopRefusal::RestartNever`] |
/// | yes | other | yes | any | any | [`StopRefusal::Critical`] |
/// | yes | other | no | yes | any | [`StopRefusal::CoreRole`] |
/// | yes | other | no | no | no | [`StopRefusal::NotOptedIn`] |
/// | yes | other | no | no | yes | eligible |
#[must_use]
pub const fn stop_refusal(facts: &StopFacts) -> Option<StopRefusal>
{
    if !facts.launched
    {
        Some(StopRefusal::NotLaunched)
    }
    else if facts.restart_never
    {
        Some(StopRefusal::RestartNever)
    }
    else if facts.critical
    {
        Some(StopRefusal::Critical)
    }
    else if facts.core_role
    {
        Some(StopRefusal::CoreRole)
    }
    else if !facts.oom_stop
    {
        Some(StopRefusal::NotOptedIn)
    }
    else
    {
        None
    }
}

/// The proof of `property::list_cursor_holds`, which the fuzz target
/// `svcmgr-defs` drives, over every cursor a request can carry.
#[cfg(kani)]
mod proofs
{
    use crate::property;

    /// Every cursor, over a table of any length, examines exactly the slots
    /// from it to the table's end, and is answered with a greater one that
    /// resumes the walk. The values have no loop to unwind.
    #[kani::proof]
    fn every_list_cursor_is_read_exactly_and_advances()
    {
        property::list_cursor_holds(kani::any(), kani::any(), kani::any());
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    const ELIGIBLE: StopFacts = StopFacts {
        launched: true,
        restart_never: false,
        critical: false,
        core_role: false,
        oom_stop: true,
    };

    #[test]
    fn a_launched_restartable_non_critical_opted_in_service_is_eligible()
    {
        assert_eq!(stop_refusal(&ELIGIBLE), None);
    }

    #[test]
    fn each_input_alone_refuses_with_its_own_reason()
    {
        let rows = [
            (
                StopFacts {
                    launched: false,
                    ..ELIGIBLE
                },
                StopRefusal::NotLaunched,
            ),
            (
                StopFacts {
                    restart_never: true,
                    ..ELIGIBLE
                },
                StopRefusal::RestartNever,
            ),
            (
                StopFacts {
                    critical: true,
                    ..ELIGIBLE
                },
                StopRefusal::Critical,
            ),
            (
                StopFacts {
                    core_role: true,
                    ..ELIGIBLE
                },
                StopRefusal::CoreRole,
            ),
            (
                StopFacts {
                    oom_stop: false,
                    ..ELIGIBLE
                },
                StopRefusal::NotOptedIn,
            ),
        ];
        for (facts, refusal) in rows
        {
            assert_eq!(stop_refusal(&facts), Some(refusal), "{facts:?}");
        }
    }

    #[test]
    fn a_service_failing_several_inputs_is_refused_for_the_first_in_table_order()
    {
        // memmgr: started by init, restart = never, critical = yes.
        let memmgr = StopFacts {
            launched: false,
            restart_never: true,
            critical: true,
            core_role: false,
            oom_stop: false,
        };
        // logd: launched, on_failure, critical = yes, the log sink.
        let logd = StopFacts {
            launched: true,
            restart_never: false,
            critical: true,
            core_role: true,
            oom_stop: false,
        };
        // pwrmgr: launched, on_failure, critical = no, the shutdown actuator.
        let pwrmgr = StopFacts {
            critical: false,
            ..logd
        };
        // timed: launched, on_failure, critical = no, no core role.
        let timed = StopFacts {
            core_role: false,
            ..pwrmgr
        };
        assert_eq!(stop_refusal(&memmgr), Some(StopRefusal::NotLaunched));
        assert_eq!(stop_refusal(&logd), Some(StopRefusal::Critical));
        assert_eq!(stop_refusal(&pwrmgr), Some(StopRefusal::CoreRole));
        assert_eq!(stop_refusal(&timed), Some(StopRefusal::NotOptedIn));
        // Opting in changes none of them.
        for facts in [memmgr, logd, pwrmgr]
        {
            assert!(
                stop_refusal(&StopFacts {
                    oom_stop: true,
                    ..facts
                })
                .is_some()
            );
        }
    }

    #[test]
    fn each_core_role_key_alone_is_a_core_role()
    {
        let none = [false; 8];
        let role = |k: [bool; 8]| core_role(k[0], k[1], k[2], k[3], k[4], k[5], k[6], k[7]);
        assert!(!role(none));
        for key in 0..8
        {
            let mut keys = none;
            keys[key] = true;
            assert!(role(keys), "key {key}");
        }
    }

    #[test]
    fn program_is_the_one_class_a_recipe_names()
    {
        assert_eq!(StopClass::parse("program"), Some(StopClass::Program));
        assert_eq!(StopClass::Program.code(), ipc::stop_labels::CLASS_PROGRAM);
        for other in ["service", "Program", "", "program "]
        {
            assert_eq!(StopClass::parse(other), None, "{other:?}");
        }
    }

    // Defect caught: a walk that lists a slot twice or leaves one out between
    // two pages.
    #[test]
    fn a_page_resumes_at_the_slot_the_last_one_stopped_before()
    {
        let first = ListCursor::new(0);
        assert_eq!(first.slots(9), 0..9);
        let second = ListCursor::new(first.next(5));
        assert_eq!(second.slots(9), 5..9);
        assert_eq!(ListCursor::new(second.next(9)).slots(9), 9..9);
    }

    // Defect caught: a cursor at or past the table's end answered with itself,
    // so a caller that walks on asks the same page for ever; or one past it
    // read as a slot.
    #[test]
    fn a_cursor_past_the_table_lists_nothing_and_still_advances()
    {
        for asked in [9, 10, 1 << 32, u64::MAX - 1]
        {
            let cursor = ListCursor::new(asked);
            assert!(cursor.slots(9).is_empty(), "{asked}");
            assert_eq!(cursor.next(9), asked + 1);
        }
        let last = ListCursor::new(u64::MAX);
        assert!(last.slots(9).is_empty());
        assert_eq!(last.next(9), u64::MAX);
    }
}
