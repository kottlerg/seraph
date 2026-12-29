// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/wait_protocol/defects.rs

//! The guarantees on what the protocol was before each fix.
//!
//! Every case is a scene that keeps the guarantees under all the rules, and
//! breaks one without the rule its defects' fix brought, or counts on. The last
//! cases say how a fault ends, which no scene of the kernel's code does.

use super::model::{Broken, Model, Rule};
use super::stand::{Act, Does, On, Only, Scene, Told};
use crate::host::Runs;

const WAIT: Act = Act::Wait { for_ticks: 0 };
const TAKE: Act = Act::Take { for_ticks: 0 };
const CALL: Act = Act::Call { for_ticks: 0 };
const RECEIVE: Act = Act::Receive { for_ticks: 0 };

pub struct Defect
{
    /// The Issues that report it.
    issues: &'static [u32],
    pub without: Rule,
    broken: Broken,
    pub scene: Scene,
    pub preempts: [u8; 3],
}

const fn scene(threads: &'static [Does]) -> Scene
{
    let mut cpus = 1;
    let mut at = 0;
    while at < threads.len()
    {
        if threads[at].on >= cpus
        {
            cpus = threads[at].on + 1;
        }
        at += 1;
    }
    Scene {
        cpus,
        ticks: &[],
        members: &[],
        threads,
        runs: Runs::Every(1),
    }
}

const fn defect(
    issues: &'static [u32],
    without: Rule,
    broken: Broken,
    threads: &'static [Does],
) -> Defect
{
    Defect {
        issues,
        without,
        broken,
        scene: scene(threads),
        preempts: [0; 3],
    }
}

impl Defect
{
    const fn ticks(mut self, ticks: &'static [usize]) -> Self
    {
        self.scene.ticks = ticks;
        self
    }

    const fn members(mut self, members: &'static [On]) -> Self
    {
        self.scene.members = members;
        self
    }

    const fn preempted(mut self, cpu: usize) -> Self
    {
        self.preempts[cpu] = 1;
        self
    }
}

const fn on(on: usize, acts: &'static [Act]) -> Does
{
    Does { on, acts }
}

pub const DEFECTS: &[Defect] = &[
    defect(
        &[122],
        Rule::PriorityUnderLock,
        Broken::StaleQueued,
        &[
            on(0, &[Act::Yield]),
            on(0, &[Act::Yield]),
            on(1, &[Act::Only(Only::Reprioritise(1))]),
        ],
    ),
    // Two CPUs that each go to the thread the other is leaving.
    defect(
        &[144, 529],
        Rule::DeferUnsaved,
        Broken::Stuck,
        &[
            on(0, &[WAIT]),
            on(1, &[TAKE]),
            on(2, &[Act::Send(1), Act::Post(1)]),
        ],
    ),
    defect(
        &[293, 314],
        Rule::AwaitSave,
        Broken::Unsaved,
        &[on(0, &[WAIT]), on(1, &[Act::Send(1)])],
    ),
    defect(
        &[289],
        Rule::RebindUnderLock,
        Broken::Stuck,
        &[on(0, &[RECEIVE]), on(1, &[CALL]), on(2, &[Act::Kill(1)])],
    ),
    defect(
        &[299],
        Rule::LeaveBlocked,
        Broken::StaleLink,
        &[on(0, &[WAIT]), on(1, &[Act::Send(1)])],
    )
    .preempted(0),
    defect(
        &[1221],
        Rule::LeaveOwned,
        Broken::TwoCpus,
        &[on(0, &[WAIT]), on(1, &[Act::Send(1)])],
    ),
    defect(
        &[317],
        Rule::UnbindServer,
        Broken::Freed,
        &[
            on(0, &[RECEIVE]),
            on(1, &[Act::Call { for_ticks: 1 }]),
            on(2, &[Act::Kill(0)]),
        ],
    )
    .ticks(&[0, 2]),
    defect(
        &[333],
        Rule::ReleaseAfterHold,
        Broken::HeldRuns,
        &[
            on(0, &[Act::Only(Only::Spin)]),
            on(1, &[Act::Only(Only::Hold(0))]),
            on(2, &[Act::Only(Only::Release(0))]),
        ],
    ),
    // The caller claims the server in its own CPU's slot, under no lock.
    defect(
        &[],
        Rule::BinderFirst,
        Broken::Freed,
        &[on(0, &[RECEIVE]), on(0, &[CALL]), on(1, &[Act::Kill(0)])],
    ),
    defect(
        &[351],
        Rule::WakeElsewhere,
        Broken::Stranded,
        &[on(0, &[RECEIVE]), on(1, &[CALL]), on(2, &[Act::Kill(0)])],
    ),
    defect(
        &[352],
        Rule::PollIsNoWait,
        Broken::StaleQueued,
        &[on(0, &[Act::Only(Only::Poll)]), on(1, &[Act::Post(1)])],
    ),
    defect(
        &[363],
        Rule::CancelTells,
        Broken::NoResult,
        &[on(0, &[WAIT]), on(1, &[Act::Upcall(0)])],
    ),
    defect(
        &[501],
        Rule::TicketPinsSource,
        Broken::Freed,
        &[
            on(0, &[WAIT]),
            on(1, &[Act::Upcall(0)]),
            on(2, &[Act::Drop(On::Notification)]),
        ],
    ),
    // A set's thread, claimed but not yet woken, still names the set. No
    // defect is known: the canceller's ticket of #501 counts on this rule.
    defect(
        &[],
        Rule::WakeUnderMember,
        Broken::Freed,
        &[
            on(0, &[Act::WaitAny { for_ticks: 0 }]),
            on(1, &[Act::Send(1)]),
            on(2, &[Act::Drop(On::WaitSet), Act::Upcall(0)]),
        ],
    )
    .members(&[On::Notification]),
    defect(
        &[513],
        Rule::ClaimBeforeUse,
        Broken::Freed,
        &[
            on(0, &[RECEIVE, Act::Reply]),
            on(1, &[CALL]),
            on(2, &[Act::Kill(1)]),
        ],
    ),
    defect(
        &[538],
        Rule::FaultPinsEndpoint,
        Broken::Freed,
        &[
            on(0, &[Act::Only(Only::Fault)]),
            on(1, &[Act::Drop(On::Endpoint)]),
        ],
    ),
    defect(
        &[1383],
        Rule::UpcallSparesCalls,
        Broken::CutCall,
        &[on(0, &[CALL]), on(1, &[Act::Upcall(0)])],
    ),
    defect(
        &[1886],
        Rule::FaultMadeAgain,
        Broken::LostFault,
        &[
            on(0, &[Act::Only(Only::Fault)]),
            on(
                1,
                &[
                    Act::Only(Only::Hold(0)),
                    Act::Only(Only::Rebind(0)),
                    Act::Only(Only::Release(0)),
                ],
            ),
        ],
    ),
    defect(
        &[2021],
        Rule::CancelBeforeExit,
        Broken::StaleLink,
        &[on(0, &[WAIT]), on(1, &[Act::Kill(0)])],
    ),
    defect(
        &[2205],
        Rule::EvictedIsClaimable,
        Broken::StaleLink,
        &[
            on(0, &[RECEIVE]),
            on(1, &[Act::Only(Only::Evict(0))]),
            on(2, &[CALL]),
        ],
    ),
    defect(
        &[2221],
        Rule::WaitInTurn,
        Broken::Unbounded,
        &[
            on(0, &[WAIT]),
            on(1, &[Act::Upcall(0)]),
            on(2, &[Act::Only(Only::Hog)]),
        ],
    ),
    defect(
        &[2231],
        Rule::CarryInTurn,
        Broken::Unbounded,
        &[
            on(0, &[Act::Wait { for_ticks: 1 }]),
            on(1, &[Act::Only(Only::Hog)]),
        ],
    )
    .ticks(&[1]),
];

/// The most states of a scene.
const MOST: usize = 600_000;

#[test]
fn a_past_defect_breaks_the_guarantee_its_rule_keeps()
{
    for case in DEFECTS
    {
        let kept = Model {
            preempts: case.preempts,
            ..Model::of(case.scene)
        };
        if let Err((broken, way)) = kept.explore(MOST)
        {
            panic!("the scene of {:?} breaks {broken:?}:\n{way}", case.issues);
        }
        let without = Model {
            without: Some(case.without),
            ..kept
        };
        match without.explore(MOST)
        {
            Ok(_) => panic!("{:?} is of no use in its scene", case.without),
            Err((broken, way)) =>
            {
                assert_eq!(broken, case.broken, "without {:?}:\n{way}", case.without);
            }
        }
    }
}

const FAULT: &[Act] = &[Act::Only(Only::Fault), Act::Yield];

/// How a fault ends in some run of a scene.
const FAULTS: &[(&[Does], Told)] = &[
    (
        &[on(0, &[RECEIVE, Act::Reply]), on(1, FAULT)],
        Told::Reply(0x200),
    ),
    (&[on(0, &[RECEIVE, RECEIVE]), on(1, FAULT)], Told::Unhandled),
    (
        &[on(0, &[RECEIVE]), on(1, FAULT), on(2, &[Act::Kill(0)])],
        Told::Unhandled,
    ),
    (
        &[on(0, &[Act::Drop(On::Endpoint)]), on(1, FAULT)],
        Told::NoReceiver,
    ),
    // A hold that is never released does not keep it.
    (
        &[
            on(0, &[RECEIVE, Act::Only(Only::Spin)]),
            on(1, FAULT),
            on(2, &[Act::Only(Only::Hold(1)), Act::Kill(0)]),
        ],
        Told::Unhandled,
    ),
];

#[test]
fn a_fault_ends_its_thread_unless_it_is_answered()
{
    for &(threads, told) in FAULTS
    {
        let ends = match Model::of(scene(threads)).explore(MOST)
        {
            Ok(explored) => explored.ends,
            Err((broken, way)) => panic!("the fault's {told:?} breaks {broken:?}:\n{way}"),
        };
        assert!(ends.iter().any(|said| said[1][0] == Some(told)), "{ends:?}");
        // An act follows a fault that was answered and no other, and a fault
        // that was delivered has an end.
        let wrong = ends.iter().find(|[handler, [fault, next, _], ..]| {
            let goes_on = matches!(fault, Some(Told::Reply(_))).then_some(Told::Done);
            let delivered = matches!(handler[0], Some(Told::Call(_)));
            *next != goes_on || delivered && fault.is_none()
        });
        assert_eq!(wrong, None, "where a fault ends {told:?}");
    }
}
