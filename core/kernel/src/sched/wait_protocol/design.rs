// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/wait_protocol/design.rs

//! The design of `core/kernel/docs/wait-protocol.md` § Design Intent against the
//! kernel's: a wait ended by one exchange on a word of the thread, apart from
//! its queue.

use super::conform::Kinds;
use super::defects::DEFECTS;
use super::model::{Broken, CPUS, Claims, Do, Model, Queue, Rule};
use super::scenes::TABLES;
use super::stand::{Act, Does, On, Only, Scene};
use crate::host::Runs;

/// The most states of a scene.
const STATES: usize = 600_000;

const fn on(on: usize, acts: &'static [Act]) -> Does
{
    Does { on, acts }
}

/// Explore the scene under both designs: each keeps the guarantees, and the
/// threads are told the same. The kinds of step the claim by the word takes.
fn compare(name: &str, model: Model) -> Kinds
{
    let mut kinds = Kinds::new();
    let [by_queue, by_word] = [Claims::ByQueue, Claims::ByWord].map(|claims| {
        match (Model { claims, ..model }).explore(STATES)
        {
            Ok(explored) =>
            {
                kinds = explored.kinds;
                explored.ends
            }
            Err((broken, way)) => panic!("{name}: {claims:?} breaks {broken:?}:\n{way}"),
        }
    });
    let new: Vec<_> = by_word.difference(&by_queue).collect();
    let gone: Vec<_> = by_queue.difference(&by_word).collect();
    assert!(
        new.is_empty() && gone.is_empty(),
        "{name}: only by the word {new:?}, only by the queue {gone:?}"
    );
    kinds
}

#[test]
fn a_claim_by_the_word_ends_every_scene_alike()
{
    std::thread::scope(|s| {
        for cases in TABLES
        {
            s.spawn(move || {
                for case in cases
                {
                    compare(case.name, Model::of(case.scene));
                }
            });
        }
        s.spawn(|| {
            for case in DEFECTS
            {
                let model = Model {
                    preempts: case.preempts,
                    ..Model::of(case.scene)
                };
                compare(&format!("{:?}", case.without), model);
            }
        });
    });
}

const fn scene(ticks: &'static [usize], threads: &'static [Does]) -> Scene
{
    Scene {
        cpus: 3,
        ticks,
        members: &[],
        threads,
        runs: Runs::Every(1),
    }
}

/// Scenes in which a queue holds a thread whose wait is over, while another
/// comes, goes or ends the object.
const PASSED: &[(&str, Scene)] = &[
    (
        "two calls, one over, and a receive",
        scene(
            &[1],
            &[
                on(0, &[Act::Call { for_ticks: 1 }]),
                on(1, &[Act::Call { for_ticks: 0 }]),
                on(2, &[Act::Receive { for_ticks: 0 }, Act::Reply]),
            ],
        ),
    ),
    (
        "two calls, one over, and a poll",
        scene(
            &[1],
            &[
                on(0, &[Act::Call { for_ticks: 1 }]),
                on(1, &[Act::Call { for_ticks: 0 }]),
                on(2, &[Act::TryReceive]),
            ],
        ),
    ),
    (
        "two receives, one over, and a call",
        scene(
            &[1],
            &[
                on(0, &[Act::Receive { for_ticks: 1 }]),
                on(1, &[Act::Receive { for_ticks: 0 }]),
                on(2, &[Act::Call { for_ticks: 0 }]),
            ],
        ),
    ),
    (
        "two waits for an entry, one over, and a post",
        scene(
            &[1],
            &[
                on(0, &[Act::Take { for_ticks: 1 }]),
                on(1, &[Act::Take { for_ticks: 0 }]),
                on(2, &[Act::Post(1)]),
            ],
        ),
    ),
    (
        "a wait that is over, and two posts",
        scene(
            &[1],
            &[
                on(0, &[Act::Take { for_ticks: 1 }, Act::Take { for_ticks: 0 }]),
                on(1, &[Act::Post(1)]),
                on(2, &[Act::Post(2)]),
            ],
        ),
    ),
    (
        "two waits on a set, one over, and a send",
        Scene {
            members: &[On::Notification],
            ..scene(
                &[1],
                &[
                    on(0, &[Act::WaitAny { for_ticks: 1 }, Act::TryWait]),
                    on(1, &[Act::WaitAny { for_ticks: 0 }, Act::TryWait]),
                    on(2, &[Act::Send(1)]),
                ],
            )
        },
    ),
    (
        "a held thread's wait is over when the object ends",
        scene(
            &[1],
            &[
                on(0, &[Act::Wait { for_ticks: 1 }]),
                on(
                    1,
                    &[
                        Act::Only(Only::Hold(0)),
                        Act::Drop(On::Notification),
                        Act::Only(Only::Release(0)),
                    ],
                ),
            ],
        ),
    ),
    (
        "a held thread's wait is over when a send comes",
        scene(
            &[1],
            &[
                on(0, &[Act::Wait { for_ticks: 1 }]),
                on(1, &[Act::Only(Only::Hold(0)), Act::Only(Only::Release(0))]),
                on(2, &[Act::Send(1), Act::Wait { for_ticks: 0 }]),
            ],
        ),
    ),
];

#[test]
fn a_wait_that_is_over_keeps_no_other_waiting()
{
    let taken: Vec<Kinds> = std::thread::scope(|s| {
        let scenes: Vec<_> = PASSED
            .iter()
            .map(|&(name, scene)| s.spawn(move || compare(name, Model::of(scene))))
            .collect();
        let ended = scenes.into_iter().map(std::thread::ScopedJoinHandle::join);
        ended
            .map(|kinds| kinds.expect("the scene ends alike"))
            .collect()
    });
    let past = [Queue::Notification, Queue::Events, Queue::Send].map(|queue| Do::Past(queue, 0));
    let others = [Do::PastInSet(On::Notification, 0), Do::Meet];
    for step in past.iter().chain(&others)
    {
        let kind = step.kind();
        assert!(
            taken.iter().any(|kinds| kinds.contains_key(&kind)),
            "no scene takes {step:?}"
        );
    }
}

/// The rules of the kernel's claim that the word leaves nothing to do: they are
/// about the lock of an object that an event from outside has to find, and
/// about a caller off its queue that no server has yet.
const FALL_AWAY: &[Rule] = &[
    Rule::RebindUnderLock,
    Rule::TicketPinsSource,
    Rule::WakeUnderMember,
    Rule::WaitInTurn,
    Rule::CarryInTurn,
];

/// Without any other of these rules, its scene still breaks a guarantee.
#[test]
fn a_claim_by_the_word_keeps_the_other_rules_of_the_past_defects()
{
    let fixes = |rule: &Rule| DEFECTS.iter().any(|case| case.without == *rule);
    assert!(FALL_AWAY.iter().all(fixes), "a rule with no scene");
    for case in DEFECTS
    {
        let without = Model {
            preempts: case.preempts,
            claims: Claims::ByWord,
            without: Some(case.without),
            ..Model::of(case.scene)
        };
        let falls_away = FALL_AWAY.contains(&case.without);
        match without.explore(STATES)
        {
            Ok(_) => assert!(falls_away, "{:?} is of no use", case.without),
            Err((broken, way)) =>
            {
                assert!(!falls_away, "{:?}: {broken:?}:\n{way}", case.without);
            }
        }
    }
}

/// A rule that a claim apart from the queue needs, and a scene that breaks
/// without it.
struct Need
{
    rule: Rule,
    broken: Broken,
    scene: Scene,
    preempts: [u8; CPUS],
}

const fn need(rule: Rule, broken: Broken, scene: Scene) -> Need
{
    Need {
        rule,
        broken,
        scene,
        preempts: [0; CPUS],
    }
}

/// A scene that breaks when a CPU is taken from a thread another waits for.
const fn preempted(cpu: usize, scene: Scene) -> Need
{
    let mut need = need(Rule::StayOn, Broken::Unbounded, scene);
    need.preempts[cpu] = 1;
    need
}

const NEEDS: &[Need] = &[
    need(
        Rule::QuitBeforeNext,
        Broken::StaleLink,
        scene(
            &[1],
            &[
                on(0, &[Act::Wait { for_ticks: 1 }, Act::Wait { for_ticks: 0 }]),
                on(1, &[Act::Send(1)]),
            ],
        ),
    ),
    need(
        Rule::OutsiderQuits,
        Broken::StaleLink,
        scene(
            &[],
            &[
                on(0, &[Act::Wait { for_ticks: 0 }]),
                on(1, &[Act::Upcall(0)]),
            ],
        ),
    ),
    need(
        Rule::SpareLeaving,
        Broken::Freed,
        scene(
            &[1],
            &[
                on(0, &[Act::Wait { for_ticks: 1 }]),
                on(1, &[Act::Drop(On::Notification)]),
            ],
        ),
    ),
    need(
        Rule::AwaitServer,
        Broken::Freed,
        scene(
            &[],
            &[
                on(0, &[Act::Receive { for_ticks: 0 }, Act::Reply]),
                on(1, &[Act::Call { for_ticks: 0 }]),
                on(2, &[Act::Kill(1)]),
            ],
        ),
    ),
    need(
        Rule::AwaitWake,
        Broken::Freed,
        scene(
            &[],
            &[
                on(0, &[Act::Wait { for_ticks: 0 }]),
                on(1, &[Act::Send(1)]),
                on(2, &[Act::Kill(0)]),
            ],
        ),
    ),
    // The word is set to idle in the thread's next wait, which the second send
    // then takes for one that is over.
    need(
        Rule::IdleInHold,
        Broken::Missed,
        scene(
            &[],
            &[
                on(0, &[Act::Wait { for_ticks: 0 }, Act::Wait { for_ticks: 0 }]),
                on(1, &[Act::Send(1), Act::Send(2)]),
            ],
        ),
    ),
    // A server is freed between its reservation and the switch to it.
    need(
        Rule::PinToSwitch,
        Broken::Freed,
        scene(
            &[],
            &[
                on(0, &[Act::Receive { for_ticks: 0 }]),
                on(1, &[Act::Call { for_ticks: 0 }]),
                on(2, &[Act::Kill(0)]),
            ],
        ),
    ),
    // A thread killed before its wake is freed while the wake has its lock.
    need(
        Rule::TouchLast,
        Broken::Freed,
        scene(
            &[],
            &[
                on(0, &[Act::Wait { for_ticks: 0 }]),
                on(1, &[Act::Send(1)]),
                on(2, &[Act::Kill(0)]),
            ],
        ),
    ),
    // Before it leaves its queue.
    preempted(
        0,
        scene(
            &[1],
            &[
                on(0, &[Act::Wait { for_ticks: 1 }]),
                on(0, &[Act::Yield]),
                on(1, &[Act::Send(1)]),
            ],
        ),
    ),
    // Between a wait it ended and the wake, for which a kill waits.
    preempted(
        1,
        scene(
            &[],
            &[
                on(0, &[Act::Wait { for_ticks: 0 }]),
                on(1, &[Act::Send(1), Act::Yield]),
                on(1, &[Act::Kill(0)]),
            ],
        ),
    ),
    // Between a call's bind and the switch that passes its CPU to the server.
    preempted(
        1,
        scene(
            &[],
            &[
                on(0, &[Act::Receive { for_ticks: 0 }]),
                on(1, &[Act::Call { for_ticks: 0 }]),
            ],
        ),
    ),
    // At the end of a server, with its caller in hand.
    preempted(
        2,
        scene(
            &[0, 2],
            &[
                on(0, &[Act::Receive { for_ticks: 0 }]),
                on(1, &[Act::Call { for_ticks: 1 }]),
                on(2, &[Act::Kill(0)]),
            ],
        ),
    ),
    // Between a receive's link and the callers it has still to look at.
    preempted(
        2,
        scene(
            &[1],
            &[
                on(0, &[Act::Call { for_ticks: 1 }]),
                on(1, &[Act::Call { for_ticks: 0 }]),
                on(2, &[Act::Receive { for_ticks: 0 }]),
            ],
        ),
    ),
    need(
        Rule::RereadSet,
        Broken::Freed,
        Scene {
            cpus: 2,
            members: &[On::Notification],
            ..scene(
                &[1],
                &[
                    on(0, &[Act::WaitAny { for_ticks: 1 }, Act::Drop(On::WaitSet)]),
                    on(0, &[Act::WaitAny { for_ticks: 1 }, Act::TryWait]),
                    on(1, &[Act::Send(1)]),
                ],
            )
        },
    ),
    need(
        Rule::PastInTurns,
        Broken::Unbounded,
        scene(
            &[1],
            &[
                on(0, &[Act::Wait { for_ticks: 1 }]),
                on(0, &[Act::Wait { for_ticks: 1 }]),
                on(1, &[Act::Send(1)]),
            ],
        ),
    ),
    need(
        Rule::OfferFirst,
        Broken::Missed,
        scene(
            &[1],
            &[
                on(0, &[Act::Take { for_ticks: 1 }]),
                on(1, &[Act::Take { for_ticks: 0 }]),
                on(2, &[Act::Post(1)]),
            ],
        ),
    ),
];

#[test]
fn a_claim_by_the_word_needs_each_of_its_rules()
{
    for need in NEEDS
    {
        let model = Model {
            preempts: need.preempts,
            ..Model::of(need.scene)
        };
        compare(&format!("{:?}", need.rule), model);
        let without = Model {
            claims: Claims::ByWord,
            without: Some(need.rule),
            ..model
        };
        match without.explore(STATES)
        {
            Ok(_) => panic!("{:?} is of no use in its scene", need.rule),
            Err((found, way)) =>
            {
                assert_eq!(found, need.broken, "without {:?}:\n{way}", need.rule);
            }
        }
    }
}
