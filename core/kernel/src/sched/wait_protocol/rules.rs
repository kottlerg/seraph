// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/wait_protocol/rules.rs

//! The rules that no past defect gave the protocol: those that the end of a wait
//! by one word of its thread needs, and those of a wait set's ready ring, each
//! with a scene that breaks a guarantee without it. And the scenes in which waits that are over stand in the way.

use super::conform::Kinds;
use super::model::{Broken, Do, Explored, Model, Partner, Queue, Rule};
use super::stand::{Act, Does, On, Only, Scene};
use crate::host::Runs;

/// The most states of a scene.
const STATES: usize = 600_000;

const fn on(on: usize, acts: &'static [Act]) -> Does
{
    Does { on, acts }
}

/// Explore the scene, in which each guarantee holds.
fn keeps(name: &str, model: Model) -> Explored
{
    match model.explore(STATES)
    {
        Ok(explored) => explored,
        Err((broken, way)) => panic!("{name}: breaks {broken:?}:\n{way}"),
    }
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

const WAIT: Act = Act::Wait { for_ticks: 0 };
const TAKE: Act = Act::Take { for_ticks: 0 };
const CALL: Act = Act::Call { for_ticks: 0 };
const RECEIVE: Act = Act::Receive { for_ticks: 0 };

/// The scene with an interrupt on the third CPU, which sends its bit to the
/// notification, a member of the wait set when `members` names it.
const fn interrupted(members: &'static [On], scene: Scene) -> Model
{
    Model {
        lines: [0, 0, 1],
        ..Model::of(Scene { members, ..scene })
    }
}

/// Two posts to a queue with room for one entry, past a take that is over, with
/// another behind it.
const FULL: Scene = scene(
    &[1],
    &[
        on(0, &[Act::Take { for_ticks: 1 }]),
        on(1, &[TAKE]),
        on(1, &[Act::Post(1)]),
        on(2, &[Act::Post(2)]),
    ],
);

/// Two posts to a queue with room for one entry, past two takes that are over. One
/// of the two then takes the entry that filled the queue, and waits for the next.
const EMPTIED: Scene = Scene {
    cpus: 2,
    ..scene(
        &[1],
        &[
            on(0, &[Act::Take { for_ticks: 1 }, TAKE, TAKE]),
            on(0, &[Act::Take { for_ticks: 1 }]),
            on(0, &[Act::Post(1)]),
            on(1, &[Act::Post(2)]),
        ],
    )
};

/// Scenes in which a queue holds a thread whose wait is over, while another
/// comes, goes or ends the object.
const PASSED: &[(&str, Model)] = &[
    (
        "two calls, one over, and a receive",
        Model::of(scene(
            &[1],
            &[
                on(0, &[Act::Call { for_ticks: 1 }]),
                on(1, &[Act::Call { for_ticks: 0 }]),
                on(2, &[Act::Receive { for_ticks: 0 }, Act::Reply]),
            ],
        )),
    ),
    (
        // The caller that is answered is owed its wake, whatever ends the server's
        // wait while that goes past the other call.
        "a reply and a receive past a call that is over, and the server's end",
        Model::of(Scene {
            cpus: 2,
            ..scene(
                &[1, 1],
                &[
                    on(0, &[RECEIVE, Act::ReplyReceive { for_ticks: 1 }]),
                    on(1, &[CALL]),
                    on(1, &[Act::Call { for_ticks: 1 }]),
                    on(1, &[Act::Kill(0)]),
                ],
            )
        }),
    ),
    (
        "two calls, one over, and a poll",
        Model::of(scene(
            &[1],
            &[
                on(0, &[Act::Call { for_ticks: 1 }]),
                on(1, &[Act::Call { for_ticks: 0 }]),
                on(2, &[Act::TryReceive]),
            ],
        )),
    ),
    (
        "two receives, one over, and a call",
        Model::of(scene(
            &[1],
            &[
                on(0, &[Act::Receive { for_ticks: 1 }]),
                on(1, &[Act::Receive { for_ticks: 0 }]),
                on(2, &[Act::Call { for_ticks: 0 }]),
            ],
        )),
    ),
    (
        "two waits for an entry, one over, and a post",
        Model::of(scene(
            &[1],
            &[
                on(0, &[Act::Take { for_ticks: 1 }]),
                on(1, &[Act::Take { for_ticks: 0 }]),
                on(2, &[Act::Post(1)]),
            ],
        )),
    ),
    (
        "a wait that is over, and two posts",
        Model::of(scene(
            &[1],
            &[
                on(0, &[Act::Take { for_ticks: 1 }, Act::Take { for_ticks: 0 }]),
                on(1, &[Act::Post(1)]),
                on(2, &[Act::Post(2)]),
            ],
        )),
    ),
    (
        "two waits on a set, one over, and a send",
        Model::of(Scene {
            members: &[On::Notification],
            ..scene(
                &[1],
                &[
                    on(0, &[Act::WaitAny { for_ticks: 1 }, Act::TryWait]),
                    on(1, &[Act::WaitAny { for_ticks: 0 }, Act::TryWait]),
                    on(2, &[Act::Send(1)]),
                ],
            )
        }),
    ),
    (
        "a held thread's wait is over when the object ends",
        Model::of(scene(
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
        )),
    ),
    (
        "a held thread's wait is over when a send comes",
        Model::of(scene(
            &[1],
            &[
                on(0, &[Act::Wait { for_ticks: 1 }]),
                on(1, &[Act::Only(Only::Hold(0)), Act::Only(Only::Release(0))]),
                on(2, &[Act::Send(1), Act::Wait { for_ticks: 0 }]),
            ],
        )),
    ),
    (
        "two waits, one over, and an interrupt",
        interrupted(
            &[],
            scene(
                &[1],
                &[on(0, &[Act::Wait { for_ticks: 1 }]), on(1, &[WAIT])],
            ),
        ),
    ),
    (
        "two waits, one over, an interrupt, and a send",
        interrupted(
            &[],
            scene(
                &[1],
                &[
                    on(0, &[Act::Wait { for_ticks: 1 }]),
                    on(1, &[WAIT, Act::TryWait]),
                    on(0, &[Act::Send(1)]),
                ],
            ),
        ),
    ),
    (
        "two waits on a set, one over, and an interrupt",
        interrupted(
            &[On::Notification],
            scene(
                &[1],
                &[
                    on(0, &[Act::WaitAny { for_ticks: 1 }, Act::TryWait]),
                    on(1, &[Act::WaitAny { for_ticks: 0 }, Act::TryWait]),
                ],
            ),
        ),
    ),
    (
        "two waits, one over, an interrupt, and the end of the object",
        interrupted(
            &[],
            scene(
                &[1],
                &[
                    on(0, &[Act::Wait { for_ticks: 1 }]),
                    on(1, &[WAIT]),
                    on(1, &[Act::Drop(On::Notification)]),
                ],
            ),
        ),
    ),
    (
        "a full queue, two takes that are over, and two posts",
        Model {
            room: 1,
            ..Model::of(Scene {
                cpus: 2,
                ..scene(
                    &[1],
                    &[
                        on(0, &[Act::Take { for_ticks: 1 }]),
                        on(0, &[Act::Take { for_ticks: 1 }]),
                        on(0, &[Act::Post(1)]),
                        on(1, &[Act::Post(2)]),
                    ],
                )
            })
        },
    ),
    (
        "a full queue, two takes, one over, and two posts",
        Model {
            room: 1,
            ..Model::of(FULL)
        },
    ),
    (
        "a full queue that is emptied while a post goes past two takes",
        Model {
            room: 1,
            ..Model::of(EMPTIED)
        },
    ),
];

#[test]
fn a_wait_that_is_over_keeps_no_other_waiting()
{
    let taken: Vec<Kinds> = std::thread::scope(|s| {
        let scenes: Vec<_> = PASSED
            .iter()
            .map(|&(name, model)| s.spawn(move || keeps(name, model).kinds))
            .collect();
        let ended = scenes.into_iter().map(std::thread::ScopedJoinHandle::join);
        ended
            .map(|kinds| kinds.expect("the scene keeps the guarantees"))
            .collect()
    });
    let past = [Queue::Notification, Queue::Events, Queue::Send].map(|queue| Do::Past(queue, 0));
    let others = [
        Do::PastInSet(On::Notification, 0),
        Do::Meet(Partner::Server),
        Do::PostFull(0, 0),
        Do::GoOn,
    ];
    for step in past.iter().chain(&others)
    {
        let kind = step.kind();
        assert!(
            taken.iter().any(|kinds| kinds.contains_key(&kind)),
            "no scene takes {step:?}"
        );
    }
}

/// A rule, and a scene that breaks a guarantee without it.
struct Need
{
    rule: Rule,
    broken: Broken,
    model: Model,
}

const fn need(rule: Rule, broken: Broken, scene: Scene) -> Need
{
    let model = Model::of(scene);
    Need {
        rule,
        broken,
        model,
    }
}

/// A scene that breaks when a CPU is taken from a thread another waits for.
const fn preempted(cpu: usize, scene: Scene) -> Need
{
    let mut need = need(Rule::StayOn, Broken::Unbounded, scene);
    need.model.preempts[cpu] = 1;
    need
}

const NEEDS: &[Need] = &[
    need(
        Rule::QueueMember,
        Broken::Missed,
        Scene {
            members: &[On::Notification],
            ..scene(
                &[],
                &[
                    on(0, &[Act::WaitAny { for_ticks: 0 }]),
                    on(1, &[Act::Send(1)]),
                ],
            )
        },
    ),
    need(
        Rule::KeepEntry,
        Broken::Missed,
        Scene {
            members: &[On::Notification],
            ..scene(
                &[],
                &[
                    on(
                        0,
                        &[Act::WaitAny { for_ticks: 0 }, Act::WaitAny { for_ticks: 0 }],
                    ),
                    on(1, &[Act::Send(1)]),
                ],
            )
        },
    ),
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
    // The server answers a call the timer has ended, and is freed before the
    // timer goes to take the caller back from it.
    need(
        Rule::UnbindServer,
        Broken::Freed,
        scene(
            &[0, 1],
            &[
                on(0, &[Act::Receive { for_ticks: 0 }, Act::Reply]),
                on(1, &[Act::Call { for_ticks: 1 }]),
                on(2, &[Act::Kill(0)]),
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
    // A poll leaves nothing at the endpoint that a caller could take in place of
    // its link, so calls that end can be linked behind it without end.
    need(
        Rule::StopAtLater,
        Broken::Unbounded,
        scene(
            &[2],
            &[
                on(0, &[Act::Call { for_ticks: 1 }, Act::Call { for_ticks: 1 }]),
                on(1, &[Act::TryReceive]),
            ],
        ),
    ),
    // The second wait takes the bit of the first send, so the third is linked, and
    // the bit of the second send keeps the first one at work.
    need(
        Rule::StopAtLater,
        Broken::Unbounded,
        scene(
            &[2],
            &[
                on(
                    0,
                    &[Act::Wait { for_ticks: 1 }, WAIT, Act::Wait { for_ticks: 1 }],
                ),
                on(1, &[Act::Send(1)]),
                on(2, &[Act::Send(2)]),
            ],
        ),
    ),
    need(
        Rule::KeepMarks,
        Broken::StaleLink,
        scene(
            &[1],
            &[
                on(0, &[Act::Wait { for_ticks: 1 }, WAIT]),
                on(1, &[Act::Send(1)]),
            ],
        ),
    ),
    Need {
        rule: Rule::FullGoesPast,
        broken: Broken::Missed,
        model: Model {
            room: 1,
            ..Model::of(FULL)
        },
    },
    Need {
        rule: Rule::StartAgain,
        broken: Broken::Missed,
        model: Model {
            room: 1,
            ..Model::of(EMPTIED)
        },
    },
    Need {
        rule: Rule::FinishEvent,
        broken: Broken::Missed,
        model: interrupted(&[], ONE_OVER),
    },
    // A second interrupt finds the notification listed when its CPU has already
    // looked for the last time.
    Need {
        rule: Rule::UnlistInHold,
        broken: Broken::Missed,
        model: Model {
            lines: [1, 1, 0],
            ..Model::of(Scene {
                cpus: 2,
                ..scene(
                    &[1],
                    &[
                        on(0, &[Act::Wait { for_ticks: 1 }]),
                        on(0, &[Act::Wait { for_ticks: 1 }]),
                        on(1, &[WAIT, WAIT]),
                    ],
                )
            })
        },
    },
    // An interrupt comes while its CPU has yet to finish the last one's event.
    Need {
        rule: Rule::FinishOneRound,
        broken: Broken::Unbounded,
        model: TWICE,
    },
    // That CPU is idle, and has finished the first.
    Need {
        rule: Rule::HaltClear,
        broken: Broken::Missed,
        model: TWICE,
    },
    Need {
        rule: Rule::StopClear,
        broken: Broken::Missed,
        model: Model {
            stops: [false, false, true],
            ..interrupted(&[], ONE_OVER)
        },
    },
];

/// Two interrupts of a CPU whose thread waits behind two waits that are over.
const TWICE: Model = Model {
    lines: [0, 2, 0],
    ..Model::of(Scene {
        cpus: 2,
        ..scene(
            &[1],
            &[
                on(0, &[Act::Wait { for_ticks: 1 }]),
                on(0, &[Act::Wait { for_ticks: 1 }]),
                on(1, &[WAIT]),
            ],
        )
    })
};

/// Two waits of which one is over.
const ONE_OVER: Scene = scene(
    &[1],
    &[on(0, &[Act::Wait { for_ticks: 1 }]), on(1, &[WAIT])],
);

/// The second CPU is stopped, whatever it queues, and starts again.
const fn halted(ticks: &'static [usize], threads: &'static [Does]) -> Model
{
    Model {
        stops: [false, true, false],
        ..Model::of(Scene {
            cpus: 2,
            ..scene(ticks, threads)
        })
    }
}

const TIMED: Act = Act::Wait { for_ticks: 1 };

/// A stop of a CPU, by what comes meanwhile.
const STOPS: &[(&str, Model)] = &[
    (
        "a send",
        halted(
            &[0, 1],
            &[on(1, &[TIMED]), on(1, &[WAIT]), on(0, &[Act::Send(1)])],
        ),
    ),
    (
        "the object's end",
        halted(
            &[0, 1],
            &[
                on(1, &[TIMED, Act::TryWait]),
                on(1, &[WAIT]),
                on(0, &[Act::Drop(On::Notification)]),
            ],
        ),
    ),
    (
        "a thread's end",
        halted(
            &[0, 1],
            &[
                on(1, &[TIMED, WAIT]),
                on(1, &[Act::Yield]),
                on(0, &[Act::Kill(0)]),
            ],
        ),
    ),
    (
        "a call",
        halted(
            &[0, 1],
            &[
                on(1, &[Act::Receive { for_ticks: 1 }, Act::Reply]),
                on(1, &[Act::Yield]),
                on(0, &[CALL]),
            ],
        ),
    ),
    (
        "a reply",
        halted(
            &[0, 1],
            &[
                on(1, &[Act::Call { for_ticks: 1 }, WAIT]),
                on(1, &[Act::Yield]),
                on(0, &[RECEIVE, Act::Reply]),
            ],
        ),
    ),
];

/// A CPU stops with threads in its queue and deadlines on its timer
/// (`core/kernel/docs/cpu-stop.md`): those wait until it starts again, and
/// nothing else does.
#[test]
fn a_stopped_cpu_keeps_its_threads_and_no_other_waits_for_it()
{
    std::thread::scope(|s| {
        for &(name, model) in STOPS
        {
            s.spawn(move || {
                assert!(
                    keeps(name, model).kept,
                    "{name}: the CPU stops with nothing of its own"
                );
            });
        }
    });
}

/// Each claimant that finds a thread, and the rule that keeps it from the
/// thread's next wait: a scene in which another event ends the wait it found,
/// and the thread waits again at the same object, and one in which it does at
/// another.
const CLAIMANTS: &[(&str, Rule, [Scene; 2])] = &[
    (
        "a send",
        Rule::ClaimInHold,
        [
            // The second wait takes the bit of the send that comes late.
            scene(
                &[],
                &[
                    on(0, &[WAIT, WAIT, WAIT]),
                    on(1, &[Act::Send(1)]),
                    on(2, &[Act::Upcall(0)]),
                ],
            ),
            scene(
                &[],
                &[
                    on(0, &[WAIT, TAKE]),
                    on(1, &[Act::Send(1)]),
                    on(2, &[Act::Upcall(0)]),
                ],
            ),
        ],
    ),
    (
        "a post",
        Rule::ClaimInHold,
        [
            scene(
                &[],
                &[
                    on(0, &[TAKE, TAKE]),
                    on(1, &[Act::Post(1)]),
                    on(2, &[Act::Upcall(0)]),
                ],
            ),
            scene(
                &[],
                &[
                    on(0, &[TAKE, WAIT]),
                    on(1, &[Act::Post(1)]),
                    on(2, &[Act::Upcall(0)]),
                ],
            ),
        ],
    ),
    // With no lock on its side.
    (
        "a call that takes a receiver from its CPU's slot",
        Rule::AwaitRecord,
        [
            scene(
                &[1],
                &[
                    on(0, &[Act::Receive { for_ticks: 1 }, RECEIVE]),
                    on(1, &[CALL]),
                ],
            ),
            scene(
                &[1],
                &[
                    on(0, &[Act::Receive { for_ticks: 1 }, WAIT]),
                    on(1, &[CALL]),
                ],
            ),
        ],
    ),
    (
        "a reply",
        Rule::AwaitServer,
        [
            scene(
                &[0, 1],
                &[
                    on(0, &[RECEIVE, Act::Reply]),
                    on(1, &[Act::Call { for_ticks: 1 }, CALL]),
                ],
            ),
            scene(
                &[0, 1],
                &[
                    on(0, &[RECEIVE, Act::Reply]),
                    on(1, &[Act::Call { for_ticks: 1 }, WAIT]),
                ],
            ),
        ],
    ),
    (
        "the end of a server",
        Rule::AwaitServer,
        [
            scene(
                &[0, 1],
                &[
                    on(0, &[RECEIVE]),
                    on(1, &[Act::Call { for_ticks: 1 }, CALL]),
                    on(2, &[Act::Kill(0)]),
                ],
            ),
            scene(
                &[0, 1],
                &[
                    on(0, &[RECEIVE]),
                    on(1, &[Act::Call { for_ticks: 1 }, WAIT]),
                    on(2, &[Act::Kill(0)]),
                ],
            ),
        ],
    ),
    (
        "a timer",
        Rule::ClaimInHold,
        [
            scene(
                &[1],
                &[
                    on(0, &[Act::Wait { for_ticks: 1 }, WAIT]),
                    on(1, &[Act::Send(1)]),
                ],
            ),
            scene(
                &[1],
                &[
                    on(0, &[Act::Wait { for_ticks: 1 }, TAKE]),
                    on(1, &[Act::Send(1)]),
                ],
            ),
        ],
    ),
    (
        "an upcall",
        Rule::ClaimInHold,
        [
            scene(
                &[],
                &[
                    on(0, &[WAIT, WAIT]),
                    on(1, &[Act::Send(1)]),
                    on(2, &[Act::Upcall(0)]),
                ],
            ),
            scene(
                &[],
                &[
                    on(0, &[WAIT, TAKE]),
                    on(1, &[Act::Send(1)]),
                    on(2, &[Act::Upcall(0)]),
                ],
            ),
        ],
    ),
    (
        "a kill",
        Rule::ClaimInHold,
        [
            scene(
                &[],
                &[
                    on(0, &[CALL, CALL]),
                    on(1, &[RECEIVE, Act::Reply]),
                    on(2, &[Act::Kill(0)]),
                ],
            ),
            scene(
                &[],
                &[
                    on(0, &[CALL, WAIT]),
                    on(1, &[RECEIVE, Act::Reply]),
                    on(2, &[Act::Kill(0)]),
                ],
            ),
        ],
    ),
    (
        "a change of fault handler",
        Rule::ClaimInHold,
        [
            scene(
                &[],
                &[
                    on(0, &[Act::Only(Only::Fault), Act::Only(Only::Fault)]),
                    on(1, &[RECEIVE, Act::Reply]),
                    on(2, &[Act::Only(Only::Rebind(0))]),
                ],
            ),
            scene(
                &[],
                &[
                    on(0, &[Act::Only(Only::Fault), WAIT]),
                    on(1, &[RECEIVE, Act::Reply]),
                    on(2, &[Act::Only(Only::Rebind(0))]),
                ],
            ),
        ],
    ),
];

/// The word holds no number of the wait: none is needed.
#[test]
fn no_claimant_ends_another_wait_than_the_one_it_found()
{
    std::thread::scope(|s| {
        for &(name, rule, scenes) in CLAIMANTS
        {
            for (scene, at) in scenes.into_iter().zip(["the same object", "another"])
            {
                s.spawn(move || {
                    let model = Model::of(scene);
                    let name = format!("{name}, and a wait at {at}");
                    keeps(&name, model);
                    let without = Model {
                        without: Some(rule),
                        ..model
                    };
                    match without.explore(STATES)
                    {
                        Ok(_) => panic!("{name}: {rule:?} is of no use"),
                        Err((found, way)) =>
                        {
                            assert_eq!(
                                found,
                                Broken::WrongWait,
                                "{name}, without {rule:?}:\n{way}"
                            );
                        }
                    }
                });
            }
        }
    });
}

#[test]
fn a_guarantee_breaks_without_each_rule()
{
    for need in NEEDS
    {
        let model = need.model;
        keeps(&format!("{:?}", need.rule), model);
        let without = Model {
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
