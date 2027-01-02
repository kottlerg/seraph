// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/wait_protocol/scenes.rs

//! The scenes the kernel's wait code is explored in: every source, every way a
//! wait ends, and the deaths of threads and objects beside them. The small ones
//! are explored whole; of the others a fixed number of orders is drawn.

use super::conform::Kinds;
use super::model::{Do, Model};
use super::stand::{Act, Does, On, Scene, Told, run};
use crate::host::Runs;
use Told::{Badge, Bits, Call, Done, Empty, Entry, Gone, Interrupted, NoReceiver, Reply, TimedOut};

const WAIT: Act = Act::Wait { for_ticks: 0 };
const TAKE: Act = Act::Take { for_ticks: 0 };
const ANY: Act = Act::WaitAny { for_ticks: 0 };
const CALL: Act = Act::Call { for_ticks: 0 };
const RECEIVE: Act = Act::Receive { for_ticks: 0 };
const REPLY_RECEIVE: Act = Act::ReplyReceive { for_ticks: 0 };

const WHOLE: Runs = Runs::Every(10_000);
const DRAWN: Runs = Runs::Drawn(300);

/// A scene, and sets of what its threads are told that some run ends in.
pub struct Case
{
    pub name: &'static str,
    pub scene: Scene,
    reached: &'static [&'static [&'static [Told]]],
}

/// The most states the model has in a scene.
const STATES: usize = 600_000;

/// Explore each case, in the model and in the kernel's code, and return the
/// kinds of step each took.
fn explore(cases: &[Case]) -> (Kinds, Kinds)
{
    let mut modelled = Kinds::new();
    let mut taken = Kinds::new();
    for case in cases
    {
        match Model::of(case.scene).explore(STATES)
        {
            Ok(explored) => modelled.extend(explored.kinds),
            Err((broken, way)) => panic!("{}: the model breaks {broken:?}:\n{way}", case.name),
        }
        let (kinds, ends) = run(case.scene);
        taken.extend(kinds);
        for &end in case.reached
        {
            assert!(
                ends.iter()
                    .any(|told| told.iter().map(Vec::as_slice).eq(end.iter().copied())),
                "{}: no run ends in {end:?}, but in {ends:?}",
                case.name
            );
        }
    }
    (modelled, taken)
}

const fn on(on: usize, acts: &'static [Act]) -> Does
{
    Does { on, acts }
}

const NOTIFICATION: &[Case] = &[
    Case {
        name: "send",
        scene: Scene {
            cpus: 2,
            ticks: &[],
            members: &[],
            threads: &[on(0, &[WAIT]), on(1, &[Act::Send(1)])],
            runs: WHOLE,
        },
        reached: &[],
    },
    Case {
        name: "two_sends",
        scene: Scene {
            cpus: 3,
            ticks: &[],
            members: &[],
            threads: &[
                on(0, &[WAIT, WAIT]),
                on(1, &[Act::Send(1)]),
                on(2, &[Act::Send(2)]),
            ],
            runs: WHOLE,
        },
        reached: &[
            &[&[Bits(1), Bits(2)], &[Done], &[Done]],
            &[&[Bits(3)], &[Done], &[Done]],
            &[&[Bits(2), Bits(1)], &[Done], &[Done]],
        ],
    },
    Case {
        name: "send_timeout",
        scene: Scene {
            cpus: 2,
            ticks: &[2],
            members: &[],
            threads: &[on(0, &[Act::Wait { for_ticks: 1 }]), on(1, &[Act::Send(1)])],
            runs: WHOLE,
        },
        reached: &[&[&[TimedOut], &[Done]], &[&[Bits(1)], &[Done]]],
    },
];

const EVENT_QUEUE: &[Case] = &[
    Case {
        name: "queue",
        scene: Scene {
            cpus: 2,
            ticks: &[2],
            members: &[],
            threads: &[
                on(0, &[Act::Take { for_ticks: 1 }, TAKE]),
                on(1, &[Act::Post(1), Act::Post(2)]),
            ],
            runs: WHOLE,
        },
        reached: &[
            &[&[TimedOut, Entry(1)], &[Done, Done]],
            &[&[Entry(1), Entry(2)], &[Done, Done]],
        ],
    },
    Case {
        name: "two_waiters",
        scene: Scene {
            cpus: 3,
            ticks: &[],
            members: &[],
            threads: &[
                on(0, &[TAKE]),
                on(1, &[TAKE]),
                on(2, &[Act::Post(1), Act::Post(2)]),
            ],
            runs: DRAWN,
        },
        reached: &[],
    },
    Case {
        // The first post leaves its entry and goes past the take that is over; the
        // second then finds an entry there and a thread that waits behind.
        name: "two_posts_past",
        scene: Scene {
            cpus: 3,
            ticks: &[2],
            members: &[],
            threads: &[
                on(0, &[Act::Take { for_ticks: 1 }]),
                on(0, &[TAKE]),
                on(1, &[Act::Post(1)]),
                on(2, &[Act::Post(2)]),
            ],
            runs: Runs::Drawn(2000),
        },
        reached: &[
            &[&[TimedOut], &[Entry(1)], &[Done], &[Done]],
            &[&[TimedOut], &[Entry(2)], &[Done], &[Done]],
        ],
    },
];

const WAIT_SET: &[Case] = &[
    Case {
        name: "set",
        scene: Scene {
            cpus: 2,
            ticks: &[],
            members: &[On::Notification, On::EventQueue],
            threads: &[on(0, &[ANY, ANY]), on(1, &[Act::Send(1), Act::Post(2)])],
            runs: WHOLE,
        },
        reached: &[&[&[Badge(0), Badge(1)], &[Done, Done]]],
    },
    Case {
        name: "set_timeout",
        scene: Scene {
            cpus: 2,
            ticks: &[2],
            members: &[On::Notification],
            threads: &[
                on(0, &[Act::WaitAny { for_ticks: 1 }, ANY]),
                on(1, &[Act::Send(1), Act::Send(2)]),
            ],
            // A timeout finds the lock of the set busy in few orders.
            runs: Runs::Drawn(2000),
        },
        reached: &[&[&[TimedOut, Badge(0)], &[Done, Done]]],
    },
    Case {
        // Another thread takes the bits before the send looks for a waiter.
        name: "set_taken",
        scene: Scene {
            cpus: 3,
            ticks: &[],
            members: &[On::Notification],
            threads: &[
                on(0, &[ANY]),
                on(1, &[Act::TryWait]),
                on(2, &[Act::Send(1)]),
            ],
            runs: WHOLE,
        },
        reached: &[
            &[&[], &[Bits(1)], &[Done]],
            &[&[Badge(0)], &[Empty], &[Done]],
        ],
    },
    Case {
        // A call whose wait is over is still linked at the endpoint, which the set
        // then finds ready.
        name: "set_call_over",
        scene: Scene {
            cpus: 2,
            ticks: &[0, 2],
            members: &[On::Endpoint],
            threads: &[
                on(0, &[ANY, Act::TryReceive]),
                on(1, &[Act::Call { for_ticks: 1 }]),
            ],
            runs: Runs::Drawn(2000),
        },
        reached: &[
            &[&[Badge(0), Empty], &[TimedOut]],
            &[&[Badge(0), Call(512)], &[TimedOut]],
        ],
    },
    Case {
        name: "set_call",
        scene: Scene {
            cpus: 2,
            ticks: &[],
            members: &[On::Endpoint],
            threads: &[on(0, &[ANY, Act::TryReceive, Act::Reply]), on(1, &[CALL])],
            runs: DRAWN,
        },
        reached: &[],
    },
    Case {
        // The caller's CPU switches straight to the thread its call woke at the set.
        name: "set_call_same_cpu",
        scene: Scene {
            cpus: 1,
            ticks: &[],
            members: &[On::Endpoint],
            threads: &[on(0, &[ANY, Act::TryReceive, Act::Reply]), on(0, &[CALL])],
            runs: WHOLE,
        },
        reached: &[&[&[Badge(0), Call(512), Done], &[Reply(512)]]],
    },
    Case {
        // The thread at the set is killed while the call owes it the wake, which the
        // call makes only once its own wait is committed.
        name: "set_call_kill",
        scene: Scene {
            cpus: 2,
            ticks: &[],
            members: &[On::Endpoint],
            threads: &[on(0, &[ANY]), on(0, &[CALL]), on(1, &[Act::Kill(0)])],
            runs: DRAWN,
        },
        reached: &[&[&[], &[], &[Done]], &[&[Badge(0)], &[], &[Done]]],
    },
    Case {
        // The wait at the set is over while the call has the CPU of its thread,
        // so the call tells the set in several holds, and a server comes in one.
        name: "set_call_past",
        scene: Scene {
            cpus: 2,
            ticks: &[2],
            members: &[On::Endpoint],
            threads: &[
                on(0, &[Act::WaitAny { for_ticks: 1 }]),
                on(0, &[CALL]),
                on(1, &[RECEIVE, Act::Reply]),
            ],
            runs: Runs::Drawn(2000),
        },
        reached: &[
            &[&[TimedOut], &[Reply(512)], &[Call(512), Done]],
            &[&[Badge(0)], &[Reply(512)], &[Call(512), Done]],
        ],
    },
    Case {
        // The same for a call that goes past a receive that is over.
        name: "call_past",
        scene: Scene {
            cpus: 2,
            ticks: &[2],
            members: &[],
            threads: &[
                on(0, &[Act::Receive { for_ticks: 1 }]),
                on(0, &[Act::Call { for_ticks: 1 }]),
                on(1, &[RECEIVE, Act::Reply]),
            ],
            runs: Runs::Drawn(2000),
        },
        reached: &[
            &[&[TimedOut], &[Reply(512)], &[Call(512), Done]],
            &[&[TimedOut], &[TimedOut], &[]],
        ],
    },
];

const SLEEP: &[Case] = &[Case {
    name: "sleep_upcall",
    scene: Scene {
        cpus: 2,
        ticks: &[2],
        members: &[],
        threads: &[
            on(0, &[Act::Sleep { for_ticks: 1 }]),
            on(1, &[Act::Upcall(0)]),
        ],
        runs: WHOLE,
    },
    reached: &[&[&[Done], &[Empty]], &[&[Interrupted], &[Done]]],
}];

const CALLS: &[Case] = &[
    Case {
        name: "call",
        scene: Scene {
            cpus: 2,
            ticks: &[],
            members: &[],
            threads: &[on(0, &[RECEIVE, Act::Reply]), on(1, &[CALL])],
            runs: WHOLE,
        },
        reached: &[],
    },
    Case {
        name: "same_cpu",
        scene: Scene {
            cpus: 1,
            ticks: &[],
            members: &[],
            threads: &[on(0, &[RECEIVE, Act::Reply]), on(0, &[CALL])],
            runs: WHOLE,
        },
        reached: &[],
    },
    Case {
        name: "reply_recv",
        scene: Scene {
            cpus: 2,
            ticks: &[],
            members: &[],
            threads: &[
                on(0, &[RECEIVE, REPLY_RECEIVE, Act::Reply]),
                on(1, &[CALL, CALL]),
            ],
            runs: WHOLE,
        },
        reached: &[],
    },
    Case {
        name: "reply_recv3",
        scene: Scene {
            cpus: 3,
            ticks: &[],
            members: &[],
            threads: &[
                on(0, &[RECEIVE, REPLY_RECEIVE, Act::Reply]),
                on(1, &[CALL]),
                on(2, &[CALL]),
            ],
            runs: DRAWN,
        },
        reached: &[],
    },
    Case {
        name: "three_on_two",
        scene: Scene {
            cpus: 2,
            ticks: &[],
            members: &[],
            threads: &[
                on(0, &[RECEIVE, REPLY_RECEIVE, Act::Reply]),
                on(0, &[CALL]),
                on(1, &[CALL]),
            ],
            runs: DRAWN,
        },
        reached: &[],
    },
    Case {
        name: "two_servers",
        scene: Scene {
            cpus: 3,
            ticks: &[],
            members: &[],
            threads: &[
                on(0, &[RECEIVE, Act::Reply]),
                on(1, &[RECEIVE, Act::Reply]),
                on(2, &[CALL, CALL]),
            ],
            runs: DRAWN,
        },
        reached: &[&[
            &[Call(768), Done],
            &[Call(769), Done],
            &[Reply(768), Reply(769)],
        ]],
    },
];

const TIMED_CALLS: &[Case] = &[
    Case {
        name: "call_timeout",
        scene: Scene {
            cpus: 2,
            ticks: &[0, 2],
            members: &[],
            threads: &[
                on(0, &[RECEIVE, Act::Reply]),
                on(1, &[Act::Call { for_ticks: 1 }]),
            ],
            runs: DRAWN,
        },
        reached: &[
            &[&[Call(512), Done], &[Reply(512)]],
            &[&[], &[TimedOut]],
            &[&[Call(512), Empty], &[TimedOut]],
        ],
    },
    Case {
        name: "timed_both",
        scene: Scene {
            cpus: 2,
            ticks: &[2, 2],
            members: &[],
            threads: &[
                on(0, &[RECEIVE, Act::Reply]),
                on(1, &[Act::Call { for_ticks: 1 }, Act::Call { for_ticks: 1 }]),
            ],
            runs: DRAWN,
        },
        reached: &[
            &[&[Call(513), Done], &[TimedOut, Reply(513)]],
            &[&[Call(512), Done], &[Reply(512), TimedOut]],
            &[&[Call(513), Empty], &[TimedOut, TimedOut]],
        ],
    },
    Case {
        name: "late_timeout",
        scene: Scene {
            cpus: 2,
            ticks: &[0, 2],
            members: &[],
            threads: &[
                on(0, &[RECEIVE, REPLY_RECEIVE]),
                on(1, &[Act::Call { for_ticks: 1 }, CALL]),
            ],
            // The timeout of a call answered and followed by another is late.
            runs: Runs::Drawn(2000),
        },
        reached: &[&[&[Call(512), Call(513)], &[Reply(512)]]],
    },
    Case {
        name: "recv_timeout",
        scene: Scene {
            cpus: 2,
            ticks: &[2],
            members: &[],
            threads: &[
                on(0, &[Act::Receive { for_ticks: 1 }, Act::Reply]),
                on(1, &[CALL]),
            ],
            runs: DRAWN,
        },
        reached: &[
            &[&[TimedOut, Empty], &[]],
            &[&[Call(512), Done], &[Reply(512)]],
        ],
    },
];

const UPCALLS: &[Case] = &[
    Case {
        name: "upcall_send",
        scene: Scene {
            cpus: 3,
            ticks: &[],
            members: &[],
            threads: &[
                on(0, &[WAIT]),
                on(1, &[Act::Send(1)]),
                on(2, &[Act::Upcall(0)]),
            ],
            runs: WHOLE,
        },
        reached: &[
            &[&[Bits(1)], &[Done], &[Done]],
            &[&[Interrupted], &[Done], &[Done]],
        ],
    },
    Case {
        name: "upcall_call",
        scene: Scene {
            cpus: 3,
            ticks: &[],
            members: &[],
            threads: &[
                on(0, &[RECEIVE, Act::Reply]),
                on(1, &[CALL]),
                on(2, &[Act::Upcall(1)]),
            ],
            runs: DRAWN,
        },
        reached: &[],
    },
    Case {
        name: "upcall_server",
        scene: Scene {
            cpus: 3,
            ticks: &[],
            members: &[],
            threads: &[
                on(0, &[RECEIVE, RECEIVE, Act::Reply]),
                on(1, &[CALL]),
                on(2, &[Act::Upcall(0)]),
            ],
            runs: DRAWN,
        },
        reached: &[
            &[&[Interrupted, Call(512), Done], &[Reply(512)], &[Done]],
            &[&[Call(512), Interrupted, Empty], &[Interrupted], &[Done]],
        ],
    },
    Case {
        name: "timed_upcall",
        scene: Scene {
            cpus: 3,
            ticks: &[0, 2],
            members: &[],
            threads: &[
                on(0, &[RECEIVE, Act::Reply]),
                on(1, &[Act::Call { for_ticks: 1 }]),
                on(2, &[Act::Upcall(1)]),
            ],
            runs: DRAWN,
        },
        reached: &[],
    },
];

const THREAD_DEATHS: &[Case] = &[
    // The caller claims the server in its own CPU's slot, without the endpoint's
    // lock, so nothing but the server's pin orders its bind before the kill.
    Case {
        name: "kill_local_server",
        scene: Scene {
            cpus: 2,
            ticks: &[],
            members: &[],
            threads: &[on(0, &[RECEIVE]), on(0, &[CALL]), on(1, &[Act::Kill(0)])],
            runs: DRAWN,
        },
        reached: &[
            &[&[], &[Interrupted], &[Done]],
            &[&[Call(512)], &[Interrupted], &[Done]],
        ],
    },
    Case {
        name: "kill_waiter",
        scene: Scene {
            cpus: 3,
            ticks: &[],
            members: &[],
            threads: &[
                on(0, &[WAIT]),
                on(1, &[Act::Kill(0)]),
                on(2, &[Act::Send(1)]),
            ],
            runs: DRAWN,
        },
        reached: &[],
    },
    Case {
        name: "kill_server",
        scene: Scene {
            cpus: 3,
            ticks: &[],
            members: &[],
            threads: &[
                on(0, &[RECEIVE, Act::Reply]),
                on(1, &[CALL]),
                on(2, &[Act::Kill(0)]),
            ],
            runs: DRAWN,
        },
        reached: &[
            &[&[], &[], &[Done]],
            &[&[Call(512)], &[Interrupted], &[Done]],
            &[&[Call(512), Done], &[Reply(512)], &[Done]],
        ],
    },
    Case {
        name: "kill_caller",
        scene: Scene {
            cpus: 3,
            ticks: &[],
            members: &[],
            threads: &[
                on(0, &[RECEIVE, Act::Reply]),
                on(1, &[CALL]),
                on(2, &[Act::Kill(1)]),
            ],
            runs: DRAWN,
        },
        reached: &[
            &[&[Call(512), Empty], &[], &[Done]],
            &[&[], &[], &[Done]],
            &[&[Call(512), Done], &[Reply(512)], &[Done]],
        ],
    },
    Case {
        name: "kill_timed",
        scene: Scene {
            cpus: 3,
            ticks: &[2],
            members: &[],
            threads: &[
                on(0, &[Act::Wait { for_ticks: 1 }]),
                on(1, &[Act::Kill(0)]),
                on(2, &[Act::Send(1)]),
            ],
            runs: DRAWN,
        },
        reached: &[
            &[&[], &[Done], &[Done]],
            &[&[Bits(1)], &[Done], &[Done]],
            &[&[TimedOut], &[Done], &[Done]],
        ],
    },
    Case {
        name: "kill_both",
        scene: Scene {
            cpus: 3,
            ticks: &[0, 2],
            members: &[],
            threads: &[
                on(0, &[RECEIVE, Act::Reply]),
                on(1, &[Act::Call { for_ticks: 1 }]),
                on(2, &[Act::Kill(1), Act::Kill(0)]),
            ],
            runs: DRAWN,
        },
        reached: &[
            &[&[Call(512), Empty], &[], &[Done, Done]],
            &[&[], &[TimedOut], &[Done, Done]],
        ],
    },
];

const OBJECT_DEATHS: &[Case] = &[
    Case {
        name: "drop",
        scene: Scene {
            cpus: 3,
            ticks: &[],
            members: &[],
            threads: &[
                on(0, &[WAIT]),
                on(1, &[Act::Drop(On::Notification)]),
                on(2, &[Act::Send(1)]),
            ],
            runs: WHOLE,
        },
        reached: &[
            &[&[Interrupted], &[Done], &[Gone]],
            &[&[Bits(1)], &[Done], &[Done]],
            &[&[Gone], &[Done], &[Gone]],
        ],
    },
    Case {
        // Two ends from outside wait for the lock of the object that goes.
        name: "drop_cancel",
        scene: Scene {
            cpus: 3,
            ticks: &[2],
            members: &[],
            threads: &[
                on(0, &[Act::Wait { for_ticks: 1 }, WAIT]),
                on(1, &[Act::Upcall(0)]),
                on(2, &[Act::Drop(On::Notification)]),
            ],
            runs: DRAWN,
        },
        reached: &[
            &[&[TimedOut, Interrupted], &[Done], &[Done]],
            &[&[Interrupted, Gone], &[Done], &[Done]],
        ],
    },
    Case {
        name: "queue_drop",
        scene: Scene {
            cpus: 3,
            ticks: &[],
            members: &[],
            threads: &[
                on(0, &[TAKE]),
                on(1, &[Act::Drop(On::EventQueue)]),
                on(2, &[Act::Post(1)]),
            ],
            runs: DRAWN,
        },
        reached: &[
            &[&[Interrupted], &[Done], &[Gone]],
            &[&[Entry(1)], &[Done], &[Done]],
        ],
    },
    Case {
        name: "set_drop",
        scene: Scene {
            cpus: 3,
            ticks: &[],
            members: &[On::Notification, On::EventQueue],
            threads: &[
                on(0, &[ANY]),
                on(1, &[Act::Drop(On::WaitSet)]),
                on(2, &[Act::Send(1)]),
            ],
            runs: DRAWN,
        },
        reached: &[
            &[&[Badge(0)], &[Done], &[Done]],
            &[&[Interrupted], &[Done], &[Done]],
        ],
    },
    Case {
        name: "member_drop",
        scene: Scene {
            cpus: 3,
            ticks: &[],
            members: &[On::Notification, On::EventQueue],
            threads: &[
                on(0, &[ANY]),
                on(1, &[Act::Drop(On::Notification)]),
                on(2, &[Act::Post(1)]),
            ],
            runs: DRAWN,
        },
        reached: &[],
    },
    Case {
        name: "drop_endpoint",
        scene: Scene {
            cpus: 3,
            ticks: &[],
            members: &[],
            threads: &[
                on(0, &[RECEIVE]),
                on(1, &[Act::Drop(On::Endpoint)]),
                on(2, &[CALL]),
            ],
            runs: DRAWN,
        },
        reached: &[
            &[&[NoReceiver], &[Done], &[NoReceiver]],
            &[&[Call(768)], &[Done], &[]],
        ],
    },
    Case {
        // The receive goes past a call that is over, and the endpoint has no receiver
        // left at its next hold. Few runs get there: about one in 4000.
        name: "drop_endpoint_past",
        scene: Scene {
            cpus: 2,
            ticks: &[2],
            members: &[],
            threads: &[
                on(0, &[Act::Call { for_ticks: 1 }]),
                on(0, &[Act::Call { for_ticks: 2 }]),
                on(0, &[RECEIVE]),
                on(1, &[Act::Drop(On::Endpoint)]),
            ],
            runs: Runs::Drawn(6000),
        },
        reached: &[&[&[TimedOut], &[TimedOut], &[NoReceiver], &[Done]]],
    },
];

/// Every table of cases.
pub const TABLES: [&[Case]; 9] = [
    NOTIFICATION,
    EVENT_QUEUE,
    WAIT_SET,
    SLEEP,
    CALLS,
    TIMED_CALLS,
    UPCALLS,
    THREAD_DEATHS,
    OBJECT_DEATHS,
];

/// A call that finds no receiver parked, and ends the wait of a thread at the
/// endpoint's wait set, switches its CPU to that thread, as a call to a parked
/// receiver does.
#[test]
fn a_call_hands_its_cpu_to_the_thread_at_the_set()
{
    let case = WAIT_SET
        .iter()
        .find(|case| case.name == "set_call_same_cpu")
        .expect("the scene is in the table");
    let (taken, _) = run(case.scene);
    assert!(
        taken.contains_key(&Do::Finish(0).kind()),
        "no run took the switch, but only {:?}",
        taken.values()
    );
}

#[test]
fn the_kernel_follows_the_model()
{
    let mut modelled = Kinds::new();
    let mut taken = Kinds::new();
    std::thread::scope(|s| {
        for table in TABLES.map(|cases| s.spawn(|| explore(cases)))
        {
            let (of_model, of_kernel) = table.join().expect("the scenes hold");
            modelled.extend(of_model);
            taken.extend(of_kernel);
        }
    });
    modelled.retain(|kind, _| !taken.contains_key(kind));
    let untaken: Vec<_> = modelled.values().collect();
    assert!(untaken.is_empty(), "no run took a step like {untaken:?}");
}
