// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/kernel/src/sched/fair_model/tests.rs

//! The model and the kernel's steps in lockstep, the guarantees over them, and
//! the rules that break them.

use std::collections::HashSet;

use super::twin::{Kernel, State};
use super::{Amid, Event, Meanwhile, Model, PRESENT, Place, Rule};
use crate::sched::RT_PRIORITY_MIN;

/// The threads of a machine: each one's level and pin.
type Threads = &'static [(u8, Option<usize>)];

/// The model, and beside it the kernel's steps when its rule is the present
/// one, which the kernel keeps.
struct Pair
{
    model: Model,
    kernel: Option<Kernel>,
    events: Vec<Event>,
}

impl Pair
{
    fn new(cpus: usize, threads: Threads) -> Self
    {
        Self::under(PRESENT, cpus, threads)
    }

    /// The model under `rule`, which the kernel follows only at the present
    /// one.
    fn under(rule: Rule, cpus: usize, threads: Threads) -> Self
    {
        Self {
            model: Model::new(rule, cpus, threads),
            kernel: (rule == PRESENT).then(|| Kernel::new(cpus, threads)),
            events: Vec::new(),
        }
    }

    /// Apply `e` to both, and compare them.
    fn apply(&mut self, e: Event)
    {
        assert!(self.model.enabled(e), "{e:?} after {:?}", self.events);
        self.events.push(e);
        let Some(kernel) = &mut self.kernel
        else
        {
            self.model.apply(e, &mut |_| 0);
            return;
        };
        kernel.apply(e);
        let mut placed = std::mem::take(&mut kernel.placed);
        self.model.apply(e, &mut |t| {
            placed
                .pop_front()
                .unwrap_or_else(|| panic!("the kernel woke no thread {t} at a tail"))
        });
        let (model, kernel) = (State::of(&self.model), kernel.state());
        assert!(
            model == kernel,
            "the model and the kernel part at the last of {:?}:\n{}",
            self.events,
            model.parts_from(&kernel)
        );
        assert_eq!(self.model.broken, None, "after {:?}", self.events);
    }

    fn apply_all(&mut self, events: &[Event])
    {
        for &e in events
        {
            self.apply(e);
        }
    }
}

/// Every event of a machine of `cpus` CPUs and `threads` threads that is
/// enabled now, the levels a change names being `levels`. A CPU that owes its
/// return to user mode takes no further tick before it.
fn events(m: &Model, levels: &[u8]) -> Vec<Event>
{
    let (cpus, threads) = (m.cpus.len(), m.threads.len());
    let mut all = Vec::new();
    for cpu in 0..cpus
    {
        all.extend([
            Event::Tick(cpu),
            Event::KernelTick(cpu),
            Event::Return(cpu),
            Event::Dispatch(cpu),
            Event::Deferred(cpu, Meanwhile::Nothing),
            Event::Block(cpu),
            Event::Yield(cpu),
            Event::Receive(cpu),
            Event::TryReceive(cpu),
            Event::Reply(cpu),
            Event::ReplyReceive(cpu),
        ]);
        all.extend((0..threads).flat_map(|t| {
            [
                Event::Call(cpu, t),
                Event::CallUnsaved(cpu, t),
                Event::CallAtSet(cpu, t),
            ]
        }));
        all.extend((0..cpus).map(|to| Event::Pull(cpu, to)));
        all.extend((0..cpus).map(|on| Event::Deferred(cpu, Meanwhile::Reply(on))));
        all.extend(
            levels
                .iter()
                .map(|&l| Event::Deferred(cpu, Meanwhile::Level(l))),
        );
    }
    for t in 0..threads
    {
        all.extend((0..cpus).map(|cpu| Event::Wake(t, cpu)));
        all.extend(
            [Amid::Nothing, Amid::Tick, Amid::Reply, Amid::Exit].map(|a| Event::Cancel(t, a)),
        );
        all.extend(levels.iter().map(|&l| Event::Level(t, l)));
        all.push(Event::Exit(t));
    }
    all.retain(|&e| {
        let owes = ticks(m, e).is_some_and(|cpu| {
            let c = &m.cpus[cpu];
            c.displaced || c.owes
        });
        m.enabled(e) && !owes
    });
    all
}

/// A fixed-seed generator (xorshift64*).
struct Draws(u64);

impl Draws
{
    fn below(&mut self, n: usize) -> usize
    {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        let draw = self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33;
        usize::try_from(draw).expect("31 bits") % n
    }
}

const RT: u8 = RT_PRIORITY_MIN + 2;

/// How often a random run draws an event of `e`'s kind, against 1 for a rare
/// one: calls and ticks often, so that queues fill and turns run out.
fn weight(e: Event) -> usize
{
    match e
    {
        Event::Dispatch(_) => 40,
        Event::Tick(_) | Event::Call(..) => 24,
        Event::ReplyReceive(_) | Event::Receive(_) => 16,
        Event::Wake(..) => 12,
        Event::Reply(_)
        | Event::TryReceive(_)
        | Event::KernelTick(_)
        | Event::Return(_)
        | Event::CallAtSet(..)
        | Event::Pull(..) => 6,
        Event::Cancel(..)
        | Event::Yield(_)
        | Event::Block(_)
        | Event::Deferred(..)
        | Event::CallUnsaved(..) => 3,
        Event::Level(..) | Event::Exit(_) => 1,
    }
}

/// The CPU that takes a tick in `e`.
fn ticks(m: &Model, e: Event) -> Option<usize>
{
    if let Event::Tick(cpu) | Event::KernelTick(cpu) = e
    {
        return Some(cpu);
    }
    if let Event::Cancel(caller, Amid::Tick) = e
        && let Place::Called(server) = m.threads[caller].place
    {
        return m.threads[server].place.runs_on();
    }
    None
}

/// An event drawn by the weight of its kind, then evenly among its kind's.
/// No thread exits once 4 are left, and only the first `services` threads
/// receive, are called, and call none.
fn draw(m: &Model, draws: &mut Draws, services: usize) -> Option<Event>
{
    let live = m.threads.iter().filter(|t| t.place != Place::Gone).count();
    let serves = |cpu: usize| m.cpus[cpu].runs.is_some_and(|t| t < services);
    let mut all = events(m, &[1, 4, RT]);
    all.retain(|e| {
        if let Event::Call(cpu, server)
        | Event::CallUnsaved(cpu, server)
        | Event::CallAtSet(cpu, server) = *e
        {
            return server < services && (services == m.threads.len() || !serves(cpu));
        }
        if let Event::Receive(cpu) | Event::TryReceive(cpu) = *e
        {
            return serves(cpu);
        }
        live > 4 || !matches!(e, Event::Exit(_) | Event::Cancel(_, Amid::Exit))
    });
    let kinds: Vec<_> = all.iter().map(std::mem::discriminant).collect();
    let share = |e: &Event| {
        let kind = std::mem::discriminant(e);
        weight(*e) * 5040 / kinds.iter().filter(|&&k| k == kind).count()
    };
    let total: usize = all.iter().map(share).sum();
    let mut at = draws.below(total.max(1));
    all.iter().copied().find(|e| {
        let w = share(e);
        let hit = at < w;
        at = at.wrapping_sub(w);
        hit
    })
}

/// Unpinned and pinned fair threads and an RT thread, with short slices, so
/// that turns run out within few events.
const SMALL: Threads = &[
    (2, None),
    (3, None),
    (2, None),
    (3, Some(1)),
    (1, None),
    (4, Some(0)),
    (RT, None),
];

/// Random runs of `threads`, the first `services` of them servers ([`draw`]),
/// on `cpus` CPUs: `runs` of 1500 events. Returns the due turns they took.
fn random_runs(cpus: usize, threads: Threads, services: usize, runs: u64) -> u64
{
    let mut due_turns = 0;
    let mut seen = HashSet::new();
    for seed in 1..=runs
    {
        let mut draws = Draws(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let mut pair = Pair::new(cpus, threads);
        for _ in 0..1500
        {
            let Some(e) = draw(&pair.model, &mut draws, services)
            else
            {
                break;
            };
            seen.insert(std::mem::discriminant(&e));
            pair.apply(e);
        }
        due_turns += pair.model.due_turns.iter().sum::<u64>();
    }
    // Every kind of event is drawn, a pull only where a second CPU is.
    assert_eq!(
        seen.len(),
        if cpus > 1 { 19 } else { 18 },
        "event kinds drawn"
    );
    due_turns
}

// Defect caught: a change to a step of the kernel (a link, a turn, a requeue, a
// selection) or to the rule that the other side does not make; and an event
// sequence under which the rule breaks a guarantee.
#[test]
fn the_kernel_follows_the_model_through_random_runs()
{
    random_runs(2, SMALL, SMALL.len(), 60);
}

// Defect caught: as above, where two servers answer every call, so that passes
// follow each other past threads that wait at the tail.
#[test]
fn the_kernel_follows_the_model_through_random_service_loads()
{
    assert!(random_runs(2, SMALL, 2, 60) > 50, "due turns taken");
}

/// Two servers, three callers and three threads that only compute, most of
/// them on the first of two CPUs.
const LOADED: Threads = &[
    (3, None),
    (2, Some(0)),
    (2, Some(0)),
    (3, Some(0)),
    (2, Some(1)),
    (2, Some(0)),
    (3, Some(0)),
    (1, None),
];

// Defect caught: as above, where the passes of a busy service hold threads at
// the tail past a turn of the queue.
#[test]
fn the_kernel_follows_the_model_through_random_runs_of_a_loaded_cpu()
{
    assert!(random_runs(2, LOADED, 2, 60) > 50, "due turns taken");
}

/// Two servers, the second beside its callers and two threads that compute, all
/// on long slices.
const CHAINED: Threads = &[
    (2, Some(0)),
    (2, Some(1)),
    (6, Some(1)),
    (6, Some(1)),
    (10, Some(1)),
    (10, Some(1)),
    (4, None),
];

// Defect caught: as above, where replies pass callers home over threads that
// compute, so that threads that gave way wait in the segment among the passes.
#[test]
fn the_kernel_follows_the_model_through_random_runs_of_passes_home()
{
    assert!(random_runs(2, CHAINED, 2, 60) > 50, "due turns taken");
}

/// Unpinned and pinned fair threads and an RT thread, with slices from the
/// shortest to the longest.
const WIDE: Threads = &[
    (2, None),
    (9, None),
    (20, None),
    (3, Some(1)),
    (1, None),
    (4, Some(0)),
    (12, None),
    (6, None),
    (RT, None),
];

// Defect caught: as for the first random runs, where quanta of every length
// meet, so that a thread that leaves the queue, or a level that changes, takes
// a long turn out of what a wait was given.
#[test]
fn the_kernel_follows_the_model_through_random_runs_on_every_quantum()
{
    random_runs(2, WIDE, WIDE.len(), 40);
    random_runs(2, WIDE, 2, 40);
}

/// Two servers and a short caller of the first beside it, callers on the
/// second CPU that refill both, and threads that compute on long slices.
const FED: Threads = &[
    (1, Some(0)),
    (2, Some(0)),
    (2, Some(1)),
    (3, Some(1)),
    (10, Some(0)),
    (10, Some(0)),
    (20, None),
    (15, None),
    (5, Some(0)),
    (RT, None),
];

// Defect caught (#2610): as above, where calls from another CPU keep a server
// on turns that are not its own while the callers it answered wait beside it.
#[test]
fn the_kernel_follows_the_model_through_random_runs_of_refilled_servers()
{
    assert!(random_runs(2, FED, 2, 40) > 50, "due turns taken");
}

// Defect caught: a thread taken from the tail and handed back before it ran kept
// a due point later than that of the thread a reply linked behind it meanwhile,
// on one side alone. The tail is due with its least due point.
#[test]
fn a_thread_handed_back_to_the_tail_is_due_with_the_thread_behind_it()
{
    let threads = &[(3, Some(0)), (2, Some(1)), (2, Some(1)), (10, Some(1))];
    let mut run = Pair::new(2, threads);
    run.apply_all(&[Event::Wake(0, 0), Event::Dispatch(0), Event::Receive(0)]);
    // The caller's turn runs out in the server, so its reply sends it to a tail.
    run.apply_all(&[Event::Wake(1, 1), Event::Dispatch(1), Event::Call(1, 0)]);
    run.apply_all(&[Event::Dispatch(0), Event::Tick(0), Event::Tick(0)]);
    // One thread waits, given the quantum of another that then exits.
    run.apply_all(&[Event::Wake(3, 1), Event::Wake(2, 1), Event::Exit(3)]);
    assert_eq!(run.model.cpus[1].tail, [(2, 10)]);
    run.apply(Event::Deferred(1, Meanwhile::Reply(0)));
    assert_eq!(run.model.cpus[1].tail, [(2, 2), (1, 2)]);
}

// Defect caught: a thread whose level changes between its claim and its
// hand-back, which returned as a pass when raised, or first at the tail with a
// due point its new quantum does not count.
#[test]
fn a_thread_handed_back_at_another_level_goes_to_the_tail()
{
    let threads = &[(4, None), (2, None)];
    for (to, rt) in [(9, false), (1, false), (RT, true)]
    {
        let mut run = Pair::new(1, threads);
        run.apply_all(&[Event::Wake(0, 0), Event::Wake(1, 0)]);
        run.apply(Event::Deferred(0, Meanwhile::Level(to)));
        run.apply(Event::Dispatch(0));
        assert_eq!(run.model.cpus[0].runs, Some(usize::from(!rt)), "level {to}");
    }
}

// Defect caught: a selection of the thread that already runs that keeps its owed
// slice and its displacement request, which its next return to user mode pays
// again, at the tail behind threads linked since.
#[test]
fn a_thread_selected_again_owes_nothing_for_what_its_requeue_paid()
{
    let mut run = Pair::new(1, &[(2, None), (2, None), (2, None)]);
    run.apply_all(&[Event::Wake(0, 0), Event::Dispatch(0), Event::Wake(1, 0)]);
    run.apply_all(&[Event::KernelTick(0), Event::KernelTick(0)]);
    assert!(run.model.cpus[0].owes);
    run.apply_all(&[Event::Exit(1), Event::Yield(0)]);
    assert_eq!(run.model.cpus[0].runs, Some(0));
    run.apply_all(&[Event::Wake(2, 0), Event::Return(0)]);
    assert_eq!(run.model.cpus[0].runs, Some(0), "it runs its new slice");
}

// Defect caught: a pull to a CPU that runs nothing but has threads queued taken
// for one to a CPU with no work, which reads the passes the kernel leaves there.
#[test]
fn a_cpu_with_a_thread_queued_pulls_no_pass()
{
    let threads = &[(2, None), (2, None), (2, None), (2, Some(1))];
    let mut run = Pair::new(2, threads);
    run.apply_all(&[Event::Wake(0, 0), Event::Dispatch(0), Event::Receive(0)]);
    // A caller waits for the server, which replies and runs on: the caller is
    // the one unpinned thread of the first CPU, in its segment.
    run.apply_all(&[Event::Wake(1, 0), Event::Dispatch(0), Event::Call(0, 0)]);
    run.apply(Event::Reply(0));
    assert_eq!(run.model.cpus[0].passes, [1]);
    assert!(run.model.enabled(Event::Pull(0, 1)));
    run.apply(Event::Wake(3, 1));
    assert!(!run.model.enabled(Event::Pull(0, 1)));
}

/// A server and a caller on a long slice, on one CPU.
const LENT: Threads = &[(2, Some(0)), (20, Some(0))];

// Defect caught: a caller lowered, or raised into the RT class, while its turn
// is lent, which runs that turn on past its new level's quantum.
#[test]
fn a_caller_whose_level_changes_as_it_waits_gets_its_turn_back_cut()
{
    for (to, left) in [(3, 3), (RT, 0)]
    {
        let mut run = Pair::new(1, LENT);
        run.apply_all(&[Event::Wake(0, 0), Event::Dispatch(0), Event::Receive(0)]);
        run.apply_all(&[Event::Wake(1, 0), Event::Dispatch(0), Event::Call(0, 0)]);
        run.apply_all(&[Event::Tick(0), Event::Level(1, to)]);
        assert_eq!(run.model.threads[0].turn.ticks, 19);
        run.apply(Event::ReplyReceive(0));
        assert_eq!(run.model.cpus[0].runs, Some(1));
        assert_eq!(run.model.threads[1].turn.ticks, left, "level {to}");
    }
}

/// Reach every state that the events of a machine lead to within `depth` of
/// them, on the model and on the kernel's steps. Returns how many there are.
fn every_state(cpus: usize, threads: Threads, depth: usize) -> usize
{
    let mut seen = HashSet::new();
    let mut paths = vec![Vec::new()];
    for _ in 0..depth
    {
        let mut next = Vec::new();
        for path in paths
        {
            let mut at = Pair::new(cpus, threads);
            at.apply_all(&path);
            for e in events(&at.model, &[1, 2, RT])
            {
                // The kernel's side has no copy: each event is applied to a
                // machine brought here by the path.
                let mut pair = Pair::new(cpus, threads);
                pair.apply_all(&path);
                pair.apply(e);
                if seen.insert(State::of(&pair.model))
                {
                    next.push(pair.events);
                }
            }
        }
        paths = next;
    }
    seen.len()
}

// Defect caught: as for the random runs, on every state a small machine
// reaches within a few events.
#[test]
fn the_kernel_follows_the_model_through_every_short_sequence()
{
    let states = every_state(2, &[(2, None), (1, None), (RT, None)], 4);
    assert!(states > 1000, "{states} states");
}

/// A server on the first CPU and callers on the second, which keep the server
/// busy, and a thread that computes at the tail of the server's queue.
const BUSY: Threads = &[
    (2, Some(0)),
    (2, Some(1)),
    (2, Some(1)),
    (2, Some(1)),
    (2, Some(0)),
];

/// The callers of [`BUSY`] call its server in turn for `ticks` ticks of its
/// CPU, one request a tick, the last thread waiting at that CPU's tail.
fn busy_service(run: &mut Pair, ticks: usize)
{
    run.apply_all(&[Event::Wake(0, 0), Event::Dispatch(0), Event::Receive(0)]);
    run.apply_all(&[Event::Wake(1, 1), Event::Wake(2, 1), Event::Wake(3, 1)]);
    run.apply(Event::Dispatch(1));
    for tick in 0..ticks
    {
        for _ in 0..3
        {
            if run.model.enabled(Event::Dispatch(1))
            {
                run.apply(Event::Dispatch(1));
            }
            if run.model.cpus[1].runs.is_some()
            {
                run.apply(Event::Call(1, 0));
            }
        }
        if run.model.enabled(Event::Dispatch(0))
        {
            run.apply(Event::Dispatch(0));
        }
        if tick == 0
        {
            run.apply(Event::Wake(4, 0));
        }
        run.apply(Event::Tick(0));
        if run.model.cpus[0].runs == Some(0) && run.model.enabled(Event::ReplyReceive(0))
        {
            run.apply(Event::ReplyReceive(0));
        }
    }
}

// Defect caught: a server whose callers each lend it a turn of one tick runs
// one out at every tick, and a tick that read the turn after charging it found
// the server on its own slice, which it did not charge either, so that a due
// tail thread never displaced it.
#[test]
fn a_due_tail_displaces_a_server_whose_callers_turns_last_one_tick()
{
    let threads = &[
        (2, Some(0)),
        (1, Some(1)),
        (1, Some(1)),
        (1, Some(1)),
        (2, Some(0)),
    ];
    let mut run = Pair::new(2, threads);
    busy_service(&mut run, 40);
    assert!(run.model.due_turns[0] > 0, "due turns taken");
}

// Defect caught: a server that takes a call in the middle of its own turn and
// then runs a whole slice beside it, when the call brings no tick, so that it
// holds the tail behind it for almost two turns.
#[test]
fn a_call_taken_amid_a_servers_own_turn_leaves_it_the_rest_of_that_turn()
{
    let threads = &[
        (1, Some(0)),
        (4, Some(0)),
        (2, Some(0)),
        (8, Some(0)),
        (4, Some(1)),
        (4, Some(1)),
        (2, Some(1)),
        (1, Some(1)),
    ];
    let mut run = Pair::new(2, threads);
    // Thread 6 runs out the turn thread 7 lent it, and calls 1 with no tick.
    run.apply_all(&[Event::Wake(6, 1), Event::Dispatch(1), Event::Receive(1)]);
    run.apply_all(&[Event::Wake(7, 1), Event::Dispatch(1), Event::Call(1, 6)]);
    run.apply_all(&[Event::Tick(1), Event::Call(1, 1)]);
    // Threads 4 and 5 call 0, which runs on their turns until the tail behind
    // it, 1 and then 2, is due.
    run.apply_all(&[Event::Wake(0, 0), Event::Dispatch(0), Event::Receive(0)]);
    run.apply_all(&[Event::Wake(3, 0), Event::Dispatch(0)]);
    for caller in [4, 5]
    {
        run.apply_all(&[
            Event::Wake(caller, 1),
            Event::Dispatch(1),
            Event::Call(1, 0),
        ]);
    }
    run.apply_all(&[Event::Wake(1, 0), Event::Block(0), Event::Wake(2, 0)]);
    run.apply_all(&[Event::Tick(0); 3]);
    run.apply(Event::ReplyReceive(0));
    run.apply_all(&[Event::Tick(0); 3]);
    // Thread 1 takes the call after three of its four ticks.
    run.apply_all(&[Event::Tick(0); 3]);
    run.apply(Event::Receive(0));
    while run.model.cpus[0].runs == Some(1)
    {
        run.apply(Event::Tick(0));
    }
    assert_eq!(run.model.cpus[0].clock, 10);
    assert_eq!(run.model.cpus[0].runs, Some(2));
}

/// A server, two threads that call it in a loop and two that compute, on the
/// first CPU, and a caller on the second.
const MEASURED: Threads = &[
    (3, Some(0)),
    (12, Some(0)),
    (12, Some(0)),
    (4, Some(0)),
    (4, Some(0)),
    (12, Some(1)),
];

// Defect caught: due turns that come more often than a turn of the queue
// passes, so that a caller meets the threads at the tail in more of its calls
// than core/kernel/docs/scheduler.md § Service Call Latency says of D.
#[test]
fn few_calls_to_a_service_with_a_backlog_meet_a_due_turn()
{
    let (server, asked, remote) = (0, 1, 5);
    let mut run = Pair::new(2, MEASURED);
    run.apply_all(&[
        Event::Wake(server, 0),
        Event::Dispatch(0),
        Event::Receive(0),
    ]);
    run.apply_all(&[3, 4, asked, 2].map(|t| Event::Wake(t, 0)));
    run.apply(Event::Wake(remote, 1));
    let (mut made, mut met, mut requests) = (0u64, 0u64, 0u64);
    let mut due_at_call = None;
    while made < 400
    {
        let due_turns = run.model.due_turns[0];
        let step = match run.model.cpus[0].runs
        {
            None => Event::Dispatch(0),
            Some(t) if t == asked || t == 2 =>
            {
                if t == asked
                    && let Some(before) = due_at_call.replace(due_turns)
                {
                    made += 1;
                    met += u64::from(due_turns > before);
                }
                Event::Call(0, server)
            }
            Some(t) if t == server && run.model.enabled(Event::ReplyReceive(0)) =>
            {
                requests += 1;
                // The other CPU's caller finds the server at work, and every
                // fourth request takes the server a tick.
                let tick = requests.is_multiple_of(4).then_some(Event::Tick(0));
                let meanwhile = [Some(Event::Dispatch(1)), Some(Event::Call(1, server)), tick];
                for e in meanwhile.into_iter().flatten()
                {
                    if run.model.enabled(e)
                    {
                        run.apply(e);
                    }
                }
                Event::ReplyReceive(0)
            }
            Some(_) => Event::Tick(0),
        };
        for e in [step, Event::Return(0)]
        {
            if run.model.enabled(e)
            {
                run.apply(e);
            }
        }
    }
    let due_turns = run.model.due_turns[0];
    assert!(met > 0, "no call meets a due turn");
    assert!(met <= due_turns, "{met} calls meet {due_turns} due turns");
    assert!(met * 20 < made, "{met} of {made} calls meet a due turn");
}

/// Run `steps` on the class without the mechanism `without` turns off, which
/// breaks the guarantee `broken` names, and on the present class, which keeps
/// every one.
fn only_the_present_rule_holds(
    without: Rule,
    threads: Threads,
    broken: &str,
    steps: impl Fn(&mut Pair),
)
{
    let mut before = Pair::under(without, 2, threads);
    steps(&mut before);
    let found = before.model.broken.expect("the rule breaks no guarantee");
    assert!(found.contains(broken), "{found}");
    steps(&mut Pair::new(2, threads));
}

// Defect caught: a pull that links a passed server at the tail of the pulling
// CPU's queue, so that its caller waits for the threads there.
#[test]
fn a_pull_that_drops_the_pass_makes_the_passed_thread_wait_for_the_tail()
{
    let without = Rule {
        pull_keeps_pass: false,
        ..PRESENT
    };
    let threads = &[(2, None), (2, None), (2, Some(1)), (2, Some(1)), (RT, None)];
    only_the_present_rule_holds(without, threads, "before the passed", |run| {
        // Thread 1 calls the parked server 0; an RT thread takes their CPU.
        run.apply_all(&[Event::Wake(0, 0), Event::Dispatch(0), Event::Receive(0)]);
        run.apply_all(&[Event::Wake(1, 0), Event::Dispatch(0), Event::Call(0, 0)]);
        run.apply_all(&[Event::Wake(4, 0), Event::Return(0)]);
        // The second CPU, one thread running and one queued, pulls the server.
        run.apply_all(&[Event::Wake(2, 1), Event::Dispatch(1), Event::Wake(3, 1)]);
        run.apply_all(&[Event::Pull(0, 1), Event::Return(1)]);
        if run.model.cpus[1].runs == Some(2)
        {
            run.apply(Event::Yield(1));
        }
    });
}

// Defect caught: a caller's side that claims its reply binding and then hands
// its turn back, touching a server that its claim let be freed.
#[test]
fn a_hand_back_after_the_claim_touches_a_freed_server()
{
    let without = Rule {
        hand_back_first: false,
        ..PRESENT
    };
    only_the_present_rule_holds(without, &[(2, None), (2, None)], "freed server", |run| {
        run.apply_all(&[Event::Wake(0, 0), Event::Dispatch(0), Event::Receive(0)]);
        run.apply_all(&[Event::Wake(1, 0), Event::Dispatch(0), Event::Call(0, 0)]);
        run.apply(Event::Cancel(1, Amid::Exit));
    });
}

// Defect caught: a tail thread held behind a server that runs on the turns
// callers on another CPU lend it, for as long as they call.
#[test]
fn without_the_due_point_a_busy_service_starves_the_tail()
{
    let without = Rule {
        due_point: false,
        ..PRESENT
    };
    only_the_present_rule_holds(without, BUSY, "linked: Tail", |run| {
        busy_service(run, 40);
    });
}

/// A server and a caller on the first CPU, and two callers on the second.
const REFILLED: Threads = &[(2, Some(0)), (2, Some(1)), (2, Some(1)), (2, Some(0))];

// Defect caught (#2610): a caller answered on its server's CPU stands in the
// front segment behind the server, which runs on for as long as callers on
// another CPU refill its backlog, whatever its turn.
#[test]
fn a_server_with_a_refilled_backlog_leaves_for_the_caller_it_answered()
{
    let without = Rule {
        run_ends: false,
        ..PRESENT
    };
    only_the_present_rule_holds(without, REFILLED, "linked: Passed", |run| {
        run.apply_all(&[Event::Wake(0, 0), Event::Dispatch(0), Event::Receive(0)]);
        run.apply_all(&[Event::Wake(3, 0), Event::Dispatch(0), Event::Call(0, 0)]);
        run.apply_all(&[Event::Wake(1, 1), Event::Wake(2, 1)]);
        for tick in 0..200
        {
            for _ in 0..2
            {
                for e in [Event::Dispatch(1), Event::Call(1, 0)]
                {
                    if run.model.enabled(e)
                    {
                        run.apply(e);
                    }
                }
            }
            for e in [Event::Dispatch(0), Event::ReplyReceive(0), Event::Return(0)]
            {
                if run.model.enabled(e)
                {
                    run.apply(e);
                }
            }
            if tick > 0 && run.model.cpus[0].runs == Some(3)
            {
                assert!(tick <= 9, "the answered caller waited {tick} ticks");
                return;
            }
            run.apply(Event::Tick(0));
        }
    });
}

/// As [`REFILLED`], with a longer quantum for the server and an RT thread on its
/// CPU.
const CUT_SHORT: Threads = &[
    (4, Some(0)),
    (2, Some(1)),
    (2, Some(1)),
    (2, Some(0)),
    (RT, Some(0)),
];

// Defect caught (#2610): a server that RT work preempts at each tick, whose
// count of the ticks it ran starts again at each, so that it never leaves for
// the caller it answered.
#[test]
fn a_server_that_rt_work_cuts_short_leaves_for_the_caller_it_answered()
{
    let without = Rule {
        count_kept: false,
        ..PRESENT
    };
    only_the_present_rule_holds(without, CUT_SHORT, "linked: Passed", |run| {
        run.apply_all(&[Event::Wake(0, 0), Event::Dispatch(0), Event::Receive(0)]);
        run.apply_all(&[Event::Wake(3, 0), Event::Dispatch(0), Event::Call(0, 0)]);
        run.apply_all(&[Event::Wake(1, 1), Event::Wake(2, 1)]);
        refill(run);
        run.apply(Event::ReplyReceive(0));
        for tick in 1..200
        {
            refill(run);
            run.apply_all(&[Event::Tick(0), Event::Wake(4, 0)]);
            run.apply_all(&[Event::Return(0), Event::Block(0)]);
            if run.model.cpus[0].runs == Some(3)
            {
                assert_eq!(tick, 4, "the server runs its quantum, no more");
                return;
            }
            run.apply(Event::ReplyReceive(0));
        }
    });
}

// Defect caught (#2610): a server raised while a caller it answered waits
// behind it, whose run starts again at its new quantum, or never ends.
#[test]
fn a_server_raised_after_its_answer_leaves_once_it_has_run_its_new_quantum()
{
    let mut run = Pair::new(2, REFILLED);
    run.apply_all(&[Event::Wake(0, 0), Event::Dispatch(0), Event::Receive(0)]);
    run.apply_all(&[Event::Wake(3, 0), Event::Dispatch(0), Event::Call(0, 0)]);
    run.apply_all(&[Event::Wake(1, 1), Event::Wake(2, 1)]);
    refill(&mut run);
    run.apply(Event::ReplyReceive(0));
    for tick in 1..200
    {
        refill(&mut run);
        run.apply(Event::Tick(0));
        if run.model.cpus[0].runs == Some(3)
        {
            assert_eq!(tick, 10, "the server runs its new quantum, no more");
            return;
        }
        if tick == 1
        {
            run.apply_all(&[Event::Level(0, 10), Event::Return(0)]);
        }
        run.apply(Event::ReplyReceive(0));
    }
    panic!("the answered caller never ran");
}

/// A server, a caller on a long slice and a thread that computes, on one CPU.
const LENDER: Threads = &[(2, Some(0)), (20, Some(0)), (2, Some(0))];

// Defect caught: a thread lowered as it runs that leaves its CPU before the
// return that applies the level, and has more than one quantum of its old level
// run on what it held; or a bit left for the next thread that changes it.
#[test]
fn a_lowered_thread_that_calls_before_its_return_lends_one_old_quantum_at_most()
{
    let mut run = Pair::new(1, LENDER);
    run.apply_all(&[Event::Wake(0, 0), Event::Dispatch(0), Event::Receive(0)]);
    run.apply_all(&[Event::Wake(1, 0), Event::Dispatch(0), Event::Wake(2, 0)]);
    run.apply_all(&[Event::Level(1, 2), Event::Call(0, 0)]);
    assert_eq!(run.model.cpus[0].runs, Some(0), "the server runs");
    assert!(
        run.model.cpus[0].stale,
        "the bit outlives the caller's stay"
    );
    let held = run.model.threads[0].slice;
    run.apply(Event::Return(0));
    assert_eq!(run.model.threads[0].slice, held);
    let mut lent = 0;
    while run.model.threads[0].turn.callers()
    {
        lent += 1;
        run.apply_all(&[Event::Tick(0), Event::Return(0)]);
    }
    assert_eq!(lent, 20);
    // From its next turn on the caller runs quanta of its new level.
    for _ in 0..200
    {
        if run.model.cpus[0].runs == Some(0)
        {
            run.apply(Event::ReplyReceive(0));
        }
        else if run.model.cpus[0].runs.is_none()
        {
            run.apply(Event::Dispatch(0));
        }
        else
        {
            run.apply_all(&[Event::Tick(0), Event::Return(0)]);
        }
    }
    assert!(run.model.threads[1].slice <= 2);
}

/// As [`REFILLED`], with a second caller on the first CPU and a thread that
/// computes there, on a long slice.
const SHRUNK: Threads = &[
    (2, Some(0)),
    (2, Some(1)),
    (2, Some(1)),
    (2, Some(0)),
    (2, Some(0)),
    (20, Some(0)),
];

// Defect caught (#2610): a passed thread that waits as long as the one passed
// before it was given, whose turn of the queue counted a thread that has left.
#[test]
fn a_passed_thread_counts_no_thread_that_left_before_its_link()
{
    let mut run = Pair::new(2, SHRUNK);
    for caller in [3, 4]
    {
        run.apply_all(&[
            Event::Wake(caller, 0),
            Event::Dispatch(0),
            Event::Call(0, 0),
        ]);
    }
    run.apply_all(&[Event::Wake(0, 0), Event::Dispatch(0), Event::Receive(0)]);
    run.apply_all(&[Event::Wake(1, 1), Event::Wake(2, 1), Event::Wake(5, 0)]);
    refill(&mut run);
    run.apply_all(&[
        Event::ReplyReceive(0),
        Event::Exit(5),
        Event::ReplyReceive(0),
    ]);
    for tick in 0..200
    {
        if run.model.cpus[0].runs == Some(4)
        {
            assert!(tick <= 9, "the second caller waited {tick} ticks");
            return;
        }
        run.apply(Event::Tick(0));
        refill(&mut run);
        for e in [Event::Dispatch(0), Event::ReplyReceive(0)]
        {
            if run.model.enabled(e) && run.model.cpus[0].runs != Some(4)
            {
                run.apply(e);
            }
        }
    }
    panic!("the second caller never ran");
}

/// The second CPU's callers call the first thread when it has answered them.
fn refill(run: &mut Pair)
{
    for e in [Event::Dispatch(1), Event::Call(1, 0)].repeat(2)
    {
        if run.model.enabled(e)
        {
            run.apply(e);
        }
    }
}

/// The threads of [`beside`]: a server on each CPU, and on the second a caller
/// and a thread that computes, both on long slices, and an RT thread.
const BESIDE: Threads = &[
    (2, Some(0)),
    (2, Some(1)),
    (10, Some(1)),
    (10, Some(1)),
    (RT, Some(1)),
];

/// The servers of [`BESIDE`] parked, its caller running, and the thread that
/// computes at the tail behind it.
fn beside(run: &mut Pair)
{
    run.apply_all(&[Event::Wake(0, 0), Event::Dispatch(0), Event::Receive(0)]);
    run.apply_all(&[Event::Wake(1, 1), Event::Dispatch(1), Event::Receive(1)]);
    run.apply_all(&[Event::Wake(2, 1), Event::Dispatch(1), Event::Wake(3, 1)]);
}

/// The ticks the second CPU takes until it runs `t`.
fn until_runs(run: &mut Pair, t: usize) -> u64
{
    for tick in 0..200
    {
        for e in [Event::Return(1), Event::Dispatch(1)]
        {
            if run.model.cpus[1].runs != Some(t) && run.model.enabled(e)
            {
                run.apply(e);
            }
        }
        if run.model.cpus[1].runs == Some(t)
        {
            return tick;
        }
        run.apply(Event::Tick(1));
    }
    panic!("thread {t} does not run after {:?}", run.events);
}

/// The class without the order that puts a pass ahead of the threads that gave
/// way.
const PASSES_LAST: Rule = Rule {
    passes_first: false,
    ..PRESENT
};

// Defect caught (#2610, traced in svctest `fair_load`): a reply passes a caller
// home over a thread that computes, and the caller's next call, to a server
// beside it, links that server behind the displaced thread for the rest of its
// slice.
#[test]
fn a_call_goes_ahead_of_the_thread_its_callers_home_pass_displaced()
{
    only_the_present_rule_holds(PASSES_LAST, BESIDE, "before the passed", |run| {
        beside(run);
        run.apply_all(&[Event::Call(1, 0), Event::Tick(1), Event::Dispatch(0)]);
        run.apply(Event::ReplyReceive(0));
        assert_eq!(until_runs(run, 2), 0, "the caller waits");
        run.apply(Event::Call(1, 1));
        let waited = until_runs(run, 1);
        assert!(run.model.broken.is_some() || waited == 0, "{waited} ticks");
    });
}

// Defect caught (#2610): as above, where the displaced thread was itself passed
// by a reply, and computes on what its slice has left.
#[test]
fn a_call_goes_ahead_of_a_displaced_thread_that_a_reply_had_passed()
{
    only_the_present_rule_holds(PASSES_LAST, BESIDE, "before the passed", |run| {
        beside(run);
        run.apply_all(&[Event::Call(1, 0), Event::Dispatch(0), Event::Call(1, 0)]);
        run.apply_all(&[Event::ReplyReceive(0), Event::Dispatch(1), Event::Tick(1)]);
        run.apply(Event::ReplyReceive(0));
        assert_eq!(until_runs(run, 3), 0, "the caller waits");
        run.apply(Event::Call(1, 1));
        let waited = until_runs(run, 1);
        assert!(run.model.broken.is_some() || waited == 0, "{waited} ticks");
    });
}

// Defect caught (#2610): a caller passed home while an RT thread runs there
// waits behind the thread that one preempted for the rest of its slice.
#[test]
fn a_reply_goes_ahead_of_the_thread_an_rt_thread_preempted()
{
    only_the_present_rule_holds(PASSES_LAST, BESIDE, "before the passed", |run| {
        beside(run);
        run.apply_all(&[Event::Call(1, 0), Event::Tick(1), Event::Dispatch(0)]);
        run.apply_all(&[Event::Wake(4, 1), Event::Return(1), Event::ReplyReceive(0)]);
        run.apply(Event::Block(1));
        let waited = until_runs(run, 2);
        assert!(run.model.broken.is_some() || waited == 0, "{waited} ticks");
    });
}

// Defect caught (#2610): passes that go ahead of a thread that gave way for
// longer than its due point allows, so that a caller that calls away and beside
// in turn keeps two threads that compute from their share of the CPU.
#[test]
fn threads_that_give_way_to_a_steady_caller_keep_their_share()
{
    const THREADS: Threads = &[
        (2, Some(0)),
        (2, Some(1)),
        (10, Some(1)),
        (10, Some(1)),
        (10, Some(1)),
    ];
    let mut run = Pair::new(2, THREADS);
    beside(&mut run);
    run.apply(Event::Wake(4, 1));
    let (mut calls, mut ran) = (0, [0u64; THREADS.len()]);
    let (mut waits, mut longest) = ([0u64; THREADS.len()], 0);
    for _ in 0..4000
    {
        for _ in 0..3
        {
            for e in [Event::Return(1), Event::Dispatch(1), Event::Dispatch(0)]
            {
                if run.model.enabled(e)
                {
                    run.apply(e);
                }
            }
            if run.model.cpus[1].runs == Some(2)
            {
                calls += 1;
                run.apply(Event::Call(1, calls % 2));
            }
        }
        for t in [3, 4]
        {
            let runs = run.model.cpus[1].runs == Some(t);
            waits[t] = if runs { 0 } else { waits[t] + 1 };
            ran[t] += u64::from(runs);
            longest = longest.max(waits[t]);
        }
        for e in [Event::Tick(0), Event::ReplyReceive(0), Event::Tick(1)]
        {
            if run.model.enabled(e)
            {
                run.apply(e);
            }
        }
        if run.model.cpus[1].runs == Some(1) && run.model.enabled(Event::ReplyReceive(1))
        {
            run.apply(Event::ReplyReceive(1));
        }
    }
    assert!(calls > 1200, "{calls} calls");
    assert!(ran[3] > 1300 && ran[4] > 1300, "{ran:?} ticks of 4000");
    assert!(longest <= 32, "{longest} ticks");
}
