// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/fair-judge/src/lib.rs

//! The judgement of the `fair_load` phase's calls under a load, as pure
//! host-tested logic: which calls the host's holds of the CPUs account for,
//! whether every other call is within its bound, and whether too few calls are
//! left to judge, with the cause of the shortfall. The phase
//! (`services/svctest/src/phases/fair_load.rs`) measures; this crate decides.
//!
//! The host holds are read from the kernel's late-tick record of each CPU
//! (core/kernel/docs/scheduler.md § Late Ticks). Each record is a tick that
//! entered a tick period or more past its deadline, and the part of that
//! lateness the record shows was the host's ([`LateTick`]). That part is a
//! span in which the host held the CPU, and it holds no time the guest ran
//! with interrupts masked.
//!
//! A call is excused only by host time that certainly delayed it, but for the
//! limit below ([`path_held`]). Its path is the set of CPUs it may run on from its start
//! to its completion: the probe's CPU alone for a timed call under a witness,
//! which runs pinned there ([`judge_timed`]), and every CPU for a logd call,
//! since logd is not pinned and the kernel may serve the call on any CPU
//! ([`judge_calls`]). Where each record's host part is a hold of its vCPU, at
//! an instant at which the host held every CPU of the path no CPU that could
//! advance the call ran guest code, so the call waited on the host for that
//! instant. At any other instant a CPU of the
//! path may have run the call, or guest work ahead of it, so that instant may
//! be guest delay. The excuse is therefore the time inside the call at which
//! every CPU of its path has a recorded hold. A record shows no more of a
//! hold than the host held, so the excuse is never longer than the host time
//! that delayed the call. A call past its bound is left out only when its
//! excuse brings it within the bound ([`excused`]), so its length less the
//! host's delay, the part the guest and the kernel took, is within the bound
//! too: a call that guest work delayed past its bound is never excused, but
//! for the one limit below.
//!
//! The limit is the record's (core/kernel/docs/scheduler.md § Late Ticks).
//! Under TCG without icount, QEMU's main-loop thread raises every vCPU's timer
//! interrupt, so a hold of that thread delays every vCPU's tick at once, and
//! each record counts the lateness as the host's: the hold reads as a hold of
//! every CPU. For its length no CPU can take a tick, so no tick-driven
//! preemption happens, and the part of a call's latency inside it that waited
//! on a tick is the host's. What the rule cannot exclude is guest work that
//! coincides with the hold and needs no tick, such as logd serving other
//! callers' requests ahead of the probe's: that guest time can be excused, at
//! most the hold's length in a call, and the calls so excused count toward
//! `left_out_share`. The shortfall check can take as much from a window.
//! Under KVM, and under TCG with icount, each vCPU's timer is its own
//! thread's, and the limit does not arise.
//!
//! The rule under-excuses, and that is its safe side: a pass never rests on
//! time the guest took, but for the limit above. A hold of one CPU of a path
//! while another CPU of it ran the call excuses nothing, however long, though
//! it may have delayed the call, and neither does a hold the record does not
//! show. A call fails when host holds inside it that never cover every CPU of
//! its path at once add up to its excess over the bound: a hold of logd's CPU
//! or of the probe's alone, however long, holds of both at different moments,
//! or several holds of one CPU. That is a timing failure in the sense of
//! docs/testing.md § Coverage tiers.
//!
//! The calls left out are bounded: at most one in the rules'
//! `left_out_share` of the calls made, so a pass cannot rest on the few
//! calls the holds spared. Past that share the judgement is
//! [`CallVerdict::TooManyLeftOut`], which another run of the load can make up,
//! as it makes up a shortfall the host holds caused.
//!
//! The calls of several runs of one load are judged together, so that a phase
//! whose runs leave too few calls can run the load again and judge the calls
//! of every run. Too few calls are a shortfall of the kernel's only when its
//! scheduling bound owed the probe more: when the probe made too few, judged
//! or left out, over a time in which a kernel within that bound runs it
//! through that many rounds and each run's start (the rules' `round` and
//! `start`, [`round_bound`], [`start_bound`]). That time is each window
//! less the time inside it at which the host held every CPU of the calls'
//! path, the probe's calls outside that time, and its pauses, summed over the
//! runs. Any other shortfall, and calls the probe made that the holds
//! excused, another run makes up. The same rule under-excuses here: a host
//! that held only some CPUs of the path leaves its time counted as time the
//! probe ran, so a shortfall is never put down to the host when the kernel may
//! have caused it, but for the limit above.

use std::time::Duration;

/// A span of time: its start, as an offset from an origin its owner shares
/// with the spans it is compared with, and its length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Span
{
    pub at: Duration,
    pub took: Duration,
}

impl Span
{
    /// The span's end.
    #[must_use]
    pub fn end(self) -> Duration
    {
        self.at.saturating_add(self.took)
    }

    /// Whether the two spans share a moment.
    #[must_use]
    pub fn overlaps(self, other: Span) -> bool
    {
        self.at <= other.end() && other.at <= self.end()
    }

    /// The length of the part of this span inside `window`.
    #[must_use]
    pub fn within(self, window: Span) -> Duration
    {
        self.end()
            .min(window.end())
            .saturating_sub(self.at.max(window.at))
    }
}

/// One record of a CPU's late-tick record, as `SYS_SYSTEM_INFO(LateTicks)`
/// returns it: the tick fell due at `deadline_us` on the kernel's
/// `ElapsedUs` clock, the clock `std::time::Instant` reads, and entered
/// `late_us` after that. The last `host_us` of that lateness were the host's,
/// and the rest the guest's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LateTick
{
    pub deadline_us: u64,
    pub late_us: u64,
    pub host_us: u64,
}

impl LateTick
{
    /// The record of the tick due at `deadline_us`, `LATE_TICKS_NEXT`'s answer,
    /// whose lateness and host part are `span`, `LATE_TICKS_SPAN`'s answer
    /// `(late_us << 32) | host_us`. A host part past the lateness, which the
    /// kernel never returns, is cut to the lateness.
    #[must_use]
    pub fn from_words(deadline_us: u64, span: u64) -> LateTick
    {
        let late_us = span >> 32;
        LateTick {
            deadline_us,
            late_us,
            host_us: (span & u64::from(u32::MAX)).min(late_us),
        }
    }

    /// The guest's part of the lateness.
    #[must_use]
    pub fn guest_us(self) -> u64
    {
        self.late_us.saturating_sub(self.host_us)
    }

    /// The host's hold of the CPU this record shows, as a span from
    /// `origin_us` on the same clock: the last `host_us` before the tick
    /// entered. `None` when the host held none of the lateness, or the hold
    /// ended by `origin_us`. A hold that began before `origin_us` starts at it.
    #[must_use]
    pub fn host_hold(self, origin_us: u64) -> Option<Span>
    {
        let end = self.deadline_us.saturating_add(self.late_us);
        let from = end.saturating_sub(self.host_us).max(origin_us);
        (end > from).then(|| Span {
            at: Duration::from_micros(from.saturating_sub(origin_us)),
            took: Duration::from_micros(end.saturating_sub(from)),
        })
    }
}

/// The time `holds` cover inside `window`, each moment counted once however
/// many holds cover it. The holds may come from several CPUs, in any order.
#[must_use]
pub fn host_within(holds: &[Span], window: Span) -> Duration
{
    let mut sorted = holds.to_vec();
    sorted.sort_unstable_by_key(|hold| hold.at);
    let mut covered = Duration::ZERO;
    let mut reached = window.at;
    for hold in sorted
    {
        let from = hold.at.max(reached);
        let to = hold.end().min(window.end());
        if to > from
        {
            covered = covered.saturating_add(to.saturating_sub(from));
            reached = to;
        }
    }
    covered
}

/// The time inside `call` at which the host held every CPU of the call's
/// path: `path` holds the holds of each CPU the call may run on from its
/// start to its completion, one list per CPU, in any order. Where each hold is
/// a hold of its vCPU, that time is host time that delayed the call, and no
/// more than the host's delay: at such an instant no CPU that could advance
/// the call ran guest code. Under TCG without icount a hold of QEMU's
/// main-loop thread reads as a hold of every CPU while the guest runs (the
/// crate's limit). An empty path, or a CPU of it with no hold inside `call`,
/// excuses nothing.
#[must_use]
pub fn path_held(path: &[&[Span]], call: Span) -> Duration
{
    let Some((first, rest)) = path.split_first()
    else
    {
        return Duration::ZERO;
    };
    let mut common = merged(first, call);
    for cpu in rest
    {
        if common.is_empty()
        {
            break;
        }
        common = common_to(&common, &merged(cpu, call));
    }
    common
        .iter()
        .map(|&(from, to)| to.saturating_sub(from))
        .fold(Duration::ZERO, Duration::saturating_add)
}

/// `holds` cut to `window`, as disjoint intervals `(from, to)` in order.
fn merged(holds: &[Span], window: Span) -> Vec<(Duration, Duration)>
{
    let mut cut: Vec<(Duration, Duration)> = holds
        .iter()
        .map(|hold| (hold.at.max(window.at), hold.end().min(window.end())))
        .filter(|&(from, to)| to > from)
        .collect();
    cut.sort_unstable();
    let mut disjoint: Vec<(Duration, Duration)> = Vec::with_capacity(cut.len());
    for (from, to) in cut
    {
        match disjoint.last_mut()
        {
            Some(last) if from <= last.1 => last.1 = last.1.max(to),
            _ => disjoint.push((from, to)),
        }
    }
    disjoint
}

/// The intervals both `a` and `b` cover, each disjoint and in order.
fn common_to(a: &[(Duration, Duration)], b: &[(Duration, Duration)]) -> Vec<(Duration, Duration)>
{
    let mut common = Vec::new();
    let (mut i, mut j) = (0, 0);
    while let (Some(&(a_from, a_to)), Some(&(b_from, b_to))) = (a.get(i), b.get(j))
    {
        let (from, to) = (a_from.max(b_from), a_to.min(b_to));
        if to > from
        {
            common.push((from, to));
        }
        if a_to <= b_to
        {
            i = i.saturating_add(1);
        }
        else
        {
            j = j.saturating_add(1);
        }
    }
    common
}

/// Whether `host`, host time inside `call`, excuses it past `bound`: it is
/// past `bound`, and `host` brings it within `bound`.
#[must_use]
pub fn excused(call: Span, host: Duration, bound: Duration) -> bool
{
    call.took > bound && call.took.saturating_sub(host) <= bound
}

/// The rules of a judgement of calls.
#[derive(Clone, Copy, Debug)]
pub struct CallRules
{
    /// The bound every call the host holds do not excuse is within.
    pub bound: Duration,
    /// The calls the judgement is taken over at least, those the holds
    /// excused left out.
    pub min_calls: usize,
    /// The longest a round of the probe takes, outside its calls, its pauses
    /// and the host holds, when the kernel runs it within its bound
    /// ([`round_bound`]).
    pub round: Duration,
    /// The longest a run's window holds before the probe's first call when
    /// the kernel runs it within its bound ([`start_bound`]).
    pub start: Duration,
    /// The share, as a divisor, of the calls made that the holds may excuse:
    /// more than one in this many excused is [`CallVerdict::TooManyLeftOut`].
    pub left_out_share: usize,
}

/// One run of a load: the probe's calls, the host holds over the run of each
/// CPU of the calls' path ([`path_held`]), one list per CPU, and the probe's
/// window, as spans from one origin of the run's own, and the time the probe
/// paused in it, outside its rounds, on its service's word to wait.
#[derive(Clone, Copy, Debug)]
pub struct Run<'a>
{
    pub calls: &'a [Span],
    pub path: &'a [&'a [Span]],
    pub window: Span,
    pub paused: Duration,
}

/// What a shortfall of calls is put down to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Shortfall
{
    /// The runs gave the probe less time, outside the host holds, its calls
    /// and its pauses, than a kernel within its bound needs to run it through
    /// the rules' `min_calls` rounds and each run's start, or the holds
    /// excused calls the probe made: another run of the load can make up the
    /// calls.
    Time,
    /// The probe made too few calls, judged or left out, over at least that
    /// time: the kernel ran it less than its bound owes.
    Kernel,
}

/// The longest a fair thread waits from the start of a sleep of `gap` until
/// it runs, on a CPU whose fair queue holds at most `turn` of quanta besides
/// it, at ticks of `tick`: the sleep ends at the first tick past it, and the
/// wake links the thread at the queue's tail, from where it runs within two
/// turns and a tick of fair work, passes made meanwhile included
/// (core/kernel/docs/scheduler.md § Run Queue Structure, "The bound").
#[must_use]
pub fn wake_bound(gap: Duration, turn: Duration, tick: Duration) -> Duration
{
    gap.saturating_add(tick)
        .saturating_add(tail_bound(turn, tick))
}

/// The longest a fair thread linked at the tail of a queue of `turn` waits
/// before it runs: two turns and a tick of fair work.
fn tail_bound(turn: Duration, tick: Duration) -> Duration
{
    turn.saturating_mul(2).saturating_add(tick)
}

/// The longest a round of the probe takes, outside its calls and pauses,
/// when the kernel runs it within its bound: two sleeps of `gap`, each
/// followed by its wake ([`wake_bound`]).
#[must_use]
pub fn round_bound(gap: Duration, turn: Duration, tick: Duration) -> Duration
{
    wake_bound(gap, turn, tick).saturating_mul(2)
}

/// The longest a run's window holds before the probe's first call when the
/// kernel runs the probe within its bound, the window opening a `settle`
/// after the load's start, where the probe was to start: four waits at a
/// queue's tail (the spawning thread's once its slice ends, the probe's at
/// its spawn, at the yield that pins it, and at the wake from its settle),
/// and the tick that ends the settle.
#[must_use]
pub fn start_bound(turn: Duration, tick: Duration) -> Duration
{
    tail_bound(turn, tick)
        .saturating_mul(4)
        .saturating_add(tick)
}

/// A judgement's outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallVerdict
{
    /// The slowest of the `judged` calls is within the bound or past it.
    Judged
    {
        slowest: Duration,
        judged: usize,
        within: bool,
    },
    /// Fewer than the minimum of calls are left once the holds' excused calls
    /// are out; `host` is the time of each run's window at which the host held
    /// every CPU of the path ([`path_held`]), and `ran` the rest of the
    /// window less the probe's calls and pauses, summed over the runs.
    TooFew
    {
        judged: usize,
        ran: Duration,
        host: Duration,
        cause: Shortfall,
    },
    /// Enough calls are judged, but the holds excused more than one in the
    /// rules' `left_out_share` of the `made` calls.
    TooManyLeftOut
    {
        judged: usize,
        left_out: usize,
        made: usize,
    },
}

/// Judge every call of `runs` against `rules.bound`, the calls that the time
/// at which the host held every CPU of their path excuses ([`excused`],
/// [`path_held`]) left out.
///
/// With fewer than `rules.min_calls` left, the shortfall is the kernel's when
/// the runs made fewer than that many calls, judged or left out, and their
/// windows, each less the time inside it at which the host held every CPU of
/// the path, the calls' time outside that, and the run's pauses, add up to
/// `rules.round` for each of the `rules.min_calls` and `rules.start` for
/// each run, or more. It is a shortfall of time otherwise. With enough left
/// but more than one in `rules.left_out_share` of the calls made left out,
/// the judgement is [`CallVerdict::TooManyLeftOut`].
#[must_use]
pub fn judge_calls(runs: &[Run<'_>], rules: &CallRules) -> CallVerdict
{
    let judged: Vec<Duration> = runs
        .iter()
        .flat_map(|run| {
            run.calls
                .iter()
                .filter(|call| !excused(**call, path_held(run.path, **call), rules.bound))
                .map(|call| call.took)
        })
        .collect();
    let made = runs
        .iter()
        .map(|run| run.calls.len())
        .fold(0, usize::saturating_add);
    if judged.len() < rules.min_calls
    {
        let (ran, host) = runs
            .iter()
            .fold((Duration::ZERO, Duration::ZERO), |(ran, host), run| {
                let held = path_held(run.path, run.window);
                let calls = run
                    .calls
                    .iter()
                    .map(|call| call.took.saturating_sub(path_held(run.path, *call)))
                    .fold(Duration::ZERO, Duration::saturating_add);
                let own = run
                    .window
                    .took
                    .saturating_sub(held)
                    .saturating_sub(calls)
                    .saturating_sub(run.paused);
                (ran.saturating_add(own), host.saturating_add(held))
            });
        let count = |n: usize| u32::try_from(n).unwrap_or(u32::MAX);
        let owed = rules
            .round
            .saturating_mul(count(rules.min_calls))
            .saturating_add(rules.start.saturating_mul(count(runs.len())));
        let cause = if made < rules.min_calls && ran >= owed
        {
            Shortfall::Kernel
        }
        else
        {
            Shortfall::Time
        };
        return CallVerdict::TooFew {
            judged: judged.len(),
            ran,
            host,
            cause,
        };
    }
    let left_out = made.saturating_sub(judged.len());
    if left_out.saturating_mul(rules.left_out_share) > made
    {
        return CallVerdict::TooManyLeftOut {
            judged: judged.len(),
            left_out,
            made,
        };
    }
    let slowest = quantile(&judged, 100);
    CallVerdict::Judged {
        slowest,
        judged: judged.len(),
        within: slowest <= rules.bound,
    }
}

/// The witness's rate over a probe's window: the steps the spinners pinned
/// beside the probe took over the window, and the window's length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rate
{
    pub steps: u64,
    pub over: Duration,
}

impl Rate
{
    /// The steps the witness takes at this rate over `took`.
    #[must_use]
    pub fn steps_over(self, took: Duration) -> u64
    {
        let scaled = u128::from(self.steps).saturating_mul(took.as_micros());
        let steps = scaled.checked_div(self.over.as_micros()).unwrap_or(scaled);
        u64::try_from(steps).unwrap_or(u64::MAX)
    }

    /// The time the witness takes `steps` in at this rate: the spinner time
    /// a call held over which the witness advanced that many. Saturates at
    /// [`Duration::MAX`], which a rate of no step gives any step.
    #[must_use]
    pub fn time_of(self, steps: u64) -> Duration
    {
        let scaled = u128::from(steps).saturating_mul(self.over.as_nanos());
        scaled
            .checked_div(u128::from(self.steps))
            .map_or(Duration::MAX, |nanos| {
                u64::try_from(nanos).map_or(Duration::MAX, Duration::from_nanos)
            })
    }
}

/// A timed call made under a witness: its start, from the origin of the
/// host holds it is judged with, its length, and the witness's steps over it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WitnessedCall
{
    pub at: Duration,
    pub took: Duration,
    pub advanced: u64,
}

impl WitnessedCall
{
    /// The call as a span.
    #[must_use]
    pub fn span(self) -> Span
    {
        Span {
            at: self.at,
            took: self.took,
        }
    }
}

/// What delayed a call past the rules' `slow`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlowCause
{
    /// The witness advanced over the call: the kernel ran a spinner while the
    /// call waited.
    KernelMiss,
    /// The witness advanced too little, and the host holds of the probe's CPU
    /// inside the call bring it within the rules' `slow`: the host stopped
    /// the CPU.
    HostStall,
    /// The witness advanced too little, and the host holds of the probe's CPU
    /// do not account for the call: the CPU ran neither the spinners nor the
    /// call, held by the kernel, by strict-priority work, or by a host hold
    /// the record does not show. Judged by its length.
    GuestStall,
}

/// A call past the rules' `slow` and what the witness and the host holds
/// say of it: the steps its length gives at the window's rate, the spinner
/// time its steps give, the host time inside it, and its cause.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlowCall
{
    pub took: Duration,
    pub advanced: u64,
    pub expected: u64,
    pub held: Duration,
    pub host: Duration,
    pub cause: SlowCause,
}

/// The rules of a judgement of timed calls under a witness.
#[derive(Clone, Copy, Debug)]
pub struct TimedRules
{
    /// The bound nine calls in ten are within; a call past it is classed by
    /// the witness and the host holds of the probe's CPU.
    pub slow: Duration,
    /// The share, as a divisor, of a slow call's expected steps at or above
    /// which the call is a kernel miss.
    pub miss_share: u64,
    /// The spinner time a kernel miss holds at most: the turns of the
    /// spinners beside the probe that may fall due while a call waits.
    pub held: Duration,
    /// The bound on the median call.
    pub median: Duration,
    /// The host stalls the judgement tolerates.
    pub stalls_max: usize,
}

/// A judgement's outcome, its checks made in the order of the failures below.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimedVerdict
{
    /// Every check held over the `judged` calls.
    Within
    {
        judged: usize,
        p90: Duration,
        median: Duration,
    },
    /// The witness took no step over the window, so it classes no call.
    WitnessStill,
    /// More slow calls than the rules' `stalls_max` were host stalls.
    TooManyStalls
    {
        stalls: usize
    },
    /// Every call was a host stall, or none was made.
    NoneJudged,
    /// The p90 of the judged calls is past the rules' `slow`.
    P90Past
    {
        p90: Duration
    },
    /// The kernel miss that held the most spinner time held more than the
    /// rules' `held`.
    HeldPast
    {
        took: Duration, held: Duration
    },
    /// The median of the judged calls is past the rules' `median`.
    MedianPast
    {
        median: Duration
    },
}

/// The CPU spinner `n` of a load is pinned to, with `beside` of them pinned
/// beside the probe on `probe_cpu`, the last CPU: the first `beside` to
/// `probe_cpu`, and the rest in turn to the CPUs below it, or to `probe_cpu`
/// too on a machine of one CPU.
#[must_use]
pub fn spinner_cpu(n: u64, beside: u64, probe_cpu: u32) -> u32
{
    if n < beside || probe_cpu == 0
    {
        return probe_cpu;
    }
    let below = n
        .saturating_sub(beside)
        .checked_rem(u64::from(probe_cpu))
        .unwrap_or(0);
    u32::try_from(below).unwrap_or(probe_cpu)
}

/// The spinners of a load of `threads` that [`spinner_cpu`] pins to
/// `probe_cpu`, with `beside` of them pinned beside the probe: the spinners
/// at the probe CPU's tail, which are the witness.
#[must_use]
pub fn spinners_beside(threads: u64, beside: u64, probe_cpu: u32) -> u64
{
    (0..threads)
        .filter(|&n| spinner_cpu(n, beside, probe_cpu) == probe_cpu)
        .fold(0, |count, _| count.saturating_add(1))
}

/// The spinner time a call the kernel delayed holds at most with `spinners`
/// at the probe CPU's tail, each of a turn of `slice`: the D term of
/// core/kernel/docs/scheduler.md § Service Call Latency, one turn of each
/// thread queued at the tail when the call's pass was made, and a quarter more
/// for the rate a call's steps are read at, the window's average, which host
/// stalls in the window lower, so that a step reads as more time than a
/// spinner took for it.
#[must_use]
pub fn held_bound(spinners: u64, slice: Duration) -> Duration
{
    let turns = slice.saturating_mul(u32::try_from(spinners).unwrap_or(u32::MAX));
    turns.saturating_add(turns.checked_div(4).unwrap_or_default())
}

/// Class `call`, past the rules' `slow`: a kernel miss when the witness
/// advanced over it, by at least one in the rules' `miss_share` of the steps
/// `rate` gives its time outside the host holds inside it, since a hold stops
/// the spinners as it stops the call; otherwise a host stall when those holds
/// excuse it past `slow` ([`excused`]), and a guest stall when they do not.
/// Its path is the probe's CPU alone, since it runs pinned there, so the holds
/// are `holds`, those of the probe's CPU ([`path_held`]).
#[must_use]
pub fn classify(call: WitnessedCall, rate: Rate, holds: &[Span], rules: &TimedRules) -> SlowCall
{
    let host = path_held(&[holds], call.span());
    let expected = rate.steps_over(call.took.saturating_sub(host));
    let cause = if call.advanced > 0 && call.advanced.saturating_mul(rules.miss_share) >= expected
    {
        SlowCause::KernelMiss
    }
    else if excused(call.span(), host, rules.slow)
    {
        SlowCause::HostStall
    }
    else
    {
        SlowCause::GuestStall
    };
    SlowCall {
        took: call.took,
        advanced: call.advanced,
        expected,
        held: rate.time_of(call.advanced),
        host,
        cause,
    }
}

/// The calls of `calls` past the rules' `slow`, each classed against
/// `holds`, the host holds of the probe's CPU.
pub fn slow_calls<'a>(
    calls: &'a [WitnessedCall],
    rate: Rate,
    holds: &'a [Span],
    rules: &TimedRules,
) -> impl Iterator<Item = SlowCall> + 'a
{
    let rules = *rules;
    calls
        .iter()
        .filter(move |call| call.took > rules.slow)
        .map(move |&call| classify(call, rate, holds, &rules))
}

/// Judge timed calls under a witness of `rate`, `holds` the host holds of
/// the probe's CPU: the host stalls left out, the rest are judged, nine in
/// ten within the rules' `slow`, each kernel miss holding at most the rules'
/// `held` of spinner time, and their median within the rules' `median`.
///
/// A kernel miss is judged by the spinner time it held, not by its length:
/// the kernel's share of a call's wait is the spinners' turns it ran ahead of
/// the call, and a host hold that lengthens the same call adds no step. A
/// guest stall is judged by its length.
#[must_use]
pub fn judge_timed(
    calls: &[WitnessedCall],
    rate: Rate,
    holds: &[Span],
    rules: &TimedRules,
) -> TimedVerdict
{
    if rate.steps == 0
    {
        return TimedVerdict::WitnessStill;
    }
    let mut stalls = 0usize;
    let mut most_held: Option<SlowCall> = None;
    for call in slow_calls(calls, rate, holds, rules)
    {
        match call.cause
        {
            SlowCause::HostStall => stalls = stalls.saturating_add(1),
            SlowCause::GuestStall => (),
            SlowCause::KernelMiss =>
            {
                if most_held.is_none_or(|most| call.held > most.held)
                {
                    most_held = Some(call);
                }
            }
        }
    }
    if stalls > rules.stalls_max
    {
        return TimedVerdict::TooManyStalls { stalls };
    }
    let judged: Vec<Duration> = calls
        .iter()
        .filter(|call| {
            call.took <= rules.slow
                || classify(**call, rate, holds, rules).cause != SlowCause::HostStall
        })
        .map(|call| call.took)
        .collect();
    if judged.is_empty()
    {
        return TimedVerdict::NoneJudged;
    }
    let p90 = quantile(&judged, 90);
    if p90 > rules.slow
    {
        return TimedVerdict::P90Past { p90 };
    }
    if let Some(most) = most_held
        && most.held > rules.held
    {
        return TimedVerdict::HeldPast {
            took: most.took,
            held: most.held,
        };
    }
    let median = quantile(&judged, 50);
    if median > rules.median
    {
        return TimedVerdict::MedianPast { median };
    }
    TimedVerdict::Within {
        judged: judged.len(),
        p90,
        median,
    }
}

/// The `percent` quantile of `took`, by the nearest rank; zero when empty.
#[must_use]
pub fn quantile(took: &[Duration], percent: usize) -> Duration
{
    let mut sorted = took.to_vec();
    sorted.sort_unstable();
    let rank = sorted.len().saturating_mul(percent).div_ceil(100);
    sorted
        .get(rank.saturating_sub(1))
        .copied()
        .unwrap_or_default()
}

#[cfg(test)]
mod tests;
