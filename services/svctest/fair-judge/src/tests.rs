// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/fair-judge/src/tests.rs

//! Host tests of the late-tick records as host holds, the host time inside a
//! span, the judgement of calls, the judgement of timed calls under a witness,
//! and the quantile.

use std::time::Duration;

use super::{
    CallRules, CallVerdict, LateTick, Rate, Run, Shortfall, SlowCause, Span, TimedRules,
    TimedVerdict, WitnessedCall, classify, excused, held_bound, host_within, judge_calls,
    judge_timed, path_held, quantile, round_bound, slow_calls, spinner_cpu, spinners_beside,
    start_bound, wake_bound,
};

fn ms(n: u64) -> Duration
{
    Duration::from_millis(n)
}

fn us(n: u64) -> Duration
{
    Duration::from_micros(n)
}

/// The word `LATE_TICKS_SPAN` returns for a tick `late_us` late, `host_us`
/// of it the host's.
fn span_word(late_us: u64, host_us: u64) -> u64
{
    (late_us << 32) | host_us
}

fn span(at: Duration, took: Duration) -> Span
{
    Span { at, took }
}

/// Rules whose shortfall of one run is the kernel's over 2 s outside the
/// holds, the calls and the pauses, and of two runs over 2.5 s.
const RULES: CallRules = CallRules {
    bound: Duration::from_millis(300),
    min_calls: 10,
    round: Duration::from_millis(150),
    start: Duration::from_millis(500),
    left_out_share: 2,
};

/// A run of `calls` over `path` in `window`, with no pause.
fn run<'a>(calls: &'a [Span], path: &'a [&'a [Span]], window: Span) -> Run<'a>
{
    Run {
        calls,
        path,
        window,
        paused: Duration::ZERO,
    }
}

/// `n` calls of `took` each, one every `every` from `from`.
fn calls(n: u32, from: Duration, every: Duration, took: Duration) -> Vec<Span>
{
    (0..n)
        .map(|k| span(from.saturating_add(every.saturating_mul(k)), took))
        .collect()
}

/// Judge the calls of one run whose path is one CPU, held over `holds`.
fn judge_one(calls: &[Span], holds: &[Span], window: Span) -> CallVerdict
{
    judge_path(calls, &[holds], window)
}

/// Judge the calls of one run whose path is the CPUs of `path`, each held
/// over its holds.
fn judge_path(calls: &[Span], path: &[&[Span]], window: Span) -> CallVerdict
{
    judge_calls(&[run(calls, path, window)], &RULES)
}

/// Twenty calls of 400 us and one of 500 ms at 1 s, over a 2.4 s window: the
/// slow call is 200 ms past [`RULES`]' bound.
fn one_slow_call() -> (Vec<Span>, Span)
{
    let mut all = calls(20, ms(0), ms(50), us(400));
    all.push(span(ms(1000), ms(500)));
    (all, span(ms(0), ms(2400)))
}

/// The verdict on [`one_slow_call`] judged with the slow call in.
const SLOW_CALL_FAILS: CallVerdict = CallVerdict::Judged {
    slowest: Duration::from_millis(500),
    judged: 21,
    within: false,
};

#[test]
fn spans_overlap_when_they_share_a_moment()
{
    let a = span(ms(10), ms(5));
    assert!(a.overlaps(span(ms(14), ms(10))));
    assert!(a.overlaps(span(ms(0), ms(10))));
    assert!(a.overlaps(span(ms(11), ms(1))));
    assert!(!a.overlaps(span(ms(16), ms(1))));
    assert!(!a.overlaps(span(ms(0), ms(9))));
}

#[test]
fn a_record_whose_lateness_was_all_the_hosts_holds_from_its_deadline()
{
    // A tick in user code away from the resume PC: all of its 5 ms is the
    // host's, held from the deadline to the tick's entry.
    let tick = LateTick::from_words(1_000_000, span_word(5000, 5000));
    assert_eq!(tick.guest_us(), 0);
    assert_eq!(tick.host_hold(900_000), Some(span(ms(100), ms(5))));
}

#[test]
fn a_record_of_the_idle_halt_holds_only_its_host_part_before_the_entry()
{
    // A tick in the idle halt the CPU entered 2 ms past the deadline: the
    // last 3 ms of its 5 ms are the host's.
    let tick = LateTick::from_words(1_000_000, span_word(5000, 3000));
    assert_eq!(tick.guest_us(), 2000);
    assert_eq!(tick.host_hold(900_000), Some(span(ms(102), ms(3))));
}

#[test]
fn a_record_of_the_guests_lateness_holds_nothing()
{
    let tick = LateTick::from_words(1_000_000, span_word(4000, 0));
    assert_eq!(tick.guest_us(), 4000);
    assert_eq!(tick.host_hold(900_000), None);
}

#[test]
fn a_hold_from_before_the_origin_starts_at_it_and_one_ended_by_it_is_none()
{
    let across = LateTick::from_words(899_000, span_word(3000, 3000));
    assert_eq!(across.host_hold(900_000), Some(span(Duration::ZERO, ms(2))));
    let before = LateTick::from_words(890_000, span_word(3000, 3000));
    assert_eq!(before.host_hold(900_000), None);
}

#[test]
fn a_host_part_past_the_lateness_is_cut_to_it()
{
    let tick = LateTick::from_words(1_000_000, span_word(1000, 5000));
    assert_eq!(tick.host_us, 1000);
    assert_eq!(tick.host_hold(1_000_000), Some(span(Duration::ZERO, ms(1))));
}

#[test]
fn host_time_is_clipped_to_the_window_and_counted_once_in_any_order()
{
    // Holds of several CPUs, out of order, two of them overlapping.
    let window = span(ms(100), ms(1000));
    let holds = [
        span(ms(550), ms(100)),
        span(ms(1050), ms(200)),
        span(ms(50), ms(100)),
        span(ms(500), ms(100)),
    ];
    assert_eq!(
        host_within(&holds, window),
        ms(50).saturating_add(ms(150)).saturating_add(ms(50))
    );
    assert_eq!(span(ms(1050), ms(200)).within(window), ms(50));
}

#[test]
fn a_call_is_excused_only_when_the_host_time_inside_it_brings_it_within_the_bound()
{
    let call = span(ms(1000), ms(500));
    assert!(excused(call, ms(200), ms(300)));
    assert!(!excused(call, ms(199), ms(300)));
    // A call within the bound is never excused: it is judged, and passes.
    assert!(!excused(span(ms(0), ms(300)), ms(300), ms(300)));
}

#[test]
fn the_path_held_time_of_one_cpu_is_its_holds_inside_the_call_counted_once()
{
    let call = span(ms(1000), ms(500));
    // Two holds overlapping by 40 ms, given out of order, and holds that start
    // before the call and end after it.
    let cpu = [
        span(ms(1080), ms(120)),
        span(ms(1000), ms(120)),
        span(ms(900), ms(150)),
        span(ms(1450), ms(900)),
    ];
    assert_eq!(path_held(&[&cpu], call), ms(200).saturating_add(ms(50)));
    assert_eq!(path_held(&[&cpu], call), host_within(&cpu, call));
}

#[test]
fn the_path_held_time_is_the_time_every_cpu_of_the_path_was_held()
{
    let call = span(ms(1000), ms(500));
    let a = [span(ms(1000), ms(300))];
    let b = [span(ms(1150), ms(300))];
    let c = [span(ms(1100), ms(100)), span(ms(1250), ms(100))];
    // a and b hold [1150, 1300) together; c adds [1150, 1200) and [1250, 1300).
    assert_eq!(path_held(&[&a, &b], call), ms(150));
    assert_eq!(path_held(&[&b, &a], call), ms(150));
    assert_eq!(path_held(&[&a, &b, &c], call), ms(100));
}

#[test]
fn a_path_with_a_cpu_the_host_did_not_hold_or_no_cpu_excuses_nothing()
{
    let call = span(ms(1000), ms(500));
    let held = [span(ms(1000), ms(500))];
    assert_eq!(path_held(&[&held, &[]], call), Duration::ZERO);
    assert_eq!(path_held(&[], call), Duration::ZERO);
    // A hold that ends where the call starts is outside it.
    assert_eq!(path_held(&[&[span(ms(0), ms(1000))]], call), Duration::ZERO);
}

#[test]
fn calls_are_never_judged_when_fewer_than_the_minimum()
{
    // One slow call in the window and nothing else, no hold seen: the
    // shortfall is the kernel's, never a judgement of the one call.
    let window = span(ms(300), ms(2400));
    let one = [span(ms(1600), us(8051))];
    assert_eq!(
        judge_one(&one, &[], window),
        CallVerdict::TooFew {
            judged: 1,
            ran: ms(2400).saturating_sub(us(8051)),
            host: Duration::ZERO,
            cause: Shortfall::Kernel,
        }
    );
}

#[test]
fn a_shortfall_over_held_cpus_is_the_hosts()
{
    // The host held the CPUs for all but 1050 ms of the window and the probe
    // made one call.
    let window = span(ms(300), ms(2400));
    let holds = [span(ms(310), ms(1300)), span(ms(1640), ms(50))];
    let one = [span(ms(1600), us(8051))];
    assert_eq!(
        judge_one(&one, &holds, window),
        CallVerdict::TooFew {
            judged: 1,
            ran: ms(1050),
            host: ms(1350),
            cause: Shortfall::Time,
        }
    );
}

#[test]
fn a_probe_a_hold_kept_out_of_all_but_microseconds_of_its_window_is_the_hosts()
{
    // The host held the CPUs from before the window opened to 12 us before
    // its end, and the probe made no call.
    let window = span(ms(300), ms(2100));
    let holds = [span(ms(250), ms(2150).saturating_sub(us(12)))];
    assert_eq!(
        judge_one(&[], &holds, window),
        CallVerdict::TooFew {
            judged: 0,
            ran: us(12),
            host: ms(2100).saturating_sub(us(12)),
            cause: Shortfall::Time,
        }
    );
}

#[test]
fn a_probe_that_made_no_call_over_a_running_cpu_is_the_kernels()
{
    let window = span(ms(300), ms(2100));
    assert!(matches!(
        judge_one(&[], &[], window),
        CallVerdict::TooFew {
            judged: 0,
            cause: Shortfall::Kernel,
            ..
        }
    ));
}

#[test]
fn a_probe_one_call_short_over_a_running_cpu_is_the_kernels()
{
    let window = span(ms(0), ms(2400));
    let nine = calls(9, ms(0), ms(200), us(500));
    assert!(matches!(
        judge_one(&nine, &[], window),
        CallVerdict::TooFew {
            judged: 9,
            cause: Shortfall::Kernel,
            ..
        }
    ));
}

#[test]
fn a_shortfall_with_the_cpus_running_most_of_the_window_is_the_kernels()
{
    let window = span(ms(0), ms(2400));
    let holds = [span(ms(100), ms(200))];
    let few = calls(5, ms(0), ms(400), us(500));
    assert!(matches!(
        judge_one(&few, &holds, window),
        CallVerdict::TooFew {
            judged: 5,
            cause: Shortfall::Kernel,
            ..
        }
    ));
}

// Sighting (#1480, PR 2095's riscv64 4-CPU svctest boots): the host stalled
// the probe for 0.9 s of a 2.5 s window and 8 calls were left, which failed
// the phase though the kernel had run the probe well in the time it had. A
// second run of the load makes up the calls the holds took.
#[test]
fn a_second_run_makes_up_the_calls_a_held_run_lost()
{
    let window = span(ms(300), ms(2400));
    let holds = [span(ms(400), ms(1500))];
    let first = calls(8, ms(1950), ms(90), us(500));
    let held = judge_one(&first, &holds, window);
    assert_eq!(
        held,
        CallVerdict::TooFew {
            judged: 8,
            ran: ms(896),
            host: ms(1500),
            cause: Shortfall::Time,
        }
    );
    let second = calls(25, ms(300), ms(90), us(700));
    assert_eq!(
        judge_calls(
            &[run(&first, &[&holds], window), run(&second, &[], window)],
            &RULES,
        ),
        CallVerdict::Judged {
            slowest: us(700),
            judged: 33,
            within: true,
        }
    );
}

#[test]
fn runs_short_over_enough_time_outside_holds_are_the_kernels()
{
    // Two runs each held for 1.1 s of 2.4 s: 2.6 s outside the holds in all,
    // 2597 ms outside the calls too, over which the probe made six calls.
    let window = span(ms(0), ms(2400));
    let holds = [span(ms(500), ms(1100))];
    let three = calls(3, ms(0), ms(100), us(500));
    let held: [&[Span]; 1] = [&holds];
    let runs = [run(&three, &held, window), run(&three, &held, window)];
    assert_eq!(
        judge_calls(&runs, &RULES),
        CallVerdict::TooFew {
            judged: 6,
            ran: ms(2597),
            host: ms(2200),
            cause: Shortfall::Kernel,
        }
    );
    // The same time over three runs owes each run's start too, and is short.
    let runs = [
        run(&three, &held, window),
        run(&three, &held, window),
        run(&three, &[], span(ms(0), ms(100))),
    ];
    assert!(matches!(
        judge_calls(&runs, &RULES),
        CallVerdict::TooFew {
            judged: 9,
            cause: Shortfall::Time,
            ..
        }
    ));
}

// Review of PR #2100 at 92f70f4db: holds that excuse most of the calls leave
// few judged while the time outside them passes what the rules owe. The probe
// made its calls, so the shortfall is not the kernel's, and another run of
// the load is made, not a failure put down to the kernel.
#[test]
fn calls_made_but_excused_by_holds_are_no_shortfall_of_the_kernels()
{
    let window = span(ms(0), ms(3600));
    let mut all = calls(8, ms(0), ms(10), us(500));
    let slow = calls(4, ms(100), ms(400), ms(320));
    let holds: Vec<Span> = slow.iter().map(|c| span(c.at, ms(30))).collect();
    all.extend(slow);
    assert_eq!(
        judge_one(&all, &holds, window),
        CallVerdict::TooFew {
            judged: 8,
            ran: ms(3600 - 120 - 4 - 4 * 290),
            host: ms(120),
            cause: Shortfall::Time,
        }
    );
}

#[test]
fn a_hold_excuses_calls_of_its_own_run_only()
{
    // The first run's hold spans the moment of the second run's slow call,
    // whose own run saw no hold: the call stays and fails the bound.
    let window = span(ms(0), ms(2400));
    let first = calls(10, ms(1000), ms(100), us(500));
    let holds = [span(ms(100), ms(600))];
    let slow = [span(ms(200), ms(500))];
    assert_eq!(
        judge_calls(
            &[run(&first, &[&holds], window), run(&slow, &[], window)],
            &RULES,
        ),
        CallVerdict::Judged {
            slowest: ms(500),
            judged: 11,
            within: false,
        }
    );
}

#[test]
fn more_than_one_in_the_share_left_out_is_too_many()
{
    // Ten calls judged, eleven past the bound excused out of twenty-one made:
    // past one in two.
    let window = span(ms(0), ms(2400));
    let mut made = calls(10, ms(1000), ms(100), us(500));
    made.extend(calls(11, ms(100), ms(10), ms(320)));
    let holds = [span(ms(90), ms(500))];
    assert_eq!(
        judge_one(&made, &holds, window),
        CallVerdict::TooManyLeftOut {
            judged: 10,
            left_out: 11,
            made: 21,
        }
    );
}

#[test]
fn one_in_the_share_left_out_is_judged()
{
    // Ten judged and ten excused out of twenty: one in two, at the bound.
    let window = span(ms(0), ms(2400));
    let mut made = calls(10, ms(1000), ms(100), us(500));
    made.extend(calls(10, ms(100), ms(10), ms(320)));
    let holds = [span(ms(90), ms(500))];
    assert_eq!(
        judge_one(&made, &holds, window),
        CallVerdict::Judged {
            slowest: us(500),
            judged: 10,
            within: true,
        }
    );
}

#[test]
fn calls_past_the_bound_the_host_time_inside_accounts_for_are_left_out()
{
    let window = span(ms(0), ms(2400));
    // Twenty calls of 400 us, and two of 500 ms, each inside a hold.
    let mut all = calls(20, ms(0), ms(50), us(400));
    let slow = calls(2, ms(1100), ms(600), ms(500));
    let holds: Vec<Span> = slow.iter().map(|c| span(c.at, ms(510))).collect();
    all.extend(slow);
    assert_eq!(
        judge_one(&all, &holds, window),
        CallVerdict::Judged {
            slowest: us(400),
            judged: 20,
            within: true,
        }
    );
}

#[test]
fn calls_within_the_bound_stay_judged_under_any_hold()
{
    let window = span(ms(0), ms(2400));
    let all = calls(12, ms(0), ms(50), us(400));
    let holds = [span(ms(0), ms(2400))];
    assert!(matches!(
        judge_one(&all, &holds, window),
        CallVerdict::Judged {
            judged: 12,
            within: true,
            ..
        }
    ));
}

// #2227: the stall watcher left out every slow call a stall overlapped, so a
// call guest work held past the bound passed when a short hold of the host
// fell inside it. A hold now excuses only its own time.
#[test]
fn a_call_past_the_bound_by_more_than_the_host_time_inside_it_stays_and_fails()
{
    let window = span(ms(0), ms(2400));
    let mut all = calls(29, ms(0), ms(70), ms(20));
    all.push(span(ms(2050), ms(500)));
    let holds = [span(ms(2100), ms(150))];
    assert_eq!(
        judge_one(&all, &holds, window),
        CallVerdict::Judged {
            slowest: ms(500),
            judged: 30,
            within: false,
        }
    );
}

#[test]
fn a_call_the_host_held_on_every_cpu_of_its_path_is_excused()
{
    let (all, window) = one_slow_call();
    // The host held both CPUs of the path together for 200 ms inside the call:
    // no CPU could run it, so that time is the host's, and the call is within
    // the bound without it.
    let a = [span(ms(1000), ms(250))];
    let b = [span(ms(1050), ms(250))];
    assert!(matches!(
        judge_path(&all, &[&a, &b], window),
        CallVerdict::Judged {
            judged: 20,
            within: true,
            ..
        }
    ));
}

// Review of PR #2253 at 30a3796c1: the holds of every CPU merged into one
// cover most of a window at 16 or 128 CPUs, where idle CPUs' halts are held,
// so a call that guest work delayed was excused. Sixty-four CPUs each held
// 10 ms at a different moment inside a 500 ms call cover over 600 ms
// together, and excuse nothing.
#[test]
fn holds_of_many_cpus_at_different_moments_inside_a_call_excuse_nothing()
{
    let (all, window) = one_slow_call();
    let many: Vec<Vec<Span>> = (0..64)
        .map(|k| {
            vec![span(
                ms(1000).saturating_add(us(7800).saturating_mul(k)),
                ms(10),
            )]
        })
        .collect();
    let path: Vec<&[Span]> = many.iter().map(Vec::as_slice).collect();
    assert_eq!(judge_path(&all, &path, window), SLOW_CALL_FAILS);
}

// Review of PR #2253 at 24d91410c, the mirror of the one above: the call's
// excuse was the host time of the one CPU that held the most. A 250 ms hold
// of one CPU of the path, while another CPU of it ran guest work that delayed
// the call, excused that guest work. It excuses nothing.
#[test]
fn one_cpus_long_hold_while_another_cpu_of_the_path_ran_excuses_nothing()
{
    let (all, window) = one_slow_call();
    let idle = [span(ms(1100), ms(250))];
    let running: [Span; 0] = [];
    assert_eq!(
        judge_path(&all, &[&running, &idle], window),
        SLOW_CALL_FAILS
    );
}

// Review of PR #2253 at 24d91410c: the probe's CPU held 120 ms and logd's
// 120 ms inside a call, at different moments, may have delayed it by 240 ms,
// past its 200 ms excess, and the call stays judged and fails. That is the
// rule's safe side: the two CPUs' holds at different moments are as well the
// holds of a call that guest work on the other CPU delayed meanwhile, which
// the next test shows.
#[test]
fn holds_of_two_cpus_of_the_path_at_different_moments_leave_the_call_judged()
{
    let (all, window) = one_slow_call();
    let probe = [span(ms(1000), ms(120))];
    let logd = [span(ms(1300), ms(120))];
    assert_eq!(path_held(&[&probe, &logd], all[20]), Duration::ZERO);
    assert_eq!(judge_path(&all, &[&probe, &logd], window), SLOW_CALL_FAILS);
}

// The mirror of the review's proposed fix at 24d91410c, the probe CPU's holds
// with those of the one other CPU that adds the most: a call that guest work
// delayed on logd's CPU by 200 ms while the probe's CPU was held for 120 ms
// and an idle CPU for 120 ms after it would be excused. It stays judged.
#[test]
fn the_probe_cpus_hold_and_another_cpus_at_different_moments_excuse_no_guest_delay()
{
    let (all, window) = one_slow_call();
    let probe = [span(ms(1000), ms(120))];
    let logd: [Span; 0] = [];
    let idle = [span(ms(1130), ms(120))];
    assert_eq!(
        judge_path(&all, &[&probe, &logd, &idle], window),
        SLOW_CALL_FAILS
    );
}

// The rule's one limit, the late-tick record's under TCG without icount: a
// hold of QEMU's main-loop thread delays every vCPU's tick at once, so it
// reads as a hold of every CPU of the path though the guest ran through it.
// Guest work that needs no tick and coincides with the hold is excused, at
// most the hold's length: a call 200 ms past its bound is excused over a
// 200 ms main-loop hold, and judged over one a microsecond shorter.
#[test]
fn a_tcg_main_loop_hold_reads_as_every_cpus_and_excuses_at_most_its_length()
{
    let (all, window) = one_slow_call();
    let held = |took: Duration| [span(ms(1100), took)];
    let main_loop = held(ms(200));
    assert_eq!(
        path_held(&[&main_loop, &main_loop, &main_loop], all[20]),
        ms(200)
    );
    assert!(matches!(
        judge_path(&all, &[&main_loop, &main_loop, &main_loop], window),
        CallVerdict::Judged {
            judged: 20,
            within: true,
            ..
        }
    ));
    let shorter = held(ms(200).saturating_sub(us(1)));
    assert_eq!(
        judge_path(&all, &[&shorter, &shorter, &shorter], window),
        SLOW_CALL_FAILS
    );
}

// A shortfall under holds of only some CPUs of the path counts their time as
// time the probe ran: the rule's safe side puts it down to the kernel.
#[test]
fn a_shortfall_under_holds_of_some_cpus_of_the_path_is_the_kernels()
{
    let window = span(ms(0), ms(2400));
    let few = calls(5, ms(0), ms(100), us(400));
    let held = [span(ms(0), ms(2400))];
    let running: [Span; 0] = [];
    assert!(matches!(
        judge_path(&few, &[&held, &running], window),
        CallVerdict::TooFew {
            judged: 5,
            cause: Shortfall::Kernel,
            ..
        }
    ));
    assert!(matches!(
        judge_path(&few, &[&held, &held], window),
        CallVerdict::TooFew {
            judged: 5,
            cause: Shortfall::Time,
            ..
        }
    ));
}

/// The fair queue's turn on the probe's CPU under the mixed load on a
/// machine of one CPU, besides the probe: the seven spinners and the seven
/// callers at the default level's 10 ticks of 1 ms, and logd's 18.
const ONE_CPU_TURN: Duration = Duration::from_millis(158);

/// The same at two CPUs or more, where two spinners are pinned beside the
/// probe and every caller and logd may queue there.
const MANY_CPU_TURN: Duration = Duration::from_millis(108);

/// The rules the phase judges the mixed load's logd calls by where the
/// probe's CPU queues `turn`.
fn rules_for(turn: Duration) -> CallRules
{
    CallRules {
        bound: ms(395),
        min_calls: 10,
        round: round_bound(ms(10), turn, ms(1)),
        start: start_bound(turn, ms(1)),
        left_out_share: 2,
    }
}

#[test]
fn the_bounds_follow_the_kernels_tail_bound_for_the_layout()
{
    // A sleep of 10 ms, its tick, and two turns and a tick at the tail.
    assert_eq!(wake_bound(ms(10), ONE_CPU_TURN, ms(1)), ms(328));
    assert_eq!(round_bound(ms(10), ONE_CPU_TURN, ms(1)), ms(656));
    assert_eq!(start_bound(ONE_CPU_TURN, ms(1)), ms(1269));
    assert_eq!(round_bound(ms(10), MANY_CPU_TURN, ms(1)), ms(456));
    assert_eq!(start_bound(MANY_CPU_TURN, ms(1)), ms(869));
}

// Sighting (#2292, the v0.1.6 release host runs at d3e7c127e): at one CPU the
// probe made six logd calls in a 2.5 s window, a round every 361 ms, inside
// the kernel's bound for a queue of seven spinners, seven callers and logd,
// and the shortfall rule, 2 s outside the holds whatever the layout, put it
// down to the kernel and failed the phase. The bound owes ten rounds only
// over more time than a window: the run is a shortfall of time, which a
// second run of the load makes up.
#[test]
fn a_one_cpu_run_within_the_kernels_bound_runs_again_and_two_are_judged()
{
    let six = calls(6, ms(616), ms(361), us(16));
    let holds = [span(ms(1500), us(1052))];
    let window = span(ms(300), us(2_533_026));
    let rules = rules_for(ONE_CPU_TURN);
    assert!(matches!(
        judge_calls(&[run(&six, &[&holds], window)], &rules),
        CallVerdict::TooFew {
            judged: 6,
            cause: Shortfall::Time,
            ..
        }
    ));
    assert_eq!(
        judge_calls(
            &[run(&six, &[&holds], window), run(&six, &[&holds], window)],
            &rules
        ),
        CallVerdict::Judged {
            slowest: us(16),
            judged: 12,
            within: true,
        }
    );
}

#[test]
fn a_probe_below_the_kernels_bound_over_enough_runs_is_the_kernels()
{
    // Three calls a run at two CPUs or more, where the bound owes a round
    // every 456 ms: three runs of 2.4 s owe ten rounds and three starts.
    let rules = rules_for(MANY_CPU_TURN);
    let window = span(ms(300), ms(2400));
    let three = calls(3, ms(400), ms(700), us(30));
    let runs = [
        run(&three, &[], window),
        run(&three, &[], window),
        run(&three, &[], window),
    ];
    assert!(matches!(
        judge_calls(&runs, &rules),
        CallVerdict::TooFew {
            judged: 9,
            cause: Shortfall::Kernel,
            ..
        }
    ));
    let two = runs.get(..2).unwrap_or_default();
    assert!(matches!(
        judge_calls(two, &rules),
        CallVerdict::TooFew {
            judged: 6,
            cause: Shortfall::Time,
            ..
        }
    ));
}

#[test]
fn the_probes_pauses_are_out_of_the_time_it_ran()
{
    let window = span(ms(0), ms(2400));
    let five = calls(5, ms(0), ms(400), us(500));
    let paused = Run {
        paused: ms(500),
        ..run(&five, &[], window)
    };
    assert_eq!(
        judge_calls(&[paused], &RULES),
        CallVerdict::TooFew {
            judged: 5,
            ran: ms(1900).saturating_sub(us(2500)),
            host: Duration::ZERO,
            cause: Shortfall::Time,
        }
    );
    assert!(matches!(
        judge_calls(&[run(&five, &[], window)], &RULES),
        CallVerdict::TooFew {
            cause: Shortfall::Kernel,
            ..
        }
    ));
}

#[test]
fn one_call_past_the_bound_that_no_hold_overlaps_fails()
{
    // Twenty-nine calls of 20 ms, within the bound, and one the kernel held
    // past it, with no hold seen.
    let window = span(ms(0), ms(2400));
    let mut all = calls(29, ms(0), ms(70), ms(20));
    all.push(span(ms(2050), ms(301)));
    assert_eq!(
        judge_one(&all, &[], window),
        CallVerdict::Judged {
            slowest: ms(301),
            judged: 30,
            within: false,
        }
    );
}

#[test]
fn calls_at_the_bound_are_within_it()
{
    let window = span(ms(0), ms(2400));
    let all = calls(12, ms(0), ms(150), ms(300));
    assert_eq!(
        judge_one(&all, &[], window),
        CallVerdict::Judged {
            slowest: ms(300),
            judged: 12,
            within: true,
        }
    );
}

#[test]
fn quantile_takes_the_nearest_rank()
{
    let took = [us(5), us(1), us(4), us(2), us(3)];
    assert_eq!(quantile(&took, 50), us(3));
    assert_eq!(quantile(&took, 100), us(5));
    assert_eq!(quantile(&took, 90), us(5));
    assert_eq!(quantile(&[], 50), Duration::ZERO);
}

/// The witness's rate over the probe's window of the riscv64 release boot
/// that failed `fair_load` at master 7550829b5 (CI run 47725169239).
const CI_RATE: Rate = Rate {
    steps: 402_520,
    over: Duration::from_micros(2_350_302),
};

const TIMED_RULES: TimedRules = TimedRules {
    slow: Duration::from_millis(2),
    miss_share: 4,
    held: Duration::from_millis(25),
    median: Duration::from_millis(1),
    stalls_max: 3,
};

/// A hold of the probe's CPU over every call the tests below start at 0.
const HELD: [Span; 1] = [Span {
    at: Duration::ZERO,
    took: Duration::from_secs(1),
}];

fn call(took: Duration, advanced: u64) -> WitnessedCall
{
    WitnessedCall {
        at: Duration::ZERO,
        took,
        advanced,
    }
}

/// A call the kernel delayed by running a spinner for `held` of it.
fn miss(took: Duration, held: Duration) -> WitnessedCall
{
    call(took, CI_RATE.steps_over(held))
}

/// `n` calls of `took` each over which the witness advanced at its rate.
fn quick(n: usize, took: Duration) -> Vec<WitnessedCall>
{
    vec![miss(took, took); n]
}

#[test]
fn the_rate_converts_a_length_to_steps_and_steps_back_to_a_length()
{
    assert_eq!(CI_RATE.steps_over(us(11_104)), 1901);
    assert_eq!(CI_RATE.steps_over(us(2026)), 346);
    assert_eq!(CI_RATE.steps_over(Duration::ZERO), 0);
    let held = CI_RATE.time_of(CI_RATE.steps_over(ms(10)));
    assert!(
        held <= ms(10) && held > ms(10).saturating_sub(us(10)),
        "{held:?}"
    );
    assert_eq!(CI_RATE.time_of(0), Duration::ZERO);
    assert_eq!(CI_RATE.time_of(CI_RATE.steps), CI_RATE.over);
}

#[test]
fn a_rate_of_no_step_gives_any_step_the_longest_time()
{
    let still = Rate {
        steps: 0,
        over: ms(2000),
    };
    assert_eq!(still.steps_over(ms(10)), 0);
    assert_eq!(still.time_of(1), Duration::MAX);
    assert_eq!(still.time_of(0), Duration::MAX);
}

// Defect caught (#1480, master 7550829b5, riscv64 release svctest): a call
// the kernel delayed by one turn of a spinner, the D term of
// core/kernel/docs/scheduler.md § Service Call Latency, took 11104 us and
// failed a 5 ms bound the design does not give. It holds about 10.6 ms of
// spinner time, inside the 25 ms of the two spinners' turns.
#[test]
fn the_ci_kernel_miss_holds_one_spinner_turn_and_is_within_the_rules()
{
    let slow = classify(call(us(11_104), 1812), CI_RATE, &[], &TIMED_RULES);
    assert_eq!(slow.cause, SlowCause::KernelMiss);
    assert_eq!(slow.expected, 1901);
    assert_eq!(
        classify(call(us(11_104), 1812), CI_RATE, &HELD, &TIMED_RULES).cause,
        SlowCause::KernelMiss
    );
    assert!(
        slow.held > us(10_500) && slow.held < us(10_700),
        "{:?}",
        slow.held
    );
    let stall = classify(call(us(2026), 0), CI_RATE, &HELD, &TIMED_RULES);
    assert_eq!(stall.cause, SlowCause::HostStall);
    // A call the host held whole expects no step of the witness.
    assert_eq!(stall.expected, 0);
    assert_eq!(stall.host, us(2026));
    let mut calls = quick(98, us(150));
    calls.push(call(us(11_104), 1812));
    calls.push(call(us(2026), 0));
    assert!(matches!(
        judge_timed(&calls, CI_RATE, &HELD, &TIMED_RULES),
        TimedVerdict::Within { judged: 99, .. }
    ));
}

#[test]
fn a_slow_call_is_a_kernel_miss_from_a_quarter_of_its_expected_steps()
{
    let took = ms(4);
    let expected = CI_RATE.steps_over(took);
    let at = expected.div_ceil(4);
    assert_eq!(
        classify(call(took, at), CI_RATE, &[], &TIMED_RULES).cause,
        SlowCause::KernelMiss
    );
    assert_eq!(
        classify(call(took, at - 1), CI_RATE, &[], &TIMED_RULES).cause,
        SlowCause::GuestStall
    );
}

// Defect caught: a call's expected steps taken over its whole length, host
// holds included, so a host hold over most of a call hid a kernel miss of any
// size as a guest stall, which the held bound never judged.
#[test]
fn a_kernel_miss_inside_a_long_host_hold_is_judged_by_the_time_it_held()
{
    // 200 ms of host hold and 50 ms of spinner time the kernel ran.
    let hold = [Span {
        at: Duration::ZERO,
        took: ms(200),
    }];
    let long = miss(ms(250), ms(50));
    let slow = classify(long, CI_RATE, &hold, &TIMED_RULES);
    assert_eq!(slow.cause, SlowCause::KernelMiss);
    assert_eq!(slow.host, ms(200));
    assert_eq!(slow.expected, CI_RATE.steps_over(ms(50)));
    let mut calls = quick(98, us(150));
    calls.push(long);
    assert!(matches!(
        judge_timed(&calls, CI_RATE, &hold, &TIMED_RULES),
        TimedVerdict::HeldPast { took, .. } if took == ms(250)
    ));
    // The same hold with no step of the witness is the host's.
    assert_eq!(
        classify(call(ms(201), 0), CI_RATE, &hold, &TIMED_RULES).cause,
        SlowCause::HostStall
    );
}

#[test]
fn only_calls_past_slow_are_classed()
{
    let calls = [call(ms(2), 0), call(us(2001), 0), call(ms(3), 1000)];
    let classed: Vec<_> = slow_calls(&calls, CI_RATE, &HELD, &TIMED_RULES)
        .map(|c| c.took)
        .collect();
    assert_eq!(classed, [us(2001), ms(3)]);
}

#[test]
fn a_kernel_miss_the_host_also_lengthened_is_judged_by_the_time_it_held()
{
    let mut calls = quick(98, us(150));
    calls.push(miss(ms(80), ms(22)));
    assert!(matches!(
        judge_timed(&calls, CI_RATE, &HELD, &TIMED_RULES),
        TimedVerdict::Within { judged: 99, .. }
    ));
}

#[test]
fn a_kernel_miss_that_held_more_than_the_spinners_turns_fails()
{
    let mut calls = quick(98, us(150));
    calls.push(miss(ms(12), ms(10)));
    calls.push(miss(ms(30), ms(28)));
    let TimedVerdict::HeldPast { took, held } = judge_timed(&calls, CI_RATE, &HELD, &TIMED_RULES)
    else
    {
        panic!("a miss that held 28 ms passed");
    };
    assert_eq!(took, ms(30));
    assert!(held > ms(27) && held <= ms(28), "{held:?}");
}

#[test]
fn a_kernel_miss_at_the_held_bound_is_within_it()
{
    let rate = Rate {
        steps: 1000,
        over: ms(1000),
    };
    let mut calls = vec![call(us(150), 0); 98];
    calls.push(call(ms(25), 25));
    assert!(matches!(
        judge_timed(&calls, rate, &HELD, &TIMED_RULES),
        TimedVerdict::Within { .. }
    ));
    calls.push(call(ms(26), 26));
    assert_eq!(
        judge_timed(&calls, rate, &HELD, &TIMED_RULES),
        TimedVerdict::HeldPast {
            took: ms(26),
            held: ms(26)
        }
    );
}

#[test]
fn more_host_stalls_than_the_rules_tolerate_fail()
{
    let mut calls = quick(90, us(150));
    calls.extend([call(ms(3), 0); 3]);
    assert!(matches!(
        judge_timed(&calls, CI_RATE, &HELD, &TIMED_RULES),
        TimedVerdict::Within { judged: 90, .. }
    ));
    calls.push(call(ms(3), 0));
    assert_eq!(
        judge_timed(&calls, CI_RATE, &HELD, &TIMED_RULES),
        TimedVerdict::TooManyStalls { stalls: 4 }
    );
}

#[test]
fn host_stalls_are_left_out_of_the_quantiles()
{
    let mut calls = quick(10, us(150));
    calls.extend([call(ms(50), 0); 3]);
    assert_eq!(
        judge_timed(&calls, CI_RATE, &HELD, &TIMED_RULES),
        TimedVerdict::Within {
            judged: 10,
            p90: us(150),
            median: us(150)
        }
    );
}

#[test]
fn a_p90_past_slow_fails_though_each_miss_held_little()
{
    let mut calls = quick(17, us(150));
    calls.extend(quick(3, ms(3)));
    assert_eq!(
        judge_timed(&calls, CI_RATE, &HELD, &TIMED_RULES),
        TimedVerdict::P90Past { p90: ms(3) }
    );
}

#[test]
fn a_median_past_its_bound_fails()
{
    let calls = quick(20, us(1500));
    assert_eq!(
        judge_timed(&calls, CI_RATE, &HELD, &TIMED_RULES),
        TimedVerdict::MedianPast { median: us(1500) }
    );
}

#[test]
fn no_call_left_to_judge_fails()
{
    assert_eq!(
        judge_timed(&[], CI_RATE, &HELD, &TIMED_RULES),
        TimedVerdict::NoneJudged
    );
    assert_eq!(
        judge_timed(
            &[call(ms(3), 0), call(ms(4), 0)],
            CI_RATE,
            &HELD,
            &TIMED_RULES
        ),
        TimedVerdict::NoneJudged
    );
}

#[test]
fn a_witness_that_took_no_step_judges_nothing()
{
    let still = Rate {
        steps: 0,
        over: ms(2000),
    };
    assert_eq!(
        judge_timed(&quick(20, us(150)), still, &HELD, &TIMED_RULES),
        TimedVerdict::WitnessStill
    );
}

#[test]
fn spinners_past_those_beside_the_probe_go_in_turn_to_the_cpus_below_it()
{
    let cpus: Vec<u32> = (0..7).map(|n| spinner_cpu(n, 2, 3)).collect();
    assert_eq!(cpus, [3, 3, 0, 1, 2, 0, 1]);
    let two: Vec<u32> = (0..7).map(|n| spinner_cpu(n, 2, 1)).collect();
    assert_eq!(two, [1, 1, 0, 0, 0, 0, 0]);
}

// Review of PR #2200 at 4a2a33ead: a held bound of two spinner turns, the
// spinners pinned beside the probe at 2 CPUs or more, fails a kernel within
// its bound on the one-CPU cell, where every spinner is at the probe CPU's
// tail and D allows a turn of each.
#[test]
fn every_spinner_is_beside_the_probe_on_one_cpu_and_the_held_bound_counts_each()
{
    assert_eq!(spinners_beside(7, 2, 3), 2);
    assert_eq!(spinners_beside(7, 2, 1), 2);
    assert_eq!(spinners_beside(7, 2, 0), 7);
    assert_eq!(held_bound(2, ms(10)), ms(25));
    assert_eq!(held_bound(7, ms(10)), us(87_500));
    assert_eq!(held_bound(0, ms(10)), Duration::ZERO);
}

/// A call of `took` from `at` over which the witness took no step.
fn still_at(at: Duration, took: Duration) -> WitnessedCall
{
    WitnessedCall {
        at,
        took,
        advanced: 0,
    }
}

// #2227: the witness alone put every slow call over which it took no step
// down to the host, so kernel time with interrupts masked on the probe's CPU,
// which stops the witness as a host hold does, was left out as a host stall.
#[test]
fn a_still_witness_call_no_hold_accounts_for_is_a_guest_stall_and_judged()
{
    let lone = classify(still_at(ms(10), ms(3)), CI_RATE, &[], &TIMED_RULES);
    assert_eq!(lone.cause, SlowCause::GuestStall);
    assert_eq!(lone.host, Duration::ZERO);
    let mut calls = quick(17, us(150));
    calls.extend([still_at(ms(10), ms(3)); 3]);
    assert_eq!(
        judge_timed(&calls, CI_RATE, &[], &TIMED_RULES),
        TimedVerdict::P90Past { p90: ms(3) }
    );
    assert!(matches!(
        judge_timed(&calls, CI_RATE, &[span(ms(10), ms(3))], &TIMED_RULES),
        TimedVerdict::Within { judged: 17, .. }
    ));
}

#[test]
fn a_hold_short_of_a_calls_excess_leaves_it_a_guest_stall()
{
    // A call of 8 ms: 3 ms of hold inside it leave 5 ms, past 2 ms; 6.5 ms
    // leave 1.5 ms.
    let slow = still_at(ms(10), ms(8));
    let short = classify(slow, CI_RATE, &[span(ms(12), ms(3))], &TIMED_RULES);
    assert_eq!(short.cause, SlowCause::GuestStall);
    assert_eq!(short.host, ms(3));
    let long = classify(slow, CI_RATE, &[span(ms(11), us(6500))], &TIMED_RULES);
    assert_eq!(long.cause, SlowCause::HostStall);
    // A hold that ended before the call excuses none of it.
    let before = classify(slow, CI_RATE, &[span(ms(0), us(9999))], &TIMED_RULES);
    assert_eq!(before.cause, SlowCause::GuestStall);
}

#[test]
fn guest_stalls_count_toward_no_host_stall_limit()
{
    let mut calls = quick(90, us(150));
    calls.extend([still_at(ms(10), ms(3)); 5]);
    assert!(matches!(
        judge_timed(&calls, CI_RATE, &[], &TIMED_RULES),
        TimedVerdict::Within { judged: 95, .. }
    ));
}
