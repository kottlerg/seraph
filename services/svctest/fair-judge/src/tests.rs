// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/fair-judge/src/tests.rs

//! Host tests of the judgement of calls, the stall cover, the judgement of
//! timed calls under a witness, and the quantile.

use std::time::Duration;

use super::{
    CallRules, CallVerdict, Rate, Run, Shortfall, SlowCause, Span, TimedRules, TimedVerdict,
    WitnessedCall, classify, held_bound, judge_calls, judge_timed, quantile, slow_calls,
    spinner_cpu, spinners_beside, stalled_within,
};

fn ms(n: u64) -> Duration
{
    Duration::from_millis(n)
}

fn us(n: u64) -> Duration
{
    Duration::from_micros(n)
}

fn span(at: Duration, took: Duration) -> Span
{
    Span { at, took }
}

const RULES: CallRules = CallRules {
    bound: Duration::from_millis(300),
    min_calls: 10,
    slow: Duration::from_millis(2),
    ran_for: Duration::from_millis(2000),
    left_out_share: 2,
};

/// `n` calls of `took` each, one every `every` from `from`.
fn calls(n: u32, from: Duration, every: Duration, took: Duration) -> Vec<Span>
{
    (0..n)
        .map(|k| span(from.saturating_add(every.saturating_mul(k)), took))
        .collect()
}

/// Judge the calls of one run.
fn judge_one(calls: &[Span], stalls: &[Span], window: Span) -> CallVerdict
{
    judge_calls(
        &[Run {
            calls,
            stalls,
            other_stalls: &[],
            window,
        }],
        &RULES,
    )
}

/// Judge the calls of one run with the stalls of the probe's CPU and of the
/// other CPUs.
fn judge_cpus(calls: &[Span], stalls: &[Span], other_stalls: &[Span], window: Span) -> CallVerdict
{
    judge_calls(
        &[Run {
            calls,
            stalls,
            other_stalls,
            window,
        }],
        &RULES,
    )
}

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
fn stalled_time_is_clipped_to_the_window_and_counted_once()
{
    let window = span(ms(100), ms(1000));
    let stalls = [
        span(ms(50), ms(100)),
        span(ms(500), ms(100)),
        span(ms(550), ms(100)),
        span(ms(1050), ms(200)),
    ];
    assert_eq!(
        stalled_within(&stalls, window),
        ms(50).saturating_add(ms(150)).saturating_add(ms(50))
    );
    assert_eq!(span(ms(1050), ms(200)).within(window), ms(50));
}

#[test]
fn calls_are_never_judged_when_fewer_than_the_minimum()
{
    // One slow call in the window and nothing else, no stall seen: the
    // shortfall is the kernel's, never a judgement of the one call.
    let window = span(ms(300), ms(2400));
    let one = [span(ms(1600), us(8051))];
    assert_eq!(
        judge_one(&one, &[], window),
        CallVerdict::TooFew {
            judged: 1,
            ran: ms(2400),
            stalled: Duration::ZERO,
            cause: Shortfall::Kernel,
        }
    );
}

#[test]
fn a_shortfall_over_a_stalled_cpu_is_the_hosts()
{
    // The watcher saw stalls for all but 1050 ms of the window and the probe
    // made one call, which a stall overlaps.
    let window = span(ms(300), ms(2400));
    let stalls = [span(ms(310), ms(1300)), span(ms(1640), ms(50))];
    let one = [span(ms(1600), us(8051))];
    assert_eq!(
        judge_one(&one, &stalls, window),
        CallVerdict::TooFew {
            judged: 0,
            ran: ms(1050),
            stalled: ms(1350),
            cause: Shortfall::HostStalls,
        }
    );
}

#[test]
fn a_probe_a_stall_kept_out_of_all_but_microseconds_of_its_window_is_the_hosts()
{
    // The host held the probe's CPU from before the window opened to 12 us
    // before its end, and the probe made no call.
    let window = span(ms(300), ms(2100));
    let stalls = [span(ms(250), ms(2150).saturating_sub(us(12)))];
    assert_eq!(
        judge_one(&[], &stalls, window),
        CallVerdict::TooFew {
            judged: 0,
            ran: us(12),
            stalled: ms(2100).saturating_sub(us(12)),
            cause: Shortfall::HostStalls,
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
fn a_shortfall_with_the_cpu_running_most_of_the_window_is_the_kernels()
{
    let window = span(ms(0), ms(2400));
    let stalls = [span(ms(100), ms(200))];
    let few = calls(5, ms(0), ms(400), us(500));
    assert!(matches!(
        judge_one(&few, &stalls, window),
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
// second run of the load makes up the calls the stalls took.
#[test]
fn a_second_run_makes_up_the_calls_a_stalled_run_lost()
{
    let window = span(ms(300), ms(2400));
    let stalls = [span(ms(400), ms(1500))];
    let first = calls(8, ms(1950), ms(90), us(500));
    let stalled = judge_one(&first, &stalls, window);
    assert_eq!(
        stalled,
        CallVerdict::TooFew {
            judged: 8,
            ran: ms(900),
            stalled: ms(1500),
            cause: Shortfall::HostStalls,
        }
    );
    let second = calls(25, ms(300), ms(90), us(700));
    assert_eq!(
        judge_calls(
            &[
                Run {
                    calls: &first,
                    stalls: &stalls,
                    other_stalls: &[],
                    window,
                },
                Run {
                    calls: &second,
                    stalls: &[],
                    other_stalls: &[],
                    window,
                },
            ],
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
fn runs_short_over_enough_time_outside_stalls_are_the_kernels()
{
    // Two runs each stalled for 1.4 s of 2.4 s: 2 s outside the stalls in
    // all, over which the probe made six calls.
    let window = span(ms(0), ms(2400));
    let stalls = [span(ms(500), ms(1400))];
    let three = calls(3, ms(0), ms(100), us(500));
    let runs = [
        Run {
            calls: &three,
            stalls: &stalls,
            other_stalls: &[],
            window,
        },
        Run {
            calls: &three,
            stalls: &stalls,
            other_stalls: &[],
            window,
        },
    ];
    assert_eq!(
        judge_calls(&runs, &RULES),
        CallVerdict::TooFew {
            judged: 6,
            ran: ms(2000),
            stalled: ms(2800),
            cause: Shortfall::Kernel,
        }
    );
}

// Review of PR #2100 at 92f70f4db: short stalls that overlap most of the
// slow calls leave few judged while the time outside them passes 2 s. The
// probe made its calls, so the shortfall is the host's, and another run of
// the load is made, not a failure put down to the kernel.
#[test]
fn calls_made_but_left_out_by_stalls_are_the_hosts_shortfall()
{
    let window = span(ms(0), ms(2400));
    let mut all = calls(8, ms(0), ms(10), us(500));
    let slow = calls(22, ms(100), ms(100), ms(5));
    let stalls: Vec<Span> = slow.iter().map(|c| span(c.at, us(15_909))).collect();
    all.extend(slow);
    assert_eq!(
        judge_one(&all, &stalls, window),
        CallVerdict::TooFew {
            judged: 8,
            ran: ms(2400).saturating_sub(us(15_909).saturating_mul(22)),
            stalled: us(15_909).saturating_mul(22),
            cause: Shortfall::HostStalls,
        }
    );
}

#[test]
fn a_stall_leaves_out_calls_of_its_own_run_only()
{
    // The first run's stall spans the moment of the second run's slow call,
    // whose own run saw no stall: the call stays and fails the bound.
    let window = span(ms(0), ms(2400));
    let first = calls(10, ms(1000), ms(100), us(500));
    let stalls = [span(ms(100), ms(600))];
    let slow = [span(ms(200), ms(500))];
    assert_eq!(
        judge_calls(
            &[
                Run {
                    calls: &first,
                    stalls: &stalls,
                    other_stalls: &[],
                    window,
                },
                Run {
                    calls: &slow,
                    stalls: &[],
                    other_stalls: &[],
                    window,
                },
            ],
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
fn a_stall_of_another_cpu_leaves_out_the_slow_call_it_overlaps()
{
    // logd's CPU, not the probe's, was held over the slow call: the call is
    // left out, as one a stall of the probe's CPU overlaps is.
    let window = span(ms(0), ms(2400));
    let mut made = calls(12, ms(1000), ms(100), us(500));
    made.push(span(ms(300), ms(500)));
    let held = [span(ms(400), ms(200))];
    assert_eq!(
        judge_cpus(&made, &[], &held, window),
        CallVerdict::Judged {
            slowest: us(500),
            judged: 12,
            within: true,
        }
    );
}

#[test]
fn a_late_call_no_stall_of_any_cpu_overlaps_fails()
{
    // Stalls of the probe's CPU and of another CPU, neither over the slow
    // call: it stays and fails the bound.
    let window = span(ms(0), ms(2400));
    let mut made = calls(12, ms(1000), ms(100), us(500));
    made.push(span(ms(300), ms(500)));
    let probe_held = [span(ms(100), ms(150))];
    let other_held = [span(ms(850), ms(100))];
    assert_eq!(
        judge_cpus(&made, &probe_held, &other_held, window),
        CallVerdict::Judged {
            slowest: ms(500),
            judged: 13,
            within: false,
        }
    );
}

#[test]
fn another_cpus_stalls_do_not_count_out_of_the_time_the_probe_ran()
{
    // Five calls over a window another CPU's stall covered almost wholly:
    // the probe ran on through it between its calls, and only the stall's
    // parts inside the five calls held it, so the shortfall is the kernel's.
    // The same stall on the probe's CPU makes it the host's.
    let window = span(ms(0), ms(2400));
    let made = calls(5, ms(300), ms(400), us(500));
    let held = [span(ms(100), ms(2200))];
    assert_eq!(
        judge_cpus(&made, &[], &held, window),
        CallVerdict::TooFew {
            judged: 5,
            ran: ms(2400).saturating_sub(us(2500)),
            stalled: us(2500),
            cause: Shortfall::Kernel,
        }
    );
    assert_eq!(
        judge_cpus(&made, &held, &[], window),
        CallVerdict::TooFew {
            judged: 5,
            ran: ms(200),
            stalled: ms(2200),
            cause: Shortfall::HostStalls,
        }
    );
}

#[test]
fn a_hold_of_another_cpu_inside_a_call_counts_out_of_the_time_the_probe_ran()
{
    // Four quick calls, then one a hold of logd's CPU kept waiting for 2 s:
    // the probe waited on it through the hold, so the time left it to run is
    // under `ran_for` and the shortfall is the host's, not the kernel's.
    let window = span(ms(0), ms(2400));
    let mut made = calls(4, ms(50), ms(50), us(500));
    made.push(span(ms(300), ms(2050)));
    let held = [span(ms(320), ms(2000))];
    assert_eq!(
        judge_cpus(&made, &[], &held, window),
        CallVerdict::TooFew {
            judged: 4,
            ran: ms(400),
            stalled: ms(2000),
            cause: Shortfall::HostStalls,
        }
    );
}

#[test]
fn more_than_one_in_the_share_left_out_is_too_many()
{
    // Ten calls judged, eleven slow ones left out of twenty-one made: past
    // one in two.
    let window = span(ms(0), ms(2400));
    let mut made = calls(10, ms(1000), ms(100), us(500));
    made.extend(calls(11, ms(100), ms(10), ms(5)));
    let held = [span(ms(90), ms(200))];
    assert_eq!(
        judge_cpus(&made, &[], &held, window),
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
    // Ten judged and ten left out of twenty: one in two, at the bound.
    let window = span(ms(0), ms(2400));
    let mut made = calls(10, ms(1000), ms(100), us(500));
    made.extend(calls(10, ms(100), ms(10), ms(5)));
    let held = [span(ms(90), ms(200))];
    assert_eq!(
        judge_cpus(&made, &held, &[], window),
        CallVerdict::Judged {
            slowest: us(500),
            judged: 10,
            within: true,
        }
    );
}

#[test]
fn slow_calls_a_stall_overlaps_are_left_out()
{
    let window = span(ms(0), ms(2400));
    // Twenty calls of 400 us, and two of 500 ms, each inside a stall.
    let mut all = calls(20, ms(0), ms(50), us(400));
    let slow = calls(2, ms(1100), ms(600), ms(500));
    let stalls: Vec<Span> = slow.iter().map(|c| span(c.at, ms(510))).collect();
    all.extend(slow);
    assert_eq!(
        judge_one(&all, &stalls, window),
        CallVerdict::Judged {
            slowest: us(400),
            judged: 20,
            within: true,
        }
    );
}

#[test]
fn fast_calls_a_stall_overlaps_stay_judged()
{
    let window = span(ms(0), ms(2400));
    let all = calls(12, ms(0), ms(50), us(400));
    let stalls = [span(ms(0), ms(2400))];
    assert!(matches!(
        judge_one(&all, &stalls, window),
        CallVerdict::Judged {
            judged: 12,
            within: true,
            ..
        }
    ));
}

#[test]
fn one_call_past_the_bound_that_no_stall_overlaps_fails()
{
    // Twenty-nine calls of 20 ms, within the bound, and one the kernel held
    // past it, with no stall seen.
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

fn call(took: Duration, advanced: u64) -> WitnessedCall
{
    WitnessedCall { took, advanced }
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
    let slow = classify(call(us(11_104), 1812), CI_RATE, TIMED_RULES.miss_share);
    assert_eq!(slow.cause, SlowCause::KernelMiss);
    assert_eq!(slow.expected, 1901);
    assert!(
        slow.held > us(10_500) && slow.held < us(10_700),
        "{:?}",
        slow.held
    );
    let stall = classify(call(us(2026), 0), CI_RATE, TIMED_RULES.miss_share);
    assert_eq!(stall.cause, SlowCause::HostStall);
    assert_eq!(stall.expected, 346);
    let mut calls = quick(98, us(150));
    calls.push(call(us(11_104), 1812));
    calls.push(call(us(2026), 0));
    assert!(matches!(
        judge_timed(&calls, CI_RATE, &TIMED_RULES),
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
        classify(call(took, at), CI_RATE, 4).cause,
        SlowCause::KernelMiss
    );
    assert_eq!(
        classify(call(took, at - 1), CI_RATE, 4).cause,
        SlowCause::HostStall
    );
}

#[test]
fn only_calls_past_slow_are_classed()
{
    let calls = [call(ms(2), 0), call(us(2001), 0), call(ms(3), 1000)];
    let classed: Vec<_> = slow_calls(&calls, CI_RATE, &TIMED_RULES)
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
        judge_timed(&calls, CI_RATE, &TIMED_RULES),
        TimedVerdict::Within { judged: 99, .. }
    ));
}

#[test]
fn a_kernel_miss_that_held_more_than_the_spinners_turns_fails()
{
    let mut calls = quick(98, us(150));
    calls.push(miss(ms(12), ms(10)));
    calls.push(miss(ms(30), ms(28)));
    let TimedVerdict::HeldPast { took, held } = judge_timed(&calls, CI_RATE, &TIMED_RULES)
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
        judge_timed(&calls, rate, &TIMED_RULES),
        TimedVerdict::Within { .. }
    ));
    calls.push(call(ms(26), 26));
    assert_eq!(
        judge_timed(&calls, rate, &TIMED_RULES),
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
        judge_timed(&calls, CI_RATE, &TIMED_RULES),
        TimedVerdict::Within { judged: 90, .. }
    ));
    calls.push(call(ms(3), 0));
    assert_eq!(
        judge_timed(&calls, CI_RATE, &TIMED_RULES),
        TimedVerdict::TooManyStalls { stalls: 4 }
    );
}

#[test]
fn host_stalls_are_left_out_of_the_quantiles()
{
    let mut calls = quick(10, us(150));
    calls.extend([call(ms(50), 0); 3]);
    assert_eq!(
        judge_timed(&calls, CI_RATE, &TIMED_RULES),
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
        judge_timed(&calls, CI_RATE, &TIMED_RULES),
        TimedVerdict::P90Past { p90: ms(3) }
    );
}

#[test]
fn a_median_past_its_bound_fails()
{
    let calls = quick(20, us(1500));
    assert_eq!(
        judge_timed(&calls, CI_RATE, &TIMED_RULES),
        TimedVerdict::MedianPast { median: us(1500) }
    );
}

#[test]
fn no_call_left_to_judge_fails()
{
    assert_eq!(
        judge_timed(&[], CI_RATE, &TIMED_RULES),
        TimedVerdict::NoneJudged
    );
    assert_eq!(
        judge_timed(&[call(ms(3), 0), call(ms(4), 0)], CI_RATE, &TIMED_RULES),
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
        judge_timed(&quick(20, us(150)), still, &TIMED_RULES),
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
