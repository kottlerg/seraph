// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/fair-judge/src/tests.rs

//! Host tests of the judgement of calls, the stall cover, and the quantile.

use std::time::Duration;

use super::{CallRules, CallVerdict, Run, Shortfall, Span, judge_calls, quantile, stalled_within};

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
                    window,
                },
                Run {
                    calls: &second,
                    stalls: &[],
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
            window,
        },
        Run {
            calls: &three,
            stalls: &stalls,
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
                    window,
                },
                Run {
                    calls: &slow,
                    stalls: &[],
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
