// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/fair-judge/src/tests.rs

//! Host tests of the median judgement, the stall cover, and the quantile.

use std::time::Duration;

use super::{MedianRules, MedianVerdict, Shortfall, Span, judge_median, quantile, stalled_within};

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

const RULES: MedianRules = MedianRules {
    bound: Duration::from_millis(2),
    min_calls: 10,
    slow: Duration::from_millis(2),
    round: Duration::from_millis(20),
};

/// `n` calls of `took` each, one every `every` from `from`.
fn calls(n: u32, from: Duration, every: Duration, took: Duration) -> Vec<Span>
{
    (0..n)
        .map(|k| span(from.saturating_add(every.saturating_mul(k)), took))
        .collect()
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
fn a_median_is_never_taken_over_fewer_calls_than_the_minimum()
{
    // One slow call in the window and nothing else, no stall seen: the
    // shortfall is the kernel's, never a median of the one call.
    let window = span(ms(300), ms(1425));
    let one = [span(ms(1600), us(8051))];
    assert_eq!(
        judge_median(&one, &[], window, &RULES),
        MedianVerdict::TooFew {
            judged: 1,
            stalled: Duration::ZERO,
            cause: Shortfall::Kernel,
        }
    );
}

#[test]
fn a_shortfall_over_a_stalled_cpu_is_the_hosts()
{
    // The watcher saw stalls for all but 75 ms of the window and the probe
    // made one call, which a stall overlaps: at one call per 75 ms of running,
    // the whole window gives nineteen.
    let window = span(ms(300), ms(1425));
    let stalls = [span(ms(310), ms(1300)), span(ms(1640), ms(50))];
    let one = [span(ms(1600), us(8051))];
    let verdict = judge_median(&one, &stalls, window, &RULES);
    assert_eq!(
        verdict,
        MedianVerdict::TooFew {
            judged: 0,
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
        judge_median(&[], &stalls, window, &RULES),
        MedianVerdict::TooFew {
            judged: 0,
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
        judge_median(&[], &[], window, &RULES),
        MedianVerdict::TooFew {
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
        judge_median(&nine, &[], window, &RULES),
        MedianVerdict::TooFew {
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
        judge_median(&few, &stalls, window, &RULES),
        MedianVerdict::TooFew {
            judged: 5,
            cause: Shortfall::Kernel,
            ..
        }
    ));
}

#[test]
fn slow_calls_a_stall_overlaps_are_left_out_of_the_median()
{
    let window = span(ms(0), ms(2400));
    // Twenty calls of 400 us, and eight of 9 ms, each inside a stall.
    let mut all = calls(20, ms(0), ms(50), us(400));
    let slow = calls(8, ms(1500), ms(100), ms(9));
    let stalls: Vec<Span> = slow.iter().map(|c| span(c.at, ms(12))).collect();
    all.extend(slow);
    assert_eq!(
        judge_median(&all, &stalls, window, &RULES),
        MedianVerdict::Judged {
            median: us(400),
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
        judge_median(&all, &stalls, window, &RULES),
        MedianVerdict::Judged {
            judged: 12,
            within: true,
            ..
        }
    ));
}

#[test]
fn slow_calls_no_stall_overlaps_fail_the_median()
{
    // The kernel delaying every call: no stall, all slow.
    let window = span(ms(0), ms(2400));
    let all = calls(30, ms(0), ms(70), ms(20));
    assert_eq!(
        judge_median(&all, &[], window, &RULES),
        MedianVerdict::Judged {
            median: ms(20),
            judged: 30,
            within: false,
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
