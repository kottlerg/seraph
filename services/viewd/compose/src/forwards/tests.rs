// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/compose/src/forwards/tests.rs

//! The admission pools: each bound, the order of the refusals, and every
//! sequence of admits and releases against a model, for both pools.

use super::*;

// Defect caught: a job admitted past its own bound, or one job's calls
// counted against another's.
#[test]
fn a_job_is_admitted_up_to_its_bound()
{
    let mut forwards = Forwards::new();
    let held: [Admitted; FORWARDS_PER_JOB] = core::array::from_fn(|_| forwards.admit(7).unwrap());
    assert_eq!(forwards.admit(7), Err(Refused::Job));
    assert_eq!(forwards.of_job(7), FORWARDS_PER_JOB);
    let other = forwards.admit(8).unwrap();
    for admitted in held
    {
        forwards.release(admitted);
    }
    assert_eq!(forwards.of_job(7), 0);
    assert_eq!(forwards.of_job(8), 1);
    forwards.release(other);
    let _again = forwards.admit(7).unwrap();
}

// Defect caught: the launch views together taking the leader's share, or
// a job under its own bound refused for it.
#[test]
fn the_launch_views_leave_the_leader_its_share()
{
    let mut forwards = Forwards::new();
    let mut held = Vec::new();
    for job in 1..=u32::try_from(LAUNCH_FORWARDS_MAX).unwrap()
    {
        held.push(forwards.admit(job).unwrap());
    }
    assert_eq!(forwards.in_flight(), NAMESPACE_THREADS - LEADER_SHARE);
    assert_eq!(forwards.admit(100), Err(Refused::Shared));
    forwards.release(held.pop().unwrap());
    let _admitted = forwards.admit(100).unwrap();
}

// Defect caught: the working-directory walks of several jobs holding every
// jobs thread, or one job's walks holding more than its share.
#[test]
fn the_launch_walks_leave_a_jobs_thread_free()
{
    let mut walks = LaunchWalks::new();
    let first = walks.admit(1).unwrap();
    assert_eq!(walks.admit(1), Err(Refused::Job));
    let _second = walks.admit(2).unwrap();
    assert_eq!(walks.admit(3), Err(Refused::Shared));
    assert_eq!(walks.in_flight(), JOB_THREADS - 1);
    walks.release(first);
    let _third = walks.admit(3).unwrap();
}

/// An operation of [`check_every_sequence`]: admit a call of a job, or
/// release the n-th call held.
#[derive(Clone, Copy, Debug)]
enum Op
{
    Admit(u32),
    Release(usize),
}

const OPS: [Op; 6] = [
    Op::Admit(1),
    Op::Admit(2),
    Op::Admit(3),
    Op::Release(0),
    Op::Release(1),
    Op::Release(2),
];

/// Run every sequence of `OPS` of length 7 on a pool of `MAX` and
/// `PER_JOB`, against a model of its calls in flight.
fn check_every_sequence<const MAX: usize, const PER_JOB: usize>()
{
    const DEPTH: u32 = 7;
    for code in 0..OPS.len().pow(DEPTH)
    {
        let mut pool = Admissions::<MAX, PER_JOB>::new();
        let mut held: Vec<(u32, Admitted)> = Vec::new();
        let mut rest = code;
        for _ in 0..DEPTH
        {
            match OPS[rest % OPS.len()]
            {
                Op::Admit(job) =>
                {
                    let of_job = held.iter().filter(|(held, _)| *held == job).count();
                    let expected = if of_job >= PER_JOB
                    {
                        Some(Refused::Job)
                    }
                    else if held.len() >= MAX
                    {
                        Some(Refused::Shared)
                    }
                    else
                    {
                        None
                    };
                    assert_eq!(pool.admits(job), expected.is_none(), "{code}");
                    match pool.admit(job)
                    {
                        Ok(admitted) =>
                        {
                            assert_eq!(expected, None, "{code}");
                            held.push((job, admitted));
                        }
                        Err(refused) => assert_eq!(expected, Some(refused), "{code}"),
                    }
                }
                Op::Release(n) if n < held.len() =>
                {
                    let (_, admitted) = held.remove(n);
                    pool.release(admitted);
                }
                Op::Release(_) =>
                {}
            }
            rest /= OPS.len();
            assert_eq!(pool.in_flight(), held.len());
            for job in 1..=3
            {
                let of_job = held.iter().filter(|(held, _)| *held == job).count();
                assert_eq!(pool.of_job(job), of_job);
                assert!(of_job <= PER_JOB);
            }
            assert!(held.len() <= MAX);
        }
    }
}

// Defect caught: any sequence of admits and releases that admits a call
// past either bound of either pool, refuses one under both, names the
// wrong bound, leaves a released call counted, or whose check ahead of an
// admission disagrees with it.
#[test]
fn every_sequence_keeps_both_bounds()
{
    check_every_sequence::<LAUNCH_FORWARDS_MAX, FORWARDS_PER_JOB>();
    check_every_sequence::<LAUNCH_WALKS_MAX, WALKS_PER_JOB>();
}
