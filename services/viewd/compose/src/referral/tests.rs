// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/compose/src/referral/tests.rs

//! The tickets of referred launches: the quota, the lazy timeout, the
//! leader's refusal, the launcher's read, and every kept signal let go.

use super::*;
use crate::launch::{Holdings, Session};

/// Some referred entries.
fn referred() -> Holdings
{
    Holdings::session(Session::default())
}

/// The leader's view in job `job`.
const fn leader(job: u32) -> (u32, u32)
{
    (job, 0)
}

/// Refer a launch on `badge` at `now`.
fn refer(referrals: &mut Referrals, badge: (u32, u32), now: u64) -> Result<u64, Full>
{
    referrals
        .refer(badge, referred(), (b"org.example.app", b"main"), now)
        .0
}

// Defect caught: a job queuing tickets past its quota, one job's tickets
// counted against another's, an ended ticket not counted until it is read,
// or a serial reused once its ticket is released.
#[test]
fn a_job_holds_at_most_its_quota_and_serials_are_never_reused()
{
    let mut referrals = Referrals::new();
    let serials: Vec<u64> = (0..REFERRALS_PER_JOB)
        .map(|_| refer(&mut referrals, leader(1), 0).unwrap())
        .collect();
    assert_eq!(serials, [1, 2, 3, 4]);
    assert_eq!(refer(&mut referrals, leader(1), 0), Err(Full));
    assert_eq!(refer(&mut referrals, leader(2), 0), Ok(5));
    assert!(referrals.refuse(1, 0).0);
    assert_eq!(refer(&mut referrals, leader(1), 0), Err(Full));
    let (answer, _) = referrals.read(leader(1), 1, None, 0);
    assert_eq!(answer, Some(Answer::Ended(End::Refused)));
    assert_eq!(referrals.held(1), REFERRALS_PER_JOB - 1);
    assert_eq!(refer(&mut referrals, leader(1), 0), Ok(6));
}

// Defect caught: a ticket that never times out with no thread to end it, one
// that ends before its timeout, or a timed-out launcher never signalled.
#[test]
fn a_pending_ticket_ends_timed_out_when_next_touched_after_its_deadline()
{
    let mut referrals = Referrals::new();
    let serial = refer(&mut referrals, leader(1), 100).unwrap();
    let (answer, released) = referrals.read(leader(1), serial, Some(9), 100);
    assert_eq!(answer, Some(Answer::Pending));
    assert_eq!(released, Released::default());
    let deadline = 100 + REFERRAL_TIMEOUT_MS;
    let (found, released) = referrals.next(0, deadline - 1);
    assert_eq!(found.map(|ticket| ticket.serial), Some(serial));
    assert_eq!(released.signal, [] as [u64; 0]);
    let (found, released) = referrals.next(0, deadline);
    assert!(found.is_none());
    assert_eq!(released.signal, [9]);
    let (answer, released) = referrals.read(leader(1), serial, None, deadline);
    assert_eq!(answer, Some(Answer::Ended(End::TimedOut)));
    assert_eq!(released, Released::default());
    assert_eq!(referrals.held(1), 0);
}

// Defect caught: a refusal of a ticket that is not pending, a refused
// launcher never signalled, a refusal read twice, or a ticket read on
// another view's badge.
#[test]
fn the_leader_refuses_a_pending_ticket_once_and_its_launcher_reads_it_once()
{
    let mut referrals = Referrals::new();
    let serial = refer(&mut referrals, (1, 7), 0).unwrap();
    let _ = referrals.read((1, 7), serial, Some(9), 0);
    let (answer, released) = referrals.read((1, 8), serial, Some(10), 0);
    assert_eq!(answer, None);
    assert_eq!(released.delete, [10]);
    let (refused, released) = referrals.refuse(serial, 0);
    assert!(refused);
    assert_eq!(released.signal, [9]);
    assert!(!referrals.refuse(serial, 0).0);
    assert!(!referrals.refuse(serial + 1, 0).0);
    let (answer, released) = referrals.read((1, 7), serial, Some(11), 0);
    assert_eq!(answer, Some(Answer::Ended(End::Refused)));
    assert_eq!(released.delete, [11]);
    assert_eq!(referrals.read((1, 7), serial, None, 0).0, None);
}

// Defect caught: the leader's signal not sent for a queued referral, not
// sent at once when it is handed over while one is pending, or an earlier
// one leaked when it is replaced.
#[test]
fn the_leaders_signal_is_sent_for_each_referral_and_replaced_cleanly()
{
    let mut referrals = Referrals::new();
    assert_eq!(referrals.watch(20, 0), Released::default());
    let (_, released) = referrals.refer(leader(1), referred(), (b"a.b", b"c"), 0);
    assert_eq!(released.leader, Some(20));
    let released = referrals.watch(21, 0);
    assert_eq!(released.delete, [20]);
    assert_eq!(released.leader, Some(21));
    assert!(referrals.refuse(1, 0).0);
    assert_eq!(referrals.watch(22, 0).leader, None);
}

// Defect caught: a ticket outliving its view or its job, so a launcher's
// signal is kept past the process that handed it over, or a replaced signal
// leaked.
#[test]
fn an_ended_view_or_job_releases_its_tickets_and_their_signals()
{
    let mut referrals = Referrals::new();
    let first = refer(&mut referrals, (1, 7), 0).unwrap();
    let second = refer(&mut referrals, (1, 8), 0).unwrap();
    let third = refer(&mut referrals, (2, 9), 0).unwrap();
    let _ = referrals.read((1, 7), first, Some(30), 0);
    let (_, released) = referrals.read((1, 7), first, Some(31), 0);
    assert_eq!(released.delete, [30]);
    let _ = referrals.read((1, 8), second, Some(32), 0);
    let _ = referrals.read((2, 9), third, Some(33), 0);
    assert_eq!(referrals.free_view(1, 7).delete, [31]);
    assert_eq!(referrals.read((1, 7), first, None, 0).0, None);
    assert_eq!(referrals.free_job(1).delete, [32]);
    assert_eq!(referrals.held(1), 0);
    assert_eq!(referrals.held(2), 1);
    assert_eq!(referrals.free_job(2).delete, [33]);
}

// Defect caught: NEXT that skips a pending ticket, returns one at or before
// its cursor, or returns one that ended.
#[test]
fn next_reads_the_pending_tickets_in_serial_order()
{
    let mut referrals = Referrals::new();
    for job in 1..=3
    {
        refer(&mut referrals, leader(job), 0).unwrap();
    }
    assert!(referrals.refuse(2, 0).0);
    let serial = |found: Option<&Ticket>| found.map(|ticket| ticket.serial);
    assert_eq!(serial(referrals.next(0, 0).0), Some(1));
    assert_eq!(serial(referrals.next(1, 0).0), Some(3));
    assert_eq!(serial(referrals.next(3, 0).0), None);
    let (found, _) = referrals.next(0, 0);
    let ticket = found.unwrap();
    assert_eq!(
        (ticket.job, ticket.view, ticket.identifier.as_slice()),
        (1, 0, &b"org.example.app"[..])
    );
}
