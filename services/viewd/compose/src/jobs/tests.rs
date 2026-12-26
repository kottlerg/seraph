// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/viewd/compose/src/jobs/tests.rs

//! The jobs and launch views held, and what each outcome of an install and
//! each end procmgr posts takes out.

use super::*;

/// Jobs that keep their serial, and views that keep theirs.
type Held = Table<u32, u32>;

/// Start a job in `held`: its serial.
fn start(held: &mut Held) -> Result<u32, Refused<()>>
{
    held.start(|serial| Ok((serial, serial)))
}

/// Hold a launch view of the job `job`, freed at `ends`.
fn launch(held: &mut Held, job: u32, ends: Ends) -> Result<Place, Refused<()>>
{
    held.launch(job, ends, |serial| Ok((serial, ())))
        .map(|(place, ())| place)
}

/// Hold the launch view `view` of the job `job` for one more process.
fn join(held: &mut Held, job: u32, view: u32) -> Result<Place, Refused<()>>
{
    held.join(job, view, |_| Ok(())).map(|(place, ())| place)
}

/// Tell `place` its install succeeded: its observer's tag.
fn installed(held: &mut Held, place: Place) -> u64
{
    let tag = place.correlator();
    held.installed(place);
    tag
}

/// A job whose first process is launched: its serial, and the tag of its
/// observer.
fn running(held: &mut Held) -> (u32, u64)
{
    let job = start(held).unwrap();
    let place = launch(held, job, Ends::WithJob).unwrap();
    (job, installed(held, place))
}

/// The launch view of the job `job` with the serial `view`, taken out.
const fn gone(job: u32, view: u32) -> Gone<u32>
{
    Gone {
        job,
        view,
        kept: view,
    }
}

// Defect caught: a launch view freed at its first process's end while a
// same-app child it inherited still runs under it, or never freed once its
// last process ended.
#[test]
fn a_view_of_a_process_lives_while_any_of_its_processes_runs()
{
    let mut held = Held::new(Bounds::SESSION);
    let (job, _) = running(&mut held);
    let place = launch(&mut held, job, Ends::WithProcess).unwrap();
    let view = place.view();
    let tag = installed(&mut held, place);
    let child = join(&mut held, job, view).unwrap();
    let child = installed(&mut held, child);
    assert_ne!(tag, child);
    assert_eq!(held.ended(tag, Posted::ProcessEnded), Ended::Nothing);
    assert_eq!(held.view_of(job, view), Some(&view));
    assert_eq!(
        held.ended(child, Posted::ProcessEnded),
        Ended::View(gone(job, view))
    );
    assert_eq!(held.view(view), None);
}

// Defect caught: a process that joins a view between the count that ends it and
// its removal, and is then installed under a view no longer held: the end that
// frees a view takes it out in the same call, so a join finds it held, and
// keeps it, or finds none.
#[test]
fn a_view_an_end_frees_is_joined_by_no_process()
{
    for joins_first in [true, false]
    {
        let mut held = Held::new(Bounds::SESSION);
        let (job, _) = running(&mut held);
        let place = launch(&mut held, job, Ends::WithProcess).unwrap();
        let view = place.view();
        let tag = installed(&mut held, place);
        if joins_first
        {
            let child = join(&mut held, job, view).unwrap();
            assert_eq!(held.ended(tag, Posted::ProcessEnded), Ended::Nothing);
            assert_eq!(held.view(view), Some(&view));
            assert_eq!(held.failed(child, Bind::Refused), Some(gone(job, view)));
        }
        else
        {
            assert_eq!(
                held.ended(tag, Posted::ProcessEnded),
                Ended::View(gone(job, view))
            );
        }
        assert_eq!(join(&mut held, job, view), Err(Refused::Stale));
        assert_eq!(held.view(view), None);
    }
}

// Defect caught: an inherited child's end, or a child never observed, freeing
// the view of a job's first process, whose own end procmgr posts only as the
// job's; or a job's end that leaves one of its views.
#[test]
fn a_view_of_a_job_lives_until_its_job_ends()
{
    let mut held = Held::new(Bounds::SESSION);
    let (job, first) = running(&mut held);
    let (other, _) = running(&mut held);
    let place = launch(&mut held, job, Ends::WithProcess).unwrap();
    let second = place.view();
    let _ = installed(&mut held, place);
    let child = join(&mut held, job, 1).unwrap();
    assert_eq!(held.failed(child, Bind::Refused), None);
    let child = join(&mut held, job, 1).unwrap();
    let child = installed(&mut held, child);
    assert_eq!(held.ended(child, Posted::ProcessEnded), Ended::Nothing);
    assert_eq!(held.view(1), Some(&1));
    assert_eq!(
        held.ended(first, Posted::JobEnded),
        Ended::Job(job, job, vec![1, second])
    );
    assert_eq!(
        (held.job(job), held.view(1), held.view(second)),
        (None, None, None)
    );
    assert_eq!(
        launch(&mut held, job, Ends::WithProcess),
        Err(Refused::Stale)
    );
    assert_eq!((held.job(other), held.view(2)), (Some(&other), Some(&2)));
}

// Defect caught: a job's end posted to a same-app child's observer, which
// procmgr binds to the child's own job when the child is a job's first
// process, read as the end of the view's job, freeing a job that still runs.
#[test]
fn an_inherited_childs_job_end_is_one_process_end()
{
    let mut held = Held::new(Bounds::SESSION);
    let (job, first) = running(&mut held);
    let child = join(&mut held, job, 1).unwrap();
    let child = installed(&mut held, child);
    assert_eq!(held.ended(child, Posted::JobEnded), Ended::Nothing);
    assert_eq!(held.job(job), Some(&job));
    assert_eq!(
        held.ended(first, Posted::JobEnded),
        Ended::Job(job, job, vec![1])
    );
    // A tag no place makes, and one of a view no longer held, take nothing.
    assert_eq!(held.ended(u64::MAX, Posted::JobEnded), Ended::Nothing);
    assert_eq!(held.ended(first, Posted::JobEnded), Ended::Nothing);
}

// Defect caught: a launch refused before its observer was bound leaving its view
// held, as no end is ever posted for it; or one refused after, whose end is still
// posted, giving its place back twice or freeing another view.
#[test]
fn a_refused_launch_frees_its_view_and_an_observed_one_keeps_its_place()
{
    let mut held = Held::new(Bounds::SESSION);
    let (job, _) = running(&mut held);
    assert_eq!(held.places(), 1);
    let place = launch(&mut held, job, Ends::WithProcess).unwrap();
    let view = place.view();
    assert_eq!(held.places(), 2);
    assert_eq!(held.failed(place, Bind::Refused), Some(gone(job, view)));
    assert_eq!(held.places(), 1);
    let place = launch(&mut held, job, Ends::WithProcess).unwrap();
    let (view, tag) = (place.view(), place.correlator());
    assert_eq!(held.failed(place, Bind::Bound), Some(gone(job, view)));
    assert_eq!(held.places(), 2);
    assert_eq!(held.ended(tag, Posted::ProcessEnded), Ended::Nothing);
    assert_eq!(held.places(), 1);
}

// Defect caught: a value the caller could not make leaving a job, a view or a
// place held.
#[test]
fn what_is_not_made_is_not_held()
{
    let mut held = Held::new(Bounds::SESSION);
    assert_eq!(
        held.start(|_| Err::<(u32, ()), _>("job")),
        Err(Refused::Make("job"))
    );
    let (job, _) = running(&mut held);
    assert_eq!(job, 1);
    assert_eq!(
        held.launch(job, Ends::WithProcess, |_| Err::<(u32, ()), _>("view")),
        Err(Refused::Make("view"))
    );
    assert_eq!(
        held.join(job, 1, |_| Err::<(), _>("copy")),
        Err(Refused::Make("copy"))
    );
    assert_eq!(held.places(), 1);
    assert_eq!(held.view(2), None);
}

/// Bounds small enough to fill: two jobs of three places each, and one share
/// for what ended jobs leave.
const SMALL: Bounds = Bounds {
    jobs: 2,
    share: 3,
    places: 9,
    serials: 40,
    guaranteed: 5,
};

// Defect caught: a bound of the session that one job fills: its launch views,
// its processes and its refused launches whose ends are not received, past which
// every other job's launch, and the leader's next, would be refused.
#[test]
fn a_job_at_its_share_leaves_every_other_its_own()
{
    let mut held = Held::new(SMALL);
    let (job, _) = running(&mut held);
    // A launched process, and a launch refused after its observer was bound.
    let place = launch(&mut held, job, Ends::WithProcess).unwrap();
    let view = place.view();
    let tag = installed(&mut held, place);
    let place = launch(&mut held, job, Ends::WithProcess).unwrap();
    assert_eq!(
        held.failed(place, Bind::Bound).map(|gone| gone.job),
        Some(job)
    );
    assert_eq!(
        launch(&mut held, job, Ends::WithProcess),
        Err(Refused::Limit)
    );
    assert_eq!(join(&mut held, job, view), Err(Refused::Limit));
    // The leader's next job has its whole share.
    let (other, _) = running(&mut held);
    for _ in 0..2
    {
        let place = launch(&mut held, other, Ends::WithProcess).unwrap();
        let _ = installed(&mut held, place);
    }
    assert_eq!(
        launch(&mut held, other, Ends::WithProcess),
        Err(Refused::Limit)
    );
    // An end gives the full job one place back.
    assert_eq!(
        held.ended(tag, Posted::ProcessEnded),
        Ended::View(gone(job, view))
    );
    let place = launch(&mut held, job, Ends::WithProcess).unwrap();
    let _ = installed(&mut held, place);
    assert_eq!(start(&mut held), Err(Refused::Limit));
    assert_eq!(held.places(), 6);
}

// Defect caught: the observers of an ended job, whose ends are still to come,
// left out of the queue's entries, so that a later job's end finds the queue
// full; or never given back, so that no job starts again.
#[test]
fn a_job_starts_only_while_a_share_is_free()
{
    let mut held = Held::new(SMALL);
    let mut kept = Vec::new();
    // Two jobs in turn end with two places each still taken: a same-app child in
    // a job of its own outlives its view's.
    for _ in 0..2
    {
        let (job, first) = running(&mut held);
        for _ in 0..2
        {
            let view = names(first).1;
            let child = join(&mut held, job, view).unwrap();
            kept.push(installed(&mut held, child));
        }
        assert!(matches!(
            held.ended(first, Posted::JobEnded),
            Ended::Job(..)
        ));
    }
    assert_eq!(held.places(), 4);
    // Beside those four, the nine places hold one job's share, not two.
    let (job, _) = running(&mut held);
    assert_eq!(start(&mut held), Err(Refused::Limit));
    assert_eq!(
        held.ended(kept.remove(0), Posted::ProcessEnded),
        Ended::Nothing
    );
    assert_eq!(start(&mut held).map(|_| ()), Ok(()));
    assert_eq!(held.job(job), Some(&job));
    for tag in kept
    {
        assert_eq!(held.ended(tag, Posted::ProcessEnded), Ended::Nothing);
    }
    assert_eq!(held.places(), 1);
}

// Defect caught: a job's or a view's serial, or the mark of a same-app child,
// read back as another.
#[test]
fn a_tag_names_its_job_its_view_and_how_its_process_joined()
{
    let last = (1 << SERIAL_BITS) - 1;
    for (job, view) in [(1, 0), (last, last), (1, last), (last, 1)]
    {
        assert_eq!(names(identity(job, view)), (job, view));
        for (joined, end) in [
            (Joined::Launched, Posted::JobEnded),
            (Joined::Inherited, Posted::ProcessEnded),
        ]
        {
            let tag = Place { job, view, joined }.correlator();
            assert_eq!(posted(tag, Posted::JobEnded), (job, view, end));
        }
    }
}

// Defect caught: a refused launch that spends its view's serial for good, so
// that refused launches alone end every later launch of the session; or one given
// back while an end that names it can still be posted.
#[test]
fn a_launch_refused_before_its_bind_spends_no_serial()
{
    let mut held = Held::new(SMALL);
    let (job, _) = running(&mut held);
    for _ in 0..200
    {
        let place = launch(&mut held, job, Ends::WithProcess).unwrap();
        assert_eq!(place.view(), 2);
        assert_eq!(held.failed(place, Bind::Refused), Some(gone(job, 2)));
    }
    // Two refused at once are each reused once.
    let one = launch(&mut held, job, Ends::WithProcess).unwrap();
    let two = launch(&mut held, job, Ends::WithProcess).unwrap();
    assert_eq!((one.view(), two.view()), (2, 3));
    assert!(held.failed(one, Bind::Refused).is_some());
    let three = launch(&mut held, job, Ends::WithProcess).unwrap();
    assert_eq!(three.view(), 2);
    // One whose observer may be bound is not.
    let tag = three.correlator();
    assert!(held.failed(three, Bind::Bound).is_some());
    assert_eq!(held.ended(tag, Posted::ProcessEnded), Ended::Nothing);
    let four = launch(&mut held, job, Ends::WithProcess).unwrap();
    assert_eq!(four.view(), 4);
}

// Defect caught: one job's launches spending every serial of the session, after
// which no launch succeeds, the leader's included.
#[test]
fn a_job_past_its_guarantee_leaves_each_other_its_own()
{
    let mut held = Held::new(SMALL);
    let (greedy, _) = running(&mut held);
    let spend = |held: &mut Held, job| {
        let place = launch(held, job, Ends::WithProcess)?;
        let tag = installed(held, place);
        assert!(matches!(
            held.ended(tag, Posted::ProcessEnded),
            Ended::View(_)
        ));
        Ok::<_, Refused<()>>(())
    };
    let mut launches = 1;
    while spend(&mut held, greedy).is_ok()
    {
        launches += 1;
    }
    // Two jobs of five serials each are left.
    assert_eq!(launches, 30);
    let (other, _) = running(&mut held);
    for _ in 0..4
    {
        assert_eq!(spend(&mut held, other), Ok(()));
    }
    assert_eq!(spend(&mut held, other), Err(Refused::Limit));
    assert_eq!(spend(&mut held, greedy), Err(Refused::Limit));
}

// Defect caught: a call in the view of a job that ended meanwhile taken for the
// leader's own, and so made without an admission, on the thread kept for the
// leader.
#[test]
fn only_a_job_with_no_process_yet_is_not_counted()
{
    let mut held = Held::new(Bounds::SESSION);
    let job = start(&mut held).unwrap();
    assert!(!held.counts(job));
    let place = launch(&mut held, job, Ends::WithJob).unwrap();
    assert!(!held.counts(job));
    let first = installed(&mut held, place);
    assert!(held.counts(job));
    assert!(matches!(
        held.ended(first, Posted::JobEnded),
        Ended::Job(..)
    ));
    assert!(held.counts(job));
}
