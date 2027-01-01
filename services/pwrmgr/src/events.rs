// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/pwrmgr/src/events.rs

//! The event thread's watch on acpid's `WAIT_EVENT`
//! (`ipc::acpid_labels::WAIT_EVENT`): the reading of each answer, and when
//! the call is made again. acpid holds the call until an event is pending, so
//! an answer that comes without one is a superseded call, a refusal, or an
//! acpid that breaks its protocol, and no answer of its choosing may make the
//! thread call it in a tight loop. The binary passes the call, the pause and
//! what each event does.

use core::time::Duration;

use ipc::reply::{self, Fault};
use ipc::{IpcMessage, acpid_errors, acpid_labels};

/// What the watch reports to its caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event
{
    /// The power button was pressed.
    PowerButton,
    /// The first call of a run of failed ones failed with this error: acpid
    /// died holding it.
    Failed(i64),
    /// The first call of a run of failed ones was answered with a reply its
    /// protocol does not allow, or one that names no event.
    Malformed,
    /// acpid has no event to wait for (`acpid_errors::NO_DEVICE`): the watch
    /// ends.
    NoEvents,
}

/// How long the watch waits before it makes the call again, unless a press was
/// kept from shutting the machine down: an acpid that died holding the call,
/// which svcmgr restarts on the same endpoint, or one whose answers come at
/// once.
pub const WAIT_EVENT_RETRY: Duration = Duration::from_secs(1);

/// How long the watch waits after a press that a sleep dropped or that ended
/// one. A press is judged when it is collected, so one made in the pause after
/// another is judged as if it were made at the pause's end: the pause is
/// shorter than a person takes to press twice, and still keeps an acpid that
/// answers with presses alone from spinning the thread.
pub const PRESS_RETRY: Duration = Duration::from_millis(20);

/// Watch for events: make `call`, report its answer to `on`, and make it again
/// after `pause`, until acpid says that it has no event to wait for. The pause
/// is the one `on` answers with, and [`WAIT_EVENT_RETRY`] after an answer that
/// is not reported. acpid keeps an event that comes in the pause for the next
/// call, so the pause loses none. The failed calls of a run, which a press or a
/// superseded call ends, are reported once. Every capability an answer delivers
/// is deleted with `delete`.
pub fn watch(
    mut call: impl FnMut() -> Result<IpcMessage, i64>,
    mut pause: impl FnMut(Duration),
    mut delete: impl FnMut(u64),
    mut on: impl FnMut(Event) -> Duration,
)
{
    let mut failing = false;
    loop
    {
        let event = match call()
        {
            Ok(answer) => read(&answer, &mut delete),
            Err(e) => Some(Event::Failed(e)),
        };
        let failed = matches!(event, Some(Event::Failed(_) | Event::Malformed));
        let again = match event
        {
            Some(event) if !(failed && failing) => on(event),
            _ => WAIT_EVENT_RETRY,
        };
        if event == Some(Event::NoEvents)
        {
            return;
        }
        failing = failed;
        pause(again);
    }
}

/// The event `answer` brings, `None` for a call another took the place of.
fn read(answer: &IpcMessage, delete: impl FnMut(u64)) -> Option<Event>
{
    let refusals = [acpid_errors::SUPERSEDED, acpid_errors::NO_DEVICE];
    match reply::take_with::<1, 0>(answer, &refusals, delete)
    {
        Ok(([events], [])) if events & acpid_labels::EVENT_POWER_BUTTON != 0 =>
        {
            Some(Event::PowerButton)
        }
        Err(Fault::Refused(acpid_errors::SUPERSEDED)) => None,
        Err(Fault::Refused(acpid_errors::NO_DEVICE)) => Some(Event::NoEvents),
        Ok(_) | Err(_) => Some(Event::Malformed),
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::suspend::{PRESS_WINDOW, Press, Presses};
    use std::cell::{Cell, RefCell};

    /// What a watch did over `answers`, which end it.
    struct Watched
    {
        events: Vec<Event>,
        deleted: Vec<u64>,
        /// Calls made with no pause since the one before.
        unpaused: usize,
    }

    fn watched(answers: Vec<Result<IpcMessage, i64>>) -> Watched
    {
        let answers = RefCell::new(answers.into_iter());
        let paused = Cell::new(true);
        let unpaused = Cell::new(0);
        let mut events = Vec::new();
        let mut deleted = Vec::new();
        watch(
            || {
                if !paused.replace(false)
                {
                    unpaused.set(unpaused.get() + 1);
                }
                answers.borrow_mut().next().unwrap()
            },
            |_| paused.set(true),
            |cap| deleted.push(cap),
            |event| {
                events.push(event);
                WAIT_EVENT_RETRY
            },
        );
        assert!(answers.borrow_mut().next().is_none(), "ended early");
        Watched {
            events,
            deleted,
            unpaused: unpaused.get(),
        }
    }

    fn answer(label: u64, words: &[u64], caps: &[u64]) -> IpcMessage
    {
        caps.iter()
            .fold(IpcMessage::builder(label).words(0, words), |b, &cap| {
                b.cap(cap)
            })
            .build()
    }

    // Defect caught: an answer that names no event, a superseded call, a press
    // or a refusal made again at once, so an acpid that answers so spins the
    // thread; or a refusal acpid's protocol does not state ending the watch.
    #[test]
    fn every_repeated_call_waits_out_the_pause()
    {
        let end = || Ok(answer(acpid_errors::NO_DEVICE, &[], &[]));
        for (again, event) in [
            (
                Ok(answer(acpid_errors::SUCCESS, &[0], &[])),
                Some(Event::Malformed),
            ),
            (
                Ok(answer(acpid_errors::SUCCESS, &[2], &[])),
                Some(Event::Malformed),
            ),
            (
                Ok(answer(acpid_errors::SUCCESS, &[], &[])),
                Some(Event::Malformed),
            ),
            (
                Ok(answer(acpid_errors::SUCCESS, &[1, 0], &[])),
                Some(Event::Malformed),
            ),
            (
                Ok(answer(acpid_errors::SUCCESS, &[1], &[])),
                Some(Event::PowerButton),
            ),
            (Ok(answer(acpid_errors::SUPERSEDED, &[], &[])), None),
            (
                Ok(answer(ipc::gate::REQUEST_REFUSED, &[1], &[])),
                Some(Event::Malformed),
            ),
            (Err(-9), Some(Event::Failed(-9))),
        ]
        {
            let seen = watched(vec![again, end()]);
            assert_eq!(seen.unpaused, 0, "{event:?}");
            let expected: Vec<_> = event.into_iter().chain([Event::NoEvents]).collect();
            assert_eq!(seen.events, expected);
        }
    }

    // Defect caught: a second press inside the window after a wake or an ended
    // sleep left in acpid until the window is over, and then taken for one that
    // shuts the machine down; or a press after the window lost.
    #[test]
    fn every_press_of_the_window_is_dropped_and_the_next_shuts_down()
    {
        for slept in [true, false]
        {
            let mut presses = Presses::new();
            presses.set_ready();
            assert!(presses.begin());
            assert!(!slept || presses.commit());
            // When each press is made, counted from the window's start.
            let window = PRESS_WINDOW.as_millis();
            let made = [0, 1, 400, window - 100, window + 200]
                .map(|ms| Duration::from_millis(u64::try_from(ms).unwrap()));
            let mut waiting = made.into_iter();
            let now = Cell::new(Duration::ZERO);
            let mut seen = Vec::new();
            watch(
                || {
                    let Some(at) = waiting.next()
                    else
                    {
                        return Ok(answer(acpid_errors::NO_DEVICE, &[], &[]));
                    };
                    // acpid keeps a press for the next call, and holds the call
                    // until there is one.
                    now.set(now.get().max(at));
                    Ok(answer(acpid_errors::SUCCESS, &[1], &[]))
                },
                |time| now.set(now.get() + time),
                |_| {},
                |event| {
                    if event != Event::PowerButton
                    {
                        return WAIT_EVENT_RETRY;
                    }
                    if now.get() >= PRESS_WINDOW
                    {
                        presses.finish();
                    }
                    let press = presses.press();
                    seen.push(press);
                    press.again()
                },
            );
            let kept = if slept
            {
                Press::Dropped
            }
            else
            {
                Press::Cancelled
            };
            assert_eq!(seen, [kept, kept, kept, kept, Press::ShutDown]);
        }
    }

    // Defect caught: a capability acpid puts on an answer left in pwrmgr's
    // CSpace, or an answer that carries one acted on.
    #[test]
    fn a_capability_on_an_answer_is_deleted_and_the_answer_is_malformed()
    {
        let seen = watched(vec![
            Ok(answer(acpid_errors::SUCCESS, &[1], &[7, 8])),
            Ok(answer(acpid_errors::SUPERSEDED, &[], &[9])),
            Ok(answer(acpid_errors::NO_DEVICE, &[], &[10])),
            Ok(answer(acpid_errors::NO_DEVICE, &[], &[])),
        ]);
        assert_eq!(seen.deleted, [7, 8, 9, 10]);
        assert_eq!(seen.events, [Event::Malformed, Event::NoEvents]);
    }

    // Defect caught: a line logged for each call of an acpid that keeps
    // failing, or a later run of failures left out.
    #[test]
    fn a_run_of_failed_calls_is_reported_once()
    {
        let seen = watched(vec![
            Err(-9),
            Ok(answer(acpid_errors::SUCCESS, &[0], &[])),
            Ok(answer(acpid_errors::SUCCESS, &[1], &[])),
            Err(-9),
            Ok(answer(acpid_errors::NO_DEVICE, &[], &[])),
        ]);
        assert_eq!(
            seen.events,
            [
                Event::Failed(-9),
                Event::PowerButton,
                Event::Failed(-9),
                Event::NoEvents
            ]
        );
    }
}
