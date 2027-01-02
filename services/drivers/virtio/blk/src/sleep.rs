// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/virtio/blk/src/sleep.rs

//! The driver's part in a system sleep (docs/power-management.md § Devices):
//! the service loop takes its device down and up itself, between two requests,
//! and answers its service endpoint in between.
//!
//! The control thread, the only receiver of devmgr's `SUSPEND` and `RESUME`,
//! sends each on to the service loop as a request of the driver's own
//! ([`Relay`]), and the loop keeps in a [`Hold`] whether its device is down.

use core::time::Duration;

use driver_power::{Failed, Kept, Suspend};
use ipc::{blk_errors, driver_power_labels};

use blk_server::Mapping;

use crate::{RESUME, SUSPEND};

/// Whether the service loop holds its device's requests: from the `SUSPEND`
/// it took until a `RESUME` that set the device up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Hold
{
    /// The device serves.
    #[default]
    Serving,
    /// The device is down, and no request reaches it.
    Held,
}

impl Hold
{
    /// Whether the device is down.
    #[must_use]
    pub const fn held(self) -> bool
    {
        matches!(self, Hold::Held)
    }

    /// Take a [`SUSPEND`]: have `down` take the device down. Returns how the
    /// loop stands after it, and the `driver_power_labels` code to reply. A
    /// device `down` could not quiet serves nothing either until it is set up
    /// from nothing. A second one without a [`RESUME`] fails and changes
    /// nothing.
    pub fn suspend(self, down: impl FnOnce() -> Result<(), Failed>) -> (Self, u64)
    {
        let quiet = if self.held() { Err(Failed) } else { down() };
        (Hold::Held, answer(quiet))
    }

    /// Take a [`RESUME`]: have `up` set a device that is down up again. One
    /// that serves already is left alone, which is what a `SUSPEND` withdrawn
    /// before the loop took it leaves. Returns as [`Hold::suspend`]; the device
    /// stays down when it does not come back.
    pub fn resume(self, up: impl FnOnce() -> Result<(), Failed>) -> (Self, u64)
    {
        let serves = if self.held() { up() } else { Ok(()) };
        let hold = match serves
        {
            Ok(()) => Hold::Serving,
            Err(Failed) => Hold::Held,
        };
        (hold, answer(serves))
    }

    /// The answer to a `BLK_REGION_STATE` on a region that stands as `mapping`
    /// with devmgr: a mapped one serves no transfer either while the device is
    /// down.
    #[must_use]
    pub const fn state(self, mapping: Mapping) -> u64
    {
        match (self, mapping)
        {
            (Hold::Held, Mapping::At(_)) => blk_errors::REGION_PENDING,
            _ => mapping.state(),
        }
    }
}

/// The code that says how a verb was carried out.
const fn answer(done: Result<(), Failed>) -> u64
{
    match done
    {
        Ok(()) => driver_power_labels::SUCCESS,
        Err(Failed) => driver_power_labels::FAILED,
    }
}

/// How the control thread's request to the service loop ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Relayed
{
    /// The loop answered this `driver_power_labels` code.
    Answered(u64),
    /// The bound passed first, and the kernel withdrew the request. The loop
    /// may have taken it just before.
    Withdrawn,
    /// The call was interrupted; the loop may have taken the request.
    Interrupted,
    /// The call failed.
    Lost,
}

/// The control thread's side: `call` sends a label, [`SUSPEND`] or [`RESUME`],
/// to the service loop and waits for the answer, at most as long as the bound
/// it is given.
pub struct Relay<C>
{
    call: C,
}

impl<C: FnMut(u64, Option<Duration>) -> Relayed> Relay<C>
{
    pub const fn new(call: C) -> Self
    {
        Self { call }
    }
}

impl<C: FnMut(u64, Option<Duration>) -> Relayed> Kept for Relay<C>
{
    /// The loop takes the verb once the transfer in flight has ended, so the
    /// wait for it is the drain. One withdrawn as the loop took it leaves the
    /// device down, which the `RESUME` that follows every refusal ends.
    fn suspend(&mut self, _wake_delay: Option<u64>, bound: Duration) -> Suspend
    {
        match (self.call)(SUSPEND, Some(bound))
        {
            Relayed::Answered(driver_power_labels::SUCCESS) => Suspend::Quiet { alarm: false },
            Relayed::Withdrawn => Suspend::Busy,
            Relayed::Answered(_) | Relayed::Interrupted | Relayed::Lost => Suspend::Failed,
        }
    }

    /// Passed on whatever became of the `SUSPEND` before it, since the loop
    /// alone knows whether it took it. It has no bound of its own: the loop
    /// takes it after one transfer and one reset at most, each of which has one.
    fn resume(&mut self) -> Result<(), Failed>
    {
        loop
        {
            match (self.call)(RESUME, None)
            {
                Relayed::Answered(driver_power_labels::SUCCESS) => return Ok(()),
                // The loop that carried it out answers the next one the same.
                Relayed::Interrupted =>
                {}
                Relayed::Answered(_) | Relayed::Withdrawn | Relayed::Lost => return Err(Failed),
            }
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use blk_server::MapRefusal;
    use std::sync::mpsc::{Receiver, Sender, channel};
    use std::sync::{Arc, Mutex};
    use std::thread;

    /// A bound no test waits out.
    const LONG: Duration = Duration::from_secs(60);
    /// A bound a test waits out.
    const SHORT: Duration = Duration::from_millis(50);

    #[derive(Debug, PartialEq, Eq)]
    enum Event
    {
        Transferred(u32),
        Pending(u32),
        Down,
        Up,
    }

    /// What reaches the played service loop.
    enum Request
    {
        /// A transfer, which ends once its channel says so.
        Transfer(u32, Receiver<()>),
        Verb(u64, Arc<Mutex<Call>>, Sender<u64>),
        Stop,
    }

    /// One call to the loop, as the kernel keeps it: withdrawn or taken, never
    /// both.
    #[derive(PartialEq, Eq)]
    enum Call
    {
        Queued,
        Taken,
        Withdrawn,
    }

    /// The service loop over a device that is up or down, one request at a time.
    fn serve(requests: &Receiver<Request>) -> Vec<Event>
    {
        let mut hold = Hold::default();
        let mut events = Vec::new();
        loop
        {
            match requests.recv().unwrap()
            {
                Request::Stop => return events,
                Request::Transfer(n, _) if hold.held() => events.push(Event::Pending(n)),
                Request::Transfer(n, ends) =>
                {
                    ends.recv().unwrap();
                    events.push(Event::Transferred(n));
                }
                Request::Verb(label, call, reply) =>
                {
                    {
                        let mut call = call.lock().unwrap();
                        if *call == Call::Withdrawn
                        {
                            continue;
                        }
                        *call = Call::Taken;
                    }
                    let (next, code) = if label == SUSPEND
                    {
                        hold.suspend(|| {
                            events.push(Event::Down);
                            Ok(())
                        })
                    }
                    else
                    {
                        hold.resume(|| {
                            events.push(Event::Up);
                            Ok(())
                        })
                    };
                    hold = next;
                    // The caller may have given up.
                    let _ = reply.send(code);
                }
            }
        }
    }

    /// The control thread's call over the played kernel: past its bound the
    /// request is withdrawn, or its answer lost when the loop has taken it.
    fn relay(to: Sender<Request>) -> Relay<impl FnMut(u64, Option<Duration>) -> Relayed>
    {
        Relay::new(move |label, bound: Option<Duration>| {
            let call = Arc::new(Mutex::new(Call::Queued));
            let (reply, answer) = channel();
            to.send(Request::Verb(label, Arc::clone(&call), reply))
                .unwrap();
            if let Ok(code) = answer.recv_timeout(bound.unwrap_or(LONG))
            {
                return Relayed::Answered(code);
            }
            let mut call = call.lock().unwrap();
            if *call == Call::Queued
            {
                *call = Call::Withdrawn;
            }
            Relayed::Withdrawn
        })
    }

    fn transfer(to: &Sender<Request>, n: u32) -> Sender<()>
    {
        let (end, ends) = channel();
        to.send(Request::Transfer(n, ends)).unwrap();
        end
    }

    // Defect caught: a device taken down under a transfer in flight, a transfer
    // sent to a device that is down, or one refused after the RESUME.
    #[test]
    fn a_transfer_in_flight_ends_before_the_device_goes_down()
    {
        let (to, requests) = channel();
        let served = thread::spawn(move || serve(&requests));
        let first = transfer(&to, 1);
        let mut control = relay(to.clone());
        let suspended = thread::spawn(move || {
            let answer = control.suspend(None, LONG);
            (control, answer)
        });
        // The verb waits behind the transfer, whichever is sent first here.
        thread::sleep(SHORT);
        assert!(!suspended.is_finished(), "suspended over a transfer");
        first.send(()).unwrap();
        let (mut control, answer) = suspended.join().unwrap();
        assert_eq!(answer, Suspend::Quiet { alarm: false });
        let _held = transfer(&to, 2);
        assert_eq!(control.resume(), Ok(()));
        transfer(&to, 3).send(()).unwrap();
        to.send(Request::Stop).unwrap();
        assert_eq!(
            served.join().unwrap(),
            [
                Event::Transferred(1),
                Event::Down,
                Event::Pending(2),
                Event::Up,
                Event::Transferred(3),
            ]
        );
    }

    // Defect caught: a drain past its bound that loses the transfer in flight or
    // the ones after it, or that still takes the device down later.
    #[test]
    fn a_drain_past_its_bound_refuses_the_suspend_and_loses_nothing()
    {
        let (to, requests) = channel();
        let served = thread::spawn(move || serve(&requests));
        let first = transfer(&to, 1);
        let mut control = relay(to.clone());
        assert_eq!(control.suspend(None, SHORT), Suspend::Busy);
        first.send(()).unwrap();
        transfer(&to, 2).send(()).unwrap();
        // The abort's.
        assert_eq!(control.resume(), Ok(()));
        transfer(&to, 3).send(()).unwrap();
        to.send(Request::Stop).unwrap();
        assert_eq!(
            served.join().unwrap(),
            [
                Event::Transferred(1),
                Event::Transferred(2),
                Event::Transferred(3),
            ]
        );
    }

    // Defect caught: a loop that took the SUSPEND as its bound passed left down
    // after the answer BUSY. The abort's RESUME and the one devmgr sends when
    // the phase's owner is lost are the same request, and either may come twice.
    #[test]
    fn a_resume_brings_back_a_loop_that_took_a_withdrawn_suspend()
    {
        for resumes in [1, 2]
        {
            let mut hold = Hold::default();
            let mut ups = 0;
            let mut control = Relay::new(|label, bound| {
                if label == SUSPEND
                {
                    assert_eq!(bound, Some(SHORT));
                    (hold, _) = hold.suspend(|| Ok(()));
                    return Relayed::Withdrawn;
                }
                let (next, code) = hold.resume(|| {
                    ups += 1;
                    Ok(())
                });
                hold = next;
                Relayed::Answered(code)
            });
            assert_eq!(control.suspend(None, SHORT), Suspend::Busy);
            for _ in 0..resumes
            {
                assert_eq!(control.resume(), Ok(()));
            }
            assert_eq!((hold, ups), (Hold::Serving, 1));
        }
    }

    // Defect caught: an interrupted RESUME taken for a device that did not come
    // back, or an interrupted SUSPEND for a device that is quiet.
    #[test]
    fn an_interrupted_resume_is_sent_again()
    {
        let mut calls = 0;
        let mut control = Relay::new(|label, _| {
            calls += 1;
            if calls <= 2
            {
                Relayed::Interrupted
            }
            else
            {
                assert_eq!(label, RESUME);
                Relayed::Answered(driver_power_labels::SUCCESS)
            }
        });
        assert_eq!(control.suspend(None, LONG), Suspend::Failed);
        assert_eq!(control.resume(), Ok(()));
        assert_eq!(calls, 3);
    }

    // Defect caught: a device that could not be quieted, or did not come back,
    // served on; or a second SUSPEND that takes the device down twice.
    #[test]
    fn the_loop_serves_only_over_a_device_that_is_up()
    {
        let failed = driver_power_labels::FAILED;
        assert_eq!(Hold::Serving.suspend(|| Err(Failed)), (Hold::Held, failed));
        assert_eq!(
            Hold::Held.suspend(|| unreachable!("the device is down")),
            (Hold::Held, failed)
        );
        assert_eq!(Hold::Held.resume(|| Err(Failed)), (Hold::Held, failed));
        assert_eq!(
            Hold::Serving.resume(|| unreachable!("the device serves")),
            (Hold::Serving, driver_power_labels::SUCCESS)
        );
    }

    // Defect caught: a mapped region of a held disk said to serve, or devmgr's
    // refusal of one hidden by the hold.
    #[test]
    fn a_held_disks_region_is_pending()
    {
        let mapped = Mapping::At(0x1000);
        let refused = Mapping::Refused(MapRefusal::Limit);
        assert_eq!(Hold::Held.state(mapped), blk_errors::REGION_PENDING);
        assert_eq!(Hold::Serving.state(mapped), blk_errors::SUCCESS);
        for hold in [Hold::Held, Hold::Serving]
        {
            assert_eq!(hold.state(refused), blk_errors::REGION_LIMIT);
            assert_eq!(hold.state(Mapping::Pending), blk_errors::REGION_PENDING);
        }
    }
}
