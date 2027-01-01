// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/power/src/lib.rs

//! What a kept driver does in a system sleep (docs/power-management.md §
//! Devices): it answers devmgr's `SUSPEND` and `RESUME`
//! (`ipc::driver_power_labels`) on a thread of its own (`start`), through a
//! [`Kept`]. A driver whose service loop runs one short request at a time keeps
//! its device behind a [`Gate`], and its [`Kept`] is the [`Control`] of that gate
//! over the driver's own [`Power`]. One whose loop has to answer its clients
//! while the device is down gives a [`Kept`] of its own.

pub mod alarm;

use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use ipc::IpcMessage;
use ipc::driver_power_labels::{self as labels, Op};
use ipc::gate::gate;

/// How long a `SUSPEND` waits for the request in flight, whatever answers it
/// ([`Kept::suspend`]); devmgr waits longer for the reply.
pub const DRAIN_BOUND: Duration = Duration::from_secs(10);

/// The device, which one request at a time uses, and none while the gate is
/// closed.
pub struct Gate<T>
{
    state: Mutex<State<T>>,
    /// The device came back, or the gate opened.
    changed: Condvar,
}

struct State<T>
{
    /// `None` while a request uses the device.
    device: Option<T>,
    closed: bool,
}

impl<T> Gate<T>
{
    /// An open gate to `device`.
    pub const fn new(device: T) -> Self
    {
        Self {
            state: Mutex::new(State {
                device: Some(device),
                closed: false,
            }),
            changed: Condvar::new(),
        }
    }

    /// Run one request on the device, once the gate is open.
    pub fn pass<R>(&self, request: impl FnOnce(&mut T) -> R) -> R
    {
        let mut state = self.lock();
        let mut device = loop
        {
            if !state.closed
                && let Some(device) = state.device.take()
            {
                break device;
            }
            state = self
                .changed
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        };
        drop(state);
        let result = request(&mut device);
        self.lock().device = Some(device);
        self.changed.notify_all();
        result
    }

    fn lock(&self) -> MutexGuard<'_, State<T>>
    {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Close the gate, wait at most `bound` for the request in flight, and run
    /// `act` on the device; `None` when the request did not end. The gate stays
    /// closed either way.
    fn close<R>(&self, bound: Duration, act: impl FnOnce(&mut T) -> R) -> Option<R>
    {
        self.lock().closed = true;
        self.changed
            .wait_timeout_while(self.lock(), bound, |state| state.device.is_none())
            .unwrap_or_else(PoisonError::into_inner)
            .0
            .device
            .as_mut()
            .map(act)
    }

    fn open(&self)
    {
        self.lock().closed = false;
        self.changed.notify_all();
    }
}

/// The driver could not do what it was asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failed;

/// What a kept driver does to its device in a sleep. Neither call runs beside
/// a request.
pub trait Power<T>
{
    /// Take what the control thread alone can hold, such as a binding of the
    /// device's I/O ports to it: called there once, before the first request
    /// is taken. A driver that could not refuses its `SUSPEND`s.
    fn begin(&mut self) {}

    /// Leave the device quiet and every interrupt line acknowledged, and
    /// acknowledge none from then on; a line devmgr may share is unbound, since
    /// another device's interrupt would leave it owing. `wake_delay` is the delay
    /// in milliseconds after which the machine is to wake; returns whether the
    /// driver set an alarm for it. Whether the alarm's line can wake the machine
    /// is devmgr's to know.
    ///
    /// # Errors
    /// The device is not quiet; it serves on once the gate opens.
    fn suspend(&mut self, device: &mut T, wake_delay: Option<u64>) -> Result<bool, Failed>;

    /// Set the device up from nothing.
    ///
    /// # Errors
    /// The device does not serve.
    fn resume(&mut self, device: &mut T) -> Result<(), Failed>;
}

/// What a `SUSPEND` came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suspend
{
    /// The device is quiet; `alarm` as [`Power::suspend`] returned it.
    Quiet
    {
        alarm: bool,
    },
    /// The request in flight did not end within the bound.
    Busy,
    Failed,
}

/// How a kept driver takes the two verbs. The control thread makes every call.
pub trait Kept
{
    /// Take what the control thread alone can hold: called there once, before
    /// the first request is taken.
    fn begin(&mut self) {}

    /// Answer a `SUSPEND`, waiting at most `bound` for the request in flight.
    /// `wake_delay` is that of [`Power::suspend`]. One that follows another
    /// without a `RESUME` fails and changes nothing.
    fn suspend(&mut self, wake_delay: Option<u64>, bound: Duration) -> Suspend;

    /// Answer a `RESUME`: set a suspended device up and serve; after a refused
    /// `SUSPEND` only serve, or set up a device it left down too; and without one
    /// do nothing.
    ///
    /// # Errors
    /// The device does not come back.
    fn resume(&mut self) -> Result<(), Failed>;

    /// The reply to one request on the control endpoint.
    fn answer(&mut self, request: &IpcMessage) -> IpcMessage
    {
        let admitted = match gate(&labels::TABLE, request)
        {
            Ok(admitted) => admitted,
            Err(refused) => return refused.reply(),
        };
        match admitted.op()
        {
            Op::Suspend =>
            {
                let delay = admitted
                    .words()
                    .first()
                    .copied()
                    .filter(|&delay| delay != 0);
                match self.suspend(delay, DRAIN_BOUND)
                {
                    Suspend::Quiet { alarm } => IpcMessage::builder(labels::SUCCESS)
                        .word(0, if alarm { labels::ALARM_SET } else { 0 })
                        .build(),
                    Suspend::Busy => IpcMessage::new(labels::BUSY),
                    Suspend::Failed => IpcMessage::new(labels::FAILED),
                }
            }
            Op::Resume => IpcMessage::new(match self.resume()
            {
                Ok(()) => labels::SUCCESS,
                Err(Failed) => labels::FAILED,
            }),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage
{
    Serving,
    /// A `SUSPEND` was refused: the gate is closed over a device that serves.
    Refused,
    Suspended,
}

/// The control endpoint's side of the gate.
pub struct Control<T, P>
{
    gate: Arc<Gate<T>>,
    power: P,
    stage: Stage,
}

impl<T, P: Power<T>> Control<T, P>
{
    /// The control of `gate`'s device, which serves.
    pub const fn new(gate: Arc<Gate<T>>, power: P) -> Self
    {
        Self {
            gate,
            power,
            stage: Stage::Serving,
        }
    }
}

impl<T, P: Power<T>> Kept for Control<T, P>
{
    fn begin(&mut self)
    {
        self.power.begin();
    }

    fn suspend(&mut self, wake_delay: Option<u64>, bound: Duration) -> Suspend
    {
        if self.stage != Stage::Serving
        {
            return Suspend::Failed;
        }
        self.stage = Stage::Refused;
        let power = &mut self.power;
        match self
            .gate
            .close(bound, |device| power.suspend(device, wake_delay))
        {
            None => Suspend::Busy,
            Some(Err(Failed)) => Suspend::Failed,
            Some(Ok(alarm)) =>
            {
                self.stage = Stage::Suspended;
                Suspend::Quiet { alarm }
            }
        }
    }

    /// Open the gate, over a device set up again when it was suspended. It stays
    /// closed when the device does not come back.
    fn resume(&mut self) -> Result<(), Failed>
    {
        if self.stage == Stage::Suspended
        {
            let power = &mut self.power;
            self.gate
                .close(Duration::ZERO, |device| power.resume(device))
                .unwrap_or(Err(Failed))?;
        }
        if self.stage != Stage::Serving
        {
            self.stage = Stage::Serving;
            self.gate.open();
        }
        Ok(())
    }
}

/// Start the thread that serves `endpoint`, the driver's control endpoint
/// (`driver_binding::resources::SLOT_CONTROL`), through `control`. It starts the
/// process's log sender first: a hook logs before the reply that devmgr bounds,
/// under the gate its clients' requests need, and so must not wait for logd
/// (`runtime/ruststd/README.md` § Held log lines). A driver that fails its setup
/// after this call ends through [`setup_failed`].
///
/// # Errors
/// No endpoint was delivered (`endpoint` is 0), or the thread was not
/// started.
#[cfg(target_os = "seraph")]
pub fn start<K>(endpoint: u64, mut control: K) -> std::io::Result<()>
where
    K: Kept + Send + 'static,
{
    if endpoint == 0
    {
        return Err(std::io::ErrorKind::NotFound.into());
    }
    std::os::seraph::log::send_from_thread();
    std::thread::Builder::new()
        .name("power".into())
        .spawn(move || -> ! {
            let ipc_buf = std::os::seraph::current_ipc_buf();
            let mut guard = ipc::recv_guard::RecvGuard::new(recv_pool::log_recv_failure);
            let mut reply = ipc::serve::Reply::new();
            control.begin();
            loop
            {
                // SAFETY: ipc_buf is this thread's IPC buffer page, which the
                // runtime's thread start registered.
                match unsafe { ipc::serve::next_request(endpoint, &mut reply, ipc_buf) }
                {
                    Ok(request) =>
                    {
                        guard.on_success();
                        reply.set(control.answer(&request));
                    }
                    Err(e) => guard.on_failure(e),
                }
            }
        })
        .map(|_| ())
}

/// End the process with `EXIT_SETUP_FAILED` after a setup failure its caller
/// logged (docs/supervision.md § Setup Failure): through `std::process::exit`,
/// since the log sender [`start`] began can still hold the line, which a bare
/// thread exit or `ipc::setup_failure::exit` would lose.
#[cfg(target_os = "seraph")]
pub fn setup_failed() -> !
{
    std::process::exit(ipc::setup_failure::EXIT_SETUP_FAILED.cast_signed())
}

#[cfg(test)]
mod tests
{
    use super::*;
    use std::sync::mpsc;
    use std::thread;

    /// Long enough that no test reaches it.
    const LONG: Duration = Duration::from_secs(60);

    /// The device is what was done to it.
    type Log = Vec<&'static str>;

    #[derive(Default)]
    struct Hooks
    {
        suspend_fails: bool,
        resume_fails: bool,
        delay: Option<u64>,
    }

    impl Power<Log> for Hooks
    {
        fn suspend(&mut self, device: &mut Log, wake_delay: Option<u64>) -> Result<bool, Failed>
        {
            self.delay = wake_delay;
            if self.suspend_fails
            {
                return Err(Failed);
            }
            device.push("suspend");
            Ok(wake_delay.is_some())
        }

        fn resume(&mut self, device: &mut Log) -> Result<(), Failed>
        {
            if self.resume_fails
            {
                return Err(Failed);
            }
            device.push("resume");
            Ok(())
        }
    }

    fn control(power: Hooks) -> (Arc<Gate<Log>>, Control<Log, Hooks>)
    {
        let gate = Arc::new(Gate::new(Log::new()));
        (Arc::clone(&gate), Control::new(gate, power))
    }

    /// Start a request on a thread of its own; the channel tells its end.
    fn request(gate: &Arc<Gate<Log>>) -> mpsc::Receiver<()>
    {
        let (done, ended) = mpsc::channel();
        let gate = Arc::clone(gate);
        thread::spawn(move || {
            gate.pass(|log| log.push("request"));
            let _ = done.send(());
        });
        ended
    }

    // Defect caught: a request that reaches a suspended device, or one that is
    // lost instead of waiting.
    #[test]
    fn a_request_waits_out_the_sleep()
    {
        let (gate, mut control) = control(Hooks::default());
        assert_eq!(
            control.suspend(Some(5), LONG),
            Suspend::Quiet { alarm: true }
        );
        assert_eq!(control.power.delay, Some(5));
        let ended = request(&gate);
        assert!(ended.recv_timeout(Duration::from_millis(50)).is_err());
        assert_eq!(control.resume(), Ok(()));
        ended.recv_timeout(LONG).unwrap();
        gate.pass(|log| assert_eq!(*log, ["suspend", "resume", "request"]));
    }

    // Defect caught: a device suspended under the request that uses it, or a
    // drain without a bound.
    #[test]
    fn a_suspend_waits_for_the_request_in_flight_and_no_longer_than_its_bound()
    {
        let (gate, mut control) = control(Hooks::default());
        let (started, start) = mpsc::channel();
        let (release, held) = mpsc::channel::<()>();
        let user = thread::spawn({
            let gate = Arc::clone(&gate);
            move || {
                gate.pass(|log| {
                    started.send(()).unwrap();
                    held.recv().unwrap();
                    log.push("request");
                });
            }
        });
        start.recv().unwrap();
        assert_eq!(
            control.suspend(None, Duration::from_millis(20)),
            Suspend::Busy
        );
        // Refused, it keeps the next request out until the RESUME.
        let next = request(&gate);
        release.send(()).unwrap();
        user.join().unwrap();
        assert!(next.recv_timeout(Duration::from_millis(50)).is_err());
        assert_eq!(control.resume(), Ok(()));
        next.recv_timeout(LONG).unwrap();
        gate.pass(|log| assert_eq!(*log, ["request", "request"], "no hook ran"));
        assert_eq!(control.suspend(None, LONG), Suspend::Quiet { alarm: false });
    }

    // Defect caught: a device set up again that never went down.
    #[test]
    fn a_resume_after_a_failed_suspend_only_opens_the_gate()
    {
        let (gate, mut control) = control(Hooks {
            suspend_fails: true,
            ..Hooks::default()
        });
        assert_eq!(control.suspend(None, LONG), Suspend::Failed);
        assert_eq!(control.resume(), Ok(()));
        gate.pass(|log| assert_eq!(*log, Log::new()));
    }

    // Defect caught: a RESUME devmgr sends whatever became of the SUSPEND
    // resetting a device that serves.
    #[test]
    fn a_resume_without_a_suspend_does_nothing()
    {
        let (gate, mut control) = control(Hooks::default());
        assert_eq!(control.resume(), Ok(()));
        gate.pass(|log| assert_eq!(*log, Log::new()));
    }

    // Defect caught: a device suspended twice, its saved state lost.
    #[test]
    fn a_second_suspend_fails_and_changes_nothing()
    {
        let (gate, mut control) = control(Hooks::default());
        control.suspend(None, LONG);
        assert_eq!(control.suspend(None, LONG), Suspend::Failed);
        assert_eq!(control.resume(), Ok(()));
        gate.pass(|log| assert_eq!(*log, ["suspend", "resume"]));
    }

    // Defect caught: a reply that hides the alarm or the reason, the delay 0
    // passed on as one, or a request answered past the gate table.
    #[test]
    fn each_request_is_answered_with_its_status()
    {
        let send = |control: &mut Control<Log, Hooks>, label, words: &[u64], badge| {
            let mut request = IpcMessage::builder(label);
            for (index, &word) in words.iter().enumerate()
            {
                request = request.word(index, word);
            }
            let mut request = request.build();
            request.badge = badge;
            let reply = control.answer(&request);
            (reply.label, reply.words().to_vec())
        };
        let devmgr = labels::DEVMGR_BADGE;
        let (_, mut served) = control(Hooks::default());
        for (delay, alarm) in [(5, labels::ALARM_SET), (0, 0)]
        {
            assert_eq!(
                send(&mut served, labels::SUSPEND, &[delay], devmgr),
                (labels::SUCCESS, vec![alarm])
            );
            assert_eq!(
                send(&mut served, labels::SUSPEND, &[delay], devmgr),
                (labels::FAILED, vec![])
            );
            assert_eq!(
                send(&mut served, labels::RESUME, &[], devmgr),
                (labels::SUCCESS, vec![])
            );
        }
        let (_, mut broken) = control(Hooks {
            resume_fails: true,
            ..Hooks::default()
        });
        send(&mut broken, labels::SUSPEND, &[0], devmgr);
        assert_eq!(
            send(&mut broken, labels::RESUME, &[], devmgr),
            (labels::FAILED, vec![])
        );
        let (_, mut refused) = control(Hooks::default());
        send(&mut refused, labels::SUSPEND, &[0], 0);
        assert_eq!(refused.stage, Stage::Serving, "no right, no suspend");
    }

    // Defect caught: requests let through to a device that did not come back.
    #[test]
    fn a_failed_resume_keeps_the_gate_closed()
    {
        let (gate, mut control) = control(Hooks {
            resume_fails: true,
            ..Hooks::default()
        });
        control.suspend(None, LONG);
        assert_eq!(control.resume(), Err(Failed));
        assert!(
            request(&gate)
                .recv_timeout(Duration::from_millis(50))
                .is_err()
        );
    }
}
