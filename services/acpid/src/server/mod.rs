// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/acpid/src/server/mod.rs

//! acpid's service once start-up is done (services/acpid/docs/startup.md
//! § Threads): the evaluation thread's work loop, the receivers that serve
//! the requests of `ipc::acpid_labels` on acpid's service endpoint, and the
//! event thread that takes the SCI. The event devices' lines have a thread of
//! their own ([`EventLines::watch`]).
//!
//! The evaluation thread owns the namespace, so every evaluation runs on it, in
//! turn: it takes [`Work`] from a channel (a power request a receiver forwards,
//! a GPE the event thread found, a power-button press it found, to log, the
//! power button to enable again once its press was delivered, an event device's
//! line that fired, or the end of devmgr's hotplug job) and blocks on nothing
//! else. After each, it acts on the `Notify` calls the evaluations made: a
//! press of a control-method power button is logged and posted for
//! `WAIT_EVENT`, and each hotplug event of a slot below a port goes to the
//! hotplug thread, which asks devmgr to run the slot's job and hands its end
//! back, on which the evaluation thread runs the slot's `_EJ0` and `_OST`
//! ([`hotplug`]). The event thread blocks on the SCI's notification alone: on
//! each SCI it disables what fired ([`events::scan`]), hands it on, and
//! acknowledges the interrupt; it runs no AML and makes no IPC, a log line
//! included, so a slow logd holds up no event. Each receiver blocks in
//! `ipc_recv`, on the evaluation thread's answer to a request it forwarded, or,
//! for `WAIT_EVENT`, on the event mailbox. At most one `WAIT_EVENT` waits at a
//! time, a later one taking its place, so the other receiver is free for
//! the other requests.
//!
//! Around a sleep the machine wakes from ([`suspend`]), the evaluation thread
//! holds the event thread and the event-line thread, which then take no event
//! and acknowledge no line.

mod suspend;

use std::sync::mpsc::{self, Receiver, Sender, SyncSender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use acpid::event_device;
use acpid::events::{self, Fired, Handled, Handler, Layout, Presses, Start};
use acpid::hotplug::{self, Event, Held, HotplugJob, HotplugSlots, Outcome};
use acpid::power::{self, Derived, Request};
use acpid::sleep::{Hold, WakeDevice};
use aml::namespace::NodeId;
use aml::{Evaluator, Namespace};
use ipc::gate::gate;
use ipc::log_flush::Flush;
use ipc::serve::{Reply, next_request};
use ipc::{IpcMessage, acpid_errors, acpid_labels, devmgr_errors, devmgr_labels};

use crate::arch::current::{Events, Ports, Power};
use crate::devmgr::{CallError, Devmgr};
use crate::event_lines::EventLines;
use crate::platform::{Platform, path_text};
use crate::startup::path;

/// How long a sleep keeps the events quiesced after its sleep register
/// writes return before it takes the platform to be still running and enables
/// the GPEs again ([`events::resume`]): ACPICA's wait before it takes an S4 or
/// S5 write as not taken. A platform entering the state stops well within it,
/// with only its wake events enabled.
const SLEEP_GRACE: Duration = Duration::from_secs(10);

/// The receiver threads on acpid's endpoint (`docs/limits.md`): one can
/// hold a `WAIT_EVENT` while the other serves the other requests.
const RECEIVERS: usize = 2;

/// Work for the evaluation thread.
enum Work
{
    /// Run the method of the GPE, which fired and is disabled.
    Gpe(u16),
    /// A power request a receiver forwards, and where its status goes.
    Power(Request, SyncSender<u64>),
    /// A `QUERY_SLEEP` of the state a receiver forwards, and where its
    /// answer goes.
    QuerySleep(u8, SyncSender<Result<SleepControl, u64>>),
    /// A `SLEEP_PREPARE` with the drivers' wake sources a receiver forwards, and
    /// where its answer goes: the wake sources armed and the sleep call's
    /// operand.
    Prepare(u64, SyncSender<Result<[u64; 2], u64>>),
    /// The power button was pressed, which is logged.
    Pressed,
    /// A press of the fixed power button was delivered: clear its status and
    /// enable the button again.
    Rearm,
    /// Run the method of the event line of this index, which fired.
    EventLine(usize),
    /// devmgr's job of the hotplug event of the slot device `.0` ended:
    /// the functions it recorded or removed, or why the call failed.
    Hotplug(NodeId, Result<u64, CallError>),
}

/// A thread whose end ends acpid: its drop, on return or in a panic's
/// unwind, tells `main`, which exits so that svcmgr restarts acpid.
pub struct Watched
{
    name: &'static str,
    ended: Sender<&'static str>,
}

impl Watched
{
    /// The thread `name`, whose end is sent on `ended`.
    pub const fn new(name: &'static str, ended: Sender<&'static str>) -> Self
    {
        Self { name, ended }
    }
}

impl Drop for Watched
{
    fn drop(&mut self)
    {
        let _ = self.ended.send(self.name);
    }
}

/// The event mailbox: the power button is posted to it, and `WAIT_EVENT`
/// waits on it.
struct Mailbox
{
    mail: Mutex<Mail>,
    changed: Condvar,
}

struct Mail
{
    /// Whether there is an event to wait for: the SCI is taken and the
    /// fixed power button enabled, or a control-method power button's press
    /// can be reported ([`event_device::reported`]). `WAIT_EVENT` replies
    /// `NO_DEVICE` otherwise.
    waitable: bool,
    /// The presses not yet delivered.
    pending: Presses,
    /// Whether a press was delivered since the last `WAIT_EVENT` came: its
    /// caller may not have acted on it yet.
    delivered: bool,
    /// The number of the latest `WAIT_EVENT`; an earlier one sees it change
    /// and is superseded.
    waiter: u64,
}

impl Mailbox
{
    /// With nothing to wait for yet, no press and no `WAIT_EVENT`.
    fn new() -> Self
    {
        Self {
            mail: Mutex::new(Mail {
                waitable: false,
                pending: Presses::default(),
                delivered: false,
                waiter: 0,
            }),
            changed: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Mail>
    {
        self.mail.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Post `presses` and wake the waiting `WAIT_EVENT`.
    fn post(&self, presses: Presses)
    {
        self.lock().pending.add(presses);
        self.changed.notify_all();
    }
}

/// The events start-up acquired: the event blocks and the SCI, and whether
/// the FADT declares the fixed power button.
pub struct EventSource
{
    /// The event blocks and the SCI.
    pub events: Events,
    /// Whether the FADT declares the fixed power button
    /// ([`events::fixed_power_button`]).
    pub power_button: bool,
}

/// What start-up found for acpid to serve.
pub struct Sources
{
    /// What it acquired of the event blocks and the SCI; `None` without them.
    pub events: Option<EventSource>,
    /// The event devices' lines it took.
    pub event_lines: EventLines,
    /// The devices that can wake the machine by a GPE.
    pub wake_devices: Vec<WakeDevice>,
    /// What the hotplug thread takes.
    pub hotplug: HotplugSource,
}

/// What start-up hands the hotplug thread.
pub struct HotplugSource
{
    /// Its handle for its calls to devmgr.
    pub devmgr: Devmgr,
    /// The hotplug slots behind the PCI host bridges start-up found.
    pub slots: HotplugSlots,
}

/// What the evaluation thread holds of the events once they are armed.
struct Armed
{
    layout: Layout,
    regs: Arc<Mutex<Ports>>,
    handlers: Vec<Handler>,
    /// The events [`events::arm`] enables, whose GPEs a sleep that returns
    /// enables again ([`events::resume`]).
    handled: Handled,
    /// The SCI's `Interrupt` cap.
    sci: u64,
    /// The notification the SCI signals.
    notification: u64,
    /// Where a sleep holds the event thread.
    hold: Arc<Hold>,
}

/// Arm the events, start the receivers on `service`, the event-line thread and
/// the hotplug thread, and run the evaluation thread's work loop for acpid's
/// lifetime: `ns` is the namespace start-up loaded, `None` when the DSDT could
/// not be; `platform` the evaluator's host; `power` the sleep and reset
/// registers; `sources` what start-up found to serve; `ended` where each
/// watched thread's end is sent.
pub fn serve(
    service: u64,
    mut ns: Option<&mut Namespace>,
    platform: &mut Platform<'_>,
    power: &Power,
    sources: Sources,
    ended: &Sender<&'static str>,
) -> !
{
    let Sources {
        events,
        event_lines,
        wake_devices,
        hotplug,
    } = sources;
    let (work, jobs) = mpsc::channel();
    let mut hotplug = start_hotplug(hotplug, &work, ended);
    let mailbox = Arc::new(Mailbox::new());
    let armed = events.and_then(|source| arm(source, ns.as_deref(), &mailbox, &work, ended));
    let gpes = armed.as_ref().map_or(0, |armed| armed.handled.gpes.len());
    if event_device::reported(platform.buttons(), event_lines.count(), gpes)
    {
        mailbox.lock().waitable = true;
    }
    let signalled = work.clone();
    event_lines.watch(
        move |index| {
            let _ = signalled.send(Work::EventLine(index));
        },
        ended,
    );
    start_receivers(service, &mailbox, &work, ended);
    let mut suspend = suspend::Suspend::new(
        armed.as_ref(),
        &event_lines,
        &wake_devices,
        power,
        &mailbox,
        &work,
    );
    loop
    {
        // The `Notify` calls of start-up's evaluations, then of each work
        // item's.
        post_press(platform, &mailbox);
        if let Some(ns) = ns.as_deref_mut()
        {
            hotplug.route_hotplug_notes(ns, platform);
        }
        // `work`, a sender, lives in this frame, so the receive does not
        // fail.
        let Ok(job) = jobs.recv()
        else
        {
            std::os::seraph::log!(critical: "the work channel closed");
            syscall::process_exit(1);
        };
        match job
        {
            Work::Power(request, status) =>
            {
                let code = match request
                {
                    Request::Sleep(state, flush) =>
                    {
                        let events = armed.as_ref().map(|armed| (armed, &*mailbox, &work));
                        sleep(state, flush, ns.as_deref_mut(), platform, power, events)
                    }
                    Request::Reset(flush) => reset(power, flush),
                    Request::SleepLeft(end) => suspend.left(ns.as_deref_mut(), platform, end),
                    Request::SleepDone => suspend.done(ns.as_deref_mut(), platform),
                    Request::QuerySleep(_) | Request::WaitEvent | Request::SleepPrepare(_) =>
                    {
                        acpid_errors::INVALID_REQUEST
                    }
                };
                let _ = status.send(code);
            }
            Work::QuerySleep(state, answer) =>
            {
                let control = query_sleep(state, ns.as_deref_mut(), platform, power);
                // A receiver that is gone leaves the derivation here.
                if let Err(mpsc::SendError(Ok(control))) = answer.send(control)
                {
                    let _ = syscall::cap_delete(control.derived.cap);
                }
            }
            Work::Prepare(sources, answer) =>
            {
                let _ = answer.send(suspend.prepare(ns.as_deref_mut(), platform, sources));
            }
            Work::Gpe(gpe) =>
            {
                if let Some(armed) = &armed
                {
                    dispatch(gpe, armed, ns.as_deref_mut(), platform);
                }
            }
            Work::Pressed => std::os::seraph::log!("power button pressed"),
            Work::Rearm =>
            {
                if let Some(armed) = &armed
                {
                    events::rearm_power_button(&mut *lock(&armed.regs), &armed.layout);
                }
            }
            Work::EventLine(index) => event_lines.run(index, ns.as_deref_mut(), platform),
            Work::Hotplug(slot, answer) =>
            {
                hotplug.end_hotplug_job(ns.as_deref_mut(), platform, slot, answer);
            }
        }
    }
}

/// Post a press of a control-method power button the evaluations made since the
/// last call.
fn post_press(platform: &mut Platform<'_>, mailbox: &Mailbox)
{
    if platform.take_press()
    {
        // Logged first, so the line precedes the sleep the press brings.
        std::os::seraph::log!("power button pressed");
        mailbox.post(Presses::CONTROL_METHOD);
    }
}

/// Start the [`RECEIVERS`] threads that serve the requests on `service`.
fn start_receivers(
    service: u64,
    mailbox: &Arc<Mailbox>,
    work: &Sender<Work>,
    ended: &Sender<&'static str>,
)
{
    for _ in 0..RECEIVERS
    {
        let (mailbox, work, ended) = (Arc::clone(mailbox), work.clone(), ended.clone());
        let spawned = std::thread::Builder::new()
            .name("acpid-recv".into())
            .spawn(move || {
                let _watched = Watched::new("receiver", ended);
                receive(service, &mailbox, &work);
            });
        if let Err(e) = spawned
        {
            // A request would wait unanswered behind a held `WAIT_EVENT`, as
            // when a receiver ends: exit, and svcmgr restarts acpid.
            std::os::seraph::log!(error: "receiver not spawned: {e}");
            syscall::process_exit(1);
        }
    }
}

/// The evaluation thread's side of hotplug: the slots it holds the events
/// of, and the channel the hotplug thread takes the jobs to ask on.
struct HotplugServer
{
    slots: HotplugSlots,
    asks: Sender<HotplugJob>,
}

/// Start the hotplug thread, which asks devmgr, through the handle of
/// `source`, for the job of each event it is sent, one at a time, and posts
/// each job's end to `work`; the server of the slots of `source` that sends
/// it the events. A
/// thread that cannot start exits acpid, as a receiver's does, and svcmgr
/// restarts it.
fn start_hotplug(
    source: HotplugSource,
    work: &Sender<Work>,
    ended: &Sender<&'static str>,
) -> HotplugServer
{
    let HotplugSource { devmgr, slots } = source;
    let (asks, asked) = mpsc::channel::<HotplugJob>();
    let (work, ended) = (work.clone(), ended.clone());
    let spawned = std::thread::Builder::new()
        .name("acpid-hotplug".into())
        .spawn(move || {
            let _watched = Watched::new("hotplug", ended);
            // The evaluation thread holds the sender for acpid's lifetime.
            while let Ok(job) = asked.recv()
            {
                let event = match job.event
                {
                    Event::Check => devmgr_labels::HOTPLUG_ADDED,
                    Event::Eject => devmgr_labels::HOTPLUG_REMOVED,
                };
                let answer = devmgr.acpi_hotplug(event, job.port);
                if work.send(Work::Hotplug(job.slot, answer)).is_err()
                {
                    return;
                }
            }
        });
    if let Err(e) = spawned
    {
        std::os::seraph::log!(error: "hotplug thread not spawned: {e}");
        syscall::process_exit(1);
    }
    HotplugServer { slots, asks }
}

impl HotplugServer
{
    /// Act on the hotplug `Notify` calls `platform` kept: each Bus Check,
    /// Device Check or Eject Request of a device below a port of one of the
    /// slots' host bridges is held in the slots until its job ends, and sent
    /// to the hotplug thread unless an event of its slot was sent before it,
    /// behind which it waits. An event its slot holds already, the
    /// firmware's repeat of it, is dropped, so each slot holds at most one
    /// event of each kind. A `Notify` of no such device is logged and
    /// dropped.
    fn route_hotplug_notes(&mut self, ns: &mut Namespace, platform: &mut Platform<'_>)
    {
        for (target, value) in platform.take_hotplug_notes()
        {
            let at = path_text(&target);
            // The host keeps only hotplug events (`hotplug::keep`).
            let Some(event) = Event::of(value)
            else
            {
                continue;
            };
            let Some(slot) = hotplug::target(ns, &target)
            else
            {
                std::os::seraph::log!(warn: "{at}: Notify({value:#x}) dropped: no such object");
                continue;
            };
            if self.slots.holds(slot, event)
            {
                std::os::seraph::log!(debug: "{at}: Notify({value:#x}) dropped: its slot holds it");
                continue;
            }
            let route = hotplug::route(
                &mut Evaluator::new(ns, platform),
                self.slots.bridges(),
                slot,
            );
            let port = match &route
            {
                Ok(route) => hotplug::port(route, |f| hotplug::secondary_bus(platform, f)),
                Err(why) =>
                {
                    std::os::seraph::log!(warn: "{at}: Notify({value:#x}) dropped: {why:?}");
                    continue;
                }
            };
            let Some(port) = port
            else
            {
                std::os::seraph::log!(
                    warn: "{at}: Notify({value:#x}) dropped: a bridge above it reads no bus"
                );
                continue;
            };
            std::os::seraph::log!(
                "hotplug: {} of {at}, port={}:{}:{}.{}",
                event.name(),
                port.segment,
                port.bus,
                port.device,
                port.function
            );
            let job = HotplugJob {
                slot,
                value,
                event,
                port: devmgr_labels::pci_function(
                    port.segment,
                    port.bus,
                    port.device,
                    port.function,
                ),
            };
            match self.slots.hold(job)
            {
                Held::Ask(job) => self.ask_hotplug(job),
                Held::Queued =>
                {}
                Held::NoMemory =>
                {
                    std::os::seraph::log!(warn: "{at}: Notify({value:#x}) dropped: no memory to hold it");
                }
            }
        }
    }

    /// Send `job` to the hotplug thread. The thread takes jobs for acpid's
    /// lifetime, and its end exits acpid, so a failed send, logged, comes only
    /// while acpid exits.
    fn ask_hotplug(&self, job: HotplugJob)
    {
        if self.asks.send(job).is_err()
        {
            std::os::seraph::log!(warn: "hotplug job not asked: the hotplug thread ended");
        }
    }

    /// End the asked hotplug event of `slot` once devmgr's job of it ended
    /// with `answer`: run the slot's methods that end it
    /// ([`run_hotplug_methods`]) when `ns` holds the namespace, then send the
    /// slot's next held event to the hotplug thread.
    fn end_hotplug_job(
        &mut self,
        ns: Option<&mut Namespace>,
        platform: &mut Platform<'_>,
        slot: NodeId,
        answer: Result<u64, CallError>,
    )
    {
        let Some((job, next)) = self.slots.end(slot)
        else
        {
            return;
        };
        if let Some(ns) = ns
        {
            run_hotplug_methods(ns, platform, &job, answer);
        }
        if let Some(next) = next
        {
            self.ask_hotplug(next);
        }
    }
}

/// Run the slot methods that end the hotplug event `job`, whose devmgr job
/// ended with `answer`: for an Eject Request devmgr ran, the slot's
/// `_EJ0`; then, when the slot has one, its `_OST` with the status of the
/// outcome ([`hotplug::ost_status`]).
fn run_hotplug_methods(
    ns: &mut Namespace,
    platform: &mut Platform<'_>,
    job: &HotplugJob,
    answer: Result<u64, CallError>,
)
{
    let at = path(ns, job.slot);
    let what = job.event.name();
    let mut ev = Evaluator::new(ns, platform);
    let outcome = match (answer, job.event)
    {
        (Ok(functions), Event::Check) =>
        {
            std::os::seraph::log!("hotplug: {what} of {at}: devmgr added {functions} functions");
            Outcome::Done
        }
        (Ok(functions), Event::Eject) => match hotplug::eject(&mut ev, job.slot)
        {
            Some(Ok(())) =>
            {
                std::os::seraph::log!("hotplug: {at} ejected, functions={functions}");
                Outcome::Done
            }
            Some(Err(fault)) =>
            {
                std::os::seraph::log!(warn: "hotplug: {at}._EJ0 faulted: {fault:?}");
                Outcome::Failed
            }
            None =>
            {
                std::os::seraph::log!(
                    warn: "hotplug: {at} has no _EJ0; devmgr removed {functions} functions"
                );
                Outcome::Failed
            }
        },
        (Err(CallError::Status(devmgr_errors::REFUSED | devmgr_errors::NO_DEVICE)), _) =>
        {
            std::os::seraph::log!(warn: "hotplug: {what} of {at}: devmgr refused it");
            Outcome::Refused
        }
        (Err(e), _) =>
        {
            std::os::seraph::log!(warn: "hotplug: {what} of {at}: devmgr's job failed, {e}");
            Outcome::Failed
        }
    };
    let status = hotplug::ost_status(job.event, outcome);
    if let Some(Err(fault)) = hotplug::ost(&mut ev, job.slot, job.value, status)
    {
        std::os::seraph::log!(warn: "hotplug: {at}._OST faulted: {fault:?}");
    }
}

/// Lock the event registers.
fn lock(regs: &Mutex<Ports>) -> MutexGuard<'_, Ports>
{
    regs.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Arm the events of `source`: start the event thread, which binds the
/// blocks to itself and registers the SCI, then set the enables
/// ([`events::arm`]), hand on the events already pending, and let the
/// event thread take the SCI. The GPEs handled are each `\_GPE` method of
/// `ns`. `None`, logged, when the event thread cannot start or take the
/// SCI; every event is then disabled and its status cleared
/// ([`events::clear`]), those a dead acpid of the boot left enabled among
/// them.
fn arm(
    source: EventSource,
    ns: Option<&Namespace>,
    mailbox: &Arc<Mailbox>,
    work: &Sender<Work>,
    ended: &Sender<&'static str>,
) -> Option<Armed>
{
    let EventSource {
        events,
        power_button,
    } = source;
    let layout = events.layout();
    let (handlers, ignored) = ns.map_or_else(Default::default, |ns| {
        events::handlers(ns, layout.gpe_count())
    });
    for name in ignored
    {
        std::os::seraph::log!(
            warn: "\\_GPE.{} not handled: its GPE is past the GPE0 block or has a method already",
            String::from_utf8_lossy(&name)
        );
    }
    let handled = Handled {
        power_button,
        gpes: handlers.iter().map(|h| h.gpe).collect(),
    };
    let (gsi, start, sci) = (events.gsi(), events.start(), events.sci());
    // SAFETY: the evaluation thread bound the blocks at acquisition, and the
    // event thread binds them before it reads or writes a register.
    let regs = Arc::new(Mutex::new(unsafe { events.ports() }));
    let (ready_tx, ready) = mpsc::sync_channel(1);
    let (go, go_rx) = mpsc::sync_channel(1);
    let hold = Arc::new(Hold::default());
    let spawned = {
        let (hold, regs, mailbox, work, ended) = (
            Arc::clone(&hold),
            Arc::clone(&regs),
            Arc::clone(mailbox),
            work.clone(),
            ended.clone(),
        );
        std::thread::Builder::new()
            .name("acpid-sci".into())
            .spawn(move || {
                let Some(notification) = take_sci(&events, &ready_tx, &go_rx)
                else
                {
                    return;
                };
                let _watched = Watched::new("event", ended);
                watch(&events, notification, &hold, &regs, &mailbox, &work);
            })
    };
    let taken = match spawned
    {
        Ok(_) => ready.recv().unwrap_or(None),
        Err(e) =>
        {
            std::os::seraph::log!(error: "event thread not spawned: {e}");
            None
        }
    };
    let Some(notification) = taken
    else
    {
        std::os::seraph::log!(warn: "the SCI is not taken");
        events::clear(&mut *lock(&regs), &layout);
        return None;
    };
    let fired = events::arm(&mut *lock(&regs), &layout, &handled);
    mailbox.lock().waitable = power_button;
    std::os::seraph::log!(
        "events armed, start={} gsi={gsi} power_button={} gpes={:?}",
        match start
        {
            Start::First => "first",
            Start::Restart => "restarted",
        },
        if power_button { "on" } else { "off" },
        handled.gpes
    );
    deliver(&fired, mailbox, work);
    let _ = go.send(());
    Some(Armed {
        layout,
        regs,
        handlers,
        handled,
        sci,
        notification,
        hold,
    })
}

/// The event thread's start: bind the blocks and register the SCI, and send the
/// notification it signals on `ready`, or none when either failed; the
/// notification, once `go` says the enables are set.
fn take_sci(events: &Events, ready: &SyncSender<Option<u64>>, go: &Receiver<()>) -> Option<u64>
{
    let thread = std::os::seraph::thread::current_thread_cap();
    let notification =
        std::os::seraph::object_slab_retype(std::os::seraph::NOTIFICATION_RETYPE_BYTES, |slab| {
            syscall::cap_create_notification(slab).ok()
        });
    let registered = match notification
    {
        None =>
        {
            std::os::seraph::log!(warn: "no notification for the SCI");
            None
        }
        Some(n) => match events
            .bind(thread)
            .and_then(|()| syscall::irq_register(events.sci(), n, events.mode()))
        {
            Ok(()) => Some(n),
            Err(e) =>
            {
                std::os::seraph::log!(
                    warn: "the SCI could not be taken, err={e} mode={:#x}",
                    events.mode()
                );
                None
            }
        },
    };
    let _ = ready.send(registered);
    go.recv().ok().and(registered)
}

/// The event thread: take each SCI, which signals `notification`, for acpid's
/// lifetime, each in a turn of `hold`.
fn watch(
    events: &Events,
    notification: u64,
    hold: &Hold,
    regs: &Mutex<Ports>,
    mailbox: &Mailbox,
    work: &Sender<Work>,
)
{
    let layout = events.layout();
    loop
    {
        hold.pass(|| {
            let fired = events::scan(&mut *lock(regs), &layout);
            deliver(&fired, mailbox, work);
            // The registration leaves the line masked until its first
            // acknowledgement, and each later one follows a scan that disabled
            // what fired, so a level-triggered SCI is no longer asserted.
            let _ = syscall::irq_ack(events.sci());
        });
        if let Err(e) = next_sci(notification)
        {
            std::os::seraph::log!(error: "waiting for the SCI failed, err={e}");
            return;
        }
    }
}

/// Wait until the SCI signals `notification`. An upcall or a stop of the
/// thread ends a wait, not the signal, so it waits again here: a turn of the
/// hold without a signal would count as an event while a sleep is prepared.
fn next_sci(notification: u64) -> Result<(), i64>
{
    loop
    {
        match syscall::notification_wait(notification)
        {
            Ok(_) => return Ok(()),
            Err(e) if e == syscall_abi::SyscallError::Interrupted as i64 =>
            {}
            Err(e) => return Err(e),
        }
    }
}

/// Hand `fired` on: the power button to the mailbox, each GPE to the
/// evaluation thread. That thread logs the press, since a log line here is a
/// call to logd that would hold up the SCI. It is told before the mailbox is,
/// so the line precedes the sleep the press brings.
fn deliver(fired: &Fired, mailbox: &Mailbox, work: &Sender<Work>)
{
    if fired.power_button
    {
        let _ = work.send(Work::Pressed);
        mailbox.post(Presses::FIXED);
    }
    for &gpe in &fired.gpes
    {
        let _ = work.send(Work::Gpe(gpe));
    }
}

/// Run GPE `gpe`'s method between [`events::gpe_begin`] and
/// [`events::gpe_end`], which enables the GPE again.
fn dispatch(gpe: u16, armed: &Armed, ns: Option<&mut Namespace>, platform: &mut Platform<'_>)
{
    let Some(handler) = armed.handlers.iter().find(|h| h.gpe == gpe)
    else
    {
        return;
    };
    events::gpe_begin(&mut *lock(&armed.regs), &armed.layout, gpe, handler.trigger);
    if let Some(ns) = ns
    {
        std::os::seraph::log!(debug: "GPE {gpe:#x}: running its method");
        if let Err(fault) = Evaluator::new(ns, platform).evaluate(handler.method, Vec::new())
        {
            std::os::seraph::log!(warn: "GPE {gpe:#x}: its method faulted: {fault:?}");
        }
    }
    events::gpe_end(&mut *lock(&armed.regs), &armed.layout, gpe, handler.trigger);
}

/// A receiver: serve the requests received on `service` for acpid's
/// lifetime. A receive that keeps failing exits acpid
/// (`ipc::recv_guard`), and svcmgr restarts it.
fn receive(service: u64, mailbox: &Mailbox, work: &Sender<Work>) -> !
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_pool::log_recv_failure);
    // The other receiver threads (`RECEIVERS`) receive on `service` too.
    let mut slot = Reply::pooled();
    loop
    {
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
        let msg = match unsafe { next_request(service, &mut slot, ipc_buf) }
        {
            Ok(msg) => msg,
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        guard.on_success();
        let req = match gate(&acpid_labels::TABLE, &msg)
        {
            Ok(req) => req,
            Err(refused) =>
            {
                slot.set(refused.reply());
                continue;
            }
        };
        match power::decode(&req)
        {
            Ok(Request::WaitEvent) => wait_event(mailbox, work, service, ipc_buf, &mut slot),
            Ok(Request::QuerySleep(state)) =>
            {
                let control = ask(work, |answer| Work::QuerySleep(state, answer));
                reply_sleep_control(control.unwrap_or(Err(acpid_errors::NO_DEVICE)), &mut slot);
            }
            Ok(Request::SleepPrepare(sources)) =>
            {
                let prepared = ask(work, |answer| Work::Prepare(sources, answer));
                match prepared.unwrap_or(Err(acpid_errors::NO_DEVICE))
                {
                    Ok(words) => slot.set(
                        IpcMessage::builder(acpid_errors::SUCCESS)
                            .words(0, &words)
                            .build(),
                    ),
                    Err(status) => reply(status, &mut slot),
                }
            }
            Ok(request) =>
            {
                let status = ask(work, |status| Work::Power(request, status));
                reply(status.unwrap_or(acpid_errors::NO_DEVICE), &mut slot);
            }
            Err(code) => reply(code, &mut slot),
        }
    }
}

/// Reply `status` through `slot`, sent with the loop's next receive.
fn reply(status: u64, slot: &mut Reply)
{
    slot.set_status(status);
}

/// Hand the evaluation thread the work `job` makes of a channel for its answer,
/// and wait for the answer; `None` when the thread cannot take it.
fn ask<T>(work: &Sender<Work>, job: impl FnOnce(SyncSender<T>) -> Work) -> Option<T>
{
    let (answer, answered) = mpsc::sync_channel(1);
    work.send(job(answer)).ok()?;
    answered.recv().ok()
}

/// Reply to a `QUERY_SLEEP` with `control`: its derivation, its register's
/// port or address, its `SLP_TYPa` and which register it is, or the status
/// of its refusal. A derivation whose reply
/// fails, the caller gone, is deleted ([`Reply::set_or_delete_caps`]).
fn reply_sleep_control(control: Result<SleepControl, u64>, slot: &mut Reply)
{
    let control = match control
    {
        Ok(control) => control,
        Err(status) => return reply(status, slot),
    };
    let msg = IpcMessage::builder(acpid_errors::SUCCESS)
        .word(0, control.derived.address)
        .word(1, u64::from(control.slp_typ))
        .word(2, control.derived.register)
        .cap(control.derived.cap)
        .build();
    slot.set_or_delete_caps(msg);
}

/// `WAIT_EVENT`: wait until an event is pending, or a later `WAIT_EVENT`
/// supersedes this one, and reply. A delivered press of the fixed power button
/// has its status cleared and the button enabled again; a press whose reply
/// fails, its caller gone, is posted again for the next `WAIT_EVENT`. Either
/// follows the reply, which reads its outcome, so the events' reply is sent
/// first through `slot`, alone from a receiver's pooled slot, while a call
/// waiting on `service` stays queued for the next free receiver.
fn wait_event(
    mailbox: &Mailbox,
    work: &Sender<Work>,
    service: u64,
    ipc_buf: *mut u64,
    slot: &mut Reply,
)
{
    let mut mail = mailbox.lock();
    if !mail.waitable
    {
        drop(mail);
        return reply(acpid_errors::NO_DEVICE, slot);
    }
    mail.delivered = false;
    mail.waiter = mail.waiter.wrapping_add(1);
    let me = mail.waiter;
    mailbox.changed.notify_all();
    let presses = loop
    {
        if mail.waiter != me
        {
            break Presses::default();
        }
        if mail.pending != Presses::default()
        {
            mail.delivered = true;
            break core::mem::take(&mut mail.pending);
        }
        mail = mailbox
            .changed
            .wait(mail)
            .unwrap_or_else(PoisonError::into_inner);
    };
    drop(mail);
    let events = presses.events();
    if events == 0
    {
        return reply(acpid_errors::SUPERSEDED, slot);
    }
    let msg = IpcMessage::builder(acpid_errors::SUCCESS)
        .word(0, events)
        .build();
    slot.set(msg);
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer.
    unsafe { slot.flush(service, ipc_buf) };
    if slot.undelivered()
    {
        mailbox.post(presses);
    }
    else if presses.fixed
    {
        let _ = work.send(Work::Rearm);
    }
}

/// Serve the requests received on `service` for acpid's lifetime without
/// the means to act on any: each request that the gate admits and
/// [`power::decode`] reads is answered `NO_DEVICE`. acpid's bootstrap round
/// delivered its endpoint but no `devmgr.acpi` seed.
pub fn refuse(service: u64) -> !
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut guard = ipc::recv_guard::RecvGuard::new(recv_pool::log_recv_failure);
    let mut slot = Reply::new();
    loop
    {
        // SAFETY: `current_ipc_buf` is this thread's registered IPC buffer.
        let msg = match unsafe { next_request(service, &mut slot, ipc_buf) }
        {
            Ok(msg) => msg,
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        guard.on_success();
        match gate(&acpid_labels::TABLE, &msg)
        {
            Ok(req) => reply(
                power::decode(&req).err().unwrap_or(acpid_errors::NO_DEVICE),
                &mut slot,
            ),
            Err(refused) => slot.set(refused.reply()),
        }
    }
}

/// What a sleep needs of the armed events: the events, the mailbox and the
/// work channel that what fired is handed on to.
type SleepEvents<'a> = (&'a Armed, &'a Mailbox, &'a Sender<Work>);

/// Enter sleep state `state`: its `SLP_TYPa`, then `\_PTS`, then, with the
/// events `armed`, [`events::quiesce`], which hands on each event it takes,
/// then the sleep register writes (`Power::sleep`), after the wait for logd
/// that `flush` names. When
/// the writes return, acpid waits [`SLEEP_GRACE`], the events staying
/// quiesced; when the platform still runs then, the GPEs are enabled again
/// ([`events::resume`]) and what latched is handed on, each event once. A
/// platform without armed events, a hardware-reduced one among them, waits
/// the same grace. The reply status when the platform keeps running.
fn sleep(
    state: u8,
    flush: Flush,
    ns: Option<&mut Namespace>,
    platform: &mut Platform<'_>,
    power: &Power,
    armed: Option<SleepEvents<'_>>,
) -> u64
{
    let (slp_typ, ns) = match sleep_type("SLEEP", state, ns, platform, power)
    {
        Ok(found) => found,
        Err(status) => return status,
    };
    let mut ev = Evaluator::new(ns, platform);
    if let Some(fault) = power::prepare(&mut ev, state)
    {
        std::os::seraph::log!(warn: "\\_PTS({state}) faulted: {fault:?}");
    }
    let quiesced = armed.map(|(armed, mailbox, work)| {
        let (taken, quiesced) = events::quiesce(&mut *lock(&armed.regs), &armed.layout);
        deliver(&taken, mailbox, work);
        quiesced
    });
    let entered = power.sleep(state, slp_typ, flush);
    if entered
    {
        std::thread::sleep(SLEEP_GRACE);
        if quiesced.is_some()
        {
            std::os::seraph::log!(
                warn: "sleep: S{state} not entered after {} s, GPEs enabled",
                SLEEP_GRACE.as_secs()
            );
        }
        else
        {
            std::os::seraph::log!(
                warn: "sleep: S{state} not entered after {} s",
                SLEEP_GRACE.as_secs()
            );
        }
    }
    if let (Some((armed, mailbox, work)), Some(quiesced)) = (armed, quiesced)
    {
        let fired = events::resume(
            &mut *lock(&armed.regs),
            &armed.layout,
            &armed.handled,
            &quiesced,
        );
        deliver(&fired, mailbox, work);
    }
    if entered
    {
        acpid_errors::SUCCESS
    }
    else
    {
        acpid_errors::NO_DEVICE
    }
}

/// The `SLP_TYPa` of sleep state `state` for the request `request` (its
/// name in the log), read from its `\_Sx_` package in `ns`, and `ns`
/// back. Refused, logged, with `NO_DEVICE` when `power` holds no sleep
/// register, no AML is loaded, or the package is absent or unusable.
fn sleep_type<'n>(
    request: &str,
    state: u8,
    ns: Option<&'n mut Namespace>,
    platform: &mut Platform<'_>,
    power: &Power,
) -> Result<(u16, &'n mut Namespace), u64>
{
    if !power.can_sleep()
    {
        std::os::seraph::log!(warn: "{request}({state}) refused: no PM1a_CNT or SLEEP_CONTROL_REG");
        return Err(acpid_errors::NO_DEVICE);
    }
    let Some(ns) = ns
    else
    {
        std::os::seraph::log!(warn: "{request}({state}) refused: no AML loaded");
        return Err(acpid_errors::NO_DEVICE);
    };
    match power::sleep_type(&mut Evaluator::new(&mut *ns, platform), state)
    {
        Ok(Some(slp_typ)) => Ok((slp_typ, ns)),
        Ok(None) =>
        {
            std::os::seraph::log!(warn: "{request}({state}) refused: no \\_S{state}_ package");
            Err(acpid_errors::NO_DEVICE)
        }
        Err(why) =>
        {
            std::os::seraph::log!(
                warn: "{request}({state}) refused: \\_S{state}_ failed: {why:?}"
            );
            Err(acpid_errors::NO_DEVICE)
        }
    }
}

/// What a `QUERY_SLEEP` hands its caller: the derivation of the register
/// acpid's `SLEEP` writes, with which register it is and its port or
/// address, and the state's `SLP_TYPa`.
struct SleepControl
{
    derived: Derived,
    slp_typ: u16,
}

/// `QUERY_SLEEP` of `state`: its `SLP_TYPa`, as [`sleep`] reads it, and a
/// derivation of the sleep register `power` holds. The status to reply,
/// logged, when [`sleep_type`] refuses or the derivation fails.
fn query_sleep(
    state: u8,
    ns: Option<&mut Namespace>,
    platform: &mut Platform<'_>,
    power: &Power,
) -> Result<SleepControl, u64>
{
    let (slp_typ, _) = sleep_type("QUERY_SLEEP", state, ns, platform, power)?;
    let Some(derived) = power.derive_control()
    else
    {
        std::os::seraph::log!(warn: "sleep: S{state} query refused, sleep register not derived");
        return Err(acpid_errors::NO_DEVICE);
    };
    let register = match derived.register
    {
        acpid_labels::SLEEP_REGISTER_PM1A_CNT => "PM1a_CNT",
        acpid_labels::SLEEP_REGISTER_CONTROL_IO => "SLEEP_CONTROL_REG.io",
        _ => "SLEEP_CONTROL_REG.memory",
    };
    std::os::seraph::log!(
        "sleep: S{state} query answered, register={register} address={:#x} SLP_TYPa={slp_typ:#x}",
        derived.address
    );
    Ok(SleepControl { derived, slp_typ })
}

/// Reset through `RESET_REG`, after the wait for logd that `flush` names.
/// The reply status when the platform keeps running.
fn reset(power: &Power, flush: Flush) -> u64
{
    if power.reset(flush)
    {
        acpid_errors::SUCCESS
    }
    else
    {
        std::os::seraph::log!(warn: "RESET refused: no RESET_REG");
        acpid_errors::NO_DEVICE
    }
}
