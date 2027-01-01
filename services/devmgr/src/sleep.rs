// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/devmgr/src/sleep.rs

//! The device phase of a system sleep (docs/power-management.md § Devices).
//!
//! A registry worker posts each step to the control thread as acpid's requests
//! are posted ([`acpi::run_on_control`]), and the control thread, which owns
//! the records, the carve tables and every withdrawal, runs it here. The order
//! of the steps is [`firmware::phase`]'s, the configuration space
//! [`firmware::sleep`]'s; this module does to the drivers, the functions and the
//! IOMMU what they say.
//!
//! What a step needs is mapped and reserved before the first one touches a
//! driver, so a machine that cannot be brought back is refused its sleep while
//! nothing has changed.

use std::sync::mpsc;
use std::time::{Duration, Instant};

use driver_binding::decl::ClassName;
use firmware::acpid::Address;
use firmware::pci_records::RecordState;
use firmware::phase::{self, Answer, Iommu, Kept, NotQuiet, Phase, Suspended};
use firmware::restart::RecordId;
use firmware::roster::DeathPost;
use firmware::scan::ConfigSpace;
use firmware::sleep::{Configuration, Refusal, Segments, Standing, StillOn};
use firmware::withdrawal::{Clear, WITHDRAWAL_WAIT};
use ipc::IpcMessage;
use ipc::devmgr_errors as errors;
use ipc::devmgr_labels::{STEP_TIMEOUT_MS, WAKE_RTC_ALARM};
use ipc::driver_power_labels as power;
use syscall_abi::{EXIT_KILLED, PAGE_SIZE};

use crate::acpi::{Job, Jobs, Reply};
use crate::hotplug::Hotplug;
use crate::withdrawal::{Next, Start, Withdrawals};
use crate::{MmioWindow, Registry, RegistryState, ServedDriver, bind, caps, pci, settle};

/// How long a kept driver has to answer `SUSPEND`: longer than the driver's own
/// bound on the request it ends first (docs/limits.md § devmgr).
const SUSPEND_MS: u32 = 15_000;
/// How long a kept driver has to answer `RESUME`, which sets its device up
/// again.
const RESUME_MS: u32 = 60_000;

/// A step a client asked for, and its badge.
pub struct Step
{
    badge: u64,
    kind: Kind,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind
{
    /// `SLEEP_STEP`, with the time to the timed wake in milliseconds.
    Sleep
    {
        delay_ms: u64
    },
    /// `WAKE_STEP`.
    Wake,
    /// `ABORT_STEP`.
    Abort,
}

impl Step
{
    /// `SLEEP_STEP` from the client `badge`.
    pub const fn sleep(badge: u64, delay_ms: u64) -> Self
    {
        Self {
            badge,
            kind: Kind::Sleep { delay_ms },
        }
    }

    /// `WAKE_STEP` from the client `badge`.
    pub const fn wake(badge: u64) -> Self
    {
        Self {
            badge,
            kind: Kind::Wake,
        }
    }

    /// `ABORT_STEP` from the client `badge`.
    pub const fn abort(badge: u64) -> Self
    {
        Self {
            badge,
            kind: Kind::Abort,
        }
    }
}

/// Where the machine's devices stand, for the control thread's other work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Devices
{
    /// No device phase is open.
    Running,
    /// A phase is open: no driver is started, and no hotplug job runs.
    Moving,
    /// A phase is open and no IOMMU unit may be called.
    Asleep,
}

/// What a step reaches: the control thread's tables.
pub struct Machine<'a, 'c>
{
    pub registry: &'a Registry,
    pub records: &'a mut bind::Records,
    pub hotplug: &'a mut Hotplug,
    pub carve: &'a mut bind::Carve<'c>,
    pub watch: &'a mut settle::DriverWatch,
    pub ipc_buf: *mut u64,
}

/// The control thread's side of the device phase.
pub struct SleepService
{
    steps: mpsc::Receiver<Job<Step>>,
    /// The step that waits for a withdrawal under way ([`Answer::Waits`]), and
    /// since when. No other is taken meanwhile.
    waiting: Option<(Job<Step>, Instant)>,
    open: Option<Open>,
    /// The deaths the watch reported while no IOMMU unit could be called,
    /// which a withdrawal does; handled once one can.
    deaths: Vec<DeathPost>,
}

/// An open device phase.
struct Open
{
    phase: Phase<u64>,
    held: Held,
    /// When the owner was last answered.
    answered: Instant,
}

/// What the phase holds from its first step to its end.
struct Held
{
    windows: Windows,
    kept: Vec<KeptDriver>,
    /// The time to the timed wake in milliseconds, 0 for none.
    delay_ms: u64,
    configuration: Option<Configuration>,
    /// Whether the machine may have slept: the steps after the wake began.
    woke: bool,
    /// Whether an attempt at the IOMMU was made.
    attempted: bool,
    /// The functions the wake found gone, room for every one reserved before
    /// the sleep.
    gone: Vec<Address>,
}

/// A driver that keeps running through the sleep.
struct KeptDriver
{
    badge: u64,
    class: Kept,
    /// devmgr's SEND on its control endpoint, valid while it is served.
    power: u64,
    /// The PCI function it drives; `None` for a platform device.
    at: Option<Address>,
    table: Option<bind::MappedMsixTable>,
    /// Its consumer declined its restart, which only the root filesystem's
    /// does of a disk: without it the system ends.
    root_disk: bool,
    /// Its interrupt line can wake the machine.
    wakes: bool,
}

/// One served driver, as the first step reads it.
struct Found
{
    badge: u64,
    kept: Option<Kept>,
    power: u64,
    at: Option<Address>,
    table: Option<bind::MsixTable>,
    root_disk: bool,
    wakes: bool,
}

/// Every ECAM window, mapped whole.
struct Windows
{
    segments: Vec<Segment>,
    /// The segment no window decodes.
    none: Segment,
}

/// The windows of one PCI segment; a bus none decodes reads all ones.
struct Segment
{
    segment: u16,
    windows: Vec<(pci::Ecam, MmioWindow)>,
}

impl Windows
{
    /// Map every window devmgr scanned; `None`, logged, when one cannot be.
    fn map(caps: &caps::DevmgrCaps) -> Option<Self>
    {
        let mut out = Self {
            segments: Vec::new(),
            none: Segment {
                segment: 0,
                windows: Vec::new(),
            },
        };
        for (at, &cap) in caps.ecam_windows.iter().zip(&caps.ecam_caps)
        {
            if cap == 0
            {
                std::os::seraph::log!(
                    warn: "sleep: ECAM segment {}: no capability on the whole window",
                    at.segment
                );
                return None;
            }
            let pages = at.size.div_ceil(PAGE_SIZE);
            let window = MmioWindow::map(caps.self_aspace, cap, pages, "sleep: ECAM window")?;
            // SAFETY: `window` maps `at.size` bytes from `at.phys_base`, 1 MiB for
            // each bus of `start_bus..=end_bus` from `start_bus`'s
            // configuration space (`EcamLocation`), and is kept beside the
            // accessor, which is dropped with it.
            let ecam = unsafe { pci::Ecam::new(window.base(), at.start_bus, at.end_bus) };
            let found = out.segments.iter().position(|s| s.segment == at.segment);
            let index = if let Some(index) = found
            {
                index
            }
            else
            {
                out.segments.try_reserve(1).ok()?;
                out.segments.push(Segment {
                    segment: at.segment,
                    windows: Vec::new(),
                });
                out.segments.len().saturating_sub(1)
            };
            let windows = &mut out.segments.get_mut(index)?.windows;
            windows.try_reserve(1).ok()?;
            windows.push((ecam, window));
        }
        Some(out)
    }
}

impl Segments for Windows
{
    type Space = Segment;

    fn segment(&self, segment: u16) -> &Segment
    {
        self.segments
            .iter()
            .find(|s| s.segment == segment)
            .unwrap_or(&self.none)
    }
}

impl Segment
{
    fn window(&self, bus: u8) -> Option<&pci::Ecam>
    {
        self.windows
            .iter()
            .map(|(ecam, _)| ecam)
            .find(|ecam| ecam.decodes(bus))
    }
}

impl ConfigSpace for Segment
{
    fn read8(&self, bus: u8, dev: u8, func: u8, reg: u16) -> u8
    {
        self.window(bus)
            .map_or(u8::MAX, |w| w.read8(bus, dev, func, reg))
    }

    fn read16(&self, bus: u8, dev: u8, func: u8, reg: u16) -> u16
    {
        self.window(bus)
            .map_or(u16::MAX, |w| w.read16(bus, dev, func, reg))
    }

    fn read32(&self, bus: u8, dev: u8, func: u8, reg: u16) -> u32
    {
        self.window(bus)
            .map_or(u32::MAX, |w| w.read32(bus, dev, func, reg))
    }

    fn write16(&self, bus: u8, dev: u8, func: u8, reg: u16, val: u16)
    {
        if let Some(window) = self.window(bus)
        {
            window.write16(bus, dev, func, reg, val);
        }
    }

    fn write32(&self, bus: u8, dev: u8, func: u8, reg: u16, val: u32)
    {
        if let Some(window) = self.window(bus)
        {
            window.write32(bus, dev, func, reg, val);
        }
    }
}

impl SleepService
{
    /// The service and the workers' end of its channel.
    pub fn new() -> (Self, Jobs<Step>)
    {
        let (sender, steps) = mpsc::channel();
        let service = Self {
            steps,
            waiting: None,
            open: None,
            deaths: Vec::new(),
        };
        (service, sender)
    }

    /// Where the devices stand.
    pub fn devices(&self) -> Devices
    {
        match &self.open
        {
            None => Devices::Running,
            Some(open) if open.phase.asleep() => Devices::Asleep,
            Some(_) => Devices::Moving,
        }
    }

    /// How long the control thread may wait for the next step, or for a
    /// withdrawal the last one waits for, in milliseconds; `None` for a phase
    /// nothing can follow.
    pub fn wait_ms(&self) -> Option<u64>
    {
        let open = self.open.as_ref().filter(|open| !open.phase.failed())?;
        let left = match &self.waiting
        {
            Some((_, since)) => WITHDRAWAL_WAIT.saturating_sub(since.elapsed()),
            None => Duration::from_millis(STEP_TIMEOUT_MS).saturating_sub(open.answered.elapsed()),
        };
        Some(u64::try_from(left.as_millis()).unwrap_or(u64::MAX))
    }

    /// Withdraw every served driver whose death the watch holds
    /// ([`Registry::withdraw_deaths`]) and go on with the withdrawals under way
    /// ([`Registry::go_on_withdrawing`]); while no IOMMU unit can be called,
    /// which either does, only take the deaths, for a later call.
    pub fn take_deaths(
        &mut self,
        registry: &Registry,
        watch: &settle::DriverWatch,
        withdrawals: &mut Withdrawals,
        ipc_buf: *mut u64,
    )
    {
        if self.devices() == Devices::Asleep
        {
            while let Some(post) = watch.take_death()
            {
                if self.deaths.try_reserve(1).is_ok()
                {
                    self.deaths.push(post);
                }
                else
                {
                    registry.withdraw_dead(post, withdrawals, ipc_buf);
                }
            }
            return;
        }
        for post in core::mem::take(&mut self.deaths)
        {
            registry.withdraw_dead(post, withdrawals, ipc_buf);
        }
        registry.withdraw_deaths(watch, withdrawals, ipc_buf);
        registry.go_on_withdrawing(withdrawals);
    }

    /// Run the step that waits, else the one posted, if any, and answer it,
    /// unless it waits for a withdrawal; with none, end the phase of an owner
    /// that was not heard for [`STEP_TIMEOUT_MS`]. Returns whether a phase
    /// ended, so the control loop goes round for the work it held back.
    pub fn run(&mut self, machine: &mut Machine<'_, '_>) -> bool
    {
        let posted = || Some((self.steps.try_recv().ok()?, Instant::now()));
        if let Some((job, since)) = self.waiting.take().or_else(posted)
        {
            match self.step(&job.request, since, machine)
            {
                Some(answer) =>
                {
                    self.note_end(machine.registry);
                    // A worker that is gone leaves nothing to tell.
                    let _ = job.reply.send(answer);
                }
                None => self.waiting = Some((job, since)),
            }
        }
        else if self.wait_ms() == Some(0)
            && let Some(open) = &mut self.open
        {
            std::os::seraph::log!(
                warn: "sleep: no step for {STEP_TIMEOUT_MS} ms, devmgr ends the device phase"
            );
            open.phase.finish_alone(&mut open.held.on(machine));
            self.note_end(machine.registry);
        }
        // The owner has its answer before what follows the last step.
        let Some(open) = self.open.take_if(|open| open.phase.over())
        else
        {
            return false;
        };
        open.close(machine);
        true
    }

    /// Note a phase that is over for `QUERY_DEVICE_PHASE`, before its owner has
    /// the last step's answer and before the withdrawn drivers are bound anew: the
    /// disks are served again. One that failed has ended too, since no step can
    /// bring them back: a client gives its driver up as it does outside a phase.
    /// One over with the root disk lost and another disk still suspended ends
    /// once [`Open::close`] has resumed that one.
    fn note_end(&self, registry: &Registry)
    {
        if self.open.as_ref().is_some_and(|open| open.phase.ended())
        {
            registry.phase_ended();
        }
    }

    /// Take `step`, posted at `since`, the first one opening the phase, and the
    /// answer to it; `None` when a withdrawal under way holds it up, for at most
    /// [`WITHDRAWAL_WAIT`].
    fn step(&mut self, step: &Step, since: Instant, machine: &mut Machine<'_, '_>)
    -> Option<Reply>
    {
        if self.open.is_none()
        {
            let Kind::Sleep { delay_ms } = step.kind
            else
            {
                return Some(Reply::status(errors::OUT_OF_ORDER));
            };
            let Some(open) = Open::new(step.badge, delay_ms, machine)
            else
            {
                std::os::seraph::log!(warn: "sleep: refused, no driver changed");
                return Some(Reply::status(errors::REFUSED));
            };
            std::os::seraph::log!(
                "sleep: device phase opened, drivers_kept={} drivers_withdrawn={}",
                open.held.kept.len() as u64,
                open.phase.to_withdraw() as u64
            );
            machine.registry.phase_opened();
            machine.hotplug.answer_ejects();
            self.open = Some(open);
        }
        let Some(open) = &mut self.open
        else
        {
            return Some(Reply::status(errors::OUT_OF_ORDER));
        };
        let mut on = open.held.on(machine);
        let taken = match step.kind
        {
            Kind::Sleep { .. } => open.phase.sleep_step(step.badge, &mut on),
            Kind::Wake => open.phase.wake_step(step.badge, &mut on),
            Kind::Abort => open.phase.abort_step(step.badge, &mut on),
        };
        if taken != Err(phase::Refusal::NotOwner)
        {
            open.answered = Instant::now();
        }
        let taken = match taken
        {
            Ok(Answer::Waits) if since.elapsed() < WITHDRAWAL_WAIT => return None,
            Ok(Answer::Waits) => Err(open.phase.give_up()),
            taken => taken,
        };
        if taken == Err(phase::Refusal::NotWithdrawn)
        {
            std::os::seraph::log!(
                warn: "sleep: refused, a driver still being withdrawn after {} s",
                WITHDRAWAL_WAIT.as_secs()
            );
        }
        Some(match taken
        {
            // Another step follows a wait too, which ended above.
            Ok(Answer::More | Answer::Waits) => Reply::success(&[1, 0]),
            Ok(Answer::Done { alarm }) =>
            {
                Reply::success(&[0, if alarm { WAKE_RTC_ALARM } else { 0 }])
            }
            Ok(Answer::RootLost) => Reply::status(errors::ROOT_DISK_LOST),
            Err(why) => Reply::status(match why
            {
                phase::Refusal::NotOwner => errors::NOT_OWNER,
                phase::Refusal::OutOfOrder => errors::OUT_OF_ORDER,
                phase::Refusal::DriverRefused => errors::DRIVER_REFUSED,
                phase::Refusal::DriverMissed => errors::DRIVER_MISSED,
                phase::Refusal::StillMaster | phase::Refusal::NotWithdrawn => errors::STILL_MASTER,
                phase::Refusal::NotSaved => errors::REFUSED,
                phase::Refusal::NoInterruptRoute => errors::NO_INTERRUPT_ROUTE,
            }),
        })
    }
}

impl Open
{
    /// Open a phase owned by `badge`: every configuration window and every kept
    /// driver's MSI-X table mapped, and room for each driver to start again.
    /// `None`, logged, no driver touched, when the machine could not be brought
    /// back whole.
    fn new(badge: u64, delay_ms: u64, machine: &mut Machine<'_, '_>) -> Option<Self>
    {
        let caps = &*machine.carve.caps;
        // An IOMMU that is gone cannot route an interrupt after the wake.
        if machine.carve.irq_range.remap.is_some()
            && caps.iommu.as_ref().is_some_and(|i| i.client().failed())
        {
            std::os::seraph::log!(warn: "sleep: the IOMMU that routes the interrupts has failed");
            return None;
        }
        let under_way = machine.carve.caps.withdrawals.restarts();
        let caps = &*machine.carve.caps;
        let found = match machine.registry.found(under_way)
        {
            Ok(found) => found,
            Err(Some(class)) =>
            {
                std::os::seraph::log!(
                    warn: "sleep: {}: its driver could not be started again",
                    class.as_str()
                );
                return None;
            }
            Err(None) => return None,
        };
        let windows = Windows::map(caps)?;
        let mut kept = Vec::new();
        for driver in &found
        {
            let Some(class) = driver.kept
            else
            {
                continue;
            };
            kept.try_reserve(1).ok()?;
            kept.push(KeptDriver {
                badge: driver.badge,
                class,
                power: driver.power,
                at: driver.at,
                table: match &driver.table
                {
                    Some(table) => Some(table.map(caps.self_aspace)?),
                    None => None,
                },
                root_disk: driver.root_disk,
                wakes: driver.wakes,
            });
        }
        let phase = Phase::new(badge, found.iter().map(|d| (d.badge, d.kept))).ok()?;
        Some(Self {
            phase,
            held: Held {
                windows,
                kept,
                delay_ms,
                configuration: None,
                woke: false,
                attempted: false,
                gone: Vec::new(),
            },
            answered: Instant::now(),
        })
    }

    /// End the phase once its last answer is out: note the functions the wake
    /// found, and let the hotplug slots run. The control loop then starts the
    /// withdrawn drivers again, unless the root disk is lost, which ends the
    /// system: devmgr then only resumes the drivers left.
    fn close(mut self, machine: &mut Machine<'_, '_>)
    {
        if self.phase.root_lost()
        {
            self.phase.finish_alone(&mut self.held.on(machine));
            machine.registry.phase_ended();
            machine
                .registry
                .drop_restarts(&mut machine.carve.caps.withdrawals, |_| true);
            std::os::seraph::log!(critical: "sleep: the root disk's driver is lost");
        }
        if self.held.woke
        {
            self.held.note_added(machine.hotplug);
            machine.hotplug.recheck(machine.records, machine.carve.caps);
        }
        machine.hotplug.resume();
        std::os::seraph::log!("sleep: device phase over");
    }
}

impl Held
{
    fn on<'s, 'a, 'c>(&'s mut self, machine: &'s mut Machine<'a, 'c>) -> Moves<'s, 'a, 'c>
    {
        Moves {
            held: self,
            machine,
        }
    }

    fn driver(&self, badge: u64) -> Option<&KeptDriver>
    {
        self.kept.iter().find(|driver| driver.badge == badge)
    }

    /// Take the functions that arrived in the sleep. One behind a hotplug slot
    /// is added as any card is; the address space of any other was given out by
    /// the firmware at boot, so it waits for the next one.
    fn note_added(&mut self, hotplug: &Hotplug)
    {
        let Some(configuration) = &mut self.configuration
        else
        {
            return;
        };
        let _ = configuration.answered();
        let Ok((added, unnoted)) = configuration.take_added()
        else
        {
            return;
        };
        for at in added.into_iter().filter(|&at| !hotplug.holds(at))
        {
            let (segment, bus, dev, func) = at;
            std::os::seraph::log!(
                warn: "sleep: {segment}:{bus}:{dev}.{func} arrived in the sleep, not used until \
                       the next boot"
            );
        }
        if unnoted != 0
        {
            std::os::seraph::log!(
                warn: "sleep: {} functions that arrived in the sleep not noted",
                unnoted as u64
            );
        }
    }
}

/// The phase's moves on the machine.
struct Moves<'s, 'a, 'c>
{
    held: &'s mut Held,
    machine: &'s mut Machine<'a, 'c>,
}

impl Moves<'_, '_, '_>
{
    /// The kept driver of device badge `badge`, while it is served.
    fn served(&self, badge: u64) -> Option<&KeptDriver>
    {
        self.held
            .driver(badge)
            .filter(|_| self.machine.registry.serves(badge))
    }

    /// Send `msg` to a kept driver's control endpoint `to` and return its
    /// answer; `None` with none within `timeout_ms`.
    fn ask(&self, to: u64, msg: &IpcMessage, timeout_ms: u32) -> Option<IpcMessage>
    {
        // SAFETY: `ipc_buf` is the control thread's registered IPC buffer.
        unsafe { ipc::ipc_call_timeout(to, msg, self.machine.ipc_buf, timeout_ms) }.ok()
    }

    /// Save every function's configuration, and the MSI-X tables of the kept
    /// drivers' functions; `None`, logged, for want of memory.
    fn save(&mut self) -> Option<Configuration>
    {
        let (records, registry) = (&*self.machine.records, self.machine.registry);
        let windows = &self.held.windows;
        self.held
            .gone
            .try_reserve(records.live_pci().count())
            .ok()?;
        let standing = |at| Standing {
            confined: registry.confines(at),
            bound: records.pci_state_at(at) == Some(RecordState::Bound),
        };
        let save =
            |units: &[Address]| Configuration::save(windows, records.live_pci(), standing, units);
        let mut saved = match &self.machine.carve.caps.iommu
        {
            Some(iommu) => iommu.with_units(save),
            None => save(&[]),
        }
        .ok()?;
        for driver in &self.held.kept
        {
            let (Some(at), Some(table)) = (driver.at, &driver.table)
            else
            {
                continue;
            };
            if registry.serves(driver.badge)
                && saved.save_table(windows, at, table) == Err(Refusal::NoMemory)
            {
                return None;
            }
        }
        Some(saved)
    }

    /// The IOMMU's outcome is known: withdraw the drivers of the functions the
    /// wake found gone, whose devices a unit can block again, and give the
    /// bridges their bus mastering.
    fn settle(&mut self)
    {
        let gone = core::mem::take(&mut self.held.gone);
        let Machine {
            registry,
            records,
            carve,
            ipc_buf,
            ..
        } = &mut *self.machine;
        // Leaving, so no start that is pending, a create retry included, is
        // made. Each is removed once its driver's withdrawal is over, which
        // gives the pages of its BARs back: by its slot's removal job, or by
        // `Hotplug::run`.
        for &at in &gone
        {
            records.leave(at);
        }
        for &at in &gone
        {
            registry.withdraw_at(at, &mut carve.caps.withdrawals, *ipc_buf);
        }
        // The device that takes a gone one's place is another one.
        registry.drop_restarts(&mut carve.caps.withdrawals, |record| match record
        {
            RecordId::Pci(id) => records
                .pci
                .devices()
                .get(id.index())
                .is_some_and(|device| gone.contains(&firmware::acpid::address(device))),
            RecordId::Platform(_) => false,
        });
        if let Some(configuration) = &mut self.held.configuration
        {
            let _ = configuration.settle(&self.held.windows);
        }
    }
}

impl phase::Machine for Moves<'_, '_, '_>
{
    type Id = u64;

    fn withdraw(&mut self, id: u64)
    {
        self.machine.registry.withdraw_for_sleep(
            id,
            &mut self.machine.carve.caps.withdrawals,
            self.machine.ipc_buf,
        );
    }

    fn clear(&self) -> Option<Clear>
    {
        self.machine.carve.caps.withdrawals.clear()
    }

    fn suspend(&mut self, id: u64, _clear: &Clear) -> Suspended
    {
        // One that died since the phase opened is handled as any death.
        let Some(driver) = self.served(id)
        else
        {
            return Suspended::Quiet { alarm: false };
        };
        let msg = IpcMessage::builder(power::SUSPEND)
            .word(0, self.held.delay_ms)
            .build();
        let answer = self.ask(driver.power, &msg, SUSPEND_MS);
        let suspended = match &answer
        {
            Some(reply) if reply.label == power::SUCCESS =>
            {
                let set = reply.words().first() == Some(&power::ALARM_SET);
                if set && !driver.wakes
                {
                    std::os::seraph::log!(
                        warn: "sleep: {:?} device {}: alarm set on a line not marked to wake \
                               the machine",
                        driver.class,
                        id
                    );
                }
                Suspended::Quiet {
                    alarm: set && driver.wakes,
                }
            }
            Some(_) => Suspended::Refused,
            None => Suspended::Missed,
        };
        if !matches!(suspended, Suspended::Quiet { .. })
        {
            std::os::seraph::log!(
                warn: "sleep: {:?} driver of device {} not suspended: {:?}",
                driver.class,
                id,
                suspended
            );
        }
        suspended
    }

    // Kept out of line: the `shutdown` case's `power-button` cause stops the
    // machine here, in the last step before a sleep.
    #[inline(never)]
    fn quiet(&mut self, _clear: &Clear) -> Result<(), NotQuiet>
    {
        self.machine.hotplug.pause();
        let Some(mut saved) = self.save()
        else
        {
            std::os::seraph::log!(warn: "sleep: no memory to save the configuration space");
            return Err(NotQuiet::NotSaved);
        };
        let quiet = saved.quiet(&self.held.windows, |(segment, bus, dev, func)| {
            std::os::seraph::log!(
                "sleep: {segment}:{bus}:{dev}.{func}: chipset function stays a bus master"
            );
        });
        self.held.configuration = Some(saved);
        // Only now: a phase that failed goes on withdrawing dead drivers, whose
        // domains the IOMMU driver must still block.
        if quiet.is_ok()
            && let Some(iommu) = &self.machine.carve.caps.iommu
        {
            iommu.client().rest();
        }
        quiet.map_err(|why| {
            if let Refusal::StillMaster((segment, bus, dev, func)) = why
            {
                std::os::seraph::log!(
                    warn: "sleep: {segment}:{bus}:{dev}.{func}: bus mastering reads back on"
                );
            }
            NotQuiet::StillMaster
        })
    }

    fn undo(&mut self)
    {
        if let Some(configuration) = &mut self.held.configuration
        {
            let _ = configuration.undo(&self.held.windows);
        }
        if let Some(iommu) = &self.machine.carve.caps.iommu
        {
            iommu.client().resume();
        }
    }

    // Kept out of line: the `shutdown` case's `wake-devmgr` cause wedges
    // devmgr here, in the first step after a wake.
    #[inline(never)]
    fn restore(&mut self)
    {
        let held = &mut *self.held;
        held.woke = true;
        let Some(configuration) = &mut held.configuration
        else
        {
            return;
        };
        let _ = configuration.wake(
            &held.windows,
            |ms| {
                let _ = syscall::thread_sleep(ms);
            },
            |(segment, bus, dev, func), still| match still
            {
                StillOn::LetThrough => std::os::seraph::log!(
                    "sleep: {segment}:{bus}:{dev}.{func}: chipset function stays a bus master"
                ),
                StillOn::Refused => std::os::seraph::log!(
                    warn: "sleep: {segment}:{bus}:{dev}.{func}: bus mastering reads back on, not \
                           used"
                ),
            },
        );
        while let Some(at) = configuration.next_removed()
        {
            let (segment, bus, dev, func) = at;
            std::os::seraph::log!(warn: "sleep: {segment}:{bus}:{dev}.{func}: gone at the wake");
            // Within the room reserved before the sleep.
            held.gone.push(at);
        }
        for driver in &held.kept
        {
            if let (Some(at), Some(table)) = (driver.at, &driver.table)
            {
                // A function that is gone has none, and one whose table was not
                // saved came back with MSI-X off.
                let _ = configuration.restore_table(&held.windows, at, table);
            }
        }
    }

    fn iommu(&mut self) -> Iommu
    {
        let first = !core::mem::replace(&mut self.held.attempted, true);
        if first && let Some(configuration) = &self.held.configuration
        {
            let _ = configuration.open_units(&self.held.windows);
        }
        let Machine {
            registry,
            carve,
            watch,
            ipc_buf,
            ..
        } = &mut *self.machine;
        let outcome = crate::rebuild_iommu(first, registry, carve, watch, *ipc_buf);
        if outcome == Iommu::Settled
        {
            self.settle();
        }
        outcome
    }

    fn resume(&mut self, id: u64) -> bool
    {
        let Some(driver) = self.served(id)
        else
        {
            return false;
        };
        if self.held.woke
            && let Some(at) = driver.at
            && let Some(configuration) = &self.held.configuration
            && let Err(why) =
                configuration.enable(&self.held.windows, at, self.machine.registry.confines(at))
        {
            std::os::seraph::log!(
                warn: "sleep: device {} not given bus mastering back: {:?}",
                id,
                why
            );
            return false;
        }
        let answer = self.ask(driver.power, &IpcMessage::new(power::RESUME), RESUME_MS);
        let serves = answer.is_some_and(|reply| reply.label == power::SUCCESS);
        if !serves
        {
            std::os::seraph::log!(
                warn: "sleep: {:?} driver of device {} did not resume",
                driver.class,
                id
            );
        }
        serves
    }

    fn died(&mut self, id: u64) -> bool
    {
        if self.served(id).is_some()
        {
            let post = DeathPost {
                badge: id,
                reason: EXIT_KILLED,
            };
            self.machine.registry.withdraw_dead(
                post,
                &mut self.machine.carve.caps.withdrawals,
                self.machine.ipc_buf,
            );
        }
        self.held.driver(id).is_some_and(|driver| driver.root_disk)
    }
}

impl Registry
{
    /// Every served driver, as the device phase takes it, with room for each,
    /// and for the `under_way` ones being withdrawn, to wait for its start.
    ///
    /// # Errors
    /// The class of a driver that is not kept and that devmgr could not start
    /// again, or `None` with no memory for the list.
    fn found(&self, under_way: usize) -> Result<Vec<Found>, Option<ClassName>>
    {
        Self::found_in(&mut self.lock(), under_way)
    }

    /// [`Self::found`] in the state held.
    fn found_in(
        state: &mut RegistryState,
        under_way: usize,
    ) -> Result<Vec<Found>, Option<ClassName>>
    {
        let mut out = Vec::new();
        let dir = (state.drivers_dir_cap != 0).then(|| state.drivers_dir_path.as_bytes());
        for (class, served) in state.served.classes.iter_mut()
        {
            for (badge, driver) in served.iter()
            {
                let kept = Kept::of_class(class.as_str()).filter(|_| driver.endpoints.power != 0);
                if kept.is_none() && !starts_again(driver, dir)
                {
                    return Err(Some(*class));
                }
                out.try_reserve(1).map_err(|_| None)?;
                out.push(Found {
                    badge,
                    kept,
                    power: driver.endpoints.power,
                    at: driver.dev_caps.as_ref().map(|caps| caps.address),
                    table: driver
                        .dev_caps
                        .as_ref()
                        .and_then(bind::PciDeviceCaps::msix_table),
                    root_disk: kept == Some(Kept::Block) && driver.declined,
                    wakes: driver.platform_caps.as_ref().is_some_and(|caps| caps.wakes),
                });
            }
        }
        // Room for each one withdrawn, before or in the phase, to wait for its
        // start.
        let restarts = out.len().saturating_add(under_way);
        state.restarts.try_reserve(restarts).map_err(|_| None)?;
        Ok(out)
    }

    /// Whether a class serves a driver under the device badge `badge`.
    fn serves(&self, badge: u64) -> bool
    {
        let mut state = self.lock();
        state
            .served
            .classes
            .iter_mut()
            .any(|(_, served)| served.serves(badge))
    }

    /// Whether the IOMMU confines the function at `at` for a served driver.
    fn confines(&self, at: Address) -> bool
    {
        let mut state = self.lock();
        state.served.classes.iter_mut().any(|(_, served)| {
            served.iter().any(|(_, driver)| {
                driver
                    .dev_caps
                    .as_ref()
                    .is_some_and(|caps| caps.address == at && caps.confined())
            })
        })
    }

    /// Withdraw the driver of device badge `badge`, which is not kept, and
    /// queue its start for the restart job, which runs once the phase is over.
    /// The withdrawal is counted in the class's list in the hold that takes the
    /// driver, so a query that finds it gone waits for the new instance, unless
    /// the withdrawal outlasts the query's bound. The start is not
    /// charged to the driver's restart budget: the driver did not fail.
    fn withdraw_for_sleep(&self, badge: u64, withdrawals: &mut Withdrawals, ipc_buf: *mut u64)
    {
        let mut state = self.lock();
        let Some((Some(class), driver)) = state.served.take_dead(badge)
        else
        {
            return;
        };
        state.served.returns(&class);
        drop(state);
        let next = Next::Restart {
            class,
            badge,
            start: Start::Free,
        };
        self.withdraw(driver, next, withdrawals, ipc_buf);
    }

    /// Release the queued starts `drops` holds for by their record, and have none
    /// follow the withdrawals under way it holds for; the job of an emptied queue
    /// is done, as each of those withdrawals is, which answers the queries that
    /// wait for it.
    fn drop_restarts(&self, withdrawals: &mut Withdrawals, drops: impl Fn(RecordId) -> bool)
    {
        withdrawals.drop_restarts(&drops, |class| self.returned(class, |_| ()));
        let mut state = self.lock();
        let mut dropped = Vec::new();
        let mut index = 0usize;
        while let Some(source) = state.restarts.get(index)
        {
            if drops(source.record) && dropped.try_reserve(1).is_ok()
            {
                dropped.push(state.restarts.swap_remove(index));
            }
            else
            {
                index = index.saturating_add(1);
            }
        }
        let done = state.restarts.is_empty() && core::mem::take(&mut state.jobs.restart);
        drop(state);
        for source in &dropped
        {
            source.release();
        }
        if done
        {
            self.finish_job(|_| ());
        }
    }
}

/// Whether devmgr could start `driver` again once it withdrew it, from its
/// entry of the drivers directory `dir` ([`firmware::restart::starts_again`]).
fn starts_again(driver: &ServedDriver, dir: Option<&[u8]>) -> bool
{
    let resets = driver
        .dev_caps
        .as_ref()
        .is_none_or(bind::PciDeviceCaps::resets);
    driver.restart.as_ref().is_some_and(|source| {
        firmware::restart::starts_again(resets, driver.declined, dir, &source.path).is_ok()
    })
}
