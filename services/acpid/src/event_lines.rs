// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/acpid/src/event_lines.rs

//! The interrupt lines of the machine's Generic Event Devices, on both
//! architectures ([`acpid::event_device`]).
//!
//! Start-up asks devmgr for each line the event devices name and binds it to a
//! notification of its own ([`EventLines::take`]). Once acpid serves, one
//! thread waits on all of them ([`EventLines::watch`]) and tells the
//! evaluation thread which line fired, which runs the line's method
//! ([`EventLines::run`]). A line that fires again before its run has begun is
//! covered by that run, so each line has at most one run waiting
//! (`docs/limits.md`).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;

use acpid::event_device::{self, EventLine, Lines, Reason, Sources};
use acpid::events::Trigger;
use acpid::sleep::Hold;
use aml::{Evaluator, Namespace};

use crate::devmgr::{Devmgr, EventLineGrant};
use crate::platform::Platform;
use crate::server::Watched;
use crate::startup::path;

/// A line taken from devmgr, for acpid's lifetime.
struct Taken
{
    /// The `Interrupt` capability, bound to `notification`.
    irq: u64,
    notification: u64,
    /// Whether a run of the line's method waits on the evaluation thread.
    queued: AtomicBool,
}

/// The event lines acpid took.
#[derive(Default)]
pub struct EventLines
{
    lines: Vec<EventLine>,
    /// One for each of `lines`, in the same order.
    taken: Arc<Vec<Taken>>,
    /// The wait set over the notifications, each badged with its line's index;
    /// `0` with no line.
    wait_set: u64,
    /// Where a sleep holds the thread that waits for the lines.
    hold: Arc<Hold>,
}

impl EventLines
{
    /// Take from devmgr each line of `sources`, the event devices found in
    /// `ns`, and leave each masked until [`EventLines::watch`]. What acpid
    /// cannot take is logged: a line past the bound or without a method, a
    /// device that devmgr cannot read, and a line devmgr does not serve.
    pub fn take(devmgr: &Devmgr, ns: &Namespace, sources: &Sources) -> Self
    {
        for left in &sources.left_out
        {
            let numbers: Vec<u32> = left.interrupts.iter().map(|i| i.number).collect();
            std::os::seraph::log!(
                warn: "{}: event lines not taken, reason={} lines={numbers:?}",
                path(ns, left.device),
                match left.reason
                {
                    Reason::NoMethod => "no-method",
                    Reason::Bound => "bound",
                }
            );
        }
        for &device in &sources.unread
        {
            std::os::seraph::log!(
                warn: "{}: event device not served: its _HID, _CID or _CRS is a control method",
                path(ns, device)
            );
        }
        let Ok(count @ 1..) = u32::try_from(sources.lines.len())
        else
        {
            return Self::default();
        };
        let Some(wait_set) = std::os::seraph::object_slab_retype(
            std::os::seraph::wait_set_retype_bytes(u64::from(count)),
            |slab| syscall::wait_set_create(slab, count).ok(),
        )
        else
        {
            std::os::seraph::log!(error: "event lines not taken: no wait set");
            return Self::default();
        };
        let mut lines = Vec::with_capacity(sources.lines.len());
        let mut taken = Vec::with_capacity(sources.lines.len());
        for line in &sources.lines
        {
            let number = line.interrupt.number;
            let at = path(ns, line.device);
            let grant = match devmgr.event_line(line.interrupt)
            {
                Ok(grant) => grant,
                Err(e) =>
                {
                    std::os::seraph::log!(warn: "{at}: event line {number} not served, {e}");
                    continue;
                }
            };
            match bind(&grant, wait_set, taken.len() as u64)
            {
                Ok(bound) =>
                {
                    std::os::seraph::log!(
                        "{at}: event line {number} taken, gsi={} mode={:#x} wake={}",
                        grant.gsi,
                        grant.mode,
                        line.wake
                    );
                    lines.push(line.routed(
                        if grant.mode & syscall_abi::IRQ_MODE_LEVEL == 0
                        {
                            Trigger::Edge
                        }
                        else
                        {
                            Trigger::Level
                        },
                    ));
                    taken.push(bound);
                }
                Err(e) =>
                {
                    std::os::seraph::log!(
                        warn: "{at}: event line {number} not bound, err={e} mode={:#x}",
                        grant.mode
                    );
                }
            }
        }
        Self {
            lines,
            taken: Arc::new(taken),
            wait_set,
            hold: Arc::default(),
        }
    }

    /// The lines taken.
    pub fn lines(&self) -> &[EventLine]
    {
        &self.lines
    }

    /// The lines taken, as the library reaches them.
    pub fn controller(&self) -> Bound<'_>
    {
        Bound(&self.taken)
    }

    /// Where a sleep holds the thread of [`EventLines::watch`].
    pub fn hold(&self) -> &Hold
    {
        &self.hold
    }

    /// How many lines were taken.
    pub const fn count(&self) -> usize
    {
        self.lines.len()
    }

    /// Start the thread that waits for the lines, when there is one: it
    /// unmasks each, then calls `fired` with the index of each line that
    /// fires, for acpid's lifetime, unless a run of the line waits already.
    /// `ended` is told of its end. A thread that cannot start exits acpid,
    /// as a receiver's does, and svcmgr restarts it.
    pub fn watch(&self, fired: impl Fn(usize) + Send + 'static, ended: &Sender<&'static str>)
    {
        if self.taken.is_empty()
        {
            return;
        }
        let (taken, wait_set, ended) = (Arc::clone(&self.taken), self.wait_set, ended.clone());
        let hold = Arc::clone(&self.hold);
        let spawned = std::thread::Builder::new()
            .name("acpid-lines".into())
            .spawn(move || {
                let _watched = Watched::new("event-line", ended);
                wait(&taken, wait_set, &hold, fired);
            });
        if let Err(e) = spawned
        {
            std::os::seraph::log!(error: "event-line thread not spawned: {e}");
            syscall::process_exit(1);
        }
    }

    /// Handle the signal of line `index`: run its method and acknowledge it
    /// ([`event_device::handle`]). A fault is logged. No line is taken without
    /// the namespace `ns`.
    pub fn run(&self, index: usize, ns: Option<&mut Namespace>, platform: &mut Platform<'_>)
    {
        let (Some(ns), Some(line), Some(taken)) =
            (ns, self.lines.get(index), self.taken.get(index))
        else
        {
            return;
        };
        // Before the method and the acknowledgement: a signal from here on is
        // not covered by this run and queues another. A sleep's last take ran a
        // run that waited, and left none.
        if !taken.queued.swap(false, Ordering::AcqRel)
        {
            return;
        }
        let number = line.interrupt.number;
        std::os::seraph::log!(debug: "event line {number}: running its method");
        let mut ev = Evaluator::new(ns, platform);
        if let Err(fault) = event_device::handle(&mut ev, line, index, &mut Bound(&self.taken))
        {
            std::os::seraph::log!(warn: "event line {number}: its method faulted: {fault:?}");
        }
    }
}

/// Bind the line of `grant` to a notification of its own, a member of
/// `wait_set` badged `index`. The line stays masked until its first
/// acknowledgement. On a failure, the kernel's error, the capabilities are
/// deleted.
fn bind(grant: &EventLineGrant, wait_set: u64, index: u64) -> Result<Taken, i64>
{
    let notification =
        std::os::seraph::object_slab_retype(std::os::seraph::NOTIFICATION_RETYPE_BYTES, |slab| {
            syscall::cap_create_notification(slab).ok()
        });
    let bound = notification
        .ok_or(syscall_abi::SyscallError::OutOfMemory as i64)
        .and_then(|notification| {
            syscall::irq_register(grant.cap, notification, grant.mode)?;
            syscall::wait_set_add(wait_set, notification, index)?;
            Ok(Taken {
                irq: grant.cap,
                notification,
                queued: AtomicBool::new(false),
            })
        });
    if bound.is_err()
    {
        let _ = syscall::cap_delete(grant.cap);
        if let Some(notification) = notification
        {
            let _ = syscall::cap_delete(notification);
        }
    }
    bound
}

/// The event-line thread: unmask each line, then hand on each that fires, in a
/// turn of `hold`. It runs no AML and makes no IPC.
fn wait(taken: &[Taken], wait_set: u64, hold: &Hold, fired: impl Fn(usize))
{
    for line in taken
    {
        let _ = syscall::irq_ack(line.irq);
    }
    loop
    {
        let index = match syscall::wait_set_wait(wait_set)
        {
            Ok(badge) => usize::try_from(badge).unwrap_or(usize::MAX),
            // An upcall or a stop of this thread ended the wait, not the set.
            Err(e) if e == syscall_abi::SyscallError::Interrupted as i64 => continue,
            Err(e) =>
            {
                std::os::seraph::log!(error: "waiting for the event lines failed, err={e}");
                return;
            }
        };
        let Some(line) = taken.get(index)
        else
        {
            continue;
        };
        hold.pass(|| {
            if signalled(line) && !line.queued.swap(true, Ordering::AcqRel)
            {
                fired(index);
            }
        });
    }
}

/// Take what `line` has signalled since the last take; whether it had.
fn signalled(line: &Taken) -> bool
{
    syscall::notification_try_wait(line.notification).is_ok_and(|bits| bits != 0)
}

/// The taken lines as the library reaches them.
pub struct Bound<'a>(&'a [Taken]);

impl Lines for Bound<'_>
{
    /// Takes a run that waits on the evaluation thread too, whose signal the
    /// event-line thread took.
    fn take(&mut self, index: usize) -> bool
    {
        self.0.get(index).is_some_and(|line| {
            let queued = line.queued.swap(false, Ordering::AcqRel);
            signalled(line) || queued
        })
    }

    fn acknowledge(&mut self, index: usize)
    {
        if let Some(line) = self.0.get(index)
        {
            let _ = syscall::irq_ack(line.irq);
        }
    }
}
