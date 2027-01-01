// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/drivers/virtio/core/src/isr.rs

//! Interrupt-service loop shared by the `VirtIO` drivers.
//!
//! A driver on a line devmgr may share MUST acknowledge each delivery
//! promptly, whether or not it has a request in flight
//! (services/drivers/docs/driver-model.md rule 5). Each `VirtIO` driver runs
//! [`serve_interrupts`] on a thread of its own, as the only waiter on the
//! notification bound to its interrupt, and its request or read path waits on
//! a second notification the loop signals (the console driver also signals
//! its client's). A thread of its own, rather than
//! the service loop, acknowledges, because the service loop blocks in
//! `ipc_recv`, which has no timeout: a wait set over the service endpoint and
//! the notification can report a sender that has since left, and the receive
//! then blocks with the binding owing.
//!
//! An MSI-X vector is the device's alone and owes no acknowledgement; the
//! loop then only relays each delivery to the waiting path, so a driver
//! waits the same way on either kind.
//!
//! The loop reports through the driver's hook what the line's deliveries
//! show ([`LineReport`]): the first delivery of a wired line, once; a run of
//! [`UNDELIVERED_WARN`] interrupts the timed read found with no delivery
//! between them; and the line's next delivery after such a run, which may be
//! its first as well. The timed
//! ISR read keeps the driver working on a line that delivers nothing, each
//! interrupt up to [`ISR_POLL_MS`] late, so these reports are what shows
//! whether the line's interrupts reach the driver.
//!
//! A driver that is kept through a system sleep stops the loop while its
//! device is down: it sends [`PAUSE`] on the loop's notification, and
//! [`serve_until_paused`] returns once it has acknowledged what it owes. The
//! driver then unbinds a wired line.

use ipc::recv_guard::{RecvFailureStage, RecvGuard};

use crate::bootstrap::DeviceInterrupt;
use crate::pci::PciTransport;

/// How long, in milliseconds, [`serve_interrupts`] waits for a delivery
/// before it reads the device's interrupt status anyway.
///
/// On a line whose x86-64 I/O APIC entry is programmed edge-triggered (a
/// line the firmware describes as edge), a device that asserts the shared
/// line while it is masked raises no edge, and stays asserted until its ISR
/// is read. The timed read clears that assertion, so the device's next one
/// raises an edge again, and a lost interrupt costs the waiter at most this
/// long. A level-triggered entry delivers such an assertion at the unmask,
/// so there the read only bounds a lost wake. A tuning value that bounds no
/// capacity: it decides only how soon a lost edge is recovered, against one
/// ISR read per period while the device is idle.
pub const ISR_POLL_MS: u64 = 50;

/// The bits of the ISR a device sets (`VirtIO` 1.2 § 4.1.4.5): bit 0, a
/// queue interrupt, and bit 1, a device configuration interrupt. The rest are
/// reserved and read zero.
pub const ISR_DEFINED: u8 = 0b11;

/// How many interrupts in a row the timed ISR read of [`serve_interrupts`]
/// finds, with no delivery of the wired line between them, before the loop
/// reports the line as delivering nothing ([`LineReport::Undelivered`]).
///
/// A working line leaves the timed read an interrupt now and then, one at a
/// time: a lost wake, or a lost edge on a line programmed edge-triggered. A
/// line that delivers nothing leaves it every interrupt the device raises. A
/// tuning value that bounds no capacity: it decides only how many interrupts,
/// each up to [`ISR_POLL_MS`] late, come before the report.
pub const UNDELIVERED_WARN: u32 = 16;

/// The bit a driver sends on the notification its interrupt is bound to, to
/// end [`serve_until_paused`]. The kernel sets bit 0 for an interrupt
/// (`SYS_IRQ_REGISTER`).
pub const PAUSE: u64 = 1 << 1;

/// What the bits a wait on the interrupt's notification returned say; none
/// for a wait that timed out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Woken
{
    /// An interrupt was delivered.
    delivered: bool,
    /// The driver asks the loop to stop.
    paused: bool,
}

impl Woken
{
    const fn by(bits: u64) -> Self
    {
        Self {
            delivered: bits & !PAUSE != 0,
            paused: bits & PAUSE != 0,
        }
    }
}

/// What the wired line's deliveries show, which [`serve_interrupts`] reports
/// through its driver's hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineReport
{
    /// The line's first delivery.
    FirstDelivery
    {
        /// The length of the run the delivery ended, when one was reported
        /// [`Undelivered`](LineReport::Undelivered) before it: the line
        /// delivers for the first time and resumes in one.
        ended_run: Option<u32>,
    },
    /// The timed read found `interrupts` interrupts in a row, with no
    /// delivery between them: reported once per run, when it reaches
    /// [`UNDELIVERED_WARN`].
    Undelivered
    {
        /// Interrupts the timed read found since the line's last delivery.
        interrupts: u32,
    },
    /// The line delivered again after a run that was reported
    /// [`Undelivered`](LineReport::Undelivered), `interrupts` long, having
    /// delivered before the run.
    Resumed
    {
        /// Interrupts the timed read found in the run the delivery ended.
        interrupts: u32,
    },
}

/// What [`serve_interrupts`] does after one bounded wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IsrStep
{
    /// Acknowledge the binding: a delivery made it owe one.
    pub ack: bool,
    /// Signal the waiting path: a delivery arrived, or the device had an
    /// interrupt pending that no delivery reported.
    pub signal: bool,
    /// What to report through the driver's hook, if anything.
    pub report: Option<LineReport>,
}

/// The wired line's state that [`serve_interrupts`] keeps between its waits.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LineWatch
{
    /// The line's first delivery was reported.
    reported: bool,
    /// Interrupts the timed read found since the line's last delivery.
    undelivered: u32,
}

impl LineWatch
{
    /// The state before the line's first wait.
    #[must_use]
    pub const fn new() -> Self
    {
        Self {
            reported: false,
            undelivered: 0,
        }
    }

    /// The step after a wait that returned a delivery.
    ///
    /// A delivery is acknowledged and signalled whatever the ISR holds, since
    /// it may be another device's on the line and the binding owes either
    /// way. It ends the run of interrupts the timed read found, and is
    /// reported as the line's first, as its return after a run that was
    /// reported, or as both.
    pub const fn delivered(&mut self) -> IsrStep
    {
        let ended_run = if self.undelivered >= UNDELIVERED_WARN
        {
            Some(self.undelivered)
        }
        else
        {
            None
        };
        let report = match (self.reported, ended_run)
        {
            (false, _) => Some(LineReport::FirstDelivery { ended_run }),
            (true, Some(interrupts)) => Some(LineReport::Resumed { interrupts }),
            (true, None) => None,
        };
        self.reported = true;
        self.undelivered = 0;
        IsrStep {
            ack: true,
            signal: true,
            report,
        }
    }

    /// The step after a wait that timed out, given the ISR value the loop
    /// then read.
    ///
    /// A timeout owes no acknowledgement. It signals only when the ISR was
    /// set, which is an interrupt no delivery reported (a lost edge on a line
    /// programmed edge-triggered, a lost wake on a level-triggered one, or a
    /// line that delivers nothing), and counts it. A value with a bit set
    /// outside [`ISR_DEFINED`] is no device's status but a read of a device
    /// that left the bus, which reads all-ones until devmgr withdraws its
    /// driver: it is neither signalled nor counted, so a pulled card is not
    /// reported as a line that delivers nothing.
    pub const fn timed_out(&mut self, isr: u8) -> IsrStep
    {
        if isr == 0 || isr & !ISR_DEFINED != 0
        {
            return IsrStep {
                ack: false,
                signal: false,
                report: None,
            };
        }
        self.undelivered = self.undelivered.saturating_add(1);
        let report = if self.undelivered == UNDELIVERED_WARN
        {
            Some(LineReport::Undelivered {
                interrupts: UNDELIVERED_WARN,
            })
        }
        else
        {
            None
        };
        IsrStep {
            ack: false,
            signal: true,
            report,
        }
    }
}

/// [`serve_until_paused`] for a driver that never pauses it.
pub fn serve_interrupts(
    transport: &PciTransport,
    interrupt: DeviceInterrupt,
    irq_notification: u64,
    mut signal: impl FnMut(),
    report: fn(LineReport),
    diag: fn(RecvFailureStage, i64),
) -> !
{
    loop
    {
        serve_until_paused(
            transport,
            interrupt,
            irq_notification,
            &mut signal,
            report,
            diag,
        );
    }
}

/// Serve the device's interrupt `interrupt`, bound to `irq_notification`,
/// until the driver sends [`PAUSE`] on it, calling `signal` for each interrupt
/// the waiting path has to look at, and `report` with each [`LineReport`] of a
/// wired line.
///
/// For the wired line: wait on `irq_notification` for at most
/// [`ISR_POLL_MS`], read the ISR (which clears this device's assertion), then
/// act on [`LineWatch::delivered`] or [`LineWatch::timed_out`]: acknowledge
/// the line's cap, call `report` and call `signal`. For an MSI-X vector,
/// which signals only this device, is never masked, and owes no
/// acknowledgement, and under which the device sets no ISR bit (`VirtIO` 1.2
/// § 4.1.4.5): wait with no bound and call `signal` per delivery.
///
/// On [`PAUSE`] it returns, having acknowledged and signalled each delivery
/// that came before it. A driver resets its device first, so its device sends
/// none later. Another device on a wired line still can, which would leave the
/// binding owing an acknowledgement, so the driver then unbinds the line, and
/// passes the next call the capability it is bound through again. That call
/// begins with a line that has delivered nothing.
///
/// A failed wait goes through a [`RecvGuard`] with `diag` as its hook: the
/// backoff, the log at the start of a failure streak, and the exit once a
/// streak proves the notification unusable, so a broken cap fails the
/// driver rather than spinning or leaving the line masked.
pub fn serve_until_paused(
    transport: &PciTransport,
    interrupt: DeviceInterrupt,
    irq_notification: u64,
    mut signal: impl FnMut(),
    report: fn(LineReport),
    diag: fn(RecvFailureStage, i64),
)
{
    let mut guard = RecvGuard::new(diag);
    let mut watch = LineWatch::new();
    loop
    {
        let waited = match interrupt
        {
            DeviceInterrupt::Wired { .. } =>
            {
                syscall::notification_wait_timeout(irq_notification, ISR_POLL_MS)
            }
            DeviceInterrupt::MsiX { .. } => syscall::notification_wait(irq_notification),
        };
        let woken = match waited
        {
            // Ok(0) is a timeout: notification_send rejects zero-bit sends.
            Ok(bits) =>
            {
                guard.on_success();
                Woken::by(bits)
            }
            Err(e) =>
            {
                guard.on_failure(e);
                continue;
            }
        };
        let step = match interrupt
        {
            DeviceInterrupt::Wired { .. } =>
            {
                // Read in either case: the read clears this device's assertion.
                let isr = transport.read_isr();
                if woken.delivered
                {
                    watch.delivered()
                }
                else
                {
                    watch.timed_out(isr)
                }
            }
            DeviceInterrupt::MsiX { .. } => IsrStep {
                ack: false,
                signal: woken.delivered,
                report: None,
            },
        };
        if step.ack
        {
            let _ = syscall::irq_ack(interrupt.cap());
        }
        if let Some(line) = step.report
        {
            report(line);
        }
        if step.signal
        {
            signal();
        }
        if woken.paused
        {
            return;
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// A watch whose line's first delivery was reported.
    fn delivered_once() -> LineWatch
    {
        let mut watch = LineWatch::new();
        watch.delivered();
        watch
    }

    // Defect caught: an interrupt that arrives between the device's reset and
    // the pause lost, which leaves the line masked and its acknowledgement
    // owed through the sleep; or a pause taken for an interrupt.
    #[test]
    fn a_pause_hides_no_interrupt_and_is_none()
    {
        let woken = |delivered, paused| Woken { delivered, paused };
        assert_eq!(Woken::by(1 | PAUSE), woken(true, true));
        assert_eq!(Woken::by(PAUSE), woken(false, true));
        assert_eq!(Woken::by(1), woken(true, false));
        assert_eq!(Woken::by(0), woken(false, false));
    }

    // With the ISR clear, so the delivery alone signals: it may be another
    // device's on the line.
    #[test]
    fn a_delivery_is_acknowledged_and_signalled_even_with_the_isr_clear()
    {
        assert_eq!(
            delivered_once().delivered(),
            IsrStep {
                ack: true,
                signal: true,
                report: None
            }
        );
    }

    #[test]
    fn the_first_delivery_is_reported_once()
    {
        let mut watch = LineWatch::new();
        // A timeout is no delivery, whatever the ISR holds.
        assert_eq!(watch.timed_out(1).report, None);
        assert_eq!(
            watch.delivered().report,
            Some(LineReport::FirstDelivery { ended_run: None })
        );
        assert_eq!(watch.delivered().report, None);
    }

    #[test]
    fn a_timeout_with_the_isr_set_signals_without_acknowledging()
    {
        // The lost-edge case: the device asserted while the line was masked.
        assert_eq!(
            delivered_once().timed_out(1),
            IsrStep {
                ack: false,
                signal: true,
                report: None
            }
        );
    }

    #[test]
    fn a_quiet_timeout_does_nothing()
    {
        let mut watch = delivered_once();
        let before = watch;
        assert_eq!(
            watch.timed_out(0),
            IsrStep {
                ack: false,
                signal: false,
                report: None
            }
        );
        assert_eq!(watch, before);
    }

    // Defect caught: a line that delivers nothing goes unreported while the
    // timed read completes every request, as in an x86-64 shared-line boot
    // whose I/O APIC entry kept Remote IRR set (Issue #1480).
    #[test]
    fn a_run_of_undelivered_interrupts_is_reported_once_at_the_threshold()
    {
        let mut watch = delivered_once();
        for _ in 1..UNDELIVERED_WARN
        {
            assert_eq!(watch.timed_out(1).report, None);
        }
        assert_eq!(
            watch.timed_out(1).report,
            Some(LineReport::Undelivered {
                interrupts: UNDELIVERED_WARN
            })
        );
        assert_eq!(watch.timed_out(1).report, None);
    }

    #[test]
    fn the_delivery_after_a_reported_run_reports_its_length_and_ends_it()
    {
        let mut watch = delivered_once();
        for _ in 0..=UNDELIVERED_WARN
        {
            watch.timed_out(1);
        }
        assert_eq!(
            watch.delivered().report,
            Some(LineReport::Resumed {
                interrupts: UNDELIVERED_WARN + 1
            })
        );
        assert_eq!(watch.delivered().report, None);
        // The run starts again from zero.
        for _ in 1..UNDELIVERED_WARN
        {
            assert_eq!(watch.timed_out(1).report, None);
        }
    }

    #[test]
    fn a_delivery_before_the_threshold_ends_the_run_unreported()
    {
        let mut watch = delivered_once();
        for _ in 1..UNDELIVERED_WARN
        {
            watch.timed_out(1);
        }
        assert_eq!(watch.delivered().report, None);
        for _ in 1..UNDELIVERED_WARN
        {
            assert_eq!(watch.timed_out(1).report, None);
        }
    }

    // Defect caught: a surprise-removed device's ISR reads all-ones until
    // devmgr withdraws its driver, which counted as a run of undelivered
    // interrupts and logged a false WARN for the line.
    #[test]
    fn a_gone_device_reads_as_no_interrupt()
    {
        let mut watch = delivered_once();
        let before = watch;
        for _ in 0..2 * UNDELIVERED_WARN
        {
            assert_eq!(
                watch.timed_out(0xFF),
                IsrStep {
                    ack: false,
                    signal: false,
                    report: None
                }
            );
        }
        assert_eq!(watch, before);
        assert_eq!(watch.timed_out(0b100).report, None);
        assert!(watch.timed_out(0b10).signal);
    }

    #[test]
    fn a_first_delivery_after_a_reported_run_reports_both()
    {
        let mut watch = LineWatch::new();
        for _ in 0..UNDELIVERED_WARN
        {
            watch.timed_out(1);
        }
        assert_eq!(
            watch.delivered().report,
            Some(LineReport::FirstDelivery {
                ended_run: Some(UNDELIVERED_WARN)
            })
        );
        // A first delivery after a run too short to report ends it unreported.
        let mut watch = LineWatch::new();
        for _ in 1..UNDELIVERED_WARN
        {
            watch.timed_out(1);
        }
        assert_eq!(
            watch.delivered().report,
            Some(LineReport::FirstDelivery { ended_run: None })
        );
    }
}
