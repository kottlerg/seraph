// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/acpid/src/event_device.rs

//! The events a machine signals on interrupt lines of their own: the Generic
//! Event Devices of the namespace (`ACPI0013`, ACPI 6.5 § 5.6.9) and the
//! control-method power buttons (`PNP0C0C`) whose presses they report.
//!
//! An event device's `_CRS` names its lines, each with a mark that says
//! whether the line can wake the machine, and for each line that fires the OS
//! runs one method of the device ([`handle`]): `_EVT` with the line's number,
//! or, for a line below 256, the `_Exx` or `_Lxx` method of its number and
//! trigger when the device has it. What happened reaches the OS as a `Notify`
//! the method makes; that of a button with [`BUTTON_PRESSED`] is a press
//! ([`is_press`]), whichever method makes it.
//!
//! The kernel masks a line at its delivery until every receiver has
//! acknowledged it. A level-triggered line is acknowledged after its method,
//! which quiets the source; an edge-triggered one before it, since an edge
//! that comes while the line is masked can be lost (the x86-64 I/O APIC
//! holds none pending), and one that comes while the method runs then fires
//! the line again. An edge that comes while no acpid runs can be lost the same way.
//!
//! devmgr serves a line only when its own reading of the tables, which
//! evaluates no AML, gives it to an event device. So a device whose
//! identification or `_CRS` is a control method is found, and reported, but
//! none of its lines is asked for ([`Sources::unread`]).
//!
//! [`armed`] and [`last_take`] are the two steps of
//! docs/power-management.md § Wake Sources and § An event that arrives before
//! the sleep that a machine with such lines needs before a sleep.
//!
//! The lines are reached through [`Lines`], which the binary implements with
//! the kernel's notifications and the tests with a simulated controller.

use aml::encoding::Seg;
use aml::namespace::{NodeId, Object};
use aml::resource::{self, Resource};
use aml::{Data, Evaluator, Fault};

use crate::events::Trigger;
use crate::{Failure, Why, child, names_device};

/// The `_HID` of a Generic Event Device.
pub const EVENT_DEVICE: &[u8] = b"ACPI0013";
/// The `_HID` of a control-method power button.
pub const POWER_BUTTON: &[u8] = b"PNP0C0C";

/// `Notify` value of a power button: it was pressed while the machine ran.
/// The other value a button takes, 2, says that it woke the machine, which
/// is no press.
pub const BUTTON_PRESSED: u64 = 0x80;

/// The most event lines acpid takes (`docs/limits.md`), of all event devices
/// together: each costs a capability and a notification for acpid's lifetime.
pub const MAX_EVENT_LINES: usize = 64;

/// The interrupt a descriptor of a `_CRS` names. An `IRQ ()` descriptor names
/// an ISA IRQ, which the MADT can route to a line of another number, and an
/// `Interrupt ()` one a line, so the same number under the other descriptor is
/// another interrupt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Interrupt
{
    /// The number as the descriptor gives it, which `_EVT` takes.
    pub number: u32,
    /// Whether an `IRQ ()` descriptor names it.
    pub isa: bool,
}

/// One interrupt line of an event device.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventLine
{
    /// The event device.
    pub device: NodeId,
    /// The interrupt the device's `_CRS` names.
    pub interrupt: Interrupt,
    /// How the line is triggered: as the descriptor says, until
    /// [`EventLine::routed`] gives the trigger the line is routed with.
    pub trigger: Trigger,
    /// Whether the firmware marks the line as able to wake the machine.
    pub wake: bool,
    /// The method the line's event runs.
    pub method: Method,
}

impl EventLine
{
    /// The line as routed with `trigger`, which orders its acknowledgement
    /// ([`handle`]). The MADT can give an ISA IRQ another trigger than its
    /// descriptor, by whose trigger the method stays chosen.
    #[must_use]
    pub const fn routed(self, trigger: Trigger) -> Self
    {
        Self { trigger, ..self }
    }
}

/// The method an event line runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Method
{
    /// `_EVT`, which takes the line's number.
    Event(NodeId),
    /// The line's own `_Exx` or `_Lxx`, which takes nothing.
    Numbered(NodeId),
}

/// The event devices' lines and the power buttons of a machine.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sources
{
    /// Every line of every event device, in namespace, then template order,
    /// at most [`MAX_EVENT_LINES`].
    pub lines: Vec<EventLine>,
    /// The absolute path, root first, of each control-method power button.
    pub buttons: Vec<Vec<Seg>>,
    /// The interrupts left out of `lines`, by device and reason.
    pub left_out: Vec<LeftOut>,
    /// The event devices whose lines devmgr cannot read: an identification or
    /// a `_CRS` of theirs is a control method.
    pub unread: Vec<NodeId>,
}

/// Interrupts of an event device that acpid does not take, for one reason.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LeftOut
{
    /// The event device.
    pub device: NodeId,
    /// Why they are not taken.
    pub reason: Reason,
    /// The interrupts, in template order.
    pub interrupts: Vec<Interrupt>,
}

/// Why an interrupt of an event device is not taken.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason
{
    /// The device has no method for it.
    NoMethod,
    /// It is past [`MAX_EVENT_LINES`].
    Bound,
}

/// The [`Sources`] among the devices `present`, and the `_CRS` evaluations
/// that failed on the way: an event device whose `_CRS` faults or is no
/// resource template has no line. A `_HID` or `_CID` that cannot be evaluated
/// names no device, and is reported by [`crate::bridge::host_bridges`], which
/// evaluates both for every device.
pub fn sources(ev: &mut Evaluator<'_>, present: &[NodeId]) -> (Sources, Vec<Failure>)
{
    let mut found = Sources::default();
    let mut failures = Vec::new();
    for &node in present
    {
        if is_named(ev, node, POWER_BUTTON)
        {
            found.buttons.extend(ev.namespace().path(node));
        }
        if !is_named(ev, node, EVENT_DEVICE)
        {
            continue;
        }
        if by_method(ev, node)
        {
            found.unread.push(node);
        }
        else if let Err(why) = device_lines(ev, node, &mut found)
        {
            failures.push(Failure {
                node,
                name: *b"_CRS",
                why,
            });
        }
    }
    (found, failures)
}

/// Whether the `_HID` or `_CID` of `node` names the device id `id`.
fn is_named(ev: &mut Evaluator<'_>, node: NodeId, id: &[u8]) -> bool
{
    [*b"_HID", *b"_CID"].into_iter().any(|name| {
        child(ev.namespace(), node, name)
            .and_then(|at| ev.evaluate(at, Vec::new()).ok())
            .is_some_and(|value| names_device(&value, id))
    })
}

/// Whether a control method gives the `_HID`, `_CID` or `_CRS` of `node`.
fn by_method(ev: &Evaluator<'_>, node: NodeId) -> bool
{
    let ns = ev.namespace();
    [*b"_HID", *b"_CID", *b"_CRS"].into_iter().any(|name| {
        child(ns, node, name)
            .and_then(|at| ns.object(at))
            .is_some_and(|object| matches!(object, Object::Method(_)))
    })
}

/// Add the lines the `_CRS` of the event device `device` names to `found`,
/// each once. A device without a `_CRS` has none.
fn device_lines(ev: &mut Evaluator<'_>, device: NodeId, found: &mut Sources) -> Result<(), Why>
{
    let Some(crs) = child(ev.namespace(), device, *b"_CRS")
    else
    {
        return Ok(());
    };
    let Data::Buffer(crs) = ev.evaluate(crs, Vec::new()).map_err(Why::Fault)?
    else
    {
        return Err(Why::Shape);
    };
    // Each interrupt with its trigger and wake mark, collected before any is
    // added, so that a malformed template adds none.
    let mut named: Vec<(Interrupt, Trigger, bool)> = Vec::new();
    let trigger = |level| {
        if level { Trigger::Level } else { Trigger::Edge }
    };
    for descriptor in resource::descriptors(&crs)
    {
        match descriptor.map_err(|_| Why::Shape)?
        {
            Resource::Irq(irq) => named.extend(
                (0..16u32)
                    .filter(|bit| irq.mask & (1 << bit) != 0)
                    .map(|number| {
                        (
                            Interrupt { number, isa: true },
                            trigger(irq.level()),
                            irq.wake(),
                        )
                    }),
            ),
            Resource::ExtendedIrq(irq) => named.extend(irq.lines().map(|number| {
                (
                    Interrupt { number, isa: false },
                    trigger(irq.level()),
                    irq.wake(),
                )
            })),
            Resource::Io { .. }
            | Resource::FixedIo { .. }
            | Resource::Memory24 { .. }
            | Resource::Memory32 { .. }
            | Resource::FixedMemory32 { .. }
            | Resource::Address(_)
            | Resource::GenericRegister { .. }
            | Resource::Other { .. } =>
            {}
        }
    }
    for (interrupt, trigger, wake) in named
    {
        if found
            .lines
            .iter()
            .any(|line| line.device == device && line.interrupt == interrupt)
        {
            continue;
        }
        let reason = match method(ev, device, interrupt.number, trigger)
        {
            Some(method) if found.lines.len() < MAX_EVENT_LINES =>
            {
                found.lines.push(EventLine {
                    device,
                    interrupt,
                    trigger,
                    wake,
                    method,
                });
                continue;
            }
            Some(_) => Reason::Bound,
            None => Reason::NoMethod,
        };
        leave_out(found, device, reason, interrupt);
    }
    Ok(())
}

/// Record `interrupt` of `device` as left out of `found` for `reason`.
fn leave_out(found: &mut Sources, device: NodeId, reason: Reason, interrupt: Interrupt)
{
    let same = found
        .left_out
        .iter_mut()
        .find(|left| left.device == device && left.reason == reason);
    match same
    {
        Some(left) => left.interrupts.push(interrupt),
        None => found.left_out.push(LeftOut {
            device,
            reason,
            interrupts: vec![interrupt],
        }),
    }
}

/// The method of `device` that the event of line `number` runs: the one named
/// for the line and its trigger, else `_EVT`.
fn method(ev: &Evaluator<'_>, device: NodeId, number: u32, trigger: Trigger) -> Option<Method>
{
    let digit =
        |n: u32| char::from_digit(n, 16).and_then(|c| u8::try_from(c.to_ascii_uppercase()).ok());
    let numbered = u8::try_from(number).ok().and_then(|_| {
        let name = [
            b'_',
            match trigger
            {
                Trigger::Level => b'L',
                Trigger::Edge => b'E',
            },
            digit(number >> 4)?,
            digit(number & 0xF)?,
        ];
        child(ev.namespace(), device, name)
    });
    numbered
        .map(Method::Numbered)
        .or_else(|| child(ev.namespace(), device, *b"_EVT").map(Method::Event))
}

/// Whether a `Notify` of the object at the absolute path `path` with `value`
/// is a press of one of `buttons`.
#[must_use]
pub fn is_press(buttons: &[Vec<Seg>], path: &[Seg], value: u64) -> bool
{
    value == BUTTON_PRESSED && buttons.iter().any(|button| button.as_slice() == path)
}

/// Whether a press of one of `buttons` can reach the OS: a method that
/// notifies the button runs for one of the `lines` event lines taken, or for
/// one of the `gpes` GPEs handled.
#[must_use]
pub const fn reported(buttons: &[Vec<Seg>], lines: usize, gpes: usize) -> bool
{
    !buttons.is_empty() && (lines != 0 || gpes != 0)
}

/// The taken event lines at the interrupt controller, each named by its index
/// among the lines handed to [`last_take`].
pub trait Lines
{
    /// Take what line `index` has signalled since the last take, without
    /// waiting; whether it had.
    fn take(&mut self, index: usize) -> bool;
    /// Acknowledge line `index`, so that it can signal again.
    fn acknowledge(&mut self, index: usize);
}

/// Handle a signal of `line`, the line `index` of `lines`: run its method, and
/// acknowledge it, a level-triggered line after the method and an
/// edge-triggered one before.
///
/// # Errors
///
/// The fault of the method. The line is acknowledged all the same, as a GPE
/// whose method faults is enabled again.
pub fn handle(
    ev: &mut Evaluator<'_>,
    line: &EventLine,
    index: usize,
    lines: &mut impl Lines,
) -> Result<(), Fault>
{
    if line.trigger == Trigger::Edge
    {
        lines.acknowledge(index);
    }
    let result = match line.method
    {
        Method::Event(method) => ev.evaluate(
            method,
            vec![Data::Integer(u64::from(line.interrupt.number))],
        ),
        Method::Numbered(method) => ev.evaluate(method, Vec::new()),
    };
    if line.trigger == Trigger::Level
    {
        lines.acknowledge(index);
    }
    result.map(drop)
}

/// What can wake the machine, of the event lines taken.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Armed
{
    /// Whether a power button can: the machine has one, and a line that can
    /// carry its press.
    pub button: bool,
    /// The lines the firmware marks as able to wake the machine.
    pub lines: usize,
}

impl Armed
{
    /// Whether nothing is armed.
    #[must_use]
    pub const fn none(&self) -> bool
    {
        !self.button && self.lines == 0
    }
}

/// What `lines`, the event lines taken, arm on a machine with `buttons`. A
/// line without the firmware's mark arms nothing. No table says which line a
/// button's press comes on, so any marked line counts for it.
#[must_use]
pub fn armed(lines: &[EventLine], buttons: &[Vec<Seg>]) -> Armed
{
    let marked = lines.iter().filter(|line| line.wake).count();
    Armed {
        button: marked != 0 && !buttons.is_empty(),
        lines: marked,
    }
}

/// The last take before a sleep: take each of `taken` once more and handle
/// each that had signalled, as at any other time. Returns the index of each
/// line handled and its method's fault. The sleep is refused unless that is
/// empty.
///
/// A line that had not signalled is not acknowledged: an acknowledgement
/// clears the debt of a delivery that has not been seen, and that debt is what
/// the kernel's own last check finds.
pub fn last_take(
    ev: &mut Evaluator<'_>,
    taken: &[EventLine],
    lines: &mut impl Lines,
) -> Vec<(usize, Option<Fault>)>
{
    let mut handled = Vec::new();
    for (index, line) in taken.iter().enumerate()
    {
        if lines.take(index)
        {
            handled.push((index, handle(ev, line, index, lines).err()));
        }
    }
    handled
}

#[cfg(test)]
pub(crate) mod tests
{
    use std::cell::RefCell;
    use std::rc::Rc;

    use super::*;
    use crate::sim::{
        Sim, buffer, device, dword, fixture, method, method_of, name, namespace, pkg,
        run_module_code, table,
    };
    use crate::walk;
    use aml::Namespace;

    /// An Extended Interrupt descriptor of `lines` with the flags `flags`.
    fn interrupt(flags: u8, lines: &[u32]) -> Vec<u8>
    {
        let len = u16::try_from(2 + 4 * lines.len()).unwrap().to_le_bytes();
        let count = u8::try_from(lines.len()).unwrap();
        let mut out = vec![0x89, len[0], len[1], flags, count];
        out.extend(lines.iter().flat_map(|line| line.to_le_bytes()));
        out
    }

    /// Consumer, level-triggered, active-high; and the same with the wake mark.
    const LEVEL: u8 = 1;
    const LEVEL_WAKE: u8 = LEVEL | (1 << 4);
    /// Consumer, edge-triggered, active-high.
    const EDGE: u8 = LEVEL | (1 << 1);

    /// `Name (_HID, "id")`.
    fn hid(id: &[u8]) -> Vec<u8>
    {
        name(b"_HID", &[&[0x0D], id, &[0]].concat())
    }

    /// `ResourceTemplate () { descriptors }`.
    fn template(descriptors: &[Vec<u8>]) -> Vec<u8>
    {
        buffer(&[descriptors.concat(), vec![0x79, 0]].concat())
    }

    /// `Name (_CRS, ResourceTemplate () { descriptors })`.
    fn crs(descriptors: &[Vec<u8>]) -> Vec<u8>
    {
        name(b"_CRS", &template(descriptors))
    }

    /// `Notify (target, value)`.
    fn notify(target: &[u8], value: u8) -> Vec<u8>
    {
        [&[0x86], target, &[0x0A, value]].concat()
    }

    /// `If (Arg0 == line) { body }`.
    fn on_line(line: u32, body: &[u8]) -> Vec<u8>
    {
        let mut out = vec![0xA0];
        out.extend(pkg(&[&[0x93, 0x68][..], &dword(line), body].concat()));
        out
    }

    /// A machine with a button and an event device whose lines are the level
    /// line 35 with the wake mark, which reports a press, the level line 36
    /// without, which reports a wake by the button, and the edge line 300,
    /// which reports nothing.
    fn machine() -> Namespace
    {
        machine_with(&[])
    }

    /// [`machine`] with the terms `rest` in its table too.
    pub(crate) fn machine_with(rest: &[Vec<u8>]) -> Namespace
    {
        let events = [
            on_line(35, &notify(b"PWRB", 0x80)),
            on_line(36, &notify(b"PWRB", 0x02)),
        ]
        .concat();
        namespace(&[table(
            &[
                device(b"PWRB", &hid(b"PNP0C0C")),
                device(
                    b"GED0",
                    &[
                        hid(b"ACPI0013"),
                        crs(&[
                            interrupt(LEVEL_WAKE, &[35]),
                            interrupt(LEVEL, &[36]),
                            interrupt(EDGE, &[300]),
                        ]),
                        method_of(b"_EVT", 1, &events),
                    ]
                    .concat(),
                ),
                rest.concat(),
            ]
            .concat(),
        )])
    }

    /// The sources of `ns` among its present devices, with no failure.
    pub(crate) fn find(ns: &mut Namespace, sim: &mut Sim) -> Sources
    {
        let mut ev = Evaluator::new(ns, sim);
        let present = walk::initialize(&mut ev).present;
        let (found, failures) = sources(&mut ev, &present);
        assert_eq!(failures, []);
        found
    }

    /// The number, trigger and wake mark of each line.
    fn shape(found: &Sources) -> Vec<(u32, Trigger, bool)>
    {
        found
            .lines
            .iter()
            .map(|l| (l.interrupt.number, l.trigger, l.wake))
            .collect()
    }

    /// The lines that have signalled, and each acknowledgement, added to
    /// `steps` as "ack", beside what a [`Sim`] given the same list adds.
    #[derive(Default)]
    pub(crate) struct Controller
    {
        pub(crate) signalled: Vec<usize>,
        pub(crate) acknowledged: Vec<usize>,
        steps: Rc<RefCell<Vec<&'static str>>>,
    }

    impl Lines for Controller
    {
        fn take(&mut self, index: usize) -> bool
        {
            let had = self.signalled.contains(&index);
            self.signalled.retain(|&i| i != index);
            had
        }

        fn acknowledge(&mut self, index: usize)
        {
            self.acknowledged.push(index);
            self.steps.borrow_mut().push("ack");
        }
    }

    // Defect guarded: a trigger or a mark read from the wrong flag bit, or a
    // line past the first descriptor missed.
    #[test]
    fn the_lines_are_found_with_their_trigger_and_wake_mark_and_the_button_by_path()
    {
        let mut ns = machine();
        let found = find(&mut ns, &mut Sim::new());
        assert_eq!(
            shape(&found),
            [
                (35, Trigger::Level, true),
                (36, Trigger::Level, false),
                (300, Trigger::Edge, false)
            ]
        );
        assert_eq!(found.buttons.len(), 1);
        assert_eq!(found.buttons[0].last(), Some(b"PWRB"));
        assert_eq!((found.left_out, found.unread), (vec![], vec![]));
    }

    // Defect guarded: `_EVT` run without the line's number, or a wake or
    // another object's notification read as a press.
    #[test]
    fn one_press_notification_is_one_button_event_and_a_wake_is_none()
    {
        let mut ns = machine();
        let mut sim = Sim::new();
        let found = find(&mut ns, &mut sim);
        for (index, presses) in [(0, 1), (1, 0), (2, 0)]
        {
            sim.notified.clear();
            let line = found.lines[index];
            handle(
                &mut Evaluator::new(&mut ns, &mut sim),
                &line,
                index,
                &mut Controller::default(),
            )
            .unwrap();
            let pressed = sim
                .notified
                .iter()
                .filter(|(path, value)| is_press(&found.buttons, path, *value))
                .count();
            assert_eq!(pressed, presses, "line {}", line.interrupt.number);
        }
        assert!(!is_press(&found.buttons, &[*b"GED0"], BUTTON_PRESSED));
    }

    // Defect guarded: an edge line acknowledged after its method, which loses
    // an edge that comes while the method runs, or a level line before, which
    // fires again at once; and `_EVT` run where the line has a method.
    #[test]
    fn a_level_line_is_acknowledged_after_its_method_and_an_edge_line_before()
    {
        for (flags, own, want) in [
            (LEVEL, b"_L23", ["notify", "ack"]),
            (EDGE, b"_E23", ["ack", "notify"]),
        ]
        {
            let mut ns = namespace(&[table(&device(
                b"GED0",
                &[
                    hid(b"ACPI0013"),
                    crs(&[interrupt(flags, &[0x23])]),
                    method(own, &notify(b"GED0", 0x81)),
                    method_of(b"_EVT", 1, &notify(b"GED0", 0x82)),
                ]
                .concat(),
            ))]);
            let mut sim = Sim::new();
            let line = find(&mut ns, &mut sim).lines[0];
            let mut lines = Controller::default();
            sim.steps = Some(Rc::clone(&lines.steps));
            handle(&mut Evaluator::new(&mut ns, &mut sim), &line, 0, &mut lines).unwrap();
            assert_eq!(*lines.steps.borrow(), want);
            assert_eq!(sim.notified.last().unwrap().1, 0x81);
        }
    }

    // Defect guarded: a level line left masked for good when its method faults,
    // which also keeps every later sleep refused.
    #[test]
    fn a_line_whose_method_faults_is_acknowledged_all_the_same()
    {
        for flags in [LEVEL, EDGE]
        {
            // The method stores an object that does not exist.
            let mut ns = namespace(&[table(&device(
                b"GED0",
                &[
                    hid(b"ACPI0013"),
                    crs(&[interrupt(flags, &[40])]),
                    method_of(b"_EVT", 1, b"\x70NONE\x60"),
                ]
                .concat(),
            ))]);
            let mut sim = Sim::new();
            let line = find(&mut ns, &mut sim).lines[0];
            let mut lines = Controller::default();
            let result = handle(&mut Evaluator::new(&mut ns, &mut sim), &line, 0, &mut lines);
            assert!(result.is_err());
            assert_eq!(lines.acknowledged, [0]);
        }
    }

    // Defect guarded: line 0x123 running `_L23`, a line running the method of
    // the other trigger, or a line named twice taken twice.
    #[test]
    fn a_line_past_255_and_one_without_a_method_of_its_own_run_evt()
    {
        let mut ns = namespace(&[table(&device(
            b"GED0",
            &[
                hid(b"ACPI0013"),
                crs(&[interrupt(LEVEL, &[0x123, 0x24, 0x23, 0x23])]),
                method(b"_L23", &[]),
                method(b"_E24", &[]),
                method_of(b"_EVT", 1, &[]),
            ]
            .concat(),
        ))]);
        let found = find(&mut ns, &mut Sim::new());
        let own: Vec<_> = found
            .lines
            .iter()
            .map(|l| (l.interrupt.number, matches!(l.method, Method::Numbered(_))))
            .collect();
        assert_eq!(own, [(0x123, false), (0x24, false), (0x23, true)]);
    }

    // Defect guarded: an ISA IRQ taken for the line of its number, which the
    // MADT can route elsewhere.
    #[test]
    fn an_irq_descriptor_and_an_interrupt_descriptor_of_one_number_are_two_interrupts()
    {
        // IRQ 9: mask bit 9, then level-triggered, active-low, shared, wake.
        let isa = vec![0x23, 0x00, 0x02, 0x38];
        let mut ns = namespace(&[table(&device(
            b"GED0",
            &[
                hid(b"ACPI0013"),
                crs(&[isa, interrupt(EDGE, &[9])]),
                method_of(b"_EVT", 1, &[]),
            ]
            .concat(),
        ))]);
        let found = find(&mut ns, &mut Sim::new());
        let named: Vec<_> = found
            .lines
            .iter()
            .map(|l| (l.interrupt, l.trigger, l.wake))
            .collect();
        let nine = |isa| Interrupt { number: 9, isa };
        assert_eq!(
            named,
            [
                (nine(true), Trigger::Level, true),
                (nine(false), Trigger::Edge, false)
            ]
        );
    }

    // Defect guarded: a malformed template taken for its good part, an absent
    // device's lines taken, a line with no method taken with none to run, or
    // a device that devmgr cannot read dropped without a word.
    #[test]
    fn a_device_of_methods_an_absent_one_and_a_bad_template_give_no_line()
    {
        let ged = |at: &[u8], body: &[Vec<u8>]| {
            device(
                at,
                &[hid(b"ACPI0013"), body.concat(), method_of(b"_EVT", 1, &[])].concat(),
            )
        };
        let returned = [vec![0xA4], template(&[interrupt(LEVEL, &[40])])].concat();
        // The second descriptor says 4 bytes more than the buffer holds.
        let cut = [interrupt(LEVEL, &[42]), vec![0x89, 6, 0, 1, 1]].concat();
        let mut ns = namespace(&[table(
            &[
                ged(b"GED0", &[method(b"_CRS", &returned)]),
                ged(
                    b"GED5",
                    &[method(b"_CID", &[0xA4, 0]), crs(&[interrupt(LEVEL, &[45])])],
                ),
                ged(
                    b"GED1",
                    &[name(b"_STA", &[0]), crs(&[interrupt(LEVEL, &[41])])],
                ),
                ged(b"GED2", &[name(b"_CRS", &buffer(&cut))]),
                ged(b"GED3", &[name(b"_CRS", &[0])]),
                device(
                    b"GED4",
                    &[hid(b"ACPI0013"), crs(&[interrupt(LEVEL, &[44])])].concat(),
                ),
            ]
            .concat(),
        )]);
        let mut sim = Sim::new();
        let mut ev = Evaluator::new(&mut ns, &mut sim);
        let present = walk::initialize(&mut ev).present;
        let (found, failures) = sources(&mut ev, &present);
        assert_eq!(shape(&found), []);
        let named = |nodes: &[NodeId]| -> Vec<Seg> {
            nodes
                .iter()
                .map(|&node| ev.namespace().name(node).unwrap())
                .collect()
        };
        assert_eq!(named(&found.unread), [*b"GED0", *b"GED5"]);
        let why: Vec<_> = failures.iter().map(|f| (f.name, f.why)).collect();
        assert_eq!(why, [(*b"_CRS", Why::Shape), (*b"_CRS", Why::Shape)]);
        assert_eq!(found.left_out.len(), 1);
        let left = &found.left_out[0];
        assert_eq!(
            (
                named(&[left.device]),
                left.reason,
                left.interrupts[0].number
            ),
            (vec![*b"GED4"], Reason::NoMethod, 44)
        );
    }

    // Defect guarded: a line past the bound taken, or dropped unseen.
    #[test]
    fn the_lines_past_the_bound_are_left_out_and_named()
    {
        let lines: Vec<u32> = (32..99).collect();
        let mut ns = namespace(&[table(&device(
            b"GED0",
            &[
                hid(b"ACPI0013"),
                crs(&[interrupt(LEVEL, &lines)]),
                method_of(b"_EVT", 1, &[]),
            ]
            .concat(),
        ))]);
        let found = find(&mut ns, &mut Sim::new());
        assert_eq!(found.lines.len(), MAX_EVENT_LINES);
        assert_eq!(found.left_out.len(), 1);
        let left = &found.left_out[0];
        let numbers: Vec<_> = left.interrupts.iter().map(|i| i.number).collect();
        assert_eq!((left.reason, numbers), (Reason::Bound, vec![96, 97, 98]));
    }

    // Defect guarded: the acknowledgement ordered by the descriptor when the
    // MADT routes the line with the other trigger, which loses an edge or
    // fires a level line at once.
    #[test]
    fn a_line_is_acknowledged_by_the_trigger_it_is_routed_with()
    {
        let mut ns = machine();
        let mut sim = Sim::new();
        let line = find(&mut ns, &mut sim).lines[0].routed(Trigger::Edge);
        let mut lines = Controller::default();
        sim.steps = Some(Rc::clone(&lines.steps));
        handle(&mut Evaluator::new(&mut ns, &mut sim), &line, 0, &mut lines).unwrap();
        assert_eq!(*lines.steps.borrow(), ["ack", "notify"]);
    }

    // Defect guarded: `WAIT_EVENT` held for a press that no method can report,
    // or refused where a GPE's method reports it.
    #[test]
    fn a_press_is_reported_by_a_button_with_an_event_line_or_a_gpe()
    {
        let button = [vec![*b"PWRB"]];
        assert!(reported(&button, 1, 0));
        assert!(reported(&button, 0, 1));
        assert!(!reported(&button, 0, 0));
        assert!(!reported(&[], 1, 1));
    }

    // Defect guarded: a button described by its compressed id or by a `_CID`
    // missed, or the sleep button taken for it.
    #[test]
    fn a_button_is_found_by_its_eisa_id_and_by_its_cid()
    {
        let eisa = dword(crate::bridge::eisa_id(*b"PNP0C0C"));
        let mut ns = namespace(&[table(
            &[
                device(b"PWR0", &name(b"_HID", &eisa)),
                device(b"PWR1", &[hid(b"ABCD0001"), name(b"_CID", &eisa)].concat()),
                device(b"SLPB", &hid(b"PNP0C0E")),
            ]
            .concat(),
        )]);
        let buttons = find(&mut ns, &mut Sim::new()).buttons;
        let names: Vec<_> = buttons.iter().map(|b| *b.last().unwrap()).collect();
        assert_eq!(names, [*b"PWR0", *b"PWR1"]);
    }

    // Defect guarded: an acknowledgement of a line that had not signalled,
    // which would erase a delivery that came a moment after the take.
    #[test]
    fn the_last_take_handles_what_it_finds_and_acknowledges_nothing_else()
    {
        let mut ns = machine();
        let mut sim = Sim::new();
        let found = find(&mut ns, &mut sim);
        let mut lines = Controller::default();
        let handled = last_take(
            &mut Evaluator::new(&mut ns, &mut sim),
            &found.lines,
            &mut lines,
        );
        assert_eq!((handled, lines.acknowledged), (vec![], vec![]));
        assert_eq!(sim.notified, []);

        let mut lines = Controller {
            signalled: vec![0],
            ..Controller::default()
        };
        let handled = last_take(
            &mut Evaluator::new(&mut ns, &mut sim),
            &found.lines,
            &mut lines,
        );
        assert_eq!((handled, lines.acknowledged), (vec![(0, None)], vec![0]));
        assert!(
            sim.notified
                .iter()
                .any(|(path, value)| is_press(&found.buttons, path, *value))
        );
    }

    // Defect guarded: a line without the firmware's mark, or a button that no
    // marked line can report, answered as armed.
    #[test]
    fn a_machine_arms_its_marked_lines_and_a_button_only_with_one()
    {
        let mut ns = machine();
        let found = find(&mut ns, &mut Sim::new());
        let armed_with = |lines, buttons| {
            let armed = armed(lines, buttons);
            (armed.button, armed.lines)
        };
        assert_eq!(armed_with(&found.lines, &found.buttons), (true, 1));
        assert_eq!(armed_with(&found.lines[1..], &found.buttons), (false, 0));
        assert_eq!(armed_with(&found.lines, &[]), (false, 1));
    }

    // Defect guarded: a device of a real machine taken for one of the two, so
    // that a machine nothing can wake is put to sleep.
    #[test]
    fn the_captured_machines_of_both_architectures_have_neither_device_and_arm_nothing()
    {
        let root =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../shared/aml/fixtures");
        let mut seen = [0, 0];
        for entry in std::fs::read_dir(root).unwrap()
        {
            let config = entry.unwrap().file_name().into_string().unwrap();
            let arch = match config.split('-').next().unwrap()
            {
                "x86" => 0,
                "riscv64" => 1,
                _ => continue,
            };
            let mut ns = fixture(&config);
            let mut sim = Sim::new();
            run_module_code(&mut ns, &mut sim);
            let found = find(&mut ns, &mut sim);
            assert_eq!(found, Sources::default(), "{config}");
            assert!(armed(&found.lines, &found.buttons).none(), "{config}");
            seen[arch] += 1;
        }
        assert!(seen.iter().all(|&n| n > 0), "{seen:?}");
    }
}
