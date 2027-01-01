// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/acpi.rs

//! acpid's evaluation, read from devmgr, and the `ACPI_AUTHORITY` gate.
//!
//! The host-bridge phase reads, with `QUERY_HOST_BRIDGE` on
//! `devmgr.registry`, what devmgr holds from acpid's pushes for each PCI host
//! bridge (services/acpid/README.md § Checks), waiting for acpid to finish
//! its start-up. It asserts that each bridge's `_OSC` was evaluated and
//! granted control 0x1E, every PCI Express feature but native hotplug, which
//! QEMU's tables keep while ACPI PCI hotplug is on, as it is on every boot
//! cell of q35 and `virt`; that devmgr holds the bridge's interrupt routes,
//! having checked them against each boot function's line (on x86-64 the
//! `_PRT` read in the PIC model against the Interrupt Line register the
//! firmware programmed, on RISC-V against the firmware's static routes); and
//! that it holds the bridge's `_CRS` windows, having checked each boot
//! function's bus, memory BARs and I/O BARs against them. Each check must have covered
//! at least one boot function.
//!
//! The deny phase sends each label gated by `ACPI_AUTHORITY` on
//! `devmgr.registry`, whose badge lacks it, and asserts the refusal: no
//! holder of the registry cap can take an operation region, reach a PCI
//! function's configuration space, or replace what acpid pushed.
//!
//! The acpid gate phase sends acpid the requests its table
//! (`ipc::acpid_labels::TABLE`) refuses. Through the public `acpid.deny`, a
//! SEND without `POWER_AUTHORITY`, every label is refused for the missing
//! right: no process but the holder of the seed-only `acpid.power` (pwrmgr)
//! can power the platform off, reset it, or take its power-button events.
//! Through `acpid.power.test`, a SEND with the right and `GRANT` that only an
//! image staging acpid's test recipe publishes, an unknown label, a label with
//! a word too few or too many, and one with a cap too many are refused, each
//! cap deleted. The one refusal no cap can drive is the wrong kind's, since
//! every SEND on the endpoint is of the client kind; the table's host tests
//! check it.

use std::time::Duration;

use ipc::acpid_labels;
use ipc::gate::BadgeLayout;

use crate::bootstrap::Caps;
use crate::ipc_util::gate::GateCheck;
use crate::phases::devmgr::registry_check;
use crate::phases::progress::Progress;
use crate::runner::Phase;

/// How often the host-bridge phase reads what devmgr holds of acpid's pushes.
const BRIDGES_POLL: Duration = Duration::from_millis(50);

/// The `_OSC` control dword QEMU's q35 and `virt` tables grant while ACPI
/// PCI hotplug is on: SHPC hotplug, PME, AER and the PCI Express
/// capability, without native hotplug (bit 0).
const OSC_CONTROL: u64 = 0x1E;

/// `_OSC` status bits 1 to 3: `_OSC` failure, unrecognized UUID,
/// unrecognized revision.
const OSC_ERRORS: u64 = 0x0E;

pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "acpi_host_bridges",
            run: host_bridges_phase,
        },
        Phase {
            name: "acpi_authority_deny",
            run: authority_deny_phase,
        },
        Phase {
            name: "acpid_gate",
            run: acpid_gate_phase,
        },
    ]
}

/// What devmgr holds for one host bridge (`QUERY_HOST_BRIDGE`'s reply).
#[derive(Debug)]
struct Bridge
{
    segment: u64,
    bus: u64,
    osc_evaluated: bool,
    osc_status: u64,
    osc_control: u64,
    routes_held: bool,
    routes_covered: u64,
    windows_held: bool,
    windows_covered: u64,
}

impl Bridge
{
    /// How many of the kinds of push acpid makes for the bridge devmgr holds,
    /// and one for the bridge itself.
    fn pushes(&self) -> usize
    {
        [
            true,
            self.osc_evaluated,
            self.routes_held,
            self.windows_held,
        ]
        .into_iter()
        .filter(|&held| held)
        .count()
    }

    /// Whether devmgr holds every push acpid makes for the bridge.
    fn complete(&self) -> bool
    {
        self.osc_evaluated && self.routes_held && self.windows_held
    }
}

/// `QUERY_HOST_BRIDGE(ordinal)` on `devmgr`, asked again while it is `BUSY`:
/// the bridge, or devmgr's status.
fn query_bridge(devmgr: u64, ordinal: u64) -> Result<Bridge, u64>
{
    let req = ipc::IpcMessage::builder(ipc::devmgr_labels::QUERY_HOST_BRIDGE)
        .word(0, ordinal)
        .build();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::devmgr_busy::call(devmgr, &req, ipc_buf, None) }
        .unwrap_or_else(|_| panic!("QUERY_HOST_BRIDGE({ordinal}) ipc_call failed"));
    if reply.label != ipc::devmgr_errors::SUCCESS
    {
        return Err(reply.label);
    }
    let w = |i| reply.word(i);
    Ok(Bridge {
        segment: w(0),
        bus: w(1),
        osc_evaluated: w(2) == 1,
        osc_status: w(3),
        osc_control: w(4),
        routes_held: w(5) == 1,
        routes_covered: w(6),
        windows_held: w(7) == 1,
        windows_covered: w(8),
    })
}

/// Every bridge devmgr holds a push for, in ordinal order.
fn bridges(devmgr: u64) -> Vec<Bridge>
{
    let mut out = Vec::new();
    for ordinal in 0..
    {
        match query_bridge(devmgr, ordinal)
        {
            Ok(b) => out.push(b),
            Err(l) if l == ipc::devmgr_errors::NO_DEVICE => break,
            Err(l) => panic!("QUERY_HOST_BRIDGE({ordinal}) replied {l:#x}"),
        }
    }
    out
}

fn host_bridges_phase(caps: &Caps)
{
    let devmgr = caps.devmgr_registry;
    assert!(
        devmgr != 0,
        "acpi host bridges: no devmgr.registry cap seeded"
    );

    // acpid evaluates the tables once svcmgr has started it, and pushes each
    // bridge's _OSC, windows and routes in turn; wait until devmgr holds all
    // of them for every bridge it knows, each push a step of the wait. The
    // checks below name what a wait that ended is missing.
    let mut found = Vec::new();
    let mut held = 0;
    let waited = Progress::start().until(BRIDGES_POLL, |progress| {
        found = bridges(devmgr);
        let now = found.iter().map(Bridge::pushes).sum::<usize>();
        if now > held
        {
            held = now;
            progress.step();
        }
        (!found.is_empty() && found.iter().all(Bridge::complete)).then_some(())
    });
    if let Err(why) = waited
    {
        std::os::seraph::log!("acpi host bridges: the wait for acpid's pushes ended: {why}");
    }
    assert!(
        !found.is_empty(),
        "acpi host bridges: devmgr holds no push for any host bridge"
    );
    for b in &found
    {
        let at = format!("bridge {}:{}", b.segment, b.bus);
        assert!(b.osc_evaluated, "{at}: _OSC not evaluated ({b:?})");
        assert_eq!(
            b.osc_status & OSC_ERRORS,
            0,
            "{at}: _OSC status reports an error ({b:?})"
        );
        assert_eq!(b.osc_control, OSC_CONTROL, "{at}: _OSC control ({b:?})");
        assert!(b.routes_held, "{at}: devmgr holds no _PRT routes ({b:?})");
        assert!(
            b.routes_covered > 0,
            "{at}: the _PRT check covered no boot function ({b:?})"
        );
        assert!(b.windows_held, "{at}: devmgr holds no _CRS windows ({b:?})");
        assert!(
            b.windows_covered > 0,
            "{at}: the _CRS check covered no boot function ({b:?})"
        );
    }
    std::os::seraph::log!("acpi_host_bridges: found={found:?}");
}

/// Each label gated by `ACPI_AUTHORITY` is refused on `devmgr.registry` for
/// that right.
fn authority_deny_phase(caps: &Caps)
{
    let check = registry_check(
        caps.devmgr_registry,
        "devmgr.registry",
        "acpi_authority_deny",
    );
    for label in [
        ipc::devmgr_labels::QUERY_ACPI_RESOURCES,
        ipc::devmgr_labels::ACPI_REGION_GRANT,
        ipc::devmgr_labels::ACPI_PCI_CONFIG,
        ipc::devmgr_labels::OSC_RESULT,
        ipc::devmgr_labels::BRIDGE_WINDOWS,
        ipc::devmgr_labels::PRT_TABLE,
        ipc::devmgr_labels::ACPI_HOTPLUG,
    ]
    {
        check.refuses_missing_right(label);
    }
}

/// acpid's service endpoint's gate, as `send`'s badge meets it.
fn acpid_check(send: u64) -> GateCheck<'static, acpid_labels::Op, BadgeLayout>
{
    GateCheck {
        table: &acpid_labels::TABLE,
        send,
        server: "acpid",
        phase: "acpid_gate",
    }
}

/// Every label through the public `acpid.deny` is refused for its missing
/// right, `QUERY_SLEEP` among them, whose answer carries a port block of the
/// sleep register; and through `acpid.power.test` acpid refuses an unknown
/// label, each label with a word or a cap too many, and each label that takes
/// words with one too few. No request here is one acpid acts on. acpid serves
/// its endpoint once its start-up is done, which the host-bridge phase before
/// this one waits for; on a machine with a power button, as QEMU's x86-64
/// one is, pwrmgr's `WAIT_EVENT` holds one of acpid's two receivers meanwhile,
/// so these replies come from the other.
fn acpid_gate_phase(caps: &Caps)
{
    let deny = std::os::seraph::registry::lookup(ipc::published_names::ACPID_DENY)
        .expect("acpid_gate: acpid.deny must resolve");
    let denied = acpid_check(deny);
    denied.refuses_unknown_label();
    for label in acpid_labels::LABELS
    {
        denied.refuses_missing_right(label);
    }
    let _ = syscall::cap_delete(deny);

    assert_ne!(
        caps.acpid_power_test, 0,
        "acpid_gate: no acpid.power.test seed in slot 28"
    );
    let power = acpid_check(caps.acpid_power_test);
    power.refuses_unknown_label();
    for label in acpid_labels::LABELS
    {
        power.refuses_extra_words(label);
        power.refuses_extra_caps(label);
    }
    for label in [
        acpid_labels::SLEEP,
        acpid_labels::RESET,
        acpid_labels::QUERY_SLEEP,
        acpid_labels::SLEEP_PREPARE,
        acpid_labels::SLEEP_LEFT,
    ]
    {
        power.refuses_too_few_words(label);
    }
}
