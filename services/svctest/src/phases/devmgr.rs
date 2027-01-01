// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/devmgr.rs

//! devmgr surface — the registry endpoint's request gate, the instance ordinal of `QUERY_DEVICE`, the on-demand
//! bind with its settle, mid-bootstrap teardown (#176), and withdrawal, DMA
//! confinement, and MSI delivery, forgery, churn, and release.
//!
//! The deny phases send devmgr requests its registry table
//! (`ipc::devmgr_labels::REGISTRY_TABLE`) refuses for the badge they arrive
//! on. On `devmgr.registry`, a client badge carrying
//! `REGISTRY_QUERY_AUTHORITY` but none of `CLASS_AUTHORITY`,
//! `SHUTDOWN_DEVICE_AUTHORITY`, and `BIND_AUTHORITY`, each label that needs
//! one of these is refused for the missing right: such a holder cannot mint a
//! class SEND, acquire the platform shutdown actuators, or have devmgr bind
//! drivers. The class labels are refused for the wrong kind there and on
//! `devmgr.bind`, a client badge carrying `BIND_AUTHORITY`, since only a
//! badge of the class kind reaches a class's drivers (the whole-disk block cap
//! and the debug port among them). They are checked before any device lookup,
//! so they hold on a boot with no driver of a class too. The class-kind deny
//! phase sends each label of the client kind on `devmgr.class.serial`, a badge
//! of the class kind carrying the serial class's rights, and asserts the
//! refusal of the wrong kind: a class SEND's rights are driver rights, which
//! grant no registry label.
//!
//! The registry gate phase sends the requests the table refuses for their
//! shape: through `devmgr.bind`, which carries GRANT, an unknown label, the
//! two labels of the drivers' private endpoint, and each label its badge may
//! send with a word or a cap too few or too many, each cap deleted; and
//! through `devmgr.class.serial` each class label with a word too few or too
//! many.
//!
//! The ordinal phase asks the `input` class (`devmgr.class.input`) for the
//! input driver at ordinal 0 and past the one keyboard
//! every boot's device set carries, and asserts a cap for the first and
//! `NO_DEVICE` for the second.
//!
//! The location phase asks `QUERY_DEVICE_LOCATION` of the same ordinals and
//! asserts a PCI location for the keyboard, a PCI function, and `NO_DEVICE`
//! past it, and asks it of the `serial` class (`devmgr.class.serial`),
//! whose driver serves the machine's UART, a platform device, and asserts
//! `NO_LOCATION`.
//!
//! The on-demand bind phase sends `BIND_DRIVERS` on `devmgr.bind` with a cap
//! on `/system/tests/drivers/`, which holds the `test-fault` fixture, whose
//! declaration matches the five `pci-testdev` functions a test launch
//! attaches (`cargo xtask run --test-devices`): two the fixture serves, one
//! on which it exits before its next bootstrap request, bound between the
//! two, one on which it never reports ready, and one on which it refuses its
//! bootstrap. It asserts that the registry serves another class while the
//! bind's settle runs, that the settle ends no earlier than its bound with
//! the two serving fixtures at ordinals 0 and 1 and no other, located at
//! the two `pci-testdev` functions the launch attaches with no BAR 2, that devmgr
//! logged the death of the fixture that exits before its bootstrap request
//! (read from logd's history through `logd.query`) and went on binding, so
//! the second serving fixture holds ordinal 1, that the settle ended although
//! the never-ready fixture had left it a wake whose call had expired before
//! devmgr's receive (the fixture's line, read there too), that a served
//! fixture's death withdraws it (a call queued on it returns, its ordinal
//! replies `WITHDRAWN`) while ordinal 1 keeps its fixture, that a fault of a
//! thread other than the main thread of the fixture at ordinal 1 withdraws
//! it the same way, that memmgr's
//! free pool recovers the memory the never-ready and refusing fixtures held,
//! which only their destruction returns, that a second `BIND_DRIVERS`
//! over the same directory binds nothing and settles at once, and that a
//! third, over a directory svctest serves in front of it, whose first walk to
//! the fixture's file fails with an error a later one can outlive, walks to
//! the file again.
//!
//! The DMA confinement phase asks the `test-dma` class
//! (`devmgr.class.test-dma`) for the `test-dma` fixture, which devmgr binds
//! to QEMU's `edu` device (attached by a test launch, on both architectures)
//! by its declaration when svcmgr hands it the drivers directory, and asks
//! the fixture to probe: a copy through a page its driver mapped (`DMA_MAP`)
//! must arrive, and, where an IOMMU confines the device, a copy to the same
//! device address after its `DMA_UNMAP` must not reach the page, and devmgr
//! must have taken an IOMMU fault for the device at that address, which the
//! fixture reads from devmgr (`DMA_FAULTS`). Without an IOMMU the phase
//! checks the mapped copies only.
//!
//! The DMA gate phase asserts that the fixture refuses the requests its own
//! table (`ipc::test_dma_labels::TABLE`) does not admit, as the on-demand bind
//! phase asserts of the `test-fault` fixture at ordinal 1: an unknown label, a
//! fault delivered to it, and a word or a cap on a label, none of which takes
//! one. It then takes a copy of the fixture's SEND on devmgr's DMA
//! endpoint (`DMA_SEND_COPY`) and asserts that devmgr refuses through it the
//! requests its table (`ipc::devmgr_dma_labels::TABLE`) does not admit, each
//! cap they carry deleted: an unknown label, a word or a cap too few or too
//! many. Every SEND on the endpoint is of the device kind and no label needs a
//! right, so the table's host tests check the refusal of another kind.
//!
//! The MSI delivery phase asks the same fixture to have the `edu` device
//! raise its interrupt (`INTERRUPT_PROBE`) and asserts that the fixture
//! holds the device's MSI vector, not its wired line, and that the message
//! reached the fixture's notification: devmgr programmed the device's MSI
//! capability with the message of a vector it minted and, where the IOMMU
//! translates the device's message writes (RISC-V), made the target's
//! interrupt file reachable through the device's domain (`MAP_MSI`).
//!
//! The forged-message phase (`MSI_FORGE`) has the confined device's DMA
//! engine write its own message, which must be delivered, and a forged one,
//! which must not be: on riscv64 the interrupt file page beside its target's,
//! which the IOMMU must block and devmgr count as the device's fault; on
//! `x86_64` a remappable message naming a handle no remapping entry holds,
//! after asserting the fixture's own message is remappable.
//!
//! The IOMMU driver restart phase has the fixture start a DMA stream
//! (`DMA_STREAM_START`): a page of its memory stays mapped for the device while
//! a thread copies through it in a loop. It kills the IOMMU driver through the
//! debug authority and waits for a new instance of it and for the line devmgr
//! logs when it restarted the driver (read from logd's history through
//! `logd.query`), which must report at least two mappings installed again and
//! one hold released. Before the kill svctest maps a page of its own for the
//! same device through a copy of the fixture's SEND and revokes it; the page
//! must refuse a retype, since devmgr holds it, until its `DMA_UNMAP` after the
//! restart, and take one after. The phase asserts that the stream's rounds
//! continue after the restart with none failed and no IOMMU fault taken for
//! the device, that the fixture's DMA probe and interrupt probe pass as in the
//! phases above, and that a read of the bootstrap bundle's header from the root
//! filesystem succeeds. Without an IOMMU confining the device the phase is skipped.
//!
//! The IOMMU no-answer phase suspends every thread of the IOMMU driver
//! through the debug authority, so it holds devmgr's next request and never
//! answers. devmgr must destroy that instance once its answer bound
//! (`iommu_labels::IOMMU_ANSWER_TIMEOUT_MS`) has passed and start another, and
//! the fixture's DMA probe and interrupt probe, asked while no instance
//! answers, must pass against the new one. Without an IOMMU confining the
//! device the phase is skipped.
//!
//! The DMA mapping bound phase maps one page for the fixture's device through
//! a copy of its SEND, again and again, until devmgr refuses with
//! `TOO_MANY_MAPPINGS`, no later than at `MAX_MAPPINGS_PER_DEVICE` of
//! `services/devmgr/firmware/src/dma.rs`; one unmap makes room for one
//! mapping. An unconfined device's mappings lie at the frames' physical
//! addresses, where one page maps once, so without an IOMMU the phase is
//! skipped.
//!
//! The MSI churn phase asks the fixture to delete, while the device raises its
//! MSI in a loop, the `Interrupt` cap bound to it, and then the bound
//! notification's last cap and the binding's cap, and asserts that after each
//! the next binding the fixture makes receives the device's interrupt. The MSI
//! release phase takes a copy of the fixture's `Interrupt` cap, has the fixture
//! exit with its interrupt raised, waits for devmgr to withdraw it and to
//! revoke the copy, and asserts `system_ram == kernel_reserved + pool_total`;
//! devmgr then releases the device and frees the message-signaled target, and
//! the later `ram_accounted_identity` phase asserts the identity again. It runs
//! last of the phases that use the fixture.

use std::os::seraph::startup_info;
use std::os::seraph::thread::BuilderExt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ipc::devmgr_labels::{REGISTRY_TABLE, RegistryOp};
use ipc::gate::{BadgeLayout, Table};

use crate::bootstrap::Caps;
use crate::ipc_util::gate::GateCheck;
use crate::phases::destroy_share::MEASURE_LEVEL;
use crate::phases::drivers::await_driver;
use crate::phases::progress::Progress;
use crate::phases::unmount::{TREE, assert_end_shared_the_cpu, left_at_first_end};
use crate::runner::Phase;
use crate::suspend::Suspended;

/// What a phase that needs the test-only devices or class files says when
/// they are missing.
pub(crate) const TEST_DEVICES_HINT: &str = "stage the test class files of \
     /system/config/devmgr/tests/ with the svctest recipe and boot with \
     `cargo xtask run --test-devices` (docs/testing.md § Gating)";

pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "devmgr_class_deny",
            run: class_deny_phase,
        },
        Phase {
            name: "devmgr_class_kind_deny",
            run: class_kind_deny_phase,
        },
        Phase {
            name: "devmgr_shutdown_device_deny",
            run: shutdown_device_deny_phase,
        },
        Phase {
            name: "devmgr_bind_deny",
            run: bind_deny_phase,
        },
        Phase {
            name: "devmgr_registry_gate",
            run: registry_gate_phase,
        },
        Phase {
            name: "devmgr_input_instance_ordinal",
            run: input_instance_ordinal_phase,
        },
        Phase {
            name: "devmgr_device_location",
            run: device_location_phase,
        },
        Phase {
            name: "devmgr_on_demand_bind",
            run: on_demand_bind_phase,
        },
        Phase {
            name: "devmgr_dma_confinement",
            run: dma_confinement_phase,
        },
        Phase {
            name: "devmgr_dma_gate",
            run: dma_gate_phase,
        },
        Phase {
            name: "devmgr_msi_delivery",
            run: msi_delivery_phase,
        },
        Phase {
            name: "devmgr_msi_forge",
            run: msi_forge_phase,
        },
        Phase {
            name: "devmgr_msi_churn",
            run: msi_churn_phase,
        },
        Phase {
            name: "devmgr_dma_mapping_bound",
            run: dma_mapping_bound_phase,
        },
        Phase {
            name: "devmgr_iommu_restart",
            run: iommu_restart_phase,
        },
        Phase {
            name: "devmgr_iommu_no_answer",
            run: iommu_no_answer_phase,
        },
        Phase {
            name: "devmgr_msi_release",
            run: msi_release_phase,
        },
    ]
}

/// The gate of devmgr's registry endpoint, as the badge of `send`, the seed
/// `name`, meets it in `phase`.
pub(crate) fn registry_check<'a>(
    send: u64,
    name: &str,
    phase: &'a str,
) -> GateCheck<'a, RegistryOp, BadgeLayout>
{
    assert!(send != 0, "{phase}: no {name} cap seeded");
    GateCheck {
        table: &REGISTRY_TABLE,
        send,
        server: "devmgr",
        phase,
    }
}

/// The labels devmgr serves on a class SEND.
const CLASS_LABELS: [u64; 4] = [
    ipc::devmgr_labels::QUERY_DEVICE,
    ipc::devmgr_labels::WATCH_CLASS,
    ipc::devmgr_labels::DECLINE_RESTART,
    ipc::devmgr_labels::QUERY_DEVICE_LOCATION,
];

/// The class labels on `devmgr.registry` and on `devmgr.bind`, client badges,
/// are refused for the wrong kind, and `MINT_CLASS_SEND` and
/// `QUERY_DEVICE_PHASE` for the missing right. On `devmgr.phase` every label but
/// `QUERY_DEVICE_PHASE` is refused.
fn class_deny_phase(caps: &Caps)
{
    for (cap, name) in [
        (caps.devmgr_registry, "devmgr.registry"),
        (caps.devmgr_bind, "devmgr.bind"),
    ]
    {
        let check = registry_check(cap, name, "devmgr_class_deny");
        for label in CLASS_LABELS
        {
            check.refuses_wrong_kind(label);
        }
        check.refuses_missing_right(ipc::devmgr_labels::MINT_CLASS_SEND);
        check.refuses_missing_right(ipc::devmgr_labels::QUERY_DEVICE_PHASE);
    }
    let phase = registry_check(caps.devmgr_phase, "devmgr.phase", "devmgr_class_deny");
    for label in ipc::devmgr_labels::REGISTRY_LABELS
    {
        if CLASS_LABELS.contains(&label)
        {
            phase.refuses_wrong_kind(label);
        }
        else if label != ipc::devmgr_labels::QUERY_DEVICE_PHASE
        {
            phase.refuses_missing_right(label);
        }
    }
}

/// Every label of the client kind on `devmgr.class.serial`, a badge of the
/// class kind whose rights (the serial class's write and read) are driver
/// rights, is refused for the wrong kind: no registry right rides a class
/// badge.
fn class_kind_deny_phase(caps: &Caps)
{
    let check = registry_check(
        caps.serial_class,
        "devmgr.class.serial",
        "devmgr_class_kind_deny",
    );
    for label in ipc::devmgr_labels::REGISTRY_LABELS
    {
        if !CLASS_LABELS.contains(&label)
        {
            check.refuses_wrong_kind(label);
        }
    }
}

/// `QUERY_SHUTDOWN_DEVICE` on `devmgr.registry` is refused for the missing
/// `SHUTDOWN_DEVICE_AUTHORITY`.
fn shutdown_device_deny_phase(caps: &Caps)
{
    registry_check(
        caps.devmgr_registry,
        "devmgr.registry",
        "devmgr_shutdown_device_deny",
    )
    .refuses_missing_right(ipc::devmgr_labels::QUERY_SHUTDOWN_DEVICE);
}

/// devmgr refuses the requests of a shape its table does not admit, on a
/// badge that may send the label, and deletes the caps they carry. No request
/// here is one devmgr acts on.
fn registry_gate_phase(caps: &Caps)
{
    use ipc::devmgr_labels as dl;
    const PHASE: &str = "devmgr_registry_gate";

    let bind = registry_check(caps.devmgr_bind, "devmgr.bind", PHASE);
    bind.refuses_unknown_label();
    for label in dl::DRIVER_LABELS
    {
        bind.refuses_other_label(label);
    }
    for label in [
        dl::QUERY_ACPI_TABLE,
        dl::QUERY_HOST_BRIDGE,
        dl::BIND_DRIVERS,
    ]
    {
        bind.refuses_too_few_words(label);
        bind.refuses_extra_words(label);
        bind.refuses_extra_caps(label);
    }
    bind.refuses_too_few_caps(dl::BIND_DRIVERS);

    let class = registry_check(caps.serial_class, "devmgr.class.serial", PHASE);
    for label in CLASS_LABELS
    {
        class.refuses_extra_words(label);
    }
    for label in [
        dl::QUERY_DEVICE,
        dl::DECLINE_RESTART,
        dl::QUERY_DEVICE_LOCATION,
    ]
    {
        class.refuses_too_few_words(label);
    }
}

/// `QUERY_DEVICE` on the `input` class SEND selecting `ordinal`, asked again
/// while devmgr is `BUSY`.
fn query_input(input_class: u64, ordinal: u64) -> ipc::IpcMessage
{
    let req = ipc::IpcMessage::builder(ipc::devmgr_labels::QUERY_DEVICE)
        .word(0, ordinal)
        .build();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    unsafe { ipc::devmgr_busy::call(input_class, &req, ipc_buf, None) }
        .unwrap_or_else(|_| panic!("input QUERY_DEVICE ordinal {ordinal} ipc_call failed"))
}

/// `reply` is a `SUCCESS` carrying one cap, which is released.
fn assert_granted(reply: &ipc::IpcMessage, what: &str)
{
    assert_eq!(reply.label, ipc::devmgr_errors::SUCCESS, "{what} status");
    let cap = reply.caps().first().copied().unwrap_or(0);
    assert!(cap != 0, "{what} carried no cap");
    let _ = syscall::cap_delete(cap);
}

fn input_instance_ordinal_phase(caps: &Caps)
{
    let devmgr = caps.input_class;
    assert!(
        devmgr != 0,
        "input ordinal: no devmgr.class.input cap seeded"
    );

    // Served once the settle of devmgr's drivers-directory pass ends.
    let served = await_class(devmgr, "input")
        .unwrap_or_else(|l| panic!("input ordinal: no input driver served (status {l:#x})"));
    let _ = syscall::cap_delete(served);
    assert_granted(&query_input(devmgr, 0), "input QUERY_DEVICE ordinal 0");
    for ordinal in [1, u64::MAX]
    {
        let reply = query_input(devmgr, ordinal);
        assert_eq!(
            reply.label,
            ipc::devmgr_errors::NO_DEVICE,
            "input QUERY_DEVICE ordinal {ordinal} past the one keyboard must reply NO_DEVICE"
        );
        assert!(
            reply.caps().is_empty(),
            "ordinal {ordinal} reply must carry no cap"
        );
    }
}

/// `QUERY_DEVICE_LOCATION` of the input driver, a PCI function's, at its
/// ordinal and past it, and of the serial driver, a platform device's.
fn device_location_phase(caps: &Caps)
{
    use ipc::devmgr_errors::{NO_DEVICE, NO_LOCATION};

    let input = caps.input_class;
    assert!(input != 0, "location: no devmgr.class.input cap seeded");
    let serial = caps.serial_class;
    assert!(serial != 0, "location: no devmgr.class.serial cap seeded");
    for (class, what) in [(input, "input"), (serial, "serial")]
    {
        let served = await_class(class, what)
            .unwrap_or_else(|l| panic!("location: no {what} driver served (status {l:#x})"));
        let _ = syscall::cap_delete(served);
    }
    let keyboard = locate_class(input, 0, "input")
        .unwrap_or_else(|l| panic!("location: input ordinal 0 status {l:#x}"));
    assert_eq!(
        locate_class(input, 1, "input"),
        Err(NO_DEVICE),
        "location: input ordinal 1, past the one keyboard"
    );
    assert_eq!(
        locate_class(serial, 0, "serial"),
        Err(NO_LOCATION),
        "location: the serial driver's UART is a platform device"
    );
    std::os::seraph::log!(
        "devmgr_device_location: keyboard at {:04x}:{:02x}:{:02x}.{}",
        keyboard.segment,
        keyboard.bus,
        keyboard.device,
        keyboard.function
    );
}

/// Read memmgr's current free-pool total (`QUERY_POOL_STATUS` `data[3]`).
fn free_bytes(memmgr_ep: u64, ipc_buf: *mut u64) -> u64
{
    let req = ipc::IpcMessage::builder(ipc::memmgr_labels::QUERY_POOL_STATUS).build();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(memmgr_ep, &req, ipc_buf) }
        .expect("memmgr QUERY_POOL_STATUS ipc_call failed");
    assert_eq!(
        reply.label,
        ipc::memmgr_errors::SUCCESS,
        "QUERY_POOL_STATUS status"
    );
    reply.word(3)
}

/// `BIND_DRIVERS` on `devmgr.registry` is refused for the missing
/// `BIND_AUTHORITY`.
fn bind_deny_phase(caps: &Caps)
{
    registry_check(caps.devmgr_registry, "devmgr.registry", "devmgr_bind_deny")
        .refuses_missing_right(ipc::devmgr_labels::BIND_DRIVERS);
}

/// `QUERY_DEVICE` on the class SEND `class` at `ordinal`: the driver SEND, or
/// devmgr's refusal label.
pub(crate) fn query_class(class: u64, ordinal: u64, what: &str) -> Result<u64, u64>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    match unsafe { ipc::query_device(class, ordinal, ipc_buf) }
    {
        Ok(cap) => Ok(cap),
        Err(ipc::ClassCallError::Refused(label)) => Err(label),
        Err(e) => panic!("{what} QUERY_DEVICE ordinal {ordinal} failed: {e:?}"),
    }
}

/// `QUERY_DEVICE_LOCATION` on the class SEND `class` at `ordinal`: where the
/// driver's device sits, or devmgr's refusal label.
fn locate_class(
    class: u64,
    ordinal: u64,
    what: &str,
) -> Result<ipc::devmgr_labels::PciLocation, u64>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    match unsafe { ipc::query_device_location(class, ordinal, ipc_buf) }
    {
        Ok(at) => Ok(at),
        Err(ipc::ClassCallError::Refused(label)) => Err(label),
        Err(e) => panic!("{what} QUERY_DEVICE_LOCATION ordinal {ordinal} failed: {e:?}"),
    }
}

/// The first live driver of the class SEND `class`, waited for while devmgr
/// serves none ([`await_driver`]): the driver SEND, or devmgr's refusal label.
pub(crate) fn await_class(class: u64, what: &str) -> Result<u64, u64>
{
    match await_driver(class)
    {
        Ok(cap) => Ok(cap),
        Err(ipc::ClassCallError::Refused(label)) => Err(label),
        Err(e) => panic!("{what} QUERY_DEVICE failed: {e:?}"),
    }
}

/// How long a wait for devmgr's restart of a driver goes on with nothing logged:
/// past the longest pause between devmgr's retries (32 s, `retry_delay_ms` in
/// services/devmgr/firmware/src/restart.rs), its whole schedule (63 s) and a
/// settle bound. A test wait bound.
pub(super) const RETRY_STALL: Duration = Duration::from_secs(90);

/// Wait until devmgr serves a driver at the ordinal `next` of the class SEND
/// `class`, the restart of a `what` driver that died: the driver SEND. A query
/// there waits for the dead driver's withdrawal and for a restart that is
/// posted, and names the driver once the restart has settled. It answers
/// `NO_DEVICE` when the withdrawal outlasts devmgr's `WITHDRAWAL_WAIT`, and
/// between two retries of a restart whose read or create was refused
/// (services/devmgr/docs/responsibilities.md § When a driver restarts), so that
/// is asked again until the wait is over ([`Progress`]).
pub(super) fn await_restarted(class: u64, next: u64, what: &str) -> u64
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    Progress::start()
        .stalled_after(RETRY_STALL)
        .until(Duration::from_millis(10), |_| {
            // SAFETY: ipc_buf is this thread's registered IPC buffer page.
            match unsafe { ipc::query_device(class, next, ipc_buf) }
            {
                Ok(served) => Some(served),
                Err(ipc::ClassCallError::Refused(ipc::devmgr_errors::NO_DEVICE)) => None,
                Err(e) => panic!("{what}: querying the restarted driver's ordinal {next} ({e:?})"),
            }
        })
        .unwrap_or_else(|why| panic!("{what}: devmgr restarted no driver at ordinal {next}: {why}"))
}

/// `WATCH_CLASS` on the class SEND `class`: the watch, or devmgr's refusal
/// label.
fn watch_class(class: u64) -> Result<ipc::ClassWatch, u64>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    match unsafe { ipc::watch_class(class, ipc_buf) }
    {
        Ok(watch) => Ok(watch),
        Err(ipc::ClassCallError::Refused(label)) => Err(label),
        Err(e) => panic!("devmgr_on_demand_bind: WATCH_CLASS failed: {e:?}"),
    }
}

/// How long [`assert_signalled`] waits, in milliseconds. A test wait bound for
/// one step: devmgr posts the signal before it lets the call return that the
/// phase made last.
const SIGNAL_WAIT_MS: u64 = 5_000;

/// Wait at most [`SIGNAL_WAIT_MS`] for devmgr to signal the class watch
/// `note`; asserts it signals `WATCH_CLASS_CHANGED`, the signal of `what`.
fn assert_signalled(note: u64, what: &str)
{
    let bits = syscall::notification_wait_timeout(note, SIGNAL_WAIT_MS)
        .unwrap_or_else(|e| panic!("devmgr_on_demand_bind: watch wait failed: {e}"));
    assert!(
        bits & ipc::devmgr_labels::WATCH_CLASS_CHANGED != 0,
        "devmgr_on_demand_bind: no watch signal within {SIGNAL_WAIT_MS} ms when {what}"
    );
}

/// A class SEND's holder has at most `MAX_HOLDER_WATCHES` watches of the
/// class: with `held` live watches on the class SEND `class`, take the rest of
/// the share, find the next registration refused with `WATCHERS_FULL`, and
/// find one admitted once a watcher has deleted its copy, which devmgr's
/// sweep finds gone. `other`, a SEND on the same class seeded apart, is
/// another holder's: it is admitted a watch while the share is full. Deletes
/// every watch it registered.
fn assert_watch_share(class: u64, held: usize, other: Option<u64>)
{
    use ipc::devmgr_labels::MAX_HOLDER_WATCHES;

    let mut notes = Vec::new();
    for _ in held..MAX_HOLDER_WATCHES
    {
        let watch = watch_class(class)
            .unwrap_or_else(|l| panic!("devmgr_on_demand_bind: watch below the share: {l:#x}"));
        notes.push(watch.note);
    }
    assert_eq!(
        watch_class(class).map(|w| w.note),
        Err(ipc::devmgr_errors::WATCHERS_FULL),
        "devmgr_on_demand_bind: a watch past MAX_HOLDER_WATCHES must be refused"
    );
    if let Some(other) = other
    {
        let watch = watch_class(other).unwrap_or_else(|l| {
            panic!("devmgr_on_demand_bind: a full share refused another holder's watch: {l:#x}")
        });
        let _ = syscall::cap_delete(watch.note);
    }
    if let Some(note) = notes.pop()
    {
        let _ = syscall::cap_delete(note);
    }
    let again = watch_class(class).unwrap_or_else(|l| {
        panic!("devmgr_on_demand_bind: a gone watch was not dropped for a new one: {l:#x}")
    });
    notes.push(again.note);
    for note in notes
    {
        let _ = syscall::cap_delete(note);
    }
}

/// Call a fault fixture with `label` and no data.
fn call_fixture(cap: u64, label: u64) -> Result<ipc::IpcMessage, i64>
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    unsafe { ipc::ipc_call(cap, &ipc::IpcMessage::new(label), ipc_buf) }
}

/// The test-only driver `server` refuses, on `send`, each request its `table`
/// does not admit: a label it does not serve, a fault delivered to it, and a data
/// word or a capability on any of `labels`, every one it serves, none of which
/// takes one. devmgr's SENDs carry `GRANT`.
fn assert_fixture_gate<Op: Copy>(
    send: u64,
    server: &str,
    table: &'static Table<Op, BadgeLayout>,
    labels: &[u64],
    phase: &str,
)
{
    let check = GateCheck {
        table,
        send,
        server,
        phase,
    };
    check.refuses_unknown_label();
    check.refuses_fault();
    for &label in labels
    {
        check.refuses_extra_words(label);
        check.refuses_extra_caps(label);
    }
}

/// The absolute path of the directory the on-demand bind walks and names to
/// devmgr.
const TEST_DRIVERS_PATH: &str = "/system/tests/drivers";

/// A cap on [`TEST_DRIVERS_PATH`], for a bind of its drivers.
fn test_drivers_dir() -> u64
{
    let rights = u64::from(
        namespace_protocol::rights::LOOKUP
            | namespace_protocol::rights::READ
            | namespace_protocol::rights::READDIR,
    );
    let root = std::os::seraph::root_dir_cap();
    assert!(root != 0, "devmgr_on_demand_bind: no root directory cap");
    std::os::seraph::namespace_lookup_dir(root, TEST_DRIVERS_PATH, rights)
        .unwrap_or_else(|e| panic!("devmgr_on_demand_bind: walk {TEST_DRIVERS_PATH} failed: {e}"))
}

/// Send `BIND_DRIVERS` on `devmgr.bind` with `dir`, which the call moves,
/// under the path [`TEST_DRIVERS_PATH`]; asserts devmgr accepts it.
fn bind_test_drivers(devmgr_bind: u64, dir: u64)
{
    let builder = ipc::IpcMessage::builder(ipc::devmgr_labels::BIND_DRIVERS).cap(dir);
    let Some(builder) = ipc::with_name_block(
        builder,
        ipc::devmgr_labels::DRIVERS_DIR_PATH_WORD,
        TEST_DRIVERS_PATH.as_bytes(),
        ipc::devmgr_labels::DRIVERS_DIR_PATH_MAX,
    )
    else
    {
        let _ = syscall::cap_delete(dir);
        panic!("devmgr_on_demand_bind: path not sendable");
    };
    let msg = builder.build();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let Ok(reply) = (unsafe { ipc::ipc_call(devmgr_bind, &msg, ipc_buf) })
    else
    {
        // The call failed before the kernel moved the cap.
        let _ = syscall::cap_delete(dir);
        panic!("devmgr_on_demand_bind: BIND_DRIVERS ipc_call failed");
    };
    assert_eq!(
        reply.label,
        ipc::devmgr_errors::SUCCESS,
        "devmgr_on_demand_bind: BIND_DRIVERS status"
    );
}

/// The bind served the `test-fault` class SEND `fault` a second fixture at
/// ordinal 1, whose request gate refuses what its table does not admit, and
/// none after it. Returns the SEND on it.
fn second_fixture(fault: u64) -> u64
{
    // The function devmgr binds after the one whose fixture exits before its
    // next bootstrap request: served only when devmgr's wait for that request
    // saw the death and the bind went on.
    let second = query_class(fault, 1, "test-fault").unwrap_or_else(|l| {
        panic!(
            "devmgr_on_demand_bind: test-fault ordinal 1 status {l:#x}; a bind stopped at the \
             fixture that died before its bootstrap request leaves it unbound"
        )
    });
    assert_eq!(
        query_class(fault, 2, "test-fault"),
        Err(ipc::devmgr_errors::NO_DEVICE),
        "devmgr_on_demand_bind: only the two serving fixtures may be served"
    );
    assert_fixture_gate(
        second,
        "the test-fault fixture",
        &ipc::test_fault_labels::TABLE,
        &ipc::test_fault_labels::LABELS,
        "devmgr_on_demand_bind",
    );
    second
}

/// devmgr binds a directory's drivers on demand, in a settle batch of its
/// own while the registry serves; the settle ends at its bound and destroys
/// a driver that never reports ready; a driver that fails its bootstrap is
/// destroyed; a driver that dies before a bootstrap request is abandoned and
/// the bind goes on to the next function; a served driver's death withdraws
/// its endpoint (a call queued on it returns) and leaves a tombstone at its
/// ordinal while the later ordinal keeps its driver; a fault of a served
/// driver's worker thread withdraws it the same way; a second bind over the
/// same directory binds nothing. A `WATCH_CLASS` watch on the class is
/// signalled when the bind serves the fixtures and when the dead one is
/// withdrawn, and a holder of a class SEND has at most `MAX_HOLDER_WATCHES`
/// watches of its class, a gone one dropped for a new one, which leave places
/// to another holder. A bind whose walk to the driver's file fails with an
/// error a later walk can outlive walks to it again.
fn on_demand_bind_phase(caps: &Caps)
{
    use ipc::devmgr_errors::{NO_DEVICE, SUCCESS};
    use ipc::test_fault_labels::{FAULT_EXIT, FAULT_PING};

    let devmgr = caps.devmgr_bind;
    assert!(
        devmgr != 0,
        "devmgr_on_demand_bind: no devmgr.bind cap seeded"
    );
    let fault = caps.test_fault_class;
    assert!(
        fault != 0,
        "devmgr_on_demand_bind: no devmgr.class.test-fault cap seeded: {TEST_DEVICES_HINT}"
    );
    // Registered before the free pool is read, so the Notification devmgr
    // creates for it is not counted against the fixtures' holds.
    let watch = watch_class(fault)
        .unwrap_or_else(|l| panic!("devmgr_on_demand_bind: WATCH_CLASS status {l:#x}"));
    assert_eq!(
        watch.ordinals, 0,
        "devmgr_on_demand_bind: the test-fault class served an ordinal before the bind"
    );
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let memmgr = startup_info().memmgr_endpoint;
    let free_before = free_bytes(memmgr, ipc_buf);

    let start = Instant::now();
    bind_test_drivers(devmgr, test_drivers_dir());

    // devmgr's registry workers serve a class already settled while the
    // bind's batch settles, which the never-ready fixture holds until the
    // bound: the input query returns before the bound has elapsed since the
    // request. A registry that served nothing during a settle would answer
    // it only after the bound.
    let bound = Duration::from_millis(ipc::devmgr_labels::SETTLE_TIMEOUT_MS);
    assert_granted(
        &query_input(caps.input_class, 0),
        "input QUERY_DEVICE during the on-demand settle",
    );
    let served_during = start.elapsed();
    assert!(
        served_during < bound,
        "devmgr_on_demand_bind: the input query returned after {served_during:?}, not before \
         the bind's settle bound {bound:?}: the registry served nothing while it settled"
    );

    // A query whose answer would name no driver waits until the bind's pass
    // and its settle end, so this one returns at the bound with the first
    // fixture, or at once with `NO_DEVICE` on a launch without the
    // `pci-testdev` functions, whose bind starts nothing. Asked before the
    // watch is waited on, which no bind that serves nothing signals, so that
    // launch fails here, naming the flag.
    let first = match query_class(fault, 0, "test-fault")
    {
        Ok(cap) => cap,
        Err(NO_DEVICE) => panic!(
            "devmgr_on_demand_bind: no test-fault fixture bound; the pci-testdev functions \
             are missing: {TEST_DEVICES_HINT}"
        ),
        Err(label) => panic!("devmgr_on_demand_bind: test-fault ordinal 0 status {label:#x}"),
    };
    let settle = start.elapsed();
    // devmgr signals the watch when it serves the fixtures, at the end of the
    // settle the query above waited for.
    assert_signalled(watch.note, "the bind served the test-fault fixtures");
    assert!(
        settle >= bound,
        "devmgr_on_demand_bind: the settle ended after {settle:?}, before its bound {bound:?}, \
         with a fixture that never reports ready"
    );
    assert_logged(
        caps.logd_query,
        DIED_IN_BOOTSTRAP,
        "devmgr logged no driver death during its bootstrap: the fixture that exits before its \
         next bootstrap request was not bound, or its death was not seen",
    );
    // devmgr took that call's wake and found nothing to receive, and the settle
    // still ended: a receive that waited there would have held the queries
    // above for good, with no further call of the batch to end it.
    assert_logged(
        caps.logd_query,
        ipc::test_fault_labels::CALL_LAPSED,
        "the fixture that never reports ready left the settle no wake whose call had expired",
    );
    let second = second_fixture(fault);
    assert_fixture_locations(fault);
    // Take the bits of the second fixture's serving, which the query above
    // waited for, so the next wait sees the withdrawal's.
    let _ = syscall::notification_try_wait(watch.note);

    // The fixture at ordinal 0 replies, then dies without receiving again, so
    // the PING sent after the reply is queued on its endpoint until devmgr
    // withdraws it.
    let exit = call_fixture(first, FAULT_EXIT).expect("FAULT_EXIT call failed");
    assert_eq!(exit.label, SUCCESS, "FAULT_EXIT reply");
    assert!(
        call_fixture(first, FAULT_PING).is_err(),
        "a call queued on a dead served driver's endpoint must return an error"
    );
    // The withdrawal signals the watch in the hold that leaves the
    // tombstone, before the revocation that returned the queued call.
    assert_signalled(watch.note, "the dead fixture was withdrawn");
    assert_ordinal_withdrawn(fault, 0);

    // The ordinal after the tombstone keeps its live fixture.
    let again = query_class(fault, 1, "test-fault").unwrap_or_else(|l| {
        panic!("devmgr_on_demand_bind: test-fault ordinal 1 after the withdrawal status {l:#x}")
    });
    let ping = call_fixture(again, FAULT_PING).expect("FAULT_PING on ordinal 1 failed");
    assert_eq!(ping.label, SUCCESS, "FAULT_PING reply");

    assert_worker_fault_withdraws(fault, again, watch.note);
    for cap in [first, second, again]
    {
        let _ = syscall::cap_delete(cap);
    }

    assert_holds_returned(memmgr, free_before);
    let rebind = assert_rebind_binds_nothing(devmgr, fault, bound);
    assert_entry_walk_retried(devmgr, fault);
    assert_watch_share(fault, 1, None);
    let _ = syscall::cap_delete(watch.note);
    assert!(
        caps.serial_class != 0 && caps.serial_deny_class != 0,
        "devmgr_on_demand_bind: no devmgr.class.serial or devmgr.class.serial-deny cap seeded"
    );
    assert_watch_share(caps.serial_class, 0, Some(caps.serial_deny_class));

    std::os::seraph::log!(
        "devmgr_on_demand_bind: settled at its bound after {settle:?}, rebind settled after \
         {rebind:?}"
    );
}

/// The line devmgr logs when a driver dies before a bootstrap request it
/// waits for (`serve_list_round` in `services/devmgr/src/spawn.rs`).
const DIED_IN_BOOTSTRAP: &str = "driver died in bootstrap";

/// A line that holds `text` is in logd's history, read through `query`
/// (`logd.query`); `missing` says what its absence means. Polled until
/// [`Progress`] ends the wait, since a line reaches logd's history after its
/// writer sends it.
fn assert_logged(query: u64, text: &str, missing: &str)
{
    assert!(
        query != 0,
        "devmgr_on_demand_bind: no logd.query cap seeded"
    );
    Progress::new(query)
        .until(Duration::from_millis(10), |progress| {
            let mut logged = false;
            progress.read(|entry| {
                logged |= entry
                    .bytes
                    .windows(text.len())
                    .any(|w| w == text.as_bytes());
            });
            logged.then_some(())
        })
        .unwrap_or_else(|why| {
            panic!("devmgr_on_demand_bind: no line \"{text}\": {missing}: {why}")
        });
}
/// The `test-fault` class's (`fault`) `ordinal`, whose fixture died, replies
/// `WITHDRAWN` to `QUERY_DEVICE` and to `QUERY_DEVICE_LOCATION`.
fn assert_ordinal_withdrawn(fault: u64, ordinal: u64)
{
    use ipc::devmgr_errors::WITHDRAWN;
    assert_eq!(
        query_class(fault, ordinal, "test-fault"),
        Err(WITHDRAWN),
        "the dead fixture's ordinal must reply WITHDRAWN"
    );
    assert_eq!(
        locate_class(fault, ordinal, "test-fault"),
        Err(WITHDRAWN),
        "the dead fixture's ordinal must reply WITHDRAWN to QUERY_DEVICE_LOCATION"
    );
}

/// Where the launch puts the `pci-testdev` functions the `test-fault`
/// fixture serves, those with no BAR 2 (`TEST_FAULT_DEVICES` in
/// xtask/src/qemu.rs): slots 0x15 and 0x16 of segment 0's root bus, in the
/// order devmgr serves them.
const SERVING_FIXTURE_SLOTS: [u8; 2] = [0x15, 0x16];

/// The `test-fault` class's two served fixtures are located at the
/// functions they were bound to (`QUERY_DEVICE_LOCATION`), and past them
/// `NO_DEVICE`.
fn assert_fixture_locations(fault: u64)
{
    for (ordinal, device) in (0u64..).zip(SERVING_FIXTURE_SLOTS)
    {
        let expected = ipc::devmgr_labels::PciLocation {
            segment: 0,
            bus: 0,
            device,
            function: 0,
        };
        assert_eq!(
            locate_class(fault, ordinal, "test-fault"),
            Ok(expected),
            "devmgr_on_demand_bind: test-fault ordinal {ordinal} location"
        );
    }
    assert_eq!(
        locate_class(fault, 2, "test-fault"),
        Err(ipc::devmgr_errors::NO_DEVICE),
        "devmgr_on_demand_bind: test-fault ordinal 2 location past the two served"
    );
}

/// A fault of a thread other than the main thread of the served fixture at
/// ordinal 1 of the `test-fault` class (`fault`), reached through `fixture`,
/// withdraws it: the fixture replies to `FAULT_WORKER`, then receives nothing
/// more, and a thread of its own faults while its main thread lives on.
/// procmgr tears the fixture down, which posts no death for the main
/// thread, so only the observer devmgr had procmgr bind on its address space
/// sees it: the `FAULT_PING` queued meanwhile returns once devmgr withdraws
/// the fixture, the class watch (`note`) is signalled, and the ordinal then
/// replies `WITHDRAWN`.
fn assert_worker_fault_withdraws(fault: u64, fixture: u64, note: u64)
{
    use ipc::devmgr_errors::{SUCCESS, WITHDRAWN};
    use ipc::test_fault_labels::{FAULT_PING, FAULT_WORKER};

    let _ = syscall::notification_try_wait(note);
    let worker = call_fixture(fixture, FAULT_WORKER).expect("FAULT_WORKER call failed");
    assert_eq!(worker.label, SUCCESS, "FAULT_WORKER reply");
    assert!(
        call_fixture(fixture, FAULT_PING).is_err(),
        "a call queued on a served driver whose worker thread faulted must return an error"
    );
    assert_signalled(
        note,
        "the fixture whose worker thread faulted was withdrawn",
    );
    assert_eq!(
        query_class(fault, 1, "test-fault"),
        Err(WITHDRAWN),
        "the ordinal of the fixture whose worker thread faulted must reply WITHDRAWN"
    );
}

/// With every fixture gone, memmgr's free pool returns to `free_before`, its
/// level before the bind, only if devmgr destroyed the never-ready fixture
/// and the one that refused its bootstrap, each of which holds `HOLD_BYTES`
/// until it is destroyed; of the two serving fixtures, one exited and one was
/// torn down after its worker thread's fault.
/// Half of one hold absorbs the pool's incidental movement (the fixture
/// ELF's file-cache warming included), so either fixture left alive fails
/// it.
fn assert_holds_returned(memmgr: u64, free_before: u64)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let margin = (ipc::test_fault_labels::HOLD_BYTES / 2) as u64;
    let mut free_after = 0;
    let returned = Progress::start().until_none(Duration::from_millis(10), || {
        free_after = free_bytes(memmgr, ipc_buf);
        free_before.saturating_sub(free_after.saturating_add(margin))
    });
    if let Err(why) = returned
    {
        panic!(
            "devmgr_on_demand_bind: the never-ready or the refusing fixture's pages did not \
             return (free_before={free_before} free_after={free_after}); it was not destroyed: \
             {why}"
        );
    }
}

/// A pass binds a record at most once for the function that holds it: with no
/// function arrived since, a second bind over the same directory starts
/// nothing, so its settle ends well within `bound` and no
/// fixture joins the `test-fault` class (`fault`). Returns how long the
/// second bind took to settle.
fn assert_rebind_binds_nothing(devmgr_bind: u64, fault: u64, bound: Duration) -> Duration
{
    let start = Instant::now();
    bind_test_drivers(devmgr_bind, test_drivers_dir());
    assert_eq!(
        query_class(fault, 2, "test-fault"),
        Err(ipc::devmgr_errors::NO_DEVICE),
        "devmgr_on_demand_bind: a second bind must bind no device again"
    );
    let rebind = start.elapsed();
    assert!(
        rebind < bound,
        "devmgr_on_demand_bind: the second bind's settle took {rebind:?}, not less than its \
         bound {bound:?}, with no driver to start"
    );
    rebind
}

/// Serve `endpoint` as the directory `dir` until `devmgr` has walked again to
/// an entry the server refused it: every request is passed to `dir` and its
/// answer returned, but the first `NS_LOOKUP` of an entry other than the
/// directory's index, which is refused `IoError`, an error a later walk can
/// outlive.
fn serve_flaky_dir(endpoint: u64, dir: u64)
{
    // A test wait bound, past the delay of devmgr's first retry (1 s,
    // `CREATE_RETRY_FIRST_MS`): it limits only how long the server waits for
    // the next request before the phase fails.
    const REQUEST_WAIT_MS: u64 = 30_000;

    let ipc_buf = std::os::seraph::current_ipc_buf();
    let mut refused: Option<Vec<u8>> = None;
    loop
    {
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        let request = unsafe { ipc::ipc_recv_timeout(endpoint, ipc_buf, REQUEST_WAIT_MS) }
            .unwrap_or_else(|e| {
                panic!(
                    "devmgr_on_demand_bind: devmgr did not walk again to the entry refused it, \
                     refused={refused:?} ({e})"
                )
            });
        let lookup = request.label & 0xFFFF == ipc::ns_labels::NS_LOOKUP;
        // The path follows the rights word; its length is in the label.
        let len = usize::try_from((request.label >> 16) & 0xFFFF).unwrap_or(usize::MAX);
        let path = request
            .data_bytes()
            .get(8..)
            .and_then(|bytes| bytes.get(..len))
            .unwrap_or(&[]);
        let refuse = lookup && refused.is_none() && path != b"index";
        let again = lookup && refused.as_deref() == Some(path);
        let answer = if refuse
        {
            refused = Some(path.to_vec());
            ipc::IpcMessage::new(namespace_protocol::NsError::IoError.as_label())
        }
        else
        {
            // SAFETY: as above.
            unsafe { ipc::ipc_call(dir, &request, ipc_buf) }
                .unwrap_or_else(|e| panic!("devmgr_on_demand_bind: the directory's call ({e})"))
        };
        // SAFETY: as above.
        unsafe { ipc::ipc_reply(&answer, ipc_buf) }
            .unwrap_or_else(|e| panic!("devmgr_on_demand_bind: the directory's reply ({e})"));
        if again
        {
            return;
        }
    }
}

/// A walk to a driver's file that fails with an error a later one can outlive
/// is made again, so a slow file server costs no device its driver: a bind
/// over the drivers directory served by [`serve_flaky_dir`], whose first walk
/// to the fixture's file is refused, walks to it a second time. The records
/// the fixture matches are bound, so the bind starts nothing, and no fixture
/// joins the `test-fault` class (`fault`).
fn assert_entry_walk_retried(devmgr_bind: u64, fault: u64)
{
    let endpoint = std::os::seraph::create_endpoint()
        .unwrap_or_else(|| panic!("devmgr_on_demand_bind: endpoint creation failed"));
    let flaky = syscall::cap_derive(endpoint, syscall::RIGHTS_EP_SEND)
        .unwrap_or_else(|e| panic!("devmgr_on_demand_bind: deriving the directory's SEND ({e})"));
    let dir = test_drivers_dir();
    let server = std::thread::spawn(move || serve_flaky_dir(endpoint, dir));
    bind_test_drivers(devmgr_bind, flaky);
    server
        .join()
        .unwrap_or_else(|_| panic!("devmgr_on_demand_bind: the flaky directory's server failed"));
    for cap in [dir, endpoint]
    {
        let _ = syscall::cap_delete(cap);
    }
    assert_eq!(
        query_class(fault, 2, "test-fault"),
        Err(ipc::devmgr_errors::NO_DEVICE),
        "devmgr_on_demand_bind: a retried read must bind no device again"
    );
}

/// The `test-dma` fixture's reply to `label` with no data, the fixture asked
/// of the `test-dma` class (`devmgr.class.test-dma`) at ordinal 0; `phase`
/// names the caller in a failure.
fn call_test_dma(caps: &Caps, label: u64, phase: &str) -> ipc::IpcMessage
{
    let fixture = served_test_dma(caps, phase);
    let reply = call_fixture(fixture, label)
        .unwrap_or_else(|e| panic!("{phase}: test-dma call {label:#x} failed: {e}"));
    let _ = syscall::cap_delete(fixture);
    reply
}

/// The SEND on the `test-dma` fixture devmgr serves, for `phase` to delete.
fn served_test_dma(caps: &Caps, phase: &str) -> u64
{
    let class = caps.test_dma_class;
    assert!(
        class != 0,
        "{phase}: no devmgr.class.test-dma cap seeded: {TEST_DEVICES_HINT}"
    );
    // Served once the settle of devmgr's drivers-directory pass ends, as the
    // input driver is.
    match await_class(class, "test-dma")
    {
        Ok(cap) => cap,
        Err(ipc::devmgr_errors::NO_DEVICE) => panic!(
            "{phase}: no test-dma fixture bound; the edu device is missing: \
             {TEST_DEVICES_HINT}"
        ),
        Err(status) => panic!("{phase}: test-dma QUERY_DEVICE status {status:#x}"),
    }
}

/// A copy through a mapped page arrives; behind an IOMMU, a copy to the
/// page's device address after its unmap does not, and devmgr takes a fault
/// for it.
fn dma_confinement_phase(caps: &Caps)
{
    let probe = assert_dma_probe(caps, "devmgr_dma");
    let (outcome, iova, faults) = (probe.outcome, probe.iova, probe.faults);
    if !probe.confined
    {
        std::os::seraph::log!(
            "devmgr_dma_confinement: unconfined, outcome={outcome} iova={iova:#x}"
        );
        return;
    }
    std::os::seraph::log!(
        "devmgr_dma_confinement: copy after its unmap faulted, iova={iova:#x} faults={faults}"
    );
}

/// What `DMA_PROBE` found, asserted by [`assert_dma_probe`].
struct DmaProbe
{
    outcome: u64,
    iova: u64,
    faults: u64,
    confined: bool,
}

/// The fault count of the last [`assert_dma_probe`] of a confined device; 0
/// before the first.
static PROBED_FAULTS: AtomicU64 = AtomicU64::new(0);

/// Run `DMA_PROBE` on the fixture and assert what the DMA confinement phase
/// does: a copy through a mapped page arrives; for a device an IOMMU confines,
/// a copy to the page's device address after its unmap does not reach the
/// page, and devmgr took a fault for the device at that address, counted above
/// the count before the copy, which is no lower than the last probe's; for one
/// it does not, devmgr counted no fault. `phase` names the caller in a failure.
fn assert_dma_probe(caps: &Caps, phase: &str) -> DmaProbe
{
    use ipc::test_dma_labels::{DMA_PROBE, PROBE_PASSED, PROBE_SKIPPED};

    let probe = call_test_dma(caps, DMA_PROBE, phase);
    assert_eq!(probe.label, ipc::devmgr_errors::SUCCESS, "DMA_PROBE setup");
    let (outcome, landed, iova) = (probe.word(0), probe.word(1) != 0, probe.word(2));
    let confined = probe.word(3) == ipc::devmgr_dma_labels::DMA_CONFINED;
    let (faults, last_fault, before) = (probe.word(4), probe.word(5), probe.word(6));
    let found = DmaProbe {
        outcome,
        iova,
        faults,
        confined,
    };

    if !confined
    {
        assert!(
            outcome == PROBE_PASSED || outcome == PROBE_SKIPPED,
            "{phase}: a mapped copy did not arrive (outcome {outcome})"
        );
        assert_eq!(
            faults, 0,
            "{phase}: devmgr counted faults for an unconfined device"
        );
        return found;
    }
    assert_eq!(
        outcome, PROBE_PASSED,
        "{phase}: a copy through a mapped IOVA did not arrive"
    );
    assert!(
        !landed,
        "{phase}: a copy to IOVA {iova:#x} after its unmap reached the page"
    );
    let probed = PROBED_FAULTS.swap(faults, Ordering::Relaxed);
    assert!(
        before >= probed,
        "{phase}: {before} faults counted before the unmapped copy, fewer than the {probed} after \
         the last probe's"
    );
    assert!(
        faults > before,
        "{phase}: no IOMMU fault taken for the device after the unmapped copy ({faults} faults, \
         {before} before it)"
    );
    assert_eq!(
        last_fault,
        iova & !0xfff,
        "{phase}: the latest fault names another IOVA"
    );
    found
}

/// A copy of the `test-dma` fixture's SEND on devmgr's DMA endpoint, for
/// `phase` to delete.
fn dma_send(caps: &Caps, phase: &str) -> u64
{
    let reply = call_test_dma(caps, ipc::test_dma_labels::DMA_SEND_COPY, phase);
    assert_eq!(
        reply.label,
        ipc::devmgr_errors::SUCCESS,
        "{phase}: DMA_SEND_COPY status"
    );
    let send = reply.caps().first().copied().unwrap_or(0);
    assert_ne!(send, 0, "{phase}: DMA_SEND_COPY carried no cap");
    send
}

/// The `test-dma` fixture refuses each request on its service endpoint its table
/// does not admit, and devmgr each request on its DMA endpoint its table does
/// not, sent through a copy of the fixture's own SEND.
fn dma_gate_phase(caps: &Caps)
{
    use ipc::devmgr_dma_labels::{DMA_MAP, DMA_UNMAP, LABELS, TABLE};
    const PHASE: &str = "devmgr_dma_gate";

    let fixture = served_test_dma(caps, PHASE);
    assert_fixture_gate(
        fixture,
        "the test-dma fixture",
        &ipc::test_dma_labels::TABLE,
        &ipc::test_dma_labels::LABELS,
        PHASE,
    );
    let _ = syscall::cap_delete(fixture);
    let send = dma_send(caps, PHASE);
    let check = GateCheck {
        table: &TABLE,
        send,
        server: "devmgr's DMA endpoint",
        phase: PHASE,
    };
    check.refuses_unknown_label();
    for label in LABELS
    {
        check.refuses_extra_words(label);
        check.refuses_extra_caps(label);
    }
    check.refuses_too_few_words(DMA_MAP);
    check.refuses_too_few_words(DMA_UNMAP);
    check.refuses_too_few_caps(DMA_MAP);
    let _ = syscall::cap_delete(send);
}

/// The most mappings devmgr holds for one device
/// (`MAX_MAPPINGS_PER_DEVICE` in `services/devmgr/firmware/src/dma.rs`).
const DEVICE_MAPPINGS_MAX: usize = 1088;

/// See the module documentation.
fn dma_mapping_bound_phase(caps: &Caps)
{
    use ipc::devmgr_dma_errors::TOO_MANY_MAPPINGS;
    use ipc::devmgr_dma_labels::ACCESS_DEVICE_READ;
    const PHASE: &str = "devmgr_dma_mapping_bound";

    let ipc_buf = std::os::seraph::current_ipc_buf();
    let send = dma_send(caps, PHASE);
    // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
    let state = unsafe { ipc::dma_faults(send, ipc_buf) }
        .unwrap_or_else(|e| panic!("{PHASE}: DMA_FAULTS failed ({e:?})"));
    if !state.confined
    {
        let _ = syscall::cap_delete(send);
        std::os::seraph::log!("phase={PHASE} skipped: no IOMMU confines the edu device");
        return;
    }
    let (page, region) = super::memmgr::try_request_contiguous(1)
        .unwrap_or_else(|label| panic!("{PHASE}: REQUEST_MEMORY_CAPS status {label:#x}"));
    let map = || {
        let lent = syscall::cap_derive(page, syscall::RIGHTS_MEM_MAP)
            .unwrap_or_else(|e| panic!("{PHASE}: deriving the page to map failed ({e})"));
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        unsafe { ipc::dma_map(send, lent, ACCESS_DEVICE_READ, ipc_buf) }
    };
    let unmap = |iova: u64| {
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        unsafe { ipc::dma_unmap(send, iova, ipc_buf) }
            .unwrap_or_else(|e| panic!("{PHASE}: DMA_UNMAP of {iova:#x} failed ({e:?})"));
    };
    let mut mapped = Vec::new();
    let refusal = loop
    {
        match map()
        {
            Ok(iova) => mapped.push(iova),
            Err(e) => break e,
        }
        assert!(
            mapped.len() <= DEVICE_MAPPINGS_MAX,
            "{PHASE}: devmgr took {} mappings of one device, past its bound of \
             {DEVICE_MAPPINGS_MAX}",
            mapped.len()
        );
    };
    assert!(
        matches!(refusal, ipc::DmaError::Refused(TOO_MANY_MAPPINGS)),
        "{PHASE}: DMA_MAP beside {} mappings failed {refusal:?}, not TOO_MANY_MAPPINGS",
        mapped.len()
    );
    let held = mapped.len();
    let last = mapped
        .pop()
        .unwrap_or_else(|| panic!("{PHASE}: devmgr refused the first mapping"));
    unmap(last);
    mapped.push(map().unwrap_or_else(|e| panic!("{PHASE}: DMA_MAP after an unmap failed ({e:?})")));
    for iova in mapped
    {
        unmap(iova);
    }
    super::memmgr::release_grant(page, region);
    let _ = syscall::cap_delete(send);
    std::os::seraph::log!("{PHASE}: refused beside {held} mappings of svctest's");
}

/// The `edu` device's MSI vector, which devmgr gave its driver, delivers: the
/// fixture holds an MSI interrupt and the device's raise reaches it.
fn msi_delivery_phase(caps: &Caps)
{
    assert_msi_delivered(caps, "devmgr_msi_delivery");
}

/// Run `INTERRUPT_PROBE` on the fixture and assert that it holds the device's
/// MSI vector and that the device's raise reached it; `phase` names the
/// caller in a failure.
fn assert_msi_delivered(caps: &Caps, phase: &str)
{
    let probe = call_test_dma(caps, ipc::test_dma_labels::INTERRUPT_PROBE, phase);
    assert_eq!(
        probe.label,
        ipc::devmgr_errors::SUCCESS,
        "{phase}: INTERRUPT_PROBE status"
    );
    let (delivered, kind) = (probe.word(0) != 0, probe.word(1));
    assert_eq!(
        kind,
        driver_binding::resources::InterruptKind::Msi as u64,
        "{phase}: the fixture holds interrupt kind {kind} (0 none, 1 wired, 3 MSI-X), \
         not MSI"
    );
    assert!(
        delivered,
        "{phase}: the edu device's MSI did not reach the fixture within {} ms",
        ipc::test_dma_labels::INTERRUPT_WAIT_MS
    );
}

/// A confined device's message reaches only the targets devmgr gave it. The
/// fixture has the `edu` device's DMA engine write its own message, which is
/// delivered, then a forged one, which is not. On riscv64 the forged write
/// goes to the interrupt file page beside its target's, which the device's
/// domain does not map, so the IOMMU blocks it and devmgr counts the fault
/// for the device at that page. On `x86_64` the fixture's message must be
/// remappable, and the forged write names a remapping handle no entry holds;
/// QEMU's DMA engine writes carry no requester, so the remapping fault is
/// not attributed to the device, and the check there is non-delivery, not
/// an attributed fault. An unconfined device makes no forged write.
fn msi_forge_phase(caps: &Caps)
{
    const PHASE: &str = "devmgr_msi_forge";
    let probe = call_test_dma(caps, ipc::test_dma_labels::MSI_FORGE, PHASE);
    assert_eq!(
        probe.label,
        ipc::devmgr_errors::SUCCESS,
        "{PHASE}: MSI_FORGE status"
    );
    let made = probe.word(1) != 0;
    if probe.word(0) != ipc::devmgr_dma_labels::DMA_CONFINED
    {
        assert!(
            !made,
            "{PHASE}: the fixture forged a message for an unconfined device"
        );
        std::os::seraph::log!("{PHASE}: unconfined, no forged write");
        return;
    }
    let (own, forged_delivered) = (probe.word(2) != 0, probe.word(3) != 0);
    let (address, forged, faults, last_fault) =
        (probe.word(4), probe.word(5), probe.word(6), probe.word(7));
    let before = probe.word(8);
    if cfg!(target_arch = "x86_64")
    {
        // Bit 4 of the message address: the remappable format.
        assert!(
            address & (1 << 4) != 0,
            "{PHASE}: the confined device's message address {address:#x} is not remappable"
        );
    }
    assert!(
        made,
        "{PHASE}: the fixture made no forged write (own message {address:#x})"
    );
    assert!(
        own,
        "{PHASE}: the device's write of its own message to {address:#x} was not delivered"
    );
    assert!(
        !forged_delivered,
        "{PHASE}: the device's forged message to {forged:#x} was delivered"
    );
    if cfg!(target_arch = "riscv64")
    {
        assert!(
            faults > before,
            "{PHASE}: no IOMMU fault taken for the forged write ({faults} faults, {before} before it)"
        );
        assert_eq!(
            last_fault,
            forged & !0xfff,
            "{PHASE}: the latest fault names another page than the forged write's"
        );
    }
    std::os::seraph::log!(
        "{PHASE}: forged message not delivered, own={address:#x} forged={forged:#x} faults={faults}"
    );
}

/// The `edu` device raises its MSI in a loop while the fixture deletes the
/// `Interrupt` cap bound to it, and again while it deletes the bound
/// notification's last cap and then the binding's; after each, a spare copy
/// the fixture binds to a new notification receives the device's interrupt.
fn msi_churn_phase(caps: &Caps)
{
    use ipc::test_dma_labels::{CHURN_BOUND_CAP, CHURN_NOTIFICATION, INTERRUPT_CHURN};

    let churn = call_test_dma(caps, INTERRUPT_CHURN, "devmgr_msi_churn");
    assert_eq!(
        churn.label,
        ipc::devmgr_errors::SUCCESS,
        "devmgr_msi_churn: INTERRUPT_CHURN status"
    );
    let (passed, kind, raises) = (churn.word(0), churn.word(1), churn.word(2));
    assert_eq!(
        kind,
        driver_binding::resources::InterruptKind::Msi as u64,
        "devmgr_msi_churn: the fixture holds interrupt kind {kind}, not MSI"
    );
    assert!(
        raises > 0,
        "devmgr_msi_churn: the fixture's raise loop made no raise"
    );
    assert!(
        passed & CHURN_BOUND_CAP != 0,
        "devmgr_msi_churn: after the bound cap's delete under raises, the next binding \
         received no interrupt"
    );
    assert!(
        passed & CHURN_NOTIFICATION != 0,
        "devmgr_msi_churn: after the bound notification's and the binding's deletes under \
         raises, the next binding received no interrupt"
    );
    std::os::seraph::log!("devmgr_msi_churn: next bindings received the MSI, raises={raises}");
}

/// The line devmgr logs when it restarted the IOMMU driver
/// (`Iommu::attempt` in `services/devmgr/src/iommu.rs`): the marker, then
/// `domains={D} mappings={M} holds_released={H}`.
const IOMMU_RESTARTED: &str = "IOMMU driver restarted, ";

/// The decimal value of `text`, when `text` is `key=<value>`.
fn counted(text: &str, key: &str) -> Option<u64>
{
    text.strip_prefix(key)?.strip_prefix('=')?.parse().ok()
}

/// The counts of an [`IOMMU_RESTARTED`] line in `entry`: domains attached
/// again, mappings installed again, holds released. `None` when the entry
/// holds no such line.
fn parse_restarted(entry: &[u8]) -> Option<(u64, u64, u64)>
{
    let text = std::str::from_utf8(entry).ok()?;
    let rest = text.get(
        text.find(IOMMU_RESTARTED)?
            .checked_add(IOMMU_RESTARTED.len())?..,
    )?;
    let mut parts = rest.trim_end().split(' ');
    let domains = counted(parts.next()?, "domains")?;
    let mappings = counted(parts.next()?, "mappings")?;
    let holds = counted(parts.next()?, "holds_released")?;
    Some((domains, mappings, holds))
}

/// A `DMA_STREAM_COUNT` or `DMA_STREAM_STOP` request `label`: the reply's
/// first four words, `SUCCESS` asserted.
fn stream_words(caps: &Caps, label: u64, phase: &str) -> [u64; 4]
{
    let reply = call_test_dma(caps, label, phase);
    assert_eq!(
        reply.label,
        ipc::devmgr_errors::SUCCESS,
        "{phase}: the stream request {label:#x} status"
    );
    [reply.word(0), reply.word(1), reply.word(2), reply.word(3)]
}

/// Poll `DMA_STREAM_COUNT` until `rounds` rounds arrived, asserting that none
/// failed. A round that arrives is a step of the wait's ([`Progress`]).
fn await_stream_rounds(caps: &Caps, rounds: u64, phase: &str)
{
    let mut seen = 0;
    let arrived = Progress::new(caps.logd_query).until(Duration::from_millis(10), |progress| {
        let [arrived, failed, ..] =
            stream_words(caps, ipc::test_dma_labels::DMA_STREAM_COUNT, phase);
        assert_eq!(
            failed, 0,
            "{phase}: {failed} stream rounds failed before the IOMMU driver was killed"
        );
        if arrived != seen
        {
            seen = arrived;
            progress.step();
        }
        (arrived >= rounds).then_some(())
    });
    if let Err(why) = arrived
    {
        panic!("{phase}: only {seen} stream rounds arrived: {why}");
    }
}

/// Kill the IOMMU driver through `authority` and wait for a live process of
/// its name other than the killed one and for devmgr's [`IOMMU_RESTARTED`]
/// line in logd's history (`logd.query`): the line's counts, domains attached
/// again, mappings installed again, holds released.
fn kill_and_await_restart(caps: &Caps, phase: &str) -> (u64, u64, u64)
{
    let authority = caps.debug_authority;
    let name = super::process_kill::IOMMU_NAME.as_bytes();
    let killed = super::crash::badge_named(authority, name)
        .unwrap_or_else(|| panic!("{phase}: LIST_PROCESSES lists no IOMMU driver"));
    super::process_kill::kill(authority, killed, "the IOMMU driver", phase);

    let mut new_instance = false;
    let restarted = Progress::new(caps.logd_query).until(Duration::from_millis(50), |progress| {
        new_instance = super::crash::badges_named(authority, name)
            .into_iter()
            .any(|badge| badge != killed);
        if !new_instance
        {
            return None;
        }
        // Newest first, so the first match is the newest.
        let mut counts = None;
        progress.read(|entry| {
            if counts.is_none()
            {
                counts = parse_restarted(entry.bytes);
            }
        });
        counts
    });
    restarted.unwrap_or_else(|why| {
        panic!(
            "{phase}: no new IOMMU driver instance with a '{IOMMU_RESTARTED}' line from devmgr \
             (new instance listed: {new_instance}): {why}"
        )
    })
}

/// A page svctest lent the `test-dma` fixture's device (`DMA_MAP`) and then
/// took back, its cap and every derivation of it revoked, while the mapping
/// stands.
struct RevokedLoan
{
    send: u64,
    page: u64,
    region: u64,
    iova: u64,
}

impl RevokedLoan
{
    /// Lend a page through a copy of the fixture's SEND and revoke it.
    fn new(caps: &Caps, phase: &str) -> Self
    {
        let send = dma_send(caps, phase);
        let (page, region) = super::memmgr::try_request_contiguous(1)
            .unwrap_or_else(|label| panic!("{phase}: REQUEST_MEMORY_CAPS status {label:#x}"));
        let lent = syscall::cap_derive(page, syscall::RIGHTS_MEM_MAP)
            .unwrap_or_else(|e| panic!("{phase}: deriving the page to lend failed ({e})"));
        let ipc_buf = std::os::seraph::current_ipc_buf();
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        let iova = unsafe {
            ipc::dma_map(
                send,
                lent,
                ipc::devmgr_dma_labels::ACCESS_DEVICE_READ,
                ipc_buf,
            )
        }
        .unwrap_or_else(|e| panic!("{phase}: DMA_MAP of the lent page failed ({e:?})"));
        syscall::cap_revoke_all(page)
            .unwrap_or_else(|e| panic!("{phase}: revoking the lent page failed ({e})"));
        Self {
            send,
            page,
            region,
            iova,
        }
    }

    /// Whether the kernel lets the page become a kernel object, which it
    /// refuses while an address space maps the page, devmgr's hold space
    /// among them.
    fn retypes(&self) -> bool
    {
        match syscall::cap_create_notification(self.page)
        {
            Ok(object) =>
            {
                let _ = syscall::cap_delete(object);
                true
            }
            Err(_) => false,
        }
    }

    /// Unmap the page from the device (`DMA_UNMAP`), assert that devmgr held
    /// it until then and holds it no longer, and return it to memmgr.
    fn end(self, phase: &str)
    {
        assert!(
            !self.retypes(),
            "{phase}: devmgr no longer holds a page the device may still reach"
        );
        let ipc_buf = std::os::seraph::current_ipc_buf();
        // SAFETY: `ipc_buf` is this thread's registered IPC buffer page.
        unsafe { ipc::dma_unmap(self.send, self.iova, ipc_buf) }.unwrap_or_else(|e| {
            panic!("{phase}: DMA_UNMAP of the revoked page after the restart failed ({e:?})")
        });
        assert!(
            self.retypes(),
            "{phase}: devmgr still holds the revoked page after its DMA_UNMAP"
        );
        super::memmgr::release_grant(self.page, self.region);
        let _ = syscall::cap_delete(self.send);
    }
}

/// A DMA stream through a page that stays mapped carries a confined device's
/// copies through the death of the IOMMU driver, devmgr's restart of it and
/// the new instance's commit, with no round failed and no fault, although a
/// page svctest lent the same device was revoked before the death; that page
/// is held until its unmap on the new instance. The new instance then serves
/// a fresh mapping, an interrupt and a read from the root filesystem.
fn iommu_restart_phase(caps: &Caps)
{
    use ipc::test_dma_labels::{DMA_STREAM_COUNT, DMA_STREAM_START, DMA_STREAM_STOP};

    // Rounds the stream must have made before the kill.
    const ROUNDS_BEFORE: u64 = 8;
    const PHASE: &str = "devmgr_iommu_restart";

    assert_ne!(caps.debug_authority, 0, "{PHASE}: no debug authority");
    assert_ne!(caps.logd_query, 0, "{PHASE}: no logd.query cap seeded");

    let [started, iova, confined, faults0] = {
        let start = call_test_dma(caps, DMA_STREAM_START, PHASE);
        assert_eq!(
            start.label,
            ipc::devmgr_errors::SUCCESS,
            "{PHASE}: DMA_STREAM_START status"
        );
        [start.word(0), start.word(1), start.word(2), start.word(3)]
    };
    if confined != ipc::devmgr_dma_labels::DMA_CONFINED || started == 0
    {
        if started != 0
        {
            // The stream's thread would hold the fixture's DMA engine for the
            // phases after this one.
            let _ = stream_words(caps, DMA_STREAM_STOP, PHASE);
        }
        std::os::seraph::log!(
            "phase={PHASE} skipped: no IOMMU confines the edu device, stream_started={started}"
        );
        return;
    }
    await_stream_rounds(caps, ROUNDS_BEFORE, PHASE);
    let loan = RevokedLoan::new(caps, PHASE);
    let (domains, mappings, holds) = kill_and_await_restart(caps, PHASE);
    assert!(
        holds >= 1,
        "{PHASE}: devmgr released {holds} holds after the restart, expected at least one"
    );
    assert!(
        mappings >= 2,
        "{PHASE}: devmgr installed {mappings} mappings again, expected at least the stream's and \
         the revoked page's"
    );
    loan.end(PHASE);

    let [before, ..] = stream_words(caps, DMA_STREAM_COUNT, PHASE);
    std::thread::sleep(Duration::from_millis(200));
    let [arrived, failed, stopped_iova, faults] = stream_words(caps, DMA_STREAM_STOP, PHASE);
    assert!(
        arrived > before,
        "{PHASE}: the stream made no round after the restart (arrived {arrived}, {before} before)"
    );
    assert_eq!(
        failed, 0,
        "{PHASE}: {failed} stream rounds failed across the IOMMU driver's death and restart"
    );
    assert_eq!(
        stopped_iova, iova,
        "{PHASE}: the stream's device address changed"
    );
    assert_eq!(
        faults, faults0,
        "{PHASE}: devmgr took IOMMU faults for the device during the restart"
    );

    assert_dma_probe(caps, PHASE);
    assert_msi_delivered(caps, PHASE);
    super::fs_ipc::assert_bootstrap_bundle_header(PHASE);
    std::os::seraph::log!(
        "{PHASE}: stream across the IOMMU restart, rounds={arrived} domains={domains} \
         mappings={mappings} holds={holds}"
    );
}

/// See the module documentation.
fn iommu_no_answer_phase(caps: &Caps)
{
    // A test wait bound: how long devmgr may take to start another instance
    // once its answer bound has passed.
    const RESTART_BOUND: Duration = Duration::from_secs(30);
    const PHASE: &str = "devmgr_iommu_no_answer";
    // The receive loop's, the log sender's (runtime/ruststd/README.md § Runtime
    // threads) and the fault poll's.
    const IOMMU_DRIVER_THREADS: usize = 3;
    let answer_bound = Duration::from_millis(ipc::iommu_labels::IOMMU_ANSWER_TIMEOUT_MS);

    let authority = caps.debug_authority;
    assert_ne!(authority, 0, "{PHASE}: no debug authority");
    if !assert_dma_probe(caps, PHASE).confined
    {
        std::os::seraph::log!("phase={PHASE} skipped: no IOMMU confines the edu device");
        return;
    }
    let name = super::process_kill::IOMMU_NAME.as_bytes();
    let stopped = super::crash::badge_named(authority, name)
        .unwrap_or_else(|| panic!("{PHASE}: LIST_PROCESSES lists no IOMMU driver"));
    let threads = super::vfsd_sessions::threads_of(authority, stopped, PHASE);
    // Its receive loop logs under its lock and before its reply, so a driver
    // without a log sender would wait on logd there.
    assert_eq!(
        threads.len(),
        IOMMU_DRIVER_THREADS,
        "{PHASE}: ATTACH_PROCESS lists {} threads of the IOMMU driver, not its receive loop, its \
         log sender and its fault poll",
        threads.len()
    );
    let begun = Instant::now();
    let suspended = Suspended::new(&threads, PHASE);

    // The fixture's map waits in devmgr for the instance that answers it.
    assert_dma_probe(caps, PHASE);
    let took = begun.elapsed();
    // Their process is gone, so none of them runs on.
    drop(suspended);
    for thread in threads
    {
        let _ = syscall::cap_delete(thread);
    }
    let now = super::crash::badges_named(authority, name);
    assert!(
        !now.is_empty() && !now.contains(&stopped),
        "{PHASE}: after the probe the IOMMU drivers listed are {now:?}, the stopped one {stopped}"
    );
    assert!(
        took < answer_bound.saturating_add(RESTART_BOUND),
        "{PHASE}: the probe passed only after {took:?}, devmgr's bound being {answer_bound:?}"
    );
    assert_msi_delivered(caps, PHASE);
    std::os::seraph::log!(
        "{PHASE}: devmgr replaced an IOMMU driver that did not answer, probe answered after \
         {took:?}"
    );
}

/// A copy of a capability of the `test-dma` fixture's device that svctest took,
/// and `count` or a few more it derived from the copy.
fn take_copies(caps: &Caps, label: u64, count: usize) -> Vec<u64>
{
    let reply = call_test_dma(caps, label, "devmgr_msi_release");
    assert_eq!(
        reply.label,
        ipc::devmgr_errors::SUCCESS,
        "devmgr_msi_release: status of label {label}"
    );
    let copy = reply.caps().first().copied().unwrap_or(0);
    let self_cspace = std::os::seraph::startup_info().self_cspace;
    let mut copies = vec![copy];
    while copies.len() <= count
    {
        // Each copy takes a body as well as a slot, and one top-up leaves the
        // arena a page of bodies, however many slots are free already.
        let batch = syscall_abi::CSPACE_BODIES_PER_PAGE;
        assert!(
            std::os::seraph::fund_cspace_slot_budget(self_cspace, batch),
            "devmgr_msi_release: no CSpace room for {batch} copies"
        );
        for _ in 0..batch
        {
            copies.push(
                syscall::cap_derive(copy, syscall::RIGHTS_ALL).unwrap_or_else(|e| {
                    panic!(
                        "devmgr_msi_release: deriving from the copy of label {label} failed ({e})"
                    )
                }),
            );
        }
    }
    copies
}

/// The ends of the lines devmgr logs once no copy of a withdrawn driver's
/// register caps is left: its memory is released behind an IOMMU, which blocks
/// the device, and held for the boot without one, since the fixture declares no
/// reset.
const WITHDRAWN_LINES: [&str; 2] = [
    ": driver withdrawn, its memory released",
    ": not confirmed quiet, driver memory held for the boot",
];

/// The arrival sequence of the newest of [`WITHDRAWN_LINES`] in logd's history.
fn newest_withdrawn(progress: &mut Progress) -> Option<u64>
{
    let mut newest = None;
    progress.read(|entry| {
        let text = std::str::from_utf8(entry.bytes).unwrap_or("");
        if WITHDRAWN_LINES
            .iter()
            .any(|line| text.trim_end().ends_with(line))
        {
            newest = newest.max(Some(entry.seq));
        }
    });
    newest
}

/// Copies between two that [`assert_withdrawal_shares_the_cpu`] reads: a
/// quarter of what one call ends, so the first call ends some of them.
const WITHDRAWN_STEP: usize = 64;

/// Have `fixture`, a SEND on the test-dma fixture, exit, and assert that
/// devmgr's withdrawal of it leaves the only CPU of a one-CPU machine to a thread
/// below devmgr's level while its reaper still has most of the copies to end.
/// `copies` are some of those of each capability of the fixture's.
///
/// A thread at [`MEASURE_LEVEL`] sends the exit, so that it runs when the
/// withdrawal begins, and counts what is left when the first copy has ended
/// ([`left_at_first_end`]). On one CPU it runs only when no thread of a higher
/// level does, so a reaper at devmgr's level has ended every copy before the
/// thread sees the first gone, whatever the host does. On more CPUs the count is
/// only logged: the fixture exits once a boot, so there is no second round.
fn assert_withdrawal_shares_the_cpu(fixture: u64, copies: Vec<u64>)
{
    let phase = "devmgr_msi_release";
    let read = copies.len();
    let left = std::thread::Builder::new()
        .spawn_at_priority(MEASURE_LEVEL, move || {
            let exit = call_fixture(fixture, ipc::test_dma_labels::FIXTURE_EXIT)
                .unwrap_or_else(|e| panic!("{phase}: the FIXTURE_EXIT call: {e}"));
            assert_eq!(
                exit.label,
                ipc::devmgr_errors::SUCCESS,
                "{phase}: FIXTURE_EXIT status"
            );
            left_at_first_end(&copies, None, phase)
        })
        .unwrap_or_else(|e| panic!("{phase}: spawning the reading thread ({e})"))
        .join()
        .unwrap_or_else(|_| panic!("{phase}: the reading thread panicked"));
    assert_end_shared_the_cpu(left, read, "devmgr", phase);
}

/// The fixture exits with its interrupt raised, devmgr withdraws it, and every
/// copy of its `Interrupt` cap and of its registers' `Mmio` cap that svctest
/// took or derived before is revoked, more of each than one kernel call ends,
/// which devmgr's reaper thread carries on in the fair class, below a service of
/// a lower level than devmgr ([`assert_withdrawal_shares_the_cpu`]). devmgr then
/// settles the fixture's memory, which its log line tells ([`WITHDRAWN_LINES`]),
/// and `system_ram == kernel_reserved + pool_total` holds. devmgr's control
/// thread releases the device, which frees the message-signaled target devmgr
/// minted for it, once the last copy's end is taken, and no request svctest can
/// make observes that release's end, so the assertion here may precede the free;
/// the `ram_accounted_identity` phase, which runs after every devmgr phase,
/// asserts the identity again once it has long run. The last phase that uses the
/// fixture: none serves the class afterwards.
fn msi_release_phase(caps: &Caps)
{
    const WITHDRAW_POLL: Duration = Duration::from_millis(10);

    let interrupts = take_copies(caps, ipc::test_dma_labels::INTERRUPT_COPY, TREE);
    let registers = take_copies(caps, ipc::test_dma_labels::REGISTERS_COPY, TREE);
    let alive = |cap: &u64| syscall::cap_info(*cap, syscall_abi::CAP_INFO_TAG_RIGHTS).is_ok();
    assert!(
        interrupts.iter().chain(&registers).all(alive),
        "devmgr_msi_release: a copy is no live cap"
    );
    let released = newest_withdrawn(&mut Progress::new(caps.logd_query));
    let fixture = served_test_dma(caps, "devmgr_msi_release");
    assert_withdrawal_shares_the_cpu(
        fixture,
        [&interrupts, &registers]
            .into_iter()
            .flat_map(|copies| copies.iter().copied().step_by(WITHDRAWN_STEP))
            .collect(),
    );
    let _ = syscall::cap_delete(fixture);
    let mut query = Ok(0);
    let withdrawn = Progress::new(caps.logd_query).until(WITHDRAW_POLL, |_| {
        query = query_class(caps.test_dma_class, 0, "test-dma");
        if let Ok(cap) = query
        {
            let _ = syscall::cap_delete(cap);
        }
        (query == Err(ipc::devmgr_errors::WITHDRAWN)).then_some(())
    });
    if let Err(why) = withdrawn
    {
        panic!(
            "devmgr_msi_release: the exited fixture was not withdrawn (last query {query:?}): {why}"
        );
    }
    for (copies, what) in [(interrupts, "Interrupt"), (registers, "Mmio")]
    {
        Progress::new(caps.logd_query)
            .until(WITHDRAW_POLL, |_| (!copies.iter().any(alive)).then_some(()))
            .unwrap_or_else(|why| {
                panic!(
                    "devmgr_msi_release: a copy of the withdrawn fixture's {what} cap outlived \
                     it: {why}"
                )
            });
    }
    Progress::new(caps.logd_query)
        .until(WITHDRAW_POLL, |progress| {
            (newest_withdrawn(progress) > released).then_some(())
        })
        .unwrap_or_else(|why| {
            panic!("devmgr_msi_release: no new line of {WITHDRAWN_LINES:?} from devmgr: {why}")
        });
    crate::phases::memmgr::ram_accounted_identity_phase(caps);
}
