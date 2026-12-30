// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/svctest/src/phases/drivers.rs

//! The drivers' request gates (`ipc::gate`), checked through caps on the
//! drivers' service endpoints and the tables they gate them by, and what the
//! drivers serve.
//!
//! The right-deny phase checks that the serial, virtio-input, framebuffer, and
//! virtio-rng drivers refuse every label on a client badge without its right.
//! devmgr mints a client SEND on these endpoints with the rights of the class
//! SEND it is asked through, and a holder cannot strip a right from a badged
//! cap, so the phase takes its right-less SENDs through the test-only
//! `devmgr.class.serial-deny`, `input-deny`, `framebuffer-deny`, and
//! `hwrng-deny` class SENDs, which grant the client kind with no right. The
//! refusal arrives at once, without blocking for input or consuming a byte. The
//! serial, input, and entropy drivers are part of every boot's device set; the
//! framebuffer case skips on a headless boot (CI's debug svctest cells), where
//! devmgr runs no framebuffer driver. The svctest staging drops the terminal's
//! recipe, so no terminal reads the input driver or the UART beside the phases.
//!
//! The request-gate phase checks the other refusals of the serial, input,
//! entropy, and RTC drivers' gates, on SENDs with their rights, taken through
//! the `devmgr.class.serial`, `devmgr.class.input`, `devmgr.class.hwrng`, and
//! `devmgr.class.rtc` class SENDs: a label the driver does not serve, a
//! fault delivered to it, and a data word or a capability more or fewer than
//! the label admits, on the serial driver's receive side too, whose labels its
//! service endpoint refuses. The framebuffer driver's gate decides those of its own labels after
//! the right, so `devmgr.class.framebuffer-deny`'s SEND shows its unknown label
//! and fault refusals alone. The phase also checks that the serial driver
//! refuses a write whose data words do not carry its length.
//!
//! The rx-notify flood phase checks that the serial driver keeps nothing of an
//! open of its receive side, and one capability alone of the registrations
//! there, the notification of the last registration it accepted: the one an
//! accepted `SERIAL_REGISTER_RX_NOTIFY` replaces is deleted, and so is a
//! capability it may not signal.
//!
//! The hwrng read phase reads the entropy driver through a granted SEND on
//! the `devmgr.class.hwrng` class SEND: a `READ` of the most bytes one reply
//! carries answers with at least one byte and no more than asked, two such
//! reads differ, and a `READ` of no bytes answers with none. A `NOT_READY`
//! reply is asked again, within a bound, as the protocol tells the caller to.
//!
//! The hwrng restart phase kills the entropy driver, through the debug
//! authority, with a fault at an unmapped address, and requires devmgr to
//! restart it (services/devmgr/docs/responsibilities.md § Driver Restart):
//! the killed driver's ordinal answers `WITHDRAWN`, the class's next ordinal
//! answers with a new instance, started from the driver's installed path,
//! and a `READ` through it answers with bytes, so the new instance was given
//! its device's registers, interrupt and DMA again.

use std::time::{Duration, Instant};

use hwrng_protocol::{MAX_READ_BYTES, errors as hwrng_errors};
use ipc::gate::{Layout, Table};
use ipc::{fb_labels, input_labels, rtc_labels, serial_errors, serial_labels};

use crate::bootstrap::Caps;
use crate::ipc_util::gate::GateCheck;
use crate::phases::progress::Progress;
use crate::runner::Phase;

pub fn phases() -> &'static [Phase]
{
    &[
        Phase {
            name: "drivers_right_deny",
            run: right_deny_phase,
        },
        Phase {
            name: "drivers_request_gate",
            run: request_gate_phase,
        },
        Phase {
            name: "drivers_rx_notify_flood",
            run: rx_notify_flood_phase,
        },
        Phase {
            name: "drivers_hwrng_read",
            run: hwrng_read_phase,
        },
        Phase {
            name: "drivers_hwrng_restart",
            run: hwrng_restart_phase,
        },
    ]
}

/// How long one `WATCH_CLASS` wait of [`await_driver`] lasts, in
/// milliseconds, before it looks at the system's progress.
const DEVICE_LOOK_MS: u64 = 500;

/// How long [`await_driver`] sleeps between those waits, which end at once when
/// devmgr refuses the watch.
const DEVICE_POLL: Duration = Duration::from_millis(10);

/// The fewest bytes each of the hwrng read phase's two reads must answer:
/// enough that two reads of a working source agreeing on them is negligible.
const HWRNG_COMPARE_BYTES: usize = 16;

/// The driver `server` refuses each of `labels`, every label of its `table`, on
/// the right-less `send`, which is then deleted.
fn labels_denied<Op: Copy, L: Layout>(
    send: u64,
    server: &str,
    table: &'static Table<Op, L>,
    labels: &[u64],
)
{
    let gate = GateCheck {
        table,
        send,
        server,
        phase: "drivers deny",
    };
    for &label in labels
    {
        gate.refuses_missing_right(label);
    }
    let _ = syscall::cap_delete(send);
}

/// The entropy driver's deny case, through the `hwrng-deny` class SEND
/// `deny_class`.
fn hwrng_denied(deny_class: u64)
{
    let hwrng = awaited_send(deny_class, "hwrng-deny").expect("drivers deny: no hwrng driver");
    labels_denied(
        hwrng,
        "the hwrng driver",
        &hwrng_protocol::TABLE,
        &[hwrng_protocol::READ],
    );
}

fn right_deny_phase(caps: &Caps)
{
    use crate::phases::devmgr::TEST_DEVICES_HINT;

    for (cap, shown) in [
        (caps.serial_deny_class, "devmgr.class.serial-deny"),
        (caps.input_deny_class, "devmgr.class.input-deny"),
        (caps.framebuffer_deny_class, "devmgr.class.framebuffer-deny"),
        (caps.hwrng_deny_class, "devmgr.class.hwrng-deny"),
    ]
    {
        assert!(
            cap != 0,
            "drivers deny: no {shown} cap seeded: {TEST_DEVICES_HINT}"
        );
    }

    hwrng_denied(caps.hwrng_deny_class);
    let serial = granted_send(caps.serial_deny_class, "serial-deny")
        .expect("drivers deny: no serial driver");
    labels_denied(
        serial,
        "the serial driver",
        &serial_labels::TABLE,
        &serial_labels::LABELS,
    );
    let input =
        awaited_send(caps.input_deny_class, "input-deny").expect("drivers deny: no input driver");
    labels_denied(
        input,
        "the input driver",
        &input_labels::TABLE,
        &input_labels::LABELS,
    );
    if let Some(fb) = granted_send(caps.framebuffer_deny_class, "framebuffer-deny")
    {
        labels_denied(
            fb,
            "the framebuffer driver",
            &fb_labels::TABLE,
            &fb_labels::LABELS,
        );
    }
    else
    {
        std::os::seraph::log!("drivers deny: framebuffer case skipped: no framebuffer driver");
    }
}

/// The gate of the driver `server`, which decides by `table`, seen through
/// `send` by the request-gate phase, once it has refused an unknown label and a
/// fault message.
fn driver_gate<'a, Op: Copy, L: Layout>(
    send: u64,
    server: &'a str,
    table: &'static Table<Op, L>,
) -> GateCheck<'a, Op, L>
{
    let gate = GateCheck {
        table,
        send,
        server,
        phase: "drivers request gate",
    };
    gate.refuses_unknown_label();
    gate.refuses_fault();
    gate
}

/// The entropy driver's refusals, through the `hwrng` class SEND `class`.
fn hwrng_refusals(class: u64)
{
    let hwrng = awaited_send(class, "hwrng").expect("drivers request gate: no hwrng driver");
    let gate = driver_gate(hwrng, "the hwrng driver", &hwrng_protocol::TABLE);
    gate.refuses_too_few_words(hwrng_protocol::READ);
    gate.refuses_extra_words(hwrng_protocol::READ);
    gate.refuses_extra_caps(hwrng_protocol::READ);
    let _ = syscall::cap_delete(hwrng);
}

/// The serial driver's refusals on `send`, which carries its rights: the
/// gate's of each label, and the driver's own of a write whose data words do not
/// carry its length. A `SERIAL_WRITE_BYTES` admits every data word a message
/// carries, so its word count is refused nowhere.
fn serial_refusals(send: u64)
{
    let gate = driver_gate(send, "the serial driver", &serial_labels::TABLE);
    for label in serial_labels::LABELS
    {
        gate.refuses_extra_caps(label);
    }
    gate.refuses_extra_words(serial_labels::SERIAL_OPEN_RECEIVE);
    let receive_side = opened_receive_side(send);
    let receive_gate = driver_gate(
        receive_side,
        "the serial driver's receive side",
        &serial_labels::RECEIVE_TABLE,
    );
    for label in serial_labels::RECEIVE_LABELS
    {
        gate.refuses_other_label(label);
        receive_gate.refuses_extra_caps(label);
        receive_gate.refuses_extra_words(label);
    }
    for label in serial_labels::LABELS
    {
        receive_gate.refuses_other_label(label);
    }
    let _ = syscall::cap_delete(receive_side);

    let ipc_buf = std::os::seraph::current_ipc_buf();
    let short = ipc::IpcMessage::builder(serial_labels::SERIAL_WRITE_BYTES | (9 << 16))
        .word(0, 0)
        .build();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let reply = unsafe { ipc::ipc_call(send, &short, ipc_buf) }
        .expect("drivers request gate: SERIAL_WRITE_BYTES of 9 bytes in one word: ipc_call failed");
    assert_eq!(
        reply.label,
        serial_errors::BAD_LENGTH,
        "drivers request gate: SERIAL_WRITE_BYTES of 9 bytes in one word"
    );
}

/// The receive side of the serial driver behind `serial`
/// (`SERIAL_OPEN_RECEIVE`).
fn opened_receive_side(serial: u64) -> u64
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    unsafe { serial_labels::open_receive(serial, ipc_buf) }
        .expect("the serial driver gave no receive side")
}

fn request_gate_phase(caps: &Caps)
{
    assert!(
        caps.serial_class != 0
            && caps.input_class != 0
            && caps.hwrng_class != 0
            && caps.rtc_class != 0
            && caps.framebuffer_deny_class != 0,
        "drivers request gate: no devmgr.class.serial, devmgr.class.input, \
         devmgr.class.hwrng, devmgr.class.rtc, or devmgr.class.framebuffer-deny cap seeded"
    );

    hwrng_refusals(caps.hwrng_class);

    let rtc = awaited_send(caps.rtc_class, "rtc").expect("drivers request gate: no rtc driver");
    let gate = driver_gate(rtc, "the RTC driver", &rtc_labels::TABLE);
    gate.refuses_extra_words(rtc_labels::RTC_GET_EPOCH_TIME);
    gate.refuses_extra_caps(rtc_labels::RTC_GET_EPOCH_TIME);
    let _ = syscall::cap_delete(rtc);

    if let Some(fb) = granted_send(caps.framebuffer_deny_class, "framebuffer-deny")
    {
        driver_gate(fb, "the framebuffer driver", &fb_labels::TABLE);
        let _ = syscall::cap_delete(fb);
    }
    else
    {
        std::os::seraph::log!(
            "drivers request gate: framebuffer case skipped: no framebuffer driver"
        );
    }

    let serial =
        granted_send(caps.serial_class, "serial").expect("drivers request gate: no serial driver");
    serial_refusals(serial);
    let _ = syscall::cap_delete(serial);

    // A read the driver admitted would block for a key.
    let input =
        awaited_send(caps.input_class, "input").expect("drivers request gate: no input driver");
    let gate = driver_gate(input, "the input driver", &input_labels::TABLE);
    gate.refuses_extra_words(input_labels::INPUT_READ_EVENTS);
    gate.refuses_extra_caps(input_labels::INPUT_READ_EVENTS);
    let _ = syscall::cap_delete(input);
}

/// Registrations of one flood case. A driver that kept the cap of each would
/// run out of `CSpace` slots within one case: the calls outnumber the slots of
/// a spawned driver's `CSpace` (procmgr seeds a child's with 335 usable slots,
/// `CSPACE_RETYPE_PAGES`, and a driver grows it only when it spawns a
/// thread), with margin.
const FLOOD_CALLS: usize = 512;

/// Send `SERIAL_REGISTER_RX_NOTIFY` on `receive_side` [`FLOOD_CALLS`] times, each
/// call carrying a cap `fresh` makes, and check that each gets the reply
/// `expected` and moves the cap out of svctest's `CSpace`.
///
/// A driver that kept a cap it should delete runs out of `CSpace` slots within
/// one case. Its receive then fails before it parks (`SYS_IPC_RECV`'s
/// `OutOfMemory`), and its `RecvGuard` ends it with `EXIT_RECV_WEDGE`
/// (docs/ipc-design.md § Receive-Failure Policy). It carries logd's writes,
/// which stall on it before then, and devmgr logs the withdrawal through logd,
/// so the boot stalls, and its run timeout classifies it as a `HANG`.
fn flood_registrations(receive_side: u64, what: &str, expected: u64, fresh: impl Fn() -> u64)
{
    let ipc_buf = std::os::seraph::current_ipc_buf();
    for call in 0..FLOOD_CALLS
    {
        let cap = fresh();
        let register = ipc::IpcMessage::builder(serial_labels::SERIAL_REGISTER_RX_NOTIFY)
            .cap(cap)
            .build();
        // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
        let reply = unsafe { ipc::ipc_call(receive_side, &register, ipc_buf) }
            .unwrap_or_else(|e| panic!("rx notify flood: {what}, call {call}: ipc_call: {e}"));
        assert_eq!(
            (reply.label, reply.caps().len()),
            (expected, 0),
            "rx notify flood: {what}, call {call}: the reply's label and caps"
        );
        // No cap is created between the call and this check, so an empty
        // slot is the moved cap, not a reused slot.
        assert!(
            syscall::cap_info(cap, syscall::CAP_INFO_TAG_RIGHTS).is_err(),
            "rx notify flood: {what}, call {call}: the cap it carried stayed with svctest"
        );
    }
}

/// Ask the serial driver behind `serial` for its receive side
/// [`FLOOD_CALLS`] times, giving each back: a driver that kept anything of an
/// open would run out of `CSpace` slots, as in [`flood_registrations`], or
/// answer `OPEN_FAILED`.
fn flood_opens(serial: u64)
{
    for _ in 0..FLOOD_CALLS
    {
        let _ = syscall::cap_delete(opened_receive_side(serial));
    }
}

/// The serial driver's opens of its receive side, of which it keeps nothing,
/// and its registrations there: one whose cap is a SEND, not a
/// notification the driver may signal, which it deletes, keeping the one
/// registered before; and one whose fresh notification replaces, and so deletes,
/// the one kept before. The UART line stays bound to the driver's transmitter.
fn rx_notify_flood_phase(caps: &Caps)
{
    assert!(
        caps.serial_class != 0,
        "rx notify flood: no devmgr.class.serial cap seeded"
    );
    let serial =
        granted_send(caps.serial_class, "serial").expect("rx notify flood: no serial driver");
    flood_opens(serial);
    let receive_side = opened_receive_side(serial);
    flood_registrations(
        receive_side,
        "a stray SEND",
        serial_errors::REGISTER_FAILED,
        || {
            syscall::cap_derive(serial, syscall::RIGHTS_EP_SEND)
                .expect("rx notify flood: cap_derive of a stray cap")
        },
    );
    flood_registrations(
        receive_side,
        "a notification",
        serial_errors::SUCCESS,
        || {
            std::os::seraph::object_slab_retype(
                std::os::seraph::NOTIFICATION_RETYPE_BYTES,
                |slab| syscall::cap_create_notification(slab).ok(),
            )
            .expect("rx notify flood: a notification to register")
        },
    );
    let _ = syscall::cap_delete(receive_side);
    let _ = syscall::cap_delete(serial);
}

/// The SEND on the first live driver of the class whose class SEND is
/// `class_send` (`ipc::first_device`), carrying that class SEND's rights,
/// or `None` when devmgr reports `NO_DEVICE`.
fn granted_send(class_send: u64, name: &str) -> Option<u64>
{
    // SAFETY: the buffer is the kernel-registered IPC buffer page.
    let found = unsafe { ipc::first_device(class_send, std::os::seraph::current_ipc_buf()) };
    send_or_none(found, name)
}

/// [`granted_send`], waited for while devmgr serves no such driver
/// ([`await_driver`]).
fn awaited_send(class_send: u64, name: &str) -> Option<u64>
{
    send_or_none(await_driver(class_send), name)
}

/// The driver SEND `found`, or `None` for `NO_DEVICE`; panics on any other
/// outcome of the query of class `name`.
fn send_or_none(found: Result<u64, ipc::ClassCallError>, name: &str) -> Option<u64>
{
    match found
    {
        Ok(cap) => Some(cap),
        Err(ipc::ClassCallError::Refused(ipc::devmgr_errors::NO_DEVICE)) => None,
        Err(e) => panic!("{name} QUERY_DEVICE failed: {e:?}"),
    }
}

/// The SEND on the first live driver of the class SEND `class_send`, waited
/// for on a `WATCH_CLASS` watch (`ipc::await_device`) while devmgr serves
/// none, or `NO_DEVICE` once [`Progress`] ends the wait.
///
/// The input, entropy, RTC and `test-dma` drivers are spawned from disk by the
/// drivers-directory pass `SET_DRIVERS_DIR` posts, and a query devmgr receives
/// after that waits for the pass's settle, so the watch only covers a query that
/// reaches devmgr first. devmgr spawns the serial and framebuffer drivers before
/// it serves any query, so their queries do not wait.
pub(crate) fn await_driver(class_send: u64) -> Result<u64, ipc::ClassCallError>
{
    const NONE: ipc::ClassCallError = ipc::ClassCallError::Refused(ipc::devmgr_errors::NO_DEVICE);

    let ipc_buf = std::os::seraph::current_ipc_buf();
    Progress::start()
        .until(DEVICE_POLL, |_| {
            // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
            let found = unsafe { ipc::await_device(class_send, DEVICE_LOOK_MS, ipc_buf, || {}) };
            (found != Err(NONE)).then_some(found)
        })
        .unwrap_or_else(|why| {
            std::os::seraph::log!("no driver of the class awaited is served: {why}");
            Err(NONE)
        })
}

/// How long [`hwrng_read`] asks again while the entropy driver answers
/// `NOT_READY`. The driver answers so once its `READ_WAIT` (1000 ms) passes
/// with its buffer unfilled, and leaves the buffer posted for the caller's
/// next read (services/drivers/virtio/rng/src/main.rs); QEMU's device fills
/// it in microseconds, but a loaded host can hold the device's thread past
/// one wait. A test wait bound.
const HWRNG_READY_BOUND: Duration = Duration::from_secs(10);

/// One `READ` of `out.len()` bytes on the entropy driver's SEND `driver`:
/// the bytes it answered with, into the front of `out`, and their count. A
/// `NOT_READY` reply, which a device that produced nothing within the
/// driver's wait bound earns, is asked again, as the protocol tells the
/// caller to, until [`HWRNG_READY_BOUND`] has passed; the phase fails when
/// no reply within it carries bytes, and on any other label at once.
pub(crate) fn hwrng_read(driver: u64, out: &mut [u8]) -> usize
{
    let asked = out.len();
    let ipc_buf = std::os::seraph::current_ipc_buf();
    let msg = ipc::IpcMessage::builder(hwrng_protocol::READ)
        .word(0, asked as u64)
        .build();
    let start = Instant::now();
    let mut not_ready = 0u32;
    let reply = loop
    {
        // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
        let reply = unsafe { ipc::ipc_call(driver, &msg, ipc_buf) }
            .unwrap_or_else(|_| panic!("hwrng READ({asked}): ipc_call failed"));
        if reply.label != hwrng_errors::NOT_READY
        {
            break reply;
        }
        not_ready = not_ready.saturating_add(1);
        assert!(
            start.elapsed() < HWRNG_READY_BOUND,
            "hwrng READ({asked}): {not_ready} NOT_READY replies and none with bytes in \
             {HWRNG_READY_BOUND:?}"
        );
    };
    assert_eq!(
        reply.label,
        hwrng_errors::SUCCESS,
        "hwrng READ({asked}) must succeed (got {:#x})",
        reply.label
    );
    assert!(
        reply.caps().is_empty(),
        "hwrng READ({asked}) reply carried a cap"
    );
    let n = hwrng_protocol::decode_reply(reply.words(), out)
        .unwrap_or_else(|| panic!("hwrng READ({asked}): reply does not decode"));
    assert!(n <= asked, "hwrng READ({asked}) answered {n} bytes");
    n
}

fn hwrng_read_phase(caps: &Caps)
{
    assert!(
        caps.hwrng_class != 0,
        "drivers hwrng read: no devmgr.class.hwrng cap seeded"
    );
    let driver =
        awaited_send(caps.hwrng_class, "hwrng").expect("drivers hwrng read: no hwrng driver");

    let mut first = [0u8; MAX_READ_BYTES];
    let n1 = hwrng_read(driver, &mut first);
    let mut second = [0u8; MAX_READ_BYTES];
    let n2 = hwrng_read(driver, &mut second);
    // The contract allows a short answer; QEMU's device fills each buffer it
    // is given, so a read this short is a driver that lost the device's bytes,
    // and the comparison below needs enough bytes to mean anything.
    let shorter = n1.min(n2);
    assert!(
        shorter >= HWRNG_COMPARE_BYTES,
        "hwrng READ({MAX_READ_BYTES}) answered {n1} and {n2} bytes"
    );
    // Two reads of a working source agree on HWRNG_COMPARE_BYTES bytes with
    // probability 2^-128; a driver handing out a stale or zeroed buffer
    // repeats itself.
    assert_ne!(
        first.get(..shorter),
        second.get(..shorter),
        "two hwrng READs answered the same {shorter} bytes"
    );
    assert_eq!(
        hwrng_read(driver, &mut []),
        0,
        "hwrng READ(0) must answer no bytes"
    );
    let _ = syscall::cap_delete(driver);
    std::os::seraph::log!(
        "drivers_hwrng_read: reads of {} and {}",
        byte_size::ByteSize(n1 as u64),
        byte_size::ByteSize(n2 as u64)
    );
}

/// The entropy driver's process name: its install path, which devmgr creates
/// it with as its `argv[0]`.
const HWRNG_NAME: &[u8] = b"/system/services/drivers/virtio-rng";

/// Kill the entropy driver and require devmgr to restart it (see the module
/// documentation).
fn hwrng_restart_phase(caps: &Caps)
{
    assert!(
        caps.hwrng_class != 0,
        "drivers hwrng restart: no devmgr.class.hwrng cap seeded"
    );
    assert_ne!(
        caps.debug_authority, 0,
        "drivers hwrng restart: no debug authority"
    );
    let ipc_buf = std::os::seraph::current_ipc_buf();
    // SAFETY: ipc_buf is the kernel-registered IPC buffer page.
    let (ordinal, served) = unsafe { ipc::first_device_from(caps.hwrng_class, 0, ipc_buf) }
        .unwrap_or_else(|e| panic!("drivers hwrng restart: no hwrng driver ({e:?})"));
    let _ = syscall::cap_delete(served);
    let process = super::crash::badge_named(caps.debug_authority, HWRNG_NAME)
        .expect("drivers hwrng restart: LIST_PROCESSES lists no entropy driver");

    super::logd_sinks::kill(caps.debug_authority, process, "virtio-rng");
    super::logd_sinks::await_gone(caps.debug_authority, process, HWRNG_NAME, "virtio-rng");
    Progress::start()
        .until(Duration::from_millis(10), |_| {
            // SAFETY: as above.
            match unsafe { ipc::query_device(caps.hwrng_class, ordinal, ipc_buf) }
            {
                Ok(copy) =>
                {
                    let _ = syscall::cap_delete(copy);
                    None
                }
                Err(ipc::ClassCallError::Refused(ipc::devmgr_errors::WITHDRAWN)) => Some(()),
                Err(e) => panic!("drivers hwrng restart: querying ordinal {ordinal} ({e:?})"),
            }
        })
        .unwrap_or_else(|why| {
            panic!("drivers hwrng restart: devmgr has not withdrawn the killed driver: {why}")
        });

    // devmgr posts the restart in the hold that ends its count of the dead
    // driver's withdrawal, so this query waits for the restart's settle.
    let next = ordinal.saturating_add(1);
    // SAFETY: as above.
    let driver =
        unsafe { ipc::query_device(caps.hwrng_class, next, ipc_buf) }.unwrap_or_else(|e| {
            panic!("drivers hwrng restart: no driver restarted at ordinal {next} ({e:?})")
        });
    let restarted = super::crash::badge_named(caps.debug_authority, HWRNG_NAME)
        .expect("drivers hwrng restart: LIST_PROCESSES lists no restarted entropy driver");
    assert_ne!(
        restarted, process,
        "drivers hwrng restart: the killed driver is listed"
    );
    let mut bytes = [0u8; MAX_READ_BYTES];
    let n = hwrng_read(driver, &mut bytes);
    assert!(
        n >= HWRNG_COMPARE_BYTES,
        "drivers hwrng restart: the restarted driver answered READ({MAX_READ_BYTES}) with {n} \
         bytes"
    );
    let _ = syscall::cap_delete(driver);
    std::os::seraph::log!(
        "drivers_hwrng_restart: hwrng served again, withdrawn={ordinal} served={next} size={}",
        byte_size::ByteSize(n as u64)
    );
}
