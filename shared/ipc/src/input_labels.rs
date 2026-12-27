// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/input_labels.rs

//! IPC labels for the keyboard/input device driver
//! (`services/drivers/virtio/input` today; future USB / PS-2 backends reuse
//! this same protocol).
//!
//! The driver decodes hardware key events into a **keysym stream** and
//! answers a single read operation. It owns its transport device end-to-end
//! (virtio-input PCI today) and is the sole driver-mediated source of
//! keyboard input. devmgr spawns it and hands clients an
//! [`input_labels::READ_AUTHORITY`](crate::input_labels::READ_AUTHORITY)-badged SEND via
//! [`devmgr_labels::QUERY_DEVICE`](crate::devmgr_labels::QUERY_DEVICE) on the `input` class. Key-repeat configuration, layout
//! switching, pointer/mouse events, and multi-device fan-out are out of
//! scope (see the driver `README.md`); they are not on the wire.
//!
//! The driver's request gate admits a request by [`TABLE`] and refuses any
//! other with [`crate::gate::REQUEST_REFUSED`], deleting its capabilities.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines a type, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use crate::IpcMessage;
use crate::badge::{Kind, Rights};
use crate::gate::{BadgeLayout, Count, Need, REQUEST_REFUSED, Row, Table, WHOLE_LABEL};
use crate::keysym::INPUT_MAX_EVENTS_PER_READ;
use crate::reply::{self, Fault};

/// Read a batch of pending keyboard events (blocking).
///
/// Request: no data word and no capability; the caller's badge must carry
/// [`READ_AUTHORITY`]. The gate refuses any other request as soon as the
/// driver reaches it, without waiting for input; the request still waits
/// behind any admitted read already blocked.
/// The driver blocks until at least one event is available, then replies
/// with up to [`super::keysym::INPUT_MAX_EVENTS_PER_READ`] events.
///
/// Reply ([`super::input_errors::SUCCESS`]): `word[0]` = event count `n`
/// (`1..=INPUT_MAX_EVENTS_PER_READ`); `word[1 + i]` = event `i` packed via
/// [`super::keysym::pack_event`] (keysym in bits 0-31, modifier mask in
/// bits 32-62, press/release in bit 63). Consumers decode with
/// [`super::keysym::unpack_event`], after [`read_reply`] has judged the reply.
pub const INPUT_READ_EVENTS: u64 = 1;

/// Right of a client badge on an input driver's service endpoint, right 0 of
/// kind 0 (docs/capability-model.md § Kind and rights pattern). devmgr mints
/// it on the SEND a [`devmgr_labels::QUERY_DEVICE`] on the `input` class
/// returns, as the class file grants. It gates [`INPUT_READ_EVENTS`].
pub const READ_AUTHORITY: Rights = Rights::bit::<0>();

/// Every right a client badge on an input driver's endpoint may carry:
/// [`READ_AUTHORITY`].
pub const CLIENT_RIGHTS: Rights = READ_AUTHORITY;

/// The operations of the input protocol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op
{
    /// [`INPUT_READ_EVENTS`].
    ReadEvents,
}

/// The endpoint's gate row.
const ROWS: [Row<Op>; 1] = [Row {
    op: Op::ReadEvents,
    opcode: INPUT_READ_EVENTS,
    mask: WHOLE_LABEL,
    kind: Kind::CLIENT,
    rights: Need::Every(READ_AUTHORITY),
    words: Count::exactly(0),
    caps: Count::exactly(0),
}];

/// The table an input driver checks every request on its service endpoint
/// against.
pub const TABLE: Table<Op, BadgeLayout> = Table::new(&ROWS);

/// Every label an input driver's service endpoint serves.
pub const LABELS: [u64; 1] = [INPUT_READ_EVENTS];

const _: () = core::assert!(
    TABLE.serves_labels(&LABELS),
    "an input label has no row, or a row no label"
);

/// The packed events of `reply`, an input driver's answer to an
/// [`INPUT_READ_EVENTS`]: 1 to [`INPUT_MAX_EVENTS_PER_READ`] items of one word.
///
/// # Errors
///
/// [`Fault::Refused`] for the request gate's refusal ([`REQUEST_REFUSED`] with
/// its reason), [`Fault::Malformed`] for any other reply that is not such a
/// batch; every capability the reply delivered is deleted first.
pub fn read_reply(reply: &IpcMessage) -> Result<&[[u64; 1]], Fault>
{
    read_reply_with(reply, |cap| {
        // A delete that fails leaves nothing the client can act on: the slot
        // is already empty or the CSpace gone.
        let _ = syscall::cap_delete(cap);
    })
}

/// [`read_reply`], deleting each capability of a reply it does not take with
/// `delete`.
pub(crate) fn read_reply_with(
    reply: &IpcMessage,
    delete: impl FnMut(u64),
) -> Result<&[[u64; 1]], Fault>
{
    let events = reply::take_items_with::<1>(reply, &[REQUEST_REFUSED], delete)?;
    // A batch the gate took carried no capability.
    if (1..=INPUT_MAX_EVENTS_PER_READ).contains(&events.len())
    {
        Ok(events)
    }
    else
    {
        Err(Fault::Malformed)
    }
}

#[cfg(kani)]
mod proofs
{
    //! The endpoint's gate table, through `property::request_gate_holds`, and
    //! the read of a batch of events.

    use crate::property;

    /// Every label, badge, capability set and request of up to 6 data words is
    /// decided by the table's first check that fails, its badge decoded at its
    /// bits, its capabilities deleted when it is refused, and its reply the
    /// refusal's. The longest loop is the byte compare of the admitted
    /// request's 6 data words with the message's, 48 bytes, so an unwind
    /// bound of 50 covers it, the search of the table's rows and the walks of
    /// the 4 capabilities.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &super::TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// A read's reply of any label, capability set and up to 6 data words is
    /// taken as the batch its count and words are, or not at all, its
    /// capabilities deleted. The longest loop is the walk of the 6 data words,
    /// so an unwind bound of 10 covers it.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_read_reply_is_taken_as_its_events_or_not_at_all()
    {
        property::drivers::input_reply_holds(&property::any_message::<6>());
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use crate::badge::Badge;
    use crate::gate::Refusal;

    // Defect caught: a row that serves the label without its right, on another
    // kind or on the un-badged 0, or one that admits a word or a cap, which
    // would stay in the driver's CSpace.
    #[test]
    fn the_label_is_admitted_on_its_right_with_no_word_or_cap()
    {
        let badge = |kind, rights| Badge::new(kind, rights, 1).unwrap().raw();
        let holder = badge(Kind::CLIENT, READ_AUTHORITY);
        let decide = |badge, words, caps| {
            TABLE
                .admit(INPUT_READ_EVENTS, badge, words, caps)
                .map(|admitted| admitted.op)
        };
        assert_eq!(decide(holder, 0, 0), Ok(Op::ReadEvents));
        assert_eq!(
            decide(badge(Kind::CLIENT, Rights::bit::<1>()), 0, 0),
            Err(Refusal::MissingRight)
        );
        assert_eq!(decide(0, 0, 0), Err(Refusal::MissingRight));
        assert_eq!(
            decide(badge(Kind::new::<1>(), Rights::first::<12>()), 0, 0),
            Err(Refusal::WrongKind)
        );
        assert_eq!(decide(holder, 1, 0), Err(Refusal::WordCount));
        assert_eq!(decide(holder, 0, 1), Err(Refusal::CapCount));
        assert_eq!(
            TABLE.admit(INPUT_READ_EVENTS + 1, holder, 0, 0),
            Err(Refusal::UnknownLabel)
        );
    }

    // Defect caught: the capabilities of a driver's reply left in the client's
    // CSpace, or an empty batch, or one past the most a read answers, taken.
    #[test]
    fn a_batch_is_one_to_the_most_events_and_no_capability()
    {
        extern crate std;

        let batch = |events: usize, caps: &[u64]| {
            let words = [events as u64; INPUT_MAX_EVENTS_PER_READ + 2];
            caps.iter()
                .fold(
                    IpcMessage::builder(0).words(0, &words[..=events]),
                    |b, &c| b.cap(c),
                )
                .build()
        };
        let most = INPUT_MAX_EVENTS_PER_READ;
        let cases = [
            (batch(1, &[]), Ok(1)),
            (batch(most, &[]), Ok(most)),
            (batch(0, &[]), Err(Fault::Malformed)),
            (batch(most + 1, &[]), Err(Fault::Malformed)),
            (batch(1, &[7, 8]), Err(Fault::Malformed)),
            (
                IpcMessage::builder(REQUEST_REFUSED)
                    .word(0, Refusal::WordCount.code())
                    .build(),
                Err(Fault::Refused(REQUEST_REFUSED)),
            ),
            (IpcMessage::new(REQUEST_REFUSED), Err(Fault::Malformed)),
        ];
        for (msg, expected) in cases
        {
            let mut deleted = std::vec::Vec::new();
            let got = read_reply_with(&msg, |cap| deleted.push(cap)).map(<[[u64; 1]]>::len);
            assert_eq!(got, expected, "{:?}", msg.words());
            assert_eq!(deleted, msg.caps(), "{:?}", msg.words());
        }
    }
}
