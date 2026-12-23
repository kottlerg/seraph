// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/ipc/src/gate.rs

//! The request gate: every request a server receives is checked against one
//! constant table of its protocol before any handler runs, and a request the
//! table does not admit is refused here, with one reply, its capabilities
//! deleted (docs/ipc-design.md § Request Contract).
//!
//! A protocol states its table, a [`Table`] of [`Row`]s, in the module that
//! owns its labels, and the server's loop passes each received message to
//! [`gate`]. The gate returns an [`Admitted`] request, the only form in which
//! a handler sees it, or a [`Refused`] one, whose [`Refused::reply`] the loop
//! sends. The decision itself, [`Table::admit`], is a pure function of the
//! table, the label, the badge, the word count and the capability count.
//!
//! [`Table::new`] fails the build on a table whose rows contradict one
//! another or the shared labels, and [`Table::serves_labels`] lets a protocol
//! assert at build time that every label it defines has a row.

// Under `rustc-dep-of-std` the crate is `no_core`, so this module, which
// defines functions, imports the prelude the crate root imports.
#[cfg(feature = "rustc-dep-of-std")]
use core::prelude::rust_2024::*;

use core::marker::PhantomData;

use syscall_abi::{
    FAULT_LABEL, FAULT_REPLY_KILL, IPC_REPLY_TRANSFER_FAILED, MSG_CAP_SLOTS_MAX, MSG_DATA_WORDS_MAX,
};

use crate::IpcMessage;
use crate::badge::{Badge, Kind, Rights};

/// The bits a shared label sets all of: bits 48 to 63. Labels that set them
/// all are reserved for the labels every protocol shares, the kernel's
/// [`IPC_REPLY_TRANSFER_FAILED`] and [`FAULT_LABEL`] and the gate's
/// [`REQUEST_REFUSED`]; no request label and no label a reply packs fields
/// into sets them all.
pub const SHARED_LABELS: u64 = 0xFFFF << 48;

/// The label of the gate's reply to a request it refuses, with no
/// capabilities and data word 0 holding the [`Refusal`]'s code. A client
/// compares a reply's whole label with it before it decodes a packed status.
pub const REQUEST_REFUSED: u64 = u64::MAX - 2;

const _: () = core::assert!(
    REQUEST_REFUSED & SHARED_LABELS == SHARED_LABELS
        && FAULT_LABEL & SHARED_LABELS == SHARED_LABELS
        && IPC_REPLY_TRANSFER_FAILED & SHARED_LABELS == SHARED_LABELS
        && REQUEST_REFUSED != FAULT_LABEL
        && REQUEST_REFUSED != IPC_REPLY_TRANSFER_FAILED
);

/// Why the gate refused a request: the first of these that holds, in this
/// order. The discriminant is the code a refusal reply carries in data word 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum Refusal
{
    /// No row's opcode matches the label.
    UnknownLabel = 1,
    /// Rows match the label, but none is for the badge's kind.
    WrongKind = 2,
    /// The badge's rights do not satisfy the row's rights.
    MissingRight = 3,
    /// The data-word count is outside the row's bounds.
    WordCount = 4,
    /// The capability count is outside the row's bounds.
    CapCount = 5,
}

impl Refusal
{
    /// The code a refusal reply carries in data word 0.
    #[must_use]
    pub const fn code(self) -> u64
    {
        self as u64
    }

    /// The refusal whose code is `code`; `None` for a value no refusal has.
    #[must_use]
    pub const fn from_code(code: u64) -> Option<Self>
    {
        match code
        {
            1 => Some(Self::UnknownLabel),
            2 => Some(Self::WrongKind),
            3 => Some(Self::MissingRight),
            4 => Some(Self::WordCount),
            5 => Some(Self::CapCount),
            _ => None,
        }
    }
}

/// The refusal `reply` reports: `Some` when its label is
/// [`REQUEST_REFUSED`] and data word 0 a refusal's code, `None` for any
/// other reply.
#[must_use]
pub fn refusal_of(reply: &IpcMessage) -> Option<Refusal>
{
    if reply.label == REQUEST_REFUSED
    {
        Refusal::from_code(reply.word(0))
    }
    else
    {
        None
    }
}

/// What a row asks of the badge's rights field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Need
{
    /// Every right of a non-empty set.
    Every(Rights),
    /// Some right of a non-empty set.
    Any(Rights),
    /// No right: any badge of the row's kind.
    Nothing,
}

impl Need
{
    /// Whether rights `held` satisfy the need.
    #[must_use]
    pub const fn met_by(self, held: Rights) -> bool
    {
        match self
        {
            Self::Every(needed) => held.contains(needed),
            Self::Any(needed) => held.intersects(needed),
            Self::Nothing => true,
        }
    }

    /// Whether a set the need names is non-empty, as [`Need::Every`] and
    /// [`Need::Any`] ask: an empty one would admit every badge, which
    /// [`Need::Nothing`] says.
    const fn holds(self) -> bool
    {
        match self
        {
            Self::Every(needed) | Self::Any(needed) => needed.raw() != 0,
            Self::Nothing => true,
        }
    }
}

/// The least and the most of a count a row admits, each included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Count
{
    least: u8,
    most: u8,
}

impl Count
{
    /// Exactly `count`.
    #[must_use]
    pub const fn exactly(count: u8) -> Self
    {
        Self {
            least: count,
            most: count,
        }
    }

    /// From `least` to `most`; a table whose row has `least` above `most`
    /// fails the build ([`Table::new`]).
    #[must_use]
    pub const fn between(least: u8, most: u8) -> Self
    {
        Self { least, most }
    }

    /// The least count admitted.
    #[must_use]
    pub const fn least(self) -> u8
    {
        self.least
    }

    /// The most count admitted.
    #[must_use]
    pub const fn most(self) -> u8
    {
        self.most
    }

    /// Whether `count` is within the bounds.
    #[must_use]
    pub fn admits(self, count: usize) -> bool
    {
        (usize::from(self.least)..=usize::from(self.most)).contains(&count)
    }

    /// Whether the bounds are ordered and the most is at most `max`.
    const fn holds(self, max: usize) -> bool
    {
        self.least <= self.most && (self.most as usize) <= max
    }
}

/// The data words of a fault message: four, or five for a forward or a
/// redirect (docs/fault-handling.md § Fault Message).
pub const FAULT_WORDS: Count = Count::between(4, 5);

/// The mask of a row whose label has no packed fields: every bit is the
/// opcode's.
pub const WHOLE_LABEL: u64 = u64::MAX;

/// One operation of a protocol for one badge kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Row<Op>
{
    /// The protocol's operation, which the handler matches exhaustively.
    pub op: Op,
    /// A label is the row's when `label & mask == opcode`.
    pub opcode: u64,
    /// The label's bits that name the operation; the bits outside it are
    /// packed fields, which the operation's typed decoder reads.
    /// [`WHOLE_LABEL`] for a label with none.
    pub mask: u64,
    /// The one badge kind the row admits.
    pub kind: Kind,
    /// What the badge's rights field must hold.
    pub rights: Need,
    /// The least and the most data words the request carries.
    pub words: Count,
    /// The least and the most capabilities the request carries.
    pub caps: Count,
}

impl<Op> Row<Op>
{
    /// Whether `label` is the row's.
    #[must_use]
    pub const fn matches(&self, label: u64) -> bool
    {
        label & self.mask == self.opcode
    }

    /// Whether some label the row matches sets every bit of [`SHARED_LABELS`].
    const fn reaches_shared(&self) -> bool
    {
        self.opcode & self.mask & SHARED_LABELS == self.mask & SHARED_LABELS
    }

    /// Whether the row is consistent: its opcode inside its mask, a set its
    /// rights name non-empty, each count ordered and within its message
    /// limit, and no shared label reached but [`FAULT_LABEL`] whole, with the
    /// shape of a fault message ([`FAULT_WORDS`], no capability).
    const fn holds(&self) -> bool
    {
        let shape = self.opcode & !self.mask == 0
            && self.rights.holds()
            && self.words.holds(MSG_DATA_WORDS_MAX)
            && self.caps.holds(MSG_CAP_SLOTS_MAX);
        if !shape
        {
            return false;
        }
        if !self.reaches_shared()
        {
            return true;
        }
        self.opcode == FAULT_LABEL
            && self.mask == WHOLE_LABEL
            && self.words.least >= FAULT_WORDS.least
            && self.words.most <= FAULT_WORDS.most
            && self.caps.most == 0
    }

    /// Whether `self` and `other` admit one label for one kind.
    const fn overlaps(&self, other: &Self) -> bool
    {
        self.kind.code() == other.kind.code()
            && (self.opcode ^ other.opcode) & self.mask & other.mask == 0
    }
}

/// The row of a fault endpoint for faults arriving with badges of `kind`
/// whose rights meet `rights`: [`FAULT_LABEL`] whole, [`FAULT_WORDS`] and no
/// capability (docs/ipc-design.md § Fault endpoints).
#[must_use]
pub const fn fault_row<Op>(op: Op, kind: Kind, rights: Need) -> Row<Op>
{
    Row {
        op,
        opcode: FAULT_LABEL,
        mask: WHOLE_LABEL,
        kind,
        rights,
        words: FAULT_WORDS,
        caps: Count::exactly(0),
    }
}

/// A badge's fields as the gate reads them: its kind, its rights and its
/// identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decoded
{
    /// The badge's kind.
    pub kind: Kind,
    /// The badge's rights field.
    pub rights: Rights,
    /// The badge's identity.
    pub identity: u64,
}

/// How a table's endpoint lays out its badges: the decode of any badge into
/// its kind, rights and identity. An un-badged capability's badge, 0, decodes
/// to the kind its layout gives an un-badged capability, with no rights: kind
/// 0 under [`BadgeLayout`], and a kind of its own under a layout whose kind 0
/// is a badged capability, as `SERVICE` is under
/// `namespace_protocol::driver::DriverLayout`.
pub trait Layout
{
    /// The fields of `badge`.
    fn decode(badge: u64) -> Decoded;
}

/// The kind and rights layout of every verb-gated endpoint
/// ([`crate::badge`]).
#[derive(Clone, Copy, Debug)]
pub struct BadgeLayout;

impl Layout for BadgeLayout
{
    fn decode(badge: u64) -> Decoded
    {
        let badge = Badge::from_raw(badge);
        Decoded {
            kind: badge.kind(),
            rights: badge.rights(),
            identity: badge.identity(),
        }
    }
}

/// What the gate admitted a request as: the row's operation and the badge's
/// fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Admission<Op>
{
    /// The operation of the row that admitted the request.
    pub op: Op,
    /// The badge's fields.
    pub badge: Decoded,
}

/// A protocol's gate table: its rows, read through the badge layout `L`.
#[derive(Clone, Copy, Debug)]
pub struct Table<Op: 'static, L>
{
    rows: &'static [Row<Op>],
    layout: PhantomData<L>,
}

impl<Op: Copy, L: Layout> Table<Op, L>
{
    /// The table of `rows`.
    ///
    /// # Panics
    ///
    /// When a row does not hold (an opcode outside its mask, an empty set of
    /// rights under [`Need::Every`] or [`Need::Any`], a count unordered or
    /// past its message limit, a shared label other than a fault message's
    /// [`fault_row`]), or two rows of one kind match one label. A table is a
    /// constant, so the panic fails the build.
    #[must_use]
    pub const fn new(rows: &'static [Row<Op>]) -> Self
    {
        core::assert!(rows_hold(rows), "a gate table's rows do not hold");
        Self {
            rows,
            layout: PhantomData,
        }
    }

    /// The table's rows.
    #[must_use]
    pub const fn rows(&self) -> &'static [Row<Op>]
    {
        self.rows
    }

    /// Whether the table serves exactly `labels`: every label of `labels`
    /// has a row, and every row's opcode is a label of `labels`, but a
    /// [`FAULT_LABEL`] row's. A protocol asserts it at build time over the
    /// labels it defines.
    #[must_use]
    pub const fn serves_labels(&self, labels: &[u64]) -> bool
    {
        let mut rest = labels;
        while let Some((&label, tail)) = rest.split_first()
        {
            if !any_row_matches(self.rows, label)
            {
                return false;
            }
            rest = tail;
        }
        let mut rows = self.rows;
        while let Some((row, tail)) = rows.split_first()
        {
            if row.opcode != FAULT_LABEL && !contains(labels, row.opcode)
            {
                return false;
            }
            rows = tail;
        }
        true
    }

    /// Decide a request of `label`, badged `badge`, carrying `words` data
    /// words and `caps` capabilities, as docs/ipc-design.md § Admission
    /// orders the checks.
    ///
    /// # Errors
    ///
    /// The first [`Refusal`] that holds.
    pub fn admit(
        &self,
        label: u64,
        badge: u64,
        words: usize,
        caps: usize,
    ) -> Result<Admission<Op>, Refusal>
    {
        let badge = L::decode(badge);
        let mut matched = false;
        let mut found = None;
        for row in self.rows
        {
            if row.matches(label)
            {
                matched = true;
                if row.kind == badge.kind
                {
                    found = Some(row);
                    break;
                }
            }
        }
        let Some(row) = found
        else
        {
            return Err(
                if matched
                {
                    Refusal::WrongKind
                }
                else
                {
                    Refusal::UnknownLabel
                },
            );
        };
        if !row.rights.met_by(badge.rights)
        {
            return Err(Refusal::MissingRight);
        }
        if !row.words.admits(words)
        {
            return Err(Refusal::WordCount);
        }
        if !row.caps.admits(caps)
        {
            return Err(Refusal::CapCount);
        }
        Ok(Admission { op: row.op, badge })
    }
}

/// Whether some row of `rows` matches `label`.
const fn any_row_matches<Op>(rows: &[Row<Op>], label: u64) -> bool
{
    let mut rest = rows;
    while let Some((row, tail)) = rest.split_first()
    {
        if row.matches(label)
        {
            return true;
        }
        rest = tail;
    }
    false
}

/// Whether `labels` holds `label`.
const fn contains(labels: &[u64], label: u64) -> bool
{
    let mut rest = labels;
    while let Some((&first, tail)) = rest.split_first()
    {
        if first == label
        {
            return true;
        }
        rest = tail;
    }
    false
}

/// Whether every row of `rows` holds and no two of one kind match one label.
const fn rows_hold<Op>(rows: &[Row<Op>]) -> bool
{
    let mut rest = rows;
    while let Some((row, tail)) = rest.split_first()
    {
        if !row.holds()
        {
            return false;
        }
        let mut others = tail;
        while let Some((other, after)) = others.split_first()
        {
            if row.overlaps(other)
            {
                return false;
            }
            others = after;
        }
        rest = tail;
    }
    true
}

/// A request the gate admitted: the row's operation, the whole label, the
/// badge's identity, kind and rights, and the request's data words and
/// capabilities, whose counts are within the row's bounds. The handler owns
/// the capabilities and deletes each one it does not keep before its reply
/// or its next receive.
#[derive(Clone, Copy)]
pub struct Admitted<'m, Op>
{
    admission: Admission<Op>,
    msg: &'m IpcMessage,
}

impl<Op: core::fmt::Debug> core::fmt::Debug for Admitted<'_, Op>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result
    {
        f.debug_struct("Admitted")
            .field("admission", &self.admission)
            .field("label", &self.msg.label)
            .field("words", &self.msg.words())
            .field("caps", &self.msg.caps())
            .finish()
    }
}

impl<Op: Copy> Admitted<'_, Op>
{
    /// The operation of the row that admitted the request.
    #[must_use]
    pub const fn op(&self) -> Op
    {
        self.admission.op
    }

    /// The whole label, packed fields included.
    #[must_use]
    pub const fn label(&self) -> u64
    {
        self.msg.label
    }

    /// The badge's kind.
    #[must_use]
    pub const fn kind(&self) -> Kind
    {
        self.admission.badge.kind
    }

    /// The badge's rights field.
    #[must_use]
    pub const fn rights(&self) -> Rights
    {
        self.admission.badge.rights
    }

    /// The badge's identity.
    #[must_use]
    pub const fn identity(&self) -> u64
    {
        self.admission.badge.identity
    }

    /// Data word `idx`, as [`IpcMessage::word`] reads it: zero past the words
    /// the request carries, whose count is at least the row's least.
    ///
    /// # Panics
    ///
    /// As [`IpcMessage::word`], when `idx` is past `MSG_DATA_WORDS_MAX`.
    #[must_use]
    pub fn word(&self, idx: usize) -> u64
    {
        self.msg.word(idx)
    }

    /// The data words the request carries.
    #[must_use]
    pub fn words(&self) -> &[u64]
    {
        self.msg.words()
    }

    /// The bytes of the data words the request carries, as
    /// [`IpcMessage::data_bytes`] views them, for a decoder that reads a
    /// name in place.
    #[must_use]
    pub fn data_bytes(&self) -> &[u8]
    {
        self.msg.data_bytes()
    }

    /// The capabilities the request delivered.
    #[must_use]
    pub fn caps(&self) -> &[u64]
    {
        self.msg.caps()
    }
}

/// A request the gate refused, whose capabilities it deleted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refused
{
    label: u64,
    refusal: Refusal,
}

impl Refused
{
    /// Why the request was refused.
    #[must_use]
    pub const fn refusal(&self) -> Refusal
    {
        self.refusal
    }

    /// The reply to send: [`REQUEST_REFUSED`] with no capability and the
    /// refusal's code in data word 0, or, for a [`FAULT_LABEL`] message,
    /// [`FAULT_REPLY_KILL`], since the kernel reads any other reply to a
    /// fault-blocked thread as a resume, which would deliver the fault again
    /// (docs/ipc-design.md § Fault endpoints).
    #[must_use]
    pub fn reply(&self) -> IpcMessage
    {
        if self.label == FAULT_LABEL
        {
            IpcMessage::new(FAULT_REPLY_KILL)
        }
        else
        {
            IpcMessage::builder(REQUEST_REFUSED)
                .word(0, self.refusal.code())
                .build()
        }
    }
}

/// Check the received `msg` against `table` before any handler sees it.
///
/// # Errors
///
/// [`Refused`] when the table does not admit the request; every capability
/// it delivered is deleted first, and [`Refused::reply`] is the reply.
pub fn gate<'m, Op: Copy, L: Layout>(
    table: &Table<Op, L>,
    msg: &'m IpcMessage,
) -> Result<Admitted<'m, Op>, Refused>
{
    gate_with(table, msg, |cap| {
        // A delete that fails leaves nothing the gate can act on: the slot
        // is already empty or the CSpace gone.
        let _ = syscall::cap_delete(cap);
    })
}

/// [`gate`], deleting each capability of a refused request with `delete`.
pub(crate) fn gate_with<'m, Op: Copy, L: Layout>(
    table: &Table<Op, L>,
    msg: &'m IpcMessage,
    mut delete: impl FnMut(u64),
) -> Result<Admitted<'m, Op>, Refused>
{
    match table.admit(msg.label, msg.badge, msg.word_count(), msg.caps().len())
    {
        Ok(admission) => Ok(Admitted { admission, msg }),
        Err(refusal) =>
        {
            for &cap in msg.caps()
            {
                delete(cap);
            }
            Err(Refused {
                label: msg.label,
                refusal,
            })
        }
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    /// A request label served on two kinds, a masked label with packed fields
    /// above bit 15, and a fault row.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Op
    {
        Client,
        Handle,
        Packed,
        Fault,
    }

    const HANDLE: Kind = Kind::new::<1>();
    const R0: Rights = Rights::bit::<0>();
    const R1: Rights = Rights::bit::<1>();
    const R2: Rights = Rights::bit::<2>();

    const ROWS: [Row<Op>; 4] = [
        Row {
            op: Op::Client,
            opcode: 1,
            mask: WHOLE_LABEL,
            kind: Kind::CLIENT,
            rights: Need::Every(R0),
            words: Count::exactly(1),
            caps: Count::between(0, 1),
        },
        Row {
            op: Op::Handle,
            opcode: 1,
            mask: WHOLE_LABEL,
            kind: HANDLE,
            rights: Need::Nothing,
            words: Count::exactly(0),
            caps: Count::exactly(0),
        },
        Row {
            op: Op::Packed,
            opcode: 2,
            mask: PACKED_MASK,
            kind: Kind::CLIENT,
            rights: Need::Any(R1.union(R2)),
            words: Count::between(0, 2),
            caps: Count::exactly(0),
        },
        fault_row(Op::Fault, Kind::CLIENT, Need::Nothing),
    ];

    const TABLE: Table<Op, BadgeLayout> = Table::new(&ROWS);

    /// Bits 16 to 47 are the packed row's fields.
    const PACKED_MASK: u64 = !(0xFFFF_FFFF << 16);

    fn badge(kind: Kind, rights: Rights) -> u64
    {
        Badge::new(kind, rights, 7).unwrap().raw()
    }

    // Defect caught: checks made out of the order docs/ipc-design.md
    // § Admission gives, so a request refused for two reasons reports the
    // later one, or a row of the wrong kind or a later row admitting it.
    #[test]
    fn each_request_is_refused_for_the_first_check_that_fails()
    {
        let client = badge(Kind::CLIENT, R0);
        let bare = badge(Kind::CLIENT, Rights::NONE);
        let other = badge(Kind::new::<2>(), Rights::first::<12>());
        assert_eq!(TABLE.admit(0x40, client, 9, 9), Err(Refusal::UnknownLabel));
        assert_eq!(TABLE.admit(1, other, 9, 9), Err(Refusal::WrongKind));
        assert_eq!(TABLE.admit(1, bare, 9, 9), Err(Refusal::MissingRight));
        assert_eq!(TABLE.admit(1, client, 0, 9), Err(Refusal::WordCount));
        assert_eq!(TABLE.admit(1, client, 1, 2), Err(Refusal::CapCount));
        let admitted = TABLE.admit(1, client, 1, 1).unwrap();
        assert_eq!(admitted.op, Op::Client);
        assert_eq!(
            admitted.badge,
            Decoded {
                kind: Kind::CLIENT,
                rights: R0,
                identity: 7
            }
        );
        assert_eq!(
            TABLE
                .admit(1, badge(HANDLE, Rights::NONE), 0, 0)
                .map(|a| a.op),
            Ok(Op::Handle)
        );
    }

    // Defect caught: a masked row that compares the packed fields with its
    // opcode or ignores the bits its mask names, or an any-of need read as
    // every-of.
    #[test]
    fn a_masked_row_admits_any_packed_fields_and_any_of_its_rights()
    {
        let label = 2 | (0xABCD << 16);
        assert_eq!(
            TABLE
                .admit(label, badge(Kind::CLIENT, R2), 2, 0)
                .map(|a| a.op),
            Ok(Op::Packed)
        );
        assert_eq!(
            TABLE.admit(label, badge(Kind::CLIENT, R0), 2, 0),
            Err(Refusal::MissingRight)
        );
        assert_eq!(
            TABLE.admit(label | (1 << 48), badge(Kind::CLIENT, R2), 0, 0),
            Err(Refusal::UnknownLabel)
        );
        assert_eq!(
            TABLE.admit(label | (1 << 47), badge(Kind::CLIENT, R2), 0, 0),
            Ok(Admission {
                op: Op::Packed,
                badge: Decoded {
                    kind: Kind::CLIENT,
                    rights: R2,
                    identity: 7
                }
            })
        );
    }

    // Defect caught: a refused request whose capabilities stay in the
    // server's CSpace, or an admitted one whose capabilities the gate deletes
    // under the handler.
    #[test]
    fn a_refused_request_has_every_capability_deleted_and_an_admitted_one_none()
    {
        let mut msg = IpcMessage::builder(1).word(0, 5).cap(11).cap(12).build();
        msg.badge = badge(Kind::CLIENT, R0);
        let mut deleted = [0u64; 4];
        let mut count = 0;
        let refused = gate_with(&TABLE, &msg, |cap| {
            deleted[count] = cap;
            count += 1;
        });
        assert_eq!(refused.unwrap_err().refusal(), Refusal::CapCount);
        assert_eq!(&deleted[..count], &[11, 12]);

        let msg = IpcMessage::builder(1).word(0, 5).cap(13).build();
        let msg = IpcMessage {
            badge: badge(Kind::CLIENT, R0),
            ..msg
        };
        let mut count = 0;
        let admitted = gate_with(&TABLE, &msg, |_| count += 1).unwrap();
        assert_eq!(count, 0);
        assert_eq!(admitted.op(), Op::Client);
        assert_eq!(admitted.caps(), &[13]);
        assert_eq!(admitted.words(), &[5]);
        assert_eq!(admitted.identity(), 7);
    }

    // Defect caught: a refusal reply whose label or reason a client cannot
    // read back, or one that carries a capability.
    #[test]
    fn a_refusal_reply_carries_its_reason_and_no_capability()
    {
        for refusal in [
            Refusal::UnknownLabel,
            Refusal::WrongKind,
            Refusal::MissingRight,
            Refusal::WordCount,
            Refusal::CapCount,
        ]
        {
            let reply = Refused { label: 1, refusal }.reply();
            assert_eq!(reply.label, REQUEST_REFUSED);
            assert_eq!(reply.caps(), []);
            assert_eq!(refusal_of(&reply), Some(refusal));
        }
        assert_eq!(refusal_of(&IpcMessage::new(0)), None);
        assert_eq!(
            refusal_of(&IpcMessage::builder(REQUEST_REFUSED).word(0, 6).build()),
            None
        );
    }

    // Defect caught: a refused fault message answered with REQUEST_REFUSED,
    // which the kernel reads as a resume, so the fault is delivered again.
    #[test]
    fn a_refused_fault_message_is_answered_with_a_kill()
    {
        let mut msg = IpcMessage::builder(FAULT_LABEL)
            .words(0, &[1, 2, 3])
            .build();
        msg.badge = badge(Kind::CLIENT, Rights::NONE);
        let refused = gate_with(&TABLE, &msg, |_| {}).unwrap_err();
        assert_eq!(refused.refusal(), Refusal::WordCount);
        let reply = refused.reply();
        assert_eq!(reply.label, FAULT_REPLY_KILL);
        assert_eq!(reply.words(), []);
    }

    fn row(opcode: u64, mask: u64) -> Row<Op>
    {
        Row {
            op: Op::Client,
            opcode,
            mask,
            kind: Kind::CLIENT,
            rights: Need::Nothing,
            words: Count::exactly(0),
            caps: Count::exactly(0),
        }
    }

    // Defect caught: a table check that admits a row the gate would misread
    // (an opcode outside its mask, an empty need, a count past the message),
    // a request label among the shared labels, or two rows of one kind that
    // claim one label.
    #[test]
    fn a_table_whose_rows_contradict_does_not_hold()
    {
        assert!(rows_hold(&ROWS));
        assert!(!rows_hold(&[row(0x1_0001, 0xFFFF)]));
        assert!(!rows_hold(&[Row {
            rights: Need::Every(Rights::NONE),
            ..row(1, WHOLE_LABEL)
        }]));
        assert!(!rows_hold(&[Row {
            rights: Need::Any(Rights::NONE),
            ..row(1, WHOLE_LABEL)
        }]));
        assert!(!rows_hold(&[Row {
            words: Count::between(2, 1),
            ..row(1, WHOLE_LABEL)
        }]));
        assert!(!rows_hold(&[Row {
            words: Count::exactly(65),
            ..row(1, WHOLE_LABEL)
        }]));
        assert!(!rows_hold(&[Row {
            caps: Count::exactly(5),
            ..row(1, WHOLE_LABEL)
        }]));
        assert!(!rows_hold(&[row(REQUEST_REFUSED, WHOLE_LABEL)]));
        assert!(!rows_hold(&[row(0, 0xFFFF)]));
        assert!(!rows_hold(&[Row {
            caps: Count::exactly(1),
            ..fault_row(Op::Fault, Kind::CLIENT, Need::Nothing)
        }]));
        assert!(!rows_hold(&[row(3, WHOLE_LABEL), row(3, 0xFF)]));
        assert!(rows_hold(&[
            row(3, WHOLE_LABEL),
            Row {
                kind: HANDLE,
                ..row(3, WHOLE_LABEL)
            }
        ]));
    }

    // Defect caught: a label check that passes a protocol label with no row,
    // which every request of it would then find refused, or a row whose label
    // the protocol does not define (acceptance: a label constant without a
    // table row fails the build).
    #[test]
    fn a_label_without_a_row_fails_the_label_check()
    {
        assert!(TABLE.serves_labels(&[1, 2]));
        assert!(!TABLE.serves_labels(&[1, 2, 3]));
        assert!(!TABLE.serves_labels(&[1]));
    }

    // Defect caught: a reason code that does not decode back to its refusal.
    #[test]
    fn every_refusal_code_decodes_to_its_refusal_and_no_other_value_does()
    {
        for code in 0..=8
        {
            assert_eq!(
                Refusal::from_code(code).map(Refusal::code),
                (1..=5).contains(&code).then_some(code)
            );
        }
    }
}

/// Proofs of the gate's contract (`crate::property`, docs/testing.md
/// § Bounded verification) over sessiond's tables, the pilot's: its service
/// endpoint's, its stop endpoint's, its resolve endpoint's and its round
/// endpoints'; over vfsd's session-minter table; over logd's session-minter
/// and session-endpoint tables; over procmgr's handle table; and over an fs
/// driver's per-session endpoint table.
#[cfg(kani)]
mod proofs
{
    use crate::{fs_labels, procmgr_labels, property, sessiond_labels, vfsd_labels};

    /// Every label, badge, capability set and request of up to 6 data words is
    /// decided by the service table's first check that fails, its badge
    /// decoded at its bits, its capabilities deleted when it is refused, and
    /// its reply the refusal's. The longest loop is the byte compare of the
    /// admitted request's 6 data words with the message's, 48 bytes, so an
    /// unwind bound of 50 covers it and the search of the 6 rows and the walks
    /// of the 4 capabilities.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_service_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &sessiond_labels::SERVICE_TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// As [`every_service_request_is_decided_by_the_first_failing_check`],
    /// over the stop table's 2 rows.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_stop_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &sessiond_labels::STOP_TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// As [`every_service_request_is_decided_by_the_first_failing_check`],
    /// over the resolve table's one row.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_resolve_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &sessiond_labels::RESOLVE_TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// As [`every_service_request_is_decided_by_the_first_failing_check`],
    /// over the bootstrap table's one row.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_bootstrap_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &sessiond_labels::BOOTSTRAP_TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// As [`every_service_request_is_decided_by_the_first_failing_check`],
    /// over vfsd's session-minter table's 8 rows.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_minter_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &vfsd_labels::MINTER_TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// As [`every_service_request_is_decided_by_the_first_failing_check`],
    /// over logd's session-minter table's 2 rows.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_log_minter_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &crate::log_labels::MINTER_TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// As [`every_service_request_is_decided_by_the_first_failing_check`],
    /// over a session's log endpoint table's 16 rows.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_log_session_message_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &crate::log_labels::SESSION_TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// Every logd session-minter request of up to 4 data words, on any
    /// badge, that the minter table admits is read by
    /// `log_labels::decode_minter` as its badge's minter, its profile name of
    /// the name form, or refused with one of the decoder's codes
    /// (`property::log_minter_request_decodes`). 4 words hold every
    /// `OPEN_SESSION` whose profile name is at most 8 bytes and whose read
    /// scope names no owner; the longer names, the scopes' owners, and the
    /// read-back of each request as it was built, the fuzz target and
    /// the host tests reach. The longest loops are the name's check (at most
    /// 8 bytes) and the read of the scope's owners (at most 8); the search of
    /// the minter table's 2 rows and the copy of the name's word are shorter.
    /// An unwind bound of 9 covers them and no more, since each loop of a
    /// symbolic bound is unrolled to the bound.
    #[kani::proof]
    #[kani::unwind(9)]
    fn every_log_minter_request_is_read_as_its_minters()
    {
        let msg = property::any_message::<4>();
        let _ = property::log_minter_request_decodes(&msg, kani::any());
    }

    /// Every message of up to 4 data words, on any badge, that a session's
    /// log endpoint admits is a stream label, a reader's query or
    /// subscription on the session-reader kind, a crash report's
    /// `CRASH_ORIGIN`, or `END_SESSION`, each of its kind and shape
    /// (`property::log_session_endpoint_holds`). Apart from the minter's
    /// harness above, whose solver memory the two together pass. The longest
    /// loop is the search of the session table's 16 rows, so an unwind bound
    /// of 17 covers it and no more.
    #[kani::proof]
    #[kani::unwind(17)]
    fn every_log_session_message_is_read_as_its_kind()
    {
        property::log_session_endpoint_holds(&property::any_message::<4>(), kani::any());
    }

    /// As [`every_service_request_is_decided_by_the_first_failing_check`],
    /// over procmgr's handle table's 29 rows.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_handle_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &procmgr_labels::HANDLE_TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// Every session-minter request of up to 4 data words, on any badge, that
    /// the minter table admits is read by `vfsd_labels::decode_minter` as
    /// its badge's minter, or refused with one of the decoder's codes
    /// (`property::minter_request_decodes`). 4 words hold every request but
    /// a `PATH_ROOT` path past its first word, whose longer paths, and the
    /// read-back of each request as it was built, the fuzz target and the
    /// host tests reach. The longest loop is the byte compare of the 4 data
    /// words, 32 bytes, so an unwind bound of 40 covers it and the search of
    /// the 8 rows.
    #[kani::proof]
    #[kani::unwind(40)]
    fn every_minter_request_is_read_as_its_minters()
    {
        let _ = property::minter_request_decodes(&property::any_message::<4>(), kani::any());
    }

    /// As [`every_service_request_is_decided_by_the_first_failing_check`],
    /// over an fs driver's per-session endpoint table's 2 rows.
    #[kani::proof]
    #[kani::unwind(50)]
    fn every_endpoint_request_is_decided_by_the_first_failing_check()
    {
        property::request_gate_holds(
            &fs_labels::ENDPOINT_TABLE,
            &property::any_message::<6>(),
            kani::any(),
            kani::any(),
        );
    }

    /// Every un-badged per-session endpoint request of up to 2 data words
    /// that the table admits is read by `fs_labels::decode_endpoint` with
    /// its nonzero key and this build's version, or refused with one of the
    /// decoder's two codes, and read back as `fs_labels::endpoint_message`
    /// builds it (`property::fs_endpoint_request_reads_back`). 2 words hold
    /// every request. The longest loop is the byte compare of the 2 data
    /// words, 16 bytes, so an unwind bound of 20 covers it and the search of
    /// the 2 rows.
    #[kani::proof]
    #[kani::unwind(20)]
    fn every_endpoint_request_reads_back()
    {
        property::fs_endpoint_request_reads_back(&property::any_message::<2>());
    }

    /// Every message read as a driver's reply to a per-session endpoint
    /// request is done, refused or failed by its label, its data words and
    /// its caps alone (`property::fs_endpoint_reply_reads_what_it_carries`).
    /// The longest loop is the search of the 6 refusal codes, so an unwind
    /// bound of 10 covers it.
    #[kani::proof]
    #[kani::unwind(10)]
    fn every_endpoint_reply_reads_what_it_carries()
    {
        property::fs_endpoint_reply_reads_what_it_carries(&property::any_message::<4>());
    }

    /// An owner id's name, from any two words, is 32 lower-case hexadecimal
    /// digits that spell its bytes, and an owners notice and state read
    /// what they carry (`property::owner_name_spells_its_bytes`,
    /// `property::owners_wire_reads_what_it_carries`). The longest loop is
    /// the name's 32 digits, so an unwind bound of 40 covers it.
    #[kani::proof]
    #[kani::unwind(40)]
    fn every_owner_name_and_owners_word_reads_back()
    {
        let msg = property::any_message::<4>();
        property::owner_name_spells_its_bytes(&msg);
        property::owners_wire_reads_what_it_carries(&msg);
    }
}
