// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/logd/slot-table/src/lib.rs

//! logd's sender state, as pure host-tested logic: each sender's display
//! name and partial-line buffer, the history of completed text lines and
//! records logd keeps for every sender under one byte bound
//! ([`Bounds`]; the stored form is
//! `services/logd/docs/ipc-interface.md` § History), which is also the
//! journal logd's sinks read through their cursors, with the window that holds
//! a sender back while a `hold` sink has not written its entries ([`admit`];
//! § Hold window), the owner each entry is retained under, by which the byte
//! bound chooses what it drops (`services/logd/docs/ipc-interface.md`
//! § History), and the retired slots eviction leaves (§ Retired slots), which
//! logd's queries read (§ Queries), each device sink's place in the journal
//! ([`cursor`]), and its subscriptions ([`subscriptions`]; § Subscriptions).
//! Nothing here makes a syscall: logd's owner thread alone drives
//! it, with no lock.
//!
//! Slots are keyed by the kernel-delivered badge on every IPC message —
//! the same `u64` procmgr uses as the child's process badge and posts as
//! the correlator of the child's death to logd's death queue. Slot
//! eviction is driven by the death events logd drains
//! (`services/logd/docs/ipc-interface.md` § Wait-set).

pub mod cursor;
pub mod subscriptions;

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::ops::Bound;

use ipc::log_labels::{OwnerId, Scope};
use ipc::log_query::SlotIdentity;
use ipc::log_query::{
    ENTRY_RECORD, ENTRY_TEXT, HistoryEntryView, OriginEntry, SLOT_EVICTED_DEATH,
    SLOT_EVICTED_RESYNC, SLOT_LIVE, SLOT_PREVIOUS, SlotFields,
};
use ipc::log_record::{FieldSpan, RECORD_MAX_BYTES, Record, Span};
use ipc::procmgr_labels::{
    CREATE_APP_ENTRY_MAX, CREATE_APP_IDENTIFIER_MAX, ROOT_LABEL_MAX, RootScope,
};
use ipc::stream_labels::level_or_info;
use logd_codec::history::ENTRY_MAX_BYTES;
use logd_codec::instance::{NAME_COUNTERS, NameCount, NameCounters, stored_name};
pub use logd_codec::origin::{OriginClass, OwnerKey};
use logd_codec::query::HistoryRow;
pub use logd_codec::settings::Origin;
use logd_codec::settings::{Pace, Previous, Relayed};
pub use logd_codec::{LINE_BUF_SIZE, MAX_NAME_LEN};

/// The least bytes of history logd retains ([`Bounds::bytes`]), every live
/// and retired slot's entries together, each charged [`HistoryEntry::charge`]:
/// the bound on a machine of 512 MiB or less, and the bound logd starts with
/// when memmgr does not report the machine's RAM. Retaining an entry past the
/// bound drops one entry, as [`History`] chooses, until the new one fits, so
/// what the history holds is bounded whatever the number of senders, and a
/// logd restarted while memory is critical, whose every live sender is new to
/// it, holds no more. logd's budget node is a system-reserve node
/// (`services/logd/README.md` § Role), and the bound is 1/32 of the reserve
/// (`pool_total / 64`) at any size between the floor and the ceiling. A
/// retention tuning value that bounds no capacity: past it an entry is
/// dropped, never a sender.
pub const HISTORY_BYTES_MIN: usize = 256 * 1024;

/// The most bytes of history logd retains, on a machine of 4 GiB or more
/// ([`Bounds::for_ram`]).
pub const HISTORY_BYTES_MAX: usize = 2 * 1024 * 1024;

/// Bytes of RAM per byte of history between [`HISTORY_BYTES_MIN`] and
/// [`HISTORY_BYTES_MAX`].
pub const RAM_PER_HISTORY_BYTE: u64 = 2048;

/// The fewest entries a slot keeps at most, whatever the history's bytes
/// ([`Bounds::per_slot`]): the longest crash block, so a block is whole in the
/// slot of whichever sender logs it, the crash report's own or, after the
/// decline, the crash service's, which logd cannot tell from any other's. A
/// retention tuning value that bounds no capacity: past it the slot's oldest
/// entry is dropped, never a sender.
pub const PER_SLOT_HISTORY_MIN: usize = crash_report::MAX_LINES;

// A sender within its window, the error headroom included, never drops an
// entry of its own that a hold sink has not written.
const _: () = assert!(PER_SLOT_HISTORY_MIN >= 2 * HOLD_WINDOW);

/// Bytes of history per entry a slot keeps past [`PER_SLOT_HISTORY_MIN`]: one
/// sender logging without pause holds this share of the history's entries at
/// most, so it cannot drop the last lines of a quieter or a dead sender from
/// the history alone. A retention tuning value.
pub const HISTORY_BYTES_PER_SLOT_ENTRY: usize = 8 * 1024;

/// The most entries a slot keeps, at [`HISTORY_BYTES_MAX`].
pub const PER_SLOT_HISTORY_MAX: usize = HISTORY_BYTES_MAX / HISTORY_BYTES_PER_SLOT_ENTRY;

const _: () = assert!(PER_SLOT_HISTORY_MAX >= PER_SLOT_HISTORY_MIN);

/// Entries of one sender a `hold` sink may have unwritten before logd
/// refuses the sender's next message that completes a line
/// (`ipc::stream_labels::WINDOW_FULL`, [`admit`]); twice this for a message
/// at error or more severe. A pace tuning value that bounds no capacity: a
/// refused message is sent again by its sender once the sink has written
/// some of the sender's entries (`services/logd/docs/ipc-interface.md`
/// § Hold window).
pub const HOLD_WINDOW: usize = 16;

/// The history's two retention bounds, fixed when logd starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds
{
    /// Bytes of history retained, every slot's entries together.
    pub bytes: usize,
    /// Entries a slot keeps at most.
    pub per_slot: usize,
}

impl Bounds
{
    /// The bounds at the floor: [`HISTORY_BYTES_MIN`] and
    /// [`PER_SLOT_HISTORY_MIN`].
    pub const FLOOR: Self = Self {
        bytes: HISTORY_BYTES_MIN,
        per_slot: PER_SLOT_HISTORY_MIN,
    };

    /// The bounds of a machine of `ram_bytes` of RAM: its RAM over
    /// [`RAM_PER_HISTORY_BYTE`], within [`HISTORY_BYTES_MIN`] and
    /// [`HISTORY_BYTES_MAX`], and an entry a slot for each
    /// [`HISTORY_BYTES_PER_SLOT_ENTRY`] of them, at least
    /// [`PER_SLOT_HISTORY_MIN`].
    #[must_use]
    pub fn for_ram(ram_bytes: u64) -> Self
    {
        let share = usize::try_from(ram_bytes / RAM_PER_HISTORY_BYTE).unwrap_or(usize::MAX);
        let bytes = share.clamp(HISTORY_BYTES_MIN, HISTORY_BYTES_MAX);
        Self {
            bytes,
            per_slot: (bytes / HISTORY_BYTES_PER_SLOT_ENTRY).max(PER_SLOT_HISTORY_MIN),
        }
    }

    /// The bytes of history reserved to the system's origin: [`Self::bytes`]
    /// over [`SYSTEM_RESERVED_DIVISOR`].
    #[must_use]
    pub const fn system_reserved(&self) -> usize
    {
        self.bytes / SYSTEM_RESERVED_DIVISOR
    }
}

/// The part of [`Bounds::bytes`] reserved to the system's origin, as a
/// divisor: a quarter. The byte bound drops entries of the owner holding the
/// most bytes, the system's counted less this reserve
/// ([`History`]), so a session that fills the history drops its own entries
/// and leaves the system's, while the system holds less than its reserve
/// more than any session holds, unless a `hold` sink still owes every entry
/// of the owners ranked before it ([`History::victim`]). A retention tuning
/// value that bounds no capacity.
pub const SYSTEM_RESERVED_DIVISOR: usize = 4;

impl Default for Bounds
{
    fn default() -> Self
    {
        Self::FLOOR
    }
}

/// Number of evicted slots logd retains, with their names, for its queries;
/// their history counts toward the history's byte bound ([`Bounds`]). A retention tuning value
/// that bounds no capacity: retiring a slot into a full set drops one retired
/// slot and its history, never a live one, chosen by owner
/// ([`SlotTable::retire`]).
pub const RETIRED_SLOTS: usize = 64;

/// The part of [`RETIRED_SLOTS`] reserved to the system's origin: a quarter,
/// as of the history's bytes ([`SYSTEM_RESERVED_DIVISOR`]).
const RETIRED_SYSTEM_RESERVED: usize = RETIRED_SLOTS / SYSTEM_RESERVED_DIVISOR;

/// Number of evicted badges logd remembers, with or without a slot, so a
/// sender's message the owner received before the sender's eviction
/// and serves after it does not create its slot again
/// ([`SlotTable::sender_slot`]). A tuning value that bounds no capacity: past
/// it, such a message creates a live slot, which the next resync evicts, at the
/// latest the one [`RESYNC_SLOTS`] sets. Its cost, 1 KiB, is paid as evictions
/// occur.
pub const EVICTED_BADGES: usize = 128;

/// Number of slots the table makes from one resync to the next that
/// [`SlotTable::resync_due`] asks for: a tuning value that bounds no capacity.
/// A send capability can outlive its sender's death by any time, so a message
/// on one can make a slot no death evicts again; at most this many such slots,
/// and those made while a walk runs, wait for a resync.
pub const RESYNC_SLOTS: u64 = 128;

/// Most fields a record holds: each takes at least four payload bytes (a key
/// length, a one-byte key and a value length), after the message length.
const RECORD_FIELDS_MAX: usize = (RECORD_MAX_BYTES - 2) / 4;

/// What every entry is charged beside its bytes and field table: its key and
/// its value in the history map.
const ENTRY_FIXED_BYTES: usize = size_of::<u64>() + size_of::<HistoryEntry>();

/// The largest [`HistoryEntry::charge`]: a record of `RECORD_MAX_BYTES` with
/// the most fields.
const ENTRY_CHARGE_MAX: usize =
    ENTRY_FIXED_BYTES + ENTRY_MAX_BYTES + RECORD_FIELDS_MAX * size_of::<FieldSpan>();

// The history holds any one entry, so retaining one never drops it at once.
const _: () = assert!(ENTRY_CHARGE_MAX <= HISTORY_BYTES_MIN);

/// What a retained entry holds.
#[derive(Clone)]
pub enum EntryKind
{
    /// A text line from `STREAM_BYTES`.
    Text,
    /// A log record from `STREAM_RECORD`: the entry's bytes are its payload
    /// (`ipc::log_record`), and these spans into them its field table.
    Record
    {
        /// The message text.
        message: Span,
        /// Each field's key and value, in the sender's order. At most
        /// [`RECORD_FIELDS_MAX`].
        fields: Box<[FieldSpan]>,
    },
}

impl EntryKind
{
    /// The kind code a `QUERY_HISTORY` entry carries.
    const fn wire(&self) -> u8
    {
        match self
        {
            Self::Text => ENTRY_TEXT,
            Self::Record { .. } => ENTRY_RECORD,
        }
    }
}

/// One retained completed entry, written when the line flushes or the record
/// arrives. Its `seq` is its key in [`History`].
#[derive(Clone)]
pub struct HistoryEntry
{
    /// The sender's badge.
    pub badge: u64,
    /// The stamp, microseconds since boot: for a sender's line, the time it
    /// was emitted, its receipt (`system_info(ElapsedUs)`) less the age its
    /// sender claimed; for a kernel line, the kernel's own time; for a
    /// previous boot's entry, that boot's clock.
    pub us: u64,
    /// The serial of the sender's slot when the entry was retained
    /// ([`Slot::serial`]); set by [`History`] as it retains the entry.
    pub serial: u64,
    /// The slot's name generation when the entry was retained
    /// ([`Slot::generation`]); set by [`History`] as it retains the entry.
    pub generation: u32,
    /// The entry's level, an `ipc::stream_labels::LEVEL_*` code: its RFC 5424
    /// severity, 0 to 7.
    pub level: u64,
    /// Whether the entry is a text line or a record, with a record's field
    /// table.
    pub kind: EntryKind,
    /// A text line's bytes, no trailing `\n`, at most [`LINE_BUF_SIZE`];
    /// or a record's payload, at most `ipc::log_record::RECORD_MAX_BYTES`.
    pub bytes: Box<[u8]>,
    /// Where the entry came from.
    pub origin: Origin,
    /// The owner the entry is retained under: the origin class and owner of
    /// its slot ([`Slot::owner`]), fixed when the entry is retained, so it
    /// outlasts the session's record; a previous boot's entry's is the one
    /// its persistent store record carries. Set by [`History`] as it retains
    /// the entry.
    pub owner: OwnerKey,
    /// The session reference of the entry's slot when it was retained
    /// ([`SlotOrigin::session`]): 0 for the system's origin and an entry of
    /// no origin; a previous boot's entry of a session's origin takes its
    /// previous origin's ([`SlotTable::slot_rows`]). Set by [`History`] as
    /// it retains the entry.
    pub session: u32,
}

impl HistoryEntry
{
    /// The bytes the entry counts toward [`Bounds::bytes`]: its key and value
    /// in the history map, its bytes, and its field table. Fixed once the
    /// entry is built, so retaining and dropping it count the same.
    fn charge(&self) -> usize
    {
        let fields = match &self.kind
        {
            EntryKind::Text => 0,
            EntryKind::Record { fields, .. } => size_of_val::<[FieldSpan]>(fields),
        };
        ENTRY_FIXED_BYTES
            .saturating_add(self.bytes.len())
            .saturating_add(fields)
    }
}

/// What logd knows of a sender slot's app identity
/// (`services/logd/docs/sinks.md` § Sender identity): what procmgr's
/// `QUERY_SENDER_IDENTITY` answered for the process that held the slot's
/// badge when logd made the slot, as `QUERY_SLOT_IDENTITY` reports it
/// ([`Self::view`]).
#[derive(Debug, Default, PartialEq, Eq)]
pub enum SenderIdentity
{
    /// Not asked: the slot came from another logd instance (the handover),
    /// or its sender has sent nothing to this instance since it was made.
    /// Reported unknown.
    #[default]
    Unasked,
    /// Asked of procmgr for the moment `at_us`, the slot's creation, in
    /// microseconds since boot; reported pending.
    Asking
    {
        at_us: u64
    },
    /// To ask for the moment `at_us`, which logd's queue of asks was full to
    /// hold; reported unknown until a `QUERY_SLOT_IDENTITY` of the slot
    /// queues it.
    Unqueued
    {
        at_us: u64
    },
    /// procmgr knew no process that held the badge at that moment, or the ask
    /// failed; reported unknown.
    Unknown,
    /// The sender was not created from an app, or is not a process.
    NoApp,
    /// The identity procmgr recorded.
    Recorded(StoredIdentity),
}

impl SenderIdentity
{
    /// The identity as a `QUERY_SLOT_IDENTITY` reply carries it.
    #[must_use]
    pub fn view(&self) -> SlotIdentity<'_>
    {
        match self
        {
            Self::Asking { .. } => SlotIdentity::Pending,
            Self::Unasked | Self::Unqueued { .. } | Self::Unknown => SlotIdentity::Unknown,
            Self::NoApp => SlotIdentity::NoApp,
            Self::Recorded(stored) => stored.view(),
        }
    }
}

/// A recorded app identity held by a slot: the flags, the root's scope, and
/// the root's label, the identifier and the entry's name in one allocation of
/// at most [`STORED_IDENTITY_MAX_BYTES`].
#[derive(Debug, PartialEq, Eq)]
pub struct StoredIdentity
{
    flags: u8,
    scope: u8,
    label_len: u8,
    identifier_len: u8,
    /// The label, the identifier and the entry's name, in that order.
    bytes: Box<[u8]>,
}

/// The most bytes a [`StoredIdentity`]'s allocation holds: the longest root
/// label, identifier and entry name.
pub const STORED_IDENTITY_MAX_BYTES: usize =
    ROOT_LABEL_MAX + CREATE_APP_IDENTIFIER_MAX + CREATE_APP_ENTRY_MAX;

impl StoredIdentity
{
    /// The stored form of `identity`, a recorded one. `None` for another
    /// state, flags or a scope past a byte, names past their longest, or no
    /// memory for the bytes.
    #[must_use]
    pub fn new(identity: &SlotIdentity<'_>) -> Option<Self>
    {
        let SlotIdentity::Recorded {
            flags,
            root,
            identifier,
            entry,
        } = *identity
        else
        {
            return None;
        };
        if root.label.len() > ROOT_LABEL_MAX
            || identifier.len() > CREATE_APP_IDENTIFIER_MAX
            || entry.len() > CREATE_APP_ENTRY_MAX
        {
            return None;
        }
        // Each is bounded above, so the sum is at most
        // `STORED_IDENTITY_MAX_BYTES`.
        let len = root
            .label
            .len()
            .saturating_add(identifier.len())
            .saturating_add(entry.len());
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(len).ok()?;
        bytes.extend_from_slice(root.label);
        bytes.extend_from_slice(identifier);
        bytes.extend_from_slice(entry);
        Some(Self {
            flags: u8::try_from(flags).ok()?,
            scope: u8::try_from(root.scope).ok()?,
            label_len: u8::try_from(root.label.len()).ok()?,
            identifier_len: u8::try_from(identifier.len()).ok()?,
            bytes: bytes.into_boxed_slice(),
        })
    }

    /// The identity as a `QUERY_SLOT_IDENTITY` reply carries it.
    #[must_use]
    pub fn view(&self) -> SlotIdentity<'_>
    {
        let (label, rest) = self
            .bytes
            .split_at_checked(usize::from(self.label_len))
            .unwrap_or_default();
        let (identifier, entry) = rest
            .split_at_checked(usize::from(self.identifier_len))
            .unwrap_or_default();
        SlotIdentity::Recorded {
            flags: u64::from(self.flags),
            root: RootScope {
                scope: u64::from(self.scope),
                label,
            },
            identifier,
            entry,
        }
    }
}

/// Per-sender bucket. Stores the display name registered via
/// `STREAM_REGISTER_NAME` and its instance number, the in-progress line
/// buffer and its level, and the sequence numbers of the sender's entries in
/// the [`History`].
#[derive(Default)]
pub struct Slot
{
    /// The display name, in its stored form
    /// (`logd_codec::instance::stored_name`); set only through
    /// [`SlotTable::register_name`] and [`SlotTable::install_from_handover`],
    /// which count it in [`Self::generation`].
    name: Vec<u8>,
    /// The instance number of the name (`logd_codec::instance`); 0 while
    /// the slot has no name.
    instance: u32,
    /// The slot serial (`services/logd/docs/sinks.md` § The record): from 1,
    /// one per slot the table creates, never reused within the logd instance.
    serial: u64,
    /// The name generation: the names the slot registered, from 0; it stops at
    /// `u32::MAX`, and the name with it ([`Self::set_name`]). A
    /// registration of the slot's current name is none.
    generation: u32,
    /// The slot's origin, set when the table creates it
    /// ([`SlotTable::origin_slot`]).
    origin: SlotOrigin,
    /// The owner the slot's entries are retained under: the system's for a
    /// slot of the system's origin, its session's class and owner for one of
    /// a session's, and for a previous boot's slot the one its entries'
    /// records carry. Set when the table creates the slot.
    owner: OwnerKey,
    /// What logd knows of the sender's app identity; kept when the slot is
    /// retired, so a retired slot reports it too.
    pub identity: SenderIdentity,
    pub partial: Vec<u8>,
    /// Level of the in-progress line: that of the `STREAM_BYTES` message
    /// that carried its first byte. Meaningful only once that byte has
    /// arrived ([`Self::begin_byte`]).
    pub partial_level: u64,
    /// The `seq` of each of the sender's last [`Bounds::per_slot`] entries,
    /// oldest first. An entry [`Bounds::bytes`] has dropped since keeps its
    /// number here until the slot's later entries push it out.
    seqs: VecDeque<u64>,
}

impl Slot
{
    /// The display name; empty for a slot that registered none.
    #[must_use]
    pub fn name(&self) -> &[u8]
    {
        &self.name
    }

    /// The instance number of the name; 0 for a slot that registered none.
    #[must_use]
    pub const fn instance(&self) -> u32
    {
        self.instance
    }

    /// The slot serial.
    #[must_use]
    pub const fn serial(&self) -> u64
    {
        self.serial
    }

    /// The name generation.
    #[must_use]
    pub const fn generation(&self) -> u32
    {
        self.generation
    }

    /// The slot's origin.
    #[must_use]
    pub const fn origin(&self) -> SlotOrigin
    {
        self.origin
    }

    /// The owner the slot's entries are retained under.
    #[must_use]
    pub const fn owner(&self) -> OwnerKey
    {
        self.owner
    }

    /// Make `name`, truncated to `MAX_NAME_LEN` bytes, the slot's name with
    /// the instance number `instance` takes, and count it in its generation.
    /// Nothing changes for the slot's current name, or for a slot whose
    /// generation is at `u32::MAX` ([`Self::relabel`]); `instance` is called
    /// only when the name is set.
    fn set_name(&mut self, name: &[u8], instance: impl FnOnce(&[u8]) -> u32)
    {
        let name = name.get(..MAX_NAME_LEN).unwrap_or(name);
        if self.name == name || self.generation == u32::MAX
        {
            return;
        }
        self.relabel(name, instance(name));
    }

    /// Make `name`, truncated to `MAX_NAME_LEN` bytes, with the instance
    /// number `instance` another receiver gave it (the handover), the slot's
    /// label, unless it is already: a slot that init-logd renamed and named
    /// back before it sent the slot again holds the name under an older
    /// number.
    fn install_label(&mut self, name: &[u8], instance: u32)
    {
        let name = name.get(..MAX_NAME_LEN).unwrap_or(name);
        if self.name == name && self.instance == instance
        {
            return;
        }
        self.relabel(name, instance);
    }

    /// Set the slot's name and instance number and count the change in its
    /// generation, unless the generation is at `u32::MAX`: such a slot keeps
    /// its name, number and generation, so the count never wraps and a reader
    /// never takes a newer name for an older one.
    fn relabel(&mut self, name: &[u8], instance: u32)
    {
        let Some(generation) = self.generation.checked_add(1)
        else
        {
            return;
        };
        self.generation = generation;
        self.name.clear();
        self.name.extend_from_slice(name);
        self.instance = instance;
    }

    /// Note that the next byte, a line byte or the newline that ends the
    /// line, arrived in a message at `level`; it sets the line's level when
    /// it is the line's first.
    pub fn begin_byte(&mut self, level: u64)
    {
        if self.partial.is_empty()
        {
            self.partial_level = level;
        }
    }
}

/// The number of lines a `STREAM_BYTES` message of `bytes` completes for a
/// slot whose partial line holds `partial` bytes: one per newline, and one
/// each time the partial line reaches [`LINE_BUF_SIZE`], as logd's
/// consumption of the message completes them.
#[must_use]
pub fn lines_completed(partial: usize, bytes: &[u8]) -> usize
{
    let mut len = partial;
    let mut lines = 0usize;
    for &b in bytes
    {
        if b == b'\n'
        {
            lines = lines.saturating_add(1);
            len = 0;
        }
        else if len < LINE_BUF_SIZE
        {
            len = len.saturating_add(1);
            if len == LINE_BUF_SIZE
            {
                lines = lines.saturating_add(1);
                len = 0;
            }
        }
    }
    lines
}

/// The most sinks the history keeps a [`Mark`] for: logd's device sinks.
pub const MARKS: usize = 2;

/// A sink's place in the history and what of it the sink shows, which the
/// history reads to keep the entries a `hold` sink has not written, to count
/// the entries a sender's window holds, and to count each sink's drops
/// (`services/logd/docs/sinks.md` § Pace, § Drops). A sink whose level is
/// `off`, or that the bootstrap carried no class for, has none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mark
{
    /// The `seq` of the next entry the sink writes or passes.
    pub from: u64,
    /// The entry the sink's writer has copied and is writing, whose
    /// eviction is no drop of the sink's.
    pub taken: Option<u64>,
    /// The least severe level the sink shows, an
    /// `ipc::stream_labels::LEVEL_*` code.
    pub least: u64,
    /// Whether the sink shows `relayed` entries.
    pub relayed: Relayed,
    /// Whether the sink shows `previous` entries.
    pub previous: Previous,
    /// The sink's pace: a `hold` sink's mark keeps the entries it shows and
    /// has not written.
    pub pace: Pace,
}

impl Mark
{
    /// Whether the sink shows `entry`: at or above its level, and, for a
    /// `relayed` or a `previous` entry, only when it shows those.
    #[must_use]
    pub fn shows(&self, entry: &HistoryEntry) -> bool
    {
        level_or_info(entry.level) <= self.least
            && match entry.origin
            {
                Origin::Live => true,
                Origin::Relayed => self.relayed == Relayed::Show,
                Origin::Previous => self.previous == Previous::Show,
            }
    }

    /// Whether the sink still owes entry `seq`: it shows it and has not
    /// reached it.
    fn owes(&self, seq: u64, entry: &HistoryEntry) -> bool
    {
        seq >= self.from && self.shows(entry)
    }
}

/// Whether logd takes a message of a sender's ([`admit`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit
{
    /// The message is consumed.
    Accept,
    /// The message is refused with `ipc::stream_labels::WINDOW_FULL` and
    /// nothing of it is consumed: it would take the sender's unwritten
    /// entries this many past its window.
    Refuse
    {
        excess: usize
    },
}

/// Whether a message at `level` that completes `lines` lines is taken from a
/// sender with `unwritten` entries a holding `hold` sink has not written
/// ([`History::unwritten`]): refused when it would take the count past
/// [`HOLD_WINDOW`], or twice that at error or more severe; taken when the
/// count stays within it, always from a sender with nothing unwritten, so a
/// message that completes more lines than the window holds is taken from an
/// empty window, and always when the message completes no line.
#[must_use]
pub fn admit(unwritten: usize, lines: usize, level: u64) -> Admit
{
    let window = if level <= ipc::stream_labels::LEVEL_ERROR
    {
        HOLD_WINDOW.saturating_mul(2)
    }
    else
    {
        HOLD_WINDOW
    };
    let after = unwritten.saturating_add(lines);
    if unwritten == 0 || lines == 0 || after <= window
    {
        Admit::Accept
    }
    else
    {
        Admit::Refuse {
            excess: after.saturating_sub(window),
        }
    }
}

/// The completed entries of every live and retired slot, by `seq`, the
/// bytes they are charged ([`Bounds`]), in all and by owner and session,
/// and each sink's [`Mark`]: logd's journal, which each sink reads through
/// a cursor of its own (`services/logd/docs/sinks.md` § Cursor and order).
#[derive(Default)]
pub struct History
{
    /// Entries by logd-wide arrival sequence, so the first is the oldest.
    entries: BTreeMap<u64, HistoryEntry>,
    /// The sum of the entries' [`HistoryEntry::charge`], at most
    /// [`Bounds::bytes`].
    bytes: usize,
    /// The sum of the entries' charges by their [`HistoryEntry::owner`]; an
    /// owner with no entry has no row, so the rows are at most the entries.
    owners: BTreeMap<OwnerKey, usize>,
    /// The sum of the entries' charges by their owner and
    /// [`HistoryEntry::session`]; a session with no entry has no row.
    sessions: BTreeMap<(OwnerKey, u32), usize>,
    /// The `seq` the next retained entry takes. A `u64` counting one per
    /// retained entry does not wrap.
    next_seq: u64,
    /// The retention bounds.
    bounds: Bounds,
    /// Each sink's mark, by the sink's index; `None` for a sink with none.
    /// A `hold` sink's keeps the entries it shows from its `from` on from
    /// the eviction [`Bounds::bytes`] makes while another is left
    /// ([`Self::victim`]), and those are the ones a sender's window counts
    /// ([`Self::unwritten`]).
    marks: [Option<Mark>; MARKS],
    /// The entries each sink owed that the history evicted since the sink
    /// last took the count ([`Self::take_evicted`]): its drops.
    evicted: [u64; MARKS],
}

impl History
{
    /// Retain a completed text line of `slot`, the slot of sender `badge`,
    /// and return its `seq`.
    pub fn push_text(
        &mut self,
        slot: &mut Slot,
        badge: u64,
        us: u64,
        level: u64,
        bytes: &[u8],
    ) -> u64
    {
        self.push(
            slot,
            HistoryEntry {
                badge,
                serial: 0,
                generation: 0,
                us,
                level,
                kind: EntryKind::Text,
                bytes: bytes.into(),
                origin: Origin::Live,
                owner: OwnerKey::SYSTEM,
                session: 0,
            },
        )
    }

    /// Retain a record, with its field table, of `slot`, the slot of sender
    /// `badge`, and return its `seq`.
    pub fn push_record(
        &mut self,
        slot: &mut Slot,
        badge: u64,
        us: u64,
        level: u64,
        record: &Record<'_>,
    ) -> u64
    {
        self.push(slot, record_entry(badge, us, level, record, Origin::Live))
    }

    /// Retain `entry` as `slot`'s newest, under the next `seq`, and return
    /// that `seq`: while the slot holds [`Bounds::per_slot`], drop its
    /// oldest entry no `hold` sink keeps ([`Self::kept`]), then entries
    /// ([`Self::victim`]) until the new one fits in [`Bounds::bytes`]. A
    /// window counts only the entries a holding sink shows, so a sender's
    /// lines below every `hold` sink's level are not paced, and they must not
    /// push out its own lines a sink has still to write; when every entry of
    /// the slot is kept, its oldest goes. The slot of a sender no window holds
    /// back ([`unwindowed`]) instead keeps the entries a `hold` sink shows
    /// and has not written past [`Bounds::per_slot`], within
    /// [`Bounds::bytes`]: nothing else paces it to the sink, and the kernel's
    /// records are acknowledged once written.
    fn push(&mut self, slot: &mut Slot, entry: HistoryEntry) -> u64
    {
        let keep_unwritten = unwindowed(entry.badge);
        while slot.seqs.len() >= self.bounds.per_slot
        {
            let free = slot.seqs.iter().position(|&seq| {
                self.entries
                    .get(&seq)
                    .is_none_or(|held| !self.kept(seq, held))
            });
            let index = match free
            {
                Some(index) => index,
                None if keep_unwritten => break,
                None => 0,
            };
            let Some(seq) = slot.seqs.remove(index)
            else
            {
                break;
            };
            self.remove(seq);
        }
        self.place(slot, entry)
    }

    /// Retain `entry` as `slot`'s newest, under the next `seq`, and return
    /// that `seq`, with no bound on the slot's entries: drop entries
    /// ([`Self::victim`]) until it fits in [`Bounds::bytes`].
    fn place(&mut self, slot: &mut Slot, mut entry: HistoryEntry) -> u64
    {
        entry.serial = slot.serial;
        entry.generation = slot.generation;
        entry.owner = slot.owner;
        entry.session = slot.origin.session;
        self.make_room(entry.charge());
        let seq = self.next_seq;
        self.next_seq = seq.saturating_add(1);
        // At most `bounds.bytes` after `make_room`, which the const assert on
        // `ENTRY_CHARGE_MAX` lets every entry reach.
        self.charge((entry.owner, entry.session), entry.charge(), 0);
        self.entries.insert(seq, entry);
        slot.seqs.push_back(seq);
        seq
    }

    /// Drop entries ([`Self::victim`]) until `charge` more bytes fit in
    /// [`Bounds::bytes`], or none is left.
    fn make_room(&mut self, charge: usize)
    {
        while self.bytes.saturating_add(charge) > self.bounds.bytes
        {
            let Some(seq) = self.victim()
            else
            {
                break;
            };
            self.remove(seq);
        }
    }

    /// Count `added` more bytes and `dropped` fewer for an entry of `owner`
    /// and `session` ([`HistoryEntry::owner`], [`HistoryEntry::session`]),
    /// in all and in the owner's and the session's rows, a row going when it
    /// reaches 0.
    fn charge(&mut self, (owner, session): (OwnerKey, u32), added: usize, dropped: usize)
    {
        self.bytes = self.bytes.saturating_add(added).saturating_sub(dropped);
        let key = (owner, session);
        let held = self.owners.entry(owner).or_insert(0);
        *held = held.saturating_add(added).saturating_sub(dropped);
        if *held == 0
        {
            self.owners.remove(&owner);
        }
        let session = self.sessions.entry(key).or_insert(0);
        *session = session.saturating_add(added).saturating_sub(dropped);
        if *session == 0
        {
            self.sessions.remove(&key);
        }
    }

    /// The entry [`Bounds::bytes`] drops next
    /// (`services/logd/docs/ipc-interface.md` § History). The owners rank by
    /// the bytes they hold, the system's origin counted at its bytes less its
    /// reserve ([`Bounds::system_reserved`]), any other owner ranked over the
    /// system at equal bytes, and among the others the owner of the newest
    /// entry first, so two owners at equal bytes drop by turns as they log;
    /// and each owner's sessions by the bytes they
    /// hold, the lower reference at equal bytes. The entry dropped is the
    /// oldest no `hold` sink keeps ([`Self::kept`]) of the first session in
    /// that order holding one, so a kept entry goes only once none is left
    /// unkept; then it is the oldest of the first session's badge with the
    /// most entries, so the sender that fills the session's share loses its
    /// own. An owner that fills the history so drops its own entries, those
    /// of its busiest session first, and never another's while it holds more
    /// and one of its own is unkept; the entries of a previous boot's owner
    /// are one session of it.
    fn victim(&self) -> Option<u64>
    {
        let reserved = self.bounds.system_reserved();
        let newest = self.entries.last_key_value().map(|(_, entry)| entry.owner);
        let mut owners: Vec<(OwnerKey, usize)> = self
            .owners
            .iter()
            .map(|(&key, &bytes)| (key, bytes))
            .collect();
        owners.sort_by_key(|&(key, bytes)| {
            let system = key == OwnerKey::SYSTEM;
            let counted = if system
            {
                bytes.saturating_sub(reserved)
            }
            else
            {
                bytes
            };
            core::cmp::Reverse((counted, !system, Some(key) == newest))
        });
        let mut order: Vec<(OwnerKey, u32)> = Vec::with_capacity(self.sessions.len());
        for &(owner, _) in &owners
        {
            let mut sessions: Vec<(u32, usize)> = self
                .sessions
                .range((owner, 0)..=(owner, u32::MAX))
                .map(|(&(_, session), &bytes)| (session, bytes))
                .collect();
            sessions.sort_by_key(|&(session, bytes)| (core::cmp::Reverse(bytes), session));
            order.extend(sessions.into_iter().map(|(session, _)| (owner, session)));
        }
        let first = *order.first()?;
        let rank: HashMap<(OwnerKey, u32), usize> =
            order.iter().enumerate().map(|(i, &key)| (key, i)).collect();
        // One pass in `seq` order: the oldest unkept entry of the best-ranked
        // session holding one, stopping once the first session's is found,
        // and the badge counts of the first session for when none is.
        let mut best: Option<(usize, u64)> = None;
        let mut counts: HashMap<u64, (usize, u64)> = HashMap::new();
        for (&seq, entry) in &self.entries
        {
            let key = (entry.owner, entry.session);
            let Some(&at) = rank.get(&key)
            else
            {
                continue;
            };
            if best.is_none_or(|(b, _)| at < b) && !self.kept(seq, entry)
            {
                best = Some((at, seq));
                if at == 0
                {
                    break;
                }
            }
            if key == first
            {
                let count = counts.entry(entry.badge).or_insert((0, seq));
                count.0 = count.0.saturating_add(1);
            }
        }
        if let Some((_, seq)) = best
        {
            return Some(seq);
        }
        counts
            .values()
            .max_by_key(|&&(count, seq)| (count, core::cmp::Reverse(seq)))
            .map(|&(_, seq)| seq)
    }

    /// Whether a `hold` sink keeps entry `seq` from eviction: it shows it
    /// and has not written it.
    fn kept(&self, seq: u64, entry: &HistoryEntry) -> bool
    {
        self.marks
            .iter()
            .flatten()
            .any(|mark| mark.pace == Pace::Hold && mark.owes(seq, entry))
    }

    /// Drop entry `seq`, when the history still holds it, counting it as
    /// dropped for each sink that owed it but for the one writing it
    /// ([`Mark::taken`]).
    fn remove(&mut self, seq: u64)
    {
        if let Some(entry) = self.entries.remove(&seq)
        {
            self.charge((entry.owner, entry.session), 0, entry.charge());
            for (mark, evicted) in self.marks.iter().zip(&mut self.evicted)
            {
                if let Some(mark) = mark
                    && mark.taken != Some(seq)
                    && mark.owes(seq, &entry)
                {
                    *evicted = evicted.saturating_add(1);
                }
            }
        }
    }

    /// Whether a `hold` sink keeps an entry of `slot` ([`Self::kept`]). Only
    /// an entry from such a sink's place on can be, so the walk ends there.
    fn keeps_of(&self, slot: &Slot) -> bool
    {
        let holding = self.marks.iter().flatten().filter(|m| m.pace == Pace::Hold);
        let Some(from) = holding.map(|mark| mark.from).min()
        else
        {
            return false;
        };
        slot.seqs
            .iter()
            .rev()
            .take_while(|&&seq| seq >= from)
            .any(|&seq| {
                self.entries
                    .get(&seq)
                    .is_some_and(|entry| self.kept(seq, entry))
            })
    }

    /// Drop every entry of `slot`, a slot leaving the table.
    fn forget(&mut self, slot: &Slot)
    {
        for &seq in &slot.seqs
        {
            self.remove(seq);
        }
    }

    /// Number of entries retained.
    #[must_use]
    pub fn len(&self) -> usize
    {
        self.entries.len()
    }

    /// Whether no entry is retained.
    #[must_use]
    pub fn is_empty(&self) -> bool
    {
        self.entries.is_empty()
    }

    /// The bytes the retained entries are charged, at most
    /// [`Bounds::bytes`].
    #[must_use]
    pub fn bytes(&self) -> usize
    {
        self.bytes
    }

    /// The bytes the retained entries of `owner` are charged.
    #[must_use]
    pub fn owner_bytes(&self, owner: &OwnerKey) -> usize
    {
        self.owners.get(owner).copied().unwrap_or(0)
    }

    /// The `seq` the next retained entry takes: the number of entries
    /// retained so far.
    #[must_use]
    pub fn next_seq(&self) -> u64
    {
        self.next_seq
    }

    /// Set sink `index`'s mark, `None` for a sink with none, which also
    /// forgets the drops it has not taken: a sink turned `off` counts none.
    pub fn set_mark(&mut self, index: usize, mark: Option<Mark>)
    {
        if let Some(slot) = self.marks.get_mut(index)
        {
            *slot = mark;
        }
        if mark.is_none()
            && let Some(evicted) = self.evicted.get_mut(index)
        {
            *evicted = 0;
        }
    }

    /// Sink `index`'s mark.
    #[must_use]
    pub fn mark(&self, index: usize) -> Option<Mark>
    {
        self.marks.get(index).copied().flatten()
    }

    /// The entries sink `index` owed that the history evicted since the sink
    /// last took the count, its drops; the count starts again from 0.
    pub fn take_evicted(&mut self, index: usize) -> u64
    {
        self.evicted.get_mut(index).map_or(0, core::mem::take)
    }

    /// The oldest entry retained at or after `seq`, with its own `seq`: a
    /// sink's next entry from its cursor. Its `seq` less `seq` is the
    /// number of entries dropped before the sink reached them, since `seq`
    /// is dense.
    #[must_use]
    pub fn entry_from(&self, seq: u64) -> Option<(u64, &HistoryEntry)>
    {
        self.entries.range(seq..).next().map(|(&s, e)| (s, e))
    }

    /// The entries retained before `seq`, newest first: the walk back from an
    /// emergency entry (`services/logd/docs/sinks.md` § Device sinks).
    pub fn before(&self, seq: u64) -> impl Iterator<Item = (u64, &HistoryEntry)>
    {
        self.entries.range(..seq).rev().map(|(&s, e)| (s, e))
    }

    /// The emergency walk back from entry `seq` (`services/logd/docs/sinks.md`
    /// § Device sinks): into `out`, oldest first, the `seq`s of the newest
    /// `out.len()` entries before `seq`, and at or after `from`, that
    /// `walks` accepts, the entries the sink has not written and writes
    /// before the emergency entry. The number written.
    pub fn walk_back(
        &self,
        seq: u64,
        from: u64,
        walks: impl Fn(&HistoryEntry) -> bool,
        out: &mut [u64],
    ) -> usize
    {
        let mut len = 0usize;
        for (at, entry) in self.before(seq)
        {
            if at < from || len >= out.len()
            {
                break;
            }
            if walks(entry)
                && let Some(slot) = out.get_mut(len)
            {
                *slot = at;
                len = len.saturating_add(1);
            }
        }
        if let Some(found) = out.get_mut(..len)
        {
            found.reverse();
        }
        len
    }

    /// The entries retained from `from` on and before `to`, oldest first;
    /// none when `to` is not past `from`.
    pub fn between(&self, from: u64, to: u64) -> impl Iterator<Item = (u64, &HistoryEntry)>
    {
        self.entries.range(from..to.max(from)).map(|(&s, e)| (s, e))
    }

    /// Replace the bytes of the text entry `seq` with `bytes`, when the
    /// history still holds it, then drop entries until the history is within
    /// its bound again, which may drop this one: a skip sink's drop notice
    /// whose count grows before the sink reaches it.
    pub fn replace_text(&mut self, seq: u64, bytes: &[u8])
    {
        let Some(entry) = self.entries.get_mut(&seq)
        else
        {
            return;
        };
        let before = entry.charge();
        entry.bytes = bytes.into();
        let after = entry.charge();
        let key = (entry.owner, entry.session);
        self.charge(key, after, before);
        self.make_room(0);
    }

    /// The most entries of `slot` that one `hold` sink among those
    /// `holding` names (by index) shows and has not written, of those the
    /// history still holds: what the slot's window counts ([`admit`]). 0
    /// while no `hold` sink holds.
    #[must_use]
    pub fn unwritten(&self, slot: &Slot, holding: &[bool; MARKS]) -> usize
    {
        self.marks
            .iter()
            .zip(holding)
            .filter_map(|(mark, &holds)| mark.filter(|m| holds && m.pace == Pace::Hold))
            .map(|mark| {
                slot.seqs
                    .iter()
                    .rev()
                    .take_while(|&&seq| seq >= mark.from)
                    .filter(|&&seq| self.entries.get(&seq).is_some_and(|e| mark.shows(e)))
                    .count()
            })
            .max()
            .unwrap_or(0)
    }
}

/// Whether `badge` is a sender no window holds back, whose lines logd
/// retains itself: the kernel's and logd's own
/// (`services/logd/docs/ipc-interface.md` § Hold window).
#[must_use]
pub fn unwindowed(badge: u64) -> bool
{
    badge == ipc::log_badges::LOG_BADGE_KERNEL || badge == ipc::log_badges::LOG_BADGE_LOGD
}

/// The answer to a `STREAM_BYTES` or `STREAM_RECORD` of `badge` logd drops
/// because its sender has ended ([`SlotTable::origin_slot`]), or its session
/// has: `CRASH_REPORT_ENDED` for a crash report's, whose sender, the crash
/// service, lives on and logs the line elsewhere, and 0, a consumed
/// message's, for any other, whose sender is gone
/// (`services/logd/docs/ipc-interface.md` § Crash reports).
#[must_use]
pub const fn dropped_answer(badge: u64) -> u64
{
    if ipc::log_labels::is_crash_report(badge)
    {
        ipc::stream_labels::CRASH_REPORT_ENDED
    }
    else
    {
        0
    }
}

/// The entry of a record of `badge`, with its field table.
fn record_entry(
    badge: u64,
    us: u64,
    level: u64,
    record: &Record<'_>,
    origin: Origin,
) -> HistoryEntry
{
    HistoryEntry {
        badge,
        serial: 0,
        generation: 0,
        us,
        level,
        kind: EntryKind::Record {
            message: record.message_span(),
            fields: record.fields().map(|f| f.spans).collect(),
        },
        bytes: record.payload().into(),
        origin,
        owner: OwnerKey::SYSTEM,
        session: 0,
    }
}

/// A retained entry as `QUERY_HISTORY` carries it, with its sender's badge.
#[expect(
    clippy::cast_possible_truncation,
    reason = "an entry's level is a `LEVEL_*` code, a severity of 0 to 7, which a `u8` holds"
)]
fn history_row<'a>((&seq, e): (&u64, &'a HistoryEntry)) -> HistoryRow<'a>
{
    HistoryRow {
        badge: e.badge,
        owner: e.owner,
        entry: HistoryEntryView {
            seq,
            us: e.us,
            serial: e.serial,
            generation: e.generation,
            level: e.level as u8,
            kind: e.kind.wire(),
            origin: e.origin.wire(),
            bytes: &e.bytes,
        },
    }
}

/// How a slot left the badge table.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Eviction
{
    /// A death procmgr posted, with its exit reason.
    Death
    {
        exit_reason: u64
    },
    /// A death-queue resync: procmgr no longer listed the badge.
    Resync,
}

/// An evicted slot logd retains for its queries.
struct Retired
{
    badge: u64,
    cause: Eviction,
    slot: Slot,
}

/// A sender of the previous boot, as an entry of logd's persistent store
/// names it (`logd_codec::pstore::Entry`): its badge, display name and the
/// name's instance number in that boot, and the owner its entry was retained
/// under there.
#[derive(Clone, Copy, Debug)]
pub struct PreviousSender<'a>
{
    pub badge: u64,
    pub name: &'a [u8],
    pub instance: u32,
    pub owner: OwnerKey,
}

/// A slot of the previous boot, which holds the entries logd installed from
/// its persistent store for one sender of that boot
/// (`services/logd/docs/sinks.md` § Persistent store).
struct PreviousSlot
{
    /// The previous boot's badge of the sender, which a live slot or another
    /// previous slot can share.
    badge: u64,
    slot: Slot,
}

/// A new slot of `origin` and `owner` for `badge`, with the serial after the
/// last of `serials`, which it counts. A badge that names no process (the
/// kernel's, logd's own, the system specials below `LOG_BADGE_FIRST_CHILD`, a
/// badge with a right) has no app identity to ask of procmgr, so its slot is
/// [`SenderIdentity::NoApp`] from the start, wherever the slot is made.
fn new_slot(serials: &mut u64, badge: u64, origin: SlotOrigin, owner: OwnerKey) -> Slot
{
    // One per slot created: a `u64` counting them does not wrap.
    *serials = serials.saturating_add(1);
    let identity = if logd_codec::resync::is_resync_candidate(badge)
    {
        SenderIdentity::Unasked
    }
    else
    {
        SenderIdentity::NoApp
    };
    Slot {
        serial: *serials,
        origin,
        owner,
        identity,
        ..Slot::default()
    }
}

/// A [`new_slot`] that is live in this instance: a crash report's sender's is
/// named `ipc::log_labels::CRASH_REPORT_NAME`, numbered in `names`, from the
/// start, whatever makes it, since no registration names it
/// ([`SlotTable::register_origin_name`]).
fn new_live_slot(
    serials: &mut u64,
    names: &mut NameCounters<Box<[NameCount]>>,
    badge: u64,
    origin: SlotOrigin,
    owner: OwnerKey,
) -> Slot
{
    let mut slot = new_slot(serials, badge, origin, owner);
    if ipc::log_labels::is_crash_report(badge)
    {
        slot.set_name(ipc::log_labels::CRASH_REPORT_NAME, |name| names.next(name));
    }
    slot
}

/// The endpoint a slot's sender writes on: the master log endpoint, the
/// system's origin, or a session's log endpoint, by the session reference
/// logd gave the session's origin ([`SlotTable::open_session`]), with whether
/// the sender is a service of the session (`services/logd/docs/sinks.md`
/// § Session origin).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SlotOrigin
{
    /// The session reference; 0 for the system's origin.
    pub session: u32,
    /// Whether the sender's badge is of the session-service kind
    /// (`ipc::log_labels::SESSION_SERVICE`); `false` for the system's origin.
    pub service: bool,
}

impl SlotOrigin
{
    /// The system's origin: a sender on the master log endpoint.
    pub const SYSTEM: Self = Self {
        session: 0,
        service: false,
    };
}

/// A session origin the table keeps: what the session's `OPEN_SESSION`
/// stated, and the slots, live and retired, of that origin; or a previous
/// boot's origin of a session's class, with no session, and the previous
/// slots of it.
struct SessionRecord
{
    origin: OriginEntry,
    slots: usize,
}

/// The display names a sender of the system's origin registered that the
/// table keeps, at most this many: a sender of a session's origin is refused
/// each of them ([`SlotTable::register_origin_name`]). As many as the table
/// numbers ([`NAME_COUNTERS`]); a system name past them is not kept, and a
/// session's sender may then register it, shown under its session's profile
/// all the same (`services/logd/docs/sinks.md` § Display names).
pub const SYSTEM_NAMES_MAX: usize = NAME_COUNTERS;

/// The instance counts of the names a [`SlotTable`] numbered, for
/// [`NAME_COUNTERS`] names, on the heap.
struct Names(NameCounters<Box<[NameCount]>>);

impl Default for Names
{
    fn default() -> Self
    {
        Self(NameCounters::new(
            vec![NameCount::EMPTY; NAME_COUNTERS].into_boxed_slice(),
        ))
    }
}

/// Badge-keyed slot map, with the history of its slots, the retired slots
/// eviction leaves, the badges it recently evicted, and the instance counts of
/// the names its slots registered.
/// `Default::default()` is the empty state at boot; the ingested handover
/// state from init-logd is merged in via [`Self::install_from_handover`].
#[derive(Default)]
pub struct SlotTable
{
    /// Live slots by badge. Grows with the sender count, so it sets no
    /// ceiling; each slot's own part is bounded (its name, its partial line
    /// and the numbers of its entries), and its entries are in the history.
    pub slots: HashMap<u64, Slot>,
    /// Evicted slots, oldest first, at most [`RETIRED_SLOTS`], each badge at
    /// most once; [`Self::retired_victim`] chooses the one a full set drops.
    retired: VecDeque<Retired>,
    /// The badges of the most recent evictions, oldest first, at most
    /// [`EVICTED_BADGES`], each at most once; a badge evicted with no live slot
    /// is among them.
    evicted: VecDeque<u64>,
    /// The previous boot's slots, ascending by serial, one per badge, name
    /// and instance number among the entries installed from the persistent
    /// store. They are made only at logd's start, so their count is bounded
    /// by the store's records; one whose entries the history has all dropped
    /// is kept, unlisted ([`Self::slot_rows`]).
    previous: Vec<PreviousSlot>,
    /// Every live, retired and previous slot's entries.
    history: History,
    /// The serial of the last slot the table created; 0 before the first.
    serials: u64,
    /// [`Self::serials`] when [`Self::resync_due`] last asked for a resync.
    resynced: u64,
    /// The instance count of each name a slot registered, over the logd
    /// instance's life, init-logd's counts raising them at the handover.
    names: Names,
    /// Each session origin the table keeps, by its session reference: from
    /// its open until it has ended and no slot is of it; and each previous
    /// boot's origin of a session's class, one per owner key, made when its
    /// first entry is installed and kept with the previous slots of it, so
    /// its count is bounded by the store's records.
    origins: BTreeMap<u32, SessionRecord>,
    /// The last session reference the table gave; 0 before the first.
    sessions: u32,
    /// The stored names senders of the system's origin registered in this
    /// logd instance, at most [`SYSTEM_NAMES_MAX`].
    system_names: BTreeSet<Box<[u8]>>,
}

impl SlotTable
{
    /// An empty table whose history keeps `bounds`.
    #[must_use]
    pub fn with_bounds(bounds: Bounds) -> Self
    {
        let mut table = Self::default();
        table.history.bounds = bounds;
        table
    }

    /// The slot for `badge`, created of the system's origin when absent, and
    /// the history it retains its entries in.
    fn slot_with_history(&mut self, badge: u64) -> (&mut Slot, &mut History)
    {
        let (serials, names) = (&mut self.serials, &mut self.names.0);
        let slot = self.slots.entry(badge).or_insert_with(|| {
            new_live_slot(serials, names, badge, SlotOrigin::SYSTEM, OwnerKey::SYSTEM)
        });
        (slot, &mut self.history)
    }

    /// The slot for `badge`, created of the system's origin when absent, and
    /// the table's instance counts.
    fn slot_with_names(&mut self, badge: u64) -> (&mut Slot, &mut NameCounters<Box<[NameCount]>>)
    {
        let (serials, names) = (&mut self.serials, &mut self.names.0);
        let slot = self.slots.entry(badge).or_insert_with(|| {
            new_live_slot(serials, names, badge, SlotOrigin::SYSTEM, OwnerKey::SYSTEM)
        });
        (slot, names)
    }

    /// The live slot of `badge` in `slots`, created of `origin` when absent,
    /// owned as its session's record in `origins` states, which then counts
    /// it, a crash report's sender's named in `names` ([`new_live_slot`]);
    /// `None` when the
    /// live slot is of another origin, or `origin` names a session the table
    /// keeps no record of.
    fn live_slot<'a>(
        slots: &'a mut HashMap<u64, Slot>,
        serials: &mut u64,
        origins: &mut BTreeMap<u32, SessionRecord>,
        names: &mut NameCounters<Box<[NameCount]>>,
        badge: u64,
        origin: SlotOrigin,
    ) -> Option<&'a mut Slot>
    {
        if let Some(slot) = slots.get(&badge)
        {
            return (slot.origin == origin)
                .then(|| slots.get_mut(&badge))
                .flatten();
        }
        let mut owner = OwnerKey::SYSTEM;
        if origin.session != 0
        {
            let record = origins.get_mut(&origin.session)?;
            record.slots = record.slots.saturating_add(1);
            owner = OwnerKey::of_session(record.origin.class, record.origin.owner);
        }
        let slot = slots
            .entry(badge)
            .or_insert_with(|| new_live_slot(serials, names, badge, origin, owner));
        Some(slot)
    }

    /// A slot of session `session` left the table: the record counts it no
    /// more, and goes once its session has ended and no slot is of it.
    fn release_origin(&mut self, session: u32)
    {
        if let Some(record) = self.origins.get_mut(&session)
        {
            record.slots = record.slots.saturating_sub(1);
            if record.slots == 0 && record.origin.ended
            {
                self.origins.remove(&session);
            }
        }
    }

    /// Keep the session origin `origin` under a new session reference, which
    /// it returns: from 1, one per session, never reused within the logd
    /// instance. `None` once `u32::MAX` references were given.
    pub fn open_session(&mut self, origin: OriginEntry) -> Option<u32>
    {
        let session = self.sessions.checked_add(1)?;
        self.sessions = session;
        self.origins
            .insert(session, SessionRecord { origin, slots: 0 });
        Some(session)
    }

    /// Session `session` ended: its record says so, and goes now when no slot
    /// is of it, or else with the last that is.
    pub fn end_session(&mut self, session: u32)
    {
        if let Some(record) = self.origins.get_mut(&session)
        {
            record.origin.ended = true;
            if record.slots == 0
            {
                self.origins.remove(&session);
            }
        }
    }

    /// The origin of session reference `session`; `None` for one the table
    /// keeps no record of.
    #[must_use]
    pub fn origin(&self, session: u32) -> Option<&OriginEntry>
    {
        self.origins.get(&session).map(|record| &record.origin)
    }

    /// The profile name of session reference `session`; empty for the
    /// system's origin, 0, for a previous boot's origin, and for a reference
    /// the table keeps no record of.
    #[must_use]
    pub fn profile(&self, session: u32) -> &[u8]
    {
        self.origin(session).map_or(&[], OriginEntry::profile)
    }

    /// The live slot of the sender `badge` of `origin`, created when absent,
    /// and the history, as [`Self::sender_slot`] gives a sender of the
    /// system's origin; `None` too when the badge's live slot is of another
    /// origin, whose sender's message logd drops: procmgr draws each process's
    /// badge at random, so another origin's sender takes a live slot's badge
    /// only by chance.
    pub fn origin_slot(
        &mut self,
        badge: u64,
        origin: SlotOrigin,
    ) -> Option<(&mut Slot, &mut History)>
    {
        if !self.slots.contains_key(&badge) && self.evicted.contains(&badge)
        {
            return None;
        }
        let slot = Self::live_slot(
            &mut self.slots,
            &mut self.serials,
            &mut self.origins,
            &mut self.names.0,
            badge,
            origin,
        )?;
        Some((slot, &mut self.history))
    }

    /// Whether the table has made [`RESYNC_SLOTS`] slots since this last
    /// answered so, and the caller is to have a resync evict those whose
    /// sender is dead (`services/logd/docs/ipc-interface.md` § Death-queue
    /// resync). A slot is made for a dead sender only as any slot is, by its
    /// message, so the slots made bound those of dead senders.
    pub const fn resync_due(&mut self) -> bool
    {
        if self.serials.saturating_sub(self.resynced) < RESYNC_SLOTS
        {
            return false;
        }
        self.resynced = self.serials;
        true
    }

    /// The live slot of `badge`, or else its newest retired slot.
    fn slot_of(&self, badge: u64) -> Option<&Slot>
    {
        self.slots.get(&badge).or_else(|| {
            self.retired
                .iter()
                .rev()
                .find(|r| r.badge == badge)
                .map(|r| &r.slot)
        })
    }

    /// The live slot of the sender `badge`, created when absent, and the
    /// history, for a caller that retains entries of the slot while it holds
    /// it; `None` when the badge has no live slot and is among the recent
    /// evictions ([`EVICTED_BADGES`]). logd's owner may serve a sender's
    /// message after it evicted the sender, the death drain before the
    /// message's service having taken its death; the message is then the
    /// dead sender's, and logd drops it rather than give the badge a live
    /// slot again
    /// (`services/logd/docs/ipc-interface.md` § Wait-set). procmgr draws
    /// process badges at random, so a new process takes a recently evicted
    /// badge only by chance.
    pub fn sender_slot(&mut self, badge: u64) -> Option<(&mut Slot, &mut History)>
    {
        self.origin_slot(badge, SlotOrigin::SYSTEM)
    }

    /// Whether a message from `badge` that says its sender registered a
    /// display name (`ipc::stream_labels::SENDER_NAMED`) finds no name for
    /// it: the badge's live slot holds none, or the badge has no live slot and
    /// is not among the recent evictions, so its message would create an
    /// unnamed one. A restarted logd's fresh table holds no sender's name
    /// (`services/logd/docs/ipc-interface.md`
    /// § `stream_labels::STREAM_REGISTER_NAME`). An evicted sender's badge
    /// finds its name, so its message is dropped as [`Self::sender_slot`]
    /// says, not refused; so does a crash report's sender's, whose slot logd
    /// names as it makes it ([`Self::origin_slot`]).
    #[must_use]
    pub fn name_lost(&self, badge: u64) -> bool
    {
        if ipc::log_labels::is_crash_report(badge)
        {
            return false;
        }
        match self.slots.get(&badge)
        {
            Some(slot) => slot.name.is_empty(),
            None => !self.evicted.contains(&badge),
        }
    }

    /// The history of every live and retired slot.
    #[must_use]
    pub fn history(&self) -> &History
    {
        &self.history
    }

    /// The history, for a sink that moves its mark, takes its drops or
    /// replaces its drop notice ([`History::set_mark`],
    /// [`History::take_evicted`], [`History::replace_text`]).
    pub fn history_mut(&mut self) -> &mut History
    {
        &mut self.history
    }

    /// The name `entry` is rendered under now, with its instance number: a
    /// `previous` entry's previous slot's, found by the entry's serial, since
    /// its badge is the previous boot's; any other's that of its badge
    /// ([`Self::name_of`]).
    #[must_use]
    pub fn name_of_entry(&self, entry: &HistoryEntry) -> (&[u8], u32)
    {
        if entry.origin != Origin::Previous
        {
            return self.name_of(entry.badge);
        }
        self.previous
            .binary_search_by_key(&entry.serial, |p| p.slot.serial)
            .ok()
            .and_then(|at| self.previous.get(at))
            .map_or((&[], 0), |p| (p.slot.name.as_slice(), p.slot.instance))
    }

    /// The name an entry of `badge` is rendered under now, with its instance
    /// number: its live slot's, or else that of its newest retired slot;
    /// empty and 0 for a badge with neither. A live and a retired slot of one
    /// badge render under the live slot's name. A `previous` entry's badge is
    /// the previous boot's: [`Self::name_of_entry`] names it.
    #[must_use]
    pub fn name_of(&self, badge: u64) -> (&[u8], u32)
    {
        self.slot_of(badge)
            .map_or((&[], 0), |slot| (slot.name.as_slice(), slot.instance))
    }

    /// Register `name`, a stored name (`logd_codec::instance::stored_name`),
    /// as the display name of the sender `badge`, creating its slot when
    /// absent, and number the instance: 1 for the name's first, then 2, 3,
    /// …, over the logd instance's life, continuing init-logd's count. The
    /// slot's current name changes nothing; an evicted sender's name is
    /// dropped ([`Self::sender_slot`]).
    pub fn register_name(&mut self, badge: u64, name: &[u8])
    {
        let _ = self.register_origin_name(badge, SlotOrigin::SYSTEM, name);
    }

    /// Register `name` as [`Self::register_name`] does, for the sender
    /// `badge` of `origin`. `false`, the name refused and the slot's name
    /// unchanged, for a crash report's sender, whose slot logd names
    /// ([`Self::origin_slot`]), and for a sender of a session's origin and a
    /// name a sender of the system's origin registered in this logd instance
    /// (kept among [`SYSTEM_NAMES_MAX`]); `true` otherwise, a name dropped as an evicted
    /// sender's, or as that of a sender whose badge's live slot is of another
    /// origin ([`Self::origin_slot`]), included. A name a sender of the
    /// system's origin registers joins the kept names.
    pub fn register_origin_name(&mut self, badge: u64, origin: SlotOrigin, name: &[u8]) -> bool
    {
        let name = name.get(..MAX_NAME_LEN).unwrap_or(name);
        let system = origin.session == 0;
        if ipc::log_labels::is_crash_report(badge) || (!system && self.system_names.contains(name))
        {
            return false;
        }
        if !self.slots.contains_key(&badge) && self.evicted.contains(&badge)
        {
            return true;
        }
        let Some(slot) = Self::live_slot(
            &mut self.slots,
            &mut self.serials,
            &mut self.origins,
            &mut self.names.0,
            badge,
            origin,
        )
        else
        {
            return true;
        };
        let names = &mut self.names.0;
        slot.set_name(name, |name| names.next(name));
        if system
        {
            self.keep_system_name(name);
        }
        true
    }

    /// Keep `name`, a stored name a sender of the system's origin holds, among
    /// the system names, while fewer than [`SYSTEM_NAMES_MAX`] are kept.
    fn keep_system_name(&mut self, name: &[u8])
    {
        if !name.is_empty()
            && self.system_names.len() < SYSTEM_NAMES_MAX
            && !self.system_names.contains(name)
        {
            self.system_names.insert(name.into());
        }
    }

    /// The entries of `badge`'s live slot a `hold` sink among those
    /// `holding` names has not written ([`History::unwritten`]); 0 for a
    /// badge with no live slot.
    #[must_use]
    pub fn unwritten_of(&self, badge: u64, holding: &[bool; MARKS]) -> usize
    {
        self.slots
            .get(&badge)
            .map_or(0, |slot| self.history.unwritten(slot, holding))
    }

    /// The bytes of `badge`'s live slot's partial line; 0 for a badge with
    /// no live slot.
    #[must_use]
    pub fn partial_len(&self, badge: u64) -> usize
    {
        self.slots.get(&badge).map_or(0, |slot| slot.partial.len())
    }

    /// Retain every entry of `earlier`, a table no sink has read yet, after
    /// this table's entries, in their order, each in the slot of its badge,
    /// which registers `earlier`'s name when it has none, numbered in this
    /// table ([`Self::register_name`]): logd's own lines from before the
    /// handover, retained after the entries the handover installed, which
    /// are older.
    pub fn absorb(&mut self, earlier: Self)
    {
        let Self {
            slots, mut history, ..
        } = earlier;
        for (_, entry) in core::mem::take(&mut history.entries)
        {
            if let Some(named) = slots.get(&entry.badge)
                && self
                    .slots
                    .get(&entry.badge)
                    .is_none_or(|slot| slot.name.is_empty())
            {
                let (slot, names) = self.slot_with_names(entry.badge);
                slot.set_name(&named.name, |name| names.next(name));
                self.keep_system_name(&named.name);
            }
            let (slot, history) = self.slot_with_history(entry.badge);
            history.push(slot, entry);
        }
    }

    /// Evict the slot for `badge` into the retired slots and return it, for
    /// the reclaim line to name. Called with each death event's correlator,
    /// and by the resync. The badge joins the recent evictions
    /// ([`Self::sender_slot`]) whether or not it has a slot; an unknown badge
    /// returns `None`, but for a death of a badge a resync retired: procmgr
    /// posts a death after it took the process out of its table, so a resync
    /// between the two retires the slot first, which then takes the death's
    /// cause and is returned. A retired slot of the same badge is replaced; a full
    /// set drops the one [`Self::retired_victim`] chooses. A replaced or
    /// dropped retired slot's entries leave the history.
    pub fn retire(&mut self, badge: u64, cause: Eviction) -> Option<&Slot>
    {
        self.evicted.retain(|&b| b != badge);
        if self.evicted.len() == EVICTED_BADGES
        {
            self.evicted.pop_front();
        }
        self.evicted.push_back(badge);
        let Some(mut slot) = self.slots.remove(&badge)
        else
        {
            return self.retired_late(badge, cause);
        };
        // An unfinished line is never retained; free its buffer.
        slot.partial = Vec::new();
        if let Some(at) = self.retired.iter().position(|r| r.badge == badge)
            && let Some(replaced) = self.retired.remove(at)
        {
            self.history.forget(&replaced.slot);
            self.release_origin(replaced.slot.origin.session);
        }
        self.retired.push_back(Retired { badge, cause, slot });
        if self.retired.len() > RETIRED_SLOTS
            && let Some(at) = self.retired_victim()
            && let Some(dropped) = self.retired.remove(at)
        {
            self.history.forget(&dropped.slot);
            self.release_origin(dropped.slot.origin.session);
        }
        self.retired.back().map(|r| &r.slot)
    }

    /// The badge of the crash report's slot of the process whose badge is
    /// `badge` (`ipc::log_labels::crash_report_badge`), which goes with the
    /// process's: a live one, or one a resync retired before the process's death
    /// was taken, which [`Self::retire`] gives the death; `None` when the
    /// process has neither. So a death leaves the recent evictions
    /// ([`EVICTED_BADGES`]) to the badges that wrote: a crash report written
    /// after its process's death makes a slot the next resync evicts
    /// (`logd_codec::resync::resync_key`).
    #[must_use]
    pub fn crash_report_of(&self, badge: u64) -> Option<u64>
    {
        let report = ipc::log_labels::crash_report_badge(badge);
        let held = self.slots.contains_key(&report)
            || self
                .retired
                .iter()
                .any(|r| r.badge == report && r.cause == Eviction::Resync);
        (logd_codec::resync::resync_key(report).is_some() && held).then_some(report)
    }

    /// The retired slot of `badge`, which holds no live slot, given the cause
    /// of the death `cause` when a resync retired it; `None` for any other.
    fn retired_late(&mut self, badge: u64, cause: Eviction) -> Option<&Slot>
    {
        let late = self
            .retired
            .iter_mut()
            .find(|r| r.badge == badge && r.cause == Eviction::Resync)?;
        if !matches!(cause, Eviction::Death { .. })
        {
            return None;
        }
        late.cause = cause;
        Some(&late.slot)
    }

    /// The place of the retired slot a set past [`RETIRED_SLOTS`] drops, never
    /// the newest, which was just retired. It is one of the owner holding the
    /// most retired slots, the system's counted less its reserve
    /// ([`RETIRED_SYSTEM_RESERVED`]) and any other owner taken before it at
    /// equal counts, then the newest's owner, as [`History::victim`] ranks the
    /// owners by their bytes: a session whose processes end one after another
    /// drops its own retired slots, never another owner's while it holds more.
    /// Of that owner's it is the oldest with no entry a `hold` sink shows and
    /// has not written, else its oldest: such an entry never moves the choice
    /// to another owner's slot, and the sink counts it as dropped.
    fn retired_victim(&self) -> Option<usize>
    {
        let newest = self.retired.back()?.slot.owner;
        let mut held: HashMap<OwnerKey, usize> = HashMap::new();
        for r in &self.retired
        {
            let count = held.entry(r.slot.owner).or_insert(0);
            *count = count.saturating_add(1);
        }
        let rank = |owner: OwnerKey| {
            let count = held.get(&owner).copied().unwrap_or(0);
            let system = owner == OwnerKey::SYSTEM;
            let counted = if system
            {
                count.saturating_sub(RETIRED_SYSTEM_RESERVED)
            }
            else
            {
                count
            };
            (counted, !system, owner == newest)
        };
        let older = self.retired.len().saturating_sub(1);
        let candidates = || self.retired.iter().take(older).enumerate();
        let first = candidates().map(|(_, r)| rank(r.slot.owner)).max()?;
        let mut ranked = candidates().filter(|(_, r)| rank(r.slot.owner) == first);
        let oldest = ranked.clone().next().map(|(at, _)| at);
        ranked
            .find(|(_, r)| !self.history.keeps_of(&r.slot))
            .map(|(at, _)| at)
            .or(oldest)
    }

    /// The badge and the identity of the live or retired slot of serial
    /// `serial`, as `QUERY_SLOT_IDENTITY` names it; `None` for a serial no
    /// such slot holds. A previous boot's slot holds none.
    pub fn identity_by_serial(&mut self, serial: u64) -> Option<(u64, &mut SenderIdentity)>
    {
        self.slots
            .iter_mut()
            .map(|(&badge, slot)| (badge, slot))
            .chain(self.retired.iter_mut().map(|r| (r.badge, &mut r.slot)))
            .find(|(_, slot)| slot.serial == serial)
            .map(|(badge, slot)| (badge, &mut slot.identity))
    }

    /// The owner the entries of the live or retired slot of serial `serial`
    /// are retained under; `None` for a serial no such slot holds.
    #[must_use]
    pub fn owner_by_serial(&self, serial: u64) -> Option<OwnerKey>
    {
        self.slots
            .values()
            .chain(self.retired.iter().map(|r| &r.slot))
            .find(|slot| slot.serial == serial)
            .map(|slot| slot.owner)
    }

    /// The identity of the live or retired slot of `badge` whose serial is
    /// `serial`; `None` when neither is that slot (it was dropped from the
    /// retired slots, or the badge has a newer slot).
    pub fn identity_of(&mut self, badge: u64, serial: u64) -> Option<&mut SenderIdentity>
    {
        if let Some(slot) = self.slots.get_mut(&badge)
            && slot.serial == serial
        {
            return Some(&mut slot.identity);
        }
        self.retired
            .iter_mut()
            .find(|r| r.badge == badge && r.slot.serial == serial)
            .map(|r| &mut r.slot.identity)
    }

    /// Give up every ask no answer has come for, as when the thread that asks
    /// has ended: each live and retired slot that waits on one is unknown.
    pub fn give_up_asks(&mut self)
    {
        let live = self.slots.values_mut();
        for slot in live.chain(self.retired.iter_mut().map(|r| &mut r.slot))
        {
            if matches!(slot.identity, SenderIdentity::Asking { .. })
            {
                slot.identity = SenderIdentity::Unknown;
            }
        }
    }

    /// Every live and retired slot, and every previous slot that holds an
    /// entry, as `QUERY_SLOTS` reports it, in no order. A previous slot of a
    /// session's class carries its previous origin's reference, which
    /// [`Self::origin`] answers; one of no origin is `unowned`.
    pub fn slot_rows(&self) -> impl Iterator<Item = SlotFields<'_>>
    {
        self.owned_slot_rows().map(|(_, row)| row)
    }

    /// Every row [`Self::slot_rows`] reports, each with the owner its slot's
    /// entries are retained under, by which a session reader's scope shows it
    /// (`ipc::log_labels::Scope`).
    pub fn owned_slot_rows(&self) -> impl Iterator<Item = (OwnerKey, SlotFields<'_>)>
    {
        let live = self.slots.iter().map(|(&badge, slot)| {
            (
                slot.owner,
                SlotFields {
                    badge,
                    state: SLOT_LIVE,
                    exit_reason: 0,
                    serial: slot.serial,
                    generation: slot.generation,
                    instance: slot.instance,
                    session: slot.origin.session,
                    service: slot.origin.service,
                    unowned: false,
                    crash_report: ipc::log_labels::is_crash_report(badge),
                    name: &slot.name,
                },
            )
        });
        let retired = self.retired.iter().map(|r| {
            let (state, exit_reason) = match r.cause
            {
                Eviction::Death { exit_reason } => (SLOT_EVICTED_DEATH, exit_reason),
                Eviction::Resync => (SLOT_EVICTED_RESYNC, 0),
            };
            (
                r.slot.owner,
                SlotFields {
                    badge: r.badge,
                    state,
                    exit_reason,
                    serial: r.slot.serial,
                    generation: r.slot.generation,
                    instance: r.slot.instance,
                    session: r.slot.origin.session,
                    service: r.slot.origin.service,
                    unowned: false,
                    crash_report: ipc::log_labels::is_crash_report(r.badge),
                    name: &r.slot.name,
                },
            )
        });
        let previous = self
            .previous
            .iter()
            .filter(|p| {
                p.slot
                    .seqs
                    .iter()
                    .any(|seq| self.history.entries.contains_key(seq))
            })
            .map(|p| {
                (
                    p.slot.owner,
                    SlotFields {
                        badge: p.badge,
                        state: SLOT_PREVIOUS,
                        exit_reason: 0,
                        serial: p.slot.serial,
                        generation: p.slot.generation,
                        instance: p.slot.instance,
                        session: p.slot.origin.session,
                        service: false,
                        unowned: p.slot.owner.class == OriginClass::None,
                        crash_report: ipc::log_labels::is_crash_report(p.badge),
                        name: &p.slot.name,
                    },
                )
            });
        live.chain(retired).chain(previous)
    }

    /// The history entries of every live and retired slot older than
    /// `before`, or every one when `None`, as `QUERY_HISTORY` carries them,
    /// newest first.
    pub fn history_down(&self, before: Option<u64>) -> impl Iterator<Item = HistoryRow<'_>>
    {
        let end = before.map_or(Bound::Unbounded, Bound::Excluded);
        self.history
            .entries
            .range((Bound::Unbounded, end))
            .rev()
            .map(history_row)
    }

    /// The history entries of every live and retired slot from `from` on,
    /// that one included, as `QUERY_HISTORY` carries them, oldest first.
    pub fn history_up(&self, from: u64) -> impl Iterator<Item = HistoryRow<'_>>
    {
        self.history.entries.range(from..).map(history_row)
    }

    /// Whether a session reader of `scope` is shown an entry the history
    /// holds from `from` on, that one included: whether its subscriber is
    /// signalled for the entries retained since `from`.
    #[must_use]
    pub fn shows_since(&self, from: u64, scope: &Scope) -> bool
    {
        self.history_up(from).any(|r| r.owner.shown_by(scope))
    }

    /// Install one slot's badge, name and the name's instance number from the
    /// init-logd handover replies, and raise the name's count to the number, so
    /// this table never gives it again. A slot that holds the name under the
    /// same number is left as it is. A crash report's sender's badge
    /// (`ipc::log_labels::CRASH_REPORT`), whose name only its receiver gives,
    /// installs the number init-logd gave it, so its label stays the same
    /// across the handover, and nothing under any other name. History lines
    /// arrive separately as [`Self::install_history_line`].
    pub fn install_from_handover(&mut self, badge: u64, name: &[u8], instance: u32)
    {
        let crash_report = ipc::log_labels::is_crash_report(badge);
        if crash_report && name != ipc::log_labels::CRASH_REPORT_NAME
        {
            return;
        }
        let name = name.get(..MAX_NAME_LEN).unwrap_or(name);
        self.names.0.observe(name, instance);
        let serials = &mut self.serials;
        // Named below, a crash report's too, so it takes no number of its own.
        self.slots
            .entry(badge)
            .or_insert_with(|| new_slot(serials, badge, SlotOrigin::SYSTEM, OwnerKey::SYSTEM))
            .install_label(name, instance);
        if !crash_report
        {
            self.keep_system_name(name);
        }
    }

    /// Raise the count of the stored name `name` to at least `count`, a
    /// number init-logd gave an instance of it (the handover's `COUNT`).
    pub fn observe_count(&mut self, name: &[u8], count: u32)
    {
        self.names.0.observe(name, count);
    }

    /// Raise the table's overflow counter to at least `last`, init-logd's
    /// (the handover's `OVERFLOW`).
    pub fn observe_overflow(&mut self, last: u32)
    {
        self.names.0.observe_overflow(last);
    }

    /// Append one history line from the init-logd handover as a `relayed`
    /// entry of the matching slot, under the bounds a line logd receives
    /// takes.
    /// Creates the slot if absent (some history lines may have originated
    /// from senders whose slot was evicted from init-logd's small table; the
    /// line itself still attributes to its badge).
    pub fn install_history_line(&mut self, badge: u64, us: u64, level: u64, bytes: &[u8])
    {
        let (slot, history) = self.slot_with_history(badge);
        history.push(
            slot,
            HistoryEntry {
                badge,
                serial: 0,
                generation: 0,
                us,
                level,
                kind: EntryKind::Text,
                bytes: bytes.into(),
                origin: Origin::Relayed,
                owner: OwnerKey::SYSTEM,
                session: 0,
            },
        );
    }

    /// Append one history record from the init-logd handover as a `relayed`
    /// entry of the matching slot, creating the slot if absent, as
    /// [`Self::install_history_line`] does.
    pub fn install_history_record(&mut self, badge: u64, us: u64, level: u64, record: &Record<'_>)
    {
        let (slot, history) = self.slot_with_history(badge);
        history.push(
            slot,
            record_entry(badge, us, level, record, Origin::Relayed),
        );
    }

    /// Retain one text line of the previous boot, installed from logd's
    /// persistent store, as a `previous` entry of `sender`'s previous slot,
    /// cut to [`LINE_BUF_SIZE`] bytes; its `us` is that boot's. Returns its
    /// `seq`.
    pub fn install_previous_line(
        &mut self,
        sender: PreviousSender<'_>,
        us: u64,
        level: u64,
        bytes: &[u8],
    ) -> u64
    {
        let entry = HistoryEntry {
            badge: sender.badge,
            serial: 0,
            generation: 0,
            us,
            level,
            kind: EntryKind::Text,
            bytes: bytes.get(..LINE_BUF_SIZE).unwrap_or(bytes).into(),
            origin: Origin::Previous,
            owner: sender.owner,
            session: 0,
        };
        self.install_previous(sender, entry)
    }

    /// Retain one record of the previous boot as
    /// [`Self::install_previous_line`] retains a line. Returns its `seq`.
    pub fn install_previous_record(
        &mut self,
        sender: PreviousSender<'_>,
        us: u64,
        level: u64,
        record: &Record<'_>,
    ) -> u64
    {
        let entry = record_entry(sender.badge, us, level, record, Origin::Previous);
        self.install_previous(sender, entry)
    }

    /// Retain `entry` in `sender`'s previous slot, made when the table holds
    /// none of its badge, name (in its stored form; the store holds the stored
    /// form already; the kernel's slot keeps the `kernel` it was written under,
    /// and a crash report's the `crash-report` logd named it), instance number
    /// and owner, a new slot of a session's class
    /// taking the reference of its owner's previous origin
    /// ([`Self::previous_origin`]),
    /// under the history's byte bound and no bound on the slot's entries:
    /// the store holds the end of the previous boot, which one sender may
    /// fill. Returns its `seq`.
    fn install_previous(&mut self, sender: PreviousSender<'_>, entry: HistoryEntry) -> u64
    {
        let mut stored = [0u8; MAX_NAME_LEN];
        let kept = (sender.badge == ipc::log_badges::LOG_BADGE_KERNEL
            && sender.name == logd_codec::kernel::KERNEL_NAME)
            || (ipc::log_labels::is_crash_report(sender.badge)
                && sender.name == ipc::log_labels::CRASH_REPORT_NAME);
        let len = if kept
        {
            stored.get_mut(..sender.name.len()).map_or(0, |dst| {
                dst.copy_from_slice(sender.name);
                sender.name.len()
            })
        }
        else
        {
            stored_name(sender.name, &mut stored)
        };
        let name = stored.get(..len).unwrap_or_default();
        let found = self.previous.iter().rposition(|p| {
            p.badge == sender.badge
                && p.slot.instance == sender.instance
                && p.slot.owner == sender.owner
                && p.slot.name == name
        });
        let session = match found
        {
            None if sender.owner.is_session() => self.previous_origin(sender.owner),
            _ => 0,
        };
        let Self {
            previous,
            history,
            serials,
            ..
        } = self;
        let origin = SlotOrigin {
            session,
            service: false,
        };
        let at = found.unwrap_or_else(|| {
            let mut slot = new_slot(serials, sender.badge, origin, sender.owner);
            slot.name = name.to_vec();
            slot.instance = sender.instance;
            previous.push(PreviousSlot {
                badge: sender.badge,
                slot,
            });
            previous.len().saturating_sub(1)
        });
        previous
            .get_mut(at)
            .map_or(0, |p| history.place(&mut p.slot, entry))
    }

    /// The reference of the previous boot's origin of `owner`, an owner key
    /// of a session's class, counting one more previous slot of it: made, ended
    /// and with no session, when the table keeps none, under the next session
    /// reference; 0, the system's, once `u32::MAX` references were given.
    fn previous_origin(&mut self, owner: OwnerKey) -> u32
    {
        let Some(class) = owner.class.session()
        else
        {
            return 0;
        };
        let found = self.origins.iter_mut().find(|(_, record)| {
            record.origin.session.is_none()
                && record.origin.class == class
                && record.origin.owner.0 == owner.owner
        });
        if let Some((&session, record)) = found
        {
            record.slots = record.slots.saturating_add(1);
            return session;
        }
        let Some(session) = self.open_session(OriginEntry {
            class,
            ended: true,
            owner: OwnerId(owner.owner),
            session: None,
        })
        else
        {
            return 0;
        };
        if let Some(record) = self.origins.get_mut(&session)
        {
            record.slots = 1;
        }
        session
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use ipc::log_labels::Class;
    use ipc::log_query::{ORIGIN_PREVIOUS, ORIGIN_RELAYED, OriginSession};
    use ipc::log_record::RecordWriter;
    use ipc::stream_labels::LEVEL_CRITICAL as CRIT;
    use ipc::stream_labels::LEVEL_DEBUG as DEBUG;
    use ipc::stream_labels::LEVEL_INFO as INFO;

    /// Both sinks holding.
    const ALL: [bool; MARKS] = [true; MARKS];

    /// A `hold` sink's mark at `from` that shows every entry.
    fn hold(from: u64) -> Mark
    {
        Mark {
            from,
            taken: None,
            least: DEBUG,
            relayed: Relayed::Show,
            previous: Previous::Show,
            pace: Pace::Hold,
        }
    }

    /// A mark at `from` of a sink of `pace` that shows `least` and more
    /// severe, and no `relayed` or `previous` entry.
    fn mark(from: u64, least: u64, pace: Pace) -> Mark
    {
        Mark {
            from,
            taken: None,
            least,
            relayed: Relayed::Pass,
            previous: Previous::Pass,
            pace,
        }
    }

    /// Retain a live text line of `badge` at `level`.
    fn push(table: &mut SlotTable, badge: u64, level: u64, line: &[u8]) -> u64
    {
        let (slot, history) = table.sender_slot(badge).unwrap();
        history.push_text(slot, badge, 0, level, line)
    }

    /// A record of `RECORD_MAX_BYTES` with `RECORD_FIELDS_MAX` fields, so the
    /// largest entry charge.
    fn largest_record() -> RecordWriter
    {
        let mut w = RecordWriter::with_message_bytes(b"");
        for _ in 0..RECORD_FIELDS_MAX
        {
            w.field_bytes(b"k", b"");
        }
        assert_eq!(
            w.as_bytes().len(),
            RECORD_MAX_BYTES - (RECORD_MAX_BYTES - 2) % 4
        );
        w
    }

    /// The history's charge, counted again from its entries.
    fn recount(table: &SlotTable) -> usize
    {
        table
            .history
            .entries
            .values()
            .map(HistoryEntry::charge)
            .sum()
    }

    /// The `seq`s of `badge`'s retained entries, oldest first.
    fn seqs_of(table: &SlotTable, badge: u64) -> Vec<u64>
    {
        table
            .history_up(0)
            .filter(|r| r.badge == badge)
            .map(|r| r.entry.seq)
            .collect()
    }

    #[test]
    fn history_stays_within_its_bound_with_more_senders_than_it_admits()
    {
        // A fresh table, as a restarted logd's, with every sender new to it,
        // each filling its slot with the largest records: 1000 * 82 such
        // entries are over a hundred times the bound.
        let w = largest_record();
        let record = Record::decode(w.as_bytes()).unwrap();
        let mut table = SlotTable::default();
        let mut last = 0;
        for round in 0..PER_SLOT_HISTORY_MIN as u64
        {
            for badge in 1..=1000u64
            {
                let (slot, history) = table.sender_slot(badge).unwrap();
                history.push_record(slot, badge, round, INFO, &record);
                assert!(history.bytes() <= HISTORY_BYTES_MIN);
                last = history.next_seq - 1;
            }
        }
        assert_eq!(table.history.bytes(), recount(&table));
        // The newest entries are the ones kept, as many as the bound holds.
        let kept: Vec<u64> = table.history_up(0).map(|r| r.entry.seq).collect();
        assert_eq!(kept.last(), Some(&last));
        assert_eq!(
            kept.len(),
            HISTORY_BYTES_MIN / table.history.entries[&last].charge()
        );
        assert!(kept.windows(2).all(|p| p[1] == p[0] + 1));
    }

    #[test]
    fn the_bound_drops_the_oldest_entry_logd_wide()
    {
        let mut table = SlotTable::default();
        let line = [b'x'; LINE_BUF_SIZE];
        table.install_history_line(1, 0, INFO, &line);
        // Senders 2.. fill the history past the bound, each within its own
        // slot's limit.
        let mut badge = 2;
        while table.history.bytes() + ENTRY_FIXED_BYTES + LINE_BUF_SIZE <= HISTORY_BYTES_MIN
        {
            table.install_history_line(badge, 0, INFO, &line);
            badge += 1;
        }
        assert_eq!(seqs_of(&table, 1), [0]);
        table.install_history_line(badge, 0, INFO, &line);
        assert_eq!(seqs_of(&table, 1), [0u64; 0], "the oldest entry is dropped");
        assert_eq!(seqs_of(&table, 2), [1], "and only it");
        assert_eq!(table.history.bytes(), recount(&table));
        // The dropped entry's sender logs on, with its slot kept.
        table.install_history_line(1, 0, INFO, b"later");
        assert_eq!(seqs_of(&table, 1).len(), 1);
    }

    #[test]
    fn a_sender_keeps_its_last_per_slot_history_entries()
    {
        let mut table = SlotTable::default();
        table.install_history_line(9, 0, INFO, b"other");
        for i in 0..PER_SLOT_HISTORY_MIN as u64 + 4
        {
            table.install_history_line(1, i, INFO, b"line");
        }
        let us: Vec<u64> = table
            .history_up(0)
            .filter(|r| r.badge == 1)
            .map(|r| r.entry.us)
            .collect();
        assert_eq!(us, (4..PER_SLOT_HISTORY_MIN as u64 + 4).collect::<Vec<_>>());
        assert_eq!(seqs_of(&table, 9), [0]);
        assert_eq!(table.history.bytes(), recount(&table));
    }

    // Defect caught: a recorded identity that loses a byte of its root label,
    // identifier or entry name between the reply and the slot, or a stored
    // identity past its stated bound.
    #[test]
    fn a_stored_identity_reads_back_as_recorded()
    {
        use ipc::procmgr_labels::{IDENTITY_INTERPRETED, IDENTITY_RECORDED, TRUST_SCOPE_OWNER};
        let identifier = [b'i'; CREATE_APP_IDENTIFIER_MAX];
        let entry = [b'e'; CREATE_APP_ENTRY_MAX];
        let label = [b'l'; ROOT_LABEL_MAX];
        let recorded = SlotIdentity::Recorded {
            flags: IDENTITY_RECORDED | IDENTITY_INTERPRETED,
            root: RootScope {
                scope: TRUST_SCOPE_OWNER,
                label: &label,
            },
            identifier: &identifier,
            entry: &entry,
        };
        let stored = StoredIdentity::new(&recorded).unwrap();
        assert_eq!(stored.bytes.len(), STORED_IDENTITY_MAX_BYTES);
        // The bytes each slot holds for its identity, which docs/limits.md
        // states.
        assert_eq!(core::mem::size_of::<SenderIdentity>(), 32);
        assert_eq!(stored.view(), recorded);
        let short = SlotIdentity::Recorded {
            flags: IDENTITY_RECORDED,
            root: RootScope::NONE,
            identifier: b"org.example.app",
            entry: b"main",
        };
        assert_eq!(StoredIdentity::new(&short).unwrap().view(), short);
        assert_eq!(StoredIdentity::new(&SlotIdentity::Pending), None);
        let long = [b'i'; CREATE_APP_IDENTIFIER_MAX + 1];
        assert_eq!(
            StoredIdentity::new(&SlotIdentity::Recorded {
                flags: IDENTITY_RECORDED,
                root: RootScope::NONE,
                identifier: &long,
                entry: b"main",
            }),
            None
        );
    }

    // Defect caught: an identity answer stored on a newer slot of the same
    // badge, an answer lost once its slot is retired, or a serial lookup that
    // misses a retired slot; or a queued or unqueued ask reported as known.
    #[test]
    fn an_identity_is_found_by_its_slot_through_retirement()
    {
        let mut table = SlotTable::default();
        table.install_history_line(0x20, 0, INFO, b"first");
        let first = table.slots[&0x20].serial();
        table.retire(0x20, Eviction::Death { exit_reason: 0 });
        table.install_history_line(0x20, 1, INFO, b"second");
        let second = table.slots[&0x20].serial();
        assert_ne!(first, second);
        *table.identity_of(0x20, first).unwrap() = SenderIdentity::NoApp;
        *table.identity_of(0x20, second).unwrap() = SenderIdentity::Asking { at_us: 5 };
        assert_eq!(
            table.identity_by_serial(first).map(|(b, i)| (b, i.view())),
            Some((0x20, SlotIdentity::NoApp))
        );
        assert_eq!(
            table.identity_by_serial(second).map(|(b, i)| (b, i.view())),
            Some((0x20, SlotIdentity::Pending))
        );
        assert!(table.identity_of(0x21, first).is_none());
        assert!(table.identity_by_serial(second + 1).is_none());
        for unknown in [
            SenderIdentity::Unasked,
            SenderIdentity::Unqueued { at_us: 5 },
            SenderIdentity::Unknown,
        ]
        {
            assert_eq!(unknown.view(), SlotIdentity::Unknown);
        }
    }

    // Defect caught: a slot that reads pending for good once the thread that
    // asks has ended, or an identity already known that is lost with it.
    #[test]
    fn asks_given_up_leave_their_slots_unknown_and_the_others_as_they_were()
    {
        let mut table = SlotTable::default();
        for badge in 0x20..0x23
        {
            table.install_history_line(badge, badge, INFO, b"line");
        }
        let serials = [0x20, 0x21, 0x22].map(|badge| table.slots[&badge].serial());
        for (serial, identity) in serials.into_iter().zip([
            SenderIdentity::Asking { at_us: 5 },
            SenderIdentity::Asking { at_us: 6 },
            SenderIdentity::NoApp,
        ])
        {
            *table.identity_by_serial(serial).unwrap().1 = identity;
        }
        table.retire(0x20, Eviction::Death { exit_reason: 0 });
        table.give_up_asks();
        for (serial, expected) in serials.into_iter().zip([
            SenderIdentity::Unknown,
            SenderIdentity::Unknown,
            SenderIdentity::NoApp,
        ])
        {
            assert_eq!(*table.identity_by_serial(serial).unwrap().1, expected);
        }
    }

    // Defect caught: the kernel's and logd's own slots, made by
    // `register_name` and filled without a stream message, stayed unasked
    // and read unknown, where a badge that names no process reads none; and
    // a process badge's new slot read anything but unknown before its ask.
    #[test]
    fn a_slot_of_a_badge_that_names_no_process_has_no_app()
    {
        use ipc::log_badges::{
            LOG_BADGE_FIRST_CHILD, LOG_BADGE_INIT, LOG_BADGE_KERNEL, LOG_BADGE_LOGD,
        };

        let mut table = SlotTable::default();
        table.register_name(LOG_BADGE_LOGD, b"logd");
        table.register_name(LOG_BADGE_KERNEL, b"kernel");
        table.install_history_line(LOG_BADGE_INIT, 0, INFO, b"init");
        table.install_history_line(LOG_BADGE_FIRST_CHILD, 1, INFO, b"child");
        let rights = LOG_BADGE_FIRST_CHILD | (1 << ipc::badge::IDENTITY_BITS);
        table.install_history_line(rights, 2, INFO, b"with a right");
        for (badge, expected) in [
            (LOG_BADGE_LOGD, SlotIdentity::NoApp),
            (LOG_BADGE_KERNEL, SlotIdentity::NoApp),
            (LOG_BADGE_INIT, SlotIdentity::NoApp),
            (rights, SlotIdentity::NoApp),
            (LOG_BADGE_FIRST_CHILD, SlotIdentity::Unknown),
        ]
        {
            let serial = table.slots[&badge].serial();
            assert_eq!(
                table.identity_by_serial(serial).map(|(b, i)| (b, i.view())),
                Some((badge, expected)),
                "badge {badge:#x}"
            );
        }
    }

    #[test]
    fn a_retired_slot_that_leaves_the_set_takes_its_history_with_it()
    {
        let mut table = SlotTable::default();
        // Badge 1 is retired, lives again and is retired again: the second
        // retirement replaces the first, whose entry leaves the history.
        table.install_history_line(1, 0, INFO, b"first life");
        table.retire(1, Eviction::Resync);
        table.install_history_line(1, 1, INFO, b"second life");
        table.retire(1, Eviction::Death { exit_reason: 0 });
        let us: Vec<u64> = table.history_up(0).map(|r| r.entry.us).collect();
        assert_eq!(us, [1]);
        // A full set of retired slots drops its oldest, badge 1, and its
        // entry.
        for badge in 2..=RETIRED_SLOTS as u64 + 1
        {
            table.install_history_line(badge, badge, INFO, b"line");
            table.retire(badge, Eviction::Resync);
        }
        assert_eq!(seqs_of(&table, 1), [0u64; 0]);
        assert_eq!(table.history.len(), RETIRED_SLOTS);
        assert_eq!(table.history.bytes(), recount(&table));
    }

    // Defect caught: a session whose short-lived processes end one after
    // another pushing every other owner's retired slots, a crash report's among
    // them, out of the set, with their entries.
    #[test]
    fn a_full_set_of_retired_slots_drops_one_of_the_owner_holding_the_most()
    {
        let death = Eviction::Death { exit_reason: 0 };
        let mut table = SlotTable::default();
        let flood = table
            .open_session(owned_origin(b"flood", Class::Interactive, 0xA))
            .unwrap();
        let quiet = table
            .open_session(owned_origin(b"quiet", Class::Interactive, 0xB))
            .unwrap();
        let report = ipc::log_labels::crash_report_badge(ipc::log_badges::LOG_BADGE_FIRST_CHILD);
        push(&mut table, 1, INFO, b"service");
        push(&mut table, report, INFO, b"crash block");
        push_of(&mut table, 2, of_session(quiet), b"other");
        for badge in [1, report, 2]
        {
            table.retire(badge, death);
        }
        for badge in 1000..1000 + 2 * RETIRED_SLOTS as u64
        {
            push_of(&mut table, badge, of_session(flood), b"short");
            table.retire(badge, death);
        }
        assert_eq!(table.retired.len(), RETIRED_SLOTS);
        for badge in [1, report, 2]
        {
            assert_eq!(seqs_of(&table, badge).len(), 1, "{badge:#x}");
        }
        assert_eq!(table.history.len(), RETIRED_SLOTS);
        // The system past its reserve gives way to no more than its reserve.
        for badge in 1..=2 * RETIRED_SLOTS as u64
        {
            push(&mut table, 5000 + badge, INFO, b"service");
            table.retire(5000 + badge, death);
        }
        let flooded = table
            .retired
            .iter()
            .filter(|r| r.badge < 5000 && r.badge >= 1000);
        assert_eq!(
            flooded.count(),
            (RETIRED_SLOTS - 1 - RETIRED_SYSTEM_RESERVED) / 2
        );
        assert_eq!(table.history.bytes(), recount(&table));
    }

    // Defect caught: a retired slot dropped with entries a `hold` sink still
    // owes while its owner holds another the sinks have written, or such an
    // entry moving the drop to another owner's slot.
    #[test]
    fn an_owners_unwritten_retired_slot_drops_after_its_written_ones()
    {
        let mut table = SlotTable::default();
        let flood = table
            .open_session(owned_origin(b"flood", Class::Interactive, 0xA))
            .unwrap();
        push(&mut table, 1, INFO, b"service");
        table.retire(1, Eviction::Resync);
        let full = 1000 + RETIRED_SLOTS as u64 - 1;
        for badge in 1001..full
        {
            push_of(&mut table, badge, of_session(flood), b"written");
        }
        let owed = push_of(&mut table, 1000, of_session(flood), b"owed");
        for badge in 1000..full
        {
            table.retire(badge, Eviction::Resync);
        }
        assert_eq!(table.retired.len(), RETIRED_SLOTS);
        table.history_mut().set_mark(0, Some(hold(owed)));
        push_of(&mut table, 3000, of_session(flood), b"next");
        table.retire(3000, Eviction::Resync);
        assert_eq!(seqs_of(&table, 1000), [owed]);
        assert_eq!(seqs_of(&table, 1001), [0u64; 0]);
        assert_eq!(table.history.evicted[0], 0);
        // With an entry of every slot owed, the owner's oldest goes, counted.
        table.history_mut().set_mark(0, Some(hold(0)));
        push_of(&mut table, 3001, of_session(flood), b"next");
        table.retire(3001, Eviction::Resync);
        assert_eq!(seqs_of(&table, 1).len(), 1);
        assert_eq!(seqs_of(&table, 1000), [0u64; 0]);
        assert_eq!(table.history.evicted[0], 1);
    }

    // The defect caught: a child whose death post logd's full death queue
    // dropped that keeps its live slot for the life of logd (a drain whose
    // watch misses the drop, a resync that evicts nothing, or one that
    // evicts a live sender or a system special). The drain takes as logd's
    // does, each take through one `death_set::OverflowWatch`, from a model
    // of the kernel's queue (`death_set::model`), and the resync decides as
    // logd's does (`logd_codec::resync`).
    #[test]
    fn a_resync_evicts_every_slot_whose_death_a_full_queue_dropped()
    {
        use death_set::OverflowWatch;
        use death_set::model::KernelQueue;
        use ipc::log_badges::{LOG_BADGE_FIRST_CHILD, LOG_BADGE_PROCMGR};
        use logd_codec::resync::{WalkGate, evictable, resync_key, snapshot_order};

        const RING: u32 = 2;
        let mut table = SlotTable::default();
        let children: Vec<u64> = (0..6).map(|n| LOG_BADGE_FIRST_CHILD + n).collect();
        table.register_name(LOG_BADGE_PROCMGR, b"procmgr");
        for &badge in &children
        {
            table.register_name(badge, b"child");
        }
        // procmgr's live processes. Five children die before logd drains,
        // more than the ring holds; procmgr takes each out of its table
        // before it posts the death to logd's queue.
        let mut live = children.clone();
        let mut queue = KernelQueue::new(RING);
        for &badge in &children[..5]
        {
            live.retain(|&b| b != badge);
            let _ = queue.post((badge, 0));
        }

        let mut watch = OverflowWatch::new(RING);
        let mut gate = WalkGate::new();
        let mut walk_started = false;
        while let Some((badge, exit_reason)) = queue.try_recv()
        {
            if watch.took()
            {
                walk_started |= gate.request();
            }
            table.retire(badge, Eviction::Death { exit_reason });
        }
        watch.found_empty();
        assert!(
            walk_started,
            "the drain that gave up a full ring starts a walk"
        );

        // The walk: the snapshot of child slots, procmgr's live list, and the
        // evictions.
        let mut snapshot: Vec<u64> = table
            .slots
            .keys()
            .copied()
            .filter(|&b| resync_key(b).is_some())
            .collect();
        snapshot.sort_unstable_by_key(|&b| snapshot_order(b));
        let missing: Vec<u64> = evictable(&snapshot, &live).collect();
        for badge in missing
        {
            table.retire(badge, Eviction::Resync);
        }
        assert!(!gate.finished(), "no further resync was asked for");
        let mut left: Vec<u64> = table.slots.keys().copied().collect();
        left.sort_unstable();
        assert_eq!(left, [LOG_BADGE_PROCMGR, children[5]]);
    }

    // Defect caught: the exit reason of a process lost when a resync retired
    // its slot before logd took the death procmgr posted after its teardown.
    #[test]
    fn a_death_after_the_resync_gives_the_retired_slot_its_exit_reason()
    {
        use ipc::log_badges::LOG_BADGE_FIRST_CHILD;

        let badge = LOG_BADGE_FIRST_CHILD;
        let death = Eviction::Death { exit_reason: 7 };
        let mut table = SlotTable::default();
        table.register_name(badge, b"child");
        assert!(table.retire(badge, Eviction::Resync).is_some());
        assert!(table.retire(badge, Eviction::Resync).is_none());
        let name = table.retire(badge, death).map(|slot| slot.name().to_vec());
        assert_eq!(name.as_deref(), Some(&b"child"[..]));
        assert_eq!(table.retired.len(), 1);
        assert!(table.retired[0].cause == death);
        assert!(
            table.retire(badge, death).is_none(),
            "one death is one line"
        );
    }

    // Defect caught: a crash report's slot that a resync retired with its
    // process's, left as the resync's when the process's death came, so
    // `QUERY_SLOTS` never reported it ended by the death; or a death that
    // enters a crash report nobody wrote among the recent evictions.
    #[test]
    fn a_death_after_the_resync_reaches_the_crash_report_s_slot_too()
    {
        use ipc::log_badges::LOG_BADGE_FIRST_CHILD;

        let badge = LOG_BADGE_FIRST_CHILD;
        let report = ipc::log_labels::crash_report_badge(badge);
        let death = Eviction::Death { exit_reason: 7 };
        let mut table = SlotTable::default();
        assert_eq!(table.crash_report_of(badge), None);
        table.install_history_line(badge, 0, INFO, b"line");
        assert_eq!(table.crash_report_of(badge), None);
        table.install_history_line(report, 1, INFO, b"crash");
        assert_eq!(table.crash_report_of(badge), Some(report));
        table.retire(badge, Eviction::Resync);
        table.retire(report, Eviction::Resync);

        assert!(table.retire(badge, death).is_some());
        assert_eq!(table.crash_report_of(badge), Some(report));
        assert!(table.retire(report, death).is_some());
        assert!(table.retired.iter().all(|r| r.cause == death));
        assert_eq!(table.retired.len(), 2);
        assert_eq!(table.crash_report_of(badge), None);
    }

    // Defect caught: a dead process's log capability, still held by another,
    // that makes its slot again once its badge has left the recent evictions,
    // where no death is posted for it: such slots without bound.
    #[test]
    fn slots_made_again_for_dead_senders_are_bounded_by_the_resyncs_asked_for()
    {
        use ipc::log_badges::LOG_BADGE_FIRST_CHILD;
        use logd_codec::resync::evictable;

        let mut table = SlotTable::default();
        let senders = 2 * EVICTED_BADGES as u64;
        let messages = 40 * EVICTED_BADGES;
        let badges = || (0..senders).map(|n| LOG_BADGE_FIRST_CHILD + n);
        let alive = LOG_BADGE_FIRST_CHILD + senders;
        assert!(table.sender_slot(alive).is_some());
        for badge in badges()
        {
            table.retire(badge, Eviction::Death { exit_reason: 0 });
        }
        let (mut resyncs, mut most) = (0, 0);
        for badge in badges().cycle().take(messages)
        {
            let _ = table.sender_slot(badge);
            most = most.max(table.slots.len());
            if table.resync_due()
            {
                resyncs += 1;
                let mut snapshot: Vec<u64> = table.slots.keys().copied().collect();
                snapshot.sort_unstable();
                let missing: Vec<u64> = evictable(&snapshot, &[alive]).collect();
                for badge in missing
                {
                    table.retire(badge, Eviction::Resync);
                }
                let left: Vec<u64> = table.slots.keys().copied().collect();
                assert_eq!(left, [alive]);
            }
        }
        assert!(resyncs > 1, "a message made slots again: {resyncs} resyncs");
        assert!(most as u64 <= RESYNC_SLOTS + 1, "{most} live slots");
    }

    // Defect caught: a message refused or taken on a line count that differs
    // from the lines its consumption completes (a newline, a full partial
    // line, the partial line a slot already holds).
    #[test]
    fn a_message_completes_a_line_per_newline_and_per_full_partial_line()
    {
        assert_eq!(lines_completed(0, b"no newline"), 0);
        assert_eq!(lines_completed(0, b"a\nb\n\n"), 3);
        assert_eq!(lines_completed(LINE_BUF_SIZE - 1, b"x"), 1);
        assert_eq!(lines_completed(LINE_BUF_SIZE - 1, b"x\n"), 2);
        assert_eq!(lines_completed(0, &[b'y'; 2 * LINE_BUF_SIZE]), 2);
    }

    // Defect caught: a sender held past its window, refused with an empty
    // window, or given no error headroom; a wrong excess, and with it a wrong
    // retry hint.
    #[test]
    fn the_window_refuses_only_past_its_size_and_never_an_empty_one()
    {
        use ipc::stream_labels::{LEVEL_DEBUG, LEVEL_ERROR, LEVEL_WARN};
        assert_eq!(admit(0, 500, LEVEL_DEBUG), Admit::Accept);
        assert_eq!(admit(HOLD_WINDOW - 1, 1, LEVEL_WARN), Admit::Accept);
        assert_eq!(admit(HOLD_WINDOW, 0, LEVEL_WARN), Admit::Accept);
        // A message that completes no line is taken past the window.
        assert_eq!(admit(3 * HOLD_WINDOW, 0, LEVEL_WARN), Admit::Accept);
        assert_eq!(
            admit(HOLD_WINDOW - 1, 3, LEVEL_WARN),
            Admit::Refuse { excess: 2 }
        );
        assert_eq!(admit(HOLD_WINDOW, 1, LEVEL_ERROR), Admit::Accept);
        assert_eq!(
            admit(2 * HOLD_WINDOW, 1, LEVEL_ERROR),
            Admit::Refuse { excess: 1 }
        );
    }

    // Defect caught: a history sized off the machine's RAM outside its floor
    // or ceiling, or a slot's share not scaled with it or shorter than a crash
    // block.
    #[test]
    fn the_bounds_scale_with_ram_between_the_floor_and_the_ceiling()
    {
        assert_eq!(Bounds::for_ram(0), Bounds::FLOOR);
        assert_eq!(Bounds::for_ram(512 << 20), Bounds::FLOOR);
        assert_eq!(
            Bounds::for_ram(1 << 30),
            Bounds {
                bytes: 512 * 1024,
                per_slot: crash_report::MAX_LINES,
            }
        );
        assert_eq!(
            Bounds::for_ram(2 << 30),
            Bounds {
                bytes: 1024 * 1024,
                per_slot: 128,
            }
        );
        let top = Bounds {
            bytes: HISTORY_BYTES_MAX,
            per_slot: PER_SLOT_HISTORY_MAX,
        };
        assert_eq!(Bounds::for_ram(4 << 30), top);
        assert_eq!(Bounds::for_ram(u64::MAX), top);
    }

    // Defect caught: the byte bound evicting an entry the hold sink has not
    // written while a written one is left, or, once none is, taking a quiet
    // sender's line rather than the flooding sender's.
    #[test]
    fn the_byte_bound_keeps_unwritten_entries_while_a_written_one_is_left()
    {
        let mut table = SlotTable::default();
        let line = [b'x'; LINE_BUF_SIZE];
        // Sender 1 logs one line, then senders 2.. fill the history.
        table.install_history_line(1, 0, INFO, &line);
        let mut badge = 2;
        while table.history.bytes() + ENTRY_FIXED_BYTES + LINE_BUF_SIZE <= HISTORY_BYTES_MIN
        {
            table.install_history_line(badge, 0, INFO, &line);
            badge += 1;
        }
        // The hold sink has written entries 0 and 1 only.
        table.history.set_mark(0, Some(hold(2)));
        table.install_history_line(badge, 0, INFO, &line);
        table.install_history_line(badge, 0, INFO, &line);
        assert_eq!(seqs_of(&table, 1), [0u64; 0], "written entries go first");
        assert_eq!(seqs_of(&table, 2), [0u64; 0]);
        assert_eq!(seqs_of(&table, 3), [2], "an unwritten one stays");
        // None written is left: the badge with the most entries loses its
        // oldest.
        table.install_history_line(badge, 0, INFO, &line);
        assert_eq!(seqs_of(&table, 3), [2]);
        assert_eq!(seqs_of(&table, badge).len(), 2);
        assert_eq!(table.history.bytes(), recount(&table));
    }

    // Defect caught: the per-slot bound dropping a kernel or logd line the hold
    // sink has not written, which the kernel reader then acknowledges, or a
    // windowed sender's slot kept past the bound.
    #[test]
    fn an_unwindowed_slot_keeps_its_unwritten_entries_past_the_per_slot_bound()
    {
        use ipc::log_badges::{LOG_BADGE_KERNEL, LOG_BADGE_LOGD};
        let mut table = SlotTable::default();
        table.history.set_mark(0, Some(hold(0)));
        let over = PER_SLOT_HISTORY_MIN + 8;
        for badge in [LOG_BADGE_KERNEL, LOG_BADGE_LOGD, 7]
        {
            for i in 0..over as u64
            {
                let (slot, history) = table.sender_slot(badge).unwrap();
                history.push_text(slot, badge, i, INFO, b"line");
            }
        }
        assert_eq!(seqs_of(&table, LOG_BADGE_KERNEL).len(), over);
        assert_eq!(seqs_of(&table, LOG_BADGE_LOGD).len(), over);
        assert_eq!(seqs_of(&table, 7).len(), PER_SLOT_HISTORY_MIN);
        // Once the hold sink has written them, the bound drops them again.
        table
            .history
            .set_mark(0, Some(hold(table.history.next_seq())));
        let (slot, history) = table.sender_slot(LOG_BADGE_KERNEL).unwrap();
        history.push_text(slot, LOG_BADGE_KERNEL, 0, INFO, b"line");
        assert_eq!(
            seqs_of(&table, LOG_BADGE_KERNEL).len(),
            PER_SLOT_HISTORY_MIN
        );
        assert_eq!(table.history.bytes(), recount(&table));
    }

    // Defect caught: a window counting entries the hold sink has written,
    // entries the history no longer holds, or another sender's.
    #[test]
    fn a_slot_counts_its_held_entries_the_hold_sink_has_not_written()
    {
        let mut table = SlotTable::default();
        for _ in 0..3
        {
            table.install_history_line(1, 0, INFO, b"one");
            table.install_history_line(2, 0, INFO, b"two");
        }
        assert_eq!(table.unwritten_of(1, &ALL), 0, "no hold sink, no window");
        table.history.set_mark(0, Some(hold(2)));
        assert_eq!(table.unwritten_of(1, &ALL), 2);
        assert_eq!(table.unwritten_of(2, &ALL), 2);
        table.history.remove(4);
        assert_eq!(table.unwritten_of(1, &ALL), 1);
        assert_eq!(table.unwritten_of(9, &ALL), 0);
    }

    // Defect caught: a window counting entries the hold sink does not show (a
    // debug flood holding a sender back from a sink at info), counting while
    // the sink holds nobody, or taking the smaller of two hold sinks' counts.
    #[test]
    fn a_window_counts_only_the_entries_a_holding_hold_sink_shows()
    {
        let mut table = SlotTable::default();
        for _ in 0..3
        {
            push(&mut table, 1, DEBUG, b"debug");
            push(&mut table, 1, INFO, b"info");
        }
        table.history.set_mark(0, Some(mark(0, INFO, Pace::Hold)));
        assert_eq!(table.unwritten_of(1, &ALL), 3);
        assert_eq!(
            table.unwritten_of(1, &[false, true]),
            0,
            "a stalled sink holds nobody"
        );
        table.history.set_mark(1, Some(hold(4)));
        assert_eq!(
            table.unwritten_of(1, &ALL),
            3,
            "the larger count of the two"
        );
        table.history.set_mark(0, Some(mark(4, INFO, Pace::Skip)));
        assert_eq!(
            table.unwritten_of(1, &ALL),
            2,
            "a skip sink counts toward no window"
        );
    }

    // Defect caught: a crash block whose head the per-slot bound drops from the
    // slot it is in at the floor: the crash report's own, or the crash
    // service's, an ordinary sender, where a block goes after the decline.
    #[test]
    fn a_whole_crash_block_stays_in_any_senders_slot()
    {
        use ipc::log_labels::crash_report_badge;
        let service = ipc::log_badges::LOG_BADGE_FIRST_CHILD + 4;
        let report = crash_report_badge(ipc::log_badges::LOG_BADGE_FIRST_CHILD + 5);
        let mut table = SlotTable::with_bounds(Bounds::for_ram(0));
        let mut first = Vec::new();
        for badge in [service, report]
        {
            push(&mut table, badge, INFO, b"an earlier line");
            first.push(push(&mut table, badge, INFO, b"CRASH-BEGIN"));
            for _ in 1..crash_report::MAX_LINES
            {
                push(&mut table, badge, INFO, &[b'x'; LINE_BUF_SIZE]);
            }
        }
        for (badge, begin) in [service, report].into_iter().zip(first)
        {
            let kept = seqs_of(&table, badge);
            assert_eq!(kept.len(), crash_report::MAX_LINES);
            assert_eq!(kept.first(), Some(&begin), "the block's first line stays");
        }
        assert_eq!(table.history.bytes(), recount(&table));
    }

    // Defect caught: a crash block's line dropped for the report's retired
    // slot and answered as taken, so the crash service never logs it again
    // and the block has no end; or a dead client's late line refused.
    #[test]
    fn a_line_dropped_for_a_retired_slot_is_refused_to_a_crash_report_alone()
    {
        use ipc::log_labels::crash_report_badge;
        let mut table = SlotTable::default();
        let process = ipc::log_badges::LOG_BADGE_FIRST_CHILD + 5;
        let report = crash_report_badge(process);
        for badge in [process, report]
        {
            push(&mut table, badge, INFO, b"line");
            table.retire(badge, Eviction::Death { exit_reason: 0 });
            assert!(table.sender_slot(badge).is_none());
        }
        assert_eq!(
            dropped_answer(report),
            ipc::stream_labels::CRASH_REPORT_ENDED
        );
        assert_eq!(dropped_answer(process), 0);
    }

    // Defect caught: a sender's burst of lines below the hold sink's level,
    // which no window paces, pushing its own unwritten info line out of the
    // per-slot bound; and, with every entry kept, the bound not holding.
    #[test]
    fn the_per_slot_bound_drops_a_senders_unshown_lines_before_its_unwritten_ones()
    {
        let mut table = SlotTable::default();
        table.history.set_mark(0, Some(mark(0, INFO, Pace::Hold)));
        let info = push(&mut table, 1, INFO, b"info");
        for _ in 0..PER_SLOT_HISTORY_MIN + 4
        {
            push(&mut table, 1, DEBUG, b"debug");
        }
        let seqs = seqs_of(&table, 1);
        assert_eq!(seqs.len(), PER_SLOT_HISTORY_MIN);
        assert_eq!(seqs[0], info, "the unwritten info line stays");
        let mut kept_all = SlotTable::default();
        kept_all
            .history
            .set_mark(0, Some(mark(0, INFO, Pace::Hold)));
        for _ in 0..PER_SLOT_HISTORY_MIN + 4
        {
            push(&mut kept_all, 1, INFO, b"info");
        }
        assert_eq!(seqs_of(&kept_all, 1).len(), PER_SLOT_HISTORY_MIN);
        assert_eq!(
            seqs_of(&kept_all, 1)[0],
            4,
            "the oldest goes when all are kept"
        );
        assert_eq!(table.history.bytes(), recount(&table));
    }

    // Defect caught: the byte bound evicting an entry a hold sink shows and has
    // not written while one it does not show is left, so a debug flood costs
    // the console its info lines.
    #[test]
    fn the_byte_bound_evicts_what_no_hold_sink_shows_first()
    {
        let mut table = SlotTable::default();
        let line = [b'x'; LINE_BUF_SIZE];
        table.history.set_mark(0, Some(mark(0, INFO, Pace::Hold)));
        let mut badge = 1;
        while table.history.bytes() + 3 * (ENTRY_FIXED_BYTES + LINE_BUF_SIZE) <= HISTORY_BYTES_MIN
        {
            push(&mut table, badge, INFO, &line);
            badge += 1;
        }
        let debug = push(&mut table, badge, DEBUG, &line);
        badge += 1;
        let first = push(&mut table, badge, INFO, &line);
        assert!(
            table
                .history
                .entry_from(debug)
                .is_some_and(|(s, _)| s == debug)
        );
        push(&mut table, badge + 1, INFO, &line);
        assert!(
            table
                .history
                .entry_from(debug)
                .is_none_or(|(s, _)| s != debug),
            "the debug line is evicted"
        );
        assert!(
            table.history.entry_from(0).is_some_and(|(s, _)| s == 0),
            "info kept"
        );
        assert!(table.history.entry_from(first).is_some());
        assert_eq!(table.history.take_evicted(0), 0, "the sink did not show it");
        assert_eq!(table.history.bytes(), recount(&table));
    }

    // Defect caught: a sink charged drops for entries below its level (a
    // critical-level framebuffer reporting every evicted info line), for the
    // entry its writer is writing, for entries it has passed, or for relayed
    // entries it does not show; or an off sink keeping a count.
    #[test]
    fn each_sink_counts_as_dropped_only_the_evicted_entries_it_owed()
    {
        let mut table = SlotTable::default();
        table.history.set_mark(0, Some(mark(0, INFO, Pace::Hold)));
        table.history.set_mark(1, Some(mark(0, CRIT, Pace::Skip)));
        table.install_history_line(9, 0, CRIT, b"relayed");
        for i in 0..PER_SLOT_HISTORY_MIN as u64 + 4
        {
            push(&mut table, 7, if i % 2 == 0 { INFO } else { CRIT }, b"line");
        }
        // The per-slot bound dropped badge 7's four oldest: two info, two
        // critical; neither sink showed the relayed line, which stays.
        assert_eq!(table.history.take_evicted(0), 4);
        assert_eq!(table.history.take_evicted(1), 2);
        assert_eq!(
            table.history.take_evicted(0),
            0,
            "taking the count clears it"
        );
        // Sink 1's writer is writing entry 6 (critical); entry 5 is info.
        table.history.set_mark(
            1,
            Some(Mark {
                taken: Some(6),
                ..table.history.mark(1).unwrap()
            }),
        );
        push(&mut table, 7, INFO, b"line");
        push(&mut table, 7, INFO, b"line");
        assert_eq!(table.history.take_evicted(0), 2);
        assert_eq!(table.history.take_evicted(1), 0);
        // A sink past the entries counts none; one turned off forgets its
        // count.
        table
            .history
            .set_mark(0, Some(mark(table.history.next_seq(), INFO, Pace::Hold)));
        push(&mut table, 7, INFO, b"line");
        assert_eq!(table.history.take_evicted(0), 0);
        push(&mut table, 7, CRIT, b"line");
        table.history.set_mark(1, None);
        assert_eq!(table.history.take_evicted(1), 0);
    }

    // Defect caught: the walk back from an entry starting at or after it, or a
    // range read past its end, or one whose end is before its start
    // panicking.
    #[test]
    fn the_history_walks_back_from_an_entry_and_reads_a_range()
    {
        let mut table = SlotTable::default();
        for _ in 0..5
        {
            push(&mut table, 1, INFO, b"line");
        }
        let back: Vec<u64> = table.history.before(3).map(|(s, _)| s).collect();
        assert_eq!(back, [2, 1, 0]);
        let range: Vec<u64> = table.history.between(1, 4).map(|(s, _)| s).collect();
        assert_eq!(range, [1, 2, 3]);
        assert_eq!(table.history.between(4, 1).count(), 0);
    }

    // Defect caught: an emergency walk that writes an entry its predicate
    // refuses, one before the last walk's end, more than its backlog, or its
    // entries out of order, or that keeps the oldest of more than its backlog
    // in place of the newest.
    #[test]
    fn the_emergency_walk_takes_the_newest_entries_it_walks_within_its_bounds()
    {
        let mut table = SlotTable::default();
        let levels = [INFO, DEBUG, CRIT, INFO, DEBUG, INFO, INFO];
        for level in levels
        {
            push(&mut table, 1, level, b"line");
        }
        let emergency = push(&mut table, 1, ipc::stream_labels::LEVEL_EMERGENCY, b"down");
        // A sink at critical walks what it would show at info and does not.
        let walks = |entry: &HistoryEntry| (CRIT + 1..=INFO).contains(&level_or_info(entry.level));
        let mut out = [u64::MAX; 8];
        let n = table.history.walk_back(emergency, 0, walks, &mut out);
        assert_eq!(out.get(..n), Some(&[0, 3, 5, 6][..]));
        let mut two = [0; 2];
        let n = table.history.walk_back(emergency, 0, walks, &mut two);
        assert_eq!(
            two.get(..n),
            Some(&[5, 6][..]),
            "the newest within the backlog"
        );
        let n = table.history.walk_back(emergency, 4, walks, &mut out);
        assert_eq!(
            out.get(..n),
            Some(&[5, 6][..]),
            "none before the last walk's end"
        );
        assert_eq!(table.history.walk_back(emergency, 0, walks, &mut []), 0);
        let n = table.history.walk_back(emergency, 0, |_| false, &mut out);
        assert_eq!(n, 0, "nothing the predicate takes");
    }

    // Defect caught: a sink's cursor reading a dropped entry, skipping a held
    // one, or miscounting the entries it missed.
    #[test]
    fn a_cursor_reads_the_next_held_entry_and_sees_the_gap_before_it()
    {
        let mut table = SlotTable::default();
        for _ in 0..4
        {
            table.install_history_line(1, 0, INFO, b"line");
        }
        table.history.remove(1);
        table.history.remove(2);
        let (seq, entry) = table.history.entry_from(1).unwrap();
        assert_eq!(seq, 3);
        assert_eq!(entry.origin, Origin::Relayed);
        assert!(table.history.entry_from(4).is_none());
        assert_eq!(table.history.next_seq(), 4);
    }

    // Defect caught: logd's lines from before the handover lost, numbered
    // ahead of the older entries the handover installed, or rendered unnamed.
    #[test]
    fn earlier_lines_are_retained_after_the_handover_entries_under_their_name()
    {
        let mut early = SlotTable::default();
        early.register_name(4, b"logd");
        let (slot, history) = early.sender_slot(4).unwrap();
        history.push_text(slot, 4, 5, INFO, b"started");
        let mut table = SlotTable::default();
        table.install_history_line(20, 1, INFO, b"relayed");
        table.absorb(early);
        let order: Vec<(u64, u64, Origin)> = table
            .history
            .entries
            .iter()
            .map(|(&s, e)| (s, e.badge, e.origin))
            .collect();
        assert_eq!(order, [(0, 20, Origin::Relayed), (1, 4, Origin::Live)]);
        assert_eq!(table.name_of(4), (&b"logd"[..], 1));
        assert_eq!(table.history.bytes(), recount(&table));
    }

    // Defect caught: a drop notice whose count grows leaving its charge
    // stale, so the bound drifts.
    #[test]
    fn replacing_an_entrys_text_keeps_the_charge_exact()
    {
        let mut table = SlotTable::default();
        let (slot, history) = table.sender_slot(4).unwrap();
        let seq = history.push_text(slot, 4, 0, INFO, b"framebuffer: 1 lines dropped");
        table
            .history
            .replace_text(seq, b"framebuffer: 1000 lines dropped");
        assert_eq!(table.history.bytes(), recount(&table));
        assert_eq!(
            &*table.history.entry_from(seq).unwrap().1.bytes,
            b"framebuffer: 1000 lines dropped"
        );
    }

    // Defect caught: two slots sharing a serial, a badge that lives again
    // taking its retired slot's serial, or an entry naming the slot or the
    // name generation of another moment than its retention.
    #[test]
    fn each_slot_has_its_own_serial_and_entries_keep_theirs()
    {
        let mut table = SlotTable::default();
        table.install_history_line(5, 0, INFO, b"unnamed");
        table.install_from_handover(5, b"five", 1);
        table.install_history_line(5, 1, INFO, b"named");
        table.install_history_line(6, 2, INFO, b"six");
        table.retire(5, Eviction::Resync);
        table.install_history_line(5, 3, INFO, b"again");
        let rows: Vec<(u64, u8, u64, u32)> = {
            let mut v: Vec<_> = table
                .slot_rows()
                .map(|r| (r.badge, r.state, r.serial, r.generation))
                .collect();
            v.sort_unstable();
            v
        };
        assert_eq!(
            rows,
            [
                (5, SLOT_LIVE, 3, 0),
                (5, SLOT_EVICTED_RESYNC, 1, 1),
                (6, SLOT_LIVE, 2, 0)
            ]
        );
        let entries: Vec<(u64, u64, u32)> = table
            .history_up(0)
            .map(|r| (r.badge, r.entry.serial, r.entry.generation))
            .collect();
        assert_eq!(entries, [(5, 1, 0), (5, 1, 1), (6, 2, 0), (5, 3, 0)]);
    }

    // Defect caught: a name generation that wraps, so a reader keeping a
    // slot's name takes an older name for a newer one, or a name the slot
    // cannot take drawing a number nobody shows.
    #[test]
    fn a_name_generation_at_its_limit_keeps_the_last_name()
    {
        let mut table = SlotTable::default();
        table.register_name(1, b"first");
        let slot = table.slots.get_mut(&1).unwrap();
        assert_eq!(slot.generation(), 1);
        slot.generation = u32::MAX - 1;
        table.register_name(1, b"last");
        table.register_name(1, b"ignored");
        let slot = &table.slots[&1];
        assert_eq!((slot.name(), slot.generation()), (&b"last"[..], u32::MAX));
        table.register_name(2, b"ignored");
        assert_eq!(table.name_of(2), (&b"ignored"[..], 1));
    }

    /// Each live and retired slot's badge, name and instance number, sorted.
    fn labels(table: &SlotTable) -> Vec<(u64, Vec<u8>, u32)>
    {
        let mut v: Vec<_> = table
            .slot_rows()
            .map(|r| (r.badge, r.name.to_vec(), r.instance))
            .collect();
        v.sort_unstable();
        v
    }

    // Defect caught: a later instance of a name given the first's number, a
    // restarted sender (a new badge) taking back its predecessor's number, or
    // a sender's repeated registration of its own name counted as a new
    // instance or a new name generation.
    #[test]
    fn each_instance_of_a_name_takes_the_next_number_and_keeps_it()
    {
        let mut table = SlotTable::default();
        table.register_name(1, b"fatfs");
        table.register_name(2, b"fatfs");
        table.register_name(2, b"fatfs");
        assert_eq!(table.slots[&2].generation(), 1);
        table.retire(1, Eviction::Death { exit_reason: 0 });
        table.register_name(3, b"fatfs");
        // A rename away and back is a new instance.
        table.register_name(2, b"other");
        table.register_name(2, b"fatfs");
        assert_eq!(
            labels(&table),
            [
                (1, b"fatfs".to_vec(), 1),
                (2, b"fatfs".to_vec(), 4),
                (3, b"fatfs".to_vec(), 3)
            ]
        );
        // The retired slot's entries render under its own number.
        assert_eq!(table.name_of(1), (&b"fatfs"[..], 1));
        // An evicted sender's late registration names no slot.
        table.register_name(1, b"late");
        assert_eq!(table.name_of(1), (&b"fatfs"[..], 1));
    }

    // Defect caught: logd's numbering restarting at the handover, so a name's
    // next instance repeats a number init-logd gave (a slot's, or that of a
    // sender init-logd evicted, which only its counts carry), or a handed-over
    // slot renumbered.
    #[test]
    fn the_handover_numbers_and_counts_continue_in_logds_numbering()
    {
        let mut table = SlotTable::default();
        table.install_from_handover(1, b"fatfs", 2);
        table.observe_count(b"vfsd", 3);
        table.observe_count(b"fatfs", 1);
        table.observe_overflow(7);
        table.register_name(2, b"fatfs");
        table.register_name(3, b"vfsd");
        assert_eq!(table.name_of(1), (&b"fatfs"[..], 2));
        assert_eq!(table.name_of(2), (&b"fatfs"[..], 3));
        assert_eq!(table.name_of(3), (&b"vfsd"[..], 4));
        // A resent slot with the label it holds is left as it is.
        table.install_from_handover(1, b"fatfs", 2);
        assert_eq!(table.slots[&1].generation(), 1);
        // One resent with its name under a later number (init-logd renamed it
        // and named it back between the two sends) takes that number.
        table.install_from_handover(1, b"fatfs", 5);
        assert_eq!(table.name_of(1), (&b"fatfs"[..], 5));
        assert_eq!(table.slots[&1].generation(), 2);
        // The overflow counter goes on from init-logd's.
        let mut full = SlotTable::default();
        for n in 0..NAME_COUNTERS
        {
            full.register_name(n as u64 + 1, format!("n{n}").as_bytes());
        }
        full.observe_overflow(7);
        full.register_name(9999, b"new");
        assert_eq!(full.name_of(9999), (&b"new"[..], 8));
    }

    // Defect caught: logd's own slot, named before the handover, keeping a
    // number a handed-over sender of the same name holds.
    #[test]
    fn an_absorbed_slot_is_numbered_in_the_table_that_absorbs_it()
    {
        let mut early = SlotTable::default();
        early.register_name(4, b"logd");
        let (slot, history) = early.sender_slot(4).unwrap();
        history.push_text(slot, 4, 5, INFO, b"started");
        let mut table = SlotTable::default();
        table.install_from_handover(20, b"logd", 1);
        table.absorb(early);
        assert_eq!(table.name_of(4), (&b"logd"[..], 2));
    }

    #[test]
    fn history_walks_start_where_they_are_asked_both_ways()
    {
        let mut table = SlotTable::default();
        for us in 0..5
        {
            table.install_history_line(1, us, INFO, b"x");
        }
        let seqs = |it: &mut dyn Iterator<Item = HistoryRow<'_>>| -> Vec<u64> {
            it.map(|r| r.entry.seq).collect()
        };
        assert_eq!(seqs(&mut table.history_up(0)), [0, 1, 2, 3, 4]);
        assert_eq!(seqs(&mut table.history_up(3)), [3, 4]);
        assert_eq!(seqs(&mut table.history_up(5)), [0u64; 0]);
        assert_eq!(seqs(&mut table.history_down(None)), [4, 3, 2, 1, 0]);
        assert_eq!(seqs(&mut table.history_down(Some(2))), [1, 0]);
        assert_eq!(seqs(&mut table.history_down(Some(0))), [0u64; 0]);
        let origins: Vec<u8> = table.history_up(0).map(|r| r.entry.origin).collect();
        assert!(origins.iter().all(|&o| o == ORIGIN_RELAYED));
    }

    /// A sender of the previous boot.
    fn sender(badge: u64, name: &[u8], instance: u32) -> PreviousSender<'_>
    {
        PreviousSender {
            badge,
            name,
            instance,
            owner: OwnerKey::SYSTEM,
        }
    }

    // Defect caught: a previous entry rendered under the live slot that
    // shares its badge (badges are drawn afresh each boot), two senders of
    // the previous boot under one badge merged into one slot, or a previous
    // slot listed by the badge order, which a resume by badge cannot pass.
    #[test]
    fn previous_entries_take_slots_of_their_own_named_by_serial()
    {
        let mut table = SlotTable::default();
        table.register_name(7, b"vfsd");
        push(&mut table, 7, INFO, b"live");
        let a = table.install_previous_line(sender(7, b"fatfs", 2), 900, INFO, b"old a");
        let b = table.install_previous_line(sender(7, b"netd", 1), 901, INFO, b"old b");
        let c = table.install_previous_line(sender(7, b"fatfs", 2), 902, CRIT, b"old c");
        let entry = |seq| table.history().entry_from(seq).map(|(_, e)| e).unwrap();
        assert_eq!(table.name_of_entry(entry(a)), (&b"fatfs"[..], 2));
        assert_eq!(table.name_of_entry(entry(b)), (&b"netd"[..], 1));
        assert_eq!(table.name_of_entry(entry(c)), (&b"fatfs"[..], 2));
        assert_eq!(table.name_of_entry(entry(0)), (&b"vfsd"[..], 1));
        assert_eq!(table.name_of(7), (&b"vfsd"[..], 1));
        assert_eq!(entry(a).us, 900);
        assert_eq!(entry(a).serial, entry(c).serial);
        let mut rows: Vec<_> = table
            .slot_rows()
            .map(|r| (r.badge, r.state, r.serial, r.name.to_vec(), r.generation))
            .collect();
        rows.sort_by_key(|r| r.2);
        assert_eq!(
            rows,
            [
                (7, SLOT_LIVE, 1, b"vfsd".to_vec(), 1),
                (7, SLOT_PREVIOUS, 2, b"fatfs".to_vec(), 0),
                (7, SLOT_PREVIOUS, 3, b"netd".to_vec(), 0),
            ]
        );
        let origins: Vec<u8> = table.history_up(1).map(|r| r.entry.origin).collect();
        assert_eq!(origins, [ORIGIN_PREVIOUS; 3]);
    }

    // Defect caught: the previous boot's last lines of one busy sender cut to
    // a slot's bound, or a name read from the store kept in a form no
    // registered name takes.
    #[test]
    fn previous_entries_are_bound_by_bytes_alone_and_stored_names()
    {
        let mut table = SlotTable::default();
        let many = table.history.bounds.per_slot * 3;
        for us in 0..many
        {
            table.install_previous_line(sender(3, b"svc#2", 1), us as u64, INFO, b"line");
        }
        assert_eq!(table.history().len(), many);
        let mut stored = [0u8; MAX_NAME_LEN];
        let len = stored_name(b"svc#2", &mut stored);
        let rows: Vec<_> = table.slot_rows().map(|r| r.name.to_vec()).collect();
        assert_eq!(rows, [stored[..len].to_vec()]);
    }

    // Defect caught: the previous boot's kernel lines, kept in the store under
    // `kernel`, installed under `kernel_`, the name of a process that
    // registered the kernel's.
    #[test]
    fn a_previous_kernel_line_keeps_the_kernels_name()
    {
        use ipc::log_badges::LOG_BADGE_KERNEL;
        use logd_codec::kernel::KERNEL_NAME;

        let mut table = SlotTable::default();
        table.install_previous_line(sender(LOG_BADGE_KERNEL, KERNEL_NAME, 1), 1, INFO, b"panic");
        table.install_previous_line(sender(9, KERNEL_NAME, 1), 2, INFO, b"impostor");
        let rows: Vec<_> = table.slot_rows().map(|r| r.name.to_vec()).collect();
        assert_eq!(rows, [KERNEL_NAME.to_vec(), b"kernel_".to_vec()]);
    }

    // Defect caught: the previous boot's crash-report lines, kept in the
    // store under `crash-report`, installed under `crash-report_`, the name
    // of a process that registered `crash-report`, so only the slot's flag
    // tells the two apart.
    #[test]
    fn a_previous_crash_report_keeps_its_name()
    {
        use ipc::log_labels::{CRASH_REPORT_NAME, crash_report_badge};

        let mut table = SlotTable::default();
        let report = crash_report_badge(5);
        table.install_previous_line(sender(report, CRASH_REPORT_NAME, 1), 1, INFO, b"fault");
        table.install_previous_line(sender(5, CRASH_REPORT_NAME, 1), 2, INFO, b"impostor");
        let rows: Vec<_> = table
            .slot_rows()
            .map(|r| (r.name.to_vec(), r.crash_report))
            .collect();
        assert_eq!(
            rows,
            [
                (CRASH_REPORT_NAME.to_vec(), true),
                (b"crash-report_".to_vec(), false)
            ]
        );
    }

    // Defect caught: a previous slot listed after the history dropped every
    // entry of it, or a sink that passes previous entries counted as owing
    // them.
    #[test]
    fn a_previous_slot_leaves_the_list_with_its_last_entry()
    {
        let mut table = SlotTable::with_bounds(Bounds {
            bytes: HISTORY_BYTES_MIN,
            per_slot: PER_SLOT_HISTORY_MIN,
        });
        let seq = table.install_previous_line(sender(3, b"gone", 1), 0, INFO, b"old");
        let previous = table
            .history()
            .entry_from(seq)
            .map(|(_, e)| e.clone())
            .unwrap();
        assert!(hold(0).shows(&previous));
        assert!(!mark(0, DEBUG, Pace::Hold).shows(&previous));
        assert_eq!(table.slot_rows().count(), 1);
        // Fill the history with live lines until the previous entry goes.
        let mut n = 0u64;
        while table.history().entry_from(0).is_some_and(|(s, _)| s == seq)
        {
            n += 1;
            push(&mut table, 100 + n, INFO, &[b'x'; LINE_BUF_SIZE]);
        }
        assert!(table.slot_rows().all(|r| r.state == SLOT_LIVE));
    }

    /// A server session's origin of `profile`, owned by owner `[1; 16]`.
    fn session_origin(profile: &[u8]) -> OriginEntry
    {
        owned_origin(profile, Class::Server, 1)
    }

    /// A session's origin of `profile` and `class`, owned by owner
    /// `[owner; 16]`.
    fn owned_origin(profile: &[u8], class: Class, owner: u8) -> OriginEntry
    {
        OriginEntry {
            class,
            ended: false,
            owner: OwnerId([owner; 16]),
            session: Some(OriginSession {
                id: ipc::log_labels::SessionId {
                    slot: 0,
                    generation: 1,
                },
                profile: ipc::log_labels::ProfileName::new(profile).unwrap(),
            }),
        }
    }

    /// Retain a live text line of `badge`, a sender of `origin`.
    fn push_of(table: &mut SlotTable, badge: u64, origin: SlotOrigin, line: &[u8]) -> u64
    {
        let (slot, history) = table.origin_slot(badge, origin).unwrap();
        history.push_text(slot, badge, 0, INFO, line)
    }

    /// The origin of the senders of session reference `session`.
    fn of_session(session: u32) -> SlotOrigin
    {
        SlotOrigin {
            session,
            service: false,
        }
    }

    /// The charge of a text line of `len` bytes.
    fn line_charge(len: usize) -> usize
    {
        ENTRY_FIXED_BYTES + len
    }

    // Defect caught: a crash report init-logd labelled shown under another
    // number after the handover, or its number given to the next one.
    #[test]
    fn a_crash_reports_number_continues_across_the_handover()
    {
        use ipc::log_labels::{CRASH_REPORT_NAME, crash_report_badge};
        let mut table = SlotTable::default();
        let child = ipc::log_badges::LOG_BADGE_FIRST_CHILD + 3;
        let [first, second, third] = [0, 1, 2].map(|i| crash_report_badge(child + i));
        table.install_from_handover(second, CRASH_REPORT_NAME, 2);
        table.install_from_handover(first, CRASH_REPORT_NAME, 1);
        table.install_history_line(second, 5, INFO, b"FAULT");
        assert_eq!(table.name_of(first), (CRASH_REPORT_NAME, 1));
        assert_eq!(table.name_of(second), (CRASH_REPORT_NAME, 2));
        let _ = table.sender_slot(third).unwrap();
        assert_eq!(table.name_of(third), (CRASH_REPORT_NAME, 3));
    }

    // Defect caught: a crash report's slot shown under a name its writer
    // chose (a process naming its lines `crash-report`, a crash report
    // taking another name), two crash reports under one label, a crash
    // report's slot not flagged or owned as another origin's, or a crash
    // report refused as a sender that lost its name.
    #[test]
    fn a_crash_reports_slot_is_named_and_flagged_by_logd_alone()
    {
        use ipc::log_labels::{CRASH_REPORT_NAME, crash_report_badge};
        let mut table = SlotTable::default();
        let a = table
            .open_session(owned_origin(b"a", Class::Interactive, 0xA))
            .unwrap();
        let child = ipc::log_badges::LOG_BADGE_FIRST_CHILD + 3;
        let first = crash_report_badge(child);
        let second = crash_report_badge(child + 1);
        assert!(!table.name_lost(first));
        assert!(!table.register_origin_name(first, SlotOrigin::SYSTEM, b"svc"));
        assert!(!table.register_origin_name(second, of_session(a), b"svc"));
        let _ = table.sender_slot(first).unwrap();
        let _ = table.origin_slot(second, of_session(a)).unwrap();
        assert_eq!(table.name_of(first), (CRASH_REPORT_NAME, 1));
        assert_eq!(table.name_of(second), (CRASH_REPORT_NAME, 2));
        assert!(!table.register_origin_name(first, SlotOrigin::SYSTEM, b"svc"));
        assert_eq!(table.name_of(first), (CRASH_REPORT_NAME, 1));
        table.install_from_handover(first, b"svc", 9);
        assert_eq!(table.name_of(first), (CRASH_REPORT_NAME, 1));
        // The slot a line init-logd passed on makes is named too.
        let third = crash_report_badge(child + 2);
        table.install_history_line(third, 5, INFO, b"FAULT");
        assert_eq!(table.name_of(third), (CRASH_REPORT_NAME, 3));
        let mut stored = [0u8; MAX_NAME_LEN];
        let len = stored_name(CRASH_REPORT_NAME, &mut stored);
        table.register_name(child, stored.get(..len).unwrap());
        assert_ne!(table.name_of(child).0, CRASH_REPORT_NAME);
        let owner_a = OwnerKey::of_session(Class::Interactive, OwnerId([0xA; 16]));
        let rows: Vec<(u64, bool, OwnerKey)> = table
            .owned_slot_rows()
            .map(|(owner, row)| (row.badge, row.crash_report, owner))
            .collect();
        for row in [
            (first, true, OwnerKey::SYSTEM),
            (second, true, owner_a),
            (child, false, OwnerKey::SYSTEM),
        ]
        {
            assert!(rows.contains(&row), "{row:?} {rows:?}");
        }
        let _ = table.retire(first, Eviction::Death { exit_reason: 1 });
        assert!(
            table
                .slot_rows()
                .any(|r| r.badge == first && r.crash_report && r.state == SLOT_EVICTED_DEATH)
        );
    }

    // Defect caught: a session reader's subscriber woken for an entry its
    // scope hides (another session's, the system's under `own`), or not
    // woken for one it shows; or a scope's rows, history or owner lookup
    // that mark an entry with an owner other than the one it was retained
    // under, so a reader is shown what its scope does not name.
    #[test]
    fn a_reader_is_shown_and_woken_only_for_the_entries_its_scope_names()
    {
        let mut table = SlotTable::with_bounds(Bounds {
            bytes: usize::MAX,
            per_slot: usize::MAX,
        });
        let a = table
            .open_session(owned_origin(b"a", Class::Interactive, 0xA))
            .unwrap();
        let b = table
            .open_session(owned_origin(b"b", Class::Interactive, 0xB))
            .unwrap();
        let owner_a = OwnerKey::of_session(Class::Interactive, OwnerId([0xA; 16]));
        let owner_b = OwnerKey::of_session(Class::Interactive, OwnerId([0xB; 16]));
        let own_a = Scope::new(&[OwnerId([0xA; 16])]).unwrap();
        let own_b = Scope::new(&[OwnerId([0xB; 16])]).unwrap();
        let system = push(&mut table, 1, INFO, b"system");
        let theirs = push_of(&mut table, 2, of_session(b), b"theirs");
        // Only the system's and b's entries since `system`: a's reader is
        // not woken, b's is, and a reader with the system's origin is too.
        assert!(!table.shows_since(system, &own_a));
        assert!(table.shows_since(system, &own_b));
        assert!(table.shows_since(system, &own_a.with_system()));
        assert!(!table.shows_since(theirs, &own_a.with_system()));
        assert!(table.shows_since(system, &Scope::ALL));
        assert!(!table.shows_since(system, &Scope::NONE));
        let ours = push_of(&mut table, 3, of_session(a), b"ours");
        assert!(table.shows_since(ours, &own_a));
        assert!(!table.shows_since(ours, &own_b));
        // Past the newest entry nothing is shown.
        assert!(!table.shows_since(ours + 1, &Scope::ALL));
        // Every row and every history entry carries the owner its slot
        // retains under.
        let owners: Vec<(u64, OwnerKey)> = table
            .owned_slot_rows()
            .map(|(owner, row)| (row.badge, owner))
            .collect();
        for (badge, owner) in [(1, OwnerKey::SYSTEM), (2, owner_b), (3, owner_a)]
        {
            assert!(owners.contains(&(badge, owner)), "{badge} {owners:?}");
        }
        let history: Vec<(u64, OwnerKey)> = table
            .history_up(0)
            .map(|r| (r.entry.seq, r.owner))
            .collect();
        assert_eq!(
            history,
            [
                (system, OwnerKey::SYSTEM),
                (theirs, owner_b),
                (ours, owner_a)
            ]
        );
        let serial_of = |badge: u64| {
            table
                .slot_rows()
                .find(|r| r.badge == badge)
                .map(|r| r.serial)
                .unwrap()
        };
        assert_eq!(table.owner_by_serial(serial_of(3)), Some(owner_a));
        assert_eq!(table.owner_by_serial(serial_of(2)), Some(owner_b));
        assert_eq!(table.owner_by_serial(u64::MAX), None);
        assert!(owner_a.shown_by(&own_a) && !owner_b.shown_by(&own_a));
    }

    // Defect caught: a scope that reads a row or an entry it does not name, or
    // misses one it does: another owner's, the system's without `own+system`,
    // a previous boot's under another owner or class than it was retained
    // under, or one of no origin under any scope but `all`.
    #[test]
    fn each_scope_reads_exactly_its_rows_previous_boot_entries_included()
    {
        let mut table = SlotTable::with_bounds(Bounds {
            bytes: usize::MAX,
            per_slot: usize::MAX,
        });
        let key = |class, owner: u8| OwnerKey::of_session(class, OwnerId([owner; 16]));
        let previous = |table: &mut SlotTable, badge, owner, us, line: &[u8]| {
            table.install_previous_line(
                PreviousSender {
                    owner,
                    ..sender(badge, b"prev", 1)
                },
                us,
                INFO,
                line,
            )
        };
        let p_a = previous(&mut table, 10, key(Class::Server, 0xA), 1, b"prev-a");
        let p_c = previous(&mut table, 11, key(Class::Interactive, 0xC), 2, b"prev-c");
        let p_none = previous(&mut table, 12, OwnerKey::NONE, 3, b"prev-none");
        let p_sys = previous(&mut table, 13, OwnerKey::SYSTEM, 4, b"prev-sys");
        let a = table
            .open_session(owned_origin(b"a", Class::Interactive, 0xA))
            .unwrap();
        let b = table
            .open_session(owned_origin(b"b", Class::Interactive, 0xB))
            .unwrap();
        let system = push(&mut table, 1, INFO, b"system");
        let live_a = push_of(&mut table, 2, of_session(a), b"live-a");
        let live_b = push_of(&mut table, 3, of_session(b), b"live-b");
        let read = |table: &SlotTable, scope: &Scope| {
            let seqs: Vec<u64> = table
                .history_up(0)
                .filter(|r| r.owner.shown_by(scope))
                .map(|r| r.entry.seq)
                .collect();
            let mut badges: Vec<u64> = table
                .owned_slot_rows()
                .filter(|(owner, _)| owner.shown_by(scope))
                .map(|(_, row)| row.badge)
                .collect();
            badges.sort_unstable();
            (seqs, badges)
        };
        let owner = |byte: u8| OwnerId([byte; 16]);
        let own = Scope::new(&[owner(0xA)]).unwrap();
        let own_system = Scope::new(&[owner(0xB)]).unwrap().with_system();
        let sessions = Scope::new(&[owner(0xA), owner(0xC)]).unwrap();
        assert_eq!(read(&table, &own), (vec![p_a, live_a], vec![2, 10]));
        assert_eq!(
            read(&table, &own_system),
            (vec![p_sys, system, live_b], vec![1, 3, 13])
        );
        assert_eq!(
            read(&table, &sessions),
            (vec![p_a, p_c, live_a], vec![2, 10, 11])
        );
        assert_eq!(
            read(&table, &Scope::ALL),
            (
                vec![p_a, p_c, p_none, p_sys, system, live_a, live_b],
                vec![1, 2, 3, 10, 11, 12, 13]
            )
        );
    }

    // Defect caught: a session that fills the history pushing out another
    // session's or the system's entries, or its own dropped newest first.
    #[test]
    fn the_byte_bound_drops_the_entries_of_the_owner_holding_the_most()
    {
        let line = [b'x'; 64];
        let bounds = Bounds {
            bytes: 40 * line_charge(line.len()),
            per_slot: usize::MAX,
        };
        let mut table = SlotTable::with_bounds(bounds);
        let a = table
            .open_session(owned_origin(b"a", Class::Interactive, 0xA))
            .unwrap();
        let b = table
            .open_session(owned_origin(b"b", Class::Interactive, 0xB))
            .unwrap();
        let system: Vec<u64> = (0..4).map(|_| push(&mut table, 1, INFO, &line)).collect();
        let theirs: Vec<u64> = (0..6)
            .map(|_| push_of(&mut table, 2, of_session(b), &line))
            .collect();
        let ours: Vec<u64> = (0..200)
            .map(|_| push_of(&mut table, 3, of_session(a), &line))
            .collect();
        assert_eq!(seqs_of(&table, 1), system);
        assert_eq!(seqs_of(&table, 2), theirs);
        // The flood keeps its newest entries, as many as the rest leaves room
        // for.
        assert_eq!(seqs_of(&table, 3), ours[200 - 30..]);
        let owner_a = OwnerKey::of_session(Class::Interactive, OwnerId([0xA; 16]));
        assert_eq!(
            table.history().owner_bytes(&owner_a),
            30 * line_charge(line.len())
        );
        assert_eq!(
            table.history().owner_bytes(&OwnerKey::SYSTEM),
            4 * line_charge(line.len())
        );
        let entry = table.history().entry_from(ours[199]).unwrap().1;
        assert_eq!((entry.owner, entry.session), (owner_a, a));
        // The other session catches up: the two drop by turns at equal bytes.
        for _ in 0..30
        {
            push_of(&mut table, 2, of_session(b), &line);
        }
        let owner_b = OwnerKey::of_session(Class::Interactive, OwnerId([0xB; 16]));
        let (sa, sb) = (
            table.history().owner_bytes(&owner_a),
            table.history().owner_bytes(&owner_b),
        );
        assert!(sa.abs_diff(sb) <= line_charge(line.len()), "{sa} {sb}");
        assert_eq!(seqs_of(&table, 1), system);
        assert_eq!(table.history().bytes(), recount(&table));
    }

    // Defect caught: an entry a `hold` sink has not written dropped because
    // its owner holds the most while another owner's written entry is left
    // (services/logd/docs/sinks.md § Pace).
    #[test]
    fn a_kept_entry_goes_only_once_no_unkept_one_is_left()
    {
        let line = [b'k'; 64];
        let bounds = Bounds {
            bytes: 40 * line_charge(line.len()),
            per_slot: usize::MAX,
        };
        let mut table = SlotTable::with_bounds(bounds);
        let s = table
            .open_session(owned_origin(b"s", Class::Server, 9))
            .unwrap();
        let theirs: Vec<u64> = (0..6)
            .map(|_| push_of(&mut table, 2, of_session(s), &line))
            .collect();
        // The serial sink has written the session's lines and none of the
        // system's flood, which then holds the most.
        table.history.set_mark(0, Some(hold(theirs[5] + 1)));
        let ours: Vec<u64> = (0..200).map(|_| push(&mut table, 1, INFO, &line)).collect();
        assert_eq!(
            seqs_of(&table, 2),
            [0u64; 0],
            "the written entries go first"
        );
        assert_eq!(seqs_of(&table, 1), ours[200 - 40..]);
        assert_eq!(table.history().bytes(), recount(&table));
    }

    // Defect caught: the system's entries dropped while it holds less than
    // its reserve more than a session holds, or kept past it while a
    // session's are dropped.
    #[test]
    fn the_system_drops_its_own_only_past_its_reserved_share()
    {
        let line = [b'y'; 64];
        let one = line_charge(line.len());
        let bounds = Bounds {
            bytes: 40 * one,
            per_slot: usize::MAX,
        };
        assert_eq!(bounds.system_reserved(), 10 * one);
        let mut table = SlotTable::with_bounds(bounds);
        let s = table
            .open_session(owned_origin(b"s", Class::Server, 5))
            .unwrap();
        let theirs: Vec<u64> = (0..5)
            .map(|_| push_of(&mut table, 2, of_session(s), &line))
            .collect();
        // The system floods: once the history is full, the system, counted at
        // its 35 entries less 10, is above the session's 5 and drops its own.
        let ours: Vec<u64> = (0..200).map(|_| push(&mut table, 1, INFO, &line)).collect();
        assert_eq!(seqs_of(&table, 2), theirs);
        assert_eq!(seqs_of(&table, 1), ours[200 - 35..]);
        // The session floods: the system drops its own until, counted less
        // its reserve, it stands at the session's 15; then each drops its own
        // by turns.
        for _ in 0..200
        {
            push_of(&mut table, 2, of_session(s), &line);
        }
        let system = table.history().owner_bytes(&OwnerKey::SYSTEM);
        let session = table
            .history()
            .owner_bytes(&OwnerKey::of_session(Class::Server, OwnerId([5; 16])));
        assert_eq!(system + session, 40 * one);
        assert!(
            (system - 10 * one).abs_diff(session) <= one,
            "{system} {session}"
        );
    }

    // Defect caught: an owner's quiet session losing its entries to the
    // owner's busy one, or the busy one keeping its oldest.
    #[test]
    fn an_owners_busiest_session_drops_first()
    {
        let line = [b'z'; 32];
        let bounds = Bounds {
            bytes: 20 * line_charge(line.len()),
            per_slot: usize::MAX,
        };
        let mut table = SlotTable::with_bounds(bounds);
        let quiet = table
            .open_session(owned_origin(b"q", Class::Interactive, 7))
            .unwrap();
        let busy = table
            .open_session(owned_origin(b"q", Class::Interactive, 7))
            .unwrap();
        let theirs: Vec<u64> = (0..3)
            .map(|_| push_of(&mut table, 2, of_session(quiet), &line))
            .collect();
        let ours: Vec<u64> = (0..50)
            .map(|_| push_of(&mut table, 3, of_session(busy), &line))
            .collect();
        assert_eq!(seqs_of(&table, 2), theirs);
        assert_eq!(seqs_of(&table, 3), ours[50 - 17..]);
    }

    // Defect caught: a previous boot's entry retained under the system's
    // owner, two owners' senders of one badge and name merged into one
    // slot, a previous slot whose origin no query answers, or one of no
    // origin listed as the system's.
    #[test]
    fn previous_entries_keep_their_owner_and_take_a_previous_origin()
    {
        let mut table = SlotTable::default();
        let live = table.open_session(session_origin(b"live")).unwrap();
        let server = OwnerKey::of_session(Class::Server, OwnerId([9; 16]));
        let interactive = OwnerKey::of_session(Class::Interactive, OwnerId([9; 16]));
        let of = |badge, owner| PreviousSender {
            owner,
            ..sender(badge, b"shell", 1)
        };
        let s1 = table.install_previous_line(of(4, server), 1, INFO, b"a");
        let s2 = table.install_previous_line(of(5, server), 2, INFO, b"b");
        let s3 = table.install_previous_line(of(4, interactive), 3, INFO, b"c");
        let s4 = table.install_previous_line(of(4, OwnerKey::NONE), 4, INFO, b"d");
        let s5 = table.install_previous_line(of(4, OwnerKey::SYSTEM), 5, INFO, b"e");
        let rows: Vec<_> = table
            .slot_rows()
            .filter(|r| r.state == SLOT_PREVIOUS)
            .collect();
        assert_eq!(rows.len(), 5, "one slot per badge and owner");
        let entry = |seq| table.history().entry_from(seq).unwrap().1;
        let serial_session = |seq: u64| {
            let serial = entry(seq).serial;
            let row = rows.iter().find(|r| r.serial == serial).unwrap();
            (row.session, row.unowned)
        };
        let (server_ref, _) = serial_session(s1);
        assert_eq!(
            serial_session(s2),
            (server_ref, false),
            "one origin per owner"
        );
        let (interactive_ref, _) = serial_session(s3);
        assert!(![0, live, server_ref].contains(&interactive_ref));
        assert_eq!(serial_session(s4), (0, true));
        assert_eq!(serial_session(s5), (0, false));
        for (seq, owner, session) in [
            (s1, server, server_ref),
            (s2, server, server_ref),
            (s3, interactive, interactive_ref),
            (s4, OwnerKey::NONE, 0),
            (s5, OwnerKey::SYSTEM, 0),
        ]
        {
            assert_eq!((entry(seq).owner, entry(seq).session), (owner, session));
        }
        let origin = table.origin(server_ref).unwrap();
        assert_eq!(
            (origin.class, origin.owner, origin.ended, origin.session),
            (Class::Server, OwnerId([9; 16]), true, None)
        );
        assert_eq!(table.profile(server_ref), b"");
        assert_eq!(table.history().owner_bytes(&server), 2 * line_charge(1));
    }

    // Defect caught: a session's sender whose slot takes the system's origin,
    // a sender of another origin whose message joins a live slot's, or a
    // QUERY_SLOTS entry without its slot's origin.
    #[test]
    fn a_slot_keeps_the_origin_it_was_created_of()
    {
        let mut table = SlotTable::default();
        let session = table.open_session(session_origin(b"alice")).unwrap();
        assert_eq!(session, 1);
        let ours = SlotOrigin {
            session,
            service: true,
        };
        let (slot, history) = table.origin_slot(9, ours).unwrap();
        history.push_text(slot, 9, 0, 6, b"line");
        assert_eq!(table.slots[&9].origin(), ours);
        assert!(table.origin_slot(9, SlotOrigin::SYSTEM).is_none());
        assert!(table.sender_slot(9).is_none());
        let row = table.slot_rows().find(|row| row.badge == 9).unwrap();
        assert_eq!((row.session, row.service), (session, true));
        let entry = table.history().entry_from(0).unwrap().1.clone();
        assert_eq!(entry.session, session);
        assert_eq!(
            entry.owner,
            OwnerKey::of_session(Class::Server, OwnerId([1; 16]))
        );
        assert_eq!(table.profile(session), b"alice");
        assert_eq!(table.profile(0), b"");
        // A reference no open gave makes no slot.
        assert!(
            table
                .origin_slot(
                    10,
                    SlotOrigin {
                        session: 7,
                        service: false
                    }
                )
                .is_none()
        );
    }

    // Defect caught: a session origin dropped while a retained slot is of it,
    // so its lines lose their profile, or kept for ever after its last slot.
    #[test]
    fn an_ended_origin_lasts_as_long_as_its_slots()
    {
        let mut table = SlotTable::default();
        let session = table.open_session(session_origin(b"bob")).unwrap();
        let origin = SlotOrigin {
            session,
            service: false,
        };
        let _ = table.origin_slot(5, origin).unwrap();
        table.end_session(session);
        assert!(table.origin(session).is_some_and(|o| o.ended));
        let _ = table.retire(5, Eviction::Resync);
        assert!(table.origin(session).is_some(), "a retired slot keeps it");
        // Later retirements of its owner push the retired slot out of the set.
        let next = table.open_session(session_origin(b"bob")).unwrap();
        let later = SlotOrigin {
            session: next,
            service: false,
        };
        for badge in 100..100 + RETIRED_SLOTS as u64
        {
            let _ = table.origin_slot(badge, later).unwrap();
            let _ = table.retire(badge, Eviction::Resync);
        }
        assert!(table.origin(session).is_none());
        // An origin no slot is of goes at its end.
        let other = table.open_session(session_origin(b"carol")).unwrap();
        assert_eq!(other, next + 1);
        table.end_session(other);
        assert!(table.origin(other).is_none());
    }

    // Defect caught: a session's sender that takes a name a system sender
    // registered, or a system sender refused one.
    #[test]
    fn a_session_sender_is_refused_a_system_name()
    {
        let mut table = SlotTable::default();
        table.register_name(1, b"vfsd");
        table.install_from_handover(2, b"init", 1);
        let session = table.open_session(session_origin(b"dave")).unwrap();
        let origin = SlotOrigin {
            session,
            service: false,
        };
        assert!(!table.register_origin_name(3, origin, b"vfsd"));
        assert!(!table.register_origin_name(3, origin, b"init"));
        assert_eq!(table.name_of(3), (&b""[..], 0));
        assert!(table.register_origin_name(3, origin, b"shell"));
        assert_eq!(table.name_of(3), (&b"shell"[..], 1));
        // A system sender takes a session's name, and another system name.
        assert!(table.register_origin_name(4, SlotOrigin::SYSTEM, b"shell"));
        table.register_name(4, b"vfsd");
        assert_eq!(table.name_of(4), (&b"vfsd"[..], 2));
    }
}
