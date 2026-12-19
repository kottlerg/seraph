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
//! § Hold window), and the retired slots eviction leaves (§ Retired slots),
//! which logd's queries read (§ Queries).
//! Nothing here makes a syscall: logd's owner thread alone drives
//! it, with no lock.
//!
//! Slots are keyed by the kernel-delivered badge on every IPC message —
//! the same `u64` procmgr uses as the child's process badge and posts as
//! the correlator of the child's death to logd's death queue. Slot
//! eviction is driven by the death events logd drains
//! (`services/logd/docs/ipc-interface.md` § Wait-set).

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::ops::Bound;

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

/// Entries a slot keeps at [`HISTORY_BYTES_MIN`] ([`Bounds::per_slot`]),
/// scaled in proportion with the history's bytes: one sender logging without
/// pause holds this many, so it cannot drop the last lines of a quieter or a
/// dead sender from the history alone. Twice [`HOLD_WINDOW`], so a sender
/// within its window, the error headroom included, never drops an entry of
/// its own that a hold sink has not written. A retention tuning value that
/// bounds no capacity: past it the slot's oldest entry is dropped, never a
/// sender.
pub const PER_SLOT_HISTORY_MIN: usize = 2 * HOLD_WINDOW;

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
    /// [`HISTORY_BYTES_MAX`], and [`PER_SLOT_HISTORY_MIN`] scaled by the
    /// same ratio to the floor, rounded down.
    #[must_use]
    pub fn for_ram(ram_bytes: u64) -> Self
    {
        let share = usize::try_from(ram_bytes / RAM_PER_HISTORY_BYTE).unwrap_or(usize::MAX);
        let bytes = share.clamp(HISTORY_BYTES_MIN, HISTORY_BYTES_MAX);
        Self {
            bytes,
            per_slot: PER_SLOT_HISTORY_MIN.saturating_mul(bytes) / HISTORY_BYTES_MIN,
        }
    }
}

impl Default for Bounds
{
    fn default() -> Self
    {
        Self::FLOOR
    }
}

/// Number of evicted slots logd retains, with their names, for its queries;
/// their history counts toward the history's byte bound ([`Bounds`]). A retention tuning value
/// that bounds no capacity: retiring a slot into a full set drops the oldest
/// retired slot and its history, never a live one.
pub const RETIRED_SLOTS: usize = 64;

/// Number of evicted badges logd remembers, with or without a slot, so a
/// sender's message the owner received before the sender's eviction
/// and serves after it does not create its slot again
/// ([`SlotTable::sender_slot`]). A tuning value that bounds no capacity: past
/// it, such a message creates a live slot, which the next resync evicts. Its
/// cost, 1 KiB, is paid as evictions occur.
pub const EVICTED_BADGES: usize = 128;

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
/// bytes they are charged ([`Bounds`]), and each sink's [`Mark`]: logd's
/// journal, which each sink reads through a cursor of its own
/// (`services/logd/docs/sinks.md` § Cursor and order).
#[derive(Default)]
pub struct History
{
    /// Entries by logd-wide arrival sequence, so the first is the oldest.
    entries: BTreeMap<u64, HistoryEntry>,
    /// The sum of the entries' [`HistoryEntry::charge`], at most
    /// [`Bounds::bytes`].
    bytes: usize,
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
        self.make_room(entry.charge());
        let seq = self.next_seq;
        self.next_seq = seq.saturating_add(1);
        // At most `bounds.bytes` after `make_room`, which the const assert on
        // `ENTRY_CHARGE_MAX` lets every entry reach.
        self.bytes = self.bytes.saturating_add(entry.charge());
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

    /// The entry [`Bounds::bytes`] drops next: the oldest no `hold` sink
    /// keeps ([`Self::kept`]); when every entry is kept, the oldest entry of
    /// the badge with the most entries, so the sender that fills the history
    /// loses its own.
    fn victim(&self) -> Option<u64>
    {
        if let Some((&seq, _)) = self
            .entries
            .iter()
            .find(|&(&seq, entry)| !self.kept(seq, entry))
        {
            return Some(seq);
        }
        let mut counts: HashMap<u64, (usize, u64)> = HashMap::new();
        for (&seq, entry) in &self.entries
        {
            let count = counts.entry(entry.badge).or_insert((0, seq));
            count.0 = count.0.saturating_add(1);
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
            self.bytes = self.bytes.saturating_sub(entry.charge());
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
        self.bytes = self.bytes.saturating_sub(before).saturating_add(after);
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
#[derive(Clone, Copy)]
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
/// name's instance number in that boot.
#[derive(Clone, Copy, Debug)]
pub struct PreviousSender<'a>
{
    pub badge: u64,
    pub name: &'a [u8],
    pub instance: u32,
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

/// A new slot of `origin` for `badge`, with the serial after the last of
/// `serials`, which it counts. A badge that names no process (the kernel's,
/// logd's own, the system specials below `LOG_BADGE_FIRST_CHILD`, a badge
/// with a right) has no app identity to ask of procmgr, so its slot is
/// [`SenderIdentity::NoApp`] from the start, wherever the slot is made.
fn new_slot(serials: &mut u64, badge: u64, origin: SlotOrigin) -> Slot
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
        identity,
        ..Slot::default()
    }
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
/// stated, and the slots, live and retired, of that origin.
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
    /// most once.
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
    /// The instance count of each name a slot registered, over the logd
    /// instance's life, init-logd's counts raising them at the handover.
    names: Names,
    /// Each session origin the table keeps, by its session reference: from
    /// its open until it has ended and no slot is of it.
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
        let serials = &mut self.serials;
        let slot = self
            .slots
            .entry(badge)
            .or_insert_with(|| new_slot(serials, badge, SlotOrigin::SYSTEM));
        (slot, &mut self.history)
    }

    /// The slot for `badge`, created of the system's origin when absent, and
    /// the table's instance counts.
    fn slot_with_names(&mut self, badge: u64) -> (&mut Slot, &mut NameCounters<Box<[NameCount]>>)
    {
        let serials = &mut self.serials;
        let slot = self
            .slots
            .entry(badge)
            .or_insert_with(|| new_slot(serials, badge, SlotOrigin::SYSTEM));
        (slot, &mut self.names.0)
    }

    /// The live slot of `badge` in `slots`, created of `origin` when absent,
    /// which then counts in its session's record in `origins`; `None` when
    /// the live slot is of another origin, or `origin` names a session the
    /// table keeps no record of.
    fn live_slot<'a>(
        slots: &'a mut HashMap<u64, Slot>,
        serials: &mut u64,
        origins: &mut BTreeMap<u32, SessionRecord>,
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
        if origin.session != 0
        {
            let record = origins.get_mut(&origin.session)?;
            record.slots = record.slots.saturating_add(1);
        }
        Some(
            slots
                .entry(badge)
                .or_insert_with(|| new_slot(serials, badge, origin)),
        )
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
    /// system's origin, 0, and for a reference the table keeps no record of.
    #[must_use]
    pub fn profile(&self, session: u32) -> &[u8]
    {
        self.origin(session)
            .map_or(&[], |origin| origin.profile.as_bytes())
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
            badge,
            origin,
        )?;
        Some((slot, &mut self.history))
    }

    /// The session reference of the slot an entry of `entry`'s badge is
    /// rendered under now (as [`Self::name_of_entry`] finds it); 0 for the
    /// system's origin, a previous boot's entry, and a badge with no slot.
    #[must_use]
    pub fn session_of_entry(&self, entry: &HistoryEntry) -> u32
    {
        if entry.origin == Origin::Previous
        {
            return 0;
        }
        self.slot_of(entry.badge)
            .map_or(0, |slot| slot.origin.session)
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
    /// says, not refused.
    #[must_use]
    pub fn name_lost(&self, badge: u64) -> bool
    {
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
    /// unchanged, for a sender of a session's origin and a name a sender of
    /// the system's origin registered in this logd instance (kept among
    /// [`SYSTEM_NAMES_MAX`]); `true` otherwise, a name dropped as an evicted
    /// sender's, or as that of a sender whose badge's live slot is of another
    /// origin ([`Self::origin_slot`]), included. A name a sender of the
    /// system's origin registers joins the kept names.
    pub fn register_origin_name(&mut self, badge: u64, origin: SlotOrigin, name: &[u8]) -> bool
    {
        let name = name.get(..MAX_NAME_LEN).unwrap_or(name);
        let system = origin.session == 0;
        if !system && self.system_names.contains(name)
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
    /// returns `None`. A retired slot of the same badge is replaced; a full
    /// set drops its oldest. A replaced or dropped retired slot's entries
    /// leave the history.
    pub fn retire(&mut self, badge: u64, cause: Eviction) -> Option<&Slot>
    {
        self.evicted.retain(|&b| b != badge);
        if self.evicted.len() == EVICTED_BADGES
        {
            self.evicted.pop_front();
        }
        self.evicted.push_back(badge);
        let mut slot = self.slots.remove(&badge)?;
        // An unfinished line is never retained; free its buffer.
        slot.partial = Vec::new();
        if let Some(at) = self.retired.iter().position(|r| r.badge == badge)
            && let Some(replaced) = self.retired.remove(at)
        {
            self.history.forget(&replaced.slot);
            self.release_origin(replaced.slot.origin.session);
        }
        if self.retired.len() == RETIRED_SLOTS
            && let Some(dropped) = self.retired.pop_front()
        {
            self.history.forget(&dropped.slot);
            self.release_origin(dropped.slot.origin.session);
        }
        self.retired.push_back(Retired { badge, cause, slot });
        self.retired.back().map(|r| &r.slot)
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

    /// Every live and retired slot, and every previous slot that holds an
    /// entry, as `QUERY_SLOTS` reports it, in no order.
    pub fn slot_rows(&self) -> impl Iterator<Item = SlotFields<'_>>
    {
        let live = self.slots.iter().map(|(&badge, slot)| SlotFields {
            badge,
            state: SLOT_LIVE,
            exit_reason: 0,
            serial: slot.serial,
            generation: slot.generation,
            instance: slot.instance,
            session: slot.origin.session,
            service: slot.origin.service,
            name: &slot.name,
        });
        let retired = self.retired.iter().map(|r| {
            let (state, exit_reason) = match r.cause
            {
                Eviction::Death { exit_reason } => (SLOT_EVICTED_DEATH, exit_reason),
                Eviction::Resync => (SLOT_EVICTED_RESYNC, 0),
            };
            SlotFields {
                badge: r.badge,
                state,
                exit_reason,
                serial: r.slot.serial,
                generation: r.slot.generation,
                instance: r.slot.instance,
                session: r.slot.origin.session,
                service: r.slot.origin.service,
                name: &r.slot.name,
            }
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
            .map(|p| SlotFields {
                badge: p.badge,
                state: SLOT_PREVIOUS,
                exit_reason: 0,
                serial: p.slot.serial,
                generation: p.slot.generation,
                instance: p.slot.instance,
                session: 0,
                service: false,
                name: &p.slot.name,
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

    /// Install one slot's badge, name and the name's instance number from the
    /// init-logd handover replies, and raise the name's count to the number,
    /// so this table never gives it again. A slot that holds the name under
    /// the same number is left as it is. History lines arrive separately as
    /// [`Self::install_history_line`].
    pub fn install_from_handover(&mut self, badge: u64, name: &[u8], instance: u32)
    {
        let (slot, names) = self.slot_with_names(badge);
        names.observe(name.get(..MAX_NAME_LEN).unwrap_or(name), instance);
        slot.install_label(name, instance);
        self.keep_system_name(name.get(..MAX_NAME_LEN).unwrap_or(name));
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
    /// from senders whose slot was evicted from init-logd's small ring; the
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
    /// form already, and the kernel's slot keeps the `kernel` it was written
    /// under) and instance number,
    /// under the history's byte bound and no bound on the slot's entries:
    /// the store holds the end of the previous boot, which one sender may
    /// fill. Returns its `seq`.
    fn install_previous(&mut self, sender: PreviousSender<'_>, entry: HistoryEntry) -> u64
    {
        let mut stored = [0u8; MAX_NAME_LEN];
        let len = if sender.badge == ipc::log_badges::LOG_BADGE_KERNEL
            && sender.name == logd_codec::kernel::KERNEL_NAME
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
        let Self {
            previous,
            history,
            serials,
            ..
        } = self;
        let found = previous.iter().rposition(|p| {
            p.badge == sender.badge && p.slot.instance == sender.instance && p.slot.name == name
        });
        let at = found.unwrap_or_else(|| {
            let mut slot = new_slot(serials, sender.badge, SlotOrigin::SYSTEM);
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
}

#[cfg(test)]
mod tests
{
    use super::*;
    use ipc::log_query::{ORIGIN_PREVIOUS, ORIGIN_RELAYED};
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
        // each filling its slot with the largest records: 1000 * 16 such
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
        use logd_codec::resync::{WalkGate, evictable, is_resync_candidate};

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
            .filter(|&b| is_resync_candidate(b))
            .collect();
        snapshot.sort_unstable();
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
    // or ceiling, or a slot's share not scaled with it.
    #[test]
    fn the_bounds_scale_with_ram_between_the_floor_and_the_ceiling()
    {
        assert_eq!(Bounds::for_ram(0), Bounds::FLOOR);
        assert_eq!(Bounds::for_ram(512 << 20), Bounds::FLOOR);
        assert_eq!(
            Bounds::for_ram(1 << 30),
            Bounds {
                bytes: 512 * 1024,
                per_slot: 2 * PER_SLOT_HISTORY_MIN
            }
        );
        let top = Bounds {
            bytes: HISTORY_BYTES_MAX,
            per_slot: PER_SLOT_HISTORY_MIN * 8,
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

    fn session_origin(profile: &[u8]) -> OriginEntry
    {
        OriginEntry {
            class: ipc::log_labels::Class::Server,
            ended: false,
            owner: ipc::log_labels::OwnerId([1; 16]),
            id: ipc::log_labels::SessionId {
                slot: 0,
                generation: 1,
            },
            profile: ipc::log_labels::ProfileName::new(profile).unwrap(),
        }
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
        assert_eq!(table.session_of_entry(&entry), session);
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
        // Later retirements push the retired slot out of the set.
        for badge in 100..100 + RETIRED_SLOTS as u64
        {
            let _ = table.sender_slot(badge).unwrap();
            let _ = table.retire(badge, Eviction::Resync);
        }
        assert!(table.origin(session).is_none());
        // An origin no slot is of goes at its end.
        let other = table.open_session(session_origin(b"carol")).unwrap();
        assert_eq!(other, session + 1);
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
