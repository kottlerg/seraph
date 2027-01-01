// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/init/sender-table/src/lib.rs

//! init-logd's per-sender slot table.
//!
//! init-logd keys each log sender by the badge the kernel delivers with its
//! `STREAM_BYTES` messages and keeps, per sender, the display name it
//! registered (`STREAM_REGISTER_NAME`) and the bytes received since its last
//! newline. This crate owns that bookkeeping: slot allocation and eviction,
//! name registration with each name's instance number (`logd_codec::instance`),
//! the line buffer, and the bounds on what a message and a sender write to the
//! console ([`console`]). It performs no IPC and issues no syscalls, so it
//! stays host-testable; init keeps the serial port, the clock, the history
//! ring, and the handover drain. See
//! [coding-standards.md](../../../../docs/coding-standards.md#d-testing-invariants).

#![cfg_attr(not(test), no_std)]

pub mod console;

// The receivers' shared line and name widths: real-logd keeps the same per
// sender, so a name or line survives the handover unclipped.
pub use logd_codec::{LINE_BUF_SIZE, MAX_NAME_LEN};

use core::fmt::Write;

use console::{Budget, Head, MessageRoom, write_line, write_line_with};
use ipc::log_labels::{CRASH_REPORT_NAME, is_crash_report};
use ipc::log_record::Record;
use ipc::stream_labels::{LEVEL_INFO, LEVEL_WARN};
use logd_codec::BoundedStr;
use logd_codec::instance::{NAME_COUNTERS, NameCount, NameCounters, stored_name, write_label};

/// One sender's state: its badge (opaque identity; `0` marks a free slot),
/// its registered display name and the name's instance number, the bytes
/// accumulated since its last newline, the level of that line, the console
/// bytes it owes, and the lines left off the console since init-logd last
/// said how many.
#[derive(Clone, Copy)]
pub struct SenderSlot
{
    badge: u64,
    name: [u8; MAX_NAME_LEN],
    name_used: usize,
    instance: u32,
    buf: [u8; LINE_BUF_SIZE],
    used: usize,
    level: u64,
    budget: Budget,
    left_out: u32,
}

impl SenderSlot
{
    const fn empty() -> Self
    {
        Self {
            badge: 0,
            name: [0u8; MAX_NAME_LEN],
            name_used: 0,
            instance: 0,
            buf: [0u8; LINE_BUF_SIZE],
            used: 0,
            level: LEVEL_INFO,
            budget: Budget::new(),
            left_out: 0,
        }
    }

    /// The sender's badge, or `0` for a free slot.
    #[must_use]
    pub fn badge(&self) -> u64
    {
        self.badge
    }

    /// The registered display name, in its stored form
    /// (`logd_codec::instance::stored_name`); empty when the sender has not
    /// registered one (init-logd renders it as `[?]`).
    #[must_use]
    pub fn name(&self) -> &[u8]
    {
        self.name.get(..self.name_used).unwrap_or_default()
    }

    /// The instance number of the name ([`SenderTable::register_name`]); 0
    /// while the sender has registered none.
    #[must_use]
    pub fn instance(&self) -> u32
    {
        self.instance
    }

    /// The bytes buffered since the last newline.
    #[must_use]
    pub fn line(&self) -> &[u8]
    {
        self.buf.get(..self.used).unwrap_or_default()
    }

    /// The level of the buffered line: that of the message that carried its
    /// first byte ([`Self::begin_byte`]).
    #[must_use]
    pub fn level(&self) -> u64
    {
        self.level
    }

    /// Note that the next byte, a line byte or the newline that ends the
    /// line, arrived in a message at `level`. While no byte of the line is
    /// buffered it is the line's first, so `level` becomes the line's level;
    /// later bytes leave it as it is.
    pub fn begin_byte(&mut self, level: u64)
    {
        if self.used == 0
        {
            self.level = level;
        }
    }

    /// Append `b` to the line buffer. Returns `true` when the buffer is now
    /// full, so the caller flushes it before the next byte; a full buffer is
    /// flushed and cleared by the caller, never appended to.
    pub fn push_byte(&mut self, b: u8) -> bool
    {
        if let Some(slot) = self.buf.get_mut(self.used)
        {
            *slot = b;
            // `used` indexed a byte of the buffer, so it is below its length.
            self.used = self.used.saturating_add(1);
        }
        self.used == LINE_BUF_SIZE
    }

    /// Discard the buffered line (after the caller flushed it).
    pub fn clear_line(&mut self)
    {
        self.used = 0;
    }

    /// Give the slot to `badge` with an empty line, the console debt `owed`
    /// and no name, or, for a crash report's sender, the name only the receiver
    /// gives (`ipc::log_labels::CRASH_REPORT_NAME`), numbered in `names`.
    fn claim(
        &mut self,
        badge: u64,
        owed: Budget,
        names: &mut NameCounters<[NameCount; NAME_COUNTERS]>,
    )
    {
        self.badge = badge;
        self.used = 0;
        self.name_used = 0;
        self.instance = 0;
        self.budget = owed;
        self.left_out = 0;
        if is_crash_report(badge)
        {
            self.set_name(CRASH_REPORT_NAME, names);
        }
    }

    /// Name the slot `stored`, under the name's next instance number.
    fn set_name(&mut self, stored: &[u8], names: &mut NameCounters<[NameCount; NAME_COUNTERS]>)
    {
        self.name_used = copy_prefix(&mut self.name, stored);
        self.instance = names.next(stored);
    }

    /// The prefix fields of a line of the sender's at `level`, stamped `us`.
    fn head(&self, us: u64, level: u64) -> Head<'_>
    {
        Head {
            us,
            level,
            name: self.name(),
            instance: self.instance,
        }
    }

    /// Charge `written` console bytes to the sender at `now_us`, with the
    /// line that says how many of its lines were left off the console, when
    /// any were since the last such line.
    fn settle(&mut self, mut written: usize, now_us: u64, out: &mut impl FnMut(u8))
    {
        if self.left_out != 0
        {
            let mut text = BoundedStr::<LINE_BUF_SIZE>::new();
            let _ = write!(
                text,
                "badge={}: {} lines left off the console, past its bounds",
                self.badge, self.left_out
            );
            self.left_out = 0;
            written = written.saturating_add(write_line(
                &Head::init_logd(now_us, LEVEL_WARN),
                text.as_str().as_bytes(),
                out,
            ));
        }
        self.budget.spend(written, now_us);
    }
}

/// How [`SenderTable::register_name`] took a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Registration
{
    /// The slot at this index has the new name.
    Named(usize),
    /// Nothing changed: an empty name, or the sender's current one.
    Unchanged,
    /// The badge is a crash report's, whose slot the receiver names itself;
    /// nothing changed (`ipc::stream_labels::NAME_REFUSED`).
    Refused,
}

/// A fixed table of `N` sender slots.
///
/// When every slot is occupied and a new badge arrives, a slot is evicted
/// and its partial line dropped. Eviction takes a slot whose sender has
/// registered no name before any named one: each sender registers its name
/// once, so an evicted named sender would log nameless (`[?]`) for the rest
/// of init-logd's life, while an unnamed one already renders as `[?]`.
/// Among candidates of the same kind, eviction is round-robin.
///
/// An eviction forgives no console debt: a sender with no slot owes the most
/// any evicted sender owed, less what the refill has paid off since. The table
/// keeps no evicted badge, so it cannot tell a sender it evicted from a new
/// one, and a new one that arrives while a sender past its budget is evicted
/// waits for the refill as that sender would.
///
/// The table numbers each instance of a name over init-logd's life in its
/// [`NameCounters`], which no eviction resets. The slot of a crash report's
/// sender (`ipc::log_labels::is_crash_report`) is named and numbered when it
/// is made, as logd names its own.
pub struct SenderTable<const N: usize>
{
    slots: [SenderSlot; N],
    next_evict: usize,
    /// The most any evicted sender owes: nothing until the first eviction.
    evicted: Budget,
    /// The lines the evicted senders had left off the console with no line
    /// counting them.
    evicted_left_out: u64,
    names: NameCounters<[NameCount; NAME_COUNTERS]>,
}

impl<const N: usize> SenderTable<N>
{
    /// An empty table.
    #[must_use]
    #[expect(
        clippy::large_stack_frames,
        reason = "the table by value, its name counts 14 KiB of it: init builds its one table in a \
                  static at compile time (`SENDERS`), so no stack holds it, and only a host test's \
                  2 MiB stack holds one"
    )]
    pub const fn new() -> Self
    {
        const { assert!(N > 0, "a sender table needs at least one slot") };
        Self {
            slots: [SenderSlot::empty(); N],
            next_evict: 0,
            evicted: Budget::new(),
            evicted_left_out: 0,
            names: NameCounters::new([NameCount::EMPTY; NAME_COUNTERS]),
        }
    }

    /// The instance counts of every name the table has numbered: what the
    /// handover sends real-logd so its numbering continues init-logd's.
    #[must_use]
    pub fn names(&self) -> &NameCounters<[NameCount; NAME_COUNTERS]>
    {
        &self.names
    }

    /// Every slot, in index order; a free slot has badge `0`.
    #[must_use]
    pub fn slots(&self) -> &[SenderSlot; N]
    {
        &self.slots
    }

    /// The slot at `idx` (an index [`Self::find_or_alloc`] returned);
    /// `None` when `idx >= N`.
    pub fn slot_mut(&mut self, idx: usize) -> Option<&mut SenderSlot>
    {
        self.slots.get_mut(idx)
    }

    /// The index of the slot for `badge`: its existing slot, else a free
    /// slot claimed for it, else an evicted one (see [`SenderTable`]).
    pub fn find_or_alloc(&mut self, badge: u64) -> usize
    {
        self.slot_for(badge).0
    }

    /// [`Self::find_or_alloc`], and whether the badge had none before.
    fn slot_for(&mut self, badge: u64) -> (usize, bool)
    {
        if badge != 0
            && let Some(i) = self.slots.iter().position(|s| s.badge == badge)
        {
            return (i, false);
        }
        if let Some((i, slot)) = self
            .slots
            .iter_mut()
            .enumerate()
            .find(|(_, s)| s.badge == 0)
        {
            // No slot is ever freed, so no sender has been evicted yet.
            slot.claim(badge, self.evicted, &mut self.names);
            return (i, true);
        }
        // `next_evict` is always below `N`.
        let start = self.next_evict;
        let victim = (start..N)
            .chain(0..start)
            .find(|&i| self.slots.get(i).is_some_and(|s| s.name_used == 0))
            .unwrap_or(start);
        self.next_evict = victim.checked_add(1).filter(|&next| next < N).unwrap_or(0);
        if let Some(slot) = self.slots.get_mut(victim)
        {
            self.evicted = self.evicted.max(slot.budget);
            self.evicted_left_out = self
                .evicted_left_out
                .saturating_add(u64::from(slot.left_out));
            slot.claim(badge, self.evicted, &mut self.names);
        }
        (victim, true)
    }

    /// Whether a line message of the sender `badge` is refused at `now_us`:
    /// `None` when it is taken, else the milliseconds after which the sender
    /// sends it again (`ipc::stream_labels::WINDOW_FULL`; [`console`]). A
    /// sender with no slot owes what an eviction left it (see [`SenderTable`]).
    #[must_use]
    pub fn window_full(&self, badge: u64, now_us: u64) -> Option<u32>
    {
        self.slots
            .iter()
            .find(|s| badge != 0 && s.badge == badge)
            .map_or(self.evicted, |s| s.budget)
            .wait_ms(now_us)
    }

    /// Take `bytes`, the payload of a text message the sender `badge` sent at
    /// `level`, stamped `us`, at the time `now_us`: append them to the
    /// sender's line, and hand each line they complete, or fill, to `record`
    /// and write it through `out`. An empty line is neither recorded nor
    /// written, as logd keeps none. Lines past the message's console bound go
    /// to `record` alone, and a line of init-logd's after the message says how
    /// many. Returns the slot's index when the message is the first of a crash
    /// report's sender, whose slot is then new and named.
    pub fn take_bytes(
        &mut self,
        badge: u64,
        bytes: &[u8],
        (level, us, now_us): (u64, u64, u64),
        mut record: impl FnMut(&SenderSlot),
        out: &mut impl FnMut(u8),
    ) -> Option<usize>
    {
        let (idx, is_new) = self.slot_for(badge);
        let slot = self.slots.get_mut(idx)?;
        let mut room = MessageRoom::new();
        let mut written = 0usize;
        for &b in bytes
        {
            slot.begin_byte(level);
            // A newline ends the line; a full buffer is flushed too, to keep
            // the prefix visible.
            if b != b'\n' && !slot.push_byte(b)
            {
                continue;
            }
            if !slot.line().is_empty()
            {
                record(slot);
                let head = slot.head(us, slot.level());
                if room.take(write_line(&head, slot.line(), &mut |_| {}))
                {
                    written = written.saturating_add(write_line(&head, slot.line(), out));
                }
                else
                {
                    slot.left_out = slot.left_out.saturating_add(1);
                }
            }
            slot.clear_line();
        }
        slot.settle(written, now_us, out);
        (is_new && is_crash_report(badge)).then_some(idx)
    }

    /// Write the record `record` the sender `badge` sent at `level`, stamped
    /// `us`, as one line through `out`, at the time `now_us`. A record is one
    /// line of bounded length, so it is always written whole. Returns what
    /// [`Self::take_bytes`] does.
    pub fn take_record(
        &mut self,
        badge: u64,
        record: &Record<'_>,
        (level, us, now_us): (u64, u64, u64),
        out: &mut impl FnMut(u8),
    ) -> Option<usize>
    {
        let (idx, is_new) = self.slot_for(badge);
        let slot = self.slots.get_mut(idx)?;
        let written = write_line_with(
            &slot.head(us, level),
            |mut put| logd_codec::console::write_record(record, &mut put),
            out,
        );
        slot.settle(written, now_us, out);
        (is_new && is_crash_report(badge)).then_some(idx)
    }

    /// Write, at `now_us`, the line that says which name the slot `idx` took
    /// (`badge=<N> registered name='<label>'`), so the log alone gives every
    /// badge's labels. A sender past its console budget keeps the name, and
    /// the line is counted among those left off the console.
    pub fn announce(&mut self, idx: usize, now_us: u64, out: &mut impl FnMut(u8))
    {
        let Some(slot) = self.slots.get_mut(idx)
        else
        {
            return;
        };
        if slot.budget.wait_ms(now_us).is_some()
        {
            slot.left_out = slot.left_out.saturating_add(1);
            return;
        }
        let mut text = BoundedStr::<LINE_BUF_SIZE>::new();
        let _ = write!(text, "badge={} registered name='", slot.badge);
        let written = write_line_with(
            &Head::init_logd(now_us, LEVEL_INFO),
            |mut put| {
                text.as_str().bytes().for_each(&mut put);
                write_label(slot.name(), slot.instance, &mut put);
                put(b'\'');
            },
            out,
        );
        slot.settle(written, now_us, out);
    }

    /// The lines left off the console that no line has counted yet, an evicted
    /// sender's among them.
    #[must_use]
    pub fn left_out(&self) -> u64
    {
        self.slots.iter().fold(self.evicted_left_out, |sum, s| {
            sum.saturating_add(u64::from(s.left_out))
        })
    }

    /// Record the stored form of `requested` (`logd_codec::instance::stored_name`)
    /// as the display name of the sender `badge`, claiming a slot for it if it
    /// has none, and number the instance: 1 for the name's first, then 2, 3,
    /// …, over init-logd's life, whichever senders held it before.
    ///
    /// Re-registering the sender's current name, or an empty name, changes
    /// nothing, and so does any registration on a crash report's badge, which
    /// is refused. For a slot whose name changed, [`SenderSlot::name`] gives
    /// the stored form and [`SenderSlot::instance`] its number.
    pub fn register_name(&mut self, badge: u64, requested: &[u8]) -> Registration
    {
        if is_crash_report(badge)
        {
            return Registration::Refused;
        }
        let mut stored = [0u8; MAX_NAME_LEN];
        let len = stored_name(requested, &mut stored);
        let stored = stored.get(..len).unwrap_or_default();
        if stored.is_empty()
        {
            return Registration::Unchanged;
        }
        let idx = self.find_or_alloc(badge);
        match self.slots.get_mut(idx)
        {
            Some(slot) if slot.name() != stored =>
            {
                slot.set_name(stored, &mut self.names);
                Registration::Named(idx)
            }
            _ => Registration::Unchanged,
        }
    }
}

impl<const N: usize> Default for SenderTable<N>
{
    fn default() -> Self
    {
        Self::new()
    }
}

/// Copy as much of `src` as fits into the front of `out`; return the count.
fn copy_prefix(out: &mut [u8], src: &[u8]) -> usize
{
    let n = src.len().min(out.len());
    for (dst, &byte) in out.iter_mut().zip(src)
    {
        *dst = byte;
    }
    n
}

#[cfg(test)]
mod tests
{
    use super::*;
    use console::{BURST_BYTES, INIT_LOGD_NAME, MESSAGE_CONSOLE_BYTES, US_PER_BYTE};
    use ipc::log_labels::crash_report_badge;

    /// The slot `badge` has once it registered `name`, which it had not.
    fn named<const N: usize>(t: &mut SenderTable<N>, badge: u64, name: &[u8]) -> usize
    {
        match t.register_name(badge, name)
        {
            Registration::Named(slot) => slot,
            other @ (Registration::Unchanged | Registration::Refused) =>
            {
                panic!("{name:?} of badge {badge}: {other:?}")
            }
        }
    }

    /// What one text message of `bytes` from `badge` at the time `now_us`
    /// writes to the console and records in the history.
    fn send<const N: usize>(
        t: &mut SenderTable<N>,
        badge: u64,
        bytes: &[u8],
        now_us: u64,
    ) -> (Vec<u8>, Vec<Vec<u8>>)
    {
        let (mut console, mut history) = (Vec::new(), Vec::new());
        t.take_bytes(
            badge,
            bytes,
            (LEVEL_INFO, now_us, now_us),
            |slot| history.push(slot.line().to_vec()),
            &mut |b| console.push(b),
        );
        (console, history)
    }

    /// Bytes of a full text message.
    const FULL: usize = syscall_abi::MSG_DATA_WORDS_MAX * 8;

    #[test]
    fn a_known_badge_keeps_its_slot()
    {
        let mut t = SenderTable::<4>::new();
        let a = t.find_or_alloc(11);
        let b = t.find_or_alloc(22);
        assert_ne!(a, b);
        assert_eq!(t.find_or_alloc(11), a);
        assert_eq!(t.slots()[a].badge(), 11);
    }

    #[test]
    fn a_full_table_evicts_an_unnamed_sender_before_a_named_one()
    {
        let mut t = SenderTable::<3>::new();
        let named_a = named(&mut t, 1, b"a");
        let named_b = named(&mut t, 2, b"b");
        let unnamed = t.find_or_alloc(3);

        let victim = t.find_or_alloc(4);
        assert_eq!(victim, unnamed);
        assert_eq!(t.slots()[named_a].name(), b"a");
        assert_eq!(t.slots()[named_b].name(), b"b");
        assert_eq!(t.find_or_alloc(1), named_a);
        assert_eq!(t.find_or_alloc(2), named_b);
    }

    #[test]
    fn a_full_table_of_named_senders_evicts_them_round_robin()
    {
        let mut t = SenderTable::<3>::new();
        for badge in 1..=3
        {
            named(&mut t, badge, b"s");
        }
        // Each newcomer registers a name, so every slot stays named and the
        // victim advances one slot per eviction.
        let first = named(&mut t, 4, b"n");
        let second = named(&mut t, 5, b"n");
        let third = named(&mut t, 6, b"n");
        assert_eq!([first, second, third], [0, 1, 2]);
        assert_eq!(t.register_name(7, b"n"), Registration::Named(0));
    }

    #[test]
    fn an_evicted_slot_starts_with_no_name_and_no_line()
    {
        let mut t = SenderTable::<1>::new();
        let slot = named(&mut t, 1, b"a");
        t.slot_mut(slot).unwrap().push_byte(b'x');

        assert_eq!(t.find_or_alloc(2), slot);
        assert_eq!(t.slots()[slot].badge(), 2);
        assert_eq!(t.slots()[slot].name(), []);
        assert_eq!(t.slots()[slot].line(), []);
    }

    // Defect caught: a sender's repeated registration of its own name taken
    // as a new instance, so its lines change label mid-run.
    #[test]
    fn reregistering_the_current_name_changes_nothing()
    {
        let mut t = SenderTable::<4>::new();
        let i = named(&mut t, 1, b"svc");
        assert_eq!(t.register_name(1, b"svc"), Registration::Unchanged);
        assert_eq!(t.slots()[i].instance(), 1);
        let j = named(&mut t, 2, b"svc");
        assert_eq!(t.slots()[j].instance(), 2);
    }

    #[test]
    fn an_empty_name_claims_no_slot()
    {
        let mut t = SenderTable::<4>::new();
        assert_eq!(t.register_name(1, b""), Registration::Unchanged);
        assert!(t.slots().iter().all(|s| s.badge() == 0));
    }

    // Defect caught: two instances of one name stored under one label, or a
    // later instance taking the first's bare label.
    #[test]
    fn each_instance_of_a_name_takes_the_next_number()
    {
        let mut t = SenderTable::<4>::new();
        let a = named(&mut t, 1, b"fatfs");
        let b = named(&mut t, 2, b"fatfs");
        let c = named(&mut t, 3, b"fatfs");
        for (i, n) in [(a, 1), (b, 2), (c, 3)]
        {
            assert_eq!(t.slots()[i].name(), b"fatfs");
            assert_eq!(t.slots()[i].instance(), n);
        }
    }

    // Defect caught: a restarted sender taking back the number of the
    // instance it replaced (the `.N` suffix's lowest free), so its lines read
    // as the earlier instance's.
    #[test]
    fn a_number_is_never_given_again_after_its_sender_leaves_the_name()
    {
        let mut t = SenderTable::<2>::new();
        let first = named(&mut t, 1, b"a");
        named(&mut t, 1, b"b");
        let second = named(&mut t, 2, b"a");
        assert_eq!(t.slots()[second].instance(), 2);
        // A new sender evicts badge 1's slot; the name's count survives it.
        let third = named(&mut t, 3, b"a");
        assert_eq!(third, first);
        assert_eq!(t.slots()[third].instance(), 3);
        assert_eq!(t.names().counted()[0].count(), 3);
    }

    // Defect caught: a requested name stored in another form than logd's, so
    // a sender's label changes at the handover: a `#` kept (a label then
    // reads as another instance's), `kernel` (the kernel's own label) taken,
    // or a long name not truncated.
    #[test]
    fn a_name_is_stored_in_the_receivers_one_form()
    {
        let mut t = SenderTable::<4>::new();
        let hash = named(&mut t, 1, b"a#2");
        assert_eq!(t.slots()[hash].name(), b"a_2");
        let kernel = named(&mut t, 2, b"kernel");
        assert_eq!(t.slots()[kernel].name(), b"kernel_");
        let long = [b'n'; MAX_NAME_LEN + 4];
        let a = named(&mut t, 3, &long);
        let b = named(&mut t, 4, &long);
        assert_eq!(t.slots()[a].name(), &long[..MAX_NAME_LEN]);
        assert_eq!(t.slots()[b].name(), &long[..MAX_NAME_LEN]);
        assert_eq!((t.slots()[a].instance(), t.slots()[b].instance()), (1, 2));
    }

    #[test]
    fn a_line_takes_the_level_of_the_message_carrying_its_first_byte()
    {
        use ipc::stream_labels::{LEVEL_DEBUG, LEVEL_WARN};
        let mut t = SenderTable::<1>::new();
        let i = t.find_or_alloc(1);
        let slot = t.slot_mut(i).unwrap();
        slot.begin_byte(LEVEL_WARN);
        slot.push_byte(b'a');
        // A later message continues the line; the level stays.
        slot.begin_byte(LEVEL_DEBUG);
        slot.push_byte(b'b');
        assert_eq!(slot.level(), LEVEL_WARN);
        slot.clear_line();
        // The next line starts at the level of its own first message.
        slot.begin_byte(LEVEL_DEBUG);
        assert_eq!(slot.level(), LEVEL_DEBUG);
    }

    #[test]
    fn the_line_buffer_reports_full_at_capacity()
    {
        let mut t = SenderTable::<1>::new();
        let i = t.find_or_alloc(1);
        let slot = t.slot_mut(i).unwrap();
        for _ in 0..LINE_BUF_SIZE - 1
        {
            assert!(!slot.push_byte(b'x'));
        }
        assert!(slot.push_byte(b'x'));
        assert_eq!(slot.line().len(), LINE_BUF_SIZE);
        slot.clear_line();
        assert_eq!(slot.line(), []);
    }

    // Defect caught: a crash report's lines written and handed over with no
    // name, or under one its sender registers.
    #[test]
    fn a_crash_reports_slot_is_named_by_init_logd_alone()
    {
        let child = ipc::log_badges::LOG_BADGE_FIRST_CHILD + 3;
        let (first, second) = (crash_report_badge(child), crash_report_badge(child + 1));
        let mut t = SenderTable::<2>::new();
        assert_eq!(t.register_name(first, b"svc"), Registration::Refused);
        assert!(t.slots().iter().all(|s| s.badge() == 0));
        for (badge, instance) in [(first, 1), (second, 2)]
        {
            let i = t.find_or_alloc(badge);
            assert_eq!(t.register_name(badge, b"svc"), Registration::Refused);
            assert_eq!(t.slots()[i].name(), CRASH_REPORT_NAME);
            assert_eq!(t.slots()[i].instance(), instance);
        }
        // One made by eviction is named too, and no other sender takes the
        // name.
        let i = t.find_or_alloc(crash_report_badge(child + 2));
        assert_eq!(
            (t.slots()[i].name(), t.slots()[i].instance()),
            (CRASH_REPORT_NAME, 3)
        );
        let i = named(&mut t, child, CRASH_REPORT_NAME);
        assert_ne!(t.slots()[i].name(), CRASH_REPORT_NAME);
        let (console, _) = send(&mut t, second, b"fault\n", 0);
        assert!(
            console.ends_with(b"[crash-report#4] fault\r\n"),
            "{console:?}"
        );
    }

    // Defect caught: the slot of a crash report whose sender's first message
    // comes after the handover's slot pass never sent to real-logd, which then
    // numbers the report again.
    #[test]
    fn a_crash_reports_first_message_says_its_slot_is_new()
    {
        let mut t = SenderTable::<4>::new();
        let mut take = |badge| {
            let at = (LEVEL_INFO, 0, 0);
            t.take_bytes(badge, b"x\n", at, |_| {}, &mut |_| {})
        };
        let crash = crash_report_badge(9);
        assert_eq!([take(7), take(crash), take(crash)], [None, Some(1), None]);
    }

    // Defect caught: a message of 512 newlines written as 512 prefixed empty
    // lines, about 1.6 s of a 115200 baud UART, while every other sender and
    // real-logd's handover waited.
    #[test]
    fn empty_lines_are_neither_written_nor_recorded()
    {
        let mut t = SenderTable::<2>::new();
        assert_eq!(send(&mut t, 7, &[b'\n'; FULL], 0), (vec![], vec![]));
    }

    // Defect caught: a message of one-byte lines written whole, about 0.8 s
    // of the UART, or its lines past the bound lost, or left out unsaid.
    #[test]
    fn a_messages_lines_past_the_console_bound_go_to_the_history_alone()
    {
        let mut t = SenderTable::<2>::new();
        named(&mut t, 7, b"flood");
        let (console, history) = send(&mut t, 7, &b"x\n".repeat(FULL / 2), 0);
        assert_eq!(history.len(), FULL / 2);
        let text = String::from_utf8(console).unwrap();
        let shown = text.matches("[flood] x\r\n").count();
        let said = format!(
            "WARN   [init-logd] badge=7: {} lines left off the console, past its bounds\r\n",
            FULL / 2 - shown
        );
        assert!(text.ends_with(&said), "{text}");
        let lines = text.rfind("[    0.000000] WARN").unwrap();
        assert!(lines <= MESSAGE_CONSOLE_BYTES);
        assert!(shown > 40, "{shown}");
        assert_eq!(t.left_out(), 0);
        // The next message starts with a whole room.
        let (console, _) = send(&mut t, 7, b"y\n", 0);
        assert!(console.ends_with(b"[flood] y\r\n"));
    }

    // Defect caught: a bound that cuts one full message of long lines, every
    // byte of it escaped and its name the longest.
    #[test]
    fn a_full_message_of_escaped_bytes_is_written_whole()
    {
        let mut t = SenderTable::<2>::new();
        named(&mut t, 7, &[b'n'; MAX_NAME_LEN]);
        let (console, history) = send(&mut t, 7, &[1; FULL], u64::from(u32::MAX));
        assert_eq!(history.len(), FULL / LINE_BUF_SIZE);
        assert_eq!(
            String::from_utf8(console).unwrap().matches("\\x01").count(),
            FULL
        );
    }

    // Defect caught: a sender that never stops taking the console for good, a
    // refused sender refused for ever, or one sender's debt charged to
    // another.
    #[test]
    fn a_sender_past_its_budget_is_refused_until_its_hint_has_passed()
    {
        let mut t = SenderTable::<2>::new();
        let mut now = 10_000_000;
        let mut written = 0u64;
        while t.window_full(7, now).is_none()
        {
            written += send(&mut t, 7, &b"x\n".repeat(FULL / 2), now).0.len() as u64;
        }
        assert!(written >= BURST_BYTES);
        assert!(written < BURST_BYTES + 2 * MESSAGE_CONSOLE_BYTES as u64);
        assert_eq!(t.window_full(8, now), None);

        // Over a minute of sending again at each hint, it writes its burst and
        // half of what the UART carries.
        let start = now;
        while now < start + 60_000_000
        {
            match t.window_full(7, now)
            {
                Some(ms) => now += u64::from(ms) * 1000,
                None => written += send(&mut t, 7, &b"x\n".repeat(FULL / 2), now).0.len() as u64,
            }
        }
        let refilled = (now - start) / US_PER_BYTE;
        assert!(written <= BURST_BYTES + refilled + 2 * MESSAGE_CONSOLE_BYTES as u64);
    }

    // Defect caught: a sender that takes a fresh burst each time a new sender
    // evicts it, or a debt that an eviction leaves for good.
    #[test]
    fn an_eviction_forgives_no_debt()
    {
        let mut t = SenderTable::<2>::new();
        let _ = named(&mut t, 1, b"a");
        let start = 10_000_000;
        let (mut now, mut written) = (start, 0u64);
        for newcomer in 100..200
        {
            while t.window_full(7, now).is_none()
            {
                written += send(&mut t, 7, &b"x\n".repeat(FULL / 2), now).0.len() as u64;
            }
            let _ = named(&mut t, newcomer, b"n");
            assert!(t.slots().iter().all(|s| s.badge() != 7));
            assert!(t.window_full(7, now).is_some());
            now += 10_000;
        }
        assert!(written <= console::most_taken_in(now - start));

        now += BURST_BYTES * US_PER_BYTE;
        assert_eq!(t.window_full(7, now), None);
        assert_eq!(t.window_full(300, now), None);
    }

    // Defect caught: lines left off the console that no line ever counts, as
    // the eviction of their sender drops its count.
    #[test]
    fn an_eviction_keeps_the_count_of_the_lines_left_off()
    {
        let mut t = SenderTable::<1>::new();
        while t.window_full(7, 0).is_none()
        {
            let _ = send(&mut t, 7, &b"x\n".repeat(FULL / 2), 0);
        }
        let idx = named(&mut t, 7, b"a");
        t.announce(idx, 0, &mut |_| {});
        assert_eq!(t.left_out(), 1);
        let paid = 2 * BURST_BYTES * US_PER_BYTE;
        let _ = send(&mut t, 8, b"y\n", paid);
        assert!(t.slots().iter().all(|s| s.badge() == 8));
        assert_eq!(t.left_out(), 1);
        let _ = send(&mut t, 9, b"z\n", paid);
        assert_eq!(t.left_out(), 1);
    }

    // Defect caught: a boot service's lines refused. A crash report block of
    // `crash_report::MAX_LINES` lines at the length its lines run to, sent at
    // once, is the most any sender writes before the handover.
    #[test]
    fn a_whole_crash_report_sent_at_once_is_taken()
    {
        let badge = crash_report_badge(9);
        let mut t = SenderTable::<2>::new();
        for _ in 0..82
        {
            assert_eq!(t.window_full(badge, 0), None);
            let (console, _) = send(&mut t, badge, &[&[b'f'; 100][..], b"\n"].concat(), 0);
            assert_ne!(console, [] as [u8; 0]);
        }
    }

    // Defect caught: names registered without end written without end, or a
    // name dropped with its line.
    #[test]
    fn a_registration_past_the_budget_keeps_the_name_and_counts_its_line()
    {
        let mut t = SenderTable::<2>::new();
        let mut console = Vec::new();
        for i in 0u32..1000
        {
            let name = format!("n{i}");
            let idx = named(&mut t, 7, name.as_bytes());
            t.announce(idx, 0, &mut |b| console.push(b));
            assert_eq!(t.slots()[idx].name(), name.as_bytes());
        }
        assert!(
            console.starts_with(b"[    0.000000] INFO   [init-logd] badge=7 registered name='n0'")
        );
        assert!((console.len() as u64) < BURST_BYTES + 100);
        let left_out = t.left_out();
        assert!(left_out > 500, "{left_out}");
        let (console, _) = send(&mut t, 7, b"x\n", BURST_BYTES * US_PER_BYTE);
        let text = String::from_utf8(console).unwrap();
        assert!(text.contains(&format!("badge=7: {left_out} lines left off the console")));
        assert!(text.contains(std::str::from_utf8(INIT_LOGD_NAME).unwrap()));
    }

    // Defect caught: a record charged to nobody, so a sender of records holds
    // the console.
    #[test]
    fn a_record_is_written_whole_and_charged()
    {
        let text = [1u8; 400];
        let writer = ipc::log_record::RecordWriter::with_message_bytes(&text);
        let record = Record::decode(writer.as_bytes()).expect("valid");
        let mut t = SenderTable::<2>::new();
        let mut written = 0usize;
        while t.window_full(7, 0).is_none()
        {
            let mut n = 0usize;
            t.take_record(7, &record, (LEVEL_INFO, 0, 0), &mut |_| n += 1);
            assert!(n > 4 * text.len());
            written += n;
        }
        assert!(written as u64 >= BURST_BYTES);
    }
}
