// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/init/sender-table/src/lib.rs

//! init-logd's per-sender slot table.
//!
//! init-logd keys each log sender by the badge the kernel delivers with its
//! `STREAM_BYTES` messages and keeps, per sender, the display name it
//! registered (`STREAM_REGISTER_NAME`) and the bytes received since its last
//! newline. This crate owns that bookkeeping: slot allocation and eviction,
//! name registration with each name's instance number
//! (`logd_codec::instance`), and the line buffer.
//! It performs no IPC and issues no syscalls, so it stays host-testable; init
//! keeps the serial output, the history ring, and the handover drain. See
//! [coding-standards.md](../../../../docs/coding-standards.md#d-testing-invariants).

#![cfg_attr(not(test), no_std)]

// The receivers' shared line and name widths: real-logd keeps the same per
// sender, so a name or line survives the handover unclipped.
pub use logd_codec::{LINE_BUF_SIZE, MAX_NAME_LEN};

use ipc::stream_labels::LEVEL_INFO;
use logd_codec::instance::{NAME_COUNTERS, NameCount, NameCounters, stored_name};

/// One sender's state: its badge (opaque identity; `0` marks a free slot),
/// its registered display name and the name's instance number, the bytes
/// accumulated since its last newline, and the level of that line.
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

    /// Give the slot to `badge` with an empty line and no name.
    fn claim(&mut self, badge: u64)
    {
        self.badge = badge;
        self.used = 0;
        self.name = [0u8; MAX_NAME_LEN];
        self.name_used = 0;
        self.instance = 0;
    }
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
/// The table numbers each instance of a name over init-logd's life in its
/// [`NameCounters`], which no eviction resets.
pub struct SenderTable<const N: usize>
{
    slots: [SenderSlot; N],
    next_evict: usize,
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
        if badge != 0
            && let Some(i) = self.slots.iter().position(|s| s.badge == badge)
        {
            return i;
        }
        if let Some((i, slot)) = self
            .slots
            .iter_mut()
            .enumerate()
            .find(|(_, s)| s.badge == 0)
        {
            slot.claim(badge);
            return i;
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
            slot.claim(badge);
        }
        victim
    }

    /// Record the stored form of `requested` (`logd_codec::instance::stored_name`)
    /// as the display name of the sender `badge`, claiming a slot for it if it
    /// has none, and number the instance: 1 for the name's first, then 2, 3,
    /// …, over init-logd's life, whichever senders held it before.
    ///
    /// Re-registering the sender's current name, or an empty name, changes
    /// nothing and returns `None`. Otherwise returns the index of the slot
    /// whose name changed; [`SenderSlot::name`] gives the stored form and
    /// [`SenderSlot::instance`] its number.
    pub fn register_name(&mut self, badge: u64, requested: &[u8]) -> Option<usize>
    {
        let mut stored = [0u8; MAX_NAME_LEN];
        let len = stored_name(requested, &mut stored);
        let stored = stored.get(..len).unwrap_or_default();
        if stored.is_empty()
        {
            return None;
        }
        let idx = self.find_or_alloc(badge);
        let slot = self.slots.get_mut(idx)?;
        if slot.name() == stored
        {
            return None;
        }
        slot.name_used = copy_prefix(&mut slot.name, stored);
        slot.instance = self.names.next(stored);
        Some(idx)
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
        let named_a = t.register_name(1, b"a").expect("name stored");
        let named_b = t.register_name(2, b"b").expect("name stored");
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
            assert!(t.register_name(badge, b"s").is_some());
        }
        // Each newcomer registers a name, so every slot stays named and the
        // victim advances one slot per eviction.
        let first = t.register_name(4, b"n").expect("name stored");
        let second = t.register_name(5, b"n").expect("name stored");
        let third = t.register_name(6, b"n").expect("name stored");
        assert_eq!([first, second, third], [0, 1, 2]);
        assert_eq!(t.register_name(7, b"n"), Some(0));
    }

    #[test]
    fn an_evicted_slot_starts_with_no_name_and_no_line()
    {
        let mut t = SenderTable::<1>::new();
        let slot = t.register_name(1, b"a").expect("name stored");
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
        let i = t.register_name(1, b"svc").expect("stored");
        assert_eq!(t.register_name(1, b"svc"), None);
        assert_eq!(t.slots()[i].instance(), 1);
        assert_eq!(
            t.register_name(2, b"svc").map(|j| t.slots()[j].instance()),
            Some(2)
        );
    }

    #[test]
    fn an_empty_name_claims_no_slot()
    {
        let mut t = SenderTable::<4>::new();
        assert_eq!(t.register_name(1, b""), None);
        assert!(t.slots().iter().all(|s| s.badge() == 0));
    }

    // Defect caught: two instances of one name stored under one label, or a
    // later instance taking the first's bare label.
    #[test]
    fn each_instance_of_a_name_takes_the_next_number()
    {
        let mut t = SenderTable::<4>::new();
        let a = t.register_name(1, b"fatfs").expect("stored");
        let b = t.register_name(2, b"fatfs").expect("stored");
        let c = t.register_name(3, b"fatfs").expect("stored");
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
        let first = t.register_name(1, b"a").expect("stored");
        assert!(t.register_name(1, b"b").is_some());
        let second = t.register_name(2, b"a").expect("stored");
        assert_eq!(t.slots()[second].instance(), 2);
        // A new sender evicts badge 1's slot; the name's count survives it.
        let third = t.register_name(3, b"a").expect("stored");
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
        let hash = t.register_name(1, b"a#2").expect("stored");
        assert_eq!(t.slots()[hash].name(), b"a_2");
        let kernel = t.register_name(2, b"kernel").expect("stored");
        assert_eq!(t.slots()[kernel].name(), b"kernel_");
        let long = [b'n'; MAX_NAME_LEN + 4];
        let a = t.register_name(3, &long).expect("stored");
        let b = t.register_name(4, &long).expect("stored");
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
}
