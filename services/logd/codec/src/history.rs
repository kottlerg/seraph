// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/logd/codec/src/history.rs

//! init-logd's captured history: completed log entries, text lines and
//! records, packed variable-length into a fixed byte buffer in the order they
//! were taken, which the handover drain takes out oldest first.
//!
//! Each packed entry is a header (sender badge, stamp microseconds, entry
//! length, level, kind, the holder row it is counted in) followed by the
//! entry's bytes: a text line's bytes, or a log record's payload
//! (`ipc::log_record`), whose length prefixes are its field table. The number
//! of entries the buffer holds so follows their lengths instead of being paid
//! for at [`ENTRY_MAX_BYTES`] per entry.
//!
//! No sender's volume costs another sender its lines: an entry that does not
//! fit drops the oldest entries of the sender holding the most bytes
//! ([`BootHistory`] states the rule and what it guarantees). The handover
//! that reads the history is [handover-protocol.md](../../docs/handover-protocol.md).

use crate::LINE_BUF_SIZE;
use ipc::log_record::RECORD_MAX_BYTES;
use ipc::stream_labels::level_or_info;

/// Bytes of a packed entry's header: badge (8), stamp microseconds (8),
/// entry length (2; an entry is at most [`ENTRY_MAX_BYTES`] bytes, which a
/// `u16` holds), level (1; an `ipc::stream_labels::LEVEL_*` code, the RFC 5424
/// severity), kind (1; [`EntryKind`]), and the index of its row in the
/// holder table (1).
pub const ENTRY_HEADER_BYTES: usize = 21;

/// Longest entry the history holds: a text line of [`LINE_BUF_SIZE`] bytes or a
/// record of `ipc::log_record::RECORD_MAX_BYTES`, whichever is longer.
pub const ENTRY_MAX_BYTES: usize = if LINE_BUF_SIZE > RECORD_MAX_BYTES
{
    LINE_BUF_SIZE
}
else
{
    RECORD_MAX_BYTES
};

const _: () = assert!(ENTRY_MAX_BYTES <= u16::MAX as usize);

/// What a history entry holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EntryKind
{
    /// A text line from `STREAM_BYTES`, without its newline.
    Text,
    /// A log record's payload from `STREAM_RECORD` (`ipc::log_record`).
    Record,
}

impl EntryKind
{
    /// The kind's header byte.
    const fn byte(self) -> u8
    {
        match self
        {
            Self::Text => 0,
            Self::Record => 1,
        }
    }

    /// The kind a header byte names. The history writes only the two bytes
    /// [`Self::byte`] returns.
    const fn from_byte(b: u8) -> Self
    {
        if b == 1 { Self::Record } else { Self::Text }
    }
}

/// One entry taken out of the history.
#[derive(Debug, PartialEq, Eq)]
pub struct HistoryEntry
{
    /// Sender badge at receipt time.
    pub badge: u64,
    /// The stamp, microseconds since boot: for a sender's line, the time it
    /// was emitted, its receipt less the age its sender claimed
    /// (`ipc::stream_labels::age_of`); for a kernel line, the kernel's own
    /// time; for a previous boot's entry, that boot's clock.
    pub us: u64,
    /// The entry's level, an `ipc::stream_labels::LEVEL_*` code: its RFC 5424
    /// severity, 0 to 7.
    pub level: u64,
    /// Whether the entry is a text line or a record.
    pub kind: EntryKind,
    /// Number of entry bytes copied into the caller's buffer.
    pub len: usize,
}

/// One row of the holder table: a sender and the bytes its entries occupy,
/// headers included. A row with no bytes is free.
#[derive(Clone, Copy)]
struct Holder
{
    badge: u64,
    bytes: usize,
}

/// A packed entry's header, decoded.
struct Header
{
    badge: u64,
    us: u64,
    len: usize,
    level: u64,
    kind: EntryKind,
    holder: usize,
}

impl Header
{
    /// The bytes the entry occupies in the buffer.
    fn size(&self) -> usize
    {
        ENTRY_HEADER_BYTES.saturating_add(self.len)
    }
}

/// A buffer of `BYTES` bytes holding completed log entries, and a table of
/// `HOLDERS` rows counting the bytes each sender holds of it.
///
/// An entry that does not fit drops entries until it does, each the oldest of
/// the row that then holds the most bytes, the new entry's own counted to its
/// sender. A sender therefore loses a line only while it holds the most, and
/// one that floods the history drops its own. Whatever the others send, a
/// sender with a row of its own that holds at most [`Self::KEPT_BYTES`] loses
/// none.
///
/// Every sender has a row of its own while one is free. The last row is kept
/// for the senders that find none, which count as one sender there.
///
/// An entry leaves the buffer when it is taken ([`Self::take_next`]), so the
/// entries it holds are those still to be taken.
pub struct BootHistory<const BYTES: usize, const HOLDERS: usize>
{
    buf: [u8; BYTES],
    holders: [Holder; HOLDERS],
    /// Byte offset of the oldest entry; the bytes before it are free.
    start: usize,
    /// Byte offset the next entry is written at.
    end: usize,
    /// Entries held.
    held: u64,
    /// Entries ever pushed. `u64`, the handover's width; an entry count
    /// cannot wrap it within a boot.
    total: u64,
}

impl<const BYTES: usize, const HOLDERS: usize> BootHistory<BYTES, HOLDERS>
{
    /// The bytes, headers included, a sender with a row of its own can hold
    /// and lose no entry to another sender. Entries are dropped only while
    /// those held and the new one exceed `BYTES`, so the rows together hold
    /// more than `BYTES` less the longest entry, and the largest of them more
    /// than an even share of that.
    pub const KEPT_BYTES: usize = (BYTES - ENTRY_HEADER_BYTES - ENTRY_MAX_BYTES) / HOLDERS;

    /// An empty history.
    #[must_use]
    pub const fn new() -> Self
    {
        const {
            assert!(
                BYTES >= ENTRY_HEADER_BYTES + ENTRY_MAX_BYTES,
                "a history must hold at least one entry of the longest kind"
            );
            assert!(
                HOLDERS >= 2 && HOLDERS <= 1 + u8::MAX as usize,
                "a history needs a row beside the shared one, and a header's byte names a row"
            );
        };
        Self {
            buf: [0u8; BYTES],
            holders: [Holder { badge: 0, bytes: 0 }; HOLDERS],
            start: 0,
            end: 0,
            held: 0,
            total: 0,
        }
    }

    /// Entries ever pushed, those dropped and those taken included.
    #[must_use]
    pub fn total(&self) -> u64
    {
        self.total
    }

    /// The entries still to be taken. A dropped entry is not counted, as
    /// [`Self::take_next`] never returns it.
    #[must_use]
    pub fn unsent(&self) -> u64
    {
        self.held
    }

    /// Append one text line at `level` (an `ipc::stream_labels::LEVEL_*`
    /// code; any other code is kept as `LEVEL_INFO`), dropping entries until
    /// it fits ([`BootHistory`]). An empty line is not recorded; a line longer
    /// than [`LINE_BUF_SIZE`] is clipped to it.
    pub fn push(&mut self, badge: u64, us: u64, level: u64, line: &[u8])
    {
        if line.is_empty()
        {
            return;
        }
        self.push_entry(
            badge,
            us,
            level,
            EntryKind::Text,
            line.get(..LINE_BUF_SIZE).unwrap_or(line),
        );
    }

    /// Append one record's payload at `level`, dropping entries until it fits
    /// ([`BootHistory`]). The caller passes a payload `ipc::log_record`
    /// accepted; one longer than `RECORD_MAX_BYTES` is not recorded, since
    /// clipping it would break its framing.
    pub fn push_record(&mut self, badge: u64, us: u64, level: u64, record: &[u8])
    {
        if record.len() > RECORD_MAX_BYTES
        {
            return;
        }
        self.push_entry(badge, us, level, EntryKind::Record, record);
    }

    /// Append one entry of at most [`ENTRY_MAX_BYTES`].
    fn push_entry(&mut self, badge: u64, us: u64, level: u64, kind: EntryKind, bytes: &[u8])
    {
        // At most `ENTRY_HEADER_BYTES + ENTRY_MAX_BYTES`, which the const
        // assert in `new` keeps within `BYTES`.
        let need = ENTRY_HEADER_BYTES.saturating_add(bytes.len());
        let holder = self.holder_for(badge);
        self.make_room(holder, need);
        let mut header = [0u8; ENTRY_HEADER_BYTES];
        header[0..8].copy_from_slice(&badge.to_le_bytes());
        header[8..16].copy_from_slice(&us.to_le_bytes());
        #[expect(
            clippy::cast_possible_truncation,
            reason = "at most ENTRY_MAX_BYTES, which the const assert above fits in a u16"
        )]
        header[16..18].copy_from_slice(&(bytes.len() as u16).to_le_bytes());
        #[expect(
            clippy::cast_possible_truncation,
            reason = "`level_or_info` returns one of the eight severities, 0 to 7"
        )]
        let severity = level_or_info(level) as u8;
        header[18] = severity;
        header[19] = kind.byte();
        #[expect(
            clippy::cast_possible_truncation,
            reason = "a row's index, which the const assert in `new` fits in a u8"
        )]
        let row = holder as u8;
        header[20] = row;
        let Some(space) = self.buf.get_mut(self.end..self.end.saturating_add(need))
        else
        {
            return;
        };
        for (dst, &src) in space.iter_mut().zip(header.iter().chain(bytes))
        {
            *dst = src;
        }
        if let Some(row) = self.holders.get_mut(holder)
        {
            row.badge = badge;
            row.bytes = row.bytes.saturating_add(need);
        }
        self.end = self.end.saturating_add(need);
        self.held = self.held.saturating_add(1);
        self.total = self.total.saturating_add(1);
    }

    /// Take the oldest entry out of the history, its bytes into `out`.
    /// Returns `None` when the history holds none; a later push makes it
    /// return entries again.
    pub fn take_next(&mut self, out: &mut [u8; ENTRY_MAX_BYTES]) -> Option<HistoryEntry>
    {
        let header = self.header_at(self.start)?;
        let from = self.start.saturating_add(ENTRY_HEADER_BYTES);
        let bytes = self.buf.get(from..from.saturating_add(header.len))?;
        out.get_mut(..header.len)?.copy_from_slice(bytes);
        self.release(&header);
        self.start = self.start.saturating_add(header.size());
        Some(HistoryEntry {
            badge: header.badge,
            us: header.us,
            level: header.level,
            kind: header.kind,
            len: header.len,
        })
    }

    /// The row a new entry of `badge` is counted in: the badge's own, else a
    /// free one, else the shared one, the last.
    fn holder_for(&self, badge: u64) -> usize
    {
        let shared = HOLDERS.saturating_sub(1);
        let own = self.holders.get(..shared).unwrap_or_default();
        own.iter()
            .position(|h| h.bytes != 0 && h.badge == badge)
            .or_else(|| own.iter().position(|h| h.bytes == 0))
            .unwrap_or(shared)
    }

    /// Make `need` bytes free at the end of the buffer for an entry counted
    /// in row `holder`: move the entries to its front, then drop entries
    /// ([`BootHistory`]).
    fn make_room(&mut self, holder: usize, need: usize)
    {
        if BYTES.saturating_sub(self.end) >= need
        {
            return;
        }
        self.buf.copy_within(self.start..self.end, 0);
        self.end = self.end.saturating_sub(self.start);
        self.start = 0;
        while BYTES.saturating_sub(self.end) < need
        {
            // The buffer holds an entry here, since `need` is at most
            // `BYTES`, so a row holds bytes and an entry is counted in it.
            let Some((at, header)) = self
                .largest_with(holder, need)
                .and_then(|row| self.oldest_of(row))
            else
            {
                return;
            };
            self.buf
                .copy_within(at.saturating_add(header.size())..self.end, at);
            self.end = self.end.saturating_sub(header.size());
            self.release(&header);
        }
    }

    /// The row that holds the most bytes, `need` more counted to row
    /// `holder`, which goes first at equal bytes. Only a row that holds an
    /// entry is returned, since only such a row has one to drop.
    fn largest_with(&self, holder: usize, need: usize) -> Option<usize>
    {
        self.holders
            .iter()
            .enumerate()
            .filter(|(_, h)| h.bytes != 0)
            .max_by_key(|&(row, h)| {
                let arriving = row == holder;
                let more = if arriving { need } else { 0 };
                (h.bytes.saturating_add(more), arriving)
            })
            .map(|(row, _)| row)
    }

    /// The oldest entry counted in row `row`, with its offset.
    fn oldest_of(&self, row: usize) -> Option<(usize, Header)>
    {
        let mut at = self.start;
        while let Some(header) = self.header_at(at)
        {
            if header.holder == row
            {
                return Some((at, header));
            }
            at = at.saturating_add(header.size());
        }
        None
    }

    /// Count the entry `header` heads as gone.
    fn release(&mut self, header: &Header)
    {
        if let Some(row) = self.holders.get_mut(header.holder)
        {
            row.bytes = row.bytes.saturating_sub(header.size());
        }
        self.held = self.held.saturating_sub(1);
    }

    /// Decode the header of the entry at `at`; `None` at the end.
    fn header_at(&self, at: usize) -> Option<Header>
    {
        let header = self
            .buf
            .get(at..self.end)?
            .first_chunk::<ENTRY_HEADER_BYTES>()?;
        let word = |from: usize| {
            let mut bytes = [0u8; 8];
            for (dst, &src) in bytes.iter_mut().zip(header.iter().skip(from))
            {
                *dst = src;
            }
            u64::from_le_bytes(bytes)
        };
        Some(Header {
            badge: word(0),
            us: word(8),
            len: usize::from(u16::from_le_bytes([header[16], header[17]])),
            level: u64::from(header[18]),
            kind: EntryKind::from_byte(header[19]),
            holder: usize::from(header[20]),
        })
    }
}

impl<const BYTES: usize, const HOLDERS: usize> Default for BootHistory<BYTES, HOLDERS>
{
    fn default() -> Self
    {
        Self::new()
    }
}

#[cfg(test)]
mod tests
{
    use super::*;
    use ipc::log_badges::LOG_BADGE_KERNEL;
    use ipc::stream_labels::{LEVEL_INFO as INFO, LEVEL_WARN};
    use std::collections::BTreeMap;

    /// Bytes one entry of a 160-byte line occupies.
    const LINE_160: usize = ENTRY_HEADER_BYTES + 160;

    /// Room for exactly three 160-byte lines, and for one entry of the
    /// longest kind; four senders' rows and the shared one.
    type Small = BootHistory<{ 3 * LINE_160 }, 5>;

    /// Senders with a row of their own in [`Flooded`], the kernel's not
    /// counted.
    const SENDERS: usize = 8;

    /// A history for the flood tests: rows for [`SENDERS`], the kernel's, and
    /// the shared one.
    type Flooded = BootHistory<8192, { SENDERS + 2 }>;

    /// A flooding sender's badge.
    const LOUD: u64 = 0xF100D;

    fn take_all<const B: usize, const H: usize>(
        history: &mut BootHistory<B, H>,
    ) -> Vec<(u64, u64, Vec<u8>)>
    {
        let mut out = [0u8; ENTRY_MAX_BYTES];
        let mut lines = Vec::new();
        while let Some(l) = history.take_next(&mut out)
        {
            lines.push((l.badge, l.us, out[..l.len].to_vec()));
        }
        lines
    }

    /// The lines of `badge` among `lines`, in order.
    fn of(lines: &[(u64, u64, Vec<u8>)], badge: u64) -> Vec<Vec<u8>>
    {
        lines
            .iter()
            .filter(|l| l.0 == badge)
            .map(|l| l.2.clone())
            .collect()
    }

    /// What the table counts is what the buffer holds: each row's bytes are
    /// its entries', and the rows' and the entries' sums are the whole.
    fn assert_counted<const B: usize, const H: usize>(history: &BootHistory<B, H>)
    {
        let mut rows = [0usize; H];
        let (mut at, mut entries) = (history.start, 0);
        while let Some(header) = history.header_at(at)
        {
            rows[header.holder] += header.size();
            entries += 1;
            at += header.size();
        }
        assert_eq!(at, history.end);
        assert!(history.end <= B);
        assert_eq!(entries, history.unsent());
        let counted: Vec<usize> = history.holders.iter().map(|h| h.bytes).collect();
        assert_eq!(counted, rows);
    }

    #[test]
    fn lines_come_out_in_push_order_with_their_badge_and_time()
    {
        let mut history = Small::new();
        history.push(7, 11, INFO, b"first");
        history.push(8, 12, INFO, b"second");
        assert_eq!(
            take_all(&mut history),
            [(7, 11, b"first".to_vec()), (8, 12, b"second".to_vec())]
        );
        assert_eq!(history.total(), 2);
    }

    #[test]
    fn a_line_comes_out_with_its_level()
    {
        let mut history = Small::new();
        history.push(1, 0, LEVEL_WARN, b"w");
        history.push(1, 0, INFO, b"i");
        let mut out = [0u8; ENTRY_MAX_BYTES];
        assert_eq!(history.take_next(&mut out).unwrap().level, LEVEL_WARN);
        assert_eq!(history.take_next(&mut out).unwrap().level, INFO);
    }

    #[test]
    fn a_record_comes_out_whole_with_its_kind_beside_text_lines()
    {
        use ipc::log_record::RecordWriter;
        let mut history = Small::new();
        let mut w = RecordWriter::new(format_args!("reclaim:"));
        w.field_bytes(b"name", b"x exit_reason=0x0");
        history.push(1, 5, INFO, b"text");
        history.push_record(2, 6, LEVEL_WARN, w.as_bytes());
        let mut out = [0u8; ENTRY_MAX_BYTES];
        let a = history.take_next(&mut out).unwrap();
        assert_eq!((a.kind, &out[..a.len]), (EntryKind::Text, &b"text"[..]));
        let b = history.take_next(&mut out).unwrap();
        assert_eq!(
            (b.badge, b.us, b.level, b.kind),
            (2, 6, LEVEL_WARN, EntryKind::Record)
        );
        assert_eq!(&out[..b.len], w.as_bytes());
    }

    #[test]
    fn a_record_of_the_longest_length_is_kept_and_a_longer_one_is_not()
    {
        let mut history = BootHistory::<{ ENTRY_HEADER_BYTES + ENTRY_MAX_BYTES }, 2>::new();
        history.push_record(1, 0, INFO, &[0; RECORD_MAX_BYTES + 1]);
        assert_eq!(history.total(), 0);
        // Each fills the buffer, so the second drops the first.
        history.push_record(1, 0, INFO, &[0; RECORD_MAX_BYTES]);
        history.push_record(2, 0, INFO, &[0; RECORD_MAX_BYTES]);
        let mut out = [0u8; ENTRY_MAX_BYTES];
        let e = history.take_next(&mut out).unwrap();
        assert_eq!(
            (e.badge, e.kind, e.len),
            (2, EntryKind::Record, RECORD_MAX_BYTES)
        );
        assert_eq!(history.take_next(&mut out), None);
    }

    #[test]
    fn a_sender_alone_drops_its_own_oldest_lines()
    {
        let mut history = Small::new();
        for i in 0..5u8
        {
            history.push(1, u64::from(i), INFO, &[i; 160]);
            assert_counted(&history);
        }
        let us: Vec<u64> = take_all(&mut history).iter().map(|l| l.1).collect();
        assert_eq!(us, [2, 3, 4]);
        assert_eq!(history.total(), 5);
    }

    #[test]
    fn short_lines_are_packed_beyond_the_full_line_count()
    {
        let mut history = Small::new();
        for i in 0..10u64
        {
            history.push(1, i, INFO, b"0123456789");
        }
        assert_eq!(take_all(&mut history).len(), 10);
    }

    #[test]
    fn empty_lines_are_not_recorded_and_long_lines_are_clipped()
    {
        let mut history = Small::new();
        history.push(1, 0, INFO, b"");
        history.push(2, 0, INFO, &[9; LINE_BUF_SIZE + 10]);
        let lines = take_all(&mut history);
        assert_eq!(lines.len(), 1);
        assert_eq!(lines[0].2.len(), LINE_BUF_SIZE);
    }

    // Defect caught: an entry taken once and returned again, one lost when the
    // room of the taken ones is used, or taken bytes still counted to their
    // sender, which would then lose lines while it holds none.
    #[test]
    fn taken_entries_give_their_room_back()
    {
        let mut history = Small::new();
        let mut out = [0u8; ENTRY_MAX_BYTES];
        history.push(1, 0, INFO, &[0; 160]);
        history.push(1, 1, INFO, &[1; 160]);
        for us in 2..50
        {
            history.push(1, us, INFO, &[2; 160]);
            assert_eq!(history.take_next(&mut out).unwrap().us, us - 2);
            assert_eq!(history.unsent(), 2);
            assert_counted(&history);
        }
    }

    /// The count init-logd defers its release on while its drain has entries
    /// still to send (#2460): every entry not yet taken, none dropped.
    #[test]
    fn unsent_counts_the_entries_still_to_be_taken()
    {
        let mut history = Small::new();
        assert_eq!(history.unsent(), 0);
        history.push(1, 1, INFO, &[b'a'; 160]);
        history.push(1, 2, INFO, &[b'b'; 160]);
        assert_eq!(history.unsent(), 2);
        let mut out = [0u8; ENTRY_MAX_BYTES];
        assert!(history.take_next(&mut out).is_some());
        assert_eq!(history.unsent(), 1);
        for us in 3..6
        {
            history.push(1, us, INFO, &[b'c'; 160]);
        }
        assert_eq!(history.unsent(), 3);
        assert_eq!(take_all(&mut history).len(), 3);
        assert_eq!(history.unsent(), 0);
    }

    /// Lines of senders `101..=100 + senders` and of the kernel, `rounds` each,
    /// `flood` called after each one.
    fn boot_beside(
        history: &mut Flooded,
        senders: u64,
        rounds: u64,
        mut flood: impl FnMut(&mut Flooded),
    ) -> BTreeMap<u64, Vec<Vec<u8>>>
    {
        let mut sent = BTreeMap::<u64, Vec<Vec<u8>>>::new();
        for round in 0..rounds
        {
            for badge in (101..=100 + senders).chain([LOG_BADGE_KERNEL])
            {
                let line = format!("line {round} of {badge}").into_bytes();
                history.push(badge, round, INFO, &line);
                sent.entry(badge).or_default().push(line);
                flood(history);
            }
        }
        sent
    }

    // Defect caught (#2840): a history that drops its oldest entry whoever
    // sent it, so a sender that floods it pushes out what every other sender
    // logged. The loud sender's lines are of every length a line can have, so
    // no size of its own escapes the rule.
    #[test]
    fn a_flood_drops_only_its_own_lines()
    {
        let mut history = Flooded::new();
        let mut n = 0usize;
        let sent = boot_beside(&mut history, SENDERS as u64 - 1, 12, |history| {
            for _ in 0..40
            {
                n += 1;
                history.push(LOUD, 0, INFO, &vec![b'x'; 1 + n * 7 % LINE_BUF_SIZE]);
            }
            assert_counted(history);
        });
        let lines = take_all(&mut history);
        for (badge, expected) in sent
        {
            assert_eq!(of(&lines, badge), expected, "sender {badge}");
        }
        assert_ne!(of(&lines, LOUD).len(), 0);
    }

    // Defect caught: a flood of records, each the longest entry there is,
    // that drops another's line where a flood of short lines does not.
    #[test]
    fn a_flood_of_records_drops_only_its_own()
    {
        let mut history = Flooded::new();
        let sent = boot_beside(&mut history, SENDERS as u64 - 1, 12, |history| {
            for _ in 0..4
            {
                history.push_record(LOUD, 0, INFO, &[0; RECORD_MAX_BYTES]);
            }
            assert_counted(history);
        });
        let lines = take_all(&mut history);
        for (badge, expected) in sent
        {
            assert_eq!(of(&lines, badge), expected, "sender {badge}");
        }
    }

    // Defect caught: a sender that loses a line while it holds no more than
    // `KEPT_BYTES`, with every row taken and every other sender flooding.
    #[test]
    fn a_sender_within_the_kept_bytes_loses_nothing_to_a_full_table_of_floods()
    {
        const QUIET: u64 = 77;
        let line = [b'q'; 40];
        let kept = Flooded::KEPT_BYTES / (ENTRY_HEADER_BYTES + line.len());
        assert!(kept >= 2);
        let mut history = Flooded::new();
        for us in 0..kept as u64
        {
            history.push(QUIET, us, INFO, &line);
        }
        for i in 0..4000u64
        {
            // The rows beside the quiet sender's, and three senders more.
            let badge = 1000 + i % (SENDERS as u64 + 3);
            let long = usize::try_from(i * 31 % 480).unwrap();
            history.push_record(badge, i, INFO, &vec![0; long]);
            assert_counted(&history);
        }
        assert_eq!(of(&take_all(&mut history), QUIET).len(), kept);
    }

    // Defect caught: senders past the table's rows that together drop the
    // lines of one that has a row, or one of them that is refused, or counted
    // to a row of another sender's.
    #[test]
    fn senders_past_the_rows_share_one()
    {
        let mut history = Flooded::new();
        let sent = boot_beside(&mut history, SENDERS as u64, 4, |_| {});
        // The kernel's row and the senders' are all taken.
        for i in 0..2000u64
        {
            history.push(5000 + i, i, INFO, &[b'y'; 100]);
            assert_counted(&history);
        }
        assert_eq!(
            history.holders.iter().filter(|h| h.bytes != 0).count(),
            SENDERS + 2
        );
        let lines = take_all(&mut history);
        for (badge, expected) in sent
        {
            assert_eq!(of(&lines, badge), expected, "sender {badge}");
        }
        // The newest of the others are held, one each.
        let last = lines.last().expect("lines");
        assert_eq!((last.0, last.1), (6999, 1999));
    }

    // Defect caught: a flooder in the shared row beside a full table that
    // drops another sender's lines.
    #[test]
    fn a_flood_past_the_rows_drops_no_line_of_a_sender_with_one()
    {
        let mut history = Flooded::new();
        let sent = boot_beside(&mut history, SENDERS as u64, 1, |_| {});
        for i in 0..2000u64
        {
            history.push(LOUD, i, INFO, &[b'z'; LINE_BUF_SIZE]);
        }
        assert_counted(&history);
        assert_ne!(history.holders[SENDERS + 1].bytes, 0);
        let lines = take_all(&mut history);
        for (badge, expected) in sent
        {
            assert_eq!(of(&lines, badge), expected, "sender {badge}");
        }
    }

    // Defect caught: a row that stays its last sender's once that sender's
    // entries are gone, so that later senders share a row for nothing.
    #[test]
    fn a_row_is_free_once_its_entries_are_gone()
    {
        let mut history = Flooded::new();
        for badge in 1..100u64
        {
            history.push(badge, 0, INFO, b"once");
            assert_eq!(history.holders[SENDERS + 1].bytes, 0);
            assert_eq!(take_all(&mut history).len(), 1);
        }
    }
}
