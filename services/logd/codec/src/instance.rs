// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// services/logd/codec/src/instance.rs

//! The instance number of a display name, which both log receivers, init-logd
//! and logd, give each sender as it registers its name, so that no two
//! instances of a name show under one label: the first instance of a name as
//! `name`, the n-th as `name#n` ([sinks.md](../../docs/sinks.md) § The console
//! format).
//!
//! A receiver stores a requested name in its stored form ([`stored_name`]),
//! which holds printable ASCII alone and no `#`, so no name moves a reader's
//! cursor or ends its line and a label's `#` is always its number's, and counts
//! instances per stored name in a [`NameCounters`] over the receiver's life.
//! init-logd hands its counts to logd at the handover, so logd's numbering
//! continues init-logd's
//! ([handover-protocol.md](../../docs/handover-protocol.md) § `COUNT`).

use crate::MAX_NAME_LEN;
use crate::prefix::write_decimal;

/// Names a [`NameCounters`] counts, each with its own count, in both log
/// receivers. A name first seen once the table holds this many draws its
/// number from the table's one overflow counter, which every such name shares,
/// so it is numbered from its first instance and no number repeats: past this
/// bound a name is never refused, only shown numbered from its first line. Set
/// well above the distinct names a system registers.
pub const NAME_COUNTERS: usize = 256;

/// Bytes an instance number adds to a label at most: the `#` and a `u32`'s 10
/// digits.
pub const SUFFIX_MAX: usize = 1 + 10;

/// The byte each byte of a requested name that [`stored_name`] does not keep
/// is stored as.
const STORED_AS: u8 = b'_';

/// The first number the overflow counter gives: never 1, which shows bare, so
/// a name drawn from it is numbered from its first instance.
const OVERFLOW_FIRST: u32 = 2;

// A stored name's length fits a `NameCount`'s length byte.
const _: () = assert!(MAX_NAME_LEN <= u8::MAX as usize);

/// The name a sender that registers `ipc::log_labels::CRASH_REPORT_NAME`, the
/// name logd gives a crash report's slot, is stored under, so no process
/// writes lines that read as a crash report.
pub const CRASH_REPORT_NAME_TAKEN: &[u8] = b"crash-report_";

/// Write into `out` the stored form of the name a sender requested, and
/// return its length: its first [`MAX_NAME_LEN`] bytes, `kernel` taken as
/// `kernel_` ([`crate::kernel::stored_name`]), `crash-report` as
/// [`CRASH_REPORT_NAME_TAKEN`], and each `#`, control byte and byte outside
/// ASCII written `_`; a space stays. A name is the sender's own text, and every line
/// and every listing shows it: a control character in it would drive the
/// reader's terminal, or end the line and forge another sender's.
pub fn stored_name(requested: &[u8], out: &mut [u8; MAX_NAME_LEN]) -> usize
{
    let requested = requested.get(..MAX_NAME_LEN).unwrap_or(requested);
    let requested = if requested == ipc::log_labels::CRASH_REPORT_NAME
    {
        CRASH_REPORT_NAME_TAKEN
    }
    else
    {
        crate::kernel::stored_name(requested)
    };
    let mut len = 0usize;
    for (dst, &b) in out.iter_mut().zip(requested)
    {
        *dst = if matches!(b, b' '..=b'~') && b != b'#'
        {
            b
        }
        else
        {
            STORED_AS
        };
        // At most `MAX_NAME_LEN` bytes are copied.
        len = len.saturating_add(1);
    }
    len
}

/// Write the label of the instance `instance` of the stored name `name`
/// through `out`: the name alone for the first instance (and for 0, a slot
/// with no name), `name#<instance>` for any later one.
pub fn write_label(name: &[u8], instance: u32, out: &mut impl FnMut(u8))
{
    for &b in name
    {
        out(b);
    }
    if instance > 1
    {
        out(b'#');
        write_decimal(u64::from(instance), 0, b'0', out);
    }
}

/// One counted name: its stored form and the number its last instance took.
#[derive(Clone, Copy, Debug)]
pub struct NameCount
{
    name: [u8; MAX_NAME_LEN],
    len: u8,
    count: u32,
}

impl NameCount
{
    /// A free entry.
    pub const EMPTY: Self = Self {
        name: [0; MAX_NAME_LEN],
        len: 0,
        count: 0,
    };

    /// The stored name.
    #[must_use]
    pub fn name(&self) -> &[u8]
    {
        self.name.get(..usize::from(self.len)).unwrap_or_default()
    }

    /// The number its last instance took.
    #[must_use]
    pub const fn count(&self) -> u32
    {
        self.count
    }

    /// An entry of `name` (at most [`MAX_NAME_LEN`] bytes kept) at `count`.
    fn new(name: &[u8], count: u32) -> Self
    {
        let mut entry = Self {
            count,
            ..Self::EMPTY
        };
        let mut len = 0u8;
        for (dst, &b) in entry.name.iter_mut().zip(name)
        {
            *dst = b;
            // At most `MAX_NAME_LEN` (at most `u8::MAX`) bytes are copied.
            len = len.saturating_add(1);
        }
        entry.len = len;
        entry
    }
}

/// The instance counts of the names a log receiver has numbered, over its
/// life: one count per stored name, for as many names as `entries` holds
/// ([`NAME_COUNTERS`] in both receivers), and one overflow counter for every
/// name first seen once they are taken. A name's entry is never freed, so a
/// name is counted in one place for the receiver's life. Each count stops at
/// `u32::MAX`, which a name then keeps.
///
/// `entries` is the storage: an array in init-logd, which has no heap, and a
/// boxed slice in logd.
#[derive(Clone, Debug)]
pub struct NameCounters<S>
{
    entries: S,
    used: usize,
    overflow: u32,
}

impl<S> NameCounters<S>
{
    /// No name counted, over `entries`, each [`NameCount::EMPTY`].
    pub const fn new(entries: S) -> Self
    {
        Self {
            entries,
            used: 0,
            overflow: 0,
        }
    }

    /// The number the overflow counter gave last; 0 before its first.
    #[must_use]
    pub const fn overflow(&self) -> u32
    {
        self.overflow
    }

    /// Raise the overflow counter to at least `last`, a number another
    /// receiver's overflow counter gave (the handover).
    pub fn observe_overflow(&mut self, last: u32)
    {
        self.overflow = self.overflow.max(last);
    }
}

impl<S: AsRef<[NameCount]> + AsMut<[NameCount]>> NameCounters<S>
{
    /// The counted names, in the order each was first seen.
    pub fn counted(&self) -> &[NameCount]
    {
        self.entries.as_ref().get(..self.used).unwrap_or_default()
    }

    /// Number the next instance of the stored name `name` and return its
    /// number: 1 for a name never seen, else one more than its last; for a
    /// name first seen with every entry taken, the overflow counter's next,
    /// from [`OVERFLOW_FIRST`]. An empty name, a sender's that registered
    /// none, is numbered 0 and counts nothing.
    pub fn next(&mut self, name: &[u8]) -> u32
    {
        if name.is_empty()
        {
            return 0;
        }
        if let Some(entry) = self.find_mut(name)
        {
            entry.count = entry.count.saturating_add(1);
            return entry.count;
        }
        if self.insert(name, 1)
        {
            return 1;
        }
        self.overflow = self.overflow.saturating_add(1).max(OVERFLOW_FIRST);
        self.overflow
    }

    /// Raise the count of `name` to at least `number`, a number another
    /// receiver gave an instance of it (the handover): its entry's count, a new
    /// entry's while one is free, else the overflow counter, so no number this
    /// table gives later repeats it.
    pub fn observe(&mut self, name: &[u8], number: u32)
    {
        if name.is_empty()
        {
            return;
        }
        if let Some(entry) = self.find_mut(name)
        {
            entry.count = entry.count.max(number);
        }
        else if !self.insert(name, number)
        {
            self.observe_overflow(number);
        }
    }

    fn find_mut(&mut self, name: &[u8]) -> Option<&mut NameCount>
    {
        let used = self.used;
        self.entries
            .as_mut()
            .get_mut(..used)?
            .iter_mut()
            .find(|e| e.name() == name)
    }

    /// Take the next free entry for `name` at `count`; `false` when every
    /// entry is taken.
    fn insert(&mut self, name: &[u8], count: u32) -> bool
    {
        let Some(slot) = self.entries.as_mut().get_mut(self.used)
        else
        {
            return false;
        };
        *slot = NameCount::new(name, count);
        // `used` indexed an entry, so it is below the entries' length.
        self.used = self.used.saturating_add(1);
        true
    }
}

#[cfg(test)]
mod tests
{
    use super::*;

    fn counters<const N: usize>() -> NameCounters<[NameCount; N]>
    {
        NameCounters::new([NameCount::EMPTY; N])
    }

    fn label(name: &[u8], instance: u32) -> String
    {
        let mut out = Vec::new();
        write_label(name, instance, &mut |b| out.push(b));
        String::from_utf8(out).unwrap()
    }

    fn stored(requested: &[u8]) -> Vec<u8>
    {
        let mut out = [0u8; MAX_NAME_LEN];
        let len = stored_name(requested, &mut out);
        out[..len].to_vec()
    }

    // Defect caught: a later instance of a name shown under the first's label,
    // or the first instance's label changed, so the CI patterns that match a
    // first instance's lines stop matching.
    #[test]
    fn the_first_instance_is_bare_and_each_later_one_takes_the_next_number()
    {
        let mut c = counters::<4>();
        let numbers: Vec<_> = (0..3).map(|_| c.next(b"fatfs")).collect();
        assert_eq!(numbers, [1, 2, 3]);
        assert_eq!(c.next(b"vfsd"), 1);
        assert_eq!(label(b"fatfs", 1), "fatfs");
        assert_eq!(label(b"fatfs", 2), "fatfs#2");
        assert_eq!(label(b"fatfs", 4_000_000_000), "fatfs#4000000000");
        assert_eq!(label(b"", 0), "");
    }

    // Defect caught: a `#` kept in a stored name, so `a#2` (a name) reads as
    // the second instance of `a`, or a name with `#` counted apart from the
    // name it shows as, so two instances share a label; or a process stored
    // under the kernel's name or a crash report's.
    #[test]
    fn a_hash_is_stored_as_an_underscore_and_shares_that_names_count()
    {
        assert_eq!(stored(b"a#2"), b"a_2");
        assert_eq!(stored(b"kernel"), b"kernel_");
        assert_eq!(stored(b"crash-report"), CRASH_REPORT_NAME_TAKEN);
        assert_eq!(stored(b"crash-report#2"), b"crash-report_2");
        assert_eq!(stored(&[b'n'; MAX_NAME_LEN + 3]), [b'n'; MAX_NAME_LEN]);
        let mut c = counters::<4>();
        assert_eq!(c.next(&stored(b"a_2")), 1);
        assert_eq!(c.next(&stored(b"a#2")), 2);
    }

    // Defect caught: a name stored with its control bytes, so a sender ends its
    // line and forges another sender's, or drives the terminal of whoever reads
    // the log; or a byte of a cut or invalid character kept, so a label is not
    // UTF-8.
    #[test]
    fn a_stored_name_is_printable_ascii()
    {
        assert_eq!(
            stored(b"x]\r\n[    6.308457] NOTICE [svcmgr"),
            b"x]__[    6.308457] NOTICE [svcmgr"
        );
        assert_eq!(stored(b"\x1b[2J\x7f\x07"), b"_[2J__");
        assert_eq!(stored(b"a\xc2\x9b2J\xff\xe2\x82"), b"a__2J___");
        for b in 0..=u8::MAX
        {
            assert!(
                stored(&[b]).iter().all(|s| (b' '..=b'~').contains(s)),
                "{b:#x}"
            );
        }
        // A space ends no line and drives no terminal, so it stays.
        assert_eq!(stored(b"a b exit_reason=0x0"), b"a b exit_reason=0x0");
        let session = stored(b"\x1b]0;t\x07\n");
        let mut line = Vec::new();
        crate::prefix::write_name(Some(b"operator"), &session, 2, &mut |b| line.push(b));
        assert_eq!(line, b"[operator:_]0;t__#2]");
    }

    // Defect caught: a name first seen with the table full refused or shown
    // bare (colliding with another such name), or an overflow number repeated.
    #[test]
    fn a_full_table_numbers_new_names_from_one_overflow_counter_from_two()
    {
        let mut c = counters::<2>();
        assert_eq!(c.next(b"a"), 1);
        assert_eq!(c.next(b"b"), 1);
        assert_eq!(c.next(b"c"), 2);
        assert_eq!(c.next(b"d"), 3);
        assert_eq!(c.next(b"c"), 4);
        // A counted name keeps its own count.
        assert_eq!(c.next(b"a"), 2);
        assert_eq!(c.overflow(), 4);
        assert_eq!(c.counted().len(), 2);
    }

    // Defect caught: a count that wraps, so a name's next instance takes the
    // first instance's bare label, or an empty name counted.
    #[test]
    fn a_count_stops_at_its_limit_and_an_empty_name_counts_nothing()
    {
        let mut c = counters::<1>();
        c.observe(b"a", u32::MAX - 1);
        assert_eq!(c.next(b"a"), u32::MAX);
        assert_eq!(c.next(b"a"), u32::MAX);
        let mut full = counters::<0>();
        full.observe_overflow(u32::MAX);
        assert_eq!(full.next(b"z"), u32::MAX);
        assert_eq!(c.next(b""), 0);
        assert_eq!(c.counted().len(), 1);
    }

    // Defect caught: a count received from init-logd lowering logd's, or lost
    // when logd's table is full, so logd gives a number init-logd already gave.
    #[test]
    fn an_observed_number_raises_a_count_and_never_lowers_it()
    {
        let mut c = counters::<2>();
        c.observe(b"a", 3);
        c.observe(b"a", 2);
        assert_eq!(c.next(b"a"), 4);
        c.observe(b"b", 1);
        // The table is full: the number raises the overflow counter.
        c.observe(b"c", 5);
        assert_eq!(c.next(b"d"), 6);
        c.observe_overflow(2);
        assert_eq!(c.overflow(), 6);
        assert_eq!(
            c.counted()
                .iter()
                .map(|e| (e.name().to_vec(), e.count()))
                .collect::<Vec<_>>(),
            [(b"a".to_vec(), 4), (b"b".to_vec(), 1)]
        );
    }
}
