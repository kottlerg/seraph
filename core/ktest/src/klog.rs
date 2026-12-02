// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// core/ktest/src/klog.rs

//! ktest as the kernel log's reader.
//!
//! ktest, loaded as init, holds the root `KernelLog` capability. It attaches
//! at its start ([`attach`]) and drains the log ([`drain`]) before each line
//! it writes and in its waits, so each kernel line reaches the console whole,
//! in order with ktest's own, rather than written by the kernel into the
//! middle of one of them (core/kernel/docs/kernel-log.md § Readers). Every
//! thread that logs drains first; [`BUSY`] lets one drain run at a time, and
//! a drain that finds another running returns at once.
//!
//! A case that kills user faults on purpose by stopping them while their
//! delivery is in flight declares their kill records expected
//! ([`expect_faults`]). While it is armed, the drain counts each kill record
//! of a fault at the armed address whose delivery was cancelled before a
//! reply (by a stop of the faulter, or the handler thread's destruction or
//! later receive), which
//! `klog_expect::Matcher` recognises, instead of writing it, keeps the last
//! one, and writes every other record whole, the lines of a group that departs
//! from a kill record's shape included. A group's lines are held across drains
//! until it completes or departs, so a group that departs is written after the
//! ktest lines written meanwhile. The case ends the filter with
//! [`end_expected_faults`], which returns the count for it to log and check,
//! and writes the kept record on a failure ([`write_kept_fault`]).

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use klog_expect::{Action, Matcher};
use syscall_abi::{KLOG_FLAG_TRUNCATED, KLOG_LINE_MAX, KernelLogRecord};

/// Bytes of the drain buffer: several records of the longest line.
const BUF_BYTES: usize = 4096;

/// Reads one drain makes at most, so a kernel that appends as fast as ktest
/// writes cannot hold it in the drain.
const MAX_READS: u32 = 64;

/// 1 ms polls [`with_filter`] waits at most, scaled ([`crate::scaled_polls`]),
/// for a drain another thread is running: a drain makes at most
/// [`MAX_READS`] reads, so only a thread deleted inside its drain holds
/// [`BUSY`] this long.
const BUSY_WAIT_MS: u32 = 1000;

/// ktest's `KernelLog` capability; 0 before [`attach`], and when init's
/// descriptors name none.
static CAP: AtomicU64 = AtomicU64::new(0);

/// The sequence number of the last record written to the console, which the
/// next read acknowledges.
static WRITTEN: AtomicU64 = AtomicU64::new(0);

/// A drain is running: a second one (a log line written inside the first)
/// returns at once.
static BUSY: AtomicBool = AtomicBool::new(false);

/// The drain's buffer, reached only by the drain that holds [`BUSY`].
static mut BUF: [u8; BUF_BYTES] = [0; BUF_BYTES];

/// The lines of one kill record on this architecture.
#[cfg(target_arch = "x86_64")]
const KILL_LINES: usize = klog_expect::X86_64_LINES;
#[cfg(target_arch = "riscv64")]
const KILL_LINES: usize = klog_expect::RISCV64_LINES;

/// Bytes of a held group's text: every line at its longest.
const GROUP_BYTES: usize = KILL_LINES * KLOG_LINE_MAX;

/// The lines of one kill record, as the drain holds them or keeps the last
/// counted one.
struct Group
{
    text: [u8; GROUP_BYTES],
    /// Per line: its end in `text`, its time and its flags.
    lines: [(usize, u64, u8); KILL_LINES],
    len: usize,
}

impl Group
{
    const EMPTY: Group = Group {
        text: [0; GROUP_BYTES],
        lines: [(0, 0, 0); KILL_LINES],
        len: 0,
    };

    /// Hold `rec`; false when the group is full.
    fn push(&mut self, rec: &KernelLogRecord<'_>) -> bool
    {
        let start = self
            .len
            .checked_sub(1)
            .and_then(|i| self.lines.get(i))
            .map_or(0, |l| l.0);
        let end = start.saturating_add(rec.text.len());
        let (Some(slot), Some(dst)) = (self.lines.get_mut(self.len), self.text.get_mut(start..end))
        else
        {
            return false;
        };
        dst.copy_from_slice(rec.text);
        *slot = (end, rec.us, rec.flags);
        self.len = self.len.saturating_add(1);
        true
    }

    /// Write every held line as the kernel's own console line, and empty the
    /// group.
    fn write(&mut self)
    {
        let mut start = 0;
        for &(end, us, flags) in self.lines.iter().take(self.len)
        {
            write_record(&KernelLogRecord {
                seq: 0,
                us,
                level: 0,
                flags,
                text: self.text.get(start..end).unwrap_or_default(),
            });
            start = end;
        }
        self.len = 0;
    }
}

/// The expected-fault filter: the matcher while a case has armed it, the
/// group it holds, the last group it counted, and the count.
struct Filter
{
    matcher: Option<Matcher>,
    held: Group,
    kept: Group,
    counted: u32,
}

/// Reached only while [`BUSY`] is held: by [`drain`], and by
/// [`with_filter`] for the case that arms it.
static mut FILTER: Filter = Filter {
    matcher: None,
    held: Group::EMPTY,
    kept: Group::EMPTY,
    counted: 0,
};

/// The error of a filter call that found [`BUSY`] held past [`BUSY_WAIT_MS`].
const BUSY_STUCK: &str =
    "klog: another thread's log drain held the reader past its bound (a thread deleted inside it)";

/// Count the kill records of faults at `addr` whose delivery was cancelled
/// before a reply from now on, instead of writing them (the module docs). The
/// records already in the log are written first.
///
/// # Errors
///
/// When another thread's drain holds the reader past [`BUSY_WAIT_MS`]; the
/// filter is then not armed.
pub fn expect_faults(addr: u64) -> Result<(), &'static str>
{
    with_filter(|filter| {
        filter.matcher = Some(Matcher::new(addr, KILL_LINES));
        filter.held.len = 0;
        filter.kept.len = 0;
        filter.counted = 0;
    })
}

/// Drain, write the lines of any group still open, disarm the filter, and
/// return how many kill records it counted.
///
/// # Errors
///
/// As [`expect_faults`]; the filter then stays armed.
pub fn end_expected_faults() -> Result<u32, &'static str>
{
    with_filter(|filter| {
        write_open_group(filter);
        filter.matcher = None;
        filter.counted
    })
}

/// Write the last kill record the filter counted, if any, after the records
/// the log holds; nothing when another thread's drain holds the reader past
/// [`BUSY_WAIT_MS`].
pub fn write_kept_fault()
{
    let _ = with_filter(|filter| {
        write_open_group(filter);
        filter.kept.write();
    });
}

/// Drain and run `f` on the filter, holding [`BUSY`] throughout. Any thread
/// that logs drains, so this waits out a drain another thread is running, in
/// 1 ms sleeps (so a lower-priority holder on this CPU still runs), for at
/// most [`BUSY_WAIT_MS`] scaled.
fn with_filter<R>(f: impl FnOnce(&mut Filter) -> R) -> Result<R, &'static str>
{
    let mut polls = crate::scaled_polls(BUSY_WAIT_MS);
    while BUSY.swap(true, Ordering::Acquire)
    {
        if polls == 0
        {
            return Err(BUSY_STUCK);
        }
        polls = polls.saturating_sub(1);
        let _ = syscall::thread_sleep(1);
    }
    // SAFETY: BUSY is held, so no drain reaches FILTER or BUF until it is
    // released below.
    let filter = unsafe { &mut *core::ptr::addr_of_mut!(FILTER) };
    let cap = CAP.load(Ordering::Relaxed);
    if cap != 0
    {
        read_all(cap, filter);
    }
    let result = f(filter);
    BUSY.store(false, Ordering::Release);
    Ok(result)
}

/// Write the lines of the group the matcher holds, if any: a group that is
/// not, or not yet, a whole kill record.
fn write_open_group(filter: &mut Filter)
{
    if filter.matcher.as_mut().is_some_and(Matcher::finish)
    {
        filter.held.write();
    }
}

/// Write `rec`, or hold or count it when the filter is armed and it belongs
/// to a kill record (the module docs).
fn take(filter: &mut Filter, rec: &KernelLogRecord<'_>)
{
    let Some(matcher) = filter.matcher.as_mut()
    else
    {
        write_record(rec);
        return;
    };
    match matcher.feed(rec)
    {
        Action::Write => write_record(rec),
        Action::FlushWrite =>
        {
            filter.held.write();
            write_record(rec);
        }
        action @ (Action::Hold | Action::FlushHold | Action::Count) =>
        {
            if action == Action::FlushHold
            {
                filter.held.write();
            }
            if !filter.held.push(rec)
            {
                // A group longer than a kill record cannot be held; the
                // matcher counts at KILL_LINES, so this is unreachable, and
                // writes what it holds if not.
                matcher.finish();
                filter.held.write();
                write_record(rec);
                return;
            }
            if action == Action::Count
            {
                core::mem::swap(&mut filter.held, &mut filter.kept);
                filter.held.len = 0;
                filter.counted = filter.counted.saturating_add(1);
            }
        }
    }
}

/// Attach as the kernel log's reader through `cap` and write what the log
/// holds. A `cap` of 0 leaves the kernel writing its lines itself.
pub fn attach(cap: u64)
{
    CAP.store(cap, Ordering::Relaxed);
    drain();
}

/// The sequence number of the last record written to the console.
pub fn written() -> u64
{
    WRITTEN.load(Ordering::Relaxed)
}

/// Write the records the kernel holds after the last one written, each as the
/// kernel's own console line, and acknowledge them. A drain another thread is
/// running makes this one return at once.
pub fn drain()
{
    let cap = CAP.load(Ordering::Relaxed);
    if cap == 0 || BUSY.swap(true, Ordering::Acquire)
    {
        return;
    }
    // SAFETY: BUSY is held, so no other drain reaches FILTER until it is
    // released below.
    let filter = unsafe { &mut *core::ptr::addr_of_mut!(FILTER) };
    read_all(cap, filter);
    BUSY.store(false, Ordering::Release);
}

/// The body of a drain, run with [`BUSY`] held: read through `cap` until the
/// log is empty or [`MAX_READS`] reads were made, passing each record to
/// [`take`]. A group the filter holds stays open across drains, since the
/// kernel may still be appending its lines.
fn read_all(cap: u64, filter: &mut Filter)
{
    // SAFETY: the caller holds BUSY, so no other drain reaches BUF.
    let buf = unsafe { &mut *core::ptr::addr_of_mut!(BUF) };
    for _ in 0..MAX_READS
    {
        let ack = WRITTEN.load(Ordering::Relaxed);
        // `from_seq` 0: the records after the acknowledged one, less any a
        // kernel flush has already written.
        let Ok(n) = syscall::kernel_log_read(cap, 0, ack, buf)
        else
        {
            break;
        };
        if n == 0
        {
            break;
        }
        for rec in syscall_abi::kernel_log_records(buf.get(..n).unwrap_or_default())
        {
            let expected = WRITTEN.load(Ordering::Relaxed).saturating_add(1);
            if rec.seq > expected && expected > 1
            {
                // The lines held come before the gap: written first.
                write_open_group(filter);
                crate::log_line_raw(format_args!(
                    "ktest: kernel log records {}-{} lost",
                    expected,
                    rec.seq.saturating_sub(1)
                ));
            }
            take(filter, &rec);
            WRITTEN.store(rec.seq, Ordering::Relaxed);
        }
    }
}

/// Write `rec` as the kernel writes a line itself:
/// `[    S.UUUUUU] LEVEL  [kernel] <text>` (`console_prefix::Prefix`), the time
/// and the level being the record's.
fn write_record(rec: &KernelLogRecord<'_>)
{
    let text = core::str::from_utf8(rec.text).unwrap_or("(text not UTF-8)");
    let cut = if rec.flags & KLOG_FLAG_TRUNCATED != 0
    {
        " (cut)"
    }
    else
    {
        ""
    };
    crate::log_prefixed_line(
        console_prefix::Prefix {
            us: Some(rec.us),
            level: u64::from(rec.level),
            name: console_prefix::KERNEL_NAME,
        },
        format_args!("{text}{cut}"),
    );
}
