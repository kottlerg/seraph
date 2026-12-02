// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// shared/klog-expect/src/lib.rs

//! The matcher by which a kernel log reader recognises the kill records of
//! user faults it caused on purpose (core/kernel/docs/kernel-log.md § Readers).
//!
//! A user fault whose delivery was cancelled before a reply (by a stop of the
//! faulter, or the handler thread's destruction or later receive) is killed,
//! and the kernel writes its record as consecutive log records: a `fault unhandled` line
//! naming the cause, the `USERSPACE FAULT` line of the same thread, and the
//! indented register dump, whose first line names the faulting address
//! (docs/fault-handling.md § Delivery, Resume, and Kill). A log record carries a
//! sequence number, a time, a severity and flags beside its text, and no
//! thread or origin: [`Matcher`] takes the sequence (the group's lines must be
//! consecutive) and the truncation flag (a cut line never matches) from the
//! record, and the cause, the thread id and the address from the text.
//!
//! The matcher fails open: a group is expected only when every line has the
//! shape above, in order, with one thread id, the armed address on the dump's
//! first line, and exactly the line count the architecture's dump has. Any
//! departure (a foreign record between the lines, a lost record, another
//! thread, cause or address, a line too many or too few) makes the reader
//! write the lines it held, so nothing it does not recognise is hidden.
//!
//! `no_std`, no allocation; its one dependency is the record type of
//! `syscall-abi`.

#![no_std]

use syscall_abi::{KLOG_FLAG_TRUNCATED, KernelLogRecord};

/// The `fault unhandled` line's prefix, before the thread id.
const UNHANDLED: &[u8] = b"fault unhandled: tid=";
/// The cause the matcher expects: a fault whose delivery was cancelled before
/// a reply.
const CANCELLED: &[u8] = b" delivery cancelled before a reply";
/// The `USERSPACE FAULT` line's prefix, before the thread id.
const USERSPACE: &[u8] = b"USERSPACE FAULT: tid=";
/// The indent of every register dump line.
const INDENT: &[u8] = b"  ";
/// The most digits of a thread id the matcher keeps (a `u64` in decimal).
const TID_DIGITS: usize = 20;

/// The lines of one kill record on x86-64: the two header lines, the line of
/// `rip`, `cr2` and `fs_base`, and four lines of general registers.
pub const X86_64_LINES: usize = 7;
/// The lines of one kill record on RISC-V: the two header lines, the line of
/// `sepc` and `stval`, and eight lines of general registers.
pub const RISCV64_LINES: usize = 11;

/// What the reader does with the record it fed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action
{
    /// Write the record.
    Write,
    /// Hold the record: it opens or continues a group.
    Hold,
    /// Hold the record, which completes an expected group: count the group,
    /// and drop or keep its lines rather than write them.
    Count,
    /// Write the lines held so far (the group departed from the shape), then
    /// write the record.
    FlushWrite,
    /// Write the lines held so far, then hold the record, which opens a new
    /// group.
    FlushHold,
}

/// Whether a record's text was cut at `KLOG_LINE_MAX`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Cut
{
    Yes,
    No,
}

/// The group the matcher has open.
#[derive(Clone, Copy)]
struct Open
{
    tid: [u8; TID_DIGITS],
    tid_len: usize,
    /// Lines held so far.
    lines: usize,
    /// The sequence number the next line must carry.
    next_seq: u64,
}

/// Recognises the kill records of faults at one address, one log record at a
/// time ([`Matcher::feed`]), across any number of reads.
pub struct Matcher
{
    /// `=0x` and the address in 16 lowercase hexadecimal digits, as the
    /// dump prints a register.
    addr: [u8; 19],
    /// The lines of one kill record on the target architecture.
    lines: usize,
    open: Option<Open>,
}

impl Matcher
{
    /// A matcher for faults at `addr` whose kill records hold `lines` lines
    /// ([`X86_64_LINES`], [`RISCV64_LINES`]).
    #[must_use]
    pub fn new(addr: u64, lines: usize) -> Self
    {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut text = *b"=0x0000000000000000";
        let digits = addr
            .to_be_bytes()
            .into_iter()
            .flat_map(|byte| [byte >> 4, byte & 0xF]);
        for (slot, digit) in text.iter_mut().skip(3).zip(digits)
        {
            *slot = HEX.get(usize::from(digit)).copied().unwrap_or(b'0');
        }
        Matcher {
            addr: text,
            lines,
            open: None,
        }
    }

    /// Whether a group is open: lines are held that [`Matcher::finish`] would
    /// have written.
    #[must_use]
    pub fn holding(&self) -> bool
    {
        self.open.is_some()
    }

    /// Feed the record `rec`: its sequence number, its truncation flag and its
    /// text.
    pub fn feed(&mut self, rec: &KernelLogRecord<'_>) -> Action
    {
        let (seq, text) = (rec.seq, rec.text);
        let truncated = if rec.flags & KLOG_FLAG_TRUNCATED != 0
        {
            Cut::Yes
        }
        else
        {
            Cut::No
        };
        let Some(mut open) = self.open.take()
        else
        {
            return if self.start(seq, truncated, text)
            {
                Action::Hold
            }
            else
            {
                Action::Write
            };
        };
        if seq == open.next_seq && truncated == Cut::No && self.continues(&open, text)
        {
            open.lines = open.lines.saturating_add(1);
            open.next_seq = seq.wrapping_add(1);
            if open.lines == self.lines
            {
                return Action::Count;
            }
            self.open = Some(open);
            return Action::Hold;
        }
        // The group departed from the shape: its lines are written, and the
        // record may open a group of its own.
        if self.start(seq, truncated, text)
        {
            Action::FlushHold
        }
        else
        {
            Action::FlushWrite
        }
    }

    /// End a run of feeds (the reader has nothing more to read): true when
    /// lines are held, which the reader writes, since a group still open is
    /// not a whole kill record.
    pub fn finish(&mut self) -> bool
    {
        self.open.take().is_some()
    }

    /// Open a group when `text` is the `fault unhandled` line of a cancelled
    /// delivery; false otherwise.
    fn start(&mut self, seq: u64, cut: Cut, text: &[u8]) -> bool
    {
        if cut == Cut::Yes || self.lines < 3
        {
            return false;
        }
        let Some(rest) = text.strip_prefix(UNHANDLED)
        else
        {
            return false;
        };
        let Some(tid) = rest.strip_suffix(CANCELLED)
        else
        {
            return false;
        };
        let Some(open) = open_group(tid, seq)
        else
        {
            return false;
        };
        self.open = Some(open);
        true
    }

    /// Whether `text` is the next line of the open group.
    fn continues(&self, open: &Open, text: &[u8]) -> bool
    {
        let tid = open.tid.get(..open.tid_len).unwrap_or_default();
        match open.lines
        {
            1 => text
                .strip_prefix(USERSPACE)
                .and_then(|rest| rest.strip_prefix(tid))
                .is_some_and(|rest| rest.first() == Some(&b' ')),
            2 => text.starts_with(INDENT) && contains(text, &self.addr),
            _ => text.starts_with(INDENT),
        }
    }
}

/// The open group of the thread id `tid` (decimal digits), first line
/// `seq`; `None` when `tid` is not a decimal number of at most
/// [`TID_DIGITS`] digits.
fn open_group(tid: &[u8], seq: u64) -> Option<Open>
{
    if tid.is_empty() || tid.len() > TID_DIGITS || !tid.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    let mut digits = [0u8; TID_DIGITS];
    digits.get_mut(..tid.len())?.copy_from_slice(tid);
    Some(Open {
        tid: digits,
        tid_len: tid.len(),
        lines: 1,
        next_seq: seq.wrapping_add(1),
    })
}

/// Whether `needle` occurs in `haystack`.
fn contains(haystack: &[u8], needle: &[u8]) -> bool
{
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests
{
    use super::*;

    const ADDR: u64 = 0x3E_8000_0000;

    /// The kill record of a cancelled fault of thread `tid` at `addr` as
    /// x86-64 prints it.
    fn x86_group(tid: u64, addr: u64) -> [[u8; 96]; X86_64_LINES]
    {
        [
            line(format_args!(
                "fault unhandled: tid={tid} delivery cancelled before a reply"
            )),
            line(format_args!(
                "USERSPACE FAULT: tid={tid} cpu=1 cause=#PF page fault (vec=14 err=0x6)"
            )),
            line(format_args!(
                "  rip=0x0000003124dd59ee  cr2={addr:#018x}  fs_base=0x0000000000000000"
            )),
            line(format_args!(
                "  rax=0x0000000000000001  rbx=0x0000000000000000"
            )),
            line(format_args!(
                "  rsi=0x0000003e80000000  rdi=0x0000000000000050"
            )),
            line(format_args!(
                "   r8=0x0000000000000000   r9=0x0000000000000000"
            )),
            line(format_args!(
                "  r12=0x0000000000000000  r13=0x0000000000000000"
            )),
        ]
    }

    /// `args` formatted in a fixed buffer, its length in byte 95.
    fn line(args: core::fmt::Arguments<'_>) -> [u8; 96]
    {
        let mut l = Line {
            buf: [0; 96],
            len: 0,
        };
        l.put(args);
        let mut out = l.buf;
        out[95] = u8::try_from(l.len).unwrap_or(0);
        out
    }

    /// The record `seq` with `flags` and `text`, at warn, the level the
    /// kernel writes a kill record's lines at.
    fn rec(seq: u64, flags: u8, text: &[u8]) -> KernelLogRecord<'_>
    {
        KernelLogRecord {
            seq,
            us: 0,
            level: 4,
            flags,
            text,
        }
    }

    /// A line composed with `core::fmt` in a fixed buffer.
    struct Line
    {
        buf: [u8; 96],
        len: usize,
    }

    impl Line
    {
        fn put(&mut self, args: core::fmt::Arguments<'_>)
        {
            let _ = core::fmt::Write::write_fmt(self, args);
        }
    }

    impl core::fmt::Write for Line
    {
        fn write_str(&mut self, s: &str) -> core::fmt::Result
        {
            let end = self.len + s.len();
            self.buf
                .get_mut(self.len..end)
                .ok_or(core::fmt::Error)?
                .copy_from_slice(s.as_bytes());
            self.len = end;
            Ok(())
        }
    }

    /// The text of a line built by [`x86_group`] (its length in byte 95).
    fn text(line: &[u8; 96]) -> &[u8]
    {
        &line[..usize::from(line[95])]
    }

    /// Feed `group` from sequence `seq` and return the actions.
    fn feed_all(m: &mut Matcher, seq: u64, group: &[[u8; 96]]) -> [Action; 16]
    {
        let mut out = [Action::Write; 16];
        for (i, line) in group.iter().enumerate()
        {
            out[i] = m.feed(&rec(seq + i as u64, 0, text(line)));
        }
        out
    }

    const HOLD6_COUNT: [Action; 7] = [
        Action::Hold,
        Action::Hold,
        Action::Hold,
        Action::Hold,
        Action::Hold,
        Action::Hold,
        Action::Count,
    ];

    #[test]
    fn address_text_is_a_printed_register()
    {
        let m = Matcher::new(ADDR, X86_64_LINES);
        assert_eq!(&m.addr, b"=0x0000003e80000000");
    }

    #[test]
    fn whole_group_counts()
    {
        let mut m = Matcher::new(ADDR, X86_64_LINES);
        let g = x86_group(2_863_505_030, ADDR);
        assert_eq!(feed_all(&mut m, 10, &g)[..7], HOLD6_COUNT);
        assert!(!m.holding());
        assert!(!m.finish());
        // A second kill right after counts again.
        assert_eq!(feed_all(&mut m, 17, &x86_group(5, ADDR))[..7], HOLD6_COUNT);
    }

    #[test]
    fn riscv_group_counts()
    {
        let mut m = Matcher::new(0x3E_7000_0000, RISCV64_LINES);
        let lines: [&[u8]; RISCV64_LINES] = [
            b"fault unhandled: tid=1194072049 delivery cancelled before a reply",
            b"USERSPACE FAULT: tid=1194072049 cpu=1 cause=store/AMO page fault (scause=0xf)",
            b"  sepc=0x0000003064bcded2  stval=0x0000003e70000000",
            b"  ra=0x0000000000000000  sp=0x0000003065d02ff0",
            b"  t0=0x0000000000000000  t1=0x0000000000000000",
            b"  s1=0x0000000000000000  a0=0x00000000deadbeef",
            b"  a3=0x0000000000000000  a4=0x0000000000000000",
            b"  a7=0x0000000000000000  s2=0x0000000000000000",
            b"  s5=0x0000000000000000  s6=0x0000000000000000",
            b"  s9=0x0000000000000000  s10=0x0000000000000000",
            b"  t3=0x0000000000000000  t4=0x0000000000000000",
        ];
        for (i, line) in lines.iter().enumerate()
        {
            let want = if i + 1 == RISCV64_LINES
            {
                Action::Count
            }
            else
            {
                Action::Hold
            };
            assert_eq!(m.feed(&rec(100 + i as u64, 0, line)), want, "line {i}");
        }
    }

    #[test]
    fn group_cut_at_a_read_boundary_still_counts()
    {
        let mut m = Matcher::new(ADDR, X86_64_LINES);
        let g = x86_group(7, ADDR);
        // The first read ends after three lines; the matcher carries the
        // group to the next read's records.
        assert_eq!(feed_all(&mut m, 1, &g[..3])[..3], HOLD6_COUNT[..3]);
        assert!(m.holding());
        assert_eq!(feed_all(&mut m, 4, &g[3..])[..4], HOLD6_COUNT[3..]);
    }

    #[test]
    fn group_open_when_the_reader_finishes_is_written()
    {
        let mut m = Matcher::new(ADDR, X86_64_LINES);
        let g = x86_group(7, ADDR);
        feed_all(&mut m, 1, &g[..5]);
        assert!(m.finish());
        assert!(!m.holding());
        // The rest, arriving later, is not a group: written.
        assert_eq!(m.feed(&rec(6, 0, text(&g[5]))), Action::Write);
    }

    #[test]
    fn interleaved_record_writes_the_group()
    {
        let mut m = Matcher::new(ADDR, X86_64_LINES);
        let g = x86_group(7, ADDR);
        feed_all(&mut m, 1, &g[..4]);
        assert_eq!(
            m.feed(&rec(5, 0, b"lock held past bound")),
            Action::FlushWrite
        );
        // The dump's remaining lines are orphans: written.
        assert_eq!(m.feed(&rec(6, 0, text(&g[4]))), Action::Write);
    }

    #[test]
    fn lost_record_writes_the_group()
    {
        let mut m = Matcher::new(ADDR, X86_64_LINES);
        let g = x86_group(7, ADDR);
        feed_all(&mut m, 1, &g[..3]);
        assert_eq!(m.feed(&rec(5, 0, text(&g[3]))), Action::FlushWrite);
    }

    #[test]
    fn another_thread_writes_the_group()
    {
        let mut m = Matcher::new(ADDR, X86_64_LINES);
        let g = x86_group(7, ADDR);
        let other = x86_group(77, ADDR);
        assert_eq!(m.feed(&rec(1, 0, text(&g[0]))), Action::Hold);
        assert_eq!(m.feed(&rec(2, 0, text(&other[1]))), Action::FlushWrite);
    }

    #[test]
    fn another_address_writes_the_group()
    {
        let mut m = Matcher::new(ADDR, X86_64_LINES);
        let g = x86_group(7, 0x3E_7000_0000);
        let actions = feed_all(&mut m, 1, &g);
        assert_eq!(
            actions[..3],
            [Action::Hold, Action::Hold, Action::FlushWrite]
        );
        assert_eq!(actions[3..7], [Action::Write; 4]);
    }

    #[test]
    fn another_cause_is_written()
    {
        let mut m = Matcher::new(ADDR, X86_64_LINES);
        assert_eq!(
            m.feed(&rec(
                1,
                0,
                b"fault unhandled: tid=7 handler endpoint has no receiver"
            )),
            Action::Write
        );
        assert_eq!(
            m.feed(&rec(
                2,
                0,
                b"fault unhandled: tid=x delivery cancelled before a reply"
            )),
            Action::Write
        );
    }

    #[test]
    fn truncated_line_writes_the_group()
    {
        let mut m = Matcher::new(ADDR, X86_64_LINES);
        let g = x86_group(7, ADDR);
        assert_eq!(
            m.feed(&rec(1, KLOG_FLAG_TRUNCATED, text(&g[0]))),
            Action::Write
        );
        feed_all(&mut m, 2, &g[..2]);
        assert_eq!(
            m.feed(&rec(4, KLOG_FLAG_TRUNCATED, text(&g[2]))),
            Action::FlushWrite
        );
    }

    #[test]
    fn shorter_dump_never_counts()
    {
        // A kernel whose dump lost a line: the group never reaches the count,
        // and the next record writes it.
        let mut m = Matcher::new(ADDR, X86_64_LINES);
        let g = x86_group(7, ADDR);
        feed_all(&mut m, 1, &g[..6]);
        assert_eq!(
            m.feed(&rec(7, 0, b"ktest-unrelated record")),
            Action::FlushWrite
        );
    }

    #[test]
    fn longer_dump_counts_and_writes_the_extra_line()
    {
        // A kernel whose dump gained a line: the group counts at the expected
        // count and the extra line, an orphan, is written.
        let mut m = Matcher::new(ADDR, X86_64_LINES);
        let g = x86_group(7, ADDR);
        assert_eq!(feed_all(&mut m, 1, &g)[..7], HOLD6_COUNT);
        assert_eq!(m.feed(&rec(8, 0, b"  xmm0=0x0")), Action::Write);
    }

    #[test]
    fn new_group_inside_a_group_opens_it()
    {
        let mut m = Matcher::new(ADDR, X86_64_LINES);
        let g = x86_group(7, ADDR);
        let h = x86_group(8, ADDR);
        feed_all(&mut m, 1, &g[..4]);
        assert_eq!(m.feed(&rec(5, 0, text(&h[0]))), Action::FlushHold);
        assert_eq!(feed_all(&mut m, 6, &h[1..])[..6], HOLD6_COUNT[1..]);
    }
}
