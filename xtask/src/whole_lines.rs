// SPDX-License-Identifier: GPL-2.0-only
// Copyright (C) 2026 George Kottler <mail@kottlerg.com>

// xtask/src/whole_lines.rs

//! The `cargo xtask run --whole-lines <TAG>` check of a passing run's log:
//! the console stays whole while userspace and the kernel write at once
//! (docs/console-model.md; svctest's `console_whole_lines` phase). The
//! `terminal` case also checks init-logd's window of its boot's log
//! ([`check_init_logd_window`]).
//!
//! The window runs from the first line whose text is `<TAG> begin` to the
//! first line after it whose text starts `<TAG> end `. Every line inside it
//! must be one console line: a `[sec.usec] ` stamp at its start, then a
//! level tag padded to six columns and a `[name] ` tag, the shape the kernel's
//! own lines take too, and no second stamp after it. A numbered line, text `<TAG> t=<t> n=<n> len=<len> <payload>`, must
//! carry `len` lowercase letters as its payload, and each `t`'s numbers must
//! run 0, 1, 2, ... with none missing. The end line, `<TAG> end senders=<s>
//! lines=<l>`, must name as many senders and lines as the window holds.
//!
//! One span is exempt: while the kernel's log reader is detached after a
//! stall, the kernel writes its lines directly to the UART, where they can
//! tear a userspace line (docs/console-model.md). The span runs from the
//! kernel's report of the stall to its record of the reader's next attach
//! (core/kernel/docs/kernel-log.md § Readers). A line inside it that is not
//! one console line is torn, not a failure, and a numbered line torn there
//! counts as not seen: a sender's numbers may skip, and the end line's counts
//! may exceed what was seen, by no more lines than the torn lines between can
//! hold, one each.

use std::collections::BTreeMap;

use crate::error::{Result, bail, err};

/// The longest excerpt of a line an error quotes.
const EXCERPT: usize = 120;

/// The bytes, in order, of the kernel's report that it detached a stalled
/// log reader (`stall_check` in core/kernel/src/klog/mod.rs) as the console
/// shows it, from its stamp's opening bracket on, each `0` standing for the
/// digits of a value. The kernel writes it directly, so another line's bytes can
/// stand between its own, and its bytes can fall on as many as
/// [`STALL_REPORT_LINES`] log lines.
const STALL_REPORT: &str = "[0.0] WARN   [kernel] klog: reader stalled, record=0 stalled_for=0 ms";

/// The start of the report after its stamp, on a line it opens.
const STALL_REPORT_OPENING: &str = "WARN   [kernel] klog: reader stalled, record=";

/// The log lines the stall report can fall on: one for its own line, and one
/// more for each userspace line that ends while the kernel writes it.
pub(crate) const STALL_REPORT_LINES: usize = 4;

/// The text of the record the kernel appends when a read attaches a reader a
/// stall detached, up to the record number it names
/// (`complete_read` in core/kernel/src/klog/mod.rs).
const REATTACH_RECORD: &str = "klog: reader attached again, record=";

/// What the window held, for the run's report.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Summary
{
    /// Console lines inside the window, torn ones included.
    pub(crate) lines: usize,
    /// Numbered lines inside the window seen whole.
    pub(crate) numbered: u64,
    /// The stall spans that hold one of the window's lines.
    pub(crate) stalls: Vec<StallSummary>,
    /// Numbered lines the end line counts that were not seen whole.
    pub(crate) unseen: u64,
}

/// One stall span, as the window met it.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct StallSummary
{
    /// The log line the kernel's stall report starts on.
    pub(crate) first: usize,
    /// The log line of the kernel's record of the next attach.
    pub(crate) last: usize,
    /// The window's lines inside the span that are not one console line.
    pub(crate) torn: usize,
}

impl Summary
{
    /// The note a run's report carries for a window a stall span reached, or
    /// `None`.
    pub(crate) fn note(&self) -> Option<String>
    {
        if self.stalls.is_empty()
        {
            return None;
        }
        let spans: Vec<String> = self
            .stalls
            .iter()
            .map(|s| format!("log lines {}-{} ({} torn)", s.first, s.last, s.torn))
            .collect();
        Some(format!(
            "the kernel's log reader was detached after a stall over {}; {} numbered lines not seen whole",
            spans.join(", "),
            self.unseen
        ))
    }
}

/// A stall span over the log: the 1-based numbers of the line the kernel's
/// stall report starts on and of the line of its record of the next attach,
/// `None` when the log holds no such record after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Span
{
    first: usize,
    last: Option<usize>,
}

impl Span
{
    fn holds(&self, number: usize) -> bool
    {
        number >= self.first && self.last.is_none_or(|last| number <= last)
    }
}

/// Check `log` for the window of `tag`: see the module documentation.
pub(crate) fn check_log(log: &str, tag: &str) -> Result<Summary>
{
    let begin = format!("{tag} begin");
    let end = format!("{tag} end ");
    let numbered_prefix = format!("{tag} t=");
    let all: Vec<&str> = log.lines().map(|l| l.trim_end_matches('\r')).collect();
    let spans = stall_spans(&all, Some(&numbered_prefix));
    // Each line with its 1-based number in the log.
    let mut lines = (1usize..).zip(all.iter().copied());
    let Some((begin_number, _)) = lines
        .by_ref()
        .find(|(_, l)| console_text(l).is_some_and(|text| text == begin))
    else
    {
        bail!("no line reads {begin:?}");
    };
    let mut window = Window::new(begin_number);
    for (number, line) in lines
    {
        let text = match whole_text(line, Some(&numbered_prefix))
        {
            Ok(text) => text,
            Err(why) =>
            {
                window.take_torn(number, &spans, &why)?;
                continue;
            }
        };
        if let Some(rest) = text.strip_prefix(&end)
        {
            let unseen = window
                .check_end(rest)
                .map_err(|e| err!("log line {number}: {e}"))?;
            return Ok(window.summary(number, &spans, unseen));
        }
        window.inside = window.inside.saturating_add(1);
        if let Some(rest) = text.strip_prefix(&numbered_prefix)
        {
            // `whole_text` refused a numbered line that does not parse.
            if let Some((t, n)) = parse_numbered(rest)
            {
                window
                    .take_numbered(t, n, number)
                    .map_err(|e| err!("log line {number}: {e}"))?;
            }
        }
    }
    bail!("no line after {begin:?} starts {:?}", end.trim_end());
}

/// The window as it is read.
struct Window
{
    /// The log line of the window's begin line.
    begin: usize,
    /// Lines inside the window so far, torn ones included.
    inside: usize,
    /// Each sender's next number due, and the log line of its last line seen.
    next: BTreeMap<u64, (u64, usize)>,
    /// Numbered lines seen whole.
    numbered: u64,
    /// The log lines inside the window that are torn, in order.
    torn: Vec<usize>,
    /// Numbered lines a sender skipped before a line seen whole.
    skipped: u64,
}

impl Window
{
    fn new(begin: usize) -> Self
    {
        Self {
            begin,
            inside: 0,
            next: BTreeMap::new(),
            numbered: 0,
            torn: Vec::new(),
            skipped: 0,
        }
    }

    /// Take log line `number`, which is not one console line for `why`: a
    /// torn line inside a stall span with a record of the next attach, a
    /// failure anywhere else.
    fn take_torn(&mut self, number: usize, spans: &[Span], why: &str) -> Result<()>
    {
        let Some(span) = spans.iter().find(|s| s.holds(number))
        else
        {
            bail!("log line {number}: {why}");
        };
        if span.last.is_none()
        {
            bail!(
                "log line {number}: {why}, after the kernel's report of a stalled log reader at \
                 log line {}, with no {REATTACH_RECORD:?} record after it",
                span.first
            );
        }
        self.torn.push(number);
        self.inside = self.inside.saturating_add(1);
        Ok(())
    }

    /// Take sender `t`'s line `n`, seen whole at log line `number`: due, or
    /// past its due number by no more lines than the torn lines since the
    /// sender's last line can hold.
    fn take_numbered(&mut self, t: u64, n: u64, number: usize) -> Result<()>
    {
        let (due, since) = self.next.get(&t).copied().unwrap_or((0, self.begin));
        if n != due
        {
            let skip = n.saturating_sub(due);
            let room = self
                .torn
                .iter()
                .filter(|&&l| l > since && l < number)
                .count();
            if n < due || skip > u64::try_from(room).unwrap_or(u64::MAX)
            {
                bail!("sender {t}'s line {n} where its line {due} was due");
            }
            self.skipped = self.skipped.saturating_add(skip);
        }
        self.next.insert(t, (n.saturating_add(1), number));
        self.numbered = self.numbered.saturating_add(1);
        Ok(())
    }

    /// Check the end line's `senders=<s> lines=<l>` against the window, and
    /// return how many of the `l` lines were not seen whole. The torn lines
    /// hold each one at most: a log line ends at the first line end of
    /// either writer, so it holds part of one userspace line at most.
    fn check_end(&self, rest: &str) -> Result<u64>
    {
        let field = |key: &str| -> Option<u64> {
            rest.split(' ')
                .find_map(|w| w.strip_prefix(key)?.strip_prefix('=')?.parse().ok())
        };
        let (Some(senders), Some(lines)) = (field("senders"), field("lines"))
        else
        {
            bail!("the end line names no senders= and lines=: {rest:?}");
        };
        let torn = u64::try_from(self.torn.len()).unwrap_or(u64::MAX);
        let unseen = lines.saturating_sub(self.numbered);
        // Lines a sender skipped are counted in `lines`, and so are its lines
        // after its last one seen: at least one for a sender never seen.
        let seen = u64::try_from(self.next.len()).unwrap_or(u64::MAX);
        let after_last = unseen.saturating_sub(self.skipped);
        if lines < self.numbered.saturating_add(self.skipped)
        {
            bail!(
                "{lines} numbered lines logged, {} seen whole and {} skipped",
                self.numbered,
                self.skipped
            );
        }
        if unseen > torn
        {
            if torn == 0
            {
                bail!(
                    "{lines} numbered lines logged, {} seen whole",
                    self.numbered
                );
            }
            bail!(
                "{lines} numbered lines logged, {} seen whole, and the {torn} torn lines of the \
                 stall spans hold at most {torn} of the {unseen} others",
                self.numbered
            );
        }
        if seen > senders || senders.saturating_sub(seen) > after_last
        {
            bail!("{senders} senders logged, {seen} seen");
        }
        Ok(unseen)
    }

    /// The window's summary, its end line at log line `end`.
    fn summary(&self, end: usize, spans: &[Span], unseen: u64) -> Summary
    {
        let stalls = spans
            .iter()
            .filter_map(|s| {
                let last = s.last?;
                (s.first < end && last > self.begin).then(|| StallSummary {
                    first: s.first,
                    last,
                    torn: self.torn.iter().filter(|&&l| s.holds(l)).count(),
                })
            })
            .collect();
        Summary {
            lines: self.inside,
            numbered: self.numbered,
            stalls,
            unseen,
        }
    }
}

/// The stall spans of `lines`, a log's lines: each from the line the
/// kernel's report of a stall starts on to the line of its record of the
/// reader's next attach. A report found while a span is open extends it to the
/// record after the one that closes the earlier report, since the kernel
/// reports a stall only while the reader is attached, and the records come in
/// the order of their reports. A span with no record after it runs to the
/// log's end.
fn stall_spans(lines: &[&str], numbered_prefix: Option<&str>) -> Vec<Span>
{
    let mut spans = Vec::new();
    let mut open: Option<(usize, usize)> = None;
    let mut from = 0usize;
    for (at, line) in lines.iter().enumerate()
    {
        let number = at.saturating_add(1);
        if let Some((first, pending)) = open
            && console_line(line).is_some_and(|(name, text)| {
                name == KERNEL_NAME && text.starts_with(REATTACH_RECORD)
            })
        {
            let pending = pending.saturating_sub(1);
            if pending == 0
            {
                spans.push(Span {
                    first,
                    last: Some(number),
                });
                open = None;
            }
            else
            {
                open = Some((first, pending));
            }
            from = number;
            continue;
        }
        let Some(start) = report_start(lines, from, at, numbered_prefix)
        else
        {
            continue;
        };
        from = number;
        open = Some(match open
        {
            Some((first, pending)) => (first, pending.saturating_add(1)),
            None => (start.saturating_add(1), 1),
        });
    }
    if let Some((first, _)) = open
    {
        spans.push(Span { first, last: None });
    }
    spans
}

/// The 1-based numbers, in order, of the lines of `log` that may be torn: those
/// inside a stall span that ends in a record of the reader's next attach, where
/// the kernel's direct writes can tear a line, that are not one console line or
/// may be cut short. A line of the kernel's can end inside another line and
/// leave it a console line's shape; the rest of that line then follows, the
/// kernel's own lines aside, and is not one console line.
pub(crate) fn torn_in_stalls(log: &str) -> Vec<usize>
{
    let all: Vec<&str> = log.lines().map(|l| l.trim_end_matches('\r')).collect();
    let spans = stall_spans(&all, None);
    let broken = |line: &str| whole_text(line, None).is_err();
    let of_kernel = |line: &str| console_line(line).is_some_and(|(name, _)| name == KERNEL_NAME);
    (1usize..)
        .zip(&all)
        .filter(|&(number, line)| {
            let Some(span) = spans.iter().find(|s| s.last.is_some() && s.holds(number))
            else
            {
                return false;
            };
            let next = (number.saturating_add(1)..)
                .zip(all.iter().skip(number))
                .take_while(|&(after, _)| span.holds(after))
                .find(|(_, after)| broken(after) || !of_kernel(after));
            broken(line) || next.is_some_and(|(_, after)| broken(after))
        })
        .map(|(number, _)| number)
        .collect()
}

/// The name the kernel's lines carry.
const KERNEL_NAME: &str = "kernel";

/// The 0-based index of the line a stall report that ends on line `at` starts
/// on, when one does, looking no further back than line `from`: the latest
/// line from which [`STALL_REPORT`]'s bytes run, in order, to line `at`
/// within [`STALL_REPORT_LINES`] lines.
///
/// A userspace line's own stamp can stand in for the report's on that line:
/// when the kernel began its report inside the userspace line before, and that
/// line's end came while the kernel wrote its stamp, the stamp's opening is on
/// the line before. So when the line found does not open with the report
/// itself, the line before it is taken too when it is not one console line and
/// holds a `[` after its first byte, the report's opening bracket. A line that
/// holds no such bracket, or one before a line the report opens, holds no byte
/// of the report.
fn report_start(
    lines: &[&str],
    from: usize,
    at: usize,
    numbered_prefix: Option<&str>,
) -> Option<usize>
{
    let lowest = from.max(at.saturating_add(1).saturating_sub(STALL_REPORT_LINES));
    let start = (lowest..=at).rev().find(|&s| {
        let run = lines.get(s..=at).unwrap_or_default();
        is_subsequence(
            run.iter()
                .flat_map(|l| l.bytes().chain(std::iter::once(b'\n'))),
            STALL_REPORT,
        )
    })?;
    let opens = lines
        .get(start)
        .and_then(|line| strip_stamp(line))
        .is_some_and(|rest| rest.starts_with(STALL_REPORT_OPENING));
    if opens
    {
        return Some(start);
    }
    let before = start.checked_sub(1).filter(|&b| b >= from);
    Some(match before.and_then(|b| lines.get(b))
    {
        Some(line)
            if whole_text(line, numbered_prefix).is_err()
                && line.char_indices().any(|(at, c)| at > 0 && c == '[') =>
        {
            start.saturating_sub(1)
        }
        _ => start,
    })
}

/// Whether `needle`'s bytes occur in `hay` in order, not necessarily
/// together, a `0` of `needle` matching any digit.
fn is_subsequence(hay: impl Iterator<Item = u8>, needle: &str) -> bool
{
    let mut want = needle.bytes().peekable();
    for b in hay
    {
        if want
            .peek()
            .is_some_and(|&w| w == b || (w == b'0' && b.is_ascii_digit()))
        {
            want.next();
        }
    }
    want.peek().is_none()
}

/// The text of `line` when it is one whole console line, and, for a
/// numbered line (one whose text starts `numbered_prefix`, when the window
/// has numbered lines), one whose payload is whole; why not otherwise.
fn whole_text<'a>(
    line: &'a str,
    numbered_prefix: Option<&str>,
) -> core::result::Result<&'a str, String>
{
    let Some(text) = console_text(line)
    else
    {
        return Err(format!("not one console line: {:?}", excerpt(line)));
    };
    if let Some(stamp) = second_stamp(line)
    {
        return Err(format!(
            "a second line starts at byte {stamp}: {:?}",
            excerpt(line)
        ));
    }
    if numbered_prefix
        .and_then(|prefix| text.strip_prefix(prefix))
        .is_some_and(|rest| parse_numbered(rest).is_none())
    {
        return Err(format!("a cut numbered line: {:?}", excerpt(line)));
    }
    Ok(text)
}

// The level tags the log receivers and the kernel write after a line's stamp,
// padded with spaces to `LEVEL_TAG_WIDTH` columns and a space, as the crate
// they write them with defines them.
use console_prefix::{TAG_WIDTH as LEVEL_TAG_WIDTH, TAGS as LEVEL_TAGS};

/// `text` after a leading level tag, padded to [`LEVEL_TAG_WIDTH`] columns,
/// and its space, as the log receivers write it after a line's stamp
/// (`services/logd/docs/ipc-interface.md` § Levels); `None` when `text`
/// does not start with one.
pub(crate) fn strip_level_tag(text: &str) -> Option<&str>
{
    split_level_tag(text).map(|(_, rest)| rest)
}

/// The leading level tag of `text`, without its padding, and the text after
/// it, as [`strip_level_tag`] reads them.
pub(crate) fn split_level_tag(text: &str) -> Option<(&'static str, &str)>
{
    LEVEL_TAGS.iter().find_map(|&tag| {
        let rest = text.strip_prefix(tag)?;
        let pad = LEVEL_TAG_WIDTH.saturating_sub(tag.len()).saturating_add(1);
        let spaces = rest.get(..pad)?;
        spaces
            .bytes()
            .all(|b| b == b' ')
            .then(|| rest.get(pad..).map(|rest| (tag, rest)))
            .flatten()
    })
}

/// The text of a console line, after its stamp and its level and `[name] `
/// tags; `None` for a line of any other shape.
fn console_text(line: &str) -> Option<&str>
{
    console_line(line).map(|(_, text)| text)
}

/// The sender's name and the text of a console line; `None` for a line of
/// any other shape.
fn console_line(line: &str) -> Option<(&str, &str)>
{
    let rest = strip_stamp(line)?;
    let name_and_text = strip_level_tag(rest)?.strip_prefix('[')?;
    let close = name_and_text.find(']')?;
    let name = name_and_text.get(..close)?;
    if name.is_empty() || name.contains(|c: char| c.is_whitespace() || c == '[')
    {
        return None;
    }
    let text = name_and_text
        .get(close.saturating_add(1)..)?
        .strip_prefix(' ')?;
    Some((name, text))
}

/// The name init-logd writes its own lines under. Kept in sync with
/// `services/init/src/logging.rs`.
const INIT_LOGD: &str = "init-logd";

/// init-logd's last line, which it writes before it acknowledges real logd's
/// release (`services/logd/docs/handover-protocol.md` § Startup ordering).
/// Kept in sync with `services/init/src/logging.rs`.
const INIT_LOGD_LAST: &str = "handover complete; init-logd thread exiting";

/// Check init-logd's window of `log`, a boot's serial log: from the first line
/// init-logd writes under its own name to its last, [`INIT_LOGD_LAST`], every
/// line must be one console line, with no second stamp and no control byte.
/// init-logd writes the UART directly in that window, so a byte another
/// userspace writer sent the serial driver meanwhile breaks one of its lines
/// (`docs/console-model.md` § Ownership across the boot lifecycle, items 3
/// and 4).
///
/// The one tear the console model allows there is the kernel's: init-logd
/// stops reading the kernel log at real logd's first pull but writes the UART
/// up to its last line, and a release that takes longer than the kernel's
/// stall bound detaches the reader, so the kernel writes its own lines
/// directly meanwhile (`services/logd/docs/handover-protocol.md`). A line
/// that is not one console line is therefore accepted inside a stall span
/// that ends in a record of the reader's next attach, as [`check_log`]
/// accepts it, and fails outside one or after a report with no such record;
/// a control byte fails anywhere. init-logd's last line torn inside such a
/// span still ends the window. Returns the count of lines in the window.
pub(crate) fn check_init_logd_window(log: &str) -> Result<usize>
{
    let is_own = |line: &str, text: Option<&str>| {
        console_line(line)
            .is_some_and(|(name, t)| name == INIT_LOGD && text.is_none_or(|want| t == want))
    };
    let all: Vec<&str> = log.lines().map(|l| l.trim_end_matches('\r')).collect();
    let spans = stall_spans(&all, None);
    let mut lines = (1usize..)
        .zip(all.iter().copied())
        .skip_while(|&(_, line)| !is_own(line, None))
        .peekable();
    if lines.peek().is_none()
    {
        bail!("no line of {INIT_LOGD}'s own");
    }
    let mut inside = 0usize;
    for (number, line) in lines
    {
        inside = inside.saturating_add(1);
        if let Some(at) = line.bytes().position(|b| b.is_ascii_control())
        {
            bail!(
                "log line {number}: a control byte at byte {at}: {:?}",
                excerpt(line)
            );
        }
        if let Err(why) = whole_text(line, None)
        {
            let Some(span) = spans.iter().find(|s| s.holds(number))
            else
            {
                bail!("log line {number}: {why}");
            };
            if span.last.is_none()
            {
                bail!(
                    "log line {number}: {why}, after the kernel's report of a stalled log reader \
                     at log line {}, with no {REATTACH_RECORD:?} record after it",
                    span.first
                );
            }
            if line.contains(INIT_LOGD_LAST)
            {
                return Ok(inside);
            }
            continue;
        }
        if is_own(line, Some(INIT_LOGD_LAST))
        {
            return Ok(inside);
        }
    }
    bail!("no line of {INIT_LOGD}'s reads {INIT_LOGD_LAST:?}");
}

/// The words of svcmgr's line that it launched the serial clients, which name
/// why its wait for the log sink ended (`svcmgr_defs::serial_clients`).
/// Kept in sync with `services/svcmgr/src/main.rs`.
const SERIAL_CLIENTS_RELEASED: &str = "serial clients released: ";

/// The reason in svcmgr's line when the log sink's signal ended the wait.
const RELEASED_BY_SIGNAL: &str = "log sink open";

/// The starts of the reasons in svcmgr's line when the wait ended without the
/// signal: no log sink runs, or the bound passed.
const RELEASED_OTHERWISE: [&str; 2] = ["no log sink runs", "no log sink open signal in "];

/// Check that svcmgr launched the serial clients of `log`, a boot's serial
/// log, on the log sink's signal that its console writers are open: its one
/// [`SERIAL_CLIENTS_RELEASED`] line reads [`RELEASED_BY_SIGNAL`], not that no
/// log sink runs nor that the bound passed, and follows init-logd's last line,
/// [`INIT_LOGD_LAST`], so a log sink had taken the console over
/// (`docs/console-model.md` § Ownership across the boot lifecycle, item 4).
///
/// It checks their order, not that the console's lines are whole, so it reads
/// each console line wherever it starts on a log line ([`console_lines`]):
/// logd writes svcmgr's line behind the senders, and the terminal, launched
/// on the release, writes the serial driver beside it, so the shell's first
/// prompt, which ends no line, can stand before it. It reads the reason by
/// its start, up to a stamp another writer started inside it, so a kernel
/// line written directly into svcmgr's during a stall of the kernel's log
/// reader leaves the verdict alone; a reason cut inside such a stall's span
/// fails naming the stall, not svcmgr's release.
pub(crate) fn check_serial_clients_release(log: &str) -> Result<()>
{
    let mut handed_over = false;
    for (number, line) in (1usize..).zip(log.lines().map(|l| l.trim_end_matches('\r')))
    {
        for (name, text) in console_lines(line)
        {
            if name == INIT_LOGD && text == INIT_LOGD_LAST
            {
                handed_over = true;
                continue;
            }
            let Some(reason) = text.strip_prefix(SERIAL_CLIENTS_RELEASED)
            else
            {
                continue;
            };
            if name != "svcmgr"
            {
                continue;
            }
            // The reason up to a line another writer started inside it.
            let reason = reason
                .get(..second_stamp(reason).unwrap_or(reason.len()))
                .unwrap_or(reason);
            if !reason.starts_with(RELEASED_BY_SIGNAL)
            {
                if !RELEASED_OTHERWISE.iter().any(|r| reason.starts_with(r))
                    && let Some(span) = stall_span_of(log, number)
                {
                    bail!(
                        "log line {number}: svcmgr's release line was cut inside the kernel's \
                         stall span from log line {span}, so its reason cannot be read: {:?}",
                        excerpt(line)
                    );
                }
                bail!(
                    "log line {number}: svcmgr launched the serial clients without the log sink's signal: {:?}",
                    excerpt(line)
                );
            }
            if !handed_over
            {
                bail!(
                    "log line {number}: svcmgr launched the serial clients before {INIT_LOGD}'s last line: {:?}",
                    excerpt(line)
                );
            }
            return Ok(());
        }
    }
    let spans = stall_spans(&log.lines().collect::<Vec<_>>(), None);
    if let Some(span) = spans.first()
    {
        bail!(
            "no line of svcmgr's reads {SERIAL_CLIENTS_RELEASED:?}; the kernel's log reader \
             stalled from log line {}, and a line torn inside its span can hide it",
            span.first
        );
    }
    bail!("no line of svcmgr's reads {SERIAL_CLIENTS_RELEASED:?}");
}

/// The first log line of the stall span of `log` that holds log line
/// `number`, when one does.
fn stall_span_of(log: &str, number: usize) -> Option<usize>
{
    let all: Vec<&str> = log.lines().map(|l| l.trim_end_matches('\r')).collect();
    stall_spans(&all, None)
        .iter()
        .find(|s| s.holds(number))
        .map(|s| s.first)
}

/// The sender's name and the text of each console line that starts on
/// `line`, at a stamp at its start or after other bytes, in order.
fn console_lines(line: &str) -> impl Iterator<Item = (&str, &str)>
{
    line.match_indices('[')
        .filter_map(move |(at, _)| line.get(at..).and_then(console_line))
}

/// `line` after a leading `[<digits>.<6 digits>] ` stamp, its seconds
/// right-aligned with spaces or not.
fn strip_stamp(line: &str) -> Option<&str>
{
    let rest = line.strip_prefix('[')?;
    let (stamp, after) = rest.split_once("] ")?;
    let (sec, frac) = stamp.split_once('.')?;
    let sec = sec.trim_start_matches(' ');
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    (digits(sec) && frac.len() == 6 && digits(frac)).then_some(after)
}

/// The byte offset of a stamp after the start of `line`, the sign of a line
/// written into another.
fn second_stamp(line: &str) -> Option<usize>
{
    line.match_indices('[')
        .map(|(at, _)| at)
        .filter(|&at| at > 0)
        .find(|&at| line.get(at..).and_then(strip_stamp).is_some())
}

/// `(t, n)` of a numbered line's text after `<TAG> t=`, when its payload
/// holds as many lowercase letters as its `len` says.
fn parse_numbered(rest: &str) -> Option<(u64, u64)>
{
    let mut words = rest.splitn(4, ' ');
    let t = words.next()?.parse().ok()?;
    let n = words.next()?.strip_prefix("n=")?.parse().ok()?;
    let len: usize = words.next()?.strip_prefix("len=")?.parse().ok()?;
    let payload = words.next()?;
    (payload.len() == len && payload.bytes().all(|b| b.is_ascii_lowercase())).then_some((t, n))
}

/// At most [`EXCERPT`] characters of `line`.
fn excerpt(line: &str) -> String
{
    line.chars().take(EXCERPT).collect()
}

#[cfg(test)]
mod tests
{
    use super::*;

    const TAG: &str = "whole-lines";

    fn numbered(t: u64, n: u64) -> String
    {
        format!("[1.000100] INFO   [svctest] whole-lines t={t} n={n} len=3 abc")
    }

    fn window(body: &[String], senders: u64, lines: u64) -> String
    {
        let mut log = vec![
            "OpenSBI v1.5".to_string(),
            "[0.900000] INFO   [svctest] whole-lines begin".to_string(),
        ];
        log.extend(body.iter().cloned());
        log.push(format!(
            "[2.000000] INFO   [svctest] whole-lines end senders={senders} lines={lines}"
        ));
        log.push("[2.100000] INFO   [svctest] ALL TESTS PASSED".to_string());
        log.join("\r\n")
    }

    // Defect caught: a line whose level tag is not one of the eight, or is not
    // padded to its column, read as a console line.
    #[test]
    fn a_level_tag_is_one_of_the_eight_padded_to_its_column()
    {
        assert_eq!(strip_level_tag("NOTICE [logd] x"), Some("[logd] x"));
        assert_eq!(strip_level_tag("CRIT   [vfsd] x"), Some("[vfsd] x"));
        assert_eq!(strip_level_tag("INFO   [a] b"), Some("[a] b"));
        assert_eq!(strip_level_tag("INFO [a] b"), None);
        assert_eq!(strip_level_tag("TRACE  [a] b"), None);
        assert_eq!(strip_level_tag("[a] b"), None);
    }

    // Defect caught: a stamp whose seconds logd right-aligns with spaces not
    // read as a stamp, so none of logd's lines is a console line.
    #[test]
    fn a_stamp_is_read_with_its_seconds_padded_or_not()
    {
        assert_eq!(
            strip_stamp("[    1.000100] INFO   [a] b"),
            Some("INFO   [a] b")
        );
        assert_eq!(strip_stamp("[123456.000100] x"), Some("x"));
        assert_eq!(strip_stamp("[1.000100] x"), Some("x"));
        assert_eq!(strip_stamp("[     .000100] x"), None);
        assert_eq!(strip_stamp("[ 1 .000100] x"), None);
        assert_eq!(console_text("[    1.000100] INFO   [a] b"), Some("b"));
        // Defect caught: a line in the shape `[1.000100] kernel: b` read as a
        // console line, so a stray writer of it passes the window.
        assert_eq!(console_text("[1.000100] kernel: b"), None);
    }

    #[test]
    fn whole_window_passes()
    {
        let body = vec![
            numbered(0, 0),
            "[1.000200] INFO   [kernel] fault unhandled: tid=7 handler declined".to_string(),
            numbered(1, 0),
            "[    1.000300] WARN   [kernel] USERSPACE FAULT: tid=7".to_string(),
            numbered(0, 1),
            "[1.000400] WARN   [crashd] CRASH id=1 kind=vm".to_string(),
        ];
        assert_eq!(
            check_log(&window(&body, 2, 3), TAG).unwrap(),
            Summary {
                lines: 6,
                numbered: 3,
                stalls: Vec::new(),
                unseen: 0
            }
        );
    }

    #[test]
    fn kernel_text_inside_a_line_fails()
    {
        let body = vec![
            "[1.000100] INFO   [svctest] whole-lines t=0 n=0 len=3 a[    1.000150] WARN   [kernel] x"
                .to_string(),
        ];
        let err = check_log(&window(&body, 1, 1), TAG).unwrap_err();
        assert!(format!("{err}").contains("second line starts"), "{err}");
    }

    #[test]
    fn a_line_split_by_another_fails()
    {
        let body = vec![
            "[1.000100] INFO   [svctest] whole-lines t=0 n=0 len=3 a".to_string(),
            "[    1.000150] WARN   [kernel] fault unhandled".to_string(),
            "bc".to_string(),
        ];
        let err = check_log(&window(&body, 1, 1), TAG).unwrap_err();
        assert!(format!("{err}").contains("cut numbered line"), "{err}");
    }

    #[test]
    fn a_fragment_line_fails()
    {
        let body = vec![numbered(0, 0), "ra=0x0 sp=0x0".to_string()];
        let err = check_log(&window(&body, 1, 1), TAG).unwrap_err();
        assert!(format!("{err}").contains("not one console line"), "{err}");
    }

    #[test]
    fn a_missing_number_fails()
    {
        let body = vec![numbered(0, 0), numbered(0, 2)];
        let err = check_log(&window(&body, 1, 2), TAG).unwrap_err();
        assert!(format!("{err}").contains("line 1 was due"), "{err}");
    }

    #[test]
    fn counts_must_match_the_end_line()
    {
        let body = vec![numbered(0, 0), numbered(1, 0)];
        let senders = check_log(&window(&body, 3, 2), TAG).unwrap_err();
        assert!(
            format!("{senders}").contains("3 senders logged, 2 seen"),
            "{senders}"
        );
        let lines = check_log(&window(&body, 2, 5), TAG).unwrap_err();
        assert!(
            format!("{lines}").contains("5 numbered lines logged, 2 seen"),
            "{lines}"
        );
    }

    #[test]
    fn missing_markers_fail()
    {
        let err = check_log("[1.000000] INFO   [svctest] hello", TAG).unwrap_err();
        assert!(format!("{err}").contains("no line reads"), "{err}");
        let err = check_log("[1.000000] INFO   [svctest] whole-lines begin\n", TAG).unwrap_err();
        assert!(format!("{err}").contains("no line after"), "{err}");
    }

    fn init_logd_window(body: &[&str]) -> String
    {
        let mut log = vec![
            "[0.100000] INFO   [init] memmgr started",
            "\u{1b}[0mtorn before the window",
            "[0.200000] INFO   [init-logd] badge=1 registered name='init'",
        ];
        log.extend_from_slice(body);
        log.push("[2.000000] INFO   [init-logd] handover complete; init-logd thread exiting");
        log.push("\u{1b}[0m$ ");
        log.join("\r\n")
    }

    // Defect caught: the window missing its bounds, so a boot whose writers
    // collide outside them, or one with no init-logd line at all, passes.
    #[test]
    fn init_logd_window_runs_from_its_first_line_to_its_last()
    {
        let body = [
            "[1.000000] INFO   [svcmgr] reconcile done",
            "[1.000100] INFO   [kernel] fault unhandled: tid=7",
            "[    1.000200] WARN   [kernel] USERSPACE FAULT: tid=7",
        ];
        assert_eq!(check_init_logd_window(&init_logd_window(&body)).unwrap(), 5);
        let err = check_init_logd_window("[0.1] INFO   [init] x").unwrap_err();
        assert!(
            format!("{err}").contains("no line of init-logd's own"),
            "{err}"
        );
        let cut = "[0.200000] INFO   [init-logd] badge=1 registered name='init'\n";
        let err = check_init_logd_window(cut).unwrap_err();
        assert!(
            format!("{err}").contains("reads \"handover complete"),
            "{err}"
        );
    }

    // Defect caught: the terminal's `ESC [ 0 m` inside one of init-logd's
    // lines read as part of its text (#1861).
    #[test]
    fn a_control_byte_in_init_logd_window_fails()
    {
        let body = ["[    2.\u{1b}[0m409078] INFO   [svcmgr] PmuControl source deleted"];
        let err = check_init_logd_window(&init_logd_window(&body)).unwrap_err();
        assert!(
            format!("{err}").contains("log line 4: a control byte at byte 7"),
            "{err}"
        );
        let body = ["[2.409078] INFO   [svcmgr] PmuControl \u{1b}[0msource deleted"];
        let err = check_init_logd_window(&init_logd_window(&body)).unwrap_err();
        assert!(format!("{err}").contains("a control byte"), "{err}");
    }

    // Defect caught: another writer's bytes that hold no control byte, a
    // line of their own or a line inside another, passing in the window.
    #[test]
    fn a_torn_line_in_init_logd_window_fails()
    {
        let err = check_init_logd_window(&init_logd_window(&["$ "])).unwrap_err();
        assert!(format!("{err}").contains("not one console line"), "{err}");
        let body = ["[1.000100] INFO   [svcmgr] reconc[1.000150] INFO   [vfsd] mounted"];
        let err = check_init_logd_window(&init_logd_window(&body)).unwrap_err();
        assert!(format!("{err}").contains("second line starts"), "{err}");
    }

    /// The kernel's stall report, as the kernel writes it directly.
    const STALL_LINE: &str =
        "[  214.796040] WARN   [kernel] klog: reader stalled, record=304 stalled_for=1000 ms";

    /// The kernel's record of the reader's next attach, as logd writes it.
    const REATTACH_LINE: &str =
        "[  215.000000] INFO   [kernel] klog: reader attached again, record=304";

    /// A kernel line the kernel writes directly while the reader is detached.
    const FAULT_LINE: &str =
        "[  214.800000] INFO   [kernel] fault unhandled: tid=7 handler declined";

    /// `kernel` written into `user` on one UART: a byte of `kernel` after
    /// every `every` bytes of `user`, then the kernel's line end, then the
    /// rest of `user` on the next line.
    fn tear(kernel: &str, user: &str, every: usize) -> String
    {
        let mut out = String::new();
        let mut user = user.chars();
        for k in kernel.chars()
        {
            out.extend(user.by_ref().take(every));
            out.push(k);
        }
        out.push_str("\r\n");
        out.extend(user);
        out
    }

    // The saved failure (PR #1945 at dcaf78686, x86_64 shared-line beside two
    // QEMUs), log lines 6073 and 6074: the kernel's stall report written into
    // sender 2's line 191, the rest of that line on the next log line. Defect
    // caught: the check failing a boot on a tear inside the span the console
    // model allows, from the report to the record of the next attach; or
    // counting a numbered line torn there as seen; or the run's note not
    // naming the span.
    #[test]
    fn a_line_torn_inside_a_stall_span_passes()
    {
        let user = "[  213.725814] INFO   [svctest] whole-lines t=0 n=1 len=47 \
                    lmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdef";
        let body = vec![
            numbered(0, 0),
            tear(STALL_LINE, user, 1),
            tear(FAULT_LINE, &numbered(0, 2), 2),
            REATTACH_LINE.to_string(),
            numbered(0, 3),
        ];
        let summary = check_log(&window(&body, 1, 4), TAG).unwrap();
        // Log lines 3 to 10: the window's begin is line 2, each tear takes two.
        assert_eq!(
            summary,
            Summary {
                lines: 7,
                numbered: 2,
                stalls: vec![StallSummary {
                    first: 4,
                    last: 8,
                    torn: 4
                }],
                unseen: 2
            }
        );
        let note = summary.note().unwrap();
        assert!(note.contains("log lines 4-8 (4 torn)"), "{note}");
        assert!(note.contains("2 numbered lines not seen whole"), "{note}");
    }

    // Defect caught: a torn line accepted outside a stall span, before the
    // stall report or after the record of the next attach, so a kernel line
    // written directly while the reader is attached, or a userspace line torn
    // by another, passes.
    #[test]
    fn a_line_torn_outside_a_stall_span_fails()
    {
        let before = vec![
            numbered(0, 0),
            tear(FAULT_LINE, &numbered(0, 1), 1),
            STALL_LINE.to_string(),
            REATTACH_LINE.to_string(),
            numbered(0, 2),
        ];
        let err = check_log(&window(&before, 1, 3), TAG).unwrap_err();
        assert!(format!("{err}").contains("log line 4: "), "{err}");
        let after = vec![
            numbered(0, 0),
            STALL_LINE.to_string(),
            REATTACH_LINE.to_string(),
            tear(FAULT_LINE, &numbered(0, 1), 1),
            numbered(0, 2),
        ];
        let err = check_log(&window(&after, 1, 3), TAG).unwrap_err();
        assert!(format!("{err}").contains("log line 6: "), "{err}");
    }

    // Defect caught: a span left open with no record of the next attach
    // exempting the rest of the window, so a kernel that never reports the
    // attach, or a line that only resembles the report, hides every later
    // tear.
    #[test]
    fn a_tear_after_a_stall_report_with_no_attach_record_fails()
    {
        let body = vec![
            numbered(0, 0),
            STALL_LINE.to_string(),
            tear(FAULT_LINE, &numbered(0, 1), 1),
            numbered(0, 2),
        ];
        let err = check_log(&window(&body, 1, 3), TAG).unwrap_err();
        assert!(
            format!("{err}").contains("with no \"klog: reader attached again, record=\" record"),
            "{err}"
        );
    }

    // Defect caught: a numbered line lost or reordered outside a stall span
    // passing because a span stands elsewhere in the window, or a skip across
    // a span by more lines than its torn lines can hold.
    #[test]
    fn a_numbered_line_lost_or_reordered_outside_a_span_fails()
    {
        let span = [STALL_LINE.to_string(), REATTACH_LINE.to_string()];
        let lost: Vec<String> = [numbered(0, 0), numbered(0, 2)]
            .into_iter()
            .chain(span.clone())
            .collect();
        let err = check_log(&window(&lost, 1, 3), TAG).unwrap_err();
        assert!(
            format!("{err}").contains("sender 0's line 2 where its line 1 was due"),
            "{err}"
        );
        let reordered: Vec<String> = [numbered(0, 0)]
            .into_iter()
            .chain(span.clone())
            .chain([numbered(0, 2), numbered(0, 1)])
            .collect();
        let err = check_log(&window(&reordered, 1, 3), TAG).unwrap_err();
        assert!(
            format!("{err}").contains("sender 0's line 2 where its line 1 was due"),
            "{err}"
        );
        // One torn line holds one numbered line at most: a skip of two across
        // it fails.
        let skip = vec![
            numbered(0, 0),
            STALL_LINE.to_string(),
            format!("{}{FAULT_LINE}", numbered(0, 1)),
            REATTACH_LINE.to_string(),
            numbered(0, 3),
        ];
        let err = check_log(&window(&skip, 1, 4), TAG).unwrap_err();
        assert!(
            format!("{err}").contains("sender 0's line 3 where its line 1 was due"),
            "{err}"
        );
    }

    // Defect caught: the end line's counts accepted short of what was seen by
    // more lines than the stall spans' torn lines can hold, so a line lost
    // outside a span at the window's end passes; or a sender never seen
    // accepted with no line left for it.
    #[test]
    fn the_end_counts_exceed_the_seen_lines_by_the_torn_lines_at_most()
    {
        let body = vec![
            numbered(0, 0),
            STALL_LINE.to_string(),
            format!("{}{FAULT_LINE}", numbered(0, 1)),
            format!("{}{FAULT_LINE}", numbered(1, 0)),
            REATTACH_LINE.to_string(),
        ];
        // Two torn lines: sender 0's line 1 and sender 1's only line.
        let summary = check_log(&window(&body, 2, 3), TAG).unwrap();
        assert_eq!((summary.numbered, summary.unseen), (1, 2));
        let err = check_log(&window(&body, 2, 4), TAG).unwrap_err();
        assert!(
            format!("{err}").contains("hold at most 2 of the 3 others"),
            "{err}"
        );
        // Two senders never seen take one line each of the two not seen.
        check_log(&window(&body, 3, 3), TAG).unwrap();
        let err = check_log(&window(&body, 4, 3), TAG).unwrap_err();
        assert!(
            format!("{err}").contains("4 senders logged, 1 seen"),
            "{err}"
        );
    }

    // Defect caught: a stall report whose stamp a userspace line end cut onto
    // the line before left out of its span, so that line fails though the
    // kernel's bytes tore it; or a report spread over two lines not found.
    #[test]
    fn a_stall_report_cut_by_a_line_end_opens_its_span_at_its_first_byte()
    {
        let stamp_before = vec![
            numbered(0, 0),
            format!("{}[  214.79", numbered(0, 1)),
            "6040] WARN   [kernel] klog: reader stalled, record=304 stalled_for=1000 ms"
                .to_string(),
            REATTACH_LINE.to_string(),
            numbered(0, 2),
        ];
        let summary = check_log(&window(&stamp_before, 1, 3), TAG).unwrap();
        assert_eq!(summary.stalls[0].first, 4);
        let split = vec![
            numbered(0, 0),
            format!("{}[  214.796040] WARN   [kern", numbered(0, 1)),
            "el] klog: reader stalled, record=304 stalled_for=1000 ms".to_string(),
            REATTACH_LINE.to_string(),
            numbered(0, 2),
        ];
        let summary = check_log(&window(&split, 1, 3), TAG).unwrap();
        assert_eq!(summary.stalls[0].first, 4);
    }

    // Defect caught: a torn line just before a stall report taken into its
    // span though it holds none of the report's bytes: one with no opening
    // bracket of a stamp after its start, or any line before a report that
    // opens its own line, so a tear the stall did not make passes there.
    #[test]
    fn a_torn_line_before_a_stall_report_that_holds_none_of_it_fails()
    {
        let tail = [
            STALL_LINE.to_string(),
            REATTACH_LINE.to_string(),
            numbered(0, 2),
        ];
        let fragment: Vec<String> = [numbered(0, 0), numbered(0, 1), "ra=0x0 sp=0x0".to_string()]
            .into_iter()
            .chain(tail.clone())
            .collect();
        let err = check_log(&window(&fragment, 1, 3), TAG).unwrap_err();
        assert!(format!("{err}").contains("log line 5: "), "{err}");
        let torn: Vec<String> = [numbered(0, 0), format!("{}{FAULT_LINE}", numbered(0, 1))]
            .into_iter()
            .chain(tail)
            .collect();
        let err = check_log(&window(&torn, 1, 3), TAG).unwrap_err();
        assert!(format!("{err}").contains("log line 4: "), "{err}");
    }

    // Defect caught: a stall report begun inside a userspace line whose end
    // came while the kernel wrote its stamp left out of its span on that line,
    // when the next userspace line's own stamp stands in for the rest of it,
    // so a boot the stall alone tore fails.
    #[test]
    fn a_stall_report_begun_inside_the_line_before_opens_its_span_there()
    {
        let rest = tear(
            "4.796040] WARN   [kernel] klog: reader stalled, record=304 stalled_for=1000 ms",
            &numbered(0, 2),
            1,
        );
        let body = vec![
            numbered(0, 0),
            format!("{}[  21", numbered(0, 1)),
            rest,
            REATTACH_LINE.to_string(),
            numbered(0, 3),
        ];
        let summary = check_log(&window(&body, 1, 4), TAG).unwrap();
        assert_eq!(
            summary.stalls,
            vec![StallSummary {
                first: 4,
                last: 7,
                torn: 3
            }]
        );
        assert_eq!(summary.unseen, 2);
    }

    // Defect caught: a second stall reported before the record of the first
    // attach reaches the console ending the span at that record, so a line
    // the kernel tore after it fails; or the span outliving the second record.
    #[test]
    fn a_stall_inside_a_span_extends_it_to_its_own_record()
    {
        let body = |tail: String| {
            vec![
                numbered(0, 0),
                STALL_LINE.to_string(),
                STALL_LINE.to_string(),
                REATTACH_LINE.to_string(),
                tear(FAULT_LINE, &numbered(0, 1), 1),
                REATTACH_LINE.to_string(),
                tail,
            ]
        };
        let summary = check_log(&window(&body(numbered(0, 2)), 1, 3), TAG).unwrap();
        assert_eq!(
            summary.stalls,
            vec![StallSummary {
                first: 4,
                last: 9,
                torn: 2
            }]
        );
        let torn = tear(FAULT_LINE, &numbered(0, 2), 1);
        let err = check_log(&window(&body(torn), 1, 3), TAG).unwrap_err();
        assert!(format!("{err}").contains("log line 10: "), "{err}");
    }

    #[test]
    fn a_wrong_payload_length_fails()
    {
        let body = vec!["[1.000100] INFO   [svctest] whole-lines t=0 n=0 len=4 abc".to_string()];
        let err = check_log(&window(&body, 1, 1), TAG).unwrap_err();
        assert!(format!("{err}").contains("cut numbered line"), "{err}");
    }

    fn released(reason: &str) -> String
    {
        init_logd_window(&[&format!(
            "[1.000000] INFO   [svctest] serial clients released: {reason}"
        )]) + &format!("\r\n[2.100000] INFO   [svcmgr] serial clients released: {reason}\r\n")
    }

    // Defect caught: svcmgr launching the serial clients without waiting for
    // the log sink, which prints no release line (#1861), or ending the wait
    // by its bound or for want of a log sink, all read as the order kept.
    #[test]
    fn the_serial_clients_are_released_by_the_log_sinks_signal()
    {
        check_serial_clients_release(&released("log sink open")).unwrap();
        for reason in ["no log sink runs", "no log sink open signal in 8000 ms"]
        {
            let err = check_serial_clients_release(&released(reason)).unwrap_err();
            assert!(
                format!("{err}").contains("without the log sink's signal"),
                "{err}"
            );
        }
        let err = check_serial_clients_release(&init_logd_window(&[])).unwrap_err();
        assert!(format!("{err}").contains("no line of svcmgr's"), "{err}");
        let early = "[1.000000] INFO   [svcmgr] serial clients released: log sink open\n\
                     [2.000000] INFO   [init-logd] handover complete; init-logd thread exiting\n";
        let err = check_serial_clients_release(early).unwrap_err();
        assert!(
            format!("{err}").contains("before init-logd's last line"),
            "{err}"
        );
    }

    // Defect caught: a kernel line written into svcmgr's release line during
    // a stall read as part of its reason, so a release on the signal fails as
    // one without it; or a reason the kernel cut blamed on svcmgr.
    #[test]
    fn the_release_reason_is_read_by_its_start_up_to_another_line()
    {
        let after = init_logd_window(&[])
            + "\r\n[2.100000] INFO   [svcmgr] serial clients released: log sink open"
            + &FAULT_LINE[..20]
            + "\r\n";
        check_serial_clients_release(&after).unwrap();
        let inside = format!(
            "{}\r\n{STALL_LINE}\r\n[2.100000] INFO   [svcmgr] serial clients released: \
             log s{FAULT_LINE}\r\nink open\r\n{REATTACH_LINE}\r\n",
            init_logd_window(&[])
        );
        let err = check_serial_clients_release(&inside).unwrap_err();
        assert!(
            format!("{err}").contains("cut inside the kernel's stall span"),
            "{err}"
        );
        let bound = init_logd_window(&[])
            + "\r\n[2.100000] INFO   [svcmgr] serial clients released: no log sink runs"
            + &FAULT_LINE[..20]
            + "\r\n";
        let err = check_serial_clients_release(&bound).unwrap_err();
        assert!(
            format!("{err}").contains("without the log sink's signal"),
            "{err}"
        );
    }

    // Defect caught: init-logd's window failing a boot on the kernel's
    // direct line torn into one of init-logd's lines inside a stall span the
    // console model allows; or accepting such a tear outside a span, or after
    // a report with no record of the next attach.
    #[test]
    fn a_line_torn_inside_a_stall_span_passes_in_init_logd_window()
    {
        let user = "[1.500000] INFO   [init-logd] badge=4 registered name='vfsd'";
        let torn = tear(FAULT_LINE, user, 1);
        let held = init_logd_window(&[STALL_LINE, &torn, REATTACH_LINE]);
        assert_eq!(check_init_logd_window(&held).unwrap(), 6);
        let outside = init_logd_window(&[&torn, STALL_LINE, REATTACH_LINE]);
        let err = check_init_logd_window(&outside).unwrap_err();
        assert!(format!("{err}").contains("log line 4: "), "{err}");
        let open = init_logd_window(&[STALL_LINE, &torn]);
        let err = check_init_logd_window(&open).unwrap_err();
        assert!(format!("{err}").contains("with no"), "{err}");
    }

    // The saved failure (PR #2217 at ac05e1f4e, x86_64 debug usertest cell,
    // `terminal` case), log line 288: svcmgr's release line, whole, after the
    // shell's first prompt on the same console line. Defect caught: the check
    // reading a console line only at a log line's start, so a boot whose
    // prompt reached the wire before logd wrote svcmgr's line fails as if
    // svcmgr had written none.
    #[test]
    fn the_release_line_is_read_after_another_writers_bytes()
    {
        let saved = "$ [    1.207378] INFO   [svcmgr] serial clients released: log sink open";
        // `init_logd_window` ends on the terminal's `ESC [ 0 m` and its prompt,
        // with no line end after them.
        let log = init_logd_window(&[]) + &saved[2..] + "\r\n";
        check_serial_clients_release(&log).unwrap();
        let log = format!("{}\r\n{saved}\r\n", init_logd_window(&[]));
        check_serial_clients_release(&log).unwrap();
        let bound = init_logd_window(&[])
            + "[2.100000] INFO   [svcmgr] serial clients released: no log sink runs\r\n";
        let err = check_serial_clients_release(&bound).unwrap_err();
        assert!(
            format!("{err}").contains("without the log sink's signal"),
            "{err}"
        );
        let early = "$ [1.000000] INFO   [svcmgr] serial clients released: log sink open\n\
                     \u{1b}[0m[2.000000] INFO   [init-logd] handover complete; init-logd thread exiting\n";
        let err = check_serial_clients_release(early).unwrap_err();
        assert!(
            format!("{err}").contains("before init-logd's last line"),
            "{err}"
        );
    }
}
