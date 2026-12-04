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
//! One case is accepted: the console model lets a kernel line meet a
//! userspace line on the UART while the kernel log's reader is stalled
//! (docs/console-model.md § Why the direct paths remain). Once a line of the
//! window holds the kernel's report that it detached a stalled reader
//! ([`STALL_REPORT`], its bytes in order, since the report itself can be
//! torn), a run of lines that fail the shape check is accepted when its bytes
//! are one or more of the kernel's direct lines merged byte by byte with whole
//! console lines ([`untangle`]): each byte belongs to one line, each line's
//! bytes are in order, and each numbered line among the console lines is whole
//! and its sender's next number due, which it then counts as. A tear before the
//! report, a run that is not kernel lines merged with whole lines, and a
//! numbered line lost or out of order fail as before. The check cannot tell a
//! direct kernel write after the reader read again from one while it was
//! detached, since no line marks the reader's return, so after a report it
//! accepts both; the run's report names the report's line and each run
//! accepted ([`Summary::note`]).

use std::collections::{BTreeMap, HashSet};

use crate::error::{Result, bail, err};

/// The longest excerpt of a line an error quotes.
const EXCERPT: usize = 120;

/// The bytes, in order, of the kernel's line that it detached a stalled
/// kernel log reader (`stall_check` in core/kernel/src/klog/mod.rs). The
/// kernel writes it, and every line after it until the reader reads again,
/// directly to the UART, where it can meet a line the serial driver is
/// writing (docs/console-model.md § Why the direct paths remain): its bytes
/// are in order but can have another line's between them.
const STALL_REPORT: &str = "[kernel] klog: reader stalled, record=";

/// The bytes, in order, that every line the kernel writes holds.
const KERNEL_TAG: &str = "[kernel] ";

/// The longest run of torn lines, in bytes, the check takes apart.
const TORN_RUN_MAX: usize = 16 * 1024;

/// What the window held, for the run's report.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Summary
{
    /// Console lines inside the window, torn ones included.
    pub(crate) lines: usize,
    /// Numbered lines inside the window, those taken out of torn lines
    /// included.
    pub(crate) numbered: u64,
    /// The log line of the kernel's report that it detached a stalled
    /// reader, when the window holds one.
    pub(crate) stall: Option<usize>,
    /// The first log line of each run of torn lines accepted after it.
    pub(crate) torn: Vec<usize>,
}

impl Summary
{
    /// The note a run's report carries for a window that held a stall, or
    /// `None`.
    pub(crate) fn note(&self) -> Option<String>
    {
        let stall = self.stall?;
        let torn: Vec<String> = self.torn.iter().map(ToString::to_string).collect();
        Some(format!(
            "the kernel reported a stalled log reader at log line {stall}; torn lines accepted \
             from log lines [{}]",
            torn.join(", ")
        ))
    }
}

/// Lines that failed the shape check, back to back, while they are read.
struct TornRun
{
    /// The log line of the first.
    first: usize,
    /// Their bytes, each line ended by a line feed.
    bytes: String,
    /// Why the first failed, for a run the check refuses.
    why: String,
}

/// The window's state while [`check_log`] reads it.
#[derive(Default)]
struct Window
{
    /// Each sender's next number due.
    next: BTreeMap<u64, u64>,
    /// Numbered lines seen whole or taken out of torn lines.
    numbered: u64,
    /// See [`Summary::stall`].
    stall: Option<usize>,
    /// See [`Summary::torn`].
    torn: Vec<usize>,
}

impl Window
{
    /// Accept `run` or refuse it. A run that holds the kernel's stall report,
    /// or follows it, is accepted when its bytes are one or more of the
    /// kernel's direct lines merged byte by byte with whole console lines
    /// ([`untangle`]), which the console model accepts while the reader is
    /// detached; the numbered lines among the console lines then count as seen,
    /// each its sender's next number due. Any other run is the tear the check
    /// exists to catch.
    fn take_run(&mut self, run: &TornRun, tag: &str) -> Result<()>
    {
        if self.stall.is_none() && subsequence_end(&run.bytes, 0, STALL_REPORT).is_some()
        {
            self.stall = Some(run.first);
        }
        let Some(stall) = self.stall
        else
        {
            bail!("{}", run.why);
        };
        let Some(next) = untangle(run.bytes.as_bytes(), tag, &self.next)
        else
        {
            bail!(
                "log line {}: torn after the kernel's stall report at log line {stall}, and not \
                 kernel lines merged with whole console lines: {:?}",
                run.first,
                excerpt(&run.bytes)
            );
        };
        let before: u64 = self.next.values().sum();
        let after: u64 = next.values().sum();
        self.numbered = self.numbered.saturating_add(after.saturating_sub(before));
        self.next = next;
        self.torn.push(run.first);
        Ok(())
    }
}

/// Where a reading of a line's head, its stamp and level tag, stands.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Head
{
    /// Before the stamp's `[`.
    Open,
    /// After it, in the seconds' leading spaces.
    Lead,
    /// In the seconds' digits.
    Sec,
    /// In the fraction, this many digits read.
    Frac(u8),
    /// After the stamp's `]`.
    Close,
    /// In the level tag, this many bytes read, the tags they fit as a mask.
    Level(u8, u8),
    /// After the tag, this many spaces still due.
    Pad(u8),
    /// The head read.
    Done,
}

impl Head
{
    /// The state after `b`; `None` when `b` cannot come next.
    fn step(self, b: u8) -> Option<Self>
    {
        match self
        {
            Self::Open => (b == b'[').then_some(Self::Lead),
            Self::Lead if b == b' ' => Some(Self::Lead),
            Self::Lead | Self::Sec if b.is_ascii_digit() => Some(Self::Sec),
            Self::Sec if b == b'.' => Some(Self::Frac(0)),
            Self::Frac(n) if n < 6 && b.is_ascii_digit() => Some(Self::Frac(n.saturating_add(1))),
            Self::Frac(6) if b == b']' => Some(Self::Close),
            Self::Close if b == b' ' => Some(Self::Level(0, u8::MAX)),
            Self::Level(at, mask) =>
            {
                let at_us = usize::from(at);
                let fits = |i: usize, f: &dyn Fn(&str) -> bool| {
                    mask & (1u8 << i) != 0 && LEVEL_TAGS.get(i).is_some_and(|t| f(t))
                };
                if b == b' '
                {
                    let ended =
                        (0..LEVEL_TAGS.len().min(8)).find(|&i| fits(i, &|t| t.len() == at_us))?;
                    let len = LEVEL_TAGS.get(ended)?.len();
                    let due = LEVEL_TAG_WIDTH.saturating_sub(len);
                    return Some(Self::Pad(u8::try_from(due).ok()?).settle());
                }
                let next = (0..LEVEL_TAGS.len().min(8))
                    .filter(|&i| fits(i, &|t| t.as_bytes().get(at_us) == Some(&b)))
                    .fold(0u8, |m, i| m | (1u8 << i));
                (next != 0).then(|| Self::Level(at.saturating_add(1), next))
            }
            Self::Pad(n) if n > 0 && b == b' ' => Some(Self::Pad(n.saturating_sub(1)).settle()),
            Self::Lead | Self::Sec | Self::Frac(_) | Self::Close | Self::Pad(_) | Self::Done =>
            {
                None
            }
        }
    }

    /// `Pad(0)` is the head read.
    fn settle(self) -> Self
    {
        if self == Self::Pad(0)
        {
            Self::Done
        }
        else
        {
            self
        }
    }
}

/// Where a reading of one of the kernel's direct lines stands.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Kernel
{
    /// In its head.
    Head(Head),
    /// In `[kernel] `, this many bytes read.
    Name(u8),
    /// In its text.
    Text,
}

impl Kernel
{
    /// The state after `b`, and whether `b` ended a line.
    fn step(self, b: u8) -> Option<(Self, bool)>
    {
        let kernel_tag = KERNEL_TAG.as_bytes();
        match self
        {
            Self::Head(Head::Done) => Self::Name(0).step(b),
            Self::Head(h) => h.step(b).map(|h| (Self::Head(h).done(), false)),
            Self::Name(at) =>
            {
                let at_us = usize::from(at);
                (kernel_tag.get(at_us) == Some(&b)).then(|| {
                    let next = at.saturating_add(1);
                    if usize::from(next) == kernel_tag.len()
                    {
                        (Self::Text, false)
                    }
                    else
                    {
                        (Self::Name(next), false)
                    }
                })
            }
            Self::Text if b == b'\n' => Some((Self::Head(Head::Open), true)),
            Self::Text => Some((Self::Text, false)),
        }
    }

    /// A head read moves on to the name.
    fn done(self) -> Self
    {
        if self == Self::Head(Head::Done)
        {
            Self::Name(0)
        }
        else
        {
            self
        }
    }
}

/// Where a reading of a userspace console line stands.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum User
{
    /// In its head.
    Head(Head),
    /// In its `[name]`: after the `[` with no name byte yet, or with one.
    Name(bool),
    /// After the name's `]`.
    NameClose,
    /// In its text, this many bytes of the numbered prefix `<TAG> t=` read.
    Text(u8),
    /// In text that is not a numbered line.
    Free,
    /// A numbered line's `t`, read so far.
    T(u64, bool),
    /// After `t`, this many bytes of ` n=` read.
    NLit(u64, u8),
    /// Its `n`.
    N(u64, u64, bool),
    /// After `n`, this many bytes of ` len=` read.
    LenLit(u64, u64, u8),
    /// Its `len`.
    Len(u64, u64, u64, bool),
    /// Its payload, this many letters still due.
    Payload(u64, u64, u64),
    /// After the payload, a carriage return read.
    Return(u64, u64),
}

/// The longest number a numbered line's field holds, a bound on the reading.
const FIELD_MAX: u64 = 1 << 32;

impl User
{
    /// The state after `b`, and the numbered line `(t, n)` it ended, or
    /// `(u64::MAX, 0)` for another line it ended; `prefix` is `<TAG> t=`.
    fn step(self, b: u8, prefix: &[u8]) -> Option<(Self, Option<(u64, u64)>)>
    {
        let digit = |v: u64| {
            let d = u64::from(b.wrapping_sub(b'0'));
            let v = v.checked_mul(10)?.checked_add(d)?;
            (b.is_ascii_digit() && v < FIELD_MAX).then_some(v)
        };
        let lit = |text: &[u8], at: u8| text.get(usize::from(at)) == Some(&b);
        let open = Self::Head(Head::Open);
        let ended = Some(u64::MAX).zip(Some(0));
        match self
        {
            Self::Head(Head::Done) => (b == b'[').then_some((Self::Name(false), None)),
            Self::Head(h) => h.step(b).map(|h| (Self::Head(h), None)),
            Self::Name(any) if b == b']' => any.then_some((Self::NameClose, None)),
            Self::Name(_) if b.is_ascii_whitespace() || b == b'[' => None,
            Self::Name(_) => Some((Self::Name(true), None)),
            Self::NameClose => (b == b' ').then_some((Self::Text(0), None)),
            Self::Text(at) if lit(prefix, at) =>
            {
                let next = at.saturating_add(1);
                Some(
                    if usize::from(next) == prefix.len()
                    {
                        (Self::T(0, false), None)
                    }
                    else
                    {
                        (Self::Text(next), None)
                    },
                )
            }
            Self::Text(_) | Self::Free if b == b'\n' => Some((open, ended)),
            Self::Text(_) | Self::Free => Some((Self::Free, None)),
            Self::T(t, _) if b.is_ascii_digit() => Some((Self::T(digit(t)?, true), None)),
            Self::T(t, true) if b == b' ' => Some((Self::NLit(t, 1), None)),
            Self::NLit(t, at) if lit(b" n=", at) => Some(
                if at == 2
                {
                    (Self::N(t, 0, false), None)
                }
                else
                {
                    (Self::NLit(t, at.saturating_add(1)), None)
                },
            ),
            Self::N(t, n, _) if b.is_ascii_digit() => Some((Self::N(t, digit(n)?, true), None)),
            Self::N(t, n, true) if b == b' ' => Some((Self::LenLit(t, n, 1), None)),
            Self::LenLit(t, n, at) if lit(b" len=", at) => Some(
                if at == 4
                {
                    (Self::Len(t, n, 0, false), None)
                }
                else
                {
                    (Self::LenLit(t, n, at.saturating_add(1)), None)
                },
            ),
            Self::Len(t, n, len, _) if b.is_ascii_digit() =>
            {
                Some((Self::Len(t, n, digit(len)?, true), None))
            }
            Self::Len(t, n, len, true) if b == b' ' => Some((Self::Payload(t, n, len), None)),
            Self::Payload(t, n, left) if left > 0 && b.is_ascii_lowercase() =>
            {
                Some((Self::Payload(t, n, left.saturating_sub(1)), None))
            }
            Self::Payload(t, n, 0) if b == b'\r' => Some((Self::Return(t, n), None)),
            Self::Payload(t, n, 0) | Self::Return(t, n) if b == b'\n' => Some((open, Some((t, n)))),
            Self::T(..)
            | Self::NLit(..)
            | Self::N(..)
            | Self::LenLit(..)
            | Self::Len(..)
            | Self::Payload(..)
            | Self::Return(..) => None,
        }
    }
}

/// One state of [`untangle`]'s search: the byte reached, where each line
/// stands, each sender's next number due, and whether a kernel line ended.
type Point = (usize, Kernel, User, Vec<(u64, u64)>, bool);

/// The senders' next numbers due once `run` is taken apart into one or more of
/// the kernel's direct lines (a stamp, a level tag, `[kernel] ` and any text) and
/// whole console lines, merged byte by byte, each byte one line's and each
/// line in order, every numbered console line of `tag` its sender's next due from
/// `next` with `len` letters of payload; `None` when no such reading
/// exists. Every line of `run` ends in a line feed, as each line in it ends
/// where one of the merged lines does.
fn untangle(run: &[u8], tag: &str, next: &BTreeMap<u64, u64>) -> Option<BTreeMap<u64, u64>>
{
    if run.len() > TORN_RUN_MAX
    {
        return None;
    }
    let prefix = format!("{tag} t=");
    let start: Point = (
        0,
        Kernel::Head(Head::Open),
        User::Head(Head::Open),
        next.iter().map(|(&t, &n)| (t, n)).collect(),
        false,
    );
    let mut seen: HashSet<Point> = HashSet::new();
    let mut stack = vec![start];
    // The reading that takes the most numbered lines out: a numbered line's
    // bytes can also be read as another line's text, so the first reading
    // found may leave out lines the run holds.
    let mut best: Option<(u64, Vec<(u64, u64)>)> = None;
    while let Some(point) = stack.pop()
    {
        if !seen.insert(point.clone())
        {
            continue;
        }
        let (at, kernel, user, due, kernel_ended) = point;
        let Some(&b) = run.get(at)
        else
        {
            if kernel_ended && kernel == Kernel::Head(Head::Open) && user == User::Head(Head::Open)
            {
                let taken: u64 = due.iter().map(|&(_, n)| n).sum();
                if best.as_ref().is_none_or(|(most, _)| taken > *most)
                {
                    best = Some((taken, due));
                }
            }
            continue;
        };
        let at = at.saturating_add(1);
        if let Some((k, line_end)) = kernel.step(b)
        {
            stack.push((at, k, user, due.clone(), kernel_ended || line_end));
        }
        if let Some((u, ended)) = user.step(b, prefix.as_bytes())
        {
            match ended
            {
                Some((t, n)) if t != u64::MAX =>
                {
                    let mut due = due;
                    let slot = match due.binary_search_by_key(&t, |&(s, _)| s)
                    {
                        Ok(i) => i,
                        Err(i) =>
                        {
                            due.insert(i, (t, 0));
                            i
                        }
                    };
                    if let Some(entry) = due.get_mut(slot)
                        && entry.1 == n
                    {
                        entry.1 = n.saturating_add(1);
                        stack.push((at, kernel, u, due, kernel_ended));
                    }
                }
                _ => stack.push((at, kernel, u, due, kernel_ended)),
            }
        }
    }
    best.map(|(_, due)| due.into_iter().collect())
}

/// Check `log` for the window of `tag`: see the module documentation.
pub(crate) fn check_log(log: &str, tag: &str) -> Result<Summary>
{
    let begin = format!("{tag} begin");
    let end = format!("{tag} end ");
    let numbered_prefix = format!("{tag} t=");
    // Each line with its 1-based number in the log.
    let mut lines = (1usize..).zip(log.lines().map(|l| l.trim_end_matches('\r')));
    if !lines
        .by_ref()
        .any(|(_, l)| console_text(l).is_some_and(|text| text == begin))
    {
        bail!("no line reads {begin:?}");
    }
    let mut window = Window::default();
    let mut run: Option<TornRun> = None;
    let mut inside = 0usize;
    for (number, line) in lines
    {
        let text = match whole_text(line, &numbered_prefix)
        {
            Ok(text) => text,
            Err(why) =>
            {
                let torn = run.get_or_insert_with(|| TornRun {
                    first: number,
                    bytes: String::new(),
                    why: format!("log line {number}: {why}"),
                });
                torn.bytes.push_str(line);
                torn.bytes.push('\n');
                inside = inside.saturating_add(1);
                continue;
            }
        };
        if let Some(torn) = run.take()
        {
            window.take_run(&torn, tag)?;
        }
        if window.stall.is_none() && subsequence_end(line, 0, STALL_REPORT).is_some()
        {
            window.stall = Some(number);
        }
        if let Some(rest) = text.strip_prefix(&end)
        {
            check_end(rest, &window.next, window.numbered)
                .map_err(|e| err!("log line {number}: {e}"))?;
            return Ok(Summary {
                lines: inside,
                numbered: window.numbered,
                stall: window.stall,
                torn: window.torn,
            });
        }
        inside = inside.saturating_add(1);
        if let Some(rest) = text.strip_prefix(&numbered_prefix)
        {
            // `whole_text` refused a numbered line that does not parse.
            let Some((t, n)) = parse_numbered(rest)
            else
            {
                continue;
            };
            let want = window.next.get(&t).copied().unwrap_or(0);
            if n != want
            {
                bail!("log line {number}: sender {t}'s line {n} where its line {want} was due");
            }
            window.next.insert(t, n.saturating_add(1));
            window.numbered = window.numbered.saturating_add(1);
        }
    }
    bail!("no line after {begin:?} starts {:?}", end.trim_end());
}

/// The text of `line` when it is one whole console line, and, for a
/// numbered line, one whose payload is whole; why not otherwise.
fn whole_text<'a>(line: &'a str, numbered_prefix: &str) -> core::result::Result<&'a str, String>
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
    if text
        .strip_prefix(numbered_prefix)
        .is_some_and(|rest| parse_numbered(rest).is_none())
    {
        return Err(format!("a cut numbered line: {:?}", excerpt(line)));
    }
    Ok(text)
}

/// The byte offset in `hay` just past the first match of `needle`'s bytes,
/// in order but not necessarily together, at or after `from`; `None` when
/// they are not all there.
fn subsequence_end(hay: &str, from: usize, needle: &str) -> Option<usize>
{
    let mut at = from;
    for &b in needle.as_bytes()
    {
        let found = hay.as_bytes().get(at..)?.iter().position(|&h| h == b)?;
        at = at.saturating_add(found).saturating_add(1);
    }
    Some(at)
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
/// and 4). Returns the count of lines in the window.
pub(crate) fn check_init_logd_window(log: &str) -> Result<usize>
{
    let is_own = |line: &str, text: Option<&str>| {
        console_line(line)
            .is_some_and(|(name, t)| name == INIT_LOGD && text.is_none_or(|want| t == want))
    };
    let mut lines = (1usize..)
        .zip(log.lines().map(|l| l.trim_end_matches('\r')))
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
        if console_text(line).is_none()
        {
            bail!(
                "log line {number}: not one console line: {:?}",
                excerpt(line)
            );
        }
        if let Some(stamp) = second_stamp(line)
        {
            bail!(
                "log line {number}: a second line starts at byte {stamp}: {:?}",
                excerpt(line)
            );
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

/// Check that svcmgr launched the serial clients of `log`, a boot's serial
/// log, on the log sink's signal that its console writers are open: its one
/// [`SERIAL_CLIENTS_RELEASED`] line reads [`RELEASED_BY_SIGNAL`], not that no
/// log sink runs nor that the bound passed, and follows init-logd's last line,
/// [`INIT_LOGD_LAST`], so a log sink had taken the console over
/// (`docs/console-model.md` § Ownership across the boot lifecycle, item 4).
pub(crate) fn check_serial_clients_release(log: &str) -> Result<()>
{
    let mut handed_over = false;
    for (number, line) in (1usize..).zip(log.lines().map(|l| l.trim_end_matches('\r')))
    {
        let Some((name, text)) = console_line(line)
        else
        {
            continue;
        };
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
        if reason != RELEASED_BY_SIGNAL
        {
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
    bail!("no line of svcmgr's reads {SERIAL_CLIENTS_RELEASED:?}");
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

/// Check the end line's `senders=<s> lines=<l>` against the window.
fn check_end(rest: &str, next: &BTreeMap<u64, u64>, numbered: u64) -> Result<()>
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
    let seen = u64::try_from(next.len()).unwrap_or(u64::MAX);
    if seen != senders
    {
        bail!("{senders} senders logged, {seen} seen");
    }
    if numbered != lines
    {
        bail!("{lines} numbered lines logged, {numbered} seen whole");
    }
    Ok(())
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
                stall: None,
                torn: Vec::new()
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
    // QEMUs), log lines 6073 and 6074, with the kernel's line as it read then:
    //   [214.796040] kernel:[  213.725814] IN klFO  o g[: srvctest]e wahdole-lineesr stalled at r t=2 n=191 ecord 304 for 1000 mlen=47 lmnopqrstuvwxyzabcdefghijklmnopqs
    //   rstuvwxyzabcdef
    // The case below writes the kernel's line as it reads now into the same
    // numbered line. Defect caught: the check failing a boot on a tear that the
    // console model accepts while the reader is stalled.
    #[test]
    fn a_kernel_line_torn_in_after_its_stall_report_passes()
    {
        let user = "[  213.725814] INFO   [svctest] whole-lines t=0 n=1 len=47 \
                    lmnopqrstuvwxyzabcdefghijklmnopqrstuvwxyzabcdef";
        let body = vec![numbered(0, 0), tear(STALL_LINE, user, 1), numbered(0, 2)];
        let log = window(&body, 1, 3);
        assert_eq!(
            check_log(&log, TAG).unwrap(),
            Summary {
                lines: 4,
                numbered: 3,
                stall: Some(4),
                torn: vec![4]
            }
        );
        // Later direct kernel lines torn in too, the last one before the end.
        let fault = "[  214.800000] INFO   [kernel] fault unhandled: tid=7 handler declined";
        let user3 = "[  213.725900] INFO   [svctest] whole-lines t=0 n=3 len=3 abc";
        let body = vec![
            numbered(0, 0),
            tear(STALL_LINE, user, 1),
            numbered(0, 2),
            tear(fault, user3, 2),
        ];
        let summary = check_log(&window(&body, 1, 4), TAG).unwrap();
        assert_eq!((summary.numbered, &summary.torn[..]), (4, &[4, 7][..]));
        assert!(
            summary.note().unwrap().contains("log line 4"),
            "{summary:?}"
        );
    }

    // Defect caught: a torn line accepted with no stall report before it, so a
    // kernel line written directly while the reader is attached passes.
    #[test]
    fn a_tear_with_no_stall_report_fails()
    {
        let fault = "[  214.800000] INFO   [kernel] fault unhandled: tid=7 handler declined";
        let user = "[  213.725814] INFO   [svctest] whole-lines t=0 n=1 len=3 abc";
        let body = vec![numbered(0, 0), tear(fault, user, 1), numbered(0, 2)];
        let err = check_log(&window(&body, 1, 3), TAG).unwrap_err();
        assert!(
            format!("{err}").contains("log line 4: not one console line"),
            "{err}"
        );
    }

    // Defect caught: after a stall report, a tear between userspace lines
    // alone accepted as the kernel's.
    #[test]
    fn a_tear_with_no_kernel_bytes_after_a_stall_report_fails()
    {
        let body = vec![
            STALL_LINE.to_string(),
            numbered(0, 0),
            "[1.000100] INFO   [svctest] whole-lines t=0 n=1 len=3 a".to_string(),
            "bc".to_string(),
            numbered(0, 2),
        ];
        let err = check_log(&window(&body, 1, 3), TAG).unwrap_err();
        assert!(
            format!("{err}").contains("not kernel lines merged"),
            "{err}"
        );
    }

    // Defect caught: a numbered line lost after a stall report passing because
    // a torn run stands where it was due.
    #[test]
    fn a_lost_line_after_a_stall_report_fails()
    {
        let fault = "[  214.800000] INFO   [kernel] fault unhandled: tid=7 handler declined";
        let crash = "[  213.725814] NOTICE [crashd] CRASH id=1 kind=vm";
        let body = vec![
            STALL_LINE.to_string(),
            numbered(0, 0),
            tear(fault, crash, 1),
            numbered(0, 2),
        ];
        let err = check_log(&window(&body, 1, 2), TAG).unwrap_err();
        assert!(
            format!("{err}").contains("sender 0's line 2 where its line 1 was due"),
            "{err}"
        );
        // Lost at the window's end: the end line's count does not match.
        let body = vec![
            STALL_LINE.to_string(),
            numbered(0, 0),
            tear(fault, crash, 1),
        ];
        let err = check_log(&window(&body, 1, 2), TAG).unwrap_err();
        assert!(
            format!("{err}").contains("2 numbered lines logged, 1 seen"),
            "{err}"
        );
    }

    // Defect caught: numbered lines out of order after a stall report passing,
    // whole or recovered from a torn run.
    #[test]
    fn a_reordered_line_after_a_stall_report_fails()
    {
        let body = vec![
            STALL_LINE.to_string(),
            numbered(0, 0),
            numbered(0, 2),
            numbered(0, 1),
        ];
        let err = check_log(&window(&body, 1, 3), TAG).unwrap_err();
        assert!(
            format!("{err}").contains("sender 0's line 2 where its line 1 was due"),
            "{err}"
        );
        // Line 1 torn in after line 2: its header is in no torn run since line 0.
        let user = "[  213.725814] INFO   [svctest] whole-lines t=0 n=1 len=3 abc";
        let fault = "[  214.800000] INFO   [kernel] fault unhandled: tid=7 handler declined";
        let body = vec![
            STALL_LINE.to_string(),
            numbered(0, 0),
            numbered(0, 2),
            tear(fault, user, 1),
        ];
        let err = check_log(&window(&body, 1, 3), TAG).unwrap_err();
        assert!(
            format!("{err}").contains("sender 0's line 2 where its line 1 was due"),
            "{err}"
        );
    }

    // Defect caught: after a stall report, a run of several lines torn only
    // between userspace lines accepted because the bytes of `[kernel] ` occur in
    // order across its stamps and payloads.
    #[test]
    fn a_userspace_only_tear_of_several_lines_after_a_stall_report_fails()
    {
        let body = vec![
            STALL_LINE.to_string(),
            numbered(0, 0),
            tear(&numbered(1, 0), &numbered(0, 1), 1),
            tear(&numbered(3, 0), &numbered(2, 0), 1),
            numbered(0, 2),
        ];
        let err = check_log(&window(&body, 4, 6), TAG).unwrap_err();
        assert!(
            format!("{err}").contains("not kernel lines merged"),
            "{err}"
        );
    }

    // Defect caught: a lost numbered line counted as seen because its header's
    // bytes occur, scattered, in other senders' torn headers and the kernel's
    // lines; and a sound window over-counted from the same bytes.
    #[test]
    fn a_lost_line_beside_other_senders_torn_lines_fails()
    {
        let fault = "[  214.800000] INFO   [kernel] fault unhandled: tid=7 handler declined";
        let lines = |lost: bool| {
            let mut body = vec![numbered(0, 0), numbered(0, 1), numbered(0, 2)];
            body.push(tear(STALL_LINE, &numbered(1, 0), 1));
            body.push(tear(fault, &numbered(2, 0), 1));
            if !lost
            {
                body.push(numbered(0, 3));
            }
            body.push(numbered(0, 4));
            body
        };
        let err = check_log(&window(&lines(true), 3, 6), TAG).unwrap_err();
        assert!(
            format!("{err}").contains("sender 0's line 4 where its line 3 was due"),
            "{err}"
        );
        let summary = check_log(&window(&lines(false), 3, 7), TAG).unwrap();
        // The two tears are back to back, one run.
        assert_eq!((summary.numbered, &summary.torn[..]), (7, &[6][..]));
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
}
